## Recipe : TCP proxy with `splice`

> **Design preview.** This example uses the proposed TCP and async APIs. The `splice` path targets Linux.

Forward all bytes from an incoming TCP connection to an upstream, both
directions, never copy through userspace. The kernel-side `splice` syscall
moves bytes between socket FDs without touching userspace memory.

<div class="recipe-views">
<div class="recipe-tabs">
  <button data-view="native" class="active">Native zero-io</button>
  <button data-view="async">Async (tokio shape)</button>
</div>

<div class="recipe-pane" data-view="native">

```rust
use std::collections::HashMap;
use std::time::Duration;
use zero_io::{Io, Config, ConnId, Event};

fn main() -> std::io::Result<()> {
    let upstream: std::net::SocketAddr = "127.0.0.1:8080".parse().unwrap();
    let mut io = Io::new(Config::default())?;
    io.tcp_listen("0.0.0.0:9000".parse().unwrap())?;
    let mut pairs: HashMap<ConnId, ConnId> = HashMap::new();   // accept ↔ upstream

    loop {
        io.poll(Duration::from_millis(10))?;
        while let Some(ev) = io.next_event() {
            match ev {
                Event::Connected { conn: client, .. } => {
                    let server = io.tcp_connect(upstream)?;
                    io.splice(client, server)?;     // bidirectional zero-copy relay
                    pairs.insert(client, server);
                    pairs.insert(server, client);
                }
                Event::Disconnected { conn, .. } => {
                    if let Some(peer) = pairs.remove(&conn) {
                        let _ = io.close(peer);
                        pairs.remove(&peer);
                    }
                }
                _ => {}
            }
        }
    }
}
```

</div>

<div class="recipe-pane" data-view="async" hidden>

```rust
use zero_io_async::net::{TcpListener, TcpStream};

#[tokio::main]
async fn main() -> std::io::Result<()> {
    let upstream: std::net::SocketAddr = "127.0.0.1:8080".parse().unwrap();
    let listener = TcpListener::bind("0.0.0.0:9000").await?;

    loop {
        let (client, _peer) = listener.accept().await?;
        tokio::spawn(async move {
            let server = TcpStream::connect(upstream).await?;
            // splice on Linux ; userspace zero-copy fallback elsewhere.
            zero_io_async::net::splice_bidi(client, server).await?;
            Ok::<_, std::io::Error>(())
        });
    }
}
```

`zero_io_async::net::splice_bidi` resolves to the same `io.splice` SQE
the native view uses on Linux, and to the userspace zero-copy relay on
other tiers. The future completes when both directions close.

</div>
</div>

### How `splice` works

```
client TCP ──→ kernel pipe buffer ──→ upstream TCP
                                              │
upstream TCP ──→ kernel pipe buffer ──→ client TCP
```

A `splice(fd_in, NULL, fd_pipe, NULL, len, SPLICE_F_MOVE)` followed by
`splice(fd_pipe, NULL, fd_out, NULL, len, SPLICE_F_MOVE)` moves bytes
between two sockets via a kernel pipe. The bytes never cross userspace
memory ; the CPU just twiddles pointers in the kernel page cache.

`io.splice(client, server)` sets up *both* directions in one call, with
the runtime managing the pipe buffer pool and submitting the right
io_uring SQEs for the relay. You don't see any data — there's no
`StreamFrame` event for spliced connections.

### When to use it

- **Pure proxying** — you don't need to inspect the data. Load balancer,
  TLS terminator with kTLS, generic L4 forward.
- **Throughput-critical** — splice is the fastest possible way to forward
  TCP bytes on Linux. We're talking line-rate 100 Gbps with zero CPU on
  the data path.

If you need to inspect bytes (logging, header rewriting, app-level
firewall), splice isn't the answer — read the `StreamFrame` events,
process them, and `stream_write` to the upstream connection. That's the
2-shard async-bridge pattern, not splice.

### TLS terminator with kTLS + splice

```
client TLS ──→ kernel decrypts (kTLS) ──→ kernel pipe ──→ upstream plaintext
upstream plaintext ──→ kernel pipe ──→ kernel encrypts (kTLS) ──→ client TLS
```

With `linux-ktls`, you accept TLS on the client side, terminate it
in-kernel, splice the cleartext to an upstream plaintext socket. Zero copy,
zero userspace involvement, line-rate TLS termination.

```rust
io.tcp_listen_with(
    TcpListenConfig::with_tls("0.0.0.0:443".parse().unwrap(), &cert, &key)
        .ktls(true)
)?;
// splice() automatically uses kTLS on the encrypted side
```

### Backpressure

When the upstream is slow, the kernel pipe buffer fills up. `splice` reads
from the client into the pipe ; the pipe is full ; client TCP pushes back
on its peer (window goes to zero). Backpressure flows naturally end-to-end.

### Cross-platform

`splice` is Linux-only. On Tier 2 / Tier 3, `io.splice(...)` returns
`IoError::NotSupportedOnPlatform { platform }`. The fallback for those
platforms : userspace relay using zero-copy pool slots — almost as fast in
practice, but technically one userspace memcpy on each direction.

```rust
#[cfg(target_os = "linux")]
io.splice(client, server)?;
#[cfg(not(target_os = "linux"))]
io.relay(client, server)?;    // userspace zero-copy fallback
```

The `relay` API exists on all tiers ; it transparently uses splice on
Linux when available, falls back otherwise.

### Multi-shard variant

Each shard has its own listener and its own connections to upstream. SO_
REUSEPORT distributes incoming connections ; the per-shard upstream
connection pool keeps connection establishment cost low.

```rust
let cluster = IoCluster::new(ClusterConfig {
    shard_count: num_cpus::get(),
    expected_protocols: ExpectedProtocols::default().with_tcp(),
    ..Default::default()
})?;
cluster.tcp_listen("0.0.0.0:9000".parse().unwrap())?;
```

Each shard's upstream pool is independent. Connections from the same
client to your proxy land on the same shard (4-tuple hash) ; the upstream
mapping is per-shard.
