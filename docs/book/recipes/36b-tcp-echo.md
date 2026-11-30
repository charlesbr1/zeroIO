## Recipe : TCP echo

> **Design preview.** This example uses the proposed TCP API and async bridge.

The bread-and-butter network recipe. Three surfaces of the same TCP
echo server, picked by what you're used to.

<div class="recipe-views">
<div class="recipe-tabs">
  <button data-view="native" class="active">Native zero-io</button>
  <button data-view="async">Async (tokio shape)</button>
  <button data-view="sync">Sync (std shape)</button>
</div>

<div class="recipe-pane" data-view="native">

Native zero-io — full poll loop, single shard, no tokio. This is the
shape that gives you the three zeros guarantees.

```rust
use std::time::Duration;
use zero_io::{Io, Config, Event, MessageKind};

fn main() -> std::io::Result<()> {
    let mut io = Io::new(Config::default())?;
    io.tcp_listen("0.0.0.0:7000".parse().unwrap())?;
    println!("tcp echo on 0.0.0.0:7000");

    loop {
        io.poll(Duration::from_millis(100))?;
        while let Some(ev) = io.next_event() {
            match ev {
                Event::Connected { conn, peer, .. } => {
                    println!("accept {conn:?} from {peer}");
                }
                Event::StreamFrame { conn, kind, data, .. } => {
                    // TCP push model : kind carries Data / End markers.
                    if matches!(kind, MessageKind::Data) {
                        let mut buf = io.send_buffer(data.len())?;
                        buf.write(data);
                        // TCP has one implicit stream per connection
                        let s = io.tcp_stream(conn);
                        io.stream_write(conn, s, buf)?;
                    }
                    if matches!(kind, MessageKind::End) {
                        let _ = io.close(conn);
                    }
                }
                Event::Disconnected { conn, .. } => {
                    println!("close {conn:?}");
                }
                _ => {}
            }
        }
    }
}
```

Same I/O budget as the async / sync variants — the difference is
where the loop lives. Here it lives in your code, you control the
poll timeout, you see every event explicitly. Gain : zero alloc on
the hot path (the async / sync wrappers add per-call alloc for the
future state-machines and the thread sync primitives).

</div>

<div class="recipe-pane" data-view="async" hidden>

The shortest async path — drop-in shape compatible with `tokio::net`
ergonomics. Each accepted connection gets its own task ; the task
loops on read / write until the peer closes.

```rust
use zero_io_async::net::{TcpListener, TcpStream};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

#[tokio::main]
async fn main() -> std::io::Result<()> {
    let listener = TcpListener::bind("0.0.0.0:7000").await?;
    println!("tcp echo on 0.0.0.0:7000");

    loop {
        let (mut sock, peer) = listener.accept().await?;
        tokio::spawn(async move {
            let mut buf = vec![0u8; 4096];
            loop {
                let n = match sock.read(&mut buf).await {
                    Ok(0) => break,        // peer closed
                    Ok(n) => n,
                    Err(_) => break,
                };
                if sock.write_all(&buf[..n]).await.is_err() {
                    break;
                }
            }
            let _ = sock.shutdown().await;
            println!("closed {peer}");
        });
    }
}
```

`zero_io_async::net::TcpListener` is API-compatible with
`tokio::net::TcpListener`. Underneath, the shard is still poll-loop +
io_uring ; the async wrapper bridges via `IoHandle` + `OwnedSlot`.
Existing tokio code that just imports the type from `zero_io_async`
keeps working.

</div>

<div class="recipe-pane" data-view="sync" hidden>

The shortest sync path — drop-in shape compatible with `std::net`
ergonomics. One thread per connection, blocking reads/writes. Lowest
mental overhead ; not the path you pick for ≥ 10k connections, but
exactly right for a small fleet of long-lived connections (admin
endpoints, IoT devices, dev tools).

```rust
use zero_io::sync::{TcpListener, TcpStream};
use std::io::{Read, Write};
use std::thread;

fn main() -> std::io::Result<()> {
    let listener = TcpListener::bind("0.0.0.0:7000")?;
    println!("tcp echo on 0.0.0.0:7000");

    for stream in listener.incoming() {
        thread::spawn(move || {
            let mut sock = stream.expect("accept");
            let mut buf = [0u8; 4096];
            loop {
                let n = match sock.read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => n,
                    Err(_) => break,
                };
                if sock.write_all(&buf[..n]).is_err() {
                    break;
                }
            }
        });
    }
    Ok(())
}
```

`zero_io::sync::TcpListener` mirrors `std::net::TcpListener` — same
method names, same blocking semantics, same `incoming()` iterator.

</div>
</div>

### Performance — comparing the three surfaces

| Surface | Allocs / req hot path | Latency overhead vs native | Concurrency model |
|---|---|---|---|
| Native | **0** on steady state | reference | single-threaded shard, multiplexed |
| Async | a few (future state machines + waker) | +200-400 ns / I/O op | tokio task per conn, multiplexed |
| Sync | a few (kernel→buf copy on read, mutex per blocking call) | +500-1000 ns / I/O op | OS thread per conn |

Throughput-critical paths target the native view. Most apps live with
the async or sync wrappers and never feel the overhead. Pick by
ergonomic shape, not by perf chart, until your profile says otherwise.

### TLS variant (any of the three)

The zero-io TCP shard has TLS / kTLS support built in — the wrappers
expose it transparently :

```rust
// async
let listener = TcpListener::bind_tls("0.0.0.0:443", &cert, &key).await?;

// sync
let listener = TcpListener::bind_tls("0.0.0.0:443", &cert, &key)?;

// native
io.tcp_listen_with(
    TcpListenConfig::with_tls("0.0.0.0:443".parse().unwrap(), &cert, &key)
        .ktls(true)        // kernel TLS offload, Linux only
)?;
```

With `linux-ktls` enabled, post-handshake encryption offloads to the
kernel. From userspace, you read / write cleartext ; the kernel
encrypts on the wire. Zero CPU overhead in your handler beyond the
plain TCP version.

### Multi-shard scaling (any surface)

For thousands of concurrent connections, you graduate to multi-shard.
The async / sync wrappers expose `IoCluster::async_listener(...)` /
`IoCluster::sync_listener(...)` which distribute via SO_REUSEPORT
under the hood. The native view uses `IoCluster::new` + `tcp_listen`
on each shard (see [multi-shard cluster](37-multi-shard-cluster.md)).

### When to pick which

- **Async** : you already have a tokio app. Drop in `zero_io_async`,
  measure. If the gain matters, keep it ; if not, you spent ~10 lines
  of import changes.
- **Sync** : admin endpoint, dev tool, small fleet of long-lived
  connections (say < 200), or you're teaching someone Rust networking
  for the first time. The shape matches `std` exactly.
- **Native** : you're optimizing for tail latency, you want zero
  allocations, or your event loop has more than just TCP (mix UDP +
  QUIC + TCP all in one poll cycle).
