## Recipe : QUIC server

> **Design preview.** These examples use the proposed `Io` facade and async bridge. The crate currently exposes lower-level QUIC server components.

QUIC server with TLS, accepting connections and echoing both datagrams and
streams. ~50 lines either way.

<div class="recipe-views">
<div class="recipe-tabs">
  <button data-view="native" class="active">Native zero-io</button>
  <button data-view="async">Async (quinn-shaped)</button>
</div>

<div class="recipe-pane" data-view="native">

```rust
use std::time::Duration;
use zero_io::{Io, Config, Event, MessageKind};

fn main() -> std::io::Result<()> {
    let cert = std::fs::read("cert.pem")?;
    let key = std::fs::read("key.pem")?;

    let mut io = Io::new(Config::default())?;
    io.quic_listen("0.0.0.0:4433".parse().unwrap(), &cert, &key)?;
    println!("quic on 0.0.0.0:4433");

    loop {
        io.poll(Duration::from_millis(10))?;
        while let Some(ev) = io.next_event() {
            match ev {
                Event::Connected { conn, peer, .. } => {
                    println!("conn {conn:?} from {peer}");
                }
                Event::Datagram { conn, data } => {
                    let mut buf = io.send_buffer(data.len())?;
                    buf.write(data);
                    io.send_datagram(conn, buf)?;
                }
                Event::StreamFrame { conn, stream, kind, data } => {
                    let mut buf = io.send_buffer(data.len())?;
                    buf.write(data);
                    let s = io.open_uni_stream(conn)?;
                    io.stream_write(conn, s, buf)?;
                    if kind == MessageKind::End {
                        io.stream_shutdown(conn, s)?;
                    }
                }
                Event::Disconnected { conn, .. } => {
                    println!("conn {conn:?} closed");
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
use zero_io_async::quic::{Endpoint, ServerConfig};

#[tokio::main]
async fn main() -> std::io::Result<()> {
    let cfg = ServerConfig::with_pem_files("cert.pem", "key.pem")?;
    let endpoint = Endpoint::server(cfg, "0.0.0.0:4433".parse().unwrap()).await?;
    println!("quic on 0.0.0.0:4433");

    while let Some(incoming) = endpoint.accept().await {
        tokio::spawn(async move {
            let conn = incoming.await?;
            tokio::spawn({
                let c = conn.clone();
                async move {
                    while let Some(dg) = c.recv_datagram().await? {
                        c.send_datagram(&dg)?;
                    }
                    Ok::<_, std::io::Error>(())
                }
            });
            while let Some(stream) = conn.accept_uni().await? {
                tokio::spawn(async move {
                    let bytes = stream.read_to_end(64 * 1024).await?;
                    let mut s = conn.open_uni().await?;
                    s.write_all(&bytes).await?;
                    s.finish().await?;
                    Ok::<_, std::io::Error>(())
                });
            }
            Ok::<_, std::io::Error>(())
        });
    }
    Ok(())
}
```

`zero_io_async::quic` is API-shaped after `quinn` — `Endpoint`,
`Connecting`, `Connection`, `RecvStream` / `SendStream`. Drop-in for
existing quinn code via import swap.

</div>
</div>

### TLS setup

`cert.pem` and `key.pem` : standard PEM-encoded chain + private key. For
local dev, generate with `openssl req -x509 -newkey ec:<(openssl ecparam -name
prime256v1) -keyout key.pem -out cert.pem -days 365 -nodes -subj "/CN=localhost"`.

For production : Let's Encrypt or your CA. The `cert_hot_reload` API (step
182, Linux-only) reloads cert + key without dropping connections.

### Multi-shard variant

```rust
let cluster = IoCluster::new(ClusterConfig {
    shard_count: 4,
    routing: RoutingStrategy::ReusePortCbpf,    // default, 16384 cap
    expected_protocols: ExpectedProtocols::default().with_quic(),
    ..Default::default()
})?;
cluster.quic_listen("0.0.0.0:4433".parse().unwrap(), &cert, &key)?;
let handles: Vec<_> = cluster.into_shards()
    .map(|mut s| std::thread::spawn(move || run_shard(s))).collect();
for h in handles { h.join().unwrap(); }
```

Each shard runs the same `run_shard` body (the `loop` from the single-shard
example). Connection affinity is automatic via the QUIC-LB Plaintext
ServerID in the CID — packets from the same connection always land on the
same shard.

### What's deliberately not in this recipe

- **0-RTT** : enabled via `QuicListenConfig::enable_early_data(true)`. The
  application has to handle the replay-safety story (idempotent or
  replay-protected requests only).
- **Connection migration** : automatic, no code needed. The CID is stable
  across path changes ; the shard mapping stays consistent.
- **Backpressure cascade** : the pool can saturate ; handle
  `Event::PoolPressure` to shed load gracefully. See
  [backpressure cascade](../runtime/16-backpressure-cascade.md).

### What you'd add for a real service

- ALPN negotiation (`QuicListenConfig::alpn(["h3", "perf"])`)
- A real handler — protocol dispatch on the first stream frame, application
  framing.
- Metrics (per-conn `conn_stats(conn)` for RTT, cwnd, bytes ; aggregate
  `pool_stats()` for pool occupancy).
- Graceful shutdown (`close_graceful(conn, timeout)` per connection on
  signal).
