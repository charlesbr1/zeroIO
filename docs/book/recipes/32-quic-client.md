## Recipe : QUIC client

> **Design preview.** This example uses the proposed QUIC client API and async bridge.

Connect to a QUIC server, send a stream, read the response, exit.

<div class="recipe-views">
<div class="recipe-tabs">
  <button data-view="native" class="active">Native zero-io</button>
  <button data-view="async">Async (quinn-shaped)</button>
</div>

<div class="recipe-pane" data-view="native">

```rust
use std::time::Duration;
use zero_io::{Io, Config, Event, QuicConnectConfig};

fn main() -> std::io::Result<()> {
    let mut io = Io::new(Config::default())?;
    let conn = io.quic_connect_with(
        "127.0.0.1:4433".parse().unwrap(),
        QuicConnectConfig::new("localhost")
            .alpn(&["h3", "echo"])
            .insecure(true)              // dev only ; trust system roots in prod
    )?;

    let mut sent = false;
    let mut received = Vec::new();

    loop {
        io.poll(Duration::from_millis(10))?;
        while let Some(ev) = io.next_event() {
            match ev {
                Event::Connected { .. } if !sent => {
                    let s = io.open_bidi_stream(conn)?;
                    let payload = b"hello quic";
                    let mut buf = io.send_buffer(payload.len())?;
                    buf.write(payload);
                    io.stream_write(conn, s, buf)?;
                    io.stream_shutdown(conn, s)?;
                    sent = true;
                }
                Event::StreamFrame { data, .. } => {
                    received.extend_from_slice(data);
                }
                Event::Disconnected { .. } => {
                    println!("got: {}", String::from_utf8_lossy(&received));
                    return Ok(());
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
use zero_io_async::quic::{Endpoint, ClientConfig};

#[tokio::main]
async fn main() -> std::io::Result<()> {
    let mut endpoint = Endpoint::client("0.0.0.0:0".parse().unwrap())?;
    endpoint.set_default_client_config(
        ClientConfig::with_native_roots()
            .alpn(&["h3", "echo"])
    );

    let conn = endpoint.connect("127.0.0.1:4433".parse().unwrap(), "localhost")?
        .await?;

    let (mut send, mut recv) = conn.open_bi().await?;
    send.write_all(b"hello quic").await?;
    send.finish().await?;

    let bytes = recv.read_to_end(64 * 1024).await?;
    println!("got: {}", String::from_utf8_lossy(&bytes));

    conn.close(0u32.into(), b"bye");
    endpoint.wait_idle().await;
    Ok(())
}
```

`zero_io_async::quic` is `quinn`-shaped. `Endpoint::client` binds a UDP
socket ; `connect` returns a `Connecting` future yielding a `Connection`
once the handshake completes.

</div>
</div>

### TLS verification

In production, `QuicConnectConfig::new("server.example.com")` uses the
platform's system CA roots by default. The `insecure(true)` above is for
dev only — it disables certificate verification. There's no flag for "I
know what I'm doing" — you set `insecure` explicitly so the next reader
sees it.

For a custom CA :

```rust
QuicConnectConfig::new("server.example.com")
    .with_ca(&std::fs::read("ca.pem")?)
```

### 0-RTT (when applicable)

```rust
QuicConnectConfig::new("server.example.com")
    .enable_early_data(true)
    .session_cache(my_session_cache.clone())
```

The session cache is a user-provided `Arc<dyn SessionCache>` — TLS session
tickets persist across program runs if you back it with disk storage.
0-RTT data is sent before the TLS handshake completes ; the application
must accept replay risk for the first request.

### Connection lifecycle

- `quic_connect` returns a `ConnId` immediately. The connection isn't
  established yet ; you'll see `Event::Connected` when the handshake finishes.
- Sending data before `Connected` is allowed (it queues), but the data sits
  in the handshake state machine until 1-RTT keys are derived. With 0-RTT
  enabled and a valid session ticket, the data goes immediately.
- `Event::Disconnected { error_code, reason }` covers both clean close
  (`error_code: 0`) and protocol errors. Inspect `error_code` to distinguish.

### What you'd add for a long-lived client

- **Reconnection logic** with exponential backoff on `Disconnected`.
- **Application-level keepalive** if your peer expects it.
- **Connection migration handling** (`Event::PathMigration`) if you care
  about which path is active.
- **Idle timeout** via `QuicConnectConfig::idle_timeout(Duration)` so dead
  peers get cleaned up.
