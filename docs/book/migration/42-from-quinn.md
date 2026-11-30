## Migration : from quinn

> **Design preview.** This guide compares Quinn with the proposed ZeroIO QUIC facade and client API.

`quinn` is the current state-of-the-art Rust QUIC library. It's mature, used
in production, async-first. `zero-io`'s QUIC is a different shape, not a
strictly-better drop-in. The migration trade is real.

### What you keep

- **`rustls`** — both `quinn` and `zero-io` use it for TLS. Configuration
  is similar.
- **Application protocol** — your handler code that consumes streams /
  datagrams ports over with mostly s/r/`async`/sync/.
- **Cert + key handling** — file paths, PEM parsing, ALPN — all the same.

### What's different

- **Async vs sync** — `quinn` is `async`-first. You `accept().await`,
  `recv_datagram().await`, `read().await`. `zero-io` is event-driven sync.
  See [why no async](../philosophy/16-why-no-async.md) for the rationale.
- **Pool slots vs `Bytes`** — `quinn` returns `Bytes` (heap-backed,
  refcounted). `zero-io` returns `&[u8]` slices into pool slots, with
  `OwnedSlot` for cross-thread.
- **Connection migration** — both support it. `zero-io` exposes
  `Event::PathMigration` ; `quinn` has it via the `Connection` API. Same
  capability, different surface.
- **0-RTT** — both support it. Configuration is similar.
- **HTTP/3** — `quinn` doesn't ship h3 ; you pair it with `h3-quinn`.
  The current WebTransport server components use vendored `quiche/h3`. A general HTTP/3 API is part of the design.

### API mapping

| quinn | zero-io |
|---|---|
| `Endpoint::server(config, addr)` | `Io::quic_listen(addr, &cert, &key)` |
| `Endpoint::client(addr)` + `endpoint.connect(addr, server_name)` | `Io::quic_connect(addr)` + `Io::quic_connect_with(QuicConnectConfig)` |
| `endpoint.accept().await` | `Event::Connected { conn, peer, .. }` |
| `connection.accept_uni().await` | `Event::StreamFrame { stream, .. }` (uni or bidi inferred from `stream_id`) |
| `connection.open_uni().await` | `io.open_uni_stream(conn)` |
| `connection.open_bi().await` | `io.open_bidi_stream(conn)` |
| `recv_stream.read(buf).await` | `Event::StreamFrame { data, kind, .. }` (push) |
| `send_stream.write_all(buf).await` | `io.send_buffer + io.stream_write` |
| `connection.close(error_code, reason)` | `io.close(conn)` (or `close_graceful(conn, deadline)`) |
| `connection.send_datagram(bytes)` | `io.send_buffer + io.send_datagram(conn, buf)` |

### Example : quinn server → zero-io server

#### quinn :

```rust
let endpoint = Endpoint::server(server_config, addr)?;
while let Some(incoming) = endpoint.accept().await {
    let conn = incoming.await?;
    tokio::spawn(handle_connection(conn));
}

async fn handle_connection(conn: Connection) {
    while let Ok(stream) = conn.accept_bi().await {
        let (mut send, mut recv) = stream;
        let buf = recv.read_to_end(usize::MAX).await.unwrap();
        send.write_all(&buf).await.unwrap();
        send.finish().unwrap();
    }
}
```

#### zero-io :

```rust
let mut io = Io::new(Config::default())?;
io.quic_listen(addr, &cert, &key)?;

loop {
    io.poll(Duration::from_millis(10))?;
    while let Some(ev) = io.next_event() {
        match ev {
            Event::Connected { conn, .. } => { /* track conn if you want */ }
            Event::StreamFrame { conn, stream, kind, data } => {
                let mut buf = io.send_buffer(data.len())?;
                buf.write(data);
                io.stream_write(conn, stream, buf)?;
                if kind == MessageKind::End {
                    io.stream_shutdown(conn, stream)?;
                }
            }
            Event::Disconnected { conn, .. } => { /* cleanup */ }
            _ => {}
        }
    }
}
```

The shape changes : no `tokio::spawn` per connection, no `async fn`, no
`accept().await`. Connections multiplex through the same poll loop. State
machine state lives where you put it (a `HashMap<ConnId, MyState>` is
fine).

### Async parity via `zero-io-async`

If you want to keep some async code (e.g., `accept().await` ergonomics),
the bridge wraps `Io` :

```rust
// from zero-io-async
let mut async_io = AsyncIo::new(Config::default())?;
async_io.quic_listen(addr, &cert, &key).await?;
loop {
    let ev = async_io.next_event().await;
    match ev { /* ... */ }
}
```

The async surface costs ~200 ns per event (future poll + waker), but
gives you the await-shape for code that doesn't need every nanosecond.

### Performance comparison (target)

When the benchmark CI gate (step 172.9b) lands, we'll publish actual
numbers. The targets we're tracking (will replace these placeholders) :

| Scenario | quinn 0.11 | zero-io |
|---|---|---|
| QUIC 1-RTT handshake | reference | within ±10% |
| QUIC datagram round-trip (lo) | reference | -20% to -40% latency |
| QUIC stream 1 MB throughput (lo) | reference | +30% to +50% |
| Allocs / 100 ticks (steady state) | several hundred | **0** |
| Memcpy / packet TX | 2 (Bytes copies) | **0** (with `SENDMSG_ZC`) |
| Memory per 10k connections | reference | -30% to -50% |

These figures are design targets. See the [benchmark methodology](../reference/23-benchmarks.md) for the proposed measurement approach.

### When not to migrate

- **You ship quinn already**. quinn is good. "It's faster" is rarely
  worth the risk of a migration.
- **You depend on the quinn ecosystem** (h3-quinn, quinn-proto extensions,
  custom crypto provider). zero-io's QUIC stack is built differently ;
  ports are not 1:1.
- **Your app is mostly async**. The shape change is the dominant cost ; if
  the rest of your app is async, going sync at the QUIC layer creates a
  bridge that may eat the wins.
