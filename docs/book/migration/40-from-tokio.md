## Migration : from tokio

> **Design preview.** This guide compares Tokio with the proposed ZeroIO facade and async integration.

Most tokio users won't migrate everything to `zero-io` — and shouldn't.
Tokio is excellent for general-purpose async. The migration path is
selective : push the network hot path to `zero-io`, keep tokio for the
business logic that's genuinely async-shaped.

### What you keep on tokio

- Async DB drivers (`sqlx`, `redis`, `tonic`).
- Async HTTP clients to outbound services (`reqwest` ; or migrate to
  `zero-io` HTTP client per [recipe](../recipes/34-http-client.md)).
- `async fn` business logic, middleware, JWT validation, rate limiting.
- `tokio::sync` primitives (`Mutex`, `mpsc`, `broadcast`, `Notify`).
- `tokio::spawn` task scheduling.

### What moves to zero-io

- The accept loop and per-connection state machine.
- TLS handshake (`zero-io` includes `rustls` integration ; remove `tokio-rustls`).
- HTTP/1.1 + HTTP/2 framing (vendor `httparse` + vendor `h2`, replace
  `hyper`).
- WebSocket (replace `tokio-tungstenite`).
- The pool of pre-allocated buffers (replace `bytes::Bytes` round-tripping).

### API mapping

| tokio | zero-io |
|---|---|
| `TcpListener::bind(...)` + `accept().await` loop | `Io::tcp_listen(...)` + `Event::Connected` |
| `TcpStream::read(buf).await` | `Event::StreamFrame { data, .. }` (push, not pull) |
| `TcpStream::write_all(buf).await` | `io.send_buffer + io.stream_write` |
| `tokio::net::UdpSocket::recv_from(buf).await` | `Event::UdpRecv { data, from, .. }` |
| `tokio::time::sleep(d)` | `io.timer(d, callback)` |
| `tokio::select!` | match on `Event` variants in the `next_event()` loop |
| `tokio::spawn(fut)` | shard thread for I/O ; tokio runtime for business async (bridge via `IoHandle` + `OwnedSlot`) |
| `Arc<Mutex<State>>` shared across tasks | per-shard state, no `Arc<Mutex<_>>` ; cross-shard via channels |

### The mental shift

**tokio is pull-based.** You `await` the next thing. Your code reads like
sequential code with `.await` punctuation. The runtime drives polling under
the hood.

**zero-io is push-based.** You drive `poll()`. Events arrive in a queue.
Your code is a loop that drains the queue. Handlers don't `await` ;
they react to events synchronously and queue more work.

This is the same mental model as : Wayland event loops, kqueue +
event-driven C, embedded MCUs. It feels foreign on day 1, natural by day 3.

### Migration shape

The pragmatic incremental path :

1. **Identify the hot path** — typically the request loop of one HTTP server.
2. **Move just that** — start a `zero-io` shard thread for HTTP, keep
   tokio for the rest. Connect them via `IoHandle` + `OwnedSlot`.
3. **Profile** — verify the wins are real on your workload.
4. **Migrate adjacent hot paths** if profile shows they need it.
5. **Stop** — you don't have to migrate everything. The bridge is meant to
   be permanent.

### Example : minimal bridge

```rust
// Existing tokio app
let app = my_existing_axum_router();

// Wrap in zero-io HTTP shard via zero-io-axum (no code changes to handlers)
let mut io = zero_io::Io::new(Config::default())?;
let server = zero_io_axum::serve(app, "0.0.0.0:8080".parse().unwrap());
server.run(&mut io)?;
```

`zero-io-axum::serve` runs your axum app on the zero-io HTTP shard. Your
handlers still see `axum::extract::*`, your middleware stack works
unchanged. The cost : ~640 B alloc per request for axum's `HeaderMap`.
Wins : zero alloc on TLS handshake, kTLS offload, splice for static files.

For full perf, write zero-io-native handlers. But the axum bridge buys you
80% of the wins for ~10 lines of code change.

### Don't try to migrate

- **Code that's heavily `Stream`-based** (e.g., reactive pipelines using
  `futures::Stream`). Different paradigm ; conversion is more rewrite than
  migration.
- **Code that uses `tokio::join!` heavily** for parallel sub-tasks. The
  zero-io equivalent is "spawn N independent shard tasks and merge results"
  which isn't a 1:1 mapping.
- **Code that's not on a hot path**. The wins disappear ; you pay the
  migration cost for no gain.

### What's never lost

You can run tokio and zero-io in the same process indefinitely. They
coordinate via channels and `IoHandle`. There's no big-bang rewrite ;
there's an incremental drift toward whatever shape fits each part of your
program.
