## Async integration

> **Design preview.** This chapter describes the proposed `zero-io-async` bridge and async integration APIs.

`zero-io` itself is sync. The `zero-io-async` design adds a bridge for when your handler
needs to talk to async code — a tokio-based DB driver, an `async fn` middleware
chain, an axum route. You don't have to choose ; you compose.

### The two halves

**Shard side** — single-threaded `Io::poll()` loop, owns sockets and pool,
zero-alloc / zero-lock / zero-copy. This is where I/O happens. Packets in,
packets out.

**Async side** — your familiar tokio runtime, multi-threaded scheduler,
`async fn`, futures, `.await`. This is where business logic lives if it's
async-shaped.

The bridge between them is two primitives :

- **`IoHandle`** — `Send + Sync + Clone`, cheap to clone, holds a queue handle
  back into the shard. Used to send TX work back from async tasks.
- **`OwnedSlot`** — `Send + Sync`, a refcounted handle to a pool slot,
  survives across `poll()` cycles. Used to ship RX payloads into async tasks
  without copying.

### Four ways to combine the shard with tokio

Pick the topology that matches your shape. None of these require a
special wrapper — you're choosing where threads live and which runtime
owns each.

| Topology | Threads | Use case |
|---|---|---|
| **Sync-only** | Shard on its own thread, no tokio at all | Pure protocol handlers, no async work needed |
| **Shard + pooled tokio** | One shard thread + one tokio multi-thread runtime | Mixed : I/O handlers sync-fast, business logic async (DB calls, gRPC out) |
| **Shard + per-shard tokio** | One shard thread + one tokio current-thread per shard | Multi-shard cluster with per-shard async workers, no cross-shard contention |
| **Shared thread** | One shard thread + tokio runtime *with the shard thread enrolled* | Advanced : tokio can `spawn` to the shard's thread between `poll()` ticks |

The first three are the common ones. **Shared thread** is for libraries
that want `tokio::spawn` to work inside handlers without an explicit
channel ; rarely needed.

### Shape : shard + pooled tokio (most common)

```rust
let mut io = Io::new(Config::default())?;
io.tcp_listen("0.0.0.0:8080".parse().unwrap())?;
let handle = io.handle();                            // IoHandle, Send + Sync
let async_rt = tokio::runtime::Runtime::new()?;

// async worker pool : reads OwnedSlot from a channel, processes, sends back response
let (tx, mut rx) = tokio::sync::mpsc::channel::<(OwnedSlot, ConnId)>(1024);
async_rt.spawn(async move {
    while let Some((slot, conn)) = rx.recv().await {
        let response = process_async(slot.as_slice()).await;       // your async logic
        let mut buf = handle.send_buffer(response.len()).await?;   // back to shard pool
        buf.write(&response);
        handle.stream_write(conn, buf).await?;                     // shard handles SQE
    }
    Ok::<_, std::io::Error>(())
});

// shard loop : detach RX, ship to async, never block in handler
loop {
    io.poll(Duration::from_millis(10))?;
    while let Some(ev) = io.next_event() {
        if let Event::StreamFrame { conn, .. } = ev {
            if let Some(slot) = io.detach_event_data() {
                if let Err(_full) = tx.try_send((slot, conn)) {
                    // Worker queue is full — async side can't keep up.
                    // Drop, NACK, or close depending on protocol policy.
                    metrics::async_queue_full.inc();
                }
            }
        }
    }
}
```

Two threads, two halves of the program, one shared pool. The shard never
blocks on async work ; the async worker never touches sockets directly.
**Backpressure is explicit** : when the async worker can't keep up, the
shard's `try_send` returns the `OwnedSlot` back to the caller via the
error variant. Drop it (slot returns to the pool), close the connection,
or send a NACK — the policy is yours, the runtime doesn't decide.

### Where the SPSC / MPSC rings show up

`IoHandle` is the user-visible wrapper ; underneath, each shard owns
**one MPSC command ring** shared across all `IoHandle` clones (an
`Arc<MpscProducer<NetworkCmd>>` per plan 173) — N async tasks
contending via CAS-reservation, the shard alone draining at the start
of each `poll()`. The `DcidDispatch` multi-shard mode adds SPSC relay
rings (one dispatcher thread → one shard each). Both primitives are
re-exported as `pub` in `zero_io::base` for layer-3 code ;
you usually don't reach for them directly. See [cross-thread
channels](12d-channels.md) for the full pattern map and
the wait-free vs lock-free distinction between SPSC and MPSC.

### `tower::Service` integration

`zero-io-async` impl's `tower::Service<HttpOwnedRequest>` for the HTTP shard,
which means : any tower middleware ecosystem (`tower-http`, custom middlewares
for auth/logging/tracing/cors) plugs in directly.

```rust
use tower::{ServiceBuilder, ServiceExt};
let svc = ServiceBuilder::new()
    .layer(tower_http::trace::TraceLayer::new_for_http())
    .layer(my_auth_middleware())
    .service(my_handler);
```

The cost of going through tower is on the order of ~200 ns per request
(a `Box<dyn Future>` poll, basically — exact figure depends on hardware,
to be measured by the bench gate). For most apps that's fine. For the
genuinely performance-critical path, write a native zero-io middleware
(no Box, no trait object) — the [proposed API](../../design/PLAN-STEP173-ZERO-IO-RENAME-API.md) lists the pattern.

### `zero-io-axum` — drop-in axum compat

The proposed `zero-io-axum` feature would provide an `axum::Server` adapter that runs axum
applications on top of zero-io's HTTP shard. Compatible with the entire axum
ecosystem.

The cost : axum's `HeaderMap` allocates ~640 B per request for the BTreeMap
that holds parsed headers. zero-io natively avoids that with `HttpOwnedRequest`
(96-112 B, slice-into-pool-slot). If you're going axum, you accept the
HeaderMap tax in exchange for the ecosystem.

A migration path exists for "I want axum routing but native pool slots
internally" — the `tower-http-compat` feature converts the request shape at
the boundary, you write axum-style handlers but you get HttpOwnedRequest in
the inner layer. Detailed in the [proposed API](../../design/PLAN-STEP173-ZERO-IO-RENAME-API.md).

**See also** : [cross-thread channels](12d-channels.md) for
the IoHandle / OwnedSlot deep dive that this page sits on top of ;
[event lifetimes](../concepts/08-event-lifetimes.md) for how `detach_event_data()`
moves data across the `'poll` boundary ; [migration from tokio](../migration/40-from-tokio.md)
for porting an existing tokio app.
