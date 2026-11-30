## Why no async (and when you need it)

> **Design preview.** The crate has a synchronous shard runtime. This chapter describes the proposed facade and async bridge.

`async`/`await` is a beautiful tool for the right shape of program. It's the
wrong tool for the network hot path. This is the long version of why
`zero-io` is a sync `poll()` loop, and where `zero-io-async` enters the story.

### What async costs you

- **State machine generation** — every `async fn` compiles into a generator
  that's an enum of states. Reasonable, except : on a hot path that runs
  millions of times per second, the discriminant load + jump on every
  resume is a measurable overhead. Some compilers vectorize it away ; many
  don't.
- **Allocation at `.await` boundaries** — futures that capture references
  to non-`'static` data force boxing. `Box::pin` shows up in the symbol
  table of any non-trivial async runtime. We don't allocate on the hot
  path ; async fights us on this.
- **Trait objects for handlers** — `tower::Service` is great, but it's
  `Box<dyn Future + Send>` under the hood. Each request goes through one
  vtable indirect, one heap allocation, one `Box::pin`. On the order of
  ~200 ns per request on x86 (target figure ; bench-gate validates) ;
  ~2 % of a 10 µs request budget ; ~20 % of a 1 µs request budget.
- **Backpressure via channels** — async libraries propagate backpressure
  through `mpsc` channels. Channels have their own buffers, their own
  contention, their own copies. The backpressure cascade in zero-io
  (Healthy → Warning → Critical → Drain) doesn't need any of that ; it's a
  pool occupancy gauge, observable atomically by every handler in O(1).
- **Cooperative scheduling latency** — async tasks yield at `.await`
  points. Between yields, they monopolize the worker thread. A long
  CPU-bound section in one task delays every other task on that worker.
  In practice : a sync loop that you control runs predictably ; an async
  loop runs at whatever the scheduler decides.

### What async gives you

- **Composability** — `tokio::join!` parallel sub-tasks, `select!`
  cancellation, `tokio::spawn` task scheduling. Useful for code that's
  *naturally* concurrent (DB pool with N drivers, gRPC with M streams).
- **`async fn` ergonomics** — readable sequential logic that's actually
  non-blocking. For business logic, this is the right shape.
- **Library ecosystem** — anything in async Rust : `reqwest`, `sqlx`,
  `redis`, `tonic`. Vast and mature.

These are real wins, and we don't try to take them away from you. We just
want them on the right side of the boundary.

### Where the boundary is

```
                            shard thread (sync)
┌──────────────────────────────────────────────────────────┐
│  Io::poll() loop                                          │
│  ├─ recv packet                                           │
│  ├─ parse protocol                                        │
│  ├─ if request handler is sync : run inline               │
│  ├─ if request handler is async : detach_event_data()     │
│  │                       ↓                                │
│  │          OwnedSlot ──→ tokio mpsc                      │
│  │                       ↓                                │
│  │              tokio::spawn(async move {                 │
│  │                let result = process(slot).await;       │
│  │                io_handle.respond(result).await;        │
│  │              })                                        │
│  │                       ↓                                │
│  │          IoHandle::send_buffer + stream_write          │
│  ├─ flush TX                                              │
│  └─ next tick                                             │
└──────────────────────────────────────────────────────────┘
```

Sync fast path inside the shard. Async slow path in tokio. Bridge via
`OwnedSlot` (RX) and `IoHandle` (TX). No allocation on the shard side ;
allocations and futures live in the tokio runtime where they're at home.

### When you don't need the bridge

Pure protocol handlers — TCP echo, UDP forwarder, WebSocket fan-out, anything
where the handler is a state machine that processes input and produces
output deterministically — work entirely sync. You don't need
`zero-io-async`. Compile it out.

### When you do need the bridge

- Async DB driver behind your API (sqlx, redis, mongodb)
- Async outbound HTTP / gRPC calls
- Existing tokio-shaped middleware you want to keep
- Tower Services, axum apps
- Computation that benefits from `tokio::spawn_blocking` (hashing, image
  processing, anything CPU-bound that shouldn't block the shard)

The bridge is in [Async integration](../runtime/12-async-zeroruntime.md). The cost is
explicit — `detach_event_data` is an atomic refcount bump, channel send
adds queue ops, tokio task spawn schedules onto the executor — order-of-
magnitude tens to low hundreds of ns each on x86 (bench-gate validates
exact figures). You see it in the profile,
you choose to pay it where it makes sense.

### The principle

Async is a great way to express *concurrency in your code*. Sync `poll()` is
a great way to express *concurrency at the I/O layer*. They aren't enemies ;
they're at different altitudes. We give you both, with a sharp boundary
between them, and your job is to put each piece of work on the side where it
belongs.
