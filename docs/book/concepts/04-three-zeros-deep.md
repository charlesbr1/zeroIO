## The Three Zeros

> **Design preview.** This chapter describes hot-path design goals and the planned verification strategy. Outcomes depend on the backend and data path.

Each previous chapter showed a piece of the mechanism. This chapter is the
synthesis — what "zero alloc, zero lock, zero copy on the hot path"
precisely means, what's counted in the claim, what isn't, and how CI keeps
us honest.

### Zero alloc

The hot path is everything that runs inside a `poll()` cycle once steady
state is reached : RX from the kernel, route to a handler, run the handler's
state machine, queue TX, fire timers, return from `poll()`. That entire
cycle does not touch the global allocator.

How it's enforced :

- **All buffers are pre-allocated** at boot — the payload pool, the
  connection table, the timer wheel, the dirty queue, the io_uring SQ/CQ.
  Sized once from `Config`, never grown. The mechanism is the
  [pool system](06-pool-system.md).
- **No `Vec::push` / `String::push_str` / `Box::new`** in the path. Stack
  buffers (`ArrayVec`, `ArrayString`) for short transient state ; pool
  slots for everything that crosses an async boundary.
- **The `zero_alloc_proof` test** wraps a counting allocator around a
  representative workload (1k QUIC datagrams round-trip) and asserts the
  count delta is exactly zero. CI gates it on every PR.

What's *not* covered : `Io::new()`, `udp_bind()`, `quic_listen()` — boot
allocation is fine, you only do it once. Connection accept is also fine —
it allocates a connection slot from the pre-sized table, which is O(1)
and does not touch the global allocator at steady state.

### Zero lock

Single-threaded shards. No `Mutex`, no `RwLock`, no `parking_lot`. Not a
single atomic fence on the hot path inside one shard. The shard owns its
sockets, its io_uring, its pool, its connection table — the
[mental model](02-mental-model.md) rule "one shard, one thread" is what
buys this.

Cross-shard relays (used by `DcidDispatch` for multi-shard QUIC) use
single-producer single-consumer ring buffers with `Acquire` / `Release`
ordering — wait-free, no contention, predictable latency.

The one place atomics show up on the data path : `IoHandle`, the
cross-thread send-side handle used by tokio bridges and external
producers. `IoHandle::send` enqueues a command on a lock-free MPSC ring,
which uses CAS on the producer index to reserve a slot. The shard reads
the consumer side without any atomic. Single-digit nanoseconds in the
contention-free case ; counted in the cost, not in the
hot-path zero-lock claim, because contention only matters when multiple
producers fight over the same shard.

### Zero copy

Two paths, **one userspace memcpy** in the entire round-trip.

- **RX** : NIC → DMA → pool slot → `&[u8]` to your handler. Zero memcpys
  from kernel to user. The slot transitions `Reserved → Borrowed` ;
  `Event<'poll>::UdpRecv { data, .. }` carries a slice into it.
- **TX** : your bytes → pool slot (one `copy_from_slice`) → kernel →
  DMA → NIC. The single TX-side copy is structurally required — bytes
  need to enter the shared buffer somehow. If your handler writes the
  bytes itself (serialising a struct into `SendBuffer::as_mut_slice()`),
  even that disappears.

The full per-stage accounting — including `BUF_RING` registration,
`SendBuffer` mechanics, and the brand-generic pool — lives in
[zero-copy](07-zero-copy.md). The short version : zero memcpys on RX,
one on TX, zero everywhere else.

### The cost accounting, made explicit

The proposed benchmarks count:
- Allocations (counted via `zero_alloc_proof`)
- `__memcpy` calls in userspace (counted by the same gate, must equal 1
  per round-trip)
- Atomic fences inside the shard (must equal 0)
- Lock acquisitions inside the shard (must equal 0)

What we don't count, by construction :
- DMA — hardware moves bytes ; not a userspace copy.
- Boot-time allocation — `Io::new`, `udp_bind`. One-shot.
- Cross-thread atomics on `IoHandle` ingress — counted in the cost,
  excluded from the hot-path zero-lock claim.
- Kernel-internal copies — outside our scope, observed only via syscall
  cost.

### Expected effects

- **Latency.** Reusing buffers and limiting contention can reduce sources of jitter.
- **Scaling.** Independent shards can distribute work across cores. Network, kernel, and workload limits determine the resulting throughput.
- **Profiling.** Explicit ownership and scheduling make it easier to attribute work to a stage of the data path.

The cost is what you'd expect : the API is opinionated, lifetimes are
explicit, the shape isn't `async/await`. That's the trade.

**See also** : [why no async](../philosophy/16-why-no-async.md) for the trade explained
more fully ; [why typestate](../philosophy/17-why-typestate.md) for why the slot states
are encoded in the type system ; [benchmarks methodology](../reference/23-benchmarks.md)
for the planned measurements.
