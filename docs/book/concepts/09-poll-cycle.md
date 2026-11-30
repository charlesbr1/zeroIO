## The poll cycle

> **Design preview.** The engine has a shard loop. This chapter describes the proposed application-facing `Io::poll()` contract and its performance targets.

A `poll()` is one tick. It does six phases in a fixed order. Knowing the order
matters because it determines when handler state machines see new data, when
TX is flushed, and when timers fire.

### Phases, in order

![Design preview of the six phases of the proposed Io poll cycle](../../assets/poll-cycle-design.svg)

### 1. Release guards

Slots that were `Borrowed` for `Event<'poll>` in the previous tick are dropped.
This is what enforces "events die at the next poll" — by the time you re-enter
`next_event()`, the previous events' slots are already returned to the pool.

### 2. Submit + wait

`io_uring_submit_with_args(timeout)`. Submits any SQEs we queued (writes from
the previous tick that haven't drained yet) and blocks up to `timeout` waiting
for completions. With SQPOLL enabled, submission is asynchronous (kernel
thread polls our SQ ring), and we only wait for completions.

Timeout strategies :

| Timeout | Use case |
|---|---|
| `Duration::ZERO` | Busy-spin tight loop ; no kernel sleep ; max throughput, max CPU |
| `Duration::from_millis(1)` | Latency-sensitive, want sub-ms reaction to new packets |
| `Duration::from_millis(100)` | Default, batches well, low CPU when idle |
| `Duration::MAX` | Sleep until I/O ; lowest CPU when idle ; relies on event-driven wakeup |

The wakeup story (process futex / `__ulock` / Named Events) is what lets
`Duration::MAX` actually wake on cross-process IPC. See [wait strategies](../runtime/14-wait-strategies.md) for the visual.

### 3. Drain CQE

Walk the completion queue. For each CQE :

- **RX completion** (`recvmsg` returned) : look up the slot by `buf_id`, route
  to the protocol handler that owns the endpoint, queue an `IoEvent`.
- **TX completion** (`sendmsg` returned) : transition the slot
  `InFlight → Completed`, drop our reference, slot returns to free.
- **Timer completion** : TimerWheel tracks them out-of-band, this CQE is
  acknowledgment only.

Routing is constant-time : the SQE/CQE `user_data` u64 is encoded as
`(tag: u8, op: u8, payload: u64)` (plan 174 §174.5). The `tag`
discriminates the protocol handler family (UDP, QUIC, TCP, …),
dispatched via the `AnyHandler` enum. The `payload` carries the slot or
connection or stream id needed to fetch the right context. No hash, no
map lookup on the hot path.

### 4. Process dirty

Handlers register themselves dirty when they have state machine work to do
(QUIC ACK to send, HTTP/2 SETTINGS to ACK, timer fired, flow window updated).
The dirty queue is processed once per tick. Each dirty handler advances its
state machine, possibly producing more `IoEvent`s and more TX writes.

### 5. Flush TX

`TxSink` is a per-shard backlog of pending writes. Each handler appends to it ;
`flush_tx()` drains it into io_uring SQEs, batching where possible (using
`io_uring`'s linked SQEs for `send → recv` chains, or `IORING_OP_SENDMSG_ZC`
for zero-copy when supported).

If the kernel's submission queue is full, partial flush ; the remainder waits
for the next tick. This is one of the natural backpressure points — pool
slots stay `Committed` until they get an SQE slot.

### 6. Fire timers

`TimerWheel.tick(now_monotonic)`. All timers due at this tick fire ; their
callbacks queue more dirty handlers or `IoEvent`s. The wheel is hashed (O(1)
insert and tick) ; default 64 buckets at 1 ms granularity, configurable.

### What you can't do : nested `poll()`

Calling `poll()` from inside an event handler is a programming error. The
borrow checker prevents it (each handler is called with `&mut self` of the
shard, which would be aliased), but if you reach across owned types and try to
construct a second `&mut Io`, you'll panic. Don't.

### Latency budget

The values below are per-phase design targets for an idle workload. See the
[benchmark methodology](../reference/23-benchmarks.md) for the planned measurements.

| Phase | Target |
|---|---|
| 1. release_guards | < ~100 ns |
| 2. submit + enter | depends on `timeout` (≥ wait time) |
| 3. drain_cqe | ~30 ns / completion (target) |
| 4. process_dirty | depends on handlers |
| 5. flush_tx | ~50 ns / submission (target) |
| 6. fire_timers | < ~100 ns / fired timer (target) |

End-to-end latency (NIC RX → user code → NIC TX) on Linux 6.7+ with `SQPOLL`
enabled targets low single-digit microseconds in lab conditions. We'll
publish actual numbers when the benchmark CI gate lands.

**See also** : [why Linux first](../platform/14-why-linux.md) for what each
io_uring feature buys, [kernel requirements](../platform/15-kernel-versions.md)
for the per-feature kernel-version table.
