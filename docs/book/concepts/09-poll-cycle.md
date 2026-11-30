## The poll cycle

> **Design preview.** The engine has a shard loop. This chapter describes the proposed application-facing `Io::poll()` contract and its performance targets.

A `poll()` is one tick. It does six phases in a fixed order. Knowing the order
matters because it determines when handler state machines see new data, when
TX is flushed, and when timers fire.

### Phases, in order

<div class="docs-svg-wrap">
<svg class="docs-svg" viewBox="0 0 800 320" xmlns="http://www.w3.org/2000/svg" role="img" aria-label="poll cycle">
  <defs>
    <marker id="docs-arrow-cyc" markerWidth="10" markerHeight="10" refX="9" refY="5" orient="auto">
      <path d="M 0 0 L 9 5 L 0 10" stroke="rgba(255,255,255,0.36)" stroke-width="1.5" fill="none" stroke-linecap="round"/>
    </marker>
  </defs>
  <text x="20" y="22" fill="rgba(255,255,255,0.5)" font-size="11" font-family="ui-monospace,monospace" letter-spacing="2.5">poll(timeout) — six phases per tick, fixed order</text>
  <g font-family="ui-monospace,monospace" font-size="12" fill="rgba(255,255,255,0.96)" text-anchor="middle">
    <rect x="20" y="60" width="120" height="60" rx="10" fill="rgba(0,212,255,0.06)" stroke="rgba(0,212,255,0.4)"/>
    <text x="80" y="82" font-size="11" fill="rgba(0,212,255,0.9)" letter-spacing="2">1 · RELEASE</text>
    <text x="80" y="100">release_guards</text>
    <text x="80" y="115" font-size="10" fill="rgba(255,255,255,0.5)">prev tick slots</text>
    <rect x="160" y="60" width="120" height="60" rx="10" fill="rgba(94,142,255,0.06)" stroke="rgba(94,142,255,0.4)"/>
    <text x="220" y="82" font-size="11" fill="rgba(94,142,255,0.9)" letter-spacing="2">2 · SUBMIT</text>
    <text x="220" y="100">io_uring_enter</text>
    <text x="220" y="115" font-size="10" fill="rgba(255,255,255,0.5)">block ≤ timeout</text>
    <rect x="300" y="60" width="120" height="60" rx="10" fill="rgba(177,78,255,0.06)" stroke="rgba(177,78,255,0.4)"/>
    <text x="360" y="82" font-size="11" fill="rgba(177,78,255,0.9)" letter-spacing="2">3 · DRAIN</text>
    <text x="360" y="100">drain_cqe</text>
    <text x="360" y="115" font-size="10" fill="rgba(255,255,255,0.5)">route to handlers</text>
    <rect x="440" y="60" width="120" height="60" rx="10" fill="rgba(255,214,10,0.06)" stroke="rgba(255,214,10,0.4)"/>
    <text x="500" y="82" font-size="11" fill="rgba(255,214,10,0.9)" letter-spacing="2">4 · DIRTY</text>
    <text x="500" y="100">process_dirty</text>
    <text x="500" y="115" font-size="10" fill="rgba(255,255,255,0.5)">state machines</text>
    <rect x="580" y="60" width="120" height="60" rx="10" fill="rgba(255,159,10,0.06)" stroke="rgba(255,159,10,0.4)"/>
    <text x="640" y="82" font-size="11" fill="rgba(255,159,10,0.9)" letter-spacing="2">5 · FLUSH</text>
    <text x="640" y="100">flush_tx</text>
    <text x="640" y="115" font-size="10" fill="rgba(255,255,255,0.5)">drain TxSink</text>
  </g>
  <line x1="140" y1="90" x2="158" y2="90" stroke="rgba(255,255,255,0.36)" stroke-width="1.5" marker-end="url(#docs-arrow-cyc)"/>
  <line x1="280" y1="90" x2="298" y2="90" stroke="rgba(255,255,255,0.36)" stroke-width="1.5" marker-end="url(#docs-arrow-cyc)"/>
  <line x1="420" y1="90" x2="438" y2="90" stroke="rgba(255,255,255,0.36)" stroke-width="1.5" marker-end="url(#docs-arrow-cyc)"/>
  <line x1="560" y1="90" x2="578" y2="90" stroke="rgba(255,255,255,0.36)" stroke-width="1.5" marker-end="url(#docs-arrow-cyc)"/>
  <g font-family="ui-monospace,monospace" font-size="12" fill="rgba(255,255,255,0.96)" text-anchor="middle">
    <rect x="580" y="180" width="120" height="60" rx="10" fill="rgba(48,209,88,0.06)" stroke="rgba(48,209,88,0.4)"/>
    <text x="640" y="202" font-size="11" fill="rgba(48,209,88,0.9)" letter-spacing="2">6 · TIMERS</text>
    <text x="640" y="220">fire_timers</text>
    <text x="640" y="235" font-size="10" fill="rgba(255,255,255,0.5)">TimerWheel.tick</text>
  </g>
  <line x1="640" y1="120" x2="640" y2="178" stroke="rgba(255,255,255,0.36)" stroke-width="1.5" marker-end="url(#docs-arrow-cyc)"/>
  <path d="M 580 210 H 80 V 122" stroke="rgba(255,255,255,0.32)" stroke-width="1.2" stroke-dasharray="4,4" fill="none" marker-end="url(#docs-arrow-cyc)"/>
  <text x="320" y="280" fill="rgba(255,255,255,0.5)" font-size="10" text-anchor="middle" font-family="ui-monospace,monospace">return → caller drains next_event() → next poll() releases this tick's slots</text>
</svg>
</div>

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
