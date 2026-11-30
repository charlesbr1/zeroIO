## Wait strategies

> **Design preview.** Linux `io_uring` supports the backend mechanisms described here. Examples using the `Io` facade show its proposed interface.

`poll(timeout)` blocks the shard until either work arrives or the
timeout expires. *How* the shard waits — busy-spin, kernel sleep,
SQPOLL, NAPI busy-poll — is a tunable with a real latency-vs-CPU
trade-off. Pick by workload shape.

### The three primitives

The runtime composes three independent wait mechanisms. They stack —
SQPOLL handles submission, NAPI handles RX latency floor, the
top-level `poll(timeout)` handles "give up CPU after N ms".

```
                  poll(timeout)              ← top-level wait
                         │
              ┌──────────┴──────────┐
              │                     │
       SQPOLL on?             NAPI busy-poll?
       (submit-side)          (RX-side floor)
       0 syscalls/SQE         sub-µs RX latency
       always-on cost         always-on cost
              │                     │
              └──────────┬──────────┘
                         │
              IORING_OP_FUTEX_WAIT
              (cross-thread wakeup —
               always on)
```

### 1. Top-level `poll(timeout)`

This is the explicit knob in your code :

| Timeout | What happens | CPU cost (idle) | Latency floor |
|---|---|---|---|
| `Duration::ZERO` | Busy-spin (return immediately if no work) | 100% on the shard core | sub-µs |
| `Duration::from_micros(N)` | Spin for N µs, then sleep | proportional to N | low µs |
| `Duration::from_millis(1-100)` | Kernel sleep, wake on completion or timer | near 0 idle | timeout-bounded (1-100 ms) |
| `Duration::MAX` | Sleep until I/O, never time out | near 0 idle | depends on traffic shape |

`Duration::ZERO` is the HFT pattern.
`Duration::from_millis(100)` is the "reasonable default".
`Duration::MAX` is the "wake-only" pattern — pure event-driven, fine
when traffic is bursty.

There's no auto-adapt — the runtime can't guess your latency budget.

### 2. SQPOLL (submit-side, on / off)

`IORING_SETUP_SQPOLL` (kernel 5.13+) tells the kernel to spawn a
helper thread that polls the shard's SQ ring. With it on, submitting
an SQE is "write to userspace memory" — no `io_uring_enter` syscall.

```rust
Config::default().with_uring(|u| u
    .sqpoll(true)
    .sqpoll_idle_ms(50)            // helper sleeps after 50 ms of no SQEs
    .sqpoll_cpu(Some(3)));         // pin helper to core 3
```

| Setting | Cost | Win | When right |
|---|---|---|---|
| `sqpoll(false)` (default) | per-batch syscall | 0 always-on | low pps, embedded, dev |
| `sqpoll(true) + idle 50ms` | helper thread (idle: ~0 CPU after 50 ms) | submit-syscall-free under load | medium-to-high pps |
| `sqpoll(true) + idle MAX` | helper thread always running | always submit-syscall-free | sustained high pps |
| `sqpoll(true) + sqpoll_cpu(N)` | as above, pinned core N | NUMA-local submit | NUMA-aware multi-shard |

### 3. NAPI busy-poll (RX-side floor)

`IORING_REGISTER_NAPI` (kernel 6.7+) tells `io_uring_enter` to busy-poll
the NIC driver's NAPI queue for up to N µs before sleeping. RX
latency floor drops from low µs to sub-µs.

```rust
Config::default().with_uring(|u| u
    .napi_busy_poll(Duration::from_micros(50)));    // off if Duration::ZERO
```

| Setting | Cost | Win | When right |
|---|---|---|---|
| `napi_busy_poll(0)` (default) | 0 always-on | nothing | most workloads |
| `napi_busy_poll(50us)` | ~50 µs CPU per poll cycle | RX latency floor halves | latency-sensitive |
| `napi_busy_poll(200us)` | proportional CPU | sub-µs RX | HFT, low-latency trading |

Requires NIC driver support (most modern Intel / Mellanox / Broadcom).
Falls back to "no busy-poll" if not available.

NAPI busy-poll *with* `Duration::MAX` is a contradiction — busy-poll
only kicks in inside `io_uring_enter`. Use NAPI with finite timeouts.

### Cross-thread wakeup — always on

When an external thread wants to wake a sleeping shard :

| Platform | Mechanism | Wake latency |
|---|---|---|
| Linux 6.7+ | `IORING_OP_FUTEX_WAIT` | sub-µs |
| macOS 14+ | `__ulock_wait2` / `__ulock_wake` | low-µs |
| Windows 10 1809+ | `PostQueuedCompletionStatus` to the IOCP | low-µs |

Wired automatically per platform. You don't configure this. The
[cross-thread channels](12d-channels.md) page has the
deep dive.

### Decision matrix by workload

| Workload | poll(timeout) | SQPOLL | NAPI busy-poll | Comment |
|---|---|---|---|---|
| HFT order entry, sub-µs floor | `ZERO` | on, idle MAX | on, 100-200 µs | Full core, no sleeps |
| Latency-sensitive trading data | 1 ms | on, idle 50 ms | on, 50 µs | Low-µs floor, sub-ms top |
| API server, 50k req/s | 10 ms | on, idle 50 ms | off | Batch-friendly |
| Generic web server, 5k req/s | 100 ms (default) | off | off | Simplest, lowest idle CPU |
| Embedded SBC, low-pps | 100 ms | off | off | Minimal CPU floor |
| Idle-mostly cron-like service | `MAX` | off | off | Wake only on traffic |

### Anti-patterns

- **`Duration::ZERO` + low pps** — full core to wait for one packet
  per second. Use a finite timeout or wake-on-event.
- **NAPI busy-poll on a Hyper-V VM** — virtual NICs typically don't
  expose NAPI. Falls back silently.
- **SQPOLL with `sqpoll_idle_ms = 0`** — equivalent to "never sleep" ;
  always-on full-core CPU budget for the helper thread.
- **`poll(MAX)` without `IoHandle` consumers** — fine until you add an
  async task that can't reach the shard.

### Cost/benefit summary (target figures)

Numbers below are design targets ; the bench-CI gate publishes
measured values.

| Choice | Idle CPU per shard | RX wakeup latency | Submit cost / SQE |
|---|---|---|---|
| Default (poll 100ms, no SQPOLL, no NAPI) | < 1% | ~1-5 µs | 1 syscall / batch |
| SQPOLL on, idle 50ms | helper-thread idle | unchanged | ~0 syscalls (warm) |
| NAPI 50µs | proportional to call freq | < 1 µs | unchanged |
| poll ZERO + SQPOLL idle MAX + NAPI 100µs | 100% (HFT mode) | sub-µs | ~0 syscalls |

**See also** : [io_uring](12-io-uring.md) for the SQPOLL / NAPI feature
floors and config knobs in detail ; [the poll cycle](../concepts/09-poll-cycle.md)
for what each phase does inside `poll()` ; [cross-thread channels](12d-channels.md)
for the wakeup primitive that lets `Duration::MAX` actually wake.
