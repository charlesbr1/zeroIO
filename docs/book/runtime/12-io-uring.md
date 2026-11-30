## io_uring (Linux Tier 1)

The current Linux UDP backend uses `io_uring`. Each shard owns its ring and
processes kernel submissions and completions. The [planned AF_XDP
backend](12b-af-xdp-runtime.md) would also use `io_uring` for auxiliary I/O.
Configuration snippets below illustrate the proposed `Io` facade.

### Why io_uring (over epoll)

`epoll` is reactor-shaped : you ask the kernel "tell me when this fd is
ready", the kernel says yes, then *you* call `recvmsg` / `sendmsg` —
N readiness syscalls plus N I/O syscalls per N operations. io_uring is
proactor-shaped : you submit the operation itself (recvmsg, sendmsg,
splice, futex_wait, …) into a shared ring, the kernel completes it,
you read the completion. **Zero readiness syscalls, batched submission,
optional zero syscalls at all under SQPOLL**.

Concrete numbers from the runtime's measurements (target — exact figures
publish with the bench-CI gate) :

| Op count | epoll round-trip | io_uring round-trip | io_uring + SQPOLL |
|---|---|---|---|
| 1 packet | ~2 syscalls | 1 syscall | 0 syscalls |
| 1k packets | ~2k syscalls | 1 syscall (batch) | 0 syscalls |

The runtime needs the proactor model for zero-alloc + zero-copy : the SQE
points at a pre-registered buffer, the kernel writes into it directly,
the CQE returns the buf id. With epoll, you'd have to copy from a
kernel-internal buffer to your pool slot manually.

### Features the runtime uses

Every feature has a kernel-version floor and a runtime probe ; the
runtime degrades gracefully or refuses to boot depending on the
feature's criticality.

| Feature | Kernel | What it does | Required ? |
|---|---|---|---|
| `IORING_SETUP_SQPOLL` | 5.13+ | Kernel thread polls the SQ — zero submit syscalls | Optional, perf knob |
| `IORING_FEAT_SUBMIT_STABLE` | 5.5+ | SQE memory stable until completion | Required |
| Registered buffers (`IORING_REGISTER_BUFFERS`) | 5.1+ | Pin buffers to skip page-table lookups per op | Required (pool slots) |
| `BUF_RING` (`IORING_REGISTER_PBUF_RING`) | 5.19+ | Multi-shot RX into a buffer ring | Required for zero-copy RX |
| `IORING_OP_RECVMSG` (multishot) | 6.0+ | One SQE drains many incoming packets | Used for UDP/QUIC RX |
| `IORING_OP_SEND_ZC` | 6.0+ | Zero-copy TX (kernel reads from our pool slot) | Used when available |
| `IORING_OP_FUTEX_WAIT` | 6.7+ | Cross-thread shard wakeup | Required (Tier 1 floor) |
| `IORING_OP_POLL_ADD` | 5.6+ | Wait on arbitrary fd inside io_uring | Used for AF_XDP / netlink coexist |
| `IORING_OP_SPLICE` | 5.7+ | Zero-copy fd → fd transfer | Used by [TCP proxy](../recipes/36-tcp-proxy.md) |
| `IORING_REGISTER_RING_FDS` | 5.18+ | Skip the per-syscall ring fd lookup | Always on if available |
| `IORING_REGISTER_NAPI` | 6.7+ | NAPI busy-poll integration — sub-µs RX latency | Optional, perf knob |
| `IORING_REGISTER_RESIZE_RINGS` | 6.13+ | Resize SQ/CQ at runtime without restart | Used for adaptive sizing |
| `IORING_SETUP_CQE_MIXED` | 6.18+ | 16-byte and 32-byte CQEs in one ring (ZCRX) | Optional, gated |

The Tier 1 floor is **Linux 6.7+** because that's where `IORING_OP_FUTEX_WAIT`
landed. Without it, cross-thread shard wakeup falls back to `eventfd`
poll, which adds ~150 ns and a syscall per wakeup — defeats the
zero-syscall claim.

### SQPOLL : zero-syscall mode

```rust
let cfg = Config::default()
    .with_uring(|u| u.sqpoll(true).sqpoll_idle_ms(50));
```

`SQPOLL` spawns a kernel thread that polls the SQ ring. Submitting an
SQE becomes "write to userspace memory" with no `io_uring_enter`
syscall. The kernel thread sleeps after `sqpoll_idle_ms` of no work and
wakes on the first SQE after idle.

When to enable :
- **TX-heavy workloads** at > 100 kpps. Zero submit syscalls is a
  measurable win.
- **Multi-shard clusters** with NUMA-local SQPOLL pinning.

When to leave off :
- **Embedded boards** with tight CPU budget. The SQPOLL thread is
  always-on overhead.
- **Single-shard low-pps services**. The savings don't amortise.

### Registered buffers + BUF_RING

The runtime registers the pool's buffer arena as a single contiguous
mapping at boot via `IORING_REGISTER_BUFFERS`. Every SQE references
slot indices into that mapping — kernel skips the page-table lookup
that an unregistered `recvmsg` would do.

`BUF_RING` extends this for RX : the runtime pre-fills a "buffer ring"
with available slot ids. A multishot `IORING_OP_RECVMSG_MULTISHOT` SQE
tells the kernel "drain into the buffer ring as packets arrive" ; the
kernel picks free slots itself, you get one CQE per packet with the
chosen `buf_id`. Zero-copy RX, no per-packet SQE.

### NAPI busy-poll

```rust
let cfg = Config::default()
    .with_uring(|u| u.napi_busy_poll(Duration::from_micros(50)));
```

`IORING_REGISTER_NAPI` (6.7+) tells the kernel to busy-poll the NIC's
NAPI queue inside `io_uring_enter` for up to N µs before sleeping. The
floor for RX latency drops from "kernel softirq schedule" (low µs) to
"NIC DMA complete" (sub-µs). Turn on for HFT-style latency budgets.

### CQE_MIXED + ZCRX (kernel 6.18+)

`IORING_SETUP_CQE_MIXED` allows a single CQ to carry both 16-byte and
32-byte CQEs. The 32-byte form carries extra metadata for ZCRX — true
zero-copy RX where the NIC DMAs straight into your pool with header
splitting. Currently gated behind feature flag `cqe-mixed`.

### Configuration knobs

```rust
let cfg = Config::default()
    .with_uring(|u| u
        .sq_size(1024)
        .cq_size(4096)
        .sqpoll(true)
        .sqpoll_idle_ms(50)
        .sqpoll_cpu(Some(3))
        .iowq_cpu_mask(0xff_00)
        .napi_busy_poll(Duration::from_micros(50)));
```

Defaults are sane for ~1k connections on modern hardware.

### Capability detection at boot

```text
$ ./your-binary
zero-io: io_uring kernel 6.13.5
zero-io:   IORING_OP_FUTEX_WAIT       ok
zero-io:   IORING_REGISTER_BUFFERS    ok
zero-io:   BUF_RING                   ok
zero-io:   IORING_OP_SEND_ZC          ok
zero-io:   IORING_REGISTER_NAPI       ok (busy_poll = 50 us)
zero-io:   IORING_REGISTER_RESIZE_RINGS ok
zero-io:   IORING_SETUP_CQE_MIXED     skip (6.18+ required)
zero-io:   started shard 0 on core 0 (sqpoll on core 1)
```

The runtime probes each feature once at boot. The result is cached in
`Capabilities` ; the hot path queries `caps.has(BUF_RING)` as a `bool`
read, no syscall. If a required feature is missing, boot fails with
`IoError::KernelTooOld { required, found }`.

### Operational notes

- **Telemetry** : `io.uring_stats()` returns SQ/CQ depth high-water
  marks, completion counts, fail counts.
- **Debugging** : `bpftool prog show`, `bpftrace -e
  'tracepoint:io_uring:io_uring_complete { ... }'`. Ring fds visible in
  `/proc/$pid/fdinfo/<n>`.
- **Tracing** : structured spans per `poll()` cycle if `tracing-uring`
  Cargo feature is on.

### What io_uring doesn't do

- **AF_XDP** is a separate kernel mechanism — see
  [AF_XDP runtime](12b-af-xdp-runtime.md). Every io_uring shard *can*
  also have AF_XDP, but they're complementary, not alternatives.
- **Userspace TCP** rides on AF_XDP (not io_uring) — see
  [Userspace TCP stack](12c-userspace-tcp.md).
- **kTLS** is a kernel feature configured via `setsockopt` ; io_uring
  reads / writes the same socket transparently.

**See also** : [the poll cycle](../concepts/09-poll-cycle.md) for what each
io_uring phase does inside `poll()` ; [kernel requirements](../platform/15-kernel-versions.md)
for the per-feature kernel-version table ; [why Linux first](../platform/14-why-linux.md)
for the rationale behind the 6.7+ floor ; [AF_XDP runtime](12b-af-xdp-runtime.md)
for the higher-pps path on the same shard.
