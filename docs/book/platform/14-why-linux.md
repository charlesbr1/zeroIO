## Why Linux first

Linux is the first implementation target because `io_uring` offers shared
submission and completion rings, batching, and buffer registration. These
features let selected paths avoid repeated allocation, copies, and syscalls.

### What io_uring uniquely provides

- **Submission queue (SQ) and completion queue (CQ) shared with the kernel
  via mmap**. No syscall to read or write entries — userspace produces SQEs
  by writing to the ring, kernel produces CQEs by writing to the same shared
  memory. Coordination via single MOV instructions to memory-mapped
  cache-coherent slots.
- **`SQPOLL`** : a kernel thread polls the SQ ring. You write SQEs and
  literally make zero syscalls on the TX hot path. Throughput-critical paths
  pay no `enter` cost.
- **Provided buffer ring (`BUF_RING`)** : you pre-register your pool slots
  with the ring ; the kernel writes incoming packet data directly into your
  slots and tells you which one in the CQE. True zero-copy RX.
- **Registered file descriptors** : `accept_multi` returns connection FDs
  that are pre-registered (no `dup2`, no `fcntl(F_SETFL)`, no kernel-side fd
  table churn). Subsequent `read` / `write` on these FDs is faster.
- **`SENDMSG_ZC` (zero-copy send)** : kernel transmits directly from your
  buffer, signals completion when the NIC has DMA'd. One memcpy budget on
  TX collapses to zero (just user→pool slot, then DMA).
- **NAPI busy-poll** : pin a kernel-side polling thread to spin instead of
  sleep waiting for NIC DMA. Sub-microsecond RX latency floors when you can
  afford the CPU.
- **`IORING_OP_FUTEX_WAIT`** : kernel waits on a userspace futex from the
  ring. Cross-process wakeup with no `futex()` syscall on the wakee side.

### What kqueue / RIO don't have

- `kqueue` is event readiness only. Once you know a socket is readable, you
  still call `recvmsg`, which is a syscall, which copies kernel buffer →
  user buffer. There's no `BUF_RING` equivalent.
- RIO has registered buffers (closer parity than kqueue), but completion
  notification still goes through IOCP, which is one or more syscalls
  per batch. The combination doesn't reach io_uring's shared-ring throughput.

The [planned platform backends](13-tiers.md) use their native interfaces
and expose the capabilities available on each platform.

### Why kernel ≥ 6.7

`IORING_OP_FUTEX_WAIT` landed in 6.7. It's load-bearing for cross-process
wakeup without paying a `futex()` syscall on the waker. The provided buffer
ring (`BUF_RING`) landed in 5.19. `SENDMSG_ZC` in 6.0. We could have
fragmented support across kernel versions ; instead, we picked one floor and
held it.

The public API design uses Linux 6.7 as its baseline. See the [kernel
feature matrix](15-kernel-versions.md) for individual capabilities and the
runtime probe.
