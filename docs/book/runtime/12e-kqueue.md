## kqueue (macOS Tier 2)

> **Design preview.** The kqueue backend is planned. Commands and output below illustrate how the port could behave.

The macOS design uses `kqueue` and `kevent` for event notifications. It
targets development, testing, and small deployments, with performance
different from the Linux `io_uring` path.

### When you'll use it

- **macOS development** — you're on a Mac, you want the runtime to work.
  This is the path. Same `Io` API, same `Event` shape, same handler
  code as on Linux.
- **macOS deployment** — small services on macOS hardware (build
  agents, CI runners, on-Mac internal tooling).

The main performance differences follow from the kernel interfaces.
`kqueue` uses readiness notifications and regular socket calls. Registered
buffers, zero-copy send completion, and SQPOLL are specific to the Linux
design discussed here.

### What we use

| Mechanism | Role |
|---|---|
| `kqueue()` | Create the event queue (one per shard) |
| `kevent()` | Submit changes + wait for events in one syscall |
| `EVFILT_READ` / `EVFILT_WRITE` | Readiness notifications per fd |
| `EVFILT_TIMER` | Timer wheel ticks |
| `EVFILT_USER` | Cross-thread shard wakeup (`NOTE_TRIGGER`) |
| `EVFILT_VNODE` | File watching (TLS hot-reload, config) |

Same six poll-cycle phases as the io_uring path, different mechanism.
Handler code doesn't see the difference.

### Cross-thread shard wakeup

io_uring uses `IORING_OP_FUTEX_WAIT`. macOS doesn't have futex ; the
runtime uses Apple's `__ulock_wait2` / `__ulock_wake` (private libsystem
syscalls). `IoHandle` enqueues a command on the MPSC ring, bumps the
ulock, the shard's `kevent` returns immediately via `EVFILT_USER`
`NOTE_TRIGGER` paired with the ulock signal.

Latency budget : low microseconds end-to-end.

### Thread priority — Apple QoS

```rust
let cfg = Config::default()
    .with_kqueue(|k| k.qos_class(QosClass::UserInteractive));
```

macOS schedules threads via QoS classes. The shard pins itself to
`USER_INTERACTIVE` by default — top scheduling priority, won't be
preempted by background work.

### Tier 2 ceiling — what's missing vs io_uring

| Feature | io_uring (Linux) | kqueue (macOS) | Effect |
|---|---|---|---|
| Registered buffers | yes | no | Each `recvmsg` does the page-table lookup |
| BUF_RING multishot RX | yes | no | One syscall per packet |
| Zero-copy TX (`SEND_ZC`) | yes | no | One TX-side memcpy unavoidable |
| SQPOLL | yes | no | Submit syscalls don't disappear |
| NAPI busy-poll | yes (6.7+) | no | RX latency floor is kernel-schedule |
| `IORING_OP_SPLICE` | yes | partial (`sendfile`) | TCP proxy uses sendfile fallback |
| `IORING_OP_FUTEX_WAIT` | yes | no (use `__ulock`) | Functional parity |

In practice the macOS path runs ~30-50% the throughput of the Linux
path on otherwise-identical hardware.

### What the macOS path doesn't have at all

- **AF_XDP** — Linux-specific kernel feature.
- **kTLS** — Linux-specific.
- **Userspace TCP stack** (174c) — depends on AF_XDP.

If you'd be paying these features on Linux, you need a Linux box. No
path to them on macOS short of a Linux VM.

### Build + capability probe

```text
$ cargo build --target aarch64-apple-darwin --release
$ ./your-binary
zero-io: kqueue darwin 23.5.0  (macOS 14.5)
zero-io:   EVFILT_USER          ok
zero-io:   EVFILT_TIMER         ok
zero-io:   __ulock_wait2        ok (private libsystem)
zero-io:   QoS USER_INTERACTIVE ok
zero-io:   started shard 0
```

The design targets macOS 14 or later for the private `__ulock` ABI. The
proposed probe checks the required calls at startup.

### Operational notes

- **Profiling** : Instruments (Time Profiler, System Trace) sees the
  shard's syscalls and CPU time. dtrace works at the `syscall::*`
  probe level.
- **Telemetry** : `io.kqueue_stats()` mirrors `io.uring_stats()`.
- **Debugging** : `lldb` and Xcode tooling work normally.

**See also** : [io_uring](12-io-uring.md) for what the Linux Tier 1
path provides ; [Tier 1 / 2 / 3](../platform/13-tiers.md) for the broader
support-tier policy ; [why Linux first](../platform/14-why-linux.md) for
why io_uring's feature set drives the runtime's design.
