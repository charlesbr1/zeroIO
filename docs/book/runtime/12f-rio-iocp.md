## RIO + IOCP (Windows Tier 3)

> **Design preview.** The Windows RIO and IOCP backend is planned. Commands and output below illustrate how the port could behave.

The Windows backend. Windows doesn't have io_uring or kqueue ; the
closest equivalents are **RIO** (Registered I/O, the Windows analogue
of io_uring's registered buffers) for the data path and **IOCP** (I/O
Completion Ports) for the wait-for-completion mechanism. The proposed
Windows backend combines both.

### Compatibility goals

- Expose the common `Io` semantics for UDP, TCP, QUIC, HTTP, and WebSocket.
- Validate correctness on Windows and report performance relative to the Linux backend.
- Report Linux-specific capabilities such as AF_XDP, kTLS, or `splice` as unsupported on Windows.

### What we use

**RIO** (`Winsock2` Registered I/O) :

| Mechanism | Role |
|---|---|
| `RIORegisterBuffer` | Pin pool slots into a single registered buffer |
| `RIOCreateRequestQueue` | Per-socket submission/completion queue |
| `RIOReceive` / `RIOReceiveEx` | Submit RX requests, kernel writes into pool slots |
| `RIOSend` / `RIOSendEx` | Submit TX requests, kernel reads from pool slots |
| `RIONotify` | Signal IOCP when completions arrive |
| `RIODequeueCompletion` | Drain completions in batches |

**IOCP** (I/O Completion Ports) :

| Mechanism | Role |
|---|---|
| `CreateIoCompletionPort` | Bind RIO completions to a port |
| `GetQueuedCompletionStatusEx` | Drain completions, block up to timeout |
| `PostQueuedCompletionStatus` | Cross-thread shard wakeup |

Six poll-cycle phases, same shape as io_uring. Handlers don't see the
wire mechanism.

### CPU pinning

| Concept | Linux | Windows |
|---|---|---|
| Pin to one core | `pthread_setaffinity_np(CPU_SET)` | `SetThreadAffinityMask` |
| Pin to a CPU group | `cpuset` | `SetThreadGroupAffinity` |
| Pin to a CPU set (post 1809) | `pthread_setaffinity_np` | `SetThreadSelectedCpuSetMasks` |
| Realtime priority | `SCHED_FIFO` | `SetThreadPriority(THREAD_PRIORITY_TIME_CRITICAL)` |

The runtime uses `SetThreadSelectedCpuSetMasks` (Windows 10 1809+) so
you can pin a shard to a NUMA node + core set, same as Linux's cpuset
model.

### Cross-thread shard wakeup

`IoHandle::send` enqueues a command on the MPSC ring, then
`PostQueuedCompletionStatus(iocp, ...)` posts a synthetic completion
that the shard's `GetQueuedCompletionStatusEx` returns immediately.
Functional parity with Linux futex / macOS ulock — different primitive,
same outcome.

### Tier 3 ceiling — what's missing vs io_uring

| Feature | io_uring (Linux) | RIO + IOCP (Windows) | Effect |
|---|---|---|---|
| Registered buffers | yes | yes (RIO) | Parity |
| Multishot RX | yes (BUF_RING) | no | One submission per RX |
| Zero-copy TX | yes (`SEND_ZC`) | partial | One TX-side memcpy at the kernel boundary |
| SQPOLL (zero-syscall submit) | yes | no | Submit syscalls remain |
| NAPI busy-poll | yes (6.7+) | no | RX latency floor is kernel-scheduler |
| Splice (kernel fd→fd) | yes | partial (`TransmitFile`) | TCP proxy via splice unavailable |
| AF_XDP | Linux-specific | no | No userspace-bypass path |
| kTLS | yes | no | TLS in userspace via rustls / schannel |

In practice the Windows path runs ~25-40% the throughput of the Linux
path.

### What the Windows path doesn't have at all

- **AF_XDP** — Linux kernel feature.
- **kTLS** — Linux-specific ; SChannel doesn't expose post-handshake
  offload to userspace.
- **Userspace TCP stack** (174c) — depends on AF_XDP.
- **`splice` for zero-copy proxying** — `TransmitFile` covers static
  files, not arbitrary fd-to-fd transfer. The
  [TCP proxy recipe](../recipes/36-tcp-proxy.md) returns
  `IoError::NotSupportedOnPlatform { platform: "windows" }`.

### Build + capability probe

```text
> cargo build --target x86_64-pc-windows-msvc --release
> .\your-binary.exe
zero-io: RIO + IOCP windows 10.0.22631 (Windows 11 23H2)
zero-io:   RIORegisterBuffer       ok
zero-io:   RIOReceiveEx            ok
zero-io:   RIONotify (IOCP)        ok
zero-io:   PostQueuedCompletionStatus ok
zero-io:   SetThreadSelectedCpuSetMasks ok
zero-io:   started shard 0 on CPU set {0}
```

### Operational notes

- **Profiling** : Visual Studio Diagnostic Tools, Windows Performance
  Recorder (`wpr`) for ETW traces, PerfView for callstacks. The
  runtime emits ETW providers under `zero-io.runtime`.
- **Telemetry** : `io.iocp_stats()` mirrors `io.uring_stats()`.
- **Debugging** : WinDbg + standard breakpoint flow.

**See also** : [io_uring](12-io-uring.md) for what the Linux Tier 1
path provides ; [Tier 1 / 2 / 3](../platform/13-tiers.md) for the
support-tier policy ; [why Linux first](../platform/14-why-linux.md) for the
rationale behind the perf-tier choice.
