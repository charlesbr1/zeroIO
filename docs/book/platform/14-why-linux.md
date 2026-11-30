## Why `io_uring` is the first backend

The ZeroIO design uses native packet I/O on Linux, macOS, and Windows behind a shared transport interface. Linux is the first implementation because `io_uring` provides shared submission and completion queues, batching, and registration of selected resources. These are useful building blocks for a packet path built around explicit buffer ownership.

### Linux capabilities

| Capability | Role |
| --- | --- |
| Submission and completion rings | Submit and reap groups of operations without making a separate syscall for each one. |
| Registered and provided buffers | Reuse storage and let the receive path select buffers from a pool. The operation and kernel determine which copies occur. |
| SQPOLL and NAPI busy-poll | Optional modes for changing when work is submitted or when receive processing wakes. Their use depends on kernel capabilities and the intended CPU budget. |
| Zero-copy send | A supported send path can retain the submitted buffer until the kernel signals that the application can reuse it. |
| Wakeup and timing operations | Coordinate sleeping and tick scheduling with kernel operations when the host exposes the required features. |

The Linux backend probes capabilities on startup. The [kernel feature matrix](15-kernel-versions.md) describes the kernel and feature constraints. The [benchmark guide](../reference/23-benchmarks.md) describes how to record and compare results under stated conditions.

### Native paths for macOS and Windows

The macOS design uses kqueue readiness notifications and socket reads and writes. The Windows design uses Registered I/O and completion ports. Each backend can expose its own capabilities while sharing the same application-facing transport concepts. [Platform support](13-tiers.md)
