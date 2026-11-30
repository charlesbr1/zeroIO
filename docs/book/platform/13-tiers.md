## Platform support

ZeroIO is designed to use the same transport interfaces on Linux, macOS, and Windows, with native packet I/O on each platform. Linux `io_uring` is the current build and test target. The macOS `kqueue` and Windows RIO / IOCP backends are planned.

| Platform | Backend | Status |
|---|---|---|
| Linux | `io_uring` | Implemented for UDP. Current build and test target. |
| Linux | AF_XDP | Planned. |
| macOS | kqueue with `sendmsg` / `recvmsg` | Planned. |
| Windows | Registered I/O with I/O completion ports | Planned. |

### Linux

The `io_uring` backend can use capabilities such as batching, provided buffer rings, registered buffers, SQPOLL, and NAPI busy-poll, depending on kernel and host configuration. The [kernel feature matrix](15-kernel-versions.md) describes version requirements and capability probing. The project plans to measure allocation and copy behavior on individual data paths.

[AF_XDP](../runtime/12b-af-xdp-runtime.md), [userspace TCP](../runtime/12c-userspace-tcp.md), and [kernel TLS integration](../recipes/43-tls-hot-reload.md) have separate designs. Their availability will depend on the backend and host.

### macOS design

The proposed [kqueue backend](../runtime/12e-kqueue.md) uses readiness notifications and socket syscalls to perform I/O. The design reuses userspace buffers. Reads still cross the kernel-to-userspace boundary, and sends use the regular socket path.

### Windows design

The proposed [RIO and IOCP backend](../runtime/12f-rio-iocp.md) uses registered buffers for socket I/O and completion ports for notifications. The design aims for common application-level semantics while making platform-specific capabilities visible.

[Why io_uring is the first backend](14-why-linux.md) explains the choice of `io_uring` for the current backend.
