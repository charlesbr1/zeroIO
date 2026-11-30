## FAQ

### What can I use today?

The Rust crate exposes packet pools, the shard runtime, a Linux `io_uring` UDP backend, and low-level QUIC and WebTransport server components. The [`Io` facade and recipes](20-roadmap.md) describe a higher-level interface in development.

### Can I use ZeroIO with Tokio?

The [async integration design](../runtime/12-async-zeroruntime.md) describes running a synchronous shard beside Tokio workers. The ergonomic handles and `zero-io-async` bridge discussed there are proposed APIs.

### Why is I/O synchronous by design?

One thread owns each shard's I/O state. It processes events and manages buffer lifetimes explicitly. Applications can place asynchronous business logic on separate workers. The [design rationale](../philosophy/16-why-no-async.md) explains the trade-offs.

### Which platforms are supported?

The architecture targets Linux, macOS, and Windows through native I/O backends. Linux `io_uring` is available today. The [platform roadmap](../platform/13-tiers.md) covers planned `kqueue` support on macOS and RIO / IOCP on Windows.

### Is it production-ready?

ZeroIO is under active development. Higher-level APIs and protocol coverage are evolving. See the [roadmap](20-roadmap.md) and [benchmark methodology](23-benchmarks.md) for the scope and performance work.

### Why the name?

The name refers to three [design goals](../concepts/04-three-zeros-deep.md) on selected I/O hot paths. These are zero heap allocations, zero locks, and zero unnecessary copies. The kernel, network path, and protocol affect which optimizations are available.

### What is the license?

ZeroIO is licensed under the [MIT License](../../../LICENSE). Vendored dependencies retain their own licenses and notices.
