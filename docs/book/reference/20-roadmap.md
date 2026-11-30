## Roadmap

### Available today

- Packet pools and typestate-managed buffer slots, bounded queues, and shared buffer ownership.
- Shard runtime and low-level interfaces for packet I/O and protocol handlers.
- Linux `io_uring` UDP backend with capability probing, batching, registered buffers, and optional kernel features. The available options depend on the host kernel.
- Low-level QUIC and WebTransport server components and an HTTP/3 layer used by WebTransport.

### In design

- The [`Io` facade](../../design/PLAN-STEP173-ZERO-IO-RENAME-API.md) will provide a synchronous `poll()` / `next_event()` interface with borrowed events and explicit buffer ownership.
- The [configuration API](../../design/PLAN-STEP173b-ZERO-IO-CONFIG.md) will provide a consistent way to configure pools, backends, and runtime policies.
- [Multi-shard routing](../runtime/11-multi-shard-routing.md) covers QUIC connection steering and connection ownership. [AF_XDP](../runtime/12b-af-xdp-runtime.md) is a planned Linux backend.
- [macOS and Windows backends](../platform/13-tiers.md), client APIs, and the [async bridge](../runtime/12-async-zeroruntime.md) are planned.
- The proposed protocol surface includes higher-level UDP and server APIs, QUIC and WebTransport clients, TCP, HTTP, WebSocket, DNS, and TLS integration. The [design recipes](../SUMMARY.md) illustrate these APIs and possible companion crates.

Performance validation and broader protocol coverage are ongoing. The [benchmark methodology](23-benchmarks.md) describes the measurements planned for future releases.
