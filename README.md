# ZeroIO

**English** · [Français](README.fr.md)

ZeroIO is a Rust network transport library designed for **Linux, macOS, and Windows**. Its architecture separates native packet I/O from buffer ownership, protocol processing, and shard scheduling.

The current crate provides UDP over Linux `io_uring`, reusable buffers, a shard runtime, and low-level server components for QUIC and WebTransport. The native `kqueue` backend for macOS and the RIO / IOCP backend for Windows are planned. [Platform roadmap](docs/book/platform/13-tiers.md)

[Project website](https://0io.xmit.dev/) · [Documentation book](docs/book/SUMMARY.md) · [API and configuration design](docs/design/README.md) · [Roadmap](docs/book/reference/20-roadmap.md)

## Architecture

![ZeroIO architecture showing native I/O backends connected to a shared transport core. Linux io_uring is available. macOS kqueue and Windows RIO / IOCP are planned.](docs/assets/network-architecture.en.svg)

A shard owns its connection state and processes work in synchronous ticks. The application controls the thread, the socket polling and submission loop, and how transport events are passed to its own code. Bounded queues and pools make capacity and backpressure visible at that boundary.

| Layer | Role |
| --- | --- |
| Packet I/O backends | `PacketBackend` defines the common interface for operations and completions. The Linux implementation submits UDP operations in batches and probes kernel capabilities before enabling optional paths. |
| Buffer ownership | Pools reuse packet and payload storage. Rust types distinguish a reserved buffer, a committed send, an in-flight operation, and a borrowed receive. Completion and drop paths return slots to their pools. |
| Shard runtime | `run_tick` drains commands and responses, processes connection work, flushes pending sends, and advances timers. The caller handles polling and wakeups around the tick. |
| Protocol layer | QUIC receive routing, connection state, and stream and datagram helpers build on `quiche`. The WebTransport layer handles HTTP/3 session establishment and framing. |
| Observability | `IoStatsSnapshot` exposes counters for I/O and capacity. Linux PMU helpers support lower-level diagnostics when the host permits access. |

The design targets low allocation, copy, and lock overhead on hot paths. Buffer ownership, queue capacities, and the application boundary are described in the [architecture guide](docs/book/concepts/05-architecture.md), [pool system](docs/book/concepts/06-pool-system.md), and [shard runtime design](docs/book/runtime/10-single-vs-cluster.md).

The proposed `Io` facade exposes a common polling and event model. The async bridge design describes how the synchronous I/O engine could connect to Tokio and Tower. Linux design work also covers AF_XDP and an experimental userspace TCP stack. [Public API proposal](docs/design/PLAN-STEP173-ZERO-IO-RENAME-API.md) · [Async bridge](docs/book/runtime/12-async-zeroruntime.md) · [AF_XDP](docs/book/runtime/12b-af-xdp-runtime.md) · [Userspace TCP](docs/book/runtime/12c-userspace-tcp.md)

## Network scope

![ZeroIO network design scope by family. The currently available components are Linux UDP and low-level QUIC and WebTransport server components.](docs/assets/network-scope.en.svg)

The design gives applications a common model for receiving datagrams, handling streams, and dispatching events across multiple protocol families. Each family has a different implementation status.

| Family | Design scope |
| --- | --- |
| Transport and local IPC | IPv4 and IPv6 sockets, UDP, TCP, Unix-domain sockets, and multicast including source-specific multicast |
| Secure transport and web | QUIC and WebTransport clients and servers, HTTP/1.1, HTTP/2, HTTP/3, WebSocket, TLS, STARTTLS, and certificate reloading |
| Application APIs | REST and gRPC, SMTP with MIME, and FTP with FTPS |
| Messaging and data | MQTT 3.1.1 and 5, Redis RESP2 and RESP3, FIX, and SBE |
| Network services | DNS with DoT and DoH, mDNS and DNS-SD, NTP and SNTP, and SOCKS5 |

Today the Linux UDP backend exposes IPv4 and IPv6 packet I/O, batching, capability probing, and optional UDP GRO and segmentation. The low-level QUIC server implements packet routing and stream and datagram processing. Raw QUIC sessions use the `c1` application profile. The WebTransport server components implement HTTP/3 Extended CONNECT and session framing, with one WebTransport session per QUIC connection.

The network reference links each family to its proposed interfaces and design recipes. [Complete protocol and backend reference](docs/book/reference/network-scope.md) · [Roadmap](docs/book/reference/20-roadmap.md)

## Public interfaces

- [`PacketBackend`](src/base/backend.rs), `RecvPacket`, and `TxPacket` describe packet I/O. [`UringUdpInit` and `UringUdpBound`](src/io/linux_uring/udp.rs) expose the Linux backend.
- [`Slot`](src/base/slot.rs), [`PoolRegionHandle`](src/base/pool_region.rs), and [`PayloadPool`](src/base/pool.rs) provide access to reusable packet and payload storage.
- [`ShardResources`, `ProtocolHandler`, and `run_tick`](src/shard/mod.rs) provide the reusable shard tick and its application-facing hooks.
- [`QuicShardConfig`, `QuicShardState`, `route_rx_packet`, and `route_rx_gro`](src/protocols/quic/mod.rs) are the low-level QUIC entry points. Applications supply the receive loop and connect it to the routing functions. The generic `QuicHandler` receive hook still needs that integration.
- [`IoStatsSnapshot`](src/io/stats.rs) provides a point-in-time view of transport counters.

## Performance

Reusing packet storage reduces allocator work. Batching submissions and completions amortizes per-operation costs. Each shard keeps its own protocol state, while bounded queues carry commands and events across threads. The Linux backend can use registered buffers, provided-buffer rings, and optional scheduling modes such as SQPOLL and NAPI busy-poll when supported by the host. Actual copies, wakeups, latency, and throughput depend on the workload, kernel, and NIC.

The repository includes Criterion benchmarks for packet-slot transitions, batch completion handling, shared reads, rings, and HTTP/3 response headers. The UDP benchmarks use `MockBackend` and measure in-process transport work. The HTTP/3 benchmark times response header handling on prepared streams. For a separate allocation check, `zero_alloc_proof` counts allocations in selected `IoStats` updates and snapshot reads after setup.

```sh
cargo +stable bench --locked --features test-mock --bench bench_udp_rx --bench bench_udp_tx
cargo +stable bench --locked --bench h3_send_response
cargo +stable test --locked --test zero_alloc_proof -- --test-threads=1
```

The [benchmark guide](docs/book/reference/23-benchmarks.md) lists the workloads and explains how to compare results on a consistent host. End-to-end throughput and tail latency need separate measurements with real sockets and representative traffic.

## Build and inspect the API

The current implementation builds and runs on Linux. Use a host with access to `io_uring`, stable Rust and Cargo, a C/C++ toolchain, Clang, CMake, and the libelf development headers. On Ubuntu, the build dependencies are `build-essential clang cmake libelf-dev pkg-config zlib1g-dev`.

```sh
git clone https://github.com/charlesbr1/zeroIO.git
cd zeroIO
cargo +stable build --locked
cargo +stable test --locked --lib -- --test-threads=1
cargo +stable doc --locked --no-deps --open
```

The [transmit diagnostic](examples/tx_zc_diag.rs) shows the life cycle of a packet buffer with the mock backend.

```sh
cargo +stable run --locked --features test-mock --example tx_zc_diag
```

## Documentation

| What you want to find | Where to look |
| --- | --- |
| Design goals, buffer lifetimes, and polling | [Concepts and runtime](docs/book/SUMMARY.md) |
| Low-level APIs and protocol implementations | [Library exports](src/lib.rs), [QUIC module](src/protocols/quic/mod.rs), [WebTransport module](src/protocols/webtransport/mod.rs) |
| Platform status and kernel capabilities | [Platform support](docs/book/platform/13-tiers.md), [kernel requirements](docs/book/platform/15-kernel-versions.md) |
| Network scope and protocol designs | [Protocol and backend reference](docs/book/reference/network-scope.md), [stream sockets and TLS upgrades](docs/design/stream-and-tls.md) |
| Proposed higher-level API and configuration | [Design documents](docs/design/README.md), [project website](https://0io.xmit.dev/) |
| Measurement and validation | [Benchmark guide](docs/book/reference/23-benchmarks.md), [Linux CI](https://github.com/charlesbr1/zeroIO/actions/workflows/ci.yml) |

## License

ZeroIO is available under the [MIT License](LICENSE). Vendored dependencies carry their own license notices.
