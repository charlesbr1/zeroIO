# ZeroIO

**English** · [Français](README.fr.md)

ZeroIO is a Rust network transport library for explicit buffer ownership and shard-based I/O. It gives applications control over how packets are received, queued, processed, and released. The current library provides a UDP backend built on Linux `io_uring`, a shard runtime, and low-level server components for QUIC and WebTransport.

[Project website](https://0io.xmit.dev/) · [Documentation book](docs/book/SUMMARY.md) · [API and configuration design](docs/design/README.md) · [Roadmap](docs/book/reference/20-roadmap.md)

## Architecture

A shard owns its connection state and processes work in synchronous ticks. The application controls the thread, the socket polling and submission loop, and how transport events are passed to its own code. Bounded queues and pools make capacity and backpressure visible at that boundary.

```mermaid
flowchart LR
    udp["UDP socket"] <--> uring["Linux io_uring"]
    uring <--> slots["Packet slots"]
    slots <--> application["Application I/O loop"]
    application <--> shard["Shard and protocol state"]
    shard <--> queues["Bounded command and event queues"]
```

| Layer | Role |
| --- | --- |
| Linux packet I/O | The `io_uring` UDP backend submits socket operations and processes completions in batches. It probes kernel capabilities before enabling optional paths. |
| Buffer ownership | Pools reuse packet and payload storage. Rust types distinguish a reserved buffer, a committed send, an in-flight operation, and a borrowed receive. Completion and drop paths return slots to their pools. |
| Shard runtime | `run_tick` drains commands and responses, processes connection work, flushes pending sends, and advances timers. The caller handles polling and wakeups around the tick. |
| Protocol layer | QUIC receive routing, connection state, and stream and datagram helpers build on `quiche`. The WebTransport layer handles HTTP/3 session establishment and framing. |
| Observability | `IoStatsSnapshot` exposes counters for I/O and capacity. Linux PMU helpers support lower-level diagnostics when the host permits access. |

The design targets low allocation, copy, and lock overhead on hot paths. Buffer ownership, queue capacities, and the application boundary are described in the [architecture guide](docs/book/concepts/05-architecture.md), [pool system](docs/book/concepts/06-pool-system.md), and [shard runtime design](docs/book/runtime/10-single-vs-cluster.md).

## Network scope

| Area | Available in the library | In design |
| --- | --- | --- |
| Platforms | Linux `io_uring` UDP backend | macOS with kqueue, Windows with RIO and IOCP, and an alternative Linux AF_XDP backend |
| Datagram I/O | UDP send and receive batches, capability probing, optional UDP GRO and segmentation paths, and ingress filtering | High-level `udp_bind` API and additional socket modes |
| QUIC | Server-side packet routing, connection state, timers, streams, and datagrams. Raw sessions use the `c1` ALPN and its application framing. | High-level server API, QUIC client, and a reusable application runtime bridge |
| WebTransport | Server-side HTTP/3 Extended CONNECT, session framing, streams, and datagrams. The current model uses one WebTransport session per QUIC connection. | Client API, expanded session support, and full application examples |
| Higher-level protocols | HTTP/3 helpers used for WebTransport session setup | TCP, general-purpose HTTP, WebSocket, DNS, TLS integration, and companion protocol libraries |

The [protocol recipes](docs/book/SUMMARY.md) and [roadmap](docs/book/reference/20-roadmap.md) cover the proposed `Io` facade and the wider protocol design, including REST, gRPC, MQTT, Redis, SMTP, FTP, and FIX. Proposed examples describe the intended API.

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

Use Linux with access to `io_uring`, stable Rust and Cargo, a C/C++ toolchain, Clang, CMake, and the libelf development headers. On Ubuntu, the build dependencies are `build-essential clang cmake libelf-dev pkg-config zlib1g-dev`.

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
| Proposed higher-level API and configuration | [Design documents](docs/design/README.md), [project website](https://0io.xmit.dev/) |
| Measurement and validation | [Benchmark guide](docs/book/reference/23-benchmarks.md), [Linux CI](https://github.com/charlesbr1/zeroIO/actions/workflows/ci.yml) |

## License

ZeroIO is available under the [MIT License](LICENSE). Vendored dependencies carry their own license notices.
