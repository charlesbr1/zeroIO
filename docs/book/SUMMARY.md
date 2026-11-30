# ZeroIO documentation book

ZeroIO is a network transport library designed for Linux, macOS, and Windows. A common I/O interface connects native backends to the transport engine. The current crate includes packet pools, a shard runtime, a Linux `io_uring` UDP backend, and low-level QUIC and WebTransport server components. The macOS and Windows backends are planned. [Platform roadmap](platform/13-tiers.md)

The examples and recipes that use `Io` describe the proposed higher-level API. See the [roadmap](reference/20-roadmap.md) for implementation status and the [repository README](../../README.md) for build instructions.

## Concepts — Basics

- [Why zero-io](concepts/01-why-zero-io.md)
- [Mental model](concepts/02-mental-model.md)
- [5-minute tour](concepts/03-tour-5-min.md)

## Concepts — Engine

- [4-layer architecture](concepts/05-architecture.md)
- [The poll cycle](concepts/09-poll-cycle.md)
- [Event lifetimes](concepts/08-event-lifetimes.md)

## Concepts — Data path

- [Pool system](concepts/06-pool-system.md)
- [Zero-copy](concepts/07-zero-copy.md)
- [The Three Zeros](concepts/04-three-zeros-deep.md)

## Runtime — Scaling

- [Single shard vs cluster](runtime/10-single-vs-cluster.md)
- [Multi-shard routing](runtime/11-multi-shard-routing.md)

## Runtime — Async bridge

- [Async integration](runtime/12-async-zeroruntime.md)
- [Cross-thread channels](runtime/12d-channels.md)

## Runtime — Backends

- [io_uring](runtime/12-io-uring.md)
- [AF_XDP runtime](runtime/12b-af-xdp-runtime.md)
- [Userspace TCP stack](runtime/12c-userspace-tcp.md)
- [kqueue](runtime/12e-kqueue.md)
- [RIO + IOCP](runtime/12f-rio-iocp.md)

## Runtime — Tuning

- [Configuration](runtime/13-configuration.md)
- [Wait strategies](runtime/14-wait-strategies.md)
- [Adaptive runtime](runtime/15-adaptive-runtime.md)
- [Backpressure cascade](runtime/16-backpressure-cascade.md)

## Observability

- [Observability](observability/01-observability.md)
- [Profiling](observability/02-profiling.md)

## Platform

- [Platform support](platform/13-tiers.md)
- [Why io_uring is the first backend](platform/14-why-linux.md)
- [Kernel requirements](platform/15-kernel-versions.md)

## Philosophy

- [Why no async](philosophy/16-why-no-async.md)
- [Why typestate](philosophy/17-why-typestate.md)
- [Why QUIC-LB minimal](philosophy/18-why-quic-lb-minimal.md)
- [If complicated, wrong](philosophy/19-if-complicated-wrong.md)

## Design recipes — Basics

- [UDP echo](recipes/30-udp-echo.md)
- [TCP echo](recipes/36b-tcp-echo.md)

## Design recipes — Web

- [QUIC server](recipes/31-quic-server.md)
- [QUIC client](recipes/32-quic-client.md)
- [HTTP server](recipes/33-http-server.md)
- [HTTP client](recipes/34-http-client.md)
- [WebSocket](recipes/35-websocket.md)
- [REST](recipes/44-rest.md)

## Design recipes — Common services

- [DNS resolver](recipes/48-dns-resolver.md)
- [Redis](recipes/47-redis.md)
- [MQTT](recipes/46-mqtt.md)

## Design recipes — Production & scaling

- [TLS hot-reload](recipes/43-tls-hot-reload.md)
- [Multi-shard cluster](recipes/37-multi-shard-cluster.md)
- [TCP proxy with splice](recipes/36-tcp-proxy.md)

## Design recipes — Advanced protocols

- [WebTransport](recipes/39-webtransport.md)
- [gRPC](recipes/45-grpc.md)
- [Multicast SSM](recipes/38-multicast-ssm.md)

## Design recipes — Specialized

- [SMTP](recipes/50-smtp.md)
- [FTP](recipes/51-ftp.md)
- [FIX text + SBE](recipes/52-fix.md)
- [NTP client](recipes/53-ntp.md)
- [mDNS / DNS-SD](recipes/54-mdns.md)
- [SOCKS5 proxy](recipes/55-socks5.md)

## Migration

- [From tokio](migration/40-from-tokio.md)
- [From mio](migration/41-from-mio.md)
- [From quinn](migration/42-from-quinn.md)

## Reference

- [Protocol and backend reference](reference/network-scope.md)
- [Référence réseau](reference/network-scope.fr.md)
- [Roadmap](reference/20-roadmap.md)
- [FAQ](reference/21-faq.md)
- [Resources](reference/22-resources.md)
- [Benchmarks methodology](reference/23-benchmarks.md)
- [Glossary](reference/24-glossary.md)
