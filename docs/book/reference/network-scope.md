# Network scope

**English** · [Français](network-scope.fr.md)

ZeroIO is designed around a shared Rust transport engine with native I/O backends for Linux, macOS, and Windows. The tables describe the current crate and the intended protocol surface. The protocol recipes show proposed interfaces and integration patterns. [Architecture](../concepts/05-architecture.md) · [API design](../../design/README.md)

## Available in the crate

| Area | What is available | Reference |
| --- | --- | --- |
| Transport core | Reusable packet and payload buffers, typestate-managed slots, bounded queues, shard ticks, timers, and a common packet backend interface. The application controls the I/O loop and connects it to protocol processing. | [Library exports](../../../src/lib.rs) · [Shard runtime](../../../src/shard/mod.rs) · [Packet backend](../../../src/base/backend.rs) |
| Linux UDP | Low-level `io_uring` backend for IPv4 and IPv6 datagrams, with batched submission and completion. GRO receive grouping, GSO transmit segmentation, and other optional paths depend on kernel capabilities and configuration. | [Backend](../../../src/io/linux_uring/udp.rs) · [Kernel requirements](../platform/15-kernel-versions.md) |
| QUIC | Low-level server-side components for packet routing, connection state, timers, streams, and datagrams, using `quiche`. Raw QUIC sessions use the `c1` ALPN and the crate's application framing. | [QUIC module](../../../src/protocols/quic/mod.rs) |
| WebTransport | Low-level server-side HTTP/3 Extended CONNECT, session framing, streams, and datagrams. The current model uses one WebTransport session per QUIC connection. | [WebTransport module](../../../src/protocols/webtransport/mod.rs) |

## Native backends

| Platform | Backend | Status | Design |
| --- | --- | --- | --- |
| Linux | `io_uring` | Available for UDP | [io_uring runtime](../runtime/12-io-uring.md) |
| Linux | AF_XDP and an optional F-Stack userspace TCP path | Planned | [AF_XDP](../runtime/12b-af-xdp-runtime.md) · [Userspace TCP](../runtime/12c-userspace-tcp.md) |
| macOS | `kqueue` with BSD socket I/O | Planned | [macOS backend](../runtime/12e-kqueue.md) |
| Windows | Registered I/O (RIO) with I/O completion ports (IOCP) | Planned | [Windows backend](../runtime/12f-rio-iocp.md) |

Per-backend capabilities determine which kernel features and socket options the application can use. [Platform support](../platform/13-tiers.md)

## Transport, security, and the web

| Area | Documented scope | Design or recipe |
| --- | --- | --- |
| UDP and multicast | Application-facing datagram endpoints, explicit send buffers, and group joins for any-source and source-specific multicast. | [UDP echo](../recipes/30-udp-echo.md) · [Multicast SSM](../recipes/38-multicast-ssm.md) |
| TCP and Unix-domain sockets (UDS) | Stream endpoints for listening and connecting, event-driven reads, and a stream transmit path. Unix-domain sockets apply the same stream model to local communication. | [Stream transport design](../../design/stream-and-tls.md) · [TCP echo](../recipes/36b-tcp-echo.md) · [TCP proxy](../recipes/36-tcp-proxy.md) |
| QUIC | Application-facing server and client APIs with connections, streams, datagrams, and connection options. | [QUIC server](../recipes/31-quic-server.md) · [QUIC client](../recipes/32-quic-client.md) · [Multi-shard routing](../runtime/11-multi-shard-routing.md) |
| TLS | TLS for stream protocols, client and server STARTTLS, certificate reload, and optional Linux kTLS offload with a userspace TLS path. | [Stream and TLS design](../../design/stream-and-tls.md) · [Certificate rotation](../recipes/43-tls-hot-reload.md) |
| HTTP/1.1, HTTP/2, and HTTP/3 | HTTP/1.1 and HTTP/2 server and client interfaces with body streaming and connection reuse. The HTTP client design includes HTTP/3 discovery through `Alt-Svc`. The current crate exposes HTTP/3 helpers for WebTransport session setup. | [HTTP server](../recipes/33-http-server.md) · [HTTP client](../recipes/34-http-client.md) · [Current HTTP/3 helpers](../../../src/protocols/webtransport/h3.rs) |
| WebTransport | An application-facing server interface, a Rust client, and session APIs for reliable streams and datagrams over HTTP/3. | [WebTransport recipe](../recipes/39-webtransport.md) |
| WebSocket | Client and server for text and binary frames, ping and pong, close handling, and optional per-message compression. The web design covers HTTP/1.1 Upgrade and HTTP/2 Extended CONNECT. | [WebSocket recipe](../recipes/35-websocket.md) |

## Application protocols

The proposed companion crates build on the transport. Their names identify design modules.

| Area | Planned scope | Design or recipe |
| --- | --- | --- |
| REST | `zero-rest` covers routing, typed request extraction, JSON, and middleware on top of HTTP. | [REST recipe](../recipes/44-rest.md) |
| gRPC | `zero-grpc` covers Protobuf service generation over HTTP/2, including unary calls and client, server, and bidirectional streaming. | [gRPC recipe](../recipes/45-grpc.md) |
| MQTT | `zero-mqtt` proposes an MQTT 3.1.1 and 5 client and broker over TCP with topic matching, QoS, and session handling. | [MQTT recipe](../recipes/46-mqtt.md) |
| Redis | `zero-redis` proposes a RESP2 and RESP3 client over TCP with pipelining and publish/subscribe. | [Redis recipe](../recipes/47-redis.md) |
| SMTP | `zero-smtp` covers mail submission and reception over TCP, authentication, STARTTLS, MIME, DKIM, and pipelining. | [SMTP recipe](../recipes/50-smtp.md) |
| FTP and FTPS | `zero-ftp` covers client and server transfers over TCP with separate control and data connections, explicit TLS, passive mode, and EPSV. | [FTP recipe](../recipes/51-ftp.md) |
| FIX and SBE | `zero-fix` covers text FIX sessions, sequencing, resends, and persistence. `zero-sbe` covers binary decoding and UDP multicast feed recovery for market data, with profiles such as CME MDP 3.0 and Eurex T7. | [FIX and SBE recipe](../recipes/52-fix.md) |

## Infrastructure protocols

| Area | Planned scope | Design or recipe |
| --- | --- | --- |
| DNS | Asynchronous hostname resolution over UDP, TCP fallback, caching, IPv4 and IPv6, and optional DNS over TLS or HTTPS in the wider design. | [DNS resolver recipe](../recipes/48-dns-resolver.md) |
| mDNS and DNS-SD | Local service registration, discovery, and resolution over multicast DNS. | [mDNS recipe](../recipes/54-mdns.md) |
| NTP and SNTP | Application-level clock queries over UDP, offset estimates, and periodic synchronization. | [NTP recipe](../recipes/53-ntp.md) |
| SOCKS5 | Authenticated client connections and relay design. The proposed QUIC path uses `UDP ASSOCIATE` where the proxy supports it. | [SOCKS5 recipe](../recipes/55-socks5.md) |

## Integration across protocols

The proposed `Io` facade exposes polling, borrowed events, and explicit send buffers. The cluster design distributes work across shards. The proposed async bridge includes Tokio execution and Tower and Axum integration. Configuration, backpressure, and observability apply across the transport and protocol layers. [API and configuration design](../../design/README.md) · [Multi-shard cluster](../recipes/37-multi-shard-cluster.md) · [Async integration](../runtime/12-async-zeroruntime.md) · [Backpressure](../runtime/16-backpressure-cascade.md) · [Observability](../observability/01-observability.md)

Browse the complete set of chapters, the development priorities, or the API design shown on the project site. [Documentation book](../SUMMARY.md) · [Roadmap](20-roadmap.md) · [ZeroIO website](https://0io.xmit.dev/#/api)
