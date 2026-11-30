## 4-layer architecture

ZeroIO uses the same transport concepts for Linux, macOS, and Windows. The architecture puts application-facing events, protocol logic, shard scheduling, and native I/O behind separate interfaces. The current crate ships low-level interfaces, a Linux UDP backend, and server-side components for QUIC and WebTransport. The complete four-layer model includes the proposed application facade and additional backends.

![Design preview of the four architecture layers from the public API through protocol handlers and the shard engine to native I/O backends](../../assets/four-layer-design.svg)

### Layer 1 — Public API

The proposed `Io` facade exposes polling, borrowed `Event<'poll>` values, explicit `SendBuffer` ownership, and configuration. Its design uses operations such as `udp_bind`, `quic_listen`, and `tcp_connect` to create endpoints. Applications handle work through events and send operations. [Proposed public API](../../design/PLAN-STEP173-ZERO-IO-RENAME-API.md)

### Layer 2 — Protocol handlers

The protocol layer turns input packets and stream data into protocol events and output work. `ProtocolHandler` is the extension boundary. The available QUIC and WebTransport server components use the vendored `quiche` library. Applications supply socket polling and wire incoming UDP data to the QUIC routing functions. TCP, WebSocket, and general-purpose HTTP handlers are in design. [Network scope](../reference/network-scope.md)

### Layer 3 — Shard engine

A shard owns connection state, buffers, timers, and bounded queues. The available `ShardResources` and `run_tick` interfaces let an application drive command handling, protocol work, transmit flushing, and timers. The application controls scheduling and how transport events cross thread boundaries. [Shard runtime](../../../src/shard/mod.rs) · [Poll cycle design](09-poll-cycle.md)

### Layer 4 — I/O backends

`PacketBackend` and `ShardBacking` define boundaries for packet operations and shard memory. Native implementations expose capabilities so the transport can select operations supported by the host. Socket polling, submission, and completion mechanisms differ across operating systems.

| Platform | Native I/O | Status |
| --- | --- | --- |
| Linux | `io_uring` | UDP backend available. TCP integration is planned. |
| Linux | AF_XDP | Planned. |
| macOS | `kqueue` and socket I/O | Planned. |
| Windows | RIO and IOCP | Planned. |

The layer boundaries allow a higher-level application to work with events and buffers while a custom integration can assemble packet I/O and protocol handling directly. [Platform support](../platform/13-tiers.md) · [Packet and payload pools](06-pool-system.md)
