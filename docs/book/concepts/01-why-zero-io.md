## Why ZeroIO

ZeroIO targets network services that need control over latency, buffer ownership, and I/O scheduling. A shard owns its connections and buffers on one thread. Preallocated pools allow buffers to be reused across I/O operations.

### Where explicit I/O helps

- **Latency-sensitive message handling.** Market data, telemetry, multiplayer state, and streaming all benefit from controlling how packets are routed and queued.
- **Proxies and gateways.** Batching and careful ownership can reduce copying while relaying traffic. Higher-level proxy examples in this book are design previews.
- **Memory-constrained Linux systems.** A bounded pool can set a clear memory budget and reduce allocator pressure. Pool size and shard count can be tuned to the workload.

### The design trade-off

ZeroIO's [three design goals](04-three-zeros-deep.md) are zero heap allocations, zero locks, and zero unnecessary copies on selected hot paths. The Linux `io_uring` backend can take advantage of registered buffers and batching where the host supports them.

The proposed [`Io` interface](../../design/PLAN-STEP173-ZERO-IO-RENAME-API.md) uses a synchronous `poll()` loop. Events borrow from the current cycle and applications can explicitly transfer ownership when work moves to another thread. The [async integration design](../runtime/12-async-zeroruntime.md) describes how asynchronous workers could use the same transport.

See the [roadmap](../reference/20-roadmap.md) for the current implementation and planned protocol APIs.
