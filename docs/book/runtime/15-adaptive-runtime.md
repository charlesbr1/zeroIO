## Adaptive runtime

> **Design preview.** The crate includes lower-level adaptive pool controls. This chapter describes the planned application-facing controls and runtime policies.

What the runtime adjusts dynamically, what stays static at boot, and
why the line is drawn where it is. The short version : capability
detection and topology probing happen at boot ; sizing of memory
arenas is also locked at boot ; the only true *runtime* adaptation is
io_uring ring resize on kernel 6.13+. Everything else is one-shot,
deterministic, and logged.

### Adaptive at boot — what the runtime probes

Before the first `poll()` returns, the runtime detects :

| What | How | Why static after |
|---|---|---|
| Kernel version + io_uring features | `uname` + per-feature SQE probes | Features either exist or don't ; mid-life kernel upgrade requires restart |
| CPU topology (cores, NUMA nodes) | `/sys/devices/system/cpu/*` (Linux), `sysctl` (macOS), `GetLogicalProcessorInformation` (Windows) | Cores don't appear at runtime |
| NIC capabilities (XDP, GSO/GRO, multi-queue) | `ethtool` queries + driver probes | NIC isn't being swapped under us |
| Memory budget | `/proc/meminfo` total, configurable fraction (default 5%) | Memory could change but resizing pools mid-flight is harder than restart |
| RAM-derived defaults (pool size, channel capacity) | Computed from memory budget | See above |
| Tier 1/2/3 status of the platform | Compile-time + capability probe | Backend choice is compile-time |

Boot logs everything sourced :

```text
zero-io: kernel 6.13.5 — io_uring features 14/16 supported
zero-io:   IORING_OP_FUTEX_WAIT     ok (6.7+)
zero-io:   IORING_REGISTER_RESIZE_RINGS ok (6.13+)
zero-io:   IORING_SETUP_CQE_MIXED   skip (6.18+ required)
zero-io: cpu_topology  = 16 cores, 2 NUMA nodes
zero-io: nic eth0      = mlx5_core, XDP-native, GSO/GRO ok, 8 RX queues
zero-io: memory_budget = 8.0 GiB (RAM × 0.05)
zero-io: pool_slot_count = 4096   (auto, RAM-derived)
zero-io: shard_count   = 8        (auto, num_cpus / 2 for NUMA-local)
```

Each line is one decision. The boot log is the audit trail.

### Adaptive at runtime — what changes after boot

**1. SQ/CQ ring resize via `IORING_REGISTER_RESIZE_RINGS`** (kernel
6.13+) — the only ring you might need to grow. The runtime monitors
the high-water mark of pending SQEs vs the ring depth ; if the ring
is regularly full, it resizes upward (doubling, capped at
`max_ring_depth`). Resize is a single syscall, microseconds, doesn't
drop in-flight SQEs.

```text
zero-io: shard 0 — SQ ring high-water 1024/1024 for 30 s, resizing to 2048
zero-io: shard 0 — SQ ring resized 1024 → 2048 (RESIZE_RINGS)
```

If the kernel is < 6.13, the runtime doesn't shrink ring depth
silently — boot picks a depth based on observed peak in the first few
seconds, then sticks.

**2. SQPOLL idle timeout (passive)** — the kernel's SQPOLL helper
thread itself decides when to sleep based on `sqpoll_idle_ms` (set
once at boot). It wakes immediately on a fresh SQE submission. No
runtime adjustment.

**3. NAPI busy-poll budget (passive)** — same. The kernel decides
when to stop busy-polling based on the configured budget.

**4. Connection table compaction (rare, opt-in)** — if you set
`shard.compact_on_idle(true)`, the shard runs a brief compaction pass
when traffic falls below a threshold. Reorders hot connections to the
start of the table for cache locality.

That's the entire list. There is no auto-grow on the pool. There is
no auto-spawn of new shards. There is no dynamic CPU repinning.

### What's static by design — and why

**Pool slot count.** Set at boot, never grown. Reason : the slot
arena is one contiguous registered buffer ; growing it would require
re-registering with io_uring (drops in-flight SQEs) and re-mapping
the BUF_RING.

**Connection table size.** Set at boot, never grown. Reason : each
connection slot is a fixed-size struct in a contiguous array.

**Shard count.** Set at boot. Reason : adding shards mid-flight
requires re-routing established connections (DCID-based stickiness),
which we don't ship.

**SQPOLL on/off.** Set at boot. Reason : turning SQPOLL on/off
requires re-initialising io_uring with different setup flags.

**NIC backend choice.** Set at boot. Reason : `io_uring` vs `AF_XDP`
is a different kernel mechanism ; switching mid-flight equivalent in
cost to a restart.

### Why no auto-grow on the pool

This is the most-asked "why not". Three reasons :

1. **Predictability beats elasticity.** A service that doubles its
   memory at peak load is the worst pattern for capacity planners.
2. **The cascade IS the design.** Pool exhaustion is a signal that
   propagates back through the protocol layer. See
   [backpressure cascade](16-backpressure-cascade.md).
3. **Auto-growth is a bug source.** Pool pointers cross threads, get
   encoded in CQEs, registered with io_uring. Growing concurrently
   with active SQEs is a recipe for use-after-free.

### Adaptive load-shedding

The runtime ships passive shedding hooks per protocol :

| Protocol | Pressure signal | Default policy |
|---|---|---|
| UDP | `Event::PoolPressure` if pool > 90% | Drop new datagrams ; emit metric |
| QUIC | Same + flow-control window pull | Reject new streams ; emit metric |
| TCP | Same + zero recv window | Don't accept new connections (kernel queue fills) |
| HTTP | Same + per-conn budget | Return 503 on new requests |

Each can be overridden via the protocol's listen config. Default policy
is "drop, observe, emit metric" — you decide whether to escalate.

### Cluster-wide adaptations

`DcidDispatch` (the central-dispatcher routing strategy) optionally
does **load-aware Initial routing** : on a fresh QUIC handshake, the
dispatcher picks the least-loaded shard rather than hashing.

```rust
ClusterConfig::default()
    .routing(RoutingStrategy::DcidDispatch {
        load_aware_initials: true,        // pick least-loaded shard
        load_window_ms: 1000,             // averaging window
    })
```

Off by default ; opt-in when one shard is observably hot under uneven
client populations.

### Capacity probes — cluster boot

Multi-shard clusters pre-warm at boot :

1. Allocate per-shard pools concurrently (NUMA-first-touch).
2. Open the kernel SQ rings, register buffers.
3. Bind sockets across shards via SO_REUSEPORT or the BPF program.
4. Run a short health probe to confirm each shard's alive.
5. Only then accept external traffic.

Boot time scales with shard count : ~10 ms / shard on Linux Tier 1.

**See also** : [configuration](13-configuration.md) for the static
knobs the boot probes feed ; [backpressure cascade](16-backpressure-cascade.md)
for the overload model that justifies "no auto-grow" ; [io_uring](12-io-uring.md)
for the per-feature kernel-version matrix the runtime probes against.
