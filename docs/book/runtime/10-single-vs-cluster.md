## Single shard vs cluster

> **Design preview.** This chapter describes the proposed `Io` and `IoCluster` interfaces.

The default is `Io` — one shard, one thread. You upgrade to `IoCluster` when
one core saturates. Here's how you know, and how you switch.

### When to stay single

- **Throughput is below 1 Mpps** — single-threaded shards routinely handle
  1-2 Mpps on modern x86 with io_uring. Don't multi-shard for fun.
- **Latency p99 matters more than aggregate throughput** — cross-shard
  coordination (relay rings for `DcidDispatch`) adds nanoseconds. A single
  shard has none.
- **Your workload has shared state** — a single shard means everything is in
  one address space, no locks needed. Multi-shard pushes you toward per-shard
  partitioning.

The single-shard ceiling is the bottleneck of your application code, not the
library. Profile first.

### When to cluster

- **One core sits at 100% in `poll()`** and the kernel says it's not waiting on
  I/O. You're CPU-bound, not network-bound. Spread across cores.
- **You serve > 64k connections** and connection state alone fills L1/L2. Per-
  shard partitioning means each shard's connection table fits in cache.
- **You need NUMA-locality** for a > 1-socket box. One shard per NUMA node,
  each pinned, each with its own pool.

### How `IoCluster` works

```rust
let cluster = IoCluster::new(ClusterConfig {
    shard_count: 4,                                  // power of 2, see cap table
    routing: RoutingStrategy::ReusePortCbpf,         // default
    ..Default::default()
})?;
cluster.quic_listen("0.0.0.0:4433".parse().unwrap(), &cert, &key)?;

let handles: Vec<_> = cluster.into_shards()
    .map(|mut shard| std::thread::spawn(move || {
        loop {
            shard.poll(Duration::from_millis(100)).unwrap();
            while let Some(ev) = shard.next_event() {
                handle(ev);
            }
        }
    })).collect();
for h in handles { h.join().unwrap(); }
```

`IoCluster::new(config)` allocates `shard_count` shards, each with its own
io_uring, pool, connection table. `cluster.quic_listen(...)` opens a socket
*per shard* using `SO_REUSEPORT` + a kernel-side BPF program that picks which
shard receives each packet (more on routing in
[multi-shard routing](11-multi-shard-routing.md)).

`cluster.into_shards()` consumes the cluster and gives you an iterator of
`ShardIo` — same API as `Io`, just one per thread.

### What stays the same

- **The poll loop body** — `poll()`, `next_event()`, event handling.
- **The `Event<'poll>` rules** — borrow ends at next `poll()` *of that shard*.
- **The pool API** — each shard has its own pool, brand-isolated from the
  others.

### What changes

- **No shared mutable state** — if you want shared cache or coordination
  between shards, you wire it up explicitly (`Arc<RwLock<_>>` for cold paths,
  per-shard partitioning for hot paths, MPSC channels for cross-shard work).
- **Connection affinity** — once a connection lands on shard 3, it stays on
  shard 3. Migration would require dispatcher coordination ; the default
  routing strategy doesn't do it.
- **Application code is the same** — handlers don't know they're in a cluster.
  The shard's `poll()` loop drives them ; nothing observable from inside the
  handler differs.

### Cap shards per protocol × backend

The table from [the API reference](../../design/PLAN-STEP173-ZERO-IO-RENAME-API.md), here for completeness :

| Protocol / backend | Cap shards | Constraint |
|---|---|---|
| QUIC (ReusePortCbpf eBPF / DcidDispatch) | 16384 | ServerID 14b in QUIC-LB Plaintext |
| QUIC (XdpDcid AF_XDP) | 1024 | xsk_map BPF verifier |
| UDP only (no QUIC in cluster) | 65536 | SO_REUSEPORT kernel limit |
| TCP kernel (io_uring + SO_REUSEPORT) | 65536 | SO_REUSEPORT kernel limit |
| TCP userspace (AF_XDP, FreeBSD-ported) | 1024 | xsk_map BPF verifier |

Past the cap, you go multi-process + L4 LB upstream (HAProxy, Envoy in TCP/UDP
mode). That's the "we're not trying to be infinite" honest answer.

**See also** : [multi-shard routing](11-multi-shard-routing.md) for the
three strategies (ReusePortCbpf / DcidDispatch / XdpDcid) in detail,
[multi-shard cluster recipe](../recipes/37-multi-shard-cluster.md) for a working
4-shard QUIC server with graceful drain.
