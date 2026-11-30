## Multi-shard routing

> **Design preview.** This chapter describes proposed multi-shard traffic steering strategies.

Three strategies to map incoming packets to shards. They differ in mechanism,
cap, and operational complexity. Pick by the decision tree at the bottom.

### `ReusePortCbpf` — the default

```
NIC → kernel → SO_REUSEPORT group → BPF program → shard_id → shard's socket
```

Each shard binds the same `(ip, port)` with `SO_REUSEPORT`. We attach a BPF
program (sk_reuseport type) to the group ; for every incoming packet, the
kernel calls our program, which extracts the QUIC ServerID from the
Connection ID (or hashes the 4-tuple for non-QUIC protocols), and returns the
shard index. Each shard reads from its own kernel socket via its own io_uring.

**Pros** : zero userspace dispatch overhead, kernel does the routing in BPF
(20-40 ns per packet), no cross-shard coordination, scales to 16384 shards
(QUIC-LB Plaintext ServerID = 14 bits utiles).

**Cons** : no central rate limiting (each shard is its own admission point),
no DDoS filter (would need to live in BPF, deferred to a future step), no
load-aware Initial routing (kernel hash is uniform but might create hot spots
on tiny clusters).

This is what you want 95% of the time. Defaults exist for a reason.

### `DcidDispatch` — central dispatcher

```
NIC → kernel → SO_REUSEPORT(1 fd) → 1 dispatcher thread → SPSC ring × N → N shards
                                                                   │
                                                            zero-copy pool slot
                                                            handle transfer
```

One dispatcher thread reads all packets from a single shared socket. It walks
the QUIC DCID, looks up the shard, transfers ownership of the pool slot via
an SPSC ring to that shard. Each shard reads from its own ring, no kernel
involvement after the dispatcher.

**Pros** : central admission point (rate limit, DDoS filter, accept/reject
policy live here), load-aware routing (dispatcher can pick least-loaded shard
for QUIC Initials), single chokepoint for ops.

**Cons** : dispatcher is one CPU core, capacity ~25 Mpps before it's the
bottleneck. SPSC rings add ~50 ns per packet over `ReusePortCbpf`. Operational
complexity (dispatcher health, ring saturation metrics, drain protocol on
shutdown).

Use this when : you need centralized admission, or your fleet operations team
wants one place to plug rate limits / metrics / DDoS without per-shard config
management.

### `XdpDcid` — AF_XDP kernel bypass

```
NIC ──XDP-attached BPF program (in driver) ──→ AF_XDP socket per shard
                                                  │
                                          xsk_map[shard_id] = socket fd
```

XDP runs in the NIC driver, before the kernel network stack. Our BPF program
extracts the DCID, looks up the destination shard in `xsk_map`, redirects the
packet straight to that shard's AF_XDP socket. Userspace reads packets from
the AF_XDP UMEM rings.

**Pros** : highest pps achievable on 100GbE NICs (target range tens of
Mpps, to be measured by the bench gate), no skb allocation cost, no
kernel network stack overhead.

**Cons** : capped at 1024 shards (xsk_map BPF verifier limit). Kernel ≥ 5.4
required, but we cap at the same 6.7+ floor for consistency. Requires
`CAP_NET_ADMIN` to load the XDP program. NIC driver must support XDP native
mode (most do, but check). Bypasses kernel features (no iptables, no `ss
-tnp`, no traditional `tcpdump` — needs `xdpdump`). Operationally heavier.

Use this when : you're at the very edge of what the kernel network stack can
do. If your `top -H` shows kernel softirq saturating cores doing skb allocs,
this is the answer.

### Decision tree

```
Need DDoS / rate limit / admission policy at the cluster ingress ?
   YES → DcidDispatch
   NO  → Are you at > 30 Mpps aggregate ?
          YES → XdpDcid (AF_XDP)
          NO  → ReusePortCbpf  (default, simplest)
```

### QUIC Connection ID format (R3.7 minimal)

For both `ReusePortCbpf` and `DcidDispatch`, QUIC packets carry a 16-byte
Connection ID we generate on the server side :

```
byte 0          bytes 1-2          bytes 3-15
┌────────────┬──────────────┬─────────────────────────────────┐
│ reserved=0 │ ServerID BE  │ 13 random bytes                 │
│ (8 bits)   │ (14b utiles) │ (2^104 forgery resistance)      │
└────────────┴──────────────┴─────────────────────────────────┘
```

- **byte 0** : reserved for a future Config Rotation field if needed (deferred
  per [why QUIC-LB minimal](../philosophy/18-why-quic-lb-minimal.md)).
- **bytes 1-2** : ServerID big-endian, 14 bits utiles (2 bits reserved high).
  This is the shard index. Cap = `2^14 = 16384` shards.
- **bytes 3-15** : 13 random bytes from `getrandom`. Per RFC 9000 these
  guarantee CID uniqueness ; their randomness also doubles as anti-forgery
  (an attacker has to guess 104 bits to land on an existing CID).

The format is QUIC-LB draft-20 Plaintext compliant. External LBs (F5,
HAProxy 2.8+, nginx-quic) extract ServerID directly from the wire, no shared
state with the server needed.

### Connection migration

QUIC clients can migrate paths (Wi-Fi → cellular, NAT rebinding). The DCID
stays the same across migration, so our shard mapping stays the same — the
new path's first packet still routes to the same shard. No special handling.

### What's deferred

Per [STEP173 R3.7](../philosophy/18-why-quic-lb-minimal.md) : Config Rotation (hot scaling
without dropped connections), SipHash integrity tag (cryptographic anti-
forgery instead of statistical), DDoS filter BPF (per-IP rate limit at the
sk_reuseport level). All have explicit `byte 0` extension hooks ; v2
backward-compatible. Implemented when real demand emerges, not before.

**See also** : [Single shard vs cluster](10-single-vs-cluster.md)
for when to scale at all ; [why QUIC-LB minimal](../philosophy/18-why-quic-lb-minimal.md)
for the reasoning behind the byte-0-reserved CID format ;
[multi-shard cluster recipe](../recipes/37-multi-shard-cluster.md) for a full 4-shard
QUIC server with NUMA-aware pinning and graceful drain ;
[AF_XDP runtime](12b-af-xdp-runtime.md) for the kernel-bypass routing
strategy.
