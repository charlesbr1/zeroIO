## AF_XDP runtime

> **Design preview.** AF_XDP is a planned Linux backend. This page describes the intended packet path and coexistence with `io_uring`.

`AF_XDP` is a kernel mechanism that bypasses the network stack entirely. The
NIC writes packets directly into userspace-shared memory (UMEM rings),
filtered by an XDP-attached BPF program in the driver. No `skb` allocation,
no kernel network stack overhead. On Linux, it's the highest-pps path
available without bypassing the kernel altogether (which is what the
userspace TCP stack does — see [userspace TCP stack](12c-userspace-tcp.md)).

### When to use it

`linux-af-xdp` is opt-in via Cargo feature. Switch to it when :

- **Aggregate pps > 30 Mpps**. The kernel network stack starts saturating
  cores doing skb allocation and softirq work. AF_XDP skips that.
- **Sub-microsecond latency floor matters**. NAPI busy-poll on AF_XDP gets
  you tighter floors than even io_uring with multishot recv.
- **You're CPU-bound in softirq** per `top -H`. That's the signal.

If your bottleneck is userspace logic (parsing, business code, syscalls in
your handler), AF_XDP doesn't help — switch the protocol or batch better.

### The shape of the runtime

```
              NIC driver (XDP attached)
                       │
              BPF: extract DCID, lookup xsk_map[shard_id]
                       │
        ┌──────────────┼──────────────┐
        │              │              │
   AF_XDP socket   AF_XDP socket   AF_XDP socket
   shard 0         shard 1         shard 2 ...
        │              │              │
   UMEM RX ring   UMEM RX ring   UMEM RX ring
        │              │              │
   shard.poll() ←─ same Io API as io_uring
```

The shard's `poll()` reads completions from the AF_XDP UMEM rings instead of
io_uring CQEs. The rest of the API (`Event<'poll>`, `SendBuffer`, handlers)
is identical. You don't write AF_XDP-specific code in your handler.

### Cap : 1024 shards

The xsk_map BPF verifier limits the map size, capping the cluster at 1024
shards in `XdpDcid` mode. For most workloads that's far more than enough
(1024 cores × ~50 kpps each = 50 Mpps before saturation) ; if you genuinely
need more, you cluster machines and L4-LB upstream.

### Setup requirements

- **NIC driver** must support XDP **native** mode (not the generic fallback,
  which loses most of the perf benefit). Most modern Intel, Mellanox /
  NVIDIA, Broadcom drivers do. Run `ethtool -i <iface>` to find the driver,
  then check the kernel docs for XDP support.
- **Privileges** : `CAP_NET_ADMIN` to load the XDP program. Either run with
  `sudo` once at startup to load and pin the program, or `setcap
  cap_net_admin+ep ./your-binary`.
- **Kernel** : 5.4+ for AF_XDP, but we cap at the same 6.7+ floor as the
  rest of the library for consistency.
- **Hugepages** (recommended) : the UMEM benefits from huge pages for the
  TLB pressure ; we'll set them up automatically if `vm.nr_hugepages` is
  configured.

### What you give up

XDP runs *before* the kernel network stack. Tools that hook into the stack
don't see AF_XDP traffic :

- `iptables` / `nftables` — no firewall rules apply. You enforce in your
  BPF program if needed.
- `tcpdump` — won't see the traffic. Use `xdpdump` instead.
- `ss -tnp` — won't list AF_XDP sockets. Custom telemetry from the runtime.
- `/proc/net/*` counters — bypass them. Your application's metrics are
  the source of truth.

This is why `XdpDcid` is opt-in. The default `ReusePortCbpf` keeps you
inside the kernel stack where standard ops tooling works.

### Operational pattern

```rust
let cluster = IoCluster::new(ClusterConfig {
    shard_count: 16,
    routing: RoutingStrategy::XdpDcid {
        interface: "eth0".to_string(),
        umem_size: 2 * 1024 * 1024 * 1024,   // 2 GiB shared memory
    },
    ..Default::default()
})?;
```

Boot logs the BPF program load, the xsk_map setup, and the per-shard UMEM
mmap. If anything fails (missing capability, driver doesn't support XDP
native, UMEM mmap fails), `IoError::AfXdpSetup { reason }` with an actionable
message.

### Co-existence with io_uring (unified poll)

**Every AF_XDP shard also has an io_uring**. They run in the same
`poll()` loop, not in alternation. AF_XDP carries the bulk packet
data path (20-50 Mpps target) ; io_uring carries the control plane —
netlink (interface state, ARP/ND), timers, eventfds, signals, and any
non-AF_XDP file descriptors the shard needs to wait on.

How they're stitched together :

- The AF_XDP socket fd is registered into io_uring via
  `IORING_OP_POLL_ADD`. The shard's `io_uring_enter` returns a CQE
  whenever the AF_XDP RX ring has packets to drain.
- The shard's `poll()` cycle, on return, drains the AF_XDP UMEM RX
  ring directly (not via CQE — UMEM rings are read in userspace),
  routes packets to handlers, then loops back into io_uring waiting.
- Netlink subscriptions live on **shard 0** via
  `IORING_OP_RECVMSG_MULTI`, parsed once, dispatched to other shards
  via an MPSC queue (~20 ns hop). One netlink socket for the whole
  cluster, zero extra threads.

The "io_uring coexistence via poll unifie" line in plan 174b is the
canonical statement : **the shard always runs io_uring**, even when its
data path is AF_XDP. They're complementary, not alternatives.

### What's truly exclusive

The **packet data path** is exclusive per cluster :

- `RoutingStrategy::ReusePortCbpf` or `DcidDispatch` : kernel network
  stack via io_uring (UDP/QUIC/TCP all flow through the same path).
- `RoutingStrategy::XdpDcid` : AF_XDP UMEM. Bypasses kernel stack
  entirely for packets matching the XDP program ; non-matching packets
  fall back to the kernel and io_uring picks them up if you're also
  listening there.

You can run TWO `IoCluster` instances on the same machine — one
`XdpDcid` for the hot UDP/QUIC, one `ReusePortCbpf` for control-plane
TCP — they share the host but are otherwise independent. You can also
have AF_XDP listen on a specific NIC + queues while leaving the rest
of the box's networking on the kernel stack via io_uring.

What we don't ship is a *runtime fallback* where a single packet
endpoint dynamically chooses AF_XDP or io_uring per packet — that
would mean the BPF program is sometimes loaded, sometimes not,
introducing nondeterminism in the data path. Choose one per
`IoCluster` ; coexist them at the host level if you need both.

### Status

The proposed XDP BPF program extracts the destination connection ID and
indexes `xsk_map[shard_id]`. The planned parity test would feed the same
packets through the XDP and `sk_reuseport` paths and check that each packet
reaches the same shard.

**See also** : [io_uring](12-io-uring.md) for the default Linux backend
that AF_XDP coexists with on every shard ; [Userspace TCP stack](12c-userspace-tcp.md)
for the userspace TCP path that rides on AF_XDP ; [Multi-shard routing](11-multi-shard-routing.md)
for the `XdpDcid` strategy that uses AF_XDP for packet steering ;
[kernel requirements](../platform/15-kernel-versions.md) for AF_XDP and XDP feature
floors per kernel version.
