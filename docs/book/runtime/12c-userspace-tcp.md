## Userspace TCP stack

> **Design preview.** The proposed userspace TCP stack depends on the planned AF_XDP backend.

A userspace TCP/IP stack — the **FreeBSD** network code ported to userspace
— running on top of AF_XDP. `zero-io` integrates it to give you a TCP
stack that bypasses the Linux kernel entirely. It's the last 10× of perf
you can squeeze out of a single box.

### When to use it

`linux-userspace-tcp` is opt-in via Cargo feature, and **experimental**.
Switch to it when :

- **TCP throughput exceeds 40-50 Gbps** on a 100GbE NIC. The kernel TCP
  stack starts being the bottleneck at those rates ; userspace TCP can push
  past it.
- **Connection establishment rate is the bottleneck** (e.g., HTTP server
  saturating with `accept(2)` syscalls). The userspace `accept` is a ring
  read, no syscall.
- **You're already running an AF_XDP cluster** and want TCP semantics
  alongside the QUIC traffic, on the same NIC, without re-entering the
  kernel.

If your TCP load fits comfortably in kernel stack (anything below 10 Gbps
on modern hardware), use `linux-af-xdp` for UDP/QUIC and the standard
io_uring TCP backend for TCP. Don't pay the userspace-TCP tax.

### The architecture

```
              NIC driver (XDP attached)
                       │
              BPF: 5-tuple flow-direct
                       │
        ┌──────────────┼──────────────┐
        │              │              │
   AF_XDP socket   AF_XDP socket   AF_XDP socket
   shard 0         shard 1         shard 2 ...
        │              │              │
   userspace TCP  userspace TCP  userspace TCP
   per-shard      per-shard      per-shard
        │              │              │
   shard.poll() ─ same Io API
```

Each shard owns one userspace TCP instance with its own TCP control blocks,
its own retransmission queue, its own listening sockets. No locking between
shards. The shard's `poll()` drives the userspace timer wheel and TCP state
machines, then drains incoming connections / data into the familiar
`Event::*` variants.

### What stays the same

The public API. `tcp_listen`, `tcp_connect`, `Event::Connected`,
`Event::StreamFrame`, `stream_write`, `stream_shutdown` — identical to the
io_uring TCP backend. Application code switches via Cargo feature ; no
code changes.

### What changes

- **Connection table is per-shard** — same as `XdpDcid`. A connection landed
  on shard 3 stays on shard 3 ; no migration without explicit dispatcher
  coordination (we don't ship that).
- **TCP options behavior** — the userspace stack inherits FreeBSD's TCP
  defaults, which differ subtly from Linux's (TIME_WAIT handling, ACK
  delay, congestion control variants). We ship a small adapter that maps
  `Config` knobs to the userspace stack's equivalents, but parity is not
  byte-for-byte.
- **No `iptables` / `tc` / kernel firewalls** — same as AF_XDP. You're
  outside the kernel network stack. Enforce in BPF or in userspace.
- **Memory** — the userspace stack pre-allocates buffer pools (mbuf-style,
  inherited from FreeBSD's design). Default budget is ~512 MiB per shard.
  Configurable via the TOML.
- **Boot time** — userspace-TCP init is heavier than io_uring. Expect a
  few hundred ms added to startup depending on UMEM size (exact figure
  measured during impl).

### Setup requirements

- **NIC driver** : same as AF_XDP (XDP native mode).
- **Privileges** : `CAP_NET_ADMIN`, `CAP_NET_RAW`, `CAP_SYS_ADMIN` for
  hugepages.
- **Hugepages** : the userspace stack benefits significantly from 2 MiB or
  1 GiB pages. Allocate via `/proc/sys/vm/nr_hugepages` before starting.
- **Linux 5.4+** for AF_XDP ; we still cap at 6.7+ for the rest.

### Cap : 1024 shards (same as XdpDcid)

xsk_map BPF verifier limit applies. The userspace stack adds no further
cap.

### Userspace and kernel TCP coexist on the same shard

Opt-in is **per port**, not per shard. A single shard runs both stacks at
once :

- Opt-in TCP ports (declared in TOML / config) → AF_XDP → userspace TCP
  stack.
- Every other TCP port → XDP_PASS → kernel → io_uring TCP (the default
  backend).

The XDP BPF program inspects the destination port on RX and steers to the
matching XSK socket, or hands the packet to the kernel via XDP_PASS. So one
shard can serve an HFT FIX engine on port 9080 through the userspace stack
while serving HTTPS on port 443 through kernel TCP — same NIC queue, same
poll loop, same `tcp_listen` call. No second cluster, no per-shard
backend choice.

What this *doesn't* allow : a single port served by both stacks at once.
If the userspace stack claims port 9080, kernel sockets bound to 9080
receive nothing — the XDP program steers the traffic to AF_XDP before
the kernel ever sees it. A port goes to one stack or the other.

### What we *don't* support

- **Live migration** — shutting down a shard means dropping all its
  connections. There's no graceful migration to another shard.
  `close_graceful(timeout)` works per-connection within a shard ; whole-
  shard graceful drain requires application-level coordination.
- **Cross-shard TCP state sharing** — each shard owns an independent
  userspace-stack instance with its own connection table. Connections
  don't move between shards.

### Operational pattern

```rust
let cluster = IoCluster::new(ClusterConfig {
    shard_count: 8,
    routing: RoutingStrategy::XdpDcid {
        interface: "eth0".to_string(),
        umem_size: 4 * 1024 * 1024 * 1024,
    },
    userspace_tcp: Some(UserspaceTcpConfig {
        enabled_ports: &[9080, 9443, 8443],   // opt-in → userspace stack
        mbuf_size: 256 * 1024 * 1024,
        congestion: TcpCongestion::Bbr,
    }),
    ..Default::default()
})?;

// Userspace-TCP port (HFT / FIX) — XDP steers to the userspace stack
cluster.tcp_listen("0.0.0.0:9080".parse().unwrap())?;

// Kernel-TCP port (HTTPS / admin) — XDP_PASS to kernel → io_uring
cluster.tcp_listen("0.0.0.0:443".parse().unwrap())?;
```

`tcp_listen` is the same call for both kinds of port. The XDP BPF program
chooses the path based on `enabled_ports`. Loading from TOML uses the
`[userspace_tcp] enabled_ports = [...]` section ; the field above is
the programmatic equivalent.

### Why "experimental"

The design would integrate FreeBSD network code with ZeroIO's pools,
handlers, and slot typestate. It calls for integration stress tests and
workload benchmarks before the API can stabilize.

**See also** : [AF_XDP runtime](12b-af-xdp-runtime.md) for the foundation
this rides on ; [io_uring](12-io-uring.md) for the kernel-TCP path that
serves non-opt-in TCP ports on the same shard ; [TLS hot-reload](../recipes/43-tls-hot-reload.md)
for cert rotation on userspace-stack-fronted services ;
[why QUIC-LB minimal](../philosophy/18-why-quic-lb-minimal.md) for the cluster-routing
model the userspace stack inherits.
