## Recipe : multicast (SSM)

> **Design preview.** This example uses the proposed Linux source-specific multicast API. The design reports unsupported platforms through `IoError::NotSupportedOnPlatform`.

Source-Specific Multicast (SSM, RFC 4607) lets you join a multicast group
filtered by source — only packets from a specific sender land on your
socket. Useful for : market data feeds (one publisher, many subscribers),
discovery protocols, cluster heartbeat.

<div class="recipe-views">
<div class="recipe-tabs">
  <button data-view="receiver" class="active">Receiver (subscribe)</button>
  <button data-view="sender">Sender (publish)</button>
</div>

<div class="recipe-pane" data-view="receiver">

```rust
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;
use zero_io::{Io, Config, Event, UdpEndpointConfig};

fn main() -> std::io::Result<()> {
    let mut io = Io::new(Config::default())?;

    let group: IpAddr = "232.1.2.3".parse().unwrap();
    let source: IpAddr = "198.51.100.42".parse().unwrap();
    let bind: SocketAddr = "0.0.0.0:5555".parse().unwrap();

    io.udp_bind_with(
        UdpEndpointConfig::new(bind)
            .multicast_join(group, Some(source))
            .so_rcvbuf(8 * 1024 * 1024)             // 8 MiB recv buffer for bursts
    )?;
    println!("listening for {group} from {source} on udp/5555");

    loop {
        io.poll(Duration::from_millis(100))?;
        while let Some(ev) = io.next_event() {
            if let Event::UdpRecv { from, data, .. } = ev {
                process_multicast_packet(from, data);
            }
        }
    }
}

fn process_multicast_packet(from: SocketAddr, data: &[u8]) {
    // ...
}
```

`multicast_join(group, Some(source))` issues IGMPv3 with source filter
on Linux — the kernel rejects packets from any other sender before
they reach your socket. Multiple `.multicast_join(...)` calls are
additive ; one socket can subscribe to many groups.

</div>

<div class="recipe-pane" data-view="sender" hidden>

```rust
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;
use zero_io::{Io, Config, Event, UdpEndpointConfig};

fn main() -> std::io::Result<()> {
    let mut io = Io::new(Config::default())?;

    let group: SocketAddr = "232.1.2.3:5555".parse().unwrap();
    let bind: SocketAddr  = "0.0.0.0:0".parse().unwrap();

    let endpoint = io.udp_bind_with(
        UdpEndpointConfig::new(bind)
            .multicast_ttl(8)                       // limit to 8 hops
            .multicast_loopback(false)              // don't receive own packets
            .multicast_iface("eth0")                // pick the egress NIC
    )?;
    println!("publishing to {group}");

    let mut tick = 0u64;
    loop {
        io.poll(Duration::from_millis(50))?;
        let payload = format!("tick {tick}");
        let mut buf = io.send_buffer(payload.len())?;
        buf.write(payload.as_bytes());
        io.udp_send(endpoint, group, buf)?;
        tick += 1;
    }
}
```

`multicast_iface` pins the outgoing interface — important on
multi-homed boxes. `multicast_ttl` bounds the TTL (1 = link-local, 8 =
typical intra-DC, 32 = within a region).

</div>
</div>

### Why SSM specifically (vs. ASM / IGMP v2)

- **Filtered at kernel layer** — the kernel rejects packets from other
  sources before they hit your socket. Less userspace work.
- **No PIM rendezvous point** — IGMPv3 SSM joins are direct ; the network
  doesn't need a rendezvous point. Operationally simpler.
- **Range** : 232.0.0.0/8 (IPv4) and ff3x::/32 (IPv6) reserved for SSM.
  Use any address in that range ; coordinate with your network team about
  routing.

### Multiple groups on one socket

```rust
io.udp_bind_with(
    UdpEndpointConfig::new(bind)
        .multicast_join("232.1.2.3".parse().unwrap(), Some(src1))
        .multicast_join("232.1.2.4".parse().unwrap(), Some(src2))
)?;
```

`multicast_join` is additive. The kernel maintains the IGMPv3 state per
group ; userspace just sees `Event::UdpRecv` for any subscribed group.

### Detecting which group / source delivered a packet

`Event::UdpRecv { from, .. }` gives you the source address. To know the
*destination group*, set `IP_PKTINFO` :

```rust
UdpEndpointConfig::new(bind)
    .multicast_join(g1, Some(s1))
    .with_recv_pktinfo(true)
```

The `Event::UdpRecv` then carries `pkt_info: Option<UdpPktInfo { dst_addr,
.. }>`, telling you which destination address (= which group) received the
packet.

### Joining without source filter (ASM, fallback)

```rust
.multicast_join(group, None)        // any-source multicast
```

ASM works but is operationally messier — anyone on the network can send to
the group, you filter at application layer. Avoid for production unless
you control the entire L2/L3 path.

### Buffer sizing

Multicast feeds are bursty by nature (NTP-synchronized publishers send at
exact times, not jittered). Default `SO_RCVBUF` is too small for ≥ 1 Gbps
feeds. Bump it :

```rust
.so_rcvbuf(64 * 1024 * 1024)         // 64 MiB
```

You may need `sysctl -w net.core.rmem_max=67108864` to allow the
application to set 64 MiB. Without it, the kernel caps at `rmem_default`.

### Cross-platform fallback

`multicast_join` returns `IoError::NotSupportedOnPlatform { platform }` on
macOS and Windows. Their multicast APIs are different enough that we don't
ship a parity shim ; if you need multicast on Tier 2 / Tier 3, file a
bug, but the answer is likely "use `socket2` directly there and bridge to
zero-io for the data path."

### Status

`multicast_join` SSM is a Tier 1 feature. Status follows step 174 (UDP
handler) ; the API is part of the UDP endpoint config. The IGMP / MLD
state is managed entirely by the kernel ; we just set the right socket
options.
