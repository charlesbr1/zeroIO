## Recipe : mDNS / DNS-SD

> **Design preview.** The proposed `mdns` feature would implement multicast DNS and DNS-based service discovery.

Multicast DNS is what Apple Bonjour, Avahi, and the IoT discovery
protocols use to find services on a local network without a central
DNS server. "What's on this LAN that speaks `_chartingview._tcp` ?"

<div class="recipe-views">
<div class="recipe-tabs">
  <button data-view="native" class="active">Native (poll loop)</button>
  <button data-view="browse">Browse (find services)</button>
  <button data-view="announce">Announce (publish a service)</button>
</div>

<div class="recipe-pane" data-view="native">

The mDNS shard (browse + announce in one) folded into your existing
`Io` :

```rust
use std::time::Duration;
use zero_io::{Io, Config, Event};
use zero_io::mdns::{MdnsShard, ServiceInfo};

fn main() -> std::io::Result<()> {
    let mut io = Io::new(Config::default())?;
    let mdns = io.mdns_shard()?;

    mdns.announce(ServiceInfo::new("_chartingview._tcp.local")
        .name("server-1")
        .port(8080))?;

    let browse_id = mdns.browse("_printer._tcp.local")?;

    loop {
        io.poll(Duration::from_millis(500))?;
        while let Some(ev) = io.next_event() {
            match ev {
                Event::MdnsServiceFound { id, name, addrs, port, txt } if id == browse_id => {
                    println!("found {name} at {addrs:?}:{port}");
                }
                Event::MdnsServiceLost { id, name } if id == browse_id => {
                    println!("lost {name}");
                }
                _ => {}
            }
        }
    }
}
```

The shard owns one UDP socket bound to the multicast address, joins
the group, drives both browse and announce concurrently.

</div>

<div class="recipe-pane" data-view="browse" hidden>

```rust
use zero_io::mdns::{Browser, ServiceEvent};

#[tokio::main]
async fn main() -> std::io::Result<()> {
    let mut browser = Browser::new("_chartingview._tcp.local").start().await?;

    while let Some(event) = browser.next().await {
        match event {
            ServiceEvent::Found { name, addrs, port, txt } => {
                println!("found '{name}' at {addrs:?}:{port}");
                println!("  TXT records : {txt:?}");
            }
            ServiceEvent::Lost { name } => {
                println!("lost '{name}'");
            }
        }
    }
    Ok(())
}
```

`Browser` joins the mDNS multicast group, sends the initial PTR
query, listens for responses. Found / Lost events delivered as
services come and go on the LAN.

</div>

<div class="recipe-pane" data-view="announce" hidden>

```rust
use zero_io::mdns::{Announcer, ServiceInfo};

#[tokio::main]
async fn main() -> std::io::Result<()> {
    let info = ServiceInfo::new("_chartingview._tcp.local")
        .name("alice's chart server")
        .port(8080)
        .txt("version", "1.4")
        .txt("api", "rest+ws");

    let mut announcer = Announcer::new(info).start().await?;
    tokio::signal::ctrl_c().await?;
    announcer.stop().await?;
    Ok(())
}
```

The announcer joins the multicast group, sends the initial
unsolicited announcement (3 packets at 1, 2, 4 second intervals per
RFC 6762), then responds to incoming PTR / SRV / TXT queries.

</div>
</div>

### Service-type naming

DNS-SD service types follow `_service._proto.local` format :

- `_http._tcp.local` — HTTP servers
- `_https._tcp.local` — HTTPS
- `_ssh._tcp.local` — SSH
- `_ipp._tcp.local` — Internet Printing
- `_zero-io-app._tcp.local` — your custom app

Pick a unique service type for your app. Apple maintains a [registry](https://www.iana.org/assignments/service-names-port-numbers/) ;
register if you ship a public protocol.

### When mDNS, when something else

- **mDNS** : zero-config local discovery on a LAN. Works without a
  DNS server, without DHCP options, without manual config. Right
  for IoT devices, dev tools, peer-to-peer apps.
- **DNS-SD over unicast** (RFC 6763 unicast) : the same query
  shape against a normal DNS server. Use when you can configure a
  DNS server (corporate AD, internal DNS).
- **Service discovery in cloud** (Consul, etcd, k8s services) :
  different problem space — multi-host, authenticated, persistent.
  mDNS is link-local only.

### Pitfalls

- **Network stack interference** : modern Linux distros run
  `systemd-resolved` or `avahi-daemon` which already binds the
  mDNS port (5353). Two processes can both join the multicast
  group on Linux (SO_REUSEADDR + SO_REUSEPORT), but cooperation
  matters. If you're embedded and own the box, disable the daemon ;
  if you're sharing, use the daemon's API (D-Bus for Avahi).
- **Wireless link** : mDNS multicast on Wi-Fi is famously flaky
  (multicast packets get rate-limited, sometimes dropped silently).
  Some clients fall back to SSDP / unicast probes.
- **Subnet boundary** : mDNS is link-local. It doesn't traverse
  routers. For cross-subnet, you need an mDNS reflector
  (`avahi-daemon` with `enable-reflector=yes`) or a dedicated
  service-discovery tier.
