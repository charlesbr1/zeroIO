## Recipe : DNS resolver

> **Design preview.** The proposed built-in resolver would support UDP, TCP fallback, caching, IPv4, and IPv6.

A non-blocking, cache-coherent DNS resolver. Used internally by the HTTP
client for hostname resolution (Happy Eyeballs RFC 8305) ; available
directly when you want explicit control over resolution.

<div class="recipe-views">
<div class="recipe-tabs">
  <button data-view="native" class="active">Native (event-driven)</button>
  <button data-view="async">Async (one-shot)</button>
</div>

<div class="recipe-pane" data-view="native">

Event-driven shape — for embedding the resolver inside the same shard as
your other I/O. No tokio.

```rust
use std::time::Duration;
use zero_io::{Io, Config, Event};

fn main() -> std::io::Result<()> {
    let mut io = Io::new(Config::default())?;
    let resolver = io.dns_resolver()?;

    let lookup_id = resolver.lookup_a("api.example.com")?;
    let srv_id = resolver.lookup_srv("_xmpp-client._tcp.example.com")?;

    loop {
        io.poll(Duration::from_millis(100))?;
        while let Some(ev) = io.next_event() {
            match ev {
                Event::DnsResolved { id, result } if id == lookup_id => {
                    match result {
                        Ok(addrs) => {
                            for addr in addrs { println!("a: {addr}"); }
                        }
                        Err(e) => eprintln!("dns err: {e}"),
                    }
                }
                Event::DnsResolved { id, result } if id == srv_id => {
                    // ...
                }
                _ => {}
            }
        }
    }
}
```

The resolver is owned by the shard ; lookup IDs correlate requests
to `Event::DnsResolved` results. No threads spawned, no tokio
required ; UDP queries go through the same io_uring as everything
else.

</div>

<div class="recipe-pane" data-view="async" hidden>

```rust
use zero_io::dns;

#[tokio::main]
async fn main() -> std::io::Result<()> {
    let ips = dns::resolve("example.com").await?;
    for ip in ips {
        println!("{ip}");
    }

    let v6_only = dns::resolve_v6("example.com").await?;

    let srvs = dns::resolve_srv("_xmpp-client._tcp.example.com").await?;
    for srv in srvs {
        println!("{}:{} priority={} weight={}",
                 srv.target, srv.port, srv.priority, srv.weight);
    }
    Ok(())
}
```

The async helpers wrap a per-thread resolver pool. Cache TTL respected
per-record. `/etc/resolv.conf` watched for changes.

</div>
</div>

### Configuration

```rust
zero_io::DnsConfig::default()
    .servers(&["8.8.8.8:53".parse()?, "1.1.1.1:53".parse()?])  // override resolv.conf
    .timeout(Duration::from_secs(2))
    .cache_size(8192)
    .ipv6_first(true)                                           // prefer AAAA in Happy Eyeballs
    .tcp_fallback(true)                                         // for responses > 512 bytes
```

Defaults : `/etc/resolv.conf` servers, 5-second timeout, 4096-entry
cache, IPv4-first (matches glibc default), TCP fallback enabled.

### Happy Eyeballs (RFC 8305)

The HTTP client uses `dns::resolve_for_dial(hostname)`, which returns
both A and AAAA records and starts both connection attempts in
parallel with a 250 ms IPv4 head start. The first to complete TLS
handshake wins ; the other is canceled.

You don't normally call this directly — it's wired into
`http::Client` and `quic_connect`. But it's available for custom
TCP/UDP clients.

### DoH / DoT (DNS over HTTPS / TLS)

Beyond plain UDP/TCP DNS, `zero-io` supports :

- **DoH** (`https://...`) — over zero-io's HTTP/2 client. Use when
  the network blocks port 53.
- **DoT** (`dot://...:853`) — over the TCP shard with TLS.

Both surfaces are configured the same way as plain DNS, just with
different scheme :

```rust
DnsConfig::default()
    .servers(&["doh://1.1.1.1/dns-query".parse()?])
```

### Caching

The cache is per-shard, shared across resolutions. TTL respected per
record (capped at `DnsConfig.max_ttl`, default 1h). Negative caching
(NXDOMAIN) for a brief window (`DnsConfig.negative_ttl`, default 60s)
to avoid hammering authoritative servers on broken hostnames.

### IPv6

Auto-prefer-IPv6 via the `ipv6_first(true)` config. Match glibc
default with `false` (the install-default).
