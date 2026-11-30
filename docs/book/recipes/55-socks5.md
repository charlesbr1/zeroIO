## Recipe : SOCKS5 proxy

> **Design preview.** The proposed `socks5` feature would support SOCKS5 forwarding and authentication.

The standard layer-4 generic proxy protocol. SOCKS5 lets a client
say "open a TCP connection to host:port via this proxy", with optional
username/password auth. Used by Tor, by corporate egress proxies, by
debugging chains (`mitmproxy --upstream socks5://...`).

<div class="recipe-views">
<div class="recipe-tabs">
  <button data-view="native" class="active">Native zero-io</button>
  <button data-view="client">Client (connect via)</button>
  <button data-view="server">Server (run a SOCKS5)</button>
</div>

<div class="recipe-pane" data-view="native">

A SOCKS5 server folded into an existing `Io` shard (no separate
runtime) :

```rust
use std::time::Duration;
use zero_io::{Io, Config, Event};
use zero_io::socks5::Socks5Listener;

fn main() -> std::io::Result<()> {
    let mut io = Io::new(Config::default())?;
    let listener = io.socks5_listen("127.0.0.1:1080".parse().unwrap())?;

    loop {
        io.poll(Duration::from_millis(100))?;
        while let Some(ev) = io.next_event() {
            match ev {
                Event::Socks5ConnectRequest { peer, target, request_id } => {
                    if target.ip().is_loopback() {
                        io.socks5_accept(request_id)?;     // splice the relay
                    } else {
                        io.socks5_reject(request_id, "rule X")?;
                    }
                }
                _ => {}
            }
        }
    }
}
```

The shard owns the listener, surfaces connect requests as events,
your code applies policy, accepted connections automatically splice
(Linux Tier 1) between the client side and the upstream side.

</div>

<div class="recipe-pane" data-view="client" hidden>

Use a SOCKS5 proxy as the egress for an outbound TCP connection :

```rust
use zero_io_async::net::TcpStream;
use zero_io::socks5::{Socks5Connect, Socks5Auth};

#[tokio::main]
async fn main() -> std::io::Result<()> {
    // Connect through a SOCKS5 proxy
    let mut sock = TcpStream::connect_via_socks5(
        "proxy.example.com:1080",          // SOCKS5 server
        "target.example.com:443",          // ultimate destination
        Socks5Auth::UserPass("alice", "secret"),
    ).await?;

    // sock is now a regular TcpStream — read/write as usual ;
    // the proxy is transparent.
    sock.write_all(b"GET / HTTP/1.1\r\nHost: target.example.com\r\n\r\n").await?;
    Ok(())
}
```

`connect_via_socks5` opens TCP to the proxy, runs the SOCKS5
handshake (auth method negotiation, optional username/password,
CONNECT request), then hands you back a `TcpStream` wrapping the
post-handshake bytes. From your code's perspective, indistinguishable
from a direct TCP connection.

For HTTP / QUIC / WebSocket clients to route through SOCKS5,
`HttpPool::with_socks5_proxy(...)` and `quic_connect_with(...
.socks5(...))`.

</div>

<div class="recipe-pane" data-view="server" hidden>

Run a SOCKS5 server. Useful for : a localhost-only debug proxy
(`mitmproxy` / `Wireshark` chain), an internal corporate egress, an
anonymizing relay (with explicit caveats).

```rust
use zero_io::socks5::server::{Socks5Server, AuthOutcome, ConnectPolicy};

#[tokio::main]
async fn main() -> std::io::Result<()> {
    Socks5Server::builder()
        .listen("127.0.0.1:1080")
        .auth(|user, pass| async move {
            // your auth ; return AuthOutcome::Accept or ::Reject.
            // Or AuthOutcome::Anonymous to allow unauthenticated.
            AuthOutcome::Accept
        })
        .connect_policy(|peer, target| async move {
            // arbitrary policy : block private subnets, allowlists,
            // rate limit per peer, etc.
            if target.ip().is_private() {
                ConnectPolicy::Reject("no internal targets".into())
            } else {
                ConnectPolicy::Allow
            }
        })
        .run().await
}
```

The server forwards bytes between the client and the target via
zero-io's TCP shard, using `splice` on Linux for line-rate
throughput without userspace memory traffic.

`ConnectPolicy` is the policy hook — block private RFC 1918, enforce
allowlists, log every connection, rate-limit. The SOCKS5 wire grammar
is fully handled by the library ; you write business logic.

UDP ASSOCIATE (SOCKS5 UDP relay) is supported but disabled by
default (rare in practice ; opt in with `.allow_udp_associate(true)`).

</div>
</div>

### When SOCKS5

- **Client side** : the most common reason is "I need to route
  outbound through a corporate proxy" or "I want to test Tor / SSH
  -D / a tunnel". Drop in `connect_via_socks5(...)` for any TCP
  destination ; HTTP / QUIC clients have explicit options too.
- **Server side** : embedded debug proxy, internal egress with policy
  enforcement, MitM forensics chain. **Not** an anonymizing public
  relay — running an open SOCKS5 server publicly is asking for
  abuse.

### Pitfalls

- **Open SOCKS5 servers** are abused for spam, scraping, and DDoS
  reflection. Always require auth + IP allowlists. Better :
  bind to `127.0.0.1` only.
- **DNS leaks** — by default `connect_via_socks5("host:443")` resolves
  the hostname locally before sending the IP to the proxy.
  `connect_via_socks5_remote_dns(...)` lets the proxy do the DNS
  (preferred for Tor, anonymizing chains).
- **UDP ASSOCIATE rarely works through firewalls** — not all SOCKS5
  servers/clients implement it, and middleboxes often drop UDP relay
  packets. Stick to TCP CONNECT unless you specifically need UDP.

### What's not in scope

- **HTTP CONNECT proxy** (RFC 7231 §4.3.6) — a different shape ;
  use the [HTTP client](34-http-client.md)'s upstream-proxy config.
- **SOCKS4 / SOCKS4a** — superseded by SOCKS5 since the 90s. We
  don't ship support.
- **Transparent proxy** (`tproxy`) — different mechanism (kernel
  netfilter) ; out of scope.
