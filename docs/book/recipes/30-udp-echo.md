## Recipe : UDP echo

> **Design preview.** This example uses the proposed UDP facade and async bridge. The crate currently exposes the Linux UDP backend through lower-level interfaces.

Bind to a port, echo every datagram back to its sender. Three surfaces of
the same program, picked by what you're used to.

<div class="recipe-views">
<div class="recipe-tabs">
  <button data-view="native" class="active">Native zero-io</button>
  <button data-view="async">Async (tokio shape)</button>
  <button data-view="sync">Sync (std shape)</button>
</div>

<div class="recipe-pane" data-view="native">

Native zero-io — the smallest poll-loop UDP server, ~12 lines of
substance. Zero alloc on the hot path, zero copy from NIC to handler.

```rust
use std::time::Duration;
use zero_io::{Io, Config, Event};

fn main() -> std::io::Result<()> {
    let mut io = Io::new(Config::default())?;
    io.udp_bind("0.0.0.0:8080".parse().unwrap())?;
    println!("udp echo on 0.0.0.0:8080");

    loop {
        io.poll(Duration::from_millis(100))?;
        while let Some(ev) = io.next_event() {
            if let Event::UdpRecv { endpoint, from, data } = ev {
                let mut buf = io.send_buffer(data.len())?;
                buf.write(data);
                io.udp_send(endpoint, from, buf)?;
            }
        }
    }
}
```

What's happening :
- `Config::default()` allocates a 1024-slot pool of 1500 B each.
- `udp_bind` opens the socket and arms the first `recvmsg` SQE.
- `poll(100ms)` blocks up to 100 ms in `io_uring_enter`, drains
  completions on return.
- `Event::UdpRecv { data, .. }` is a slice into the pool slot the
  kernel filled (zero copy from NIC).
- `send_buffer(n)` checks out a fresh slot from the same pool ;
  `buf.write` copies bytes into it (one memcpy on TX, structurally
  required).
- `udp_send` queues the `sendmsg` SQE. Slot returns to the pool when
  the CQE arrives on the next `poll()`.

</div>

<div class="recipe-pane" data-view="async" hidden>

Drop-in shape compatible with `tokio::net::UdpSocket`. One task drives
the echo ; UDP is connectionless so no per-peer fan-out needed.

```rust
use zero_io_async::net::UdpSocket;

#[tokio::main]
async fn main() -> std::io::Result<()> {
    let sock = UdpSocket::bind("0.0.0.0:8080").await?;
    println!("udp echo on 0.0.0.0:8080");

    let mut buf = vec![0u8; 1500];
    loop {
        let (n, peer) = sock.recv_from(&mut buf).await?;
        sock.send_to(&buf[..n], peer).await?;
    }
}
```

`zero_io_async::net::UdpSocket` is API-compatible with
`tokio::net::UdpSocket`. Underneath, the shard runs the same poll-loop +
io_uring path the native view uses ; the async wrapper bridges via
`IoHandle`.

</div>

<div class="recipe-pane" data-view="sync" hidden>

Drop-in shape compatible with `std::net::UdpSocket`. Single thread,
blocking `recv_from` / `send_to`. Right path for small fleets, admin
endpoints, or when `std`-shape wins ergonomically.

```rust
use zero_io::sync::UdpSocket;

fn main() -> std::io::Result<()> {
    let sock = UdpSocket::bind("0.0.0.0:8080")?;
    println!("udp echo on 0.0.0.0:8080");

    let mut buf = [0u8; 1500];
    loop {
        let (n, peer) = sock.recv_from(&mut buf)?;
        sock.send_to(&buf[..n], peer)?;
    }
}
```

`zero_io::sync::UdpSocket` mirrors `std::net::UdpSocket` — same method
names, same blocking semantics. The implementation is a thin sync
wrapper around the zero-io shard ; `recv_from` blocks until the
underlying poll loop delivers a datagram.

</div>
</div>

### Performance — comparing the three surfaces

| Surface | Allocs / pkt hot path | Latency overhead vs native | Concurrency |
|---|---|---|---|
| Native | **0** on steady state | reference | single-threaded shard |
| Async | a few (tokio future state machine) | +200-400 ns / I/O op | single tokio task, multiplexed |
| Sync | a few (per blocking call) | +500-1000 ns / I/O op | one OS thread |

For 1 M+ pps you target the native view ; for a few thousand pps
either wrapper is fine.

### Tuning for high pps (any surface)

The native view exposes the most knobs directly :

```rust
let cfg = Config::default()
    .pool_slot_count(8192)                       // headroom for in-flight
    .with_uring(|u| u.sqpoll(true))               // no syscall on TX hot path
    .udp_endpoint(|e| e.gso(true).gro(true));     // GSO/GRO segmentation offload
let mut io = Io::new(cfg)?;
io.udp_bind("0.0.0.0:8080".parse().unwrap())?;
```

GSO / GRO bundles segments at the NIC layer ; one syscall covers many
packets. SQPOLL eliminates the `enter` syscall on the TX hot path.
With both, TX is literally userspace writes to a shared ring.

The async / sync wrappers expose the same knobs via `bind_with(cfg)`
variants.

### Multicast variant (any surface)

Linux-only (SSM via `IP_ADD_SOURCE_MEMBERSHIP`).

```rust
// async
let sock = UdpSocket::bind_with(
    UdpEndpointConfig::new("0.0.0.0:8080".parse().unwrap())
        .multicast_join("239.1.2.3".parse().unwrap(), Some(src_addr))
).await?;

// native
io.udp_bind_with(
    UdpEndpointConfig::new("0.0.0.0:8080".parse().unwrap())
        .multicast_join("239.1.2.3".parse().unwrap(), Some(src_addr))
)?;
```

On Tier 2 / Tier 3 returns `IoError::NotSupportedOnPlatform { platform }`.
See the [multicast SSM recipe](38-multicast-ssm.md) for the full SSM /
ASM / IP_PKTINFO surface.

### What doesn't work in the native view (and why)

```rust
let mut events = Vec::new();
while let Some(ev) = io.next_event() {
    events.push(ev);                    // ❌ won't compile
}
io.poll(Duration::from_millis(100))?;    // would invalidate stored events
```

Events borrow `&mut Io` ; storing them across `poll()` is a compile
error. See [Event lifetimes](../concepts/08-event-lifetimes.md) for the detach
patterns.

### When to pick which

- **Async** : tokio app, drop-in import, ~10 lines change.
- **Sync** : admin-port DNS resolver, IoT broadcast listener, dev
  tool, learning Rust networking. `std`-shape exactly.
- **Native** : > 1 M pps, sub-µs jitter, mixing UDP with QUIC / TCP /
  HTTP in one poll loop, embedded boards where every alloc costs.
