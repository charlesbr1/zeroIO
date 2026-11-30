## 5-minute tour

> **Design preview.** This example uses the proposed `Io` facade.

The shortest useful program. UDP echo server, single shard, default config.
This is the canonical "is the API as small as it claims" test.

```rust
use std::time::Duration;
use zero_io::{Io, Config, Event};

fn main() -> std::io::Result<()> {
    let mut io = Io::new(Config::default())?;
    io.udp_bind("0.0.0.0:8080".parse().unwrap())?;

    loop {
        io.poll(Duration::from_millis(100))?;
        while let Some(ev) = io.next_event() {
            if let Event::UdpRecv { endpoint, from, data } = ev {
                let mut buf = io.send_buffer(data.len())?;   // checkout pool slot
                buf.write(data);                              // 0 copy : write into slot
                io.udp_send(endpoint, from, buf)?;            // ship it
            }
        }
    }
}
```

What's happening, beat by beat :

1. **`Io::new(Config::default())`** allocates one io_uring, one payload pool,
   one connection table. All sized from `Config` ; defaults are sane for ~1k
   connections.

2. **`udp_bind(addr)`** opens a socket, registers the fd with the ring, arms the
   first `recvmsg`. Returns an `EndpointId` you'd keep around if you bind
   several.

3. **`poll(100 ms)`** submits any pending SQEs, blocks up to 100 ms in
   `io_uring_enter`, drains the completion queue. On return, `next_event()`
   yields whatever the kernel delivered.

4. **`Event::UdpRecv { data, .. }`** is a slice into a pool slot. Valid until
   the next `poll()`. We don't need it longer here, so we just read it inline.

5. **`send_buffer(n)`** checks out a writable slot of at least `n` bytes from
   the same pool. Zero alloc. `buf.write(data)` is a `copy_from_slice` — that
   one copy, kernel→pool→kernel, is the only memcpy on the data path.

6. **`udp_send(...)`** queues an SQE pointing at the slot. The slot is held by
   the kernel until the send completes ; the next `poll()` will see the
   completion CQE and free it.

That's the whole I/O surface for UDP. QUIC, TCP, HTTP, WebSocket follow the
same shape : `*_listen` / `*_connect`, `Event::*` variants, `*_send` /
`stream_write` / `respond` for output.

For working code in every protocol, see the recipes : start with
[UDP echo](../recipes/30-udp-echo.md) (this same shape, three views) and
[TCP echo](../recipes/36b-tcp-echo.md) ; the rest of the catalog covers QUIC, HTTP,
WebSocket, gRPC, MQTT, and more.

**See also** : [4-layer architecture](05-architecture.md) for what
sits behind the `udp_bind` / `udp_send` calls ; [the poll cycle](09-poll-cycle.md)
for what `poll(100ms)` actually did over those 100 ms.
