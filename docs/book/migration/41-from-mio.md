## Migration : from mio

> **Design preview.** This guide describes how application code could map from mio to the proposed ZeroIO facade.

`mio` is a thin layer over `epoll` / `kqueue` / IOCP. If you're using mio
directly, you're already comfortable with event-driven I/O — the migration
to `zero-io` is more a vocabulary change than a paradigm shift.

### Mental model

Both are event-driven. Both have a poll loop. Both deliver events in
batches. The differences are in :

- **What counts as an event** — mio gives you "this fd is readable", you
  call `recv` yourself ; zero-io gives you `Event::UdpRecv { data, .. }`,
  the read already happened.
- **Buffer ownership** — mio assumes you own a `Vec<u8>` buffer per
  socket ; zero-io owns the buffer pool.
- **Lifetime of data** — in mio, you `recv` into your buffer, you own it
  until you drop ; in zero-io, `Event<'poll>::data: &[u8]` is borrowed
  and dies at the next `poll()`. Detach via `OwnedSlot` if you need it
  longer.

### API mapping

| mio | zero-io |
|---|---|
| `Poll::new()` | `Io::new(Config::default())` |
| `Poll::registry().register(socket, token, Interest::READABLE)` | `Io::udp_bind(addr)` / `tcp_listen(addr)` ; the runtime arms reads |
| `Token` | `EndpointId`, `ConnId` (more typed than a generic `Token`) |
| `Events` (vec, you allocate) | `next_event()` returns one event at a time |
| `poll.poll(&mut events, timeout)` | `io.poll(timeout)` then `while let Some(ev) = io.next_event()` |
| `socket.recv(buf)` after readable event | already done, see `Event::UdpRecv { data, .. }` |
| `socket.send(buf)` | `io.send_buffer + io.udp_send` |

### Example : udp echo

#### In mio :

```rust
let mut poll = Poll::new()?;
let mut events = Events::with_capacity(128);
let mut sock = mio::net::UdpSocket::bind("0.0.0.0:8080".parse()?)?;
poll.registry().register(&mut sock, Token(0), Interest::READABLE)?;
let mut buf = vec![0u8; 1500];

loop {
    poll.poll(&mut events, None)?;
    for ev in &events {
        if ev.token() == Token(0) {
            loop {
                match sock.recv_from(&mut buf) {
                    Ok((n, peer)) => { let _ = sock.send_to(&buf[..n], peer); }
                    Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                    Err(e) => return Err(e),
                }
            }
        }
    }
}
```

#### In zero-io :

```rust
let mut io = Io::new(Config::default())?;
io.udp_bind("0.0.0.0:8080".parse().unwrap())?;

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
```

The zero-io version is shorter because the recv-loop-until-WouldBlock and
the buffer management are inside the runtime. You don't see `WouldBlock` ;
you don't allocate the receive buffer ; you don't track which socket the
event came from (the `endpoint` is right there in the event).

### What you give up

- **Custom `Poll::register` / `deregister`** — zero-io doesn't expose raw
  fd registration. If you need to register an FD you own (e.g., a Unix
  domain socket from a third-party library, an inotify FD), you can use
  the `IoHandle::raw_fd_register(fd, watch_for, callback)` escape hatch.
- **Sub-second-resolution custom events** via `Waker` — zero-io has its
  own cross-process wakeup story (`__ulock` / `futex_wait` / Named Events)
  that's tighter than mio's `Waker` ; the mechanism is different.
- **Generic `Token`** — zero-io uses typed `EndpointId` / `ConnId` /
  `StreamId`. They're less flexible (no arbitrary `usize`) but they catch
  bugs.

### What you gain

- **Pool slots** — zero-copy RX (mio always copies kernel→buffer).
- **Multi-shard primitive** — `IoCluster` instead of running N mio
  instances by hand.
- **Protocol handlers built in** — QUIC, HTTP, WebSocket, TLS without
  pulling in `quiche` / `h2` / `rustls` separately and wiring them up.
- **io_uring on Linux** — none of mio's optimizations beat `BUF_RING` +
  `SENDMSG_ZC` + `SQPOLL`.

### When to stay on mio

- You're already shipping. mio is well-tested, stable for years. No need
  to migrate "just because."
- You're on a kernel < 6.7 and stuck there. mio's `epoll` works ; zero-io
  rejects.
- You want explicit control over every recv/send call. mio doesn't hide
  anything.

### Side-by-side cost

| Cost | mio | zero-io |
|---|---|---|
| Allocations per packet (steady state) | ~0 (you reuse your `Vec`) | **0** (pool slot reused) |
| Userspace memcpy per RX packet | 1 (kernel → your buffer) | **0** (pool registered with `BUF_RING`) |
| Syscalls per TX packet (no SQPOLL) | 1 (`sendmsg`) | 1 (`io_uring_enter`) |
| Syscalls per TX packet (SQPOLL) | n/a | **0** (kernel polls our SQ) |

The biggest perf delta is the BUF_RING zero-copy RX, which mio cannot
provide because epoll is readiness-only.
