## Recipe : WebTransport

> **Design preview.** This example uses the proposed WebTransport facade and client API. The crate currently exposes lower-level WebTransport server components over QUIC and HTTP/3.

WebTransport (W3C draft) lets browsers open bidirectional streams +
datagrams over a single QUIC connection. The native browser API is a clean
alternative to WebSocket for low-latency apps. From Rust you can run both
sides ; from a browser you connect via the JS `WebTransport` constructor.

<div class="recipe-views">
<div class="recipe-tabs">
  <button data-view="server-native" class="active">Server (native)</button>
  <button data-view="server-async">Server (async)</button>
  <button data-view="client-native">Client (native)</button>
  <button data-view="client-async">Client (async)</button>
</div>

<div class="recipe-pane" data-view="server-native">

Native poll loop — `wt_listen` accepts H3 CONNECT requests ;
`Event::SessionReady` signals a new WebTransport session.

```rust
use std::time::Duration;
use zero_io::{Io, Config, Event};

fn main() -> std::io::Result<()> {
    let cert = std::fs::read("cert.pem")?;
    let key = std::fs::read("key.pem")?;

    let mut io = Io::new(Config::default())?;
    io.wt_listen("0.0.0.0:4433".parse().unwrap(), &cert, &key)?;
    println!("wt on 0.0.0.0:4433");

    loop {
        io.poll(Duration::from_millis(10))?;
        while let Some(ev) = io.next_event() {
            match ev {
                Event::SessionReady { conn } => {
                    println!("wt session {conn:?}");
                }
                Event::Datagram { conn, data } => {
                    let mut buf = io.send_buffer(data.len())?;
                    buf.write(data);
                    io.send_datagram(conn, buf)?;
                }
                Event::StreamFrame { conn, stream, kind, data } => {
                    let mut buf = io.send_buffer(data.len())?;
                    buf.write(data);
                    let s = io.open_uni_stream(conn)?;
                    io.stream_write(conn, s, buf)?;
                    if kind == zero_io::MessageKind::End {
                        io.stream_shutdown(conn, s)?;
                    }
                }
                Event::Disconnected { conn, .. } => {
                    println!("wt closed {conn:?}");
                }
                _ => {}
            }
        }
    }
}
```

`wt_listen` automatically configures ALPN `h3` + the WebTransport
extension SETTINGS frames, accepts CONNECT requests on `:authority`, and
surfaces sessions as `Event::SessionReady`.

</div>

<div class="recipe-pane" data-view="server-async" hidden>

Server with the async wrapper — task per session, async stream and
datagram handling :

```rust
use zero_io_async::{wt, WtSession};

#[tokio::main]
async fn main() -> std::io::Result<()> {
    wt::serve("0.0.0.0:4433", load_cert()?, load_key()?, handle).await
}

async fn handle(mut sess: WtSession) -> std::io::Result<()> {
    while let Some(dgram) = sess.recv_datagram().await? {
        sess.send_datagram(&dgram).await?;
    }
    Ok(())
}
```

`WtSession` exposes `recv_datagram` / `send_datagram` /
`accept_uni_stream` / `accept_bi_stream` / `open_uni_stream` /
`open_bi_stream`. Task per session, all I/O is `await`-shaped.

</div>

<div class="recipe-pane" data-view="client-native" hidden>

Native poll-loop client — open a session, send a datagram, receive an
echo :

```rust
use std::time::Duration;
use zero_io::{Io, Config, Event};

fn main() -> std::io::Result<()> {
    let mut io = Io::new(Config::default())?;
    let conn = io.wt_connect("https://example.com:4433/echo")?;

    loop {
        io.poll(Duration::from_millis(50))?;
        while let Some(ev) = io.next_event() {
            match ev {
                Event::SessionReady { conn: c } if c == conn => {
                    let mut buf = io.send_buffer(5)?;
                    buf.write(b"hello");
                    io.send_datagram(conn, buf)?;
                }
                Event::Datagram { conn: c, data } if c == conn => {
                    println!("recv: {}", std::str::from_utf8(data).unwrap_or("(bin)"));
                    let _ = io.close(conn);
                }
                Event::Disconnected { conn: c, .. } if c == conn => return Ok(()),
                _ => {}
            }
        }
    }
}
```

`wt_connect(url)` parses the `https://host:port/path` URL, drives the
QUIC handshake, sends the H3 CONNECT request with `:protocol = webtransport`,
and surfaces `Event::SessionReady` once the server has accepted. Bidi /
uni streams via `open_bi_stream(conn)` / `open_uni_stream(conn)`.

</div>

<div class="recipe-pane" data-view="client-async" hidden>

Async client — same shape as the server helper, but for `connect` :

```rust
use zero_io_async::wt;

#[tokio::main]
async fn main() -> std::io::Result<()> {
    let mut sess = wt::connect("https://example.com:4433/echo").await?;

    sess.send_datagram(b"hello").await?;
    if let Some(dgram) = sess.recv_datagram().await? {
        println!("recv: {:?}", dgram);
    }
    sess.close().await?;
    Ok(())
}
```

Mirrors the W3C JS API roughly : `connect` returns a `WtSession`, methods
to send/receive datagrams, accept/open streams. Use this when your app
is already a tokio app and the call site is already async.

</div>
</div>

### Browser side (JS)

```js
const wt = new WebTransport("https://example.com:4433/echo");
await wt.ready;

// datagrams
const writer = wt.datagrams.writable.getWriter();
await writer.write(new TextEncoder().encode("hello"));

// bidirectional stream
const stream = await wt.createBidirectionalStream();
const w = stream.writable.getWriter();
await w.write(new TextEncoder().encode("hi server"));
```

The W3C `WebTransport` constructor speaks the same protocol the Rust
client does ; either side can be browser or native.

### Browser compatibility

WebTransport ships in Chrome 97+, Edge 97+, Firefox 114+. Safari support
landed in Tech Preview but not stable as of writing. For browsers without
WebTransport, fall back to WebSocket on the same hostname/port via
Alt-Svc, or open both sockets and let the client pick.

### When to prefer WT over WS

- Browser-side multiplexing : N concurrent streams over one connection.
- Datagram support (unreliable, ordered-not-required) — better fit for
  real-time tick streams or game state than WebSocket text frames.
- Lower head-of-line blocking on bad networks (QUIC streams are
  independent ; WS over a single TCP connection blocks everything on
  any lost segment).

WS is still better when : broad client compatibility (older browsers,
corporate proxies), or proxying through L7 LBs that don't speak HTTP/3
yet.

### Connection migration

Inherits from QUIC. A WT session over a migrated QUIC connection
continues seamlessly — same `conn`, same shard, same session.
