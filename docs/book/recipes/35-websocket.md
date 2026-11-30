## Recipe : WebSocket

> **Design preview.** This example uses the proposed WebSocket API and async bridge.

RFC 6455 framing — Text / Binary / Ping / Pong / Close. Auto-Pong,
fragmentation reassembly, `permessage-deflate` (RFC 7692), TLS / kTLS,
HTTP/1.1 Upgrade or HTTP/2 (RFC 8441). Client and server, native or async.

<div class="recipe-views">
<div class="recipe-tabs">
  <button data-view="server-native" class="active">Server (native)</button>
  <button data-view="server-async">Server (async)</button>
  <button data-view="client-native">Client (native)</button>
  <button data-view="client-async">Client (async)</button>
</div>

<div class="recipe-pane" data-view="server-native">

Echo server, single shard, no tokio :

```rust
use std::time::Duration;
use zero_io::{Io, Config, Event, MessageKind};

fn main() -> std::io::Result<()> {
    let mut io = Io::new(Config::default())?;
    io.ws_listen("0.0.0.0:9001".parse().unwrap())?;
    println!("ws on 0.0.0.0:9001");

    loop {
        io.poll(Duration::from_millis(10))?;
        while let Some(ev) = io.next_event() {
            match ev {
                Event::Connected { conn, .. } => {
                    println!("ws conn {conn:?}");
                }
                Event::StreamFrame { conn, kind, data, .. } => {
                    if matches!(kind, MessageKind::Text | MessageKind::Binary) {
                        let mut buf = io.send_buffer(data.len())?;
                        buf.write(data);
                        io.ws_send(conn, kind, buf)?;
                    }
                }
                Event::Disconnected { conn, .. } => {
                    println!("ws conn {conn:?} closed");
                }
                _ => {}
            }
        }
    }
}
```

`ws_listen` accepts plain TCP and runs the HTTP/1.1 Upgrade dance
itself — applications never see the handshake bytes, only `Event::
Connected` once the WebSocket is live. For TLS, see the TLS variant
section below.

</div>

<div class="recipe-pane" data-view="server-async" hidden>

`zero_io_async::ws` — `tokio-tungstenite`-shaped surface :

```rust
use zero_io_async::ws::{WsListener, Message};
use futures_util::{SinkExt, StreamExt};

#[tokio::main]
async fn main() -> std::io::Result<()> {
    let listener = WsListener::bind("0.0.0.0:9001").await?;
    println!("ws on 0.0.0.0:9001");

    while let Some((mut sock, peer)) = listener.accept().await.transpose()? {
        tokio::spawn(async move {
            while let Some(msg) = sock.next().await {
                match msg {
                    Ok(Message::Text(s))   => sock.send(Message::Text(s)).await?,
                    Ok(Message::Binary(b)) => sock.send(Message::Binary(b)).await?,
                    Ok(Message::Close(_))  => break,
                    Ok(_)                  => {}            // Ping/Pong auto
                    Err(_)                 => break,
                }
            }
            println!("closed {peer}");
            Ok::<_, std::io::Error>(())
        });
    }
    Ok(())
}
```

`WsListener::accept` returns `(WsStream, SocketAddr)`. `WsStream` is
`Stream<Message> + Sink<Message>`, so anything written for
`tokio-tungstenite` ports almost directly. Underneath, the shard runs
the same poll-loop the native view uses.

</div>

<div class="recipe-pane" data-view="client-native" hidden>

```rust
use std::time::Duration;
use zero_io::{Io, Config, Event, MessageKind};

fn main() -> std::io::Result<()> {
    let mut io = Io::new(Config::default())?;
    let conn = io.ws_connect("wss://echo.websocket.events/")?;

    loop {
        io.poll(Duration::from_millis(50))?;
        while let Some(ev) = io.next_event() {
            match ev {
                Event::Connected { conn: c, .. } if c == conn => {
                    let mut buf = io.send_buffer(5)?;
                    buf.write(b"hello");
                    io.ws_send(conn, MessageKind::Text, buf)?;
                }
                Event::StreamFrame { conn: c, kind, data, .. } if c == conn => {
                    if matches!(kind, MessageKind::Text | MessageKind::Binary) {
                        println!("recv: {}", std::str::from_utf8(data).unwrap_or("(bin)"));
                        let _ = io.close(conn);
                    }
                }
                Event::Disconnected { conn: c, .. } if c == conn => return Ok(()),
                _ => {}
            }
        }
    }
}
```

`ws_connect` accepts a URL — `ws://` plain or `wss://` TLS, picked
from the scheme. The TLS handshake is automatic ; on `wss://`,
`Event::Connected` fires only after both the TLS handshake and the
WebSocket upgrade have completed.

</div>

<div class="recipe-pane" data-view="client-async" hidden>

```rust
use zero_io_async::ws::{connect, Message};
use futures_util::{SinkExt, StreamExt};

#[tokio::main]
async fn main() -> std::io::Result<()> {
    let (mut sock, _resp) = connect("wss://echo.websocket.events/").await?;

    sock.send(Message::Text("hello".into())).await?;
    if let Some(Ok(msg)) = sock.next().await {
        println!("recv: {msg:?}");
    }
    sock.close(None).await?;
    Ok(())
}
```

Same `tokio-tungstenite`-shaped `connect` returning a `(WsStream,
Response)` pair. `_resp` carries the HTTP/1.1 101 Switching Protocols
headers if you need them (subprotocol, extensions). Drop-in import
swap from `tokio_tungstenite::connect_async`.

</div>
</div>

### TLS variant (`wss://`)

```rust
// native server
io.ws_listen_with(
    WsListenConfig::with_tls("0.0.0.0:443".parse().unwrap(), &cert, &key)
)?;

// async server
let listener = WsListener::bind_tls("0.0.0.0:443", &cert, &key).await?;
```

Clients use `wss://` in the URL — TLS is automatic. With `linux-ktls`,
post-handshake encryption offloads to the kernel : the WebSocket frame
loop runs over already-encrypted bytes without paying the CPU cost.

### Fragmentation

WebSocket allows splitting a logical message across multiple frames
(continuation frames). The runtime reassembles automatically — `Event::
StreamFrame` and the async `Stream<Message>` only fire on complete
messages. To opt out and get raw frames (advanced), `WsListenConfig::
raw_frames(true)` / `WsConnectConfig::raw_frames(true)`.

### Compression

`permessage-deflate` (RFC 7692) is enabled when the `websocket-deflate`
Cargo feature is on. Negotiated automatically during the WebSocket
handshake ; transparent to the application.

```toml
[dependencies]
zero-io = { version = "...", features = ["websocket", "websocket-deflate"] }
```

### Ping / Pong

Auto-Pong is on by default — incoming Ping frames are answered with Pong
without delivering an event. Disable with `auto_pong(false)` (in the
listen / connect config) if you want to handle Ping events yourself.

`ws_ping(conn)` (native) or `sock.send(Message::Ping(payload))` (async)
to send a Ping ; the matching Pong arrives as `MessageKind::Pong` /
`Message::Pong`.

### Backpressure

WebSocket connections live across many frames. If a peer is slow and
your TX queue grows, the native view sees `Event::PoolPressure` and the
async view's `sock.send` returns `Err(SendQueueFull)`. Standard
cascade — shed load by closing slow connections, or buffer in your own
application queue.

### Browser compatibility

Standard RFC 6455 + RFC 7692. All modern browsers work. The runtime
negotiates HTTP/1.1 Upgrade by default ; for HTTP/2 WebSockets (RFC
8441), `WsListenConfig::h2_websocket(true)`.

### Multi-shard

Same pattern as HTTP : `IoCluster` with N shards, `cluster.ws_listen
(...)`, SO_REUSEPORT distributes incoming TCP. WebSocket connections
are sticky to one shard for life (no migration) ; the right model for
long-lived stateful connections.
