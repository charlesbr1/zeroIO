## Recipe : HTTP client

> **Design preview.** This example uses the proposed HTTP client API and async bridge.

HTTP client with a pooled connection (`HttpPool`), TLS, GET + POST.
Replaces `reqwest` for `zero-io`-shaped applications.

<div class="recipe-views">
<div class="recipe-tabs">
  <button data-view="native" class="active">Native zero-io</button>
  <button data-view="async">Async (reqwest-shaped)</button>
</div>

<div class="recipe-pane" data-view="native">

```rust
use std::time::Duration;
use zero_io::{Io, Config, Event, HttpPoolConfig};

fn main() -> std::io::Result<()> {
    let mut io = Io::new(Config::default())?;
    let pool = io.http_pool(HttpPoolConfig::default()
        .max_idle(32)
        .max_connections(256)
        .h2_preferred(true))?;

    let req_id = pool.get("https://api.example.com/info")?
        .header("accept", "application/json")
        .send(&mut io)?;

    loop {
        io.poll(Duration::from_millis(10))?;
        while let Some(ev) = io.next_event() {
            match ev {
                Event::HttpResponse { request_id, status, headers, body }
                    if request_id == req_id =>
                {
                    println!("{} {} bytes", status, body.len());
                    return Ok(());
                }
                _ => {}
            }
        }
    }
}
```

</div>

<div class="recipe-pane" data-view="async" hidden>

`zero_io_async::http::Client` is `reqwest`-shaped — fluent builders,
JSON helpers, automatic decompression :

```rust
use zero_io_async::http::{Client, ClientConfig};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let client = Client::builder()
        .config(ClientConfig::default()
            .max_idle(32)
            .max_connections(256)
            .h2_preferred(true))
        .build()?;

    let info: serde_json::Value = client
        .get("https://api.example.com/info")
        .header("accept", "application/json")
        .send().await?
        .error_for_status()?
        .json().await?;
    println!("{info:#}");

    let resp = client.post("https://api.example.com/upload")
        .json(&payload)
        .send().await?;
    println!("status {}", resp.status());
    Ok(())
}
```

The async client shares the same `HttpPool` infrastructure as the
native view — connection reuse, Happy Eyeballs, ALPN, h3
auto-discovery — but exposes an `await`-shaped surface.

</div>
</div>

### POST with JSON

```rust
let body = serde_json::to_vec(&payload)?;
pool.post("https://api.example.com/upload")?
    .header("content-type", "application/json")
    .body(&body)
    .send(&mut io)?;
```

`body(&[u8])` copies into a pool slot. For large bodies, use the streaming
variant (`body_stream(impl Read)`) which feeds chunks as the connection
drains.

### What `HttpPool` does

- **Connection reuse** — keeps idle connections per (scheme, host, port)
  in a `FixedMap`, LIFO checkout. Connection establishment cost (DNS, TCP,
  TLS) is paid once per host.
- **Happy Eyeballs** (RFC 8305) — issues IPv6 + IPv4 connect attempts in
  parallel with a 250 ms IPv4 head start, picks whichever wins. Behavior
  configurable via `HttpPoolConfig`.
- **TLS session resumption** — keeps an in-memory ticket cache. On
  reconnect to the same host, 0-RTT if the server supports it.
- **HTTP/2 multiplexing** — one TCP+TLS connection carries many concurrent
  HTTP requests. `pool.get(...)` may go on an existing h2 stream rather
  than opening a new connection.
- **HTTP/3 (QUIC) auto-discovery** — when `Alt-Svc: h3=":443"` arrives in
  a response header, the pool opens a QUIC connection in parallel for
  next-time-this-host requests.

### Streaming response body

```rust
Event::HttpResponse { request_id, status, body, body_stream } => {
    if let Some(stream_id) = body_stream {
        // body is small inline ; the rest will arrive via HttpBodyChunk
        process_inline(body);
        // accumulate further chunks
    } else {
        process_inline(body);  // entire body fit in body
    }
}
Event::HttpBodyChunk { request_id, data, end } => {
    process_chunk(request_id, data);
    if end {
        finalize(request_id);
    }
}
```

Same body delivery model as the server side. The `body_inline_threshold`
config knob controls inline vs streaming.

### Speculative pre-connect

```rust
pool.preconnect("https://api.example.com")?;
```

Spins up DNS, TCP, TLS for that host without sending a request. When the
real request comes, it's nearly instant. Use sparingly — wastes resources
if the request never happens.

### Retry policy

```rust
pool.get("https://api.example.com/")?
    .retry(RetryPolicy::exponential().max_attempts(3))
    .send(&mut io)?;
```

Retries on connection failure, 5xx, idempotent methods only by default.
Configure for non-idempotent if you understand the replay risk.

### TLS ALPN

The pool advertises `["h3", "h2", "http/1.1"]` by default ; the server
picks. `HttpPoolConfig::alpn(&["h2", "http/1.1"])` to restrict.
