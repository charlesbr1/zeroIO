## Recipe : HTTP server

> **Design preview.** This example uses the proposed HTTP server API and async bridge.

HTTP/1.1 + HTTP/2 server. GET + POST, JSON response, file serving via
`body_file` (zero-copy with `splice` on Linux).

<div class="recipe-views">
<div class="recipe-tabs">
  <button data-view="native" class="active">Native zero-io</button>
  <button data-view="async">Async (hyper-shaped)</button>
</div>

<div class="recipe-pane" data-view="native">

```rust
use std::time::Duration;
use zero_io::{Io, Config, Event};

fn main() -> std::io::Result<()> {
    let mut io = Io::new(Config::default())?;
    io.http_listen("0.0.0.0:8080".parse().unwrap())?;
    println!("http on 0.0.0.0:8080");

    loop {
        io.poll(Duration::from_millis(10))?;
        while let Some(ev) = io.next_event() {
            if let Event::HttpRequest { conn, request_id, method, path, .. } = ev {
                let resp = io.respond(conn, request_id);

                match (method, path) {
                    ("GET", "/health") => {
                        resp.status(200).body_inline(b"ok").send()?;
                    }
                    ("GET", "/api/info") => {
                        let json = br#"{"name":"zero-io","ok":true}"#;
                        resp.status(200)
                            .header("content-type", "application/json")
                            .body_inline(json)
                            .send()?;
                    }
                    ("GET", path) if path.starts_with("/static/") => {
                        let fs_path = format!("./public{}", &path[7..]);
                        resp.status(200).body_file(&fs_path)?.send()?;
                    }
                    _ => {
                        resp.status(404).body_inline(b"not found").send()?;
                    }
                }
            }
        }
    }
}
```

</div>

<div class="recipe-pane" data-view="async" hidden>

`zero_io_async::http` is `hyper`-shaped — `Request` / `Response` /
`Service` ergonomics, with the shard handling the wire :

```rust
use zero_io_async::http::{HttpListener, Request, Response, Body, StatusCode};
use std::convert::Infallible;

#[tokio::main]
async fn main() -> std::io::Result<()> {
    let listener = HttpListener::bind("0.0.0.0:8080").await?;
    println!("http on 0.0.0.0:8080");

    listener.serve(|req: Request<Body>| async move {
        let resp = match (req.method().as_str(), req.uri().path()) {
            ("GET", "/health") => Response::new(Body::from("ok")),
            ("GET", "/api/info") => Response::builder()
                .header("content-type", "application/json")
                .body(Body::from(r#"{"name":"zero-io","ok":true}"#))
                .unwrap(),
            ("GET", p) if p.starts_with("/static/") => {
                Response::new(Body::from_file(format!("./public{}", &p[7..])).await?)
            }
            _ => Response::builder().status(StatusCode::NOT_FOUND)
                .body(Body::from("not found")).unwrap(),
        };
        Ok::<_, Infallible>(resp)
    }).await
}
```

`Body::from_file` uses the same `splice` zero-copy path as the native
view's `body_file` underneath, so you don't lose the kernel-offload
optimisation by going async. For richer routing, layer in
[zero-rest](44-rest.md) on top.

</div>
</div>

### `ResponseBuilder` — scatter-gather

```rust
io.respond(conn, request_id)
    .status(200)
    .header("content-type", "text/html")
    .body_inline(b"<header>")
    .body_buffer(my_pre_rendered_pool_slot)
    .body_file("./footer.html")?
    .send()?;
```

Each `body_*` call appends a body fragment. `body_inline(&[u8])` copies (one
memcpy). `body_buffer(SendBuffer)` is zero-copy — you owned a pool slot,
ResponseBuilder takes ownership. `body_file(path)` mmaps the file (via
OpenFileCache) and uses `splice(file, socket)` if kTLS is enabled — zero
syscall, zero copy.

### POST with body

```rust
Event::HttpRequest { conn, request_id, method: "POST", path: "/api/upload", body, .. } => {
    // body is HttpRequestBody — small inline (< body_inline_threshold) is &[u8],
    // large body delivers via Event::HttpBodyChunk events afterward.
    match body {
        HttpRequestBody::Inline(bytes) => process_inline(bytes),
        HttpRequestBody::Streaming => {
            // store request_id, accumulate Event::HttpBodyChunk
            pending_uploads.insert(request_id, Vec::new());
        }
    }
}
Event::HttpBodyChunk { request_id, data, end } => {
    if let Some(buf) = pending_uploads.get_mut(&request_id) {
        buf.extend_from_slice(data);
        if end {
            let full = pending_uploads.remove(&request_id).unwrap();
            process_full_body(full);
        }
    }
}
```

The threshold (`body_inline_threshold`, default 8 KiB) decides whether a
body is delivered inline or streamed. Streaming uses zero-copy through pool
slots ; you handle the chunks.

### HTTP/2

By default, `http_listen` accepts both HTTP/1.1 and HTTP/2 (h2c upgrade or
direct h2 over TLS via ALPN). HTTP/2 multiplexing means one connection
carries many concurrent streams ; `request_id` is the stream identifier
internally, you don't normally care.

To restrict :

```rust
io.http_listen_with(
    HttpListenConfig::new("0.0.0.0:8080".parse().unwrap())
        .h2_only(true)
        .h2_initial_stream_window(1 << 20)        // 1 MiB
        .h2_max_concurrent_streams(256)
)?;
```

### Compression

`OutputFilter` wraps `respond()` with on-the-fly compression :

```rust
io.respond(conn, request_id)
    .status(200)
    .header("content-encoding", "zstd")          // if Accept-Encoding allows
    .filter(OutputFilter::Zstd { level: 3 })
    .body_inline(big_payload)
    .send()?;
```

`compression_threshold` skips small payloads (default 1 KiB).

### TLS

```rust
io.http_listen_with(
    HttpListenConfig::with_tls(
        "0.0.0.0:443".parse().unwrap(),
        &cert,
        &key,
    )
)?;
```

With `linux-ktls` feature enabled, the TLS handshake completes and then
encryption offloads to the kernel. `body_file` + `splice` becomes
literal-zero-copy (file → kernel encrypts → NIC) without ever touching
userspace memory.

### Multi-shard scaling

```rust
let cluster = IoCluster::new(ClusterConfig {
    shard_count: num_cpus::get(),
    expected_protocols: ExpectedProtocols::default().with_http(),
    ..Default::default()
})?;
cluster.http_listen("0.0.0.0:8080".parse().unwrap())?;
let handles: Vec<_> = cluster.into_shards()
    .map(|mut s| std::thread::spawn(move || run_shard(s))).collect();
```

Each shard runs its own HTTP loop. SO_REUSEPORT distributes connections
between shards.
