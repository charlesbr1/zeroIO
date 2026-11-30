## Recipe : gRPC (`zero-grpc`)

> **Design preview.** The proposed `zero-grpc` companion would use the HTTP/2 shard and generate code from `.proto` definitions.

gRPC = HTTP/2 + protobuf framing. `zero-grpc` gives you a service trait
generated from your `.proto` files, runs over zero-io's HTTP/2 shard,
keeps the zero-alloc story for the hot path. Server streaming, client
streaming, bidi streaming — all four of gRPC's call modes.

<div class="recipe-views">
<div class="recipe-tabs">
  <button data-view="server-native" class="active">Server (native)</button>
  <button data-view="server-codegen">Server (codegen)</button>
  <button data-view="client-native">Client (native)</button>
  <button data-view="client-codegen">Client (codegen)</button>
</div>

<div class="recipe-pane" data-view="server-native">

If you want to talk gRPC without the codegen — for instance, a generic
gRPC proxy that doesn't care about the proto — drop to native HTTP/2.

```rust
use std::time::Duration;
use zero_io::{Io, Config, Event, MessageKind};

fn main() -> std::io::Result<()> {
    let mut io = Io::new(Config::default())?;
    io.http_listen_with(
        zero_io::HttpListenConfig::new("0.0.0.0:50051".parse().unwrap())
            .h2_only(true)
            .alpn(&["h2"])
    )?;

    loop {
        io.poll(Duration::from_millis(10))?;
        while let Some(ev) = io.next_event() {
            // gRPC = POST /<service>/<method>, content-type application/grpc,
            //       body = (5 byte length-prefix + protobuf)+, trailers = grpc-status
            if let Event::HttpRequest { conn, request_id, path, .. } = ev {
                handle_grpc_call(&mut io, conn, request_id, path)?;
            }
        }
    }
    # Ok(())
}
```

You'd then : (a) parse the path to identify service/method,
(b) accumulate length-prefixed protobuf frames from the body,
(c) decode using `prost` directly,
(d) emit response frames with trailers (`grpc-status: 0` for OK).

This is the shape `zero-grpc` itself wraps. Use the codegen 99% of
the time ; this is for proxy / generic-tooling use cases.

</div>

<div class="recipe-pane" data-view="server-codegen" hidden>

`Cargo.toml` :

```toml
[dependencies]
zero-grpc = { version = "...", features = ["server"] }
[build-dependencies]
zero-grpc-build = "..."
```

`build.rs` :

```rust
fn main() {
    zero_grpc_build::compile_protos(&["proto/chart.proto"]).unwrap();
}
```

`proto/chart.proto` :

```proto
syntax = "proto3";
package chart;
service Chart {
  rpc Stream(StreamReq) returns (stream Tick);
}
message StreamReq { string symbol = 1; }
message Tick { int64 ts = 1; double price = 2; double qty = 3; }
```

`src/main.rs` :

```rust
use zero_grpc::ServerStream;
include!(concat!(env!("OUT_DIR"), "/chart.rs"));   // generated

#[derive(Default)]
struct ChartSvc;

#[zero_grpc::async_trait]
impl chart_server::Chart for ChartSvc {
    type StreamStream = ServerStream<Tick>;

    async fn stream(&self, req: StreamReq) -> Result<Self::StreamStream, zero_grpc::Status> {
        let (tx, rx) = ServerStream::channel(64);
        tokio::spawn(async move {
            for tick in your_tick_source(&req.symbol).await {
                if tx.send(Ok(tick)).await.is_err() { break; }
            }
        });
        Ok(rx)
    }
}

#[tokio::main]
async fn main() -> std::io::Result<()> {
    zero_grpc::Server::builder()
        .add_service(chart_server::ChartServer::new(ChartSvc))
        .serve("0.0.0.0:50051".parse().unwrap()).await
}
```

The generated `chart_server::Chart` trait makes the wire format
disappear : you write request → response logic, zero-grpc handles the
HTTP/2 framing, varint encoding, length prefixing, status codes.

</div>

<div class="recipe-pane" data-view="client-native" hidden>

If you're talking to a generic gRPC service whose proto you don't have
(transparent proxy, observability tooling), drop to native HTTP/2 :

```rust
use std::time::Duration;
use zero_io::{Io, Config, Event, MessageKind, HttpRequest};

fn main() -> std::io::Result<()> {
    let mut io = Io::new(Config::default())?;
    let conn = io.http_connect("https://example.com:50051")?;

    // Build the gRPC request body : 1-byte compressed flag + 4-byte BE length
    // + protobuf payload.
    let proto_bytes: Vec<u8> = your_request.encode_to_vec();
    let mut body = Vec::with_capacity(5 + proto_bytes.len());
    body.push(0);                                          // not compressed
    body.extend_from_slice(&(proto_bytes.len() as u32).to_be_bytes());
    body.extend_from_slice(&proto_bytes);

    let req = HttpRequest::post("/chart.Chart/Stream")
        .header("content-type", "application/grpc")
        .header("te", "trailers")
        .body(&body);
    let request_id = io.http_request(conn, req)?;

    loop {
        io.poll(Duration::from_millis(50))?;
        while let Some(ev) = io.next_event() {
            match ev {
                Event::HttpResponse { id, status, .. } if id == request_id => {
                    if status != 200 { eprintln!("http {status}"); return Ok(()); }
                }
                Event::StreamFrame { conn: c, kind: MessageKind::Data, data, .. } if c == conn => {
                    // Each gRPC frame here is `[1B flag][4B BE len][payload]`.
                    // Decode with prost (or your own) ; status arrives in trailers.
                }
                Event::HttpTrailers { id, headers, .. } if id == request_id => {
                    // grpc-status header, "0" = OK
                    return Ok(());
                }
                _ => {}
            }
        }
    }
}
```

This is the bottom-of-the-stack form. Use codegen (next tab) unless
you genuinely don't want a proto dependency on the client.

</div>

<div class="recipe-pane" data-view="client-codegen" hidden>

The codegen client mirrors the server side — same `.proto`,
`zero-grpc-build` emits a `*_client::*Client` stub :

```rust
use zero_grpc::transport::Endpoint;
include!(concat!(env!("OUT_DIR"), "/chart.rs"));   // generated

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let channel = Endpoint::from_static("https://example.com:50051")
        .connect().await?;
    let mut client = chart_client::ChartClient::new(channel);

    // Server-streaming RPC
    let req = StreamReq { symbol: "BTCUSDT".into() };
    let mut stream = client.stream(req).await?.into_inner();

    while let Some(tick) = stream.message().await? {
        println!("tick {} @ {}", tick.price, tick.ts);
    }
    Ok(())
}
```

`Endpoint::from_static` parses the URL, `connect()` returns a `Channel`
(connection pool to the target). `ChartClient` exposes one method per
RPC in the proto. API parity with `tonic` — port via import swap.
mTLS via `Endpoint::tls_config(...)`.

</div>
</div>

### Streaming modes

| Mode | Wire shape | gRPC trait |
|---|---|---|
| Unary | 1 request frame, 1 response frame | `async fn` returning `Result<Resp, Status>` |
| Server streaming | 1 request, N responses | returns `ServerStream<Resp>` |
| Client streaming | N requests, 1 response | takes `ClientStream<Req>` |
| Bidi streaming | N ↔ N | takes + returns streams |

All four are codegen-supported. Backpressure is per-stream HTTP/2 flow
control ; zero-grpc surfaces that as `mpsc` channel send returning
`Err` when the client's window closes.

### TLS / mTLS

Standard `Server::builder().tls(cert, key)` — same code path as plain
HTTP. For mTLS (verifying client certs), `tls_with_client_ca(cert, key,
client_ca)`. kTLS offload supported (Linux).

### Comparison vs `tonic`

| | tonic | zero-grpc |
|---|---|---|
| Runtime | tokio | zero-io shard ; tokio for handlers via async bridge |
| Allocs / unary req hot path | several | aim for 0 in body path |
| HTTP/2 stack | `h2` (vendored or upstream) | vendored `h2` from quiche, with our zero-alloc HPACK patch |
| Codegen | `tonic-build` (uses `prost-build`) | `zero-grpc-build` (uses `prost-build`) — protobuf compat |
| Wire format | identical (it's gRPC) | identical |

A tonic service can be migrated to zero-grpc by changing the trait
import and the `Server::builder()` call. Handler bodies stay
identical.
