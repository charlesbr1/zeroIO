## Recipe : Redis (`zero-redis`)

> **Design preview.** The proposed companion would cover RESP2 and RESP3, pub/sub, pipelining, and cluster connections.

`zero-redis` speaks the Redis protocol over zero-io's TCP shard. The
async client surface is `redis-rs`-like for familiarity ; the
zero-alloc story is preserved on the hot path (parsing RESP responses
into pool slots, no `Vec` allocation for typical responses).

<div class="recipe-views">
<div class="recipe-tabs">
  <button data-view="pipeline" class="active">Pipeline + pub/sub</button>
  <button data-view="client">Client (async)</button>
</div>

<div class="recipe-pane" data-view="pipeline">

Pipelining (multiple commands in one round trip) and pub/sub
subscription.

```rust
use zero_redis::{Client, Pipeline};

#[tokio::main]
async fn main() -> Result<(), zero_redis::RedisError> {
    let client = Client::connect("redis://127.0.0.1:6379").await?;

    // Pipeline — 3 commands, 1 round trip
    let mut pipe = Pipeline::new();
    pipe.cmd("MULTI");
    pipe.cmd("SET").arg("a").arg("1");
    pipe.cmd("SET").arg("b").arg("2");
    pipe.cmd("EXEC");
    let results = client.pipeline(pipe).await?;
    println!("{} replies", results.len());

    // Pub/sub
    let mut sub = client.subscribe(&["events", "alerts"]).await?;
    tokio::spawn(async move {
        while let Some(msg) = sub.next().await {
            println!("{} : {}", msg.channel(), msg.payload_str());
        }
    });

    // Publish from another connection (separate client recommended for pub/sub)
    let pub_client = Client::connect("redis://127.0.0.1:6379").await?;
    pub_client.publish("events", "user signed in").await?;
    Ok(())
}
```

Pub/sub holds the connection in subscribe-mode, so it's typically a
dedicated client. The crate enforces this — calling normal commands
on a subscribed client returns `Err(SubscribeMode)`.

</div>

<div class="recipe-pane" data-view="client" hidden>

```rust
use zero_redis::{Client, RedisError};

#[tokio::main]
async fn main() -> Result<(), RedisError> {
    let client = Client::connect("redis://127.0.0.1:6379").await?;

    client.set("counter", 0).await?;
    let n: i64 = client.incr("counter").await?;
    let v: String = client.get("counter").await?;

    client.expire("counter", 60).await?;
    Ok(())
}
```

`Client` holds a single connection ; `ClientPool` for connection
pooling (default 8 connections per pool). Parsing of RESP3 responses
zero-allocates for primitive types.

</div>
</div>

### TLS

`rediss://` (note the double `s`) for TLS. `Client::connect("rediss://
host:6380")` does the TLS handshake on connect. With `linux-ktls`,
post-handshake encryption offloads to the kernel.

### Cluster mode

For Redis Cluster :

```rust
use zero_redis::cluster::ClusterClient;

let client = ClusterClient::connect(&[
    "redis://node1:6379",
    "redis://node2:6379",
    "redis://node3:6379",
]).await?;
```

Slot map fetched at connect, refreshed on `MOVED` / `ASK` responses.
Pipelining across slots handled internally (commands routed to the
right node). Pub/sub in cluster mode uses `SSUBSCRIBE` (sharded
pub/sub) to scale.

### Comparison vs `redis-rs`

| | redis-rs | zero-redis |
|---|---|---|
| Runtime | tokio (async) or sync | zero-io shard via async bridge, OR sync poll |
| Allocs / GET hot path | several | aim for 0 (return type permitting) |
| Pipeline | yes | yes, same shape |
| Pub/sub | yes | yes |
| Cluster | yes | yes |
| Sentinel | yes | not yet (post-1.0) |

A `redis-rs` codebase migrates to `zero-redis` mostly via import
changes. The command builder API is API-compatible.

### When Redis, when MQTT, when in-process

- **Redis** : key-value, atomic counters, sorted sets, streams (XADD/
  XREAD), pub/sub, ephemeral. Excellent for session caches, rate
  limiters, leaderboards.
- **MQTT** : persistent pub/sub, retained messages, QoS, persistent
  sessions on reconnect. IoT.
- **In-process state** : if you don't need cross-process sharing, just
  use a `HashMap`. Network overhead is a constant cost ; sometimes the
  right answer is "don't go through the network."
