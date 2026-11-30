## Recipe : MQTT (`zero-mqtt`)

> **Design preview.** The proposed companion would cover MQTT 3.1.1 and 5.0, topic matching, QoS, and session persistence.

MQTT is the ubiquitous IoT pub/sub protocol. Lightweight binary framing
on top of TCP (or QUIC for MQTT 5 + QUIC binding). `zero-mqtt` ships a
client + a broker, both running on zero-io's TCP shard.

<div class="recipe-views">
<div class="recipe-tabs">
  <button data-view="broker" class="active">Broker (full)</button>
  <button data-view="client">Client (async)</button>
</div>

<div class="recipe-pane" data-view="broker">

A minimal MQTT broker — accept connections, handle SUBSCRIBE / PUBLISH
/ PINGREQ, fan out to subscribers via the trie-based topic index.

```rust
use zero_mqtt::broker::{Broker, BrokerConfig, AuthOutcome};

#[tokio::main]
async fn main() -> std::io::Result<()> {
    let broker = Broker::builder()
        .config(BrokerConfig::default()
            .max_clients(100_000)
            .max_inflight(64))
        .auth(|conn, user, pass| async move {
            if user == "admin" { AuthOutcome::Accept } else { AuthOutcome::Reject }
        })
        .build()?;

    broker.listen("0.0.0.0:1883").await?;            // plain TCP
    broker.listen_tls("0.0.0.0:8883", cert, key).await?;
    broker.run().await
}
```

The broker uses zero-io's TCP shard underneath. 100k+ concurrent
clients per shard is realistic on modern hardware. The topic trie is
single-threaded per shard ; cross-shard messages relay via the same
SPSC rings as the rest of zero-io.

</div>

<div class="recipe-pane" data-view="client" hidden>

Async client that subscribes + publishes. Auto-reconnect with exponential
backoff. QoS 1 acknowledgements handled internally.

```rust
use zero_mqtt::{Client, ClientConfig, QoS};

#[tokio::main]
async fn main() -> std::io::Result<()> {
    let client = Client::connect(
        ClientConfig::new("mqtt://broker.example.com:1883")
            .client_id("market-data-1")
            .credentials("user", "pass")
            .keepalive(std::time::Duration::from_secs(30))
    ).await?;

    let mut sub = client.subscribe("market/btc/#", QoS::AtLeastOnce).await?;

    tokio::spawn(async move {
        loop {
            let msg = sub.next().await?;
            println!("{}: {} bytes", msg.topic(), msg.payload().len());
        }
        # Ok::<_, std::io::Error>(())
    });

    client.publish("market/heartbeat", b"alive", QoS::AtMostOnce, false).await?;
    client.run().await
}
```

The `mqtt://` scheme is plain TCP ; `mqtts://` is TLS ; `mqtt+ws://` is
WebSocket-tunneled. All three handled by the same `Client` interface.

</div>
</div>

### MQTT 5.0 features

`zero-mqtt` is MQTT 5 capable :

- User properties (key/value metadata on PUBLISH/SUBSCRIBE).
- Topic aliases (compress topic strings on the wire).
- Reason codes (granular error reporting).
- Session expiry intervals (precise control over persistent sessions).
- Shared subscriptions (`$share/group/topic` for load-balancing among N
  consumers).

Negotiate down to 3.1.1 if the peer doesn't speak 5 — controlled at
connect time.

### Persistent sessions

`ClientConfig::clean_start(false)` + a stable `client_id` makes the
broker keep your subscriptions and pending QoS 1/2 messages for the
session expiry interval. On reconnect, you skip re-subscribing ; the
broker replays missed messages.

The broker stores session state in-memory by default. For
disk-backed sessions (survival across broker restart), enable
`BrokerConfig::session_store(SessionStore::Disk("./mqtt-sessions"))`.

### When MQTT, when something else

- **MQTT** : pub/sub semantics, persistent sessions, IoT-shaped
  workloads, TCP or TLS.
- **Redis pub/sub** : if you already have Redis, simpler. No
  persistent sessions across reconnect though.
- **NATS** : higher throughput per-publisher, simpler protocol, no
  persistent state by default. Different ergonomics.
- **WebSocket** : when the client is a browser. Or use `mqtt+ws://`
  to reach MQTT brokers from browsers via WebSocket tunneling.
