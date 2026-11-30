## Recipe : FIX text + SBE (`zero-fix` + `zero-sbe`)

> **Design preview.** The proposed companions would cover FIX 4.4, Simple Binary Encoding, session state, persistence, and multicast feeds.

The financial protocols. FIX text is the workhorse of order entry
across most equity / FX exchanges ; SBE (Simple Binary Encoding) is
what high-volume market data feeds (CME, Eurex, ICE) use for tick
streams. `zero-fix` and `zero-sbe` are separate crates because their
wire formats and invariants are different — but they share zero-io's
TCP / multicast shards underneath.

<div class="recipe-views">
<div class="recipe-tabs">
  <button data-view="fix-initiator" class="active">FIX text — Initiator (client)</button>
  <button data-view="fix-acceptor">FIX text — Acceptor (server)</button>
  <button data-view="sbe-feed">SBE — Feed handler</button>
</div>

<div class="recipe-pane" data-view="fix-initiator">

Order entry as the initiating side — connect to the exchange, log on,
submit orders, consume execution reports.

```rust
use zero_fix::{FixClient, FixConfig, FixVersion, Side, OrdType};
use zero_fix::session::SessionStore;

#[tokio::main]
async fn main() -> Result<(), zero_fix::FixError> {
    let store = SessionStore::file("./fix-sessions/sender-id.wal")?;
    let cfg = FixConfig::new(FixVersion::Fix44)
        .sender("SENDER-ID")
        .target("EXCHANGE-ID")
        .heartbeat_secs(30)
        .session_store(store);

    let mut client = FixClient::connect("fix.exchange.com:9876", cfg).await?;
    client.logon().await?;

    client.new_order_single(|b| b
        .cl_ord_id("ORDER-001")
        .symbol("ESH6")
        .side(Side::Buy)
        .ord_type(OrdType::Limit)
        .price(4500.25)
        .order_qty(1)
    ).await?;

    while let Some(msg) = client.recv().await {
        match msg.msg_type() {
            "8" => println!("ExecReport : {}", msg.field("39").unwrap_or("")),
            "3" => eprintln!("Reject : {}", msg.field("58").unwrap_or("")),
            _ => {}
        }
    }
    Ok(())
}
```

The session WAL is the load-bearing piece. FIX requires that on
disconnect/resume, both sides agree on `MsgSeqNum` ; `SessionStore`
persists every outbound message + last received seqnum, atomic
checkpoint per second + on logout. Append-only, CRC32C per record,
recovered on `connect` to resume cleanly.

</div>

<div class="recipe-pane" data-view="fix-acceptor" hidden>

The acceptor side — you run the FIX engine, counterparties connect to
you. Same session WAL discipline, applied per inbound session.

```rust
use zero_fix::server::{FixServer, AcceptOutcome};
use zero_fix::session::SessionStore;
use zero_fix::FixVersion;

#[tokio::main]
async fn main() -> Result<(), zero_fix::FixError> {
    FixServer::builder()
        .listen("0.0.0.0:9876")
        .listen_tls("0.0.0.0:9877", cert, key)
        .session_store_dir("./fix-sessions/")
        .on_logon(|sess| async move {
            if sess.sender() == "KNOWN-COUNTERPARTY-1" {
                AcceptOutcome::Accept(FixVersion::Fix44)
            } else {
                AcceptOutcome::Reject("unknown sender".into())
            }
        })
        .on_message(|sess, msg| async move {
            match msg.msg_type() {
                "D" => {  // NewOrderSingle
                    sess.send_exec_report(|b| b
                        .cl_ord_id(msg.field("11").unwrap_or(""))
                        .ord_status('0')                  // New
                    ).await?;
                }
                "F" => { /* OrderCancelRequest */ }
                _   => {}
            }
            Ok(())
        })
        .run().await
}
```

The acceptor handles the FIX session FSM (Logon → Heartbeat / TestRequest
/ ResendRequest → Logout), including SeqNum gap detection and resend.
Your business logic only sees application-layer messages
(NewOrderSingle, etc.) once the session is healthy.

</div>

<div class="recipe-pane" data-view="sbe-feed" hidden>

`zero-sbe` is the consumer for binary market-data feeds. Messages are
**flyweights** — you don't decode into Rust structs, you index into
the wire bytes via a generated schema struct. Zero alloc per tick.

```rust
use zero_sbe::{FeedHandler, FeedConfig};
use zero_sbe::schemas::cme_mdp3::*;     // generated from MDP3 schema XML

#[tokio::main]
async fn main() -> Result<(), zero_sbe::SbeError> {
    let mut feed = FeedHandler::join(
        FeedConfig::cme_mdp3()
            .channel("310")             // ES futures real-time
            .multicast("224.0.31.0:14310".parse().unwrap())
            .replay("history.cme.com:14311".parse().unwrap())
    ).await?;

    while let Some(packet) = feed.next().await? {
        for msg in packet.messages() {
            match msg.template_id() {
                MdIncrementalRefreshBook46::TEMPLATE_ID => {
                    let book = MdIncrementalRefreshBook46::wrap(msg.body());
                    for entry in book.entries() {
                        // entry.security_id(), entry.price(), entry.qty(), ...
                    }
                }
                _ => {}
            }
        }
    }
    Ok(())
}
```

`FeedHandler` joins the multicast group, accumulates packets, tracks
`MsgSeqNum` per channel, detects gaps, requests replay from the TCP
replay channel automatically.

We don't ship an SBE *publisher* — that's the exchange's role. If
you're running an internal SBE-style fan-out, see the
[Multicast SSM sender](38-multicast-ssm.md) recipe and frame your own
SBE messages on top.

</div>
</div>

### Performance — what each is for

| | FIX text | FIX SBE |
|---|---|---|
| Use case | Order entry, cancel/replace, execution reports | Market data ticks, book refreshes |
| Throughput target | 1k–10k msgs/sec per session | 100k–1M+ msgs/sec |
| Latency budget | sub-ms (ack ↔ ack-receipt) | sub-µs (handler entry) |
| Wire | ASCII-delimited tags, parsed via `zero-fix::Parser` | Binary, indexed via schema flyweights |
| Persistence | Required (SessionWal) | None — feed is replayable from exchange |

### When zero-fix / zero-sbe, when something else

- **`zero-fix`** : direct exchange connectivity, custom OMS,
  back-testing harness with replay capability. Replaces QuickFIX or
  hand-rolled FIX engines.
- **`zero-sbe`** : low-latency market data ingestion for trading
  systems, market-making, smart order routing. Replaces hand-rolled
  flyweight decoders.
- **Financial-data SaaS** (Polygon, IEX Cloud, Databento) : if you
  don't need exchange-direct latency, use their REST / WebSocket APIs
  via the [HTTP client](34-http-client.md) and
  [WebSocket](35-websocket.md) recipes.

### What's intentionally not in scope

- **Order management state across sessions** — your business logic.
- **Smart order routing across venues** — different concern, lives
  above the FIX wire.
- **FIXP** (FIX Performance) and other binary FIX successors — out
  of scope for v1 ; SBE covers the high-volume binary case.
