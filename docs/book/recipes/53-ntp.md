## Recipe : NTP client

> **Design preview.** The proposed `ntp` feature would support one-shot queries and periodic clock synchronization.

The clock-synchronization protocol. Even on systems where `chronyd` /
`ntpd` does the heavy lifting at the OS level, applications sometimes
want to query an NTP server directly — e.g., a financial system that
needs to estimate clock skew vs the exchange's reference, or an
embedded board that doesn't run a real NTP daemon.

<div class="recipe-views">
<div class="recipe-tabs">
  <button data-view="native" class="active">Native (poll loop)</button>
  <button data-view="async">Async (one-shot + daemon)</button>
</div>

<div class="recipe-pane" data-view="native">

If you're already running an `Io` shard for other I/O, fold NTP into
the same poll loop — no extra thread, no separate runtime.

```rust
use std::time::Duration;
use zero_io::{Io, Config, Event};
use zero_io::ntp::NtpClient;

fn main() -> std::io::Result<()> {
    let mut io = Io::new(Config::default())?;
    let ntp = io.ntp_client()?;
    let req_id = ntp.query("pool.ntp.org:123".parse().unwrap())?;

    loop {
        io.poll(Duration::from_millis(100))?;
        while let Some(ev) = io.next_event() {
            match ev {
                Event::NtpResponse { id, result } if id == req_id => {
                    let r = result?;
                    println!("offset : {} ms, RTT : {} ms",
                             r.offset_ms(), r.rtt_ms());
                    return Ok(());
                }
                _ => {}
            }
        }
    }
}
```

`Io::ntp_client()` returns a handle that owns a UDP endpoint
internally. Queries return a request id ; results come back via
`Event::NtpResponse { id, result }`. No threads, no tokio, just the
shard.

</div>

<div class="recipe-pane" data-view="async" hidden>

```rust
use zero_io::ntp;

#[tokio::main]
async fn main() -> std::io::Result<()> {
    let result = ntp::query("pool.ntp.org:123").await?;
    println!("offset : {} ms", result.offset_ms());
    println!("round-trip : {} ms", result.rtt_ms());
    println!("stratum : {}", result.stratum());
    println!("server time : {}", result.server_time());
    Ok(())
}
```

Single UDP exchange : sends one NTPv4 (RFC 5905) request, parses the
response, computes offset and round-trip per the standard formulas.

For continuous skew estimation (a polling daemon) :

```rust
use zero_io::ntp::{NtpDaemon, NtpDaemonConfig};

#[tokio::main]
async fn main() -> std::io::Result<()> {
    let mut daemon = NtpDaemon::new(NtpDaemonConfig::default()
        .servers(&["pool.ntp.org:123", "time.cloudflare.com:123"])
        .poll_interval(std::time::Duration::from_secs(64)))
        .start().await?;

    while let Some(snapshot) = daemon.next_snapshot().await {
        println!("offset {} ms (stratum {}, {} samples)",
                 snapshot.offset_ms, snapshot.stratum, snapshot.samples);
    }
    Ok(())
}
```

The daemon does NOT modify the system clock. It computes offsets ;
your code decides whether to call `clock_settime` (jump),
`adjtimex` (slew), or just expose the offset to your own time-stamp
logic.

</div>
</div>

### NTP vs PTP

NTP gets you to ~1-50 ms accuracy depending on network conditions.
For sub-millisecond and below, the answer is **PTP** (Precision
Time Protocol, IEEE 1588) which uses hardware timestamps in the NIC
driver. zero-io doesn't ship a PTP client — that's a different
beast (multicast, follow-up messages, BMCA, hardware support
required). Use `linuxptp` (`ptp4l` / `phc2sys`) at the OS level.

For application-level "what time does the exchange think it is",
NTP is plenty.

### Clock model

The library exposes an offset relative to your local clock — it
doesn't try to wrap a `MonotonicClock` abstraction around it. You
have :

- Your local `std::time::SystemTime` / `std::time::Instant`.
- The NTP-reported offset.
- The freedom to combine them as fits your app (often : timestamp
  events with `SystemTime` and apply offset only when reporting to
  external systems).

For high-frequency trading style "match exchange clock exactly",
you'd want PTP + hardware timestamps. NTP gets you within "the
exchange and I are within 30 ms agreement" which suffices for most
non-HFT workloads.

### What zero-io NTP doesn't do

- **Authentication** (NTPv4 keyed authentication, NTS) — not in
  v1. Public NTP servers don't auth ; if you need auth, use a
  private NTP daemon and read from it via Unix socket.
- **Server mode** — `zero-io` doesn't ship an NTP server. Run
  `chrony` or `ntpd` for that.
- **Leap second handling** — pass-through ; the library reports
  the leap-second flag in the response, your code decides what to
  do with it.
