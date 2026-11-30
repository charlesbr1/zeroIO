## Observability

> **Design preview.** The crate has low-level counters and Linux profiling primitives. Exporters and the `Io` observability API are proposed.

Three surfaces : per-shard counters, per-cycle structured tracing
spans, and platform-native exporters (Prometheus, ETW, dtrace, BPF).
Pick by ops shape — if your existing infra is Prometheus, the runtime
exposes a Prometheus endpoint ; if you're on Windows, ETW is wired ;
on macOS, dtrace and Instruments work natively. None of these are
mandatory ; the runtime runs fine without anything observed.

### Layer 1 — Counters

Every shard exposes structured stats reads. They're cheap (atomic
loads) and safe to call from any thread :

```rust
let stats = io.stats();           // shard-wide, snapshot
println!("uring sq high-water:    {}", stats.uring.sq_high_water);
println!("pool occupancy ratio:   {:.3}", stats.pool.occupancy_ratio());
println!("conn count:             {}", stats.conn_count);
println!("rx pps (1s ema):        {}", stats.rx_pps_1s);
println!("tx pps (1s ema):        {}", stats.tx_pps_1s);
println!("dirty queue depth:      {}", stats.dirty_queue_depth);
```

The full surface :

| Group | Counters / gauges |
|---|---|
| `uring` (Linux) | `sq_high_water`, `cq_high_water`, `submissions`, `completions`, `failed_completions`, `enter_calls`, `enter_wait_time_us`, `napi_busy_polls` |
| `kqueue` (macOS) | `kevent_calls`, `kevent_changes`, `kevent_returned_events`, `wait_time_us` |
| `iocp` (Windows) | `gqcsex_calls`, `completions_dequeued`, `wait_time_us`, `rio_pending` |
| `pool` | `slot_count`, `slots_in_use`, `occupancy_ratio`, `slots_borrowed`, `slots_in_flight`, `slots_committed`, `pool_pressure_count` |
| `conn` | `conn_count`, `accept_total`, `close_total`, `close_graceful_total`, `close_abort_total`, `disconnect_by_reason{...}` |
| `traffic` | `rx_pps_1s`, `tx_pps_1s`, `rx_bytes_total`, `tx_bytes_total`, `dropped_packets{reason}` |
| `cascade` | `pool_pressure_total`, `conn_shed_total{reason}`, `listen_reject_total{listener}`, `ingress_drop_total{reason}` |
| `handler` | per-protocol : `quic_handshakes_total`, `http_requests_total`, `ws_messages_total`, `tcp_streams_total` |

Per-connection details (`io.conn_stats(conn_id)`) carry the same shape
plus connection-specific fields (RTT, cwnd, bytes-in-unack, peer
address) — opt-in because per-conn metrics have unbounded
cardinality.

### Layer 2 — Tracing spans

Structured spans via the `tracing` crate. Off by default ; opt-in via
the `tracing-uring` Cargo feature :

```toml
[dependencies]
zero-io = { version = "...", features = ["tracing-uring"] }
```

Spans emitted :

| Span | Attributes |
|---|---|
| `shard.poll` | `phase` (1-6), `timeout_ms`, `duration_us`, `events_drained` |
| `shard.handler` | `protocol`, `conn_id`, `event_kind`, `data_len`, `duration_us` |
| `pool.checkout` | `slot_kind`, `wait_us`, `pool_occupancy` |
| `pool.release` | `slot_kind`, `lifetime_us` |
| `conn.lifecycle` | `conn_id`, `peer`, `protocol`, `accept_at`, `close_at`, `close_reason` |
| `cluster.dispatch` | `from_shard`, `to_shard`, `relay_us`, `kind` (when DcidDispatch active) |

Wire to `tracing-subscriber` per your stack :

```rust
use tracing_subscriber::{fmt, EnvFilter};

tracing_subscriber::registry()
    .with(EnvFilter::from_default_env())   // RUST_LOG=zero_io=info
    .with(fmt::layer().json())              // structured stdout
    .init();
```

Span-level overhead is non-trivial (low-µs per span). The runtime
gates it behind a feature flag so the default zero-alloc / zero-lock
hot path stays clean.

### Layer 3 — Prometheus

The proposed `zero-io-prometheus` companion would expose a `/metrics` endpoint
that's already wired to Layer 1 counters :

```rust
use zero_io_prometheus::PrometheusExporter;

let exporter = PrometheusExporter::new(&io)?;
io.http_listen_with(
    HttpListenConfig::new("127.0.0.1:9090".parse().unwrap())
        .handler(exporter.handler())
)?;
```

Metric names follow Prometheus conventions — `zero_io_<group>_<name>`,
labels for low-cardinality dimensions only (shard id, listener,
protocol). The design keeps connection, user, and request identifiers in
tracing spans because each unique metric label combination creates another
time series.

For multi-shard clusters, the exporter aggregates across shards by
default ; pass `PrometheusExporter::per_shard(true)` to expose each
shard separately (label `shard_id`).

### Layer 3a — ETW (Windows)

The Windows backend emits ETW (Event Tracing for Windows) providers
under the GUID `zero-io.runtime`. Capture with :

```text
> wpr -start GeneralProfile -filemode
> .\your-binary.exe
> wpr -stop trace.etl
```

Open in Windows Performance Analyzer (WPA). Spans appear as
"zero-io.runtime" generic events with structured attributes.

The runtime emits ETW unconditionally on Windows — there's no
performance-relevant cost when nobody's listening.

### Layer 3b — dtrace (macOS)

Native dtrace probes under the `zero-io` provider :

```text
$ sudo dtrace -n 'zero-io*::: { @[probefunc] = count(); }' -p $(pgrep your-binary)
```

Apple Instruments imports dtrace traces directly ; that's the
recommended GUI for macOS profiling.

### Layer 3c — BPF / USDT (Linux)

The runtime defines USDT (User Statically Defined Tracing) probes
that `bpftrace` hooks into without any code change :

```text
# count poll() cycles per shard per second
$ sudo bpftrace -e 'usdt:./your-binary:zero-io:shard_poll_enter
                    { @[args->shard_id] = count(); }
                    interval:s:1 { print(@); clear(@); }'

# track p99 poll-cycle latency
$ sudo bpftrace -e 'usdt:./your-binary:zero-io:shard_poll_enter
                    { @ts[args->shard_id] = nsecs; }
                  usdt:./your-binary:zero-io:shard_poll_exit
                    { @lat = hist(nsecs - @ts[args->shard_id]); delete(@ts[args->shard_id]); }'
```

Available probes :

| Probe | Args |
|---|---|
| `zero-io:shard_poll_enter` | `shard_id`, `timeout_us` |
| `zero-io:shard_poll_exit` | `shard_id`, `events_drained` |
| `zero-io:pool_pressure` | `shard_id`, `occupancy_ratio_x1000` |
| `zero-io:conn_accept` | `shard_id`, `conn_id`, `peer_ip_v4`, `peer_port` |
| `zero-io:conn_close` | `shard_id`, `conn_id`, `reason` |

USDT probes are a few-ns cost when nobody's tracing, free when
inactive.

### Layer 4 — OpenTelemetry

The `zero-io-otel` crate adapts Layer 2 spans to OpenTelemetry's
trace API :

```rust
use opentelemetry::global;
use zero_io_otel::OtelLayer;

let tracer = init_otel_pipeline();
tracing_subscriber::registry()
    .with(OtelLayer::new(tracer))
    .with(EnvFilter::from_default_env())
    .init();
```

Same span schema as Layer 2, exported via OTLP.

### Cardinality budget — the unwritten rule

Don't add labels with unbounded cardinality (per-user, per-IP, per-
request). Production TSDB storage cost grows quadratically with
cardinality, and unbounded labels are how on-call gets paged at 3 AM
about disk-full alerts.

Per-conn / per-request observability lives in tracing (sampled), not
in metrics (aggregated).

### Suggested alerting

Three-alert minimum :

| Alert | Threshold | Why |
|---|---|---|
| `pool_pressure_total > 0 for 1m` | First level of cascade firing | Real overload, not transient |
| `listen_reject_total > 0 for 30s` | Third level firing | Service genuinely refusing work |
| `shard_poll_p99 > 100ms` | Shard-level stall | Handler doing work it shouldn't |

Plus the standard golden-signals (request rate, error rate, p99
latency) per protocol — those come from Layer 1 counters via
Prometheus.

**See also** : [profiling](02-profiling.md) for the diagnostic side
of the same observability surface ; [backpressure cascade](../runtime/16-backpressure-cascade.md)
for the events these metrics correlate with ; [adaptive runtime](../runtime/15-adaptive-runtime.md)
for the boot-time decisions logged once.
