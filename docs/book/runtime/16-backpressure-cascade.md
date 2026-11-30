## Backpressure cascade

> **Design preview.** This chapter describes the proposed end-to-end overload policies and public hooks.

Overload is inevitable on any production service. The runtime gives
you four pressure points, each with a default behavior and a hook to
override. The cascade flows pool → connection → listener → cluster ;
each level can absorb pressure or pass it upstream.

### The cascade overview

```
                         Cluster ingress (kernel ringbuf, BPF rate-limit)
                                          ▲
                                          │ pass up : flood detected
                              ┌───────────┴───────────┐
                              │                       │
                       Listener-level admission (refuse new accepts)
                                          ▲
                                          │ pass up : conn budget hit
                              ┌───────────┴───────────┐
                              │                       │
                      Connection-level shedding (close slow conns)
                                          ▲
                                          │ pass up : conn unhealthy
                              ┌───────────┴───────────┐
                              │                       │
                       Pool-level pressure (Event::PoolPressure)
                                          ▲
                                          │ first signal
                                          │
                                  Pool occupancy > 90%
```

Each level can absorb pressure (apply policy locally), or pass it
upstream. Default policy at every level is "drop with telemetry" —
your code escalates explicitly.

### Level 1 — Pool pressure

The first signal. Triggered when payload-pool occupancy crosses a
threshold (default 90% of `pool_slot_count`).

```rust
loop {
    io.poll(timeout)?;
    while let Some(ev) = io.next_event() {
        match ev {
            Event::PoolPressure { occupancy, threshold, slot_kind } => {
                metrics::pool_pressure.inc();
                if occupancy > 0.95 {
                    close_idle_connections(&mut io, 100);
                }
            }
            _ => {}
        }
    }
}
```

`Event::PoolPressure` fires once per `poll()` cycle as long as the
threshold is crossed. Carries occupancy ratio, threshold, and which
slot kind.

What you do : shed traffic upstream, close idle connections, refuse
new requests. The runtime won't grow the pool ; the signal is your
chance to apply policy.

### Level 2 — Connection-level shedding

When pool pressure persists or per-connection bandwidth misbehaves,
close offending connections.

The runtime tracks per-connection metrics :

```rust
let stats = io.conn_stats(conn);
// stats.bytes_in_unack — TCP / QUIC stream backlog
// stats.last_recv_at   — silent connection
// stats.cwnd, stats.rtt — TCP / QUIC congestion state
// stats.pool_slots_held — payloads outstanding for this conn
```

Default shedding criteria :

| Symptom | Default action |
|---|---|
| `pool_slots_held > 64` (handler isn't draining) | `close_graceful(conn, 1s)` |
| `bytes_in_unack > 10 MiB` (peer not reading TX) | `close_graceful(conn, 1s)` |
| `last_recv_at > 30s ago` and listener at 80% capacity | drop |

Override via the listen config :

```rust
io.tcp_listen_with(
    TcpListenConfig::new("0.0.0.0:8080".parse().unwrap())
        .max_pool_slots_per_conn(64)
        .max_unack_backlog(10 * 1024 * 1024)
        .idle_timeout(Duration::from_secs(30))
        .shed_policy(ShedPolicy::CloseGraceful)
)?;
```

`ShedPolicy` variants : `CloseGraceful` (drain TX, FIN, drop),
`CloseAbort` (RST immediately), `Refuse`.

### Level 3 — Listener-level admission

Past per-connection shedding, the next surface is "stop accepting new
work."

| Symptom | Default action |
|---|---|
| Per-listener active conns > 90% of `max_connections` | refuse `accept` ; kernel queue fills |
| Pool pressure persistent (3 consecutive cycles) | same |
| Cluster-wide pressure signal | propagated by dispatcher |

Override :

```rust
io.http_listen_with(
    HttpListenConfig::new("0.0.0.0:8080".parse().unwrap())
        .max_connections(10_000)
        .reject_policy(RejectPolicy::Http503Json {
            json_body: br#"{"error":"overload","retry_after":5}"#,
            retry_after_secs: 5,
        })
)?;
```

For HTTP specifically, `Http503Json` is a polite "overloaded, come
back later" response.

### Level 4 — Cluster ingress (kernel-stage)

The last line of defense, before packets even hit userspace.

For HTTP/UDP/QUIC : the runtime can install a BPF program at the
listener (sk_reuseport) that rate-limits per-IP-prefix.

```rust
ClusterConfig::default()
    .ingress_filter(IngressFilterConfig::default()
        .max_pps_per_ip(10_000)
        .max_new_conn_per_ip(100)
        .blocklist_size(100_000)
        .block_duration(Duration::from_secs(300)))
```

The filter builds a small per-IP token bucket in BPF, drops packets
over budget at XDP_DROP. For AF_XDP clusters, the same filter lives
in the XDP program attached to the NIC driver — drops happen before
the kernel network stack ever sees the packet.

What it can't do : application-layer rate limits (per-API-key,
per-user). Those are application-layer ; you wire a tower middleware
or a manual check inside your handler.

### Per-protocol cascade summary

| Protocol | Level 1 (pool) | Level 2 (conn) | Level 3 (listen) | Level 4 (cluster) |
|---|---|---|---|---|
| UDP | drop new datagrams | n/a (connectionless) | drop on rate-cap | XDP_DROP per-IP |
| QUIC | reject new streams | close conn (CONNECTION_CLOSE) | refuse new conns | XDP_DROP per-IP |
| TCP | (kernel slows window) | close (FIN or RST) | refuse accept | XDP_DROP / SYN cookies |
| HTTP | (uses TCP cascade) | (uses TCP cascade) | 503 reply | XDP_DROP per-IP |
| WebSocket | (uses TCP cascade) | (uses TCP cascade) | refuse Upgrade | XDP_DROP per-IP |

### Telemetry — what to watch

| Counter | What it tells you |
|---|---|
| `zero_io_pool_pressure_total` | Level 1 fires |
| `zero_io_conn_shed_total{reason}` | Level 2 fires |
| `zero_io_listen_reject_total{listener}` | Level 3 fires |
| `zero_io_ingress_drop_total{reason}` | Level 4 fires |
| `zero_io_pool_occupancy_ratio` | leading indicator (gauge) |
| `zero_io_conn_pool_slots_held{conn_id}` | per-conn pressure (high cardinality, opt-in) |

Cascade-firing should be rare in steady state. Spikes correlate with
real overload — alert on `pool_pressure_total > 0` for 1 minute.

### Anti-patterns

- **Catching `Event::PoolPressure` and ignoring it.** The signal is
  meant to drive policy.
- **Setting `max_connections` too high.** Past a threshold, more
  connections is more memory, more table lookups, more cascade
  pressure.
- **Disabling the ingress filter "to be safe".** Without level 4,
  abusive peers can saturate kernel softirq before any userspace
  check fires.
- **Per-IP rate limits at level 4 with NAT/CGNAT clients.** A whole
  ISP shows up as one IP. Use level 3 (per-API-key) for those.

### Custom levels

The cascade is not extensible at runtime. Application-layer pressure
goes inside your handler, not into the runtime.

**See also** : [pool system](../concepts/06-pool-system.md) for what fills up at
level 1 ; [adaptive runtime](15-adaptive-runtime.md) for why the
runtime doesn't auto-grow to relieve pressure ; [observability](../observability/01-observability.md)
for the metrics that fire ahead of cascade events ;
[multi-shard routing](11-multi-shard-routing.md) for level 4 routing
strategies.
