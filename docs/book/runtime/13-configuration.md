## Configuration

> **Design preview.** This chapter describes the proposed user-facing configuration API, including TOML and environment overrides.

Most knobs are auto-tuned. When you need to override, the runtime
provides three layers — TOML on disk, env vars, programmatic `Config`
— with later layers winning over earlier. Every effective value is
logged at boot so you always know what's auto, what's overridden, and
what the resolved number was.

### The three layers (later wins)

```
1. TOML file               (zero_io.toml or path passed to Config::from_toml)
2. env vars                (ZERO_IO_*  e.g. ZERO_IO_POOL_SLOT_COUNT=8192)
3. programmatic builder    (Config::default().pool_slot_count(8192))
```

Reading order : TOML deserializes into a `Config` (auto where missing),
env vars override matching fields, the programmatic builder overrides
both.

### `Effective<T>` — the auto / override pattern

Every tunable that has an "auto" mode (typically `0` for counts, `[]`
for lists) returns an `Effective<T>` at boot :

```rust
pub struct Effective<T> {
    pub value: T,
    pub source: Source,            // Auto | Override
}
```

Boot logs every tunable with its source :

```text
zero-io: pool_slot_count          = 4096   (auto, from RAM × 0.05)
zero-io: tokio_worker_threads     = 16     (auto, num_cpus)
zero-io: sqpoll_idle_ms           = 50     (override, env=ZERO_IO_SQPOLL_IDLE_MS)
zero-io: udp_endpoint.so_rcvbuf   = 8 MiB  (override, programmatic)
zero-io: timer_wheel.granularity  = 1 ms   (auto, default)
```

Any production incident starts here — the source field tells you
whether a value came from the deploy config or fell back to auto.

### Auto-tuning rules (the most-asked ones)

| Tunable | Auto rule |
|---|---|
| `pool_slot_count` | `min(2^16, max(1024, RAM × 0.05 / slot_size))` |
| `pool_slot_size` | 1500 B (UDP/QUIC) or 4096 B (TCP) per backend |
| `tokio_worker_threads` | `num_cpus` |
| `tokio_max_blocking_threads` | 512 |
| `alert_threads` | `num_cpus / 2` (capped at `max_alert_threads`, default 256) |
| `network_shard_threads` | `num_cpus` |
| `datagram_send_buffer_size` | `RAM × 0.6 × 0.55 / num_clients`, clamped [16 KiB, 256 KiB] |
| `critical_channel_capacity` | `RAM × 0.6 × 0.30 / num_clients / 4 KiB`, clamped [64, 4096] |
| `cpu_affinity` | true if cluster, false if single shard |
| `numa_aware` | true if multi-socket detected |
| `napi_busy_poll` | off by default ; opt-in for HFT-style latency |

Boot validation refuses overlapping pinning sets (5 forbidden
combinations checked) and refuses settings that would saturate the
shard's address space.

### TOML reference

```toml
# zero_io.toml
[runtime]
pool_slot_count   = 8192          # 0 = auto
pool_slot_size    = 1500          # bytes per slot
shard_count       = 4             # 0 = auto (num_cpus)
cpu_affinity      = true
numa_aware        = true

[runtime.uring]
sqpoll            = true
sqpoll_idle_ms    = 50
sqpoll_cpu        = 3
napi_busy_poll_us = 50            # 0 = off

[runtime.timers]
wheel_buckets     = 64
granularity_ms    = 1

[userspace_tcp]                    # opt-in per-port userspace TCP stack
enabled           = false
enabled_ports     = []             # [9080, 9443]

[ingress_filter]                   # optional pre-protocol DDoS guard
enabled           = true
max_pps_per_ip    = 10000
blocklist_size    = 100000
```

Load with :

```rust
let cfg = Config::from_toml("/etc/zero-io.toml")?;
let mut io = Io::new(cfg)?;
```

### Env var overrides

Convention : `ZERO_IO_<UPPER_SNAKE>` matches `runtime.<lower_snake>`.
Nested keys use `__` :

```bash
ZERO_IO_POOL_SLOT_COUNT=8192 \
ZERO_IO_URING__SQPOLL=true \
ZERO_IO_URING__SQPOLL_IDLE_MS=50 \
./your-binary
```

Env vars are read once at `Io::new` ; runtime changes don't take
effect.

### Programmatic API

```rust
let cfg = Config::default()
    .pool_slot_count(8192)
    .with_uring(|u| u
        .sqpoll(true)
        .sqpoll_idle_ms(50)
        .napi_busy_poll(Duration::from_micros(50)))
    .udp_endpoint(|e| e
        .gso(true)
        .gro(true)
        .so_rcvbuf(64 * 1024 * 1024))
    .with_ingress_filter(|f| f
        .max_pps_per_ip(10_000)
        .max_new_conn_per_ip(100));
```

Fields you don't touch stay at their auto-resolved value.

### Per-shard overrides in clusters

```rust
let cluster = IoCluster::new(ClusterConfig {
    shard_count: 8,
    base: Config::default().pool_slot_count(4096),
    overrides: ShardOverrides::new()
        .for_shard(0, |c| c.with_uring(|u| u.napi_busy_poll(Duration::ZERO)))
        .for_shard(7, |c| c.with_uring(|u| u.napi_busy_poll(Duration::from_micros(100)))),
    ..Default::default()
})?;
```

Shard 0 here might be the netlink-handling shard (no busy-poll, low
CPU); shard 7 is an HFT-latency shard (busy-poll on, full core).

### `Config::small()` for embedded

```rust
let cfg = Config::small();    // ~5 MiB runtime memory floor
```

Proposed defaults for small embedded Linux systems:

| Field | Default | `Config::small()` |
|---|---|---|
| `pool_slot_count` | auto (RAM × 0.05) | 256 |
| `pool_slot_size` | 1500 / 4096 | 1500 |
| `tokio_worker_threads` | num_cpus | 1 |
| `cpu_affinity` | auto | false (single-core boards) |
| `napi_busy_poll` | off | off (CPU budget too tight) |
| `tracing_uring` | off | off |

### Hot-reload — what's reloadable

Most config is static — set at `Io::new`, never changes. A few specific
things accept hot reload via signal or admin socket :

- **TLS certs** via `cert_hot_reload(endpoint, &cert, &key)` — see
  [TLS hot-reload](../recipes/43-tls-hot-reload.md).
- **Ingress filter blocklist** — additions / deletions take effect on
  next packet.
- **Per-port userspace-TCP opt-in** — SIGHUP triggers re-read of
  `[userspace_tcp] enabled_ports`.
- **Log level** via `tracing` env filter — runtime changes via
  `RUST_LOG=...` reload supported if `tracing-subscriber` reload
  layer is wired.

What's NOT hot-reloadable :
- Shard count, pool slot count / size, ring depth — restart needed.
- io_uring features (SQPOLL, NAPI) — restart needed.
- Backend choice (io_uring vs AF_XDP) — restart needed.

### Showing the effective config

```bash
$ ./your-binary --show-config
zero-io effective configuration:
  runtime.pool_slot_count   = 4096   (auto, RAM × 0.05)
  runtime.tokio_workers     = 16     (auto, num_cpus)
  runtime.shard_count       = 4      (override, programmatic)
  runtime.cpu_affinity      = true   (auto, cluster)
  runtime.uring.sqpoll      = true   (override, env)
  runtime.uring.napi_busy_poll = 50us (override, programmatic)
```

`--show-config` exits without starting the runtime ; useful to verify
deploy-time TOML / env interpretation before turning on traffic.

**See also** : [adaptive runtime](15-adaptive-runtime.md) for what the
runtime tunes dynamically vs at boot ; [wait strategies](14-wait-strategies.md)
for the SQPOLL / NAPI / timeout decision ; [backpressure cascade](16-backpressure-cascade.md)
for the per-protocol overload thresholds the config knobs control.
