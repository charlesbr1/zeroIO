## Benchmarks methodology

> 🚧 **Numbers pending.** The benchmark CI gate ([step 172.9b](20-roadmap.md))
> isn't fully wired yet. This page documents *how* we'll measure once it
> lands, so the numbers we publish later are reproducible and can be
> challenged.

The "zero-io is faster than X" claim has to be backed by reproducible numbers
on a documented machine, with documented commands, against documented peers.
Everything else is marketing.

### What we measure

Three classes of metrics, each with its own gate :

#### Throughput

- **UDP echo pps** — single shard, 1500 B payload, loopback. We compare
  against : raw `recvmsg` / `sendmsg` C code (the kernel ceiling), `tokio::
  net::UdpSocket`, `mio` directly.
- **QUIC datagram round-trip** — single connection, single dgram, RTT
  measured ns-precision via TSC. Peer : `quinn` 0.11.
- **QUIC stream 1 MB transfer** — single bidi stream, 1 MiB payload, time
  from `open_bi()` to `recv` complete. Peer : `quinn` 0.11.
- **HTTP "Hello world"** — req/sec on a 1-byte response over keep-alive.
  Peer : `nginx`, `hyper`, `actix-web`. nginx is the reference.
- **HTTP 1 KB JSON** — typical API workload. Same peers.
- **HTTP 1 MB file download** — both cleartext and HTTPS (with kTLS where
  applicable). Tests `splice` + zero-copy file serving. Peer : `nginx`.
- **Reverse proxy relay** — accept TCP, connect upstream, forward bytes.
  Tests `splice`. Peer : `haproxy` 2.8+, `envoy`.
- **WebSocket fan-out** — N subscribers receive M messages/sec from one
  publisher. Tests pool capacity and `share_into` GRO. Peer : `tokio-
  tungstenite`-based ws server.

#### Latency

- **p50 / p99 / p99.9 / p99.99** of every throughput scenario, measured
  on the *receiving* side at server-handler entry, not at the wire.
- **Tail latency under load** — same scenarios at 80%, 90%, 95% of the
  max throughput. Tail behavior is where async runtimes typically lose.
- **Cold-start latency** — connection establishment time (TLS handshake
  included). Peer same as throughput.

#### Resource

- **Allocs / 100 ticks** — counting allocator wrapped around a 10-second
  steady-state run. Target : **exactly 0** for the protocol matrix.
  Gating in CI.
- **Memcpy / packet** — eBPF tracepoint on `__memcpy` / `memmove`,
  filtered to the application's threads. Target : **exactly 0** for RX,
  exactly 1 for TX (the unavoidable user→pool slot copy). Gating in CI.
- **RSS / 1k connections** — process memory after 1k idle connections,
  steady state. Peer same as throughput.
- **CPU per Mbps** — userspace + softirq + kernel time per Mbps of
  throughput. Lower is better. Tells us whether wins come from less work
  or just batching better.

### Reference machine

- **CPU** : AMD EPYC 9554 (64 cores Zen 4) or Intel Xeon Gold 6438Y+ (32
  cores Sapphire Rapids).
- **RAM** : 256 GiB DDR5-4800.
- **NIC** : 100GbE Mellanox ConnectX-6 Dx (XDP native mode).
- **OS** : Ubuntu 24.04 LTS (kernel 6.8 with our patched 6.7+ feature
  matrix).
- **rustc** : pinned (will publish exact version with each benchmark
  release).

The hardware spec is published with every benchmark run. Numbers from a
different machine are different numbers ; we don't claim universality.

### How to reproduce

```bash
# Clone the repo
$ git clone <repo>
$ cd zero-io

# Set up the kernel
$ uname -r       # must be ≥ 6.7
$ sysctl net.core.rmem_max=67108864 net.core.wmem_max=67108864

# Run the bench suite
$ cargo bench --bench full_matrix

# Each scenario emits criterion output + a JSON dump.
# Compare against baselines :
$ scripts/bench-regression.sh
```

`bench-regression.sh` checks each scenario against the baseline (per
scenario, e.g., 15% margin for UDP echo, 20% for QUIC streams) and fails
the gate if regression > margin.

### What the gates assert

Two CI gates :

1. **Numerical regression** — each benchmark must be within X% of its
   committed baseline (margin per-scenario). PRs that regress block.
2. **Zero-alloc / zero-memcpy proof** — `zero_alloc_proof` test asserts
   exactly 0 allocs over a steady-state workload ; `memcpy_proof` asserts
   exactly the structural minimum memcpys. Either nonzero blocks the PR.

The numerical regression gate prevents perf rot. The zero-alloc / zero-
memcpy gate prevents *structural* perf rot — even if the new code is
1 ns faster on average, it can't introduce an alloc or a memcpy.

### What we don't measure

- **Synthetic micro-benchmarks of the runtime alone** — they don't tell
  you anything about real workloads. We bench against real peers.
- **"How fast is my hello world"** — `nginx` will always look great
  there because hello-world is `sendfile` of a static file. We bench
  scenarios that hit *actual* network code paths.
- **GC pauses** — there are none. (No GC.) But we still measure tail
  latency, because allocator behavior on tokio causes equivalent pauses.

### What gets published

When the gate is green :

- A markdown table per scenario, with median + p99 + p99.9 + std-dev
  across N runs.
- A flame graph for the hot scenarios.
- A `cargo bench` invocation that reproduces the run.
- A note on what changed since last publication.

The [migration guide](../migration/42-from-quinn.md) illustrates potential
trade-offs. Performance comparisons require measurements from the protocol,
kernel, and hardware being tested.
