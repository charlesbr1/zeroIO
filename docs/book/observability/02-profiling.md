## Profiling

> **Design preview.** The Linux profiling techniques are useful independently. Commands and examples depending on proposed ZeroIO configuration, counters, or exporters illustrate the design.

When the service is slower than expected, profiling triages where the
time is going. The runtime is built so the answer is usually
findable in three steps : **CPU → syscalls → allocations**, in that
order.

### The three-step triage

```
                    Service slower than SLO
                            │
                ┌───────────┴───────────┐
                │ 1. Is CPU saturated ? │
                └───────────┬───────────┘
                            │
              YES → flamegraph           │  NO → step 2
                    (perf record)        │
                                         │
                ┌────────────────────────┴───────────────────────┐
                │ 2. Are we waiting on syscalls or on the kernel ?│
                └────────────────────────┬───────────────────────┘
                                         │
                YES → strace / bpftrace  │  NO → step 3
                      io_uring tracepoints
                                         │
                ┌────────────────────────┴───────────────────────┐
                │ 3. Is allocation in the hot path ?              │
                └────────────────────────┬───────────────────────┘
                                         │
                YES → heaptrack / dhat   │  NO → it's in your handler logic
                      `zero_alloc_proof` │       — protocol-specific tracing
                      bench gate         │
```

90% of "service feels slow" issues fall in step 1 or step 3.

### Step 1 — CPU bound

**`top` / `top -H`** — first look. If one core is at 100% in
`zero-io-shard-N`, you're CPU bound on that shard. If kernel softirq
is high (`%si` column), io_uring is busy — try GSO/GRO, or migrate
to AF_XDP.

**`perf top -p $(pidof your-binary)`** — live sampling. Shows top
functions by CPU time. The runtime emits frame pointers (`-C
force-frame-pointers=yes`) so stacks resolve cleanly.

**`perf record -g -p $(pidof your-binary) -- sleep 30 ; perf report`**
— sampled trace, walks call graphs.

**Flamegraphs** :

```bash
$ perf record -F 99 -g -p $(pidof your-binary) -- sleep 30
$ perf script | stackcollapse-perf.pl | flamegraph.pl > flame.svg
```

Look for : (a) tall stacks in your handler — that's the hot path ;
(b) wide bases in `__memcpy` — somebody's allocating ; (c) wide bases
in `_raw_spin_lock` — kernel-side contention.

### Step 2 — Syscall bound

If CPU isn't saturated but throughput is bounded, the shard might be
spending too much time in syscalls.

**`strace -c -p $(pidof your-binary)`** — counts syscalls. With
io_uring + SQPOLL, you'd expect `io_uring_enter` to be entirely
absent ; lots of `recvmsg` / `sendmsg` directly means the runtime
isn't in io_uring mode.

**`perf trace -p $(pidof your-binary)`** — same, with timing per
syscall.

**`bpftrace` for io_uring tracepoints** — the most precise tool :

```bash
# Count completions by op type
$ sudo bpftrace -e '
  tracepoint:io_uring:io_uring_complete
  { @[args->op] = count(); }
  interval:s:5 { print(@); clear(@); }'

# Latency histogram per io_uring op (submit-to-complete)
$ sudo bpftrace -e '
  tracepoint:io_uring:io_uring_submit_sqe { @start[tid, args->user_data] = nsecs; }
  tracepoint:io_uring:io_uring_complete
  / @start[tid, args->user_data] /
  { @lat[args->op] = hist(nsecs - @start[tid, args->user_data]);
    delete(@start[tid, args->user_data]); }'
```

If a specific op has a long-tail latency, the kernel is the
bottleneck — likely NIC queue depth, IRQ affinity, or softirq
starvation.

**USDT probes** — runtime-emitted, no setup needed beyond `bpftrace`.
See [observability — Layer 3c](01-observability.md) for the probe
list.

### Step 3 — Allocation bound

If CPU is fine and syscalls are fine but throughput is bounded, an
allocation in the hot path is the most common culprit.

**`zero_alloc_proof` (CI gate, your handler)** — adapt for your
handler :

```rust
#[test]
fn my_handler_zero_alloc() {
    let mut io = Io::new(Config::default()).unwrap();
    // … warm up …
    let baseline = COUNTER.alloc_count.load(Ordering::Relaxed);
    run_test_workload(&mut io, 1000);
    let after = COUNTER.alloc_count.load(Ordering::Relaxed);
    assert_eq!(after - baseline, 0, "handler allocated on hot path");
}
```

Any non-zero delta is a regression.

**`heaptrack ./your-binary`** — records every allocation, lets you
explore by call stack. Slow (10x+) but exhaustive.

**`dhat` (Rust crate)** — lower overhead than heaptrack for
production-shape profiling.

**Allocator-aware tracing** — wire a counting allocator just for the
hot path :

```rust
let baseline = ALLOC_COUNT.load(Ordering::Relaxed);
// … one poll cycle …
let delta = ALLOC_COUNT.load(Ordering::Relaxed) - baseline;
if delta > 0 {
    eprintln!("allocs in poll cycle: {delta}");
}
```

### Per-backend profiling specifics

#### io_uring (Linux Tier 1)

- **`/proc/$pid/fdinfo/<n>`** for the io_uring ring fds — per-ring
  stats : SQ size, CQ size, head/tail, op counts.
- **`bpftool prog show`** to list attached BPF programs (sk_reuseport,
  xdp, ingress filter).
- **`bpftrace`** tracepoints under `io_uring:*`.

#### AF_XDP (Linux Tier 1 opt-in)

XDP runs *before* the kernel network stack. Standard tools don't see
it :

- **`xdpdump -i eth0`** instead of `tcpdump`.
- **`bpftool map dump`** for `xsk_map` state, dropped counters,
  redirect counters.
- **`ethtool -S eth0 | grep xdp`** for NIC-driver XDP counters.

#### kqueue (macOS Tier 2)

- **Instruments — Time Profiler / System Trace** — Apple's profiling
  GUI.
- **`dtrace -n 'syscall:::entry / pid == $target /'`**.
- **Activity Monitor** — quick first look.

#### RIO + IOCP (Windows Tier 3)

- **Windows Performance Recorder (WPR)** + Windows Performance
  Analyzer (WPA) — record an `.etl` trace, open in WPA. Runtime
  emits ETW under `zero-io.runtime`.
- **PerfView** for callstack flamegraphs from ETW.
- **Process Explorer** + **Process Monitor** for syscall-level traces.

### Latency histograms

Average latency lies. Always profile p99, p99.9, p99.99 — the tail is
where SLOs live and die. The runtime emits per-handler histograms via
the `histogram-ddsketch` crate when `tracing-uring` is on :

```rust
let hist = io.handler_latency_hist("http");
println!("p50 = {} us", hist.value_at_quantile(0.50));
println!("p99 = {} us", hist.value_at_quantile(0.99));
println!("p99.9 = {} us", hist.value_at_quantile(0.999));
```

### Continuous profiling

In-prod profiling, sampled lightly :

- **Parca** / **parca-agent** — eBPF-based continuous CPU profiling.
- **Pyroscope** — similar shape, supports Rust native via
  `pyroscope-agent`.
- **OpenTelemetry profiles** (in development as of 2026).

For "what was the p99 hot path last Tuesday at 3 PM", continuous
profiling answers and ad-hoc profiling can't.

### When the runtime is the bottleneck (rare)

Most "the runtime is slow" reports turn out to be handler issues. If
the flamegraph genuinely shows runtime functions dominating :

1. **`runtime::poll_cycle`** wide → too-tight `poll(Duration::ZERO)`
   loop. Either use a finite timeout or accept the full-core cost.
2. **`pool::checkout`** wide → pool pressure, see
   [backpressure cascade](../runtime/16-backpressure-cascade.md).
3. **`mpsc::send` / `IoHandle`** wide → too many cross-thread sends,
   batch in your async producer.
4. **`tracing_subscriber::*`** wide → tracing layer overhead, drop
   `tracing-uring` for production.

If the wide function is in a kernel-side stack (softirq, ksoftirqd,
io_wq), it's a kernel-tuning issue — IRQ affinity, NIC offload
settings, or the wrong backend choice.

### Quick recipes (copy-paste)

```bash
# Top CPU functions, live (5s sample)
sudo perf top -p $(pgrep your-binary)

# Flamegraph from a 30s trace
sudo perf record -F 99 -g -p $(pgrep your-binary) -- sleep 30 \
  && perf script | stackcollapse-perf.pl | flamegraph.pl > flame.svg

# Syscall summary
sudo strace -c -p $(pgrep your-binary)

# io_uring submit-to-complete latency, per-op histogram
sudo bpftrace ./scripts/uring-latency.bt

# AF_XDP packet capture
sudo xdpdump -i eth0 -w trace.pcap
```

**See also** : [observability](01-observability.md) for the per-shard
counter / tracing surface that profiling builds on top of ;
[wait strategies](../runtime/14-wait-strategies.md) for the SQPOLL / NAPI knobs
profiling helps you tune ; [benchmarks methodology](../reference/23-benchmarks.md)
for how the project's own perf gate works.
