## Benchmark guide

The repository contains Criterion microbenchmarks and a counting-allocator test. Each benchmark isolates a specific component. End-to-end network tests measure a different scope and need defined peers, traffic, and hardware.

### Run the included benchmarks

Run from the repository root on Linux with the [build prerequisites](../../../README.md#build-and-inspect-the-api). The commands below use the locked dependencies.

```sh
cargo +stable bench --locked --features test-mock --bench bench_udp_rx --bench bench_udp_tx
cargo +stable bench --locked --bench h3_send_response
cargo +stable bench --locked --bench pool_bulk_vs_single --bench ring_throughput
cargo +stable test --locked --test zero_alloc_proof -- --test-threads=1
```

| Target | What it measures | Requirements |
| --- | --- | --- |
| `bench_udp_rx`, `bench_udp_tx` | Mock-backend descriptor transit, slot acquisition and submission, and completion draining, including batches | `test-mock` |
| `slot_transitions`, `bench_shared_read` | Packet-slot lifecycle transitions and shared read operations | `test-mock` |
| `pool_bulk_vs_single` | Individual and bulk slot acquisition and concurrent pool contention | Default feature set |
| `ring_throughput`, `treiber_concurrency` | Queue and free-list operations under different producer and consumer workloads | Default feature set |
| `h3_send_response` | Response header handling with and without a reusable buffer on prepared HTTP/3 streams. Session setup and handshakes are outside the timed region. | Default feature set |
| `habss_drain_overhead`, `pool_adaptive_overhead` | Control operations for UDP buffer replenishment and adaptive pool sizing | Linux. Pool adaptation uses `pool-adaptive`, enabled by default. |
| `pmu_snapshot_vs_snapshot_hot` | Performance counter snapshot access paths | Linux, `test-fixtures`, and host access to the required PMU facilities. Unsupported cases can be skipped. |
| `zero_alloc_proof` | Allocation counting after setup in selected counter updates and statistics snapshots | Run with `cargo test` |

The UDP targets execute reusable packet and completion code in-process through `MockBackend`. They isolate CPU-side transport operations for profiling and regression checks. Inspect the individual benchmark source for the work timed in each case.

### Compare repeated measurements

Use the same machine, Rust toolchain, Cargo options, and workload for the baseline and candidate. Record the exact commit, Rust version, CPU model, kernel, feature set, and Criterion command. Capture the run conditions, including CPU frequency policy and competing work, and compare estimates together with their confidence intervals. Criterion stores reports and estimates under `target/criterion/` by default.

Use the [comparison utility](../../../scripts/bench_check_thresholds.py) with Python 3 to capture a baseline after a reference run and compare it after rerunning the same targets on your candidate. Supply `--criterion-dir` to read a different report directory. Use reports from the intended targets because the tool reads every current estimate from that directory.

```sh
python3 scripts/bench_check_thresholds.py capture target/zeroio-baseline.json
# Rerun the same benchmark targets on the candidate revision.
python3 scripts/bench_check_thresholds.py compare target/zeroio-baseline.json
```

The comparison flags a regression when the candidate's lower confidence bound exceeds the reference's upper bound by more than the scenario tolerance. Missing data produces a distinct error. Keep the run conditions with any results you publish.

For profiling with optimized code and debug symbols, use `cargo +stable build --locked --profile release-with-debug`.

### End-to-end measurement plan

An end-to-end experiment should report packet or request throughput, latency percentiles under a stated offered load, resource use per connection, and setup and teardown costs. Record the packet or stream size, NIC and driver, offloads, socket settings, shard count, peer implementation, and whether the test used loopback or physical interfaces. Measure allocations, copies, and kernel activity at the boundaries relevant to the protocol under test.

The [roadmap](20-roadmap.md) identifies the protocols available for integration and the planned APIs. Use equivalent traffic and semantics when comparing a protocol with another library or server.
