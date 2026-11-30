//! §172.12.3.4 — `PoolAdaptiveController` cold-tick overhead microbench.
//!
//! Two scenarios bound the cost the `pool-adaptive` feature adds to the
//! shard's 1 Hz cold tick (`UringUdpBound::cold_tick_1hz` →
//! `pool_adaptive_tick` → `PoolAdaptiveController::{should_fire,tick}`) :
//!
//! - **`pool_adaptive_tick/{adaptive,static}`** (latency, adaptive-vs-static)
//!   — the cost of one FIRED controller tick. The `adaptive` group runs the
//!   real public `tick()` (per-tier scan → `decide_tier` → publish CL12
//!   gauges) ; the `static` group runs the same `tick()` on a runtime
//!   Static-mode controller (which early-returns after `reschedule_next_check`).
//!   The delta is the per-fired-tick Adaptive-vs-Static runtime-mode overhead
//!   (NOT the feature-absent cost — with `pool-adaptive` compiled off there is
//!   no `tick()` call at all in `cold_tick_1hz`). PSI is injected as 0
//!   deterministically (the controller is built with `has_psi = false`, so
//!   `tick()` takes the `pressure = None` → `map_or(0, …)` branch and issues
//!   NO `/proc/pressure/memory` syscall) ; resizes are debounced off
//!   (`min_reconfigure_interval_ns = u64::MAX`) so every iteration runs the
//!   identical steady-state decision path with no cold-path register churn.
//!
//! - **`pool_adaptive_idle/should_fire_skip`** (cold-tick idle overhead) —
//!   the cost of the `should_fire` gate that runs on EVERY cold tick. At
//!   idle PSI the controller polls on the 10 s cadence, so 9 of every 10
//!   cold ticks `should_fire` returns `false` and the tick is SKIPPED (no
//!   PSI read, no per-tier scan). This measures that skip path (one u64
//!   field load + compare). With a 1 Hz cold tick, even a 100 ns gate is a
//!   `100e-9 / 1 s = 1e-7` fraction (= 0.00001 %) of the tick budget — three
//!   orders of magnitude under the `< 0.01 %` (= 1e-4 fraction) design target.
//!   The amortised idle overhead is `(9 × should_fire + 1 × fired_tick) / 10`,
//!   both terms measured here / in the `adaptive` group above and both ≪ the
//!   budget.
//!
//! Per direct testing of production code : both scenarios drive the REAL
//! production entry points (`PoolAdaptiveController::{new,tick,should_fire}`)
//! — no handwritten mirror, no test-only shim (the `has_psi = false`
//! construction makes the public `tick()` deterministic without exposing
//! private internals).
//!
//! ## Methodology notes (what these numbers do and do NOT include)
//!
//! - **PSI-read cost is EXCLUDED** (`has_psi = false`). On a PSI-capable host
//!   a fired Adaptive tick additionally pays a `/proc/pressure/memory`
//!   `lseek + read` (`base::psi::PsiReader::some_avg10`, ~2 syscalls, < 1 µs) —
//!   which DOMINATES the ~19 ns decision cost. The `< 0.01 %` budget still
//!   holds with the PSI read restored : `< 1 µs` once per fired tick, and at
//!   idle the 10 s poll cadence amortises it to `~1e-7` of the 1 Hz cold-tick
//!   budget. The bench isolates the syscall-free decision path so the
//!   Adaptive-vs-Static delta is deterministic + reproducible.
//! - **"latency" is criterion mean/median, not p99.** Criterion's default
//!   estimate has no percentile ; for a sub-20 ns cold-path tick fired ≤ 1×/s
//!   the p99 tail is immaterial (≪ budget either way), so extracting a p99
//!   would add raw-sample machinery for no signal. Mean is the reported metric.
//! - **The `adaptive` group measures the SHRINK-decision branch.** With zero
//!   checkouts (`used = 0 ⇒ pct = 0 < shrink_watermark`) `decide_tier` routes
//!   to shrink, which does NOT call the O(16) `sustained()` back-walk the
//!   grow-decision branch does — so ~19 ns slightly UNDER-estimates a
//!   grow-decision tick. Immaterial at this magnitude.
//!
//! Per benchmark CPU isolation : run with `-j $(($(nproc) - 1))` ; the
//! `bench-regression.sh` wrapper performs the `ps` audit pre + post.
//!
//! ## Invocation
//!
//! ```bash
//! cargo bench -p charting-transport --bench pool_adaptive_overhead
//! ```
//!
//! (the `pool-adaptive` feature is default-on ; `required-features` skips the
//! bench under `--no-default-features` without it.)

#[cfg(all(target_os = "linux", feature = "pool-adaptive"))]
mod linux_pool_adaptive {
    use zero_io::base::pool::adaptive::PoolAdaptiveController;
    use zero_io::base::pool::{PayloadPoolConfig, TieredPayloadPool};
    use zero_io::io::config::{
        PoolAdaptiveConfig, PoolAdaptiveMode, Toggle, UringCoreConfig,
    };
    use zero_io::io::linux_uring::capabilities::KernelCapabilities;
    use zero_io::io::linux_uring::{UringCore, MIN_IO_URING_ENTRIES};
    use zero_io::io::stats::IoStats;
    use criterion::{black_box, Criterion};

    /// Fixed monotonic timestamp fed to every `tick`/`should_fire` call (1 s in
    /// ns). With `last_resize_ns = 0` and `min_reconfigure_interval_ns =
    /// u64::MAX` this is always inside the debounce window, so no iteration
    /// fires an actual grow/shrink — the measured cost is the steady-state
    /// decision + publish path only.
    const NOW_NS: u64 = 1_000_000_000;

    /// Adaptive config with resizes debounced OFF (`u64::MAX`) so `tick()`
    /// exercises the full per-tier decision every iteration without cold-path
    /// register-buffer churn. `has_psi = false` at construction ⇒ no PSI
    /// syscall (injected 0). NOTE the default `shrink_sustained_ticks = 30`
    /// means `decide_tier` only computes a (debounced, never-applied) shrink
    /// target once `shrink_idle_ticks ≥ 30`, so the first ~30 iters are
    /// marginally cheaper ; criterion's warmup absorbs this and the reported
    /// number is the stable steady state.
    fn adaptive_cfg() -> PoolAdaptiveConfig {
        PoolAdaptiveConfig {
            mode: PoolAdaptiveMode::Adaptive,
            min_reconfigure_interval_ns: u64::MAX,
            ..PoolAdaptiveConfig::default()
        }
    }

    fn static_cfg() -> PoolAdaptiveConfig {
        PoolAdaptiveConfig {
            mode: PoolAdaptiveMode::Static,
            ..PoolAdaptiveConfig::default()
        }
    }

    /// Modest 2-tier Strategy A pool (demand-paged, no mlock) — the controller
    /// scans every tier each fired tick, so 2 tiers is representative.
    fn bench_pool() -> TieredPayloadPool {
        TieredPayloadPool::new(
            PayloadPoolConfig {
                slot_count: 8,
                slot_size: 64,
                slot_count_max: 64,
                huge_pages: Toggle::Disable,
                mlock_pool: Toggle::Disable,
                ..Default::default()
            },
            PayloadPoolConfig {
                slot_count: 8,
                slot_size: 1024,
                slot_count_max: 64,
                huge_pages: Toggle::Disable,
                mlock_pool: Toggle::Disable,
                ..Default::default()
            },
            &KernelCapabilities::default(),
        )
        .expect("Strategy A bench pool valid")
    }

    /// Scenario 1 — one FIRED controller tick : Adaptive (full decision) vs
    /// Static (early-return). Requires a real `UringCore` (io_uring) ; skips
    /// gracefully when `io_uring_setup` is unavailable (sister-shape with the
    /// `pmu_snapshot_vs_snapshot_hot` skip semantics).
    pub fn bench_pool_adaptive_tick(c: &mut Criterion) {
        let mut core = match UringCore::new(&UringCoreConfig {
            sq_entries: MIN_IO_URING_ENTRIES,
            ..UringCoreConfig::default()
        }) {
            Ok(core) => core,
            Err(e) => {
                eprintln!("[bench skip pool_adaptive_tick] UringCore::new failed: {e}");
                return;
            }
        };
        let pool = bench_pool();
        let stats = IoStats::default();
        let tier_count = pool.tier_count() as usize;

        let mut group = c.benchmark_group("pool_adaptive_tick");

        // Adaptive : full per-tier scan + decide_tier + CL12 publish (no resize
        // — debounced). `has_psi = false` ⇒ deterministic psi = 0, no syscall.
        let mut adaptive = PoolAdaptiveController::new(tier_count, false, adaptive_cfg());
        group.bench_function("adaptive", |b| {
            b.iter(|| {
                adaptive.tick(&pool, &mut core, &stats, black_box(NOW_NS));
            });
        });

        // Static : tick() early-returns after reschedule_next_check (the
        // runtime-Static / mode-off baseline — NOT feature-absent, which would
        // elide the call entirely). The delta vs `adaptive` is the mode overhead.
        let mut static_c = PoolAdaptiveController::new(tier_count, false, static_cfg());
        group.bench_function("static", |b| {
            b.iter(|| {
                static_c.tick(&pool, &mut core, &stats, black_box(NOW_NS));
            });
        });

        group.finish();
    }

    /// Scenario 2 — the `should_fire` gate (idle skip path). A Static-mode
    /// controller's `next_check_at_ns = u64::MAX` ⇒ `should_fire` always
    /// returns `false` (the genuine skip). The production idle scenario is an
    /// ADAPTIVE controller with a finite `next_check_at_ns = now + 10 s`, but
    /// `should_fire` is a single `now_ns >= self.next_check_at_ns` u64 load +
    /// compare — byte-identical cost regardless of mode or value — so the
    /// Static `u64::MAX` controller is a faithful proxy. Pure (no io_uring) ;
    /// always runs. `black_box` on the controller + the timestamp defeats
    /// const-folding of the compare.
    pub fn bench_pool_adaptive_idle(c: &mut Criterion) {
        let controller = black_box(PoolAdaptiveController::new(2, false, static_cfg()));
        let mut group = c.benchmark_group("pool_adaptive_idle");
        group.bench_function("should_fire_skip", |b| {
            b.iter(|| {
                let fired = controller.should_fire(black_box(NOW_NS));
                black_box(fired);
            });
        });
        group.finish();
    }
}

#[cfg(all(target_os = "linux", feature = "pool-adaptive"))]
criterion::criterion_group!(
    benches,
    linux_pool_adaptive::bench_pool_adaptive_tick,
    linux_pool_adaptive::bench_pool_adaptive_idle,
);
#[cfg(all(target_os = "linux", feature = "pool-adaptive"))]
criterion::criterion_main!(benches);

// Fallback `main` for the excluded build matrix so `cargo bench` does not fail
// with "main function not found". This fires on non-Linux WITH `pool-adaptive`
// (default-on, NOT Linux-gated — so macOS/Windows default builds DO compile
// this bench, with `linux_pool_adaptive` cfg'd out). The `--no-default-features`
// (no `pool-adaptive`) case is handled earlier by `required-features` skipping
// the target entirely. Sister-shape with the platform-gated criterion idiom.
#[cfg(not(all(target_os = "linux", feature = "pool-adaptive")))]
fn main() {}
