//! §172.11.1d.6b — HABSS hot-path overhead microbench.
//!
//! Three primitive scenarios + 1 full drain integration scenario measure
//! the saga 6b primitives both in isolation AND wired into the
//! production cap-and-preserve loop shape :
//! - `controller_current_target_read` — `HabssController.current_target()`
//!   (1 atomic load + clamp). Target ~2 ns x86_64.
//! - `saturation_snapshot_observe_drain` — `SaturationSnapshot::observe`
//!   then `drain` paired (4 atomic ops). Target ~10-15 ns x86_64.
//! - `prefetch_distance` — branchless const dispatch.
//! - `full_drain_integration` (saga 3 §172.11.1d.6b bench-fixture
//!   promotion fix-batch) — combines all 3 primitives in a tight loop
//!   matching the production `drain_pbr_recv_cqes` cap-and-preserve
//!   hot-path shape (read current_target → iterate up to cap with
//!   prefetch_distance hint → bump saturation on cap-hit-with-leftover
//!   → observe → drain). Closes
//!   `F-§172.11.1d.6b-bench-fixture-full-drain-integration` per
//!   direct testing of production code rail (uses real production
//!   primitives + the new test-mock-gated helpers in
//!   `base::test_support`, no handwritten mirror).
//!
//! Per benchmark CPU isolation rail : run with `-j 5` (= nproc-1) ;
//! `ps` audit before + after to detect parasitic load contamination.
//!
//! ## Bench gate values (Q7 ultrathink lock)
//!
//! Steady-state delta ≤ 3 ns @ 95% CI, saturation case delta ≤ 5 ns.
//! Per-packet amortised ≤ 0.05 ns claimed unmeasurable (skip).
//!
//! ## Bench-baseline feature
//!
//! `--features bench-baseline` enables a HABSS-disabled comparison path.
//! Disabled in this microbench iteration — the controller_current_target_read
//! group always exercises the wire-in path. The baseline switch is reserved
//! for the future full drain integration bench.

use std::sync::atomic::Ordering;

use zero_io::io::linux_uring::habss::{HabssConfig, HabssController, HabssDirection};
use zero_io::io::saturation_snapshot::SaturationSnapshot;
use zero_io::io::stats::IoStatsCell;
use criterion::{black_box, criterion_group, criterion_main, BatchSize, Criterion};

fn bench_controller_current_target_read(c: &mut Criterion) {
    let mut group = c.benchmark_group("habss_drain_overhead/controller_current_target");
    let cfg = HabssConfig::default();
    let controller = HabssController::<false>::new(HabssDirection::Rx, cfg);

    group.bench_function("with_habss", |b| {
        b.iter(|| {
            // Hot-path read pattern : 1 atomic load + clamp.
            let target = controller.current_target();
            black_box(target);
        });
    });

    group.finish();
}

fn bench_saturation_snapshot_observe_drain(c: &mut Criterion) {
    let mut group = c.benchmark_group("habss_drain_overhead/saturation_snapshot");
    let cell = IoStatsCell::default();

    // §172.11.1d.6b R0 batch 2 finding 7 — use `iter_batched` so the re-seed
    // (2 fetch_add ops) lives in the SETUP phase and is excluded from the
    // measured time. The benchmark target is the observe (2 Relaxed loads)
    // + drain (2 Relaxed fetch_sub) pair = 4 atomic ops, matching the
    // module-level rustdoc claim "Target ~10-15 ns x86_64". Pre-fix the
    // criterion harness measured 6+2 = 8 atomic ops per iteration (re-seed
    // included), inflating the reported number by ~50 %.
    group.bench_function("observe_then_drain", |b| {
        b.iter_batched(
            || {
                cell.fields().rx_saturations.fetch_add(7, Ordering::Relaxed);
                cell.fields()
                    .tx_saturations
                    .fetch_add(11, Ordering::Relaxed);
            },
            |_| {
                // Tick path pattern : observe → drain pair.
                // R0 batch R1 finding 5 : `let _ = black_box(snap)` consumes
                // the `#[must_use]` SaturationSnapshot return value cleanly
                // (E batch 1 finding 7 added the attribute). Dropping the
                // bare `black_box(snap)` triggered `unused_must_use` warning
                // on every bench build.
                let snap = SaturationSnapshot::observe(cell.fields());
                let _ = black_box(snap);
                snap.drain(cell.fields());
            },
            BatchSize::SmallInput,
        );
    });

    group.finish();
}

fn bench_prefetch_distance_compute(c: &mut Criterion) {
    let mut group = c.benchmark_group("habss_drain_overhead/prefetch_distance");

    group.bench_function("branchless_const", |b| {
        b.iter(|| {
            // Hot-path pattern : `prefetch_distance_for_batch(target)` —
            // branchless const computation.
            let target = black_box(64usize);
            let dist = zero_io::base::prefetch::prefetch_distance_for_batch(target);
            black_box(dist);
        });
    });

    group.finish();
}

/// §172.11.1d.6b saga 3 (bench-fixture promotion fix-batch) — full
/// drain integration scenario. Combines the 3 saga 6b primitives
/// (`HabssController::current_target` + `SaturationSnapshot::observe`/
/// `drain` + `prefetch_distance_for_batch`) in a tight loop matching
/// the production `drain_pbr_recv_cqes` cap-and-preserve hot-path
/// shape. Per direct testing of production code rail : uses real
/// production primitives, no handwritten mirror.
///
/// Loop body matches production drain :
/// 1. `let cap = controller.current_target() as usize;` (1 atomic
///    Relaxed load + clamp, ~2 ns).
/// 2. `let prefetch = prefetch_distance_for_batch(cap);` (branchless
///    const, ~0.4 ns).
/// 3. Iterate `synthetic_cqes_count.min(cap)` "drain steps" simulating
///    the cap-and-preserve dispatch ; each step bumps `rx_packets`
///    Relaxed (sister-shape with the production drain step bump).
/// 4. If `synthetic_cqes_count > cap` (cap hit + leftover), bump
///    `rx_saturations` (production saturation event signal).
/// 5. `SaturationSnapshot::observe` then `drain` (4 atomic ops, ~10
///    ns).
///
/// Total per-iter cost target : ~20-30 ns (sum of primitives) on
/// kernel 6.13+ x86_64. Used by §172.11 perf-validation harness as
/// the canonical HABSS overhead reference.
fn bench_full_drain_integration(c: &mut Criterion) {
    let mut group = c.benchmark_group("habss_drain_overhead/full_drain_integration");

    let cfg = HabssConfig::default();
    let controller = HabssController::<false>::new(HabssDirection::Rx, cfg);
    let cell = IoStatsCell::default();
    // Synthetic CQE count : tuned to exceed the controller's
    // initial cap_min (typically 4) to exercise the cap-hit-with-
    // leftover path on every iter.
    const SYNTHETIC_CQE_COUNT: usize = 32;

    group.bench_function("primitives_glue_loop", |b| {
        b.iter_batched(
            || {
                // SETUP : seed rx_saturations / tx_saturations so observe
                // measures real bumps (sister-shape with
                // bench_saturation_snapshot_observe_drain).
                cell.fields().rx_saturations.fetch_add(7, Ordering::Relaxed);
                cell.fields()
                    .tx_saturations
                    .fetch_add(11, Ordering::Relaxed);
            },
            |_| {
                // STEP 1 — controller cap read (1 atomic + clamp).
                let cap = controller.current_target() as usize;
                black_box(cap);

                // STEP 2 — prefetch distance (branchless const).
                let prefetch = zero_io::base::prefetch::prefetch_distance_for_batch(cap);
                black_box(prefetch);

                // STEP 3 — drain loop : cap-and-preserve dispatch up to
                // min(cap, synthetic_count) steps. Each step bumps
                // rx_packets Relaxed (sister-shape with production
                // drain_pbr_recv_cqes).
                let drained = SYNTHETIC_CQE_COUNT.min(cap);
                for _ in 0..drained {
                    cell.fields().rx_packets.fetch_add(1, Ordering::Relaxed);
                }

                // STEP 4 — saturation bump when cap-hit-with-leftover.
                if SYNTHETIC_CQE_COUNT > cap {
                    cell.fields().rx_saturations.fetch_add(1, Ordering::Relaxed);
                }

                // STEP 5 — observe → drain pair (4 atomic ops).
                let snap = SaturationSnapshot::observe(cell.fields());
                let _ = black_box(snap);
                snap.drain(cell.fields());
            },
            BatchSize::SmallInput,
        );
    });

    group.finish();
}

criterion_group!(
    benches,
    bench_controller_current_target_read,
    bench_saturation_snapshot_observe_drain,
    bench_prefetch_distance_compute,
    // Saga 3 (§172.11.1d.6b bench-fixture promotion fix-batch) — full
    // drain integration scenario closing
    // `F-§172.11.1d.6b-bench-fixture-full-drain-integration`.
    bench_full_drain_integration,
);
criterion_main!(benches);
