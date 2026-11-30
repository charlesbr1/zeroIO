//! §172.9 loom harness — `IoStatsCell` per-field atomic single-writer +
//! multi-reader pattern.
//!
//! Models the §172.9 contract (plan §172.9 "Single-writer / multi-reader
//! contract with per-field atomicity" subsection):
//! - Writer: single shard thread, `bump!`/`store(_, Relaxed)` per field.
//! - Reader: monitoring thread(s), per-field `load(Relaxed)` snapshot.
//! - Per-field atomicity: data-race free per Rust Abstract Machine.
//! - Cross-field consistency: best-effort — a reader may observe field A
//!   pre-incremented AND field B post-incremented in the same snapshot.
//!
//! Loom covers every interleaving permutation between 1 writer + 1
//! reader (state space ~ 2× exploration over 2 fields × 2 ops). Loom
//! tests use `loom::sync::atomic::*`, which injects the model checker.
//!
//! ## Run
//!
//! ```bash
//! RUSTFLAGS="--cfg loom" cargo test --release --test loom_io_stats_cell
//! ```

#![cfg(loom)]

use loom::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use loom::sync::Arc;
use loom::thread;

/// Minimal model mirror of the §172.9 `IoStatsCell` contract: 2 atomic
/// fields (1 u64 + 1 u32) — covers per-field atomicity without simulating
/// all 27 production fields (state-space explosion). Mirrors the real
/// `IoStatsCell` from `charting-transport/src/io/stats.rs`.
///
/// **Drift-resistance disclaimer (per direct testing of production code)**:
/// loom cannot reuse the production `IoStatsCell` because
/// `loom::sync::atomic::AtomicU{64,32}` is not interchangeable with
/// `std::sync::atomic::AtomicU{64,32}` (the loom model checker
/// instruments its own atomic types). The model therefore mirrors the
/// real `IoStats.rx_packets` / `IoStats.sq_full_ticks` writer pattern
/// (`load + saturating_add + store`, all `Relaxed`) — if the production
/// `bump!` macro semantics drift (e.g. ordering tightening from
/// `Relaxed` to `Acquire/Release`), this harness must be updated in
/// lockstep. Real-type smoke coverage:
/// `io::stats::tests::io_stats_cell_concurrent_writer_reader_smoke`
/// (Miri-safe single-iteration; this loom harness is the exhaustive
/// interleaving extension).
struct StatsModel {
    rx_packets: AtomicU64,
    sq_full_ticks: AtomicU32,
}

impl StatsModel {
    fn new() -> Self {
        Self {
            rx_packets: AtomicU64::new(0),
            sq_full_ticks: AtomicU32::new(0),
        }
    }

    /// Canonical writer pattern (mirror of the `bump!` macro).
    fn bump_rx_packets(&self) {
        let v = self.rx_packets.load(Ordering::Relaxed);
        self.rx_packets
            .store(v.saturating_add(1), Ordering::Relaxed);
    }

    fn bump_sq_full_ticks(&self) {
        let v = self.sq_full_ticks.load(Ordering::Relaxed);
        self.sq_full_ticks
            .store(v.saturating_add(1), Ordering::Relaxed);
    }

    /// Canonical reader pattern — snapshot by value.
    fn snapshot(&self) -> (u64, u32) {
        (
            self.rx_packets.load(Ordering::Relaxed),
            self.sq_full_ticks.load(Ordering::Relaxed),
        )
    }
}

/// §172.9 loom 1 — single writer + single reader, per-field monotonicity.
#[test]
fn loom_io_stats_cell_writer_reader_monotonicity() {
    loom::model(|| {
        let model = Arc::new(StatsModel::new());

        let writer = {
            let model = Arc::clone(&model);
            thread::spawn(move || {
                model.bump_rx_packets();
                model.bump_sq_full_ticks();
            })
        };

        let reader = {
            let model = Arc::clone(&model);
            thread::spawn(move || {
                let (rx1, sq1) = model.snapshot();
                let (rx2, sq2) = model.snapshot();
                // Per-field monotonicity (single-writer Relaxed store).
                assert!(rx2 >= rx1, "rx_packets must be monotonic ({rx1} > {rx2})");
                assert!(
                    sq2 >= sq1,
                    "sq_full_ticks must be monotonic ({sq1} > {sq2})"
                );
            })
        };

        writer.join().unwrap();
        reader.join().unwrap();

        // Final snapshot — writer terminated, both fields reach final value.
        let (rx_final, sq_final) = model.snapshot();
        assert_eq!(rx_final, 1, "writer 1 increment ⇒ rx_packets == 1");
        assert_eq!(sq_final, 1, "writer 1 increment ⇒ sq_full_ticks == 1");
    });
}

/// §172.9 loom 2 — cross-field consistency BEST-EFFORT under `Relaxed`.
///
/// Under `Relaxed` ordering, the reader can observe ANY of the 4
/// combinations `{(rx, sq) | rx ∈ [0, 1], sq ∈ [0, 1]}` — including the
/// apparent "reordered" `(0, 1)` (`sq` seen post-incremented while `rx`
/// is still pre-incremented). **This is INTENTIONAL** and documented in
/// the plan §172.9 "Single-writer / multi-reader contract with per-field
/// atomicity" subsection: "cross-field consistency: best-effort. A
/// reader may observe `rx_packets` post-incremented and `tx_packets`
/// pre-incremented in the same snapshot. Monitoring scrape 1-10 s
/// tolerates this inconsistency."
///
/// Loom REQUIRES an assertion covering every valid permutation. The
/// test's role = proving that the per-field load/store does NOT corrupt
/// the `u64` / `u32` (per-field atomicity) — not that there is any
/// global ordering.
#[test]
fn loom_io_stats_cell_cross_field_best_effort() {
    loom::model(|| {
        let model = Arc::new(StatsModel::new());

        let writer = {
            let model = Arc::clone(&model);
            thread::spawn(move || {
                model.bump_rx_packets();
                model.bump_sq_full_ticks();
            })
        };

        let reader = {
            let model = Arc::clone(&model);
            thread::spawn(move || model.snapshot())
        };

        writer.join().unwrap();
        let (rx, sq) = reader.join().unwrap();

        // Per-field atomicity ⇒ chaque field est soit 0 soit 1 (jamais
        // torn). Cross-field consistency NON requise sous Relaxed —
        // les 4 combinaisons {(0,0), (1,0), (0,1), (1,1)} sont VALIDES.
        assert!(
            rx <= 1,
            "rx_packets per-field atomicity violated ({rx} > 1)"
        );
        assert!(
            sq <= 1,
            "sq_full_ticks per-field atomicity violated ({sq} > 1)"
        );
    });
}

/// §172.9 loom 3 (C12) — 1 writer + 2 readers, per-field monotonicity
/// independent per reader.
///
/// Covers the real production scenario: shard thread writes, multiple
/// monitoring threads (HTTP `/metrics` + `/readyz` + alerting scraper)
/// read in parallel. The invariant under test: each reader observes
/// `snapshot_t1.rx_packets <= snapshot_t2.rx_packets` (per-field
/// monotonicity guaranteed by the single-writer + Relaxed store).
#[test]
fn loom_io_stats_cell_writer_two_readers() {
    loom::model(|| {
        let model = Arc::new(StatsModel::new());

        let writer = {
            let model = Arc::clone(&model);
            thread::spawn(move || {
                model.bump_rx_packets();
                model.bump_sq_full_ticks();
            })
        };

        let reader_a = {
            let model = Arc::clone(&model);
            thread::spawn(move || {
                let (rx1, sq1) = model.snapshot();
                let (rx2, sq2) = model.snapshot();
                // Reader A : per-field monotonicity propre, indépendante
                // de Reader B (single-writer ⇒ aucun store par un autre
                // reader, monotonicity tient).
                assert!(rx2 >= rx1, "reader_a rx_packets monotonic ({rx1} > {rx2})");
                assert!(
                    sq2 >= sq1,
                    "reader_a sq_full_ticks monotonic ({sq1} > {sq2})"
                );
            })
        };

        let reader_b = {
            let model = Arc::clone(&model);
            thread::spawn(move || {
                let (rx1, sq1) = model.snapshot();
                let (rx2, sq2) = model.snapshot();
                // Reader B : même invariant ; deux readers ne se voient
                // pas l'un l'autre (loads Relaxed indépendants).
                assert!(rx2 >= rx1, "reader_b rx_packets monotonic ({rx1} > {rx2})");
                assert!(
                    sq2 >= sq1,
                    "reader_b sq_full_ticks monotonic ({sq1} > {sq2})"
                );
            })
        };

        writer.join().unwrap();
        reader_a.join().unwrap();
        reader_b.join().unwrap();

        // Final : writer terminated, both fields atteignent 1.
        let (rx_final, sq_final) = model.snapshot();
        assert_eq!(rx_final, 1, "writer 1 increment ⇒ rx_packets == 1");
        assert_eq!(sq_final, 1, "writer 1 increment ⇒ sq_full_ticks == 1");
    });
}
