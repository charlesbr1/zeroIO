//! §172.9 saga F-§172.8.6 atomic-audit-completion — additional loom
//! harnesses declared in plan §172.9 Verification block + saga task list.
//!
//! ## Coverage matrix (post C11 fix — stubs deleted per real-path coverage)
//!
//! This suite ships **1 in-scope active harness**
//! (`shutdown_requested_i12_monotonicity`). Three harnesses already exist
//! in sibling files (`loom_io_stats_cell.rs`, `loom_mpsc_ring.rs`,
//! `loom_shard_wakeup.rs`). The four remaining harnesses are deferred to
//! their owning sub-section (each depends on a production field/struct
//! that has not landed yet); they will ship there once their
//! prerequisites arrive. No `#[ignore]` stubs here (per
//! real-path coverage — stubs with an empty body hide a phantom audit
//! table → file mapping).
//!
//! | # | Harness | Status | Owning section |
//! |---|---|---|---|
//! | 1 | `io_stats_cell` (per-field atomic) | shipped | `loom_io_stats_cell.rs` (this bundle) |
//! | 2 | `mpsc_safe_ring` (head/tail Acquire/Release) | pre-existing | `loom_mpsc_ring.rs` |
//! | 3 | `wakeup_state` (CAS pair I2) | pre-existing | `loom_shard_wakeup.rs` + `loom_models.rs` |
//! | 4 | `remote_sorted_publish` (`AtomicPtr<Arc<[u32]>>`) | deferred | `charting-server::streams::pubsub` (outside `charting-transport` loom scope) |
//! | 5 | `zc_fallback_reorder` (kernel CQE reorder) | deferred | §172.8.9 sendmsg-zc (F-§172.8.9 → §172.12.2 `MultiTierPool`) |
//! | 6 | `timer_wheel_rotate` (2-tier wheel insert/fire) | deferred | §172.10/§172.13 `QuicShardState` refactor (F-§172.8.8 wheel integration) |
//! | 7 | `ingress_filter_any_blocked` (R17-F race fix) | deferred | §172.10 R17-F (`any_blocked: AtomicBool` field pre-shipping) |
//! | 8 | `shutdown_requested_i12` (monotonicity) | shipped here | (this file) |
//!
//! Cf. plan §172.9 saga pickup task (`F-§172.8.6-atomic-audit-completion`)
//! for the full list + R-log §172.9 IMPL Appendix A.
//!
//! ## Run
//!
//! ```bash
//! RUSTFLAGS="--cfg loom" cargo test --release --test loom_172_9_saga
//! ```

#![cfg(loom)]

use loom::sync::atomic::{AtomicBool, Ordering};
use loom::sync::Arc;
use loom::thread;

/// Minimal model mirror of the production `ShutdownState`
/// (`charting-transport::io::ShutdownState` in
/// `charting-transport/src/io/shutdown.rs`). Single-writer (any thread
/// requesting shutdown) → AcqRel/Release store; single-reader (shard tick
/// start) → Acquire load. I12 invariant: `false → true` monotonic, never
/// `true → false`.
///
/// **Drift-resistance disclaimer (per direct testing of production code)**:
/// loom cannot reuse production atomics because `loom::sync::atomic` is
/// not interchangeable with `std::sync::atomic` (the loom model checker
/// instruments its own atomic types). The model therefore mirrors the
/// real type's contract; if the production `ShutdownState` API drifts
/// (e.g. method renames, ordering changes), this harness must be updated
/// in lockstep. Cross-references: real type ships with its own
/// `shutdown_state_*` non-loom unit tests under `io/shutdown.rs`
/// `#[cfg(test)] mod tests` for the in-process invariant; this loom
/// harness is the cross-thread interleaving extension.
struct ShutdownStateModel {
    flag: AtomicBool,
}

impl ShutdownStateModel {
    fn new() -> Self {
        Self {
            flag: AtomicBool::new(false),
        }
    }

    /// Producer-side: signals shutdown. Release pairs with the reader's
    /// Acquire load for cross-thread publish.
    fn request_shutdown(&self) {
        self.flag.store(true, Ordering::Release);
    }

    /// Reader-side: observes the flag. Acquire pairs with the producer's
    /// Release store.
    fn is_shutdown(&self) -> bool {
        self.flag.load(Ordering::Acquire)
    }
}

/// §172.9 saga loom 8 — `shutdown_requested` I12 monotonicity.
/// Harness: 1 producer signals, 1 reader observes in a loop; assertion
/// = no `true → false` transition ever (I12 monotonic).
#[test]
fn loom_shutdown_requested_i12_monotonicity() {
    loom::model(|| {
        let state = Arc::new(ShutdownStateModel::new());

        let producer = {
            let state = Arc::clone(&state);
            thread::spawn(move || state.request_shutdown())
        };

        let reader = {
            let state = Arc::clone(&state);
            thread::spawn(move || {
                // Reader doit observer monotonic : jamais true → false.
                let v1 = state.is_shutdown();
                let v2 = state.is_shutdown();
                if v1 {
                    assert!(v2, "I12 monotonicity violated: true → false");
                }
            })
        };

        producer.join().unwrap();
        reader.join().unwrap();

        // Final : producer terminated → reader doit voir true (Acquire pair).
        assert!(state.is_shutdown(), "post-producer shutdown not observed");
    });
}
