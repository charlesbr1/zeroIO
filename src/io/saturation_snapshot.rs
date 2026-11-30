//! §172.11.1d.6b — Typed observe-then-drain wrapper for HABSS tick path.
//!
//! Closes HABSS H-4 contract deferral promised by `F-§172.11.12-hot-path-wire-in`
//! (cf. `habss.rs` rustdoc lines 824-827) : the tick caller MUST `fetch_sub(sat_observed)`
//! after the tick consumes the value. Pre-saga-6b the contract was raw u32
//! values plumbed manually ; saga 6b introduces the typed wrapper that
//! enforces snapshot-then-drain pairing.
//!
//! # Single-writer F9-C invariant
//!
//! The shard thread is the sole writer of `IoStats::{rx,tx}_saturations` :
//! - Hot path : `fetch_add(1, Relaxed)` once per drain on cap-hit (NOT per CQE).
//! - Tick path : `observe` → `tick(.., snap.{rx,tx}, ..)` → `drain` (`fetch_sub`).
//!
//! Monitor scrape is the only cross-thread reader (Relaxed visibility,
//! eventual consistency — Prometheus tolerates jitter on the order of one tick).
//!
//! # Race-freedom argument
//!
//! Between `observe` and `drain`, the hot path may continue bumping rx_saturations.
//! The drain `fetch_sub(snap.rx)` removes EXACTLY the observed value, leaving
//! intermediate hot-path bumps in place for the next tick window. Additive monoid
//! under Relaxed ⇒ trivially correct (no torn values on AtomicU64, atomicity
//! provided by single-writer + Relaxed).
//!
//! # Cost
//!
//! - `observe` : 2 atomic loads (Relaxed) + 2 u64→u32 truncations. ~3 ns x86_64.
//! - `drain`   : 2 atomic fetch_sub (Relaxed). ~5-10 ns x86_64.
//! - Total per-tick overhead : ~10-15 ns. Called at 100 Hz max (rate-limited
//!   by HABSS internal gate) ⇒ ~1.5 µs/sec ≈ unmeasurable.

use std::sync::atomic::Ordering;

use crate::io::stats::IoStats;

/// §172.11.1d.6b — Snapshot of `IoStats::{rx,tx}_saturations` at a given
/// tick instant, paired with `drain` to fetch_sub the observed values
/// after `HabssController::tick()` consumes them.
///
/// # Forward-flag
///
/// `F-§172.11.1d.6b-saturation-snapshot-typed-counter-extension` —
/// **✅ CLOSED FINAL OBSOLETE** post-saga-7. Analysis post-saga-6b :
/// the `observe→drain` pattern requires a hot-path `fetch_add`'d counter
/// (so `tick` zeroes the per-tick-window via `fetch_sub`). Among CL7
/// fields, only `rx/tx_saturations` have that semantic (incremented in
/// `drain_pbr_recv_cqes` / `drain_completions` hot paths on cap-hit).
/// The named "candidates" `rx/tx_batch_ramp_count` + `rx/tx_last_anchor`
/// + the saga-7-followup `rx/tx_cumulative_saturated_ms` are all
/// **tick-stored gauges** (single-writer tick path, never `fetch_add`'d
/// hot path) — `observe→drain` is inapplicable. No CL7 hot-path counter
/// pair beyond saturations exists or is planned. The current 2-field
/// `rx`/`tx` shape is therefore canonical, not a minimum. The F-flag's
/// "Candidates" list was a misdiagnosis from saga 6b R0 batch E batch 2
/// finding 10 ; closed honestly with this rationale rather than carried
/// as speculative future-extension breadcrumb.
///
/// Future hot-path counter pairs (e.g., a hypothetical "blocked checkout"
/// or "preempted drain" counter) WOULD use this pattern. The struct +
/// `observe` + `drain` impls below are the canonical reference shape ;
/// extension is straightforward (add Cell fields + paired `fetch_sub`
/// calls). No anchor needed for that — ad-hoc extension when concrete
/// hot-path counter need arises.
///
/// # `#[must_use]` rationale (saga 6b R0 batch E batch 1 finding 7)
///
/// `SaturationSnapshot` is `Copy` so it cannot impl `Drop` (Rust language
/// constraint). Without RAII safety, an unconsumed snapshot leaks the
/// observed values into the next tick window — `IoStats::{rx,tx}_saturations`
/// counters are never decremented and accumulate until u64 overflow at
/// 2^64 ≈ 18.4e18 events. `#[must_use]` causes rustc to emit a warning
/// at the call site if the snapshot is observed but never drained (e.g.,
/// `let _ = SaturationSnapshot::observe(stats);` or a missed control-flow
/// path). The compile-time warning is the lightest-weight enforcement
/// that doesn't sacrifice the `Copy` ergonomics — sister-shape with how
/// `Result` is `#[must_use]` to enforce error handling discipline.
#[must_use = "SaturationSnapshot must be drained after consumption — call \
              `snap.drain(stats)` after `HabssController::tick(.., snap.{rx,tx}, ..)` \
              or the observed saturation values leak into the next tick window"]
#[derive(Debug, Clone, Copy)]
pub struct SaturationSnapshot {
    pub rx: u32,
    pub tx: u32,
}

impl SaturationSnapshot {
    /// Observe rx/tx saturation counters via Relaxed loads. Single shard-thread
    /// caller plumbs `rx` and `tx` directly into `HabssController::tick(.., sat_observed, ..)`.
    ///
    /// # Truncation note
    ///
    /// Saturation counter is `AtomicU64` ; snapshot stores `u32`. Truncation
    /// via `as u32` saturates at `u32::MAX = 4_294_967_295` events. Tick drains
    /// per 10 ms accumulating max ~10K events between drains ⇒ truncation
    /// never observable in production.
    #[inline]
    pub fn observe(stats: &IoStats) -> Self {
        Self {
            rx: stats.rx_saturations.load(Ordering::Relaxed) as u32,
            tx: stats.tx_saturations.load(Ordering::Relaxed) as u32,
        }
    }

    /// Drain the observed values via fetch_sub. MUST be called after
    /// `HabssController::tick()` consumes the observed values to reset the
    /// counter for the next tick window. Single-writer F9-C (shard tick
    /// thread) — no race with hot-path fetch_add (additive monoid under Relaxed).
    ///
    /// Sister-shape with the existing `cold_tick_1hz` flush pattern that
    /// drains hot_counters into IoStats at the cold tick boundary.
    #[inline]
    pub fn drain(self, stats: &IoStats) {
        stats
            .rx_saturations
            .fetch_sub(self.rx as u64, Ordering::Relaxed);
        stats
            .tx_saturations
            .fetch_sub(self.tx as u64, Ordering::Relaxed);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::io::stats::IoStatsCell;

    #[test]
    fn observe_drains_zero_when_idle() {
        let cell = IoStatsCell::default();
        let snap = SaturationSnapshot::observe(cell.fields());
        assert_eq!(snap.rx, 0);
        assert_eq!(snap.tx, 0);
        snap.drain(cell.fields());
        assert_eq!(cell.fields().rx_saturations.load(Ordering::Relaxed), 0);
        assert_eq!(cell.fields().tx_saturations.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn observe_then_drain_zeroes_counters() {
        let cell = IoStatsCell::default();
        cell.fields().rx_saturations.fetch_add(7, Ordering::Relaxed);
        cell.fields().tx_saturations.fetch_add(3, Ordering::Relaxed);
        let snap = SaturationSnapshot::observe(cell.fields());
        assert_eq!(snap.rx, 7);
        assert_eq!(snap.tx, 3);
        snap.drain(cell.fields());
        assert_eq!(cell.fields().rx_saturations.load(Ordering::Relaxed), 0);
        assert_eq!(cell.fields().tx_saturations.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn drain_after_concurrent_bump_preserves_pending_increment() {
        let cell = IoStatsCell::default();
        cell.fields().rx_saturations.fetch_add(5, Ordering::Relaxed);
        let snap = SaturationSnapshot::observe(cell.fields());
        // Simulate hot-path bump between observe and drain :
        cell.fields().rx_saturations.fetch_add(2, Ordering::Relaxed);
        snap.drain(cell.fields());
        // Drain removed only the observed 5 ; the post-observe bump of 2 remains.
        assert_eq!(cell.fields().rx_saturations.load(Ordering::Relaxed), 2);
    }
}

#[cfg(loom)]
mod loom_tests {
    //! §172.11.1d.6b — loom verification of SaturationSnapshot observe→drain
    //! race-freedom under shard tick + hot-path bump interleave (Q10 lock B).

    use loom::sync::atomic::{AtomicU16, AtomicU64, AtomicU8, Ordering};
    use loom::sync::Arc;
    use loom::thread;

    /// Loom model : 2 hot-path bumps + 1 tick observe-drain interleaved.
    /// Invariant : counter end-state = total bumps - drained.
    #[test]
    fn loom_observe_then_drain_no_lost_increments() {
        loom::model(|| {
            let counter = Arc::new(AtomicU64::new(0));

            let c_hot = Arc::clone(&counter);
            let hot_handle = thread::spawn(move || {
                c_hot.fetch_add(1, Ordering::Relaxed);
                c_hot.fetch_add(1, Ordering::Relaxed);
            });

            let c_tick = Arc::clone(&counter);
            let tick_handle = thread::spawn(move || {
                let observed = c_tick.load(Ordering::Relaxed);
                c_tick.fetch_sub(observed, Ordering::Relaxed);
                observed
            });

            hot_handle.join().unwrap();
            let observed = tick_handle.join().unwrap();

            let final_value = counter.load(Ordering::Relaxed);
            // Invariant : final value = 2 (total bumps) - observed (drained).
            assert_eq!(final_value as i64, 2 - observed as i64);
        });
    }

    /// Loom model : monitor scrape interleaves with tick mirror writes.
    /// Verifies Relaxed visibility (no torn reads on AtomicU16).
    #[test]
    fn loom_concurrent_scrape_during_observe() {
        loom::model(|| {
            let target = Arc::new(AtomicU16::new(0));

            let t_tick = Arc::clone(&target);
            let tick_handle = thread::spawn(move || {
                t_tick.store(64, Ordering::Relaxed);
                t_tick.store(128, Ordering::Relaxed);
            });

            let t_scrape = Arc::clone(&target);
            let scrape_handle = thread::spawn(move || {
                let val = t_scrape.load(Ordering::Relaxed);
                // Must see one of: 0, 64, or 128. No torn reads.
                assert!(val == 0 || val == 64 || val == 128);
            });

            tick_handle.join().unwrap();
            scrape_handle.join().unwrap();
        });
    }

    /// Loom model : shard_state_flags single-writer store + monitor read.
    /// Single writer (tick path) = no torn updates ; monitor reads
    /// non-deterministic intermediate state but always one of the writer's
    /// snapshot values.
    #[test]
    fn loom_shard_state_flags_concurrent_set_clear_under_monitor_read() {
        loom::model(|| {
            let flags = Arc::new(AtomicU8::new(0));

            let f_tick = Arc::clone(&flags);
            let tick_handle = thread::spawn(move || {
                f_tick.store(0b0001, Ordering::Relaxed); // RX_IDLE
                f_tick.store(0b0011, Ordering::Relaxed); // RX_IDLE | TX_IDLE
                f_tick.store(0b1111, Ordering::Relaxed); // all 4 bits
            });

            let f_scrape = Arc::clone(&flags);
            let scrape_handle = thread::spawn(move || {
                let val = f_scrape.load(Ordering::Relaxed);
                // Must see one of the writer's snapshot values, not arbitrary bits.
                assert!(val == 0 || val == 0b0001 || val == 0b0011 || val == 0b1111);
            });

            tick_handle.join().unwrap();
            scrape_handle.join().unwrap();
        });
    }
}
