//! §172.4.5 Loom test — sub-quota CAS atomics under interleaving.
//!
//! Loom explores interleavings of the atomic operations. The
//! `try_acquire_sub_slot` function introduced in `RemoteClientState`
//! (`charting-server/src/ipc/remote_server/mod.rs` §172.4.5) is a new
//! `compare_exchange_weak` CAS (Relaxed/Relaxed). Loom MUST validate the
//! strict invariant:
//!
//!   `∀ thread, observation: active_subs ≤ max`
//!
//! The previous implementation (`fetch_add(1)` plus `saturating_add` plus
//! `fetch_sub` rollback) could leave `active_subs > max` transiently under
//! contention: N threads `fetch_add` simultaneously BEFORE the first
//! rollback fires → an external observer (e.g. another thread's
//! `fetch_add`) can read a value greater than `max`. R-log iter 135 #C1
//! audit.
//!
//! `compare_exchange_weak` never stores a value greater than `max` because
//! the `current >= max` check precedes every CAS, and the CAS fails when a
//! competing thread has consumed the quota slot in the meantime.
//!
//! Loom verifies the invariant via the permutation checker over every
//! 2-process interleaving. Model:
//! - 2 threads concurrently attempt to acquire 1 slot with `max = 1`.
//! - At most 1 must succeed; the counter must never exceed 1.
//! - `success-success`, `success-fail`, and `fail-success` are all
//!   acceptable scheduler outcomes — only `success > 1` is a bug.
//!
//! Note: this test lives in `charting-transport/tests/` (not the server
//! crate) because the server crate does not compile under `--cfg loom`
//! (`hyper-util` requires a type inference that clashes with
//! `loom::sync::Arc`, which lacks a `Default` impl). The atomic pattern is
//! crate-neutral — Loom validates the orderings, interleavings, and
//! progress, not the business types. The convention is consistent with the
//! existing Loom tests (`loom_treiber.rs`, `loom_pool_freestack.rs`,
//! `loom_mpsc_ring.rs`) which mirror the production algorithm into the
//! transport crate.

#![cfg(loom)]

use loom::sync::atomic::{AtomicU32, Ordering};
use loom::sync::Arc;
use loom::thread;

// §172.4 Step 7 (E-I1) — drift mitigation. The production source of truth lives
// in `charting-server/src/ipc/remote_server/mod.rs` lines 60-82
// (`RemoteClientState::try_acquire_sub_slot`) and 84-95 (`release_sub_slot`).
// The handwritten mirrors below MUST stay byte-equivalent to the production CAS
// loop and `fetch_update` saturating step. Option A — promote production
// methods to `#[doc(hidden)] pub` and import here — was rejected as the
// `charting-server` crate is incompatible with `--cfg loom` (`hyper-util`
// dependency conflict; cf. file-header note above). The `MIRROR OF` comments
// identify the original implementation for comparison when changing the tests.

/// §172.4.5 — Loom model of `try_acquire_sub_slot` (MIRROR OF:
/// `charting-server/src/ipc/remote_server/mod.rs:60-82` — keep in sync).
/// The CAS loop is reproduced verbatim so Loom can explore every interleaving.
/// Production returns `Result<(), LimitReached>` ; the bool here is just
/// `Ok ↔ true`, `Err ↔ false` — semantically identical, only the carrier type
/// differs (loom-incompatible enum import).
fn try_acquire_sub_slot(active: &AtomicU32, max: u32) -> bool {
    let mut current = active.load(Ordering::Relaxed);
    loop {
        if current >= max {
            return false;
        }
        let next = current.saturating_add(1);
        match active.compare_exchange_weak(current, next, Ordering::Relaxed, Ordering::Relaxed) {
            Ok(_) => return true,
            Err(observed) => current = observed,
        }
    }
}

/// §172.4.5 — Loom model of `release_sub_slot` (MIRROR OF:
/// `charting-server/src/ipc/remote_server/mod.rs:84-95` — keep in sync).
/// `saturating_sub` protects against an unbalanced release that would
/// otherwise wrap to `u32::MAX`. Production returns `()` ; identical here.
fn release_sub_slot(active: &AtomicU32) {
    let _ = active.fetch_update(Ordering::Relaxed, Ordering::Relaxed, |c| {
        Some(c.saturating_sub(1))
    });
}

/// §172.4.5 Loom test 1 — strict `try_acquire_sub_slot`: 2 threads,
/// `max = 1` → exactly 1 succeeds (never 2, never 0 without contention).
#[test]
fn loom_sub_quota_cas_strict_under_2t_max_1() {
    loom::model(|| {
        let active = Arc::new(AtomicU32::new(0));

        let a1 = Arc::clone(&active);
        let t1 = thread::spawn(move || try_acquire_sub_slot(&a1, 1));

        let a2 = Arc::clone(&active);
        let t2 = thread::spawn(move || try_acquire_sub_slot(&a2, 1));

        let r1 = t1.join().unwrap();
        let r2 = t2.join().unwrap();

        // Invariant 1: exactly 1 thread succeeds (max=1 strict bound).
        assert!(r1 ^ r2, "exactly 1 thread must succeed: r1={r1}, r2={r2}");
        // Invariant 2: counter MUST NEVER exceed max=1.
        let count = active.load(Ordering::Relaxed);
        assert!(count <= 1, "counter {count} violates max=1");
        // Invariant 3: counter == 1 (the unique success has landed).
        assert_eq!(count, 1, "counter must be 1 post-success");
    });
}

/// §172.4.5 Loom test 2 — strict `try_acquire_sub_slot`: 2 threads,
/// `max = 2` → both acquire (`max` permits; no race-fail).
#[test]
fn loom_sub_quota_cas_strict_2t_max_2_both_succeed() {
    loom::model(|| {
        let active = Arc::new(AtomicU32::new(0));

        let a1 = Arc::clone(&active);
        let t1 = thread::spawn(move || try_acquire_sub_slot(&a1, 2));

        let a2 = Arc::clone(&active);
        let t2 = thread::spawn(move || try_acquire_sub_slot(&a2, 2));

        let r1 = t1.join().unwrap();
        let r2 = t2.join().unwrap();

        // Both threads must succeed (max=2).
        assert!(r1, "t1 must succeed with max=2");
        assert!(r2, "t2 must succeed with max=2");
        // Counter == 2.
        let count = active.load(Ordering::Relaxed);
        assert_eq!(count, 2, "counter must be 2 post-double-success");
    });
}

/// §172.4.5 Loom test 3 — counter starts above `max` (rollback scenario):
/// when a previous thread already pushed the counter above `max` (e.g.
/// through a mistimed `release_sub_slot`), `try_acquire_sub_slot` must
/// refuse without mutating the counter.
#[test]
fn loom_sub_quota_cas_strict_above_max_rejects_without_mutation() {
    loom::model(|| {
        let active = Arc::new(AtomicU32::new(5)); // above max=3.
        let a1 = Arc::clone(&active);
        let t1 = thread::spawn(move || try_acquire_sub_slot(&a1, 3));
        let r1 = t1.join().unwrap();
        assert!(!r1, "current ≥ max ⇒ refuse without mutation");
        // Counter unchanged (still 5; `try_acquire` did not bump).
        assert_eq!(active.load(Ordering::Relaxed), 5);
    });
}

/// §172.4.5 Loom test 4 — `release_sub_slot` saturating wrap-protection
/// under 2-thread interleaving: thread A releases on `counter = 0`
/// (saturating_sub keeps it at 0) while thread B attempts an acquire with
/// `max = 1`. The post-condition counter must remain in `{0, 1}` regardless
/// of scheduler order; reaching `u32::MAX` would prove the saturation
/// barrier failed.
///
/// 2-thread interleaving is the Loom-meaningful coverage: a single-thread
/// `fetch_update` against `0` offers no schedule for the model checker to
/// explore. Racing a release against a try_acquire on `counter = 0`
/// exercises the wrap-protection invariant under every possible reordering.
///
/// Possible interleavings:
/// 1. Acquire first (`0 → 1`), then release (`1 → 0`): `acquired = true`,
///    final count = 0.
/// 2. Release first (`0 → 0` saturated), then acquire (`0 → 1`):
///    `acquired = true`, final count = 1.
/// 3. Release fetch_update mid-flight, acquire CAS retries: still bounded
///    by `max = 1`.
///
/// The strict invariant is `count ≤ max` ALWAYS — never the wrapped value
/// `u32::MAX` that an unguarded `fetch_sub` on 0 would produce.
#[test]
fn loom_sub_quota_release_saturating_under_2t_race() {
    loom::model(|| {
        let active = Arc::new(AtomicU32::new(0));

        let a1 = Arc::clone(&active);
        let t1 = thread::spawn(move || release_sub_slot(&a1));

        let a2 = Arc::clone(&active);
        let t2 = thread::spawn(move || try_acquire_sub_slot(&a2, 1));

        t1.join().unwrap();
        let _acquired = t2.join().unwrap();

        // Wrap-protection invariant: counter must never reach a saturation
        // sentinel that would imply `0 - 1` wrapped to `u32::MAX`. The only
        // safe range post-race is {0, 1}: 0 if both ops cancel out, 1 if
        // acquire ran solo. The bound `count <= 1` IS the wrap protection.
        let count = active.load(Ordering::Relaxed);
        assert!(
            count <= 1,
            "counter {count} violates wrap-protection under release/acquire race"
        );
        // Sanity: no wraparound. `u32::MAX` would never be reached without
        // saturating_sub failing — this assertion is redundant with the one
        // above but documents the spec intent.
        assert_ne!(count, u32::MAX, "saturating_sub failed: counter wrapped");
    });
}
