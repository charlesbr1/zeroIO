//! §172.8.17 — Shutdown state with I12 invariant (`shutdown_requested`
//! monotonicity).
//!
//! ## I12 invariant — `shutdown_requested` monotonicity
//!
//! Once `shutdown_requested` is set to `true`, it MUST never transition back
//! to `false`. Shutdown is a one-way door: once engaged, the shard drains the
//! CQE ring, flushes ZCRX, unregisters resources, and exits. Re-writing the
//! flag to `false` would violate the invariant and would allow:
//!
//! 1. An in-progress shutdown to be cancelled (the `AsyncCancel2` SQEs already
//!    submitted would race their cleanup against new SQEs arriving).
//! 2. A multishot recv re-arm after cancel but before unregister →
//!    use-after-free of the PBR backing.
//! 3. For ZCRX: a re-submit of `IORING_OP_RECV_ZC` after `FLUSH_RQ` but
//!    before unregister → DMA NIC memory UAF.
//!
//! Enforcement is compile-time-fail-safe: `request()` is idempotent (sets the
//! flag unconditionally to `true`) and there is NO public API to clear the
//! flag. The only way to revert it to `false` would be to drop the entire
//! `ShutdownState`, which only happens at shard teardown (the `ShutdownState`
//! itself is dropped after the final drain).
//!
//! ## Cross-thread access
//!
//! `ShutdownState` is `Sync` thanks to its inner `AtomicBool`. The shard
//! thread loads the flag at the start of every tick (Acquire); the signal
//! handler / kpatch reconcile / errqueue dead cold-tick sets the flag from
//! another thread (Release). The Release/Acquire pair guarantees visibility.

use std::sync::atomic::{AtomicBool, Ordering};

/// §172.8.17 — Shutdown state enforcing the I12 monotonicity invariant.
///
/// `shutdown_requested` may only transition `false → true`; never the
/// reverse. The public API enforces the contract (no `clear` / `reset` /
/// `release` is exposed).
///
/// Ownership: one per `UringUdp` shard. Cloned via `Arc<ShutdownState>` for
/// external threads (signal handler, monitoring) that are allowed to set the
/// flag.
#[derive(Debug, Default)]
pub struct ShutdownState {
    /// `true` iff shutdown has been requested. Once set, never returns to
    /// `false` (I12 invariant). Loaded Acquire by the shard thread, set
    /// Release by the external caller (signal handler, kpatch reconcile).
    ///
    /// §172.8 Step 7 fix E-I6 — §172.8.6 atomic-ordering audit row
    /// "io/stats.rs UringUdp.shutdown_requested" (`PLAN-STEP172-IO-
    /// OPTIMIZATIONS.md` audit table — symbolic anchor per Pattern 12
    /// drift-resistance) : `AtomicBool, Acquire load (shard tick) / Release
    /// store (external thread)`. The Release/Acquire pair guarantees
    /// visibility — this field is the canonical home for the flag declared
    /// in that audit row. Cross-tracked under F-§172.8.6-atomic-audit-
    /// completion (defer §172.9 IoStatsCell wiring).
    flag: AtomicBool,
}

// §172.8 C-B6 / F7 — ShutdownState ne contient qu'un AtomicBool ; const_assert
// pour gater toute évolution future qui ferait grossir le struct sans audit
// (ex. ajout de fields cold). 8 B couvre AtomicBool + alignment cible.
const _: () = assert!(std::mem::size_of::<ShutdownState>() <= 8);

impl ShutdownState {
    /// Constructs a new `ShutdownState` in the non-shutdown state.
    pub const fn new() -> Self {
        Self {
            flag: AtomicBool::new(false),
        }
    }

    /// Requests shutdown. Idempotent: repeated calls have no effect (the
    /// flag stays `true`). Release ordering pairs with `is_requested()`
    /// Acquire.
    ///
    /// Returns `true` if this call effectively set the flag (the caller
    /// can log `"shutdown requested by ..."`). Returns `false` if the flag
    /// was already set.
    #[inline]
    pub fn request(&self) -> bool {
        // swap retourne l'ancienne valeur. AcqRel : Acquire pour observer
        // l'éventuel set précédent (if any), Release pour publier vers le
        // shard thread.
        !self.flag.swap(true, Ordering::AcqRel)
    }

    /// Returns `true` iff shutdown has been requested. Acquire ordering
    /// pairs with `request()` Release. Loaded by the shard thread on every
    /// tick.
    #[inline]
    pub fn is_requested(&self) -> bool {
        self.flag.load(Ordering::Acquire)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shutdown_state_default_not_requested() {
        let s = ShutdownState::new();
        assert!(!s.is_requested());
    }

    #[test]
    fn shutdown_state_request_idempotent() {
        let s = ShutdownState::new();
        assert!(s.request(), "premier appel = effective set");
        assert!(s.is_requested());
        assert!(!s.request(), "deuxième appel = idempotent (déjà set)");
        assert!(s.is_requested());
        // 100 appels supplémentaires : flag stable.
        for _ in 0..100 {
            assert!(!s.request());
            assert!(s.is_requested());
        }
    }

    #[test]
    fn shutdown_state_i12_monotonicity() {
        // §172.8.17 — I12 invariant : pas d'API pour clear le flag.
        // §172.8 B-I17 — on enforce la monotonicité par observation
        // séquentielle : 1024 calls successifs à `request()` ne doivent
        // jamais ramener `is_requested()` à false. Couvre :
        // - le swap idempotent ne reset pas la valeur (premier call = true,
        //   suivants = retour false mais flag reste set).
        // - aucune méthode publique nouvellement ajoutée n'a une API qui
        //   clear (compile-time enforcement par absence d'API).
        let s = ShutdownState::new();
        assert!(!s.is_requested());
        s.request();
        for _ in 0..1024 {
            // Le flag DOIT rester true à chaque observation.
            assert!(
                s.is_requested(),
                "I12 monotonicity violation : flag passé à false après set"
            );
            // Re-call request() ne change pas l'état.
            let _ = s.request();
        }
        assert!(s.is_requested());
    }

    #[test]
    fn shutdown_state_cross_thread_visibility() {
        use std::sync::Arc;
        use std::thread;

        let s = Arc::new(ShutdownState::new());
        let s2 = Arc::clone(&s);
        let handle = thread::spawn(move || {
            // Simule signal handler thread.
            s2.request();
        });
        handle.join().unwrap();
        // Acquire pair voit le set Release du thread enfant.
        assert!(s.is_requested());
    }
}
