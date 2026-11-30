use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Arc;

/// State: the shard is active, no wakeup needed.
pub(crate) const FUTEX_AWAKE: u32 = 0;
/// State: the shard announces it is about to sleep (`FUTEX_WAIT` waits on this value).
pub(crate) const FUTEX_SLEEPING: u32 = 1;
/// State: a producer has signalled a wakeup.
pub(crate) const FUTEX_WOKEN: u32 = 2;

/// `futex_wake` syscall constant (futex2 family) not exposed by libc for aarch64/x86_64.
#[cfg(target_os = "linux")]
const SYS_FUTEX_WAKE: std::ffi::c_long = 454;
/// Futex word size: u32 (mandatory for `IORING_OP_FUTEX_WAIT`).
#[cfg(target_os = "linux")]
pub(crate) const FUTEX2_SIZE_U32: u64 = 0x02;

/// Shared memory backing the wakeup futex.
/// The shard waits on `state == SLEEPING`. The producer writes `WOKEN` and
/// invokes `futex_wake`.
///
/// ## §172.8.6 — Atomic ordering audit
///
/// | Operation | Site | Success ordering | Failure ordering | Justification |
/// |---|---|---|---|---|
/// | `state.compare_exchange` (AWAKE↔SLEEPING) | `prepare_sleep` | Release (success store) | Acquire (failure load) | I2 transitions cross-thread; Release on the successful CAS publishes SLEEPING to producers; Acquire on failure observes the producer-published WOKEN |
/// | `state.swap(WOKEN, AcqRel)` | `request_wakeup` | AcqRel | n/a | Reads the previous state (SLEEPING ⇒ futex_wake) AND publishes the new value; AcqRel ensures total inter-thread ordering |
/// | `state.load` pre-park | shard tick start | Acquire | — | Pairs with the producers' Release stores |
/// | Futex syscall args | `futex_wake` / `FUTEX_WAIT` | — | — | The kernel handles ordering internally; the userspace `&AtomicU32` lifetime is guaranteed by the `Arc` |
///
/// Loom: the `wakeup_state` harness covers the transitions and verifies
/// that no permutation masks a missed signal (sleeping → wake event with
/// no `futex_wake`).
#[derive(Debug)]
pub struct WakeupFutex {
    /// Shared state: AWAKE (0), SLEEPING (1), WOKEN (2).
    /// §172.8.6 — Release/Acquire pair via `prepare_sleep` (CAS Release on
    /// success / Acquire on failure) + `request_wakeup` (swap AcqRel).
    /// Cross-thread visibility is guaranteed.
    pub(crate) state: AtomicU32,
}

impl Default for WakeupFutex {
    fn default() -> Self {
        Self::new()
    }
}

impl WakeupFutex {
    /// Crée un nouveau WakeupFutex dans l'état AWAKE.
    pub fn new() -> Self {
        Self {
            state: AtomicU32::new(FUTEX_AWAKE),
        }
    }
}

/// Réveille 1 waiter via syscall futex_wake (famille futex2) sur l'adresse de `state`.
/// Signature kernel : sys_futex_wake(uaddr, val, flags) — 3 arguments.
///
/// Linux-only par design (project guidelines §0.2.1, §172a Linux-only scope) : aucun
/// fallback non-Linux ; les call sites (`request_wakeup`, `linux_uring::*`)
/// sont eux-mêmes `#[cfg(target_os = "linux")]`. Backends macOS/Windows
/// utilisent leurs propres primitives (cf. `PLAN-QUICHE-NETWORK-SHARD` Phase 5).
#[cfg(target_os = "linux")]
pub(crate) fn futex_wake(state: &AtomicU32) {
    // SAFETY : F9-A1 — syscall futex_wake (man futex_wake, Linux ≥6.7). `state`
    // référence un `AtomicU32` vivant (emprunt &AtomicU32) → uaddr u32 aligné
    // valide ; val=1 et flags=FUTEX2_SIZE_U32 conformes au contrat kernel.
    unsafe {
        libc::syscall(
            SYS_FUTEX_WAKE,
            state as *const AtomicU32 as *const u32,
            1u64,            // val : nombre de waiters à réveiller
            FUTEX2_SIZE_U32, // flags
        );
    }
}

/// Handle extractible pour réveiller le shard depuis un autre thread.
///
/// Clone + Send + Sync — `Arc<WakeupFutex>` est nativement Send+Sync.
/// Le protocole : swap(WOKEN, AcqRel) + syscall futex_wake si old=SLEEPING.
#[derive(Clone, Debug)]
pub struct ShardWakeupHandle {
    pub(crate) futex: Arc<WakeupFutex>,
}

impl ShardWakeupHandle {
    /// Construit un handle depuis un `Arc<WakeupFutex>` partagé.
    pub fn new(futex: Arc<WakeupFutex>) -> Self {
        Self { futex }
    }

    /// Réveille le shard s'il a annoncé qu'il allait dormir.
    /// Retourne `true` si le futex_wake a été émis (shard était en SLEEPING),
    /// `false` sinon (shard actif ou déjà woken — signal coalesced/mémorisé).
    ///
    /// Utilise `swap` (pas CAS) pour que l'état passe toujours à WOKEN.
    /// Le shard détecte WOKEN via CAS(AWAKE→SLEEPING) qui échoue → reste éveillé.
    #[cfg(target_os = "linux")]
    pub fn request_wakeup(&self) -> bool {
        let old = self.futex.state.swap(FUTEX_WOKEN, Ordering::AcqRel);
        if old == FUTEX_SLEEPING {
            // Le shard dort → le réveiller via syscall futex_wake (famille futex2).
            futex_wake(&self.futex.state);
            return true;
        }
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn futex_new_starts_awake() {
        let f = WakeupFutex::new();
        assert_eq!(f.state.load(Ordering::Relaxed), FUTEX_AWAKE);
    }

    #[test]
    fn futex_default_starts_awake() {
        let f = WakeupFutex::default();
        assert_eq!(f.state.load(Ordering::Relaxed), FUTEX_AWAKE);
    }

    #[test]
    fn futex_constants_are_distinct() {
        // Les 3 états doivent être distincts pour que le protocole CAS fonctionne.
        assert_ne!(FUTEX_AWAKE, FUTEX_SLEEPING);
        assert_ne!(FUTEX_AWAKE, FUTEX_WOKEN);
        assert_ne!(FUTEX_SLEEPING, FUTEX_WOKEN);
    }

    #[test]
    fn handle_is_send_sync() {
        fn assert_send_sync<T: Send + Sync>() {}
        assert_send_sync::<ShardWakeupHandle>();
    }

    #[test]
    fn handle_clone_shares_state() {
        let futex = Arc::new(WakeupFutex::new());
        let h1 = ShardWakeupHandle::new(Arc::clone(&futex));
        let h2 = h1.clone();
        // Les deux handles partagent le même Arc<WakeupFutex>.
        assert!(Arc::ptr_eq(&h1.futex, &h2.futex));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn request_wakeup_from_awake_transitions_to_woken() {
        let futex = Arc::new(WakeupFutex::new());
        assert_eq!(futex.state.load(Ordering::Relaxed), FUTEX_AWAKE);

        let handle = ShardWakeupHandle::new(Arc::clone(&futex));
        // state=AWAKE → swap(WOKEN), old=AWAKE → false (pas de futex_wake syscall)
        assert!(!handle.request_wakeup());
        assert_eq!(futex.state.load(Ordering::Relaxed), FUTEX_WOKEN);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn request_wakeup_from_woken_stays_woken() {
        let futex = Arc::new(WakeupFutex::new());
        futex.state.store(FUTEX_WOKEN, Ordering::Relaxed);

        let handle = ShardWakeupHandle::new(Arc::clone(&futex));
        // state=WOKEN → swap(WOKEN), old=WOKEN → false
        assert!(!handle.request_wakeup());
        assert_eq!(futex.state.load(Ordering::Relaxed), FUTEX_WOKEN);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn request_wakeup_from_sleeping_returns_true() {
        let futex = Arc::new(WakeupFutex::new());
        futex.state.store(FUTEX_SLEEPING, Ordering::Relaxed);

        let handle = ShardWakeupHandle::new(Arc::clone(&futex));
        // state=SLEEPING → swap(WOKEN), old=SLEEPING → true + futex_wake
        assert!(handle.request_wakeup());
        assert_eq!(futex.state.load(Ordering::Relaxed), FUTEX_WOKEN);
    }

    #[test]
    fn prepare_sleep_protocol_cas_awake_to_sleeping() {
        // Simule le protocole prepare_sleep du shard (CAS AWAKE→SLEEPING).
        let futex = Arc::new(WakeupFutex::new());

        // CAS(AWAKE→SLEEPING) réussit
        let result = futex.state.compare_exchange(
            FUTEX_AWAKE,
            FUTEX_SLEEPING,
            Ordering::Release,
            Ordering::Acquire,
        );
        assert!(result.is_ok());
        assert_eq!(futex.state.load(Ordering::Relaxed), FUTEX_SLEEPING);
    }

    #[test]
    fn prepare_sleep_protocol_cas_woken_fails() {
        // Si un producteur a swap(WOKEN) avant le CAS, le shard reste éveillé.
        let futex = Arc::new(WakeupFutex::new());
        futex.state.store(FUTEX_WOKEN, Ordering::Relaxed);

        let result = futex.state.compare_exchange(
            FUTEX_AWAKE,
            FUTEX_SLEEPING,
            Ordering::Release,
            Ordering::Acquire,
        );
        // CAS échoue car state=WOKEN, pas AWAKE.
        assert!(result.is_err());
        assert_eq!(result.unwrap_err(), FUTEX_WOKEN);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn wakeup_coalesces_multiple_producers() {
        // Deux producteurs swap(WOKEN) — le 2e ne déclenche pas de futex_wake
        // car old=WOKEN (pas SLEEPING).
        let futex = Arc::new(WakeupFutex::new());
        futex.state.store(FUTEX_SLEEPING, Ordering::Relaxed);

        let h1 = ShardWakeupHandle::new(Arc::clone(&futex));
        let h2 = ShardWakeupHandle::new(Arc::clone(&futex));

        assert!(h1.request_wakeup()); // old=SLEEPING → true
        assert!(!h2.request_wakeup()); // old=WOKEN → false (coalesced)
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn full_sleep_wake_cycle() {
        // Cycle complet : AWAKE → SLEEPING → WOKEN → AWAKE.
        let futex = Arc::new(WakeupFutex::new());
        assert_eq!(futex.state.load(Ordering::Relaxed), FUTEX_AWAKE);

        // Shard annonce le sommeil
        futex
            .state
            .compare_exchange(
                FUTEX_AWAKE,
                FUTEX_SLEEPING,
                Ordering::Release,
                Ordering::Acquire,
            )
            .unwrap();
        assert_eq!(futex.state.load(Ordering::Relaxed), FUTEX_SLEEPING);

        // Producteur réveille
        let handle = ShardWakeupHandle::new(Arc::clone(&futex));
        assert!(handle.request_wakeup());
        assert_eq!(futex.state.load(Ordering::Relaxed), FUTEX_WOKEN);

        // Shard reprend (mark_awake)
        futex.state.store(FUTEX_AWAKE, Ordering::Relaxed);
        assert_eq!(futex.state.load(Ordering::Relaxed), FUTEX_AWAKE);
    }
}
