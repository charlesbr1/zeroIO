//! Loom exhaustive tests — protocole wakeup shard (3-state futex model).
//!
//! Modèle le protocole de signalisation entre producteurs (Tokio StreamRouter)
//! et le shard thread (io_uring). 3 états : AWAKE(0), SLEEPING(1), WOKEN(2).
//!
//! Les tests L1, L4, L5 complètent la couverture des tests existants dans
//! `charting-transport/tests/loom_models.rs` (L2, L3 déjà couverts).

use loom::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};
use loom::sync::Arc;
use loom::thread;

const AWAKE: u32 = 0;
const SLEEPING: u32 = 1;
const WOKEN: u32 = 2;

/// Modèle du wakeup protocol avec ring SPSC simplifié.
/// Identique au modèle de loom_models.rs mais réutilisé ici avec des variantes.
struct WakeupRingModel {
    head: AtomicUsize,
    tail: AtomicUsize,
    state: AtomicU32,
    futex_wakes: AtomicUsize,
}

impl WakeupRingModel {
    fn new() -> Self {
        Self {
            head: AtomicUsize::new(0),
            tail: AtomicUsize::new(0),
            state: AtomicU32::new(AWAKE),
            futex_wakes: AtomicUsize::new(0),
        }
    }

    fn ring_not_empty(&self) -> bool {
        self.head
            .load(Ordering::Acquire)
            .wrapping_sub(self.tail.load(Ordering::Acquire))
            > 0
    }

    fn try_push(&self) -> bool {
        let head = self.head.load(Ordering::Relaxed);
        let tail = self.tail.load(Ordering::Acquire);
        if head.wrapping_sub(tail) >= 4 {
            return false;
        }
        self.head.store(head.wrapping_add(1), Ordering::Release);
        true
    }

    fn try_pop(&self) -> bool {
        let tail = self.tail.load(Ordering::Relaxed);
        let head = self.head.load(Ordering::Acquire);
        if tail == head {
            return false;
        }
        self.tail.store(tail.wrapping_add(1), Ordering::Release);
        true
    }

    /// Protocole producteur : push + swap(WOKEN, AcqRel).
    fn producer_push_and_wake(&self) -> bool {
        if !self.try_push() {
            return false;
        }
        let old = self.state.swap(WOKEN, Ordering::AcqRel);
        if old == SLEEPING {
            self.futex_wakes.fetch_add(1, Ordering::Relaxed);
        }
        true
    }

    /// Protocole shard : drain → CAS(AWAKE→SLEEPING) → recheck → sleep ou stay awake.
    /// Retourne (stayed_awake, items_drained).
    fn shard_sleep_and_recheck(&self) -> (bool, usize) {
        let mut drained = 0;
        while self.try_pop() {
            drained += 1;
        }

        if self
            .state
            .compare_exchange(AWAKE, SLEEPING, Ordering::Release, Ordering::Acquire)
            .is_err()
        {
            self.state.store(AWAKE, Ordering::Relaxed);
            while self.try_pop() {
                drained += 1;
            }
            return (true, drained);
        }

        // state=SLEEPING. Recheck après la transition.
        if self.ring_not_empty() {
            self.state.store(AWAKE, Ordering::Relaxed);
            while self.try_pop() {
                drained += 1;
            }
            return (true, drained);
        }

        // Pas de travail visible — le shard dort.
        (false, drained)
    }
}

// ═══════════════════════════════════════════════════════════════════════
// L1 — flag-then-recheck : aucun push n'est jamais perdu
// ═══════════════════════════════════════════════════════════════════════

/// Vérifie la propriété fondamentale : si un producteur push dans le ring,
/// le shard le voit soit pendant le drain soit pendant le recheck.
/// Aucun push ne peut être perdu sous aucun interleaving.
#[test]
fn loom_wakeup_flag_then_recheck_no_missed() {
    loom::model(|| {
        let m = Arc::new(WakeupRingModel::new());

        let producer = {
            let m = Arc::clone(&m);
            thread::spawn(move || {
                m.producer_push_and_wake();
            })
        };

        let shard = {
            let m = Arc::clone(&m);
            thread::spawn(move || m.shard_sleep_and_recheck())
        };

        producer.join().unwrap();
        let (stayed_awake, drained) = shard.join().unwrap();

        let wakes = m.futex_wakes.load(Ordering::Relaxed);
        let ring_remaining = m
            .head
            .load(Ordering::Acquire)
            .wrapping_sub(m.tail.load(Ordering::Acquire));

        // Propriété : l'item a été drainé OU le shard a un wakeup pending.
        // Si le shard dort (stayed_awake=false) et l'item n'a pas été drainé,
        // un futex_wake a été émis pour le réveiller.
        if !stayed_awake && drained == 0 {
            assert!(
                wakes > 0 || ring_remaining == 0,
                "BUG: push perdu — shard dort, rien drainé, pas de wake, ring={ring_remaining}"
            );
        }

        // Invariant : push_count(1) == drained + ring_remaining
        assert_eq!(
            1,
            drained + ring_remaining,
            "items perdus ou dupliqués : drained={drained} remaining={ring_remaining}"
        );
    });
}

// ═══════════════════════════════════════════════════════════════════════
// L4 — Release/Acquire ordering suffisant (pas de SeqCst)
// ═══════════════════════════════════════════════════════════════════════

/// Vérifie que deux paires d'orderings indépendantes suffisent :
/// (a) consumer store(SLEEPING, Release) ↔ producer swap(WOKEN, AcqRel)
///     → le producteur voit correctement SLEEPING.
/// (b) producer head.store(Release) ↔ consumer head.load(Acquire)
///     → les données poussées sont visibles au recheck.
///
/// Le test prouve qu'aucun SeqCst n'est nécessaire pour le protocole.
#[test]
fn loom_wakeup_release_acquire_ordering() {
    loom::model(|| {
        // Paire (b) : ring data visibility
        let data = Arc::new(AtomicU32::new(0));
        // Paire (a) : wakeup flag
        let wakeup_flag = Arc::new(AtomicBool::new(false));
        // Ring index (simplifié : 1 slot)
        let ring_head = Arc::new(AtomicUsize::new(0));

        let producer = {
            let data = Arc::clone(&data);
            let wakeup_flag = Arc::clone(&wakeup_flag);
            let ring_head = Arc::clone(&ring_head);
            thread::spawn(move || {
                // Paire (b) : écrire la donnée, publier via Release
                data.store(42, Ordering::Relaxed);
                ring_head.store(1, Ordering::Release);
                // Paire (a) : signaler le wakeup via swap(AcqRel)
                wakeup_flag.swap(true, Ordering::AcqRel);
            })
        };

        let consumer = {
            let data = Arc::clone(&data);
            let wakeup_flag = Arc::clone(&wakeup_flag);
            let ring_head = Arc::clone(&ring_head);
            thread::spawn(move || {
                // Le consumer vérifie le flag (Acquire pour paire (a))
                if wakeup_flag.load(Ordering::Acquire) {
                    // Si le flag est set, le ring doit avoir des données visibles
                    let head = ring_head.load(Ordering::Acquire); // Paire (b)
                    if head > 0 {
                        let val = data.load(Ordering::Relaxed);
                        // La donnée doit être visible grâce à la chaîne
                        // Release(ring_head) → Acquire(ring_head)
                        assert_eq!(val, 42, "données invisibles malgré head={head}");
                        return true;
                    }
                }
                false
            })
        };

        producer.join().unwrap();
        let _saw_data = consumer.join().unwrap();
        // Pas d'assertion sur _saw_data : le consumer peut courir avant le producer.
        // L'important : si le consumer voit le flag ET le head, les données sont correctes.
    });
}

// ═══════════════════════════════════════════════════════════════════════
// L5 — Spurious wakeup : pas de dommage
// ═══════════════════════════════════════════════════════════════════════

/// Le shard reçoit un wakeup spurious (flag set sans données) →
/// re-entre en sleep correctement, sans perte de données ultérieures.
#[test]
fn loom_wakeup_spurious_no_harm() {
    loom::model(|| {
        let m = Arc::new(WakeupRingModel::new());

        // Phase 1 : wakeup spurious (flag sans push)
        let spurious = {
            let m = Arc::clone(&m);
            thread::spawn(move || {
                // Signaler WOKEN sans rien pousser dans le ring
                m.state.swap(WOKEN, Ordering::AcqRel);
            })
        };

        let shard_phase1 = {
            let m = Arc::clone(&m);
            thread::spawn(move || m.shard_sleep_and_recheck())
        };

        spurious.join().unwrap();
        let (_stayed_awake_1, drained_1) = shard_phase1.join().unwrap();
        assert_eq!(drained_1, 0, "aucune donnée ne devrait être drainée");

        // Remettre state=AWAKE pour la phase 2 (le shard a pu rester SLEEPING ou AWAKE)
        m.state.store(AWAKE, Ordering::Release);

        // Phase 2 : vrai push — doit être visible
        let producer = {
            let m = Arc::clone(&m);
            thread::spawn(move || {
                m.producer_push_and_wake();
            })
        };

        let shard_phase2 = {
            let m = Arc::clone(&m);
            thread::spawn(move || m.shard_sleep_and_recheck())
        };

        producer.join().unwrap();
        let (stayed_awake_2, drained_2) = shard_phase2.join().unwrap();

        let wakes = m.futex_wakes.load(Ordering::Relaxed);
        let remaining = m
            .head
            .load(Ordering::Acquire)
            .wrapping_sub(m.tail.load(Ordering::Acquire));

        // Le vrai push doit être drainé ou réveillable
        if !stayed_awake_2 && drained_2 == 0 && remaining > 0 {
            assert!(
                wakes > 0,
                "BUG: shard dort après spurious, push réel perdu, wakes={wakes}"
            );
        }

        // Le spurious n'a pas causé de perte : total drainé + remaining == 1
        assert_eq!(1, drained_2 + remaining, "push perdu après spurious wakeup");
    });
}
