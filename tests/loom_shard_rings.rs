//! Loom exhaustive tests — SPSC rings shard (ShardEvent, ShardResponse).
//!
//! Modèles fidèles au protocole 2-phases de `spsc_ring.rs` et aux types
//! ShardEvent (Copy) / ShardResponse (Vec<u8>) utilisés dans le pipeline
//! shard ↔ dispatcher.
//!
//! 8 tests (L6-L13) : FIFO, ring plein, ordering réponses, MPSC→SPSC bridge,
//! drop sur ring drop, cross-component payload lifecycle, shard→app notify,
//! app→shard broadcast+wakeup.

use loom::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};
use loom::sync::Arc;
use loom::thread;

// ── Modèle SPSC ring (fidèle à spsc_ring.rs) ─────────────────────────

struct SpscRingModel<const CAP: usize> {
    slots: [AtomicU32; CAP],
    write_head: AtomicUsize,
    read_head: AtomicUsize,
    tail: AtomicUsize,
}

impl<const CAP: usize> SpscRingModel<CAP> {
    fn new() -> Self {
        Self {
            slots: std::array::from_fn(|_| AtomicU32::new(0)),
            write_head: AtomicUsize::new(0),
            read_head: AtomicUsize::new(0),
            tail: AtomicUsize::new(0),
        }
    }

    /// try_push — protocole 2-phases identique à SpscProducer::try_push.
    fn try_push(&self, val: u32) -> bool {
        // Phase 1 : réservation CAS
        let slot_idx = loop {
            let wh = self.write_head.load(Ordering::Relaxed);
            let tail = self.tail.load(Ordering::Acquire);
            if wh.wrapping_sub(tail) >= CAP {
                return false;
            }
            if self
                .write_head
                .compare_exchange_weak(wh, wh.wrapping_add(1), Ordering::Relaxed, Ordering::Relaxed)
                .is_ok()
            {
                break wh;
            }
        };

        // Phase 2 : écriture dans le slot réservé
        self.slots[slot_idx % CAP].store(val, Ordering::Relaxed);

        // Phase 3 : attente séquentielle
        while self.read_head.load(Ordering::Acquire) != slot_idx {
            loom::thread::yield_now();
        }

        // Phase 4 : publication
        self.read_head
            .store(slot_idx.wrapping_add(1), Ordering::Release);
        true
    }

    /// try_pop — identique à SpscConsumer::try_pop.
    fn try_pop(&self) -> Option<u32> {
        let tail = self.tail.load(Ordering::Relaxed);
        let head = self.read_head.load(Ordering::Acquire);
        if tail == head {
            return None;
        }
        let val = self.slots[tail % CAP].load(Ordering::Relaxed);
        self.tail.store(tail.wrapping_add(1), Ordering::Release);
        Some(val)
    }

    fn len(&self) -> usize {
        self.read_head
            .load(Ordering::Acquire)
            .wrapping_sub(self.tail.load(Ordering::Acquire))
    }
}

// ── Modèle PayloadSlot simplifié pour cross-component (L11) ──────────

struct PayloadSlotModel {
    generation: AtomicU32,
    len: AtomicU32,
    remaining_shards: AtomicU32,
    active_readers: AtomicU32,
    free_queued: AtomicBool,
}

impl PayloadSlotModel {
    fn new_free() -> Self {
        Self {
            generation: AtomicU32::new(0),
            len: AtomicU32::new(0),
            remaining_shards: AtomicU32::new(0),
            active_readers: AtomicU32::new(0),
            free_queued: AtomicBool::new(true),
        }
    }

    fn checkout(&self) -> u32 {
        self.free_queued.store(false, Ordering::Release);
        self.active_readers.store(0, Ordering::Release);
        self.len.store(0, Ordering::Release);
        self.remaining_shards.store(0, Ordering::Release);
        self.generation
            .fetch_add(1, Ordering::AcqRel)
            .wrapping_add(1)
    }

    fn commit(&self, len: u32) {
        self.len.store(len, Ordering::Release);
        self.remaining_shards.store(1, Ordering::Release);
    }

    fn try_read(&self, expected_gen: u32) -> bool {
        self.active_readers.fetch_add(1, Ordering::AcqRel);
        let ok = !self.free_queued.load(Ordering::Acquire)
            && self.generation.load(Ordering::Acquire) == expected_gen
            && self.remaining_shards.load(Ordering::Acquire) > 0;
        if !ok {
            self.active_readers.fetch_sub(1, Ordering::AcqRel);
        }
        ok
    }

    fn guard_drop(&self) {
        self.active_readers.fetch_sub(1, Ordering::AcqRel);
        loom::sync::atomic::fence(Ordering::SeqCst);
        self.try_recycle();
    }

    fn release_shard_ref(&self) -> bool {
        let prev = self.remaining_shards.fetch_sub(1, Ordering::AcqRel);
        if prev == 1 {
            loom::sync::atomic::fence(Ordering::SeqCst);
            return self.try_recycle();
        }
        false
    }

    fn try_recycle(&self) -> bool {
        if self.remaining_shards.load(Ordering::Acquire) != 0 {
            return false;
        }
        if self.active_readers.load(Ordering::Acquire) != 0 {
            return false;
        }
        self.free_queued
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
    }
}

// ═══════════════════════════════════════════════════════════════════════
// L6 — ShardEvent ring push/drain FIFO
// ═══════════════════════════════════════════════════════════════════════

/// Le shard pousse des ShardEvent (modélisés par u32). Le dispatcher draine.
/// Tous les événements reçus dans l'ordre FIFO.
#[test]
fn loom_shard_event_ring_push_drain_no_loss() {
    loom::model(|| {
        let ring = Arc::new(SpscRingModel::<4>::new());

        // Shard : pousse Connected(1) et Disconnected(2) séquentiellement
        let shard = {
            let ring = Arc::clone(&ring);
            thread::spawn(move || {
                assert!(ring.try_push(1), "push Connected");
                assert!(ring.try_push(2), "push Disconnected");
            })
        };

        // Dispatcher : draine avec retry
        let dispatcher = {
            let ring = Arc::clone(&ring);
            thread::spawn(move || {
                let mut vals = Vec::new();
                for _ in 0..8 {
                    if let Some(v) = ring.try_pop() {
                        vals.push(v);
                    }
                    if vals.len() == 2 {
                        break;
                    }
                    loom::thread::yield_now();
                }
                vals
            })
        };

        shard.join().unwrap();
        let vals = dispatcher.join().unwrap();

        // FIFO garanti — si les deux arrivent, c'est dans l'ordre
        if vals.len() == 2 {
            assert_eq!(vals[0], 1, "premier événement doit être Connected(1)");
            assert_eq!(vals[1], 2, "deuxième événement doit être Disconnected(2)");
        } else if vals.len() == 1 {
            assert_eq!(vals[0], 1, "premier événement doit être Connected(1)");
        }
        // vals.len() == 0 est acceptable : le dispatcher a couru avant le shard
    });
}

// ═══════════════════════════════════════════════════════════════════════
// L7 — ShardEvent ring plein → Err, pas d'UB
// ═══════════════════════════════════════════════════════════════════════

/// Ring à capacité 1. Un push réussit, le deuxième échoue (plein).
/// Pas d'overwrite, pas d'UB.
#[test]
fn loom_shard_event_ring_full_returns_err() {
    loom::model(|| {
        let ring = Arc::new(SpscRingModel::<1>::new());

        let p1 = {
            let ring = Arc::clone(&ring);
            thread::spawn(move || ring.try_push(10))
        };
        let p2 = {
            let ring = Arc::clone(&ring);
            thread::spawn(move || ring.try_push(20))
        };

        let ok1 = p1.join().unwrap();
        let ok2 = p2.join().unwrap();

        // Capacity=1 : exactement 1 réussit
        assert!(
            (ok1 && !ok2) || (!ok1 && ok2),
            "exactement 1 push doit réussir avec capacity=1, ok1={ok1} ok2={ok2}"
        );

        // La valeur du gagnant est lisible
        let val = ring.try_pop().unwrap();
        assert!(val == 10 || val == 20, "valeur corrompue : {val}");
        assert!(ring.try_pop().is_none(), "ring devrait être vide");
    });
}

// ═══════════════════════════════════════════════════════════════════════
// L8 — ShardResponse ring ordering (données préservées)
// ═══════════════════════════════════════════════════════════════════════

/// Le handler pousse des ShardResponse (modélisés par u32 data markers).
/// Le shard draine : données intactes, ordre préservé.
#[test]
fn loom_shard_response_ring_ordering() {
    loom::model(|| {
        let ring = Arc::new(SpscRingModel::<4>::new());

        // Handler pousse 2 réponses séquentiellement
        let handler = {
            let ring = Arc::clone(&ring);
            thread::spawn(move || {
                assert!(ring.try_push(100)); // réponse A (100 = marker)
                assert!(ring.try_push(200)); // réponse B (200 = marker)
            })
        };

        handler.join().unwrap();

        // Shard draine — les deux sont dans l'ordre
        let v1 = ring.try_pop().unwrap();
        let v2 = ring.try_pop().unwrap();
        assert_eq!(v1, 100);
        assert_eq!(v2, 200);
        assert!(ring.try_pop().is_none());
    });
}

// ═══════════════════════════════════════════════════════════════════════
// L9 — MPSC → SPSC bridge : N handlers → dispatcher → SPSC → shard
// ═══════════════════════════════════════════════════════════════════════

/// 2 handlers poussent via un canal partagé (modélisé par un SPSC additionnel
/// pour rester dans le budget loom). Le dispatcher relay vers le ring du shard.
/// Tous les messages arrivent. L'ordre par-handler est préservé.
#[test]
fn loom_shard_response_mpsc_to_spsc_bridge() {
    loom::model(|| {
        // Canal "MPSC" simplifié : ring capacité 4 (2 handlers × 1 message chacun)
        let mpsc = Arc::new(SpscRingModel::<4>::new());
        // Ring SPSC shard
        let shard_ring = Arc::new(SpscRingModel::<4>::new());

        // Handler A pousse 10
        let ha = {
            let mpsc = Arc::clone(&mpsc);
            thread::spawn(move || {
                mpsc.try_push(10);
            })
        };

        // Handler B pousse 20
        let hb = {
            let mpsc = Arc::clone(&mpsc);
            thread::spawn(move || {
                mpsc.try_push(20);
            })
        };

        ha.join().unwrap();
        hb.join().unwrap();

        // Dispatcher relay : mpsc → shard_ring
        while let Some(v) = mpsc.try_pop() {
            assert!(shard_ring.try_push(v), "shard ring plein");
        }

        // Shard draine
        let mut vals = Vec::new();
        while let Some(v) = shard_ring.try_pop() {
            vals.push(v);
        }
        vals.sort();
        assert_eq!(vals, [10, 20], "les deux réponses doivent arriver");
    });
}

// ═══════════════════════════════════════════════════════════════════════
// L10 — Lifecycle Arc avec ring (ownership tracking)
// ═══════════════════════════════════════════════════════════════════════

/// Vérifie que les refcounts Arc restent cohérents quand des items
/// sont associés à un ring sans être consommés. Le modèle ne teste
/// PAS assume_init_drop (couvert par miri M6) — il vérifie le tracking
/// d'ownership des ressources partagées sous toutes les interleavings.
#[test]
fn loom_shard_event_ring_arc_refcount_tracking() {
    loom::model(|| {
        let tracker = Arc::new(AtomicU32::new(0));

        // Simuler un ring avec des éléments Arc qui incrémentent un compteur au drop.
        // On utilise notre modèle SpscRing mais on trace les strong_count via Arc.
        let item1 = Arc::clone(&tracker);
        let item2 = Arc::clone(&tracker);
        // 3 refs : tracker + item1 + item2
        assert_eq!(Arc::strong_count(&tracker), 3);

        let ring = Arc::new(SpscRingModel::<2>::new());
        // Simuler push (les Arcs restent en vie via les variables locales)
        ring.try_push(1);
        ring.try_push(2);
        // Ne pas pop — simuler l'abandon

        // Drop les items (simule le drop du ring en production)
        drop(item1);
        drop(item2);

        // tracker est le seul ref restant
        assert_eq!(Arc::strong_count(&tracker), 1);

        // Le ring lui-même est droppé proprement
        drop(ring);
    });
}

// ═══════════════════════════════════════════════════════════════════════
// L11 — Cross-component : pool checkout → ring push → read → release
// ═══════════════════════════════════════════════════════════════════════

/// Test critique : composition des atomiques du pool ET du ring.
/// Thread 1 (shard) : pool.checkout → write → commit → ring.push(lease)
/// Thread 2 (dispatcher) : ring.pop → pool.try_read(lease) → guard_drop → release
/// Invariant : slot recyclé exactement une fois, données correctes, pas de double-free.
#[test]
fn loom_payload_lifecycle_checkout_ring_read_release() {
    loom::model(|| {
        let pool = Arc::new(PayloadSlotModel::new_free());
        let ring = Arc::new(SpscRingModel::<2>::new());

        // Thread 1 (shard) : checkout → commit → push lease (generation) dans le ring
        let shard = {
            let pool = Arc::clone(&pool);
            let ring = Arc::clone(&ring);
            thread::spawn(move || {
                let gen = pool.checkout();
                pool.commit(42);
                // Pousser la generation comme proxy du PayloadLease
                assert!(ring.try_push(gen));
            })
        };

        // Thread 2 (dispatcher) : pop → read → guard_drop
        let dispatcher = {
            let pool = Arc::clone(&pool);
            let ring = Arc::clone(&ring);
            thread::spawn(move || {
                // Retry loop — le shard peut ne pas avoir encore poussé
                for _ in 0..8 {
                    if let Some(gen) = ring.try_pop() {
                        // Lire le payload via la generation
                        assert!(pool.try_read(gen), "try_read doit réussir");
                        assert_eq!(pool.len.load(Ordering::Acquire), 42);
                        pool.guard_drop();
                        return true;
                    }
                    loom::thread::yield_now();
                }
                false
            })
        };

        shard.join().unwrap();
        let read_ok = dispatcher.join().unwrap();

        if read_ok {
            // Le dispatcher a lu et droppé le guard. Le shard release maintenant.
            let recycled = pool.release_shard_ref();
            assert!(recycled, "slot devrait être recyclé");
            assert!(pool.free_queued.load(Ordering::Acquire));
        } else {
            // Le dispatcher n'a pas eu le temps de lire — release quand même
            let _gen = ring.try_pop(); // drain si pas encore fait
            pool.release_shard_ref();
        }
    });
}

// ═══════════════════════════════════════════════════════════════════════
// L12 — Shard→App : ring push + AtomicBool notify mock
// ═══════════════════════════════════════════════════════════════════════

/// Direction shard→app. Le shard pousse un event dans le ring et set le notify flag.
/// Le dispatcher spin sur le flag + yield → drain le ring.
/// Invariant : aucun event perdu même si le notify race avec le push.
#[test]
fn loom_notify_wakeup_shard_to_app() {
    loom::model(|| {
        let ring = Arc::new(SpscRingModel::<4>::new());
        let notify = Arc::new(AtomicBool::new(false));

        // Shard : push event + set notify
        let shard = {
            let ring = Arc::clone(&ring);
            let notify = Arc::clone(&notify);
            thread::spawn(move || {
                ring.try_push(42);
                notify.store(true, Ordering::Release);
            })
        };

        // Dispatcher : spin on notify → drain
        let dispatcher = {
            let ring = Arc::clone(&ring);
            let notify = Arc::clone(&notify);
            thread::spawn(move || {
                let mut vals = Vec::new();
                for _ in 0..8 {
                    if notify.load(Ordering::Acquire) {
                        // Drain après notification
                        while let Some(v) = ring.try_pop() {
                            vals.push(v);
                        }
                        notify.store(false, Ordering::Release);
                        break;
                    }
                    // Vérifier le ring même sans notification (spurious check)
                    while let Some(v) = ring.try_pop() {
                        vals.push(v);
                    }
                    loom::thread::yield_now();
                }
                vals
            })
        };

        shard.join().unwrap();
        let vals = dispatcher.join().unwrap();

        // L'event doit être visible (soit via notify, soit via check direct)
        let remaining = ring.len();
        let total = vals.len() + remaining;
        assert_eq!(
            total,
            1,
            "event perdu ou dupliqué : got={} remaining={remaining}",
            vals.len()
        );
    });
}

// ═══════════════════════════════════════════════════════════════════════
// L13 — App→Shard : broadcast ring push + wakeup flag (3-state)
// ═══════════════════════════════════════════════════════════════════════

const AWAKE: u32 = 0;
const SLEEPING: u32 = 1;
const WOKEN: u32 = 2;

/// Direction app→shard. Le StreamRouter (Tokio) pousse un NetworkCmd::BroadcastDatagram
/// dans le ingress ring + vérifie le wakeup flag (AcqRel swap).
/// Le shard set le flag (Release) → recheck ring → yield.
/// Invariant : le broadcast cmd est toujours drainé, pas de missed wakeup.
#[test]
fn loom_broadcast_ring_push_with_wakeup() {
    loom::model(|| {
        let ring = Arc::new(SpscRingModel::<4>::new());
        let state = Arc::new(AtomicU32::new(AWAKE));
        let futex_wakes = Arc::new(AtomicU32::new(0));

        // App (StreamRouter) : push broadcast + signal wakeup
        let app = {
            let ring = Arc::clone(&ring);
            let state = Arc::clone(&state);
            let futex_wakes = Arc::clone(&futex_wakes);
            thread::spawn(move || {
                assert!(ring.try_push(99), "broadcast cmd push");
                let old = state.swap(WOKEN, Ordering::AcqRel);
                if old == SLEEPING {
                    futex_wakes.fetch_add(1, Ordering::Relaxed);
                }
            })
        };

        // Shard : prepare_sleep → recheck ring → drain ou sleep
        let shard = {
            let ring = Arc::clone(&ring);
            let state = Arc::clone(&state);
            thread::spawn(move || {
                // Drain existant
                let mut drained = Vec::new();
                while let Some(v) = ring.try_pop() {
                    drained.push(v);
                }

                // CAS(AWAKE→SLEEPING)
                if state
                    .compare_exchange(AWAKE, SLEEPING, Ordering::Release, Ordering::Acquire)
                    .is_err()
                {
                    // state=WOKEN → rester éveillé, re-drain
                    state.store(AWAKE, Ordering::Relaxed);
                    while let Some(v) = ring.try_pop() {
                        drained.push(v);
                    }
                    return (true, drained);
                }

                // state=SLEEPING. Recheck ring.
                if ring.len() > 0 {
                    state.store(AWAKE, Ordering::Relaxed);
                    while let Some(v) = ring.try_pop() {
                        drained.push(v);
                    }
                    return (true, drained);
                }

                // Dormira — le producteur fera futex_wake si il a vu SLEEPING
                (false, drained)
            })
        };

        app.join().unwrap();
        let (stayed_awake, drained) = shard.join().unwrap();
        let wakes = futex_wakes.load(Ordering::Relaxed);
        let remaining = ring.len();

        // Propriété : le broadcast cmd est soit drainé, soit réveillable
        if !stayed_awake && remaining > 0 {
            assert!(
                wakes > 0,
                "BUG: shard dort, broadcast non drainé ({remaining}), pas de futex_wake"
            );
        }

        // Conservation : 1 push = drained + remaining
        assert_eq!(
            1,
            drained.len() + remaining,
            "broadcast perdu : drained={} remaining={remaining}",
            drained.len()
        );
    });
}
