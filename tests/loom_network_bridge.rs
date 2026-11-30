//! Loom exhaustive tests pour le ring buffer MPSC.
//!
//! Le modèle reproduit fidèlement le protocole 2 phases de `spsc_ring.rs` :
//! 1. CAS write_head (réservation exclusive du slot)
//! 2. Écriture dans le slot réservé
//! 3. Spin read_head == slot (attente des producteurs précédents)
//! 4. Store read_head (publication — le consumer peut lire)
//!
//! Les slots sont des AtomicU32 pour la vérification loom
//! (UnsafeCell + MaybeUninit ne sont pas supportés par loom).

use loom::sync::atomic::{AtomicUsize, Ordering};
use loom::sync::Arc;
use loom::thread;

// ─── Modèle MPSC ring 2 phases (fidèle à spsc_ring.rs) ─────────────

struct MpscRingModel {
    slot: [loom::sync::atomic::AtomicU32; 2],
    write_head: AtomicUsize,
    read_head: AtomicUsize,
    tail: AtomicUsize,
    capacity: usize,
}

impl MpscRingModel {
    fn new(capacity: usize) -> Self {
        Self {
            slot: [
                loom::sync::atomic::AtomicU32::new(0),
                loom::sync::atomic::AtomicU32::new(0),
            ],
            write_head: AtomicUsize::new(0),
            read_head: AtomicUsize::new(0),
            tail: AtomicUsize::new(0),
            capacity,
        }
    }

    /// try_push — protocole 2 phases identique à SpscProducer::try_push.
    fn try_push(&self, val: u32) -> bool {
        // Phase 1 : réserver via CAS
        let slot_idx = loop {
            let wh = self.write_head.load(Ordering::Relaxed);
            let tail = self.tail.load(Ordering::Acquire);
            if wh.wrapping_sub(tail) >= self.capacity {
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

        // Phase 2 : écrire dans le slot réservé
        self.slot[slot_idx % self.capacity].store(val, Ordering::Relaxed);

        // Phase 3 : attendre la publication séquentielle
        while self.read_head.load(Ordering::Acquire) != slot_idx {
            loom::thread::yield_now();
        }

        // Phase 4 : publier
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
        let val = self.slot[tail % self.capacity].load(Ordering::Relaxed);
        self.tail.store(tail.wrapping_add(1), Ordering::Release);
        Some(val)
    }
}

// ─── Test loom #1 : 1 producteur + 1 consommateur (régression SPSC) ──

#[test]
fn loom_mpsc_ring_single_producer_single_consumer() {
    loom::model(|| {
        let ring = Arc::new(MpscRingModel::new(1));

        let producer = {
            let ring = Arc::clone(&ring);
            thread::spawn(move || {
                ring.try_push(1);
                ring.try_push(2);
            })
        };
        let consumer = {
            let ring = Arc::clone(&ring);
            thread::spawn(move || {
                let mut vals = Vec::new();
                for _ in 0..4 {
                    if let Some(v) = ring.try_pop() {
                        vals.push(v);
                    }
                    loom::thread::yield_now();
                }
                vals
            })
        };

        producer.join().unwrap();
        let vals = consumer.join().unwrap();

        // FIFO garanti — si les deux valeurs arrivent, c'est dans l'ordre
        if vals.len() == 2 {
            assert_eq!(vals[0], 1);
            assert_eq!(vals[1], 2);
        } else if vals.len() == 1 {
            assert_eq!(vals[0], 1);
        }
    });
}

// ─── Test loom #2 : 2 producteurs, pas de consommateur ───────────────
// Capacité 2 — les deux producteurs doivent réussir, pas de perte.
// Pas de consumer concurrent → état minimal pour loom.

#[test]
fn loom_mpsc_ring_two_producers_both_succeed() {
    loom::model(|| {
        let ring = Arc::new(MpscRingModel::new(2));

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

        // Les deux doivent réussir (capacity = 2, pas de consumer)
        assert!(ok1, "producteur 1 a échoué");
        assert!(ok2, "producteur 2 a échoué");

        // Drain et vérifier — les deux valeurs sont présentes
        let v1 = ring.try_pop().unwrap();
        let v2 = ring.try_pop().unwrap();
        assert!(ring.try_pop().is_none());

        let mut vals = [v1, v2];
        vals.sort();
        assert_eq!(vals, [10, 20], "perte ou corruption : [{v1}, {v2}]");
    });
}

// ─── Test loom #3 : 2 producteurs, ring plein → pas de corruption ────

#[test]
fn loom_mpsc_ring_two_producers_full_ring() {
    loom::model(|| {
        let ring = Arc::new(MpscRingModel::new(1));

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

        // Exactement 1 des 2 réussit : capacity = 1, pas de consumer → pas de drain.
        assert!(
            ok1 ^ ok2,
            "exactement 1 producteur doit réussir (capacity=1, pas de consumer)"
        );

        // Le gagnant a écrit sa valeur — vérifier qu'elle est lisible
        let val = ring.try_pop().unwrap();
        assert!(val == 10 || val == 20);
    });
}

// ─── Test loom #4 : 1 producteur 2 pushes — FIFO garanti ─────────────
// Vérifie que 2 pushes séquentiels depuis le même thread conservent l'ordre.

#[test]
fn loom_mpsc_ring_single_producer_fifo() {
    loom::model(|| {
        let ring = Arc::new(MpscRingModel::new(2));

        let p = {
            let ring = Arc::clone(&ring);
            thread::spawn(move || {
                assert!(ring.try_push(1));
                assert!(ring.try_push(2));
            })
        };

        p.join().unwrap();

        assert_eq!(ring.try_pop(), Some(1));
        assert_eq!(ring.try_pop(), Some(2));
        assert_eq!(ring.try_pop(), None);
    });
}
