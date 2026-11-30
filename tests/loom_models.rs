use loom::sync::atomic::{fence, AtomicBool, AtomicU32, AtomicUsize, Ordering};
use loom::sync::Arc;
use loom::thread;

// .6a-3c — `PacketSlotModel` + tests `loom_packet_slot_*` /
// `loom_read_hold_*` retirés. Modélisaient le protocole atomique
// `(active_readers, released, writer_active, free_queued)` du legacy
// `PacketBufPool` strippé en .6a-3c. Le path façade équivalent
// (`PoolFreeStack` + packed `(gen, refcount)` u64) est couvert par les
// tests loom intra-crate (`charting-transport/src/base/pool_freestack.rs`)
// et les tests miri (`charting-transport/tests/miri_pool_facade.rs`).

#[test]
fn loom_wakeup_coalesces_sleeping_to_woken_transition() {
    const SLEEPING: u32 = 1;
    const WOKEN: u32 = 2;

    loom::model(|| {
        let state = Arc::new(AtomicU32::new(SLEEPING));
        let wake_emits = Arc::new(AtomicU32::new(0));

        let producer_a = {
            let state = Arc::clone(&state);
            let wake_emits = Arc::clone(&wake_emits);
            thread::spawn(move || {
                let old = state.swap(WOKEN, Ordering::AcqRel);
                if old == SLEEPING {
                    wake_emits.fetch_add(1, Ordering::AcqRel);
                }
            })
        };
        let producer_b = {
            let state = Arc::clone(&state);
            let wake_emits = Arc::clone(&wake_emits);
            thread::spawn(move || {
                let old = state.swap(WOKEN, Ordering::AcqRel);
                if old == SLEEPING {
                    wake_emits.fetch_add(1, Ordering::AcqRel);
                }
            })
        };

        producer_a.join().unwrap();
        producer_b.join().unwrap();

        assert_eq!(state.load(Ordering::Acquire), WOKEN);
        // Exactement 1 des deux voit old=SLEEPING → 1 wake.
        assert_eq!(wake_emits.load(Ordering::Acquire), 1);
    });
}

#[test]
fn loom_prepare_sleep_then_rescan_restores_awake() {
    const AWAKE: u32 = 0;
    const SLEEPING: u32 = 1;
    const WOKEN: u32 = 2;

    loom::model(|| {
        let state = Arc::new(AtomicU32::new(AWAKE));
        let work_arrived = Arc::new(AtomicBool::new(false));

        let shard = {
            let state = Arc::clone(&state);
            let work_arrived = Arc::clone(&work_arrived);
            thread::spawn(move || {
                // prepare_sleep : CAS(AWAKE→SLEEPING) → recheck
                if state
                    .compare_exchange(AWAKE, SLEEPING, Ordering::Release, Ordering::Acquire)
                    .is_err()
                {
                    // state=WOKEN → producteur a signalé
                    state.store(AWAKE, Ordering::Relaxed);
                    return true;
                }
                if work_arrived.load(Ordering::Acquire) {
                    state.store(AWAKE, Ordering::Relaxed);
                    true
                } else {
                    false
                }
            })
        };
        let producer = {
            let state = Arc::clone(&state);
            let work_arrived = Arc::clone(&work_arrived);
            thread::spawn(move || {
                work_arrived.store(true, Ordering::Release);
                // swap(WOKEN) — identique au vrai producteur
                state.swap(WOKEN, Ordering::AcqRel);
            })
        };

        let resumed = shard.join().unwrap();
        producer.join().unwrap();

        let final_state = state.load(Ordering::Acquire);
        let final_work = work_arrived.load(Ordering::Acquire);
        assert!(final_work);
        // Si le shard a repris (resumed=true), il a remis state=AWAKE.
        // Si le shard dort (resumed=false), state=SLEEPING ou WOKEN.
        // Si state=WOKEN, un futex_wake sera émis (ou a été émis).
        // Si state=SLEEPING, le producteur n'a pas encore fait le swap.
        assert!(final_state == AWAKE || final_state == WOKEN || !resumed);
    });
}

// .6a-3c — tests `loom_packet_slot_commit_release_reader_drop_recycles_exactly_once`
// + `loom_packet_slot_try_read_blocked_during_reservation_succeeds_after_commit`
// retirés (cf. note `PacketSlotModel` ci-dessus). Le path façade équivalent
// est couvert par `pool_freestack.rs` (loom intra-crate).

// ══════════════════════════════════════════════════════════════════════════
// Loom wakeup coalescing models — step 7.1b (futex 3-state)
// ══════════════════════════════════════════════════════════════════════════
//
// Modèle du protocole 3-états futex utilisé par le shard quiche.
//
// Protocole implémenté :
//
// Producteur :
//   ring.try_push(cmd);
//   old = state.swap(WOKEN, AcqRel);       // toujours écrire WOKEN
//   if old == SLEEPING { futex_wakes += 1; } // simuler futex_wake syscall
//
// Shard (consommateur) :
//   drain_ring();
//   if state.compare_exchange(AWAKE, SLEEPING, Release, Acquire).is_err() {
//       state.store(AWAKE, Relaxed); continue; // producteur a signalé
//   }
//   if !ring_empty() { state.store(AWAKE, Relaxed); continue; }
//   // dormir (simulé par poll_count += 1)
//   state.store(AWAKE, Relaxed);             // "je suis réveillé"

const MODEL_AWAKE: u32 = 0;
const MODEL_SLEEPING: u32 = 1;
const MODEL_WOKEN: u32 = 2;

/// Ring + wakeup 3-state — modèle simplifié pour loom.
///
/// Modélise le protocole futex de `UringCore` :
/// - state=AWAKE(0) : shard actif, pas besoin de wakeup
/// - state=SLEEPING(1) : shard annonce qu'il va dormir
/// - state=WOKEN(2) : producteur a signalé un wakeup
/// - Producteur : push ring → swap(WOKEN, AcqRel) → si old=SLEEPING : futex_wake
/// - Shard : CAS(AWAKE→SLEEPING, Release, Acquire) → recheck ring → si travail : store(AWAKE)
///
/// Propriété vérifiée : si le shard entre en poll (pas de travail au recheck),
/// tout push concurrent a fait swap(WOKEN) → émettra futex_wake → réveillera le poll.
#[derive(Debug)]
struct WakeupModel {
    /// Simule le ring SPSC (capacité 4).
    head: AtomicUsize,
    tail: AtomicUsize,
    /// État 3-valeurs : AWAKE(0), SLEEPING(1), WOKEN(2).
    state: AtomicU32,
    /// Compteur de futex_wake (simulé).
    futex_wakes: AtomicUsize,
}

impl WakeupModel {
    fn new() -> Self {
        Self {
            head: AtomicUsize::new(0),
            tail: AtomicUsize::new(0),
            state: AtomicU32::new(MODEL_AWAKE),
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
        // Capacité 4 — assez pour 2 producteurs sans blocage.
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

    /// Protocole producteur (identique à `ShardWakeupHandle::request_wakeup`) :
    /// push dans le ring, puis swap(WOKEN, AcqRel). Si old=SLEEPING → futex_wake.
    /// Le swap passe TOUJOURS state à WOKEN — le shard le détecte via CAS(AWAKE→SLEEPING).
    fn producer_push_and_wake(&self) -> bool {
        if !self.try_push() {
            return false;
        }
        let old = self.state.swap(MODEL_WOKEN, Ordering::AcqRel);
        if old == MODEL_SLEEPING {
            self.futex_wakes.fetch_add(1, Ordering::Relaxed);
        }
        true
    }

    /// Protocole shard (identique à `prepare_sleep` + poll) :
    /// drain → CAS(AWAKE→SLEEPING) → recheck → si travail : store(AWAKE), stay awake.
    /// Si CAS échoue (state=WOKEN) → stay awake (un producteur a signalé).
    /// Retourne true si le shard est resté éveillé.
    fn shard_sleep_and_recheck(&self) -> bool {
        // Drain tout
        while self.try_pop() {}

        // CAS atomique : AWAKE→SLEEPING. Si state=WOKEN, un producteur a signalé.
        if self
            .state
            .compare_exchange(
                MODEL_AWAKE,
                MODEL_SLEEPING,
                Ordering::Release,
                Ordering::Acquire,
            )
            .is_err()
        {
            // state=WOKEN → rester éveillé.
            self.state.store(MODEL_AWAKE, Ordering::Relaxed);
            while self.try_pop() {}
            return true;
        }

        // state=SLEEPING. Recheck : du travail a-t-il été poussé ?
        if self.ring_not_empty() {
            self.state.store(MODEL_AWAKE, Ordering::Relaxed);
            while self.try_pop() {}
            return true;
        }

        // Pas de travail visible. Le shard va entrer en poll (FUTEX_WAIT).
        // Tout producteur futur fera swap(WOKEN) → old=SLEEPING → futex_wake.
        false
    }
}

/// Test #1 — Un producteur, un shard. Le CAS(SLEEPING→WOKEN) garantit que si le
/// shard dort, le prochain push émettra futex_wake.
#[test]
fn loom_wakeup_coalescing_producer_shard() {
    loom::model(|| {
        let m = Arc::new(WakeupModel::new());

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
        let shard_stayed_awake = shard.join().unwrap();

        let wakes = m.futex_wakes.load(Ordering::Relaxed);
        let ring_remaining = m
            .head
            .load(Ordering::Acquire)
            .wrapping_sub(m.tail.load(Ordering::Acquire));

        // Propriété : si le shard a dormi (returned false), soit l'item a été
        // consommé (ring_remaining == 0), soit un futex_wake a été émis (wakes > 0)
        // pour réveiller le poll.
        if !shard_stayed_awake && ring_remaining > 0 {
            assert!(
                wakes > 0,
                "BUG: shard dort, ring non vide, pas de futex_wake"
            );
        }

        // Coalescing : au plus 1 wake
        assert!(wakes <= 1);
    });
}

/// Test #2 — Coalescing : un producteur pousse deux items séquentiellement.
/// Le deuxième CAS échoue quand state=WOKEN ou AWAKE. Au plus 2 futex_wake.
/// Utilise 2 threads seulement pour que loom termine en temps raisonnable.
#[test]
fn loom_wakeup_two_producers_one_shard() {
    loom::model(|| {
        let m = Arc::new(WakeupModel::new());

        let producer = {
            let m = Arc::clone(&m);
            thread::spawn(move || {
                // Premier push + wakeup
                m.producer_push_and_wake();
                // Deuxième push + wakeup (devrait coalescer si le shard n'a pas changé state)
                m.producer_push_and_wake();
            })
        };

        let shard = {
            let m = Arc::clone(&m);
            thread::spawn(move || m.shard_sleep_and_recheck())
        };

        producer.join().unwrap();
        let stayed_awake = shard.join().unwrap();

        let wakes = m.futex_wakes.load(Ordering::Relaxed);
        let ring_remaining = m
            .head
            .load(Ordering::Acquire)
            .wrapping_sub(m.tail.load(Ordering::Acquire));

        if !stayed_awake && ring_remaining > 0 {
            assert!(
                wakes > 0,
                "BUG: shard dort, ring non vide, pas de futex_wake"
            );
        }
        // Coalescing : le deuxième push voit state=WOKEN → CAS échoue → 0 wake supplémentaire.
        // Au plus 2 wakes si le shard a changé state entre les deux pushes.
        assert!(wakes <= 2, "trop de wakeups : {wakes}");
    });
}

/// Test #3 — Deux producteurs sur des threads distincts + un shard.
/// Vérifie que les swap concurrents ne perdent pas de signal : si le shard dort
/// et le ring est non vide, au moins un futex_wake a été émis.
/// 3 threads — loom explore toutes les interleavings.
#[test]
fn loom_wakeup_two_concurrent_producers_one_shard() {
    loom::model(|| {
        let m = Arc::new(WakeupModel::new());

        let producer_a = {
            let m = Arc::clone(&m);
            thread::spawn(move || {
                m.producer_push_and_wake();
            })
        };

        let producer_b = {
            let m = Arc::clone(&m);
            thread::spawn(move || {
                m.producer_push_and_wake();
            })
        };

        let shard = {
            let m = Arc::clone(&m);
            thread::spawn(move || m.shard_sleep_and_recheck())
        };

        producer_a.join().unwrap();
        producer_b.join().unwrap();
        let stayed_awake = shard.join().unwrap();

        let wakes = m.futex_wakes.load(Ordering::Relaxed);
        let ring_remaining = m
            .head
            .load(Ordering::Acquire)
            .wrapping_sub(m.tail.load(Ordering::Acquire));

        // Propriété : si le shard dort et le ring est non vide, un wake a été émis.
        if !stayed_awake && ring_remaining > 0 {
            assert!(
                wakes > 0,
                "BUG: shard dort, ring non vide ({ring_remaining}), pas de futex_wake"
            );
        }

        // Au plus 2 wakes (un par producteur, si les deux voient SLEEPING).
        assert!(wakes <= 2, "trop de wakeups : {wakes}");
    });
}

// ═══════════════════════════════════════════════════════════════════
// Loom models — PayloadPool slot lifecycle (step 7.2)
// ═══════════════════════════════════════════════════════════════════

/// Modèle du slot PayloadPool : atomiques qui coordonnent writer ↔ reader ↔ recycle.
#[derive(Debug)]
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

    /// Simule try_checkout_raw : réserve le slot.
    fn checkout(&self) -> u32 {
        self.free_queued.store(false, Ordering::Release);
        self.active_readers.store(0, Ordering::Release);
        self.len.store(0, Ordering::Release);
        self.remaining_shards.store(0, Ordering::Release);
        self.generation
            .fetch_add(1, Ordering::AcqRel)
            .wrapping_add(1)
    }

    /// Simule commit(len).
    fn commit(&self, len: u32) {
        self.len.store(len, Ordering::Release);
        self.remaining_shards.store(1, Ordering::Release);
    }

    /// Simule try_read : Acquire remaining_shards, bump active_readers.
    fn try_read(&self, expected_gen: u32) -> bool {
        self.active_readers.fetch_add(1, Ordering::AcqRel);
        let ok = !self.free_queued.load(Ordering::Acquire)
            && self.generation.load(Ordering::Acquire) == expected_gen
            && self.remaining_shards.load(Ordering::Acquire) > 0;
        if !ok {
            self.active_readers.fetch_sub(1, Ordering::AcqRel);
            self.try_recycle();
        }
        ok
    }

    /// Simule guard drop : active_readers-- puis try_recycle.
    fn guard_drop(&self) {
        self.active_readers.fetch_sub(1, Ordering::AcqRel);
        fence(Ordering::SeqCst);
        self.try_recycle();
    }

    /// Simule release_shard_ref : remaining_shards-- puis try_recycle.
    fn release_shard_ref(&self) -> bool {
        let prev = self.remaining_shards.fetch_sub(1, Ordering::AcqRel);
        if prev == 1 {
            fence(Ordering::SeqCst);
            return self.try_recycle();
        }
        false
    }

    /// Simule try_recycle_payload_slot.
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

/// Loom #1 : checkout → commit → read → guard_drop → release → slot recyclé.
#[test]
fn loom_payload_slot_checkout_commit_read_recycle() {
    loom::model(|| {
        let slot = Arc::new(PayloadSlotModel::new_free());
        let gen = slot.checkout();
        slot.commit(42);

        let s2 = slot.clone();
        let reader = thread::spawn(move || {
            assert!(s2.try_read(gen), "try_read devrait réussir");
            assert_eq!(s2.len.load(Ordering::Acquire), 42);
            s2.guard_drop();
        });

        reader.join().unwrap();
        let recycled = slot.release_shard_ref();
        assert!(recycled, "slot devrait être recyclé");
        assert!(slot.free_queued.load(Ordering::Acquire));
    });
}

/// Loom #2 : 1 slot commité, 2 readers concurrents. Slot recyclé après le dernier guard drop.
#[test]
fn loom_payload_slot_concurrent_readers() {
    loom::model(|| {
        let slot = Arc::new(PayloadSlotModel::new_free());
        let gen = slot.checkout();
        slot.commit(10);
        // Mettre remaining_shards=2 pour que release_shard_ref ne recycle pas trop tôt
        // (dans la vraie impl c'est 1, mais ici on teste 2 readers + 1 release)
        // En fait on teste le cas : 2 readers, 1 release, recycle quand tout est fini.

        let s1 = slot.clone();
        let s2 = slot.clone();

        let r1 = thread::spawn(move || {
            assert!(s1.try_read(gen));
            s1.guard_drop();
        });
        let r2 = thread::spawn(move || {
            assert!(s2.try_read(gen));
            s2.guard_drop();
        });

        r1.join().unwrap();
        r2.join().unwrap();
        let recycled = slot.release_shard_ref();
        assert!(recycled);
    });
}

/// Loom #3 : slot commité, recyclé, re-checkout. L'ancien lease est rejeté (stale).
#[test]
fn loom_payload_slot_stale_lease_rejected() {
    loom::model(|| {
        let slot = Arc::new(PayloadSlotModel::new_free());
        let old_gen = slot.checkout();
        slot.commit(5);
        slot.release_shard_ref();
        // Slot recyclé → nouveau checkout
        let new_gen = slot.checkout();
        slot.commit(7);
        assert_ne!(old_gen, new_gen);

        let s2 = slot.clone();
        let stale = thread::spawn(move || {
            // L'ancien gen ne matche plus → try_read échoue
            let ok = s2.try_read(old_gen);
            assert!(!ok, "stale lease devrait être rejeté");
        });

        stale.join().unwrap();
        slot.release_shard_ref();
    });
}

/// Loom #4 : release_shard_ref concurrent avec guard_drop. Slot recyclé exactement une fois.
#[test]
fn loom_release_concurrent_with_guard_drop() {
    loom::model(|| {
        let slot = Arc::new(PayloadSlotModel::new_free());
        let gen = slot.checkout();
        slot.commit(99);

        // Un reader tient un guard
        assert!(slot.try_read(gen));

        let s_release = slot.clone();
        let s_guard = slot.clone();

        // Thread A : release_shard_ref
        let t1 = thread::spawn(move || s_release.release_shard_ref());
        // Thread B : guard_drop
        let t2 = thread::spawn(move || {
            s_guard.guard_drop();
        });

        let _r1 = t1.join().unwrap();
        t2.join().unwrap();

        // Le slot doit être recyclé (exactement une fois via CAS sur free_queued)
        assert!(
            slot.free_queued.load(Ordering::Acquire),
            "slot devrait être recyclé"
        );
        // Pas de double-free : si les deux try_recycle réussissaient, le CAS empêche le second
    });
}

/// Loom #5 (L15) : 2 threads en compétition pour le dernier slot.
/// Exactement 1 obtient le checkout, l'autre reçoit None.
#[test]
fn loom_pool_exhaustion_concurrent() {
    loom::model(|| {
        // Pool avec 1 seul slot libre
        let slot = Arc::new(PayloadSlotModel::new_free());
        let won = Arc::new(AtomicU32::new(0));

        let t1 = {
            let slot = Arc::clone(&slot);
            let won = Arc::clone(&won);
            thread::spawn(move || {
                // CAS sur free_queued : true→false (simule pop du free_slots ArrayQueue)
                let got = slot
                    .free_queued
                    .compare_exchange(true, false, Ordering::AcqRel, Ordering::Acquire)
                    .is_ok();
                if got {
                    won.fetch_add(1, Ordering::Relaxed);
                }
                got
            })
        };
        let t2 = {
            let slot = Arc::clone(&slot);
            let won = Arc::clone(&won);
            thread::spawn(move || {
                let got = slot
                    .free_queued
                    .compare_exchange(true, false, Ordering::AcqRel, Ordering::Acquire)
                    .is_ok();
                if got {
                    won.fetch_add(1, Ordering::Relaxed);
                }
                got
            })
        };

        let r1 = t1.join().unwrap();
        let r2 = t2.join().unwrap();

        // Exactement 1 gagne le CAS
        let winners = won.load(Ordering::Relaxed);
        assert_eq!(
            winners, 1,
            "exactement 1 thread doit obtenir le slot, got {winners} (r1={r1} r2={r2})"
        );
        assert_ne!(r1, r2, "les deux résultats doivent être différents");
    });
}

/// Loom #6 : checkout sur small et large simultanément (pas d'interférence).
/// Modèle simplifié : deux slots indépendants.
#[test]
fn loom_tiered_pool_small_large_no_interference() {
    loom::model(|| {
        let small = Arc::new(PayloadSlotModel::new_free());
        let large = Arc::new(PayloadSlotModel::new_free());

        let s = small.clone();
        let l = large.clone();

        let t1 = thread::spawn(move || {
            let gen = s.checkout();
            s.commit(10);
            assert!(s.try_read(gen));
            s.guard_drop();
            s.release_shard_ref();
        });

        let t2 = thread::spawn(move || {
            let gen = l.checkout();
            l.commit(20);
            assert!(l.try_read(gen));
            l.guard_drop();
            l.release_shard_ref();
        });

        t1.join().unwrap();
        t2.join().unwrap();

        assert!(small.free_queued.load(Ordering::Acquire));
        assert!(large.free_queued.load(Ordering::Acquire));
    });
}

// .6a-3c — section `PacketBufReadGuard::into_hold → release_held` retirée
// (3 tests `loom_read_hold_*` + `loom_two_read_holds_*`). Modélisaient le
// protocole `into_hold/release_held` du legacy `PacketBufPool` strippé. Le
// path façade équivalent (`Slot<Borrowed>` + Drop ↔ free_stack push) est
// couvert par `pool_freestack.rs` (loom intra-crate) + `pool_facade.rs`
// (miri unit + integration).
