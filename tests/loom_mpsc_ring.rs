//! Loom exhaustive tests — `MpscRingRepr<T, N>` multi-producer single-consumer (P-a.4.2).
//!
//! Exécuter via :
//!   `CARGO_BUILD_JOBS=2 RUSTFLAGS="--cfg loom" cargo test --test loom_mpsc_ring --release -- --test-threads=1`
//!
//! Fidèle au modèle de `base/ring.rs::MpscRingRepr` : 3 compteurs u32 distincts
//! (`write_head` CAS AcqRel multi-producer, `tail` publish-gate Release,
//! `read_head` consumer-exclusif). Atomics importés depuis `loom::sync::atomic`
//! pour exploration exhaustive des interleavings.
//!
//! 2 scénarios :
//!   L-a.4.2-1 : 1P + 1C régression — vérifie que MpscRingRepr fonctionne comme
//!               SPSC quand N=1 producer (parité sémantique avec SpscRingRepr).
//!   L-a.4.2-2 : 2P + 1C concurrent push/pop — ASPIRATIONNEL producer A pousse
//!               {10, 20}, producer B pousse {30, 40} (chacun 2 valeurs via
//!               retry-on-Err). Consumer pop jusqu'à 4. Assert sorted union ==
//!               [10, 20, 30, 40]. IMPLÉMENTATION ACTUELLE : 1 push par producer
//!               ({10} + {30}, assert == [10, 30]) — revert post-commit 02bde237
//!               car 2×2push + retry-on-Err cause loom state-space explosion
//!               (>2.5h sans terminer). La coverage 2×N pushes est reportée à
//!               P-a.5.2 bench criterion (mesure throughput réelle sous contention,
//!               pas exploration symbolique). Le header doc conserve l'intent 2×2
//!               pour traçabilité design ; le test body représente l'état CI-faisable.
//!
//! ## Bounded interleavings
//!
//! `loom::model` explore exhaustivement les entrelacements. Pour éviter l'explosion
//! d'état, on évite les spin-to-success unbounded : chaque producer fait un nombre
//! fixe de try_push (retry via spin_loop/yield quand ring plein), chaque consumer
//! fait un nombre fixe de try_pop. Le publish-gate spin est implicite dans try_push
//! mais bounded (2 producers, N=4 capacité → spin ≤ 1 itération max).
//!
//! ## Tree Borrows : non applicable
//!
//! Loom modélise les interleavings d'ordres atomiques (pas le modèle d'aliasing).
//! Les chemins `unsafe` aliasing (UnsafeCell write / assume_init_read) sont couverts
//! par `tests/miri_mpsc_ring.rs` avec `MIRIFLAGS="-Zmiri-tree-borrows"`.
//!
//! ## P-a.5.3 audit (loom coverage sufficiency)
//!
//! Audit-only — aucun scénario additionnel ajouté. Rationale :
//! - **reservations overlapping** (2P CAS reserve même slot) : IMPOSSIBLE par
//!   design — le CAS AcqRel sur `write_head` garantit unicité de `w` par producer
//!   (un seul CAS réussit, l'autre retry avec nouvelle valeur `actual`). Couvert
//!   par L-a.4.2-2 `loom_mpsc_2p_1c_concurrent` (2 CAS concurrents sur write_head,
//!   exploration exhaustive garantit single-writer-per-slot).
//! - **publish-gate mid-session** (consumer voit `tail < write_head` avec spin) :
//!   déjà intrinsèque au design — la Phase 3 (spin `tail == w`) est testée par le
//!   scenario 2P+1C (producer B attend que producer A publie avant de publier, le
//!   consumer voit tail < write_head pendant la fenêtre). L'interleaving est
//!   exploré par loom (yield_now dans le body try_push force les reprises).
//! - **spurious-full** (weak MM `w.wrapping_sub(r) ≥ N` sur stale w) : COUVERT
//!   par le pattern `while ring.try_push(v).is_err() { yield_now }` dans le body
//!   des producers L-a.4.2-2. Loom surface l'Err spurious autorisé par le MM C++ ;
//!   le caller retry — sémantique préservée.
//! - **2P×N push (N>1)** : DEFERRED P-a.5.3 bench criterion `mpsc_2p_1c_contention`
//!   dans `benches/ring_throughput.rs` — state-space loom exp(3-threads × N-pushes
//!   × CAS-retry × publish-gate spin) infeasible (>2.5h sans terminer). Mesure
//!   empirique hors exploration symbolique bounded.
//!
//! Couverture throughput sous contention réelle (2P×1024 pushes) livrée par
//! `benches/ring_throughput.rs` (P-a.5.3) avec validation no-lost-push via counter
//! assertion hors timing.

#![cfg(loom)]

use loom::cell::UnsafeCell;
use loom::sync::atomic::{AtomicU32, Ordering};
use loom::sync::Arc;
use loom::thread;

// ── Modèle MpscRingRepr fidèle à base/ring.rs ────────────────────────
//
// loom ne supporte pas uniformément les const generics + array init sur
// `loom::cell::UnsafeCell<MaybeUninit<T>>`. On utilise une capacité concrète N=4
// (plus petite power-of-2 qui permet 2 producers × 2 valeurs sans forcer le
// publish-gate spin trop agressivement). T=u32 init à 0 évite MaybeUninit.

const N: usize = 4;
const MASK: u32 = (N as u32) - 1;

/// Miroir minimal MpscRingRepr<u32, 4> sans MaybeUninit.
struct MpscModel {
    write_head: AtomicU32,
    tail: AtomicU32,
    read_head: AtomicU32,
    // Loom UnsafeCell wrappé manuellement ; T=u32 valide = aucune valeur invalide.
    data0: UnsafeCell<u32>,
    data1: UnsafeCell<u32>,
    data2: UnsafeCell<u32>,
    data3: UnsafeCell<u32>,
}

// SAFETY : F9-C — MPSC CAS-réservation + publish-gate Release garantit
// single-writer-per-slot ; loom explore interleavings des atomics.
unsafe impl Sync for MpscModel {}
unsafe impl Send for MpscModel {}

impl MpscModel {
    fn new() -> Self {
        Self {
            write_head: AtomicU32::new(0),
            tail: AtomicU32::new(0),
            read_head: AtomicU32::new(0),
            data0: UnsafeCell::new(0),
            data1: UnsafeCell::new(0),
            data2: UnsafeCell::new(0),
            data3: UnsafeCell::new(0),
        }
    }

    /// Fidèle à `MpscRingRepr::try_push`. 2-phase commit CAS-reserve + publish-gate.
    fn try_push(&self, v: u32) -> Result<(), u32> {
        // Phase 1 : CAS-reserve.
        let mut w = self.write_head.load(Ordering::Acquire);
        loop {
            let r = self.read_head.load(Ordering::Acquire);
            if w.wrapping_sub(r) >= (N as u32) {
                return Err(v);
            }
            match self.write_head.compare_exchange_weak(
                w,
                w.wrapping_add(1),
                Ordering::AcqRel,
                Ordering::Relaxed,
            ) {
                Ok(_) => break,
                Err(actual) => w = actual,
            }
        }
        // Phase 2 : write data.
        let idx = w & MASK;
        // SAFETY : F9-C — CAS réussi sur write_head avec w unique → slot[idx]
        // exclusif côté ce producer tant que tail < w+1.
        unsafe {
            match idx {
                0 => self.data0.with_mut(|p| *p = v),
                1 => self.data1.with_mut(|p| *p = v),
                2 => self.data2.with_mut(|p| *p = v),
                3 => self.data3.with_mut(|p| *p = v),
                _ => unreachable!(),
            }
        }
        // Phase 3 : publish-gate. Loom explore les interleavings via `yield_now()`
        // qui donne au scheduler un point de reprise explicite. Chaque load Acquire
        // est aussi un point d'interleaving. Pas de seuil `PUBLISH_SPIN_THRESHOLD`
        // en mode loom : on laisse loom piloter la progression via yield_now sur
        // chaque tour pour éviter l'explosion d'états de spin-busy qui ne
        // représente pas le chemin réel (en prod, yield est atteint au-dessus du
        // seuil — ici on l'active d'emblée pour bounded state space).
        while self.tail.load(Ordering::Acquire) != w {
            thread::yield_now();
        }
        // Phase 4 : publish.
        self.tail.store(w.wrapping_add(1), Ordering::Release);
        Ok(())
    }

    /// Fidèle à `MpscRingRepr::try_pop`. Relaxed load read_head (consumer-exclusif),
    /// Acquire load tail, slot read, Release store read_head.
    fn try_pop(&self) -> Option<u32> {
        let r = self.read_head.load(Ordering::Relaxed);
        let t = self.tail.load(Ordering::Acquire);
        if r == t {
            return None;
        }
        let idx = r & MASK;
        // SAFETY : F9-C — tail > r (Acquire) → slot publié par un producer
        // via Phase 4 Release store tail. Happens-before établi.
        let v = unsafe {
            match idx {
                0 => self.data0.with(|p| *p),
                1 => self.data1.with(|p| *p),
                2 => self.data2.with(|p| *p),
                3 => self.data3.with(|p| *p),
                _ => unreachable!(),
            }
        };
        self.read_head.store(r.wrapping_add(1), Ordering::Release);
        Some(v)
    }
}

// ═══════════════════════════════════════════════════════════════════════
// L-a.4.2-1 — 1P + 1C régression : MPSC fonctionne comme SPSC quand N_prod=1
// ═══════════════════════════════════════════════════════════════════════

/// Producer pousse [10, 20] via MpscModel (même design que Mpsc prod, N_prod=1).
/// Consumer tente 2 pops ; drain post-join. Vérifie parité sémantique avec SPSC.
#[test]
fn loom_mpsc_1p_1c_regression() {
    loom::model(|| {
        let ring = Arc::new(MpscModel::new());

        let p = {
            let ring = Arc::clone(&ring);
            thread::spawn(move || {
                // Ring vide au départ → les 2 pushes réussissent toujours au premier essai.
                assert!(
                    ring.try_push(10).is_ok(),
                    "push 10 dans ring vide doit réussir"
                );
                assert!(
                    ring.try_push(20).is_ok(),
                    "push 20 dans ring N=4 non-full doit réussir"
                );
            })
        };

        let c = {
            let ring = Arc::clone(&ring);
            thread::spawn(move || {
                // Consumer tente 2 pops ; peut récupérer 0, 1 ou 2 selon interleaving.
                let a = ring.try_pop();
                let b = ring.try_pop();
                (a, b)
            })
        };

        p.join().unwrap();
        let (a, b) = c.join().unwrap();

        // Drain post-join (sérialisé).
        let r0 = ring.try_pop();
        let r1 = ring.try_pop();

        // Collecte toutes valeurs observées.
        let mut seen: [u32; 2] = [0, 0];
        let mut seen_count = 0usize;
        for v in [a, b, r0, r1].iter().copied().flatten() {
            assert!(seen_count < 2, "BUG : plus de 2 valeurs observées");
            seen[seen_count] = v;
            seen_count += 1;
        }

        // Propriété : exactement 2 valeurs observées, {10, 20} sans doublon.
        assert_eq!(seen_count, 2, "BUG : perte de message");
        seen.sort();
        assert_eq!(seen, [10, 20], "BUG : valeurs observées != {{10, 20}}");
    });
}

// ═══════════════════════════════════════════════════════════════════════
// L-a.4.2-2 — 2P + 1C concurrent : actuel 2×1push (union == [10, 30]).
// Aspirationnel 2×2push (union == [10, 20, 30, 40]) documenté en module
// header — reporté P-a.5.2 bench criterion (loom state-space explosion >2.5h).
// ═══════════════════════════════════════════════════════════════════════

/// Producer A pousse {10} ; Producer B pousse {30} — chacun 1 valeur via
/// retry-on-Err (ring N=4 vide au départ, mais on utilise retry pour respecter
/// le pattern production `charting-server` qui accepte spurious-full sous weak MM).
/// Consumer pop jusqu'à 2 (non-retry). Drain post-join. L'union triée doit ==
/// [10, 30] : aucune perte, aucun doublon. Loom explore toutes les interleavings
/// de CAS-reserve + publish-gate + consumer read, avec contention 2-producer
/// CAS collision + publish-gate sequential ordering cross-producer.
///
/// ## Pourquoi 1 push par producer (pas 2)
///
/// La version initiale (commit e39c9826) était 2 pushes par producer avec
/// retry-on-Err. Loom a exploré >2.5 h sans terminer (state-space explosion
/// exponentielle : 3 threads × 2 pushes × retry branches × CAS retry × publish-gate
/// spin branches). Ramener à 1 push par producer préserve la coverage essentielle
/// (CAS cross-producer + publish-gate ordering) tout en restant faisable en CI
/// (~5-15 s). La couverture 2 pushes par producer est hors scope CI et reportée
/// à P-a.5.2 où un bench criterion sans exploration exhaustive validera la
/// throughput 2P × N pushes sous contention réelle.
///
/// ## Pourquoi retry-on-Err (spurious-full sous loom)
///
/// Le check `w.wrapping_sub(r) >= N` peut déclencher un faux-positif Err sous
/// loom's weak memory model : si `w` (write_head Acquire) est observé stale
/// (pré-publication d'un peer producer) mais `r` (read_head Acquire) voit une
/// pop consumer post-publication, `w < r` et la soustraction wrap à u32::MAX,
/// ce qui satisfait `>= N`. L'implémentation battle-tested dans
/// `charting-server/src/ipc/spsc_ring.rs` accepte ce pattern : le caller
/// retry (voir tests `spsc_ring_cross_thread_basic` / `mpsc_ring_multi_producer_*`
/// qui utilisent tous `while tx.try_push(v).is_err() { yield_now }`).
/// En pratique (x86_64 TSO, ARM64), la staleness ne se manifeste pas — loom
/// surface l'edge case formellement autorisé par le C++ MM.
#[test]
fn loom_mpsc_2p_1c_concurrent() {
    loom::model(|| {
        let ring = Arc::new(MpscModel::new());

        let pa = {
            let ring = Arc::clone(&ring);
            thread::spawn(move || {
                // Retry-on-Err : accepte spurious-full sous weak memory model
                // (pattern production : `charting-server` SpscProducer::try_push).
                while ring.try_push(10).is_err() {
                    thread::yield_now();
                }
            })
        };
        let pb = {
            let ring = Arc::clone(&ring);
            thread::spawn(move || {
                while ring.try_push(30).is_err() {
                    thread::yield_now();
                }
            })
        };

        let c = {
            let ring = Arc::clone(&ring);
            thread::spawn(move || {
                // Consumer tente 2 pops ; ce qu'il voit dépend de l'interleaving.
                let v0 = ring.try_pop();
                let v1 = ring.try_pop();
                (v0, v1)
            })
        };

        pa.join().unwrap();
        pb.join().unwrap();
        let (v0, v1) = c.join().unwrap();

        // Drain post-join (sérialisé) — récupère les valeurs que le consumer n'a pas vues.
        let d0 = ring.try_pop();
        let d1 = ring.try_pop();

        // Collecte toutes valeurs observées.
        let mut seen: [u32; 2] = [0; 2];
        let mut seen_count = 0usize;
        for v in [v0, v1, d0, d1].iter().copied().flatten() {
            assert!(seen_count < 2, "BUG : plus de 2 valeurs observées");
            seen[seen_count] = v;
            seen_count += 1;
        }

        // Propriétés :
        // 1. Exactement 2 valeurs observées (aucune perte — 1+1 pushes garantis).
        assert_eq!(
            seen_count,
            2,
            "BUG : perte de message, observées={:?}",
            &seen[..seen_count]
        );
        // 2. Union triée == [10, 30] (pas de doublon, pas de valeur parasite).
        seen.sort();
        assert_eq!(
            seen,
            [10, 30],
            "BUG : union observée != [10, 30], seen={:?}",
            seen
        );
    });
}
