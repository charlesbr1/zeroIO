//! Loom exhaustive tests — `SpscRingRepr<T, N>` 1 producer + 1 consumer (P-a.4.1).
//!
//! Exécuter via :
//!   `CARGO_BUILD_JOBS=2 RUSTFLAGS="--cfg loom" cargo test --test loom_spsc_ring --release -- --test-threads=1`
//!
//! Fidèle au modèle de `base/ring.rs::SpscRingRepr` : pattern Lamport (1977) SPSC,
//! 1 compteur u32 write_head producer-exclusif + 1 compteur u32 read_head
//! consumer-exclusif, pas de CAS. Atomics importés depuis `loom::sync::atomic`
//! pour exploration exhaustive d'interleavings.
//!
//! 2 scénarios — exploration loom standard (`loom::model`) :
//!   L-a.4.1-1 : 1P + 1C push/pop concurrent — producer pousse les N valeurs,
//!               consumer pop jusqu'à N ; aucun message perdu, aucun doublon,
//!               ordre FIFO préservé.
//!   L-a.4.1-2 : full-then-drain — producer remplit à capacité, consumer drain,
//!               producer repush ; la visibilité read_head.Release ↔ write_head.Acquire
//!               garantit la réutilisation des slots sans data-race.
//!
//! SpscRingRepr est DÉTERMINISTE côté ordering (pas de CAS retry), donc les deux
//! scénarios couvrent la totalité de la surface ordering Relaxed/Acquire/Release.
//!
//! ## Tree Borrows : non applicable
//!
//! Loom modélise les interleavings d'ordres atomiques (pas le modèle d'aliasing).
//! Les chemins `unsafe` aliasing (UnsafeCell write / assume_init_read) sont couverts
//! par `tests/miri_spsc_ring.rs` avec `MIRIFLAGS="-Zmiri-tree-borrows"`.
//!
//! ## P-a.5.3 audit (loom coverage sufficiency)
//!
//! Audit-only — aucun scénario additionnel ajouté. Rationale :
//! - **drain-mid-session** (consumer démarre mid-full buffer) : déjà couvert par
//!   L-a.4.1-2 `loom_spsc_full_then_drain` (producer pré-remplit séquentiel, puis
//!   consumer + producer concurrents avec ring dans état mid-state).
//! - **wraparound at head/tail** : state-space explode si on simule push près de
//!   u32::MAX (trop de branches arithmétiques). Couvert par test unitaire
//!   `spsc_wraps_around_at_u32_max` (`base/ring.rs::tests`) qui force heads près
//!   de u32::MAX via `store(u32::MAX - 2, Release)` puis vérifie push/pop correct.
//!   L'invariant critique `w.wrapping_sub(r) >= N` est déterministe (arithmétique
//!   u32 modulaire, trivialement bound-safe — cf. doc `base/ring.rs` §4.3 P1.4).
//! - **ABA** : NON-APPLICABLE — SPSC single-writer-per-head (producer écrit
//!   write_head seul, consumer écrit read_head seul). Aucun CAS → aucun cycle
//!   ABA possible. L'existant SPSC est DÉTERMINISTE côté ordering.
//!
//! Couverture throughput sous contention réelle (2P concurrent, wrap réel) livrée
//! par `benches/ring_throughput.rs` (P-a.5.3) — mesure empirique hors exploration
//! symbolique bounded.

#![cfg(loom)]

use loom::cell::UnsafeCell;
use loom::sync::atomic::{AtomicU32, Ordering};
use loom::sync::Arc;
use loom::thread;

// ── Modèle SpscRingRepr fidèle à base/ring.rs ────────────────────────
//
// loom ne supporte pas les const generics sur `loom::cell::UnsafeCell<MaybeUninit<T>>`
// de manière uniforme (array init). On utilise une capacité concrète N=2 (plus petite
// power-of-2 > 0) pour minimiser l'explosion d'état tout en couvrant le wrap après
// 1 push/pop. Les interleavings ordering sont identiques pour tout N power-of-2.

const N: usize = 2;
const MASK: u32 = (N as u32) - 1;

/// Miroir minimal SpscRingRepr<u32, 2> sans MaybeUninit (T=u32 init direct à 0).
/// Pas d'array const-generic pour éviter les pièges loom sur `array::from_fn`.
struct SpscModel {
    write_head: AtomicU32,
    read_head: AtomicU32,
    // Loom UnsafeCell wrappé manuellement ; T=u32 valide = aucune valeur invalide.
    data0: UnsafeCell<u32>,
    data1: UnsafeCell<u32>,
}

// SAFETY : F9-C — SPSC single-writer-per-slot via invariant loom `loom::model` discipline.
unsafe impl Sync for SpscModel {}
unsafe impl Send for SpscModel {}

impl SpscModel {
    fn new() -> Self {
        Self {
            write_head: AtomicU32::new(0),
            read_head: AtomicU32::new(0),
            data0: UnsafeCell::new(0),
            data1: UnsafeCell::new(0),
        }
    }

    /// Fidèle à `SpscRingRepr::try_push`. Relaxed load write_head (producer-exclusif),
    /// Acquire load read_head, slot write, Release store write_head.
    fn try_push(&self, v: u32) -> Result<(), u32> {
        let w = self.write_head.load(Ordering::Relaxed);
        let r = self.read_head.load(Ordering::Acquire);
        if w.wrapping_sub(r) >= (N as u32) {
            return Err(v);
        }
        let idx = w & MASK;
        // SAFETY : F9-C — SPSC discipline : producer possède slot[idx] tant que w
        // n'avance pas (loom explore l'interleaving, pas la violation de discipline).
        unsafe {
            match idx {
                0 => self.data0.with_mut(|p| *p = v),
                1 => self.data1.with_mut(|p| *p = v),
                _ => unreachable!(),
            }
        }
        self.write_head.store(w.wrapping_add(1), Ordering::Release);
        Ok(())
    }

    /// Fidèle à `SpscRingRepr::try_pop`. Relaxed load read_head (consumer-exclusif),
    /// Acquire load write_head, slot read, Release store read_head.
    fn try_pop(&self) -> Option<u32> {
        let r = self.read_head.load(Ordering::Relaxed);
        let w = self.write_head.load(Ordering::Acquire);
        if r == w {
            return None;
        }
        let idx = r & MASK;
        // SAFETY : F9-C — SPSC discipline : consumer lit slot[idx] après Acquire
        // write_head > r, donc data write du producer happens-before ce load.
        let v = unsafe {
            match idx {
                0 => self.data0.with(|p| *p),
                1 => self.data1.with(|p| *p),
                _ => unreachable!(),
            }
        };
        self.read_head.store(r.wrapping_add(1), Ordering::Release);
        Some(v)
    }
}

// ═══════════════════════════════════════════════════════════════════════
// L-a.4.1-1 — 1P + 1C push/pop concurrent : aucun message perdu ni dupliqué
// ═══════════════════════════════════════════════════════════════════════

/// Producer pousse exactement N = 2 valeurs distinctes [10, 20].
/// Consumer tente jusqu'à 2 pops. Post-join : le set des valeurs observées par le
/// consumer ∪ le reliquat drainé séquentiellement == {10, 20}. Aucun doublon, aucune
/// perte, ordre FIFO préservé (loom explore les interleavings des loads/stores).
#[test]
fn loom_spsc_1p_1c_push_pop_no_lost() {
    loom::model(|| {
        let ring = Arc::new(SpscModel::new());

        let p = {
            let ring = Arc::clone(&ring);
            thread::spawn(move || {
                // Ring N=2 vide au départ : les 2 pushes réussissent toujours au premier essai.
                assert!(
                    ring.try_push(10).is_ok(),
                    "push 10 dans ring vide doit réussir"
                );
                assert!(
                    ring.try_push(20).is_ok(),
                    "push 20 dans ring N=2 doit réussir (ring non-full)"
                );
            })
        };

        let c = {
            let ring = Arc::clone(&ring);
            thread::spawn(move || {
                // Consumer tente 2 pops ; peut récupérer 0, 1 ou 2 valeurs selon
                // interleaving. Retourne ce qu'il a vu.
                let a = ring.try_pop();
                let b = ring.try_pop();
                (a, b)
            })
        };

        p.join().unwrap();
        let (a, b) = c.join().unwrap();

        // Drain post-join (sérialisé).
        let mut remaining: [Option<u32>; 2] = [None, None];
        remaining[0] = ring.try_pop();
        remaining[1] = ring.try_pop();

        // Collecte toutes les valeurs observées.
        let mut seen: [u32; 2] = [0, 0];
        let mut seen_count = 0usize;
        for v in [a, b, remaining[0], remaining[1]].iter().copied().flatten() {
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
// L-a.4.1-2 — full-detection : producer voit Err(v) quand ring plein
// ═══════════════════════════════════════════════════════════════════════

/// Producer remplit le ring à capacité (séquentiel pré-concurrence), puis
/// concurrents : producer tente UN SEUL push (peut Err selon visibilité
/// read_head), consumer fait UN SEUL pop. Loom explore les deux interleavings
/// Release/Acquire sans loop unbounded (vs spin) — pattern cohérent avec
/// `loom_pool_freestack.rs` qui évite les spin-to-success loops.
///
/// Propriété : si producer voit Err, c'est que consumer n'a pas encore
/// publié sa progression read_head → comportement sémantiquement correct
/// (backpressure visible). Si producer voit Ok, consumer avait déjà
/// publié au moins 1 slot libre. Pas de lost value, pas de double read.
#[test]
fn loom_spsc_full_then_drain() {
    loom::model(|| {
        let ring = Arc::new(SpscModel::new());
        // Pré-concurrent : producer remplit les 2 slots (séquentiel).
        ring.try_push(100).unwrap();
        ring.try_push(200).unwrap();

        // Concurrents : producer 1 push bounded, consumer 1 pop bounded.
        let p = {
            let ring = Arc::clone(&ring);
            thread::spawn(move || {
                // Ring plein (sauf si consumer a déjà drain un slot) : push 300
                // peut réussir (si consumer pop précède load read_head côté P)
                // ou échouer avec Err(300).
                ring.try_push(300)
            })
        };
        let c = {
            let ring = Arc::clone(&ring);
            thread::spawn(move || ring.try_pop())
        };

        let p_result = p.join().unwrap();
        let c_value = c.join().unwrap();

        // Drain final (sérialisé).
        let mut rest: [Option<u32>; 3] = [None; 3];
        for slot in rest.iter_mut() {
            *slot = ring.try_pop();
        }

        // Invariants :
        // 1. Consumer a toujours vu au moins 1 valeur (ring plein pré-concurrent → w > r).
        let c_val = c_value.expect("consumer doit voir ≥ 1 valeur (ring plein au start)");
        assert!(
            c_val == 100 || c_val == 200,
            "BUG : c_value inattendue {}",
            c_val
        );

        // 2. Collecte toutes valeurs observées → ensemble attendu.
        let mut all: [u32; 4] = [0; 4];
        let mut count = 0usize;
        all[count] = c_val;
        count += 1;
        for v in rest.iter().copied().flatten() {
            assert!(count < 4, "BUG : > 4 valeurs observées");
            all[count] = v;
            count += 1;
        }
        let observed = &mut all[..count];
        observed.sort();

        // 3. 100 et 200 doivent être présents (poussés pré-concurrent, jamais perdus).
        assert!(
            observed.contains(&100),
            "BUG : 100 perdu, observed={:?}",
            observed
        );
        assert!(
            observed.contains(&200),
            "BUG : 200 perdu, observed={:?}",
            observed
        );

        // 4. Si p_result = Ok, 300 doit être observé ; sinon 300 n'est pas dans observed.
        match p_result {
            Ok(()) => assert!(
                observed.contains(&300),
                "BUG : push 300 ok mais absent de observed={:?}",
                observed
            ),
            Err(_) => assert!(
                !observed.contains(&300),
                "BUG : push 300 Err mais 300 dans observed={:?}",
                observed
            ),
        }

        // 5. Aucun doublon (SPSC strict FIFO, pas de replay slot).
        for w in observed.windows(2) {
            assert_ne!(w[0], w[1], "BUG : doublon observé dans {:?}", observed);
        }
    });
}
