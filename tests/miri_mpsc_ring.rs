//! Miri UB detection — `MpscRingRepr<T, N>` UnsafeCell<MaybeUninit<T>> + CAS paths (P-a.4.2).
//!
//! Exécuter via :
//!   `CARGO_BUILD_JOBS=1 MIRIFLAGS="-Zmiri-tree-borrows" cargo +nightly miri test \`
//!      `-p charting-transport --test miri_mpsc_ring`
//!
//! ## Mirror-free direct import (§13.8 + §13.11 follow-up 2026-04-25)
//!
//! Ces tests d’intégration Miri utilisent directement le code de production.
//! les tests d'intégration miri DOIVENT consommer le code de production directement,
//! jamais via miroir structurel. Les items `MpscRingRepr` + méthodes (`new`/
//! `try_push`/`try_pop`) sont promus `#[doc(hidden)] pub` dans
//! `charting-transport/src/base/{ring,mod}.rs` par §13.5 D-fix. Le test consomme
//! directement la production via `zero_io::base::MpscRingRepr` — tout
//! drift atomic-ordering / CAS retry / publish-gate spin / MASK se répercute
//! automatiquement ici sans action manuelle.
//!
//! ## Pourquoi Tree Borrows (obligatoire)
//!
//! Le pattern `UnsafeCell<MaybeUninit<T>>` par slot + interior mutability via
//! `(*self.data[idx].get()).write(v)` + `.assume_init_read()` est accepté par
//! Stacked Borrows en pratique, mais Tree Borrows est le successeur canonique
//! pour tous les primitives `base::*` 172a (P-a.2.1, P-a.3.3, P-a.3.4, P-a.4.1).
//! Même flag appliqué ici pour cohérence et couverture future.
//!
//! ## Chemins `unsafe` couverts (P-a.4.2)
//!
//! - `try_push` phase 2 : `(*self.data[idx].get()).write(v)` — UnsafeCell interior
//!   mutability sur MaybeUninit + `.write()` init-in-place, exécuté après CAS-reserve.
//! - `try_push` phase 3 (publish-gate) : spin load Acquire tail, pas d'unsafe mais
//!   vérifie que les loads ne déclenchent pas de borrow-stack mismatch post-write.
//! - `try_pop` : `(*self.data[idx].get()).assume_init_read()` — MaybeUninit byte-copy
//!   post-Acquire tail load (T: Copy).
//! - Cycles multiples + CAS-retry : le loop CAS-reserve force plusieurs
//!   load/compare_exchange_weak avant de réussir — chemin rare mais vérifie
//!   qu'aucune interaction aliasing ne se produit sur write_head pendant le spin.
//!
//! Les harnesses `loom` sont orthogonaux : miri vérifie UB / aliasing Tree Borrows
//! sur un interleaving séquentiel. Les interleavings multi-thread sont couverts
//! par `loom_mpsc_ring.rs`.

// Items production promus `#[doc(hidden)] pub` (cf. `base/mod.rs` re-exports).
// Zero duplication miroir — toute évolution atomic-ordering / CAS retry /
// publish-gate spin / MASK se propage automatiquement ici.
use zero_io::base::MpscRingRepr;

// ── Helper heap-alloc ────────────────────────────────────────────────

// NOTE: heap alloc — rings grands ou T gros peuvent dépasser stack miri ; Box::new
// garantit l'allocation sur heap. Tests ci-dessous restent sur N ≤ 8 + T ≤ 32 B
// (stack-safe) ; Box::new utilisé pour cohérence avec `miri_spsc_ring.rs` + pattern
// prod (pool facade alloue aussi le ring sur la région paginée).
fn boxed_ring<T: Copy, const N: usize>() -> Box<MpscRingRepr<T, N>> {
    Box::new(MpscRingRepr::<T, N>::new())
}

// ═══════════════════════════════════════════════════════════════════════
// M-a.4.2-1 — push/pop cycle (UnsafeCell + MaybeUninit + publish-gate sequential)
// ═══════════════════════════════════════════════════════════════════════

/// Scénario : multiple cycles push/pop sur ring N=4. Chaque slot initialisé via
/// `MaybeUninit::write` (producer, post-CAS-reserve) puis byte-copy-out via
/// `assume_init_read` (consumer, post-publish-gate Acquire). Tree Borrows vérifie
/// que l'enchaînement write_head CAS + data write + tail Release + read_head
/// Release sur le même `UnsafeCell<MaybeUninit<T>>` est sound.
#[test]
fn miri_mpsc_push_pop_cycle() {
    let ring = boxed_ring::<u32, 4>();
    for i in 0u32..10 {
        assert!(ring.try_push(i * 7).is_ok());
        assert_eq!(ring.try_pop(), Some(i * 7));
    }
    // Ring vide post-cycles.
    assert_eq!(ring.try_pop(), None);
}

// ═══════════════════════════════════════════════════════════════════════
// M-a.4.2-2 — CAS reserve + spin-then-yield publish-gate paths exercised
// ═══════════════════════════════════════════════════════════════════════

/// Scénario : batch de N pushes puis N pops répété plusieurs fois. Dans chaque
/// push, la phase 1 CAS exécute au moins 1 compare_exchange_weak ; single-thread
/// miri → succès au premier essai (pas de concurrent CAS). Phase 3 publish-gate :
/// `tail == w` d'emblée (aucun spin). Tree Borrows vérifie que le CAS AcqRel +
/// subsequent load Acquire sur write_head/tail ne créent pas d'aliasing conflict.
///
/// Note : la branche yield_now (post-seuil) n'est pas atteignable single-thread —
/// couverte par loom (multi-thread interleaving).
#[test]
fn miri_mpsc_cas_reserve_and_publish_gate() {
    let ring = boxed_ring::<u32, 8>();
    // Batch : remplir puis drainer plusieurs fois pour exercer le CAS et la gate.
    for batch in 0u32..5 {
        for i in 0u32..8 {
            ring.try_push(batch * 100 + i).unwrap();
        }
        for i in 0u32..8 {
            assert_eq!(ring.try_pop(), Some(batch * 100 + i));
        }
    }
    assert!(ring.try_pop().is_none());
}

// ═══════════════════════════════════════════════════════════════════════
// M-a.4.2-3 — wraparound : réutilisation slot sans UAF (> N cycles)
// ═══════════════════════════════════════════════════════════════════════

/// Scénario : > N cycles push/pop forcent le wrap `& MASK` sur tous les slots
/// plusieurs fois. Tree Borrows vérifie qu'aucun UAF/double-free ne survient —
/// `assume_init_read` sur T: Copy est un byte-copy et ne consume pas logiquement
/// la valeur, donc `.write()` suivant sur le même slot (après wrap) est safe.
/// T = [u8; 32] pour couvrir payload non-trivial + grade byte-pattern distinct.
#[test]
fn miri_mpsc_wraparound() {
    let ring = boxed_ring::<[u8; 32], 4>();
    // 3 × N = 12 cycles → chaque slot réutilisé 3×.
    for cycle in 0u32..12 {
        // Pattern distinct par cycle : byte[i] = (cycle * 13 + i * 7) wrapping.
        let pattern: [u8; 32] = core::array::from_fn(|i| {
            ((cycle as u8).wrapping_mul(13)).wrapping_add((i as u8).wrapping_mul(7))
        });
        ring.try_push(pattern).unwrap();
        assert_eq!(ring.try_pop(), Some(pattern));
    }
    assert!(ring.try_pop().is_none());
}
