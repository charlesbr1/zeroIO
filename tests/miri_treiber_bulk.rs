//! Miri UB detection — `TreiberStack` bulk variants (P-a.3.1).
//!
//! Exécuter via :
//!   `CARGO_BUILD_JOBS=1 MIRIFLAGS="-Zmiri-tree-borrows" cargo +nightly miri test \`
//!      `-p charting-transport --test miri_treiber_bulk`
//!
//! ## Mirror-free direct import (§13.8 + §13.11 follow-up 2026-04-25)
//!
//! Ces tests d’intégration Miri utilisent directement le code de production.
//! les tests d'intégration miri DOIVENT consommer le code de production directement,
//! jamais via miroir structurel. Les items `TreiberStack` + `EMPTY_HEAD` + méthodes
//! (`empty`/`pack`/`unpack`/`push_with_next`/`pop_with_next`/`push_bulk_with_next`/
//! `pop_bulk_with_next`/`reset_head_init_only`) sont promus `#[doc(hidden)] pub`
//! dans `charting-transport/src/base/{treiber,mod}.rs` par §13.5 D-fix. Le test
//! consomme directement la production via `zero_io::base::{TreiberStack,
//! EMPTY_HEAD}` — tout drift atomic-ordering / layout / inline / wrap ABA se
//! répercute automatiquement ici sans action manuelle.
//!
//! ## Pourquoi Tree Borrows (obligatoire)
//!
//! Les bulk variants traversent `next[]` via raw pointer arithmétique F9-D depuis
//! un array externe (cas de prod : `PoolFreeStack::bulk_release`/`bulk_acquire`
//! appelle ces méthodes avec `next_array = (self as *const u8).add(next_offset)
//! as *const AtomicU32`). Stacked Borrows restreint la provenance de `&self` au
//! sous-champ seul et REJETTE la chaîne enfant→parent sur les stores/loads non-
//! adjacents ; Tree Borrows (successeur canonique) suit la provenance comme un
//! arbre et accepte ce pattern. Convention §172a TB-only via
//! `MIRIFLAGS=-Zmiri-tree-borrows` — SB officiellement WON'T-FIX pour les
//! primitives offset-from-self (cf. `§13.8` closure + doc `pool_freestack.rs`
//! L13-23 + `pool_region.rs` L9-21).
//!
//! ## Chemins `unsafe` couverts
//!
//! - `TreiberStack::pop_bulk_with_next` — walk `(*next_array.add(cursor)).load(Acquire)`
//!   répété jusqu'à `max` ou EMPTY, puis CAS head unique. F9-D sur chaque `.add`.
//! - `TreiberStack::push_bulk_with_next` — stores `(*next_array.add(slots[i])).store(..)`
//!   en chaîne interne + store tail + CAS head. F9-D sur chaque `.add`.
//! - Roundtrip bulk_push → bulk_pop pour exerciser les deux paths dans une même
//!   allocation partagée (same_tag provenance check).

use core::sync::atomic::AtomicU32;

// Items production promus `#[doc(hidden)] pub` (cf. `base/mod.rs` re-exports).
// Zero duplication miroir — toute évolution atomic-ordering / layout / wrap se
// propage automatiquement ici.
use zero_io::base::{TreiberStack, EMPTY_HEAD};

// ── Helper : build a `next[]` array co-owned avec le stack ─────────

/// Allocation-based helper pour `next[]` — boxed slice d'`AtomicU32` init EMPTY.
// NOTE: heap alloc — array `next[]` externalisé au stack (pattern prod). La taille
// varie par test + `Box<[AtomicU32]>` adresse-stable pendant tout le test (plus simple
// qu'un array stack pour un helper générique par capacité).
fn new_next_array(cap: usize) -> Box<[AtomicU32]> {
    (0..cap).map(|_| AtomicU32::new(EMPTY_HEAD)).collect()
}

// ═══════════════════════════════════════════════════════════════════════
// M1 — pop_bulk_with_next exerce walk chain + CAS head via `.add` F9-D
// ═══════════════════════════════════════════════════════════════════════

/// Push 4 single puis bulk_pop(max=4). Exerce : `head.load(Acquire)`, walk
/// `next[]` 3× via `.add(cursor)`, CAS head AcqRel/Acquire, écriture `out[]`.
/// Miri valide la provenance raw pointer cross-allocation (next_array externe).
#[test]
fn miri_bulk_pop_exercises_unsafe_walk_chain() {
    let stack = TreiberStack::empty();
    let next_array = new_next_array(8);
    // Seed chaîne : head → 4 → 3 → 2 → 1 → EMPTY.
    for idx in [1u32, 2, 3, 4] {
        // SAFETY : F9-D — idx < 8, next_array valide pour 8 entries.
        unsafe { stack.push_with_next(idx, next_array.as_ptr()) };
    }
    let mut out = [0u32; 4];
    // SAFETY : F9-D — max > 0, out.len() == max, next_array valide.
    let got = unsafe { stack.pop_bulk_with_next(next_array.as_ptr(), 4, &mut out) };
    assert_eq!(got, 4);
    assert_eq!(
        &out[..4],
        &[4, 3, 2, 1],
        "LIFO : dernier push = premier out"
    );
    // Stack vide post-op.
    // SAFETY : F9-D — next_array valide.
    assert!(unsafe { stack.pop_with_next(next_array.as_ptr()) }.is_none());
}

// ═══════════════════════════════════════════════════════════════════════
// M2 — push_bulk_with_next exerce chain writes + CAS head via `.add` F9-D
// ═══════════════════════════════════════════════════════════════════════

/// bulk_push([3, 5, 7]) sur stack vide puis vérifie la chaîne via 3 single
/// pops. Exerce : 2 stores internes `next[slots[i]] = slots[i+1]` Relaxed,
/// 1 store tail `next[slots[N-1]] = old_head` Relaxed, 1 CAS head AcqRel.
/// Miri vérifie `.add` provenance OK + pas d'UAF sur next_array.
#[test]
fn miri_bulk_push_exercises_unsafe_chain_write() {
    let stack = TreiberStack::empty();
    let next_array = new_next_array(16);
    // SAFETY : F9-D — slots distincts < 16, non-EMPTY, next_array valide.
    unsafe { stack.push_bulk_with_next(&[3, 5, 7], next_array.as_ptr()) };
    // LIFO via single pop : 3 → 5 → 7 → None.
    for expected in [3u32, 5, 7] {
        // SAFETY : F9-D — next_array valide.
        let got = unsafe { stack.pop_with_next(next_array.as_ptr()) };
        assert_eq!(got, Some(expected));
    }
    // SAFETY : F9-D — next_array valide, stack vide.
    assert!(unsafe { stack.pop_with_next(next_array.as_ptr()) }.is_none());
}

// ═══════════════════════════════════════════════════════════════════════
// M3 — bulk roundtrip : push puis pop via bulk-only
// ═══════════════════════════════════════════════════════════════════════

/// Exerce les DEUX paths `unsafe` dans la même allocation partagée :
/// bulk_push([1, 2, 3, 4]) puis bulk_pop(max=4). Aucun single op. Miri
/// vérifie que la chaîne reste intègre entre les deux passes + `.add`
/// provenance OK sur les deux paths traversés.
#[test]
fn miri_bulk_roundtrip() {
    let stack = TreiberStack::empty();
    let next_array = new_next_array(8);
    // SAFETY : F9-D — slots distincts < 8, non-EMPTY, next_array valide.
    unsafe { stack.push_bulk_with_next(&[1, 2, 3, 4], next_array.as_ptr()) };
    let mut out = [0u32; 4];
    // SAFETY : F9-D — max > 0, out.len() == 4, next_array valide.
    let got = unsafe { stack.pop_bulk_with_next(next_array.as_ptr(), 4, &mut out) };
    assert_eq!(got, 4);
    assert_eq!(
        &out[..4],
        &[1, 2, 3, 4],
        "LIFO : head=1 → 2 → 3 → 4 → EMPTY"
    );
    // Stack vide post-roundtrip.
    // SAFETY : F9-D — next_array valide.
    assert!(unsafe { stack.pop_with_next(next_array.as_ptr()) }.is_none());
}
