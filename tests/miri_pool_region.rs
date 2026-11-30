//! Miri UB detection — `PacketPoolRegion` offset arithmetic + `slot_ptr` + `init` (P-a.3.3).
//!
//! Exécuter via :
//!   `CARGO_BUILD_JOBS=1 MIRIFLAGS="-Zmiri-tree-borrows" cargo +nightly miri test \`
//!      `-p charting-transport --test miri_pool_region`
//!
//! ## Mirror-free direct import (§13.8 + §13.11 bundle 2026-04-25)
//!
//! Ces tests d’intégration Miri utilisent directement le code de production.
//! Les items `PacketPoolRegion` + `SlotsRegion` + `slot_ptr` + `init` + `zeroed` sont
//! promus `#[doc(hidden)] pub` dans `charting-transport/src/base/{pool_region,mod}.rs`
//! par §13.5 D-fix. Le test consomme directement la production —
//! tout drift atomic-ordering / layout / hugepage-align / offset-arith se
//! répercute automatiquement ici sans action manuelle.
//!
//! ## Pourquoi Tree Borrows (obligatoire)
//!
//! Le pattern offset-depuis-`self` de `slot_ptr` et `init` traverse la frontière
//! de sous-champ pour accéder aux arrays `slot_state[]` (§172a.5.1) / `next[]` et à la
//! sous-région `slots_region.slots` qui vivent dans l'allocation ENGLOBANTE
//! (`PacketPoolRegion`). Stacked Borrows restreint la provenance de `&self` au
//! sous-champ seul et REJETTE ce pattern : "trying to retag … for
//! SharedReadWrite permission, but that tag does not exist in the borrow stack".
//! Ce n'est pas un bug du design — le design est sound — c'est que Stacked
//! Borrows ne peut pas modéliser cette forme valide d'aliasing enfant-vers-parent.
//!
//! Tree Borrows (modèle d'aliasing successeur) track la provenance comme un
//! arbre plutôt qu'une pile et accepte ce pattern. Le bundle §13.8+§13.11
//! élimine le miroir test-side ; le SB reject côté production reste sound mais
//! inexprimable sous SB par construction du modèle.
//!
//! ## Chemins `unsafe` couverts
//!
//! - `init` : calcul offsets `(gens_addr - self_base)` + `(next_addr - self_base)`
//!   depuis `&mut self`, délégation à `PoolFreeStack::init` qui stocke les offsets
//!   puis écrit via `(self as *const u8).add(offset)` — F9-D.
//! - `slot_ptr(i)` : `self.slots_region.slots.as_ptr() + i * SS` — F9-D traversée
//!   sous-champ → frontière enfant-vers-parent.
//! - Écriture `*mut u8` dérivée de `slot_ptr` via `UnsafeCell` interior mutability.
//! - Stores/loads atomiques sur `slot_state[i]` (§172a.5.1) et `next[i]` via offsets P-a.2.1.
//!
//! Les harnesses `loom` sont orthogonaux : miri vérifie UB / aliasing Tree Borrows
//! sur un interleaving séquentiel ; les interleavings multi-thread concurrents du
//! `PoolFreeStack` sous-jacent sont couverts par `loom_pool_freestack.rs` P-a.2.5.

use core::alloc::Layout;

// Items production promus `#[doc(hidden)] pub` (cf. `base/mod.rs` re-exports).
// Zero duplication miroir — toute évolution layout / hugepage-align / offset-arith
// se propage automatiquement ici.
use zero_io::base::PacketPoolRegion;

// ── Helper heap-alloc (test-only) ──────────────────────────────────────

// NOTE: heap alloc — test only, région 2 MiB align serait > stack frame.
// `alloc_zeroed` + `Box::from_raw` : pur MSRV 1.79 stable (évite `Box::new_zeroed` 1.82+).
fn boxed_region<const S: usize, const SS: usize>() -> Box<PacketPoolRegion<S, SS>> {
    // PacketPoolRegion POD-structurel ; zero-init = AtomicU32=0,
    // UnsafeCell<MaybeUninit<u8>> uninit-friendly, PoolFreeStack zéroé = pré-init
    // (capacity=0, offsets=0) attend `init()`. `alloc_zeroed` garantit mémoire zéroée.
    let layout = Layout::new::<PacketPoolRegion<S, SS>>();
    // SAFETY : F9-F — POD zéroé valide (alloc_zeroed).
    unsafe {
        let raw = std::alloc::alloc_zeroed(layout) as *mut PacketPoolRegion<S, SS>;
        assert!(!raw.is_null(), "alloc_zeroed retourne null");
        Box::from_raw(raw)
    }
}

// ═══════════════════════════════════════════════════════════════════════
// M-a.3.3-1 — slot_ptr walk : Tree Borrows valide alias successeur
// ═══════════════════════════════════════════════════════════════════════

/// Exerce `slot_ptr(0)` et `slot_ptr(S-1)` après `init`. Chaque `slot_ptr`
/// traverse `self.slots_region.slots.as_ptr()` → frontière sous-champ →
/// parent. Tree Borrows track la provenance en arbre et accepte les accès
/// successifs au même tableau `slots` via différents indices.
#[test]
fn miri_slot_ptr_walk_offset_from_self() {
    let mut region = boxed_region::<8, 64>();
    // SAFETY : F9-D — test mono-threadé, boxed zeroed = état valide avant init.
    unsafe { region.init() };
    // slot_ptr(0) et slot_ptr(S-1) — Tree Borrows valide la traversée.
    // SAFETY : F9-D — indices in [0, 8).
    let p0 = unsafe { region.slot_ptr(0) };
    // SAFETY : F9-D — idem.
    let p7 = unsafe { region.slot_ptr(7) };
    let base = region.slots_region.slots.as_ptr() as *const u8 as usize;
    assert_eq!(p0.as_ptr() as usize, base);
    assert_eq!(p7.as_ptr() as usize, base + 7 * 64);
    // Après init, le pool est fonctionnel.
    for expected in (0..8u32).rev() {
        assert_eq!(region.free_stack.try_acquire(), Some(expected));
    }
}

// ═══════════════════════════════════════════════════════════════════════
// M-a.3.3-2 — init computes offsets + PoolFreeStack::init delegation
// ═══════════════════════════════════════════════════════════════════════

/// Exerce `init` end-to-end : calcul offsets depuis `&mut self`, délégation à
/// `PoolFreeStack::init` qui stocke les offsets et écrit `slot_state[]` (§172a.5.1) /
/// `next[]` via arithmétique pointeur F9-D. Tree Borrows valide la chaîne
/// depuis `&mut PacketPoolRegion` vers les sous-champs.
#[test]
fn miri_init_computes_offsets_and_delegates_to_freestack() {
    let mut region = boxed_region::<4, 32>();
    // SAFETY : F9-D — test mono-threadé, boxed zeroed = état valide.
    unsafe { region.init() };
    // Offsets correctement computés + PoolFreeStack::init a écrit gens/next.
    for i in 0..4u32 {
        assert_eq!(region.free_stack.current_generation(i), 0);
    }
    // Pool restauré : 4 slots popables.
    assert!(region.free_stack.try_acquire().is_some());
    assert!(region.free_stack.try_acquire().is_some());
    assert!(region.free_stack.try_acquire().is_some());
    assert!(region.free_stack.try_acquire().is_some());
    assert!(region.free_stack.try_acquire().is_none());
}

// ═══════════════════════════════════════════════════════════════════════
// M-a.3.3-3 — slot_ptr + UnsafeCell write (interior mutability)
// ═══════════════════════════════════════════════════════════════════════

/// Vérifie que l'écriture via raw pointer dérivé de `slot_ptr` à travers
/// `UnsafeCell<MaybeUninit<u8>>` respecte les règles d'aliasing Tree Borrows.
/// Pattern analog à ce que fera le typestate `Slot<Reserved>` en P-a.3.4 :
/// `slot_ptr` → write payload → read payload — sans UB, même provenance arbre.
#[test]
fn miri_slot_ptr_unsafe_cell_write_read() {
    let mut region = boxed_region::<4, 16>();
    // SAFETY : F9-D — test mono-threadé.
    unsafe { region.init() };
    // SAFETY : F9-D — slot_idx = 2 < 4, UnsafeCell autorise interior mutability.
    unsafe {
        let p = region.slot_ptr(2).as_ptr();
        for i in 0..16 {
            p.add(i).write((i as u8).wrapping_mul(3).wrapping_add(7));
        }
        for i in 0..16 {
            let expected = (i as u8).wrapping_mul(3).wrapping_add(7);
            assert_eq!(p.add(i).read(), expected);
        }
        // Slot 0 intact (non-écrit) : lit 0 (zero-init via `alloc_zeroed` dans `boxed_region`).
        let p0 = region.slot_ptr(0).as_ptr();
        for i in 0..16 {
            assert_eq!(p0.add(i).read(), 0);
        }
    }
}
