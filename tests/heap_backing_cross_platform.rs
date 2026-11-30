//! Intégration cross-platform `HeapBacking` + `ShardLayoutView` (plan 172a.3.16).
//!
//! Exerce l'API publique `base::backing` depuis un crate externe — garantit que
//! l'API reste accessible aux consommateurs hors `charting-transport` et que
//! l'implémentation pure Rust (`Box<[u8]>` via `alloc_zeroed`) reste
//! fonctionnelle sur tous les hôtes (Linux, macOS, Windows) sans dépendance
//! OS-specific (plan §0.2.1 scope : 172a foundations cross-platform).
//!
//! ## Couverture
//!
//! Tests déclinés sur l'API publique `HeapBacking::allocate` +
//! `allocate_with_align` + `ShardLayoutView::new` + `layout()` :
//!   - Default 4 KiB allocation (page size cross-platform minimum).
//!   - 2 MiB hugepage alignment (skip Windows où HeapAlloc ignore align > 16 B).
//!   - Zero-size rejet (alloc_zeroed UB guard).
//!   - Size overflow rejet (`checked_next_multiple_of` guard).
//!   - Non power-of-2 align rejet.
//!   - `ShardLayoutView<B, L>` typed access avec `L: Sized`, base alignée.
//!
//! ## Miri compatibility
//!
//! `HeapBacking` consomme `std::alloc::alloc_zeroed` + `Layout::from_size_align` +
//! `std::alloc::dealloc` — toutes pures Rust, Tree Borrows pass. Aucune asm
//! unsafe, aucun syscall OS. Harness miri exécuté avec
//! `MIRIFLAGS="-Zmiri-tree-borrows"`.
//!
//! ## Cross-compile check
//!
//! La CI actuelle teste uniquement Linux.
//! La propriété cross-platform est **structurelle** : `HeapBacking` n'utilise
//! aucun `cfg(target_os)` divergent (sauf le warning stderr Windows align > 16 B
//! sans effet sur le fonctionnel). Vérification formelle macOS/Windows reportée
//! quand CI cross-compile disponible.

use zero_io::base::{HeapBacking, ShardBacking, ShardLayoutView};

/// Layout arbitraire pour ShardLayoutView : align 8, size 32 — consommateur typique
/// `repr(C)` header layout. Pod + Zeroable non requis ici (l'accès via
/// `layout()` est unsafe et délègue la validation ABI au caller).
#[repr(C, align(8))]
struct TestHeaderLayout {
    _data: [u8; 32],
}

// ═══════════════════════════════════════════════════════════════════════
// heap_backing_default_4kb_allocation — default page-size allocation
// ═══════════════════════════════════════════════════════════════════════

/// `HeapBacking::allocate(4 KiB)` retourne une région zéroée alignée 4 KiB.
/// Contract par `HeapBacking::DEFAULT_ALIGN = 4 * 1024`.
#[test]
fn heap_backing_default_4kb_allocation() {
    let backing = HeapBacking::allocate(4 * 1024).expect("allocate 4 KiB doit réussir");
    assert_eq!(backing.size(), 4 * 1024, "size == 4 KiB exact");
    assert_eq!(
        backing.backing_kind(),
        "heap-4k",
        "kind suffix = 'heap-4k' pour DEFAULT_ALIGN"
    );
    // Alignement page-size cross-platform minimum.
    let base_addr = backing.base().as_ptr() as usize;
    assert_eq!(base_addr % (4 * 1024), 0, "base alignée 4 KiB");
    // Zero-init vérifié par `alloc_zeroed` — échantillon sur tous les bytes.
    // SAFETY : F9-D — ptr non-null + size validé ; `alloc_zeroed` garantit zéro-init.
    let slice = unsafe { core::slice::from_raw_parts(backing.base().as_ptr(), backing.size()) };
    assert!(
        slice.iter().all(|&b| b == 0),
        "region zéroée par alloc_zeroed"
    );
}

// ═══════════════════════════════════════════════════════════════════════
// heap_backing_2mb_alignment — hugepage-equivalent align (Linux/macOS)
// ═══════════════════════════════════════════════════════════════════════

/// `HeapBacking::allocate_with_align(2 MiB, 2 MiB)` retourne une région
/// alignée 2 MiB. Skip Windows : `HeapAlloc` ignore align > 16 B, le
/// check post-alloc retourne `Unsupported` (non-bug, design documenté).
#[test]
#[cfg(not(target_os = "windows"))]
fn heap_backing_2mb_alignment() {
    let backing =
        HeapBacking::allocate_with_align(HeapBacking::HUGEPAGE_ALIGN, HeapBacking::HUGEPAGE_ALIGN)
            .expect("allocate 2 MiB hugepage-align doit réussir sur Linux/macOS");
    assert_eq!(backing.size(), HeapBacking::HUGEPAGE_ALIGN);
    assert_eq!(backing.backing_kind(), "heap-2m");
    let base_addr = backing.base().as_ptr() as usize;
    assert_eq!(
        base_addr % HeapBacking::HUGEPAGE_ALIGN,
        0,
        "base alignée 2 MiB"
    );
}

// ═══════════════════════════════════════════════════════════════════════
// heap_backing_zero_size_rejects — guard alloc_zeroed UB
// ═══════════════════════════════════════════════════════════════════════

/// `size == 0` passé à `alloc_zeroed` est UB (le ptr dangling peut passer
/// is_null() et déclencher UB au dealloc). Le guard B1 dans `allocate_with_align`
/// reject avant toute logique d'align.
#[test]
fn heap_backing_zero_size_rejects() {
    let err = HeapBacking::allocate(0).expect_err("size=0 doit être rejeté");
    assert_eq!(
        err.kind(),
        std::io::ErrorKind::InvalidInput,
        "error kind = InvalidInput"
    );
}

// ═══════════════════════════════════════════════════════════════════════
// heap_backing_overflow_size_rejects — guard checked arithmetic
// ═══════════════════════════════════════════════════════════════════════

/// `usize::MAX.next_multiple_of(2 MiB)` déborde ; `checked_next_multiple_of`
/// renvoie `None` → `InvalidInput`. Guard B2 contre panic debug + wrap release.
#[test]
fn heap_backing_overflow_size_rejects() {
    let err = HeapBacking::allocate_with_align(usize::MAX, HeapBacking::HUGEPAGE_ALIGN)
        .expect_err("usize::MAX + 2 MiB overflow doit être rejeté");
    assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
}

// ═══════════════════════════════════════════════════════════════════════
// heap_backing_non_power_of_2_align_rejects — Layout::from_size_align guard
// ═══════════════════════════════════════════════════════════════════════

/// Align doit être power-of-2 non-nul (contract `Layout::from_size_align`).
#[test]
fn heap_backing_non_power_of_2_align_rejects() {
    let err = HeapBacking::allocate_with_align(4096, 7).expect_err("align=7 doit être rejeté");
    assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
}

// ═══════════════════════════════════════════════════════════════════════
// heap_backing_shard_layout_view_typed_access — ShardLayoutView happy path
// ═══════════════════════════════════════════════════════════════════════

/// Construit `ShardLayoutView<HeapBacking, L>` avec `L: Sized`, vérifie que
/// `layout()` retourne une ref pointant au début de la région — zéro-initialisée
/// par `alloc_zeroed`. Sanity check du chemin composite.
#[test]
fn heap_backing_shard_layout_view_typed_access() {
    // Backing de taille suffisante pour TestHeaderLayout (32 B) + align ≥ 8 B.
    // 4 KiB default align ≥ 8 B requis par layout.
    let backing = HeapBacking::allocate(4 * 1024).expect("allocate 4 KiB");
    let view: ShardLayoutView<HeapBacking, TestHeaderLayout> =
        ShardLayoutView::new(backing).expect("view TestHeaderLayout");
    // SAFETY : F9-D — view construit avec Layout correcte ; `layout()` lit la
    // région initialisée par alloc_zeroed (tous bytes = 0, safe pour `[u8; 32]`).
    let layout = unsafe { view.layout() };
    // L::_data est `[u8; 32]` Zeroable — tous bytes à 0.
    assert!(
        layout._data.iter().all(|&b| b == 0),
        "layout zéroé post alloc_zeroed"
    );
    // Accessor backing() reste accessible après construction de la view.
    assert_eq!(view.backing().size(), 4 * 1024);
}

// ═══════════════════════════════════════════════════════════════════════
// heap_backing_shard_layout_view_undersized_rejects — guard size validation
// ═══════════════════════════════════════════════════════════════════════

/// `ShardLayoutView::new` rejette un backing dont `size() < size_of::<L>()`.
#[test]
fn heap_backing_shard_layout_view_undersized_rejects() {
    // 16 B < size_of::<TestHeaderLayout>() = 32 B.
    let backing = HeapBacking::allocate_with_align(16, 8).expect("allocate 16 B align 8");
    // `ShardLayoutView` n'impl pas Debug — match explicite au lieu d'expect_err.
    match ShardLayoutView::<HeapBacking, TestHeaderLayout>::new(backing) {
        Err(e) => assert_eq!(
            e.kind(),
            std::io::ErrorKind::InvalidData,
            "error kind = InvalidData (backing trop petit)"
        ),
        Ok(_) => panic!("undersized backing doit être rejeté"),
    }
}
