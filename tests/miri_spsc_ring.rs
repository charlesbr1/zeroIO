//! Miri UB detection — `SpscRingRepr<T, N>` UnsafeCell<MaybeUninit<T>> write/read (P-a.4.1).
//!
//! Exécuter via :
//!   `CARGO_BUILD_JOBS=1 MIRIFLAGS="-Zmiri-tree-borrows" cargo +nightly miri test \`
//!      `-p charting-transport --test miri_spsc_ring`
//!
//! ## Mirror-free direct import (§13.8 + §13.11 follow-up 2026-04-25)
//!
//! Ces tests d’intégration Miri utilisent directement le code de production.
//! les tests d'intégration miri DOIVENT consommer le code de production directement,
//! jamais via miroir structurel. Les items `SpscRingRepr` + méthodes (`new`/
//! `try_push`/`try_pop`) sont promus `#[doc(hidden)] pub` dans
//! `charting-transport/src/base/{ring,mod}.rs` par §13.5 D-fix. Le test consomme
//! directement la production via `zero_io::base::SpscRingRepr` — tout
//! drift atomic-ordering / layout / inline / MASK se répercute automatiquement
//! ici sans action manuelle.
//!
//! ## Pourquoi Tree Borrows (obligatoire)
//!
//! Le pattern `UnsafeCell<MaybeUninit<T>>` par slot + interior mutability via
//! `(*self.data[idx].get()).write(v)` + `.assume_init_read()` est accepté par
//! Stacked Borrows en pratique, mais Tree Borrows est le successeur canonique
//! pour tous les primitives `base::*` 172a (P-a.2.1, P-a.3.3, P-a.3.4). Même
//! flag appliqué ici pour cohérence et couverture future.
//!
//! ## Chemins `unsafe` couverts (P-a.4.1)
//!
//! - `try_push` : `(*self.data[idx].get()).write(v)` — UnsafeCell interior
//!   mutability sur MaybeUninit + `.write()` init-in-place.
//! - `try_pop` : `(*self.data[idx].get()).assume_init_read()` — MaybeUninit
//!   byte-copy-out (T: Copy) post-Acquire write_head load.
//! - Cycles multiples : wrap `& MASK` sans réinit explicite entre cycles — chaque
//!   slot est overwrite par le producer après r avance, puis re-read par le consumer.
//! - Payload non-trivial (`[u8; 32]`) : byte-pattern préservé à travers write/read.
//!
//! Les harnesses `loom` sont orthogonaux : miri vérifie UB / aliasing Tree Borrows
//! sur un interleaving séquentiel. Les interleavings multi-thread sont couverts
//! par `loom_spsc_ring.rs`.

// Items production promus `#[doc(hidden)] pub` (cf. `base/mod.rs` re-exports).
// Zero duplication miroir — toute évolution atomic-ordering / layout / inline /
// MASK se propage automatiquement ici.
use zero_io::base::SpscRingRepr;

// ── Helper heap-alloc ────────────────────────────────────────────────

// NOTE: heap alloc — rings grands ou T gros peuvent dépasser stack miri ; Box::new
// garantit l'allocation sur heap. Tests ci-dessous utilisent N ≤ 4 + T ≤ 32 B, donc
// pas strictement nécessaire ; fourni pour cohérence avec le pattern prod (pool
// facade alloue aussi le ring sur la région paginée).
fn boxed_ring<T: Copy, const N: usize>() -> Box<SpscRingRepr<T, N>> {
    Box::new(SpscRingRepr::<T, N>::new())
}

// ═══════════════════════════════════════════════════════════════════════
// M-a.4.1-1 — push/pop cycle (UnsafeCell interior mutability + MaybeUninit write/read)
// ═══════════════════════════════════════════════════════════════════════

/// Scénario : multiple cycles push/pop sur ring N=4. Chaque slot est initialisé via
/// `MaybeUninit::write` (producer) puis byte-copy-out via `assume_init_read`
/// (consumer). Tree Borrows vérifie que la paire write/read sur le même
/// `UnsafeCell<MaybeUninit<T>>` est sound (interior mutability pattern canonique).
#[test]
fn miri_spsc_push_pop_cycle() {
    let ring = boxed_ring::<u32, 4>();
    for i in 0u32..10 {
        assert!(ring.try_push(i * 7).is_ok());
        assert_eq!(ring.try_pop(), Some(i * 7));
    }
    // Ring vide post-cycles.
    assert_eq!(ring.try_pop(), None);
}

// ═══════════════════════════════════════════════════════════════════════
// M-a.4.1-2 — wraparound : réutilisation slot sans UAF
// ═══════════════════════════════════════════════════════════════════════

/// Scénario : > N cycles push/pop forcent le wrap `& MASK` sur tous les slots.
/// Chaque slot est overwrite plusieurs fois via MaybeUninit::write. Tree Borrows
/// vérifie qu'aucun UAF/double-free ne survient — assume_init_read sur T: Copy
/// est un byte-copy et ne consume pas logiquement la valeur, donc overwrite
/// suivant est safe.
#[test]
fn miri_spsc_wraparound() {
    let ring = boxed_ring::<u32, 4>();
    // 3 × N = 12 cycles → chaque slot réutilisé 3×.
    for cycle in 0u32..12 {
        ring.try_push(cycle * 13).unwrap();
        assert_eq!(ring.try_pop(), Some(cycle * 13));
    }
    assert!(ring.try_pop().is_none());
}

// ═══════════════════════════════════════════════════════════════════════
// M-a.4.1-3 — payload [u8; 32] bytewise preserved (byte-copy MaybeUninit)
// ═══════════════════════════════════════════════════════════════════════

/// Scénario : T = [u8; 32] gros payload. Push un pattern bit-distinct via
/// `write(pattern)`, pop via `assume_init_read()`, vérifie que tous les 32 bytes
/// sont préservés. Tree Borrows vérifie l'absence d'aliasing invalid sur le
/// buffer UnsafeCell durant le byte-copy (write_bytes + assume_init_read).
#[test]
fn miri_spsc_copy_bytes_pattern() {
    let ring = boxed_ring::<[u8; 32], 2>();
    // Pattern distinct par byte : byte[i] = i * 11 (wrapping).
    let pattern: [u8; 32] = core::array::from_fn(|i| (i as u8).wrapping_mul(11));
    // Deuxième pattern pour couvrir overwrite slot.
    let pattern2: [u8; 32] = core::array::from_fn(|i| (i as u8).wrapping_mul(17));

    // Cycle 1 : push/pop sur slot 0.
    ring.try_push(pattern).unwrap();
    assert_eq!(ring.try_pop(), Some(pattern));
    // Cycle 2 : push 2 valeurs, pop 2 (force réutilisation slots).
    ring.try_push(pattern).unwrap();
    ring.try_push(pattern2).unwrap();
    assert_eq!(ring.try_pop(), Some(pattern));
    assert_eq!(ring.try_pop(), Some(pattern2));
    // Ring vide.
    assert!(ring.try_pop().is_none());

    // Cycle 3 : overwrite explicite avec pattern2 après que pattern a occupé slot 0.
    // Vérifie qu'aucun résiduel du pattern initial ne pollue la lecture.
    ring.try_push(pattern2).unwrap();
    assert_eq!(ring.try_pop(), Some(pattern2));
}
