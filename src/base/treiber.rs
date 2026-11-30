// HOT-PATH §172.11.13 — Ultra-strict mode discipline lints. Active via
// Cargo feature `ultra-strict` (CI bench-perf pipeline). Refuse compile
// sur `Box<T>` collections, `Vec<Box<T>>`, large stack arrays + missing
// `#[inline]` sur public items + needless_collect + if_then_some_else_none.
// Dev local sans feature reste rapide (lints inactifs).
#![cfg_attr(feature = "ultra-strict", deny(clippy::box_collection))]
#![cfg_attr(feature = "ultra-strict", deny(clippy::vec_box))]
#![cfg_attr(feature = "ultra-strict", deny(clippy::large_stack_arrays))]
#![cfg_attr(feature = "ultra-strict", deny(clippy::missing_inline_in_public_items))]
#![cfg_attr(feature = "ultra-strict", deny(clippy::needless_collect))]
#![cfg_attr(feature = "ultra-strict", deny(clippy::if_then_some_else_none))]

//! Treiber stack lock-free pour indices u32 — primitive partagée par `PoolFreeStack` (P-a.2.1) et `PacketPoolRegion` (P-a.3.3).
//!
//! 1 CAS par push/pop, ABA-safe via un compteur 32 bits empaqueté dans le tagged pointer.
//!
//! ## Variantes bulk (P-a.3.1)
//!
//! `pop_bulk_with_next` et `push_bulk_with_next` amortissent le coût CAS sur N slots :
//! 1 CAS tête pour N slots (vs N CAS pour N single-ops). Précédent DPDK
//! `rte_mempool_do_generic_get` : ~3× speedup vs single-op loops sur batch 32+ sous
//! contention faible (broadcast / multi-dest workloads).
//!
//! Sémantique :
//! - `pop_bulk_with_next(next_array, max, out) -> usize` — walk la chaîne `next[]`
//!   depuis head jusqu'à `max` slots, CAS head vers premier slot non-collecté, retourne
//!   nb slots pop'd (0..=max). CAS retry réécrase `out[]`.
//! - `push_bulk_with_next(slots, next_array)` — caller-controlled chain : slots[0]→
//!   slots[N-1]→old_head, puis 1 CAS head vers slots[0]. CAS retry reconfigure
//!   uniquement `next[slots[N-1]]` (slots[0..N-1] internes immuables).
//!
//! Contrat caller commun :
//! - `slots[]` tous distincts, tous `< capacity`.
//! - Appel non-concurrent sur le même `slots[]` (ownership exclusif avant publication).
//! - Sémantique single-op inchangée : bulk = composition de N single-ops atomiques.
//!
//! Bulk = composition d'atomiques déjà Kani-couverts par les preuves P-a.1.3
//! (pack/unpack bijection + ABA wrap) — pas de nouveau invariant arithmétique.

use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

/// Treiber stack LIFO pour indices u32. 1 CAS par push/pop.
/// Résistant à l'ABA via compteur 32 bits empaqueté dans le tagged pointer head.
///
/// Layout : AtomicU64 empaqueté `[head_idx: u32 | aba: u32]` — head_idx en bits 32..63, aba en 0..31.
/// Sentinel `EMPTY_HEAD = u32::MAX` (2^32 − 1 = 4 294 967 295 slots max, très large).
///
/// Next-pointers : l'array `next[]` vit hors de la struct (dans le pool englobant).
/// Passé explicitement à `push_with_next` / `pop_with_next` via raw pointer.
///
/// Référence : Treiber 1986 "Systems Programming: Coping with Parallelism".
///
/// ## Analyse wrap-around du compteur ABA
///
/// Le `aba: u32` empaqueté dans `head` est incrémenté à chaque push/pop (wrapping).
/// 32 bits = 2^32 ≈ 4.29 milliards d'ops avant wrap.
///
/// **Pire cas wrap-around** :
/// - Hot-path trading : ~100K pushes + 100K pops/s par shard (200K ops/s)
///   → wrap interval : 2^32 / 200K ≈ **21 480 s ≈ 5h58**
/// - Ultra-hot (saturation pool) : ~500K ops/s
///   → wrap interval : 2^32 / 500K ≈ **8 590 s ≈ 2h23**
///
/// **Protection en profondeur via `PoolFreeStack.slot_state[]` (§172a.5.1 packed u64)** :
/// Le compteur ABA Treiber seul ne suffit pas — un wrap en ~6h trading signifie qu'un
/// thread préempté ~6h au moment critique verrait un match ABA et ferait CAS succeed sur
/// un slot recyclé N fois. En pratique improbable (preemption 6h = thread killed) mais
/// pas impossible.
///
/// La vraie protection ABA = `PoolFreeStack.slot_state: [AtomicU64; capacity]` par slot,
/// empaquant `(generation << 32) | refcount`. Chaque release CAS-incrémente la generation,
/// chaque acquire vérifie `slot.generation == slot_state[slot_idx].gen` avant use. Wrap
/// 32 bits par-slot = nb total de recyclages *de ce slot* — si pool 8192 slots et workload
/// uniforme, chaque slot recycle ~25 ops/s (200K / 8192), wrap **par-slot** en
/// 2^32 / 25 ≈ **170M s ≈ 5.4 ans**. Fenêtre sûre. Pour pools plus petits (256 slots,
/// ~63 jours wrap), le watchdog A'' (`return_slot -> Result<_, GenerationExhausted>`,
/// §172a.5.1 Q5) ferme la fenêtre via clean shutdown structuré.
///
/// **Conclusion** : le compteur ABA Treiber protège contre la préemption courte
/// (<1 s quantum CFS typique), les generations `PoolFreeStack` protègent contre la
/// préemption longue (crash recovery, GC pause, swap). Les deux sont complémentaires.
// NOTE: visibilité élargie pour benches (mirror-free depuis §13.5 D-fix) —
// signal `#[doc(hidden)]` = non API stable, consommation interne pool + benches only.
#[doc(hidden)]
#[repr(C, align(8))]
pub struct TreiberStack {
    head: AtomicU64,
}

/// Sentinel fin-de-chaîne : `u32::MAX` est réservé comme marqueur, jamais alloué
/// comme index de slot — permet un test `== EMPTY_HEAD` sans bit dédié.
// NOTE: visibilité élargie pour benches (mirror-free depuis §13.5 D-fix).
#[doc(hidden)]
pub const EMPTY_HEAD: u32 = u32::MAX;

impl TreiberStack {
    /// Stack vide, `aba = 0`. `const fn` pour usage en initialisation const (pools statiques).
    // NOTE: visibilité élargie pour benches (mirror-free depuis §13.5 D-fix).
    #[doc(hidden)]
    #[inline]
    pub const fn empty() -> Self {
        // Init : head_idx = EMPTY_HEAD, aba = 0 (bits 0..31 tous zéro → cast direct).
        Self {
            head: AtomicU64::new((EMPTY_HEAD as u64) << 32),
        }
    }

    /// head_idx en bits 32..63, aba en bits 0..31.
    // NOTE: visibilité élargie pour benches (mirror-free depuis §13.5 D-fix).
    #[doc(hidden)]
    #[inline(always)]
    pub fn pack(head_idx: u32, aba: u32) -> u64 {
        ((head_idx as u64) << 32) | (aba as u64)
    }

    /// Retourne `(head_idx, aba)` depuis la forme empaquetée.
    // NOTE: visibilité élargie pour benches (mirror-free depuis §13.5 D-fix).
    #[doc(hidden)]
    #[inline(always)]
    pub fn unpack(packed: u64) -> (u32, u32) {
        ((packed >> 32) as u32, (packed & 0xFFFF_FFFF) as u32)
    }

    /// Push LIFO. `next_array` pointe vers `[AtomicU32; capacity]` externe (pool englobant).
    ///
    /// # Safety
    /// - F9-D : `next_array` valide pour `capacity` `AtomicU32`, aligné u32.
    /// - `slot_idx < capacity` et `slot_idx != EMPTY_HEAD`.
    /// - Le slot `slot_idx` ne doit appartenir qu'à un seul pousseur — ownership
    ///   exclusif jusqu'au succès du CAS (publication).
    // NOTE: visibilité élargie pour benches (mirror-free depuis §13.5 D-fix).
    #[doc(hidden)]
    #[inline(always)]
    pub unsafe fn push_with_next(&self, slot_idx: u32, next_array: *const AtomicU32) {
        debug_assert!(
            slot_idx != EMPTY_HEAD,
            "EMPTY_HEAD réservé comme sentinelle"
        );
        let mut current = self.head.load(Ordering::Acquire);
        loop {
            let (head_idx, aba) = Self::unpack(current);
            // SAFETY : F9-D — NonNull non-owning + ptr arithmetic. Caller
            // garantit slot_idx < capacity donc .add(slot_idx) reste in-bounds
            // pour next_array. Slot producer-exclusif avant publication :
            // Relaxed suffit, visibilité cross-thread via CAS Release suivant.
            (*next_array.add(slot_idx as usize)).store(head_idx, Ordering::Relaxed);
            let new_packed = Self::pack(slot_idx, aba.wrapping_add(1));
            match self.head.compare_exchange_weak(
                current,
                new_packed,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return,
                Err(actual) => current = actual,
            }
        }
    }

    // Note : Acquire sur `next[head_idx]` synchronise avec le push Release CAS (HB chain
    // explicite via `next[slot]` store + `head` publish). Relaxed serait techniquement
    // suffisant après la première Acquire sur `head`, mais Acquire retenu pour cohérence
    // avec `pop_bulk_with_next` (P-a.3.1) — sur-conservatisme accepté inter-méthodes.
    /// Pop LIFO. Retourne `None` si vide.
    ///
    /// # Safety
    /// - F9-D : `next_array` valide pour `capacity` `AtomicU32`, aligné u32.
    /// - Les slots déjà poussés conservent leur `next[]` valide jusqu'à un pop concurrent.
    // NOTE: visibilité élargie pour benches (mirror-free depuis §13.5 D-fix).
    #[doc(hidden)]
    #[must_use = "pop_with_next retourne un slot acquis ; ne pas l'utiliser = fuite de capacité pool"]
    #[inline(always)]
    pub unsafe fn pop_with_next(&self, next_array: *const AtomicU32) -> Option<u32> {
        let mut current = self.head.load(Ordering::Acquire);
        loop {
            let (head_idx, aba) = Self::unpack(current);
            if head_idx == EMPTY_HEAD {
                return None;
            }
            // SAFETY : F9-D — head_idx < capacity par invariant pool (caller
            // garantit next_array valide). Acquire synchronise avec le Release
            // du pusher qui a publié ce slot (chaîne : push CAS AcqRel →
            // next[slot] store → lu ici).
            let new_head = (*next_array.add(head_idx as usize)).load(Ordering::Acquire);
            let new_packed = Self::pack(new_head, aba.wrapping_add(1));
            match self.head.compare_exchange_weak(
                current,
                new_packed,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return Some(head_idx),
                Err(actual) => current = actual,
            }
        }
    }

    /// Reset direct du head (bypass CAS). **UNIQUEMENT pour init post-allocation.**
    ///
    /// # Safety
    /// F9-D : le caller DOIT garantir qu'aucune opération `push_with_next` /
    /// `pop_with_next` n'est active en parallèle au moment de l'appel. L'ABA counter est remis à 0 :
    /// si un thread concurrent a observé l'ancien head et son compteur avant le reset,
    /// son CAS ultérieur pourrait succeed sur un état invalide — UB potentiel.
    /// Contrat d'exclusivité : le pool englobant détient `&mut self` (ou un invariant
    /// documenté équivalent) pendant toute la phase d'init.
    ///
    /// Le store Release est nécessaire même en init : le pool est construit sur un
    /// thread, mais des lecteurs peuvent Acquire-load immédiatement sur d'autres
    /// threads (NUMA first-touch + thread spawn).
    // NOTE: visibilité élargie pour benches (mirror-free depuis §13.5 D-fix).
    #[doc(hidden)]
    #[inline]
    pub unsafe fn reset_head_init_only(&self, head_idx: u32) {
        self.head.store(Self::pack(head_idx, 0), Ordering::Release);
    }

    /// Bulk-pop LIFO : walk `next[]` chain + 1 seul CAS head update pour N slots.
    ///
    /// Collecte jusqu'à `max` slots en marchant la chaîne `next[]` depuis head,
    /// puis CAS head ancien vers le premier slot non-collecté (ou `EMPTY_HEAD`
    /// si pool vidé). CAS retry path : `out[]` sera réécrasé, la marche recommence
    /// depuis le nouveau head.
    ///
    /// Ordre des sorties : LIFO (identique à `pop_with_next` répétée). Retourne
    /// le nombre de slots effectivement pop'd (0..=max).
    ///
    /// Précédent DPDK `rte_mempool_do_generic_get` : ~3× speedup vs N single-pops
    /// sur batch 32+ sous contention faible.
    ///
    /// # Safety
    /// - F9-D : `next_array` valide pour `capacity` `AtomicU32`, aligné u32.
    /// - Caller garantit `max > 0 && out.len() >= max`.
    /// - Les slots pop'd sont `< capacity` par invariant chaîne (push_with_next /
    ///   push_bulk_with_next respecté upstream).
    /// - Acquire sur `next[cursor]` synchronise avec le Release du pusher qui a
    ///   publié ce slot — chaîne HB identique à `pop_with_next`.
    // NOTE: visibilité élargie pour benches (mirror-free depuis §13.5 D-fix).
    #[doc(hidden)]
    #[inline]
    pub unsafe fn pop_bulk_with_next(
        &self,
        next_array: *const AtomicU32,
        max: usize,
        out: &mut [u32],
    ) -> usize {
        debug_assert!(max > 0 && out.len() >= max);
        let mut current = self.head.load(Ordering::Acquire);
        loop {
            let (head_idx, aba) = Self::unpack(current);
            if head_idx == EMPTY_HEAD {
                return 0;
            }
            // SAFETY : F9-D — head_idx < capacity par invariant chaîne.
            out[0] = head_idx;
            let mut popped: usize = 1;
            let mut cursor = (*next_array.add(head_idx as usize)).load(Ordering::Acquire);
            while popped < max && cursor != EMPTY_HEAD {
                // SAFETY : F9-D — cursor < capacity par invariant chaîne
                // (slot précédemment pushed).
                out[popped] = cursor;
                cursor = (*next_array.add(cursor as usize)).load(Ordering::Acquire);
                popped += 1;
            }
            // new_head = cursor (premier slot non-collecté ou EMPTY_HEAD si chaîne épuisée).
            let new_packed = Self::pack(cursor, aba.wrapping_add(1));
            match self.head.compare_exchange_weak(
                current,
                new_packed,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return popped,
                Err(actual) => current = actual, // retry, out[] sera réécrasé
            }
        }
    }

    /// Bulk-push LIFO : push N slots en 1 seul CAS.
    ///
    /// Caller chaîne les N slots via `next[]` writes : `next[slots[0]] = slots[1]`,
    /// …, `next[slots[N-1]] = OLD_HEAD`. Puis CAS head de OLD_HEAD vers `slots[0]`.
    /// CAS retry reconfigure uniquement `next[slots[N-1]]` à chaque itération —
    /// les autres `next[slots[0..N-1]]` restent valides car caller-controlled.
    ///
    /// No-op si `slots` est vide (fast path zéro atomique).
    ///
    /// # Safety
    /// - F9-D : `next_array` valide pour `capacity` `AtomicU32`, aligné u32.
    /// - `slots[]` tous distincts, tous `< capacity`, tous `!= EMPTY_HEAD`.
    /// - Caller n'appelle pas concurremment `push_bulk_with_next` sur le même `slots[]`
    ///   (ownership exclusif avant publication).
    /// - Les `slots[i]` ne doivent PAS être déjà dans la chaîne (invariant caller
    ///   contract — cf. `PoolFreeStack::bulk_release` en P-a.3.2).
    /// - Stores internes `next[slots[i]] = slots[i+1]` en Relaxed suffisent : producer-
    ///   exclusif avant publication, visibilité cross-thread établie par le CAS Release final.
    // NOTE: visibilité élargie pour benches (mirror-free depuis §13.5 D-fix).
    #[doc(hidden)]
    #[inline]
    pub unsafe fn push_bulk_with_next(&self, slots: &[u32], next_array: *const AtomicU32) {
        if slots.is_empty() {
            return;
        }
        // Chaîne interne : slots[0] → slots[1] → … → slots[N-1] → OLD_HEAD.
        // SAFETY : F9-D — slots[i] < capacity par invariant caller ; stores
        // Relaxed producer-exclusifs avant publication CAS Release.
        for i in 0..slots.len() - 1 {
            (*next_array.add(slots[i] as usize)).store(slots[i + 1], Ordering::Relaxed);
        }
        let tail = slots[slots.len() - 1];
        let head_new = slots[0];
        let mut current = self.head.load(Ordering::Acquire);
        loop {
            let (head_idx, aba) = Self::unpack(current);
            // SAFETY : F9-D — tail < capacity par invariant caller ; Relaxed
            // suffit car le CAS AcqRel qui suit publie le lien tail → OLD_HEAD.
            (*next_array.add(tail as usize)).store(head_idx, Ordering::Relaxed);
            let new_packed = Self::pack(head_new, aba.wrapping_add(1));
            match self.head.compare_exchange_weak(
                current,
                new_packed,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return,
                Err(actual) => current = actual,
            }
        }
    }
}

// Invariants compile-time §4.3/§4.4 + ancrage des items pub(crate) dans le binaire
// jusqu'à leur consommation par P-a.2.1. Cast en `fn()` force le monomorphism et rend
// les méthodes live sans `#[allow(dead_code)]`.
const _: () = {
    use core::mem::{align_of, size_of};
    // §4.4 : TreiberStack ≡ 1 AtomicU64 packed = 8 B, align(8) (`#[repr(C, align(8))]`).
    assert!(size_of::<TreiberStack>() == 8);
    assert!(align_of::<TreiberStack>() == 8);
    // Sentinel : u32::MAX réservé — un pool de 2^32 − 1 slots reste très au-delà des cibles.
    assert!(EMPTY_HEAD == u32::MAX);
};
// Ancrage des méthodes pub(crate) + helpers privés — casts ZST → fn pointer, zero-cost à l'optim.
const _: fn() -> TreiberStack = TreiberStack::empty;
const _: fn(u32, u32) -> u64 = TreiberStack::pack;
const _: fn(u64) -> (u32, u32) = TreiberStack::unpack;
const _: unsafe fn(&TreiberStack, u32, *const AtomicU32) = TreiberStack::push_with_next;
const _: unsafe fn(&TreiberStack, *const AtomicU32) -> Option<u32> = TreiberStack::pop_with_next;
const _: unsafe fn(&TreiberStack, u32) = TreiberStack::reset_head_init_only;
const _: unsafe fn(&TreiberStack, *const AtomicU32, usize, &mut [u32]) -> usize =
    TreiberStack::pop_bulk_with_next;
const _: unsafe fn(&TreiberStack, &[u32], *const AtomicU32) = TreiberStack::push_bulk_with_next;

// ── Tests unitaires ──────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use core::sync::atomic::AtomicU32;

    /// Helper : construit un `next[]` array de `cap` AtomicU32 initialisés à EMPTY_HEAD.
    fn new_next_array(cap: usize) -> Box<[AtomicU32]> {
        (0..cap).map(|_| AtomicU32::new(EMPTY_HEAD)).collect()
    }

    #[test]
    fn empty_stack_pop_returns_none() {
        let stack = TreiberStack::empty();
        let next_array = new_next_array(8);
        // SAFETY : F9-D — test pop_with_next: next_array valide pour 8 entries.
        let got = unsafe { stack.pop_with_next(next_array.as_ptr()) };
        assert_eq!(got, None);
    }

    #[test]
    fn push_then_pop_returns_same_idx() {
        let stack = TreiberStack::empty();
        let next_array = new_next_array(8);
        // Ordre de push : 1 → 2 → 3 → 4 → 5
        for idx in [1u32, 2, 3, 4, 5] {
            // SAFETY : F9-D — test push_with_next: idx < 8, next_array valide.
            unsafe {
                stack.push_with_next(idx, next_array.as_ptr());
            }
        }
        // LIFO : pop renvoie 5 → 4 → 3 → 2 → 1.
        for expected in [5u32, 4, 3, 2, 1] {
            // SAFETY : F9-D — test pop_with_next: next_array valide.
            let got = unsafe { stack.pop_with_next(next_array.as_ptr()) };
            assert_eq!(got, Some(expected));
        }
        // Vide ensuite.
        // SAFETY : F9-D — idem test pop_with_next sur stack final vide.
        let got = unsafe { stack.pop_with_next(next_array.as_ptr()) };
        assert_eq!(got, None);
    }

    #[test]
    fn reset_head_init_only_sets_head() {
        let stack = TreiberStack::empty();
        let next_array = new_next_array(64);
        // Prépare la chaîne : next[42] = EMPTY_HEAD (déjà init par helper).
        // SAFETY : F9-D — test reset_head_init_only: seul appelant mono-thread.
        unsafe { stack.reset_head_init_only(42) };
        // SAFETY : F9-D — test pop_with_next: next_array valide, 42 < 64.
        let got = unsafe { stack.pop_with_next(next_array.as_ptr()) };
        assert_eq!(got, Some(42));
        // SAFETY : F9-D — idem, stack doit être vide après le pop précédent.
        let got = unsafe { stack.pop_with_next(next_array.as_ptr()) };
        assert_eq!(got, None);
    }

    #[test]
    fn pack_unpack_roundtrip() {
        // Bornes : head_idx = EMPTY_HEAD et aba = 0xFFFF_FFFF pour stresser bit-packing.
        for &(h, a) in &[
            (0u32, 0u32),
            (1, 1),
            (42, 1337),
            (EMPTY_HEAD, 0),
            (EMPTY_HEAD, u32::MAX),
            (0, u32::MAX),
            (0xDEAD_BEEF, 0xCAFE_BABE),
        ] {
            let packed = TreiberStack::pack(h, a);
            let (h2, a2) = TreiberStack::unpack(packed);
            assert_eq!((h, a), (h2, a2));
        }
    }

    /// Défense-en-profondeur : `debug_assert!` attrape la violation de contrat
    /// (push avec EMPTY_HEAD) en debug. La safety principale reste le caller-contract.
    #[test]
    #[should_panic(expected = "EMPTY_HEAD réservé comme sentinelle")]
    #[cfg(debug_assertions)]
    fn push_with_empty_head_panics_in_debug() {
        let stack = TreiberStack::empty();
        let next_array = new_next_array(8);
        // SAFETY : F9-D — test misuse volontaire pour exercer le debug_assert.
        unsafe { stack.push_with_next(EMPTY_HEAD, next_array.as_ptr()) };
    }

    // ── Bulk variants (P-a.3.1) ───────────────────────────────────────

    #[test]
    fn bulk_pop_empty_stack_returns_zero() {
        let stack = TreiberStack::empty();
        let next_array = new_next_array(8);
        let mut out = [0u32; 4];
        // SAFETY : F9-D — test pop_bulk_with_next: next_array valide, max > 0.
        let got = unsafe { stack.pop_bulk_with_next(next_array.as_ptr(), 4, &mut out) };
        assert_eq!(got, 0);
    }

    #[test]
    fn bulk_pop_less_than_max_returns_available() {
        let stack = TreiberStack::empty();
        let next_array = new_next_array(8);
        // Push 2 slots : head → 7 → 3 → EMPTY.
        for idx in [3u32, 7] {
            // SAFETY : F9-D — test push_with_next: idx < 8, next_array valide.
            unsafe { stack.push_with_next(idx, next_array.as_ptr()) };
        }
        let mut out = [0u32; 4];
        // SAFETY : F9-D — test pop_bulk_with_next: next_array valide, max > 0.
        let got = unsafe { stack.pop_bulk_with_next(next_array.as_ptr(), 4, &mut out) };
        assert_eq!(got, 2);
        // LIFO : dernier push (7) en tête.
        assert_eq!(out[0], 7);
        assert_eq!(out[1], 3);
        // Stack vide post-op.
        // SAFETY : F9-D — test pop_with_next final: next_array valide.
        assert_eq!(unsafe { stack.pop_with_next(next_array.as_ptr()) }, None);
    }

    #[test]
    fn bulk_pop_equals_max_returns_max() {
        let stack = TreiberStack::empty();
        let next_array = new_next_array(8);
        // Push 4 slots : head → 4 → 3 → 2 → 1 → EMPTY.
        for idx in [1u32, 2, 3, 4] {
            // SAFETY : F9-D — test push_with_next: idx < 8, next_array valide.
            unsafe { stack.push_with_next(idx, next_array.as_ptr()) };
        }
        let mut out = [0u32; 4];
        // SAFETY : F9-D — test pop_bulk_with_next: next_array valide, max > 0.
        let got = unsafe { stack.pop_bulk_with_next(next_array.as_ptr(), 4, &mut out) };
        assert_eq!(got, 4);
        assert_eq!(&out[..4], &[4, 3, 2, 1]);
        // Stack vide post-op.
        // SAFETY : F9-D — test pop_with_next final: next_array valide.
        assert_eq!(unsafe { stack.pop_with_next(next_array.as_ptr()) }, None);
    }

    #[test]
    fn bulk_pop_more_than_max_leaves_remainder() {
        let stack = TreiberStack::empty();
        let next_array = new_next_array(16);
        // Push 8 slots : head → 8 → 7 → … → 1 → EMPTY.
        for idx in 1u32..=8 {
            // SAFETY : F9-D — test push_with_next: idx < 16, next_array valide.
            unsafe { stack.push_with_next(idx, next_array.as_ptr()) };
        }
        let mut out = [0u32; 4];
        // SAFETY : F9-D — test pop_bulk_with_next: next_array valide, max > 0.
        let got = unsafe { stack.pop_bulk_with_next(next_array.as_ptr(), 4, &mut out) };
        assert_eq!(got, 4);
        // LIFO : 8, 7, 6, 5.
        assert_eq!(&out[..4], &[8, 7, 6, 5]);
        // Reste dans le stack : 4, 3, 2, 1 (LIFO).
        for expected in [4u32, 3, 2, 1] {
            // SAFETY : F9-D — test pop_with_next: next_array valide, chaîne OK.
            assert_eq!(
                unsafe { stack.pop_with_next(next_array.as_ptr()) },
                Some(expected)
            );
        }
        // SAFETY : F9-D — test pop_with_next final: stack vidé ⇒ None.
        assert_eq!(unsafe { stack.pop_with_next(next_array.as_ptr()) }, None);
    }

    #[test]
    fn bulk_push_empty_slots_is_noop() {
        let stack = TreiberStack::empty();
        let next_array = new_next_array(8);
        let head_before = stack.head.load(Ordering::Acquire);
        // SAFETY : F9-D — test push_bulk_with_next: slots vide ⇒ early return.
        unsafe { stack.push_bulk_with_next(&[], next_array.as_ptr()) };
        let head_after = stack.head.load(Ordering::Acquire);
        assert_eq!(head_before, head_after, "slots vide ⇒ head inchangé");
    }

    #[test]
    fn bulk_push_single_slot_matches_single_push() {
        let stack = TreiberStack::empty();
        let next_array = new_next_array(8);
        // SAFETY : F9-D — test push_bulk_with_next: slots[0]=5 < 8, array OK.
        unsafe { stack.push_bulk_with_next(&[5], next_array.as_ptr()) };
        // SAFETY : F9-D — test pop_with_next: next_array valide, pop récupère 5.
        assert_eq!(unsafe { stack.pop_with_next(next_array.as_ptr()) }, Some(5));
        // SAFETY : F9-D — idem, stack vide après le pop précédent.
        assert_eq!(unsafe { stack.pop_with_next(next_array.as_ptr()) }, None);
    }

    #[test]
    fn bulk_push_chains_correctly_on_nonempty_head() {
        let stack = TreiberStack::empty();
        let next_array = new_next_array(16);
        // Seed : push 2 → head = 2, next[2] = EMPTY.
        // SAFETY : F9-D — test push_with_next: 2 < 16, next_array valide.
        unsafe { stack.push_with_next(2, next_array.as_ptr()) };
        // Bulk push [3, 5, 7] : head → 3 → 5 → 7 → 2 → EMPTY.
        // SAFETY : F9-D — test push_bulk_with_next: indices < 16, distincts.
        unsafe { stack.push_bulk_with_next(&[3, 5, 7], next_array.as_ptr()) };
        // Pop LIFO : 3, 5, 7, 2.
        for expected in [3u32, 5, 7, 2] {
            // SAFETY : F9-D — test pop_with_next: next_array valide, chaîne OK.
            assert_eq!(
                unsafe { stack.pop_with_next(next_array.as_ptr()) },
                Some(expected)
            );
        }
        // SAFETY : F9-D — test pop_with_next final: stack vide ⇒ None.
        assert_eq!(unsafe { stack.pop_with_next(next_array.as_ptr()) }, None);
    }

    #[test]
    fn bulk_push_then_bulk_pop_roundtrip() {
        let stack = TreiberStack::empty();
        let next_array = new_next_array(16);
        // SAFETY : F9-D — test push_bulk_with_next: indices distincts < 16.
        unsafe { stack.push_bulk_with_next(&[3, 5, 7], next_array.as_ptr()) };
        let mut out = [0u32; 3];
        // SAFETY : F9-D — test pop_bulk_with_next: max=3 > 0, out.len() >= max.
        let got = unsafe { stack.pop_bulk_with_next(next_array.as_ptr(), 3, &mut out) };
        assert_eq!(got, 3);
        assert_eq!(&out[..3], &[3, 5, 7]);
    }

    #[test]
    fn bulk_push_after_bulk_pop_preserves_state() {
        let stack = TreiberStack::empty();
        let next_array = new_next_array(16);
        // Seed bulk_push → bulk_pop ne laisse rien, puis bulk_push d'un nouveau batch.
        // SAFETY : F9-D — test push_bulk_with_next: [1, 2] distincts < 16.
        unsafe { stack.push_bulk_with_next(&[1, 2], next_array.as_ptr()) };
        let mut out = [0u32; 2];
        // SAFETY : F9-D — test pop_bulk_with_next: max=2, out.len() == 2.
        let got = unsafe { stack.pop_bulk_with_next(next_array.as_ptr(), 2, &mut out) };
        assert_eq!(got, 2);
        assert_eq!(&out[..2], &[1, 2]);
        // Ré-push nouveau batch : head → 9 → 8.
        // SAFETY : F9-D — test push_bulk_with_next: [9, 8] distincts < 16.
        unsafe { stack.push_bulk_with_next(&[9, 8], next_array.as_ptr()) };
        // Pop LIFO : 9, 8.
        // SAFETY : F9-D — test pop_with_next: next_array valide, tête = 9.
        assert_eq!(unsafe { stack.pop_with_next(next_array.as_ptr()) }, Some(9));
        // SAFETY : F9-D — idem, tête suivante = 8.
        assert_eq!(unsafe { stack.pop_with_next(next_array.as_ptr()) }, Some(8));
        // SAFETY : F9-D — idem, stack vide ⇒ None.
        assert_eq!(unsafe { stack.pop_with_next(next_array.as_ptr()) }, None);
    }

    #[test]
    fn bulk_and_single_ops_interleave_consistently() {
        let stack = TreiberStack::empty();
        let next_array = new_next_array(16);
        // Push single → push bulk → pop single → pop bulk.
        // SAFETY : F9-D — test push_with_next: 1 < 16, next_array valide.
        unsafe { stack.push_with_next(1, next_array.as_ptr()) };
        // head → 1 → EMPTY.
        // SAFETY : F9-D — test push_bulk_with_next: [2, 3, 4] distincts < 16.
        unsafe { stack.push_bulk_with_next(&[2, 3, 4], next_array.as_ptr()) };
        // head → 2 → 3 → 4 → 1 → EMPTY.
        // SAFETY : F9-D — test pop_with_next: next_array valide, tête = 2.
        assert_eq!(unsafe { stack.pop_with_next(next_array.as_ptr()) }, Some(2));
        // head → 3 → 4 → 1 → EMPTY.
        let mut out = [0u32; 3];
        // SAFETY : F9-D — test pop_bulk_with_next: max=3, out.len() == 3.
        let got = unsafe { stack.pop_bulk_with_next(next_array.as_ptr(), 3, &mut out) };
        assert_eq!(got, 3);
        assert_eq!(&out[..3], &[3, 4, 1]);
        // SAFETY : F9-D — test pop_with_next final: stack vide ⇒ None.
        assert_eq!(unsafe { stack.pop_with_next(next_array.as_ptr()) }, None);
    }
}

// ── Preuves formelles Kani ─────────────────────────────────────────

// NOTE : `cargo kani -p charting-transport` échoue tant que `quiche` (BoringSSL C/ASM,
// crate-type staticlib+cdylib) reste une dépendance dure — Kani/CBMC ne peut pas
// compiler le FFI natif ("failed to read input file" sur quiche). Contournement pour
// valider localement une modification de `pack`/`unpack` : copier les deux fonctions +
// ces deux harnesses dans un fichier autonome et lancer `kani <file>` (binaire
// single-file, sans cargo). Vérifié 2026-04-20 (kani 0.67.0, ~30 ms chacun, SUCCESS
// sur miroir). Dès que `quiche` sera rendu optionnel ou remplacé par un wrapper pur
// Rust, `cargo kani -p charting-transport --harness …` fonctionnera sans modification.
#[cfg(kani)]
mod kani_proofs {
    use super::*;

    /// Preuve : pack/unpack est une bijection exhaustive sur (u32, u32).
    /// Kani explore symboliquement tout l'espace 2^64 via SMT.
    #[kani::proof]
    fn pack_unpack_roundtrip_any_u32_pair() {
        let head_idx: u32 = kani::any();
        let aba: u32 = kani::any();
        let packed = TreiberStack::pack(head_idx, aba);
        let (decoded_head, decoded_aba) = TreiberStack::unpack(packed);
        assert_eq!(decoded_head, head_idx);
        assert_eq!(decoded_aba, aba);
    }

    /// Preuve : le wraparound du compteur ABA ne corrompt pas le head_idx.
    /// Garantit qu'une incrémentation wrapping_add(1) de u32::MAX → 0 laisse head_idx intact.
    #[kani::proof]
    fn aba_wraparound_preserves_head_idx() {
        let head_idx: u32 = kani::any();
        let aba_before: u32 = kani::any();
        let aba_after = aba_before.wrapping_add(1);
        let packed_before = TreiberStack::pack(head_idx, aba_before);
        let packed_after = TreiberStack::pack(head_idx, aba_after);
        let (head_before, _) = TreiberStack::unpack(packed_before);
        let (head_after, _) = TreiberStack::unpack(packed_after);
        assert_eq!(head_before, head_idx);
        assert_eq!(head_after, head_idx);
    }
}
