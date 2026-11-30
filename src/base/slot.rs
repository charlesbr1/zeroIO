// HOT-PATH §172.11.13 — Ultra-strict mode discipline lints. Active via
// Cargo feature `ultra-strict` (CI bench-perf pipeline). Refuse compile
// sur Box collections / Vec<Box> / large stack arrays / missing inline
// sur public hot path items / needless_collect / if_then_some_else_none.
#![cfg_attr(feature = "ultra-strict", deny(clippy::box_collection))]
#![cfg_attr(feature = "ultra-strict", deny(clippy::vec_box))]
#![cfg_attr(feature = "ultra-strict", deny(clippy::large_stack_arrays))]
#![cfg_attr(feature = "ultra-strict", deny(clippy::missing_inline_in_public_items))]
#![cfg_attr(feature = "ultra-strict", deny(clippy::needless_collect))]
#![cfg_attr(feature = "ultra-strict", deny(clippy::if_then_some_else_none))]

//! Typestate slots pool — `Slot<'pool, 'brand, S>` (P-a.2.2).
//!
//! ## Ce que `Slot<S>` apporte
//!
//! `Slot<'pool, 'brand, S>` est la ressource RAII d'un buffer pool à typestate.
//! Chaque `Slot` représente une tranche de buffer acquise auprès d'un `PacketBufPool`
//! (P-a.3.4). L'état du slot (`S: SlotState`) est encodé dans le type — la machine
//! à états (Reserved → Committed → InFlight / Borrowed → Completed,
//! Borrowed → SharedRead ×N via `share_into::<N>` §172a.5.2 → Drop dispatch
//! `decrement_reader` → last-drop `return_slot`) est appliquée par le
//! compilateur, sans branche runtime.
//!
//! ## Les trois paramètres de durée de vie / type
//!
//! - `'pool` : durée de vie du pool englobant. Le `ptr` et `pool_state` restent valides
//!   pendant au moins `'pool`. Le borrow-checker empêche tout accès après la libération
//!   du pool.
//! - `'brand` : lifetime ghost-cell (invariante) distribuée par `PacketBufPool::with_brand`
//!   (P-a.3.4 HRTB). Empêche le mixage de slots provenant de pools distincts même si leurs
//!   types de données sont identiques — le compilateur rejette l'affectation croisée.
//! - `S: SlotState` : état courant du slot. Sealed — aucun état tiers n'est possible.
//!
//! ## Contrat `#[must_use]`
//!
//! Acquérir un `Slot` sans l'utiliser (shadowing immédiat, discard `_`) est un bug :
//! le slot serait immédiatement libéré par le `Drop` de P-a.2.4 sans que rien n'ait été
//! écrit ou soumis. Le compilateur émet un warning `unused_must_use` dans ce cas.
//!
//! ## Scope de ce fichier
//!
//! P-a.2.2 : définition de la struct seule (corps + compile-asserts + probe layout).
//! P-a.2.3 : constructeurs `from_*_checked`, transitions d'état, méthodes par état (LANDED).
//! P-a.2.4 : `impl Drop` auto-release (Reserved/Committed/Completed/Borrowed) + `unsafe impl Send for Slot<Borrowed>` (LANDED).
//! §172a.5.2 : `impl Drop` branche `NEEDS_REFCOUNT_DECREMENT` (SharedRead → `decrement_reader` → conditional `return_slot` last-drop).
//! - Tests d'intégration mock-backend, trybuild, Miri UAF, bench → P-a.5.1.

use core::marker::PhantomData;
use core::mem::{ManuallyDrop, MaybeUninit};
use core::ptr::NonNull;
use std::io;

use super::backend::PacketBackend;
use super::pool_freestack::{PoolFreeStack, MAX_READERS};

// Empêche toute implémentation externe de SlotState.
mod sealed {
    pub trait Sealed {}
}

// Pas de #[must_use] sur SlotState : marqueur type-level, jamais instancié en valeur.
// Le #[must_use] canonique vit sur `Slot<S>` (P-a.2.2) — la ressource acquise.
/// Marqueur d'état d'un slot pool. Sealed pour empêcher des états tiers.
///
/// ## `IS_KERNEL_OWNED` (P-a.2.4)
///
/// Const associé utilisé par le `Drop` blanket (P-a.2.4) pour dispatcher par état
/// sans trait method runtime — `InFlight` retourne `true` (no-op Drop), les 5
/// autres (Reserved / Committed / Completed / Borrowed / SharedRead) retournent
/// `false`. Pour SharedRead, le Drop branche sur `NEEDS_REFCOUNT_DECREMENT = true`
/// → `decrement_reader` CAS-loop (cf. §172a.5.2). Pour les 4 autres, branche
/// legacy unconditional `return_slot`. Le compilateur const-folde la branche au
/// moment de la monomorphisation : zéro overhead, zéro vtable, parity avec un
/// `impl Drop` spécialisé que Rust interdit (E0366).
///
/// ## `NEEDS_REFCOUNT_DECREMENT` (§172a.5.2)
///
/// Const associé pour distinguer le path Drop multi-reader (`SharedRead`) :
/// `true` ⇒ Drop appelle `PoolFreeStack::decrement_reader(idx, gen)` puis, si
/// last-drop, `return_slot` ; `false` ⇒ branche legacy (release single-owner ou
/// no-op kernel). Const-folded à la monomorphisation : zéro test runtime.
pub trait SlotState: sealed::Sealed + 'static {
    /// `true` si l'état représente une ownership kernel (InFlight uniquement).
    /// Supprime l'auto-release côté Drop dans ce cas.
    const IS_KERNEL_OWNED: bool;
    /// `true` si l'état partage le slot via refcount packed (§172a.5.2 `SharedRead`).
    /// Drop appelle `decrement_reader` ; last-drop seul libère via `return_slot`.
    const NEEDS_REFCOUNT_DECREMENT: bool;
}

/// Slot fraîchement acquis, capacité brute, rien écrit.
#[derive(Clone, Copy, Debug)]
pub struct Reserved;
/// Slot avec données valides, longueur fixée, prêt à submit/borrow.
#[derive(Clone, Copy, Debug)]
pub struct Committed;
/// Slot soumis au kernel. Aucune méthode publique user-side.
#[derive(Clone, Copy, Debug)]
pub struct InFlight;
/// Slot dont le kernel a confirmé la completion. Prêt à libérer.
#[derive(Clone, Copy, Debug)]
pub struct Completed;
/// Slot RX prêté au handler. Libère au drop ou explicite.
#[derive(Clone, Copy, Debug)]
pub struct Borrowed;
/// Slot RX en lecture partagée — sibling d'un fanout `share_into::<N>`.
/// `pub` pour parité ergonomique avec les autres marqueurs (utilisé en cohérence
/// trybuild compile-fail) ; aucun `pub fn` n'expose un `Slot<SharedRead>` au
/// crate externe (§2.6 sealed `pub(crate) share_into`). Drop dispatch vers
/// `decrement_reader` ; last-drop seul libère via `return_slot`.
///
/// **Pas de `Clone`** par construction (§2.5 Design C only) : trybuild compile-fail
/// `slot_shared_not_clone_externally.rs` enforce. Multi-reader fanout uniquement
/// via `share_into::<const N>` qui produit `[Slot<SharedRead>; N]` siblings ;
/// chaque sibling est un value distinct (move, jamais Clone).
///
/// Note : `Clone, Copy, Debug` derive vise la parité ZST avec les 5 sibling
/// markers (Reserved/Committed/InFlight/Completed/Borrowed) — §172a.5.2
/// fix C#4. Le marker ZST est cloné/copié librement (zéro coût) ; la
/// non-Clone discipline porte sur `Slot<_,_,SharedRead>` (struct contenant le
/// marker), pas sur le marker lui-même. Aucun `impl Clone for Slot<…,
/// SharedRead>` n'est dérivable car `Slot` ne dérive pas Clone (typestate).
#[derive(Clone, Copy, Debug)]
pub struct SharedRead;

macro_rules! impl_state_user_owned {
    ($($s:ident),*) => { $(
        impl sealed::Sealed for $s {}
        impl SlotState for $s {
            const IS_KERNEL_OWNED: bool = false;
            const NEEDS_REFCOUNT_DECREMENT: bool = false;
        }
    )* }
}
impl_state_user_owned!(Reserved, Committed, Completed, Borrowed);

// InFlight : IS_KERNEL_OWNED = true. Le Drop blanket détecte la const au compile-time
// et saute le `return_slot` — le kernel détient l'ownership post-submit. Même principe
// qu'un `impl Drop` spécialisé que Rust interdit (E0366).
impl sealed::Sealed for InFlight {}
impl SlotState for InFlight {
    const IS_KERNEL_OWNED: bool = true;
    const NEEDS_REFCOUNT_DECREMENT: bool = false;
}

// SharedRead : NEEDS_REFCOUNT_DECREMENT = true. Drop dispatch CAS-loop
// `decrement_reader(idx, gen)` (§172a.5.1) ; si returns true (last-drop) alors
// `return_slot` libère via la chaîne LIFO. ABA stale (gen mismatch) → silent
// no-op interne à `decrement_reader` (returns false, pas de leak — le slot a
// été légitimement recyclé). IS_KERNEL_OWNED = false : le slot vit côté user
// jusqu'au last-drop, kernel non-impliqué post-recv.
impl sealed::Sealed for SharedRead {}
impl SlotState for SharedRead {
    const IS_KERNEL_OWNED: bool = false;
    const NEEDS_REFCOUNT_DECREMENT: bool = true;
}

/// Ghost-cell invariant lifetime pour empêcher mix de pools.
/// Technique interne — user ne devrait jamais référencer ce type directement.
/// Encodage `fn(&'a ()) -> &'a ()` choisi plutôt que `Cell<&'a ()>` pour trois raisons :
/// 1. `Cell<T>` est `!Sync` — fuirait dans `Slot`, cassant la garantie Sync sur tous les états.
/// 2. `Cell` porte une sémantique de mutabilité intérieure orthogonale à l'objectif (invariance seule).
/// 3. `fn(T) -> U` est l'encodage ghost-cell idiomatique Rust (contravariant ∘ covariant = invariant).
#[derive(Clone, Copy, Debug)]
pub(crate) struct InvariantLifetime<'a>(PhantomData<fn(&'a ()) -> &'a ()>);

// Markers ZST : toute mutation en struct non-unit brise la compilation.
const _: () = {
    use core::mem::size_of;
    assert!(size_of::<Reserved>() == 0);
    assert!(size_of::<Committed>() == 0);
    assert!(size_of::<InFlight>() == 0);
    assert!(size_of::<Completed>() == 0);
    assert!(size_of::<Borrowed>() == 0);
    assert!(size_of::<SharedRead>() == 0);
    assert!(size_of::<InvariantLifetime<'_>>() == 0);
};

// ── Slot<'pool, 'brand, S> — struct body (P-a.2.2) ──────────────────────────

// Layout exact sans padding — champs ordonnés pour zéro padding sous `#[repr(C)]` (§4.3) :
// (ordre 8 / 2 / 2 / 4 / 4 / 4 / 8 — pas strictement décroissant mais sélectionné pour
//  aligner chaque champ sur sa propre frontière naturelle et remplir les gaps d'alignement) :
//
//   Offset  Taille  Champ
//   ──────  ──────  ────────────────────────────────────────────────────────
//      0 B     8 B  ptr             : NonNull<u8>           — data raw
//      8 B     2 B  cap             : u16                   — capacité brute
//     10 B     2 B  len             : u16                   — longueur valide
//     12 B     4 B  slot_idx        : u32                   — index dans slots[]
//     16 B     4 B  generation      : u32                   — capturée à l'acquire
//     20 B     4 B  pool_id         : u32                   — cross-pool defense-in-depth
//     24 B     8 B  pool_state      : NonNull<PoolFreeStack> — free-stack Drop target
//     32 B     0 B  _marker         : PhantomData<…>        — ZST
//   ──────  ──────
//   Total = 32 B, align = 8 B (NonNull). Zéro padding.
//   Objectif : 2 slots / cache-line 64 B — validé par const_assert ci-dessous.
//
// pool_id (4 B, offset 20) comble le gap d'alignement entre generation (u32, fin à 20 B)
// et pool_state (NonNull, align 8 B, doit démarrer à un multiple de 8 B → 24 B).
// Sans pool_id, le compilateur insérerait 4 B de padding implicite à la même position.

/// Slot typé par son état. Layout 32 B identique pour tous les états `S`.
///
/// ## Lifetimes
///
/// - `'pool` : borrow du pool englobant. `ptr` et `pool_state` restent valides pendant
///   `'pool`. Le borrow-checker empêche toute utilisation du slot après libération du pool.
/// - `'brand` : lifetime ghost-cell invariante distribuée par `PacketBufPool::with_brand`
///   (P-a.3.4). Empêche le mix de slots de pools distincts même à type `S` identique.
/// - `S: SlotState` : état typestate courant. Sealed — aucun état externe possible.
///
/// ## Invariants de sûreté (établis à la construction — P-a.2.3)
///
/// 1. `ptr` pointe dans la région backing du pool ; valide pendant `'pool`.
/// 2. `pool_state` pointe vers le `PoolFreeStack` du pool ; valide pendant `'pool` ;
///    `PoolFreeStack: Sync` (auto-dérivé via champs atomiques).
/// 3. `slot_idx < pool_state.capacity()` — vérifié en debug à l'acquire.
/// 4. `generation == pool_state.current_generation(slot_idx)` au moment de la construction.
///
/// ## Scope P-a.2.2 / P-a.2.3 / P-a.2.4
///
/// P-a.2.2 : struct seule + compile-asserts layout.
/// P-a.2.3 : constructeurs `from_*_checked` + transitions d'état + méthodes par état (LANDED).
/// P-a.2.4 : `impl Drop` auto-release (4 états user-owned) + `unsafe impl Send for Slot<Borrowed>` (LANDED).
#[must_use = "Slot représente une ressource pool acquise ; drop=release immédiat"]
#[repr(C)]
pub struct Slot<'pool, 'brand, S: SlotState> {
    ptr: NonNull<u8>,                   // 8 B — pointeur direct vers data
    cap: u16,                           // 2 B — capacité brute (Reserved)
    len: u16,                           // 2 B — longueur valide (Committed+)
    slot_idx: u32,                      // 4 B — index dans PacketPoolRegion.slots[]
    generation: u32,                    // 4 B — capturée à l'acquire, validée au commit
    pool_id: u32, // 4 B — P-a.1.2b : defense-in-depth cross-pool (runtime reject via from_*_checked)
    pool_state: NonNull<PoolFreeStack>, // 8 B — ptr vers le free-stack pour Drop auto-release
    _marker: PhantomData<(S, &'pool (), InvariantLifetime<'brand>)>, // ZST
}

// Invariants layout compile-time §4.3/§4.4 — 2 slots / cache-line 64 B.
// Toute dérive (refactor champs, re-ordering) détectée au build.
const _: () = assert!(
    core::mem::size_of::<Slot<'static, 'static, Reserved>>() == 32,
    "Slot must be exactly 32 B for 2-per-cache-line layout"
);
const _: () = assert!(
    core::mem::align_of::<Slot<'static, 'static, Reserved>>() == 8,
    "Slot must align to 8 B (NonNull alignment)"
);
// §172a.5.2 plan §4 L153-154 — `Slot<SharedRead>` doit conserver le layout 32 B / align 8 B.
// Le marker SharedRead est ZST (asserted L120 supra) ; toute régression layout future
// (ajout de champ data porté par SharedRead) est détectée au build.
const _: () = assert!(
    core::mem::size_of::<Slot<'static, 'static, SharedRead>>() == 32,
    "Slot<SharedRead> must remain 32 B (§172a.5.2 plan §4)"
);
const _: () = assert!(
    core::mem::align_of::<Slot<'static, 'static, SharedRead>>() == 8,
    "Slot<SharedRead> must align to 8 B (§172a.5.2 plan §4)"
);

// §172a.5.2 fix I3 — assert_send<Slot<SharedRead>> au niveau module.
// Précédemment `#[cfg(test)] mod tests`, donc la régression Send n'était attrapée
// qu'au runtime de `cargo test`. Promu module-level : `cargo build` (debug et
// release) catche pre-codegen toute disparition de l'`unsafe impl Send` requise
// par le cross-thread Drop des N siblings post-`share_into::<N>` (§2.6 plan).
const _: fn() = || {
    fn assert_send<T: Send>() {}
    assert_send::<Slot<'static, 'static, SharedRead>>();
};

// §172a.5 R1-R6 bundle-fix R3-B2 (2026-04-27) — defense-in-depth `!Sync` direct
// compile-time assertion. Aujourd'hui le `!Sync` auto-derive est garanti par
// `NonNull<u8>: !Sync` dans le champ `ptr: NonNull<u8>` ; toute future addition
// d'un champ non-`!Sync` casserait silencieusement l'invariant §2.6 (NO Sync).
// `assert_not_impl_any!` capture la régression directement au build release.
// Quality bar §4.3 « compile-time over runtime ».
static_assertions::assert_not_impl_any!(
    Slot<'static, 'static, SharedRead>: Sync
);

// §172a.5.2 fix I7 — mutual-exclusivity defense-in-depth. Aucun SlotState
// ne peut afficher `NEEDS_REFCOUNT_DECREMENT == true ET IS_KERNEL_OWNED == true`
// simultanément : cela signifierait un slot owned by kernel ET refcounted
// user-side, configuration incohérente du dispatch Drop blanket. Le const block
// échoue pre-codegen si une future régression élargissait par erreur les const
// associés. Les 6 SlotState audités explicitement (5 user-owned + 1 kernel-owned).
const _: () = {
    assert!(
        !(<Reserved as SlotState>::NEEDS_REFCOUNT_DECREMENT
            && <Reserved as SlotState>::IS_KERNEL_OWNED)
    );
    assert!(
        !(<Committed as SlotState>::NEEDS_REFCOUNT_DECREMENT
            && <Committed as SlotState>::IS_KERNEL_OWNED)
    );
    assert!(
        !(<InFlight as SlotState>::NEEDS_REFCOUNT_DECREMENT
            && <InFlight as SlotState>::IS_KERNEL_OWNED)
    );
    assert!(
        !(<Completed as SlotState>::NEEDS_REFCOUNT_DECREMENT
            && <Completed as SlotState>::IS_KERNEL_OWNED)
    );
    assert!(
        !(<Borrowed as SlotState>::NEEDS_REFCOUNT_DECREMENT
            && <Borrowed as SlotState>::IS_KERNEL_OWNED)
    );
    assert!(
        !(<SharedRead as SlotState>::NEEDS_REFCOUNT_DECREMENT
            && <SharedRead as SlotState>::IS_KERNEL_OWNED)
    );
};

// Ancrage des champs jusqu'à leur consommation par P-a.2.3 (impls par état) — évite
// les warnings dead-code sans recourir à `#[allow(dead_code)]` (§4.1). `offset_of!`
// stable depuis Rust 1.77 ; MSRV du crate = 1.79 (§4.2). Aussi utile comme contrat
// layout explicite : chaque offset est asserté, aucun padding implicite n'est possible.
const _: () = {
    use core::mem::offset_of;
    // Assertion layout : aucun padding, champs dans l'ordre documenté.
    assert!(offset_of!(Slot<'static, 'static, Reserved>, ptr) == 0);
    assert!(offset_of!(Slot<'static, 'static, Reserved>, cap) == 8);
    assert!(offset_of!(Slot<'static, 'static, Reserved>, len) == 10);
    assert!(offset_of!(Slot<'static, 'static, Reserved>, slot_idx) == 12);
    assert!(offset_of!(Slot<'static, 'static, Reserved>, generation) == 16);
    assert!(offset_of!(Slot<'static, 'static, Reserved>, pool_id) == 20);
    assert!(offset_of!(Slot<'static, 'static, Reserved>, pool_state) == 24);
};

// ── Transitions d'état — P-a.2.3-A (Reserved / Committed / Completed / Borrowed) ────
//
// Règle d'or : chaque transition = rebrand de type, aucune logique runtime. Le
// benchmark `cargo asm` (déféré à P-a.5.1) doit montrer ZÉRO bytes émis pour
// commit/abort/release — opération pure type-system.
//
// Bornes de scope P-a.2.3-A :
// - InFlight : aucune impl publique. Type exporté uniquement pour typer la table
//   de tracking côté backend (cohérence typestate), per plan L337-338.
// - submit<B: PacketBackend> sur Committed : déféré à P-a.2.3-C (dépend de
//   PacketBackend::Meta introduit par P-a.2.3-B).
// - impl Drop auto-release (blanket `impl<S: SlotState> Drop` + dispatch const
//   IS_KERNEL_OWNED, contourne E0366) + unsafe impl Send for Slot<Borrowed> : landed P-a.2.4.

impl<'p, 'b> Slot<'p, 'b, Reserved> {
    /// Constructeur interne sans check — `pub(crate)` consommé par la façade
    /// `PacketBufPool::acquire` / `acquire_bulk` (P-a.3.4).
    ///
    /// # Safety
    /// F9-D — Caller garantit :
    /// - `ptr` pointe dans la région backing du pool (invariant `slot_ptr(slot_idx < S)`) ;
    /// - `pool_state` vit pendant `'p` ;
    /// - `generation == pool_state.as_ref().current_generation(slot_idx)` au moment construction ;
    /// - `pool_id == pool_state.as_ref().pool_id()`.
    ///
    /// Absence de check runtime — c'est le path fresh-acquire (single source de vérité =
    /// `PoolFreeStack::try_acquire` / `bulk_acquire` qui ne peut rendre qu'un slot valide).
    /// L'équivalent `from_raw_checked` / `from_completion_checked` (P-a.2.3) fait la
    /// validation pour les paths où le caller pourrait rejouer un descripteur stale.
    #[inline(always)]
    pub(crate) unsafe fn from_reserved_unchecked(
        ptr: NonNull<u8>,
        cap: u16,
        slot_idx: u32,
        generation: u32,
        pool_id: u32,
        pool_state: NonNull<PoolFreeStack>,
    ) -> Self {
        // Pas de Release/Acquire ici : le caller fait la capture depuis `PoolFreeStack`
        // (Acquire via `current_generation` / `pool_id()`), HB chain amont.
        Slot {
            ptr,
            cap,
            len: 0,
            slot_idx,
            generation,
            pool_id,
            pool_state,
            _marker: PhantomData,
        }
    }

    /// API primaire safe : copy depuis `data` dans le slot, clamp à `cap`.
    /// Retourne la longueur effectivement écrite. Combiner avec `.commit(n as u16)`.
    #[inline(always)]
    pub fn write_from(&mut self, data: &[u8]) -> usize {
        let n = data.len().min(self.cap as usize);
        // SAFETY : F9-D — NonNull non-owning + ptr arithmetic. `ptr` valide
        // pendant `'pool` ; `n ≤ cap ≤ slot_size` backing (invariants §struct).
        unsafe {
            core::ptr::copy_nonoverlapping(data.as_ptr(), self.ptr.as_ptr(), n);
        }
        n
    }

    /// API safe streaming via `MaybeUninit` (serialize-in-place, frame builders).
    #[inline(always)]
    pub fn as_uninit_mut(&mut self) -> &mut [MaybeUninit<u8>] {
        // SAFETY : F9-D — `Slot<Reserved>` = ownership exclusif ; `MaybeUninit`
        // opaque (pas d'init requise). `ptr` valide pendant `'pool`, `cap`
        // borne la longueur.
        unsafe {
            core::slice::from_raw_parts_mut(
                self.ptr.as_ptr() as *mut MaybeUninit<u8>,
                self.cap as usize,
            )
        }
    }

    /// API RAW — `unsafe` car les bytes peuvent être non-initialisés. Usage
    /// exceptionnel uniquement (fill via DMA kernel / écriture raw par le caller).
    ///
    /// # Safety
    /// F9-D — caller DOIT écrire chaque byte avant lecture (UB sinon sur bytes
    /// non-initialisés). `&mut self` + typestate `Reserved` garantit l'exclusivité.
    #[inline(always)]
    pub unsafe fn as_mut_slice_raw(&mut self) -> &mut [u8] {
        // SAFETY : F9-D — propagée au caller via `unsafe fn` ; `ptr` valide
        // pendant `'pool`, `cap` borne la longueur. Exclusivité garantie par
        // `&mut self` + typestate Reserved (pas de vues concurrentes).
        unsafe { core::slice::from_raw_parts_mut(self.ptr.as_ptr(), self.cap as usize) }
    }

    /// Transition `Reserved → Committed`. Pure rebrand type-system, zéro code runtime.
    ///
    /// §172a.5 R2-I2 (2026-04-27 deferred-fix REJECT) — pattern canonical
    /// `ManuallyDrop::new(self)` + field-destructure préservé. Reviewer suggérait
    /// `ManuallyDrop::into_inner()`, mais `into_inner` retourne le `T` interne et
    /// laisse Drop s'exécuter sur `T` en sortie de scope — l'OPPOSÉ de notre
    /// intent (transition typestate suppression Drop pour rebrand). Le pattern
    /// actuel : (i) `ManuallyDrop::new(self)` supprime Drop, (ii) `md.field`
    /// destructure les champs Copy (`ptr`, `cap`, `slot_idx`, `generation`,
    /// `pool_id`, `pool_state` tous `Copy`), (iii) reconstruit avec nouveau
    /// PhantomData<Committed>. `into_inner()` réintroduirait le Drop release
    /// path (return_slot) AVANT que le caller utilise le `Committed` — UAF
    /// silencieux.
    #[inline(always)]
    pub fn commit(self, len: u16) -> Slot<'p, 'b, Committed> {
        debug_assert!(len <= self.cap, "commit : len > cap — contrat violé");
        let md = ManuallyDrop::new(self);
        Slot {
            ptr: md.ptr,
            cap: md.cap,
            len,
            slot_idx: md.slot_idx,
            generation: md.generation,
            pool_id: md.pool_id,
            pool_state: md.pool_state,
            _marker: PhantomData,
        }
    }

    /// Abandonne le slot sans `commit` — `Drop` auto-release (impl P-a.2.4) libère au pool.
    #[inline(always)]
    pub fn abort(self) {
        drop(self);
    }

    /// Capacité brute allouée au slot (taille slot backing, ≥ `len` post-commit).
    #[inline(always)]
    pub const fn capacity(&self) -> u16 {
        self.cap
    }

    /// Index slot dans `PacketPoolRegion.slots[]` (P-a.3.3).
    #[inline(always)]
    pub const fn slot_idx(&self) -> u32 {
        self.slot_idx
    }

    /// ID du pool owner (defense-in-depth cross-pool).
    #[inline(always)]
    pub const fn pool_id(&self) -> u32 {
        self.pool_id
    }

    /// Generation capturée à l'acquire — accessor `pub(crate)` pour la façade
    /// `pool_facade::release_bulk` qui doit fournir `(slot_idx, generation)` au
    /// CAS packed `bulk_release` (§172a.5.1). Pas exposé `pub` pour préserver
    /// l'opacité du field privé.
    #[inline(always)]
    pub(crate) const fn generation(&self) -> u32 {
        self.generation
    }

    /// Accessor bench-only — expose la generation pour construire un
    /// `RecvPacket` synthétique (§172a.5.7). Mirror-free per
    /// tests du code de production : bench-side simule un kernel loan
    /// (`mem::forget` du Slot<Reserved>), puis reconstruit via
    /// `pool.borrow_from_raw(&rp)` qui re-valide cette generation.
    /// `#[doc(hidden)]` + feature `test-mock` : surface bench/test only.
    #[cfg(any(test, feature = "test-mock"))]
    #[doc(hidden)]
    #[inline(always)]
    pub const fn bench_generation(&self) -> u32 {
        self.generation
    }
}

impl<'p, 'b> Slot<'p, 'b, Committed> {
    /// Vue lecture sur les `len` bytes valides. Les bytes au-delà (jusqu'à `cap`) sont
    /// initialisés mais hors payload — non exposés par cette vue.
    #[inline(always)]
    pub fn as_slice(&self) -> &[u8] {
        // SAFETY : F9-D — `ptr` valide pendant `'pool`, `len ≤ cap` (invariant
        // debug-checked à `commit`), bytes initialisés via `write_from` /
        // `as_uninit_mut` / contrat `as_mut_slice_raw` (typestate Committed
        // interdit d'observer un `Reserved` non-écrit).
        unsafe { core::slice::from_raw_parts(self.ptr.as_ptr(), self.len as usize) }
    }

    /// Soumet au backend. Consume `self` — `InFlight` jamais user-visible.
    ///
    /// ## Contrat backend strict
    ///
    /// - `Ok(())` → ownership du **slot** transféré au kernel. User ne touche plus au slot.
    ///   `ManuallyDrop::new(self)` consomme `self` sans exécuter le `Drop` auto-release
    ///   (impl ajouté en P-a.2.4) — empêche le release user après que le kernel possède
    ///   le DMA buffer (UAF ZCRX). Sémantique identique à `mem::forget` mais `ManuallyDrop`
    ///   est l'idiome recommandé dès lors que `Self: Drop`.
    /// - `Err(e)` → ownership du **slot** inchangé — le user récupère `self` pour retry
    ///   ou `Drop` auto-release. Le `meta` a été consommé par l'appel échoué ; pour un retry,
    ///   le caller doit en reconstruire un (soit parce qu'il porte une ref borrow-scoped, soit
    ///   parce qu'il a été moved into l'appel par la convention owned-parameter).
    ///
    /// `B::Meta` est associated type per-backend : UDP `{from, to, segment_size, ecn}`,
    /// TCP `{conn_id}`, XDP `()`. Monomorphisé par impl — zéro dispatch runtime, zéro alloc.
    #[inline(always)]
    pub fn submit<B: PacketBackend>(
        self,
        backend: &mut B,
        meta: B::Meta,
    ) -> Result<(), (Self, io::Error)> {
        match backend.submit_slot(self.slot_idx, self.generation, self.len, meta) {
            Ok(()) => {
                // Kernel DMA : interdit au Drop auto-release (impl P-a.2.4) de toucher au slot.
                // ManuallyDrop = forget sémantique idiomatique dès lors que Self: Drop.
                let _ = ManuallyDrop::new(self);
                Ok(())
            }
            Err(e) => Err((self, e)), // ownership du slot inchangé ; meta consommé.
        }
    }

    /// Libère sans soumettre — identique à `Drop`. Consume `self`.
    #[inline(always)]
    pub fn release(self) {
        drop(self);
    }

    /// Longueur valide du payload (fixée à `commit`).
    #[inline(always)]
    pub const fn len(&self) -> u16 {
        self.len
    }

    /// `true` si le payload est vide (longueur nulle).
    #[inline(always)]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Index slot dans `PacketPoolRegion.slots[]` (P-a.3.3).
    #[inline(always)]
    pub const fn slot_idx(&self) -> u32 {
        self.slot_idx
    }

    /// ID du pool owner (defense-in-depth cross-pool).
    #[inline(always)]
    pub const fn pool_id(&self) -> u32 {
        self.pool_id
    }

    /// Generation capturée à `commit` — accessor `pub(crate)` pour
    /// `UringUdpBound::submit_tx` Wave E (extraction `(slot_idx, generation,
    /// len)` depuis `TxPacket<'p,'b>.payload: Slot<Committed>` pour le
    /// `TypestateTrack`). Parité avec `Slot<Reserved>::generation()`.
    #[inline(always)]
    pub(crate) const fn generation(&self) -> u32 {
        self.generation
    }

    /// Accessor bench-only — expose la generation pour construire un
    /// `RecvPacket` synthétique post-commit (§172a.5.7). Parité avec
    /// `Slot<Reserved>::bench_generation`. `#[doc(hidden)]` + feature
    /// `test-mock` : surface bench/test only.
    #[cfg(any(test, feature = "test-mock"))]
    #[doc(hidden)]
    #[inline(always)]
    pub const fn bench_generation(&self) -> u32 {
        self.generation
    }
}

// InFlight : pas d'impl publique. Type exporté uniquement pour typer la table de
// tracking backend (cohérence typestate) — per plan L337-338.

impl<'p, 'b> Slot<'p, 'b, Completed> {
    /// Vue lecture sur les `len` bytes valides (payload confirmé par le kernel).
    #[inline(always)]
    pub fn as_slice(&self) -> &[u8] {
        // SAFETY : F9-D — `ptr` valide pendant `'pool`, `len ≤ cap`, bytes
        // écrits par kernel (completion) via backend→`from_completion_checked`.
        unsafe { core::slice::from_raw_parts(self.ptr.as_ptr(), self.len as usize) }
    }

    /// Libère au pool — identique à `Drop`. Consume `self`.
    #[inline(always)]
    pub fn release(self) {
        drop(self);
    }

    /// Longueur valide du payload (fixée par le kernel à la completion).
    #[inline(always)]
    pub const fn len(&self) -> u16 {
        self.len
    }

    /// `true` si le payload est vide (longueur nulle).
    #[inline(always)]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Index slot dans `PacketPoolRegion.slots[]` (P-a.3.3).
    #[inline(always)]
    pub const fn slot_idx(&self) -> u32 {
        self.slot_idx
    }

    /// ID du pool owner (defense-in-depth cross-pool).
    #[inline(always)]
    pub const fn pool_id(&self) -> u32 {
        self.pool_id
    }

    /// Constructeur `pub(crate)` avec validation generation intégrée — utilisé par
    /// les backends (`UringUdp::drain_completions` en P-a.2.3-C).
    ///
    /// - `expected_gen` match la valeur courante stockée → `Some(Slot<Completed>)`.
    /// - Mismatch → `None` (orphan : caller incrémente `stats.orphans`).
    ///
    /// Signature `pub(crate)` + absence d'alternative sans check rendent
    /// `validate_generation` impossible à oublier par un implémenteur backend.
    /// `pool_id` lu depuis `pool_state` — single source of truth, pas d'argument.
    #[inline(always)]
    pub(crate) fn from_completion_checked(
        pool_state: NonNull<PoolFreeStack>,
        slot_idx: u32,
        expected_gen: u32,
        ptr: NonNull<u8>,
        cap: u16,
        len: u16,
    ) -> Option<Self> {
        // SAFETY : F9-D — `pool_state` valide pendant `'pool` (invariant
        // caller : backend tient la ref pendant toute la vie du Slot).
        // `as_ref()` produit `&PoolFreeStack` ; `validate_generation` +
        // `pool_id` lisent atomiques / champs immuables post-init — pas de race.
        let (valid, pool_id) = unsafe {
            let pool = pool_state.as_ref();
            (
                pool.validate_generation(slot_idx, expected_gen),
                pool.pool_id(),
            )
        };
        if !valid {
            return None;
        }
        Some(Slot {
            ptr,
            cap,
            len,
            slot_idx,
            generation: expected_gen,
            pool_id,
            pool_state,
            _marker: PhantomData,
        })
    }
}

impl<'p, 'b> Slot<'p, 'b, Borrowed> {
    /// Vue lecture sur les `len` bytes valides (payload reçu, prêté au handler).
    #[inline(always)]
    pub fn as_slice(&self) -> &[u8] {
        // SAFETY : F9-D — `ptr` valide pendant `'pool`, `len ≤ cap`, bytes
        // écrits par kernel (recv path) via `PacketBufPool::borrow_from_raw`.
        unsafe { core::slice::from_raw_parts(self.ptr.as_ptr(), self.len as usize) }
    }

    /// Vue mutable sur les `len` bytes valides — exclusivité garantie par typestate.
    ///
    /// `Slot<Borrowed>` est single-owner (typestate exclusif post-`borrow_from_raw`,
    /// aucun sibling SharedRead émis tant que le slot reste Borrowed). Le caller
    /// peut donc muter le payload (ex. `quiche::Connection::recv` réécrit l'entête
    /// post-decrypt). Le mut s'arrête au Drop du slot — pas d'aliasing avec un
    /// futur `borrow_from_raw` car la generation est bumpée à Drop.
    #[inline(always)]
    pub fn as_mut_slice(&mut self) -> &mut [u8] {
        // SAFETY : F9-C — UnsafeCell single-writer ; `Slot<Borrowed>` est typestate
        // exclusif (pas de Clone, pas de share_into-public), `&mut self` borne le
        // lifetime du retour à la durée de vie du borrow exclusif. F9-D — `ptr`
        // valide pendant `'pool`, `len ≤ cap` (capture pool-side à la reception).
        unsafe { core::slice::from_raw_parts_mut(self.ptr.as_ptr(), self.len as usize) }
    }

    /// Libère au pool — identique à `Drop`. Consume `self`.
    #[inline(always)]
    pub fn release(self) {
        drop(self);
    }

    /// Longueur valide du payload (fixée par le kernel à la réception).
    #[inline(always)]
    pub const fn len(&self) -> u16 {
        self.len
    }

    /// `true` si le payload reçu est vide (longueur nulle).
    #[inline(always)]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Index slot dans `PacketPoolRegion.slots[]` (P-a.3.3).
    #[inline(always)]
    pub const fn slot_idx(&self) -> u32 {
        self.slot_idx
    }

    /// ID du pool owner (defense-in-depth cross-pool).
    #[inline(always)]
    pub const fn pool_id(&self) -> u32 {
        self.pool_id
    }

    /// Reconstruit depuis un descripteur `RecvPacket` raw — utilisé par
    /// `PacketBufPool::borrow_from_raw` (P-a.3.4). Retourne `None` si generation
    /// stale (orphan post-cycle acquire/return/acquire).
    /// `pool_id` lu depuis `pool_state` — single source of truth.
    #[inline(always)]
    pub(crate) fn from_raw_checked(
        pool_state: NonNull<PoolFreeStack>,
        slot_idx: u32,
        expected_gen: u32,
        ptr: NonNull<u8>,
        cap: u16,
        len: u16,
    ) -> Option<Self> {
        // SAFETY : F9-D — mêmes invariants que `from_completion_checked`.
        // Valide pendant `'pool`, lecture atomique sûre (interior mutability
        // via AtomicU32).
        let (valid, pool_id) = unsafe {
            let pool = pool_state.as_ref();
            (
                pool.validate_generation(slot_idx, expected_gen),
                pool.pool_id(),
            )
        };
        if !valid {
            return None;
        }
        Some(Slot {
            ptr,
            cap,
            len,
            slot_idx,
            generation: expected_gen,
            pool_id,
            pool_state,
            _marker: PhantomData,
        })
    }

    /// Partage le slot RX prêté en `N` siblings `Slot<SharedRead>` via Design C
    /// bulk atomic init (§172a.5.2). Consomme `self` exclusif → émet N readers
    /// simultanés sharing `(slot_idx, pool_state, generation)`.
    ///
    /// ## Sealed `pub(crate)` (§2.6 Q3)
    ///
    /// Visibilité crate-locale : seul l'upper-layer transport (`UdpHandler::handle_gro_recv`,
    /// futurs HTTP broker / MQTT fanout) peut invoquer le fanout. Aucun `pub fn`
    /// externe ne retourne `Slot<_, _, SharedRead>` (§2.6 sealed). Construction
    /// privilégiée unique → CI grep audit rule guard.
    ///
    /// ## Const-asserted bounds (§4.3 typestate-enforce)
    ///
    /// `N > 0` ET `N <= MAX_READERS` (256, §172a.5.1 fix I5) bornés au
    /// monomorphization-level via inline `const { … }` block (MSRV 1.79). Tentative
    /// `share_into::<0>` ou `share_into::<300>` → erreur compile pinpoint au call-site
    /// pre-codegen, jamais runtime. Remplace l'`assert!` runtime de `init_active_readers`
    /// (toujours présent en defense-in-depth pour les call-sites internes non typestate).
    ///
    /// ## Move-consume (no Clone, §2.5 Design C)
    ///
    /// `let _ = ManuallyDrop::new(self)` consomme `Slot<Borrowed>` sans déclencher
    /// son Drop — le Drop legacy aurait appelé `return_slot`, libérant un slot que
    /// `share_into` est en train de partager (corruption refcount + free-list).
    /// `init_active_readers` fait Atomic CAS `(gen, 0) → (gen, N)` qui établit le
    /// state shared ; les N siblings construits ensuite voient `(gen, N)` sur leur
    /// premier `decrement_reader`. AcqRel weakest-correct (§4.4) : Release publie le
    /// bulk init pour les N futurs `decrement_reader` Acquire-loads. `ManuallyDrop`
    /// est l'idiome projet (cf. submit Ok-path L435 + doc L416-417), `mem::forget`
    /// est déprécié.
    ///
    /// ## Layout siblings (§4.4 zero alloc)
    ///
    /// `[Slot<SharedRead>; N]` array stack-allocated — chaque sibling 32 B (compile-asserted),
    /// total = 32×N B sur la stack du caller (≤ 8 KB pour N=256, dans budget §0.2).
    /// `core::array::from_fn` borne-checked compile-time, pas d'unwind path.
    /// Pas de Vec / Box / Arc → strict §4.1 stack-first.
    #[must_use = "Slot<SharedRead>; N siblings doivent être tous Drop pour relâcher le slot ; ignorer = leak slot et leak refcount"]
    #[inline(always)]
    pub(crate) fn share_into<const N: usize>(self) -> [Slot<'p, 'b, SharedRead>; N] {
        // §4.3 — borne compile-time via inline const block. MSRV 1.79+, le fail
        // est rapporté pinpoint au call-site pre-codegen (post-monomorphisation).
        // Assert sur N > 0 ET N <= MAX_READERS — typestate-enforce de la borne
        // runtime de `init_active_readers` (§172a.5.1 fix I5).
        //
        // §172a.5.2 fix C#9 — couverture régression cas d'erreur
        // (`share_into::<0>`, `share_into::<257>`) : pas de trybuild compile-fail
        // dédié car le pub(crate) seal empêche un appel externe (audit
        // `slot_borrowed_share_into_private.rs` valide le seal). Les call-sites
        // internes sont audités exhaustivement au build : régression future =
        // const-block fail pinpointé pre-codegen, auto-documenté. Pattern stable
        // Rust 1.79+ ; aucune machinerie additionnelle requise.
        const {
            assert!(
                N > 0,
                "share_into::<N> : N == 0 interdit (utiliser .release() / .submit())"
            )
        };
        const {
            assert!(
                N <= MAX_READERS as usize,
                "share_into::<N> : N > MAX_READERS (256) — refcount packed u32 saturate"
            )
        };
        // Capture des champs avant `ManuallyDrop::new(self)` ; self.ptr est NonNull, copy.
        let ptr = self.ptr;
        let cap = self.cap;
        let len = self.len;
        let slot_idx = self.slot_idx;
        let generation = self.generation;
        let pool_id = self.pool_id;
        let pool_state = self.pool_state;
        // SAFETY : F9-D — `pool_state` valide pendant `'p` (invariant constructeur).
        // CAS `(gen, 0) → (gen, N as u32)` AcqRel : Release publie le bulk init aux
        // N futurs decrement_reader Acquire ; panic interne sur stale gen / rc != 0
        // (caller-contract violation impossible ici car `Slot<Borrowed>` est exclusif
        // par typestate, rc == 0 garanti).
        unsafe {
            pool_state
                .as_ref()
                .init_active_readers(slot_idx, generation, N as u32);
        }
        // §172a.5.2 plan §6 #6 — `ManuallyDrop::new(self)` empêche le Drop
        // legacy de `Slot<Borrowed>` de s'exécuter ; sans cet appel, le Drop
        // blanket appellerait `return_slot(idx, gen)` corrompant le shared
        // state qu'on vient d'établir (rc == N, gen non-bumpé). `ManuallyDrop`
        // est l'idiome canonique projet (cf. slot.rs `submit` Ok-path L435 +
        // doc L416-417) — `mem::forget` est déprécié en faveur de
        // `ManuallyDrop` pour cohérence + meilleur UX rust-analyzer (le Drop
        // est explicitement supprimé via le wrapper, pas implicitement via une
        // fonction libre). Aucune fuite de ressource : le slot reste tracked
        // via les N siblings (last-drop libère). §172a.5.2 fix C#3.
        let _ = ManuallyDrop::new(self);
        // Construct N siblings — `core::array::from_fn` est zero-cost stack-built.
        // Chaque sibling capture (slot_idx, pool_state, generation, …) ; les Drop
        // séparés CAS-decrement chacun, et le last-drop libère via return_slot.
        // §4.4 zero alloc : `[Slot<SharedRead>; N]` 32×N B stack array.
        core::array::from_fn(|_| Slot {
            ptr,
            cap,
            len,
            slot_idx,
            generation,
            pool_id,
            pool_state,
            _marker: PhantomData,
        })
    }

    /// Cycle complet `share_into::<N> → drop array` — helper bench-only
    /// (`bench_shared_read`). Consume `self: Slot<Borrowed>`, émet N siblings,
    /// les drop immédiatement (last-drop release Treiber). Retourne `slot_idx`
    /// pour vérification post-cycle. Audit `audit-shared-read-seal.sh`
    /// Pattern 1 clean : la signature retourne `u32`, pas
    /// `Slot<_,_,SharedRead>` — le seal `pub(crate) share_into` reste l'unique
    /// constructeur SharedRead crate-externally.
    ///
    /// ## §172a.5.7 fix IMP-6 — exception controlled
    ///
    /// Cette fonction est l'UNIQUE wrapper crate-internal autorisé qui
    /// consomme `share_into` indirectement et retourne via une signature non-
    /// `Slot<_,_,SharedRead>`. La triple discipline qui maintient la sécurité
    /// du seal :
    /// 1. `#[cfg(any(test, feature = "test-mock"))]` — pas dans les builds
    ///    production. `cargo build --release` strip cette fonction.
    /// 2. `#[doc(hidden)]` — invisible dans la doc publique ; les consumers
    ///    externes ne sauraient pas qu'elle existe sans grep le source.
    /// 3. Signature retourne `u32` (slot_idx) pas un sibling — l'array
    ///    `[Slot<SharedRead>; N]` est consumed-and-dropped inline ; aucun
    ///    `Slot<SharedRead>` ne traverse la frontière de la fonction.
    ///
    /// Toute future addition d'un wrapper similaire (ex. test integration
    /// `pub fn` qui appelle `share_into` puis renvoie autre que Slot<_,_,SharedRead>)
    /// DOIT répliquer cette triple discipline. L'audit
    /// `scripts/audit-shared-read-seal.sh` documente la décision Pattern 3
    /// "doc-only enforcement" — review humaine obligatoire pour tout nouveau
    /// wrapper indirect.
    ///
    /// Le bench exerce directement le code de production et mesure
    /// le path production réel.
    #[cfg(any(test, feature = "test-mock"))]
    #[doc(hidden)]
    #[inline(always)]
    pub fn bench_share_drop_cycle<const N: usize>(self) -> u32 {
        let idx = self.slot_idx;
        // §172a.5.2 — share_into émet [Slot<SharedRead>; N] stack-array ;
        // le drop implicite à fin de scope CAS-decrement N→0 puis return_slot.
        let siblings = self.share_into::<N>();
        // Drop explicite — measure inclusive de tous les decrement_reader CAS.
        drop(siblings);
        idx
    }
}

// ── §172a.5.2 — `Slot<SharedRead>` impl block ─────────────────────────────
//
// Read-only access aux bytes du slot partagé. Aucun `commit`, `submit`, `release`
// public — la libération passe uniquement via Drop dispatch (§Drop blanket
// `NEEDS_REFCOUNT_DECREMENT` branch). Pas de `Clone` impl (§2.5 Design C only) :
// trybuild `slot_shared_not_clone_externally.rs` enforce ; share_into::<N> est
// l'unique voie d'émission multi-reader.

impl<'p, 'b> Slot<'p, 'b, SharedRead> {
    /// Vue lecture sur les `len` bytes valides du payload partagé.
    ///
    /// Les N siblings observent les mêmes bytes (slot pool partagé) ; le payload
    /// a été établi par `borrow_from_raw` côté caller pre-`share_into`. Lifetime
    /// borrow `&self` borne la vue à la vie du sibling — pas de sortie cross-Drop.
    #[inline(always)]
    pub fn as_slice(&self) -> &[u8] {
        // SAFETY : F9-D — `ptr` valide pendant `'pool` (invariant constructeur),
        // `len ≤ cap` (établi pre-`share_into` par `from_raw_checked`), bytes
        // initialisés (kernel write path). Multi-reader OK : tous les siblings
        // ont une vue read-only ; la sémantique &T cohabitable cross-thread
        // (Sync) est désactivée (§2.6 NO Sync) — chaque sibling vit sur son
        // thread après share_into, accède via &self local.
        unsafe { core::slice::from_raw_parts(self.ptr.as_ptr(), self.len as usize) }
    }

    /// Vue lecture sur la sous-tranche `[offset .. offset + len]` ; `None` si OOB.
    ///
    /// Borne `offset + len ≤ self.len` checked via `checked_add(len)` :
    ///   - `offset + len > u16::MAX` (overflow `checked_add`) → `None`.
    ///   - `offset + len > self.len` → `None`.
    ///   - `offset + len ≤ self.len` (u16 saturate à exactement `u16::MAX`,
    ///     jamais dépassé puisque `self.len` est u16) → `Some(&[u8; len])`.
    ///
    /// Pattern utilisé par GRO splitter (§174.8) qui distribue des sub-slices
    /// d'un MTU agrégé aux N consumers : chaque sibling observe sa sous-tranche,
    /// le slot pool reste partagé.
    #[inline(always)]
    pub fn sub_slice(&self, offset: u16, len: u16) -> Option<&[u8]> {
        let end = offset.checked_add(len)?;
        if end > self.len {
            return None;
        }
        // SAFETY : F9-D — `ptr` + `offset` ≤ `self.len` ≤ `cap` (invariant établi
        // pre-share_into) ; bornes vérifiées ci-dessus. `as_ptr().add(offset)`
        // produit un ptr valide, `from_raw_parts` borne `len` bytes valides.
        unsafe {
            Some(core::slice::from_raw_parts(
                self.ptr.as_ptr().add(offset as usize),
                len as usize,
            ))
        }
    }

    /// Longueur du payload (fixe pour tous les siblings — partage le `len` du
    /// `Slot<Borrowed>` source). Read-only, pas de mutation.
    #[inline(always)]
    pub const fn len(&self) -> u16 {
        self.len
    }

    /// `true` si le payload partagé est vide (longueur nulle).
    #[inline(always)]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Index slot dans `PacketPoolRegion.slots[]` (P-a.3.3).
    #[inline(always)]
    pub const fn slot_idx(&self) -> u32 {
        self.slot_idx
    }

    /// ID du pool owner (defense-in-depth cross-pool).
    #[inline(always)]
    pub const fn pool_id(&self) -> u32 {
        self.pool_id
    }
}

// ── Thread safety — P-a.2.4 ─────────────────────────────────────────────────
//
// Seul `Slot<Borrowed>` traverse une frontière de thread — cas d'usage : le shard
// thread reçoit un paquet RX, crée `Slot<'_, '_, Borrowed>` via `from_raw_checked`,
// puis passe le slot à un worker async (STEP181). `Reserved`/`Committed`/`Completed`
// restent `!Send` par défaut (`NonNull<_>: !Send`) — le design force le submit kernel
// AVANT tout transfert cross-thread, écartant tout UAF ZCRX côté user.

/// Slot<Borrowed> peut traverser une frontière de thread.
///
/// # Safety
/// - (1) F9-D — `ptr` pointe dans la région backing du pool, qui est partagée
///   cross-thread en production (mmap MAP_SHARED / UMEM en §174b). Lecture depuis un
///   autre thread est safe tant que `'pool` vit et que la backing region ne migre pas.
/// - (2) `pool_state` : `PoolFreeStack` auto-dérive `Sync` (tous champs sont
///   `AtomicU32` / `AtomicU64` / arrays `u8`), donc `&PoolFreeStack` cross-thread
///   est safe.
/// - (3) `generation` : capturé à l'acquisition ; la validation ABA se refait au
///   prochain access via `from_*_checked` si nécessaire — pas de race pendant le
///   transport du slot lui-même (valeur immuable entre deux rebrands).
/// - (4) INVARIANT CALLER (P-a.3.4 façade) : chaque `RecvPacket` descripteur
///   DOIT être consommé au plus une fois — le caller route chaque rp vers
///   exactement un handler (convention single-owner, analogue au legacy
///   `PacketBufLease`). `borrow_from_raw` NE consulte PAS le Treiber stack et ne
///   peut pas détecter une duplication — dupliquer un `RecvPacket` produirait
///   deux `Slot<Borrowed>` aliasés dont les Drop concurrents corrompraient la
///   chaîne Treiber (double `generation` bump + double push pas atomique entre
///   eux). Protection runtime : `pool_id` mismatch check + `generation` stale
///   check via `from_raw_checked` ; `(rp.slot_idx as usize) >= S → None`
///   défense-en-profondeur contre OOB (voir 172a.1.7b — `debug_assert` en mode
///   release seulement via `from_raw_checked`, bounds check façade final).
unsafe impl<'p, 'b> Send for Slot<'p, 'b, Borrowed> {}

/// Slot<SharedRead> peut traverser une frontière de thread.
///
/// # Safety
/// - (1) F9-D — miroir du proof `Slot<Borrowed>` ci-dessus (L811-833) : `ptr`
///   pointe dans la région backing partagée cross-thread (mmap MAP_SHARED / UMEM
///   §174b) ; lecture `&[u8]` depuis un autre thread est safe tant que `'pool` vit.
/// - (2) `pool_state` (NonNull non-owning, F9-D) : `PoolFreeStack: Sync` (auto-derive),
///   donc `&PoolFreeStack` cross-thread est safe pour le Drop dispatch CAS
///   `decrement_reader` / `return_slot`.
/// - (3) `generation` : capturée à `share_into` ; immuable pendant la vie du sibling.
/// - (4) USE-CASE §172a.5.2 : un sibling `Slot<SharedRead>` issu de `share_into::<N>`
///   peut être expédié sur un thread distinct (handler async / GRO splitter consumer
///   §174.8) et y être Drop. Chaque sibling effectue son propre `decrement_reader`
///   CAS atomique → cross-thread Drop concurrent safe (loom-vérifié, voir
///   `loom_slot_shared_drop.rs`). Le last-drop libère via Treiber (race-safe par
///   construction du CAS retry).
/// - (5) NO Sync (§2.6 plan §172a.5.2) — `&Slot<SharedRead>` ne traverse PAS de
///   frontière de thread. Multi-threads peuvent Drop différents siblings, mais
///   ne partagent JAMAIS un même sibling via `&` ; le partage de bytes se fait
///   via `as_slice()` localement, le slice retourné a le lifetime du `&self`
///   local au thread propriétaire du sibling. Empêche par construction tout
///   patron `Arc<Slot<SharedRead>>` qui lèverait des invariants Drop CAS.
unsafe impl<'p, 'b> Send for Slot<'p, 'b, SharedRead> {}

// Reserved/Committed/Completed restent `!Send` par défaut (`NonNull<_>: !Send`).
// Force par le type-system : `submit()` consume + transfert kernel avant toute
// mobilité cross-thread. Empêche les scénarios UAF ZCRX où le slot serait relâché
// côté user pendant que le kernel possède encore le DMA buffer.

// ── Auto-release sur drop : zéro fuite — P-a.2.4 ────────────────────────────
//
// `Drop` pour `Slot<'p, 'b, S: SlotState>` : le dispatch par état passe par le
// const associé `SlotState::IS_KERNEL_OWNED` pour contourner la règle E0366 «
// Drop impls cannot be specialized ». Rust interdit les impls Drop partiels (un
// Drop par `S` concret) ; l'équivalent correct est un blanket impl + dispatch
// compile-time via `const` (zero-cost — la branche est const-foldée à la
// monomorphisation, aucune vtable ni test runtime).
//
// - États user-owned (Reserved / Committed / Completed / Borrowed) :
//   `IS_KERNEL_OWNED == false` → appel de `pool_state.as_ref().return_slot(slot_idx,
//   generation)`. Effets : (i) `slot_state[slot_idx]` packed CAS bumpe la generation
//   (§172a.5.1) — invalide tout slot résiduel éventuel via `validate_generation` Acquire ;
//   (ii) index pushé sur le Treiber free-stack (CAS AcqRel) — ABA-safe via counter tagué.
// - État kernel-owned (InFlight) : `IS_KERNEL_OWNED == true` → aucun appel. Le
//   type n'est jamais construit user-side post-submit (consume + ManuallyDrop Ok
//   path). Si un backend drop accidentellement un `Slot<InFlight>` transitoire,
//   le kernel conserve l'ownership jusqu'à la completion — aucun release user.
//
// ## §172a.5.1 watchdog A'' dans Drop
//
// `return_slot` retourne `Result<(), PoolError>`. Drop ne peut pas propager l'erreur ;
// si la generation a saturé (`u32::MAX`), `return_slot` retourne
// `Err(GenerationExhausted)` SANS muter le pool — le slot est définitivement leakē.
// Acceptable : 1 slot leakē sur 256 ≈ 0.4 % capacité, après ~63 jours de saturation
// (200K pps × 256 slots). Le shard tick path (qui retourne `Slot<Completed>` via
// drain_completions et propage `Result<Slot<…>>`) détecte le watchdog avant le Drop
// et orchestre clean shutdown structuré. Drop = fallback safe-net post-shutdown.
//
// ## §172a.5.2 dispatch trois branches (const-folded fiable en release)
//
// Trois chemins exclusifs sélectionnés par les const associés `IS_KERNEL_OWNED`
// et `NEEDS_REFCOUNT_DECREMENT` (mutuellement exclusifs par construction des impls
// L106-131 ; vérifié compile-time par §172a.5.2 fix I7 const block) :
// 1. `NEEDS_REFCOUNT_DECREMENT == true` (`SharedRead` uniquement) :
//    `decrement_reader(idx, gen)` CAS-loop. `true` = last-drop ⇒ `return_slot`
//    libère via Treiber ; `false` = autres siblings vivants OU ABA stale gen
//    silent no-op (§172a.5.1 ABA path interne).
// 2. `IS_KERNEL_OWNED == true` (`InFlight` uniquement) : no-op total. Le kernel
//    détient le DMA buffer post-submit ; aucun release user.
// 3. Default (`Reserved`/`Committed`/`Completed`/`Borrowed`) : `return_slot`
//    inconditionnel — single-owner release.
//
// L'`if`/`else if` sur des consts associés est const-folded par LLVM en release
// (fiable empiriquement ; non garanti par le langage stable pour les branches
// generic-const tant que `if const` ne stabilise pas). Chaque monomorphisation
// optimisée `Slot<'_,'_,SharedRead>::drop` ne retient que la branche
// `decrement_reader` ; `Slot<'_,'_,InFlight>::drop` est un body vide ; les 4
// autres ne contiennent que `return_slot`. Zéro overhead observable, zéro vtable.
// Si une régression LLVM faisait surface, le mutual-exclusivity I7 const block
// catcherait pre-codegen toute incohérence des const associés.
impl<'p, 'b, S: SlotState> Drop for Slot<'p, 'b, S> {
    #[inline(always)]
    fn drop(&mut self) {
        // §172a.5.2 — branche refcount decrement-prioritaire. Le compilateur
        // const-folde fiable en release ; non garanti par le langage stable pour
        // les branches generic-const. Seul `Slot<'_,'_,SharedRead>::drop`
        // matérialise ce body ; les autres états voient la branche éliminée par
        // l'optimiseur (LLVM dead-branch removal sur const propagé).
        if <S as SlotState>::NEEDS_REFCOUNT_DECREMENT {
            // SAFETY : F9-D — `pool_state` valide pendant `'pool` (invariant constructeur
            // §struct doc §SAFETY.2). `decrement_reader` et `return_slot` opèrent sur
            // `&self` (interior mutability atomique). ABA stale (gen drift) absorbé en
            // interne par `decrement_reader` (returns false silencieusement).
            unsafe {
                let pool = self.pool_state.as_ref();
                if pool.decrement_reader(self.slot_idx, self.generation) {
                    // Last-drop : caller doit libérer via Treiber. Watchdog A''
                    // wraparound silencieusement leak-comptabilisé (cf. branche legacy
                    // ci-dessous — même policy : observability cold path).
                    let release_result = pool.return_slot(self.slot_idx, self.generation);
                    if release_result.is_err() {
                        super::pool_freestack::record_watchdog_leak();
                    }
                }
            }
        } else if !<S as SlotState>::IS_KERNEL_OWNED {
            // Branche legacy single-owner — Reserved/Committed/Completed/Borrowed.
            // `if const` aurait été idéal (déféré, pas stable) ; cet `if` sur un const
            // associé est const-folded fiable en release par LLVM — la branche
            // `if !IS_KERNEL_OWNED` disparaît post-optimisation pour `InFlight` car
            // `InFlight::IS_KERNEL_OWNED = true` (const-folding non garanti par le
            // langage stable pour generic-const branches, mais empiriquement
            // robuste post-mono). Contourne E0366 sans vtable ni dispatch runtime.
            // SAFETY : F9-D — `pool_state` pointe vers un `PoolFreeStack` vivant
            // pendant `'pool` (invariant constructeur §struct doc §SAFETY.2).
            // `return_slot` opère sur `&self` (interior mutability atomique),
            // aucun aliasing exclusif requis.
            // §172a.5.1 — `Result` propagé : si `Err(GenerationExhausted)` (watchdog
            // A'' wraparound), on incrémente `WATCHDOG_LEAKED_SLOTS` (cold-path
            // observability §172a.5.1 fix C#4) avant de discarder l'erreur.
            // Drop = fallback safe-net post-shutdown ; le shard tick path détecte
            // normalement le watchdog avant Drop et orchestre clean shutdown.
            unsafe {
                let release_result = self
                    .pool_state
                    .as_ref()
                    .return_slot(self.slot_idx, self.generation);
                if release_result.is_err() {
                    super::pool_freestack::record_watchdog_leak();
                }
            }
        }
        // Branche 3 implicite : `IS_KERNEL_OWNED == true` (InFlight) → corps vide
        // total post-monomorphisation, aucune action.
    }
}

// Alias pour factoriser la signature des constructeurs `from_*_checked` (6 params)
// dans les anchors const ci-dessous — requis par clippy::type_complexity.
type FromCheckedFn<S> = fn(
    NonNull<PoolFreeStack>,
    u32,
    u32,
    NonNull<u8>,
    u16,
    u16,
) -> Option<Slot<'static, 'static, S>>;

// Ancrage des méthodes pub/pub(crate) jusqu'à leur consommation par P-a.2.3-C
// (submit / backends) et P-a.3.4 (PacketBufPool façade). Cast en fn pointer force
// la monomorphisation et maintient les items `live` sans `#[allow(dead_code)]` —
// pattern identique à `treiber.rs` / `ring.rs` / `pool_freestack.rs`.
const _: fn(&mut Slot<'static, 'static, Reserved>, &[u8]) -> usize =
    Slot::<'static, 'static, Reserved>::write_from;
const _: for<'a> fn(&'a mut Slot<'static, 'static, Reserved>) -> &'a mut [MaybeUninit<u8>] =
    Slot::<'static, 'static, Reserved>::as_uninit_mut;
const _: for<'a> unsafe fn(&'a mut Slot<'static, 'static, Reserved>) -> &'a mut [u8] =
    Slot::<'static, 'static, Reserved>::as_mut_slice_raw;
const _: fn(Slot<'static, 'static, Reserved>, u16) -> Slot<'static, 'static, Committed> =
    Slot::<'static, 'static, Reserved>::commit;
const _: fn(Slot<'static, 'static, Reserved>) = Slot::<'static, 'static, Reserved>::abort;
const _: fn(&Slot<'static, 'static, Reserved>) -> u16 =
    Slot::<'static, 'static, Reserved>::capacity;
const _: fn(&Slot<'static, 'static, Reserved>) -> u32 =
    Slot::<'static, 'static, Reserved>::slot_idx;
const _: fn(&Slot<'static, 'static, Reserved>) -> u32 = Slot::<'static, 'static, Reserved>::pool_id;
// Anchor pub(crate) `generation()` — façade `pool_facade::release_bulk` consume
// (§172a.5.1 packed CAS). R2-IMP2 anchor pour parité avec slot_idx/pool_id.
const _: fn(&Slot<'static, 'static, Reserved>) -> u32 =
    Slot::<'static, 'static, Reserved>::generation;
// Helper pub(crate) pour la façade P-a.3.4 — pattern `from_checked`/`from_unchecked` parity.
// Type alias (§4.3) — satisfait `clippy::type_complexity` en factorisant la signature 6-args.
type FromReservedUncheckedFn = unsafe fn(
    NonNull<u8>,
    u16,
    u32,
    u32,
    u32,
    NonNull<PoolFreeStack>,
) -> Slot<'static, 'static, Reserved>;
const _: FromReservedUncheckedFn = Slot::<'static, 'static, Reserved>::from_reserved_unchecked;

const _: for<'a> fn(&'a Slot<'static, 'static, Committed>) -> &'a [u8] =
    Slot::<'static, 'static, Committed>::as_slice;
const _: fn(Slot<'static, 'static, Committed>) = Slot::<'static, 'static, Committed>::release;
const _: fn(&Slot<'static, 'static, Committed>) -> u16 = Slot::<'static, 'static, Committed>::len;
const _: fn(&Slot<'static, 'static, Committed>) -> bool =
    Slot::<'static, 'static, Committed>::is_empty;
const _: fn(&Slot<'static, 'static, Committed>) -> u32 =
    Slot::<'static, 'static, Committed>::slot_idx;
const _: fn(&Slot<'static, 'static, Committed>) -> u32 =
    Slot::<'static, 'static, Committed>::pool_id;
// Anchor pub(crate) `generation()` — `UringUdpBound::submit_tx` Wave E consume
// (§172a.5.7 TypestateTrack). R2-IMP2 anchor pour parité avec slot_idx/pool_id.
const _: fn(&Slot<'static, 'static, Committed>) -> u32 =
    Slot::<'static, 'static, Committed>::generation;

const _: for<'a> fn(&'a Slot<'static, 'static, Completed>) -> &'a [u8] =
    Slot::<'static, 'static, Completed>::as_slice;
const _: fn(Slot<'static, 'static, Completed>) = Slot::<'static, 'static, Completed>::release;
const _: fn(&Slot<'static, 'static, Completed>) -> u16 = Slot::<'static, 'static, Completed>::len;
const _: fn(&Slot<'static, 'static, Completed>) -> bool =
    Slot::<'static, 'static, Completed>::is_empty;
const _: fn(&Slot<'static, 'static, Completed>) -> u32 =
    Slot::<'static, 'static, Completed>::slot_idx;
const _: fn(&Slot<'static, 'static, Completed>) -> u32 =
    Slot::<'static, 'static, Completed>::pool_id;
const _: FromCheckedFn<Completed> = Slot::<'static, 'static, Completed>::from_completion_checked;

const _: for<'a> fn(&'a Slot<'static, 'static, Borrowed>) -> &'a [u8] =
    Slot::<'static, 'static, Borrowed>::as_slice;
const _: for<'a> fn(&'a mut Slot<'static, 'static, Borrowed>) -> &'a mut [u8] =
    Slot::<'static, 'static, Borrowed>::as_mut_slice;
const _: fn(Slot<'static, 'static, Borrowed>) = Slot::<'static, 'static, Borrowed>::release;
const _: fn(&Slot<'static, 'static, Borrowed>) -> u16 = Slot::<'static, 'static, Borrowed>::len;
const _: fn(&Slot<'static, 'static, Borrowed>) -> bool =
    Slot::<'static, 'static, Borrowed>::is_empty;
const _: fn(&Slot<'static, 'static, Borrowed>) -> u32 =
    Slot::<'static, 'static, Borrowed>::slot_idx;
const _: fn(&Slot<'static, 'static, Borrowed>) -> u32 = Slot::<'static, 'static, Borrowed>::pool_id;
const _: FromCheckedFn<Borrowed> = Slot::<'static, 'static, Borrowed>::from_raw_checked;

// §172a.5.2 — anchor `share_into::<const N>` consume + 6 méthodes Slot<SharedRead>.
// Pattern identique aux 4 états user-owned : cast en fn pointer force la
// monomorphisation du symbole, le compilateur ne le considère plus dead. Le
// const générique N=4 est un choix arbitraire représentatif (≥ 1 ancre suffit).
const _: fn(Slot<'static, 'static, Borrowed>) -> [Slot<'static, 'static, SharedRead>; 4] =
    Slot::<'static, 'static, Borrowed>::share_into::<4>;
const _: for<'a> fn(&'a Slot<'static, 'static, SharedRead>) -> &'a [u8] =
    Slot::<'static, 'static, SharedRead>::as_slice;
const _: for<'a> fn(&'a Slot<'static, 'static, SharedRead>, u16, u16) -> Option<&'a [u8]> =
    Slot::<'static, 'static, SharedRead>::sub_slice;
const _: fn(&Slot<'static, 'static, SharedRead>) -> u16 = Slot::<'static, 'static, SharedRead>::len;
const _: fn(&Slot<'static, 'static, SharedRead>) -> bool =
    Slot::<'static, 'static, SharedRead>::is_empty;
const _: fn(&Slot<'static, 'static, SharedRead>) -> u32 =
    Slot::<'static, 'static, SharedRead>::slot_idx;
const _: fn(&Slot<'static, 'static, SharedRead>) -> u32 =
    Slot::<'static, 'static, SharedRead>::pool_id;

// ── Tests unitaires layout + rebrand + Drop (P-a.2.2 / P-a.2.3 / P-a.2.4) ───

#[cfg(test)]
mod tests {
    use super::*;
    use core::mem::{align_of, offset_of, size_of};
    use core::sync::atomic::{AtomicU32, AtomicU64};

    // Asserte size=32 + align=8 + 7 offsets contigus pour un état donné.
    // `S` est PhantomData ZST — le layout est structurellement identique sur tous les états,
    // mais la couverture paramétrique détecte toute dérive future (ex. variant ajouté avec data).
    macro_rules! assert_layout_matches_reserved {
        ($state:ident) => {{
            assert_eq!(size_of::<Slot<'static, 'static, $state>>(), 32);
            assert_eq!(align_of::<Slot<'static, 'static, $state>>(), 8);
            assert_eq!(offset_of!(Slot<'static, 'static, $state>, ptr), 0);
            assert_eq!(offset_of!(Slot<'static, 'static, $state>, cap), 8);
            assert_eq!(offset_of!(Slot<'static, 'static, $state>, len), 10);
            assert_eq!(offset_of!(Slot<'static, 'static, $state>, slot_idx), 12);
            assert_eq!(offset_of!(Slot<'static, 'static, $state>, generation), 16);
            assert_eq!(offset_of!(Slot<'static, 'static, $state>, pool_id), 20);
            assert_eq!(offset_of!(Slot<'static, 'static, $state>, pool_state), 24);
        }};
    }

    /// Miroir runtime des compile-asserts layout — 1 test paramétrique couvrant les 5 états.
    /// Remplace les 4 anciens tests (size + align + offsets + size_invariant_across_states).
    #[test]
    fn layout_invariant_across_states() {
        assert_layout_matches_reserved!(Reserved);
        assert_layout_matches_reserved!(Committed);
        assert_layout_matches_reserved!(InFlight);
        assert_layout_matches_reserved!(Completed);
        assert_layout_matches_reserved!(Borrowed);
    }

    // ── Harness `PoolFreeStack` + backing arrays — P-a.2.4 ──────────────────
    //
    // Co-localise `PoolFreeStack` + `slot_state[N]` + `next[N]` en `#[repr(C)]`
    // pour que les offsets soient déterministes. Même pattern que
    // `base/pool_freestack.rs::tests::Harness` et `tests/miri_pool_freestack.rs`
    // (§172a.5.1 packed u64).
    //
    // Depuis P-a.2.4, `Slot<'_, '_, S>` a un Drop auto-release pour 4 états —
    // le pool doit donc être init'd pour que `return_slot` puisse CAS-bumper
    // `slot_state[slot_idx]` et push sur le Treiber stack sans violer le
    // caller-contract (`slot_idx < capacity`).

    const EMPTY_HEAD: u32 = u32::MAX;

    #[repr(C)]
    struct PoolHarness<const N: usize> {
        stack: PoolFreeStack,
        slot_state: [AtomicU64; N],
        next: [AtomicU32; N],
    }

    impl<const N: usize> PoolHarness<N> {
        fn new() -> Self {
            Self {
                stack: PoolFreeStack::empty(),
                slot_state: core::array::from_fn(|_| AtomicU64::new(0)),
                next: core::array::from_fn(|_| AtomicU32::new(EMPTY_HEAD)),
            }
        }

        /// Init le `PoolFreeStack` via offsets calculés depuis la base `#[repr(C)]`.
        ///
        /// # Safety
        /// F9-D — cf. `PoolFreeStack::init` : (i) offsets déterministes depuis
        /// base `#[repr(C)]`, (ii) `&mut self` exclusif, (iii) tests mono-thread
        /// (pas de publication concurrente).
        unsafe fn init(&mut self) {
            let base = self as *const Self as usize;
            let state = &self.slot_state as *const _ as usize;
            let next = &self.next as *const _ as usize;
            let state_offset = (state - base) as u32;
            let next_offset = (next - base) as u32;
            // SAFETY : F9-D — propagée du caller (offsets `#[repr(C)]`, mono).
            unsafe { self.stack.init(N as u32, state_offset, next_offset) };
        }
    }

    // ── Constructeurs `fake_slot_*` — P-a.2.3 + P-a.2.4 ─────────────────────
    //
    // Construit un `Slot` pointant vers un buffer de test et un `PoolFreeStack`
    // init'd via `PoolHarness`. Appelle `try_acquire` pour consommer un slot du
    // stack — cela garantit que le Drop auto-release pourra re-push sans
    // dédupliquer l'index (sinon le stack aurait déjà `slot_idx` en free-list).
    //
    // La construction directe des champs privés est légale car `mod tests` est
    // descendant de `slot` et a donc accès complet.

    fn fake_slot_reserved<'p, const N: usize>(
        buf: &'p mut [u8],
        pool: &'p PoolHarness<N>,
        slot_idx: u32,
    ) -> Slot<'p, 'static, Reserved> {
        let generation = pool.stack.current_generation(slot_idx);
        let ptr = NonNull::new(buf.as_mut_ptr()).expect("buf non-null");
        let pool_state = NonNull::from(&pool.stack);
        let cap = buf.len() as u16;
        Slot {
            ptr,
            cap,
            len: 0,
            slot_idx,
            generation,
            pool_id: pool.stack.pool_id(),
            pool_state,
            _marker: PhantomData,
        }
    }

    /// Construit un `Slot<Committed>` stack-local pour tester Drop/submit sans
    /// traverser la transition `commit()` (qui consume le Slot<Reserved>).
    fn fake_slot_committed<'p, const N: usize>(
        buf: &'p mut [u8],
        pool: &'p PoolHarness<N>,
        slot_idx: u32,
        len: u16,
    ) -> Slot<'p, 'static, Committed> {
        let generation = pool.stack.current_generation(slot_idx);
        let ptr = NonNull::new(buf.as_mut_ptr()).expect("buf non-null");
        let pool_state = NonNull::from(&pool.stack);
        let cap = buf.len() as u16;
        Slot {
            ptr,
            cap,
            len,
            slot_idx,
            generation,
            pool_id: pool.stack.pool_id(),
            pool_state,
            _marker: PhantomData,
        }
    }

    // ── Rebrand P-a.2.3 ─────────────────────────────────────────────────────

    /// Les getters de `Reserved` reflètent les champs privés.
    #[test]
    fn reserved_getters_match_fields() {
        let mut buf = [0u8; 64];
        let mut pool: PoolHarness<4> = PoolHarness::new();
        // SAFETY : F9-D — test mono-thread, offsets `#[repr(C)]` PoolHarness<4>.
        unsafe { pool.init() };
        // Consume slot 3 pour que le Drop auto-release puisse re-push sans conflit.
        let slot_idx = pool.stack.try_acquire().expect("acquire slot");
        let slot = fake_slot_reserved(&mut buf, &pool, slot_idx);
        assert_eq!(slot.capacity(), 64);
        assert_eq!(slot.slot_idx(), slot_idx);
        assert_eq!(slot.pool_id(), pool.stack.pool_id());
        // `slot` drop ici → Drop auto-release re-push l'index sur le Treiber stack.
    }

    /// `commit(len)` rebrand Reserved → Committed sans mutation autre que `len`.
    /// Vérifie cap / slot_idx / pool_id préservés ; nouveau getter `len()` exposé.
    #[test]
    fn commit_rebrand_preserves_fields_and_sets_len() {
        let mut buf = [0u8; 128];
        let mut pool: PoolHarness<4> = PoolHarness::new();
        // SAFETY : F9-D — test mono-thread, offsets `#[repr(C)]` PoolHarness<4>.
        unsafe { pool.init() };
        let slot_idx = pool.stack.try_acquire().expect("acquire slot");
        let reserved = fake_slot_reserved(&mut buf, &pool, slot_idx);
        let committed = reserved.commit(90);
        assert_eq!(committed.len(), 90);
        assert_eq!(committed.slot_idx(), slot_idx);
        assert_eq!(committed.pool_id(), pool.stack.pool_id());
    }

    /// `as_uninit_mut` expose un slice de longueur == `cap` — vérifie la
    /// transposition correcte de `cap` en longueur slice.
    #[test]
    fn as_uninit_mut_returns_full_cap_slice() {
        let mut buf = [0u8; 32];
        let mut pool: PoolHarness<1> = PoolHarness::new();
        // SAFETY : F9-D — test mono-thread, offsets `#[repr(C)]` PoolHarness<1>.
        unsafe { pool.init() };
        let slot_idx = pool.stack.try_acquire().expect("acquire slot");
        let mut slot = fake_slot_reserved(&mut buf, &pool, slot_idx);
        let view = slot.as_uninit_mut();
        assert_eq!(view.len(), 32);
    }

    /// `write_from` clamp à `cap` si l'input est plus grand, et retourne la
    /// longueur effectivement écrite.
    #[test]
    fn write_from_clamps_to_capacity() {
        let mut buf = [0u8; 16];
        let mut pool: PoolHarness<1> = PoolHarness::new();
        // SAFETY : F9-D — idem (test mono-thread, `#[repr(C)]` offsets OK).
        unsafe { pool.init() };
        let slot_idx = pool.stack.try_acquire().expect("acquire slot");
        let mut slot = fake_slot_reserved(&mut buf, &pool, slot_idx);
        // Input > cap : clamp à cap.
        let written = slot.write_from(&[0xAB; 32]);
        assert_eq!(written, 16);
        drop(slot); // Drop auto-release P-a.2.4 → return_slot.
        assert!(buf.iter().all(|&b| b == 0xAB));
    }

    /// `write_from` avec input ≤ cap écrit exactement `input.len()` bytes.
    #[test]
    fn write_from_writes_exact_input_length() {
        let mut buf = [0u8; 16];
        let mut pool: PoolHarness<1> = PoolHarness::new();
        // SAFETY : F9-D — idem (test mono-thread, `#[repr(C)]` offsets OK).
        unsafe { pool.init() };
        let slot_idx = pool.stack.try_acquire().expect("acquire slot");
        let mut slot = fake_slot_reserved(&mut buf, &pool, slot_idx);
        let written = slot.write_from(&[0x5A; 7]);
        assert_eq!(written, 7);
        drop(slot);
        assert!(buf[..7].iter().all(|&b| b == 0x5A));
        assert!(buf[7..].iter().all(|&b| b == 0));
    }

    // ── Drop auto-release P-a.2.4 ───────────────────────────────────────────
    //
    // 4 tests × un état user-owned (Reserved / Committed / Completed / Borrowed).
    // Chaque test : construit le slot, vérifie generation == 0, drop → vérifie
    // generation == 1 + slot re-poppable depuis le stack.
    //
    // InFlight : couvert par la blanket `impl<S: SlotState> Drop` mais const-skipped
    // (`IS_KERNEL_OWNED = true` → la branche `if !IS_KERNEL_OWNED` est éliminée à la
    // compilation, zéro code émis). Le type n'est jamais construit user-side en prod
    // (submit consume + `ManuallyDrop`), donc Drop ne s'exécute jamais en pratique ;
    // le test `drop_inflight_is_noop_const_folded` ci-dessous force la construction
    // via accès privé `mod tests` pour vérifier le const-fold observable (generation
    // NON bumpée).

    /// Drop sur `Slot<Reserved>` → generation bump + re-push sur le stack.
    #[test]
    fn drop_reserved_triggers_return_slot() {
        let mut buf = [0u8; 32];
        let mut pool: PoolHarness<2> = PoolHarness::new();
        // SAFETY : F9-D — test mono-thread, offsets `#[repr(C)]` PoolHarness<2>.
        unsafe { pool.init() };
        let slot_idx = pool.stack.try_acquire().expect("acquire slot");
        let gen_before = pool.stack.current_generation(slot_idx);
        {
            let _slot: Slot<'_, '_, Reserved> = fake_slot_reserved(&mut buf, &pool, slot_idx);
            // Scope de _slot : Drop auto-release à la fin.
        }
        assert_eq!(
            pool.stack.current_generation(slot_idx),
            gen_before.wrapping_add(1),
            "Drop Reserved doit bumper la generation"
        );
        // Re-pop : l'index est dispo à nouveau.
        assert_eq!(
            pool.stack.try_acquire(),
            Some(slot_idx),
            "Drop Reserved doit re-push sur le Treiber stack"
        );
    }

    /// Drop sur `Slot<Committed>` → même contrat que Reserved.
    #[test]
    fn drop_committed_triggers_return_slot() {
        let mut buf = [0u8; 32];
        let mut pool: PoolHarness<2> = PoolHarness::new();
        // SAFETY : F9-D — idem (test mono-thread, `#[repr(C)]` offsets OK).
        unsafe { pool.init() };
        let slot_idx = pool.stack.try_acquire().expect("acquire slot");
        let gen_before = pool.stack.current_generation(slot_idx);
        {
            let _slot: Slot<'_, '_, Committed> = fake_slot_committed(&mut buf, &pool, slot_idx, 16);
        }
        assert_eq!(
            pool.stack.current_generation(slot_idx),
            gen_before.wrapping_add(1),
            "Drop Committed doit bumper la generation"
        );
        assert_eq!(pool.stack.try_acquire(), Some(slot_idx));
    }

    /// Drop sur `Slot<Completed>` (via `from_completion_checked`) → return_slot.
    #[test]
    fn drop_completed_triggers_return_slot() {
        let mut buf = [0u8; 32];
        let mut pool: PoolHarness<2> = PoolHarness::new();
        // SAFETY : F9-D — idem (test mono-thread, `#[repr(C)]` offsets OK).
        unsafe { pool.init() };
        let slot_idx = pool.stack.try_acquire().expect("acquire slot");
        let gen_before = pool.stack.current_generation(slot_idx);
        let ptr = NonNull::new(buf.as_mut_ptr()).expect("buf non-null");
        let pool_state = NonNull::from(&pool.stack);
        {
            let slot = Slot::<'_, '_, Completed>::from_completion_checked(
                pool_state,
                slot_idx,
                gen_before,
                ptr,
                buf.len() as u16,
                buf.len() as u16,
            )
            .expect("generation fresh → Some");
            // Scope de slot : Drop à la fin.
            let _ = slot.len();
        }
        assert_eq!(
            pool.stack.current_generation(slot_idx),
            gen_before.wrapping_add(1),
            "Drop Completed doit bumper la generation"
        );
        assert_eq!(pool.stack.try_acquire(), Some(slot_idx));
    }

    /// Drop sur `Slot<Borrowed>` (via `from_raw_checked`) → return_slot.
    #[test]
    fn drop_borrowed_triggers_return_slot() {
        let mut buf = [0u8; 32];
        let mut pool: PoolHarness<2> = PoolHarness::new();
        // SAFETY : F9-D — idem (test mono-thread, `#[repr(C)]` offsets OK).
        unsafe { pool.init() };
        let slot_idx = pool.stack.try_acquire().expect("acquire slot");
        let gen_before = pool.stack.current_generation(slot_idx);
        let ptr = NonNull::new(buf.as_mut_ptr()).expect("buf non-null");
        let pool_state = NonNull::from(&pool.stack);
        {
            let slot = Slot::<'_, '_, Borrowed>::from_raw_checked(
                pool_state,
                slot_idx,
                gen_before,
                ptr,
                buf.len() as u16,
                buf.len() as u16,
            )
            .expect("generation fresh → Some");
            let _ = slot.len();
        }
        assert_eq!(
            pool.stack.current_generation(slot_idx),
            gen_before.wrapping_add(1),
            "Drop Borrowed doit bumper la generation"
        );
        assert_eq!(pool.stack.try_acquire(), Some(slot_idx));
    }

    /// Drop sur `Slot<InFlight>` est couvert par la blanket `impl<S: SlotState>
    /// Drop` mais const-skipped : `InFlight::IS_KERNEL_OWNED = true` élimine la
    /// branche `return_slot` à la monomorphisation. Observable : generation NON
    /// bumpée + index NON re-pushé sur le Treiber stack. Le type n'étant pas
    /// constructible user-side (aucun constructeur public), on passe par l'accès
    /// privé offert à `mod tests` pour initialiser les champs directement.
    #[test]
    fn drop_inflight_is_noop_const_folded() {
        let mut buf = [0u8; 32];
        let mut pool: PoolHarness<2> = PoolHarness::new();
        // SAFETY : F9-D — test mono-thread, offsets `#[repr(C)]` PoolHarness<2>.
        unsafe { pool.init() };
        let slot_idx = pool.stack.try_acquire().expect("acquire slot");
        let gen_before = pool.stack.current_generation(slot_idx);
        let ptr = NonNull::new(buf.as_mut_ptr()).expect("buf non-null");
        let pool_state = NonNull::from(&pool.stack);
        {
            let slot: Slot<'_, '_, InFlight> = Slot {
                ptr,
                cap: buf.len() as u16,
                len: 0,
                slot_idx,
                generation: gen_before,
                pool_id: pool.stack.pool_id(),
                pool_state,
                _marker: PhantomData,
            };
            // Scope de slot : Drop blanket s'exécute mais la branche est const-skipped.
            let _ = slot.slot_idx;
        }
        assert_eq!(
            pool.stack.current_generation(slot_idx),
            gen_before,
            "Drop InFlight doit être const-skip (pas de bump generation)",
        );
        // Confirme l'absence de re-push : le stack a consommé `slot_idx` au try_acquire
        // initial et n'a pas vu d'autre push → seul `slot_idx + 1` (l'autre slot du
        // pool N=2) est disponible sur le stack.
        let other = pool.stack.try_acquire().expect("slot restant");
        assert_ne!(
            other, slot_idx,
            "InFlight Drop ne doit pas re-pousser slot_idx sur le Treiber stack",
        );
    }

    // ── MockBackend : submit Ok / Err paths ─────────────────────────────────
    //
    // P-a.5.1 aura un `MockBackend` complet réutilisé partout ; ici on introduit
    // un mock minimal local-au-test pour valider le contrat d'ownership de
    // `Slot<Committed>::submit` contre le Drop auto-release P-a.2.4 :
    //   - Ok → ManuallyDrop bypass → generation NON bumpée (kernel owns).
    //   - Err → self rendu au caller → Drop au bout de son scope → generation bumpée.

    /// Mock backend minimaliste : retourne Ok ou Err selon flag.
    struct MockBackend {
        fail: bool,
    }

    impl super::super::backend::PacketBackend for MockBackend {
        type Meta = ();
        fn capabilities(&self) -> &super::super::backend::BackendCapabilities {
            // Statique local — évite de tenir un champ sur Self.
            static CAPS: super::super::backend::BackendCapabilities =
                super::super::backend::BackendCapabilities::empty();
            &CAPS
        }
        fn arm_recv(&mut self, _budget: usize) -> std::io::Result<()> {
            Ok(())
        }
        fn poll(
            &mut self,
            _timeout: Option<std::time::Duration>,
            _recv_out: &mut super::super::io_types::RecvBatch,
            _tx_out: &mut super::super::io_types::TxCompletionBatch,
        ) -> std::io::Result<()> {
            Ok(())
        }
        fn submit_tx<'pp, 'bb>(
            &mut self,
            _batch: &[super::super::io_types::TxPacket<'pp, 'bb>],
        ) -> std::io::Result<usize> {
            // Trait sig §172a.5.6a-1 : pool param supprimé. Mock minimal
            // local-au-test, batch path non exercé — Ok(0) suffit.
            // .6a-3b.2 Wave 2 : HRTB universal scope.
            Ok(0)
        }
        fn arm_wakeup(&mut self) -> std::io::Result<()> {
            Ok(())
        }
        fn submit_slot(
            &mut self,
            _slot_idx: u32,
            _generation: u32,
            _len: u16,
            _meta: Self::Meta,
        ) -> std::io::Result<()> {
            if self.fail {
                Err(std::io::Error::new(std::io::ErrorKind::WouldBlock, "mock"))
            } else {
                Ok(())
            }
        }
        fn drain_completions<F>(&mut self, _handler: F)
        where
            F: for<'p, 'b> FnMut(Slot<'p, 'b, Completed>),
        {
        }
    }

    /// `submit` Ok path : `ManuallyDrop::new(self)` bypasse le Drop auto-release
    /// → generation NON bumpée (kernel owns le DMA buffer, pas de release user).
    #[test]
    fn submit_ok_path_does_not_trigger_drop() {
        let mut buf = [0u8; 32];
        let mut pool: PoolHarness<2> = PoolHarness::new();
        // SAFETY : F9-D — idem (test mono-thread, `#[repr(C)]` offsets OK).
        unsafe { pool.init() };
        let slot_idx = pool.stack.try_acquire().expect("acquire slot");
        let gen_before = pool.stack.current_generation(slot_idx);
        let committed = fake_slot_committed(&mut buf, &pool, slot_idx, 16);
        let mut backend = MockBackend { fail: false };
        let res = committed.submit(&mut backend, ());
        assert!(res.is_ok(), "mock backend Ok path");
        // Kernel ownership : generation inchangée, slot pas re-pushed.
        assert_eq!(
            pool.stack.current_generation(slot_idx),
            gen_before,
            "Ok path : ManuallyDrop bypass Drop auto-release"
        );
        // Et aucun re-push sur le Treiber stack — le pool a toujours 1 slot dispo.
        let other = pool.stack.try_acquire().expect("slot restant");
        assert_ne!(other, slot_idx, "slot_idx kept by kernel");
    }

    /// `submit` Err path : ownership retourne au caller via `Err((self, e))`,
    /// puis le Drop du slot rendu déclenche le return_slot → generation bumpée.
    #[test]
    fn submit_err_path_returns_slot_and_drops_on_caller_scope_exit() {
        let mut buf = [0u8; 32];
        let mut pool: PoolHarness<2> = PoolHarness::new();
        // SAFETY : F9-D — idem (test mono-thread, `#[repr(C)]` offsets OK).
        unsafe { pool.init() };
        let slot_idx = pool.stack.try_acquire().expect("acquire slot");
        let gen_before = pool.stack.current_generation(slot_idx);
        let committed = fake_slot_committed(&mut buf, &pool, slot_idx, 16);
        let mut backend = MockBackend { fail: true };
        {
            let res = committed.submit(&mut backend, ());
            let (slot_back, _err) = res.expect_err("mock backend Err path");
            // Scope de slot_back : Drop auto-release à la fin du bloc.
            let _ = slot_back.len();
        }
        // Drop rendu déclenche return_slot → generation bump + re-push.
        assert_eq!(
            pool.stack.current_generation(slot_idx),
            gen_before.wrapping_add(1),
            "Err path : caller-owned slot → Drop re-push"
        );
        assert_eq!(pool.stack.try_acquire(), Some(slot_idx));
    }

    // ── Runtime is_empty coverage (Committed / Completed / Borrowed) ─────────
    //
    // Les compile-assertions `const _: fn(&Slot<…>) -> bool` (L702-L726) attestent
    // que la signature `is_empty()` existe. Les tests ci-dessous vérifient la
    // sémantique runtime : `len == 0 ⇒ true`, `len > 0 ⇒ false`. Régression garde
    // contre une inversion accidentelle (`self.len != 0` au lieu de `== 0`) ou
    // un dérive vers `cap == 0`.

    /// `Slot<Committed>::is_empty` — sémantique `len == 0`.
    #[test]
    fn is_empty_committed_reflects_len_zero() {
        let mut buf = [0u8; 32];
        let mut pool: PoolHarness<2> = PoolHarness::new();
        // SAFETY : F9-D — idem (test mono-thread, `#[repr(C)]` offsets OK).
        unsafe { pool.init() };
        let slot_idx = pool.stack.try_acquire().expect("acquire slot");
        let empty = fake_slot_committed(&mut buf, &pool, slot_idx, 0);
        assert!(empty.is_empty(), "len=0 ⇒ is_empty true");
        drop(empty); // Drop re-push → index dispo pour le second construct.
        let slot_idx2 = pool.stack.try_acquire().expect("acquire slot");
        let non_empty = fake_slot_committed(&mut buf, &pool, slot_idx2, 1);
        assert!(!non_empty.is_empty(), "len=1 ⇒ is_empty false");
    }

    /// `Slot<Completed>::is_empty` — sémantique `len == 0`.
    #[test]
    fn is_empty_completed_reflects_len_zero() {
        let mut buf = [0u8; 32];
        let mut pool: PoolHarness<2> = PoolHarness::new();
        // SAFETY : F9-D — idem (test mono-thread, `#[repr(C)]` offsets OK).
        unsafe { pool.init() };
        let slot_idx = pool.stack.try_acquire().expect("acquire slot");
        let gen = pool.stack.current_generation(slot_idx);
        let ptr = NonNull::new(buf.as_mut_ptr()).expect("buf non-null");
        let pool_state = NonNull::from(&pool.stack);
        let empty = Slot::<'_, '_, Completed>::from_completion_checked(
            pool_state,
            slot_idx,
            gen,
            ptr,
            buf.len() as u16,
            0, // len = 0
        )
        .expect("generation fresh → Some");
        assert!(empty.is_empty(), "len=0 ⇒ is_empty true");
        drop(empty);
        let slot_idx2 = pool.stack.try_acquire().expect("acquire slot");
        let gen2 = pool.stack.current_generation(slot_idx2);
        let non_empty = Slot::<'_, '_, Completed>::from_completion_checked(
            pool_state,
            slot_idx2,
            gen2,
            ptr,
            buf.len() as u16,
            4, // len > 0
        )
        .expect("generation fresh → Some");
        assert!(!non_empty.is_empty(), "len=4 ⇒ is_empty false");
    }

    /// `Slot<Borrowed>::is_empty` — sémantique `len == 0`.
    #[test]
    fn is_empty_borrowed_reflects_len_zero() {
        let mut buf = [0u8; 32];
        let mut pool: PoolHarness<2> = PoolHarness::new();
        // SAFETY : F9-D — idem (test mono-thread, `#[repr(C)]` offsets OK).
        unsafe { pool.init() };
        let slot_idx = pool.stack.try_acquire().expect("acquire slot");
        let gen = pool.stack.current_generation(slot_idx);
        let ptr = NonNull::new(buf.as_mut_ptr()).expect("buf non-null");
        let pool_state = NonNull::from(&pool.stack);
        let empty = Slot::<'_, '_, Borrowed>::from_raw_checked(
            pool_state,
            slot_idx,
            gen,
            ptr,
            buf.len() as u16,
            0, // len = 0
        )
        .expect("generation fresh → Some");
        assert!(empty.is_empty(), "len=0 ⇒ is_empty true");
        drop(empty);
        let slot_idx2 = pool.stack.try_acquire().expect("acquire slot");
        let gen2 = pool.stack.current_generation(slot_idx2);
        let non_empty = Slot::<'_, '_, Borrowed>::from_raw_checked(
            pool_state,
            slot_idx2,
            gen2,
            ptr,
            buf.len() as u16,
            7, // len > 0
        )
        .expect("generation fresh → Some");
        assert!(!non_empty.is_empty(), "len=7 ⇒ is_empty false");
    }

    // ── Vérification `impl Send for Slot<Borrowed>` — compile-time only ─────
    //
    // `Reserved/Committed/Completed` conservent `!Send` (NonNull<_> par défaut).
    // Ce check est statique — si la borne `Send` se cassait, la compilation
    // échouerait ici même.
    //
    // `Slot<SharedRead>: Send` audit promu module-level via §172a.5.2 fix
    // I3 (cf. const block près des layout asserts L235-242) — `cargo build`
    // catche désormais la régression sans dépendre de `cargo test`.
    const _: fn() = || {
        fn assert_send<T: Send>() {}
        assert_send::<Slot<'static, 'static, Borrowed>>();
        // `assert_not_send` n'existe pas en stable — les trybuild UI cases de
        // P-a.5.1 (slot_reserved_not_send, etc.) couvrent le côté négatif.
    };

    // ── §172a.5.2 — `Slot<SharedRead>` Drop convergence + ABA stale ─────────
    //
    // Couvre les deux invariants critiques de la nouvelle state SharedRead :
    // (a) refcount convergence : N siblings drop → exactement UN return_slot
    //     (gen bumpée +1 par `decrement_reader == true` last-drop).
    // (b) ABA stale drop silent no-op : un sibling drop dont la generation
    //     a dérivé (slot recyclé entretemps) ne mute pas le slot recyclé.

    /// `share_into::<N>` puis Drop des N siblings → exactement UN `return_slot`.
    /// Vérifie l'invariant Design C : last-drop seul libère, generation bumpée +1.
    #[test]
    fn shared_read_refcount_convergence() {
        let mut buf = [0u8; 32];
        let mut pool: PoolHarness<2> = PoolHarness::new();
        // SAFETY : F9-D — test mono-thread, offsets `#[repr(C)]` PoolHarness<2>.
        unsafe { pool.init() };
        let slot_idx = pool.stack.try_acquire().expect("acquire slot");
        let gen_before = pool.stack.current_generation(slot_idx);
        let ptr = NonNull::new(buf.as_mut_ptr()).expect("buf non-null");
        let pool_state = NonNull::from(&pool.stack);
        // Borrowed source — prêt pour `share_into::<N>` consume + bulk init refcount.
        let borrowed = Slot::<'_, '_, Borrowed>::from_raw_checked(
            pool_state,
            slot_idx,
            gen_before,
            ptr,
            buf.len() as u16,
            buf.len() as u16,
        )
        .expect("generation fresh → Some");
        // §172a.5.2 — émission de N=4 siblings stack-array. Pas de Vec, pas de Box.
        let siblings: [Slot<'_, '_, SharedRead>; 4] = borrowed.share_into::<4>();
        // Refcount visible post-`init_active_readers` : (gen_before, 4).
        assert_eq!(pool.stack.current_refcount(slot_idx), 4);
        assert_eq!(pool.stack.current_generation(slot_idx), gen_before);
        // Drop des 4 siblings successifs : decrement_reader 4→3→2→1→0, last-drop
        // déclenche return_slot → generation bumpée +1.
        drop(siblings);
        assert_eq!(
            pool.stack.current_generation(slot_idx),
            gen_before.wrapping_add(1),
            "last-drop SharedRead doit bumper la generation exactement +1"
        );
        // Slot relâché sur Treiber — re-acquerable.
        assert_eq!(pool.stack.try_acquire(), Some(slot_idx));
    }

    /// Drop d'un `Slot<SharedRead>` stale (generation déjà bumpée par recyclage)
    /// déclenche le path ABA silent no-op : `decrement_reader` détecte gen
    /// mismatch, return false, aucune mutation du slot recyclé.
    ///
    /// Setup : on émet N=2 siblings, drop des 2 (slot recyclé, gen +1), puis on
    /// re-construit manuellement un sibling stale (champs privés accessibles
    /// depuis `mod tests`) avec l'ANCIENNE generation. Drop → CAS-detect stale
    /// gen → silent no-op. Vérifie la generation du slot LEGIT (post-recyclage)
    /// reste inchangée.
    #[test]
    fn shared_read_stale_drop_is_noop() {
        let mut buf = [0u8; 32];
        let mut pool: PoolHarness<2> = PoolHarness::new();
        // SAFETY : F9-D — test mono-thread, offsets `#[repr(C)]` PoolHarness<2>.
        unsafe { pool.init() };
        let slot_idx = pool.stack.try_acquire().expect("acquire slot");
        let gen_initial = pool.stack.current_generation(slot_idx);
        let ptr = NonNull::new(buf.as_mut_ptr()).expect("buf non-null");
        let pool_state = NonNull::from(&pool.stack);
        // Phase 1 : N=2 siblings + drop tous → slot recyclé, gen +1.
        let borrowed = Slot::<'_, '_, Borrowed>::from_raw_checked(
            pool_state,
            slot_idx,
            gen_initial,
            ptr,
            buf.len() as u16,
            buf.len() as u16,
        )
        .expect("generation fresh → Some");
        let siblings: [Slot<'_, '_, SharedRead>; 2] = borrowed.share_into::<2>();
        drop(siblings);
        // Slot recyclé : gen = gen_initial + 1, dispo sur Treiber.
        let gen_post_recycle = pool.stack.current_generation(slot_idx);
        assert_eq!(gen_post_recycle, gen_initial.wrapping_add(1));
        let reacquired = pool.stack.try_acquire().expect("slot dispo");
        assert_eq!(reacquired, slot_idx);
        // Phase 2 : construction manuelle d'un sibling stale (gen = gen_initial,
        // alors que le pool stocke gen_initial + 1). Accès aux champs privés via
        // `mod tests`. Pattern identique à `drop_inflight_is_noop_const_folded`.
        let gen_post_drop_legit = pool.stack.current_generation(slot_idx);
        {
            let stale: Slot<'_, '_, SharedRead> = Slot {
                ptr,
                cap: buf.len() as u16,
                len: 0,
                slot_idx,
                generation: gen_initial, // STALE — pool stocke gen_initial+1
                pool_id: pool.stack.pool_id(),
                pool_state,
                _marker: PhantomData,
            };
            // Scope du stale : Drop déclenche decrement_reader(idx, gen_initial),
            // gen mismatch (pool gen = gen_initial + 1), return false silent no-op.
            // Aucun panic, aucune mutation slot.
            let _ = stale.slot_idx;
        }
        // Le slot legit (gen post-drop) reste inchangé : pas de double-bump,
        // pas de double-push Treiber. Generation visible == celle pré-stale-drop.
        assert_eq!(
            pool.stack.current_generation(slot_idx),
            gen_post_drop_legit,
            "ABA stale drop doit être silent no-op : generation legit non mutée"
        );
    }

    // ── §172a.5.2 fix C#6 — Slot<SharedRead> accessor coverage ───────
    //
    // Quatre tests couvrent la sémantique runtime des accessors `as_slice` /
    // `sub_slice` / `is_empty` / `len` / `slot_idx` / `pool_id` sur
    // `Slot<SharedRead>` siblings post-`share_into`. Mirror des coverage tests
    // existants pour Borrowed/Committed/Completed (`is_empty_borrowed_reflects_len_zero`,
    // etc.) — strict §4.6 : every public API : happy + error + boundary.
    //
    // Setup canonique :
    //   1. Buffer pré-rempli avec un payload connu (e.g. [1, 2, 3, 4, 5]).
    //   2. Acquire slot, construct Slot<Borrowed> via `from_raw_checked`.
    //   3. `share_into::<N>` produit N siblings observant les mêmes bytes.
    //   4. Asserts sur as_slice / sub_slice / is_empty / len / slot_idx / pool_id.

    /// `as_slice()` retourne &[u8; len] correct sur sibling SharedRead ;
    /// les N siblings observent les mêmes bytes (slot pool partagé).
    #[test]
    fn shared_read_as_slice_reflects_payload() {
        let mut buf = [0u8; 32];
        // FR : payload connu pour vérifier l'accès post-share.
        buf[..5].copy_from_slice(&[1, 2, 3, 4, 5]);
        let mut pool: PoolHarness<2> = PoolHarness::new();
        // SAFETY : F9-D — test mono-thread, offsets `#[repr(C)]` PoolHarness<2>.
        unsafe { pool.init() };
        let slot_idx = pool.stack.try_acquire().expect("acquire slot");
        let gen_before = pool.stack.current_generation(slot_idx);
        let ptr = NonNull::new(buf.as_mut_ptr()).expect("buf non-null");
        let pool_state = NonNull::from(&pool.stack);
        let borrowed = Slot::<'_, '_, Borrowed>::from_raw_checked(
            pool_state,
            slot_idx,
            gen_before,
            ptr,
            buf.len() as u16,
            5, // len = payload size
        )
        .expect("generation fresh → Some");
        let siblings: [Slot<'_, '_, SharedRead>; 2] = borrowed.share_into::<2>();
        // Sibling 0 : observe le payload exact.
        assert_eq!(siblings[0].as_slice(), &[1, 2, 3, 4, 5]);
        // Sibling 1 : observe les mêmes bytes (slot pool partagé).
        assert_eq!(siblings[1].as_slice(), &[1, 2, 3, 4, 5]);
        assert_eq!(siblings[0].as_slice(), siblings[1].as_slice());
        // Drop des siblings → last-drop libère le slot.
    }

    /// `sub_slice` boundary cases : 5 cas couverts.
    /// (1) empty len → sub_slice(0, 0) = Some(&[]).
    /// (2) full len exact match → sub_slice(0, len) = Some([..len]).
    /// (3) partial sub-slice within bounds → Some([offset..offset+len]).
    /// (4) OOB via len overflow (offset + len > u16::MAX) → None via checked_add.
    /// (5) OOB via end > self.len → None.
    #[test]
    fn shared_read_sub_slice_boundary() {
        let mut buf = [0u8; 32];
        // FR : payload [10, 20, 30, 40, 50, 60, 70, 80] sur 8 bytes.
        for (i, b) in buf[..8].iter_mut().enumerate() {
            *b = ((i + 1) * 10) as u8;
        }
        let mut pool: PoolHarness<2> = PoolHarness::new();
        // SAFETY : F9-D — idem (test mono-thread, offsets `#[repr(C)]`).
        unsafe { pool.init() };
        let slot_idx = pool.stack.try_acquire().expect("acquire slot");
        let gen_before = pool.stack.current_generation(slot_idx);
        let ptr = NonNull::new(buf.as_mut_ptr()).expect("buf non-null");
        let pool_state = NonNull::from(&pool.stack);
        let borrowed = Slot::<'_, '_, Borrowed>::from_raw_checked(
            pool_state,
            slot_idx,
            gen_before,
            ptr,
            buf.len() as u16,
            8, // len = 8
        )
        .expect("generation fresh → Some");
        let [sibling] = borrowed.share_into::<1>();
        // (1) empty len : offset=0, len=0 → Some(&[]).
        assert_eq!(sibling.sub_slice(0, 0), Some(&[][..]));
        // (2) full len exact match : offset=0, len=8 → Some([..8]).
        assert_eq!(
            sibling.sub_slice(0, 8),
            Some(&[10u8, 20, 30, 40, 50, 60, 70, 80][..])
        );
        // (3) partial sub-slice within bounds : offset=2, len=3 → Some([30, 40, 50]).
        assert_eq!(sibling.sub_slice(2, 3), Some(&[30u8, 40, 50][..]));
        // (4) OOB via len overflow (offset + len > u16::MAX) : checked_add → None.
        assert_eq!(sibling.sub_slice(u16::MAX - 1, 5), None);
        // (5) OOB via end > self.len : offset=4, len=5 → end=9 > 8 → None.
        assert_eq!(sibling.sub_slice(4, 5), None);
    }

    /// `is_empty` reflects `len == 0`. 2 cases : empty + non-empty.
    #[test]
    fn shared_read_is_empty_reflects_len_zero() {
        let mut buf = [0u8; 32];
        let mut pool: PoolHarness<2> = PoolHarness::new();
        // SAFETY : F9-D — idem (test mono-thread, offsets `#[repr(C)]`).
        unsafe { pool.init() };
        // Phase 1 : sibling avec len=0 → is_empty true.
        {
            let slot_idx = pool.stack.try_acquire().expect("acquire slot");
            let gen_before = pool.stack.current_generation(slot_idx);
            let ptr = NonNull::new(buf.as_mut_ptr()).expect("buf non-null");
            let pool_state = NonNull::from(&pool.stack);
            let borrowed = Slot::<'_, '_, Borrowed>::from_raw_checked(
                pool_state,
                slot_idx,
                gen_before,
                ptr,
                buf.len() as u16,
                0, // len = 0
            )
            .expect("generation fresh → Some");
            let [sibling] = borrowed.share_into::<1>();
            assert!(sibling.is_empty(), "len=0 ⇒ is_empty true");
            assert_eq!(sibling.len(), 0);
        }
        // Phase 2 : sibling avec len>0 → is_empty false. Le slot précédent a
        // été libéré (last-drop), donc on ré-acquiert.
        {
            let slot_idx = pool.stack.try_acquire().expect("acquire slot");
            let gen_before = pool.stack.current_generation(slot_idx);
            let ptr = NonNull::new(buf.as_mut_ptr()).expect("buf non-null");
            let pool_state = NonNull::from(&pool.stack);
            let borrowed = Slot::<'_, '_, Borrowed>::from_raw_checked(
                pool_state,
                slot_idx,
                gen_before,
                ptr,
                buf.len() as u16,
                7, // len > 0
            )
            .expect("generation fresh → Some");
            let [sibling] = borrowed.share_into::<1>();
            assert!(!sibling.is_empty(), "len=7 ⇒ is_empty false");
            assert_eq!(sibling.len(), 7);
        }
    }

    /// `len` / `slot_idx` / `pool_id` accessors smoke — chacun reflète le setup.
    #[test]
    fn shared_read_accessors_smoke() {
        let mut buf = [0u8; 32];
        let mut pool: PoolHarness<2> = PoolHarness::new();
        // SAFETY : F9-D — idem (test mono-thread, offsets `#[repr(C)]`).
        unsafe { pool.init() };
        let slot_idx = pool.stack.try_acquire().expect("acquire slot");
        let gen_before = pool.stack.current_generation(slot_idx);
        let ptr = NonNull::new(buf.as_mut_ptr()).expect("buf non-null");
        let pool_state = NonNull::from(&pool.stack);
        let pool_id_expected = pool.stack.pool_id();
        let borrowed = Slot::<'_, '_, Borrowed>::from_raw_checked(
            pool_state,
            slot_idx,
            gen_before,
            ptr,
            buf.len() as u16,
            13, // len arbitraire
        )
        .expect("generation fresh → Some");
        let siblings: [Slot<'_, '_, SharedRead>; 3] = borrowed.share_into::<3>();
        // Tous les siblings observent les mêmes (slot_idx, pool_id, len).
        for sibling in siblings.iter() {
            assert_eq!(sibling.len(), 13);
            assert_eq!(sibling.slot_idx(), slot_idx);
            assert_eq!(sibling.pool_id(), pool_id_expected);
        }
    }

    // ── §172a.5.5 — share_into::<N> composition proof (GRO-shape unit tests) ──
    //
    // Démontre que `share_into::<const N>(self) -> [Slot<SharedRead>; N]`
    // fonctionne end-to-end dans le scénario GRO (Generic Receive Offload)
    // shape : un datagramme RX agrège N segments contigus (segment_size×N
    // bytes), chaque segment ayant son addr-table entry. STEP174.8
    // `UdpHandler::handle_gro_recv` (deferred) consommera ce primitive pour
    // émettre N siblings sans copy ; ces tests attestent ici la composition
    // type-system + atomic refcount + Drop dispatch convergent.
    //
    // Co-localisation §2.6 : `share_into` est `pub(crate)`, donc inaccessible
    // depuis `tests/` (integration tests). La charter L365 autorise
    // explicitement la co-localisation in-file (`mod tests`). Réutilisation
    // exhaustive des helpers `PoolHarness<N>` + `from_raw_checked` déjà
    // établis pour `shared_read_refcount_convergence` — zéro duplication.
    //
    // Scénario GRO : segment_size=1200 B, N=4 segments, total_len=4800 B.
    // Le buffer test simule l'agrégat post-UDP_GRO cmsg ; les bytes ne sont
    // pas inspectés par la mécanique slot (seul `len/cap` matter). Le pool
    // canonique production (8192×2048) est trop gros pour un test (~18 MiB) ;
    // on utilise <S=4, SS=4800> qui couvre 4 slots × 1 GRO datagram chacun
    // — le slot allocator pur, indépendant du payload, est exercé identique.

    /// Test 1 — share_into::<4> compose end-to-end dans la shape GRO :
    ///
    /// 1. Acquire `Slot<Reserved>` via `PoolHarness::stack.try_acquire()`.
    /// 2. Construct `Slot<Borrowed>` via `from_raw_checked` simulant le
    ///    réception d'un datagramme GRO de 4×1200=4800 bytes.
    /// 3. `share_into::<4>` consume `Borrowed` → 4 siblings `SharedRead`,
    ///    refcount initialisé à 4 via `init_active_readers` AcqRel CAS.
    /// 4. Vérifier les 4 siblings observent (slot_idx, pool_id, len)
    ///    identiques (slot pool partagé).
    /// 5. Drop des 4 siblings successif → decrement_reader 4→3→2→1→0,
    ///    last-drop déclenche `return_slot` → generation bumpée +1.
    /// 6. Re-acquire vérifie la convergence : slot disponible, gen bumpée
    ///    EXACTEMENT une fois (pas de double-free, pas de missed-free).
    ///
    /// Couvre l'invariant Design C bulk atomic init : émission N=4 atomique,
    /// last-drop unique libère via Treiber LIFO (§172a.5.2 plan §6).
    ///
    /// Différence vs `shared_read_refcount_convergence` (slot.rs L1769) :
    /// celui-ci instancie 1 `Slot<Borrowed>` puis fanout via `share_into::<4>`
    /// avec validation byte-pattern per-segment GRO (premier byte de chaque
    /// segment via `sub_slice(i × seg_size, seg_size)`), `pool_id` strict
    /// equality cross-sibling (defense-in-depth §172a.2.14d sentinel non-zero),
    /// et `slot_idx` cross-sibling. Cross-sibling `as_slice` bit-equality
    /// retiré post-E-I3 — trivialement vrai par construction
    /// `core::array::from_fn` (ptr/cap/len partagés par les N siblings, déjà
    /// couvert par les tests slot accessor existants). Le test convergence
    /// existant teste la mécanique CAS pure (counts, gen) sans la shape GRO
    /// ni les bytes ; ce test couvre l'autre moitié (data integrity backing
    /// partagé).
    #[test]
    fn gro_split_4_segments_into_4_shared_slots() {
        // FR : SS=4800 = 4 segments × 1200 B (shape GRO canonique). Pool
        // 4 slots permet re-acquire post-libération sans épuiser.
        const GRO_SEGMENT_SIZE: u16 = 1200;
        const GRO_N_SEGMENTS: usize = 4;
        const GRO_TOTAL_LEN: u16 = GRO_SEGMENT_SIZE * GRO_N_SEGMENTS as u16;

        let mut buf = [0u8; GRO_TOTAL_LEN as usize];
        // FR : pattern `(i & 0xFF) as u8` — chaque frontière segment de 256 B
        // boucle les valeurs ; donc seg[k] commence par le byte k % 256 (ici
        // seg0=0, seg1=176 (1200 % 256), seg2=96, seg3=16) ; on vérifie ces
        // 4 bytes distincts par-segment plus bas (C-I2 byte validation).
        for (i, b) in buf.iter_mut().enumerate() {
            *b = (i & 0xFF) as u8;
        }
        let mut pool: PoolHarness<4> = PoolHarness::new();
        // SAFETY : F9-D — test mono-thread, offsets `#[repr(C)]` PoolHarness<4>.
        unsafe { pool.init() };
        let slot_idx = pool.stack.try_acquire().expect("acquire slot");
        let gen_before = pool.stack.current_generation(slot_idx);
        let ptr = NonNull::new(buf.as_mut_ptr()).expect("buf non-null");
        let pool_state = NonNull::from(&pool.stack);
        let pool_id_expected = pool.stack.pool_id();
        // Phase 1 — Borrowed source : datagramme GRO 4800 B reçu (cap = len).
        let borrowed = Slot::<'_, '_, Borrowed>::from_raw_checked(
            pool_state,
            slot_idx,
            gen_before,
            ptr,
            GRO_TOTAL_LEN, // cap
            GRO_TOTAL_LEN, // len = total_len GRO
        )
        .expect("generation fresh → Some");
        // Phase 2 — share_into::<4> : émet 4 siblings stack-array, init bulk
        // refcount via AcqRel CAS (pre-fanout exclusif, post-fanout shared).
        let siblings: [Slot<'_, '_, SharedRead>; GRO_N_SEGMENTS] =
            borrowed.share_into::<GRO_N_SEGMENTS>();
        // Refcount post-init_active_readers : (gen_before, 4).
        assert_eq!(
            pool.stack.current_refcount(slot_idx),
            GRO_N_SEGMENTS as u32,
            "init_active_readers doit publier rc = N=4"
        );
        assert_eq!(
            pool.stack.current_generation(slot_idx),
            gen_before,
            "share_into ne bump PAS la generation (pre-Drop)"
        );
        // Phase 3 — Verification : tous les siblings observent les mêmes
        // (slot_idx, pool_id strict non-zero, len) PUIS chaque sibling peut
        // sub_slice son propre segment distinct (offset = i × seg_size) avec
        // le bon byte de tête (sanity backing partagé multi-segment).
        // I-3 fix : pool_id strict non-zero assertion (defense-in-depth
        // pool_id != 0 sentinel garantit la cross-pool detection §172a.2.14d
        // — un slot fanout ne peut pas être confondu avec un slot d'un
        // pool dummy à pool_id sentinel 0). Cross-sibling as_slice equality
        // supprimé : trivialement vrai par construction `core::array::from_fn`
        // (ptr/cap/len partagés ; couvert par tests slot accessor existants).
        assert_ne!(
            pool_id_expected, 0,
            "pool_id sentinel 0 réservé : pool fresh doit avoir id non-zero (§172a.2.14d)"
        );
        for (i, sibling) in siblings.iter().enumerate() {
            assert_eq!(sibling.slot_idx(), slot_idx);
            assert_eq!(
                sibling.pool_id(),
                pool_id_expected,
                "sibling {i} pool_id != pool.stack.pool_id() — defense-in-depth cross-pool break"
            );
            assert_eq!(sibling.len(), GRO_TOTAL_LEN);
            // FR : segment dédié au sibling i — `sub_slice(i × 1200, 1200)`
            // doit retourner le i-ième segment GRO. Premier byte = `(i × 1200) & 0xFF`.
            let seg_offset = (i as u16) * GRO_SEGMENT_SIZE;
            let seg = sibling
                .sub_slice(seg_offset, GRO_SEGMENT_SIZE)
                .expect("seg in bounds");
            assert_eq!(seg.len(), GRO_SEGMENT_SIZE as usize);
            let expected_first = (seg_offset as usize & 0xFF) as u8;
            assert_eq!(
                seg[0], expected_first,
                "sibling {i} seg first byte mismatch"
            );
        }
        // Phase 4 — Drop des 4 siblings : decrement_reader CAS-loop
        // 4→3→2→1→0, last-drop call return_slot → generation bumpée +1
        // EXACTEMENT (no double-bump). Const-folded NEEDS_REFCOUNT_DECREMENT
        // path (Drop blanket §172a.5.2).
        drop(siblings);
        assert_eq!(
            pool.stack.current_generation(slot_idx),
            gen_before.wrapping_add(1),
            "last-drop SharedRead doit bumper la generation EXACTEMENT +1 (zéro double-free)"
        );
        // Phase 5 — Slot relâché sur Treiber : re-acquerable.
        assert_eq!(
            pool.stack.try_acquire(),
            Some(slot_idx),
            "slot doit être disponible post-last-drop (return_slot OK)"
        );
        assert_eq!(
            pool.stack.current_refcount(slot_idx),
            0,
            "rc résiduel doit être 0 (zéro leak refcount)"
        );
    }

    /// Test 2 — panic mid-distribution post-share_into : siblings auto-release via unwind.
    ///
    /// Scénario STEP174.8 panic-safety : `UdpHandler::handle_gro_recv` émet
    /// `share_into::<4>` (init_active_readers CAS bulk rc=4 publié AcqRel) puis
    /// commence à distribuer les 4 siblings vers les handlers downstream
    /// (relay shard / pubsub fanout). Une panique pendant la distribution
    /// (ex. handler malformé, validation upstream rejet, OOM ring relais)
    /// déclenche le stack unwinding : la binding `siblings` (un unique array
    /// `[Slot<SharedRead>; 4]`) est droppée, et un `[T; N]` drop ses éléments
    /// en ordre d'index croissant (0 → N-1) ; chaque Drop blanket appelle
    /// `decrement_reader` (NEEDS_REFCOUNT_DECREMENT=true pour SharedRead),
    /// le last-drop (élément index 3) appelle `return_slot` → slot complet
    /// récupéré. NB : les bindings de variables drop en ordre inverse de
    /// déclaration, mais ici la totalité du fanout est portée par UNE seule
    /// binding contenant l'array.
    ///
    /// Vérifie via `std::panic::catch_unwind` :
    /// (1) la panique propagée correctement (Err côté outer scope),
    /// (2) generation bumpée EXACTEMENT +1 post-unwind (no double-bump,
    ///     no missed-bump : 4 siblings drop conformes via Drop blanket),
    /// (3) refcount == 0 post-unwind (last-drop atomique, no leak rc),
    /// (4) slot re-acquerable (return_slot pushed Treiber LIFO).
    ///
    /// I-4 fix : strengthened depuis le simple miroir
    /// `drop_borrowed_triggers_return_slot` (slot.rs L1458) qui ne couvrait
    /// QUE le path pré-share_into trivialement-vrai (`rc==0` initial inchangé
    /// par Drop<Borrowed>). Ici on exerce le path différentiel
    /// `init_active_readers` ✓ + panic-unwind sibling drops + last-drop
    /// `return_slot` — couverture panic-safety critique production
    /// STEP174.8 où une distribution multi-handler peut panic à tout
    /// moment entre `share_into` et la fin du fanout.
    ///
    /// `AssertUnwindSafe` requis : `Slot<SharedRead>` n'implémente pas
    /// `UnwindSafe` (NonNull + interior atomics côté pool_state) ; le
    /// wrapper assume manually que l'invariant Drop est respecté
    /// quel que soit le panic point — ce que ce test vérifie justement.
    #[test]
    fn gro_panic_mid_distribution_releases_all_siblings() {
        const GRO_SEGMENT_SIZE: u16 = 1200;
        const GRO_N_SEGMENTS: usize = 4;
        const GRO_TOTAL_LEN: u16 = GRO_SEGMENT_SIZE * GRO_N_SEGMENTS as u16;

        let mut buf = [0u8; GRO_TOTAL_LEN as usize];
        let mut pool: PoolHarness<4> = PoolHarness::new();
        // SAFETY : F9-D — test mono-thread, offsets `#[repr(C)]` PoolHarness<4>.
        unsafe { pool.init() };
        let slot_idx = pool.stack.try_acquire().expect("acquire slot");
        let gen_before = pool.stack.current_generation(slot_idx);
        assert_eq!(
            pool.stack.current_refcount(slot_idx),
            0,
            "rc initial doit être 0 (slot fresh)"
        );
        let ptr = NonNull::new(buf.as_mut_ptr()).expect("buf non-null");
        let pool_state = NonNull::from(&pool.stack);
        // Phase 1 — Closure isolée par catch_unwind : share_into::<4> + panic
        // mid-distribution. Les 4 siblings owned par la closure ⇒ stack-unwound
        // au panic, chaque Drop blanket exécute decrement_reader.
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let borrowed = Slot::<'_, '_, Borrowed>::from_raw_checked(
                pool_state,
                slot_idx,
                gen_before,
                ptr,
                GRO_TOTAL_LEN,
                GRO_TOTAL_LEN,
            )
            .expect("generation fresh → Some");
            // share_into::<4> CAS bulk init rc=4 (AcqRel publie aux N siblings).
            // `_siblings` reste owned par la closure ⇒ stack-unwound au panic
            // (chaque Drop blanket appelle decrement_reader, last-drop appelle
            // return_slot). Préfixe `_` car non-relu après l'init.
            let _siblings: [Slot<'_, '_, SharedRead>; GRO_N_SEGMENTS] =
                borrowed.share_into::<GRO_N_SEGMENTS>();
            // FR : invariant pre-panic non-trivial — la longueur d'array est
            // compile-time constante (`siblings.len() == N` par typing), donc
            // on assert plutôt que `init_active_readers` a bien publié `rc = N`
            // via le packed CAS AcqRel ; capture une régression où share_into
            // perdrait le bulk init (i.e. rc resté à 0 pré-panic).
            assert_eq!(
                pool.stack.current_refcount(slot_idx),
                GRO_N_SEGMENTS as u32,
                "share_into bulk init publie rc=N pre-panic"
            );
            // Mid-distribution panic — simule handler malformé / OOM ring
            // relais downstream entre l'émission siblings et la fin du fanout.
            // L'identité du payload `&'static str` est vérifiée côté outer
            // scope via `Box<dyn Any>::downcast_ref::<&str>` (B-9).
            panic!("simulated mid-distribution failure");
        }));
        // Phase 2 — Vérifier que la panique a bien été catchée AVEC l'identité
        // attendue : un `panic!("simulated mid-distribution failure")` produit
        // un `Box<dyn Any + Send + 'static>` contenant `&'static str` ; on
        // downcast pour capter une régression où le panic source switcherait
        // (ex. assertion interne `share_into` panickerait avant notre `panic!`).
        let panic_payload = result.expect_err("panic doit propager via Err");
        assert_eq!(
            panic_payload.downcast_ref::<&str>().copied(),
            Some("simulated mid-distribution failure"),
            "Wrong panic message — regression: panic source switched"
        );
        // Phase 3 — Generation bumpée EXACTEMENT +1 : 4 décréments stack-unwound
        // converge à un seul return_slot (last-drop unique, no double-free).
        assert_eq!(
            pool.stack.current_generation(slot_idx),
            gen_before.wrapping_add(1),
            "panic mid-distribution doit bumper gen EXACTEMENT +1 (last-drop unique)"
        );
        // Phase 4 — Refcount == 0 : 4 décréments distribués (rc 4→3→2→1→0)
        // chaque sibling Drop honnoré par stack unwinding.
        assert_eq!(
            pool.stack.current_refcount(slot_idx),
            0,
            "panic mid-distribution doit décrémenter rc → 0 (no leak refcount)"
        );
        // Phase 5 — Slot disponible Treiber : re-acquerable post-panic.
        assert_eq!(
            pool.stack.try_acquire(),
            Some(slot_idx),
            "slot doit être disponible post-panic (return_slot pushed Treiber LIFO)"
        );
    }

    // Forces la suppression du warning dead_code sur `EMPTY_HEAD` si l'adresse
    // n'est pas observée ailleurs dans le module.
    const _: u32 = EMPTY_HEAD;
}
