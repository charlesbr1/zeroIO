//! Miri UB detection — `PoolFreeStack` offset arithmetic + generations (P-a.2.1 + P-a.3.2 bulk).
//!
//! Exécuter via :
//!   `CARGO_BUILD_JOBS=1 MIRIFLAGS="-Zmiri-tree-borrows" cargo +nightly miri test \`
//!      `-p charting-transport --test miri_pool_freestack`
//!
//! ## Mirror-free direct import (§13.8 + §13.11 bundle 2026-04-25)
//!
//! Ces tests d’intégration Miri utilisent directement le code de production.
//! les tests d'intégration miri DOIVENT consommer le code de production directement,
//! jamais via miroir structurel. Les items `PoolFreeStack` + `EMPTY_HEAD` +
//! méthodes (`empty`/`init`/`try_acquire`/`return_slot`/`bulk_acquire`/`bulk_release`/
//! `current_generation`/`validate_generation`/`pool_id`/`capacity`) sont promus
//! `#[doc(hidden)] pub` dans `charting-transport/src/base/{pool_freestack,mod}.rs`
//! par §13.5 D-fix. Le test consomme directement la production via
//! `zero_io::base::{PoolFreeStack, EMPTY_HEAD}` — tout drift atomic-
//! ordering / layout / inline / wrap u32::MAX se répercute automatiquement ici
//! sans action manuelle.
//!
//! ## Pourquoi Tree Borrows (obligatoire)
//!
//! Le pattern offset-depuis-`self` de `PoolFreeStack::slot_state_ptr` (§172a.5.1) /
//! `next_ptr` traverse la frontière sous-champ vers les arrays `slot_state[]` /
//! `next[]` qui vivent dans l'allocation englobante (`Harness<N>` ci-dessous,
//! `PacketPoolRegion` en prod). Stacked Borrows restreint la provenance de
//! `&self` au sous-champ et REJETTE ce pattern : "trying to retag … for
//! SharedReadWrite permission, but that tag does not exist in the borrow stack".
//! Ce n'est pas un bug du design — le design est sound — c'est que Stacked
//! Borrows ne peut pas modéliser cette forme valide d'aliasing enfant-vers-parent.
//! Tree Borrows (modèle d'aliasing successeur) track la provenance comme un
//! arbre plutôt qu'une pile et accepte ce pattern. Le bundle §13.8+§13.11
//! élimine le miroir test-side ; le SB reject côté production reste sound mais
//! inexprimable sous SB par construction du modèle.
//!
//! ## Chemins `unsafe` couverts
//!
//! - `PoolFreeStack::init` (consommé via `Harness::init`).
//! - `PoolFreeStack::try_acquire` / `return_slot` / `bulk_acquire` / `bulk_release`.
//! - `PoolFreeStack::current_generation` / `validate_generation`.
//! - Wrap u32::MAX → 0 sur generation via `wrapping_add(1)`.
//!
//! Les harnesses `loom` sont orthogonaux : miri vérifie UB / aliasing Tree Borrows
//! sur un seul interleaving séquentiel ; les interleavings multi-thread sont couverts
//! par `loom_pool_freestack.rs` (P-a.2.5).

use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

// Items production promus `#[doc(hidden)] pub` (cf. `base/mod.rs` re-exports).
// Zero duplication miroir — toute évolution atomic-ordering / layout / wrap se
// propage automatiquement ici. `pack_state`/`unpack_state` réexposés §172a.5.1
// fix C#3 (déduplication packing helpers).
use zero_io::base::{pack_state, PoolFreeStack, EMPTY_HEAD};

/// Harness `#[repr(C)]` co-localisant `PoolFreeStack` + arrays — offsets calculables
/// via arithmétique depuis `&self`. Identique au harness in-crate de
/// `pool_freestack.rs::tests` (pattern canonique §172a P-a.2.1, packed §172a.5.1).
/// Le harness de test reste local : c'est le contrat caller pour `PoolFreeStack::init`
/// (offsets stables `#[repr(C)]`), pas un miroir structurel du type production.
#[repr(C)]
struct Harness<const N: usize> {
    stack: PoolFreeStack,
    slot_state: [AtomicU64; N],
    next: [AtomicU32; N],
}

impl<const N: usize> Harness<N> {
    fn new() -> Self {
        Self {
            stack: PoolFreeStack::empty(),
            slot_state: core::array::from_fn(|_| AtomicU64::new(0)),
            next: core::array::from_fn(|_| AtomicU32::new(EMPTY_HEAD)),
        }
    }

    /// # Safety
    /// Cf. `PoolFreeStack::init` — (i) offsets déterministes depuis base `#[repr(C)]` valide,
    /// (ii) `&mut self` exclusif pour la durée, (iii) tests mono-threadés (pas de concurrent).
    unsafe fn init(&mut self) {
        let base = self as *const Self as usize;
        let state = &self.slot_state as *const _ as usize;
        let next = &self.next as *const _ as usize;
        let state_offset = (state - base) as u32;
        let next_offset = (next - base) as u32;
        // SAFETY : F9-D — propagé depuis le contrat du caller (voir doc ci-dessus).
        unsafe { self.stack.init(N as u32, state_offset, next_offset) };
    }
}

// `pack_state` consommé directement depuis `zero_io::base` post-§172a.5.1
// fix C#3 (dedupe packing helpers — promotion `pub(crate)` source +
// re-export `#[doc(hidden)] pub`). Drift packing layout / bijection se propage
// automatiquement ici.

// ═══════════════════════════════════════════════════════════════════════
// M1 — Cycle complet init → try_acquire → return_slot → try_acquire
// ═══════════════════════════════════════════════════════════════════════

/// Exerce TOUS les chemins `unsafe` du fichier `pool_freestack.rs` en une seule
/// exécution : `init` Release publication, `try_acquire` pop Treiber, `return_slot`
/// generation bump + push, `current_generation` Acquire load.
#[test]
fn miri_pool_init_acquire_return_acquire_cycle() {
    let mut h: Harness<4> = Harness::new();
    // SAFETY : F9-D — test mono-threadé, Harness<4> #[repr(C)] garantit les offsets.
    unsafe { h.init() };

    // Pop tous les slots — exerce `pop_with_next` 4× + EMPTY sentinel fin.
    let a = h.stack.try_acquire().expect("pop 1");
    let b = h.stack.try_acquire().expect("pop 2");
    let c = h.stack.try_acquire().expect("pop 3");
    let d = h.stack.try_acquire().expect("pop 4");
    assert!(h.stack.try_acquire().is_none(), "pop 5 vide");

    // Return → re-acquire — exerce `push_with_next` + generation packed CAS bump Release.
    h.stack.return_slot(a, 0).expect("Ok pre-wraparound");
    h.stack.return_slot(b, 0).expect("Ok pre-wraparound");
    assert_eq!(h.stack.current_generation(a), 1);
    assert_eq!(h.stack.current_generation(b), 1);

    // Re-pop — exerce `pop_with_next` sur chaîne reconstituée.
    let re_a = h.stack.try_acquire().expect("re-acquire 1");
    let re_b = h.stack.try_acquire().expect("re-acquire 2");
    // LIFO : dernière poussée (b) sort la première.
    assert_eq!(re_a, b);
    assert_eq!(re_b, a);

    // Re-return c et d (capturés gen=0) avant fin du scope pour matcher
    // l'invariant `return_slot` (caller doit passer la generation observée).
    // Sinon le harness leak proprement, mais aucune écriture stale n'est tentée.
    h.stack.return_slot(c, 0).expect("Ok");
    h.stack.return_slot(d, 0).expect("Ok");
    h.stack.return_slot(re_a, 1).expect("Ok");
    h.stack.return_slot(re_b, 1).expect("Ok");
}

// ═══════════════════════════════════════════════════════════════════════
// M2 — Generation wraparound watchdog u32::MAX → Err(GenerationExhausted)
// ═══════════════════════════════════════════════════════════════════════

/// §172a.5.1 watchdog A'' (Q5) : `return_slot` retourne `Err` quand
/// `gen == u32::MAX`. Le slot reste leakē, état pool inchangé. Miri vérifie
/// qu'aucun overflow signé n'est introduit dans `checked_add(1)` et que
/// le chemin Err ne laisse aucune écriture orpheline.
#[test]
fn miri_pool_generation_wraparound_watchdog() {
    let mut h: Harness<1> = Harness::new();
    // SAFETY : F9-D — test mono-threadé, Harness<1> #[repr(C)] garantit les offsets.
    unsafe { h.init() };

    // Force slot_state[0] = (u32::MAX, 0) packed via l'array `slot_state` du harness
    // (array contigu sous `&mut self` exclusif).
    h.slot_state[0].store(pack_state(u32::MAX, 0), Ordering::Release);

    let slot = h.stack.try_acquire().expect("slot 0");
    assert_eq!(slot, 0);
    assert_eq!(h.stack.current_generation(slot), u32::MAX);

    // return_slot watchdog → Err(GenerationExhausted), pool intact.
    let result = h.stack.return_slot(slot, u32::MAX);
    assert!(result.is_err(), "watchdog : Err(GenerationExhausted)");
    assert_eq!(h.stack.current_generation(slot), u32::MAX, "state non muté");
}

// ═══════════════════════════════════════════════════════════════════════
// M3 — Init zero-capacity : aucun déréférencement offset (edge path)
// ═══════════════════════════════════════════════════════════════════════

/// capacity=0 : aucune boucle d'init sur `gens`/`next` ne s'exécute ; seul
/// `reset_head_init_only(EMPTY_HEAD)` est appelé. try_acquire voit directement
/// le sentinel et retourne sans toucher `next_ptr`. Pas d'UB possible.
#[test]
fn miri_pool_init_zero_capacity_no_deref() {
    let mut h: Harness<0> = Harness::new();
    // SAFETY : F9-D — test mono-threadé, Harness<0> #[repr(C)] garantit les offsets (capacity=0 → no deref).
    unsafe { h.init() };
    assert_eq!(h.stack.capacity(), 0);
    assert!(h.stack.try_acquire().is_none());
}

// ═══════════════════════════════════════════════════════════════════════
// M-a.3.2-1 — bulk_acquire walk : Tree Borrows valide alias successeur
// ═══════════════════════════════════════════════════════════════════════

/// Exerce `pop_bulk_with_next` (interne à `bulk_acquire`) : walk `next[head]`,
/// puis `next[cursor]` via arithmétique offset-depuis-`self`. Tree Borrows suit
/// la provenance arbre et accepte les accès successifs au même array `next[]`
/// via différents indices.
#[test]
fn miri_bulk_acquire_walk_next_chain() {
    let mut h: Harness<8> = Harness::new();
    // SAFETY : F9-D — test mono-threadé, Harness<8> #[repr(C)] garantit les offsets.
    unsafe { h.init() };
    let mut out = [u32::MAX; 4];
    // SAFETY : F9-D — init OK, out.len() > 0 ; bulk_acquire walk next[7]→next[6]→next[5]→next[4].
    let got = unsafe { h.stack.bulk_acquire(&mut out) };
    assert_eq!(got, 4, "walk complet chaîne de 4");
    // LIFO.
    assert_eq!(out, [7, 6, 5, 4]);
    // Pool restant : 3, 2, 1, 0 — vérifie état chaîne cohérent post-bulk.
    for expected in [3u32, 2, 1, 0] {
        assert_eq!(h.stack.try_acquire(), Some(expected));
    }
}

// ═══════════════════════════════════════════════════════════════════════
// M-a.3.2-2 — bulk_release batch fetch_add : RMW offset sans aliasing issue
// ═══════════════════════════════════════════════════════════════════════

/// Exerce `bulk_release` sur 3 slots : chaque slot subit un packed CAS
/// `(gen, 0) → (gen+1, 0)` AcqRel sur `slot_state[slot_idx]` via arithmétique
/// offset-depuis-self, puis `push_bulk_with_next` configure la chaîne. Tree Borrows
/// doit accepter les CAS successifs sur différents indices du même array `slot_state[]`.
#[test]
fn miri_bulk_release_batch_fetch_add() {
    let mut h: Harness<4> = Harness::new();
    // SAFETY : F9-D — test mono-threadé.
    unsafe { h.init() };
    // Drain tout pour valider les generations à 0 puis les bump via bulk.
    let mut drained = [u32::MAX; 4];
    // SAFETY : F9-D — init OK.
    let _ = unsafe { h.stack.bulk_acquire(&mut drained) };
    for i in 0..4u32 {
        assert_eq!(h.stack.current_generation(i), 0);
    }
    // SAFETY : F9-D — slots=[2, 0, 3] distincts, < 4, non-in-chain (drainés).
    unsafe { h.stack.bulk_release(&[2u32, 0, 3], &[0u32, 0, 0]) }.expect("Ok pre-wraparound");
    // CAS bump visible.
    assert_eq!(h.stack.current_generation(0), 1);
    assert_eq!(h.stack.current_generation(2), 1);
    assert_eq!(h.stack.current_generation(3), 1);
    // Slot 1 non relâché → gen intacte.
    assert_eq!(h.stack.current_generation(1), 0);
}

// ═══════════════════════════════════════════════════════════════════════
// M-a.3.2-3 — Roundtrip bulk_acquire + bulk_release : état cohérent
// ═══════════════════════════════════════════════════════════════════════

/// Vérifie que l'alternance bulk_acquire → bulk_release → bulk_acquire laisse
/// le pool dans un état cohérent : même count, generations toutes +1, chaîne
/// `next[]` reconstituée. Tree Borrows valide alors l'ensemble des opérations
/// offset-from-self sur les 2 arrays slot_state[] et next[].
#[test]
fn miri_bulk_roundtrip_acquire_release_acquire() {
    let mut h: Harness<4> = Harness::new();
    // SAFETY : F9-D — test mono-threadé.
    unsafe { h.init() };
    let mut out1 = [u32::MAX; 4];
    // SAFETY : F9-D — init OK.
    let got1 = unsafe { h.stack.bulk_acquire(&mut out1) };
    assert_eq!(got1, 4);
    let gens1 = [0u32; 4];
    // SAFETY : F9-D — out1 contient les 4 slots distincts par construction bulk_acquire.
    unsafe { h.stack.bulk_release(&out1, &gens1) }.expect("Ok pre-wraparound");
    // Chaque slot +1.
    for i in 0..4u32 {
        assert_eq!(h.stack.current_generation(i), 1);
    }
    // Re-acquire full : pool restauré.
    let mut out2 = [u32::MAX; 4];
    // SAFETY : F9-D — init OK.
    let got2 = unsafe { h.stack.bulk_acquire(&mut out2) };
    assert_eq!(got2, 4, "pool re-drainable post-bulk_release");
}
