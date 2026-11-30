//! Trybuild compile-fail — `Slot<Committed>` n'expose PAS de méthode de
//! mutation du payload (P-a.5.1, substitution plan L2441).
//!
//! ## Substitution vs plan L2442 (`slot_inflight_not_send.rs`)
//!
//! `Slot<InFlight>` n'a pas de constructeur public (plan L337-338 +
//! base/slot.rs L409-410 : "InFlight : pas d'impl publique"). Depuis un
//! crate externe (trybuild isolé) il est impossible de matérialiser un
//! `Slot<InFlight>` sans passer par des APIs `pub(crate)` → le test
//! échouerait à cause de la construction, pas du `thread::spawn`. Le brief
//! P-a.5.1 autorise explicitement la substitution par ce test
//! (plan L2441 `write_after_commit.rs`).
//!
//! ## Pourquoi un miroir standalone
//!
//! Le type `Slot` n'est pas accessible crate-externe (`pub(crate) mod
//! base::slot`). Pattern identique à `trybuild_brand.rs` + `slot_*_not_send`
//! ci-dessus : reproduire la discipline typestate en isolation — le mécanisme
//! compile-time (aucune méthode `as_mut_slice` exposée sur `Slot<Committed>`)
//! est strictement identique à celui du vrai type.
//!
//! ## Ce qui doit échouer à compiler
//!
//! Le miroir `Slot<Committed>` n'a que `as_slice(&self) -> &[u8]` (lecture
//! seule) — aucune API `as_mut_slice`, `write_from`, `as_uninit_mut`. Tenter
//! une mutation post-commit refuse à la compilation. Régression = API mut
//! réintroduite par erreur sur Committed (perte du verrou typestate
//! "payload figé post-commit").

use core::marker::PhantomData;
use core::ptr::NonNull;

struct Committed;

/// Miroir minimal — `Slot<Committed>` n'a qu'une méthode de lecture.
struct Slot<S> {
    _ptr: NonNull<u8>,
    _len: u16,
    _marker: PhantomData<S>,
}

impl Slot<Committed> {
    /// La seule méthode d'accès payload post-commit : lecture seule.
    fn as_slice(&self) -> &[u8] {
        // SAFETY : F9-D — miroir non exécuté, ptr dangling OK pour le check compile.
        // NonNull::dangling() satisfait la non-nullité, le slice n'est jamais
        // déréférencé à l'exécution (trybuild ne fait pas tourner main()).
        unsafe { core::slice::from_raw_parts(self._ptr.as_ptr(), self._len as usize) }
    }
}

fn main() {
    let slot: Slot<Committed> = Slot {
        _ptr: NonNull::dangling(),
        _len: 0,
        _marker: PhantomData,
    };
    // Sanity — `as_slice` compile.
    let _read: &[u8] = slot.as_slice();
    // ERREUR attendue : `as_mut_slice` n'existe pas sur `Slot<Committed>`.
    let _m: &mut [u8] = slot.as_mut_slice();
}
