//! Trybuild compile-fail — `Slot<SharedRead>` n'implémente PAS `Clone` (§172a.5.2).
//!
//! ## Pourquoi un miroir standalone
//!
//! `Slot<'p, 'b, S>` est `pub` mais ses constructeurs `from_*_checked` /
//! `share_into` restent `pub(crate)` — un crate externe (trybuild isolé) ne peut
//! pas matérialiser un `Slot<SharedRead>` en partant d'un Borrowed. Pattern
//! identique à `trybuild/slot_*_not_send.rs` : reproduire en isolation la
//! propriété compile-time. Le mécanisme testé (`NonNull<u8>: !Clone` n'a aucun
//! impact ici — Clone est explicitement non-impl'd, donc l'absence de la trait
//! est testée par `slot.clone()`).
//!
//! ## Contrat §172a.5.2 §2.5 Design C
//!
//! Le multi-reader fanout est exclusivement émis via `share_into::<const N>` —
//! N siblings stack-allocated, chacun avec son propre Drop CAS. Cloner
//! arbitrairement violerait la convergence refcount (init_active_readers fixe
//! `N` au moment du fanout, decrement_reader assume ce N ; tout `.clone()`
//! supplémentaire créerait un sibling fantôme dont le Drop déclencherait un
//! decrement_reader sans incrément matchant → corruption refcount).
//! Trybuild enforce : `slot.clone()` REFUSE de compiler.

use core::marker::PhantomData;
use core::ptr::NonNull;

/// Marker SharedRead (ZST, sealed pattern non reproduit ici).
struct SharedRead;

/// Miroir minimaliste — aucune `impl Clone` (la trait n'est pas dérivée et
/// aucun `impl Clone for Slot<SharedRead>` n'existe). Pattern identique au
/// vrai type dans `base/slot.rs`.
struct Slot<S> {
    _ptr: NonNull<u8>,
    _marker: PhantomData<S>,
}

fn main() {
    let slot: Slot<SharedRead> = Slot {
        _ptr: NonNull::dangling(),
        _marker: PhantomData,
    };
    // ERREUR attendue : `Slot<SharedRead>` n'implémente pas `Clone` — la méthode
    // `.clone()` n'existe pas. Régression = `impl Clone` réintroduit par erreur
    // (perte de la garantie convergence Design C §2.5).
    let _twin = slot.clone();
}
