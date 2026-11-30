//! Trybuild compile-fail — `Slot<SharedRead>` n'expose PAS `commit` (§172a.5.2 §2.6).
//!
//! ## Pourquoi un miroir standalone
//!
//! `Slot<'p, 'b, S>` est `pub` mais ses constructeurs sont `pub(crate)` —
//! impossible de matérialiser un `Slot<SharedRead>` depuis trybuild crate
//! externe. Pattern identique aux autres standalone mirrors : reproduire la
//! discipline typestate en isolation. Le mécanisme compile-time (aucune méthode
//! `commit` exposée sur `Slot<SharedRead>`) est strictement identique au vrai type.
//!
//! ## Contrat §172a.5.2
//!
//! `Slot<SharedRead>` est terminal post-`share_into` : aucune transition d'état
//! possible (pas de `commit` → `Committed`, pas de `submit` → `InFlight`, pas de
//! `release` interne — uniquement Drop dispatch via `decrement_reader`). Le
//! payload bytes a été figé pre-`share_into` côté Borrowed ; les siblings sont
//! purement read-only. Trybuild enforce : `slot.commit(...)` REFUSE de compiler.

use core::marker::PhantomData;
use core::ptr::NonNull;

struct SharedRead;
struct Committed;

/// Miroir minimal — `Slot<SharedRead>` n'a que `as_slice` (et autres read-only).
/// Aucun impl block fournit `commit` pour SharedRead, contrairement à Reserved.
struct Slot<S> {
    _ptr: NonNull<u8>,
    _len: u16,
    _marker: PhantomData<S>,
}

impl Slot<SharedRead> {
    /// Lecture seule — pattern fidèle au vrai impl block.
    fn as_slice(&self) -> &[u8] {
        // SAFETY : F9-D — miroir non exécuté, ptr dangling OK pour le check compile.
        unsafe { core::slice::from_raw_parts(self._ptr.as_ptr(), self._len as usize) }
    }
}

fn main() {
    let slot: Slot<SharedRead> = Slot {
        _ptr: NonNull::dangling(),
        _len: 0,
        _marker: PhantomData,
    };
    // Sanity — `as_slice` compile (read-only OK).
    let _read: &[u8] = slot.as_slice();
    // ERREUR attendue : `commit` n'existe pas sur `Slot<SharedRead>`. Régression
    // = méthode commit ajoutée par erreur (perte de la sémantique read-only-only).
    let _committed: Slot<Committed> = slot.commit(42);
}
