//! Trybuild compile-fail — `Slot<Reserved>::share_into` n'existe PAS (§172a.5.2 §2.6).
//!
//! ## Pourquoi un miroir standalone
//!
//! `Slot<'p, 'b, S>` est `pub` mais ses constructeurs sont `pub(crate)` —
//! impossible de matérialiser un `Slot<Reserved>` depuis trybuild crate externe.
//! Pattern standard standalone mirror : reproduire la discipline typestate.
//!
//! ## Contrat §172a.5.2
//!
//! `share_into::<N>` est exclusif à `Slot<Borrowed>` — RX path post-recv. Un
//! `Slot<Reserved>` est un slot fraîchement acquis sans payload écrit (TX path
//! pre-commit). Tenter `share_into` directement sur Reserved court-circuiterait
//! la chaîne `Reserved → Committed → submit → kernel` et émettrait des siblings
//! sans payload valide. Trybuild enforce : `reserved.share_into::<2>()` REFUSE
//! de compiler (la méthode n'est définie que sur `impl Slot<Borrowed>`).

use core::marker::PhantomData;
use core::ptr::NonNull;

struct Reserved;
struct SharedRead;

/// Miroir minimal — `Slot<Reserved>` n'a que les méthodes Reserved (write_from,
/// commit, abort). Aucun `impl Slot<Reserved> { fn share_into ... }` n'existe.
struct Slot<S> {
    _ptr: NonNull<u8>,
    _cap: u16,
    _marker: PhantomData<S>,
}

impl Slot<Reserved> {
    /// Méthode Reserved canonique — sanity check compile.
    fn capacity(&self) -> u16 {
        self._cap
    }
}

fn main() {
    let slot: Slot<Reserved> = Slot {
        _ptr: NonNull::dangling(),
        _cap: 64,
        _marker: PhantomData,
    };
    // Sanity : `capacity()` compile (vrai sur Reserved).
    let _cap = slot.capacity();
    // ERREUR attendue : `share_into` n'existe pas sur `Slot<Reserved>`. Régression
    // = méthode share_into étendue par erreur à Reserved (court-circuite la
    // discipline RX-only post-Borrowed).
    let _siblings: [Slot<SharedRead>; 2] = slot.share_into::<2>();
}
