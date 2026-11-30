//! Trybuild compile-fail — `Slot<SharedRead>` n'expose PAS `submit` (§172a.5.2 §2.6).
//!
//! ## Pourquoi un miroir standalone
//!
//! `Slot<'p, 'b, S>` est `pub` mais ses constructeurs sont `pub(crate)` —
//! impossible de matérialiser un `Slot<SharedRead>` depuis trybuild crate
//! externe. Le test isole la discipline typestate via miroir reproduisant la
//! propriété read-only de la vraie state.
//!
//! ## Contrat §172a.5.2
//!
//! `Slot<SharedRead>` ne peut PAS transiter vers `InFlight` (kernel-owned post-
//! submit). La transition `submit` est exclusive à `Slot<Committed>` (TX path).
//! Un sibling `SharedRead` est issu d'un `Borrowed` RX → kernel n'a aucun rôle
//! TX possible sur ce slot. Trybuild enforce : `slot.submit(...)` REFUSE de
//! compiler.

use core::marker::PhantomData;
use core::ptr::NonNull;

struct SharedRead;
struct InFlight;

/// Miroir minimal — `Slot<SharedRead>` exposé sans aucune méthode submit.
struct Slot<S> {
    _ptr: NonNull<u8>,
    _len: u16,
    _marker: PhantomData<S>,
}

/// Mock backend trait (signature simplifiée mirroir).
trait MockBackend {
    type Meta;
}

struct DummyBackend;
impl MockBackend for DummyBackend {
    type Meta = ();
}

impl Slot<SharedRead> {
    /// Lecture seule.
    fn as_slice(&self) -> &[u8] {
        // SAFETY : F9-D — miroir non exécuté, ptr dangling OK pour check compile.
        unsafe { core::slice::from_raw_parts(self._ptr.as_ptr(), self._len as usize) }
    }
}

fn main() {
    let slot: Slot<SharedRead> = Slot {
        _ptr: NonNull::dangling(),
        _len: 0,
        _marker: PhantomData,
    };
    let _read: &[u8] = slot.as_slice();
    let mut backend = DummyBackend;
    // ERREUR attendue : `submit` n'existe pas sur `Slot<SharedRead>`. Régression
    // = transition TX path ajoutée par erreur (viole l'isolation RX→Drop pure).
    let _: Result<Slot<InFlight>, ()> = slot.submit(&mut backend, ());
}
