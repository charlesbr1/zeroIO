//! Trybuild compile-fail — `Slot<Committed>` n'est PAS `Send` (P-a.5.1).
//!
//! Miroir standalone pour l'état Committed. Même rationale que
//! `slot_reserved_not_send.rs` : `Slot` n'est pas accessible depuis un crate
//! externe (`pub(crate) mod base::slot`), on reproduit donc en isolation la
//! propriété compile-time `!Send` via le même mécanisme (`NonNull<u8>: !Send`).
//!
//! Contrat P-a.2.4 : Committed reste `!Send` — sémantique "payload figé post-
//! commit mais avant submit kernel", transfert cross-thread interdit.

use core::marker::PhantomData;
use core::ptr::NonNull;
use std::thread;

struct Committed;

struct Slot<S> {
    _ptr: NonNull<u8>,
    _marker: PhantomData<S>,
}

fn main() {
    // ERREUR attendue : `Slot<Committed>: !Send` — `thread::spawn` refuse.
    // `let _captured = slot;` (binding fort) — voir `slot_reserved_not_send.rs`
    // pour la rationale (discard `let _ = x` ne force pas la capture).
    let slot: Slot<Committed> = Slot {
        _ptr: NonNull::dangling(),
        _marker: PhantomData,
    };
    thread::spawn(move || {
        let _captured = slot;
    });
}
