//! Trybuild compile-fail — `Slot<Completed>` n'est PAS `Send` (P-a.5.1).
//!
//! Miroir standalone pour l'état Completed (sortie du kernel post-drain).
//! Même rationale que `slot_reserved_not_send.rs` : reproduction du pattern
//! `!Send` en isolation car `Slot` est `pub(crate)` seulement.
//!
//! Contrat P-a.2.4 : Completed est destiné à être consommé sur le thread qui
//! a drainé la CQE, pas à échapper vers un worker.

use core::marker::PhantomData;
use core::ptr::NonNull;
use std::thread;

struct Completed;

struct Slot<S> {
    _ptr: NonNull<u8>,
    _marker: PhantomData<S>,
}

fn main() {
    // ERREUR attendue : `Slot<Completed>: !Send` — `thread::spawn` refuse.
    // `let _captured = slot;` (binding fort) — voir `slot_reserved_not_send.rs`
    // pour la rationale (discard `let _ = x` ne force pas la capture).
    let slot: Slot<Completed> = Slot {
        _ptr: NonNull::dangling(),
        _marker: PhantomData,
    };
    thread::spawn(move || {
        let _captured = slot;
    });
}
