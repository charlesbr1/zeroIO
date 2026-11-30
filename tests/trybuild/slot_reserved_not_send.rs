//! Trybuild compile-fail — `Slot<Reserved>` n'est PAS `Send` (P-a.5.1).
//!
//! ## Pourquoi un miroir standalone
//!
//! `Slot<'p, 'b, S>` est `pub` depuis P-a.7.1b (re-export `base::mod.rs`
//! L53) mais tous ses constructeurs `from_*_checked` / `from_reserved_unchecked`
//! restent `pub(crate)` — seule la façade `PacketBufPool` (elle-même
//! `pub(crate)`) peut minter des instances. Un test compile-fail depuis un
//! crate externe (trybuild = crate isolé) ne peut donc pas construire un
//! `Slot` pour tester `thread::spawn`. Pattern identique à `trybuild_brand.rs`
//! (P-a.3.4) : reproduire la propriété Send en isolation — le mécanisme
//! testé (`NonNull<u8>: !Send`) est strictement identique au type réel.
//!
//! ## Contrat P-a.2.4
//!
//! Seul `Slot<Borrowed>` porte `unsafe impl Send` (cross-thread handler
//! dispatch). Les 4 autres états (Reserved / Committed / Completed /
//! InFlight) restent `!Send` par défaut — le champ `ptr: NonNull<u8>`
//! bloque l'auto-derive. Cet harness refuse `thread::spawn(move ||
//! { let _ = slot; })` sur un `Slot<Reserved>` miroir.

use core::marker::PhantomData;
use core::ptr::NonNull;
use std::thread;

/// Marker d'état Reserved (ZST, sealed trait pattern non reproduit ici).
struct Reserved;

/// Miroir minimaliste — `NonNull<u8>` est `!Send` par défaut (même bound que
/// `base::slot::Slot`). Aucune `unsafe impl Send for Slot<Reserved>`.
struct Slot<S> {
    _ptr: NonNull<u8>,
    _marker: PhantomData<S>,
}

fn main() {
    // ERREUR attendue : `Slot<Reserved>` n'implémente pas `Send` — `thread::spawn`
    // exige `Send` sur le closure capture, qui le propage à `slot`.
    // NB : `let _x = slot;` (binding fort) plutôt que `let _ = slot;` — ce dernier
    // est un pattern discard traité comme « pas de capture » par l'analyse closure,
    // le slot ne franchirait pas la frontière et la compilation passerait à tort.
    let slot: Slot<Reserved> = Slot {
        _ptr: NonNull::dangling(),
        _marker: PhantomData,
    };
    thread::spawn(move || {
        let _captured = slot;
    });
}
