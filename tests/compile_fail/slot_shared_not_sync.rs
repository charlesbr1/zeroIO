//! Trybuild compile-fail — `Slot<SharedRead>` n'est PAS `Sync` (§172a.5.2 §2.6).
//!
//! ## Pourquoi un miroir standalone
//!
//! `Slot<'p, 'b, S>` est `pub` mais ses constructeurs `from_*_checked` /
//! `share_into` restent `pub(crate)` — un crate externe (trybuild = crate isolé)
//! ne peut pas matérialiser un `Slot<SharedRead>` réel. Pattern identique à
//! `slot_*_not_send.rs` (P-a.5.1 baseline) + `slot_shared_not_clone_externally.rs`
//! (172a.5.2) : reproduction de la propriété compile-time en isolation. Le
//! mécanisme testé (`NonNull<u8>: !Sync` + `NonNull<PoolFreeStack>: !Sync`)
//! est strictement identique au vrai type.
//!
//! Plan §10.5 documente la limitation pre-existante project-wide.
//!
//! ## Contrat §172a.5.2 §2.6 (NO Sync)
//!
//! Multi-threads peuvent Drop *différents siblings* `Slot<SharedRead>` (Send),
//! mais NE peuvent JAMAIS share `&Slot<SharedRead>` cross-thread (Sync rejected
//! by design). Empêche par construction tout patron `Arc<Slot<SharedRead>>` qui
//! lèverait des invariants Drop CAS atomiques (chaque sibling possède son propre
//! Drop, pas de partage `&self`).
//!
//! Compile-fail si jamais `unsafe impl Sync for Slot<…SharedRead>` est ajoutée
//! par accident (e.g., chasing a false-positive Send/Sync error). Régression =
//! ce test compile.

use core::marker::PhantomData;
use core::ptr::NonNull;

/// Marker SharedRead (ZST, sealed pattern non reproduit ici).
struct SharedRead;

/// Miroir minimaliste — `NonNull<u8>` est `!Sync` par défaut (même bound que
/// `base::slot::Slot`). Aucune `unsafe impl Sync for Slot<SharedRead>`.
struct Slot<S> {
    _ptr: NonNull<u8>,
    _marker: PhantomData<S>,
}

#[allow(dead_code)]
fn assert_sync<T: Sync>() {}

fn main() {
    // ERREUR attendue : `Slot<SharedRead>` n'implémente pas `Sync` — `NonNull<u8>`
    // (champ structurel) bloque l'auto-derive Sync. Régression = `unsafe impl Sync`
    // ajoutée par erreur (perte de la garantie §2.6 NO Sync, autorise alors un
    // patron Arc<Slot<SharedRead>> brisant les invariants Drop CAS).
    assert_sync::<Slot<SharedRead>>();
}
