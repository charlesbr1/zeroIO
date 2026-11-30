//! Trybuild harness — typestate boundary compile-fail (§172a.5.7 P-a.5.7).
//!
//! Exécuter via :
//!   `cargo test -p charting-transport --test typestate_compile_fail`
//!
//! ## Rôle
//!
//! Mini-commit final §172a.5.7 — compile-fail coverage des invariants typestate
//! cross-crate seal qui ne sont PAS exprimables par
//! `static_assertions::assert_*!` intra-crate (le seal `mod sealed` repose sur
//! la frontière de visibilité crate ; un asserter intra-crate ne reproduit pas
//! l'invariant « consumer crate-externe ne peut PAS impl `SlotState` »).
//!
//! ## Cas testés (post §172a.5.7 fix IMP-A1 — E reviewer 2026-04-27)
//!
//! - `slot_state_sealed_extension.rs` (§172a.2.2) : `SlotState: sealed::Sealed`
//!   bloque l'extension externe — aucun crate tiers ne peut introduire un 7e
//!   marqueur d'état (Drop dispatch via const associé doit rester exhaustif).
//!   Le miroir reproduit la chaîne `mod sealed { pub trait Sealed }` privée
//!   et démontre l'erreur E0603 attendue côté consumer crate-externe.
//!
//! ## Migration §172a.5.7 IMP-A1 — mirror trybuild → asserts directs
//!
//! Les 2 miroirs précédents (`tx_packet_no_clone`, `uring_udp_bound_not_sync`)
//! ont été DELETED (project guidelines §7 « no dead code ») au profit des asserts
//! `static_assertions::assert_not_impl_any!` directs sur les types de
//! production :
//!
//! - `TxPacket<'p,'b>: !Clone` :
//!   `assert_not_impl_any!(TxPacket<'static,'static>: Clone)` dans
//!   `base/io_types.rs` (post `const _: () = assert!(size_of == 120)` block).
//! - `UringUdp: !Sync, !Clone` + `UringUdpBound<'p,'b,S,SS>: !Sync, !Clone`
//!   (post-§172.11.1d.2a Model B refactor — `'c` lifetime supprimé puisque
//!   UringCore est désormais owned par UringUdp.core, plus de `&'c mut
//!   UringCore` borrow à tracker) : `assert_not_impl_any!(... : Sync, Clone)`
//!   dans `io/linux_uring/udp.rs` (juste après
//!   `_assert_impl::<UringUdpBound<...>>()` block).
//!
//! Quality bar §4.3 « Compile-time over runtime, no mirror » : tester le vrai
//! type est strictement plus fort que tester un miroir structurel — un futur
//! `derive(Clone)` réintroduit par erreur sur le VRAI `TxPacket` aurait passé
//! le mirror tout en cassant l'invariant single-owner Slot<Committed>. La
//! régression IMP-A1 est éliminée structurellement.
//!
//! Le seal `slot_state_sealed_extension` reste en trybuild car le test demande
//! une frontière de visibilité « hors-crate » qu'un asserter `static_assertions`
//! ne peut PAS reproduire (intra-crate, `mod sealed` est visible). Pattern
//! §10.5 PLAN-STEP172a.5 + précédent `slot_borrowed_share_into_private.rs`
//! (mods imbriqués reproduisant le `pub(crate)` du vrai code).
//!
//! ## Politique d'échec
//!
//! `t.compile_fail(path)` PASS = fichier refuse de compiler. FAIL = fichier
//! compile (régression). Erreur `.stderr` matchée pour pinpoint le motif :
//! - `slot_state_sealed_extension` : E0603 "module `sealed` is private" OU
//!   E0405 si la résolution path échoue.

#[test]
fn typestate_compile_fail() {
    let t = trybuild::TestCases::new();
    // §172a.2.2 — SlotState: sealed::Sealed bloque l'extension externe.
    t.compile_fail("tests/compile_fail/slot_state_sealed_extension.rs");
}
