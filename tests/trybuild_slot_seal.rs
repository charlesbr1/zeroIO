//! Trybuild harness — `Slot<SharedRead>` seal discipline (§172a.5.2 §2.6).
//!
//! Exécuter via :
//!   `cargo test -p charting-transport --test trybuild_slot_seal`
//!
//! ## Rôle
//!
//! Harness séparé de `trybuild_slot_send.rs` (P-a.5.1 Send discipline) pour
//! isoler la responsabilité §172a.5.2 : seal du multi-reader fanout. Les 8
//! fichiers couvrent (5 baseline + 3 NEW 172a.5.2 fix) :
//!
//! - `slot_shared_not_clone_externally.rs` — `Slot<SharedRead>: !Clone`
//!   (§2.5 Design C : convergence refcount via `share_into::<N>` exclusif).
//! - `slot_borrowed_share_into_private.rs` — `share_into` est `pub(crate)`,
//!   inaccessible crate-externe (§2.6 Q3 sealed visibility triad).
//! - `slot_shared_no_commit.rs` — Slot<SharedRead> est terminal post-Borrowed,
//!   aucune transition d'état (commit refused).
//! - `slot_shared_no_submit.rs` — idem, submit refused (RX-only, kernel ne
//!   reprend pas ownership post-share).
//! - `slot_reserved_no_share.rs` — share_into exclusif à Borrowed, jamais
//!   exposé sur Reserved (RX path discipline).
//! - `slot_shared_not_sync.rs` (172a.5.2 fix I2) — `Slot<SharedRead>: !Sync`
//!   (§2.6 NO Sync — multi-threads peuvent Drop différents siblings, jamais
//!   share `&Slot<SharedRead>` cross-thread).
//! - `share_into_zero.rs` (172a.5.2 fix I5) — `share_into::<0>` const-block
//!   reject E0080 (§4.3 typestate-enforce).
//! - `share_into_too_large.rs` (172a.5.2 fix I5) — `share_into::<257>`
//!   const-block reject E0080 (N > MAX_READERS=256).
//!
//! ## Pourquoi des miroirs standalone
//!
//! `Slot<'p, 'b, S>` est `pub` mais tous ses constructeurs (`from_*_checked`,
//! `share_into`) sont `pub(crate)` — un crate externe (trybuild = crate isolé)
//! ne peut pas matérialiser un `Slot<…>` réel. Pattern identique à
//! `trybuild/slot_*_not_send.rs` (P-a.5.1) : reproduction de la discipline
//! typestate en isolation. Le mécanisme compile-time testé est strictement
//! identique au vrai type (absence de méthode / absence de Clone). Plan §10.5
//! documente la limitation pre-existante project-wide.
//!
//! ## Politique d'échec
//!
//! `t.compile_fail(path)` PASS = fichier refuse de compiler. FAIL = fichier
//! compile (régression : Clone réintroduit, transition d'état ajoutée par
//! erreur, visibilité élargie hors `pub(crate)`).

#[test]
fn trybuild_slot_seal() {
    let t = trybuild::TestCases::new();
    // §2.5 Design C — Clone non-impl'd sur SharedRead.
    t.compile_fail("tests/compile_fail/slot_shared_not_clone_externally.rs");
    // §2.6 Q3 sealed visibility triad — share_into pub(crate).
    t.compile_fail("tests/compile_fail/slot_borrowed_share_into_private.rs");
    // §2.6 — SharedRead terminal, aucune transition d'état.
    t.compile_fail("tests/compile_fail/slot_shared_no_commit.rs");
    t.compile_fail("tests/compile_fail/slot_shared_no_submit.rs");
    // §2.6 — share_into exclusif Borrowed, jamais Reserved.
    t.compile_fail("tests/compile_fail/slot_reserved_no_share.rs");
    // §2.6 NO Sync — 172a.5.2 fix I2.
    t.compile_fail("tests/compile_fail/slot_shared_not_sync.rs");
    // §4.3 const-block bound enforcement — 172a.5.2 fix I5.
    t.compile_fail("tests/compile_fail/share_into_zero.rs");
    t.compile_fail("tests/compile_fail/share_into_too_large.rs");
}
