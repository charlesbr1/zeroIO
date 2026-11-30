//! Trybuild harness — `Slot<S>` Send discipline + API mutation post-commit (P-a.5.1).
//!
//! Exécuter via :
//!   `cargo test -p charting-transport --test trybuild_slot_send`
//!
//! ## Rôle
//!
//! Harness séparé de `trybuild_brand.rs` pour isoler la responsabilité :
//! brand mismatch (HRTB ghost-cell) vs Send discipline typestate. Les 4
//! fichiers couvrent :
//!
//! - `slot_reserved_not_send.rs` — `Slot<Reserved>: !Send`
//! - `slot_committed_not_send.rs` — `Slot<Committed>: !Send`
//! - `slot_completed_not_send.rs` — `Slot<Completed>: !Send`
//! - `write_after_commit.rs` — substitution de `slot_inflight_not_send.rs`
//!   (plan L2442 `write_after_commit.rs`), justification inline dans le
//!   fichier : `Slot<InFlight>` n'a pas de constructeur public, impossible
//!   à instancier depuis un crate externe (trybuild isolé).
//!
//! **`Slot<Borrowed>` NON couvert** : P-a.2.4 établit `unsafe impl Send for
//! Slot<Borrowed>` (cross-thread handler dispatch est un cas d'usage
//! canonique). Un test Borrowed-not-Send compilerait et ferait un faux
//! positif trybuild (= plan explicitement interdit dans le brief).
//!
//! ## Politique d'échec
//!
//! `t.compile_fail(path)` PASS = fichier refuse de compiler. FAIL = fichier
//! compile (régression : Send leaké sur Reserved/Committed/Completed, ou
//! API mut réintroduite sur Committed).

#[test]
fn slot_send_discipline_refuses_to_compile() {
    let t = trybuild::TestCases::new();
    // Send discipline — 3 états user-owned.
    t.compile_fail("tests/trybuild/slot_reserved_not_send.rs");
    t.compile_fail("tests/trybuild/slot_committed_not_send.rs");
    t.compile_fail("tests/trybuild/slot_completed_not_send.rs");
    // Substitution InFlight — API mutation post-commit.
    t.compile_fail("tests/trybuild/write_after_commit.rs");
}
