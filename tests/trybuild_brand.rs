//! Trybuild harness — brand HRTB compile-fail (P-a.3.4, item 172a.2.14).
//!
//! Exécuter via :
//!   `cargo test -p charting-transport --test trybuild_brand`
//!
//! ## Rôle
//!
//! Trybuild compile les fichiers `tests/trybuild/*.rs` et vérifie qu'ils
//! **échouent** à compiler (ou matchent un `.stderr` attendu). Chaque fichier
//! est un crate isolé — la dépendance est via `charting-transport = { path
//! = ".." }` dans le manifest fictif que trybuild génère à la volée. Ici le
//! fichier est purement standalone (aucun import transport) — la propriété
//! testée est le HRTB ghost-cell brand, valable pour n'importe quel
//! `InvariantLifetime<'brand>` Rust, exactement le mécanisme utilisé par
//! `PacketBufPool::with_brand`.
//!
//! ## Politique d'échec
//!
//! `t.compile_fail(path)` PASS = le fichier refuse de compiler. FAIL = le
//! fichier compile (régression : HRTB brand cassé).

#[test]
fn brand_mismatch_refuses_to_compile() {
    // Trybuild instancie un harness de compilation isolé pour chaque `.rs`
    // sous `tests/trybuild/`. Les deux fichiers DOIVENT échouer à compiler —
    // toute régression qui les laisserait passer constitue un bug du pattern
    // ghost-cell brand. `brand_mismatch.rs` couvre `PacketPoolRegion::with_brand`
    // (P-a.3.4) ; `brand_handle_mismatch.rs` couvre `PoolRegionHandle::with_brand`
    // forwarder (172a.5.4 — wrapper newtype `pub` cross-crate).
    let t = trybuild::TestCases::new();
    t.compile_fail("tests/trybuild/brand_mismatch.rs");
    t.compile_fail("tests/trybuild/brand_handle_mismatch.rs");
}
