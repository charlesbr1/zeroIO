//! Trybuild compile-fail — `SlotState: sealed::Sealed` interdit l'extension externe.
//!
//! ## Contrat §172a.2.2 / §172a.5.7
//!
//! `SlotState` est sealed via `sealed::Sealed: pub` dans un `mod sealed { pub trait
//! Sealed {} }` privé. Les 6 marqueurs autorisés (Reserved / Committed / InFlight /
//! Completed / Borrowed / SharedRead) implémentent `sealed::Sealed` en interne.
//! Aucun crate externe ne peut introduire un nouveau marqueur, garantissant la
//! discipline typestate (Drop dispatch via const associé exhaustif sur les 6
//! variants).
//!
//! ## Pourquoi un miroir standalone
//!
//! `zero_io::base::SlotState` est `pub` mais `sealed::Sealed` est dans
//! un `mod sealed` privé (non `pub`). Reproduction via mods imbriqués :
//! - `mod producer` : simule la crate `charting-transport`. Définit
//!   `pub trait SlotState: producer::sealed::Sealed`. Le sub-mod `sealed` est
//!   privé (pas `pub mod`) → invisible cross-mod.
//! - `fn main()` : simule un crate externe consumer. Ne peut pas atteindre
//!   `producer::sealed::Sealed`, donc impossible d'impl `SlotState` pour un
//!   `ForeignState`.
//!
//! Pattern identique à `slot_borrowed_share_into_private.rs` qui utilise
//! `pub(in crate::inner::definition)` pour simuler `pub(crate)` du vrai code.
//!
//! ## Politique d'échec
//!
//! `t.compile_fail(path)` PASS = ce fichier refuse de compiler. FAIL = ce fichier
//! compile (régression : `pub use sealed::Sealed` ou `pub mod sealed` autoriserait
//! l'extension externe — perte du seal).

mod producer {
    /// `mod sealed` PRIVÉ (pas de `pub`) — invisible hors `mod producer`. Pattern
    /// identique au vrai code `charting-transport/src/base/slot.rs:46` :
    /// `mod sealed { pub trait Sealed {} }` (sans `pub mod`).
    mod sealed {
        pub trait Sealed {}
    }

    /// SlotState mirror — bound `: sealed::Sealed` bloque les impls externes.
    /// `sealed::Sealed` n'est résolvable que dans `mod producer` (path privé).
    pub trait SlotState: sealed::Sealed {
        const IS_KERNEL_OWNED: bool;
    }

    /// Marqueur d'état autorisé — implémente Sealed en interne `mod producer`.
    pub struct Reserved;
    impl sealed::Sealed for Reserved {}
    impl SlotState for Reserved {
        const IS_KERNEL_OWNED: bool = false;
    }
}

/// Tentative externe d'introduire un nouveau marqueur d'état.
struct ForeignState;

// ERREUR attendue : `producer::sealed` est un `mod` privé (pas `pub mod`) →
// `producer::sealed::Sealed` inatteignable hors `mod producer` (E0603 "module
// is private" OU E0405 "cannot find trait"). Conséquence : `SlotState` ne peut
// pas être impl externe (le bound `: sealed::Sealed` est in-impl-able). Le
// trait `SlotState` lui-même est utilisable, mais l'impl externe échoue.
//
// Régression = `pub mod sealed` ou `pub use sealed::Sealed` érigerait Sealed
// `pub`, autorisant l'extension externe — perte du seal §172a.2.2.
impl producer::SlotState for ForeignState {
    const IS_KERNEL_OWNED: bool = false;
}

fn main() {}
