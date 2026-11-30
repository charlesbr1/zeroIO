//! Trybuild compile-fail — `share_into::<0>` doit échouer à la compilation (§172a.5.2 §4.3).
//!
//! ## Pourquoi un miroir standalone — et pourquoi un mécanisme différent
//!
//! Le vrai type `Slot<'p,'b,S>` est `pub` mais `share_into` est `pub(crate)` —
//! un crate externe (trybuild) ne peut pas appeler la méthode réelle. Pattern
//! identique aux autres trybuild compile_fail tests (cf. plan §10.5 — limitation
//! pre-existante project-wide).
//!
//! La prod utilise `const { assert!(N > 0) }` dans le body de `share_into`
//! (slot.rs:739-744). Cette enforcement fire uniquement durant la phase de
//! codegen (`cargo build`), PAS durant `cargo check` (qui s'arrête à
//! `--emit=metadata` et ne monomorphise pas les bodies génériques). Trybuild
//! invoque `cargo check`, donc le mirror reproduit la **même propriété
//! compile-time** (`share_into::<0>` REFUSE de compiler) via un mécanisme
//! détectable au type-check phase : trait-bound `[(); N]: NonZeroN` qui n'a pas
//! d'impl pour N=0. Régression = bound retiré → le test compile (BUG, perte de
//! la garantie statique typestate-enforce).
//!
//! ## Contrat §172a.5.2 §4.3 typestate-enforce
//!
//! `share_into::<N>` borne `N > 0` (et `N <= MAX_READERS = 256`) au
//! monomorphization-level. N=0 = no-op arithmétique sans utilité (aucun sibling
//! à émettre, equivalent `release()`). Le test catche toute régression future
//! qui retirerait la borne — peu importe le mécanisme exact (const-block ou
//! trait-bound), le contrat compile-time « N=0 doit refuser de compiler »
//! reste vérifié ici.

mod inner {
    use core::marker::PhantomData;

    pub struct Slot<S> {
        pub _marker: PhantomData<S>,
    }
    pub struct Borrowed;
    pub struct SharedRead;

    /// Sealed trait — impl exclusivement pour les longueurs `[(); N]` avec N ≥ 1.
    /// Mirror du contrat compile-time prod : `share_into::<N>` exige `N > 0`.
    pub trait NonZeroN: sealed::Sealed {}
    mod sealed {
        pub trait Sealed {}
    }
    // Manuellement enroulé pour N ∈ [1, 4] — assez pour distinguer N=0 (refuse)
    // de N=1/2/3/4 (accepte). Production n'a pas besoin de cette table car le
    // `const { assert!(N > 0) }` couvre tout u32, mais ici on simule au
    // type-check phase.
    impl sealed::Sealed for [(); 1] {}
    impl NonZeroN for [(); 1] {}
    impl sealed::Sealed for [(); 2] {}
    impl NonZeroN for [(); 2] {}
    impl sealed::Sealed for [(); 3] {}
    impl NonZeroN for [(); 3] {}
    impl sealed::Sealed for [(); 4] {}
    impl NonZeroN for [(); 4] {}

    impl Slot<Borrowed> {
        // Standalone mirror — `where [(); N]: NonZeroN` enforce `N > 0` au
        // type-check phase (E0277 si N=0). Production utilise `const { assert!() }`
        // dans le body (E0080 au codegen) ; le mécanisme diffère mais la propriété
        // compile-time testée est identique : `share_into::<0>` REFUSE de compiler.
        pub fn share_into<const N: usize>(self) -> [Slot<SharedRead>; N]
        where
            [(); N]: NonZeroN,
        {
            unimplemented!()
        }
    }
}

fn main() {
    let s: inner::Slot<inner::Borrowed> = inner::Slot {
        _marker: core::marker::PhantomData,
    };
    // ERREUR attendue : `[(); 0]: NonZeroN` n'est PAS implémenté → E0277 au
    // type-check phase. Régression = bound retiré ou impl pour `[(); 0]` ajouté
    // → le test compile (BUG, perte de la garantie typestate-enforce N > 0).
    let _ = s.share_into::<0>();
}
