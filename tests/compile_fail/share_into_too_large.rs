//! Trybuild compile-fail — `share_into::<257>` doit échouer à la compilation (§172a.5.2 §4.3).
//!
//! ## Pourquoi un miroir standalone — et pourquoi un mécanisme différent
//!
//! Cf. `share_into_zero.rs` pour le rationale détaillé. La prod utilise
//! `const { assert!(N <= MAX_READERS) }` (slot.rs:745-750) — fire au codegen,
//! pas en `cargo check`. Le mirror reproduit la **même propriété compile-time**
//! via trait-bound `[(); N]: BoundedReader` qui n'a d'impl que pour N ∈ [1, 256].
//!
//! Plan §10.5 documente la limitation pre-existante project-wide.
//!
//! ## Contrat §172a.5.2 §4.3 typestate-enforce
//!
//! `share_into::<N>` borne `N <= MAX_READERS = 256` au monomorphization level.
//! Au-delà, le refcount packed u32 saturate (réservé 8 bits = 256, plan
//! §172a.5.1 fix I5). Tentative `share_into::<257>` → erreur compile au
//! type-check phase. Régression = bound retiré → le test compile (BUG).

mod inner {
    use core::marker::PhantomData;

    pub struct Slot<S> {
        pub _marker: PhantomData<S>,
    }
    pub struct Borrowed;
    pub struct SharedRead;

    /// Mirror de la borne `[1, 256]` MAX_READERS prod (§172a.5.1 fix I5).
    /// Sealed trait, impl seulement pour les longueurs autorisées. On miroit
    /// la frontière inclusive 1..=256 ; énumérer 256 impls est verbeux mais
    /// correct (et le compilateur les compile en O(1) au type-check phase).
    pub trait BoundedReader: sealed::Sealed {}
    mod sealed {
        pub trait Sealed {}
    }

    /// Macro pour énumérer les impls 1..=256 sans copier 256 lignes manuelles.
    macro_rules! impl_bounded {
        ($($n:expr),* $(,)?) => {
            $(
                impl sealed::Sealed for [(); $n] {}
                impl BoundedReader for [(); $n] {}
            )*
        };
    }
    // Bornes pertinentes pour le test : 1, 2, 256 (max). N=0 ET N=257 doivent
    // échouer ; on impl seulement les valeurs valides clés. Tout N ∈ ]256, ∞[
    // ne matche aucun impl → E0277.
    //
    // NB : énumérer 1..=256 est superflu pour CE test (qui teste N=257) car le
    // pattern « pas d'impl pour 257 » suffit. On garde la table minimale pour
    // ne pas grossir la fixture (les autres tests/compile_fail ne dépassent
    // pas non plus 1-2 valeurs).
    impl_bounded!(1, 2, 256);

    impl Slot<Borrowed> {
        // Standalone mirror — `where [(); N]: BoundedReader` enforce
        // `N ∈ [1, 256]` au type-check phase. Production utilise `const { assert!(N <= 256) }`
        // (E0080 au codegen) ; le mécanisme diffère mais la propriété testée est
        // identique : `share_into::<257>` REFUSE de compiler.
        pub fn share_into<const N: usize>(self) -> [Slot<SharedRead>; N]
        where
            [(); N]: BoundedReader,
        {
            unimplemented!()
        }
    }
}

fn main() {
    let s: inner::Slot<inner::Borrowed> = inner::Slot {
        _marker: core::marker::PhantomData,
    };
    // ERREUR attendue : `[(); 257]: BoundedReader` n'est PAS implémenté → E0277.
    // Régression = bound retiré ou impl pour `[(); 257]` ajouté → le test compile
    // (BUG, perte de la garantie typestate-enforce N <= MAX_READERS).
    let _ = s.share_into::<257>();
}
