//! Trybuild compile-fail — brand HRTB refuse la cross-brand confusion (P-a.3.4, item 172a.2.14).
//!
//! Reproduit en isolation le pattern ghost-cell utilisé par `PacketBufPool` /
//! `PacketPoolRegion` dans `charting-transport::base::pool_facade`. Le vrai
//! `PacketBufPool<'_, 'brand, S, SS>` reste `pub(crate)` (coexistence avec le
//! legacy non-générique `base::pool::PacketBufPool` jusqu'à P-a.7.1/7.2), donc
//! la propriété est validée ici via une mini-version autonome du pattern —
//! même mécanisme : `InvariantLifetime<'brand>` + `for<'brand> FnOnce` HRTB.
//!
//! ## Ce qui doit échouer à compiler
//!
//! Deux appels `with_brand` imbriqués produisent deux `'brand` invariants
//! distincts. Tenter d'utiliser un `BrandedHandle<'brand_a>` à l'intérieur
//! du closure `'brand_b` est rejeté — le compilateur ne peut unifier les
//! deux brands (invariance stricte via `fn(&'a ()) -> &'a ()`).

use core::marker::PhantomData;

/// Reproduit `InvariantLifetime<'brand>` de `base::slot` (P-a.2.2).
/// `fn(T) -> U` : contravariant ∘ covariant = invariant.
struct InvariantLifetime<'a>(PhantomData<fn(&'a ()) -> &'a ()>);

/// Reproduit `PacketBufPool<'p, 'brand, …>` : réduit à l'essentiel pour la démo.
/// Porte le brand ghost-cell invariant via `PhantomData<InvariantLifetime<'brand>>`.
struct Pool<'brand> {
    _brand: PhantomData<InvariantLifetime<'brand>>,
}

/// Reproduit `Slot<'p, 'brand, S>` : juste le brand ghost-cell pour le test.
struct Handle<'brand> {
    _brand: PhantomData<InvariantLifetime<'brand>>,
}

impl<'brand> Pool<'brand> {
    /// Acquiert un `Handle<'brand>` avec le même brand que le pool.
    fn acquire(&self) -> Handle<'brand> {
        Handle {
            _brand: PhantomData,
        }
    }

    /// Release — prend un `Handle<'brand>` avec le MÊME brand. Cross-brand = compile error.
    fn release(&self, _h: Handle<'brand>) {}
}

/// Reproduit `PacketPoolRegion::with_brand` HRTB. Chaque appel produit un `'brand`
/// invariant frais — impossible à échapper hors du closure.
struct Region;

impl Region {
    fn with_brand<R, F>(&self, f: F) -> R
    where
        F: for<'brand> FnOnce(&Pool<'brand>) -> R,
    {
        let pool = Pool {
            _brand: PhantomData,
        };
        f(&pool)
    }
}

fn main() {
    let region_a = Region;
    let region_b = Region;
    // Cross-brand release : un `Handle` acquis via `region_a.with_brand`
    // ne peut pas être release'd via `region_b.with_brand` (brand mismatch).
    region_a.with_brand(|pool_a| {
        let h_a = pool_a.acquire();
        region_b.with_brand(|pool_b| {
            // ERREUR attendue : `pool_b.release(h_a)` — `h_a: Handle<'brand_a>` vs
            // `release` sur `Pool<'brand_b>` attend `Handle<'brand_b>`. Les deux
            // brands sont invariants et distincts (deux with_brand calls), le
            // compilateur rejette.
            pool_b.release(h_a);
        });
    });
}
