//! Trybuild compile-fail — `PoolRegionHandle::with_brand` HRTB refuse cross-brand confusion (172a.5.4).
//!
//! ## Pourquoi un miroir standalone
//!
//! `PacketBufPool<'p, 'brand, S, SS>` reste `pub(crate)` à `charting-transport`
//! (plan §2.3 DR-3 E.2) ; un crate externe trybuild ne peut donc pas nommer
//! ce type pour reproduire le test directement. Pattern identique à
//! `brand_mismatch.rs` (P-a.3.4) et `slot_reserved_not_send.rs` (P-a.5.1) :
//! reproduire en isolation le mécanisme HRTB ghost-cell — la propriété
//! testée (`InvariantLifetime<'brand>` + `for<'brand> FnOnce`) est
//! strictement la même que celle qu'embarque `PoolRegionHandle::with_brand`.
//!
//! ## Ce qui doit échouer à compiler
//!
//! Reproduit la composition `Handle → with_brand → BrandedPool`. Tenter
//! d'utiliser un `BrandedItem<'brand_a>` à l'intérieur du closure `'brand_b`
//! est rejeté : invariance stricte `fn(&'a ()) -> &'a ()` empêche d'unifier
//! deux `'brand` distincts produits par deux appels `with_brand` séparés.
//! Si ce fichier compile, le HRTB de `PoolRegionHandle::with_brand` est cassé.

use core::marker::PhantomData;

/// Reproduit `InvariantLifetime<'brand>` (cf. `base::slot`).
struct InvariantLifetime<'a>(PhantomData<fn(&'a ()) -> &'a ()>);

/// Reproduit `PacketBufPool<'p, 'brand, …>` réduit à l'essentiel.
struct BrandedPool<'brand> {
    _brand: PhantomData<InvariantLifetime<'brand>>,
}

/// Reproduit `Slot<'p, 'brand, S>` minimal.
struct BrandedItem<'brand> {
    _brand: PhantomData<InvariantLifetime<'brand>>,
}

impl<'brand> BrandedPool<'brand> {
    fn acquire(&self) -> BrandedItem<'brand> {
        BrandedItem {
            _brand: PhantomData,
        }
    }

    /// Release exige le MÊME brand que la pool. Cross-brand = compile error.
    fn release(&self, _h: BrandedItem<'brand>) {}
}

/// Reproduit `PoolRegionHandle` newtype + `with_brand` HRTB forwarder.
struct Handle;

impl Handle {
    fn with_brand<R, F>(&self, f: F) -> R
    where
        F: for<'brand> FnOnce(&BrandedPool<'brand>) -> R,
    {
        let pool = BrandedPool {
            _brand: PhantomData,
        };
        f(&pool)
    }
}

fn main() {
    let handle_a = Handle;
    let handle_b = Handle;
    // Cross-brand release : un `BrandedItem` acquis via `handle_a.with_brand`
    // ne peut pas être release'd via `handle_b.with_brand` (brand mismatch).
    handle_a.with_brand(|pool_a| {
        let item_a = pool_a.acquire();
        handle_b.with_brand(|pool_b| {
            // ERREUR attendue : `pool_b.release(item_a)` — `item_a:
            // BrandedItem<'brand_a>` vs `release` sur `BrandedPool<'brand_b>`
            // attend `BrandedItem<'brand_b>`. Les deux brands sont invariants
            // et distincts (deux with_brand calls), le compilateur rejette.
            pool_b.release(item_a);
        });
    });
}
