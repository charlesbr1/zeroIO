//! §172a.5.3 fix C-I3 — helper test partagé `boxed_region`.
//!
//! Promotion du pattern `boxed_region<S, SS>` dupliqué 4× (udp.rs / pool_facade.rs /
//! pool_region.rs / mock_backend.rs) vers une source unique partagée pour éviter
//! les divergences entre les copies.
//!
//! ## Pourquoi alloc_zeroed ?
//!
//! `PacketPoolRegion<S, SS>` est aligné 2 MiB et trop gros pour la stack ; les
//! tests qui montent un pool branded ont besoin d'une instance heap pré-zéroée
//! avant `init()`. Le pattern reste sur `alloc_zeroed` + `Box::from_raw` —
//! MSRV 1.79 stable, pas de dépendance sur `Box::new_zeroed` (1.82+).
//!
//! ## SAFETY F9-F (POD zéroé valide)
//!
//! `PacketPoolRegion` est POD-structurel : `AtomicU32`/`AtomicU64` zéroés sont
//! l'état initial valide ; `UnsafeCell<MaybeUninit<u8>>` accepte zero-init ;
//! `PoolFreeStack` zéroé = état pré-init avec `capacity=0`/`offsets=0` attendant
//! `init()`. `alloc_zeroed` garantit la zéro-initialisation ; `Box::from_raw`
//! prend l'ownership via le global allocator avec `Layout::new::<T>()`.

// Saga 3 (§172.11.1d.6b bench-fixture promotion fix-batch) : module
// gate widened from `#![cfg(test)]` to `#![cfg(any(test, feature =
// "test-mock"))]` so benches can consume the helpers via the
// `test-mock` feature gate. `#[doc(hidden)] pub` masks the API
// surface from rustdoc while making it reachable from the benches
// crate boundary. Sister-shape with `pool_facade.rs::bench_set_generation`
// pattern (cf. base/pool_facade.rs:464-477).
#![cfg(any(test, feature = "test-mock"))]

use core::alloc::Layout;

use crate::base::pool_region::PacketPoolRegion;

// NOTE: heap alloc — test-only, taille région > 2 MiB align stack-impossible.
#[doc(hidden)]
pub fn boxed_region<const S: usize, const SS: usize>() -> Box<PacketPoolRegion<S, SS>> {
    let layout = Layout::new::<PacketPoolRegion<S, SS>>();
    // SAFETY : F9-F — POD zéroé valide (AtomicU32/U64 = 0,
    // `UnsafeCell<MaybeUninit>` uninit-friendly, `PoolFreeStack` zéroé
    // = pré-init capacity=0/offsets=0).
    unsafe {
        let raw = std::alloc::alloc_zeroed(layout) as *mut PacketPoolRegion<S, SS>;
        // §172a.5.3 fix I6 : conformité idiome Rust — `alloc_zeroed`
        // retourne `null` en cas d'OOM, doit déclencher
        // `handle_alloc_error(layout)` (panique structurée + abort si
        // configurée) plutôt qu'un `assert!` qui truffe la trace OOM.
        if raw.is_null() {
            std::alloc::handle_alloc_error(layout);
        }
        Box::from_raw(raw)
    }
}

/// §172.4 Step 7 — Helper test partagé : `TieredPayloadPool` minimal
/// (small + large tier) pour les tests `register_buffers` / PBR /
/// `apply_uring_resources`. Promu depuis `tiny_tiered_pool` (mod.rs:1269)
/// et `tiny_payload_pool` (udp.rs:5286) pour éliminer la duplication
/// E-I3 (cf. project guidelines §0.1 simplicité avant rule-of-3 matures).
///
/// Paramètres explicites : permet aux tests d'override `(slot_count,
/// slot_size)` selon leur besoin (mod.rs needs `4×1024 + 2×4096`,
/// udp.rs needs `2×256 + 1×1024`).
///
/// Saga 34 — Le `#[cfg(any(test, feature = "test-mock"))]` au fn-level est
/// REDONDANT avec le gate au mod-level (mod.rs L25 + L59) ; il sert ici
/// à rendre l'awk de `audit-panic-callsites.sh --exclude-tests` détecter
/// le bloc comme test-code (l'awk scanne fichier-par-fichier et ne voit
/// pas les gates cross-fichier dans mod.rs). Sans cet attribut, le
/// `.expect()` interne compterait comme prod-callsite.
#[cfg(any(test, feature = "test-mock"))]
#[doc(hidden)]
pub fn tiny_tiered_pool(
    small_count: usize,
    small_size: usize,
    large_count: usize,
    large_size: usize,
) -> std::sync::Arc<crate::base::pool::TieredPayloadPool> {
    use crate::io::linux_uring::capabilities::KernelCapabilities;
    std::sync::Arc::new(
        crate::base::pool::TieredPayloadPool::new(
            crate::base::pool::PayloadPoolConfig {
                slot_count: small_count,
                slot_size: small_size,
                ..Default::default()
            },
            crate::base::pool::PayloadPoolConfig {
                slot_count: large_count,
                slot_size: large_size,
                ..Default::default()
            },
            &KernelCapabilities::default(),
        )
        .expect("tiny_tiered_pool: test config valid"),
    )
}
