//! Miri UB detection — `Slot<S>` Drop auto-release + `ManuallyDrop` submit bypass (P-a.2.4).
//!
//! Exécuter via :
//!   `CARGO_BUILD_JOBS=1 MIRIFLAGS="-Zmiri-tree-borrows" cargo +nightly miri test \`
//!      `-p charting-transport --test miri_slot_drop --features test-mock`
//!
//! ## Mirror-free direct import (§13.8 + §13.11 bundle 2026-04-25)
//!
//! Ces tests d’intégration Miri utilisent directement le code de production.
//! Les items `PacketPoolRegion` + `Slot<S>` + `MockBackend` sont promus
//! `#[doc(hidden)] pub` dans `charting-transport/src/base/{...}` par §13.5 D-fix.
//! Le test consomme directement la production via `region.with_brand(|pool| ...)` HRTB
//! pour les 4 scenarios (M4 utilise `thread::scope` + `Slot<Borrowed>: Send` pour
//! `'p, 'b` non-`'static` — pas besoin de `as_static_pool`+`Box::leak` qui seraient
//! TB-rejected sur reclaim, cf. unit tests `pool_facade::tests::as_static_pool*`
//! même symptôme côté prod). Tout drift Drop dispatch const `IS_KERNEL_OWNED` /
//! typestate transitions / Send marker se répercute automatiquement ici.
//!
//! ## Pourquoi Tree Borrows (obligatoire)
//!
//! Même motif qu'en `miri_pool_freestack.rs` : le pattern offset-depuis-`self`
//! `(self as *const u8).add(offset)` dans `PoolFreeStack::slot_state_ptr` (§172a.5.1) /
//! `next_ptr` (appelé depuis `return_slot` côté Drop) traverse la frontière de
//! sous-champ pour adresser les arrays `slot_state`/`next` qui vivent dans
//! l'allocation englobante (`PacketPoolRegion`). Stacked Borrows rejette la
//! provenance enfant→parent ; Tree Borrows l'accepte.
//!
//! ## Chemins `unsafe` couverts
//!
//! 1. `Drop for Slot<'p, 'b, S: SlotState>` blanket — dispatch via `const`
//!    associé `IS_KERNEL_OWNED` pour contourner E0366.
//! 2. `unsafe impl<'p, 'b> Send for Slot<'p, 'b, Borrowed>` — cross-thread move
//!    (compile-time only ; le scenario miri valide l'absence d'UB sur le drop
//!    cross-thread via un spawn + join).
//! 3. `ManuallyDrop::new(self)` dans `Slot<Committed>::submit` Ok path —
//!    bypass du Drop auto-release.
//!
//! ## Scopes (4 scenarios)
//!
//! - M1 : drop `Slot<Reserved>` → generation bump + re-push.
//! - M2 : submit Ok → ManuallyDrop → generation NON bumpée.
//! - M3 : submit Err → Slot rendu, drop au scope exit → generation bumpée.
//! - M4 : `Slot<Borrowed>` cross-thread move + drop sur worker → pas d'UB.

use core::alloc::Layout;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};

// Items production promus `#[doc(hidden)] pub` (cf. `base/mod.rs` re-exports).
use zero_io::base::io_types::RecvPacket;
use zero_io::base::mock_backend::MockBackend;
use zero_io::base::{PacketBackend, PacketPoolRegion};

// ── Helper heap-alloc (test-only) ──────────────────────────────────────

// NOTE: heap alloc — test only, région 2 MiB align serait > stack frame.
fn boxed_region<const S: usize, const SS: usize>() -> Box<PacketPoolRegion<S, SS>> {
    let layout = Layout::new::<PacketPoolRegion<S, SS>>();
    // SAFETY : F9-F — POD zéroé valide.
    unsafe {
        let raw = std::alloc::alloc_zeroed(layout) as *mut PacketPoolRegion<S, SS>;
        assert!(!raw.is_null(), "alloc_zeroed retourne null");
        Box::from_raw(raw)
    }
}

fn addr() -> SocketAddr {
    SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)), 1234)
}

// ═══════════════════════════════════════════════════════════════════════
// M1 — Drop Slot<Reserved> → generation bump + re-push
// ═══════════════════════════════════════════════════════════════════════

/// Exerce le Drop blanket P-a.2.4 sur `Slot<Reserved>`. Le path `unsafe`
/// traverse : `Drop::drop` → `pool_state.as_ref()` (NonNull dereference)
/// → `PoolFreeStack::return_slot` (generation Release + Treiber push avec
/// offset arithmetic). Tree Borrows valide la provenance enfant→parent.
#[test]
fn miri_drop_reserved_triggers_return_slot() {
    let mut region = boxed_region::<2, 64>();
    // SAFETY : F9-D — test mono-threadé, boxed zeroed OK avant init.
    unsafe { region.init() };
    region.with_brand(|pool| {
        let slot = pool.acquire().expect("acquire slot");
        let slot_idx = slot.slot_idx();
        let gen_before = region.free_stack.current_generation(slot_idx);
        // Drop à la fin du scope.
        drop(slot);
        assert_eq!(
            region.free_stack.current_generation(slot_idx),
            gen_before.wrapping_add(1),
            "Drop Reserved bump la generation"
        );
        assert_eq!(
            region.free_stack.try_acquire(),
            Some(slot_idx),
            "Drop Reserved re-push sur le stack"
        );
    });
}

// ═══════════════════════════════════════════════════════════════════════
// M2 — submit Ok (ManuallyDrop bypass) → Drop NON déclenché
// ═══════════════════════════════════════════════════════════════════════

/// Exerce le chemin Ok de `Slot<Committed>::submit` : backend succès → caller
/// fait `let _ = ManuallyDrop::new(self)` (interne). Le Drop auto-release NE
/// doit PAS s'exécuter (kernel owns sémantiquement, état InFlight). Miri
/// vérifie qu'aucun pointeur n'est déréférencé après le ManuallyDrop + pas
/// d'UB sur le forget.
#[test]
fn miri_submit_ok_path_skips_drop_via_manuallydrop() {
    let mut region = boxed_region::<2, 64>();
    // SAFETY : F9-D — idem M1.
    unsafe { region.init() };
    region.with_brand(|pool| {
        let mut backend = MockBackend::new(pool);
        let mut slot = pool.acquire().expect("acquire slot");
        slot.write_from(&[0; 16]);
        let slot_idx = slot.slot_idx();
        let gen_before = region.free_stack.current_generation(slot_idx);
        // Ok path : ManuallyDrop bypass interne — code prod `slot.rs::submit`.
        match slot.commit(16).submit(&mut backend, ()) {
            Ok(()) => {}
            Err(_) => panic!("backend vide → Ok attendu"),
        }
        assert_eq!(
            region.free_stack.current_generation(slot_idx),
            gen_before,
            "ManuallyDrop bypass : generation inchangée (kernel owns)"
        );
        // Cleanup : drain le pending pour libérer le slot kernel-owned.
        backend.drain_completions(|completed| {
            drop(completed);
        });
    });
}

// ═══════════════════════════════════════════════════════════════════════
// M3 — submit Err → Slot rendu → drop au scope exit → generation bumpée
// ═══════════════════════════════════════════════════════════════════════

/// Exerce le chemin Err de `Slot<Committed>::submit` : backend saturé → retour
/// `Err((self, io::Error))`. Caller drop `self` au scope exit → Drop auto-release
/// re-push. Miri valide qu'aucune UAF n'apparaît entre le submit_slot Err et le
/// Drop final (ownership reste user-side tout au long).
#[test]
fn miri_submit_err_path_returns_slot_and_drops() {
    // Pool capacité > MOCK_BACKEND_PENDING_CAP=64 pour saturer la file pending sans épuiser le pool.
    let mut region = boxed_region::<80, 16>();
    // SAFETY : F9-D — idem M1.
    unsafe { region.init() };
    region.with_brand(|pool| {
        let mut backend = MockBackend::new(pool);
        // Sature la file pending (64 entrées) avant le test path Err.
        for _ in 0..64 {
            let mut s = pool.acquire().expect("pool plein");
            s.write_from(&[0; 1]);
            match s.commit(1).submit(&mut backend, ()) {
                Ok(()) => {}
                Err(_) => panic!("slot < cap pending"),
            }
        }
        // Now backend pending = 64 (full). Next submit → Err.
        let mut s_over = pool.acquire().expect("slot extra");
        let slot_idx = s_over.slot_idx();
        let gen_before = region.free_stack.current_generation(slot_idx);
        s_over.write_from(&[0; 1]);
        let committed = s_over.commit(1);
        let (slot_back, e) = match committed.submit(&mut backend, ()) {
            Ok(()) => panic!("file pleine → Err attendu"),
            Err(ret) => ret,
        };
        assert_eq!(e.kind(), std::io::ErrorKind::WouldBlock);
        assert_eq!(slot_back.slot_idx(), slot_idx);
        // Drop slot_back → auto-release.
        drop(slot_back);
        assert_eq!(
            region.free_stack.current_generation(slot_idx),
            gen_before.wrapping_add(1),
            "Err path : Drop du Slot rendu bump la generation"
        );
        // Cleanup : drain pending pour libérer les 64 slots kernel-owned.
        backend.drain_completions(|completed| {
            drop(completed);
        });
    });
}

// ═══════════════════════════════════════════════════════════════════════
// M4 — Slot<Borrowed> cross-thread move + drop sur worker → pas d'UB
// ═══════════════════════════════════════════════════════════════════════

/// Exerce `unsafe impl Send for Slot<'_, '_, Borrowed>` en bougeant un
/// `Slot<Borrowed>` (HRTB-branded) vers un worker scope-thread + join. Le
/// worker drop le slot → return_slot cross-thread. Miri vérifie :
/// (i) le NonNull cross-thread n'entraîne pas d'UB sous Tree Borrows,
/// (ii) le store Release côté worker + load Acquire côté main (post-join)
/// synchronise correctement la generation.
///
/// **Pattern `thread::scope` (pas `Box::leak` + `as_static_pool`)** : le
/// scope-thread garantit que tous les threads spawnés finissent avant le retour
/// de `with_brand` — donc `'p` (region borrow) et `'b` (brand fresh) restent
/// valides pendant toute la durée du worker, même sans `'static`. `Slot<Borrowed>`
/// est `Send` pour tout `'p, 'b` (cf. `impl<'p, 'b> Send for Slot<'p, 'b,
/// Borrowed>`) — pas besoin de dégrader à `'static` via `as_static_pool` (qui
/// génère un Box::leak/from_raw cycle TB-rejected, cf. unit tests
/// `pool_facade.rs::tests::as_static_pool*` même comportement attendu prod).
#[test]
fn miri_slot_borrowed_send_drops_on_worker() {
    let mut region = boxed_region::<2, 64>();
    // SAFETY : F9-D — idem M1.
    unsafe { region.init() };
    let pool_id = region.free_stack.pool_id();
    region.with_brand(|pool| {
        // Acquire un slot, capture (idx, gen) frais.
        let acquired = pool.acquire().expect("acquire");
        let slot_idx = acquired.slot_idx();
        let gen_before = region.free_stack.current_generation(slot_idx);
        // Drop le Reserved pour libérer le slot dans le Treiber stack ; on
        // recapture immédiatement la même slot via borrow_from_raw avec gen bumpée.
        drop(acquired);
        let gen_post_drop = region.free_stack.current_generation(slot_idx);
        assert_eq!(gen_post_drop, gen_before.wrapping_add(1));

        // Construct Slot<Borrowed> via borrow_from_raw avec gen fresh post-drop.
        // borrow_from_raw NE consulte PAS le Treiber stack (cf. doc P-a.3.4 §SAFETY.4) :
        // c'est la responsabilité caller de garantir single-owner ; ici on simule
        // le path RX backend qui aurait reçu un descripteur kernel post-DMA.
        let rp = RecvPacket {
            from: addr(),
            to: addr(),
            pool_id,
            slot_idx,
            generation: gen_post_drop,
            local_if_index: None,
            len: 16,
            segment_size: None,
            listener_id: 0,
            ecn: None,
        };
        let borrowed = pool
            .borrow_from_raw(&rp)
            .expect("fresh gen → borrow_from_raw OK");

        // `thread::scope` garantit que le worker termine avant le retour du closure
        // — `'p` (region borrow) + `'b` (brand) restent valides pendant tout le
        // drop côté worker. Pas besoin de `'static` via `as_static_pool`.
        std::thread::scope(|s| {
            s.spawn(move || {
                // Worker drop le slot → Drop::drop → return_slot cross-thread.
                drop(borrowed);
            })
            .join()
            .expect("worker join");
        });

        // Post-join : Acquire load sur generation côté main observe le bump.
        assert_eq!(
            region.free_stack.current_generation(slot_idx),
            gen_post_drop.wrapping_add(1),
            "Drop cross-thread bump la generation"
        );
    });
}
