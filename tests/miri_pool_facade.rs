//! Miri UB detection — `PacketBufPool` façade + Drop auto-release + stale gen check (P-a.3.4).
//!
//! Exécuter via :
//!   `CARGO_BUILD_JOBS=1 MIRIFLAGS="-Zmiri-tree-borrows" cargo +nightly miri test \`
//!      `-p charting-transport --test miri_pool_facade --features test-mock`
//!
//! ## Mirror-free direct import (§13.8 + §13.11 bundle 2026-04-25)
//!
//! Ces tests d’intégration Miri utilisent directement le code de production.
//! Les items `PacketPoolRegion` + `PacketBufPool` (alias `BenchPacketBufPool`) +
//! `Slot<S>` + `MockBackend` sont promus `#[doc(hidden)] pub` dans
//! `charting-transport/src/base/{...}` par §13.5 D-fix. Le test consomme directement
//! la production via `region.with_brand(|pool| ...)` HRTB + `MockBackend` pour
//! obtenir un `Slot<Completed>` — tout drift atomic-ordering / layout / typestate
//! transitions / Drop auto-release se répercute automatiquement ici.
//!
//! ## Pourquoi Tree Borrows (obligatoire)
//!
//! La façade hérite le même pattern offset-depuis-`self` que `PacketPoolRegion`
//! (P-a.3.3) et `PoolFreeStack` (P-a.2.1) : `slot_ptr(i)` + `slot_state_ptr`
//! (§172a.5.1) + `next_ptr` traversent la frontière sous-champ vers l'allocation englobante.
//! Stacked Borrows restreint la provenance de `&self` au sous-champ et rejette
//! ce pattern ; Tree Borrows accepte via la provenance-comme-arbre. Même
//! rationale que `miri_pool_freestack.rs` / `miri_pool_region.rs`.
//!
//! ## Chemins unsafe couverts (P-a.3.4)
//!
//! - `acquire()` : `try_acquire` (pop Treiber + `next[]` chain) + `slot_ptr` +
//!   `prefetch_slot` + `from_reserved_unchecked` (NonNull<_> fields).
//! - `acquire_bulk` : `bulk_acquire` (pop_bulk chain walk) + `slot_ptr` par slot
//!   + `MaybeUninit::write`.
//! - `release_bulk` : `bulk_release` (bump generations + push_bulk) + `mem::forget`
//!   pour bypass Drop per-slot.
//! - `borrow_from_raw` : bounds check + `slot_ptr` + `from_raw_checked` (validate
//!   generation AcqRel).
//! - Drop auto-release via `Slot::Drop` (blanket `impl<S: SlotState> Drop`) — invoque
//!   `pool_state.as_ref().return_slot` qui fait `fetch_add(Release)` + CAS push.
//! - `MockBackend::drain_completions` → `completed_from_cqe` (pub(crate)) — exerce
//!   le typestate `Completed` côté path drain, stale-gen rejet pré-accès.
//!
//! Les harnesses `loom` sont orthogonaux : miri vérifie UB / aliasing Tree Borrows
//! sur un interleaving séquentiel. Les interleavings multi-thread bulk concurrents
//! sont couverts par `loom_pool_freestack.rs` (P-a.2.5).

use core::alloc::Layout;
use core::mem::MaybeUninit;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};

// Items production promus `#[doc(hidden)] pub` (cf. `base/mod.rs` re-exports).
// `BenchPacketBufPool` = alias `pool_facade::PacketBufPool` pour éviter collision
// avec legacy `base::pool::PacketBufPool` (migration P-a.7.1/7.2).
use zero_io::base::io_types::RecvPacket;
use zero_io::base::mock_backend::MockBackend;
use zero_io::base::{PacketBackend, PacketPoolRegion, Reserved, Slot};

// ── Helper heap-alloc (test-only) ──────────────────────────────────────

// NOTE: heap alloc — test only, région 2 MiB align serait > stack frame.
fn boxed_region<const S: usize, const SS: usize>() -> Box<PacketPoolRegion<S, SS>> {
    let layout = Layout::new::<PacketPoolRegion<S, SS>>();
    // SAFETY : F9-F — POD zéroé valide (AtomicU32/U64=0,
    // UnsafeCell<MaybeUninit> uninit-ready).
    unsafe {
        let raw = std::alloc::alloc_zeroed(layout) as *mut PacketPoolRegion<S, SS>;
        assert!(!raw.is_null(), "alloc_zeroed retourne null");
        Box::from_raw(raw)
    }
}

fn addr() -> SocketAddr {
    SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)), 1234)
}

fn raw_packet(pool_id: u32, slot_idx: u32, generation: u32, len: u16) -> RecvPacket {
    RecvPacket {
        from: addr(),
        to: addr(),
        pool_id,
        slot_idx,
        generation,
        local_if_index: None,
        len,
        segment_size: None,
        listener_id: 0,
        ecn: None,
    }
}

// ═══════════════════════════════════════════════════════════════════════
// M-a.3.4-1 — acquire + Drop roundtrip (auto-release)
// ═══════════════════════════════════════════════════════════════════════

/// Scénario : acquire via façade, Drop auto-release bump generation + re-push
/// sur le Treiber stack. Tree Borrows valide la chaîne `&region` → slot_ptr
/// → NonNull<u8> dans Slot → Drop → `pool_state.as_ref()` → slot_state_ptr (§172a.5.1).
#[test]
fn miri_acquire_drop_roundtrip() {
    let mut region = boxed_region::<4, 32>();
    // SAFETY : F9-D — test mono-threadé, boxed zeroed OK avant init.
    unsafe { region.init() };
    let gen_before = region.free_stack.current_generation(3);
    region.with_brand(|pool| {
        let slot = pool.acquire().expect("acquire");
        assert_eq!(slot.slot_idx(), 3, "LIFO pop = capacity-1 = 3");
        assert_eq!(slot.capacity(), 32, "Slot<Reserved> capacity = SS");
        assert_eq!(slot.pool_id(), region.free_stack.pool_id());
        // Scope exit → Drop auto-release.
    });
    assert_eq!(
        region.free_stack.current_generation(3),
        gen_before.wrapping_add(1),
        "Drop bump generation"
    );
    // Re-pop : slot 3 à nouveau disponible (push via Drop).
    assert_eq!(region.free_stack.try_acquire(), Some(3));
}

// ═══════════════════════════════════════════════════════════════════════
// M-a.3.4-2 — acquire_bulk + release_bulk via façade (mem::forget interne)
// ═══════════════════════════════════════════════════════════════════════

/// Scénario : acquire_bulk multiple slots via façade, puis release_bulk via
/// l'API publique qui consume les Slots et applique `mem::forget` interne pour
/// bypass le Drop per-slot. Tree Borrows vérifie que la séquence acquire/release
/// bulk maintient l'invariant Drop-once : aucun double-release, generation bumpée
/// exactement N fois sur le path bulk_release.
#[test]
fn miri_bulk_acquire_release_cycle() {
    let mut region = boxed_region::<4, 32>();
    // SAFETY : F9-D — idem.
    unsafe { region.init() };
    region.with_brand(|pool| {
        // acquire_bulk 3 slots — exerce `pop_bulk_with_next` walk + slot_ptr × 3.
        let mut out: [MaybeUninit<Slot<'_, '_, Reserved>>; 3] =
            [const { MaybeUninit::uninit() }; 3];
        let n = pool.acquire_bulk(&mut out, 3);
        assert_eq!(n, 3, "pool plein → 3 slots acquis");
        // Capture slot_idx + generation pour assertion post-release.
        let mut slots: Vec<Slot<'_, '_, Reserved>> = Vec::with_capacity(n);
        // NOTE: heap alloc — test only, construction d'IntoIterator typé pour release_bulk.
        let mut idx_gen: [(u32, u32); 3] = [(0, 0); 3];
        for (i, slot_slot) in out.iter_mut().take(n).enumerate() {
            // SAFETY : F9-D — out[..n] initialisés par acquire_bulk.
            let s = unsafe { slot_slot.assume_init_read() };
            idx_gen[i] = (
                s.slot_idx(),
                region.free_stack.current_generation(s.slot_idx()),
            );
            slots.push(s);
        }
        // release_bulk : 1 CAS amorti via `bulk_release`, mem::forget interne désactive Drop per-slot.
        pool.release_bulk(slots);
        // Generations bumpées exactement 1× chacune (pas de double-Drop).
        for (idx, gen_before) in idx_gen {
            assert_eq!(
                region.free_stack.current_generation(idx),
                gen_before.wrapping_add(1),
                "release_bulk bump gen[{}] exactement 1×",
                idx
            );
        }
        // Les 3 slots sont à nouveau disponibles.
        assert!(pool.acquire().is_some());
        assert!(pool.acquire().is_some());
        assert!(pool.acquire().is_some());
    });
}

// ═══════════════════════════════════════════════════════════════════════
// M-a.3.4-3 — borrow_from_raw avec stale gen rejette proprement (no UAF)
// ═══════════════════════════════════════════════════════════════════════

/// Scénario : acquire → Drop (bump gen) → borrow_from_raw avec gen captured
/// pré-Drop → None. Tree Borrows vérifie qu'aucun access via `ptr` stale ne
/// survient une fois `Slot` releasé : le check `validate_generation` AcqRel
/// intercept avant tout accès au backing memory.
#[test]
fn miri_borrow_from_raw_stale_gen_no_uaf() {
    let mut region = boxed_region::<2, 32>();
    // SAFETY : F9-D — idem.
    unsafe { region.init() };
    let pool_id = region.free_stack.pool_id();
    // Capture gen fresh avant acquire/drop cycle.
    let captured_gen = region.free_stack.current_generation(1);
    region.with_brand(|pool| {
        let mut slot = pool.acquire().expect("acquire");
        assert_eq!(slot.slot_idx(), 1);
        // Écrit dans le slot pour exercer le chemin NonNull access (write_from public API).
        slot.write_from(&[0xAA; 16]);
        // Drop fin de scope → gen bumpée.
    });
    assert_eq!(region.free_stack.current_generation(1), 1);
    // Tentative borrow avec gen stale.
    region.with_brand(|pool| {
        let rp = raw_packet(pool_id, 1, captured_gen, 16);
        assert!(
            pool.borrow_from_raw(&rp).is_none(),
            "stale gen doit rejeter"
        );
    });
    // Pas d'accès au backing → pas d'UAF. Tree Borrows confirme le check pré-accès.
}

// ═══════════════════════════════════════════════════════════════════════
// M-a.3.4-4 — completed_from_cqe-like stale gen via MockBackend drain
// ═══════════════════════════════════════════════════════════════════════

/// Scénario : MockBackend exerce `completed_from_cqe` (pub(crate) interne) via
/// `drain_completions`. Le scénario force une stale gen entre submit et drain
/// (`return_slot` hors-bande) ; le drain doit rejeter via `validate_generation`
/// AcqRel sans construire de `Slot<Completed>` alias sur le ptr stale. Couvre
/// explicitement le typestate `Completed` côté coverage clarté (orchestrator §6
/// matrix - typestate transitions touched). Même provenance offset-from-self +
/// validate_generation que le chemin Borrowed testé en M-a.3.4-3.
#[test]
fn miri_completed_from_cqe_stale_gen_no_uaf() {
    let mut region = boxed_region::<2, 32>();
    // SAFETY : F9-D — idem.
    unsafe { region.init() };
    region.with_brand(|pool| {
        let mut backend = MockBackend::new(pool);
        let mut slot = pool.acquire().expect("acquire");
        slot.write_from(&[0; 4]);
        let slot_idx = slot.slot_idx();
        let gen_at_submit = region.free_stack.current_generation(slot_idx);
        match slot.commit(4).submit(&mut backend, ()) {
            Ok(()) => {}
            Err(_) => panic!("Ok attendu"),
        }
        // Force gen bump hors-bande — simule un cycle acquire/release parasite.
        region
            .free_stack
            .return_slot(slot_idx, gen_at_submit)
            .expect("Ok pre-wraparound");
        // Drain : la gen capturée dans pending est maintenant stale → completed_from_cqe rejette.
        let mut delivered = 0usize;
        backend.drain_completions(|completed| {
            delivered += 1;
            // Drop auto-release (path Completed).
            drop(completed);
        });
        assert_eq!(delivered, 0, "stale gen → aucune delivery");
        assert_eq!(
            backend.orphans, 1,
            "stale gen rejeté pour Completed (path CQE drain)"
        );
    });
}

// ═══════════════════════════════════════════════════════════════════════
// M-a.3.4-5 — completed_from_cqe happy path via MockBackend (typestate coverage)
// ═══════════════════════════════════════════════════════════════════════

/// Scénario complémentaire : drain_completions avec gen fresh → `Slot<Completed>`
/// construit sans UB. Couvre le path Completed happy avant son release final.
/// Tree Borrows valide l'exposition `as_slice()` du Slot<Completed> via le ptr
/// kernel-written (DMA simulée).
#[test]
fn miri_completed_from_cqe_fresh_gen_constructs_slot() {
    let mut region = boxed_region::<2, 32>();
    // SAFETY : F9-D — idem.
    unsafe { region.init() };
    region.with_brand(|pool| {
        let mut backend = MockBackend::new(pool);
        let mut slot = pool.acquire().expect("acquire");
        slot.write_from(&[0; 16]);
        let slot_idx = slot.slot_idx();
        match slot.commit(16).submit(&mut backend, ()) {
            Ok(()) => {}
            Err(_) => panic!("Ok attendu"),
        }
        // Simule DMA kernel sur le 1er slot pending.
        backend.simulate_dma_write(0xCD);
        let mut delivered = 0usize;
        backend.drain_completions(|completed| {
            assert_eq!(completed.as_slice()[0], 0xCD, "payload kernel visible");
            assert_eq!(completed.len(), 16);
            assert_eq!(completed.slot_idx(), slot_idx);
            delivered += 1;
            // Drop auto-release exerce path Completed → return_slot.
        });
        assert_eq!(delivered, 1);
        assert_eq!(backend.orphans, 0);
    });
}
