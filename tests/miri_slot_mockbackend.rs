//! Miri UB detection — `Slot<S>` end-to-end cycle via `MockBackend` production (P-a.5.1).
//!
//! Exécuter via :
//!   `CARGO_BUILD_JOBS=1 MIRIFLAGS="-Zmiri-tree-borrows" cargo +nightly miri test \`
//!      `-p charting-transport --test miri_slot_mockbackend --features test-mock`
//!
//! ## Mirror-free direct import (§13.8 + §13.11 bundle 2026-04-25)
//!
//! Ces tests d’intégration Miri utilisent directement le code de production.
//! `MockBackend` est promu `#[doc(hidden)] pub` derrière la feature `test-mock` par
//! §13.5 D-fix (`4e14b4f0`) — accessible depuis les tests d'intégration externes via
//! `zero_io::base::mock_backend::MockBackend` sous
//! `required-features = ["test-mock"]` dans `Cargo.toml`. Tout drift submit / drain /
//! orphan tracking se répercute automatiquement ici.
//!
//! ## Pourquoi Tree Borrows (obligatoire)
//!
//! Même rationale que `miri_pool_facade.rs` / `miri_pool_region.rs` /
//! `miri_pool_freestack.rs` : `slot_ptr(i)` + `slot_state_ptr` (§172a.5.1) + `next_ptr`
//! traversent la frontière sous-champ vers l'allocation englobante. Stacked Borrows
//! rejette ; Tree Borrows (modèle successeur) accepte via la provenance-comme-arbre.
//!
//! ## Scénarios couverts (P-a.5.1)
//!
//! - M-a.5.1-1 : cycle complet Reserved → Committed → submit(Ok) → simulate_dma_write
//!   → drain_completions → Completed → drop (auto-release). Miri vérifie pas de UAF,
//!   payload kernel-written visible, generation bumpée au release final.
//! - M-a.5.1-2 : backend pré-saturé → `submit` Err (slot_back rendu au caller) →
//!   drop → auto-release ok → slot réacquerable.
//! - M-a.5.1-3 : `borrow_from_raw` stale gen (gen capturée pré-bump) → None, aucun
//!   `Slot<Borrowed>` construit observé par Miri (pas de UAF).
//! - M-a.5.1-4 : cross-pool reject — `RecvPacket` avec `pool_id` de A passé à
//!   `pool_B.borrow_from_raw` → None, aucun Slot construit.
//! - M-a.5.1-5 (B 4.2) : `drain_completions` avec pending forgé stale gen direct
//!   via `prefill_pending` → orphans += 1. Exercice direct du path drain sans
//!   détour borrow_from_raw.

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
// M-a.5.1-1 — cycle complet acquire/commit/submit(Ok)/simulate_dma/drain/release
// ═══════════════════════════════════════════════════════════════════════

/// Scénario canonique : `acquire → write_from → commit → submit(Ok) →
/// simulate_dma_write → drain_completions → Completed as_slice → release`.
/// Tree Borrows vérifie : pas de UAF, payload kernel-written visible via
/// `as_slice` sur le Slot<Completed>, generation bumpée UNE FOIS au release
/// final (pas deux : submit(Ok) bypass Drop, seul le release Completed bump).
#[test]
fn m_a_5_1_1_full_cycle_kernel_write_visible() {
    let mut region = boxed_region::<4, 32>();
    // SAFETY : F9-D — test mono-threadé, boxed zeroed OK avant init.
    unsafe { region.init() };
    region.with_brand(|pool| {
        let mut backend = MockBackend::new(pool);
        let mut slot = pool.acquire().expect("pool plein");
        let slot_idx = slot.slot_idx();
        let gen_at_acquire = region.free_stack.current_generation(slot_idx);
        let pool_id_at_acquire = slot.pool_id();
        assert_eq!(pool_id_at_acquire, region.free_stack.pool_id());
        assert_eq!(slot.capacity(), 32);
        let n = slot.write_from(b"payload");
        assert_eq!(n, 7);
        let committed = slot.commit(n as u16);
        // Ownership transféré au kernel via submit(Ok).
        match committed.submit(&mut backend, ()) {
            Ok(()) => {}
            Err(_) => panic!("backend vide → Ok attendu"),
        }
        assert_eq!(backend.pending_len(), 1);
        // Simule DMA kernel.
        backend.simulate_dma_write(0xAA);
        // Drain : doit produire un Slot<Completed> visible au handler.
        let mut delivered = 0usize;
        backend.drain_completions(|completed| {
            // as_slice traverse le ptr → doit contenir l'octet DMA écrit.
            assert_eq!(completed.as_slice()[0], 0xAA, "payload kernel visible");
            assert_eq!(completed.len(), 7);
            assert_eq!(completed.slot_idx(), slot_idx);
            assert_eq!(completed.pool_id(), pool_id_at_acquire);
            delivered += 1;
            // Drop auto-release bump generation + re-push Treiber.
        });
        assert_eq!(delivered, 1);
        assert_eq!(backend.orphans, 0);
        // Generation bumpée UNE fois (Completed drop), pas deux.
        assert_eq!(
            region.free_stack.current_generation(slot_idx),
            gen_at_acquire.wrapping_add(1),
            "une seule release (Completed) → +1 gen"
        );
    });
}

// ═══════════════════════════════════════════════════════════════════════
// M-a.5.1-2 — submit Err path : backend saturé, slot_back au caller
// ═══════════════════════════════════════════════════════════════════════

/// Scénario : le backend est saturé à 64 (MOCK_BACKEND_PENDING_CAP). submit Err
/// rend `(slot_back, e)` → le slot_back drop → auto-release → generation
/// bumpée → slot réacquerable. Tree Borrows vérifie pas d'UAF entre le Err
/// et le Drop, pas de double-release.
#[test]
fn m_a_5_1_2_submit_err_returns_slot_to_caller() {
    // Pool > MOCK_BACKEND_PENDING_CAP (64) pour saturer pending sans drain pool.
    let mut region = boxed_region::<80, 16>();
    // SAFETY : F9-D — idem.
    unsafe { region.init() };
    region.with_brand(|pool| {
        let mut backend = MockBackend::new(pool);
        // Pré-sature le backend avec 64 slots valides.
        for _ in 0..64 {
            let mut s = pool.acquire().expect("pool plein");
            s.write_from(&[0; 1]);
            match s.commit(1).submit(&mut backend, ()) {
                Ok(()) => {}
                Err(_) => panic!("slot < cap pending"),
            }
        }
        assert_eq!(backend.pending_len(), 64);
        // Soumet maintenant → Err(WouldBlock), slot_back rendu.
        let mut s_over = pool.acquire().expect("slot extra");
        let idx_over = s_over.slot_idx();
        let gen_before = region.free_stack.current_generation(idx_over);
        s_over.write_from(&[0; 1]);
        let committed = s_over.commit(1);
        let (slot_back, e) = match committed.submit(&mut backend, ()) {
            Ok(()) => panic!("backend plein → Err attendu"),
            Err(ret) => ret,
        };
        assert_eq!(e.kind(), std::io::ErrorKind::WouldBlock);
        assert_eq!(slot_back.slot_idx(), idx_over);
        // Drop slot_back → auto-release.
        drop(slot_back);
        // Generation de slot idx_over bumpée.
        assert_eq!(
            region.free_stack.current_generation(idx_over),
            gen_before.wrapping_add(1),
            "Err path : slot_back drop → bump"
        );
        // Cleanup : drain pending pour libérer les 64 slots kernel-owned.
        backend.drain_completions(|completed| drop(completed));
    });
}

// ═══════════════════════════════════════════════════════════════════════
// M-a.5.1-3 — borrow_from_raw stale gen rejette (pas d'UAF)
// ═══════════════════════════════════════════════════════════════════════

/// Scénario : acquire → commit → submit(Ok) — kernel owns. On forge un
/// `RecvPacket` avec `generation: gen_at_submit.wrapping_sub(1)` (stale) et
/// on l'injecte dans `borrow_from_raw` → None. Tree Borrows vérifie qu'aucun
/// `Slot<Borrowed>` n'est construit, donc aucun access via le ptr stale.
#[test]
fn m_a_5_1_3_borrow_from_raw_stale_gen_no_uaf() {
    let mut region = boxed_region::<4, 32>();
    // SAFETY : F9-D — idem.
    unsafe { region.init() };
    region.with_brand(|pool| {
        let mut backend = MockBackend::new(pool);
        let pool_id = region.free_stack.pool_id();
        let mut slot = pool.acquire().expect("acquire");
        let slot_idx = slot.slot_idx();
        slot.write_from(b"zz");
        let committed = slot.commit(2);
        let gen_at_submit = region.free_stack.current_generation(slot_idx);
        match committed.submit(&mut backend, ()) {
            Ok(()) => {}
            Err(_) => panic!("Ok attendu"),
        }
        // Forge une gen stale = gen_at_submit - 1 (wrapping pour cover gen==0).
        let stale_gen = gen_at_submit.wrapping_sub(1);
        // Inject stale gen → None attendu.
        let borrowed = pool.borrow_from_raw(&raw_packet(pool_id, slot_idx, stale_gen, 2));
        assert!(borrowed.is_none(), "stale gen (-1) doit rejeter pre-access");
        // Sanity : fresh gen = Ok. mem::forget pour bypass Drop synthétique
        // (slot encore en kernel pending — le drain officiel libérera).
        let borrowed_ok = pool.borrow_from_raw(&raw_packet(pool_id, slot_idx, gen_at_submit, 2));
        assert!(borrowed_ok.is_some(), "gen fraîche acceptée");
        // Le test fabrique intentionnellement deux Slot<Borrowed> aliasés (kernel +
        // user) — convention single-owner violée à dessein pour mesurer le check
        // gen. On mem::forget pour éviter le double Drop (kernel drain fera le
        // vrai release).
        core::mem::forget(borrowed_ok);
        // Cleanup : drain le backend (vide le pending kernel-owned pour libérer le slot).
        backend.drain_completions(|completed| drop(completed));
    });
}

// ═══════════════════════════════════════════════════════════════════════
// M-a.5.1-4 — cross-pool reject (pool_id mismatch → None)
// ═══════════════════════════════════════════════════════════════════════

/// Scénario : deux régions A + B distinctes (pool_id distincts via monotone
/// NEXT_POOL_ID). Fabriquer un descripteur avec `pool_id = A.pool_id()` et
/// l'injecter dans `pool_B.borrow_from_raw` → None. Tree Borrows vérifie
/// qu'aucun Slot cross-pool n'est construit — pas d'alias entre les deux
/// backing regions.
#[test]
fn m_a_5_1_4_cross_pool_rejected_via_pool_id() {
    let mut region_a = boxed_region::<2, 16>();
    let mut region_b = boxed_region::<2, 16>();
    // SAFETY : F9-D — init mono-threadés.
    unsafe {
        region_a.init();
        region_b.init();
    }
    let pid_a = region_a.free_stack.pool_id();
    let pid_b = region_b.free_stack.pool_id();
    assert_ne!(pid_a, pid_b, "pools distincts → pool_id distincts");
    region_b.with_brand(|pool_b| {
        // Descripteur fabriqué avec pid_a, injecté dans B.
        // Gen 0 coïncide entre A et B à ce stade (pools fraîchement init'd) —
        // le rejet via pool_id DOIT intervenir avant tout check gen.
        let borrowed = pool_b.borrow_from_raw(&raw_packet(pid_a, 0, 0, 4));
        assert!(borrowed.is_none(), "cross-pool rejeté via pool_id check");
        // Sanity : avec pid_b natif, le même tuple passe. mem::forget pour éviter
        // le Drop synthétique (slot 0 de B jamais acquire → re-push corromprait
        // la Treiber init chain, cf. miri_pool_facade.rs R7 Y1 hardening).
        let borrowed_native = pool_b.borrow_from_raw(&raw_packet(pid_b, 0, 0, 4));
        assert!(borrowed_native.is_some(), "native pool_id accepted");
        core::mem::forget(borrowed_native.expect("native pool_id accepted"));
    });
}

// ═══════════════════════════════════════════════════════════════════════
// M-a.5.1-5 — drain_completions avec stale gen via prefill_pending → orphans bump
// ═══════════════════════════════════════════════════════════════════════

/// Scénario (B 4.2) : force `pending = [(idx, wrong_gen, len)]` via
/// `MockBackend::prefill_pending` (helper test-only) avec une gen stale
/// (`u32::MAX` — jamais une gen valide depuis init), puis appelle
/// `drain_completions` et vérifie `backend.orphans == 1`. Exercice direct du
/// chemin `drain_completions → completed_from_cqe → validate_generation
/// → None → orphans += 1` sans détour par `borrow_from_raw`. Tree Borrows
/// vérifie qu'aucun `Slot<Completed>` alias n'est construit sur le ptr stale.
#[test]
fn m_a_5_1_5_drain_completions_with_stale_gen_bumps_orphans() {
    let mut region = boxed_region::<4, 32>();
    // SAFETY : F9-D — idem.
    unsafe { region.init() };
    region.with_brand(|pool| {
        let mut backend = MockBackend::new(pool);
        // Forge une entrée pending avec gen stale (u32::MAX ne sera jamais une gen
        // valide depuis le départ — les gens réelles démarrent à 0 après init).
        let stale_gen = u32::MAX;
        backend.prefill_pending(&[(0u32, stale_gen, 1u16)]);
        assert_eq!(backend.pending_len(), 1, "entrée forgée présente");
        // Drain : stale gen → completed_from_cqe retourne None → orphans += 1.
        let mut delivered = 0usize;
        backend.drain_completions(|completed| {
            delivered += 1;
            drop(completed);
        });
        assert_eq!(delivered, 0, "stale gen → aucune delivery");
        assert_eq!(
            backend.orphans, 1,
            "drain_completions stale gen → orphans bump"
        );
        assert_eq!(backend.pending_len(), 0, "pending vidé");
    });
}
