//! Miri UB detection — PayloadPool / TieredPayloadPool lifecycle.
//!
//! Exécuter via : cargo +nightly miri test -p charting-transport --test miri_payload
//!
//! Ces tests exercent les chemins unsafe de PayloadPool :
//! - UnsafeCell<Box<[u8]>> accès lecture/écriture
//! - Barrières mémoire (fence SeqCst) dans guard drop et release
//! - Recyclage de slots via free_queued CAS
//! - Aliasing entre lecteurs concurrents

use std::sync::Arc;

use zero_io::io::linux_uring::capabilities::KernelCapabilities;
use zero_io::{PayloadPoolConfig, TieredPayloadPool};

/// Config minimale pour les tests miri (petits pools, rapide à interpréter).
fn test_pool() -> Arc<TieredPayloadPool> {
    Arc::new(
        TieredPayloadPool::new(
            PayloadPoolConfig {
                slot_count: 4,
                slot_size: 64,
                ..Default::default()
            },
            PayloadPoolConfig {
                slot_count: 2,
                slot_size: 256,
                ..Default::default()
            },
            &KernelCapabilities::default(),
        )
        .expect("test PayloadPool config valid"),
    )
}

// ═══════════════════════════════════════════════════════════════════════
// M1 — Lifecycle complet : checkout → write → commit → read → drop → release
// ═══════════════════════════════════════════════════════════════════════

/// Vérifie l'absence d'UB sur le chemin complet :
/// UnsafeCell écriture (as_mut_slice) → publication (commit) →
/// UnsafeCell lecture (as_slice via PayloadReadGuard) → drop guard →
/// release_shard_ref → recyclage.
#[test]
fn miri_payload_slot_checkout_write_commit_read_drop() {
    let pool = test_pool();

    let mut reserved = pool.try_checkout(32).unwrap();
    let slice = reserved.as_mut_slice();
    slice[..5].copy_from_slice(b"hello");
    let lease = reserved.commit(5);

    // Lecture via guard (unsafe: accès UnsafeCell)
    let guard = pool.try_read(lease).unwrap();
    assert_eq!(guard.as_slice(), b"hello");
    drop(guard);

    // Release (fence SeqCst + CAS free_queued)
    let recycled = pool.release_shard_ref(lease).unwrap();
    assert!(recycled, "slot devrait être recyclé après release");

    // Le slot est réutilisable
    let reserved2 = pool.try_checkout(32).unwrap();
    drop(reserved2); // drop sans commit — auto-release via Drop
}

// ═══════════════════════════════════════════════════════════════════════
// M2 — Drop sans commit : le slot est retourné à la free list
// ═══════════════════════════════════════════════════════════════════════

/// Vérifie que PayloadSlotReserved::drop() (sans commit) recycle correctement
/// le slot via release_slot_raw. Pas de double-free, pas de fuite.
#[test]
fn miri_payload_slot_drop_without_commit() {
    let pool = test_pool();

    // Checkout et écriture partielle sans commit
    let mut reserved = pool.try_checkout(16).unwrap();
    reserved.as_mut_slice()[..3].copy_from_slice(b"abc");
    // Drop sans commit — le Drop impl doit retourner le slot
    drop(reserved);

    // Vérifier que le slot est réutilisable (pas de fuite)
    let mut reserved2 = pool.try_checkout(16).unwrap();
    reserved2.as_mut_slice()[..4].copy_from_slice(b"test");
    let lease2 = reserved2.commit(4);
    let guard = pool.try_read(lease2).unwrap();
    assert_eq!(guard.as_slice(), b"test");
    drop(guard);
    pool.release_shard_ref(lease2).unwrap();
}

// ═══════════════════════════════════════════════════════════════════════
// M3 — Stale generation rejetée : pas de use-after-free
// ═══════════════════════════════════════════════════════════════════════

/// Le slot est recyclé puis re-checkouted. L'ancien PayloadLease (ancienne
/// génération) est rejeté par try_read. Pas de use-after-free.
#[test]
fn miri_payload_lease_stale_generation_rejected() {
    let pool = test_pool();

    // Premier cycle : checkout → commit → release → slot recyclé
    let mut reserved1 = pool.try_checkout(16).unwrap();
    reserved1.as_mut_slice()[..2].copy_from_slice(b"v1");
    let lease1 = reserved1.commit(2);
    pool.release_shard_ref(lease1).unwrap();

    // Deuxième cycle : le même slot physique est réutilisé (nouvelle génération)
    let mut reserved2 = pool.try_checkout(16).unwrap();
    reserved2.as_mut_slice()[..2].copy_from_slice(b"v2");
    let lease2 = reserved2.commit(2);

    // L'ancien lease (stale generation) doit être rejeté — pas de lecture de v2
    assert!(
        pool.try_read(lease1).is_err(),
        "stale lease devrait être rejeté"
    );

    // Le lease courant fonctionne
    let guard = pool.try_read(lease2).unwrap();
    assert_eq!(guard.as_slice(), b"v2");
    drop(guard);
    pool.release_shard_ref(lease2).unwrap();
}

// ═══════════════════════════════════════════════════════════════════════
// M4 — Lecteurs concurrents : pas de violation d'aliasing
// ═══════════════════════════════════════════════════════════════════════

/// Deux lecteurs sur le même slot commité → les deux lisent les bonnes
/// données → les deux droppent. Pas de violation d'aliasing (miri Stacked
/// Borrows ou Tree Borrows).
#[test]
fn miri_payload_read_guard_concurrent_readers() {
    let pool = test_pool();

    let mut reserved = pool.try_checkout(32).unwrap();
    reserved.as_mut_slice()[..6].copy_from_slice(b"shared");
    let lease = reserved.commit(6);

    std::thread::scope(|s| {
        let pool_ref = &*pool;
        s.spawn(move || {
            let guard = pool_ref.try_read(lease).unwrap();
            assert_eq!(guard.as_slice(), b"shared");
            // guard droppé ici (active_readers--)
        });
        s.spawn(move || {
            let guard = pool_ref.try_read(lease).unwrap();
            assert_eq!(guard.as_slice(), b"shared");
            // guard droppé ici (active_readers--)
        });
    });

    // Après que les deux lecteurs ont droppé leurs guards, release le slot
    let recycled = pool.release_shard_ref(lease).unwrap();
    assert!(recycled, "slot devrait être recyclé après tous les drops");
}

// ═══════════════════════════════════════════════════════════════════════
// M5 — Façade typestate cycle : acquire → write → commit → release
// ═══════════════════════════════════════════════════════════════════════

// Helper local — `PacketPoolRegion` `#[doc(hidden)] pub` (cf. miri_pool_facade.rs).
fn boxed_region<const S: usize, const SS: usize>(
) -> Box<zero_io::base::PacketPoolRegion<S, SS>> {
    let layout = core::alloc::Layout::new::<zero_io::base::PacketPoolRegion<S, SS>>();
    // SAFETY : F9-F — POD zéroé valide pour `PacketPoolRegion` (AtomicU32/U64=0,
    // UnsafeCell<MaybeUninit> uninit-ready).
    unsafe {
        let raw = std::alloc::alloc_zeroed(layout)
            as *mut zero_io::base::PacketPoolRegion<S, SS>;
        assert!(!raw.is_null());
        Box::from_raw(raw)
    }
}

/// .6a-3b.4 — remplace le legacy test M5 (try_acquire_write + into_hold +
/// release_held cycle de `PacketBufPool` legacy strippé en Task 5).
///
/// Vérifie l'absence d'UB dans le cycle façade brand-scoped :
/// `pool.acquire() -> Slot<Reserved>` → `write_from(...)` (UnsafeCell write
/// via `as_mut_slice_raw`) → `commit(len) -> Slot<Committed>` → `as_slice()`
/// (UnsafeCell read) → `release()` (Drop = return_slot Treiber). Miri valide
/// que la generation bump + push freelist ne crée pas d'UB.
#[test]
fn miri_facade_typestate_acquire_write_commit_release() {
    let mut region = boxed_region::<2, 32>();
    // SAFETY : F9-D — test mono-threadé, boxed zeroed OK avant init.
    unsafe { region.init() };
    let gen_before_release = region.free_stack.current_generation(1);
    region.with_brand(|pool| {
        // Acquire : Slot<Reserved> avec ptr unique vers slot interne.
        let mut reserved = pool.acquire().expect("pool initial");

        // Write : UnsafeCell write via write_from (safe wrapper sur as_mut_slice_raw).
        let written = reserved.write_from(b"miri!");
        assert_eq!(written, 5);

        // Commit : transition typestate Reserved → Committed (rebrand zero-cost).
        let committed = reserved.commit(written as u16);

        // Read : UnsafeCell lecture borné par len.
        assert_eq!(committed.as_slice(), b"miri!");

        // Release : Drop = return_slot. Bump generation + push free stack.
        committed.release();
    });
    // Generation bumpée par le release.
    assert_eq!(
        region.free_stack.current_generation(1),
        gen_before_release.wrapping_add(1),
        "Drop bump generation"
    );
}

// ═══════════════════════════════════════════════════════════════════════
// M6 — Façade RX cycle : borrow_from_raw → as_mut_slice → drop
// ═══════════════════════════════════════════════════════════════════════

/// .6a-3b.4 — remplace le legacy test M6 (two_holds_same_slot GRO scenario).
/// Le scénario fanout multi-reader se fait désormais via `Slot<Borrowed>::share_into::<N>`
/// (pub(crate), invoqué par `UdpHandler::handle_gro_recv`) ; pour Miri, on valide
/// le path façade RX single-owner : `pool.borrow_from_raw(&rp) -> Slot<Borrowed>`
/// + `as_mut_slice()` (mut exclusif typestate-enforce) + Drop = auto-release.
#[test]
fn miri_facade_recv_borrow_from_raw_cycle() {
    use zero_io::base::io_types::RecvPacket;

    let mut region = boxed_region::<2, 32>();
    // SAFETY : F9-D — idem.
    unsafe { region.init() };
    let pool_id = region.free_stack.pool_id();
    // Capture gen fresh avant acquire — utilisée pour construire le rp.
    let captured_gen = region.free_stack.current_generation(1);
    region.with_brand(|pool| {
        // Phase 1 : acquire + write payload, simule un kernel recv.
        let mut reserved = pool.acquire().expect("acquire");
        assert_eq!(reserved.slot_idx(), 1, "LIFO pop = capacity-1");
        let n = reserved.write_from(b"again") as u16;
        // Commit transition typestate (parité avec le path SQE prepare).
        let committed = reserved.commit(n);
        // ManuallyDrop : simule un slot "loaned au kernel" qui ne déclenche pas
        // le Drop auto-release. En production, le SQE retient le ptr ;
        // ici on construit un rp et on borrow_from_raw pour exercer le path.
        let _ = std::mem::ManuallyDrop::new(committed);

        let rp = RecvPacket {
            from: "127.0.0.1:0".parse().unwrap(),
            to: "127.0.0.1:0".parse().unwrap(),
            local_if_index: None,
            pool_id,
            slot_idx: 1,
            generation: captured_gen,
            segment_size: None,
            len: n,
            listener_id: 0,
            ecn: None,
        };

        // borrow_from_raw : reconstruit Slot<Borrowed> avec validation gen.
        let mut borrowed = pool.borrow_from_raw(&rp).expect("generation valide");
        // as_slice : UnsafeCell read borné par len.
        assert_eq!(borrowed.as_slice(), b"again");
        // .6a-3b.4 NEW : as_mut_slice (typestate single-owner exclusif).
        // Miri valide qu'il n'y a pas d'aliasing via UnsafeCell.
        let mut_data = borrowed.as_mut_slice();
        mut_data[0] = b'A';
        assert_eq!(borrowed.as_slice(), b"Again");
        // Drop = auto-release façade.
        drop(borrowed);

        // Cas defensif : un rp avec generation stale (bumpée par drop) est rejeté.
        let stale = pool.borrow_from_raw(&rp);
        assert!(stale.is_none(), "generation stale doit être rejetée");

        // Bounds OOB : slot_idx >= S → None.
        let oob = RecvPacket { slot_idx: 99, ..rp };
        assert!(pool.borrow_from_raw(&oob).is_none());

        // Cross-pool : pool_id 0 (sentinel non-assigné) → None.
        let cross = RecvPacket { pool_id: 0, ..rp };
        assert!(pool.borrow_from_raw(&cross).is_none());
    });
    // Generation bumpée 1× par le drop borrowed (acquire écarté ManuallyDrop).
    assert_eq!(
        region.free_stack.current_generation(1),
        captured_gen.wrapping_add(1),
        "borrowed Drop bump gen exactement 1×"
    );
}
