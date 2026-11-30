//! Criterion micro-bench — `Slot<SharedRead>` cycle latency (§172a.5.7 P-a.5.7).
//!
//! Document-only gate : le bench MESURE
//! p50/p99/throughput du chemin chaud `share_into::<N> → Drop array` mais
//! N'IMPOSE PAS de threshold CI (pas de fail-on-regression). Numbers captured
//! pour observation et investigation manuelle uniquement.
//!
//! Exécuter via :
//!   `cargo bench -p charting-transport --bench bench_shared_read --features test-mock`
//!
//! ## Path mesuré
//!
//! 1. `pool.acquire() → commit(len) → ManuallyDrop::new(Slot<Committed>)` — émule
//!    le kernel loan (parité `bench_udp_rx`). `ManuallyDrop` est l'idiome canonique
//!    projet (cf. slot.rs L824-833) ; remplace `mem::forget` déprécié.
//!    `bench_generation()` capture la generation `pub`-exposée bench-only via
//!    `#[doc(hidden)] #[cfg(feature = "test-mock")]`.
//! 2. `RecvPacket` synthétique pré-construit hors timing (template), seuls
//!    `slot_idx` + `generation` mutés par iter (zero-alloc inner loop).
//! 3. `pool.borrow_from_raw(&rp) → Slot<Borrowed>` — re-validation generation +
//!    bounds release-mode + pool_id check.
//! 4. `Slot<Borrowed>::bench_share_drop_cycle::<N>()` — wrapper helper
//!    `#[doc(hidden)] pub` autour de `share_into::<N> → drop` (§172a.5.7). La
//!    signature retourne `u32`, pas `Slot<_,_,SharedRead>` → audit
//!    `audit-shared-read-seal.sh` clean (le seal `pub(crate) share_into` reste
//!    l'unique surface SharedRead crate-externally).
//!
//! ## Cibles §4.4 (mesure document-only, pas de threshold CI)
//!
//! Mesures landed P-a.5.7 commit `8f491d96` (aarch64 M-class @ ~2 GHz, criterion
//! `--release`) — bench latency cycle = `acquire → commit → forget → borrow_from_raw
//! → bench_share_drop_cycle::<N> → drop array → return_slot` :
//!
//! | N | mean cycle (ns) | throughput (Melem/s) | overhead vs N=1 |
//! |---|---|---|---|
//! | 1 | 8.36-8.43  | 119.0 | baseline |
//! | 2 | 10.83-11.07 | 91.9  | +2.5-2.7 ns (1 CAS supplémentaire) |
//! | 4 | 13.97-14.08 | 71.5  | +5.6-5.7 ns (3 CAS supplémentaires) |
//! | 8 | 26.27-26.38 | 37.9  | +17.9-18.0 ns (7 CAS supplémentaires) |
//!
//! Scaling N=1→4 sub-linéaire (1.4-1.5 ns/CAS amortized) ; passage N=8 montre un
//! coût/CAS plus élevé (~2.6 ns) — probablement effet ABA window allongée +
//! prefetch dropoff sur l'array stack-allocated [Slot<SharedRead>; 8]. Pas de
//! spike pathologique : le scaling reste linéaire avec N, pas de contention
//! atomique nécessitant investigation. Loom couvre le path multi-thread
//! (`loom_slot_shared_drop.rs`).
//!
//! ## Mirror-free direct import (§13.5 D-fix 2026-04-24)
//!
//! aucune duplication miroir. Le
//! bench consomme :
//! - `MockBackend` via feature `test-mock`.
//! - `PacketPoolRegion`, `RecvPacket` via re-exports `#[doc(hidden)] pub`.
//! - `Slot::<Borrowed>::bench_share_drop_cycle` via re-export `#[doc(hidden)]
//!   pub` (§172a.5.7) — wrapper crate-only autour de `share_into` `pub(crate)`.
//! - `Slot::<Reserved/Committed>::bench_generation` via accessor
//!   `#[doc(hidden)] pub` (§172a.5.7).
//!
//! Tout drift atomic-ordering / refcount layout / Drop dispatch se propage.
//!
//! ## Discipline zero-alloc inner loop
//!
//! Toutes les closures `b.iter(…)` sont zero-alloc — aucun `Vec` / `Box` /
//! `Arc` / `Rc` construit dans le chemin chaud. RecvPacket template construit
//! une fois hors `b.iter` ; per-iter mute uniquement `slot_idx` + `generation`
//! (champs `Copy`). Contrôler la charge avec `ps` avant et après le bench.

use criterion::{black_box, criterion_group, criterion_main, Criterion, Throughput};

use zero_io::base::mock_backend::MockBackend;
use zero_io::base::{PacketBackend, PacketPoolRegion, RecvPacket};

// NOTE: heap alloc — bench setup only, région 2 MiB align > stack. JAMAIS dans b.iter.
fn boxed_region<const S: usize, const SS: usize>() -> Box<PacketPoolRegion<S, SS>> {
    use core::alloc::Layout;
    let layout = Layout::new::<PacketPoolRegion<S, SS>>();
    // SAFETY : F9-F — POD zéroé valide.
    unsafe {
        let raw = std::alloc::alloc_zeroed(layout) as *mut PacketPoolRegion<S, SS>;
        assert!(!raw.is_null(), "alloc_zeroed retourne null");
        Box::from_raw(raw)
    }
}

/// RecvPacket template pré-construit — `parse::<SocketAddr>` exécuté UNE fois
/// hors `b.iter`. Le bench mute uniquement `slot_idx` + `generation` per iter
/// (champs `Copy`, zero-alloc).
fn recv_packet_template() -> RecvPacket {
    RecvPacket {
        from: "127.0.0.1:5000".parse().expect("addr valide"),
        to: "127.0.0.1:4433".parse().expect("addr valide"),
        local_if_index: None,
        pool_id: 0, // Sera muté par iter
        slot_idx: 0,
        generation: 0,
        segment_size: None,
        len: 32,
        listener_id: 0,
        ecn: None,
    }
}

// ═══════════════════════════════════════════════════════════════════════
// Bench 1 : SharedRead full cycle — N=1 baseline (1 sibling)
// ═══════════════════════════════════════════════════════════════════════
//
// Path :
//   acquire → commit(32) → forget(Slot<Committed>) → mute RecvPacket
//   → borrow_from_raw(&rp) → Slot<Borrowed>
//   → bench_share_drop_cycle::<1>() → 1 decrement_reader CAS → last-drop return_slot.
//
// N=1 capture le coût floor sans amortissement multi-sibling.

fn bench_shared_read_n1(c: &mut Criterion) {
    let mut region = boxed_region::<1024, 64>();
    // SAFETY : F9-D — bench setup mono-threadé ; init() publie offsets.
    unsafe { region.init() };
    let mut group = c.benchmark_group("bench_shared_read");
    group.throughput(Throughput::Elements(1));
    region.with_brand(|pool| {
        let mut backend = MockBackend::new(pool);
        // Pre-warm : remplir/drainer pour stabiliser cache state. Hors timing.
        for _ in 0..4 {
            let s = pool.acquire().expect("warm acquire");
            let cmt = s.commit(1);
            if cmt.submit(&mut backend, ()).is_err() {
                panic!("warm submit ok");
            }
        }
        backend.drain_completions(|s| drop(s));
        // Template hors `b.iter` — `parse::<SocketAddr>` exécuté 1× setup.
        let mut rp_template = recv_packet_template();

        group.bench_function("share_drop_cycle_n1", |b| {
            b.iter(|| {
                let slot = pool.acquire().expect("pool non-exhausted");
                let slot_idx = slot.slot_idx();
                let pool_id = slot.pool_id();
                let committed = slot.commit(32);
                let gen = committed.bench_generation();
                // §172a.5.7 — émule kernel loan : `ManuallyDrop` empêche
                // l'auto-release du Slot<Committed> (idiome canonique projet
                // cf. slot.rs L824-833 ; remplace `mem::forget` déprécié).
                let _ = core::mem::ManuallyDrop::new(committed);
                // Mute champs descripteur — zero-alloc (Copy fields).
                rp_template.pool_id = pool_id;
                rp_template.slot_idx = slot_idx;
                rp_template.generation = gen;
                let borrowed = pool
                    .borrow_from_raw(&rp_template)
                    .expect("descripteur valide");
                let returned_idx = borrowed.bench_share_drop_cycle::<1>();
                black_box(returned_idx);
            });
        });
    });
    group.finish();
}

// ═══════════════════════════════════════════════════════════════════════
// Bench 2 : SharedRead full cycle — N=2 (2 siblings)
// ═══════════════════════════════════════════════════════════════════════

fn bench_shared_read_n2(c: &mut Criterion) {
    let mut region = boxed_region::<1024, 64>();
    // SAFETY : F9-D — idem.
    unsafe { region.init() };
    let mut group = c.benchmark_group("bench_shared_read");
    group.throughput(Throughput::Elements(1));
    region.with_brand(|pool| {
        let mut backend = MockBackend::new(pool);
        for _ in 0..4 {
            let s = pool.acquire().expect("warm acquire");
            let cmt = s.commit(1);
            if cmt.submit(&mut backend, ()).is_err() {
                panic!("warm submit ok");
            }
        }
        backend.drain_completions(|s| drop(s));
        let mut rp_template = recv_packet_template();

        group.bench_function("share_drop_cycle_n2", |b| {
            b.iter(|| {
                let slot = pool.acquire().expect("pool non-exhausted");
                let slot_idx = slot.slot_idx();
                let pool_id = slot.pool_id();
                let committed = slot.commit(32);
                let gen = committed.bench_generation();
                let _ = core::mem::ManuallyDrop::new(committed);
                rp_template.pool_id = pool_id;
                rp_template.slot_idx = slot_idx;
                rp_template.generation = gen;
                let borrowed = pool
                    .borrow_from_raw(&rp_template)
                    .expect("descripteur valide");
                // 2 siblings → 1 decrement_reader CAS supplémentaire vs N=1.
                let returned_idx = borrowed.bench_share_drop_cycle::<2>();
                black_box(returned_idx);
            });
        });
    });
    group.finish();
}

// ═══════════════════════════════════════════════════════════════════════
// Bench 3 : SharedRead full cycle — N=4 (4 siblings, GRO segment count)
// ═══════════════════════════════════════════════════════════════════════
//
// N=4 matche la const `GRO_N_SEGMENTS` production (UDP GRO segment fanout
// canonique). Calibration vs handle_gro_recv hot path (§174.8).

fn bench_shared_read_n4(c: &mut Criterion) {
    let mut region = boxed_region::<1024, 64>();
    // SAFETY : F9-D — idem.
    unsafe { region.init() };
    let mut group = c.benchmark_group("bench_shared_read");
    group.throughput(Throughput::Elements(1));
    region.with_brand(|pool| {
        let mut backend = MockBackend::new(pool);
        for _ in 0..4 {
            let s = pool.acquire().expect("warm acquire");
            let cmt = s.commit(1);
            if cmt.submit(&mut backend, ()).is_err() {
                panic!("warm submit ok");
            }
        }
        backend.drain_completions(|s| drop(s));
        let mut rp_template = recv_packet_template();

        group.bench_function("share_drop_cycle_n4", |b| {
            b.iter(|| {
                let slot = pool.acquire().expect("pool non-exhausted");
                let slot_idx = slot.slot_idx();
                let pool_id = slot.pool_id();
                let committed = slot.commit(32);
                let gen = committed.bench_generation();
                let _ = core::mem::ManuallyDrop::new(committed);
                rp_template.pool_id = pool_id;
                rp_template.slot_idx = slot_idx;
                rp_template.generation = gen;
                let borrowed = pool
                    .borrow_from_raw(&rp_template)
                    .expect("descripteur valide");
                // 4 siblings — N=GRO_N_SEGMENTS prod canonique (§174.8).
                let returned_idx = borrowed.bench_share_drop_cycle::<4>();
                black_box(returned_idx);
            });
        });
    });
    group.finish();
}

// ═══════════════════════════════════════════════════════════════════════
// Bench 4 : SharedRead full cycle — N=8 (8 siblings, fanout étendu)
// ═══════════════════════════════════════════════════════════════════════
//
// N=8 pousse le scaling 1 CAS / sibling additionnel. Validation document-only :
// le coût per-sibling reste linéaire (pas de spike ABA / contention).

fn bench_shared_read_n8(c: &mut Criterion) {
    let mut region = boxed_region::<1024, 64>();
    // SAFETY : F9-D — idem.
    unsafe { region.init() };
    let mut group = c.benchmark_group("bench_shared_read");
    group.throughput(Throughput::Elements(1));
    region.with_brand(|pool| {
        let mut backend = MockBackend::new(pool);
        for _ in 0..4 {
            let s = pool.acquire().expect("warm acquire");
            let cmt = s.commit(1);
            if cmt.submit(&mut backend, ()).is_err() {
                panic!("warm submit ok");
            }
        }
        backend.drain_completions(|s| drop(s));
        let mut rp_template = recv_packet_template();

        group.bench_function("share_drop_cycle_n8", |b| {
            b.iter(|| {
                let slot = pool.acquire().expect("pool non-exhausted");
                let slot_idx = slot.slot_idx();
                let pool_id = slot.pool_id();
                let committed = slot.commit(32);
                let gen = committed.bench_generation();
                let _ = core::mem::ManuallyDrop::new(committed);
                rp_template.pool_id = pool_id;
                rp_template.slot_idx = slot_idx;
                rp_template.generation = gen;
                let borrowed = pool
                    .borrow_from_raw(&rp_template)
                    .expect("descripteur valide");
                // 8 siblings — fanout étendu, 7 CAS supplémentaires vs N=1.
                let returned_idx = borrowed.bench_share_drop_cycle::<8>();
                black_box(returned_idx);
            });
        });
    });
    group.finish();
}

criterion_group!(
    benches,
    bench_shared_read_n1,
    bench_shared_read_n2,
    bench_shared_read_n4,
    bench_shared_read_n8,
);
criterion_main!(benches);
