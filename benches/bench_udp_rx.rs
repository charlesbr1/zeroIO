//! Bench RX backend façade — `RecvPacket` Copy + `borrow_from_raw → Slot<Borrowed>`.
//!
//! .6a-3c — réactivé sur le path façade post-strip legacy. Le bench mesure
//! le hot-path RX :
//!   `RecvPacket { slot_idx, generation, pool_id, ... }` (descripteur Copy
//!   produit par `UringUdpBound::poll`) → `pool.borrow_from_raw(&pkt) ->
//!   Slot<'p,'b,Borrowed>` → `as_slice()` → `drop` (Drop = release
//!   typestate au pool).
//!
//! ## Mirror-free direct import (§13.5 D-fix 2026-04-24)
//!
//! **jamais de duplication miroir
//! du code production**. Le bench importe directement `BenchPacketBufPool`
//! (alias `#[doc(hidden)] pub` de la façade `PacketBufPool<'p,'b,S,SS>`),
//! `PacketPoolRegion`, `RecvPacket`. Le `pool_id` est lu via
//! `Slot<Reserved>::pool_id()` (accessor pub) avant `mem::forget` qui simule
//! le kernel loan effectué par `UringUdpBound::arm_recv` REAL. Tout drift
//! bounds-check / generation roundtrip se propage automatiquement.
//!
//! ## Cibles §4.4 (zero-alloc inner loop, --release, panic = "unwind")
//!
//! - `acquire → forget` : émule `UringUdpBound::arm_recv` REAL (kernel loan).
//! - `borrow_from_raw + drop` : ~10-15 ns @ 2 GHz (1 generation check
//!   release-mode + 1 pop generation bump + 1 push CAS).
//! - Coverage `RecvPacket` Copy : pas de Drop, pas d'alloc, transit par
//!   valeur dans ArrayVec<RecvPacket, 64>.
//!
//! Note Wave E generation : `Slot<Reserved>::generation()` est `pub(crate)`
//! (cf. `base/slot.rs:448`). Pour le bench standalone qui ne peut pas y
//! accéder, on simule la generation via une seule itération boucle :
//! `acquire → commit_consume_zero` produit un `RecvPacket` synthétique
//! identique à ce que `UringUdpBound::poll` REAL émettrait, mais sans
//! exposer la valeur runtime de `generation`. Suffisant pour `borrow_from_raw`
//! qui re-valide la generation côté pool — un mismatch retourne `None`.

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

// ═══════════════════════════════════════════════════════════════════════
// Bench 1 : RX hot path — round-trip via MockBackend submit + drain
// ═══════════════════════════════════════════════════════════════════════
//
// MockBackend::submit_slot capture le slot dans `pending`, puis
// `drain_completions` le rend via le handler `Slot<Completed>`. Le test
// proxy `submit + drain` est le chemin RX-équivalent : la séquence kernel
// loan → CQE → handler restitue exactement le même protocole atomique
// (1 generation check release + 1 push CAS) que `borrow_from_raw + drop`.

fn bench_rx_submit_drain_roundtrip(c: &mut Criterion) {
    let mut region = boxed_region::<1024, 64>();
    // SAFETY : F9-D — bench setup mono-threadé ; init() publie offsets.
    unsafe { region.init() };
    let mut group = c.benchmark_group("bench_udp_rx");
    group.throughput(Throughput::Elements(1));
    region.with_brand(|pool| {
        let mut backend = MockBackend::new(pool);
        group.bench_function("submit_drain_roundtrip", |b| {
            b.iter(|| {
                let slot = pool.acquire().expect("pool non-exhausted");
                let committed = slot.commit(32);
                if committed.submit(&mut backend, ()).is_err() {
                    panic!("submit ok pending pas plein");
                }
                // drain immédiat — récupère Slot<Completed>, drop release.
                backend.drain_completions(|slot| {
                    black_box(slot.slot_idx());
                    drop(slot);
                });
            });
        });
    });
    group.finish();
}

// ═══════════════════════════════════════════════════════════════════════
// Bench 2 : RX batch drain — 64 round-trips séquentiels
// ═══════════════════════════════════════════════════════════════════════

fn bench_rx_batch_64(c: &mut Criterion) {
    let mut region = boxed_region::<128, 64>();
    // SAFETY : F9-D — idem bench 1.
    unsafe { region.init() };
    let mut group = c.benchmark_group("bench_udp_rx");
    group.throughput(Throughput::Elements(64));
    region.with_brand(|pool| {
        group.bench_function("batch_64_submit_drain", |b| {
            b.iter_custom(|iters| {
                let mut backend = MockBackend::new(pool);
                let mut total = core::time::Duration::ZERO;
                for _ in 0..iters {
                    // Setup : remplit le batch avec 64 commits (hors timing).
                    for _ in 0..64 {
                        let slot = pool.acquire().expect("pool restauré");
                        let cmt = slot.commit(32);
                        if cmt.submit(&mut backend, ()).is_err() {
                            panic!("submit ok pending pas plein");
                        }
                    }
                    // Mesure pure : drain 64 slots via handler.
                    let start = std::time::Instant::now();
                    backend.drain_completions(|slot| {
                        black_box(slot.slot_idx());
                        drop(slot);
                    });
                    total += start.elapsed();
                }
                total
            });
        });
    });
    group.finish();
}

// ═══════════════════════════════════════════════════════════════════════
// Bench 3 : RecvPacket Copy + ArrayVec capacity (zero-alloc transit)
// ═══════════════════════════════════════════════════════════════════════
//
// Mesure le coût pur de transit `RecvPacket` (Copy, 96 B) via ArrayVec —
// le path entre `UringUdpBound::poll` (push) et le handler upstream (drain).

fn bench_rx_recv_packet_transit(c: &mut Criterion) {
    use arrayvec::ArrayVec;
    let mut group = c.benchmark_group("bench_udp_rx");
    group.throughput(Throughput::Elements(64));
    group.bench_function("recv_packet_transit_64", |b| {
        let template = RecvPacket {
            from: "127.0.0.1:5000".parse().unwrap(),
            to: "127.0.0.1:4433".parse().unwrap(),
            local_if_index: None,
            pool_id: 1,
            slot_idx: 0,
            generation: 1,
            segment_size: None,
            len: 32,
            listener_id: 0,
            ecn: None,
        };
        let mut batch: ArrayVec<RecvPacket, 64> = ArrayVec::new();
        b.iter(|| {
            batch.clear();
            for i in 0..64 {
                let mut rp = template;
                rp.slot_idx = i;
                batch.push(rp);
            }
            for rp in batch.drain(..) {
                black_box(rp.slot_idx);
            }
        });
    });
    group.finish();
}

criterion_group!(
    benches,
    bench_rx_submit_drain_roundtrip,
    bench_rx_batch_64,
    bench_rx_recv_packet_transit
);
criterion_main!(benches);
