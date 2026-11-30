//! Bench TX backend façade — `Slot<Committed>::submit` chain via `MockBackend`.
//!
//! .6a-3c — réactivé sur le path façade post-strip legacy. Le bench mesure
//! le hot-path TX :
//!   `pool.acquire() -> Slot<Reserved>` → `commit(len)` → `submit(&mut backend, meta)`
//! qui consomme un `Slot<Committed>` single-owner (typestate strict, aucun
//! lease lookup). `MockBackend::submit_slot` capture le slot dans une file
//! `pending` ; `drain_completions` la draine via handler `for<'x,'y> FnMut(Slot<Completed>)`.
//!
//! ## Mirror-free direct import (§13.5 D-fix 2026-04-24)
//!
//! **jamais de duplication miroir
//! du code production**. Le bench importe directement `MockBackend`,
//! `PacketBackend`, `PacketPoolRegion` via re-exports `#[doc(hidden)] pub`.
//! Tout drift atomic-ordering / typestate path se propage automatiquement.
//!
//! ## Cibles §4.4 (zero-alloc inner loop, --release, panic = "unwind")
//!
//! - `acquire + commit + submit` : ~20-30 ns @ 2 GHz (parité bench
//!   `slot_transitions::commit_plus_submit_ok`).
//! - `drain_completions(64)` : ~5-10 ns/slot (parité bench
//!   `slot_transitions::drain_completions_64`).
//!
//! Couverture spécifique TX vs `slot_transitions` : présence de `UdpMeta`
//! réelle (vs `()` dans MockBackend) sera ajoutée Task 7 quand un fixture
//! UringUdpBound loopback est disponible (cf. PLAN-STEP172a.5 Task 7
//! `bench_shared_read` gate + trybuild coverage).

use criterion::{black_box, criterion_group, criterion_main, Criterion, Throughput};

use zero_io::base::mock_backend::MockBackend;
use zero_io::base::{PacketBackend, PacketPoolRegion};

// NOTE: heap alloc — bench setup only, région 2 MiB align > stack. JAMAIS dans b.iter.
fn boxed_region<const S: usize, const SS: usize>() -> Box<PacketPoolRegion<S, SS>> {
    use core::alloc::Layout;
    let layout = Layout::new::<PacketPoolRegion<S, SS>>();
    // SAFETY : F9-F — POD zéroé valide (PacketPoolRegion implémente cette discipline).
    unsafe {
        let raw = std::alloc::alloc_zeroed(layout) as *mut PacketPoolRegion<S, SS>;
        assert!(!raw.is_null(), "alloc_zeroed retourne null");
        Box::from_raw(raw)
    }
}

// ═══════════════════════════════════════════════════════════════════════
// Bench 1 : TX hot path — acquire + commit + submit
// ═══════════════════════════════════════════════════════════════════════

fn bench_tx_acquire_commit_submit(c: &mut Criterion) {
    let mut region = boxed_region::<1024, 64>();
    // SAFETY : F9-D — bench setup mono-threadé ; init() publie offsets.
    unsafe { region.init() };
    let mut group = c.benchmark_group("bench_udp_tx");
    group.throughput(Throughput::Elements(1));
    region.with_brand(|pool| {
        let mut backend = MockBackend::new(pool);
        group.bench_function("acquire_commit_submit", |b| {
            b.iter(|| {
                if backend.pending_len() >= 64 {
                    backend.drain_completions(|slot| drop(slot));
                }
                let slot = pool.acquire().expect("pool non-exhausted");
                let committed = slot.commit(1);
                if committed.submit(&mut backend, ()).is_err() {
                    panic!("pending pas plein au submit");
                }
            });
        });
        backend.drain_completions(|slot| drop(slot));
    });
    group.finish();
}

// ═══════════════════════════════════════════════════════════════════════
// Bench 2 : TX completion drain — drain_completions(64)
// ═══════════════════════════════════════════════════════════════════════

fn bench_tx_drain_completions_64(c: &mut Criterion) {
    let mut region = boxed_region::<128, 64>();
    // SAFETY : F9-D — idem bench 1.
    unsafe { region.init() };
    let mut group = c.benchmark_group("bench_udp_tx");
    group.throughput(Throughput::Elements(64));
    region.with_brand(|pool| {
        group.bench_function("drain_completions_64", |b| {
            b.iter_custom(|iters| {
                let mut backend = MockBackend::new(pool);
                let mut total = core::time::Duration::ZERO;
                for _ in 0..iters {
                    // Remplit la pending file (hors timing).
                    for _ in 0..64 {
                        let s = pool.acquire().expect("pool restauré");
                        let cmt = s.commit(1);
                        if cmt.submit(&mut backend, ()).is_err() {
                            panic!("pending pas plein au setup");
                        }
                    }
                    // Mesure pure : drain.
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

criterion_group!(
    benches,
    bench_tx_acquire_commit_submit,
    bench_tx_drain_completions_64
);
criterion_main!(benches);
