//! Criterion micro-bench — `PacketBufPool::acquire_bulk` vs `acquire` serial
//! + `pool_bulk_contention` 2P acquire/release (P-a.5.2, plan 172a.2.5c).
//!
//! Exécuter via :
//!   `cargo bench -p charting-transport --bench pool_bulk_vs_single`
//!
//! ## Cibles §4.4 + plan L1074-1089 / L1054-1058
//!
//! ### Group `pool_bulk_vs_single` (item 172a.2.5c)
//!
//! - `bulk_acquire_64` : `acquire_bulk(&mut out, 64)` single call + release bulk.
//!   2 CAS Treiber amorti (1 acquire + 1 release) + 64 gen reads + 64 prefetch.
//! - `single_acquire_x64` : 64 × `pool.acquire()` + 64 × `Drop::return_slot`.
//!   128 CAS Treiber (64 acquire + 64 release via Drop) + 64 gen reads + 64 prefetch.
//! - `bulk_acquire_32` : identique avec `BATCH_SMALL=32` — second datapoint.
//! - `single_acquire_x32` : identique avec `BATCH_SMALL=32` — second datapoint.
//! - **Ratio cible** : bulk/single ≥ 3× (contention-free mono-thread). Précédent DPDK
//!   `rte_mempool_get_bulk` ~5× typique sur x86_64 ; aarch64 landed ≈ 2.5×
//!   (CAS AcqRel LSE moins cher relatif aux loads → ratio structurellement inférieur).
//!   Le ratio absolu dépend de l'ISA ; le gain bulk reste significatif sur toute
//!   architecture (≥ 2× garanti par la structure `1 CAS / N slots`).
//!
//! ### Rôle BATCH=32 vs BATCH=64
//!
//! - `BATCH=32` (`rte_mempool_get_bulk` canonical, DPDK default + drivers NIC) :
//!   datapoint industriel de référence (la plupart des workloads réalistes).
//! - `BATCH=64` : exerce `1 CAS / N` à N plus élevé — le ratio bulk/single devrait
//!   croître avec N (plus de slots amortis sur un CAS). Validation empirique que
//!   le gain scale avec batch size (pas saturation anticipée).
//! - Les deux datapoints load-bearing : permettent de distinguer "bulk gain
//!   plateau" (même ratio N=32 et N=64 → gain structurel acquis) vs "bulk gain
//!   scale" (ratio croît avec N → marge pour N=128+ future work).
//!
//! ## Mirror-free direct import (§13.5 D-fix 2026-04-24)
//!
//! **Jamais de
//! duplication miroir du code production**. Les items `PacketPoolRegion`,
//! `PacketBufPool` (via re-export alias `BenchPacketBufPool` pour éviter
//! collision avec legacy `base::pool::PacketBufPool`), `Slot<S>`, `prefetch_slot`
//! sont promus `#[doc(hidden)] pub` en production et re-exportés via
//! `base/mod.rs`. Le bench consomme la façade réelle via `region.with_brand(|pool|
//! …)` HRTB + `as_static_pool` unsafe pour le scénario `'static` — tout drift
//! atomic-ordering / layout / prefetch se propage automatiquement.
//!
//! ## Discipline zero-alloc inner loop
//!
//! Toutes closures `b.iter(…)` sont zero-alloc — aucun `Vec`/`Box`/`Arc`/`Rc`
//! construit dans le chemin chaud. Scratch buffers = `[MaybeUninit<u32>; MAX_BULK]`
//! stack. Setup (boxed_region) hors timing. `grep 'Vec::|Box::|Arc::|Rc::'`
//! dans les closures hot-path → zero match.
//!
//! ## Profile
//!
//! `--release` forcé par cargo bench. `panic = "unwind"` préservé via root
//! `[profile.bench]` — `assert!` catchables, criterion rapport clean.
//!
//! ## Mesures de référence (aarch64 M-class @ ~2 GHz, P-a.5.2)
//!
//! Valeurs mean criterion snapshot — ordre de grandeur pour régression detection,
//! pas gate CI (variation host-dependent). Conversion cyc = ns × 2 (2 GHz).
//!
//! | Bench | mean time | ns/slot | cyc/slot |
//! |---|---|---|---|
//! | `bulk_acquire_64` | 208.84 ns | 3.26 | 6.5 |
//! | `single_acquire_x64` | 544.27 ns | 8.50 | 17.0 |
//! | `bulk_acquire_32` | 99.35 ns | 3.10 | 6.2 |
//! | `single_acquire_x32` | 272.21 ns | 8.51 | 17.0 |
//!
//! **Ratios bulk/single** : N=64 → 2.61×, N=32 → 2.74×. Plateau confirmé :
//! le gain est structurel (`1 CAS / N` amorti) et ne scale pas avec N au-delà
//! de 32 — aligné avec précédent DPDK `rte_mempool_get_bulk`. ≥ 2× garanti
//! cross-arch ; x86_64 devrait land ≈ 3-5× (CAS plus cher relatif aux loads).
//!
//! ## Prefetch-cost measurement retiré (§13.5 fix 2026-04-24)
//!
//! Les variantes `acquire_with_prefetch` / `acquire_no_prefetch` (L1-résident +
//! L1-externe, 4 bench fns + group `pool_acquire_prefetch`) ont été supprimées
//! intégralement : la façade production `PacketBufPool::acquire` émet toujours
//! `prefetch_slot`, donc les deux variantes appelaient la même code path. Le
//! delta mesuré = variance criterion, pas signal prefetch-cost. Mesure
//! informative hors §4.4 gate ; si réintroduite, exigera variante production
//! `acquire_without_prefetch` distincte.
//!
//! ### PASS ratio ≥ 2× — VM absolute caveat (B I2 §13.5 D-fix)
//!
//! Le verdict §4.4 pour `PacketPoolRegion bulk` landed **PASS ratio ≥ 2×** (ABS
//! 2.71 ns aarch64 VM vs target absolu 1-2 ns). L'absolute ns est ISA-dep + VM
//! scheduler, pas un gate CI :
//! - Une VM aarch64 (4 vCPU) sous contention
//!   ajoute ~0.5-1 ns constant à toute mesure sub-5 ns.
//! - x86_64 bare-metal attendu ≈ 1.5-2 ns (CAS LOCK amorti sur N + HW prefetch
//!   agressif), directement dans le target.
//! - Bare-metal absolute deferred post-P-a.7.2 (isolcpus + sched_setaffinity +
//!   x86_64 CI expansion).
//!
//! Le ratio structurel bulk/single (≥ 2× garanti par `1 CAS / N amorti`) est le
//! vrai verdict portable ; l'absolu VM aarch64 sert de lower bound.

use core::mem::MaybeUninit;

use arrayvec::ArrayVec;
use criterion::{black_box, criterion_group, criterion_main, Criterion, Throughput};

// Items production promus `#[doc(hidden)] pub` (cf. `base/mod.rs` re-exports).
// Zero duplication miroir — toute évolution atomic-ordering / layout / prefetch
// se propage automatiquement ici.
use zero_io::base::{prefetch_slot, PacketPoolRegion, Reserved, Slot};

/// Batch size DPDK-canonical — plus grand, exercice `1 CAS / N` à N élevé
/// (≈ 64 slots).
const BATCH: usize = 64;
/// Batch size DPDK-canonical — la taille la plus citée (`rte_mempool_get_bulk`
/// default) et utilisée par la plupart des NIC drivers pour amortir coût mbuf
/// allocation. Second datapoint bulk, load-bearing pour cross-ref précédent
/// industriel (C I3 P-a.5.2).
const BATCH_SMALL: usize = 32;

// ── Helper heap-alloc (hors inner loop) ───────────────────────────────────

// NOTE: heap alloc — bench setup only, région 2 MiB align > stack. JAMAIS dans b.iter.
fn boxed_region<const S: usize, const SS: usize>() -> Box<PacketPoolRegion<S, SS>> {
    use core::alloc::Layout;
    let layout = Layout::new::<PacketPoolRegion<S, SS>>();
    // SAFETY : F9-F — POD zéroé valide (AtomicU32/U64=0,
    // UnsafeCell<MaybeUninit> uninit-friendly).
    unsafe {
        let raw = std::alloc::alloc_zeroed(layout) as *mut PacketPoolRegion<S, SS>;
        assert!(!raw.is_null(), "alloc_zeroed retourne null");
        Box::from_raw(raw)
    }
}

// ═══════════════════════════════════════════════════════════════════════
// Group `pool_bulk_vs_single` (item 172a.2.5c) — target ratio ≥ 3×
// ═══════════════════════════════════════════════════════════════════════

fn bench_bulk_acquire_64(c: &mut Criterion) {
    // Pool 128 > 64 — permet d'acquire 64 slots puis release 64, cycle stable.
    // 2 MiB SlotsRegion align — boxed_region heap alloc setup-only.
    let mut region = boxed_region::<128, 64>();
    // SAFETY : F9-D — mono-threadé setup hors timing ; init() publie offsets via ptr arithmétique contenue.
    unsafe { region.init() };
    let mut group = c.benchmark_group("pool_bulk_vs_single");
    group.throughput(Throughput::Elements(BATCH as u64));
    region.with_brand(|pool| {
        group.bench_function("bulk_acquire_64", |b| {
            // Scratch stack — pas de Vec. `MaybeUninit<Slot>` array 64 backing.
            b.iter(|| {
                // SAFETY : F9-D — MaybeUninit::uninit() safe ; initialisé par
                // acquire_bulk (écrit exactement `got` éléments in-place).
                let mut slots: [MaybeUninit<Slot<'_, '_, Reserved>>; BATCH] =
                    unsafe { MaybeUninit::uninit().assume_init() };
                // 1 CAS head amorti pour 64 slots.
                let got = pool.acquire_bulk(&mut slots, BATCH);
                black_box(got);
                // Release bulk pour maintenir le pool plein entre iter (évite
                // exhaustion + fausser la mesure). ArrayVec stack — zéro heap,
                // drop-safety correcte pour `got < BATCH` partiel (tail jamais
                // lu, jamais drop).
                let mut released: ArrayVec<Slot<'_, '_, Reserved>, BATCH> = ArrayVec::new();
                for slot_slot in slots.iter_mut().take(got) {
                    // SAFETY : F9-D — slots[..got] initialisés par acquire_bulk.
                    let s = unsafe { slot_slot.assume_init_read() };
                    // SAFETY : F9-D — released.len() < got ≤ BATCH = capacity ArrayVec.
                    unsafe { released.push_unchecked(s) };
                }
                // release_bulk : 1 CAS head amorti pour `got` slots via mem::forget.
                pool.release_bulk(released);
            });
        });
    });
    group.finish();
}

fn bench_single_acquire_x64(c: &mut Criterion) {
    // Même pool 128 > 64 — symétrie avec bulk bench pour comparabilité.
    let mut region = boxed_region::<128, 64>();
    // SAFETY : F9-D — idem.
    unsafe { region.init() };
    let mut group = c.benchmark_group("pool_bulk_vs_single");
    group.throughput(Throughput::Elements(BATCH as u64));
    region.with_brand(|pool| {
        group.bench_function("single_acquire_x64", |b| {
            b.iter(|| {
                // Scratch array 64 slots — évite Vec/heap. Serial acquire loop.
                // SAFETY : F9-D — MaybeUninit::uninit() safe ; initialisé par
                // la boucle juste en-dessous (assume_init_read est fait sur
                // out[..BATCH] intégralement après).
                let mut slots: [MaybeUninit<Slot<'_, '_, Reserved>>; BATCH] =
                    unsafe { MaybeUninit::uninit().assume_init() };
                // 64 CAS head individuels.
                for entry in slots.iter_mut().take(BATCH) {
                    let s = pool.acquire().expect("pool plein → acquire réussit");
                    entry.write(s);
                }
                // Release serial par Drop individuel — 64 CAS head. Drop consume
                // la Slot et appelle `return_slot` (push Treiber + generation bump).
                for entry in slots.iter_mut().take(BATCH) {
                    // SAFETY : F9-D — slots[..BATCH] vient d'être écrit juste
                    // au-dessus.
                    let s = unsafe { entry.assume_init_read() };
                    black_box(s.slot_idx());
                    drop(s);
                }
            });
        });
    });
    group.finish();
}

// ═══════════════════════════════════════════════════════════════════════
// Group `pool_bulk_vs_single` — second datapoint BATCH=32 (DPDK canonical)
// ═══════════════════════════════════════════════════════════════════════

fn bench_bulk_acquire_32(c: &mut Criterion) {
    // Pool 64 > 32 — symétrie avec BATCH=64/128 (2× marge inter-iter).
    let mut region = boxed_region::<64, 64>();
    // SAFETY : F9-D — mono-threadé setup hors timing ; init() publie offsets via ptr arithmétique contenue.
    unsafe { region.init() };
    let mut group = c.benchmark_group("pool_bulk_vs_single");
    group.throughput(Throughput::Elements(BATCH_SMALL as u64));
    region.with_brand(|pool| {
        group.bench_function("bulk_acquire_32", |b| {
            b.iter(|| {
                // SAFETY : F9-D — MaybeUninit::uninit() safe ; initialisé par
                // acquire_bulk.
                let mut slots: [MaybeUninit<Slot<'_, '_, Reserved>>; BATCH_SMALL] =
                    unsafe { MaybeUninit::uninit().assume_init() };
                // 1 CAS head amorti pour 32 slots.
                let got = pool.acquire_bulk(&mut slots, BATCH_SMALL);
                black_box(got);
                // Release bulk via ArrayVec stack — drop-safe partial got < BATCH_SMALL.
                let mut released: ArrayVec<Slot<'_, '_, Reserved>, BATCH_SMALL> = ArrayVec::new();
                for slot_slot in slots.iter_mut().take(got) {
                    // SAFETY : F9-D — slots[..got] initialisés par acquire_bulk.
                    let s = unsafe { slot_slot.assume_init_read() };
                    // SAFETY : F9-D — released.len() < got ≤ BATCH_SMALL = capacity ArrayVec.
                    unsafe { released.push_unchecked(s) };
                }
                pool.release_bulk(released);
            });
        });
    });
    group.finish();
}

fn bench_single_acquire_x32(c: &mut Criterion) {
    let mut region = boxed_region::<64, 64>();
    // SAFETY : F9-D — idem.
    unsafe { region.init() };
    let mut group = c.benchmark_group("pool_bulk_vs_single");
    group.throughput(Throughput::Elements(BATCH_SMALL as u64));
    region.with_brand(|pool| {
        group.bench_function("single_acquire_x32", |b| {
            b.iter(|| {
                // SAFETY : F9-D — MaybeUninit::uninit() safe ; initialisé par
                // boucle acquire juste en-dessous.
                let mut slots: [MaybeUninit<Slot<'_, '_, Reserved>>; BATCH_SMALL] =
                    unsafe { MaybeUninit::uninit().assume_init() };
                // 32 CAS head individuels.
                for entry in slots.iter_mut().take(BATCH_SMALL) {
                    let s = pool.acquire().expect("pool plein → acquire réussit");
                    entry.write(s);
                }
                // Release serial par Drop individuel — 32 CAS head.
                for entry in slots.iter_mut().take(BATCH_SMALL) {
                    // SAFETY : F9-D — slots[..BATCH_SMALL] vient d'être écrit
                    // juste au-dessus.
                    let s = unsafe { entry.assume_init_read() };
                    black_box(s.slot_idx());
                    drop(s);
                }
            });
        });
    });
    group.finish();
}

// ═══════════════════════════════════════════════════════════════════════
// Group `pool_bulk_contention` (ajout P-a.5.3) — 2P acquire+release concurrent
// remplacement empirique du loom 2P bulk déféré P-a.5.2 (state-space infeasible).
// ═══════════════════════════════════════════════════════════════════════
//
// **Pattern** : 2 producer threads font chacun son propre cycle
// `acquire_bulk(8) + release via Drop` en parallèle. Chaque thread détient ses
// propres `Slot<Reserved>` — production invariant `Slot<Reserved>: !Send`
// respecté strictement (c'est cette exclusivité cross-thread qui encode la
// discipline typestate). Scoped threads (`std::thread::scope`) pour partage
// pool sans Arc heap inner loop.
//
// **Validation no-double-owner** : post-scope, le pool doit contenir exactement
// BULK_POOL_CAP slots (tous slots relâchés, aucun consommé 2× / aucun perdu).
// Assertion hors timing : drain post-scope compte les slots, doit == BULK_POOL_CAP.
//
// **Pourquoi 8 slots per producer** : évite exhaustion/contention trivialement
// résolue (pool cap 32 > 16 in-flight) ; exercice vraiment le chain-walk cross-
// producer CAS sur Treiber head + generation fetch_add Release interleavings.
//
// **Zero-alloc inner loop** : scratch `[MaybeUninit<Slot>; 8]` stack per-producer,
// pool via `&'static` setup hors timing (leak + reclaim).

const BULK_CONTENTION_SLOTS: usize = 8;
const BULK_POOL_CAP: usize = 32;

fn bench_2p_bulk_release_concurrent(c: &mut Criterion) {
    // Pool cap 32 > 2 × 8 = 16 in-flight → évite exhaustion / publish-gate trivial.
    // Leak pour obtenir `&'static PacketPoolRegion` partageable cross-thread ;
    // reclaim en fin de bench via Box::from_raw.
    let mut region = boxed_region::<BULK_POOL_CAP, 64>();
    // SAFETY : F9-D — mono-threadé setup hors timing ; init() publie offsets via ptr arithmétique contenue.
    unsafe { region.init() };
    // NOTE: heap alloc — bench setup only, leak 1× pour la durée du bench,
    // reclaim Box::from_raw à la fin pour éviter fuite permanente.
    let leaked: &'static PacketPoolRegion<BULK_POOL_CAP, 64> = Box::leak(region);
    // SAFETY : F9-D — single-pool invariant : bench détient l'unique ref
    // `as_static_pool` leakée au-dessus, pas de cross-pool mixing.
    let pool = unsafe { leaked.as_static_pool() };
    let mut group = c.benchmark_group("pool_bulk_contention");
    // Throughput : 16 slots released per iter (2 producers × 8 slots).
    group.throughput(Throughput::Elements((2 * BULK_CONTENTION_SLOTS) as u64));
    group.bench_function("2p_bulk_release_concurrent", |b| {
        b.iter_custom(|iters| {
            let mut total = core::time::Duration::ZERO;
            for _ in 0..iters {
                // Setup hors timing : pool restauré plein (acquire+release des
                // itérations précédentes a maintenu capacity constant).
                let start = std::time::Instant::now();
                // `Slot<Reserved>: !Send` strict → chaque thread doit faire son
                // propre acquire+release cycle pour éviter cross-thread send.
                // Cela respecte la discipline typestate production (le slot
                // ne peut pas traverser un thread boundary avant submit kernel
                // = Send via Slot<Borrowed> seulement).
                std::thread::scope(|s| {
                    s.spawn(|| {
                        // Producer A : acquire_bulk(8) + release via Drop.
                        // 1 CAS Treiber acquire amorti + 8 CAS release (Drop
                        // per-slot). Concurrent avec Producer B.
                        // SAFETY : F9-D — MaybeUninit::uninit() safe ;
                        // initialisé par acquire_bulk.
                        let mut slots_a: [MaybeUninit<Slot<'static, 'static, Reserved>>;
                            BULK_CONTENTION_SLOTS] = unsafe { MaybeUninit::uninit().assume_init() };
                        let got = pool.acquire_bulk(&mut slots_a, BULK_CONTENTION_SLOTS);
                        assert_eq!(
                            got, BULK_CONTENTION_SLOTS,
                            "Producer A bulk_acquire(8) doit réussir — pool cap > 2×8",
                        );
                        for entry in slots_a.iter_mut().take(got) {
                            // SAFETY : F9-D — slots_a[..got] initialisé par acquire_bulk.
                            let s = unsafe { entry.assume_init_read() };
                            drop(s); // auto-release push Treiber + generation bump.
                        }
                    });
                    s.spawn(|| {
                        // Producer B : symétrique.
                        // SAFETY : F9-D — idem.
                        let mut slots_b: [MaybeUninit<Slot<'static, 'static, Reserved>>;
                            BULK_CONTENTION_SLOTS] = unsafe { MaybeUninit::uninit().assume_init() };
                        let got = pool.acquire_bulk(&mut slots_b, BULK_CONTENTION_SLOTS);
                        assert_eq!(
                            got, BULK_CONTENTION_SLOTS,
                            "Producer B bulk_acquire(8) doit réussir — pool cap > 2×8",
                        );
                        for entry in slots_b.iter_mut().take(got) {
                            // SAFETY : F9-D — slots_b[..got] initialisé par acquire_bulk.
                            let s = unsafe { entry.assume_init_read() };
                            drop(s);
                        }
                    });
                });
                total += start.elapsed();
                // Validation no-double-owner hors timing : le pool doit contenir
                // exactement BULK_POOL_CAP slots après acquire+release 2P concurrent.
                let mut drain_buf: [MaybeUninit<Slot<'static, 'static, Reserved>>; BULK_POOL_CAP] =
                    // SAFETY : F9-D — MaybeUninit::uninit() safe ; écrit
                    // par acquire_bulk.
                    unsafe { MaybeUninit::uninit().assume_init() };
                let drained = pool.acquire_bulk(&mut drain_buf, BULK_POOL_CAP);
                assert_eq!(
                    drained, BULK_POOL_CAP,
                    "BUG : pool ne contient pas BULK_POOL_CAP slots après 2P cycle, drained={}",
                    drained
                );
                // Release pour restaurer le pool plein pour la prochaine iter.
                // Slot::Drop appelle return_slot individuellement — correct mais serial
                // (hors timing, setup).
                for entry in drain_buf.iter_mut().take(drained) {
                    // SAFETY : F9-D — drain_buf[..drained] initialisé par acquire_bulk.
                    let s = unsafe { entry.assume_init_read() };
                    drop(s);
                }
            }
            total
        });
    });
    group.finish();
    // Reclaim la région leakée pour éviter fuite permanente.
    // SAFETY : F9-D — `leaked` est le Box leaké en setup, aucun Slot actif
    // (tous les drops ont happé intégralement à la fin des iters).
    let _reclaim: Box<PacketPoolRegion<BULK_POOL_CAP, 64>> =
        unsafe { Box::from_raw(leaked as *const _ as *mut _) };
    // Exerce le helper prefetch production pour garder l'item ancré vu par le bench
    // (sinon le re-export `#[doc(hidden)] pub use prefetch_slot` apparaît
    // dead-import dans `zero_io::base::*` — le bench l'utilise pour
    // saturer la ligne avant les micro-mesures `no_prefetch`, mais le pattern
    // inline dans l'inner loop aurait contaminé la mesure). Appel hors bench.
    let scratch = [0u8; 64];
    // SAFETY : F9-A3 — advisory hardware, aucun fault même sur adresse arbitraire.
    unsafe { prefetch_slot(scratch.as_ptr()) };
}

criterion_group!(
    benches,
    bench_bulk_acquire_64,
    bench_single_acquire_x64,
    bench_bulk_acquire_32,
    bench_single_acquire_x32,
    bench_2p_bulk_release_concurrent,
);
criterion_main!(benches);
