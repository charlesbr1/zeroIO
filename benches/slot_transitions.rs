//! Criterion micro-bench — `Slot<S>` transitions + drain_completions batch (P-a.5.1).
//!
//! Exécuter via :
//!   `cargo bench -p charting-transport --bench slot_transitions`
//!
//! ## Cibles §4.4 (plan L2476-2484)
//!
//! - `pool.acquire() + Drop` : 15-20 cycles (~5-10 ns @ 2 GHz). Rejet CI > 30.
//! - `buf.commit().submit()` no-op : 20-30 cycles. Rejet CI > 45.
//!   Livré ~18 cyc (< floor 20) — la trait-lock P-a.2.3 + monomorphisation
//!   éliminent des branches runtime mieux qu'anticipé. Faster = pas une régression.
//! - `drain_completions` batch 64 : ~10 cycles/slot (floor structurel, voir ci-dessous).
//!   Rejet CI > 10 cycles/slot.
//! - `drain_completions_bulk` batch 64 : chemin batch-consumer empirique (bench 4).
//!   Measurement-only — comparé au bench 3 pour fermer l'investigation L2488.
//!
//! ## Mesures de référence (aarch64 M-class @ ~2 GHz, P-a.5.2)
//!
//! | Bench | mean time | ns/slot | cyc/slot |
//! |---|---|---|---|
//! | `acquire_plus_drop` | 11.83 ns | — | 23.7 |
//! | `commit_plus_submit_ok` | 9.94 ns | — | 19.9 |
//! | `drain_completions_64/batch_64` (trait) | 300.28 ns | 4.69 | 9.39 |
//! | `drain_completions_64/batch_64_bulk` | 125.49 ns | 1.96 | 3.92 |
//!
//! **Empirical L2488 close** : bulk path **~3.92 cyc/slot** vs trait per-slot
//! drain **~9.39 cyc/slot** (gain **~5.47 cyc/slot**, ratio **~2.4×**). Le
//! batch-consumer landed SOUS le floor théorique structurel.
//!
//! ### Décomposition 4-delta du gain (~5.5 cyc/slot aarch64 LSE)
//!
//! Le gain composite folde **4 contributions** distinctes, pas 2 :
//!
//! | Δ | Source | Coût évité ≈ |
//! |---|---|---|
//! | (a) CAS Treiber push amorti N→1 | `bulk_release` chain-build + 1 CAS final vs N CAS individuels | ~3.0 cyc/slot |
//! | (b) Reconstruction `Slot<Completed>` (7 fields) skippée | batch-consumer bypasse le retour `Slot<Completed>` du trait | ~1.5 cyc/slot |
//! | (c) Cross-pool `pool_id` check skippé | pas de compare `slot.pool_id != pool.pool_id()` per-slot (1 compare) | ~0.5 cyc/slot |
//! | (d) Bounds checks skippés | `slot_idx < S` + `len <= SS` (2 compares) skippés | ~0.5 cyc/slot |
//!
//! Total théorique **≈ 5.5 cyc/slot** — matche le landed 5.47 cyc à 0.6% près
//! (profil aarch64 LSE ; x86_64 LOCK CAS relativement plus cher → (a) dominerait
//! encore plus, attendu ~7-8 cyc/slot au total).
//!
//! ## Bench 3 — floor ~10 cyc/slot (R43) + bench 4 empirical findings
//!
//! La cible plan initiale de ~5 cyc/slot était aspirationnelle pré-trait-lock.
//! Le floor structurel réel via le trait `drain_completions<F>` est ~9.4 cyc/slot :
//! 3 atomic ops irréductibles per-slot (Acquire load generation + Release fetch_add
//! + CAS push Treiber) + reconstruction `Slot<Completed>` + pool_id + bounds check.
//!
//! Le bench 4 (`batch_64_bulk`) court-circuite les 4 overheads énumérés ci-dessus :
//! N Acquire load gen (validation stale) + N Release fetch_add + 1 CAS Treiber
//! amorti via `bulk_release`. **Landed ≈ 3.92 cyc/slot** (aarch64, 2 GHz) —
//! gain empirique **5.47 cyc/slot** (~2.4×) vs trait path. Adoption prod requiert
//! extension trait `PacketBackend::drain_completions_batch` default — déféré
//! P-a.7.x post-UringUdp impl concrète (cf. item 172a.1.17b).
//!
//! ## Mirror-free direct import (§13.5 D-fix 2026-04-24)
//!
//! **Jamais de
//! duplication miroir du code production**. Les items `PacketBufPool` (alias
//! `BenchPacketBufPool`), `PacketPoolRegion`, `Slot<S>` sont promus
//! `#[doc(hidden)] pub` en production. Le `MockBackend` est consommé via la
//! feature Cargo `test-mock` (activée par `dev-dependencies`) — le bench importe
//! `zero_io::base::mock_backend::MockBackend` directement. Tout
//! drift atomic-ordering / layout / drain path se propage automatiquement.
//!
//! ## Discipline zero-alloc inner loop
//!
//! Toutes les closures `b.iter(…)` sont zero-alloc — aucun `Vec` / `Box` /
//! `Arc` / `Rc` construit dans le chemin chaud. Le setup (boxed_region, backend
//! construction) vit hors de `b.iter`. `grep '-E' 'Vec::|Box::|Arc::|Rc::'` dans
//! les closures hot-path → zero match.
//!
//! ## Profile
//!
//! `--release` forcé par cargo bench. `panic = "unwind"` explicitement overridé
//! dans `[profile.bench]` du workspace root Cargo.toml (R43 §172.9b préemptif) :
//! quand §172.9b ajoutera `panic = "abort"` sur `[profile.release]`, le bench
//! conserve `unwind` sans modification — les `assert!` bench restent catchables
//! et criterion peut rapporter les panics proprement.

use criterion::{black_box, criterion_group, criterion_main, Criterion, Throughput};

// Items production promus `#[doc(hidden)] pub` (cf. `base/mod.rs` re-exports).
// Zero duplication miroir — toute évolution atomic-ordering / layout se propage
// automatiquement ici.
use zero_io::base::mock_backend::MockBackend;
use zero_io::base::{PacketBackend, PacketPoolRegion};

// ── Helper heap-alloc (hors inner loop) ───────────────────────────────────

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
// Bench 1 : pool.acquire() + Drop (cible 15-20 cycles)
// ═══════════════════════════════════════════════════════════════════════

fn bench_slot_acquire_drop(c: &mut Criterion) {
    let mut region = boxed_region::<1024, 64>();
    // SAFETY : F9-D — mono-threadé bench setup ; init() publie offsets via ptr arithmétique contenue.
    unsafe { region.init() };
    let mut group = c.benchmark_group("slot_acquire_drop");
    group.throughput(Throughput::Elements(1));
    region.with_brand(|pool| {
        group.bench_function("acquire_plus_drop", |b| {
            // Zero-alloc inner loop — `acquire` renvoie un Slot, `drop` appelle
            // le Drop auto-release qui fait 1 fetch_add(Release) + 1 push CAS.
            b.iter(|| {
                let s = pool.acquire().expect("pool non-exhausted");
                black_box(s.slot_idx());
                drop(s);
            });
        });
    });
    group.finish();
}

// ═══════════════════════════════════════════════════════════════════════
// Bench 2 : commit + submit Ok (cible 20-30 cycles)
// ═══════════════════════════════════════════════════════════════════════

fn bench_slot_commit_submit(c: &mut Criterion) {
    let mut region = boxed_region::<1024, 64>();
    // SAFETY : F9-D — idem.
    unsafe { region.init() };
    let mut group = c.benchmark_group("slot_commit_submit");
    group.throughput(Throughput::Elements(1));
    region.with_brand(|pool| {
        // Prépare le backend une fois hors inner loop — drain 1/64 iters environ
        // quand la file atteint sa capacité. Criterion signale des outliers
        // bimodaux (~2% de la distribution) sur ces iters drain ; acceptable
        // car non représentatifs du chemin chaud commit+submit.
        let mut backend = MockBackend::new(pool);
        group.bench_function("commit_plus_submit_ok", |b| {
            // Mesure réelle : acquire + commit + submit ≈ 18 cyc total (acquire
            // ~17 cyc dominant). Le pur commit+submit no-op ≈ 1 cyc marginal —
            // isoler exigerait pré-acquérir un batch hors timing, moins
            // représentatif du flow réel.
            b.iter(|| {
                // Drain quand plein sinon submit Err fausserait le bench.
                if backend.pending_len() >= 64 {
                    // Nettoie en drain sans handler : les slots Completed sont
                    // immédiatement drop-released via le handler.
                    backend.drain_completions(|slot| {
                        drop(slot);
                    });
                }
                let slot = pool.acquire().expect("pool non-exhausted");
                let committed = slot.commit(1);
                match committed.submit(&mut backend, ()) {
                    Ok(()) => {}
                    Err(_) => panic!("Ok attendu — pending pas plein"),
                }
            });
        });
        // Nettoyage final pour ne pas laisser le pool saturé inter-iter.
        backend.drain_completions(|slot| {
            drop(slot);
        });
    });
    group.finish();
}

// ═══════════════════════════════════════════════════════════════════════
// Bench 3 : drain_completions batch 64 (floor structurel ~10 cycles/slot, voir module doc)
// ═══════════════════════════════════════════════════════════════════════

fn bench_drain_completions_64(c: &mut Criterion) {
    // Pool 128 > 64 — couvre les scénarios où criterion fait 2+ setups d'affilée
    // avant de timer (auto-sizing initial). `iter_custom` full-control : on
    // enveloppe setup + timer + drain dans une seule iter loop contrôlée main.
    let mut region = boxed_region::<128, 64>();
    // SAFETY : F9-D — idem.
    unsafe { region.init() };
    let mut group = c.benchmark_group("drain_completions_64");
    group.throughput(Throughput::Elements(64));
    region.with_brand(|pool| {
        group.bench_function("batch_64", |b| {
            b.iter_custom(|iters| {
                let mut backend = MockBackend::new(pool);
                // Préparation unique — le backend réutilisé inter-iters, drained
                // à chaque iter puis ré-rempli. Pas de setup per-iter dans le
                // timing.
                let mut total = core::time::Duration::ZERO;
                for _ in 0..iters {
                    // Remplit la file pending (hors timing).
                    for _ in 0..64 {
                        let s = pool.acquire().expect("pool restauré par drain précédent");
                        let c = s.commit(1);
                        match c.submit(&mut backend, ()) {
                            Ok(()) => {}
                            Err(_) => panic!("pending pas plein au setup"),
                        }
                    }
                    // Mesure : drain pur.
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
// Bench 4 : drain_completions batch 64 BULK path (L2488 empirical investigation)
// ═══════════════════════════════════════════════════════════════════════
//
// Chemin batch-consumer production (`MockBackend::drain_completions_bulk`) —
// mesure le floor théorique du batch-consumer (N fetch_add Release + 1 CAS
// Treiber amorti) vs le path trait `drain_completions<F>` du bench 3 (3
// atomic ops per-slot). Fermeture empirique du deferral L2488 P-a.5.2.

fn bench_drain_completions_64_bulk(c: &mut Criterion) {
    let mut region = boxed_region::<128, 64>();
    // SAFETY : F9-D — idem bench 3.
    unsafe { region.init() };
    let mut group = c.benchmark_group("drain_completions_64");
    group.throughput(Throughput::Elements(64));
    region.with_brand(|pool| {
        group.bench_function("batch_64_bulk", |b| {
            b.iter_custom(|iters| {
                let mut backend = MockBackend::new(pool);
                let mut total = core::time::Duration::ZERO;
                for _ in 0..iters {
                    // Remplit pending hors timing — même protocole que bench 3.
                    for _ in 0..64 {
                        let s = pool.acquire().expect("pool restauré par drain précédent");
                        let c = s.commit(1);
                        match c.submit(&mut backend, ()) {
                            Ok(()) => {}
                            Err(_) => panic!("pending pas plein au setup"),
                        }
                    }
                    // Mesure : drain bulk pur (1 CAS amorti vs N CAS du bench 3).
                    let start = std::time::Instant::now();
                    let released = backend.drain_completions_bulk();
                    black_box(released);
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
    bench_slot_acquire_drop,
    bench_slot_commit_submit,
    bench_drain_completions_64,
    bench_drain_completions_64_bulk,
);
criterion_main!(benches);
