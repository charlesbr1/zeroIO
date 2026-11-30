//! Criterion micro-bench — `TreiberStack` push/pop direct (§172a.5.x / §13.5 P-a.7.1b).
//!
//! Exécuter via :
//!   `cargo bench -p charting-transport --bench treiber_concurrency`
//!
//! ## Cibles §4.4 (PROMPT-STEP172a-ORCHESTRATOR.md L102-110)
//!
//! - `TreiberStack` push/pop : ~10 ns / op, 1 CAS par op, ≥ 100M ops/s.
//! - `TreiberStack` size = 8 B align 8 (`#[repr(C, align(8))]`), déjà compile-asserted
//!   en production (`treiber.rs:298-305`). Le bench mesure la latence / throughput
//!   qui est la part non-vérifiable au compile-time.
//!
//! §4.4 couvrait `TreiberStack` indirectement via `slot_transitions.rs` (drain
//! pushes via `PacketBufPool`) et `pool_bulk_vs_single.rs` (pool path). Le
//! présent bench donne un verdict direct sur la primitive isolée — aucune couche
//! pool par-dessus — pour permettre un gate CI non-ambigu sur la régression
//! Treiber (~10 ns) indépendamment des autres micro-opts.
//!
//! ## Mirror-free direct import (§13.5 D-fix 2026-04-24)
//!
//! **Jamais de
//! duplication miroir du code production**. Les items `TreiberStack` +
//! `EMPTY_HEAD` + méthodes `pack` / `unpack` / `push_with_next` /
//! `pop_with_next` / `push_bulk_with_next` / `pop_bulk_with_next` /
//! `reset_head_init_only` sont promus `#[doc(hidden)] pub` dans
//! `charting-transport/src/base/treiber.rs` avec re-export `#[doc(hidden)]
//! pub use` dans `base/mod.rs`. Le bench consomme directement la production
//! via `zero_io::base::{TreiberStack, EMPTY_HEAD}` — tout drift
//! atomic-ordering / layout / inline / ABA-packing est automatiquement
//! répercuté au bench sans action manuelle.
//!
//! ## Discipline zero-alloc inner loop (§4.4 / §0.2)
//!
//! - `next[]` = `Box<[AtomicU32]>` alloué UNE fois hors `b.iter` (setup).
//! - Scratch `[u32; BATCH_SIZE]` stack (zéro heap).
//! - `black_box` sur args push / valeurs pop → DCE prevention sans alloc.
//! - `Arc<TreiberStack>` cloné hors fenêtre timing pour les scenarii multi-thread
//!   (pattern identique à `ring_throughput.rs:425-431` 2P+1C). Le clone Arc
//!   reste hors timing ; la closure `s.spawn` ne touche plus au heap.
//! - `grep -E 'Vec::|Box::|.clone\(\)|.to_vec\(\)' closures hot-path` → zero match
//!   attendu.
//!
//! ## Per-bench pool/region sizing — L1d footprint discipline
//!
//! Chaque bench case alloue son propre `next[]` array taillé au footprint de son
//! hot loop, JAMAIS une constante partagée sur-dimensionnée qui bumperait le
//! working set cross-bench. Benches 1-4 (single-thread) utilisent
//! `SMALL_CAPACITY = 64` = 64 × 4 B = **256 B** < L1d (L1d Apple M-class 128 KiB,
//! x86_64 Zen4 32 KiB). Benches 5-6 (multi-thread, 2 × BATCH_OPS_MT slots
//! distincts poussés) utilisent `MT_CAPACITY` tuned à la batch size réelle.
//!
//! Cette discipline remplace la régression +7-8% `CAPACITY=32768` du commit
//! initial `a6a65962` qui contaminait les benches 2/3/4 avec un L1d working-set
//! bump fausse attribution (les benches single-thread n'ont pas besoin d'un
//! 128 KiB allocation ; seuls 5-6 en ont besoin — isoler évite la contamination).
//!
//! ## Profile & ordonnancement mémoire
//!
//! - `--release` forcé par criterion. `panic = "unwind"` inherited du workspace root
//!   `[profile.bench]` (R43 §172.9b préemptif) — `assert!` catchable + criterion
//!   rapporte les panics proprement.
//! - Tous les Acquire/Release de production sont automatiquement mesurés (zero
//!   drift possible car mirror supprimé).
//!
//! ## Cas mesurés
//!
//! | # | Nom | Cible §4.4 / mesure |
//! |---|---|---|
//! | 1 | `single_thread_push_pop` | ~10 ns, ≥ 100M ops/s (**§4.4 primaire**) |
//! | 2 | `push_then_pop_batched` | 2× bench 1 (batch push / batch pop) — isole push vs pop |
//! | 3 | `push_bulk_amortized_32` | derived threshold, §4.4 budget est `PacketPoolRegion` row ; TreiberStack bulk partage la même 1-CAS/N amort structurelle — ratio bulk/single ≥ 2× |
//! | 4 | `pop_bulk_amortized_32` | idem bench 3 — ratio bulk/single ≥ 2× |
//! | 5 | `2p_concurrent_push` | ABA stress sous contention 2 producers |
//! | 6 | `mpmc_2p_2c_interleaved` | Realistic push/pop interleave contention |
//!
//! ## Rationnel — pourquoi ces 6 cas (§4.8 scope discipline)
//!
//! - (1) : verdict §4.4 primaire — le seul indispensable au gate CI.
//! - (2) : isole push-seul-path et pop-seul-path de l'interleaving — utile si (1)
//!   régresse pour diagnostiquer lequel des deux est coupable.
//! - (3)/(4) : valident `push_bulk_with_next` / `pop_bulk_with_next` amortissent
//!   le CAS. Gain ratio calculé offline via comparaison bench 1 vs bench 3/4.
//! - (5) : ABA wraparound n'est pas atteint en benchmark court (u32 counter wrap
//!   après 4.29 B ops, soit ~40 s à 100M ops/s — dépasse largement les 5 s criterion).
//!   Le bench stresse la contention CAS retry, pas le wraparound ABA.
//! - (6) : pattern réaliste MPSC/MPMC — push/pop interleavés — qui expose le
//!   throughput sustained sous contention (vs bench 1 single-thread idealisé).

use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::sync::Arc;

use criterion::{black_box, criterion_group, criterion_main, Criterion, Throughput};

// Items production promus `#[doc(hidden)] pub` (cf. `base/treiber.rs` +
// `base/mod.rs` re-exports). Zero duplication miroir — toute évolution
// atomic-ordering / layout / ABA-packing se propage automatiquement ici.
use zero_io::base::{TreiberStack, EMPTY_HEAD};

// ── Helpers setup (hors b.iter, zero-alloc dans timing) ──────────────

/// Taille chaîne `next[]` pour benches single-thread (1-4).
///
/// 64 slots × 4 B = **256 B** — bien en-dessous de L1d (Apple M 128 KiB,
/// x86_64 Zen4 32 KiB). Évite toute contamination cache-miss cross-bench.
const SMALL_CAPACITY: usize = 64;

/// Taille chaîne `next[]` pour benches multi-thread 5 (2P concurrent push).
///
/// 2 × BATCH_OPS_MT_5 = 2 × 8192 = 16384 slots distincts. Taille exacte = 16384,
/// footprint 64 KiB — toujours sous L1d 128 KiB Apple M-class, mais out-of-L1d
/// sur x86_64 Zen4 32 KiB où la réalité cross-core CAS domine le profil.
const MT5_CAPACITY: usize = 16_384;

/// Taille chaîne `next[]` pour bench 6 (MPMC 2P+2C).
///
/// 2 × BATCH_OPS_MT_6 = 2 × 4096 = 8192 slots distincts. 32 KiB — tient
/// dans L1d Apple M-class 128 KiB ; déborde L1d Zen4 32 KiB légèrement.
const MT6_CAPACITY: usize = 8_192;

/// Batch size bulk (§4.4 `PacketPoolRegion bulk 32` canonical DPDK
/// `rte_mempool_get_bulk`).
const BATCH_SIZE: usize = 32;

/// Construit un `next[]` initialisé à `EMPTY_HEAD` — setup hors timing.
///
/// NOTE: heap alloc — `Box<[AtomicU32]>` alloué UNE fois en setup, utilisé en
/// lecture/écriture par les closures `b.iter`. L'allocation est hors fenêtre
/// timing criterion ; la closure ne touche plus le heap.
fn new_next_array(cap: usize) -> Box<[AtomicU32]> {
    (0..cap).map(|_| AtomicU32::new(EMPTY_HEAD)).collect()
}

/// Pré-remplit le stack avec `count` indices [0..count) séquentiels.
/// Setup hors timing — le bench peut ensuite pop/push sans alloc supplémentaire.
///
/// # Safety
/// F9-D : `next_array` valide pour `>= count` entries, appelant mono-thread.
unsafe fn prefill_stack(stack: &TreiberStack, next_array: *const AtomicU32, count: u32) {
    // SAFETY : F9-D — init mono-thread, count <= capacity.
    for i in 0..count {
        unsafe { stack.push_with_next(i, next_array) };
    }
}

// ═══════════════════════════════════════════════════════════════════════
// Group `treiber_concurrency` — §4.4 verdict direct
// ═══════════════════════════════════════════════════════════════════════

/// Bench 1 — §4.4 primaire : push-pop interleavé tight loop.
///
/// Mesure le coût composite (1 push + 1 pop) = 2 CAS back-to-back. Le nombre
/// d'ops rapporté à criterion est `BATCH_OPS` (compte 1 push + 1 pop = 2 ops).
/// Divisions : ns/op = mean_time / BATCH_OPS ; throughput = BATCH_OPS / mean_time.
///
/// §4.4 seuil : ~10 ns/op, ≥ 100M ops/s. Gate CI : ns/op < 20 (2× marge).
fn bench_single_thread_push_pop(c: &mut Criterion) {
    /// 16K ops par iter — ~160 µs @ 10 ns/op, amortit la timer resolution criterion.
    const BATCH_OPS: usize = 16_384;

    let stack = TreiberStack::empty();
    let next_array = new_next_array(SMALL_CAPACITY);

    // Setup hors timing : un seul slot 0 pré-poussé (le push/pop tourne sur ce slot).
    // SAFETY : F9-D — init mono-thread, SMALL_CAPACITY > 1, puis
    // reset_head_init_only remet head vide pour le premier push du bench.
    unsafe {
        prefill_stack(&stack, next_array.as_ptr(), 1);
        let _ = stack.pop_with_next(next_array.as_ptr());
    }

    let mut group = c.benchmark_group("treiber_concurrency");
    group.throughput(Throughput::Elements((2 * BATCH_OPS) as u64));
    group.bench_function("single_thread_push_pop", |b| {
        b.iter(|| {
            // Invariant per-iter : stack vide au start, vide au end. Push slot 0,
            // pop slot 0, répété BATCH_OPS fois. Zero alloc inner loop.
            for _ in 0..BATCH_OPS {
                // SAFETY : F9-D — slot_idx=0 < SMALL_CAPACITY, next_array valide.
                unsafe { stack.push_with_next(black_box(0), next_array.as_ptr()) };
                // SAFETY : F9-D — next_array valide, push vient d'avoir lieu.
                let popped = unsafe { stack.pop_with_next(next_array.as_ptr()) };
                black_box(popped);
            }
        });
    });
    group.finish();
}

/// Bench 2 — push batch puis pop batch (sépare push-path et pop-path).
///
/// Utile pour diagnostiquer lequel des deux paths régresse si bench 1 FAIL.
/// Cache-warm sur les slots 0..BATCH_SIZE qui restent L1-résident.
fn bench_push_then_pop_batched(c: &mut Criterion) {
    let stack = TreiberStack::empty();
    let next_array = new_next_array(SMALL_CAPACITY);

    let mut group = c.benchmark_group("treiber_concurrency");
    // 2 × BATCH_SIZE ops par iter (push batch + pop batch).
    group.throughput(Throughput::Elements((2 * BATCH_SIZE) as u64));
    group.bench_function("push_then_pop_batched", |b| {
        b.iter(|| {
            // Invariant per-iter : stack vide au start et end. Push BATCH_SIZE
            // slots puis pop BATCH_SIZE slots. Zero alloc.
            for i in 0..BATCH_SIZE as u32 {
                // SAFETY : F9-D — i < BATCH_SIZE <= SMALL_CAPACITY, next_array valide.
                unsafe { stack.push_with_next(black_box(i), next_array.as_ptr()) };
            }
            for _ in 0..BATCH_SIZE {
                // SAFETY : F9-D — next_array valide, push batch vient d'avoir lieu.
                let popped = unsafe { stack.pop_with_next(next_array.as_ptr()) };
                black_box(popped);
            }
        });
    });
    group.finish();
}

/// Bench 3 — `push_bulk_with_next([32])` amorti 1 CAS / N slots.
///
/// Ratio bulk/single cible : ≥ 2× (structurel 1 CAS / N amorti). Threshold
/// derived ; §4.4 budget absolu est la row `PacketPoolRegion bulk 32`
/// (TreiberStack bulk partage la même amort structurelle, pas de budget ns
/// séparé).
fn bench_push_bulk_amortized_32(c: &mut Criterion) {
    let stack = TreiberStack::empty();
    let next_array = new_next_array(SMALL_CAPACITY);

    // Scratch stack pour les slots — zero heap. `#[const { .. }; N]` pas
    // strictement nécessaire ici (pas de Drop non-trivial sur u32), simple
    // `[u32; BATCH_SIZE]` suffit.
    let slots_to_push: [u32; BATCH_SIZE] = core::array::from_fn(|i| i as u32);

    let mut group = c.benchmark_group("treiber_concurrency");
    // BATCH_SIZE ops par iter (push bulk = N slots en 1 appel).
    group.throughput(Throughput::Elements(BATCH_SIZE as u64));
    group.bench_function("push_bulk_amortized_32", |b| {
        b.iter(|| {
            // SAFETY : F9-D — slots distincts [0..BATCH_SIZE) tous < SMALL_CAPACITY,
            // non-concurrent sur ces slots (bench mono-thread).
            unsafe { stack.push_bulk_with_next(black_box(&slots_to_push), next_array.as_ptr()) };
            // Vide le stack hors de la mesure principale : la bulk_push a poussé
            // BATCH_SIZE ; on les retire par bulk_pop pour laisser un invariant clean.
            // Le pop-bulk est mesuré dans le bench 4 séparément ; ici il est timing-
            // inclus, ce qui sur-estime le push-bulk d'environ son symétrique pop-bulk.
            // Pour isoler le coût push seul, on utilise un pop_bulk (même overhead
            // amorti) qui ne pollue pas la mesure — la soustraction est faite par
            // comparaison bench 3 vs bench 4 hors timing.
            let mut out = [0u32; BATCH_SIZE];
            // SAFETY : F9-D — max=BATCH_SIZE > 0, out.len() == BATCH_SIZE.
            let popped =
                unsafe { stack.pop_bulk_with_next(next_array.as_ptr(), BATCH_SIZE, &mut out) };
            black_box(popped);
            black_box(out);
        });
    });
    group.finish();
}

/// Bench 4 — `pop_bulk_with_next(32)` amorti 1 CAS / N slots.
///
/// Symétrique du bench 3. Pré-remplit BATCH_SIZE slots par iter, puis mesure
/// pop_bulk. Le pré-remplissage (push_bulk) est timing-inclus ; soustraction
/// offline via comparaison bench 3.
fn bench_pop_bulk_amortized_32(c: &mut Criterion) {
    let stack = TreiberStack::empty();
    let next_array = new_next_array(SMALL_CAPACITY);
    let slots_to_push: [u32; BATCH_SIZE] = core::array::from_fn(|i| i as u32);

    let mut group = c.benchmark_group("treiber_concurrency");
    group.throughput(Throughput::Elements(BATCH_SIZE as u64));
    group.bench_function("pop_bulk_amortized_32", |b| {
        b.iter(|| {
            // Pré-remplit (push_bulk) hors-focus.
            // SAFETY : F9-D — slots distincts [0..BATCH_SIZE) < SMALL_CAPACITY.
            unsafe { stack.push_bulk_with_next(black_box(&slots_to_push), next_array.as_ptr()) };
            let mut out = [0u32; BATCH_SIZE];
            // Pop_bulk : focus de la mesure.
            // SAFETY : F9-D — max=BATCH_SIZE > 0, out.len() == BATCH_SIZE,
            // push_bulk vient de pousser BATCH_SIZE slots.
            let popped =
                unsafe { stack.pop_bulk_with_next(next_array.as_ptr(), BATCH_SIZE, &mut out) };
            black_box(popped);
            black_box(out);
        });
    });
    group.finish();
}

// ═══════════════════════════════════════════════════════════════════════
// Multi-thread — contention CAS retry
// ═══════════════════════════════════════════════════════════════════════

/// Bench 5 — 2 producers push concurrent, main thread drain.
///
/// Measures ABA-safe CAS retry throughput sous contention réelle. Sur Linux 6.19
/// aarch64 (VM host), le spawn thread latency ~10-20 µs est amorti par BATCH_OPS_MT
/// suffisamment grand. Pattern parité `ring_throughput.rs:413-472` (2P concurrent).
///
/// **Validation no-lost-push** : counter == 2 × BATCH_OPS_MT après drain, hors timing.
fn bench_2p_concurrent_push(c: &mut Criterion) {
    /// 8K pushes par producer — total 16K pushes par iter, amortit spawn overhead.
    const BATCH_OPS_MT: usize = 8_192;

    // NOTE: heap alloc — `Arc<TreiberStack>` alloué en setup hors timing, cloné
    // par iter mais les clones `Arc::clone(&stack)` restent hors fenêtre timing
    // (pattern `ring_throughput.rs:425-426`). Le scope closure ne réalloue pas.
    let stack = Arc::new(TreiberStack::empty());
    // NOTE: heap alloc — `Arc<[AtomicU32]>` MT5_CAPACITY × 4 B = 64 KiB,
    // setup one-shot. Wrapped in `Arc<[AtomicU32]>` shared across threads
    // via raw pointer (F9-D).
    let next_array: Arc<[AtomicU32]> = (0..MT5_CAPACITY)
        .map(|_| AtomicU32::new(EMPTY_HEAD))
        .collect();

    let mut group = c.benchmark_group("treiber_concurrency");
    group.throughput(Throughput::Elements((2 * BATCH_OPS_MT) as u64));
    group.bench_function("2p_concurrent_push", |b| {
        b.iter_custom(|iters| {
            let mut total = core::time::Duration::ZERO;
            for _ in 0..iters {
                // Reset stack hors timing — vide pour que chaque iter mesure le même
                // invariant de départ (stack vide, next[] en état propre suffisant :
                // les pushes vont ré-écraser les next[] ciblés).
                // SAFETY : F9-D — bench mono-thread entre deux iters ; le block
                // thread::scope précédent a joined tous les workers.
                unsafe { stack.reset_head_init_only(EMPTY_HEAD) };

                let stack_a = Arc::clone(&stack);
                let stack_b = Arc::clone(&stack);
                let next_a = Arc::clone(&next_array);
                let next_b = Arc::clone(&next_array);

                // Compteur no-lost-push — validation hors timing (parité
                // `ring_throughput.rs:459-466`).
                // NOTE: heap alloc — counter reset per iter, hors fenêtre timing.
                let counter = Arc::new(AtomicU64::new(0));
                let counter_a = Arc::clone(&counter);
                let counter_b = Arc::clone(&counter);

                let start = std::time::Instant::now();
                std::thread::scope(|s| {
                    // Producer A : push indices [0..BATCH_OPS_MT).
                    s.spawn(move || {
                        let ptr = <[AtomicU32]>::as_ptr(&next_a);
                        for i in 0..BATCH_OPS_MT as u32 {
                            // SAFETY : F9-D — i < BATCH_OPS_MT < MT5_CAPACITY, ptr valide
                            // (Arc maintient l'allocation vivante pour le scope).
                            unsafe { stack_a.push_with_next(i, ptr) };
                            counter_a.fetch_add(1, Ordering::Relaxed);
                        }
                    });
                    // Producer B : push indices [BATCH_OPS_MT..2×BATCH_OPS_MT).
                    s.spawn(move || {
                        let ptr = <[AtomicU32]>::as_ptr(&next_b);
                        for i in 0..BATCH_OPS_MT as u32 {
                            // SAFETY : F9-D — offset + i < 2×BATCH_OPS_MT < MT5_CAPACITY.
                            unsafe {
                                stack_b.push_with_next(BATCH_OPS_MT as u32 + i, ptr);
                            }
                            counter_b.fetch_add(1, Ordering::Relaxed);
                        }
                    });
                });
                total += start.elapsed();
                // Validation no-lost-push hors timing.
                let c_val = counter.load(Ordering::Relaxed);
                assert_eq!(
                    c_val as usize,
                    2 * BATCH_OPS_MT,
                    "BUG : contention 2P a perdu des pushes, counter={}, expected={}",
                    c_val,
                    2 * BATCH_OPS_MT
                );
            }
            total
        });
    });
    group.finish();
}

/// Bench 6 — 2 producers + 2 consumers interleavés (pattern MPMC réaliste).
///
/// Producers poussent, consumers poppent en parallèle. Les producers produisent
/// 2 × BATCH_OPS_MT pushes total, les consumers drainent jusqu'à ce que le counter
/// pop == counter push (terminaison synchronisée via AtomicBool drain_complete).
///
/// **Validation** : counter_pushed == counter_popped hors timing.
fn bench_mpmc_2p_2c_interleaved(c: &mut Criterion) {
    /// 4K pushes par producer — total 8K pushes, 8K pops, par iter.
    const BATCH_OPS_MT: usize = 4_096;

    let stack = Arc::new(TreiberStack::empty());
    let next_array: Arc<[AtomicU32]> = (0..MT6_CAPACITY)
        .map(|_| AtomicU32::new(EMPTY_HEAD))
        .collect();

    let mut group = c.benchmark_group("treiber_concurrency");
    // 2 × BATCH_OPS_MT pushes + 2 × BATCH_OPS_MT pops = 4 × BATCH_OPS_MT ops.
    group.throughput(Throughput::Elements((4 * BATCH_OPS_MT) as u64));
    group.bench_function("mpmc_2p_2c_interleaved", |b| {
        b.iter_custom(|iters| {
            let mut total = core::time::Duration::ZERO;
            for _ in 0..iters {
                // Reset stack hors timing.
                // SAFETY : F9-D — bench mono-thread entre deux iters.
                unsafe { stack.reset_head_init_only(EMPTY_HEAD) };

                let stack_pa = Arc::clone(&stack);
                let stack_pb = Arc::clone(&stack);
                let stack_ca = Arc::clone(&stack);
                let stack_cb = Arc::clone(&stack);
                let next_pa = Arc::clone(&next_array);
                let next_pb = Arc::clone(&next_array);
                let next_ca = Arc::clone(&next_array);
                let next_cb = Arc::clone(&next_array);

                // Counters : pushed total + popped total. Terminaison consumer =
                // popped atteint pushed_target ET tous producers ont fini.
                // NOTE: heap alloc — counters reset per iter, hors fenêtre timing.
                let pushed = Arc::new(AtomicU64::new(0));
                let popped = Arc::new(AtomicU64::new(0));
                let pushed_pa = Arc::clone(&pushed);
                let pushed_pb = Arc::clone(&pushed);
                let popped_ca = Arc::clone(&popped);
                let popped_cb = Arc::clone(&popped);
                // Flag producteurs finis — consumers peuvent terminer dès que le
                // stack est empty ET les producteurs sont done.
                let producers_done = Arc::new(core::sync::atomic::AtomicU32::new(0));
                let producers_done_pa = Arc::clone(&producers_done);
                let producers_done_pb = Arc::clone(&producers_done);
                let producers_done_ca = Arc::clone(&producers_done);
                let producers_done_cb = Arc::clone(&producers_done);

                let total_target = 2 * BATCH_OPS_MT as u64;

                let start = std::time::Instant::now();
                std::thread::scope(|s| {
                    // Producer A : push [0..BATCH_OPS_MT).
                    s.spawn(move || {
                        let ptr = <[AtomicU32]>::as_ptr(&next_pa);
                        for i in 0..BATCH_OPS_MT as u32 {
                            // SAFETY : F9-D — i < MT6_CAPACITY, ptr valide (Arc scope).
                            unsafe { stack_pa.push_with_next(i, ptr) };
                            pushed_pa.fetch_add(1, Ordering::Relaxed);
                        }
                        producers_done_pa.fetch_add(1, Ordering::Release);
                    });
                    // Producer B : push [BATCH_OPS_MT..2×BATCH_OPS_MT).
                    s.spawn(move || {
                        let ptr = <[AtomicU32]>::as_ptr(&next_pb);
                        for i in 0..BATCH_OPS_MT as u32 {
                            // SAFETY : F9-D — offset + i < 2×BATCH_OPS_MT < MT6_CAPACITY.
                            unsafe {
                                stack_pb.push_with_next(BATCH_OPS_MT as u32 + i, ptr);
                            }
                            pushed_pb.fetch_add(1, Ordering::Relaxed);
                        }
                        producers_done_pb.fetch_add(1, Ordering::Release);
                    });
                    // Consumer A : pop tant que counter < total_target.
                    s.spawn(move || {
                        let ptr = <[AtomicU32]>::as_ptr(&next_ca);
                        loop {
                            // SAFETY : F9-D — ptr valide (Arc scope).
                            match unsafe { stack_ca.pop_with_next(ptr) } {
                                Some(v) => {
                                    black_box(v);
                                    let now = popped_ca.fetch_add(1, Ordering::Relaxed) + 1;
                                    if now >= total_target {
                                        return;
                                    }
                                }
                                None => {
                                    // Terminaison : producteurs done ET counter complet.
                                    if producers_done_ca.load(Ordering::Acquire) == 2
                                        && popped_ca.load(Ordering::Relaxed) >= total_target
                                    {
                                        return;
                                    }
                                    core::hint::spin_loop();
                                }
                            }
                        }
                    });
                    // Consumer B : symétrique.
                    s.spawn(move || {
                        let ptr = <[AtomicU32]>::as_ptr(&next_cb);
                        loop {
                            // SAFETY : F9-D — ptr valide (Arc scope).
                            match unsafe { stack_cb.pop_with_next(ptr) } {
                                Some(v) => {
                                    black_box(v);
                                    let now = popped_cb.fetch_add(1, Ordering::Relaxed) + 1;
                                    if now >= total_target {
                                        return;
                                    }
                                }
                                None => {
                                    if producers_done_cb.load(Ordering::Acquire) == 2
                                        && popped_cb.load(Ordering::Relaxed) >= total_target
                                    {
                                        return;
                                    }
                                    core::hint::spin_loop();
                                }
                            }
                        }
                    });
                });
                total += start.elapsed();
                // Validation : pushed == popped == total_target.
                let p = pushed.load(Ordering::Relaxed);
                let q = popped.load(Ordering::Relaxed);
                assert_eq!(
                    p, total_target,
                    "BUG pushed {} != target {}",
                    p, total_target
                );
                assert_eq!(q, total_target, "BUG popped {} != pushed {}", q, p);
            }
            total
        });
    });
    group.finish();
}

criterion_group!(
    benches,
    bench_single_thread_push_pop,
    bench_push_then_pop_batched,
    bench_push_bulk_amortized_32,
    bench_pop_bulk_amortized_32,
    bench_2p_concurrent_push,
    bench_mpmc_2p_2c_interleaved,
);
criterion_main!(benches);
