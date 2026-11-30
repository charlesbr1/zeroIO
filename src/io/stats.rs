//! §172.9 — `IoStats` per-field atomics + `IoStatsCell` + `IoStatsSnapshot` POD.
//!
//! ## Single-writer / multi-reader contract with per-field atomicity (§172.9 plan)
//!
//! - **Writer**: single shard thread. Access via `&self` (each per-field
//!   atomic stands alone — `&mut` is unnecessary since every store is
//!   atomic). Canonical pattern through the `bump!` macro.
//! - **Reader**: monitoring thread(s), scrape interval 1-10 s. Snapshot
//!   via `IoStatsCell::read()`, which returns an `IoStatsSnapshot` POD
//!   populated by per-field `.load(Relaxed)`.
//! - **Per-field atomicity**: formal guarantee — every writer/reader
//!   access is `AtomicU{64,32,8}::store(Relaxed)` / `.load(Relaxed)`.
//!   Data-race free in the Rust Abstract Machine sense.
//! - **Cross-field consistency**: best-effort. A reader may observe
//!   `rx_packets` post-incremented and `tx_packets` pre-incremented in
//!   the same snapshot. Monitoring scrape 1-10 s tolerates this
//!   inconsistency.
//! - **No sequence counter, no fence**: dead weight for our monitoring
//!   needs. If a future use case requires cross-field consistency,
//!   switch to `Ordering::AcqRel` or a Seqlock wrapper.
//!
//! ## Ownership and address stability (post-saga-6a Arc semantics)
//!
//! Pre-saga-6a, `IoStatsCell` was owned via `Box<IoStatsCell>` (single-owner
//! heap-stable). Saga §172.11.1d.6a chunk A.1 promoted to
//! `Arc<IoStatsCell>` for cross-thread fan-out to the cold-path observability
//! aggregator (`MonitoringState.shard_stats` server-side OnceLock<Box<[Arc<...>]>>).
//! The Arc fat pointer moves with `UringUdp` ; the heap allocation stays
//! fixed via Arc's intrinsic stability + persists past UringUdp drop while
//! any clone (typically the aggregator's per-shard slot) holds a reference.
//!
//! `IoStatsHandle` (cf. `linux_uring::udp::IoStatsHandle`, formerly
//! `ShardHandle`, renamed to avoid the server-side collision) derives
//! `NonNull<IoStatsCell>` via `NonNull::from(&*self.stats)` — the
//! `&*self.stats` deref works through Arc identically to Box (both implement
//! Deref<Target=T>). Drop-order discipline F9-D refcount-aware: callers
//! holding `IoStatsHandle` MUST drop the handle BEFORE the LAST `Arc`
//! clone drops (NonNull does not participate in refcount). In v1 the
//! shard-thread + aggregator clone keep the cell alive across most use
//! cases ; the residual UAF risk is for IoStatsHandle holders that lack
//! a sibling Arc clone.
//!
//! ## Forward-flag F-§172.9-monitoring-consumer (CLOSED at saga 6a chunk C.1)
//!
//! Saga §172.11.1d.6a chunk C.1 wired `/metrics` per-shard ECN +
//! SO_INCOMING_CPU exposition. The forward-flag's pickup target was
//! "§172.13 monitoring side-channel or §172.10 BAIFC" ; saga 6a wired
//! the cold-path aggregator end-to-end via `monitoring/aggregator.rs`
//! `aggregator_tick_loop`. Saga 6b extended via the CL7 cluster (12
//! HABSS observability fields at offset 576-623 — see `IoStats` struct decl below)
//! and CLOSED `F-§172.11.12-hot-path-wire-in` via chunks B.1+B.2+C.1+C.2+
//! C.3 (drain wire-in + `habss_tick`).
//!
//! ## Canonical style: `Deref` vs `.fields()`
//!
//! - **`.fields()`** is the canonical path for production wiring
//!   (writer-side, `shard.stats().rx_packets.store(...)`, or reader-side
//!   via `monitoring.handle.read_stats()`). Explicit at the call site —
//!   eases `grep` audits of hot-path writes. The cross-thread semantics
//!   (writer shard ↔ reader monitoring) are carried by the per-field
//!   `AtomicU*` themselves, not by this method.
//! - **`Deref` (`cell.rx_packets`)** is the ergonomic path for tests and
//!   benchmarks where the `.fields()` boilerplate adds visual noise
//!   without clarity gain.
//! - Both return `&IoStats`; zero-cost runtime (`Deref::deref` is
//!   `#[inline]`). Pick the style based on context (production
//!   writer-side wiring vs concise tests).

use std::sync::atomic::{AtomicU16, AtomicU32, AtomicU64, AtomicU8, Ordering};

use static_assertions::assert_impl_all;

/// Per-shard I/O statistics. Updated inline, lock-free per-field atomic.
///
/// §172.9 — Migration from plain `u64`/`u32`/`bool` to per-field
/// `AtomicU{64,32,8}` (Relaxed). Same `size_of` / `align_of` as the native
/// types on x86_64 / aarch64 — `.load(Relaxed)` / `.store(_, Relaxed)`
/// lower to the same `MOV` / `LDR`. Single-writer shard contract via the
/// `bump!` macro (cf. module doc + plan §172.9).
///
/// ## §172.10.8.1 — Cache-line aligned canonical layout
///
/// `#[repr(C, align(64))]` aligns the struct on a full cache line and
/// fixes the field order so the compiler cannot reorder hot/cold groups
/// across struct revisions. Fields are clustered by access pattern;
/// cluster names "Cache line N" are logical (per-access-pattern), not
/// physical (offset 64×N). Only **CL1** maps 1:1 to a physical cache line
/// (offset 0-63, 8 × u64 = 64 B exact). The remaining clusters straddle
/// physical boundaries because each cluster size != multiple of 64 B.
/// Offset asserts in `io_stats_hot_cluster_first_cache_line` pin the
/// cluster start offsets so any field reorder breaks the build:
///
/// - **CL1 (offset 0-63, 64 B exact, hot throughput)** — RX/TX packet+byte
///   counters, SQE/CQE drain counters, ZC offload counters. 8 × u64.
///   Updated on every shard tick. Physical cache-line 0.
/// - **CL2 (offset 64-111, 48 B, pressure + errors)** — pool exhaustion,
///   ring stalls, CQE overflow, ZC pending-slot leak gauges
///   (`zc_slots_stuck_pending` / `zc_oldest_pending_age_ticks`). 5 × u64 +
///   2 × u32. Burst-incremented under pressure. Spans physical CL1.
/// - **CL3 (offset 112-135, 24 B, back-pressure observability)** — SQ/CQ
///   high-water marks, ring resize counters. 6 × u32. Periodic store/load.
///   Straddles physical CL1 (-127) and CL2 (128+).
/// - **CL4+ (offset 136-235, 100 B, HW timestamps + errqueue)** — overflows
///   one physical cache line by design (acknowledged trade-off : keeping
///   HW-ts + errqueue contiguous minimises cold-path miss count when those
///   counters flow). 11 × u64 + 3 × u32. Straddles physical CL2 + CL3.
/// - **CL5 (offset 236-255, 20 B, BAIFC + misc)** — THP collapse, timer-
///   wheel fast-forward, ZCRX refill+orphan. 5 × u32. Cold cold-tick
///   observability. Spans physical CL3.
/// - **CL6 (offset 256-311, 56 B, ASBB spin/park observability)** — adaptive
///   spin/park hot-write counters (`record_spin` / `record_park`) + cold-tick
///   mirror gauges. 6 × u64 + 2 × u32. Hot writes (offset 256-303) occupy
///   physical cache-line 4 exclusively → no false sharing. §172.10.10.3.
/// - **Cold tail (offset 312 onward, unmarked cold region ending near
///   `numa_bind_failed` ≈ offset 496)** — silent-failure / missing /
///   underflow / OOB / shutdown / EINVAL / ECN / kpatch / ZCRX
///   observability bookkeeping (u64s grouped first per §0.3
///   decreasing-size discipline ; the cold tail has grown past the
///   original 8 × u64 + 12 × u32 — see the `offset_of!` asserts in the
///   layout tests for the exact current field set). §172.11.1d.2c added
///   `kpatch_caps_diff` + `kpatch_features_lost` + `kpatch_probe_errors` ;
///   §172.11.1d.2c.5 added 5 × u64 ZCRX (`zcrx_flush_rq_failures`,
///   `zcrx_flush_rq_deadline_hits`, `zcrx_unregister_failures`,
///   `zcrx_munmap_failures`, `zcrx_setup_auto_fallback`) + 2 × u32 ZCRX
///   gauges (`tcp_zcrx_overflow_chunks_in_use`,
///   `tcp_zcrx_overflow_chunks_high_water`) ; §172.11.1d.3 chunk C
///   added `shutdown_requested_at_ns` (Q3 SOTA cross-thread mirror of
///   `udp.shutdown_requested` plain bool). Should stay zero on a
///   healthy shard except for the §172.11.4 ECN codepoint counters and
///   the `*_bind_active` boot mirrors which legitimately settle at
///   non-zero values. Spans physical cache-lines 4-7 ; the boundary-
///   aligned clusters CL7-CL15 (each `Cl<N>Boundary`-forced to a 64-B
///   offset) follow — the `offset_of!` asserts in the layout tests are
///   canonical for all offsets.
///
/// Inside each cluster fields are ordered by decreasing size (project guidelines
/// §0.3) so the compiler's natural padding stays minimal and writers
/// touching consecutive counters stay on the same cache line.
///
/// The F7 const-asserts below pin `align == 64` and `size <= 1408`
/// (22 cache-lines exact — the current budget after the §172.12.6 Path A
/// CL15 external-send cluster). See the per-saga ceiling-raise lineage
/// block immediately above the `size_of` assert for the full
/// 256 → 320 → … → 1408 history.
///
/// ## §172.9 audit visibility promotion
///
/// All placeholder fields from §172.8.15/.8/.17/.9/.12 (`pub(crate)` until
/// §172.9 wiring lands) are promoted to `pub` here — writer-side wiring
/// via `bump!`/`store` happens at the caller (`UringCore` methods +
/// `UringUdp`); reader-side via `IoStatsCell::read()` snapshot.
///
/// ## §172.10.10.3-pmu-consume — CL8 cluster (PMU per-spin-window observability)
///
/// Saga `F-§172.10.10.3-pmu-consume` (SHIPPED 2026-05-16) appended a NEW
/// dedicated 64-B physical cache-line cluster at the end of `IoStats`
/// (offset depends on prior field layout, validated by
/// `iostats_cl8_boundary_cache_line_aligned` test ; ZST `Cl8Boundary`
/// marker with `#[repr(C, align(64))]` forces alignment to next 64-B
/// boundary regardless of preceding field layout — sister-shape with
/// `Cl7Boundary`). 7 × u64 = 56 B raw + 8 B trailing padding (1 full
/// cache-line). Hot writes (offset N to N+55) occupy a single physical
/// cache-line exclusively → no false sharing with CL7 (HABSS) or CL6
/// (ASBB spin/park).
///
/// Per-spin-window write path : `run_shard` tick block at
/// `quiche_shard_runtime.rs:1599-1625` snapshots PMU via
/// `Arc<PmuShard>::snapshot()` pre/post inner spin loop, computes
/// 7 deltas (6 PMU counters + attempt count), `fetch_add(Relaxed)` to
/// CL8 fields. Single grouped `read(2)` per snapshot (~50 ns each).
///
/// Cold-path read : `/metrics` Prometheus exposition emits 7 per-shard
/// counter lines with `shard=` label. Operators compute IPC, cache
/// pressure, branch mispred ratio, preemption count per spin attempt via
/// counter divisions.
///
/// Single-writer F9-C : each shard thread is the sole writer to its own
/// `IoStats.pmu_*_in_spin` fields via `run_shard` spin-loop wire-in.
/// Cross-thread readers (`/metrics` handler, /pmu handler) use Relaxed
/// loads — same data-race-free guarantee as CL1-CL7 fields.
///
/// Spans the 13th physical cache-line of `IoStats` as-built (floated +1 from
/// the §172.10.10.3-era 12th by §172.12.5's ZCRX insertion before
/// `Cl8Boundary` ; exact offset depends
/// on cold-tail growth — validated by `iostats_cl8_boundary_cache_line_aligned`
/// test). §172.11.2-multiplex-scaling extended `IoStats` to 13 cache-lines
/// via the CL9 cluster (PMU multiplex scaling).
/// §F-§172.10.10.3-pmu-consume-window-level-histogram further extends to
/// 15 cache-lines via the CL10 cluster (per-window cycles histogram).
/// `F-§172.11.4-incoming-cpu-bind-runtime-recheck` further extends to
/// 16 cache-lines via the CL11 cluster (runtime SO_INCOMING_CPU rebind
/// probe). `F-§172.12.3.1-foundation` further extends to 18 cache-lines
/// via the CL12 cluster (pool adaptive sizing, 4 × `AtomicU32` + 2 ×
/// `[AtomicU32; MAX_POOL_TIERS]`). `F-§172.8.13-gso` further extends
/// to 19 cache-lines via the CL13 cluster (GSO egress, 4 × `AtomicU64`),
/// then `F-§172.8.13-gro` to 20 cache-lines via the CL14 cluster (GRO
/// ingress, 4 × `AtomicU64`), then `§172.12.5` to 21 cache-lines via 10 TCP
/// ZCRX receive data-path cold-tail counters (9 × `AtomicU64` + 1 ×
/// `AtomicU32`, inserted before `Cl8Boundary`) ; size-lock at
/// `iostats_size_within_22_cache_lines` (rename trail : 16 → 18 → 19 → 20 → 21 → 22,
/// sister-shape with the R8 F4 cure citation discipline).
///
/// **Per-window cycles histogram** (bucketed distribution for tail
/// latency p50/p95/p99 observability) shipped via
/// `F-§172.10.10.3-pmu-consume-window-level-histogram` as the CL10
/// cluster (12 × `pmu_cycles_hist_b{0..11}` AtomicU64 fields).
///
/// ## §172.11.2-multiplex-scaling — CL9 cluster (PMU multiplex scaling observability)
///
/// Saga `F-§172.11.2-pmu-multiplex-scaling` (SHIPPED 2026-05-17) appended
/// a NEW dedicated 64-B physical cache-line cluster (one full cache-line). At
/// §172.11.2 time it sat at offset 768-831 (13th physical cache-line) ; as-built
/// it floated +1 to offset 832-895 (the 14th physical cache-line) when §172.12.5
/// inserted ZCRX counters before `Cl8Boundary`. 2 × u64 (used)
/// + 48 B trailing reserved-headroom. Cluster physically aligned via ZST
/// `Cl9Boundary` marker with `#[repr(align(64))]` (sister-shape with
/// `Cl7Boundary` saga 6b + `Cl8Boundary` saga pmu-consume).
///
/// 2 group-level kernel scheduling delta sums (`pmu_time_enabled_ns_in_spin`
/// + `pmu_time_running_ns_in_spin`) captured at every ASBB spin-window
/// post-tick via `saturating_sub(end - start)` from `PmuSnapshot.time_*`
/// fields (UAPI `PERF_FORMAT_TOTAL_TIME_*`). Operators compute multiplex
/// scale factor at PromQL query time via `time_enabled / time_running` ;
/// > 1 = kernel time-sliced counters on HW slot exhaustion (silent
/// under-count without scale). Sister-shape with CL8 PMU per-spin-window
/// cluster ; emitted side-by-side via `metrics_handler` (Prometheus
/// `/metrics`, NOT the JSON `/pmu` `pmu_handler`) per-shard
/// counters `charting_pmu_time_{enabled,running}_ns_in_spin{shard="N"}`.
///
/// Spans the 14th physical cache-line of `IoStats` as-built (validated by
/// `iostats_cl9_boundary_cache_line_aligned` + `iostats_cl9_fields_fit_single_cache_line`
/// tests).
///
/// **Future PMU obs extensions** (within the CL9 trailing 48 B reserved-
/// headroom — no `Cl10Boundary` ZST needed, no size_of bump required)
/// deferred via `F-§172.11.2-pmu-multiplex-cl9-cold-tail-extensions` :
/// `pmu_demoted_windows_count`, `pmu_zero_running_windows_count`,
/// `pmu_scrape_seqlock_retries`, `pmu_invariant_violations_count`, etc.
///
/// ## §172.11.1d.6b — CL7 cluster (HABSS adaptive batch sizing observability)
///
/// Saga 6b appended a NEW dedicated physical cache-line cluster for the
/// HABSS observability fields. As-built it sits at offset 576-639 (the
/// 10th physical cache-line, index 9 — floated up from the original 512
/// by subsequent cold-tail growth ; the `Cl7Boundary` marker forces the
/// next 64-aligned offset regardless of preceding field layout). 12 fields
/// = 48 B raw (576-623) ; the remaining 16 B of the cache-line holds the
/// §172.12.1 `cid_steering_*` boot counters (no trailing padding).
/// Cluster physically aligned via ZST `Cl7Boundary` marker with
/// `#[repr(align(64))]` (compiler inserts pre-padding to next 64-B
/// boundary ; sister-shape with crossbeam `CachePadded` technique).
///
/// Hot bump (`rx/tx_saturations`) per drain on cap-hit ; tick mirror
/// (`rx/tx_batch_current_target`, `rx/tx_last_anchor`,
/// `rx/tx_batch_ramp_count`, `shard_state_flags` u8 4 bits packed,
/// `saturated_duration_ms_pair` u32 with low/high u16) at 100 Hz from
/// HabssState ; monitor scrape Relaxed reads at 1 Hz. Single-writer F9-C :
/// shard thread is sole writer (hot path bumps saturations ; tick path
/// mirrors the rest). Spans physical cache-line 9 (0-indexed).
///
/// Size ceiling raise 512 → 576 B (sister-shape with 2c bump 384 → 448
/// for kpatch + 2c.5 bump 448 → 512 for ZCRX). 64 B per shard × ~16
/// shards = 1 KB system-wide ; trivial vs ~24 MB TieredPayloadPool per
/// shard.
///
/// CL1-CL6 cluster doc uplift (`F-§172.11.1d.6b-cl1-cl6-rustdoc-uplift`)
/// — **✅ CLOSED FINAL OBSOLETE** post-saga-7. Analysis post-saga-6b :
/// the F-flag's premise was misdiagnosed on both axes by the saga 6b
/// R1 reviewer. (1) "lacking cluster-header rustdoc" : FALSE — the
/// IoStats struct rustdoc above (L93-L127) already provides comprehensive
/// per-cluster headers (offset / size / contents / access pattern /
/// physical-cache-line span / threading model) for CL1-CL6 + cold-tail.
/// (2) "+ `Cl<N>Boundary` ZST markers" : INCOMPATIBLE with the existing
/// logical-clusters design — the rustdoc at L86-L88 explicitly states
/// "cluster names 'Cache line N' are logical (per-access-pattern), not
/// physical (offset 64×N). Only CL1 maps 1:1 to a physical cache line".
/// Adding ZST markers would force physical alignment, growing IoStats
/// from 576 B → ~768 B (~150 B padding insertion across 5 clusters)
/// without performance benefit (CL1-CL6 are tick-stored / monitor-scraped,
/// no hot-path bumps). CL7's `Cl7Boundary` exists specifically because
/// CL7 has hot-path `fetch_add` on `rx/tx_saturations` requiring cache-
/// line isolation from cold-tail data — that justification doesn't
/// extend to CL1-CL6. Closed honestly with this rationale rather than
/// shipped as architectural-contradicting layout change.
///
/// Sister-shape with `F-§172.11.1d.6b-saturation-snapshot-typed-counter-extension`
/// OBSOLETE close-out — both F-flags were misdiagnoses by the saga 6b
/// R0 batch E reviewer that don't match the actual code structure /
/// design intent.
///
/// §172.11.1d.6b — Cache-line boundary marker for CL7 alignment.
/// Zero-sized + `#[repr(align(64))]` → compiler inserts pre-padding to
/// align this field (and subsequent fields) to a 64-byte boundary.
/// Sister-shape with crossbeam `CachePadded` technique ; cleaner than
/// explicit `_pad: [u8; N]` (robust against future cold-tail size changes).
/// `pub(crate)` so explicit `IoStats { ... }` const-init callsites in
/// `udp.rs` + `linux_uring/mod.rs` can construct it (in-crate only).
///
/// # Why no `Cl7Boundary` mirror in `IoStatsSnapshot`
///
/// `IoStatsSnapshot` (saga 6b R0 batch E batch 1 finding 5 canonicalization)
/// is a snapshot copy struct — operator-facing JSON serialisation +
/// per-counter Σ-aggregation across shards. It is NOT a layout-sensitive
/// hot-path type. The cache-line alignment of `IoStats` (writer path, hot
/// path) doesn't carry into the snapshot (cold-path scrape, single-thread
/// reader). Hence no `_cl7_align: Cl7Boundary` mirror in `IoStatsSnapshot`
/// — it would inflate the snapshot footprint without performance benefit.
/// The asymmetry is deliberate ; sister-shape with how CL1-CL6 hot-path
/// alignment doesn't propagate to the snapshot mirror either.
// §172.10.10.3-pmu-consume R1 L-4 fix : remove duplicate
// `#[repr(align(64))]` (pre-existing — the trailing `#[repr(C, align(64))]`
// at L290 below subsumes both align AND C-layout discipline).
#[derive(Default, Debug)]
#[repr(C, align(64))]
// `Default` is load-bearing : `IoStats` has `#[derive(Default, Debug)]`,
// so the auto-derived `IoStats::default()` calls `Cl7Boundary::default()`
// for the `_cl7_align` field (used by ~7 test sites in this file).
// `Debug` is load-bearing : `IoStats: Debug` requires all fields Debug.
// `Clone` / `Copy` derives previously present (pre R0 batch 3 finding 13)
// were trimmed — the field is `pub(crate)` and never cloned/moved by
// name. R0 batch E batch 2 verification : tested removing `Default` ;
// build fails because `IoStats::default()` auto-derive needs it (see
// stats.rs:1326,1334,1393,1422,1437,1456,1467 + similar test sites).
//
// §172.10.7 R3-R6 H1+H2 fix : `#[repr(C, align(64))]` enforces the
// "physically aligned to the next 64-aligned offset after the cold
// tail (currently 576)" contract documented in the
// CL7 cluster comment block. Pre-fix, the alignment was incidental
// to field count ; adding 2 new u32s in the cold-tail u32 cluster
// shifted rx_saturations from offset 512 → 520, breaking
// `io_stats_cl7_layout_offsets_pinned`. The align(64) marker now
// forces the cluster to the next 64-aligned boundary regardless of
// preceding field layout.
pub(crate) struct Cl7Boundary;

/// §172.10.10.3-pmu-consume — Cache-line boundary marker for CL8
/// alignment. Sister-shape with `Cl7Boundary` saga 6b. ZST + `#[repr(C,
/// align(64))]` forces the following PMU CL8 cluster (7 × u64) to start
/// at the next 64-B-aligned offset regardless of preceding field layout
/// (CL7 trailing padding + cold-tail growth).
///
/// `Default` is load-bearing (sister-shape with `Cl7Boundary`) : `IoStats`
/// auto-derives `Default`, so `IoStats::default()` calls
/// `Cl8Boundary::default()` for the `_cl8_align` field. `Debug` is
/// load-bearing for `IoStats: Debug` field-by-field requirement.
///
/// No mirror in `IoStatsSnapshot` (snapshot is layout-insensitive,
/// sister-shape with Cl7Boundary rustdoc "Why no `Cl7Boundary` mirror"
/// rationale).
#[repr(C, align(64))]
#[derive(Default, Debug)]
pub(crate) struct Cl8Boundary;

/// §172.11.2-multiplex-scaling — Cache-line boundary marker for CL9
/// alignment. Sister-shape with `Cl7Boundary` saga 6b + `Cl8Boundary`
/// saga pmu-consume. ZST + `#[repr(C, align(64))]` forces the following
/// PMU multiplex scaling cluster (2 × u64 + 48 B reserved-padding for
/// future PMU obs : demoted_windows_count, pmu_scrape_seqlock_retries,
/// pmu_zero_running_windows_count, etc.) to start at the next 64-B-aligned
/// offset regardless of preceding field layout (CL8 trailing padding +
/// cold-tail growth). Validated by `iostats_cl9_boundary_cache_line_aligned`
/// test (modulo check, NOT hardcoded offset).
///
/// `Default` is load-bearing : `IoStats::default()` calls
/// `Cl9Boundary::default()` for the `_cl9_align` field. `Debug` is
/// load-bearing for `IoStats: Debug` field-by-field requirement.
///
/// No mirror in `IoStatsSnapshot` (sister-shape with Cl8Boundary
/// rationale — layout markers are layout-insensitive at the snapshot
/// level).
#[repr(C, align(64))]
#[derive(Default, Debug)]
pub(crate) struct Cl9Boundary;

/// §F-§172.10.10.3-pmu-consume-window-level-histogram — Cache-line boundary
/// marker for CL10 alignment. Sister-shape with `Cl7Boundary` saga 6b +
/// `Cl8Boundary` saga pmu-consume + `Cl9Boundary` saga pmu-multiplex-scaling.
/// ZST + `#[repr(C, align(64))]` forces the following PMU cycles histogram
/// cluster (12 × u64 = 96 B raw + alignment padding to next 64-aligned
/// boundary) to start at the next 64-B-aligned offset regardless of preceding
/// field layout. Validated by `iostats_cl10_boundary_cache_line_aligned`
/// test (modulo check, NOT hardcoded offset).
///
/// `Default` is load-bearing : `IoStats::default()` calls
/// `Cl10Boundary::default()` for the `_cl10_align` field. `Debug` is
/// load-bearing for `IoStats: Debug` field-by-field requirement.
///
/// No mirror in `IoStatsSnapshot` (sister-shape with Cl8/Cl9Boundary
/// rationale — layout markers are layout-insensitive at the snapshot
/// level).
#[repr(C, align(64))]
#[derive(Default, Debug)]
pub(crate) struct Cl10Boundary;

/// `F-§172.11.4-incoming-cpu-bind-runtime-recheck` — Cache-line boundary
/// marker for CL11 alignment. Sister-shape with `Cl7Boundary` saga 6b +
/// `Cl8Boundary` saga pmu-consume + `Cl9Boundary` saga pmu-multiplex-scaling
/// + `Cl10Boundary` saga pmu-cycles-histogram. ZST + `#[repr(C, align(64))]`
/// forces the following runtime SO_INCOMING_CPU rebind probe observability
/// cluster (2 × u64 = 16 B raw + alignment padding to next 64-aligned
/// boundary) to start at the next 64-B-aligned offset regardless of
/// preceding field layout. Validated by `iostats_cl11_boundary_cache_line_aligned`
/// test (modulo check, NOT hardcoded offset).
///
/// `Default` is load-bearing : `IoStats::default()` calls
/// `Cl11Boundary::default()` for the `_cl11_align` field. `Debug` is
/// load-bearing for `IoStats: Debug` field-by-field requirement.
///
/// No mirror in `IoStatsSnapshot` (sister-shape with Cl8/Cl9/Cl10Boundary
/// rationale — layout markers are layout-insensitive at the snapshot
/// level).
#[repr(C, align(64))]
#[derive(Default, Debug)]
pub(crate) struct Cl11Boundary;

/// `F-§172.12.3.1-foundation` — Cache-line boundary marker for CL12 alignment.
/// Sister-shape with `Cl11Boundary`. ZST + `#[repr(C, align(64))]` forces
/// the following §172.12.3 pool adaptive sizing observability cluster
/// (4 × `AtomicU32` + 2 × `[AtomicU32; MAX_POOL_TIERS]` = 80 B raw +
/// alignment padding to next 64-aligned boundary) to start at the next
/// 64-B-aligned offset regardless of preceding field layout. Validated by
/// `iostats_cl12_boundary_cache_line_aligned` test (modulo check).
/// R3-D6 cure : `MAX_POOL_TIERS` symbolic instead of literal `8`.
///
/// `Default` is load-bearing : `IoStats::default()` calls
/// `Cl12Boundary::default()` for the `_cl12_align` field. `Debug` is
/// load-bearing for `IoStats: Debug` field-by-field requirement.
///
/// No mirror in `IoStatsSnapshot` (sister-shape with Cl7-11 Boundary
/// rationale — layout markers are layout-insensitive at the snapshot
/// level).
#[repr(C, align(64))]
#[derive(Default, Debug)]
pub(crate) struct Cl12Boundary;

/// `F-§172.8.13-gso` — CL13 alignment marker (ZST with `#[repr(C, align(64))]`).
/// Forces the GSO egress observability cluster below to start at a 64-aligned
/// offset (sister-shape with `Cl12Boundary` / `Cl11Boundary`). Validated by
/// `iostats_cl13_boundary_cache_line_aligned`. No mirror in `IoStatsSnapshot`
/// (layout markers are snapshot-insensitive, sister-shape Cl7-12 rationale).
#[repr(C, align(64))]
#[derive(Default, Debug)]
pub(crate) struct Cl13Boundary;

/// `F-§172.8.13-gro` — CL14 alignment marker (ZST with `#[repr(C, align(64))]`).
/// Forces the GRO ingress observability cluster below to start at a 64-aligned
/// offset (sister-shape with `Cl13Boundary`). Validated by
/// `iostats_cl14_boundary_cache_line_aligned`. No mirror in `IoStatsSnapshot`
/// (layout markers are snapshot-insensitive, sister-shape Cl7-13 rationale).
#[repr(C, align(64))]
#[derive(Default, Debug)]
pub(crate) struct Cl14Boundary;

/// §172.12.6 Path A — CL15 alignment marker (ZST with `#[repr(C, align(64))]`).
/// Forces the external-send observability cluster below to start at a
/// 64-aligned offset (sister-shape with `Cl14Boundary`). Validated by
/// `iostats_cl15_boundary_cache_line_aligned`. No mirror in `IoStatsSnapshot`
/// (layout markers are snapshot-insensitive, sister-shape Cl7-14 rationale).
#[repr(C, align(64))]
#[derive(Default, Debug)]
pub(crate) struct Cl15Boundary;

#[derive(Default, Debug)]
#[repr(C, align(64))]
pub struct IoStats {
    // ── Cache line 1 (64 B exact) — hot throughput counters ─────────────
    // §172.10.8.1 : 8 × AtomicU64 = 64 B. Tous incrementes sur chaque CQE
    // drain ; partagent une cache-line dediee (align(64) au struct level).
    /// Number of received packets.
    pub rx_packets: AtomicU64,
    /// Number of transmitted packets.
    pub tx_packets: AtomicU64,
    /// Bytes received (UDP payload).
    pub rx_bytes: AtomicU64,
    /// Bytes transmitted (UDP payload).
    pub tx_bytes: AtomicU64,
    /// SQEs submitted to the io_uring ring.
    pub sqe_submitted: AtomicU64,
    /// CQEs collected from the io_uring ring.
    pub cqe_collected: AtomicU64,
    /// Sends actually offloaded by the kernel as zero-copy.
    pub zc_offloaded: AtomicU64,
    /// Zero-copy sends downgraded by the kernel to a copy.
    pub zc_copied: AtomicU64,

    // ── Cache line 2 — pressure + errors (frequent, often bursty) ───────
    // §172.10.8.1 : 5 × AtomicU64 + 2 × AtomicU32 = 48 B. Compteurs
    // d'epuisement de pool / stalls / CQE skips — incrementes ensemble
    // sous pression. Type-decreasing-size discipline (u64 d'abord).
    /// Times the RX pool was exhausted.
    pub rx_pool_exhausted: AtomicU64,
    /// Times the TX pool was exhausted.
    pub tx_pool_exhausted: AtomicU64,
    /// Stalls caused by a full SQ ring.
    pub ring_full_stalls: AtomicU64,
    /// §172.1 — CQEs dropped because the CQ ring filled up. Only increments
    /// when `IORING_FEAT_NODROP` is ABSENT (kernel < 5.5); with NODROP the
    /// kernel queues completions internally and this counter remains 0 by
    /// construction. The project 5.5+ floor includes FEAT_NODROP, so the
    /// counter stays at 0 by construction unless the baseline kernel drops
    /// below. The field is retained for future shard observability.
    /// §172.9 — promoted to `pub`.
    pub cqe_overflows: AtomicU64,
    /// §172.8.9b — Counter for `SendMsg` SQEs queued with the
    /// `IOSQE_CQE_SKIP_SUCCESS` flag (intent counter, not a kernel-drained
    /// counter). Bumped post-`core.push_sqe(Ok)` in `push_tx_send_entry`
    /// when ALL of these hold :
    /// - `use_zero_copy == false` (ZC SQEs reject the flag — kernel
    ///   `io_send_zc_prep` returns -EINVAL),
    /// - `caps.feat_cqe_skip == true` (kernel 5.17+ supports
    ///   `IORING_FEAT_CQE_SKIP`).
    ///
    /// Semantic note (R1 review C2 correction, 2026-05-14) : the pre-R2
    /// formula `tx_packets - sends_cqe_skipped = effective drained CQEs`
    /// was wrong. `tx_packets` is bumped at CQE-drain time
    /// (`drain_completions`), so SKIP_SUCCESS-suppressed success CQEs
    /// do NOT bump tx_packets. The correct accounting under
    /// `feat_cqe_skip = true` on the non-ZC path is :
    ///   effective_sends = sends_cqe_skipped (success path, submit-time)
    ///                   + tx_packets (CQE-drained errors)
    /// Error CQEs from SKIP_SUCCESS-flagged SQEs still drain → they bump
    /// `tx_packets` AND have already bumped `sends_cqe_skipped` at
    /// submit time : `sends_cqe_skipped` is the intent counter (flag
    /// applied), not a confirmation counter. Renaming was rejected to
    /// preserve IoStats mirror discipline (project guidelines §172.11.1d.2c.5).
    ///
    /// **Production scope evolution** :
    ///
    /// - **Saga §172.8.9b GROUNDWORK (2026-05-14 R1 C1)** : only the
    ///   `submit_tx` batch path (test-only per IMP-A7) passed
    ///   `feat_cqe_skip = true` ; production `submit_slot` always passed
    ///   `false`. Net : `sends_cqe_skipped` stayed at 0 on production
    ///   hosts.
    /// - **Saga §172.8.9b-inline-release (2026-05-14 successor, R1-L2 fix)** :
    ///   `submit_slot` opts into the SKIP_SUCCESS + inline-release path
    ///   when (`!use_zero_copy && caps.feat_cqe_skip && S >=
    ///   inline_release_min_pool_size && inline_release_min_pool_size > 0`).
    ///   Production `sends_cqe_skipped` now bumps on every successful
    ///   non-ZC SendMsg via `submit_slot` (kernel ≥ 5.17 hosts with
    ///   default config `inline_release_min_pool_size = 256` and pool
    ///   `S ≥ 256`). Sister-counter `sends_inline_released_errors`
    ///   (cold-tail u64) tracks the error subset.
    /// - **SQPOLL caveat (R1-C1 fix)** : under `IORING_SETUP_SQPOLL`, the
    ///   saga's boot guard forces `inline_release_min_pool_size = 0` to
    ///   prevent the runtime TX slot reuse race ; `sends_cqe_skipped`
    ///   stays at 0 (production CQE-driven path) on SQPOLL deployments.
    ///
    /// Kept in the u64 cluster (decreasing-size discipline, project guidelines §0.3).
    /// §172.9 — promoted to `pub` (read-side via `IoStatsCell::read()`).
    pub sends_cqe_skipped: AtomicU64,
    /// §172.8.9 — ZC TX slots still in-flight (not yet released by the
    /// positional `drain_completions` terminal NOTIF) for more than 10 ticks
    /// (likely leak from a rare kernel bug where a terminal NOTIF is lost).
    /// §172.9 — promoted to `pub`. NOTE: the producer (a 1 Hz positional
    /// leak-detection cold-tick) is not yet wired — see the §172.8.9 plan
    /// "positional leak-detection cold-tick" pickup ; this counter is currently
    /// always 0. (Distinct from the removed `zc_tracker_*` refcount counters:
    /// this measures stuck-slot age over time, which `orphans` does not cover.)
    pub zc_slots_stuck_pending: AtomicU32,
    /// §172.8.9 — Age (in ticks) of the oldest in-flight ZC TX slot. Sister to
    /// `zc_slots_stuck_pending` ; same not-yet-wired positional leak-detection
    /// cold-tick producer (currently always 0).
    pub zc_oldest_pending_age_ticks: AtomicU32,

    // ── Cache line 3 — back-pressure observability ──────────────────────
    // §172.10.8.1 : 6 × AtomicU32 = 24 B. SQ/CQ high-water marks + resize
    // bookkeeping ; lus periodiquement par le monitoring side-channel.
    /// §172.8.15 — Highest `submission().len()` value observed over the
    /// shard lifetime. Approaching `sq_entries` is a signal to bump
    /// `sq_entries` at next deploy. §172.9 — promoted to `pub`.
    pub sq_high_water_mark: AtomicU32,
    /// §172.8.15 — Highest `completion().len()` value observed over the
    /// shard lifetime. Approaching `cq_entries` is a signal to bump
    /// `cq_entries_multiplier` (2 → 4) to absorb ZC NOTIF bursts before
    /// overflow. §172.9 — promoted to `pub`.
    pub cq_high_water_mark: AtomicU32,
    /// §172.8.15 — Number of ticks where `push_sqe` failed on `SQ_FULL`.
    /// `> 0` on a stable shard indicates a sizing bug (`sq_entries` too
    /// small). §172.9 — promoted to `pub`.
    pub sq_full_ticks: AtomicU32,
    /// §172.8.15 — CQEs lost (kernel without `IORING_FEAT_NODROP`). The
    /// project 5.5+ floor includes `FEAT_NODROP`, so this counter stays at
    /// 0 by construction unless the baseline kernel drops below. Distinct
    /// from `cqe_overflows` (internal kernel-side metric).
    /// §172.9 — promoted to `pub`.
    pub cq_overflow_events: AtomicU32,
    /// §172.10.7 — Number of `IORING_REGISTER_RESIZE_RINGS` calls that
    /// returned success. Bumped by `UringCore::resize_rings`. `0` is normal
    /// on a steady shard ; non-zero confirms the auto-tuning controller (or
    /// the manual cold-path resize helper) executed at least once. The
    /// counter caps at `MAX_AUTO_*` doubling iterations per ring lifetime
    /// (~ log2(32768/sq_initial) for SQ + log2(262144/cq_initial) for CQ).
    pub ring_resizes: AtomicU32,
    /// §172.10.7 — Number of `IORING_REGISTER_RESIZE_RINGS` calls that
    /// returned `Err`. Includes EINVAL (DEFER_TASKRUN missing, exceeded
    /// kernel cap, opcode unsupported on kernel < 6.13), ENOMEM (ring page
    /// allocation), and miscellaneous errors. `> 0` on a kernel ≥ 6.13 with
    /// DEFER_TASKRUN ⇒ memory pressure or sizing bug. On kernel < 6.13 the
    /// helper returns `ENOSYS` and increments this counter per failed
    /// attempt — Step 1 ships no boot-time cap probe, so callers self-gate
    /// (typically a one-shot probe at warmup that skips further calls on
    /// `ENOSYS`). The auto-tuning controller pickup
    /// (`F-§172.10.7-autotune-with-recreate-path`) will fold the probe
    /// result into a runtime cap to suppress the noise.
    pub ring_resize_failures: AtomicU32,

    // ── Cluster CL4+ — HW timestamps + errqueue ────────────────────────
    // §172.10.8.1 : ce cluster (11 × u64 + 3 × u32 = 100 B) deborde une
    // cache-line entiere — straddle physique CL2 (128-191) + CL3 (192-255),
    // demarre a offset 136 (pin compile-time + runtime via le test
    // `io_stats_hot_cluster_first_cache_line` ci-dessous). Reste contigu
    // pour minimiser les misses quand SO_TIMESTAMPING / MSG_ERRQUEUE flow.
    // Type-decreasing-size discipline.
    /// §172.10.3 — RX CQEs with a valid SO_TIMESTAMPING cmsg parsed
    /// (`scm.ts[2] != 0` for Option A or `scm.ts[0] != 0` for Option B).
    /// Bumped by `parse_hw_timestamp` via the RX cmsg-consumer path
    /// (PbufRingMultishot or RecvMsgOneshot — never ReadFixed by the I9
    /// invariant).
    pub hw_timestamps_rx: AtomicU64,
    /// §172.10.3 — TX hardware timestamps consumed via the errqueue
    /// (`SO_EE_ORIGIN_TIMESTAMPING`). Bumped by `handle_tx_hw_timestamp`
    /// when the `TxTsKeyTracker` lookup succeeds (entry not overrun).
    /// Distinct from `errqueue_tx_timestamps` which counts the raw CQE
    /// arrival before tskey validation.
    pub hw_timestamps_tx: AtomicU64,
    /// §172.10.3 — RX CQEs without a hw timestamp despite
    /// `hw_timestamping != Disable`. Steady-state on a loopback (no PHC),
    /// stays at 0 on a real NIC with PHC. `> 0` on production = either
    /// `SO_TIMESTAMPING` was disabled silently or the driver missed
    /// timestamping the packet (rare hardware queue overflow).
    pub hw_timestamp_unavailable: AtomicU64,
    /// §172.10.4 — Total ICMP errors received via the error queue (after
    /// CQE parse, BEFORE the rate-limit filter). Includes all ICMPv4 and
    /// ICMPv6 origins (`SO_EE_ORIGIN_ICMP` / `SO_EE_ORIGIN_ICMP6`).
    pub errqueue_icmp_errors: AtomicU64,
    /// §172.10.4 — ICMP "frag needed" events (`ICMP_DEST_UNREACH` +
    /// `ICMP_FRAG_NEEDED`) with `ee_info` within the configured PMTU
    /// `[floor, ceiling]` bounds. Each increment is followed by a
    /// `notify_quic_pmtu_update` call (forward-flag pickup §172.10.4 QUIC
    /// integration).
    pub errqueue_pmtu_events: AtomicU64,
    /// §172.10.4 — ICMP "frag needed" events whose `ee_info` lies outside
    /// the configured PMTU `[floor, ceiling]` bounds. Defense layer #1 —
    /// non-zero on a stable shard signals attacker spoofing or misconfigured
    /// router (cf. §172.10.4 Threat model).
    pub errqueue_pmtu_invalid: AtomicU64,
    /// §172.10.4 — ICMP events dropped because the per-shard rate limiter
    /// (`icmp_rate_limit: TokenBucket`) refused to admit them. Defense
    /// layer #2 — `> 0` indicates either a legitimate burst (routing
    /// change, topology update) or DDoS suspected.
    pub errqueue_rate_dropped: AtomicU64,
    /// §172.10.4 / §172.10.3 — TX hardware-timestamp CQEs observed via
    /// `SO_EE_ORIGIN_TIMESTAMPING` errqueue. Distinct from `hw_timestamps_tx`,
    /// which counts post-correlation success (tskey lookup → submit_ns →
    /// latency_ns). This counter increments per arrival regardless of
    /// correlation outcome (ring overrun, sw absent, etc.).
    pub errqueue_tx_timestamps: AtomicU64,
    /// §172.10.4 — `sock_extended_err` events whose `ee_origin` is none of
    /// the four documented origins (ICMP/ICMP6/TIMESTAMPING). Cold counter
    /// — `> 0` indicates an unexpected origin (kernel evolution or
    /// user-space TX_LOCAL injection).
    pub errqueue_unknown: AtomicU64,
    /// §172.10.4 — `MSG_CTRUNC` observed on the errqueue recv CQE: the
    /// `control_buf` was too small to fit the cmsg payload. Each increment
    /// implies cmsgs were silently truncated (ICMP / hw-ts / PMTU lost).
    /// `> 0` → tune `control_buf` upwards (Box<[u8; 512]> default).
    pub cmsg_truncated: AtomicU64,
    /// §172.10.4 — Errqueue CQEs dropped because the in-line dispatch
    /// `ArrayVec<(u32, i32, u64), 8>` was full during `drain_errqueue_cqes`.
    /// Single-instance per `UringUdp` ⇒ steady-state ≤ 1 CQE per drain ;
    /// `> 0` indicates a kernel storm (errqueue saturating > 8 events
    /// between drain ticks). The dropped CQE is recovered at the next
    /// drain tick (no permanent loss). Distinct from `errqueue_unknown`
    /// (which signals an unexpected `ee_origin`).
    pub errqueue_drain_overflow: AtomicU64,
    /// §172.10.3 — `TxTsKeyTracker` ring overrun: `next_tskey - ee_data >
    /// mask` ⇒ entry was overwritten before the kernel delivered the
    /// errqueue CQE. `> 1% × hw_timestamps_tx` → bump
    /// `tx_ts_tracker_entries` to the next pow2 (sizing formula in
    /// `UringUdpConfig::tx_ts_tracker_entries` rustdoc).
    pub tx_ts_late_arrival: AtomicU32,
    /// §172.10.4 — Consecutive errqueue re-arm failures. Reset to `0` on
    /// every successful CQE drain. When the field meets or exceeds
    /// `errqueue.rearm_dead_threshold` (default 10), the
    /// `ErrqueueContext::dead` flag is set and cold-tick resurrection
    /// re-attempts the arm at 1 Hz.
    pub errqueue_rearm_failures: AtomicU32,
    /// §172.8.17 — Incremented when `shutdown_ring()` reaches the
    /// `shutdown_deadline_ms` deadline before all in-flight SQEs are
    /// drained. `> 0` → `log::error` and `ZCRX FLUSH_RQ` continues despite
    /// the timeout (DMA safety priority). Single-writer shard, Relaxed.
    /// §172.9 — promoted to `pub`.
    pub shutdown_timeout_hit: AtomicU32,

    // ── Cache line 5 — BAIFC + misc cold-tick observability ─────────────
    // §172.10.8.1 : 5 × AtomicU32 = 20 B. THP collapse + timer-wheel fast-
    // forward + ZCRX refill/orphan ; non-zero seulement sous evenements
    // cold (cold-tick scan, kernel pause, kpatch teardown).
    /// §172.10.5 — Number of `try_collapse_thp` invocations post-warmup
    /// (30 s + 10 K-packets gate). One-shot per shard: caps at 1 per pool
    /// backing iterated, so on a multi-tier pool with N tiers + the packet
    /// pool the counter caps at `N + 1`. `> 0` confirms the warmup gate
    /// fired; `== 0` after long shard uptime indicates a wire-in regression
    /// (cold-tick driver missing or warmup gate misconfigured).
    pub thp_collapses_attempted: AtomicU32,
    /// §172.10.5 — Number of `try_collapse_thp` invocations that returned
    /// `Ok(())` (kernel synthesised the THP successfully). Compare with
    /// `thp_collapses_attempted`: `succeeded == attempted` → all backings
    /// promoted ; `succeeded == 0` with `attempted > 0` → kernel < 6.1
    /// (silent EINVAL fallback) or fragmentation severe enough that no
    /// backing could be defragged ; `attempted - succeeded` mid-range
    /// signals partial promotion (some tiers fragmented or pinned).
    pub thp_collapses_succeeded: AtomicU32,
    /// §172.8.8 — Incremented when the wheel catches up a delay larger
    /// than `WHEEL_SPAN_NS` (~1 s) within a single `fire_expired`. `> 0`
    /// indicates the shard was stalled (GC pause, IRQ storm, debugger
    /// step). Relaxed counter — single-writer shard.
    /// §172.9 — promoted to `pub`.
    pub timer_wheel_fast_forward: AtomicU32,
    /// §172.8.12 — Incremented for every `zcrx_refill` that returns
    /// `false` (refill ring full, slot lost). `> 0` → refill ring sizing
    /// bug. §172.9 — promoted to `pub`.
    pub zcrx_refill_full: AtomicU32,
    /// §172.8.12 — `RECV_ZC` CQE received with no active `ZcrxContext`
    /// (orphan). UDP path: log + runtime disable. §172.9 — promoted to `pub`.
    pub recv_zc_orphan: AtomicU32,

    // ── Cluster CL6 — §172.10.10.3 ASBB spin/park observability ─────────
    // 6 × AtomicU64 (hot path bumps + ROI cumulatives) + 2 × AtomicU32
    // (cold-tick mirror) = 56 B raw. Place AVANT le cold tail (silent
    // failures) parce que ces compteurs sont hot-path (record_spin /
    // record_park bumps every spin attempt + park) — pas des compteurs
    // d'erreur. Type-decreasing-size discipline (6 × u64, puis 2 × u32).
    //
    // Wire-in to the shard tick loop is forward-flagged
    // (`F-§172.10.10.3-shard-tick-wire`, sister to `F-§172.10.8.2-shard-
    // tick-wire`). Hot writes occupy a single physical cache-line (offset
    // 256-311, full slot 256-319 — boundary assertions in
    // `io_stats_hot_cluster_first_cache_line` test) → no false sharing on
    // `record_spin` / `record_park`.
    /// §172.10.10.3 ASBB — Total `SpinController::record_spin` invocations
    /// since boot. Bumped exactly once per spin attempt regardless of
    /// outcome (productive or bogus). On a healthy shard with default
    /// `max_spin_ns = 10_000`, monotonically increases at the wakeup
    /// cadence (~100K/sec on burst, sub-1K/sec idle).
    pub spin_attempts: AtomicU64,
    /// §172.10.10.3 ASBB — Spin attempts that caught work before exhausting
    /// the budget. `caught_work = true` path. Equivalent to "park
    /// avoided". Ratio `spin_productive / spin_attempts > 50%` indicates
    /// AIMD convergence on a profitable budget.
    pub spin_productive: AtomicU64,
    /// §172.10.10.3 ASBB — Spin attempts that exhausted their budget
    /// without catching work, fall through to `prepare_sleep`. `caught_work
    /// = false` path. Ratio `spin_bogus / spin_attempts > 50%` after
    /// AIMD warmup signals the controller is over-spinning (workload
    /// shifted toward IRQ-driven, AIMD will halve next tick).
    pub spin_bogus: AtomicU64,
    /// §172.10.10.3 ASBB — Cumulative ns saved across all productive
    /// spins (`park_overhead - spin_ns` per attempt, saturating). Compare
    /// to `spin_bogus_ns_total` for ROI accounting ; the AIMD `tick`
    /// allows additive growth of the budget only when
    /// `spin_productive_ns_total > spin_bogus_ns_total`.
    pub spin_productive_ns_total: AtomicU64,
    /// §172.10.10.3 ASBB — Cumulative ns spent on bogus spins (full
    /// `spin_ns` per non-productive attempt, saturating). The AIMD `tick`
    /// halves the budget when this exceeds `spin_productive_ns_total`
    /// (net ROI negative).
    pub spin_bogus_ns_total: AtomicU64,
    /// §172.10.10.3 ASBB — Total park/unpark cycles entered (post-spin
    /// fall-through OR spin disabled). Bumped once per `submit_with_args`
    /// returning. `park_count + spin_productive ≈ shard_wakeup_total`
    /// (modulo timer-only wakeups).
    pub park_count: AtomicU64,
    /// §172.10.10.3 ASBB cold-tick mirror — current adaptive spin budget
    /// in nanoseconds, mirrored from `SpinController::current_budget_ns()`
    /// at ~1 Hz. `0` = spin disabled (operator-intent via `max_spin_ns =
    /// 0` OR AIMD halve below `min_spin_ns` floor). Trend is the operator
    /// signal of AIMD steady state.
    pub spin_current_budget_ns: AtomicU32,
    /// §172.10.10.3 ASBB cold-tick mirror — measured park/unpark overhead
    /// EWMA in nanoseconds, mirrored from
    /// `SpinController::park_overhead_ewma_ns()`. Auto-calibrates to
    /// kernel scheduler behavior. Boot seed `initial_park_overhead_ns =
    /// 3000` ; converges to actual cost over ~16 records (default
    /// `ewma_alpha_log2 = 4`).
    pub park_overhead_ns_ewma: AtomicU32,

    // ── Cold tail — silent-failure / underflow / OOB / shutdown ─────────
    // §172.10.8.1 : devraient rester a 0 sur shard sain ; isolees en fin
    // de struct pour ne pas polluer les cache-lines hot. Type-decreasing-
    // size discipline (4 × u64 puis 5 × u32) — §172.10.10.3 a regroupe
    // `apply_toggle_einval_exceeded: AtomicU64` avec les autres u64s
    // pour fixer la regression §0.3 introduite par §172.10.10.2 (le
    // u64 etait au bout apres les 5 u32s, forçant 4 B de padding).
    // §172.10.10.1 a ajoute `cqe_skipped: AtomicU64` au meme groupe u64
    // (post `apply_toggle_einval_exceeded`, pre u32s) — kernel-internal
    // CQEs ignorees par le drain loop (`IORING_CQE_F_SKIP`, bit 5). Non
    // un compteur d'erreur strict : peut etre `> 0` legitimement quand
    // `IORING_REGISTER_RESIZE_RINGS` est invoque (§172.10.7) — le kernel
    // emet alors des CQEs intermediaires marquees F_SKIP. Sur shard sans
    // resize, reste a 0.
    /// §172.10.3 + §172.10.10.4 — incremented when HW ts is missing but SW ts is
    /// present (kernel degraded silently to software fallback). Bumped by
    /// `parse_hw_timestamp` (RX path) + `handle_tx_hw_timestamp` (TX path).
    /// Operator alerting on ratio `> 1% × hw_timestamps_tx` is forward-flagged
    /// via `F-§172.13.4` (HTTP /metrics endpoint).
    pub hw_timestamp_silent_failure: AtomicU64,
    /// §172.10.3 + §172.10.10.4 — incremented when BOTH HW and SW timestamps
    /// are missing (kernel bug — should not happen with `SOFTWARE` flag set).
    /// Bumped via `#[cold]` path in `parse_hw_timestamp` (RX) +
    /// `handle_tx_hw_timestamp` (TX). `#[cold]` annotation eliminates branch-
    /// prediction cost on the success path.
    pub timestamp_missing: AtomicU64,
    /// §F5 / §172.10.10.2 (`F-F5-iostats-einval-mirror` quick-win
    /// closure) — count of `apply_toggle` Auto+EINVAL events that
    /// breached the per-feature `APPLY_TOGGLE_EINVAL_BUDGET = 5`
    /// threshold across the process lifetime. Mirrored from
    /// `crate::io::linux_uring::toggle::einval_total_exceeded()` by
    /// the cold-tick driver (~1 Hz). `> 0` on a stable shard signals
    /// either a programmer bug (struct version mismatch, wrong arg
    /// flags) OR a fragmented-kernel boot path that legitimately
    /// retried beyond the budget — operator should investigate which
    /// feature is breached via the per-feature `record_einval` map
    /// (see toggle.rs). §172.10.10.3 — regrouped with sister u64s for
    /// project guidelines §0.3 decreasing-size discipline (was at the end after
    /// 5 u32s, forcing 4 B padding).
    pub apply_toggle_einval_exceeded: AtomicU64,
    /// §172.10.10.1 — kernel-internal CQEs ignored by the drain loop
    /// (`IORING_CQE_F_SKIP`, bit 5; vendor patch §8.3 helper `Entry::is_skip()`).
    /// Bumped by `UringCore::collect_completion_entries` (production drain)
    /// AND `UringCore::drain_wakeup_completions` (test-only helper, sister-shape).
    /// The kernel emits F_SKIP for internal bookkeeping CQEs that userspace
    /// MUST ignore (typically intermediate phases of
    /// `IORING_REGISTER_RESIZE_RINGS` §172.10.7, kernel 6.13+ — see
    /// `UringCore::resize_rings`). On a shard without an active
    /// resize_rings path the counter stays at 0 by construction. The
    /// filter runs BEFORE the WAKEUP_FUTEX_USER_DATA branch
    /// (defense-in-depth: if the kernel ever paired F_SKIP with an
    /// identifiable user_data the filter still takes priority — the kernel
    /// invariant "F_SKIP ⇒ ignore" supersedes any other semantics).
    ///
    /// Forward-flag `F-§172.10.10.1-fskip-injection-test`: a positive
    /// integration test (kernel-emitted F_SKIP) requires either kernel ≥
    /// 6.13 + `resize_rings` orchestration, or addition of an
    /// `Entry::from_raw_for_test` helper to vendor patch §8.3. Sister-shape
    /// with the kernel-version-gated counters such as `cq_overflow_events`
    /// (contract test only — integration via a reachable kernel scenario).
    pub cqe_skipped: AtomicU64,
    /// §172.12.4 + §172.11.1d.2c — Cumulative count of cold-tick re-probes
    /// where `KernelCapabilities` differed from the boot snapshot (kpatch
    /// awareness ; live livepatch detection). `0` on a quiescent host ;
    /// `> 0` after a livepatch applied a feature drift. Incremented by
    /// `kpatch_tick` (free function in `base/kpatch.rs`) on every observed
    /// drift ; pair with `kpatch_features_lost` for severity decomposition.
    /// AtomicU64 Relaxed (single-writer shard, monitoring scrape reads).
    pub kpatch_caps_diff: AtomicU64,
    /// §172.12.4 + §172.11.1d.2c — Cumulative count of `KernelCapabilities`
    /// fields that flipped `true → false` between two re-probes (feature
    /// disappeared post-livepatch). Drives `FeatureLossPolicy` dispatch
    /// in `kpatch_reconcile`. `> 0` typically triggers operator alert
    /// (livepatch may have disabled a kernel feature for CVE mitigation).
    /// AtomicU64 Relaxed (single-writer shard, monitoring scrape reads).
    pub kpatch_features_lost: AtomicU64,
    /// §172.12.4 + §172.11.1d.2c B+C H2 — Cumulative count of cold-tick
    /// re-probe failures (`KernelCapabilities::probe(&core.ring)` returned
    /// Err). Sister-shape avec `kpatch_caps_diff` + `kpatch_features_lost` :
    /// le compteur surface la silent error path (e.g. permanent ENOMEM,
    /// Landlock denial post-livepatch, ring fd corruption) qui sinon serait
    /// rate-limited à 1 attempt par `reprobe_interval_ns` sans observabilité.
    /// `> 0` indique probe path dégradé — operator devrait corréler avec
    /// les autres signaux d'erreur kernel (dmesg / journald). AtomicU64
    /// Relaxed (single-writer shard, monitoring scrape reads).
    pub kpatch_probe_errors: AtomicU64,
    /// §172.10.5 + §172.11.1d.2c.5 + E M5 fix — Cumulative count of
    /// `IORING_REGISTER_ZCRX_CTRL` FLUSH_RQ syscall PROTOCOL failures
    /// observed in `ZcrxContext::Drop` Step 1 retry-until-deadline loop
    /// (Q1 LOCKED policy). Bumped on non-EBUSY Err exit (e.g. EINVAL,
    /// ENOTTY, programmer bug or stale IFQ). EBUSY-after-deadline path
    /// bumps `zcrx_flush_rq_deadline_hits` separately so operator can
    /// distinguish "kernel API misuse" (this counter) from "kernel wedged
    /// past 5 s default deadline" (the deadline counter). Counter never
    /// blocks teardown ; accept-leak post-deadline traded against shard-
    /// stuck-forever risk per §172.8.17 rationale. AtomicU64 Relaxed
    /// (single-writer shard during Drop ; monitoring side-channel reads).
    /// Sister-shape avec `kpatch_probe_errors`.
    pub zcrx_flush_rq_failures: AtomicU64,
    /// §172.10.5 + §172.11.1d.2c.5 + E M5 fix — Cumulative count of
    /// FLUSH_RQ retry-until-deadline EXIT-VIA-DEADLINE events. Bumped on
    /// the deadline-expired path (EBUSY persisted past Q1 LOCKED 5 s
    /// default). Distinguishes the "kernel wedged" case from
    /// `zcrx_flush_rq_failures` (programmer bug / stale IFQ). `> 0` ⇒
    /// operator should investigate kernel state (dmesg, NIC driver
    /// telemetry) ; sustained increment may signal an underlying NIC
    /// driver bug. AtomicU64 Relaxed.
    pub zcrx_flush_rq_deadline_hits: AtomicU64,
    /// §172.10.5 + §172.11.1d.2c.5 — Reserved counter for future kernel
    /// evolution exposing explicit `IORING_UNREGISTER_ZCRX_IFQ` opcode.
    /// Currently always `0` : kernel 6.15+ UAPI does NOT expose an
    /// explicit unregister opcode for ZCRX IFQ ; the IFQ binding is
    /// auto-released when the ring fd closes (`io_uring_release` →
    /// `io_unregister_zcrx_ifqs`). `ZcrxContext::Drop` Step 2 is
    /// documented NO-OP today. Forward-flag
    /// `F-§172.11.1d.2c.5-zcrx-unregister-syscall-when-kernel-exposes-it`
    /// activates this counter when the kernel UAPI lands explicit unreg.
    /// AtomicU64 Relaxed (matches sister-shape with siblings).
    pub zcrx_unregister_failures: AtomicU64,
    /// §172.10.5 + §172.11.1d.2c.5 — Cumulative count of `munmap(2)` failures
    /// observed in `ZcrxContext::Drop` Steps 4-5 (munmap area + munmap refill
    /// ring). `> 0` ⇒ rare userspace bug (size mismatch vs prior mmap)
    /// OR kernel internal error. Accept-leak (the userspace VA is leaked
    /// for the process lifetime). AtomicU64 Relaxed.
    pub zcrx_munmap_failures: AtomicU64,
    /// §172.12.5 + §172.11.1d.2c.5 — Cumulative count of Stage 4.5
    /// `ZcrxContext::new_tcp` Err returns under `Toggle::Auto` policy
    /// (caused fallback to TCP_ZEROCOPY_RECEIVE setsockopt). `> 0` ⇒ the
    /// kernel/NIC didn't accept the ZCRX setup (caps positive but runtime
    /// init failed) ; operator should investigate NIC driver capability OR
    /// memory pressure. Sister-shape avec `kpatch_probe_errors` (counter
    /// surfaces a silent fallback path that would otherwise be invisible
    /// without inline log per transport-agnostic design). AtomicU64
    /// Relaxed (one-shot at boot per shard).
    pub zcrx_setup_auto_fallback: AtomicU64,
    /// §172.11.1d.3 — Q3 SOTA monotonic ns timestamp captured at first
    /// `udp.request_shutdown(now_ns)` call. `0` ⇒ no shutdown requested.
    /// `> 0` ⇒ shutdown phase entered at timestamp `X` ns post-
    /// `CLOCK_MONOTONIC` start. Cross-thread monitoring snapshot reads
    /// via Relaxed load. Sister-shape avec the 5 ZCRX cold-tail u64
    /// counters added in 2c.5 (`zcrx_flush_rq_failures`,
    /// `zcrx_flush_rq_deadline_hits`, `zcrx_unregister_failures`,
    /// `zcrx_munmap_failures`, `zcrx_setup_auto_fallback`).
    ///
    /// Idempotent : a second `request_shutdown(now_ns)` call re-stores
    /// the timestamp (cheap Relaxed write) — only the FIRST monotone
    /// state transition matters semantically. Counter-only observability
    /// per transport-agnostic design ; no inline log inside transport.
    /// project guidelines §0.3 fields-by-decreasing-size : inserted at end of the
    /// u64 cold-tail cluster (offset 408 ⇒ 8-aligned, no padding) BEFORE
    /// the u32 cluster — the 12 u32 fields shift by +8.
    pub shutdown_requested_at_ns: AtomicU64,
    /// §172.10.9.6 — `IORING_ENTER_EXT_ARG_REG` static-path enter count.
    /// Incremented by `UringCore::submit_and_wait_abs` when the dispatch
    /// short-circuits to the pre-registered all-zero `io_uring_reg_wait`
    /// slot 0 (`deadline_ns == 0 && min_wait_us == 0` AND
    /// `caps.has_register_mem_region` was positive at boot AND the slot
    /// region was successfully registered). The kernel reads the wait
    /// args once from the pinned region instead of per-enter
    /// `copy_from_user` of `SubmitArgs` — saves ~10 ns × enter rate.
    /// Sister-shape with `enter_ext_arg_reg_dynamic_hits` (the path-split
    /// telemetry pair). `0` on kernel < 6.13 OR when the §172.7
    /// timer-controller drives every enter through the dynamic
    /// `submit_with_args_extra` path. AtomicU64 Relaxed.
    pub enter_ext_arg_reg_static_hits: AtomicU64,
    /// §172.10.9.6 — `submit_with_args_extra` (dynamic-path) enter count
    /// — symmetric counter to `enter_ext_arg_reg_static_hits`. Bumped
    /// whenever `submit_and_wait_abs` falls through to the dynamic
    /// `submit_with_args_extra(EXT_ARG | extra)` branch (timer armed,
    /// batching active, or static path unavailable). The two counters
    /// should sum to the total `submit_and_wait_abs` invocations modulo
    /// `ring_broken` early returns. AtomicU64 Relaxed.
    pub enter_ext_arg_reg_dynamic_hits: AtomicU64,
    /// §172.8.9b-inline-release — Error CQEs observed for SQEs that were
    /// inline-released at submit time (`IOSQE_CQE_SKIP_SUCCESS` + marker
    /// bit 57 on user_data). Bumped at drain time on the marker-bit-first
    /// TX branch unconditionally (R6-NEW-M1 fix — slot-state-agnostic ; the
    /// marker-bit check precedes `typestate_track` lookup so runtime TX
    /// slot reuse cannot misroute the CQE to the legacy release path) ;
    /// the CQE is then dropped (no preserve). `tx_packets` and `tx_bytes`
    /// are NOT bumped on this path (R1-M2 fix — successful inline-release
    /// submits are counted via `sends_cqe_skipped` at submit time ; error
    /// inline-release submits are counted via THIS counter at drain time ;
    /// the canonical accounting formula below partitions the space).
    ///
    /// **Production observability.** A non-zero value indicates one of :
    /// (a) the kernel returned an error on a non-ZC SendMsg (`-EAGAIN`,
    /// `-EMSGSIZE`, `-EFAULT`, `-ENOBUFS`, etc.) ; (b) the kernel returned
    /// `-ECANCELED` due to fork-time cleanup ; or (c) a defense-in-depth
    /// hit (kernel/firmware fabricated a CQE with our marker bit, which
    /// should never happen since `tx_user_data_inline_released` is the
    /// only producer). Operator runbook : correlate with `errqueue_*`
    /// counters AND `tx_packets` rate — if `sends_inline_released_errors`
    /// rate exceeds `errqueue_icmp_errors` materially, the underlying
    /// kernel error is socket-level (path MTU / buffer pressure) not
    /// ICMP feedback.
    ///
    /// **Accounting formula** (inline-release path) :
    ///
    /// ```text
    /// total_send_attempts = tx_packets (CQE-drained errors + ZC drains
    ///                                   + non-inline-released drains)
    ///                     + sends_cqe_skipped (inline-release success path,
    ///                                          suppressed CQE)
    /// inline_release_failure_rate = sends_inline_released_errors
    ///                             / (sends_cqe_skipped + sends_inline_released_errors)
    /// ```
    ///
    /// **R6-NEW-L2 honesty (R6 review 2026-05-14)** : prior to the
    /// R6-NEW-M1 drain-ordering fix at HEAD post-`74093860`, the counter
    /// systematically UNDER-counted by the runtime-slot-reuse race rate
    /// (mixed inline-release + legacy/ZC workload could overwrite the
    /// inline-release slot's typestate state, causing the marker-bit CQE
    /// to be misrouted to the legacy release path). Post-R6-fix the
    /// drain checks the marker bit BEFORE the typestate_track lookup, so
    /// the counter is now accurate for ALL inline-release error CQEs
    /// regardless of slot state. The accounting formula above is therefore
    /// valid post-R6-fix.
    ///
    /// **Placement — cold-tail u64.** The counter fires only on
    /// kernel-error CQEs for inline-released SQEs (rare). Placing it in
    /// CL2 (alongside `sends_cqe_skipped`) would force the ASBB CL6
    /// cluster off its physical cache-line boundary (offset 256). Cold
    /// tail keeps the hot-path layout invariant (`spin_attempts @ 256`)
    /// intact ; the bump cost on the cold drain branch is ~3-5 ns whether
    /// the counter lives in CL2 or CL6+ (cache-line shared with other
    /// cold-tail u64 fields touched by the same drain pass).
    pub sends_inline_released_errors: AtomicU64,
    /// §172.12.4 — Cumulative count of `KernelCapabilities` fields that
    /// flipped `false → true` between two cold-tick re-probes (a kernel
    /// feature APPEARED, typically after a kernel upgrade rather than a
    /// livepatch). INFO-ONLY : gains never trigger `FeatureLossPolicy`
    /// (no auto-enable — a newly-appeared feature needs a clean re-init,
    /// restart-worthy), they are the benign sister of `kpatch_features_lost`.
    /// Bumped by the GAIN branch (`else if`) of the `handle_drift!` macro in
    /// `kpatch_reconcile` over the same 14 load-bearing features as the loss
    /// branch. `> 0` ⇒ the host gained
    /// capability mid-flight ; operator may plan a rolling restart to adopt
    /// it. AtomicU64 Relaxed (single-writer shard, monitoring scrape reads).
    /// Appended at end of the cold-tail u64 group per the established layout
    /// convention (sister-shape with `sends_inline_released_errors` + the
    /// EXT_ARG_REG counters) ; sister-counter `kpatch_features_lost`.
    pub kpatch_features_gained: AtomicU64,
    /// §172.11.3 — Number of huge pages backing the shard thread stack
    /// (`stack_bytes / HUGE_PAGE`, typically 4 = 8 MB / 2 MB). `0` =
    /// fallback 4 KB pages (kernel sans MAP_HUGETLB OR sysctl
    /// `vm.nr_hugepages = 0` OR Toggle::Disable). Mirrored at shard
    /// spawn from `HugeStack::huge_page_count()` ; once set, never
    /// changes for the shard's lifetime. Set par the shard runtime
    /// post-spawn — wire-in pickup `F-§172.11.3-shard-spawn-wire`.
    pub shard_stack_huge_pages: AtomicU32,
    /// §172.10.3 — `decide_rx_path` `Auto` downgrade: `hw_ts != Disable`
    /// or `gro_active && !pbuf_ring_active` forced a fallback from
    /// `PbufRingMultishot` / `ReadFixed` → `RecvMsgOneshot` (registered
    /// buffers RX gain lost). One-shot per shard at boot ; `> 1` means
    /// the decision was re-evaluated (rebind path, untested in Step 1).
    pub hw_ts_rx_path_downgrade: AtomicU32,
    /// §172.8.9 — Drops of `ZcLeaseGuard` not committed (panic-safety
    /// path). Production target = 0. Non-zero in steady state → a panic
    /// or unexpected early-return slipped through the submit path.
    /// §172.9 — promoted to `pub`.
    pub zc_lease_guard_drops: AtomicU32,
    /// §172.8.17 — Incremented on each unregister failure (buffers, files,
    /// napi) at shutdown. `> 0` → kernel log warning, sizing issue or
    /// drain too short; non-fatal. §172.9 — promoted to `pub`.
    pub shutdown_unregister_failures: AtomicU32,
    /// §172.11.4 — RX packets observed with the IPv4 IP_TOS / IPv6
    /// IPV6_TCLASS ECN codepoint = `0b10` (ECT(0), ECN-Capable Transport
    /// — RFC 3168). The peer's congestion control advertises ECN
    /// participation. Cumulative per-shard ; saturates at u32::MAX
    /// (~4.3 G packets — at sustained 100 K pps with 100 % ECT(0) marking
    /// that's ≈ 12 hours, well above the realistic per-shard observation
    /// window between operator monitoring scrapes). Bumped from
    /// `bump_ecn_codepoint_counter` invoked by the RX drain after
    /// `parse_recv_metadata` returns Ok.
    /// `F-§172.11.4-livez-readyz-pickup` — **CLOSED 2026-05-18** :
    /// aggregated via `AggregateSnapshot::ecn_ect0_total` (Σ) ; consumed
    /// by `EcnNotEctRatio` predicate as part of the ECN-capable cumulative.
    /// `F-§172.11.4-ecn-l4s-info-gauge` — **CLOSED 2026-05-28** : also
    /// derived (along with `ecn_ect1_rx`) into the
    /// `charting_ecn_l4s_progress_bp` info gauge via per-shard fold in
    /// `metrics_handler` ; RFC 9331 L4S deployment progress indicator
    /// (NOT a degradation signal).
    pub ecn_ect0_rx: AtomicU32,
    /// §172.11.4 — RX packets observed with ECN codepoint `0b01` (ECT(1)
    /// — alternative ECN-Capable Transport, RFC 3168). Some networks
    /// distinguish ECT(0) vs ECT(1) for L4S (RFC 9331) prioritisation ;
    /// the breakdown is preserved here so the operator can audit ECN
    /// marking diversity without losing the per-codepoint signal. Same
    /// saturation envelope as `ecn_ect0_rx` (u32::MAX, ~12 h @ 100 K pps
    /// sustained). `F-§172.11.4-livez-readyz-pickup` — **CLOSED 2026-05-18** :
    /// aggregated via `AggregateSnapshot::ecn_ect1_total` (Σ) ; consumed
    /// by `EcnNotEctRatio` predicate as part of the ECN-capable cumulative.
    /// `F-§172.11.4-ecn-l4s-info-gauge` — **CLOSED 2026-05-28** : numerator
    /// of the `charting_ecn_l4s_progress_bp` info gauge (`ECT(1) / (ECT(0) +
    /// ECT(1))` in basis points, emitted by `metrics_handler` ; RFC 9331
    /// L4S deployment progress indicator).
    pub ecn_ect1_rx: AtomicU32,
    /// §172.11.4 — RX packets observed with ECN codepoint `0b11` (CE,
    /// Congestion Experienced — RFC 3168). The kernel / router along the
    /// path reset two bits to 11 to flag transient congestion ; the peer's
    /// loss-equivalent congestion controller (CUBIC ECN, BBRv2, DCTCP)
    /// reduces its window. `> 0` is the sole observability primitive a
    /// userspace shard exposes for path congestion (UDP has no built-in
    /// retransmit accounting). Critical operator metric ; pair with
    /// `rx_packets` for the marking ratio. Same saturation envelope as
    /// `ecn_ect0_rx` (u32::MAX, ~12 h @ 100 K pps sustained — at any
    /// realistic CE rate the saturation horizon stretches days).
    /// `F-§172.11.4-livez-readyz-pickup` — **CLOSED 2026-05-18** :
    /// aggregated via `AggregateSnapshot::ecn_ce_marks_total` (Σ) ;
    /// consumed by `EcnCeMarksRatio` (saga 6a) and as part of the
    /// `EcnNotEctRatio` ECN-capable cumulative denominator.
    pub ecn_ce_marks_rx: AtomicU32,
    /// §172.11.4 — `1` if `setsockopt(SO_INCOMING_CPU)` succeeded at bind
    /// time on the shard's pinned CPU (kernel ≥ 4.4 for setsockopt
    /// writability ; getsockopt read-only since kernel 3.19, NIC RSS
    /// preserves the soft-IRQ → CPU mapping). `0` = silent fallback
    /// (Auto + kernel rejects the option, or `sched_getcpu(2)` returned
    /// `-1`, or the operator set `incoming_cpu_bind = "disable"`).
    /// Mostly-mirror : boot-time captured 1 OR 0 ; runtime probe at
    /// `incoming_cpu_rebind_tick` may flip 0 → 1 at `cold_tick_1hz`
    /// cadence (default 60 s, sister-shape with `kpatch_tick` +
    /// `maybe_resurrect_errqueue` 1 Hz retry pattern). Sister-shape
    /// with `shard_stack_huge_pages` (boot-time mirror with binary
    /// success/failure interpretation — but unlike that counter,
    /// this one can recover at runtime).
    /// `F-§172.11.4-livez-readyz-pickup` — **CLOSED 2026-05-18** :
    /// consumed by `IncomingCpuBindMissingShards` predicate
    /// (`AggregateSnapshot::incoming_cpu_bind_missing_count` via
    /// filter+count).
    /// `F-§172.11.4-incoming-cpu-bind-runtime-recheck` — **CLOSED 2026-05-28** :
    /// runtime recovery path enabled. Runtime
    /// `setsockopt(SO_INCOMING_CPU)` rebind probe (this saga) flips
    /// 0 → 1 when a previously-failed boot bind succeeds at runtime,
    /// unblocking the `SustainedTransition::Recovery` path of the
    /// predicate state machine. Operator kpatch remains a complementary
    /// mechanism.
    pub incoming_cpu_bind_active: AtomicU32,
    /// §172.12.5 iter 142 + §172.11.1d.2c.5 — Live count of TCP ZCRX
    /// overflow chunks currently held by per-conn cursor chains
    /// (tier 2 acquire − release). `0` ⇒ all conns fit in tier 1
    /// inline pool. `>= overflow_chunks` ⇒ pool exhausted, kernel
    /// backpressure imminent (TCP window shrinks). Mirrored from
    /// `OverflowChunkPool::acquire` / `release` via single-writer
    /// shard Relaxed load+store ; monitoring scrape reads via Relaxed
    /// load. NB AtomicU32 (gauge, not counter) — overwrite semantics,
    /// not fetch_add.
    pub tcp_zcrx_overflow_chunks_in_use: AtomicU32,
    /// §172.12.5 iter 142 + §172.11.1d.2c.5 — High-water mark of
    /// `tcp_zcrx_overflow_chunks_in_use` since boot. Updated via
    /// `fetch_max` on every `OverflowChunkPool::acquire`. Bounds the
    /// worst-case overflow pressure observed for sizing audits.
    /// Mismatch with current `_in_use` indicates that pressure has
    /// receded (releases caught up). AtomicU32 Relaxed.
    pub tcp_zcrx_overflow_chunks_high_water: AtomicU32,
    /// §172.11.1d.4 — Cumulative count of `mbind(MPOL_BIND | MPOL_MF_MOVE)`
    /// failures during boot. Boot-time observability ; should stay 0 on
    /// healthy NUMA-aware deployments. `> 0` ⇒ shards may be running on
    /// non-local NUMA pages (first-touch fallback). AtomicU32 Relaxed ;
    /// fetch_add at preinit_shards loop body when `mbind_region_to_node`
    /// returns Err.
    ///
    /// **Legacy boolean-folded counter** : +1 per shard if any single mbind
    /// in that shard's main-thread boot block failed. `numa_bind_attempted`
    /// + `numa_bind_failed` below provide accurate per-attempt counts post-
    /// §172.12.2f (multi-tier wire-in) ; this field remains for operator
    /// dashboards that may already alarm on it.
    pub numa_bind_failures: AtomicU32,
    /// §172.12.2f — Accurate per-attempt mbind counter. Bumped by the
    /// `apply_payload_pool_mbind` helper return tuple folded through the
    /// `spawn_cfg.main_thread_mbind_attempted` relay at shard spawn
    /// closure entry. Counts every `bind_region_to_numa_node` syscall
    /// invocation across `TieredPayloadPool` tiers + `PacketBufPool`
    /// during main-thread boot. AtomicU32 Relaxed cold-path bump.
    pub numa_bind_attempted: AtomicU32,
    /// §172.12.2f — Accurate per-attempt mbind failure counter. Sister
    /// of `numa_bind_attempted`. Bumped by the
    /// `apply_payload_pool_mbind` helper's `failed` return value (plus
    /// the PacketBufPool failure if any) folded through
    /// `spawn_cfg.main_thread_mbind_failed_count` relay. Healthy delta :
    /// `numa_bind_failed == 0` (every mbind landed on the right node).
    /// Sister-shape with `thp_collapses_attempted` / `thp_collapses_succeeded`
    /// (delta = silent fail count). AtomicU32 Relaxed cold-path bump.
    pub numa_bind_failed: AtomicU32,
    /// §172.10.7 Phase F — Number of registered-buffers re-registers that
    /// failed during the recreate path replay. `> 0` ⇒ kernel rejected
    /// the buffers re-register post-rebuild (typically ENOMEM or EBUSY) ;
    /// the shard continues running with degraded buffer state. AtomicU32
    /// Relaxed cold-path bump ; sister-shape with `numa_bind_failures`.
    pub ring_resize_buffer_loss: AtomicU32,
    /// §172.10.7 Phase F — Number of registered-files re-registers that
    /// failed during recreate. Sister `ring_resize_buffer_loss`.
    pub ring_resize_file_loss: AtomicU32,
    /// §172.10.7 Phase F — Number of NAPI re-registers that failed during
    /// recreate. Sister `ring_resize_buffer_loss`.
    pub ring_resize_napi_loss: AtomicU32,
    /// §172.10.7 Phase F — Number of PBUF_RING re-registers that failed
    /// during recreate. Sister `ring_resize_buffer_loss`.
    pub ring_resize_pbuf_ring_loss: AtomicU32,
    /// §172.10.7 Phase F — Number of SQ_REWIND re-enables that failed
    /// during recreate (cat. m §8.9 SQ_REWIND consumer Phase 3 helper).
    /// `0` on rings without SQ_REWIND ; sister `ring_resize_buffer_loss`.
    pub ring_resize_sq_rewind_loss: AtomicU32,
    /// §172.10.7 Phase F — Number of recreate retries triggered by the
    /// defensive wrapper's RetryBackoff (sister
    /// `try_re_register_*_with_retry` pattern §172.10.7). `0` on a
    /// healthy shard ; non-zero ⇒ kernel exhibited transient errors
    /// during replay (ENOMEM / EBUSY / EAGAIN).
    pub ring_resize_retries: AtomicU32,
    /// §172.10.7 Phase F — Number of recreate events that landed in
    /// degraded state (one or more `_loss` counters bumped). Sister-
    /// shape with `numa_bind_failures` boot-time observability flag —
    /// operators alert on `> 0` to detect partial-replay incidents.
    pub ring_degraded_events: AtomicU32,
    /// §172.10.7 Phase F R3-R6 H1 fix — Number of `register_ring_fd`
    /// re-register failures during recreate (R1-B3 wire-in path).
    /// Sister `ring_resize_*_loss` counters. Pre-fix this was
    /// mis-attributed to `ring_resize_retries`.
    pub ring_resize_ring_fd_loss: AtomicU32,
    /// §172.10.7 Phase F R3-R6 H2 fix — Number of EXT_ARG_REG slot
    /// re-register failures during recreate (R2-H2 surfaces this via
    /// `degraded_kinds.EXT_ARG_REG` ; counter parity for operator
    /// alerting via `>0` thresholds). Sister `ring_resize_*_loss`.
    pub ring_resize_ext_arg_reg_loss: AtomicU32,

    // §172.11.1d.6b — Force CL7 to the next physical cache-line boundary
    // after the cold tail (currently offset 576).
    pub(crate) _cl7_align: Cl7Boundary,

    // ── Cache line 7 (offset 576-639, physical cache-line 9) ── HABSS observability ──
    // §172.11.12 + §172.11.1d.6b. 12 HABSS fields = 48 B raw (576-623) ; the
    // rest of the cache-line (624-639) holds the cid_steering boot counters.
    /// §172.11.1d.6b — Hot bump on RX drain when controller cap was hit + PBR
    /// CQEs remained. Single `fetch_add(1, Relaxed)` per drain call (NOT per
    /// CQE). Tick reads via `SaturationSnapshot::observe` then `fetch_sub(observed)`
    /// pairs to reset for next tick window. Counts saturation EVENTS, not
    /// packets — HABSS controller compares against `saturation_threshold_per_tick`
    /// (default 3) to trigger ×1.5 ramp.
    pub rx_saturations: AtomicU64,

    /// §172.11.1d.6b — Hot bump on TX drain (`drain_completions`) symmetric with RX.
    pub tx_saturations: AtomicU64,

    /// §172.11.1d.6b — Cold-tick mirror of `HabssState.current_target` for RX direction.
    /// Tick path stores `udp.rx_habss.current_target() as u16` per 10 ms tick.
    /// Monitor scrape exposes via
    /// `charting_habss_batch_current_target{direction="rx",shard="N"}`.
    pub rx_batch_current_target: AtomicU16,

    /// §172.11.1d.6b — Cold-tick mirror — TX direction.
    pub tx_batch_current_target: AtomicU16,

    /// §172.11.1d.6b — Cold-tick mirror of `HabssState.last_anchor` (RX). Anchor
    /// saved on idle entry, restored on idle exit. Useful for operator to see
    /// "where the controller was before going idle".
    pub rx_last_anchor: AtomicU16,

    /// §172.11.1d.6b — Cold-tick mirror — TX direction.
    pub tx_last_anchor: AtomicU16,

    /// §172.11.1d.6b — Cold-tick counter — number of saturation-fast-path ramps
    /// observed (×1.5 ramps in HabssController.tick step 5). Increments per tick
    /// where `sat_observed >= saturation_threshold_per_tick`. Useful for detecting
    /// controller thrashing (high ramp rate = bursty workload).
    pub rx_batch_ramp_count: AtomicU32,

    /// §172.11.1d.6b — Cold-tick counter — TX direction.
    pub tx_batch_ramp_count: AtomicU32,

    /// §172.11.1d.6b — Bit-packed shard state flags (4 bits used) :
    /// - bit 0 (`RX_IDLE`) : RX direction has had `packets_delta == 0` last tick.
    /// - bit 1 (`TX_IDLE`) : TX direction symmetric.
    /// - bit 2 (`RX_SHARD_SATURATED`) : RX `current_target == cap_max`.
    /// - bit 3 (`TX_SHARD_SATURATED`) : TX symmetric.
    /// Tick path single-writer ; bits set/cleared via `store(packed_value, Relaxed)`
    /// (recomputed each tick by `mirror_habss_state_to_cl7` helper).
    pub shard_state_flags: AtomicU8,
    // 3 B implicit padding (u32 alignment for next field)
    /// §172.11.1d.6b — Bit-packed **current saturation episode** elapsed
    /// duration in ms (low u16 = RX, high u16 = TX). NOT cumulative across
    /// historical saturation episodes : the helper `compute_saturated_
    /// duration_ms` resets `HabssState.saturated_since_us` to `None` on the
    /// de-saturation transition (`is_currently_saturated == false`), so the
    /// gauge reads 0 whenever the direction is currently de-saturated and
    /// reads `now_us - episode_start_us` (in ms) whenever currently
    /// saturated. Operators interpreting the metric must read it as
    /// "elapsed time in current saturation episode, or 0", NOT
    /// "lifetime cumulative time spent saturated". R0 batch 2 finding 6
    /// canonicalization. Tick path computes new packed value and stores via
    /// `store(packed, Relaxed)`. Monitor scrape unpacks via
    /// `(packed & 0xFFFF) as u16` (RX) and `(packed >> 16) as u16` (TX).
    /// Clamp at `u16::MAX = 65535` ms (~65 s) — single-episode duration
    /// > ~1 min should already have tripped `HabssBidirectionalSaturated`
    /// predicate ; the gauge wraps but the predicate handles alerting.
    /// Lifetime-cumulative variant CLOSED via
    /// `rx_cumulative_saturated_ms` / `tx_cumulative_saturated_ms` below
    /// (F-§172.11.1d.6b-cumulative-saturation-duration-counter close-out).
    pub saturated_duration_ms_pair: AtomicU32,

    /// §172.11.1d.6b-followup — Lifetime cumulative saturated duration in
    /// milliseconds (RX direction). Mirror of `HabssState.cumulative_saturated_ms`
    /// updated by `mirror_habss_state_to_cl7` at tick path. Saturating at
    /// u32::MAX (~50 days) per direction. Closes
    /// `F-§172.11.1d.6b-cumulative-saturation-duration-counter`. Consumes
    /// 4 B from prior CL7 trailing padding (24 → 20 B).
    pub rx_cumulative_saturated_ms: AtomicU32,
    /// §172.11.1d.6b-followup — Lifetime cumulative saturated duration in
    /// milliseconds (TX direction). Sister to `rx_cumulative_saturated_ms`.
    /// Consumes 4 B from prior CL7 trailing padding (20 → 16 B).
    pub tx_cumulative_saturated_ms: AtomicU32,

    /// §172.12.1 D.3 — Per-shard cBPF cid_steering attach success count.
    /// Bumped once per shard at boot if `AttachedSteering::BpfReuseport`
    /// or `Hybrid`. Total = `num_shards` on healthy boot ; < num_shards
    /// if some shards failed (caller-side observability via Σ across all
    /// shards' IoStatsCell).
    /// Cold-tail placement : write only at boot, read only at metrics
    /// scrape — NOT on hot CL1-CL7 cache lines.
    pub cid_steering_attached: AtomicU64,
    /// §172.12.1 D.3 — Per-shard cBPF cid_steering attach failure count.
    /// Currently unused (Source::Override + Err fails fast at boot,
    /// Source::Auto + Unsupported silently downgrades to Disabled — neither
    /// path bumps this counter). Reserved for future partial-shard tolerance
    /// where boot continues past per-shard attach Err with Σ visibility.
    pub cid_steering_attach_failed: AtomicU64,
    /// §172.8.9 Phase 4 — Per-shard tier-backed PacketBufPool active flag.
    /// Bumped once per-shard at boot when `preinit_shards` Step 5 successfully
    /// constructs the `PoolRegionHandle` via `allocate_with_tier` (operator
    /// has aligned `payload_pool.small` dimensions with `PACKET_POOL_SLOTS ×
    /// PACKET_SLOT_SIZE`). Total = `num_shards` when all shards are
    /// tier-backed ; < `num_shards` when some shards fell back to legacy
    /// `allocate_with` (sister counter `tier_view_fallback` captures these).
    /// Cold-tail placement : write only at boot, read only at metrics scrape.
    pub tier_view_active: AtomicU64,
    /// §172.8.9 Phase 4 — Per-shard tier-backed PacketBufPool fallback flag.
    /// Bumped once per-shard at boot when the facade's `tier_view` is
    /// `None` after Stage 4. Three paths can reach this state :
    ///
    /// 1. **Operator opt-out** (Phase 5 R1 fix F1-C3) : operator sets
    ///    `register_buffers = Toggle::Disable` in `[uring]` TOML.
    ///    `preinit_shards` Step 5 skips `allocate_with_tier` directly
    ///    (no EFAULT risk + no wasted tier-allocation).
    /// 2. **Dimension mismatch** : `allocate_with_tier` returns
    ///    `io::Error::InvalidInput` because `payload_pool.small`
    ///    slot_count or slot_size differs from `PACKET_POOL_SLOTS` /
    ///    `PACKET_SLOT_SIZE`. Falls back to legacy `allocate_with`.
    /// 3. **Auto-register failure** (Phase 5 R2 fix F-AF1-C1) :
    ///    `register_buffers = Toggle::Auto` but the kernel syscall
    ///    fails (EBUSY / ENOMEM / EPERM / capability mismatch). Stage 4
    ///    `boot_apply_uring_resources` records `iovec_count = 0` ;
    ///    `bind_preinited` then clears the facade's `tier_view` so
    ///    Phase 3 dispatch falls back without EFAULT.
    ///
    /// **Ops alert** : flag `tier_view_fallback > 0` AS WARN-NOT-ERROR
    /// when the operator's TOML explicitly opts out (path 1) ; flag
    /// AS-ERROR-NEEDS-ATTENTION when paths 2 or 3 trigger (operator
    /// expected the fast-path but didn't get it). Operators cannot
    /// distinguish paths 2 vs 3 from a single counter ; cross-reference
    /// with the boot-time `eprintln!` warning lines emitted at
    /// `preinit.rs::Step 5` (path 2) vs
    /// `linux_uring/mod.rs::boot_apply_uring_resources` (path 3).
    ///
    /// Σ `tier_view_active + tier_view_fallback == num_shards` on healthy
    /// boot (one bump per shard, mutually exclusive).
    /// Sister counter to `tier_view_active`.
    pub tier_view_fallback: AtomicU64,

    // ── §172.12.5 — TCP ZCRX receive data-path observability (cold-tail) ──
    //
    // 10 scrape-only counters for the §172.12.5 TCP ZCRX receive→consume→
    // refill data path + the TCP_ZEROCOPY_RECEIVE software fallback + the
    // ZcrxContext::Drop munmap accounting. Placed at the end of the cold tail
    // (after the Cl7Boundary HABSS cluster, before the Cl8Boundary
    // re-alignment) per the SSoT-at-pickup contract noted in the §172.12.5
    // PLAN observability section. NOT on the hot CL1-CL7 cache lines : the
    // per-CQE writers (bytes_recv / window_updates) only fire on the ZCRX
    // path, which is operator-opt-in (tcp_zcrx.toggle != Disable) and does
    // not run until the §176 TCP accept loop arms OP_RECV_ZC. Single-writer
    // shard Relaxed stores ; monitoring scrape reads via Relaxed load.
    /// Cumulative bytes delivered via the io_uring ZCRX TCP path
    /// (`handle_recv_zc_tcp`, summed over every RECV_ZC chunk pushed to a
    /// cursor). Prometheus counter `charting_tcp_zcrx_bytes_recv_total`.
    pub tcp_zcrx_bytes_recv: AtomicU64,
    /// Live count of TCP connections with an active ZCRX cursor (gauge :
    /// +1 at `accept_tcp_zcrx_conn`, −1 at `close_tcp_zcrx_conn`). AtomicU32
    /// overwrite/inc-dec semantics — NOT a monotonic counter. Prometheus
    /// gauge `charting_tcp_zcrx_connections_active`.
    pub tcp_zcrx_connections_active: AtomicU32,
    /// Cumulative count of connections force-closed by the I11 stall
    /// watchdog (`tick_tcp_zcrx_watchdog` : `stream_pos - consumed_pos >
    /// rcvbuf/2` sustained ≥ `stall_deadline_ticks`). `> 0` ⇒ a consumer is
    /// not draining `tcp_zcrx_consume`. Prometheus counter
    /// `charting_tcp_zcrx_stalled_connections_total`.
    pub tcp_zcrx_stalled_connections: AtomicU64,
    /// Cumulative refill-driven TCP window updates (one per `DeliveredSlot`
    /// successfully refilled to the kernel in `tcp_zcrx_consume` Phase 2 —
    /// refill == implicit `rcv_wnd` advance). Prometheus counter
    /// `charting_tcp_zcrx_window_updates_total`.
    pub tcp_zcrx_window_updates: AtomicU64,
    /// Cumulative tier-1+tier-2 pool-exhaustion backpressure events
    /// (`handle_recv_zc_tcp` could not push a `DeliveredSlot` → skipped the
    /// kernel refill → TCP window shrinks, natural flow control, zero data
    /// loss). Prometheus counter `charting_tcp_zcrx_backpressure_events_total`.
    pub tcp_zcrx_backpressure_events: AtomicU64,
    /// Cumulative RECV_ZC CQEs with `result < 0` (ECONNRESET / EPIPE /
    /// ENOBUFS, handled in `cold_handle_tcp_recv_err`). Prometheus counter
    /// `charting_tcp_zcrx_recv_errors_total`.
    pub tcp_zcrx_recv_errors: AtomicU64,
    /// Cumulative bytes delivered via the `TCP_ZEROCOPY_RECEIVE` getsockopt
    /// software fallback (`TcpZcRecvFallback::recv`, kernel 4.18+). Distinct
    /// from `tcp_zcrx_bytes_recv` (the io_uring hardware path). Prometheus
    /// counter `charting_tcp_zerocopy_fallback_bytes_total`.
    pub tcp_zerocopy_fallback_bytes: AtomicU64,
    /// Cumulative `getsockopt(TCP_ZEROCOPY_RECEIVE)` syscalls issued by the
    /// software fallback path (one per `TcpZcRecvFallback::recv`). Prometheus
    /// counter `charting_tcp_zerocopy_fallback_syscalls_total`.
    pub tcp_zerocopy_fallback_syscalls: AtomicU64,
    /// Cumulative `ZcrxContext::Drop` sequences that completed the FLUSH_RQ +
    /// munmap × 2 teardown within `drop_deadline_ms` (clean unregister).
    /// Sister-counter to `zcrx_munmap_failures` / `zcrx_munmap_leak`.
    /// Prometheus counter `charting_zcrx_munmap_ok_total`.
    pub zcrx_munmap_ok: AtomicU64,
    /// Cumulative `ZcrxContext::Drop` sequences that exceeded
    /// `drop_deadline_ms` with the NIC still busy ⇒ pages leaked
    /// (accept-leak policy, intentional per §172.10.9.1). `> 0` ⇒ operator
    /// should investigate a stuck NIC IFQ. Prometheus counter
    /// `charting_zcrx_munmap_leak_total`.
    pub zcrx_munmap_leak: AtomicU64,

    // §172.10.10.3-pmu-consume — Force CL8 to physical cache-line boundary.
    // Sister-shape with `_cl7_align: Cl7Boundary` (saga 6b). `#[repr(C,
    // align(64))]` on Cl8Boundary forces the following PMU CL8 cluster to
    // start at the next 64-B-aligned offset regardless of preceding field
    // layout. The exact offset depends on prior cluster sizes — validated
    // by `iostats_cl8_boundary_cache_line_aligned` test (modulo check, NOT
    // hardcoded offset, so future cold-tail growth doesn't break the
    // invariant).
    pub(crate) _cl8_align: Cl8Boundary,

    // ── Cache line 12 (CL8 cluster, 64 B exact) — PMU per-spin-window ────
    // §172.10.10.3-pmu-consume. 7 × u64 = 56 B raw + 8 B trailing padding.
    // Hot writes (post-spin-loop tick path) all in this cluster ; no false
    // sharing with CL7 (HABSS) or CL6 (ASBB spin/park).
    /// CPU cycles consumed during spin windows (per-window delta sum across
    /// the `run_shard` inner spin loop). Monotonic counter. Operator computes
    /// avg cycles per attempt = `pmu_cycles_in_spin / pmu_spin_attempts`.
    pub pmu_cycles_in_spin: AtomicU64,
    /// Instructions retired during spin windows. Operator computes IPC
    /// during spin = `pmu_instructions_in_spin / pmu_cycles_in_spin`.
    pub pmu_instructions_in_spin: AtomicU64,
    /// Last-level cache (LLC) read miss count during spin windows.
    /// Operator alarms on llc miss rate spikes per attempt.
    pub pmu_llc_misses_in_spin: AtomicU64,
    /// L1-data cache read miss count during spin windows.
    pub pmu_l1d_misses_in_spin: AtomicU64,
    /// Branch mispredict count during spin windows.
    pub pmu_branch_misses_in_spin: AtomicU64,
    /// Context-switch count during spin windows. Should stay near zero on
    /// a pinned shard with `NO_HZ_FULL` ; non-zero = preemption alarm.
    pub pmu_context_switches_in_spin: AtomicU64,
    /// Total spin attempt count across all windows. Denominator for
    /// per-attempt averages of the 6 PMU counters above.
    pub pmu_spin_attempts: AtomicU64,

    // §172.11.2-multiplex-scaling — Force CL9 to physical cache-line boundary.
    // Sister-shape with `_cl7_align: Cl7Boundary` (saga 6b) + `_cl8_align:
    // Cl8Boundary` (saga pmu-consume). `#[repr(C, align(64))]` on
    // Cl9Boundary forces the following PMU multiplex scaling cluster to
    // start at the next 64-B-aligned offset regardless of preceding field
    // layout. Validated by `iostats_cl9_boundary_cache_line_aligned` test
    // (modulo check).
    pub(crate) _cl9_align: Cl9Boundary,

    // ── Cache line 13 (CL9 cluster, 64 B exact) — PMU multiplex scaling ──
    // §172.11.2-multiplex-scaling. 2 × u64 (used) + 48 B trailing padding
    // (reserved-headroom for future PMU obs : demoted_windows_count,
    // pmu_scrape_seqlock_retries, pmu_zero_running_windows_count, etc.).
    // Hot writes (post-spin-loop tick path, sister-shape with CL8) ; no
    // false sharing with CL8 (cycles/instructions/...) or CL6 (ASBB
    // spin/park).
    /// Wall-clock ns the PMU group was enabled during spin windows
    /// (delta sum across `run_shard` inner spin loop windows). Operator
    /// computes scale = `pmu_time_enabled_ns_in_spin /
    /// pmu_time_running_ns_in_spin` via PromQL (float, no u64 overflow).
    /// UAPI invariant : `pmu_time_running_ns_in_spin <=
    /// pmu_time_enabled_ns_in_spin`.
    pub pmu_time_enabled_ns_in_spin: AtomicU64,
    /// Wall-clock ns the PMU group was scheduled (running on HW PMU slots)
    /// during spin windows. Less than `time_enabled` indicates kernel
    /// multiplex demote — silent under-count of counters if not scaled at
    /// query layer. eprintln-once defense on UAPI invariant violation.
    pub pmu_time_running_ns_in_spin: AtomicU64,

    // §F-§172.10.10.3-pmu-consume-window-level-histogram — Force CL10 to
    // physical cache-line boundary. Sister-shape with `_cl9_align:
    // Cl9Boundary` (saga pmu-multiplex-scaling). `#[repr(C, align(64))]`
    // on Cl10Boundary forces the following PMU cycles histogram cluster
    // to start at the next 64-B-aligned offset. Validated by
    // `iostats_cl10_boundary_cache_line_aligned` test.
    pub(crate) _cl10_align: Cl10Boundary,

    // ── Cache line 14 (CL10 cluster, 96 B raw + 32 B padding = 128 B = 2
    // cache-lines exact) — PMU per-window cycles histogram ───────────────
    // §F-§172.10.10.3-pmu-consume-window-level-histogram. 12 × u64 = 96 B
    // raw. Power-of-2 LE buckets : 128, 256, 512, 1024, 2048, 4096, 8192,
    // 16384, 32768, 65536, 131072, +Inf. Hot writes (post-spin tick path,
    // gated on `pmu_will_sample`). Cardinality 12 buckets × 64 shards ≤
    // 768 /metrics timeseries.
    /// Cycles histogram bucket for LE 128 (~38 ns at 3 GHz).
    pub pmu_cycles_hist_b0: AtomicU64,
    /// Cycles histogram bucket for LE 256.
    pub pmu_cycles_hist_b1: AtomicU64,
    /// Cycles histogram bucket for LE 512.
    pub pmu_cycles_hist_b2: AtomicU64,
    /// Cycles histogram bucket for LE 1024.
    pub pmu_cycles_hist_b3: AtomicU64,
    /// Cycles histogram bucket for LE 2048.
    pub pmu_cycles_hist_b4: AtomicU64,
    /// Cycles histogram bucket for LE 4096.
    pub pmu_cycles_hist_b5: AtomicU64,
    /// Cycles histogram bucket for LE 8192.
    pub pmu_cycles_hist_b6: AtomicU64,
    /// Cycles histogram bucket for LE 16384.
    pub pmu_cycles_hist_b7: AtomicU64,
    /// Cycles histogram bucket for LE 32768.
    pub pmu_cycles_hist_b8: AtomicU64,
    /// Cycles histogram bucket for LE 65536.
    pub pmu_cycles_hist_b9: AtomicU64,
    /// Cycles histogram bucket for LE 131072 (~40 µs at 3 GHz).
    pub pmu_cycles_hist_b10: AtomicU64,
    /// Cycles histogram bucket for LE +Inf (overflow ; preempted /
    /// NUMA-remote / cache-cold pathological windows > 131072 cycles).
    pub pmu_cycles_hist_b11: AtomicU64,

    // `F-§172.11.4-incoming-cpu-bind-runtime-recheck` — Force CL11 to
    // physical cache-line boundary. Sister-shape with `_cl10_align:
    // Cl10Boundary` (saga pmu-consume-window-level-histogram).
    // `#[repr(C, align(64))]` on Cl11Boundary forces the following
    // runtime SO_INCOMING_CPU rebind probe observability cluster to
    // start at the next 64-B-aligned offset. Validated by
    // `iostats_cl11_boundary_cache_line_aligned` test.
    pub(crate) _cl11_align: Cl11Boundary,

    // ── Cache line 16 (CL11 cluster, 16 B raw + 48 B padding = 64 B = 1
    // cache-line exact) — runtime SO_INCOMING_CPU rebind probe observability
    // ────────────────────────────────────────────────────────────────────
    // `F-§172.11.4-incoming-cpu-bind-runtime-recheck`. 2 × u64 = 16 B
    // raw. Cold writes (post-`cold_tick_1hz` invokes
    // `incoming_cpu_rebind_tick` AND the 3 short-circuit gates do NOT
    // fire, i.e. `toggle != Disable` AND `bind_active == 0` AND
    // rate-limit interval elapsed). Cardinality 2 fields × 1 single
    // Σ-emit (no `{shard}` label) ≤ 2 `/metrics` timeseries.
    /// `F-§172.11.4-incoming-cpu-bind-runtime-recheck` — Cumulative count
    /// of `SO_INCOMING_CPU` rebind probe attempts at runtime ; incremented
    /// when `cold_tick_1hz` invokes `incoming_cpu_rebind_tick` AND the 3
    /// short-circuit gates do NOT fire (i.e. `toggle != Disable` AND
    /// `bind_active == 0` AND rate-limit interval elapsed). Sister of
    /// `incoming_cpu_bind_rebind_successes`.
    pub incoming_cpu_bind_rebind_attempts: AtomicU64,
    /// `F-§172.11.4-incoming-cpu-bind-runtime-recheck` — Cumulative count
    /// of `SO_INCOMING_CPU` rebind probes that successfully flipped
    /// `incoming_cpu_bind_active` from 0 → 1 at runtime. Invariant
    /// `successes ≤ attempts` ; difference = attempts that failed
    /// (kernel rejection, `sched_getcpu` -1, etc.).
    pub incoming_cpu_bind_rebind_successes: AtomicU64,

    /// `F-§172.12.3.1-foundation` — CL12 alignment marker (ZST with
    /// `#[repr(C, align(64))]`). Forces the §172.12.3 pool adaptive sizing
    /// observability cluster below to start at a 64-aligned offset.
    /// Validated by `iostats_cl12_boundary_cache_line_aligned` test.
    pub(crate) _cl12_align: Cl12Boundary,

    // ── Cache line 17+ (CL12 cluster, 80 B raw + 48 B padding = 128 B = 2
    // cache-lines exact) — §172.12.3 pool adaptive sizing observability
    // ────────────────────────────────────────────────────────────────────
    // `F-§172.12.3-pool-adaptive-sizing` master flag (foundation surface
    // landing here ; producers wired in §172.12.3.2 grow/shrink core +
    // §172.12.3.3 PoolAdaptiveController). Cold writes only (1 Hz adaptive
    // tick OR cold-path grow/shrink call). Cardinality budget per
    // `check-metrics-cardinality.sh` (will activate once §172.12.3.3 wires
    // the metrics_handler exposition) : 4 scalars × 1 Σ-emit = 4 series ;
    // 2 arrays × 8 ordinals × 1 Σ-emit = 16 series. Total 20 series in
    // CL12, well within /metrics budget (no `{shard}` label fanout).
    //
    // **False-sharing analysis (B+C review C1.A3 + R1-D4 cure)** : the
    // CL12 cluster occupies 2 cache-lines (~80 B raw counters). The
    // IoStats struct is Arc-shared across multiple monitoring readers but
    // the WRITER pattern for ALL CL12 counters is "single-shard cold-path
    // tick" (one shard thread per ring ; the PoolAdaptiveController is
    // owned by UringUdp which is single-writer per construction). Multiple
    // CL12 counters never bump from different cores concurrently. The
    // cache-line alignment (Cl12Boundary) prevents false-sharing with the
    // preceding CL11 cluster (which has a different writer cadence —
    // runtime SO_INCOMING_CPU rebind). Within CL12, writes that DO
    // interleave on the same line (e.g. pool_grow_events +
    // pool_shrink_events fetch_add back-to-back at adaptive tick) are
    // issued from the SAME core and never trigger MESI RFO. Readers
    // (monitoring scrape via `IoStatsSnapshot::load_relaxed`) use
    // `Relaxed` loads ; writers use `fetch_add(..., Relaxed)` per the
    // §172.8.6 audit convention for cumulative Σ counters (no
    // release-acquire pairing needed because counters have no causal
    // dependencies). The false-sharing protection is about cache-line
    // steal (single-shard write pattern eliminates RFO contention),
    // independent of memory ordering mode.
    /// `F-§172.12.3-pool-adaptive-sizing` — Cumulative count of completed
    /// `TieredPayloadPool::grow_tier` invocations (`current_slots`
    /// successfully expanded). Producer : `grow_tier` (§172.12.3.2, SHIPPED),
    /// bumped on success post `register_buffers` + state mutation.
    pub pool_grow_events: AtomicU32,
    /// `F-§172.12.3-pool-adaptive-sizing` — Cumulative count of completed
    /// `TieredPayloadPool::shrink_tier` invocations (`current_slots`
    /// successfully contracted post `all_retiring_released` gate). Sister
    /// of `pool_grow_events`. Producer : `shrink_tier` (§172.12.3.2, SHIPPED).
    pub pool_shrink_events: AtomicU32,
    /// `F-§172.12.3-pool-adaptive-sizing` — Cumulative count of shrinks
    /// that were triggered by PSI memory pressure (`some_avg10 >
    /// pressure_shrink_threshold_psi`) rather than the regular low-water
    /// path. Distinguished from generic `pool_shrink_events` for ops
    /// dashboards : a high `pressure_triggered_shrinks` / `pool_shrink_events`
    /// ratio signals memory contention on the host. Producer lands in
    /// §172.12.3.3 PoolAdaptiveController.
    pub pool_pressure_triggered_shrinks: AtomicU32,
    /// `F-§172.12.3-pool-adaptive-sizing` — Cumulative count of shrink
    /// attempts that returned `WouldBlock` because retiring slots still
    /// had outstanding lease refs (`all_retiring_released() == false`).
    /// Caller (PoolAdaptiveController in §172.12.3.3) retries next cold
    /// tick. A high retry rate signals leases held for an unusually long
    /// time — useful for diagnosing leaked slots. Producer : `shrink_tier`
    /// WouldBlock branch (§172.12.3.2, SHIPPED).
    pub pool_shrink_wouldblock_retries: AtomicU32,
    /// `F-§172.12.3-pool-adaptive-sizing` — Per-tier runtime soft cap
    /// (`PayloadPool.current_slots`) mirrored as an array for /metrics
    /// emit. Array size `crate::base::pool::MAX_POOL_TIERS` (= 8 from
    /// §172.12.2b POOL_TIER 3-bit encoding) — sister-shape with the
    /// canonical tier cardinality constant. Producer : §172.12.3.2
    /// grow_tier / shrink_tier publishes after each cap mutation ;
    /// consumer : §172.12.3.3 PoolAdaptiveController reads to size the
    /// next decision + /metrics `charting_pool_tier_current_slots{tier}`
    /// gauge. Inactive tiers (tier_id >= pool.tier_count()) remain at 0.
    pub pool_tier_current_slots: [AtomicU32; crate::base::pool::MAX_POOL_TIERS],
    /// `F-§172.12.3-pool-adaptive-sizing` — Per-tier peak utilization
    /// (`slot_count - available_slots`) over the last cold-tick window.
    /// Array size `crate::base::pool::MAX_POOL_TIERS` (= 8 from §172.12.2b
    /// POOL_TIER 3-bit encoding). Producer : §172.12.3.3
    /// PoolAdaptiveController publishes after each cold-tick snapshot
    /// (sister-shape with HABSS saturated_duration publishing pattern).
    /// Consumer : grow/shrink decision (`pct = hw * 100 / cap`) + /metrics
    /// `charting_pool_tier_high_water_mark{tier}` gauge. Inactive tiers
    /// remain at 0.
    pub pool_tier_high_water_mark: [AtomicU32; crate::base::pool::MAX_POOL_TIERS],

    /// `F-§172.8.13-gso` — CL13 alignment marker (ZST `#[repr(C, align(64))]`).
    /// Forces the GSO egress observability cluster below to a 64-aligned offset.
    /// Validated by `iostats_cl13_boundary_cache_line_aligned`.
    pub(crate) _cl13_align: Cl13Boundary,

    // ── Cache line 19 (CL13 cluster, 32 B raw + 32 B padding = 64 B = 1
    // cache-line exact) — §172.8.13 GSO egress observability
    // ────────────────────────────────────────────────────────────────────
    // `F-§172.8.13-gso`. 4 × u64 = 32 B raw (E review E1 added
    // `gso_coalesce_fallback`). Writer : the GSO coalescer at the TX-drain
    // boundary (single shard thread per ring — same single-writer pattern as
    // every other IoStats counter, no cross-core false-sharing). Cardinality
    // 4 fields × 1 single Σ-emit (no `{shard}` label) ≤ 4 `/metrics` timeseries.
    //
    // **Σ-counter rationale (vs the plan's `gso_packets_per_burst_avg` EWMA
    // gauge).** Plan §172.8.13 sketched an in-shard EWMA average ; this saga
    // ships cumulative Σ counters instead, per the §172.8.6 / §172.11.x IoStats
    // convention : the average packets-per-burst is `gso_segments_sent /
    // gso_bursts_sent` computed by Prometheus `rate()` division (idiomatic,
    // rate-window-tunable), and the coalesce-effectiveness ratio is
    // `gso_bursts_single_pkt / (gso_bursts_sent + gso_bursts_single_pkt)`. The
    // single-writer `bump!` (Relaxed load + saturating_add + store) on the
    // coalescer path is also cheaper than an EWMA's extra arithmetic, and — being
    // a plain cumulative counter — needs no smoothing-factor tuning.
    /// `F-§172.8.13-gso` — Cumulative count of GSO bursts sent : one per
    /// `SENDMSG_ZC` + `UDP_SEGMENT` covering ≥ 2 coalesced same-dest packets.
    /// Producer : the GSO coalescer (run length ≥ 2 branch). The win counter —
    /// each increment is `(segments − 1)` syscalls saved.
    pub gso_bursts_sent: AtomicU64,
    /// `F-§172.8.13-gso` — Cumulative count of datagram segments across all
    /// GSO bursts (Σ of every coalesced burst's packet count). Replaces the
    /// plan's `gso_packets_per_burst_avg` EWMA : average = `gso_segments_sent
    /// / gso_bursts_sent` via Prometheus. Producer : the GSO coalescer (added
    /// `run_len` per GSO burst). Invariant `gso_segments_sent ≥ 2 ×
    /// gso_bursts_sent`.
    pub gso_segments_sent: AtomicU64,
    /// `F-§172.8.13-gso` — Cumulative count of GSO-active flush groups that
    /// held a single packet (sent individually via the non-GSO direct path —
    /// coalescing did not help). High `gso_bursts_single_pkt / (… + …_sent)`
    /// (plan threshold 80 %) signals GSO yields little on this workload.
    /// Producer : the GSO coalescer (run length == 1 branch while GSO active).
    pub gso_bursts_single_pkt: AtomicU64,
    /// `F-§172.8.13-gso` (E review E1) — Cumulative count of ≥ 2-packet runs
    /// that COULD have coalesced but fell back to per-packet sends because
    /// `payload_pool.try_checkout(total)` failed (large tier exhausted, or the
    /// coalesced size exceeds the largest tier's `slot_size`). A persistently
    /// non-zero rate signals GSO is silently degraded by pool pressure /
    /// undersized tiers — distinct from `gso_bursts_single_pkt` (genuine
    /// 1-packet flushes). Producer : the GSO coalescer `try_checkout` Err branch.
    pub gso_coalesce_fallback: AtomicU64,

    /// `F-§172.8.13-gro` — CL14 alignment marker (ZST `#[repr(C, align(64))]`).
    /// Forces the GRO ingress observability cluster below to a 64-aligned offset.
    /// Validated by `iostats_cl14_boundary_cache_line_aligned`.
    pub(crate) _cl14_align: Cl14Boundary,

    // ── Cache line 20 (CL14 cluster, 32 B raw + 32 B padding = 64 B = 1
    // cache-line exact) — §172.8.13 GRO ingress observability
    // ────────────────────────────────────────────────────────────────────
    // `F-§172.8.13-gro`. 4 × u64 = 32 B raw. Writer : the RX `poll` drain at the
    // recv-completion boundary (single shard thread per ring — same single-writer
    // pattern as every other IoStats counter, no cross-core false-sharing).
    // Cardinality 4 fields × 1 single Σ-emit (no `{shard}` label) ≤ 4 `/metrics`
    // timeseries.
    //
    // **Σ-counter rationale (vs the plan's `gro_packets_per_burst_avg` EWMA
    // gauge).** Sister-shape with the CL13 GSO egress decision : ship cumulative
    // Σ counters, not an in-shard EWMA. The average segments-per-burst is
    // `gro_segments_received / gro_datagrams_coalesced` computed by Prometheus
    // `rate()` division (rate-window-tunable) ; the coalesce-effectiveness ratio
    // is `gro_single_segment / (gro_datagrams_coalesced + gro_single_segment)`.
    /// `F-§172.8.13-gro` — Cumulative count of GRO super-datagrams the kernel
    /// coalesced : one per RX whose `UDP_GRO` cmsg `segment_size` covers ≥ 2
    /// logical datagrams. Producer : `UringUdpBound::poll` (coalesced branch).
    /// The win counter — each increment means the kernel saved us `(segments − 1)`
    /// recvmsg syscalls.
    pub gro_datagrams_coalesced: AtomicU64,
    /// `F-§172.8.13-gro` — Cumulative count of logical datagrams across all GRO
    /// super-datagrams (Σ of every coalesced burst's segment count `N =
    /// len.div_ceil(segment_size)`). RX mirror of `gso_segments_sent` : average =
    /// `gro_segments_received / gro_datagrams_coalesced` via Prometheus. Invariant
    /// `gro_segments_received ≥ 2 × gro_datagrams_coalesced`.
    ///
    /// **True logical-datagram throughput** (E review L3) : `rx_packets` bumps
    /// once per CQE (= once per coalesced super-datagram, NOT per logical
    /// segment), so an operator reconstructs the logical count as `rx_packets −
    /// gro_datagrams_coalesced + gro_segments_received` (subtract the 1 CQE-count
    /// per coalesced super-datagram, add back its N segments).
    pub gro_segments_received: AtomicU64,
    /// `F-§172.8.13-gro` — Cumulative count of RX with a `UDP_GRO` cmsg that held
    /// a single logical segment (`segment_size ≥ len` → no coalescing benefit).
    /// RX mirror of `gso_bursts_single_pkt`. A high `gro_single_segment /
    /// (… + …_coalesced)` signals GRO yields little on this workload. Producer :
    /// `UringUdpBound::poll` (single-segment branch while a cmsg is present).
    pub gro_single_segment: AtomicU64,
    /// `F-§172.8.13-gro` — Cumulative count of coalesced GRO super-datagrams whose
    /// final segment was short (`len % segment_size != 0`, last logical datagram
    /// smaller than `segment_size`). Burst-fill efficiency signal : a high rate
    /// means peers send partially-filled trailing datagrams. Producer :
    /// `UringUdpBound::poll` (coalesced branch, non-zero remainder).
    pub gro_short_final_segment: AtomicU64,

    /// §172.12.6 Path A — CL15 alignment marker (ZST `#[repr(C, align(64))]`).
    /// Forces the external-send observability cluster below to a 64-aligned
    /// offset. Validated by `iostats_cl15_boundary_cache_line_aligned`.
    pub(crate) _cl15_align: Cl15Boundary,

    // ── Cache line 21 (CL15 cluster, 8 × u64 = 64 B = 1 cache-line exact) —
    // §172.12.6 Path A external-buffer SENDMSG_ZC observability
    // ────────────────────────────────────────────────────────────────────
    // 8 × u64 = 64 B (a full cache-line, no padding). Writer : the single
    // shard thread — send path (`send_external_zc` / `_owned` /
    // `send_external_non_zc`) bumps the submit-side counters ; the
    // `drain_completions` external-send branch bumps `external_zc_pages_released`
    // on the terminal CQE ; the cold-tick `reclaim_external_send` bumps
    // `zc_token_drop_pending` (H2 fix-batch — counts sends STUCK InFlight across
    // ≥ 1 cold-tick interval, NOT tokens dropped). Same single-writer pattern as
    // every other IoStats counter (no cross-core false-sharing). Cardinality 8
    // fields × 1 single Σ-emit (no `{shard}` label) ≤ 8 `/metrics` timeseries.
    /// §172.12.6 — Cumulative count of `send_external_zc` / `_owned` SQEs
    /// submitted on the ZC (`SENDMSG_ZC`, GUP-pinned) path. Producer :
    /// `UringUdpBound::send_external_zc` on submit-Ok.
    pub external_zc_sends: AtomicU64,
    /// §172.12.6 — Cumulative count of user pages GUP-pinned by the kernel
    /// for external ZC sends (`Σ payload.len().div_ceil(page_size)` at
    /// submit). Paired with `external_zc_pages_released` — a persistent gap
    /// signals sends still in-flight (pages pinned until their terminal CQE).
    /// Producer : `send_external_zc` / `_owned` on submit-Ok ONLY (the non-ZC
    /// fallback copies the source, pins nothing, and bumps neither this nor
    /// `external_zc_pages_released` — so the pairing holds, see E-review M-2).
    pub external_zc_pages_pinned: AtomicU64,
    /// §172.12.6 — Cumulative count of user pages released by the kernel on
    /// the terminal CQE (`F_MORE = 0`) for external ZC sends. RX-of-the-pin
    /// mirror of `external_zc_pages_pinned` (the two track each other ; a gap =
    /// in-flight pins). E-review M-2 : counted ONLY for `gup_pinned` slots
    /// (the ZC paths) — a non-ZC fallback terminal CQE reports 0 pages, so this
    /// never grows without `external_zc_pages_pinned`. Producer : the
    /// `drain_completions` external-send terminal-CQE branch.
    pub external_zc_pages_released: AtomicU64,
    /// §172.12.6 — Cumulative count of external sends that fell back to the
    /// non-ZC copy path (`send_external_non_zc`, plain `SendMsg`) because the
    /// kernel lacks `SENDMSG_ZC` (`!caps.has_send_zc`, kernel < 6.1).
    /// Producer : `send_external_non_zc`.
    pub external_zc_fallback_nozc: AtomicU64,
    /// §172.12.6 Path C — Cumulative count of `register_external_buf` calls
    /// (dynamic FIXED_BUF registration of a hot re-sent region). Wired in the
    /// Path C chunk ; pre-allocated here to round the CL15 cluster to exactly
    /// 8 × 8 = 64 B and avoid a second size-lock bump.
    pub external_register_count: AtomicU64,
    /// §172.12.6 Path C — High-water mark of concurrently-registered external
    /// buffers. Wired in the Path C chunk (see `external_register_count`).
    pub external_register_high_water_mark: AtomicU64,
    /// §172.12.6 — Cumulative count of `send_external_zc` rejections because
    /// the in-flight slot-table was exhausted (all `external_notif_capacity`
    /// slots in-flight). Each maps to a `WouldBlock` return. Producer :
    /// `send_external_zc` on `ExternalSendContext::alloc == None`.
    pub external_send_slot_exhausted: AtomicU64,
    /// §172.12.6 — H2 fix-batch — Cumulative count of external-send slots
    /// detected STUCK `InFlight` across ≥ 1 cold-tick interval (≈ 1 s) by the
    /// watchdog sweep (`reclaim_external_send` → `detect_stuck_in_flight`). A
    /// stuck slot means its terminal CQE never arrived — a kernel-wedge /
    /// non-draining-consumer signal (NOT a dropped token : completed sends are
    /// reclaimed directly on their terminal CQE and never counted here, and the
    /// watchdog does NOT reclaim a stuck slot — that would free GUP-pinned
    /// memory). Field name kept for Cl15-cluster / IoStatsSnapshot-mirror
    /// stability ; only the semantics changed. Accounting gated by
    /// `ExternalSendConfig.zc_token_drop_policy`. Producer :
    /// `UringUdpBound::reclaim_external_send`.
    pub zc_token_drop_pending: AtomicU64,
    // Trailing implicit padding to next 64-aligned boundary. Compiler-
    // inserted via `#[repr(C, align(64))]` parent attr. §172.8.9 Phase 4
    // (with Phase 5 R1 fix F2-M1 comment-accuracy) : 2 NEW AtomicU64 =
    // 16 B added past prior `cid_steering_*` pair ; pre-Phase 4 raw
    // size was 640 B (per §172.10.7 R3-R6 H1+H2 CL10 bump 576 → 640).
    // Post-Phase 4 raw size = 656 B, padded up to 704 B (next 64-aligned
    // boundary). §172.10.10.3-pmu-consume : CL8 cluster appended
    // (Cl8Boundary force-aligns to 704 + 7 × u64 = 760 raw → padded to 768
    // = 12 cache-lines exact). Ceiling assert below this decl raised 704 → 768.
    // §172.11.2-multiplex-scaling : CL9 cluster appended (Cl9Boundary
    // force-aligns to 768 + 2 × u64 = 784 raw → padded to 832
    // = 13 cache-lines exact). Ceiling assert raised 768 → 832.
    // §F-§172.10.10.3-pmu-consume-window-level-histogram : CL10 cluster
    // appended (Cl10Boundary force-aligns to 832 + 12 × u64 = 928 raw →
    // padded to 960 = 15 cache-lines exact). Ceiling assert raised 832 → 960.
    // `F-§172.11.4-incoming-cpu-bind-runtime-recheck` : CL11 cluster
    // appended (Cl11Boundary force-aligns to 960 + 2 × u64 = 976 raw →
    // padded to 1024 = 16 cache-lines exact). Ceiling assert raised
    // 960 → 1024.
    // `F-§172.12.3.1-foundation` : CL12 cluster appended (Cl12Boundary
    // force-aligns to 1024 + 4 × AtomicU32 + 2 × [AtomicU32; MAX_POOL_TIERS]
    // = 1024 + 16 + 64 = 1104 raw → padded to 1152 = 18 cache-lines exact).
    // Ceiling assert raised 1024 → 1152. (E orthogonal review E4-M2 cure :
    // append CL12 bullet to the trailing-padding tracking comment so the
    // size-bump trail stays complete across CL6-12 cycles.)
    // `F-§172.8.13-gso` : CL13 cluster appended (Cl13Boundary force-aligns to
    // 1152 + 4 × u64 = 1184 raw → padded to 1216 = 19 cache-lines exact).
    // Ceiling assert raised 1152 → 1216.
    // `F-§172.8.13-gro` : CL14 cluster appended (Cl14Boundary force-aligns to
    // 1216 + 4 × u64 = 1248 raw → padded to 1280 = 20 cache-lines exact).
    // Ceiling assert raised 1216 → 1280.
    // `§172.12.5` : 10 TCP ZCRX data-path cold-tail counters appended (9 × u64
    // + 1 × u32 ; net +1 cache-line after Cl8Boundary re-alignment absorbs into
    // prior padding) → padded to 1344 = 21 cache-lines exact. Ceiling assert
    // raised 1280 → 1344.
    // `§172.12.6` Path A : CL15 external-send cluster appended (Cl15Boundary
    // force-aligns + 8 × u64 = 64 B) → padded to 1408 = 22 cache-lines exact.
    // Ceiling assert raised 1344 → 1408.
}

/// §172.11.1d.6b — CL7 bit-packing constants for `shard_state_flags`.
pub mod cl7_bits {
    /// RX direction had `packets_delta == 0` last tick — controller in idle path.
    pub const RX_IDLE: u8 = 1 << 0;
    /// TX direction symmetric.
    pub const TX_IDLE: u8 = 1 << 1;
    /// RX `current_target == cap_max` — controller saturated to ceiling.
    pub const RX_SHARD_SATURATED: u8 = 1 << 2;
    /// TX symmetric.
    pub const TX_SHARD_SATURATED: u8 = 1 << 3;
}

// §172.8 C-B6 / F7 (catalog §F7 entry "IoStats / IoStatsCell") — IoStats
// taille bornée pour observabilité side-channel §172.9 (IoStatsCell).
// Per-field `AtomicU{64,32}` ont le même `size_of` / `align_of` que les
// types natifs (cf. nomicon "Atomic Layout"). Alignement natif des champs = 8 B
// (forcé à 64 B par `#[repr(C, align(64))]`, §172.10.8.1). Borne as-built
// ≤ 1408 B (22 cache-lines), relâchée en lockstep depuis le ≤ 256 B
// d'origine au fil des clusters §172.10.x → §172.12.x (voir le trail de
// lineage ci-dessous ; les `*_loss` / `_retries` / `_degraded_events`
// du recreate-path §172.10.7 ont depuis landé). Cf. F3 ArrivalStats
// reference `arrival_stats.rs:95-96` style.
// §172.10.3 — ceiling raise 256 → 320 B pour absorber les 7 nouveaux fields
// hardware timestamping (5×u64 + 2×u32 = 48 B). 320 B = 5 cache-lines, marge
// confortable. §172.10.10.4 a consume les fields hw_timestamp_silent_failure
// + timestamp_missing declares ici (PARTIAL CLOSED 2026-05-02 — 3 of 5 task
// list items closed; 2 deferred via F-§172.13.4 + F-§172.10.10.4-ops-runbook).
// §172.10.8.1 — `#[repr(C, align(64))]` ajoute sur le struct. align == 64
// asserte au compile-time : toute regression (suppression du repr, ajout
// d'un field qui force un align differing) casse le build immediatement.
// §172.10.10.3 — ceiling raise 320 → 384 B pour absorber le cluster CL6
// ASBB (6 × u64 + 2 × u32 = 56 B). §172.10.10.1 — ajout de cqe_skipped:
// AtomicU64 dans le cold tail (groupe u64, post apply_toggle_einval_exceeded),
// pas de re-bump du ceiling. §172.11.3 — ajout de shard_stack_huge_pages:
// AtomicU32 (offset 344, premier u32 du cold tail), pas de re-bump du
// ceiling. §172.11.4 — ajout de 4 × AtomicU32 ECN/CPU observability fields
// au bout du u32 group cold-tail (ecn_ect0_rx@368, ecn_ect1_rx@372,
// ecn_ce_marks_rx@376, incoming_cpu_bind_active@380), pas de re-bump du
// ceiling — layout consume exactement 384 B raw (4 × u64 + 10 × u32 cold
// tail = 72 B, hot region 312 B, total = 384 B exact). Layout final :
// 34 × u64 + 28 × u32 = 384 B raw, deja aligne 64 (zero padding sous
// align(64), 6 cache-lines exact).
// §172.12.4 + §172.11.1d.2c — ajout de 2 × AtomicU64 kpatch awareness
// observability fields dans le cold tail u64 group (kpatch_caps_diff +
// kpatch_features_lost = +16 B raw → 400 B raw → 448 B padded sous
// align(64), bump ceiling 384 → 448, layout final 7 cache-lines exact :
// 36 × u64 + 28 × u32 = 400 B raw, padded à 448 B, hot region inchangée
// 312 B, cold tail 88 B = 6 × u64 + 10 × u32). Gate cold tick 1 Hz +
// kpatch enabled = false par défaut → impact perf zéro at idle.
// §172.11.1d.2c.5 + E M5 fix — ajout de 1 × AtomicU64
// (zcrx_flush_rq_deadline_hits) au cold tail u64 group pour disambiguer
// kernel-API-misuse (existing zcrx_flush_rq_failures) vs kernel-wedged-
// past-deadline path. +8 B raw → 456 B raw → 512 B padded sous align(64),
// bump ceiling 448 → 512, layout final 8 cache-lines exact. Cold-path
// only (Drop), no hot-path impact.
// §172.11.1d.3 chunk C + E review fix M2 — ajout de 1 × AtomicU64
// (shutdown_requested_at_ns) au end of cold tail u64 group (inserted
// between zcrx_setup_auto_fallback@400 and shard_stack_huge_pages,
// shifting the 12 × u32 fields by +8). Q3 SOTA cross-thread mirror du
// `udp.shutdown_requested` plain bool — set par `request_shutdown(now_ns)`
// avec Relaxed store, lu par monitoring side-channel via Relaxed load.
// +8 B raw → 464 B raw, padded à 512 B sous align(64), pas de re-bump
// du ceiling (48 B padding slack permet absorption de ~6 future u64
// counters sans re-bump). Cold-path only (kpatch_reconcile FailFast
// 1 Hz max), no hot-path impact.
// §172.11.1d.6b — Ceiling raise 512 → 576 B (CL7 cluster, 10 bit-packed
// HABSS observability fields = 40 B raw + 24 B padding ; sister-shape
// with 2c bump 384→448 + 2c.5 bump 448→512). Cluster physically aligned
// at offset 512 at 6b time ; the subsequent §172.10.7 cold-tail growth
// floated it to its current offset 576 (see next entry).
// §172.10.7 R3-R6 H1+H2 — Ceiling raise 576 → 640 B (CL10 cluster, 2 NEW
// AtomicU32 fields `ring_resize_ring_fd_loss` + `ring_resize_ext_arg_reg_loss`
// = +8 B raw breached prior 576 B cap, pushing IoStats over the
// align(64) cache-line boundary). 640 B = 10 cache-lines exact.
// §172.8.9 Phase 4 — ceiling raise 640 → 704 B (+2 NEW AtomicU64
// fields `tier_view_active` + `tier_view_fallback` in unmarked cold-tail
// u64 group = +16 B raw breached prior 640 B cap, pushing IoStats over
// the align(64) cache-line boundary). 704 B = 11 cache-lines exact.
// Predates the `Cl{N}Boundary` discipline (no marker struct) ; the
// "CL11 cluster" label later reclaimed by saga
// `F-§172.11.4-incoming-cpu-bind-runtime-recheck` for the actual
// alignment-disciplined cluster #11 with `Cl11Boundary` marker.
// Sister-shape with §172.10.7 R3-R6 H1+H2 prior bump (576 → 640 for
// the ring_resize fields).
// §172.10.10.3-pmu-consume — ceiling raise 704 → 768 B (CL8 cluster,
// 7 NEW AtomicU64 = 56 B + Cl8Boundary force-alignment trailing padding).
// Pre-saga raw breached prior 704 B cap by ~64 B (cluster size + align
// slack). Post-saga raw 760 B → padded 768 B (12 cache-lines exact).
// §172.11.2-multiplex-scaling — ceiling raise 768 → 832 B (CL9 cluster,
// 2 NEW AtomicU64 = 16 B + Cl9Boundary force-alignment trailing padding ;
// 48 B reserved-headroom for future PMU obs sagas). Pre-saga raw breached
// prior 768 B cap by ~16 B (cluster size + align slack). Post-saga raw
// 784 B → padded 832 B (13 cache-lines exact).
// §F-§172.10.10.3-pmu-consume-window-level-histogram — ceiling raise
// 832 → 960 B (CL10 cluster, 12 NEW AtomicU64 = 96 B + Cl10Boundary
// force-alignment trailing padding). Pre-saga raw breached prior 832 B
// cap by ~96 B (cluster size + align slack). Post-saga raw 928 B →
// padded 960 B (15 cache-lines exact).
// `F-§172.11.4-incoming-cpu-bind-runtime-recheck` — ceiling raise
// 960 → 1024 B (CL11 cluster, 2 NEW AtomicU64 = 16 B + Cl11Boundary
// force-alignment trailing padding). Pre-saga raw breached prior 960 B
// cap by ~16 B (cluster size + align slack). Post-saga raw 976 B →
// padded 1024 B (16 cache-lines exact).
// `F-§172.12.3.1-foundation` — ceiling raise 1024 → 1152 B (CL12 cluster,
// 4 × AtomicU32 + 2 × [AtomicU32; MAX_POOL_TIERS] = 16 + 64 = 80 B raw + Cl12Boundary
// force-alignment trailing padding). Pre-saga raw breached prior 1024 B
// cap by ~80 B. Post-saga raw 1104 B → padded 1152 B (18 cache-lines exact).
// `F-§172.8.13-gso` — ceiling raise 1152 → 1216 B (CL13 GSO cluster, 4 × u64
// = 32 B raw + Cl13Boundary force-alignment ; E review E1 added the 4th).
// Post-saga raw 1184 B → padded 1216 B (19 cache-lines exact).
// `F-§172.8.13-gro` — ceiling raise 1216 → 1280 B (CL14 GRO cluster, 4 × u64
// = 32 B raw + Cl14Boundary force-alignment). Post-saga raw 1248 B → padded
// 1280 B (20 cache-lines exact).
// `§172.12.5` — ceiling raise 1280 → 1344 B. 10 TCP ZCRX data-path cold-tail
// counters (9 × u64 + 1 × u32 = 76 B raw) inserted at the end of the cold
// tail (before `Cl8Boundary`), consistent with the existing cold-tail
// `tcp_zcrx_overflow_chunks_*` / `tier_view_*` scrape counters (NOT a hot
// TX/RX cluster like GSO/GRO, so no dedicated boundary). The pre-saga
// trailing padding (1248 raw → 1280 padded = 32 B slack) absorbs part of
// the 76 B ; after `Cl8Boundary` re-alignment the net is +1 cache-line.
// Post-saga padded 1344 B (21 cache-lines exact).
// `§172.12.6` Path A — ceiling raise 1344 → 1408 B (CL15 external-send
// cluster, 8 × u64 = 64 B raw + Cl15Boundary force-alignment). The 8 × u64
// fills the cache-line exactly. Post-saga padded 1408 B (22 cache-lines
// exact).
const _: () = assert!(std::mem::size_of::<IoStats>() <= 1408);
const _: () = assert!(std::mem::align_of::<IoStats>() == 64);

/// Increment an `AtomicU{64,32,8}` field by 1 (default) or `$n`, with
/// `Ordering::Relaxed`. Single-writer shard context — no CAS, just
/// `load + saturating_add + store`.
///
/// **Codegen**: zero-alloc — separate load + saturating_add + store
/// (3 instructions on x86_64: `mov`/`add`/`mov`, non-locked; 5
/// instructions on aarch64: `ldr`/`adds`/`csinv`/`str`/`ret`). No bus
/// lock (vs `fetch_add(_, Relaxed)` which emits `LOCK XADD` on x86_64
/// or `__aarch64_ldadd8_relax` on aarch64). Single-writer shard ⇒ no
/// race; `saturating_add` prevents silent overflow (panic-in-Drop free,
/// project guidelines §0.1).
///
/// **Migration**: hot-path call-sites migrate per sub-section; Step 1
/// wires the foundational counters (rx/tx packets+bytes, sq_full_ticks,
/// sq/cq_high_water_mark, sqe_submitted, cqe_collected); the specialised
/// counters (zc_*, zcrx_*, shutdown_*, timer_wheel_*) follow in
/// §172.10/§172.11/§172.12 per sub-section, see forward-flags.
///
/// # Examples
///
/// ```ignore
/// // Counter (increment by 1)
/// zero_io::bump!(self.stats().rx_packets);
/// // Counter (increment by N)
/// zero_io::bump!(self.stats().rx_bytes, n as u64);
/// // Gauge (set absolute) — direct .store(_, Relaxed) instead of bump!
/// self.stats().rx_pool_size.store(v as u32, Ordering::Relaxed);
/// ```
#[macro_export]
macro_rules! bump {
    ($field:expr) => {
        $field.store(
            $field
                .load(::std::sync::atomic::Ordering::Relaxed)
                .saturating_add(1),
            ::std::sync::atomic::Ordering::Relaxed,
        )
    };
    ($field:expr, $n:expr) => {
        $field.store(
            $field
                .load(::std::sync::atomic::Ordering::Relaxed)
                .saturating_add($n),
            ::std::sync::atomic::Ordering::Relaxed,
        )
    };
}

/// Single-writer + multi-reader wrapper for `IoStats`. Per-field
/// `AtomicU{64,32,8}` Relaxed — data-race free per the Rust Abstract
/// Machine. No `UnsafeCell`, no `unsafe impl Sync` — the `AtomicU*` are
/// already `Sync`. `#[derive(Default)]` inherits `IoStats::default()`
/// (all atomics zero).
///
/// `#[repr(C, align(64))]` aligns the cell on a full cache-line to avoid
/// false sharing with sibling fields (§172a.5.3 SOTA cache-layout per
/// hot-path design). §172.10.8.1 — `IoStats` itself is now
/// `#[repr(C, align(64))]`, so the wrapper alignment is double-asserted
/// (no extra padding ; inner align(64) is subsumed by the wrapper's
/// own align(64)). As-built layout: 156 fields = 1408 B under align(64)
/// (22 physical cache-lines exact — see the per-saga ceiling-raise lineage
/// block below the struct for the 256 → 320 → … → 1408 history). Logical
/// cluster boundaries (CL1-CL6 + cold tail, then the `Cl<N>Boundary`-aligned
/// clusters CL7-CL15) are pinned by the layout offset asserts ; the early
/// clusters do not align 1:1 with physical cache-lines (only CL1 does),
/// while CL7-CL15 are each forced to a 64-B boundary. The `offset_of!`
/// asserts are canonical for all offsets.
#[derive(Default)]
#[repr(C, align(64))]
pub struct IoStatsCell {
    inner: IoStats,
}

// §172.9 F7 — IoStatsCell taille bornée. As-built : IoStatsCell == IoStats
// (champ `inner` ; les deux sont align(64), pas de padding ajouté) =
// 1408 B / 22 cache-lines (assert `<= 1408` ci-dessous). La borne ≤ 256 B
// d'origine a été relâchée en lockstep avec la croissance des counters
// §172.10.8.1 → §172.12.x (voir le trail de lineage ci-dessous :
// 256 → 320 → … → 1408 B). Cf. F7 catalog entry "IoStats / IoStatsCell".
// §172.10.3 — IoStatsCell ceiling raise 256 → 320 B (mirror IoStats bump).
// align(64) padding pousse 208 B → 256 B → 5 cache-lines exact.
// §172.10.10.3 — IoStatsCell ceiling raise 320 → 384 B (mirror IoStats
// bump pour cluster CL6 ASBB +56 B). 6 cache-lines exact.
// §172.11.1d.2c — IoStatsCell ceiling raise 384 → 448 B (mirror IoStats
// bump pour kpatch awareness +2 × AtomicU64 cold tail). 7 cache-lines exact.
// §172.11.1d.2c.5 + E M5 fix — IoStatsCell ceiling raise 448 → 512 B
// (mirror IoStats bump pour zcrx_flush_rq_deadline_hits +1 × AtomicU64
// cold tail). 8 cache-lines exact.
// §172.11.1d.6b — IoStatsCell ceiling raise 512 → 576 B (mirror IoStats
// CL7 cluster bump for HABSS observability ; +10 bit-packed fields).
// 9 cache-lines exact.
// §172.10.7 R3-R6 H1+H2 — IoStatsCell ceiling raise 576 → 640 B
// (mirror IoStats CL10 ring_resize cluster bump ; 2 NEW AtomicU32
// fields). 10 cache-lines exact. (Phase 5 R1 fix F2-M2 — comment chain
// previously skipped this step.)
// §172.8.9 Phase 4 — IoStatsCell ceiling raise 640 → 704 B (mirror
// IoStats bump pour `tier_view_active` + `tier_view_fallback` 2 ×
// AtomicU64 cold tail). 11 cache-lines exact. Predates the
// `Cl{N}Boundary` discipline (no marker struct) ; the "CL11 cluster"
// label later reclaimed by saga `F-§172.11.4-incoming-cpu-bind-runtime-recheck`
// for the actual alignment-disciplined cluster #11 with `Cl11Boundary`
// marker. Sister-shape parallel narrative with the IoStats ceiling
// chain comment above (search for "§172.8.9 Phase 4 — ceiling raise").
// §172.10.10.3-pmu-consume — IoStatsCell ceiling raise 704 → 768 B
// (mirror IoStats CL8 cluster, 7 × AtomicU64 + Cl8Boundary). 12
// cache-lines exact.
// §172.11.2-multiplex-scaling — IoStatsCell ceiling raise 768 → 832 B
// (mirror IoStats CL9 cluster, 2 × AtomicU64 + Cl9Boundary). 13
// cache-lines exact.
// §F-§172.10.10.3-pmu-consume-window-level-histogram — IoStatsCell ceiling
// raise 832 → 960 B (mirror IoStats CL10 cluster, 12 × AtomicU64 +
// Cl10Boundary). 15 cache-lines exact.
// `F-§172.11.4-incoming-cpu-bind-runtime-recheck` — IoStatsCell ceiling
// raise 960 → 1024 B (mirror IoStats CL11 cluster, 2 × AtomicU64 +
// Cl11Boundary). 16 cache-lines exact.
// `F-§172.12.3.1-foundation` — IoStatsCell ceiling raise 1024 → 1152 B
// (mirror IoStats CL12 cluster, 4 × AtomicU32 + 2 × [AtomicU32; MAX_POOL_TIERS] +
// Cl12Boundary). 18 cache-lines exact.
// `F-§172.8.13-gso` — IoStatsCell ceiling raise 1152 → 1216 B (mirror IoStats
// CL13 GSO cluster, 4 × u64 + Cl13Boundary). 19 cache-lines exact.
// `F-§172.8.13-gro` — IoStatsCell ceiling raise 1216 → 1280 B (mirror IoStats
// CL14 GRO cluster, 4 × u64 + Cl14Boundary). 20 cache-lines exact.
// `§172.12.5` — IoStatsCell ceiling raise 1280 → 1344 B (mirror IoStats 10
// TCP ZCRX data-path cold-tail counters, 9 × u64 + 1 × u32 ; net +1 cache-line
// after Cl8Boundary re-alignment absorbs into prior padding). 21 cache-lines exact.
// `§172.12.6` Path A — IoStatsCell ceiling raise 1344 → 1408 B (mirror IoStats
// CL15 external-send cluster, 8 × u64 + Cl15Boundary). 22 cache-lines exact.
const _: () = assert!(std::mem::size_of::<IoStatsCell>() <= 1408);
const _: () = assert!(std::mem::align_of::<IoStatsCell>() == 64);

// §172.9 — IoStatsCell est `Sync` par construction (tous fields `AtomicU*`
// sont `Sync`). Pas d'`unsafe impl Sync` ; le compilateur dérive automatiquement.
//
// Compile-time gates Send/Sync (C21) — preferred over runtime tests
// (project guidelines §0.3 + F3 reference precedent `arrival_stats.rs:95-96`).
// Toute régression `unsafe impl !Sync` ou suppression d'un atomic field
// casse le build immédiatement, pas uniquement en `cargo test`.
// (E-fix M8) — `assert_impl_all!(IoStatsSnapshot: ...)` placé après la
// declaration `IoStatsSnapshot` ci-dessous (le forward-reference
// fonctionnait mais nuisait à la lisibilité ; F3 reference style place
// l'assert immédiatement après le struct).
assert_impl_all!(IoStats: Send, Sync);
assert_impl_all!(IoStatsCell: Send, Sync);

impl IoStatsCell {
    /// Const-fn constructor — usable from a `static` or `const` slot.
    pub const fn new(stats: IoStats) -> Self {
        Self { inner: stats }
    }

    /// Writer/reader access: the `AtomicU*` fields are reached through
    /// `&self`. The shard thread calls `cell.fields().rx_packets.store(...)`;
    /// monitoring threads call `cell.fields().rx_packets.load(...)`.
    /// Zero unsafe, zero branching. Canonical path for production wiring
    /// (writer-side, grep-friendly); cross-thread semantics are carried
    /// by the per-field `AtomicU*`, not by this method (cf. module doc
    /// "Canonical style").
    #[inline]
    #[must_use]
    pub fn fields(&self) -> &IoStats {
        &self.inner
    }

    /// Reader-side: snapshot by value, populated by per-field
    /// `load(Relaxed)`. Cross-field consistency best-effort (monitoring
    /// scrape 1-10 s tolerates). The snapshot is POD (native u64/u32) —
    /// no `Atomic*` inside, just a frozen photo.
    ///
    /// §172.9 — manual per-field `load_relaxed` implementation.
    /// **Forward-flag**: §172.10.8.1 will introduce a `derive_snapshot!`
    /// macro that replaces this manual boilerplate with a proc-macro
    /// derive (156 fields as-built). Cf. plan §172.9 comment about a
    /// `derive_snapshot!` macro in §172.10.8.1 sparing ~156 manual lines
    /// (156 fields) inside the `IoStatsCell::read()` snippet.
    #[inline]
    #[must_use = "IoStatsSnapshot is a passive read; discarding wastes per-field load work"]
    pub fn read(&self) -> IoStatsSnapshot {
        IoStatsSnapshot::load_relaxed(&self.inner)
    }
}

/// `Deref` returns `&IoStats`. Ergonomic call-sites
/// `cell.rx_packets.store(v, Relaxed)` without the `.fields().rx_packets`
/// round-trip. Zero runtime cost (Deref::deref inline). All atomic ops
/// take `&self`, so `&IoStats` suffices for read AND write.
///
/// Ergonomic path for tests/benchmarks (cf. module doc "Canonical
/// style"). Production wiring prefers explicit `.fields()` to keep
/// writer-side stores grep-friendly during audits.
impl std::ops::Deref for IoStatsCell {
    type Target = IoStats;
    #[inline]
    fn deref(&self) -> &IoStats {
        &self.inner
    }
}

/// POD snapshot of `IoStats` at instant t — populated by
/// `IoStatsCell::read()`, which does a per-field `.load(Relaxed)`.
///
/// **No `Atomic*` inside**: it's a plain u64/u32 photo intended for
/// monitoring HTTP `/metrics` (Prometheus exposition format or similar).
/// `Clone + Copy + Debug` to ease consumers (snapshot by value, no
/// reference to the live cell).
///
/// **Cross-field consistency**: best-effort (monitoring scrape 1-10 s
/// tolerates). If a consumer requires cross-field consistency, switch
/// to `Ordering::AcqRel` or a Seqlock wrapper — `Relaxed` is the right
/// default here.
///
/// **Forward-flag**: `serde::Serialize` + `Hash` deferred to the
/// monitoring consumer (HTTP `/metrics`) — pickup §172.13 or §172.10
/// BAIFC. The derive is trivial (POD u64/u32); we ship only the minimum
/// here (`Default + Debug + Clone + Copy + PartialEq + Eq`) needed for
/// the read contract and tests.
#[derive(Default, Debug, Clone, Copy, PartialEq, Eq)]
#[repr(C)]
pub struct IoStatsSnapshot {
    // §172.10.8.1 — Field order MUST mirror `IoStats` exactly (per cache-line
    // groupings). Any divergence breaks the visual sanity audit (grep both
    // structs side-by-side) and silently invalidates `load_relaxed` ordering.

    // ── Cache line 1 — hot throughput ───────────────────────────────────
    pub rx_packets: u64,
    pub tx_packets: u64,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub sqe_submitted: u64,
    pub cqe_collected: u64,
    pub zc_offloaded: u64,
    pub zc_copied: u64,

    // ── Cache line 2 — pressure + errors ────────────────────────────────
    pub rx_pool_exhausted: u64,
    pub tx_pool_exhausted: u64,
    pub ring_full_stalls: u64,
    pub cqe_overflows: u64,
    pub sends_cqe_skipped: u64,
    pub zc_slots_stuck_pending: u32,
    pub zc_oldest_pending_age_ticks: u32,

    // ── Cache line 3 — back-pressure observability ──────────────────────
    pub sq_high_water_mark: u32,
    pub cq_high_water_mark: u32,
    pub sq_full_ticks: u32,
    pub cq_overflow_events: u32,
    pub ring_resizes: u32,
    pub ring_resize_failures: u32,

    // ── Cache line 4+ — HW timestamps + errqueue ────────────────────────
    pub hw_timestamps_rx: u64,
    pub hw_timestamps_tx: u64,
    pub hw_timestamp_unavailable: u64,
    pub errqueue_icmp_errors: u64,
    pub errqueue_pmtu_events: u64,
    pub errqueue_pmtu_invalid: u64,
    pub errqueue_rate_dropped: u64,
    pub errqueue_tx_timestamps: u64,
    pub errqueue_unknown: u64,
    pub cmsg_truncated: u64,
    pub errqueue_drain_overflow: u64,
    pub tx_ts_late_arrival: u32,
    pub errqueue_rearm_failures: u32,
    pub shutdown_timeout_hit: u32,

    // ── Cache line 5 — BAIFC + misc cold-tick ───────────────────────────
    pub thp_collapses_attempted: u32,
    pub thp_collapses_succeeded: u32,
    pub timer_wheel_fast_forward: u32,
    pub zcrx_refill_full: u32,
    pub recv_zc_orphan: u32,

    // ── Cluster CL6 — §172.10.10.3 ASBB spin/park observability ─────────
    pub spin_attempts: u64,
    pub spin_productive: u64,
    pub spin_bogus: u64,
    pub spin_productive_ns_total: u64,
    pub spin_bogus_ns_total: u64,
    pub park_count: u64,
    pub spin_current_budget_ns: u32,
    pub park_overhead_ns_ewma: u32,

    // ── Cold tail — silent-failure / underflow / OOB / shutdown / ECN ───
    pub hw_timestamp_silent_failure: u64,
    pub timestamp_missing: u64,
    pub apply_toggle_einval_exceeded: u64,
    pub cqe_skipped: u64,
    // §172.11.1d.2c B+C C1 fix — kpatch awareness counters mirrored from
    // IoStats (were missed in 2c chunk shipping, surfaced by 2c.5 B+C ).
    // Without these, transport-agnostic design "counter-only observability"
    // story is broken : monitoring side-channel can't read kpatch drift.
    pub kpatch_caps_diff: u64,
    pub kpatch_features_lost: u64,
    pub kpatch_probe_errors: u64,
    // §172.11.1d.2c.5 B+C C1 fix — ZCRX Drop step counters + Stage 4.5 Auto
    // fallback. Mirrors IoStats cold-tail u64 group (4 × u64).
    pub zcrx_flush_rq_failures: u64,
    pub zcrx_flush_rq_deadline_hits: u64,
    pub zcrx_unregister_failures: u64,
    pub zcrx_munmap_failures: u64,
    pub zcrx_setup_auto_fallback: u64,
    /// §172.11.1d.3 — Mirror of `IoStats.shutdown_requested_at_ns`
    /// (Q3 SOTA monotonic shutdown timestamp).
    pub shutdown_requested_at_ns: u64,
    /// §172.10.9.6 — Mirror of `IoStats.enter_ext_arg_reg_static_hits`
    /// (EXT_ARG_REG static-path enter count, kernel 6.13+).
    pub enter_ext_arg_reg_static_hits: u64,
    /// §172.10.9.6 — Mirror of `IoStats.enter_ext_arg_reg_dynamic_hits`
    /// (`submit_with_args_extra` dynamic-path enter count).
    pub enter_ext_arg_reg_dynamic_hits: u64,
    /// §172.8.9b-inline-release — Mirror of `IoStats.sends_inline_released_errors`
    /// (error CQEs observed for inline-released SQEs).
    pub sends_inline_released_errors: u64,
    /// §172.12.4 — Mirror of `IoStats.kpatch_features_gained` (info-only
    /// count of kernel features that APPEARED post-re-probe).
    pub kpatch_features_gained: u64,
    pub shard_stack_huge_pages: u32,
    pub hw_ts_rx_path_downgrade: u32,
    pub zc_lease_guard_drops: u32,
    pub shutdown_unregister_failures: u32,
    pub ecn_ect0_rx: u32,
    pub ecn_ect1_rx: u32,
    pub ecn_ce_marks_rx: u32,
    pub incoming_cpu_bind_active: u32,
    // §172.11.1d.2c.5 B+C C1 fix — Tier 2 overflow chunk gauge + high-water
    // mirror (2 × u32). Required for `OverflowChunkPool::acquire` /
    // `release` pressure observability via monitoring side-channel.
    pub tcp_zcrx_overflow_chunks_in_use: u32,
    pub tcp_zcrx_overflow_chunks_high_water: u32,
    /// §172.11.1d.4 — Mirror of `IoStats.numa_bind_failures` — see decl
    /// rustdoc on the AtomicU32 source field.
    pub numa_bind_failures: u32,
    /// §172.12.2f — Mirror of `IoStats.numa_bind_attempted`.
    pub numa_bind_attempted: u32,
    /// §172.12.2f — Mirror of `IoStats.numa_bind_failed`.
    pub numa_bind_failed: u32,
    /// §172.10.7 Phase F — Mirror of `IoStats.ring_resize_buffer_loss`.
    pub ring_resize_buffer_loss: u32,
    /// §172.10.7 Phase F — Mirror of `IoStats.ring_resize_file_loss`.
    pub ring_resize_file_loss: u32,
    /// §172.10.7 Phase F — Mirror of `IoStats.ring_resize_napi_loss`.
    pub ring_resize_napi_loss: u32,
    /// §172.10.7 Phase F — Mirror of `IoStats.ring_resize_pbuf_ring_loss`.
    pub ring_resize_pbuf_ring_loss: u32,
    /// §172.10.7 Phase F — Mirror of `IoStats.ring_resize_sq_rewind_loss`.
    pub ring_resize_sq_rewind_loss: u32,
    /// §172.10.7 Phase F — Mirror of `IoStats.ring_resize_retries`.
    pub ring_resize_retries: u32,
    /// §172.10.7 Phase F — Mirror of `IoStats.ring_degraded_events`.
    pub ring_degraded_events: u32,
    /// §172.10.7 Phase F R3-R6 H1 — Mirror of `ring_resize_ring_fd_loss`.
    pub ring_resize_ring_fd_loss: u32,
    /// §172.10.7 Phase F R3-R6 H2 — Mirror of `ring_resize_ext_arg_reg_loss`.
    pub ring_resize_ext_arg_reg_loss: u32,

    // ── Cache line 7 mirror (12 fields : 10 NEW at R0 batch E batch 2 finding 17 + 2 cumulative followup) ──
    // §172.11.1d.6b — CL7 cluster mirror : non-atomic snapshot of the
    // hot-path AtomicU* fields ; the snapshot is layout-insensitive (no
    // alignment marker — see `Cl7Boundary` rustdoc "Why no Cl7Boundary
    // mirror in IoStatsSnapshot" section in IoStats decl above).
    /// §172.11.1d.6b — Mirror of `IoStats.rx_saturations` (HABSS hot bumps).
    pub rx_saturations: u64,
    /// §172.11.1d.6b — Mirror of `IoStats.tx_saturations`.
    pub tx_saturations: u64,
    /// §172.11.1d.6b — Mirror of `IoStats.rx_batch_current_target`.
    pub rx_batch_current_target: u16,
    /// §172.11.1d.6b — Mirror of `IoStats.tx_batch_current_target`.
    pub tx_batch_current_target: u16,
    /// §172.11.1d.6b — Mirror of `IoStats.rx_last_anchor`.
    pub rx_last_anchor: u16,
    /// §172.11.1d.6b — Mirror of `IoStats.tx_last_anchor`.
    pub tx_last_anchor: u16,
    /// §172.11.1d.6b — Mirror of `IoStats.rx_batch_ramp_count`.
    pub rx_batch_ramp_count: u32,
    /// §172.11.1d.6b — Mirror of `IoStats.tx_batch_ramp_count`.
    pub tx_batch_ramp_count: u32,
    /// §172.11.1d.6b — Mirror of `IoStats.shard_state_flags` (4 bits packed).
    pub shard_state_flags: u8,
    /// §172.11.1d.6b — Mirror of `IoStats.saturated_duration_ms_pair` (low/high u16).
    pub saturated_duration_ms_pair: u32,
    /// §172.11.1d.6b-followup — Mirror of `IoStats.rx_cumulative_saturated_ms`.
    pub rx_cumulative_saturated_ms: u32,
    /// §172.11.1d.6b-followup — Mirror of `IoStats.tx_cumulative_saturated_ms`.
    pub tx_cumulative_saturated_ms: u32,

    /// §172.12.1 D.3 — Mirror of `IoStats.cid_steering_attached`.
    pub cid_steering_attached: u64,
    /// §172.12.1 D.3 — Mirror of `IoStats.cid_steering_attach_failed`.
    pub cid_steering_attach_failed: u64,
    /// §172.8.9 Phase 4 — Mirror of `IoStats.tier_view_active`.
    pub tier_view_active: u64,
    /// §172.8.9 Phase 4 — Mirror of `IoStats.tier_view_fallback`.
    pub tier_view_fallback: u64,
    /// §172.12.5 — Mirror of `IoStats.tcp_zcrx_bytes_recv`.
    pub tcp_zcrx_bytes_recv: u64,
    /// §172.12.5 — Mirror of `IoStats.tcp_zcrx_connections_active` (gauge).
    pub tcp_zcrx_connections_active: u32,
    /// §172.12.5 — Mirror of `IoStats.tcp_zcrx_stalled_connections`.
    pub tcp_zcrx_stalled_connections: u64,
    /// §172.12.5 — Mirror of `IoStats.tcp_zcrx_window_updates`.
    pub tcp_zcrx_window_updates: u64,
    /// §172.12.5 — Mirror of `IoStats.tcp_zcrx_backpressure_events`.
    pub tcp_zcrx_backpressure_events: u64,
    /// §172.12.5 — Mirror of `IoStats.tcp_zcrx_recv_errors`.
    pub tcp_zcrx_recv_errors: u64,
    /// §172.12.5 — Mirror of `IoStats.tcp_zerocopy_fallback_bytes`.
    pub tcp_zerocopy_fallback_bytes: u64,
    /// §172.12.5 — Mirror of `IoStats.tcp_zerocopy_fallback_syscalls`.
    pub tcp_zerocopy_fallback_syscalls: u64,
    /// §172.12.5 — Mirror of `IoStats.zcrx_munmap_ok`.
    pub zcrx_munmap_ok: u64,
    /// §172.12.5 — Mirror of `IoStats.zcrx_munmap_leak`.
    pub zcrx_munmap_leak: u64,

    // ── §172.10.10.3-pmu-consume CL8 cluster mirror (7 NEW u64 fields) ───
    /// §172.10.10.3-pmu-consume — Mirror of `IoStats.pmu_cycles_in_spin`.
    pub pmu_cycles_in_spin: u64,
    /// §172.10.10.3-pmu-consume — Mirror of `IoStats.pmu_instructions_in_spin`.
    pub pmu_instructions_in_spin: u64,
    /// §172.10.10.3-pmu-consume — Mirror of `IoStats.pmu_llc_misses_in_spin`.
    pub pmu_llc_misses_in_spin: u64,
    /// §172.10.10.3-pmu-consume — Mirror of `IoStats.pmu_l1d_misses_in_spin`.
    pub pmu_l1d_misses_in_spin: u64,
    /// §172.10.10.3-pmu-consume — Mirror of `IoStats.pmu_branch_misses_in_spin`.
    pub pmu_branch_misses_in_spin: u64,
    /// §172.10.10.3-pmu-consume — Mirror of `IoStats.pmu_context_switches_in_spin`.
    pub pmu_context_switches_in_spin: u64,
    /// §172.10.10.3-pmu-consume — Mirror of `IoStats.pmu_spin_attempts`.
    pub pmu_spin_attempts: u64,
    /// §172.11.2-multiplex-scaling — Mirror of
    /// `IoStats.pmu_time_enabled_ns_in_spin`. Wall-clock ns the PMU group
    /// was enabled during spin windows (group-level kernel scheduling
    /// timestamp delta sum).
    pub pmu_time_enabled_ns_in_spin: u64,
    /// §172.11.2-multiplex-scaling — Mirror of
    /// `IoStats.pmu_time_running_ns_in_spin`. Scheduled ns — less than
    /// `time_enabled` indicates kernel multiplex demote.
    pub pmu_time_running_ns_in_spin: u64,
    /// §F-§172.10.10.3-pmu-consume-window-level-histogram — Mirror of
    /// `IoStats.pmu_cycles_hist_b0` (LE 128 bucket).
    pub pmu_cycles_hist_b0: u64,
    /// §F-§172.10.10.3-pmu-consume-window-level-histogram — Mirror of
    /// `IoStats.pmu_cycles_hist_b1` (LE 256 bucket).
    pub pmu_cycles_hist_b1: u64,
    /// §F-§172.10.10.3-pmu-consume-window-level-histogram — Mirror of
    /// `IoStats.pmu_cycles_hist_b2` (LE 512 bucket).
    pub pmu_cycles_hist_b2: u64,
    /// §F-§172.10.10.3-pmu-consume-window-level-histogram — Mirror of
    /// `IoStats.pmu_cycles_hist_b3` (LE 1024 bucket).
    pub pmu_cycles_hist_b3: u64,
    /// §F-§172.10.10.3-pmu-consume-window-level-histogram — Mirror of
    /// `IoStats.pmu_cycles_hist_b4` (LE 2048 bucket).
    pub pmu_cycles_hist_b4: u64,
    /// §F-§172.10.10.3-pmu-consume-window-level-histogram — Mirror of
    /// `IoStats.pmu_cycles_hist_b5` (LE 4096 bucket).
    pub pmu_cycles_hist_b5: u64,
    /// §F-§172.10.10.3-pmu-consume-window-level-histogram — Mirror of
    /// `IoStats.pmu_cycles_hist_b6` (LE 8192 bucket).
    pub pmu_cycles_hist_b6: u64,
    /// §F-§172.10.10.3-pmu-consume-window-level-histogram — Mirror of
    /// `IoStats.pmu_cycles_hist_b7` (LE 16384 bucket).
    pub pmu_cycles_hist_b7: u64,
    /// §F-§172.10.10.3-pmu-consume-window-level-histogram — Mirror of
    /// `IoStats.pmu_cycles_hist_b8` (LE 32768 bucket).
    pub pmu_cycles_hist_b8: u64,
    /// §F-§172.10.10.3-pmu-consume-window-level-histogram — Mirror of
    /// `IoStats.pmu_cycles_hist_b9` (LE 65536 bucket).
    pub pmu_cycles_hist_b9: u64,
    /// §F-§172.10.10.3-pmu-consume-window-level-histogram — Mirror of
    /// `IoStats.pmu_cycles_hist_b10` (LE 131072 bucket).
    pub pmu_cycles_hist_b10: u64,
    /// §F-§172.10.10.3-pmu-consume-window-level-histogram — Mirror of
    /// `IoStats.pmu_cycles_hist_b11` (LE +Inf overflow bucket).
    pub pmu_cycles_hist_b11: u64,
    /// `F-§172.11.4-incoming-cpu-bind-runtime-recheck` — Mirror of
    /// `IoStats.incoming_cpu_bind_rebind_attempts` (CL11 cluster).
    pub incoming_cpu_bind_rebind_attempts: u64,
    /// `F-§172.11.4-incoming-cpu-bind-runtime-recheck` — Mirror of
    /// `IoStats.incoming_cpu_bind_rebind_successes` (CL11 cluster).
    pub incoming_cpu_bind_rebind_successes: u64,

    // ── `F-§172.12.3.1-foundation` CL12 cluster mirror (4 scalar u32 + 2
    // [u32; MAX_POOL_TIERS] arrays) ── R3-D3 cure : symbolic constant.
    /// `F-§172.12.3-pool-adaptive-sizing` — Mirror of `IoStats.pool_grow_events`.
    pub pool_grow_events: u32,
    /// `F-§172.12.3-pool-adaptive-sizing` — Mirror of `IoStats.pool_shrink_events`.
    pub pool_shrink_events: u32,
    /// `F-§172.12.3-pool-adaptive-sizing` — Mirror of
    /// `IoStats.pool_pressure_triggered_shrinks`.
    pub pool_pressure_triggered_shrinks: u32,
    /// `F-§172.12.3-pool-adaptive-sizing` — Mirror of
    /// `IoStats.pool_shrink_wouldblock_retries`.
    pub pool_shrink_wouldblock_retries: u32,
    /// `F-§172.12.3-pool-adaptive-sizing` — Mirror of
    /// `IoStats.pool_tier_current_slots` (per-tier runtime soft cap
    /// gauge). Array size = `MAX_POOL_TIERS` (sister-shape with source).
    /// Element-wise Relaxed load.
    pub pool_tier_current_slots: [u32; crate::base::pool::MAX_POOL_TIERS],
    /// `F-§172.12.3-pool-adaptive-sizing` — Mirror of
    /// `IoStats.pool_tier_high_water_mark` (per-tier peak utilization
    /// gauge). Array size = `MAX_POOL_TIERS` (sister-shape with source).
    /// Element-wise Relaxed load.
    pub pool_tier_high_water_mark: [u32; crate::base::pool::MAX_POOL_TIERS],

    // ── `F-§172.8.13-gso` CL13 cluster mirror (4 scalar u64) ──
    /// `F-§172.8.13-gso` — Mirror of `IoStats.gso_bursts_sent`.
    pub gso_bursts_sent: u64,
    /// `F-§172.8.13-gso` — Mirror of `IoStats.gso_segments_sent`.
    pub gso_segments_sent: u64,
    /// `F-§172.8.13-gso` — Mirror of `IoStats.gso_bursts_single_pkt`.
    pub gso_bursts_single_pkt: u64,
    /// `F-§172.8.13-gso` — Mirror of `IoStats.gso_coalesce_fallback`.
    pub gso_coalesce_fallback: u64,

    // ── `F-§172.8.13-gro` CL14 cluster mirror (4 scalar u64) ──
    /// `F-§172.8.13-gro` — Mirror of `IoStats.gro_datagrams_coalesced`.
    pub gro_datagrams_coalesced: u64,
    /// `F-§172.8.13-gro` — Mirror of `IoStats.gro_segments_received`.
    pub gro_segments_received: u64,
    /// `F-§172.8.13-gro` — Mirror of `IoStats.gro_single_segment`.
    pub gro_single_segment: u64,
    /// `F-§172.8.13-gro` — Mirror of `IoStats.gro_short_final_segment`.
    pub gro_short_final_segment: u64,

    // ── §172.12.6 Path A CL15 cluster mirror (8 scalar u64) ──
    /// §172.12.6 — Mirror of `IoStats.external_zc_sends`.
    pub external_zc_sends: u64,
    /// §172.12.6 — Mirror of `IoStats.external_zc_pages_pinned`.
    pub external_zc_pages_pinned: u64,
    /// §172.12.6 — Mirror of `IoStats.external_zc_pages_released`.
    pub external_zc_pages_released: u64,
    /// §172.12.6 — Mirror of `IoStats.external_zc_fallback_nozc`.
    pub external_zc_fallback_nozc: u64,
    /// §172.12.6 Path C — Mirror of `IoStats.external_register_count`.
    pub external_register_count: u64,
    /// §172.12.6 Path C — Mirror of `IoStats.external_register_high_water_mark`.
    pub external_register_high_water_mark: u64,
    /// §172.12.6 — Mirror of `IoStats.external_send_slot_exhausted`.
    pub external_send_slot_exhausted: u64,
    /// §172.12.6 — Mirror of `IoStats.zc_token_drop_pending` (H2 fix-batch :
    /// stuck-in-flight sends across ≥ 1 cold-tick interval, NOT dropped tokens).
    pub zc_token_drop_pending: u64,
}

// (E-fix M8) — Compile-time gate Send/Sync/Copy pour `IoStatsSnapshot` placé
// immédiatement après la struct decl (F3 reference style). Zero behavior
// change vs. forward-reference au-dessus de la decl ; lisibilité +
// regression-resistance dans le sens où un dev qui touche la struct voit
// l'assert juste sous son nez.
assert_impl_all!(IoStatsSnapshot: Send, Sync, Copy);

impl IoStatsSnapshot {
    /// SOTA: per-field `.load(Relaxed)` — same `MOV` / `LDR` instructions
    /// as plain reads on x86_64 / aarch64. Branch-free; one straight-line
    /// sequence. **Forward-flag** §172.10.8.1 `derive_snapshot!` macro
    /// will generate this body from `IoStats` decl directly.
    ///
    /// SAFETY: F-§172.8.6 audit `io/stats.rs` row 9 — per-field `Relaxed`
    /// load on `AtomicU*`. No cross-field consistency required (best-effort
    /// monitoring scrape semantics). Single-writer shard (writer-side via
    /// `bump!` macro `Relaxed` store) + multi-reader monitoring threads
    /// (this function) — data-race free per Rust Abstract Machine.
    #[inline]
    #[must_use]
    pub fn load_relaxed(s: &IoStats) -> Self {
        Self {
            // Cache line 1
            rx_packets: s.rx_packets.load(Ordering::Relaxed),
            tx_packets: s.tx_packets.load(Ordering::Relaxed),
            rx_bytes: s.rx_bytes.load(Ordering::Relaxed),
            tx_bytes: s.tx_bytes.load(Ordering::Relaxed),
            sqe_submitted: s.sqe_submitted.load(Ordering::Relaxed),
            cqe_collected: s.cqe_collected.load(Ordering::Relaxed),
            zc_offloaded: s.zc_offloaded.load(Ordering::Relaxed),
            zc_copied: s.zc_copied.load(Ordering::Relaxed),
            // Cache line 2
            rx_pool_exhausted: s.rx_pool_exhausted.load(Ordering::Relaxed),
            tx_pool_exhausted: s.tx_pool_exhausted.load(Ordering::Relaxed),
            ring_full_stalls: s.ring_full_stalls.load(Ordering::Relaxed),
            cqe_overflows: s.cqe_overflows.load(Ordering::Relaxed),
            sends_cqe_skipped: s.sends_cqe_skipped.load(Ordering::Relaxed),
            zc_slots_stuck_pending: s.zc_slots_stuck_pending.load(Ordering::Relaxed),
            zc_oldest_pending_age_ticks: s.zc_oldest_pending_age_ticks.load(Ordering::Relaxed),
            // Cache line 3
            sq_high_water_mark: s.sq_high_water_mark.load(Ordering::Relaxed),
            cq_high_water_mark: s.cq_high_water_mark.load(Ordering::Relaxed),
            sq_full_ticks: s.sq_full_ticks.load(Ordering::Relaxed),
            cq_overflow_events: s.cq_overflow_events.load(Ordering::Relaxed),
            ring_resizes: s.ring_resizes.load(Ordering::Relaxed),
            ring_resize_failures: s.ring_resize_failures.load(Ordering::Relaxed),
            // Cache line 4+
            hw_timestamps_rx: s.hw_timestamps_rx.load(Ordering::Relaxed),
            hw_timestamps_tx: s.hw_timestamps_tx.load(Ordering::Relaxed),
            hw_timestamp_unavailable: s.hw_timestamp_unavailable.load(Ordering::Relaxed),
            errqueue_icmp_errors: s.errqueue_icmp_errors.load(Ordering::Relaxed),
            errqueue_pmtu_events: s.errqueue_pmtu_events.load(Ordering::Relaxed),
            errqueue_pmtu_invalid: s.errqueue_pmtu_invalid.load(Ordering::Relaxed),
            errqueue_rate_dropped: s.errqueue_rate_dropped.load(Ordering::Relaxed),
            errqueue_tx_timestamps: s.errqueue_tx_timestamps.load(Ordering::Relaxed),
            errqueue_unknown: s.errqueue_unknown.load(Ordering::Relaxed),
            cmsg_truncated: s.cmsg_truncated.load(Ordering::Relaxed),
            errqueue_drain_overflow: s.errqueue_drain_overflow.load(Ordering::Relaxed),
            tx_ts_late_arrival: s.tx_ts_late_arrival.load(Ordering::Relaxed),
            errqueue_rearm_failures: s.errqueue_rearm_failures.load(Ordering::Relaxed),
            shutdown_timeout_hit: s.shutdown_timeout_hit.load(Ordering::Relaxed),
            // Cache line 5
            thp_collapses_attempted: s.thp_collapses_attempted.load(Ordering::Relaxed),
            thp_collapses_succeeded: s.thp_collapses_succeeded.load(Ordering::Relaxed),
            timer_wheel_fast_forward: s.timer_wheel_fast_forward.load(Ordering::Relaxed),
            zcrx_refill_full: s.zcrx_refill_full.load(Ordering::Relaxed),
            recv_zc_orphan: s.recv_zc_orphan.load(Ordering::Relaxed),
            // Cluster CL6 — §172.10.10.3 ASBB spin/park observability
            spin_attempts: s.spin_attempts.load(Ordering::Relaxed),
            spin_productive: s.spin_productive.load(Ordering::Relaxed),
            spin_bogus: s.spin_bogus.load(Ordering::Relaxed),
            spin_productive_ns_total: s.spin_productive_ns_total.load(Ordering::Relaxed),
            spin_bogus_ns_total: s.spin_bogus_ns_total.load(Ordering::Relaxed),
            park_count: s.park_count.load(Ordering::Relaxed),
            spin_current_budget_ns: s.spin_current_budget_ns.load(Ordering::Relaxed),
            park_overhead_ns_ewma: s.park_overhead_ns_ewma.load(Ordering::Relaxed),
            // Cold tail
            hw_timestamp_silent_failure: s.hw_timestamp_silent_failure.load(Ordering::Relaxed),
            timestamp_missing: s.timestamp_missing.load(Ordering::Relaxed),
            apply_toggle_einval_exceeded: s.apply_toggle_einval_exceeded.load(Ordering::Relaxed),
            cqe_skipped: s.cqe_skipped.load(Ordering::Relaxed),
            // §172.11.1d.2c B+C C1 fix — kpatch counters surfaced to monitoring
            // (carry-forward from 2c, missed at original 2c shipping).
            kpatch_caps_diff: s.kpatch_caps_diff.load(Ordering::Relaxed),
            kpatch_features_lost: s.kpatch_features_lost.load(Ordering::Relaxed),
            kpatch_probe_errors: s.kpatch_probe_errors.load(Ordering::Relaxed),
            // §172.11.1d.2c.5 B+C C1 fix — ZCRX Drop step + Auto fallback
            // counters surfaced.
            zcrx_flush_rq_failures: s.zcrx_flush_rq_failures.load(Ordering::Relaxed),
            zcrx_flush_rq_deadline_hits: s.zcrx_flush_rq_deadline_hits.load(Ordering::Relaxed),
            zcrx_unregister_failures: s.zcrx_unregister_failures.load(Ordering::Relaxed),
            zcrx_munmap_failures: s.zcrx_munmap_failures.load(Ordering::Relaxed),
            zcrx_setup_auto_fallback: s.zcrx_setup_auto_fallback.load(Ordering::Relaxed),
            // §172.11.1d.3 — Q3 SOTA shutdown timestamp mirror.
            shutdown_requested_at_ns: s.shutdown_requested_at_ns.load(Ordering::Relaxed),
            // §172.10.9.6 — EXT_ARG_REG path-split telemetry mirror (static
            // / dynamic dispatch counters in `submit_and_wait_abs`).
            enter_ext_arg_reg_static_hits: s.enter_ext_arg_reg_static_hits.load(Ordering::Relaxed),
            enter_ext_arg_reg_dynamic_hits: s
                .enter_ext_arg_reg_dynamic_hits
                .load(Ordering::Relaxed),
            // §172.8.9b-inline-release — cold-tail u64 (sister-shape with
            // EXT_ARG_REG counters above).
            sends_inline_released_errors: s.sends_inline_released_errors.load(Ordering::Relaxed),
            kpatch_features_gained: s.kpatch_features_gained.load(Ordering::Relaxed),
            shard_stack_huge_pages: s.shard_stack_huge_pages.load(Ordering::Relaxed),
            hw_ts_rx_path_downgrade: s.hw_ts_rx_path_downgrade.load(Ordering::Relaxed),
            zc_lease_guard_drops: s.zc_lease_guard_drops.load(Ordering::Relaxed),
            shutdown_unregister_failures: s.shutdown_unregister_failures.load(Ordering::Relaxed),
            ecn_ect0_rx: s.ecn_ect0_rx.load(Ordering::Relaxed),
            ecn_ect1_rx: s.ecn_ect1_rx.load(Ordering::Relaxed),
            ecn_ce_marks_rx: s.ecn_ce_marks_rx.load(Ordering::Relaxed),
            incoming_cpu_bind_active: s.incoming_cpu_bind_active.load(Ordering::Relaxed),
            // §172.11.1d.2c.5 B+C C1 fix — Tier 2 overflow chunk gauge mirrors.
            tcp_zcrx_overflow_chunks_in_use: s
                .tcp_zcrx_overflow_chunks_in_use
                .load(Ordering::Relaxed),
            tcp_zcrx_overflow_chunks_high_water: s
                .tcp_zcrx_overflow_chunks_high_water
                .load(Ordering::Relaxed),
            // §172.11.1d.4 — NUMA bind boot failure mirror.
            numa_bind_failures: s.numa_bind_failures.load(Ordering::Relaxed),
            numa_bind_attempted: s.numa_bind_attempted.load(Ordering::Relaxed),
            numa_bind_failed: s.numa_bind_failed.load(Ordering::Relaxed),
            ring_resize_buffer_loss: s.ring_resize_buffer_loss.load(Ordering::Relaxed),
            ring_resize_file_loss: s.ring_resize_file_loss.load(Ordering::Relaxed),
            ring_resize_napi_loss: s.ring_resize_napi_loss.load(Ordering::Relaxed),
            ring_resize_pbuf_ring_loss: s.ring_resize_pbuf_ring_loss.load(Ordering::Relaxed),
            ring_resize_sq_rewind_loss: s.ring_resize_sq_rewind_loss.load(Ordering::Relaxed),
            ring_resize_retries: s.ring_resize_retries.load(Ordering::Relaxed),
            ring_degraded_events: s.ring_degraded_events.load(Ordering::Relaxed),
            ring_resize_ring_fd_loss: s.ring_resize_ring_fd_loss.load(Ordering::Relaxed),
            ring_resize_ext_arg_reg_loss: s.ring_resize_ext_arg_reg_loss.load(Ordering::Relaxed),

            // §172.11.1d.6b — CL7 cluster Relaxed loads.
            rx_saturations: s.rx_saturations.load(Ordering::Relaxed),
            tx_saturations: s.tx_saturations.load(Ordering::Relaxed),
            rx_batch_current_target: s.rx_batch_current_target.load(Ordering::Relaxed),
            tx_batch_current_target: s.tx_batch_current_target.load(Ordering::Relaxed),
            rx_last_anchor: s.rx_last_anchor.load(Ordering::Relaxed),
            tx_last_anchor: s.tx_last_anchor.load(Ordering::Relaxed),
            rx_batch_ramp_count: s.rx_batch_ramp_count.load(Ordering::Relaxed),
            tx_batch_ramp_count: s.tx_batch_ramp_count.load(Ordering::Relaxed),
            shard_state_flags: s.shard_state_flags.load(Ordering::Relaxed),
            saturated_duration_ms_pair: s.saturated_duration_ms_pair.load(Ordering::Relaxed),
            rx_cumulative_saturated_ms: s.rx_cumulative_saturated_ms.load(Ordering::Relaxed),
            tx_cumulative_saturated_ms: s.tx_cumulative_saturated_ms.load(Ordering::Relaxed),
            cid_steering_attached: s.cid_steering_attached.load(Ordering::Relaxed),
            cid_steering_attach_failed: s.cid_steering_attach_failed.load(Ordering::Relaxed),
            tier_view_active: s.tier_view_active.load(Ordering::Relaxed),
            tier_view_fallback: s.tier_view_fallback.load(Ordering::Relaxed),
            // §172.12.5 — TCP ZCRX receive data-path cold-tail counters.
            tcp_zcrx_bytes_recv: s.tcp_zcrx_bytes_recv.load(Ordering::Relaxed),
            tcp_zcrx_connections_active: s.tcp_zcrx_connections_active.load(Ordering::Relaxed),
            tcp_zcrx_stalled_connections: s.tcp_zcrx_stalled_connections.load(Ordering::Relaxed),
            tcp_zcrx_window_updates: s.tcp_zcrx_window_updates.load(Ordering::Relaxed),
            tcp_zcrx_backpressure_events: s.tcp_zcrx_backpressure_events.load(Ordering::Relaxed),
            tcp_zcrx_recv_errors: s.tcp_zcrx_recv_errors.load(Ordering::Relaxed),
            tcp_zerocopy_fallback_bytes: s.tcp_zerocopy_fallback_bytes.load(Ordering::Relaxed),
            tcp_zerocopy_fallback_syscalls: s
                .tcp_zerocopy_fallback_syscalls
                .load(Ordering::Relaxed),
            zcrx_munmap_ok: s.zcrx_munmap_ok.load(Ordering::Relaxed),
            zcrx_munmap_leak: s.zcrx_munmap_leak.load(Ordering::Relaxed),
            // §172.10.10.3-pmu-consume — CL8 cluster mirror loads
            pmu_cycles_in_spin: s.pmu_cycles_in_spin.load(Ordering::Relaxed),
            pmu_instructions_in_spin: s.pmu_instructions_in_spin.load(Ordering::Relaxed),
            pmu_llc_misses_in_spin: s.pmu_llc_misses_in_spin.load(Ordering::Relaxed),
            pmu_l1d_misses_in_spin: s.pmu_l1d_misses_in_spin.load(Ordering::Relaxed),
            pmu_branch_misses_in_spin: s.pmu_branch_misses_in_spin.load(Ordering::Relaxed),
            pmu_context_switches_in_spin: s.pmu_context_switches_in_spin.load(Ordering::Relaxed),
            pmu_spin_attempts: s.pmu_spin_attempts.load(Ordering::Relaxed),
            // §172.11.2-multiplex-scaling — CL9 cluster mirror.
            pmu_time_enabled_ns_in_spin: s.pmu_time_enabled_ns_in_spin.load(Ordering::Relaxed),
            pmu_time_running_ns_in_spin: s.pmu_time_running_ns_in_spin.load(Ordering::Relaxed),
            // §F-§172.10.10.3-pmu-consume-window-level-histogram — CL10
            // cluster mirror (12 cycles histogram buckets).
            pmu_cycles_hist_b0: s.pmu_cycles_hist_b0.load(Ordering::Relaxed),
            pmu_cycles_hist_b1: s.pmu_cycles_hist_b1.load(Ordering::Relaxed),
            pmu_cycles_hist_b2: s.pmu_cycles_hist_b2.load(Ordering::Relaxed),
            pmu_cycles_hist_b3: s.pmu_cycles_hist_b3.load(Ordering::Relaxed),
            pmu_cycles_hist_b4: s.pmu_cycles_hist_b4.load(Ordering::Relaxed),
            pmu_cycles_hist_b5: s.pmu_cycles_hist_b5.load(Ordering::Relaxed),
            pmu_cycles_hist_b6: s.pmu_cycles_hist_b6.load(Ordering::Relaxed),
            pmu_cycles_hist_b7: s.pmu_cycles_hist_b7.load(Ordering::Relaxed),
            pmu_cycles_hist_b8: s.pmu_cycles_hist_b8.load(Ordering::Relaxed),
            pmu_cycles_hist_b9: s.pmu_cycles_hist_b9.load(Ordering::Relaxed),
            pmu_cycles_hist_b10: s.pmu_cycles_hist_b10.load(Ordering::Relaxed),
            pmu_cycles_hist_b11: s.pmu_cycles_hist_b11.load(Ordering::Relaxed),
            // `F-§172.11.4-incoming-cpu-bind-runtime-recheck` — CL11 cluster mirror.
            incoming_cpu_bind_rebind_attempts: s
                .incoming_cpu_bind_rebind_attempts
                .load(Ordering::Relaxed),
            incoming_cpu_bind_rebind_successes: s
                .incoming_cpu_bind_rebind_successes
                .load(Ordering::Relaxed),
            // `F-§172.12.3.1-foundation` — CL12 cluster mirror (4 scalar
            // u32 + 2 [u32; MAX_POOL_TIERS] arrays element-wise Relaxed).
            // R3-D2 cure : symbolic MAX_POOL_TIERS instead of literal 8.
            pool_grow_events: s.pool_grow_events.load(Ordering::Relaxed),
            pool_shrink_events: s.pool_shrink_events.load(Ordering::Relaxed),
            pool_pressure_triggered_shrinks: s
                .pool_pressure_triggered_shrinks
                .load(Ordering::Relaxed),
            pool_shrink_wouldblock_retries: s
                .pool_shrink_wouldblock_retries
                .load(Ordering::Relaxed),
            pool_tier_current_slots: std::array::from_fn(|i| {
                s.pool_tier_current_slots[i].load(Ordering::Relaxed)
            }),
            pool_tier_high_water_mark: std::array::from_fn(|i| {
                s.pool_tier_high_water_mark[i].load(Ordering::Relaxed)
            }),
            // `F-§172.8.13-gso` — CL13 GSO cluster mirror (4 scalar u64 Relaxed).
            gso_bursts_sent: s.gso_bursts_sent.load(Ordering::Relaxed),
            gso_segments_sent: s.gso_segments_sent.load(Ordering::Relaxed),
            gso_bursts_single_pkt: s.gso_bursts_single_pkt.load(Ordering::Relaxed),
            gso_coalesce_fallback: s.gso_coalesce_fallback.load(Ordering::Relaxed),
            // `F-§172.8.13-gro` — CL14 GRO cluster mirror (4 scalar u64 Relaxed).
            gro_datagrams_coalesced: s.gro_datagrams_coalesced.load(Ordering::Relaxed),
            gro_segments_received: s.gro_segments_received.load(Ordering::Relaxed),
            gro_single_segment: s.gro_single_segment.load(Ordering::Relaxed),
            gro_short_final_segment: s.gro_short_final_segment.load(Ordering::Relaxed),
            // §172.12.6 Path A — CL15 external-send cluster mirror (8 × u64 Relaxed).
            external_zc_sends: s.external_zc_sends.load(Ordering::Relaxed),
            external_zc_pages_pinned: s.external_zc_pages_pinned.load(Ordering::Relaxed),
            external_zc_pages_released: s.external_zc_pages_released.load(Ordering::Relaxed),
            external_zc_fallback_nozc: s.external_zc_fallback_nozc.load(Ordering::Relaxed),
            external_register_count: s.external_register_count.load(Ordering::Relaxed),
            external_register_high_water_mark: s
                .external_register_high_water_mark
                .load(Ordering::Relaxed),
            external_send_slot_exhausted: s.external_send_slot_exhausted.load(Ordering::Relaxed),
            zc_token_drop_pending: s.zc_token_drop_pending.load(Ordering::Relaxed),
        }
    }
}

// C13 — `AtomicU8` fut un temps retiré (§172.9 : aucun field AtomicU8 alors)
// puis restauré : l'import (L69) est désormais consommé par
// `shard_state_flags: AtomicU8` (§172.11.1d.6b CL7 HABSS, le seul field
// AtomicU8 à ce jour). Les bools `sqpoll_active` / `napi_active` restent des
// forward-flags §172.10 BAIFC (pas encore construits).

#[cfg(test)]
mod tests {
    // (E-fix L1) — `super::*` ramène déjà `AtomicU64` (réexporté via
    // `use std::sync::atomic::{AtomicU32, AtomicU64, Ordering}` ligne 50) ;
    // l'import redondant est retiré.
    use super::*;

    /// §172.9 unit 1 — all default values are 0 (per-field Relaxed load).
    #[test]
    fn io_stats_default_is_zeroed() {
        let s = IoStats::default();
        let snap = IoStatsSnapshot::load_relaxed(&s);
        assert_eq!(snap, IoStatsSnapshot::default());
    }

    /// §172.9 unit 2 — §172.8 extension fields zeroed at default.
    #[test]
    fn io_stats_172_8_extension_zeroed() {
        let s = IoStats::default();
        assert_eq!(s.sq_high_water_mark.load(Ordering::Relaxed), 0);
        assert_eq!(s.cq_high_water_mark.load(Ordering::Relaxed), 0);
        assert_eq!(s.sq_full_ticks.load(Ordering::Relaxed), 0);
        assert_eq!(s.cq_overflow_events.load(Ordering::Relaxed), 0);
        assert_eq!(s.timer_wheel_fast_forward.load(Ordering::Relaxed), 0);
        assert_eq!(s.shutdown_timeout_hit.load(Ordering::Relaxed), 0);
        assert_eq!(s.shutdown_unregister_failures.load(Ordering::Relaxed), 0);
        assert_eq!(s.apply_toggle_einval_exceeded.load(Ordering::Relaxed), 0);
        // §172.10.10.1 — kernel-internal CQE skip counter zeroed at default.
        assert_eq!(s.cqe_skipped.load(Ordering::Relaxed), 0);
        assert_eq!(s.zc_slots_stuck_pending.load(Ordering::Relaxed), 0);
        assert_eq!(s.zc_oldest_pending_age_ticks.load(Ordering::Relaxed), 0);
        assert_eq!(s.zc_lease_guard_drops.load(Ordering::Relaxed), 0);
        assert_eq!(s.sends_cqe_skipped.load(Ordering::Relaxed), 0);
        assert_eq!(s.zcrx_refill_full.load(Ordering::Relaxed), 0);
        assert_eq!(s.recv_zc_orphan.load(Ordering::Relaxed), 0);
        assert_eq!(s.thp_collapses_attempted.load(Ordering::Relaxed), 0);
        assert_eq!(s.thp_collapses_succeeded.load(Ordering::Relaxed), 0);
        assert_eq!(s.ring_resizes.load(Ordering::Relaxed), 0);
        assert_eq!(s.ring_resize_failures.load(Ordering::Relaxed), 0);
        // §172.10.4 — MSG_ERRQUEUE counters zeroed at default.
        assert_eq!(s.errqueue_icmp_errors.load(Ordering::Relaxed), 0);
        assert_eq!(s.errqueue_pmtu_events.load(Ordering::Relaxed), 0);
        assert_eq!(s.errqueue_pmtu_invalid.load(Ordering::Relaxed), 0);
        assert_eq!(s.errqueue_rate_dropped.load(Ordering::Relaxed), 0);
        assert_eq!(s.errqueue_tx_timestamps.load(Ordering::Relaxed), 0);
        assert_eq!(s.errqueue_unknown.load(Ordering::Relaxed), 0);
        assert_eq!(s.cmsg_truncated.load(Ordering::Relaxed), 0);
        assert_eq!(s.errqueue_rearm_failures.load(Ordering::Relaxed), 0);
        assert_eq!(s.errqueue_drain_overflow.load(Ordering::Relaxed), 0);
        // §172.10.3 — Hardware timestamping counters zeroed at default.
        assert_eq!(s.hw_timestamps_rx.load(Ordering::Relaxed), 0);
        assert_eq!(s.hw_timestamps_tx.load(Ordering::Relaxed), 0);
        assert_eq!(s.hw_timestamp_unavailable.load(Ordering::Relaxed), 0);
        assert_eq!(s.hw_timestamp_silent_failure.load(Ordering::Relaxed), 0);
        assert_eq!(s.timestamp_missing.load(Ordering::Relaxed), 0);
        assert_eq!(s.tx_ts_late_arrival.load(Ordering::Relaxed), 0);
        assert_eq!(s.hw_ts_rx_path_downgrade.load(Ordering::Relaxed), 0);
        // §172.10.10.3 — ASBB cluster CL6 zeroed at default.
        assert_eq!(s.spin_attempts.load(Ordering::Relaxed), 0);
        assert_eq!(s.spin_productive.load(Ordering::Relaxed), 0);
        assert_eq!(s.spin_bogus.load(Ordering::Relaxed), 0);
        assert_eq!(s.spin_productive_ns_total.load(Ordering::Relaxed), 0);
        assert_eq!(s.spin_bogus_ns_total.load(Ordering::Relaxed), 0);
        assert_eq!(s.park_count.load(Ordering::Relaxed), 0);
        assert_eq!(s.spin_current_budget_ns.load(Ordering::Relaxed), 0);
        assert_eq!(s.park_overhead_ns_ewma.load(Ordering::Relaxed), 0);
    }

    /// §172.8.9b-inline-release — `sends_inline_released_errors` snapshot roundtrip.
    /// Sister-shape with `io_stats_numa_bind_snapshot_roundtrip` (chunk D
    /// of saga 12.2f) — verifies `IoStatsSnapshot::load_relaxed` lit le
    /// nouveau champ depuis sa source atomique. Catches a `load_relaxed`
    /// typo like `sends_inline_released_errors: s.sends_cqe_skipped.load(...)`.
    #[test]
    fn io_stats_sends_inline_released_errors_snapshot_roundtrip() {
        let s = IoStats::default();
        // Default 0 (sister with sends_cqe_skipped default).
        assert_eq!(s.sends_inline_released_errors.load(Ordering::Relaxed), 0);
        s.sends_inline_released_errors.store(42, Ordering::Relaxed);
        let snap = IoStatsSnapshot::load_relaxed(&s);
        assert_eq!(snap.sends_inline_released_errors, 42);
    }

    /// §172.12.4 — `kpatch_features_gained` snapshot roundtrip. Sister-shape
    /// with `io_stats_sends_inline_released_errors_snapshot_roundtrip` :
    /// verifies `IoStatsSnapshot::load_relaxed` reads the new info-only
    /// counter from its atomic source (catches a load_relaxed typo like
    /// `kpatch_features_gained: s.kpatch_features_lost.load(...)`).
    #[test]
    fn io_stats_kpatch_features_gained_snapshot_roundtrip() {
        let s = IoStats::default();
        assert_eq!(s.kpatch_features_gained.load(Ordering::Relaxed), 0);
        s.kpatch_features_gained.store(7, Ordering::Relaxed);
        let snap = IoStatsSnapshot::load_relaxed(&s);
        assert_eq!(snap.kpatch_features_gained, 7);
        // Independent of the sister kpatch_features_lost counter (no aliasing).
        assert_eq!(snap.kpatch_features_lost, 0);
    }

    /// §172.12.2f — IoStats numa_bind counters snapshot roundtrip.
    /// Sister-shape with `io_stats_asbb_cl6_snapshot_roundtrip` —
    /// verifies `IoStatsSnapshot::load_relaxed` lit chaque nouveau
    /// champ numa_bind depuis son source atomique. Catches a
    /// `load_relaxed` typo like `numa_bind_attempted: s.numa_bind_failed.load(...)`.
    #[test]
    fn io_stats_numa_bind_snapshot_roundtrip() {
        let s = IoStats::default();
        // Default values zero (sister with thp_collapses_* default).
        assert_eq!(s.numa_bind_attempted.load(Ordering::Relaxed), 0);
        assert_eq!(s.numa_bind_failed.load(Ordering::Relaxed), 0);
        s.numa_bind_attempted.store(3, Ordering::Relaxed);
        s.numa_bind_failed.store(1, Ordering::Relaxed);
        let snap = IoStatsSnapshot::load_relaxed(&s);
        assert_eq!(snap.numa_bind_attempted, 3);
        assert_eq!(snap.numa_bind_failed, 1);
    }

    /// R3-fix P2-3 — IoStats CL6 snapshot roundtrip per-field. Verifie
    /// que `IoStatsSnapshot::load_relaxed` lit chaque champ ASBB depuis
    /// son atomique source (pas un mismatch type-mappage). Une typo
    /// dans `load_relaxed` (ex `spin_attempts: s.park_count.load(...)`)
    /// echouerait ici sans changer les zero-default asserts.
    #[test]
    fn io_stats_asbb_cl6_snapshot_roundtrip() {
        let s = IoStats::default();
        s.spin_attempts.store(1, Ordering::Relaxed);
        s.spin_productive.store(2, Ordering::Relaxed);
        s.spin_bogus.store(3, Ordering::Relaxed);
        s.spin_productive_ns_total.store(4, Ordering::Relaxed);
        s.spin_bogus_ns_total.store(5, Ordering::Relaxed);
        s.park_count.store(6, Ordering::Relaxed);
        s.spin_current_budget_ns.store(7, Ordering::Relaxed);
        s.park_overhead_ns_ewma.store(8, Ordering::Relaxed);
        let snap = IoStatsSnapshot::load_relaxed(&s);
        assert_eq!(snap.spin_attempts, 1);
        assert_eq!(snap.spin_productive, 2);
        assert_eq!(snap.spin_bogus, 3);
        assert_eq!(snap.spin_productive_ns_total, 4);
        assert_eq!(snap.spin_bogus_ns_total, 5);
        assert_eq!(snap.park_count, 6);
        assert_eq!(snap.spin_current_budget_ns, 7);
        assert_eq!(snap.park_overhead_ns_ewma, 8);
    }

    /// §172.10.10.1 — `cqe_skipped` counter contract : default 0, mirrored
    /// via snapshot, bumps via `bump!` macro. Kernel-internal CQEs ignorees
    /// par le drain loop (`IORING_CQE_F_SKIP`, bit 5) ; integration verifiee
    /// par `core_collect_completion_entries_no_false_positive_cqe_skipped`
    /// dans `linux_uring/mod.rs` (drain Nop reel = pas de F_SKIP).
    /// Forward-flag `F-§172.10.10.1-fskip-injection-test` documente la
    /// positive integration (kernel-emitted F_SKIP via resize_rings).
    #[test]
    fn io_stats_cqe_skipped_default_zero_and_bump_roundtrip() {
        let s = IoStats::default();
        assert_eq!(s.cqe_skipped.load(Ordering::Relaxed), 0);
        let snap = IoStatsSnapshot::load_relaxed(&s);
        assert_eq!(snap.cqe_skipped, 0);
        crate::bump!(s.cqe_skipped);
        crate::bump!(s.cqe_skipped);
        crate::bump!(s.cqe_skipped, 5u64);
        assert_eq!(s.cqe_skipped.load(Ordering::Relaxed), 7);
        let snap = IoStatsSnapshot::load_relaxed(&s);
        assert_eq!(snap.cqe_skipped, 7);
    }

    /// §172.9 unit 3 — `bump!` macro increments by 1.
    #[test]
    fn bump_default_increments_by_one() {
        let s = IoStats::default();
        crate::bump!(s.rx_packets);
        crate::bump!(s.rx_packets);
        crate::bump!(s.rx_packets);
        assert_eq!(s.rx_packets.load(Ordering::Relaxed), 3);
    }

    /// §172.9 unit 4 — `bump!(field, n)` increments by N.
    #[test]
    fn bump_with_n_increments_by_n() {
        let s = IoStats::default();
        crate::bump!(s.rx_bytes, 1500u64);
        crate::bump!(s.rx_bytes, 250u64);
        assert_eq!(s.rx_bytes.load(Ordering::Relaxed), 1750);
    }

    /// §172.9 unit 5 — `bump!` saturates at u64::MAX (no wraparound).
    #[test]
    fn bump_saturates_at_u64_max() {
        let s = IoStats::default();
        s.rx_packets.store(u64::MAX - 1, Ordering::Relaxed);
        crate::bump!(s.rx_packets);
        crate::bump!(s.rx_packets);
        crate::bump!(s.rx_packets);
        assert_eq!(s.rx_packets.load(Ordering::Relaxed), u64::MAX);
    }

    /// §172.9 unit 6 — `bump!` works on AtomicU32.
    #[test]
    fn bump_on_atomic_u32() {
        let s = IoStats::default();
        crate::bump!(s.sq_full_ticks);
        crate::bump!(s.sq_full_ticks);
        assert_eq!(s.sq_full_ticks.load(Ordering::Relaxed), 2);
        crate::bump!(s.sq_full_ticks, 100u32);
        assert_eq!(s.sq_full_ticks.load(Ordering::Relaxed), 102);
    }

    /// §172.9 unit 7 — `IoStatsCell` Default zeroes all fields.
    #[test]
    fn io_stats_cell_default_zeroes() {
        let cell = IoStatsCell::default();
        let snap = cell.read();
        assert_eq!(snap, IoStatsSnapshot::default());
    }

    /// §172.9 unit 8 — `IoStatsCell::new(IoStats { … })` const constructor
    /// — exercised via `static` (the production use case: a static slot).
    /// A `const IoStatsCell` would accept the construction, but the
    /// `CELL.read()` borrow would go through silent copy-via-const
    /// interior mutability (clippy::borrow_interior_mutable_const) —
    /// `static` borrows the unique instance, not a copy.
    #[test]
    fn io_stats_cell_new_const() {
        use std::sync::atomic::AtomicU32;
        static CELL: IoStatsCell = IoStatsCell::new(IoStats {
            // IoStats::default() n'est pas const-fn ; init explicite via
            // les const constructors `AtomicU{64,32}::new(0)`. §172.10.8.1
            // — fields ordered per cache-line groupings (mirror struct decl).
            // Cache line 1
            rx_packets: AtomicU64::new(0),
            tx_packets: AtomicU64::new(0),
            rx_bytes: AtomicU64::new(0),
            tx_bytes: AtomicU64::new(0),
            sqe_submitted: AtomicU64::new(0),
            cqe_collected: AtomicU64::new(0),
            zc_offloaded: AtomicU64::new(0),
            zc_copied: AtomicU64::new(0),
            // Cache line 2
            rx_pool_exhausted: AtomicU64::new(0),
            tx_pool_exhausted: AtomicU64::new(0),
            ring_full_stalls: AtomicU64::new(0),
            cqe_overflows: AtomicU64::new(0),
            sends_cqe_skipped: AtomicU64::new(0),
            zc_slots_stuck_pending: AtomicU32::new(0),
            zc_oldest_pending_age_ticks: AtomicU32::new(0),
            // Cache line 3
            sq_high_water_mark: AtomicU32::new(0),
            cq_high_water_mark: AtomicU32::new(0),
            sq_full_ticks: AtomicU32::new(0),
            cq_overflow_events: AtomicU32::new(0),
            ring_resizes: AtomicU32::new(0),
            ring_resize_failures: AtomicU32::new(0),
            // Cache line 4+
            hw_timestamps_rx: AtomicU64::new(0),
            hw_timestamps_tx: AtomicU64::new(0),
            hw_timestamp_unavailable: AtomicU64::new(0),
            errqueue_icmp_errors: AtomicU64::new(0),
            errqueue_pmtu_events: AtomicU64::new(0),
            errqueue_pmtu_invalid: AtomicU64::new(0),
            errqueue_rate_dropped: AtomicU64::new(0),
            errqueue_tx_timestamps: AtomicU64::new(0),
            errqueue_unknown: AtomicU64::new(0),
            cmsg_truncated: AtomicU64::new(0),
            errqueue_drain_overflow: AtomicU64::new(0),
            tx_ts_late_arrival: AtomicU32::new(0),
            errqueue_rearm_failures: AtomicU32::new(0),
            shutdown_timeout_hit: AtomicU32::new(0),
            // Cache line 5
            thp_collapses_attempted: AtomicU32::new(0),
            thp_collapses_succeeded: AtomicU32::new(0),
            timer_wheel_fast_forward: AtomicU32::new(0),
            zcrx_refill_full: AtomicU32::new(0),
            recv_zc_orphan: AtomicU32::new(0),
            // Cluster CL6 — §172.10.10.3 ASBB spin/park observability
            spin_attempts: AtomicU64::new(0),
            spin_productive: AtomicU64::new(0),
            spin_bogus: AtomicU64::new(0),
            spin_productive_ns_total: AtomicU64::new(0),
            spin_bogus_ns_total: AtomicU64::new(0),
            park_count: AtomicU64::new(0),
            spin_current_budget_ns: AtomicU32::new(0),
            park_overhead_ns_ewma: AtomicU32::new(0),
            // Cold tail
            hw_timestamp_silent_failure: AtomicU64::new(0),
            timestamp_missing: AtomicU64::new(0),
            apply_toggle_einval_exceeded: AtomicU64::new(0),
            cqe_skipped: AtomicU64::new(0),
            // §172.11.1d.2c — kpatch awareness counters (cold tail u64).
            // §172.11.1d.2c B+C H2 — +kpatch_probe_errors pour surfacer les
            // probe failures (silent error path mitigation).
            kpatch_caps_diff: AtomicU64::new(0),
            kpatch_features_lost: AtomicU64::new(0),
            kpatch_probe_errors: AtomicU64::new(0),
            // §172.11.1d.2c.5 — ZCRX Drop step counters (cold tail u64) +
            // Stage 4.5 Auto fallback counter. 4 × AtomicU64 = +32 B raw.
            // E M5 fix : +1 × AtomicU64 (zcrx_flush_rq_deadline_hits)
            // disambiguates kernel-API-misuse vs kernel-wedged exit paths.
            zcrx_flush_rq_failures: AtomicU64::new(0),
            zcrx_flush_rq_deadline_hits: AtomicU64::new(0),
            zcrx_unregister_failures: AtomicU64::new(0),
            zcrx_munmap_failures: AtomicU64::new(0),
            zcrx_setup_auto_fallback: AtomicU64::new(0),
            // §172.11.1d.3 — Q3 SOTA shutdown timestamp counter (Relaxed).
            shutdown_requested_at_ns: AtomicU64::new(0),
            // §172.10.9.6 — EXT_ARG_REG path-split counters (static / dynamic
            // dispatch in `submit_and_wait_abs`, kernel 6.13+).
            enter_ext_arg_reg_static_hits: AtomicU64::new(0),
            enter_ext_arg_reg_dynamic_hits: AtomicU64::new(0),
            // §172.8.9b-inline-release — cold-tail u64.
            sends_inline_released_errors: AtomicU64::new(0),
            kpatch_features_gained: AtomicU64::new(0),
            shard_stack_huge_pages: AtomicU32::new(0),
            hw_ts_rx_path_downgrade: AtomicU32::new(0),
            zc_lease_guard_drops: AtomicU32::new(0),
            shutdown_unregister_failures: AtomicU32::new(0),
            ecn_ect0_rx: AtomicU32::new(0),
            ecn_ect1_rx: AtomicU32::new(0),
            ecn_ce_marks_rx: AtomicU32::new(0),
            incoming_cpu_bind_active: AtomicU32::new(0),
            // §172.11.1d.2c.5 — Tier 2 overflow chunk pool gauge + high-water
            // mark (2 × AtomicU32 = +8 B raw, cold tail tail).
            tcp_zcrx_overflow_chunks_in_use: AtomicU32::new(0),
            tcp_zcrx_overflow_chunks_high_water: AtomicU32::new(0),
            // §172.11.1d.4 — NUMA bind boot failure counter.
            numa_bind_failures: AtomicU32::new(0),
            numa_bind_attempted: AtomicU32::new(0),
            numa_bind_failed: AtomicU32::new(0),
            ring_resize_buffer_loss: AtomicU32::new(0),
            ring_resize_file_loss: AtomicU32::new(0),
            ring_resize_napi_loss: AtomicU32::new(0),
            ring_resize_pbuf_ring_loss: AtomicU32::new(0),
            ring_resize_sq_rewind_loss: AtomicU32::new(0),
            ring_resize_retries: AtomicU32::new(0),
            ring_degraded_events: AtomicU32::new(0),
            ring_resize_ring_fd_loss: AtomicU32::new(0),
            ring_resize_ext_arg_reg_loss: AtomicU32::new(0),
            // §172.11.1d.6b — Cache line 7 (HABSS observability cluster).
            _cl7_align: super::Cl7Boundary,
            rx_saturations: AtomicU64::new(0),
            tx_saturations: AtomicU64::new(0),
            rx_batch_current_target: std::sync::atomic::AtomicU16::new(0),
            tx_batch_current_target: std::sync::atomic::AtomicU16::new(0),
            rx_last_anchor: std::sync::atomic::AtomicU16::new(0),
            tx_last_anchor: std::sync::atomic::AtomicU16::new(0),
            rx_batch_ramp_count: AtomicU32::new(0),
            tx_batch_ramp_count: AtomicU32::new(0),
            shard_state_flags: std::sync::atomic::AtomicU8::new(0),
            saturated_duration_ms_pair: AtomicU32::new(0),
            rx_cumulative_saturated_ms: AtomicU32::new(0),
            tx_cumulative_saturated_ms: AtomicU32::new(0),
            // §172.12.1 D.3 — cid_steering counters.
            cid_steering_attached: AtomicU64::new(0),
            cid_steering_attach_failed: AtomicU64::new(0),
            // §172.8.9 Phase 4 — tier_view boot-time counters.
            tier_view_active: AtomicU64::new(0),
            tier_view_fallback: AtomicU64::new(0),
            // §172.12.5 — TCP ZCRX receive data-path cold-tail counters.
            tcp_zcrx_bytes_recv: AtomicU64::new(0),
            tcp_zcrx_connections_active: AtomicU32::new(0),
            tcp_zcrx_stalled_connections: AtomicU64::new(0),
            tcp_zcrx_window_updates: AtomicU64::new(0),
            tcp_zcrx_backpressure_events: AtomicU64::new(0),
            tcp_zcrx_recv_errors: AtomicU64::new(0),
            tcp_zerocopy_fallback_bytes: AtomicU64::new(0),
            tcp_zerocopy_fallback_syscalls: AtomicU64::new(0),
            zcrx_munmap_ok: AtomicU64::new(0),
            zcrx_munmap_leak: AtomicU64::new(0),
            // §172.10.10.3-pmu-consume — CL8 cluster init (Cl8Boundary + 7 × u64)
            _cl8_align: Cl8Boundary,
            pmu_cycles_in_spin: AtomicU64::new(0),
            pmu_instructions_in_spin: AtomicU64::new(0),
            pmu_llc_misses_in_spin: AtomicU64::new(0),
            pmu_l1d_misses_in_spin: AtomicU64::new(0),
            pmu_branch_misses_in_spin: AtomicU64::new(0),
            pmu_context_switches_in_spin: AtomicU64::new(0),
            pmu_spin_attempts: AtomicU64::new(0),
            // §172.11.2-multiplex-scaling — CL9 cluster init (Cl9Boundary + 2 × u64)
            _cl9_align: Cl9Boundary,
            pmu_time_enabled_ns_in_spin: AtomicU64::new(0),
            pmu_time_running_ns_in_spin: AtomicU64::new(0),
            // §F-§172.10.10.3-pmu-consume-window-level-histogram — CL10 cluster init
            // (Cl10Boundary + 12 × u64 cycles histogram buckets)
            _cl10_align: Cl10Boundary,
            pmu_cycles_hist_b0: AtomicU64::new(0),
            pmu_cycles_hist_b1: AtomicU64::new(0),
            pmu_cycles_hist_b2: AtomicU64::new(0),
            pmu_cycles_hist_b3: AtomicU64::new(0),
            pmu_cycles_hist_b4: AtomicU64::new(0),
            pmu_cycles_hist_b5: AtomicU64::new(0),
            pmu_cycles_hist_b6: AtomicU64::new(0),
            pmu_cycles_hist_b7: AtomicU64::new(0),
            pmu_cycles_hist_b8: AtomicU64::new(0),
            pmu_cycles_hist_b9: AtomicU64::new(0),
            pmu_cycles_hist_b10: AtomicU64::new(0),
            pmu_cycles_hist_b11: AtomicU64::new(0),
            // `F-§172.11.4-incoming-cpu-bind-runtime-recheck` — CL11 cluster init
            // (Cl11Boundary + 2 × u64 runtime SO_INCOMING_CPU rebind probe).
            _cl11_align: Cl11Boundary,
            incoming_cpu_bind_rebind_attempts: AtomicU64::new(0),
            incoming_cpu_bind_rebind_successes: AtomicU64::new(0),
            // `F-§172.12.3.1-foundation` — CL12 cluster init (Cl12Boundary
            // + 4 × AtomicU32 + 2 × [AtomicU32; MAX_POOL_TIERS] pool
            // adaptive sizing). R2-D1 cure : use inline-const-block
            // `[const { AtomicU32::new(0) }; MAX_POOL_TIERS]` (stable
            // since Rust 1.79) instead of literal-N repetition — future-
            // proof against POOL_TIER_BITS bump (MAX_POOL_TIERS scales
            // automatically). Const context required for `static CELL`.
            _cl12_align: Cl12Boundary,
            pool_grow_events: AtomicU32::new(0),
            pool_shrink_events: AtomicU32::new(0),
            pool_pressure_triggered_shrinks: AtomicU32::new(0),
            pool_shrink_wouldblock_retries: AtomicU32::new(0),
            pool_tier_current_slots: [const { AtomicU32::new(0) };
                crate::base::pool::MAX_POOL_TIERS],
            pool_tier_high_water_mark: [const { AtomicU32::new(0) };
                crate::base::pool::MAX_POOL_TIERS],
            // `F-§172.8.13-gso` — CL13 cluster init (GSO egress observability).
            _cl13_align: Cl13Boundary,
            gso_bursts_sent: AtomicU64::new(0),
            gso_segments_sent: AtomicU64::new(0),
            gso_bursts_single_pkt: AtomicU64::new(0),
            gso_coalesce_fallback: AtomicU64::new(0),
            // `F-§172.8.13-gro` — CL14 cluster init (GRO ingress observability).
            _cl14_align: Cl14Boundary,
            gro_datagrams_coalesced: AtomicU64::new(0),
            gro_segments_received: AtomicU64::new(0),
            gro_single_segment: AtomicU64::new(0),
            gro_short_final_segment: AtomicU64::new(0),
            // §172.12.6 Path A — CL15 cluster init (external-send observability).
            _cl15_align: Cl15Boundary,
            external_zc_sends: AtomicU64::new(0),
            external_zc_pages_pinned: AtomicU64::new(0),
            external_zc_pages_released: AtomicU64::new(0),
            external_zc_fallback_nozc: AtomicU64::new(0),
            external_register_count: AtomicU64::new(0),
            external_register_high_water_mark: AtomicU64::new(0),
            external_send_slot_exhausted: AtomicU64::new(0),
            zc_token_drop_pending: AtomicU64::new(0),
        });
        let snap = CELL.read();
        assert_eq!(snap, IoStatsSnapshot::default());
    }

    /// §172.9 unit 9 — `IoStatsCell::fields()` returns shared `&IoStats`.
    #[test]
    fn io_stats_cell_fields_returns_shared_ref() {
        let cell = IoStatsCell::default();
        crate::bump!(cell.fields().rx_packets);
        crate::bump!(cell.fields().rx_packets);
        assert_eq!(cell.read().rx_packets, 2);
    }

    /// §172.9 unit 10 — `IoStatsCell::Deref` ergonomy (cell.field directly).
    #[test]
    fn io_stats_cell_deref_ergonomy() {
        let cell = IoStatsCell::default();
        crate::bump!(cell.rx_packets);
        crate::bump!(cell.rx_bytes, 42u64);
        let snap = cell.read();
        assert_eq!(snap.rx_packets, 1);
        assert_eq!(snap.rx_bytes, 42);
    }

    /// §172.9 unit 11 — Snapshot is POD (Copy + Clone), independent of cell.
    #[test]
    fn io_stats_snapshot_is_pod() {
        let cell = IoStatsCell::default();
        crate::bump!(cell.rx_packets);
        let snap1 = cell.read();
        // Mutate cell after snapshot — snap1 is unaffected.
        crate::bump!(cell.rx_packets);
        crate::bump!(cell.rx_packets);
        let snap2 = cell.read();
        assert_eq!(snap1.rx_packets, 1);
        assert_eq!(snap2.rx_packets, 3);
        // Copy semantics
        let snap1_copy = snap1;
        assert_eq!(snap1, snap1_copy);
    }

    /// §172.9 unit 12 — F7 size guard runtime mirror (compile-time const_assert above).
    /// §172.10.3 — ceiling bumped 256 → 320 B (added 7 HW timestamping fields
    /// = 48 B). §172.10.10.3 — ceiling bumped 320 → 384 B (cluster CL6
    /// ASBB +56 B : 6×u64 + 2×u32). Mirror du const-assert au-dessus.
    #[test]
    fn io_stats_size_within_f7_ceiling() {
        // §172.11.1d.2c — bump 384 → 448 (kpatch awareness +2 × AtomicU64).
        // §172.11.1d.2c.5 E M5 fix — bump 448 → 512 (+1 × AtomicU64
        // zcrx_flush_rq_deadline_hits to disambiguate Drop FLUSH_RQ exits).
        // §172.11.1d.6b — bump 512 → 576 (CL7 HABSS observability cluster,
        // 10 bit-packed fields = 40 B raw + 24 B padding).
        // §172.10.7 R3-R6 H1+H2 — bump 576 → 640 (+2 × AtomicU32
        // ring_resize_*_loss ; 10 cache-lines exact).
        // §172.8.9 Phase 4 — bump 640 → 704 (+2 × AtomicU64 tier_view_active
        // + tier_view_fallback observability for §172.8.9 buf_index dispatch
        // operator alignment ; cold-tail tier_view u64 pair — preceded the
        // boundary discipline so NO `Cl{N}Boundary` marker, just trailing
        // padding to next 64-aligned offset).
        // §172.10.10.3-pmu-consume — bump 704 → 768 (+7 × AtomicU64 CL8
        // PMU per-spin-window observability + Cl8Boundary force-alignment ;
        // 12 cache-lines exact).
        // §172.11.2-multiplex-scaling — bump 768 → 832 (+2 × AtomicU64 CL9
        // PMU multiplex scaling observability + Cl9Boundary ; 13 cache-lines).
        // §F-§172.10.10.3-pmu-consume-window-level-histogram — bump 832 →
        // 960 (+12 × AtomicU64 CL10 PMU per-window cycles histogram +
        // Cl10Boundary ; 15 cache-lines).
        // `F-§172.11.4-incoming-cpu-bind-runtime-recheck` — bump 960 →
        // 1024 (+2 × AtomicU64 CL11 runtime SO_INCOMING_CPU rebind probe
        // observability + Cl11Boundary ; 16 cache-lines exact).
        // `F-§172.12.3.1-foundation` — bump 1024 → 1152 (+4 × AtomicU32 +
        // 2 × [AtomicU32; MAX_POOL_TIERS] CL12 pool adaptive sizing observability +
        // Cl12Boundary ; 18 cache-lines exact).
        // `F-§172.8.13-gso` — bump 1152 → 1216 (+4 × AtomicU64 CL13 GSO egress
        // observability + Cl13Boundary ; 19 cache-lines exact).
        // `F-§172.8.13-gro` — bump 1216 → 1280 (+4 × AtomicU64 CL14 GRO ingress
        // observability + Cl14Boundary ; 20 cache-lines exact).
        // `§172.12.5` — bump 1280 → 1344 (+10 TCP ZCRX data-path cold-tail
        // counters, 9 × u64 + 1 × u32 ; 21 cache-lines exact).
        // `§172.12.6` Path A — bump 1344 → 1408 (+8 × AtomicU64 CL15
        // external-send cluster + Cl15Boundary ; 22 cache-lines exact).
        assert!(std::mem::size_of::<IoStats>() <= 1408);
        assert!(std::mem::size_of::<IoStatsCell>() <= 1408);
        assert_eq!(std::mem::align_of::<IoStatsCell>(), 64);
    }

    /// §172.10.8.1 — Hot RX/TX/SQE/CQE/ZC counters occupy the first 64 bytes
    /// (cache line 1 exact). Under `repr(C, align(64))`, cache-line 0 is
    /// dedicated to the hottest 8 counters — no false sharing with sibling
    /// fields. Layout pinned by `repr(C)` so any struct-decl reordering
    /// breaks this test immediately.
    ///
    /// Sister boundary asserts pin CL2 (offset 64), CL3 (offset 112) and
    /// CL4 (offset 136) starts so the canonical hot/cold layout cannot
    /// silently drift via field reordering. Cluster names "Cache line N"
    /// are logical (per-access-pattern), not physical (offset 64×N) ;
    /// only CL1 maps 1:1 to a physical cache-line. The CL4 cluster
    /// (HW ts + errqueue, 100 B = 11×u64 + 3×u32) straddles physical
    /// CL2 (128-191) and CL3 (192-255) — only the START of CL4 is
    /// asserted (offset 136) ; the overflow into the rest of physical
    /// CL3 is documented in the `IoStats` rustdoc and acknowledged by
    /// the plan body snippet at §172.10.8.1 L14118-L14125.
    #[test]
    fn io_stats_hot_cluster_first_cache_line() {
        use std::mem::offset_of;
        // Cache line 1 (64 B) — 8 × u64 hot counters.
        assert_eq!(offset_of!(IoStats, rx_packets), 0);
        assert_eq!(offset_of!(IoStats, tx_packets), 8);
        assert_eq!(offset_of!(IoStats, rx_bytes), 16);
        assert_eq!(offset_of!(IoStats, tx_bytes), 24);
        assert_eq!(offset_of!(IoStats, sqe_submitted), 32);
        assert_eq!(offset_of!(IoStats, cqe_collected), 40);
        assert_eq!(offset_of!(IoStats, zc_offloaded), 48);
        assert_eq!(offset_of!(IoStats, zc_copied), 56);
        // Cache line 2 commence a 64 (pressure + errors).
        assert_eq!(offset_of!(IoStats, rx_pool_exhausted), 64);
        // Cluster CL3 (back-pressure observability — 6 × u32 = 24 B)
        // demarre a offset 112 : CL2 (5 × u64 + 2 × u32 = 48 B) ne remplit
        // pas une cache-line entiere, donc CL3 commence mi-CL2 (offset 112,
        // pas 128). Verite prime sur le naming "Cache line 3" : les groupes
        // sont logiques (par access pattern), pas physiques (boundaries
        // 64/128/192/256).
        assert_eq!(offset_of!(IoStats, sq_high_water_mark), 112);
        // Cluster CL4 (HW ts + errqueue) demarre a offset 136 : CL3 (24 B)
        // empile derriere CL2 → 112 + 24 = 136 (multiple de 8, pas de padding
        // u64-align). Cluster s'etend sur 100 B → offset 136-235 ; straddle
        // les cache-lines physiques CL3 (128-191) + CL4 (192-255). Le
        // naming "Cache line 4+" dans le rustdoc designe le cluster
        // logique, pas une cache-line physique exclusive.
        assert_eq!(offset_of!(IoStats, hw_timestamps_rx), 136);
        // Cluster CL6 (§172.10.10.3 ASBB) demarre a offset 256 :
        //   - CL4 cluster (offset 136, 100 B) → ends at 236.
        //   - CL5 cluster (5 × u32 = 20 B) → 236 → 256.
        //   - CL6 commence sur une frontiere physique de cache-line
        //     (offset 256, multiple de 64 — physical cache-line 4
        //     demarre ici), ce qui permet de fit l'integralite des hot
        //     writes ASBB dans une cache-line single (256-319).
        // Ces 6 × u64 + 2 × u32 hot writes (offset 256-311, 56 B)
        // restent dans la cache-line physique 4 (offset 256-319) → no
        // false sharing sur record_spin / record_park.
        assert_eq!(offset_of!(IoStats, spin_attempts), 256);
        // Cold tail demarre apres CL6 a offset 312 (256 + 56 B ASBB).
        // 312 est 8-aligne (312 = 8 × 39) → pas de padding pour
        // hw_timestamp_silent_failure: u64.
        assert_eq!(offset_of!(IoStats, hw_timestamp_silent_failure), 312);
        // §172.10.10.3 cold-tail reorder (E-fix P1-3) — apply_toggle_einval_exceeded
        // regroupe entre les autres u64s : offset 328 (= 312 + 16 = 8 × 41,
        // post timestamp_missing). §172.10.10.1 a ajoute cqe_skipped: u64
        // a la fin du groupe u64 (offset 336 = 8 × 42, post
        // apply_toggle_einval_exceeded). §172.11.3 a ajoute
        // shard_stack_huge_pages: u32 en tete du groupe u32 (offset 344 =
        // 336 + 8), poussant les 5 u32s suivants a 348-367. §172.11.4 a
        // append 4 × u32 a la fin du u32 group : ecn_ect0_rx@368,
        // ecn_ect1_rx@372, ecn_ce_marks_rx@376, incoming_cpu_bind_active@380.
        // Total cold tail = 4 × u64 + 10 × u32 = 72 B (offset 312-383) ;
        // total raw IoStats = 384 B (deja aligne 64), zero padding sous
        // align(64), 6 cache-lines exact.
        // §172.11.1d.2c — kpatch_caps_diff + kpatch_features_lost (2 × u64)
        // inserted between cqe_skipped@336 and shard_stack_huge_pages.
        // §172.11.1d.2c B+C H2 — kpatch_probe_errors (3rd u64) added pour
        // surfacer les probe failures (silent error path mitigation).
        // §172.11.1d.2c.5 — 4 × u64 ZCRX cold-tail counters
        // (zcrx_flush_rq_failures + zcrx_unregister_failures +
        // zcrx_munmap_failures + zcrx_setup_auto_fallback) inserted after
        // kpatch_probe_errors, shifting all following u32 fields by +32.
        // 2 × u32 (tcp_zcrx_overflow_chunks_in_use + _high_water) appended
        // after incoming_cpu_bind_active.
        // §172.10.9.6 — 2 × u64 EXT_ARG_REG path-split counters
        // (enter_ext_arg_reg_static_hits + enter_ext_arg_reg_dynamic_hits)
        // appended after shutdown_requested_at_ns@408, shifting all following
        // u32 fields by +16. Subsequent sagas appended more cold-tail
        // counters (`sends_inline_released_errors` §172.8.9b @432,
        // `kpatch_features_gained` §172.12.4, ECN / incoming-CPU §172.11.4,
        // `numa_bind_*` §172.12.5), so the unmarked cold region now runs
        // offset 312 → `numa_bind_failed`@496. The `offset_of!` asserts below
        // are canonical for every offset ; the CL7 HABSS cluster then floats
        // to the next 64-aligned offset, currently 576 (NOT the original 512 —
        // see `io_stats_cl7_layout_offsets_pinned`). Lesson (saga 1 retro
        // R1-B1 M3) : narrating exact field offsets / cardinalities in prose
        // is a drift magnet — the asserts are the single source of truth and
        // the per-saga size lineage lives in the ceiling-raise block above the
        // `size_of` assert.
        assert_eq!(offset_of!(IoStats, apply_toggle_einval_exceeded), 328);
        assert_eq!(offset_of!(IoStats, cqe_skipped), 336);
        assert_eq!(offset_of!(IoStats, kpatch_caps_diff), 344);
        assert_eq!(offset_of!(IoStats, kpatch_features_lost), 352);
        assert_eq!(offset_of!(IoStats, kpatch_probe_errors), 360);
        assert_eq!(offset_of!(IoStats, zcrx_flush_rq_failures), 368);
        // E M5 fix : zcrx_flush_rq_deadline_hits inserted between
        // zcrx_flush_rq_failures@368 and zcrx_unregister_failures, shifting
        // all following fields by +8.
        assert_eq!(offset_of!(IoStats, zcrx_flush_rq_deadline_hits), 376);
        assert_eq!(offset_of!(IoStats, zcrx_unregister_failures), 384);
        assert_eq!(offset_of!(IoStats, zcrx_munmap_failures), 392);
        assert_eq!(offset_of!(IoStats, zcrx_setup_auto_fallback), 400);
        // §172.11.1d.3 — Q3 SOTA shutdown timestamp inserted at end of u64
        // cluster (offset 408), shifting 12 u32 fields below by +8.
        // §172.11.1d.3 R3-R6-L3 fix : 4 NEW asserts at @424/@428/@432/@436
        // close the cluster-shift validation gap — the 12 u32 cluster is
        // now fully covered (was 8 of 12 pre-fix).
        assert_eq!(offset_of!(IoStats, shutdown_requested_at_ns), 408);
        // §172.10.9.6 — EXT_ARG_REG path-split counters appended after
        // shutdown_requested_at_ns (still inside the u64 cold-tail cluster).
        // Each is 8 B aligned ; offsets 416 / 424. The 12 u32 cluster shifts
        // by +16 (was 416-468, now 432-484 at §172.10.9.6 time ; later sagas
        // shifted it further — see the asserts below). The Cl7Boundary floats
        // to the next 64-aligned offset after the cold tail (as-built 576,
        // not the §172.10.9.6-era 512).
        assert_eq!(offset_of!(IoStats, enter_ext_arg_reg_static_hits), 416);
        assert_eq!(offset_of!(IoStats, enter_ext_arg_reg_dynamic_hits), 424);
        // §172.8.9b-inline-release — `sends_inline_released_errors: u64`
        // appended at end of cold-tail u64 group (offset 432), shifting all
        // following u32 fields by +8. Placed here (vs CL2 sister-shape with
        // `sends_cqe_skipped`) to preserve the physical cache-line boundary
        // at `spin_attempts@256` — CL2 cluster is full ; adding 8 B in CL2
        // would push CL6 ASBB off its 64-aligned boundary (offset 264 ≠
        // multiple of 64). Cold-tail placement is also semantically correct :
        // the counter fires ONLY on kernel-error CQEs for inline-released
        // SQEs (success CQEs are suppressed by SKIP_SUCCESS), which is rare.
        assert_eq!(offset_of!(IoStats, sends_inline_released_errors), 432);
        // §172.12.4 — `kpatch_features_gained: u64` appended at end of the
        // cold-tail u64 group (offset 440), shifting following u32 fields by +8.
        // Follows the established append convention (sister-shape with
        // `sends_inline_released_errors` + EXT_ARG_REG). The §172.8.9
        // doc-reconcile then REMOVED the 2 dead `zc_tracker_underflow` /
        // `zc_tracker_bad_slot_idx` u32 counters (−8) : vestiges of the
        // never-built `ZcNotifTracker` per-slot refcount design — the as-built
        // completion path is positional (`drain_completions` accounts orphan /
        // OOB / stale-gen CQEs via the local `orphans` counter, recv via
        // `recv_zc_orphan`), so those two refcount counters never had a
        // producer. The +8 and −8 cancel exactly, so every cold-tail u32 field
        // below returns to its pre-§172.12.4 offset (verified by the asserts) ;
        // the net-zero delta is absorbed by the `#[repr(C, align(64))]` padding
        // before the next cache-line cluster (the `ring_resize_*` group + the
        // `_cl7_align` ZST follow), so that cluster (rx_saturations onward) and
        // `size_of::<IoStats>()` (1408 B, 22 cache-lines) are unchanged.
        assert_eq!(offset_of!(IoStats, kpatch_features_gained), 440);
        assert_eq!(offset_of!(IoStats, shard_stack_huge_pages), 448);
        assert_eq!(offset_of!(IoStats, hw_ts_rx_path_downgrade), 452);
        assert_eq!(offset_of!(IoStats, zc_lease_guard_drops), 456);
        assert_eq!(offset_of!(IoStats, shutdown_unregister_failures), 460);
        assert_eq!(offset_of!(IoStats, ecn_ect0_rx), 464);
        assert_eq!(offset_of!(IoStats, ecn_ect1_rx), 468);
        assert_eq!(offset_of!(IoStats, ecn_ce_marks_rx), 472);
        assert_eq!(offset_of!(IoStats, incoming_cpu_bind_active), 476);
        assert_eq!(offset_of!(IoStats, tcp_zcrx_overflow_chunks_in_use), 480);
        assert_eq!(
            offset_of!(IoStats, tcp_zcrx_overflow_chunks_high_water),
            484
        );
        // §172.11.1d.4 — numa_bind_failures. The §172.12.4 +8 and the §172.8.9
        // −8 (dead zc_tracker_* removed) cancel, so this returns to its
        // pre-§172.12.4 offset 488.
        assert_eq!(offset_of!(IoStats, numa_bind_failures), 488);
        // §172.12.2f — numa_bind_attempted + numa_bind_failed, net offsets
        // 492 / 496 (same +8 / −8 cancellation). The `ring_resize_*` u32 group
        // follows (no absolute asserts here) up to the `_cl7_align` ZST, which
        // re-pads to the same cache-line boundary as before — downstream
        // clusters + `size_of` unchanged.
        assert_eq!(offset_of!(IoStats, numa_bind_attempted), 492);
        assert_eq!(offset_of!(IoStats, numa_bind_failed), 496);
    }

    /// §172.10.8.1 — `IoStats` is cache-line aligned (64 B) via
    /// `#[repr(C, align(64))]`. Compile-time gate via the `const _` assert
    /// at module scope ; this runtime mirror catches the regression in
    /// `cargo test` output too.
    #[test]
    fn iostats_layout_align_is_64_bytes() {
        assert_eq!(std::mem::align_of::<IoStats>(), 64);
    }

    /// §172.10.8.1 — `IoStats` size stays within the canonical budget
    /// (≤ 1408 B = 22 cache lines as-built HEAD ; raised in lockstep from the
    /// §172.10.8.1-era ≤ 384 B — see the lineage below). Compile-time gate via the `const _`
    /// assert at module scope ; this runtime mirror duplicates the check
    /// for visibility in `cargo test` output. Future field additions
    /// (§172.10.10.1 cqe_skipped, §172.12.x multi-tier) MUST raise this
    /// budget in lockstep. §172.10.10.3 — bumped 320 → 384 B for cluster
    /// CL6 ASBB (+56 B : 6×u64 + 2×u32). §172.11.4 — 4 × u32 ECN/CPU
    /// observability fields appended to the cold tail u32 group, total
    /// raw size = 384 B (exact ceiling, 6 cache-lines, zero padding) en
    /// §172.10.10.3 ; §172.11.1d.2c bump 384 → 448 B (7 cache-lines)
    /// pour kpatch awareness +2 × AtomicU64 (kpatch_caps_diff +
    /// kpatch_features_lost cold tail).
    #[test]
    fn iostats_layout_size_within_canonical_budget() {
        // §172.11.1d.2c.5 E M5 fix — bump 448 → 512 (8 cache-lines).
        // §172.11.1d.6b — bump 512 → 576 (9 cache-lines, CL7 HABSS observability).
        // §172.10.7 R3-R6 H1+H2 — bump 576 → 640 (10 cache-lines, +2 × AtomicU32
        // ring_resize_*_loss).
        // §172.8.9 Phase 4 — bump 640 → 704 (11 cache-lines, +2 × AtomicU64
        // tier_view_active + tier_view_fallback boot-time observability).
        // §172.10.10.3-pmu-consume — bump 704 → 768 (12 cache-lines, +7 × u64
        // CL8 PMU per-spin-window observability cluster).
        // §172.11.2-multiplex-scaling — bump 768 → 832 (13 cache-lines, +2 × u64
        // CL9 PMU multiplex scaling observability cluster).
        // §F-§172.10.10.3-pmu-consume-window-level-histogram — bump 832 → 960
        // (15 cache-lines, +12 × u64 CL10 PMU per-window cycles histogram).
        // `F-§172.11.4-incoming-cpu-bind-runtime-recheck` — bump 960 → 1024
        // (16 cache-lines, +2 × u64 CL11 runtime SO_INCOMING_CPU rebind probe).
        // `F-§172.12.3.1-foundation` — bump 1024 → 1152 (18 cache-lines, +4 × u32
        // + 2 × [u32; MAX_POOL_TIERS] CL12 pool adaptive sizing observability).
        // `F-§172.8.13-gso` — bump 1152 → 1216 (19 cache-lines, +4 × u64 CL13 GSO
        // egress observability + Cl13Boundary).
        // `F-§172.8.13-gro` — bump 1216 → 1280 (20 cache-lines, +4 × u64 CL14 GRO
        // ingress observability + Cl14Boundary).
        // `§172.12.5` — bump 1280 → 1344 (21 cache-lines, +10 TCP ZCRX data-path
        // cold-tail counters, 9 × u64 + 1 × u32).
        // `§172.12.6` Path A — bump 1344 → 1408 (22 cache-lines, +8 × u64 CL15
        // external-send cluster + Cl15Boundary).
        assert!(std::mem::size_of::<IoStats>() <= 1408);
    }

    /// §172.9 unit 14 — `IoStatsCell` is `Sync` (auto-derived from
    /// `AtomicU*` fields). (Compile-time gate via
    /// `static_assertions::assert_impl_all!` above — this runtime test
    /// is belt-and-suspenders.)
    #[test]
    fn io_stats_cell_is_sync() {
        fn assert_sync<T: Sync>() {}
        assert_sync::<IoStatsCell>();
        assert_sync::<IoStats>();
    }

    /// §172.9 unit 15 — IoStatsCell is Send (auto-derived from Sync atomics).
    #[test]
    fn io_stats_cell_is_send() {
        fn assert_send<T: Send>() {}
        assert_send::<IoStatsCell>();
    }

    /// §172.9 unit 16 — IoStatsSnapshot is Send + Sync + Copy + Default.
    #[test]
    fn io_stats_snapshot_traits() {
        fn assert_traits<T: Send + Sync + Copy + Default + std::fmt::Debug>() {}
        assert_traits::<IoStatsSnapshot>();
    }

    /// §172.9 unit 17 — Concurrent writer + reader (single-writer shard +
    /// multi-reader monitoring) on per-field atomic — Miri-safe.
    /// **Loom harness** in `tests/loom_io_stats_cell.rs` covers exhaustive
    /// interleavings; this test is a Miri smoke test (single iteration).
    #[test]
    fn io_stats_cell_concurrent_writer_reader_smoke() {
        use std::sync::Arc;
        use std::thread;

        let cell = Arc::new(IoStatsCell::default());
        let writer_cell = Arc::clone(&cell);
        let reader_cell = Arc::clone(&cell);

        let writer = thread::spawn(move || {
            for _ in 0..100 {
                crate::bump!(writer_cell.rx_packets);
                crate::bump!(writer_cell.rx_bytes, 64u64);
            }
        });
        let reader = thread::spawn(move || {
            // Multiple snapshots — some may be mid-update; cross-field
            // consistency is best-effort (per plan §172.9 contract).
            let mut last_packets = 0;
            for _ in 0..100 {
                let snap = reader_cell.read();
                // Monotonicity per-field (single-writer Relaxed store).
                assert!(snap.rx_packets >= last_packets);
                last_packets = snap.rx_packets;
            }
        });

        writer.join().unwrap();
        reader.join().unwrap();

        // Writer terminated → final snapshot reflects all 100 increments.
        let final_snap = cell.read();
        assert_eq!(final_snap.rx_packets, 100);
        assert_eq!(final_snap.rx_bytes, 100 * 64);
    }

    /// §172.11.1d.6b chunk A.2 — IoStatsSnapshot mirrors 10 NEW CL7 fields.
    /// Verifies load_relaxed reads the values via Relaxed atomic loads.
    #[test]
    fn iostatsnapshot_cl7_mirror_loaded_relaxed() {
        let cell = IoStatsCell::default();
        let stats = cell.fields();
        // Bump rx_saturations + tx_saturations from "hot path" ; set
        // tick-mirror gauges via store.
        stats
            .rx_saturations
            .fetch_add(7, std::sync::atomic::Ordering::Relaxed);
        stats
            .tx_saturations
            .fetch_add(11, std::sync::atomic::Ordering::Relaxed);
        stats
            .rx_batch_current_target
            .store(64, std::sync::atomic::Ordering::Relaxed);
        stats
            .tx_batch_current_target
            .store(128, std::sync::atomic::Ordering::Relaxed);
        stats
            .rx_last_anchor
            .store(32, std::sync::atomic::Ordering::Relaxed);
        stats
            .tx_last_anchor
            .store(64, std::sync::atomic::Ordering::Relaxed);
        stats
            .rx_batch_ramp_count
            .store(3, std::sync::atomic::Ordering::Relaxed);
        stats
            .tx_batch_ramp_count
            .store(5, std::sync::atomic::Ordering::Relaxed);
        stats
            .shard_state_flags
            .store(0b0101, std::sync::atomic::Ordering::Relaxed);
        stats.saturated_duration_ms_pair.store(
            1234u32 | (5678u32 << 16),
            std::sync::atomic::Ordering::Relaxed,
        );

        let snap = IoStatsSnapshot::load_relaxed(stats);
        assert_eq!(snap.rx_saturations, 7);
        assert_eq!(snap.tx_saturations, 11);
        assert_eq!(snap.rx_batch_current_target, 64);
        assert_eq!(snap.tx_batch_current_target, 128);
        assert_eq!(snap.rx_last_anchor, 32);
        assert_eq!(snap.tx_last_anchor, 64);
        assert_eq!(snap.rx_batch_ramp_count, 3);
        assert_eq!(snap.tx_batch_ramp_count, 5);
        assert_eq!(snap.shard_state_flags, 0b0101);
        assert_eq!(snap.saturated_duration_ms_pair & 0xFFFF, 1234);
        assert_eq!(snap.saturated_duration_ms_pair >> 16, 5678);
    }

    /// §172.11.1d.6b chunk A.1 — Pin CL7 cluster physical layout to
    /// offset 576-639 (physical cache-line 9, the next 64-aligned offset
    /// after the cold tail). Bit-packed fields
    /// per Q1 lock (10-field cache-line-4 block in saga 6a §10 contract,
    /// renamed CL7 in saga 6b spec post-clash with existing CL4+ HW-ts cluster).
    #[test]
    fn io_stats_cl7_layout_offsets_pinned() {
        use std::mem::offset_of;
        // CL7 cluster — 12 fields (10 original 6b + 2 cumulative) at offset
        // 576 (post §172.10.7 R3-R6 H1+H2 fix : 9 new ring_resize_*
        // u32 fields = 36 B added to cold-tail u32 cluster shifted
        // pre-CL7 boundary fields by 36 B + alignment ; Cl7Boundary
        // `#[repr(C, align(64))]` forces next 64-aligned offset = 576).
        assert_eq!(offset_of!(IoStats, rx_saturations), 576);
        assert_eq!(offset_of!(IoStats, tx_saturations), 584);
        assert_eq!(offset_of!(IoStats, rx_batch_current_target), 592);
        assert_eq!(offset_of!(IoStats, tx_batch_current_target), 594);
        assert_eq!(offset_of!(IoStats, rx_last_anchor), 596);
        assert_eq!(offset_of!(IoStats, tx_last_anchor), 598);
        assert_eq!(offset_of!(IoStats, rx_batch_ramp_count), 600);
        assert_eq!(offset_of!(IoStats, tx_batch_ramp_count), 604);
        assert_eq!(offset_of!(IoStats, shard_state_flags), 608);
        assert_eq!(offset_of!(IoStats, saturated_duration_ms_pair), 612);
        // Size lineage (the asserts above pin only the CL7 offsets ; the
        // size assert below pins the total). §172.10.7 R3-R6 — 616 raw + 24 B
        // padding → 640 (10 cache-lines ; trail-start, post the ring_resize
        // bump 576 → 640, before §172.8.9 Phase 4 → 704).
        // §172.8.9 Phase 4 — bumped to 704 for tier_view counters.
        // §172.10.10.3-pmu-consume — bumped to 768 for CL8 PMU cluster.
        // §172.11.2-multiplex-scaling — bumped to 832 for CL9 cluster.
        // §F-§172.10.10.3-pmu-consume-window-level-histogram — bumped to
        // 960 for CL10 PMU cycles histogram cluster.
        // `F-§172.11.4-incoming-cpu-bind-runtime-recheck` — bumped to 1024
        // for CL11 runtime SO_INCOMING_CPU rebind probe cluster (16 cache-lines).
        // `F-§172.12.3.1-foundation` — bumped to 1152 for CL12 pool adaptive
        // sizing cluster (18 cache-lines).
        // `F-§172.8.13-gso` — bumped to 1216 for CL13 GSO egress cluster
        // (19 cache-lines).
        // `F-§172.8.13-gro` — bumped to 1280 for CL14 GRO ingress cluster
        // (20 cache-lines).
        // `§172.12.5` — bumped to 1344 for the 10 TCP ZCRX data-path cold-tail
        // counters (21 cache-lines).
        // `§172.12.6` Path A — bumped to 1408 for CL15 external-send cluster
        // (22 cache-lines).
        assert!(std::mem::size_of::<IoStats>() <= 1408);
        assert!(std::mem::size_of::<IoStats>() > 576); // sanity : CL7 actually present
    }

    /// §172.10.10.3-pmu-consume — CL8 cluster alignment invariant. The
    /// `Cl8Boundary` marker uses `#[repr(C, align(64))]` to force the
    /// following CL8 cluster (7 × u64 PMU per-spin-window fields) to start
    /// at a fresh physical cache-line boundary. The exact offset depends
    /// on prior CL7 + cold-tail growth — use modulo check (cache-line
    /// alignment invariant) instead of hardcoded offset for robustness
    /// across future cold-tail growth (sister-shape with `Cl7Boundary`
    /// discipline but without the hardcoded-offset fragility).
    #[test]
    fn iostats_cl8_boundary_cache_line_aligned() {
        use std::mem::offset_of;
        let boundary_offset = offset_of!(IoStats, _cl8_align);
        assert_eq!(
            boundary_offset % 64,
            0,
            "Cl8Boundary marker must align to 64-B cache-line ; got offset {boundary_offset} (mod 64 = {})",
            boundary_offset % 64
        );
        // First CL8 field (pmu_cycles_in_spin) must be at the SAME offset as
        // the Cl8Boundary (boundary is ZST, no size — field follows immediately).
        let first_field = offset_of!(IoStats, pmu_cycles_in_spin);
        assert_eq!(
            first_field, boundary_offset,
            "pmu_cycles_in_spin (first CL8 field) must immediately follow Cl8Boundary ; got {first_field} vs {boundary_offset}"
        );
    }

    /// §172.11.2-multiplex-scaling T5 — CL9 cluster alignment invariant.
    /// The `Cl9Boundary` marker uses `#[repr(C, align(64))]` to force the
    /// following CL9 cluster (2 × u64 PMU multiplex scaling fields) to
    /// start at a fresh physical cache-line boundary. Sister-shape with
    /// `iostats_cl8_boundary_cache_line_aligned` discipline (modulo check).
    #[test]
    fn iostats_cl9_boundary_cache_line_aligned() {
        use std::mem::offset_of;
        let boundary_offset = offset_of!(IoStats, _cl9_align);
        assert_eq!(
            boundary_offset % 64,
            0,
            "Cl9Boundary marker must align to 64-B cache-line ; got offset {boundary_offset} (mod 64 = {})",
            boundary_offset % 64
        );
        // First CL9 field (pmu_time_enabled_ns_in_spin) must be at the SAME
        // offset as the Cl9Boundary (boundary is ZST, no size — field
        // follows immediately).
        let first_field = offset_of!(IoStats, pmu_time_enabled_ns_in_spin);
        assert_eq!(
            first_field, boundary_offset,
            "pmu_time_enabled_ns_in_spin (first CL9 field) must immediately follow Cl9Boundary ; got {first_field} vs {boundary_offset}"
        );
    }

    /// §F-§172.10.10.3-pmu-consume-window-level-histogram T7 — CL10
    /// boundary aligned to physical 64-B cache line. Sister-shape with
    /// `iostats_cl{7,8,9}_boundary_cache_line_aligned`. Modulo check
    /// (NOT hardcoded offset) so future cold-tail growth in IoStats
    /// doesn't break the invariant.
    #[test]
    fn iostats_cl10_boundary_cache_line_aligned() {
        use std::mem::offset_of;
        let boundary_offset = offset_of!(IoStats, _cl10_align);
        assert_eq!(
            boundary_offset % 64,
            0,
            "Cl10Boundary marker must align to 64-B cache-line ; got offset {boundary_offset} (mod 64 = {})",
            boundary_offset % 64
        );
        // First CL10 field (pmu_cycles_hist_b0) must be at the SAME
        // offset as the Cl10Boundary (boundary is ZST, no size — field
        // follows immediately).
        let first_field = offset_of!(IoStats, pmu_cycles_hist_b0);
        assert_eq!(
            first_field, boundary_offset,
            "pmu_cycles_hist_b0 (first CL10 field) must immediately follow Cl10Boundary ; got {first_field} vs {boundary_offset}"
        );
    }

    /// §F-§172.10.10.3-pmu-consume-window-level-histogram T12
    /// (R2 m1 closure) — CL10 cluster spans exactly 2 physical
    /// cache-lines (12 × u64 = 96 B = 1.5 cache-lines, padded to
    /// 128 B). Sister-shape with `iostats_cl8_fields_fit_single_cache_line`
    /// + `iostats_cl9_fields_fit_single_cache_line` discipline.
    /// Defends against future refactor inserting a non-CL10 field
    /// between `_cl10_align` and `pmu_cycles_hist_b11` that would
    /// pass the size-ceiling assert but break the cluster-spans-2-CLs
    /// invariant.
    #[test]
    fn iostats_cl10_fields_fit_two_cache_lines() {
        use std::mem::offset_of;
        let boundary = offset_of!(IoStats, _cl10_align);
        let first = offset_of!(IoStats, pmu_cycles_hist_b0);
        let last = offset_of!(IoStats, pmu_cycles_hist_b11);
        // Boundary → first field offset = 0 delta (ZST).
        assert_eq!(first - boundary, 0);
        // 12 × u64 = 96 B ; last field starts at offset 88 (= 11 × 8)
        // from first.
        assert_eq!(last - first, 88);
        // last field ends at boundary + 95, which fits within 2
        // 64-B cache-lines (≤ boundary + 128).
        assert!(
            (last + 8) - boundary <= 128,
            "CL10 cluster must fit in 2 cache-lines ; last field ends at {} (boundary + {})",
            last + 8,
            (last + 8) - boundary
        );
    }

    /// §F-§172.10.10.3-pmu-consume-window-level-histogram T8 —
    /// IoStats default zero-init verified for all 12 CL10 cycles
    /// histogram buckets. Sister-shape with audit-iostats-mirror
    /// field-count enforcement (12 new IoStats + 12 new
    /// IoStatsSnapshot fields).
    #[test]
    fn iostats_pmu_cycles_hist_buckets_default_zero() {
        let s = IoStats::default();
        assert_eq!(s.pmu_cycles_hist_b0.load(Ordering::Relaxed), 0);
        assert_eq!(s.pmu_cycles_hist_b1.load(Ordering::Relaxed), 0);
        assert_eq!(s.pmu_cycles_hist_b2.load(Ordering::Relaxed), 0);
        assert_eq!(s.pmu_cycles_hist_b3.load(Ordering::Relaxed), 0);
        assert_eq!(s.pmu_cycles_hist_b4.load(Ordering::Relaxed), 0);
        assert_eq!(s.pmu_cycles_hist_b5.load(Ordering::Relaxed), 0);
        assert_eq!(s.pmu_cycles_hist_b6.load(Ordering::Relaxed), 0);
        assert_eq!(s.pmu_cycles_hist_b7.load(Ordering::Relaxed), 0);
        assert_eq!(s.pmu_cycles_hist_b8.load(Ordering::Relaxed), 0);
        assert_eq!(s.pmu_cycles_hist_b9.load(Ordering::Relaxed), 0);
        assert_eq!(s.pmu_cycles_hist_b10.load(Ordering::Relaxed), 0);
        assert_eq!(s.pmu_cycles_hist_b11.load(Ordering::Relaxed), 0);
    }

    /// `F-§172.11.4-incoming-cpu-bind-runtime-recheck` T0 — CL11 boundary
    /// aligned to physical 64-B cache line. Sister-shape with
    /// `iostats_cl{8,9,10}_boundary_cache_line_aligned`. Modulo check
    /// (NOT hardcoded offset) so future cold-tail growth in IoStats
    /// doesn't break the invariant.
    #[test]
    fn iostats_cl11_boundary_cache_line_aligned() {
        use std::mem::offset_of;
        let boundary_offset = offset_of!(IoStats, _cl11_align);
        assert_eq!(
            boundary_offset % 64,
            0,
            "Cl11Boundary marker must align to 64-B cache-line ; got offset {boundary_offset} (mod 64 = {})",
            boundary_offset % 64
        );
        // First CL11 field (incoming_cpu_bind_rebind_attempts) must be at
        // the SAME offset as the Cl11Boundary (boundary is ZST, no size —
        // field follows immediately).
        let first_field = offset_of!(IoStats, incoming_cpu_bind_rebind_attempts);
        assert_eq!(
            first_field, boundary_offset,
            "incoming_cpu_bind_rebind_attempts (first CL11 field) must immediately follow Cl11Boundary ; got {first_field} vs {boundary_offset}"
        );
    }

    /// `F-§172.11.4-incoming-cpu-bind-runtime-recheck` — Both CL11 fields
    /// fit in a single 64 B cache-line. 2 × u64 = 16 B + 48 B trailing
    /// alignment padding. Last field (`incoming_cpu_bind_rebind_successes`)
    /// must start at boundary_offset + 8 and end at boundary_offset + 15,
    /// within the same 64-B cache-line. Sister-shape with
    /// `iostats_cl9_fields_fit_single_cache_line`.
    #[test]
    fn iostats_cl11_fields_fit_single_cache_line() {
        use std::mem::offset_of;
        let boundary = offset_of!(IoStats, _cl11_align);
        let first = offset_of!(IoStats, incoming_cpu_bind_rebind_attempts);
        let last = offset_of!(IoStats, incoming_cpu_bind_rebind_successes);
        // Boundary → first field offset = 0 delta (ZST).
        assert_eq!(first - boundary, 0);
        // 2 × u64 = 16 B ; last field starts at offset 8 from first.
        assert_eq!(last - first, 8);
        // last field ends at boundary + 15, which fits within 1 cache-line
        // (≤ boundary + 64).
        assert!(
            (last + 8) - boundary <= 64,
            "CL11 cluster must fit in 1 cache-line ; last field ends at {} (boundary + {})",
            last + 8,
            (last + 8) - boundary
        );
    }

    /// `F-§172.11.4-incoming-cpu-bind-runtime-recheck` — IoStats default
    /// zero-init verified for both CL11 runtime SO_INCOMING_CPU rebind
    /// probe counters. Sister-shape with
    /// `iostats_pmu_cycles_hist_buckets_default_zero`.
    #[test]
    fn iostats_incoming_cpu_bind_rebind_counters_default_zero() {
        let s = IoStats::default();
        assert_eq!(
            s.incoming_cpu_bind_rebind_attempts.load(Ordering::Relaxed),
            0
        );
        assert_eq!(
            s.incoming_cpu_bind_rebind_successes.load(Ordering::Relaxed),
            0
        );
    }

    /// §172.11.2-multiplex-scaling T5b — Both CL9 fields fit in a single
    /// 64 B cache-line. 2 × u64 = 16 B + 48 B reserved-headroom for future
    /// PMU obs (demoted_windows_count, pmu_scrape_seqlock_retries, etc.).
    /// Last field (`pmu_time_running_ns_in_spin`) must start at
    /// boundary_offset + 8 and end at boundary_offset + 15, within the
    /// same 64-B cache-line.
    #[test]
    fn iostats_cl9_fields_fit_single_cache_line() {
        use std::mem::offset_of;
        let boundary = offset_of!(IoStats, _cl9_align);
        let first = offset_of!(IoStats, pmu_time_enabled_ns_in_spin);
        let last = offset_of!(IoStats, pmu_time_running_ns_in_spin);
        assert_eq!(first - boundary, 0);
        // 2 × u64 = 16 B ; last starts at offset 8 from first.
        assert_eq!(last - first, 8);
        // last ends at boundary + 15, well within boundary + 64.
        assert!(
            (last + 8) - boundary <= 64,
            "CL9 cluster must fit in single cache-line ; last field ends at {} (boundary + {})",
            last + 8,
            (last + 8) - boundary
        );
    }

    /// §172.10.10.3-pmu-consume — All 7 CL8 fields fit in a single 64 B
    /// cache-line. 7 × u64 = 56 B + 8 B trailing padding. Last field
    /// (`pmu_spin_attempts`) must start at (boundary_offset + 48) and end
    /// at (boundary_offset + 55), within the same 64-B cache-line as the
    /// boundary marker.
    #[test]
    fn iostats_cl8_fields_fit_single_cache_line() {
        use std::mem::offset_of;
        let boundary = offset_of!(IoStats, _cl8_align);
        let first = offset_of!(IoStats, pmu_cycles_in_spin);
        let last = offset_of!(IoStats, pmu_spin_attempts);
        // Boundary → first field offset = 0 delta (ZST).
        assert_eq!(first - boundary, 0);
        // 7 × u64 = 56 B ; last field starts at offset 48 (= 6 × 8) from first.
        assert_eq!(last - first, 48);
        // last field ends at boundary + 55, which is within the same 64-B
        // cache-line as boundary (boundary % 64 == 0, boundary + 55 < boundary + 64).
        assert!(
            (last + 8) - boundary <= 64,
            "CL8 cluster must fit in single cache-line ; last field ends at {} (boundary + {})",
            last + 8,
            (last + 8) - boundary
        );
    }

    /// §172.10.10.3-pmu-consume — IoStatsSnapshot mirror correctness :
    /// §F-§172.10.10.3-pmu-consume-window-level-histogram T13
    /// (R3 m1 closure) — CL10 cluster IoStatsSnapshot mirror loads
    /// correctly via `load_relaxed`. Sister-shape with
    /// `iostats_cl8_snapshot_mirror_loads_correctly` discipline.
    /// `audit-iostats-mirror.sh` enforces field-name pair match at
    /// CI ; this test catches runtime correctness drift at the
    /// unit-test layer (e.g. swapped `load_relaxed` bindings).
    #[test]
    fn iostats_cl10_snapshot_mirror_loads_correctly() {
        let stats = IoStats::default();
        stats.pmu_cycles_hist_b0.store(10, Ordering::Relaxed);
        stats.pmu_cycles_hist_b1.store(20, Ordering::Relaxed);
        stats.pmu_cycles_hist_b2.store(30, Ordering::Relaxed);
        stats.pmu_cycles_hist_b3.store(40, Ordering::Relaxed);
        stats.pmu_cycles_hist_b4.store(50, Ordering::Relaxed);
        stats.pmu_cycles_hist_b5.store(60, Ordering::Relaxed);
        stats.pmu_cycles_hist_b6.store(70, Ordering::Relaxed);
        stats.pmu_cycles_hist_b7.store(80, Ordering::Relaxed);
        stats.pmu_cycles_hist_b8.store(90, Ordering::Relaxed);
        stats.pmu_cycles_hist_b9.store(100, Ordering::Relaxed);
        stats.pmu_cycles_hist_b10.store(110, Ordering::Relaxed);
        stats.pmu_cycles_hist_b11.store(120, Ordering::Relaxed);
        let snap = IoStatsSnapshot::load_relaxed(&stats);
        assert_eq!(snap.pmu_cycles_hist_b0, 10);
        assert_eq!(snap.pmu_cycles_hist_b1, 20);
        assert_eq!(snap.pmu_cycles_hist_b2, 30);
        assert_eq!(snap.pmu_cycles_hist_b3, 40);
        assert_eq!(snap.pmu_cycles_hist_b4, 50);
        assert_eq!(snap.pmu_cycles_hist_b5, 60);
        assert_eq!(snap.pmu_cycles_hist_b6, 70);
        assert_eq!(snap.pmu_cycles_hist_b7, 80);
        assert_eq!(snap.pmu_cycles_hist_b8, 90);
        assert_eq!(snap.pmu_cycles_hist_b9, 100);
        assert_eq!(snap.pmu_cycles_hist_b10, 110);
        assert_eq!(snap.pmu_cycles_hist_b11, 120);
    }

    /// stored CL8 fields round-trip via `load_relaxed`. Sister-shape with
    /// `audit-iostats-mirror.sh` enforcement at CI ; this test catches
    /// drift at the unit-test layer.
    #[test]
    fn iostats_cl8_snapshot_mirror_loads_correctly() {
        let stats = IoStats::default();
        stats.pmu_cycles_in_spin.store(100, Ordering::Relaxed);
        stats.pmu_instructions_in_spin.store(200, Ordering::Relaxed);
        stats.pmu_llc_misses_in_spin.store(3, Ordering::Relaxed);
        stats.pmu_l1d_misses_in_spin.store(4, Ordering::Relaxed);
        stats.pmu_branch_misses_in_spin.store(5, Ordering::Relaxed);
        stats
            .pmu_context_switches_in_spin
            .store(0, Ordering::Relaxed);
        stats.pmu_spin_attempts.store(50, Ordering::Relaxed);
        let snap = IoStatsSnapshot::load_relaxed(&stats);
        assert_eq!(snap.pmu_cycles_in_spin, 100);
        assert_eq!(snap.pmu_instructions_in_spin, 200);
        assert_eq!(snap.pmu_llc_misses_in_spin, 3);
        assert_eq!(snap.pmu_l1d_misses_in_spin, 4);
        assert_eq!(snap.pmu_branch_misses_in_spin, 5);
        assert_eq!(snap.pmu_context_switches_in_spin, 0);
        assert_eq!(snap.pmu_spin_attempts, 50);
    }

    /// §172.10.10.3-pmu-consume — IoStats grew from 11 cache-lines (704 B)
    /// to 12 cache-lines (768 B). §172.11.2-multiplex-scaling — further
    /// grows to 13 cache-lines (832 B).
    /// §F-§172.10.10.3-pmu-consume-window-level-histogram — further grows
    /// to 15 cache-lines (960 B) for CL10 per-window cycles histogram
    /// cluster.
    /// `F-§172.11.4-incoming-cpu-bind-runtime-recheck` — further grows to
    /// 16 cache-lines (1024 B) for CL11 runtime SO_INCOMING_CPU rebind
    /// probe cluster (2 × u64 + Cl11Boundary).
    /// `F-§172.12.3.1-foundation` — further grows to 18 cache-lines
    /// (1152 B) for CL12 pool adaptive sizing cluster
    /// (`4 × AtomicU32 + 2 × [AtomicU32; MAX_POOL_TIERS] + Cl12Boundary`,
    /// R9-D1 cure : sister-shape with the F4 cure'd module rustdoc trail
    /// extension ; R12-L1 cure : inline-backtick the multi-term expression
    /// so the leading `+` on the continuation line is not read as a
    /// markdown bullet marker by clippy `doc_lazy_continuation`, sister-
    /// shape with the R11-L2 cure on the `payload_pool_initial_zero_
    /// slots_with_max_headroom_starts_empty` test rustdoc).
    /// `F-§172.8.13-gso` → 19 cache-lines (1216 B, CL13 GSO egress) ;
    /// `F-§172.8.13-gro` → 20 (1280 B, CL14 GRO ingress) ; `§172.12.5` → 21
    /// (1344 B, TCP ZCRX cold-tail counters) ; `§172.12.6` Path A → 22
    /// (1408 B, CL15 external-send cluster). The trailing
    /// `IoStats <= 1408` `const _: () = assert!` after the struct decl
    /// enforces ceiling ; this test verifies the lower bound to catch
    /// accidental shrinkage (e.g. if a field is removed).
    #[test]
    fn iostats_size_within_22_cache_lines() {
        // `F-§172.12.3.1-foundation` — bump 16 → 18 cache-lines (4 × u32
        // + 2 × [u32; MAX_POOL_TIERS] CL12 pool adaptive sizing + Cl12Boundary).
        // `F-§172.8.13-gso` — bump 18 → 19 cache-lines (4 × u64 CL13 GSO egress
        // + Cl13Boundary).
        // `F-§172.8.13-gro` — bump 19 → 20 cache-lines (4 × u64 CL14 GRO ingress
        // + Cl14Boundary).
        // `§172.12.5` — bump 20 → 21 cache-lines (10 TCP ZCRX data-path cold-tail
        // counters, 9 × u64 + 1 × u32 ; +1 cache-line after Cl8Boundary re-align).
        // `§172.12.6` — bump 21 → 22 cache-lines (8 × u64 CL15 external-send
        // observability + Cl15Boundary).
        let size = std::mem::size_of::<IoStats>();
        assert!(
            size > 1344,
            "IoStats must be > 1344 B post-§172.12.6 CL15 external-send add ; got {size}"
        );
        assert!(
            size <= 1408,
            "IoStats must fit in 22 cache-lines (≤ 1408 B) ; got {size}"
        );
    }

    /// §172.11.1d.6b — `shard_state_flags` bit position invariants.
    /// Bit 0 = rx_idle, 1 = tx_idle, 2 = rx_shard_saturated, 3 = tx_shard_saturated.
    /// Bits 4-7 reserved for future.
    #[test]
    fn io_stats_cl7_bit_packing_invariants() {
        use crate::io::stats::cl7_bits;
        assert_eq!(cl7_bits::RX_IDLE, 1u8 << 0);
        assert_eq!(cl7_bits::TX_IDLE, 1u8 << 1);
        assert_eq!(cl7_bits::RX_SHARD_SATURATED, 1u8 << 2);
        assert_eq!(cl7_bits::TX_SHARD_SATURATED, 1u8 << 3);
        // No overlap.
        assert_eq!(cl7_bits::RX_IDLE & cl7_bits::TX_IDLE, 0);
        assert_eq!(
            cl7_bits::RX_SHARD_SATURATED & cl7_bits::TX_SHARD_SATURATED,
            0
        );
    }

    /// §172.11.1d.6b — `saturated_duration_ms_pair` low/high u16 split.
    /// Encode round-trip : pack(rx, tx) → unpack(rx, tx).
    #[test]
    fn io_stats_cl7_saturated_duration_pair_pack_unpack() {
        let rx_dur: u16 = 1234;
        let tx_dur: u16 = 5678;
        let packed: u32 = (rx_dur as u32) | ((tx_dur as u32) << 16);
        let rx_unpacked = (packed & 0xFFFF) as u16;
        let tx_unpacked = (packed >> 16) as u16;
        assert_eq!(rx_unpacked, rx_dur);
        assert_eq!(tx_unpacked, tx_dur);
    }

    /// `F-§172.12.3.1-foundation` — CL12 cluster boundary alignment.
    /// `Cl12Boundary` ZST with `#[repr(C, align(64))]` forces the §172.12.3
    /// pool adaptive sizing counters to start at a 64-aligned offset.
    /// Sister-shape with `iostats_cl11_boundary_cache_line_aligned`.
    #[test]
    fn iostats_cl12_boundary_cache_line_aligned() {
        let stats = IoStats::default();
        let cl12_off = std::ptr::addr_of!(stats._cl12_align) as usize;
        let base_off = std::ptr::addr_of!(stats) as usize;
        assert_eq!(
            (cl12_off - base_off) % 64,
            0,
            "Cl12Boundary marker must start at a 64-byte-aligned offset (got {})",
            cl12_off - base_off
        );
        // R6-D2 cure : sister-shape with Cl11Boundary test — assert the
        // FIRST CL12 field (pool_grow_events) is at the same offset as the
        // Cl12Boundary marker (= 0 distance). This catches a future field
        // insertion BETWEEN _cl12_align and pool_grow_events that would
        // pass the modulo check but break the cluster contiguity invariant.
        let first_off = std::ptr::addr_of!(stats.pool_grow_events) as usize;
        assert_eq!(
            first_off, cl12_off,
            "first CL12 field (pool_grow_events) must start at the Cl12Boundary offset (got first={}, boundary={})",
            first_off - base_off,
            cl12_off - base_off
        );
    }

    /// `F-§172.12.3.1-foundation` (R6-D1 cure) — CL12 cluster fits in 2
    /// cache-lines (128 B). Defends against future field insertion that
    /// would pass the IoStats `size_of <= 1408` ceiling assert but break
    /// the CL12-spans-exactly-2-cache-lines invariant. Sister-shape with
    /// CL10's `iostats_cl10_fields_fit_two_cache_lines` test pattern.
    #[test]
    fn iostats_cl12_fields_fit_two_cache_lines() {
        let stats = IoStats::default();
        let base_off = std::ptr::addr_of!(stats) as usize;
        let boundary_off = std::ptr::addr_of!(stats._cl12_align) as usize - base_off;
        // Last field of CL12 cluster : pool_tier_high_water_mark
        // (array of MAX_POOL_TIERS × AtomicU32 = MAX_POOL_TIERS × 4 B).
        let last_field_off =
            std::ptr::addr_of!(stats.pool_tier_high_water_mark) as usize - base_off;
        let last_field_end = last_field_off
            + std::mem::size_of::<[std::sync::atomic::AtomicU32; crate::base::pool::MAX_POOL_TIERS]>(
            );
        let cluster_span = last_field_end - boundary_off;
        assert!(
            cluster_span <= 128,
            "CL12 cluster spans {} B > 128 B (2 cache-lines) ; future field insertion broke the invariant",
            cluster_span
        );
    }

    /// `F-§172.12.3.1-foundation` — All 6 CL12 counters default to 0
    /// (Default derives via AtomicU32::default = 0 ; arrays of AtomicU32
    /// derive Default element-wise).
    #[test]
    fn iostats_cl12_pool_adaptive_counters_default_zero() {
        let stats = IoStats::default();
        // R2-D2 cure : use Relaxed loads consistent with §172.8.6 audit
        // convention for cumulative Σ counters (sister CL8 + CL10 tests
        // use Relaxed).
        assert_eq!(stats.pool_grow_events.load(Ordering::Relaxed), 0);
        assert_eq!(stats.pool_shrink_events.load(Ordering::Relaxed), 0);
        assert_eq!(
            stats
                .pool_pressure_triggered_shrinks
                .load(Ordering::Relaxed),
            0
        );
        assert_eq!(
            stats.pool_shrink_wouldblock_retries.load(Ordering::Relaxed),
            0
        );
        // R1-D5 cure : use MAX_POOL_TIERS symbolic constant instead of
        // literal 8 (future-proof against POOL_TIER_BITS bump).
        for i in 0..crate::base::pool::MAX_POOL_TIERS {
            assert_eq!(stats.pool_tier_current_slots[i].load(Ordering::Relaxed), 0);
            assert_eq!(
                stats.pool_tier_high_water_mark[i].load(Ordering::Relaxed),
                0
            );
        }
    }

    /// `F-§172.8.13-gso` — `Cl13Boundary` marker forces the GSO egress
    /// observability cluster to a 64-aligned offset. Sister-shape with
    /// `iostats_cl12_boundary_cache_line_aligned` (modulo check + first-field
    /// contiguity catch).
    #[test]
    fn iostats_cl13_boundary_cache_line_aligned() {
        let stats = IoStats::default();
        let base_off = std::ptr::addr_of!(stats) as usize;
        let cl13_off = std::ptr::addr_of!(stats._cl13_align) as usize;
        assert_eq!(
            (cl13_off - base_off) % 64,
            0,
            "Cl13Boundary marker must start at a 64-byte-aligned offset (got {})",
            cl13_off - base_off
        );
        // Sister-shape with Cl12 test — assert the FIRST CL13 field
        // (gso_bursts_sent) is at the same offset as the Cl13Boundary marker
        // (catches a field inserted BETWEEN _cl13_align and gso_bursts_sent).
        let first_off = std::ptr::addr_of!(stats.gso_bursts_sent) as usize;
        assert_eq!(
            first_off, cl13_off,
            "first CL13 field (gso_bursts_sent) must start at the Cl13Boundary offset (got first={}, boundary={})",
            first_off - base_off,
            cl13_off - base_off
        );
    }

    /// `F-§172.8.13-gso` — CL13 cluster (4 × u64 = 32 B) fits in 1 cache-line
    /// (64 B). Defends against a future field insertion that would pass the
    /// `size_of <= 1408` ceiling but break the CL13-fits-1-cache-line
    /// invariant. Sister-shape with `iostats_cl11_fields_fit_single_cache_line`.
    #[test]
    fn iostats_cl13_fields_fit_single_cache_line() {
        let stats = IoStats::default();
        let base_off = std::ptr::addr_of!(stats) as usize;
        let boundary_off = std::ptr::addr_of!(stats._cl13_align) as usize - base_off;
        // Last field of the CL13 cluster (E1 added gso_coalesce_fallback).
        let last_field_off = std::ptr::addr_of!(stats.gso_coalesce_fallback) as usize - base_off;
        let cluster_span = last_field_off + std::mem::size_of::<u64>() - boundary_off;
        assert!(
            cluster_span <= 64,
            "CL13 cluster spans {cluster_span} B > 64 B (1 cache-line) ; future field insertion broke the invariant"
        );
    }

    /// `F-§172.8.13-gso` — All 4 CL13 GSO counters default to 0 (AtomicU64
    /// Default = 0). Relaxed loads per the §172.8.6 Σ-counter convention.
    #[test]
    fn iostats_cl13_gso_counters_default_zero() {
        let stats = IoStats::default();
        assert_eq!(stats.gso_bursts_sent.load(Ordering::Relaxed), 0);
        assert_eq!(stats.gso_segments_sent.load(Ordering::Relaxed), 0);
        assert_eq!(stats.gso_bursts_single_pkt.load(Ordering::Relaxed), 0);
        assert_eq!(stats.gso_coalesce_fallback.load(Ordering::Relaxed), 0);
    }

    /// `F-§172.8.13-gro` — `Cl14Boundary` marker forces the GRO ingress
    /// observability cluster to a 64-aligned offset. Sister-shape with
    /// `iostats_cl13_boundary_cache_line_aligned` (modulo check + first-field
    /// contiguity catch).
    #[test]
    fn iostats_cl14_boundary_cache_line_aligned() {
        let stats = IoStats::default();
        let base_off = std::ptr::addr_of!(stats) as usize;
        let cl14_off = std::ptr::addr_of!(stats._cl14_align) as usize;
        assert_eq!(
            (cl14_off - base_off) % 64,
            0,
            "Cl14Boundary marker must start at a 64-byte-aligned offset (got {})",
            cl14_off - base_off
        );
        // Sister-shape with Cl13 test — assert the FIRST CL14 field
        // (gro_datagrams_coalesced) is at the same offset as the Cl14Boundary
        // marker (catches a field inserted BETWEEN _cl14_align and the field).
        let first_off = std::ptr::addr_of!(stats.gro_datagrams_coalesced) as usize;
        assert_eq!(
            first_off, cl14_off,
            "first CL14 field (gro_datagrams_coalesced) must start at the Cl14Boundary offset (got first={}, boundary={})",
            first_off - base_off,
            cl14_off - base_off
        );
    }

    /// `F-§172.8.13-gro` — CL14 cluster (4 × u64 = 32 B) fits in 1 cache-line
    /// (64 B). Defends against a future field insertion that would pass the
    /// `size_of <= 1408` ceiling but break the CL14-fits-1-cache-line invariant.
    /// Sister-shape with `iostats_cl13_fields_fit_single_cache_line`.
    #[test]
    fn iostats_cl14_fields_fit_single_cache_line() {
        let stats = IoStats::default();
        let base_off = std::ptr::addr_of!(stats) as usize;
        let boundary_off = std::ptr::addr_of!(stats._cl14_align) as usize - base_off;
        // Last field of the CL14 cluster (gro_short_final_segment).
        let last_field_off = std::ptr::addr_of!(stats.gro_short_final_segment) as usize - base_off;
        let cluster_span = last_field_off + std::mem::size_of::<u64>() - boundary_off;
        assert!(
            cluster_span <= 64,
            "CL14 cluster spans {cluster_span} B > 64 B (1 cache-line) ; future field insertion broke the invariant"
        );
    }

    /// `F-§172.8.13-gro` — All 4 CL14 GRO counters default to 0 (AtomicU64
    /// Default = 0). Relaxed loads per the §172.8.6 Σ-counter convention.
    #[test]
    fn iostats_cl14_gro_counters_default_zero() {
        let stats = IoStats::default();
        assert_eq!(stats.gro_datagrams_coalesced.load(Ordering::Relaxed), 0);
        assert_eq!(stats.gro_segments_received.load(Ordering::Relaxed), 0);
        assert_eq!(stats.gro_single_segment.load(Ordering::Relaxed), 0);
        assert_eq!(stats.gro_short_final_segment.load(Ordering::Relaxed), 0);
    }

    /// §172.12.6 Path A — `Cl15Boundary` marker forces the external-send
    /// observability cluster to a 64-aligned offset. Sister-shape with
    /// `iostats_cl14_boundary_cache_line_aligned` (modulo check + first-field
    /// contiguity catch).
    #[test]
    fn iostats_cl15_boundary_cache_line_aligned() {
        let stats = IoStats::default();
        let base_off = std::ptr::addr_of!(stats) as usize;
        let cl15_off = std::ptr::addr_of!(stats._cl15_align) as usize;
        assert_eq!(
            (cl15_off - base_off) % 64,
            0,
            "Cl15Boundary marker must start at a 64-byte-aligned offset (got {})",
            cl15_off - base_off
        );
        // Sister-shape with Cl14 test — assert the FIRST CL15 field
        // (external_zc_sends) is at the same offset as the Cl15Boundary marker
        // (catches a field inserted BETWEEN _cl15_align and the field).
        let first_off = std::ptr::addr_of!(stats.external_zc_sends) as usize;
        assert_eq!(
            first_off, cl15_off,
            "first CL15 field (external_zc_sends) must start at the Cl15Boundary offset (got first={}, boundary={})",
            first_off - base_off,
            cl15_off - base_off
        );
    }

    /// §172.12.6 Path A — CL15 cluster (8 × u64 = 64 B) fits in 1 cache-line
    /// (64 B) exactly. Defends against a future field insertion that would pass
    /// the `size_of <= 1408` ceiling but break the CL15-fits-1-cache-line
    /// invariant. Sister-shape with `iostats_cl14_fields_fit_single_cache_line`.
    #[test]
    fn iostats_cl15_fields_fit_single_cache_line() {
        let stats = IoStats::default();
        let base_off = std::ptr::addr_of!(stats) as usize;
        let boundary_off = std::ptr::addr_of!(stats._cl15_align) as usize - base_off;
        // Last field of the CL15 cluster (zc_token_drop_pending).
        let last_field_off = std::ptr::addr_of!(stats.zc_token_drop_pending) as usize - base_off;
        let cluster_span = last_field_off + std::mem::size_of::<u64>() - boundary_off;
        assert!(
            cluster_span <= 64,
            "CL15 cluster spans {cluster_span} B > 64 B (1 cache-line) ; future field insertion broke the invariant"
        );
    }

    /// §172.12.6 Path A — All 8 CL15 external-send counters default to 0
    /// (AtomicU64 Default = 0). Relaxed loads per the §172.8.6 Σ-counter
    /// convention.
    #[test]
    fn iostats_cl15_external_counters_default_zero() {
        let stats = IoStats::default();
        assert_eq!(stats.external_zc_sends.load(Ordering::Relaxed), 0);
        assert_eq!(stats.external_zc_pages_pinned.load(Ordering::Relaxed), 0);
        assert_eq!(stats.external_zc_pages_released.load(Ordering::Relaxed), 0);
        assert_eq!(stats.external_zc_fallback_nozc.load(Ordering::Relaxed), 0);
        assert_eq!(stats.external_register_count.load(Ordering::Relaxed), 0);
        assert_eq!(
            stats
                .external_register_high_water_mark
                .load(Ordering::Relaxed),
            0
        );
        assert_eq!(
            stats.external_send_slot_exhausted.load(Ordering::Relaxed),
            0
        );
        assert_eq!(stats.zc_token_drop_pending.load(Ordering::Relaxed), 0);
    }

    /// `F-§172.12.3.1-foundation` — `IoStatsSnapshot::load_relaxed` mirrors
    /// the 6 CL12 counters bit-for-bit (4 scalar + 2 [u32; MAX_POOL_TIERS] arrays).
    /// **B+C review M3.A5 cure** : uses distinct value-prefixes per array
    /// (100s vs 200s) so the round-trip also catches accidental swaps
    /// between the two arrays (e.g. if `std::array::from_fn` for
    /// `pool_tier_current_slots` accidentally read from
    /// `pool_tier_high_water_mark`). Cross-array invariant verified post-
    /// load.
    #[test]
    fn iostats_snapshot_cl12_round_trip() {
        let stats = IoStats::default();
        // R2-D2 cure : use `Ordering::Relaxed` consistent with the §172.8.6
        // audit convention for cumulative Σ counters (no causal dependencies
        // → Release-Acquire pairing not needed). Sister CL8 + CL10 tests
        // already use Relaxed ; this test was an outlier inconsistent with
        // both project convention AND the R1-D4-cured rustdoc.
        stats.pool_grow_events.store(7, Ordering::Relaxed);
        stats.pool_shrink_events.store(3, Ordering::Relaxed);
        stats
            .pool_pressure_triggered_shrinks
            .store(11, Ordering::Relaxed);
        stats
            .pool_shrink_wouldblock_retries
            .store(13, Ordering::Relaxed);
        // Populate distinct values per tier ordinal to detect element
        // misalignment in `std::array::from_fn` loader.
        //
        // R1-D3 cure : use OVERLAPPING values per tier so the cross-array
        // assert_ne is non-tautological. Pre-cure used current=100+i,
        // high=200+i — values differ trivially, so the assert_eq value
        // checks would catch a swap BEFORE assert_ne ever ran (assertion
        // dominance). Post-cure : current=i*2, high=i*2+1 — adjacent
        // values forces the swap detection to fire on cross-array confusion
        // even if the value-equality checks pass accidentally.
        for i in 0..crate::base::pool::MAX_POOL_TIERS {
            stats.pool_tier_current_slots[i].store(i as u32 * 2, Ordering::Relaxed);
            stats.pool_tier_high_water_mark[i].store(i as u32 * 2 + 1, Ordering::Relaxed);
        }
        let snap = IoStatsSnapshot::load_relaxed(&stats);
        assert_eq!(snap.pool_grow_events, 7);
        assert_eq!(snap.pool_shrink_events, 3);
        assert_eq!(snap.pool_pressure_triggered_shrinks, 11);
        assert_eq!(snap.pool_shrink_wouldblock_retries, 13);
        for i in 0..crate::base::pool::MAX_POOL_TIERS {
            // Cross-array swap detection FIRST (R1-D3 cure : check the
            // weaker invariant before the stronger value-equality so the
            // swap detection is observable, not dominated).
            assert_ne!(
                snap.pool_tier_current_slots[i], snap.pool_tier_high_water_mark[i],
                "pool_tier_current_slots[{i}] = pool_tier_high_water_mark[{i}] (array swap?)"
            );
            assert_eq!(
                snap.pool_tier_current_slots[i],
                i as u32 * 2,
                "pool_tier_current_slots[{i}] round-trip mismatch"
            );
            assert_eq!(
                snap.pool_tier_high_water_mark[i],
                i as u32 * 2 + 1,
                "pool_tier_high_water_mark[{i}] round-trip mismatch"
            );
        }
    }
}
