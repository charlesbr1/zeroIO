// HOT-PATH §172.11.13 — Ultra-strict mode discipline lints. Active via
// Cargo feature `ultra-strict` (CI bench-perf pipeline). Refuse compile
// sur Box collections / Vec<Box> / large stack arrays / missing inline
// sur public hot path items / needless_collect / if_then_some_else_none.
#![cfg_attr(feature = "ultra-strict", deny(clippy::box_collection))]
#![cfg_attr(feature = "ultra-strict", deny(clippy::vec_box))]
#![cfg_attr(feature = "ultra-strict", deny(clippy::large_stack_arrays))]
#![cfg_attr(feature = "ultra-strict", deny(clippy::missing_inline_in_public_items))]
#![cfg_attr(feature = "ultra-strict", deny(clippy::needless_collect))]
#![cfg_attr(feature = "ultra-strict", deny(clippy::if_then_some_else_none))]

//! §172.11.12 — HABSS v2.1-ultra-lean : Adaptive Batch Sizing (derived signals).
//!
//! HABSS is the third adaptive controller of the post-§172 triad :
//!
//! | Controller | Tunes | Signal | Section |
//! |---|---|---|---|
//! | BAIFC | `napi_busy_poll_us` (time) | p95 interarrival | §172.10.8.2 |
//! | ASBB | spin budget (time) | p95 interarrival | §172.10.10.3 + §172.11.7 |
//! | **HABSS** | **batch size (count)** | **mean EWMA interarrival** | **§172.11.12** |
//!
//! All three consume the **same F3 source** (`ArrivalStats` §172.11.5). HABSS
//! reads `mean_ns_ewma()` (the EWMA mean, NOT a quantile) because Little's
//! Law (`batch = λ × W`) requires the **mean** rate, not p50. For an
//! exponential interarrival distribution `1/p50 ≈ 1.44 λ` (biasing batch by
//! ~44 %) ; for bursty heavy-tail trading workloads the bias is even larger.
//! Distribution-conditional — see plan body §172.11.12.
//!
//! # Single-writer invariant (F9-C)
//!
//! `current_target: AtomicU16` is written **only** by the tick controller.
//! The hot path performs `load(Relaxed).clamp(cap_min, cap_max)` (defensive)
//! and ONE conditional `fetch_add(rx_saturations, 1)` when the kernel ring
//! had more entries than the target allowed (true saturation observed —
//! wire-in forward-flagged via `F-§172.11.12-iostats-cache-line-4`).
//!
//! Exception : `HFT_TIER` const-generic enables an opt-in emergency bypass
//! that lets the hot path force `current_target = cap_max` on extreme surge
//! (`cq_avail > target × 8`). The hot path and the tick path run on the
//! **same shard thread** by F9-C (the controller is `!Sync` so cross-thread
//! sharing is rejected at compile time) — the "race" is between two
//! single-thread writes interleaved by the HHTW timer-wheel yield, NOT a
//! cross-core data race. `Relaxed` ordering is therefore sufficient :
//! (a) `AtomicU16` rules out torn values inside the single-thread sequence,
//! (b) the next tick re-stabilises any transient bypass-then-tick interleaving,
//! (c) `cap_max` is the hard ceiling enforced by `current_target()` clamp on
//! the hot-path read side. The only cross-thread reader is the monitoring
//! scrape (eventually consistent, no ordering guarantee required).
//!
//! # `Send` / `!Sync` discipline
//!
//! `HabssController` is intentionally `Send` (an instance can be moved into
//! a freshly spawned shard thread at boot). It is `!Sync` via the `Cell<T>`
//! interior-mutability fields on `HabssState` — enforced at compile time by
//! `static_assertions::assert_not_impl_any!(... : Sync)`. The `!Send` brand
//! that prevents shard-thread cross-migration after boot is provided by the
//! enclosing `Shard` wrapper (per spec L23133-L23142), not by this controller.
//!
//! # Hot-path cost (claimed pre-bench)
//!
//! Estimated steady state : ~3 ns (1 atomic load + clamp + 1 mmap read on
//! `cq_ready`). Saturation : ~5 ns (+ 1 conditional `fetch_add`). HFT bypass :
//! ~7 ns (+ 1 atomic store, rare). Per-packet amortised at batch ≥ 16 :
//! ≤ 0.05 ns — claimed unmeasurable. Numbers are upper-bound budget targets ;
//! actual benches forward-flagged via `F-§172.11.14-perf-cycles-thresholds`.
//!
//! # Cold-path cost (claimed pre-bench)
//!
//! - `tick(now_us, mean_ns_ewma, sample_age_us, packets_now, sat_observed,
//!   cycles_per_pkt, cycles_age_us)` : ~5 atomic Relaxed ops + 2 Cell reads +
//!   1 division + clamp + hysteresis comparison. **Estimated** ~60 ns per
//!   call on x86_64. Called at 100 Hz on each direction × 2 instances per
//!   shard = 200 Hz total wall ⇒ ~12 µs/sec ≈ 0.0012 % CPU.
//! - `validate()` : O(field count). Cold-path, called once per boot from
//!   the wire-in caller. Per `F-§172.11.12-hot-path-wire-in` (CLOSED via
//!   saga 6b §172.11.1d.6b chunks B.1+B.2 — `UringUdpConfig.{rx,tx}_habss
//!   .validate()` chained from `UringUdpConfig::validate()`) the
//!   `UringUdpInit` boot sequence calls `cfg.validate()` and propagates
//!   any error to the orchestrator.
//!
//! # Threading model
//!
//! - **Hot path** : drain loop on a single shard thread, reads
//!   `controller.current_target()` (1 atomic load + clamp). Optionally
//!   `controller.hft_emergency_ramp(cq_avail)` on extreme surge
//!   (`HFT_TIER = true` only ; `const`-eliminated otherwise).
//! - **Tick** : the SAME shard thread, scheduled by the HHTW timer wheel
//!   (§172.8.8) at `tick_interval_us` (default 10 ms = 100 Hz). Reads
//!   `&ArrivalStats` + `&IoStats` (caller plumbs the snapshot values),
//!   writes `current_target` via `Relaxed` store. Single-writer F9-C.
//! - **Monitoring scrape** (cross-thread, eventually consistent) : reads
//!   shipped values via `current_target()` accessor or the
//!   forward-flagged `F-§172.11.12-iostats-cache-line-4` typed scrape
//!   surface. No ordering guarantee — Prometheus tolerates jitter on the
//!   order of one tick.
//!
//! # Forward-flags (consolidated)
//!
//! - `F-§172.11.12-hot-path-wire-in` (CLOSED via saga 6b §172.11.1d.6b
//!   chunks B.1+B.2+C.1+C.2+C.3) : drain loop wire-in landed in
//!   `drain_pbr_recv_cqes` (RX, C.1) + `drain_completions` (TX, C.2) ;
//!   `UringUdp` field plumbing landed via `rx_habss/tx_habss:
//!   HabssController<false>` cluster appended to `UringUdp` (B.2) ;
//!   `habss_tick` driver wired into shard runtime tick loop at
//!   `quiche_shard_runtime.rs:~1255` (C.3). The
//!   `direction_counters(stats: &IoStats) -> (&AtomicU64, &AtomicU32)`
//!   helper migration (per scope deviation #2 the controller doesn't
//!   own this routing — wire-in caller supplies) is realised via
//!   `SaturationSnapshot::observe(stats)` + `observe.rx/tx` plumbed into
//!   `HabssController::tick(.., sat_observed, ..)` from `habss_tick`.
//!   `saturation_snapshot.rs` module rustdoc explicitly cites this flag
//!   closure in its module-level docstring L3.
//! - `F-§172.11.12-iostats-cache-line-4` (~6+ anchors) : 10-field
//!   cache-line block on `IoStats` (`rx_saturations` / `tx_saturations`
//!   + observability counters). Sister-shape with the now-CLOSED
//!   `F-§172.11.4-livez-readyz-pickup` (CLOSED 2026-05-18) MonitoringState
//!   aggregation pattern (cache-line wired via Σ/MIN/MAX aggregations in
//!   `AggregateSnapshot::from_shards`).
//! - `F-§172.11.12-memfd-state` (~8+ anchors) : `Box<HabssState>` →
//!   `NonNull<HabssState>` pointing into canonical
//!   `ShardLayout.habss_rx/tx_state` memfd region. Picks up the `Drop`
//!   impl that munmaps the region.
//! - `F-§172.11.12.1-cycles-wire-in` (~4+ anchors) : drain loop hot-path
//!   instrumentation (RDTSC bracket around `drain_batch` +
//!   `record_batch` + `touch`). Sister pickup to the hot-path wire-in
//!   above.
//! - `F-§172.12.3-psi-force-cap` (forward-flag) : memory-pressure
//!   batch-size override path. Not shipped — `pub(crate)` access on
//!   `current_target` lets the PSI saga write directly without
//!   exposing a single-writer-violating public method.
//!
//! # Generalist transport applicability
//!
//! The same shape applies to any single-writer event-loop controller that
//! adapts a batch budget from a producer-rate signal : HTTP/2 server frame
//! drain, CDN edge response batcher, message broker partition consumer,
//! trading market-data shard. The hot-path / tick split + Cell-based
//! single-writer state are reusable verbatim ; only the `IoStats`-flavoured
//! counter source needs a rewire for non-Linux backends (`F-§172.11.12-iostats-cache-line-4`).
//!
//! # Scope deviations from plan body §172.11.12 (annotated below)
//!
//! 1. **Heap-backed `HabssState`** — plan body §172.11.12 sketches a
//!    memfd-backed state (`§172d.5 D4-a` hot-reload preservation via
//!    canonical `ShardLayout.habss_rx/tx_state`). The canonical
//!    `ShardLayout` does not exist yet (forward dep per
//!    `base/shard_layout.rs:27` + `base/backing.rs:217` annotations).
//!    This module ships with `Box<HabssState>` heap backing ; memfd
//!    transition is forward-flagged via `F-§172.11.12-memfd-state` →
//!    pickup with §172d.5 D4-a sister saga. The API surface (`&self`
//!    methods, `Cell<T>` interior mutability) does not change at the
//!    transition.
//!
//! 2. **Decoupled `tick` signature** — plan body §172.11.12 sketches
//!    `tick(&self, now_us, &ArrivalStats, &IoStats)` with the controller
//!    calling `arrival_stats.mean_ns_ewma()` / `stats.rx_packets.load()`
//!    / `stats.rx_saturations.fetch_sub()` itself. Shipped shape is
//!    decoupled : `tick(&self, now_us, mean_ns_ewma, sample_age_us,
//!    packets_now, sat_observed)`. Rationale : the controller has zero
//!    deps on concrete metrics types (cleaner unit-test isolation) ;
//!    the orchestration of `load + fetch_sub` is one of the caller's
//!    forward-flagged hot-path wire-in steps. Forward-flag
//!    `F-§172.11.12-hot-path-wire-in` (CLOSED via saga 6b chunks
//!    C.1+C.2+C.3 — `SaturationSnapshot::observe` does the loads,
//!    `snap.drain` does the fetch_sub pair, both orchestrated by
//!    `UringUdpBound::habss_tick`).
//!
//! 3. **`IoStats` cache-line 4 deferred** — plan body §172.11.12 spec
//!    a 64 B cache-line (10 fields : `rx_saturations` / `tx_saturations`
//!    + `rx/tx_batch_current_target` + `rx/tx_last_anchor` +
//!    `rx/tx_batch_ramp_count` + `rx/tx_shard_saturated` +
//!    `rx/tx_idle` + `rx/tx_saturated_duration_ms`). This module does
//!    not touch `IoStats` ; integration is forward-flagged via
//!    `F-§172.11.12-iostats-cache-line-4`. Pickup adds the 10 fields,
//!    wires the controller's `current_target()` / observability state
//!    into the shard scrape surface.
//!
//! 4. **Tests scope-reduced** — plan body §172.11.12 specs 26 tests
//!    (14 unit + 3 integration + 3 loom + 2 property + 4 benchmarks).
//!    Shipped : 41 unit tests covering all `tick` branches +
//!    `current_target` invariant + HFT bypass + cycles factor lookup +
//!    `HabssConfig::validate` + `CyclesFactorThresholds::validate` +
//!    H-2 rate-limit post-branch + H-5 gradual decay. Integration /
//!    loom / property / benchmark tests forward-flagged with the wire-in
//!    sagas (real shard runtime + IoStats integration required).
//!
//! 5. **Stale-signal gradual decay (H-5 fix)** — plan body §172.11.12
//!    spec L23404-L23413 prescribes an immediate collapse to `cap_min`
//!    when `sample_age_us > mean_signal_age_max_us`. Shipped shape
//!    instead applies a gradual ×3/4 decay per stale tick floored at
//!    `cap_min` to avoid batch-size flapping when a healthy signal goes
//!    transiently stale (e.g. burst-then-idle) — spec collapse caused
//!    visible oscillation pre-fix. Convergence to cap_min in ~12 ticks
//!    (~120 ms at 100 Hz) for a 200 → 4 collapse, well below typical
//!    scrape interval.
//!
//! 6. **Heap-backed `Box<HabssConfig>` vs spec `Arc<HabssConfig>`** —
//!    plan body §172.11.12 spec L23133 holds the config as
//!    `Arc<HabssConfig>` to share between `rx_habss` and `tx_habss`
//!    controllers. Shipped uses owned `HabssConfig` per controller
//!    because the config is `Clone` and the per-shard hot-path wire-in
//!    can decide whether to wrap in `Arc` itself. The `Drop` impl that
//!    handles the future memfd-region `munmap` is also forward-flagged
//!    via `F-§172.11.12-memfd-state`.
//!
//! 7. **Private `Cell<T>` fields vs spec `pub` plain fields** — plan
//!    body §172.11.12 L23154-L23160 sketches `pub last_anchor: u16`,
//!    `pub was_idle: bool`, `pub last_tick_us: u64`, `pub last_tick_packets:
//!    u64` (all `pub`, plain types). Shipped : private `Cell<T>` fields
//!    with the equivalent layout (`Cell<T>` is `#[repr(transparent)]`
//!    over `T`, so memfd ABI is byte-equivalent). Rationale : private
//!    enforces that the only mutation path is via `tick()` /
//!    `hft_emergency_ramp` (single-writer F9-C). The public `pub
//!    current_target: AtomicU16` from the spec was already demoted to
//!    `pub(crate)` in the B+C bundle (H-7).

use std::cell::Cell;
use std::sync::atomic::{AtomicU16, Ordering};

use serde::{Deserialize, Serialize};

use crate::io::config::Toggle;

/// §172.11.12 — Direction tag : the same `HabssController` shape applies
/// to both RX (CQE drain) and TX (send completion) loops, but the
/// counter source is direction-specific (`stats.rx_packets` /
/// `rx_saturations` vs `tx_packets` / `tx_saturations`). Tracked here
/// so a single `tick()` body can route to the correct counters once
/// `F-§172.11.12-hot-path-wire-in` lands. (CLOSED via saga 6b chunk B.2 —
/// `UringUdp` constructs `rx_habss: HabssController<false>` with
/// `HabssDirection::Rx` + `tx_habss` with `HabssDirection::Tx` ; routing
/// realised in `mirror_habss_state_to_cl7` + `habss_tick`.)
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
#[repr(u8)]
pub enum HabssDirection {
    /// RX drain — `cq_ready()` saturation triggers `rx_saturations.fetch_add(1)`.
    Rx,
    /// TX completion drain — TX-ring full saturation triggers `tx_saturations.fetch_add(1)`.
    Tx,
}

/// §172.11.12 — Mutable controller state. Lives in a heap `Box` until
/// `F-§172.11.12-memfd-state` lands (see module-level deviation #1) ;
/// the `Drop` impl that munmaps the region is forward-flagged with that
/// pickup.
///
/// **Layout** : `#[repr(C, align(8))]` matches the canonical
/// `ShardLayout.habss_rx/tx_state` field shape so the memfd transition
/// is byte-compatible. ABI hash discipline (`F-§172.11.12-memfd-state`
/// pickup) will validate `offset_of!(ShardLayout, habss_rx_state)` +
/// `size_of::<HabssState>()` at boot via §172 D4 `compute_abi_hash`.
///
/// **Field offset table** (any field reorder breaks the canonical layout —
/// the `static_assert!` at module scope catches size changes ; this table
/// catches semantic placement drift) :
///
/// | Offset | Size | Field |
/// |---|---|---|
/// | 0 | 2 | `current_target: AtomicU16` (single-writer) |
/// | 2 | 2 | `last_anchor: Cell<u16>` (single-writer) |
/// | 4 | 1 | `was_idle: Cell<bool>` (single-writer) |
/// | 5 | 1 | `psi_force_min: Cell<bool>` (single-writer, §172.12.3.3 ; repurposed 1 B of the former 3 B pad) |
/// | 6 | 2 | `_pad: [u8; 2]` (alignment for `last_tick_us`) |
/// | 8 | 8 | `last_tick_us: Cell<u64>` (single-writer) |
/// | 16 | 8 | `last_tick_packets: Cell<u64>` (single-writer) |
/// | 24 | 16 | `saturated_since_us: Cell<Option<u64>>` (single-writer, saga 6b ; 8 B niche-tag + 8 B u64) |
/// | 40 | 4 | `batch_ramp_count: Cell<u32>` (single-writer, saga 6b) |
/// | 44 | 4 | `cumulative_saturated_ms: Cell<u32>` (single-writer, saga 6b followup ; consumes prior trailing padding) |
/// | **48** | | total ; `align_of == 8` (from `align(8)` repr attribute) |
///
/// `Cell<T>` is `#[repr(transparent)]` over `T`, so the field layout is
/// byte-equivalent to plan-body spec L23154-L23160 (which sketches plain
/// `u16` / `bool` / `u64`). Plan body's "single-writer, no atomic needed"
/// note matches the `Cell<T>` choice ; we ship `Cell` instead of plain
/// types to express the interior-mutability contract through the type
/// system rather than relying on `&mut self` discipline (which would
/// force every accessor to take `&mut`, breaking the `&self` API surface
/// the spec uses for `current_target()`).
///
/// **Single-writer invariant (F9-C)** : `current_target: AtomicU16` is
/// written only by the tick path. The hot path reads it via
/// `controller.current_target()`. The remaining fields (`Cell<T>`) are
/// shard-thread-only — `HabssController` is `!Sync` by virtue of the
/// `Cell` types, enforcing the single-thread-access invariant at compile
/// time.
#[repr(C, align(8))]
pub struct HabssState {
    /// SINGLE-WRITER : tick path stores ; hot path loads.
    /// HFT_TIER bypass exception (rare, atomic-store from hot path on
    /// extreme surge — same shard thread per F9-C, see module rustdoc).
    /// `pub(crate)` to lock the API surface — external callers go through
    /// `HabssController::current_target()` to get the clamp-on-read
    /// invariant ; raw mutation would silently break F9-C single-writer.
    pub(crate) current_target: AtomicU16,
    /// Anchor saved at idle-entry, restored at idle-exit. Cell — single-writer
    /// shard thread. `pub(crate)` so saga 6b `mirror_habss_state_to_cl7` helper
    /// can read it for the CL7 mirror cluster.
    pub(crate) last_anchor: Cell<u16>,
    /// `true` while the controller is in the idle branch (no packets observed
    /// for the last tick). `pub(crate)` for saga 6b CL7 mirror access.
    pub(crate) was_idle: Cell<bool>,
    /// §172.12.3.3 — PSI force-cap latch (`F-§172.12.3-psi-force-cap`).
    /// Set by [`note_psi_pressure`](HabssController::note_psi_pressure) from
    /// the `PoolAdaptiveController` cold tick when memory pressure exceeds
    /// `pressure_shrink_threshold_psi` ; while `true`, [`tick`](HabssController::tick)
    /// pins `current_target` to `cap_min` (drains in-flight buffers / pool
    /// backpressure), overriding the normal sizing branches. `Cell<bool>`
    /// single-writer shard thread (sister-shape with `was_idle` — both the
    /// PSI cold tick and the HABSS tick run on the SAME shard thread, F9-C).
    /// Repurposes 1 byte of the former `_pad: [u8; 3]` → zero size change.
    pub(crate) psi_force_min: Cell<bool>,
    /// L-3 explicit alignment padding — bridges `psi_force_min` (1 B at
    /// offset 5) to `last_tick_us: Cell<u64>` (8-aligned, must start at
    /// offset 8). Without this field the compiler still inserts the 2 B but
    /// the layout is implicit ; the explicit `_pad` makes the offset table
    /// in the rustdoc above mechanically verifiable.
    _pad: [u8; 2],
    /// Last tick `now_us` — used to gate the `tick_interval_us` rate limit.
    last_tick_us: Cell<u64>,
    /// Snapshot of `stats.{rx,tx}_packets` at the previous tick — used to
    /// derive `packets_delta`.
    last_tick_packets: Cell<u64>,
    /// §172.11.1d.6b — Cumulative saturation duration tracking.
    /// `Some(start_us)` when the controller is currently saturated
    /// (current_target == cap_max) ; `None` otherwise. Updated by
    /// `mirror_habss_state_to_cl7` helper at tick path. Single-writer
    /// shard thread.
    pub(crate) saturated_since_us: Cell<Option<u64>>,
    /// §172.11.1d.6b — Saturation fast-path ramp counter. Increments per
    /// tick where `sat_observed >= saturation_threshold_per_tick` triggers
    /// the ×1.5 ramp branch (tick body step 5) via `saturating_add`. Single-
    /// writer F9-C ; mirrored to `IoStats.{rx,tx}_batch_ramp_count` at cold-
    /// tick boundary by `mirror_habss_state_to_cl7` helper.
    pub(crate) batch_ramp_count: Cell<u32>,
    /// §172.11.1d.6b-followup — Lifetime cumulative saturated duration in
    /// milliseconds. Accumulates on de-saturation transitions (when
    /// `saturated_since_us` was `Some` and the controller exits saturation),
    /// adding `(now_us - start_us) / 1_000` to this counter. Single-writer
    /// shard thread (called from `compute_saturated_duration_ms`). u32 caps
    /// at ~50 days of cumulative saturation per direction (saturating_add
    /// floor) — covers typical deploy cycles ; longer-running daemons get
    /// counter saturation rather than rollover. Mirrored to
    /// `IoStats.{rx,tx}_cumulative_saturated_ms` at tick path by
    /// `mirror_habss_state_to_cl7`. Closes
    /// `F-§172.11.1d.6b-cumulative-saturation-duration-counter`.
    pub(crate) cumulative_saturated_ms: Cell<u32>,
}

// §172.11.12 H-6 — guard against field reorder that would shift offsets.
// Size + align are necessary but not sufficient checks — the offset table in
// the rustdoc above is the human-readable contract.
// §172.11.1d.6b — bump 24 → 48 B (added saturated_since_us: Cell<Option<u64>>
// = 16 B + batch_ramp_count: Cell<u32> = 4 B + 4 B alignment padding).
// §172.11.1d.6b-followup — cumulative_saturated_ms: Cell<u32> = 4 B consumes
// the prior trailing padding, so size stays 48 B (zero net bump).
const _: () = assert!(std::mem::size_of::<HabssState>() == 48);
const _: () = assert!(std::mem::align_of::<HabssState>() == 8);

impl HabssState {
    /// Constructs a fresh state with `current_target = cap_min`. Caller
    /// owns the `Box` and the `HabssController` borrows via `NonNull` /
    /// `Box::leak` once `F-§172.11.12-memfd-state` switches to memfd.
    /// L-5 : `debug_assert!(cap_min ≥ 1)` is the local belt-and-suspenders
    /// for the global `HabssConfig::validate()` invariant — without it,
    /// a misuse path that constructs `HabssState::new(0)` directly
    /// (bypassing the config layer) would still hit the lockup paths.
    pub fn new(cap_min: u16) -> Self {
        debug_assert!(
            cap_min >= 1,
            "HabssState::new : cap_min must be >= 1 (HabssConfig::validate enforces this)",
        );
        Self {
            current_target: AtomicU16::new(cap_min),
            last_anchor: Cell::new(cap_min),
            was_idle: Cell::new(false),
            // §172.12.3.3 — force-cap latch clear at boot (no pressure yet).
            psi_force_min: Cell::new(false),
            _pad: [0; 2],
            last_tick_us: Cell::new(0),
            last_tick_packets: Cell::new(0),
            // §172.11.1d.6b — CL7 mirror tracking fields, both initialized to "not yet observed".
            saturated_since_us: Cell::new(None),
            batch_ramp_count: Cell::new(0),
            // §172.11.1d.6b-followup — lifetime cumulative starts at 0.
            cumulative_saturated_ms: Cell::new(0),
        }
    }
}

// §172.11.12 M-5 — manual `Debug` impl is required because `Cell<u16>`
// derives `Debug` (good) but `AtomicU16` only has a manual impl, and the
// derived one would emit the inner UnsafeCell via `Cell::Debug`. Manual
// impl makes the formatted output a load-and-print of the current values,
// which is what the operator wants when inspecting controller state in a
// debug log.
impl std::fmt::Debug for HabssState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HabssState")
            .field(
                "current_target",
                &self.current_target.load(Ordering::Relaxed),
            )
            .field("last_anchor", &self.last_anchor.get())
            .field("was_idle", &self.was_idle.get())
            .field("psi_force_min", &self.psi_force_min.get())
            .field("last_tick_us", &self.last_tick_us.get())
            .field("last_tick_packets", &self.last_tick_packets.get())
            .finish()
    }
}

/// §172.11.12.1 — Cycles/pkt factor table consumed by `HabssController::tick`.
///
/// Maps the EWMA `cycles_per_pkt` observed by `CyclesSignal` (§172.11.12.1
/// `io::linux_uring::cycles_signal`) to a percentage multiplier applied to the
/// Little's-Law-derived raw batch target. CPU-light pipelines (UDP echo,
/// ~60 cy/pkt) get a smaller batch (latency-pref) ; CPU-heavy pipelines
/// (QUIC handshake, parsing-heavy bulk) get a larger batch to amortise
/// syscall overhead.
///
/// **Arch-specific** : x86_64 cycles (CPU clock ~3 GHz) and aarch64
/// `CNTVCT` ticks (~1 GHz on Graviton 4 ; varies per `CNTFRQ_EL0`) are
/// not directly comparable. Operators MUST tune the thresholds per
/// architecture (benchmark baseline distinct between x86_64 and aarch64).
/// See `crate::io::linux_uring::cycles_signal::CyclesSignal::read_cycles` for the
/// portability caveat.
///
/// **Default thresholds** : tuned for x86_64 baseline (~3 GHz CPU). The
/// aarch64 baseline (~1 GHz CNTVCT) needs ~3× lower thresholds.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct CyclesFactorThresholds {
    /// End of the "light" CPU profile band (cycles/pkt). Default 80
    /// (x86_64). Below this → `factor_light`.
    pub light_max: u32,
    /// End of the "normal" band (cycles/pkt). Default 150. Below this and
    /// ≥ `light_max` → `factor_normal`.
    pub normal_max: u32,
    /// End of the "moderate" band (cycles/pkt). Default 300. Below this
    /// and ≥ `normal_max` → `factor_moderate`. Above → `factor_heavy`.
    pub moderate_max: u32,
    /// Multiplier applied when cycles/pkt < `light_max`. Default 80
    /// (×0.8 — smaller batch, latency-pref).
    pub factor_light: u32,
    /// Multiplier applied in the "normal" band. Default 100 (×1.0 — neutral).
    pub factor_normal: u32,
    /// Multiplier applied in the "moderate" band. Default 130 (×1.3).
    pub factor_moderate: u32,
    /// Multiplier applied above `moderate_max`. Default 160 (×1.6 —
    /// larger batch, amortises syscall overhead on heavy CPU paths).
    pub factor_heavy: u32,
}

/// §172.11.12.1 L-9 — Neutral cycles factor (×1.0 = 100% multiplier).
/// Returned by `cycles_factor_lookup` when the cycles signal is absent
/// (`cycles_per_pkt == 0`) or stale, and by sister adaptive controllers
/// that share the same percentage-multiplier convention. Promoted to a
/// named const to avoid the magic `100` repeated in `cycles_factor_lookup`
/// + the cycles factor tests.
pub const FACTOR_NEUTRAL: u32 = 100;

impl Default for CyclesFactorThresholds {
    fn default() -> Self {
        Self {
            light_max: 80,
            normal_max: 150,
            moderate_max: 300,
            factor_light: 80,
            factor_normal: FACTOR_NEUTRAL,
            factor_moderate: 130,
            factor_heavy: 160,
        }
    }
}

impl CyclesFactorThresholds {
    /// §172.11.12 M-2 — Validate the factor table. Boot-time call from the
    /// hot-path wire-in caller — invalid config rejected at config load,
    /// not silently absorbed at tick time.
    ///
    /// # Invariants enforced
    ///
    /// - Bands strictly monotone : `light_max < normal_max < moderate_max`
    ///   (a non-monotone table would dead-code the upper bands —
    ///   `cycles_factor_lookup` falls through `<` checks in order).
    /// - Each `factor_*` ∈ [10, 1000] (×0.10 to ×10.0). Below 10 collapses
    ///   batch toward 1 even on light-CPU profiles ; above 1000 generates
    ///   `raw × factor / 100` overflow risk in pathological cases (although
    ///   `saturating_mul` absorbs it, the resulting `clamp(cap_max)` makes
    ///   the upper end of factor space behaviourally identical past a
    ///   threshold).
    ///
    /// # Errors
    ///
    /// Returns `io::ErrorKind::InvalidInput` with an explanatory message
    /// pointing at the first violated invariant. Caller is expected to
    /// log + propagate to the boot orchestrator (typical pattern :
    /// `cfg.validate().map_err(|e| BootError::Config(e))`).
    pub fn validate(&self) -> std::io::Result<()> {
        if !(self.light_max < self.normal_max && self.normal_max < self.moderate_max) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                // HOT-PATH-ALLOW: cold validate — boot-time error message
                format!(
                    "cycles_factor_thresholds bands not monotone : \
                     light_max={} < normal_max={} < moderate_max={} required",
                    self.light_max, self.normal_max, self.moderate_max,
                ),
            ));
        }
        for (name, value) in [
            ("factor_light", self.factor_light),
            ("factor_normal", self.factor_normal),
            ("factor_moderate", self.factor_moderate),
            ("factor_heavy", self.factor_heavy),
        ] {
            if !(10..=1000).contains(&value) {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    // HOT-PATH-ALLOW: cold validate — boot-time error message
                    format!(
                        "cycles_factor_thresholds.{name} = {value} \
                         outside [10, 1000] (×0.10 to ×10.0)"
                    ),
                ));
            }
        }
        Ok(())
    }
}

/// §172.11.12 — TOML-loadable HABSS configuration. Per-direction (one
/// `[uring_udp.rx_habss]` block + one `[uring_udp.tx_habss]` block in the
/// canonical config consolidée, picked up by
/// `F-§172.11.12-hot-path-wire-in`). (CLOSED via saga 6b chunk B.1 —
/// `UringUdpConfig.rx_habss/tx_habss: HabssConfig` sub-config fields with
/// `#[serde(default)]` + chained `validate()` propagation.)
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct HabssConfig {
    /// `Auto` (defaults conservateurs), `Force` (target_drain agressif typique
    /// 50 µs, op set), `Disable` (batch fixe `cap_max / 2`, mimique pre-HABSS).
    pub toggle: Toggle,
    /// Latence cible par batch drain (microsecondes). Dicte la taille via
    /// Little's Law. Trade-off global P99 vs throughput.
    pub target_drain_us: u32,
    /// Hard floor.
    pub cap_min: u16,
    /// Hard ceiling. Bounded by the kernel ring drain max (256 typical) or
    /// the AF_XDP ring cap.
    pub cap_max: u16,
    /// Pourcentage de delta requis pour mise à jour du target hors fast-path.
    /// Plus grand = plus stable mais moins reactif.
    pub hysteresis_pct: u8,
    /// Frequence tick controller en microsecondes. 10 000 = 100 Hz standard
    /// (aligne avec HHTW tick §172.8.8).
    pub tick_interval_us: u32,
    /// Au-delà de cet age, le sample mean_ns_ewma est considéré stale →
    /// fallback `cap_min`.
    pub mean_signal_age_max_us: u32,
    /// Nombre de saturations observées par tick déclenchant le fast-path
    /// multiplicative ramp ×1.5.
    pub saturation_threshold_per_tick: u32,
    /// §172.11.12.1 — Factor table mapping `CyclesSignal::cycles_per_pkt()`
    /// to a percentage multiplier (100 = neutral 1.0×) applied to the
    /// Little's-Law-derived raw target. Allows the controller to bias batch
    /// size by the *processing* profile (CPU-light / heavy) on top of the
    /// *arrival* profile (mean_ns_ewma).
    #[serde(default)]
    pub cycles_factor_thresholds: CyclesFactorThresholds,
    /// §172.11.12.1 M-3 — Au-delà de cet age, le sample
    /// `CyclesSignal::cycles_per_pkt()` est considéré stale → factor
    /// neutralisé à 100 (no scaling). Distinct from `mean_signal_age_max_us`
    /// because the cycles signal is updated by the drain hot path (every
    /// batch ~ µs cadence) whereas `mean_ns_ewma` is updated by the F3
    /// `ArrivalStats` arrival hook (every recv ~ ns cadence). Different
    /// freshness expectations.
    #[serde(default = "default_cycles_signal_age_max_us")]
    pub cycles_signal_age_max_us: u32,
}

fn default_cycles_signal_age_max_us() -> u32 {
    100_000
}

impl Default for HabssConfig {
    fn default() -> Self {
        Self {
            toggle: Toggle::Auto,
            target_drain_us: 100,
            cap_min: 4,
            cap_max: 256,
            hysteresis_pct: 25,
            tick_interval_us: 10_000,
            mean_signal_age_max_us: 100_000,
            saturation_threshold_per_tick: 3,
            cycles_factor_thresholds: CyclesFactorThresholds::default(),
            cycles_signal_age_max_us: default_cycles_signal_age_max_us(),
        }
    }
}

impl HabssConfig {
    /// §172.11.12 B-1 — Validate the configuration. Boot-time call from
    /// the hot-path wire-in caller — invalid config rejected at config
    /// load, not silently absorbed at tick time. Without this, an
    /// operator could set `cap_min: 0` and trigger several lockup paths
    /// (saturation ramp permanently stuck at 0, idle entry storing 0 into
    /// current_target, idle exit restoring 0 anchor).
    ///
    /// # Invariants enforced
    ///
    /// - `cap_min ≥ 1` (B-2 + B-3 lockup paths).
    /// - `cap_max ≥ cap_min` (band sanity ; `cap_max == cap_min` collapses
    ///   the controller to a constant batch — degenerate but well-defined).
    /// - `target_drain_us ≥ 1` (Little's Law denominator non-zero).
    /// - `tick_interval_us ≥ 1` (rate-limit denominator non-zero ; rate
    ///   limits at 0 µs degenerate to "every call processes" which the
    ///   wire-in does not expect).
    /// - `hysteresis_pct ≤ 100` (above 100 a percentage delta becomes
    ///   nonsensical ; tick would silently never update past the first
    ///   bootstrap sample).
    /// - `mean_signal_age_max_us ≥ 1` and `cycles_signal_age_max_us ≥ 1`
    ///   (a 0-µs threshold instantly ages every sample as stale).
    /// - `cycles_factor_thresholds.validate()` chained.
    ///
    /// # Errors
    ///
    /// Returns `io::ErrorKind::InvalidInput` with an explanatory message
    /// pointing at the first violated invariant (in the order listed
    /// above). Chains `cycles_factor_thresholds.validate()` last —
    /// chained error propagates verbatim. Caller is expected to log +
    /// propagate to the boot orchestrator (typical pattern :
    /// `cfg.validate().map_err(|e| BootError::Config(e))`).
    pub fn validate(&self) -> std::io::Result<()> {
        if self.cap_min == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "habss: cap_min must be ≥ 1 (cap_min=0 deadlocks the controller)",
            ));
        }
        if self.cap_max < self.cap_min {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                // HOT-PATH-ALLOW: cold validate — boot-time error message
                format!(
                    "habss: cap_max ({}) must be ≥ cap_min ({})",
                    self.cap_max, self.cap_min
                ),
            ));
        }
        if self.target_drain_us == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "habss: target_drain_us must be ≥ 1",
            ));
        }
        if self.tick_interval_us == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "habss: tick_interval_us must be ≥ 1",
            ));
        }
        if self.hysteresis_pct > 100 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                // HOT-PATH-ALLOW: cold validate — boot-time error message
                format!(
                    "habss: hysteresis_pct ({}) must be ≤ 100",
                    self.hysteresis_pct
                ),
            ));
        }
        if self.mean_signal_age_max_us == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "habss: mean_signal_age_max_us must be ≥ 1",
            ));
        }
        if self.cycles_signal_age_max_us == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "habss: cycles_signal_age_max_us must be ≥ 1",
            ));
        }
        self.cycles_factor_thresholds.validate()?;
        Ok(())
    }
}

/// §172.11.12 — Single-writer shard-local controller.
///
/// `HFT_TIER` const-generic enables an opt-in emergency-bypass path on
/// the hot side : when `cq_avail > current_target × 8` the hot path may
/// `store(cap_max)` itself instead of waiting for the next tick. Zero
/// cost on the standard tier (`HFT_TIER = false`) — the bypass body
/// is `const`-eliminated by LLVM.
///
/// # Construction
///
/// ```no_run
/// use zero_io::io::linux_uring::habss::{
///     HabssConfig, HabssController, HabssDirection,
/// };
/// let cfg = HabssConfig::default();
/// cfg.validate().unwrap();
/// let rx = HabssController::<false>::new(HabssDirection::Rx, cfg.clone());
/// let tx = HabssController::<false>::new(HabssDirection::Tx, cfg);
/// assert_eq!(rx.direction(), HabssDirection::Rx);
/// assert_eq!(tx.direction(), HabssDirection::Tx);
/// ```
///
/// # Lifecycle
///
/// - **Hot path** : `controller.current_target()` (1 atomic load + clamp).
/// - **Tick** : `controller.tick(now_us, mean_ns_ewma, sample_age_us,
///   packets_now, sat_observed, cycles_per_pkt, cycles_age_us)`.
/// - **HFT bypass** : `controller.hft_emergency_ramp(cq_avail)` returns
///   `Some(cap_max)` when triggered (only when `HFT_TIER = true`).
#[derive(Debug)]
pub struct HabssController<const HFT_TIER: bool = false> {
    cfg: HabssConfig,
    state: Box<HabssState>,
    direction: HabssDirection,
}

// `HabssState` contains `Cell<T>` → !Sync by default. `HabssController` inherits.
// Single-writer shard-thread-only invariant enforced at compile time. Removing
// these `static_assertions` would silently allow shard cross-thread sharing
// and break F9-C — keep them as the canonical invariant guard. M-3/M-4 :
// the positive `Send` invariant is also asserted so the controller can move
// into a freshly spawned shard thread at boot. The `!Send` brand that
// prevents shard-thread cross-migration after boot is provided by the
// enclosing `Shard` wrapper, NOT by HabssController itself.
static_assertions::assert_not_impl_any!(HabssState: Sync);
static_assertions::assert_not_impl_any!(HabssController<false>: Sync);
static_assertions::assert_not_impl_any!(HabssController<true>: Sync);
static_assertions::assert_impl_all!(HabssController<false>: Send);
static_assertions::assert_impl_all!(HabssController<true>: Send);

impl<const HFT_TIER: bool> HabssController<HFT_TIER> {
    /// Constructs a fresh controller. `current_target` starts at `cfg.cap_min`
    /// — the slow-path Little's Law decision converges at the second tick once
    /// `mean_ns_ewma` is `Some(_)`.
    ///
    /// **M-6 contract** : the caller MUST call `cfg.validate()` first and
    /// propagate any error to the boot orchestrator. `new` only calls
    /// `debug_assert!` for the most catastrophic invariant (`cap_min >= 1`)
    /// — full validation is not re-performed here so that a clean-config
    /// shard hot path is uncluttered. Skipping `validate()` AND passing
    /// `cap_min = 0` triggers the `debug_assert!` in debug builds and the
    /// lockup paths (B-2 / B-3) in release. The wire-in saga
    /// `F-§172.11.12-hot-path-wire-in` (CLOSED via saga 6b chunk B.1)
    /// calls `validate()` at config load before reaching `new()` —
    /// `UringUdpConfig::validate()` chains `self.{rx,tx}_habss.validate()?`
    /// per direction with disambiguating error context.
    pub fn new(direction: HabssDirection, cfg: HabssConfig) -> Self {
        debug_assert!(
            cfg.validate().is_ok(),
            "HabssController::new : caller forgot to call cfg.validate() — see M-6 contract in rustdoc",
        );
        // HOT-PATH-ALLOW: cold init — controller_new() heap alloc once at boot per direction
        let state = Box::new(HabssState::new(cfg.cap_min));
        Self {
            cfg,
            state,
            direction,
        }
    }

    /// §172.11.12 — Active direction.
    #[inline]
    pub fn direction(&self) -> HabssDirection {
        self.direction
    }

    /// §172.11.12 — Read-only access to the active config (e.g. for boot
    /// validation, monitoring scrape).
    #[inline]
    pub fn config(&self) -> &HabssConfig {
        &self.cfg
    }

    /// §172.11.12 — Read-only access to the controller state for in-crate
    /// observability scrapes / unit tests. `pub(crate)` (H-7) so external
    /// consumers cannot dereference `state.current_target.store(...)` and
    /// silently break the F9-C single-writer invariant — they go through
    /// the typed accessor `current_target()` which carries the clamp-on-read
    /// invariant. Cross-crate observability is forward-flagged via
    /// `F-§172.11.12-iostats-cache-line-4` (typed Prometheus scrape surface).
    /// `#[allow(dead_code)]` because the only current in-crate caller is
    /// the test suite ; the wire-in pickup will add a non-test caller and
    /// the attribute can drop then.
    #[inline]
    #[allow(dead_code)]
    pub(crate) fn state(&self) -> &HabssState {
        &self.state
    }

    /// §172.11.12 — Hot-path read of the current target batch size.
    ///
    /// Returns `current_target` clamped to `[cap_min, cap_max]` defensively
    /// (the tick path is the sole writer and respects the bounds, but the
    /// `HFT_TIER` bypass path or a hot-reload restore could observe a
    /// transient out-of-band value — the clamp absorbs it at zero cost
    /// post-LTO).
    ///
    /// Cost : 1 atomic load (Relaxed) + 1 clamp branch ≈ 2 ns on x86_64.
    #[inline]
    pub fn current_target(&self) -> u16 {
        self.state
            .current_target
            .load(Ordering::Relaxed)
            .clamp(self.cfg.cap_min, self.cfg.cap_max)
    }

    /// §172.12.3.3 — Raise / clear the PSI memory-pressure force-cap latch
    /// (`F-§172.12.3-psi-force-cap`).
    ///
    /// Called by the `PoolAdaptiveController` cold-tick wire-in
    /// (`base::pool::adaptive::pool_adaptive_tick`) with
    /// `high = controller.psi_pressure_high()` once per fired controller tick.
    /// While `true`, [`tick`](Self::tick) pins `current_target` to `cap_min`
    /// (drains in-flight buffers under memory pressure, overriding all sizing
    /// branches) ; `false` releases the latch so the next tick resumes normal
    /// Little's-Law sizing.
    ///
    /// `pub(crate)` (NOT `pub`) per the F9-C single-writer contract
    /// (`F-§172.12.3-psi-force-cap` : "`pub(crate)` access lets the PSI saga
    /// write directly without exposing a single-writer-violating public
    /// method"). The latch is a second control input on `current_target`, but
    /// it is written from the SAME shard thread as `tick` (both on the cold /
    /// tick path), so the single-writer-thread invariant holds. `&self`
    /// (interior `Cell` mutability ; the controller is `!Sync`).
    ///
    /// `#[cfg(feature = "pool-adaptive")]` : the sole caller is
    /// `base::pool::adaptive::pool_adaptive_tick` (the same feature). The
    /// `psi_force_min` FIELD + the `tick` injection that reads it stay
    /// always-compiled (the field is a passive repurposed pad byte, read by
    /// the always-present `tick` + `Debug` ; keeping them un-gated avoids a
    /// fragile conditional `HabssState` layout while the setter — the actual
    /// machinery — compiles out cleanly when `pool-adaptive` is off, leaving
    /// the latch permanently `false`).
    #[cfg(feature = "pool-adaptive")]
    #[inline]
    pub(crate) fn note_psi_pressure(&self, high: bool) {
        self.state.psi_force_min.set(high);
    }

    /// §172.11.12 — HFT-tier emergency hot-path ramp.
    ///
    /// On the standard tier (`HFT_TIER = false`) this is a `const`-eliminated
    /// no-op : the body returns `None` unconditionally and LLVM erases the
    /// call site post-LTO.
    ///
    /// On the HFT tier (`HFT_TIER = true`) the hot path may invoke this
    /// helper after a CQE-drain decision : when `cq_avail > current × 8`
    /// (extreme surge), the helper stores `cap_max` directly so the next
    /// drain iteration uses the full capacity without waiting for the
    /// 10 ms tick.
    ///
    /// Cost on HFT tier : 1 atomic load + 1 atomic store (worst case) +
    /// branch — typically ≤ 5 ns. The brief tick↔hot writer race is
    /// correctness-safe (no torn `AtomicU16`, next tick re-stabilises,
    /// `cap_max` is the hard ceiling).
    #[inline]
    pub fn hft_emergency_ramp(&self, cq_avail: usize) -> Option<u16> {
        if !HFT_TIER {
            return None;
        }
        let current = self.state.current_target.load(Ordering::Relaxed);
        if cq_avail > (current as usize).saturating_mul(8) {
            self.state
                .current_target
                .store(self.cfg.cap_max, Ordering::Relaxed);
            Some(self.cfg.cap_max)
        } else {
            None
        }
    }

    /// §172.11.12.1 — Lookup the cycles-factor multiplier for the slow path.
    ///
    /// Returns the percentage multiplier (100 = neutral 1.0×) that scales
    /// the Little's-Law-derived raw target. Returns 100 (neutral) when the
    /// signal is absent (`cycles_per_pkt == 0`) or stale
    /// (`cycles_age_us > cycles_signal_age_max_us`) — both cases collapse
    /// to "no observation", letting the controller fall back to the pure
    /// arrival-rate decision. Distinct staleness threshold from
    /// `mean_signal_age_max_us` (M-3 fix : the cycles signal is updated
    /// every drain batch ~ µs cadence whereas `mean_ns_ewma` is updated
    /// every recv ~ ns cadence).
    ///
    /// # Contract (B+C M-5 fix)
    ///
    /// Caller MUST have called `cfg.validate()` at config load (this is
    /// `debug_assert!`-checked in `HabssController::new`). This method
    /// **assumes** the `CyclesFactorThresholds` invariants hold :
    /// `light_max < normal_max < moderate_max` strictly monotone, each
    /// `factor_*` ∈ [10, 1000]. With a corrupted in-memory config that
    /// somehow bypassed validate (memfd corruption, hot-reload restore
    /// from a broken snapshot), the `if/else if/else` chain silently
    /// dead-codes the upper bands — release builds carry NO defensive
    /// in-lookup guard per project guidelines §0.1 ("no error handling for cases
    /// that can't happen"). The single-writer F9-C invariant is the
    /// canonical path that prevents this from happening.
    #[inline]
    fn cycles_factor_lookup(&self, cycles_per_pkt: u32, cycles_age_us: u32) -> u32 {
        if cycles_per_pkt == 0 || cycles_age_us > self.cfg.cycles_signal_age_max_us {
            return FACTOR_NEUTRAL;
        }
        let t = &self.cfg.cycles_factor_thresholds;
        if cycles_per_pkt < t.light_max {
            t.factor_light
        } else if cycles_per_pkt < t.normal_max {
            t.factor_normal
        } else if cycles_per_pkt < t.moderate_max {
            t.factor_moderate
        } else {
            t.factor_heavy
        }
    }

    /// §172.11.12 + §172.11.12.1 — Cold-path tick (~100 Hz, called from
    /// the HHTW timer wheel §172.8.8). Single-writer shard-thread
    /// invariant : `tick` is the sole writer of `current_target` (modulo
    /// the rare `HFT_TIER` bypass).
    ///
    /// # Inputs (terse — per scope deviation #2 the caller plumbs values)
    ///
    /// - `now_us` — monotonic timestamp (µs).
    /// - `mean_ns_ewma` — `ArrivalStats::mean_ns_ewma()` ; `None` during bootstrap.
    /// - `sample_age_us` — `arrival_stats.sample_age_us(now_us)`.
    /// - `packets_now` — direction-specific `IoStats::{rx,tx}_packets.load(Relaxed)`.
    /// - `sat_observed` — direction-specific `IoStats::{rx,tx}_saturations.load(Relaxed)` ;
    ///   caller **MUST** `fetch_sub(sat_observed)` after this call (H-4 contract ;
    ///   typed `SaturationSnapshot` enforcement closed by saga 6b
    ///   `F-§172.11.12-hot-path-wire-in` (CLOSED) — `SaturationSnapshot::observe`
    ///   does the loads, `snap.drain` does the fetch_sub pair, both
    ///   orchestrated by `UringUdpBound::habss_tick`).
    /// - `cycles_per_pkt` — `CyclesSignal::cycles_per_pkt()` ; `0` = no observation.
    /// - `cycles_age_us` — `CyclesSignal::age_us(now_us)` ;
    ///   `> cycles_signal_age_max_us` = stale (factor neutral).
    ///
    /// # Decision tree (priority order)
    ///
    /// 1. Rate limit — skip if `now_us - last_tick_us < tick_interval_us`.
    /// 2. `Toggle::Disable` — clamp target to `cap_max / 2` (mimics pre-HABSS).
    /// 3. Idle detection — `packets_delta == 0` → save anchor + cap_min.
    /// 4. Idle exit — was idle, packets resumed → restore anchor.
    /// 5. Saturation fast-path — `sat_observed >= threshold` → ×1.5 ramp.
    /// 6. Slow path — Little's Law `raw_arrival = target_drain_us × 1000 / mean_ns`
    ///    scaled by the cycles factor (`raw_arrival × factor / 100`)
    ///    clamped + hysteresis ≥ `hysteresis_pct`. §172.11.12.1.
    // §172.11.12 + §172.11.12.1 scope deviation #2 : decoupled signature
    // takes pre-extracted metric values (vs the spec `&ArrivalStats /
    // &IoStats / &CyclesSignal`). 7 args is the explicit decoupling cost ;
    // the alternative (boxed `TickInputs` struct) adds an allocation /
    // indirection without removing the underlying coupling. L-11 :
    // consolidation to a typed `TickInputs { ... }` struct (zero-alloc,
    // stack-only) is forward-flagged with `F-§172.11.12-hot-path-wire-in`
    // — the wire-in caller is the canonical site to introduce the typed
    // wrapper because it owns the `&IoStats` plumbing that determines
    // the snapshot/fetch_sub atomicity contract. (Saga 6b CLOSED the
    // `F-§172.11.12-hot-path-wire-in` flag via `SaturationSnapshot` typed
    // wrapper but kept the per-tick arg list on `tick()` itself — the
    // wrapper exists for the `(rx, tx) saturation pair` atomicity contract,
    // not for the broader `TickInputs` struct refactor which remains
    // out-of-scope for v1.)
    #[allow(clippy::too_many_arguments)]
    pub fn tick(
        &self,
        now_us: u64,
        mean_ns_ewma: Option<u32>,
        sample_age_us: u32,
        packets_now: u64,
        sat_observed: u32,
        cycles_per_pkt: u32,
        cycles_age_us: u32,
    ) {
        // 1. Rate-limit gate.
        if now_us.saturating_sub(self.state.last_tick_us.get()) < self.cfg.tick_interval_us as u64 {
            return;
        }
        self.state.last_tick_us.set(now_us);

        // 1b. §172.12.3.3 — PSI force-cap latch (`F-§172.12.3-psi-force-cap`).
        // When the `PoolAdaptiveController` observed memory pressure on its
        // cold tick it raised this latch via `note_psi_pressure(true)` ; pin
        // the batch target to `cap_min` to shed in-flight buffers and drain
        // pool backpressure. Takes precedence over EVERY sizing branch below
        // (incl. `Toggle::Disable`) — memory pressure is the critical signal.
        // A bare 1 Hz direct write to `current_target` would be re-raised by
        // THIS ~100 Hz tick under high arrival, so the latch (respected here)
        // is the only non-no-op closure. Single-writer F9-C preserved :
        // `note_psi_pressure` runs on the SAME shard thread (cold tick) as
        // this tick. Cleared by `note_psi_pressure(false)` when pressure
        // recedes → next tick resumes normal sizing. `last_tick_packets` is
        // kept fresh so the resumed tick's `packets_delta` is per-interval-
        // accurate (no inflated delta spanning the forced interval).
        if self.state.psi_force_min.get() {
            self.state.last_tick_packets.set(packets_now);
            self.state
                .current_target
                .store(self.cfg.cap_min, Ordering::Relaxed);
            return;
        }

        // 2. Toggle::Disable — bypass Little's Law entirely.
        if matches!(self.cfg.toggle, Toggle::Disable) {
            let pinned = self.cfg.cap_max / 2;
            self.state
                .current_target
                .store(pinned.max(self.cfg.cap_min), Ordering::Relaxed);
            return;
        }

        // Derive packets_delta — saturating_sub absorbs counter wrap (~580 yr
        // at 1 ns/event, defensive against shard-restart restored counter
        // mismatch).
        let last_packets = self.state.last_tick_packets.get();
        let packets_delta = packets_now.saturating_sub(last_packets);
        self.state.last_tick_packets.set(packets_now);

        // 3. Idle detection — no packets this tick.
        if packets_delta == 0 {
            if !self.state.was_idle.get() {
                // Transition to idle : save current target as anchor.
                let current = self.state.current_target.load(Ordering::Relaxed);
                self.state.last_anchor.set(current);
                self.state.was_idle.set(true);
            }
            self.state
                .current_target
                .store(self.cfg.cap_min, Ordering::Relaxed);
            return;
        }

        // 4. Idle exit — activity resumed → restore anchor instant.
        if self.state.was_idle.get() {
            let anchor = self.state.last_anchor.get().max(self.cfg.cap_min);
            self.state.current_target.store(anchor, Ordering::Relaxed);
            self.state.was_idle.set(false);
            return;
        }

        // 5. Saturation fast-path — multiplicative ×1.5 ramp clamped to
        // cap_max. M-1 : `/ 2` instead of `saturating_div(2)` per spec
        // L23398 (project guidelines §0.1 — no defensive guard for the const-2
        // divisor that can never be zero). B-2 : the `.max(cap_min)` floor
        // depends on `HabssConfig::validate()` enforcing `cap_min ≥ 1`
        // (B-1) — without that, an operator-set `cap_min == 0` collapsed
        // the ramp permanently to 0 even on observed saturations.
        if sat_observed >= self.cfg.saturation_threshold_per_tick {
            // §172.11.1d.6b — Bump ramp counter for CL7 mirror observability.
            // Single-writer F9-C (tick path is sole writer of batch_ramp_count) ;
            // saturating_add prevents silent overflow at u32::MAX (~4.3 billion
            // ramps, unreachable in production).
            self.state
                .batch_ramp_count
                .set(self.state.batch_ramp_count.get().saturating_add(1));
            let current = self.state.current_target.load(Ordering::Relaxed) as u32;
            let ramped = (current.saturating_mul(3) / 2).min(self.cfg.cap_max as u32) as u16;
            self.state
                .current_target
                .store(ramped.max(self.cfg.cap_min), Ordering::Relaxed);
            return;
        }

        // 6. Slow path — Little's Law anchor with mean EWMA.
        let Some(mean_ns) = mean_ns_ewma else {
            // Bootstrap : ArrivalStats not yet sampled. Stay at cap_min.
            // H-5 : abrupt collapse to cap_min on bootstrap is acceptable
            // (one-shot, immediately followed by slow path on next tick
            // once `mean_ns_ewma` returns `Some(_)`) — distinct from the
            // stale-signal branch which collapses on EVERY tick while the
            // signal stays stale, hence the separate hysteresis treatment
            // below.
            self.state
                .current_target
                .store(self.cfg.cap_min, Ordering::Relaxed);
            return;
        };
        if sample_age_us > self.cfg.mean_signal_age_max_us {
            // H-5 : Stale signal — apply gradual decay (×3/4 per tick floored
            // at cap_min) instead of abrupt collapse to cap_min. A signal
            // that goes stale at target=200 (e.g. burst of 10K pps then
            // sudden idle) flapped to cap_min=4 on the very first stale tick
            // pre-fix, then ramped back via slow path the next tick — visible
            // batch-size oscillation. The decay path preserves throughput
            // while ArrivalStats reseeds. Convergence to cap_min in ~12 ticks
            // (~120 ms at 100 Hz) for a 200 → 4 collapse, well below the
            // typical scrape interval (~30 s).
            let current = self.state.current_target.load(Ordering::Relaxed);
            let decayed = current.saturating_sub(current / 4).max(self.cfg.cap_min);
            self.state.current_target.store(decayed, Ordering::Relaxed);
            return;
        }

        // raw_arrival = (target_drain_us × 1000) / max(mean_ns_ewma, 1)
        // — division-safe via .max(1), saturating_mul absorbs target_drain
        // overflow (4 G µs × 1000 fits u64 trivially).
        let raw_arrival =
            (self.cfg.target_drain_us as u64).saturating_mul(1000) / (mean_ns as u64).max(1);

        // §172.11.12.1 M-10 — apply cycles/pkt factor BEFORE the cap_max
        // clamp (scale-then-clamp ordering). Heavy CPU profile is allowed
        // to push to cap_max even when the raw arrival rate alone wouldn't
        // reach it (operator opted in to the scale-up tier). Reverse order
        // (clamp-then-scale) would silently drop heavy-tier amortisation
        // gains.
        let factor = self.cycles_factor_lookup(cycles_per_pkt, cycles_age_us);
        let scaled = raw_arrival.saturating_mul(factor as u64) / 100;
        let clamped =
            (scaled.min(u16::MAX as u64) as u16).clamp(self.cfg.cap_min, self.cfg.cap_max);
        let current = self.state.current_target.load(Ordering::Relaxed);

        // Hysteresis — ignore deltas smaller than `hysteresis_pct`.
        // H-1 : early-return guard (current == 0) handles divide-by-zero
        // ; the `.max(1)` on the denominator was redundant per project guidelines
        // §0.1. With `HabssConfig::validate()` (B-1) enforcing
        // `cap_min ≥ 1`, the `current == 0` branch is itself dead under
        // valid config — kept as a defence-in-depth against a hypothetical
        // future invariant breach (e.g. memfd corruption restoring 0).
        if current == 0 {
            self.state.current_target.store(clamped, Ordering::Relaxed);
            return;
        }
        let delta_pct = (clamped.abs_diff(current) as u32 * 100) / current as u32;
        if delta_pct >= self.cfg.hysteresis_pct as u32 {
            self.state.current_target.store(clamped, Ordering::Relaxed);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg_with(toggle: Toggle, target_drain_us: u32) -> HabssConfig {
        HabssConfig {
            toggle,
            target_drain_us,
            ..Default::default()
        }
    }

    fn fresh<const HFT: bool>() -> HabssController<HFT> {
        HabssController::<HFT>::new(HabssDirection::Rx, HabssConfig::default())
    }

    /// Helper : drives the rate-limit gate forward by `tick_interval_us` so
    /// successive `tick` calls in tests are not rate-limited.
    fn advance_tick(now_us: &mut u64, cfg: &HabssConfig) {
        *now_us = now_us.saturating_add(cfg.tick_interval_us as u64 + 1);
    }

    // ─── 1. Bootstrap — ArrivalStats not yet sampled ───────────────

    #[test]
    fn bootstrap_uses_cap_min() {
        let c = fresh::<false>();
        // Skip rate-limit gate by starting `last_tick_us = 0` (default).
        let now_us = c.cfg.tick_interval_us as u64 + 1;
        c.tick(now_us, None, 0, 1, 0, 0, 0);
        // L-3 : verify all expected side-effects, not just the visible target.
        assert_eq!(c.current_target(), c.cfg.cap_min);
        assert_eq!(c.state().last_tick_us.get(), now_us);
        assert_eq!(c.state().last_tick_packets.get(), 1);
        assert!(!c.state().was_idle.get());
    }

    // ─── 2. Slow path — Little's Law correctness ───────────────────

    #[test]
    fn littles_law_target_matches_formula() {
        let c = fresh::<false>();
        let mut now_us = 0u64;
        // mean=1µs, target_drain=100µs → batch = 100_000 / 1000 = 100.
        // Bootstrap: first tick has packets_now=1, mean=Some, slow path runs,
        // current=cap_min(4), clamped=100. Hysteresis: |100-4|/4 = 2400% ≥ 25
        // → store 100. Cycles signal (0, 0) = neutral factor 100 ×.
        advance_tick(&mut now_us, &c.cfg);
        c.tick(now_us, Some(1000), 0, 1, 0, 0, 0);
        assert_eq!(c.current_target(), 100);
    }

    #[test]
    fn clamp_high_rate() {
        let c = fresh::<false>();
        let mut now_us = 0u64;
        advance_tick(&mut now_us, &c.cfg);
        // mean=100ns → raw = 100_000 / 100 = 1000 → clamped to cap_max=256.
        c.tick(now_us, Some(100), 0, 1, 0, 0, 0);
        assert_eq!(c.current_target(), c.cfg.cap_max);
    }

    #[test]
    fn clamp_low_rate() {
        let c = fresh::<false>();
        let mut now_us = 0u64;
        advance_tick(&mut now_us, &c.cfg);
        // mean=1s=1_000_000_000ns → raw = 100_000 / 1_000_000_000 = 0
        // → clamped to cap_min=4.
        c.tick(now_us, Some(1_000_000_000), 0, 1, 0, 0, 0);
        assert_eq!(c.current_target(), c.cfg.cap_min);
    }

    // ─── 3. Hysteresis ─────────────────────────────────────────────

    #[test]
    fn hysteresis_blocks_small_delta() {
        let c = fresh::<false>();
        let mut now_us = 0u64;
        // Establish target=100 at first tick.
        advance_tick(&mut now_us, &c.cfg);
        c.tick(now_us, Some(1000), 0, 1, 0, 0, 0);
        assert_eq!(c.current_target(), 100);
        // Second tick : mean=1100ns → raw = 90 → delta = 10% < 25% → no update.
        advance_tick(&mut now_us, &c.cfg);
        c.tick(now_us, Some(1100), 0, 2, 0, 0, 0);
        assert_eq!(c.current_target(), 100);
    }

    #[test]
    fn hysteresis_allows_large_delta() {
        let c = fresh::<false>();
        let mut now_us = 0u64;
        // Establish target=100.
        advance_tick(&mut now_us, &c.cfg);
        c.tick(now_us, Some(1000), 0, 1, 0, 0, 0);
        assert_eq!(c.current_target(), 100);
        // Second tick : mean=2000ns → raw = 50 → delta = 50% ≥ 25% → update.
        advance_tick(&mut now_us, &c.cfg);
        c.tick(now_us, Some(2000), 0, 2, 0, 0, 0);
        assert_eq!(c.current_target(), 50);
    }

    // ─── 4. Saturation ramp ────────────────────────────────────────

    #[test]
    fn saturation_ramp_multiplicative() {
        let c = fresh::<false>();
        let mut now_us = 0u64;
        // Establish target=100 first.
        advance_tick(&mut now_us, &c.cfg);
        c.tick(now_us, Some(1000), 0, 1, 0, 0, 0);
        assert_eq!(c.current_target(), 100);
        // sat_observed = 3 (default threshold) → 100 × 1.5 = 150.
        advance_tick(&mut now_us, &c.cfg);
        c.tick(now_us, Some(1000), 0, 2, 3, 0, 0);
        assert_eq!(c.current_target(), 150);
    }

    // ─── 5. Idle detection ─────────────────────────────────────────

    #[test]
    fn idle_detection_caps_to_cap_min_and_records_anchor() {
        let c = fresh::<false>();
        let mut now_us = 0u64;
        // Establish target=100 (anchor candidate).
        advance_tick(&mut now_us, &c.cfg);
        c.tick(now_us, Some(1000), 0, 1, 0, 0, 0);
        assert_eq!(c.current_target(), 100);
        // Idle tick : packets_now == previous (delta=0) → cap_min + was_idle.
        advance_tick(&mut now_us, &c.cfg);
        c.tick(now_us, Some(1000), 0, 1, 0, 0, 0);
        assert_eq!(c.current_target(), c.cfg.cap_min);
        assert_eq!(c.state().last_anchor.get(), 100);
        assert!(c.state().was_idle.get());
    }

    #[test]
    fn idle_exit_restores_anchor() {
        let c = fresh::<false>();
        let mut now_us = 0u64;
        // Establish target=100.
        advance_tick(&mut now_us, &c.cfg);
        c.tick(now_us, Some(1000), 0, 1, 0, 0, 0);
        // Enter idle.
        advance_tick(&mut now_us, &c.cfg);
        c.tick(now_us, Some(1000), 0, 1, 0, 0, 0);
        assert_eq!(c.current_target(), c.cfg.cap_min);
        assert!(c.state().was_idle.get());
        // Idle exit : packets_now > previous → restore anchor=100.
        advance_tick(&mut now_us, &c.cfg);
        c.tick(now_us, Some(1000), 0, 5, 0, 0, 0);
        assert_eq!(c.current_target(), 100);
        assert!(!c.state().was_idle.get());
    }

    // ─── 6. Stale signal ───────────────────────────────────────────

    #[test]
    fn signal_stale_falls_back_to_cap_min() {
        let c = fresh::<false>();
        let mut now_us = 0u64;
        advance_tick(&mut now_us, &c.cfg);
        // sample_age_us > cfg.mean_signal_age_max_us → stale → cap_min.
        c.tick(
            now_us,
            Some(1000),
            c.cfg.mean_signal_age_max_us + 1,
            1,
            0,
            0,
            0,
        );
        assert_eq!(c.current_target(), c.cfg.cap_min);
    }

    // ─── 7. Toggle::Disable ────────────────────────────────────────

    #[test]
    fn disable_toggle_pins_to_cap_max_half() {
        let cfg = cfg_with(Toggle::Disable, 100);
        let c = HabssController::<false>::new(HabssDirection::Rx, cfg);
        let mut now_us = 0u64;
        advance_tick(&mut now_us, &c.cfg);
        // Even with healthy signal, Disable bypasses Little's Law.
        c.tick(now_us, Some(1000), 0, 1, 0, 0, 0);
        assert_eq!(c.current_target(), c.cfg.cap_max / 2);
    }

    // ─── 8. Toggle::Force ──────────────────────────────────────────

    #[test]
    fn force_toggle_runs_littles_law_with_aggressive_target() {
        let cfg = cfg_with(Toggle::Force, 50); // 50 µs aggressive target.
        let c = HabssController::<false>::new(HabssDirection::Rx, cfg);
        let mut now_us = 0u64;
        advance_tick(&mut now_us, &c.cfg);
        // mean=1µs, target_drain=50µs → batch = 50_000 / 1000 = 50.
        c.tick(now_us, Some(1000), 0, 1, 0, 0, 0);
        assert_eq!(c.current_target(), 50);
    }

    // ─── 9. Tick rate limit ────────────────────────────────────────

    #[test]
    fn tick_rate_limit_blocks_back_to_back_calls() {
        let c = fresh::<false>();
        let now_us = c.cfg.tick_interval_us as u64 + 1;
        c.tick(now_us, Some(1000), 0, 1, 0, 0, 0);
        let target_after_first = c.current_target();
        assert_eq!(target_after_first, 100);
        // Same now_us → rate-limit gate blocks → no state mutation.
        c.tick(now_us, Some(100), 0, 1000, 999, 0, 0); // saturation that WOULD ramp.
        assert_eq!(c.current_target(), target_after_first);
    }

    // ─── 10. HFT_TIER bypass ───────────────────────────────────────

    #[test]
    fn hft_bypass_const_off_returns_none() {
        let c = fresh::<false>();
        // HFT_TIER = false → returns None unconditionally, no state mutation.
        let target_before = c.current_target();
        let bypass = c.hft_emergency_ramp(usize::MAX);
        assert!(bypass.is_none());
        assert_eq!(c.current_target(), target_before);
    }

    #[test]
    fn hft_bypass_on_extreme_surge_stores_cap_max() {
        let c = fresh::<true>();
        // current_target = cap_min = 4. cq_avail = 4 × 8 + 1 = 33 → extreme surge.
        let bypass = c.hft_emergency_ramp(33);
        assert_eq!(bypass, Some(c.cfg.cap_max));
        assert_eq!(c.current_target(), c.cfg.cap_max);
    }

    #[test]
    fn hft_bypass_below_threshold_no_op() {
        let c = fresh::<true>();
        let target_before = c.current_target();
        // current_target = 4, threshold = 4 × 8 = 32. cq_avail = 32 → NOT > 32.
        let bypass = c.hft_emergency_ramp(32);
        assert!(bypass.is_none());
        assert_eq!(c.current_target(), target_before);
    }

    // ─── 11. Layout invariant ──────────────────────────────────────

    #[test]
    fn habss_state_size_align_match_canonical() {
        // Match `ShardLayout.habss_rx/tx_state` field layout for future
        // F-§172.11.12-memfd-state ABI hash discipline.
        // §172.11.1d.6b — bumped 24 → 48 B (added saturated_since_us:
        // Cell<Option<u64>> = 16 B + batch_ramp_count: Cell<u32> = 4 B +
        // 4 B alignment padding for u64-aligned next field).
        assert_eq!(std::mem::size_of::<HabssState>(), 48);
        assert_eq!(std::mem::align_of::<HabssState>(), 8);
    }

    // ─── 12. cap_min floor preserved on idle ───────────────────────

    #[test]
    fn idle_branch_clamps_to_cap_min_floor() {
        // Even with packets_delta=0 path, target stays >= cap_min.
        let c = fresh::<false>();
        let mut now_us = 0u64;
        advance_tick(&mut now_us, &c.cfg);
        c.tick(now_us, Some(1000), 0, 0, 0, 0, 0); // packets_delta=0 from start.
        assert_eq!(c.current_target(), c.cfg.cap_min);
        assert!(c.current_target() >= c.cfg.cap_min);
    }

    // ─── §172.11.12.1 — Cycles factor lookup tests ─────────────────

    #[test]
    fn cycles_factor_neutral_when_signal_absent() {
        // cycles_per_pkt=0 → no observation → factor 100 (neutral).
        let c = fresh::<false>();
        let mut now_us = 0u64;
        advance_tick(&mut now_us, &c.cfg);
        c.tick(now_us, Some(1000), 0, 1, 0, 0, 0);
        assert_eq!(c.current_target(), 100); // pure Little's Law, no scaling.
    }

    #[test]
    fn cycles_factor_neutral_when_signal_stale() {
        // M-2 fix : cycles_age_us > cycles_signal_age_max_us → stale →
        // factor 100. Pre-fix this test passed cycles_signal_age via
        // `mean_signal_age_max_us + 1` and only "happened to work"
        // because both default values equalled 100_000 µs (E review +
        // §172.11.12.1 B+C review M-2 sister-shape with M-3).
        let c = fresh::<false>();
        let mut now_us = 0u64;
        advance_tick(&mut now_us, &c.cfg);
        // Heavy CPU profile (300+ cy/pkt) BUT stale → ignored, factor 100.
        c.tick(
            now_us,
            Some(1000),
            0,
            1,
            0,
            500,
            c.cfg.cycles_signal_age_max_us + 1,
        );
        assert_eq!(c.current_target(), 100);
    }

    #[test]
    fn cycles_factor_light_scales_down() {
        // cycles_per_pkt=60 < light_max=80 → factor_light=80 → batch ×0.8.
        // raw=100 × 80 / 100 = 80. Hysteresis: |80-4|/4 = 1900% ≥ 25 → store 80.
        let c = fresh::<false>();
        let mut now_us = 0u64;
        advance_tick(&mut now_us, &c.cfg);
        c.tick(now_us, Some(1000), 0, 1, 0, 60, 0);
        assert_eq!(c.current_target(), 80);
    }

    #[test]
    fn cycles_factor_normal_neutral() {
        // cycles_per_pkt=120 ∈ [80, 150) → factor_normal=100 → no scaling.
        let c = fresh::<false>();
        let mut now_us = 0u64;
        advance_tick(&mut now_us, &c.cfg);
        c.tick(now_us, Some(1000), 0, 1, 0, 120, 0);
        assert_eq!(c.current_target(), 100);
    }

    #[test]
    fn cycles_factor_moderate_scales_up() {
        // cycles_per_pkt=200 ∈ [150, 300) → factor_moderate=130 → batch ×1.3.
        // raw=100 × 130 / 100 = 130.
        let c = fresh::<false>();
        let mut now_us = 0u64;
        advance_tick(&mut now_us, &c.cfg);
        c.tick(now_us, Some(1000), 0, 1, 0, 200, 0);
        assert_eq!(c.current_target(), 130);
    }

    #[test]
    fn cycles_factor_heavy_scales_aggressive() {
        // cycles_per_pkt=500 > moderate_max=300 → factor_heavy=160 → batch ×1.6.
        // raw=100 × 160 / 100 = 160.
        let c = fresh::<false>();
        let mut now_us = 0u64;
        advance_tick(&mut now_us, &c.cfg);
        c.tick(now_us, Some(1000), 0, 1, 0, 500, 0);
        assert_eq!(c.current_target(), 160);
    }

    #[test]
    fn cycles_factor_heavy_clamped_to_cap_max() {
        // mean=200ns, target_drain=100µs → raw=500. factor_heavy=160 → 800.
        // Clamped to cap_max=256.
        let c = fresh::<false>();
        let mut now_us = 0u64;
        advance_tick(&mut now_us, &c.cfg);
        c.tick(now_us, Some(200), 0, 1, 0, 500, 0);
        assert_eq!(c.current_target(), c.cfg.cap_max);
    }

    #[test]
    fn cycles_factor_threshold_boundaries() {
        // Verify boundary semantics : `< light_max` → light, `< normal_max` →
        // normal, etc. Exact boundary value goes to the NEXT tier.
        let c = fresh::<false>();
        let t = &c.cfg.cycles_factor_thresholds;

        // cycles_per_pkt = light_max (80) → falls into normal (≥ light_max).
        let mut now_us = 0u64;
        advance_tick(&mut now_us, &c.cfg);
        c.tick(now_us, Some(1000), 0, 1, 0, t.light_max, 0);
        assert_eq!(c.current_target(), 100); // factor_normal=100.

        // cycles_per_pkt = light_max - 1 (79) → falls into light.
        let c2 = fresh::<false>();
        let mut now_us2 = 0u64;
        advance_tick(&mut now_us2, &c2.cfg);
        c2.tick(now_us2, Some(1000), 0, 1, 0, t.light_max - 1, 0);
        assert_eq!(c2.current_target(), 80); // factor_light=80, raw=100 × 80 / 100.
    }

    // ─── §172.11.12 H-2 — Rate-limit gate post-branch return ─────────

    #[test]
    fn rate_limit_gate_blocks_after_saturation_branch() {
        // H-2 : verify the rate-limit gate fires even AFTER a non-Disable
        // branch has updated last_tick_us. Saturation ramp at tick 1, then
        // immediately retry at same now_us — gate must short-circuit.
        let c = fresh::<false>();
        let now_us = c.cfg.tick_interval_us as u64 + 1;
        // First tick : establish target=100 (slow path with no saturation).
        c.tick(now_us, Some(1000), 0, 1, 0, 0, 0);
        assert_eq!(c.current_target(), 100);
        // Second tick at SAME now_us with saturation that would ramp to 150 :
        // gate must block, target stays at 100.
        c.tick(now_us, Some(1000), 0, 2, 5, 0, 0);
        assert_eq!(
            c.current_target(),
            100,
            "rate-limit gate must block back-to-back saturation ramp"
        );
    }

    // ─── §172.11.12 H-5 — Stale-signal gradual decay (anti-flap) ────

    #[test]
    fn stale_signal_decays_gradually_not_collapse() {
        // H-5 : pre-fix the controller collapsed to cap_min on the very first
        // stale tick → flapping. Post-fix : ×3/4 decay per tick toward cap_min.
        let c = fresh::<false>();
        let mut now_us = 0u64;
        // Establish target=200 (mean=500ns, 100µs / 0.5µs = 200).
        advance_tick(&mut now_us, &c.cfg);
        c.tick(now_us, Some(500), 0, 1, 0, 0, 0);
        assert_eq!(c.current_target(), 200);

        // Stale tick : decayed = 200 - 200/4 = 200 - 50 = 150. NOT cap_min.
        advance_tick(&mut now_us, &c.cfg);
        c.tick(
            now_us,
            Some(500),
            c.cfg.mean_signal_age_max_us + 1,
            2,
            0,
            0,
            0,
        );
        assert_eq!(c.current_target(), 150);

        // Successive stale ticks continue decay : 150 → 113, etc.
        advance_tick(&mut now_us, &c.cfg);
        c.tick(
            now_us,
            Some(500),
            c.cfg.mean_signal_age_max_us + 1,
            3,
            0,
            0,
            0,
        );
        assert_eq!(c.current_target(), 150 - 150 / 4); // = 113
    }

    #[test]
    fn stale_signal_decay_floored_at_cap_min() {
        // H-5 floor : decay never goes below cap_min.
        let c = fresh::<false>();
        let mut now_us = 0u64;
        // Force target = cap_min directly via bootstrap path then stale tick.
        advance_tick(&mut now_us, &c.cfg);
        c.tick(
            now_us,
            Some(500),
            c.cfg.mean_signal_age_max_us + 1,
            1,
            0,
            0,
            0,
        );
        // current was cap_min=4, decayed = 4 - 1 = 3.max(4) = 4.
        assert_eq!(c.current_target(), c.cfg.cap_min);
    }

    // ─── §172.11.12 B-1 — HabssConfig::validate ──────────────────────

    #[test]
    fn validate_rejects_cap_min_zero() {
        let cfg = HabssConfig {
            cap_min: 0,
            ..Default::default()
        };
        let err = cfg.validate().unwrap_err();
        assert!(err.to_string().contains("cap_min"));
    }

    #[test]
    fn validate_rejects_cap_max_lt_cap_min() {
        let cfg = HabssConfig {
            cap_min: 100,
            cap_max: 50,
            ..Default::default()
        };
        let err = cfg.validate().unwrap_err();
        assert!(err.to_string().contains("cap_max"));
    }

    #[test]
    fn validate_rejects_target_drain_zero() {
        let cfg = HabssConfig {
            target_drain_us: 0,
            ..Default::default()
        };
        let err = cfg.validate().unwrap_err();
        assert!(err.to_string().contains("target_drain_us"));
    }

    #[test]
    fn validate_rejects_tick_interval_zero() {
        let cfg = HabssConfig {
            tick_interval_us: 0,
            ..Default::default()
        };
        let err = cfg.validate().unwrap_err();
        assert!(err.to_string().contains("tick_interval_us"));
    }

    #[test]
    fn validate_rejects_hysteresis_pct_above_100() {
        let cfg = HabssConfig {
            hysteresis_pct: 101,
            ..Default::default()
        };
        let err = cfg.validate().unwrap_err();
        assert!(err.to_string().contains("hysteresis_pct"));
    }

    #[test]
    fn validate_rejects_signal_age_zeros() {
        for cfg in [
            HabssConfig {
                mean_signal_age_max_us: 0,
                ..Default::default()
            },
            HabssConfig {
                cycles_signal_age_max_us: 0,
                ..Default::default()
            },
        ] {
            assert!(cfg.validate().is_err());
        }
    }

    #[test]
    fn validate_default_passes() {
        // Sanity : the spec-prescribed defaults must validate clean.
        HabssConfig::default().validate().unwrap();
    }

    // ─── §172.11.12.1 M-2 — CyclesFactorThresholds::validate ────────

    #[test]
    fn cycles_thresholds_validate_default_passes() {
        CyclesFactorThresholds::default().validate().unwrap();
    }

    #[test]
    fn cycles_thresholds_validate_rejects_non_monotone() {
        let t = CyclesFactorThresholds {
            light_max: 200,
            normal_max: 150, // < light_max
            moderate_max: 300,
            ..Default::default()
        };
        let err = t.validate().unwrap_err();
        assert!(err.to_string().contains("monotone"));
    }

    #[test]
    fn cycles_thresholds_validate_rejects_factor_below_floor() {
        let t = CyclesFactorThresholds {
            factor_light: 5, // below 10 floor
            ..Default::default()
        };
        let err = t.validate().unwrap_err();
        assert!(err.to_string().contains("factor_light"));
    }

    #[test]
    fn cycles_thresholds_validate_rejects_factor_above_ceiling() {
        let t = CyclesFactorThresholds {
            factor_heavy: 10_001, // above 1000 ceiling
            ..Default::default()
        };
        let err = t.validate().unwrap_err();
        assert!(err.to_string().contains("factor_heavy"));
    }

    // ─── §172.11.12.1 M-3 — Cycles staleness uses dedicated threshold ─

    // ─── §172.11.12 M-7 — Tx variant coverage ─────────────────────

    #[test]
    fn habss_direction_tx_constructs_and_round_trips() {
        // Tx variant must construct identically + accessor returns Tx.
        let c = HabssController::<false>::new(HabssDirection::Tx, HabssConfig::default());
        assert_eq!(c.direction(), HabssDirection::Tx);

        // Sanity : tick path is direction-agnostic at the controller level
        // (caller supplies counter values per direction).
        let mut now_us = 0u64;
        advance_tick(&mut now_us, &c.cfg);
        c.tick(now_us, Some(1000), 0, 1, 0, 0, 0);
        assert_eq!(c.current_target(), 100);
    }

    #[test]
    fn habss_direction_eq_and_debug() {
        // Sanity : derives compile and produce sensible output. The serde
        // round-trip is exercised by HabssConfig consumers (e.g. the
        // UringUdpConfig.rx_habss / tx_habss fields per saga 6b chunk B.1
        // wire-in — F-§172.11.12-hot-path-wire-in CLOSED).
        assert_ne!(HabssDirection::Rx, HabssDirection::Tx);
        let dbg_rx = format!("{:?}", HabssDirection::Rx);
        assert!(dbg_rx.contains("Rx"));
    }

    /// §172.11.1d.6b chunk B.2 — HabssState extension fields :
    /// saturated_since_us + batch_ramp_count Cells initialized to None/0.
    #[test]
    fn habss_state_extensions_initialized() {
        let state = HabssState::new(4);
        assert_eq!(state.saturated_since_us.get(), None);
        assert_eq!(state.batch_ramp_count.get(), 0);
    }

    /// §172.11.1d.6b chunk B.2 — tick() body step 5 saturation fast-path
    /// bumps batch_ramp_count when sat_observed >= saturation_threshold_per_tick.
    #[test]
    fn habss_tick_bumps_ramp_count_on_saturation() {
        let cfg = HabssConfig::default();
        let c = HabssController::<false>::new(HabssDirection::Rx, cfg.clone());
        let now_us = cfg.tick_interval_us as u64 + 1;
        c.tick(now_us, Some(1000), 0, 100, 0, 0, 0);
        assert_eq!(c.state().batch_ramp_count.get(), 0);
        let now2 = now_us + cfg.tick_interval_us as u64 + 1;
        c.tick(now2, Some(1000), 0, 200, 5, 0, 0); // sat=5 >= threshold=3
        assert_eq!(c.state().batch_ramp_count.get(), 1);
    }

    #[test]
    fn cycles_factor_uses_cycles_signal_age_max_us_not_mean() {
        // M-3 : cycles staleness check reads cycles_signal_age_max_us, NOT
        // mean_signal_age_max_us. Configure them to different values and
        // verify the cycles branch uses the correct one.
        let cfg = HabssConfig {
            mean_signal_age_max_us: 100_000,
            cycles_signal_age_max_us: 1_000, // much smaller cycles threshold
            ..Default::default()
        };
        let c = HabssController::<false>::new(HabssDirection::Rx, cfg);
        let mut now_us = 0u64;
        advance_tick(&mut now_us, &c.cfg);
        // cycles_age_us = 1_001 > cycles_signal_age_max_us=1_000 → factor 100.
        // sample_age_us = 0 < mean_signal_age_max_us=100_000 → arrival OK.
        // mean=1µs → raw=100. factor=100 (cycles stale) → target=100.
        c.tick(now_us, Some(1000), 0, 1, 0, 500, 1_001);
        assert_eq!(c.current_target(), 100);
    }

    // ─── §172.12.3.3 — PSI force-cap latch (F-§172.12.3-psi-force-cap) ──

    #[cfg(feature = "pool-adaptive")]
    #[test]
    fn psi_force_min_defaults_clear() {
        let c = fresh::<false>();
        assert!(!c.state().psi_force_min.get(), "latch clear at boot");
    }

    #[cfg(feature = "pool-adaptive")]
    #[test]
    fn psi_force_min_latch_pins_tick_to_cap_min() {
        let c = fresh::<false>();
        let mut now_us = 0u64;
        // Drive the target UP to cap_max via the slow path (high arrival rate).
        advance_tick(&mut now_us, &c.cfg);
        c.tick(now_us, Some(100), 0, 1, 0, 0, 0);
        assert_eq!(c.current_target(), c.cfg.cap_max, "high arrival → cap_max");
        // Raise the PSI force-cap latch — even sustained high arrival now pins
        // cap_min (memory-pressure backpressure overrides normal sizing).
        c.note_psi_pressure(true);
        advance_tick(&mut now_us, &c.cfg);
        c.tick(now_us, Some(100), 0, 1000, 0, 0, 0);
        assert_eq!(c.current_target(), c.cfg.cap_min, "latch pins cap_min");
    }

    #[cfg(feature = "pool-adaptive")]
    #[test]
    fn psi_force_min_clear_resumes_normal_sizing() {
        let c = fresh::<false>();
        let mut now_us = 0u64;
        c.note_psi_pressure(true);
        advance_tick(&mut now_us, &c.cfg);
        c.tick(now_us, Some(100), 0, 500, 0, 0, 0);
        assert_eq!(c.current_target(), c.cfg.cap_min);
        // Clear the latch → next tick resumes Little's Law. Packets must keep
        // arriving (1500 > the forced tick's 500, so packets_delta > 0) — else
        // delta == 0 is genuine idle and cap_min would be the CORRECT result
        // (the forced tick kept last_tick_packets fresh, so idle detection is
        // per-interval-accurate). With ongoing traffic, high arrival → cap_max.
        c.note_psi_pressure(false);
        advance_tick(&mut now_us, &c.cfg);
        c.tick(now_us, Some(100), 0, 1500, 0, 0, 0);
        assert_eq!(
            c.current_target(),
            c.cfg.cap_max,
            "latch cleared + ongoing traffic → normal sizing resumes"
        );
    }

    #[cfg(feature = "pool-adaptive")]
    #[test]
    fn psi_force_min_overrides_toggle_disable() {
        // Toggle::Disable normally pins cap_max/2 ; the force-cap takes
        // precedence (it is checked BEFORE the Disable branch).
        let c = HabssController::<false>::new(HabssDirection::Rx, cfg_with(Toggle::Disable, 100));
        let mut now_us = 0u64;
        c.note_psi_pressure(true);
        advance_tick(&mut now_us, &c.cfg);
        c.tick(now_us, Some(100), 0, 1, 0, 0, 0);
        assert_eq!(
            c.current_target(),
            c.cfg.cap_min,
            "force-cap precedes Toggle::Disable (memory pressure is critical)"
        );
    }

    #[cfg(feature = "pool-adaptive")]
    #[test]
    fn psi_force_min_keeps_last_tick_packets_fresh() {
        // The forced tick updates last_tick_packets so the resumed tick's
        // packets_delta is per-interval-accurate (no inflated delta spanning
        // the forced interval).
        let c = fresh::<false>();
        let mut now_us = 0u64;
        c.note_psi_pressure(true);
        advance_tick(&mut now_us, &c.cfg);
        c.tick(now_us, Some(100), 0, 500, 0, 0, 0);
        assert_eq!(
            c.state().last_tick_packets.get(),
            500,
            "forced tick keeps last_tick_packets fresh"
        );
    }
}
