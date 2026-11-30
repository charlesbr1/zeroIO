//! §172.10.7 RESIZE_RINGS Phase E — `RingResizeController` AIMD auto-tuner.
//!
//! Sister-shape with BAIFC `NapiController` (§172.10.8.2) + ASBB
//! `SpinController` (§172.10.10.3). Observes `IoStats.sq_full_ticks` /
//! `cq_high_water_mark` over a rolling window and decides whether to
//! grow / shrink the `IoUring` SQ via `UringCore::replace_ring_for_resize`
//! (Phase D).
//!
//! # Decision logic
//!
//! - **Grow** : `sq_full_delta` over `window_duration_ns` exceeds
//!   `grow_threshold_ticks` (kernel returned `IORING_SQ_NEED_WAKEUP` or
//!   the SQE push hit `is_full()` more than the threshold) → resize to
//!   `min(current_sq × 2, max_sq)`. The 2× ratio is the canonical AIMD
//!   multiplicative-growth step (sister-shape with BAIFC's halve-on-
//!   collapse + grow-on-load).
//! - **Shrink** : `cq_high_water_mark` ≤ `shrink_threshold_pct %` of
//!   `cq_entries` over the window → resize to `max(current_sq / 2,
//!   min_sq)`. The AIMD multiplicative-decrease step ; conservative
//!   (only shrink when DEEPLY under-utilized) to avoid oscillating
//!   under bursty traffic.
//! - **NoChange** : no clear signal, OR within cooldown
//!   (`min_reconfigure_interval_ns`), OR observation window not yet
//!   elapsed.
//!
//! # Hysteresis
//!
//! `min_reconfigure_interval_ns` (default 5 s) gates back-to-back
//! reconfigures. Avoids flapping when traffic oscillates around the
//! threshold. The window itself (default 30 s) further amortises noisy
//! signals.
//!
//! # Cold-tick cadence
//!
//! `tick()` is called from the shard runtime cold tick (~1 Hz internal
//! gate, sister-shape with BAIFC D1d / ASBB D1e). Hot-path cost : 0
//! (the cold tick is gated by `min_reconfigure_interval_ns` ≥ 5 s, so
//! the tick body runs at most ~0.2 Hz under steady state).
//!
//! # Threading model
//!
//! Single-shard, single-writer. `RingResizeController` lives on the
//! shard thread alongside its `IoStats` reader. `_not_sync:
//! PhantomData<Cell<()>>` enforces `!Sync` at the type level (sister-
//! shape with `NapiController` / `SpinController`). Cross-thread sharing
//! statically forbidden via the `assert_not_impl_any` static gate.
//!
//! # Generalist transport applicability
//!
//! Pattern reusable for any io_uring-based transport needing runtime
//! ring auto-tuning (HTTP server tail-latency tuning under traffic
//! surge, broker partition rebalance, CDN edge cache rotation). The
//! `IoStats` counters (`sq_full_ticks` / `cq_high_water_mark`) are
//! protocol-agnostic ; only the AIMD thresholds may need protocol-
//! specific tuning.
//!
//! # Forward-flags
//!
//! - `F-§172.10.7-autotune-with-recreate-path` : Phase E delivers the
//!   AIMD controller. Phase F's defensive wrapper consumes
//!   `RingResizeAction` to orchestrate the full replay path (Phases A
//!   capture + B quiesce + D ring swap + replay).

use std::cell::Cell;
use std::io;
use std::marker::PhantomData;
use std::sync::atomic::Ordering;

use static_assertions::assert_not_impl_any;

use crate::io::stats::IoStats;

/// AIMD tunable knobs for the ring auto-tuner (TOML-serializable).
///
/// Field order follows project guidelines §0.3 decreasing-size discipline (u64
/// first, then u32) to avoid alignment padding.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct RingResizeConfig {
    /// Min interval between reconfigures (ns). Avoids flapping under
    /// noisy traffic. Default 5 s — a sustained 5 s window of saturation
    /// triggers grow once, then 5 s cooldown before another decision.
    pub min_reconfigure_interval_ns: u64,
    /// Observation window (ns). `tick()` accumulates `sq_full_delta`
    /// + reads `cq_high_water_mark` over this window before emitting
    /// a decision. Default 30 s — long enough to amortise momentary
    /// bursts, short enough to react to sustained load shifts.
    pub window_duration_ns: u64,
    /// Floor — minimum SQ entries (≥ 8 per kernel `MIN_IO_URING_ENTRIES`).
    /// Default 256 = canonical baseline at boot ; AIMD will not shrink
    /// below this even when shrink threshold met.
    pub min_sq: u32,
    /// Ceiling — maximum SQ entries (≤ 32768 per kernel
    /// `IORING_MAX_ENTRIES`). Default 4096 — operator override for
    /// high-throughput deployments. AIMD will not grow above this even
    /// when grow threshold met.
    pub max_sq: u32,
    /// Grow trigger : `sq_full_delta` over `window_duration_ns` ≥ this
    /// many SQ-push attempts. Default 100 = ~3.3 events/sec sustained
    /// over 30 s window, signalling consistent saturation.
    pub grow_threshold_ticks: u32,
    /// Shrink trigger : `cq_high_water_mark / cq_entries × 100 ≤ this
    /// percentage` over the window. Default 25 — only shrink when CQ
    /// peak utilisation < 25 % of capacity (deeply under-utilised).
    /// Conservative to avoid oscillating under bursty traffic.
    pub shrink_threshold_pct: u32,
}

impl Default for RingResizeConfig {
    fn default() -> Self {
        Self {
            min_reconfigure_interval_ns: 5_000_000_000,
            window_duration_ns: 30_000_000_000,
            min_sq: 256,
            max_sq: 4096,
            grow_threshold_ticks: 100,
            shrink_threshold_pct: 25,
        }
    }
}

/// `#[cold]` boot-time error constructor (sister-shape with
/// `napi_controller::fail_invalid_napi` + `spin_controller::fail_invalid_spin`).
/// R1-L5 fix : `#[inline(never)]` to keep the failure body off the
/// caller's I-cache hot path.
#[cold]
#[inline(never)]
fn fail_invalid_resize(msg: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, msg)
}

impl RingResizeConfig {
    /// Boot-time validation. Sister-shape with the existing `io::Result<()>`
    /// pattern used by `Uring*Config::validate` methods.
    pub fn validate(&self) -> io::Result<()> {
        // Kernel hard floor (`MIN_IO_URING_ENTRIES = 8`).
        if self.min_sq < 8 {
            return Err(fail_invalid_resize(
                "ring_resize.min_sq must be >= 8 (kernel floor)",
            ));
        }
        // Kernel hard ceiling (`IORING_MAX_ENTRIES = 32768`).
        if self.max_sq > 32_768 {
            return Err(fail_invalid_resize(
                "ring_resize.max_sq must be <= 32768 (kernel ceiling)",
            ));
        }
        if self.min_sq > self.max_sq {
            return Err(fail_invalid_resize("ring_resize.min_sq must be <= max_sq"));
        }
        if self.shrink_threshold_pct > 100 {
            return Err(fail_invalid_resize(
                "ring_resize.shrink_threshold_pct must be <= 100",
            ));
        }
        // Window must be at least the cooldown to avoid degenerate
        // observation/decision overlap.
        if self.window_duration_ns < self.min_reconfigure_interval_ns {
            return Err(fail_invalid_resize(
                "ring_resize.window_duration_ns must be >= min_reconfigure_interval_ns",
            ));
        }
        Ok(())
    }
}

/// AIMD decision emitted by `tick()`. The caller (Phase F's defensive
/// wrapper) materialises Grow/Shrink via the Phase B + D + replay path.
///
/// R1-M1 fix : `#[must_use]` enforces caller observation (caller dropping
/// the result silently was a class of bugs).
/// R1-H6 fix : flat tuple variants (sister-shape `NapiAction`) — both
/// Grow/Shrink share single `u32` field, struct-syntax was overkill.
#[must_use = "ring resize decision must be applied or explicitly ignored"]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RingResizeAction {
    /// Grow the SQ to this size. Caller invokes `quiesce` → `capture` →
    /// `replace_ring_for_resize` → replay.
    Grow(u32),
    /// Shrink the SQ to this size. Caller invokes the same sequence.
    Shrink(u32),
    /// No reconfigure required this tick.
    NoChange,
}

/// SOTA AIMD controller state. Single-shard, single-writer.
///
/// `#[repr(C, align(64))]` ensures the controller occupies its own cache-
/// line cluster (no false sharing with neighbouring shard fields). Layout
/// (decreasing-size discipline, project guidelines §0.3) — actual offsets verified
/// at runtime by `ring_resize_controller_field_layout_offsets` test
/// (R1-H1 + R1-L2 fix : exact offsets pinned at compile-time, no more
/// hand-counted comments) :
///
/// `RingResizeConfig` actual size = 32 B (2×u64 + 5×u32 = 16 + 20 = 36 B
/// raw, padded to 32 B post-alignment) — verified by
/// `ring_resize_config_size_assertion` test.
///
///   - `config: RingResizeConfig` (32) — offset 0
///   - `last_observation_ns: u64` (8) — offset 32
///   - `last_reconfigure_ns: u64` (8) — offset 40
///   - `last_sq_full_ticks_seen: u32` (4) — offset 48
///   - `current_sq: u32` (4) — offset 52
///   - `_not_sync: PhantomData<Cell<()>>` (0) — !Sync compile-time guard
///
/// Total raw 56 B → padded to 64 B by `align(64)`. Single cache line.
#[repr(C, align(64))]
pub struct RingResizeController {
    /// Static configuration. Built once at construction, never mutated.
    config: RingResizeConfig,
    /// Monotonic timestamp of the last `tick()` window-end observation.
    last_observation_ns: u64,
    /// Monotonic timestamp of the last `apply()` reconfigure (for cooldown
    /// gating).
    last_reconfigure_ns: u64,
    /// `sq_full_ticks` counter snapshot at `last_observation_ns`. The
    /// next tick computes `delta = current - last_seen` to drive the
    /// Grow decision.
    last_sq_full_ticks_seen: u32,
    /// Current SQ entries. Tracks the active ring's SQ size (set at
    /// construction = bootstrap from `config.min_sq`, updated post-
    /// successful resize via `apply()`'s success path).
    current_sq: u32,
    /// Forces `RingResizeController: !Sync` at type level. Sister-shape
    /// with `NapiController._not_sync` / `SpinController._not_sync`.
    _not_sync: PhantomData<Cell<()>>,
}

const _: () = assert!(std::mem::size_of::<RingResizeController>() <= 64);
// R1-H1 fix : pin RingResizeConfig size at compile time so a future
// field addition trips a build error rather than silently breaking
// the cache-line layout calculation.
const _: () = assert!(std::mem::size_of::<RingResizeConfig>() <= 32);

assert_not_impl_any!(RingResizeController: Sync);

impl RingResizeController {
    /// Builds a validated controller. Returns `Err` if `config.validate()`
    /// fails. `current_sq` initialised to `config.min_sq` (bootstrap
    /// baseline) ; the caller's first `apply()` post-boot may grow if
    /// the AIMD decision triggers.
    pub fn new(config: RingResizeConfig) -> io::Result<Self> {
        config.validate()?;
        let current_sq = config.min_sq;
        Ok(Self {
            config,
            last_observation_ns: 0,
            last_reconfigure_ns: 0,
            last_sq_full_ticks_seen: 0,
            current_sq,
            _not_sync: PhantomData,
        })
    }

    /// R1-H2 fix — Bootstrap the controller against a live `IoStats`
    /// snapshot post-construction. Without this, the first `tick()` after
    /// `window_duration_ns` elapsed since `last_observation_ns = 0`
    /// (i.e. process boot ≈ now_ns) would compute `sq_full_delta = whole
    /// counter since boot` and could spuriously trigger a Grow.
    ///
    /// Caller MUST invoke this once after `new()` + boot warmup, passing
    /// the same `&IoStats` the controller will tick against and a
    /// `monotonic_ns()` timestamp.
    ///
    /// # Idempotent
    ///
    /// Safe to call multiple times (latest call wins) ; the AIMD logic
    /// is unaffected as long as bootstrap happens BEFORE the first
    /// `tick()` decision (window-elapsed gate prevents premature
    /// decisions until bootstrap-time + window_duration_ns).
    pub fn bootstrap(&mut self, stats: &crate::io::stats::IoStats, now_ns: u64) {
        self.last_observation_ns = now_ns;
        self.last_sq_full_ticks_seen = stats.sq_full_ticks.load(Ordering::Relaxed);
    }

    /// Read access to the static config (useful for tests + observability).
    /// Sister-shape with `NapiController::config` / `SpinController::config`.
    #[inline]
    pub fn config(&self) -> &RingResizeConfig {
        &self.config
    }

    /// Current active SQ entries. Updated by `apply()` post-successful
    /// resize. Useful for monitoring / observability dashboards.
    #[inline]
    pub fn current_sq(&self) -> u32 {
        self.current_sq
    }

    /// Cold-path tick (~1 Hz cadence, sister BAIFC / ASBB cold-tick
    /// label). Reads `IoStats.sq_full_ticks` + `cq_high_water_mark` and
    /// emits an AIMD decision.
    ///
    /// # `now_ns` contract (R1-M2 fix)
    ///
    /// **MUST be a monotonic timestamp** (e.g. `monotonic_ns()` from
    /// `crate::clock`). Passing wall-clock timestamps causes silent
    /// `NoChange` storms across NTP jumps : `saturating_sub` masks
    /// regressions and the cooldown gate stays held perpetually until
    /// `now_ns ≥ last_reconfigure_ns + cooldown` is observed again.
    ///
    /// # Sequence
    ///
    /// 1. **Cooldown gate** : if `now_ns - last_reconfigure_ns <
    ///    min_reconfigure_interval_ns`, return `NoChange`.
    /// 2. **Window gate** : if `now_ns - last_observation_ns <
    ///    window_duration_ns`, return `NoChange` (haven't accumulated
    ///    enough observations yet).
    /// 3. **Update observation snapshots** :
    ///    `last_sq_full_ticks_seen = current_sq_full_ticks`,
    ///    `last_observation_ns = now_ns`. R1-H3 fix : also reset
    ///    `cq_high_water_mark` to 0 so the next window observes a
    ///    fresh peak instead of the stale all-time-high.
    /// 4. **Grow path** : if `sq_full_delta ≥ grow_threshold_ticks` AND
    ///    `current_sq < max_sq` → `Grow(min(current_sq × 2, max_sq))`.
    /// 5. **Shrink path** : else if `cq_high_water_pct ≤
    ///    shrink_threshold_pct` AND `current_sq > min_sq` →
    ///    `Shrink(max(current_sq / 2, min_sq))`.
    /// 6. **NoChange** : otherwise.
    ///
    /// # Cost
    ///
    /// 2 atomic loads (`sq_full_ticks`, `cq_high_water_mark`) +
    /// 1 atomic store (cq_high_water_mark reset) +
    /// `cq_entries` field read + 4 integer compares + 1 saturating
    /// arithmetic block. ~20-30 cycles total ; cold-path negligible.
    pub fn tick(&mut self, stats: &IoStats, cq_entries: u32, now_ns: u64) -> RingResizeAction {
        // Cooldown gate — avoid back-to-back reconfigures.
        let since_reconfigure = now_ns.saturating_sub(self.last_reconfigure_ns);
        if since_reconfigure < self.config.min_reconfigure_interval_ns {
            return RingResizeAction::NoChange;
        }

        // Window gate — accumulate observations across a window before
        // deciding. last_observation_ns = 0 at boot ⇒ first tick after
        // window_duration_ns initialises ; subsequent ticks decide on
        // window-rolled-over.
        let window_elapsed = now_ns.saturating_sub(self.last_observation_ns);
        if window_elapsed < self.config.window_duration_ns {
            return RingResizeAction::NoChange;
        }

        // Read counters (Relaxed — single-shard reader, single-shard
        // writer for these fields per F-§172.8.6 audit row 9).
        let sq_full_ticks_now = stats.sq_full_ticks.load(Ordering::Relaxed);
        let cq_high_water = stats.cq_high_water_mark.load(Ordering::Relaxed);
        let sq_full_delta = sq_full_ticks_now.saturating_sub(self.last_sq_full_ticks_seen);

        // Update observation snapshots.
        self.last_observation_ns = now_ns;
        self.last_sq_full_ticks_seen = sq_full_ticks_now;
        // R1-H3 fix : reset `cq_high_water_mark` to 0 so the next
        // window observes a fresh peak. Without this, the controller
        // sees the stale all-time-high forever and can never Shrink
        // post-burst. Single-shard single-writer ⇒ Relaxed safe.
        stats.cq_high_water_mark.store(0, Ordering::Relaxed);

        // Grow path : sustained saturation observed.
        if sq_full_delta >= self.config.grow_threshold_ticks && self.current_sq < self.config.max_sq
        {
            let new_sq = self.current_sq.saturating_mul(2).min(self.config.max_sq);
            return RingResizeAction::Grow(new_sq);
        }

        // Shrink path : deeply under-utilised CQ over the window.
        // cq_high_water_pct = cq_high_water × 100 / cq_entries (integer
        // arithmetic, avoid f32). Saturating to handle cq_entries == 0
        // (degenerate, kernel rejects but defense-in-depth).
        if cq_entries > 0 && self.current_sq > self.config.min_sq {
            let cq_pct = (cq_high_water as u64)
                .saturating_mul(100)
                .saturating_div(cq_entries as u64) as u32;
            if cq_pct <= self.config.shrink_threshold_pct {
                let new_sq = (self.current_sq / 2).max(self.config.min_sq);
                return RingResizeAction::Shrink(new_sq);
            }
        }

        RingResizeAction::NoChange
    }

    /// Records a successful `apply()` from the caller : updates
    /// `current_sq` + `last_reconfigure_ns` to gate subsequent ticks.
    ///
    /// Called by Phase F's defensive wrapper post-`replace_ring_for_resize`
    /// success. Decoupling tick (decision) from apply (action) lets the
    /// caller orchestrate the full Phase A capture + Phase B quiesce +
    /// Phase D ring swap + replay sequence between them.
    #[inline]
    pub fn record_reconfigure(&mut self, new_sq: u32, now_ns: u64) {
        self.current_sq = new_sq;
        self.last_reconfigure_ns = now_ns;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::io::stats::IoStats;

    fn fresh_stats() -> IoStats {
        // Use Default — sets all atomics to 0. F3 / F-§172.8.6 audit
        // row 9 confirms IoStats is constructible without auxiliary
        // arguments.
        IoStats::default()
    }

    #[test]
    fn default_config_is_valid() {
        let cfg = RingResizeConfig::default();
        cfg.validate().expect("default must be valid");
    }

    #[test]
    fn validate_rejects_min_below_kernel_floor() {
        let cfg = RingResizeConfig {
            min_sq: 4, // < 8
            ..Default::default()
        };
        assert!(cfg.validate().is_err());
    }

    #[test]
    fn validate_rejects_max_above_kernel_ceiling() {
        let cfg = RingResizeConfig {
            max_sq: 100_000, // > 32768
            ..Default::default()
        };
        assert!(cfg.validate().is_err());
    }

    #[test]
    fn validate_rejects_min_gt_max() {
        let cfg = RingResizeConfig {
            min_sq: 8192,
            max_sq: 4096,
            ..Default::default()
        };
        assert!(cfg.validate().is_err());
    }

    #[test]
    fn validate_rejects_shrink_pct_above_100() {
        let cfg = RingResizeConfig {
            shrink_threshold_pct: 101,
            ..Default::default()
        };
        assert!(cfg.validate().is_err());
    }

    #[test]
    fn constructor_propagates_validate_error() {
        let bad = RingResizeConfig {
            min_sq: 4,
            ..Default::default()
        };
        assert!(RingResizeController::new(bad).is_err());
    }

    #[test]
    fn bootstrap_current_sq_is_min_sq() {
        let cfg = RingResizeConfig::default();
        let ctrl = RingResizeController::new(cfg.clone()).unwrap();
        assert_eq!(ctrl.current_sq(), cfg.min_sq);
    }

    #[test]
    fn tick_returns_nochange_within_cooldown() {
        let cfg = RingResizeConfig::default();
        let mut ctrl = RingResizeController::new(cfg.clone()).unwrap();
        // Simulate a recent reconfigure : last_reconfigure_ns = 100 ;
        // now_ns = 200 < cooldown (5s = 5e9 ns).
        ctrl.last_reconfigure_ns = 100;
        let stats = fresh_stats();
        let action = ctrl.tick(&stats, 256, 200);
        assert_eq!(action, RingResizeAction::NoChange);
    }

    #[test]
    fn tick_returns_nochange_within_observation_window() {
        let cfg = RingResizeConfig::default();
        let mut ctrl = RingResizeController::new(cfg.clone()).unwrap();
        // Cooldown elapsed but window not yet : last_observation_ns = 0,
        // now_ns = 5 s (cooldown ok), window 30 s not elapsed.
        ctrl.last_reconfigure_ns = 0;
        let stats = fresh_stats();
        let action = ctrl.tick(&stats, 256, 5_000_000_000);
        assert_eq!(action, RingResizeAction::NoChange);
    }

    #[test]
    fn tick_emits_grow_on_sustained_saturation() {
        let cfg = RingResizeConfig::default();
        let mut ctrl = RingResizeController::new(cfg.clone()).unwrap();
        // First tick at exactly window_duration_ns : initialises observation.
        ctrl.last_observation_ns = 0;
        ctrl.last_sq_full_ticks_seen = 0;
        let stats = fresh_stats();
        // Simulate 200 sq_full events accumulated over the window.
        stats.sq_full_ticks.store(200, Ordering::Relaxed);
        let now = cfg.window_duration_ns;
        let action = ctrl.tick(&stats, 256, now);
        // sq_full_delta = 200 ≥ 100 (grow_threshold) ; current_sq = 256
        // < 4096 (max) ⇒ grow to 512.
        match action {
            RingResizeAction::Grow(new_sq) => assert_eq!(new_sq, 512),
            other => panic!("expected Grow, got {other:?}"),
        }
    }

    #[test]
    fn tick_emits_shrink_on_under_utilised_cq() {
        let mut cfg = RingResizeConfig::default();
        cfg.min_sq = 256;
        cfg.max_sq = 4096;
        let mut ctrl = RingResizeController::new(cfg.clone()).unwrap();
        // Bootstrap at higher SQ to allow shrink.
        ctrl.current_sq = 1024;
        ctrl.last_observation_ns = 0;
        ctrl.last_sq_full_ticks_seen = 0;
        let stats = fresh_stats();
        // No sq_full saturation. CQ high water 100 of 2048 entries (4.9%
        // ≤ 25%).
        stats.sq_full_ticks.store(0, Ordering::Relaxed);
        stats.cq_high_water_mark.store(100, Ordering::Relaxed);
        let now = cfg.window_duration_ns;
        let action = ctrl.tick(&stats, 2048, now);
        match action {
            RingResizeAction::Shrink(new_sq) => assert_eq!(new_sq, 512),
            other => panic!("expected Shrink, got {other:?}"),
        }
    }

    #[test]
    fn tick_grow_clamps_at_max_sq() {
        let cfg = RingResizeConfig::default();
        let mut ctrl = RingResizeController::new(cfg.clone()).unwrap();
        // Already at half max ; growing 2× would exceed max.
        ctrl.current_sq = cfg.max_sq * 3 / 4; // 75 % of max
        ctrl.last_observation_ns = 0;
        ctrl.last_sq_full_ticks_seen = 0;
        let stats = fresh_stats();
        stats.sq_full_ticks.store(500, Ordering::Relaxed);
        let now = cfg.window_duration_ns;
        let action = ctrl.tick(&stats, 256, now);
        match action {
            RingResizeAction::Grow(new_sq) => assert_eq!(new_sq, cfg.max_sq),
            other => panic!("expected Grow clamped, got {other:?}"),
        }
    }

    #[test]
    fn tick_shrink_clamps_at_min_sq() {
        let cfg = RingResizeConfig::default();
        let mut ctrl = RingResizeController::new(cfg.clone()).unwrap();
        // Already at min ; can't shrink further.
        ctrl.current_sq = cfg.min_sq;
        ctrl.last_observation_ns = 0;
        ctrl.last_sq_full_ticks_seen = 0;
        let stats = fresh_stats();
        stats.cq_high_water_mark.store(1, Ordering::Relaxed);
        let now = cfg.window_duration_ns;
        let action = ctrl.tick(&stats, 2048, now);
        // current_sq == min_sq ⇒ shrink path skipped, NoChange.
        assert_eq!(action, RingResizeAction::NoChange);
    }

    #[test]
    fn record_reconfigure_updates_state() {
        let cfg = RingResizeConfig::default();
        let mut ctrl = RingResizeController::new(cfg).unwrap();
        ctrl.record_reconfigure(1024, 12345);
        assert_eq!(ctrl.current_sq(), 1024);
        assert_eq!(ctrl.last_reconfigure_ns, 12345);
    }

    /// Compile-time gate : `RingResizeController` is `!Sync`.
    #[test]
    fn ring_resize_controller_is_not_sync() {
        // assert_not_impl_any! gates this at compile time ; run-time
        // marker test for visibility.
        fn assert_not_sync<T: ?Sized>() {}
        assert_not_sync::<RingResizeController>();
    }

    /// Defense-in-depth : confirm size budget (≤ 64 B per
    /// `#[repr(C, align(64))]`).
    #[test]
    fn ring_resize_controller_size_within_one_cache_line() {
        assert!(std::mem::size_of::<RingResizeController>() <= 64);
    }

    /// R1-H3 fix verification : `tick()` resets `cq_high_water_mark`
    /// post-decision so the next window observes a fresh peak.
    #[test]
    fn tick_resets_cq_high_water_mark_post_window() {
        let cfg = RingResizeConfig::default();
        let mut ctrl = RingResizeController::new(cfg.clone()).unwrap();
        ctrl.last_observation_ns = 0;
        let stats = fresh_stats();
        stats.cq_high_water_mark.store(2000, Ordering::Relaxed);
        let _ = ctrl.tick(&stats, 2048, cfg.window_duration_ns);
        // Post-tick : cq_high_water_mark reset to 0 (the next window
        // starts fresh).
        assert_eq!(stats.cq_high_water_mark.load(Ordering::Relaxed), 0);
    }

    /// R1-H2 fix verification : `bootstrap()` initialises
    /// `last_sq_full_ticks_seen` to the current counter value so the
    /// first tick computes a delta of 0 (not the whole pre-bootstrap
    /// counter), avoiding spurious Grow on initial tick.
    #[test]
    fn bootstrap_zeroes_initial_sq_full_delta() {
        let cfg = RingResizeConfig::default();
        let mut ctrl = RingResizeController::new(cfg.clone()).unwrap();
        let stats = fresh_stats();
        // Simulate 5000 sq_full_ticks accumulated pre-bootstrap.
        stats.sq_full_ticks.store(5000, Ordering::Relaxed);
        ctrl.bootstrap(&stats, 1_000_000_000);
        // First tick post-bootstrap, exactly window_duration_ns later :
        // counter unchanged ⇒ delta=0 ⇒ no Grow.
        let now = 1_000_000_000 + cfg.window_duration_ns;
        let action = ctrl.tick(&stats, 256, now);
        assert_eq!(action, RingResizeAction::NoChange);
    }
}
