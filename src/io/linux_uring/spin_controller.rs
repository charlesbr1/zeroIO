//! §172.10.10.3 — ASBB (Adaptive Spin with Bounded Budget).
//!
//! Park/unpark via `submit_with_args` on `io_uring_enter` costs ~2-5 µs per
//! cycle. At 100K wakeup cycles/sec, that is 200-500 ms of CPU/sec spent in
//! kernel scheduler overhead — dominant on burst (trading peaks). ASBB
//! interposes a userspace spin phase **before** `prepare_sleep` whose
//! bounded budget adapts to four signals:
//!
//! - **Predictive** (`ArrivalStats::p95_ns`, F3) — workload cadence sets the
//!   target ceiling (`p95 / 2`).
//! - **Reactive** (`ProductivityBitmap`, F4) — empirical hit rate on the
//!   last 64 spins triggers AIMD halve on collapse.
//! - **Economic** (`spin_productive_ns - spin_bogus_ns`) — net ROI gates the
//!   AIMD additive growth.
//! - **Self-calibrating** (`EwmaNs`, F4) — measured park/unpark overhead
//!   tracks kernel scheduler behavior continuously.
//!
//! AIMD dynamics : additive increase per productive window (slow growth,
//! step `budget_step_ns`) ; multiplicative decrease (halve) on low
//! productivity (fast shrink). Inspired by TCP congestion control but
//! applied to a spin budget instead of a window — same rationale (quick
//! response down on traffic shift, slow response up to avoid over-spinning
//! during transient bursts).
//!
//! # Invariants preserved (I2 wakeup state machine)
//!
//! - Spin runs while `state == AWAKE` (no FUTEX_WAIT SQE armed during
//!   spin).
//! - Spin checks are the SAME as the pre-`prepare_sleep` gate (rings +
//!   `IORING_SQ_TASKRUN`). If either catches work, break spin → continue
//!   to drain.
//! - If budget exhausted without catching work : fall through to
//!   `prepare_sleep` (unchanged existing flow). No new states, no new
//!   CAS paths, no new wakeup channels.
//! - Dispatcher (producer) behaviour is unchanged : CAS `AWAKE→WOKEN` +
//!   `futex_wake(1)`. During spin, `state == AWAKE`, so the CAS succeeds
//!   and the wake is delivered via ring push (caught by our spin
//!   check) ; `futex_wake` becomes a no-op (no FUTEX_WAIT to wake).
//!
//! # ASBB ↔ BAIFC coupling eliminated
//!
//! ASBB consumes `&mut ArrivalStats` (F3) directly. If BAIFC is disabled
//! (kernel < 6.9 or operator-disabled), `stats.p95_ns()` returns `None`
//! ssi `samples < min_samples` — independantly of BAIFC. The defense-in-
//! depth `stats.maybe_reset(now_ns, window_ns)` at `tick` start bounds
//! histogram staleness when BAIFC is not the primary owner. No fallback
//! plumbing needed.
//!
//! # Generalist transport applicability
//!
//! The same shape applies to any wakeup-amortising spin controller in a
//! single-shard, single-writer event loop : HTTP/2 connection workers
//! delaying their `epoll_wait` park, CDN edge reverse-proxy busy-polls,
//! message-broker partition consumers spinning before futex park, trading
//! market-data shards spinning before `io_uring_enter` park. The
//! controller is intentionally agnostic of the underlying wakeup
//! primitive : the integration sketch below shows io_uring +
//! `submit_with_args` ; an `epoll_wait` or `kqueue` adapter would mirror
//! the same `record_spin` / `record_park` / `tick` triplet.
//!
//! # Hot-path cost
//!
//! - `record_spin(caught_work, spin_ns)` : zero alloc, plain
//!   `u64`/`u32` field updates + 1 `ProductivityBitmap::record` shift.
//!   Called once per spin attempt on the shard thread.
//! - `record_park(park_ns)` : single `EwmaNs::record` (shift-based).
//!   Called once per park/unpark cycle.
//! - `budget_ns()` : compare against `min_spin_ns` floor + cmov return.
//!   Called once per shard tick at the start of the spin gate.
//!
//! # Cold-path cost
//!
//! - `tick(stats, now_ns)` : 1 `maybe_reset` (1 saturating_sub + 1
//!   compare + rare reset_counters), 1 `is_confident` + 1 `recorded()
//!   < 64` gate, then a 16-bucket histogram scan via
//!   `ArrivalStats::p95_ns` if confident — total O(16) at ~100 ms (~10 Hz)
//!   cold-tick cadence ; negligible. Sister NapiController shares the
//!   same cadence label.
//!
//! # Threading model
//!
//! Single-shard, single-writer. `SpinController` lives on the shard
//! thread alongside its `ArrivalStats` (F3) and `UringCore`. No
//! atomics — all fields are plain `u32`/`u64` updated under `&mut self`.
//! Cross-thread sharing is statically forbidden via the controller's
//! own `_not_sync: PhantomData<Cell<()>>` marker (sister to
//! `ArrivalStats`'s F3 P4 invariant). `Arc<SpinController>` cross-
//! thread send fails to compile (`Cell<T>` is `!Sync` ; `PhantomData`
//! propagates the auto-trait without occupying space). Tighter than
//! borrow-rule enforcement alone.
//!
//! # Forward-flags
//!
//! - `F-§172.10.10.3-shard-tick-wire` ✅ closed FINAL via the
//!   `quiche_shard_runtime::run_shard` D1e cold tick + D3a hot path
//!   spin gate + post-`submit_and_wait_*` `record_park` cascade. The
//!   shard-side coupling now invokes `record_spin` / `record_park` on
//!   every spin attempt + park cycle, with IoStats counter mirror
//!   (`spin_attempts` / `spin_productive` / `spin_bogus` /
//!   `spin_*_ns_total` / `park_count` boot-monotonic ; `spin_current_budget_ns`
//!   + `park_overhead_ns_ewma` cold-tick mirror) wired into
//!   `IoStatsSnapshot` cross-thread. Sister-shape with BAIFC
//!   `F-§172.10.8.2-shard-tick-wire` shipped earlier.
//! - `F-§172.10.10.3-config-wire-in` ✅ closed FINAL en sub-saga
//!   §172.11.1d.3 chunk C (R3-R6-M1 fix — module-level rustdoc cleanup
//!   sister-shape avec napi_controller.rs) — `SpinConfig` is now a
//!   sub-config of `UringUdpConfig.spin` (consumed at `bind_preinited`
//!   Stage 1 via `init.config.spin.clone()`). Sister-shape avec
//!   `NapiControllerConfig` (also closed by chunk C). Note : the
//!   shard-tick-wire saga 13 took Option B (controller on
//!   `QuicheShardRuntime`, sister napi_controller pattern) so the
//!   `udp.spin` field shipped by chunk C remains
//!   `#[allow(dead_code)]` for sister-shape consistency with `udp.napi`
//!   (BAIFC) — cleanup deferred to a separate consolidation saga.
//! - `F-§172.11.7-prefetch-spin-time` ✅ closed FINAL via the spin loop
//!   `state.emit_wake_prefetch()` invocation in `run_shard` D3a — every
//!   spin iteration warms the head connection state, payload pool slot,
//!   and dirty_queue lookahead so the post-spin drain finds these
//!   structures L1-hot. Sister-shape with `prefetch_t0` plan §172.11.7.

use std::cell::Cell;
use std::io;
use std::marker::PhantomData;

use static_assertions::assert_not_impl_any;

use crate::shard::adaptive::{
    arrival_stats::ArrivalStats, ewma::EwmaNs, productivity::ProductivityBitmap,
};

/// ASBB tunable knobs (TOML-serializable).
///
/// All durations are in **nanoseconds** (suffix `_ns`). The 64 spin-window
/// size is hard-coded to match `ProductivityBitmap`'s u64 width.
///
/// Field order follows project guidelines §0.3 decreasing-size discipline (u64
/// first, then u32) to avoid alignment padding. TOML serialization order
/// follows the field declaration order ; operators may freely reorder
/// keys in `[uring.spin_controller]` since `serde::Deserialize` is
/// order-independent.
///
/// **Wire-in forward-flag**: `F-§172.10.10.3-config-wire-in` ✅ closed
/// FINAL en sub-saga §172.11.1d.3 chunk C (B+C-M3 fix — stale rustdoc
/// cleanup post forward-flag closure) — `SpinConfig` is now a sub-config
/// of `UringUdpConfig.spin` (consumed at `bind_preinited` Stage 1 via
/// `init.config.spin.clone()`). Sister-shape avec `NapiControllerConfig`
/// (also closed by chunk C).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SpinConfig {
    /// Observation window (ns) passed to `ArrivalStats::maybe_reset` at
    /// the start of `tick` — defense-in-depth time-based reset when
    /// BAIFC is disabled or has never called `reset_counters`.
    /// Recommended value : sister-default with
    /// `NapiControllerConfig::window_duration_ns` (5 s) so both
    /// controllers agree on the "sample stale" horizon.
    pub window_duration_ns: u64,
    /// Budget floor (ns). Bootstrap seed = `max(min_spin_ns,
    /// budget_step_ns, 1)` when `max_spin_ns > 0` ; the AIMD halve path
    /// clamps the budget above this floor. Note : `min_spin_ns = 0`
    /// alone does NOT disable spin (the bootstrap seed picks
    /// `budget_step_ns` if larger). To disable via canonical operator
    /// intent : set `max_spin_ns = 0` (bootstrap special-case →
    /// budget = 0 → `budget_ns()` returns `None` → shard bypasses spin
    /// path entirely).
    pub min_spin_ns: u32,
    /// Budget ceiling (ns). Caps CPU waste : even if p95 explodes, we
    /// never spin more than `max_spin_ns` ns. `0` = operator-intent
    /// disable : bootstrap forces budget to 0, `budget_ns()` returns
    /// `None`, the shard tick loop bypasses the spin path entirely.
    pub max_spin_ns: u32,
    /// Initial park-overhead estimate (ns) used to seed the F4 EWMA
    /// before the first measurement. Default 3000 ns reflects the
    /// typical Linux 6.x kernel scheduler cost. Auto-calibrated by
    /// `record_park`.
    pub initial_park_overhead_ns: u32,
    /// Productivity threshold (out of 64 spins). When the
    /// `ProductivityBitmap` hit count falls below this threshold, the
    /// AIMD halves the budget. Default 12 (~19 % productive spins) —
    /// sister-default with
    /// `NapiControllerConfig::low_productivity_threshold`.
    pub productivity_threshold: u32,
    /// AIMD additive-increase step (ns) applied each tick when
    /// productivity is high AND the net ROI is positive. Anti-deadlock
    /// guard : also used as a bootstrap floor when
    /// `min_spin_ns < budget_step_ns` to prevent the seed budget from
    /// remaining at 0 (record_spin never called → bitmap stays empty →
    /// tick early-returns at < 64 hits → budget never grows →
    /// circular).
    pub budget_step_ns: u32,
    /// EWMA factor `α = 1 / 2^ewma_alpha_log2` for park-overhead
    /// self-calibration. `0` = no smoothing (sample replaces value).
    /// `4` = `α = 1/16` (default). Must be `< 32` to avoid shift
    /// overflow in `EwmaNs::record`.
    pub ewma_alpha_log2: u32,
}

impl Default for SpinConfig {
    fn default() -> Self {
        Self {
            window_duration_ns: 5_000_000_000,
            min_spin_ns: 0,
            max_spin_ns: 10_000,
            initial_park_overhead_ns: 3_000,
            productivity_threshold: 12,
            budget_step_ns: 100,
            ewma_alpha_log2: 4,
        }
    }
}

/// R2-fix P2-4 — `#[cold]` boot-time error constructor (Bundle A
/// precedent §172.10.10.2 E9 + `F-F5-cold-fn-pollinate-toggle`). Le
/// path d'erreur est extrait d'`SpinConfig::validate` pour eviter de
/// polluer l'icache du caller boot path. Sister-shape avec
/// `napi_controller::fail_invalid_napi`.
#[cold]
fn fail_invalid_spin(msg: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, msg)
}

impl SpinConfig {
    /// Boot-time validation. Mirrors the `io::Result<()>` pattern used by
    /// sister `Uring*Config::validate` methods (cf. `io/config.rs` +
    /// `napi_controller::NapiControllerConfig::validate`). The F6
    /// `Validate` trait + `ConfigError` taxonomy is a forward-flag ; this
    /// method aligns with the shipped pattern and will migrate
    /// transparently when F6 lands. Error construction sites use the
    /// `#[cold] fn fail_invalid_spin` extract (R2-fix P2-4 Bundle A
    /// precedent).
    pub fn validate(&self) -> io::Result<()> {
        if self.min_spin_ns > self.max_spin_ns {
            return Err(fail_invalid_spin(
                "spin_controller.min_spin_ns must be <= max_spin_ns",
            ));
        }
        if self.productivity_threshold > 64 {
            return Err(fail_invalid_spin(
                "spin_controller.productivity_threshold must be <= 64 (ProductivityBitmap window size)",
            ));
        }
        if self.ewma_alpha_log2 >= 32 {
            return Err(fail_invalid_spin(
                "spin_controller.ewma_alpha_log2 must be < 32 (else `value << log2` shift exceeds u64 width in EwmaNs::record)",
            ));
        }
        // window_duration_ns floor : 100 ms — sister contract avec
        // NapiControllerConfig.min_reconfigure_interval_ns (qui est aussi
        // au minimum 100 ms). Ca laisse de la marge a la cold tick (~100
        // ms cadence) sans declencher de maybe_reset agressif.
        if self.window_duration_ns < 100_000_000 {
            return Err(fail_invalid_spin(
                "spin_controller.window_duration_ns must be >= 100 ms (avoid ArrivalStats over-aggressive maybe_reset)",
            ));
        }
        // budget_step_ns garde-fou : si max_spin_ns > 0 alors budget_step_ns
        // must be > 0 — sinon le bootstrap seed = max(min_spin_ns,
        // budget_step_ns, 1) collapses a max(min_spin_ns, 1) et le AIMD
        // additive growth ne peut jamais croitre (Δ = 0 par tick).
        if self.max_spin_ns > 0 && self.budget_step_ns == 0 {
            return Err(fail_invalid_spin(
                "spin_controller.budget_step_ns must be > 0 when max_spin_ns > 0 (else AIMD additive growth is no-op)",
            ));
        }
        Ok(())
    }
}

/// SOTA ASBB controller state. Single-shard, single-writer.
///
/// `#[repr(C, align(64))]` ensures the controller occupies its own cache-
/// line cluster (no false sharing with neighbouring shard fields like
/// `UringUdp`). Layout (decreasing-size discipline, project guidelines §0.3,
/// offsets verified par `spin_controller_field_layout_offsets` test) :
///
///   - `spin_bogus_ns_total: u64` (8) — offset 0, hot, write-only on bogus
///   - `spin_productive_ns_total: u64` (8) — offset 8, hot, write-only on productive
///   - `config: SpinConfig` (32) — offset 16, cold, immutable post-construct
///   - `ewma_park_overhead: EwmaNs` (8) — offset 48, hot, EWMA on each park
///   - `spin_hits: ProductivityBitmap` (16 = u64 + u32 + 4 B align(8) padding) — offset 56, hot, every spin
///   - `current_spin_budget_ns: u32` (4) — offset 72, hot read, cold write (tick)
///   - `_not_sync: PhantomData<Cell<()>>` (0) — !Sync compile-time guard
///
/// Total raw 76 B → padded to 128 B (2 cache-lines) by `align(64)`.
/// Compile-time size guard `<= 128` below + runtime offset asserts.
#[repr(C, align(64))]
pub struct SpinController {
    /// Total ns wasted on non-productive spins (cumulative over the
    /// current window, reset at the AIMD tick after each decision).
    spin_bogus_ns_total: u64,
    /// Total ns saved on productive spins (= park_overhead - spin_ns
    /// per hit). Reset at the AIMD tick.
    spin_productive_ns_total: u64,
    /// Static configuration. Built once at construction, never mutated.
    config: SpinConfig,
    /// F4 EWMA of measured park overhead (continuous auto-calibration
    /// via `record_park`).
    ewma_park_overhead: EwmaNs,
    /// Circular bitmap of the last 64 spins. `record(true)` when the
    /// spin caught work before timeout. The AIMD tick reads
    /// `count() < productivity_threshold` to decide the halve.
    spin_hits: ProductivityBitmap,
    /// Current spin budget (ns). `0` = spin disabled (operator-intent
    /// `max_spin_ns = 0` OR AIMD halve below `min_spin_ns` floor with
    /// floor at 0). Read by `budget_ns()` ; written by `tick`.
    current_spin_budget_ns: u32,
    /// §172.10.10.3 + sister F3 P4 — Forces `SpinController: !Sync` at
    /// type level. `Cell<T>` is `!Sync` by definition ; `PhantomData`
    /// propagates the auto-trait without occupying space (zero-size).
    /// Compile-time guard : `Arc<SpinController>` cross-thread send
    /// fails to compile. Mirrors `ArrivalStats::_not_sync` (cf.
    /// `arrival_stats.rs` `_not_sync` field).
    _not_sync: PhantomData<Cell<()>>,
}

// F7 size guard. Si un futur ajout pousse > 128 B, reordonner les fields
// par hot/cold ou raise le ceiling avec rationale explicit (pattern §172.7
// Step 3 fix C-B4 sur ArrivalStats). Layout exact pinned par le test
// `spin_controller_field_layout_offsets` (canonical source of truth).
const _: () = assert!(std::mem::size_of::<SpinController>() <= 128);

// §172.10.10.3 — Compile-time gate `SpinController: !Sync` per threading-
// model invariant (single-shard single-writer). Toute regression supprimant
// le field `_not_sync: PhantomData<Cell<()>>` casserait le build
// immediatement, pas uniquement en `cargo test` — sister to F3
// arrival_stats compile-time gate (cf. arrival_stats.rs §C-B3).
assert_not_impl_any!(SpinController: Sync);

impl SpinController {
    /// Builds a validated controller. Returns `Err` if
    /// `config.validate()` fails (boot-time fail-fast).
    ///
    /// Bootstrap budget — 2 distinct cases :
    ///   1. `max_spin_ns == 0` : operator has explicitly disabled spin
    ///      via TOML (canonical recipe). Bootstrap = 0 → `budget_ns()`
    ///      returns `None` → the shard loop bypasses the spin path
    ///      entirely.
    ///   2. Otherwise : seed = `max(min_spin_ns, budget_step_ns, 1)`
    ///      (≥ 1 by construction). Without this seed, the shard loop
    ///      would NEVER spin (budget_ns gate → None → record_spin never
    ///      called → spin_hits stays 0 → tick early-returns at < 64
    ///      hits → budget never grows → circular). Bootstrap unblocks
    ///      the AIMD warmup loop.
    pub fn new(config: SpinConfig) -> io::Result<Self> {
        config.validate()?;
        let ewma = EwmaNs::new(config.initial_park_overhead_ns, config.ewma_alpha_log2);
        let bootstrap_budget = if config.max_spin_ns == 0 {
            0 // operator-intent disable
        } else {
            // >= 1 garanti par validate() : max_spin_ns > 0 →
            // budget_step_ns >= 1 (cf. validate L257-261).
            config.min_spin_ns.max(config.budget_step_ns)
        };
        Ok(Self {
            spin_bogus_ns_total: 0,
            spin_productive_ns_total: 0,
            config,
            ewma_park_overhead: ewma,
            spin_hits: ProductivityBitmap::new(),
            current_spin_budget_ns: bootstrap_budget,
            _not_sync: PhantomData,
        })
    }

    /// Returns the current spin budget in ns. `None` = spin disabled.
    ///
    /// Cases covered by the gate `< min_spin_ns.max(1)` :
    ///   1. Bootstrap operator-disable (`max_spin_ns == 0` → budget = 0
    ///      → 0 < 1 always).
    ///   2. AIMD halve below the `min_spin_ns` floor (the
    ///      `max(_, min_spin_ns)` clamp in halve yields `min_spin_ns` ;
    ///      when both floor and bootstrap are 0, the budget can
    ///      converge toward 0).
    #[inline]
    pub fn budget_ns(&self) -> Option<u32> {
        if self.current_spin_budget_ns < self.config.min_spin_ns.max(1) {
            None
        } else {
            Some(self.current_spin_budget_ns)
        }
    }

    /// Hot-path hook. Called after every spin attempt by the shard
    /// runtime. `caught_work = true` iff the spin caught work before
    /// timeout. `spin_ns` = elapsed time spent spinning (per attempt).
    ///
    /// ROI accounting :
    ///   - productive : `saved = park_overhead_ewma - spin_ns`
    ///     (saturating). We would have paid the full park overhead ;
    ///     we paid `spin_ns` instead — the diff is the saving.
    ///   - bogus : `wasted = spin_ns`. CPU burned waiting without
    ///     gain.
    #[inline]
    pub fn record_spin(&mut self, caught_work: bool, spin_ns: u32) {
        self.spin_hits.record(caught_work);
        if caught_work {
            let saved = (self.ewma_park_overhead.get()).saturating_sub(spin_ns) as u64;
            self.spin_productive_ns_total = self.spin_productive_ns_total.saturating_add(saved);
        } else {
            self.spin_bogus_ns_total = self.spin_bogus_ns_total.saturating_add(spin_ns as u64);
        }
    }

    /// Hot-path hook. Called after each completed park/unpark cycle by
    /// the shard runtime. `park_ns` = elapsed time in the
    /// `submit_with_args` + unpark pair. Updates the F4 EWMA for park-
    /// overhead self-calibration.
    #[inline]
    pub fn record_park(&mut self, park_ns: u32) {
        self.ewma_park_overhead.record(park_ns);
    }

    /// Cold-path tick (~100 ms / ~10 Hz, sister BAIFC cadence label).
    /// Adjusts `current_spin_budget_ns` via the combined AIMD
    /// productivity + ROI accounting decision. `stats` = shared
    /// `ArrivalStats` (F3, fed by the CQE drain). `now_ns` = monotonic.
    ///
    /// **Wire-in forward-flag**: `F-§172.11.7-prefetch-spin-time` ✅ closed
    /// FINAL via the `run_shard` D3a spin gate which calls
    /// `state.emit_wake_prefetch()` (cf.
    /// `crate::protocols::quic::QuicShardState::emit_wake_prefetch` +
    /// `crate::base::prefetch::prefetch_t0`) on every spin loop iteration
    /// so the wake-path connection state, pool slot table, and second
    /// `dirty_queue` entry are L1-hot when the spin breaks. Helper hosted
    /// on `QuicShardState` rather than this module to preserve layering
    /// (`spin_controller` does not depend on `protocols::quic`). Picked
    /// up by `F-§172.10.10.3-shard-tick-wire` (saga 13).
    ///
    /// Sequence :
    ///   1. `stats.maybe_reset(now_ns, window_ns)` — defense-in-depth
    ///      time-based reset when BAIFC is absent (BAIFC resets the
    ///      histogram via `reset_counters` when active).
    ///   2. Window not full (bitmap < 64 OR stats not confident) →
    ///      no-op.
    ///   3. Productivity below threshold → halve (clamp at
    ///      `min_spin_ns`).
    ///   4. Net positive ROI → grow toward `target = clamp(p95/2)`.
    ///   5. Net negative ROI → shrink (saturating_sub
    ///      `budget_step_ns`).
    ///   6. `reset_window` after decision.
    pub fn tick(&mut self, stats: &mut ArrivalStats, now_ns: u64) {
        // 1) Defense-in-depth (F3) — bounds histogram staleness when BAIFC
        // is disabled and never calls reset_counters. No-op si fraiche.
        stats.maybe_reset(now_ns, self.config.window_duration_ns);

        // 2) Pas assez de signal — bitmap pas pleine ou F3 sous-confiant.
        if self.spin_hits.recorded() < 64 || !stats.is_confident() {
            return;
        }

        let hits = self.spin_hits.count();

        // 3) Productivite faible → multiplicative decrease (halve).
        // R1-fix P2-4 : preserve floor 1 (avec `min_spin_ns.max(1)`) UNIQUEMENT
        // quand `max_spin_ns > 0` (operator did not request disable). Si
        // `max_spin_ns == 0` (operator-disable), preserver `current = 0`
        // pour respecter l'intent. Sans cette discipline, le path halve
        // sous `min_spin_ns = 0` (default) collapse a 0 et le shard
        // skip spin → record_spin jamais → bitmap stays empty → tick
        // early-return → budget never grows → permanent deadlock. Le
        // `min(self.config.max_spin_ns)` empeche le floor 1 de violer
        // le ceiling operator-disable.
        if hits < self.config.productivity_threshold {
            let halved = self.current_spin_budget_ns / 2;
            let floor = self.config.min_spin_ns.max(1).min(self.config.max_spin_ns);
            self.current_spin_budget_ns = halved.max(floor);
            self.reset_window();
            return;
        }

        // 4 & 5) ROI accounting — grow uniquement si net positive.
        // Cast i128 (R1-fix P2-3) : si productive_ns_total ou bogus_ns_total
        // approchent u64::MAX (production-bounded mais saturating_add atteint
        // ce floor sous tests), le cast i64 wrap a negatif et donnerait une
        // decision INVERSEE. i128 absorbe la difference signee sans perte.
        let net_benefit_ns: i128 =
            self.spin_productive_ns_total as i128 - self.spin_bogus_ns_total as i128;

        if net_benefit_ns > 0 {
            // Additive increase clamped to p95/2 ceiling. Target =
            // `p95 / 2` clamped bilateral entre [min_spin_ns,
            // max_spin_ns]. Si la cadence accelere (p95 baisse) entre
            // deux ticks, `next.min(target)` produit un shrink
            // controlle vers le nouveau target — semantique AIMD
            // intentionnelle (track la cadence vers le bas), pas un
            // bug. Loopback bench ou NIC tres rapide peut donner
            // p95 < 400 ns → `p95 / 2 < min_spin_ns` → sans clamp
            // bilateral, `target` collapse a 0 et le budget shrink
            // sous le floor malgre net_benefit > 0 (regression).
            // `is_confident()` early-return ci-dessus garantit
            // `samples >= min_samples` ; `p95_ns()` partage la meme
            // condition donc retourne toujours Some (R6-fix P1-2).
            // Saga 28 — sister-shape with napi_controller : `.unwrap_or(0)`
            // post the `is_confident()` gate. None unreachable per
            // is_confident's contract ; the saturating clamp below
            // (`.max(min_spin_ns).min(max_spin_ns)`) absorbs 0 into
            // min_spin_ns, the right defensive bound.
            let p95 = stats.p95_ns().unwrap_or(0);
            let target = (p95 / 2)
                .max(self.config.min_spin_ns)
                .min(self.config.max_spin_ns);
            let next = self
                .current_spin_budget_ns
                .saturating_add(self.config.budget_step_ns);
            self.current_spin_budget_ns = next.min(target);
        } else {
            // Net negatif (plus gaspille qu'economise) → decrease.
            // R1-fix P2-4 : floor 1 (sauf operator-disable) — meme rationale
            // que le halve path ci-dessus, eviter le deadlock permanent
            // quand min_spin_ns=0 et budget atteint 0.
            let shrunk = self
                .current_spin_budget_ns
                .saturating_sub(self.config.budget_step_ns);
            let floor = self.config.min_spin_ns.max(1).min(self.config.max_spin_ns);
            self.current_spin_budget_ns = shrunk.max(floor);
        }

        self.reset_window();
    }

    /// Resets the LOCAL ASBB window (productivity bitmap + ROI cumul).
    /// Does NOT touch `ArrivalStats` — BAIFC is its primary owner. When
    /// BAIFC is disabled, the F3 cut is handled by `tick`'s
    /// `stats.maybe_reset` (defense-in-depth time-based, asynchronous
    /// w.r.t. the ASBB tick). Cold-path : called only by `tick`
    /// (~10 Hz) ; no `#[inline]` attribute — LLVM will inline anyway
    /// under release optimization if profitable.
    fn reset_window(&mut self) {
        // §172.10.10.3 — `reset()` in-place (sister `NapiController::apply`
        // uses `self.productivity.reset();` — plan body §172.10.10.3
        // reset_window snippet, same shape).
        self.spin_hits.reset();
        self.spin_bogus_ns_total = 0;
        self.spin_productive_ns_total = 0;
    }

    /// Reads the current budget (ns) for IoStats observability
    /// (`spin_current_budget_ns` cold-tick mirror).
    #[inline]
    pub fn current_budget_ns(&self) -> u32 {
        self.current_spin_budget_ns
    }

    /// Reads the F4 park-overhead EWMA (ns) for IoStats observability
    /// (`park_overhead_ns_ewma` cold-tick mirror).
    #[inline]
    pub fn park_overhead_ewma_ns(&self) -> u32 {
        self.ewma_park_overhead.get()
    }

    /// Read access to the static config (useful for tests +
    /// observability). Mirrors `NapiController::config`.
    #[inline]
    pub fn config(&self) -> &SpinConfig {
        &self.config
    }

    /// Current productivity count (0..=64) over the rolling window.
    /// Read access for observability and tests. Sister-shape with
    /// `NapiController::productivity_count`.
    #[inline]
    pub fn productivity_count(&self) -> u32 {
        self.spin_hits.count()
    }

    /// Number of spin observations recorded since `new` / reset
    /// (saturating u32). The `>= 64` gate is the precondition of the
    /// AIMD decision.
    #[inline]
    pub fn productivity_recorded(&self) -> u32 {
        self.spin_hits.recorded()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Avance suffisamment dans le temps pour que `tick` ne declenche pas
    /// `maybe_reset` quand le test a deja seede le ArrivalStats.
    fn fresh_now_ns(cfg: &SpinConfig) -> u64 {
        // last_rx_ns est seede juste avant ; on appelle tick a now_ns =
        // last_rx_ns + 1 → delta = 1 << window_ns → no maybe_reset.
        cfg.window_duration_ns / 2
    }

    /// Synthetise N intervals a `interval_ns` cadence pour seeder
    /// `ArrivalStats` jusqu'a `is_confident()`. Sister helper avec
    /// `napi_controller::tests::seed_arrival_stats`.
    fn seed_arrival_stats(stats: &mut ArrivalStats, interval_ns: u64, n: u32) {
        let mut t: u64 = 1_000_000;
        stats.on_rx(t);
        for _ in 0..n {
            t = t.saturating_add(interval_ns);
            stats.on_rx(t);
        }
    }

    /// Fill the productivity bitmap to 64 entries with a target hit count.
    /// Used to simulate steady-state regimes for AIMD tick tests.
    fn fill_bitmap(ctrl: &mut SpinController, hits: u32, spin_ns: u32) {
        let total = 64u32;
        for i in 0..total {
            ctrl.record_spin(i < hits, spin_ns);
        }
    }

    // ── 1. Defaults sane ─────────────────────────────────────────────────

    #[test]
    fn default_config_is_valid() {
        let cfg = SpinConfig::default();
        cfg.validate().expect("default must be valid");
        assert_eq!(cfg.min_spin_ns, 0);
        assert_eq!(cfg.max_spin_ns, 10_000);
        assert_eq!(cfg.initial_park_overhead_ns, 3_000);
        assert_eq!(cfg.productivity_threshold, 12);
        assert_eq!(cfg.budget_step_ns, 100);
        assert_eq!(cfg.ewma_alpha_log2, 4);
        assert_eq!(cfg.window_duration_ns, 5_000_000_000);
    }

    // ── 2. Validate rejects out-of-bounds ─────────────────────────────────

    #[test]
    fn validate_rejects_min_gt_max() {
        let cfg = SpinConfig {
            min_spin_ns: 1_000,
            max_spin_ns: 500,
            ..Default::default()
        };
        assert!(cfg.validate().is_err());
    }

    #[test]
    fn validate_rejects_productivity_threshold_above_64() {
        let cfg = SpinConfig {
            productivity_threshold: 65,
            ..Default::default()
        };
        assert!(cfg.validate().is_err());
    }

    #[test]
    fn validate_accepts_productivity_threshold_at_64_boundary() {
        // 64 = ProductivityBitmap window size. Boundary accepted (degenerate
        // halve : le gate `if hits < 64` declenche le halve dans presque
        // tous les cas — TOUS sauf quand les 64 spins sont productifs, i.e.
        // count() == 64. Configuration extreme mais saine, sans collapse).
        let cfg = SpinConfig {
            productivity_threshold: 64,
            ..Default::default()
        };
        cfg.validate().expect("64 = window size, accepted");
    }

    /// R1-fix P2-1 — verifie le path tick() avec `productivity_threshold ==
    /// 64` quand TOUS les 64 spins sont productifs (count == 64). Le gate
    /// `hits < 64` est FALSE, on tombe dans le ROI path → grow.
    #[test]
    fn tick_threshold_64_takes_roi_path_when_all_productive() {
        let cfg = SpinConfig {
            productivity_threshold: 64,
            min_spin_ns: 0,
            ..Default::default()
        };
        let mut ctrl = SpinController::new(cfg.clone()).unwrap();
        ctrl.current_spin_budget_ns = 1_000;
        fill_bitmap(&mut ctrl, 64, 50); // all productive, count() == 64
        let mut stats = ArrivalStats::new(5);
        seed_arrival_stats(&mut stats, 100_000, 10);
        ctrl.tick(&mut stats, fresh_now_ns(&cfg));
        // hits=64, gate `hits < 64` FALSE → ROI grow path → budget grew.
        assert!(
            ctrl.current_budget_ns() >= 1_000,
            "all-productive must NOT halve, must grow",
        );
    }

    /// R1-fix P2-1 sister — verifie que halve fire avec `productivity_threshold
    /// == 64` ET 1 spin bogus (count == 63 < 64). Locks la boundary semantique.
    #[test]
    fn tick_threshold_64_takes_halve_path_when_one_bogus() {
        let cfg = SpinConfig {
            productivity_threshold: 64,
            min_spin_ns: 0,
            ..Default::default()
        };
        let mut ctrl = SpinController::new(cfg.clone()).unwrap();
        ctrl.current_spin_budget_ns = 1_000;
        fill_bitmap(&mut ctrl, 63, 50); // count() == 63 < 64
        let mut stats = ArrivalStats::new(5);
        seed_arrival_stats(&mut stats, 100_000, 10);
        ctrl.tick(&mut stats, fresh_now_ns(&cfg));
        // hits=63, gate `hits < 64` TRUE → halve path → 1000/2 = 500.
        assert_eq!(ctrl.current_budget_ns(), 500);
    }

    /// R1-fix P2-2 — degenerate config `productivity_threshold == 0`. Le
    /// gate `hits < 0` est jamais true (hits: u32). Halve path unreachable
    /// → tick() runs ROI-only, budget never halved by productivity (toujours
    /// shrink/grow depend uniquement de net_benefit ROI).
    #[test]
    fn tick_threshold_zero_never_halves_via_productivity() {
        let cfg = SpinConfig {
            productivity_threshold: 0,
            min_spin_ns: 0,
            initial_park_overhead_ns: 100,
            ..Default::default()
        };
        let mut ctrl = SpinController::new(cfg.clone()).unwrap();
        ctrl.current_spin_budget_ns = 1_000;
        // 0 productifs → count = 0, mais gate `0 < 0` = FALSE → tombe
        // dans ROI. ROI net = 0 - 64 × 5000 = negatif → shrink (pas
        // halve). Demonstrate halve path unreachable.
        for _ in 0..64 {
            ctrl.record_spin(false, 5_000);
        }
        let mut stats = ArrivalStats::new(5);
        seed_arrival_stats(&mut stats, 100_000, 10);
        ctrl.tick(&mut stats, fresh_now_ns(&cfg));
        // Si halve avait fire on aurait 500 ; ROI shrink donne 1000 - step(100) = 900.
        assert_eq!(
            ctrl.current_budget_ns(),
            900,
            "threshold=0 unreachable halve, ROI-only shrink should give 900",
        );
    }

    #[test]
    fn validate_rejects_ewma_alpha_log2_at_or_above_32() {
        let cfg32 = SpinConfig {
            ewma_alpha_log2: 32,
            ..Default::default()
        };
        assert!(cfg32.validate().is_err());
        let cfg100 = SpinConfig {
            ewma_alpha_log2: 100,
            ..Default::default()
        };
        assert!(cfg100.validate().is_err());
    }

    #[test]
    fn validate_rejects_window_duration_below_100ms() {
        let cfg = SpinConfig {
            window_duration_ns: 50_000_000,
            ..Default::default()
        };
        assert!(cfg.validate().is_err());
    }

    #[test]
    fn validate_rejects_budget_step_zero_when_max_nonzero() {
        let cfg = SpinConfig {
            budget_step_ns: 0,
            max_spin_ns: 10_000,
            ..Default::default()
        };
        assert!(cfg.validate().is_err());
    }

    #[test]
    fn validate_accepts_budget_step_zero_when_max_zero() {
        // operator-intent disable : max_spin_ns = 0 → bootstrap = 0,
        // budget_step_ns ne peut jamais etre consomme. Pas d'erreur.
        let cfg = SpinConfig {
            budget_step_ns: 0,
            max_spin_ns: 0,
            ..Default::default()
        };
        cfg.validate().expect("operator-disable accepts step=0");
    }

    #[test]
    fn validate_accepts_min_eq_max() {
        // `<= max_spin_ns` (pas `<`) → equal autorise pour fixed budget
        // (degenerate AIMD : aucun growth ni halve possible).
        let cfg = SpinConfig {
            min_spin_ns: 1_000,
            max_spin_ns: 1_000,
            ..Default::default()
        };
        cfg.validate().expect("min == max degenerate AIMD ok");
    }

    // ── 3. New : constructor propagates validate ─────────────────────────

    #[test]
    fn constructor_propagates_validate_error() {
        let bad = SpinConfig {
            min_spin_ns: 100,
            max_spin_ns: 10,
            ..Default::default()
        };
        assert!(SpinController::new(bad).is_err());
    }

    // ── 4. Bootstrap normal : budget = max(min_spin_ns, step, 1) ─────────

    #[test]
    fn bootstrap_default_seeds_budget_step() {
        // default min_spin_ns = 0, step = 100 → seed = 100.
        let ctrl = SpinController::new(SpinConfig::default()).unwrap();
        assert_eq!(ctrl.current_budget_ns(), 100);
        assert_eq!(ctrl.budget_ns(), Some(100));
    }

    #[test]
    fn bootstrap_seeds_min_spin_ns_when_higher_than_step() {
        let cfg = SpinConfig {
            min_spin_ns: 500,
            budget_step_ns: 100,
            ..Default::default()
        };
        let ctrl = SpinController::new(cfg).unwrap();
        assert_eq!(ctrl.current_budget_ns(), 500);
    }

    #[test]
    fn bootstrap_seeds_at_least_1_when_both_zero_but_max_nonzero_rejected() {
        // budget_step_ns = 0 + max_spin_ns > 0 → validate rejette
        // (anti-deadlock no-growth check). Documente que le seed = 1
        // floor n'est jamais visible en pratique pour cette config.
        let cfg = SpinConfig {
            min_spin_ns: 0,
            budget_step_ns: 0,
            max_spin_ns: 10_000,
            ..Default::default()
        };
        assert!(SpinController::new(cfg).is_err());
    }

    // ── 5. Bootstrap operator-disable : max_spin_ns = 0 → budget = 0 ─────

    #[test]
    fn bootstrap_disable_when_max_spin_ns_zero() {
        let cfg = SpinConfig {
            max_spin_ns: 0,
            // budget_step_ns ne sera jamais consomme : permis a 0
            // (cf. validate_accepts_budget_step_zero_when_max_zero).
            budget_step_ns: 0,
            ..Default::default()
        };
        let ctrl = SpinController::new(cfg).unwrap();
        assert_eq!(ctrl.current_budget_ns(), 0);
        assert_eq!(ctrl.budget_ns(), None);
    }

    /// §172.10.10.3 (E-fix P1-4) — verifie end-to-end que le path
    /// operator-disable (`max_spin_ns = 0`) reste no-op a travers le
    /// AIMD tick : config → controller → record_spin (force-fed pour
    /// tester la robustesse du path AIMD halve sous budget = 0)
    /// → tick() → budget_ns() reste None. Si l'AIMD halve avait un
    /// underflow/overflow path mal handle quand current_budget_ns ==
    /// 0, ce test l'exhibe.
    #[test]
    fn tick_no_op_when_operator_disabled_via_max_spin_ns_zero() {
        let cfg = SpinConfig {
            max_spin_ns: 0,
            budget_step_ns: 0,
            ..Default::default()
        };
        let mut ctrl = SpinController::new(cfg.clone()).unwrap();
        assert_eq!(ctrl.budget_ns(), None);
        // Force-fill bitmap + ROI (production code never reaches here
        // when budget = 0 ; on simule pour tester la robustesse AIMD).
        fill_bitmap(&mut ctrl, 5, 100); // sous threshold → halve path.
        let mut stats = ArrivalStats::new(5);
        seed_arrival_stats(&mut stats, 100_000, 10);
        ctrl.tick(&mut stats, fresh_now_ns(&cfg));
        // 0 / 2 = 0 ; max(0, min_spin_ns=0) = 0 ; budget reste 0.
        // budget_ns gate `< min_spin_ns.max(1)` → 0 < 1 → None.
        assert_eq!(ctrl.current_budget_ns(), 0);
        assert_eq!(ctrl.budget_ns(), None);

        // Path AIMD grow : ROI++ + high productivity.
        fill_bitmap(&mut ctrl, 60, 50);
        seed_arrival_stats(&mut stats, 100_000, 10);
        ctrl.tick(&mut stats, fresh_now_ns(&cfg) + cfg.window_duration_ns);
        // saturating_add(0) → next = 0 ; target = clamp(p95/2, 0, 0)
        // (max_spin_ns = 0) → 0 ; current = 0.min(0) = 0. No mutation.
        assert_eq!(ctrl.current_budget_ns(), 0);
        assert_eq!(ctrl.budget_ns(), None);
    }

    // ── 6. budget_ns : gates Some / None ─────────────────────────────────

    #[test]
    fn budget_ns_returns_none_below_min_floor() {
        let cfg = SpinConfig {
            min_spin_ns: 200,
            // override le bootstrap : on construit normal, puis on force
            // current_budget_ns sous le floor (simulate AIMD halve).
            ..Default::default()
        };
        let mut ctrl = SpinController::new(cfg.clone()).unwrap();
        assert!(ctrl.budget_ns().is_some());
        ctrl.current_spin_budget_ns = 100; // < 200 floor
        assert_eq!(ctrl.budget_ns(), None);
    }

    #[test]
    fn budget_ns_returns_some_at_or_above_floor() {
        let cfg = SpinConfig {
            min_spin_ns: 200,
            ..Default::default()
        };
        let mut ctrl = SpinController::new(cfg).unwrap();
        ctrl.current_spin_budget_ns = 200;
        assert_eq!(ctrl.budget_ns(), Some(200));
        ctrl.current_spin_budget_ns = 9_999;
        assert_eq!(ctrl.budget_ns(), Some(9_999));
    }

    // ── 7. record_spin : ROI accounting ──────────────────────────────────

    #[test]
    fn record_spin_productive_credits_savings() {
        let cfg = SpinConfig::default();
        let mut ctrl = SpinController::new(cfg).unwrap();
        // park_overhead initial = 3000, spin_ns = 100 → saved = 2900.
        ctrl.record_spin(true, 100);
        assert_eq!(ctrl.spin_productive_ns_total, 2900);
        assert_eq!(ctrl.spin_bogus_ns_total, 0);
        assert_eq!(ctrl.productivity_count(), 1);
    }

    #[test]
    fn record_spin_bogus_credits_waste() {
        let cfg = SpinConfig::default();
        let mut ctrl = SpinController::new(cfg).unwrap();
        ctrl.record_spin(false, 5_000);
        assert_eq!(ctrl.spin_bogus_ns_total, 5_000);
        assert_eq!(ctrl.spin_productive_ns_total, 0);
        assert_eq!(ctrl.productivity_count(), 0);
        assert_eq!(ctrl.productivity_recorded(), 1);
    }

    #[test]
    fn record_spin_saturates_when_spin_ns_above_park_overhead() {
        // saturating_sub : si spin_ns > park_overhead, saved = 0 (pas
        // negatif). Correct semantique : on n'a pas economise plus que
        // le coup du park.
        let cfg = SpinConfig {
            initial_park_overhead_ns: 100,
            ..Default::default()
        };
        let mut ctrl = SpinController::new(cfg).unwrap();
        ctrl.record_spin(true, 5_000); // spin_ns >> park_overhead
        assert_eq!(ctrl.spin_productive_ns_total, 0);
        assert_eq!(ctrl.productivity_count(), 1);
    }

    /// E-fix P2-5 — saturating_add boundary at u64::MAX. Vu que
    /// `productive_ns_total` est cumule entre deux ticks (~100 ms), le
    /// theoretical max sur une fenetre est ~64 × park_overhead ~ 192_000
    /// ns ≪ u64::MAX, mais le contrat saturating_add doit rester locked-
    /// in. Pre-set la valeur proche du wraparound et verifie que la
    /// prochaine `record_spin` ne wrap pas.
    #[test]
    fn record_spin_productive_saturates_at_u64_max() {
        let mut ctrl = SpinController::new(SpinConfig::default()).unwrap();
        ctrl.spin_productive_ns_total = u64::MAX - 100;
        // saved = park_overhead 3000 - spin_ns 0 = 3000. Add → wrap sans
        // saturating, mais saturating_add clamp a u64::MAX.
        ctrl.record_spin(true, 0);
        assert_eq!(ctrl.spin_productive_ns_total, u64::MAX);
    }

    /// E-fix P2-5 — sister test pour `spin_bogus_ns_total`. Memes
    /// invariants saturating_add.
    #[test]
    fn record_spin_bogus_saturates_at_u64_max() {
        let mut ctrl = SpinController::new(SpinConfig::default()).unwrap();
        ctrl.spin_bogus_ns_total = u64::MAX - 50;
        ctrl.record_spin(false, 1_000); // wasted 1000 ns.
        assert_eq!(ctrl.spin_bogus_ns_total, u64::MAX);
    }

    /// R3-fix P2-1 — canary pour le floor 1 invariant (R1-fix P2-4) sur
    /// le path halve : `current=1, min=0, max>0` doit rester a 1 apres
    /// halve, jamais collapse a 0. Sans la protection floor=max(1, _),
    /// le halve donnerait 1/2 = 0 et le shard skipperait le spin path
    /// permanently → permanent deadlock.
    #[test]
    fn tick_halve_preserves_floor_one_when_min_zero_and_current_one() {
        let cfg = SpinConfig {
            min_spin_ns: 0,
            max_spin_ns: 10_000,
            ..Default::default()
        };
        let mut ctrl = SpinController::new(cfg.clone()).unwrap();
        ctrl.current_spin_budget_ns = 1;
        fill_bitmap(&mut ctrl, 5, 100); // sub-threshold → halve.
        let mut stats = ArrivalStats::new(5);
        seed_arrival_stats(&mut stats, 100_000, 10);
        ctrl.tick(&mut stats, fresh_now_ns(&cfg));
        // halved = 0 ; floor = min(0.max(1), max=10000) = 1 ; 0.max(1) = 1.
        assert_eq!(
            ctrl.current_budget_ns(),
            1,
            "halve floor=1 must prevent collapse to 0",
        );
        assert!(ctrl.budget_ns().is_some(), "budget_ns must remain Some(1)");
    }

    /// R3-fix P2-1 sister — canary pour le floor 1 invariant sur le
    /// path shrink (ROI-net-negatif). Memes invariants que le halve.
    #[test]
    fn tick_shrink_preserves_floor_one_when_min_zero_and_current_one() {
        let cfg = SpinConfig {
            min_spin_ns: 0,
            max_spin_ns: 10_000,
            budget_step_ns: 100,
            initial_park_overhead_ns: 100,
            ..Default::default()
        };
        let mut ctrl = SpinController::new(cfg.clone()).unwrap();
        ctrl.current_spin_budget_ns = 1;
        // 30 productifs (>= threshold 12) + 34 bogus → ROI net-negatif.
        for i in 0..64 {
            ctrl.record_spin(i < 30, if i < 30 { 100 } else { 5_000 });
        }
        let mut stats = ArrivalStats::new(5);
        seed_arrival_stats(&mut stats, 100_000, 10);
        ctrl.tick(&mut stats, fresh_now_ns(&cfg));
        // shrunk = 1.saturating_sub(100) = 0 ; floor = min(0.max(1), 10000) = 1 ; 0.max(1) = 1.
        assert_eq!(
            ctrl.current_budget_ns(),
            1,
            "shrink floor=1 must prevent collapse to 0",
        );
    }

    /// R3-fix P2-2 — u32::MAX saturating_add ne panic pas sur le path
    /// tick grow quand `current + step > u32::MAX`. Le sub-calcul
    /// `current.saturating_add(step)` clamp a u32::MAX (puis `.min(target)`
    /// peut shrink vers target plus bas — semantique AIMD intentionnelle).
    /// Le canary critique : pas de panic en debug + pas de wrap silencieux
    /// en release. Sister test `tick_grow_clamps_target_at_exact_max_spin_ns`
    /// couvre le cas non-saturant.
    #[test]
    fn tick_grow_saturating_add_at_u32_max_ceiling_no_panic() {
        let cfg = SpinConfig {
            min_spin_ns: 0,
            max_spin_ns: u32::MAX,
            budget_step_ns: 100,
            ..Default::default()
        };
        let mut ctrl = SpinController::new(cfg.clone()).unwrap();
        ctrl.current_spin_budget_ns = u32::MAX - 10;
        // High productivity + ROI++. cadence cible donne p95/2 = 51_200,
        // donc target = 51_200, current = u32::MAX.min(51_200) = 51_200
        // (AIMD shrinks vers le nouveau target — semantique correcte).
        fill_bitmap(&mut ctrl, 60, 50);
        let mut stats = ArrivalStats::new(5);
        seed_arrival_stats(&mut stats, 100_000, 10);
        // Pas de panic = pas de overflow non-saturating-add.
        ctrl.tick(&mut stats, fresh_now_ns(&cfg));
    }

    /// R3-fix P2-7 — sharp assertion sur le tick grow clamp a
    /// exactement `max_spin_ns`. Setup un step suffisant pour que
    /// `current + step > max_spin_ns`, verifie l'egalite stricte.
    #[test]
    fn tick_grow_clamps_target_at_exact_max_spin_ns() {
        let cfg = SpinConfig {
            min_spin_ns: 0,
            max_spin_ns: 10_000,
            budget_step_ns: 100,
            ..Default::default()
        };
        let mut ctrl = SpinController::new(cfg.clone()).unwrap();
        // Step amount = 100, set just below ceiling so single step clamps.
        ctrl.current_spin_budget_ns = cfg.max_spin_ns - 50;
        // High p95 (100 µs cadence → p95/2 = 50 µs = 50_000 > max_spin_ns).
        fill_bitmap(&mut ctrl, 60, 50);
        let mut stats = ArrivalStats::new(5);
        seed_arrival_stats(&mut stats, 100_000, 10);
        ctrl.tick(&mut stats, fresh_now_ns(&cfg));
        // next = max - 50 + 100 = max + 50 → saturating not needed here ;
        // target = clamp(50_000, 0, 10_000) = 10_000 = max_spin_ns ;
        // current = (max+50).min(10_000) = 10_000.
        assert_eq!(
            ctrl.current_budget_ns(),
            cfg.max_spin_ns,
            "high p95 must clamp current to exact max_spin_ns",
        );
    }

    /// R3-fix P2-6 — TOML missing required fields rejection. Si un futur
    /// changement ajoute `#[serde(default)]` sur un field critique, le
    /// implicit-default silencerait au lieu de fail au boot. Verifie le
    /// strict-required contract.
    #[test]
    fn config_toml_rejects_missing_required_fields() {
        // Missing `min_spin_ns`.
        let bad = r#"
max_spin_ns = 10000
initial_park_overhead_ns = 3000
productivity_threshold = 12
budget_step_ns = 100
ewma_alpha_log2 = 4
window_duration_ns = 5000000000
"#;
        let res: Result<SpinConfig, _> = toml::from_str(bad);
        assert!(res.is_err(), "missing required field must be rejected");
    }

    // ── 8. record_park : EWMA convergence ────────────────────────────────

    #[test]
    fn record_park_updates_ewma() {
        let cfg = SpinConfig {
            initial_park_overhead_ns: 1_000,
            ewma_alpha_log2: 4,
            ..Default::default()
        };
        let mut ctrl = SpinController::new(cfg).unwrap();
        assert_eq!(ctrl.park_overhead_ewma_ns(), 1_000);
        // alpha = 1/16 ; sample = 0 → next = (1000 × 15) / 16 = 937.
        ctrl.record_park(0);
        assert_eq!(ctrl.park_overhead_ewma_ns(), 937);
    }

    #[test]
    fn record_park_converges_to_steady_sample() {
        let cfg = SpinConfig {
            initial_park_overhead_ns: 1_000,
            ewma_alpha_log2: 4,
            ..Default::default()
        };
        let mut ctrl = SpinController::new(cfg).unwrap();
        // 64 samples of 3000 ns → EWMA converges near 3000.
        for _ in 0..64 {
            ctrl.record_park(3_000);
        }
        let ewma = ctrl.park_overhead_ewma_ns();
        assert!(
            (2_900..=3_000).contains(&ewma),
            "EWMA ({ewma}) should converge to ~3000 after 64 samples",
        );
    }

    // ── 9. tick : early-return paths ─────────────────────────────────────

    #[test]
    fn tick_no_decision_when_bitmap_below_64() {
        let cfg = SpinConfig::default();
        let mut ctrl = SpinController::new(cfg.clone()).unwrap();
        let mut stats = ArrivalStats::new(5);
        seed_arrival_stats(&mut stats, 100_000, 10); // confident
        let bootstrap_budget = ctrl.current_budget_ns();
        // 30 spins < 64 → tick early-return → budget unchanged.
        for i in 0..30 {
            ctrl.record_spin(i < 5, 100);
        }
        ctrl.tick(&mut stats, fresh_now_ns(&cfg));
        assert_eq!(ctrl.current_budget_ns(), bootstrap_budget);
    }

    #[test]
    fn tick_no_decision_when_stats_not_confident() {
        let cfg = SpinConfig::default();
        let mut ctrl = SpinController::new(cfg.clone()).unwrap();
        let mut stats = ArrivalStats::new(1000);
        // pas de seeding → !is_confident() → early-return.
        let bootstrap_budget = ctrl.current_budget_ns();
        fill_bitmap(&mut ctrl, 30, 100);
        ctrl.tick(&mut stats, fresh_now_ns(&cfg));
        assert_eq!(ctrl.current_budget_ns(), bootstrap_budget);
    }

    // ── 10. tick : AIMD halve on low productivity ─────────────────────────

    #[test]
    fn tick_halves_when_productivity_below_threshold() {
        let cfg = SpinConfig {
            min_spin_ns: 0,
            ..Default::default()
        };
        let mut ctrl = SpinController::new(cfg.clone()).unwrap();
        // Force budget a 1000 et productivity sous threshold (5 < 12).
        ctrl.current_spin_budget_ns = 1_000;
        fill_bitmap(&mut ctrl, 5, 100);
        let mut stats = ArrivalStats::new(5);
        seed_arrival_stats(&mut stats, 100_000, 10);
        ctrl.tick(&mut stats, fresh_now_ns(&cfg));
        assert_eq!(ctrl.current_budget_ns(), 500);
        // window reset apres decision.
        assert_eq!(ctrl.productivity_recorded(), 0);
    }

    #[test]
    fn tick_halve_clamps_at_min_spin_ns_floor() {
        let cfg = SpinConfig {
            min_spin_ns: 400,
            ..Default::default()
        };
        let mut ctrl = SpinController::new(cfg.clone()).unwrap();
        ctrl.current_spin_budget_ns = 500;
        fill_bitmap(&mut ctrl, 5, 100); // sous threshold → halve.
        let mut stats = ArrivalStats::new(5);
        seed_arrival_stats(&mut stats, 100_000, 10);
        ctrl.tick(&mut stats, fresh_now_ns(&cfg));
        // 500 / 2 = 250 < 400 floor → clamp a 400.
        assert_eq!(ctrl.current_budget_ns(), 400);
    }

    // ── 11. tick : AIMD grow on high productivity + net positive ROI ─────

    #[test]
    fn tick_grows_when_high_productivity_and_net_positive() {
        let cfg = SpinConfig {
            min_spin_ns: 0,
            max_spin_ns: 10_000,
            budget_step_ns: 100,
            productivity_threshold: 12,
            ..Default::default()
        };
        let mut ctrl = SpinController::new(cfg.clone()).unwrap();
        ctrl.current_spin_budget_ns = 1_000;
        // 60 productifs (>= 12 threshold) + saved >> wasted → net_benefit > 0.
        fill_bitmap(&mut ctrl, 60, 100);
        let mut stats = ArrivalStats::new(5);
        // p95 ~ 100 µs cadence → target = p95/2 = ~50 µs = 50_000 ns
        // (clamped to max_spin_ns 10_000).
        seed_arrival_stats(&mut stats, 100_000, 10);
        let before = ctrl.current_budget_ns();
        ctrl.tick(&mut stats, fresh_now_ns(&cfg));
        let after = ctrl.current_budget_ns();
        assert!(after > before, "budget should grow ({before} → {after})",);
        assert!(after <= cfg.max_spin_ns);
    }

    #[test]
    fn tick_grow_clamps_target_to_p95_half_when_low() {
        // Loopback bench : p95 < 400 ns → p95/2 < min_spin_ns → SANS
        // clamp bilateral, target collapses < min_spin_ns et le budget
        // pourrait shrink malgre net_benefit > 0. Verifie que le clamp
        // bilateral preserve le budget au-dessus du floor.
        let cfg = SpinConfig {
            min_spin_ns: 1_000,
            max_spin_ns: 10_000,
            budget_step_ns: 100,
            ..Default::default()
        };
        let mut ctrl = SpinController::new(cfg.clone()).unwrap();
        ctrl.current_spin_budget_ns = 5_000;
        fill_bitmap(&mut ctrl, 60, 50); // productive + low spin_ns → ROI++.
        let mut stats = ArrivalStats::new(5);
        // p95 forced low cadence — bucket 0 upper bound = 200 ns.
        seed_arrival_stats(&mut stats, 50, 20);
        ctrl.tick(&mut stats, fresh_now_ns(&cfg));
        let after = ctrl.current_budget_ns();
        // p95/2 < min_spin_ns=1000 → target clamped to floor = 1000.
        // next = 5000+100 = 5100 ; current = 5100.min(1000) = 1000.
        // Locks the regression : sans clamp bilateral, target = 0 et
        // current shrink a 0 malgre ROI++.
        assert_eq!(
            after, cfg.min_spin_ns,
            "p95/2 clamped to min_spin_ns must shrink current to floor",
        );
        assert!(after >= cfg.min_spin_ns);
        assert!(after <= cfg.max_spin_ns);
    }

    // ── 12. tick : ROI net negatif → shrink ───────────────────────────────

    #[test]
    fn tick_shrinks_when_high_productivity_but_net_negative_roi() {
        let cfg = SpinConfig {
            min_spin_ns: 0,
            budget_step_ns: 100,
            productivity_threshold: 12,
            initial_park_overhead_ns: 100, // park ~ spin_ns → saved = 0
            ..Default::default()
        };
        let mut ctrl = SpinController::new(cfg.clone()).unwrap();
        ctrl.current_spin_budget_ns = 1_000;
        // 30 productifs + 34 bogus : count = 30 (>= 12 threshold).
        // saved = 0 par hit (park_overhead = 100, spin_ns = 100). bogus = 5_000 × 34 = 170_000.
        // net_benefit = 0 - 170_000 < 0 → shrink.
        for i in 0..64 {
            ctrl.record_spin(i < 30, if i < 30 { 100 } else { 5_000 });
        }
        let mut stats = ArrivalStats::new(5);
        seed_arrival_stats(&mut stats, 100_000, 10);
        let before = ctrl.current_budget_ns();
        ctrl.tick(&mut stats, fresh_now_ns(&cfg));
        let after = ctrl.current_budget_ns();
        assert!(after < before, "budget should shrink ({before} → {after})");
        // step = 100 → after = 900.
        assert_eq!(after, 900);
    }

    #[test]
    fn tick_shrink_clamps_at_min_spin_ns_floor() {
        let cfg = SpinConfig {
            min_spin_ns: 500,
            budget_step_ns: 1_000,
            initial_park_overhead_ns: 100,
            ..Default::default()
        };
        let mut ctrl = SpinController::new(cfg.clone()).unwrap();
        ctrl.current_spin_budget_ns = 600;
        for i in 0..64 {
            ctrl.record_spin(i < 30, if i < 30 { 100 } else { 5_000 });
        }
        let mut stats = ArrivalStats::new(5);
        seed_arrival_stats(&mut stats, 100_000, 10);
        ctrl.tick(&mut stats, fresh_now_ns(&cfg));
        // saturating_sub(1000) sur 600 → 0 → max(min_spin_ns 500) → 500.
        assert_eq!(ctrl.current_budget_ns(), 500);
    }

    // ── 13. tick : maybe_reset defense-in-depth ───────────────────────────

    #[test]
    fn tick_calls_maybe_reset_when_window_stale() {
        // BAIFC desactive simulation : pas de reset_counters par primary
        // owner. Apres window_duration_ns, le `tick` doit cut le histogram.
        let cfg = SpinConfig {
            window_duration_ns: 1_000_000_000, // 1 s
            ..Default::default()
        };
        let mut ctrl = SpinController::new(cfg.clone()).unwrap();
        let mut stats = ArrivalStats::new(5);
        seed_arrival_stats(&mut stats, 100_000, 10);
        let last_rx = stats.last_rx_ns();
        // tick a now_ns >> last_rx + window_ns → maybe_reset cut.
        ctrl.tick(&mut stats, last_rx + cfg.window_duration_ns + 1);
        assert_eq!(stats.samples(), 0);
        assert_eq!(stats.last_rx_ns(), 0);
    }

    #[test]
    fn tick_does_not_reset_when_window_fresh() {
        let cfg = SpinConfig::default();
        let mut ctrl = SpinController::new(cfg.clone()).unwrap();
        let mut stats = ArrivalStats::new(5);
        seed_arrival_stats(&mut stats, 100_000, 10);
        let samples_before = stats.samples();
        let last_rx = stats.last_rx_ns();
        // tick a now_ns proche → no maybe_reset.
        ctrl.tick(&mut stats, last_rx + 1_000);
        assert_eq!(stats.samples(), samples_before);
    }

    // ── 14. reset_window after AIMD decision ─────────────────────────────

    #[test]
    fn tick_resets_window_after_halve() {
        let cfg = SpinConfig::default();
        let mut ctrl = SpinController::new(cfg.clone()).unwrap();
        ctrl.current_spin_budget_ns = 1_000;
        fill_bitmap(&mut ctrl, 5, 100); // halve.
        ctrl.spin_bogus_ns_total = 999;
        ctrl.spin_productive_ns_total = 111;
        let mut stats = ArrivalStats::new(5);
        seed_arrival_stats(&mut stats, 100_000, 10);
        ctrl.tick(&mut stats, fresh_now_ns(&cfg));
        assert_eq!(ctrl.productivity_recorded(), 0);
        assert_eq!(ctrl.spin_bogus_ns_total, 0);
        assert_eq!(ctrl.spin_productive_ns_total, 0);
    }

    // ── 16. TOML serde round-trip + deny_unknown_fields ──────────────────

    #[test]
    fn config_toml_roundtrip() {
        let cfg = SpinConfig::default();
        let toml = toml::to_string(&cfg).expect("serialize");
        let back: SpinConfig = toml::from_str(&toml).expect("deserialize");
        assert_eq!(cfg, back);
    }

    #[test]
    fn config_toml_rejects_unknown_fields() {
        let bad = r#"
min_spin_ns = 0
max_spin_ns = 10000
initial_park_overhead_ns = 3000
productivity_threshold = 12
budget_step_ns = 100
ewma_alpha_log2 = 4
window_duration_ns = 5000000000
unknown_typo_field = 42
"#;
        let res: Result<SpinConfig, _> = toml::from_str(bad);
        assert!(res.is_err(), "deny_unknown_fields must reject typos");
    }

    // ── 17. Size guard ────────────────────────────────────────────────────

    #[test]
    fn spin_controller_size_within_budget() {
        assert!(std::mem::size_of::<SpinController>() <= 128);
    }

    /// R2-fix P2-6 — pin field offsets via `offset_of!` to lock the
    /// decreasing-size discipline. Sister-shape with
    /// `io::stats::tests::io_stats_hot_cluster_first_cache_line` offset
    /// canary asserts. Toute regression reorder fields casse ce test
    /// (en plus du size_of <= 128 const_assert).
    #[test]
    fn spin_controller_field_layout_offsets() {
        use std::mem::offset_of;
        // Layout decreasing-size discipline (project guidelines §0.3) — u64s first,
        // puis u32. `_not_sync: PhantomData<Cell<()>>` est zero-size.
        assert_eq!(offset_of!(SpinController, spin_bogus_ns_total), 0);
        assert_eq!(offset_of!(SpinController, spin_productive_ns_total), 8);
        assert_eq!(offset_of!(SpinController, config), 16);
        // SpinConfig taille = 32 B (8+4+4+4+4+4+4 = 32 ; first field
        // window_duration_ns: u64 = 8 ; rest 6 × u32 = 24).
        assert_eq!(offset_of!(SpinController, ewma_park_overhead), 48);
        // EwmaNs = 8 B (u32 + u32).
        assert_eq!(offset_of!(SpinController, spin_hits), 56);
        // ProductivityBitmap = 16 B (u64 + u32 + 4 B align(8) trailing pad).
        assert_eq!(offset_of!(SpinController, current_spin_budget_ns), 72);
        // u32 = 4 B → end at offset 76 (raw). Padded to 128 by align(64).
        assert_eq!(std::mem::size_of::<SpinController>(), 128);
        assert_eq!(std::mem::align_of::<SpinController>(), 64);
    }

    // ── 18. Config accessor ──────────────────────────────────────────────

    #[test]
    fn config_accessor_returns_supplied_config() {
        let cfg = SpinConfig {
            max_spin_ns: 5_000,
            ..Default::default()
        };
        let ctrl = SpinController::new(cfg.clone()).unwrap();
        assert_eq!(ctrl.config(), &cfg);
    }
}
