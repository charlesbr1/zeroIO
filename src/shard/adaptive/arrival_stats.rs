//! §172.11.5 + F3 forward-flag — `ArrivalStats` : interarrival quantile
//! accumulator via the P² (P-square) algorithm of Jain & Chlamtac (1985).
//!
//! `ArrivalStats` is consumed by 3 adaptive controllers:
//! - `TimeoutController` (§172.7) — heartbeat ceiling + `min_wait` batching;
//! - `NapiController` (BAIFC §172.10.8.2) — gating busy-poll spin window;
//! - `SpinController` (ASBB §172.10.10.3) — adaptive spin-before-sleep.
//!
//! Single source of truth for p50 / p95 / p99 + mean interarrival
//! (single-shard, single-writer) — avoids 3-way drift between the
//! controllers. §172.11.5 substitutes the 16-bucket logarithmic histogram
//! with a streaming P² marker estimator (Jain & Chlamtac 1985, multi-quantile
//! extension of Raatikainen 1987) — exact precision instead of saturating
//! bucket 15 at ~3.3 ms (the histogram ceiling). The P² maintains 7 markers
//! `[min, p25, p50, p85, p95, p99, max]` updated O(1) per sample via
//! quadratic interpolation. Plan canonical contract at PLAN-STEP172
//! L20641-L20905 prescribes signatures (`u32` returns, `on_rx(now_ns: u64)`),
//! invariants (`!Sync` via `PhantomData<Cell<()>>`), size guard
//! (`<= 256 B`), and `#[repr(C, align(64))]` — all enforced here.

use core::cell::Cell;
use core::marker::PhantomData;

/// Number of P² markers — matches the 7-quantile multi-percentile extension
/// (`[min, p25, p50, p85, p95, p99, max]`) of the Jain-Chlamtac algorithm.
const NUM_MARKERS: usize = 7;

/// Number of bootstrap samples. The P² requires `NUM_MARKERS` initial
/// samples to seed the markers via a sort + canonical position init
/// (`positions[i] = i+1`, `desired[i] = 1 + 6 × q_i`). Below this count
/// `query()` returns `None` even if `samples >= min_samples` because the
/// markers are not yet ordered.
const BOOTSTRAP_SAMPLES: u32 = NUM_MARKERS as u32;

/// Quantile increments per marker — desired-position increment per sample.
/// `desired[i] += QUANTILE_INCREMENTS[i]` after each sample (post-bootstrap).
/// The increments are constant for every `ArrivalStats` instance, so they
/// live as `const` rather than a 56 B per-instance field — saves 56 B
/// (deviation from PLAN snippet which stores `increments: [f64; 7]` on the
/// struct).
const QUANTILE_INCREMENTS: [f64; NUM_MARKERS] = [0.0, 0.25, 0.50, 0.85, 0.95, 0.99, 1.0];

/// Marker indices for the 3 query methods.
const MARKER_P50: usize = 2;
const MARKER_P95: usize = 4;
const MARKER_P99: usize = 5;

/// Minimum delta the algorithm accepts (ns). Below 4 ns is sub-clock
/// resolution on every kernel CLOCK_MONOTONIC implementation we target —
/// such samples are duplicate-timestamp anomalies (per-CQE `on_rx` with a
/// shared batch timestamp, §172.7 Step 7 fix E-B1 historical bug)
/// and are silently dropped.
const MIN_DELTA_NS: u64 = 4;

/// Maximum delta the algorithm accepts (ns). Above 5 s is post-idle —
/// aligns with the BAIFC window cadence (§172.10.8.2). Such samples
/// represent shard-wakeup-from-park rather than a meaningful interarrival
/// signal.
const MAX_DELTA_NS: u64 = 5_000_000_000;

/// Interarrival quantile accumulator — single-writer single-shard via P².
///
/// API:
/// - `on_rx(now_ns)` — record a new arrival. Compute the interval since
///   the last `on_rx`, update markers + EWMA mean.
/// - `p50_ns()` / `p95_ns()` / `p99_ns()` — query a percentile (returns
///   `None` while `samples() < max(min_samples, 7)` — bootstrap gate).
/// - `mean_ns_ewma()` — EWMA α=1/8 mean interarrival, consumed by HABSS
///   §172.11.12 for Little's Law (`batch = λ × W`).
/// - `sample_age_us(now_us)` — age of the last sample, consumed by HABSS /
///   BAIFC / ASBB to detect a stale signal (shard idle).
/// - `samples()` / `min_samples()` / `is_confident()` / `last_rx_ns()` —
///   accessors preserved from pre-P² histogram contract for BAIFC / ASBB
///   call sites unchanged.
/// - `reset_counters()` / `maybe_reset()` — reset windows for Hot↔Warm
///   BAIFC transitions or stale-window cuts (sister-shape preserved).
///
/// Design: single-writer (the shard thread), no atomics — all fields are
/// plain `f64` / `u64` / `u32`. Cross-thread access unsupported (out-of-scope
/// F3) and statically forbidden via the `_not_sync: PhantomData<Cell<()>>`
/// marker.
///
/// **Threading model (F3 P4)**. `ArrivalStats` is **single-threaded**, hosted
/// in `UringUdp`, accessed only from the shard thread. Writer: `on_rx` in
/// the CQE drain. Readers: `TimeoutController::next_timeout_us`,
/// `NapiController::tick`, `SpinController::tick` — all in the same shard
/// thread (single-issuer). No cross-thread sharing. **No Loom test required**
/// — no atomics, no concurrency.
//
// §172.11.5 + §172.7 Step 3 fix C-I4 — `#[repr(C, align(64))]` per F3 plan
// L1219-L1223 cache-line discipline. `ArrivalStats` is updated on every
// RX CQE batch (hot path) and read by 3 controllers ; false-sharing avec
// les neighboring fields (`IoStats`, `PayloadPool`) serait punitif.
// `align(64)` padding = single-shard placement on its own cache line(s).
//
// §172.11.5 layout post-migration: 3 × [f64; 7] markers + f64 (mean_ewma) +
// u64 (last_rx_ns) + 2 × u32 = 168 + 8 + 8 + 8 = 192 B raw, exactly 3 cache
// lines under `align(64)` (192 = 3 × 64, zero padding required). Deviation
// from PLAN: `increments` stored as `const QUANTILE_INCREMENTS` rather than
// a per-instance field, AND `window_start_ns` PLAN field omitted as a stub
// (write-only field unreferenced by any reader, per real-path coverage),
// saving 64 B vs the 256 B PLAN spec snippet (4 × [f64; 7] + 4 + 8 + 8 +
// 4 + 8 = 256 B raw). 64 B headroom vs the 256 B F7 ceiling for future
// extensions.
#[repr(C, align(64))]
#[derive(Debug)]
pub struct ArrivalStats {
    /// P² marker heights — quantile estimates in nanoseconds.
    /// Markers `[min, p25, p50, p85, p95, p99, max]`. Pre-bootstrap
    /// (`samples < BOOTSTRAP_SAMPLES`) heights are filled in arrival order
    /// and sorted in-place at bootstrap completion.
    heights: [f64; NUM_MARKERS],
    /// P² marker positions — observed cumulative count at each marker.
    /// Initialized to `i + 1` at bootstrap end ; advanced by `+1` for
    /// markers ≥ k+1 on each sample (where k is the cell index for the
    /// new sample).
    positions: [f64; NUM_MARKERS],
    /// P² desired positions — `1 + (samples - 1) × q_i` post-bootstrap.
    /// Stored explicitly (vs computed on demand) to keep the inner adjust
    /// loop branch-light: `d = desired[i] - positions[i]` is the gate for
    /// the quadratic interpolation step.
    desired: [f64; NUM_MARKERS],
    /// EWMA α = 1/8 (TCP-RTT style) of mean interarrival ns. Consumed by
    /// HABSS §172.11.12 for Little's Law (`batch = λ × W`). Initialized
    /// from the first valid sample (avoids `(0.0 × 7/8) + x/8` = artificial
    /// low-bias). 0.0 = sentinel "never sampled".
    mean_ns_ewma: f64,
    /// Last `on_rx` timestamp (CLOCK_MONOTONIC ns). `0` at boot or post
    /// `reset_counters` — sentinel: no previous arrival recorded.
    last_rx_ns: u64,
    /// Total valid samples observed (intervals in `[MIN_DELTA_NS, MAX_DELTA_NS]`).
    /// Pre-§172.11.5 the histogram counted all intervals indiscriminately —
    /// the P² migration now drops sub-resolution and post-idle deltas, so
    /// `samples()` reflects the *meaningful* interarrival count.
    samples: u32,
    /// Minimum sample threshold for `p50_ns` / `p95_ns` / `p99_ns` /
    /// `mean_ns_ewma` to return `Some(_)`. Default 1000 (cf. plan L7367
    /// `UringCoreConfig.arrival_stats_min_samples` doc — BAIFC SOTA:
    /// ~1000 samples requis pour resistance au bruit interarrival). The
    /// effective gate is `samples >= max(min_samples, BOOTSTRAP_SAMPLES)`
    /// so bootstrap precision is preserved even when callers request a
    /// low confidence threshold.
    min_samples: u32,
    /// §172.7 + F3 P4 — Forces `ArrivalStats: !Sync` at type level.
    /// `Cell<T>` is `!Sync` by definition; `PhantomData` propagates the
    /// auto-trait without occupying space (zero-size). Compile-time guard:
    /// `Arc<ArrivalStats>` cross-thread send fails to compile. Preserved
    /// across the §172.11.5 P² substitution.
    _not_sync: PhantomData<Cell<()>>,
}

// §172.11.5 + §172.7 Step 3 fix C-B4 — F7 size guard ≤ 256 B (plan §F7
// catalog L3063). Post-P² migration: 192 B raw = exactly 3 cache lines
// under `align(64)` (zero padding ; 192 = 3 × 64). 64 B headroom vs the
// 256 B ceiling.
const _: () = assert!(std::mem::size_of::<ArrivalStats>() <= 256);

// §172.7 Step 3 fix C-B3 — F3 P4 `!Sync` compile-time gate. Toute
// regression supprimant le field `_not_sync: PhantomData<Cell<()>>`
// casserait le build immediatement, pas uniquement `cargo test`.
// Sister-shape avec §172.10.10.3 SpinController.
static_assertions::assert_not_impl_any!(ArrivalStats: Sync);

impl Default for ArrivalStats {
    fn default() -> Self {
        Self::new(1000)
    }
}

impl ArrivalStats {
    /// Creates an accumulator with `min_samples` confidence threshold.
    /// The caller (typically `UringCoreConfig.arrival_stats_min_samples`)
    /// fixes the confidence bound before adaptive controllers see a valid
    /// quantile. The effective bootstrap floor is
    /// `max(min_samples, BOOTSTRAP_SAMPLES)` — query methods return `None`
    /// until both gates pass.
    pub fn new(min_samples: u32) -> Self {
        Self {
            heights: [0.0; NUM_MARKERS],
            positions: [0.0; NUM_MARKERS],
            desired: [0.0; NUM_MARKERS],
            mean_ns_ewma: 0.0,
            last_rx_ns: 0,
            samples: 0,
            min_samples,
            _not_sync: PhantomData,
        }
    }

    /// Records an RX arrival at `now_ns` (CLOCK_MONOTONIC). Computes the
    /// interval since the previous `on_rx` and updates the P² markers + EWMA.
    ///
    /// Cost: ~30 cycles post-bootstrap (vs ~5 cycles for the pre-§172.11.5
    /// histogram). LLVM emits scalar floating-point arithmetic close to
    /// optimal under LTO=fat + codegen-units=1; manual SIMD has no gain
    /// (predicated branch path, not vectorizable across markers). Forward
    /// flag `F-§172.11.5-cycles-bench` schedules the cycles/call ≤ 50
    /// regression gate in §172.11.14 (CI perf thresholds saga) once the
    /// `bench-regression.sh` + criterion harness lands.
    ///
    /// Hot path RX: called ONCE per drain iteration (when at least one RX
    /// CQE was collected) with a shared `batch_ts: u64` captured by the
    /// caller via `crate::clock::monotonic_ns()` (cf. F3 plan section
    /// `ArrivalStats` `on_rx` contract + §172.4 PBR recv_bundle batch_ts
    /// discipline). Per-CQE invocation with the same
    /// timestamp produces a delta of 0 ns which the `MIN_DELTA_NS` gate
    /// silently drops (the per-CQE-shared-timestamp pollution mode of the
    /// pre-§172.11.5 histogram is structurally absent in P²).
    ///
    /// Caller threading invariant: single-shard single-writer (§F3 P4) —
    /// statically enforced by `_not_sync: PhantomData<Cell<()>>`.
    #[inline]
    pub fn on_rx(&mut self, now_ns: u64) {
        // Premier appel post-boot ou post-`reset_counters` : last_rx_ns = 0
        // sentinel, aucune arrivee precedente → seed last_rx et skip
        // l'interval. Mirror la discipline first-call du histogramme
        // pre-§172.11.5 pour que la premiere observation ne soit jamais
        // un interval fantome `now_ns - 0`.
        if self.last_rx_ns == 0 {
            self.last_rx_ns = now_ns;
            return;
        }
        let delta = now_ns.saturating_sub(self.last_rx_ns);
        self.last_rx_ns = now_ns;

        // Gates duplicate-timestamp sub-resolution + wakeup post-idle.
        // Aligne avec la fenetre BAIFC (§172.10.8.2, 5 s).
        if !(MIN_DELTA_NS..=MAX_DELTA_NS).contains(&delta) {
            return;
        }
        let x = delta as f64;

        // HABSS §172.11.12 — EWMA α=1/8 TCP-RTT style. Initialise depuis
        // 1er sample (evite `(0.0 × 7/8) + x/8` = biais artificiel low) ;
        // mean_ns_ewma = 0.0 sentinel sur shard fresh / post-reset.
        if self.mean_ns_ewma == 0.0 {
            self.mean_ns_ewma = x;
        } else {
            self.mean_ns_ewma = self.mean_ns_ewma * 7.0 / 8.0 + x / 8.0;
        }

        // Phase 1 : bootstrap. Les `BOOTSTRAP_SAMPLES` premiers samples
        // valides initialisent `heights[]` en ordre d'arrivee, puis sont
        // tries + canonical positions/desired init au seuil.
        if self.samples < BOOTSTRAP_SAMPLES {
            self.heights[self.samples as usize] = x;
            self.samples = self.samples.saturating_add(1);
            if self.samples == BOOTSTRAP_SAMPLES {
                // NaN-safe: `partial_cmp` retourne None sur NaN — les
                // echantillons viennent de `delta as f64` (u64 cast est
                // toujours fini sur u64 ≤ u64::MAX, range ≤ 5 s sub-MAX_DELTA),
                // donc jamais NaN en pratique. Defense-in-depth pour bug
                // upstream timespec / clock glitch : fallback Equal.
                self.heights.sort_unstable_by(|a, b| {
                    a.partial_cmp(b).unwrap_or(core::cmp::Ordering::Equal)
                });
                for (i, inc) in QUANTILE_INCREMENTS.iter().enumerate() {
                    self.positions[i] = (i + 1) as f64;
                    self.desired[i] = 1.0 + 6.0 * inc;
                }
            }
            return;
        }

        // Phase 2 : trouve cell k tel que heights[k] ≤ x < heights[k+1].
        // Update les heights min/max aux frontieres ; sinon scan inner
        // markers (loop fixe 5 iterations, branch-predictable).
        let k = if x < self.heights[0] {
            self.heights[0] = x;
            0usize
        } else if x >= self.heights[NUM_MARKERS - 1] {
            self.heights[NUM_MARKERS - 1] = x;
            NUM_MARKERS - 2
        } else {
            let mut k = 0usize;
            for i in 1..(NUM_MARKERS - 1) {
                if x < self.heights[i] {
                    k = i - 1;
                    break;
                }
                k = i;
            }
            k
        };

        // Increment les positions des markers k+1 .. NUM_MARKERS-1 (le
        // sample est now au-dela de la cell `k` ; tous les markers
        // superieurs voient un sample de plus a/sous leur height).
        for i in (k + 1)..NUM_MARKERS {
            self.positions[i] += 1.0;
        }
        // Increment les desired positions (samples a pris +1).
        for (d, inc) in self.desired.iter_mut().zip(&QUANTILE_INCREMENTS) {
            *d += inc;
        }
        self.samples = self.samples.saturating_add(1);

        // Phase 3 : ajuste les markers internes (1..NUM_MARKERS-1) via
        // interpolation quadratique. Min (i=0) + max (i=6) restent ancres
        // sur heights[0] / heights[6] (deja updated en phase 2).
        for i in 1..(NUM_MARKERS - 1) {
            let d = self.desired[i] - self.positions[i];
            // Gate du step : d ≥ 1 ET espace pour avancer a droite, OU d
            // ≤ -1 ET espace pour reculer a gauche. `continue` laisse le
            // marker inchange quand le desired est dans ±1 de l'observe.
            let step = if d >= 1.0 && self.positions[i + 1] - self.positions[i] > 1.0 {
                1.0
            } else if d <= -1.0 && self.positions[i - 1] - self.positions[i] < -1.0 {
                -1.0
            } else {
                continue;
            };
            let q_new = p2_interpolate(
                step,
                self.heights[i - 1],
                self.heights[i],
                self.heights[i + 1],
                self.positions[i - 1],
                self.positions[i],
                self.positions[i + 1],
            );
            if q_new > self.heights[i - 1] && q_new < self.heights[i + 1] {
                // Quadratic interpolation produit une height monotone — OK.
                self.heights[i] = q_new;
            } else {
                // Linear fallback si interpolation non-monotone. `step` est
                // strictement ±1.0 (issue du match ci-dessus) donc `neighbour`
                // = i±1 in [0, NUM_MARKERS - 1] par l'invariant phase-3
                // (i ∈ 1..NUM_MARKERS - 1). Usize-cast via
                // `(i as isize + step as isize)` preserve signe ; denominateur
                // != 0 garanti par gate `> 1.0` / `< -1.0` du match qui impose
                // `position_neighbour - position_i` non-nul.
                let neighbour = (i as isize + step as isize) as usize;
                debug_assert!(
                    neighbour < NUM_MARKERS,
                    "P²: neighbour OOB (i={i}, step={step})"
                );
                let denom = self.positions[neighbour] - self.positions[i];
                debug_assert!(
                    denom != 0.0,
                    "P²: linear fallback denom=0 — gate invariant violated"
                );
                self.heights[i] += step * (self.heights[neighbour] - self.heights[i]) / denom;
            }
            self.positions[i] += step;
        }
    }

    /// Returns the current p50 (median) interarrival in nanoseconds, or
    /// `None` while `samples() < max(min_samples, BOOTSTRAP_SAMPLES)`.
    ///
    /// **Return type `u32` (F3 canonical method signature contract)** —
    /// interarrival values fit in u32 (max delta cap = 5 s = 5e9 ns
    /// < u32::MAX = 4.29 s — clamped at saturate via the cast guard).
    #[inline]
    pub fn p50_ns(&self) -> Option<u32> {
        self.query(MARKER_P50)
    }

    /// Returns the current p95 interarrival in nanoseconds. Sister method
    /// of `p50_ns` / `p99_ns` — same gate (`samples >= max(min_samples,
    /// BOOTSTRAP_SAMPLES)`), same return type semantics.
    #[inline]
    pub fn p95_ns(&self) -> Option<u32> {
        self.query(MARKER_P95)
    }

    /// Returns the current p99 interarrival in nanoseconds.
    #[inline]
    pub fn p99_ns(&self) -> Option<u32> {
        self.query(MARKER_P99)
    }

    /// Returns the EWMA α=1/8 mean interarrival (TCP-RTT style) in
    /// nanoseconds, or `None` while below the confidence gate
    /// (`samples >= max(min_samples, BOOTSTRAP_SAMPLES)`) — sister-shape
    /// with the percentile query gate so callers see consistent
    /// `Some(_)` semantics across all 4 query methods.
    ///
    /// Consumed by **HABSS §172.11.12** for Little's Law (`batch = λ × W`).
    /// Pourquoi mean EWMA et PAS p50 : Little's Law exige le taux moyen λ,
    /// pas le median. Pour distribution exponentielle `p50 = mean × ln(2)`
    /// → utiliser p50 surestime batch de ~44 %. Mean EWMA est l'estimateur
    /// non-biaise de `1/λ`.
    pub fn mean_ns_ewma(&self) -> Option<u32> {
        if !self.is_confident() {
            return None;
        }
        let v = self.mean_ns_ewma;
        // Defense-in-depth NaN check : sister-shape avec `query()` —
        // `partial_cmp.unwrap_or(Equal)` dans le bootstrap sort tolere
        // NaN sans panic, ici on retourne None pour signaler la corruption
        // au lieu de saturer silencieusement (cast `NaN as u32 = 0`
        // depuis Rust 1.45).
        if v.is_nan() {
            return None;
        }
        if v > u32::MAX as f64 {
            Some(u32::MAX)
        } else if v < 0.0 {
            Some(0)
        } else {
            Some(v as u32)
        }
    }

    /// Age en microsecondes du dernier sample reel. Permet aux consumers
    /// (HABSS, BAIFC, ASBB) de detecter un signal stale (shard idle).
    /// `now_us` fourni par le caller (clock::monotonic_us()).
    ///
    /// Retourne `u32::MAX` si aucun sample pris (bootstrap pur, ou
    /// post-`reset_counters` avant le prochain `on_rx`).
    pub fn sample_age_us(&self, now_us: u64) -> u32 {
        if self.last_rx_ns == 0 {
            return u32::MAX;
        }
        let last_us = self.last_rx_ns / 1000;
        now_us.saturating_sub(last_us).min(u64::from(u32::MAX)) as u32
    }

    /// Total sample count accumulated since boot or `reset_counters`.
    /// Counts only valid intervals (`MIN_DELTA_NS ≤ delta ≤ MAX_DELTA_NS`).
    ///
    /// **Return type `u32` (F3 canonical accessor contract)** — operational
    /// sample count rolls over only past 4 G arrivals (~12 hours @ 100 K
    /// pps) ; callers requiring rate metrics should use `IoStats` (§172.9)
    /// not the raw counter.
    #[inline]
    pub fn samples(&self) -> u32 {
        self.samples
    }

    /// Minimum sample threshold before query methods return `Some(_)`.
    /// Effective gate is `max(min_samples, BOOTSTRAP_SAMPLES)`.
    #[inline]
    pub fn min_samples(&self) -> u32 {
        self.min_samples
    }

    /// `true` once `samples >= max(min_samples, BOOTSTRAP_SAMPLES)` —
    /// controllers gate adaptation behind this signal (F3 canonical
    /// fallback contract on `is_confident`). The bootstrap floor enforces
    /// P² marker validity even when the caller's `min_samples` is below
    /// `BOOTSTRAP_SAMPLES`.
    #[inline]
    pub fn is_confident(&self) -> bool {
        self.bootstrap_done() && self.samples >= self.min_samples
    }

    /// Last recorded RX timestamp (CLOCK_MONOTONIC ns). `0` at boot or
    /// post `reset_counters` — sentinel: no previous arrival.
    #[inline]
    pub fn last_rx_ns(&self) -> u64 {
        self.last_rx_ns
    }

    /// Resets samples + markers + EWMA + `last_rx_ns`. Preserves
    /// `min_samples`. Used by BAIFC §172.10.8.2 on Hot↔Warm transitions
    /// (sample fresh) or by benchmarks.
    ///
    /// §172.7 Step 3 fix B-I9 — `last_rx_ns` is now reset (was preserved
    /// before fix). Preserving caused first-post-reset interval pollution:
    /// the first `on_rx` after reset would compute an interval against the
    /// pre-reset timestamp, biasing the histogram by an artificially long
    /// "arrival" delta. Reset to 0 (sentinel) ensures the first post-reset
    /// `on_rx` re-primes cleanly.
    pub fn reset_counters(&mut self) {
        self.heights = [0.0; NUM_MARKERS];
        self.positions = [0.0; NUM_MARKERS];
        self.desired = [0.0; NUM_MARKERS];
        self.mean_ns_ewma = 0.0;
        self.samples = 0;
        self.last_rx_ns = 0;
    }

    /// §172.10.10.3 ASBB defense-in-depth — bounds marker staleness when
    /// no primary owner has called `reset_counters`.
    ///
    /// BAIFC (§172.10.8.2) is the *primary owner* of `ArrivalStats`: every
    /// successful NAPI register/unregister calls `reset_counters`, so the
    /// markers never grow stale on a healthy BAIFC-active shard. When
    /// BAIFC is **disabled** (kernel < 6.9, operator-disabled via
    /// `Toggle::Disable`, or boot-time downgrade), the markers could
    /// otherwise accumulate samples for the entire shard lifetime — biasing
    /// quantiles toward whichever cadence dominated early on.
    ///
    /// `maybe_reset` resets samples + markers + `last_rx_ns` ssi
    /// `now_ns - last_rx_ns > window_ns`. No-op si la fenetre est encore
    /// fraiche ou si `last_rx_ns == 0` (boot warm-up sentinel : pas de RX
    /// observe → rien a couper). Caller passe son `window_duration_ns`
    /// config (ASBB et BAIFC partagent la valeur ; le winner-takes-all sur
    /// reset est porte par BAIFC quand actif).
    ///
    /// Cost : 1 saturating_sub on u64 + 1 compare + (rare) reset_counters.
    /// Hot-path-safe on the cold ASBB tick (~100 ms cadence).
    ///
    /// **Single-shard invariant**: same `_not_sync` PhantomData guard as
    /// `on_rx` / `reset_counters` — single-writer enforced statically.
    #[inline]
    pub fn maybe_reset(&mut self, now_ns: u64, window_ns: u64) {
        if self.last_rx_ns == 0 {
            // Boot warm-up : pas de RX observe → "stale" trivialement
            // infini, mais rien d'utile a couper. No-op.
            return;
        }
        if now_ns.saturating_sub(self.last_rx_ns) > window_ns {
            self.reset_counters();
        }
    }

    /// `true` once the bootstrap phase has completed (heights sorted +
    /// positions/desired initialized).
    #[inline]
    fn bootstrap_done(&self) -> bool {
        self.samples >= BOOTSTRAP_SAMPLES
    }

    /// Returns the marker height (quantile estimate) at `marker_idx`,
    /// gated on the bootstrap + confidence floor. Defense-in-depth NaN
    /// check : sister-shape avec `mean_ns_ewma` — si une corruption a
    /// fait passer NaN dans `heights[]` (le `partial_cmp.unwrap_or(Equal)`
    /// du bootstrap sort tolere NaN sans panic), on retourne `None` pour
    /// signaler la corruption au lieu de saturer silencieusement
    /// (cast `NaN as u32 = 0` depuis Rust 1.45).
    fn query(&self, marker_idx: usize) -> Option<u32> {
        if !self.is_confident() {
            return None;
        }
        let h = self.heights[marker_idx];
        if h.is_nan() {
            return None;
        }
        if h > u32::MAX as f64 {
            Some(u32::MAX)
        } else if h < 0.0 {
            Some(0)
        } else {
            Some(h as u32)
        }
    }
}

/// P² quadratic interpolation per Jain-Chlamtac 1985.
///
/// Computes the new height for marker `i` given the step direction `d`
/// (±1.0), the heights of markers `i-1` / `i` / `i+1` and their positions.
/// The formula adjusts marker `i` so its height + position lie on a
/// parabola fit through markers `i-1` / `i` / `i+1`.
///
/// The caller (Phase 3 of `on_rx`) verifies the result is monotone
/// (`q_new > heights[i-1] && q_new < heights[i+1]`) and falls back to
/// linear interpolation on non-monotone outputs (boundary case where the
/// parabola dips below or above the neighbours).
#[inline]
fn p2_interpolate(d: f64, q_m1: f64, q_i: f64, q_p1: f64, n_m1: f64, n_i: f64, n_p1: f64) -> f64 {
    q_i + d / (n_p1 - n_m1)
        * ((n_i - n_m1 + d) * (q_p1 - q_i) / (n_p1 - n_i)
            + (n_p1 - n_i - d) * (q_i - q_m1) / (n_i - n_m1))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Helper test : synthetise n arrivees a cadence fixe `interval_ns`
    /// demarrant a `t0`. Mirror `stats_with_interval` dans `timeout::tests`.
    fn record_n_at_interval(stats: &mut ArrivalStats, t0: u64, interval_ns: u64, n: u32) {
        let mut t = t0;
        stats.on_rx(t);
        for _ in 0..n {
            t = t.saturating_add(interval_ns);
            stats.on_rx(t);
        }
    }

    #[test]
    fn new_starts_empty() {
        let stats = ArrivalStats::new(100);
        assert_eq!(stats.samples(), 0);
        assert_eq!(stats.min_samples(), 100);
        assert!(!stats.is_confident());
        assert_eq!(stats.last_rx_ns(), 0);
        assert!(stats.p50_ns().is_none());
        assert!(stats.p95_ns().is_none());
        assert!(stats.p99_ns().is_none());
        assert!(stats.mean_ns_ewma().is_none());
    }

    /// §172.11.5 — query gates on `max(min_samples, BOOTSTRAP_SAMPLES)`.
    /// Even with `min_samples = 1`, the markers need 7 valid samples to
    /// be sorted + initialized.
    #[test]
    fn query_returns_none_below_bootstrap() {
        let mut stats = ArrivalStats::new(1);
        // 6 valid intervals < BOOTSTRAP_SAMPLES → query gates None.
        record_n_at_interval(&mut stats, 1_000_000, 100_000, 6);
        assert_eq!(stats.samples(), 6);
        assert!(!stats.is_confident());
        assert!(stats.p50_ns().is_none());
        assert!(stats.p95_ns().is_none());
        assert!(stats.p99_ns().is_none());
    }

    #[test]
    fn p95_returns_none_below_min_samples() {
        let mut stats = ArrivalStats::new(20);
        // 10 valid intervals (post-bootstrap) but min_samples=20 → None.
        record_n_at_interval(&mut stats, 1_000_000, 100_000, 10);
        assert_eq!(stats.samples(), 10);
        assert!(!stats.is_confident());
        assert!(stats.p95_ns().is_none());
    }

    #[test]
    fn p95_returns_some_above_min_samples() {
        let mut stats = ArrivalStats::new(7);
        // 10 intervals at 100 µs → after 7 bootstrap samples, markers
        // settle around 100_000 ns (constant cadence converges to a single
        // height across all markers).
        record_n_at_interval(&mut stats, 1_000_000, 100_000, 10);
        assert_eq!(stats.samples(), 10);
        assert!(stats.is_confident());
        let p95 = stats.p95_ns().expect("p95 must be available");
        // P² markers under constant cadence converge on the cadence value
        // exactly. Allow ±20% to absorb the bootstrap-sort transition.
        assert!(p95 >= 80_000, "p95 {p95} < 80_000 (expected ~100_000)");
        assert!(p95 <= 120_000, "p95 {p95} > 120_000 (expected ~100_000)");
    }

    #[test]
    fn on_rx_updates_samples() {
        let mut stats = ArrivalStats::new(1);
        stats.on_rx(1_000_000);
        // 1er on_rx : last_rx_ns set, aucun interval, samples = 0.
        assert_eq!(stats.samples(), 0);
        assert_eq!(stats.last_rx_ns(), 1_000_000);
        stats.on_rx(1_050_000);
        // 2eme on_rx : interval 50 µs, dans [4ns, 5s] → samples = 1.
        assert_eq!(stats.samples(), 1);
        assert_eq!(stats.last_rx_ns(), 1_050_000);
    }

    /// §172.11.5 — sub-resolution duplicate-timestamp gate. Calls with
    /// `delta < MIN_DELTA_NS` are silently dropped (BAIFC alignment +
    /// E-B1 historical bug structurally absent in P²).
    #[test]
    fn on_rx_drops_sub_resolution_delta() {
        let mut stats = ArrivalStats::new(1);
        stats.on_rx(1_000_000);
        stats.on_rx(1_000_001); // delta = 1 ns < MIN_DELTA_NS → drop
        stats.on_rx(1_000_002); // delta = 1 ns → drop
        stats.on_rx(1_000_003); // delta = 1 ns → drop
        assert_eq!(stats.samples(), 0, "sub-resolution deltas must drop");
        assert_eq!(stats.last_rx_ns(), 1_000_003); // last_rx still tracked
    }

    /// §172.11.5 — post-idle wakeup gate. Calls with `delta > MAX_DELTA_NS`
    /// (5 s) are silently dropped — aligned with BAIFC window cadence.
    #[test]
    fn on_rx_drops_post_idle_delta() {
        let mut stats = ArrivalStats::new(1);
        stats.on_rx(1_000_000_000); // 1 s
        stats.on_rx(7_000_000_000); // 6 s delta > MAX_DELTA_NS → drop
        assert_eq!(stats.samples(), 0, "post-idle delta must drop");
    }

    #[test]
    fn reset_counters_clears_samples_and_last_rx() {
        let mut stats = ArrivalStats::new(7);
        record_n_at_interval(&mut stats, 1_000_000, 100_000, 10);
        assert!(stats.samples() > 0);
        assert_ne!(stats.last_rx_ns(), 0);
        stats.reset_counters();
        assert_eq!(stats.samples(), 0);
        // §172.7 Step 3 fix B-I9 — last_rx_ns is reset to sentinel.
        assert_eq!(stats.last_rx_ns(), 0);
        assert!(stats.p95_ns().is_none());
        assert!(stats.mean_ns_ewma().is_none());
    }

    #[test]
    fn reset_counters_no_pollution_on_first_post_reset_on_rx() {
        // §172.7 Step 3 fix B-I9 regression test : after `reset_counters`,
        // the first `on_rx` must NOT compute an interval against the pre-reset
        // timestamp. Re-validated under §172.11.5 P² (last_rx_ns sentinel
        // discipline preserved).
        let mut stats = ArrivalStats::new(7);
        // Seed au-dela du bootstrap.
        record_n_at_interval(&mut stats, 1_000_000, 100_000, 10);
        assert!(stats.is_confident());
        stats.reset_counters();
        // Post-reset : on_rx at t = 1_000_000_000 (1 second later).
        // Si last_rx_ns avait ete preserve, le delta = 999.9 ms serait
        // sample. Avec reset (last_rx_ns = 0), aucun interval recorded
        // au 1er on_rx post-reset — mirror of the histogram-era invariant.
        stats.on_rx(1_000_000_000);
        assert_eq!(
            stats.samples(),
            0,
            "first post-reset on_rx must not compute interval against pre-reset last_rx"
        );
    }

    /// §172.11.5 — F7 size guard runtime cross-check (sister-shape with
    /// §172.7 Step 3 fix C-B4). Post-P² migration: 192 B raw = exactly
    /// 3 cache lines under `align(64)` (zero padding ; 192 = 3 × 64).
    /// 64 B headroom vs the 256 B F7 ceiling.
    #[test]
    fn arrival_stats_size_within_f7_ceiling() {
        assert!(std::mem::size_of::<ArrivalStats>() <= 256);
    }

    /// §172.11.5 + §172.7 Step 3 fix C-I4 — `#[repr(C, align(64))]`
    /// cache-line alignment per F3 P4 plan L1218-L1223.
    #[test]
    fn arrival_stats_align_is_cache_line() {
        assert_eq!(std::mem::align_of::<ArrivalStats>(), 64);
    }

    /// §172.10.10.3 ASBB — `maybe_reset` no-op si `last_rx_ns == 0`
    /// (boot warm-up sentinel). Aucune raison de couper une fenetre vide.
    #[test]
    fn maybe_reset_noop_on_boot_sentinel() {
        let mut stats = ArrivalStats::new(10);
        // last_rx_ns == 0, samples == 0 → no-op meme si window depassee.
        stats.maybe_reset(1_000_000_000_000, 1);
        assert_eq!(stats.last_rx_ns(), 0);
        assert_eq!(stats.samples(), 0);
    }

    /// §172.10.10.3 ASBB — `maybe_reset` no-op si la fenetre est encore
    /// fraiche : `now_ns - last_rx_ns <= window_ns`.
    #[test]
    fn maybe_reset_noop_when_window_fresh() {
        let mut stats = ArrivalStats::new(7);
        record_n_at_interval(&mut stats, 1_000_000, 100_000, 10);
        let last_rx_before = stats.last_rx_ns();
        let samples_before = stats.samples();
        // delta = 1_000 ns << window_ns = 5_000_000_000 ns → no-op.
        stats.maybe_reset(last_rx_before + 1_000, 5_000_000_000);
        assert_eq!(stats.last_rx_ns(), last_rx_before);
        assert_eq!(stats.samples(), samples_before);
    }

    /// §172.10.10.3 ASBB — `maybe_reset` cut la fenetre stale apres
    /// `now_ns - last_rx_ns > window_ns`. Reset = markers + samples +
    /// last_rx_ns + EWMA (memes invariants que `reset_counters`).
    #[test]
    fn maybe_reset_cuts_stale_window() {
        let mut stats = ArrivalStats::new(7);
        record_n_at_interval(&mut stats, 1_000_000, 100_000, 10);
        assert!(stats.samples() > 0);
        let last_rx_before = stats.last_rx_ns();
        // delta = window_ns + 1 → stale → reset.
        stats.maybe_reset(last_rx_before + 5_000_000_001, 5_000_000_000);
        assert_eq!(stats.last_rx_ns(), 0);
        assert_eq!(stats.samples(), 0);
        assert!(stats.p95_ns().is_none());
        assert!(stats.mean_ns_ewma().is_none());
        // Verify "marker non-contamine" via re-prime sans pre-reset bias :
        // 1er post-reset on_rx ne genere aucun sample (last_rx=0 sentinel),
        // 2nd on_rx genere 1 sample valide.
        stats.on_rx(10_000_000_000);
        stats.on_rx(10_100_000_000);
        assert_eq!(
            stats.samples(),
            1,
            "first post-reset on_rx must not compute fake interval from stale last_rx_ns"
        );
    }

    /// §172.10.10.3 ASBB — `maybe_reset` borne le delta a `> window_ns`
    /// strict (pas `>=`). Le boundary `delta == window_ns` est encore frais.
    #[test]
    fn maybe_reset_boundary_strict_gt() {
        let mut stats = ArrivalStats::new(7);
        record_n_at_interval(&mut stats, 1_000_000, 100_000, 10);
        let last_rx_before = stats.last_rx_ns();
        let samples_before = stats.samples();
        // delta == window_ns → boundary → no-op.
        stats.maybe_reset(last_rx_before + 5_000_000_000, 5_000_000_000);
        assert_eq!(stats.last_rx_ns(), last_rx_before);
        assert_eq!(stats.samples(), samples_before);
    }

    /// §172.10.10.3 ASBB — `maybe_reset` saturating_sub absorbe
    /// `now_ns < last_rx_ns` (clock anomaly). Pas de panic ; delta = 0
    /// → no-op (clock anomaly = on est pre-arrival, donc fresh).
    #[test]
    fn maybe_reset_clock_anomaly_no_panic() {
        let mut stats = ArrivalStats::new(7);
        record_n_at_interval(&mut stats, 1_000_000_000, 100_000, 10);
        let last_rx_before = stats.last_rx_ns();
        // now_ns < last_rx_ns → saturating_sub = 0 → 0 > window_ns? false → no-op.
        stats.maybe_reset(1_000, 5_000_000_000);
        assert_eq!(stats.last_rx_ns(), last_rx_before);
    }

    /// R3-fix P2-4 — `maybe_reset` boundary `now_ns == last_rx_ns`
    /// (delta = 0). Edge case canary : shard tick fires at the exact
    /// same monotonic timestamp as the last `on_rx`. delta=0 ≤ window
    /// → no-op (fresh).
    #[test]
    fn maybe_reset_noop_on_delta_zero() {
        let mut stats = ArrivalStats::new(7);
        record_n_at_interval(&mut stats, 1_000_000, 100_000, 10);
        let last_rx_before = stats.last_rx_ns();
        let samples_before = stats.samples();
        // delta = last_rx - last_rx = 0 → 0 > window_ns false → no-op.
        stats.maybe_reset(last_rx_before, 5_000_000_000);
        assert_eq!(stats.last_rx_ns(), last_rx_before);
        assert_eq!(stats.samples(), samples_before);
    }

    /// R3-fix P2-5 — `maybe_reset` aggressive config `window_ns == 0`.
    /// Tout delta > 0 trigger reset. Edge case : configuration extreme
    /// mais valide au niveau ArrivalStats.
    #[test]
    fn maybe_reset_window_zero_resets_on_any_nonzero_delta() {
        let mut stats = ArrivalStats::new(7);
        record_n_at_interval(&mut stats, 1_000_000, 100_000, 10);
        assert!(stats.samples() > 0);
        let last_rx_before = stats.last_rx_ns();
        // delta = 1 > 0 = window_ns → reset.
        stats.maybe_reset(last_rx_before + 1, 0);
        assert_eq!(stats.last_rx_ns(), 0);
        assert_eq!(stats.samples(), 0);
    }

    /// §172.11.5 spec L20895 — 1000 arrivees sous distribution exponentielle
    /// (lambda = 100 µs → mean 100 µs). p95 d'une exponentielle = mean × ln(20)
    /// = 3 × mean ≈ 300 µs. Tolere ±20 % pour absorber la variance P²
    /// post-bootstrap.
    #[test]
    fn p95_converges_under_exponential_distribution() {
        // Mulberry32 LCG deterministe pour reproductibilite. f64 mantissa
        // 52 bits suffit pour distribution simulation. Seed fixe = 0xC0FFEE.
        let mut state: u32 = 0x00C0_FFEE;
        let next_u32 = |state: &mut u32| -> u32 {
            *state = state.wrapping_add(0x6D2B_79F5);
            let mut z = *state;
            z = (z ^ (z >> 15)).wrapping_mul(z | 1);
            z ^= z.wrapping_add((z ^ (z >> 7)).wrapping_mul(z | 61));
            z ^ (z >> 14)
        };
        let next_uniform_01 = |state: &mut u32| -> f64 {
            let u = next_u32(state);
            // Convertit u32 → [0, 1) f64 via division
            (u as f64) / (u32::MAX as f64 + 1.0)
        };
        // Exponentielle inverse-CDF: x = -ln(1 - u) / lambda
        // mean = 1/lambda = 100 µs → lambda = 1/100_000 (per ns)
        const MEAN_NS: f64 = 100_000.0;
        let mut stats = ArrivalStats::new(100);
        let mut t: u64 = 1_000_000;
        for _ in 0..1000 {
            let u = next_uniform_01(&mut state);
            // 1 - u ∈ (0, 1] → -ln in [0, +∞). Clamp to MAX_DELTA_NS.
            let delta_ns = (-(1.0 - u).ln() * MEAN_NS) as u64;
            t = t.saturating_add(delta_ns.max(1));
            stats.on_rx(t);
        }
        let p95 = stats.p95_ns().expect("p95 disponible apres 1000 samples");
        // Cible theorique : p95 = mean × ln(20) ≈ 299_573 ns. Tolere ±20 %.
        assert!(
            (240_000..=360_000).contains(&p95),
            "p95 sous distribution exponentielle (lambda=100µs) doit converger ~300 µs ±20% — observe {p95} ns"
        );
    }

    /// §172.11.5 spec L20897 — 1000 arrivees uniforme [1ms, 10ms]. p95
    /// theorique = 9.55 ms. Impossible avec histogramme (saturait
    /// au bucket 15 = 6.55 ms) ; P² doit converger vers la vraie valeur.
    #[test]
    fn p95_converges_under_uniform_distribution() {
        let mut state: u32 = 0xDEADBEEF;
        let next_u32 = |state: &mut u32| -> u32 {
            *state = state.wrapping_add(0x6D2B_79F5);
            let mut z = *state;
            z = (z ^ (z >> 15)).wrapping_mul(z | 1);
            z ^= z.wrapping_add((z ^ (z >> 7)).wrapping_mul(z | 61));
            z ^ (z >> 14)
        };
        const LOW_NS: u64 = 1_000_000; // 1 ms
        const HIGH_NS: u64 = 10_000_000; // 10 ms
        let mut stats = ArrivalStats::new(100);
        let mut t: u64 = 1_000_000;
        for _ in 0..1000 {
            let u = next_u32(&mut state);
            let span = HIGH_NS - LOW_NS;
            let delta_ns = LOW_NS + (u64::from(u) * span / u64::from(u32::MAX));
            t = t.saturating_add(delta_ns);
            stats.on_rx(t);
        }
        let p95 = stats.p95_ns().expect("p95 disponible apres 1000 samples");
        // p95 uniforme(1ms, 10ms) = 1 + 0.95 × 9 = 9.55 ms. Tolere ±10%
        // (P² serre sous distribution bornee).
        assert!(
            (8_500_000..=10_500_000).contains(&p95),
            "p95 sous uniforme [1ms, 10ms] doit converger ~9.55 ms ±10% — observe {p95} ns (histogramme saturait a 6.55 ms)"
        );
    }

    /// §172.11.5 spec L20899 — mixte burst + idle. P² doit rester stable
    /// post-`maybe_reset` window cut quand BAIFC declenche un Hot↔Warm
    /// transition. Test exerces le path PRODUCTION `maybe_reset(now_ns,
    /// window_ns)` (pas le `reset_counters` direct) pour valider l'integration
    /// BAIFC end-to-end.
    #[test]
    fn mixed_burst_idle_p95_stable_after_reset() {
        let mut stats = ArrivalStats::new(7);
        // Burst Phase 1 : 100 arrivees @ 100 µs.
        record_n_at_interval(&mut stats, 1_000_000, 100_000, 100);
        let p95_before = stats.p95_ns().expect("p95 dispo post-burst");
        assert!((80_000..=120_000).contains(&p95_before));
        let last_rx_phase1 = stats.last_rx_ns();
        // Idle Phase : `maybe_reset` cut quand `now_ns - last_rx_ns >
        // window_ns` (BAIFC primary owner pattern). Simule un Hot↔Warm
        // transition apres 6 s d'idle (window canonical = 5 s).
        stats.maybe_reset(last_rx_phase1 + 6_000_000_000, 5_000_000_000);
        assert_eq!(stats.samples(), 0, "maybe_reset doit clear post-cut");
        assert!(stats.p95_ns().is_none(), "p95 doit etre None post-reset");
        // Burst Phase 2 : 100 arrivees @ 200 µs (cadence different).
        record_n_at_interval(&mut stats, last_rx_phase1 + 10_000_000_000, 200_000, 100);
        let p95_after = stats.p95_ns().expect("p95 dispo post-second-burst");
        // p95 doit refleter la NOUVELLE cadence 200 µs (pas une moyenne avec
        // la phase 1). Tolere ±20% pour la transition bootstrap.
        assert!(
            (160_000..=240_000).contains(&p95_after),
            "p95 post-maybe_reset doit refleter la nouvelle cadence 200µs, pas garder la phase 1 — observe {p95_after} ns"
        );
    }

    /// §172.11.5 — bootstrap heights sort tolere `partial_cmp` returning
    /// `None` (defense-in-depth pour bug upstream timespec). Les samples
    /// reels venant de `delta as f64` (u64 cast) sont toujours finis donc
    /// le fallback Equal n'est jamais exerce en pratique. Ce test seede
    /// le path normal et verifie que bootstrap se complete sans panic.
    #[test]
    fn bootstrap_completes_without_panic_under_normal_input() {
        let mut stats = ArrivalStats::new(7);
        record_n_at_interval(&mut stats, 1_000_000, 100_000, 7);
        assert_eq!(stats.samples(), 7);
        assert!(stats.is_confident());
        // Heights sont trie post-bootstrap ; constant cadence = toutes a
        // 100_000 ns → query retourne 100_000 ±0.
        let p50 = stats.p50_ns().unwrap();
        let p95 = stats.p95_ns().unwrap();
        let p99 = stats.p99_ns().unwrap();
        assert_eq!(p50, 100_000);
        assert_eq!(p95, 100_000);
        assert_eq!(p99, 100_000);
    }

    /// §172.11.5 — `mean_ns_ewma` returns `None` pre-bootstrap, `Some(_)`
    /// after. EWMA initialise depuis 1er sample → ~100_000 sous cadence
    /// constante 100µs.
    #[test]
    fn mean_ns_ewma_returns_some_after_bootstrap() {
        let mut stats = ArrivalStats::new(7);
        // 6 samples : sub-bootstrap → None.
        record_n_at_interval(&mut stats, 1_000_000, 100_000, 6);
        assert!(stats.mean_ns_ewma().is_none());
        // 1 more → bootstrap done, mean ~100_000.
        stats.on_rx(1_000_000 + 7 * 100_000);
        let mean = stats
            .mean_ns_ewma()
            .expect("mean_ns_ewma dispo post-bootstrap");
        // EWMA α=1/8 sous cadence constante converge vers la cadence ;
        // apres 7 samples ±5 % autour de 100_000.
        assert!(
            (95_000..=105_000).contains(&mean),
            "mean_ns_ewma sous cadence constante 100µs doit etre ~100_000 — observe {mean}"
        );
    }

    /// §172.11.5 — `sample_age_us` retourne `u32::MAX` pre-`on_rx` ou
    /// post-`reset_counters` (sentinel last_rx_ns=0).
    #[test]
    fn sample_age_us_returns_max_when_no_sample() {
        let stats = ArrivalStats::new(7);
        assert_eq!(stats.sample_age_us(1_000_000), u32::MAX);
    }

    /// §172.11.5 — `sample_age_us` calcule `(now_us - last_us)` avec
    /// saturating clamp a u32::MAX.
    #[test]
    fn sample_age_us_computes_age_post_sample() {
        let mut stats = ArrivalStats::new(7);
        stats.on_rx(1_000_000_000); // last_rx_ns = 1 s
                                    // now_us = 1_000_500 µs (= 1.0005 s) → age = 500 µs
        let age = stats.sample_age_us(1_000_500);
        assert_eq!(age, 500);
    }

    /// §172.11.5 — `sample_age_us` clamp saturate a u32::MAX si l'age
    /// depasse ~71 minutes (u32::MAX µs ≈ 4295 s ≈ 71.6 min).
    #[test]
    fn sample_age_us_clamps_at_u32_max() {
        let mut stats = ArrivalStats::new(7);
        stats.on_rx(1_000); // last_rx_ns = 1 µs
        let age = stats.sample_age_us(u64::MAX);
        assert_eq!(age, u32::MAX);
    }

    /// §172.11.5 — Phase 3 linear-fallback regression test. Sous une
    /// distribution power-law tres skewed (intervalles courts dominants
    /// avec quelques outliers tres long), le P² doit converger sans
    /// regression — la branche linear-fallback (q_new <= heights[i-1] OR
    /// q_new >= heights[i+1]) declenche occasionellement quand
    /// l'interpolation quadratique produit un q_new non-monotone.
    /// L'invariant clef : `samples()` avance correctement, les heights
    /// restent finies, et p95 reste un u32 valide. Si le linear-fallback
    /// debug_assert!(neighbour < NUM_MARKERS) firait, le test panic.
    #[test]
    fn p2_linear_fallback_no_panic_under_skewed_distribution() {
        let mut stats = ArrivalStats::new(7);
        let mut t: u64 = 1_000_000;
        // Distribution power-law : 95% intervalles courts (10-100 µs),
        // 5% outliers (1-100 ms) — declenche l'overshoot occasionnel
        // de l'interpolation quadratique.
        let mut state: u32 = 0xBADCAFE0;
        for _ in 0..500 {
            state = state.wrapping_mul(0x6D2B_79F5).wrapping_add(0xBABE_FACE);
            let r = state >> 24; // 0..=255
            let delta_ns = if r < 13 {
                // 5% : outlier 1-100 ms.
                1_000_000 + (u64::from(state & 0xFFFF) * 99)
            } else {
                // 95% : intervalle court 10-100 µs.
                10_000 + (u64::from(state & 0xFFFF) % 90_000)
            };
            t = t.saturating_add(delta_ns);
            stats.on_rx(t);
        }
        // Aucun panic = les debug_assert! linear-fallback n'ont pas fire.
        // Note : 500 calls on_rx → 499 samples (le 1er call seed last_rx_ns
        // sans generer un interval, per first-call discipline).
        assert_eq!(stats.samples(), 499);
        let p95 = stats.p95_ns().expect("p95 dispo apres 499 samples");
        assert!(p95 > 0, "p95 doit etre > 0 sous distribution skewed");
        // p95 doit reflecter les outliers (>100 µs).
        assert!(
            p95 > 100_000,
            "p95 sous power-law skewed doit capturer les outliers — observe {p95} ns"
        );
    }
}
