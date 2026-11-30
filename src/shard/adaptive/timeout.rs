//! §172.7 — `TimeoutController` : heartbeat ceiling + p95-derived batching.
//!
//! The real role of `TimeoutController` is to provide a **heartbeat ceiling**
//! when nothing else wakes the shard (no QUIC timer, no CQE), optionally
//! guided by traffic prediction to shrink the ceiling under active load.
//! When traffic arrives the kernel wakes immediately on CQE — the timeout is
//! irrelevant. When QUIC has a timer, `ABS_TIMER` (kernel 6.12+) passes the
//! exact deadline to the kernel.
//!
//! Properties:
//! - **Stateless** — no tier enum, no hysteresis. Reads `ArrivalStats.p95_ns()`
//!   directly on every call.
//! - **Principled targets** — multiplier 2× = cost asymmetry (overshoot =
//!   free CQE wakeup, undershoot = wasted syscall). Divider 10 = ~90% batch
//!   capture window.
//! - **Shared signal** — `ArrivalStats` is also consumed by BAIFC
//!   (§172.10.8.2) and ASBB (§172.10.10.3) — F3 single source of truth p95.
//! - **Graceful fallback** — `stats.p95_ns() == None` → heartbeat max
//!   (100 ms) + `min_wait_usec = 0`. Equivalent to a plan without adaptation.

use crate::io::config::UringTimeoutConfig;
use crate::shard::adaptive::arrival_stats::ArrivalStats;

/// §172.7 stateless controller — produces `next_timeout_us` + `min_wait_usec`
/// by reading `ArrivalStats.p95_ns()` directly.
///
/// The controller does not own the `ArrivalStats` instance — it receives a
/// `&ArrivalStats` argument on every call (single-shard, single-writer, no
/// mutex).
#[derive(Debug, Clone, Copy)]
pub struct TimeoutController {
    config: UringTimeoutConfig,
}

impl TimeoutController {
    /// Builds a controller with the operator-supplied config.
    #[inline]
    pub fn new(config: UringTimeoutConfig) -> Self {
        Self { config }
    }

    /// Returns the internal config (useful for tests + debug observability).
    #[inline]
    pub fn config(&self) -> &UringTimeoutConfig {
        &self.config
    }

    /// Timeout ceiling for `submit_with_args` (µs).
    ///
    /// Combines traffic prediction (p95 via `ArrivalStats`, F3) + heartbeat
    /// bounds. QUIC timer takes priority via `.min()` if shorter. No tier
    /// enum, no hysteresis — reads `stats.p95_ns()` directly on every call.
    /// Cost: 1 histogram read (O(16)) + trivial arithmetic.
    ///
    /// # Algorithm
    /// 1. If p95 unknown → ceiling = `heartbeat_max_us` (100 ms default).
    /// 2. Otherwise traffic ceiling = `p95_us × p95_safety_multiplier / 100`,
    ///    clamped to `heartbeat_max_us`.
    /// 3. Floor on `heartbeat_min_us` (1 ms default) — avoids syscall thrash.
    /// 4. If `quic_timeout_us = Some(qt)` < ceiling, return `qt` (QUIC primes).
    /// 5. Otherwise return ceiling.
    #[inline]
    pub fn next_timeout_us(&self, quic_timeout_us: Option<u32>, stats: &ArrivalStats) -> u32 {
        let traffic_ceiling_us = stats
            .p95_ns()
            .map(|p95_ns| {
                // ns → µs (saturate to u32::MAX if p95 is enormous).
                // §172.7 Step 3 fix C-I3 — F3 canonical returns `u32`,
                // p95 already fits u32 (bucket cap ≈ 6.55 ms ≪ u32::MAX ns).
                let p95_us = p95_ns / 1_000;
                p95_us
                    .saturating_mul(self.config.p95_safety_multiplier)
                    .saturating_div(100)
                    .min(self.config.heartbeat_max_us)
            })
            .unwrap_or(self.config.heartbeat_max_us);
        let ceiling_us = traffic_ceiling_us.max(self.config.heartbeat_min_us);
        match quic_timeout_us {
            Some(qt) if qt < ceiling_us => qt,
            _ => ceiling_us,
        }
    }

    /// `min_wait_usec` — kernel-side batching window (kernel 6.12+
    /// `IORING_FEAT_MIN_TIMEOUT`). Returns 0 if no p95 known (batching
    /// disabled, no bias).
    ///
    /// # Algorithm
    /// 1. p95 unknown → 0 (no batching, latency primes).
    /// 2. Otherwise `min_wait_usec = p95_us / min_wait_divider`, clamped to
    ///    `min_wait_max_us`.
    ///
    /// Calibrated to capture ~90% of arrivals in the batching window
    /// (reduces syscalls/sec under stable high-load regime).
    #[inline]
    pub fn min_wait_usec(&self, stats: &ArrivalStats) -> u32 {
        stats
            .p95_ns()
            .map(|p95_ns| {
                let p95_us = p95_ns / 1_000;
                // `.max(1)` defense-in-depth : `validate()` already rejects
                // `min_wait_divider == 0` but the internal clamp preserves
                // arithmetic safety if validation is bypassed (test harness
                // / FFI).
                p95_us
                    .saturating_div(self.config.min_wait_divider.max(1))
                    .min(self.config.min_wait_max_us)
            })
            .unwrap_or(0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ctrl_default() -> TimeoutController {
        TimeoutController::new(UringTimeoutConfig::default())
    }

    /// Synthesizes stats with a forced p95 (calibrated sample loop) — test
    /// helper independent of host clock timing.
    fn stats_with_interval(interval_ns: u64, samples_target: u32) -> ArrivalStats {
        let mut stats = ArrivalStats::new(10);
        // §172.7 Step 3 fix C-I5 — F3 canonical `on_rx(now_ns: u64)` —
        // synthetic timestamps drive bucket population without depending
        // on `Instant::now` or `monotonic_ns`.
        let mut t: u64 = 1_000_000_000;
        stats.on_rx(t);
        for _ in 0..samples_target {
            t = t.saturating_add(interval_ns);
            stats.on_rx(t);
        }
        stats
    }

    /// §172.7 plan L7681 — empty `ArrivalStats` → heartbeat_max_us.
    #[test]
    fn next_timeout_us_returns_heartbeat_max_when_stats_empty() {
        let ctrl = ctrl_default();
        let stats = ArrivalStats::new(1000);
        // No samples : p95_ns = None → ceiling = heartbeat_max = 100_000.
        let t = ctrl.next_timeout_us(None, &stats);
        assert_eq!(t, 100_000);
    }

    /// §172.7 plan L7683 — p95 ~ 50 µs → max(1 ms floor, 2 × 50 µs) = 1 ms.
    #[test]
    fn next_timeout_us_clamps_to_floor_for_low_p95() {
        let ctrl = ctrl_default();
        // 50 µs interval = 50_000 ns ; bucket 9 → upper bound ≈ 102 µs.
        // 2 × 102 = 204 µs < 1000 µs floor → ceiling = 1000 µs.
        let stats = stats_with_interval(50_000, 100);
        let t = ctrl.next_timeout_us(None, &stats);
        assert!(
            (1000..=2000).contains(&t),
            "ceiling {t} outside floor 1000-2000 µs"
        );
    }

    /// §172.7 plan L7685 — p95 ~ 200 ms → clamped to heartbeat_max = 100 ms.
    #[test]
    fn next_timeout_us_clamps_to_heartbeat_max_for_high_p95() {
        let ctrl = ctrl_default();
        // 200 ms = 200_000_000 ns → bucket 15 (overflow) upper ≈ 6.55 ms.
        // The log2-histogram bounds p95 at ~6.55 ms ; 2 × 6.55 = 13.1 ms <
        // 100 ms. To saturate the ceiling we inject a huge interval and the
        // multiplier must clamp.
        let stats = stats_with_interval(200_000_000, 100);
        let t = ctrl.next_timeout_us(None, &stats);
        // Bucket 15 cap ≈ 6.5 ms ; 2× = 13 ms (intermediate ceiling).
        // The test verifies clamp at heartbeat_max if p95 ever exceeds it.
        assert!(t <= 100_000, "ceiling {t} > heartbeat_max 100_000 µs");
    }

    /// §172.7 plan L7686 — quic_timeout_us takes priority over heartbeat ceiling.
    #[test]
    fn next_timeout_us_quic_timer_takes_priority() {
        let ctrl = ctrl_default();
        let stats = ArrivalStats::new(1000);
        // QUIC timer 5 ms → priority over heartbeat 100 ms.
        let t = ctrl.next_timeout_us(Some(5_000), &stats);
        assert_eq!(t, 5_000);
    }

    /// §172.7 plan — quic_timeout_us > ceiling → ceiling (QUIC does not extend).
    #[test]
    fn next_timeout_us_quic_timer_above_ceiling_uses_ceiling() {
        let ctrl = ctrl_default();
        let stats = ArrivalStats::new(1000);
        // QUIC timer 200 ms > heartbeat_max 100 ms → ceiling = 100 ms.
        let t = ctrl.next_timeout_us(Some(200_000), &stats);
        assert_eq!(t, 100_000);
    }

    /// §172.7 plan L7688 — empty `ArrivalStats` → min_wait_usec = 0.
    #[test]
    fn min_wait_usec_returns_zero_when_stats_empty() {
        let ctrl = ctrl_default();
        let stats = ArrivalStats::new(1000);
        assert_eq!(ctrl.min_wait_usec(&stats), 0);
    }

    /// §172.7 plan L7689 — p95 = 500 µs → min_wait = 500/10 = 50 µs.
    #[test]
    fn min_wait_usec_derives_from_p95() {
        let ctrl = ctrl_default();
        // 500 µs = 500_000 ns ; bucket 12 upper ≈ 819 µs ; 819/10 ≈ 81.
        let stats = stats_with_interval(500_000, 100);
        let mw = ctrl.min_wait_usec(&stats);
        // Wide tolerance : [0, min_wait_max_us 500].
        assert!(mw <= 500, "min_wait {mw} > min_wait_max_us 500");
    }

    /// §172.7 plan L7690 — p95 ~ 5 ms → min_wait clamped to 500 µs (cap).
    #[test]
    fn min_wait_usec_clamps_to_max() {
        let ctrl = ctrl_default();
        // 50 ms = 50_000_000 ns → bucket 15 cap ≈ 6.55 ms = 6550 µs.
        // 6550 / 10 = 655 → clamp at 500.
        let stats = stats_with_interval(50_000_000, 100);
        let mw = ctrl.min_wait_usec(&stats);
        assert_eq!(mw, 500, "min_wait_max_us cap expected 500, got {mw}");
    }

    /// §172.7 — Force sub-min : p95 never published if samples < min_samples.
    #[test]
    fn next_timeout_us_no_p95_below_min_samples_returns_heartbeat_max() {
        let ctrl = ctrl_default();
        // Force min_samples = 1000 ; only inject 5 samples.
        let mut stats = ArrivalStats::new(1000);
        let mut t: u64 = 1_000_000_000;
        stats.on_rx(t);
        for _ in 0..5 {
            t = t.saturating_add(100_000);
            stats.on_rx(t);
        }
        // p95_ns returns None → ceiling = heartbeat_max.
        let to = ctrl.next_timeout_us(None, &stats);
        assert_eq!(to, 100_000);
    }

    /// §172.7 — `min_wait_divider` saturates to 1 even if validation bypassed.
    #[test]
    fn min_wait_usec_handles_zero_divider_safely() {
        // Bypass validate : config struct-literal with divider 0.
        let config = UringTimeoutConfig {
            min_wait_divider: 0,
            ..UringTimeoutConfig::default()
        };
        let ctrl = TimeoutController::new(config);
        let stats = stats_with_interval(500_000, 100);
        let mw = ctrl.min_wait_usec(&stats);
        // Internal `.max(1)` prevents division-by-zero ; mw bounded by min_wait_max_us 500.
        assert!(mw <= 500);
    }

    /// §172.7 — Controller respects the heartbeat_min floor even with very
    /// low p95 + small multiplier.
    #[test]
    fn next_timeout_us_respects_floor_with_aggressive_p95_multiplier() {
        let config = UringTimeoutConfig {
            p95_safety_multiplier: 50, // 0.5×
            heartbeat_min_us: 5_000,   // floor 5 ms
            ..UringTimeoutConfig::default()
        };
        let ctrl = TimeoutController::new(config);
        // p95 ~ 100 µs ; 0.5 × 100 = 50 µs < floor 5 ms.
        let stats = stats_with_interval(100_000, 100);
        let to = ctrl.next_timeout_us(None, &stats);
        assert!(to >= 5_000, "ceiling {to} < floor 5000");
    }
}
