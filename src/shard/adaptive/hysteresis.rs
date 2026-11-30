//! F4 — Hysteresis check (free function).
//!
//! Generalist transport applicability : HTTP edge load-balancer rebalance
//! gate / CDN cache-shard split-merge gate / message-broker consumer
//! reconfigure gate / trading order-router weight reweight gate — any
//! controller that wants to suppress reconfigure churn when the target
//! deviation stays within a tolerance band of the current setting.
//!
//! Used internally by BAIFC `register_napi` reconfigure gate
//! (§172.10.8.2, F4 forward-flag).

/// Returns `true` if `target` differs from `current` by at least `pct`
/// percent of `current` (fixed-point : `pct = 20` means 20 %).
///
/// Properties :
/// - `current = 0` is treated as `1` for the threshold computation
///   (`current.max(1)`) — avoids "everything triggers" when the controller
///   bootstraps from a zero baseline.
/// - `pct = 0` always returns `true` for any nonzero delta (threshold = 0).
/// - Saturating arithmetic on the threshold (`saturating_mul`) — a huge
///   `current × pct` cannot overflow `u64`.
/// - The delta widens to `i64` then `unsigned_abs()` for symmetric
///   `target > current` and `target < current` handling.
#[inline]
pub fn should_change(current: u32, target: u32, pct: u32) -> bool {
    let delta = (target as i64 - current as i64).unsigned_abs();
    let threshold = (current.max(1) as u64).saturating_mul(pct as u64) / 100;
    delta >= threshold
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hysteresis_target_within_pct_no_change() {
        // current = 100, pct = 20 → threshold = 20.
        // target = 110 → delta = 10 < 20 → false.
        assert!(!should_change(100, 110, 20));
        // target = 90 → delta = 10 < 20 → false (symmetric).
        assert!(!should_change(100, 90, 20));
        // target = 100 → delta = 0 < 20 → false (no-op).
        assert!(!should_change(100, 100, 20));
    }

    #[test]
    fn hysteresis_target_above_pct_changes() {
        // current = 100, pct = 20 → threshold = 20.
        // target = 121 → delta = 21 >= 20 → true.
        assert!(should_change(100, 121, 20));
        // target = 200 → delta = 100 >= 20 → true.
        assert!(should_change(100, 200, 20));
    }

    #[test]
    fn hysteresis_target_below_pct_changes() {
        // current = 100, pct = 20 → threshold = 20.
        // target = 79 → delta = 21 >= 20 → true.
        assert!(should_change(100, 79, 20));
        // target = 0 → delta = 100 >= 20 → true.
        assert!(should_change(100, 0, 20));
    }

    #[test]
    fn hysteresis_current_zero_uses_one_floor() {
        // current = 0 → effectif = 1 → threshold = 1 × pct / 100.
        // pct = 20 → threshold = 0 (integer div) → tout delta nonzero change.
        assert!(should_change(0, 1, 20));
        // target = 0 → delta = 0 < 0 (false), threshold = 0 → 0 >= 0 = true.
        assert!(should_change(0, 0, 20));
        // pct = 100, current = 0 → threshold = 1 → target = 1 → delta = 1 >= 1.
        assert!(should_change(0, 1, 100));
    }

    #[test]
    fn hysteresis_pct_zero_always_changes() {
        // pct = 0 → threshold = 0 → any delta >= 0 → true.
        assert!(should_change(100, 100, 0)); // delta = 0, threshold = 0 → true.
        assert!(should_change(100, 101, 0));
        assert!(should_change(100, 99, 0));
        assert!(should_change(0, 0, 0));
    }

    #[test]
    fn hysteresis_saturating_no_overflow_on_large_values() {
        // current = u32::MAX, pct = u32::MAX → threshold computation
        // doit utiliser saturating_mul pour rester dans u64.
        // (u32::MAX as u64) × (u32::MAX as u64) = ~2^64 — overflow naif.
        // saturating_mul → u64::MAX → / 100 → ~1.8 × 10^17.
        // delta entre target=0 et current=u32::MAX = u32::MAX = ~4.3 × 10^9.
        // delta < threshold → false (et pas un crash overflow).
        let result = should_change(u32::MAX, 0, u32::MAX);
        assert!(!result, "delta {} < threshold huge → false", u32::MAX);

        // Inverse : target = u32::MAX, current = 0, pct = u32::MAX →
        // threshold = saturating_mul(1, u32::MAX as u64) / 100 = ~4.3 × 10^7.
        // delta = u32::MAX = ~4.3 × 10^9 >= ~4.3 × 10^7 → true.
        assert!(should_change(0, u32::MAX, u32::MAX));
    }
}
