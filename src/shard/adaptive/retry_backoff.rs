//! F4 — Bounded exponential retry helper.
//!
//! Generalist transport applicability : HTTP edge transient failure
//! (502/503/504) / CDN cache miss-fetch retry / message-broker reconnect /
//! trading order-router order-replacement retry — any cold-path remediation
//! loop that needs bounded exponential backoff with capped delay and a
//! "no sleep on the last attempt" gate to avoid useless dwell before
//! returning the error.
//!
//! Used internally by §172.10.7 `try_re_register_*_with_retry` (ENOMEM
//! transient on re-register after ring resize, F4 forward-flag).

use std::time::Duration;

/// Bounded exponential retry with capped delay.
///
/// Form : the delay BEFORE attempt `N` is `base_ms × multiplier^N`,
/// capped at `cap_ms`. Default §172.10.7 preset (`ring_resize`) : `base_ms = 1`,
/// `multiplier = 10`, `cap_ms = 100`, `max_attempts = 3` → effectively slept
/// delays `[1 ms, 10 ms]` (the delay that would follow the LAST failure
/// is NOT slept — `is_last` gate inside `run`, no point dwelling before
/// returning the error).
#[derive(Debug, Clone, Copy)]
pub struct RetryBackoff {
    // Fields ordonnes par taille decroissante (project guidelines §0.3) : 2 × u64
    // d'abord (16 B), puis 2 × u32 (8 B). Total 24 B sans padding (vs 32 B
    // avec u64/u32/u64/u32 et 4 B de padding).
    base_ms: u64,
    cap_ms: u64,
    multiplier: u32,
    max_attempts: u32,
}

impl RetryBackoff {
    /// Builds a custom retry policy.
    ///
    /// # Invariants
    /// - `max_attempts >= 1` is the caller's responsibility ; `run`
    ///   relies on it to unwrap the last error after the loop.
    pub const fn new(base_ms: u64, multiplier: u32, cap_ms: u64, max_attempts: u32) -> Self {
        Self {
            base_ms,
            cap_ms,
            multiplier,
            max_attempts,
        }
    }

    /// Preset for §172.10.7 ring-resize re-register : 3 attempts, slept
    /// delays `[1 ms, 10 ms]` (last attempt skips sleep via `is_last`).
    /// `cap_ms = 100` is preserved for other presets that may use
    /// `max_attempts >= 4`.
    pub const fn ring_resize() -> Self {
        Self::new(1, 10, 100, 3)
    }

    /// Runs `op` up to `max_attempts` times with backoff between failures.
    /// Returns `Ok((value, attempts_used))` on first success, or
    /// `Err((last_error, attempts_used))` after exhaustion.
    ///
    /// Sleep is performed via `std::thread::sleep` — cold-path remediation
    /// only, not hot path.
    ///
    /// **Design.** A single `op` closure, no `on_retry` callback. Rationale :
    /// typical call sites (e.g. `try_re_register_*_with_retry`) need
    /// `&mut self` access in `op` AND in observability (e.g.
    /// `stats.ring_resize_retries += 1`). Two closures borrowing `self`
    /// mutably do not compile — the caller does observability after `run`
    /// returns (via `attempts_used`) or via `log::warn!` inside `op`
    /// (logger borrows `&self`).
    pub fn run<T, E, F>(&self, mut op: F) -> Result<(T, u32), (E, u32)>
    where
        F: FnMut(u32) -> Result<T, E>,
    {
        // Saga 21 — restructured to eliminate `Option<E>` + `.expect()`
        // panic-class callsite. First attempt is unconditional (covers
        // the `max_attempts == 0` operator-config-error case as a
        // single-attempt run rather than panic — the constructor doc-
        // contract still says >= 1 but graceful degradation is
        // preferred over panic per saga 7 follow-up rail). Loop covers
        // attempts 1..max_attempts ; sleep precedes each attempt
        // (preserves the original "no sleep on the last attempt"
        // behaviour because the loop ends before computing a delay
        // for the would-be next attempt).
        let attempts = self.max_attempts.max(1);
        let mut last_err = match op(0) {
            Ok(value) => return Ok((value, 1)),
            Err(e) => e,
        };
        for attempt in 1..attempts {
            let delay_ms = self.delay_for_attempt(attempt - 1);
            std::thread::sleep(Duration::from_millis(delay_ms));
            match op(attempt) {
                Ok(value) => return Ok((value, attempt + 1)),
                Err(e) => last_err = e,
            }
        }
        Err((last_err, attempts))
    }

    /// Computes the delay (ms) BEFORE attempt `attempt` (0-indexed).
    /// Capped at `cap_ms`. Saturating multiplication avoids overflow on
    /// pathological `multiplier^attempt` chains.
    fn delay_for_attempt(&self, attempt: u32) -> u64 {
        let mut d = self.base_ms;
        for _ in 0..attempt {
            d = d.saturating_mul(self.multiplier as u64);
        }
        d.min(self.cap_ms)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;
    use std::time::Instant;

    #[test]
    fn retry_backoff_succeeds_first_attempt_no_sleep() {
        let b = RetryBackoff::ring_resize();
        let start = Instant::now();
        let result: Result<(u32, u32), (&'static str, u32)> = b.run(|attempt| {
            assert_eq!(attempt, 0);
            Ok::<u32, &'static str>(42)
        });
        let elapsed = start.elapsed();
        assert_eq!(result, Ok((42, 1)));
        // Aucun sleep : doit retourner en bien moins de 1 ms (~µs).
        assert!(
            elapsed.as_millis() < 1,
            "expected no sleep on first-try success ; got {:?}",
            elapsed,
        );
    }

    #[test]
    fn retry_backoff_succeeds_after_one_failure() {
        let b = RetryBackoff::ring_resize();
        let calls = Cell::new(0u32);
        let start = Instant::now();
        let result: Result<(u32, u32), (&'static str, u32)> = b.run(|attempt| {
            calls.set(calls.get() + 1);
            if attempt == 0 {
                Err("transient")
            } else {
                Ok(7)
            }
        });
        let elapsed = start.elapsed();
        assert_eq!(result, Ok((7, 2)));
        assert_eq!(calls.get(), 2);
        // Une seule sleep de 1 ms (delay_for_attempt(0)).
        assert!(elapsed.as_millis() >= 1);
        assert!(
            elapsed.as_millis() < 50,
            "expected ~1 ms sleep ; got {:?}",
            elapsed
        );
    }

    #[test]
    fn retry_backoff_exhausts_max_attempts_returns_err() {
        let b = RetryBackoff::ring_resize();
        let calls = Cell::new(0u32);
        let result: Result<((), u32), (&'static str, u32)> = b.run(|_attempt| {
            calls.set(calls.get() + 1);
            Err("permanent")
        });
        assert_eq!(result, Err(("permanent", 3)));
        assert_eq!(calls.get(), 3);
    }

    #[test]
    fn retry_backoff_delay_for_attempt_capped() {
        // base_ms = 1, multiplier = 10, cap_ms = 100.
        // attempt 0 → 1 ms ; attempt 1 → 10 ms ; attempt 2 → 100 ms (capped) ;
        // attempt 3 → 1000 capped → 100 ; attempt 10 → saturating × 10 capped.
        let b = RetryBackoff::ring_resize();
        assert_eq!(b.delay_for_attempt(0), 1);
        assert_eq!(b.delay_for_attempt(1), 10);
        assert_eq!(b.delay_for_attempt(2), 100);
        assert_eq!(b.delay_for_attempt(3), 100);
        assert_eq!(b.delay_for_attempt(20), 100);
    }

    #[test]
    fn retry_backoff_ring_resize_preset_3_attempts() {
        let b = RetryBackoff::ring_resize();
        assert_eq!(b.max_attempts, 3);
        assert_eq!(b.base_ms, 1);
        assert_eq!(b.multiplier, 10);
        assert_eq!(b.cap_ms, 100);
    }

    #[test]
    fn retry_backoff_last_attempt_skips_sleep() {
        // 3 echecs consecutifs : delais [1 ms, 10 ms] slept, le delay_for_attempt(2)
        // = 100 ms n'est PAS dormi (last attempt). Total ~11 ms max overhead.
        let b = RetryBackoff::ring_resize();
        let start = Instant::now();
        let result: Result<((), u32), (&'static str, u32)> = b.run(|_attempt| Err("permanent"));
        let elapsed = start.elapsed();
        assert!(result.is_err());
        // Slept = 1 + 10 = 11 ms. Si last skipped pas, total 1 + 10 + 100 = 111 ms.
        // Margin de 50 ms pour scheduler / OS noise.
        assert!(
            elapsed.as_millis() < 60,
            "expected ~11 ms (last attempt skip sleep) ; got {:?}",
            elapsed,
        );
    }

    #[test]
    fn retry_backoff_op_receives_attempt_index() {
        let b = RetryBackoff::ring_resize();
        let seen: Cell<u32> = Cell::new(0);
        let result: Result<((), u32), (&'static str, u32)> = b.run(|attempt| {
            // Verifie la sequence 0, 1, 2.
            assert_eq!(attempt, seen.get());
            seen.set(seen.get() + 1);
            Err("force-loop")
        });
        assert_eq!(result, Err(("force-loop", 3)));
        assert_eq!(seen.get(), 3);
    }
}
