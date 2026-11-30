//! F4 — Debouncer (min interval between actions).
//!
//! Generalist transport applicability : HTTP rate-limit refresh /
//! CDN cache-invalidate broadcast / message-broker partition rebalance /
//! trading order-router weight reweight — any controller that wants to
//! enforce a cool-down window between two costly actions (syscall,
//! cluster RPC, cache flush). Saturating-sub clock arithmetic guarantees
//! no underflow on first-tick edge cases (`now < min_interval`).
//!
//! Used internally by BAIFC `min_reconfigure_interval_ns` syscall debounce
//! (§172.10.8.2, F4 forward-flag).

/// Rejects actions that follow the previous action by less than
/// `min_interval_ns`.
///
/// Two-step API for controllers that decide before applying :
/// `peek_allow(now_ns)` is read-only ; `commit(now_ns)` advances the
/// last-action timestamp. `try_allow(now_ns)` is the atomic combo for
/// callers that don't separate decision from action.
#[derive(Debug, Clone, Copy)]
pub struct Debouncer {
    last_action_ns: u64,
    min_interval_ns: u64,
}

impl Debouncer {
    /// Creates a new debouncer with the supplied minimum interval (ns).
    /// `last_action_ns` is initialized to `0` ; the first `peek_allow`
    /// returns `true` as soon as `now_ns >= min_interval_ns` — typically
    /// immediate when fed `CLOCK_MONOTONIC` (boot value > 1 s on Linux),
    /// blocked until `min_interval_ns` on a test harness seeding
    /// `now_ns = 0`. Callers needing "first tick allowed" can seed the
    /// debouncer via `commit(now_ns_at_creation - min_interval_ns)`.
    pub fn new(min_interval_ns: u64) -> Self {
        Self {
            last_action_ns: 0,
            min_interval_ns,
        }
    }

    /// Read-only check : returns `true` if a new action is allowed at
    /// `now_ns` without mutating state. Useful for controllers that want
    /// to peek in `tick()` and only `commit` in `apply()` once the action
    /// has actually been performed.
    #[inline]
    pub fn peek_allow(&self, now_ns: u64) -> bool {
        now_ns.saturating_sub(self.last_action_ns) >= self.min_interval_ns
    }

    /// Records that an action was committed at `now_ns`. The next action
    /// will not be allowed until `now_ns + min_interval_ns`.
    #[inline]
    pub fn commit(&mut self, now_ns: u64) {
        self.last_action_ns = now_ns;
    }

    /// Combo peek+commit : returns `true` and advances the state if the
    /// action is allowed at `now_ns`, returns `false` and leaves state
    /// untouched otherwise. Equivalent to
    /// `if self.peek_allow(now) { self.commit(now); true } else { false }`.
    #[inline]
    pub fn try_allow(&mut self, now_ns: u64) -> bool {
        if self.peek_allow(now_ns) {
            self.commit(now_ns);
            true
        } else {
            false
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debouncer_new_first_call_allowed_post_min_interval() {
        // last_action_ns = 0, min_interval = 1s. now_ns = 1s → allowed.
        let d = Debouncer::new(1_000_000_000);
        assert!(d.peek_allow(1_000_000_000));
        // now_ns < min_interval → blocked.
        assert!(!d.peek_allow(999_999_999));
    }

    #[test]
    fn debouncer_peek_does_not_mutate() {
        let d = Debouncer::new(1_000);
        let before = d.last_action_ns;
        let _ = d.peek_allow(5_000);
        let _ = d.peek_allow(10_000);
        let _ = d.peek_allow(0);
        assert_eq!(d.last_action_ns, before);
    }

    #[test]
    fn debouncer_commit_advances_state() {
        let mut d = Debouncer::new(1_000);
        d.commit(5_000);
        assert_eq!(d.last_action_ns, 5_000);
        // Now require >= 5_000 + 1_000 = 6_000 for next allow.
        assert!(!d.peek_allow(5_999));
        assert!(d.peek_allow(6_000));
    }

    #[test]
    fn debouncer_try_allow_atomic_peek_commit() {
        let mut d = Debouncer::new(1_000);
        // First call : allowed (now - 0 >= 1_000) and commits.
        assert!(d.try_allow(2_000));
        assert_eq!(d.last_action_ns, 2_000);
        // Immediate second call within interval : rejected, no mutation.
        assert!(!d.try_allow(2_500));
        assert_eq!(d.last_action_ns, 2_000);
        // After interval : allowed again, commits.
        assert!(d.try_allow(3_000));
        assert_eq!(d.last_action_ns, 3_000);
    }

    #[test]
    fn debouncer_try_allow_rejects_within_interval() {
        let mut d = Debouncer::new(10_000);
        d.commit(1_000_000);
        // 9_999 ns plus tard → rejected.
        assert!(!d.try_allow(1_009_999));
        // Exactement min_interval → allowed (>= comparison).
        assert!(d.try_allow(1_010_000));
    }

    #[test]
    fn debouncer_saturating_sub_no_underflow() {
        let mut d = Debouncer::new(1_000);
        d.commit(10_000);
        // now_ns < last_action_ns → saturating_sub renvoie 0, pas underflow.
        // 0 < 1_000 → not allowed (et pas de panic).
        assert!(!d.peek_allow(5_000));
        assert!(!d.peek_allow(0));
    }
}
