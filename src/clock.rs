//! §172.7 + §172.8.6 — `monotonic_ns` helper public.
//!
//! Canonical source of the `CLOCK_MONOTONIC` timestamp in nanoseconds — a
//! direct wrapper around the Linux syscall. Consumed by:
//! - `quiche_shard_runtime` (§172.7) — absolute `ABS_TIMER` deadline.
//! - `pbuf_ring` (§172.4) — drain deadline (Drop helper, panic-free).
//!
//! Linux only (project guidelines §0.2.1) — module gated `#[cfg(target_os =
//! "linux")]`. On macOS/Windows, `PLAN-QUICHE-NETWORK-SHARD.md` Phase 5
//! introduces the equivalent native wrappers (`mach_absolute_time` /
//! `QueryPerformanceCounter`).

#[cfg(target_os = "linux")]
mod linux_clock {
    /// Reads `CLOCK_MONOTONIC` in nanoseconds, saturating to 0 on error (panic
    /// free — callable from Drop). `clock_gettime(CLOCK_MONOTONIC)` cannot
    /// fail in practice on Linux (the syscall is infallible save kernel bug
    /// — see man clock_gettime(2)). 584 years before u64 overflow.
    #[inline]
    pub fn monotonic_ns() -> u64 {
        let mut ts = libc::timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        // SAFETY : F9-A1 — clock_gettime(CLOCK_MONOTONIC, &mut ts) per man
        // clock_gettime(2). Args kernel-valides (alignement timespec OK).
        // F9-A1 = man-page syscalls (clock_gettime listé L3243 catalog).
        let rc = unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts) };
        if rc != 0 {
            return 0;
        }
        // §172.7 Step 3 fix B-I10 — `saturating_add` defense-in-depth contre
        // tv_nsec hypothétique > 1e9 (kernel man clock_gettime(2) garantit
        // [0, 999_999_999] mais saturation en cost zéro reste safer que
        // panic debug-mode). saturating_mul borne déjà tv_sec.
        (ts.tv_sec as u64)
            .saturating_mul(1_000_000_000)
            .saturating_add(ts.tv_nsec as u64)
    }
}

#[cfg(target_os = "linux")]
pub use linux_clock::monotonic_ns;

// §172.7 Step 3 fix C-B6 — `cfg(test)` standalone form (instead of
// `cfg(all(test, target_os = "linux"))`) pour que le script
// `scripts/check-zero-runtime-cost-172.sh` détecte le mod gated. Le module
// tout entier est déjà gated `cfg(target_os = "linux")` au niveau du `pub
// use linux_clock::monotonic_ns` (lib.rs L8) — `cfg(test)` ici est suffisant
// pour le compile-time scoping (cargo test --target linux only).
#[cfg(test)]
mod tests {
    use super::monotonic_ns;

    #[test]
    fn monotonic_ns_is_monotone() {
        let t1 = monotonic_ns();
        std::thread::sleep(std::time::Duration::from_millis(1));
        let t2 = monotonic_ns();
        assert!(t2 > t1, "t2 ({t2}) <= t1 ({t1}) — monotonic violated");
    }

    #[test]
    fn monotonic_ns_returns_nonzero() {
        // Boot time depuis epoch ≫ 0 sur tout système Linux.
        assert!(monotonic_ns() > 0);
    }
}
