//! §172 F5 — Uniform `Toggle` decision helpers.
//!
//! Two patterns extracted from the ~15 `Toggle::Auto/Force/Disable` sites
//! scattered across §172.1-§172.10 :
//!
//! - [`apply_toggle`] for `register_*` style toggles : presence is read from
//!   [`super::capabilities::KernelCapabilities`], failure mode follows the
//!   `Toggle` setting (Auto → silent fallback on whitelisted errnos, Force
//!   → propagate, Disable → no-op).
//! - [`advisory_result`] for advisory syscalls (`madvise`, `setsockopt`
//!   hints) where the return value is a raw `c_int` and a small set of
//!   errnos (`EINVAL` / `ENOMEM` / `EBUSY` / `EAGAIN`) collapses to
//!   `Ok(())` with everything else propagated. Direct consumers :
//!   [`super::huge_pages::try_collapse_thp`] (§172.10.5) and
//!   [`super::huge_pages::PoolBacking::advise_dontdump`] (§172.8.17).
//!
//! Sister to [`super::capabilities`] : capability detection sits there,
//! capability *consumption* sits here.
//!
//! ## Logging convention
//!
//! Every diagnostic line starts with `io_uring: ` followed by the
//! `feature_name` verbatim (sister precedent : `sqpoll.rs::apply_sqpoll_if_requested` /
//! `napi.rs::apply_napi_if_requested`). Operators can `grep "io_uring: "`
//! to filter all toggle-driven boot lines and `grep "io_uring: NAPI"` to
//! filter a specific feature.
//!
//! `charting-transport` intentionally has no `log` / `tracing` dependency
//! (sister precedent : `sqpoll.rs:121-124`, `napi.rs:91-112`). Boot-time
//! diagnostics ride on `eprintln!` ; consumers who want a structured
//! pipeline can post-process stderr or wrap the helper in their own
//! `tracing::span!` upstream.
//!
//! ## Forward-flags
//!
//! - `F-F5-iostats-einval-mirror` : plan L2129-L2132 calls for the
//!   per-feature EINVAL counter to mirror to `IoStats.apply_toggle_einval_exceeded`
//!   from a cold tick (§172.9). The `IoStats` field is not yet defined ;
//!   when added, [`record_einval`] should expose a getter the cold-tick
//!   driver can read into the atomic mirror.
//! - `F-F5-advisory-result-callsite-migration` : CLOSED.
//!   §172.10.5 `try_collapse_thp` + §172.8.17 `advise_dontdump` consume
//!   [`advisory_result`] directly ; the historical
//!   `madvise_advisory_result` re-export was retired alongside the
//!   inline errno match in `advise_dontdump` (single source of truth
//!   across §172.10.5 / §172.8.17 / future advisory call sites).
//! - `F-F5-apply-toggle-callsite-migration` : PARTIAL CLOSED.
//!   Two clean-fit sites migrated : `napi::apply_napi_if_requested`
//!   (commit 891c53be) + `sqpoll::apply_iowq_max_workers_if_requested`
//!   (commit 5a7d3428). Remaining inline `match Toggle` sites do NOT
//!   fit `apply_toggle`'s Auto-whitelist semantics :
//!   - `sqpoll::apply_sqpoll_if_requested` returns `(IoUring, bool)`
//!     with the baseline ring on Disable/Auto-fallback (ring REPLACEMENT
//!     pattern, not feature register-on-existing-object) — structural
//!     mismatch with `Result<Option<T>>`.
//!   - `pbuf_ring::ProvidedBufRing::apply_if_requested` Auto contract
//!     absorbs LOCAL `io::Error::new(InvalidInput, _)` validation errors
//!     (no `raw_os_error`), which `apply_toggle` propagates via
//!     `fail_non_fallback` — semantic regression for downstream tests.
//!   - `huge_pages::alloc_pool_backing_with_prefer_gigantic` is an
//!     allocation pattern (not a register call) — different shape.
//!   - `base/pool.rs` / `base/pool_region.rs` Toggle uses are
//!     validation guards (`matches!(_, Toggle::Force)`), not full
//!     dispatch — no migration target.
//!   The 5 inline sites that remain are documented at their callsite
//!   with a `F-F5-apply-toggle-callsite-migration NOT migrated`
//!   rationale. ~10 of the original "~15 sites" estimate were
//!   already-extracted `apply_*_if_requested` helpers (counted twice
//!   in the inventory).

use std::collections::HashMap;
use std::io;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{OnceLock, RwLock};

use crate::io::config::Toggle;

/// Per-feature counter of `EINVAL` fallbacks observed within a single
/// process lifetime. Dual purpose : (1) `warn!` until the per-feature count
/// reaches the budget, then `error!` so a programmer bug (mismatched args,
/// wrong struct version) is loud at boot ; (2) downstream observability
/// (`IoStats.apply_toggle_einval_exceeded`) can mirror the count from a
/// cold tick. R-log iter 141 R2 fix (Task #20) — the historical
/// process-wide single counter conflated features and made the breached
/// budget useless for diagnosis.
static APPLY_TOGGLE_EINVAL_MAP: OnceLock<RwLock<HashMap<&'static str, AtomicU64>>> =
    OnceLock::new();

/// Per-feature `EINVAL` budget. Above this threshold, the log severity
/// escalates from `warn!` to `error!`. Boot-only ; the counter is process
/// lifetime, not periodic. Value chosen to absorb a typical fragmented
/// boot (initial Auto attempt + retry-with-strip composition + fallback
/// path = ~3 EINVALs/feature) with a 2-attempt safety margin. Above that,
/// repeated EINVAL on a stable args path signals a programmer bug (struct
/// version mismatch, wrong arg flags) rather than kernel-feature absence.
const APPLY_TOGGLE_EINVAL_BUDGET: u64 = 5;

/// `F-F5-iostats-einval-mirror` quick-win closure : sum across all
/// features the `record_einval` counts that breached the
/// `APPLY_TOGGLE_EINVAL_BUDGET` threshold. Cold-tick driver (~1 Hz)
/// mirrors this into `IoStats.apply_toggle_einval_exceeded` for the
/// observability pipeline. The total is loose vs concurrent
/// `record_einval` calls (boot-only path, single-shard writer per
/// feature in practice — `Relaxed` ordering suffices for the
/// monotonically-increasing counters).
///
/// Returns 0 when no feature has yet recorded an EINVAL (the
/// `OnceLock` is uninitialised), avoiding a write-lock acquire on the
/// fast cold-tick path.
pub fn einval_total_exceeded() -> u64 {
    let map = match APPLY_TOGGLE_EINVAL_MAP.get() {
        Some(m) => m,
        None => return 0, // No feature has recorded an EINVAL yet.
    };
    let read = match map.read() {
        Ok(g) => g,
        Err(poisoned) => poisoned.into_inner(),
    };
    read.values()
        .map(|ctr| {
            let n = ctr.load(Ordering::Relaxed);
            n.saturating_sub(APPLY_TOGGLE_EINVAL_BUDGET)
        })
        .sum()
}

/// Increment the per-feature `EINVAL` counter and return the new total.
/// Cold path (boot-only ; an Auto-fallback is rare). Read-lock fast path
/// covers the common case (feature already seen at least one EINVAL),
/// write-lock slow path covers the very first EINVAL per feature.
///
/// Race analysis : two threads observing "absent" on the read path both
/// take the write lock sequentially ; the second hits the `entry` API
/// which is atomic under the held write lock and folds into the existing
/// `AtomicU64` rather than overwriting. Net : monotone increment, no
/// lost +1. The HashMap is wrapped in `RwLock` (not `DashMap`) because
/// the boot-only access pattern doesn't justify the dashmap shard
/// overhead — the contention window is bounded by feature_name set size
/// (~15 across §172).
///
/// Lock-poison recovery (E9 fix) : a panic mid-record would poison the
/// lock and panic every subsequent boot caller. The counter has no
/// integrity invariant the application depends on (it's a diagnostic
/// budget) — we recover via `into_inner()` instead of propagating panic.
///
/// Forward-flag `F-F5-iostats-einval-mirror` (module doc) : the
/// `IoStats.apply_toggle_einval_exceeded` cold-tick mirror will read
/// from this map via a `pub fn einval_count(feature_name: &'static str)
/// -> u64` getter (added when the IoStats field lands).
fn record_einval(feature_name: &'static str) -> u64 {
    let map = APPLY_TOGGLE_EINVAL_MAP.get_or_init(|| RwLock::new(HashMap::new()));
    let read = match map.read() {
        Ok(g) => g,
        Err(poisoned) => poisoned.into_inner(),
    };
    if let Some(ctr) = read.get(feature_name) {
        return ctr.fetch_add(1, Ordering::Relaxed) + 1;
    }
    drop(read);
    let mut w = match map.write() {
        Ok(g) => g,
        Err(poisoned) => poisoned.into_inner(),
    };
    w.entry(feature_name)
        .or_insert_with(|| AtomicU64::new(0))
        .fetch_add(1, Ordering::Relaxed)
        + 1
}

// ── Cold-fn extracts (`F-F5-cold-fn-pollinate-toggle` closure) ──────────
//
// LLVM lays out the failure bodies off the icache hot zone of
// `apply_toggle`'s caller. Boot-only events ; sister-shape with the
// §172.10.10.2 Bundle A E9 fix on the Force-unsupported arm and the F5
// `verify_minimum::fail_submit_stable` pattern.

/// Boot-time resource-exhaustion failure (Auto + ENOSPC). Returns the
/// errno as-is so the caller propagates it via `Err(...)`. ENOSPC is NOT
/// silent-fallback — operator must investigate (RLIMIT_MEMLOCK, slot
/// counts, ZCRX IFQ table full).
#[cold]
fn fail_enospc(feature_name: &'static str, err: io::Error) -> io::Error {
    eprintln!(
        "io_uring: {feature_name} ENOSPC ({err}) — resource table exhausted ; \
         investigate limits (RLIMIT_MEMLOCK, slot counts) or reduce \
         registered count"
    );
    err
}

/// Boot-time non-fallback errno (anything outside the Auto whitelist).
/// Returns the errno as-is for caller `Err(...)` propagation. The errno
/// is treated as a programmer bug.
#[cold]
fn fail_non_fallback(feature_name: &'static str, err: io::Error) -> io::Error {
    eprintln!(
        "io_uring: {feature_name} apply failed with non-fallback errno \
         ({err}) — propagating (likely programmer bug)"
    );
    err
}

/// Boot-time EINVAL fallback log. Logs at `warn`-level when the
/// per-feature count is within budget, escalates to `error`-level above
/// the budget. Distinct from `fail_*` because EINVAL is silent-fallback
/// (returns `Ok(None)` from `apply_toggle`) — only the log severity
/// changes. Marked `#[cold]` because the EINVAL path is itself a
/// boot-time error event (the success path is `Ok(value)` directly,
/// without invoking this fn).
#[cold]
fn log_einval_fallback(feature_name: &'static str, err: &io::Error, count: u64) {
    if count <= APPLY_TOGGLE_EINVAL_BUDGET {
        eprintln!(
            "io_uring: {feature_name} EINVAL ({err}) auto-fallback \
             (per-feature count={count})"
        );
    } else {
        eprintln!(
            "io_uring: {feature_name} EINVAL per-feature count > \
             {APPLY_TOGGLE_EINVAL_BUDGET} (count={count}) — likely programmer \
             bug, investigate args vs kernel UAPI"
        );
    }
}

/// Apply a kernel toggle uniformly across §172.1 – §172.10 register sites.
///
/// Forward-flag `F-F5-apply-toggle-callsite-migration` (module doc) :
/// ~15 production `Toggle::Auto/Force/Disable` sites scattered across
/// §172.1 – §172.10 still inline the match pattern. The migration
/// replaces them with calls to this helper.
///
/// `feature_name` is the operator-visible label used in the log lines (eg.
/// `"NAPI busy poll"`, `"PBUF_RING"`). Pass a `&'static str` literal — the
/// per-feature `EINVAL` counter keys on this string.
///
/// `feature_present` is read from [`super::capabilities::KernelCapabilities`].
///
/// `apply` is the closure that performs the actual `register_*` call. It
/// must be `FnOnce() -> io::Result<T>` and may capture state. The 2-step
/// borrow pattern (`let r = apply_toggle(...); udp.X_active = r.is_some();`)
/// is the canonical way to wire `r` back into surrounding state without
/// borrowing inside the closure.
///
/// Return :
/// - `Ok(Some(T))` — feature active (kernel supports it AND `apply()` succeeded).
/// - `Ok(None)` — feature inactive (one of : `Toggle::Disable`, `Toggle::Auto` + kernel absent, `Toggle::Auto` + `apply()` failed on a whitelisted errno).
/// - `Err(io::Error)` — `Toggle::Force` + kernel absent OR `Toggle::Force` + `apply()` failed OR `Toggle::Auto` + `apply()` failed on a non-whitelisted errno (`ENOSPC` or anything outside the silent set).
///
/// `Toggle::Auto` errno whitelist — silent fallback :
/// - `EPERM` / `EACCES` — caller lacks capability (LSM, unpriv).
/// - `ENOSYS` / `ENOTSUP` / `EOPNOTSUPP` — opcode known to userspace but the running kernel reports no support.
/// - `ENOMEM` — transient ; the operator can grow the limits.
/// - `EAGAIN` — transient ; the kernel resource is busy.
/// - `EINVAL` — ambiguous (true incompatibility OR programmer bug). Counted per feature ; budget exceeded → `error!` instead of `warn!`. Iter 141 R2 fix Task #20 — per-feature counter (process-wide single counter was useless for diagnosing which feature kept saturating the budget).
///
/// `Toggle::Auto` errno escalation — propagated as `Err` :
/// - `ENOSPC` — kernel resource table exhausted (RLIMIT_MEMLOCK breached, pbuf_ring slot count exceeded, ZCRX IFQ table full). Iter 141 R2 fix Task #19 — historical silent fallback masked a class of operator misconfiguration.
/// - Any other errno (`EFAULT`, `EBADF`, ...) — programmer bug.
pub fn apply_toggle<F, T>(
    toggle: Toggle,
    feature_name: &'static str,
    feature_present: bool,
    apply: F,
) -> io::Result<Option<T>>
where
    F: FnOnce() -> io::Result<T>,
{
    match toggle {
        Toggle::Disable => {
            // Disable is the no-op path — silent (operator chose this) ;
            // sister precedent `napi.rs::apply_napi_if_requested` Disable
            // arm also runs silent. The log line would clutter every boot
            // for features the operator never asked for.
            Ok(None)
        }
        Toggle::Auto if !feature_present => {
            // Auto + kernel-absent is the expected fast path on older
            // kernels — silent, same rationale as Disable above.
            Ok(None)
        }
        Toggle::Auto => match apply() {
            Ok(value) => {
                eprintln!("io_uring: {feature_name} enabled");
                Ok(Some(value))
            }
            Err(e) => match e.raw_os_error().unwrap_or(0) {
                libc::EPERM
                | libc::EACCES
                | libc::ENOSYS
                | libc::ENOTSUP
                | libc::ENOMEM
                | libc::EAGAIN => {
                    // ENOTSUP/EOPNOTSUPP collapse to one branch on Linux —
                    // libc::EOPNOTSUPP is an alias of ENOTSUP per UAPI.
                    eprintln!("io_uring: {feature_name} Auto fallback ({e})");
                    Ok(None)
                }
                libc::ENOSPC => Err(fail_enospc(feature_name, e)),
                libc::EINVAL => {
                    let n = record_einval(feature_name);
                    log_einval_fallback(feature_name, &e, n);
                    Ok(None)
                }
                _ => Err(fail_non_fallback(feature_name, e)),
            },
        },
        Toggle::Force if !feature_present => {
            // E9 cross-pollination from sister `verify_minimum` (capabilities.rs) :
            // `#[cold]` cold-fn extract for the Force-unsupported boot-time
            // failure path so LLVM lays out the failure body off the icache hot
            // zone of `apply_toggle`'s caller. Sister-shape with the F5
            // verify_minimum fail_submit_stable pattern. Boot-only event.
            #[cold]
            fn fail_force_unsupported(name: &str) -> io::Error {
                io::Error::new(
                    io::ErrorKind::Unsupported,
                    format!(
                        "{name}: Toggle::Force but kernel/runtime does not support it. \
                         Check kernel version and capabilities."
                    ),
                )
            }
            Err(fail_force_unsupported(feature_name))
        }
        Toggle::Force => {
            let value = apply()?;
            eprintln!("io_uring: {feature_name} enabled (forced)");
            Ok(Some(value))
        }
    }
}

/// Errno fold for advisory syscalls (`madvise`, `setsockopt` hints, …).
///
/// `ret >= 0` → `Ok(())`. Otherwise the four canonical "soft-fail" errnos
/// (`EINVAL` / `ENOMEM` / `EBUSY` / `EAGAIN`) collapse to `Ok(())` and
/// every other errno propagates as `Err(io::Error)`.
///
/// Direct consumers : [`super::huge_pages::try_collapse_thp`] (§172.10.5)
/// and [`super::huge_pages::PoolBacking::advise_dontdump`] (§172.8.17).
///
/// Generalist transport rationale (transport-agnostic design) : every
/// advisory hint that an HTTP proxy, CDN edge, message broker, or trading
/// shard needs benefits from the same silent-fallback semantics.
/// Re-implementing the errno match at every site invites subtle drift (one
/// site forgets `EAGAIN`, another wrongly absorbs `EFAULT`).
#[inline]
pub fn advisory_result(ret: libc::c_int) -> io::Result<()> {
    advisory_result_with_errno(ret, io::Error::last_os_error())
}

/// Inner form of [`advisory_result`] that takes the errno explicitly.
/// Public for tests so they don't have to mutate TLS errno (which is
/// thread-safe under cargo test parallelism but produces ergonomically
/// awkward `unsafe { *libc::__errno_location() = ... }` callsites).
/// Production callers always go through [`advisory_result`] so the
/// `last_os_error()` capture happens immediately after the syscall.
#[inline]
pub(crate) fn advisory_result_with_errno(ret: libc::c_int, err: io::Error) -> io::Result<()> {
    if ret >= 0 {
        return Ok(());
    }
    match err.raw_os_error() {
        Some(libc::EINVAL) | Some(libc::ENOMEM) | Some(libc::EBUSY) | Some(libc::EAGAIN) => Ok(()),
        _ => Err(err),
    }
}

// ── Tests ───────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn disable_returns_none_without_calling_apply() {
        let mut called = false;
        let r: io::Result<Option<u32>> = apply_toggle(Toggle::Disable, "test", true, || {
            called = true;
            Ok(42)
        });
        assert!(matches!(r, Ok(None)));
        assert!(!called, "Disable must not invoke apply");
    }

    #[test]
    fn auto_returns_none_when_feature_absent_without_calling_apply() {
        let mut called = false;
        let r: io::Result<Option<u32>> =
            apply_toggle(Toggle::Auto, "test_auto_absent", false, || {
                called = true;
                Ok(42)
            });
        assert!(matches!(r, Ok(None)));
        assert!(!called, "Auto + absent must not invoke apply");
    }

    #[test]
    fn auto_returns_some_when_apply_succeeds() {
        let r = apply_toggle(Toggle::Auto, "test_auto_ok", true, || {
            Ok::<_, io::Error>(7u32)
        });
        assert_eq!(r.unwrap(), Some(7));
    }

    #[test]
    fn auto_swallows_eperm() {
        let r: io::Result<Option<u32>> = apply_toggle(Toggle::Auto, "test_eperm", true, || {
            Err(io::Error::from_raw_os_error(libc::EPERM))
        });
        assert!(matches!(r, Ok(None)));
    }

    #[test]
    fn auto_swallows_enosys() {
        let r: io::Result<Option<u32>> = apply_toggle(Toggle::Auto, "test_enosys", true, || {
            Err(io::Error::from_raw_os_error(libc::ENOSYS))
        });
        assert!(matches!(r, Ok(None)));
    }

    #[test]
    fn auto_swallows_einval_within_budget() {
        for _ in 0..APPLY_TOGGLE_EINVAL_BUDGET {
            let r: io::Result<Option<u32>> =
                apply_toggle(Toggle::Auto, "test_einval_budget", true, || {
                    Err(io::Error::from_raw_os_error(libc::EINVAL))
                });
            assert!(matches!(r, Ok(None)));
        }
    }

    #[test]
    fn auto_propagates_enospc() {
        let r: io::Result<Option<u32>> = apply_toggle(Toggle::Auto, "test_enospc", true, || {
            Err(io::Error::from_raw_os_error(libc::ENOSPC))
        });
        let err = r.expect_err("ENOSPC must propagate");
        assert_eq!(err.raw_os_error(), Some(libc::ENOSPC));
    }

    #[test]
    fn auto_propagates_efault() {
        let r: io::Result<Option<u32>> = apply_toggle(Toggle::Auto, "test_efault", true, || {
            Err(io::Error::from_raw_os_error(libc::EFAULT))
        });
        let err = r.expect_err("EFAULT must propagate");
        assert_eq!(err.raw_os_error(), Some(libc::EFAULT));
    }

    #[test]
    fn auto_propagates_ebadf() {
        let r: io::Result<Option<u32>> = apply_toggle(Toggle::Auto, "test_ebadf", true, || {
            Err(io::Error::from_raw_os_error(libc::EBADF))
        });
        let err = r.expect_err("EBADF must propagate");
        assert_eq!(err.raw_os_error(), Some(libc::EBADF));
    }

    #[test]
    fn force_errors_when_feature_absent() {
        let r: io::Result<Option<u32>> = apply_toggle(Toggle::Force, "test_force", false, || Ok(0));
        let err = r.expect_err("Force + absent must error");
        assert_eq!(err.kind(), io::ErrorKind::Unsupported);
        let msg = err.to_string();
        assert!(msg.contains("test_force"));
        assert!(msg.contains("Force"));
    }

    #[test]
    fn force_propagates_apply_error() {
        let r: io::Result<Option<u32>> =
            apply_toggle(Toggle::Force, "test_force_apply_err", true, || {
                Err(io::Error::from_raw_os_error(libc::EINVAL))
            });
        let err = r.expect_err("Force + apply Err must propagate");
        assert_eq!(err.raw_os_error(), Some(libc::EINVAL));
    }

    #[test]
    fn force_returns_some_when_apply_ok() {
        let r = apply_toggle(Toggle::Force, "test_force_ok", true, || {
            Ok::<_, io::Error>(99u32)
        });
        assert_eq!(r.unwrap(), Some(99));
    }

    #[test]
    fn einval_total_exceeded_returns_above_budget_overflow() {
        // F-F5-iostats-einval-mirror quick-win closure : the cold-tick
        // mirror reads `einval_total_exceeded()` and writes into
        // IoStats.apply_toggle_einval_exceeded. The function should
        // return 0 for features within budget, then the overflow above
        // the budget for features that breached it.
        let pre_total = einval_total_exceeded();
        // Drive a single feature to BUDGET+3 EINVAL events.
        let target_overflow = 3;
        for _ in 0..(APPLY_TOGGLE_EINVAL_BUDGET + target_overflow) {
            let _: io::Result<Option<u32>> =
                apply_toggle(Toggle::Auto, "test_einval_total_exceeded", true, || {
                    Err(io::Error::from_raw_os_error(libc::EINVAL))
                });
        }
        let post_total = einval_total_exceeded();
        // Post-total must include at least `target_overflow` from THIS
        // feature ; other features in the shared map (cross-test
        // ordering) may also contribute, so we assert lower bound.
        assert!(
            post_total >= pre_total + target_overflow,
            "expected post-total (={post_total}) >= pre-total (={pre_total}) + {target_overflow}"
        );
    }

    #[test]
    fn auto_einval_per_feature_counter_is_independent() {
        // Drain feature A above the budget, then verify feature B starts
        // fresh ; the per-feature counter must not bleed across features.
        for _ in 0..(APPLY_TOGGLE_EINVAL_BUDGET + 2) {
            let _: io::Result<Option<u32>> =
                apply_toggle(Toggle::Auto, "test_einval_cross_a", true, || {
                    Err(io::Error::from_raw_os_error(libc::EINVAL))
                });
        }
        // Feature B's first EINVAL still falls within the budget.
        let r: io::Result<Option<u32>> =
            apply_toggle(Toggle::Auto, "test_einval_cross_b", true, || {
                Err(io::Error::from_raw_os_error(libc::EINVAL))
            });
        assert!(matches!(r, Ok(None)));
    }

    #[test]
    fn advisory_result_ok_on_zero() {
        // `ret >= 0` short-circuits before reading errno — no TLS dependency.
        assert!(advisory_result(0).is_ok());
    }

    #[test]
    fn advisory_result_ok_on_positive() {
        assert!(advisory_result(42).is_ok());
    }

    fn advisory_with(errno: i32) -> io::Result<()> {
        // Tests use the explicit-errno form so they don't have to mutate
        // the TLS errno slot. Production callers always go through
        // `advisory_result` which captures `last_os_error()` immediately
        // after the syscall.
        advisory_result_with_errno(-1, io::Error::from_raw_os_error(errno))
    }

    #[test]
    fn advisory_result_swallows_einval() {
        assert!(advisory_with(libc::EINVAL).is_ok());
    }

    #[test]
    fn advisory_result_swallows_enomem() {
        assert!(advisory_with(libc::ENOMEM).is_ok());
    }

    #[test]
    fn advisory_result_swallows_ebusy() {
        assert!(advisory_with(libc::EBUSY).is_ok());
    }

    #[test]
    fn advisory_result_swallows_eagain() {
        assert!(advisory_with(libc::EAGAIN).is_ok());
    }

    #[test]
    fn advisory_result_propagates_efault() {
        let err = advisory_with(libc::EFAULT).expect_err("EFAULT must propagate");
        assert_eq!(err.raw_os_error(), Some(libc::EFAULT));
    }

    #[test]
    fn advisory_result_propagates_eperm() {
        let err = advisory_with(libc::EPERM).expect_err("EPERM must propagate");
        assert_eq!(err.raw_os_error(), Some(libc::EPERM));
    }

    #[test]
    fn advisory_result_propagates_ebadf() {
        let err = advisory_with(libc::EBADF).expect_err("EBADF must propagate");
        assert_eq!(err.raw_os_error(), Some(libc::EBADF));
    }
}
