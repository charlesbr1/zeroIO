//! §172.6 — NAPI busy poll at the io_uring ring level (`IORING_REGISTER_NAPI`).
//!
//! Linux 6.9 introduces `IORING_REGISTER_NAPI`: busy polling is configured
//! at the io_uring ring level (not per socket). The kernel polls the NAPI
//! contexts associated with the ring's sockets for N microseconds before
//! sleeping — RX latency drops from ~10-50 µs (interrupt path) to ~1-5 µs
//! (busy poll path).
//!
//! This module provides the boot-time helper `apply_napi_if_requested`
//! which follows the canonical `Toggle` semantics (Auto/Force/Disable) —
//! pattern §172.3 `apply_sqpoll_if_requested` /
//! `apply_iowq_max_workers_if_requested`. The register/unregister plumbing
//! lives on `UringCore` (cf. mod.rs `register_napi` / `unregister_napi`),
//! consumed by BAIFC §172.10.8.2 for dynamic post-boot re-registration.
//!
//! Boot ordering (cf. plan L7114-7138):
//! ```text
//! 1. UringCore::new (ring built)
//! 2. apply_sqpoll_if_requested (§172.3)        ← ring rebuild if SQPOLL
//! 3. apply_napi_if_requested (§172.6)          ← register_napi probe + apply
//! 4. boot_apply_uring_resources (§172.4)       ← register_buffers + iowq + PBR
//! ```
//!
//! `IORING_REGISTER_NAPI` × `IORING_SETUP_SQPOLL` are **orthogonal** (cf.
//! plan L7071-L7088): NAPI polls the sockets, SQPOLL polls the SQ ring. In
//! SQPOLL mode, the app thread no longer submits, but it can still issue
//! `IORING_ENTER_GETEVENTS` — the NAPI busy poll then runs in the app
//! thread context when it waits for CQEs. No conflict.
//!
//! BAIFC §172.10.8.2 will consume `apply_napi_if_requested` at boot
//! (initial probe + optional `busy_poll_us` seed), then `register_napi` /
//! `unregister_napi` for dynamic Hot↔Warm transitions (debounced 1 s
//! minimum, F4 pattern).

use std::io;

use io_uring::IoUring;

use crate::io::config::{Toggle, UringNapiConfig};
use crate::io::linux_uring::toggle::apply_toggle;

/// §172.6 — Applies NAPI busy poll registration when requested by config.
///
/// Returns `true` if NAPI busy poll is now active on the ring, `false`
/// otherwise (Disable, Auto fallback, or `busy_poll_us == 0` no-register
/// path).
///
/// `Toggle` semantics:
/// - `Disable`: no-op, returns `false`.
/// - `Auto + busy_poll_us == 0`: no register (BAIFC §172.10.8.2 takes
///   over at first cold tick); returns `false`.
/// - `Auto + busy_poll_us > 0`: tries the syscall; all kernel errors
///   absorbed silently (ENOSYS/EINVAL on kernel < 6.9, LSM denials,
///   transient errnos) → `false` + eprintln notice. Matches
///   `apply_sqpoll_if_requested` / `apply_iowq_max_workers_if_requested`
///   precedent.
/// - `Force`: tries the syscall (kernel arbitrates `busy_poll_us == 0`
///   per driver — BAIFC seed semantics); any error propagates fail-fast.
///
/// # Why a free function rather than a method on `UringCore`
///
/// Parity with `apply_sqpoll_if_requested` /
/// `apply_iowq_max_workers_if_requested` only; `&IoUring` is sufficient
/// since lifecycle tracking (`napi_active`) lives on `UringCore` and is
/// only updated at boot via the wrapper method
/// `UringCore::apply_napi_if_requested`. BAIFC §172.10.8.2 will use the
/// cold-path `core.register_napi(target_us, prefer)` directly post-boot
/// (cf. plan L14010-L14011) — not this helper.
///
/// # Errors
///
/// Only `Toggle::Force` propagates errors. Auto absorbs all kernel errors
/// silently with an eprintln notice; Disable is infallible.
pub fn apply_napi_if_requested(ring: &IoUring, config: &UringNapiConfig) -> io::Result<bool> {
    // §172.6 plan L7203-L7209 — `Auto + busy_poll_us == 0` no-op boot path
    // (BAIFC §172.10.8.2 takes over at first cold tick via
    // `UringCore::register_napi`). Pre-check stays outside `apply_toggle`
    // because it depends on `busy_poll_us` (not Toggle alone).
    if matches!(config.register_napi, Toggle::Auto) && config.busy_poll_us == 0 {
        return Ok(false);
    }
    // F-F5-apply-toggle-callsite-migration — canonical first migration
    // (plan body L2428 + R2 sketch). `feature_present = true` : kernel
    // capability gating happens via apply_toggle's Auto errno absorption
    // (EINVAL/ENOSYS kernel < 6.9 → silent fallback). The detailed
    // values (busy_poll_us / prefer_busy_poll) are operator-readable from
    // the TOML config ; apply_toggle's uniform "{feature_name} enabled"
    // log line replaces the prior value-printing eprintln.
    let r = apply_toggle(config.register_napi, "NAPI busy poll", true, || {
        ring.submitter()
            .register_napi(config.busy_poll_us, config.prefer_busy_poll)
    })?;
    Ok(r.is_some())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::io::config::{Toggle, UringCoreConfig, UringNapiConfig};
    use crate::io::linux_uring::{build_baseline_ring, MIN_IO_URING_ENTRIES};

    /// §172.6 test — `Disable` is a no-op: no syscall, returns `false`.
    #[test]
    #[cfg_attr(miri, ignore = "io_uring setup unsupported by miri")]
    fn apply_napi_disable_is_noop() {
        let cfg = UringCoreConfig {
            sq_entries: MIN_IO_URING_ENTRIES,
            ..UringCoreConfig::default()
        };
        let ring = build_baseline_ring(&cfg).unwrap();
        let napi_cfg = UringNapiConfig {
            register_napi: Toggle::Disable,
            ..UringNapiConfig::default()
        };
        let active = apply_napi_if_requested(&ring, &napi_cfg).expect("Disable Ok");
        assert!(!active, "Disable ⇒ no NAPI active");
    }

    /// §172.6 test — `Auto` + `busy_poll_us = 0` is a no-op (no syscall):
    /// BAIFC §172.10.8.2 will take over at the first cold tick. Returns
    /// `false` (not active at boot time).
    #[test]
    #[cfg_attr(miri, ignore = "io_uring setup unsupported by miri")]
    fn apply_napi_busy_poll_zero_does_not_register() {
        let cfg = UringCoreConfig {
            sq_entries: MIN_IO_URING_ENTRIES,
            ..UringCoreConfig::default()
        };
        let ring = build_baseline_ring(&cfg).unwrap();
        let napi_cfg = UringNapiConfig {
            register_napi: Toggle::Auto,
            busy_poll_us: 0,
            ..UringNapiConfig::default()
        };
        let active = apply_napi_if_requested(&ring, &napi_cfg).expect("Auto + 0 Ok");
        assert!(!active, "busy_poll_us=0 + Auto ⇒ no register, no active");
    }

    /// §172.6 test — `Auto` + `busy_poll_us > 0`: success if kernel >= 6.9
    /// (NAPI active), silent fallback otherwise (`false`). The Auto
    /// contract never propagates errors. The test passes in both cases.
    #[test]
    #[cfg_attr(miri, ignore = "io_uring register_napi syscall unsupported by miri")]
    fn apply_napi_auto_succeeds_or_fallbacks_silently() {
        let cfg = UringCoreConfig {
            sq_entries: MIN_IO_URING_ENTRIES,
            ..UringCoreConfig::default()
        };
        let ring = build_baseline_ring(&cfg).unwrap();
        let napi_cfg = UringNapiConfig {
            register_napi: Toggle::Auto,
            busy_poll_us: 50,
            prefer_busy_poll: false,
        };
        // Auto ne doit JAMAIS propager d'erreur — kernel < 6.9 absorbe
        // EINVAL/ENOSYS silencieusement, kernel >= 6.9 succède.
        let _active = apply_napi_if_requested(&ring, &napi_cfg)
            .expect("Auto ne doit jamais propager d'erreur");
        // Cleanup si succès kernel 6.9+ (idempotent ; absorbe EINVAL si
        // pas registered).
        let _ = ring.submitter().unregister_napi();
    }

    /// §172.6 test — `Force` propagates errors fail-fast. On kernel 6.9+,
    /// register must succeed; on kernel < 6.9 the test accepts EINVAL/
    /// ENOSYS as a valid outcome for the Force contract.
    #[test]
    #[cfg_attr(miri, ignore = "io_uring register_napi syscall unsupported by miri")]
    fn apply_napi_force_propagates_or_succeeds() {
        let cfg = UringCoreConfig {
            sq_entries: MIN_IO_URING_ENTRIES,
            ..UringCoreConfig::default()
        };
        let ring = build_baseline_ring(&cfg).unwrap();
        let napi_cfg = UringNapiConfig {
            register_napi: Toggle::Force,
            busy_poll_us: 50,
            prefer_busy_poll: false,
        };
        match apply_napi_if_requested(&ring, &napi_cfg) {
            Ok(active) => {
                assert!(active, "Force succès ⇒ active=true");
                // Cleanup.
                let _ = ring.submitter().unregister_napi();
            }
            Err(e) => {
                // EINVAL/ENOSYS sur kernel < 6.9 acceptables — le contrat
                // fail-fast est respecté.
                let errno = e.raw_os_error().unwrap_or(0);
                assert!(
                    matches!(errno, libc::EINVAL | libc::ENOSYS | libc::EOPNOTSUPP),
                    "errno {errno} inattendu pour NAPI Force fail"
                );
            }
        }
    }

    /// §172.6 Step 7 (E-I6) — `Force + busy_poll_us = 0` is *helper-allowed*
    /// (BAIFC seed semantics, cf. rustdoc `apply_napi_if_requested`). The
    /// helper does not block the syscall; the kernel arbitrates:
    /// - Kernel 6.9+ typically accepts `register_napi(0, false)` as
    ///   "register but no busy poll yet" (BAIFC will trigger the re-register
    ///   with target_us > 0 on the first cold tick).
    /// - Kernel < 6.9 returns EINVAL/ENOSYS (feature absent).
    /// - Kernel 6.9+ may also reject with EINVAL if the NAPI driver does
    ///   not expose `busy_poll_usecs == 0` as a valid value.
    ///
    /// The Force fail-fast contract propagates every outcome; the test
    /// passes whatever the kernel verdict.
    #[test]
    #[cfg_attr(miri, ignore = "io_uring register_napi syscall unsupported by miri")]
    fn apply_napi_force_with_busy_poll_zero_kernel_arbitrates() {
        let cfg = UringCoreConfig {
            sq_entries: MIN_IO_URING_ENTRIES,
            ..UringCoreConfig::default()
        };
        let ring = build_baseline_ring(&cfg).unwrap();
        let napi_cfg = UringNapiConfig {
            register_napi: Toggle::Force,
            busy_poll_us: 0,
            prefer_busy_poll: false,
        };
        match apply_napi_if_requested(&ring, &napi_cfg) {
            Ok(active) => {
                // Force + 0 accepté par le kernel (BAIFC seed mode).
                assert!(active, "Force + 0 succès ⇒ active=true");
                let _ = ring.submitter().unregister_napi();
            }
            Err(e) => {
                // Kernel rejette (EINVAL/ENOSYS/EOPNOTSUPP) — Force propage.
                let errno = e.raw_os_error().unwrap_or(0);
                assert!(
                    matches!(errno, libc::EINVAL | libc::ENOSYS | libc::EOPNOTSUPP),
                    "errno {errno} inattendu pour NAPI Force + 0 fail"
                );
            }
        }
    }
}
