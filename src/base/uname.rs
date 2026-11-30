//! `uname(2)` kernel version detection — generalist transport helper.
//!
//! `F-F5-uname-base-migration` quick-win closure : consolidates the two
//! historical uname parsers from `io/linux_uring/capabilities.rs`
//! (`kernel_version` + `parse_release_to_major_minor`) and
//! `io/probe.rs` (`kernel_release` + `kernel_release_supports_recvmsg_multishot`)
//! into a single canonical home. Plan §F5 L1739/L1953 prescribed the
//! relocation ; the F5 saga R-saga deferred it pending consumer count
//! stabilization (now 2 production callers : `KernelCapabilities::probe`
//! via `detect_udp_max_segments` + `crate::io::probe::current_kernel_supports_recvmsg_multishot`).
//!
//! Sister-shape with the other transport-generalist parsers in `base/`
//! (`base/timer.rs` for monotonic clock, `base/wakeup.rs` for futex
//! protocol). Cold-path : called once per process at boot, cached via
//! `OnceLock` for `O(1)` subsequent reads.
//!
//! Linux-only by inheritance from the parent module ; non-Linux callers
//! are excluded by the `#[cfg(target_os = "linux")]` gate at consumer
//! sites (no client-side uname use).

#![cfg(target_os = "linux")]

use std::io;
use std::sync::OnceLock;

/// Cache du résultat `kernel_version()` (process-wide, immutable post-boot).
/// `OnceLock` est `Sync` — ASBB / NAPI controller / future hot-path callers
/// lisent sans contention. Plan L1953-L1956 explicitement : "parse une fois
/// via `OnceLock`, cache subsequent en O(1)".
static KERNEL_VERSION_CACHE: OnceLock<Option<(u32, u32)>> = OnceLock::new();

/// Parse `utsname.release` of `uname(2)` to `(major, minor)`. Tolerates the
/// classic `MAJOR.MINOR.PATCH-EXTRA` shape, cuts at the first NUL terminator
/// before decoding (post-NUL bytes are ABI-opaque on some kernels). Returns
/// `None` on uname(2) failure OR on `parse::<u32>()` overflow (10+ digit
/// numerics — saturating to `u32::MAX` would spuriously satisfy every
/// `m > X` gate).
///
/// Cold path, cached via the module-private `KERNEL_VERSION_CACHE`
/// `OnceLock` — first call takes the uname syscall, subsequent calls are
/// pure `OnceLock::get` reads.
pub fn kernel_version() -> Option<(u32, u32)> {
    *KERNEL_VERSION_CACHE.get_or_init(probe_kernel_version)
}

fn probe_kernel_version() -> Option<(u32, u32)> {
    let release = kernel_release()?;
    parse_release_to_major_minor(&release)
}

/// Read the running kernel's release string via `uname(2)`. Returns the
/// NUL-terminated portion of `utsname.release` decoded as UTF-8, or
/// `None` on syscall failure / non-UTF-8 bytes pre-NUL.
///
/// `pub(crate)` because all parser entry points (kernel_version,
/// `kernel_release_supports_recvmsg_multishot`) compose this helper ;
/// external consumers should always go through the typed parsers.
pub(crate) fn kernel_release() -> Option<String> {
    use std::mem::MaybeUninit;
    let mut uts = MaybeUninit::<libc::utsname>::zeroed();
    // SAFETY: F9-A1 — uname(2) writes into the MaybeUninit slot ; rc != 0
    // means the kernel did not fill it, in which case we bail out below.
    let rc = unsafe { libc::uname(uts.as_mut_ptr()) };
    if rc != 0 {
        return None;
    }
    // SAFETY: F9-F — POD `utsname` initialised by uname(2) above ; all
    // fields are byte arrays valid for any bit pattern.
    let uts = unsafe { uts.assume_init() };
    // SAFETY: F9-G — `utsname.release` is `[c_char; UTSNAME_MAXLEN]`. Cast
    // c_char → u8 est arch-agnostic (même width ; `c_char` est `u8` sur
    // aarch64 / `i8` sur x86_64). `.cast::<u8>()` est la forme préférée
    // par clippy ; survit aux deux archs sans `unnecessary_cast`.
    let release_bytes: &[u8] =
        unsafe { std::slice::from_raw_parts(uts.release.as_ptr().cast::<u8>(), uts.release.len()) };
    let nul_pos = release_bytes
        .iter()
        .position(|&b| b == 0)
        .unwrap_or(release_bytes.len());
    std::str::from_utf8(&release_bytes[..nul_pos])
        .ok()
        .map(str::to_owned)
}

/// `kernel_release` adapter that returns an `io::Result` for callers
/// that want errno-style failure surface (sister-shape with
/// `crate::io::probe::probe_uring_op_support`). The Err arm fires on
/// uname(2) failure ; non-UTF-8 bytes pre-NUL fold into Ok of the
/// truncated UTF-8 prefix (lossy, sister `String::from_utf8_lossy`).
pub fn kernel_release_io() -> io::Result<String> {
    kernel_release().ok_or_else(io::Error::last_os_error)
}

/// Parse a `MAJOR.MINOR.PATCH-EXTRA` kernel release string into
/// `(major, minor)`. Tolerates `10-200` style minor segments (takes
/// leading ASCII digits only) and returns `None` on overflow
/// (10+ digit numerics). Unit-testable with synthetic input — sister
/// to `kernel_release_supports_recvmsg_multishot` (consumer below).
pub fn parse_release_to_major_minor(release: &str) -> Option<(u32, u32)> {
    let mut iter = release.split('.').map(|s| {
        let digits = s
            .bytes()
            .position(|b| !b.is_ascii_digit())
            .map_or(s, |i| &s[..i]);
        digits.parse::<u32>().ok()
    });
    let major = iter.next()??;
    let minor = iter.next().and_then(|m| m).unwrap_or(0);
    Some((major, minor))
}

/// `IORING_OP_RECVMSG` multishot kernel-version gate (kernel 6.0+).
/// Sister to `crate::io::probe::current_kernel_supports_recvmsg_multishot`.
/// Returns `true` if the running kernel parses to ≥ (6, 0).
pub fn kernel_release_supports_recvmsg_multishot(release: &str) -> bool {
    parse_release_to_major_minor(release).is_some_and(|(m, n)| (m, n) >= (6, 0))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_canonical_shape() {
        assert_eq!(parse_release_to_major_minor("6.9.5"), Some((6, 9)));
        assert_eq!(
            parse_release_to_major_minor("6.8.0-107-generic"),
            Some((6, 8))
        );
        assert_eq!(
            parse_release_to_major_minor("6.19.10-200.fc43.aarch64"),
            Some((6, 19))
        );
    }

    #[test]
    fn parse_single_component_minor_zero() {
        assert_eq!(parse_release_to_major_minor("6"), Some((6, 0)));
    }

    #[test]
    fn parse_strips_trailing_non_digits_in_minor() {
        assert_eq!(parse_release_to_major_minor("5.10-200"), Some((5, 10)));
        assert_eq!(
            parse_release_to_major_minor("6.1.0-rc1+debug"),
            Some((6, 1))
        );
    }

    #[test]
    fn parse_returns_none_on_empty() {
        assert_eq!(parse_release_to_major_minor(""), None);
    }

    #[test]
    fn parse_returns_none_on_pure_non_numeric() {
        assert_eq!(parse_release_to_major_minor("foo.bar"), None);
    }

    #[test]
    fn parse_returns_none_on_overflow() {
        assert_eq!(parse_release_to_major_minor("99999999999.0"), None);
    }

    #[test]
    fn recvmsg_multishot_gate_kernel_5_19_below() {
        assert!(!kernel_release_supports_recvmsg_multishot("5.19.17-foo"));
    }

    #[test]
    fn recvmsg_multishot_gate_kernel_6_0_plus() {
        assert!(kernel_release_supports_recvmsg_multishot("6.0.0"));
        assert!(kernel_release_supports_recvmsg_multishot(
            "6.8.0-107-generic"
        ));
        assert!(kernel_release_supports_recvmsg_multishot("7.0.0"));
    }

    #[test]
    fn recvmsg_multishot_gate_handles_edge_cases() {
        assert!(!kernel_release_supports_recvmsg_multishot(""));
        assert!(kernel_release_supports_recvmsg_multishot("6"));
        assert!(!kernel_release_supports_recvmsg_multishot("5"));
        assert!(kernel_release_supports_recvmsg_multishot("6.1.0-rc1+debug"));
    }

    #[test]
    fn kernel_version_is_cached() {
        // First call may invoke uname ; subsequent calls hit OnceLock.
        let v1 = kernel_version();
        let v2 = kernel_version();
        assert_eq!(v1, v2);
    }

    #[test]
    fn kernel_version_parses_running_kernel() {
        let v = kernel_version().expect("uname succeeds on Linux dev box");
        // Project floor : kernel 5.5+. CI hosts on lower kernels skip
        // io_uring tests entirely (cfg-gated module).
        assert!(v.0 >= 5, "kernel major < 5 unsupported: {v:?}");
    }

    #[test]
    fn kernel_release_reads_uname() {
        let release = kernel_release().expect("uname succeeds on Linux dev box");
        assert!(!release.is_empty());
    }
}
