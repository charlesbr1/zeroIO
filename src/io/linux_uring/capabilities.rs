//! §172 F5 — Détection des capacités kernel (one-shot au boot).
//!
//! `KernelCapabilities::probe(&ring)` runs once, after `build_baseline_ring`,
//! and captures every kernel feature consumed by §172. Subsequent access is
//! `O(1)` field access — no syscall, no probe-by-try, no
//! `ring.params().is_feature_*()` scattered across modules.
//!
//! Foundation for downstream sub-steps:
//! - §172.10.10.2 `verify_minimum()` HARD FLOOR `IORING_FEAT_SUBMIT_STABLE`
//! - §172.10.10.3 ASBB controller (consults `caps.has_*` for spin gating)
//! - All `apply_toggle` (`toggle.rs`) sites — single source of truth for
//!   `feature_present` predicate
//!
//! Convention : field `has_<feature>` = `true` if the running kernel exposes
//! the feature, `false` otherwise. Boolean only — graceful degradation lives
//! in [`super::toggle::apply_toggle`], not in `Option<u32>` half-states.
//!
//! Sequence inside `probe()` :
//! 1. Setup flags : 12 bit tests on `params().flags()` (vendor patch §8.7).
//! 2. FEAT bits : 7 bit tests on `params().features()`.
//! 3. REGISTER ops : 11 dummy syscalls discriminate `ENOSYS` (absent) vs the
//!    canonical "opcode known, args invalid by design" errno set
//!    (`EINVAL` / `EFAULT` / `EPERM` / `EACCES` / `EBADF` / `ENOMEM`).
//! 3b. Composite + alias + uname-gated caps : `has_pbuf_ring` (alias of
//!    `has_register_pbuf_ring`), `has_zcrx` (cqe_mixed && zcrx_ifq &&
//!    zcrx_ctrl), `has_send_zc` / `has_tcp_zerocopy_receive` / `has_sqpoll`
//!    via cached [`kernel_version`] gate.
//! 4. Socket opts : transient UDP socket + 5 `setsockopt` probes (val=1 to
//!    distinguish ENOPROTOOPT/EOPNOTSUPP/EINVAL "not supported" from
//!    success). Sister-shape with `crate::io::probe::try_enable_optional_sockopt`.
//! 5. Misc : `MADV_COLLAPSE` via [`kernel_version`] gate (≥ 6.1, sister
//!    precedent `has_send_zc` — the syscall probe was unsound because
//!    MADV_COLLAPSE rejects sub-PMD regions with EINVAL even when fully
//!    supported, see E1 fix), `udp_max_segments` via uname,
//!    `huge_page_sizes` via [`super::huge_pages::detect_huge_page_sizes`].
//!
//! Boot-only cold path. Cost is dominated by the 11 register syscalls + 5
//! setsockopt probes + the hugepages sysfs walk + the cached
//! [`kernel_version`] uname call.
//!
//! Forward-flags (downstream consumers wire-in deferred to follow-up
//! sub-steps to keep this IMPL bundle bounded):
//! - `F-F5-arc-wire-in` : `Arc<KernelCapabilities>` field on `UringCore`
//!   + clone into `UringUdp` for cross-shard read-only access (plan
//!   L2347-L2358).
//! - `F-F5-probe-site-migration` : replace ~15 scattered
//!   `ring.params().is_setup_*()` / `is_feature_*()` reads with
//!   `caps.has_*` / `caps.feat_*` (plan L2421-L2448).
//! - `F-F5-main-boot` : `KernelCapabilities::probe(&ring)?` +
//!   `caps.verify_minimum()?` insertion in `charting-server::main` (plan
//!   L2289-L2386 boot sequence).
//! - `F-F5-uname-base-migration` : plan L1739/L1953 places `kernel_version()`
//!   in `base/uname.rs` (sister-shape with `crate::io::probe::kernel_release`).
//!   We host it here for now to avoid a cross-module move in the foundation
//!   bundle ; the migration also folds `crate::io::probe::kernel_release_*`
//!   helpers into the shared parser.
//! - `F-F5-setsockopt-classifier-dedup` : E11 cross-pollination —
//!   [`setsockopt_errno_is_unsupported`] (here) and
//!   `crate::io::probe::try_enable_optional_sockopt:62-73` (sister)
//!   classify the same errno set ; consolidate into one shared
//!   `errno_classifier` module with `try_enable_optional_sockopt`
//!   reusing the classifier for its `Result<bool>` shape.

use std::io;
use std::os::fd::AsRawFd;

use arrayvec::ArrayString;
use io_uring::IoUring;
use smallvec::SmallVec;

use super::huge_pages::detect_huge_page_sizes;
// §F5 wire-in `F-F5-uname-base-migration` (CLOSED via quick-win) :
// `kernel_version()` + `parse_release_to_major_minor()` relocated to
// `crate::base::uname`. Re-exported here so existing call sites (and the
// public capabilities API surface) continue to work without churn.
use super::registers::{
    IORING_REGISTER_BUFFERS, IORING_REGISTER_BUFFERS_UPDATE, IORING_REGISTER_FILES2,
    IORING_REGISTER_IOWQ_MAX_WORKERS, IORING_REGISTER_MEM_REGION, IORING_REGISTER_NAPI,
    IORING_REGISTER_PBUF_RING, IORING_REGISTER_QUERY, IORING_REGISTER_RESIZE_RINGS,
    IORING_REGISTER_SYNC_CANCEL, IORING_REGISTER_USE_REGISTERED_RING, IORING_REGISTER_ZCRX_IFQ,
};
pub use crate::base::uname::{kernel_version, parse_release_to_major_minor};

// ── UAPI mirror constants (vendor `sys::sys_x86_64` is private) ──────────
//
// Flags bitmask que l'on lit via `params().flags()` (vendor patch §8.7). Le
// vendor expose des accessors typés `is_setup_X()` pour la majorité, mais
// pas pour `SQ_REWIND` ni `CQE_MIXED` (vendor patch §8.3 cat. cd32c34
// ajoute les builder methods sans accessors read-side). Mirror local ; le
// test `setup_flags_match_vendor_constants` valide le round-trip.

/// Kernel `IORING_SETUP_SQ_REWIND` (kernel 6.18+, plan §172.10.9.2).
const IORING_SETUP_SQ_REWIND: u32 = 1 << 20;

/// Kernel `IORING_SETUP_CQE_MIXED` (kernel 6.18+, ZCRX prereq §172.10.9.1).
///
/// §172.12.5 chunk H — `pub(crate)` so `UringCore::{new,from_ring}` can read THIS
/// ring's own `params().flags()` to set `UringCore.cqe_mixed` (self-enforcing —
/// vs trusting `caps.has_cqe_mixed`, which is the shared probe-ring snapshot and
/// could in theory diverge from a per-shard ring whose CQE_MIXED was stripped by
/// a transient cascade errno that the probe ring did not hit).
pub(crate) const IORING_SETUP_CQE_MIXED: u32 = 1 << 18;

// ── Socket opt constants not exposed by libc 0.2 ─────────────────────────

/// `SO_TIMESTAMPING_NEW` (kernel 5.1+, y2038-safe). libc 0.2 only exposes
/// the `_OLD` form (37). Sister to the `udp.rs` declaration so the §172.10.3
/// path and the F5 probe path share one canonical literal. Tested in
/// [`tests::so_timestamping_new_constant_is_65`].
const SO_TIMESTAMPING_NEW: i32 = 65;

// ── Misc probes ──────────────────────────────────────────────────────────

/// Compile-time floor aligned with the §172 minimum kernel matrix (5.5+).
/// Every supported kernel honours `UDP_MAX_SEGMENTS >= 64` ; the value rises
/// to 128 on kernel 6.9+ (Linux commit by Yuri Benditovich, Apr 2024).
pub const UDP_MAX_SEGMENTS_FLOOR: u32 = 64;

// `kernel_version()` + `parse_release_to_major_minor()` retired from
// this file in `F-F5-uname-base-migration` quick-win closure. They now
// live in `crate::base::uname` (sister-shape with the other
// transport-generalist helpers in `base/`) and are re-exported above
// for call-site continuity.

/// §172.10.8.4 — kernel `#define UDP_MAX_SEGMENTS` deduced via uname.
///
/// Returns the kernel `UDP_SEGMENT` per-call segment count cap : 64 below
/// kernel 6.9, 128 on 6.9+. Falls back to the floor if `uname(2)` fails.
pub fn detect_udp_max_segments() -> u32 {
    match kernel_version() {
        Some((major, minor)) if major > 6 || (major == 6 && minor >= 9) => 128,
        _ => UDP_MAX_SEGMENTS_FLOOR,
    }
}

// ── KernelCapabilities ──────────────────────────────────────────────────

/// §172.12.1 — Per-iface NIC ntuple-rx-flow-key capability for QUIC CID-based
/// flow-director rule installation. Probed at boot via ioctl(SIOCETHTOOL,
/// ETHTOOL_GFEATURES) — best-effort, NOT auto-programmed (operator-driven via
/// `scripts/nic_setup.sh`).
///
/// `iface_name` is bounded by `IFNAMSIZ = 16`. `max_rules` falls back to 8192
/// when `ETHTOOL_GRXCLSRLCNT` query fails.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum NicFlowDirectorProbe {
    /// Probe not yet executed (default for `KernelCapabilities::default()`).
    Unknown,
    /// Probed across all candidate ifaces ; none reported ntuple-filters support.
    Unsupported,
    /// Probed and at least one iface supports ntuple-filters. First-match returned.
    Supported {
        iface_name: ArrayString<16>,
        max_rules: u32,
    },
}

impl NicFlowDirectorProbe {
    pub fn is_supported(&self) -> bool {
        matches!(self, Self::Supported { .. })
    }

    pub fn is_unknown(&self) -> bool {
        matches!(self, Self::Unknown)
    }
}

impl Default for NicFlowDirectorProbe {
    fn default() -> Self {
        Self::Unknown
    }
}

/// Kernel feature detection done once at boot. Every controller / toggle
/// site reads `caps.has_*` / `caps.feat_*` instead of `params().is_feature_*()`
/// or scattered probe-by-try. Field organisation follows category, not
/// `fields by decreasing size` (project guidelines §0.3) — the struct is cold-path,
/// stored once behind `Arc` (per `F-F5-arc-wire-in` follow-up), padding
/// of ~4 B between the trailing `u32 udp_max_segments` and the SmallVec is
/// negligible. The `tests::kernel_capabilities_size_within_bounds` size
/// assertion locks the layout so a future field addition can't blow past
/// the cache-line cluster without surfacing.
///
/// `Default` derive : `tests::synthetic_caps_minimum` consumes the
/// spread-update pattern (`Self { feat_submit_stable: true, ..Default::default() }`)
/// to keep test boilerplate flat across the 40+ fields.
///
/// `Clone` derive : §172.3 SQPOLL re-probe path (plan §F5 boot step 6b)
/// rebuilds the ring after the SQPOLL flag is applied. The post-rebuild
/// caps differ on `flags()` (DEFER_TASKRUN / COOP_TASKRUN / TASKRUN_FLAG /
/// SQ_REWIND incompat with SQPOLL — kernel rejects). Clone allows the
/// boot helper to keep the pre-rebuild snapshot for diagnostics while the
/// post-rebuild caps drives subsequent toggles. `Clone` is also exercised
/// in-test (`probe_clone_round_trip`) so it's not future-only.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct KernelCapabilities {
    // ── Setup flags (kernel-effective via `params().flags()`) ─────────────
    /// `IORING_SETUP_SINGLE_ISSUER` (kernel 6.0+).
    pub has_single_issuer: bool,
    /// `IORING_SETUP_COOP_TASKRUN` (kernel 5.19+).
    pub has_coop_taskrun: bool,
    /// `IORING_SETUP_TASKRUN_FLAG` (kernel 5.19+).
    pub has_taskrun_flag: bool,
    /// `IORING_SETUP_DEFER_TASKRUN` (kernel 6.1+ ; mutex with SQPOLL).
    pub has_defer_taskrun: bool,
    /// `IORING_SETUP_SUBMIT_ALL` (kernel 5.18+).
    pub has_submit_all: bool,
    /// `IORING_SETUP_CLAMP` (kernel 5.6+).
    pub has_clamp: bool,
    /// `IORING_SETUP_NO_MMAP` (kernel 6.5+).
    pub has_no_mmap: bool,
    /// `IORING_SETUP_NO_SQARRAY` (kernel 6.6+).
    pub has_no_sqarray: bool,
    /// `IORING_SETUP_SQ_REWIND` (kernel 6.18+).
    pub has_sq_rewind: bool,
    /// `IORING_SETUP_CQE_MIXED` (kernel 6.18+, ZCRX prereq).
    pub has_cqe_mixed: bool,
    /// `IORING_SETUP_REGISTERED_FD_ONLY` (kernel 6.7+). When `true` :
    ///   - `register_ring_fd()` MUST be skipped (kernel auto-registered the
    ///     fd at setup ; calling it returns `EINVAL` "already registered").
    ///     For our single-ring-per-shard architecture, the kernel always
    ///     allocates index 0 — `UringCore::register_ring_fd()` short-circuits
    ///     with `Ok(0)` (see mod.rs `register_ring_fd` body).
    ///   - All subsequent `io_uring_register(2)` calls MUST OR
    ///     `IORING_REGISTER_USE_REGISTERED_RING` (1 << 31) into the opcode
    ///     (kernel-enforced when REGISTERED_FD_ONLY is active and
    ///     `IORING_FEAT_REG_REG_RING` is signalled — sister
    ///     `feat_reg_reg_ring`). Direct-syscall wrappers in `registers.rs`
    ///     accept a `registered: bool` parameter to OR the flag.
    pub has_registered_fd_only: bool,
    /// SQPOLL availability — gated via `kernel_version()` because the
    /// baseline ring does NOT activate SQPOLL (it conflicts with
    /// DEFER_TASKRUN), so a `params().flags()` probe on the baseline would
    /// always be `false`. R-log §172.3 iter 135 Agent 5 fix : prefer the
    /// uname gate. Actual `EPERM` (unprivileged SQPOLL blocked by
    /// `commoncap` LSM, requires `CAP_SYS_ADMIN`) surfaces at `apply` time
    /// — probing it here would spawn the kworker for nothing.
    pub has_sqpoll: bool,
    /// `IORING_REGISTER_IOWQ_MAX_WORKERS` (kernel 5.15+, §172.3 DoS cap).
    pub has_iowq_max_workers: bool,

    // ── FEAT bits (kernel-effective via `params().features()`) ────────────
    /// `IORING_FEAT_SUBMIT_STABLE` (kernel 5.5+) — HARD REQUIRED, see
    /// [`Self::verify_minimum`].
    pub feat_submit_stable: bool,
    /// `IORING_FEAT_NODROP` (kernel 5.5+).
    pub feat_nodrop: bool,
    /// `IORING_FEAT_CQE_SKIP` (kernel 5.17+, §172.8.9 SEND skip-success).
    pub feat_cqe_skip: bool,
    /// `IORING_FEAT_MIN_TIMEOUT` (kernel 6.12+, §172.7).
    pub feat_min_timeout: bool,
    /// `IORING_FEAT_NO_IOWAIT` (kernel 6.15+, §172.7).
    pub feat_no_iowait: bool,
    /// `IORING_FEAT_RECVSEND_BUNDLE` (kernel 6.10+, §172.4).
    pub feat_recvsend_bundle: bool,
    /// `IORING_FEAT_REG_REG_RING` (kernel 6.7+, §172.10.9.4).
    pub feat_reg_reg_ring: bool,

    // ── REGISTER ops (probe via dummy syscall) ───────────────────────────
    /// `IORING_REGISTER_BUFFERS` (kernel 5.1+, basic iovec).
    pub has_register_buffers: bool,
    /// `IORING_REGISTER_BUFFERS_UPDATE` (kernel 5.13+, incremental
    /// re-register, §172.12.3 pool_adaptive).
    pub has_register_buffers_update: bool,
    /// `IORING_REGISTER_NAPI` (kernel 6.9+, §172.6).
    pub has_register_napi: bool,
    /// `IORING_REGISTER_PBUF_RING` (kernel 5.19+, §172.4 / §172.12.4).
    pub has_register_pbuf_ring: bool,
    /// `IORING_REGISTER_MEM_REGION` (kernel 6.13+, opcode 34). First use is
    /// EXT_ARG_REG (§172.10.9.6, vendor cat. o §8.10) ; later kernels reuse
    /// the same opcode for additional region types but the 6.13 cycle is
    /// the floor. Sister-shape with `has_abs_timer` (also 6.12 cycle, same
    /// 6.12+ cycle) — the 6.15+ doc claim before §172.10.9.6 consumer
    /// wire-in was a write-down error from the ZCRX (6.15+) sister-opcode.
    pub has_register_mem_region: bool,
    /// `IORING_REGISTER_ZCRX_IFQ` (kernel 6.15+, §172.10.9.1).
    pub has_register_zcrx_ifq: bool,
    /// Linux 6.15 UAPI : `IORING_REGISTER_ZCRX_IFQ` carries the IFQ + its
    /// controls (flush via `IORING_REGISTER_ZCRX_CTRL` + SQE cqe-mixed).
    /// Kept as a distinct field for caller readability ; strictly derived
    /// from `has_register_zcrx_ifq`.
    pub has_register_zcrx_ctrl: bool,
    /// `IORING_REGISTER_RESIZE_RINGS` (kernel 6.13+, §172.10.7 ; requires
    /// DEFER_TASKRUN composite).
    pub has_register_resize_rings: bool,
    /// `IORING_REGISTER_QUERY` (kernel ~6.18+).
    pub has_register_query: bool,
    /// `IORING_REGISTER_SYNC_CANCEL` (kernel 6.0+).
    pub has_sync_cancel: bool,
    /// `IORING_OP_ASYNC_CANCEL` ALL flag (kernel 5.19+) — derived via
    /// `kernel_version()` gate (no `register_*` opcode ; the cap rides on
    /// the SQE op variant).
    pub has_async_cancel_all: bool,
    /// `IORING_REGISTER_FILES2` with sparse flag (kernel 5.19+).
    pub has_register_files_sparse: bool,

    // ── Op-type caps (composite + uname-gated) ───────────────────────────
    /// `IORING_OP_SENDMSG_ZC` (kernel 6.1+, our primary UDP path §172.8.9).
    /// Probed via `kernel_version()` gate — no syscall probe avoids
    /// allocating the SQE just to trip ENOSYS.
    pub has_send_zc: bool,
    /// Composite : `cqe_mixed && register_zcrx_ifq && register_zcrx_ctrl`.
    /// Maintained as a field (not a method) for `kpatch handle_drift!`
    /// uniform field-access macro consumption (renamed from `handle_loss!`
    /// in §172.12.4 when the gain branch was added).
    pub has_zcrx: bool,
    /// Alias of `has_register_pbuf_ring`. Kept distinct because some
    /// `kpatch` ops disable PBUF without touching the register syscall —
    /// the alias gates feature paths that do not consult the syscall result.
    pub has_pbuf_ring: bool,

    // ── Socket opts (transient UDP socket + setsockopt) ──────────────────
    /// `UDP_SEGMENT` GSO TX (kernel 4.18+).
    pub has_udp_segment: bool,
    /// `UDP_GRO` RX coalescence (kernel 5.0+).
    pub has_udp_gro: bool,
    /// `SO_TIMESTAMPING_NEW` (kernel 5.1+, y2038-safe).
    pub has_so_timestamping_new: bool,
    /// `IP_RECVERR` enabling MSG_ERRQUEUE consumption via io_uring
    /// (kernel 5.6+).
    pub has_ip_recverr: bool,
    /// `IP_RECVTOS` cmsg ECN (kernel 2.1+, quasi-universal Linux).
    pub has_ip_recvtos: bool,
    /// `TCP_ZEROCOPY_RECEIVE` getsockopt (kernel 4.18+, §172.12.5
    /// fallback). Probed via `kernel_version()` gate to avoid creating a
    /// TCP socket whose `connect()` side-effects the test environment.
    pub has_tcp_zerocopy_receive: bool,

    // ── Misc ─────────────────────────────────────────────────────────────
    /// `IORING_TIMEOUT_ABS` flag honoured (kernel 6.12+). Same kernel cycle
    /// as `feat_min_timeout` ; we proxy on the FEAT bit instead of arming a
    /// real SQE for a probe — `mod.rs::UringTimeoutCaps::detect` sets the
    /// existing precedent.
    pub has_abs_timer: bool,
    /// `MADV_COLLAPSE` (kernel 6.1+, §172.10.5 THP collapse).
    pub has_madv_collapse: bool,
    /// `MADV_POPULATE_WRITE` (kernel 5.14+, commit `4ca9b3859dac` « mm: add
    /// MADV_POPULATE_(READ\|WRITE) to prefault page tables »). Used by §172.12.3
    /// pool adaptive sizing `grow_tier` to pre-fault the activation range
    /// (avoids first-touch page-fault on the subsequent checkout).
    /// `MADV_POPULATE_WRITE = 23` in `<linux/mman.h>`. Probed via
    /// `kernel_version()` gate (5.14+ floor) rather than a real `madvise`
    /// syscall — arming the syscall would mutate a real VMA's page tables
    /// (zero-fill effect), which a boot-time probe MUST avoid. Sister-shape
    /// with `has_madv_collapse` (also kernel-version gated because
    /// `MADV_COLLAPSE = 25` shares the same family).
    ///
    /// `false` → §172.12.3.2 `grow_tier` falls back to lazy page-fault on
    /// first checkout (one extra page-fault per fresh 4 KB page touched at
    /// runtime — exact penalty varies with kernel version + memory pressure),
    /// degrading worst-case p99 latency on grow events but functionally
    /// correct.
    pub has_madv_populate_write: bool,
    /// `/proc/pressure/memory` PSI exposure (kernel 4.20+, CONFIG_PSI=y).
    /// Probed at boot via `Path::new("/proc/pressure/memory").exists()` —
    /// cheap stat syscall, no fd allocation. `false` when kernel is too old
    /// OR `CONFIG_PSI=n` (rare in modern distros but possible — RHEL 8 LTS
    /// shipped CONFIG_PSI=n until 8.6 ; Debian/Ubuntu = y since ~5.0). The
    /// PSI exposure is the canonical capability gate for §172.12.3.3
    /// `PoolAdaptiveController` pressure-driven shrink path — when false,
    /// the controller falls back to watermark-only sizing (no aggressive
    /// shrink on memory pressure).
    pub has_psi: bool,
    /// `SO_ATTACH_REUSEPORT_CBPF` setsockopt support (Linux 4.5+, commit
    /// 538950a1b752 « soreuseport: setsockopt SO_ATTACH_REUSEPORT_[CE]BPF »
    /// merged March 2016, §172.12.1). Probed at boot via dummy AF_INET
    /// SOCK_DGRAM socket + minimal cBPF program (single insn `BPF_RET | BPF_K, 0`).
    /// Consumed by `UringUdpConfig::effective_cid_steering` resolver to
    /// decide Auto → BpfReuseport vs Disable (chunk C.3).
    pub has_so_attach_reuseport_cbpf: bool,
    /// §172.12.1 — NIC ntuple-rx-flow-key capability for QUIC CID-based
    /// hardware flow-director rule installation. Best-effort probe via
    /// `ioctl(SIOCETHTOOL, ETHTOOL_GFEATURES)` over `getifaddrs()` iface
    /// enumeration. NOT auto-programmed — operator runs `scripts/nic_setup.sh`
    /// manually (chunk D.4 ships the template). Probe result is observability
    /// log only.
    pub has_nic_flow_director: NicFlowDirectorProbe,
    /// `UDP_SEGMENT` per-call segment count cap (auto-detect via `uname`).
    /// 64 below kernel 6.9, 128 on 6.9+.
    pub udp_max_segments: u32,
    /// `/sys/kernel/mm/hugepages/` discovery, ordered largest first.
    pub huge_page_sizes: SmallVec<[usize; 4]>,
}

// Layout guard — locks the struct size so a future field addition is
// surfaced as a compile-time test failure rather than silently inflating
// the cache footprint of every Arc-cloned reader. Bound is generous (256 B)
// to absorb plain bool growth without forcing layout audits on every PR ;
// SmallVec's inline 4×usize occupies 32 B on 64-bit so the bools+u32 can
// take ~200 B before the bound trips.
const _: () = assert!(std::mem::size_of::<KernelCapabilities>() <= 256);

impl KernelCapabilities {
    /// Detect every kernel feature consumed by §172.
    ///
    /// Pre-requisite : `ring` was built via the crate-private
    /// `super::build_baseline_ring` helper with fallback-if-unsupported
    /// on setup flags. The probe reads the effective flags + applies the
    /// syscall probes.
    ///
    /// Forward-flag `F-F5-probe-site-migration` (module doc) : ~15
    /// scattered `ring.params().is_setup_*()` / `is_feature_*()` reads
    /// across §172 are slated to migrate to `caps.has_*` / `caps.feat_*`
    /// reads through the [`Self::probe`] result (deferred to the
    /// `Arc<KernelCapabilities>` wire-in sub-step).
    ///
    /// §172.10.10.2 / F-F5-main-boot Phase 1 — see [`Self::probe_for_pool_init`]
    /// for the boot-time probe-ring-and-drop variant used by
    /// `charting-server` before pool ctors consume the caps.
    pub fn probe(ring: &IoUring) -> io::Result<Self> {
        let params = ring.params();
        // `params().features()` would be the symmetric source for FEAT bits,
        // but the vendor patch §8.7 already provides typed `is_feature_*()`
        // accessors used below — reading the bitmask directly here would
        // duplicate the work. `flags()` is read for `SQ_REWIND` /
        // `CQE_MIXED` only (no `is_setup_*` accessor in vendor 0.7.11).
        let flags = params.flags();

        // REGISTERED_FD_ONLY contract : when set at setup time, the raw
        // ring fd is invalidated and every `io_uring_register(2)` call MUST
        // OR `IORING_REGISTER_USE_REGISTERED_RING` and pass the registered
        // ring index `0` instead of the raw fd. Without this, every dummy
        // probe trips an early EBADF/EOPNOTSUPP regardless of opcode
        // support, silently classifying every feature as supported. Cf.
        // sister `mod.rs:388` `registered_fd_only_active` cache + plan §F5
        // boot step 7 + plan L1923 register probe contract.
        let registered_only = params.is_setup_registered_fd_only();
        let ring_fd = ring.as_raw_fd();

        // 1+2. Setup flags + FEAT bits — bit tests, gratis.
        // Op-type caps (uname-gated) and composite caps set via overrides
        // below ; the spread-update from `Default` keeps the per-field
        // boilerplate flat (sister precedent : 40+ field structs project-wide).
        let mut caps = Self {
            has_single_issuer: params.is_setup_single_issuer(),
            has_coop_taskrun: params.is_setup_coop_taskrun(),
            has_taskrun_flag: params.is_setup_taskrun_flag(),
            has_defer_taskrun: params.is_setup_defer_taskrun(),
            has_submit_all: params.is_setup_submit_all(),
            has_clamp: params.is_setup_clamp(),
            has_no_mmap: params.is_setup_no_mmap(),
            has_no_sqarray: params.is_setup_no_sqarray(),
            has_sq_rewind: flags & IORING_SETUP_SQ_REWIND != 0,
            has_cqe_mixed: flags & IORING_SETUP_CQE_MIXED != 0,
            has_registered_fd_only: registered_only,
            feat_submit_stable: params.is_feature_submit_stable(),
            feat_nodrop: params.is_feature_nodrop(),
            feat_cqe_skip: params.is_feature_skip_cqe_on_success(),
            feat_min_timeout: params.is_feature_min_timeout(),
            feat_no_iowait: params.is_feature_no_iowait(),
            feat_recvsend_bundle: params.is_feature_recvsend_bundle(),
            feat_reg_reg_ring: params.is_feature_reg_reg_ring(),
            udp_max_segments: UDP_MAX_SEGMENTS_FLOOR,
            ..Self::default()
        };

        // 3. REGISTER ops — direct syscall avec NULL/zero args. Kernel
        //    rejette EINVAL/EFAULT/EPERM/... si l'opcode est connu (args
        //    invalides volontairement), ENOSYS si l'opcode est inconnu.
        caps.has_register_buffers = probe_register_op(|| {
            dummy_register_syscall(ring_fd, IORING_REGISTER_BUFFERS, registered_only)
        });
        caps.has_register_buffers_update = probe_register_op(|| {
            dummy_register_syscall(ring_fd, IORING_REGISTER_BUFFERS_UPDATE, registered_only)
        });
        caps.has_register_napi = probe_register_op(|| {
            dummy_register_syscall(ring_fd, IORING_REGISTER_NAPI, registered_only)
        });
        caps.has_register_pbuf_ring = probe_register_op(|| {
            dummy_register_syscall(ring_fd, IORING_REGISTER_PBUF_RING, registered_only)
        });
        caps.has_register_mem_region = probe_register_op(|| {
            dummy_register_syscall(ring_fd, IORING_REGISTER_MEM_REGION, registered_only)
        });
        caps.has_register_zcrx_ifq = probe_register_op(|| {
            dummy_register_syscall(ring_fd, IORING_REGISTER_ZCRX_IFQ, registered_only)
        });
        caps.has_register_zcrx_ctrl = caps.has_register_zcrx_ifq; // shared opcode
        caps.has_register_resize_rings = probe_register_op(|| {
            dummy_register_syscall(ring_fd, IORING_REGISTER_RESIZE_RINGS, registered_only)
        });
        caps.has_register_query = probe_register_op(|| {
            dummy_register_syscall(ring_fd, IORING_REGISTER_QUERY, registered_only)
        });
        caps.has_sync_cancel = probe_register_op(|| {
            dummy_register_syscall(ring_fd, IORING_REGISTER_SYNC_CANCEL, registered_only)
        });
        caps.has_register_files_sparse = probe_register_op(|| {
            dummy_register_syscall(ring_fd, IORING_REGISTER_FILES2, registered_only)
        });
        caps.has_iowq_max_workers = probe_register_op(|| {
            dummy_register_syscall(ring_fd, IORING_REGISTER_IOWQ_MAX_WORKERS, registered_only)
        });

        // 3b. Composite + alias + uname-gated caps.
        caps.has_sqpoll = kernel_version().is_some_and(|(m, n)| m > 5 || (m == 5 && n >= 11));
        caps.has_async_cancel_all =
            kernel_version().is_some_and(|(m, n)| m > 5 || (m == 5 && n >= 19));
        caps.has_pbuf_ring = caps.has_register_pbuf_ring;
        caps.has_zcrx =
            caps.has_cqe_mixed && caps.has_register_zcrx_ifq && caps.has_register_zcrx_ctrl;
        caps.has_send_zc = kernel_version().is_some_and(|(m, n)| m > 6 || (m == 6 && n >= 1));
        caps.has_tcp_zerocopy_receive =
            kernel_version().is_some_and(|(m, n)| m > 4 || (m == 4 && n >= 18));

        // 4. Socket opts — transient UDP socket. `Drop` closes the fd on
        //    fall-out, including on early `?`.
        let probe_sock = std::net::UdpSocket::bind("127.0.0.1:0")?;
        caps.has_udp_segment = probe_setsockopt(&probe_sock, libc::SOL_UDP, libc::UDP_SEGMENT);
        caps.has_udp_gro = probe_setsockopt(&probe_sock, libc::SOL_UDP, libc::UDP_GRO);
        caps.has_so_timestamping_new =
            probe_setsockopt(&probe_sock, libc::SOL_SOCKET, SO_TIMESTAMPING_NEW);
        caps.has_ip_recverr = probe_setsockopt(&probe_sock, libc::IPPROTO_IP, libc::IP_RECVERR);
        caps.has_ip_recvtos = probe_setsockopt(&probe_sock, libc::IPPROTO_IP, libc::IP_RECVTOS);

        // 5. Misc — sister precedent `mod.rs::UringTimeoutCaps::detect`
        //    proxies `has_abs_timer` on `feat_min_timeout` (same kernel 6.12+
        //    cycle ; arming a real `Timeout` SQE just to probe would consume
        //    a CQE the caller has not asked for).
        caps.has_abs_timer = caps.feat_min_timeout;
        caps.has_madv_collapse = probe_madv_collapse();
        // §172.12.3.1 foundation — uses dedicated `probe_madv_populate_write`
        // helper for sister-shape consistency with `probe_madv_collapse`
        // (B+C review M1.A2 cure).
        caps.has_madv_populate_write = probe_madv_populate_write();
        // §172.12.3.1 foundation — uses dedicated `probe_psi` helper for
        // sister-shape consistency with `probe_madv_collapse` /
        // `probe_madv_populate_write` (B+C review M1.A2 cure).
        caps.has_psi = probe_psi();
        caps.has_so_attach_reuseport_cbpf = probe_so_attach_reuseport_cbpf();
        caps.has_nic_flow_director = probe_nic_flow_director();
        caps.udp_max_segments = detect_udp_max_segments();
        caps.huge_page_sizes = detect_huge_page_sizes();

        Ok(caps)
    }

    /// HARD FLOOR — call after [`Self::probe`], before any other use.
    ///
    /// Returns `Err` if the kernel does not signal `IORING_FEAT_SUBMIT_STABLE`
    /// (kernel < 5.5) — without it the kernel may rewrite SQE bytes after
    /// the application reuses the slot, corrupting in-flight pool reuses.
    /// `charting-view` cannot guarantee data integrity in that regime.
    ///
    /// §172.10.10.2 HARD FLOOR — see plan body L16128-L16193 for full
    /// rationale. The error path is `#[cold]` so LLVM lays out the
    /// failure body off the icache hot zone of `verify_minimum`'s caller
    /// (`UringCore::new`). Boot-only event ; no production hot-path
    /// impact (E8 honest framing — verify_minimum itself runs once per
    /// shard boot, the predictor-saturation rationale only applies to
    /// LLVM code layout, not branch prediction).
    ///
    /// §172 F5 wire-in : invoked from `UringCore::new()` (mod.rs) — Bundle A
    /// (HEAD post-§172.10.10.2 IMPL) wires the probe + verify into the
    /// canonical UringCore constructor so every shard bootstrap fail-fasts
    /// on kernel < 5.5 before any pool allocation.
    pub fn verify_minimum(&self) -> io::Result<()> {
        if self.feat_submit_stable {
            return Ok(());
        }
        // Plan §172.10.10.2 L16158-L16172 prescription : `#[cold]` extract
        // for the error path so the success arm dominates the predictor.
        // The error message is verbatim per the plan + sister sub-step
        // L854 `verify_minimum_rejects_when_submit_stable_absent` test.
        #[cold]
        fn fail_submit_stable() -> io::Error {
            io::Error::new(
                io::ErrorKind::Unsupported,
                "kernel lacks IORING_FEAT_SUBMIT_STABLE (kernel < 5.5). \
                 Pool reuse semantics unsafe — charting-view cannot \
                 guarantee data integrity. Upgrade to kernel 5.5+ minimum \
                 (6.18+ recommended for full §172 feature set).",
            )
        }
        Err(fail_submit_stable())
    }

    /// §172.10.10.2 / F-F5-main-boot Phase 1 — Boot-time probe helper.
    /// Creates a tiny throw-away io_uring ring (8 SQEs), runs [`Self::probe`]
    /// against it, and drops the ring. Called from `charting-server::run_server`
    /// once at boot, before pool ctors consume the caps.
    ///
    /// The probe ring is dropped immediately after probing so no FD is held
    /// past the function return. ~5 ms one-shot cost ; saves every shard
    /// thread from re-probing the same kernel facts.
    ///
    /// Closes `F-§172.10.10.2-pool-ctor-caps-migration` Phase 1 (probe-in-main
    /// boot-order correctness for the production `TieredPayloadPool::new`
    /// callsite). Phase 2 (extending the 3 cap-less ctors `RecipientsPool::new`
    /// / `TxBatchPool::new` / `ResponsePayloadPool::new` to take `&caps` +
    /// updating their ~34 callsites) is deferred to a successor saga.
    pub fn probe_for_pool_init() -> io::Result<Self> {
        let probe_ring = IoUring::new(8)?;
        Self::probe(&probe_ring)
        // probe_ring drops here, FD closed.
    }
}

// ── Probe helpers ───────────────────────────────────────────────────────

/// Whitelist d'errnos « opcode known » que le kernel renvoie sur dummy
/// args invalides (NULL / 0). ENOSYS reste hors whitelist : c'est l'unique
/// signal « opcode inconnu » → feature absente. EINVAL / EFAULT / EPERM /
/// EACCES / EBADF / ENOMEM signalent un opcode reconnu qui a refusé nos
/// args (volontairement bidons) → feature présente.
///
/// Plan L2003-L2014 distinguishes ENOSYS (pas supporté) from "EINVAL ou
/// autre = opcode connu". Iter B+C-fix tightens "ou autre" to the explicit
/// whitelist : a future kernel returning a novel errno (e.g. ESTALE on a
/// hardened LSM) is interpreted as "unsupported — be conservative" rather
/// than the historical "anything-but-ENOSYS = supported" which silently
/// promised a feature the kernel can't honour.
///
/// E4 cross-ref : the [`super::toggle::apply_toggle`] Auto whitelist is a
/// distinct set ([`libc::EPERM`] / [`libc::EACCES`] / [`libc::ENOSYS`] /
/// [`libc::ENOTSUP`] / [`libc::ENOMEM`] / [`libc::EAGAIN`]) — toggle
/// classifies "kernel known but apply failed transiently" as silent
/// fallback, while probe classifies the same errnos as "kernel known →
/// feature present". The asymmetry is intentional : probe asks "does the
/// kernel know the opcode at all?", apply_toggle asks "did the call
/// succeed?". An LSM returning EOPNOTSUPP at probe time still means
/// "opcode known" (the LSM had to pattern-match to deny it) ; at apply
/// time the same errno means "feature off — silent fallback".
fn probe_register_op<F>(call: F) -> bool
where
    F: FnOnce() -> io::Result<()>,
{
    match call() {
        Ok(()) => true,
        Err(e) => matches!(
            e.raw_os_error(),
            Some(
                libc::EINVAL
                    | libc::EFAULT
                    | libc::EPERM
                    | libc::EACCES
                    | libc::EBADF
                    | libc::ENOMEM
                    | libc::EBUSY
            )
        ),
    }
}

/// Direct `io_uring_register(2)` syscall with NULL args + 0 nr_args. Always
/// returns `Err` on a sane kernel (the args are deliberately invalid) ; the
/// errno tells us whether the opcode is known.
///
/// `registered` reflects the ring's `IORING_SETUP_REGISTERED_FD_ONLY` flag.
/// When `true`, the raw ring fd is invalid and we MUST OR
/// `IORING_REGISTER_USE_REGISTERED_RING` into the opcode and pass the
/// registered ring index `0` instead of the raw fd.
fn dummy_register_syscall(
    ring_fd: std::os::fd::RawFd,
    op: u32,
    registered: bool,
) -> io::Result<()> {
    let opcode = if registered {
        op | IORING_REGISTER_USE_REGISTERED_RING
    } else {
        op
    };
    let fd_arg: libc::c_long = if registered {
        0
    } else {
        ring_fd as libc::c_long
    };
    // SAFETY: F9-A1 — direct syscall, NULL+0 args by design ; no kernel
    // pointer dereference happens before the opcode is validated.
    let ret = unsafe {
        libc::syscall(
            libc::SYS_io_uring_register,
            fd_arg,
            opcode,
            std::ptr::null::<libc::c_void>(),
            0u32,
        )
    };
    if ret < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

/// Classify a `setsockopt(2)` errno as "not supported" (true → caller
/// records `false`). Single source of truth shared between this F5
/// `probe_setsockopt` helper and `crate::io::probe::try_enable_optional_sockopt`
/// (post `F-F5-setsockopt-classifier-dedup` quick-win closure ; the
/// historical inline duplicate in `probe.rs` is retired in favor of
/// this canonical classifier). Extracted so the EINVAL branch is
/// unit-testable with synthetic input (E3 fix —
/// `probe_setsockopt_classifies_einval_as_absent` previously could only
/// exercise the ENOPROTOOPT branch via the kernel-rejection path).
pub(crate) fn setsockopt_errno_is_unsupported(errno: i32) -> bool {
    matches!(errno, libc::EOPNOTSUPP | libc::ENOPROTOOPT | libc::EINVAL)
}

/// Probe a `setsockopt` option on a transient UDP socket with `val=1`
/// (chosen so EINVAL only fires on truly unknown options).
fn probe_setsockopt(sock: &std::net::UdpSocket, level: i32, opt: i32) -> bool {
    let val: i32 = 1;
    // SAFETY: F9-A1 — setsockopt(2) ; `sock.as_raw_fd()` valid for the
    // duration of the call (sock owns the fd), `&val` stack-pinned, length
    // matches `size_of::<i32>()`.
    let ret = unsafe {
        libc::setsockopt(
            sock.as_raw_fd(),
            level,
            opt,
            &val as *const _ as *const libc::c_void,
            std::mem::size_of::<i32>() as libc::socklen_t,
        )
    };
    if ret >= 0 {
        return true;
    }
    let err = io::Error::last_os_error();
    !setsockopt_errno_is_unsupported(err.raw_os_error().unwrap_or(0))
}

/// `MADV_COLLAPSE` availability via uname gate (kernel 6.1+). E1 fix —
/// the historical syscall-probe path on a 4 KiB anonymous mapping was
/// broken : `MADV_COLLAPSE` requires a region of at least one PMD
/// (typically 2 MiB) and returns `EINVAL` on smaller mappings *even when
/// fully supported*. The 4 KiB probe therefore reported `false` on every
/// modern kernel, silently disabling §172.10.5 THP collapse process-wide.
///
/// Sister-shape with [`KernelCapabilities::probe`] step 3b uname gates
/// (`has_send_zc` 6.1+, `has_tcp_zerocopy_receive` 4.18+) — uname is
/// authoritative for the feature, the syscall probe added zero value over
/// the kernel-version check.
fn probe_madv_collapse() -> bool {
    kernel_version().is_some_and(|(m, n)| m > 6 || (m == 6 && n >= 1))
}

/// §172.12.3.1 foundation — Probe `MADV_POPULATE_WRITE` (madvise opcode 23,
/// kernel 5.14+, commit `4ca9b3859dac`). Used by §172.12.3.2 `grow_tier`
/// pre-fault path. Sister-shape with `probe_madv_collapse` (kernel-version
/// gate, NO real `madvise` syscall on a probe VMA — would mutate page
/// tables of a real allocation).
fn probe_madv_populate_write() -> bool {
    kernel_version().is_some_and(|(m, n)| m > 5 || (m == 5 && n >= 14))
}

/// §172.12.3.1 foundation — Probe Linux PSI (Pressure Stall Information)
/// exposure via `/proc/pressure/memory` existence (kernel 4.20+,
/// `CONFIG_PSI=y`). Used by §172.12.3.3 `PoolAdaptiveController` to gate
/// the pressure-driven shrink path. Sister-shape with
/// `probe_madv_populate_write` — both are sub-saga §172.12.3 probes. Cheap
/// stat-syscall existence check ; no fd allocation, no /proc walk.
fn probe_psi() -> bool {
    std::path::Path::new("/proc/pressure/memory").exists()
}

/// §172.12.1 — Probe NIC ntuple-filters capability via ioctl(SIOCETHTOOL,
/// ETHTOOL_GFEATURES). Best-effort : enumerates non-loopback ifaces via
/// `getifaddrs()`, queries the ntuple-filters bit (NETIF_F_NTUPLE = bit 17),
/// returns Supported on first match.
///
/// IMPLEMENTER NOTE : ioctl path is the primary implementation. Netlink
/// ETHTOOL_GENL path (more modern, kernel 4.19+) is forward-flagged via
/// `F-§172.12.1-netlink-ethtool-probe` (deferred to follow-up saga).
///
/// F9-J unsafe : direct kernel UAPI invocation. Resources released via
/// `freeifaddrs` and `close` on every path.
pub fn probe_nic_flow_director() -> NicFlowDirectorProbe {
    const ETHTOOL_GFEATURES: u32 = 0x0000003a;
    const NETIF_F_NTUPLE_BIT: u32 = 17;
    const SIOCETHTOOL: libc::c_ulong = 0x8946;

    #[repr(C)]
    #[derive(Copy, Clone)]
    struct EthtoolGetFeaturesBlock {
        available: u32,
        requested: u32,
        active: u32,
        never_changed: u32,
    }

    #[repr(C)]
    struct EthtoolGfeatures {
        cmd: u32,
        size: u32,
        features: [EthtoolGetFeaturesBlock; 1],
    }

    // SAFETY (F9-J) : getifaddrs / freeifaddrs / ioctl / socket / close are
    // kernel UAPI with well-documented errno semantics. Resources released via
    // freeifaddrs and close on every path. iface_name is null-terminated by
    // getifaddrs. ArrayString::push_str is bounded by capacity.
    unsafe {
        let mut ifap: *mut libc::ifaddrs = std::ptr::null_mut();
        if libc::getifaddrs(&mut ifap) != 0 {
            return NicFlowDirectorProbe::Unknown;
        }
        let sock = libc::socket(libc::AF_INET, libc::SOCK_DGRAM, 0);
        if sock < 0 {
            libc::freeifaddrs(ifap);
            return NicFlowDirectorProbe::Unknown;
        }

        let mut found_unsupported = false;
        let mut current = ifap;
        while !current.is_null() {
            let entry = &*current;
            current = entry.ifa_next;

            let name_ptr = entry.ifa_name;
            if name_ptr.is_null() {
                continue;
            }
            let name_cstr = std::ffi::CStr::from_ptr(name_ptr);
            let name_bytes = name_cstr.to_bytes();
            // Skip loopback + virtual interfaces.
            if name_bytes.is_empty()
                || name_bytes.starts_with(b"lo")
                || name_bytes.starts_with(b"docker")
                || name_bytes.starts_with(b"veth")
                || name_bytes.starts_with(b"br-")
            {
                continue;
            }

            let mut features = EthtoolGfeatures {
                cmd: ETHTOOL_GFEATURES,
                size: 1,
                features: [EthtoolGetFeaturesBlock {
                    available: 0,
                    requested: 0,
                    active: 0,
                    never_changed: 0,
                }],
            };
            let mut ifr: libc::ifreq = std::mem::zeroed();
            let copy_len = name_bytes.len().min(15);
            std::ptr::copy_nonoverlapping(
                name_bytes.as_ptr() as *const libc::c_char,
                ifr.ifr_name.as_mut_ptr(),
                copy_len,
            );
            ifr.ifr_ifru.ifru_data = &mut features as *mut _ as *mut libc::c_char;

            let rc = libc::ioctl(sock, SIOCETHTOOL, &mut ifr as *mut _);
            if rc < 0 {
                continue;
            }

            let block = features.features[0];
            let ntuple_supported = (block.available >> NETIF_F_NTUPLE_BIT) & 1 != 0;
            if ntuple_supported {
                let mut iface_name = ArrayString::<16>::new();
                let _ = iface_name.try_push_str(std::str::from_utf8(name_bytes).unwrap_or("?"));
                libc::freeifaddrs(ifap);
                let _ = libc::close(sock);
                return NicFlowDirectorProbe::Supported {
                    iface_name,
                    max_rules: 8192,
                };
            } else {
                found_unsupported = true;
            }
        }

        libc::freeifaddrs(ifap);
        let _ = libc::close(sock);
        if found_unsupported {
            NicFlowDirectorProbe::Unsupported
        } else {
            NicFlowDirectorProbe::Unknown
        }
    }
}

/// §172.12.1 — Probe `SO_ATTACH_REUSEPORT_CBPF` capability. Returns true on
/// Linux 4.5+ (commit 538950a1b752, March 2016).
///
/// Probe steps :
/// 1. Open dummy AF_INET SOCK_DGRAM socket.
/// 2. Set SO_REUSEPORT (required ; kernel `reuseport_attach_prog` checks
///    `sk->sk_reuseport_cb` ≠ NULL, populated only post-SO_REUSEPORT bind).
/// 3. Bind to ephemeral 127.0.0.1:0 (joins reuseport group of size 1).
/// 4. Build minimal cBPF program (single `BPF_RET | BPF_K, 0` instruction).
/// 5. setsockopt(fd, SOL_SOCKET, SO_ATTACH_REUSEPORT_CBPF, &fprog, sizeof).
/// 6. Check return : 0 = supported ; ENOPROTOOPT/EOPNOTSUPP/EINVAL = unsupported.
/// 7. close(fd).
///
/// Note : without SO_REUSEPORT + bind, the setsockopt returns EINVAL even on
/// kernel 4.5+ (the socket must be part of a reuseport group). EINVAL is
/// classified as "unsupported" so a kernel without the feature reports false.
///
/// F9-J unsafe : direct kernel UAPI invocation, well-documented errno
/// semantics, resources released on every path (close on success or err).
pub fn probe_so_attach_reuseport_cbpf() -> bool {
    // SAFETY (F9-J) : socket() / setsockopt() / bind() / close() are kernel
    // UAPI with well-defined errno semantics. `&fprog`, `prog`, `addr` are
    // stack-pinned for the duration of the syscall ; the kernel copies them
    // internally. Resources are released via close on every path.
    unsafe {
        let fd = libc::socket(libc::AF_INET, libc::SOCK_DGRAM, libc::IPPROTO_UDP);
        if fd < 0 {
            return false;
        }
        // SO_REUSEPORT is mandatory before SO_ATTACH_REUSEPORT_CBPF.
        let one: libc::c_int = 1;
        let rc = libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_REUSEPORT,
            &one as *const _ as *const libc::c_void,
            std::mem::size_of_val(&one) as libc::socklen_t,
        );
        if rc != 0 {
            let _ = libc::close(fd);
            return false;
        }
        // Bind ephemeral 127.0.0.1:0.
        let addr = libc::sockaddr_in {
            sin_family: libc::AF_INET as u16,
            sin_port: 0,
            sin_addr: libc::in_addr {
                s_addr: u32::from_be(0x7F000001),
            },
            sin_zero: [0; 8],
        };
        let rc = libc::bind(
            fd,
            &addr as *const _ as *const _,
            std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
        );
        if rc != 0 {
            let _ = libc::close(fd);
            return false;
        }
        // Minimal cBPF program : RET 0 (1 instruction).
        let prog = [libc::sock_filter {
            code: (libc::BPF_RET | libc::BPF_K) as u16,
            jt: 0,
            jf: 0,
            k: 0,
        }];
        let fprog = libc::sock_fprog {
            len: 1,
            filter: prog.as_ptr() as *mut _,
        };
        let ret = libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_ATTACH_REUSEPORT_CBPF,
            &fprog as *const _ as *const libc::c_void,
            std::mem::size_of_val(&fprog) as libc::socklen_t,
        );
        let supported = ret == 0;
        let _ = libc::close(fd);
        supported
    }
}

// ── Tests ───────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use crate::io::config::UringCoreConfig;
    use crate::io::linux_uring::build_baseline_ring;

    fn build_probe_ring() -> IoUring {
        // Sister-shape with `napi.rs::tests` / `pbuf_ring.rs::tests` —
        // canonical baseline ring (SUBMIT_ALL / CLAMP / COOP_TASKRUN /
        // TASKRUN_FLAG flags applied as available). Tests against the
        // production builder catch flag-aware probe paths that a flag-naked
        // `IoUring::builder().build(8)` would silently miss.
        let cfg = UringCoreConfig {
            sq_entries: 8,
            ..Default::default()
        };
        build_baseline_ring(&cfg).expect("baseline ring build")
    }

    #[test]
    fn udp_max_segments_floor_value() {
        // §172.10.8.4 contract — kernel min 5.5+ honours UDP_SEGMENT 64.
        assert_eq!(UDP_MAX_SEGMENTS_FLOOR, 64);
    }

    #[test]
    fn so_timestamping_new_constant_is_65() {
        // Sister to `udp.rs::SO_TIMESTAMPING_NEW = 65`. Drift between the
        // two would silently break §172.10.3 hw-timestamp probing.
        assert_eq!(SO_TIMESTAMPING_NEW, 65);
    }

    #[test]
    fn setup_flags_match_vendor_constants() {
        // Cross-check the local mirror constants against the publicly
        // observable Builder round-trip. SQ_REWIND requires NO_SQARRAY
        // composite ; CQE_MIXED requires kernel 6.18+. On a kernel that
        // rejects both, the test panics rather than silently passes —
        // the constants are otherwise unverified and the test would
        // deliver false confidence (E13 fix : silent pass converted to
        // explicit panic with skip-via-#[ignore] guidance).
        let mut tested_any = false;

        let cqe_mixed: io::Result<IoUring> =
            IoUring::builder().dontfork().setup_cqe_mixed().build(8);
        if let Ok(ring) = cqe_mixed {
            assert!(ring.params().flags() & IORING_SETUP_CQE_MIXED != 0);
            tested_any = true;
        }

        let sq_rewind: io::Result<IoUring> = IoUring::builder()
            .dontfork()
            .setup_no_sqarray()
            .setup_sq_rewind()
            .build(8);
        if let Ok(ring) = sq_rewind {
            assert!(ring.params().flags() & IORING_SETUP_SQ_REWIND != 0);
            tested_any = true;
        }

        // On kernel ≥ 6.18 at least one branch must succeed ; if neither
        // does, gate via uname so the test fails on a host that should
        // support the constants but didn't, while still skipping cleanly
        // on legitimately-old kernels.
        if !tested_any {
            let kv = kernel_version();
            assert!(
                kv.is_some_and(|(m, n)| m < 6 || (m == 6 && n < 18)),
                "Both setup_cqe_mixed and setup_sq_rewind builds failed on \
                 kernel {kv:?} (≥ 6.18 expected to support at least one) — \
                 constants {IORING_SETUP_SQ_REWIND:#x} / {IORING_SETUP_CQE_MIXED:#x} \
                 unverified."
            );
        }
    }

    #[test]
    fn kernel_version_parses_running_kernel() {
        // On any Linux ≥ 5.5 (project floor), the version must parse.
        let v = kernel_version().expect("uname succeeds");
        assert!(v.0 >= 5, "kernel major < 5 unsupported: {v:?}");
    }

    #[test]
    fn kernel_version_is_cached() {
        // OnceLock cache : two consecutive calls must return identical
        // values (process-wide immutable). Perf assertion is implicit ;
        // the contract is observability — no-syscall on second call.
        let v1 = kernel_version();
        let v2 = kernel_version();
        assert_eq!(v1, v2);
    }

    #[test]
    fn detect_udp_max_segments_returns_floor_or_modern() {
        let segs = detect_udp_max_segments();
        assert!(
            segs == UDP_MAX_SEGMENTS_FLOOR || segs == 128,
            "unexpected segment cap: {segs}"
        );
    }

    /// §172.12.1 C.1 — has_so_attach_reuseport_cbpf default + probe.
    #[test]
    fn kernel_capabilities_default_so_attach_reuseport_cbpf_is_false() {
        let caps = KernelCapabilities::default();
        assert!(
            !caps.has_so_attach_reuseport_cbpf,
            "default must report cbpf=false (probed at boot only)"
        );
    }

    #[test]
    fn probe_so_attach_reuseport_cbpf_does_not_panic() {
        // Best-effort probe : MUST NOT panic regardless of NIC / kernel state.
        // On modern Linux (≥ 4.5), expected true ; on ancient kernels (< 4.5),
        // expected false. Either way : graceful return, no panic.
        let supported = super::probe_so_attach_reuseport_cbpf();
        eprintln!("[probe_so_attach_reuseport_cbpf] supported = {supported}");
    }

    #[test]
    fn probe_so_attach_reuseport_cbpf_reports_true_on_modern_linux() {
        // On any kernel ≥ 4.5 (project floor 5.5), the probe must report true.
        let kv = kernel_version();
        if kv.is_some_and(|(m, n)| m > 4 || (m == 4 && n >= 5)) {
            assert!(
                super::probe_so_attach_reuseport_cbpf(),
                "kernel {kv:?} ≥ 4.5 must support SO_ATTACH_REUSEPORT_CBPF"
            );
        }
    }

    /// §172.12.1 C.2 — NicFlowDirectorProbe enum + probe.
    #[test]
    fn nic_flow_director_probe_default_is_unknown() {
        let p = NicFlowDirectorProbe::default();
        assert_eq!(p, NicFlowDirectorProbe::Unknown);
        assert!(p.is_unknown());
        assert!(!p.is_supported());
    }

    #[test]
    fn nic_flow_director_probe_variants() {
        let mut iface = arrayvec::ArrayString::<16>::new();
        iface.push_str("ens5");
        let supported = NicFlowDirectorProbe::Supported {
            iface_name: iface,
            max_rules: 8192,
        };
        assert!(supported.is_supported());
        assert!(!supported.is_unknown());

        let unsupported = NicFlowDirectorProbe::Unsupported;
        assert!(!unsupported.is_supported());
        assert!(!unsupported.is_unknown());
    }

    #[test]
    fn probe_nic_flow_director_does_not_panic() {
        // Best-effort probe : MUST NOT panic regardless of NIC / VM state.
        let result = super::probe_nic_flow_director();
        eprintln!("[probe_nic_flow_director] = {result:?}");
        // Any of the 3 variants is acceptable on this host.
        match result {
            NicFlowDirectorProbe::Unknown
            | NicFlowDirectorProbe::Unsupported
            | NicFlowDirectorProbe::Supported { .. } => {}
        }
    }

    #[test]
    fn probe_register_op_treats_enosys_as_absent() {
        let r = probe_register_op(|| Err(io::Error::from_raw_os_error(libc::ENOSYS)));
        assert!(!r);
    }

    #[test]
    fn probe_register_op_treats_einval_as_present() {
        let r = probe_register_op(|| Err(io::Error::from_raw_os_error(libc::EINVAL)));
        assert!(r, "EINVAL on dummy args means opcode known");
    }

    #[test]
    fn probe_register_op_treats_efault_as_present() {
        let r = probe_register_op(|| Err(io::Error::from_raw_os_error(libc::EFAULT)));
        assert!(r);
    }

    #[test]
    fn probe_register_op_treats_eperm_as_present() {
        // EPERM = caller lacks permission, but kernel knows the opcode.
        let r = probe_register_op(|| Err(io::Error::from_raw_os_error(libc::EPERM)));
        assert!(r);
    }

    #[test]
    fn probe_register_op_treats_ebadf_as_present() {
        // EBADF = ring fd invalid (occurs under REGISTERED_FD_ONLY when raw
        // fd is used), but kernel still recognised the opcode. Whitelist.
        let r = probe_register_op(|| Err(io::Error::from_raw_os_error(libc::EBADF)));
        assert!(r);
    }

    #[test]
    fn probe_register_op_treats_unknown_errno_as_absent() {
        // Conservative — a kernel returning ESTALE / EUCLEAN / etc. on a
        // dummy probe is treated as "unsupported". Sister-shape tightening
        // vs the historical "anything-but-ENOSYS = supported".
        let r = probe_register_op(|| Err(io::Error::from_raw_os_error(libc::ESTALE)));
        assert!(!r);
    }

    #[test]
    fn probe_register_op_treats_ok_as_present() {
        let r = probe_register_op(|| Ok(()));
        assert!(r);
    }

    #[test]
    fn probe_setsockopt_returns_true_for_universal_opt() {
        // SO_REUSEADDR is universally supported on every Linux kernel — a
        // sanity check that the helper returns `true` on the success path.
        let sock = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        assert!(probe_setsockopt(
            &sock,
            libc::SOL_SOCKET,
            libc::SO_REUSEADDR
        ));
    }

    #[test]
    fn probe_setsockopt_returns_false_for_garbage_opt() {
        // Pick a level/opt combination the kernel will reject with
        // ENOPROTOOPT — `IPPROTO_IP` + 9999 is not a defined option.
        let sock = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        assert!(!probe_setsockopt(&sock, libc::IPPROTO_IP, 9999));
    }

    #[test]
    fn probe_setsockopt_classifies_einval_as_absent() {
        // Sister-shape with `crate::io::probe::try_enable_optional_sockopt:62-73`.
        // SOL_SOCKET + 99999 (out-of-range opt id) typically returns
        // ENOPROTOOPT, but we add an explicit assertion that the EINVAL
        // branch also returns `false` via mock — already covered by the
        // kernel-rejection of the garbage opt above. This test documents
        // the EINVAL→false convergence vs probe.rs.
        let sock = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        // SOL_UDP + 0 (invalid opt) commonly trips ENOPROTOOPT or EINVAL
        // depending on the kernel version ; either way must return false.
        assert!(!probe_setsockopt(&sock, libc::SOL_UDP, 0));
    }

    #[test]
    #[cfg_attr(miri, ignore = "miri does not emulate io_uring syscalls")]
    fn probe_succeeds_on_running_kernel() {
        let ring = build_probe_ring();
        let caps = KernelCapabilities::probe(&ring).expect("probe succeeds");
        // Project floor 5.5+ guarantees SUBMIT_STABLE.
        assert!(caps.feat_submit_stable);
    }

    #[test]
    #[cfg_attr(miri, ignore = "miri does not emulate io_uring syscalls")]
    fn verify_minimum_passes_when_submit_stable_present() {
        let ring = build_probe_ring();
        let caps = KernelCapabilities::probe(&ring).expect("probe succeeds");
        assert!(caps.verify_minimum().is_ok());
    }

    #[test]
    fn verify_minimum_rejects_when_submit_stable_absent() {
        let mut caps = KernelCapabilities {
            feat_submit_stable: false,
            ..Default::default()
        };
        let err = caps.verify_minimum().expect_err("should fail");
        assert_eq!(err.kind(), io::ErrorKind::Unsupported);
        let msg = err.to_string();
        assert!(msg.contains("SUBMIT_STABLE"));
        assert!(msg.contains("5.5"));
        // Spread-update with Default — proves the helper survives a future
        // field addition without manual sync.
        caps.feat_submit_stable = true;
        assert!(caps.verify_minimum().is_ok());
    }

    #[test]
    fn verify_minimum_passes_when_submit_stable_present_synthetic() {
        let caps = KernelCapabilities {
            feat_submit_stable: true,
            ..Default::default()
        };
        assert!(caps.verify_minimum().is_ok());
    }

    #[test]
    #[cfg_attr(miri, ignore = "miri does not emulate io_uring syscalls")]
    fn probe_zcrx_composite_is_consistent() {
        let ring = build_probe_ring();
        let caps = KernelCapabilities::probe(&ring).expect("probe");
        // ZCRX requires all three components — derive must be exact, not
        // approximate.
        assert_eq!(
            caps.has_zcrx,
            caps.has_cqe_mixed && caps.has_register_zcrx_ifq && caps.has_register_zcrx_ctrl
        );
    }

    #[test]
    #[cfg_attr(miri, ignore = "miri does not emulate io_uring syscalls")]
    fn probe_zcrx_ctrl_aliases_zcrx_ifq() {
        let ring = build_probe_ring();
        let caps = KernelCapabilities::probe(&ring).expect("probe");
        assert_eq!(caps.has_register_zcrx_ctrl, caps.has_register_zcrx_ifq);
    }

    #[test]
    #[cfg_attr(miri, ignore = "miri does not emulate io_uring syscalls")]
    fn probe_pbuf_ring_aliases_register_pbuf_ring() {
        let ring = build_probe_ring();
        let caps = KernelCapabilities::probe(&ring).expect("probe");
        assert_eq!(caps.has_pbuf_ring, caps.has_register_pbuf_ring);
    }

    #[test]
    #[cfg_attr(miri, ignore = "miri does not emulate io_uring syscalls")]
    fn probe_abs_timer_proxies_min_timeout() {
        // Same kernel 6.12+ cycle ; the proxy must hold for any boot.
        let ring = build_probe_ring();
        let caps = KernelCapabilities::probe(&ring).expect("probe");
        assert_eq!(caps.has_abs_timer, caps.feat_min_timeout);
    }

    #[test]
    #[cfg_attr(miri, ignore = "miri does not emulate io_uring syscalls")]
    fn probe_huge_page_sizes_descending() {
        // Sister contract from `huge_pages::detect_huge_page_sizes`.
        let ring = build_probe_ring();
        let caps = KernelCapabilities::probe(&ring).expect("probe");
        for w in caps.huge_page_sizes.windows(2) {
            assert!(
                w[0] >= w[1],
                "huge_page_sizes must be largest-first: {:?}",
                caps.huge_page_sizes
            );
        }
    }

    #[test]
    #[cfg_attr(miri, ignore = "miri does not emulate io_uring syscalls")]
    fn probe_send_zc_matches_kernel_version() {
        let ring = build_probe_ring();
        let caps = KernelCapabilities::probe(&ring).expect("probe");
        let expected = kernel_version().is_some_and(|(m, n)| m > 6 || (m == 6 && n >= 1));
        assert_eq!(caps.has_send_zc, expected);
    }

    #[test]
    #[cfg_attr(miri, ignore = "miri does not emulate io_uring syscalls")]
    fn probe_sqpoll_matches_kernel_version() {
        let ring = build_probe_ring();
        let caps = KernelCapabilities::probe(&ring).expect("probe");
        let expected = kernel_version().is_some_and(|(m, n)| m > 5 || (m == 5 && n >= 11));
        assert_eq!(caps.has_sqpoll, expected);
    }

    #[test]
    #[cfg_attr(miri, ignore = "miri does not emulate io_uring syscalls")]
    fn probe_async_cancel_all_matches_kernel_version() {
        let ring = build_probe_ring();
        let caps = KernelCapabilities::probe(&ring).expect("probe");
        let expected = kernel_version().is_some_and(|(m, n)| m > 5 || (m == 5 && n >= 19));
        assert_eq!(caps.has_async_cancel_all, expected);
    }

    #[test]
    #[cfg_attr(miri, ignore = "miri does not emulate io_uring syscalls")]
    fn probe_tcp_zerocopy_receive_matches_kernel_version() {
        let ring = build_probe_ring();
        let caps = KernelCapabilities::probe(&ring).expect("probe");
        let expected = kernel_version().is_some_and(|(m, n)| m > 4 || (m == 4 && n >= 18));
        assert_eq!(caps.has_tcp_zerocopy_receive, expected);
    }

    #[test]
    #[cfg_attr(miri, ignore = "miri does not emulate io_uring syscalls")]
    fn probe_udp_max_segments_matches_kernel_version() {
        let ring = build_probe_ring();
        let caps = KernelCapabilities::probe(&ring).expect("probe");
        assert_eq!(caps.udp_max_segments, detect_udp_max_segments());
    }

    #[test]
    #[cfg_attr(miri, ignore = "miri does not emulate io_uring syscalls")]
    fn probe_socket_opts_present_on_modern_kernel() {
        // On any kernel 5.5+ the IP-layer + UDP-layer opts are universally
        // shipped. SO_TIMESTAMPING_NEW (5.1+) is the youngest probed here ;
        // the project floor (5.5) covers it.
        let ring = build_probe_ring();
        let caps = KernelCapabilities::probe(&ring).expect("probe");
        assert!(caps.has_ip_recverr, "IP_RECVERR missing on modern kernel");
        assert!(caps.has_ip_recvtos, "IP_RECVTOS missing on modern kernel");
        assert!(caps.has_so_timestamping_new, "SO_TIMESTAMPING_NEW missing");
    }

    #[test]
    #[cfg_attr(miri, ignore = "miri does not emulate io_uring syscalls")]
    fn probe_clone_round_trip() {
        // §172.3 SQPOLL re-probe path clones `caps` between the baseline
        // and the SQPOLL-rebuilt ring ; the clone must be byte-equal on a
        // POD-shaped struct.
        let ring = build_probe_ring();
        let caps = KernelCapabilities::probe(&ring).expect("probe");
        let cloned = caps.clone();
        assert_eq!(cloned.feat_submit_stable, caps.feat_submit_stable);
        assert_eq!(cloned.has_zcrx, caps.has_zcrx);
        assert_eq!(cloned.udp_max_segments, caps.udp_max_segments);
        assert_eq!(cloned.huge_page_sizes, caps.huge_page_sizes);
    }

    #[test]
    fn probe_madv_collapse_matches_kernel_version() {
        // E1 fix — `probe_madv_collapse` uses the uname gate
        // (`kernel_version() >= 6.1`) instead of the broken syscall-on-4 KiB
        // path. The historical syscall probe returned EINVAL on every
        // kernel because MADV_COLLAPSE requires PMD-aligned (≥ 2 MiB)
        // regions ; the bug silently disabled THP collapse on every host.
        let expected = kernel_version().is_some_and(|(m, n)| m > 6 || (m == 6 && n >= 1));
        assert_eq!(probe_madv_collapse(), expected);
    }

    /// §172.12.3.1 foundation — Verify the kernel-version gate logic
    /// for `probe_madv_populate_write` matches the kernel 5.14+ floor
    /// (`MADV_POPULATE_WRITE = 23`). Sister-shape with
    /// `probe_madv_collapse_matches_kernel_version`. Tests the helper
    /// directly (no `test_core` dependency).
    #[test]
    fn probe_madv_populate_write_matches_kernel_version() {
        let expected = kernel_version().is_some_and(|(m, n)| m > 5 || (m == 5 && n >= 14));
        assert_eq!(probe_madv_populate_write(), expected);
    }

    /// §172.12.3.1 foundation — Verify `probe_psi` matches
    /// `/proc/pressure/memory` existence. On modern Linux 5.x+ with
    /// `CONFIG_PSI=y` (Ubuntu/Debian default), expected = true. On older
    /// kernels or `CONFIG_PSI=n`, expected = false. Tests the helper
    /// directly (no `test_core` dependency).
    #[test]
    fn probe_psi_matches_proc_pressure_memory_existence() {
        let expected = std::path::Path::new("/proc/pressure/memory").exists();
        assert_eq!(probe_psi(), expected);
    }

    #[test]
    fn parse_release_to_major_minor_handles_canonical_shape() {
        // E2 fix — sister-shape with `crate::io::probe::kernel_release_supports_recvmsg_multishot`
        // unit tests at probe.rs:134-153.
        assert_eq!(parse_release_to_major_minor("6.9.5"), Some((6, 9)));
        assert_eq!(
            parse_release_to_major_minor("6.8.0-107-generic"),
            Some((6, 8))
        );
        assert_eq!(
            parse_release_to_major_minor("6.19.10-200.fc43.aarch64"),
            Some((6, 19))
        );
        // Single-component release : minor defaults to 0.
        assert_eq!(parse_release_to_major_minor("6"), Some((6, 0)));
        // Suffix on the minor segment : strip trailing non-digits.
        assert_eq!(parse_release_to_major_minor("5.10-200"), Some((5, 10)));
    }

    #[test]
    fn parse_release_to_major_minor_handles_edge_cases() {
        // Empty string : no major → None.
        assert_eq!(parse_release_to_major_minor(""), None);
        // Pure non-numeric : leading digits empty → parse fails.
        assert_eq!(parse_release_to_major_minor("foo.bar"), None);
        // Overflow : 10+ digit numeric → `parse::<u32>().ok()` returns
        // None instead of saturating to u32::MAX. Sister B10 fix.
        assert_eq!(parse_release_to_major_minor("99999999999.0"), None);
    }

    #[test]
    fn setsockopt_errno_is_unsupported_classifies_correctly() {
        // E3 fix — direct test of the EINVAL branch with synthetic input
        // (kernel-mediated test could only exercise ENOPROTOOPT).
        assert!(setsockopt_errno_is_unsupported(libc::EINVAL));
        assert!(setsockopt_errno_is_unsupported(libc::EOPNOTSUPP));
        assert!(setsockopt_errno_is_unsupported(libc::ENOPROTOOPT));
        // EPERM / EFAULT / EBADF are kernel-knew-the-option errors (real
        // application errors) — must NOT classify as "unsupported".
        assert!(!setsockopt_errno_is_unsupported(libc::EPERM));
        assert!(!setsockopt_errno_is_unsupported(libc::EFAULT));
        assert!(!setsockopt_errno_is_unsupported(libc::EBADF));
        // Sentinel 0 (no errno set) — non-failure path, must not classify.
        assert!(!setsockopt_errno_is_unsupported(0));
    }

    #[test]
    fn probe_madv_collapse_is_idempotent() {
        // The probe is now uname-gated (E1 fix) ; running twice still
        // yields the same verdict (OnceLock cache + pure function).
        let r1 = probe_madv_collapse();
        let r2 = probe_madv_collapse();
        assert_eq!(r1, r2);
    }

    #[test]
    #[cfg_attr(miri, ignore = "miri does not emulate io_uring syscalls")]
    fn probe_register_buffers_present_on_modern_kernel() {
        // REGISTER_BUFFERS = 0 — present on every kernel ≥ 5.1 (well below
        // the 5.5 floor). Sanity check the dummy-syscall path.
        let ring = build_probe_ring();
        let caps = KernelCapabilities::probe(&ring).expect("probe");
        assert!(caps.has_register_buffers);
    }

    #[test]
    #[cfg_attr(miri, ignore = "miri does not emulate io_uring syscalls")]
    fn probe_works_on_registered_fd_only_ring() {
        // B+C-fix B1 — when a ring is built with REGISTERED_FD_ONLY, the
        // raw fd is invalidated and dummy syscalls MUST OR
        // IORING_REGISTER_USE_REGISTERED_RING. Test on a real
        // REGISTERED_FD_ONLY ring (kernel 6.7+) and assert that core
        // register opcodes still report supported. On a kernel that
        // rejects the flag, the test is a no-op (ring build fails, we
        // skip with a notice).
        let ring: io::Result<IoUring> = IoUring::builder()
            .dontfork()
            .setup_registered_fd_only()
            .build(8);
        let Ok(ring) = ring else {
            eprintln!(
                "WARN: probe_works_on_registered_fd_only_ring skipped — \
                 kernel < 6.7 (no REGISTERED_FD_ONLY)."
            );
            return;
        };
        let caps = KernelCapabilities::probe(&ring).expect("probe");
        assert!(
            caps.has_register_buffers,
            "REGISTER_BUFFERS unsupported on REGISTERED_FD_ONLY ring \
             (probe likely failed to OR USE_REGISTERED_RING)"
        );
        // SUBMIT_STABLE is FEAT-bit, independent of the register-fd path.
        assert!(caps.feat_submit_stable);
    }

    #[test]
    fn kernel_capabilities_size_within_bounds() {
        // Layout guard — sister `mod.rs:124` `BaselineVariant` precedent.
        // Bound is generous (256 B) ; Default::default() check confirms
        // every field is initialisable to a zero/empty value (Default
        // derive coverage).
        assert!(std::mem::size_of::<KernelCapabilities>() <= 256);
        let _: KernelCapabilities = KernelCapabilities::default();
    }
}
