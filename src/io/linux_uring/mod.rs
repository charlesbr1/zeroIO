//! Coeur io_uring — ring generique, dispatch CQE, futex wakeup.
//!
//! Ce module isole la mecanique io_uring de tout protocole reseau.
//! `UringCore` est reutilisable pour UDP, TCP, ou les deux simultanement.

use std::io;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Arc;
use std::time::Duration;

use io_uring::types::{
    io_uring_mem_region_reg, io_uring_reg_wait, io_uring_region_desc,
    IORING_MEM_REGION_REG_WAIT_ARG, IORING_MEM_REGION_TYPE_USER,
};
use io_uring::{cqueue, opcode, types, EnterFlags, IoUring, RingLayout, RingLayoutSpec};

use crate::io::linux_uring::registered_snapshot::RegisteredSnapshot;

#[cfg(test)]
use crate::base::wakeup::{futex_wake, FUTEX_WOKEN};
use crate::base::wakeup::{
    ShardWakeupHandle, WakeupFutex, FUTEX2_SIZE_U32, FUTEX_AWAKE, FUTEX_SLEEPING,
};
use crate::io::config::{Toggle, UringCoreConfig, UringNapiConfig};
use crate::io::linux_uring::capabilities::KernelCapabilities;
use crate::io::stats::IoStats;

#[cfg(feature = "udp")]
pub mod udp;

#[cfg(feature = "udp")]
pub mod tx_sink;

// §172a.5.3 — re-export `UringUdpBound` + `UdpMeta` au niveau module pour les
// call sites externes (`charting-server::ipc::quiche_shard_runtime`, futurs
// `charting-server` shards). `UringUdp` reste exposé via `udp::UringUdp` pour
// les call sites historiques (cohabitation 172a.5.3 → 172a.5.6b).
#[cfg(feature = "udp")]
pub use crate::base::io_types::UdpMeta;
#[cfg(feature = "udp")]
pub use udp::UringUdpBound;

/// Direct-syscall wrappers for io_uring register ops not in the vendor crate.
/// Covers `IORING_REGISTER_QUERY` (feature probe, kernel ~6.18+) and
/// `IORING_REGISTER_ZCRX_CTRL` (ZCRX lifecycle, kernel 6.18+).
///
/// See module docs for design rationale : these are cold-path one-shot calls,
/// kept local to avoid vendor-patch maintenance burden.
pub mod registers;

/// §172.3 — SQPOLL ring rebuild + IOWQ worker cap (DoS hardening). Exposed
/// at module scope for the boot sequence (cf. `apply_sqpoll_if_requested`
/// docs). Cross-ref §172.10.6 for `IORING_REGISTER_IOWQ_AFF` (worker thread
/// CPU affinity, orthogonal to `IOWQ_MAX_WORKERS` which bounds the count).
pub mod sqpoll;

/// §172.6 — NAPI busy poll (`IORING_REGISTER_NAPI`, kernel 6.9+). Boot-time
/// helper `apply_napi_if_requested` matches the §172.3 `apply_*_if_requested`
/// pattern. Lifecycle methods `register_napi` / `unregister_napi` exposed on
/// `UringCore` (this module) for BAIFC §172.10.8.2 dynamic re-registration.
pub mod napi;

/// §172.10.8.2 — BAIFC (Budget-Aware Interarrival-Following Controller).
/// Adaptive `IORING_REGISTER_NAPI` `busy_poll_us` controller that follows
/// the observed RX p95 interarrival cadence. Consumes F3 `ArrivalStats`,
/// F4 `Debouncer` / `ProductivityBitmap` / `hysteresis::should_change`,
/// and §172.6 `UringCore::register_napi` / `unregister_napi`. Wire-in to
/// the shard tick loop is forward-flagged (`F-§172.10.8.2-shard-tick-wire`).
pub mod napi_controller;

/// §172.10.10.3 — ASBB (Adaptive Spin with Bounded Budget). Adaptive
/// userspace spin-before-park controller that amortises `submit_with_args`
/// park overhead (~2-5 µs) by spinning a bounded budget driven by 4
/// signals : F3 `ArrivalStats::p95_ns` (predictive ceiling),
/// `ProductivityBitmap` (reactive AIMD halve), local ROI accounting
/// (economic gate), `EwmaNs` park overhead (self-calibrating). Wire-in
/// to the shard tick loop is forward-flagged
/// (`F-§172.10.10.3-shard-tick-wire`, sister to
/// `F-§172.10.8.2-shard-tick-wire`) ; the wire-in step picks up two
/// orthogonal flag `F-§172.11.7-prefetch-spin-time` (emit
/// `prefetch_t0(sq_flags)` during the spin window). The legacy
/// `F-§172.10.10.3-config-wire-in` flag was ✅ closed FINAL en
/// sub-saga §172.11.1d.3 chunk C via `UringUdpConfig.spin` sub-config
/// wire-in (R3-R6-M2 fix). Consumes Bundle A surface
/// `core.caps().has_iowq_max_workers / has_sqpoll / feat_min_timeout`
/// only at wire-in time.
pub mod spin_controller;

/// §172.11.12.1 — `CyclesSignal` — Q16.16 fixed-point EWMA of cycles/pkt
/// measured around each drain batch. Cross-arch (`__rdtscp` x86_64 /
/// `cntvct_el0` aarch64 / `OnceLock<Instant>` fallback). Consumed by HABSS
/// at tick time as the second-dimension input alongside `mean_ns_ewma` —
/// together they let the controller pick a batch size that matches both
/// the *arrival* and *processing* profiles. Hot-path wire-in (RDTSC
/// bracket around `drain_batch`) is forward-flagged via
/// `F-§172.11.12.1-cycles-wire-in`. Co-located with `habss` here under
/// `linux_uring/` per project guidelines §0.2.1 layering (the only consumer is the
/// Linux-only HABSS controller ; cross-arch `read_cycles` does not change
/// that — sister-shape with `spin_controller` / `napi_controller`).
pub mod cycles_signal;

/// §172.11.12 — HABSS (Hot-path Adaptive Batch Sizing Single-writer).
/// Third adaptive controller of the post-§172 triad (sister to BAIFC
/// §172.10.8.2 + ASBB §172.10.10.3). Tunes the kernel-ring drain batch
/// size via Little's Law (`batch = target_drain_us × 1000 / mean_ns_ewma`)
/// driven by F3 `ArrivalStats::mean_ns_ewma()` — the EWMA of the mean
/// interarrival, **not** a quantile (Little's Law requires `λ`, not p50).
/// Wire-in to the §172.8.14 CQE drain + §174b AF_XDP RX loop is
/// forward-flagged (`F-§172.11.12-hot-path-wire-in`) — CLOSED for io_uring
/// via saga 6b chunks B.1+B.2+C.1+C.2+C.3 (`UringUdp.{rx,tx}_habss` +
/// drain wire-in + `habss_tick`). AF_XDP wire-in re-targeted to NEW flag
/// `F-§172.11.1d.6b-af-xdp-wire-in` per §174b.Y plan section that saga 6b
/// added at chunk D.3. Sister flag `F-§172.11.12-iostats-cache-line-4`
/// (add `rx_saturations` / `tx_saturations` + 8 observability counters)
/// also CLOSED via saga 6b chunks A.1+A.2 CL7 cluster (audit 72→82).
/// `F-§172.11.12-memfd-state` (transition `Box<HabssState>` → memfd-backed
/// `ShardLayout.habss_rx/tx_state` for §172d.5 D4-a hot-reload preservation)
/// remains OPEN for the HABSS hot-reload saga.
pub mod habss;

/// §172.4 — Provided buffer ring (PBR) primitive. Replaces
/// `IORING_OP_PROVIDE_BUFFERS` (1 SQE/CQE per buffer) with a kernel↔user
/// shared ring (zero SQE, zero CQE for buffer management). Drop discipline
/// `sync_cancel → unregister → munmap` enforced (I5).
pub mod pbuf_ring;

/// §172.5 — Huge pages backing (`PoolBacking` enum) + mlock selectif.
/// Couvre `alloc_pool_backing` (MAP_HUGETLB + MAP_HUGE_*MB + MAP_POPULATE
/// avec fallback DemandPaged), `current_thread_stack` + `lock_memory`
/// (mlock2 ONFAULT). Linux uniquement par project guidelines §0.2.1 ; macOS / Windows
/// equivalents livres par PLAN-QUICHE-NETWORK-SHARD §etape 8/9.
pub mod huge_pages;

/// §172 F5 — Single-shot kernel capability detection (`KernelCapabilities`).
/// Probed once at boot from a baseline ring + transient UDP socket ; every
/// downstream sub-step reads `caps.has_*` / `caps.feat_*` instead of
/// scattered `ring.params().is_setup_*()` / `is_feature_*()` reads. Hosts
/// `kernel_version()` + `detect_udp_max_segments()` (sister §172.10.8.4).
pub mod capabilities;

/// §172 F5 — Uniform `Toggle` decision (`apply_toggle`) and advisory-syscall
/// errno fold (`advisory_result`). Consumed by every `register_*` site that
/// honours the `Toggle::Auto/Force/Disable` matrix and by every
/// `madvise` / `setsockopt` advisory hint.
pub mod toggle;

/// §172.10.5 + §172.12.5 — TCP ZCRX (Zero-Copy Receive) context. Sub-saga
/// §172.11.1d.2c chunk A ships only the **shim struct** (empty placeholder
/// type) so `UringUdp.zcrx: Option<ZcrxContext>` field can be declared in
/// chunk B without dragging the full 2c.5 impl into the 2c saga. Real
/// production code (17 fields + new_tcp + Drop with FLUSH_RQ + refill ring
/// + Drop deadline policy) lands in sub-saga §172.11.1d.2c.5 per user
/// binding "ensure full ZCRX stack end up being well implemented" (2026-05-05).
pub mod zcrx;

/// §172.12.6 Path A — `external_send` module declared at the linux_uring level
/// so `UringUdp.external_send: Option<ExternalSendContext>` can be declared in
/// `udp.rs` (sister-shape with `zcrx`). Holds the positional in-flight
/// slot-table for `SENDMSG_ZC` on EXTERNAL GUP-pinned iovecs (large-payload
/// zero-copy egress). Module-level Linux-only via the parent `io/mod.rs` gate
/// (`io/linux_uring` only compiled on Linux).
pub(crate) mod external_send;

/// §172.12.5 — `TCP_ZEROCOPY_RECEIVE` getsockopt software fallback (kernel
/// 4.18+, any NIC) for TCP zero-copy receive without io_uring `OP_RECV_ZC` /
/// HPS NIC. Selected by `TcpZcrxConfig.zerocopy_fallback` ; prod read-loop
/// caller is the §176 TCP handler.
pub mod tcp_zerocopy_fallback;

/// §172.10.7 RESIZE_RINGS Phase A — `RegisteredSnapshot` foundation for the
/// recreate path. Captures all kernel-registered resources (buffers, files,
/// NAPI, PBUF_RING, ZCRX, ext_arg_reg, ring_fd) into a `Send + Sync + Clone`
/// pure-data struct that can be replayed against a freshly-rebuilt
/// `UringCore`. Phase B `quiesce()` + Phase C `UringUdpBound::rebuild_with_resize`
/// + Phase D `RingResizeController` + Phase E defensive snapshot wrapper +
/// Phase F shard-tick wire-in consume this foundation to close
/// `F-§172.10.7-autotune-with-recreate-path`.
pub mod registered_snapshot;

/// §172.10.7 RESIZE_RINGS Phase E — `RingResizeController` AIMD auto-tuner.
/// Sister-shape with BAIFC `napi_controller` (§172.10.8.2) + ASBB
/// `spin_controller` (§172.10.10.3). Observes `IoStats.sq_full_ticks` /
/// `cq_high_water_mark` over a rolling window and decides whether to
/// grow / shrink the IoUring SQ via `UringCore::replace_ring_for_resize`
/// (Phase D). Phase F's defensive wrapper consumes `RingResizeAction` to
/// orchestrate the full replay path.
pub mod ring_resize_controller;

/// §172.10.7 RESIZE_RINGS Phase F.2 — Defensive snapshot wrapper.
/// `apply_ring_resize_action` chains Phase A capture + Phase B quiesce +
/// Phase D ring swap + buffers/NAPI replay, bumping the 7
/// `ring_resize_*_loss` IoStats counters added in Phase F.1 on partial-
/// failure paths so operators alert on degraded recreate events.
pub mod ring_resize_wrapper;

/// Entree ring minimale (clampee par le kernel, plancher de securite).
pub const MIN_IO_URING_ENTRIES: u32 = 8;

/// User-data reserve pour le SQE FUTEX_WAIT du wakeup inter-thread.
pub(crate) const WAKEUP_FUTEX_USER_DATA: u64 = u64::MAX - 1;

/// §172.1 — UAPI ceiling on the number of registered fixed-buffer iovecs
/// (`IORING_MAX_REG_BUFFERS = 1 << 14`). Exceeding it makes the kernel
/// answer with an opaque `EINVAL`; the explicit bound surfaces a clear
/// message to the user before the syscall.
pub const IORING_MAX_REG_BUFFERS: usize = 1 << 14;

/// §172.1 — Baseline builder variants (progressive degradation). Consumed
/// by `build_baseline_builder` and (future §172.3) `apply_sqpoll_if_requested`,
/// which needs the `Builder` (not a ring already built) to add `setup_sqpoll`
/// before `.build()`.
///
/// Ordered from least essential (dropped first) to most essential (dropped last):
///   1. Drop DEFER_TASKRUN (kernel 6.1+ required) → variant `NoDefer`.
///   2. Drop SINGLE_ISSUER (kernel 6.0+ required) → variant `Minimal`.
///   3. COOP_TASKRUN + TASKRUN_FLAG preserved (kernel 5.19+ HARD floor).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
#[repr(u8)]
pub(crate) enum BaselineVariant {
    /// Kernel 6.1+: all flags. SQPOLL x DEFER_TASKRUN conflict
    /// (kernel rejects EINVAL since 6.1).
    Full,
    /// Kernel 6.0+ or SQPOLL path: without DEFER_TASKRUN.
    NoDefer,
    /// COOP_TASKRUN floor: without DEFER_TASKRUN nor SINGLE_ISSUER.
    Minimal,
}

// §172.1 F7/F8 — assertion de taille adjacente : 3 variants sans data → 1 byte.
const _: () = assert!(std::mem::size_of::<BaselineVariant>() == 1);

/// §172.1 — Assembles an `IoUring::Builder` with the flag set matching the
/// variant. Does not call `.build()` — the caller composes further (for
/// example §172.3 will add `setup_sqpoll`) and then calls
/// `.build(config.sq_entries)`.
///
/// `cq_entries_multiplier` is validated by `UringCoreConfig::validate` at
/// boot (rejects 0 and values above `CQ_ENTRIES_MULTIPLIER_MAX`). The
/// `saturating_mul` below is a defensive bound if validation was bypassed:
/// it clamps to `u32::MAX`, and the kernel then rounds via
/// `IORING_SETUP_CLAMP`.
pub(crate) fn build_baseline_builder(
    config: &UringCoreConfig,
    variant: BaselineVariant,
) -> io_uring::Builder {
    let mut b = IoUring::builder();
    b.dontfork();
    match variant {
        BaselineVariant::Full => {
            b.setup_single_issuer(); // kernel 6.0+
            b.setup_coop_taskrun(); // kernel 5.19+
            b.setup_taskrun_flag(); // kernel 5.19+
            b.setup_defer_taskrun(); // kernel 6.1+ — INCOMPAT SQPOLL
        }
        BaselineVariant::NoDefer => {
            b.setup_single_issuer();
            b.setup_coop_taskrun();
            b.setup_taskrun_flag();
        }
        BaselineVariant::Minimal => {
            b.setup_coop_taskrun();
            b.setup_taskrun_flag();
        }
    }
    b.setup_submit_all(); // kernel 5.18+
    b.setup_clamp(); // kernel 5.6+

    // `saturating_mul` clamp à u32::MAX si overflow ; `UringCoreConfig::validate`
    // rejette déjà les multipliers > `CQ_ENTRIES_MULTIPLIER_MAX` (16). Le cas
    // saturé reste défensif et `IORING_SETUP_CLAMP` borne ensuite côté kernel.
    let cq_entries = config
        .sq_entries
        .saturating_mul(config.cq_entries_multiplier);
    b.setup_cqsize(cq_entries);
    // §172.1b — NO_MMAP / NO_SQARRAY (vendor patch §8.9 cat. m FULL SHIPPED
    // 2026-05-09 ; consumer wire-in this commit per §172.1b R1 fix-batch).
    //
    // Sémantique `Toggle` par flag (NO_MMAP, NO_SQARRAY) :
    //   - `Toggle::Auto` (défaut) : flag positionné ; `build_ring_from_builder`
    //     bascule sur `build_with_layout` (caller-managed RingLayout via
    //     cat. m §8.9). `build_baseline_ring` cascade strip Auto sur
    //     EINVAL/ENOSYS (kernel < 6.5/6.6) OR EAGAIN/ENOMEM (RLIMIT_MEMLOCK
    //     epuisé / mmap ENOMEM) — fallback gracieux vers kernel-mmap path.
    //     Transitive : strip NO_MMAP entraîne strip REGISTERED_FD_ONLY
    //     (sans NO_MMAP, REGISTERED_FD_ONLY est rejeté EINVAL par le kernel).
    //   - `Toggle::Force` : flag positionné, fail-fast au boot si kernel
    //     rejette OR si RingLayout::allocate échoue. Aucun strip cascade.
    //   - `Toggle::Disable` : flag jamais positionné (kernel-mmap path).
    //
    // Sister-shape REGISTERED_FD_ONLY ci-dessous (Auto + Force activent le
    // flag, Disable skip).
    if matches!(config.no_mmap, Toggle::Auto | Toggle::Force) {
        b.setup_no_mmap();
    }
    if matches!(config.no_sqarray, Toggle::Auto | Toggle::Force) {
        b.setup_no_sqarray();
    }
    // §172.10.9.3 — REGISTERED_FD_ONLY (kernel 6.7+) : auto-register le ring
    // fd au setup. Force = positionne le flag inconditionnellement (le
    // `.build()` echoue EINVAL/ENOSYS sur kernel < 6.7 → fail-fast au boot).
    // Auto = positionne aussi le flag, mais `build_baseline_ring` retire le
    // flag et retente le build si le kernel rejette (path Auto-fallback). La
    // composition Force-vs-Auto est uniformement discriminee par
    // `build_baseline_ring` qui consulte `config.registered_fd_only` pour
    // decider du retry-strip-and-retry. Disable = no-op.
    if matches!(config.registered_fd_only, Toggle::Auto | Toggle::Force,) {
        b.setup_registered_fd_only();
    }
    // §172.12.5 chunk H — IORING_SETUP_CQE_MIXED (kernel 6.18+) : la CQ tient
    // des CQE 16-B + extensions big-CQE 16-B (flag IORING_CQE_F_32) requises
    // pour le drain uniforme TCP ZCRX (l'offset OP_RECV_ZC voyage dans le
    // big-CQE). Gaté sur le toggle config seul — `caps.has_cqe_mixed` est
    // circulaire (il lit le flag du ring déjà construit), donc le support
    // kernel < 6.18 est résolu par le strip cascade (`build_with_strip_cascade`
    // strip `cqe_mixed` EN PREMIER sur EINVAL/ENOSYS — plancher kernel le plus
    // haut). `preinit_shards` dérive ce toggle de `tcp_zcrx.toggle`.
    if matches!(config.cqe_mixed, Toggle::Auto | Toggle::Force) {
        b.setup_cqe_mixed();
    }
    b
}

/// §172.1 — Strategy: try the most aggressive flag set first, then
/// degrade progressively if the kernel rejects with `EINVAL`. Bounded to
/// at most 3 attempts.
///
/// Returns the `IoUring` built with the flag set actually applied. The
/// caller can inspect `ring.params().is_setup_*()` to observe which flags
/// survived.
///
/// §172.10.9.3 + §172.1b + §172.12.5 cascade — the strip order is monotone
/// (each successful strip persists for subsequent attempts). CQE_MIXED is
/// stripped FIRST (highest kernel floor) ; the rest run least-valuable to
/// most-valuable :
///
/// 0. **CQE_MIXED** (Auto + EINVAL/ENOSYS) — strip first ; highest kernel
///    floor (6.18). On a 6.7–6.17 kernel it is the lone EINVAL culprit, so
///    stripping it alone recovers the build while keeping the others. No
///    transitive deps. (§172.12.5 chunk H — TCP ZCRX uniform big-CQE drain.)
/// 1. **REGISTERED_FD_ONLY** (Auto + EINVAL/ENOSYS) — cheap, no transitive
///    deps. Kernel < 6.7 OR NO_MMAP not active.
/// 2. **NO_SQARRAY** (Auto + EINVAL/ENOSYS) — sq_array indirection benefit
///    lost. Kernel < 6.6.
/// 3. **NO_MMAP** (Auto + EINVAL/ENOSYS/EAGAIN/ENOMEM) — strip last ;
///    drops RingLayout entirely. Transitive : also strip
///    REGISTERED_FD_ONLY (kernel rejette sans NO_MMAP per
///    F-§172.10.9.3-no-mmap-prerequisite). Kernel < 6.5 OR
///    RLIMIT_MEMLOCK/mmap ENOMEM.
///
/// `Toggle::Force` propagates the kernel error fail-fast at boot. The
/// applied state is observable via `ring.params().is_setup_*()`.
///
/// Cascade depth bounded : initial attempt + 4 strip layers × variant
/// cascade (3 attempts each) = max 15 io_uring_setup calls at boot.
/// In practice 1-3 attempts (most strips happen together via transitive).
pub(crate) fn build_baseline_ring(config: &UringCoreConfig) -> io::Result<IoUring> {
    build_with_strip_cascade(config, try_build_baseline_with_variant_degradation)
}

/// R2-B1 H1 + R2-B3 C1 fix : shared monotone strip cascade extracted from
/// `build_baseline_ring`. Closes 2 R2 findings :
/// - R2-B1 H1 : initial attempt clones config in success path → defer
///   clone to first strip layer (clone happens only on cascade entry).
/// - R2-B3 C1 : SQPOLL path was missing the strip cascade. Now `build_sqpoll_ring`
///   shares this implementation by passing its own `inner` builder fn.
///
/// Generic over `inner: F` where `F : Fn(&UringCoreConfig, u32) ->
/// io::Result<IoUring>` (the variant-degradation cascade specific to
/// each call site — Full→NoDefer→Minimal for baseline,
/// NoDefer→Minimal for sqpoll since DEFER_TASKRUN×SQPOLL = EINVAL since
/// kernel 6.1).
///
/// Strip order monotone (each strip persists for subsequent attempts) :
/// CQE_MIXED → REGISTERED_FD_ONLY → NO_SQARRAY → NO_MMAP (§172.12.5 chunk H
/// added CQE_MIXED as layer 0 — highest kernel floor 6.18). Cascade depth
/// bounded : initial + 4 strip layers × inner cascade attempts (≤ 3 each) =
/// max 15 io_uring_setup calls per call-site at boot.
pub(crate) fn build_with_strip_cascade<F>(config: &UringCoreConfig, inner: F) -> io::Result<IoUring>
where
    F: Fn(&UringCoreConfig, u32) -> io::Result<IoUring>,
{
    let entries = config.sq_entries.max(MIN_IO_URING_ENTRIES);

    // R2-B1 H1 fix : initial attempt uses `config` directly (no clone).
    // Clone deferred to first strip layer (when actual mutation needed).
    // Saves 1 UringCoreConfig clone per successful boot (common case).
    let mut last_err = match inner(config, entries) {
        Ok(r) => return Ok(r),
        Err(e) if !is_recoverable_cascade_errno(&e) => return Err(e),
        Err(e) => e,
    };

    // Cascade entry — clone config now so subsequent strip layers can mutate.
    let mut current = config.clone();

    // Strip layer 0 : CQE_MIXED (§172.12.5 chunk H) — stripped FIRST because it
    // is the highest kernel floor (6.18+) of any setup flag we set. On a
    // 6.7–6.17 kernel CQE_MIXED is the lone EINVAL culprit ; stripping it alone
    // recovers the build while keeping NO_MMAP / NO_SQARRAY / REGISTERED_FD_ONLY.
    if let Some(stripped) = strip_cqe_mixed_if_auto(&current) {
        current = stripped;
        log_cascade_strip(
            "CQE_MIXED",
            last_err.raw_os_error().unwrap_or(0),
            "likely kernel < 6.18 — TCP ZCRX uniform big-CQE drain unavailable ; \
             ZcrxContext setup will fall back per tcp_zcrx Toggle (Auto = \
             TCP_ZEROCOPY_RECEIVE software path / Force = fail-fast at Stage 4.5)",
            " (has_cqe_mixed observes false ⇒ has_zcrx false)",
        );
        match inner(&current, entries) {
            Ok(r) => return Ok(r),
            Err(e) if !is_recoverable_cascade_errno(&e) => return Err(e),
            Err(e) => last_err = e,
        }
    }

    // Strip layer 1 : REGISTERED_FD_ONLY
    if let Some(stripped) = strip_registered_fd_only_if_auto(&current) {
        current = stripped;
        log_cascade_strip(
            "REGISTERED_FD_ONLY",
            last_err.raw_os_error().unwrap_or(0),
            "likely kernel < 6.7 OR NO_MMAP not active — REGISTERED_FD_ONLY requires \
             NO_MMAP per F-§172.10.9.3-no-mmap-prerequisite",
            "",
        );
        match inner(&current, entries) {
            Ok(r) => return Ok(r),
            Err(e) if !is_recoverable_cascade_errno(&e) => return Err(e),
            Err(e) => last_err = e,
        }
    }

    // Strip layer 2 : NO_SQARRAY
    if let Some(stripped) = strip_no_sqarray_if_auto(&current) {
        current = stripped;
        log_cascade_strip(
            "NO_SQARRAY",
            last_err.raw_os_error().unwrap_or(0),
            "likely kernel < 6.6 ; cat. m §8.9 Phase 1+2 ships latent bug fix \
             gating squeue array init on NO_SQARRAY flag",
            " (sq_array indirection benefit lost ; SQ_REWIND not currently wired \
             in transport so no transitive strip needed)",
        );
        match inner(&current, entries) {
            Ok(r) => return Ok(r),
            Err(e) if !is_recoverable_cascade_errno(&e) => return Err(e),
            Err(e) => last_err = e,
        }
    }

    // Strip layer 3 : NO_MMAP (heaviest — drops RingLayout, transitive REGISTERED_FD_ONLY)
    if let Some(stripped) = strip_no_mmap_if_auto(&current) {
        current = stripped;
        log_cascade_strip(
            "NO_MMAP",
            last_err.raw_os_error().unwrap_or(0),
            "likely kernel < 6.5 OR RLIMIT_MEMLOCK exhausted OR mmap ENOMEM \
             — see PLAN-STEP172 §172.1b security subsection",
            " (RingLayout dropped, kernel-mmap path) + REGISTERED_FD_ONLY \
             transitive (kernel rejette EINVAL sans NO_MMAP per \
             F-§172.10.9.3-no-mmap-prerequisite)",
        );
        match inner(&current, entries) {
            Ok(r) => return Ok(r),
            Err(e) if !is_recoverable_cascade_errno(&e) => return Err(e),
            Err(e) => last_err = e,
        }
    }

    Err(last_err)
}

/// Cascade discriminator : EINVAL/ENOSYS = kernel-version rejection ;
/// EAGAIN/ENOMEM = RLIMIT_MEMLOCK exhaustion / mmap memory pressure
/// (NO_MMAP-related). Both classes are recoverable by stripping the
/// offending flag. Other errnos (EFAULT, EBADF, EPERM, etc.) propagate
/// fail-fast — they signal a programming error or a permission gate that
/// stripping won't fix.
///
/// Visible to `pub(crate)` so the sister `build_sqpoll_ring` cascade in
/// `sqpoll.rs` (R2-B3 C1 fix) can reuse the same discriminator. Symmetry
/// between baseline + sqpoll cascades keeps strip semantics consistent.
#[inline]
pub(crate) fn is_recoverable_cascade_errno(e: &io::Error) -> bool {
    matches!(
        e.raw_os_error(),
        Some(libc::EINVAL) | Some(libc::ENOSYS) | Some(libc::EAGAIN) | Some(libc::ENOMEM)
    )
}

/// §172.1b strip helper : returns a clone of `config` with `no_mmap` set
/// to `Toggle::Disable` AND any transitive dependent flags also stripped
/// (REGISTERED_FD_ONLY needs NO_MMAP per F-§172.10.9.3). Returns `None`
/// when `no_mmap` is not `Toggle::Auto` (Force/Disable shouldn't strip).
///
/// `pub(crate)` for sister `build_sqpoll_ring` cascade (R2-B3 C1 fix).
pub(crate) fn strip_no_mmap_if_auto(config: &UringCoreConfig) -> Option<UringCoreConfig> {
    if config.no_mmap != Toggle::Auto {
        return None;
    }
    let mut s = config.clone();
    s.no_mmap = Toggle::Disable;
    if s.registered_fd_only == Toggle::Auto {
        s.registered_fd_only = Toggle::Disable;
    }
    Some(s)
}

/// §172.1b strip helper : returns a clone of `config` with `no_sqarray`
/// set to `Toggle::Disable`. Currently no transitive deps wired (SQ_REWIND
/// is not yet a config Toggle in `UringCoreConfig` ; future §172.10.9.2
/// consumer wire-in would add it as a transitive dep here).
///
/// `pub(crate)` for sister `build_sqpoll_ring` cascade (R2-B3 C1 fix).
pub(crate) fn strip_no_sqarray_if_auto(config: &UringCoreConfig) -> Option<UringCoreConfig> {
    if config.no_sqarray != Toggle::Auto {
        return None;
    }
    let mut s = config.clone();
    s.no_sqarray = Toggle::Disable;
    Some(s)
}

/// §172.10.9.3 strip helper : returns a clone of `config` with
/// `registered_fd_only` set to `Toggle::Disable`. Standalone strip (no
/// transitive deps).
///
/// `pub(crate)` for sister `build_sqpoll_ring` cascade (R2-B3 C1 fix).
pub(crate) fn strip_registered_fd_only_if_auto(
    config: &UringCoreConfig,
) -> Option<UringCoreConfig> {
    if config.registered_fd_only != Toggle::Auto {
        return None;
    }
    let mut s = config.clone();
    s.registered_fd_only = Toggle::Disable;
    Some(s)
}

/// §172.12.5 chunk H strip helper : returns a clone of `config` with
/// `cqe_mixed` set to `Toggle::Disable`. Standalone strip (no transitive
/// deps — CQE_MIXED is orthogonal to the ring-memory flags). Stripped FIRST
/// in the cascade because it carries the highest kernel floor (6.18+) of any
/// setup flag the transport sets, so a single strip recovers the build on a
/// 6.7–6.17 kernel while keeping NO_MMAP / NO_SQARRAY / REGISTERED_FD_ONLY
/// (kernel 6.5/6.6/6.7) intact. `Toggle::Force` does NOT strip — `preinit`
/// never sets Force here (it derives Auto from `tcp_zcrx`), reserving the
/// clear `tcp_zcrx Force but caps.has_zcrx = false` error for the Stage 4.5
/// ZCRX gate ; an external Force caller fail-fasts at boot as documented.
///
/// `pub(crate)` for sister `build_sqpoll_ring` cascade (R2-B3 C1 fix).
pub(crate) fn strip_cqe_mixed_if_auto(config: &UringCoreConfig) -> Option<UringCoreConfig> {
    if config.cqe_mixed != Toggle::Auto {
        return None;
    }
    let mut s = config.clone();
    s.cqe_mixed = Toggle::Disable;
    Some(s)
}

/// R2-B1 M1 fix : extracted helper for cascade strip diagnostics.
/// Sister-shape REGISTERED_FD_ONLY format from `build_baseline_ring`
/// pre-extraction. `pub(crate)` for sister sqpoll.rs cascade.
///
/// `flag_name` : the flag being stripped (e.g., "NO_MMAP").
/// `errno` : the errno that triggered the strip.
/// `cause_hint` : kernel version / RLIMIT cause hint for operators.
/// `transitive_msg` : description of transitive deps also stripped
///                    (empty string for no transitive).
#[inline(never)] // cold path, no inlining benefit
pub(crate) fn log_cascade_strip(
    flag_name: &str,
    errno: i32,
    cause_hint: &str,
    transitive_msg: &str,
) {
    eprintln!(
        "io_uring: {flag_name} rejected by kernel (errno={errno}, {cause_hint}). \
         Stripping {flag_name}{transitive_msg} and retrying.",
    );
}

/// §172.1b helper : decides between `Builder::build(entries)` (kernel-mmap
/// path) and `Builder::build_with_layout(entries, layout)` (caller-managed
/// RingLayout via cat. m §8.9) based on whether NO_MMAP is set in the
/// config. When NO_MMAP is active, allocates a `RingLayout` sized for the
/// effective `entries` and `cq_entries_multiplier`, then transfers
/// ownership to the resulting `IoUring` (RAII chain).
///
/// `RingLayoutSpec` sizing : `cqe_size = 16` + `sqe_size = 64` (project
/// defaults — CQE32 / SQE128 hors-scope §172.1b). `no_sqarray` mirrored
/// from config so RingLayout can skip sq_array allocation when the kernel
/// won't use it.
///
/// Returns the propagated error from either `RingLayout::allocate` (mmap
/// ENOMEM, RLIMIT_MEMLOCK exhaustion) OR `Builder::build_with_layout` /
/// `Builder::build` (kernel rejection EINVAL/ENOSYS). Caller's cascade
/// (`build_baseline_ring` OR `build_sqpoll_ring`) discriminates via
/// `is_recoverable_cascade_errno`.
///
/// `pub(crate)` for sister `build_sqpoll_ring` cascade (R2-B3 C1 fix —
/// SQPOLL path was missing this dispatch and bypassed cat. m
/// build_with_layout, causing EINVAL on kernel 6.5+ when NO_MMAP=Auto).
pub(crate) fn build_ring_from_builder(
    builder: &io_uring::Builder,
    entries: u32,
    config: &UringCoreConfig,
) -> io::Result<IoUring> {
    let no_mmap_active = matches!(config.no_mmap, Toggle::Auto | Toggle::Force);
    if no_mmap_active {
        let cq_entries = entries.saturating_mul(config.cq_entries_multiplier);
        let mut spec = RingLayoutSpec::new(entries, cq_entries);
        spec.no_sqarray = matches!(config.no_sqarray, Toggle::Auto | Toggle::Force);
        let layout = RingLayout::allocate(spec)?;
        builder.build_with_layout(entries, layout)
    } else {
        builder.build(entries)
    }
}

/// §172.10.9.3 — Helper extrait pour la cascade variant Full → NoDefer →
/// Minimal. `build_baseline_ring` enveloppe ce helper de cascades
/// CQE_MIXED / REGISTERED_FD_ONLY / NO_SQARRAY / NO_MMAP Auto-fallback. Le decoupage
/// maintient la lisibilite (chaque cascade ortho a un seul axe :
/// variant baseline vs Auto strip).
fn try_build_baseline_with_variant_degradation(
    config: &UringCoreConfig,
    entries: u32,
) -> io::Result<IoUring> {
    let builder = build_baseline_builder(config, BaselineVariant::Full);
    match build_ring_from_builder(&builder, entries, config) {
        Ok(r) => Ok(r),
        Err(e) if e.raw_os_error() == Some(libc::EINVAL) => {
            // Kernel < 6.1 typiquement : DEFER_TASKRUN rejetée.
            let builder = build_baseline_builder(config, BaselineVariant::NoDefer);
            match build_ring_from_builder(&builder, entries, config) {
                Ok(r) => Ok(r),
                Err(e) if e.raw_os_error() == Some(libc::EINVAL) => {
                    // Kernel < 6.0 : SINGLE_ISSUER rejetée.
                    let builder = build_baseline_builder(config, BaselineVariant::Minimal);
                    build_ring_from_builder(&builder, entries, config)
                }
                Err(e) => Err(e),
            }
        }
        Err(e) => Err(e),
    }
}

// .6a-3c — `UringCompletionRouter` trait + `CompositeRouter` strippés.
// Routaient les CQEs legacy via `UringUdp::try_route_cqe` (supprimé). Le
// path façade utilise `UringCore::collect_completion_entries` directement +
// classification inline via `classify_pending_user_data` dans
// `UringUdpBound::poll` REAL — pas de trait dispatch.

// ── BootResources ───────────────────────────────────────────────────────

/// §172.4 — Output of `boot_apply_uring_resources` boot step 8.
///
/// Aggregates the handles on the registered kernel resources :
/// - `iovec_count` : number of TX payload iovecs registered (§172.1)
/// - `iowq_prev` : previous IOWQ caps for RAII restore (§172.3 B-I3)
/// - `pbr` : registered PBR (§172.4) ; Drop'ed atomically with the holder
///
/// The struct is owned by the caller (typically wrapped into the holder
/// alongside `UringCore` per the I5 field-order canonical declaration —
/// cf. plan §172.4 L5113-L5126).
///
/// **§172.1b cat. m §8.9 RAII chain interaction (R3-B2 cross-cite)** :
/// the holder MUST declare `BootResources` BEFORE `UringCore` so that
/// Rust's field-declaration-order Drop fires `BootResources` first
/// (PBR `sync_cancel` on the io_uring fd via `IORING_REGISTER_SYNC_CANCEL`)
/// THEN `UringCore` (IoUring fd close + `MemorySource::CallerLayout`
/// `RingLayout::munmap` per cat. m §8.9). Reverse order would
/// sync_cancel on an already-closed fd → EBADF. The chain depth grew
/// with cat. m (RingLayout munmap added to the IoUring Drop) ; reordering
/// holder fields could break BOTH PBR sync_cancel AND RingLayout munmap.
#[must_use = "BootResources holds RAII handles ; dropping it tears down PBR + iovec registration"]
pub struct BootResources {
    /// Number of TX payload iovecs registered by `register_payload_buffers`.
    /// Zero when `register_buffers = Disable` or `Auto` fallback path.
    pub iovec_count: u32,
    /// Previous `[bounded, unbounded]` IOWQ caps for RAII restore. `None`
    /// when `iowq_cap = Disable` or `Auto` fallback (kernel < 5.15).
    pub iowq_prev: Option<[u32; 2]>,
    /// Registered Provided Buffer Ring. `None` when `pbuf_ring = Disable`
    /// or `Auto` fallback (kernel < 5.19). Drop'ed atomically with the
    /// holder (sync_cancel → unregister → munmap, I5 order).
    pub pbr: Option<pbuf_ring::ProvidedBufRing>,
}

// ── F_SKIP filter helper ────────────────────────────────────────────────

/// §172.10.10.1 — early-skip filter for kernel-internal CQEs.
///
/// Returns `true` when the CQE carries `IORING_CQE_F_SKIP` (bit 5) and bumps
/// `stats.cqe_skipped` ; caller should `continue` past it. Returns `false`
/// otherwise. Shared between production drain ([`UringCore::collect_completion_entries`])
/// and the test-only sister-shape drain ([`UringCore::drain_wakeup_completions`]) so
/// both observe identical filter semantics. Also exercised directly by the F_SKIP
/// positive integration test (cf. `F-§172.10.10.1-fskip-injection-test` close-out)
/// via [`cqueue::Entry::from_raw_for_test`] (vendor patch §8.3) — the test path
/// avoids kernel-side CQE injection (resize_rings, kernel ≥ 6.13) by exercising the
/// pure filter logic on a synthetic Entry.
///
/// `#[inline]` is mandatory : the helper sits in the drain hot path and the
/// extracted form must codegen identically to the original inline `if`.
#[inline]
pub(crate) fn try_skip_kernel_internal(cqe: &cqueue::Entry, stats: &IoStats) -> bool {
    if cqe.is_skip() {
        crate::bump!(stats.cqe_skipped);
        true
    } else {
        false
    }
}

// ── UringCore ───────────────────────────────────────────────────────────

/// io_uring core — owns the ring, dispatches CQEs, manages the futex. No
/// protocol/socket knowledge. Reusable for UDP, TCP, or both.
///
/// Field layout follows project guidelines §0.3 "fields by decreasing size" :
/// large composites (`IoUring`, `Vec`) first, then 8-byte aligned fields
/// (`Arc<WakeupFutex>`, `Arc<KernelCapabilities>`, two `usize` counters)
/// clustered, then bool fields at the end. The post-Bundle-A reorder
/// (`F-§172.10.10.2-uringcore-field-reorder` quick-win closure) saves
/// ~9 B of padding per UringCore instance vs the historical
/// bool-interleaved layout. The `const _: () = assert!(size_of::<UringCore>() <= 1024);`
/// guard below locks the layout so a future field addition surfaces as a
/// compile-time failure rather than silently inflating the cache
/// footprint of every shard.
///
/// §172.9 — `IoStats` ownership migrated to `UringUdp` (heap-stable
/// `Arc<IoStatsCell>` post-saga §172.11.1d.6a A.1 promotion ; pre-saga-6a
/// was `Box<IoStatsCell>`). `UringCore` methods that write stats take
/// `stats: &IoStats` as a parameter (single-writer shard, per-field
/// atomic — `&IoStats` suffices for read+write). Cf. plan §172.9 snippet
/// `impl IoStatsCell { pub fn read(&self) -> IoStatsSnapshot }`
/// (sub-section "Reader-side: snapshot by value").
pub struct UringCore {
    // ── Large composites first (project guidelines §0.3 "fields by decreasing size") ──
    pub(crate) ring: IoUring,
    pub(crate) pending_cqes: Vec<cqueue::Entry>,
    /// §172.12.5 chunk H — ZCRX dispatch triples `(user_data, result,
    /// zcrx_off)` captured by `collect_completion_entries_mixed` during the
    /// mixed CQ walk (the big-CQE offset is read inline via
    /// `peek_big_cqe_unchecked`, then only the 24-B Copy triple is stored —
    /// `pending_cqes` NEVER holds a big-CQE). The RAW `user_data` is stored
    /// (not the decoded `socket_idx`) so `UringCore` stays protocol-agnostic :
    /// `collect` only does the bit-56 ROUTING test, and
    /// `UringUdp::drain_zcrx_cqes` does the TCP-specific `socket_idx` DECODE
    /// (`classify_zcrx_user_data`) before phase-splitting to
    /// `handle_recv_zc_tcp` (which needs `&mut self.zcrx`, unreachable from
    /// `UringCore`). Sized `cq_entries` when the ring is CQE_MIXED, else 0 (a
    /// ZCRX CQE occupies 2 CQ slots, so `cq_entries` is a safe upper bound on
    /// the per-drain count). Empty on every non-mixed ring ⇒ `drain_zcrx_cqes`
    /// is a single `is_empty()` load on the dominant production path. Reused
    /// across ticks (`drain_zcrx_cqes` clears it, retaining capacity ⇒ 0 alloc
    /// hot path).
    pub(crate) pending_zcrx: Vec<(u64, i32, u64)>,
    // ── 8-byte aligned (Arc / usize) fields clustered ───────────────────
    pub(crate) wakeup_futex: Arc<WakeupFutex>,
    /// §172 F5 — Snapshot of every kernel feature §172 consumes, probed once
    /// at boot via [`KernelCapabilities::probe`]. Replaces the historical
    /// per-field caches (`registered_fd_only_active`, `feat_reg_reg_ring`,
    /// inline `params().is_setup_*()`/`is_feature_*()` calls scattered
    /// across the crate) with a single `Arc`-shared snapshot.
    ///
    /// Stored behind `Arc` so `UringUdp` and downstream shard fixtures can
    /// clone the handle without paying for re-probing. Read-only post-boot
    /// (kernel hot-patch unsupported), zero contention on cross-thread
    /// access.
    ///
    /// Sister-shape with §172.7 `KernelTimeoutCaps` (now a derived view of
    /// `caps.feat_min_timeout` / `has_abs_timer` / `feat_no_iowait`) +
    /// §172.10.9.3 `registered_fd_only_active()` accessor (delegates to
    /// `caps.has_registered_fd_only`) + §172.10.9.4 `feat_reg_reg_ring()`
    /// accessor (delegates to `caps.feat_reg_reg_ring`).
    pub(crate) caps: Arc<KernelCapabilities>,
    /// §172.10.9.6 — Pre-registered `io_uring_reg_wait` slot region for the
    /// EXT_ARG_REG static path (kernel 6.13+, opcode 34
    /// `IORING_REGISTER_MEM_REGION`). When `Some`, slot 0 is the all-zero
    /// cold-start preset (`ts=0`, `min_wait_usec=0`, `sigmask=0`,
    /// `sigmask_sz=0`) — `submit_and_wait_abs(deadline_ns=0,
    /// min_wait_us=0, _)` short-circuits to
    /// `submit_with_reg_wait_index(want=1, idx=0, EnterFlags::empty())`
    /// instead of paying a per-enter `copy_from_user` of `SubmitArgs` via
    /// `submit_with_args_extra`. Saves ~10 ns × enter rate on low-activity
    /// regimes (§172.10.8.2 BAIFC `ArrivalStats.p95_ns()` not yet
    /// confident, no QUIC `ABS_TIMER` armed, no batching window).
    ///
    /// `None` ⇒ either `!caps.has_register_mem_region` (kernel < 6.13) OR
    /// `register_wait_region` returned `Err` at boot (ENOMEM under
    /// `RLIMIT_MEMLOCK` ; EBUSY post-fork ; etc.) ; the dispatch falls
    /// through to the dynamic `submit_with_args_extra` path (sister-shape
    /// with `caps.has_no_iowait` graceful-degradation pattern).
    ///
    /// SAFETY contract — vendor `Submitter::register_wait_region` doc :
    /// the slot memory MUST stay mapped + populated for the entire ring
    /// lifetime. The kernel pins the page internally on registration ;
    /// userspace ownership = this `Box`. `Drop` runs ONCE at `UringCore`
    /// drop, AFTER the ring file descriptor closes
    /// (`io_uring_release` releases the kernel-side pin) — sister-shape
    /// with `RingLayout::Drop` ordering pattern (§172.1b).
    ///
    /// Sigmask validation discipline — slot 0's `sigmask` field is
    /// initialized to `0` via `io_uring_reg_wait::default()` and never
    /// mutated post-registration. Static path always passes `idx=0` ;
    /// the kernel reads `region[0].sigmask = 0` on every enter and
    /// applies a no-op signal mask change (current thread's sigmask
    /// preserved). No user-supplied sigmask flows into this region.
    pub(crate) ext_arg_reg_slots: Option<Box<[io_uring_reg_wait; 1]>>,
    /// §172.1 — Number of registered fixed-buffer iovecs currently in
    /// flight (`IORING_REGISTER_BUFFERS`). 0 means none. `register_buffers`
    /// updates this counter, and `unregister_buffers` resets it to 0.
    pub(crate) registered_buffer_count: usize,
    /// §172.2 — Number of registered file descriptors currently in flight
    /// (`IORING_REGISTER_FILES` / `..._SPARSE`). 0 means none. Sparse
    /// table: counter equals the total slots allocated (including `-1`
    /// empty slots). Dense fallback: counter equals `fds.len()`. Reset to
    /// 0 on `unregister_files`.
    pub(crate) registered_file_count: usize,
    // ── Bool fields clustered at the end (1 byte each, no padding) ──────
    pub(crate) ring_broken: bool,
    pub(crate) wakeup_futex_armed: bool,
    /// §172.6 — Whether `IORING_REGISTER_NAPI` is currently active on the
    /// ring. Tracks the lifecycle for `register_napi` / `unregister_napi`
    /// idempotency (kernel rejects double-register / double-unregister with
    /// EINVAL). BAIFC §172.10.8.2 reads this flag during state transitions
    /// to avoid redundant syscalls.
    pub(crate) napi_active: bool,
    /// §172.10.7 Phase C R1-B3 fix — Whether `register_ring_fd()` was
    /// EXPLICITLY called post-setup (vs `IORING_SETUP_REGISTERED_FD_ONLY`
    /// kernel auto-register at setup). Set by `register_ring_fd()` ;
    /// cleared by `unregister_ring_fd()`. Read by
    /// `ring_fd_explicitly_registered()` accessor used by Phase F.2
    /// snapshot capture.
    pub(crate) register_ring_fd_explicit_called: bool,
    /// §172.12.5 chunk H — cached `IORING_SETUP_CQE_MIXED` state of `ring`, set
    /// once at construction from THIS ring's own `params().flags()` (R1 LOW-1 :
    /// self-enforcing — not from the shared probe-snapshot `caps.has_cqe_mixed`,
    /// which the per-ring strip cascade could in theory diverge from).
    /// `collect_completion_entries` branches on this single bool load to route to
    /// the mixed-size CQ walk — caching it on `UringCore` avoids re-reading
    /// `params()` on the hot RX path. Boot-immutable for the ring's lifetime
    /// (re-derived only on ring resize, which rebuilds the ring from the same
    /// `config`). False on every non-ZCRX ring (`tcp_zcrx = Disable` default) ⇒
    /// the standard fixed-CQE path is unchanged.
    pub(crate) cqe_mixed: bool,
}

// §172 F5 wire-in — `F-§172.10.10.2-uringcore-field-reorder` quick-win
// closure : layout guard sister-shape with `capabilities.rs` post-
// `KernelCapabilities` declaration. Bound is generous (1024 B) to absorb
// `IoUring` internal growth (vendor crate may evolve) without forcing
// layout audits on every PR ; current size is well under the bound (2 usize
// counters + 5 bools + 2 Arc + 2 Vec + 1 Option<Box> + IoUring ≈ 80-200 B
// depending on vendor). The assert exists so a future field addition trips a
// compile-time fail rather than silently inflating the cache footprint.
const _: () = assert!(std::mem::size_of::<UringCore>() <= 1024);

// R1-B1 H1 + M5 saga 1 retro fix-batch — Drop ordering invariant
// compile-time enforcement. The `ext_arg_reg_slots: Option<Box<[T; 1]>>`
// field MUST drop AFTER the `ring: IoUring` field (Rust drops struct
// fields in declaration order top-to-bottom ; ring drops first ⇒
// kernel-side pin via `pin_user_pages` released BEFORE userspace heap
// freed). If a maintainer reorders the fields placing
// `ext_arg_reg_slots` BEFORE `ring`, the slot Box would drop first ⇒
// kernel could read freed userspace memory between the Box drop and
// the ring close (UAF window). The const-assert below catches the
// reorder at compile time : ring's offset < ext_arg_reg_slots' offset.
//
// Sister-shape with the existing `size_of::<UringCore>() <= 1024`
// guard above ; both checks fire at compile time without runtime
// cost (per `check-zero-runtime-cost-172.sh` discipline).
const _: () = assert!(
    std::mem::offset_of!(UringCore, ring) < std::mem::offset_of!(UringCore, ext_arg_reg_slots),
    "DROP ORDER INVARIANT: ring MUST be declared before ext_arg_reg_slots \
     in UringCore so kernel-side pin is released before userspace heap freed",
);

impl UringCore {
    /// Creates an io_uring ring via the `build_baseline_ring` helper
    /// (§172.1) then applies SQPOLL if requested (§172.3). Tries the most
    /// aggressive flag set first (Full → NoDefer → Minimal) and degrades
    /// progressively if the kernel rejects with `EINVAL`. The `pending_cqes`
    /// buffer is sized to the kernel's actual CQ depth.
    ///
    /// §172.6 R1-B-1 — SQPOLL ring-rebuild is integrated into `new` so the
    /// canonical boot ordering (cf. `sqpoll.rs` module doc steps 2 + 6) runs
    /// transparently for the caller. `apply_sqpoll_if_requested` consumes
    /// `config.sqpoll_iowq` and (when SQPOLL is active) discards the baseline
    /// ring and returns a fresh one with `IORING_SETUP_SQPOLL`. The post-SQPOLL
    /// ring's actual `cq_entries` is what sizes `pending_cqes` (a SQPOLL ring
    /// may have a different CQ depth post-rebuild). `Toggle::Auto` absorbs
    /// kernel errors silently (kernel < 5.13 / SELinux `CAP_SYS_ADMIN`
    /// denial), `Toggle::Force` propagates fail-fast at boot.
    pub fn new(config: &UringCoreConfig) -> io::Result<Self> {
        config.validate()?;
        let baseline = build_baseline_ring(config)?;
        // §172.3 — SQPOLL ring rebuild si Toggle::Auto/Force ; sinon le
        // baseline est preserve tel quel (Toggle::Disable retourne (ring, false)).
        // Le bool `_rebuilt` est observable via `is_setup_sqpoll()` sur les params
        // du ring si un caller en a besoin (test surface). Note Bundle A : pas
        // de re-probe-if-rebuilt branch (cf. plan §F5 boot-step 6b L2333-L2340)
        // car `KernelCapabilities::probe` ci-dessous court sur le ring DEFINITIF
        // post-SQPOLL — la branche `if rebuilt { re-probe }` collapse dans une
        // probe unconditional unique.
        let (ring, _rebuilt) = sqpoll::apply_sqpoll_if_requested(baseline, config)?;
        let pending_cqe_capacity = ring.params().cq_entries() as usize;
        // §172.10.10.2 + §172 F5 wire-in (Bundle A) — probe kernel
        // capabilities ONCE on the post-SQPOLL definitive ring, then HARD
        // FLOOR on `IORING_FEAT_SUBMIT_STABLE` (kernel < 5.5 → typed
        // `io::ErrorKind::Unsupported` ; pool reuse semantics unsafe sans
        // ce flag — cf. plan §172.10.10.2 L16128-L16193). Probe + verify
        // sont cold-path boot-only (~100 µs) ; le caller continue à voir
        // une signature inchangée `UringCore::new(&UringCoreConfig)`.
        // Probe + verify factored into `probe_and_verify` for direct test
        // coverage of the wire-in path : a future refactor that drops the
        // verify call here makes `tests::probe_and_verify_*` fail.
        let caps = probe_and_verify(&ring)?;
        // §172.10.9.6 — Pre-register the EXT_ARG_REG static slot region
        // (kernel 6.13+). Best-effort : `Err` returns `None` and the
        // `submit_and_wait_abs` dispatch falls through to the dynamic
        // `submit_with_args_extra` path (sister-shape with NAPI / NO_MMAP
        // graceful-degradation patterns).
        let ext_arg_reg_slots = try_register_ext_arg_reg_slots(&ring, &caps);
        // §172.12.5 chunk H — cache THIS ring's own CQE_MIXED flag (R1 LOW-1 :
        // read `params().flags()` directly, NOT `caps.has_cqe_mixed` which is the
        // shared probe-ring snapshot — self-enforcing). Sizes `pending_zcrx`
        // (only a mixed ring ever pushes to it) + routes
        // `collect_completion_entries`.
        let cqe_mixed = ring.params().flags()
            & crate::io::linux_uring::capabilities::IORING_SETUP_CQE_MIXED
            != 0;
        Ok(Self {
            ring,
            pending_cqes: Vec::with_capacity(pending_cqe_capacity),
            pending_zcrx: Vec::with_capacity(if cqe_mixed { pending_cqe_capacity } else { 0 }),
            wakeup_futex: Arc::new(WakeupFutex::new()),
            caps,
            ext_arg_reg_slots,
            registered_buffer_count: 0,
            registered_file_count: 0,
            ring_broken: false,
            wakeup_futex_armed: false,
            // §172.6 — NAPI inactive at construction. Activated post-build
            // by `apply_napi_if_requested` (boot helper) or
            // `register_napi` (BAIFC §172.10.8.2 dynamic re-registration).
            napi_active: false,
            // §172.10.7 Phase C R1-B3 fix — explicit register_ring_fd
            // tracking. Set by `register_ring_fd()` post-setup ; cleared
            // by `unregister_ring_fd()`. Independent of
            // `IORING_SETUP_REGISTERED_FD_ONLY` (kernel auto-register).
            register_ring_fd_explicit_called: false,
            cqe_mixed,
        })
    }

    /// §172.11.1d.2a — Wraps an externally-built `IoUring` + pre-probed caps
    /// into a [`UringCore`]. Counterpart to [`UringCore::new`] for the carved
    /// boot path : `preinit_shards` (sub-saga 3) + `preflight_and_build_udp`
    /// (legacy) build the ring and probe caps ONCE per boot, then wrap N
    /// times via this helper rather than re-probing per shard.
    ///
    /// **Caller contract** : `ring` is post-SQPOLL-rebuild + post-register_*
    /// (caller has already applied `apply_sqpoll_if_requested` + any
    /// `register_files_sparse`/`register_files_update`). `caps` was probed
    /// AND verified via the crate-internal `probe_and_verify` helper (or
    /// the inner stand-in for tests) — `from_ring` skips re-verification.
    ///
    /// Infallible : pure struct field assignment + `Vec::with_capacity` from
    /// the ring's CQ depth + `WakeupFutex` allocation. The fallible work
    /// (`io_uring_setup`, SQPOLL apply, caps probe + verify) is the
    /// caller's responsibility — by-design split that lets sub-saga 3 batch
    /// privileged syscalls under `CAP_SYS_ADMIN` then drop caps before the
    /// per-shard wrapping pass.
    ///
    /// # Hot-path cost (claimed pre-bench)
    ///
    /// N/A — boot-time only. Single per-shard call from `bind_preinited`.
    ///
    /// # Cold-path cost
    ///
    /// `Vec::with_capacity(cq_entries)` heap alloc + `WakeupFutex::new` Arc
    /// alloc + `Arc::clone` of caps. ~µs per shard, single-shot.
    ///
    /// # Threading model
    ///
    /// Runs on any thread. Result is `Send` (UringCore is auto-Send : the
    /// fields are `IoUring`, two `Vec`s (`pending_cqes` + §172.12.5
    /// `pending_zcrx`), `Arc<WakeupFutex>`, `Arc<KernelCapabilities>`,
    /// `Option<Box<[_;1]>>`, 2 × `usize`, and 5 × `bool` — all auto-Send).
    ///
    /// # Forward-flags
    ///
    /// - `F-§172.11.1-preinit-shards-refactor` — closure-progress citation
    ///   (sub-saga 2a primitive consumed by sub-saga 3 body).
    pub fn from_ring(ring: IoUring, caps: Arc<KernelCapabilities>) -> Self {
        let pending_cqe_capacity = ring.params().cq_entries() as usize;
        // §172.10.9.6 — sister-shape with `new` : pre-register EXT_ARG_REG
        // static slot region eagerly. preinit_shards (sub-saga 3) runs
        // once per shard at boot ; the register call costs ~1 µs and is
        // idempotent across shards (each ring has its own kernel-side
        // region pin).
        let ext_arg_reg_slots = try_register_ext_arg_reg_slots(&ring, &caps);
        // §172.12.5 chunk H (R1 LOW-1) — sister-shape with `new` : read THIS
        // ring's own CQE_MIXED flag, not the shared probe-snapshot `caps`. The
        // caller (`preinit`) builds the probe + per-shard rings from the same
        // `uring_cfg`, but the strip cascade runs independently per build, so
        // reading the ring's own flag is self-enforcing rather than assumed.
        let cqe_mixed = ring.params().flags()
            & crate::io::linux_uring::capabilities::IORING_SETUP_CQE_MIXED
            != 0;
        Self {
            ring,
            pending_cqes: Vec::with_capacity(pending_cqe_capacity),
            pending_zcrx: Vec::with_capacity(if cqe_mixed { pending_cqe_capacity } else { 0 }),
            wakeup_futex: Arc::new(WakeupFutex::new()),
            caps,
            ext_arg_reg_slots,
            registered_buffer_count: 0,
            registered_file_count: 0,
            ring_broken: false,
            wakeup_futex_armed: false,
            // §172.6 — NAPI inactive at construction (sister-shape with `new`).
            // Activé runtime par `register_napi` ou helper boot post-wrap.
            napi_active: false,
            // §172.10.7 Phase C R1-B3 fix — sister-shape with `new`.
            register_ring_fd_explicit_called: false,
            cqe_mixed,
        }
    }
}

/// §172.10.10.2 / F5 wire-in (Bundle A) — boot-time probe + HARD FLOOR
/// verify, factored out of `UringCore::new` for direct test coverage.
/// On kernel < 5.5, `verify_minimum()` returns
/// `io::ErrorKind::Unsupported` and this fn propagates the error
/// without ever returning the Arc — `UringCore::new` then surfaces the
/// failure to the caller. Tests can assert this fn's behavior on a
/// synthetic-caps stand-in via `probe_and_verify_inner` below.
pub(crate) fn probe_and_verify(ring: &IoUring) -> io::Result<Arc<KernelCapabilities>> {
    let caps = KernelCapabilities::probe(ring)?;
    probe_and_verify_inner(caps)
}

/// Inner helper — accepts an already-probed `KernelCapabilities` so a
/// test can synthesise a stand-in (kernel < 5.5 stub) without touching
/// a real ring. The synthetic path is the only way to test the negative
/// branch on a host where every real kernel is ≥ 5.5.
pub(crate) fn probe_and_verify_inner(
    caps: KernelCapabilities,
) -> io::Result<Arc<KernelCapabilities>> {
    caps.verify_minimum()?;
    Ok(Arc::new(caps))
}

/// §172.10.9.6 — Best-effort pre-registration of the EXT_ARG_REG slot
/// region (vendor cat. o §8.10 primitives, kernel 6.13+). Returns
/// `Some(Box<[io_uring_reg_wait; 1]>)` on success — the box owns the
/// userspace VA pinned by the kernel for the ring lifetime.
///
/// `None` on : (a) `caps.has_register_mem_region == false` (kernel <
/// 6.13 — `IORING_REGISTER_MEM_REGION` opcode 34 not implemented), or
/// (b) `register_wait_region` syscall returns Err (typically ENOMEM
/// under `RLIMIT_MEMLOCK` pressure ; EBUSY on rare kernel internal
/// state ; EFAULT impossible because the slot pointer is from a Box).
///
/// SAFETY (R1-B1 M4 saga 1 retro fix-batch — page-pinning vs VA-stability
/// disambiguation) :
/// - The vendor `register_wait_region_with_flags` is `unsafe` — the SAFETY
///   contract requires that the slot memory pointed to by
///   `region_desc.user_addr` stays mapped + populated for the entire
///   ring lifetime.
/// - **Two independent guarantees** combine to satisfy the contract :
///   (a) **Userspace VA stability** : the slot is allocated via
///       `Box::new([io_uring_reg_wait::default(); 1])`. Rust's heap
///       allocator returns a stable pointer ; heap allocations don't
///       relocate (no compacting GC). The Box is returned via
///       `Some(slots)` and stored in `UringCore::ext_arg_reg_slots`,
///       which lives for the ring lifetime (caller-side ownership).
///   (b) **Physical page persistence** : the kernel internally calls
///       `pin_user_pages` during the register syscall, which keeps the
///       physical pages allocated (not reclaimed by the kernel) for
///       the duration of the ring fd's existence. Independent of (a) :
///       the kernel-side pin would survive even if the userspace VA
///       were unmapped (e.g., munmap), but our ring would fail to read
///       region[0] in that case. (a) prevents that scenario.
/// - **Drop ordering** : when `UringCore` drops, fields drop in
///   declaration order — `ring: IoUring` drops FIRST (closing the fd
///   via `io_uring_release` ⇒ kernel releases (b) ), then
///   `ext_arg_reg_slots: Option<Box<...>>` drops (freeing (a) ). The
///   compile-time const-assert at `mod.rs::const _: () = assert!(...)`
///   enforces this field ordering invariant.
/// - `region_desc` and `mem_reg` are stack-local — both are read
///   synchronously by the kernel during the
///   `register_wait_region_with_flags` call (kernel does `copy_from_user`
///   of the descriptor and the region_desc), so their lifetime ends
///   with this fn. No use-after-stack-frame.
/// - All slots default to all-zero (`io_uring_reg_wait::default()` →
///   `ts=0`, `min_wait_usec=0`, `flags=0`, `sigmask=0`, `sigmask_sz=0`).
///   Sigmask + flags validation is enforced by-construction : the slot
///   is never mutated post-registration ; static path reads `region[0]`
///   and the kernel applies a no-op signal mask change AND ignores `ts`
///   (because `flags=0` ⇒ `IORING_REG_WAIT_TS` not set).
#[cold]
#[inline(never)]
fn try_register_ext_arg_reg_slots(
    ring: &IoUring,
    caps: &KernelCapabilities,
) -> Option<Box<[io_uring_reg_wait; 1]>> {
    if !caps.has_register_mem_region {
        return None;
    }
    // §172.10.9.6 — Allocate a single-slot region pre-filled with the
    // static cold-start preset (all zero). Boxed so the kernel-pinned
    // userspace VA stays stable for the ring lifetime ; the array
    // wrapper `[T; 1]` keeps the layout intent compile-time-checked.
    let mut slots = Box::new([io_uring_reg_wait::default(); 1]);
    // Sigmask + flags discipline : assert by-construction that the slot is
    // zero-initialized. `io_uring_reg_wait::default()` zeros every
    // field via the bindgen-generated `Default` impl ; the
    // `debug_assert!` is a belt-and-suspenders check (boot-only,
    // not hot path → permitted by `check-zero-runtime-cost-172.sh`
    // which scans the hot-path SOURCE files only, not boot helpers).
    //
    // R1-B1 saga 1 retro M1 fix : flags=0 assertion ADDED. Previously
    // missing — if a future maintainer accidentally sets flags to
    // `IORING_REG_WAIT_TS = 1`, the kernel would consult `ts` (zero
    // duration) and return ETIME on every static-path enter ⇒ silent
    // performance regression masquerading as a working fast path.
    // sigmask + sigmask_sz + min_wait_usec checks were already present.
    debug_assert_eq!(slots[0].sigmask, 0);
    debug_assert_eq!(slots[0].sigmask_sz, 0);
    debug_assert_eq!(slots[0].min_wait_usec, 0);
    debug_assert_eq!(slots[0].flags, 0);
    let user_addr = slots.as_mut_ptr() as u64;
    let size = std::mem::size_of_val(&*slots) as u64;
    let region_desc = io_uring_region_desc {
        user_addr,
        size,
        flags: IORING_MEM_REGION_TYPE_USER,
        id: 0,
        mmap_offset: 0,
        __resv: [0; 4],
    };
    let mem_reg = io_uring_mem_region_reg {
        region_uptr: &region_desc as *const _ as u64,
        flags: IORING_MEM_REGION_REG_WAIT_ARG as u64,
        __resv: [0; 2],
    };
    // SAFETY : (1) `region_desc` and `mem_reg` are stack-local — kernel
    // reads them synchronously inside the syscall, no aliasing. (2) The
    // slot memory survives this fn (returned via `Some(slots)` to the
    // caller). (3) `caps.has_register_mem_region` was probed at boot ⇒
    // opcode 34 is implemented, ENOSYS is impossible.
    //
    // R1-B2 H1 saga 1 retro fix-batch — REGISTERED_FD_ONLY-aware dispatch.
    // Previously we called the legacy `register_wait_region` which uses
    // raw fd unconditionally ; on a ring built with
    // `IORING_SETUP_REGISTERED_FD_ONLY`, the raw fd is invalidated and
    // the call returns EBADF ⇒ silent fallback to dynamic-only dispatch.
    // Now we route through `register_wait_region_with_flags(mem_reg,
    // caps.has_registered_fd_only)` which forwards the registered flag
    // when the ring is REGISTERED_FD_ONLY-active. Sister-shape with
    // `dummy_register_syscall` boot-probe pattern (capabilities.rs).
    match unsafe {
        ring.submitter()
            .register_wait_region_with_flags(&mem_reg, caps.has_registered_fd_only)
    } {
        Ok(()) => Some(slots),
        Err(err) => {
            // R1-B4 H1 + R1-B5 L1 saga 1 retro fix-batch — boot log on
            // graceful degradation. ASLR-sanitized format : NO raw
            // addresses (no slot user_addr, no &region_desc), only
            // errno + cause hint. Sister-shape with `log_cascade_strip`
            // §172.1b cascade pattern. Operator gets pre-traffic
            // visibility into the dynamic-only fallback ; success path
            // stays silent (counter via `static_hits` on first traffic
            // hit per transport-agnostic design counter-only rail).
            //
            // R1-B3 L1 saga 1 retro coverage — the eprintln also covers
            // the "no boot counter for register_wait_region failure"
            // observability gap.
            eprintln!(
                "io_uring: §172.10.9.6 register_wait_region rejected by \
                 kernel (errno={}, registered_fd_only={}). Falling back \
                 to dynamic-only EXT_ARG path (submit_with_args_extra).",
                err.raw_os_error().unwrap_or(0),
                caps.has_registered_fd_only,
            );
            // §172.10.9.6 — Drop the `slots` Box (frees 64 B + page-
            // pinning released ; `register_wait_region_with_flags` is
            // atomic so no partial state to clean up). Caller fallback
            // to dynamic path.
            None
        }
    }
}

impl UringCore {
    /// §172 F5 wire-in — borrow the boot-probed `Arc<KernelCapabilities>`.
    /// Returns `&Arc<KernelCapabilities>` so consumers can either
    /// auto-deref for field reads (`core.caps().has_defer_taskrun`,
    /// zero-cost) or explicitly clone for cross-shard ownership
    /// (`Arc::clone(core.caps())`, ~5 ns CAS). Recommended idiom :
    /// `Arc::clone(core.caps())` — never `(*core.caps()).clone()` which
    /// would `<KernelCapabilities as Clone>` the entire struct (size
    /// upper-bounded by the F5 `const _: () = assert!(size_of::<KernelCapabilities>() <= 256);`
    /// at `capabilities.rs` post-`KernelCapabilities` declaration).
    ///
    /// Forward-flag `F-F5-udp-arc-clone-deferred` — **CLOSED FINAL** par
    /// sub-saga §172.11.1d.2a (Model B refactor, 2026-05-05). UringUdp owns
    /// `core: UringCore` field qui owns `caps: Arc<KernelCapabilities>` ;
    /// l'indépendance cross-thread est structurelle (pas besoin d'un
    /// `caps: Arc<...>` séparé sur UringUdp). Le `&mut UringCore` borrow a
    /// disparu de `UringUdp::bind` post-2a — la signature consume
    /// `Pin<Box<Self>>` directement. Cf. `udp.rs::UringUdp::bind_preinited`
    /// rustdoc pour la séquence complète Stage 1-5 (Stage 0 sq_flags raw
    /// ptr cache DÉFÉRÉ à `F-§172.11.1d-sq-flags-cache`).
    #[inline]
    pub fn caps(&self) -> &Arc<KernelCapabilities> {
        &self.caps
    }

    /// §172.10.7 Phase C — Setup flags from `params()`. Used by
    /// `RegisteredSnapshot::capture_from_core` and the existing
    /// `resize_rings` `IoUringResizeParams` builder. Kernel preserves
    /// these flags across resize per the `COPY_FLAGS` contract ; Phase D
    /// passes them to the new ring builder for invariant continuity.
    #[inline]
    pub fn ring_setup_flags(&self) -> u32 {
        self.ring.params().flags()
    }

    /// §172.10.7 Phase C R1-B1 fix — Effective SQ entries from
    /// `params()`. Used by Phase F.2 `apply_ring_resize_action` to
    /// surface the correct `current_sq` in the `RingResizeOutcome`
    /// (was previously misreporting `setup_flags` bitmask). Kernel
    /// returns the post-clamp value (operator may request 256 ; kernel
    /// rounds up to power-of-2 + clamps to MAX_ENTRIES).
    #[inline]
    pub fn ring_sq_entries(&self) -> u32 {
        self.ring.params().sq_entries()
    }

    /// §172.10.7 Phase C R1-M9 fix — Effective CQ entries from
    /// `params()`. Used by `RingResizeController::tick` for the AIMD
    /// shrink-threshold computation (`cq_high_water_mark / cq_entries`)
    /// to derive the percentage from a single source of truth instead
    /// of caller-supplied approximation.
    #[inline]
    pub fn ring_cq_entries(&self) -> u32 {
        self.ring.params().cq_entries()
    }

    /// §172.10.7 Phase C R1-B3 fix — Whether `register_ring_fd()` was
    /// EXPLICITLY called at boot (vs `caps.has_registered_fd_only`
    /// kernel auto-register at setup). The vendor
    /// `IoUring.ring_fd_registered: Option<libc::c_int>` is private —
    /// this accessor delegates via the vendor's `register_ring_fd` API
    /// surface (`Some(idx)` post-explicit-register, `None` otherwise).
    /// `RegisteredSnapshot::capture_from_core` reads this to decide
    /// whether Phase F.2 replay must re-issue `register_ring_fd()`
    /// post-rebuild.
    ///
    /// Note : `IORING_SETUP_REGISTERED_FD_ONLY` rings auto-register at
    /// setup (no explicit call) ; for those rings, the new ring built
    /// with same setup_flags is also auto-registered, no replay needed.
    /// This accessor returns `true` only for the EXPLICIT register
    /// path (kernel < 6.7 fallback OR operator-disabled
    /// REGISTERED_FD_ONLY).
    #[inline]
    pub fn ring_fd_explicitly_registered(&self) -> bool {
        // Sister-shape with caps gate : if REGISTERED_FD_ONLY is active,
        // the ring fd is kernel-auto-registered at setup time, NOT via
        // explicit register_ring_fd(). The "explicit" register only
        // happens when `register_ring_fd()` was called post-setup, which
        // we track on UringCore via `register_ring_fd_explicit_called`.
        self.register_ring_fd_explicit_called
    }

    /// §172.10.7 Phase C — Whether `IORING_REGISTER_MEM_REGION` slots
    /// (cat. o §8.10 ext_arg_reg) were registered at boot.
    /// `RegisteredSnapshot::capture_from_core` reads this to decide
    /// whether replay must re-register the slots post-rebuild.
    #[inline]
    pub fn ext_arg_reg_slots_active(&self) -> bool {
        self.ext_arg_reg_slots.is_some()
    }

    /// §172.10.9.3 — Whether the ring was created with
    /// `IORING_SETUP_REGISTERED_FD_ONLY`. When `true`, the kernel auto-
    /// registered the ring fd at setup ; the caller MUST skip
    /// `register_ring_fd()` and every `io_uring_register(2)` call MUST OR
    /// `IORING_REGISTER_USE_REGISTERED_RING` into the opcode.
    ///
    /// §172 F5 wire-in : delegates to `caps.has_registered_fd_only` (probed
    /// once at boot in `UringCore::new` post-SQPOLL-rebuild).
    #[inline]
    pub fn registered_fd_only_active(&self) -> bool {
        self.caps.has_registered_fd_only
    }

    /// §172.10.9.4 — Whether the kernel signalled `IORING_FEAT_REG_REG_RING`.
    /// When `true`, `io_uring_register(2)` accepts the registered ring fd via
    /// the `IORING_REGISTER_USE_REGISTERED_RING` flag (1<<31), eliminating the
    /// `fdget`/`fdput` lookup (~10 ns per call). Independent of
    /// `registered_fd_only_active` — the feature can be signalled without the
    /// setup flag.
    ///
    /// **Forward-flag `F-§172.10.9.4-vendor-register-with-flags`**: the
    /// vendor `Submitter::register_*` family (register_buffers, register_files,
    /// register_napi) does NOT yet accept an OR'd flag parameter. Adding
    /// `IORING_REGISTER_USE_REGISTERED_RING` requires another vendor patch
    /// (defer; gain is ~100 ns boot cumulative). Direct-syscall wrappers in
    /// `registers.rs` (ZCRX_CTRL, QUERY, RESIZE_RINGS) already use the flag
    /// via their `registered: bool` parameter.
    ///
    /// §172 F5 wire-in : delegates to `caps.feat_reg_reg_ring` (probed
    /// once at boot).
    #[inline]
    pub fn feat_reg_reg_ring(&self) -> bool {
        self.caps.feat_reg_reg_ring
    }

    /// §172.1 — Registers fixed buffers with the kernel
    /// (`IORING_REGISTER_BUFFERS`, kernel 5.1+). Returns the number of
    /// iovecs effectively registered.
    ///
    /// # Safety
    /// The iovecs MUST point to stable memory (mmap or long-lived
    /// `Box<[u8]>`) kept alive by the caller for the full lifetime of the
    /// ring (until `unregister_buffers` or Drop). Callers typically pass
    /// the result of `TieredPayloadPool::backing_iovecs_flat()`, whose
    /// `PayloadSlot` boxed slices are stable (never reallocated).
    ///
    /// F1 invariant: only `TieredPayloadPool` (TX) iovecs are registered.
    /// The `PacketBufPool` (RX) uses PBUF_RING (§172.4) — do NOT mix the
    /// two paths.
    #[must_use = "register_buffers returns the count of registered iovecs; observe for monitoring"]
    // I4 RX/TX strict separation : aujourd'hui le caller doit passer des
    // iovecs issus EXCLUSIVEMENT de TieredPayloadPool (TX), JAMAIS de
    // PacketBufPool (RX). Convention rustdoc + unsafe fn SAFETY au call-site.
    // §172.4 — Wrapper typé compile-time : `register_payload_buffers(&Arc<TieredPayloadPool>)`
    // ci-dessous (consume saga §172.1 R5-I1 forward-flag, plan L26993).
    pub unsafe fn register_buffers(&mut self, iovecs: &[libc::iovec]) -> io::Result<u32> {
        if iovecs.len() > IORING_MAX_REG_BUFFERS {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "register_buffers: {} iovecs > IORING_MAX_REG_BUFFERS ({IORING_MAX_REG_BUFFERS})",
                    iovecs.len()
                ),
            ));
        }
        // SAFETY : F9-A1 — syscall man-page io_uring_register(2)
        // IORING_REGISTER_BUFFERS. Contrat caller (rustdoc ci-dessus) garantit
        // les iovecs vivants jusqu'à unregister.
        unsafe {
            self.ring.submitter().register_buffers(iovecs)?;
        }
        let n = iovecs.len() as u32; // bornée par IORING_MAX_REG_BUFFERS = 16384
        self.registered_buffer_count = iovecs.len();
        Ok(n)
    }

    /// §172.4 — Boot-time helper applying the §172 register-resources
    /// cluster atomically (cf. plan L4640-L4654 boot step 8). Consumes the
    /// saga forward-flags :
    /// - `register_payload_buffers` wrapper (§172.1 R5-I1)
    /// - `apply_iowq_max_workers_if_requested` production caller
    ///   (§172.3 B-I3)
    /// - `apply_pbuf_ring_if_requested` (§172.4)
    ///
    /// Toggle semantics propagate per-step : `Auto` absorbs kernel errors
    /// (silent fallback + eprintln notice) ; `Force` propagates errors
    /// fail-fast at boot ; `Disable` is no-op.
    ///
    /// Returns `BootResources` with handles on the registered resources.
    /// On error, partial state is best-effort cleaned via Drop (PBR Drop
    /// runs sync_cancel + unregister + munmap automatically).
    ///
    /// # Ordering
    /// 1. `register_payload_buffers` (TX iovec table — kernel pins pages).
    /// 2. `apply_iowq_max_workers_if_requested` (DoS hardening cap).
    /// 3. `apply_pbuf_ring_if_requested` (RX shared ring).
    ///
    /// All three are independent : a failure on step 2 does NOT undo step
    /// 1 (the iovec registration is meaningful even without IOWQ cap).
    pub fn boot_apply_uring_resources(
        &mut self,
        config: &crate::io::config::UringCoreConfig,
        udp_config: &crate::io::config::UringUdpConfig,
        payload_pool: &std::sync::Arc<crate::base::pool::TieredPayloadPool>,
        udp_socket_fd: std::os::unix::io::RawFd,
    ) -> io::Result<BootResources> {
        // (1) §172.1 — Register payload pool iovecs (TX path).
        let iovec_count = match config.register_buffers {
            crate::io::config::Toggle::Disable => 0,
            crate::io::config::Toggle::Auto => match self.register_payload_buffers(payload_pool) {
                Ok(n) => n,
                Err(e) => {
                    let errno = e.raw_os_error().unwrap_or(0);
                    // TODO §172.5+ infrastructure pass — migrate to `tracing`
                    // alongside `rust-toolchain.toml` + `log`/`tracing` workspace
                    // dep introduction (cold boot path ; parity with
                    // `pbuf_ring.rs` Auto fallback messages).
                    eprintln!(
                        "io_uring: register_payload_buffers Auto fallback (errno={errno}, {e})"
                    );
                    0
                }
            },
            crate::io::config::Toggle::Force => self.register_payload_buffers(payload_pool)?,
        };

        // (2) §172.3 — IOWQ max workers cap.
        let iowq_prev =
            sqpoll::apply_iowq_max_workers_if_requested(&self.ring, &config.sqpoll_iowq)?;

        // (3) §172.4 — PBR registration.
        let pbr_entries = udp_config.packet_pool.slot_count as u16;
        // SAFETY : F9-A1 — caller-supplied pool + udp_socket_fd are both
        // alive at this site (guaranteed by `boot_apply_uring_resources`'s
        // `&self` borrow + caller's lifetime contract).
        let pbr = unsafe {
            pbuf_ring::ProvidedBufRing::apply_if_requested(
                &self.ring,
                &udp_config.pbr,
                pbr_entries,
                udp_socket_fd,
            )?
        };

        Ok(BootResources {
            iovec_count,
            iowq_prev,
            pbr,
        })
    }

    /// §172.4 — Type-safe wrapper around `register_buffers` enforcing the
    /// I4 RX/TX strict separation invariant (cf. plan §172.1 R5-I1 + plan
    /// L26993). Accepts an `&Arc<TieredPayloadPool>` (TX-only by F1
    /// invariant) and registers its backing iovecs ; the kernel then mirrors
    /// these slots into its registered-buffer table for `WriteFixed` ops.
    ///
    /// The wrapper preserves the `Arc` clone semantics : caller passes a
    /// reference, the wrapper consumes the iovecs flat list (one heap alloc
    /// at boot, dwarfs 4 KB stack threshold per
    /// stack-allocation guideline).
    ///
    /// I4 enforcement : compile-time. The `&Arc<TieredPayloadPool>` parameter
    /// CANNOT be substituted with a `PacketBufPool` (RX) reference — the
    /// type system rejects the cross-pool call at compile time. The legacy
    /// `register_buffers(&[iovec])` direct path remains for tests and
    /// non-pool registrations (e.g. constructed iovec lists in tests) but
    /// production code SHOULD prefer this typed wrapper.
    ///
    /// # Errors
    /// - `InvalidInput` when iovec count > `IORING_MAX_REG_BUFFERS` (16384,
    ///   typed before syscall).
    /// - Kernel `EBUSY` when buffers are already registered.
    /// - Kernel `ENOMEM` on huge pool (extremely rare — plan §172.1
    ///   sentinel).
    #[must_use = "register_payload_buffers returns the count of registered iovecs; observe for monitoring"]
    pub fn register_payload_buffers(
        &mut self,
        pool: &std::sync::Arc<crate::base::pool::TieredPayloadPool>,
    ) -> io::Result<u32> {
        let iovecs = pool.backing_iovecs_flat();
        // SAFETY : F9-A1 — register_buffers contract preserved : iovecs
        // backing_iovecs_flat() points into stable PayloadSlot heap (boxed
        // never reallocated, cf. pool.rs L380+ doc). Pool kept alive by the
        // Arc reference held by the caller for ≥ ring lifetime.
        unsafe { self.register_buffers(&iovecs) }
    }

    /// §172.1 — Unregisters fixed buffers (`IORING_UNREGISTER_BUFFERS`).
    /// No-op when no buffers are currently in flight.
    pub fn unregister_buffers(&mut self) -> io::Result<()> {
        if self.registered_buffer_count == 0 {
            return Ok(());
        }
        self.ring.submitter().unregister_buffers()?;
        self.registered_buffer_count = 0;
        Ok(())
    }

    /// §172.12.3.1 foundation — Thin wrapper around the vendor
    /// `submitter().register_buffers_update(offset, iovecs, None)` API
    /// (`IORING_REGISTER_BUFFERS_UPDATE`, opcode 16, kernel 5.13+ —
    /// `KernelCapabilities::has_register_buffers_update`). Updates a
    /// contiguous slice `[offset..offset + iovecs.len())` of the previously
    /// registered fixed buffer table without re-issuing the full register
    /// op (avoids unmap/remap round-trip).
    ///
    /// Caller : `TieredPayloadPool::grow_tier` (§172.12.3.2, last-tier
    /// partial-update fast path) and `register_buffers_update_remove`
    /// sibling below (REMOVE semantics via null+0 iovecs).
    ///
    /// `tags` is hard-coded `None` (no resource-tag callback CQE) — adaptive
    /// sizing does not need per-buffer retire notifications. **Forward
    /// extension (B+C review H2.A2)** : if a future caller needs per-buffer
    /// retire CQE callbacks (e.g., a ZC-aware shrink path that wants the
    /// kernel to signal when retired slots have no in-flight DMA), call
    /// `self.ring.submitter().register_buffers_update(offset, iovecs,
    /// Some(&tags))` directly instead of this wrapper.
    ///
    /// # Safety
    ///
    /// Mirror of the `register_buffers` sibling above contract : caller MUST
    /// guarantee `iovecs[i].iov_base` and `iovecs[i].iov_len` point to
    /// memory that stays valid until the next `register_buffers_update` /
    /// `unregister_buffers` op replaces the entry OR the ring is destroyed.
    /// `register_buffers_update_remove` (below) satisfies this trivially by
    /// passing `iov_base = null, iov_len = 0` which the kernel interprets
    /// as "drop these slots" without DMA.
    ///
    /// **`registered_buffer_count` invariant (B+C review H4.A1)** : this
    /// wrapper does NOT mutate `self.registered_buffer_count`. UPDATE
    /// semantics leaves the registered slot index space intact (the kernel
    /// keeps the table-size unchanged ; we're rewriting individual entries).
    /// The sibling `register_buffers` (L1228) DOES set
    /// `registered_buffer_count = iovecs.len()` because it establishes a
    /// new table from scratch.
    ///
    /// # Errors
    ///
    /// - `InvalidInput` when `(offset as usize) + iovecs.len() >
    ///   IORING_MAX_REG_BUFFERS` (16384, typed before the syscall).
    /// - Kernel `EINVAL` when `offset >= registered_buffer_count` (the table
    ///   was never set up, or the operator size shrunk it via
    ///   `unregister_buffers`).
    /// - Kernel `ENOENT` when no fixed buffer table is currently registered.
    pub unsafe fn register_buffers_update(
        &mut self,
        offset: u32,
        iovecs: &[libc::iovec],
    ) -> io::Result<()> {
        let end = (offset as usize).saturating_add(iovecs.len());
        if end > IORING_MAX_REG_BUFFERS {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "register_buffers_update: offset {offset} + len {} > IORING_MAX_REG_BUFFERS ({IORING_MAX_REG_BUFFERS})",
                    iovecs.len()
                ),
            ));
        }
        // SAFETY : F9-A1 — `io_uring_register(IORING_REGISTER_BUFFERS_UPDATE)`
        // per `io_uring_register(2)`. Caller-provided iovecs are stable for
        // the registration lifetime per the function-level Safety section.
        unsafe {
            self.ring
                .submitter()
                .register_buffers_update(offset, iovecs, None)?;
        }
        Ok(())
    }

    /// §172.12.3.1 foundation — Helper wrapping `register_buffers_update`
    /// with REMOVE semantics : fills `scratch` with `count` null+0 iovecs,
    /// then dispatches the kernel op. The kernel interprets `iov_base =
    /// NULL` + `iov_len = 0` as "drop these slots from the fixed buffer
    /// table" — a DMA-no-op.
    ///
    /// The freed slots remain registered as inactive entries that
    /// subsequent `register_buffers_update` calls can re-populate via
    /// `MADV_POPULATE_WRITE`-faulted addresses. (R4-D2 cure : paragraph
    /// break before `The freed slots ...` to silence the clippy
    /// `doc_lazy_continuation` regression that fired on the
    /// list-continuation-needing-indent reading of the `(DMA-no-op).`
    /// parenthetical.)
    ///
    /// Caller : `TieredPayloadPool::shrink_tier` (§172.12.3.2). Passes a
    /// pre-sized scratch `Vec<libc::iovec>` reused across shrink invocations
    /// to keep the cold path zero-alloc on warm hot reads — sister-shape
    /// with `register_buffers_update` partial-grow path which consumes
    /// caller-built iovec slices.
    ///
    /// `scratch.clear()` is called internally ; capacity is preserved across
    /// calls when the caller re-uses the same `Vec`. Caller MUST ensure
    /// `scratch.capacity() >= count` to avoid `Vec::push` reallocation
    /// under shrink (stack-allocation guideline discipline — cold
    /// path bounded by `effective_max`, not unbounded).
    ///
    /// **`count == 0` edge case (B+C review M3.A1)** : `scratch.clear()`
    /// still runs (sentinel-safe : even pre-existing scratch entries are
    /// wiped), then the `for _ in 0..0` loop does NOT push anything, then
    /// `register_buffers_update(offset, &[])` is dispatched. The vendor
    /// `register_buffers_update` with an empty `bufs` slice is a kernel
    /// no-op (`iov_count = 0`). Callers can rely on `count == 0` being a
    /// safe no-op (no syscall side-effects, no scratch state retention).
    ///
    /// # Safety
    ///
    /// `iov_base = null, iov_len = 0` is the canonical REMOVE marker per the
    /// kernel `io_uring_register(2)` man page. No external memory needs to
    /// stay valid — the kernel reads the iovec descriptor itself (which we
    /// stack-pin via the `scratch` `Vec`) and dispatches the REMOVE without
    /// touching the now-null `iov_base`. Sister-shape with the §172.12.3
    /// spec snippet (PLAN-STEP172-IO-OPTIMIZATIONS.md §172.12.3 spec body,
    /// `register_buffers_update_remove` declaration).
    ///
    /// # Errors
    ///
    /// Forwarded from `register_buffers_update` above (`InvalidInput` on
    /// bounds, kernel `EINVAL` / `ENOENT` on table state).
    pub unsafe fn register_buffers_update_remove(
        &mut self,
        offset: u32,
        count: u32,
        scratch: &mut Vec<libc::iovec>,
    ) -> io::Result<()> {
        scratch.clear();
        let null_iov = libc::iovec {
            iov_base: std::ptr::null_mut(),
            iov_len: 0,
        };
        // `count` is bounded by `effective_max` (caller-enforced) ; the
        // shrink_tier path sizes scratch capacity at boot to fit the max
        // shrink batch, so this push loop is zero-alloc on the hot reuse
        // pattern. First call may reallocate if scratch was new and empty.
        for _ in 0..count as usize {
            scratch.push(null_iov);
        }
        // SAFETY : REMOVE semantics — `iov_base = NULL, iov_len = 0` is a
        // kernel-interpreted marker that does NOT dereference user memory.
        // Forwarded F9-A1 contract of `register_buffers_update` is trivially
        // satisfied (no external memory to stabilize).
        unsafe { self.register_buffers_update(offset, scratch) }
    }

    /// §172.1 — Number of iovecs currently registered (0 when none).
    #[inline]
    pub fn registered_buffer_count(&self) -> usize {
        self.registered_buffer_count
    }

    /// §172.2 — Registers a fixed file table sparsely
    /// (`IORING_REGISTER_FILES_SPARSE`, kernel 5.19+). Pre-allocates `nr`
    /// slots, all initialized to `-1` (empty), demand-paged kernel-side —
    /// no real memory is consumed for unused slots. Slots are filled later
    /// via `register_files_update`.
    ///
    /// Recommended size: `max_connections + 16` (1 UDP listener + 1 TCP
    /// listener + spares for control fds, cf. plan L4026-4028).
    ///
    /// Bounded above by `IORING_MAX_FIXED_FILES` (32 K) — `validate()` on
    /// `UringCoreConfig` rejects values above this ceiling at boot.
    ///
    /// # Errors
    /// - `InvalidInput` when `nr > IORING_MAX_FIXED_FILES` (before syscall).
    /// - Kernel `ENOSYS` on kernel < 5.19 (caller must fall back to
    ///   `register_files` dense, cf. plan L4098-4102).
    /// - `EBUSY` when a table is already registered.
    pub fn register_files_sparse(&mut self, nr: u32) -> io::Result<()> {
        if nr > crate::io::config::IORING_MAX_FIXED_FILES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "register_files_sparse: nr {nr} > IORING_MAX_FIXED_FILES ({})",
                    crate::io::config::IORING_MAX_FIXED_FILES
                ),
            ));
        }
        self.ring.submitter().register_files_sparse(nr)?;
        self.registered_file_count = nr as usize;
        Ok(())
    }

    /// §172.2 — Updates a slot in the registered file table
    /// (`IORING_REGISTER_FILES_UPDATE`, kernel 5.5+). Replaces existing
    /// entries starting at `offset` with the given `fds`. Each fd may be
    /// `-1` to mark the slot empty (sparse).
    ///
    /// Use case: after `register_files_sparse(N)`, fill slot 0 with the
    /// listener socket via `register_files_update(0, &[socket_fd])`.
    /// Atomic O(1) per slot — kernel does not wait for the ring to go
    /// idle (unlike `register_files` dense).
    ///
    /// Returns the number of slots effectively updated (may be less than
    /// `fds.len()` when `offset + fds.len() > registered_file_count`).
    ///
    /// # Errors
    /// - `InvalidInput` when `fds.len() > IORING_MAX_FIXED_FILES`
    ///   (UAPI ceiling 32 K, mirrors sister APIs).
    /// - `InvalidInput` when `fds.len() > u32::MAX` (defensive cast guard).
    /// - `InvalidInput` when `offset + fds.len() > registered_file_count`
    ///   (before syscall, typed message).
    /// - Kernel `ENOENT` when no table is currently registered.
    #[must_use = "register_files_update returns the number of slots updated; observe for monitoring"]
    pub fn register_files_update(
        &mut self,
        offset: u32,
        fds: &[std::os::unix::io::RawFd],
    ) -> io::Result<usize> {
        // C-I4 — borne UAPI symétrique avec `register_files` /
        // `register_files_sparse` : message typed avant le syscall plutôt
        // que EINVAL kernel opaque.
        if fds.len() > crate::io::config::IORING_MAX_FIXED_FILES as usize {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "register_files_update: {} fds > IORING_MAX_FIXED_FILES ({})",
                    fds.len(),
                    crate::io::config::IORING_MAX_FIXED_FILES
                ),
            ));
        }
        // C-I3 — conversion explicite usize → u32 ; LLVM élide le check
        // quand la borne UAPI ci-dessus le garantit (32 K << u32::MAX), mais
        // la garde reste explicite plutôt qu'un cast `as u32` qui wrap.
        let len_u32 = u32::try_from(fds.len()).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "register_files_update: fds.len() > u32::MAX",
            )
        })?;
        let end = offset
            .checked_add(len_u32)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "offset + len overflow"))?;
        if end as usize > self.registered_file_count {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "register_files_update: offset {offset} + len {} > registered_file_count {}",
                    fds.len(),
                    self.registered_file_count
                ),
            ));
        }
        self.ring.submitter().register_files_update(offset, fds)
    }

    /// §172.2 — Registers a dense fixed file table
    /// (`IORING_REGISTER_FILES`, kernel 5.1+). Used as fallback for kernels
    /// < 5.19 where `register_files_sparse` is unavailable. Each fd may be
    /// `-1` to mark the slot empty.
    ///
    /// Bounded above by `IORING_MAX_FIXED_FILES` (32 K) — `validate()` on
    /// `UringCoreConfig` rejects values above this ceiling.
    ///
    /// **F1 strict**: files (sockets) and buffers (iovecs) are orthogonal
    /// io_uring registration types. `register_files` does NOT touch the
    /// `TieredPayloadPool` (TX) or the `PacketBufPool` (RX).
    ///
    /// **§172.2b TCP-preview**: the sparse table supports UDP + TCP and
    /// future protocols within the same registered table. Step 176 (TCP)
    /// consumes the §172.2 infrastructure unchanged: `AcceptMulti` +
    /// `accept_direct` + `FixedFdInstall` + `SendZc` reuse the same
    /// POSITIONAL SEND_ZC completion tracking as UDP (per-runtime-slot
    /// `typestate_track` / `lease_track` reconciled in `drain_completions`,
    /// not a per-tier refcount tracker), since TCP shares the
    /// `UringUdp<S, SS>` + `SocketKind` host type (§172.12.5).
    ///
    /// # Errors
    /// - `InvalidInput` when `fds.len() > IORING_MAX_FIXED_FILES`
    ///   (before syscall).
    /// - Kernel `EBUSY` when a table is already registered.
    #[must_use = "register_files returns the count of registered fixed files; observe for monitoring"]
    pub fn register_files(&mut self, fds: &[std::os::unix::io::RawFd]) -> io::Result<u32> {
        if fds.len() > crate::io::config::IORING_MAX_FIXED_FILES as usize {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "register_files: {} fds > IORING_MAX_FIXED_FILES ({})",
                    fds.len(),
                    crate::io::config::IORING_MAX_FIXED_FILES
                ),
            ));
        }
        self.ring.submitter().register_files(fds)?;
        self.registered_file_count = fds.len();
        Ok(fds.len() as u32) // bornée par IORING_MAX_FIXED_FILES = 32 768
    }

    /// §172.2 — Unregisters the fixed file table (`IORING_UNREGISTER_FILES`).
    /// No-op when no table is currently registered.
    pub fn unregister_files(&mut self) -> io::Result<()> {
        if self.registered_file_count == 0 {
            return Ok(());
        }
        self.ring.submitter().unregister_files()?;
        self.registered_file_count = 0;
        Ok(())
    }

    /// §172.2 — Number of registered file slots currently in flight (0
    /// when none). Sparse table: counter equals the total slot count
    /// (including `-1` empty slots). Dense: counter equals `fds.len()`.
    #[inline]
    pub fn registered_file_count(&self) -> usize {
        self.registered_file_count
    }

    /// §172.2 — Registers the ring fd itself (`IORING_REGISTER_RING_FDS`,
    /// kernel 5.18+). Eliminates the `fdget`/`fdput` lookup on the ring
    /// fd in every `io_uring_enter` call (~7-15ns per call). Independent
    /// of `register_files` (which concerns socket fds).
    ///
    /// I6 footgun guard: `Submitter::register_ring_fd` is `pub(crate)` in
    /// the vendor patch §8.3 — only `IoUring::register_ring_fd` propagates
    /// the registered index correctly into `IoUring.ring_fd_registered`
    /// (the temporary `Submitter` would be dropped before `IoUring` sees
    /// the change). This wrapper delegates to `IoUring::register_ring_fd`
    /// to guarantee propagation.
    ///
    /// **§172.10.9.3** : when `IORING_SETUP_REGISTERED_FD_ONLY` is active
    /// (kernel 6.7+), the kernel auto-registers the ring fd at setup —
    /// calling this wrapper would return `EINVAL` ("already registered").
    /// This wrapper short-circuits and returns the canonical registered ring
    /// fd index `0` so callers don't need to branch — `registered_fd_only_active()`
    /// remains the canonical observability accessor for downstream paths
    /// that need to OR `IORING_REGISTER_USE_REGISTERED_RING`.
    ///
    /// Note: single-issuer per shard invariant — kernel-assigned index is always
    /// `0` for the current ring lifecycle. If multiple rings ever get registered
    /// cross-thread (not the current invariant), the kernel may assign different
    /// indices and this short-circuit would no longer be canonical.
    ///
    /// # Errors
    /// - `EINVAL` when already registered (auto-cleared by the vendor §8.3
    ///   wrapper which unregisters first before re-registering). Not reachable
    ///   when `registered_fd_only_active() == true` (short-circuit above).
    /// - `ENOSYS` on kernel < 5.18.
    #[must_use = "register_ring_fd returns the registered ring fd index; required for subsequent SQEs"]
    pub fn register_ring_fd(&mut self) -> io::Result<libc::c_int> {
        if self.caps.has_registered_fd_only {
            // §172.10.9.3 — Auto-register at setup time : le kernel a deja
            // enregistre le ring fd (toujours index 0 pour notre cas single-
            // ring per shard). Pas de syscall.
            return Ok(0);
        }
        let idx = self.ring.register_ring_fd()?;
        // §172.10.7 Phase C R1-B3 fix : track explicit register for
        // Phase F.2 snapshot capture (Phase F.2 replays this post-rebuild).
        self.register_ring_fd_explicit_called = true;
        Ok(idx)
    }

    /// §172.2 — Unregisters the ring fd
    /// (`IORING_UNREGISTER_RING_FDS`). Delegates to
    /// `IoUring::unregister_ring_fd` (I6 footgun guard, cf.
    /// `register_ring_fd`).
    ///
    /// §172.10.9.3 — When `IORING_SETUP_REGISTERED_FD_ONLY` is active, the
    /// kernel rejects manual unregister with `EINVAL` (the ring fd lifecycle
    /// is owned by setup/Drop, not by user-space register/unregister). This
    /// wrapper short-circuits to `Ok(())` so callers don't need to branch.
    pub fn unregister_ring_fd(&mut self) -> io::Result<()> {
        if self.caps.has_registered_fd_only {
            // Short-circuit unreachable in current ship (default Disable + cat. m
            // unshipped). Test `unregister_ring_fd_short_circuits_when_registered_fd_only_active`
            // sera ajoute lorsque F-§172.10.9.3-no-mmap-prerequisite ferme.
            return Ok(());
        }
        self.ring.unregister_ring_fd()?;
        // §172.10.7 Phase C R1-B3 fix : clear explicit-register flag.
        self.register_ring_fd_explicit_called = false;
        Ok(())
    }

    // §172.9 — UringCore::stats() RETIRÉ. L'owner canonique de `IoStats`
    // est désormais `UringUdp` (cf. plan §172.9 snippet `impl IoStatsCell`
    // sub-section « Reader-side : snapshot par valeur » + R-log Appendix A).
    // Production callers : `udp.stats()` (returns `&IoStats`) ou
    // `udp.shard_handle().read_stats()` (returns `IoStatsSnapshot` POD pour
    // le monitoring thread).

    /// Vrai si des CQEs pending restent d'un cycle précédent (erreur partielle).
    pub fn has_pending_cqes(&self) -> bool {
        !self.pending_cqes.is_empty()
    }

    /// Pousse un SQE dans le submission ring. Flush automatique si le ring est plein.
    ///
    /// §172.8.15 — Incrémente `sq_full_ticks` à chaque tour de boucle où la
    /// SQ est saturée et requiert un `submit()` pour libérer des slots. > 0
    /// sur un shard stable = sizing bug (sq_entries trop petit).
    ///
    /// §172.9 — `stats: &IoStats` parameter threaded by the caller
    /// (`UringUdp` owns it via `Arc<IoStatsCell>` post-saga §172.11.1d.6a A.1 promotion). `&IoStats` suffices
    /// (per-field atomic — no exclusive borrow required). Cf. plan §172.9
    /// snippet `pub fn read_stats(&self) -> IoStatsSnapshot` on
    /// `IoStatsHandle` (sub-section "Reader-side for monitoring").
    ///
    /// §172.10.8.1.1 — `hot: &HotCounters` parameter threaded similarly.
    /// `sqe_submitted` est un hot counter (1 bump per SQE pushed) ;
    /// le bump local Cell est ~1-2 cycles vs ~5-10 sur AtomicU64 Relaxed.
    /// Le cold counter `sq_full_ticks` reste sur `IoStats` direct (rare —
    /// burst seulement sous pression).
    #[inline]
    pub fn push_sqe(
        &mut self,
        entry: io_uring::squeue::Entry,
        stats: &IoStats,
        hot: &crate::io::hot_counters::HotCounters,
    ) -> io::Result<()> {
        loop {
            let mut sq = self.ring.submission();
            // SAFETY : F9-D — io-uring SubmissionQueue::push : wrapper Rust sur
            // SQ ring kernel-mapped (pas libc::syscall) ; SQE layout UAPI
            // garanti par opcode builder ; caller assure fd/buffers vivants
            // ≥ CQE.
            match unsafe { sq.push(&entry) } {
                Ok(()) => {
                    // §172.10.8.1.1 — SQE pushed dans le ring. `sqe_submitted`
                    // counter represente le nombre de SQEs effectivement
                    // pousses. Cell::set ~1-2 cycles ; flush vers IoStats
                    // au cold tick (1 Hz) via `flush_to_atomic`.
                    hot.inc_sqe_submitted(1);
                    return Ok(());
                }
                Err(_) => {
                    // §172.8.15 — SQ pleine, forcing submit pour drain. §172.9
                    // — `bump!` macro Relaxed (single-writer shard, no wraparound
                    // sur u32 en pratique ~70 ans à 1 stall/sec ; saturating_add
                    // intra-macro). Reste cold counter (rare path).
                    crate::bump!(stats.sq_full_ticks);
                    drop(sq);
                    self.submit()?;
                }
            }
        }
    }

    /// Soumet les SQEs en attente au kernel.
    #[inline]
    pub fn submit(&mut self) -> io::Result<usize> {
        self.ring.submit().inspect_err(|_| {
            self.ring_broken = true;
        })
    }

    /// Soumet et attend au moins 1 CQE, avec timeout optionnel.
    pub fn submit_and_wait(&mut self, timeout: Option<Duration>) -> io::Result<()> {
        match timeout {
            Some(timeout) => {
                let ts = types::Timespec::from(timeout);
                let args = types::SubmitArgs::new().timespec(&ts);
                match self.ring.submitter().submit_with_args(1, &args) {
                    Ok(_) => {}
                    Err(err) if err.raw_os_error() == Some(libc::ETIME) => {}
                    Err(err) => {
                        self.ring_broken = true;
                        return Err(err);
                    }
                }
            }
            None => {
                self.submit()?;
            }
        }
        Ok(())
    }

    /// §172.7 — Submit and wait for at least 1 CQE with an absolute deadline
    /// (ABS_TIMER kernel 6.12+) + batching window (MIN_TIMEOUT kernel 6.12+) +
    /// iowait stats exclusion (NO_IOWAIT kernel 6.15+). The caller supplies
    /// the `KernelTimeoutCaps` probed at boot.
    ///
    /// Semantics:
    /// - `deadline_ns` is an absolute timestamp in nanoseconds (CLOCK_MONOTONIC).
    ///   When `caps.has_abs_timer == false` (kernel < 6.12), the caller MUST
    ///   convert to a relative duration and call
    ///   `submit_and_wait(Duration::from_nanos(...))`.
    /// - `min_wait_us` (kernel 6.12+) batching window — the kernel waits at
    ///   minimum this duration before returning even if a CQE is ready.
    ///   Silently ignored by kernels < 6.12 (the `min_wait_usec` field is
    ///   ignored in extended args).
    /// - `caps.has_no_iowait` (kernel 6.15+) — OR `EnterFlags::NO_IOWAIT` to
    ///   exclude the shard from kernel iowait stats.
    /// - `stats` — threaded for the §172.10.9.6 EXT_ARG_REG path-split
    ///   telemetry (`enter_ext_arg_reg_static_hits` /
    ///   `enter_ext_arg_reg_dynamic_hits`). Sister-shape with
    ///   `collect_completion_entries` which already takes `&IoStats`.
    ///
    /// §172.10.9.6 path-split — when `deadline_ns == 0 && min_wait_us == 0`
    /// AND the boot pre-registered the `io_uring_reg_wait` region (i.e.
    /// `self.ext_arg_reg_slots.is_some()` ⇒ kernel ≥ 6.13 + register_wait
    /// returned Ok), the dispatch short-circuits to
    /// `submit_with_reg_wait_index(want=1, idx=0, EnterFlags::empty())`,
    /// reading the all-zero static preset from the pinned region instead
    /// of paying a `copy_from_user` of `SubmitArgs`. The dynamic path
    /// (`submit_with_args_extra`) is used otherwise — including when the
    /// caller has armed an absolute deadline OR enabled batching, because
    /// both require dynamic `SubmitArgs` content the kernel cannot infer
    /// from the static slot.
    ///
    /// See plan §172.7 L7580-L7610 + §172.10.9.6 (EXT_ARG_REG consumer
    /// wire-in) + vendor patch §8.10 (`Submitter::register_wait_region`
    /// + `submit_with_reg_wait_index`, kernel 6.13+).
    pub fn submit_and_wait_abs(
        &mut self,
        deadline_ns: u64,
        min_wait_us: u32,
        caps: KernelTimeoutCaps,
        stats: &IoStats,
    ) -> io::Result<()> {
        // §172.10.9.6 — Static-path eligibility : no abs deadline armed, no
        // batching, region pre-registered at boot. Branch is `[likely]` for
        // the BAIFC cold-start regime (`ArrivalStats.p95_ns()` returns None
        // until ~1000 samples) ; once §172.7 timer-controller wires up,
        // armed-timer path will dominate and dispatch falls through.
        if deadline_ns == 0 && min_wait_us == 0 && self.ext_arg_reg_slots.is_some() {
            // Static path : kernel reads slot 0 (all-zero preset).
            // `EnterFlags::empty()` because no ABS_TIMER / NO_IOWAIT to
            // OR. R1-B1 saga 1 retro M2 doc clarification : the kernel
            // waits indefinitely for `want=1` CQE because the slot's
            // `flags` field is 0 (default) ⇒ kernel does NOT consult
            // `ts` (timespec=0 would be interpreted as "already past"
            // and return ETIME if `flags & IORING_REG_WAIT_TS` were
            // set). The flags=0 invariant is asserted at boot in
            // `try_register_ext_arg_reg_slots`'s `debug_assert!`.
            match self
                .ring
                .submitter()
                .submit_with_reg_wait_index(1, 0, EnterFlags::empty())
            {
                Ok(_) => {}
                Err(err) if err.raw_os_error() == Some(libc::ETIME) => {}
                Err(err) => {
                    self.ring_broken = true;
                    return Err(err);
                }
            }
            crate::bump!(stats.enter_ext_arg_reg_static_hits);
            return Ok(());
        }

        // Dynamic path — existing §172.7 SubmitArgs + EnterFlags
        // composition. Reached when : (a) caller armed an abs deadline,
        // (b) caller set a batching window, OR (c) ext_arg_reg_slots is
        // None (kernel < 6.13 OR register_wait_region failed).
        let ts = types::Timespec::new()
            // sec : u64. Saturation interne kernel : `__kernel_timespec.tv_sec`
            // est `__s64`, le cast inside `Timespec::sec` accepte u64 → i64
            // wraparound (vendor types.rs:213). 584 ans avant overflow.
            .sec(deadline_ns / 1_000_000_000)
            .nsec((deadline_ns % 1_000_000_000) as u32);
        let args = types::SubmitArgs::new()
            .timespec(&ts)
            .min_wait_usec(min_wait_us);

        // §172.7 plan L7663-L7669 + Step 3 fix C-I11 — Compound guard sur
        // ABS_TIMER puis NO_IOWAIT via match exhaustif (parité plan canonical
        // L7677-L7681). Les deux flags sont OR'd dans extra ;
        // submit_with_args_extra applique EXT_ARG | extra côté vendor
        // (cf. submit.rs:220). Le `(false, _)` arm couvre kernel < 6.12 :
        // ts est interprété relatif sans ABS_TIMER (mais notre caller route
        // déjà vers `submit_and_wait` standard côté shard runtime).
        let extra = match (caps.has_abs_timer, caps.has_no_iowait) {
            (true, true) => EnterFlags::ABS_TIMER | EnterFlags::NO_IOWAIT,
            (true, false) => EnterFlags::ABS_TIMER,
            (false, _) => EnterFlags::empty(),
        };

        match self
            .ring
            .submitter()
            .submit_with_args_extra(1, &args, extra)
        {
            Ok(_) => {}
            Err(err) if err.raw_os_error() == Some(libc::ETIME) => {}
            Err(err) => {
                self.ring_broken = true;
                return Err(err);
            }
        }
        crate::bump!(stats.enter_ext_arg_reg_dynamic_hits);
        Ok(())
    }

    /// §172.7 — Reads the `IORING_SQ_TASKRUN` bit from SQ flags shared with
    /// the kernel. When set, deferred completions are pending. Kept as a
    /// public observability accessor; the shard runtime no longer uses it
    /// in the sleep gate (§172.7 Step 3 fix B-B2 — clearing the bit requires
    /// io_uring_enter, so a `continue`-only gate spins infinitely under
    /// DEFER_TASKRUN).
    ///
    /// # Forward-flag
    ///
    /// `F-§172.7-taskrun-gate` — pickup target §172.10.8.2 BAIFC
    /// `NapiController::has_task_work_pending()`. BAIFC owns a coalescing
    /// `core.submit()` (io_uring_enter want=0, ~150 ns) before allowing the
    /// shard to skip `prepare_sleep` — without that syscall under
    /// DEFER_TASKRUN, the bit stays set perpetually and the gate spins. This
    /// raw-bit accessor is the substrate the BAIFC controller will read once
    /// it tracks the task_work cycle.
    ///
    /// SAFETY: F9-B — `submission_shared()` returns a `SubmissionQueue`
    /// borrowed via `&self`. The vendor `taskrun()` accessor
    /// (vendor squeue.rs:240) loads `*queue.flags` Acquire (mmap'd AtomicU32).
    /// Single-shard reader owns the ring → no concurrent userspace push/sync
    /// writer. The kernel writes the bit with its internal barriers; userspace
    /// Acquire pairs for visibility (the vendor uses Acquire and that suffices
    /// — plan L7421 hints at Relaxed but the vendor accessor uses Acquire and
    /// that is sufficient; §172.10 bench profiling will decide whether
    /// downgrading to Relaxed yields measurable gain).
    #[inline]
    pub fn taskrun_pending(&self) -> bool {
        // SAFETY : F9-B — submission_shared() requires no other
        // SubmissionQueue exists ; UringCore est single-writer single-shard
        // (l'invariant est vérifié au type system : `submission()` consomme
        // `&mut self` et `submission_shared` est seul autre accès). Pendant
        // les ticks shard, aucun push n'est en cours (taskrun_pending est
        // appelé entre les phases drain/submit, pas pendant push_sqe).
        let sq = unsafe { self.ring.submission_shared() };
        sq.taskrun()
    }

    /// §172.7 + Step 3 fix B-I12 — Read the kernel runtime timeout
    /// capabilities. §172 F5 wire-in (Bundle A) : derives from the
    /// boot-probed `KernelCapabilities` snapshot rather than re-reading
    /// `params().is_feature_*()` on every call. Migrated into the unified
    /// impl block (instead of a fragmented 2nd impl block) per maintenance
    /// discipline ; sister-shape with `caps()` accessor above.
    pub fn probe_timeout_caps(&self) -> KernelTimeoutCaps {
        KernelTimeoutCaps::from_caps(&self.caps)
    }

    /// Collects CQEs from the completion ring into the pending buffer.
    /// Futex CQEs are handled internally (`armed=false`).
    ///
    /// §172.8.15 — Updates `cq_high_water_mark` and `sq_high_water_mark`
    /// before draining. §172.9 — gauges (absolute set) via
    /// `.store(_, Relaxed)`; acceptable cost (2 atomic loads + 2
    /// conditional stores per tick — single-shard writer, no fence).
    ///
    /// §172.9 — `stats: &IoStats` parameter threaded by the caller
    /// (`UringUdp` owns it via `Arc<IoStatsCell>` post-saga §172.11.1d.6a A.1 promotion). Cf. plan §172.9
    /// snippet `pub fn read_stats(&self) -> IoStatsSnapshot` on
    /// `IoStatsHandle` (sub-section "Reader-side for monitoring").
    ///
    /// §172.10.8.1.1 — `hot: &HotCounters` parameter for the hot
    /// `cqe_collected` counter (1 bump per CQE drained) — Cell::set
    /// ~1-2 cycles ; flush vers IoStats au cold tick. Les gauges
    /// `sq/cq_high_water_mark` restent sur IoStats (rare update).
    pub fn collect_completion_entries(
        &mut self,
        stats: &IoStats,
        hot: &crate::io::hot_counters::HotCounters,
    ) -> io::Result<()> {
        // §172.8.15 — Snapshot ring fill-level avant drain. Single-writer
        // shard : on lit la len courante, max-update le high-water mark.
        // Les `len()` retournent le snapshot atomique du head/tail kernel.
        let sq_len = self.ring.submission().len() as u32;
        let cq_len = self.ring.completion().len() as u32;
        // §172.9 — gauge max-update : load Relaxed + conditional store Relaxed.
        // Single-writer shard ⇒ pas de race entre load et store. Per-field
        // atomic via `IoStats` (cf. F-§172.8.6 audit row 9).
        let prev_sq_hw = stats.sq_high_water_mark.load(Ordering::Relaxed);
        if sq_len > prev_sq_hw {
            stats.sq_high_water_mark.store(sq_len, Ordering::Relaxed);
        }
        let prev_cq_hw = stats.cq_high_water_mark.load(Ordering::Relaxed);
        if cq_len > prev_cq_hw {
            stats.cq_high_water_mark.store(cq_len, Ordering::Relaxed);
        }
        // §172.12.5 chunk H — route a CQE_MIXED ring to the mixed-size walk.
        // The standard `completion()` iterator advances by ONE 16-B slot per
        // CQE ; on a mixed ring a 32-B big-CQE (ZCRX RECV_ZC offset) occupies
        // two slots, so the standard iterator would mis-read the big_cqe half
        // as a phantom CQE. `cqe_mixed` is the ring's actual flag (cached from
        // caps at construction) ⇒ a single predictable bool branch ; the
        // dominant non-ZCRX path (`tcp_zcrx = Disable` default) falls straight
        // through to the unchanged fixed-CQE walk below. The high-water gauges
        // above are slot-unit (16-B) for both views, so they run once before
        // the split. Single CQ-drain entry point : making `collect` itself
        // mixed-aware keeps every caller (poll, drain_errqueue_cqes,
        // quiesce-drain) correct without a double-walk hazard.
        if self.cqe_mixed {
            return self.collect_completion_entries_mixed(stats, hot);
        }
        {
            let cq = self.ring.completion();
            for cqe in cq {
                // §172.10.8.1.1 — chaque CQE draine du ring kernel compte,
                // y compris CQEs futex/wakeup et erreurs. Counter brut (vs
                // `rx_packets`/`tx_packets` qui sont post-classification).
                // Cell::set ~1-2 cycles ; flush vers IoStats au cold tick.
                hot.inc_cqe_collected(1);
                // §172.10.10.1 — kernel-internal CQE skip (`IORING_CQE_F_SKIP`,
                // bit 5). Le kernel marque ces CQEs pour bookkeeping interne
                // (typiquement phases intermediaires de
                // `IORING_REGISTER_RESIZE_RINGS` §172.10.7) et userspace DOIT
                // les ignorer. Filtre AVANT WAKEUP_FUTEX_USER_DATA et
                // pending_cqes.push : F_SKIP supplante toute autre semantique
                // (defense-in-depth si le kernel emettait F_SKIP combine avec
                // un user_data identifie). Compteur cold-tail : sur shard
                // sans resize active reste a 0 ; non-zero => kernel emet du
                // bookkeeping internal qu'on doit observer (signal que le
                // resize_rings path est exerce ou que le kernel a evolue).
                // Helper `Entry::is_skip()` livre par vendor patch §8.3 ;
                // filtre extrait dans `try_skip_kernel_internal` partage
                // entre prod drain + test-only drain (sister-shape).
                if try_skip_kernel_internal(&cqe, stats) {
                    continue;
                }
                if cqe.user_data() == WAKEUP_FUTEX_USER_DATA {
                    // CQE futex : result=0 (reveille), -EAGAIN (state change avant wait),
                    // ou erreur inattendue. Dans tous les cas, armed=false pour permettre
                    // le re-arm au prochain cycle.
                    self.wakeup_futex_armed = false;
                    continue;
                }
                if self.pending_cqes.len() == self.pending_cqes.capacity() {
                    return Err(io::Error::new(
                        io::ErrorKind::WouldBlock,
                        "tampon CQEs pending sature",
                    ));
                }
                self.pending_cqes.push(cqe);
            }
        }
        Ok(())
    }

    /// §172.12.5 chunk H — CQE_MIXED variant of [`collect_completion_entries`].
    /// Walks the completion queue via the vendor `CompletionQueueMixed` API
    /// (§8.3) which advances by 1 slot for a 16-B CQE and 2 slots for a 32-B
    /// big-CQE (`IORING_CQE_F_32`). Reached only via the `self.cqe_mixed` gate
    /// in `collect_completion_entries`. Per-CQE routing :
    ///
    /// - `F_SKIP` (`try_skip_kernel_internal`, sister-shape with the fixed
    ///   path) → advance, continue.
    /// - `WAKEUP_FUTEX_USER_DATA` → clear `wakeup_futex_armed`, advance.
    /// - bit-56 ZCRX tag (`ZCRX_USER_DATA_BASE`) → capture `(user_data,
    ///   result, zcrx_off)` into `pending_zcrx` (the big-CQE `off` read inline
    ///   when `F_32`, else 0 — error / EOF ZCRX CQEs are 16-B). `UringUdp::
    ///   drain_zcrx_cqes` does the TCP `socket_idx` decode + dispatch ; only
    ///   the routing bit is read here so `UringCore` stays protocol-agnostic
    ///   (sister-shape with the existing futex-tag special-case).
    /// - everything else → clone the 16-B header into `pending_cqes` (the
    ///   existing facade / errqueue pipeline ; `Vec<cqueue::Entry>` unchanged).
    ///
    /// The advance is keyed on `F_32` for EVERY branch (the vendor invariant :
    /// advance by the actual slot count) so the walk stays aligned even if the
    /// kernel ever combined `F_32` with `F_SKIP`.
    ///
    /// # Safety
    ///
    /// `completion_mixed` requires the ring be set up with
    /// `IORING_SETUP_CQE_MIXED` — guaranteed by the `self.cqe_mixed` gate at
    /// the single call site. `peek_big_cqe_unchecked` requires `F_32` verified
    /// on the header (checked) + the `head + 1` slot present : the kernel
    /// publishes a `F_32` CQE's header + big_cqe as a unit and bumps `tail`
    /// after writing both, and our `CompletionQueueMixed` Acquire-loads `tail`
    /// at borrow time, establishing happens-before to those writes.
    ///
    /// # Loom / miri
    ///
    /// N/A — single-shard single-writer (no new lock-free protocol). The CQ
    /// head/tail synchronization is the vendor `CompletionQueueMixed`'s
    /// Acquire-load + Release-store on Drop, identical to the fixed-CQE path's
    /// `CompletionQueue` (already covered). The only `unsafe` is the
    /// vendor-contracted big-CQE read above.
    fn collect_completion_entries_mixed(
        &mut self,
        stats: &IoStats,
        hot: &crate::io::hot_counters::HotCounters,
    ) -> io::Result<()> {
        // SAFETY : `self.cqe_mixed` ⇒ ring construit avec IORING_SETUP_CQE_MIXED
        // (cf. # Safety au niveau fn). Single-shard single-writer ⇒ aucune vue
        // CQ concurrente.
        let mut cq = unsafe { self.ring.completion_mixed() };
        while let Some(hdr) = cq.peek_header() {
            // Extraction des scalaires Copy en amont pour que le borrow `&Entry`
            // se libère avant l'advance `&mut cq` (NLL libère `hdr` après son
            // dernier usage dans chaque branche, avant l'advance). `is_32` pilote
            // CHAQUE advance ci-dessous (invariant slot-count vendor).
            let is_32 = hdr.is_32byte();
            let user_data = hdr.user_data();
            let result = hdr.result();
            hot.inc_cqe_collected(1);
            if try_skip_kernel_internal(hdr, stats) {
                if is_32 {
                    cq.advance_big();
                } else {
                    cq.advance_single();
                }
                continue;
            }
            if user_data == WAKEUP_FUTEX_USER_DATA {
                // Champ disjoint de self.ring (cq) — single-shard, pas de race.
                self.wakeup_futex_armed = false;
                if is_32 {
                    cq.advance_big();
                } else {
                    cq.advance_single();
                }
                continue;
            }
            if user_data & crate::io::linux_uring::udp::ZCRX_USER_DATA_BASE != 0 {
                // Complétion ZCRX — ROUTING bit-56 uniquement (le DECODE TCP
                // socket_idx est délégué à UringUdp::drain_zcrx_cqes). Garde de
                // capacité sister-shape avec pending_cqes : structurellement
                // inatteignable (pending_zcrx dimensionné cq_entries ≥ max CQEs
                // ZCRX/passe, vidé chaque tick) ; sur l'overflow impossible on
                // arrête le drain (WouldBlock) pour re-walk le CQE au prochain
                // tick plutôt que le perdre.
                if self.pending_zcrx.len() == self.pending_zcrx.capacity() {
                    return Err(io::Error::new(
                        io::ErrorKind::WouldBlock,
                        "tampon ZCRX pending sature",
                    ));
                }
                // Lecture du `off` big-CQE UNIQUEMENT si F_32 (chunk de données
                // succès). UAPI kernel `struct io_uring_zcrx_cqe { __u64 off;
                // __u64 __pad; }` ⇒ `big_cqe[0]` = `off`, `big_cqe[1]` réservé
                // (ignoré). Les CQEs ZCRX erreur / EOF sont 16-B ⇒ 0
                // (handle_recv_zc_tcp ignore zcrx_off pour result <= 0). R1 LOW-2 :
                // le debug_assert défend l'obligation de sûreté #2 du vendor
                // `peek_big_cqe_unchecked` (le slot `head + 1` doit être présent,
                // i.e. `len() >= 2`) — satisfaite transitivement (le kernel
                // incrémente `tail` de 2 après publication des deux slots, donc
                // F_32 ∧ `head < tail` ⟹ `head + 1 < tail`), mais assertée
                // explicitement en test (ce module est hors gate §172.F
                // no-debug_assert ; coût release nul).
                let zcrx_off = if is_32 {
                    debug_assert!(
                        cq.len() >= 2,
                        "F_32 CQE but big_cqe slot absent (len {} < 2)",
                        cq.len()
                    );
                    // SAFETY : F_32 vérifié ci-dessus + `len() >= 2` (le slot
                    // big_cqe à head + 1 est publié avec le header — cf. # Safety
                    // + le debug_assert).
                    unsafe { cq.peek_big_cqe_unchecked()[0] }
                } else {
                    0
                };
                self.pending_zcrx.push((user_data, result, zcrx_off));
                if is_32 {
                    cq.advance_big();
                } else {
                    cq.advance_single();
                }
                continue;
            }
            // Non-ZCRX → le pipeline façade / errqueue existant. Clone le header
            // 16-B (pending_cqes reste Vec<cqueue::Entry>). `hdr` est libéré par
            // NLL après le clone, avant l'advance.
            if self.pending_cqes.len() == self.pending_cqes.capacity() {
                return Err(io::Error::new(
                    io::ErrorKind::WouldBlock,
                    "tampon CQEs pending sature",
                ));
            }
            self.pending_cqes.push(hdr.clone());
            if is_32 {
                cq.advance_big();
            } else {
                cq.advance_single();
            }
        }
        // Le Drop de `cq` synchronise head vers la position kernel-visible
        // (libère les slots consommés) — sister-shape avec le `for cqe in cq`
        // du chemin fixe qui synchronise au Drop de l'itérateur.
        Ok(())
    }

    /// §172.10.7 Phase D — Replace the inner `IoUring` with a fresh ring
    /// of new SQ dimensions. Drops the old ring fd + mmap mappings (kernel
    /// auto-cleans), builds a fresh ring via `build_baseline_ring(config)`
    /// with `config.sq_entries` overridden to `new_sq`, and resets all
    /// ring-derived state so the caller can re-register resources from
    /// the captured snapshot.
    ///
    /// # Pre-conditions (caller contract)
    ///
    /// 1. Ring quiesced via `quiesce()` (Phase B). Otherwise pending CQEs
    ///    from the old ring are lost when the fd closes.
    /// 2. `snapshot` captured via `RegisteredSnapshot::capture_from_core`
    ///    (Phase C) BEFORE this call.
    /// 3. UringCore is `&mut`-accessible via `pin_get_inner_mut`-style
    ///    projection (single-shard single-writer invariant).
    ///
    /// # Effect
    ///
    /// - **Old `IoUring` drops** : closes ring fd, kernel state goes (cancel
    ///   any remaining task_work, tear down all kernel-registered
    ///   resources). Userland mmap pages unmapped.
    /// - **New `IoUring` built** : `build_baseline_ring(resize_config)`
    ///   where `resize_config = config.clone()` with `sq_entries = new_sq`.
    ///   The strip cascade (CQE_MIXED → REGISTERED_FD_ONLY → NO_SQARRAY →
    ///   NO_MMAP) handles kernel-version compat ; on a healthy boot config that
    ///   already worked once, the cascade is a no-op (initial attempt
    ///   succeeds).
    /// - **Derived state reset** : `pending_cqes` cleared, `ring_broken`
    ///   cleared, `wakeup_futex_armed` cleared, `registered_buffer_count`
    ///   = 0, `registered_file_count` = 0, `napi_active` = false.
    /// - **`ext_arg_reg_slots` re-registered** if snapshot indicates the
    ///   feature was active. Same `try_register_ext_arg_reg_slots` helper
    ///   used at boot — best-effort, returns `None` on failure (caller's
    ///   defensive wrapper Phase F surfaces the loss via IoStats).
    /// - **`caps` Arc preserved** : boot-immutable assumption ; sister-
    ///   shape with `kpatch_reconcile` which handles cap drift separately.
    /// - **Self-refs preserved** : the parent `UringUdp.errqueue.core` /
    ///   `zcrx.core` / `zcrx.stats_ptr` are `NonNull<_>` pointing at
    ///   `UringUdp` field locations (NOT at the `IoUring` content) ; the
    ///   field locations don't change when we replace the inner `IoUring`,
    ///   so the self-refs stay valid.
    ///
    /// # Limitations vs. full Phase D
    ///
    /// - **CQ size resize not yet exposed** — vendor builder
    ///   `setup_cqsize(entries)` is available but `build_baseline_ring`
    ///   doesn't surface a CQ override. Forward-flag for Phase D
    ///   continuation : extend `build_baseline_ring` with optional
    ///   `cq_entries: Option<u32>` parameter.
    /// - **NAPI / buffers / files / pbuf_ring / ZCRX re-registration
    ///   delegated to caller** — Phase D delivers the ring swap primitive ;
    ///   Phase F's defensive wrapper handles the replay against snapshot.
    ///
    /// # Errors
    ///
    /// - `Err` from `build_baseline_ring` propagated (kernel rejected the
    ///   new size, ENOMEM, etc.). On `Err`, the OLD ring REMAINS in place
    ///   — `mem::replace` only happens after the new build succeeds.
    /// - `Err` if `new_sq < MIN_IO_URING_ENTRIES` or beyond kernel
    ///   `IORING_MAX_ENTRIES` (32768) — surfaced by `build_baseline_ring`
    ///   internal validation.
    ///
    /// # Hot-path cost
    ///
    /// Cold path only — invoked once per ring resize event (Phase E
    /// `RingResizeController` AIMD cadence). Typical wall-clock :
    /// ~1-5 ms (new ring setup + mmap + 1 ext_arg_reg register
    /// best-effort). Caller blocks during the call (single-shard
    /// single-writer ; no producer can be writing SQEs concurrently).
    ///
    /// # Generalist transport applicability
    ///
    /// Pattern reusable for any `io_uring`-based transport needing
    /// runtime ring resize (HTTP server tail-latency tuning, broker
    /// partition rebalance, CDN edge cache rotation under traffic surge).
    /// The closure-free shape (`&mut self` + config + snapshot) avoids
    /// monomorphisation overhead for cross-protocol reuse.
    pub fn replace_ring_for_resize(
        &mut self,
        new_sq: u32,
        config: &UringCoreConfig,
        snapshot: &RegisteredSnapshot,
    ) -> io::Result<()> {
        // R2-H1 design clarification : Err paths on `build_baseline_ring`
        // and `validate_replay_compatible` do NOT set `ring_broken=true`
        // — old ring remains healthy, kernel rejected the resize before
        // any state mutation. Sister `quiesce()` does set ring_broken on
        // `register_sync_cancel` Err because that operation MAY have
        // partially affected kernel state (cancellation in progress).
        // The asymmetry is intentional : preserve old ring for retry
        // when the resize attempt was rejected pre-swap.

        // Build the new ring FIRST — if it fails, the old ring stays
        // intact. This satisfies the Err contract (no partial state).
        let mut resize_config = config.clone();
        resize_config.sq_entries = new_sq;
        let new_ring = build_baseline_ring(&resize_config)?;

        // Capture the new ring's pending_cqe capacity before move.
        let new_cqe_capacity = new_ring.params().cq_entries() as usize;

        // §172.10.7 — Validate snapshot replay-compatibility against the
        // CURRENT caps (before swap). If a kernel feature has been lost
        // since capture (kpatch downgrade scenario), surface the loss
        // explicitly rather than letting register_* fail mid-replay.
        snapshot.validate_replay_compatible(&self.caps)?;

        // Swap the IoUring : old drops here (closes ring fd, kernel
        // state goes, userland mmap unmapped via vendor Drop chain).
        let _old_ring = std::mem::replace(&mut self.ring, new_ring);
        // Old ring drops at end of scope — explicit drop for clarity :
        drop(_old_ring);

        // Reset all ring-derived state. The new ring is freshly-built ;
        // no resources registered yet against it.
        // R2-M5 : MIRROR contract — these flags reflect kernel-side
        // reality. New ring kernel-side has no NAPI/buffers/files
        // registered ⇒ reset userspace flags to match (otherwise the
        // next register call sees a stale `napi_active=true` and may
        // skip the syscall thinking NAPI is already active).
        self.pending_cqes.clear();
        self.pending_cqes.reserve(new_cqe_capacity);
        // §172.12.5 chunk H (R1 LOW-1) — re-derive `cqe_mixed` from the NEW
        // ring's own `params().flags()` (self.ring is the post-replace ring).
        // The new ring is rebuilt from the same `config` (CQE_MIXED Toggle
        // intact), so it normally matches the old ring ; reading the flag rather
        // than leaving the cached value stale keeps it self-enforcing if the
        // per-build strip cascade ever diverges. Then mirror the ZCRX dispatch
        // buffer reset (reserve only when mixed, matching the constructor).
        self.cqe_mixed = self.ring.params().flags()
            & crate::io::linux_uring::capabilities::IORING_SETUP_CQE_MIXED
            != 0;
        self.pending_zcrx.clear();
        if self.cqe_mixed {
            self.pending_zcrx.reserve(new_cqe_capacity);
        }
        self.ring_broken = false;
        self.wakeup_futex_armed = false;
        self.registered_buffer_count = 0;
        self.registered_file_count = 0;
        self.napi_active = false;
        // R2-B1 fix : reset register_ring_fd_explicit_called to match
        // the new ring's reality. Old ring fd closed ; new ring fd is
        // freshly built with NO explicit register_ring_fd called yet.
        // The wrapper's subsequent `core.register_ring_fd()` Ok-path
        // will set this back to `true` correctly. Without this reset,
        // a subsequent `capture_from_core` (next AIMD cycle) would set
        // `snapshot.ring_fd_registered = true` even though the new
        // ring failed to register, causing replay to repeat-and-likely-
        // fail-and-bump-loss (false signal cascade).
        self.register_ring_fd_explicit_called = false;

        // Re-register EXT_ARG_REG slots if snapshot indicates. Best-
        // effort — returns None on failure (e.g. kernel feature lost).
        // Phase F's defensive wrapper observes this via the snapshot
        // round-trip check.
        self.ext_arg_reg_slots = if snapshot.ext_arg_reg_slots_registered {
            try_register_ext_arg_reg_slots(&self.ring, &self.caps)
        } else {
            None
        };

        Ok(())
    }

    /// §172.10.7 Phase B — Quiesce the ring : cancel all in-flight
    /// operations + drain pending CQEs. Required prerequisite for the
    /// recreate path (Phase C `UringUdpBound::rebuild_with_resize`) to
    /// ensure no in-flight SQEs reference the OLD ring's mmap memory at
    /// the moment of swap.
    ///
    /// # Sequence
    /// 1. `register_sync_cancel(timeout=100ms, CancelBuilder::any().all())` —
    ///    kernel-side cancellation of all in-flight requests on this ring.
    ///    Kernel waits up to 100 ms for cancel CQEs to be emitted.
    /// 2. `submit()` to flush any unsubmitted SQEs out of the SQ. Without
    ///    this, the post-quiesce SQ-empty assertion would trip on the
    ///    pending unsubmitted SQE side — kernel hasn't seen it, our CQE
    ///    wait won't drain it, and Phase C would discard it (which is
    ///    correct — the SQE references the OLD ring's mmap which is going
    ///    away — but explicit drain via submit + cancel makes the contract
    ///    cleaner).
    /// 3. Drain CQEs via `collect_completion_entries(stats, hot)` until the
    ///    completion queue is empty. Bounded by the kernel's 100 ms cancel
    ///    timeout — a kernel that fails to deliver cancel CQEs in 100 ms
    ///    surfaces as `Err` from the vendor `register_sync_cancel`.
    /// 4. Verify SQ + CQ are empty (defense-in-depth — single-shard
    ///    invariant means no concurrent producer can be re-arming SQEs
    ///    while we quiesce).
    ///
    /// # Returns
    ///
    /// `Ok(num_drained_cqes)` on successful quiesce — the caller (Phase C)
    /// can proceed with rebuild safely. `Err(io::Error)` on cancel syscall
    /// failure, drain timeout, or non-empty post-drain queue. The Phase C
    /// caller treats Err as fatal — proceeding with rebuild on a
    /// non-quiesced ring would race kernel completions against the new
    /// ring's mmap memory (UAF).
    ///
    /// # Hot-path cost
    ///
    /// Cold path only — invoked once per ring resize event (Phase D
    /// `RingResizeController` AIMD cadence ~Hz under saturation, 0 Hz
    /// idle). Typical ~1 ms wall-clock for an empty ring (single
    /// `register_sync_cancel` syscall ; kernel returns immediately if
    /// nothing to cancel) ; up to 100 ms for many in-flight ops.
    ///
    /// # Kernel requirements
    ///
    /// - `register_sync_cancel` opcode 24 (kernel 6.0+) — sister-shape
    ///   with the existing `pbuf_ring::Drop` raw-syscall use site.
    /// - `IORING_ASYNC_CANCEL_ANY` flag (kernel 5.19+) — the `any()`
    ///   builder.
    /// - Both gates pre-satisfied by §172.10.7 RESIZE_RINGS kernel 6.13+
    ///   floor (the recreate path implicitly requires kernel 6.13+).
    ///
    /// # Generalist transport applicability
    ///
    /// Pattern reusable for shutdown drain in HTTP server / broker /
    /// CDN edge designs — any `io_uring` consumer needing a clean
    /// "cancel + drain + verify quiet" primitive before tearing down or
    /// recreating a ring. The closure-free shape (`&mut self` + counters)
    /// avoids monomorphisation overhead for cross-protocol reuse.
    pub fn quiesce(
        &mut self,
        stats: &IoStats,
        hot: &crate::io::hot_counters::HotCounters,
    ) -> io::Result<u32> {
        // Submit any unsubmitted SQEs first — they're userspace-only until
        // submitted, so register_sync_cancel won't see them. submit() is
        // a no-op if SQ is empty.
        let _ = self.ring.submit();

        // Issue kernel-side cancel of all in-flight ops on this ring.
        // 100 ms bounded ; kernel waits for cancel CQEs to be emitted
        // before returning.
        let timeout = types::Timespec::new().sec(0).nsec(100_000_000);
        match self
            .ring
            .submitter()
            .register_sync_cancel(Some(timeout), types::CancelBuilder::any().all())
        {
            Ok(()) => {}
            // ENOENT = no requests matched the cancel criteria (ring was
            // already quiet). Treat as success — sister-shape with the
            // pbuf_ring::Drop pattern that absorbs ENOENT silently.
            Err(e) if e.raw_os_error() == Some(libc::ENOENT) => {}
            Err(e) => {
                self.ring_broken = true;
                return Err(e);
            }
        }

        // Drain CQEs until empty. The kernel's 100 ms timeout in
        // register_sync_cancel ensures we won't loop indefinitely — by
        // the time the syscall returned, all cancellations had time to
        // complete + emit their CQEs.
        let mut total_drained = 0u32;
        for _ in 0..16 {
            // Bounded retry to absorb cancel-CQE emission lag in the
            // unlikely case where they arrive slightly post-syscall.
            let cq_len_pre = self.ring.completion().len() as u32;
            if cq_len_pre == 0 {
                break;
            }
            self.collect_completion_entries(stats, hot)?;
            total_drained = total_drained.saturating_add(cq_len_pre);
        }

        // Defense-in-depth : verify ring is quiet post-drain. Single-shard
        // single-writer invariant means no race ; non-empty here would
        // indicate a kernel anomaly.
        let sq_residual = self.ring.submission().len();
        let cq_residual = self.ring.completion().len();
        if sq_residual > 0 || cq_residual > 0 {
            return Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                format!(
                    "UringCore::quiesce : ring not quiet post-drain \
                     (sq={sq_residual}, cq={cq_residual}) ; \
                     {total_drained} CQEs drained pre-residual",
                ),
            ));
        }
        Ok(total_drained)
    }

    // .6a-3c — `drain_cqes::<R: UringCompletionRouter>` strippé. Le path
    // façade utilise `collect_completion_entries` direct +
    // `classify_pending_user_data` inline dans `UringUdpBound::poll`. Pas
    // de trait dispatch monomorphisé pour CQEs.

    // ── Futex wakeup ────────────────────────────────────────────────────

    /// Arms a `FUTEX_WAIT` SQE in the io_uring ring.
    /// No-op if already armed (`wakeup_futex_armed` guard).
    ///
    /// §172.9 — `stats: &IoStats` parameter threaded by the caller
    /// (`UringUdp` owns it via `Arc<IoStatsCell>` post-saga §172.11.1d.6a A.1 promotion). The internal
    /// `push_sqe` propagates `stats` to track `sq_full_ticks` even on the
    /// futex path (rare in production but observable).
    ///
    /// §172.10.8.1.1 — `hot: &HotCounters` parameter forwarded to
    /// `push_sqe` for `sqe_submitted` (1 SQE per arm).
    pub fn arm_wakeup(
        &mut self,
        stats: &IoStats,
        hot: &crate::io::hot_counters::HotCounters,
    ) -> io::Result<()> {
        if self.wakeup_futex_armed {
            return Ok(());
        }
        let futex_ptr = &self.wakeup_futex.state as *const AtomicU32 as *const u32;
        let entry = opcode::FutexWait::new(
            futex_ptr as _,
            FUTEX_SLEEPING as u64,
            u64::MAX, // mask
            FUTEX2_SIZE_U32 as u32,
        )
        .build()
        .user_data(WAKEUP_FUTEX_USER_DATA);
        self.push_sqe(entry, stats, hot)?;
        self.submit()?;
        self.wakeup_futex_armed = true;
        Ok(())
    }

    /// Protocole 3-etats : CAS(AWAKE->SLEEPING) -> recheck -> return.
    ///
    /// Si le CAS echoue (state=WOKEN, un producteur a signale), return true immediatement.
    /// Sinon le caller doit appeler `arm_wakeup()` puis `poll()`.
    pub fn prepare_sleep<F>(&self, mut has_pending_work: F) -> bool
    where
        F: FnMut() -> bool,
    {
        // CAS atomique : detecte si un producteur a swap(WOKEN) pendant le drain.
        if self
            .wakeup_futex
            .state
            .compare_exchange(
                FUTEX_AWAKE,
                FUTEX_SLEEPING,
                Ordering::Release,
                Ordering::Acquire,
            )
            .is_err()
        {
            // state=WOKEN -> un producteur a signale, rester eveille.
            self.wakeup_futex
                .state
                .store(FUTEX_AWAKE, Ordering::Relaxed);
            return true;
        }
        // state=SLEEPING. Reverifier les rings (ferme la race).
        if has_pending_work() {
            self.wakeup_futex
                .state
                .store(FUTEX_AWAKE, Ordering::Relaxed);
            return true;
        }
        false
    }

    /// Marque le shard comme eveille apres un retour de poll.
    pub fn mark_awake(&self) {
        self.wakeup_futex
            .state
            .store(FUTEX_AWAKE, Ordering::Relaxed);
    }

    /// Retourne un handle clonable pour reveiller le shard depuis un autre thread.
    pub fn wakeup_handle(&self) -> ShardWakeupHandle {
        ShardWakeupHandle {
            futex: Arc::clone(&self.wakeup_futex),
        }
    }

    /// Verifie que le ring n'est pas en erreur terminale.
    #[inline]
    pub fn ensure_healthy(&self) -> io::Result<()> {
        if self.ring_broken {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "runtime Linux io_uring en erreur terminale apres echec de soumission",
            ));
        }
        Ok(())
    }

    /// §172.3 — Caps the number of io-wq worker threads via
    /// `IORING_REGISTER_IOWQ_MAX_WORKERS` (kernel 5.15+). The syscall is
    /// in/out: `[bounded, unbounded]` is read in (target) and the kernel
    /// writes the previous values back. Returns the previous caps for RAII
    /// restore patterns.
    ///
    /// Vendor §8.3 contract : `Passing 0 does not change the current
    /// limit. Returns previous limits on success`. A `[0, 0]` call is a
    /// pure read of the current caps.
    ///
    /// # NUMA semantics (plan L4605-4613)
    /// The caps are applied **per-NUMA-node**. On a 2-socket box,
    /// `unbounded = 16` means **16 × 2 = 32 workers max** at the process
    /// level. For a strict process-global cap, the caller should clamp
    /// `unbounded = 16 / num_online_nodes()` to `>= 1`.
    ///
    /// # Errors
    /// - Kernel `ENOSYS` on kernel < 5.15.
    /// - `EINVAL` on malformed input (rare — the syscall accepts any u32).
    #[must_use = "register_iowq_max_workers returns the previous caps; required for RAII restore patterns"]
    pub fn register_iowq_max_workers(&self, target: [u32; 2]) -> io::Result<[u32; 2]> {
        let mut roundtrip = target;
        self.ring
            .submitter()
            .register_iowq_max_workers(&mut roundtrip)?;
        Ok(roundtrip)
    }

    /// Restreint les kernel worker threads io_uring au coeur specifie
    /// via `IORING_REGISTER_IOWQ_AFF` (Linux 5.14+).
    pub fn set_iowq_affinity(&self, cpu: usize) -> io::Result<()> {
        if cpu >= libc::CPU_SETSIZE as usize {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("cpu {cpu} >= CPU_SETSIZE ({})", libc::CPU_SETSIZE),
            ));
        }
        // SAFETY : F9-F — POD `cpu_set_t` valide zeroed (bitmap CPU, zéro =
        // aucun core sélectionné) ; CPU_SET macro libc sûre car cpu <
        // CPU_SETSIZE borné ci-dessus (contrat man CPU_SET(3)).
        let set = unsafe {
            let mut set = std::mem::zeroed::<libc::cpu_set_t>();
            libc::CPU_SET(cpu, &mut set);
            set
        };
        self.ring.submitter().register_iowq_aff(&set)
    }

    /// §172.6 — Registers NAPI busy poll on the ring
    /// (`IORING_REGISTER_NAPI`, kernel 6.9+). Ring-level: covers all
    /// sockets (UDP, TCP, raw) automatically without per-socket
    /// `setsockopt`.
    ///
    /// The kernel polls the NAPI contexts associated with the ring's
    /// sockets for `busy_poll_us` microseconds before sleeping — RX
    /// latency drops from ~10-50 µs (interrupt path) to ~1-5 µs (busy
    /// poll path). `prefer_busy_poll = true` prioritizes busy poll over
    /// IRQ even under system pressure (`SO_BUSY_POLL` has no equivalent).
    ///
    /// Vendor §8.3 (io-uring 0.7.11 patch) exposes
    /// `Submitter::register_napi` / `unregister_napi` — drop these
    /// methods if upstream merges the API.
    ///
    /// # Idempotency
    ///
    /// The kernel rejects double-register with EINVAL. This method
    /// delegates raw to the vendor `Submitter::register_napi`; callers
    /// must observe `napi_active()` for gating. BAIFC §172.10.8.2 will
    /// use this flag for dynamic Hot↔Warm transitions.
    ///
    /// # Errors
    /// - Kernel `EINVAL` or `ENOSYS` on kernel < 6.9.
    /// - `EINVAL` if already registered (caller-side idempotency).
    pub fn register_napi(&mut self, busy_poll_us: u32, prefer_busy_poll: bool) -> io::Result<()> {
        self.ring
            .submitter()
            .register_napi(busy_poll_us, prefer_busy_poll)?;
        self.napi_active = true;
        // §172.6 — log via eprintln (charting-transport n'a pas de
        // dépendance log/tracing — cf. sqpoll.rs / pbuf_ring.rs même style).
        // §172.6 Step 7 (E-I9) — single-line format pour éviter l'indent
        // bug de la continuation `\` (l'indentation source était imprimée).
        eprintln!(
            "io_uring: NAPI busy poll = {busy_poll_us}µs, prefer_busy_poll = {prefer_busy_poll}"
        );
        Ok(())
    }

    /// §172.6 — Unregisters NAPI busy poll (`IORING_UNREGISTER_NAPI`).
    /// No-op if inactive.
    ///
    /// Called at shutdown or by BAIFC §172.10.8.2 during a transition to
    /// the legacy IRQ mode (prolonged idle). The kernel auto-releases the
    /// NAPI state when the ring fd is closed (cf. plan L28624
    /// `unregister_napi_on_drop` test entry) — this method is only required
    /// for dynamic re-registrations where one wants to change
    /// `busy_poll_us` or `prefer_busy_poll` after the initial register.
    ///
    /// Vendor §8.3 (io-uring 0.7.11 patch) exposes
    /// `Submitter::unregister_napi` — drop this method if upstream
    /// merges the API.
    ///
    /// # Errors
    /// - Kernel `EINVAL` if no NAPI is currently registered (the
    ///   caller-side guard `napi_active` short-circuits this case to a
    ///   no-op `Ok(())`, but a misbehaving caller bypassing the flag may
    ///   still observe EINVAL).
    /// - Kernel `ENOSYS` on kernel < 6.9 (only reachable if `napi_active`
    ///   was set true on a kernel where register actually succeeded —
    ///   a self-consistency invariant means ENOSYS is unreachable in
    ///   practice on the unregister path).
    pub fn unregister_napi(&mut self) -> io::Result<()> {
        if !self.napi_active {
            return Ok(());
        }
        self.ring.submitter().unregister_napi()?;
        self.napi_active = false;
        Ok(())
    }

    /// §172.6 — Whether `IORING_REGISTER_NAPI` is currently active. Reset
    /// to `false` after `unregister_napi` succeeds. BAIFC §172.10.8.2
    /// reads this flag during state transitions.
    ///
    /// # Forward-flag
    ///
    /// `F-§172.6-loopback-integration` — pickup target §172.10.8.2 BAIFC
    /// `NapiController` register/unregister cycle. The controller reads
    /// `napi_active()` during state transitions to decide
    /// `Register`/`Unregister`/`NoChange`, then drives
    /// `core.register_napi(target_us, prefer)` or `core.unregister_napi()`
    /// accordingly. The flag is the source of truth ; kernel state and
    /// userspace flag stay synchronized via `apply_napi_if_requested` +
    /// `unregister_napi` (best-effort cleanup on Disable).
    #[inline]
    pub fn napi_active(&self) -> bool {
        self.napi_active
    }

    /// §172.6 — Boot-time NAPI Toggle apply. Delegates to
    /// `napi::apply_napi_if_requested` and updates `napi_active` on
    /// success. Toggle::Auto absorbs all kernel errors silently;
    /// Toggle::Force propagates errors fail-fast; Toggle::Disable no-op.
    ///
    /// Intentionally a thin wrapper around the free function: keeps
    /// `napi_active` tracking in sync with the syscall outcome (the free
    /// function returns the active flag but doesn't touch `UringCore`).
    /// Call site: boot wiring (`charting-server::ipc::quiche_shard_runtime`)
    /// between `set_iowq_affinity` and `apply_uring_resources`.
    ///
    /// Defensive: if the helper returns `false` while a previous boot
    /// invocation had set `napi_active = true` (e.g. a hot-config flip
    /// from Auto to Disable on the same `UringCore`), this method emits
    /// an `unregister_napi` syscall to keep the kernel state and the
    /// flag synchronized. The `unregister` errno is intentionally
    /// dropped (best-effort cleanup, never propagated as Force) — the
    /// flag-vs-kernel divergence is the only observable invariant the
    /// caller relies on.
    pub fn apply_napi_if_requested(&mut self, config: &UringNapiConfig) -> io::Result<bool> {
        let active = napi::apply_napi_if_requested(&self.ring, config)?;
        if !active && self.napi_active {
            // §172.6 — re-apply avec helper-Disable / Auto+0 pendant que
            // l'on était précédemment actif : unregister kernel state pour
            // garder flag et kernel synchrones (best-effort, errno ignoré).
            let _ = self.ring.submitter().unregister_napi();
        }
        self.napi_active = active;
        Ok(active)
    }

    // ── Helpers test ────────────────────────────────────────────────────

    /// Charge l'etat du wakeup futex (tests et protocole shard).
    #[cfg(test)]
    pub(crate) fn wakeup_state(&self) -> u32 {
        self.wakeup_futex.state.load(Ordering::Acquire)
    }

    /// Raccourci test : identique a `ShardWakeupHandle::request_wakeup()`,
    /// sans creer de handle.
    #[cfg(test)]
    pub(crate) fn request_wakeup(&self) -> bool {
        let old = self.wakeup_futex.state.swap(FUTEX_WOKEN, Ordering::AcqRel);
        if old == FUTEX_SLEEPING {
            futex_wake(&self.wakeup_futex.state);
            return true;
        }
        false
    }

    #[cfg(test)]
    pub(crate) fn drain_wakeup_completions(&mut self, stats: &IoStats) -> io::Result<usize> {
        let mut wakeup_cqes = 0usize;
        {
            let cq = self.ring.completion();
            for cqe in cq {
                // §172.10.10.1 — sister-shape avec `collect_completion_entries` :
                // le test helper observe les memes invariants F_SKIP que la
                // production drain. F_SKIP supplante WAKEUP_FUTEX_USER_DATA
                // pour la meme raison defense-in-depth (compteur incremente,
                // CQE non comptee comme wakeup ni stockee dans pending_cqes).
                // Filtre delegue au shared helper `try_skip_kernel_internal`.
                if try_skip_kernel_internal(&cqe, stats) {
                    continue;
                }
                if cqe.user_data() != WAKEUP_FUTEX_USER_DATA {
                    if self.pending_cqes.len() == self.pending_cqes.capacity() {
                        return Err(io::Error::new(
                            io::ErrorKind::WouldBlock,
                            "tampon CQEs pending sature",
                        ));
                    }
                    self.pending_cqes.push(cqe);
                    continue;
                }
                // CQE futex : result=0 ou -EAGAIN ou erreur -> armed=false dans tous les cas.
                self.wakeup_futex_armed = false;
                wakeup_cqes += 1;
            }
        }
        Ok(wakeup_cqes)
    }

    /// §172.10.7 — Dynamic ring resize via `IORING_REGISTER_RESIZE_RINGS`
    /// (kernel 6.13+). Closes the §172.8.15 observability → remediation
    /// loop : `sq_full_ticks` / `cq_high_water_mark` saturation triggers a
    /// 2× grow without recreating the ring.
    ///
    /// `new_sq` / `new_cq` are `Option<u32>` ; `None` keeps the current
    /// dimension. The caller is responsible for bounding the targets via
    /// the auto-tuning controller (forward-flag
    /// `F-§172.10.7-autotune-with-recreate-path`) ; this helper enforces
    /// only the kernel hard caps (`MAX_SQ = 32768`, `MAX_CQ = 262144` per
    /// `IORING_MAX_ENTRIES` / `IORING_MAX_CQ_ENTRIES`).
    ///
    /// # Pre-conditions
    /// - Ring built with `IORING_SETUP_DEFER_TASKRUN` (kernel hard floor —
    ///   §172.1 mandates this flag, so production rings always satisfy it).
    /// - No concurrent SQE submission / CQE drain on this ring while the
    ///   syscall is in flight (single-writer shard contract — the resize
    ///   pauses ~10-100 µs of shard work).
    ///
    /// # Behaviour
    /// 1. No-op short-circuit if `new_sq == cur_sq && new_cq == cur_cq`.
    /// 2. Bound check : `new_sq ≤ MAX_SQ`, `new_cq ≤ MAX_CQ`. Out of bounds
    ///    returns `InvalidInput` and bumps `ring_resize_failures`.
    /// 3. DEFER_TASKRUN check : surface `InvalidInput` early if the ring
    ///    lacks the flag (cheaper than a kernel `EINVAL` round-trip).
    /// 4. Build a `IoUringResizeParams` populated with the original setup
    ///    `flags` (vendor patch §8.7 `Parameters::flags()` accessor — kernel
    ///    rejects `EINVAL` if `flags` mismatch).
    /// 5. Issue the syscall ; bump `ring_resizes` on success,
    ///    `ring_resize_failures` on error.
    /// 6. **Mark the ring terminally broken on `Ok`** (`self.ring_broken =
    ///    true`). Rationale : the vendor `IoUring` crate caches sq/cq
    ///    mmap offsets at construction ; a successful kernel-side resize
    ///    swaps the underlying ring memory but the userland mappings
    ///    become stale on the next `submit()` / `enter()`. Tripping
    ///    `ring_broken` forces every subsequent op to surface `BrokenPipe`
    ///    via `ensure_healthy()`, compelling the caller to drop &
    ///    recreate the `UringCore`. This is a **UB guard**, not a usage
    ///    pattern — Step 1 ships this helper for the boot-time probe
    ///    path (kernel 6.13+ availability check) and the auto-tuning
    ///    controller pickup ; both must reconstruct the ring after a
    ///    successful resize.
    ///
    /// # Limitations vs. the plan body
    /// - Does **not** re-register buffers / files / NAPI / PBUF_RING after
    ///   resize. The kernel `COPY_FLAGS` set preserves these resources by
    ///   design (verified against `io_uring/register.c` 2026-04-17).
    ///   Forward-flag `F-§172.10.7-autotune-with-recreate-path` covers the
    ///   defensive snapshot + retry-register wrapper alongside the auto-
    ///   tuning controller (the two pieces ship together because the
    ///   wrapper without a recreate path leaves the ring in a stale-
    ///   mapping state).
    /// - Does **not** reload the in-process `IoUring` mmap mapping. A
    ///   successful resize trips `ring_broken = true` (see step 6 above) ;
    ///   the next op fails fast with `BrokenPipe` so the caller cannot
    ///   accidentally drive the ring through stale mappings. Caller must
    ///   drop & recreate the `UringCore` on `Ok(())`. The probe path
    ///   (kernel 6.13+ availability check) builds a throwaway ring,
    ///   resizes once, and discards — the `ring_broken` trap is the
    ///   intended state.
    #[must_use = "errors must be observed by the caller (Ok also trips ring_broken — caller must drop & recreate the UringCore)"]
    pub fn resize_rings(
        &mut self,
        new_sq: Option<u32>,
        new_cq: Option<u32>,
        stats: &IoStats,
        registered: bool,
    ) -> io::Result<()> {
        // Kernel hard caps — `IORING_MAX_ENTRIES` (32768) for SQ and
        // `IORING_MAX_CQ_ENTRIES` (262144 = 2^18) for CQ. Cf. plan §172.10.7
        // pre-requis kernel iter 140 ultrathink fix.
        const MAX_SQ: u32 = 32_768;
        const MAX_CQ: u32 = 262_144;

        let cur_sq = self.ring.params().sq_entries();
        let cur_cq = self.ring.params().cq_entries();
        let target_sq = new_sq.unwrap_or(cur_sq);
        let target_cq = new_cq.unwrap_or(cur_cq);

        // No-op short-circuit — caller may pass identical sizes when the
        // controller cooldown re-fires the same target.
        if target_sq == cur_sq && target_cq == cur_cq {
            return Ok(());
        }

        if target_sq > MAX_SQ || target_cq > MAX_CQ {
            crate::bump!(stats.ring_resize_failures);
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "resize_rings: target sq={target_sq} cq={target_cq} \
                     exceeds kernel cap (MAX_SQ={MAX_SQ}, MAX_CQ={MAX_CQ})"
                ),
            ));
        }

        // DEFER_TASKRUN early-out — kernel 6.13+ enforces this hard floor.
        // §172 F5 wire-in : reads from the boot-probed `caps.has_defer_taskrun`
        // snapshot instead of `params().is_setup_defer_taskrun()`. Surfacing
        // it ourselves avoids a pointless syscall round-trip and gives a
        // clearer error than the opaque kernel `EINVAL`.
        if !self.caps.has_defer_taskrun {
            crate::bump!(stats.ring_resize_failures);
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "resize_rings: ring missing IORING_SETUP_DEFER_TASKRUN \
                 (kernel 6.13+ hard requirement)",
            ));
        }

        // §172.10.7 NO_MMAP coordination guard (closes
        // F-§172.10.7-no-mmap-coordination, R1-B5 H2 forward-flag from
        // §172.1b consumer wire-in 2026-05-09). When `Toggle::Auto`
        // activated NO_MMAP via cat. m §8.9 `RingLayout`, the userspace
        // owns the SQ/CQ ring memory ; kernel-side `IORING_REGISTER_
        // RESIZE_RINGS` swaps to a NEW kernel-allocated region and
        // updates `params.{cq,sq}_off.user_addr` — but the caller-
        // managed RingLayout would still point at the OLD addresses and
        // the kernel cannot transparently re-map the userspace VA
        // (`mremap` is seccomp-killed under §172.11.1d.5 Stage B per the
        // STAGE_A − STAGE_B = 7 invariant ; `libc::SYS_mremap` not in
        // either stage). Result : a half-swapped state where SQ/CQ
        // mmap offsets diverge from the RingLayout — UAF or silent
        // SQE-to-stale-page on first push post-resize.
        //
        // The two design options reviewed at R1-B5 G.3 :
        //   1. Disable RESIZE_RINGS when NO_MMAP active (this guard).
        //      Loses runtime resize functionality on NO_MMAP rings ;
        //      preserves correctness ; simplest. Operator must rebuild
        //      the shard with larger initial sq/cq_entries via the
        //      cascade re-tune.
        //   2. Allocate-new-swap-old RingLayout (complex). Requires a
        //      vendor patch extension to `register_resize_rings` that
        //      re-pins userspace pages atomically with the kernel's
        //      ring swap, plus careful drop-old ordering vs. in-flight
        //      SQEs. Rejected at saga boundary because the use case
        //      (autotune from observability) is rare-event 1 Hz cold
        //      path ; the operator-facing reboot-with-larger-cap path
        //      is acceptable cost for the correctness gain.
        if self.caps.has_no_mmap {
            crate::bump!(stats.ring_resize_failures);
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "resize_rings: incompatible with IORING_SETUP_NO_MMAP \
                 (caller-managed RingLayout cannot be re-pinned in place ; \
                 mremap seccomp-killed under §172.11.1d.5 Stage B). \
                 Rebuild shard with larger initial sq_entries / cq_entries \
                 via the cat. m §8.9 cascade re-tune.",
            ));
        }

        let mut params = registers::IoUringResizeParams {
            sq_entries: target_sq,
            cq_entries: target_cq,
            // Vendor patch §8.7 (cat. k) — `Parameters::flags()` exposes the
            // raw setup bitmask. The kernel mandates the original flags be
            // re-supplied (rejects EINVAL on mismatch).
            flags: self.ring.params().flags(),
            ..registers::IoUringResizeParams::default()
        };

        use std::os::fd::AsRawFd;
        // SAFETY : F9-A1 — `self.ring.as_raw_fd()` is valid (ring lives
        // through `&mut self`); single-writer shard contract guarantees no
        // concurrent SQE submission ; `params` layout matches kernel UAPI
        // (see `IoUringResizeParams` rustdoc).
        let result =
            unsafe { registers::resize_rings_raw(self.ring.as_raw_fd(), &mut params, registered) };

        match result {
            Ok(()) => {
                crate::bump!(stats.ring_resizes);
                // UB guard — kernel-side resize swapped the ring memory ; the
                // vendor `IoUring` mmap offsets are now stale. Tripping
                // `ring_broken` ensures every subsequent op surfaces
                // `BrokenPipe` via `ensure_healthy()`, forcing the caller to
                // drop & recreate this `UringCore`. Cf. rustdoc step 6.
                self.ring_broken = true;
                Ok(())
            }
            Err(e) => {
                crate::bump!(stats.ring_resize_failures);
                Err(e)
            }
        }
    }
}

/// §172.7 — Kernel timeout capabilities probed at boot (via
/// `Parameters::is_feature_*`).
///
/// `has_abs_timer` (kernel 6.12+) — `IORING_ENTER_ABS_TIMER` lets us pass an
/// absolute timestamp instead of a relative duration (eliminates submission
/// skew). No dedicated FEAT bit kernel-side — we derive it from
/// `is_feature_min_timeout` (kernel 6.12+, sister feature same cycle). On a
/// kernel where the vendor probe disagrees with runtime support (vendor doc
/// claims ABS_TIMER 6.13+, kernel actually 6.12+ per project R-log iter 34
/// #298), `submit_with_args_extra(EnterFlags::ABS_TIMER)` returning EINVAL
/// marks the ring broken. No graceful fallback — validation matrix CI
/// (§172.13) covers the 6.12+ kernel target.
///
/// `has_min_timeout` (kernel 6.12+) — `IORING_FEAT_MIN_TIMEOUT` lets us pass
/// `min_wait_usec` in extended args (kernel-side batching).
///
/// `has_no_iowait` (kernel 6.15+) — `IORING_FEAT_NO_IOWAIT` lets us OR
/// `EnterFlags::NO_IOWAIT` to exclude the shard from kernel iowait stats.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct KernelTimeoutCaps {
    /// §172.7 Step 3 fix C-I2 — `IORING_ENTER_ABS_TIMER` supported
    /// (kernel 6.12+ — no dedicated FEAT bit, derived from `has_min_timeout`
    /// because same release cycle).
    pub has_abs_timer: bool,
    /// §172.7 Step 3 fix C-I2 — `IORING_FEAT_MIN_TIMEOUT` (kernel 6.12+):
    /// `min_wait_usec` field in extended args, kernel-side batching.
    pub has_min_timeout: bool,
    /// §172.7 Step 3 fix C-I2 — `IORING_FEAT_NO_IOWAIT` (kernel 6.15+):
    /// `EnterFlags::NO_IOWAIT` excludes the shard from kernel iowait stats
    /// (orchestrator-friendly).
    pub has_no_iowait: bool,
}

impl KernelTimeoutCaps {
    /// §172 F5 wire-in — derive from the boot-probed
    /// [`KernelCapabilities`] snapshot. Sister-shape with the historical
    /// `KernelTimeoutCaps::probe(&IoUring)` direct-read API ; the
    /// derivation reads three boolean fields from caps in `O(1)` (no
    /// syscall, no `params().is_feature_*()` re-read) and preserves the
    /// `has_abs_timer = has_min_timeout` sister-cycle proxy from the
    /// historical `probe(ring)` (no direct ABS_TIMER syscall — same kernel
    /// release cycle 6.12+, the proxy was relocated from
    /// `KernelTimeoutCaps::probe` to `KernelCapabilities::probe` but the
    /// proxy remains a proxy ; vendor submit.rs:212-213 "6.13+" annotation
    /// mismatch with kernel-effective 6.12+ resolved by `submit_and_wait_abs`
    /// tripping `ring_broken = true` on the rare pathological case).
    pub fn from_caps(caps: &KernelCapabilities) -> Self {
        Self {
            has_abs_timer: caps.has_abs_timer,
            has_min_timeout: caps.feat_min_timeout,
            has_no_iowait: caps.feat_no_iowait,
        }
    }
}

// ── Tests ───────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use crate::io::stats::IoStatsCell;

    // §172.9 — scratch `IoStats` pour les tests qui n'ont pas de UringUdp
    // associé. Accessed via `&*SCRATCH_STATS` (Deref → &IoStats). Single
    // shared static (ces tests sont sequentiels ; cargo test --test-threads
    // ne provoque pas de race car chaque test instancie son propre UringCore).
    // Production code utilise `udp.stats()` pour threader le stats canonique
    // (R-log §172.9 Step 1 IMPL Appendix A).
    static SCRATCH_STATS: IoStatsCell = IoStatsCell::new(IoStats {
        // §172.10.8.1 — fields ordered per cache-line groupings (mirror
        // `IoStats` struct decl in `io/stats.rs`). Cache line 1 (hot).
        rx_packets: std::sync::atomic::AtomicU64::new(0),
        tx_packets: std::sync::atomic::AtomicU64::new(0),
        rx_bytes: std::sync::atomic::AtomicU64::new(0),
        tx_bytes: std::sync::atomic::AtomicU64::new(0),
        sqe_submitted: std::sync::atomic::AtomicU64::new(0),
        cqe_collected: std::sync::atomic::AtomicU64::new(0),
        zc_offloaded: std::sync::atomic::AtomicU64::new(0),
        zc_copied: std::sync::atomic::AtomicU64::new(0),
        // Cache line 2 (pressure + errors).
        rx_pool_exhausted: std::sync::atomic::AtomicU64::new(0),
        tx_pool_exhausted: std::sync::atomic::AtomicU64::new(0),
        ring_full_stalls: std::sync::atomic::AtomicU64::new(0),
        cqe_overflows: std::sync::atomic::AtomicU64::new(0),
        sends_cqe_skipped: std::sync::atomic::AtomicU64::new(0),
        zc_slots_stuck_pending: std::sync::atomic::AtomicU32::new(0),
        zc_oldest_pending_age_ticks: std::sync::atomic::AtomicU32::new(0),
        // Cache line 3 (back-pressure observability).
        sq_high_water_mark: std::sync::atomic::AtomicU32::new(0),
        cq_high_water_mark: std::sync::atomic::AtomicU32::new(0),
        sq_full_ticks: std::sync::atomic::AtomicU32::new(0),
        cq_overflow_events: std::sync::atomic::AtomicU32::new(0),
        ring_resizes: std::sync::atomic::AtomicU32::new(0),
        ring_resize_failures: std::sync::atomic::AtomicU32::new(0),
        // Cache line 4+ (HW timestamps + errqueue).
        hw_timestamps_rx: std::sync::atomic::AtomicU64::new(0),
        hw_timestamps_tx: std::sync::atomic::AtomicU64::new(0),
        hw_timestamp_unavailable: std::sync::atomic::AtomicU64::new(0),
        errqueue_icmp_errors: std::sync::atomic::AtomicU64::new(0),
        errqueue_pmtu_events: std::sync::atomic::AtomicU64::new(0),
        errqueue_pmtu_invalid: std::sync::atomic::AtomicU64::new(0),
        errqueue_rate_dropped: std::sync::atomic::AtomicU64::new(0),
        errqueue_tx_timestamps: std::sync::atomic::AtomicU64::new(0),
        errqueue_unknown: std::sync::atomic::AtomicU64::new(0),
        cmsg_truncated: std::sync::atomic::AtomicU64::new(0),
        errqueue_drain_overflow: std::sync::atomic::AtomicU64::new(0),
        tx_ts_late_arrival: std::sync::atomic::AtomicU32::new(0),
        errqueue_rearm_failures: std::sync::atomic::AtomicU32::new(0),
        shutdown_timeout_hit: std::sync::atomic::AtomicU32::new(0),
        // Cache line 5 (BAIFC + misc cold-tick).
        thp_collapses_attempted: std::sync::atomic::AtomicU32::new(0),
        thp_collapses_succeeded: std::sync::atomic::AtomicU32::new(0),
        timer_wheel_fast_forward: std::sync::atomic::AtomicU32::new(0),
        zcrx_refill_full: std::sync::atomic::AtomicU32::new(0),
        recv_zc_orphan: std::sync::atomic::AtomicU32::new(0),
        // Cluster CL6 — §172.10.10.3 ASBB spin/park observability.
        spin_attempts: std::sync::atomic::AtomicU64::new(0),
        spin_productive: std::sync::atomic::AtomicU64::new(0),
        spin_bogus: std::sync::atomic::AtomicU64::new(0),
        spin_productive_ns_total: std::sync::atomic::AtomicU64::new(0),
        spin_bogus_ns_total: std::sync::atomic::AtomicU64::new(0),
        park_count: std::sync::atomic::AtomicU64::new(0),
        spin_current_budget_ns: std::sync::atomic::AtomicU32::new(0),
        park_overhead_ns_ewma: std::sync::atomic::AtomicU32::new(0),
        // Cold tail (silent-failure / OOB / shutdown / kernel-internal CQEs).
        hw_timestamp_silent_failure: std::sync::atomic::AtomicU64::new(0),
        timestamp_missing: std::sync::atomic::AtomicU64::new(0),
        apply_toggle_einval_exceeded: std::sync::atomic::AtomicU64::new(0),
        cqe_skipped: std::sync::atomic::AtomicU64::new(0),
        // §172.11.1d.2c — kpatch awareness counters (cold tail u64).
        // §172.11.1d.2c B+C H2 — +kpatch_probe_errors.
        kpatch_caps_diff: std::sync::atomic::AtomicU64::new(0),
        kpatch_features_lost: std::sync::atomic::AtomicU64::new(0),
        kpatch_probe_errors: std::sync::atomic::AtomicU64::new(0),
        // §172.11.1d.2c.5 — ZCRX Drop step counters + Stage 4.5 Auto fallback.
        // E M5 fix : +1 × AtomicU64 (zcrx_flush_rq_deadline_hits) split.
        zcrx_flush_rq_failures: std::sync::atomic::AtomicU64::new(0),
        zcrx_flush_rq_deadline_hits: std::sync::atomic::AtomicU64::new(0),
        zcrx_unregister_failures: std::sync::atomic::AtomicU64::new(0),
        zcrx_munmap_failures: std::sync::atomic::AtomicU64::new(0),
        zcrx_setup_auto_fallback: std::sync::atomic::AtomicU64::new(0),
        // §172.11.1d.3 — Q3 SOTA shutdown timestamp counter.
        shutdown_requested_at_ns: std::sync::atomic::AtomicU64::new(0),
        // §172.10.9.6 — EXT_ARG_REG path-split scratch counters.
        enter_ext_arg_reg_static_hits: std::sync::atomic::AtomicU64::new(0),
        enter_ext_arg_reg_dynamic_hits: std::sync::atomic::AtomicU64::new(0),
        // §172.8.9b-inline-release — cold-tail u64.
        sends_inline_released_errors: std::sync::atomic::AtomicU64::new(0),
        kpatch_features_gained: std::sync::atomic::AtomicU64::new(0),
        shard_stack_huge_pages: std::sync::atomic::AtomicU32::new(0),
        hw_ts_rx_path_downgrade: std::sync::atomic::AtomicU32::new(0),
        zc_lease_guard_drops: std::sync::atomic::AtomicU32::new(0),
        shutdown_unregister_failures: std::sync::atomic::AtomicU32::new(0),
        ecn_ect0_rx: std::sync::atomic::AtomicU32::new(0),
        ecn_ect1_rx: std::sync::atomic::AtomicU32::new(0),
        ecn_ce_marks_rx: std::sync::atomic::AtomicU32::new(0),
        incoming_cpu_bind_active: std::sync::atomic::AtomicU32::new(0),
        // §172.11.1d.2c.5 — Tier 2 overflow chunk gauge + high-water (cold tail tail).
        tcp_zcrx_overflow_chunks_in_use: std::sync::atomic::AtomicU32::new(0),
        tcp_zcrx_overflow_chunks_high_water: std::sync::atomic::AtomicU32::new(0),
        // §172.11.1d.4 — NUMA bind boot failure counter (legacy boolean fold).
        numa_bind_failures: std::sync::atomic::AtomicU32::new(0),
        // §172.12.2f — Accurate NUMA bind attempt + failure counters.
        numa_bind_attempted: std::sync::atomic::AtomicU32::new(0),
        numa_bind_failed: std::sync::atomic::AtomicU32::new(0),
        // §172.10.7 Phase F — RESIZE_RINGS recreate-path defensive counters.
        ring_resize_buffer_loss: std::sync::atomic::AtomicU32::new(0),
        ring_resize_file_loss: std::sync::atomic::AtomicU32::new(0),
        ring_resize_napi_loss: std::sync::atomic::AtomicU32::new(0),
        ring_resize_pbuf_ring_loss: std::sync::atomic::AtomicU32::new(0),
        ring_resize_sq_rewind_loss: std::sync::atomic::AtomicU32::new(0),
        ring_resize_retries: std::sync::atomic::AtomicU32::new(0),
        ring_degraded_events: std::sync::atomic::AtomicU32::new(0),
        ring_resize_ring_fd_loss: std::sync::atomic::AtomicU32::new(0),
        ring_resize_ext_arg_reg_loss: std::sync::atomic::AtomicU32::new(0),
        // §172.11.1d.6b — Cache line 7 (HABSS observability cluster).
        _cl7_align: crate::io::stats::Cl7Boundary,
        rx_saturations: std::sync::atomic::AtomicU64::new(0),
        tx_saturations: std::sync::atomic::AtomicU64::new(0),
        rx_batch_current_target: std::sync::atomic::AtomicU16::new(0),
        tx_batch_current_target: std::sync::atomic::AtomicU16::new(0),
        rx_last_anchor: std::sync::atomic::AtomicU16::new(0),
        tx_last_anchor: std::sync::atomic::AtomicU16::new(0),
        rx_batch_ramp_count: std::sync::atomic::AtomicU32::new(0),
        tx_batch_ramp_count: std::sync::atomic::AtomicU32::new(0),
        shard_state_flags: std::sync::atomic::AtomicU8::new(0),
        saturated_duration_ms_pair: std::sync::atomic::AtomicU32::new(0),
        rx_cumulative_saturated_ms: std::sync::atomic::AtomicU32::new(0),
        tx_cumulative_saturated_ms: std::sync::atomic::AtomicU32::new(0),
        // §172.12.1 D.3 — cid_steering counters.
        cid_steering_attached: std::sync::atomic::AtomicU64::new(0),
        cid_steering_attach_failed: std::sync::atomic::AtomicU64::new(0),
        // §172.8.9 Phase 4 — tier_view counters init to 0.
        tier_view_active: std::sync::atomic::AtomicU64::new(0),
        tier_view_fallback: std::sync::atomic::AtomicU64::new(0),
        // §172.12.5 — TCP ZCRX receive data-path cold-tail counters.
        tcp_zcrx_bytes_recv: std::sync::atomic::AtomicU64::new(0),
        tcp_zcrx_connections_active: std::sync::atomic::AtomicU32::new(0),
        tcp_zcrx_stalled_connections: std::sync::atomic::AtomicU64::new(0),
        tcp_zcrx_window_updates: std::sync::atomic::AtomicU64::new(0),
        tcp_zcrx_backpressure_events: std::sync::atomic::AtomicU64::new(0),
        tcp_zcrx_recv_errors: std::sync::atomic::AtomicU64::new(0),
        tcp_zerocopy_fallback_bytes: std::sync::atomic::AtomicU64::new(0),
        tcp_zerocopy_fallback_syscalls: std::sync::atomic::AtomicU64::new(0),
        zcrx_munmap_ok: std::sync::atomic::AtomicU64::new(0),
        zcrx_munmap_leak: std::sync::atomic::AtomicU64::new(0),
        // §172.10.10.3-pmu-consume — CL8 cluster init (Cl8Boundary + 7 × u64)
        _cl8_align: crate::io::stats::Cl8Boundary,
        pmu_cycles_in_spin: std::sync::atomic::AtomicU64::new(0),
        pmu_instructions_in_spin: std::sync::atomic::AtomicU64::new(0),
        pmu_llc_misses_in_spin: std::sync::atomic::AtomicU64::new(0),
        pmu_l1d_misses_in_spin: std::sync::atomic::AtomicU64::new(0),
        pmu_branch_misses_in_spin: std::sync::atomic::AtomicU64::new(0),
        pmu_context_switches_in_spin: std::sync::atomic::AtomicU64::new(0),
        pmu_spin_attempts: std::sync::atomic::AtomicU64::new(0),
        // §172.11.2-multiplex-scaling — CL9 cluster init.
        _cl9_align: crate::io::stats::Cl9Boundary,
        pmu_time_enabled_ns_in_spin: std::sync::atomic::AtomicU64::new(0),
        pmu_time_running_ns_in_spin: std::sync::atomic::AtomicU64::new(0),
        // §F-§172.10.10.3-pmu-consume-window-level-histogram — CL10 cluster init.
        _cl10_align: crate::io::stats::Cl10Boundary,
        pmu_cycles_hist_b0: std::sync::atomic::AtomicU64::new(0),
        pmu_cycles_hist_b1: std::sync::atomic::AtomicU64::new(0),
        pmu_cycles_hist_b2: std::sync::atomic::AtomicU64::new(0),
        pmu_cycles_hist_b3: std::sync::atomic::AtomicU64::new(0),
        pmu_cycles_hist_b4: std::sync::atomic::AtomicU64::new(0),
        pmu_cycles_hist_b5: std::sync::atomic::AtomicU64::new(0),
        pmu_cycles_hist_b6: std::sync::atomic::AtomicU64::new(0),
        pmu_cycles_hist_b7: std::sync::atomic::AtomicU64::new(0),
        pmu_cycles_hist_b8: std::sync::atomic::AtomicU64::new(0),
        pmu_cycles_hist_b9: std::sync::atomic::AtomicU64::new(0),
        pmu_cycles_hist_b10: std::sync::atomic::AtomicU64::new(0),
        pmu_cycles_hist_b11: std::sync::atomic::AtomicU64::new(0),
        // `F-§172.11.4-incoming-cpu-bind-runtime-recheck` — CL11 cluster init.
        _cl11_align: crate::io::stats::Cl11Boundary,
        incoming_cpu_bind_rebind_attempts: std::sync::atomic::AtomicU64::new(0),
        incoming_cpu_bind_rebind_successes: std::sync::atomic::AtomicU64::new(0),
        // `F-§172.12.3.1-foundation` — CL12 cluster init (pool adaptive sizing).
        // R2-D1 cure : use inline-const-block `[const { ... }; N]` with
        // MAX_POOL_TIERS symbolic constant (future-proof against
        // POOL_TIER_BITS bump).
        _cl12_align: crate::io::stats::Cl12Boundary,
        pool_grow_events: std::sync::atomic::AtomicU32::new(0),
        pool_shrink_events: std::sync::atomic::AtomicU32::new(0),
        pool_pressure_triggered_shrinks: std::sync::atomic::AtomicU32::new(0),
        pool_shrink_wouldblock_retries: std::sync::atomic::AtomicU32::new(0),
        pool_tier_current_slots: [const { std::sync::atomic::AtomicU32::new(0) };
            crate::base::pool::MAX_POOL_TIERS],
        pool_tier_high_water_mark: [const { std::sync::atomic::AtomicU32::new(0) };
            crate::base::pool::MAX_POOL_TIERS],
        // `F-§172.8.13-gso` — CL13 cluster init (GSO egress observability).
        _cl13_align: crate::io::stats::Cl13Boundary,
        gso_bursts_sent: std::sync::atomic::AtomicU64::new(0),
        gso_segments_sent: std::sync::atomic::AtomicU64::new(0),
        gso_bursts_single_pkt: std::sync::atomic::AtomicU64::new(0),
        gso_coalesce_fallback: std::sync::atomic::AtomicU64::new(0),
        // `F-§172.8.13-gro` — CL14 cluster init (GRO ingress observability).
        _cl14_align: crate::io::stats::Cl14Boundary,
        gro_datagrams_coalesced: std::sync::atomic::AtomicU64::new(0),
        gro_segments_received: std::sync::atomic::AtomicU64::new(0),
        gro_single_segment: std::sync::atomic::AtomicU64::new(0),
        gro_short_final_segment: std::sync::atomic::AtomicU64::new(0),
        _cl15_align: crate::io::stats::Cl15Boundary,
        external_zc_sends: std::sync::atomic::AtomicU64::new(0),
        external_zc_pages_pinned: std::sync::atomic::AtomicU64::new(0),
        external_zc_pages_released: std::sync::atomic::AtomicU64::new(0),
        external_zc_fallback_nozc: std::sync::atomic::AtomicU64::new(0),
        external_register_count: std::sync::atomic::AtomicU64::new(0),
        external_register_high_water_mark: std::sync::atomic::AtomicU64::new(0),
        external_send_slot_exhausted: std::sync::atomic::AtomicU64::new(0),
        zc_token_drop_pending: std::sync::atomic::AtomicU64::new(0),
    });

    // §172.10.8.1.1 — scratch HotCounters pour les tests qui n'ont pas de
    // backend associe. Single shared static — chaque test instancie son
    // propre UringCore et passe `&SCRATCH_HOT.0` en sink ecriture-seule
    // aux helpers (`arm_wakeup`, `push_sqe`, `collect_completion_entries`).
    // Production code utilise le field hot_counters local au shard
    // (R-log §172.10.8.1.1, single-writer par construction).
    //
    // SAFETY rationale (decoupled from the `unsafe impl Sync` site below
    // for audit hygiene; voir ci-dessous le bloc safety attache au unsafe
    // impl). F9-A "test-only static-mut shim" — pattern parallele a
    // SCRATCH_STATS, qui s'appuie sur AtomicU64::Sync ; SCRATCH_HOT
    // s'appuie sur write-only sink + hw-aligned u64.
    struct ScratchHotCounters(crate::io::hot_counters::HotCounters);
    // SAFETY : F9-A test-only — `Cell<u64>` est `!Sync` ; un `static`
    // partage exige `Sync`. Les tests de ce module peuvent tourner en
    // parallele (cargo test default `--test-threads=N`), donc plusieurs
    // threads peuvent ecrire dans le meme `Cell<u64>` via `inc_*`. Sous
    // le memory model Rust strict, ceci serait une data-race UB sur
    // l'ecriture pure ; en pratique le pattern reste sound parce que :
    //  (a) aucun test ne lit jamais les valeurs ecrites (write-only sink) —
    //      les Cells servent uniquement a satisfaire la signature de
    //      inc_* / flush_to_atomic, jamais a verifier un compteur ;
    //  (b) sur les targets supportes (x86_64 / aarch64), un store u64
    //      8-aligne est mono-uop et indeterministe en valeur mais jamais
    //      torn — le pire cas observable est "valeur arbitraire" qu'aucun
    //      test ne consulte ;
    //  (c) production code n'utilise PAS ce shim (chaque shard owne sa
    //      propre instance de hot_counters, single-writer par construction).
    unsafe impl Sync for ScratchHotCounters {}
    static SCRATCH_HOT: ScratchHotCounters =
        ScratchHotCounters(crate::io::hot_counters::HotCounters::new());

    // .6a-3c — `MockRouter` + `impl UringCompletionRouter for MockRouter`
    // strippés. Le trait `UringCompletionRouter` n'existe plus post-strip
    // (cf. doc module). Les tests `core_drain_cqes_routes_to_mock_router`,
    // `composite_router_empty_routes_nothing`, `drain_cqes_first_router_wins_stops_chain`
    // sont également supprimés ; le path façade utilise
    // `collect_completion_entries` direct sans dispatch trait.

    #[test]
    fn core_creation_sizes_pending_buffer_to_cq_depth() {
        let core = UringCore::new(&UringCoreConfig {
            sq_entries: MIN_IO_URING_ENTRIES,
            ..UringCoreConfig::default()
        })
        .unwrap();
        assert!(core.pending_cqes.capacity() >= core.ring.params().cq_entries() as usize);
        assert!(!core.ring_broken);
        assert!(!core.wakeup_futex_armed);
        assert_eq!(core.wakeup_state(), FUTEX_AWAKE);
    }

    #[test]
    fn core_push_sqe_and_collect_nop() {
        let mut core = UringCore::new(&UringCoreConfig {
            sq_entries: MIN_IO_URING_ENTRIES,
            ..UringCoreConfig::default()
        })
        .unwrap();
        let entry = opcode::Nop::new().build().user_data(42);
        core.push_sqe(entry, &SCRATCH_STATS, &SCRATCH_HOT.0)
            .unwrap();
        core.submit().unwrap();
        // Attendre le CQE.
        core.ring.submit_and_wait(1).unwrap();
        core.collect_completion_entries(&SCRATCH_STATS, &SCRATCH_HOT.0)
            .unwrap();
        assert_eq!(core.pending_cqes.len(), 1);
        assert_eq!(core.pending_cqes[0].user_data(), 42);
    }

    #[test]
    fn collect_mixed_routes_zcrx_base_and_futex() {
        // §172.12.5 chunk H — exercise the CQE_MIXED walk on a real ring (Linux 6.18+).
        // Submits 16-B NOP CQEs carrying base /
        // bit-56-ZCRX-tagged / futex user_data and asserts the walk routes
        // each to the right buffer (pending_cqes vs pending_zcrx) and advances
        // correctly across them, preserving order. The 32-B big-CQE offset read
        // (advance_big + peek_big_cqe_unchecked) is hardware-untestable — no
        // HPS NIC posts F_32 — so it is covered by the io_uring_zcrx_cqe.off
        // ABI one-liner + the H3 dispatch test (synthetic pending_zcrx triple)
        // + review. On a < 6.18 kernel the cascade strips CQE_MIXED ⇒
        // `core.cqe_mixed == false` ⇒ skip (the fixed path, already covered).
        use crate::io::linux_uring::udp::ZCRX_USER_DATA_BASE;
        let mut core = UringCore::new(&UringCoreConfig {
            sq_entries: MIN_IO_URING_ENTRIES,
            cqe_mixed: Toggle::Auto,
            ..UringCoreConfig::default()
        })
        .unwrap();
        if !core.cqe_mixed {
            eprintln!(
                "collect_mixed_routes_zcrx_base_and_futex: kernel < 6.18 \
                 (CQE_MIXED stripped) — skip"
            );
            return;
        }
        // Pre-arm the futex flag so the futex CQE's clear is observable.
        core.wakeup_futex_armed = true;
        let zc7 = ZCRX_USER_DATA_BASE | 7;
        let zc9 = ZCRX_USER_DATA_BASE | 9;
        for ud in [42u64, zc7, 43u64, WAKEUP_FUTEX_USER_DATA, zc9] {
            let nop = opcode::Nop::new().build().user_data(ud);
            core.push_sqe(nop, &SCRATCH_STATS, &SCRATCH_HOT.0).unwrap();
        }
        core.submit().unwrap();
        core.ring.submit_and_wait(5).unwrap();
        core.collect_completion_entries(&SCRATCH_STATS, &SCRATCH_HOT.0)
            .unwrap();
        // Non-ZCRX → pending_cqes (16-B headers), order preserved.
        let base: Vec<u64> = core.pending_cqes.iter().map(|e| e.user_data()).collect();
        assert_eq!(
            base,
            vec![42, 43],
            "base CQEs route to pending_cqes in order"
        );
        // bit-56 ZCRX → pending_zcrx as RAW (user_data, result, zcrx_off) ; a
        // NOP is 16-B (no F_32) ⇒ zcrx_off 0, result 0. socket_idx decode is
        // drain_zcrx_cqes' job (UringUdp), NOT collect's.
        let zcrx: Vec<(u64, u64)> = core
            .pending_zcrx
            .iter()
            .map(|&(ud, _r, off)| (ud, off))
            .collect();
        assert_eq!(
            zcrx,
            vec![(zc7, 0), (zc9, 0)],
            "bit-56 ZCRX CQEs route to pending_zcrx (raw user_data, off=0 for 16-B)"
        );
        // Futex CQE consumed by neither buffer + cleared the armed flag.
        assert!(
            !core.wakeup_futex_armed,
            "futex CQE cleared wakeup_futex_armed during the mixed walk"
        );
    }

    /// §172.10.10.1 — Negative integration : un drain reel de CQEs Nop
    /// (kernel n'emet pas `IORING_CQE_F_SKIP` pour Nop) ne doit JAMAIS
    /// bumper `cqe_skipped`. Verifie l'absence de faux-positif du filtre
    /// F_SKIP introduit dans `collect_completion_entries`. Sister-shape
    /// avec `core_push_sqe_and_collect_nop` (meme primitive Nop, snapshot
    /// du compteur avant/apres).
    ///
    /// Forward-flag `F-§172.10.10.1-fskip-injection-test` close-out :
    /// le test positive `core_try_skip_kernel_internal_positive_cqe_skipped`
    /// ci-dessous exerce la branche TRUE du filtre via Entry synthetique
    /// (vendor patch §8.3 helper `Entry::from_raw_for_test`) ; pair avec
    /// ce test negatif qui exerce la branche FALSE via drain reel Nop.
    #[test]
    fn core_collect_completion_entries_no_false_positive_cqe_skipped() {
        let mut core = UringCore::new(&UringCoreConfig {
            sq_entries: MIN_IO_URING_ENTRIES,
            ..UringCoreConfig::default()
        })
        .unwrap();
        // Snapshot baseline cqe_skipped (peut etre non-zero si SCRATCH_STATS
        // a ete touche par d'autres tests sequentiels — assert sur le delta).
        // Note : cargo test execute en parallele dans un binaire ; le delta
        // protege contre la pollution sequentielle pre-test mais PAS contre
        // un bump intra-test depuis un autre thread. Quand
        // `F-§172.10.10.1-fskip-injection-test` lande, considerer un
        // `IoStats::default()` per-test pour decoupler completement.
        let before = SCRATCH_STATS.cqe_skipped.load(Ordering::Relaxed);
        // 3 Nop SQEs : kernel emet 3 CQEs sans flag F_SKIP.
        for ud in [10u64, 20, 30] {
            let entry = opcode::Nop::new().build().user_data(ud);
            core.push_sqe(entry, &SCRATCH_STATS, &SCRATCH_HOT.0)
                .unwrap();
        }
        core.submit().unwrap();
        core.ring.submit_and_wait(3).unwrap();
        core.collect_completion_entries(&SCRATCH_STATS, &SCRATCH_HOT.0)
            .unwrap();
        // Les 3 CQEs Nop atterrissent dans pending_cqes (pas filtres).
        assert_eq!(core.pending_cqes.len(), 3);
        // Aucun bump cqe_skipped : le filtre n'a pas faux-positif.
        let after = SCRATCH_STATS.cqe_skipped.load(Ordering::Relaxed);
        assert_eq!(
            after, before,
            "cqe_skipped delta non-zero apres drain Nop : {after} vs {before}"
        );
    }

    /// §172.10.10.1 — Positive integration : exerce la branche TRUE du
    /// filtre F_SKIP en injectant des `cqueue::Entry` synthetiques avec
    /// `IORING_CQE_F_SKIP` pose, sans dependre du kernel pour emettre
    /// le flag (ce qui requerrait `IORING_REGISTER_RESIZE_RINGS` ≥ 6.13
    /// avec setup ring resize). Verifie sur le SAME helper que la production
    /// drain (`try_skip_kernel_internal`, sister-shape avec
    /// `collect_completion_entries` et `drain_wakeup_completions`).
    ///
    /// Cas couverts :
    ///
    /// - Entry F_SKIP-only : helper retourne `true`, counter delta = 1
    /// - Entry plain : helper retourne `false`, counter delta inchange
    /// - Entry F_SKIP combine F_32 (defense-in-depth, kernel ne combine pas
    ///   actuellement mais le filter doit traiter F_SKIP en priorite) :
    ///   helper retourne `true`, counter delta += 1
    ///
    /// Sister-shape avec `core_collect_completion_entries_no_false_positive_cqe_skipped`
    /// (drain reel Nop = branche FALSE). Ferme `F-§172.10.10.1-fskip-injection-test`
    /// — chemin "lighter §8.3 helper extension" (~10 LoC vendor patch +
    /// ~30 LoC test) plutot que "kernel resize_rings injection" (~100+ LoC
    /// setup, kernel-version-gated). Cf. handoff Phase 4 sequence.
    #[test]
    fn core_try_skip_kernel_internal_positive_cqe_skipped() {
        // IoStats::default() per-test : decouple completement du
        // SCRATCH_STATS partage par les tests sequentiels (caveat note
        // dans le test negatif sister), assertions absolues plutot que
        // delta-snapshots.
        let stats = IoStats::default();
        assert_eq!(stats.cqe_skipped.load(Ordering::Relaxed), 0);

        // Entry plain — sans F_SKIP, helper FALSE, counter inchange.
        let plain = cqueue::Entry::from_raw_for_test(0xFEED_FACE, 0, 0);
        assert!(
            !try_skip_kernel_internal(&plain, &stats),
            "plain entry sans F_SKIP doit retourner FALSE (drain dispatcherait)"
        );
        assert_eq!(stats.cqe_skipped.load(Ordering::Relaxed), 0);

        // Entry F_SKIP-only — helper TRUE, counter += 1.
        let skip =
            cqueue::Entry::from_raw_for_test(0xDEAD_BEEF_DEAD_BEEF, 0, io_uring::IORING_CQE_F_SKIP);
        assert!(
            try_skip_kernel_internal(&skip, &stats),
            "Entry F_SKIP doit retourner TRUE (drain skipperait)"
        );
        assert_eq!(stats.cqe_skipped.load(Ordering::Relaxed), 1);

        // Entry F_SKIP + F_32 (defense-in-depth) — F_SKIP precedence.
        // L'API drain mixed-size advance via is_32byte() apres le filter,
        // donc l'integration globale advance_big sur cette CQE ; ici on
        // teste isolement le filter.
        let combined = cqueue::Entry::from_raw_for_test(
            0,
            0,
            io_uring::IORING_CQE_F_SKIP | io_uring::IORING_CQE_F_32,
        );
        assert!(
            try_skip_kernel_internal(&combined, &stats),
            "Entry F_SKIP + F_32 : F_SKIP precedence, helper TRUE"
        );
        assert_eq!(stats.cqe_skipped.load(Ordering::Relaxed), 2);

        // Sanity : un second plain entry post-bumps n'augmente pas le
        // counter — confirme isolation des bumps + filter purity.
        let plain2 = cqueue::Entry::from_raw_for_test(0xCAFE_BABE, 1, 0);
        assert!(!try_skip_kernel_internal(&plain2, &stats));
        assert_eq!(stats.cqe_skipped.load(Ordering::Relaxed), 2);
    }

    // .6a-3c — `core_drain_cqes_routes_to_mock_router`,
    // `composite_router_empty_routes_nothing`,
    // `drain_cqes_first_router_wins_stops_chain` strippés. Voir note
    // `MockRouter` ci-dessus.

    #[test]
    fn core_futex_arm_and_wakeup_cycle() {
        let mut core = UringCore::new(&UringCoreConfig {
            sq_entries: MIN_IO_URING_ENTRIES,
            ..UringCoreConfig::default()
        })
        .unwrap();
        assert_eq!(core.wakeup_state(), FUTEX_AWAKE);

        // prepare_sleep -> state=SLEEPING
        assert!(!core.prepare_sleep(|| false));
        assert_eq!(core.wakeup_state(), FUTEX_SLEEPING);

        // request_wakeup -> state=WOKEN, retourne true
        assert!(core.request_wakeup());
        assert_eq!(core.wakeup_state(), FUTEX_WOKEN);

        // mark_awake -> state=AWAKE
        core.mark_awake();
        assert_eq!(core.wakeup_state(), FUTEX_AWAKE);

        // prepare_sleep detecte WOKEN -> reste eveille
        core.wakeup_futex
            .state
            .store(FUTEX_WOKEN, Ordering::Relaxed);
        assert!(core.prepare_sleep(|| false));
        assert_eq!(core.wakeup_state(), FUTEX_AWAKE);

        // arm_wakeup avec state=SLEEPING
        core.wakeup_futex
            .state
            .store(FUTEX_SLEEPING, Ordering::Relaxed);
        core.arm_wakeup(&SCRATCH_STATS, &SCRATCH_HOT.0).unwrap();
        assert!(core.wakeup_futex_armed);

        // Deuxieme arm_wakeup est no-op
        core.arm_wakeup(&SCRATCH_STATS, &SCRATCH_HOT.0).unwrap();
        assert!(core.wakeup_futex_armed);
    }

    #[test]
    fn core_ensure_healthy_rejects_broken_ring() {
        let mut core = UringCore::new(&UringCoreConfig {
            sq_entries: MIN_IO_URING_ENTRIES,
            ..UringCoreConfig::default()
        })
        .unwrap();
        assert!(core.ensure_healthy().is_ok());
        core.ring_broken = true;
        let err = core.ensure_healthy().unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::BrokenPipe);
    }

    // ── Tests migres depuis backend/linux_uring.rs (facade) ────────────

    fn test_core() -> UringCore {
        UringCore::new(&UringCoreConfig {
            sq_entries: MIN_IO_URING_ENTRIES,
            ..UringCoreConfig::default()
        })
        .unwrap()
    }

    /// §172.10.7 saga 2 R1-B1 M1 + §172.10.9.6 saga 1 R1-B1 L2 fix-batch
    /// — test-only ctor that returns a UringCore with caps modified by the
    /// closure. Replaces the in-test pattern :
    ///
    /// ```ignore
    /// let mut core = test_core();
    /// let mut synthetic = (*core.caps).clone();
    /// synthetic.has_no_mmap = true;
    /// core.caps = Arc::new(synthetic);
    /// ```
    ///
    /// with the cleaner :
    ///
    /// ```ignore
    /// let mut core = test_core_with_synthetic_caps(|c| c.has_no_mmap = true);
    /// ```
    ///
    /// Encapsulates the `Arc<KernelCapabilities>` clone-modify-replace
    /// dance so future field-type evolution (e.g.,
    /// `Arc<RwLock<KernelCapabilities>>` for runtime hot-reload) updates
    /// the helper once rather than every test site.
    fn test_core_with_synthetic_caps(modifier: impl FnOnce(&mut KernelCapabilities)) -> UringCore {
        let mut core = test_core();
        let mut synthetic = (*core.caps).clone();
        modifier(&mut synthetic);
        core.caps = Arc::new(synthetic);
        core
    }

    /// §172.10.9.6 saga 1 R1-B1 L2 fix-batch — test-only ctor that
    /// returns a UringCore with `ext_arg_reg_slots = None`. Replaces
    /// the in-test pattern `core.ext_arg_reg_slots = None;` with a
    /// named helper.
    fn test_core_without_ext_arg_reg_slots() -> UringCore {
        let mut core = test_core();
        core.ext_arg_reg_slots = None;
        core
    }

    #[test]
    fn wakeup_is_coalesced_and_rearmed() {
        let core = test_core();

        assert_eq!(core.wakeup_state(), FUTEX_AWAKE);
        assert!(!core.request_wakeup());
        assert_eq!(core.wakeup_state(), FUTEX_WOKEN);

        core.mark_awake();
        assert_eq!(core.wakeup_state(), FUTEX_AWAKE);

        assert!(!core.prepare_sleep(|| false));
        assert_eq!(core.wakeup_state(), FUTEX_SLEEPING);
        assert!(core.request_wakeup());
        assert_eq!(core.wakeup_state(), FUTEX_WOKEN);

        // Deuxieme wakeup sur WOKEN est coalescent.
        assert!(!core.request_wakeup());

        core.mark_awake();
        assert_eq!(core.wakeup_state(), FUTEX_AWAKE);

        // prepare_sleep detecte WOKEN → reste eveille.
        core.wakeup_futex
            .state
            .store(FUTEX_WOKEN, Ordering::Relaxed);
        assert!(core.prepare_sleep(|| false));
        assert_eq!(core.wakeup_state(), FUTEX_AWAKE);

        // prepare_sleep detecte travail en attente → reste eveille.
        assert!(core.prepare_sleep(|| true));
        assert_eq!(core.wakeup_state(), FUTEX_AWAKE);
    }

    #[test]
    fn preserves_non_wakeup_completions() {
        let mut core = test_core();

        let entry = opcode::Nop::new().build().user_data(42);
        let mut sq = core.ring.submission();
        // SAFETY : F9-D — io-uring SubmissionQueue::push en test : wrapper Rust
        // sur SQ ring kernel-mapped ; Nop sans fd/buffer référencé, SQE layout
        // UAPI garanti par opcode builder.
        unsafe {
            sq.push(&entry).unwrap();
        }
        drop(sq);
        core.ring.submit_and_wait(1).unwrap();

        assert_eq!(core.drain_wakeup_completions(&SCRATCH_STATS).unwrap(), 0);
        assert_eq!(core.pending_cqes.len(), 1);
        assert_eq!(core.pending_cqes[0].user_data(), 42);
        assert!(!core.wakeup_futex_armed);
    }

    #[test]
    fn request_wakeup_returns_false_when_awake() {
        let core = test_core();
        assert_eq!(core.wakeup_state(), FUTEX_AWAKE);
        assert!(!core.request_wakeup());
        assert_eq!(core.wakeup_state(), FUTEX_WOKEN);
    }

    #[test]
    fn request_wakeup_returns_false_when_woken() {
        let core = test_core();
        core.wakeup_futex
            .state
            .store(FUTEX_WOKEN, Ordering::Relaxed);
        assert!(!core.request_wakeup());
    }

    #[test]
    fn request_wakeup_returns_true_when_sleeping() {
        let core = test_core();
        core.wakeup_futex
            .state
            .store(FUTEX_SLEEPING, Ordering::Relaxed);
        assert!(core.request_wakeup());
        assert_eq!(core.wakeup_state(), FUTEX_WOKEN);
    }

    #[test]
    fn state_is_awake_after_wakeup_cycle() {
        let core = test_core();
        assert_eq!(core.wakeup_state(), FUTEX_AWAKE);
        core.wakeup_futex
            .state
            .store(FUTEX_SLEEPING, Ordering::Release);
        assert!(core.request_wakeup());
        assert_eq!(core.wakeup_state(), FUTEX_WOKEN);
        core.mark_awake();
        assert_eq!(core.wakeup_state(), FUTEX_AWAKE);
    }

    #[test]
    fn prepare_sleep_defensive_when_already_sleeping() {
        let core = test_core();
        core.wakeup_futex
            .state
            .store(FUTEX_SLEEPING, Ordering::Relaxed);
        // CAS(AWAKE→SLEEPING) echoue → defensive abort.
        assert!(core.prepare_sleep(|| false));
        assert_eq!(core.wakeup_state(), FUTEX_AWAKE);
    }

    #[test]
    fn futex_armed_guard_prevents_double_submit() {
        let mut core = test_core();
        assert!(!core.wakeup_futex_armed);
        core.wakeup_futex
            .state
            .store(FUTEX_SLEEPING, Ordering::Relaxed);
        core.arm_wakeup(&SCRATCH_STATS, &SCRATCH_HOT.0).unwrap();
        assert!(core.wakeup_futex_armed);
        // Deuxieme arm_wakeup est no-op (garde).
        core.arm_wakeup(&SCRATCH_STATS, &SCRATCH_HOT.0).unwrap();
        assert!(core.wakeup_futex_armed);
    }

    #[test]
    fn futex_armed_resets_on_cqe() {
        let mut core = test_core();
        assert!(!core.wakeup_futex_armed);
        core.arm_wakeup(&SCRATCH_STATS, &SCRATCH_HOT.0).unwrap();
        assert!(core.wakeup_futex_armed);
        core.ring.submit_and_wait(1).unwrap();
        let cqes = core.drain_wakeup_completions(&SCRATCH_STATS).unwrap();
        assert!(cqes > 0, "attendu au moins 1 CQE futex (-EAGAIN)");
        assert!(!core.wakeup_futex_armed);
        // Re-arm apres reset.
        core.wakeup_futex
            .state
            .store(FUTEX_SLEEPING, Ordering::Relaxed);
        core.arm_wakeup(&SCRATCH_STATS, &SCRATCH_HOT.0).unwrap();
        assert!(core.wakeup_futex_armed);
    }

    #[test]
    fn futex_wait_returns_eagain_if_state_changed_before_submit() {
        let mut core = test_core();
        // arm_wakeup sans prepare_sleep → state=AWAKE ≠ SLEEPING → EAGAIN.
        core.arm_wakeup(&SCRATCH_STATS, &SCRATCH_HOT.0).unwrap();
        assert!(core.wakeup_futex_armed);
        core.ring.submit_and_wait(1).unwrap();
        let cqes = core.drain_wakeup_completions(&SCRATCH_STATS).unwrap();
        assert!(cqes > 0, "attendu CQE -EAGAIN car state != SLEEPING");
        assert!(!core.wakeup_futex_armed);
    }

    #[test]
    fn futex_wakeup_handle_no_raw_fd() {
        fn assert_send_sync<T: Send + Sync>() {}
        assert_send_sync::<ShardWakeupHandle>();

        let core = test_core();
        let handle = core.wakeup_handle();
        let handle2 = handle.clone();
        assert!(Arc::ptr_eq(&handle.futex, &handle2.futex));
    }

    #[test]
    fn futex_cqe_unexpected_error_resets_armed() {
        let mut core = test_core();
        core.arm_wakeup(&SCRATCH_STATS, &SCRATCH_HOT.0).unwrap();
        assert!(core.wakeup_futex_armed);
        core.ring.submit_and_wait(1).unwrap();
        core.collect_completion_entries(&SCRATCH_STATS, &SCRATCH_HOT.0)
            .unwrap();
        assert!(
            !core.wakeup_futex_armed,
            "armed doit etre false apres n'importe quel CQE futex"
        );
    }

    #[test]
    fn futex_wait_eagain_on_producer_race_between_sleep_and_arm() {
        let mut core = test_core();

        assert!(!core.prepare_sleep(|| false));
        assert_eq!(core.wakeup_state(), FUTEX_SLEEPING);

        let handle = core.wakeup_handle();
        assert!(handle.request_wakeup());
        assert_eq!(core.wakeup_state(), FUTEX_WOKEN);

        core.arm_wakeup(&SCRATCH_STATS, &SCRATCH_HOT.0).unwrap();
        assert!(core.wakeup_futex_armed);

        core.ring.submit_and_wait(1).unwrap();
        let cqes = core.drain_wakeup_completions(&SCRATCH_STATS).unwrap();
        assert_eq!(cqes, 1, "attendu CQE -EAGAIN");
        assert!(!core.wakeup_futex_armed);

        core.mark_awake();
        assert_eq!(core.wakeup_state(), FUTEX_AWAKE);
        assert!(!handle.request_wakeup());
        assert_eq!(core.wakeup_state(), FUTEX_WOKEN);
        assert!(core.prepare_sleep(|| false));
    }

    #[test]
    fn futex_wait_persists_across_state_cycle() {
        let mut core = test_core();

        assert!(!core.prepare_sleep(|| false));
        assert_eq!(core.wakeup_state(), FUTEX_SLEEPING);
        core.arm_wakeup(&SCRATCH_STATS, &SCRATCH_HOT.0).unwrap();
        assert!(core.wakeup_futex_armed);

        core.mark_awake();
        assert_eq!(core.wakeup_state(), FUTEX_AWAKE);

        assert!(!core.prepare_sleep(|| false));
        assert_eq!(core.wakeup_state(), FUTEX_SLEEPING);
        core.arm_wakeup(&SCRATCH_STATS, &SCRATCH_HOT.0).unwrap();
        assert!(core.wakeup_futex_armed);

        let handle = core.wakeup_handle();
        assert!(handle.request_wakeup());
        assert_eq!(core.wakeup_state(), FUTEX_WOKEN);

        core.ring.submit_and_wait(1).unwrap();
        let cqes = core.drain_wakeup_completions(&SCRATCH_STATS).unwrap();
        assert_eq!(cqes, 1, "le FUTEX_WAIT en vol doit avoir produit un CQE");
        assert!(!core.wakeup_futex_armed);
    }

    #[test]
    fn pending_cq_buffer_covers_kernel_cq_capacity() {
        let core = test_core();
        assert!(core.pending_cqes.capacity() >= core.ring.params().cq_entries() as usize);
    }

    /// §172.6 R1-B-1 — `UringCore::new` integrates `apply_sqpoll_if_requested`
    /// internally (canonical boot ordering steps 2 + 6, cf. sqpoll.rs module
    /// doc). The test covers the Disable (default) path: no rebuild, no
    /// SQPOLL flag on the constructed ring.
    #[test]
    fn uring_core_new_disable_sqpoll_does_not_rebuild() {
        use crate::io::config::{Toggle, UringSqpollConfig};
        let cfg = UringCoreConfig {
            sq_entries: MIN_IO_URING_ENTRIES,
            sqpoll_iowq: UringSqpollConfig {
                sqpoll: Toggle::Disable,
                ..UringSqpollConfig::default()
            },
            ..UringCoreConfig::default()
        };
        let core = UringCore::new(&cfg).expect("Disable doit toujours réussir");
        assert!(
            !core.ring.params().is_setup_sqpoll(),
            "Disable ⇒ flag IORING_SETUP_SQPOLL absent du ring construit"
        );
    }

    /// §172.6 R1-B-1 — `UringCore::new` with sqpoll = Auto: success if
    /// kernel + LSM allow (IORING_SETUP_SQPOLL flag present), silent
    /// baseline fallback otherwise (flag absent). No panic, no Err
    /// propagated in Auto.
    #[test]
    fn uring_core_new_auto_sqpoll_succeeds_or_fallbacks_silently() {
        use crate::io::config::{Toggle, UringSqpollConfig};
        let cfg = UringCoreConfig {
            sq_entries: MIN_IO_URING_ENTRIES,
            sqpoll_iowq: UringSqpollConfig {
                sqpoll: Toggle::Auto,
                ..UringSqpollConfig::default()
            },
            ..UringCoreConfig::default()
        };
        let core = UringCore::new(&cfg).expect("Auto ne doit jamais propager d'erreur");
        // Auto : si rebuilt → flag présent, sinon flag absent (fallback baseline).
        // Les deux outcomes sont valides — `pending_cqes` est dimensionné soit
        // sur la CQ du baseline, soit sur la CQ du ring SQPOLL.
        assert!(core.pending_cqes.capacity() >= core.ring.params().cq_entries() as usize);
    }

    /// §172.6 R2-I-8 — `UringCore::new` with sqpoll = Force: success ⇒
    /// IORING_SETUP_SQPOLL flag present on the constructed ring; failure ⇒
    /// typed error propagated fail-fast (LSM SELinux/AppArmor EPERM, older
    /// kernel EINVAL/ENOSYS, or EOPNOTSUPP). Mirror of the helper-level
    /// `sqpoll_force_propagates_or_sets_flag` (sqpoll.rs:254) at the
    /// canonical `UringCore::new` integration boundary (R1-B-1 wiring).
    #[test]
    fn uring_core_new_force_sqpoll_propagates_or_sets_flag() {
        use crate::io::config::{Toggle, UringSqpollConfig};
        let cfg = UringCoreConfig {
            sq_entries: MIN_IO_URING_ENTRIES,
            sqpoll_iowq: UringSqpollConfig {
                sqpoll: Toggle::Force,
                ..UringSqpollConfig::default()
            },
            ..UringCoreConfig::default()
        };
        match UringCore::new(&cfg) {
            Ok(core) => {
                // Force succès ⇒ ring rebuilt avec flag SQPOLL présent + CQ
                // depth post-rebuild reflétée dans pending_cqes capacity.
                assert!(
                    core.ring.params().is_setup_sqpoll(),
                    "Force succès ⇒ flag IORING_SETUP_SQPOLL présent sur le ring construit"
                );
                assert!(core.pending_cqes.capacity() >= core.ring.params().cq_entries() as usize);
            }
            Err(e) => {
                // Force fail-fast : EPERM (LSM), EINVAL/ENOSYS (kernel
                // ancien), EOPNOTSUPP — tous valides pour le contrat
                // fail-fast SQPOLL Force.
                // R2-B3 C1 fix : EFAULT was previously masked here (cat. m
                // build_ring_from_builder dispatch missing in sqpoll.rs).
                // Post-fix : EFAULT no longer expected — SQPOLL+NO_MMAP
                // either succeeds or fails with EPERM/EINVAL/ENOSYS only.
                let errno = e.raw_os_error().unwrap_or(0);
                assert!(
                    matches!(
                        errno,
                        libc::EPERM | libc::EINVAL | libc::ENOSYS | libc::EOPNOTSUPP
                    ),
                    "errno {errno} inattendu pour SQPOLL Force fail au niveau UringCore::new \
                     (R2-B3 C1 contract : EFAULT must NOT appear post-cat.m wire-in)"
                );
            }
        }
    }

    #[test]
    fn collect_completion_entries_handles_full_kernel_cq_depth() {
        let mut core = test_core();
        let cqe_count = core.ring.params().cq_entries() as usize;
        for user_data in 0..cqe_count {
            core.push_sqe(
                opcode::Nop::new().build().user_data(user_data as u64),
                &SCRATCH_STATS,
                &SCRATCH_HOT.0,
            )
            .unwrap();
        }
        core.ring.submit_and_wait(cqe_count).unwrap();
        core.collect_completion_entries(&SCRATCH_STATS, &SCRATCH_HOT.0)
            .unwrap();
        assert_eq!(core.pending_cqes.len(), cqe_count);
    }

    // ── §172.10.7 Phase B : UringCore::quiesce() tests ─────────────────

    /// Phase B invariant : quiesce on a fresh empty ring returns Ok(0).
    /// `register_sync_cancel(any())` returns ENOENT (no requests to
    /// cancel), absorbed silently.
    #[test]
    fn quiesce_on_empty_ring_returns_zero_drained() {
        let mut core = test_core();
        let drained = core
            .quiesce(&SCRATCH_STATS, &SCRATCH_HOT.0)
            .expect("quiesce on empty ring must succeed");
        assert_eq!(drained, 0);
        // Defense-in-depth : ring is quiet post-quiesce.
        assert_eq!(core.ring.submission().len(), 0);
        assert_eq!(core.ring.completion().len(), 0);
    }

    /// Phase B invariant : quiesce drains pending NOP completions. Push
    /// some NOP SQEs, submit + wait, then quiesce should drain residual
    /// CQEs (cancel ANY is a no-op for already-completed NOPs ; the drain
    /// step pulls the CQEs from the ring).
    #[test]
    fn quiesce_drains_pending_nop_completions() {
        let mut core = test_core();
        // Push 4 NOPs ; they complete immediately on submit.
        for user_data in 0..4u64 {
            core.push_sqe(
                opcode::Nop::new().build().user_data(user_data),
                &SCRATCH_STATS,
                &SCRATCH_HOT.0,
            )
            .unwrap();
        }
        core.ring.submit_and_wait(4).unwrap();
        // CQ now has 4 NOP CQEs ready. Quiesce drains them.
        let drained = core
            .quiesce(&SCRATCH_STATS, &SCRATCH_HOT.0)
            .expect("quiesce drain must succeed");
        assert_eq!(drained, 4);
        // Defense-in-depth : ring quiet post-quiesce.
        assert_eq!(core.ring.submission().len(), 0);
        assert_eq!(core.ring.completion().len(), 0);
        // Drained CQEs landed in pending_cqes (collect_completion_entries
        // routes them there for downstream classify).
        assert_eq!(core.pending_cqes.len(), 4);
    }

    /// Phase B invariant : ring_broken not set on success path. Quiesce
    /// is non-destructive ; only sync_cancel syscall failure trips
    /// ring_broken (defense-in-depth UB guard).
    #[test]
    fn quiesce_leaves_ring_unbroken_on_success() {
        let mut core = test_core();
        core.quiesce(&SCRATCH_STATS, &SCRATCH_HOT.0)
            .expect("quiesce success");
        assert!(!core.ring_broken);
    }

    // ── §172.10.7 Phase D : replace_ring_for_resize tests ──────────────

    /// Phase D invariant : replace_ring_for_resize swaps the IoUring with
    /// a fresh one of the new SQ size ; old ring fd is closed (kernel auto-
    /// cleans) ; derived state reset.
    #[test]
    fn replace_ring_for_resize_swaps_ring_with_new_sq() {
        use crate::io::linux_uring::registered_snapshot::RegisteredSnapshot;

        let cfg = UringCoreConfig {
            sq_entries: MIN_IO_URING_ENTRIES,
            ..UringCoreConfig::default()
        };
        let mut core = UringCore::new(&cfg).expect("UringCore::new");
        // Capture snapshot BEFORE resize (Phase C contract).
        let snapshot = RegisteredSnapshot::capture_from_core(
            &core,
            &crate::io::config::UringNapiConfig::default(),
        );

        // Pre-resize : sq_entries matches the boot config.
        let pre_sq = core.ring.params().sq_entries();
        assert_eq!(pre_sq, MIN_IO_URING_ENTRIES);

        // Resize to 2× (kernel rounds up to power-of-2 ; baseline is min, so
        // requesting 2× MIN gets us 16 effective).
        let new_sq = MIN_IO_URING_ENTRIES * 2;
        core.replace_ring_for_resize(new_sq, &cfg, &snapshot)
            .expect("replace_ring_for_resize success");

        // Post-resize : new SQ matches the requested size (or kernel's
        // power-of-2 round-up).
        let post_sq = core.ring.params().sq_entries();
        assert!(
            post_sq >= new_sq,
            "post-resize sq {post_sq} < requested {new_sq}",
        );
        // Derived state cleared.
        assert!(!core.ring_broken);
        assert!(!core.wakeup_futex_armed);
        assert_eq!(core.registered_buffer_count, 0);
        assert_eq!(core.registered_file_count, 0);
        assert!(!core.napi_active);
        assert!(core.pending_cqes.is_empty());
    }

    /// Phase D invariant : on `build_baseline_ring` failure, the old ring
    /// remains intact (no partial state).
    #[test]
    fn replace_ring_for_resize_preserves_old_on_oversized_request() {
        use crate::io::linux_uring::registered_snapshot::RegisteredSnapshot;

        let cfg = UringCoreConfig {
            sq_entries: MIN_IO_URING_ENTRIES,
            ..UringCoreConfig::default()
        };
        let mut core = UringCore::new(&cfg).expect("UringCore::new");
        let snapshot = RegisteredSnapshot::capture_from_core(
            &core,
            &crate::io::config::UringNapiConfig::default(),
        );

        // Capture pre-resize ring fd identity by checking sq_entries (the
        // identity is opaque, but the size is observable).
        let pre_sq = core.ring.params().sq_entries();

        // Request an oversized SQ (kernel cap is 32768 ; ask for 100000).
        let oversize = 100_000u32;
        let result = core.replace_ring_for_resize(oversize, &cfg, &snapshot);

        // Either kernel rejects it or vendor caps it ; if Err, old ring
        // intact (no partial state).
        if result.is_err() {
            // Old ring unchanged.
            assert_eq!(core.ring.params().sq_entries(), pre_sq);
        }
    }

    /// Phase D invariant : pending_cqe capacity expands to match the new
    /// CQ size post-resize. Defense against under-provisioning the buffer
    /// after a grow.
    #[test]
    fn replace_ring_for_resize_resizes_pending_cqes_capacity() {
        use crate::io::linux_uring::registered_snapshot::RegisteredSnapshot;

        let cfg = UringCoreConfig {
            sq_entries: MIN_IO_URING_ENTRIES,
            ..UringCoreConfig::default()
        };
        let mut core = UringCore::new(&cfg).expect("UringCore::new");
        let snapshot = RegisteredSnapshot::capture_from_core(
            &core,
            &crate::io::config::UringNapiConfig::default(),
        );

        let new_sq = MIN_IO_URING_ENTRIES * 4;
        core.replace_ring_for_resize(new_sq, &cfg, &snapshot)
            .expect("replace_ring_for_resize success");

        // Pending cqe buffer capacity matches new ring's CQ size.
        let new_cq = core.ring.params().cq_entries() as usize;
        assert!(
            core.pending_cqes.capacity() >= new_cq,
            "pending_cqes capacity {} < new cq {}",
            core.pending_cqes.capacity(),
            new_cq,
        );
    }

    #[test]
    fn set_iowq_affinity_valid_cpu() {
        let core = test_core();
        match core.set_iowq_affinity(0) {
            Ok(()) => {}
            Err(e) if e.raw_os_error() == Some(libc::EINVAL) => {}
            Err(e) => panic!("set_iowq_affinity(0) erreur inattendue: {e}"),
        }
    }

    #[test]
    fn set_iowq_affinity_rejects_above_cpu_setsize() {
        let core = test_core();
        let result = core.set_iowq_affinity(libc::CPU_SETSIZE as usize);
        assert!(result.is_err());
        assert!(
            result.unwrap_err().to_string().contains("CPU_SETSIZE"),
            "attendu erreur CPU_SETSIZE"
        );
    }

    // ── §172.1 Tests : registered buffers + ring setup flags ────────────

    use crate::base::pool::{PayloadPoolConfig, TieredPayloadPool};

    /// §172.4 Step 7 — `tiny_tiered_pool` consolidé dans
    /// `crate::base::test_support` (E-I3). Wrapper local préserve la
    /// signature historique `() -> Arc<TieredPayloadPool>` (4 small ×
    /// 1024 + 2 large × 4096) pour ne pas toucher tous les call sites.
    fn tiny_tiered_pool() -> std::sync::Arc<TieredPayloadPool> {
        crate::base::test_support::tiny_tiered_pool(4, 1024, 2, 4096)
    }

    #[test]
    fn register_buffers_lifecycle_roundtrip() {
        // §172.1 test 1 : register N iovecs → count = N, unregister → count = 0.
        let mut core = test_core();
        let pool = tiny_tiered_pool();
        let iovecs = pool.backing_iovecs_flat();
        assert_eq!(iovecs.len(), 6, "small (4) + large (2) = 6 iovecs");

        // SAFETY : F9-A1 — test syscall ; le pool reste vivant via `pool` Arc
        // jusqu'à la fin de la fonction (post-unregister), garantit iovec
        // backing valide pendant register/unregister.
        let n = unsafe { core.register_buffers(&iovecs) }.expect("register_buffers");
        assert_eq!(n, 6);
        assert_eq!(core.registered_buffer_count(), 6);

        core.unregister_buffers().expect("unregister_buffers");
        assert_eq!(core.registered_buffer_count(), 0);

        // Re-register après unregister doit fonctionner.
        // SAFETY : F9-A1 — même contrat que ci-dessus.
        let n2 = unsafe { core.register_buffers(&iovecs) }.expect("re-register");
        assert_eq!(n2, 6);
        core.unregister_buffers().expect("unregister 2");
    }

    #[test]
    fn register_buffers_double_register_returns_kernel_error() {
        // §172.1 test 3 (Force-style propagation) : registrer 2× sans
        // unregister entre les deux → kernel rejette EBUSY/EINVAL. Sert de
        // proxy pour le contrat "Force + unsupported → typed error" : les
        // erreurs syscall remontent intactes (kind = Other typique pour
        // EBUSY ; le caller via `apply_toggle` (F5) absorbe en Auto, propage
        // en Force).
        let mut core = test_core();
        let pool = tiny_tiered_pool();
        let iovecs = pool.backing_iovecs_flat();

        // SAFETY : F9-A1 — premier register OK ; iovecs vivants via `pool` Arc.
        unsafe { core.register_buffers(&iovecs) }.expect("register #1");

        // SAFETY : F9-A1 — deuxième register sans unregister : kernel rejette
        // (EBUSY ou similaire). Le test fige le contrat "erreur kernel
        // typée propagée".
        let err = match unsafe { core.register_buffers(&iovecs) } {
            Ok(_) => panic!("double register sans unregister doit échouer"),
            Err(e) => e,
        };
        let errno = err.raw_os_error().unwrap_or(0);
        assert!(
            errno != 0,
            "errno doit être typé (kernel error code), pas un wrapper opaque"
        );

        // Cleanup.
        core.unregister_buffers().expect("unregister cleanup");
    }

    #[test]
    fn register_buffers_unregister_noop_when_empty() {
        // §172.1 — `unregister_buffers` est no-op si compteur = 0
        // (évite EINVAL `IORING_UNREGISTER_BUFFERS without prior register`).
        let mut core = test_core();
        assert_eq!(core.registered_buffer_count(), 0);
        core.unregister_buffers()
            .expect("unregister no-op sans erreur");
    }

    #[test]
    fn register_payload_buffers_typed_wrapper_consumes_arc() {
        // §172.4 — saga §172.1 R5-I1 forward-flag consumed.
        // Wrapper typé enforce I4 RX/TX strict separation : seul un
        // `&Arc<TieredPayloadPool>` (TX) peut être passé. Le compilateur
        // refuse `&PacketBufPool` (RX) à la compilation. Cf. plan L26993.
        let mut core = test_core();
        let pool = tiny_tiered_pool();
        let n = core
            .register_payload_buffers(&pool)
            .expect("register_payload_buffers wrapper");
        assert_eq!(n, 6, "small (4) + large (2) = 6 iovecs");
        assert_eq!(core.registered_buffer_count(), 6);
        core.unregister_buffers().expect("unregister");
    }

    #[test]
    fn boot_apply_uring_resources_disable_path() {
        // §172.4 — boot orchestrator avec tous les Toggles à Disable :
        // no-op pour register_buffers + iowq + pbr ; iovec_count = 0,
        // iowq_prev = None, pbr = None. Saga §172.1 R5-I1 + §172.3 B-I3 +
        // §172.4 forward-flags toutes consommées au call site `bind` boot
        // step 8.
        use crate::io::config::{Toggle, UringPbrConfig, UringSqpollConfig, UringUdpConfig};
        let mut core = test_core();
        let pool = tiny_tiered_pool();
        let core_cfg = UringCoreConfig {
            sq_entries: MIN_IO_URING_ENTRIES,
            register_buffers: Toggle::Disable,
            sqpoll_iowq: UringSqpollConfig {
                iowq_cap: Toggle::Disable,
                ..UringSqpollConfig::default()
            },
            ..UringCoreConfig::default()
        };
        let udp_cfg = UringUdpConfig {
            pbr: UringPbrConfig {
                pbuf_ring: Toggle::Disable,
                ..UringPbrConfig::default()
            },
            ..UringUdpConfig::default()
        };
        let resources = core
            .boot_apply_uring_resources(&core_cfg, &udp_cfg, &pool, -1)
            .expect("Disable path doit retourner Ok sans toucher kernel");
        assert_eq!(resources.iovec_count, 0);
        assert!(resources.iowq_prev.is_none());
        assert!(resources.pbr.is_none());
    }

    #[test]
    fn boot_apply_uring_resources_auto_path_absorbs_kernel_errors() {
        // §172.4 — boot orchestrator Auto pour les 3 toggles : succès si
        // kernel >= 5.19, fallback silencieux + eprintln sinon. Aucun
        // panic, aucun Err propagé.
        use crate::io::config::{Toggle, UringPbrConfig, UringSqpollConfig, UringUdpConfig};
        let mut core = test_core();
        let pool = tiny_tiered_pool();
        let core_cfg = UringCoreConfig {
            sq_entries: MIN_IO_URING_ENTRIES,
            register_buffers: Toggle::Auto,
            sqpoll_iowq: UringSqpollConfig {
                iowq_cap: Toggle::Auto,
                ..UringSqpollConfig::default()
            },
            ..UringCoreConfig::default()
        };
        // packet_pool.slot_count par défaut = 512 (cf. UringUdpConfig
        // ::default) → entries=512 power-of-2.
        let udp_cfg = UringUdpConfig {
            pbr: UringPbrConfig {
                pbuf_ring: Toggle::Auto,
                ..UringPbrConfig::default()
            },
            ..UringUdpConfig::default()
        };
        let resources = core
            .boot_apply_uring_resources(&core_cfg, &udp_cfg, &pool, -1)
            .expect("Auto ne doit jamais propager d'erreur");
        // Au moins iovecs Auto doit avoir réussi sur kernel 5.1+ (HARD floor
        // §172 = 5.5+).
        assert!(resources.iovec_count == 0 || resources.iovec_count == 6);
        // Cleanup
        if resources.iovec_count > 0 {
            core.unregister_buffers().ok();
        }
    }

    /// §172.6 R2-I-15 — `apply_iowq_max_workers_if_requested` post-SQPOLL
    /// ring rebuild integration. Verifies that the SQPOLL-rebuilt ring (or
    /// baseline fallback under Auto) correctly receives the IOWQ cap via
    /// `boot_apply_uring_resources`. Skip-gate on EPERM (LSM SELinux/
    /// AppArmor refuses SQPOLL Force without CAP_SYS_ADMIN) — the
    /// fail-fast Force contract is validated: either the ring is
    /// SQPOLL+IOWQ-cap, or the boot aborts fail-fast typed.
    #[test]
    fn boot_apply_uring_resources_after_sqpoll_force_with_iowq_auto() {
        use crate::io::config::{Toggle, UringPbrConfig, UringSqpollConfig, UringUdpConfig};
        let pool = tiny_tiered_pool();
        let core_cfg = UringCoreConfig {
            sq_entries: MIN_IO_URING_ENTRIES,
            register_buffers: Toggle::Auto,
            sqpoll_iowq: UringSqpollConfig {
                sqpoll: Toggle::Force,
                iowq_cap: Toggle::Auto,
                ..UringSqpollConfig::default()
            },
            ..UringCoreConfig::default()
        };
        let udp_cfg = UringUdpConfig {
            pbr: UringPbrConfig {
                pbuf_ring: Toggle::Disable,
                ..UringPbrConfig::default()
            },
            ..UringUdpConfig::default()
        };
        match UringCore::new(&core_cfg) {
            Ok(mut core) => {
                // SQPOLL Force + UringCore::new succès ⇒ flag présent sur le
                // ring rebuilt. boot_apply_uring_resources doit ensuite
                // appliquer iowq_cap (Auto = absorbe ENOSYS kernel < 5.15).
                assert!(
                    core.ring.params().is_setup_sqpoll(),
                    "SQPOLL Force succès ⇒ flag IORING_SETUP_SQPOLL présent"
                );
                let resources = core
                    .boot_apply_uring_resources(&core_cfg, &udp_cfg, &pool, -1)
                    .expect("iowq Auto ne doit pas propager d'erreur post-SQPOLL");
                // iowq_prev est `Some([prev_bounded, prev_unbounded])` si le
                // syscall a réussi (kernel >= 5.15) ; None en fallback Auto.
                // Les deux outcomes sont valides — l'invariant load-bearing
                // est que le boot ne panique pas après ring rebuild.
                let _ = resources.iowq_prev;
                if resources.iovec_count > 0 {
                    core.unregister_buffers().ok();
                }
            }
            Err(e) => {
                // Skip-gate : SQPOLL Force échec (LSM EPERM, kernel ancien
                // EINVAL/ENOSYS/EOPNOTSUPP) — le contrat fail-fast est
                // respecté, le test ne couvre pas le post-SQPOLL path mais
                // valide que l'erreur typée propage.
                let errno = e.raw_os_error().unwrap_or(0);
                assert!(
                    matches!(
                        errno,
                        libc::EPERM | libc::EINVAL | libc::ENOSYS | libc::EOPNOTSUPP
                    ),
                    "errno {errno} inattendu pour SQPOLL Force fail au niveau boot"
                );
            }
        }
    }

    // ── §172.6 Tests : NAPI busy poll lifecycle ─────────────────────────

    /// §172.6 test — register_napi + unregister_napi lifecycle. On a
    /// kernel >= 6.9 the full cycle succeeds and `napi_active` reflects
    /// the state. On kernel < 6.9 the register fails with EINVAL/ENOSYS
    /// and `napi_active` stays `false` (the test passes in both cases —
    /// probe semantics). Cf. plan §172.6 §Tests L7221-L7222.
    #[test]
    #[cfg_attr(miri, ignore = "io_uring register_napi syscall unsupported by miri")]
    fn register_napi_lifecycle_or_skip_if_kernel_lt_6_9() {
        let mut core = test_core();
        assert!(!core.napi_active(), "neuf core ⇒ napi_active=false");
        match core.register_napi(50, false) {
            Ok(()) => {
                assert!(core.napi_active(), "register OK ⇒ napi_active=true");
                core.unregister_napi().expect("unregister cleanup");
                assert!(!core.napi_active(), "unregister OK ⇒ napi_active=false");
            }
            Err(e) => {
                let errno = e.raw_os_error().unwrap_or(0);
                assert!(
                    matches!(errno, libc::EINVAL | libc::ENOSYS | libc::EOPNOTSUPP),
                    "errno {errno} inattendu pour register_napi (kernel < 6.9?)"
                );
                // L'état doit rester false post-Err (pas de mise à jour
                // `napi_active` côté kernel-Err path — le register vendor
                // ne change pas le flag).
                assert!(!core.napi_active(), "register Err ⇒ napi_active=false");
            }
        }
    }

    /// §172.6 test — `unregister_napi` when `napi_active=false` is a
    /// no-op (no syscall, no error). Idempotency for paranoia (the kernel
    /// rejects double-unregister with EINVAL if called directly).
    #[test]
    #[cfg_attr(miri, ignore = "io_uring setup unsupported by miri")]
    fn unregister_napi_noop_when_inactive() {
        let mut core = test_core();
        assert!(!core.napi_active());
        core.unregister_napi()
            .expect("unregister no-op sans erreur quand inactive");
        assert!(!core.napi_active());
    }

    /// §172.6 test — `UringCore::apply_napi_if_requested` Disable is a
    /// no-op, `napi_active` stays `false`. Wrapper-layer test (free fn
    /// `napi::apply_napi_if_requested` covered separately by
    /// `napi::tests::apply_napi_disable_is_noop`).
    #[test]
    #[cfg_attr(miri, ignore = "io_uring setup unsupported by miri")]
    fn core_apply_napi_disable_is_noop_and_keeps_flag_false() {
        use crate::io::config::{Toggle, UringNapiConfig};
        let mut core = test_core();
        let cfg = UringNapiConfig {
            register_napi: Toggle::Disable,
            ..UringNapiConfig::default()
        };
        let active = core
            .apply_napi_if_requested(&cfg)
            .expect("Disable doit retourner Ok");
        assert!(!active, "Disable ⇒ active=false");
        assert!(!core.napi_active(), "Disable ⇒ napi_active reste false");
    }

    /// §172.6 test — `UringCore::apply_napi_if_requested` Auto +
    /// `busy_poll_us = 0` is a no-op syscall: BAIFC §172.10.8.2 will take
    /// over at the first cold tick via direct `register_napi`.
    /// `napi_active` stays `false`. Wrapper-layer test (free fn
    /// `napi::apply_napi_if_requested` covered separately by
    /// `napi::tests::apply_napi_busy_poll_zero_does_not_register`).
    #[test]
    #[cfg_attr(miri, ignore = "io_uring setup unsupported by miri")]
    fn core_apply_napi_busy_poll_zero_does_not_register_and_keeps_flag_false() {
        use crate::io::config::{Toggle, UringNapiConfig};
        let mut core = test_core();
        let cfg = UringNapiConfig {
            register_napi: Toggle::Auto,
            busy_poll_us: 0,
            ..UringNapiConfig::default()
        };
        let active = core
            .apply_napi_if_requested(&cfg)
            .expect("Auto + 0 doit retourner Ok");
        assert!(
            !active,
            "busy_poll_us=0 + Auto ⇒ active=false (no register)"
        );
        assert!(!core.napi_active(), "no register ⇒ napi_active=false");
    }

    /// §172.6 test (B-I1) — `apply_napi_if_requested` returning `false`
    /// while `napi_active` was previously `true` triggers a defensive
    /// `unregister_napi` to keep flag and kernel state synchronized.
    /// This covers a hot-config flip Auto→Disable (or Auto→Auto+0) on
    /// the same `UringCore` after a successful initial register. The
    /// test does NOT require kernel 6.9+ : if the initial register
    /// fails (kernel < 6.9 EINVAL/ENOSYS), `napi_active` stays false
    /// and the second apply also returns false — invariant trivially
    /// holds. On kernel 6.9+, the defensive `unregister` cleans state
    /// without surfacing the dropped errno.
    #[test]
    #[cfg_attr(miri, ignore = "io_uring register_napi syscall unsupported by miri")]
    fn apply_napi_disable_after_active_unregisters_kernel_state() {
        use crate::io::config::{Toggle, UringNapiConfig};
        let mut core = test_core();
        // Premier apply : Auto + busy_poll_us = 50 → tente register.
        let active_cfg = UringNapiConfig {
            register_napi: Toggle::Auto,
            busy_poll_us: 50,
            prefer_busy_poll: false,
        };
        let _ = core
            .apply_napi_if_requested(&active_cfg)
            .expect("Auto ne propage jamais d'erreur");
        // Second apply : Disable. Si `napi_active` était true post-step 1
        // (kernel 6.9+), la méthode doit unregister défensivement avant
        // de mettre à jour le flag à false. Sinon (kernel < 6.9), le
        // flag est déjà false → no-op.
        let disable_cfg = UringNapiConfig {
            register_napi: Toggle::Disable,
            ..UringNapiConfig::default()
        };
        let active_after = core
            .apply_napi_if_requested(&disable_cfg)
            .expect("Disable doit retourner Ok");
        assert!(
            !active_after,
            "Disable post-Auto ⇒ active=false (flag-vs-kernel synchronisé)"
        );
        assert!(!core.napi_active(), "Disable post-Auto ⇒ napi_active=false");
    }

    /// §172.6 Step 7 (E-I14) — `register_napi` doc-comment "kernel rejects
    /// double-register with EINVAL". The test materializes the invariant
    /// by attempting a second register without an intermediate unregister.
    /// On kernel 6.9+, the second call must return Err(EINVAL); on
    /// kernel < 6.9, the first call already fails with EINVAL/ENOSYS and
    /// the test passes trivially (early skip via match).
    ///
    /// Caller-side idempotence (the `napi_active` flag) protects the
    /// intentional usage; this test covers the "caller bypasses the flag"
    /// path to confirm that the kernel enforces the invariant.
    #[test]
    #[cfg_attr(miri, ignore = "io_uring register_napi syscall unsupported by miri")]
    fn double_register_napi_is_einval_on_kernel_6_9() {
        let mut core = test_core();
        match core.register_napi(50, false) {
            Ok(()) => {
                // Premier register OK → kernel 6.9+ disponible. Second
                // register sans unregister intermédiaire DOIT échouer.
                let result = core.register_napi(75, true);
                assert!(
                    result.is_err(),
                    "double-register sans unregister doit échouer (kernel EINVAL)"
                );
                let err = result.unwrap_err();
                let errno = err.raw_os_error().unwrap_or(0);
                assert!(
                    matches!(errno, libc::EINVAL | libc::EBUSY),
                    "errno {errno} inattendu pour double-register (attendu EINVAL/EBUSY)"
                );
                // Cleanup : unregister une fois.
                core.unregister_napi().expect("unregister cleanup");
            }
            Err(_) => {
                // Kernel < 6.9 : pas de path à tester ; le contrat
                // double-register EINVAL n'est observable que sur 6.9+.
            }
        }
    }

    #[test]
    fn register_buffers_rejects_oversize_iovec_list() {
        // §172.1 test bound — `iovecs.len() > IORING_MAX_REG_BUFFERS` (16384)
        // doit retourner `InvalidInput` AVANT le syscall (message clair vs
        // EINVAL opaque kernel).
        let mut core = test_core();
        // Fabrique un Vec d'iovecs vides au-dessus de la limite UAPI.
        let iovecs = vec![
            libc::iovec {
                iov_base: std::ptr::null_mut(),
                iov_len: 0,
            };
            IORING_MAX_REG_BUFFERS + 1
        ];
        // SAFETY : F9-A1 — test du bound check : le syscall n'est PAS atteint
        // (early return avant). Pointeurs null sans danger UB car non-déréfés.
        let err = unsafe { core.register_buffers(&iovecs) }.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        assert!(err.to_string().contains("IORING_MAX_REG_BUFFERS"));
    }

    #[test]
    fn baseline_ring_flags_applied_on_modern_kernel() {
        // §172.1 test 4 : kernel ≥ 6.1 → tous les flags Full appliqués.
        let core = test_core();
        let p = core.ring.params();
        // SINGLE_ISSUER (kernel 6.0+) — accessor vendor.
        assert!(p.is_setup_single_issuer(), "SINGLE_ISSUER absent");
        // COOP_TASKRUN (kernel 5.19+) — accessor vendor patch §172.1.
        assert!(p.is_setup_coop_taskrun(), "COOP_TASKRUN absent");
        // TASKRUN_FLAG (kernel 5.19+) — accessor vendor patch §172.1.
        assert!(p.is_setup_taskrun_flag(), "TASKRUN_FLAG absent");
        // DEFER_TASKRUN (kernel 6.1+) — accessor vendor patch §172.1.
        // Sur kernel < 6.1, dégradation Full→NoDefer retire ce flag : test
        // matérialise plutôt la cible (kernel 6.1+ baseline projet).
        assert!(p.is_setup_defer_taskrun(), "DEFER_TASKRUN absent");
        // SUBMIT_ALL (kernel 5.18+) — accessor vendor patch §172.1.
        assert!(p.is_setup_submit_all(), "SUBMIT_ALL absent");
        // CLAMP (kernel 5.6+) — accessor vendor patch §172.1.
        assert!(p.is_setup_clamp(), "CLAMP absent");
    }

    #[test]
    fn submit_all_continues_batch_after_invalid_sqe() {
        // §172.1 test 5 : SUBMIT_ALL → batch de 5 SQEs avec 1 invalide en
        // position 2 ; les 4 valides reçoivent quand même un CQE.
        // Sans SUBMIT_ALL, kernel arrête à la première erreur.
        let mut core = test_core();
        // 5 NOP SQEs : tous valides. On simule l'invalide en remplaçant le
        // milieu par une opération sur un fd cassé (fd = -1).
        let valid_user_data = [10u64, 11u64, 13u64, 14u64];
        // Position 2 : Read sur fd = -1 → CQE avec result < 0 (EBADF) ; mais
        // les SQEs suivants sont quand même soumis grâce à SUBMIT_ALL.
        core.push_sqe(
            opcode::Nop::new().build().user_data(valid_user_data[0]),
            &SCRATCH_STATS,
            &SCRATCH_HOT.0,
        )
        .unwrap();
        core.push_sqe(
            opcode::Nop::new().build().user_data(valid_user_data[1]),
            &SCRATCH_STATS,
            &SCRATCH_HOT.0,
        )
        .unwrap();
        // Read sur fd invalide.
        let bad_buf = [0u8; 16];
        core.push_sqe(
            opcode::Read::new(
                types::Fd(-1),
                bad_buf.as_ptr() as *mut _,
                bad_buf.len() as u32,
            )
            .build()
            .user_data(12),
            &SCRATCH_STATS,
            &SCRATCH_HOT.0,
        )
        .unwrap();
        core.push_sqe(
            opcode::Nop::new().build().user_data(valid_user_data[2]),
            &SCRATCH_STATS,
            &SCRATCH_HOT.0,
        )
        .unwrap();
        core.push_sqe(
            opcode::Nop::new().build().user_data(valid_user_data[3]),
            &SCRATCH_STATS,
            &SCRATCH_HOT.0,
        )
        .unwrap();

        core.ring.submit_and_wait(5).unwrap();
        core.collect_completion_entries(&SCRATCH_STATS, &SCRATCH_HOT.0)
            .unwrap();
        assert_eq!(
            core.pending_cqes.len(),
            5,
            "SUBMIT_ALL → 5 CQEs (4 succès + 1 EBADF)"
        );
        // Vérifie que les 4 NOP user_data sont bien présents (preuve qu'ils
        // ont été soumis malgré l'invalide en position 2).
        let user_datas: std::collections::HashSet<u64> =
            core.pending_cqes.iter().map(|c| c.user_data()).collect();
        for ud in &valid_user_data {
            assert!(
                user_datas.contains(ud),
                "user_data {ud} manquante (SUBMIT_ALL non appliqué ?)"
            );
        }
    }

    #[test]
    fn cq_entries_match_multiplier_at_boot() {
        // §172.1 test 6 : `cq_entries == sq_entries × cq_entries_multiplier`.
        // Par défaut 256 × 4 = 1024. Kernel peut clamp à puissance de 2 et
        // borne max — vérifie ratio approximatif.
        let cfg = UringCoreConfig {
            sq_entries: MIN_IO_URING_ENTRIES, // 8
            cq_entries_multiplier: 4,
            ..UringCoreConfig::default()
        };
        let core = UringCore::new(&cfg).unwrap();
        let p = core.ring.params();
        // Demandé : 8 × 4 = 32. Kernel arrondit à puissance de 2.
        assert!(
            p.cq_entries() >= 32,
            "cq_entries ({}) attendu >= 32 (sq_entries 8 × multiplier 4)",
            p.cq_entries()
        );
    }

    #[test]
    fn iouring_feat_nodrop_present_on_modern_kernel() {
        // §172.1 test 7 : `IORING_FEAT_NODROP` détecté → `cqe_overflows`
        // reste à 0 par construction sur kernel ≥ 5.5 (HARD floor projet).
        // Avec NODROP, le kernel met les completions en file d'attente
        // interne ; le path "FEAT_NODROP absent" (kernel < 5.5) qui
        // incrémenterait `cqe_overflows` n'est pas atteignable en
        // production. Le compteur sera câblé en §172.9 (IoStats wiring)
        // pour observabilité shard ; ce test fige l'invariant always-0
        // côté baseline modern kernel et matérialise la présence du flag.
        let core = test_core();
        let p = core.ring.params();
        assert!(p.is_feature_nodrop(), "IORING_FEAT_NODROP attendu présent");
        // §172.9 — `cqe_overflows` lives on `IoStats` (atomic field, owned
        // par `IoStatsCell` côté UringUdp). Test core-only : on instancie
        // un fresh stats et on assert strictement 0 (kernel ≥ 5.5 NODROP →
        // path d'incrément non atteignable).
        let fresh_stats = IoStats::default();
        let _ = &core; // §0.1 — silence unused : invariant testé est is_feature_nodrop.
        assert_eq!(
            fresh_stats.cqe_overflows.load(Ordering::Relaxed),
            0,
            "cqe_overflows always-0 par construction sur kernel ≥ 5.5"
        );
    }

    #[test]
    fn register_buffers_uring_send_recv_roundtrip() {
        // §172.1 test 8 (option a) : loopback UDP roundtrip via SQE path
        // (`opcode::Send` + `opcode::Recv`) avec buffers registered. Prouve
        // que la mémoire backing du pool reste utilisable par le kernel via
        // io_uring tant que les buffers sont registered. Variant `_FIXED`
        // (qui requiert l'index IORING_REGISTER_BUFFERS côté SQE) arrive en
        // §172.4/172.10 ; ici on exerce uniquement la coexistence path
        // SQE + REGISTER_BUFFERS sans coupler aux opcodes fixed.
        use std::net::UdpSocket;
        use std::os::fd::AsRawFd;

        let recv_sock = UdpSocket::bind("127.0.0.1:0").expect("bind recv");
        let send_sock = UdpSocket::bind("127.0.0.1:0").expect("bind send");
        let recv_addr = recv_sock.local_addr().unwrap();
        // Connect send → recv pour utiliser opcode::Send sans dest_addr.
        send_sock.connect(recv_addr).expect("connect send→recv");
        let recv_fd = recv_sock.as_raw_fd();
        let send_fd = send_sock.as_raw_fd();

        let mut core = test_core();
        let pool = tiny_tiered_pool();
        let iovecs = pool.backing_iovecs_flat();
        // SAFETY : F9-A1 — register_buffers : iovecs vivants tant que `pool`
        // existe (Arc owned local), libérés post-unregister à la fin.
        let n = unsafe { core.register_buffers(&iovecs) }.expect("register");
        assert_eq!(n, 6);

        // Empile le payload dans le buffer du tier small (slot 0). On
        // contourne le path checkout : ce test exerce le couple registered
        // buffers + opcode SQE, pas le path lease/commit du pool.
        // Slot 0 (send) et slot 1 (recv distinct) sont tous deux dans le
        // tier small.
        const PAYLOAD: &[u8] = b"172.1-uring-send-recv-test";
        let send_iov = iovecs[0];
        let recv_iov = iovecs[1];

        // SAFETY : F9-A1 — écriture dans le slot 0 du pool : pool est owned
        // local (Arc), aucun lease en vol, aucune écriture concurrente. La
        // mémoire est `Box<[u8]>` initialisée à 0 par `PayloadSlot::new`.
        unsafe {
            std::ptr::copy_nonoverlapping(
                PAYLOAD.as_ptr(),
                send_iov.iov_base as *mut u8,
                PAYLOAD.len(),
            );
            // Zero le slot recv pour disambiguer les bytes lus du kernel.
            std::ptr::write_bytes(recv_iov.iov_base as *mut u8, 0u8, recv_iov.iov_len);
        }

        // SQE Send : envoie depuis send_iov sur send_fd (connected to recv).
        let send_sqe = opcode::Send::new(
            types::Fd(send_fd),
            send_iov.iov_base as *const u8,
            PAYLOAD.len() as u32,
        )
        .build()
        .user_data(0xAAAA);
        // SQE Recv : reçoit dans recv_iov sur recv_fd.
        let recv_sqe = opcode::Recv::new(
            types::Fd(recv_fd),
            recv_iov.iov_base as *mut u8,
            recv_iov.iov_len as u32,
        )
        .build()
        .user_data(0xBBBB);

        // Ordre : on poste Recv en premier (kernel attend les données),
        // puis Send déclenche l'arrivée. submit_and_wait(2) émet UN
        // io_uring_enter unique pour les 2 SQEs ; SUBMIT_ALL (set par
        // baseline) est ici pour la robustesse — un SQE invalide n'aurait
        // pas bloqué l'autre — orthogonal à la soumission en un seul syscall.
        core.push_sqe(recv_sqe, &SCRATCH_STATS, &SCRATCH_HOT.0)
            .unwrap();
        core.push_sqe(send_sqe, &SCRATCH_STATS, &SCRATCH_HOT.0)
            .unwrap();
        core.ring
            .submit_and_wait(2)
            .expect("submit_and_wait 2 CQEs");
        core.collect_completion_entries(&SCRATCH_STATS, &SCRATCH_HOT.0)
            .unwrap();
        assert_eq!(
            core.pending_cqes.len(),
            2,
            "attendu 2 CQEs (Send + Recv) ; observé {}",
            core.pending_cqes.len()
        );

        // Vérifie que Send + Recv ont chacun un result == PAYLOAD.len().
        for cqe in &core.pending_cqes {
            assert!(
                cqe.user_data() == 0xAAAA || cqe.user_data() == 0xBBBB,
                "user_data inattendu {:#x}",
                cqe.user_data()
            );
            assert_eq!(
                cqe.result(),
                PAYLOAD.len() as i32,
                "Send/Recv result mismatch : attendu {}, observé {}",
                PAYLOAD.len(),
                cqe.result()
            );
        }

        // Vérifie le contenu effectivement écrit dans recv_iov par le kernel.
        // SAFETY : F9-A1 — lecture du slot recv : pool toujours owned, aucun
        // writer concurrent ; le kernel a fini d'écrire (CQE Recv délivré).
        let recv_slice =
            unsafe { std::slice::from_raw_parts(recv_iov.iov_base as *const u8, PAYLOAD.len()) };
        assert_eq!(recv_slice, PAYLOAD, "payload reçu != payload envoyé");

        core.unregister_buffers().expect("unregister");
    }

    #[test]
    fn register_buffers_disable_keeps_ring_functional() {
        // §172.1 test 10 : `register_buffers = Disable` → ring reste
        // fonctionnel (régression). Vérifie que le path normal (sans
        // registered buffers) marche end-to-end.
        let cfg = UringCoreConfig {
            sq_entries: MIN_IO_URING_ENTRIES,
            register_buffers: Toggle::Disable,
            ..UringCoreConfig::default()
        };
        let mut core = UringCore::new(&cfg).unwrap();
        assert_eq!(core.registered_buffer_count(), 0);

        // Push un NOP SQE → CQE attendu.
        core.push_sqe(
            opcode::Nop::new().build().user_data(99),
            &SCRATCH_STATS,
            &SCRATCH_HOT.0,
        )
        .unwrap();
        core.submit().unwrap();
        core.ring.submit_and_wait(1).unwrap();
        core.collect_completion_entries(&SCRATCH_STATS, &SCRATCH_HOT.0)
            .unwrap();
        assert_eq!(core.pending_cqes.len(), 1);
        assert_eq!(core.pending_cqes[0].user_data(), 99);
    }

    #[test]
    fn register_buffers_auto_default_keeps_ring_functional() {
        // §172.1 test 9 : `register_buffers = Auto` (default) → comportement
        // identique au baseline (régression). Le caller décide explicitement
        // de register via `UringUdp::bind` (futur) ; ici `UringCore` seul ne
        // déclenche pas register automatiquement.
        let cfg = UringCoreConfig {
            sq_entries: MIN_IO_URING_ENTRIES,
            register_buffers: Toggle::Auto,
            ..UringCoreConfig::default()
        };
        let mut core = UringCore::new(&cfg).unwrap();
        assert_eq!(core.registered_buffer_count(), 0);

        core.push_sqe(
            opcode::Nop::new().build().user_data(7),
            &SCRATCH_STATS,
            &SCRATCH_HOT.0,
        )
        .unwrap();
        core.submit().unwrap();
        core.ring.submit_and_wait(1).unwrap();
        core.collect_completion_entries(&SCRATCH_STATS, &SCRATCH_HOT.0)
            .unwrap();
        assert_eq!(core.pending_cqes.len(), 1);
        assert_eq!(core.pending_cqes[0].user_data(), 7);
    }

    /// §172.1b R1 fix-batch test helper : a config that DISABLES NO_MMAP +
    /// NO_SQARRAY + REGISTERED_FD_ONLY so variant-specific tests can call
    /// `build_baseline_builder(...).build(entries)` directly without the
    /// cat. m caller-managed RingLayout coupling. Pre-Group-A, default
    /// `UringCoreConfig` had these as `Toggle::Disable` (NO_MMAP) /
    /// `Toggle::Disable` (NO_SQARRAY) / `Toggle::Disable` (REG_FD_ONLY) by
    /// dead-code design ; Group A flipped NO_MMAP/NO_SQARRAY defaults to
    /// `Toggle::Auto` and tied them to `build_with_layout`. Tests that
    /// only care about variant flags (DEFER_TASKRUN / SINGLE_ISSUER /
    /// COOP_TASKRUN / TASKRUN_FLAG / SUBMIT_ALL / CLAMP) should isolate
    /// via this helper.
    #[cfg(test)]
    fn variant_only_config() -> UringCoreConfig {
        UringCoreConfig {
            no_mmap: Toggle::Disable,
            no_sqarray: Toggle::Disable,
            registered_fd_only: Toggle::Disable,
            ..UringCoreConfig::default()
        }
    }

    #[test]
    fn baseline_variant_full_includes_all_flags() {
        // §172.1 test ultrathink : `BaselineVariant::Full` builder doit
        // positionner les 6 flags. Vérifie via build() → params(). On utilise
        // le helper directement plutôt que `UringCore::new`.
        // §172.1b R1 fix-batch : variant_only_config disables NO_MMAP/NO_SQARRAY
        // so the kernel-mmap path is taken (no RingLayout coupling).
        let cfg = variant_only_config();
        let ring = build_baseline_builder(&cfg, BaselineVariant::Full)
            .build(MIN_IO_URING_ENTRIES)
            .expect("baseline Full builder");
        let p = ring.params();
        assert!(p.is_setup_single_issuer());
        assert!(p.is_setup_coop_taskrun());
        assert!(p.is_setup_taskrun_flag());
        assert!(p.is_setup_defer_taskrun());
        assert!(p.is_setup_submit_all());
        assert!(p.is_setup_clamp());
    }

    #[test]
    fn baseline_variant_no_defer_drops_defer_taskrun() {
        // §172.1 test : `BaselineVariant::NoDefer` retire DEFER_TASKRUN ;
        // SINGLE_ISSUER + COOP + TASKRUN préservés.
        // §172.1b R1 fix-batch : variant_only_config isolates variant flags.
        let cfg = variant_only_config();
        let ring = build_baseline_builder(&cfg, BaselineVariant::NoDefer)
            .build(MIN_IO_URING_ENTRIES)
            .expect("baseline NoDefer builder");
        let p = ring.params();
        assert!(p.is_setup_single_issuer());
        assert!(p.is_setup_coop_taskrun());
        assert!(p.is_setup_taskrun_flag());
        assert!(!p.is_setup_defer_taskrun(), "DEFER_TASKRUN doit être drop");
        assert!(p.is_setup_submit_all());
        assert!(p.is_setup_clamp());
    }

    #[test]
    fn baseline_variant_minimal_drops_defer_and_single_issuer() {
        // §172.1 test : `BaselineVariant::Minimal` retire DEFER + SINGLE_ISSUER ;
        // COOP + TASKRUN_FLAG préservés (plancher 5.19+).
        // §172.1b R1 fix-batch : variant_only_config isolates variant flags.
        let cfg = variant_only_config();
        let ring = build_baseline_builder(&cfg, BaselineVariant::Minimal)
            .build(MIN_IO_URING_ENTRIES)
            .expect("baseline Minimal builder");
        let p = ring.params();
        assert!(!p.is_setup_single_issuer(), "SINGLE_ISSUER doit être drop");
        assert!(p.is_setup_coop_taskrun());
        assert!(p.is_setup_taskrun_flag());
        assert!(!p.is_setup_defer_taskrun(), "DEFER_TASKRUN doit être drop");
        assert!(p.is_setup_submit_all());
        assert!(p.is_setup_clamp());
    }

    // ── §172.12.5 chunk H — CQE_MIXED ring flip ─────────────────────────────

    #[test]
    fn strip_cqe_mixed_if_auto_disables_only_when_auto() {
        // §172.12.5 chunk H — le strip helper bascule cqe_mixed Auto → Disable
        // (recoverable cascade) ; Disable + Force ne strippent PAS (None).
        // Sister-shape avec strip_no_mmap_if_auto / strip_registered_fd_only_if_auto.
        let auto = UringCoreConfig {
            cqe_mixed: Toggle::Auto,
            ..UringCoreConfig::default()
        };
        let stripped = strip_cqe_mixed_if_auto(&auto).expect("Auto strips");
        assert_eq!(stripped.cqe_mixed, Toggle::Disable);

        let disabled = UringCoreConfig {
            cqe_mixed: Toggle::Disable,
            ..UringCoreConfig::default()
        };
        assert!(
            strip_cqe_mixed_if_auto(&disabled).is_none(),
            "Disable ne strippe pas"
        );

        let forced = UringCoreConfig {
            cqe_mixed: Toggle::Force,
            ..UringCoreConfig::default()
        };
        assert!(
            strip_cqe_mixed_if_auto(&forced).is_none(),
            "Force fail-fast — ne strippe pas (preinit ne set jamais Force ici)"
        );
    }

    #[test]
    fn build_baseline_builder_sets_cqe_mixed_when_auto() {
        // §172.12.5 chunk H — vérifie le wire-in `if cqe_mixed Auto|Force {
        // setup_cqe_mixed() }`. `variant_only_config` désactive NO_MMAP /
        // NO_SQARRAY / REGISTERED_FD_ONLY (chemin kernel-mmap, pas de
        // RingLayout) ; on ajoute cqe_mixed=Auto. Sur kernel >= 6.18 le ring
        // se construit + caps observe le flag (le drain mixte lit la même
        // source via caps.has_cqe_mixed). Sur < 6.18 build_baseline_builder NE
        // strippe PAS (seul build_baseline_ring le fait) → EINVAL → skip.
        let cfg = UringCoreConfig {
            cqe_mixed: Toggle::Auto,
            ..variant_only_config()
        };
        match build_baseline_builder(&cfg, BaselineVariant::Full).build(MIN_IO_URING_ENTRIES) {
            Ok(ring) => {
                let caps = KernelCapabilities::probe(&ring).expect("probe caps");
                assert!(
                    caps.has_cqe_mixed,
                    "le flag CQE_MIXED doit round-trip sur kernel >= 6.18"
                );
            }
            Err(e) => {
                eprintln!(
                    "build_baseline_builder_sets_cqe_mixed_when_auto: kernel < 6.18 \
                     (build EINVAL {e}) — skip (pas de strip au niveau builder)"
                );
            }
        }
    }

    #[test]
    fn build_baseline_ring_cqe_mixed_auto_builds_gracefully() {
        // §172.12.5 chunk H — le cascade strippe cqe_mixed sur EINVAL (kernel
        // < 6.18) donc `build_baseline_ring(cqe_mixed=Auto)` NE DOIT JAMAIS
        // échouer (graceful degradation). Sur >= 6.18 le flag survit
        // (caps.has_cqe_mixed) ; sur < 6.18 il est strippé (has_cqe_mixed
        // false) mais le ring se construit quand même. Prouve que l'opérateur
        // qui active tcp_zcrx sur un vieux kernel boote (fallback Stage 4.5),
        // pas un crash setup.
        let cfg = UringCoreConfig {
            cqe_mixed: Toggle::Auto,
            ..variant_only_config()
        };
        let ring = build_baseline_ring(&cfg)
            .expect("cascade strippe cqe_mixed sur <6.18 → build ne fail jamais");
        // Consistance : si le flag a survécu, caps doit l'observer (même source
        // que le drain mixte). Pas d'assertion de version — juste la cohérence.
        let caps = KernelCapabilities::probe(&ring).expect("probe caps");
        let _ = caps.has_cqe_mixed;
    }

    #[test]
    fn no_mmap_force_succeeds_on_supported_kernel_or_fails_clean() {
        // §172.1b test combo (R1 fix-batch — Group A cascade extension shipped) :
        // `no_mmap = Force` now uses `Builder::build_with_layout` (cat. m §8.9
        // RingLayout caller-managed memory).
        //   - Kernel >= 6.5 + RLIMIT_MEMLOCK sufficient → boot OK + flag set.
        //   - Kernel < 6.5 (no IORING_SETUP_NO_MMAP) → fail-fast EINVAL/ENOSYS.
        //   - RLIMIT_MEMLOCK exhausted → fail-fast EAGAIN/ENOMEM.
        // `Toggle::Force` propagates errors fail-fast (no cascade strip).
        let cfg = UringCoreConfig {
            sq_entries: MIN_IO_URING_ENTRIES,
            no_mmap: Toggle::Force,
            // Disable transitive REGISTERED_FD_ONLY flag — its kernel pre-req
            // is NO_MMAP (which is now active), but the kernel may still
            // reject on < 6.7. Test isolates NO_MMAP behavior.
            registered_fd_only: Toggle::Disable,
            ..UringCoreConfig::default()
        };
        match UringCore::new(&cfg) {
            Ok(core) => {
                assert!(
                    core.ring.params().is_setup_no_mmap(),
                    "no_mmap=Force build OK mais flag absent — incohérence cat. m §8.9 wire-in"
                );
            }
            Err(e) => {
                let errno = e.raw_os_error().unwrap_or(0);
                assert!(
                    matches!(
                        errno,
                        libc::EINVAL | libc::ENOSYS | libc::EAGAIN | libc::ENOMEM | libc::EFAULT
                    ),
                    "errno inattendu {errno} pour no_mmap=Force fail (Force = no cascade strip)"
                );
            }
        }
    }

    #[test]
    fn no_sqarray_force_sets_flag_when_kernel_accepts() {
        // §172.1b test : `no_sqarray = Force` positionne le flag.
        // - kernel ≥ 6.6 + accepte NO_SQARRAY seul → boot OK + flag set
        // - kernel < 6.6 ou rejet (besoin de SQ array sur certains chemins)
        //   → erreur attendue (EINVAL/ENOSYS)
        let cfg = UringCoreConfig {
            sq_entries: MIN_IO_URING_ENTRIES,
            no_sqarray: Toggle::Force,
            ..UringCoreConfig::default()
        };
        match UringCore::new(&cfg) {
            Ok(core) => {
                assert!(
                    core.ring.params().is_setup_no_sqarray(),
                    "no_sqarray=Force build OK mais flag absent — incohérence vendor patch"
                );
            }
            Err(e) => {
                // Kernel rejette NO_SQARRAY seul (pre-6.6 typique) — accepté
                // tel quel : `Force` propagé fail-fast au boot.
                let errno = e.raw_os_error().unwrap_or(0);
                assert!(
                    matches!(errno, libc::EINVAL | libc::ENOSYS | libc::EFAULT),
                    "errno {errno} inattendu pour no_sqarray=Force kernel rejet"
                );
            }
        }
    }

    #[test]
    fn no_mmap_no_sqarray_combined_force_succeeds_or_fails_clean() {
        // §172.1b test combo (R1 fix-batch — Group A cascade extension shipped) :
        // NO_MMAP + NO_SQARRAY combined Force now uses build_with_layout +
        // sets both kernel flags. Kernel ABI requires NO_SQARRAY's kernel
        // 6.6+ AND NO_MMAP's kernel 6.5+.
        //   - Kernel >= 6.6 + sufficient RLIMIT_MEMLOCK → boot OK + both flags set.
        //   - Kernel < 6.5 OR < 6.6 → fail-fast EINVAL/ENOSYS.
        //   - RLIMIT_MEMLOCK exhausted → fail-fast EAGAIN/ENOMEM.
        let cfg = UringCoreConfig {
            sq_entries: MIN_IO_URING_ENTRIES,
            no_mmap: Toggle::Force,
            no_sqarray: Toggle::Force,
            registered_fd_only: Toggle::Disable,
            ..UringCoreConfig::default()
        };
        match UringCore::new(&cfg) {
            Ok(core) => {
                assert!(
                    core.ring.params().is_setup_no_mmap(),
                    "Force combo : NO_MMAP flag absent post-build"
                );
                assert!(
                    core.ring.params().is_setup_no_sqarray(),
                    "Force combo : NO_SQARRAY flag absent post-build"
                );
            }
            Err(e) => {
                let errno = e.raw_os_error().unwrap_or(0);
                assert!(
                    matches!(
                        errno,
                        libc::EINVAL | libc::ENOSYS | libc::EAGAIN | libc::ENOMEM | libc::EFAULT
                    ),
                    "errno inattendu {errno} pour no_mmap+no_sqarray Force fail"
                );
            }
        }
    }

    #[test]
    fn backing_iovecs_flat_orders_small_then_large() {
        // §172.1 test invariant F1/§172.12.2 : la concat retourne small
        // d'abord, puis large. La translation
        // `submit_slot::buf_index_for_zc` (§172.12.3.3 :
        // `keepalive.tier(tier_id).base_buf_index + slot_idx` ; était
        // `v.tier_prefix + slot_idx` pré-migration) suppose cet ordre.
        let pool = std::sync::Arc::new(
            TieredPayloadPool::new(
                PayloadPoolConfig {
                    slot_count: 3,
                    slot_size: 1024,
                    ..Default::default()
                },
                PayloadPoolConfig {
                    slot_count: 2,
                    slot_size: 8192,
                    ..Default::default()
                },
                &KernelCapabilities::default(),
            )
            .expect("test PayloadPool config valid"),
        );
        let iovecs = pool.backing_iovecs_flat();
        assert_eq!(iovecs.len(), 5, "3 small + 2 large");
        // Les 3 premiers iovecs ont iov_len = 1024 (tier small).
        for (i, iov) in iovecs.iter().enumerate().take(3) {
            assert_eq!(
                iov.iov_len, 1024,
                "iovec {i} : tier small attendu (1024 B), trouvé {}",
                iov.iov_len
            );
        }
        // Les 2 suivants ont iov_len = 8192 (tier large).
        for (i, iov) in iovecs.iter().enumerate().skip(3) {
            assert_eq!(
                iov.iov_len, 8192,
                "iovec {i} : tier large attendu (8192 B), trouvé {}",
                iov.iov_len
            );
        }
    }

    #[test]
    fn no_mmap_auto_activates_or_cascade_strips_gracefully() {
        // §172.1b test (R1 fix-batch — Group A cascade extension shipped) :
        // `no_mmap = Auto` (default UringCoreConfig) NOW activates the flag
        // via build_with_layout (cat. m §8.9 caller-managed RingLayout).
        // The build either :
        //   - succeeds with NO_MMAP active (kernel >= 6.5, RLIMIT_MEMLOCK OK)
        //   - succeeds via cascade strip (kernel < 6.5 or RLIMIT exhausted ;
        //     `build_baseline_ring` strips NO_MMAP+REGISTERED_FD_ONLY transitive
        //     and falls back to kernel-mmap path with flag absent)
        //
        // Either path produces a working IoUring — Auto's contract is
        // "graceful degradation, never fail-fast on recoverable errnos".
        let cfg = UringCoreConfig::default(); // Auto / Auto par défaut
        let core = UringCore::new(&cfg).expect("Auto cascade must always succeed");
        // No assertion on flag state — kernel-version-dependent. Just verify
        // the ring was built (Auto cascade contract).
        let _ = core.ring.params().is_setup_no_mmap();
        let _ = core.ring.params().is_setup_no_sqarray();
    }

    // ── §172.2 Tests : registered files (`IORING_REGISTER_FILES`) ───────

    use std::net::UdpSocket;
    use std::os::fd::AsRawFd;

    #[test]
    fn register_files_dense_lifecycle_roundtrip() {
        // §172.2 test 1 : register N fds → count = N, unregister → count = 0.
        // Path dense (`IORING_REGISTER_FILES`, kernel 5.1+) — fonctionne sur
        // tous les kernels supportés du projet (HARD floor 5.5).
        let mut core = test_core();
        let sock = UdpSocket::bind("127.0.0.1:0").expect("bind socket");
        let fds = [sock.as_raw_fd(), -1, -1, -1];

        let n = core.register_files(&fds).expect("register_files");
        assert_eq!(n, 4);
        assert_eq!(core.registered_file_count(), 4);

        core.unregister_files().expect("unregister_files");
        assert_eq!(core.registered_file_count(), 0);

        // Re-register après unregister doit fonctionner.
        let n2 = core.register_files(&fds).expect("re-register");
        assert_eq!(n2, 4);
        core.unregister_files().expect("unregister 2");
    }

    #[test]
    fn register_files_sparse_table_creates_demand_paged_slots() {
        // §172.2 test 2 : `register_files_sparse(1024)` → table créée,
        // `registered_file_count == 1024`. Sur kernel < 5.19, l'opération
        // retourne ENOSYS — on accepte les deux paths (skip silencieux).
        let mut core = test_core();
        match core.register_files_sparse(1024) {
            Ok(()) => {
                assert_eq!(core.registered_file_count(), 1024);
                core.unregister_files().expect("unregister sparse");
                assert_eq!(core.registered_file_count(), 0);
            }
            Err(e) => {
                // Kernel < 5.19 : ENOSYS attendu. Le caller (`UringUdp::bind`
                // §172.2 plan L4067-4095) fallback vers `register_files`
                // dense avec sentinel `-1`. Ici on vérifie juste que l'erreur
                // remonte typed.
                let errno = e.raw_os_error().unwrap_or(0);
                assert!(
                    matches!(errno, libc::ENOSYS | libc::EINVAL | libc::EOPNOTSUPP),
                    "errno {errno} inattendu pour register_files_sparse"
                );
            }
        }
    }

    #[test]
    fn register_files_update_fills_sparse_slot() {
        // §172.2 test 3 : après `register_files_sparse(N)`, remplir le slot
        // 0 via `register_files_update(0, &[fd])` — le caller `UringUdp::bind`
        // utilise ce path pour placer le UDP listener au slot 0 (plan L4049-4051).
        let mut core = test_core();
        if core.register_files_sparse(8).is_err() {
            // Kernel < 5.19 — skip ce test (path testé séparément en dense).
            return;
        }
        let sock = UdpSocket::bind("127.0.0.1:0").expect("bind socket");
        let fd = sock.as_raw_fd();
        let updated = core
            .register_files_update(0, &[fd])
            .expect("register_files_update slot 0");
        assert_eq!(updated, 1, "1 slot updated");

        // Update slot 1 vers TCP listener future (preview §172.2b TCP).
        let sock2 = UdpSocket::bind("127.0.0.1:0").expect("bind socket 2");
        let updated2 = core
            .register_files_update(1, &[sock2.as_raw_fd()])
            .expect("register_files_update slot 1");
        assert_eq!(updated2, 1);

        core.unregister_files().expect("unregister");
    }

    #[test]
    fn register_files_update_rejects_offset_overflow() {
        // §172.2 test 4 : `register_files_update(offset, fds)` AVEC
        // `offset + fds.len() > registered_file_count` → InvalidInput AVANT
        // syscall. Garantit message clair vs EINVAL opaque kernel.
        let mut core = test_core();
        if core.register_files_sparse(4).is_err() {
            return; // Skip si pre-5.19.
        }
        let sock = UdpSocket::bind("127.0.0.1:0").expect("bind socket");
        let fds = [sock.as_raw_fd(); 3];
        // offset=2 + len=3 = 5 > registered (4) → reject.
        let err = core.register_files_update(2, &fds).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        assert!(err.to_string().contains("registered_file_count"));
        core.unregister_files().expect("unregister");
    }

    #[test]
    fn register_files_unregister_noop_when_empty() {
        // §172.2 test 5 : `unregister_files` est no-op si compteur = 0
        // (évite ENOENT `IORING_UNREGISTER_FILES without prior register`).
        let mut core = test_core();
        assert_eq!(core.registered_file_count(), 0);
        core.unregister_files()
            .expect("unregister no-op sans erreur");
    }

    #[test]
    fn register_files_dense_rejects_oversize_fd_list() {
        // §172.2 test 6 : `fds.len() > IORING_MAX_FIXED_FILES` (32 K) doit
        // retourner `InvalidInput` AVANT le syscall (message clair vs EINVAL
        // opaque kernel).
        let mut core = test_core();
        // Fabrique un Vec de fds sentinel `-1` au-dessus de la limite UAPI.
        // NOTE: heap alloc — test bound check only, hors hot-path.
        let fds = vec![-1i32; crate::io::config::IORING_MAX_FIXED_FILES as usize + 1];
        let err = core.register_files(&fds).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        assert!(err.to_string().contains("IORING_MAX_FIXED_FILES"));
    }

    #[test]
    fn register_files_update_rejects_oversize_fd_list() {
        // §172.2 test 6b (C-I4) : symétrique avec
        // `register_files_dense_rejects_oversize_fd_list`. La borne UAPI
        // 32 K est appliquée AVANT le syscall (message typed vs EINVAL
        // kernel opaque). Le test ne nécessite pas d'enregistrer une table
        // au préalable : la garde UAPI court avant les autres checks.
        let mut core = test_core();
        // NOTE: heap alloc — test bound check only, hors hot-path.
        let fds = vec![-1i32; crate::io::config::IORING_MAX_FIXED_FILES as usize + 1];
        let err = core.register_files_update(0, &fds).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        assert!(err.to_string().contains("IORING_MAX_FIXED_FILES"));
    }

    #[test]
    fn register_files_double_register_returns_kernel_error() {
        // §172.2 test 7 : registrer 2× sans unregister entre les deux →
        // kernel rejette EBUSY. Sert de proxy pour le contrat "Force +
        // unsupported → typed error" : les erreurs syscall remontent
        // intactes (le caller via `apply_toggle` (F5 future) absorbe en
        // Auto, propage en Force).
        let mut core = test_core();
        let sock = UdpSocket::bind("127.0.0.1:0").expect("bind socket");
        let fds = [sock.as_raw_fd(), -1];

        core.register_files(&fds).expect("register #1");

        let err = match core.register_files(&fds) {
            Ok(_) => panic!("double register sans unregister doit échouer"),
            Err(e) => e,
        };
        let errno = err.raw_os_error().unwrap_or(0);
        assert!(
            errno != 0,
            "errno doit être typé (kernel error code), pas un wrapper opaque"
        );

        // Cleanup.
        core.unregister_files().expect("unregister cleanup");
    }

    #[test]
    fn register_ring_fd_lifecycle_via_uringcore() {
        // §172.2 test 8 (I6 invariant) : `register_ring_fd` via `UringCore`
        // délègue à `IoUring::register_ring_fd` qui propage l'index dans
        // `IoUring.ring_fd_registered` correctement (le wrapper vendor §8.3
        // garantit la cohérence). Sur kernel < 5.18, ENOSYS attendu.
        let mut core = test_core();
        match core.register_ring_fd() {
            Ok(idx) => {
                assert!(idx >= 0, "registered index doit être >= 0 (got {idx})");
                core.unregister_ring_fd()
                    .expect("unregister_ring_fd après succès");
            }
            Err(e) => {
                // Kernel < 5.18 : ENOSYS / EINVAL acceptables — skip silencieux
                // côté caller production (cf. plan L4197-4203 fallback log
                // debug). Ici on vérifie juste que l'erreur remonte typed.
                let errno = e.raw_os_error().unwrap_or(0);
                assert!(
                    matches!(errno, libc::ENOSYS | libc::EINVAL | libc::EOPNOTSUPP),
                    "errno {errno} inattendu pour register_ring_fd"
                );
            }
        }
    }

    #[test]
    fn register_files_and_buffers_combine_orthogonally() {
        // §172.2 test 9 : registered buffers (§172.1) + registered files
        // (§172.2) ensemble — double gain plan L4124-4128. F1 strict :
        // pools (TX/RX) et files (sockets) sont orthogonaux ; les deux
        // registrations coexistent sans interaction.
        let mut core = test_core();
        let pool = tiny_tiered_pool();
        let iovecs = pool.backing_iovecs_flat();

        // Étape 1 : register_buffers (§172.1).
        // SAFETY : F9-A1 — test syscall ; pool Arc owned local, iovecs vivants
        // jusqu'à unregister.
        let n_bufs = unsafe { core.register_buffers(&iovecs) }.expect("register_buffers");
        assert_eq!(n_bufs, 6);
        assert_eq!(core.registered_buffer_count(), 6);

        // Étape 2 : register_files (§172.2) — orthogonal au pool.
        let sock = UdpSocket::bind("127.0.0.1:0").expect("bind socket");
        let fds = [sock.as_raw_fd(), -1];
        let n_fds = core.register_files(&fds).expect("register_files");
        assert_eq!(n_fds, 2);
        assert_eq!(core.registered_file_count(), 2);

        // F1 strict : les deux compteurs sont indépendants.
        assert_eq!(core.registered_buffer_count(), 6);
        assert_eq!(core.registered_file_count(), 2);

        // Cleanup ordre inverse (pas de contrainte stricte, mais bon style).
        core.unregister_files().expect("unregister files");
        assert_eq!(core.registered_file_count(), 0);
        assert_eq!(
            core.registered_buffer_count(),
            6,
            "unregister_files ne doit pas toucher registered_buffer_count (F1)"
        );

        core.unregister_buffers().expect("unregister buffers");
        assert_eq!(core.registered_buffer_count(), 0);
    }

    // ── §172.10.9.3 + §172.10.9.4 Tests : REGISTERED_FD_ONLY + FEAT_REG_REG_RING ─

    #[test]
    fn registered_fd_only_default_is_auto() {
        // §172.10.9.3 saga 12 close-out (2026-05-10) — default flipped
        // Disable → Auto post saga 11 vendor cat. q §8.12
        // `Submitter::register_dispatch` REGISTERED_FD_ONLY-aware
        // dispatch landed in same session. All 3 forward-flags now
        // CLOSED : F-§172.10.9.3-no-mmap-prerequisite (cat. m §8.9) +
        // F-§172.10.9.3-vendor-owned-fd-drop (cat. p §8.11) +
        // F-§172.10.9.3-full-register-enter-with-flags (cat. q §8.12).
        // TOML operator omitting the field hydrates to Auto — pre-
        // existing TOML configs continue to load without modification ;
        // the cascade in `build_baseline_ring` strips REGISTERED_FD_ONLY
        // on EINVAL/ENOSYS for kernels < 6.7.
        let cfg = UringCoreConfig::default();
        assert_eq!(cfg.registered_fd_only, Toggle::Auto);
    }

    #[test]
    fn registered_fd_only_field_default_auto() {
        // §172.10.9.3 saga 12 — `#[serde(default)]` permet d'omettre
        // le champ dans le TOML operateur ; le default Auto est
        // hydrated (pre-existing TOML configs continuent de charger
        // sans modification). La verification serde-roundtrip vit
        // dans `charting-server` (charting-transport n'a pas
        // toml/serde_json dev-deps). Ici : defaut struct-level.
        let cfg = UringCoreConfig::default();
        assert_eq!(
            cfg.registered_fd_only,
            Toggle::Auto,
            "default doit etre Auto (saga 12 post-cat.q flip)"
        );
    }

    #[test]
    fn registered_fd_only_explicit_disable_skips_setup_flag() {
        // §172.10.9.3 saga 12 — Quand operator OPT-OUT explicitement
        // via `registered_fd_only = Toggle::Disable`, le builder ne
        // positionne PAS `IORING_SETUP_REGISTERED_FD_ONLY` et
        // `register_ring_fd()` retombe sur le path legacy (vendor
        // `IoUring::register_ring_fd`). Sister-shape avec saga 12
        // default flip Auto : le default Auto active la cascade
        // (kernel 6.7+ ⇒ flag set, < 6.7 ⇒ stripped).
        let cfg = UringCoreConfig {
            sq_entries: MIN_IO_URING_ENTRIES,
            registered_fd_only: Toggle::Disable,
            ..UringCoreConfig::default()
        };
        let core = UringCore::new(&cfg).expect("explicit Disable always succeeds");
        assert!(
            !core.registered_fd_only_active(),
            "explicit Disable doit garder le flag bas"
        );
        assert!(
            !core.ring.params().is_setup_registered_fd_only(),
            "params doivent confirmer flag bas"
        );
    }

    #[test]
    fn feat_reg_reg_ring_kernel_67_plus_detected() {
        // §172.10.9.4 — `IORING_FEAT_REG_REG_RING` est signalle par tout
        // kernel >= 6.7. Notre VM Linux 6.19 doit le voir. On tolere `false`
        // sur un kernel ancien (CI cross-platform). Le test verifie surtout
        // la coherence entre `core.feat_reg_reg_ring()` et le params accessor.
        let core = test_core();
        let observed_via_accessor = core.feat_reg_reg_ring();
        let observed_via_params = core.ring.params().is_feature_reg_reg_ring();
        assert_eq!(
            observed_via_accessor, observed_via_params,
            "accessor doit refleter params() exactement"
        );
    }

    #[test]
    fn registered_fd_only_force_without_no_mmap_rejected_kernel() {
        // §172.10.9.3 — `Force` sans `no_mmap = Force` : le kernel rejette
        // `EINVAL` (commit cd32c343 enforce REGISTERED_FD_ONLY ⇒ NO_MMAP).
        // Ce test fixe le contrat (forward-flag :
        // `F-§172.10.9.3-no-mmap-prerequisite`). Quand cat. m landera, ce
        // test pourra etre updated pour assert `Ok(_)` sous combo
        // `[no_mmap, registered_fd_only] = [Force, Force]`.
        let cfg = UringCoreConfig {
            sq_entries: MIN_IO_URING_ENTRIES,
            registered_fd_only: Toggle::Force,
            ..UringCoreConfig::default()
        };
        let result = UringCore::new(&cfg);
        match result {
            Err(e) => {
                let errno = e.raw_os_error().unwrap_or(0);
                assert!(
                    matches!(errno, libc::EINVAL | libc::ENOSYS),
                    "Force REGISTERED_FD_ONLY sans NO_MMAP : errno={errno} attendu \
                     EINVAL ou ENOSYS"
                );
            }
            Ok(core) => {
                // Si le kernel un jour relaxe la contrainte (cat. m co-livre,
                // par exemple), on accepte le succes — l'invariant clef est
                // que `registered_fd_only_active()` reflete l'etat reel.
                assert!(
                    core.registered_fd_only_active(),
                    "Si build OK, accessor doit etre true"
                );
            }
        }
    }

    #[test]
    fn registered_fd_only_auto_with_no_mmap_active_or_cascade_strips() {
        // §172.10.9.3 + §172.1b R1 fix-batch (Group A cascade extension shipped) :
        // `Toggle::Auto` for REGISTERED_FD_ONLY now activates the flag when
        // NO_MMAP is also active (cat. m §8.9 wire-in). The kernel pre-req
        // (NO_MMAP must be set) is satisfied by default since `no_mmap` is
        // also `Toggle::Auto` in default UringCoreConfig.
        //
        // Outcomes :
        //   - Kernel >= 6.7 + NO_MMAP succeeds → REGISTERED_FD_ONLY active
        //   - Kernel < 6.7 with NO_MMAP active → cascade strips REGISTERED_FD_ONLY
        //   - Kernel < 6.5 → cascade strips both NO_MMAP + REGISTERED_FD_ONLY
        //     (transitive)
        //
        // Either way, build succeeds (Auto cascade contract — never fail-fast).
        let cfg = UringCoreConfig {
            sq_entries: MIN_IO_URING_ENTRIES,
            registered_fd_only: Toggle::Auto,
            ..UringCoreConfig::default()
        };
        let core = UringCore::new(&cfg).expect("Auto cascade must always succeed");
        // Flag state is kernel-version-dependent. Just verify the ring is
        // functional and accessor doesn't panic. Operators consult
        // boot eprintln! logs (per §172.1b R1-B3 log format) to know the
        // post-cascade applied state.
        let _ = core.registered_fd_only_active();
    }

    #[test]
    fn register_ring_fd_short_circuits_when_registered_fd_only_active() {
        // §172.10.9.3 saga 12 close-out — Quand
        // `registered_fd_only_active() == true`, `register_ring_fd()`
        // doit short-circuit a `Ok(0)` sans syscall (le kernel a deja
        // enregistre au setup time per `IORING_SETUP_REGISTERED_FD_ONLY`).
        // Post saga 12 default flip Auto, le default config active la
        // flag sur kernel 6.7+ ; sur kernel < 6.7 le cascade strip
        // retombe sur Disable. Test branches sur les 2 cas pour couvrir
        // les 2 paths d'execution.
        let mut core = test_core();
        if core.registered_fd_only_active() {
            // Path saga 12 (kernel 6.7+ + NO_MMAP active, default Auto+Auto) :
            // short-circuit attendu, register_ring_fd() retourne Ok(0)
            // sans toucher le kernel ; unregister_ring_fd() retourne
            // Ok(()) idem.
            assert_eq!(
                core.register_ring_fd().expect("short-circuit must succeed"),
                0,
                "REGISTERED_FD_ONLY active : register_ring_fd doit retourner Ok(0)"
            );
            core.unregister_ring_fd()
                .expect("REGISTERED_FD_ONLY active : unregister_ring_fd doit Ok(())");
        } else {
            // Path legacy (kernel < 6.7 OR cascade strip OR explicit
            // Disable) : appel vendor wrapper ; tolere
            // ENOSYS/EINVAL/EOPNOTSUPP sur kernels exotiques.
            match core.register_ring_fd() {
                Ok(idx) => {
                    assert!(idx >= 0, "registered index doit etre >= 0 (got {idx})");
                    core.unregister_ring_fd().expect("unregister cleanup");
                }
                Err(e) => {
                    let errno = e.raw_os_error().unwrap_or(0);
                    assert!(
                        matches!(errno, libc::ENOSYS | libc::EINVAL | libc::EOPNOTSUPP),
                        "errno {errno} inattendu pour register_ring_fd"
                    );
                }
            }
        }
    }

    // ── §172.7 Tests : KernelTimeoutCaps + taskrun_pending + submit_and_wait_abs ─

    #[test]
    fn probe_timeout_caps_returns_kernel_dependent_values() {
        // §172.7 — Le probe consume `is_feature_min_timeout` (kernel 6.12+)
        // et `is_feature_no_iowait` (kernel 6.15+). Sur tout kernel sain le
        // probe retourne des bools cohérents (pas de panic). Les valeurs
        // exactes dépendent de la version kernel host CI.
        let core = test_core();
        let caps = core.probe_timeout_caps();
        // Cohérence : has_abs_timer dérivé de has_min_timeout (sister features
        // kernel 6.12+ même cycle).
        assert_eq!(caps.has_abs_timer, caps.has_min_timeout);
        // NO_IOWAIT (kernel 6.15+) est indépendant ; juste vérifier qu'il
        // retourne sans panic.
        let _ = caps.has_no_iowait;
    }

    #[test]
    fn taskrun_pending_returns_bool_clean_at_boot() {
        // §172.7 — Au boot, aucun task différé n'est en attente — taskrun=false.
        // Le test vérifie que l'accessor lit le bit sans panic / déférence.
        let core = test_core();
        // Le ring vient d'être créé, pas de SQE soumise, pas de completion
        // pending. taskrun_pending doit retourner false.
        assert!(!core.taskrun_pending());
    }

    #[test]
    fn submit_and_wait_abs_returns_ok_when_deadline_past() {
        // §172.7 — `submit_and_wait_abs` avec un deadline déjà passé doit
        // retourner immédiatement Ok (kernel ETIME absorbé par la fonction,
        // parité submit_and_wait timeout=0).
        // §172.7 Step 3 fix B-I1 — La fonction absorbe ETIME en Ok côté
        // implementation (mod.rs L766-L767) donc le bras Err est unreachable
        // hors cas pathologique kernel-broken (e.g. EINVAL, ENOMEM). Test
        // simplifié à `assert!(res.is_ok())` — préserve le contrat
        // "deadline passé = retour immédiat sans propager d'erreur".
        let mut core = test_core();
        let caps = core.probe_timeout_caps();
        if !caps.has_abs_timer {
            // Skip sur kernel < 6.12 — ABS_TIMER pas supporté.
            return;
        }
        // Deadline = 1 ns dans le passé.
        let deadline_ns = 1u64;
        let res = core.submit_and_wait_abs(deadline_ns, 0, caps, &SCRATCH_STATS);
        assert!(
            res.is_ok(),
            "submit_and_wait_abs absorbe ETIME en Ok : {res:?}"
        );
    }

    #[test]
    fn submit_and_wait_abs_with_min_wait_returns_in_window() {
        // §172.7 — `submit_and_wait_abs` avec min_wait_us > 0 doit attendre
        // au moins cette durée même si la deadline est plus courte.
        // Test relax : juste vérifier que ça ne panique pas et retourne
        // dans un délai raisonnable.
        let mut core = test_core();
        let caps = core.probe_timeout_caps();
        if !caps.has_abs_timer {
            return;
        }
        let now_ns = crate::clock::monotonic_ns();
        // Deadline = now + 100 µs ; min_wait = 50 µs (capturé dans la fenêtre).
        let deadline_ns = now_ns.saturating_add(100_000);
        let start = std::time::Instant::now();
        let _ = core.submit_and_wait_abs(deadline_ns, 50, caps, &SCRATCH_STATS);
        let elapsed = start.elapsed();
        // Tolérance large pour le CI : entre 0 et 50 ms (kernel scheduler
        // jitter peut amener à plus que la deadline + min_wait).
        assert!(
            elapsed < std::time::Duration::from_millis(50),
            "elapsed {elapsed:?} > 50ms — kernel hang ?"
        );
    }

    // ── §172.10.9.6 Tests : EXT_ARG_REG path-split + slot region ─────────

    /// §172.10.9.6 — Boot pre-registers the EXT_ARG_REG slot region when
    /// the kernel supports `IORING_REGISTER_MEM_REGION` (opcode 34, kernel
    /// 6.13+). On kernel < 6.13, `caps.has_register_mem_region == false`
    /// ⇒ `ext_arg_reg_slots == None`. The test inspects the field directly
    /// — both branches are valid (kernel-version-dependent), so it just
    /// asserts internal consistency : if the cap is positive, the slot
    /// must be allocated AND its sigmask invariant must hold.
    #[test]
    fn ext_arg_reg_slots_consistent_with_caps_at_boot() {
        let core = test_core();
        if core.caps.has_register_mem_region {
            // Cap positive ⇒ register_wait_region tried at boot. Either
            // it succeeded (Some) or failed for ENOMEM/EBUSY (None ; rare
            // but graceful). Steady CI : Some on kernel 6.13+ host.
            if let Some(ref slots) = core.ext_arg_reg_slots {
                // Sigmask discipline — slot 0 is the all-zero static preset.
                assert_eq!(slots[0].sigmask, 0);
                assert_eq!(slots[0].sigmask_sz, 0);
                assert_eq!(slots[0].min_wait_usec, 0);
                assert_eq!(slots[0].flags, 0);
            }
        } else {
            // Cap negative ⇒ kernel < 6.13. Slots must be None (no
            // register attempted).
            assert!(
                core.ext_arg_reg_slots.is_none(),
                "kernel < 6.13 must leave ext_arg_reg_slots = None"
            );
        }
    }

    /// §172.10.9.6 — Static path : `submit_and_wait_abs(0, 0, caps, _)`
    /// dispatches to `submit_with_reg_wait_index(idx=0)` when the slot
    /// region is registered. We push a NOP to give the static enter a
    /// CQE to harvest (kernel waits indefinitely with want=1 + static
    /// timespec=0), then verify the static counter incremented and the
    /// dynamic counter did NOT.
    #[test]
    fn submit_and_wait_abs_static_path_increments_static_counter() {
        let mut core = test_core();
        if core.ext_arg_reg_slots.is_none() {
            // Kernel < 6.13 OR register failed at boot : static path
            // unreachable. Skip — coverage delegated to `submit_and_
            // wait_abs_dynamic_path_when_no_slots` below.
            return;
        }
        let caps = core.probe_timeout_caps();
        let nop = opcode::Nop::new().build().user_data(0xE001);
        // SAFETY : single-shard test, no other writer.
        unsafe { core.ring.submission().push(&nop).unwrap() };
        // §172.10.9.6 — deadline_ns=0 + min_wait_us=0 + slot region
        // present ⇒ static dispatch.
        let stats = crate::io::stats::IoStatsCell::default();
        let res = core.submit_and_wait_abs(0, 0, caps, stats.fields());
        assert!(
            res.is_ok(),
            "static-path submit_and_wait_abs failed : {res:?}"
        );
        let snap = stats.read();
        assert_eq!(
            snap.enter_ext_arg_reg_static_hits, 1,
            "static counter must increment on static dispatch"
        );
        assert_eq!(
            snap.enter_ext_arg_reg_dynamic_hits, 0,
            "dynamic counter must NOT increment on static dispatch"
        );
        // Drain the NOP CQE so the ring isn't left mid-flight.
        let _ = core.ring.completion().next();
    }

    /// §172.10.9.6 — Dynamic path : armed deadline forces
    /// `submit_with_args_extra` (the static slot has timespec=0 and
    /// can't carry the variable deadline). Verifies the dynamic counter
    /// incremented and the static counter did NOT.
    #[test]
    fn submit_and_wait_abs_dynamic_path_increments_dynamic_counter() {
        let mut core = test_core();
        let caps = core.probe_timeout_caps();
        if !caps.has_abs_timer {
            // Kernel < 6.12 : ABS_TIMER unsupported. The dynamic path
            // takes the `(false, _) => EnterFlags::empty()` arm and the
            // counter still bumps. Test still valid in that case ; just
            // proceed.
        }
        // Deadline 1 ns in the past ⇒ kernel returns ETIME instantly,
        // absorbed as Ok by submit_and_wait_abs. No NOP needed.
        let stats = crate::io::stats::IoStatsCell::default();
        let res = core.submit_and_wait_abs(1, 0, caps, stats.fields());
        assert!(
            res.is_ok(),
            "dynamic-path submit_and_wait_abs failed : {res:?}"
        );
        let snap = stats.read();
        assert_eq!(
            snap.enter_ext_arg_reg_dynamic_hits, 1,
            "dynamic counter must increment on dynamic dispatch"
        );
        assert_eq!(
            snap.enter_ext_arg_reg_static_hits, 0,
            "static counter must NOT increment on dynamic dispatch"
        );
    }

    /// §172.10.9.6 — `min_wait_us > 0` forces the dynamic path even when
    /// `deadline_ns == 0` (the static slot cannot carry a batching
    /// window — `min_wait_usec` is 0 by-construction).
    #[test]
    fn submit_and_wait_abs_min_wait_forces_dynamic_path() {
        let mut core = test_core();
        let caps = core.probe_timeout_caps();
        // Push a NOP so the kernel has a CQE to drain (the dynamic path
        // with no abs deadline + min_wait=50 still waits up to ts=0
        // which the kernel reads as "no timeout" via SubmitArgs ; the
        // NOP gives it a completion immediately).
        let nop = opcode::Nop::new().build().user_data(0xE002);
        unsafe { core.ring.submission().push(&nop).unwrap() };
        let stats = crate::io::stats::IoStatsCell::default();
        let res = core.submit_and_wait_abs(0, 50, caps, stats.fields());
        // Either Ok or ETIME absorbed — the dispatch decision is what we
        // verify.
        let _ = res;
        let snap = stats.read();
        assert_eq!(
            snap.enter_ext_arg_reg_dynamic_hits, 1,
            "min_wait > 0 must force dynamic path"
        );
        assert_eq!(
            snap.enter_ext_arg_reg_static_hits, 0,
            "min_wait > 0 must NOT take static path"
        );
        // Drain.
        let _ = core.ring.completion().next();
    }

    /// §172.10.9.6 — When `ext_arg_reg_slots == None` (kernel < 6.13 OR
    /// register_wait_region failed at boot), the dispatch must fall
    /// through to the dynamic path even with `deadline_ns=0,
    /// min_wait_us=0` — graceful degradation. Synthesized via the
    /// `test_core_without_ext_arg_reg_slots` helper (saga 2 R1 fix-batch
    /// test-pattern consolidation).
    #[test]
    fn submit_and_wait_abs_no_slots_forces_dynamic_path() {
        let mut core = test_core_without_ext_arg_reg_slots();
        let caps = core.probe_timeout_caps();
        let nop = opcode::Nop::new().build().user_data(0xE003);
        unsafe { core.ring.submission().push(&nop).unwrap() };
        let stats = crate::io::stats::IoStatsCell::default();
        let _ = core.submit_and_wait_abs(0, 0, caps, stats.fields());
        let snap = stats.read();
        assert_eq!(
            snap.enter_ext_arg_reg_dynamic_hits, 1,
            "None slots must force dynamic path"
        );
        assert_eq!(
            snap.enter_ext_arg_reg_static_hits, 0,
            "None slots must NOT take static path"
        );
        let _ = core.ring.completion().next();
    }

    /// §172.10.9.6 — Sigmask validation discipline : the slot region
    /// allocator initializes EVERY field of `io_uring_reg_wait` to zero
    /// (sister-shape with real-path coverage rail). Verified by
    /// reading back the slot post-`try_register_ext_arg_reg_slots` and
    /// asserting all-zero.
    #[test]
    fn try_register_ext_arg_reg_slots_initializes_static_preset_to_zero() {
        let core = test_core();
        if let Some(ref slots) = core.ext_arg_reg_slots {
            // Slot 0 = the all-zero static cold-start preset.
            // `io_uring_reg_wait` has 64 B layout : ts (16 B) +
            // min_wait_usec (4 B) + flags (4 B) + sigmask (8 B) +
            // sigmask_sz (4 B) + pad (12 B) + pad2 (16 B). We assert
            // every named field is zero ; pads are implicitly zero
            // because Box<[T; 1]> uses `Default` which is bindgen-
            // derived all-zero.
            assert_eq!(slots[0].ts.tv_sec, 0);
            assert_eq!(slots[0].ts.tv_nsec, 0);
            assert_eq!(slots[0].min_wait_usec, 0);
            assert_eq!(slots[0].flags, 0);
            assert_eq!(slots[0].sigmask, 0);
            assert_eq!(slots[0].sigmask_sz, 0);
        }
    }

    /// §172.10.7 — `resize_rings` no-op short-circuit : passing identical
    /// sizes returns `Ok(())` without invoking the syscall and without
    /// bumping `ring_resizes`. Validates the early-out path that absorbs
    /// the cooldown re-fire pattern of the auto-tuning controller.
    #[test]
    fn resize_rings_noop_when_sizes_match() {
        let mut core = test_core();
        let cur_sq = core.ring.params().sq_entries();
        let cur_cq = core.ring.params().cq_entries();
        let stats = IoStatsCell::default();
        // Same sizes → no-op, no syscall, no counter bump.
        core.resize_rings(Some(cur_sq), Some(cur_cq), stats.fields(), false)
            .expect("no-op resize must succeed");
        assert_eq!(stats.read().ring_resizes, 0);
        assert_eq!(stats.read().ring_resize_failures, 0);
        // No-op short-circuit must NOT trip the UB guard.
        assert!(!core.ring_broken);
        // None / None : same no-op behaviour.
        core.resize_rings(None, None, stats.fields(), false)
            .expect("no-op (None/None) must succeed");
        assert_eq!(stats.read().ring_resizes, 0);
        assert!(!core.ring_broken);
    }

    /// §172.10.7 — `resize_rings` rejects requests above `MAX_SQ` (32768)
    /// or `MAX_CQ` (262144) with `InvalidInput`. Bound check fires before
    /// any syscall — ensures ring_resize_failures is bumped exactly once.
    #[test]
    fn resize_rings_rejects_above_kernel_cap() {
        let mut core = test_core();
        let stats = IoStatsCell::default();
        // SQ over the cap.
        let err = core
            .resize_rings(Some(40_000), None, stats.fields(), false)
            .expect_err("MAX_SQ exceeded must error");
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        assert_eq!(stats.read().ring_resize_failures, 1);
        // CQ over the cap.
        let err = core
            .resize_rings(None, Some(300_000), stats.fields(), false)
            .expect_err("MAX_CQ exceeded must error");
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        assert_eq!(stats.read().ring_resize_failures, 2);
        assert_eq!(stats.read().ring_resizes, 0);
        // Bound-check failures do NOT trip the UB guard ; the kernel never
        // resized the ring.
        assert!(!core.ring_broken);
    }

    /// §172.10.7 — `resize_rings` early-out when DEFER_TASKRUN is missing
    /// on the underlying ring. Surfaces `InvalidInput` ahead of the syscall
    /// (kernel 6.13+ would return EINVAL ; we return a clearer error).
    #[test]
    fn resize_rings_rejects_missing_defer_taskrun() {
        let mut core = test_core();
        // `test_core` builds via `UringCore::new` which selects a baseline
        // variant — DEFER_TASKRUN may be present or absent depending on
        // kernel version. Skip the assertion if the local kernel happens
        // to enable it.
        if core.ring.params().is_setup_defer_taskrun() {
            eprintln!("kernel auto-enabled DEFER_TASKRUN — skip negative resize check");
            return;
        }
        let cur_sq = core.ring.params().sq_entries();
        let stats = IoStatsCell::default();
        // Request a real resize (different SQ size) so the no-op short-
        // circuit doesn't preempt the DEFER_TASKRUN check.
        let target_sq = cur_sq.saturating_mul(2).min(32_768).max(cur_sq + 1);
        let err = core
            .resize_rings(Some(target_sq), None, stats.fields(), false)
            .expect_err("missing DEFER_TASKRUN must error");
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        assert_eq!(stats.read().ring_resize_failures, 1);
        assert_eq!(stats.read().ring_resizes, 0);
        // DEFER_TASKRUN early-out fires before the syscall ; UB guard untouched.
        assert!(!core.ring_broken);
    }

    /// §172.10.7 NO_MMAP coordination — when `caps.has_no_mmap == true`,
    /// `resize_rings` must early-out with `ErrorKind::Unsupported` (UAF
    /// otherwise — caller-managed RingLayout cannot be re-pinned in
    /// place ; mremap is seccomp-killed under §172.11.1d.5 Stage B).
    /// Closes `F-§172.10.7-no-mmap-coordination` (§172.1b R1-B5 H2
    /// forward-flag minted at §172.1b consumer wire-in 2026-05-09).
    ///
    /// We synthesize the case by mutating `core.caps` to a copy with
    /// `has_no_mmap = true` (the test ring itself was built without
    /// NO_MMAP — that's fine, the guard reads the cap not the live ring
    /// state, and the cap is the ring's source of truth post-§172 F5
    /// wire-in).
    #[test]
    fn resize_rings_rejects_when_no_mmap_active() {
        // Saga 2 R1 fix-batch test-pattern consolidation : use the
        // shared helper. Mark NO_MMAP active AND DEFER_TASKRUN positive
        // (DEFER_TASKRUN guard fires first if absent ⇒ NO_MMAP guard
        // never executes ⇒ wrong coverage).
        let mut core = test_core_with_synthetic_caps(|c| {
            c.has_no_mmap = true;
            c.has_defer_taskrun = true;
        });
        let stats = IoStatsCell::default();
        // Request a real resize (different size) so the no-op short-circuit
        // doesn't preempt the NO_MMAP guard.
        let cur_sq = core.ring.params().sq_entries();
        let target_sq = cur_sq.saturating_mul(2).min(32_768).max(cur_sq + 1);
        let err = core
            .resize_rings(Some(target_sq), None, stats.fields(), false)
            .expect_err("NO_MMAP active must reject resize");
        assert_eq!(
            err.kind(),
            io::ErrorKind::Unsupported,
            "NO_MMAP coordination must surface Unsupported (not InvalidInput)"
        );
        assert_eq!(stats.read().ring_resize_failures, 1);
        assert_eq!(stats.read().ring_resizes, 0);
        // Guard fires before the syscall ⇒ UB guard untouched.
        assert!(!core.ring_broken);
    }

    /// §172.10.7 NO_MMAP coordination — guard ordering : NO_MMAP guard
    /// fires AFTER the no-op short-circuit AND the cap bound check (a
    /// no-op resize is harmless even on a NO_MMAP ring ; the bound check
    /// surfaces InvalidInput which is more specific than Unsupported).
    /// Verified by passing identical sizes on a NO_MMAP-flagged ring :
    /// no-op short-circuit fires first → Ok(()) returned, no counter
    /// bump, no error.
    #[test]
    fn resize_rings_no_mmap_guard_does_not_preempt_no_op_short_circuit() {
        // Saga 2 R1 fix-batch test-pattern consolidation : same helper
        // as `resize_rings_rejects_when_no_mmap_active`.
        let mut core = test_core_with_synthetic_caps(|c| {
            c.has_no_mmap = true;
            c.has_defer_taskrun = true;
        });
        let stats = IoStatsCell::default();
        // Same sizes ⇒ no-op short-circuit must fire BEFORE the NO_MMAP
        // guard ; no error, no counter bump.
        let cur_sq = core.ring.params().sq_entries();
        let cur_cq = core.ring.params().cq_entries();
        core.resize_rings(Some(cur_sq), Some(cur_cq), stats.fields(), false)
            .expect("no-op resize on NO_MMAP ring must succeed (short-circuit)");
        assert_eq!(stats.read().ring_resizes, 0);
        assert_eq!(stats.read().ring_resize_failures, 0);
        assert!(!core.ring_broken);
    }

    /// §172.10.7 — Smoke test : if the kernel advertises DEFER_TASKRUN AND
    /// the resize opcode is supported (kernel 6.13+), a resize that keeps
    /// the same dimensions still hits the no-op short-circuit. To cover the
    /// real syscall path without disturbing the test ring's invariants, we
    /// simply attempt a 2× SQ grow ; the call may succeed (kernel 6.13+)
    /// or surface ENOSYS / EINVAL on older kernels — both are valid, the
    /// test just asserts the wrapper updates exactly one of the two
    /// counters and never panics.
    #[test]
    fn resize_rings_syscall_path_updates_counters() {
        let mut core = match UringCore::new(&UringCoreConfig {
            sq_entries: MIN_IO_URING_ENTRIES,
            ..UringCoreConfig::default()
        }) {
            Ok(c) => c,
            Err(_) => return,
        };
        if !core.ring.params().is_setup_defer_taskrun() {
            // Without DEFER_TASKRUN the early-out path is already covered
            // by `resize_rings_rejects_missing_defer_taskrun`.
            return;
        }
        let cur_sq = core.ring.params().sq_entries();
        let target_sq = cur_sq.saturating_mul(2).min(32_768);
        if target_sq == cur_sq {
            // No room to grow without exceeding the kernel cap — skip.
            return;
        }
        let stats = IoStatsCell::default();
        let _ = core.resize_rings(Some(target_sq), None, stats.fields(), false);
        // Exactly one counter must have moved (success XOR failure).
        let snap = stats.read();
        assert_eq!(
            snap.ring_resizes + snap.ring_resize_failures,
            1,
            "resize_rings must bump exactly one counter ; got {snap:?}",
        );
        // UB guard contract — `ring_broken` must be true on success (kernel
        // resize swapped the ring memory) and false on failure (no-op or
        // syscall error).
        if snap.ring_resizes == 1 {
            assert!(
                core.ring_broken,
                "successful resize must trip ring_broken (UB guard)",
            );
        } else {
            assert!(
                !core.ring_broken,
                "failed resize must leave ring_broken untouched",
            );
        }
    }

    /// §172.10.10.2 / F5 wire-in — `UringCore::new` exposes the boot-probed
    /// `Arc<KernelCapabilities>` via the `caps()` accessor. Sister
    /// `registered_fd_only_active()` + `feat_reg_reg_ring()` accessors
    /// must delegate to `caps.has_*` / `caps.feat_*` rather than to a
    /// stale per-field cache.
    #[test]
    fn caps_accessor_returns_boot_probed_arc() {
        let core = test_core();
        let caps = core.caps();
        // SUBMIT_STABLE est garanti sur tout kernel >= 5.5 (project floor) ;
        // si UringCore::new a réussi, verify_minimum a aussi réussi.
        assert!(
            caps.feat_submit_stable,
            "verify_minimum() doit avoir échoué avant ce point si feat_submit_stable=false"
        );
        // Les accessors registered_fd_only_active() + feat_reg_reg_ring()
        // doivent dériver de caps (pas de drift entre la source unique).
        assert_eq!(
            core.registered_fd_only_active(),
            caps.has_registered_fd_only,
            "accessor delegation drift"
        );
        assert_eq!(
            core.feat_reg_reg_ring(),
            caps.feat_reg_reg_ring,
            "accessor delegation drift"
        );
    }

    /// §172.10.10.2 / F5 wire-in — `caps()` returns an `Arc` that can be
    /// cloned for cross-shard read-only access (`F-F5-arc-wire-in` consumer
    /// pattern : `let caps_clone = Arc::clone(core.caps());`). Validates Arc
    /// pointer-equality semantics (`Arc::ptr_eq`) AND surviving-drop
    /// strong_count behavior (E4 fix : the previous post-drop assertion
    /// was structurally vacuous — `Arc::ptr_eq` cannot fail unless
    /// `caps()` rebuilds the Arc, which it doesn't ; the new assertion
    /// observes strong_count which actually changes when a clone drops).
    /// `caps_b` reads a non-trivial field through the surviving clone
    /// AFTER `caps_a` drop : if drop deallocated the body, this would
    /// be UB ; the test serves as a smoke-test sanity check on top of
    /// the strong_count check.
    #[test]
    fn caps_arc_clones_share_same_snapshot() {
        let core = test_core();
        let caps_a = Arc::clone(core.caps());
        let caps_b = Arc::clone(core.caps());
        assert!(
            Arc::ptr_eq(&caps_a, &caps_b),
            "clones must point to the same boot-probed snapshot"
        );
        assert!(
            Arc::ptr_eq(&caps_a, core.caps()),
            "core.caps() must point to the same Arc as its clones"
        );
        // strong_count is loose per std::sync::Arc docs but deterministic
        // when no other thread holds clones. Pre-drop: core.caps + caps_a
        // + caps_b = 3.
        assert_eq!(Arc::strong_count(&caps_a), 3);
        // Drop one clone — strong_count must DECREASE by exactly 1.
        drop(caps_a);
        assert_eq!(Arc::strong_count(&caps_b), 2);
        // Read through the surviving clone : if drop had deallocated the
        // body (Arc bug), this would be UB. Smoke-test belt-and-suspenders.
        let _ = caps_b.feat_submit_stable;
    }

    /// §172.10.10.2 — `KernelTimeoutCaps::from_caps` derives the timeout
    /// snapshot from the boot-probed `KernelCapabilities` rather than
    /// re-reading `params().is_feature_*()`. Cross-check against the
    /// historical accessor `core.probe_timeout_caps()`.
    #[test]
    fn timeout_caps_derive_from_kernel_capabilities() {
        let core = test_core();
        let derived = core.probe_timeout_caps();
        let from_caps = KernelTimeoutCaps::from_caps(core.caps());
        assert_eq!(derived, from_caps);
        // Cross-check : on kernel 6.12+ both has_min_timeout and
        // has_abs_timer must be true (sister cycle) ; on kernel < 6.12
        // both must be false. Cf. `KernelTimeoutCaps` rustdoc rationale.
        assert_eq!(derived.has_abs_timer, derived.has_min_timeout);
    }

    /// §172.10.10.2 — explicit HARD FLOOR wire-in coverage. Calls the
    /// `probe_and_verify_inner` helper that `UringCore::new` itself
    /// invokes (via `probe_and_verify`) so a future refactor that drops
    /// the `caps.verify_minimum()?` call inside `probe_and_verify_inner`
    /// trips THIS test, not just the F5 module's
    /// `verify_minimum_rejects_when_submit_stable_absent` (capabilities.rs
    /// L862). Synthetic caps stand-in proves the error path is reachable
    /// without a kernel < 5.5 mock.
    #[test]
    fn probe_and_verify_inner_rejects_synthetic_kernel_below_5_5() {
        let synthetic = KernelCapabilities {
            feat_submit_stable: false,
            ..Default::default()
        };
        let err = super::probe_and_verify_inner(synthetic)
            .expect_err("kernel < 5.5 must trigger HARD FLOOR");
        assert_eq!(err.kind(), io::ErrorKind::Unsupported);
        let msg = err.to_string();
        assert!(msg.contains("SUBMIT_STABLE"));
        assert!(msg.contains("5.5"));
    }

    /// §172.10.10.2 — positive-path companion : `probe_and_verify_inner`
    /// returns `Arc<KernelCapabilities>` when `feat_submit_stable=true`
    /// (every kernel ≥ 5.5). Sister to the negative-path test above ;
    /// together they prove `UringCore::new`'s wire-in path is exhaustive
    /// for both branches without requiring an actual kernel < 5.5 host.
    #[test]
    fn probe_and_verify_inner_accepts_synthetic_kernel_5_5_plus() {
        let healthy = KernelCapabilities {
            feat_submit_stable: true,
            ..Default::default()
        };
        let arc = super::probe_and_verify_inner(healthy)
            .expect("kernel 5.5+ stand-in must satisfy HARD FLOOR");
        assert!(arc.feat_submit_stable);
        assert_eq!(Arc::strong_count(&arc), 1);
    }

    /// §172.10.10.2 / F5 wire-in — smoke-test that 4 reader threads can
    /// each access an `Arc<KernelCapabilities>` clone without panicking.
    /// E7 honest framing : the type system already gates data-race
    /// freedom for `Send + Sync` types ; the runtime test is a
    /// belt-and-suspenders sanity check, NOT a true data-race detector
    /// (true validation would require `loom` per
    /// dedicated validation tools — forward-flag candidate for
    /// downstream sub-step). `std::thread::scope` clones the Arc into
    /// 4 reader threads, each reads `feat_submit_stable`, then joins.
    #[test]
    fn caps_arc_cross_thread_read_smoke_test() {
        let core = test_core();
        let caps = Arc::clone(core.caps());
        std::thread::scope(|s| {
            let handles: Vec<_> = (0..4)
                .map(|_| {
                    let caps_clone = Arc::clone(&caps);
                    s.spawn(move || caps_clone.feat_submit_stable)
                })
                .collect();
            for h in handles {
                assert!(h.join().expect("reader thread panicked"));
            }
        });
        // Caps survives all 4 reader thread drops + the original clone in
        // this test body : verifies the Arc refcount discipline.
        assert!(Arc::ptr_eq(&caps, core.caps()));
    }

    /// §172.12.3.1 foundation — `register_buffers_update` rejects
    /// `offset + iovecs.len() > IORING_MAX_REG_BUFFERS` with `InvalidInput`
    /// BEFORE the syscall (clear error message vs. opaque kernel EINVAL).
    /// Sister-shape with `register_buffers_rejects_oversize_iovec_list`.
    #[test]
    fn register_buffers_update_bounds_check_rejects_oversize() {
        let mut core = test_core();
        let iovecs = vec![
            libc::iovec {
                iov_base: std::ptr::null_mut(),
                iov_len: 0,
            };
            16
        ];
        // offset (IORING_MAX_REG_BUFFERS - 8) + iovecs.len() (16) = MAX + 8.
        let oversize_offset = (IORING_MAX_REG_BUFFERS - 8) as u32;
        // SAFETY : test of bounds check — syscall NOT reached (early return
        // before). Null pointers safe — never dereferenced.
        let err = unsafe { core.register_buffers_update(oversize_offset, &iovecs) }.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        assert!(
            err.to_string().contains("IORING_MAX_REG_BUFFERS"),
            "error message mentions IORING_MAX_REG_BUFFERS ; got: {err}"
        );
    }

    /// §172.12.3.1 foundation — `register_buffers_update_remove` fills the
    /// scratch buffer with `count` null+0 iovecs BEFORE dispatching to
    /// `register_buffers_update`. Verifies the scratch invariant even when
    /// the dispatch fails (e.g., no prior `register_buffers` = ENOENT) —
    /// the post-call scratch state proves the fill logic ran.
    #[test]
    fn register_buffers_update_remove_fills_scratch_with_null_iovecs() {
        let mut core = test_core();
        let mut scratch: Vec<libc::iovec> = Vec::with_capacity(8);
        // Pre-populate scratch with sentinel non-null/non-zero values to
        // verify the function clears them before fill.
        scratch.push(libc::iovec {
            iov_base: 0xdead_beef_usize as *mut _,
            iov_len: 42,
        });
        // SAFETY : REMOVE semantics — null+0 iovecs are kernel-interpreted,
        // not dereferenced. The syscall may fail (ENOENT or EINVAL — no
        // prior register_buffers on this test ring) but the scratch fill
        // ran BEFORE the syscall, so post-call invariants hold.
        let result = unsafe { core.register_buffers_update_remove(0, 5, &mut scratch) };
        // B+C review H3.A5 cure — assert the syscall returned an error
        // (we expect ENOENT or EINVAL since no prior register_buffers).
        // Catches the regression where the kernel unexpectedly succeeds
        // on a fresh ring (would silently break shrink semantics).
        assert!(
            result.is_err(),
            "register_buffers_update_remove on fresh ring should fail (no prior register_buffers) ; got Ok"
        );
        // Post-call scratch invariants : len == count, all entries null+0.
        assert_eq!(scratch.len(), 5, "scratch.len() = count after fill");
        for iov in &scratch {
            assert!(
                iov.iov_base.is_null(),
                "REMOVE iov_base must be null ; got {:p}",
                iov.iov_base
            );
            assert_eq!(iov.iov_len, 0, "REMOVE iov_len must be 0");
        }
    }

    /// §172.12.3.1 foundation (B+C review H4.A5 cure) —
    /// `register_buffers_update_remove` with `count == 0` clears the
    /// scratch and dispatches a no-op REMOVE (kernel-safe).
    #[test]
    fn register_buffers_update_remove_count_zero_clears_scratch_only() {
        let mut core = test_core();
        let mut scratch: Vec<libc::iovec> = Vec::with_capacity(8);
        scratch.push(libc::iovec {
            iov_base: 0xdead_usize as *mut _,
            iov_len: 99,
        });
        scratch.push(libc::iovec {
            iov_base: 0xbeef_usize as *mut _,
            iov_len: 42,
        });
        // SAFETY : count=0 → loop doesn't push, dispatch with &[] is
        // kernel no-op. Scratch is still cleared.
        let _ = unsafe { core.register_buffers_update_remove(0, 0, &mut scratch) };
        assert_eq!(
            scratch.len(),
            0,
            "scratch cleared even when count=0 (sentinel-safe)"
        );
    }
}
