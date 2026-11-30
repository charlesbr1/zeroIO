//! §172.10.7 RESIZE_RINGS Phase F.2 — Defensive snapshot wrapper.
//!
//! Free function `apply_ring_resize_action` orchestrates the full
//! recreate-path sequence by chaining Phase A (capture) + Phase B
//! (quiesce) + Phase D (ring swap) + replay. Bumps the 7 IoStats
//! `ring_resize_*` defensive counters added in Phase F.1 on partial-
//! failure paths so operators can alert on degraded recreate events
//! (`ring_degraded_events > 0`).
//!
//! # Sequence
//!
//! 1. `RingResizeAction::NoChange` ⇒ Ok(()) immediately.
//! 2. Capture snapshot via `RegisteredSnapshot::capture_from_core`
//!    (Phase C) — captures buffers / NAPI / ext_arg_reg state.
//! 3. Quiesce the ring via `UringCore::quiesce` (Phase B) — kernel-
//!    side cancel + drain.
//! 4. Replace IoUring with new SQ size via
//!    `UringCore::replace_ring_for_resize` (Phase D) — drops old ring
//!    fd + builds new. On failure, OLD ring is preserved (Phase D
//!    contract).
//! 5. Replay : re-register NAPI + buffers (best-effort). Loss counters
//!    bumped on per-resource Err. Sister-shape with the boot-time
//!    `boot_apply_uring_resources` Stage 4 sequence.
//! 6. Tracking : if any per-resource replay failed, bump
//!    `ring_degraded_events` to surface the partial-failure event to
//!    monitoring.
//!
//! # Caller contract
//!
//! - `core` = `&mut UringCore` post-quiesce-eligible (single-shard
//!   single-writer, no concurrent SQE producer).
//! - `core_config` = boot-time `UringCoreConfig` (re-used to rebuild
//!   the ring with same setup_flags).
//! - `iovecs` = pool iovecs to re-register if snapshot indicates buffers
//!   were registered. Caller-supplied because the payload pool is
//!   `Arc`-shared and outlives ring recreate.
//! - `napi_config` = boot-time `UringNapiConfig` (busy_poll_us +
//!   prefer_busy_poll values for re-register).
//! - `stats` / `hot` = IoStats + HotCounters from the parent UringUdp.
//!
//! # Phase F.2 scope vs Phase F.3+
//!
//! Phase F.2 (this module) handles **buffers + NAPI** replay only.
//! Files / pbuf_ring / ZCRX replay are Phase F.3 scope when the shard
//! tick wire-in lands and has the structural access to socket fd /
//! UringUdp pbuf_ring / zcrx fields.
//!
//! # Hot-path cost
//!
//! Cold path only — invoked at most once per `RingResizeController`
//! cooldown window (~5 s default). Wall-clock ~5-15 ms (snapshot
//! capture + quiesce drain + new ring setup + 1-2 register calls).
//! Caller blocks during the call (single-shard contract).
//!
//! # Generalist transport applicability
//!
//! The `tick_and_apply_ring_resize` free function (R2-M1 fix) is
//! protocol-agnostic. Any io_uring-based consumer — HTTP server tail-
//! latency tuner, CDN edge cache rotation, message-broker partition
//! rebalance, trading shard market-open burst — chains
//! `RingResizeController` decisions with the recreate-path orchestration
//! via a single helper call. Caller supplies `&mut UringCore` + cached
//! configs + IoStats handle. The wrapper has no QUIC / TCP-specific
//! coupling ; only `UringCore` (kernel ring) + `UringNapiConfig` /
//! `UringCoreConfig` (boot config snapshots) are required.
//!
//! # Forward-flags
//!
//! - `F-§172.10.7-autotune-with-recreate-path` ✅ CLOSED FINAL via the
//!   8-saga chain (sagas 41-46.3 + R1-R6 fix-batches). Phase F.2 delivers
//!   the defensive wrapper. Phase F.3 wires it into the shard tick cold
//!   path. PBUF_RING / files / ZCRX replay forward-flagged for Phase F.4.
//!   `F-config-hot-reload` (R2-H3) — caller MUST invalidate cached
//!   `napi_config` if operator config hot-reload lands.

use std::io;
use std::sync::atomic::Ordering;

use crate::io::config::{UringCoreConfig, UringNapiConfig};
use crate::io::hot_counters::HotCounters;
use crate::io::linux_uring::registered_snapshot::RegisteredSnapshot;
use crate::io::linux_uring::ring_resize_controller::RingResizeAction;
use crate::io::linux_uring::UringCore;
use crate::io::stats::IoStats;

/// R1-M3 fix — Per-subsystem replay-failure bitmask. Operator
/// dashboards inspect this to triage `ring_degraded_events`. Each
/// bit corresponds to a `ring_resize_X_loss` IoStats counter.
/// Hand-rolled u8 (no `bitflags` dep) — sister-shape with
/// `KernelTimeoutCaps` raw-fields style.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct RingResizeDegraded(u8);

impl RingResizeDegraded {
    /// `register_buffers` re-register failed.
    pub const BUFFERS: Self = Self(1 << 0);
    /// `register_napi` re-register failed.
    pub const NAPI: Self = Self(1 << 1);
    /// `register_files` re-register failed (Phase F.4 scope).
    pub const FILES: Self = Self(1 << 2);
    /// PBUF_RING re-register failed (Phase F.4 scope).
    pub const PBUF_RING: Self = Self(1 << 3);
    /// ZCRX re-register failed (Phase F.4 scope).
    pub const ZCRX: Self = Self(1 << 4);
    /// `register_ring_fd` re-register failed (R1-B3 fix).
    pub const RING_FD: Self = Self(1 << 5);
    /// `try_register_ext_arg_reg_slots` failed.
    pub const EXT_ARG_REG: Self = Self(1 << 6);
    /// `IORING_SETUP_SQ_REWIND` re-enable failed (Phase F.4 scope).
    pub const SQ_REWIND: Self = Self(1 << 7);

    /// Empty bitmask — no degradation.
    #[inline]
    #[must_use]
    pub const fn empty() -> Self {
        Self(0)
    }

    /// `true` iff no bits set.
    #[inline]
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.0 == 0
    }

    /// `true` iff `flag` bits are set in `self`.
    #[inline]
    #[must_use]
    pub const fn contains(&self, flag: Self) -> bool {
        (self.0 & flag.0) == flag.0
    }

    /// Set the bits of `flag` in `self`.
    #[inline]
    pub fn insert(&mut self, flag: Self) {
        self.0 |= flag.0;
    }

    /// Raw byte access for serialization / observability dashboards.
    #[inline]
    #[must_use]
    pub const fn bits(&self) -> u8 {
        self.0
    }
}

/// Aggregated outcome of a recreate-path apply. Consumed by the caller
/// (Phase F.3 shard wire-in) to update the `RingResizeController` state
/// + log degraded events.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RingResizeOutcome {
    /// `true` if the action was `Grow`/`Shrink` and produced a new ring.
    /// `false` if action was `NoChange` (no work done).
    pub reconfigured: bool,
    /// SQ size of the new ring (== unchanged if `reconfigured = false`,
    /// else the actual SQ post-resize per `core.ring_sq_entries()`).
    /// R1-B1 fix : uses `ring_sq_entries()` accessor (was previously
    /// returning `ring_setup_flags()` bitmask — semantic corruption).
    pub current_sq: u32,
    /// R1-M3 fix — Per-subsystem replay-failure bitmask. `is_empty()`
    /// ⇒ clean recreate ; non-empty ⇒ caller logs degraded event +
    /// operator alerts on `ring_degraded_events > 0`. Sister `degraded:
    /// bool` accessor preserved for back-compat shorthand.
    pub degraded_kinds: RingResizeDegraded,
    /// Number of CQEs drained during quiesce. For observability only.
    pub drained_cqes: u32,
}

impl RingResizeOutcome {
    /// `true` if any per-resource replay failed (sister bool accessor).
    #[inline]
    #[must_use]
    pub fn degraded(&self) -> bool {
        !self.degraded_kinds.is_empty()
    }
}

/// §172.10.7 Phase F.2 — Apply a `RingResizeAction` from
/// `RingResizeController::tick`. Orchestrates Phase A capture + Phase B
/// quiesce + Phase D ring swap + buffers/NAPI replay.
///
/// On `NoChange`, returns `Ok(RingResizeOutcome { reconfigured: false,
/// .., degraded: false, drained_cqes: 0 })` — no work performed.
///
/// On `Grow`/`Shrink`, performs the recreate sequence. `Err` propagated
/// only for fatal errors (ring build failure / quiesce failure) ; per-
/// resource replay failures are absorbed into the `degraded` flag +
/// IoStats counter bumps (operator surface, not caller-fatal).
///
/// # Errors
///
/// - `Err` from `UringCore::quiesce` propagated (ring_broken side-effect
///   already set by quiesce on its Err path).
/// - `Err` from `UringCore::replace_ring_for_resize` propagated (old
///   ring preserved on Err per Phase D contract).
/// - `Err` from snapshot's `validate_replay_compatible` propagated
///   (kpatch-aware kernel feature loss).
///
/// # SAFETY
///
/// `register_buffers` is unsafe (caller-side iovec validity contract).
/// The wrapper invokes it under the contract that `iovecs` were valid
/// at boot time + the backing payload pool outlives the ring recreate
/// (Arc-shared, drop-order F9-D enforced by UringUdp.payload_pool field
/// declaration order).
pub fn apply_ring_resize_action(
    action: RingResizeAction,
    core: &mut UringCore,
    core_config: &UringCoreConfig,
    iovecs: &[libc::iovec],
    napi_config: &UringNapiConfig,
    stats: &IoStats,
    hot: &HotCounters,
) -> io::Result<RingResizeOutcome> {
    // R1-M7 fix : early-out on NoChange before any binding extraction
    // or step orchestration. Hot path on the cold tick is NoChange.
    // R1-B1 fix : surface the actual `ring_sq_entries()` (was
    // erroneously `ring_setup_flags()` — bitmask, not size).
    if matches!(action, RingResizeAction::NoChange) {
        return Ok(RingResizeOutcome {
            reconfigured: false,
            current_sq: core.ring_sq_entries(),
            degraded_kinds: RingResizeDegraded::empty(),
            drained_cqes: 0,
        });
    }
    let new_sq = match action {
        RingResizeAction::NoChange => unreachable!("filtered above"),
        RingResizeAction::Grow(new_sq) | RingResizeAction::Shrink(new_sq) => new_sq,
    };

    // Step 1 : Capture snapshot (Phase C). Reads buffers count + NAPI
    // active + caps + setup_flags + ext_arg_reg presence + ring_fd.
    let snapshot = RegisteredSnapshot::capture_from_core(core, napi_config);

    // Step 2 : R1-B2 fix — Validate replay-compatibility BEFORE quiesce.
    // If kernel-feature-loss is detected (kpatch downgrade scenario),
    // surface the Err WITHOUT mutating ring state. Pre-fix sequence
    // had quiesce-before-validate which left the ring drained on
    // validate-Err. R1-H5 note : caller MUST pass freshly-probed caps
    // (not the boot snapshot) for kpatch-aware drift detection ; the
    // current core.caps() is the cold-tick-canonical source.
    snapshot.validate_replay_compatible(core.caps())?;

    // Step 3 : Quiesce — cancel + drain (Phase B). Bumps ring_broken
    // on Err ; we surface it to the caller for fatal handling.
    let drained_cqes = core.quiesce(stats, hot)?;

    // Step 4 : Swap the IoUring (Phase D). On Err, OLD ring preserved.
    core.replace_ring_for_resize(new_sq, core_config, &snapshot)?;

    // Step 5 : Replay registered resources — best-effort. Per-resource
    // failures bump IoStats `_loss` counters but DON'T propagate as Err
    // (the shard continues running with degraded state ; operator
    // alerts via `ring_degraded_events > 0`).
    let mut degraded_kinds = RingResizeDegraded::empty();

    // R1-B3 fix : replay explicit register_ring_fd if snapshot indicates.
    // Auto-registered rings (REGISTERED_FD_ONLY) are handled by setup
    // flags preservation in `replace_ring_for_resize` — the new ring's
    // setup_flags include IORING_SETUP_REGISTERED_FD_ONLY ⇒ kernel
    // auto-registers at setup, no explicit replay needed.
    // R3-R6 H1 fix : dedicated `ring_resize_ring_fd_loss` counter
    // (was incorrectly `ring_resize_retries` per pre-fix). Sister-shape
    // with other `ring_resize_*_loss` counters ; operators alert via
    // `> 0` thresholds.
    if snapshot.ring_fd_registered && core.register_ring_fd().is_err() {
        stats
            .ring_resize_ring_fd_loss
            .fetch_add(1, Ordering::Relaxed);
        degraded_kinds.insert(RingResizeDegraded::RING_FD);
    }

    // R2-H2 + R3-R6 H2 fix : surface EXT_ARG_REG replay loss with
    // dedicated counter. `replace_ring_for_resize` calls
    // `try_register_ext_arg_reg_slots` best-effort post-swap ; if it
    // returned `None` (kernel rejected), the snapshot indicates we WERE
    // ext_arg_reg-active pre-resize but the new ring isn't ⇒ degraded.
    // ~10 ns/enter perf regression made operator-visible via the
    // dedicated counter + bitmask flag.
    if snapshot.ext_arg_reg_slots_registered && !core.ext_arg_reg_slots_active() {
        stats
            .ring_resize_ext_arg_reg_loss
            .fetch_add(1, Ordering::Relaxed);
        degraded_kinds.insert(RingResizeDegraded::EXT_ARG_REG);
    }

    if let Some(ref napi) = snapshot.napi {
        if core
            .register_napi(napi.busy_poll_us, napi.prefer_busy_poll)
            .is_err()
        {
            stats.ring_resize_napi_loss.fetch_add(1, Ordering::Relaxed);
            degraded_kinds.insert(RingResizeDegraded::NAPI);
        }
    }

    // R1-H4 fix : if buffers were registered at boot AND iovecs is
    // empty (caller didn't supply pool iovecs — Phase F.3 minimum
    // scope), bump the loss counter explicitly. Without this, the
    // recreate path silently degrades to non-fixed-buffer SQEs while
    // production code still flags `IORING_RECVSEND_FIXED_BUF` ⇒ EFAULT
    // on first SQE push. This bump signals to operator monitoring
    // (`ring_resize_buffer_loss > 0` + `ring_degraded_events > 0`) that
    // the shard is in a buffers-degraded state and needs Phase F.4
    // payload-pool iovecs threading.
    if snapshot.buffers.is_some() {
        if iovecs.is_empty() {
            stats
                .ring_resize_buffer_loss
                .fetch_add(1, Ordering::Relaxed);
            degraded_kinds.insert(RingResizeDegraded::BUFFERS);
        } else {
            // SAFETY : iovecs backing is the caller-supplied payload
            // pool iovecs ; pool is Arc-shared and outlives ring
            // recreate per F9-D drop-order discipline.
            if unsafe { core.register_buffers(iovecs) }.is_err() {
                stats
                    .ring_resize_buffer_loss
                    .fetch_add(1, Ordering::Relaxed);
                degraded_kinds.insert(RingResizeDegraded::BUFFERS);
            }
        }
    }

    if !degraded_kinds.is_empty() {
        stats.ring_degraded_events.fetch_add(1, Ordering::Relaxed);
    }

    Ok(RingResizeOutcome {
        reconfigured: true,
        current_sq: new_sq,
        degraded_kinds,
        drained_cqes,
    })
}

/// §172.10.7 Phase F.3 R2-M1 fix — Generalist transport entry point.
/// Composes `RingResizeController::tick` + `apply_ring_resize_action` for
/// any io_uring-based consumer (HTTP server / CDN edge / broker
/// partition / trading shard) without requiring caller to copy the
/// 80-line orchestration body inline.
///
/// # Sequence
///
/// 1. `controller.tick(stats, cq_entries, now_ns)` → AIMD decision.
/// 2. If `NoChange` ⇒ `Ok(None)` (no work).
/// 3. Else `apply_ring_resize_action(action, ...)` ⇒
///    `Ok(Some(RingResizeOutcome))`.
/// 4. On Ok-success-reconfigured : update `controller.record_reconfigure`.
///
/// # Caller contract
///
/// All borrows are explicit `&mut` / `&` — no Pin discipline assumed.
/// QUIC-specific consumers can wrap with their own Pin-projection ;
/// generalist consumers (no self-refs) call directly.
///
/// # Returns
///
/// - `Ok(None)` : controller decided NoChange.
/// - `Ok(Some(outcome))` : reconfigure happened (check
///   `outcome.degraded()` for partial-failure flag).
/// - `Err(e)` : fatal recreate error (ring_broken set, caller logs).
pub fn tick_and_apply_ring_resize(
    controller: &mut crate::io::linux_uring::ring_resize_controller::RingResizeController,
    core: &mut UringCore,
    core_config: &UringCoreConfig,
    iovecs: &[libc::iovec],
    napi_config: &UringNapiConfig,
    stats: &IoStats,
    hot: &HotCounters,
    now_ns: u64,
) -> io::Result<Option<RingResizeOutcome>> {
    use crate::io::linux_uring::ring_resize_controller::RingResizeAction;

    let cq_entries = core.ring_cq_entries();
    let action = controller.tick(stats, cq_entries, now_ns);
    if matches!(action, RingResizeAction::NoChange) {
        return Ok(None);
    }
    let outcome =
        apply_ring_resize_action(action, core, core_config, iovecs, napi_config, stats, hot)?;
    if outcome.reconfigured {
        controller.record_reconfigure(outcome.current_sq, now_ns);
    }
    Ok(Some(outcome))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Phase F.2 invariant : `NoChange` action is a no-op (no quiesce,
    /// no swap, no counter bumps).
    #[cfg_attr(miri, ignore = "io_uring setup unsupported by miri")]
    #[test]
    fn nochange_action_is_noop() {
        use crate::io::config::UringCoreConfig;
        use crate::io::linux_uring::{UringCore, MIN_IO_URING_ENTRIES};

        let cfg = UringCoreConfig {
            sq_entries: MIN_IO_URING_ENTRIES,
            ..UringCoreConfig::default()
        };
        let mut core = UringCore::new(&cfg).expect("UringCore::new");
        let napi_cfg = UringNapiConfig::default();
        let stats = IoStats::default();
        let hot = HotCounters::new();

        let outcome = apply_ring_resize_action(
            RingResizeAction::NoChange,
            &mut core,
            &cfg,
            &[],
            &napi_cfg,
            &stats,
            &hot,
        )
        .expect("NoChange must succeed");

        assert!(!outcome.reconfigured);
        assert!(!outcome.degraded());
        assert!(outcome.degraded_kinds.is_empty());
        assert_eq!(outcome.drained_cqes, 0);
        // No counter bumps.
        assert_eq!(stats.ring_resize_buffer_loss.load(Ordering::Relaxed), 0,);
        assert_eq!(stats.ring_resize_napi_loss.load(Ordering::Relaxed), 0);
        assert_eq!(stats.ring_degraded_events.load(Ordering::Relaxed), 0);
    }

    /// Phase F.2 invariant : `Grow` action on a fresh empty ring
    /// (no resources registered) produces a clean reconfigure with no
    /// degraded flag (no replay needed).
    #[cfg_attr(miri, ignore = "io_uring setup unsupported by miri")]
    #[test]
    fn grow_on_fresh_ring_succeeds_without_degradation() {
        use crate::io::config::UringCoreConfig;
        use crate::io::linux_uring::{UringCore, MIN_IO_URING_ENTRIES};

        let cfg = UringCoreConfig {
            sq_entries: MIN_IO_URING_ENTRIES,
            ..UringCoreConfig::default()
        };
        let mut core = UringCore::new(&cfg).expect("UringCore::new");
        let napi_cfg = UringNapiConfig::default();
        let stats = IoStats::default();
        let hot = HotCounters::new();

        let new_sq = MIN_IO_URING_ENTRIES * 2;
        let outcome = apply_ring_resize_action(
            RingResizeAction::Grow(new_sq),
            &mut core,
            &cfg,
            &[],
            &napi_cfg,
            &stats,
            &hot,
        )
        .expect("Grow must succeed");

        assert!(outcome.reconfigured);
        assert!(!outcome.degraded());
        assert_eq!(outcome.current_sq, new_sq);
        // No counters bumped (no resources to replay).
        assert_eq!(stats.ring_resize_buffer_loss.load(Ordering::Relaxed), 0);
        assert_eq!(stats.ring_resize_napi_loss.load(Ordering::Relaxed), 0);
        assert_eq!(stats.ring_degraded_events.load(Ordering::Relaxed), 0);
    }

    /// Phase F.2 invariant : `Shrink` on a ring with buffers registered
    /// triggers replay path. With empty iovecs slice (no payload pool
    /// available in test), the buffer replay no-ops gracefully — neither
    /// fails (snapshot.buffers.is_none() because no register_buffers
    /// happened) nor bumps counters.
    #[cfg_attr(miri, ignore = "io_uring setup unsupported by miri")]
    #[test]
    fn shrink_on_ring_without_buffers_no_replay_loss() {
        use crate::io::config::UringCoreConfig;
        use crate::io::linux_uring::{UringCore, MIN_IO_URING_ENTRIES};

        let cfg = UringCoreConfig {
            sq_entries: MIN_IO_URING_ENTRIES * 4,
            ..UringCoreConfig::default()
        };
        let mut core = UringCore::new(&cfg).expect("UringCore::new");
        let napi_cfg = UringNapiConfig::default();
        let stats = IoStats::default();
        let hot = HotCounters::new();

        let new_sq = MIN_IO_URING_ENTRIES;
        let outcome = apply_ring_resize_action(
            RingResizeAction::Shrink(new_sq),
            &mut core,
            &cfg,
            &[],
            &napi_cfg,
            &stats,
            &hot,
        )
        .expect("Shrink must succeed");

        assert!(outcome.reconfigured);
        // No buffers were registered ⇒ no replay attempted ⇒
        // not degraded.
        assert!(!outcome.degraded());
    }
}
