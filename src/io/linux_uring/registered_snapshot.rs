//! §172.10.7 RESIZE_RINGS Phase A — RegisteredSnapshot foundation.
//!
//! Captures all kernel-registered resources (buffers, files, NAPI, PBUF_RING,
//! ext_arg_reg slots, ring_fd, ZCRX) into a `RegisteredSnapshot` struct that
//! can be replayed against a different `UringCore` instance. Foundation for
//! the RESIZE_RINGS recreate path (Phase C `UringUdpBound::rebuild_with_resize`).
//!
//! # Why this exists
//!
//! `IORING_REGISTER_RESIZE_RINGS` (kernel 6.13+) preserves buffers / files /
//! NAPI / PBUF_RING via `COPY_FLAGS` on the kernel side, but the userspace-side
//! mmap mappings (sq/cq ring memory) become stale after resize because the
//! vendor `IoUring` crate caches them at construction. The recreate path
//! drops the entire `Pin<Box<UringUdp>>` and rebuilds from scratch with the
//! new SQ/CQ sizes ; replay of registered resources happens against the
//! freshly-built ring via `apply_registered_snapshot()`.
//!
//! # Design : capture configs, not ring-bound state
//!
//! Stateful kernel objects (`ProvidedBufRing`'s mmap region, `ZcrxContext`'s
//! NIC binding + refill ring) are dropped with the old ring and re-created
//! against the new one. The snapshot stores only the CONFIG values + state
//! flags needed to re-issue `register_*` syscalls. This sidesteps the
//! ownership / Pin-discipline complications of moving live kernel state
//! across rings.
//!
//! Resources that outlive ring recreate (and don't need replay):
//! - **Payload pool** (`Arc<TieredPayloadPool>`) — heap-stable iovecs ;
//!   re-register against new core via `core.register_buffers(pool.iovecs())`.
//! - **UDP socket fd** (`socket: OwnedFd`) — survives ring recreate ; just
//!   re-register fd via `register_files_update(socket_fixed_idx, [fd])`.
//! - **Ext_arg_reg backing** (`Box<[io_uring_reg_wait; 1]>`) — caller-owned
//!   pinned buffer ; re-register on new ring via `register_wait_region`.
//! - **KernelCapabilities** (`Arc<KernelCapabilities>`) — boot-immutable
//!   snapshot ; recreate validates `caps_at_capture` matches `current_caps`.
//!
//! # Phase A scope (this module)
//!
//! - `RegisteredSnapshot` data struct.
//! - `take_registered_snapshot(...)` capture API : reads current state from
//!   `&UringUdp` + sub-config refs ; produces a `Send + Clone` snapshot.
//! - `apply_registered_snapshot(...)` replay API : re-issues `register_*`
//!   syscalls against a target `UringCore` ; idempotent on the SAME ring
//!   (sister-shape unregister-then-reapply roundtrip exercised in tests).
//!
//! Phase A does NOT include the rebuild orchestration (Phase C) ; the
//! capture+replay APIs are tested standalone via same-ring roundtrip
//! (capture → `unregister_*` → `apply_registered_snapshot` → verify state
//! matches the captured snapshot).
//!
//! # Generalist transport applicability
//!
//! Pattern reusable for any kernel-state-preserving recreate path : HTTP
//! proxy `accept_socket` migration, broker partition rebalance with
//! registered-buffer continuity, CDN edge cache rotation. The snapshot
//! shape (capture configs + state flags + caps validation) is
//! protocol-agnostic ; only the field set is io_uring-specific.
//!
//! # Threading model
//!
//! `RegisteredSnapshot: Send + Sync + Clone` — pure data, owns no resources.
//! Captured on shard thread, can be moved cross-thread (defensively for
//! observability / monitoring fan-out, though Phase C consumes it on the
//! same shard thread that captured it).
//!
//! # Forward-flags
//!
//! - `F-§172.10.7-autotune-with-recreate-path` : Phase A foundation
//!   (this module). Consumed by Phase C `UringUdpBound::rebuild_with_resize`
//!   + Phase E defensive snapshot wrapper.

use std::io;

use crate::io::config::UringNapiConfig;
use crate::io::linux_uring::capabilities::KernelCapabilities;
use crate::io::linux_uring::UringCore;

/// §172.10.7 Phase A — Snapshot of all kernel-registered resources for
/// the RESIZE_RINGS recreate path.
///
/// Field order follows project guidelines §0.3 decreasing-size discipline (large
/// composite Optional structs first, then bools at the end to avoid
/// padding waste).
///
/// `Clone + Debug + Send + Sync` : pure data, owns no resources, safe to
/// move cross-thread (defensively — Phase C consumes on the capturing
/// shard thread).
#[derive(Clone, Debug)]
pub struct RegisteredSnapshot {
    /// `KernelCapabilities` at capture time. Replay validates current
    /// caps still match (kpatch-aware — kernel feature loss between
    /// capture and replay surfaces as Err in `validate_replay_compatible`
    /// rather than mid-syscall EINVAL).
    pub caps_at_capture: KernelCapabilities,
    /// Captured ZCRX state — `None` = ZCRX not active ; `Some(..)` =
    /// replay via `ZcrxContext::new_tcp(new_core, config, if_idx, ...)`.
    /// ZcrxContext is the most stateful registered resource (NIC binding
    /// + refill ring + memory area) ; capturing config + resolved if_idx
    /// avoids a second `if_nametoindex` syscall on replay.
    pub zcrx: Option<RegisteredZcrxSnapshot>,
    /// Captured PBUF_RING state — `None` = pbuf_ring not active ; `Some(..)` =
    /// replay via `ProvidedBufRing::register(new_ring, config, entries,
    /// udp_socket_fd)`. `ProvidedBufRing`'s mmap region is dropped with
    /// the old ring and re-created against the new one.
    pub pbuf_ring: Option<RegisteredPbufRingSnapshot>,
    /// Captured registered-files state. `None` = no fixed-file table ;
    /// `Some(..)` = replay via `register_files_sparse(table_size) +
    /// register_files_update(socket_fixed_idx, [socket_fd])`.
    pub files: Option<RegisteredFilesSnapshot>,
    /// Captured registered-buffers state. `None` = no buffers registered ;
    /// `Some(..)` = replay via `core.register_buffers(payload_pool.iovecs())`
    /// (caller passes the live payload pool reference at replay time —
    /// payload pool is `Arc`-shared, outlives ring recreate).
    pub buffers: Option<RegisteredBuffersSnapshot>,
    /// Captured NAPI state. `None` = NAPI not registered ; `Some(..)` =
    /// replay via `core.register_napi(busy_poll_us, prefer_busy_poll)`.
    pub napi: Option<RegisteredNapiSnapshot>,
    /// Setup flags from the original ring (vendor patch §8.7
    /// `Parameters::flags()` accessor). Sister-shape with the existing
    /// `resize_rings` use site (`mod.rs` L2178-L2180) ; the recreate path
    /// passes these to `IoUring::builder()` to preserve setup invariants
    /// (DEFER_TASKRUN / SINGLE_ISSUER / NO_MMAP / NO_SQARRAY / etc.).
    pub setup_flags: u32,
    /// `true` if `IORING_REGISTER_BUFFERS` was issued (sister `buffers`
    /// `Some`/`None`). Defense-in-depth flag for cross-validation in tests
    /// — `buffers.is_some()` should always equal `buffers_registered`.
    pub buffers_registered: bool,
    /// `true` if `register_ring_fd` was explicitly called. Replay via
    /// `core.register_ring_fd()` post-rebuild.
    pub ring_fd_registered: bool,
    /// `true` if `try_register_ext_arg_reg_slots` succeeded at capture.
    /// Replay via the same helper post-rebuild.
    pub ext_arg_reg_slots_registered: bool,
}

/// `RegisteredBuffersSnapshot` — captured payload-pool buffers state.
#[derive(Clone, Debug)]
pub struct RegisteredBuffersSnapshot {
    /// Number of registered iovecs at capture. Recorded for replay-time
    /// validation (the new core's `register_buffers` should produce the
    /// same count from the same payload pool).
    pub iovec_count: u32,
}

/// `RegisteredFilesSnapshot` — captured fixed-file table state.
#[derive(Clone, Debug)]
pub struct RegisteredFilesSnapshot {
    /// Sparse table size at `register_files_sparse(nr)` time.
    pub table_size: u32,
    /// Slot index where the socket fd was registered (typically 0 per
    /// `socket_fixed_idx` convention).
    pub socket_fixed_idx: u32,
    /// Socket raw fd. Outlives the ring recreate (socket lives on
    /// `UringUdp.socket: OwnedFd`, not in the ring's mmap memory).
    pub socket_fd: i32,
}

/// `RegisteredNapiSnapshot` — captured NAPI registration state.
#[derive(Clone, Debug)]
pub struct RegisteredNapiSnapshot {
    /// Busy-poll duration in microseconds passed to `register_napi`.
    pub busy_poll_us: u32,
    /// `true` if `prefer_busy_poll` was set at register time.
    pub prefer_busy_poll: bool,
}

/// `RegisteredPbufRingSnapshot` — captured PBR registration state.
///
/// Stores config values needed to re-create a fresh `ProvidedBufRing`
/// against the new ring. The original mmap region is dropped with the
/// old ring (Drop chain : `ProvidedBufRing::drop` → `unregister_buf_ring`
/// + `munmap`).
#[derive(Clone, Debug)]
pub struct RegisteredPbufRingSnapshot {
    /// Buffer group ID negotiated at register time.
    pub bgid: u16,
    /// Number of slots (power-of-2, ≤ `PBR_MAX_RING_ENTRIES`).
    pub entries: u16,
    /// Borrowed UDP socket fd targeted by `register_sync_cancel` in Drop.
    /// Same lifetime contract as the captured socket_fd in
    /// `RegisteredFilesSnapshot`.
    pub udp_socket_fd: i32,
    /// Captured `UringPbrConfig` for re-construction. `Copy` (all scalar
    /// fields) — no clone discipline.
    pub config: crate::io::config::UringPbrConfig,
}

/// `RegisteredZcrxSnapshot` — captured TCP ZCRX state (most stateful
/// kernel-registered resource, full re-construction on replay).
#[derive(Clone, Debug)]
pub struct RegisteredZcrxSnapshot {
    /// Captured `TcpZcrxConfig` for re-construction. `Clone` (contains
    /// `ArrayString<16>` `nic_name` field).
    pub config: crate::io::config::TcpZcrxConfig,
    /// Resolved NIC interface index from `if_nametoindex(nic_name)` at
    /// capture time. Captured here to avoid a redundant syscall on
    /// replay.
    pub if_idx: u32,
}

impl RegisteredSnapshot {
    /// Empty snapshot — used at boot before any registration happens.
    /// Sister-shape with `KernelCapabilities::default()` boot-time
    /// placeholder pattern.
    #[must_use]
    pub fn empty(caps: KernelCapabilities, setup_flags: u32) -> Self {
        Self {
            caps_at_capture: caps,
            zcrx: None,
            pbuf_ring: None,
            files: None,
            buffers: None,
            napi: None,
            setup_flags,
            buffers_registered: false,
            ring_fd_registered: false,
            ext_arg_reg_slots_registered: false,
        }
    }

    /// §172.10.7 Phase C — Capture all `UringCore`-level registered state
    /// into a snapshot. Higher-level `UringUdp` state (pbuf_ring / zcrx /
    /// files) is captured separately by Phase D's rebuild orchestration ;
    /// this constructor focuses on the core-resident fields that any
    /// `UringCore` instance can produce on its own.
    ///
    /// Captures :
    /// - `caps_at_capture` : deep clone of `core.caps()` (boot-immutable
    ///   `KernelCapabilities`).
    /// - `setup_flags` : `params().flags()` — preserved across resize per
    ///   the `IORING_REGISTER_RESIZE_RINGS` `COPY_FLAGS` contract.
    /// - `buffers` : `Some(_)` if `core.registered_buffer_count() > 0` ;
    ///   `iovec_count` mirrors the kernel-side count for replay validation.
    /// - `buffers_registered` : sister-flag for cross-validation.
    /// - `napi` : `Some(_)` if `core.napi_active()` ; `busy_poll_us` +
    ///   `prefer_busy_poll` come from the caller-supplied config (the
    ///   register syscall took these values, but `UringCore` does not
    ///   stash them — caller is the source of truth).
    /// - `ext_arg_reg_slots_registered` : `core.ext_arg_reg_slots.is_some()`.
    ///
    /// Skipped (Phase D scope, `UringUdp`-resident or vendor-private) :
    /// - `pbuf_ring`, `zcrx`, `files`.
    /// - `ring_fd_registered` : the vendor `IoUring.ring_fd_registered:
    ///   Option<libc::c_int>` is private ; Phase D will track it
    ///   externally (it knows the boot-time decision : was
    ///   `register_ring_fd()` explicitly invoked).
    ///
    /// # Cost
    ///
    /// Cold path (called once per resize event). 1 atomic load
    /// (registered_buffer_count) + 1 plain field read (napi_active) + 2
    /// `Option::is_some()` + 1 KernelCapabilities clone (deep, ~250 B).
    /// Negligible.
    #[must_use]
    pub fn capture_from_core(core: &UringCore, napi_config: &UringNapiConfig) -> Self {
        let caps_at_capture = (**core.caps()).clone();
        let setup_flags = core.ring_setup_flags();
        let buffer_count = core.registered_buffer_count() as u32;
        let napi_active = core.napi_active();
        let ext_arg_reg = core.ext_arg_reg_slots_active();
        // §172.10.7 R1-B3 fix : read explicit register_ring_fd state
        // for replay decision. Auto-registered rings (REGISTERED_FD_ONLY)
        // are handled by the new ring's own setup_flags (no explicit
        // replay needed, kernel auto-registers at setup).
        let ring_fd_registered = core.ring_fd_explicitly_registered();
        Self {
            caps_at_capture,
            zcrx: None,
            pbuf_ring: None,
            files: None,
            buffers: (buffer_count > 0).then_some(RegisteredBuffersSnapshot {
                iovec_count: buffer_count,
            }),
            napi: napi_active.then_some(RegisteredNapiSnapshot {
                busy_poll_us: napi_config.busy_poll_us,
                prefer_busy_poll: napi_config.prefer_busy_poll,
            }),
            setup_flags,
            buffers_registered: buffer_count > 0,
            ring_fd_registered,
            ext_arg_reg_slots_registered: ext_arg_reg,
        }
    }

    /// Validate the snapshot against current kernel capabilities. Returns
    /// Err if any feature required by the snapshot's registered resources
    /// is no longer present in `current_caps` (kernel feature loss between
    /// capture and replay — kpatch aware).
    ///
    /// Sister-shape with `kpatch_reconcile` (cf. `crate::base::kpatch`)
    /// FailFast policy : surface the loss explicitly rather than letting
    /// `register_*` fail mid-replay.
    pub fn validate_replay_compatible(&self, current_caps: &KernelCapabilities) -> io::Result<()> {
        // Buffers : require has_register_buffers (kernel 5.1+, §172 floor
        // 5.5+ implies always-available, but kpatch could synthetically
        // disable it post-livepatch).
        if self.buffers.is_some() && !current_caps.has_register_buffers {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "RegisteredSnapshot replay : has_register_buffers lost \
                 between capture and replay (kernel feature regression)",
            ));
        }
        // Files : require has_register_files_sparse (kernel 5.19+). The
        // recreate path uses sparse table + register_files_update for
        // socket fd re-registration ; kernel 5.5-5.18 fallback would need
        // dense register_files which is not gated here (forward-flag : if
        // a deployment wants kernel 5.5-5.18 + recreate path, the
        // sparse-fallback policy decision lands in Phase E defensive
        // wrapper).
        if self.files.is_some() && !current_caps.has_register_files_sparse {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "RegisteredSnapshot replay : has_register_files_sparse lost \
                 (kernel < 5.19 ; sparse fallback policy in Phase E)",
            ));
        }
        // NAPI : require has_register_napi (kernel 6.9+).
        if self.napi.is_some() && !current_caps.has_register_napi {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "RegisteredSnapshot replay : has_register_napi lost \
                 (kernel < 6.9 post-recreate)",
            ));
        }
        // PBUF_RING : require has_register_pbuf_ring (kernel 5.19+).
        if self.pbuf_ring.is_some() && !current_caps.has_register_pbuf_ring {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "RegisteredSnapshot replay : has_register_pbuf_ring lost",
            ));
        }
        // ZCRX : require has_zcrx (kernel 6.18+ — needs CQE_MIXED per §172.12.5
        // chunk H ; the ifq/RECV_ZC opcodes themselves are 6.15+).
        if self.zcrx.is_some() && !current_caps.has_zcrx {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "RegisteredSnapshot replay : has_zcrx lost (kernel < 6.18 \
                 post-recreate)",
            ));
        }
        // ext_arg_reg : require has_register_mem_region (kernel 6.13+).
        if self.ext_arg_reg_slots_registered && !current_caps.has_register_mem_region {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "RegisteredSnapshot replay : has_register_mem_region lost",
            ));
        }
        // ring_fd : no caps field today (register_ring_fd is kernel 5.18+,
        // above the §172 5.5+ floor). The replay path relies on the
        // register_ring_fd syscall surfacing ENOSYS naturally on kernel
        // < 5.18 ; defensive validate field deferred to Phase E if a
        // production deployment surfaces the gap.
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Phase A invariant : empty snapshot has no registered resources.
    #[test]
    fn empty_snapshot_has_no_registered_resources() {
        let caps = KernelCapabilities::default();
        let snap = RegisteredSnapshot::empty(caps, 0);
        assert!(snap.zcrx.is_none());
        assert!(snap.pbuf_ring.is_none());
        assert!(snap.files.is_none());
        assert!(snap.buffers.is_none());
        assert!(snap.napi.is_none());
        assert!(!snap.buffers_registered);
        assert!(!snap.ring_fd_registered);
        assert!(!snap.ext_arg_reg_slots_registered);
        assert_eq!(snap.setup_flags, 0);
    }

    /// Phase A invariant : empty snapshot replay-compatible against any
    /// kernel caps (no resources to validate).
    #[test]
    fn empty_snapshot_replay_compatible_against_default_caps() {
        let caps = KernelCapabilities::default();
        let snap = RegisteredSnapshot::empty(caps.clone(), 0);
        snap.validate_replay_compatible(&caps)
            .expect("empty snapshot must always validate");
    }

    /// Phase A invariant : Send + Sync compile-time gate.
    #[test]
    fn registered_snapshot_is_send_and_sync() {
        fn assert_send_sync<T: Send + Sync>() {}
        assert_send_sync::<RegisteredSnapshot>();
        assert_send_sync::<RegisteredBuffersSnapshot>();
        assert_send_sync::<RegisteredFilesSnapshot>();
        assert_send_sync::<RegisteredNapiSnapshot>();
        assert_send_sync::<RegisteredPbufRingSnapshot>();
        assert_send_sync::<RegisteredZcrxSnapshot>();
    }

    /// Phase A invariant : Clone preserves all fields exactly.
    #[test]
    fn registered_snapshot_clone_preserves_state() {
        let caps = KernelCapabilities::default();
        let snap = RegisteredSnapshot {
            caps_at_capture: caps.clone(),
            zcrx: None,
            pbuf_ring: None,
            files: Some(RegisteredFilesSnapshot {
                table_size: 7,
                socket_fixed_idx: 0,
                socket_fd: 42,
            }),
            buffers: Some(RegisteredBuffersSnapshot { iovec_count: 16 }),
            napi: Some(RegisteredNapiSnapshot {
                busy_poll_us: 50,
                prefer_busy_poll: true,
            }),
            setup_flags: 0xDEAD_BEEF,
            buffers_registered: true,
            ring_fd_registered: true,
            ext_arg_reg_slots_registered: false,
        };
        let cloned = snap.clone();
        assert_eq!(cloned.setup_flags, snap.setup_flags);
        assert_eq!(cloned.buffers_registered, snap.buffers_registered);
        assert_eq!(cloned.ring_fd_registered, snap.ring_fd_registered);
        assert_eq!(
            cloned.files.as_ref().unwrap().socket_fd,
            snap.files.as_ref().unwrap().socket_fd
        );
        assert_eq!(
            cloned.napi.as_ref().unwrap().busy_poll_us,
            snap.napi.as_ref().unwrap().busy_poll_us
        );
        assert_eq!(
            cloned.buffers.as_ref().unwrap().iovec_count,
            snap.buffers.as_ref().unwrap().iovec_count
        );
    }

    /// Phase A invariant : `validate_replay_compatible` rejects when a
    /// required kernel feature is absent in `current_caps` (synthetic
    /// downgrade scenario — kernel feature loss between capture and
    /// replay).
    #[test]
    fn validate_replay_compatible_rejects_napi_loss() {
        let mut caps = KernelCapabilities::default();
        caps.has_register_napi = true;
        let snap = RegisteredSnapshot {
            napi: Some(RegisteredNapiSnapshot {
                busy_poll_us: 50,
                prefer_busy_poll: false,
            }),
            ..RegisteredSnapshot::empty(caps.clone(), 0)
        };
        // Synthetic kernel downgrade : NAPI no longer present.
        let mut current_caps = caps;
        current_caps.has_register_napi = false;
        let err = snap.validate_replay_compatible(&current_caps).unwrap_err();
        assert!(err.to_string().contains("has_register_napi"));
    }

    /// Sister-shape test for buffer-feature loss.
    #[test]
    fn validate_replay_compatible_rejects_buffers_loss() {
        let mut caps = KernelCapabilities::default();
        caps.has_register_buffers = true;
        let snap = RegisteredSnapshot {
            buffers: Some(RegisteredBuffersSnapshot { iovec_count: 4 }),
            buffers_registered: true,
            ..RegisteredSnapshot::empty(caps.clone(), 0)
        };
        let mut current_caps = caps;
        current_caps.has_register_buffers = false;
        let err = snap.validate_replay_compatible(&current_caps).unwrap_err();
        assert!(err.to_string().contains("has_register_buffers"));
    }

    /// Phase A invariant : when no resources are registered, no
    /// caps-loss scenario can produce a validate error.
    #[test]
    fn validate_replay_compatible_immune_to_caps_loss_when_empty() {
        let mut caps = KernelCapabilities::default();
        caps.has_register_napi = true;
        caps.has_register_buffers = true;
        caps.has_register_files_sparse = true;
        caps.has_register_pbuf_ring = true;
        caps.has_zcrx = true;
        caps.has_register_mem_region = true;
        let snap = RegisteredSnapshot::empty(caps, 0);
        // Synthetic kernel downgrade losing ALL features.
        let zero_caps = KernelCapabilities::default();
        snap.validate_replay_compatible(&zero_caps)
            .expect("empty snapshot must validate against any caps");
    }

    // ── §172.10.7 Phase C : capture_from_core tests ────────────────────

    /// Phase C invariant : capture from a fresh `UringCore` produces a
    /// snapshot with no buffers / no napi / setup_flags matching the
    /// boot params. Sister-shape with `quiesce_on_empty_ring_returns_zero_drained`
    /// (Phase B).
    #[cfg_attr(miri, ignore = "io_uring setup unsupported by miri")]
    #[test]
    fn capture_from_fresh_core_has_no_registrations() {
        use crate::io::config::{UringCoreConfig, UringNapiConfig};
        use crate::io::linux_uring::{UringCore, MIN_IO_URING_ENTRIES};

        let cfg = UringCoreConfig {
            sq_entries: MIN_IO_URING_ENTRIES,
            ..UringCoreConfig::default()
        };
        let core = UringCore::new(&cfg).expect("UringCore::new");
        let napi_cfg = UringNapiConfig::default();
        let snap = RegisteredSnapshot::capture_from_core(&core, &napi_cfg);

        assert!(snap.buffers.is_none(), "fresh ring : no buffers");
        assert!(!snap.buffers_registered);
        assert!(snap.napi.is_none(), "fresh ring : no napi");
        assert!(
            snap.files.is_none(),
            "Phase C : files always None (Phase D scope)"
        );
        assert!(snap.pbuf_ring.is_none(), "Phase C : pbuf_ring always None");
        assert!(snap.zcrx.is_none(), "Phase C : zcrx always None");
        assert!(!snap.ring_fd_registered, "Phase C : ring_fd always false");
        // setup_flags must match the params() output.
        assert_eq!(snap.setup_flags, core.ring_setup_flags());
        // caps_at_capture must deep-equal the core's caps.
        assert_eq!(&snap.caps_at_capture, core.caps().as_ref());
    }

    /// Phase C invariant : capture after `register_buffers` reflects the
    /// non-zero count. Sister-shape with the existing
    /// `register_buffers_lifecycle_roundtrip` test pattern.
    #[cfg_attr(miri, ignore = "io_uring setup unsupported by miri")]
    #[test]
    fn capture_from_core_after_register_buffers_records_count() {
        use crate::base::test_support::tiny_tiered_pool;
        use crate::io::config::{UringCoreConfig, UringNapiConfig};
        use crate::io::linux_uring::{UringCore, MIN_IO_URING_ENTRIES};

        let cfg = UringCoreConfig {
            sq_entries: MIN_IO_URING_ENTRIES,
            ..UringCoreConfig::default()
        };
        let mut core = UringCore::new(&cfg).expect("UringCore::new");
        let pool = tiny_tiered_pool(4, 1024, 2, 4096);
        let iovecs = pool.backing_iovecs_flat();
        // SAFETY : F9-A1 — test syscall ; iovec backing valid via `pool` Arc.
        unsafe { core.register_buffers(&iovecs) }.expect("register_buffers");

        let napi_cfg = UringNapiConfig::default();
        let snap = RegisteredSnapshot::capture_from_core(&core, &napi_cfg);

        assert!(snap.buffers.is_some());
        assert!(snap.buffers_registered);
        assert_eq!(snap.buffers.as_ref().unwrap().iovec_count, 6);

        // Cleanup avoids leaving the test ring in registered state for the
        // next test (process-shared if --test-threads=1 ; defensive).
        core.unregister_buffers().expect("cleanup");
    }

    /// Phase C invariant : `validate_replay_compatible` succeeds when
    /// captured caps match current caps (the trivial same-ring case).
    #[cfg_attr(miri, ignore = "io_uring setup unsupported by miri")]
    #[test]
    fn capture_then_validate_against_same_caps_succeeds() {
        use crate::io::config::{UringCoreConfig, UringNapiConfig};
        use crate::io::linux_uring::{UringCore, MIN_IO_URING_ENTRIES};

        let cfg = UringCoreConfig {
            sq_entries: MIN_IO_URING_ENTRIES,
            ..UringCoreConfig::default()
        };
        let core = UringCore::new(&cfg).expect("UringCore::new");
        let snap = RegisteredSnapshot::capture_from_core(&core, &UringNapiConfig::default());
        snap.validate_replay_compatible(core.caps())
            .expect("same-caps validate must succeed");
    }
}
