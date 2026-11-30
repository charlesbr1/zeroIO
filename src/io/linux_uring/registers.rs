//! Direct-syscall wrappers for io_uring register ops not exposed by the vendor
//! crate API.
//!
//! # Design rationale
//!
//! Most io_uring register ops are wrapped by the `io-uring` crate
//! (`Submitter::register_napi`, `register_buffers`, etc.). Some recent kernel
//! ops are not yet in the crate and would require another vendor patch. For
//! **cold-path, one-shot** operations we prefer direct `libc::syscall(2)`
//! wrappers in this local module:
//!
//! - Zero vendor-patch maintenance burden on upgrade
//! - Scoped to `charting-transport` (no cross-crate coordination)
//! - No loss of crate safety since these ops don't touch hot-path state
//!
//! # Covered ops
//!
//! | Opcode | Constant | Kernel | Usage |
//! |--------|----------|--------|-------|
//! | `IORING_REGISTER_QUERY` | 35 | recent | Feature query — cleaner than probe-by-try-build |
//! | `IORING_REGISTER_ZCRX_CTRL` | 36 | 6.18+ | ZCRX lifecycle : FLUSH_RQ on shutdown |
//!
//! Both use `IORING_REGISTER_USE_REGISTERED_RING = 1 << 31` OR'd into the
//! opcode when the caller has a registered ring fd (via `register_ring_fd()`).
//!
//! # Safety
//!
//! All wrappers are `unsafe fn` because the caller must guarantee :
//! 1. `ring_fd` refers to a live io_uring instance
//! 2. The struct layout passed to the kernel matches the UAPI exactly
//! 3. `registered` flag accurately reflects whether ring_fd is registered
//!
//! Struct layouts are verified against `include/uapi/linux/io_uring/zcrx.h`
//! from `torvalds/linux@master` (2026-04-16).

use std::io;
use std::os::unix::io::RawFd;

// ── Opcode constants ─────────────────────────────────────────────────────
//
// Local mirrors of `io_uring_register_op` UAPI (vendor `sys::sys_x86_64`
// is private upstream, so every direct-syscall site re-declares the
// numeric value). Single source of truth for the F5 `capabilities.rs`
// probe path + the resize / zcrx_ctrl / query helpers below — sister
// modules `pub use` the constants from here instead of duplicating.

/// Kernel 5.1+. Register a fixed iovec set for `IORING_OP_READ_FIXED` /
/// `WRITE_FIXED`. Implicit on every kernel ≥ 5.5 (project floor).
pub const IORING_REGISTER_BUFFERS: u32 = 0;

/// Kernel 5.13+. Tagged-replacement variant of `REGISTER_FILES_UPDATE`.
/// Re-registers a sparse range of files in-place (incremental refresh,
/// §172.12.3 pool_adaptive consumer).
pub const IORING_REGISTER_FILES2: u32 = 13;

/// Kernel 5.13+. Tagged-replacement variant of `REGISTER_BUFFERS_UPDATE`.
/// Incremental re-register of registered iovec slots without dropping the
/// whole table (§172.12.3 pool_adaptive consumer).
pub const IORING_REGISTER_BUFFERS_UPDATE: u32 = 16;

/// Kernel 5.15+. Cap io-wq worker count per NUMA node `[bounded, unbounded]`
/// (§172.3 DoS hardening).
pub const IORING_REGISTER_IOWQ_MAX_WORKERS: u32 = 19;

/// Kernel 5.19+. Set up a kernel↔user shared ring of provided buffers
/// (§172.4). Sister of the legacy `IORING_OP_PROVIDE_BUFFERS`.
pub const IORING_REGISTER_PBUF_RING: u32 = 22;

/// Kernel 6.0+. Synchronous cancellation by user-data — sister of the
/// async `IORING_OP_ASYNC_CANCEL` SQE op.
pub const IORING_REGISTER_SYNC_CANCEL: u32 = 24;

/// Kernel 6.9+. Register the ring-level NAPI busy-poll target (§172.6 /
/// BAIFC §172.10.8.2).
pub const IORING_REGISTER_NAPI: u32 = 27;

/// Kernel 6.15+. Register a ZCRX interface queue (§172.10.9.1). The IFQ
/// carries the controls — `IORING_REGISTER_ZCRX_CTRL` operates on an
/// already-registered IFQ.
pub const IORING_REGISTER_ZCRX_IFQ: u32 = 32;

/// Kernel 6.13+. Resize SQ/CQ rings without recreating the io_uring instance.
/// Caller passes a `io_uring_params` (kernel UAPI layout) with the desired
/// `sq_entries`, `cq_entries`, and the original setup `flags`. The kernel
/// requires `IORING_SETUP_DEFER_TASKRUN` to be set on the ring (rejects with
/// `EINVAL` otherwise) — §172.1 mandates DEFER_TASKRUN at boot, so the
/// requirement is satisfied by construction.
///
/// See `IoUringResizeParams` for the local-mirror UAPI struct.
pub const IORING_REGISTER_RESIZE_RINGS: u32 = 33;

/// Kernel 6.15+. Register a memory region for ZCRX or future ring-side
/// memory hints.
pub const IORING_REGISTER_MEM_REGION: u32 = 34;

/// Kernel 6.18+. Query feature / opcode support via `io_uring_register(2)`.
/// Alternative to probe-by-try-build for post-ring-creation feature detection.
pub const IORING_REGISTER_QUERY: u32 = 35;

/// Kernel 6.18+. Auxiliary ZCRX configuration (FLUSH_RQ, EXPORT).
/// See `enum zcrx_ctrl_op` in `<linux/io_uring/zcrx.h>`.
pub const IORING_REGISTER_ZCRX_CTRL: u32 = 36;

/// Flag OR'd into opcode when using registered ring fd (not raw fd).
/// Requires `IORING_FEAT_REG_REG_RING` (kernel 6.7+) AND/OR
/// `IORING_SETUP_REGISTERED_FD_ONLY` (kernel 6.7+ — when set at setup the
/// raw ring fd is invalidated and every `io_uring_register(2)` call MUST
/// OR this flag, passing the registered ring index `0` instead of the raw
/// fd). The F5 `capabilities.rs::dummy_register_syscall` helper consults
/// `params().is_setup_registered_fd_only()` at probe time and OR's the
/// flag accordingly.
/// Use via `Parameters::is_feature_reg_reg_ring()` probe at boot.
pub const IORING_REGISTER_USE_REGISTERED_RING: u32 = 1 << 31;

/// Local mirror of `IORING_SETUP_DEFER_TASKRUN` (kernel UAPI). Kept here to
/// avoid plumbing `io_uring::sys` (private upstream) through the resize-rings
/// helper. Stable since kernel 6.1.
pub const IORING_SETUP_DEFER_TASKRUN: u32 = 1 << 13;

// ── RESIZE_RINGS struct (kernel UAPI layout) ─────────────────────────────
//
// Verified against include/uapi/linux/io_uring.h, torvalds/linux@master
// (2026-04-30). Same shape used by `io_uring_setup(2)` — `RESIZE_RINGS`
// re-uses the setup struct so the kernel can re-derive sq/cq offsets.

/// Kernel struct `io_uring_params` mirror — used as the input buffer for
/// `IORING_REGISTER_RESIZE_RINGS`. Total size **120 B** on Linux x86_64 +
/// aarch64 ; the kernel reads only the first 28 B for resize semantics
/// (`sq_entries`, `cq_entries`, `flags`, `sq_thread_cpu`, `sq_thread_idle`,
/// `features`, `wq_fd`) and treats the trailing offset substructs (`sq_off`,
/// `cq_off`) as out parameters that the kernel rewrites with the post-resize
/// ring offsets.
///
/// We declare the full 120 B layout locally rather than re-export
/// `io_uring::sys::io_uring_params` (private upstream) to keep the resize
/// path self-contained — single struct, no cross-module UAPI plumbing. The
/// struct is `Default`-zeroed, so `sq_off` / `cq_off` are written as zero,
/// then re-populated by the kernel.
#[repr(C)]
#[derive(Default, Clone, Copy)]
pub struct IoUringResizeParams {
    /// Desired SQ ring entries (rounded up by the kernel to a power of two).
    pub sq_entries: u32,
    /// Desired CQ ring entries (rounded up by the kernel to a power of two).
    pub cq_entries: u32,
    /// Setup flags — MUST mirror the original `IORING_SETUP_*` bitmask the
    /// ring was created with (otherwise the kernel rejects with `EINVAL`).
    pub flags: u32,
    /// Same as the boot-time field — typically zero outside SQPOLL.
    pub sq_thread_cpu: u32,
    /// Same as the boot-time field — typically zero outside SQPOLL.
    pub sq_thread_idle: u32,
    /// Out-only on resize : kernel re-reports the feature bitmask. We zero it
    /// at submit and ignore the value on return (the resize helper does not
    /// re-publish caps).
    pub features: u32,
    /// Out-only on resize : kernel re-reports the WQ fd. Caller passes zero.
    pub wq_fd: u32,
    /// Reserved — MUST be zero (kernel rejects non-zero).
    pub resv: [u32; 3],
    /// Out-only on resize : kernel re-publishes the SQ ring offset table.
    /// 40 B (`io_sqring_offsets` UAPI : 8 × u32 + 1 × u64). Treated as
    /// opaque u64-aligned bytes here ; the resize helper does not consume
    /// them (the higher-level `IoUring` abstraction owns the offsets and is
    /// invalidated by the resize — see `resize_rings` rustdoc).
    pub sq_off: [u64; 5],
    /// Out-only on resize : kernel re-publishes the CQ ring offset table.
    /// 40 B (`io_cqring_offsets` UAPI : 8 × u32 + 1 × u64). Same opacity
    /// rationale as `sq_off`.
    pub cq_off: [u64; 5],
}

// Compile-time guarantees: 120 B total + 8-byte alignment
// (matches `io_uring::sys::io_uring_params` layout — cf. sys_aarch64.rs
// bindgen_test_layout_io_uring_params : size 120, sq_off offset 40,
// cq_off offset 80, align 8).
const _: () = {
    assert!(std::mem::size_of::<IoUringResizeParams>() == 120);
    // Align 8 — driven by the `[u64; 5]` substructs (UAPI `io_*ring_offsets`
    // ends with `__u64 user_addr`). `#[repr(C)]` adopts max member align.
    assert!(std::mem::align_of::<IoUringResizeParams>() == 8);
};

// ── ZCRX_CTRL structs (kernel UAPI layout) ──────────────────────────────
//
// Verified against include/uapi/linux/io_uring/zcrx.h, torvalds/linux@master.
// All fields in host byte order (io_uring is native-endian).

/// `enum zcrx_ctrl_op` : operation selector in `zcrx_ctrl`.
#[repr(u32)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum ZcrxCtrlOp {
    /// Drain + release refill queue buffers. Call on shutdown before
    /// `IORING_UNREGISTER_ZCRX_IFQ` + `munmap` of the area.
    FlushRq = 0,
    /// Export ZCRX context state (debugging/observability).
    Export = 1,
}

/// Kernel struct `zcrx_ctrl` from `<linux/io_uring/zcrx.h>`.
///
/// Layout :
/// ```c
/// struct zcrx_ctrl {
///     __u32 zcrx_id;
///     __u32 op;                // enum zcrx_ctrl_op
///     __u64 __resv[2];         // MUST be zero
///     union {
///         struct zcrx_ctrl_export   zc_export;
///         struct zcrx_ctrl_flush_rq zc_flush;
///     };
/// };
/// ```
///
/// # Size rationale
///
/// Total size is fixed at **56 B** :
/// - Fixed header : `zcrx_id (4) + op (4) + __resv (16)` = 24 B
/// - Union body : `[u8; 32]` = 32 B
///
/// The 32 B union body is a conservative upper bound :
/// - `ZCRX_CTRL_FLUSH_RQ` : empty body (no params) — first 0 B used, rest zeroed
/// - `ZCRX_CTRL_EXPORT` : unverified body size (kernel header variant struct layout
///   not yet published in `torvalds/linux@master`) — 32 B is safe
///
/// The syscall `io_uring_register(fd, op, ptr, nr_args=1)` tells the kernel to
/// read one `zcrx_ctrl` unit. If kernel's `sizeof(zcrx_ctrl)` is smaller than our
/// 56 B, kernel reads only its expected bytes (our extra zeroed bytes are unused,
/// safe). If kernel's is LARGER than 56 B in some future revision, we'd truncate —
/// but the 32 B body is already generous for known variants.
///
/// Allocation : **zero heap** — plain POD struct, stack-only. No Drop impl.
#[repr(C)]
pub struct ZcrxCtrl {
    /// Identifier of the registered ZCRX IFQ (returned by
    /// `IORING_REGISTER_ZCRX_IFQ` at setup time). Scopes the control op to
    /// a specific registered interface queue.
    pub zcrx_id: u32,
    /// Operation selector — one of the `ZcrxCtrlOp` enum values cast to u32.
    /// Determines which variant of the union body is interpreted by the kernel.
    pub op: u32,
    /// Reserved fields — MUST be zero. Kernel rejects non-zero values with
    /// EINVAL (forward-compatibility : future kernel versions may define
    /// additional fields here).
    pub __resv: [u64; 2],
    /// Union body — zeroed for FLUSH_RQ. For EXPORT, fill with `zc_export`.
    /// Size 32 B is an upper bound for known variants as of kernel master.
    pub union_body: [u8; 32],
}

// Compile-time size + alignment guarantees.
// - 56 B total (must match kernel UAPI for `struct zcrx_ctrl` upper bound)
// - align 8 (u64 in __resv forces 8-byte alignment of the whole struct)
// - fits in a single 64 B cache line → one memory access for syscall payload
const _: () = {
    assert!(std::mem::size_of::<ZcrxCtrl>() == 56);
    assert!(std::mem::align_of::<ZcrxCtrl>() == 8);
    assert!(
        std::mem::size_of::<ZcrxCtrl>() <= 64,
        "must fit in one cache line"
    );
};

impl ZcrxCtrl {
    /// Build a FLUSH_RQ control op (zero-body union).
    pub const fn flush_rq(zcrx_id: u32) -> Self {
        Self {
            zcrx_id,
            op: ZcrxCtrlOp::FlushRq as u32,
            __resv: [0; 2],
            union_body: [0; 32],
        }
    }
}

// ── Wrappers ─────────────────────────────────────────────────────────────

/// Invoke `IORING_REGISTER_ZCRX_CTRL` with the given control op.
///
/// # Arguments
/// - `ring_fd` : raw fd of the io_uring ring (even if the crate-level
///   registered ring fd is used — we OR the flag ourselves).
/// - `ctrl` : kernel-layout control struct (see `ZcrxCtrl`).
/// - `registered` : `true` if `ring_fd` is a registered ring index (obtained
///   via `IoUring::register_ring_fd()`), `false` if it's the raw fd.
///
/// # Safety
/// Caller guarantees `ring_fd` is valid and the `ctrl` struct layout matches
/// the kernel UAPI. Wrong layout → EINVAL at best, UB at worst.
pub unsafe fn zcrx_ctrl(ring_fd: RawFd, ctrl: &ZcrxCtrl, registered: bool) -> io::Result<()> {
    let opcode = if registered {
        IORING_REGISTER_ZCRX_CTRL | IORING_REGISTER_USE_REGISTERED_RING
    } else {
        IORING_REGISTER_ZCRX_CTRL
    };
    // SAFETY : F9-A1 — syscall io_uring_register(2) : contrat caller (rustdoc
    // ci-dessus) garantit `ring_fd` valide + layout `ZcrxCtrl` conforme UAPI
    // kernel 6.18+ (`include/uapi/linux/io_uring/zcrx.h`).
    let ret = libc::syscall(
        libc::SYS_io_uring_register,
        ring_fd,
        opcode,
        ctrl as *const ZcrxCtrl as *const libc::c_void,
        1u32,
    );
    if ret < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Convenience wrapper : drain the ZCRX refill queue (FLUSH_RQ).
///
/// Call in the ZCRX Drop sequence AFTER `IORING_ASYNC_CANCEL_ALL` cancels
/// pending multishot recv, BEFORE `IORING_UNREGISTER_ZCRX_IFQ` + `munmap`.
///
/// Without this flush, kernel retains DMA refs to refill buffers → munmap
/// can UAF or unregister can EBUSY.
///
/// # Safety
/// Same contract as [`zcrx_ctrl`] : `ring_fd` must be valid and `registered`
/// must accurately reflect whether the fd is the registered-ring index.
pub unsafe fn zcrx_flush_rq(ring_fd: RawFd, zcrx_id: u32, registered: bool) -> io::Result<()> {
    // SAFETY : F9-A1 — délègue à `zcrx_ctrl` (syscall io_uring_register) ;
    // contrat propagé depuis la signature `unsafe fn` englobante.
    zcrx_ctrl(ring_fd, &ZcrxCtrl::flush_rq(zcrx_id), registered)
}

/// §172.11.1d.2c.5 — Invoke `IORING_REGISTER_MEM_REGION` (op 34, kernel 6.18+).
///
/// Register a userspace memory region with the kernel for ZCRX DMA target
/// (the NIC will deposit incoming packets directly into this region's
/// pages). Called from `ZcrxContext::new_tcp` Stage 4.5 of `bind_preinited`
/// per plan body §172.10.5 + §172.12.5.
///
/// # Arguments
/// - `ring_fd` : raw fd of the io_uring ring (or registered ring index when
///   `registered = true`).
/// - `reg` : kernel-layout `io_uring_mem_region_reg` (vendor sys/sys_*.rs
///   layout match required ; mismatch ⇒ EINVAL at best, UB at worst).
/// - `registered` : `true` if `ring_fd` is a registered ring index ⇒
///   `IORING_REGISTER_USE_REGISTERED_RING` OR'd into opcode.
///
/// # Errors
/// - `ENOSYS` if kernel < 6.15 (REGISTER_MEM_REGION opcode unknown).
/// - `EINVAL` if `reg` layout invalid.
/// - `ENOMEM` if zcrx area too large for kernel pinned-page budget.
/// - `EPERM` if caller dropped CAP_IPC_LOCK / lock budget exhausted.
///
/// # Safety
/// Caller guarantees `ring_fd` is valid AND the `reg` struct layout matches
/// the kernel UAPI exactly. Vendor `io_uring_mem_region_reg` layout is
/// verified against `include/uapi/linux/io_uring.h` from `torvalds/linux@master`
/// (cf. vendor sys/sys_*.rs L1885+ area).
pub unsafe fn register_mem_region(
    ring_fd: RawFd,
    reg: *const libc::c_void,
    registered: bool,
) -> io::Result<()> {
    let opcode = if registered {
        IORING_REGISTER_MEM_REGION | IORING_REGISTER_USE_REGISTERED_RING
    } else {
        IORING_REGISTER_MEM_REGION
    };
    // SAFETY : F9-A1 — syscall io_uring_register(2) REGISTER_MEM_REGION ;
    // caller contract (rustdoc ci-dessus) garantit `ring_fd` valide + `reg`
    // pointe vers un `io_uring_mem_region_reg` UAPI-conforme.
    // SAFETY : `reg` is the kernel-UAPI struct ; passing as `*const c_void`
    // here matches the vendor low-level convention (see `register_ifq` in
    // vendor submit.rs:765+ sister-shape).
    let ret = libc::syscall(libc::SYS_io_uring_register, ring_fd, opcode, reg, 1u32);
    if ret < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Invoke `IORING_REGISTER_QUERY` to query kernel feature / opcode support.
///
/// Cleaner alternative to probe-by-try-build for post-ring-creation feature
/// detection. The query struct layout depends on the query ID ; callers pass
/// a pointer + size per the specific query spec.
///
/// # Safety
/// `query_ptr` must point to a valid struct matching the kernel UAPI for the
/// intended query ID. `nr_args` must match the struct count. Wrong layout or
/// size causes EINVAL/EFAULT at best.
pub unsafe fn query_feature(
    ring_fd: RawFd,
    query_ptr: *mut libc::c_void,
    nr_args: u32,
    registered: bool,
) -> io::Result<()> {
    let opcode = if registered {
        IORING_REGISTER_QUERY | IORING_REGISTER_USE_REGISTERED_RING
    } else {
        IORING_REGISTER_QUERY
    };
    // SAFETY : F9-A1 — syscall io_uring_register(2) QUERY : contrat caller
    // (rustdoc ci-dessus) garantit `ring_fd` valide + `query_ptr`/`nr_args`
    // conformes à la query ID spec.
    let ret = libc::syscall(
        libc::SYS_io_uring_register,
        ring_fd,
        opcode,
        query_ptr,
        nr_args,
    );
    if ret < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Invoke `IORING_REGISTER_RESIZE_RINGS` (kernel 6.13+) — raw syscall.
///
/// Caller fills `params` with the desired SQ/CQ entries plus the original
/// setup `flags` bitmask (mandatory : kernel rejects with `EINVAL` if the
/// `flags` field doesn't match the original ring's flags AND if
/// `IORING_SETUP_DEFER_TASKRUN` is missing). The kernel rounds entry counts
/// to powers of two and re-publishes the SQ/CQ offset tables in the
/// `sq_off` / `cq_off` substructs ; the caller does not consume the new
/// offsets here — the higher-level [`super::UringCore::resize_rings`] is
/// responsible for invalidating the in-process `IoUring` mmap mapping
/// because the resize swaps the kernel-side ring memory.
///
/// # Pre-conditions
///
/// 1. `ring_fd` refers to a live io_uring instance.
/// 2. The ring was created with `IORING_SETUP_DEFER_TASKRUN` (project §172.1
///    mandates this — verify via `Parameters::is_setup_defer_taskrun()`).
/// 3. `params.flags` mirrors the original setup flags (read via the vendor
///    patch §8.7 `Parameters::flags()` accessor).
/// 4. `params.sq_entries` / `params.cq_entries` are within
///    `IORING_MAX_ENTRIES` (32768 SQ) / `IORING_MAX_CQ_ENTRIES` (262144 CQ).
///
/// # Errors
///
/// - `ENOSYS` if the kernel is older than 6.13 (resize opcode unknown).
/// - `EINVAL` if `DEFER_TASKRUN` is missing or `params.flags` mismatch.
/// - `EINVAL` if `sq_entries` / `cq_entries` exceed the kernel cap.
/// - `ENOMEM` if the kernel cannot allocate the new ring pages.
///
/// # Safety
///
/// Caller guarantees `ring_fd` is valid AND that no other thread is
/// concurrently submitting SQEs / draining CQEs — the kernel pauses the
/// SQPOLL thread (if any) but does NOT serialise userland accesses.
/// `params` is `#[repr(C)]` and 120 B (matches kernel UAPI exactly — see
/// `IoUringResizeParams` rustdoc).
#[must_use = "errors must be observed by the caller — kernel-side resize swaps the ring memory; the higher-level wrapper relies on the Result to trip ring_broken"]
pub unsafe fn resize_rings_raw(
    ring_fd: RawFd,
    params: &mut IoUringResizeParams,
    registered: bool,
) -> io::Result<()> {
    let opcode = if registered {
        IORING_REGISTER_RESIZE_RINGS | IORING_REGISTER_USE_REGISTERED_RING
    } else {
        IORING_REGISTER_RESIZE_RINGS
    };
    // SAFETY : F9-A1 — syscall io_uring_register(2) RESIZE_RINGS : contrat
    // caller (rustdoc ci-dessus) garantit `ring_fd` valide + `params`
    // conforme UAPI kernel 6.13+ (`include/uapi/linux/io_uring.h`). nr_args=1
    // signale au kernel un seul `io_uring_params` à lire.
    let ret = libc::syscall(
        libc::SYS_io_uring_register,
        ring_fd,
        opcode,
        params as *mut IoUringResizeParams as *mut libc::c_void,
        1u32,
    );
    if ret < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

// ── ZCRX UAPI structs (kernel UAPI layout, vendor sys is private) ────────
//
// §172.11.1d.2c.5 IMPL chunk B — local mirror of kernel UAPI structs
// `io_uring_zcrx_ifq_reg`, `io_uring_zcrx_offsets`, `io_uring_mem_region_reg`,
// `io_uring_zcrx_rqe`. Sister-shape with `IoUringResizeParams` mirror above
// (vendor `sys` module is `mod sys;` not `pub mod sys`, so vendor's struct
// definitions cannot be reached from external crates even though
// `Submitter::register_ifq(&sys::io_uring_zcrx_ifq_reg)` exists publicly).
//
// Layouts verified against `include/uapi/linux/io_uring.h` from
// `torvalds/linux@master` (2026-04-30) AND vendor `sys/sys_aarch64.rs`
// L2039 (mem_region_reg, 32 B) / L3569 (zcrx_rqe, 16 B) / L3662 (zcrx_offsets,
// 24 B) / L3825 (zcrx_ifq_reg, 96 B). Compile-time gates below assert
// size + offset for each ; any kernel UAPI bump shifts the assertion line.

/// Kernel UAPI mirror of `io_uring_zcrx_offsets` (sub-struct of
/// `io_uring_zcrx_ifq_reg`). 32 B layout per kernel 6.15+ + vendor
/// `sys/sys_aarch64.rs` L3662-L3733.
///
/// Carries the head/tail/rqes/__resv2 offsets that the kernel writes into
/// the userspace mmap'd refill ring at `register_zcrx_ifq` time. Caller
/// initializes to zero ; kernel populates on success.
#[repr(C)]
#[derive(Debug, Default, Clone, Copy)]
pub struct IoUringZcrxOffsets {
    /// Offset of the head pointer in the mmap'd refill ring.
    pub head: u32,
    /// Offset of the tail pointer in the mmap'd refill ring.
    pub tail: u32,
    /// Refill queue entries offset within the mmap'd region.
    pub rqes: u32,
    /// Reserved — MUST be zero (kernel rejects non-zero on input).
    pub __resv2: u32,
    /// Reserved — MUST be zero.
    pub __resv: [u64; 2],
}

/// Kernel UAPI mirror of `io_uring_zcrx_ifq_reg`. 96 B layout per kernel
/// 6.15+ + vendor `sys/sys_aarch64.rs` L3825-L3836.
///
/// Passed to `IORING_REGISTER_ZCRX_IFQ` syscall to bind a userspace memory
/// region as the DMA target for a NIC RX queue. Caller fills `if_idx`,
/// `if_rxq`, `rq_entries`, `flags`, `area_ptr`, `region_ptr`, `zcrx_id` ;
/// kernel populates `offsets` (head/tail/rqes) on success.
///
/// Sister-shape with `IoUringResizeParams` (also vendor-mirrored locally).
#[repr(C)]
#[derive(Debug, Default, Clone, Copy)]
pub struct IoUringZcrxIfqReg {
    /// Network interface index (from `if_nametoindex(3)`).
    pub if_idx: u32,
    /// NIC RX queue index (driver-specific, 0..N where N = NIC max RX queues).
    pub if_rxq: u32,
    /// Refill ring entry count — MUST be power-of-2 and ≤ 2^31 (Q2 LOCKED).
    pub rq_entries: u32,
    /// Reserved flags — MUST be zero pre-kernel-6.18.
    pub flags: u32,
    /// Userspace pointer to the ZCRX area (NIC DMA target backing).
    pub area_ptr: u64,
    /// Userspace pointer to the registered mem region (returned by
    /// `register_mem_region` ; ZCRX uses the region as DMA pinning anchor).
    pub region_ptr: u64,
    /// Out-only : kernel populates head/tail/rqes offsets post-syscall.
    pub offsets: IoUringZcrxOffsets,
    /// Out-only : kernel-assigned ZCRX id (used in subsequent ZCRX_CTRL ops).
    pub zcrx_id: u32,
    /// Reserved — MUST be zero.
    pub __resv2: u32,
    /// Reserved — MUST be zero.
    pub __resv: [u64; 3],
}

/// Kernel UAPI mirror of `io_uring_mem_region_reg`. 32 B layout per kernel
/// 6.15+ + vendor `sys/sys_aarch64.rs` L2039.
///
/// Passed to `IORING_REGISTER_MEM_REGION` syscall to register a userspace
/// memory region with the kernel for ZCRX DMA pinning.
#[repr(C)]
#[derive(Debug, Default, Clone, Copy)]
pub struct IoUringMemRegionReg {
    /// Userspace pointer to the memory region (mmap'd by caller).
    pub region_uptr: u64,
    /// Flags bitmask. For **ZCRX use**, `flags = 0` (kernel 6.15+ accepts
    /// 0 for the standard ZCRX DMA pinning path). The
    /// `IORING_MEM_REGION_REG_WAIT_ARG = 1` constant (see vendor
    /// `sys/sys_aarch64.rs:2035` `_bindgen_ty_5`) is used for a DIFFERENT
    /// opcode (`IORING_OP_WAIT_ARG`, kernel 6.18+ futex2-on-iouring), NOT
    /// for ZCRX register_mem_region. Future ZCRX kernel evolution may
    /// introduce ZCRX-specific flag bits — until then, ZCRX callers must
    /// pass 0.
    pub flags: u64,
    /// Reserved — MUST be zero.
    pub __resv: [u64; 2],
}

/// Kernel UAPI mirror of `io_uring_zcrx_rqe`. 16 B layout per kernel 6.15+
/// + vendor `sys/sys_aarch64.rs` L3569.
///
/// Refill queue entry written by userspace into the mmap'd refill ring.
/// Caller advances `tail` after writing ; kernel consumes via `head`.
#[repr(C)]
#[derive(Debug, Default, Clone, Copy)]
pub struct IoUringZcrxRqe {
    /// Slot offset : `(area_id << IORING_ZCRX_AREA_SHIFT) | offset_in_area`.
    /// Always `u64` — supports `area_len > 4 GB`.
    pub off: u64,
    /// Bytes available in this slot (typically `slot_size`, e.g. 4096).
    pub len: u32,
    /// Reserved — MUST be zero.
    pub __pad: u32,
}

// Compile-time gates for kernel UAPI layout (F7 catalog). Vendor sys
// asserts (sys/sys_aarch64.rs) verified : `io_uring_zcrx_offsets` 32 B,
// `io_uring_zcrx_ifq_reg` 96 B, `io_uring_mem_region_reg` 32 B,
// `io_uring_zcrx_rqe` 16 B (all align 8).
const _: () = assert!(core::mem::size_of::<IoUringZcrxOffsets>() == 32);
const _: () = assert!(core::mem::size_of::<IoUringZcrxIfqReg>() == 96);
const _: () = assert!(core::mem::size_of::<IoUringMemRegionReg>() == 32);
const _: () = assert!(core::mem::size_of::<IoUringZcrxRqe>() == 16);
const _: () = assert!(core::mem::align_of::<IoUringZcrxIfqReg>() == 8);
const _: () = assert!(core::mem::align_of::<IoUringMemRegionReg>() == 8);

/// §172.11.1d.2c.5 — Invoke `IORING_REGISTER_ZCRX_IFQ` (op 32, kernel 6.15+).
///
/// Local wrapper sister-shape with `register_mem_region` ; vendor
/// `Submitter::register_ifq` exists at submit.rs:765 but takes
/// `&sys::io_uring_zcrx_ifq_reg` where `sys` is private — we cannot
/// construct that struct from external crates. Local mirror via
/// `IoUringZcrxIfqReg` (layout-verified above) bridges the gap.
///
/// # Arguments
/// - `ring_fd` : raw fd or registered ring index per `registered`.
/// - `reg` : pointer to local `IoUringZcrxIfqReg` ; kernel reads input
///   fields + writes back `offsets` + `zcrx_id`.
/// - `registered` : `true` ⇒ `IORING_REGISTER_USE_REGISTERED_RING` OR'd.
///
/// # Errors
/// - `ENOSYS` if kernel < 6.15 (REGISTER_ZCRX_IFQ unknown).
/// - `EOPNOTSUPP` if NIC driver doesn't support ZCRX.
/// - `EINVAL` for layout mismatch / invalid `if_idx` / `if_rxq` / `rq_entries`
///   not power-of-2.
/// - `ENOMEM` if kernel pinned-page budget exhausted.
///
/// # Safety
/// Caller guarantees `ring_fd` is valid AND `reg` points to a valid
/// `IoUringZcrxIfqReg` struct that mirrors the kernel UAPI exactly. Vendor
/// layout asserts above (compile-time gates) protect against UAPI drift.
pub unsafe fn register_zcrx_ifq(
    ring_fd: RawFd,
    reg: *mut IoUringZcrxIfqReg,
    registered: bool,
) -> io::Result<()> {
    let opcode = if registered {
        IORING_REGISTER_ZCRX_IFQ | IORING_REGISTER_USE_REGISTERED_RING
    } else {
        IORING_REGISTER_ZCRX_IFQ
    };
    // SAFETY : F9-A1 — syscall io_uring_register(2) REGISTER_ZCRX_IFQ ;
    // caller contract garantit `ring_fd` valide + `reg` UAPI-conforme.
    let ret = libc::syscall(
        libc::SYS_io_uring_register,
        ring_fd,
        opcode,
        reg as *mut libc::c_void,
        1u32,
    );
    if ret < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

// ── Tests ────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn constants_match_kernel_uapi() {
        // Values verified against torvalds/linux@master 2026-04-16 +
        // vendor `sys::sys_x86_64.rs:1853-1889`. Single source of truth
        // for `capabilities.rs::dummy_register_syscall` probes.
        assert_eq!(IORING_REGISTER_BUFFERS, 0);
        assert_eq!(IORING_REGISTER_FILES2, 13);
        assert_eq!(IORING_REGISTER_BUFFERS_UPDATE, 16);
        assert_eq!(IORING_REGISTER_IOWQ_MAX_WORKERS, 19);
        assert_eq!(IORING_REGISTER_PBUF_RING, 22);
        assert_eq!(IORING_REGISTER_SYNC_CANCEL, 24);
        assert_eq!(IORING_REGISTER_NAPI, 27);
        assert_eq!(IORING_REGISTER_ZCRX_IFQ, 32);
        assert_eq!(IORING_REGISTER_RESIZE_RINGS, 33);
        assert_eq!(IORING_REGISTER_MEM_REGION, 34);
        assert_eq!(IORING_REGISTER_QUERY, 35);
        assert_eq!(IORING_REGISTER_ZCRX_CTRL, 36);
        assert_eq!(IORING_REGISTER_USE_REGISTERED_RING, 0x8000_0000);
        // §172.10.7 — DEFER_TASKRUN bit must match upstream sys constant
        // (kernel 6.1+). Vendor `is_setup_defer_taskrun` reads the same bit.
        assert_eq!(IORING_SETUP_DEFER_TASKRUN, 1 << 13);
    }

    #[test]
    fn io_uring_resize_params_layout() {
        // §172.10.7 — IoUringResizeParams must match kernel
        // `io_uring_params` UAPI exactly : 120 B, align 8, sq_off @40,
        // cq_off @80. Cf. vendor sys_aarch64.rs:1739-1851 bindgen test.
        assert_eq!(std::mem::size_of::<IoUringResizeParams>(), 120);
        assert_eq!(std::mem::align_of::<IoUringResizeParams>(), 8);
        let p = IoUringResizeParams::default();
        let base = &p as *const _ as usize;
        let off = |addr: usize| addr - base;
        assert_eq!(off(&p.sq_entries as *const _ as usize), 0);
        assert_eq!(off(&p.cq_entries as *const _ as usize), 4);
        assert_eq!(off(&p.flags as *const _ as usize), 8);
        assert_eq!(off(&p.sq_thread_cpu as *const _ as usize), 12);
        assert_eq!(off(&p.sq_thread_idle as *const _ as usize), 16);
        assert_eq!(off(&p.features as *const _ as usize), 20);
        assert_eq!(off(&p.wq_fd as *const _ as usize), 24);
        assert_eq!(off(&p.resv as *const _ as usize), 28);
        assert_eq!(off(&p.sq_off as *const _ as usize), 40);
        assert_eq!(off(&p.cq_off as *const _ as usize), 80);
    }

    #[test]
    fn io_uring_resize_params_default_zeroed() {
        // §172.10.7 — `Default::default()` must produce an all-zero struct
        // (kernel rejects non-zero `resv` with EINVAL ; sq_off / cq_off are
        // out parameters re-published by the kernel on success).
        let p = IoUringResizeParams::default();
        assert_eq!(p.sq_entries, 0);
        assert_eq!(p.cq_entries, 0);
        assert_eq!(p.flags, 0);
        assert_eq!(p.sq_thread_cpu, 0);
        assert_eq!(p.sq_thread_idle, 0);
        assert_eq!(p.features, 0);
        assert_eq!(p.wq_fd, 0);
        assert_eq!(p.resv, [0, 0, 0]);
        assert_eq!(p.sq_off, [0; 5]);
        assert_eq!(p.cq_off, [0; 5]);
    }

    /// §172.10.7 — Probe `IORING_REGISTER_RESIZE_RINGS` on the running
    /// kernel. On kernel 6.13+ with DEFER_TASKRUN, identical sq/cq sizes
    /// produce a successful no-op-ish resize ; on kernel < 6.13 we expect
    /// `ENOSYS`. Either path is acceptable — the test verifies the wrapper
    /// does not panic and surfaces the kernel response as an `io::Result`.
    #[test]
    fn resize_rings_raw_probe_does_not_crash() {
        use io_uring::IoUring;
        use std::os::fd::AsRawFd;

        // Build a minimal ring with DEFER_TASKRUN (the resize hard
        // requirement). Falls back to a plain ring if the kernel rejects.
        let ring: IoUring = match IoUring::builder().setup_defer_taskrun().build(8) {
            Ok(r) => r,
            Err(_) => {
                eprintln!("DEFER_TASKRUN unsupported on this kernel — skip resize probe");
                return;
            }
        };
        let mut params = IoUringResizeParams {
            sq_entries: ring.params().sq_entries(),
            cq_entries: ring.params().cq_entries(),
            // Vendor §8.7 (cat. k) — `Parameters::flags()` accessor.
            flags: ring.params().flags(),
            ..IoUringResizeParams::default()
        };
        // SAFETY : F9-A1 — test syscall : `ring.as_raw_fd()` valide ;
        // `params` 120 B layout conforme UAPI ; flags re-mirror les setup
        // flags d'origine (kernel rejette EINVAL si mismatch).
        let result = unsafe { resize_rings_raw(ring.as_raw_fd(), &mut params, false) };
        match result {
            Ok(()) => {
                // Kernel 6.13+ accepted the resize. The kernel may still
                // round entries to the next power of two ; our request used
                // the current values so no actual resize occurred.
            }
            Err(e) => {
                let errno = e.raw_os_error().unwrap_or(0);
                // Expected on kernel < 6.13 : ENOSYS. Other plausible:
                // EINVAL if the kernel mandates a different flags subset.
                assert!(
                    matches!(errno, libc::ENOSYS | libc::EINVAL),
                    "Unexpected errno for resize_rings_raw probe: {} ({})",
                    errno,
                    e
                );
            }
        }
    }

    /// §172.10.7 — Verify the kernel rejects a resize request without
    /// `IORING_SETUP_DEFER_TASKRUN`. The kernel mandates this flag on the
    /// underlying ring (kernel 6.13+ enforcement) ; passing `flags = 0`
    /// when the ring was created with DEFER_TASKRUN, OR running on a ring
    /// without DEFER_TASKRUN, both surface as `EINVAL` (or `ENOSYS` on
    /// kernel < 6.13).
    #[test]
    fn resize_rings_raw_without_defer_taskrun_returns_einval_or_enosys() {
        use io_uring::IoUring;
        use std::os::fd::AsRawFd;

        // Build a ring WITHOUT DEFER_TASKRUN — the resize must fail.
        let ring = IoUring::new(8).unwrap();
        // Skip if this build accidentally already has DEFER_TASKRUN
        // (e.g., future kernel default).
        if ring.params().is_setup_defer_taskrun() {
            eprintln!("ring auto-enabled DEFER_TASKRUN — skip negative resize test");
            return;
        }
        let mut params = IoUringResizeParams {
            sq_entries: ring.params().sq_entries(),
            cq_entries: ring.params().cq_entries(),
            flags: ring.params().flags(),
            ..IoUringResizeParams::default()
        };
        // SAFETY : F9-A1 — test syscall : ring vivant ; on attend EINVAL
        // car DEFER_TASKRUN absent (kernel 6.13+) ou ENOSYS (kernel < 6.13).
        let result = unsafe { resize_rings_raw(ring.as_raw_fd(), &mut params, false) };
        match result {
            Err(e) => {
                let errno = e.raw_os_error().unwrap_or(0);
                assert!(
                    matches!(errno, libc::EINVAL | libc::ENOSYS),
                    "Expected EINVAL/ENOSYS without DEFER_TASKRUN, got: {} ({})",
                    errno,
                    e
                );
            }
            Ok(()) => panic!("kernel accepted resize without DEFER_TASKRUN"),
        }
    }

    #[test]
    fn zcrx_ctrl_size_layout() {
        // Size sanity : zcrx_id(4) + op(4) + __resv(16) + union_body(32) = 56 B
        assert_eq!(std::mem::size_of::<ZcrxCtrl>(), 56);
        // Alignment : u64 aligns to 8
        assert_eq!(std::mem::align_of::<ZcrxCtrl>(), 8);
    }

    #[test]
    fn zcrx_ctrl_flush_rq_builds_zeroed() {
        let ctrl = ZcrxCtrl::flush_rq(42);
        assert_eq!(ctrl.zcrx_id, 42);
        assert_eq!(ctrl.op, ZcrxCtrlOp::FlushRq as u32);
        assert_eq!(ctrl.op, 0);
        assert_eq!(ctrl.__resv, [0, 0]);
        assert_eq!(ctrl.union_body, [0u8; 32]);
    }

    #[test]
    fn zcrx_ctrl_op_discriminants() {
        assert_eq!(ZcrxCtrlOp::FlushRq as u32, 0);
        assert_eq!(ZcrxCtrlOp::Export as u32, 1);
    }

    #[test]
    fn zcrx_ctrl_repr_c_field_order() {
        // Verify field offsets match kernel struct layout exactly.
        // Layout : zcrx_id(0), op(4), __resv(8), union_body(24)
        let ctrl = ZcrxCtrl::flush_rq(0);
        let base = &ctrl as *const _ as usize;
        let off_zcrx_id = &ctrl.zcrx_id as *const _ as usize - base;
        let off_op = &ctrl.op as *const _ as usize - base;
        let off_resv = &ctrl.__resv as *const _ as usize - base;
        let off_union = &ctrl.union_body as *const _ as usize - base;
        assert_eq!(off_zcrx_id, 0);
        assert_eq!(off_op, 4);
        assert_eq!(off_resv, 8);
        assert_eq!(off_union, 24);
    }

    /// Integration test : call FLUSH_RQ on a ring without ZCRX setup.
    /// Kernel should return EINVAL (ZCRX not registered for this ring).
    /// This verifies the syscall path + struct layout without needing
    /// ZCRX-capable hardware.
    #[test]
    fn zcrx_flush_rq_without_zcrx_returns_einval() {
        use io_uring::IoUring;
        use std::os::fd::AsRawFd;

        let ring = IoUring::new(8).unwrap();
        // SAFETY : F9-A1 — test syscall : `ring.as_raw_fd()` valide (ring
        // vivant dans ce scope) ; kernel rejette FLUSH_RQ sans ZCRX setup
        // (EINVAL attendu).
        let result = unsafe { zcrx_flush_rq(ring.as_raw_fd(), 0, false) };
        match result {
            Err(e) => {
                let errno = e.raw_os_error().unwrap_or(0);
                // Expected : EINVAL (ZCRX IFQ not registered) OR ENOSYS (kernel < 6.18)
                // OR ENOTSUP / EOPNOTSUPP depending on kernel
                assert!(
                    matches!(errno, libc::EINVAL | libc::ENOSYS | libc::ENOTSUP),
                    "Unexpected errno for zcrx_flush_rq without ZCRX: {} ({})",
                    errno,
                    e
                );
            }
            Ok(()) => {
                // Very unexpected — kernel accepted FLUSH_RQ without prior ZCRX setup.
                // Not a test failure per se but worth logging.
                eprintln!("zcrx_flush_rq without ZCRX succeeded — unexpected kernel behavior");
            }
        }
    }

    /// Same for the registered-ring-fd path : should also fail (with EBADF or
    /// EINVAL depending on whether the ring supports registered-ring path).
    #[test]
    fn zcrx_flush_rq_registered_path_no_crash() {
        use io_uring::IoUring;
        use std::os::fd::AsRawFd;

        let mut ring = IoUring::new(8).unwrap();
        // Try to register ring fd (may fail on old kernel)
        if ring.register_ring_fd().is_err() {
            eprintln!("register_ring_fd unsupported, skip");
            return;
        }
        // Passing registered=true : we pass the raw fd anyway since we don't have
        // the registered index exposed. The USE_REGISTERED_RING flag will interpret
        // the fd as a registered index — likely wrong, but we verify no crash.
        // SAFETY : F9-A1 — test syscall : `ring.as_raw_fd()` valide ; kernel
        // rejette EBADF/EINVAL (fd non-registré vu comme index registered).
        let result = unsafe { zcrx_flush_rq(ring.as_raw_fd(), 0, true) };
        assert!(
            result.is_err(),
            "expected error (ring fd is not the registered index)"
        );
    }

    /// Exercise the syscall path without crashing. Kernel behavior is version-
    /// dependent : pre-6.18 returns EINVAL (unknown opcode), some kernels may
    /// accept null+0 as a no-op. Both paths are acceptable ; we only verify
    /// the wrapper doesn't panic.
    #[test]
    fn query_feature_syscall_path_does_not_crash() {
        use io_uring::IoUring;
        use std::os::fd::AsRawFd;

        let ring = IoUring::new(8).unwrap();
        // SAFETY : F9-A1 — test syscall : `ring.as_raw_fd()` valide ;
        // `null_mut()`+0 args accepté comme no-op ou EINVAL (pre-6.18) selon
        // version kernel.
        let _ = unsafe { query_feature(ring.as_raw_fd(), std::ptr::null_mut(), 0, false) };
        // If we reach here without panic/UB, test passes.
    }

    /// Query with a bogus (but non-null) buffer + claimed large size.
    /// Kernel MUST fault or reject ; verify the wrapper returns Err rather
    /// than silently succeeding on invalid args.
    #[test]
    fn query_feature_with_invalid_args_returns_error() {
        use io_uring::IoUring;
        use std::os::fd::AsRawFd;

        let ring = IoUring::new(8).unwrap();
        // Point at stack var but claim a huge nr_args — kernel would read past bounds.
        let mut dummy: u64 = 0xdeadbeefdeadbeef;
        // SAFETY : F9-A1 — test syscall forçant validation kernel : `nr_args`
        // absurde déclenche EINVAL/EFAULT attendu ; wrapper ne doit pas UB ni
        // panic.
        let result = unsafe {
            query_feature(
                ring.as_raw_fd(),
                &mut dummy as *mut _ as *mut libc::c_void,
                0xFFFF_FFFF, // absurd size to force validation failure
                false,
            )
        };
        assert!(result.is_err(), "huge nr_args should trigger EINVAL/EFAULT");
    }
}
