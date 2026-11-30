//! §172.8.14 — Cross-arch prefetch helpers + `prefetch_distance_for_batch`
//! derivation.
//!
//! The CQE drain iterates over N entries; at 100K+ CQEs/sec each load can
//! stall on an L2 miss (~60-90 cycles). Prefetching `CQE[i+k]` while
//! processing `CQE[i]` hides that latency — the canonical DPDK / networking
//! pattern.
//!
//! The helper lives in `base::prefetch` because it is shared with:
//! - §172.8.14 hot-path scalar drain (this module — canonical home)
//! - §172.10.10.3 ASBB spin-time prefetch — the spin loop calls
//!   `prefetch_t0(sq_flags)` during the busy wait so the post-spin
//!   `IORING_SQ_TASKRUN` check hits L1 (forward-flag
//!   `F-§172.11.7-prefetch-spin-time` ; pickup with the shard wire-in
//!   `F-§172.10.10.3-shard-tick-wire`).
//! - §172.11.12 HABSS distance derivation (future)
//!
//! ## Architecture coverage
//!
//! - `x86_64`: `_mm_prefetch(ptr, _MM_HINT_T0)` (PREFETCHT0 instruction)
//! - `aarch64`: `prfm pldl1keep, [Xn]` (ARMv8 §C6.2.237). PRFM does not
//!   modify NZCV; `preserves_flags` lets LLVM avoid the spurious
//!   flag-save around the asm.
//! - other archs: silent no-op (the API stays callable).

/// L1 hint prefetch — load-only, all-levels (T0 = `_MM_HINT_T0`).
///
/// # Safety
///
/// `ptr` must be addressable but is NOT required to be valid for a Rust
/// dereference. PREFETCH/PRFM never fault — a missing page produces no
/// error, just a kernel-side no-op. The caller must still ensure the
/// pointer is non-trapping (NULL is OK; mapped non-RX pages are OK; SEGV
/// on a typed page would fault on a real load but not via prefetch). In
/// practice: pass a pointer derived from a `&T` or a `*const T` issued
/// from a valid slice.
#[cfg(target_arch = "x86_64")]
#[inline(always)]
pub unsafe fn prefetch_t0<T>(ptr: *const T) {
    // SAFETY: F9-H — `_mm_prefetch` is a pure hint; the PREFETCHT0
    // instruction has no observable memory access (no fault path).
    core::arch::x86_64::_mm_prefetch(ptr as *const i8, core::arch::x86_64::_MM_HINT_T0);
}

/// L1 hint prefetch — ARMv8 PRFM PLDL1KEEP.
///
/// # Safety
///
/// See the shared `prefetch_t0` (x86_64) doc — the caller guarantees a
/// non-trapping pointer. PRFM = Prefetch Memory. PLDL1KEEP = "load, L1,
/// keep" (data loaded into L1, hint "expect reuse"). Does not modify NZCV
/// (ARMv8 §C6.2.237) — `preserves_flags` lets LLVM skip the spurious
/// flag-save.
#[cfg(target_arch = "aarch64")]
#[inline(always)]
pub unsafe fn prefetch_t0<T>(ptr: *const T) {
    // SAFETY: F9-H — PRFM never faults and has no side effect besides
    // priming the cache. `nostack` / `readonly` / `preserves_flags` declare
    // these properties to LLVM for DCE and register allocation. We do NOT
    // claim `pure` here: the spec models a cache-state mutation that LLVM
    // can dead-code-eliminate, but `pure` requires at least one output and
    // the asm has none — `nostack/readonly/preserves_flags` is the
    // correct discipline for a hint-only intrinsic.
    core::arch::asm!(
        "prfm pldl1keep, [{x}]",
        x = in(reg) ptr,
        options(nostack, readonly, preserves_flags),
    );
}

/// Architectures other than `x86_64`/`aarch64`: prefetch is a silent no-op.
/// The API remains callable identically on the caller side — no `#[cfg]`
/// dispatching is required.
///
/// # Safety
///
/// See the shared `prefetch_t0` (x86_64) doc. On uncovered archs the
/// implementation is a no-op (no FFI, no syscall, no hint); no invariant
/// applies in practice.
#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
#[inline(always)]
pub unsafe fn prefetch_t0<T>(_ptr: *const T) {}

/// Derives the optimal prefetch distance from a batch size.
///
/// HABSS v2.1 branchless formula: `(batch / 4).min(4)`. Emits ~1-2 x86
/// instructions post-LTO, zero branch.
///
/// | batch | distance | rationale |
/// |---|---|---|
/// | ≤ 3 | 0 | prefetch overhead exceeds gain (not amortized) |
/// | 4-7 | 1 | prefetch i+1 |
/// | 8-11 | 2 | prefetch i+2 |
/// | 12-15 | 3 | prefetch i+3 |
/// | ≥ 16 | 4 | prefetch i+4, clamped to the L1D max useful distance |
#[inline]
pub const fn prefetch_distance_for_batch(batch: usize) -> usize {
    let dist = batch / 4;
    if dist > 4 {
        4
    } else {
        dist
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prefetch_distance_branchless() {
        assert_eq!(prefetch_distance_for_batch(0), 0);
        assert_eq!(prefetch_distance_for_batch(1), 0);
        assert_eq!(prefetch_distance_for_batch(2), 0);
        assert_eq!(prefetch_distance_for_batch(3), 0);
        assert_eq!(prefetch_distance_for_batch(4), 1);
        assert_eq!(prefetch_distance_for_batch(7), 1);
        assert_eq!(prefetch_distance_for_batch(8), 2);
        assert_eq!(prefetch_distance_for_batch(11), 2);
        assert_eq!(prefetch_distance_for_batch(12), 3);
        assert_eq!(prefetch_distance_for_batch(15), 3);
        assert_eq!(prefetch_distance_for_batch(16), 4);
        assert_eq!(prefetch_distance_for_batch(64), 4);
        assert_eq!(prefetch_distance_for_batch(1024), 4);
    }

    #[test]
    fn prefetch_t0_no_panic_on_dummy_ptr() {
        // Un prefetch sur slice valide ne panique jamais (hint pur, no fault).
        let buf = [0u32; 16];
        unsafe {
            prefetch_t0(buf.as_ptr());
            prefetch_t0(buf.as_ptr().add(8));
        }
    }

    #[test]
    fn prefetch_distance_const_eval() {
        // Vérifie que la fonction est const-evaluable (utilisable dans
        // const contexts pour pré-calcul à compile-time).
        const D0: usize = prefetch_distance_for_batch(0);
        const D8: usize = prefetch_distance_for_batch(8);
        const D32: usize = prefetch_distance_for_batch(32);
        assert_eq!(D0, 0);
        assert_eq!(D8, 2);
        assert_eq!(D32, 4);
    }
}
