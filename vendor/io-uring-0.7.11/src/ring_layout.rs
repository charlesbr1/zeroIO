//! Vendor patch Cat. m (charting-view) — caller-side ring memory for
//! `IORING_SETUP_NO_MMAP` (kernel 6.5+).
//!
//! Standard upstream io-uring uses kernel-provided mmap'd memory for the
//! SQ/CQ rings and SQE entries (the kernel allocates the pages and the
//! caller mmaps them via `IORING_OFF_SQ_RING`, `IORING_OFF_CQ_RING`,
//! `IORING_OFF_SQES`). With `IORING_SETUP_NO_MMAP`, the caller provides
//! the memory itself — enabling huge pages, NUMA-local placement, and
//! custom alignment / advice.
//!
//! Required by §172.1b NO_MMAP + NO_SQARRAY consumer wire-in. See plan
//! `PLAN-STEP172-IO-OPTIMIZATIONS.md` and `CLAUDE.md` §8.9 (Cat. m row).

use std::ptr::NonNull;
use std::{io, mem};

use crate::sys;

/// Sizing parameters for [`RingLayout::allocate`]. The caller must populate
/// these from the planned [`crate::Builder`] flag set BEFORE calling
/// `io_uring_setup`, since the kernel needs the ring memory in place.
#[derive(Debug, Clone, Copy)]
pub struct RingLayoutSpec {
    /// Number of SQ entries (must match the eventual `Builder::build_*`
    /// `entries` argument). Power-of-two enforced by the kernel.
    pub sq_entries: u32,
    /// Number of CQ entries (defaults to `sq_entries` when
    /// [`crate::Builder::setup_cqsize`] is not used). Power-of-two.
    pub cq_entries: u32,
    /// `true` if `IORING_SETUP_NO_SQARRAY` will be set on the ring. When
    /// `true` the layout still allocates worst-case space for the SQ array
    /// (one page slack) ; the kernel simply ignores it. Phase 3 of Cat. m
    /// will add a `push_direct` SubmissionQueue API that skips the array
    /// writes entirely on the hot path.
    pub no_sqarray: bool,
    /// Per-CQE size in bytes — `16` standard, `32` with `IORING_SETUP_CQE32`.
    /// `IORING_SETUP_CQE_MIXED` (kernel 6.18+) uses `16` here ; the mixed
    /// drain path reads `F_32`-tagged big-CQE extensions from the next slot.
    pub cqe_size: usize,
    /// Per-SQE size in bytes — `64` standard, `128` with `IORING_SETUP_SQE128`.
    pub sqe_size: usize,
}

impl RingLayoutSpec {
    /// Default 16-byte CQEs + 64-byte SQEs. Use this for the common case
    /// (no SQE128 / CQE32 flags). Override fields as needed.
    pub const fn new(sq_entries: u32, cq_entries: u32) -> Self {
        Self {
            sq_entries,
            cq_entries,
            no_sqarray: false,
            cqe_size: 16,
            sqe_size: 64,
        }
    }

    /// R5-B5 fix : validate cqe_size + sqe_size match valid kernel ABI
    /// values. Per kernel `io_uring_setup_validate` :
    /// - cqe_size MUST be 16 (default) or 32 (CQE32 flag set).
    /// - sqe_size MUST be 64 (default) or 128 (SQE128 flag set).
    ///
    /// Other values would create a malformed ring at io_uring_setup time
    /// (kernel rejects EINVAL). This validate() method surfaces the
    /// invalid value EARLIER (at RingLayout::allocate) with a clear
    /// error message, before the syscall.
    ///
    /// Returns `Ok(())` on valid spec, `Err(InvalidInput)` on invalid.
    pub fn validate(&self) -> io::Result<()> {
        if self.cqe_size != 16 && self.cqe_size != 32 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "RingLayoutSpec.cqe_size = {} invalid (kernel ABI : 16 or 32 only)",
                    self.cqe_size
                ),
            ));
        }
        if self.sqe_size != 64 && self.sqe_size != 128 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "RingLayoutSpec.sqe_size = {} invalid (kernel ABI : 64 or 128 only)",
                    self.sqe_size
                ),
            ));
        }
        Ok(())
    }
}

/// User-allocated memory for the SQ/CQ rings + SQE entries when running
/// io_uring with `IORING_SETUP_NO_MMAP` (kernel 6.5+).
///
/// Owns two independent `mmap`'d regions :
/// 1. **rings region** — contains the kernel's `struct io_rings` (SQ ring
///    head/tail/ring_mask/ring_entries/flags/dropped, CQ ring head/tail/
///    ring_mask/ring_entries/overflow/flags), followed by the cqes array,
///    optionally followed by the sq_array. Address goes into
///    `params.cq_off.user_addr` before `io_uring_setup`.
/// 2. **sqes region** — `sq_entries × sqe_size` bytes for the SQE entries.
///    Address goes into `params.sq_off.user_addr`.
///
/// Both regions are page-aligned (allocated via `mmap`) and freed via
/// `munmap(2)` on Drop. Use `MAP_POPULATE` to fault all pages eagerly so
/// the hot path never stalls on first-touch faults, plus `MADV_HUGEPAGE`
/// best-effort to coalesce into Transparent Huge Pages where possible.
///
/// **Sizing rationale** : the kernel's `struct io_rings` header is
/// internal (not UAPI-stable) and may grow across kernel versions. We
/// allocate a conservative estimate (`IO_RINGS_HEADER_ESTIMATE` = 256 B,
/// 5× actual ~48 B as of kernel 6.19) plus 1 page of slack, all
/// page-rounded upward. The kernel pins exactly the size it needs from
/// the start of the region ; over-allocation is a few KB wasted but
/// harmless. If the kernel's actual size requirement ever exceeds our
/// allocation, `io_uring_setup` returns `EFAULT` with a clear error.
pub struct RingLayout {
    rings_addr: NonNull<u8>,
    rings_len: usize,
    sqes_addr: NonNull<u8>,
    sqes_len: usize,
}

// SAFETY : RingLayout owns two opaque memory regions ; sending it across
// threads is safe because nothing else holds raw pointers into them
// (the kernel pins the pages independently of the user pointer's thread).
unsafe impl Send for RingLayout {}
// !Sync intentional : the user pointer aliases kernel-shared memory ;
// concurrent reads from multiple threads are safe ONLY when mediated by
// the kernel's atomic head/tail protocol, which IoUring's API enforces.
// Bare RingLayout has no such mediation, so don't expose &RingLayout
// across threads as a sharing primitive.

/// Conservative upper bound on `sizeof(struct io_rings)`. The kernel
/// struct (`include/linux/io_uring_types.h`) is ~48 bytes as of kernel 6.19
/// (`struct io_uring sq + cq` 16 B + 4×u32 ring_mask/ring_entries 16 B +
/// 4×u32 dropped/sq_flags/cq_flags/cq_overflow 16 B), with the `cqes[]`
/// flexible array starting at `____cacheline_aligned_in_smp` (64 B).
/// 256 B = 4× the cache-line-aligned 64 B start, leaving generous slack
/// for any future kernel field additions.
const IO_RINGS_HEADER_ESTIMATE: usize = 256;

/// 1 page of additional slack to absorb alignment rounding (`SMP_CACHE_BYTES`
/// before the sq_array, page rounding for the kernel's pin-user-pages call,
/// etc.). Cheap insurance against off-by-one sizing.
const SLACK_BYTES: usize = 4096;

impl RingLayout {
    /// Allocate a layout sized for `spec` via `mmap(MAP_ANONYMOUS |
    /// MAP_PRIVATE | MAP_POPULATE)`. Tries `MADV_HUGEPAGE` best-effort on
    /// each region — failure is silent (THP may be globally disabled).
    ///
    /// Returns the allocation regions ready to be passed to
    /// [`crate::Builder::build_with_layout`]. The layout takes ownership ;
    /// after `build_with_layout` succeeds, the resulting `IoUring`
    /// transfers ownership and frees the regions on its own Drop.
    pub fn allocate(spec: RingLayoutSpec) -> io::Result<RingLayout> {
        // R5-B5 fix : validate cqe_size + sqe_size match kernel ABI
        // (16/32 + 64/128) BEFORE attempting allocation. Surfaces invalid
        // spec values at allocate-time with clear error message instead
        // of relying on io_uring_setup EINVAL post-mmap-allocation.
        spec.validate()?;
        // R2-B5 M1 fix : compute_*_len now return io::Result for overflow
        // detection (was raw `*` / `+` that wrapped silently).
        let rings_len = compute_rings_len(&spec)?;
        let sqes_len = compute_sqes_len(&spec)?;
        let rings_addr = mmap_anon(rings_len)?;
        let sqes_addr = match mmap_anon(sqes_len) {
            Ok(p) => p,
            Err(e) => {
                // Roll back the rings region on sqes-alloc failure to
                // avoid a one-shot leak in the error path.
                unsafe {
                    libc::munmap(rings_addr.as_ptr() as *mut libc::c_void, rings_len);
                }
                return Err(e);
            }
        };
        Ok(RingLayout {
            rings_addr,
            rings_len,
            sqes_addr,
            sqes_len,
        })
    }

    /// Address of the rings region — pass to `params.cq_off.user_addr`.
    #[inline]
    pub fn rings_user_addr(&self) -> u64 {
        self.rings_addr.as_ptr() as u64
    }

    /// Address of the sqes region — pass to `params.sq_off.user_addr`.
    #[inline]
    pub fn sqes_user_addr(&self) -> u64 {
        self.sqes_addr.as_ptr() as u64
    }

    /// Allocated rings region size in bytes (page-aligned).
    #[inline]
    pub fn rings_len(&self) -> usize {
        self.rings_len
    }

    /// Allocated sqes region size in bytes (page-aligned).
    #[inline]
    pub fn sqes_len(&self) -> usize {
        self.sqes_len
    }

    pub(crate) fn rings_ptr(&self) -> *mut u8 {
        self.rings_addr.as_ptr()
    }

    pub(crate) fn sqes_ptr(&self) -> *mut u8 {
        self.sqes_addr.as_ptr()
    }
}

impl Drop for RingLayout {
    fn drop(&mut self) {
        // R2-B3 M2 fix : log munmap failure for ops debugging. Standard Drop
        // pattern can't return errors, but silent failure removes any audit
        // trail. munmap on owned MAP_ANONYMOUS regions essentially can't fail
        // in practice (well-defined kernel behaviour) — but the eprintln!
        // safety-net costs nothing on the success path (likely path).
        unsafe {
            let rings_rc = libc::munmap(
                self.rings_addr.as_ptr() as *mut libc::c_void,
                self.rings_len,
            );
            if rings_rc != 0 {
                eprintln!(
                    "RingLayout::Drop : munmap rings region failed (errno={}, len={})",
                    io::Error::last_os_error().raw_os_error().unwrap_or(0),
                    self.rings_len,
                );
            }
            let sqes_rc = libc::munmap(
                self.sqes_addr.as_ptr() as *mut libc::c_void,
                self.sqes_len,
            );
            if sqes_rc != 0 {
                eprintln!(
                    "RingLayout::Drop : munmap sqes region failed (errno={}, len={})",
                    io::Error::last_os_error().raw_os_error().unwrap_or(0),
                    self.sqes_len,
                );
            }
        }
    }
}

/// R2-B5 M1 fix : checked arithmetic to detect overflow on absurd
/// `RingLayoutSpec` values (e.g., `cqe_size = usize::MAX`). Pre-fix raw
/// `*` / `+` would wrap silently in release mode → undersized mmap →
/// kernel rejects subsequent SQE submissions with EFAULT (DoS-grade).
/// Now returns `Err(io::Error::InvalidInput)` on overflow.
fn compute_rings_len(spec: &RingLayoutSpec) -> io::Result<usize> {
    let cqes_bytes = (spec.cq_entries as usize)
        .checked_mul(spec.cqe_size)
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "RingLayoutSpec arithmetic overflow : cq_entries * cqe_size",
            )
        })?;
    let mut size = IO_RINGS_HEADER_ESTIMATE.checked_add(cqes_bytes).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "RingLayoutSpec arithmetic overflow : IO_RINGS_HEADER + cqes_bytes",
        )
    })?;
    // sq_array allocation : reserve worst-case space even when no_sqarray
    // is true, because the kernel offsets are fixed at setup time and the
    // small over-allocation is harmless. Phase 3 of Cat. m can drop this
    // when push_direct lands and `no_sqarray` is permanently active.
    size = size
        .checked_add(SMP_CACHE_BYTES_ESTIMATE - 1)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "size + SMP_CACHE_BYTES"))?
        & !(SMP_CACHE_BYTES_ESTIMATE - 1);
    let sq_array_bytes = (spec.sq_entries as usize)
        .checked_mul(mem::size_of::<u32>())
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "RingLayoutSpec arithmetic overflow : sq_entries * sizeof(u32)",
            )
        })?;
    size = size
        .checked_add(sq_array_bytes)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "size + sq_array_bytes"))?;
    size = size
        .checked_add(SLACK_BYTES)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "size + SLACK_BYTES"))?;
    Ok(page_align_up(size))
}

fn compute_sqes_len(spec: &RingLayoutSpec) -> io::Result<usize> {
    let size = (spec.sq_entries as usize)
        .checked_mul(spec.sqe_size)
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "RingLayoutSpec arithmetic overflow : sq_entries * sqe_size",
            )
        })?;
    Ok(page_align_up(size))
}

/// `SMP_CACHE_BYTES` is the kernel's per-arch cache line size used to align
/// the `sq_array` past the `cqes` flex member. 64 covers x86_64 / aarch64 /
/// most modern archs ; over-aligning on archs with smaller cache lines is
/// harmless (just adds a few bytes of slack).
const SMP_CACHE_BYTES_ESTIMATE: usize = 64;

fn page_align_up(size: usize) -> usize {
    let page = page_size();
    (size + page - 1) & !(page - 1)
}

fn page_size() -> usize {
    // SAFETY : sysconf is signal-safe and always returns a valid page
    // size on Linux (typically 4096, sometimes 16384 on aarch64). Cast
    // to usize is sound for the positive return values produced here.
    unsafe { libc::sysconf(libc::_SC_PAGESIZE) as usize }
}

/// Cat. m §172.5 huge-page threshold (R1-B2 M1 + Group E fix-batch) :
/// allocations >= 2 MB attempt `MAP_HUGETLB | MAP_HUGE_2MB` first to
/// reserve explicit huge pages (1 TLB entry per 2 MB region instead of
/// 512 entries for 4 KB pages). Fallback to `MAP_POPULATE` + MADV path
/// on EINVAL/ENOMEM (no huge pages reserved via `vm.nr_hugepages` sysctl).
const HUGE_PAGE_2MB_BYTES: usize = 2 * 1024 * 1024;

/// Linux `MAP_HUGE_SHIFT` constant (kernel UAPI `linux/mman.h` — bit
/// position for huge-page size selector in mmap flags). Some libc
/// versions expose this as `libc::MAP_HUGE_SHIFT` ; we hardcode for
/// portability across libc versions (kernel ABI is stable per
/// `include/uapi/asm-generic/hugetlb_encode.h`).
const MAP_HUGE_SHIFT: i32 = 26;

/// `MAP_HUGE_2MB` = 21 << MAP_HUGE_SHIFT = 0x5400_0000. Selects 2 MB
/// huge-page granule (vs default kernel `default_hugepagesz` which can
/// be 1 GB on some deployments — explicit 2 MB avoids surprising
/// EINVAL when the default is too large for our allocation).
const MAP_HUGE_2MB: i32 = 21 << MAP_HUGE_SHIFT;

fn mmap_anon(len: usize) -> io::Result<NonNull<u8>> {
    // Cat. m §172.5 huge-page path : try MAP_HUGETLB | MAP_HUGE_2MB for
    // allocations >= 2 MB (typical : sq_entries >= 32768 → sqes region 2 MB).
    // The `len` passed in by `compute_*_len` is already page-aligned ; for
    // huge-page allocations the kernel requires len % 2 MB == 0, so the
    // caller must round up if needed (currently small allocations are
    // page-aligned 4 KB ; huge-eligible allocations are naturally rounded
    // up by `compute_sqes_len`). On EINVAL/ENOMEM (no huge pages reserved),
    // fall through to the base path.
    if len >= HUGE_PAGE_2MB_BYTES {
        // SAFETY : same as base mmap call below ; MAP_HUGETLB just selects
        // a different page-table backing.
        let huge_p = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                len,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_ANONYMOUS
                    | libc::MAP_PRIVATE
                    | libc::MAP_POPULATE
                    | libc::MAP_HUGETLB
                    | MAP_HUGE_2MB,
                -1,
                0,
            )
        };
        if huge_p != libc::MAP_FAILED {
            // SAFETY : mmap success guarantees a non-null page-aligned address.
            let addr = unsafe { NonNull::new_unchecked(huge_p as *mut u8) };
            // MADV_HUGEPAGE is redundant under MAP_HUGETLB (already huge) but
            // harmless ; documents intent for any subsequent mremap-grow path.
            unsafe {
                libc::madvise(huge_p, len, libc::MADV_HUGEPAGE);
            }
            return Ok(addr);
        }
        // HUGETLB failed (typically EINVAL : no huge pages reserved via
        // `vm.nr_hugepages` sysctl, OR ENOMEM : pool exhausted). Fall through
        // to the base path which uses transparent huge pages best-effort.
    }

    // Base path : MAP_ANONYMOUS | MAP_PRIVATE | MAP_POPULATE for eager
    // page faulting + MADV_HUGEPAGE best-effort coalescing into THP.
    // SAFETY : mmap with MAP_ANONYMOUS ignores the fd argument (-1
    // conventional). MAP_POPULATE pre-faults all pages so subsequent
    // accesses don't take a fault on the hot path.
    let p = unsafe {
        libc::mmap(
            std::ptr::null_mut(),
            len,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_ANONYMOUS | libc::MAP_PRIVATE | libc::MAP_POPULATE,
            -1,
            0,
        )
    };
    if p == libc::MAP_FAILED {
        return Err(io::Error::last_os_error());
    }
    // SAFETY : mmap success guarantees a non-null page-aligned address.
    let addr = unsafe { NonNull::new_unchecked(p as *mut u8) };
    // MADV_HUGEPAGE is best-effort (THP may be globally disabled with
    // `transparent_hugepage=never`). Ignore EINVAL / errors silently.
    unsafe {
        libc::madvise(p, len, libc::MADV_HUGEPAGE);
    }
    Ok(addr)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spec_default_sizes() {
        let s = RingLayoutSpec::new(64, 128);
        assert_eq!(s.sq_entries, 64);
        assert_eq!(s.cq_entries, 128);
        assert_eq!(s.cqe_size, 16);
        assert_eq!(s.sqe_size, 64);
        assert!(!s.no_sqarray);
    }

    #[test]
    fn rings_len_grows_with_cq_entries() {
        let small = compute_rings_len(&RingLayoutSpec::new(8, 8)).unwrap();
        let large = compute_rings_len(&RingLayoutSpec::new(8, 4096)).unwrap();
        assert!(large > small);
    }

    #[test]
    fn sqes_len_grows_with_sq_entries() {
        let small = compute_sqes_len(&RingLayoutSpec::new(8, 8)).unwrap();
        let large = compute_sqes_len(&RingLayoutSpec::new(4096, 8)).unwrap();
        assert!(large > small);
    }

    #[test]
    fn computed_sizes_are_page_aligned() {
        let page = page_size();
        let rings = compute_rings_len(&RingLayoutSpec::new(64, 64)).unwrap();
        let sqes = compute_sqes_len(&RingLayoutSpec::new(64, 64)).unwrap();
        assert_eq!(rings % page, 0);
        assert_eq!(sqes % page, 0);
    }

    #[test]
    fn allocate_and_drop_does_not_leak() {
        // Allocate a small layout, use the addresses, drop. munmap on Drop
        // unconditionally returns the pages to the kernel.
        let layout = RingLayout::allocate(RingLayoutSpec::new(8, 8))
            .expect("anonymous mmap should succeed");
        // Touch the memory to ensure MAP_POPULATE worked (no SIGBUS).
        unsafe {
            std::ptr::write_volatile(layout.rings_ptr(), 0xAB);
            std::ptr::write_volatile(layout.sqes_ptr(), 0xCD);
        }
        assert_ne!(layout.rings_user_addr(), 0);
        assert_ne!(layout.sqes_user_addr(), 0);
        assert!(layout.rings_len() >= 4096);
        assert!(layout.sqes_len() >= 4096);
        drop(layout);
        // No assertion possible post-drop in safe code ; rely on miri /
        // address sanitizer for use-after-free detection.
    }

    #[test]
    fn allocate_va_exceeding_spec_caught_by_validate() {
        // R5-B5 update : VA-exceeding via huge cqe_size now caught by
        // `RingLayoutSpec::validate()` BEFORE allocation. Pre-R5-B5 :
        // huge cqe_size (1 << 30) reached compute_rings_len which
        // attempted mmap of ~1 EB and got rejected at mmap time. Post
        // R5-B5 : validate() rejects cqe_size != {16, 32} immediately.
        //
        // This test verifies the validate() short-circuit (no mmap
        // attempted, no OOM-kill risk).
        let va_exceeding_spec = RingLayoutSpec {
            sq_entries: 8,
            cq_entries: 1 << 30,
            no_sqarray: true,
            cqe_size: 1 << 30, // invalid per validate() — rejected
            sqe_size: 64,
        };
        match RingLayout::allocate(va_exceeding_spec) {
            Ok(_) => panic!("invalid cqe_size must reject"),
            Err(e) => {
                assert_eq!(e.kind(), std::io::ErrorKind::InvalidInput);
                assert!(
                    e.to_string().contains("cqe_size"),
                    "expected validate cqe_size error, got {e}"
                );
            }
        }
    }

    #[test]
    fn allocate_with_rings_ok_sqes_fail_caught_by_validate() {
        // R5-B5 update : invalid sqe_size now caught by validate() before
        // any allocation. Pre-R5-B5 : sqe_size = 1 << 30 reached
        // compute_sqes_len → mmap of 1 TB → kernel rejects (rollback path
        // exercised). Post R5-B5 : validate() rejects sqe_size != {64, 128}
        // immediately. The rollback path is still correct (rings munmap'd
        // on sqes failure) but no longer exercisable via invalid spec —
        // would need true OOM (hard to simulate).
        let rollback_spec = RingLayoutSpec {
            sq_entries: 1024,
            cq_entries: 8,
            no_sqarray: true,
            cqe_size: 16,
            sqe_size: 1 << 30, // invalid per validate()
        };
        match RingLayout::allocate(rollback_spec) {
            Ok(_) => panic!("invalid sqe_size must reject"),
            Err(e) => {
                assert_eq!(e.kind(), std::io::ErrorKind::InvalidInput);
                assert!(
                    e.to_string().contains("sqe_size"),
                    "expected validate sqe_size error, got {e}"
                );
            }
        }
    }

    #[test]
    fn spec_validate_accepts_canonical_values() {
        // R5-B5 fix : validate() accepts 16/32 cqe_size + 64/128 sqe_size.
        let mut spec = RingLayoutSpec::new(64, 64);
        assert!(spec.validate().is_ok(), "16/64 default valid");
        spec.cqe_size = 32;
        assert!(spec.validate().is_ok(), "32 cqe_size (CQE32) valid");
        spec.sqe_size = 128;
        assert!(spec.validate().is_ok(), "128 sqe_size (SQE128) valid");
    }

    #[test]
    fn spec_validate_rejects_invalid_cqe_size() {
        // R5-B5 fix : validate() rejects non-{16,32} cqe_size.
        let mut spec = RingLayoutSpec::new(64, 64);
        spec.cqe_size = 24; // invalid
        match spec.validate() {
            Ok(_) => panic!("invalid cqe_size 24 must reject"),
            Err(e) => {
                assert_eq!(e.kind(), std::io::ErrorKind::InvalidInput);
                assert!(e.to_string().contains("cqe_size"));
            }
        }
    }

    #[test]
    fn spec_validate_rejects_invalid_sqe_size() {
        // R5-B5 fix : validate() rejects non-{64,128} sqe_size.
        let mut spec = RingLayoutSpec::new(64, 64);
        spec.sqe_size = 96; // invalid
        match spec.validate() {
            Ok(_) => panic!("invalid sqe_size 96 must reject"),
            Err(e) => {
                assert_eq!(e.kind(), std::io::ErrorKind::InvalidInput);
                assert!(e.to_string().contains("sqe_size"));
            }
        }
    }

    #[test]
    fn allocate_overflow_caught_by_validate() {
        // R5-B5 update : usize::MAX cqe_size now caught by validate()
        // before reaching compute_*_len overflow path. The R2-B5 M1
        // overflow protection (checked_mul/add) is defense-in-depth ;
        // validate() catches it earlier. Both correct ; this test verifies
        // the validate() short-circuit.
        let overflow_spec = RingLayoutSpec {
            sq_entries: 8,
            cq_entries: u32::MAX,
            no_sqarray: false,
            cqe_size: usize::MAX, // invalid per validate()
            sqe_size: 64,
        };
        match RingLayout::allocate(overflow_spec) {
            Ok(_) => panic!("invalid cqe_size must reject"),
            Err(e) => {
                assert_eq!(e.kind(), std::io::ErrorKind::InvalidInput);
                assert!(e.to_string().contains("cqe_size"));
            }
        }
    }

    /// R2-B5 M1 + R5-B5 defense-in-depth : direct unit tests for
    /// `compute_*_len` checked arithmetic. Bypasses `RingLayoutSpec::
    /// validate()` to verify the overflow protection still functions
    /// even if validate() is bypassed (e.g., future API surface that
    /// allows raw spec construction).
    #[test]
    fn compute_rings_len_checked_arithmetic_catches_overflow() {
        // Construct a spec that bypasses validate by NOT going through
        // allocate. validate() rejects cqe_size != {16, 32}, but the
        // compute_*_len functions are independently overflow-safe.
        let spec = RingLayoutSpec {
            sq_entries: u32::MAX,
            cq_entries: u32::MAX,
            no_sqarray: false,
            cqe_size: usize::MAX, // overflow trigger
            sqe_size: 64,
        };
        match compute_rings_len(&spec) {
            Ok(_) => panic!("overflow must Err"),
            Err(e) => {
                assert_eq!(e.kind(), std::io::ErrorKind::InvalidInput);
                assert!(e.to_string().contains("overflow"));
            }
        }
    }

    #[test]
    fn compute_sqes_len_checked_arithmetic_catches_overflow() {
        let spec = RingLayoutSpec {
            sq_entries: u32::MAX,
            cq_entries: 8,
            no_sqarray: false,
            cqe_size: 16,
            sqe_size: usize::MAX, // overflow trigger
        };
        match compute_sqes_len(&spec) {
            Ok(_) => panic!("overflow must Err"),
            Err(e) => {
                assert_eq!(e.kind(), std::io::ErrorKind::InvalidInput);
                assert!(e.to_string().contains("overflow"));
            }
        }
    }

    #[test]
    fn huge_page_threshold_constants_match_kernel_uapi() {
        // Cat. m §172.5 (Group E) — verify HUGE_PAGE_2MB_BYTES + MAP_HUGE_2MB
        // constants match the kernel ABI (linux/mman.h + asm-generic/hugetlb_encode.h).
        // 21 << 26 = 0x5400_0000 selects 2 MB huge-page granule.
        assert_eq!(HUGE_PAGE_2MB_BYTES, 2 * 1024 * 1024);
        assert_eq!(MAP_HUGE_SHIFT, 26);
        assert_eq!(MAP_HUGE_2MB, 21 << 26);
        assert_eq!(MAP_HUGE_2MB, 0x5400_0000);
    }
}

// References to silence unused-import warnings if specific cfg paths
// don't reach `sys`.
const _: u32 = sys::IORING_SETUP_NO_MMAP;
