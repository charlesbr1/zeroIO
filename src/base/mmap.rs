//! `Mmap<T>` — RAII wrapper unifying in-tree mmap helpers.
//!
//! ## Purpose
//!
//! Single canonical RAII type for `mmap(2)` regions consumed in-tree.
//! Replaces the inline `MmappedUserpage` helper that was duplicated in
//! `charting-transport/src/observability/pmu.rs` (cured by saga
//! `F-mmap-raii-helper-generalize` SHIPPED 2026-05-17). Future PMU
//! observability sagas that need additional mmap'd kernel pages reuse
//! this type directly.
//!
//! ## Sister patterns (separate due to crate boundary)
//!
//! Two vendor io-uring helpers follow the same pattern but live in the
//! vendored `io-uring` crate and cannot import from `charting-transport`
//! (vendor → charting-transport would be a circular dependency in the
//! workspace) :
//! - `vendor/io-uring-0.7.11/src/ring_layout.rs::RingLayout` (cat. m
//!   patch) — anonymous multi-page mmap with MAP_POPULATE + MAP_HUGETLB
//!   path for io_uring NO_MMAP rings.
//! - `vendor/io-uring-0.7.11/src/util.rs::Mmap` (upstream) — fd-backed
//!   single-region mmap for kernel-mmap io_uring rings.
//!
//! All three share : raw pointer + length capture + munmap-on-Drop. The
//! two RAII-helper-type members (this `Mmap<T>` + vendor cat. m
//! `RingLayout`) include an eprintln ops audit on munmap failure
//! (sister-shape with vendor cat. m's R2-B3 M2 fix) ; vendor
//! `util::Mmap` is upstream and silently swallows munmap errors per
//! upstream convention (project guidelines §8.9 catalogues the vendor patches but
//! does NOT extend the audit discipline to upstream-unchanged code).
//! The unification is in-tree only ; vendor patches stay separate but
//! the audit-eprintln discipline is mirrored where vendor patches own
//! the Drop impl.
//!
//! **Scope note** : "RAII-helper-type members" refers to dedicated mmap
//! wrapper types (not inline `libc::munmap` callsites in unrelated
//! structs ; 5 such groups exist in-tree per
//! `grep -rn libc::munmap charting-transport/src/` :
//! `base/pool_region.rs::Drop`, `io/linux_uring/huge_pages.rs::Drop`,
//! `io/linux_uring/pbuf_ring.rs::Drop`, `io/linux_uring/zcrx.rs`
//! err-cleanup paths, and `shard/spawn.rs::HugeStack::Drop` +
//! spawn-internal cleanups — those follow each struct's own discipline
//! and are out-of-scope for `F-mmap-raii-helper-generalize`).
//!
//! ## Safety contract (highlight)
//!
//! `Mmap<T>` is `!Send + !Sync` by default (the `NonNull<T>` field
//! provides this auto-trait inheritance per Rust's standard niche rules
//! for `NonNull<T>` — sister-shape with `base/slot.rs::Slot<S>` which
//! relies on the same `NonNull<u8>: !Sync` mechanism). Callers add
//! `unsafe impl Send + Sync` per-instance with their own safety
//! rationale — sister-shape with `PmuShard`'s claims rooted in kernel
//! `WRITE_ONCE` + seqlock-protected concurrent reads.
//!
//! For kernel-shared mmap'd regions (the typical use case), access fields
//! via raw pointer + `core::ptr::read_volatile` ; an `&` shared reference
//! would violate Rust's aliasing rules under concurrent kernel writes.

use core::marker::PhantomData;
use core::ptr::NonNull;
use std::io;
use std::os::fd::{AsRawFd, OwnedFd};

/// RAII wrapper around a memory region created by `mmap(2)`. Freed via
/// `munmap(2)` on Drop ; munmap failures are eprintln-logged for ops
/// audit trail (sister-shape with vendor cat. m `RingLayout::Drop`).
///
/// **Generic over T** : the captured type tag enables typed pointer
/// accessors (`as_ptr() -> *const T`). For untyped regions, use
/// `Mmap<u8>`.
///
/// **Send/Sync** : not impl'd. Callers add per-instance with their own
/// SAFETY rationale (see module rustdoc).
pub struct Mmap<T> {
    ptr: NonNull<T>,
    len_bytes: usize,
    _marker: PhantomData<T>,
}

impl<T> Mmap<T> {
    /// Map `len_bytes` bytes from `fd` starting at `offset`. Caller
    /// supplies `prot` + `flags` directly (use `libc::PROT_*` /
    /// `libc::MAP_*` constants).
    ///
    /// Returns `Err` on `MAP_FAILED` (preserves errno) ; defends against
    /// null-return kernel bug via `NonNull::new` + `EFAULT` errno (sister-
    /// shape with the pre-saga `MmappedUserpage::new` null defense).
    ///
    /// # Safety
    ///
    /// Caller is responsible for the type-safety of T :
    /// 1. The fd's underlying kernel object must have a memory layout
    ///    compatible with T at `offset` (e.g. `perf_event` fd at
    ///    offset 0 produces a `perf_event_mmap_page`).
    /// 2. `len_bytes` should typically equal `size_of::<T>()` for
    ///    single-instance T, OR a multiple thereof if treating as an
    ///    array.
    /// 3. Kernel write concurrency (e.g. `WRITE_ONCE` in
    ///    `perf_event_update_userpage`) requires `read_volatile` access ;
    ///    an `&` shared reference would violate Rust's aliasing rules.
    pub unsafe fn from_fd(
        fd: &OwnedFd,
        offset: libc::off_t,
        len_bytes: usize,
        prot: libc::c_int,
        flags: libc::c_int,
    ) -> io::Result<Self> {
        // SAFETY: F9-A1 — mmap(2) UAPI stable. Caller-supplied prot/flags
        // pass through ; len_bytes/fd/offset validated by kernel.
        let raw = unsafe {
            libc::mmap(
                core::ptr::null_mut(),
                len_bytes,
                prot,
                flags,
                fd.as_raw_fd(),
                offset,
            )
        };
        if raw == libc::MAP_FAILED {
            return Err(io::Error::last_os_error());
        }
        // Defense against kernel-bug null return : MAP_FAILED is
        // canonically (-1 as *mut c_void) (never 0), but if some future
        // kernel ever returns 0 we map it to EFAULT so the caller's
        // error-classification doesn't see a partial-success.
        let ptr = NonNull::new(raw.cast::<T>())
            .ok_or_else(|| io::Error::from_raw_os_error(libc::EFAULT))?;
        Ok(Self {
            ptr,
            len_bytes,
            _marker: PhantomData,
        })
    }

    /// Raw pointer accessor — caller does `read_volatile` / atomic loads
    /// for kernel-shared regions. Returning `*const T` (not `&T`) because
    /// kernel may mutate concurrently (aliasing violation otherwise).
    #[inline]
    pub fn as_ptr(&self) -> *const T {
        self.ptr.as_ptr()
    }

    /// Mutable raw pointer accessor — same caveats as [`Self::as_ptr`].
    /// Returns `*mut T` for `mmap` regions opened with `PROT_WRITE`.
    ///
    /// **`&self` is deliberate** (not `&mut self`) : the underlying
    /// mapped region may legitimately be mutated through multiple
    /// `&Mmap<T>` references when accessed via raw pointer + atomic /
    /// volatile semantics (sister-shape with `NonNull::as_ptr` which
    /// also takes `&self` despite returning `*mut T`). The aliasing
    /// contract lives on the consumer side via `read_volatile` /
    /// `write_volatile` discipline, not on the wrapper.
    #[inline]
    pub fn as_mut_ptr(&self) -> *mut T {
        self.ptr.as_ptr()
    }

    /// Region length in bytes (NOT in count of T).
    #[inline]
    pub fn len_bytes(&self) -> usize {
        self.len_bytes
    }

    /// Apply `madvise(2)` advice to the entire region. Most usage is
    /// best-effort (e.g. `MADV_HUGEPAGE` may fail silently if THP is
    /// globally disabled) ; callers typically ignore the result. Returns
    /// `Err` on non-zero return for callers that want strict checks.
    pub fn madvise(&self, advice: libc::c_int) -> io::Result<()> {
        // SAFETY: F9-A1 — madvise(2) UAPI stable. ptr + len_bytes valid
        // for the lifetime of self.
        let ret = unsafe { libc::madvise(self.ptr.as_ptr().cast(), self.len_bytes, advice) };
        if ret != 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(())
        }
    }
}

impl<T> Drop for Mmap<T> {
    fn drop(&mut self) {
        // SAFETY: F9-A1 — ptr from mmap, len_bytes captured at
        // construction. munmap(2) UAPI stable.
        let ret = unsafe { libc::munmap(self.ptr.as_ptr().cast(), self.len_bytes) };
        if ret != 0 {
            // Sister-shape with vendor cat. m `RingLayout::Drop` audit
            // pattern (PLAN-STEP172 §8.9 R2-B3 M2 lesson). eprintln
            // rather than tracing to avoid Drop-path dependency on
            // tracing/log infrastructure.
            eprintln!(
                "Mmap<{}>::drop: munmap failed: {} (len_bytes={})",
                core::any::type_name::<T>(),
                io::Error::last_os_error(),
                self.len_bytes,
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::ptr::read_volatile;
    use std::os::fd::FromRawFd;

    /// Create a memfd of the requested length. Kernel-privilege-free
    /// fixture for tests (no `perf_event_open` needed). Returns an
    /// OwnedFd ready for mmap.
    fn make_memfd(name: &[u8], len: usize) -> OwnedFd {
        // SAFETY: F9-A1 — memfd_create(2) UAPI stable since Linux 3.17.
        // Name must be null-terminated C string.
        let raw = unsafe { libc::memfd_create(name.as_ptr() as *const libc::c_char, 0) };
        assert!(
            raw >= 0,
            "memfd_create failed: {}",
            io::Error::last_os_error()
        );
        let fd = unsafe { OwnedFd::from_raw_fd(raw) };
        // SAFETY: F9-A1 — ftruncate(2) sets memfd size. fd valid, len_bytes valid.
        let rc = unsafe { libc::ftruncate(fd.as_raw_fd(), len as libc::off_t) };
        assert_eq!(rc, 0, "ftruncate failed: {}", io::Error::last_os_error());
        fd
    }

    fn page_size() -> usize {
        // SAFETY: F9-A1 — sysconf UAPI stable.
        let ps = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
        assert!(ps > 0);
        ps as usize
    }

    /// Test 1 — happy path : fd-backed memfd mmap, verify ptr non-null +
    /// len_bytes captured + round-trip read/write via raw pointer + Drop
    /// munmap returns 0 (no eprintln on success path).
    #[test]
    fn from_fd_success_returns_typed_ptr_and_captures_len() {
        let ps = page_size();
        let fd = make_memfd(b"mmap_success\0", ps);
        let mmap = unsafe {
            Mmap::<u8>::from_fd(
                &fd,
                0,
                ps,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_SHARED,
            )
        }
        .expect("memfd mmap should succeed");
        assert_eq!(mmap.len_bytes(), ps);
        // Touch the memory to verify it's actually mapped (no SIGBUS).
        unsafe {
            mmap.as_mut_ptr().write_volatile(0xAB);
            assert_eq!(read_volatile(mmap.as_ptr()), 0xAB);
        }
        drop(mmap);
    }

    /// Test 2 — error path : mmap with len=0 returns EINVAL.
    /// Cleaner trigger than invalid-fd (which requires UB-adjacent
    /// OwnedFd::from_raw_fd of a closed value).
    #[test]
    fn from_fd_zero_len_returns_err() {
        let fd = make_memfd(b"mmap_zero_len\0", page_size());
        let result = unsafe {
            Mmap::<u8>::from_fd(
                &fd,
                0,
                0, // EINVAL trigger
                libc::PROT_READ,
                libc::MAP_SHARED,
            )
        };
        // Use match pattern instead of unwrap_err() because Mmap<u8>
        // doesn't impl Debug (sister-shape with the spawn-test-helper-
        // extract saga lesson : unwrap_err requires T: Debug on the Ok
        // variant, and we deliberately don't impl Debug on Mmap<T> —
        // the raw ptr + len_bytes aren't user-meaningful).
        match result {
            Ok(_) => panic!("mmap with len=0 should have failed"),
            Err(err) => assert_eq!(
                err.raw_os_error(),
                Some(libc::EINVAL),
                "expected EINVAL, got {err}"
            ),
        }
    }

    /// Test 3 — madvise MADV_NORMAL succeeds on a mapped region.
    /// MADV_NORMAL is universally accepted (the default advice — no
    /// global gating like MADV_HUGEPAGE).
    #[test]
    fn madvise_returns_ok_on_normal_advice() {
        let ps = page_size();
        let fd = make_memfd(b"mmap_madv\0", ps);
        let mmap =
            unsafe { Mmap::<u8>::from_fd(&fd, 0, ps, libc::PROT_READ, libc::MAP_SHARED) }.unwrap();
        mmap.madvise(libc::MADV_NORMAL)
            .expect("MADV_NORMAL should never fail");
    }

    /// Test 4 — typed pointer + len_bytes carry T's size correctly.
    /// Generic-over-T semantics : typed read/write round-trip,
    /// len_bytes is bytes (NOT count of T).
    #[test]
    fn typed_mmap_carries_t_size_correctly() {
        #[repr(C)]
        #[derive(Copy, Clone, Debug, PartialEq, Eq)]
        struct Probe {
            field_a: u64,
            field_b: u64,
        }
        let ps = page_size();
        let fd = make_memfd(b"mmap_typed\0", ps);
        let mmap = unsafe {
            Mmap::<Probe>::from_fd(
                &fd,
                0,
                ps,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_SHARED,
            )
        }
        .unwrap();
        let probe = Probe {
            field_a: 42,
            field_b: 99,
        };
        unsafe {
            mmap.as_mut_ptr().write_volatile(probe);
            let v = read_volatile(mmap.as_ptr());
            assert_eq!(v, probe);
        }
        // len_bytes is bytes (page size), NOT count of Probe (which is 16).
        assert_eq!(mmap.len_bytes(), ps);
        assert!(mmap.len_bytes() > core::mem::size_of::<Probe>());
    }

    /// Test 5 — multi-instance Drop ordering : 3 Mmaps in a Vec, all
    /// drop cleanly without double-munmap or eprintln noise. Mirrors
    /// the `[Mmap<perf_event_mmap_page>; 6]` pattern in PmuShard.
    #[test]
    fn multiple_mmap_instances_all_drop_cleanly() {
        let ps = page_size();
        let mut mmaps: Vec<(Mmap<u8>, OwnedFd)> = Vec::new();
        for i in 0..3 {
            let name = format!("mmap_multi_{i}\0");
            let fd = make_memfd(name.as_bytes(), ps);
            let mmap =
                unsafe { Mmap::<u8>::from_fd(&fd, 0, ps, libc::PROT_READ, libc::MAP_SHARED) }
                    .unwrap();
            mmaps.push((mmap, fd));
        }
        // Drop the Vec — all 3 Mmap instances Drop in order, munmap each
        // region without error. eprintln-on-error in Drop would surface
        // any double-munmap or invalid-pointer issues.
        drop(mmaps);
    }
}
