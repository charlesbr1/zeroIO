//! §172.11.3 — Huge-TLB shard thread stack (Linux only).
//!
//! Stack par defaut 4 KB pages = 2048 TLB entries pour 8 MB. Frame stack
//! profond (QUIC handshake / ACK generation / recursion) peut faulter
//! L1-TLB (~3 ns) ou L2-TLB (~7-15 ns) per access. Avec `MAP_HUGETLB`
//! 2 MB pages = 4 TLB entries pour 8 MB stack — jamais de miss.
//!
//! Gain : ~500 ns sur stack-heavy paths (cf. plan body §172.11.3).
//! Cost : memoire pinnee 2 MB-aligned (8 MB = 4 huge pages exactement).
//!
//! ## Layout virtuel (post-alignement 2 MB)
//!
//! ```text
//! [aligned           , aligned+GUARD_SIZE)             : guard page (PROT_NONE, 2 MB)
//! [aligned+GUARD_SIZE, aligned+GUARD_SIZE+stack_bytes) : stack huge (MAP_HUGETLB, N MB)
//! ```
//!
//! `GUARD_SIZE = HUGE_PAGE = 2 MB`. La guard 2 MB-aligned garantit que
//! `stack_base = aligned + GUARD_SIZE` reste lui-meme 2 MB-aligned (requis
//! par `MAP_HUGETLB` + `MAP_FIXED`). Une guard 4 KB casserait l'alignement
//! → `EINVAL` au second `mmap`.
//!
//! ## Algorithme alignement
//!
//! `mmap(NULL, ...)` retourne 4 KB-aligned, mais `MAP_HUGETLB | MAP_FIXED`
//! exige 2 MB-aligned. Solution :
//!
//! 1. Over-allocate `total + HUGE_PAGE` (worst-case slack = HUGE_PAGE-4 KB).
//! 2. Calcule l'addr 2 MB-alignee dans la reservation.
//! 3. `munmap` head + tail slack — kernel garantit la guard reste PROT_NONE.
//! 4. Replace stack portion (post-guard) par `mmap(MAP_FIXED | MAP_HUGETLB)`.
//!
//! ## Cross-platform
//!
//! Module entier `#[cfg(target_os = "linux")]` (project guidelines §0.2.1). Sur
//! macOS/Windows la spec equivalente vit dans
//! `PLAN-QUICHE-NETWORK-SHARD.md` §etape 8 / §etape 9 (backends natifs
//! `vm_allocate + VM_FLAGS_SUPERPAGE_SIZE_2MB` / `VirtualAlloc +
//! MEM_LARGE_PAGES`).
//!
//! ## Interaction `mlock` (§172.5)
//!
//! `MAP_HUGETLB` pages sont deja non-swappable (huge pages ne sont
//! jamais swappees sous Linux). `mlock` post-spawn devient un no-op.
//! Pas de conflit.
//!
//! ## Forward-flag wire-in
//!
//! `F-§172.11.3-shard-spawn-wire` documente l'integration runtime.
//! L'IMPL bundle `0c8cdc3b` ship les primitives `alloc_huge_stack` +
//! `HugeStack` ; les helpers `spawn_shard_with_huge_stack` /
//! `spawn_shard_standard` / `spawn_via_pthread_with_stack` (sister-shape
//! plan body L20162+) attendent un shard runtime refactor (pthread_
//! attr_setstack + barrier-based init synchronisation entre parent
//! thread + child thread). Sister-shape avec
//! `F-§172.11.1-preinit-shards-refactor` (closed) et
//! `F-§172.11.2-shard-attach-wire` (closed via saga IMPL bundle 2026-05-16).

use std::io;

use crate::io::linux_uring::huge_pages::map_huge_flag;

/// Linux x86_64 / aarch64 default huge page size (2 MB).
const HUGE_PAGE: usize = 2 * 1024 * 1024;

/// Guard page size : MUST be huge-page-aligned (2 MB) car `MAP_HUGETLB`
/// + `MAP_FIXED` exige addr 2 MB-aligned. Une guard 4 KB → `stack_base
///   = reserve + 4 KB` non-aligne → second `mmap` `EINVAL` → fallback
///   silent permanent. Cost : +2 MB virtual address space (pas de commit
///   physique — `PROT_NONE` reserve seulement la VMA).
pub const GUARD_SIZE: usize = HUGE_PAGE;

/// Allocation result : `(stack_base, stack_end)` ou
/// `Err` avec `raw_os_error` preserve pour classification caller-side
/// (EINVAL = kernel < 2.6.16 / huge pages epuisees / addr non-alignee →
/// fallback ; ENOMEM = OOM ; EPERM = sans `CAP_IPC_LOCK` quand pool
/// pinne hugepages). Le caller responsable de fallback vers
/// `spawn_shard_standard` (4 KB pages via pthread default stack).
///
/// `stack_base` est 2 MB-aligned ; `stack_end = stack_base + stack_bytes`.
/// La guard `[aligned, aligned + GUARD_SIZE)` reste `PROT_NONE` (acces y
/// declenche `SIGSEGV` via Rust `sigaltstack` handler — cf. §172.11.1
/// seccomp whitelist `SYS_sigaltstack`).
///
/// **Caller contract** : `stack_bytes % HUGE_PAGE == 0`. Asserted en debug ;
/// runtime un caller invalide retournerait `Err(EINVAL)` au syscall.
pub fn alloc_huge_stack(stack_bytes: usize) -> io::Result<HugeStack> {
    debug_assert!(
        stack_bytes.is_multiple_of(HUGE_PAGE),
        "stack_bytes must be multiple of HUGE_PAGE (2 MB)"
    );

    let total = GUARD_SIZE + stack_bytes;
    // Over-allocate par HUGE_PAGE pour garantir qu'une frontiere 2 MB
    // tombe dans la region reservee. Worst-case head_slack = HUGE_PAGE - 4 KB.
    let overalloc = total + HUGE_PAGE;

    // 1. Reserve overalloc en 4 KB pages, PROT_NONE (pas de commit physique).
    // SAFETY: F9-A1 — `mmap(NULL)` laisse le kernel choisir l'adresse ;
    // `MAP_PRIVATE | ANONYMOUS | NORESERVE` = zero physical commit avant
    // access. Layout/alignement garanti par contrat kernel UAPI.
    let reserve = unsafe {
        libc::mmap(
            std::ptr::null_mut(),
            overalloc,
            libc::PROT_NONE,
            libc::MAP_PRIVATE | libc::MAP_ANONYMOUS | libc::MAP_NORESERVE,
            -1,
            0,
        )
    };
    if reserve == libc::MAP_FAILED {
        return Err(io::Error::last_os_error());
    }

    // 2. Calcule l'adresse 2 MB-alignee dans la reservation + slack aux bords.
    let reserve_addr = reserve as usize;
    let aligned_addr = (reserve_addr + HUGE_PAGE - 1) & !(HUGE_PAGE - 1);
    let head_slack = aligned_addr - reserve_addr;
    let tail_slack = overalloc - head_slack - total;

    // 3. Rend head + tail slack au kernel (evite le gaspillage de VMA).
    // SAFETY: F9-A1 — head/tail regions sont issues de la reservation
    // reussie (overalloc bytes contiguous). Echec ici signale un kernel
    // bug ; on cleanup la reservation entiere avant de retourner Err.
    if head_slack > 0 {
        let rc = unsafe { libc::munmap(reserve, head_slack) };
        if rc != 0 {
            let e = io::Error::last_os_error();
            // SAFETY: F9-A1 — cleanup best-effort, original reservation valide.
            unsafe {
                libc::munmap(reserve, overalloc);
            }
            return Err(e);
        }
    }
    if tail_slack > 0 {
        let tail_ptr = (aligned_addr + total) as *mut libc::c_void;
        // SAFETY: F9-A1 — `aligned_addr + total` est contenu dans la
        // reservation (head_slack + total + tail_slack == overalloc).
        let rc = unsafe { libc::munmap(tail_ptr, tail_slack) };
        if rc != 0 {
            let e = io::Error::last_os_error();
            // SAFETY: F9-A1 — cleanup best-effort de [aligned, +total).
            unsafe {
                libc::munmap(aligned_addr as *mut _, total);
            }
            return Err(e);
        }
    }

    // 4. Replace stack portion (apres guard) par huge pages via MAP_FIXED.
    // La guard `[aligned_addr, aligned_addr + GUARD_SIZE)` conserve
    // `PROT_NONE`. `GUARD_SIZE == HUGE_PAGE (2 MB)` donc
    // `stack_base = aligned + 2 MB = 2 MB-aligned`.
    let stack_base = (aligned_addr + GUARD_SIZE) as *mut u8;
    // SAFETY: F9-A1 — `stack_base` est 2 MB-aligned (calcule ci-dessus) ;
    // `MAP_FIXED` ecrase la region deja reservee par notre own mmap (pas
    // de course avec un autre allocateur — region detenue exclusivement
    // jusqu'au `munmap` final). `MAP_HUGETLB | map_huge_flag(2 MB)`
    // demande explicitement des pages 2 MB ; `MAP_STACK` aide le kernel
    // a optimiser le placement (NUMA local + stack-grow-down).
    let stack_ptr = unsafe {
        libc::mmap(
            stack_base as *mut _,
            stack_bytes,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_PRIVATE
                | libc::MAP_ANONYMOUS
                | libc::MAP_FIXED
                | libc::MAP_HUGETLB
                | libc::MAP_STACK
                | map_huge_flag(HUGE_PAGE),
            -1,
            0,
        )
    };
    if stack_ptr == libc::MAP_FAILED {
        let e = io::Error::last_os_error();
        // SAFETY: F9-A1 — cleanup : unmap [aligned_addr, +total).
        unsafe {
            libc::munmap(aligned_addr as *mut _, total);
        }
        return Err(e);
    }

    Ok(HugeStack {
        stack_base,
        stack_bytes,
        guard_base: aligned_addr as *mut u8,
    })
}

/// Owned huge-page-backed stack region. Drops via `munmap` of the entire
/// `[guard_base, stack_base + stack_bytes)` region (guard + stack).
///
/// **Forward-flag** : `F-§172.11.3-shard-spawn-wire` documente l'integration
/// runtime du `HugeStack` (pthread_attr_setstack + barrier-based init).
///
/// ## Lifecycle
///
/// 1. `alloc_huge_stack(stack_bytes)` returns `HugeStack`.
/// 2. Caller passes `stack_base` + `stack_bytes` to `pthread_create`
///    via `pthread_attr_setstack`. Thread runs on the huge-TLB stack.
/// 3. Caller `mem::forget(huge_stack)` to leak ownership to the thread
///    (or stores the `HugeStack` in a thread-bookkeeping struct kept
///    alive for the thread's lifetime). The stack memory MUST NOT be
///    `munmap`'d while the thread is running (UB — kernel SIGSEGV).
/// 4. Post-thread-join, drop `HugeStack` to release the region.
pub struct HugeStack {
    /// Top of the writable stack region (post-guard). 2 MB-aligned.
    /// `stack_base.add(stack_bytes)` is the stack high-water mark
    /// (grows down on x86_64 / aarch64).
    stack_base: *mut u8,
    /// Total writable bytes. Multiple of `HUGE_PAGE`.
    stack_bytes: usize,
    /// Guard region base. `[guard_base, guard_base + GUARD_SIZE)` is
    /// `PROT_NONE` — stack overflow triggers `SIGSEGV` here rather than
    /// silently corrupting an adjacent region.
    guard_base: *mut u8,
}

// SAFETY: F9-A1 — `HugeStack` owns a kernel-mapped region. Passing the
// raw pointer to a child thread (via `pthread_attr_setstack`) is the
// standard pattern. `Send` allows the owner to ship it to the spawning
// thread before `mem::forget`. `Sync` is NOT implemented (no shared
// access pattern intended).
unsafe impl Send for HugeStack {}

impl HugeStack {
    /// Top of the writable stack region (2 MB-aligned). Suitable as
    /// `stackaddr` for `pthread_attr_setstack(attr, stackaddr, stacksize)`.
    pub fn stack_base(&self) -> *mut u8 {
        self.stack_base
    }

    /// Writable stack size in bytes (multiple of `HUGE_PAGE`).
    pub fn stack_bytes(&self) -> usize {
        self.stack_bytes
    }

    /// Number of huge pages backing the stack (`stack_bytes / HUGE_PAGE`).
    /// Mirrored to `IoStats::shard_stack_huge_pages` cold-tail counter
    /// (`0` = fallback 4 KB pages).
    pub fn huge_page_count(&self) -> u32 {
        (self.stack_bytes / HUGE_PAGE) as u32
    }
}

impl Drop for HugeStack {
    fn drop(&mut self) {
        let total = GUARD_SIZE + self.stack_bytes;
        // SAFETY: F9-A1 (sister-shape avec §172.11.1 seccomp.rs sigsys
        // handler best-effort write retour) — `guard_base` covers the
        // full `[guard, guard + GUARD_SIZE + stack_bytes)` region, both
        // halves owned by this `HugeStack`. `munmap` releases the kernel
        // mapping ; failure is best-effort intentionally ignored et ne
        // peut etre propagee depuis `Drop` (panic-in-drop rail per
        // project guidelines §0.1). charting-transport ne consume PAS `tracing`
        // (cf. Cargo.toml) donc on n'emit pas de log ici. Once the
        // forward-flag `F-§172.11.3-shard-spawn-wire` lands, le caller
        // side (server) pourra observer munmap failures via un
        // hypothetique IoStats counter `shard_stack_munmap_failures`
        // (currently shard_stack_huge_pages mirror le success path
        // uniquement, reste 0 si Drop happen avant counter mirror).
        let _ = unsafe { libc::munmap(self.guard_base as *mut _, total) };
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Stack 8 MB = 4 huge pages exactly.
    const TEST_STACK_8MB: usize = 8 * 1024 * 1024;

    /// `alloc_huge_stack` succeeds on a kernel with `MAP_HUGETLB` support
    /// and reserved hugepages, OR returns a structured `Err` (EINVAL /
    /// ENOMEM / EPERM) without panicking. The test accepts either path
    /// to remain portable across CI environments (hugepages reserved or
    /// not).
    #[test]
    fn alloc_huge_stack_succeeds_or_returns_structured_err() {
        match alloc_huge_stack(TEST_STACK_8MB) {
            Ok(stack) => {
                // 2 MB alignment verified.
                let base = stack.stack_base() as usize;
                assert_eq!(
                    base & (HUGE_PAGE - 1),
                    0,
                    "stack_base must be 2 MB-aligned, got 0x{base:x}"
                );
                assert_eq!(stack.stack_bytes(), TEST_STACK_8MB);
                assert_eq!(stack.huge_page_count(), 4);
                // Guard precedes stack.
                let guard = stack.guard_base as usize;
                assert_eq!(
                    base - guard,
                    GUARD_SIZE,
                    "stack_base must follow guard by exactly GUARD_SIZE"
                );
                // Drop releases ; verified by absence of leak in
                // subsequent test runs (cargo test --test-threads=N).
            }
            Err(e) => {
                let kind = e.raw_os_error();
                // Acceptable failure modes :
                // - EINVAL (22) : kernel rejets MAP_HUGETLB (no
                //   hugepages reserved, sysctl vm.nr_hugepages = 0).
                // - ENOMEM (12) : hugepages exhausted.
                // - EPERM (1) : CAP_IPC_LOCK absent on hardened kernel.
                assert!(
                    matches!(
                        kind,
                        Some(libc::EINVAL) | Some(libc::ENOMEM) | Some(libc::EPERM)
                    ),
                    "unexpected errno on alloc_huge_stack failure: {kind:?} ({e})"
                );
            }
        }
    }

    /// `alloc_huge_stack` with non-multiple-of-HUGE_PAGE stack size hits
    /// debug_assert in dev / EINVAL in release. The test is `#[cfg(debug_assertions)]`
    /// to exercise the panic path (release builds skip the assert).
    #[cfg(debug_assertions)]
    #[test]
    #[should_panic(expected = "stack_bytes must be multiple of HUGE_PAGE")]
    fn alloc_huge_stack_panics_on_non_multiple() {
        let _ = alloc_huge_stack(TEST_STACK_8MB + 4096);
    }

    /// `HugeStack::huge_page_count` returns `stack_bytes / HUGE_PAGE`.
    /// This unit test exercises the helper without a syscall (skip
    /// when alloc fails by constructing a fake — but `HugeStack` fields
    /// are private, so we test via successful alloc when available).
    #[test]
    fn huge_page_count_matches_stack_bytes() {
        if let Ok(stack) = alloc_huge_stack(TEST_STACK_8MB) {
            assert_eq!(stack.huge_page_count(), 4);
        }
        // If alloc fails (no hugepages), the helper itself is trivial
        // arithmetic and the failing alloc is covered by the previous
        // test. Skip silently.
    }

    /// Constants are sane :
    /// - `HUGE_PAGE` = 2 MB matches Linux x86_64 / aarch64 default.
    /// - `GUARD_SIZE` = `HUGE_PAGE` to keep `stack_base` 2 MB-aligned.
    #[test]
    fn constants_layout_invariants() {
        assert_eq!(HUGE_PAGE, 2 * 1024 * 1024);
        assert_eq!(GUARD_SIZE, HUGE_PAGE);
        assert!(HUGE_PAGE.is_power_of_two());
    }
}
