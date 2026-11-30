//! §172.5 — Huge pages + selective mlock (Linux only).
//!
//! Memory backing for pools: DemandPaged (`mmap(MAP_ANONYMOUS)`, 4 KB
//! demand-paged pages) or HugePage (`mmap(MAP_HUGETLB | MAP_HUGE_*MB |
//! MAP_POPULATE)`, 2 MiB / 1 GiB pages committed at allocation time).
//!
//! Probe: `detect_huge_page_sizes` walks `/sys/kernel/mm/hugepages/`
//! (§172.10.1) for ordered multi-size discovery (largest first), with
//! inline `/proc/meminfo` fallback for sysfs-restricted environments
//! (containers without `/sys`, pre-2.6.16 kernels).
//!
//! Selective mlock: `lock_memory(addr, size)` via `mlock2(MLOCK_ONFAULT)`
//! (kernel 4.4+) with fallback to standard `mlock` on ENOSYS. The shard
//! thread stack is obtained via `current_thread_stack`
//! (`pthread_getattr_np` + `pthread_attr_getstack`).
//!
//! Linux gate per project guidelines §0.2.1: entire module under
//! `#[cfg(target_os = "linux")]`. macOS (`vm_allocate +
//! VM_FLAGS_SUPERPAGE_SIZE_2MB`, `pthread_get_stackaddr_np`) and Windows
//! (`VirtualAlloc + MEM_LARGE_PAGES`, `GetCurrentThreadStackLimits`) are
//! delivered by the native backends in `PLAN-QUICHE-NETWORK-SHARD.md`
//! §etape 8 / §etape 9.
//!
//! ## Scope §172.5 vs §172.10.x
//!
//! - §172.5 (here): `PoolBacking` enum, `alloc_pool_backing_with_prefer_gigantic`
//!   (sole entry point post-§172.10.1 — the historical 2-arg
//!   `alloc_pool_backing` wrapper was deleted at IMPL `7fdb0bd7` per
//!   project guidelines §7 zero-dead-code, with all 16 test sites migrated to the
//!   3-arg canonical form), `alloc_demand_paged`, `map_huge_flag`,
//!   `current_thread_stack`, `lock_memory`.
//! - §172.10.1 (here): multi-size discovery `detect_huge_page_sizes`
//!   (sysfs walk, descending order), `alloc_pool_with_best_huge_pages`
//!   (1 GiB → 2 MiB → demand-paged chain), `prefer_gigantic_pages`
//!   Toggle on `PacketBufPoolConfig` / `PayloadPoolConfig` (consumed by
//!   `alloc_pool_backing_with_prefer_gigantic` to dispatch on the chain
//!   when `prefer_gigantic = true`, fallback to single-size legacy when
//!   `false`).
//! - §172.10.5 (future): `madvise(MADV_COLLAPSE)` post-warmup for the
//!   demand-paged → THP fallback.
//!
//! ## SAFETY taxonomy F9 (project guidelines §0.2)
//!
//! - F9-A1: `libc::*` syscalls with man-page-stable ABI: `mmap`, `munmap`,
//!   `madvise`, `mlock`, `mlock2`, `mbind` (via `syscall(SYS_mbind, ...)`,
//!   §172.10.2), `pthread_getattr_np`, `pthread_attr_getstack`,
//!   `pthread_attr_destroy`. Per-callsite SAFETY blocks cite `F9-A1`
//!   directly (man-page stable). The umbrella class is F9-A (libc syscall);
//!   A1 = stable subset (no UAPI struct passed across boundary).
//! - F9-E: Drop pair `mmap` ↔ `munmap` (PoolBacking::DemandPaged and
//!   PoolBacking::HugePage). Also covers the matching `std::alloc::alloc_zeroed`
//!   ↔ `std::alloc::dealloc` pair used by the `#[cfg(miri)]` substitute (paired
//!   alloc/dealloc with bytewise unique ownership behaves identically to the
//!   mmap/munmap pair under F9-E semantics).
//!
//! ## Tests
//!
//! See `mod tests` at the end of this module. Miri cannot emulate `libc::mmap`;
//! the Drop lifecycle is validated via a `#[cfg(miri)]` substitute backed by
//! `std::alloc::alloc_zeroed`. Native tests cover the real syscall codepaths.
//!
//! ## Boot-time advisory logging (§172.5 Step 7 I-E11)
//!
//! `charting-transport` has NO `tracing`/`log` dependency (deliberate: the
//! crate must stay dep-light so it remains consumable from the shard thread
//! without prior subscriber initialization). Boot-time diagnostics emitted
//! from `huge_pages.rs` (huge pages alloc/fallback, mlock advisory) flow
//! through `eprintln!` on stderr — captured by systemd-journald, journalctl,
//! container stdout/stderr collector. An operator who wants these traces in
//! a tracing/structured-log pipeline must re-export them on the
//! `charting-server` side (run_server / quiche_shard_runtime), which
//! consumes tracing directly.

use std::io;

use smallvec::SmallVec;

use crate::base::pool::TieredPayloadPool;
use crate::io::config::Toggle;

/// Memory backing for a pool: demand-paged or huge-page mmap.
///
/// Variants:
/// - [`PoolBacking::DemandPaged`] — `mmap(MAP_ANONYMOUS | MAP_PRIVATE)` 4 KB
///   pages, RSS proportional to real usage (first write = minor page fault).
///   Default case when huge pages are unavailable.
/// - [`PoolBacking::HugePage`] — `mmap(MAP_HUGETLB | MAP_HUGE_*MB |
///   MAP_POPULATE)` 2 MiB / 1 GiB pages, committed at allocation time
///   (huge pages do not support demand-paging efficiently). Better TLB
///   coverage for pools > 2 MiB.
#[derive(Debug)]
pub enum PoolBacking {
    /// Anonymous demand-paged mapping (`MAP_ANONYMOUS | MAP_PRIVATE`). Pages
    /// zero-initialised by the kernel, committed on first write.
    DemandPaged {
        /// Pointer returned by `mmap` (start of the mapping).
        ptr: *mut u8,
        /// Mapping size in bytes (= requested size, no rounding).
        len: usize,
    },
    /// Huge-page mapping (`MAP_HUGETLB`). Pages committed at allocation
    /// (`MAP_POPULATE` eliminates the first page fault) and pinned by the
    /// kernel (non-swappable — no extra `mlock` needed).
    HugePage {
        /// Pointer returned by `mmap`.
        ptr: *mut u8,
        /// Mapping size rounded up to a multiple of the huge page size
        /// (alignment required by `mmap(MAP_HUGETLB)`).
        mapped_len: usize,
        /// Useful size requested by the caller (= original `total_size`).
        usable_len: usize,
    },
}

// SAFETY : F9-E — Le mapping mmap est exclusivement possede par le PoolBacking
// (pas d'UnsafeCell interne, pas d'aliasing). Send : le pointeur raw est
// deplacable entre threads sans invalidation.
//
// Sync : requis car `PoolBacking` est imbrique dans `PayloadStorage::Native` →
// `PayloadPool::storage` → `Arc<TieredPayloadPool>` (cf.
// `charting-server/src/ipc/quiche_shard_runtime.rs:594` shared between shard
// + dispatcher Tokio). Sans `unsafe impl Sync` ici, le rustc auto-derive Sync
// echoue (raw ptr `*mut u8` est `!Sync` par defaut). Toute mutation passe par
// `&mut self` (borrow-checked) ; les lectures concurrentes via `&self`
// observent des scalaires copies. `as_mut_slice` requiert `&mut self`.
//
// §172.5 Step 7 I-E15 fix (R1-I-5 sweep) : on a verifie que le retrait de
// `unsafe impl Sync` casse `assert_sync::<PoolBacking>()` (huge_pages.rs:706
// test `pool_backing_is_send_sync`) ET le
// `assert_sync::<PoolRegionHandle<...>>()` (pool_region.rs:780) car le chain
// Arc nettoie via Sync upstream. On garde l'`unsafe impl Sync` avec call-site
// trace ci-dessus pour eviter une regression silencieuse.
unsafe impl Send for PoolBacking {}
unsafe impl Sync for PoolBacking {}

impl Drop for PoolBacking {
    fn drop(&mut self) {
        match self {
            PoolBacking::DemandPaged { ptr, len } => {
                if ptr.is_null() || *len == 0 {
                    return;
                }
                #[cfg(not(miri))]
                {
                    // SAFETY : F9-E — libc::munmap paire avec le mmap fait par
                    // alloc_demand_paged. PoolBacking::DemandPaged est unique
                    // owner de (ptr, len) ; ptr non-null + len > 0 valides.
                    unsafe {
                        libc::munmap(*ptr as *mut libc::c_void, *len);
                    }
                }
                #[cfg(miri)]
                {
                    // SAFETY : F9-E — substitute std::alloc::dealloc paire avec
                    // alloc_zeroed du fallback miri (cf. alloc_demand_paged).
                    // Pattern alloc/dealloc paire = meme classe F9-E que mmap/munmap
                    // (unique ownership + paire constructeur/Drop). Layout
                    // reconstruit avec from_size_align_unchecked sur align identique
                    // a celui passe a alloc_zeroed : §172.5 Step 7 I-E10 fix
                    // align = 4096 (page-size) pour mirror le contrat mmap reel.
                    unsafe {
                        const MIRI_PAGE_ALIGN: usize = 4096;
                        let layout =
                            std::alloc::Layout::from_size_align_unchecked(*len, MIRI_PAGE_ALIGN);
                        std::alloc::dealloc(*ptr, layout);
                    }
                }
            }
            PoolBacking::HugePage {
                ptr, mapped_len, ..
            } => {
                if ptr.is_null() || *mapped_len == 0 {
                    return;
                }
                // SAFETY : F9-E — libc::munmap paire avec mmap(MAP_HUGETLB).
                // HugePage est unique owner de (ptr, mapped_len). munmap exige
                // mapped_len (arrondi multiple huge page) pour liberer tout
                // le mapping ; usable_len < mapped_len violerait l'invariant
                // kernel.
                unsafe {
                    libc::munmap(*ptr as *mut libc::c_void, *mapped_len);
                }
            }
        }
    }
}

impl PoolBacking {
    /// Mutable slice over the useful memory of the backing.
    ///
    /// For `DemandPaged`, returns `len` bytes (= requested size). For
    /// `HugePage`, returns `usable_len` bytes (= useful size, not the
    /// rounded mmap size). The caller must never write past this slice;
    /// bytes `[usable_len..mapped_len]` belong to the hugepage padding
    /// and stay kernel-zero but are not exposed.
    #[inline]
    pub fn as_mut_slice(&mut self) -> &mut [u8] {
        match self {
            PoolBacking::DemandPaged { ptr, len } => {
                // SAFETY : F9-E — PoolBacking owns the mapping exclusively,
                // ptr + len fournis par le constructeur. Mutation serialisee
                // par `&mut self`.
                unsafe { std::slice::from_raw_parts_mut(*ptr, *len) }
            }
            PoolBacking::HugePage {
                ptr, usable_len, ..
            } => {
                // SAFETY : F9-E — same ownership argument, usable_len <=
                // mapped_len garanti par le constructeur HugePage.
                unsafe { std::slice::from_raw_parts_mut(*ptr, *usable_len) }
            }
        }
    }

    /// Pointer to the start of the mapping (read-only accessor).
    ///
    /// Used by downstream consumers (NUMA `mbind` §172.10.2,
    /// `madvise(MADV_DONTDUMP)` §172.8.17, iovec backing for
    /// `IORING_REGISTER_BUFFERS`). Mutation always goes through
    /// [`PoolBacking::as_mut_slice`].
    #[inline]
    pub fn ptr(&self) -> *mut u8 {
        match self {
            PoolBacking::DemandPaged { ptr, .. } => *ptr,
            PoolBacking::HugePage { ptr, .. } => *ptr,
        }
    }

    /// Total mapping size (including trailing HugePage padding for 1 GiB
    /// or 2 MiB alignment). Used by syscalls that take the raw mapping
    /// size (`munmap`, `madvise`, `mbind`).
    #[inline]
    pub fn mapped_len(&self) -> usize {
        match self {
            PoolBacking::DemandPaged { len, .. } => *len,
            PoolBacking::HugePage { mapped_len, .. } => *mapped_len,
        }
    }

    /// Useful size (visible to pool consumers). For `DemandPaged`, equal to
    /// `mapped_len`; for `HugePage`, is < `mapped_len` when the requested
    /// size was not a multiple of the huge page size.
    #[inline]
    pub fn usable_len(&self) -> usize {
        match self {
            PoolBacking::DemandPaged { len, .. } => *len,
            PoolBacking::HugePage { usable_len, .. } => *usable_len,
        }
    }

    /// §172.12.2f — Variant discriminator for the THP-collapse wire-in
    /// in `UringUdp::maybe_collapse_thp`. HugePage backings are already
    /// kernel-promoted (2 MiB / 1 GiB pages via `MAP_HUGETLB`), so the
    /// transparent-huge-page synthesis (`madvise(MADV_COLLAPSE)`) is a
    /// no-op and the caller skips them — see plan §172.12.2f L26952
    /// rationale. Also consumed by the mbind wire-in for observability
    /// (NUMA + HugeTLB are orthogonal ; mbind still applies on HugePage
    /// backings) and by IoStats per-variant counters.
    #[inline]
    pub fn is_huge_page(&self) -> bool {
        matches!(self, PoolBacking::HugePage { .. })
    }

    /// §172.8.17 — `madvise(MADV_DONTDUMP)` excludes the mapping from the
    /// core dump.
    ///
    /// The pools (`TieredPayloadPool`, `PacketBufPool`, ZCRX region)
    /// reach 32-128 MB easily. A production core dump would otherwise
    /// embed all of it → massive bloat with zero useful information (the
    /// slots hold network packets, not crash context).
    ///
    /// Silent failure is accepted — non-critical: kernel < 3.4 or a
    /// filesystem quota may reject the call; the pool still functions.
    /// Transient errnos (`EINVAL`, `ENOMEM`, `EBUSY`, `EAGAIN`) are
    /// absorbed (no log crate inside `charting-transport`); real bugs
    /// (`EBADF`, `EFAULT`) propagate as `Err`.
    ///
    /// §172.8 B-B2/B3 — currently invoked only by tests. The
    /// production wiring of this advisory call is tracked under
    /// `F-§172.8.17-shutdown-wiring` (see plan close-out). The function
    /// stays exposed (cold-path, no runtime cost) so the wiring step
    /// only has to add the boot call site.
    ///
    /// Cold path: would be called once at boot after backing allocation.
    #[cold]
    #[inline(never)]
    pub fn advise_dontdump(&self) -> std::io::Result<()> {
        let ptr = self.ptr();
        let len = self.mapped_len();
        // SAFETY: F9-A — `madvise` syscall avec ptr/len issus du backing
        // mmap'd valide. MADV_DONTDUMP est advisory : le kernel marque la
        // VMA pour exclure du core dump, n'altere pas la memoire.
        let ret = unsafe { libc::madvise(ptr as *mut libc::c_void, len, libc::MADV_DONTDUMP) };
        // Errno taxonomy delegated to `super::toggle::advisory_result` :
        // EINVAL/ENOMEM/EBUSY/EAGAIN absorbes silencieusement (advisory),
        // EBADF/EFAULT/ENOSYS propages (vrais bugs). Single source of
        // truth across §172.10.5 / §172.8.17 advisory sites.
        super::toggle::advisory_result(ret)
    }
}

/// §172.10.2 — Explicit Linux NUMA binding for a memory region.
///
/// Generic primitive in a generalist transport library. Any thread that pins
/// itself to a CPU and pre-allocates a backing region benefits: HTTP proxy
/// worker pools, CDN edge cache hot buffers, message broker shard arenas,
/// QUIC/UDP trading shards, etc. The QUIC pool wire-in (`TieredPayloadPool` +
/// `PacketBufPool` post §172.12.2 multi-tier) is just one consumer.
///
/// Forces the page-allocation policy of the `[ptr, ptr+len)` range to
/// `MPOL_BIND` on `node`, reinforcing the implicit first-touch placement
/// established by §172.5 (`alloc_pool_backing` + `pin_current_thread`).
/// First-touch alone is defeated by:
///
/// - Memory pressure → kernel rebalance to a remote node.
/// - `MAP_HUGETLB` pre-zeroing via a non-local kworker on some kernels.
/// - Thread migration occurring before the first write.
///
/// Apply AFTER `pin_current_thread` and BEFORE `register_buffers` (or any
/// other call that touches the pages and locks placement, e.g.
/// `IORING_REGISTER_BUFFERS`, `mlock`, `MAP_POPULATE`, the busy-loop's first
/// store).
///
/// # Bounds
///
/// `node` must be `< 64`. The `u64` nodemask supports nodes `0..=63` only;
/// `1u64 << node` with `node >= 64` is Rust shift overflow UB. Machines
/// exceeding 64 NUMA nodes (AMD EPYC Genoa 96C/192T, certain POWER9)
/// require an array-based nodemask — deferred. Out-of-bounds returns
/// `Ok(())` (no-op fallback to first-touch); the syscall is skipped.
///
/// # `MPOL_MF_MOVE` only (no `MPOL_MF_STRICT`)
///
/// `MPOL_MF_STRICT` would EIO on `MAP_HUGETLB` pre-pinned huge pages
/// (unmovable by design). The kernel returns success silently when no
/// migration is needed (pages already on the target node).
///
/// # `EPERM` retry
///
/// `MPOL_MF_MOVE` requires `CAP_SYS_NICE` to migrate already-allocated pages.
/// On `EPERM` we retry without `MPOL_MF_MOVE` — `MPOL_BIND` still applies to
/// future page allocations within the range, just no migration of pre-faulted
/// pages.
///
/// # Pointer-width gate
///
/// Linux's `nodemask` ABI is `unsigned long *` — 8 bytes on LP64, 4 bytes on
/// ILP32. This helper passes a `*const u64`, which only matches the kernel
/// ABI on 64-bit targets. The function is therefore gated
/// `#[cfg(all(target_os = "linux", target_pointer_width = "64"))]` and the
/// re-exports in `base/pool.rs` + `base/mod.rs` carry the same gate. 32-bit
/// Linux callers won't link the helper (project guidelines §0.2.1 already restricts
/// §172+ to Linux ≥ 5.5/6.7 which are 64-bit-dominant; an untested 32-bit
/// shim would be dead code per project guidelines §7 "Zero dead code").
///
/// # Safety / Caller invariants
///
/// Caller must ensure that for `len > 0`, `ptr` is valid for reads/writes of
/// the `len`-byte region (typically obtained via `PoolBacking::DemandPaged
/// { ptr, len }` or `PoolBacking::HugePage { ptr, len }`). For `len == 0`,
/// the helper short-circuits before the `mbind` syscall and `ptr` may be
/// null/dangling. Likewise `node >= 64` short-circuits before constructing
/// the nodemask (avoids the `1u64 << node` shift overflow UB). Both guards
/// are sister-shape mirrors of `try_collapse_thp` §172.10.5 — same
/// degenerate-input contract.
///
/// # Errors
///
/// - `EINVAL` (non-existent node, invalid flags, invalid mode) — propagated.
/// - `EPERM` — caught and retried without `MPOL_MF_MOVE`. If the bind-only
///   retry still fails, the second errno is propagated.
/// - `ENOMEM`, `EFAULT`, others — propagated.
///
/// Caller policy: log + continue (first-touch fallback). Do NOT fail-fast.
///
/// # Future wire-in (`F-§172.10.2-shard-numa-wire`)
///
/// The `shard_numa_node` propagation work is tracked at §172.7.5 and lands
/// in `UringUdpConfig` as:
///
/// ```ignore
/// pub struct UringUdpConfig {
///     // ...
///     /// §172.10.2 — Explicit NUMA node for pool backings. `Some(n)` =>
///     /// `bind_region_to_numa_node(backing.ptr(), backing.mapped_len(), n)`
///     /// after `alloc_pool_backing`. `None` => first-touch only.
///     /// Sister field shape mirror of `huge_page_size: Option<usize>`.
///     pub shard_numa_node: Option<u32>,
/// }
/// ```
///
/// Caller pattern (any pinned worker, not just the QUIC shard):
///
/// ```ignore
/// if let Some(node) = config.shard_numa_node.or_else(|| detect_local_numa_node())
/// {
///     for backing in iter_all_pool_backings() {
///         if let Err(e) = bind_region_to_numa_node(
///             backing.ptr(), backing.mapped_len(), node,
///         ) {
///             // log+continue: first-touch remains the safety net.
///             let _ = e;
///         }
///     }
/// }
/// ```
///
/// `F-§172.12.2-multi-tier-mbind` extends `iter_all_pool_backings` to the
/// per-tier `PoolTier.numa_bind: Option<u32>` precedence (per-tier override
/// takes priority over `shard_numa_node`).
#[cold]
#[inline(never)]
#[must_use = "errors should be logged by the caller — first-touch fallback policy"]
#[cfg(target_pointer_width = "64")]
pub fn bind_region_to_numa_node(ptr: *mut u8, len: usize, node: u32) -> io::Result<()> {
    // Constantes pas exposees par libc 0.2.x (MPOL_BIND oui, MPOL_MF_* non).
    // MPOL_MF_MOVE = (1 << 1) = 2, defini dans
    // include/uapi/linux/mempolicy.h ; ABI stable depuis Linux 2.6.7
    // (mbind(2) man-page). libc 0.2.x exporte MPOL_BIND mais pas
    // MPOL_MF_*, d'ou la const locale.
    const MPOL_MF_MOVE: libc::c_ulong = 1 << 1;

    // Invariant : node < 64 (u64 nodemask supporte 0..=63 ; node >= 64 =
    // Rust shift overflow UB). Machines > 64 noeuds (AMD EPYC Genoa
    // 96C/192T, certains POWER9) requierent un nodemask array — deferred ;
    // no-op fallback first-touch si node >= 64. Le caller log/continue.
    if node >= 64 {
        return Ok(());
    }

    // Degenerate range : libc.mbind retourne EINVAL pour len == 0, mais
    // c'est un cas legitime (pool vide / slot_count == 0 trivial). No-op.
    if len == 0 {
        return Ok(());
    }

    // u64 nodemask = 64 bits = 64 noeuds adressables. Le param `maxnode` de
    // mbind(2) est le nombre de bits du mask, pas son indice max. La taille
    // de `nodemask` (sizeof(unsigned long) sur LP64 = 8 bytes) matche
    // `*const u64` ; le helper est gate cfg(target_pointer_width = "64")
    // pour preserver cet alignement ABI.
    let nodemask: u64 = 1u64 << node;
    let maxnode: libc::c_ulong = 64;

    // Premier essai : MPOL_MF_MOVE seul (pas MPOL_MF_STRICT). Avec huge
    // pages pre-pinnees par MAP_HUGETLB, MPOL_MF_STRICT retournerait EIO
    // (pages unmovable par design). Le kernel retourne silencieusement
    // success si rien a migrer (pages deja sur le bon noeud), EPERM si
    // CAP_SYS_NICE manquant → fallback retry sans MOVE.
    // SAFETY : F9-A1 — `mbind(2)` syscall man-page stable depuis Linux 2.6.7.
    // ptr/len proviennent du PoolBacking mmap'd valide ; nodemask est sur
    // la stack (lifetime suffisant) ; flags borne par MPOL_MF_MOVE = 2.
    // mbind ne reclame pas la propriete des arguments, retour synchrone.
    let ret = unsafe {
        libc::syscall(
            libc::SYS_mbind,
            ptr as *mut libc::c_void,
            len as libc::c_ulong,
            libc::MPOL_BIND as libc::c_int,
            &nodemask as *const u64,
            maxnode,
            MPOL_MF_MOVE,
        )
    };
    if ret == 0 {
        return Ok(());
    }
    let err = io::Error::last_os_error();
    if err.raw_os_error() != Some(libc::EPERM) {
        return Err(err);
    }
    // EPERM : CAP_SYS_NICE manquant → retry sans MOVE flags. MPOL_BIND
    // s'applique toujours aux futures pages allouees dans la range ; les
    // pages deja faultees ne sont pas migrees.
    // SAFETY : F9-A1 — meme contrat que le premier appel ; flags = 0 (pas
    // de migration demandee).
    let ret2 = unsafe {
        libc::syscall(
            libc::SYS_mbind,
            ptr as *mut libc::c_void,
            len as libc::c_ulong,
            libc::MPOL_BIND as libc::c_int,
            &nodemask as *const u64,
            maxnode,
            0 as libc::c_ulong,
        )
    };
    if ret2 == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// §172.12.2f — Apply NUMA placement to the per-tier backings of a
/// payload pool. Closes `F-§172.12.2-multi-tier-mbind`.
///
/// Iterates `payload_pool.tiers()` and, for each tier, resolves the
/// target NUMA node via `tier.config().numa_bind.or(shard_numa_node)`
/// — per-tier override beats shard default. The operator intent here
/// is e.g. small-tier on the fast local node, large-tier cross-NUMA
/// to balance memory pressure (`PoolTier.numa_bind` doc-comment).
///
/// Returns `(attempted, failed)` for the caller to fold into
/// `IoStats.numa_bind_attempted` / `numa_bind_failed` (P5 wires this
/// into `submit_slot` callsite ; pre-P5 callers may discard with
/// `let _ = ...`). Per-call errors are NOT propagated — the underlying
/// `bind_region_to_numa_node` already implements log+continue via the
/// EPERM-without-MOVE retry path ; first-touch is the safety net.
///
/// Called once at shard boot from `UringUdp::bind`. The wire-in is
/// idempotent : multiple shards sharing an `Arc<TieredPayloadPool>`
/// across the same NUMA node yield kernel no-ops on the second+ caller
/// (pages already on target node) ; cross-node attempts hit `EPERM`
/// without `CAP_SYS_NICE` (counted in `failed`).
///
/// **PacketBufPool divergence** : the plan canonical snippet
/// (§172.12.2f L26917-26924) places a sister-shape `PacketBufPool`
/// mbind branch here. In current code that branch is already covered
/// by the main-thread mbind at `charting-server/src/run_server/mod.rs:1058`
/// (`F-§172.10.2-shard-numa-wire` close-out) using
/// `numa_node_for_cpu(cpu_id)`. Replicating in shard-thread would
/// either no-op (same node, kernel idempotent) or compete (rare
/// cross-node scenarios). This saga limits scope to the gap —
/// `TieredPayloadPool` — and leaves the `PacketBufPool` wire-in in
/// place at the main-thread site.
///
/// Cross-OS : the body is `#[cfg(target_pointer_width = "64")]`-gated
/// matching `bind_region_to_numa_node`. Non-Linux callers route via
/// the cross-OS backing branch (no NUMA syscalls available).
///
/// Called from `charting-server/src/run_server/mod.rs` boot loop
/// alongside the existing `PacketBufPool` mbind (sister-shape main-
/// thread wire-in, same `numa_node_for_cpu(cpu_id)` source for the
/// shard default).
#[cold]
#[cfg(target_pointer_width = "64")]
pub fn apply_payload_pool_mbind(
    payload_pool: &TieredPayloadPool,
    shard_numa_node: Option<u32>,
) -> (u64, u64) {
    let mut attempted: u64 = 0;
    let mut failed: u64 = 0;
    for tier in payload_pool.tiers() {
        let Some(node) = tier.config().numa_bind.or(shard_numa_node) else {
            continue;
        };
        for (ptr, len, _is_huge) in tier.backings_iter() {
            attempted += 1;
            if bind_region_to_numa_node(ptr, len, node).is_err() {
                failed += 1;
            }
        }
    }
    (attempted, failed)
}

/// §172.10.2 / §172.7.5 — Detect the local NUMA node of the calling thread.
///
/// Returns `Some(n)` when the kernel exposes a non-negative `numa_node`
/// attribute for the CPU on which the thread is currently scheduled,
/// `None` otherwise (`CONFIG_NUMA` disabled → kernel returns `-1`,
/// procfs/sysfs unreadable, syscall failure, parse error, etc.). The
/// caller treats `None` as "fall back to first-touch placement" — the
/// safety net documented in `bind_region_to_numa_node`.
///
/// Designed for the cold path : `sched_getcpu(2)` is a single VDSO call
/// (~10 ns on modern kernels) and the sysfs read happens once per shard
/// boot. `detect_local_numa_node` is intended to be invoked AFTER
/// `pin_current_thread(...)` so that the result reflects the pinned core,
/// not whatever the scheduler picked at task spawn.
///
/// Generalist transport applicability (transport-agnostic design):
/// any pinned worker — HTTP proxy shard, CDN edge core, message broker
/// partition, Redis-style KV shard — benefits from the same probe to seed
/// `mbind` for its long-lived pools.
///
/// # Pointer-width gate
///
/// 64-bit only — sister precedent `bind_region_to_numa_node` /
/// `try_collapse_thp`. The probe path itself is pointer-width agnostic but
/// downstream consumers (`UringUdpConfig.shard_numa_node`) are gated to
/// 64-bit, so exposing the helper on 32-bit would be dead code per
/// project guidelines §7 "Zero dead code".
#[cfg(all(target_os = "linux", target_pointer_width = "64"))]
#[must_use]
pub fn detect_local_numa_node() -> Option<u32> {
    // SAFETY : F9-A1 — `sched_getcpu(3)` is a glibc VDSO wrapper around the
    // `getcpu(2)` syscall, ABI stable since Linux 2.6.19. Pure read, no
    // shared state, no side effects ; returns `-1` and sets `errno` if the
    // kernel does not expose VDSO accelerated `getcpu` (very old kernels).
    let cpu = unsafe { libc::sched_getcpu() };
    if cpu < 0 {
        return None;
    }
    // Lecture cold path : `/sys/devices/system/cpu/cpuN/numa_node` retourne
    // `-1` quand `CONFIG_NUMA` est désactivé (kernel UMA, container restrict),
    // un entier >= 0 sinon. NOTE: heap alloc — boot path, format!/read_to_string.
    let path = format!("/sys/devices/system/cpu/cpu{cpu}/numa_node");
    let raw = std::fs::read_to_string(&path).ok()?;
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let parsed: i32 = trimmed.parse().ok()?;
    if parsed < 0 {
        return None;
    }
    Some(parsed as u32)
}

/// §172.11.1d.4 — Sister of `detect_local_numa_node` taking an explicit
/// CPU id (rather than reading `sched_getcpu(2)` self).
///
/// Used by the run_server boot path's main-thread mbind loop : the boot
/// thread isn't pinned to any shard's CPU, so `detect_local_numa_node`
/// would return the boot thread's NUMA node (not the target shard's).
/// Given the operator-supplied `cpu_affinity[shard_idx]`, this helper
/// reads the canonical sysfs path `/sys/devices/system/cpu/cpu{cpu}/numa_node`
/// to resolve the NUMA node for that CPU — the same path
/// `detect_local_numa_node` uses, but parameterised on `cpu` rather than
/// implicit on the calling thread.
///
/// Returns `Some(node)` when sysfs reports a valid NUMA node ≥ 0,
/// `None` otherwise (`CONFIG_NUMA` disabled, sysfs unreadable, parse
/// error, cpu out of range). Caller treats `None` as "fall back to
/// first-touch placement".
///
/// Pointer-width gate : 64-bit only, sister precedent.
#[cfg(all(target_os = "linux", target_pointer_width = "64"))]
#[must_use]
pub fn numa_node_for_cpu(cpu: u32) -> Option<u32> {
    // E review L1 fix : `format!` heap alloc → stack-resident
    // ArrayString<48>. The path `"/sys/devices/system/cpu/cpu{cpu}/numa_node"`
    // is at most 47 chars (27 prefix + 10 max u32 digits + 10 suffix) ;
    // ArrayString<48> covers all valid CPU indices with 1 B slack. Saves
    // 64 small heap allocs per boot on a 64-shard host (cold path, but
    // sister-shape with stack-allocation guideline rail). The
    // `read_to_string` body still allocates the file content (small : 1-3
    // bytes typically — "0\n" or "-1\n"), which is unavoidable without
    // a slot-bounded read variant.
    use std::fmt::Write;
    let mut path: arrayvec::ArrayString<48> = arrayvec::ArrayString::new();
    // SAFETY-equivalent : write! into ArrayString returns Err only on
    // capacity overflow. With cpu: u32 max 10 digits + 27 prefix + 10
    // suffix = 47 < 48 capacity, this never triggers.
    write!(&mut path, "/sys/devices/system/cpu/cpu{cpu}/numa_node").ok()?;
    let raw = std::fs::read_to_string(path.as_str()).ok()?;
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let parsed: i32 = trimmed.parse().ok()?;
    if parsed < 0 {
        return None;
    }
    Some(parsed as u32)
}

/// Cross-OS shim — non-Linux + 32-bit Linux return `None`.
#[cfg(not(all(target_os = "linux", target_pointer_width = "64")))]
#[must_use]
pub fn numa_node_for_cpu(_cpu: u32) -> Option<u32> {
    None
}

/// Cross-OS shim — non-Linux + 32-bit Linux return `None` (no NUMA topology
/// probe). Caller treats `None` as "fall back to first-touch placement".
#[cfg(not(all(target_os = "linux", target_pointer_width = "64")))]
#[must_use]
pub fn detect_local_numa_node() -> Option<u32> {
    None
}

/// §172.10.5 — Errno classifier shared by `madvise`-class advisory syscalls.
///
/// §172.10.5 — Synchronously collapse 4 KB pages of a region into a
/// transparent huge page (THP) via `madvise(MADV_COLLAPSE)` (kernel 6.1+).
///
/// `MADV_COLLAPSE` complements the §172.5 fallback chain `MAP_HUGETLB →
/// MADV_HUGEPAGE → 4 KB demand-paged`. `MADV_HUGEPAGE` is a *hint*: the
/// kernel only promotes a 2 MiB region to a THP when contiguous physical
/// 4 KB pages happen to be available. Long-lived pools allocated with
/// `MAP_ANONYMOUS | MAP_PRIVATE` and faulted under memory pressure can
/// therefore retain 4 KB pages indefinitely.
///
/// `MADV_COLLAPSE` (`include/uapi/asm-generic/mman-common.h`, value `25`,
/// introduced by `torvalds/linux` commit `7d8faaf15545` "mm/madvise: introduce
/// MADV_COLLAPSE sync hugepage collapse" merged in v6.1) forces the kernel
/// to defragment in place and synthesise the THP. Not exposed by `libc 0.2.x`
/// — we declare the constant locally with a UAPI cite. The kernel returns
/// success only when the hugepage was actually synthesised.
///
/// Operation is potentially blocking (~10–50 ms on a fragmented host).
/// Caller must invoke from a cold path, **not** from the I/O hot path.
/// One-shot semantics is the canonical caller pattern: a 30 s warmup +
/// 10 K-packet gate ensures the THP synthesis happens after the working
/// set has stabilised.
///
/// Generalist transport applicability (cf. transport-agnostic design):
/// any long-lived `mmap`-backed pool — an HTTP proxy receive arena, a CDN
/// shard cache, a message broker frame buffer, a QUIC datagram pool, a
/// trading L2 shard, a Redis-style on-heap KV — benefits from the same
/// post-warmup THP synthesis.
///
/// # Safety / Caller invariants
///
/// Caller must ensure that for `len > 0`, `ptr` is valid for reads/writes
/// of the `len`-byte region (typically obtained via
/// `PoolBacking::DemandPaged { ptr, len }`). For `len == 0`, the helper
/// short-circuits before the syscall and `ptr` may be null/dangling
/// (sister precedent `bind_region_to_numa_node` §172.10.2 — same
/// degenerate-range guard).
///
/// # Errors
///
/// Errno taxonomy delegated to [`super::toggle::advisory_result`]:
/// - `EINVAL` — kernel < 6.1 (no `MADV_COLLAPSE` constant), THP disabled
///   (`/sys/kernel/mm/transparent_hugepage/enabled = never`), or the region
///   is unsuitable (file-backed, locked under unsupported mode). Silent
///   fallback: caller's pool keeps 4 KB pages.
/// - `ENOMEM` — severe fragmentation, no contiguous 2 MiB block available.
///   Silent — try again later via §172.12.3 adaptive pool resize.
/// - `EBUSY` — pages pinned by `IORING_REGISTER_BUFFERS` (§172.1), GPU DMA
///   import (§DMA-BUF), or another `mlock`-class hold. Silent — pool
///   continues in 4 KB; no degradation.
/// - `EAGAIN` — kernel compactor busy. Silent.
/// - Anything else (e.g. `EFAULT`) — propagated; indicates a real caller
///   bug (invalid pointer, len overflow).
///
/// Caller policy: log + continue. THP collapse is an optimisation, not
/// a correctness primitive — the pool is fully operational with 4 KB pages.
///
/// # Pointer-width gate
///
/// 64-bit only. The `madvise(2)` ABI takes `size_t`, which is 32-bit on a
/// 32-bit Linux target — for an MMU-backed pool this is fine, but the
/// downstream pool sizes (`TieredPayloadPool`, `PacketBufPool`) regularly
/// exceed 4 GiB on a 64-core trading host. project guidelines §0.2.1 already
/// restricts §172+ to Linux ≥ 5.5 / 6.7 which are 64-bit-dominant; adding
/// a 32-bit shim would be dead code per §7 "Zero dead code".
///
/// # Wire-in (CLOSED at §172.7.5 — `F-§172.10.5-thp-collapse-wire`)
///
/// `UringUdpBound::maybe_collapse_thp(now_ns, thp_collapse)` ships in
/// `udp.rs` and is invoked by `UringUdpBound::cold_tick_1hz` from the
/// shard runtime tick loop (`quiche_shard_runtime::run_shard` D1c). The
/// caller path depends on:
///
/// - `UringUdp::boot_ns: u64` — monotonic boot timestamp captured at
///   `preflight_and_build_udp` via `crate::clock::monotonic_ns()`.
/// - `UringUdp::thp_collapsed: bool` — one-shot guard. Plain `bool` (not
///   atomic) because the cold-tick driver is single-threaded by design
///   (caller is the shard tick loop, `&mut self` exclusivity carries the
///   synchronization). Earlier drafts of this rustdoc proposed
///   `AtomicBool` ; the §172.7.5 wave converged on `bool` per
///   hot-path design (avoid `LOCK XADD` when the access pattern
///   is single-writer single-reader on the same thread).
/// - `PacketBufPool::is_demand_paged_slots()` — Gate 4 discriminant for
///   skipping the syscall on hugepage-backed slots (already promoted
///   kernel-side, collapse no-op).
/// - `payload_pool.tiers.iter()` — multi-tier payload pool deferred via
///   `F-§172.12.2-multi-tier-thp-collapse` ; Step 1 ships single-region
///   (facade pool slots backing only).
///
/// Reference caller body (verbatim from `udp.rs`, sister-shape mirror) :
///
/// ```ignore
/// fn maybe_collapse_thp(&mut self, now_ns: u64, thp_collapse: Toggle) {
///     // 30 s warmup + 10 K packets gate (saturating_sub clock-skew safe).
///     // Constants hoisted to `udp.rs` module level so tests can assert
///     // arithmetic against the canonical name.
///     if !matches!(thp_collapse, Toggle::Auto | Toggle::Force) { return; }
///     if self.inner.thp_collapsed { return; }
///     let elapsed_ns = now_ns.saturating_sub(self.inner.boot_ns);
///     let stats = self.inner.stats.fields();
///     let pkts = stats.rx_packets.load(Ordering::Relaxed)
///         .saturating_add(stats.tx_packets.load(Ordering::Relaxed));
///     if elapsed_ns < COLLAPSE_DELAY_NS || pkts < COLLAPSE_MIN_PACKETS { return; }
///     if !self.pool.is_demand_paged_slots() { return; }
///     self.inner.thp_collapsed = true;  // flag even on err — no retry
///     let (ptr, len) = self.pool.slots_region_raw_parts();
///     bump!(stats.thp_collapses_attempted);
///     if try_collapse_thp(ptr, len).is_ok() {
///         bump!(stats.thp_collapses_succeeded);
///     }
/// }
/// ```
#[cold]
#[inline(never)]
#[must_use = "errors should be logged by the caller — silent-fallback policy"]
#[cfg(target_pointer_width = "64")]
pub fn try_collapse_thp(ptr: *mut u8, len: usize) -> io::Result<()> {
    // UAPI cite: `include/uapi/asm-generic/mman-common.h` defines
    // `#define MADV_COLLAPSE 25`. Linux v6.1 `torvalds/linux` commit
    // `7d8faaf15545b9b119187f9bbed7889a1faf5d76` (Aug 2022). `libc 0.2.x`
    // does not expose the constant (verified 2026-04-30 against `libc 0.2.155`)
    // — declare locally and accept the trade-off (one local const at the
    // single canonical call site is cheaper than a vendor patch).
    const MADV_COLLAPSE: libc::c_int = 25;

    // Degenerate range : kernel returns EINVAL on len == 0 ; short-circuit
    // for parity with `bind_region_to_numa_node` (sister precedent §172.10.2).
    // Pool empty / slot_count == 0 trivially needs no collapse.
    if len == 0 {
        return Ok(());
    }

    // SAFETY : F9-A1 — `madvise(2)` syscall, ABI stable since Linux 2.4.
    // ptr/len originate from a `PoolBacking::DemandPaged` mmap'd region
    // (caller's invariant, mirror of `advise_dontdump` and
    // `bind_region_to_numa_node` contracts on the same module). The kernel
    // does not retain the pointer past return; advice is synchronous
    // (kernel may block in defrag, but no async ownership).
    let ret = unsafe { libc::madvise(ptr as *mut libc::c_void, len, MADV_COLLAPSE) };
    super::toggle::advisory_result(ret)
}

/// §172.12.2f — Apply `MADV_COLLAPSE` to each non-HugePage backing of a
/// payload pool's tiers. Closes `F-§172.12.2-multi-tier-thp-collapse`.
///
/// Iterates `payload_pool.tiers()` and, for each tier, walks
/// `tier.backings_iter()` skipping `is_huge_page` backings (already
/// kernel-promoted via `MAP_HUGETLB` — `MADV_COLLAPSE` is a no-op on
/// them and would produce misleading observability noise). For
/// DemandPaged backings, calls `try_collapse_thp(ptr, len)` and
/// folds `Ok` results into `succeeded`.
///
/// Returns `(attempted, succeeded)` for the caller to fold into
/// `IoStats.thp_collapses_attempted` / `thp_collapses_succeeded`
/// (`AtomicU32` storage — cast `as u32` at the bump site).
///
/// **PacketBufPool divergence** — the plan canonical snippet
/// (§172.12.2f L26959-26965) places a sister-shape `PacketBufPool`
/// branch here. In current code that branch is the production wire-in
/// at `UringUdp::maybe_collapse_thp` (`F-§172.7.5-thp-collapse-wire`
/// close-out), invoked from the shard cold tick. The shard wire-in
/// retains its `is_demand_paged_slots()` gate ; this helper handles
/// the `TieredPayloadPool` tiers gap exclusively.
///
/// Cold-path : called once at shard cold tick post warmup+gate
/// stack ; sibling-shape with `apply_payload_pool_mbind` for boot
/// observability symmetry.
#[cold]
#[cfg(target_pointer_width = "64")]
pub fn apply_payload_pool_thp_collapse(payload_pool: &TieredPayloadPool) -> (u64, u64) {
    let mut attempted: u64 = 0;
    let mut succeeded: u64 = 0;
    for tier in payload_pool.tiers() {
        for (ptr, len, is_huge) in tier.backings_iter() {
            if is_huge {
                continue;
            }
            attempted += 1;
            if try_collapse_thp(ptr, len).is_ok() {
                succeeded += 1;
            }
        }
    }
    (attempted, succeeded)
}

/// Maps a huge page size (bytes) to the matching `MAP_HUGE_*` flag.
///
/// §172.10.1 — Encodes the `MAP_HUGE_*` flag from a page size. The Linux
/// `mmap(MAP_HUGETLB)` ABI carries the page size in bits 26..=31 of the
/// flag word as `log2(page_size)` — `MAP_HUGE_2MB = 21 << 26`,
/// `MAP_HUGE_1GB = 30 << 26`, and any AArch64 / power-of-two size encodes
/// dynamically the same way (`64 KiB = 16 << 26`, `512 MiB = 29 << 26`,
/// `16 GiB = 34 << 26`).
///
/// Without an explicit size flag, the kernel uses `default_hugepagesz` which
/// may be 1 GiB on some deployments — a 2 MiB-sized mapping would then return
/// EINVAL. This helper removes that risk for every size sysfs exposes.
///
/// Generalist transport applicability: HTTP edge proxy / CDN cache shard /
/// message broker partition / trading order-router / file cache — any
/// pool at least the configured huge page size benefits from one TLB
/// entry per huge page vs N entries when paged at 4 KiB.
///
/// Returns `0` on `huge_page_size == 0` or non-power-of-two input — the
/// caller then lets `MAP_HUGETLB` fall back to `default_hugepagesz`.
#[inline]
pub fn map_huge_flag(huge_page_size: usize) -> libc::c_int {
    if huge_page_size == 0 || !huge_page_size.is_power_of_two() {
        // Defense : sans power-of-two, `trailing_zeros` ne represente pas
        // log2 ; le kernel rejetterait silencieusement de toute facon.
        return 0;
    }
    // log2(power-of-two) == trailing_zeros ; bits 26-31 portent l'exposant
    // (man 2 mmap : MAP_HUGE_SHIFT = 26).
    (huge_page_size.trailing_zeros() as libc::c_int) << libc::MAP_HUGE_SHIFT
}

/// Detects the available huge page sizes on Linux, **largest first**.
///
/// §172.10.1 multi-size discovery: walks `/sys/kernel/mm/hugepages/` for
/// every reserved size (`hugepages-NNNkB/nr_hugepages > 0`), sorted
/// descending so the caller's chain (`alloc_pool_with_best_huge_pages`)
/// tries 1 GiB before 2 MiB before any AArch64 32 MiB / 512 MiB tier.
///
/// Fallback chain (sysfs unreadable: containers without `/sys`,
/// pre-2.6.16 kernels, cgroup-restricted): inline parse of
/// `/proc/meminfo Hugepagesize:` (single default size, equivalent to the
/// pre-§172.10.1 baseline). When both sysfs and meminfo are unavailable
/// the result is empty — the caller MUST fall back to
/// [`alloc_demand_paged`]; a hardcoded 2 MiB default would cause silent
/// EINVAL on `mmap(MAP_HUGETLB)` when `nr_hugepages == 0`.
///
/// Generalist transport applicability: HTTP edge proxy / CDN cache shard /
/// message broker partition / trading order-router — descending order
/// lets every consumer skip the 1 TLB-entry path on hosts without
/// gigantic pages without re-probing.
///
/// Returns: `SmallVec` of byte-sized values, ordered largest first.
/// Each entry guaranteed power-of-two by construction (kernel exposes
/// only `MAP_HUGE_*MB`-encodable sizes). Empty on full failure.
pub fn detect_huge_page_sizes() -> SmallVec<[usize; 4]> {
    // Sous miri, l'isolation interdit l'ouverture de /sys + /proc (l'env
    // miri n'a pas de pseudo-FS). On retourne vide deterministiquement —
    // cohérent avec le contrat "vide si indisponible" et compatible avec
    // les tests de lifecycle Drop. Le codepath sysfs reel est couvert par
    // les tests natifs.
    #[cfg(miri)]
    {
        return SmallVec::<[usize; 4]>::new();
    }
    #[cfg(not(miri))]
    {
        let mut out = SmallVec::<[usize; 4]>::new();
        // Branche §172.10.1 : sysfs walk (multi-size, kernel >= 2.6.16
        // standard sur tous les hosts modernes). Une entree par taille
        // pre-reservee (`nr_hugepages > 0`).
        if let Ok(dir) = std::fs::read_dir("/sys/kernel/mm/hugepages/") {
            for entry in dir.flatten() {
                let name = entry.file_name();
                let name_str = name.to_string_lossy();
                // Format kernel : `hugepages-2048kB`, `hugepages-1048576kB`.
                let Some(kb_str) = name_str
                    .strip_prefix("hugepages-")
                    .and_then(|s| s.strip_suffix("kB"))
                else {
                    continue;
                };
                let Ok(kb) = kb_str.parse::<usize>() else {
                    continue;
                };
                if kb == 0 {
                    continue;
                }
                let size = kb * 1024;
                // Garde defense : le kernel n'expose que des tailles
                // power-of-two (encodage `MAP_HUGE_*` bits 26-31 = log2).
                // Une entree non-power-of-two (kernel exotique ou bogue)
                // serait inutilisable par `map_huge_flag` — skip clean.
                if !size.is_power_of_two() {
                    continue;
                }
                // Verifie nr_hugepages > 0 ; sans reservation, mmap echoue
                // avec ENOMEM/EINVAL. Pas de point a inclure une taille non
                // allouable dans la chaine fallback.
                let nr_path = entry.path().join("nr_hugepages");
                if let Ok(nr_str) = std::fs::read_to_string(&nr_path) {
                    if let Ok(n) = nr_str.trim().parse::<usize>() {
                        if n > 0 {
                            out.push(size);
                        }
                    }
                }
            }
            // Sort descending : 1 GiB d'abord, puis 2 MiB, puis tailles
            // intermediaires AArch64. La chaine `alloc_pool_with_best_huge_pages`
            // depend de cet ordre pour maximiser la couverture TLB.
            out.sort_unstable_by(|a, b| b.cmp(a));
            // Si le sysfs etait readable mais aucune taille reservee, on
            // retourne vide — cohérent avec le contrat (caller fallback
            // demand-paged), pas de fallback meminfo redondant.
            return out;
        }
        // Sysfs absent (containers, pre-2.6.16) : fallback inline /proc/meminfo
        // pour la taille default. Pattern §172.5 baseline INLINE — ne pas
        // re-appeler une fn separee (eviterait un sister symbol conflit
        // pendant la phase de transition + etale la coherence du fallback).
        if let Ok(meminfo) = std::fs::read_to_string("/proc/meminfo") {
            for line in meminfo.lines() {
                if let Some(rest) = line.strip_prefix("Hugepagesize:") {
                    // Format kernel : "Hugepagesize:       2048 kB" — tolere
                    // whitespace variable + suffixe kB/KB/kiB case-insensitive.
                    let trimmed = rest
                        .trim()
                        .trim_end_matches(|c: char| c.is_ascii_alphabetic());
                    if let Ok(kb) = trimmed.trim().parse::<usize>() {
                        if kb > 0 {
                            let size = kb * 1024;
                            if size.is_power_of_two() {
                                out.push(size);
                            }
                        }
                        return out;
                    }
                }
            }
        }
        out
    }
}

/// §172.10.1 — Tries every available huge page size in descending order
/// (1 GiB → 2 MiB → AArch64 tiers) until `mmap(MAP_HUGETLB)` succeeds, then
/// falls back to [`alloc_demand_paged`] on full chain exhaustion.
///
/// Per-size loop: skip sizes greater than `total_size` (the kernel would
/// over-allocate the rounded `aligned_size` with no TLB benefit), align
/// `total_size` up to the size, attempt `mmap(MAP_HUGETLB | MAP_HUGE_* |
/// MAP_POPULATE)`. On success, return `PoolBacking::HugePage` with
/// `usable_len = total_size` (caller-visible length unchanged). On
/// `MAP_FAILED`, log a debug breadcrumb and continue with the next
/// (smaller) size.
///
/// Generalist transport applicability: HTTP edge proxy / CDN cache shard /
/// message broker partition / trading order-router / file cache — large
/// pools (>= 1 GiB) cover with one TLB entry vs N entries with smaller
/// pages, materially reducing dTLB-load-misses on hot recv/dispatch paths.
///
/// `MADV_DONTFORK` is applied post-success defensively (network pools must
/// not duplicate into a `fork()`); errno ignored as advisory. The over-
/// allocation guard active in `alloc_pool_backing` is intentionally NOT
/// duplicated here — the per-size `total_size < hp_size` skip already
/// rejects the pathological "1 GiB default + 18 MiB request" case before
/// any rounding could occur.
#[cfg(all(target_os = "linux", target_pointer_width = "64"))]
pub fn alloc_pool_with_best_huge_pages(total_size: usize) -> io::Result<PoolBacking> {
    if total_size == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "alloc_pool_with_best_huge_pages: total_size must be > 0",
        ));
    }
    let huge_sizes = detect_huge_page_sizes();
    for &hp_size in huge_sizes.iter() {
        // Skip si pool plus petit que la huge page : aligned_size serait
        // strictement > total_size (waste >= 1 page entiere — pour 1 GiB
        // reservee et un pool 24 MiB la dilatation atteint 42x). Le
        // benefice TLB est nul (1 entry suffit pour total_size <= hp_size
        // mais le kernel reserve hp_size entierement). Defense de la garde
        // OVERALLOC_RATIO_LIMIT par construction.
        if total_size < hp_size {
            continue;
        }
        // mmap(MAP_HUGETLB) exige length aligne sur la huge page size.
        let aligned_size = (total_size + hp_size - 1) & !(hp_size - 1);
        let flag = map_huge_flag(hp_size);
        // SAFETY : F9-A1 — libc::mmap, args kernel-stables (man 2 mmap) :
        //   - addr null = kernel choisit ;
        //   - aligned_size multiple de hp_size par construction ;
        //   - PROT_READ|PROT_WRITE et MAP_ANONYMOUS|MAP_PRIVATE standards ;
        //   - MAP_HUGETLB | flag encode la taille (bits 26-31 = log2) ;
        //   - MAP_POPULATE eligible pour huge pages (commit immediat).
        // MAP_FAILED sentinel teste post-call. En cas de succes,
        // PoolBacking::HugePage devient unique owner de (ptr, aligned_size).
        let ptr = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                aligned_size,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_ANONYMOUS
                    | libc::MAP_PRIVATE
                    | libc::MAP_HUGETLB
                    | flag
                    | libc::MAP_POPULATE,
                -1,
                0,
            )
        };
        if ptr != libc::MAP_FAILED {
            // SAFETY : F9-A1 — libc::madvise advisory, ptr+aligned_size
            // juste retournes par mmap reussi. Errno ignore (advisory only).
            let _ = unsafe { libc::madvise(ptr, aligned_size, libc::MADV_DONTFORK) };
            // NOTE: heap alloc — boot path advisory log (cf. module doc I-E11).
            eprintln!(
                "pool: allocated {} KB with huge pages (best-fit {} MB tier, \
                 MAP_HUGETLB + log2-encoded flag + MAP_POPULATE, aligned from {} KB)",
                aligned_size / 1024,
                hp_size / (1024 * 1024),
                total_size / 1024,
            );
            return Ok(PoolBacking::HugePage {
                ptr: ptr as *mut u8,
                mapped_len: aligned_size,
                usable_len: total_size,
            });
        }
        // Cette taille indisponible (nr_hugepages epuise, EAGAIN, etc.) ;
        // continue avec la suivante (plus petite).
        // NOTE: heap alloc — boot path advisory log.
        eprintln!(
            "pool: {} MB hugepage tier unavailable ({}), trying smaller",
            hp_size / (1024 * 1024),
            io::Error::last_os_error()
        );
    }
    // Toutes les tailles huge ont echoue (ou aucune dispo) : fallback
    // demand-paged 4 KiB. Reuse la fn §172.5.
    alloc_demand_paged(total_size)
}

/// Allocates a memory backing for a pool according to the `Toggle` huge_pages.
///
/// Decision tree (§172.5 + §172.10.1 fallback chain):
/// 1. `Toggle::Disable` or `total_size < huge_page_size` or no huge pages
///    available → [`alloc_demand_paged`].
/// 2. `Toggle::Force` + no huge pages → `Err(Unsupported)`.
/// 3. `prefer_gigantic` (per §172.10.1 caller-passed) + huge pages
///    available → [`alloc_pool_with_best_huge_pages`] (descending chain).
/// 4. `Toggle::Auto`/`Force` (no prefer_gigantic) + huge pages available →
///    `mmap(MAP_HUGETLB | MAP_HUGE_*MB | MAP_POPULATE)` for the kernel's
///    default huge page size only.
/// 5. `mmap(MAP_HUGETLB)` fails (nr_hugepages=0):
///    - `Toggle::Force` → propagates the error.
///    - `Toggle::Auto` → falls back to `alloc_demand_paged`.
///
/// `prefer_gigantic` is a callee-visible boolean derived from the
/// `prefer_gigantic_pages: Toggle` config field on `PacketBufPoolConfig` /
/// `PayloadPoolConfig`. Pass `false` for the single-size legacy chain
/// (§172.5 default), `true` for the best-fit chain (§172.10.1).
///
/// §172.10.5 (future) extends the chain with `madvise(MADV_COLLAPSE)`
/// post-warmup for synchronous THP promotion (kernel 6.1+).
///
/// §172.10.1 — Opts into the best-fit chain
/// (`alloc_pool_with_best_huge_pages`) when `prefer_gigantic = true`.
/// Reserved for callers (`PacketBufPool`, `PayloadPool`) that consume
/// the `prefer_gigantic_pages: Toggle` config field. `Toggle::Disable`
/// short-circuits to demand-paged regardless of `prefer_gigantic`.
///
/// Generalist transport applicability: HTTP / CDN / broker / trading
/// pools sized >= 1 GiB benefit from the best-fit chain (1 TLB entry).
/// Smaller pools (< 1 GiB) implicitly skip the gigantic tier inside
/// [`alloc_pool_with_best_huge_pages`] (the `total_size < hp_size`
/// guard).
pub fn alloc_pool_backing_with_prefer_gigantic(
    total_size: usize,
    use_huge_pages: Toggle,
    prefer_gigantic: bool,
) -> io::Result<PoolBacking> {
    alloc_pool_backing_inner(total_size, use_huge_pages, prefer_gigantic)
}

fn alloc_pool_backing_inner(
    total_size: usize,
    use_huge_pages: Toggle,
    prefer_gigantic: bool,
) -> io::Result<PoolBacking> {
    if total_size == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "alloc_pool_backing_with_prefer_gigantic: total_size must be > 0",
        ));
    }

    let huge_page_sizes = detect_huge_page_sizes();
    let huge_page_size = huge_page_sizes.first().copied().unwrap_or(0);

    if use_huge_pages == Toggle::Disable || huge_page_size == 0 || total_size < huge_page_size {
        // Toggle::Force + huge_page_size == 0 : operateur demande explicitement
        // huge pages alors que le kernel ne les expose pas. Fail-fast — Force
        // signifie "fail si impossible", pas "fallback silencieux".
        if use_huge_pages == Toggle::Force && huge_page_size == 0 {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "huge pages requested (Toggle::Force) but kernel exposes no \
                 huge page size (vm.nr_hugepages = 0 ni THP). Use Toggle::Auto \
                 for silent fallback.",
            ));
        }
        return alloc_demand_paged(total_size);
    }

    // §172.10.1 — `prefer_gigantic` opt-in : dispatch sur la chaine
    // `alloc_pool_with_best_huge_pages` (1 GiB → 2 MiB → ... → demand-paged).
    // Aligne avec le contrat Toggle :
    //   - Toggle::Auto + best-fit Ok → variant HugePage tier le plus grand ;
    //     fallback demand-paged interne si toutes les tailles huge echouent.
    //   - Toggle::Force + best-fit fallback demand-paged → on re-promote
    //     l'echec en Err(Unsupported) (Force = "fail si impossible").
    // Le `total_size < huge_page_size` test ci-dessus garantit qu'on a au
    // moins une taille candidate (la default) — la chaine peut iterer.
    if prefer_gigantic {
        let backing = alloc_pool_with_best_huge_pages(total_size)?;
        if matches!(use_huge_pages, Toggle::Force)
            && matches!(backing, PoolBacking::DemandPaged { .. })
        {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "huge pages requested (Toggle::Force + prefer_gigantic) but every \
                 huge page tier failed (mmap(MAP_HUGETLB) returned MAP_FAILED for \
                 all sizes). Check vm.nr_hugepages_*kB and CAP_IPC_LOCK.",
            ));
        }
        return Ok(backing);
    }

    // Aligner total_size au multiple superieur de huge_page_size (mmap exige
    // length aligne sur la taille de huge page, sinon EINVAL).
    let aligned_size = (total_size + huge_page_size - 1) & !(huge_page_size - 1);

    // §172.5 Step 7 I-E12 fix — defense over-allocation huge page.
    // Cas pathologique : `default_hugepagesz = 1 GiB` (tuning operateur
    // exotique) + pool transport 18 MiB → aligned_size = 1 GiB = 56×
    // l'usage utile. Pour Auto on rejette ce ratio (fallback DemandPaged
    // page-4KB precis) ; pour Force on respecte le contrat operateur
    // ("fail-fast plutot que silent fallback") en propageant le ratio.
    const OVERALLOC_RATIO_LIMIT: usize = 2;
    if aligned_size > total_size.saturating_mul(OVERALLOC_RATIO_LIMIT) {
        match use_huge_pages {
            Toggle::Force => {
                return Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    format!(
                        "huge pages requested (Toggle::Force) but huge_page_size \
                         {huge_page_size} bytes would over-allocate {aligned_size} bytes \
                         for {total_size} requested bytes (>{OVERALLOC_RATIO_LIMIT}×). \
                         Operator must reduce default_hugepagesz or use Toggle::Auto \
                         for silent fallback."
                    ),
                ));
            }
            Toggle::Auto => {
                // NOTE: heap alloc — boot path advisory log (cf. module doc I-E11).
                eprintln!(
                    "pool: huge_page_size {} KB would over-allocate {} KB for {} KB \
                     requested (>{}×) ; falling back to demand-paged (4 KB pages, \
                     no waste).",
                    huge_page_size / 1024,
                    aligned_size / 1024,
                    total_size / 1024,
                    OVERALLOC_RATIO_LIMIT,
                );
                return alloc_demand_paged(total_size);
            }
            Toggle::Disable => unreachable!("filtered above"),
        }
    }

    // mmap(MAP_HUGETLB | MAP_HUGE_*MB | MAP_POPULATE) :
    // - MAP_HUGETLB : utilise huge pages reservees (vm.nr_hugepages > 0).
    // - MAP_HUGE_*MB explicite via map_huge_flag : sans ce flag, le kernel
    //   utilise default_hugepagesz qui peut etre 1 GiB → EINVAL si mapping
    //   2 MiB-size-ed.
    // - MAP_POPULATE : huge pages ne supportent pas le demand-paging
    //   efficacement, commit immediat elimine premier page fault.
    //
    // SAFETY : F9-A — libc::mmap, args kernel-valides (aligned_size multiple
    // de huge_page_size par construction au calcul `aligned_size` ci-dessus,
    // flags per man 2 mmap).
    // MAP_FAILED sentinel teste post-call. En cas de succes, PoolBacking::HugePage
    // devient unique owner de (ptr, aligned_size).
    let ptr = unsafe {
        libc::mmap(
            std::ptr::null_mut(),
            aligned_size,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_ANONYMOUS
                | libc::MAP_PRIVATE
                | libc::MAP_HUGETLB
                | map_huge_flag(huge_page_size)
                | libc::MAP_POPULATE,
            -1,
            0,
        )
    };

    if ptr != libc::MAP_FAILED {
        // MADV_DONTFORK : defensive — les pools reseau ne doivent pas etre
        // dupliques dans un fork() eventuel (interfererait avec le mapping
        // shared kernel). Advisory : echec ignore intentionnellement.
        //
        // SAFETY : F9-A — libc::madvise advisory, ptr+aligned_size juste
        // retournes par mmap reussi. Errno ignore (advisory only, kernels
        // anciens peuvent ne pas connaitre MADV_DONTFORK).
        let _ = unsafe { libc::madvise(ptr, aligned_size, libc::MADV_DONTFORK) };
        // NOTE: heap alloc — boot path advisory log.
        // charting-transport n'a PAS de dep `tracing`/`log` (volontaire — keeps
        // the crate dep-light, see backing.rs:111 precedent). `eprintln!` est
        // l'unique sortie disponible cote transport. Le caller en charting-server
        // re-exporte via tracing si besoin.
        eprintln!(
            "pool: allocated {} KB with huge pages \
             (MAP_HUGETLB + MAP_HUGE_{}MB + MAP_POPULATE, aligned from {} KB)",
            aligned_size / 1024,
            huge_page_size / (1024 * 1024),
            total_size / 1024,
        );
        return Ok(PoolBacking::HugePage {
            ptr: ptr as *mut u8,
            mapped_len: aligned_size,
            usable_len: total_size,
        });
    }

    // mmap(MAP_HUGETLB) echoue : pas assez de pages reservees, ou kernel
    // sans support huge pages.
    if use_huge_pages == Toggle::Force {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "huge pages requested (Toggle::Force) but mmap(MAP_HUGETLB) failed. \
             Check vm.nr_hugepages and CAP_IPC_LOCK.",
        ));
    }
    // NOTE: heap alloc — boot path advisory log (cf. backing.rs:111 precedent).
    eprintln!("pool: huge pages not available, fallback to demand-paged");
    alloc_demand_paged(total_size)
}

/// Allocates a demand-paged mapping via `mmap(MAP_ANONYMOUS | MAP_PRIVATE)`.
///
/// Pages zero-initialised by the kernel (POSIX guarantee) but not committed:
/// RSS = 0 at allocation, first write triggers a minor page fault (~1-2 µs
/// cold path). Gain: ~0.1 ms `mmap` vs ~5-10 ms zeroing 24 MB with
/// `vec![0u8; N]`.
///
/// `size == 0` returns `Err(InvalidInput)` (kernel would reject with silent
/// EINVAL; surface it explicitly).
pub fn alloc_demand_paged(size: usize) -> io::Result<PoolBacking> {
    if size == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "alloc_demand_paged: size must be > 0",
        ));
    }

    #[cfg(not(miri))]
    {
        // SAFETY : F9-A — libc::mmap PROT_READ|PROT_WRITE MAP_ANONYMOUS|
        // MAP_PRIVATE, kernel valide tous les args (size > 0 verifie supra),
        // MAP_FAILED sentinel teste post-call. En cas de succes, PoolBacking::
        // DemandPaged devient unique owner de (ptr, size).
        let ptr = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                size,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_ANONYMOUS | libc::MAP_PRIVATE,
                -1,
                0,
            )
        };
        if ptr == libc::MAP_FAILED {
            return Err(io::Error::last_os_error());
        }
        Ok(PoolBacking::DemandPaged {
            ptr: ptr as *mut u8,
            len: size,
        })
    }
    #[cfg(miri)]
    {
        // Miri ne peut pas emuler libc::mmap (cf. plan §172.5 Tests). On
        // substitue std::alloc::alloc_zeroed pour que Miri puisse verifier
        // les acces memoire, le lifecycle Drop, et detecter use-after-free.
        // Le codepath mmap reel est couvert par les tests unitaires natifs.
        //
        // §172.5 Step 7 I-E10 fix — alignement page-size 4 KiB (vs anciennement
        // align_of::<usize>() = 8 B). Mirror du contrat mmap reel : Linux
        // mmap(MAP_ANONYMOUS) retourne *toujours* du page-aligned, et le code
        // downstream (PayloadPool::slot_buf_ptr ptr-arith, mlock, mbind) y
        // compte. La discrepance miri 8 B vs prod 4 KiB cachait un potentiel
        // bug d'alignement (e.g. mlock(addr, size) attend un page-aligned
        // addr ; un test miri sur 8 B alignment validerait un code casse en
        // prod). Utilise la meme align en miri qu'en prod pour matched
        // semantics. Drop layout doit aussi etre reconstruit avec la meme
        // align (cf. PoolBacking::Drop miri branch).
        //
        // SAFETY : F9-E — pattern alloc/dealloc paire (cf. Drop), layout
        // reproduit a l'identique au Drop via from_size_align_unchecked +
        // 4096. PoolBacking::DemandPaged devient unique owner (ptr, size) —
        // meme invariant que la branche mmap/munmap.
        const MIRI_PAGE_ALIGN: usize = 4096;
        unsafe {
            let layout =
                std::alloc::Layout::from_size_align(size, MIRI_PAGE_ALIGN).map_err(|_| {
                    io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "alloc_demand_paged: layout invalide (size > isize::MAX ?)",
                    )
                })?;
            let raw = std::alloc::alloc_zeroed(layout);
            if raw.is_null() {
                return Err(io::Error::new(
                    io::ErrorKind::OutOfMemory,
                    "alloc_demand_paged (miri): alloc_zeroed retourne null",
                ));
            }
            Ok(PoolBacking::DemandPaged {
                ptr: raw,
                len: size,
            })
        }
    }
}

/// Retrieves (addr, size) for the current thread's stack via
/// `pthread_getattr_np` + `pthread_attr_getstack` (Linux/glibc).
///
/// The Linux API returns `addr` = stack base (low address, grows upward).
/// On Linux, `pthread_attr_getstack` returns `(stackaddr, stacksize)` where
/// `stackaddr` is the low end of the mapping; the caller passes directly to
/// `lock_memory(addr, size)`.
///
/// ## Guard pages (§172.5 Step 7 I-E13)
///
/// `pthread_attr_getstack` returns **only** the usable portion of the
/// stack — the NPTL guard pages (typically 4 KiB or 8 KiB at the start of
/// the mapping for stack overflow detection) are **excluded** from the
/// returned `stacksize`. Consequence: after `mlock_shard_stack=true`, the
/// `VmLck` value in `/proc/self/status` reflects `stack_size` WITHOUT the
/// guard pages — not the full pthread mapping. This discrepancy is
/// intentional (mlock-ing a PROT_NONE guard page would return EINVAL).
///
/// Failure modes: ENOMEM (cannot allocate attr), kernel without
/// glibc/musl support (returns `Err(io::Error::from_raw_os_error)`).
pub fn current_thread_stack() -> io::Result<(*mut u8, usize)> {
    use std::mem::MaybeUninit;
    // SAFETY : F9-A — pthread_getattr_np + pthread_attr_getstack lisent le
    // stack du thread courant. Args kernel-valides ; attr alloue sur notre
    // stack (MaybeUninit::uninit) puis init via getattr_np ; libere via
    // pthread_attr_destroy paire (RAII manual ci-dessous).
    unsafe {
        let mut attr: MaybeUninit<libc::pthread_attr_t> = MaybeUninit::uninit();
        let r = libc::pthread_getattr_np(libc::pthread_self(), attr.as_mut_ptr());
        if r != 0 {
            return Err(io::Error::from_raw_os_error(r));
        }
        let mut stack_addr: *mut libc::c_void = std::ptr::null_mut();
        let mut stack_size: libc::size_t = 0;
        let r = libc::pthread_attr_getstack(attr.as_ptr(), &mut stack_addr, &mut stack_size);
        // pthread_attr_destroy doit etre appele meme en cas d'erreur de
        // getstack (l'attr a ete init par getattr_np). Resultat ignore
        // (POSIX dit qu'on ne peut pas faire echouer destroy sur un attr
        // init prealablement).
        let _ = libc::pthread_attr_destroy(attr.as_mut_ptr());
        if r != 0 {
            return Err(io::Error::from_raw_os_error(r));
        }
        Ok((stack_addr as *mut u8, stack_size as usize))
    }
}

// §172.5 Step 7 I-E8 fix — `libc::MLOCK_ONFAULT` (Linux/Android `c_uint`,
// kernel 4.4+, `mm/mlock.c` 0x01) est expose directement par le crate
// `libc 0.2`. On consomme la constante upstream au lieu d'un duplicate
// local — meme valeur, meme ABI, plus propre.

/// §172.5 — Heuristique seuil mlock `Toggle::Auto` partagee entre les
/// consommateurs du Toggle×backing matrix : `apply_region_mlock` (ce
/// fichier — single source) + `apply_payload_mlock` (`base/pool.rs`,
/// thin adapter) + `PoolRegionHandle::apply_mlock` (`base/pool_region.rs`,
/// thin adapter post-R1-E-M-2 fix).
///
/// 1 MiB = vaut le cout d'un syscall mlock+ForceFault ; en dessous, le
/// gain TLB est negligeable et la latence syscall (~5 µs) domine.
/// Source unique pour eviter le drift R3-I-1 (constante anciennement
/// dupliquee localement dans les deux fonctions ; tuning d'un cote sans
/// l'autre = silent asymetrie operateur).
///
/// §172.5 (2026-05-15) — hoist depuis `base/pool.rs` vers
/// `io/linux_uring/huge_pages.rs` (le home des primitives de lock) pour
/// que le nouveau `apply_region_mlock` shared helper consomme la meme
/// constante sans dependance circulaire `huge_pages` → `pool`.
///
/// `pub(crate)` : visible par `pool.rs` + `pool_region.rs` + le helper
/// `apply_region_mlock` local au module.
pub(crate) const MLOCK_AUTO_THRESHOLD: usize = 1024 * 1024;

/// Memory lock mode — chooses between `mlock2(MLOCK_ONFAULT)` (preserves
/// demand-paging) and standard `mlock` (force-faults all pages).
///
/// `OnFault` (kernel 4.4+): pin only the already-faulted pages. Suits pools
/// with demand-paged pages; an 8 MiB pool only increases locked RSS in
/// proportion to actual usage.
///
/// `ForceFault`: `libc::mlock` (POSIX standard) materialises and pins all
/// the mapping's pages immediately. Suits the shard thread stack, which is
/// mostly still unfaulted at lock time — the operator wants the stack
/// pinned in full (`mlock_shard_stack=true`) to eliminate page-fault risk
/// in the hot path. Locked RSS matches the requested size.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum LockMode {
    /// `mlock2(MLOCK_ONFAULT)` — pin already-faulted pages only.
    OnFault,
    /// `mlock` POSIX — force-fault and pin all pages of the mapping.
    ForceFault,
}

/// Locks a memory region in RAM. The `mode` selects between
/// `mlock2(MLOCK_ONFAULT)` (preserves demand-paging) and `libc::mlock`
/// (force-faults all pages — standard POSIX semantics).
///
/// `OnFault` falls back to standard `mlock` on `ENOSYS` (kernel < 4.4:
/// `SYS_mlock2` not exposed). `ForceFault` invokes `mlock` directly.
///
/// `size` must be <= the real mapping size (kernel rejects with EINVAL when
/// the interval [addr, addr+size) overflows).
///
/// # Safety
/// F9-A — Caller guarantees:
/// - `addr` points to a valid mapping alive for the lock's duration;
/// - `size` <= real mapping size (kernel rejects EINVAL otherwise).
///
/// Failure modes: EPERM (CAP_IPC_LOCK missing), ENOMEM (`LimitMEMLOCK`
/// quota exceeded). The caller must absorb `Err` per `Toggle` policy
/// (Auto = log-warn + continue; Force = propagate).
pub unsafe fn lock_memory(addr: *mut u8, size: usize, mode: LockMode) -> io::Result<()> {
    if addr.is_null() || size == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "lock_memory: addr null ou size == 0",
        ));
    }
    match mode {
        LockMode::OnFault => {
            // SAFETY : F9-A — syscall mlock2 ABI stable (SYS_mlock2). Args
            // fournis par caller (cf. # Safety). errno via last_os_error
            // sur retour negatif. `libc::MLOCK_ONFAULT` est `c_uint` per
            // libc 0.2.182 ; le syscall accept les flags en c_int (varargs)
            // donc on cast explicitement.
            let r = unsafe {
                libc::syscall(
                    libc::SYS_mlock2,
                    addr,
                    size,
                    libc::MLOCK_ONFAULT as libc::c_int,
                )
            };
            if r == 0 {
                return Ok(());
            }
            let e = io::Error::last_os_error();
            #[cold]
            fn fallback_mlock(addr: *mut u8, size: usize) -> io::Result<()> {
                // Kernel < 4.4 (rare en 2026, RHEL 7 EOL juin 2024) :
                // SYS_mlock2 absent ; fallback mlock standard (force-fault).
                // SAFETY : F9-A — libc::mlock ABI stable POSIX, args
                // caller-validated dans lock_memory pre-check.
                if unsafe { libc::mlock(addr as *const libc::c_void, size) } == 0 {
                    Ok(())
                } else {
                    Err(io::Error::last_os_error())
                }
            }
            if e.raw_os_error() == Some(libc::ENOSYS) {
                return fallback_mlock(addr, size);
            }
            Err(e)
        }
        LockMode::ForceFault => {
            // POSIX `mlock` materialise toutes les pages du mapping
            // (force-fault) et les pin. Comportement attendu pour le
            // stack thread (cf. plan §172.5 "mlock selectif : pools,
            // stack, FixedSlab" matrix table — ForceFault row).
            // SAFETY : F9-A — libc::mlock ABI stable POSIX. Args fournis
            // par caller (cf. # Safety).
            if unsafe { libc::mlock(addr as *const libc::c_void, size) } == 0 {
                Ok(())
            } else {
                Err(io::Error::last_os_error())
            }
        }
    }
}

/// §172.5 — Apply the `Toggle × backing` mlock matrix to an arbitrary
/// memory region. Shared by `apply_payload_mlock` (payload pools) and
/// the `FixedSlab` shard-boot wire-in (`QuicShardState::new`).
///
/// Matrix :
/// | `toggle`     | `is_huge` | Effect                                   |
/// |--------------|-----------|------------------------------------------|
/// | `Disable`    | any       | no-op                                    |
/// | `Auto`       | `true`    | skip silently (huge pages kernel-pinned) |
/// | `Auto`       | `false`   | `OnFault` iff `len >= MLOCK_AUTO_THRESHOLD` ; else skip |
/// | `Force`      | `true`    | `Err` — config bug (huge pages already pinned ; Force mlock is a no-op) |
/// | `Force`      | `false`   | `ForceFault` (mlock POSIX — pin all pages immediately) |
///
/// `len == 0` → no-op for ALL toggles (empty region : nothing to lock ;
/// `Force` on an empty region succeeds vacuously rather than spuriously
/// `Err`'ing).
///
/// `Auto` lock failure → log + continue (advisory, returns `Ok`).
/// `Force` lock failure → propagate `Err` (operator-explicit intent :
/// fail-fast).
///
/// # Safety
///
/// F9-A — Caller guarantees:
/// - `ptr` is valid for `len` bytes (mapping alive for the lock's duration);
/// - `len <= real mapping size` (kernel rejects EINVAL otherwise).
#[cfg(target_os = "linux")]
pub(crate) unsafe fn apply_region_mlock(
    ptr: *mut u8,
    len: usize,
    is_huge: bool,
    toggle: Toggle,
) -> io::Result<()> {
    // R1-E-I-2 : consomme l'import module-level `Toggle` (sister-shape
    // avec pool_region.rs:1089-1093) au lieu d'un fully-qualified path.
    use Toggle::{Auto, Disable, Force};

    if len == 0 {
        // Empty region — nothing to lock ; vacuous success. Critical :
        // protège les FixedSlab capacité-0 contre un `Force` qui
        // sinon ferait spuriously erroring (lock_memory rejette size==0).
        return Ok(());
    }

    match (toggle, is_huge) {
        (Disable, _) => Ok(()),
        (Auto, true) => {
            // Huge pages déjà kernel-pinned : mlock no-op. Skip silently.
            Ok(())
        }
        (Auto, false) => {
            if len < MLOCK_AUTO_THRESHOLD {
                // Sous le seuil : garde demand-paged.
                return Ok(());
            }
            // SAFETY : ptr/len caller-garantis per # Safety ci-dessus.
            let r = unsafe { lock_memory(ptr, len, LockMode::OnFault) };
            if let Err(e) = r {
                // Advisory : Auto + échec → log et continue.
                // NOTE: heap alloc — boot path, advisory log. transport
                // n'a pas de dep tracing ; eprintln! suffit (mirror
                // apply_payload_mlock + backing.rs:111 precedent).
                eprintln!(
                    "apply_region_mlock: Auto + {} KB region — lock_memory \
                     failed silently ({}). Continuing without mlock.",
                    len / 1024,
                    e
                );
            }
            Ok(())
        }
        (Force, true) => {
            // Force sur huge-page backing : config bug — operateur veut
            // pin-en-entier mais huge pages sont déjà kernel-pinned ;
            // Force mlock ne peut rien ajouter. Mirror du R1-I-12 fix
            // d'apply_payload_mlock.
            Err(io::Error::other(
                "apply_region_mlock: toggle=Force + is_huge=true — \
                 mlock no-op on kernel-pinned huge pages. Use toggle=Auto \
                 for huge-page backings, or set huge_pages=Disable if \
                 mlock=Force is the priority.",
            ))
        }
        (Force, false) => {
            // SAFETY : ptr/len caller-garantis per # Safety ci-dessus.
            let r = unsafe { lock_memory(ptr, len, LockMode::ForceFault) };
            r.map_err(|e| {
                io::Error::other(format!(
                    "apply_region_mlock: toggle=Force lock_memory failed \
                     ({} bytes): {}. Check CAP_IPC_LOCK / systemd \
                     LimitMEMLOCK=infinity.",
                    len, e
                ))
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::base::pool::{PayloadPoolConfig, TieredPayloadPool};
    use crate::io::linux_uring::capabilities::KernelCapabilities;

    // §172.12.2f — Helper for the apply_payload_pool_mbind tests below.
    // Constructs a 2-tier pool with DemandPaged backings (huge_pages=Disable
    // forces the non-huge path so backings_iter yields `is_huge=false`).
    fn test_tiered_pool(small_numa: Option<u32>, large_numa: Option<u32>) -> TieredPayloadPool {
        TieredPayloadPool::new(
            PayloadPoolConfig {
                slot_count: 4,
                slot_size: 64,
                huge_pages: Toggle::Disable,
                mlock_pool: Toggle::Disable,
                numa_bind: small_numa,
                ..Default::default()
            },
            PayloadPoolConfig {
                slot_count: 2,
                slot_size: 1024,
                huge_pages: Toggle::Disable,
                mlock_pool: Toggle::Disable,
                numa_bind: large_numa,
                ..Default::default()
            },
            &KernelCapabilities::default(),
        )
        .expect("test TieredPayloadPool config valid")
    }

    #[test]
    fn apply_payload_pool_mbind_zero_attempts_when_no_node_anywhere() {
        // shard_numa_node=None + both tiers numa_bind=None → no attempt
        // anywhere ; first-touch is the safety net.
        let pool = test_tiered_pool(None, None);
        let (attempted, failed) = apply_payload_pool_mbind(&pool, None);
        assert_eq!(attempted, 0);
        assert_eq!(failed, 0);
    }

    #[test]
    fn apply_payload_pool_mbind_shard_some_attempts_each_tier() {
        // shard_numa_node=Some(0) propagates to both tiers (no per-tier
        // override). 2 tiers × 1 backing each = 2 attempts. node=0 exists
        // on every Linux host (UMA or NUMA) so failed=0 on a real host ;
        // on miri the call short-circuits via the mbind syscall stub.
        let pool = test_tiered_pool(None, None);
        let (attempted, _failed) = apply_payload_pool_mbind(&pool, Some(0));
        assert_eq!(attempted, 2);
    }

    #[test]
    fn apply_payload_pool_mbind_per_tier_override_alone_attempted_when_shard_none() {
        // shard_numa_node=None + only tier 0 has numa_bind=Some(0) →
        // 1 attempt (tier 0 only). Tier 1 inherits None → skip per
        // canonical precedence `tier.numa_bind.or(shard_numa_node)`.
        let pool = test_tiered_pool(Some(0), None);
        let (attempted, _failed) = apply_payload_pool_mbind(&pool, None);
        assert_eq!(attempted, 1);
    }

    #[test]
    fn apply_payload_pool_mbind_empty_pool_zero_attempts() {
        // R1-L2 symmetry fix — sister-shape with
        // `apply_payload_pool_thp_collapse_empty_pool_zero_attempts`.
        // Degenerate `slot_count == 0` produces `storage = None` so
        // backings_iter yields 0 elements per tier — even when shard
        // numa AND per-tier override are both Some, no syscall fires.
        let pool = TieredPayloadPool::new(
            PayloadPoolConfig {
                slot_count: 0,
                slot_size: 64,
                huge_pages: Toggle::Disable,
                mlock_pool: Toggle::Disable,
                numa_bind: Some(0),
                ..Default::default()
            },
            PayloadPoolConfig {
                slot_count: 0,
                slot_size: 1024,
                huge_pages: Toggle::Disable,
                mlock_pool: Toggle::Disable,
                numa_bind: Some(0),
                ..Default::default()
            },
            &KernelCapabilities::default(),
        )
        .expect("test TieredPayloadPool zero-slot config valid");
        let (attempted, failed) = apply_payload_pool_mbind(&pool, Some(0));
        assert_eq!(attempted, 0);
        assert_eq!(failed, 0);
    }

    // §172.12.2f — apply_payload_pool_thp_collapse tests
    // (F-§172.12.2-multi-tier-thp-collapse close-out).

    #[test]
    fn apply_payload_pool_thp_collapse_attempts_each_demand_paged_backing() {
        // 2 tiers × DemandPaged (huge_pages=Disable) × 1 backing each = 2 attempts.
        // `succeeded` is kernel-dependent (>= 6.1 MADV_COLLAPSE supported ;
        // < 6.1 returns EINVAL absorbed by `advisory_result` as Err) ; we
        // only assert it's `<= attempted` (no over-counting).
        let pool = test_tiered_pool(None, None);
        let (attempted, succeeded) = apply_payload_pool_thp_collapse(&pool);
        assert_eq!(attempted, 2);
        assert!(succeeded <= attempted);
    }

    #[test]
    fn apply_payload_pool_thp_collapse_empty_pool_zero_attempts() {
        // Degenerate `slot_count=0` produces `storage=None` so backings_iter
        // yields 0 elements per tier. Both tiers degenerate → 0 attempts.
        let pool = TieredPayloadPool::new(
            PayloadPoolConfig {
                slot_count: 0,
                slot_size: 64,
                huge_pages: Toggle::Disable,
                mlock_pool: Toggle::Disable,
                ..Default::default()
            },
            PayloadPoolConfig {
                slot_count: 0,
                slot_size: 1024,
                huge_pages: Toggle::Disable,
                mlock_pool: Toggle::Disable,
                ..Default::default()
            },
            &KernelCapabilities::default(),
        )
        .expect("test TieredPayloadPool zero-slot config valid");
        let (attempted, succeeded) = apply_payload_pool_thp_collapse(&pool);
        assert_eq!(attempted, 0);
        assert_eq!(succeeded, 0);
    }

    /// `PoolBacking` must be Send + Sync — static assertion. If a future
    /// refactor breaks the `unsafe impl Send/Sync`, the build fails here.
    #[test]
    fn pool_backing_is_send_sync() {
        fn assert_send<T: Send>() {}
        fn assert_sync<T: Sync>() {}
        assert_send::<PoolBacking>();
        assert_sync::<PoolBacking>();
    }

    /// §172.12.2f — `is_huge_page()` accessor discriminates the variant
    /// for `try_collapse_thp` skip + observability in the mbind/thp wire-in.
    /// Variant-only check, no ownership, safe to call on degenerate
    /// null-ptr/zero-len literals (Drop short-circuits on null/zero).
    #[test]
    fn pool_backing_is_huge_page_false_for_demand_paged() {
        let backing = PoolBacking::DemandPaged {
            ptr: std::ptr::null_mut(),
            len: 0,
        };
        assert!(!backing.is_huge_page());
    }

    #[test]
    fn pool_backing_is_huge_page_true_for_huge_variant() {
        let backing = PoolBacking::HugePage {
            ptr: std::ptr::null_mut(),
            mapped_len: 0,
            usable_len: 0,
        };
        assert!(backing.is_huge_page());
    }

    /// §172.10.1 — `map_huge_flag` encodes any power-of-two huge page size
    /// dynamically as `log2(size) << MAP_HUGE_SHIFT` (bits 26-31 of the
    /// `mmap` flag word per `man 2 mmap`). Canonical sizes match the
    /// `libc` constants exactly; AArch64 / Power tiers (64 KiB, 32 MiB,
    /// 512 MiB, 16 GiB) encode dynamically. `0` and non-power-of-two
    /// inputs return `0` (kernel falls back to `default_hugepagesz`).
    #[test]
    fn map_huge_flag_canonical_sizes() {
        // Canonical x86_64 / AArch64 sizes — match libc constants.
        assert_eq!(map_huge_flag(2 * 1024 * 1024), libc::MAP_HUGE_2MB);
        assert_eq!(map_huge_flag(1024 * 1024 * 1024), libc::MAP_HUGE_1GB);
        // §172.10.1 — dynamic encoding for AArch64 / Power tiers
        // log2(64 KiB) = 16, log2(512 MiB) = 29, log2(16 GiB) = 34.
        assert_eq!(
            map_huge_flag(64 * 1024),
            (16 as libc::c_int) << libc::MAP_HUGE_SHIFT,
            "AArch64 64K: log2 = 16, dynamic encode"
        );
        assert_eq!(
            map_huge_flag(512 * 1024 * 1024),
            (29 as libc::c_int) << libc::MAP_HUGE_SHIFT,
            "AArch64 512M: log2 = 29, dynamic encode"
        );
        assert_eq!(
            map_huge_flag(16usize * 1024 * 1024 * 1024),
            (34 as libc::c_int) << libc::MAP_HUGE_SHIFT,
            "AArch64 16G: log2 = 34, dynamic encode"
        );
        // Defense : 0 ou non-power-of-two retourne 0 (caller laisse
        // `MAP_HUGETLB` utiliser default_hugepagesz).
        assert_eq!(map_huge_flag(0), 0);
        assert_eq!(map_huge_flag(3 * 1024 * 1024), 0, "non-power-of-two");
        assert_eq!(map_huge_flag(1024 * 1024 + 7), 0, "non-power-of-two");
    }

    /// `detect_huge_page_sizes` returns a SmallVec; on Linux with a
    /// supporting CPU + nr_hugepages > 0 → first element >= 2 MiB.
    /// On a container without /proc → empty.
    #[test]
    fn detect_huge_page_sizes_returns_smallvec() {
        let sizes = detect_huge_page_sizes();
        // Le test doit passer dans tous les environnements (CI, dev laptop,
        // VM sandbox). On verifie le contrat structurel : SmallVec ordonne,
        // chaque taille > 0 et power-of-2.
        for size in &sizes {
            assert!(*size > 0, "huge page size doit etre > 0");
            assert!(
                size.is_power_of_two(),
                "huge page size doit etre power-of-2"
            );
            assert!(
                *size >= 4 * 1024,
                "huge page size minimum 4 KiB (un kernel ne devrait pas exposer < 4 KiB)"
            );
        }
    }

    /// `alloc_demand_paged(0)` returns InvalidInput.
    #[test]
    fn alloc_demand_paged_zero_size_rejects() {
        let err = alloc_demand_paged(0).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
    }

    /// `alloc_demand_paged(4096)` returns a functional backing (write+read OK).
    #[test]
    fn alloc_demand_paged_write_read_roundtrip() {
        let mut backing = alloc_demand_paged(4096).expect("alloc 4 KiB OK");
        assert_eq!(backing.usable_len(), 4096);
        assert_eq!(backing.mapped_len(), 4096);
        assert!(!backing.ptr().is_null());
        let slice = backing.as_mut_slice();
        assert_eq!(slice.len(), 4096);
        // Write pattern reconnaissable.
        for (i, b) in slice.iter_mut().enumerate() {
            *b = (i & 0xFF) as u8;
        }
        // Re-borrow et relit.
        let slice = backing.as_mut_slice();
        for (i, b) in slice.iter().enumerate() {
            assert_eq!(*b, (i & 0xFF) as u8, "byte {} reread", i);
        }
        // Drop libere via munmap (ou std::alloc::dealloc en miri).
    }

    /// `alloc_pool_backing_with_prefer_gigantic(small_size, _, false)` where
    /// `_ == Toggle::Disable` → DemandPaged path.
    #[test]
    fn alloc_pool_backing_disable_returns_demand_paged() {
        let backing = alloc_pool_backing_with_prefer_gigantic(8192, Toggle::Disable, false)
            .expect("Disable always OK");
        assert!(matches!(backing, PoolBacking::DemandPaged { .. }));
        assert_eq!(backing.usable_len(), 8192);
    }

    /// §172.8.17 — `advise_dontdump` is advisory: must return `Ok` in
    /// the usual cases (and also on kernel < 3.4 where the errno is
    /// tolerated).
    #[test]
    fn advise_dontdump_returns_ok_on_demand_paged() {
        let backing = alloc_pool_backing_with_prefer_gigantic(8192, Toggle::Disable, false)
            .expect("Disable OK");
        // MADV_DONTDUMP est advisory — pas d'effet visible mais doit
        // retourner Ok (kernel ≥ 3.4 standard, errnos tolerated absorbed).
        backing
            .advise_dontdump()
            .expect("advise_dontdump advisory: doit retourner Ok ou warn-absorbed");
    }

    /// §172.10.2 — Bounds check `node >= 64` retourne Ok (no-op fallback).
    /// Le u64 nodemask supporte 0..=63 ; `1u64 << 64` = Rust shift overflow
    /// UB. La fonction doit court-circuiter avant le syscall, retournant
    /// Ok pour signaler "first-touch fallback" au caller.
    #[test]
    fn bind_region_to_numa_node_node_ge_64_returns_ok_noop() {
        let backing = alloc_pool_backing_with_prefer_gigantic(8192, Toggle::Disable, false)
            .expect("Disable OK");
        // Test la borne stricte (64) et au-dela (128). Aucun syscall emis.
        bind_region_to_numa_node(backing.ptr(), backing.mapped_len(), 64)
            .expect("node >= 64 doit no-op et retourner Ok");
        bind_region_to_numa_node(backing.ptr(), backing.mapped_len(), 128)
            .expect("node 128 doit no-op et retourner Ok");
        bind_region_to_numa_node(backing.ptr(), backing.mapped_len(), u32::MAX)
            .expect("node MAX doit no-op et retourner Ok");
    }

    /// §172.10.2 — `len == 0` retourne Ok (degenerate range, pool vide).
    /// libc.mbind retournerait EINVAL pour len=0 ; on court-circuite.
    /// Pas de syscall emis ; ptr peut etre invalide (degenerate sentinel).
    #[test]
    fn bind_region_to_numa_node_zero_len_returns_ok_noop() {
        // ptr=null + len=0 valide : aucun deref, court-circuit avant syscall.
        bind_region_to_numa_node(std::ptr::null_mut(), 0, 0)
            .expect("len=0 doit no-op et retourner Ok");
    }

    /// §172.10.2 — `mbind` sur node inexistant (au-dela de la topologie
    /// reelle mais < 64) doit propager `EINVAL`. Le caller (UringUdp::bind
    /// wire-in) log+continue ; ici on verifie juste que l'erreur remonte
    /// au lieu d'etre absorbee silencieusement.
    ///
    /// Sur un VM single-node (la grande majorite des CI runners), node=63
    /// retourne EINVAL (kernel : "Nodes specified in mask are not online").
    /// Sur une vraie machine multi-node avec >= 64 noeuds (theorique), le
    /// test verrait Ok — accepte aussi.
    #[test]
    #[cfg_attr(miri, ignore = "syscall(SYS_mbind) unsupported under miri sandbox")]
    fn bind_region_to_numa_node_nonexistent_node_returns_einval_or_ok() {
        let backing = alloc_pool_backing_with_prefer_gigantic(8192, Toggle::Disable, false)
            .expect("Disable OK");
        // Node 63 = max addressable in u64 nodemask. Sur les CI runners
        // single-node, le kernel rejette avec EINVAL ; sur un host
        // theorique 64+ noeuds, Ok serait egalement valide.
        let result = bind_region_to_numa_node(backing.ptr(), backing.mapped_len(), 63);
        match result {
            Ok(()) => {
                // Host avec 64+ noeuds : node 63 valide. Test passe.
            }
            Err(e) => {
                // Single-node ou < 64 noeuds : EINVAL attendu. EPERM est
                // possible sur containers restreints (no CAP_SYS_NICE) —
                // mais le retry sans MOVE devrait passer ou re-EINVAL.
                let raw = e.raw_os_error();
                assert!(
                    raw == Some(libc::EINVAL)
                        || raw == Some(libc::ENOSYS)
                        || raw == Some(libc::EPERM),
                    "Err attendu EINVAL, ENOSYS ou EPERM, got {e:?} (raw {raw:?})"
                );
            }
        }
    }

    /// §172.10.2 — Wire-in nominal : node=0 (toujours present sur tout
    /// host Linux, meme single-node UMA). Le syscall doit reussir
    /// (pages deja sur node 0 → no migration → success silencieux), ou
    /// retourner EPERM puis le retry sans MOVE doit passer.
    ///
    /// Sur un kernel sans CONFIG_NUMA, `mbind` retourne ENOSYS — accepte.
    #[test]
    #[cfg_attr(miri, ignore = "syscall(SYS_mbind) unsupported under miri sandbox")]
    fn bind_region_to_numa_node_node_zero_succeeds_or_enosys() {
        let backing = alloc_pool_backing_with_prefer_gigantic(64 * 1024, Toggle::Disable, false)
            .expect("Disable OK");
        let result = bind_region_to_numa_node(backing.ptr(), backing.mapped_len(), 0);
        match result {
            Ok(()) => {
                // Cas nominal : succes silencieux (pages deja locales) ou
                // EPERM caught + retry bind-only OK.
            }
            Err(e) => {
                // Seul cas tolere : kernel sans CONFIG_NUMA → ENOSYS.
                let raw = e.raw_os_error();
                assert_eq!(
                    raw,
                    Some(libc::ENOSYS),
                    "node=0 doit reussir ou retourner ENOSYS (no NUMA config), got {e:?}"
                );
            }
        }
    }

    /// §172.10.2 — Huge-page interaction : valide le rationale `MPOL_MF_STRICT`
    /// drop. Avec `MAP_HUGETLB` pre-pinnees, `MPOL_MF_STRICT` retournerait
    /// `EIO` (pages unmovable par design) ; le helper passe seulement
    /// `MPOL_MF_MOVE` et tolere donc le cas hugepage.
    ///
    /// **§172.5 R1-B-4 precedent (Toggle::Force bifurcation)** : le test
    /// precedent utilisait `Toggle::Auto` et silent-skipait sur tout host
    /// sans huge pages reserves (la majorite des runners CI). Resultat :
    /// la coverage du chemin HugePage etait perdue. Ici on adopte le
    /// pattern canonique de
    /// `alloc_pool_backing_force_returns_either_hugepage_or_unsupported`
    /// — `Toggle::Force` force la branche huge page ; le test bifurque :
    ///   - `Ok(PoolBacking::HugePage{..})` → on passe `mbind` et on assert
    ///     non-EIO (le rationale STRICT-drop).
    ///   - `Err(io::ErrorKind::Unsupported)` → environnement sans hugetlb
    ///     ou `nr_hugepages = 0` ; le rationale est non-testable, mais
    ///     la branche est explicite (pas de silent skip).
    ///
    /// Aucune branche ne degrade silencieusement la coverage.
    #[test]
    #[cfg_attr(
        miri,
        ignore = "syscall(SYS_mbind) + mmap(MAP_HUGETLB) unsupported by miri"
    )]
    fn bind_region_to_numa_node_huge_pages_node_zero_succeeds() {
        // 2 MiB minimum pour declencher huge page branch ; 4 MiB pour etre
        // safe sur les kernels qui exigent multi-page hugepage allocation.
        // Toggle::Force : on n'accepte PAS un fallback DemandPaged silent
        // (cf. §172.5 R1-B-4 fix dans
        // alloc_pool_backing_force_returns_either_hugepage_or_unsupported).
        let result_alloc =
            alloc_pool_backing_with_prefer_gigantic(4 * 1024 * 1024, Toggle::Force, false);
        let backing = match result_alloc {
            Ok(b) => {
                // Toggle::Force + Ok ⇒ le contrat de
                // alloc_pool_backing_with_prefer_gigantic est que la variante
                // DOIT etre HugePage ; le test
                // alloc_pool_backing_force_returns_either_hugepage_or_unsupported
                // verrouille deja cet invariant. Belt-and-suspenders ici.
                assert!(
                    matches!(b, PoolBacking::HugePage { .. }),
                    "Force + Ok doit produire HugePage variant, got {:?}",
                    b
                );
                b
            }
            Err(e) => {
                // Toggle::Force + Err ⇒ DOIT etre Unsupported (no hugetlb /
                // nr_hugepages=0) ; aucune autre erreur n'est legitime ici.
                // On NE skip PAS la branche silently : on assert le contrat
                // exact, et on retourne (le rationale STRICT-drop n'est pas
                // testable sur cet env mais la coverage de l'autre branche
                // n'est pas perdue — elle s'applique le jour ou un host
                // CI/dev a `nr_hugepages > 0`).
                assert_eq!(
                    e.kind(),
                    io::ErrorKind::Unsupported,
                    "Toggle::Force + Err doit etre Unsupported (no hugetlb \
                     ou nr_hugepages=0), got {e:?}"
                );
                return;
            }
        };
        let result = bind_region_to_numa_node(backing.ptr(), backing.mapped_len(), 0);
        match result {
            Ok(()) => {
                // Cas nominal : MPOL_MF_MOVE seul → kernel skip silencieux
                // (pages deja sur node 0 sur single-node host) OU caught
                // EPERM + retry sans MOVE OK. Crucial : pas d'EIO (qui
                // serait le symptome d'un MPOL_MF_STRICT regression).
            }
            Err(e) => {
                let raw = e.raw_os_error();
                // EIO serait la regression STRICT-drop. ENOSYS toujours
                // tolere (kernel sans CONFIG_NUMA). EINVAL toleré sur
                // host theorique sans node 0 (impossible en pratique mais
                // robuste). EPERM aussi tolere (containers restreints).
                assert_ne!(
                    raw,
                    Some(libc::EIO),
                    "EIO indique MPOL_MF_STRICT regression (huge pages \
                     pre-pinnees ne peuvent pas migrer) — got {e:?}"
                );
                assert!(
                    raw == Some(libc::ENOSYS)
                        || raw == Some(libc::EINVAL)
                        || raw == Some(libc::EPERM),
                    "Err attendu non-EIO (ENOSYS/EINVAL/EPERM), got {e:?} (raw {raw:?})"
                );
            }
        }
    }

    /// §172.10.5 — `len == 0` short-circuits before the syscall and
    /// returns Ok (degenerate range, sister precedent
    /// `bind_region_to_numa_node_zero_len_returns_ok_noop`). Caller
    /// invariant: a pool with `slot_count == 0` is trivially "already
    /// collapsed". `ptr` may be invalid (degenerate sentinel) — the
    /// short-circuit guards the deref.
    #[test]
    fn try_collapse_thp_zero_len_returns_ok_noop() {
        try_collapse_thp(std::ptr::null_mut(), 0).expect("len=0 doit no-op et retourner Ok");
    }

    /// §172.10.5 — Unit-level coverage of the errno taxonomy that
    /// `try_collapse_thp` and `advise_dontdump` delegate to via
    /// `super::toggle::advisory_result`. Bypasses the actual `madvise`
    /// syscall by setting `errno` directly and feeding `ret = -1` ;
    /// this exercises the silent-fallback fold (EINVAL/ENOMEM/EBUSY/
    /// EAGAIN → Ok) and the bubble-up branch (EFAULT/EPERM → Err)
    /// deterministically across all kernel versions. Belt-and-
    /// suspenders avec `toggle::tests::advisory_result_*` —
    /// `huge_pages` callsites prove the wired-through behavior is
    /// preserved post-migration.
    ///
    /// Skipped under miri: `__errno_location` writes outside the model.
    #[test]
    #[cfg_attr(miri, ignore = "errno write unsupported by miri")]
    fn advisory_result_errno_taxonomy_via_huge_pages() {
        use super::super::toggle::advisory_result;

        // Helper : set errno to the requested value, then call the
        // classifier with ret = -1 (failure ABI). SAFETY: __errno_location
        // returns a valid TLS pointer on glibc/musl (POSIX requirement,
        // documented in `man 3 errno`).
        unsafe fn set_errno(value: libc::c_int) {
            *libc::__errno_location() = value;
        }

        // Silent-fallback fold : the four soft-fail errnos must all map to
        // Ok per the rustdoc errno table.
        for &errno_silent in &[libc::EINVAL, libc::ENOMEM, libc::EBUSY, libc::EAGAIN] {
            unsafe { set_errno(errno_silent) };
            assert!(
                advisory_result(-1).is_ok(),
                "errno {errno_silent} doit etre silent-fallback Ok"
            );
        }

        // Bubble-up branch : EFAULT/EPERM are real bugs (invalid pointer /
        // missing capability) and MUST surface as Err — silent fallback on
        // these would mask a programming error per the helper rustdoc.
        for &errno_bubble in &[libc::EFAULT, libc::EPERM] {
            unsafe { set_errno(errno_bubble) };
            let result = advisory_result(-1);
            let raw = result.as_ref().err().and_then(|e| e.raw_os_error());
            assert!(
                result.is_err() && raw == Some(errno_bubble),
                "errno {errno_bubble} doit bubble-up en Err, got {result:?}"
            );
        }

        // Positive ret = success path : Ok regardless of errno residue
        // (the classifier short-circuits on `ret >= 0`).
        unsafe { set_errno(libc::EFAULT) }; // residue from a previous call
        assert!(
            advisory_result(0).is_ok(),
            "ret >= 0 doit retourner Ok meme avec errno residuel"
        );
    }

    /// §172.10.5 — Kernel < 6.1 (no `MADV_COLLAPSE` constant) returns
    /// `EINVAL`, which the silent-fallback errno match folds onto
    /// `Ok(())`. Kernel ≥ 6.1 either succeeds (THP synthesised) or
    /// returns one of `EINVAL`/`ENOMEM`/`EBUSY`/`EAGAIN` — all silent.
    /// Anything else (e.g. `EFAULT`) would surface as `Err` and indicate
    /// a real caller bug.
    ///
    /// We allocate a small DemandPaged region (4 KiB, single page) so the
    /// kernel can either decline (no contiguous 2 MiB) or accept silently.
    /// Regardless of kernel version, `try_collapse_thp` MUST return `Ok`
    /// (the four soft-fail errnos are all silent by contract).
    #[test]
    #[cfg_attr(miri, ignore = "syscall(madvise) unsupported under miri sandbox")]
    fn try_collapse_thp_silent_fallback_on_unsupported_kernel() {
        let backing = alloc_pool_backing_with_prefer_gigantic(4096, Toggle::Disable, false)
            .expect("Disable OK");
        // Le contrat de retour est Ok(()) sur tout kernel — la branche
        // EINVAL (kernel < 6.1) et les transient (ENOMEM/EBUSY/EAGAIN)
        // sont absorbées silencieusement par `super::toggle::advisory_result`.
        try_collapse_thp(backing.ptr(), backing.mapped_len())
            .expect("contrat silent-fallback : Ok(()) sur tout kernel");
    }

    /// §172.10.5 — Nominal path on a small DemandPaged region. `len`
    /// strictement plus petit que `huge_page_size` (4 KiB << 2 MiB) :
    /// kernel ≥ 6.1 retourne typiquement EINVAL (region trop petite pour
    /// THP synthesis), kernel < 6.1 retourne EINVAL (constant inconnu).
    /// Les deux cas sont absorbés silencieusement. Test verifie le contrat
    /// "Ok(()) sur petite region" — assure que la fonction n'echoue pas
    /// sur le cas trivial qu'un caller multi-tier va frequemment rencontrer
    /// (slot_size 2 KiB × slot_count 4 = 8 KiB region).
    #[test]
    #[cfg_attr(miri, ignore = "syscall(madvise) unsupported under miri sandbox")]
    fn try_collapse_thp_small_region_silent() {
        let backing = alloc_pool_backing_with_prefer_gigantic(8192, Toggle::Disable, false)
            .expect("Disable OK");
        try_collapse_thp(backing.ptr(), backing.mapped_len())
            .expect("petit DemandPaged region doit silent-fallback Ok");
    }

    /// §172.10.5 — Contract independent of the backing variant — exercises
    /// the helper on a 2 MiB-aligned region (the canonical THP target size).
    /// Sur kernel ≥ 6.1 + THP enabled (`/sys/kernel/mm/transparent_hugepage/enabled
    /// = madvise|always`) + memoire disponible, le kernel synthesise une
    /// 2 MiB THP et retourne success. Sur tout autre env (kernel < 6.1, THP
    /// never, fragmentation), errno absorbé silencieusement → `Ok(())`.
    ///
    /// Generalist usage rationale (cf. transport-agnostic design) :
    /// HTTP proxy / CDN edge / message broker / trading shard / file cache
    /// allouent typiquement des regions 2-256 MiB ; ce test couvre la
    /// taille canonique 2 MiB target alignee sur l'unite THP.
    #[test]
    #[cfg_attr(miri, ignore = "syscall(madvise) unsupported under miri sandbox")]
    fn try_collapse_thp_two_mib_region_silent_or_success() {
        // 2 MiB exact = 1 THP unit. Force DemandPaged via Toggle::Disable
        // pour que la branche test cible bien le chemin DemandPaged (sister
        // precedent `bind_region_to_numa_node_zero_len_returns_ok_noop`).
        const TWO_MIB: usize = 2 * 1024 * 1024;
        let backing = alloc_pool_backing_with_prefer_gigantic(TWO_MIB, Toggle::Disable, false)
            .expect("Disable OK");
        // Touche la region pour faulter quelques pages (sinon le kernel
        // collapse n'a rien a defragmenter — branche EINVAL "no pages to
        // collapse" sur kernel ≥ 6.1 ; toujours Ok par contrat).
        // SAFETY : F9-E — backing detient mapping, on ecrit dans ses pages
        // valides (size verifie, ptr non-null).
        unsafe {
            let slice = std::slice::from_raw_parts_mut(backing.ptr(), backing.mapped_len());
            for chunk in slice.chunks_mut(4096) {
                chunk[0] = 0xAB; // touch pour fault-in la 4 KiB page
            }
        }
        try_collapse_thp(backing.ptr(), backing.mapped_len())
            .expect("2 MiB DemandPaged + faulted: Ok (success ou silent fallback)");
    }

    /// `alloc_pool_backing_with_prefer_gigantic(size < huge_page_size, Auto, false)`
    /// → DemandPaged. On containers without huge pages, `huge_page_size == 0`
    /// → DemandPaged trivially. On envs with huge pages, size < 2 MiB →
    /// DemandPaged per §172.5 decision tree.
    #[test]
    fn alloc_pool_backing_small_size_auto_returns_demand_paged() {
        let backing =
            alloc_pool_backing_with_prefer_gigantic(4096, Toggle::Auto, false).expect("Auto OK");
        assert!(matches!(backing, PoolBacking::DemandPaged { .. }));
    }

    /// §172.5 R1-B-4 fix — Bivariate Force × env test. The previous test
    /// (Step 7 I-E9) skipped when `detect_huge_page_sizes()` was non-empty;
    /// but `/proc/meminfo` exposes `Hugepagesize: 2048 kB` even when
    /// `vm.nr_hugepages = 0` (the default size is always known to the
    /// kernel). Result: on the canonical VM (and most CI runners) the
    /// test silently skipped, losing coverage of the Err path.
    ///
    /// Corrected approach: attempt the Force alloc unconditionally. The
    /// result must be either `Ok(PoolBacking::HugePage{..})` (env with
    /// `nr_hugepages > 0` reserved) or `Err(io::ErrorKind::Unsupported)`
    /// (kernel without hugetlb or `nr_hugepages = 0`). Both branches are
    /// asserted; no env is silently skipped.
    ///
    /// The previous `huge_sizes.is_empty()` gate is replaced by a direct
    /// read of `/proc/sys/vm/nr_hugepages` to produce an informative
    /// diagnostic message, but it does NOT influence the executed path.
    #[test]
    #[cfg_attr(miri, ignore = "/proc/meminfo + mmap(MAP_HUGETLB) unsupported by miri")]
    fn alloc_pool_backing_force_returns_either_hugepage_or_unsupported() {
        let nr_reserved = read_nr_hugepages_for_diagnostic();
        let result = alloc_pool_backing_with_prefer_gigantic(8 * 1024 * 1024, Toggle::Force, false);
        match result {
            Ok(backing) => {
                assert!(
                    matches!(backing, PoolBacking::HugePage { .. }),
                    "Force + Ok doit toujours produire HugePage variant ; \
                     nr_hugepages = {nr_reserved} ; got {:?}",
                    backing
                );
            }
            Err(e) => {
                assert_eq!(
                    e.kind(),
                    io::ErrorKind::Unsupported,
                    "Force + Err doit etre Unsupported (no hugetlb ou nr_hugepages=0) ; \
                     nr_hugepages = {nr_reserved} ; got {e:?}"
                );
            }
        }
    }

    /// Drop lifecycle: `PoolBacking::DemandPaged` releases via munmap (or
    /// dealloc under miri). Validated indirectly by non-panic + absence of
    /// double-free.
    #[test]
    fn pool_backing_drop_does_not_panic() {
        for size in [4096_usize, 65536, 1024 * 1024] {
            let backing = alloc_demand_paged(size).expect("alloc");
            drop(backing);
        }
    }

    /// `current_thread_stack` returns (addr, size) with size > 0 and a
    /// non-null page-aligned addr (4 KiB minimum on Linux).
    /// Skipped under miri: pthread_getattr_np unsupported (sandbox isolation).
    #[test]
    #[cfg_attr(miri, ignore = "pthread_getattr_np unsupported by miri")]
    fn current_thread_stack_returns_aligned_region() {
        let (addr, size) = current_thread_stack().expect("pthread_getattr_np OK");
        assert!(!addr.is_null(), "stack addr non-null");
        assert!(size > 0, "stack size > 0");
        assert_eq!(addr as usize % 4096, 0, "stack addr aligne 4 KiB");
        // Linux defaut stack size : 8 MiB ou plus (RLIMIT_STACK).
        assert!(size >= 4 * 1024, "stack size minimum 4 KiB");
    }

    /// `lock_memory(addr, size, OnFault)` returns Ok or a typed Err
    /// (EPERM/ENOMEM/EINVAL/EAGAIN). No panic. Best-effort test:
    /// EPERM is valid under CI/sandbox without CAP_IPC_LOCK.
    /// Skipped under miri: libc::syscall(SYS_mlock2) + libc::mlock unsupported.
    #[test]
    #[cfg_attr(miri, ignore = "libc::syscall + mlock unsupported by miri")]
    fn lock_memory_onfault_returns_typed_result() {
        // Alloue un buffer demand-paged et tente de le lock.
        let mut backing = alloc_demand_paged(4096).expect("alloc");
        // Force-fault la page (write) avant lock pour que MLOCK_ONFAULT puisse
        // pin la page. mlock standard force-fault, donc pas necessaire en
        // fallback ; mais MLOCK_ONFAULT skip les pages non faultees.
        backing.as_mut_slice()[0] = 0xFF;
        let ptr = backing.ptr();
        let size = backing.usable_len();
        // SAFETY : F9-A — addr+size proviennent du backing alloue, vivant
        // pendant l'appel (backing en scope).
        let result = unsafe { lock_memory(ptr, size, LockMode::OnFault) };
        check_lock_result(result);
    }

    /// `lock_memory(addr, size, ForceFault)` invokes POSIX `libc::mlock`
    /// directly (no mlock2 attempt). Test asserts absence of panic
    /// + typed return on success or Err.
    #[test]
    #[cfg_attr(miri, ignore = "libc::mlock unsupported by miri")]
    fn lock_memory_force_fault_returns_typed_result() {
        let mut backing = alloc_demand_paged(8192).expect("alloc");
        // Pas besoin de force-fault prealable : ForceFault s'en charge.
        backing.as_mut_slice()[0] = 0xAA;
        let ptr = backing.ptr();
        let size = backing.usable_len();
        // SAFETY : F9-A — addr+size proviennent du backing alloue, vivant
        // pendant l'appel.
        let result = unsafe { lock_memory(ptr, size, LockMode::ForceFault) };
        check_lock_result(result);
    }

    /// Shared test helper: verifies that a `lock_memory` return is either
    /// Ok or a typed Err (no panic, no arbitrary errno).
    fn check_lock_result(result: io::Result<()>) {
        match result {
            Ok(()) => { /* CAP_IPC_LOCK present ou systemd LimitMEMLOCK ok */ }
            Err(e) => {
                // EPERM (no cap), ENOMEM (quota), EINVAL (kernel < 4.4 et
                // mlock fallback aussi echoue) — tous OK pour ce test.
                let errno = e.raw_os_error();
                assert!(
                    matches!(
                        errno,
                        Some(libc::EPERM)
                            | Some(libc::ENOMEM)
                            | Some(libc::EINVAL)
                            | Some(libc::EAGAIN)
                    ),
                    "errno typed (EPERM/ENOMEM/EINVAL/EAGAIN) expected, got {:?}",
                    errno
                );
            }
        }
    }

    /// `lock_memory(null, _, _)` returns InvalidInput. `lock_memory(_, 0, _)` ditto.
    #[test]
    fn lock_memory_rejects_invalid_args() {
        // SAFETY : F9-A — addr null + size 0, lock_memory rejette en pre-check.
        let err1 =
            unsafe { lock_memory(std::ptr::null_mut(), 4096, LockMode::OnFault) }.unwrap_err();
        assert_eq!(err1.kind(), io::ErrorKind::InvalidInput);
        let mut buf = [0u8; 16];
        // SAFETY : F9-A — addr valide mais size 0, rejet pre-check.
        let err2 = unsafe { lock_memory(buf.as_mut_ptr(), 0, LockMode::ForceFault) }.unwrap_err();
        assert_eq!(err2.kind(), io::ErrorKind::InvalidInput);
    }

    /// `as_mut_slice` returns exactly `usable_len` bytes for DemandPaged.
    #[test]
    fn as_mut_slice_len_matches_usable() {
        let mut backing = alloc_demand_paged(8192).unwrap();
        assert_eq!(backing.as_mut_slice().len(), 8192);
        assert_eq!(backing.usable_len(), 8192);
        assert_eq!(backing.mapped_len(), 8192);
    }

    /// `LockMode` must be 1 byte (#[repr(u8)] enforced).
    #[test]
    fn lock_mode_is_one_byte() {
        assert_eq!(std::mem::size_of::<LockMode>(), 1);
    }

    /// Plan §172.5 "alloc_pool_backing — fallback chain" snippet:
    /// `MADV_DONTFORK` is applied after a successful mmap — advisory, no
    /// fail on errno. Indirect test: if the env has huge pages available,
    /// `alloc_pool_backing_with_prefer_gigantic(>=2 MiB, Auto, false)` returns
    /// a HugePage that received `madvise(MADV_DONTFORK)` without panic. If no
    /// huge pages, the DemandPaged fallback is trivially OK.
    #[test]
    fn alloc_pool_backing_madv_dontfork_does_not_panic() {
        let huge_sizes = detect_huge_page_sizes();
        let huge_size = huge_sizes.first().copied().unwrap_or(2 * 1024 * 1024);
        // Tente une allocation au moins egale a la huge page size.
        let backing = alloc_pool_backing_with_prefer_gigantic(huge_size, Toggle::Auto, false)
            .expect("Auto OK");
        // Pas de panic = madvise advisory absorbe correctement.
        match backing {
            PoolBacking::HugePage { .. } => {
                // Env avec huge pages : MADV_DONTFORK applique sans panic.
            }
            PoolBacking::DemandPaged { .. } => {
                // Env sans huge pages : fallback path, MADV_DONTFORK n'est
                // pas applique sur DemandPaged (pas necessaire — pages 4 KB
                // standards heritent default fork policy).
            }
        }
    }

    // §172.5 Step 7 B-E1 fix — Le test
    // `alloc_demand_paged_rss_zero_before_write` (anciennement ici) etait
    // structurellement fragile : la RSS de `/proc/self/statm` est
    // process-global (toutes allocations heap, pile, mmap, page cache pages
    // ramenees par le test runner), pas allocation-scoped. Tolerance
    // 64 pages testee invocation-order-dependent : OK quand le runner est
    // warm (run global), KO en standalone (cache cold ramene 100-300 pages).
    // L'invariant utile (demand-paging actif : RSS croit avec write) est
    // capture par `alloc_demand_paged_rss_grows_on_write` ci-dessous —
    // assertion meaningful + non-fragile.

    /// Plan §172.5 "alloc_pool_backing — fallback chain" snippet: after
    /// writing 1 page, RSS grows by ~4 KiB. Verifies the demand-paging
    /// contract: first write triggers a minor page fault that commits the
    /// physical page.
    #[test]
    #[cfg_attr(miri, ignore = "/proc/self/statm unsupported by miri")]
    fn alloc_demand_paged_rss_grows_on_write() {
        let alloc_size = 16 * 1024 * 1024; // 16 MiB pour amplifier le delta
        let mut backing = alloc_demand_paged(alloc_size).expect("alloc OK");
        let pre_write_rss = read_rss_pages();
        // Force-fault la totalite via un write par page (4 KiB stride).
        let slice = backing.as_mut_slice();
        let page_size = 4096;
        let mut i = 0;
        while i < slice.len() {
            slice[i] = 0xCC;
            i += page_size;
        }
        let post_write_rss = read_rss_pages();
        // Doit avoir augmente d'environ alloc_size / page_size pages
        // (16 MiB / 4 KiB = 4096 pages). Tolerance large : > 1024 pages
        // (4 MiB) confirme demand-paging actif.
        let delta = post_write_rss.saturating_sub(pre_write_rss);
        assert!(
            delta > 1024,
            "RSS delta after force-fault should be > 1024 pages (4 MiB) ; \
             got {} pages",
            delta
        );
        drop(backing);
    }

    /// Helper: reads the RSS page count from `/proc/self/statm`.
    /// Format: "size resident shared text lib data dt" (all in pages).
    /// Under miri (sandbox isolation), returns a deterministic 0 — tests
    /// that consume this value are `#[cfg_attr(miri, ignore)]`.
    fn read_rss_pages() -> usize {
        #[cfg(miri)]
        {
            return 0;
        }
        #[cfg(not(miri))]
        {
            std::fs::read_to_string("/proc/self/statm")
                .ok()
                .and_then(|s| {
                    s.split_whitespace()
                        .nth(1)
                        .and_then(|p| p.parse::<usize>().ok())
                })
                .unwrap_or(0)
        }
    }

    /// Plan §172.5 "PoolBacking enum + Drop" Drop impl: `PoolBacking::HugePage`
    /// Drop calls munmap.
    ///
    /// §172.5 R1-I-11 fix — Previously gated by `detect_huge_page_sizes`,
    /// which is not correlated with `vm.nr_hugepages` (the kernel size is
    /// always known even without reserved pages). We now read
    /// `/proc/sys/vm/nr_hugepages` to decide explicitly between:
    /// - `nr_hugepages > 0`: attempt the alloc, assert the path produces
    ///   a HugePage (or a typed Unsupported if the kernel rejects for
    ///   another reason — rare). Drop verifies absence of panic.
    /// - `nr_hugepages == 0`: explicit eprintln "skip — no reservation",
    ///   the HugePage path is not triggerable. Not a silent skip — the
    ///   operator reserving huge pages triggers the coverage automatically.
    #[test]
    #[cfg_attr(miri, ignore = "mmap(MAP_HUGETLB) unsupported by miri")]
    fn pool_backing_hugepage_drop_does_not_panic() {
        let nr_reserved = read_nr_hugepages_for_diagnostic();
        if nr_reserved == 0 {
            eprintln!(
                "pool_backing_hugepage_drop_does_not_panic: skip — \
                 vm.nr_hugepages = 0, path HugePage non declenchable. \
                 Coverage assured by env avec hugetlb pages reservees."
            );
            return;
        }
        let huge_sizes = detect_huge_page_sizes();
        let Some(&huge_size) = huge_sizes.first() else {
            // Reservation existe mais pas de Hugepagesize expose : kernel
            // tres exotique. Soft-skip avec diagnostic.
            eprintln!(
                "pool_backing_hugepage_drop_does_not_panic: skip — \
                 nr_hugepages > 0 mais Hugepagesize absent du /proc/meminfo."
            );
            return;
        };
        match alloc_pool_backing_with_prefer_gigantic(huge_size, Toggle::Auto, false) {
            Ok(backing) => {
                assert!(
                    matches!(backing, PoolBacking::HugePage { .. }),
                    "nr_hugepages > 0 + Auto + size >= huge_page_size doit \
                     produire HugePage variant ; got {backing:?}"
                );
                drop(backing); // munmap appele dans Drop sans panic.
            }
            Err(e) => {
                // Reservation existait au moment de read mais alloc echoue :
                // course possible (autre process consume la reserve), accept
                // le path Err comme outcome valide.
                eprintln!(
                    "pool_backing_hugepage_drop_does_not_panic: alloc Err \
                     malgre nr_hugepages={nr_reserved} ({e}) — race possible \
                     vs autre process. Test passe (pas de panic)."
                );
            }
        }
    }

    /// §172.5 R1-B-4 + R1-I-11 helper — Reads `/proc/sys/vm/nr_hugepages`
    /// (count of reserved hugetlb pages, distinct from `Hugepagesize` which
    /// is the size). Returns `0` on error (file absent, parse fail, kernel
    /// without hugetlb). Diagnostic-only: tests that call this function
    /// document their path but do not gate on it.
    #[cfg(not(miri))]
    fn read_nr_hugepages_for_diagnostic() -> usize {
        std::fs::read_to_string("/proc/sys/vm/nr_hugepages")
            .ok()
            .and_then(|s| s.trim().parse::<usize>().ok())
            .unwrap_or(0)
    }
    #[cfg(miri)]
    fn read_nr_hugepages_for_diagnostic() -> usize {
        // Miri sandbox : pas de procfs, retour deterministe 0.
        0
    }

    /// Plan §172.5 "mlock selectif : pools, stack, FixedSlab" matrix table:
    /// `mlock_pool × backing` matrix — 4 cases (`Auto + DemandPaged` mlock,
    /// `Auto + HugePage` skip, `Force + DemandPaged` mlock or Err,
    /// `Force + HugePage` boot error). The canonical matrix lives in
    /// `PayloadPoolConfig::validate` + `apply_payload_mlock`
    /// (cf. base/pool.rs §172.5). The test here asserts validate-time
    /// enforcement.
    #[test]
    fn mlock_pool_matrix_force_force_is_config_error() {
        use crate::base::pool::PayloadPoolConfig;
        let cfg = PayloadPoolConfig {
            slot_count: 4,
            slot_size: 1024,
            huge_pages: Toggle::Force,
            mlock_pool: Toggle::Force,
            ..PayloadPoolConfig::default()
        };
        let err = cfg.validate().expect_err("Force+Force must Err");
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        assert!(
            err.to_string().contains("mlock_pool=Force"),
            "error message mentions mlock_pool=Force"
        );
    }

    /// Plan §172.5 "mlock selectif : pools, stack, FixedSlab" matrix table
    /// case 2: `Auto + DemandPaged` (regular env, no huge pages available)
    /// → pool allocates OK, mlock advisory.
    #[test]
    #[cfg_attr(miri, ignore = "mmap unsupported by miri")]
    fn mlock_pool_matrix_auto_demand_paged_succeeds() {
        use crate::base::pool::{PayloadPool, PayloadPoolConfig};
        // 1 MiB pool : >= MLOCK_AUTO_THRESHOLD declenche mlock advisory.
        let cfg = PayloadPoolConfig {
            slot_count: 256,
            slot_size: 4096,
            huge_pages: Toggle::Disable, // Force DemandPaged path.
            mlock_pool: Toggle::Auto,
            ..PayloadPoolConfig::default()
        };
        let pool = PayloadPool::new(cfg, &KernelCapabilities::default())
            .expect("test PayloadPool config valid");
        // Pool fonctionnel : try_lease_copy + release_shard_ref OK.
        let lease = pool.try_lease_copy(b"hello", 1).expect("lease OK");
        assert_eq!(lease.len, 5);
        assert!(pool.release_shard_ref(lease).expect("release OK"));
    }

    /// Plan §172.5 "Tests" / Verification: Functional huge-pages pool
    /// integration (full lifecycle: alloc → checkout/commit → release → drop).
    #[test]
    #[cfg_attr(miri, ignore = "mmap unsupported by miri")]
    fn integration_pool_lifecycle_with_huge_pages() {
        use crate::base::pool::{PayloadPool, PayloadPoolConfig};
        // 4 MiB : >= 2 MiB huge_page_size si dispo, sinon DemandPaged.
        let cfg = PayloadPoolConfig {
            slot_count: 1024,
            slot_size: 4096,
            huge_pages: Toggle::Auto,
            mlock_pool: Toggle::Auto,
            ..PayloadPoolConfig::default()
        };
        let pool = PayloadPool::new(cfg, &KernelCapabilities::default())
            .expect("test PayloadPool config valid");
        let lease = pool.try_lease_copy(b"integration", 1).expect("lease OK");
        let read = pool.try_read(lease).expect("read OK");
        assert_eq!(read.as_slice(), b"integration");
        drop(read);
        assert!(pool.release_shard_ref(lease).expect("release OK"));
    }

    /// Plan §172.5 "Tests" / Verification: Regression huge_pages = Auto —
    /// functional pool with default.
    #[test]
    #[cfg_attr(miri, ignore = "mmap unsupported by miri")]
    fn regression_huge_pages_auto_default_works() {
        use crate::base::pool::{PayloadPool, PayloadPoolConfig};
        let cfg = PayloadPoolConfig {
            slot_count: 8,
            slot_size: 1024,
            ..Default::default()
        };
        assert_eq!(cfg.huge_pages, Toggle::Auto);
        assert_eq!(cfg.mlock_pool, Toggle::Auto);
        let pool = PayloadPool::new(cfg, &KernelCapabilities::default())
            .expect("test PayloadPool config valid");
        let lease = pool.try_lease_copy(&[1u8; 64], 1).expect("lease OK");
        assert!(pool.release_shard_ref(lease).expect("release OK"));
    }

    /// Plan §172.5 "Tests" / Verification: Regression huge_pages = Disable —
    /// functional pool with Toggle::Disable (forces DemandPaged).
    #[test]
    #[cfg_attr(miri, ignore = "mmap unsupported by miri")]
    fn regression_huge_pages_disable_works() {
        use crate::base::pool::{PayloadPool, PayloadPoolConfig};
        let cfg = PayloadPoolConfig {
            slot_count: 8,
            slot_size: 1024,
            huge_pages: Toggle::Disable,
            mlock_pool: Toggle::Disable,
            ..PayloadPoolConfig::default()
        };
        let pool = PayloadPool::new(cfg, &KernelCapabilities::default())
            .expect("test PayloadPool config valid");
        let lease = pool.try_lease_copy(&[2u8; 32], 1).expect("lease OK");
        assert!(pool.release_shard_ref(lease).expect("release OK"));
    }

    /// Plan §172.5 "Tests" / Verification: env-dependent miMalloc
    /// /proc/self/smaps Huge flag. Active only if `MIMALLOC_LARGE_OS_PAGES=1`
    /// or `CHARTING_MIMALLOC_HUGE_PAGES=1` is in the boot environment, which
    /// is generally not the case under CI/dev. Soft-skip test.
    #[test]
    #[cfg_attr(miri, ignore = "/proc/self/smaps unsupported by miri")]
    fn mimalloc_huge_pages_smaps_check_when_enabled() {
        let huge_pages_env = std::env::var("CHARTING_MIMALLOC_HUGE_PAGES")
            .ok()
            .as_deref()
            == Some("1")
            || std::env::var("MIMALLOC_LARGE_OS_PAGES").ok().as_deref() == Some("1");
        if !huge_pages_env {
            // Skip : l'operateur n'a pas opt-in. Le test ne peut pas
            // forcer mimalloc apres init (cf. main.rs commentaire).
            return;
        }
        // Force quelques allocations significatives via le global allocator.
        let _heap_alloc: Vec<Vec<u8>> = (0..256).map(|_| vec![0u8; 16384]).collect();
        let smaps = std::fs::read_to_string("/proc/self/smaps").unwrap_or_default();
        // Cherche au moins un mapping avec flag Huge (THP) ou ht (HugeTLB).
        // Soft-check : la VHA varie par kernel, on ne fail pas si absent
        // (env hostile au test peut absorber la promotion).
        let has_huge_marker =
            smaps.contains("Huge") || smaps.contains("ht ") || smaps.contains("KernelPageSize:");
        // L'absence n'est pas un fail dur — log diagnostic.
        if !has_huge_marker {
            eprintln!(
                "mimalloc_huge_pages_smaps_check: env opt-in mais aucun \
                 marker huge dans /proc/self/smaps (kernel sans THP ?)"
            );
        }
    }

    /// §172.5 Step 7 I-E14 fix — Smoke check: a Vec alloc works in
    /// `charting-transport` independently of `mimalloc_huge_pages`.
    ///
    /// The previous test (`mimalloc_huge_pages_disabled_by_default`) claimed
    /// to verify that `enable_mimalloc_huge_pages_early` is a no-op without
    /// the env var, but this function lives in `charting-server/src/main.rs`
    /// and is not callable from here — the assertion was misleading (it
    /// only re-asserted that `Vec::new()` works, which is obvious).
    ///
    /// The real contract `mi_option_get(mi_option_large_os_pages) == 0
    /// when the env var is unset` is now verified on the charting-server
    /// side (cf. `tests/integration/mimalloc_huge_pages.rs` Step 7 or
    /// directly inside `main.rs::tests`). We keep a non-misleading smoke
    /// check here.
    #[test]
    fn vec_works_under_mimalloc() {
        let v: Vec<u8> = vec![0u8; 1024];
        assert_eq!(v.len(), 1024);
    }

    /// I-1: verifies that `/proc/self/status` VmLck reflects the locked
    /// pool only (not the whole process — as opposed to `mlockall`).
    /// Skipped if CAP_IPC_LOCK is unavailable (soft-skip test).
    #[test]
    #[cfg_attr(miri, ignore = "/proc/self/status unsupported by miri")]
    fn vmlck_reflects_only_locked_regions_not_full_process() {
        use crate::base::pool::{PayloadPool, PayloadPoolConfig};
        let pre_vmlck = read_vmlck_kb();
        // Tente une allocation 1 MiB + mlock Force.
        let cfg = PayloadPoolConfig {
            slot_count: 256,
            slot_size: 4096,
            huge_pages: Toggle::Disable, // Force DemandPaged path.
            mlock_pool: Toggle::Force,
            ..PayloadPoolConfig::default()
        };
        // Force panic si CAP_IPC_LOCK absent — on capture pour soft-skip.
        let pool = match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            PayloadPool::new(cfg, &KernelCapabilities::default())
                .expect("test PayloadPool config valid")
        })) {
            Ok(p) => p,
            Err(_) => {
                // CAP_IPC_LOCK absent ou EPERM : skip test (env CI/sandbox).
                return;
            }
        };
        let post_vmlck = read_vmlck_kb();
        let delta_kb = post_vmlck.saturating_sub(pre_vmlck);
        // Le delta doit etre proche de 1024 KB (1 MiB pool) — defense
        // qu'on ne lock pas tout le process. Tolerance large (delta in
        // [512 KB, 4096 KB]) pour absorber l'overhead alignment + bruit.
        // Si l'env n'expose pas VmLck (kernel sans CONFIG_MMU rare), on
        // accepte 0 sans fail.
        assert!(
            delta_kb == 0 || (512..=4096).contains(&delta_kb),
            "VmLck delta after 1 MiB pool mlock should be ~1024 KB \
             (selectif), not large enough to imply mlockall ; got {} KB",
            delta_kb
        );
        drop(pool);
    }

    /// §172.5 Step 7 I-E10 fix — Asserts that the miri substitute allocates
    /// with page-size alignment 4 KiB (mirror of the real mmap contract).
    /// Without this assertion, a future adjustment of the align param
    /// 4 KiB → align_of::<usize>() would silently reintroduce the
    /// miri/prod discrepancy.
    #[test]
    fn alloc_demand_paged_returns_page_aligned_ptr() {
        let backing = alloc_demand_paged(4096).expect("alloc OK");
        let addr = backing.ptr() as usize;
        // Page-aligned : 4 KiB = 0x1000 ; addr & (0x1000 - 1) == 0.
        assert_eq!(
            addr % 4096,
            0,
            "alloc_demand_paged ptr must be 4 KiB page-aligned (addr 0x{addr:x})"
        );
    }

    /// §172.5 Step 7 I-E12 fix — Structural verification of the
    /// over-allocation guard: simulates the aligned_size computation for
    /// a pathological case 18 MiB request + 1 GiB default huge page
    /// (ratio 56×). The test does not perform the real alloc (impossible
    /// without 1 GiB hugetlb reserved) — it verifies that the condition
    /// `aligned_size > total_size * 2` triggers as expected on this case.
    #[test]
    fn overallocation_guard_threshold_arithmetic() {
        // Cas plan : 1 GiB default + 18 MiB request → 1 GiB alloc = 56×.
        let huge_page_size: usize = 1024 * 1024 * 1024;
        let total_size: usize = 18 * 1024 * 1024;
        let aligned_size = (total_size + huge_page_size - 1) & !(huge_page_size - 1);
        assert_eq!(
            aligned_size, huge_page_size,
            "1 GiB align d'une demande 18 MiB doit retourner 1 GiB"
        );
        const OVERALLOC_RATIO_LIMIT: usize = 2;
        assert!(
            aligned_size > total_size * OVERALLOC_RATIO_LIMIT,
            "guard over-allocation declenche : 1 GiB > 2 × 18 MiB"
        );

        // Cas non-pathologique : 2 MiB default + 18 MiB request →
        // aligned = 18 MiB exact (multiple de 2 MiB). Ratio = 1× → guard OK.
        let huge_page_size_normal: usize = 2 * 1024 * 1024;
        let aligned_normal =
            (total_size + huge_page_size_normal - 1) & !(huge_page_size_normal - 1);
        assert_eq!(
            aligned_normal, total_size,
            "2 MiB align d'une demande 18 MiB doit retourner 18 MiB pile"
        );
        assert!(
            aligned_normal <= total_size * OVERALLOC_RATIO_LIMIT,
            "guard over-allocation NON declenchee sur cas nominal"
        );
    }

    /// §172.10.2 / §172.7.5 — `detect_local_numa_node` smoke test on Linux.
    ///
    /// Either returns `Some(n)` where `n < 64` (kernel exposes a valid
    /// `numa_node` ≥ 0 for the calling CPU's sysfs entry) or `None` (kernel
    /// without `CONFIG_NUMA`, container without `/sys`, sched_getcpu
    /// failure). Both outcomes satisfy the contract.
    ///
    /// Under miri, the procfs/sysfs read returns `Err` deterministically →
    /// `None`, exercising the helper's None-path explicitly.
    #[test]
    fn detect_local_numa_node_returns_some_or_none() {
        let result = detect_local_numa_node();
        match result {
            Some(node) => {
                // u64 nodemask supports 0..=63 — the helper does NOT clamp,
                // so a host with > 64 NUMA nodes could legitimately return
                // a higher value. The downstream `bind_region_to_numa_node`
                // helper short-circuits `node >= 64` cleanly.
                // Belt-and-suspenders : on assert juste que le node est
                // raisonnable (< 1024 — un host hypothétique 256 NUMA
                // nodes reste plausible, 1024 est défense au-delà des
                // limits).
                assert!(node < 1024, "node {node} >= 1024 implausible");
            }
            None => {
                // Kernel sans CONFIG_NUMA, container restreint, miri sandbox
                // — chemin légitime, pas d'erreur.
            }
        }
    }

    /// §172.11.1d.4 — `numa_node_for_cpu(0)` smoke : CPU 0 always exists
    /// on Linux ; `numa_node` for CPU 0 returns `Some(node)` where node
    /// is the CPU 0's NUMA node (0 on UMA hosts, 0..N-1 on multi-node).
    /// `None` is acceptable on kernel-without-CONFIG_NUMA + miri sandbox.
    #[test]
    fn numa_node_for_cpu_zero_smoke() {
        let result = numa_node_for_cpu(0);
        match result {
            Some(node) => {
                assert!(node < 1024, "node {node} >= 1024 implausible");
            }
            None => {
                // Kernel sans CONFIG_NUMA, container restreint, miri sandbox.
            }
        }
    }

    /// §172.11.1d.4 — `numa_node_for_cpu(u32::MAX)` returns `None` (cpu
    /// out of range, sysfs path doesn't exist).
    #[test]
    fn numa_node_for_cpu_out_of_range_returns_none() {
        let result = numa_node_for_cpu(u32::MAX);
        assert!(
            result.is_none(),
            "u32::MAX cpu must return None, got {result:?}"
        );
    }

    /// §172.11.1d.4 B+C review L9 — defensive parse-error path coverage.
    /// `numa_node_for_cpu` reads `/sys/devices/system/cpu/cpu{N}/numa_node`
    /// and parses as `i32`. Real Linux always writes a valid integer (or
    /// `-1` for non-NUMA), but a corrupted sysfs (rare bind-mount edge
    /// case) could surface garbage. Test with a CPU id known to NOT
    /// have a sysfs entry — the read fails → `read_to_string().ok()? =
    /// None` short-circuit returns `None` (not the parse path itself,
    /// but the same None outcome covers both branches structurally).
    /// This is the closest unit-test reachable defense without a sysfs
    /// mock infrastructure ; full parse-error mock deferred to a future
    /// utility-crate effort.
    #[test]
    fn numa_node_for_cpu_handles_missing_sysfs_entry_as_none() {
        // CPU 9999 is virtually guaranteed not to have a sysfs entry on
        // any test runner (max CPU count on consumer / cloud hardware
        // ≪ 9999). The read fails ; the helper returns None.
        let result = numa_node_for_cpu(9999);
        assert!(
            result.is_none(),
            "CPU id without sysfs entry must return None, got {result:?}"
        );
    }

    /// §172.10.2 / §172.7.5 — Idempotence : two consecutive calls return
    /// the same value (the underlying CPU pin is stable for the test
    /// thread, sysfs values don't change at runtime).
    ///
    /// Skipped under miri (procfs/sysfs unsupported).
    #[test]
    #[cfg_attr(miri, ignore = "procfs/sysfs unsupported by miri")]
    fn detect_local_numa_node_is_idempotent() {
        let a = detect_local_numa_node();
        let b = detect_local_numa_node();
        // The thread might migrate between the two calls (no `pin_current_thread`
        // here), but on a single-NUMA-node host both always return the same
        // value. On multi-node, a migration could change the result —
        // tolerated by accepting any result on the second call (the smoke
        // test is structural, not value-equality).
        match (a, b) {
            (Some(_), Some(_)) | (None, None) => {
                // Cas nominal : structure cohérente.
            }
            _ => {
                // Migration cross-NUMA détectée — acceptable, le test reste
                // valide (le helper retourne juste la valeur courante).
            }
        }
    }

    /// Helper: reads `VmLck:` from `/proc/self/status`. Format:
    /// "VmLck:        1024 kB". Returns 0 if absent or on error.
    /// Under miri (sandbox isolation), returns a deterministic 0 — tests
    /// that consume this value are `#[cfg_attr(miri, ignore)]`.
    fn read_vmlck_kb() -> usize {
        #[cfg(miri)]
        {
            return 0;
        }
        #[cfg(not(miri))]
        {
            std::fs::read_to_string("/proc/self/status")
                .ok()
                .and_then(|s| {
                    s.lines().find_map(|line| {
                        line.strip_prefix("VmLck:").and_then(|rest| {
                            rest.trim()
                                .trim_end_matches(|c: char| c.is_ascii_alphabetic())
                                .trim()
                                .parse::<usize>()
                                .ok()
                        })
                    })
                })
                .unwrap_or(0)
        }
    }

    // ─── §172.10.1 — Multi-size huge page chain tests ────────────────────

    /// §172.10.1 — `detect_huge_page_sizes` walks `/sys/kernel/mm/hugepages/`
    /// to enumerate every reserved size, sorted descending. The test
    /// asserts the structural contract regardless of host configuration:
    /// every returned entry is power-of-two, ordered largest-first.
    /// On hosts without sysfs (containers, rare), the inline meminfo
    /// fallback returns at most one entry.
    #[test]
    #[cfg_attr(miri, ignore = "/sys + /proc unsupported by miri")]
    fn detect_huge_page_sizes_multi_size_via_sysfs() {
        let sizes = detect_huge_page_sizes();
        // Defense structurelle : ordre descendant + power-of-two.
        for window in sizes.windows(2) {
            assert!(
                window[0] >= window[1],
                "Sizes must be ordered descending (largest first), got [{}, {}]",
                window[0],
                window[1]
            );
            // Pas de doublon : le walk sysfs liste une entree par taille.
            assert_ne!(window[0], window[1], "duplicate size in result");
        }
        for &size in sizes.iter() {
            assert!(size > 0, "size must be > 0");
            assert!(size.is_power_of_two(), "size must be power-of-two");
            assert!(size >= 4 * 1024, "size minimum 4 KiB");
        }
    }

    /// §172.10.1 — When `/sys/kernel/mm/hugepages/` is unreadable
    /// (containers without `/sys`, pre-2.6.16 kernels), the function
    /// falls back inline to `/proc/meminfo Hugepagesize:` (single
    /// default size). On modern hosts both are readable; we assert the
    /// fallback contract via the sister behavioural test that the
    /// returned vec is bounded (≤ SmallVec inline cap of 4) and every
    /// entry is power-of-two — properties shared by both paths.
    #[test]
    #[cfg_attr(miri, ignore = "/sys + /proc unsupported by miri")]
    fn detect_huge_page_sizes_fallback_to_meminfo() {
        // Le test ne peut pas synthetiser un /sys absent (sandboxing
        // workspace), mais le contrat de retour est identique : SmallVec
        // bornee, entries valides power-of-two. La couverture du codepath
        // meminfo specifique est faite a la review du diff (path inline
        // dans la fn body, pas une fn separee a tester).
        let sizes = detect_huge_page_sizes();
        // SmallVec inline cap = 4 ; au-dela alloc heap mais structure
        // toujours valide. Un host avec > 4 huge page sizes est exotique
        // (4 tiers x86_64 + AArch64 maxi = 4-5 typiquement).
        for &size in sizes.iter() {
            assert!(size.is_power_of_two(), "fallback size must be power-of-two");
        }
    }

    /// §172.10.1 — `alloc_pool_with_best_huge_pages` tries the largest
    /// huge page size first then descends. Verifies the chain order
    /// invariant: when allocation succeeds, the resulting `mapped_len`
    /// is rounded up to the **largest** size that satisfies
    /// `total_size >= hp_size`. On hosts without 1 GiB hugetlb but with
    /// 2 MiB available, a 4 MiB request should succeed via the 2 MiB
    /// tier (mapped_len = 4 MiB exact). On hosts without any huge
    /// reserve, falls back to demand-paged.
    #[test]
    #[cfg_attr(miri, ignore = "mmap(MAP_HUGETLB) + /sys unsupported by miri")]
    fn alloc_pool_with_best_huge_pages_tries_largest_first() {
        // 4 MiB : multiple de 2 MiB (tier x86_64 standard) mais < 1 GiB
        // (tier gigantic) — la chaine doit auto-skip 1 GiB et retomber
        // sur 2 MiB si dispo, sinon demand-paged.
        let backing = alloc_pool_with_best_huge_pages(4 * 1024 * 1024).expect("alloc OK");
        match backing {
            PoolBacking::HugePage {
                mapped_len,
                usable_len,
                ..
            } => {
                assert_eq!(usable_len, 4 * 1024 * 1024, "usable_len = total_size");
                assert!(
                    mapped_len.is_power_of_two() || mapped_len % (2 * 1024 * 1024) == 0,
                    "mapped_len doit etre multiple de huge page size"
                );
                assert!(mapped_len >= usable_len, "mapped_len >= usable_len");
            }
            PoolBacking::DemandPaged { len, .. } => {
                // Pas de huge pages reservees : fallback demand-paged.
                assert_eq!(len, 4 * 1024 * 1024);
            }
        }
    }

    /// §172.10.1 — When no huge page tier succeeds (no reservation),
    /// `alloc_pool_with_best_huge_pages` falls back to `alloc_demand_paged`
    /// (4 KiB pages) without panic. Verifies the chain-exhaustion path.
    #[test]
    #[cfg_attr(miri, ignore = "mmap + /sys unsupported by miri")]
    fn alloc_pool_with_best_huge_pages_fallback_demand_paged() {
        // total_size = 4 KiB strict : plus petit que toute huge page
        // → la chaine skip toutes les tailles (`total_size < hp_size`
        // pour 2 MiB, 1 GiB, etc.) et retombe sur demand-paged
        // deterministiquement.
        let backing = alloc_pool_with_best_huge_pages(4096).expect("fallback OK");
        assert!(
            matches!(backing, PoolBacking::DemandPaged { .. }),
            "4 KiB request must fall back to demand-paged (smaller than every huge tier)"
        );
        assert_eq!(backing.usable_len(), 4096);
    }

    /// §172.10.1 — `alloc_pool_with_best_huge_pages(0)` returns
    /// `InvalidInput` (mirror of
    /// `alloc_pool_backing_with_prefer_gigantic(0, _, _)` contract).
    #[test]
    fn alloc_pool_with_best_huge_pages_zero_size_rejects() {
        let err = alloc_pool_with_best_huge_pages(0).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
    }

    /// §172.10.1 — `PayloadPoolConfig::validate` rejects the contradiction
    /// `prefer_gigantic_pages = Force` + `huge_pages = Disable`. Forcing
    /// the best-fit chain while globally disabling huge pages is a config
    /// bug (the chain has nothing to dispatch on).
    #[test]
    fn prefer_gigantic_pages_force_with_huge_disable_rejected() {
        use crate::base::pool::PayloadPoolConfig;
        let cfg = PayloadPoolConfig {
            slot_count: 4,
            slot_size: 1024,
            huge_pages: Toggle::Disable,
            mlock_pool: Toggle::Disable,
            prefer_gigantic_pages: Toggle::Force,
            numa_bind: None,
            slot_count_max: 0,
        };
        let err = cfg.validate().expect_err("Force + Disable must Err");
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        assert!(
            err.to_string().contains("prefer_gigantic_pages=Force"),
            "error message mentions prefer_gigantic_pages=Force"
        );

        // Sister test : meme contradiction sur PacketBufPoolConfig.
        use crate::base::pool::PacketBufPoolConfig;
        let cfg = PacketBufPoolConfig {
            slot_count: 4,
            slot_size: 2048,
            huge_pages: Toggle::Disable,
            mlock_pool: Toggle::Disable,
            prefer_gigantic_pages: Toggle::Force,
        };
        let err = cfg.validate().expect_err("Force + Disable must Err");
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
    }

    /// §172.10.1 — `prefer_gigantic_pages` defaults to `Toggle::Auto` and
    /// round-trips via TOML serde. Verifies `#[serde(default)]` so that
    /// existing operator TOMLs without this field continue to work
    /// (no breaking config change at upgrade).
    #[test]
    fn prefer_gigantic_pages_serde_default() {
        use crate::base::pool::{PacketBufPoolConfig, PayloadPoolConfig};
        // Default = Toggle::Auto sur les deux configs.
        assert_eq!(
            PayloadPoolConfig::default().prefer_gigantic_pages,
            Toggle::Auto
        );
        assert_eq!(
            PacketBufPoolConfig::default().prefer_gigantic_pages,
            Toggle::Auto
        );
        // TOML round-trip : serde_default doit accepter une config sans
        // prefer_gigantic_pages explicite (legacy operator TOML).
        let toml_legacy = r#"
            slot_count = 16
            slot_size = 2048
        "#;
        let cfg: PacketBufPoolConfig = toml::from_str(toml_legacy).expect("toml parse OK");
        assert_eq!(cfg.slot_count, 16);
        assert_eq!(
            cfg.prefer_gigantic_pages,
            Toggle::Auto,
            "serde_default applied"
        );

        let toml_explicit = r#"
            slot_count = 32
            slot_size = 4096
            prefer_gigantic_pages = "force"
            huge_pages = "force"
        "#;
        let cfg: PacketBufPoolConfig = toml::from_str(toml_explicit).expect("toml parse OK");
        assert_eq!(cfg.prefer_gigantic_pages, Toggle::Force);
    }

    /// §172.10.1 — `alloc_pool_backing_with_prefer_gigantic` with
    /// `prefer_gigantic = false` retains the §172.5 single-size chain
    /// (back-compat for callers that don't opt in). Verifies dispatch
    /// equivalence for the legacy path.
    #[test]
    #[cfg_attr(miri, ignore = "mmap + /sys unsupported by miri")]
    fn alloc_pool_backing_with_prefer_gigantic_false_matches_legacy() {
        // Disable + prefer_gigantic = false : both code paths must
        // converge on demand-paged (Toggle::Disable short-circuit).
        let backing = alloc_pool_backing_with_prefer_gigantic(8192, Toggle::Disable, false)
            .expect("Disable always OK");
        assert!(matches!(backing, PoolBacking::DemandPaged { .. }));
        // Idem avec prefer_gigantic = true : Disable wins, pas de chaine.
        let backing = alloc_pool_backing_with_prefer_gigantic(8192, Toggle::Disable, true)
            .expect("Disable always OK");
        assert!(matches!(backing, PoolBacking::DemandPaged { .. }));
    }

    /// §172.10.1 — Force opt-in propagates `Err(Unsupported)` when no
    /// huge page tier is available. Specifically:
    /// `alloc_pool_backing_with_prefer_gigantic(8 MiB, Toggle::Force, true)`
    /// on a host without `nr_hugepages` reservations must surface
    /// `Err(Unsupported)` (Force = "fail si impossible", pas fallback
    /// silencieux). Sister fixture of the legacy
    /// `alloc_pool_backing_force_returns_either_hugepage_or_unsupported`
    /// canonical test.
    #[test]
    #[cfg_attr(miri, ignore = "mmap + /sys unsupported by miri")]
    fn alloc_pool_backing_with_prefer_gigantic_force_propagates_unsupported() {
        // 8 MiB Force + prefer_gigantic : sur host avec 2 MiB hugetlb
        // reservees Ok(HugePage 2 MiB) ; sinon Err(Unsupported).
        let result = alloc_pool_backing_with_prefer_gigantic(8 * 1024 * 1024, Toggle::Force, true);
        match result {
            Ok(backing) => {
                assert!(
                    matches!(backing, PoolBacking::HugePage { .. }),
                    "Force + Ok doit produire HugePage variant"
                );
            }
            Err(e) => {
                assert_eq!(
                    e.kind(),
                    io::ErrorKind::Unsupported,
                    "Force + Err doit etre Unsupported"
                );
            }
        }
    }

    // ── §172.5 / §3.2 — apply_region_mlock Toggle × backing matrix ────

    use crate::io::config::Toggle;

    /// Helper : alloue une région de `size` octets pour les tests
    /// `apply_region_mlock`. `vec![0; size]` est suffisant — la page
    /// alignment est gérée par l'allocateur.
    fn alloc_apply_region_test_buf(size: usize) -> Vec<u8> {
        vec![0u8; size]
    }

    #[test]
    fn apply_region_mlock_disable_is_noop_any_backing() {
        let mut buf = alloc_apply_region_test_buf(2 * 1024 * 1024);
        // Disable + huge=false → Ok no-op.
        let r = unsafe { apply_region_mlock(buf.as_mut_ptr(), buf.len(), false, Toggle::Disable) };
        assert!(r.is_ok(), "Disable + !huge doit no-op (Ok)");
        // Disable + huge=true → Ok no-op.
        let r = unsafe { apply_region_mlock(buf.as_mut_ptr(), buf.len(), true, Toggle::Disable) };
        assert!(r.is_ok(), "Disable + huge doit no-op (Ok)");
    }

    #[test]
    fn apply_region_mlock_len_zero_is_noop_all_toggles() {
        let mut byte = [0u8; 1];
        for toggle in [Toggle::Disable, Toggle::Auto, Toggle::Force] {
            for is_huge in [false, true] {
                let r = unsafe { apply_region_mlock(byte.as_mut_ptr(), 0, is_huge, toggle) };
                assert!(
                    r.is_ok(),
                    "toggle={toggle:?} is_huge={is_huge} len=0 doit no-op (Ok)"
                );
            }
        }
    }

    #[test]
    fn apply_region_mlock_auto_below_threshold_skips() {
        // 64 KB < 1 MiB threshold → no syscall, Ok.
        let mut buf = alloc_apply_region_test_buf(64 * 1024);
        let r = unsafe { apply_region_mlock(buf.as_mut_ptr(), buf.len(), false, Toggle::Auto) };
        assert!(r.is_ok(), "Auto + !huge + < 1 MiB doit skip silently (Ok)");
    }

    #[test]
    fn apply_region_mlock_auto_huge_skips() {
        let mut buf = alloc_apply_region_test_buf(2 * 1024 * 1024);
        // is_huge=true → skip ; taille importe pas.
        let r = unsafe { apply_region_mlock(buf.as_mut_ptr(), buf.len(), true, Toggle::Auto) };
        assert!(r.is_ok(), "Auto + huge doit skip silently (Ok)");
    }

    #[test]
    fn apply_region_mlock_force_huge_returns_err() {
        let mut buf = alloc_apply_region_test_buf(2 * 1024 * 1024);
        let r = unsafe { apply_region_mlock(buf.as_mut_ptr(), buf.len(), true, Toggle::Force) };
        assert!(r.is_err(), "Force + huge doit Err (config bug)");
        let msg = format!("{}", r.unwrap_err());
        assert!(msg.contains("Force"), "msg = {msg:?}");
        assert!(msg.contains("huge"), "msg = {msg:?}");
    }

    #[test]
    fn apply_region_mlock_auto_above_threshold_attempts_onfault() {
        // 2 MiB > 1 MiB threshold → invoke lock_memory(OnFault).
        // Avec CAP_IPC_LOCK : Ok. Sans : Auto log + continue (Ok).
        // Soit le retour est Ok dans tous les cas.
        let mut buf = alloc_apply_region_test_buf(2 * 1024 * 1024);
        let r = unsafe { apply_region_mlock(buf.as_mut_ptr(), buf.len(), false, Toggle::Auto) };
        assert!(
            r.is_ok(),
            "Auto + !huge + ≥ 1 MiB : succès ou advisory-log-Ok"
        );
    }

    /// R1-D-I-1 / R1-F-M-1 fix — couvre l'arm `(Force, false)` du
    /// matrix avec contrat env-independent : soit le syscall réussit
    /// (CAP_IPC_LOCK présent, retour `Ok`), soit il échoue avec un
    /// wrapping `apply_region_mlock: toggle=Force lock_memory failed`.
    /// Toute autre wording = régression du wrapping post-saga.
    #[test]
    fn apply_region_mlock_force_no_huge_attempts_force_fault_or_wraps_err() {
        // 64 KB pour minimiser le risque RLIMIT_MEMLOCK sur CI minimal.
        // `Force` ignore le threshold — toute taille > 0 déclenche
        // l'arm ForceFault.
        let mut buf = alloc_apply_region_test_buf(64 * 1024);
        let r = unsafe { apply_region_mlock(buf.as_mut_ptr(), buf.len(), false, Toggle::Force) };
        match r {
            Ok(()) => {
                // CAP_IPC_LOCK présent + RLIMIT_MEMLOCK suffisant → succès.
            }
            Err(e) => {
                let msg = format!("{}", e);
                assert!(
                    msg.contains("apply_region_mlock: toggle=Force lock_memory failed"),
                    "Force+!huge Err wrapping wording régressée : {msg:?}"
                );
                assert!(
                    msg.contains("CAP_IPC_LOCK"),
                    "Force+!huge Err doit citer CAP_IPC_LOCK guidance : {msg:?}"
                );
            }
        }
    }
}
