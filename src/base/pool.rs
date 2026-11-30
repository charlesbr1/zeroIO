use std::cell::UnsafeCell;
use std::fmt;
use std::mem::MaybeUninit;
use std::ops::Range;
use std::ptr::NonNull;
use std::sync::atomic::{fence, AtomicBool, AtomicU32, Ordering};
use std::sync::Arc;
// `Mutex` guards the §172.12.3.2 grow/shrink iovec scratch (Linux-only path).
#[cfg(target_os = "linux")]
use std::sync::Mutex;

use crossbeam_queue::ArrayQueue;
use serde::{Deserialize, Serialize};
use smallvec::{smallvec, SmallVec};

use super::pool_multi_tier::MultiTierPool;

/// §172.12.3.3 — Per-shard adaptive pool sizing controller
/// ([`PoolAdaptiveController`]). Reads PSI + per-tier watermarks on the 1 Hz
/// cold tick and drives [`TieredPayloadPool::grow_tier`] /
/// [`TieredPayloadPool::shrink_tier`]. Gated `all(target_os = "linux",
/// feature = "pool-adaptive")` — clean dead-code elim on non-Linux /
/// `default-features = false` (HFT / embedded).
///
/// [`PoolAdaptiveController`]: adaptive::PoolAdaptiveController
#[cfg(all(target_os = "linux", feature = "pool-adaptive"))]
pub mod adaptive;

use super::io_types::TxPacket;
use crate::io::config::Toggle;
use crate::io::linux_uring::capabilities::KernelCapabilities;
#[cfg(target_os = "linux")]
use crate::io::linux_uring::huge_pages::{alloc_pool_backing_with_prefer_gigantic, PoolBacking};

/// §172.10.2 — Re-export du helper NUMA `mbind` (Linux only).
///
/// Le helper vit dans `io::linux_uring::huge_pages` (sister precedent
/// `advise_dontdump` §172.8.17, syscall-on-region pattern). Re-exporte ici
/// pour conformite au plan body §172.10.2 (`base/pool.rs` reference path)
/// et pour proximite avec `PoolBacking::ptr()` / `mapped_len()` que le
/// caller du wire-in (`UringUdp::bind` post-§172.7.5) consomme.
///
/// Forward-flag : `F-§172.10.2-shard-numa-wire` — wire-in dans le shard
/// runtime apres `alloc_pool_backing` + avant `register_buffers`. Pickup
/// au step 7.5 quand `shard_numa_node` est connu (CPU topology).
///
/// Pointer-width gate : helper passe un `*const u64` nodemask qui ne matche
/// le kernel ABI `unsigned long *` que sur LP64. Re-export gate
/// `target_pointer_width = "64"` aligne avec la fn gate dans `huge_pages.rs`.
#[cfg(all(target_os = "linux", target_pointer_width = "64"))]
pub use crate::io::linux_uring::huge_pages::bind_region_to_numa_node;

/// §172.10.5 — Re-export du helper `madvise(MADV_COLLAPSE)` (Linux only).
///
/// Sister precedent `bind_region_to_numa_node` (§172.10.2) : helper vit
/// dans `io::linux_uring::huge_pages` (syscall-on-region pattern, parite
/// avec `advise_dontdump` §172.8.17), re-exporte ici pour conformite au
/// plan body §172.10.5 (`base/pool.rs` reference path) et pour proximite
/// avec `PoolBacking::ptr()` / `mapped_len()` que le caller du wire-in
/// (`UringUdp::maybe_collapse_thp` post-§172.7.5) consomme.
///
/// Forward-flag : `F-§172.10.5-thp-collapse-wire` — wire-in dans le shard
/// runtime au cold tick 1 Hz post-warmup (30 s + 10 K packets gate).
/// Pickup au step §172.7.5 quand le cold tick infra est connu (CPU topology
/// + tick driver). Voir rustdoc dans `huge_pages.rs::try_collapse_thp`.
///
/// Pointer-width gate : helper exige LP64 (sister precedent `bind_region_*`).
/// Re-export gate `target_pointer_width = "64"` aligne avec la fn gate.
#[cfg(all(target_os = "linux", target_pointer_width = "64"))]
pub use crate::io::linux_uring::huge_pages::try_collapse_thp;

// .6a-3c — `FixedFreeList` strippé (legacy single-owner free-list pour
// `PacketBufPool`). Le path façade équivalent vit dans `pool_freestack.rs`
// (`PoolFreeStack`, packed `(gen, refcount)` u64, multi-thread-safe).

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
/// Errors returned by the fixed-capacity transport pools and lease guards.
pub enum PoolError {
    /// No free slot is currently available.
    Exhausted,
    /// Another active reader or writer currently owns the slot.
    Busy,
    /// Payload fan-out requires at least one target shard.
    ZeroShardCount,
    /// One payload does not fit in the configured slot size.
    PayloadTooLarge {
        /// Requested payload length.
        len: usize,
        /// Configured slot capacity.
        slot_size: usize,
    },
    /// One packet does not fit in the configured slot size.
    PacketTooLarge {
        /// Requested packet length.
        len: usize,
        /// Configured slot capacity.
        slot_size: usize,
    },
    /// One recipients list exceeds the configured capacity.
    TooManyRecipients {
        /// Requested recipient count.
        len: usize,
        /// Configured slot capacity.
        recipients_per_slot: usize,
    },
    /// One TX batch exceeds the configured capacity.
    BatchTooLarge {
        /// Requested packet count.
        len: usize,
        /// Configured slot capacity.
        packets_per_batch: usize,
    },
    /// The lease points outside the slot bounds.
    LeaseOutOfBounds,
    /// The lease generation no longer matches the current slot contents.
    StaleLease,
    /// The lease was already released previously.
    AlreadyReleased,
    /// §172.12.2c-rev R2 M3 — The lease encodes a `tier_id` ≥ `tier_count()`
    /// of the target pool (forged / replay / cross-pool reuse). Defense-in-
    /// depth at the public `try_read` / `release_shard_ref` entry. Distinct
    /// from `StaleLease` (generation drift) for observability.
    InvalidTier {
        /// The decoded `tier_id` from the lease's `slot_idx`.
        tier_id: u8,
        /// The pool's `tier_count()` at the moment of dispatch.
        tier_count: u8,
    },
}

// ─── Payload pool ─────────────────────────────────────────────────────────

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
/// Shared lease referencing one immutable payload slot.
#[must_use = "PayloadLease libère via fetch_sub(remaining_shards) — ignorer = leak du slot pool"]
pub struct PayloadLease {
    /// Pool slot index, encoded `slot_idx = (tier_id << POOL_TIER_SHIFT) |
    /// raw_slot_idx` per §172.12.2b F2 encoding. Budget : 2^29 = 536 M slots
    /// per tier (N=8, current) ; 2^28 = 268 M slots per tier if N=16 future
    /// bump (generalist transport CDN / broker use case per
    /// transport-agnostic design) — both ample.
    ///
    /// §172.12.2b-rev A7-M2 — **Wire-format version : v1** (POOL_TIER_BITS=3).
    /// Any bump to `POOL_TIER_BITS` is a wire-format breaking change : serialized
    /// leases from runtime A decode WRONG in runtime B if BITS differs. Currently
    /// `PayloadLease` lifetimes are intra-process (shard ↔ dispatcher via IPC ring,
    /// not persisted) so this is theoretical, but tracked here for any future
    /// persistence saga (replay / snapshot / cross-version IPC).
    pub slot: u32,
    /// Start offset inside the slot.
    pub offset: u32,
    /// Visible payload length in bytes.
    pub len: u32,
    /// Slot generation used to reject stale leases.
    pub generation: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
/// Configuration for the fixed-capacity shared payload pool.
pub struct PayloadPoolConfig {
    /// Number of slots owned by the pool. `0` is the auto-resolve sentinel
    /// (the wrapping `TieredPayloadPoolConfig::resolve` populates the value
    /// from `network_shard_count` at boot). Operators can override per
    /// tier via TOML `[payload_pool.<tier>] slot_count = N`.
    #[serde(default)]
    pub slot_count: usize,
    /// Capacity in bytes for each slot. `0` is rejected at runtime by
    /// `PayloadPool::new` ; tier-aware defaults (2048 / 65536) are
    /// populated by `TieredPayloadPoolConfig`'s helper fns at TOML
    /// deserialize time when the sub-table is omitted.
    #[serde(default)]
    pub slot_size: usize,
    /// §172.5 — Tente d'allouer le backing du pool sur des huge pages
    /// (`mmap(MAP_HUGETLB)` Linux). Auto = silencieux fallback DemandPaged
    /// si non disponible ; Force = fail-fast au boot ; Disable = jamais.
    /// Pertinent uniquement quand `slot_count * slot_size >= huge_page_size`.
    /// `PayloadPool::new` consomme cette valeur et alloue un backing
    /// contigu (`alloc_pool_backing`) au lieu de `Vec<u8>` per-slot —
    /// `huge_pages = Auto` materialise le mapping HugePage si dispo.
    #[serde(default)]
    pub huge_pages: Toggle,
    /// §172.5 — `mlock` du backing du pool (CAP_IPC_LOCK requis ;
    /// systemd `LimitMEMLOCK=infinity`). Matrice `Toggle × backing`
    /// (cf. plan §172.5 "mlock selectif : pools, stack, FixedSlab" matrix
    /// table) :
    /// - Auto + DemandPaged : `lock_memory(OnFault) [mlock2 MLOCK_ONFAULT]`
    ///   si pool >= 1 MiB ; lock uniquement les pages deja faultees,
    ///   preserve la demand-paging. Fallback silencieux EPERM/ENOMEM.
    /// - Auto + HugePage : skip (pages deja kernel-pinnees).
    /// - Disable : pas de `mlock`.
    /// - Force + DemandPaged : `lock_memory(ForceFault) [POSIX mlock force-fault
    ///   all pages]` — semantique "operateur veut le pool pin en entier",
    ///   materialise et pin toutes les pages immediatement (pas une lock
    ///   partielle on-fault qui laisserait des pages swappables). Err sur
    ///   ENOMEM/EPERM. Cf. R1-I-3 : LockMode est volontairement biased par
    ///   Toggle pour respecter l'intent operateur.
    /// - Force + HugePage : erreur de config au boot (pas un no-op silencieux,
    ///   detecte par `PayloadPoolConfig::validate`).
    #[serde(default)]
    pub mlock_pool: Toggle,
    /// §172.10.1 — Opt-in pour la chaine de huge pages best-fit
    /// (`alloc_pool_with_best_huge_pages` : 1 GiB → 2 MiB → ... →
    /// demand-paged) au lieu de la chaine §172.5 single-size (default
    /// huge page size uniquement).
    ///
    /// Effet : `PayloadPool::new` consomme cette valeur et dispatche sur
    /// `alloc_pool_backing_with_prefer_gigantic` qui essaye chaque tier
    /// huge page disponible en ordre decroissant. Pour un pool >= 1 GiB
    /// avec `nr_hugepages_1G > 0`, resultat = 1 entry TLB (vs N entries
    /// avec 2 MiB pages). Pour un pool plus petit, le tier 1 GiB est
    /// auto-skip dans la chaine (`total_size < hp_size`) et le tier 2 MiB
    /// est essaye next — pas de regression vs §172.5 baseline.
    ///
    /// Combinations :
    /// - `Auto` (default) : best-fit chain si `huge_pages != Disable` ;
    ///   silent fallback demand-paged si tous les tiers echouent.
    /// - `Force` : best-fit chain ; fail-fast si tous les tiers echouent
    ///   (necessite `huge_pages != Disable`, valide au boot).
    /// - `Disable` : skip best-fit, suit la chaine §172.5 single-size
    ///   exclusivement.
    ///
    /// Pertinent uniquement quand `slot_count * slot_size >= 1 GiB` ;
    /// pour les pools transport canoniques 24 MiB / 16 MiB, l'effet est
    /// limite a la fallback chain (pas de tier 1 GiB declenche).
    ///
    /// Generalist transport applicability (cf. transport-agnostic design) :
    /// HTTP edge proxy receive arena, CDN cache shard hot tier, message
    /// broker partition frame buffer, trading order-router L2 shard, file
    /// cache page pool — tout pool long-lived >= 1 GiB beneficie d'une
    /// entry TLB unique (vs N entries au tier 2 MiB), reduisant
    /// dTLB-load-misses sur les recv/dispatch hot paths.
    #[serde(default)]
    pub prefer_gigantic_pages: Toggle,
    /// §172.12.2f — Per-tier NUMA node override propagated from
    /// `PoolTier.numa_bind` by `MultiTierPool::new`. `None` (default) =
    /// inherit `shard_numa_node` propagated through `UringUdpConfig`
    /// (F-§172.10.2-shard-numa-wire, CLOSED FINAL §172.7.5). Consumed by
    /// the wire-in `bind_region_to_numa_node(ptr, len, node)` helper
    /// (huge_pages.rs:401) in `UringUdp::bind` to place pool pages on the
    /// shard-local node at boot. Per-tier override takes precedence over
    /// shard default to allow operator placement of large-tier on a
    /// cross-NUMA node for memory-pressure balancing while small-tier
    /// stays on the fast local node.
    #[serde(default)]
    pub numa_bind: Option<u32>,
    /// §172.12.3.1 foundation — Strategy A backing ceiling. `0` (default) =
    /// inherit `slot_count` (legacy fixed-size pool, no Strategy A headroom).
    /// `slot_count_max > slot_count` enables runtime grow up to this cap via
    /// `TieredPayloadPool::grow_tier` (§172.12.3.2). Backing mmap region is
    /// dimensionned `slot_count_max × slot_size` at boot ; RSS follows
    /// demand-paging (cold pages stay zero-VMA via overcommit). On
    /// `grow_tier`, `MADV_POPULATE_WRITE` pre-faults the activated range ;
    /// on `shrink_tier`, `MADV_FREE` releases pages back to kernel without
    /// `munmap` (zero VMA fragmentation). F_SEAL_GROW sealed at memfd boot
    /// per §172a.2.
    ///
    /// Constraints (enforced by `validate()`) :
    /// - `slot_count_max == 0` OR `slot_count_max >= slot_count`.
    /// - `slot_count_max < POOL_RAW_SLOT_LIMIT` (= 2^29 strict, F2 encoding
    ///   ceiling — value `2^29` is REJECTED by `validate()` per the
    ///   `>= POOL_RAW_SLOT_LIMIT` check, R8 F5 cure : strict vs `<=` doc).
    /// - `slot_count_max > slot_count` REJECTED with `mlock_pool = Force`
    ///   unless `huge_pages = Force`. Force-mlock on demand-paged backing
    ///   would pin the FULL headroom VSZ at boot, defeating Strategy A.
    ///
    /// **Operator note (B+C review H1.A2 + R1-D1 cure)** — interaction
    /// with `mlock_pool` × `huge_pages` matrix :
    /// - `mlock_pool = Auto` × Strategy A : `MLOCK_ONFAULT` (lock-as-faulted)
    ///   semantics on the headroom — only pages faulted by `grow_tier` get
    ///   pinned, headroom stays demand-paged. **Recommended for general
    ///   workloads.**
    /// - `mlock_pool = Auto` × `huge_pages = Force` × Strategy A : HugeTLB
    ///   pages are kernel-pinned by construction ; `Auto` mlock degrades
    ///   to a no-op (`Toggle::Auto` × HugePage = skip per `validate()`
    ///   matrix at L325-331). `slot_count_max × slot_size` of HugeTLB
    ///   MUST be reserved at boot (operator-sized via
    ///   `/proc/sys/vm/nr_hugepages`). **Recommended for HFT / determinism
    ///   workloads.**
    /// - `mlock_pool = Force` × `huge_pages = Force` × Strategy A :
    ///   REJECTED by `validate()` at L325-331 as a SEPARATE config-bug
    ///   check (mlock is no-op on kernel-pinned huge pages — operator
    ///   has a stale mental model). Use `Auto` × `Force` instead per row
    ///   above.
    /// - `mlock_pool = Force` × `huge_pages != Force` × Strategy A :
    ///   REJECTED by `validate()` (would force-pin headroom, defeating
    ///   demand-paging). Operator MUST opt for one of the 2 above OR set
    ///   `slot_count_max = 0`.
    #[serde(default)]
    pub slot_count_max: u32,
}

// Toggle implements Default via #[derive(Default)] in io/config.rs
// (`Toggle::Auto` is the canonical default per plan §172.5 "Configuration
// consolidée" Toggle::Auto canonical defaults).

// §172.5 Step 7 I-E2 fix — Copy ceiling per project guidelines §0.3 (≤ 32 B).
// Sister precedent : `UringSqpollConfig` at io/config.rs:82 (24 B / 32 B).
// §172.10.1 : 2 × usize (16 B) + 3 × Toggle (1 B chacun + 5 B padding
// alignement usize) = 24 B sur Linux 64-bit.
// §172.12.2f : ajout `numa_bind: Option<u32>` (8 B, 4-byte aligne, pas de
// niche) → 32 B exactement (16 + 8 + 3 + 5 padding).
// §172.12.3.1 foundation : ajout `slot_count_max: u32` (4 B, 4-aligne). Le
// compilateur place le u32 dans le slot de padding precedent (3 × Toggle
// occupent 3 B des 5 B de padding ; le u32 entre dans les 4 B restants
// d'aprés réordonnancement automatique non-#[repr(C)]). Total = 32 B
// exactement. Toute nouvelle field cassera l'assert.
const _: () = assert!(std::mem::size_of::<PayloadPoolConfig>() <= 32);

impl Default for PayloadPoolConfig {
    fn default() -> Self {
        Self {
            slot_count: 0,
            slot_size: 0,
            huge_pages: Toggle::Auto,
            mlock_pool: Toggle::Auto,
            prefer_gigantic_pages: Toggle::Auto,
            numa_bind: None,
            // §172.12.3.1 — `0` = legacy fixed-size pool. Adaptive sizing
            // requires operator opt-in via TOML override.
            slot_count_max: 0,
        }
    }
}

impl PayloadPoolConfig {
    /// Valide la matrice `mlock_pool × huge_pages` + `prefer_gigantic_pages
    /// × huge_pages` au boot.
    ///
    /// Plan §172.5 "mlock selectif" matrix table : `mlock=Force +
    /// huge=Force` = config bug (mlock no-op sur kernel-pinned pages).
    ///
    /// Plan §172.10.1 : `prefer_gigantic_pages=Force + huge_pages=Disable`
    /// = config contradiction (Force gigantic implique chaine huge active).
    /// `mlockall` n'est jamais utilise ; les pools huge pages sont deja
    /// kernel-pinnees, donc demander `mlock_pool=Force` cote operateur
    /// indique qu'il pense le pool swappable — l'operateur a un modele
    /// mental incorrect, on echoue explicitement.
    #[must_use = "validate() result must be observed before PayloadPool::new"]
    pub fn validate(&self) -> std::io::Result<()> {
        if matches!(self.mlock_pool, Toggle::Force)
            && matches!(self.huge_pages, Toggle::Force | Toggle::Auto)
        {
            // Auto + HugePage runtime case detecte au alloc_pool_backing :
            // si HugePage retourne, mlock skip silently. Ici on attrape
            // uniquement le cas explicite operateur. `Force + Auto` est
            // permis (peut tomber en DemandPaged si pas de huge pages —
            // mlock alors apply).
            if matches!(self.huge_pages, Toggle::Force) {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "PayloadPoolConfig: mlock_pool=Force + huge_pages=Force is a config bug \
                     (mlock is no-op on kernel-pinned huge pages). Use mlock_pool=Auto \
                     for the matrix.",
                ));
            }
        }
        // §172.10.1 — Force gigantic implique huge actif. Disable explicite
        // est une contradiction : on ne peut pas forcer la chaine best-fit
        // si huge pages est globalement off.
        if matches!(self.prefer_gigantic_pages, Toggle::Force)
            && matches!(self.huge_pages, Toggle::Disable)
        {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "PayloadPoolConfig: prefer_gigantic_pages=Force + huge_pages=Disable is a \
                 config contradiction (Force best-fit chain requires huge_pages != Disable). \
                 Set huge_pages=Auto/Force or prefer_gigantic_pages=Auto/Disable.",
            ));
        }
        // §172.12.3.1 foundation — Strategy A ceiling : si slot_count_max non
        // nul, il doit être >= slot_count (sinon adaptive grow ne pourrait
        // jamais activer plus que l'initial, ce qui défait le but) ET
        // <= POOL_RAW_SLOT_LIMIT (F2 encoding bits 0..29).
        if self.slot_count_max != 0 {
            if (self.slot_count_max as usize) < self.slot_count {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    format!(
                        "PayloadPoolConfig: slot_count_max ({}) < slot_count ({}) — \
                         Strategy A ceiling must be >= initial slot_count (or set 0 \
                         to inherit slot_count as the fixed pool size).",
                        self.slot_count_max, self.slot_count
                    ),
                ));
            }
            if self.slot_count_max >= POOL_RAW_SLOT_LIMIT {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    format!(
                        "PayloadPoolConfig: slot_count_max ({}) >= POOL_RAW_SLOT_LIMIT \
                         (2^29 = {}) — F2 encoding (POOL_TIER bits 29..31) would collide.",
                        self.slot_count_max, POOL_RAW_SLOT_LIMIT
                    ),
                ));
            }
            // §172.12.3.1 foundation (B+C review B1.A3 cure) — Strategy A
            // headroom (slot_count_max > slot_count) combined with
            // `mlock_pool = Force` and `huge_pages != Force` would
            // force-fault-lock the FULL headroom VSZ at boot (per
            // `apply_payload_mlock` Force+DemandPaged semantics, L177-183).
            // This pins ~slot_count_max × slot_size bytes when only ~slot_count
            // × slot_size bytes are actually in use, defeating the entire
            // point of Strategy A (demand-paging the headroom). Reject the
            // contradiction explicitly so the operator chooses : either
            // (a) `mlock_pool = Auto` for `MLOCK_ONFAULT` (lock-as-faulted),
            // (b) `huge_pages = Force` to defer locking to HugeTLB kernel-pin
            //     (mlock no-op on huge pages), OR
            // (c) `slot_count_max = 0` to disable Strategy A entirely.
            if (self.slot_count_max as usize) > self.slot_count
                && matches!(self.mlock_pool, Toggle::Force)
                && !matches!(self.huge_pages, Toggle::Force)
            {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    format!(
                        "PayloadPoolConfig: Strategy A headroom (slot_count_max={} > \
                         slot_count={}) + mlock_pool=Force + huge_pages={:?} would \
                         force-pin {} bytes of unused headroom (defeats demand-paging). \
                         Set mlock_pool=Auto for MLOCK_ONFAULT semantics, OR \
                         huge_pages=Force (mlock no-op on HugeTLB), OR slot_count_max=0 \
                         (disable Strategy A).",
                        self.slot_count_max,
                        self.slot_count,
                        self.huge_pages,
                        ((self.slot_count_max as usize) - self.slot_count)
                            .saturating_mul(self.slot_size),
                    ),
                ));
            }
        }
        Ok(())
    }
}

/// Slot meta-state — atomic counters only. Slot bytes live in the pool's
/// contiguous `backing` (single mmap or `Box<[u8]>` slab). `data_offset`
/// is the byte offset of this slot inside `backing`. Constant per-slot
/// (set once in `PayloadPool::new`) ; never written after init.
///
/// ## §172.8.6 — Atomic ordering rationale per field
///
/// The canonical audit table lives in plan §172.8.6 sub-section
/// *Atomic ordering audit* (each field has a dedicated line — C9 plan
/// body expansion). The per-field
/// doc-comments below are **self-contained**: no struct-level cross-ref,
/// the full ordering rationale sits next to the declaration. Loom: 8
/// harnesses declared (§172.8.6 task list, §172.9 wiring) cover the CAS
/// pairs and recycle/read races cross-thread. F-§172.8.6 audit completion
/// saga closed §172.9 Step 1 IMPL (cf. plan §172.9 Saga pickup).
struct PayloadSlot {
    data_offset: usize,
    /// §172.8.6 audit `base/pool.rs:PayloadSlot.generation` —
    /// `AtomicU32`; Load Acquire (try_read pre-check), Store Release
    /// (recycle bump). Single-writer (recycle owns the slot in the free
    /// stack) + multi-reader (try_read). Acquire pair publishes the new
    /// generation; reader Acquire-load forces refresh of the slot bytes
    /// downstream of the bump (no torn slot read post-recycle).
    generation: AtomicU32,
    /// §172.8.6 audit `base/pool.rs:PayloadSlot.len` — `AtomicU32`; Load
    /// Acquire (commit, try_read), Store Release (commit). Cross-thread
    /// visibility of the committed payload length. Release on commit
    /// publishes the bytes; Acquire on read pairs to observe `len` AND
    /// the slot bytes that precede it.
    len: AtomicU32,
    /// §172.8.6 audit `base/pool.rs:PayloadSlot.remaining_shards` —
    /// `AtomicU32`; Load Acquire (try_read, refcount CAS load), Store
    /// Release (commit init), AcqRel (refcount CAS). Multi-shard fanout.
    /// Commit Release publishes the shard count; CAS AcqRel decrements +
    /// observes the fanout of the other shards.
    remaining_shards: AtomicU32,
    /// §172.8.6 audit `base/pool.rs:PayloadSlot.active_readers` —
    /// `AtomicU32`; Store AcqRel (try_read fetch_add, release fetch_sub).
    /// Read-side guard against recycle. AcqRel on increment pairs with
    /// the recycle CAS; refcount-style with `remaining_shards` to prevent
    /// UAF.
    active_readers: AtomicU32,
    /// §172.8.6 audit `base/pool.rs:PayloadSlot.free_queued` —
    /// `AtomicBool`; Load Acquire (try_read pre-check, recycle
    /// pre-check), Store Release (recycle path). Tombstone flag —
    /// once `free_queued = true`, the slot is back in the free stack.
    /// Release on tombstone publishes the recycled state; Acquire on the
    /// read pre-check before any data access. **Initial state** :
    /// `AtomicBool::new(true)` at `PayloadSlot::new()` (NOT a Release
    /// store — `AtomicBool::new` is a plain constructor pre-`Arc`-share,
    /// so memory ordering is moot at init ; the rustdoc "Store Release"
    /// applies only to the post-share recycle path. E orthogonal review
    /// E4-H1 cure for the audit-table inconsistency).
    free_queued: AtomicBool,
}

// SAFETY : F9-C — slot bytes (vivant dans `PayloadPool::backing` ou
// `PayloadPool::slot_storage`) single-writer mediated by atomic CAS sur
// la free_slots queue. PayloadSlot ne contient plus la data ; les
// counters atomiques sont Sync par construction. Les bytes du slot sont
// accedes via `pool.slot_buf_ptr(slot.data_offset)` qui retourne *mut u8 ;
// le single-writer invariant tient parce que :
// - Ecriture exclusive via PayloadSlotReserved (pop atomique du free_slots).
// - Lecture partagee via PayloadReadGuard (active_readers > 0 prevent recycle).
// - Synchronisation donnees : remaining_shards Release (commit) / Acquire (try_read).
unsafe impl Sync for PayloadSlot {}

impl PayloadSlot {
    fn new(data_offset: usize) -> Self {
        Self {
            data_offset,
            generation: AtomicU32::new(0),
            len: AtomicU32::new(0),
            remaining_shards: AtomicU32::new(0),
            active_readers: AtomicU32::new(0),
            free_queued: AtomicBool::new(true),
        }
    }
}

/// §172.5 — Storage backend pour le buffer contigu d'un `PayloadPool`.
///
/// - `Native(PoolBacking)` : Linux uniquement, alloue via
///   `alloc_pool_backing` qui peut retourner DemandPaged ou HugePage selon
///   `config.huge_pages` et la disponibilite kernel.
/// - `Boxed(Box<[u8]>)` : fallback portable (cross-OS + slot_count == 0
///   trivial case). Initialise zero (Vec::resize) ; cross-OS macos/windows
///   passent par cette branche jusqu'a ce que les backends natifs
///   `PLAN-QUICHE-NETWORK-SHARD.md` §etape 8/9 livrent les equivalents.
enum PayloadStorage {
    #[cfg(target_os = "linux")]
    Native(PoolBacking),
    #[cfg(not(target_os = "linux"))]
    Boxed(Box<[u8]>),
}

impl PayloadStorage {
    /// Pointeur mutable au debut du buffer. Stable pour la vie du pool.
    #[inline]
    fn as_mut_ptr(&self) -> *mut u8 {
        match self {
            #[cfg(target_os = "linux")]
            Self::Native(b) => b.ptr(),
            #[cfg(not(target_os = "linux"))]
            // SAFETY : F9-D — Box<[u8]> as_ptr() returns aligned, valid ptr.
            // Cast en *mut u8 : single-writer invariant tient comme
            // explique sur PayloadSlot.
            Self::Boxed(b) => b.as_ptr() as *mut u8,
        }
    }

    /// Longueur utile (visible au caller).
    ///
    /// §172.5 Step 7 I-E6 fix — la branche cross-OS (`Boxed`) reste reservee
    /// au refactor §172.12.2 multi-tier ; sur Linux la fonction est consommee
    /// activement par `apply_payload_mlock` (drop du param `total_size` du caller).
    #[inline]
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    fn len(&self) -> usize {
        match self {
            #[cfg(target_os = "linux")]
            Self::Native(b) => b.usable_len(),
            #[cfg(not(target_os = "linux"))]
            Self::Boxed(b) => b.len(),
        }
    }
}

/// §172.12.3.1 foundation — `(ptr, len)` slice descriptor for `madvise`
/// targets returned by `PayloadPool::slice_range`. Plain POD : ptr into the
/// pool's stable backing (Strategy A invariant), len in bytes. Consumed by
/// `TieredPayloadPool::grow_tier` (`MADV_POPULATE_WRITE`) and `shrink_tier`
/// (`MADV_FREE`) in §172.12.3.2 ; documented in the foundation here so the
/// downstream sub-saga has a stable type to import.
///
/// **Design rationale (B+C review C1.A2 cure)** — Why a raw `(ptr, len)`
/// instead of the typestate guards (`PayloadLease` / `PayloadSlotReserved`
/// / `PayloadReadGuard`) used everywhere else in `PayloadPool` ? Because
/// the consumer is `libc::madvise`, a kernel syscall that operates on
/// page-aligned `(addr, len)` ranges WITHOUT dereferencing user memory
/// (advisory page-table ops only). The typestate guards mediate slot
/// LIFECYCLE (write → publish → read → recycle) — they don't fit a "range
/// of pages" semantic. The raw POD avoids round-tripping through the
/// typestate machinery for a use case that intentionally bypasses it.
/// Sister precedent : `backings_iter` returns `(ptr, usize, bool)` tuples
/// for the same reason (kernel-syscall consumers want raw memory).
///
/// # Safety contract
///
/// The `ptr` is into the pool backing (mmap or Box<[u8]>) and remains valid
/// for the pool's lifetime per Strategy A. Construction does NOT dereference
/// the bytes — the type is "ptr + len" only. The caller MUST keep the pool
/// alive across the syscall consuming this descriptor (typically via the
/// same `&PayloadPool` borrow used to call `slice_range`). Not `Send`/`Sync`
/// — single-shard cold-path use case.
#[derive(Debug, Copy, Clone)]
#[repr(C)]
pub struct SliceDesc {
    pub ptr: *mut u8,
    pub len: usize,
}

/// Bounded pool of immutable payload slots shared across shard fan-out paths.
pub struct PayloadPool {
    config: PayloadPoolConfig,
    /// Buffer contigu (single mmap ou Box<[u8]>) — sized `effective_max *
    /// slot_size` (Strategy A : VSZ ceiling, RSS follows demand-paging via
    /// overcommit). Optional : `None` quand `effective_max == 0` (degenerate
    /// pool autorise par certains tests/Default).
    storage: Option<PayloadStorage>,
    /// Per-slot metadata (atomic counters). Array length = `effective_max`
    /// (Strategy A) — slots `[current_slots..effective_max)` are pre-allocated
    /// metadata but NOT in the free queue at boot ; `grow_tier` (§172.12.3.2)
    /// activates them by pushing into `free_slots` + bumping `current_slots`.
    slots: Box<[PayloadSlot]>,
    free_slots: ArrayQueue<u32>,
    /// §172.12.3.1 foundation — runtime soft cap on active slots. Read by
    /// `try_checkout_raw` to reject `slot_idx >= current_slots` (the
    /// §172.12.3.2 checkout gate, SHIPPED) and by `all_retiring_released`
    /// (`Acquire`) ; written by `grow_tier` / `shrink_tier` (§172.12.3.2,
    /// SHIPPED) on the cold path (`Release`). Initial value =
    /// `config.slot_count` (Strategy A boot). Bounded by `effective_max`
    /// (slot array length, immutable post-boot).
    ///
    /// Ordering rationale : the `try_checkout_raw` gate reads `Relaxed` —
    /// the value semantics is "current operator-visible cap", a race with
    /// `grow_tier` widening the cap is benign (new slots become checkout-able
    /// lazily on the next checkout) and a race with `shrink_tier` is gated by
    /// `retiring_start` (separate atomic, `Acquire`-visible to checkout).
    /// `all_retiring_released` reads `Acquire` to pair with the grow/shrink
    /// `Release` store. Checkout (lease creation) and grow/shrink are
    /// shard-thread co-located (serialized), so the `Relaxed` read also sees
    /// the post-resize cap by program order (see `all_retiring_released`
    /// `# Concurrency model`).
    pub current_slots: AtomicU32,
    /// §172.12.3.1 foundation — shrink-in-progress marker. `u32::MAX` (init)
    /// = no shrink in progress ; `Some(n)` semantically = slots `[n..current_slots)`
    /// pending release after `shrink_tier` soft-refused new checkouts on
    /// those indices. Enables `WouldBlock` retry pattern on shrink when
    /// retiring slots still have outstanding refs.
    ///
    /// Ordering : `Acquire` reads on hot path (checkout) pair with the
    /// `Release` store from `shrink_tier` so the retiring boundary is
    /// monotonically observed across threads ; the gate is `if slot_idx
    /// >= retiring_start { reject the checkout }` which is benign-on-stale
    /// (max one extra checkout serviced before shrink_tier proceeds).
    /// R3-D5 cure : prose form (was `>=` at line-start which clippy reads
    /// as a quote marker via `doc_lazy_continuation`).
    pub retiring_start: AtomicU32,
    /// §172.12.3.1 foundation — runtime offset into the parent's flat
    /// registered iovec table (the per-tier SSoT for the kernel-table offset).
    /// Populated by `MultiTierPool::rebuild_prefix_sum` (`Release`) : **seeded
    /// at boot** in `MultiTierPool::new` / `from_pools` AND re-published at the
    /// end of every `grow_tier` / `shrink_tier` (§172.12.3.2 + §172.12.3.3).
    ///
    /// **§172.12.3.3 — hot-path consumer (SHIPPED).** The `submit_slot`
    /// `SendMsgZc` `buf_index` dispatch reads THIS field (`Acquire`, via
    /// `TierView.keepalive.tier(tier_id).base_buf_index`), so a non-last-tier
    /// resize that shifts the flat-table offsets is honoured. The boot seed
    /// makes it correct from tick 0 (== `tier_prefix_sum` at boot). The
    /// `MultiTierPool::tier_prefix_sum()` / `TierView.tier_prefix` snapshot is
    /// now the immutable BOOT baseline (test/diagnostic read only). The single
    /// shard thread owns both the resize (cold tick) and `submit_slot`, so the
    /// `Acquire`/`Release` is correctness/ordering documentation, not a
    /// contended race.
    ///
    /// Ordering : `Acquire` reads from the `buf_index = base + slot` dispatch ;
    /// `Release` writes from `rebuild_prefix_sum` (boot seed + every resize).
    pub base_buf_index: AtomicU32,
}

/// §172.5 — Construit le buffer contigu d'un PayloadPool selon
/// `config.huge_pages`/`config.mlock_pool` et applique la matrice
/// (cf. `PayloadPoolConfig::mlock_pool` doc-comment).
///
/// Linux : `alloc_pool_backing` retourne `PoolBacking::HugePage` si
/// `huge_pages != Disable` et que le pool >= huge_page_size avec dispo
/// kernel ; sinon DemandPaged. Cross-OS : `Box<[u8]>` zero-init.
///
/// `mlock_pool` est ensuite applique via `apply_payload_mlock` selon la
/// matrice plan §172.5 "mlock selectif : pools, stack, FixedSlab" matrix
/// table — voir doc-comment de cette fonction pour la dichotomie
/// `LockMode::OnFault` (Auto) vs `LockMode::ForceFault` (Force) (R1-I-3 :
/// Toggle biases LockMode pour respecter l'intent operateur "pin entier"
/// en Force vs "pin opportuniste" en Auto).
///
/// Saga 34 — `Option<PayloadStorage>` → `io::Result<Option<PayloadStorage>>`.
/// `Ok(None)` quand `total_size == 0` (degenerate pool), `Ok(Some(_))` sur
/// succes alloc, `Err` sur echec alloc (Force fail-fast OU demand-paged
/// fallback fail = OOM/quota mlock kernel). Les 2 panic! historiques
/// migrent vers Err pour cascade clean dans `PayloadPool::new`.
fn build_payload_storage(
    config: &PayloadPoolConfig,
    total_size: usize,
) -> std::io::Result<Option<PayloadStorage>> {
    if total_size == 0 {
        return Ok(None);
    }
    #[cfg(target_os = "linux")]
    {
        // §172.10.1 — `prefer_gigantic_pages` Toggle dispatche sur la
        // chaine best-fit (1 GiB → 2 MiB → ...). Toggle::Disable skip
        // explicitement (chaine §172.5 single-size) ; Auto/Force activent
        // best-fit. La validation `huge_pages × prefer_gigantic` est faite
        // au boot (`PayloadPoolConfig::validate`).
        let prefer_gigantic = !matches!(config.prefer_gigantic_pages, Toggle::Disable);
        match alloc_pool_backing_with_prefer_gigantic(
            total_size,
            config.huge_pages,
            prefer_gigantic,
        ) {
            Ok(backing) => {
                let is_huge = matches!(backing, PoolBacking::HugePage { .. });
                let storage = PayloadStorage::Native(backing);
                // §172.5 Step 7 I-E6 fix — drop total_size param, derive
                // from `storage.len()` inside apply_payload_mlock.
                // Saga 34 — apply_payload_mlock returns io::Result<()>,
                // propagation via `?` (Force+HugePage chanced + Force lock
                // failure cascades to PayloadPool::new caller).
                apply_payload_mlock(&storage, config, is_huge)?;
                Ok(Some(storage))
            }
            Err(e) => {
                // alloc_pool_backing avec Toggle::Force a deja propage l'Err.
                // Ici on ne peut etre que sur Toggle::Auto (silent fallback)
                // ou Toggle::Disable (Disable + total_size > 0 suit le path
                // demand-paged via la branche `huge_page_size == 0`). Un
                // echec ici signifie que meme demand-paged a echoue (OOM
                // kernel ou quota mlock) — Err car le shard ne peut
                // pas demarrer sans pool. Saga 34 migre `panic!` → `Err`
                // pour cascade clean dans `PayloadPool::new`.
                if matches!(config.huge_pages, Toggle::Force) {
                    return Err(std::io::Error::other(format!(
                        "PayloadPool: alloc_pool_backing failed with huge_pages=Force ({} bytes): {}",
                        total_size, e
                    )));
                }
                Err(std::io::Error::other(format!(
                    "PayloadPool: alloc_pool_backing demand-paged fallback failed ({} bytes): {}",
                    total_size, e
                )))
            }
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        // Cross-OS fallback : Box<[u8]> zero-init via vec!. macOS/Windows
        // backends natifs (PLAN-QUICHE-NETWORK-SHARD §etape 8/9) livreront
        // l'equivalent `vm_allocate VM_FLAGS_SUPERPAGE_SIZE_2MB` /
        // `VirtualAlloc MEM_LARGE_PAGES` quand elles seront en place.
        // §172.5 Toggle huge_pages no-op effectif sur ces plateformes
        // (advisory log au boot).
        let _ = config;
        let buf = vec![0u8; total_size].into_boxed_slice();
        Ok(Some(PayloadStorage::Boxed(buf)))
    }
}

// §172.5 (2026-05-15) — `MLOCK_AUTO_THRESHOLD` hoisté depuis ce fichier
// vers `io/linux_uring/huge_pages.rs` (single home pour les primitives
// de lock + le nouveau `apply_region_mlock` shared helper). Imported
// au top de ce fichier dans le bloc `use crate::io::linux_uring::huge_pages::{...}`.

/// §172.5 — Applique `mlock_pool` selon la matrice plan §172.5 "mlock
/// selectif : pools, stack, FixedSlab" matrix table.
///
/// §172.5 (2026-05-15) — refactored to a thin adapter calling the
/// shared `apply_region_mlock` helper in `io::linux_uring::huge_pages`.
/// The full matrix logic (Disable / Auto+huge / Auto+!huge / Force+huge
/// / Force+!huge + `len == 0` no-op guard) lives there ; this function
/// extracts `(ptr, len, is_huge)` from `(&PayloadStorage,
/// &PayloadPoolConfig)` and delegates. Behaviour identical to the
/// pre-refactor implementation (regression-guarded by the existing
/// payload-pool mlock tests).
///
/// Error / log message wording (R1-G-I-3 completion — covers BOTH arms) :
/// - Pre-refactor Force+huge Err  : "PayloadPool: mlock_pool=Force + huge_pages=Auto chanced into HugePage..."
/// - Post-refactor Force+huge Err : "apply_region_mlock: toggle=Force + is_huge=true — mlock no-op on..."
/// - Pre-refactor Auto-fail log   : "pool: mlock_pool=Auto + DemandPaged (mmap MAP_ANONYMOUS) + {} KB pool: lock_memory failed silently ..."
/// - Post-refactor Auto-fail log  : "apply_region_mlock: Auto + {} KB region — lock_memory failed silently ..."
/// Semantics + io::ErrorKind unchanged ; both prefixes now consistent
/// with the shared helper name. Operators grepping for `apply_region_mlock:`
/// hit ALL three callsites (FixedSlab + PayloadPool + PoolRegionHandle) — single
/// observability surface, sister-shape with the R3-I-1 single-source-of-truth
/// discipline applied to the const + matrix.
///
/// `total_size` est derive de `storage.len()` (R1-I-6 / Step 7 I-E6 :
/// source unique vs drift entre caller et callee).
#[cfg(target_os = "linux")]
fn apply_payload_mlock(
    storage: &PayloadStorage,
    config: &PayloadPoolConfig,
    is_huge: bool,
) -> std::io::Result<()> {
    let storage_len = storage.len();
    // SAFETY : F9-A — `storage.as_mut_ptr()` + `storage_len` viennent du
    // backing alloué dans `build_payload_storage`, vivant pour toute la
    // durée du pool (et a fortiori de cet appel).
    unsafe {
        crate::io::linux_uring::huge_pages::apply_region_mlock(
            storage.as_mut_ptr(),
            storage_len,
            is_huge,
            config.mlock_pool,
        )
    }
}

impl fmt::Debug for PayloadPool {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PayloadPool")
            .field("config", &self.config)
            .field("available_slots", &self.available_slots())
            .finish()
    }
}

impl PayloadPool {
    /// Creates one fixed-capacity payload pool.
    ///
    /// §172.5 — Le buffer est un mapping contigu unique de
    /// `slot_count * slot_size` octets, alloue via `alloc_pool_backing`
    /// (Linux : huge pages MAP_HUGETLB si `huge_pages != Disable` et
    /// taille au moins egale a `huge_page_size`, sinon DemandPaged ;
    /// cross-OS : `Box<[u8]>` zero-init).
    /// `mlock_pool` est ensuite applique selon la matrice plan §172.5
    /// "mlock selectif : pools, stack, FixedSlab" matrix table
    /// (Auto+DemandPaged - mlock si pool au moins 1 MiB ;
    /// Auto+HugePage - skip ; Force+DemandPaged - mlock obligatoire ;
    /// Force+HugePage - boot Err detecte par `validate`).
    ///
    /// # Panics
    /// Si `slot_count` depasse `POOL_RAW_SLOT_LIMIT` (2^29), les indices de slot
    /// entreraient en collision avec le champ `tier_id` (§172.12.2b F2 encoding).
    /// Si la matrice `mlock_pool=Force` + `huge_pages=Force` est passee
    /// (config bug — surface explicite via `validate` pre-call).
    /// Si `alloc_pool_backing` echoue avec `Toggle::Force` non satisfait.
    ///
    /// `_caps` parameter (F-F5-main-boot, plan body §F5 L613-L617) :
    /// plumbs `&KernelCapabilities` through the ctor for forward-compat
    /// with §172.12.2 multi-tier caps consumption (e.g. `caps.has_huge_pages_2mb`
    /// fail-fast on `Toggle::Force` config). Currently unused (`_` prefix)
    /// — kernel-feature presence is best-effort at PayloadPool boot via
    /// `alloc_pool_backing` syscall-outcome absorption. Forward-flag
    /// `F-F5-main-boot` stays OPEN until §172.12.2 lands the consumption.
    ///
    /// Saga 34 — Self → io::Result<Self>. Migration des 2 `.expect()` boot
    /// (validate + overflow) vers Err structuree, cascade `apply_payload_mlock`
    /// + `build_payload_storage` migrations via `?`. Sister-shape avec
    /// saga 33 `pool_region.rs::PoolRegionHandle::allocate_with`.
    pub fn new(config: PayloadPoolConfig, _caps: &KernelCapabilities) -> std::io::Result<Self> {
        // L'assert! reste : double-check defensif sur l'invariant
        // POOL_RAW_SLOT_LIMIT. Correctly enforced upstream par `validate()` ;
        // cet assert capture une regression eventuelle (operateur passant un
        // slot_count >= 2^29 sans config validation au boot).
        assert!(
            config.slot_count < POOL_RAW_SLOT_LIMIT as usize,
            "slot_count ({}) depasse la limite 2^29 (collision champ POOL_TIER bits 29-31)",
            config.slot_count
        );
        config.validate().map_err(|e| {
            std::io::Error::other(format!(
                "PayloadPoolConfig::validate failed (mlock_pool×huge_pages matrix): {e}"
            ))
        })?;
        // §172.12.3.1 foundation — Strategy A : si slot_count_max non nul,
        // il devient le ceiling d'allocation (backing + slots array + queue
        // capacity). Sinon (legacy) effective_max = slot_count (no headroom).
        // Le validate() ci-dessus garantit slot_count_max >= slot_count quand
        // non nul, donc effective_max >= slot_count toujours.
        let effective_max: usize = if config.slot_count_max == 0 {
            config.slot_count
        } else {
            config.slot_count_max as usize
        };
        let queue_capacity = effective_max.max(1);
        let free_slots = ArrayQueue::new(queue_capacity);
        // §172.5 + §172.12.3.1 Strategy A — Total buffer = effective_max *
        // slot_size (VSZ ceiling). RSS suit demand-paging via overcommit
        // Linux. checked_mul protège l'overflow théorique (slot_count_max
        // < 2^29 garanti par validate ; slot_size operateur-fourni).
        let total_size = effective_max.checked_mul(config.slot_size).ok_or_else(|| {
            std::io::Error::other(format!(
                "PayloadPool: effective_max ({}) * slot_size ({}) overflow usize",
                effective_max, config.slot_size
            ))
        })?;
        let storage = build_payload_storage(&config, total_size)?;
        // §172.12.3.1 Strategy A — slots metadata array sized at effective_max
        // (pre-allocate metadata for all potential slots). Free queue only
        // populated with `[0..slot_count)` ; the activation of slots
        // `[slot_count..effective_max)` is deferred to `TieredPayloadPool::grow_tier`
        // (§172.12.3.2) which pushes them into `free_slots` + bumps
        // `current_slots`.
        let mut slots = Vec::with_capacity(effective_max);
        for slot_idx in 0..effective_max {
            let data_offset = slot_idx * config.slot_size;
            slots.push(PayloadSlot::new(data_offset));
            if slot_idx < config.slot_count {
                let _ = free_slots.push(slot_idx as u32);
            }
        }
        Ok(Self {
            config,
            storage,
            slots: slots.into_boxed_slice(),
            free_slots,
            // §172.12.3.1 adaptive sizing state (Strategy A).
            current_slots: AtomicU32::new(config.slot_count as u32),
            // u32::MAX sentinel = no shrink in progress ; flip to `Some(n)`
            // semantically by shrink_tier (§172.12.3.2) marking slots
            // `[n..current_slots)` retiring.
            retiring_start: AtomicU32::new(u32::MAX),
            // 0 = initial. Populated by MultiTierPool::rebuild_prefix_sum :
            // seeded at boot in MultiTierPool::{new,from_pools} + re-published
            // after every grow_tier/shrink_tier (§172.12.3.2/.3). A STANDALONE
            // PayloadPool (not inside a MultiTierPool) keeps it 0 for life.
            base_buf_index: AtomicU32::new(0),
        })
    }

    /// Pointeur mutable a l'origine du slot dans le buffer contigu. Stable
    /// pour la vie du pool. Caller doit respecter le single-writer
    /// invariant (cf. PayloadSlot SAFETY).
    ///
    /// # Safety
    ///
    /// Saga 35 — Migration `.expect()` → `unsafe fn` + `unwrap_unchecked` :
    /// le caller DOIT garantir que `self.storage.is_some()`. L'invariant
    /// est tenu par construction : un `&PayloadSlot` n'existe que si le
    /// pool a au moins un slot, donc `slot_count > 0`, donc `storage` est
    /// `Some` (cf. `PayloadPool::new` qui builde `storage = Some(...)` ssi
    /// `total_size > 0`). Les guards (PayloadReadGuard) cachent le ptr
    /// au constructeur — un slot vivant implique storage vivant.
    #[inline]
    unsafe fn slot_buf_ptr(&self, slot: &PayloadSlot) -> *mut u8 {
        debug_assert!(
            self.storage.is_some(),
            "BUG: slot_buf_ptr called with storage None (slot_count == 0 invariant violated)"
        );
        // SAFETY : invariant per fn doc — storage exists when a slot ref
        // is held. F9-D — bounds prouves par construction (data_offset =
        // slot_idx * slot_size, slot_idx < slot_count, total = slot_count *
        // slot_size). storage.as_mut_ptr() est stable pour la vie du pool.
        let storage = unsafe { self.storage.as_ref().unwrap_unchecked() };
        unsafe { storage.as_mut_ptr().add(slot.data_offset) }
    }

    /// §172.8.9 Phase 2a — Data pointer for the slot at `raw_slot_idx` in
    /// the contiguous storage backing.
    ///
    /// Sister-shape with [`PacketPoolRegion::slot_ptr`] (`pool_region.rs`)
    /// but for the runtime-sized `storage` backing (rather than the
    /// const-generic `slots_region`). The returned [`NonNull<u8>`]
    /// points into the registered iovec region — the kernel sees it as
    /// `iovec[tier_prefix + raw_slot_idx]` for `IORING_RECVSEND_FIXED_BUF`
    /// dispatch. Used by [`MultiTierPool::lease_slot_ptr`] (Phase 2a)
    /// and by `PacketBufPool` view-onto-tier (Phase 2b) to resolve the
    /// in-registered-region pointer for `SendMsgZc` zero-copy dispatch.
    ///
    /// # Hot-path cost
    ///
    /// 1 array load (slots) + 1 field read (data_offset) + 1 ptr add =
    /// ~3 cycles, branchless (modulo `debug_assert!` in debug builds).
    ///
    /// # Safety
    ///
    /// - `raw_slot_idx < self.slots.len()` (caller-enforced ; the
    ///   `debug_assert!` validates in debug builds). Per Strategy A
    ///   (§172.12.3.1), the slots metadata array is sized at `effective_max`
    ///   (= `slot_count_max` when non-zero else `slot_count`), so the
    ///   valid upper bound is `self.slots.len()` — NOT `self.config.slot_count`
    ///   which only reflects the boot-time initial cap. Slots
    ///   `[slot_count..effective_max)` activated by §172.12.3.2 `grow_tier`
    ///   are valid indices.
    /// - `self.storage.is_some()` (degenerate `effective_max == 0` pool
    ///   has `storage == None` — slot accessors on such a pool are UB).
    ///   Boot-enforced : `PayloadPool::new` rejects `effective_max == 0`
    ///   with `slot_size > 0` config ; degenerate pools are test-only.
    /// - The pointer is valid for the pool's lifetime ; the caller's
    ///   `&self` borrow (or `Arc<Self>` reference) guarantees the pool
    ///   outlives the returned pointer.
    /// - Slot lifecycle ownership : caller MUST hold a typestate token
    ///   (`Slot<Filling>` / `PayloadSlotReserved` for writes ;
    ///   `PayloadReadGuard` / `Slot<Borrowed>` for reads) — the bare
    ///   pointer alone does NOT establish exclusive access. The single-
    ///   writer invariant relies on the typestate / refcount machinery
    ///   (F9-C — `UnsafeCell` exclusion mediated by `active_readers` /
    ///   typestate).
    #[inline]
    pub(crate) unsafe fn slot_data_ptr_unchecked(&self, raw_slot_idx: u32) -> NonNull<u8> {
        // §172.12.3.1 — slots array length = `effective_max` (Strategy A),
        // not `config.slot_count`. raw_slot_idx may be >= slot_count for
        // slots activated post-boot via grow_tier (§172.12.3.2). The valid
        // upper bound is `self.slots.len()` (immutable post-PayloadPool::new).
        debug_assert!(
            (raw_slot_idx as usize) < self.slots.len(),
            "slot_data_ptr_unchecked: raw_slot_idx {raw_slot_idx} >= slots.len() {}",
            self.slots.len(),
        );
        // SAFETY : caller invariant `raw_slot_idx < slots.len()` validated
        // by debug_assert above ; `self.slots` is `Box<[PayloadSlot;
        // effective_max]>` so the indexed access is in-bounds.
        let slot = unsafe { self.slots.get_unchecked(raw_slot_idx as usize) };
        // SAFETY : `slot_buf_ptr` invariant — storage exists per caller
        // invariant (degenerate `slot_count == 0` ruled out above).
        let ptr = unsafe { self.slot_buf_ptr(slot) };
        // SAFETY : `storage.as_mut_ptr()` is non-null by
        // `alloc_pool_backing` invariant (mmap success or Box<[u8]>
        // alloc success — both yield non-null pointers).
        unsafe { NonNull::new_unchecked(ptr) }
    }

    /// Returns the immutable pool configuration.
    pub fn config(&self) -> &PayloadPoolConfig {
        &self.config
    }

    /// §172.12.2f — Iterate the pool's backings yielding
    /// `(ptr, usable_len, is_huge_page)` per backing. Linux : delegates
    /// to `PoolBacking::ptr` / `usable_len` / `is_huge_page` on the
    /// `Native` variant. Non-Linux (`Boxed`) : `is_huge_page = false` ;
    /// the §172+ wire-ins that consume this iter are
    /// `#[cfg(target_os = "linux")]` so the cross-OS branch is not
    /// exercised in production but kept consistent for API parity.
    ///
    /// **Cardinality** : 0 (degenerate `slot_count == 0` pool, `storage`
    /// is `None`) or 1 (single mmap / Box per pool) today. The iter
    /// shape is forward-compat with multi-backing best-fit chains
    /// (e.g. `prefer_gigantic_pages` cascading 1 GiB → 2 MiB → 4 KiB
    /// could produce multiple mappings if the upstream allocator were
    /// extended).
    ///
    /// Consumed by `bind_region_to_numa_node` in `UringUdp::bind`
    /// (`F-§172.12.2-multi-tier-mbind`) and `try_collapse_thp` in
    /// `UringUdp::maybe_collapse_thp`
    /// (`F-§172.12.2-multi-tier-thp-collapse`). The wire-in skips
    /// `is_huge_page = true` backings for THP collapse (already
    /// promoted, `madvise(MADV_COLLAPSE)` no-op) but applies mbind
    /// regardless (NUMA + HugeTLB are orthogonal).
    #[inline]
    pub fn backings_iter(&self) -> impl Iterator<Item = (*mut u8, usize, bool)> + '_ {
        self.storage.as_ref().into_iter().map(|s| match s {
            #[cfg(target_os = "linux")]
            PayloadStorage::Native(b) => (b.ptr(), b.usable_len(), b.is_huge_page()),
            #[cfg(not(target_os = "linux"))]
            PayloadStorage::Boxed(b) => (b.as_ptr() as *mut u8, b.len(), false),
        })
    }

    /// Returns the number of currently free slots.
    ///
    /// **§172.12.3.1 Strategy A semantics (E orthogonal review E1-L2)** :
    /// at boot, returns `config.slot_count` (the initial soft cap). Post
    /// §172.12.3.2 `grow_tier`, the value can rise up to `effective_max`
    /// as slots get activated. The reader sees the snapshot at call time
    /// (no atomic memory ordering — `ArrayQueue::len()` is best-effort
    /// for monitoring).
    pub fn available_slots(&self) -> usize {
        self.free_slots.len()
    }

    /// §172.12.3.1 foundation — Returns `true` iff no shrink is in progress
    /// OR every slot in the retiring range `[retiring_start..current_slots)`
    /// is in the released state (no outstanding readers, no remaining shards,
    /// `free_queued = true`). Called by `TieredPayloadPool::shrink_tier`
    /// (§172.12.3.2) as a gate before the kernel `register_buffers_update`
    /// REMOVE op : if any retiring slot still has lease refs, return
    /// `WouldBlock` so the controller retries next tick.
    ///
    /// # Ordering
    ///
    /// All loads `Acquire` to pair with the producer-side `Release` :
    /// - `retiring_start` (Acquire) ↔ `shrink_tier` Release at marker set.
    /// - `slot.free_queued` (Acquire) ↔ recycle Release at slot return.
    /// - `slot.active_readers` / `slot.remaining_shards` (Acquire) ↔ lease
    ///   path Release on commit / sub.
    ///
    /// # Hot-path cost
    ///
    /// **Cold-path only** (called from `shrink_tier` once per shrink attempt).
    /// O(retiring_count) — bounded by `effective_max - retiring_start` which
    /// is typically `≤ 8192` (shrink reduces by `shrink_factor_pct` ≤ 25%).
    /// **Cost decomposition (B+C review M4.A4)** : 2 outer Acquire loads
    /// (`retiring_start` + `current_slots`) + 3 per-slot Acquire loads
    /// (`free_queued` + `active_readers` + `remaining_shards`). Per-slot
    /// cost ~10 ns ; full-scan worst case ~80 µs per probe at retiring 8192.
    /// Early-return on the first non-released slot.
    ///
    /// # Concurrency model (§172.12.3.2 — B+C review H3.A1 + CRITICAL refinement)
    ///
    /// **Lease CREATION (`try_checkout_raw` / `try_lease_copy`) and `shrink_tier`
    /// are co-located on the single shard thread** : checkouts happen on the
    /// shard's send path and `shrink_tier` runs from the same shard's 1 Hz cold
    /// tick (`UringUdpBound::cold_tick_1hz`, the §172.12.3.3 caller). They are
    /// therefore **serialized** — no checkout ever runs concurrently with a
    /// shrink on the same pool, so there is no "new lease on a retiring slot"
    /// race. After a shrink completes, the next same-thread checkout observes
    /// `current_slots = new_count` by program order and the gate rejects any
    /// `slot_idx >= new_count`.
    ///
    /// The ONLY genuinely cross-thread operation is `release_shard_ref` (a
    /// handler thread dropping the last shard ref). It is benign here :
    /// release NEVER creates a lease — it only decrements the refcount and may
    /// recycle the slot (`free_queued = true`, re-push to the queue). This
    /// gate (`all_retiring_released`) is exactly what waits for that : a slot
    /// with a live cross-thread lease reads `free_queued = false` OR
    /// `remaining_shards != 0` OR `active_readers != 0` → returns `false` →
    /// `shrink_tier` retries (`WouldBlock`) next tick. A retiring slot a
    /// cross-thread release recycles back into the queue AFTER the purge is
    /// drained by the `try_checkout_raw` `current_slots` gate (it has
    /// `slot_idx >= new_count = current_slots` post-shrink), never handed out.
    /// All loads here are `Acquire`, pairing with the lease-path `Release`
    /// stores (commit / refcount sub / recycle).
    ///
    /// **Validation** : a std-thread stress test
    /// (`shrink_races_cross_thread_release_no_uaf`) exercises the
    /// release-vs-shrink interleaving. `loom` is NOT applicable to this pool :
    /// `free_slots` is a `crossbeam_queue::ArrayQueue` built on `std` atomics
    /// (outside loom's model), so per the existing project split, loom coverage
    /// lives on the `PoolFreeStack` primitive (`pool_freestack.rs`) while
    /// `PayloadPool` concurrency is validated by std-thread stress tests
    /// (sister-shape with the existing pool stress tests in this module).
    pub fn all_retiring_released(&self) -> bool {
        let start = self.retiring_start.load(Ordering::Acquire);
        if start == u32::MAX {
            // Sentinel : no shrink in progress, vacuously satisfied.
            return true;
        }
        let current = self.current_slots.load(Ordering::Acquire);
        // Defensive : current can be < start if a concurrent shrink_tier
        // resets the boundary mid-call ; treat as released (no slots in
        // the retiring range to inspect).
        if current <= start {
            return true;
        }
        for slot_idx in start..current {
            // slot_idx < current_slots ≤ slots.len() (effective_max). The
            // grow_tier path bumps current_slots after pushing to the free
            // queue, so any in-range slot_idx is a valid metadata index.
            let slot = &self.slots[slot_idx as usize];
            let queued = slot.free_queued.load(Ordering::Acquire);
            let readers = slot.active_readers.load(Ordering::Acquire);
            let shards = slot.remaining_shards.load(Ordering::Acquire);
            if !queued || readers != 0 || shards != 0 {
                return false;
            }
        }
        true
    }

    /// §172.12.3.1 foundation — Compute a `(ptr, len)` slice into the pool
    /// backing covering slot indices `[start_slot..start_slot+count)`.
    /// Consumed by `TieredPayloadPool::shrink_tier` (§172.12.3.2) to invoke
    /// `libc::madvise(..., MADV_FREE)` over the retiring range, and by
    /// `grow_tier` to `MADV_POPULATE_WRITE` the activation range pre-checkout.
    ///
    /// Returns `None` when :
    /// - The pool is degenerate (`self.storage.is_none()` because
    ///   `effective_max * slot_size == 0`).
    /// - `start_slot + count > effective_max` (out-of-bounds, caller bug).
    /// - `count == 0` OR `slot_size == 0` (no-op, caller can short-circuit).
    ///
    /// # Safety contract for the returned `SliceDesc`
    ///
    /// The `ptr` is into the pool's contiguous backing (stable for the pool
    /// lifetime per Strategy A invariant — backing is allocated once at
    /// `PayloadPool::new` and NEVER remapped). The caller MUST hold an
    /// `&PayloadPool` borrow (or `Arc` clone) for at least the duration of
    /// the `madvise` syscall to keep the backing alive. `madvise` itself
    /// does not write to the bytes — `MADV_FREE` / `MADV_POPULATE_WRITE`
    /// are advisory ops that operate on the page table without dereferencing.
    ///
    /// # Hot-path cost
    ///
    /// **Cold-path ONLY** (B+C review H2.A3 explicit gate) — called from
    /// `grow_tier` / `shrink_tier` 1 Hz adaptive tick. Per checked-arith
    /// discipline, ops include : 1 storage Option check + 1 backing-ptr
    /// fetch + 1 null check + 1 checked_add + 2 checked_mul + 1 ptr-add ≈
    /// ~10 ns. Adding a hot-path call would regress p99 by ~5 ns ; if a
    /// future caller needs this on hot path, add a `slice_range_unchecked`
    /// variant that drops the `checked_*` ops.
    ///
    /// **Zero heap alloc** (stack-allocation guideline rail, B+C
    /// review H1.A7) : returns `Option<SliceDesc>` by value (16 B Copy POD
    /// + 1 niche for `None`). No `Vec` / `Box` / `Arc` constructed.
    pub fn slice_range(&self, start_slot: u32, count: u32) -> Option<SliceDesc> {
        if count == 0 {
            return None;
        }
        let end_slot = (start_slot as usize).checked_add(count as usize)?;
        if end_slot > self.slots.len() {
            // Out-of-bounds : caller bug. Don't construct an oversized ptr.
            return None;
        }
        let slot_size = self.config.slot_size;
        let offset_bytes = (start_slot as usize).checked_mul(slot_size)?;
        let range_bytes = (count as usize).checked_mul(slot_size)?;
        if range_bytes == 0 {
            // slot_size == 0 degenerate config (test fixtures) ; madvise
            // would be a no-op anyway.
            return None;
        }
        let storage = self.storage.as_ref()?;
        let base_ptr = storage.as_mut_ptr();
        if base_ptr.is_null() {
            return None;
        }
        // SAFETY : F9-D — offset_bytes + range_bytes ≤ effective_max ×
        // slot_size = storage.len() (bounds proven above). Pointer arithmetic
        // is in-bounds for the underlying allocation.
        let ptr = unsafe { base_ptr.add(offset_bytes) };
        Some(SliceDesc {
            ptr,
            len: range_bytes,
        })
    }

    /// §172.11.7 — prefetch hint pointer for ASBB spin-time L1 warming.
    ///
    /// Returns a non-owning pointer into the slot metadata table that
    /// callers feed to `prefetch_t0` so the next `try_checkout_raw`
    /// path is L1-hot at wake. The pointer is valid for prefetch only —
    /// never dereference it (use the pool's checkout/read API instead).
    /// Returns `None` when the pool is degenerate (`slot_count == 0`).
    ///
    /// **Spec deviation §172.11.7**: the plan body asks for the head
    /// of the free list. `crossbeam_queue::ArrayQueue<u32>` does not
    /// expose its head index publicly, so we approximate with the slot
    /// metadata base pointer. Prefetch is a hint — any pool-resident
    /// cache line warms the L1 region for the upcoming
    /// `try_checkout_raw` slot-table read (`&self.slots[idx]` is the
    /// first heap touch after `free_slots.pop()` returns).
    #[inline]
    pub fn peek_next_free(&self) -> Option<*const u8> {
        if self.slots.is_empty() {
            None
        } else {
            Some(self.slots.as_ptr() as *const u8)
        }
    }

    /// Copies one payload into a fresh slot and assigns the initial shard reference count.
    pub fn try_lease_copy(
        &self,
        payload: &[u8],
        remaining_shards: u32,
    ) -> Result<PayloadLease, PoolError> {
        if remaining_shards == 0 {
            return Err(PoolError::ZeroShardCount);
        }
        if payload.len() > self.config.slot_size || payload.len() > u32::MAX as usize {
            return Err(PoolError::PayloadTooLarge {
                len: payload.len(),
                slot_size: self.config.slot_size,
            });
        }

        let slot_idx = self.free_slots.pop().ok_or(PoolError::Exhausted)?;
        let slot = &self.slots[slot_idx as usize];
        slot.free_queued.store(false, Ordering::Release);
        slot.active_readers.store(0, Ordering::Release);
        slot.len.store(payload.len() as u32, Ordering::Release);
        slot.remaining_shards
            .store(remaining_shards, Ordering::Release);
        let generation = slot
            .generation
            .fetch_add(1, Ordering::AcqRel)
            .wrapping_add(1);

        // SAFETY : F9-C — the slot is not published to readers yet because it
        // was just popped from the free queue and its new generation is only
        // returned after the copy. F9-D : data_offset + payload.len() <=
        // slot_size garanti par check supra ; slot_size * slot_count = total
        // backing size, donc `slot_buf_ptr(slot)..+payload.len()` reste in-bounds.
        unsafe {
            let dst = self.slot_buf_ptr(slot);
            std::ptr::copy_nonoverlapping(payload.as_ptr(), dst, payload.len());
        }

        Ok(PayloadLease {
            slot: slot_idx,
            offset: 0,
            len: payload.len() as u32,
            generation,
        })
    }

    /// Starts one shared read lease on an existing payload slot.
    ///
    /// Saga 35 — Restructure SOTA : pré-calcule `data_ptr` + `payload_len`
    /// pour caching dans `PayloadReadGuard`. Élimine les 3 lookups
    /// hot-path historiques (`payload_slot` × 2 + `payload_guard_range` × 1).
    pub fn try_read(&self, lease: PayloadLease) -> Result<PayloadReadGuard<'_>, PoolError> {
        let slot = self.payload_slot(lease.slot)?;
        slot.active_readers.fetch_add(1, Ordering::AcqRel);
        let range = match self.payload_range(slot, lease) {
            Ok(range) => range,
            Err(err) => {
                slot.active_readers.fetch_sub(1, Ordering::AcqRel);
                self.try_recycle_payload_slot(lease.slot, slot);
                return Err(err);
            }
        };

        // SAFETY : storage est `Some` car un slot ref existe (slot_count > 0
        // invariant). `slot_buf_ptr` est `unsafe fn` post-saga 35 ;
        // l'invariant est tenu ici par construction.
        let data_ptr = unsafe { self.slot_buf_ptr(slot).add(range.start) as *const u8 };
        let payload_len = range.len();

        Ok(PayloadReadGuard {
            pool: self,
            slot,
            slot_idx: lease.slot,
            lease,
            data_ptr,
            payload_len,
        })
    }

    // §172.8.9 Phase 5 R1 fix (F1-C2) : `PayloadPool::try_lease_data_ptr`
    // REMOVED. The safe variant was orphan : Phase 3 wire-in (`submit_slot`
    // at `udp.rs`) uses `PacketBufPool::slot_data_ptr` directly via the
    // `pub(crate) unsafe fn slot_data_ptr_unchecked` primitive, NOT via
    // this wrapper. Per project guidelines §7 "Zero dead code after any change" +
    // real-path coverage.

    /// Releases one shard reference and returns `true` when the slot recycles immediately.
    pub fn release_shard_ref(&self, lease: PayloadLease) -> Result<bool, PoolError> {
        let slot = self.payload_slot(lease.slot)?;
        self.payload_range(slot, lease)?;

        loop {
            let current = slot.remaining_shards.load(Ordering::Acquire);
            if current == 0 {
                return Err(PoolError::AlreadyReleased);
            }
            let next = current - 1;
            if slot
                .remaining_shards
                .compare_exchange(current, next, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                if next == 0 {
                    fence(Ordering::SeqCst);
                    return Ok(self.try_recycle_payload_slot(lease.slot, slot));
                }
                return Ok(false);
            }
        }
    }

    fn payload_slot(&self, slot_idx: u32) -> Result<&PayloadSlot, PoolError> {
        self.slots
            .get(slot_idx as usize)
            .ok_or(PoolError::LeaseOutOfBounds)
    }

    fn payload_range(
        &self,
        slot: &PayloadSlot,
        lease: PayloadLease,
    ) -> Result<Range<usize>, PoolError> {
        if slot.free_queued.load(Ordering::Acquire) {
            return Err(PoolError::StaleLease);
        }
        if slot.generation.load(Ordering::Acquire) != lease.generation {
            return Err(PoolError::StaleLease);
        }
        if slot.remaining_shards.load(Ordering::Acquire) == 0 {
            return Err(PoolError::AlreadyReleased);
        }

        let committed_len = slot.len.load(Ordering::Acquire) as usize;
        let start = lease.offset as usize;
        let len = lease.len as usize;
        let end = start.checked_add(len).ok_or(PoolError::LeaseOutOfBounds)?;
        if end > committed_len {
            return Err(PoolError::LeaseOutOfBounds);
        }
        Ok(start..end)
    }

    /// Réserve un slot brut sans construire de `PayloadSlotReserved`.
    /// Utilisé par `MultiTierPool::try_checkout` (§172.12.2c) qui encode le
    /// `tier_id` dans les bits [29..31] via `encode_pool_tier` (§172.12.2b F2).
    pub(crate) fn try_checkout_raw(&self) -> Result<RawCheckout, PoolError> {
        // §172.12.3.2 — Adaptive-sizing checkout gate (skip-loop). Pop a slot,
        // then reject it if it is retiring (a `shrink_tier` is in progress on
        // `[retiring_start..]`) OR beyond the current runtime soft cap, and
        // pop the NEXT one instead (the rejected slot is dropped from
        // circulation). The loop avoids a spurious `Exhausted` when a single
        // gated slot sits at the queue head ahead of still-valid slots ; it is
        // bounded by the queue length (each iteration consumes one slot).
        //
        // In steady state `retiring_start == u32::MAX` (Acquire pairs with
        // `shrink_tier`'s Release store) and `current_slots == effective_max`,
        // so the gate is predicted not-taken (~2 cycles, single iteration) and
        // the legacy path is unchanged. The `current_slots` gate (Relaxed —
        // benign-on-stale; a racing `grow_tier` just lazily admits the new
        // slot next time) is ALSO the backstop that drains any retiring slot a
        // concurrent `release_shard_ref` re-pushed into the queue after the
        // `shrink_tier` purge (those have `slot_idx >= new_count ==
        // current_slots` post-shrink). A rejected slot is dropped WITHOUT
        // mutating its state — `free_queued` stays `true` so
        // `all_retiring_released` still observes it released, and a later
        // `grow_tier` re-pushes it when the cap rises back above its index.
        loop {
            let slot_idx = self.free_slots.pop().ok_or(PoolError::Exhausted)?;
            let retiring = self.retiring_start.load(Ordering::Acquire);
            let cap = self.current_slots.load(Ordering::Relaxed);
            if slot_idx >= retiring || slot_idx >= cap {
                continue; // gated (retiring / over-cap) — drop, try the next slot
            }
            let slot = &self.slots[slot_idx as usize];
            slot.free_queued.store(false, Ordering::Release);
            slot.active_readers.store(0, Ordering::Release);
            slot.len.store(0, Ordering::Release);
            slot.remaining_shards.store(0, Ordering::Release);
            let generation = slot
                .generation
                .fetch_add(1, Ordering::AcqRel)
                .wrapping_add(1);
            return Ok(RawCheckout {
                slot_idx,
                generation,
            });
        }
    }

    /// Libère un slot directement dans la free list (cleanup sans commit).
    pub(crate) fn release_slot_raw(&self, slot_idx: u32) {
        if let Some(slot) = self.slots.get(slot_idx as usize) {
            slot.len.store(0, Ordering::Release);
            slot.remaining_shards.store(0, Ordering::Release);
            slot.active_readers.store(0, Ordering::Release);
            slot.free_queued.store(true, Ordering::Release);
            let _ = self.free_slots.push(slot_idx);
        }
    }

    fn try_recycle_payload_slot(&self, slot_idx: u32, slot: &PayloadSlot) -> bool {
        if slot.remaining_shards.load(Ordering::Acquire) != 0 {
            return false;
        }
        if slot.active_readers.load(Ordering::Acquire) != 0 {
            return false;
        }
        if slot
            .free_queued
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return false;
        }
        slot.len.store(0, Ordering::Release);
        if self.free_slots.push(slot_idx).is_err() {
            slot.free_queued.store(false, Ordering::Release);
            return false;
        }
        true
    }

    /// §172.1 — Pushes this tier's backing iovecs into `out`.
    ///
    /// **Do NOT call directly** from `bind()` — go through
    /// `TieredPayloadPool::backing_iovecs_flat`, which guarantees the
    /// N-tier ordering required by the inline `base_buf_index + slot_idx`
    /// (§172.12.3.3 hot path ; was `tier_view.tier_prefix + slot_idx` pre-migration)
    /// translation (§172.12.2 canonical convention: tier 0 first, then
    /// tier 1).
    ///
    /// §172.5 — Pointers stay stable as long as the pool exists : the
    /// contiguous `storage` is allocated once in `PayloadPool::new` (via
    /// `alloc_pool_backing` on Linux, `Box<[u8]>` cross-OS) and never
    /// reallocated. The caller must keep the pool alive for the full
    /// lifetime of the registration (typically via `Arc<TieredPayloadPool>`).
    ///
    /// The `&mut Vec<iovec>` signature lets `TieredPayloadPool` assemble
    /// the flat list with a single up-front reservation covering both
    /// tiers, rather than allocating per tier.
    ///
    /// **§172.12.3.1 Strategy A invariant (B+C review fix-batch 1)** :
    /// iterates ONLY `[0..current_slots)` (the initially-active slots at
    /// boot), NOT all `effective_max` metadata entries. Reason : kernel
    /// `IORING_REGISTER_BUFFERS` calls `pin_user_pages` on every iovec,
    /// which would EAGER-fault every page in the Strategy A headroom
    /// (defeating demand-paging benefit). §172.12.3.2 `grow_tier` will
    /// invoke `UringCore::register_buffers_update` to add iovec ranges
    /// for slots activated post-boot — this incremental registration is
    /// the canonical Strategy A pattern.
    pub(crate) fn push_backing_iovecs(&self, out: &mut Vec<libc::iovec>) {
        // §172.12.3.1 — iterate only the active slots [0..current_slots).
        // With Strategy A, slots.len() may be larger than current_slots (the
        // Strategy A headroom). Callers : the boot register
        // (`register_payload_buffers`) and §172.12.3.2 grow/shrink full
        // re-register (via `MultiTierPool::backing_iovecs_flat_into`). Both run
        // on the single shard thread and call this AFTER any `current_slots`
        // Release store on that same thread, so the `Relaxed` read observes the
        // intended cap by program order (no cross-thread writer — grow/shrink
        // are shard-thread-co-located ; only `release_shard_ref` is
        // cross-thread and it does not touch `current_slots`).
        let active = self.current_slots.load(Ordering::Relaxed) as usize;
        let n = active.min(self.slots.len());
        out.reserve(n);
        let slot_size = self.config.slot_size;
        for slot in self.slots.iter().take(n) {
            // SAFETY : F9-D — bounds prouves : data_offset + slot_size <=
            // total_size (slot_count * slot_size). Pas d'ecriture concurrente
            // sur ce slot pendant que iovecs servent au kernel pour DMA via
            // IORING_REGISTER_BUFFERS : les writers du slot (commit path)
            // utilisent `slot_buf_ptr` mediated par CAS — kernel + writer ne
            // sont jamais simultanes sur le meme slot (writer a pope du
            // free_slots ; kernel n'opere que sur slots commitiés).
            // Saga 35 — `slot_buf_ptr` est `unsafe fn` ; l'invariant
            // (`storage.is_some()`) est tenu par construction `self.slots`
            // ne peut être non-vide que si `storage` a été construit avec
            // `slot_count > 0`.
            let ptr = unsafe { self.slot_buf_ptr(slot) };
            out.push(libc::iovec {
                iov_base: ptr as *mut libc::c_void,
                iov_len: slot_size,
            });
        }
    }

    /// §172.12.3.2 — Strategy A ceiling = the slot-metadata array length
    /// (`effective_max`, sized at `slot_count_max` when non-zero else
    /// `slot_count` in `PayloadPool::new`). `grow_tier` clamps its target to
    /// this so the activated range never exceeds the boot-time backing /
    /// metadata allocation. Cold-path only.
    #[cfg(target_os = "linux")]
    #[inline]
    pub(crate) fn effective_max_slots(&self) -> u32 {
        // `slots.len()` is bounded by `POOL_RAW_SLOT_LIMIT` (< 2^29) per
        // `PayloadPool::new`, so the `as u32` cast is lossless.
        self.slots.len() as u32
    }

    /// §172.12.3.2 — Activate the slot indices `[from..to)` by pushing them
    /// into the free queue (lock-free). Called by `grow_tier` after the
    /// `MADV_POPULATE_WRITE` pre-fault. The queue capacity was sized at
    /// `effective_max` in `PayloadPool::new`, and `to <= effective_max`
    /// (caller-clamped), so `push` cannot overflow ; the `let _ =` mirrors
    /// the existing `try_lease_copy` / `release_slot_raw` push discipline.
    ///
    /// Slot metadata (`free_queued = true`, `remaining_shards = 0`,
    /// `active_readers = 0`) is already in the released state — either freshly
    /// built by `PayloadSlot::new` (never-used headroom) or left released by a
    /// prior `shrink_tier` (a slot only retires once all its leases drop). No
    /// per-slot reset is needed ; the generation counter is preserved so a
    /// stale `PayloadLease` for a recycled-then-reactivated slot still fails
    /// the generation check.
    #[cfg(target_os = "linux")]
    pub(crate) fn activate_slots(&self, from: u32, to: u32) {
        for slot_idx in from..to {
            let _ = self.free_slots.push(slot_idx);
        }
    }

    /// §172.12.3.2 — Remove retiring slot indices (`>= new_count`) from the
    /// free queue. Drains a `len()` snapshot, re-pushing keepers (`<
    /// new_count`) and dropping the rest. O(snapshot) cold path, called by
    /// `shrink_tier` after the `retiring_start` marker is set.
    ///
    /// Concurrency : each `pop`/`push` is individually atomic. A concurrent
    /// checkout that pops a keeper just consumes an active slot (fine) ; a
    /// concurrent `release_shard_ref` that re-pushes a retiring slot after the
    /// drain is the backstop case handled by the `current_slots` gate in
    /// `try_checkout_raw` (it rejects `slot_idx >= current_slots` post-shrink).
    /// Only retiring indices are dropped, so no active slot is ever lost ;
    /// keeper re-push cannot overflow (count never exceeds the prior `len()`).
    #[cfg(target_os = "linux")]
    pub(crate) fn purge_retiring_from_queue(&self, new_count: u32) {
        let snapshot = self.free_slots.len();
        for _ in 0..snapshot {
            match self.free_slots.pop() {
                Some(idx) if idx < new_count => {
                    let _ = self.free_slots.push(idx);
                }
                // `idx >= new_count` : retiring — drop (not re-pushed).
                Some(_) => {}
                None => break,
            }
        }
    }

    /// §172.12.3.2 — Append the iovecs for slots `[from..to)` to `out` (used
    /// by `grow_tier`'s last-tier partial `register_buffers_update` fast
    /// path). Sister-shape with `push_backing_iovecs` but for a sub-range.
    /// Cold-path only ; caller pre-sizes `out` (reusable scratch).
    #[cfg(target_os = "linux")]
    pub(crate) fn push_active_iovecs_range(&self, from: u32, to: u32, out: &mut Vec<libc::iovec>) {
        let slot_size = self.config.slot_size;
        out.reserve((to.saturating_sub(from)) as usize);
        for slot_idx in from..to {
            let slot = &self.slots[slot_idx as usize];
            // SAFETY : F9-D — `slot_idx < to <= effective_max == slots.len()`
            // (caller-clamped) so the index is in-bounds ; `slot_buf_ptr`
            // returns a stable in-backing pointer (storage exists because the
            // pool has slots). Same single-writer invariant as
            // `push_backing_iovecs` (kernel DMA never races a slot writer).
            let ptr = unsafe { self.slot_buf_ptr(slot) };
            out.push(libc::iovec {
                iov_base: ptr as *mut libc::c_void,
                iov_len: slot_size,
            });
        }
    }
}

/// Shared read guard for one immutable payload slot.
///
/// Saga 35 — Restructure SOTA : cache `slot: &'a PayloadSlot` direct ref
/// + precomputed `data_ptr`/`payload_len` au constructeur (`try_read`).
/// Élimine 3 hot-path `.expect()` historiques (slot lookup + range
/// recompute) ; tous les fields sont valides par construction RAII (slot
/// vivant ⇔ active_readers > 0 ⇔ pas de recyclage). `slot_buf_ptr`
/// upgrade en `unsafe fn` + `unwrap_unchecked` (audit-clean).
#[must_use = "PayloadReadGuard libère via decrement(active_readers) au Drop — ignorer = leak"]
pub struct PayloadReadGuard<'a> {
    pool: &'a PayloadPool,
    slot: &'a PayloadSlot,
    slot_idx: u32,
    lease: PayloadLease,
    /// `*const u8` au début du segment payload visible (data_offset +
    /// range.start). Stable pour la vie du guard (slot non recyclable
    /// tant que active_readers > 0).
    data_ptr: *const u8,
    /// Longueur du segment payload visible (range.len()).
    payload_len: usize,
}

// SAFETY : Saga 35 — Le `data_ptr: *const u8` pointe dans le storage du
// pool, qui est `Send + Sync` (PayloadPool: Send + Sync via les atomics
// internes). La guard ne fait que lire via ce ptr (active_readers > 0
// garantit no-write concurrent). La transmission cross-thread (e.g.
// `tokio::spawn(async move { guard.as_slice() })`) est sûre tant que le
// pool reste vivant — le `&'a PayloadPool` borrow assure cette propriété.
unsafe impl Send for PayloadReadGuard<'_> {}
unsafe impl Sync for PayloadReadGuard<'_> {}

impl<'a> PayloadReadGuard<'a> {
    /// Returns the underlying lease.
    pub fn lease(&self) -> PayloadLease {
        self.lease
    }

    /// Returns the visible payload bytes.
    pub fn as_slice(&self) -> &[u8] {
        // SAFETY : F9-C + F9-D — guard alive ⇒ active_readers > 0, slot
        // cannot be recycled/mutated. data_ptr + payload_len cached at
        // try_read time after range bound-check (`payload_range`
        // ensures end <= committed_len <= slot_size). The pool storage
        // is stable for the pool lifetime ; we view it as immutable for
        // the guard duration. Saga 35 — caching at construction
        // élimine la lookup `payload_slot` + `payload_guard_range` du
        // hot path.
        unsafe { std::slice::from_raw_parts(self.data_ptr, self.payload_len) }
    }
}

impl AsRef<[u8]> for PayloadReadGuard<'_> {
    fn as_ref(&self) -> &[u8] {
        self.as_slice()
    }
}

impl Drop for PayloadReadGuard<'_> {
    fn drop(&mut self) {
        // Saga 35 — slot ref cached, no lookup needed.
        self.slot.active_readers.fetch_sub(1, Ordering::AcqRel);
        fence(Ordering::SeqCst);
        let _ = self.pool.try_recycle_payload_slot(self.slot_idx, self.slot);
    }
}

// ─── Tiered payload pool (zero-copy recv) ─────────────────────────────────

/// Résultat brut d'un checkout, avant construction du `PayloadSlotReserved`.
#[derive(Clone, Copy)]
pub(crate) struct RawCheckout {
    pub slot_idx: u32,
    pub generation: u32,
}

/// §172.12.2b — Encodage F2 : 3 bits aux positions [29..31] du `slot_idx`
/// codent le `tier_id`, remplace le legacy 1-bit `POOL_LARGE_BIT`.
///
/// `slot_idx = (tier_id << POOL_TIER_SHIFT) | raw_slot_idx` avec
/// `raw_slot_idx < POOL_RAW_SLOT_LIMIT` et `tier_id < MAX_POOL_TIERS`.
///
/// Consomme par `TieredPayloadPool` (wrapper 2-tier : tier_id 0=small, 1=large)
/// et `MultiTierPool` (§172.12.2a, dispatch N-tier : tier_id ∈ [0, tier_count)).
///
/// §172.12.2c-rev A7-L1 — Single-source derivation : `POOL_TIER_BITS` est
/// la design constant ; tout le reste se dérive. Une bump éventuelle N=8 →
/// N=16 changerait seulement `POOL_TIER_BITS=3` → `=4` ; SHIFT/MASK/MAX
/// se recalculent automatiquement. Budget par tier : 2^29 = 536M slots (N=8)
/// ; 2^28 = 268M slots (N=16) — les deux ample pour tout déploiement,
/// y compris generalist transport CDN / broker / proxy use case.
///
/// project guidelines §10.4 cardinalite : `MAX_POOL_TIERS = 8` couple avec
/// `pool_multi_tier.rs::validate` (`tiers.len() > MAX_POOL_TIERS`) et
/// `SmallVec<[PoolTier; MAX_POOL_TIERS]>` inline cap. Toutes ces
/// références sont nommées (pas de littéral 8) post-§172.12.2c-rev.
pub(crate) const POOL_TIER_BITS: u32 = 3;

/// `POOL_TIER_SHIFT = 32 - POOL_TIER_BITS = 29` — high-bit position du
/// champ `tier_id` dans `slot_idx`.
pub(crate) const POOL_TIER_SHIFT: u32 = u32::BITS - POOL_TIER_BITS;

/// `MAX_POOL_TIERS = 1 << POOL_TIER_BITS = 8` — nombre max de tiers.
/// R3-D1 cure : visibility bumped `pub(crate) → pub` so external crates
/// can symbolically reference the array length in `pub` field types like
/// `IoStats::pool_tier_current_slots: [AtomicU32; MAX_POOL_TIERS]`
/// without leaking a `pub(crate)` constant through a `pub` signature.
pub const MAX_POOL_TIERS: usize = 1usize << POOL_TIER_BITS;

/// `POOL_TIER_MASK = ((MAX_POOL_TIERS - 1) as u32) << POOL_TIER_SHIFT
/// = 0xE000_0000` — bitmask isolant le `tier_id`.
pub(crate) const POOL_TIER_MASK: u32 = ((MAX_POOL_TIERS as u32) - 1) << POOL_TIER_SHIFT;

/// `POOL_RAW_SLOT_LIMIT = 1 << POOL_TIER_SHIFT = 2^29` — borne exclusive
/// sur `raw_slot_idx` (~536 M slots par tier).
pub(crate) const POOL_RAW_SLOT_LIMIT: u32 = 1u32 << POOL_TIER_SHIFT;

/// Encode `(raw_slot_idx, tier_id)` dans le `slot_idx` 32-bit.
///
/// Aucun check runtime release (branchless hot path) — invariants caller :
/// `raw_slot_idx < POOL_RAW_SLOT_LIMIT` (boot-enforced `PayloadPool::new`),
/// `tier_id < MAX_POOL_TIERS` (boot-enforced `MultiTierPoolConfig::validate`).
///
/// §172.12.2b-rev A3-L1 / A7-M1 — `debug_assert!` fires en debug builds OR
/// pendant le const-eval si `tier_id` est un literal hors-borne. Catch les
/// bugs internes (off-by-one, mauvaise constante) sans coût release.
/// Sans ce check, `tier_id = 8` shift à bit 32 (`(8 << 29) = 0`) collide
/// silencieusement avec tier 0.
#[inline(always)]
pub(crate) const fn encode_pool_tier(raw_slot_idx: u32, tier_id: u8) -> u32 {
    debug_assert!(
        (tier_id as usize) < MAX_POOL_TIERS,
        "encode_pool_tier : tier_id must be < MAX_POOL_TIERS"
    );
    debug_assert!(
        raw_slot_idx < POOL_RAW_SLOT_LIMIT,
        "encode_pool_tier : raw_slot_idx must be < POOL_RAW_SLOT_LIMIT"
    );
    raw_slot_idx | ((tier_id as u32) << POOL_TIER_SHIFT)
}

/// Decode `slot_idx` en `(raw_slot_idx, tier_id)`. Branchless : 1 AND + 1 shift + 1 cast.
#[inline(always)]
pub(crate) const fn decode_pool_tier(slot_idx: u32) -> (u32, u8) {
    let raw = slot_idx & !POOL_TIER_MASK;
    let tier = (slot_idx >> POOL_TIER_SHIFT) as u8;
    (raw, tier)
}

// §172.12.2b-rev A5-H3 — Compile-time invariant pins on the POOL_TIER bit
// layout. Catch silent drift if `POOL_TIER_BITS` ever bumps (e.g., to 4 for
// N=16 tiers in the generalist transport use case) — any mismatch would
// rewrite the on-wire `slot_idx` encoding, breaking external consumers /
// snapshots / replay / persistence. project guidelines §10.4 cardinality coupling.
const _: () = assert!(
    POOL_TIER_BITS == 3,
    "POOL_TIER_BITS pinned at 3 for N=8 tiers (§172.12.2b)"
);
const _: () = assert!(
    POOL_TIER_SHIFT == 29,
    "POOL_TIER_SHIFT pinned at 29 (32 - POOL_TIER_BITS)"
);
const _: () = assert!(
    POOL_TIER_MASK == 0xE000_0000,
    "POOL_TIER_MASK pinned at 0xE000_0000"
);
const _: () = assert!(
    MAX_POOL_TIERS == 8,
    "MAX_POOL_TIERS pinned at 8 (1 << POOL_TIER_BITS)"
);
const _: () = assert!(
    POOL_RAW_SLOT_LIMIT == (1u32 << 29),
    "POOL_RAW_SLOT_LIMIT pinned at 2^29"
);

// §172.11.1d.4 — Helpers : tier-specific defaults for `TieredPayloadPoolConfig`.
// Sister-shape avec `default_overflow_chunks` (TcpZcrxConfig pattern, io/config.rs)
// — explicit helpers enable tier-correct `slot_size` when operator omits the
// `[payload_pool.small]` / `[payload_pool.large]` TOML sub-table. `slot_count == 0`
// is the auto-resolve sentinel populated by `TieredPayloadPoolConfig::resolve`
// from `network_shard_count` at boot.

fn default_small_payload_pool() -> PayloadPoolConfig {
    PayloadPoolConfig {
        slot_count: 0,
        slot_size: 2048,
        ..PayloadPoolConfig::default()
    }
}

fn default_large_payload_pool() -> PayloadPoolConfig {
    PayloadPoolConfig {
        slot_count: 0,
        slot_size: 65536,
        ..PayloadPoolConfig::default()
    }
}

/// §172.11.1d.4 — Tier-aware operator configuration for `TieredPayloadPool`.
///
/// Single `[payload_pool]` TOML table with two sub-tables `[payload_pool.small]`
/// and `[payload_pool.large]`. Closes `F-§172.11.1-preinit-shards-refactor`
/// master (sub-saga 1 carry) by landing the operator surface that
/// `preinit_shards` consumes via `shard_init_config_from`.
///
/// ## Threading model
///
/// `Clone + Eq` value type. Built once on main thread at `ServerConfig::resolve`,
/// consumed once at `TieredPayloadPool::new` (Arc-wrapped post-creation). No
/// shared mutability post-resolve.
///
/// ## Hot-path cost
///
/// N/A — boot-time only. Resolved values feed the slot allocator
/// (`PayloadPoolConfig::slot_count`) at `TieredPayloadPool::new`.
///
/// ## Cold-path cost
///
/// `resolve` : 2 saturating-mul + 2 conditional stores (~5 ns).
/// `validate` : 2 child `PayloadPoolConfig::validate` + 1 size compare + 1
/// post-resolve sentinel check (~10 ns).
///
/// ## Forward-flags
///
/// Closes `F-§172.11.1-preinit-shards-refactor` (master from sub-saga 1) when
/// the boot wire-in lands at chunk B. No new forward-flag opened by this
/// surface.
///
/// ## Generalist applicability
///
/// Tiered slot pools are SOTA for reverse-proxy / CDN / message-broker /
/// trading recv arenas (cf. transport-agnostic design) — small for
/// ack-class / control-plane traffic (1-2 KB), large for content frames
/// (64 KB+). Auto-resolve from `network_shard_count` keeps the operator
/// surface minimal regardless of shard fanout.
///
/// ## Scope deviations
///
/// None — purely additive surface. Existing `PayloadPoolConfig` matrix
/// invariants (`mlock_pool × huge_pages`, `prefer_gigantic_pages × huge_pages`)
/// recurse transparently via per-tier `validate()`.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct TieredPayloadPoolConfig {
    /// Tier 1 small slot pool (datagrams, small QUIC frames). Default
    /// `slot_size = 2048` ; `slot_count == 0` auto-resolves from
    /// `network_shard_count × 256` at `resolve()` time.
    #[serde(default = "default_small_payload_pool")]
    pub small: PayloadPoolConfig,
    /// Tier 2 large slot pool (history chunks, big payloads). Default
    /// `slot_size = 65536` ; `slot_count == 0` auto-resolves from
    /// `network_shard_count × 64` at `resolve()` time.
    #[serde(default = "default_large_payload_pool")]
    pub large: PayloadPoolConfig,
}

impl Default for TieredPayloadPoolConfig {
    fn default() -> Self {
        Self {
            small: default_small_payload_pool(),
            large: default_large_payload_pool(),
        }
    }
}

impl TieredPayloadPoolConfig {
    /// §172.11.1d.4 — Resolve auto-sentinels.
    ///
    /// `slot_count == 0 ⇒ tier-specific multiplier × network_shard_count` :
    /// - small : `network_shard_count × 256` (datagram fan-in pressure).
    /// - large : `network_shard_count × 64` (history chunk burst).
    ///
    /// Idempotent : a second call with the same `network_shard_count` is a
    /// no-op once `slot_count > 0`. Called by `ServerConfig::resolve` BEFORE
    /// `validate()` so the validate gate sees the resolved values.
    /// `slot_size` defaults are populated by `default_small_payload_pool` /
    /// `default_large_payload_pool` at TOML deserialize time (per-field
    /// `#[serde(default = "..")]`), so this method only handles the
    /// runtime-derived `slot_count` dimension.
    pub fn resolve(&mut self, network_shard_count: u16) {
        let shards = network_shard_count as usize;
        // E review L7 fix : `saturating_mul` defends against pathological
        // `network_shard_count` values that would overflow `usize::MAX`.
        // Canonical value 1-256 shards × 256 multiplier = 65 K slots,
        // well under u32::MAX ; the saturate-on-overflow path is
        // unreachable in production but cheap insurance against a
        // malicious config TOML setting `network_shard_count` to u16::MAX.
        if self.small.slot_count == 0 {
            self.small.slot_count = shards.saturating_mul(256);
        }
        if self.large.slot_count == 0 {
            self.large.slot_count = shards.saturating_mul(64);
        }
    }

    /// §172.11.1d.4 — Recursive validate.
    ///
    /// 1. Per-tier `PayloadPoolConfig::validate` (mlock × huge_pages matrix
    ///    + prefer_gigantic × huge_pages contradiction gates).
    /// 2. Cross-tier invariant : `large.slot_size >= small.slot_size`. Equality
    ///    is permitted (degenerate but legal config — operator may collapse
    ///    tiers temporarily) ; strict inversion is rejected as a config bug
    ///    since `large` by definition holds payloads that don't fit `small`.
    ///
    /// Note : `slot_count == 0` is a legal pre-resolve auto-sentinel and is
    /// NOT rejected here. The downstream `PayloadPool::new` will fail loudly
    /// if a 0 sentinel reaches it post-resolve (which would imply
    /// `network_shard_count == 0` upstream, itself rejected by
    /// `transport_topology` validation — multi-layer defense per
    /// dedicated validation tools).
    #[must_use = "validate() result must be observed before TieredPayloadPool::new"]
    pub fn validate(&self) -> std::io::Result<()> {
        self.small.validate()?;
        self.large.validate()?;
        if self.large.slot_size < self.small.slot_size {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!(
                    "TieredPayloadPoolConfig: large.slot_size ({}) must be >= small.slot_size ({}) — \
                     'large' tier is by definition for payloads that don't fit 'small'",
                    self.large.slot_size, self.small.slot_size
                ),
            ));
        }
        Ok(())
    }
}

/// Wrapper 2-tier sur `MultiTierPool` (N-tier canonique, §172.12.2a).
///
/// Le `tier_id` (small=0, large=1 dans le wrapper ; tier_id ∈ [0, N) pour
/// le `MultiTierPool` direct) est encodé dans les bits [29..31] de
/// `PayloadLease.slot` via `encode_pool_tier` (§172.12.2b F2 encoding).
/// Un seul `Arc<MultiTierPool>` partagé entre le shard et le dispatcher.
///
/// §172.12.2c — Cette structure est un thin wrapper : dispatch hot-path,
/// gestion des `PayloadSlotReserved`, compteurs oversize, iovec assembly
/// sont tous délégués au `MultiTierPool` sous-jacent. Le wrapper préserve
/// les alias `small_*` / `large_*` historiques pour compatibilité avec :
///   - configs TOML opérateur (`[payload_pool.small]` / `[payload_pool.large]`),
///   - les consumer callsites existants sur `Arc<TieredPayloadPool>`.
///
/// Pour le pickup §172.12.2/2e SENDMSG_ZC (sub-saga 2e), consumer accède
/// `tier_prefix_sum()` + `tier_count()` directement sur le wrapper.
pub struct TieredPayloadPool {
    inner: Arc<MultiTierPool>,
    /// §172.12.3.2 — Reusable `libc::iovec` scratch for the `grow_tier` /
    /// `shrink_tier` full-re-register cold path (sized at `Σ effective_max`
    /// at boot, so the clear-then-fill pattern never reallocates).
    ///
    /// `Mutex` because `grow_tier` / `shrink_tier` take `&self` (the only
    /// deployed owner is `UringUdp.payload_pool: Arc<TieredPayloadPool>`, so
    /// `&mut self` is unobtainable — `Arc::get_mut` fails while lease clones
    /// are live). The lock is **uncontended** : grow/shrink run only from the
    /// single shard thread's 1 Hz cold tick (B+C review BLOCKER fix — the
    /// handoff's `Mutex` instinct was correct for the `Arc` ownership model).
    /// [`IovecScratch`] preserves Send+Sync (`iovec` holds a raw pointer).
    #[cfg(target_os = "linux")]
    scratch: Mutex<IovecScratch>,
}

/// §172.12.3.2 — `Send` wrapper for the grow/shrink iovec scratch.
///
/// `libc::iovec` holds a raw `*mut c_void`, so a bare `Vec<libc::iovec>`
/// inside the `Mutex` would make `Mutex<Vec<iovec>>: !Send + !Sync`
/// (`Vec<iovec>: !Send`) and break the `assert_send_sync::<TieredPayloadPool>()`
/// invariant below. This newtype restores `Send` ; `Mutex<IovecScratch>` is
/// then `Send + Sync` (a `Mutex<T>` is `Sync` whenever `T: Send`), so no
/// manual `Sync` impl is needed on the newtype itself.
///
/// # Safety
///
/// The scratch is transient : it is `clear()`-then-fill-then-consumed WITHIN
/// a single `grow_tier` / `shrink_tier` call, under the `Mutex` lock, on the
/// shard thread's cold tick. The pointers it holds reference the pool's own
/// stable backing (alive for the pool lifetime). If the owning
/// `TieredPayloadPool` is moved across threads (Send), any leftover pointers
/// are overwritten by the next `clear()`-then-fill before use. Sister-shape
/// with `unsafe impl Sync for PayloadSlot`.
#[cfg(target_os = "linux")]
#[derive(Default)]
struct IovecScratch(Vec<libc::iovec>);

// SAFETY : transient, Mutex-guarded, single-shard use — see `IovecScratch`
// rustdoc. `Send` is the only manual impl needed ; `Mutex<IovecScratch>`
// derives `Sync` from `IovecScratch: Send`.
#[cfg(target_os = "linux")]
unsafe impl Send for IovecScratch {}

impl fmt::Debug for TieredPayloadPool {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TieredPayloadPool")
            .field("inner", &self.inner)
            .finish()
    }
}

impl TieredPayloadPool {
    /// Crée un pool à deux niveaux. `small_cfg` pour les datagrams et petites
    /// requêtes, `large_cfg` pour les history chunks et gros payloads.
    ///
    /// `caps` parameter (F-F5-main-boot, plan body §F5 L800) : plumbed
    /// through to inner `PayloadPool::new` calls (each tier receives the
    /// same `&caps` reference for forward-compat §172.12.2 multi-tier
    /// consumption). Currently unused inside the inner ctor (`_` prefix
    /// there) — kernel-feature presence is best-effort at boot.
    ///
    /// Saga 34 — Self → io::Result<Self>. Cascade des 2 `PayloadPool::new`
    /// inner via `?`. Le premier echec court-circuite (small failed → no
    /// large attempt) — comportement OK pour fail-fast au boot.
    ///
    /// §172.12.2c — Construit 2 `PayloadPool`s (en préservant tous les
    /// champs `PayloadPoolConfig` — mlock_pool, prefer_gigantic_pages, etc.)
    /// puis les compose dans un `MultiTierPool::from_pools` (validation
    /// relaxée — `TieredPayloadPoolConfig::validate` garde l'invariant
    /// `large.slot_size >= small.slot_size` au boot upstream).
    pub fn new(
        small_cfg: PayloadPoolConfig,
        large_cfg: PayloadPoolConfig,
        caps: &KernelCapabilities,
    ) -> std::io::Result<Self> {
        let small = PayloadPool::new(small_cfg, caps)?;
        let large = PayloadPool::new(large_cfg, caps)?;
        let tiers: SmallVec<[PayloadPool; 8]> = smallvec![small, large];
        let inner = MultiTierPool::from_pools(tiers)
            .map_err(|e| std::io::Error::other(format!("TieredPayloadPool::new: {e}")))?;
        // §172.12.3.2 — Pre-size the grow/shrink full-re-register scratch to
        // the maximum flat iovec count (Σ effective_max across tiers) so the
        // cold-path clear-then-fill never reallocates.
        #[cfg(target_os = "linux")]
        let scratch = {
            let cap: usize = inner
                .tiers()
                .iter()
                .map(|t| t.effective_max_slots() as usize)
                .sum();
            Mutex::new(IovecScratch(Vec::with_capacity(cap)))
        };
        Ok(Self {
            inner: Arc::new(inner),
            #[cfg(target_os = "linux")]
            scratch,
        })
    }

    /// Checkout un slot depuis le pool adapté à la taille demandée
    /// (§172.12.2c — délègue à `MultiTierPool::try_checkout`).
    #[inline]
    pub fn try_checkout(&self, len: usize) -> Result<PayloadSlotReserved, PoolError> {
        self.inner.try_checkout(len)
    }

    /// Lecture d'un slot commité. Route vers le bon pool via le `tier_id`
    /// (§172.12.2c — délègue à `MultiTierPool::try_read`).
    #[inline]
    pub fn try_read(&self, lease: PayloadLease) -> Result<PayloadReadGuard<'_>, PoolError> {
        self.inner.try_read(lease)
    }

    /// Libère une référence shard (§172.12.2c — délègue à
    /// `MultiTierPool::release_shard_ref`).
    #[inline]
    pub fn release_shard_ref(&self, lease: PayloadLease) -> Result<bool, PoolError> {
        self.inner.release_shard_ref(lease)
    }

    /// Accès au config du small pool (tier 0).
    #[inline]
    pub fn small_config(&self) -> &PayloadPoolConfig {
        self.inner.tier(0).config()
    }

    /// Accès au config du large pool (tier 1).
    #[inline]
    pub fn large_config(&self) -> &PayloadPoolConfig {
        self.inner.tier(1).config()
    }

    /// Slots disponibles dans le small pool (tier 0).
    #[inline]
    pub fn small_available(&self) -> usize {
        self.inner.tier(0).available_slots()
    }

    /// Slots disponibles dans le large pool (tier 1).
    #[inline]
    pub fn large_available(&self) -> usize {
        self.inner.tier(1).available_slots()
    }

    /// §172.11.7 — small-pool prefetch hint for ASBB spin-time L1 warming.
    /// §172.12.2c — délègue à `MultiTierPool::peek_next_free` qui retourne
    /// le base pointer du tier 0 (datagram fast path).
    #[inline]
    pub fn peek_next_free(&self) -> Option<*const u8> {
        self.inner.peek_next_free()
    }

    /// Payloads oversize tronqués (compteur dans `MultiTierPool`).
    #[inline]
    pub fn oversize_truncated(&self) -> u64 {
        self.inner.oversize_stats().0
    }

    /// Payloads oversize droppés (compteur dans `MultiTierPool`).
    #[inline]
    pub fn oversize_dropped(&self) -> u64 {
        self.inner.oversize_stats().1
    }

    /// Incrémente le compteur de payloads tronqués (délègue à
    /// `MultiTierPool::bump_oversize_truncated`).
    #[inline]
    pub(crate) fn record_oversize_truncated(&self) {
        self.inner.bump_oversize_truncated();
    }

    /// Incrémente le compteur de payloads droppés (délègue à
    /// `MultiTierPool::bump_oversize_dropped`).
    #[inline]
    pub(crate) fn record_oversize_dropped(&self) {
        self.inner.bump_oversize_dropped();
    }

    /// §172.1 — Returns the backing iovecs concatenated tier-by-tier in the
    /// canonical order (small → large). §172.12.2c — délègue à
    /// `MultiTierPool::backing_iovecs_flat` (la source-of-truth des iovecs
    /// est désormais le `MultiTierPool` sous-jacent).
    ///
    /// Called once at boot by `UringUdp::bind()`, then passed to
    /// `UringCore::register_buffers`. F1 invariant : only the TX-side iovecs
    /// (concatenated tier-by-tier via `MultiTierPool::backing_iovecs_flat`)
    /// are registered ; the `PacketBufPool` (RX) uses PBUF_RING (§172.4).
    #[inline]
    pub fn backing_iovecs_flat(&self) -> Vec<libc::iovec> {
        self.inner.backing_iovecs_flat()
    }

    /// §172.12.2c-rev A7-H1 — Exclusive prefix sum array (BOOT snapshot) :
    /// `tier_prefix_sum()[tier_id]` gives the boot start offset of `tier_id` in
    /// the concatenated iovec space (cf. `backing_iovecs_flat`). The §172.12.3.3
    /// SENDMSG_ZC hot path reads the runtime `base_buf_index` for `buf_index`
    /// (post-resize offset shift honoured) ; this accessor is boot + test only.
    ///
    /// Delegates to `MultiTierPool::tier_prefix_sum`. The accessor exists on
    /// the wrapper so consumers holding `Arc<TieredPayloadPool>` can compute
    /// `buf_index` without reaching for the inner `Arc<MultiTierPool>` via
    /// `inner()`.
    #[inline]
    pub fn tier_prefix_sum(&self) -> &[u32; MAX_POOL_TIERS] {
        self.inner.tier_prefix_sum()
    }

    /// §172.12.2c-rev A7-H1 — Number of active tiers (1..=`MAX_POOL_TIERS`).
    /// For `TieredPayloadPool` (2-tier wrapper) returns 2.
    #[inline]
    pub fn tier_count(&self) -> u8 {
        self.inner.tier_count()
    }

    /// §172.8.9 Phase 2b — Borrow tier by index. Delegate to
    /// [`MultiTierPool::tier`](crate::base::pool_multi_tier::MultiTierPool::tier).
    /// Required by [`PoolRegionHandle::allocate_with_tier`](crate::base::pool_region::PoolRegionHandle::allocate_with_tier)
    /// to validate `tier.config().slot_count == S` /
    /// `tier.config().slot_size == SS` and pre-resolve the tier's slot-0
    /// data pointer via [`PayloadPool::slot_data_ptr_unchecked`].
    ///
    /// # Panics
    ///
    /// Panics if `idx >= tier_count()` (caller contract — sister-shape
    /// with [`MultiTierPool::tier`](crate::base::pool_multi_tier::MultiTierPool::tier)).
    #[inline]
    pub fn tier(&self, idx: u8) -> &PayloadPool {
        self.inner.tier(idx)
    }

    /// §172.12.2f — Iterate all tiers as a borrowed slice. Delegate to
    /// [`MultiTierPool::tiers`](crate::base::pool_multi_tier::MultiTierPool::tiers).
    /// Consumed by the mbind / THP-collapse wire-ins in `UringUdp::bind`
    /// + `UringUdp::maybe_collapse_thp` to iterate per tier and bind /
    /// collapse the per-tier backings on shard boot.
    #[inline]
    pub fn tiers(&self) -> &[PayloadPool] {
        self.inner.tiers()
    }

    // ── §172.12.3.3 — PoolAdaptiveController read accessors ─────────────
    //
    // The controller holds `&TieredPayloadPool` (the `inner: Arc<MultiTierPool>`
    // is private) ; these public delegating accessors give it the runtime cap
    // / ceiling / floor / in-use figures without exposing `inner`. Gated on
    // `all(target_os = "linux", feature = "pool-adaptive")` — their only
    // consumer is the Linux + pool-adaptive controller, so they would be dead
    // code on other configs (project guidelines §7). The underlying primitives
    // (`PayloadPool::{current_slots, effective_max_slots, available_slots}` +
    // `MultiTierPool::tier_floor`) shipped in §172.12.3.1 / §172.12.3.2 ;
    // these wrap them (kept out of the earlier sub-sagas to avoid dead code
    // until the controller consumed them).

    /// §172.12.3.3 — Runtime soft cap (active slot count) of `tier_id`, the
    /// SSoT the controller compares against [`tier_ceiling`](Self::tier_ceiling)
    /// / [`tier_floor`](Self::tier_floor). `Acquire` load (pairs with the
    /// `Release` store in `grow_tier` / `shrink_tier`). Returns `0` for an
    /// out-of-range `tier_id` (defensive — the controller only iterates
    /// `[0..tier_count())`).
    #[cfg(all(target_os = "linux", feature = "pool-adaptive"))]
    #[inline]
    pub fn tier_current_slots(&self, tier_id: usize) -> u32 {
        if tier_id >= self.inner.tier_count() as usize {
            return 0;
        }
        self.inner
            .tier(tier_id as u8)
            .current_slots
            .load(Ordering::Acquire)
    }

    /// §172.12.3.3 — Ceiling (`slot_count_max`, via `effective_max_slots` =
    /// the boot-sized slots metadata length) above which `grow_tier` clamps.
    /// Returns `0` for an out-of-range `tier_id`.
    #[cfg(all(target_os = "linux", feature = "pool-adaptive"))]
    #[inline]
    pub fn tier_ceiling(&self, tier_id: usize) -> u32 {
        if tier_id >= self.inner.tier_count() as usize {
            return 0;
        }
        self.inner.tier(tier_id as u8).effective_max_slots()
    }

    /// §172.12.3.3 — Floor (`slot_count_min`) below which `shrink_tier` will
    /// not shrink. Delegates to `MultiTierPool::tier_floor` (`pub(crate)`)
    /// (`F-§172.12.3.2-shrink-tier-floor-consume` — sourced from
    /// `PoolTier.slot_count_min`, not a `PayloadPoolConfig` sister field).
    /// Returns `0` for an out-of-range `tier_id` (the `from_pools` path also
    /// leaves it `0` — but the controller clamps the EFFECTIVE floor to
    /// `max(floor, 1)` in `decide_tier`, never shrinking a tier to 0, R3-review).
    #[cfg(all(target_os = "linux", feature = "pool-adaptive"))]
    #[inline]
    pub fn tier_floor(&self, tier_id: usize) -> u32 {
        self.inner.tier_floor(tier_id)
    }

    /// §172.12.3.3 — Instantaneous in-use slot count of `tier_id`
    /// (`current_slots − available_slots`), the high-water sample the
    /// controller feeds into its per-tier rolling window. `saturating_sub` :
    /// a cross-thread `release_shard_ref` can momentarily push a freed slot
    /// back so `available` briefly exceeds `current_slots` mid-shrink — clamp
    /// to `0` rather than underflow. Returns `0` for an out-of-range `tier_id`.
    #[cfg(all(target_os = "linux", feature = "pool-adaptive"))]
    #[inline]
    pub fn tier_in_use_slots(&self, tier_id: usize) -> u32 {
        if tier_id >= self.inner.tier_count() as usize {
            return 0;
        }
        let tier = self.inner.tier(tier_id as u8);
        let cap = tier.current_slots.load(Ordering::Acquire);
        let avail = tier.available_slots() as u32;
        cap.saturating_sub(avail)
    }

    // §172.8.9 Phase 5 R1 fix (F1-C1 + F1-C2) : Phase 1+2a delegate
    // wrappers (`lease_to_buf_index` + `try_lease_data_ptr`) REMOVED.
    // Production code (`submit_slot` Phase 3) computes buf_index
    // inline via `packet_pool.tier_view().map(|v| ...)` and uses
    // `PacketBufPool::slot_data_ptr` for the data pointer ; the
    // delegate path was never wired. Per project guidelines §7 + real-path coverage.

    /// §172.12.3.2 — Grow `tier_id` to `new_count` active slots (cold path).
    ///
    /// Strategy A : the tier backing is a single mmap sized
    /// `slot_count_max × slot_size` at boot (VSZ ceiling ; RSS follows
    /// demand-paging). Grow is a soft-cap lift, NOT an allocation : the new
    /// byte range is pre-faulted with `MADV_POPULATE_WRITE` (caps-gated ;
    /// fallback = lazy fault at first checkout), the slot indices are pushed
    /// into the lock-free free queue, `current_slots` is published (Release),
    /// the per-tier `base_buf_index` offsets are recomputed
    /// (`MultiTierPool::rebuild_prefix_sum`), and the kernel fixed-buffer
    /// table is re-registered.
    ///
    /// Re-registration : the **last** tier with kernel-table headroom takes
    /// the `register_buffers_update` partial-append fast path
    /// (`F-§172.12.3.2-grow-partial-update-headroom` — dormant in the current
    /// compact boot layout, live for shrink↔regrow within the initial count) ;
    /// every other case (non-last tier, no headroom, or partial-update error)
    /// falls back to a full `unregister_buffers` + `register_buffers` which is
    /// always correct (the table is resized to match the new flat layout).
    ///
    /// `new_count` is clamped to the tier's `effective_max` ceiling. Growing
    /// at or below `current_slots` is a no-op (shrink is [`shrink_tier`](Self::shrink_tier)).
    ///
    /// # Caller / ownership
    ///
    /// The §172.12.3.3 `PoolAdaptiveController`, from the shard cold tick, via
    /// the split-borrow `pool.grow_tier(t, n, &mut udp.core, udp.stats.fields())`
    /// (`pool` / `core` / `stats` are distinct `UringUdp` fields).
    ///
    /// # Errors
    ///
    /// Kernel `register_buffers` failure on the full-re-register path
    /// propagates. By then `current_slots` / `base_buf_index` / the free queue
    /// have already advanced AND the prior table was `unregister`ed, so on
    /// failure the ring's fixed-buffer table is left EMPTY (not the new
    /// layout) — the caller MUST treat the ring's registered buffers as
    /// unusable until it re-registers (no in-place rollback ; the
    /// §172.12.3.3 controller logs + skips ZC dispatch on this rare path).
    /// Never returns `WouldBlock` (that is shrink-only).
    #[cfg(target_os = "linux")]
    pub fn grow_tier(
        &self,
        tier_id: usize,
        new_count: u32,
        core: &mut crate::io::linux_uring::UringCore,
        stats: &crate::io::stats::IoStats,
    ) -> std::io::Result<()> {
        // Owned Arc clone (one cold-path atomic inc/dec) ; `PayloadSlotReserved`
        // clones keep the pool alive anyway. `&self` (not `&mut self`) because
        // the deployed owner is `Arc<TieredPayloadPool>` — see the `scratch`
        // field rustdoc (B+C review BLOCKER fix).
        let inner = self.inner.clone();
        if tier_id >= inner.tier_count() as usize {
            return Ok(());
        }
        let tier = inner.tier(tier_id as u8);
        let new_count = new_count.min(tier.effective_max_slots());
        let old_current = tier.current_slots.load(Ordering::Acquire);
        if new_count <= old_current {
            return Ok(()); // no-op / shrink handled by `shrink_tier`
        }
        let growth = new_count - old_current;

        // 1. Pre-fault the activated range [old_current..new_count) (caps-gated).
        if core.caps().has_madv_populate_write {
            if let Some(range) = tier.slice_range(old_current, growth) {
                // SAFETY : F9-A — advisory `madvise`; `ptr`/`len` from
                // `slice_range` (checked-arith, within the backing). It does
                // not dereference user memory. Errno is ignored : the slots
                // simply fault lazily at first checkout if the kernel refuses.
                unsafe {
                    let _ = libc::madvise(range.ptr.cast(), range.len, libc::MADV_POPULATE_WRITE);
                }
            }
        }

        // 2. Activate the new slot indices, then publish the cap (Release after
        //    the queue push so a checkout that observes the higher cap also
        //    finds the slots in the queue).
        tier.activate_slots(old_current, new_count);
        tier.current_slots.store(new_count, Ordering::Release);

        // 3. Recompute the per-tier `base_buf_index` runtime offset (Release).
        inner.rebuild_prefix_sum();

        // 4. Re-register the kernel fixed-buffer table (uncontended scratch lock).
        let base = tier.base_buf_index.load(Ordering::Acquire);
        let is_last = tier_id + 1 == inner.tier_count() as usize;
        // saturating_add for sister-shape with the file's checked-arith
        // discipline ; values are bounded (base + new_count ≤ Σ effective_max
        // over ≤ 8 tiers of < 2^29 each ≪ u32::MAX) so it never saturates.
        let offset = base.saturating_add(old_current);
        let headroom_ok =
            (offset as usize).saturating_add(growth as usize) <= core.registered_buffer_count();
        let mut guard = self.scratch.lock().unwrap_or_else(|p| p.into_inner());
        let scratch = &mut guard.0;
        let registered = if is_last && headroom_ok {
            scratch.clear();
            tier.push_active_iovecs_range(old_current, new_count, scratch);
            // SAFETY : F9-A — the iovecs point into the pool's stable backing,
            // kept alive by `inner` (and the caller's pool reference) for the
            // registration lifetime.
            unsafe { core.register_buffers_update(offset, scratch) }.is_ok()
        } else {
            false
        };
        if !registered {
            core.unregister_buffers().ok();
            scratch.clear();
            inner.backing_iovecs_flat_into(scratch);
            // SAFETY : F9-A — same backing-stability contract as the boot
            // `register_payload_buffers` path.
            unsafe { core.register_buffers(scratch)? };
        }
        drop(guard);

        // 5. Observability (IoStats CL12).
        stats.pool_grow_events.fetch_add(1, Ordering::Relaxed);
        stats.pool_tier_current_slots[tier_id].store(new_count, Ordering::Relaxed);
        Ok(())
    }

    /// §172.12.3.2 — Shrink `tier_id` to `new_count` active slots (cold path).
    ///
    /// Protocol : (1) set the `retiring_start` marker (Release) so the
    /// hot-path `PayloadPool::try_checkout_raw` gate refuses indices
    /// `[new_count..]` ; (2) purge those indices from the lock-free free
    /// queue ; (3) gate on [`PayloadPool::all_retiring_released`] — if any
    /// retiring slot still has an outstanding lease, bump
    /// `pool_shrink_wouldblock_retries` and return `WouldBlock` (the marker
    /// stays set + the purge is idempotent, so the controller just retries
    /// next tick) ; (4) lower `current_slots` (Release) + recompute offsets ;
    /// (5) re-register the kernel table — the **last** tier REMOVE-nulls its
    /// retired tail in place (`register_buffers_update_remove` ; the table
    /// size is unchanged, so a later regrow re-fills it with zero full
    /// re-register), every other case full-re-registers ; (6) `MADV_FREE` the
    /// retired byte range (the kernel MAY reclaim it under pressure ; slots are
    /// always written before read, so non-reclaimed stale bytes are harmless) ;
    /// (7) clear the marker + observability.
    ///
    /// `new_count` is clamped UP to the per-tier floor
    /// (`MultiTierPool::tier_floor`, sourced from `PoolTier.slot_count_min`
    /// — `F-§172.12.3.2-shrink-tier-floor-consume`). Shrinking at or above
    /// `current_slots` is a no-op (grow is [`grow_tier`](Self::grow_tier)).
    ///
    /// # Caller / ownership
    ///
    /// Same split-borrow pattern as [`grow_tier`](Self::grow_tier).
    ///
    /// # Errors
    ///
    /// `WouldBlock` when retiring slots still hold leases (retryable). Kernel
    /// `register_buffers` failure on the full-re-register fallback propagates.
    #[cfg(target_os = "linux")]
    pub fn shrink_tier(
        &self,
        tier_id: usize,
        new_count: u32,
        core: &mut crate::io::linux_uring::UringCore,
        stats: &crate::io::stats::IoStats,
    ) -> std::io::Result<()> {
        let inner = self.inner.clone();
        if tier_id >= inner.tier_count() as usize {
            return Ok(());
        }
        let tier = inner.tier(tier_id as u8);
        // F-§172.12.3.2-shrink-tier-floor-consume : never below the configured
        // per-tier floor (PoolTier.slot_count_min, cached on MultiTierPool).
        let new_count = new_count.max(inner.tier_floor(tier_id));
        let old_current = tier.current_slots.load(Ordering::Acquire);
        if new_count >= old_current {
            return Ok(()); // no-op / grow handled by `grow_tier`
        }
        let shrinkage = old_current - new_count;

        // 1. Mark [new_count..old_current) retiring (Release) — the hot-path
        //    checkout gate now refuses to hand out these indices.
        tier.retiring_start.store(new_count, Ordering::Release);

        // 2. Purge retiring indices from the free queue.
        tier.purge_retiring_from_queue(new_count);

        // 3. Gate : every retiring slot must be released (no in-flight lease /
        //    pending ZC DMA). Else WouldBlock — the controller retries next
        //    tick (marker stays set, purge idempotent).
        if !tier.all_retiring_released() {
            stats
                .pool_shrink_wouldblock_retries
                .fetch_add(1, Ordering::Relaxed);
            return Err(std::io::ErrorKind::WouldBlock.into());
        }

        // 4. Lower the cap (Release) BEFORE re-register so the flat list /
        //    table reflects new_count, then recompute the per-tier offsets.
        tier.current_slots.store(new_count, Ordering::Release);
        inner.rebuild_prefix_sum();

        // 5. Re-register : last-tier REMOVE-null the retired tail in place
        //    (table size unchanged ; regrow re-fills via register_buffers_update).
        //    Non-last tier (or partial-update error) → full re-register, which
        //    compacts BOTH the kernel table and base_buf_index consistently.
        let base = tier.base_buf_index.load(Ordering::Acquire);
        let is_last = tier_id + 1 == inner.tier_count() as usize;
        // saturating_add — sister-shape with grow_tier (bounded, never saturates).
        let retire_offset = base.saturating_add(new_count);
        let mut guard = self.scratch.lock().unwrap_or_else(|p| p.into_inner());
        let scratch = &mut guard.0;
        let partial_ok = if is_last {
            // SAFETY : F9-A — REMOVE null+0 iovecs (no external memory to keep
            // alive) ; `all_retiring_released` guaranteed above.
            unsafe { core.register_buffers_update_remove(retire_offset, shrinkage, scratch) }
                .is_ok()
        } else {
            false
        };
        if !partial_ok {
            core.unregister_buffers().ok();
            scratch.clear();
            inner.backing_iovecs_flat_into(scratch);
            // SAFETY : F9-A — iovecs into the pool's stable backing, kept alive
            // by `inner`.
            unsafe { core.register_buffers(scratch)? };
        }
        drop(guard);

        // 6. MADV_FREE the retired range [new_count..old_current) — the kernel
        //    may reclaim the pages under pressure (lazy ; the RSS only drops if
        //    it does). Old bytes persist if not reclaimed, which is harmless :
        //    every slot is written before read on checkout, and a regrow
        //    pre-faults the range via MADV_POPULATE_WRITE (zero-filled only for
        //    pages the kernel actually reclaimed).
        if let Some(retired) = tier.slice_range(new_count, shrinkage) {
            // SAFETY : F9-A — advisory `madvise`; `ptr`/`len` from
            // `slice_range`. It does not dereference user memory.
            unsafe {
                let _ = libc::madvise(retired.ptr.cast(), retired.len, libc::MADV_FREE);
            }
        }

        // 7. Clear the retiring marker + observability (IoStats CL12).
        tier.retiring_start.store(u32::MAX, Ordering::Release);
        stats.pool_shrink_events.fetch_add(1, Ordering::Relaxed);
        stats.pool_tier_current_slots[tier_id].store(new_count, Ordering::Relaxed);
        Ok(())
    }
}

// TieredPayloadPool est auto-Send+Sync : PayloadSlot a `unsafe impl Sync`,
// ArrayQueue<u32> est Send+Sync, PayloadPoolConfig est Send+Sync.
const _: () = {
    const fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<TieredPayloadPool>();
};

/// Slot réservé depuis le pool. Le shard écrit dedans via `as_mut_slice()`.
/// `commit(len)` publie le slot. `Drop` sans commit libère le slot.
///
/// §172.12.2c — Le champ `pool` est `Arc<MultiTierPool>` (auparavant
/// `Arc<TieredPayloadPool>`) pour permettre la production de
/// `PayloadSlotReserved` depuis `MultiTierPool::try_checkout` direct (N-tier)
/// ou via le wrapper `TieredPayloadPool::try_checkout` (2-tier). Dispatch
/// interne via `decode_pool_tier(slot_idx)` puis `pool.tier(tier_id)`.
#[must_use = "PayloadSlotReserved doit appeler `commit(len)` ou Drop — ignorer = leak du slot"]
pub struct PayloadSlotReserved {
    pool: Arc<MultiTierPool>,
    slot_idx: u32, // bits [29..31] = tier_id (§172.12.2b POOL_TIER encoding)
    generation: u32,
    committed: bool,
}

impl PayloadSlotReserved {
    /// §172.12.2c — Construit un `PayloadSlotReserved` à partir des
    /// composantes brutes. Appelé par `MultiTierPool::try_checkout` (et par
    /// le wrapper `TieredPayloadPool::try_checkout` qui délègue).
    ///
    /// # Safety
    ///
    /// Le caller DOIT garantir :
    /// - `slot_idx` inclut l'encoding `tier_id` valide (via `encode_pool_tier`)
    ///   avec `tier_id < pool.tier_count()` ; ce bit-pack est consommé par
    ///   `Drop` + `as_mut_slice` + `commit` via `decode_pool_tier` + array
    ///   indexing — un `tier_id` invalide provoque OOB panic.
    /// - `raw_slot_idx` (low 29 bits) a été obtenu d'un `PayloadPool::try_checkout_raw`
    ///   atomic pop sur `pool.tier(tier_id)` ; AUCUN autre `PayloadSlotReserved`
    ///   vivant pour le même slot ; sinon `as_mut_slice` produit deux `&mut [u8]`
    ///   aliasés = UB.
    /// - `generation` correspond à la valeur retournée par ce `try_checkout_raw`.
    /// - `Arc<MultiTierPool>` détient le tier source (lifetime guarantee) ;
    ///   maintenu en vie pour la durée du `PayloadSlotReserved` puis du
    ///   `PayloadLease` issu de `commit`.
    #[inline]
    pub(crate) unsafe fn from_raw(
        pool: Arc<MultiTierPool>,
        slot_idx: u32,
        generation: u32,
    ) -> Self {
        Self {
            pool,
            slot_idx,
            generation,
            committed: false,
        }
    }

    /// Vue mutable pour écrire (stream_recv, dgram_recv écrivent ici).
    #[inline]
    pub fn as_mut_slice(&mut self) -> &mut [u8] {
        let (raw_idx, tier_id) = decode_pool_tier(self.slot_idx);
        let inner = self.pool.tier(tier_id);
        let slot = &inner.slots[raw_idx as usize];
        // SAFETY : F9-C + F9-D — slot reserve (pas dans la free list, pas de
        // reader concurrent ; PayloadSlotReserved unique via try_checkout_raw
        // pop atomique). slot_buf_ptr + slot_size in-bounds par construction
        // (data_offset = raw * slot_size, total backing = slot_count *
        // slot_size).
        unsafe {
            let ptr = inner.slot_buf_ptr(slot);
            std::slice::from_raw_parts_mut(ptr, inner.config.slot_size)
        }
    }

    /// Capacité du slot en octets.
    #[inline]
    pub fn capacity(&self) -> usize {
        let (_, tier_id) = decode_pool_tier(self.slot_idx);
        self.pool.tier(tier_id).config().slot_size
    }

    /// Publie le slot. Retourne le `PayloadLease` pour l'event.
    ///
    /// ## Caller contract
    ///
    /// `len` ≤ `slot_size()`. Violation = panique inconditionnelle (§4.1 "Deferred =
    /// real error, never silent no-op" — miroir §13.1.B `pool_freestack::return_slot`
    /// `5a6a787d` + P-a.5.1 `prefill_pending` `7716a1c2`). Sans panique release, un
    /// caller qui commit un `len` supérieur à la capacité subirait un clamp silencieux
    /// masquant une corruption amont (write out-of-bound déjà effectué dans
    /// `as_mut_slice`), brisant l'invariant de données du `PayloadLease`.
    pub fn commit(mut self, len: usize) -> PayloadLease {
        let (raw_idx, tier_id) = decode_pool_tier(self.slot_idx);
        let inner = self.pool.tier(tier_id);
        // §4.1 — `assert!` inconditionnel §13.7 (release-UB si `debug_assert!` silent).
        // §7 — clamp `.min()` retiré : dead code post-panique, masquait la violation.
        assert!(
            len <= inner.config().slot_size,
            "PayloadSlotReserved::commit : len ({len}) > slot_size ({}) — caller contract violation",
            inner.config().slot_size
        );
        let slot = &inner.slots[raw_idx as usize];
        slot.len.store(len as u32, Ordering::Release);
        slot.remaining_shards.store(1, Ordering::Release);
        self.committed = true;
        PayloadLease {
            slot: self.slot_idx, // tier_id encoding préservé (bits [29..31])
            offset: 0,
            len: len as u32,
            generation: self.generation,
        }
    }
}

impl Drop for PayloadSlotReserved {
    fn drop(&mut self) {
        if !self.committed {
            let (raw_idx, tier_id) = decode_pool_tier(self.slot_idx);
            self.pool.tier(tier_id).release_slot_raw(raw_idx);
        }
    }
}

impl fmt::Debug for PayloadSlotReserved {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PayloadSlotReserved")
            .field("slot_idx", &self.slot_idx)
            .field("generation", &self.generation)
            .field("committed", &self.committed)
            .field("tier_id", &decode_pool_tier(self.slot_idx).1)
            .finish()
    }
}

/// Wrapper RAII qui appelle `release_shard_ref` automatiquement au drop.
/// Utilisé par le dispatcher pour garantir la libération même en cas de panic.
pub struct ScopedPayloadLease<'a> {
    pool: &'a TieredPayloadPool,
    lease: PayloadLease,
    released: bool,
}

impl<'a> ScopedPayloadLease<'a> {
    /// Crée un `ScopedPayloadLease` qui libérera le slot au drop.
    /// Ne pas créer si `lease.len == 0` (sentinel, pas de slot à libérer).
    pub fn new(pool: &'a TieredPayloadPool, lease: PayloadLease) -> Self {
        Self {
            pool,
            lease,
            released: false,
        }
    }

    /// Lit le payload via `PayloadReadGuard` (zero-copy).
    pub fn try_read(&self) -> Result<PayloadReadGuard<'_>, PoolError> {
        self.pool.try_read(self.lease)
    }

    /// Libère manuellement le slot (pas de double-release au drop).
    /// Utile si le handler veut release tôt sans attendre le drop.
    pub fn release(mut self) -> Result<bool, PoolError> {
        self.released = true;
        self.pool.release_shard_ref(self.lease)
    }
}

impl Drop for ScopedPayloadLease<'_> {
    fn drop(&mut self) {
        if !self.released {
            let _ = self.pool.release_shard_ref(self.lease);
        }
    }
}

impl fmt::Debug for ScopedPayloadLease<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ScopedPayloadLease")
            .field("lease", &self.lease)
            .field("released", &self.released)
            .finish()
    }
}

// ─── Recipients pool ──────────────────────────────────────────────────────

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
/// Shared lease referencing one immutable recipients slot.
#[must_use = "RecipientsLease libère via decrement(active_readers) au Drop — ignorer = leak"]
pub struct RecipientsLease {
    /// Pool slot index.
    pub slot: u32,
    /// Number of valid recipient identifiers.
    pub len: u16,
    /// Slot generation used to reject stale leases.
    pub generation: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
/// Configuration for the fixed-capacity recipients pool.
pub struct RecipientsPoolConfig {
    /// Number of slots owned by the pool.
    pub slot_count: usize,
    /// Maximum number of recipients stored in each slot.
    pub recipients_per_slot: usize,
}

struct RecipientsSlot {
    data: UnsafeCell<Box<[u32]>>,
    generation: AtomicU32,
    len: AtomicU32,
    active_readers: AtomicU32,
    released: AtomicBool,
    free_queued: AtomicBool,
}

// SAFETY : F9-C — UnsafeCell<Box<[u32]>> single-writer médié par atomic CAS
// (free_queued/active_readers protocole identique à PayloadSlot L100).
unsafe impl Sync for RecipientsSlot {}

impl RecipientsSlot {
    fn new(recipients_per_slot: usize) -> Self {
        Self {
            data: UnsafeCell::new(vec![0u32; recipients_per_slot].into_boxed_slice()),
            generation: AtomicU32::new(0),
            len: AtomicU32::new(0),
            active_readers: AtomicU32::new(0),
            released: AtomicBool::new(true),
            free_queued: AtomicBool::new(true),
        }
    }
}

/// Bounded pool of immutable recipients lists shared across broadcast fan-out paths.
pub struct RecipientsPool {
    config: RecipientsPoolConfig,
    slots: Box<[RecipientsSlot]>,
    free_slots: ArrayQueue<u32>,
}

impl fmt::Debug for RecipientsPool {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RecipientsPool")
            .field("config", &self.config)
            .field("available_slots", &self.available_slots())
            .finish()
    }
}

impl RecipientsPool {
    /// Creates one fixed-capacity recipients pool.
    ///
    /// `_caps` parameter (F-§172.10.10.2-pool-ctor-caps-migration Phase 2) :
    /// sister-shape with `PayloadPool::new` ; currently unused inside the
    /// ctor (`_` prefix), reserved for future kernel-feature gating
    /// consumption (huge_pages / mlock per-tier policy).
    pub fn new(config: RecipientsPoolConfig, _caps: &KernelCapabilities) -> Self {
        let queue_capacity = config.slot_count.max(1);
        let free_slots = ArrayQueue::new(queue_capacity);
        let mut slots = Vec::with_capacity(config.slot_count);
        for slot_idx in 0..config.slot_count {
            slots.push(RecipientsSlot::new(config.recipients_per_slot));
            let _ = free_slots.push(slot_idx as u32);
        }
        Self {
            config,
            slots: slots.into_boxed_slice(),
            free_slots,
        }
    }

    /// Returns the immutable pool configuration.
    pub fn config(&self) -> &RecipientsPoolConfig {
        &self.config
    }

    /// Returns the number of currently free slots.
    pub fn available_slots(&self) -> usize {
        self.free_slots.len()
    }

    /// Copies one recipients slice into a fresh slot.
    pub fn try_lease_copy(&self, recipients: &[u32]) -> Result<RecipientsLease, PoolError> {
        self.try_lease_fill(recipients.len(), |dst| {
            dst.copy_from_slice(recipients);
        })
    }

    /// Fills one fresh recipients slot in place without building a temporary slice first.
    pub fn try_lease_fill<F>(&self, len: usize, fill: F) -> Result<RecipientsLease, PoolError>
    where
        F: FnOnce(&mut [u32]),
    {
        if len > self.config.recipients_per_slot || len > u16::MAX as usize {
            return Err(PoolError::TooManyRecipients {
                len,
                recipients_per_slot: self.config.recipients_per_slot,
            });
        }

        let slot_idx = self.free_slots.pop().ok_or(PoolError::Exhausted)?;
        let slot = &self.slots[slot_idx as usize];
        slot.free_queued.store(false, Ordering::Release);
        slot.released.store(false, Ordering::Release);
        slot.active_readers.store(0, Ordering::Release);
        slot.len.store(len as u32, Ordering::Release);
        let generation = slot
            .generation
            .fetch_add(1, Ordering::AcqRel)
            .wrapping_add(1);

        // SAFETY : F9-C — the slot is private to this thread until the new lease is returned.
        unsafe {
            let buf = &mut *slot.data.get();
            fill(&mut buf[..len]);
        }

        Ok(RecipientsLease {
            slot: slot_idx,
            len: len as u16,
            generation,
        })
    }

    /// Starts one shared read lease on an existing recipients slot.
    ///
    /// Saga 35 — Restructure SOTA : pré-calcule `data_ptr` + `data_len`
    /// pour caching dans `RecipientsReadGuard`. Élimine 3 lookups
    /// hot-path historiques.
    pub fn try_read(&self, lease: RecipientsLease) -> Result<RecipientsReadGuard<'_>, PoolError> {
        let slot = self.recipients_slot(lease.slot)?;
        slot.active_readers.fetch_add(1, Ordering::AcqRel);
        let range = match self.recipients_range(slot, lease) {
            Ok(range) => range,
            Err(err) => {
                slot.active_readers.fetch_sub(1, Ordering::AcqRel);
                self.try_recycle_recipients_slot(lease.slot, slot);
                return Err(err);
            }
        };

        // SAFETY : F9-C — slot.data is UnsafeCell<Box<[u32]>> ; we
        // deref the UnsafeCell raw ptr to get &Box<[u32]>, then .as_ptr()
        // → *const u32 (Deref<Target = [u32]> ; .as_ptr returns first
        // element). Le slot ne peut pas être recyclé/écrit pendant la
        // vie du guard (active_readers > 0). NB: cast direct
        // `slot.data.get() as *const u32` serait incorrect — pointe sur
        // les metadata Box (fat pointer), pas les données.
        let data_ptr = unsafe { (*slot.data.get()).as_ptr().add(range.start) };
        let data_len = range.len();

        Ok(RecipientsReadGuard {
            pool: self,
            slot,
            slot_idx: lease.slot,
            lease,
            data_ptr,
            data_len,
        })
    }

    /// Releases one recipients slot and returns `true` when it recycles immediately.
    pub fn release(&self, lease: RecipientsLease) -> Result<bool, PoolError> {
        let slot = self.recipients_slot(lease.slot)?;
        self.recipients_range(slot, lease)?;
        if slot
            .released
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return Err(PoolError::AlreadyReleased);
        }
        fence(Ordering::SeqCst);
        Ok(self.try_recycle_recipients_slot(lease.slot, slot))
    }

    fn recipients_slot(&self, slot_idx: u32) -> Result<&RecipientsSlot, PoolError> {
        self.slots
            .get(slot_idx as usize)
            .ok_or(PoolError::LeaseOutOfBounds)
    }

    fn recipients_range(
        &self,
        slot: &RecipientsSlot,
        lease: RecipientsLease,
    ) -> Result<Range<usize>, PoolError> {
        if slot.free_queued.load(Ordering::Acquire) {
            return Err(PoolError::StaleLease);
        }
        if slot.generation.load(Ordering::Acquire) != lease.generation {
            return Err(PoolError::StaleLease);
        }
        if slot.released.load(Ordering::Acquire) {
            return Err(PoolError::AlreadyReleased);
        }

        let committed_len = slot.len.load(Ordering::Acquire) as usize;
        let end = lease.len as usize;
        if end > committed_len {
            return Err(PoolError::LeaseOutOfBounds);
        }
        Ok(0..end)
    }

    fn try_recycle_recipients_slot(&self, slot_idx: u32, slot: &RecipientsSlot) -> bool {
        if !slot.released.load(Ordering::Acquire) {
            return false;
        }
        if slot.active_readers.load(Ordering::Acquire) != 0 {
            return false;
        }
        if slot
            .free_queued
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return false;
        }
        slot.len.store(0, Ordering::Release);
        if self.free_slots.push(slot_idx).is_err() {
            slot.free_queued.store(false, Ordering::Release);
            return false;
        }
        true
    }
}

/// Shared read guard for one committed recipients slot.
#[must_use = "RecipientsReadGuard libère via decrement(active_readers) au Drop — ignorer = leak"]
/// Saga 35 — Restructure SOTA : cache `slot: &'a RecipientsSlot` direct ref
/// + precomputed `data_ptr`/`data_len` au constructeur (`try_read`).
/// Élimine 3 hot-path `.expect()` historiques (slot lookup + range
/// recompute) ; tous les fields sont valides par construction RAII.
pub struct RecipientsReadGuard<'a> {
    pool: &'a RecipientsPool,
    slot: &'a RecipientsSlot,
    slot_idx: u32,
    lease: RecipientsLease,
    /// `*const u32` au début du data array du slot. Stable pour la vie
    /// du guard (slot non recyclable tant que active_readers > 0).
    data_ptr: *const u32,
    /// Longueur du segment recipients visible (range.len()).
    data_len: usize,
}

// SAFETY : Saga 35 sister-shape avec PayloadReadGuard — data_ptr pointe
// dans le storage du RecipientsPool (Send + Sync via atomics).
unsafe impl Send for RecipientsReadGuard<'_> {}
unsafe impl Sync for RecipientsReadGuard<'_> {}

impl<'a> RecipientsReadGuard<'a> {
    /// Returns the underlying lease.
    pub fn lease(&self) -> RecipientsLease {
        self.lease
    }

    /// Returns the visible recipient identifiers.
    pub fn as_slice(&self) -> &[u32] {
        // SAFETY : F9-C — while the guard is alive, `active_readers > 0`, so the slot cannot
        // be recycled or mutated by a writer. The slot backing storage is fixed-size.
        // Saga 35 — data_ptr + data_len cached at try_read time after
        // `recipients_range` bound-check. Élimine la lookup + range
        // recompute du hot path.
        unsafe { std::slice::from_raw_parts(self.data_ptr, self.data_len) }
    }
}

impl AsRef<[u32]> for RecipientsReadGuard<'_> {
    fn as_ref(&self) -> &[u32] {
        self.as_slice()
    }
}

impl Drop for RecipientsReadGuard<'_> {
    fn drop(&mut self) {
        // Saga 35 — slot ref cached, no lookup needed.
        self.slot.active_readers.fetch_sub(1, Ordering::AcqRel);
        fence(Ordering::SeqCst);
        let _ = self
            .pool
            .try_recycle_recipients_slot(self.slot_idx, self.slot);
    }
}

// ─── Packet buffer pool config (post-.6a-3c strip) ──────────────────────
//
// .6a-3c — `PacketBufLease`, `PacketBufReservation`, `PacketBufSlot`,
// `PacketBufPool` + impl, `PacketBufWriteGuard`, `PacketBufReadGuard`,
// `PacketBufMutGuard`, `PacketBufHold`, `release_held`, `PACKET_MUT_GUARD_HELD`,
// + tests associés strippés. Le path façade canonique vit dans
// `pool_facade.rs` (`PacketBufPool<'p,'b,S,SS>` brand-HRTB) +
// `pool_freestack.rs` (`PoolFreeStack` packed `(gen, refcount)` u64) +
// `pool_region.rs` (`PacketPoolRegion<S,SS>` align 2 MiB pour AF-XDP).
//
// `PacketBufPoolConfig` (struct config-only sans pool semantique) reste
// public car consommé par `io/config.rs::UringUdpConfig` + le scratch
// recv/tx state Linux io_uring (sizing only — la data live dans la façade).

/// Configuration for the fixed-capacity packet buffer pool.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PacketBufPoolConfig {
    /// Number of slots owned by the pool.
    pub slot_count: usize,
    /// Capacity in bytes for each slot.
    pub slot_size: usize,
    /// §172.5 — Tente d'allouer le backing du `PoolRegionHandle` sur des
    /// huge pages (Linux `mmap(MAP_HUGETLB)` via `alloc_pool_backing`).
    /// Auto = fallback silencieux ; Force = fail-fast. Consomme par
    /// `PoolRegionHandle::allocate_with(&PacketBufPoolConfig)` (R1-I-9 :
    /// signature consolide config matrix dans la struct) au boot shard
    /// (cf. quiche_shard_runtime.rs).
    #[serde(default)]
    pub huge_pages: Toggle,
    /// §172.5 — `mlock` du backing du packet pool. Matrice `Toggle × backing`
    /// identique a [`PayloadPoolConfig::mlock_pool`] (R1-I-3 : LockMode est
    /// biased par Toggle) :
    /// - Auto + Boxed : `lock_memory(OnFault) [mlock2 MLOCK_ONFAULT]` si
    ///   region >= 1 MiB ; pin uniquement les pages faultees. Advisory
    ///   EPERM/ENOMEM.
    /// - Auto + Mmap (HugePage) : skip (deja kernel-pinned).
    /// - Disable : pas de mlock.
    /// - Force + Boxed : `lock_memory(ForceFault) [POSIX mlock force-fault
    ///   all pages]` — pin entier respecte l'intent operateur. Panic sur
    ///   EPERM/ENOMEM.
    /// - Force + Mmap : boot Err detecte par `validate`.
    ///
    /// Consomme par `PoolRegionHandle::allocate_with`.
    #[serde(default)]
    pub mlock_pool: Toggle,
    /// §172.10.1 — Opt-in pour la chaine de huge pages best-fit
    /// (`alloc_pool_with_best_huge_pages` : 1 GiB → 2 MiB → ... →
    /// demand-paged) au lieu de la chaine §172.5 single-size (default
    /// huge page size uniquement). Sister-shape de
    /// [`PayloadPoolConfig::prefer_gigantic_pages`].
    ///
    /// Effet : `PoolRegionHandle::allocate_with` consomme cette valeur
    /// quand le path `try_allocate_mmap` essaye `mmap(MAP_HUGETLB)`. Pour
    /// un pool >= 1 GiB avec `nr_hugepages_1G > 0`, resultat = 1 entry TLB
    /// (vs N entries avec 2 MiB pages). Pour les pools transport canoniques
    /// 18 MiB l'effet est limite a la fallback chain (le tier 1 GiB est
    /// auto-skip dans la chaine — `total_size < hp_size`).
    ///
    /// Combinations :
    /// - `Auto` (default) : best-fit chain si `huge_pages != Disable`.
    /// - `Force` : best-fit chain ; fail-fast si tous les tiers echouent.
    /// - `Disable` : skip best-fit (chaine §172.5 single-size exclusivement).
    ///
    /// Generalist transport applicability (cf. transport-agnostic design) :
    /// HTTP edge proxy packet pool, CDN cache shard recv arena, message
    /// broker partition packet ring, trading order-router QUIC shard,
    /// file cache hot tier — pour les pools >= 1 GiB le tier gigantic
    /// reduit la dTLB-load-misses signature (1 entry TLB vs N), benefice
    /// directement mesurable via `perf stat -e dTLB-load-misses`.
    #[serde(default)]
    pub prefer_gigantic_pages: Toggle,
}

// §172.5 Step 7 I-E2 fix — Copy ceiling per project guidelines §0.3 (≤ 32 B).
// §172.10.1 : 2 × usize + 3 × Toggle (padding inclus) = 24 B sur Linux 64-bit.
const _: () = assert!(std::mem::size_of::<PacketBufPoolConfig>() <= 32);

impl Default for PacketBufPoolConfig {
    fn default() -> Self {
        Self {
            slot_count: 0,
            slot_size: 0,
            huge_pages: Toggle::Auto,
            mlock_pool: Toggle::Auto,
            prefer_gigantic_pages: Toggle::Auto,
        }
    }
}

impl PacketBufPoolConfig {
    /// Valide la matrice `mlock_pool × huge_pages` + `prefer_gigantic_pages
    /// × huge_pages` au boot.
    ///
    /// Plan §172.5 "mlock selectif" matrix table : `mlock=Force +
    /// huge=Force` = config bug (mlock no-op sur kernel-pinned pages).
    ///
    /// Plan §172.10.1 : `prefer_gigantic_pages=Force + huge_pages=Disable`
    /// = config contradiction (Force gigantic implique chaine huge active).
    #[must_use = "validate() result must be observed before PoolRegionHandle::allocate_with"]
    pub fn validate(&self) -> std::io::Result<()> {
        if matches!(self.mlock_pool, Toggle::Force) && matches!(self.huge_pages, Toggle::Force) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "PacketBufPoolConfig: mlock_pool=Force + huge_pages=Force is a config bug \
                 (mlock is no-op on kernel-pinned huge pages). Use mlock_pool=Auto.",
            ));
        }
        // §172.10.1 — Force gigantic implique huge actif.
        if matches!(self.prefer_gigantic_pages, Toggle::Force)
            && matches!(self.huge_pages, Toggle::Disable)
        {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "PacketBufPoolConfig: prefer_gigantic_pages=Force + huge_pages=Disable is a \
                 config contradiction (Force best-fit chain requires huge_pages != Disable). \
                 Set huge_pages=Auto/Force or prefer_gigantic_pages=Auto/Disable.",
            ));
        }
        Ok(())
    }
}

// ─── TX batch pool ────────────────────────────────────────────────────────

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
/// Shared lease referencing one committed TX packet batch.
#[must_use = "TxBatchLease libère via decrement(active_readers) au Drop — ignorer = leak du batch"]
pub struct TxBatchLease {
    /// Pool slot index.
    pub slot: u16,
    /// Number of initialized `TxPacket` entries in the batch.
    pub len: u16,
    /// Slot generation used to reject stale leases.
    pub generation: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
/// Configuration for the fixed-capacity TX batch pool.
pub struct TxBatchPoolConfig {
    /// Number of batch slots owned by the pool.
    pub slot_count: usize,
    /// Maximum number of packets stored per batch slot.
    pub packets_per_batch: usize,
}

// .6a-3b.2 Wave 2 : `TxPacket<'p,'b>` brand-generic remonte ici.
// `TxBatchSlot<'p,'b>` + `TxBatchPool<'p,'b>` propagent via PhantomData
// pour porter les lifetimes sans champ runtime.
struct TxBatchSlot<'p, 'b> {
    data: UnsafeCell<Box<[MaybeUninit<TxPacket<'p, 'b>>]>>,
    generation: AtomicU32,
    len: AtomicU32,
    active_readers: AtomicU32,
    released: AtomicBool,
    writer_active: AtomicBool,
    free_queued: AtomicBool,
}

// SAFETY : F9-C — UnsafeCell<Box<[MaybeUninit<TxPacket>]>> single-writer médié
// par atomic CAS. Protocole pop/push de la free list garantit l'exclusion mutuelle
// par slot. `TxBatchSlot::Sync` est load-bearing pour le batch pool concurrent ;
// la slot Send est garantie par single-writer/single-reader sérialisation des
// states free/writer_active/active_readers (atomic CAS) — pas par `Slot<Committed>:
// Send` (qui est `!Send` per `tests/trybuild/slot_committed_not_send.rs`).
// Note : le `TxPacket<'p,'b>` portant un `Slot<Committed>` reste lui aussi
// `!Send` ; le batch pool ne traverse pas de threads (single-shard ownership).
unsafe impl<'p, 'b> Sync for TxBatchSlot<'p, 'b> {}

impl<'p, 'b> TxBatchSlot<'p, 'b> {
    fn new(packets_per_batch: usize) -> Self {
        let data = std::iter::repeat_with(MaybeUninit::<TxPacket<'p, 'b>>::uninit)
            .take(packets_per_batch)
            .collect::<Vec<_>>()
            .into_boxed_slice();
        Self {
            data: UnsafeCell::new(data),
            generation: AtomicU32::new(0),
            len: AtomicU32::new(0),
            active_readers: AtomicU32::new(0),
            released: AtomicBool::new(true),
            writer_active: AtomicBool::new(false),
            free_queued: AtomicBool::new(true),
        }
    }
}

/// Bounded pool of reusable outbound packet batches.
///
/// .6a-3b.2 Wave 2 : brand-generic `<'p, 'b>` propagé depuis `TxPacket<'p,'b>`.
pub struct TxBatchPool<'p, 'b> {
    config: TxBatchPoolConfig,
    slots: Box<[TxBatchSlot<'p, 'b>]>,
    free_slots: ArrayQueue<u32>,
}

impl<'p, 'b> fmt::Debug for TxBatchPool<'p, 'b> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TxBatchPool")
            .field("config", &self.config)
            .field("available_slots", &self.available_slots())
            .finish()
    }
}

impl<'p, 'b> TxBatchPool<'p, 'b> {
    /// Creates one fixed-capacity TX batch pool.
    ///
    /// `_caps` parameter (F-§172.10.10.2-pool-ctor-caps-migration Phase 2) :
    /// sister-shape with `PayloadPool::new` ; currently unused inside the
    /// ctor, reserved for future kernel-feature gating.
    ///
    /// # Panics
    /// Si `slot_count > u32::MAX` (les indices de slot sont stockes sur 32 bits).
    pub fn new(config: TxBatchPoolConfig, _caps: &KernelCapabilities) -> Self {
        assert!(
            config.slot_count <= u32::MAX as usize,
            "TxBatchPool slot_count depasse u32::MAX"
        );
        let queue_capacity = config.slot_count.max(1);
        let free_slots = ArrayQueue::new(queue_capacity);
        let mut slots = Vec::with_capacity(config.slot_count);
        for slot_idx in 0..config.slot_count {
            slots.push(TxBatchSlot::new(config.packets_per_batch));
            let _ = free_slots.push(slot_idx as u32);
        }
        Self {
            config,
            slots: slots.into_boxed_slice(),
            free_slots,
        }
    }

    /// Returns the immutable pool configuration.
    pub fn config(&self) -> &TxBatchPoolConfig {
        &self.config
    }

    /// Returns the number of currently free batch slots.
    pub fn available_slots(&self) -> usize {
        self.free_slots.len()
    }

    /// Acquires one batch slot for packet construction.
    ///
    /// Saga 35 — Restructure SOTA : cache `slot` direct ref dans le guard
    /// pour éliminer 4 hot-path `.expect()` lookups historiques.
    pub fn try_acquire_write(&self) -> Result<TxBatchWriteGuard<'_, 'p, 'b>, PoolError> {
        let slot_idx = self.free_slots.pop().ok_or(PoolError::Exhausted)?;
        let slot = self.tx_batch_slot(slot_idx)?;
        slot.free_queued.store(false, Ordering::Release);
        slot.active_readers.store(0, Ordering::Release);
        slot.len.store(0, Ordering::Release);
        slot.released.store(false, Ordering::Release);
        slot.writer_active.store(true, Ordering::Release);
        let generation = slot
            .generation
            .fetch_add(1, Ordering::AcqRel)
            .wrapping_add(1);

        Ok(TxBatchWriteGuard {
            pool: self,
            slot,
            slot_idx,
            generation,
            committed: false,
        })
    }

    /// Starts one shared read lease on a committed TX batch.
    ///
    /// Saga 35 — Restructure SOTA : pré-calcule `data_ptr` + `data_len`
    /// pour caching dans `TxBatchReadGuard`. Élimine 3 lookups
    /// hot-path historiques.
    pub fn try_read(&self, lease: TxBatchLease) -> Result<TxBatchReadGuard<'_, 'p, 'b>, PoolError> {
        let slot = self.tx_batch_slot(lease.slot as u32)?;
        slot.active_readers.fetch_add(1, Ordering::AcqRel);
        let range = match self.tx_batch_range(slot, lease) {
            Ok(range) => range,
            Err(err) => {
                slot.active_readers.fetch_sub(1, Ordering::AcqRel);
                self.try_recycle_tx_batch_slot(lease.slot as u32, slot);
                return Err(err);
            }
        };

        // SAFETY : F9-C — slot.data is UnsafeCell<Box<[MaybeUninit<TxPacket>]>> ;
        // deref the UnsafeCell raw ptr to get &Box<[MaybeUninit<TxPacket>]>,
        // then .as_ptr() → *const MaybeUninit<TxPacket>, cast → *const
        // TxPacket (the first `len` entries were initialized before
        // `commit()`). NB: cast direct `slot.data.get() as *const _`
        // pointe sur les metadata Box, pas les données.
        let data_ptr = unsafe {
            (*slot.data.get())
                .as_ptr()
                .cast::<TxPacket<'p, 'b>>()
                .add(range.start)
        };
        let data_len = range.len();

        Ok(TxBatchReadGuard {
            pool: self,
            slot,
            slot_idx: lease.slot as u32,
            lease,
            data_ptr,
            data_len,
        })
    }

    /// Releases one committed TX batch and returns `true` when it recycles immediately.
    pub fn release(&self, lease: TxBatchLease) -> Result<bool, PoolError> {
        let slot = self.tx_batch_slot(lease.slot as u32)?;
        self.tx_batch_range(slot, lease)?;
        if slot.released.swap(true, Ordering::AcqRel) {
            return Err(PoolError::AlreadyReleased);
        }
        fence(Ordering::SeqCst);
        Ok(self.try_recycle_tx_batch_slot(lease.slot as u32, slot))
    }

    fn tx_batch_slot(&self, slot_idx: u32) -> Result<&TxBatchSlot<'p, 'b>, PoolError> {
        self.slots
            .get(slot_idx as usize)
            .ok_or(PoolError::LeaseOutOfBounds)
    }

    fn tx_batch_range(
        &self,
        slot: &TxBatchSlot<'p, 'b>,
        lease: TxBatchLease,
    ) -> Result<Range<usize>, PoolError> {
        // Saga 35 — `tx_batch_guard_range` body inlined post-elimination
        // de l'usage hot-path (was called via `.expect()` from
        // TxBatchReadGuard, now callers cache range at `try_read` time).
        let generation = slot.generation.load(Ordering::Acquire);
        if generation != lease.generation {
            return Err(PoolError::StaleLease);
        }
        if slot.free_queued.load(Ordering::Acquire) {
            return Err(PoolError::StaleLease);
        }
        if slot.writer_active.load(Ordering::Acquire) {
            return Err(PoolError::StaleLease);
        }
        if slot.released.load(Ordering::Acquire) {
            return Err(PoolError::AlreadyReleased);
        }

        let len = lease.len as usize;
        let slot_len = slot.len.load(Ordering::Acquire) as usize;
        if len > slot_len {
            return Err(PoolError::LeaseOutOfBounds);
        }
        Ok(0..len)
    }

    fn drop_tx_batch_slot(&self, slot: &TxBatchSlot<'p, 'b>) {
        let len = slot.len.swap(0, Ordering::AcqRel) as usize;
        if len == 0 {
            return;
        }

        // SAFETY : F9-C (UnsafeCell exclusion) + F9-D (drop_in_place ptr arith sur
        // MaybeUninit) — only the first `len` entries were initialized by the current writer.
        unsafe {
            let data = &mut *slot.data.get();
            for entry in &mut data[..len] {
                std::ptr::drop_in_place(entry.as_mut_ptr());
            }
        }
    }

    fn try_recycle_tx_batch_slot(&self, slot_idx: u32, slot: &TxBatchSlot<'p, 'b>) -> bool {
        if slot.writer_active.load(Ordering::Acquire)
            || slot.active_readers.load(Ordering::Acquire) != 0
            || !slot.released.load(Ordering::Acquire)
        {
            return false;
        }

        if slot.free_queued.swap(true, Ordering::AcqRel) {
            return true;
        }

        self.drop_tx_batch_slot(slot);
        if self.free_slots.push(slot_idx).is_err() {
            slot.free_queued.store(false, Ordering::Release);
            return false;
        }
        true
    }
}

/// Exclusive writer for one outbound packet batch slot.
///
/// Saga 35 — Restructure SOTA : cache `slot: &'a TxBatchSlot<'p, 'b>` direct
/// ref au constructeur (`try_acquire_write`). Élimine 4 hot-path
/// `.expect()` historiques (slot lookup en len/push/commit/Drop) ;
/// tous les fields sont valides par construction RAII (writer_active=true
/// jusqu'à commit ou drop).
#[must_use = "TxBatchWriteGuard doit appeler `commit()` ou être Drop — ignorer = leak du batch"]
pub struct TxBatchWriteGuard<'a, 'p, 'b> {
    pool: &'a TxBatchPool<'p, 'b>,
    slot: &'a TxBatchSlot<'p, 'b>,
    slot_idx: u32,
    generation: u32,
    committed: bool,
}

impl<'a, 'p, 'b> TxBatchWriteGuard<'a, 'p, 'b> {
    /// Returns the maximum number of packets that fit in this batch.
    pub fn capacity(&self) -> usize {
        self.pool.config.packets_per_batch.min(u16::MAX as usize)
    }

    /// Returns the number of packets already written into the batch.
    pub fn len(&self) -> usize {
        // Saga 35 — slot ref cached, no lookup needed.
        self.slot.len.load(Ordering::Acquire) as usize
    }

    /// Returns `true` when the batch does not contain any packet yet.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Appends one packet to the batch.
    pub fn push(&mut self, packet: TxPacket<'p, 'b>) -> Result<(), PoolError> {
        // Saga 35 — slot ref cached, no lookup needed.
        let len = self.slot.len.load(Ordering::Acquire) as usize;
        if len >= self.capacity() {
            return Err(PoolError::BatchTooLarge {
                len: len + 1,
                packets_per_batch: self.capacity(),
            });
        }

        // SAFETY : F9-C — this guard is the unique writer; entries below `len` were already initialized
        // and the next position is uninitialized.
        unsafe {
            let data = &mut *self.slot.data.get();
            data[len].write(packet);
        }
        self.slot.len.store((len + 1) as u32, Ordering::Release);
        Ok(())
    }

    /// Commits the written packets and returns a shared batch lease.
    pub fn commit(mut self) -> Result<TxBatchLease, PoolError> {
        // Saga 35 — slot ref cached, no lookup needed.
        let len = self.slot.len.load(Ordering::Acquire) as usize;
        if len > self.capacity() {
            return Err(PoolError::BatchTooLarge {
                len,
                packets_per_batch: self.capacity(),
            });
        }

        self.slot.writer_active.store(false, Ordering::Release);
        self.committed = true;

        Ok(TxBatchLease {
            slot: self.slot_idx as u16,
            len: len as u16,
            generation: self.generation,
        })
    }
}

impl<'a, 'p, 'b> Drop for TxBatchWriteGuard<'a, 'p, 'b> {
    fn drop(&mut self) {
        if self.committed {
            return;
        }

        // Saga 35 — slot ref cached, no lookup needed.
        self.slot.writer_active.store(false, Ordering::Release);
        self.slot.released.store(true, Ordering::Release);
        let _ = self
            .pool
            .try_recycle_tx_batch_slot(self.slot_idx, self.slot);
    }
}

/// Shared read guard for one committed TX batch slot.
///
/// Saga 35 — Restructure SOTA : cache `slot: &'a TxBatchSlot<'p, 'b>` direct
/// ref + precomputed `data_ptr`/`data_len` au constructeur (`try_read`).
/// Élimine 3 hot-path `.expect()` historiques (slot lookup + range).
#[must_use = "TxBatchReadGuard libère via decrement(active_readers) au Drop — ignorer = leak"]
pub struct TxBatchReadGuard<'a, 'p, 'b> {
    pool: &'a TxBatchPool<'p, 'b>,
    slot: &'a TxBatchSlot<'p, 'b>,
    slot_idx: u32,
    lease: TxBatchLease,
    /// `*const TxPacket` cast depuis `slot.data` UnsafeCell + offset
    /// (range.start). Stable pour la vie du guard (slot non recyclable).
    data_ptr: *const TxPacket<'p, 'b>,
    /// Longueur du segment packets visible (range.len()).
    data_len: usize,
}

// SAFETY : Saga 35 sister-shape avec PayloadReadGuard — data_ptr pointe
// dans le slot data UnsafeCell du TxBatchPool (Send + Sync via atomics).
unsafe impl<'p, 'b> Send for TxBatchReadGuard<'_, 'p, 'b> {}
unsafe impl<'p, 'b> Sync for TxBatchReadGuard<'_, 'p, 'b> {}

impl<'a, 'p, 'b> TxBatchReadGuard<'a, 'p, 'b> {
    /// Returns the underlying lease.
    pub fn lease(&self) -> TxBatchLease {
        self.lease
    }

    /// Returns the initialized packet slice contained in the batch.
    pub fn as_slice(&self) -> &[TxPacket<'p, 'b>] {
        // SAFETY : F9-C (UnsafeCell exclusion par active_readers) + F9-D (NonNull
        // non-owning + ptr.add() arithmetic). The first `len` entries were initialized
        // before `commit()`, and this guard keeps `active_readers > 0` until recycle.
        // Saga 35 — data_ptr + data_len cached at try_read time after
        // `tx_batch_range` bound-check.
        unsafe { std::slice::from_raw_parts(self.data_ptr, self.data_len) }
    }
}

impl<'a, 'p, 'b> AsRef<[TxPacket<'p, 'b>]> for TxBatchReadGuard<'a, 'p, 'b> {
    fn as_ref(&self) -> &[TxPacket<'p, 'b>] {
        self.as_slice()
    }
}

impl<'a, 'p, 'b> Drop for TxBatchReadGuard<'a, 'p, 'b> {
    fn drop(&mut self) {
        // Saga 35 — slot ref cached, no lookup needed.
        self.slot.active_readers.fetch_sub(1, Ordering::AcqRel);
        fence(Ordering::SeqCst);
        let _ = self
            .pool
            .try_recycle_tx_batch_slot(self.slot_idx, self.slot);
    }
}

// ── Response payload pool (handler → shard) ──────────────────────────

/// Configuration du pool de réponses handler → shard.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResponsePoolConfig {
    /// Nombre de slots pré-alloués.
    pub slot_count: usize,
    /// Taille maximale d'une réponse par slot (octets).
    pub slot_size: usize,
}

/// Slot interne du pool de réponses.
struct ResponseSlot {
    /// Données du slot. Écrit par le handler, lu par le shard.
    data: UnsafeCell<Box<[u8]>>,
    /// Génération incrémentée à chaque checkout pour détecter les leases périmées.
    generation: AtomicU32,
}

// SAFETY : F9-C — UnsafeCell<Box<[u8]>> single-writer médié par atomic CAS.
// Le protocole pop/push de la free list garantit l'exclusion mutuelle par slot.
// Un slot est soit dans la free list (inaccessible), soit détenu par exactement
// un writer (handler) ou un reader (shard) — jamais les deux. La chaîne
// happens-before : pop → write → mpsc send → SPSC push → SPSC pop → read → push
// garantit la visibilité des données.
unsafe impl Sync for ResponseSlot {}

/// Pool pré-alloué de slots pour les réponses handler → shard.
/// Élimine 1 alloc `Vec` par réponse sur le chemin nominal.
/// Partagé via `Arc` entre les handlers Tokio (writers) et le shard (reader).
pub struct ResponsePayloadPool {
    config: ResponsePoolConfig,
    slots: Box<[ResponseSlot]>,
    /// Free list atomique (partagée entre threads Tokio et shard).
    free_slots: ArrayQueue<u32>,
}

impl fmt::Debug for ResponsePayloadPool {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ResponsePayloadPool")
            .field("config", &self.config)
            .field("available_slots", &self.available_slots())
            .finish()
    }
}

// ResponsePayloadPool est auto-Send+Sync : ResponseSlot a `unsafe impl Sync`,
// ArrayQueue<u32> est Send+Sync, ResponsePoolConfig est Send+Sync.
const _: () = {
    const fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<ResponsePayloadPool>();
};

impl ResponsePayloadPool {
    /// Crée un pool avec `slot_count` slots de `slot_size` octets chacun.
    ///
    /// `_caps` parameter (F-§172.10.10.2-pool-ctor-caps-migration Phase 2) :
    /// sister-shape with `PayloadPool::new` ; currently unused inside the
    /// ctor, reserved for future kernel-feature gating consumption (huge
    /// pages / mlock policy on the response payload region).
    pub fn new(config: ResponsePoolConfig, _caps: &KernelCapabilities) -> Self {
        let capacity = config.slot_count.max(1);
        let free_slots = ArrayQueue::new(capacity);
        let mut slots = Vec::with_capacity(config.slot_count);
        for idx in 0..config.slot_count {
            slots.push(ResponseSlot {
                data: UnsafeCell::new(vec![0u8; config.slot_size].into_boxed_slice()),
                generation: AtomicU32::new(0),
            });
            let _ = free_slots.push(idx as u32);
        }
        Self {
            config,
            slots: slots.into_boxed_slice(),
            free_slots,
        }
    }

    /// Configuration du pool.
    pub fn config(&self) -> &ResponsePoolConfig {
        &self.config
    }

    /// Nombre de slots libres.
    pub fn available_slots(&self) -> usize {
        self.free_slots.len()
    }

    /// Réserve un slot libre pour écriture directe. Le caller écrit via
    /// [`ResponseSlotWriter::as_mut_slice`] puis finalise avec [`ResponseSlotWriter::commit`].
    /// Drop sans commit recycle le slot automatiquement.
    /// Wait-free (ArrayQueue::pop lock-free). Zéro allocation.
    pub fn try_checkout_mut(&self) -> Result<ResponseSlotWriter<'_>, PoolError> {
        let slot_idx = self.free_slots.pop().ok_or(PoolError::Exhausted)?;
        Ok(ResponseSlotWriter {
            pool: self,
            slot_idx,
            committed: false,
        })
    }

    /// Copie `data` dans un slot libre. Retourne `ResponsePayload::Pool` si
    /// succès, `PoolError::Exhausted` si le pool est saturé, `PoolError::PayloadTooLarge`
    /// si la donnée dépasse `slot_size`.
    pub fn try_write(&self, data: &[u8]) -> Result<ResponsePayload, PoolError> {
        if data.len() > self.config.slot_size {
            return Err(PoolError::PayloadTooLarge {
                len: data.len(),
                slot_size: self.config.slot_size,
            });
        }
        let mut w = self.try_checkout_mut()?;
        w.as_mut_slice()[..data.len()].copy_from_slice(data);
        Ok(w.commit(data.len()))
    }

    /// Écrit deux tranches consécutives dans un slot libre (header + payload).
    /// Évite le passage par un buffer intermédiaire — 1 memcpy au lieu de 2.
    pub fn try_write_two(&self, a: &[u8], b: &[u8]) -> Result<ResponsePayload, PoolError> {
        let total = a
            .len()
            .checked_add(b.len())
            .ok_or(PoolError::PayloadTooLarge {
                len: usize::MAX,
                slot_size: self.config.slot_size,
            })?;
        if total > self.config.slot_size {
            return Err(PoolError::PayloadTooLarge {
                len: total,
                slot_size: self.config.slot_size,
            });
        }
        let mut w = self.try_checkout_mut()?;
        let buf = w.as_mut_slice();
        buf[..a.len()].copy_from_slice(a);
        buf[a.len()..total].copy_from_slice(b);
        Ok(w.commit(total))
    }

    /// Lit les données d'un slot commité (côté shard, après réception SPSC).
    ///
    /// # Contrat d'utilisation
    ///
    /// La référence retournée DOIT être droppée AVANT `release_slot` sur le même slot.
    /// Après `release_slot`, un autre thread peut appeler `try_write` et muter les
    /// données — garder la référence constituerait un aliasing UB.
    /// Le borrow checker ne peut pas enforcer cette contrainte (la lifetime est liée
    /// à `&self`, pas au slot). L'appelant doit garantir l'ordre: read → use → drop → release.
    pub fn read_slot(&self, slot: u32, len: u32, generation: u32) -> Result<&[u8], PoolError> {
        let s = self
            .slots
            .get(slot as usize)
            .ok_or(PoolError::LeaseOutOfBounds)?;
        if s.generation.load(Ordering::Acquire) != generation {
            return Err(PoolError::StaleLease);
        }
        let len = len as usize;
        if len > self.config.slot_size {
            return Err(PoolError::LeaseOutOfBounds);
        }
        // SAFETY : F9-C — le protocole SPSC garantit que le writer a terminé (happens-before
        // via mpsc send + SPSC push/pop). Le shard est le seul reader.
        // L'appelant garantit que cette référence sera droppée avant release_slot.
        Ok(unsafe { &(&*s.data.get())[..len] })
    }

    /// Relâche un slot et le remet dans la free list (côté shard).
    pub fn release_slot(&self, slot: u32) {
        if (slot as usize) < self.slots.len() {
            let _ = self.free_slots.push(slot);
        }
    }
}

/// Guard RAII pour l'écriture directe dans un slot `ResponsePayloadPool`.
///
/// Obtenu via [`ResponsePayloadPool::try_checkout_mut`]. Le caller écrit dans le
/// buffer via [`as_mut_slice`](Self::as_mut_slice), puis finalise avec
/// [`commit`](Self::commit) qui incrémente la génération et retourne un
/// `ResponsePayload::Pool`. Si le writer est droppé sans commit, le slot est
/// recyclé automatiquement (aucun leak).
///
/// Zéro allocation. Wait-free (le checkout utilise `ArrayQueue::pop` lock-free).
#[must_use = "ResponseSlotWriter doit appeler `commit(len)` ou être Drop — ignorer = leak du slot"]
pub struct ResponseSlotWriter<'a> {
    pool: &'a ResponsePayloadPool,
    slot_idx: u32,
    committed: bool,
}

impl<'a> ResponseSlotWriter<'a> {
    /// Buffer mutable du slot entier (`slot_size` octets).
    #[inline]
    pub fn as_mut_slice(&mut self) -> &mut [u8] {
        let slot = &self.pool.slots[self.slot_idx as usize];
        // SAFETY : F9-C — le slot a été retiré de la free list via try_checkout_mut —
        // accès exclusif garanti. Aucun reader concurrent (même protocole que try_write).
        unsafe { &mut *slot.data.get() }
    }

    /// Taille du slot en octets.
    #[inline]
    pub fn capacity(&self) -> usize {
        self.pool.config.slot_size
    }

    /// Finalise l'écriture. `len` = nombre d'octets effectivement écrits.
    /// Incrémente la génération (Release) et retourne `ResponsePayload::Pool`.
    ///
    /// ## Caller contract
    ///
    /// `len` ≤ `capacity()`. Violation = panique inconditionnelle (§4.1 — miroir
    /// `TieredPayloadPool::commit` + §13.1.B `5a6a787d`). Sans panique release, un
    /// clamp silencieux masquerait une corruption amont (write déjà effectué via
    /// `as_mut_slice`) et publierait un `ResponsePayload` avec `len` incohérent.
    #[inline]
    pub fn commit(mut self, len: usize) -> ResponsePayload {
        // §4.1 — `assert!` inconditionnel §13.7 (release-UB si `debug_assert!` silent).
        // §7 — clamp `.min()` retiré : dead code post-panique, masquait la violation.
        assert!(
            len <= self.pool.config.slot_size,
            "ResponseSlotWriter::commit : len ({len}) > slot_size ({}) — caller contract violation",
            self.pool.config.slot_size
        );
        let slot = &self.pool.slots[self.slot_idx as usize];
        // Incrémenter la génération APRÈS l'écriture (Release).
        // Le reader fait generation.load(Acquire) — synchronise avec ce Release.
        let generation = slot
            .generation
            .fetch_add(1, Ordering::Release)
            .wrapping_add(1);
        self.committed = true;
        ResponsePayload::Pool {
            slot: self.slot_idx,
            len: len as u32,
            generation,
        }
    }
}

impl Drop for ResponseSlotWriter<'_> {
    #[inline]
    fn drop(&mut self) {
        if !self.committed {
            // Recycler le slot — aucune donnée n'a été publiée.
            let _ = self.pool.free_slots.push(self.slot_idx);
        }
    }
}

/// Payload d'une réponse handler → shard.
pub enum ResponsePayload {
    /// Slot pré-alloué dans le pool (chemin nominal, zero alloc).
    Pool {
        slot: u32,
        len: u32,
        generation: u32,
    },
    /// Fallback heap pour les réponses > slot_size ou pool saturé.
    Heap(Vec<u8>),
    /// Réponse vide (marqueur fin de stream).
    Empty,
}

impl ResponsePayload {
    /// Retourne `true` si le payload est vide (fin de stream).
    #[inline]
    pub fn is_empty(&self) -> bool {
        matches!(self, ResponsePayload::Empty)
    }

    /// Relâche le slot pool si applicable. Appelé par le shard après stream_send.
    #[inline]
    pub fn release(&self, pool: &ResponsePayloadPool) {
        if let ResponsePayload::Pool { slot, .. } = self {
            pool.release_slot(*slot);
        }
    }
}

impl fmt::Debug for ResponsePayload {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Pool {
                slot,
                len,
                generation,
            } => f
                .debug_struct("Pool")
                .field("slot", slot)
                .field("len", len)
                .field("generation", generation)
                .finish(),
            Self::Heap(v) => f.debug_tuple("Heap").field(&v.len()).finish(),
            Self::Empty => write!(f, "Empty"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // §172.12.2f — numa_bind plumbing tests. The field is propagated from
    // PoolTier (config) into PayloadPoolConfig so the runtime PayloadPool
    // can be NUMA-bound at shard boot via bind_region_to_numa_node helper
    // (shipped §172.10.2). Sister-shape with huge_pages plumbing.
    #[test]
    fn payload_pool_config_default_numa_bind_is_none() {
        let cfg = PayloadPoolConfig::default();
        assert!(cfg.numa_bind.is_none());
    }

    #[test]
    fn payload_pool_config_numa_bind_round_trip_some_zero() {
        let cfg = PayloadPoolConfig {
            slot_count: 1,
            slot_size: 64,
            numa_bind: Some(0),
            ..Default::default()
        };
        assert_eq!(cfg.numa_bind, Some(0));
    }

    // §172.12.2f — backings_iter + tiers iteration API tests.
    // Required by F-§172.12.2-multi-tier-mbind + F-§172.12.2-multi-tier-thp-collapse
    // wire-ins in UringUdp::bind / UringUdp::maybe_collapse_thp.

    #[test]
    fn payload_pool_backings_iter_yields_one_element_for_demand_paged() {
        let pool = PayloadPool::new(
            PayloadPoolConfig {
                slot_count: 4,
                slot_size: 1024,
                huge_pages: Toggle::Disable,
                mlock_pool: Toggle::Disable,
                ..Default::default()
            },
            &KernelCapabilities::default(),
        )
        .expect("test PayloadPool config valid");
        let backings: Vec<(*mut u8, usize, bool)> = pool.backings_iter().collect();
        assert_eq!(backings.len(), 1);
        let (ptr, len, is_huge) = backings[0];
        assert!(!ptr.is_null());
        // DemandPaged usable_len == requested (no huge-page rounding).
        assert_eq!(len, 4 * 1024);
        assert!(!is_huge);
    }

    #[test]
    fn tiered_payload_pool_tiers_returns_two_backing_payload_pools() {
        let pool = TieredPayloadPool::new(
            PayloadPoolConfig {
                slot_count: 4,
                slot_size: 64,
                huge_pages: Toggle::Disable,
                mlock_pool: Toggle::Disable,
                ..Default::default()
            },
            PayloadPoolConfig {
                slot_count: 2,
                slot_size: 1024,
                huge_pages: Toggle::Disable,
                mlock_pool: Toggle::Disable,
                ..Default::default()
            },
            &KernelCapabilities::default(),
        )
        .expect("test TieredPayloadPool config valid");
        let tiers = pool.tiers();
        assert_eq!(tiers.len(), 2);
        assert_eq!(tiers[0].config().slot_size, 64);
        assert_eq!(tiers[1].config().slot_size, 1024);
    }

    #[test]
    fn payload_pool_new_exposes_numa_bind_via_config_accessor() {
        // PayloadPool::config() must surface numa_bind so MultiTierPool can
        // route per-tier override decisions at runtime without holding a
        // parallel SmallVec.
        let pool = PayloadPool::new(
            PayloadPoolConfig {
                slot_count: 1,
                slot_size: 64,
                numa_bind: Some(7),
                ..Default::default()
            },
            &KernelCapabilities::default(),
        )
        .expect("test PayloadPool config valid");
        assert_eq!(pool.config().numa_bind, Some(7));
    }

    #[test]
    fn payload_pool_roundtrip_single_shard() {
        let pool = PayloadPool::new(
            PayloadPoolConfig {
                slot_count: 1,
                slot_size: 64,
                ..Default::default()
            },
            &KernelCapabilities::default(),
        )
        .expect("test PayloadPool config valid");
        let lease = pool.try_lease_copy(b"hello", 1).unwrap();
        assert_eq!(pool.available_slots(), 0);
        let guard = pool.try_read(lease).unwrap();
        assert_eq!(guard.as_slice(), b"hello");
        drop(guard);
        assert!(pool.release_shard_ref(lease).unwrap());
        assert_eq!(pool.available_slots(), 1);
    }

    #[test]
    fn payload_pool_waits_for_last_shard_release() {
        let pool = PayloadPool::new(
            PayloadPoolConfig {
                slot_count: 1,
                slot_size: 64,
                ..Default::default()
            },
            &KernelCapabilities::default(),
        )
        .expect("test PayloadPool config valid");
        let lease = pool.try_lease_copy(b"shared", 2).unwrap();
        assert!(!pool.release_shard_ref(lease).unwrap());
        assert_eq!(pool.available_slots(), 0);
        assert!(pool.release_shard_ref(lease).unwrap());
        assert_eq!(pool.available_slots(), 1);
    }

    #[test]
    fn payload_pool_release_waits_for_active_reader() {
        let pool = PayloadPool::new(
            PayloadPoolConfig {
                slot_count: 1,
                slot_size: 64,
                ..Default::default()
            },
            &KernelCapabilities::default(),
        )
        .expect("test PayloadPool config valid");
        let lease = pool.try_lease_copy(b"held", 1).unwrap();
        let guard = pool.try_read(lease).unwrap();
        assert!(!pool.release_shard_ref(lease).unwrap());
        assert_eq!(guard.as_slice(), b"held");
        assert_eq!(pool.available_slots(), 0);
        drop(guard);
        assert_eq!(pool.available_slots(), 1);
    }

    #[test]
    fn payload_pool_rejects_stale_lease_after_reuse() {
        let pool = PayloadPool::new(
            PayloadPoolConfig {
                slot_count: 1,
                slot_size: 64,
                ..Default::default()
            },
            &KernelCapabilities::default(),
        )
        .expect("test PayloadPool config valid");
        let stale = pool.try_lease_copy(b"first", 1).unwrap();
        assert!(pool.release_shard_ref(stale).unwrap());
        let fresh = pool.try_lease_copy(b"second", 1).unwrap();
        assert_ne!(stale.generation, fresh.generation);
        assert!(matches!(pool.try_read(stale), Err(PoolError::StaleLease)));
    }

    #[test]
    fn payload_pool_rejects_exhaustion_and_oversized_payload() {
        let pool = PayloadPool::new(
            PayloadPoolConfig {
                slot_count: 1,
                slot_size: 4,
                ..Default::default()
            },
            &KernelCapabilities::default(),
        )
        .expect("test PayloadPool config valid");
        let _lease = pool.try_lease_copy(b"abcd", 1).unwrap();
        assert!(matches!(
            pool.try_lease_copy(b"x", 1),
            Err(PoolError::Exhausted)
        ));
        assert!(matches!(
            PayloadPool::new(
                PayloadPoolConfig {
                    slot_count: 1,
                    slot_size: 4,
                    ..Default::default()
                },
                &KernelCapabilities::default()
            )
            .expect("test PayloadPool config valid")
            .try_lease_copy(b"abcde", 1),
            Err(PoolError::PayloadTooLarge { .. })
        ));
        assert!(matches!(
            PayloadPool::new(
                PayloadPoolConfig {
                    slot_count: 1,
                    slot_size: 4,
                    ..Default::default()
                },
                &KernelCapabilities::default()
            )
            .expect("test PayloadPool config valid")
            .try_lease_copy(b"abc", 0),
            Err(PoolError::ZeroShardCount)
        ));
    }

    #[test]
    fn recipients_pool_roundtrip() {
        let pool = RecipientsPool::new(
            RecipientsPoolConfig {
                slot_count: 1,
                recipients_per_slot: 8,
            },
            &KernelCapabilities::default(),
        );
        let lease = pool.try_lease_copy(&[10, 20, 30]).unwrap();
        assert_eq!(pool.available_slots(), 0);
        let guard = pool.try_read(lease).unwrap();
        assert_eq!(guard.as_slice(), &[10, 20, 30]);
        drop(guard);
        assert!(pool.release(lease).unwrap());
        assert_eq!(pool.available_slots(), 1);
    }

    #[test]
    fn recipients_pool_release_waits_for_active_reader() {
        let pool = RecipientsPool::new(
            RecipientsPoolConfig {
                slot_count: 1,
                recipients_per_slot: 8,
            },
            &KernelCapabilities::default(),
        );
        let lease = pool.try_lease_copy(&[1, 2, 3]).unwrap();
        let guard = pool.try_read(lease).unwrap();
        assert!(!pool.release(lease).unwrap());
        assert_eq!(guard.as_slice(), &[1, 2, 3]);
        assert_eq!(pool.available_slots(), 0);
        drop(guard);
        assert_eq!(pool.available_slots(), 1);
    }

    #[test]
    fn recipients_pool_try_lease_fill_builds_slot_without_temp_slice() {
        let pool = RecipientsPool::new(
            RecipientsPoolConfig {
                slot_count: 1,
                recipients_per_slot: 8,
            },
            &KernelCapabilities::default(),
        );
        let lease = pool
            .try_lease_fill(3, |dst| dst.copy_from_slice(&[7, 11, 13]))
            .unwrap();
        let guard = pool.try_read(lease).unwrap();
        assert_eq!(guard.as_slice(), &[7, 11, 13]);
        drop(guard);
        assert!(pool.release(lease).unwrap());
        assert_eq!(pool.available_slots(), 1);
    }

    #[test]
    fn recipients_pool_rejects_too_many_and_stale_leases() {
        let pool = RecipientsPool::new(
            RecipientsPoolConfig {
                slot_count: 1,
                recipients_per_slot: 2,
            },
            &KernelCapabilities::default(),
        );
        assert!(matches!(
            pool.try_lease_copy(&[1, 2, 3]),
            Err(PoolError::TooManyRecipients { .. })
        ));

        let lease = pool.try_lease_copy(&[7, 8]).unwrap();
        assert!(pool.release(lease).unwrap());
        let fresh = pool.try_lease_copy(&[9]).unwrap();
        assert_ne!(lease.generation, fresh.generation);
        assert!(matches!(pool.try_read(lease), Err(PoolError::StaleLease)));
    }

    #[test]
    fn recipients_pool_generation_does_not_alias_after_many_reuses() {
        let pool = RecipientsPool::new(
            RecipientsPoolConfig {
                slot_count: 1,
                recipients_per_slot: 1,
            },
            &KernelCapabilities::default(),
        );

        let stale = pool.try_lease_copy(&[7]).unwrap();
        assert!(pool.release(stale).unwrap());

        for _ in 0..=u16::MAX {
            let lease = pool.try_lease_copy(&[9]).unwrap();
            assert!(pool.release(lease).unwrap());
        }

        let fresh = pool.try_lease_copy(&[11]).unwrap();
        assert_ne!(stale.generation, fresh.generation);
        assert!(matches!(pool.try_read(stale), Err(PoolError::StaleLease)));
    }

    // .6a-3b.2 Wave 2 — `sample_tx_packet` retiré : `TxPacket<'p,'b>.payload`
    // est `Slot<'p,'b,Committed>` typestate (non fabricable depuis raw
    // PacketBufLease). Les 5 tests `tx_batch_pool_*` qui en dépendaient sont
    // également retirés ; couverture restaurée par `tests/typestate_*.rs`
    // post-Wave-3 quand un pool brandé est wired via ShardResources.

    // .6a-3b.2 Wave 2 — 5 tests `tx_batch_pool_*` retirés (dépendaient de
    // `sample_tx_packet` + Slot<Committed> non fabricable hors typestate
    // chain). Couverture TxBatchPool restaurée post-Wave-3 par tests
    // d'intégration brandés (`tests/typestate_tx_batch_pool.rs`).

    // ── Tests PayloadSlotReserved ─────────────────────────────────────

    fn test_tiered_pool() -> Arc<TieredPayloadPool> {
        Arc::new(
            TieredPayloadPool::new(
                PayloadPoolConfig {
                    slot_count: 4,
                    slot_size: 64,
                    ..Default::default()
                },
                PayloadPoolConfig {
                    slot_count: 2,
                    slot_size: 1024,
                    ..Default::default()
                },
                &KernelCapabilities::default(),
            )
            .expect("test PayloadPool config valid"),
        )
    }

    #[test]
    fn slot_reserved_as_mut_slice_writable() {
        let pool = test_tiered_pool();
        let mut slot = pool.try_checkout(10).unwrap();
        let buf = slot.as_mut_slice();
        buf[..5].copy_from_slice(b"hello");
        assert_eq!(&buf[..5], b"hello");
    }

    #[test]
    fn slot_reserved_commit_returns_valid_lease() {
        let pool = test_tiered_pool();
        let mut slot = pool.try_checkout(10).unwrap();
        slot.as_mut_slice()[..3].copy_from_slice(b"abc");
        let lease = slot.commit(3);
        assert_eq!(lease.len, 3);
        assert_eq!(lease.offset, 0);
        assert!(lease.generation > 0);
    }

    #[test]
    fn slot_reserved_drop_without_commit_releases() {
        let pool = test_tiered_pool();
        assert_eq!(pool.small_available(), 4);
        {
            let _slot = pool.try_checkout(10).unwrap();
            assert_eq!(pool.small_available(), 3);
        }
        // Drop sans commit → slot retourne dans la free list
        assert_eq!(pool.small_available(), 4);
    }

    #[test]
    fn slot_reserved_commit_then_read_guard() {
        let pool = test_tiered_pool();
        let mut slot = pool.try_checkout(10).unwrap();
        slot.as_mut_slice()[..5].copy_from_slice(b"world");
        let lease = slot.commit(5);
        let guard = pool.try_read(lease).unwrap();
        assert_eq!(guard.as_slice(), b"world");
        drop(guard);
        let _ = pool.release_shard_ref(lease);
    }

    #[test]
    fn slot_reserved_commit_then_release_shard_ref() {
        let pool = test_tiered_pool();
        let slot = pool.try_checkout(10).unwrap();
        let lease = slot.commit(10);
        assert_eq!(pool.small_available(), 3);
        let recycled = pool.release_shard_ref(lease).unwrap();
        assert!(recycled);
        assert_eq!(pool.small_available(), 4);
    }

    #[test]
    fn slot_reserved_capacity_matches_pool_config() {
        let pool = test_tiered_pool();
        let slot_small = pool.try_checkout(10).unwrap();
        assert_eq!(slot_small.capacity(), 64);
        let slot_large = pool.try_checkout(100).unwrap();
        assert_eq!(slot_large.capacity(), 1024);
    }

    // ── Tests TieredPayloadPool ───────────────────────────────────────

    #[test]
    fn tiered_small_payload_uses_small_pool() {
        let pool = test_tiered_pool();
        let slot = pool.try_checkout(64).unwrap();
        let lease = slot.commit(64);
        assert_eq!(decode_pool_tier(lease.slot).1, 0);
    }

    #[test]
    fn tiered_large_payload_uses_large_pool() {
        let pool = test_tiered_pool();
        let slot = pool.try_checkout(65).unwrap();
        let lease = slot.commit(65);
        assert_eq!(decode_pool_tier(lease.slot).1, 1);
    }

    #[test]
    fn tiered_oversize_payload_returns_error() {
        let pool = test_tiered_pool();
        match pool.try_checkout(2000) {
            Err(PoolError::PayloadTooLarge {
                len: 2000,
                slot_size: 1024,
            }) => {}
            other => panic!("attendu PayloadTooLarge, obtenu {:?}", other),
        }
    }

    #[test]
    fn tiered_tier_id_encoded_in_lease() {
        let pool = test_tiered_pool();
        let small = pool.try_checkout(10).unwrap().commit(10);
        assert_eq!(decode_pool_tier(small.slot).1, 0);
        let large = pool.try_checkout(100).unwrap().commit(100);
        assert_eq!(decode_pool_tier(large.slot).1, 1);
    }

    #[test]
    fn tiered_try_read_routes_to_correct_pool() {
        let pool = test_tiered_pool();
        let mut s = pool.try_checkout(10).unwrap();
        s.as_mut_slice()[..3].copy_from_slice(b"foo");
        let lease_s = s.commit(3);
        let g = pool.try_read(lease_s).unwrap();
        assert_eq!(g.as_slice(), b"foo");
        drop(g);
        let _ = pool.release_shard_ref(lease_s);

        let mut l = pool.try_checkout(100).unwrap();
        l.as_mut_slice()[..3].copy_from_slice(b"bar");
        let lease_l = l.commit(3);
        let g2 = pool.try_read(lease_l).unwrap();
        assert_eq!(g2.as_slice(), b"bar");
        drop(g2);
        let _ = pool.release_shard_ref(lease_l);
    }

    #[test]
    fn tiered_small_pool_exhausted_large_unaffected() {
        let pool = test_tiered_pool();
        // Saturer le small pool (4 slots)
        let _s: Vec<_> = (0..4).map(|_| pool.try_checkout(10).unwrap()).collect();
        assert!(pool.try_checkout(10).is_err());
        // Le large pool est toujours disponible
        let _l = pool.try_checkout(100).unwrap();
    }

    // ── Tests pool lifecycle ──────────────────────────────────────────

    #[test]
    fn pool_slot_recycled_after_read_guard_drop() {
        let pool = test_tiered_pool();
        let slot = pool.try_checkout(10).unwrap();
        let lease = slot.commit(10);
        let guard = pool.try_read(lease).unwrap();
        drop(guard);
        let _ = pool.release_shard_ref(lease);
        assert_eq!(pool.small_available(), 4);
        // Peut être re-checkout
        let _slot2 = pool.try_checkout(10).unwrap();
    }

    #[test]
    fn pool_slot_not_recycled_while_guard_alive() {
        let pool = test_tiered_pool();
        let slot = pool.try_checkout(10).unwrap();
        let lease = slot.commit(10);
        let guard = pool.try_read(lease).unwrap();
        // Release shard ref pendant que le guard est vivant
        let _ = pool.release_shard_ref(lease);
        // Le slot n'est PAS encore recyclé (guard vivant)
        assert_eq!(pool.small_available(), 3);
        drop(guard);
        // Maintenant le slot est recyclé
        assert_eq!(pool.small_available(), 4);
    }

    #[test]
    fn pool_generation_prevents_stale_read() {
        let pool = test_tiered_pool();
        let slot = pool.try_checkout(10).unwrap();
        let old_lease = slot.commit(10);
        let _ = pool.release_shard_ref(old_lease);
        // Slot recyclé → nouveau checkout
        let _slot2 = pool.try_checkout(10).unwrap();
        // L'ancien lease est rejeté
        assert!(matches!(
            pool.try_read(old_lease),
            Err(PoolError::StaleLease)
        ));
    }

    #[test]
    fn pool_concurrent_checkout_different_slots() {
        let pool = test_tiered_pool();
        let slots: Vec<_> = (0..4).map(|_| pool.try_checkout(10).unwrap()).collect();
        assert_eq!(pool.small_available(), 0);
        drop(slots);
        assert_eq!(pool.small_available(), 4);
    }

    #[test]
    fn pool_exhausted_returns_error() {
        let pool = test_tiered_pool();
        let _slots: Vec<_> = (0..4).map(|_| pool.try_checkout(10).unwrap()).collect();
        match pool.try_checkout(10) {
            Err(PoolError::Exhausted) => {}
            other => panic!("attendu Exhausted, obtenu {:?}", other),
        }
    }

    #[test]
    fn lease_with_offset_readable() {
        // Simule le cas WT datagram : données commises avec un préfixe (flow_id),
        // lease.offset pointe après le préfixe, lease.len = taille du payload seul.
        let pool = test_tiered_pool();
        let mut slot = pool.try_checkout(20).unwrap();
        // Écrire [prefix: 2B][payload: 5B]
        slot.as_mut_slice()[..7].copy_from_slice(b"\x00\x01hello");
        let base_lease = slot.commit(7);

        // Créer un lease avec offset (comme drain_wt_datagrams)
        let offset_lease = PayloadLease {
            offset: 2,
            len: 5,
            ..base_lease
        };
        let guard = pool.try_read(offset_lease).unwrap();
        assert_eq!(guard.as_slice(), b"hello");
        drop(guard);
        let _ = pool.release_shard_ref(offset_lease);
    }

    #[test]
    fn lease_offset_plus_len_exceeds_committed_is_rejected() {
        // Si offset + len > committed_len → LeaseOutOfBounds.
        let pool = test_tiered_pool();
        let slot = pool.try_checkout(10).unwrap();
        let base_lease = slot.commit(7);

        let bad_lease = PayloadLease {
            offset: 2,
            len: 7, // 2 + 7 = 9 > 7 committed
            ..base_lease
        };
        assert!(matches!(
            pool.try_read(bad_lease),
            Err(PoolError::LeaseOutOfBounds)
        ));
        let _ = pool.release_shard_ref(base_lease);
    }

    // ── Tests zero-payload + backward compat ──────────────────────────

    #[test]
    #[should_panic(expected = "PayloadSlotReserved::commit : len")]
    fn commit_len_greater_than_slot_panics() {
        let pool = test_tiered_pool();
        let slot = pool.try_checkout(10).unwrap();
        // §4.1 — `assert!` inconditionnel (§13.7) : panique debug ET release.
        // §172.12.2c — message prefix is now "PayloadSlotReserved::commit"
        // (was "TieredPayloadPool::commit") since the assert lives in the
        // PayloadSlotReserved method, agnostic to the wrapper that invoked
        // checkout.
        let _lease = slot.commit(5000);
    }

    #[test]
    fn pool_config_slot_count_zero_does_not_panic() {
        let pool = Arc::new(
            TieredPayloadPool::new(
                PayloadPoolConfig {
                    slot_count: 0,
                    slot_size: 64,
                    ..Default::default()
                },
                PayloadPoolConfig {
                    slot_count: 0,
                    slot_size: 1024,
                    ..Default::default()
                },
                &KernelCapabilities::default(),
            )
            .expect("test PayloadPool config valid"),
        );
        match pool.try_checkout(10) {
            Err(PoolError::Exhausted) => {}
            other => panic!("attendu Exhausted, obtenu {:?}", other),
        }
    }

    #[test]
    #[should_panic(expected = "collision champ POOL_TIER")]
    fn pool_config_slot_count_overflow_panics() {
        // slot_count >= 2^29 entre en collision avec le champ POOL_TIER (§172.12.2b).
        PayloadPool::new(
            PayloadPoolConfig {
                slot_count: POOL_RAW_SLOT_LIMIT as usize + 1,
                slot_size: 1,
                ..Default::default()
            },
            &KernelCapabilities::default(),
        )
        .expect("test PayloadPool config valid");
    }

    // ── Tests ScopedPayloadLease ──────────────────────────────────────

    #[test]
    fn scoped_payload_lease_auto_release() {
        let pool = test_tiered_pool();
        let mut slot = pool.try_checkout(10).unwrap();
        slot.as_mut_slice()[..3].copy_from_slice(b"xyz");
        let lease = slot.commit(3);
        assert_eq!(pool.small_available(), 3);
        {
            let scoped = ScopedPayloadLease::new(&pool, lease);
            let guard = scoped.try_read().unwrap();
            assert_eq!(guard.as_slice(), b"xyz");
        }
        // Drop de ScopedPayloadLease → release_shard_ref → slot recyclé
        assert_eq!(pool.small_available(), 4);
    }

    #[test]
    fn scoped_payload_lease_manual_release() {
        let pool = test_tiered_pool();
        let slot = pool.try_checkout(10).unwrap();
        let lease = slot.commit(10);
        assert_eq!(pool.small_available(), 3);
        let scoped = ScopedPayloadLease::new(&pool, lease);
        // Release manuellement avant le drop
        let recycled = scoped.release().unwrap();
        assert!(recycled);
        assert_eq!(pool.small_available(), 4);
        // Pas de double-release au drop (released=true)
    }

    #[test]
    fn scoped_payload_lease_no_double_release() {
        let pool = test_tiered_pool();
        let slot = pool.try_checkout(10).unwrap();
        let lease = slot.commit(10);
        {
            let scoped = ScopedPayloadLease::new(&pool, lease);
            let _ = scoped.release(); // release manuellement
        }
        // Slot est recyclé, pas de double-free
        assert_eq!(pool.small_available(), 4);
        // Re-checkout fonctionne
        let _slot2 = pool.try_checkout(10).unwrap();
    }

    #[test]
    fn dispatcher_release_without_read_recycles() {
        // Plan #56 — release_shard_ref sans try_read recycle le slot.
        let pool = test_tiered_pool();
        let slot = pool.try_checkout(10).unwrap();
        let lease = slot.commit(10);
        assert_eq!(pool.small_available(), 3);
        // Pas de try_read — release directement
        let recycled = pool.release_shard_ref(lease).unwrap();
        assert!(recycled);
        assert_eq!(pool.small_available(), 4);
    }

    #[test]
    fn checkout_immediate_drop_recycles() {
        // Le slot est checkout puis immédiatement droppé (erreur avant écriture).
        // Pas de commit → Drop → release_slot_raw.
        let pool = test_tiered_pool();
        assert_eq!(pool.small_available(), 4);
        {
            let _slot = pool.try_checkout(10).unwrap();
            assert_eq!(pool.small_available(), 3);
            // drop immédiat
        }
        assert_eq!(pool.small_available(), 4);
    }

    #[test]
    fn tiered_pool_large_slot_checkout_and_read() {
        // Vérifier que la lecture d'un lease large route vers le large pool.
        let pool = test_tiered_pool();
        let mut slot = pool.try_checkout(100).unwrap(); // > 64 → large pool
        slot.as_mut_slice()[..4].copy_from_slice(b"BIG!");
        let lease = slot.commit(4);
        assert_eq!(
            decode_pool_tier(lease.slot).1,
            1,
            "devrait être un lease large pool"
        );
        let guard = pool.try_read(lease).unwrap();
        assert_eq!(guard.as_slice(), b"BIG!");
        drop(guard);
        let _ = pool.release_shard_ref(lease);
        assert_eq!(pool.large_available(), 2);
    }

    // ── Tests isolation (plan 171.1 : tests isoles par pool type) ──────

    #[test]
    fn tiered_payload_pool_checkout_small_large_fallback() {
        // Quand le small pool est épuisé, checkout d'une taille ≤ small_slot_size
        // retourne Exhausted — pas de fallback vers large (routing par taille, pas par dispo).
        // Les checkouts > small_slot_size vont toujours dans le large pool.
        let pool = test_tiered_pool(); // small=64×4, large=1024×2
                                       // Saturer le small pool
        let _held: Vec<_> = (0..4).map(|_| pool.try_checkout(10).unwrap()).collect();
        // Small exhausted → Exhausted pour les petites tailles
        assert!(matches!(pool.try_checkout(10), Err(PoolError::Exhausted)));
        // Large non affecté — tailles > 64 passent toujours
        let large_slot = pool.try_checkout(100).unwrap();
        assert_eq!(decode_pool_tier(large_slot.commit(100).slot).1, 1);
    }

    // §172.11.7 — peek_next_free prefetch hint.

    #[test]
    fn payload_pool_peek_next_free_returns_slot_table_base() {
        let pool = PayloadPool::new(
            PayloadPoolConfig {
                slot_count: 4,
                slot_size: 64,
                ..Default::default()
            },
            &KernelCapabilities::default(),
        )
        .expect("test PayloadPool config valid");
        let hint = pool.peek_next_free().expect("non-empty pool");
        // Idempotent — meme pointeur peu importe le nombre d'appels
        // (slot table immuable pour la duree de vie du pool).
        assert_eq!(pool.peek_next_free().unwrap(), hint);
        // Hint ne consomme pas de slot.
        assert_eq!(pool.available_slots(), 4);
    }

    #[test]
    fn payload_pool_peek_next_free_none_when_degenerate() {
        // slot_count=0 → pool degenere ; pas de prefetch hint utile.
        let pool = PayloadPool::new(
            PayloadPoolConfig {
                slot_count: 0,
                slot_size: 64,
                ..Default::default()
            },
            &KernelCapabilities::default(),
        )
        .expect("test PayloadPool config valid");
        assert!(pool.peek_next_free().is_none());
    }

    #[test]
    fn payload_pool_peek_next_free_stable_under_pressure() {
        // Sous saturation, le hint reste valide (slot table base est stable).
        let pool = PayloadPool::new(
            PayloadPoolConfig {
                slot_count: 2,
                slot_size: 64,
                ..Default::default()
            },
            &KernelCapabilities::default(),
        )
        .expect("test PayloadPool config valid");
        let hint_before = pool.peek_next_free().unwrap();
        let _l1 = pool.try_lease_copy(b"a", 1).unwrap();
        let _l2 = pool.try_lease_copy(b"b", 1).unwrap();
        // Pool sature : hint reste un pointeur valide vers la slot table
        // (utile pour warm L1 si un slot est libere entre peek et wake).
        let hint_after = pool.peek_next_free().unwrap();
        assert_eq!(hint_before, hint_after);
    }

    #[test]
    fn tiered_payload_pool_peek_next_free_routes_to_small() {
        // peek_next_free target le small pool (datagram fast path).
        let pool = test_tiered_pool(); // small=64×4, large=1024×2
        let hint = pool.peek_next_free().expect("small pool non-empty");
        // Verifie que le hint == tier(0).peek_next_free() — large non
        // prefetched (slow path). §172.12.2c — accès interne au
        // MultiTierPool sous-jacent via tier(0).
        let small_hint = pool.inner.tier(0).peek_next_free().unwrap();
        assert_eq!(hint, small_hint);
    }

    #[test]
    fn tiered_payload_pool_peek_next_free_none_when_small_degenerate() {
        // Small pool slot_count=0 → peek None meme si large non degenere.
        let pool = TieredPayloadPool::new(
            PayloadPoolConfig {
                slot_count: 0,
                slot_size: 64,
                ..Default::default()
            },
            PayloadPoolConfig {
                slot_count: 2,
                slot_size: 1024,
                ..Default::default()
            },
            &KernelCapabilities::default(),
        )
        .expect("test PayloadPool config valid");
        assert!(pool.peek_next_free().is_none());
    }

    // ── Tests edge cases ────────────────────────────────────────────────

    #[test]
    fn checkout_boundary_small_exact() {
        // len == small_slot_size → small pool
        let pool = test_tiered_pool(); // small=64, large=1024
        let slot = pool.try_checkout(64).unwrap();
        let lease = slot.commit(64);
        assert_eq!(
            decode_pool_tier(lease.slot).1,
            0,
            "exact small_slot_size → small pool"
        );
        let _ = pool.release_shard_ref(lease);
    }

    #[test]
    fn checkout_boundary_small_plus_one() {
        // len == small_slot_size + 1 → large pool
        let pool = test_tiered_pool();
        let slot = pool.try_checkout(65).unwrap();
        let lease = slot.commit(65);
        assert_eq!(
            decode_pool_tier(lease.slot).1,
            1,
            "small_slot_size+1 → large pool"
        );
        let _ = pool.release_shard_ref(lease);
    }

    #[test]
    fn checkout_boundary_large_exact() {
        // len == large_slot_size → large pool (succès)
        let pool = test_tiered_pool();
        let slot = pool.try_checkout(1024).unwrap();
        assert_eq!(slot.capacity(), 1024);
        let lease = slot.commit(1024);
        let _ = pool.release_shard_ref(lease);
    }

    #[test]
    fn checkout_boundary_large_plus_one() {
        // len == large_slot_size + 1 → PayloadTooLarge
        let pool = test_tiered_pool();
        assert!(matches!(
            pool.try_checkout(1025),
            Err(PoolError::PayloadTooLarge {
                len: 1025,
                slot_size: 1024
            })
        ));
    }

    #[test]
    fn commit_zero_length_readable() {
        // commit(0) est valide — produit un lease avec len=0, lisible en &[]
        let pool = test_tiered_pool();
        let slot = pool.try_checkout(10).unwrap();
        let lease = slot.commit(0);
        assert_eq!(lease.len, 0);
        let guard = pool.try_read(lease).unwrap();
        assert_eq!(guard.as_slice(), &[] as &[u8]);
        drop(guard);
        let _ = pool.release_shard_ref(lease);
    }

    #[test]
    fn double_release_shard_ref_returns_error() {
        let pool = test_tiered_pool();
        let slot = pool.try_checkout(10).unwrap();
        let lease = slot.commit(10);
        let r1 = pool.release_shard_ref(lease);
        assert!(r1.is_ok());
        // Deuxième appel → StaleLease (slot recyclé, free_queued=true)
        // ou AlreadyReleased (remaining_shards=0)
        assert!(pool.release_shard_ref(lease).is_err());
    }

    #[test]
    fn try_read_after_release_fails() {
        let pool = test_tiered_pool();
        let slot = pool.try_checkout(10).unwrap();
        let lease = slot.commit(10);
        let _ = pool.release_shard_ref(lease);
        // Le slot a été recyclé → try_read échoue (stale ou already released)
        assert!(pool.try_read(lease).is_err());
    }

    #[test]
    fn slot_size_zero_skips_to_large() {
        // §172.12.2c — Quand small_slot_size=0 (config dégénérée — l'opérateur
        // désactive effectivement la tier 0), MultiTierPool::select_tier route
        // TOUS les checkouts (y compris len=0) vers la première tier capable
        // de tenir au moins 1 octet, soit la large (tier 1). Pré-2c
        // (TieredPayloadPool dispatch binaire `len <= small.slot_size`) routait
        // len=0 vers small via le `0 <= 0` ; post-2c uniformise via le LUT
        // `tier_for_log2[lg]` qui exige `slot_size >= 2^lg` et donc disqualifie
        // une tier avec slot_size=0 pour tout lg >= 0.
        let pool = Arc::new(
            TieredPayloadPool::new(
                PayloadPoolConfig {
                    slot_count: 4,
                    slot_size: 0,
                    ..Default::default()
                },
                PayloadPoolConfig {
                    slot_count: 4,
                    slot_size: 64,
                    ..Default::default()
                },
                &KernelCapabilities::default(),
            )
            .expect("test PayloadPool config valid"),
        );
        // len=1 → large (small disqualifié par slot_size=0).
        let slot = pool.try_checkout(1).unwrap();
        let lease = slot.commit(1);
        assert_eq!(
            decode_pool_tier(lease.slot).1,
            1,
            "slot_size=0 → skip to large (len=1)"
        );
        let _ = pool.release_shard_ref(lease);
        // len=0 → large (post-2c change ; pré-2c c'était small via 0<=0).
        let slot0 = pool.try_checkout(0).unwrap();
        let lease0 = slot0.commit(0);
        assert_eq!(
            decode_pool_tier(lease0.slot).1,
            1,
            "slot_size=0 → skip to large (len=0, post-§172.12.2c)"
        );
        let _ = pool.release_shard_ref(lease0);
    }

    // ── Tests fuzz ────────────────────────────────────────────────────

    #[test]
    fn fuzz_pool_checkout_commit_read_storm() {
        let pool = test_tiered_pool();
        for i in 0u8..200 {
            let mut slot = pool.try_checkout(10).unwrap();
            let buf = slot.as_mut_slice();
            buf[0] = i;
            let lease = slot.commit(1);
            let guard = pool.try_read(lease).unwrap();
            assert_eq!(guard.as_slice()[0], i);
            drop(guard);
            let _ = pool.release_shard_ref(lease);
        }
        assert_eq!(pool.small_available(), 4);
    }

    #[test]
    fn fuzz_mixed_pool_operations_no_leak() {
        let pool = test_tiered_pool();
        for i in 0..100 {
            let slot = pool.try_checkout(10).unwrap();
            if i % 3 == 0 {
                // Drop sans commit
                drop(slot);
            } else {
                let lease = slot.commit(10);
                if i % 5 == 0 {
                    // Read puis release
                    let guard = pool.try_read(lease).unwrap();
                    drop(guard);
                }
                let _ = pool.release_shard_ref(lease);
            }
        }
        // Tous les slots doivent être libres
        assert_eq!(pool.small_available(), 4);
    }

    // ── Tests thread safety ───────────────────────────────────────────

    #[test]
    fn pool_cross_thread_checkout_commit_read() {
        let pool = test_tiered_pool();
        let pool2 = Arc::clone(&pool);

        // Thread 1 : checkout + commit
        let handle = std::thread::spawn(move || {
            let mut slot = pool2.try_checkout(10).unwrap();
            slot.as_mut_slice()[..4].copy_from_slice(b"data");
            slot.commit(4)
        });
        let lease = handle.join().unwrap();

        // Thread principal : read
        let guard = pool.try_read(lease).unwrap();
        assert_eq!(guard.as_slice(), b"data");
        drop(guard);
        let _ = pool.release_shard_ref(lease);
        assert_eq!(pool.small_available(), 4);
    }

    #[test]
    fn pool_concurrent_checkout_release_no_leak() {
        let pool = test_tiered_pool();
        let handles: Vec<_> = (0..4)
            .map(|_| {
                let p = Arc::clone(&pool);
                std::thread::spawn(move || {
                    for _ in 0..50 {
                        let slot = p.try_checkout(10).unwrap();
                        let lease = slot.commit(10);
                        let _ = p.release_shard_ref(lease);
                    }
                })
            })
            .collect();
        for h in handles {
            h.join().unwrap();
        }
        assert_eq!(pool.small_available(), 4);
    }

    // ── ResponsePayloadPool ──────────────────────────────────────────

    #[test]
    fn response_pool_try_write_two_scatter() {
        // try_write_two écrit deux tranches consécutives (header + payload).
        let pool = ResponsePayloadPool::new(
            ResponsePoolConfig {
                slot_count: 2,
                slot_size: 256,
            },
            &KernelCapabilities::default(),
        );
        let header = [0xAA, 0xBB, 0xCC, 0xDD, 0x00, 0x00, 0x00, 0x00];
        let payload = b"scatter_write_test";
        let p = pool.try_write_two(&header, payload).unwrap();
        if let ResponsePayload::Pool {
            slot,
            len,
            generation,
        } = &p
        {
            let data = pool.read_slot(*slot, *len, *generation).unwrap();
            assert_eq!(data.len(), 8 + payload.len());
            assert_eq!(&data[..8], &header);
            assert_eq!(&data[8..], payload.as_slice());
        } else {
            panic!("attendu Pool");
        }
        p.release(&pool);
        assert_eq!(pool.available_slots(), 2);
    }

    #[test]
    fn response_pool_try_write_two_oversized() {
        let pool = ResponsePayloadPool::new(
            ResponsePoolConfig {
                slot_count: 2,
                slot_size: 16,
            },
            &KernelCapabilities::default(),
        );
        // 8 + 10 = 18 > 16
        let err = pool.try_write_two(&[0u8; 8], &[0u8; 10]).unwrap_err();
        assert!(matches!(
            err,
            PoolError::PayloadTooLarge {
                len: 18,
                slot_size: 16
            }
        ));
        assert_eq!(pool.available_slots(), 2, "aucun slot consommé");
    }

    #[test]
    #[should_panic(expected = "ResponseSlotWriter::commit : len")]
    fn response_slot_writer_commit_len_greater_than_slot_panics() {
        // §4.1 / §13.7 — `assert!` inconditionnel : panique debug ET release
        // (miroir `TieredPayloadPool::commit` `commit_len_greater_than_slot_panics`).
        let pool = ResponsePayloadPool::new(
            ResponsePoolConfig {
                slot_count: 1,
                slot_size: 16,
            },
            &KernelCapabilities::default(),
        );
        let writer = pool.try_checkout_mut().unwrap();
        let _ = writer.commit(5000);
    }

    #[test]
    fn response_pool_is_send_sync() {
        fn assert_send_sync<T: Send + Sync>() {}
        assert_send_sync::<ResponsePayloadPool>();
    }

    #[test]
    fn response_pool_write_read_release_cycle() {
        let pool = ResponsePayloadPool::new(
            ResponsePoolConfig {
                slot_count: 4,
                slot_size: 256,
            },
            &KernelCapabilities::default(),
        );
        assert_eq!(pool.available_slots(), 4);

        let data = b"hello shard";
        let payload = pool.try_write(data).unwrap();
        assert_eq!(pool.available_slots(), 3);

        if let ResponsePayload::Pool {
            slot,
            len,
            generation,
        } = &payload
        {
            let slice = pool.read_slot(*slot, *len, *generation).unwrap();
            assert_eq!(slice, data);
        } else {
            panic!("attendu ResponsePayload::Pool");
        }

        payload.release(&pool);
        assert_eq!(pool.available_slots(), 4);
    }

    #[test]
    fn response_pool_exhaustion_returns_error() {
        let pool = ResponsePayloadPool::new(
            ResponsePoolConfig {
                slot_count: 2,
                slot_size: 64,
            },
            &KernelCapabilities::default(),
        );

        let _p1 = pool.try_write(b"a").unwrap();
        let _p2 = pool.try_write(b"b").unwrap();
        assert_eq!(pool.available_slots(), 0);

        let err = pool.try_write(b"c").unwrap_err();
        assert!(matches!(err, PoolError::Exhausted));
    }

    #[test]
    fn response_pool_too_large_returns_error() {
        let pool = ResponsePayloadPool::new(
            ResponsePoolConfig {
                slot_count: 4,
                slot_size: 8,
            },
            &KernelCapabilities::default(),
        );

        let err = pool.try_write(&[0u8; 9]).unwrap_err();
        assert!(matches!(
            err,
            PoolError::PayloadTooLarge {
                len: 9,
                slot_size: 8
            }
        ));
        // Le pool est intact — aucun slot consommé.
        assert_eq!(pool.available_slots(), 4);
    }

    #[test]
    fn response_pool_generation_check() {
        let pool = ResponsePayloadPool::new(
            ResponsePoolConfig {
                slot_count: 1,
                slot_size: 64,
            },
            &KernelCapabilities::default(),
        );

        // Cycle 1 : écrire, lire, relâcher.
        let p1 = pool.try_write(b"gen1").unwrap();
        let (s1, l1, g1) = match p1 {
            ResponsePayload::Pool {
                slot,
                len,
                generation,
            } => (slot, len, generation),
            _ => panic!("attendu Pool"),
        };
        assert_eq!(pool.read_slot(s1, l1, g1).unwrap(), b"gen1");
        pool.release_slot(s1);

        // Cycle 2 : même slot, nouvelle génération.
        let p2 = pool.try_write(b"gen2").unwrap();
        let (s2, l2, g2) = match p2 {
            ResponsePayload::Pool {
                slot,
                len,
                generation,
            } => (slot, len, generation),
            _ => panic!("attendu Pool"),
        };
        assert_eq!(s1, s2, "même slot réutilisé");
        assert_ne!(g1, g2, "génération différente");

        // L'ancienne génération est rejetée.
        let err = pool.read_slot(s1, l1, g1).unwrap_err();
        assert!(matches!(err, PoolError::StaleLease));

        // La nouvelle génération fonctionne.
        assert_eq!(pool.read_slot(s2, l2, g2).unwrap(), b"gen2");
        pool.release_slot(s2);
    }

    #[test]
    fn response_pool_concurrent_write_release() {
        // Simule N writers concurrents qui checkout/write/release.
        use std::sync::Arc;
        let pool = Arc::new(ResponsePayloadPool::new(
            ResponsePoolConfig {
                slot_count: 8,
                slot_size: 128,
            },
            &KernelCapabilities::default(),
        ));

        let mut handles = Vec::new();
        for i in 0..16u8 {
            let pool = Arc::clone(&pool);
            handles.push(std::thread::spawn(move || {
                let data = [i; 32];
                match pool.try_write(&data) {
                    Ok(payload) => {
                        if let ResponsePayload::Pool {
                            slot,
                            len,
                            generation,
                        } = &payload
                        {
                            let slice = pool.read_slot(*slot, *len, *generation).unwrap();
                            assert_eq!(slice, &data[..]);
                        }
                        payload.release(&pool);
                        true
                    }
                    Err(PoolError::Exhausted) => false, // attendu quand les 8 slots sont pris
                    Err(e) => panic!("erreur inattendue : {:?}", e),
                }
            }));
        }
        let succeeded: usize = handles
            .into_iter()
            .map(|h| h.join().unwrap())
            .filter(|ok| *ok)
            .count();
        // Au moins 8 doivent réussir (pool de 8 slots) — peut-être plus via recyclage.
        assert!(
            succeeded >= 8,
            "au moins 8 writes doivent réussir, got {succeeded}"
        );
        assert_eq!(pool.available_slots(), 8, "tous les slots recyclés");
    }

    #[test]
    fn response_payload_empty_is_empty() {
        assert!(ResponsePayload::Empty.is_empty());
        assert!(!ResponsePayload::Heap(vec![1]).is_empty());
    }

    #[test]
    fn response_pool_out_of_bounds_slot() {
        let pool = ResponsePayloadPool::new(
            ResponsePoolConfig {
                slot_count: 2,
                slot_size: 64,
            },
            &KernelCapabilities::default(),
        );
        let err = pool.read_slot(999, 4, 1).unwrap_err();
        assert!(matches!(err, PoolError::LeaseOutOfBounds));
    }

    #[test]
    fn response_pool_release_out_of_bounds_is_noop() {
        // release_slot avec un index hors limites ne doit pas panic.
        let pool = ResponsePayloadPool::new(
            ResponsePoolConfig {
                slot_count: 2,
                slot_size: 64,
            },
            &KernelCapabilities::default(),
        );
        pool.release_slot(999); // noop, pas de panic
        assert_eq!(pool.available_slots(), 2);
    }

    #[test]
    fn response_payload_release_noop_on_heap_and_empty() {
        let pool = ResponsePayloadPool::new(
            ResponsePoolConfig {
                slot_count: 2,
                slot_size: 64,
            },
            &KernelCapabilities::default(),
        );
        // Release sur Heap et Empty ne touche pas le pool.
        ResponsePayload::Heap(vec![1, 2, 3]).release(&pool);
        ResponsePayload::Empty.release(&pool);
        assert_eq!(pool.available_slots(), 2);
    }

    #[test]
    fn response_pool_cross_thread_write_read() {
        // Simule le chemin réel : thread A (handler) écrit, envoie l'index
        // via un channel, thread B (shard) lit puis relâche.
        use std::sync::Arc;
        let pool = Arc::new(ResponsePayloadPool::new(
            ResponsePoolConfig {
                slot_count: 4,
                slot_size: 256,
            },
            &KernelCapabilities::default(),
        ));

        let (tx, rx) = std::sync::mpsc::channel::<(u32, u32, u32)>();
        let pool_writer = Arc::clone(&pool);

        // Thread writer (simule un handler Tokio)
        let writer = std::thread::spawn(move || {
            for i in 0u8..8 {
                let data = vec![i; 64];
                let payload = loop {
                    match pool_writer.try_write(&data) {
                        Ok(p) => break p,
                        Err(_) => std::thread::yield_now(), // attendre qu'un slot se libère
                    }
                };
                if let ResponsePayload::Pool {
                    slot,
                    len,
                    generation,
                } = payload
                {
                    tx.send((slot, len, generation)).unwrap();
                }
            }
        });

        // Thread reader (simule le shard)
        let pool_reader = Arc::clone(&pool);
        let reader = std::thread::spawn(move || {
            for expected in 0u8..8 {
                let (slot, len, gen) = rx.recv().unwrap();
                let data = pool_reader.read_slot(slot, len, gen).unwrap();
                // Vérifier que les données écrites par le writer sont visibles.
                assert_eq!(data.len(), 64);
                assert!(
                    data.iter().all(|&b| b == expected),
                    "données corrompues à i={expected}: {:?}",
                    &data[..4]
                );
                pool_reader.release_slot(slot);
            }
        });

        writer.join().unwrap();
        reader.join().unwrap();
        assert_eq!(pool.available_slots(), 4, "tous les slots recyclés");
    }

    #[test]
    fn response_pool_generation_wraparound() {
        // Vérifier que le wraparound de génération (u32::MAX → 0) fonctionne.
        let pool = ResponsePayloadPool::new(
            ResponsePoolConfig {
                slot_count: 1,
                slot_size: 32,
            },
            &KernelCapabilities::default(),
        );

        // Forcer la génération près du wraparound via des cycles rapides.
        // AtomicU32::fetch_add wraps. Après u32::MAX cycles, generation = 0.
        // Simuler en positionnant manuellement la génération.
        use std::sync::atomic::Ordering;
        let slot_gen = &pool.slots[0].generation;
        slot_gen.store(u32::MAX - 1, Ordering::Release);

        // Cycle 1 : génération = u32::MAX
        let p1 = pool.try_write(b"wrap1").unwrap();
        let (s1, l1, g1) = match p1 {
            ResponsePayload::Pool {
                slot,
                len,
                generation,
            } => (slot, len, generation),
            _ => panic!("attendu Pool"),
        };
        assert_eq!(g1, u32::MAX);
        assert_eq!(pool.read_slot(s1, l1, g1).unwrap(), b"wrap1");
        pool.release_slot(s1);

        // Cycle 2 : génération wrappe à 0
        let p2 = pool.try_write(b"wrap2").unwrap();
        let (s2, l2, g2) = match p2 {
            ResponsePayload::Pool {
                slot,
                len,
                generation,
            } => (slot, len, generation),
            _ => panic!("attendu Pool"),
        };
        assert_eq!(g2, 0, "la génération devrait wrapper à 0");
        assert_eq!(pool.read_slot(s2, l2, g2).unwrap(), b"wrap2");

        // L'ancienne génération (u32::MAX) est rejetée.
        let err = pool.read_slot(s1, l1, g1).unwrap_err();
        assert!(matches!(err, PoolError::StaleLease));

        pool.release_slot(s2);
    }

    #[test]
    fn response_pool_1000_sequential_responses_zero_alloc() {
        // Plan 171.6b — test charge : 1000 réponses séquentielles → 0 alloc response
        // (hors fallback). Vérifie que le pool recycle les slots correctement et
        // qu'aucun Heap fallback n'est produit pour des payloads ≤ slot_size.
        let pool = ResponsePayloadPool::new(
            ResponsePoolConfig {
                slot_count: 4,
                slot_size: 512,
            },
            &KernelCapabilities::default(),
        );

        let mut heap_count = 0u32;
        for i in 0u32..1000 {
            let data = vec![(i & 0xFF) as u8; 100]; // 100 bytes, bien < 512
            let payload = pool.try_write(&data).unwrap();
            match &payload {
                ResponsePayload::Pool {
                    slot,
                    len,
                    generation,
                } => {
                    let read = pool.read_slot(*slot, *len, *generation).unwrap();
                    assert_eq!(read.len(), 100);
                    assert_eq!(read[0], (i & 0xFF) as u8);
                    pool.release_slot(*slot);
                }
                ResponsePayload::Heap(_) => heap_count += 1,
                ResponsePayload::Empty => panic!("try_write ne retourne jamais Empty"),
            }
        }
        assert_eq!(
            heap_count, 0,
            "0 fallback Heap sur 1000 réponses (pool de 4 slots)"
        );
        assert_eq!(pool.available_slots(), 4, "tous les slots recyclés");
    }

    #[test]
    fn response_pool_1000_sequential_requests_zero_copy() {
        // Plan 171.6b — test charge : 1000 requêtes séquentielles → 0 alloc request
        // payload (simule la lecture zero-copy via try_read + release_shard_ref).
        // Utilise PayloadPool (TieredPayloadPool) comme dans le chemin réel.
        use std::sync::Arc;
        let pool = Arc::new(
            crate::TieredPayloadPool::new(
                crate::PayloadPoolConfig {
                    slot_count: 8,
                    slot_size: 256,
                    ..Default::default()
                },
                crate::PayloadPoolConfig {
                    slot_count: 2,
                    slot_size: 4096,
                    ..Default::default()
                },
                &KernelCapabilities::default(),
            )
            .expect("test PayloadPool config valid"),
        );

        for i in 0u32..1000 {
            let data = vec![(i & 0xFF) as u8; 64];
            // Simuler le chemin shard : checkout → write → commit → lease
            let mut reserved = pool.try_checkout(data.len()).unwrap();
            reserved.as_mut_slice()[..data.len()].copy_from_slice(&data);
            let lease = reserved.commit(data.len());

            // Simuler le chemin handler : try_read (zero-copy) → use → drop guard → release
            let guard = pool.try_read(lease).unwrap();
            assert_eq!(guard.as_slice().len(), 64);
            assert_eq!(guard.as_slice()[0], (i & 0xFF) as u8);
            drop(guard); // active_readers décrementé
            let _ = pool.release_shard_ref(lease); // slot recyclé
        }
        // Tous les slots sont recyclés après 1000 itérations.
        assert_eq!(pool.small_available(), 8, "tous les small slots recyclés");
    }

    // ── ResponseSlotWriter tests ────────────────────────────────────

    #[test]
    fn response_slot_writer_commit_roundtrip() {
        let pool = ResponsePayloadPool::new(
            ResponsePoolConfig {
                slot_count: 2,
                slot_size: 64,
            },
            &KernelCapabilities::default(),
        );
        let mut w = pool.try_checkout_mut().unwrap();
        assert_eq!(w.capacity(), 64);
        let buf = w.as_mut_slice();
        buf[..5].copy_from_slice(b"hello");
        let p = w.commit(5);
        if let ResponsePayload::Pool {
            slot,
            len,
            generation,
        } = &p
        {
            assert_eq!(*len, 5);
            let data = pool.read_slot(*slot, *len, *generation).unwrap();
            assert_eq!(data, b"hello");
            pool.release_slot(*slot);
        } else {
            panic!("attendu Pool");
        }
        assert_eq!(pool.available_slots(), 2);
    }

    #[test]
    fn response_slot_writer_drop_recycles() {
        let pool = ResponsePayloadPool::new(
            ResponsePoolConfig {
                slot_count: 2,
                slot_size: 32,
            },
            &KernelCapabilities::default(),
        );
        assert_eq!(pool.available_slots(), 2);
        {
            let _w = pool.try_checkout_mut().unwrap();
            assert_eq!(pool.available_slots(), 1);
            // drop sans commit
        }
        // Slot recyclé par le Drop
        assert_eq!(pool.available_slots(), 2);
    }

    #[test]
    fn response_slot_writer_size() {
        // ResponseSlotWriter = 1 ref + 1 u32 + 1 bool ≤ 24 bytes
        assert!(
            std::mem::size_of::<ResponseSlotWriter<'_>>() <= 24,
            "ResponseSlotWriter trop grand : {} bytes",
            std::mem::size_of::<ResponseSlotWriter<'_>>()
        );
    }

    // ── §172.11.1d.4 — TieredPayloadPoolConfig (Task A.1) ────────────

    #[test]
    fn tiered_payload_pool_config_default_has_tier_specific_slot_size() {
        // Default Self should construct via per-tier helpers (slot_size=2048 small / 65536 large).
        let cfg = TieredPayloadPoolConfig::default();
        assert_eq!(cfg.small.slot_size, 2048);
        assert_eq!(cfg.large.slot_size, 65536);
        assert_eq!(cfg.small.slot_count, 0, "auto-resolve sentinel");
        assert_eq!(cfg.large.slot_count, 0, "auto-resolve sentinel");
    }

    #[test]
    fn tiered_payload_pool_config_resolve_auto_resolves_slot_count() {
        let mut cfg = TieredPayloadPoolConfig::default();
        cfg.resolve(4);
        assert_eq!(cfg.small.slot_count, 4 * 256, "small = shards × 256");
        assert_eq!(cfg.large.slot_count, 4 * 64, "large = shards × 64");
        // slot_size unchanged.
        assert_eq!(cfg.small.slot_size, 2048);
        assert_eq!(cfg.large.slot_size, 65536);
    }

    #[test]
    fn tiered_payload_pool_config_resolve_idempotent() {
        let mut cfg = TieredPayloadPoolConfig::default();
        cfg.resolve(8);
        let snapshot = cfg.clone();
        cfg.resolve(8);
        assert_eq!(cfg, snapshot, "second resolve is a no-op");
        // Even with a different shard count, resolved values are sticky.
        cfg.resolve(16);
        assert_eq!(
            cfg, snapshot,
            "resolve(16) après resolve(8) ne ré-écrit pas slot_count"
        );
    }

    #[test]
    fn tiered_payload_pool_config_resolve_preserves_operator_override() {
        let mut cfg = TieredPayloadPoolConfig {
            small: PayloadPoolConfig {
                slot_count: 999,
                slot_size: 1024,
                ..Default::default()
            },
            large: PayloadPoolConfig {
                slot_count: 111,
                slot_size: 8192,
                ..Default::default()
            },
        };
        cfg.resolve(4);
        assert_eq!(cfg.small.slot_count, 999, "operator override preserved");
        assert_eq!(cfg.large.slot_count, 111, "operator override preserved");
    }

    #[test]
    fn tiered_payload_pool_config_validate_rejects_large_smaller_than_small() {
        let mut cfg = TieredPayloadPoolConfig {
            small: PayloadPoolConfig {
                slot_size: 4096,
                ..default_small_payload_pool()
            },
            large: PayloadPoolConfig {
                slot_size: 2048,
                ..default_large_payload_pool()
            },
        };
        cfg.resolve(2);
        let err = cfg.validate().expect_err("large<small must reject");
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
        assert!(err.to_string().contains("must be >= small.slot_size"));
    }

    #[test]
    fn tiered_payload_pool_config_validate_recurses_into_payload_pool_matrix() {
        // §172.5 mlock=Force + huge=Force is a config bug at child level.
        let mut cfg = TieredPayloadPoolConfig::default();
        cfg.small.mlock_pool = Toggle::Force;
        cfg.small.huge_pages = Toggle::Force;
        cfg.resolve(2);
        let err = cfg
            .validate()
            .expect_err("child mlock×huge invariant must surface via parent validate");
        assert!(err.to_string().contains("mlock_pool=Force"));
    }

    #[test]
    fn tiered_payload_pool_config_validate_accepts_pre_resolve_zero_slot_count() {
        // §172.11.1d.4 — slot_count == 0 is a legal pre-resolve sentinel ;
        // ServerConfig::load → validate happens before ServerConfig::resolve
        // (sister-shape avec UringUdpConfig). Downstream PayloadPool::new
        // is the runtime sanity gate if a 0 sentinel survives resolve.
        let cfg = TieredPayloadPoolConfig::default();
        cfg.validate()
            .expect("default (slot_count=0) is a valid pre-resolve sentinel");
    }

    #[test]
    fn tiered_payload_pool_config_validate_accepts_equal_slot_size() {
        // Equality is permitted (degenerate but legal).
        let mut cfg = TieredPayloadPoolConfig {
            small: PayloadPoolConfig {
                slot_size: 4096,
                ..default_small_payload_pool()
            },
            large: PayloadPoolConfig {
                slot_size: 4096,
                ..default_large_payload_pool()
            },
        };
        cfg.resolve(2);
        cfg.validate().expect("equal slot_size is legal");
    }

    #[test]
    fn tiered_payload_pool_new_accepts_equal_slot_size() {
        // §172.12.2c-rev R2 H1 regression test — verify the wrapper-level
        // construction path `TieredPayloadPool::new` accepts equal slot_size
        // (matching `TieredPayloadPoolConfig::validate` contract). Pre-R2
        // fix, `MultiTierPool::from_pools` had strict ascending which broke
        // the equality case at runtime construction (validation OK + ctor
        // FAIL). Post-R2 H1 fix : non-decreasing (`>=`) check.
        let pool = TieredPayloadPool::new(
            PayloadPoolConfig {
                slot_count: 4,
                slot_size: 4096,
                ..Default::default()
            },
            PayloadPoolConfig {
                slot_count: 2,
                slot_size: 4096,
                ..Default::default()
            },
            &KernelCapabilities::default(),
        )
        .expect("equal slot_size must construct successfully");
        // Both tiers exist (large is dead but legal).
        assert_eq!(pool.small_config().slot_size, 4096);
        assert_eq!(pool.large_config().slot_size, 4096);
        assert_eq!(pool.small_available(), 4);
        assert_eq!(pool.large_available(), 2);
    }

    #[test]
    fn tiered_payload_pool_config_toml_round_trip() {
        // Operator omits sub-tables → tier-specific defaults preserved.
        let empty: TieredPayloadPoolConfig =
            toml::from_str("").expect("empty TOML uses Default for sub-fields");
        assert_eq!(empty, TieredPayloadPoolConfig::default());
        // Operator overrides slot_size in small only ; large gets default.
        let toml_in = r#"
            [small]
            slot_count = 0
            slot_size = 4096

            [large]
            slot_count = 0
            slot_size = 65536
        "#;
        let parsed: TieredPayloadPoolConfig =
            toml::from_str(toml_in).expect("TOML with sub-tables parses");
        assert_eq!(parsed.small.slot_size, 4096);
        assert_eq!(parsed.large.slot_size, 65536);
    }

    // ── §172.1 F9-C — Miri Tree Borrows compatibility ─────────────────

    /// Tree Borrows compatibility check for §172.1 push_backing_iovecs
    /// (F9-C UnsafeCell single-writer deref over a loop, taxonomy aligned
    /// with sibling sites at pool.rs:96/197/380). Builds a small
    /// `TieredPayloadPool`, calls `backing_iovecs_flat`, then re-derefs
    /// each backing pointer one byte at a time — Miri verifies that no
    /// aliasing or provenance rule is violated across the loop.
    #[cfg(miri)]
    #[test]
    fn miri_backing_iovecs_flat_tree_borrows() {
        let pool = TieredPayloadPool::new(
            PayloadPoolConfig {
                slot_count: 2,
                slot_size: 64,
                ..Default::default()
            },
            PayloadPoolConfig {
                slot_count: 2,
                slot_size: 256,
                ..Default::default()
            },
            &KernelCapabilities::default(),
        )
        .expect("test PayloadPool config valid");
        let iovecs = pool.backing_iovecs_flat();
        assert_eq!(iovecs.len(), 4, "2 small + 2 large");
        // Ordre canonique : small (64 B) puis large (256 B).
        assert_eq!(iovecs[0].iov_len, 64);
        assert_eq!(iovecs[1].iov_len, 64);
        assert_eq!(iovecs[2].iov_len, 256);
        assert_eq!(iovecs[3].iov_len, 256);
        for iov in &iovecs {
            assert!(!iov.iov_base.is_null(), "backing pointer non-null");
            // SAFETY : F9-C — pointeur backing valide tant que `pool` vit
            // ; on lit un seul octet sans écriture concurrente (slot non
            // checkout). Tree Borrows doit accepter le deref derrière la
            // provenance UnsafeCell partagée.
            let first_byte = unsafe { *(iov.iov_base as *const u8) };
            // `PayloadSlot::new` initialise via `vec![0u8; slot_size]` ; on
            // exerce le path Tree Borrows + consume avec black_box.
            assert_eq!(first_byte, 0);
            std::hint::black_box(first_byte);
        }
    }

    // ── §172.12.2b-rev Cluster B — POOL_TIER encoding direct tests ───────

    #[test]
    fn encode_decode_pool_tier_roundtrip_all_8_tiers() {
        // §172.12.2b-rev A5-H1+H2+H5 — Roundtrip property across the 8 valid
        // tier_id values + 3 raw_slot_idx boundary points (0, mid, POOL_RAW_SLOT_LIMIT-1).
        // Saga 2b shipped encode/decode but only exercised tier_id ∈ {0, 1}
        // via TieredPayloadPool ; this test covers the full 3-bit field.
        let raw_corners = [0u32, 42u32, POOL_RAW_SLOT_LIMIT - 1];
        for tier in 0..(MAX_POOL_TIERS as u8) {
            for raw in raw_corners.iter().copied() {
                let encoded = encode_pool_tier(raw, tier);
                let (decoded_raw, decoded_tier) = decode_pool_tier(encoded);
                assert_eq!(decoded_raw, raw, "raw roundtrip tier={tier} raw={raw}");
                assert_eq!(decoded_tier, tier, "tier roundtrip tier={tier} raw={raw}");
                // Verify tier bits don't leak into raw bits.
                assert_eq!(encoded & !POOL_TIER_MASK, raw);
                assert_eq!((encoded & POOL_TIER_MASK) >> POOL_TIER_SHIFT, tier as u32);
            }
        }
    }

    #[test]
    fn encode_pool_tier_positive_boundary_raw_slot_idx() {
        // §172.12.2b-rev A5-H4 — Positive boundary : raw_slot_idx =
        // POOL_RAW_SLOT_LIMIT - 1 must roundtrip cleanly + not collide with
        // tier_id bits. Sister-shape with pool_config_slot_count_overflow_panics
        // (negative boundary at slot_count = POOL_RAW_SLOT_LIMIT).
        let raw = POOL_RAW_SLOT_LIMIT - 1; // = 2^29 - 1 = 0x1FFF_FFFF
        for tier in 0..(MAX_POOL_TIERS as u8) {
            let encoded = encode_pool_tier(raw, tier);
            // raw bits fill exactly bits [0..29).
            assert_eq!(encoded & !POOL_TIER_MASK, 0x1FFF_FFFF);
            // tier bits occupy [29..32).
            let (decoded_raw, decoded_tier) = decode_pool_tier(encoded);
            assert_eq!(decoded_raw, raw);
            assert_eq!(decoded_tier, tier);
        }
    }

    #[test]
    fn pool_tier_layout_constants_match_documented_values() {
        // §172.12.2b-rev A5-H3 — Runtime double-check of compile-time
        // assertions (defense-in-depth across the const_eval vs runtime gap).
        // POOL_TIER_BITS = 3 → MAX_POOL_TIERS = 8, POOL_TIER_SHIFT = 29,
        // POOL_TIER_MASK = 0xE000_0000, POOL_RAW_SLOT_LIMIT = 2^29.
        assert_eq!(POOL_TIER_BITS, 3);
        assert_eq!(POOL_TIER_SHIFT, 29);
        assert_eq!(POOL_TIER_MASK, 0xE000_0000);
        assert_eq!(MAX_POOL_TIERS, 8);
        assert_eq!(POOL_RAW_SLOT_LIMIT, 0x2000_0000); // = 1 << 29 = 2^29
                                                      // !POOL_TIER_MASK isolates the 29-bit raw_slot_idx field.
        assert_eq!(!POOL_TIER_MASK, 0x1FFF_FFFF);
        // POOL_RAW_SLOT_LIMIT - 1 = max valid raw_slot_idx = full 29-bit mask.
        assert_eq!(POOL_RAW_SLOT_LIMIT - 1, !POOL_TIER_MASK);
    }

    // ── §172.12.2c-rev Cluster D — Wrapper delegate tests ────────────────

    #[test]
    fn tiered_pool_delegates_oversize_counters_to_inner() {
        // §172.12.2c-rev A5-M1.a — Verify the wrapper accessors return the
        // same value as the inner MultiTierPool counters. Bump via the
        // wrapper's record_* helpers (pub(crate)), read via getters,
        // cross-check via inner.oversize_stats().
        let pool = test_tiered_pool();
        assert_eq!(pool.oversize_truncated(), 0);
        assert_eq!(pool.oversize_dropped(), 0);
        pool.record_oversize_truncated();
        pool.record_oversize_truncated();
        pool.record_oversize_dropped();
        assert_eq!(pool.oversize_truncated(), 2);
        assert_eq!(pool.oversize_dropped(), 1);
        // Cross-check via inner direct.
        let (truncated, dropped) = pool.inner.oversize_stats();
        assert_eq!(truncated, 2);
        assert_eq!(dropped, 1);
    }

    #[test]
    fn tiered_pool_backing_iovecs_flat_matches_inner() {
        // §172.12.2c-rev A5-M1.b — Wrapper backing_iovecs_flat must equal
        // inner.backing_iovecs_flat (same Vec content + same length).
        let pool = test_tiered_pool();
        let outer = pool.backing_iovecs_flat();
        let inner = pool.inner.backing_iovecs_flat();
        assert_eq!(outer.len(), inner.len());
        for (a, b) in outer.iter().zip(inner.iter()) {
            assert_eq!(a.iov_base, b.iov_base);
            assert_eq!(a.iov_len, b.iov_len);
        }
        // Sanity : total = small (4) + large (2) = 6 iovecs.
        assert_eq!(outer.len(), 6);
    }

    #[test]
    fn tiered_pool_tier_prefix_sum_delegates_to_inner() {
        // §172.12.2c-rev A7-H1 — Wrapper tier_prefix_sum + tier_count
        // delegate correctly. For test_tiered_pool (small=64×4, large=1024×2)
        // prefix_sum = [0, 4, ...], tier_count = 2.
        let pool = test_tiered_pool();
        assert_eq!(pool.tier_count(), 2);
        let prefix = pool.tier_prefix_sum();
        assert_eq!(prefix[0], 0);
        assert_eq!(prefix[1], 4); // small slot_count = 4
    }

    // ────────────────────────────────────────────────────────────────────
    // §172.12.3.1-foundation — PayloadPool field extension + Strategy A
    // backing sizing + helpers (all_retiring_released, slice_range).
    // ────────────────────────────────────────────────────────────────────

    /// §172.12.3.1 — Default `slot_count_max == 0` is the legacy sentinel
    /// (backing sized at `slot_count`, no headroom for grow_tier).
    #[test]
    fn payload_pool_config_default_slot_count_max_zero() {
        let cfg = PayloadPoolConfig::default();
        assert_eq!(cfg.slot_count_max, 0);
    }

    /// §172.12.3.1 — `validate()` rejects `slot_count_max < slot_count`
    /// (when non-zero) — otherwise grow_tier could never activate slots
    /// beyond the initial cap, defeating Strategy A.
    #[test]
    fn payload_pool_config_validate_rejects_slot_count_max_below_slot_count() {
        let cfg = PayloadPoolConfig {
            slot_count: 1024,
            slot_size: 64,
            slot_count_max: 512, // < slot_count
            ..Default::default()
        };
        let err = cfg
            .validate()
            .expect_err("slot_count_max < slot_count must Err");
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
        assert!(
            err.to_string().contains("slot_count_max"),
            "error message mentions slot_count_max ; got: {err}"
        );
    }

    /// §172.12.3.1 — `validate()` rejects `slot_count_max >= POOL_RAW_SLOT_LIMIT`
    /// (F2 encoding ceiling, 2^29).
    #[test]
    fn payload_pool_config_validate_rejects_slot_count_max_above_limit() {
        let cfg = PayloadPoolConfig {
            slot_count: 1024,
            slot_size: 64,
            slot_count_max: POOL_RAW_SLOT_LIMIT, // 2^29 sentinel
            ..Default::default()
        };
        let err = cfg
            .validate()
            .expect_err("slot_count_max >= POOL_RAW_SLOT_LIMIT must Err");
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
        assert!(
            err.to_string().contains("POOL_RAW_SLOT_LIMIT"),
            "error message mentions POOL_RAW_SLOT_LIMIT ; got: {err}"
        );
    }

    /// §172.12.3.1 — `validate()` accepts `slot_count_max == 0` (legacy
    /// sentinel) regardless of slot_count.
    #[test]
    fn payload_pool_config_validate_accepts_zero_slot_count_max() {
        let cfg = PayloadPoolConfig {
            slot_count: 1024,
            slot_size: 64,
            slot_count_max: 0, // legacy : inherit slot_count
            ..Default::default()
        };
        assert!(cfg.validate().is_ok());
    }

    /// §172.12.3.1 — Strategy A : backing sized at `slot_count_max ×
    /// slot_size` (NOT `slot_count × slot_size`) when slot_count_max > 0.
    /// RSS follows demand-paging via overcommit Linux ; VSZ = ceiling.
    #[test]
    fn payload_pool_strategy_a_backing_sized_at_slot_count_max() {
        let pool = PayloadPool::new(
            PayloadPoolConfig {
                slot_count: 4,
                slot_size: 1024,
                slot_count_max: 16, // 4× headroom
                huge_pages: Toggle::Disable,
                mlock_pool: Toggle::Disable,
                ..Default::default()
            },
            &KernelCapabilities::default(),
        )
        .expect("test PayloadPool with slot_count_max=16");
        // Backing = effective_max × slot_size = 16 × 1024 = 16384 B.
        let backings: Vec<(*mut u8, usize, bool)> = pool.backings_iter().collect();
        assert_eq!(backings.len(), 1);
        assert_eq!(backings[0].1, 16 * 1024);
        // slots metadata array = effective_max = 16 entries.
        assert_eq!(pool.slots.len(), 16);
    }

    /// §172.12.3.1 — Strategy A : initial free queue only holds
    /// `[0..slot_count)` — slot indices `[slot_count..effective_max)`
    /// are pre-allocated metadata but inactive until grow_tier.
    #[test]
    fn payload_pool_strategy_a_initial_queue_holds_slot_count_only() {
        let pool = PayloadPool::new(
            PayloadPoolConfig {
                slot_count: 4,
                slot_size: 1024,
                slot_count_max: 16,
                huge_pages: Toggle::Disable,
                mlock_pool: Toggle::Disable,
                ..Default::default()
            },
            &KernelCapabilities::default(),
        )
        .expect("test PayloadPool with slot_count_max=16");
        // Queue holds 4 slots (slot_count), not 16 (slot_count_max).
        assert_eq!(pool.available_slots(), 4);
    }

    /// §172.12.3.1 — Strategy A : with `slot_count_max == 0` the legacy
    /// path runs ; backing sized at `slot_count`, queue holds all slots.
    #[test]
    fn payload_pool_legacy_path_when_slot_count_max_zero() {
        let pool = PayloadPool::new(
            PayloadPoolConfig {
                slot_count: 4,
                slot_size: 1024,
                slot_count_max: 0, // legacy sentinel
                huge_pages: Toggle::Disable,
                mlock_pool: Toggle::Disable,
                ..Default::default()
            },
            &KernelCapabilities::default(),
        )
        .expect("legacy PayloadPool with slot_count_max=0");
        let backings: Vec<(*mut u8, usize, bool)> = pool.backings_iter().collect();
        assert_eq!(backings.len(), 1);
        assert_eq!(backings[0].1, 4 * 1024); // = slot_count × slot_size
        assert_eq!(pool.slots.len(), 4);
        assert_eq!(pool.available_slots(), 4);
    }

    /// §172.12.3.1 — Initial atomic field values : `current_slots ==
    /// slot_count`, `retiring_start == u32::MAX` (sentinel), `base_buf_index
    /// == 0`. A STANDALONE `PayloadPool` keeps `base_buf_index = 0` for life
    /// (`rebuild_prefix_sum` runs only when the pool is owned by a
    /// `MultiTierPool` — seeded at boot + maintained on resize, §172.12.3.3).
    #[test]
    fn payload_pool_initial_atomic_field_values() {
        let pool = PayloadPool::new(
            PayloadPoolConfig {
                slot_count: 8,
                slot_size: 256,
                slot_count_max: 32,
                huge_pages: Toggle::Disable,
                mlock_pool: Toggle::Disable,
                ..Default::default()
            },
            &KernelCapabilities::default(),
        )
        .expect("test pool valid");
        assert_eq!(
            pool.current_slots.load(Ordering::Acquire),
            8,
            "current_slots = slot_count at boot"
        );
        assert_eq!(
            pool.retiring_start.load(Ordering::Acquire),
            u32::MAX,
            "retiring_start = u32::MAX sentinel at boot"
        );
        assert_eq!(
            pool.base_buf_index.load(Ordering::Acquire),
            0,
            "base_buf_index = 0 for a standalone PayloadPool (rebuild_prefix_sum \
             runs only inside a MultiTierPool — seeded at boot there, §172.12.3.3)"
        );
    }

    /// §172.12.3.1 — `all_retiring_released` returns `true` on sentinel
    /// (no shrink in progress).
    #[test]
    fn payload_pool_all_retiring_released_sentinel_returns_true() {
        let pool = PayloadPool::new(
            PayloadPoolConfig {
                slot_count: 4,
                slot_size: 64,
                slot_count_max: 16,
                huge_pages: Toggle::Disable,
                mlock_pool: Toggle::Disable,
                ..Default::default()
            },
            &KernelCapabilities::default(),
        )
        .expect("test pool valid");
        assert!(
            pool.all_retiring_released(),
            "sentinel retiring_start = u32::MAX → vacuously satisfied"
        );
    }

    /// §172.12.3.1 — `all_retiring_released` returns `true` when retiring
    /// slots are all in the queued/idle state (no outstanding readers,
    /// no remaining shards). At boot, all slots are released since none
    /// have been checked out. **Rationale (B+C review M1.A1)** : slots
    /// are initialized by `PayloadSlot::new` with `free_queued =
    /// AtomicBool::new(true)`, so freshly-built slots vacuously satisfy
    /// the gate (free_queued = true AND active_readers = 0 AND
    /// remaining_shards = 0 trivially because no checkout has yet
    /// touched them).
    #[test]
    fn payload_pool_all_retiring_released_with_marker_all_idle() {
        let pool = PayloadPool::new(
            PayloadPoolConfig {
                slot_count: 4,
                slot_size: 64,
                slot_count_max: 16,
                huge_pages: Toggle::Disable,
                mlock_pool: Toggle::Disable,
                ..Default::default()
            },
            &KernelCapabilities::default(),
        )
        .expect("test pool valid");
        // Mark slots [2..4) retiring (shrink in progress, target new_count=2).
        pool.retiring_start.store(2, Ordering::Release);
        assert!(
            pool.all_retiring_released(),
            "All retiring slots (2,3) are idle (just freshly initialized, free_queued=true, no leases)"
        );
    }

    /// §172.12.3.1 — `all_retiring_released` returns `false` when at least
    /// one retiring slot has `free_queued == false` (active lease in flight).
    #[test]
    fn payload_pool_all_retiring_released_with_active_lease_returns_false() {
        let pool = PayloadPool::new(
            PayloadPoolConfig {
                slot_count: 4,
                slot_size: 64,
                slot_count_max: 16,
                huge_pages: Toggle::Disable,
                mlock_pool: Toggle::Disable,
                ..Default::default()
            },
            &KernelCapabilities::default(),
        )
        .expect("test pool valid");
        // Mark slots [2..4) retiring + simulate slot 3 being held by a lease.
        pool.retiring_start.store(2, Ordering::Release);
        pool.slots[3].free_queued.store(false, Ordering::Release);
        assert!(
            !pool.all_retiring_released(),
            "Slot 3 has free_queued=false (lease in flight) → gate fails"
        );
    }

    /// §172.12.3.1 — `slice_range` returns a valid `(ptr, len)` for an
    /// in-bounds range with non-zero count and slot_size > 0.
    #[test]
    fn payload_pool_slice_range_basic() {
        let pool = PayloadPool::new(
            PayloadPoolConfig {
                slot_count: 4,
                slot_size: 1024,
                slot_count_max: 16,
                huge_pages: Toggle::Disable,
                mlock_pool: Toggle::Disable,
                ..Default::default()
            },
            &KernelCapabilities::default(),
        )
        .expect("test pool valid");
        let desc = pool
            .slice_range(2, 4)
            .expect("slice_range(2, 4) should succeed for 16-slot pool");
        // Range = 4 slots × 1024 B = 4096 B.
        assert_eq!(desc.len, 4 * 1024);
        assert!(!desc.ptr.is_null());
    }

    /// §172.12.3.1 — `slice_range` with `count == 0` returns `None`
    /// (no-op short-circuit).
    #[test]
    fn payload_pool_slice_range_zero_count_returns_none() {
        let pool = PayloadPool::new(
            PayloadPoolConfig {
                slot_count: 4,
                slot_size: 1024,
                slot_count_max: 16,
                huge_pages: Toggle::Disable,
                mlock_pool: Toggle::Disable,
                ..Default::default()
            },
            &KernelCapabilities::default(),
        )
        .expect("test pool valid");
        assert!(pool.slice_range(0, 0).is_none());
    }

    /// §172.12.3.1 (E orthogonal review E5-H1 cure) — `MultiTierPool::new`
    /// returns typed `SlotCountTooLarge` when an operator sets
    /// `slot_count_max >= POOL_RAW_SLOT_LIMIT`. Pre-cure (no validate gate),
    /// this fell through to the per-tier PayloadPool::new which returned
    /// an opaque `io::Error::other("validate failed")` wrapped in
    /// `MultiTierPoolBuildError::TierAlloc`. Sister-shape with the existing
    /// slot_count_initial typed-error test.
    #[test]
    fn multi_tier_pool_rejects_slot_count_max_exceeding_pool_raw_slot_limit() {
        use crate::base::pool_multi_tier::{
            MultiTierPool, MultiTierPoolBuildError, MultiTierPoolConfig, MultiTierPoolError,
            PoolTier,
        };
        let cfg = MultiTierPoolConfig {
            tiers: smallvec![PoolTier {
                slot_size: 1024,
                slot_count_initial: 4,
                slot_count_min: 4,
                slot_count_max: POOL_RAW_SLOT_LIMIT, // F2 encoding ceiling (2^29)
                huge_backing: Toggle::Disable,
                numa_bind: None,
            }],
            ..Default::default()
        };
        let err = MultiTierPool::new(cfg, &KernelCapabilities::default())
            .expect_err("slot_count_max >= POOL_RAW_SLOT_LIMIT must fail typed");
        match err {
            MultiTierPoolBuildError::Config(MultiTierPoolError::SlotCountTooLarge {
                idx,
                slot_count,
            }) => {
                assert_eq!(idx, 0);
                assert_eq!(slot_count, POOL_RAW_SLOT_LIMIT);
            }
            other => panic!("expected SlotCountTooLarge typed err, got {other:?}"),
        }
    }

    /// §172.12.3.1 — `slice_range` with out-of-bounds range returns `None`.
    #[test]
    fn payload_pool_slice_range_oob_returns_none() {
        let pool = PayloadPool::new(
            PayloadPoolConfig {
                slot_count: 4,
                slot_size: 1024,
                slot_count_max: 16,
                huge_pages: Toggle::Disable,
                mlock_pool: Toggle::Disable,
                ..Default::default()
            },
            &KernelCapabilities::default(),
        )
        .expect("test pool valid");
        // Pool effective_max = 16 ; start=8 + count=10 = 18 > 16 → OOB.
        assert!(pool.slice_range(8, 10).is_none());
    }

    /// §172.12.3.1 (B+C review H1.A5) — `slice_range` exact-boundary case
    /// at `start_slot = effective_max - 1, count = 1` returns a valid
    /// single-slot SliceDesc.
    #[test]
    fn payload_pool_slice_range_single_slot_at_boundary() {
        let pool = PayloadPool::new(
            PayloadPoolConfig {
                slot_count: 4,
                slot_size: 1024,
                slot_count_max: 16,
                huge_pages: Toggle::Disable,
                mlock_pool: Toggle::Disable,
                ..Default::default()
            },
            &KernelCapabilities::default(),
        )
        .expect("test pool valid");
        // Last slot at effective_max-1 = 15.
        let desc = pool
            .slice_range(15, 1)
            .expect("slice_range(15, 1) at boundary should succeed");
        assert_eq!(desc.len, 1024);
        assert!(!desc.ptr.is_null());
    }

    /// §172.12.3.1 (B+C review H1.A5) — `slice_range` full-pool range
    /// `(0, effective_max)` returns the entire backing slice.
    #[test]
    fn payload_pool_slice_range_full_pool() {
        let pool = PayloadPool::new(
            PayloadPoolConfig {
                slot_count: 4,
                slot_size: 1024,
                slot_count_max: 16,
                huge_pages: Toggle::Disable,
                mlock_pool: Toggle::Disable,
                ..Default::default()
            },
            &KernelCapabilities::default(),
        )
        .expect("test pool valid");
        let desc = pool
            .slice_range(0, 16)
            .expect("slice_range(0, 16) full-pool should succeed");
        assert_eq!(desc.len, 16 * 1024);
    }

    /// §172.12.3.1 (B+C review H2.A5 + R11-L2 cure : prevent
    /// `doc_quote_line_without_marker` clippy regression by quoting the
    /// expression inline) — `slot_count = 0` + `slot_count_max > 0`
    /// configuration : pool starts with EMPTY free queue ; checkouts
    /// always Exhausted ; grow_tier (§172.12.3.2) needed to activate any
    /// slots. Validates that the Strategy A degenerate boot case works.
    #[test]
    fn payload_pool_initial_zero_slots_with_max_headroom_starts_empty() {
        let pool = PayloadPool::new(
            PayloadPoolConfig {
                slot_count: 0, // boot with NO active slots
                slot_size: 1024,
                slot_count_max: 16, // 16 slots reserved as headroom
                huge_pages: Toggle::Disable,
                mlock_pool: Toggle::Disable,
                ..Default::default()
            },
            &KernelCapabilities::default(),
        )
        .expect("test pool with slot_count=0 + slot_count_max=16 valid");
        // Free queue is empty at boot (no slots activated yet).
        assert_eq!(pool.available_slots(), 0);
        // current_slots = config.slot_count = 0.
        assert_eq!(pool.current_slots.load(Ordering::Acquire), 0);
        // slots metadata array still sized at effective_max = 16.
        assert_eq!(pool.slots.len(), 16);
        // Backing is also sized at effective_max × slot_size = 16 KB.
        let backings: Vec<(*mut u8, usize, bool)> = pool.backings_iter().collect();
        assert_eq!(backings[0].1, 16 * 1024);
    }

    /// §172.12.3.1 (B+C review B1.A1 cure verification) —
    /// `MultiTierPool::new` propagates `slot_count_max` from `PoolTier`
    /// into the per-tier `PayloadPoolConfig`. Pre-cure, this was dropped
    /// silently ; post-cure, the per-tier pool's effective_max reflects
    /// the operator-configured ceiling.
    #[test]
    fn multi_tier_pool_propagates_slot_count_max_from_pool_tier_to_payload_pool_config() {
        use crate::base::pool_multi_tier::{MultiTierPool, MultiTierPoolConfig, PoolTier};
        let cfg = MultiTierPoolConfig {
            tiers: smallvec![
                PoolTier {
                    slot_size: 1024,
                    slot_count_initial: 4,
                    slot_count_min: 4,
                    slot_count_max: 32, // Strategy A : 8× headroom on tier 0
                    huge_backing: Toggle::Disable,
                    numa_bind: None,
                },
                PoolTier {
                    slot_size: 4096,
                    slot_count_initial: 2,
                    slot_count_min: 2,
                    slot_count_max: 8, // Strategy A : 4× headroom on tier 1
                    huge_backing: Toggle::Disable,
                    numa_bind: None,
                },
            ],
            ..Default::default()
        };
        let pool = MultiTierPool::new(cfg, &KernelCapabilities::default())
            .expect("MultiTierPool::new with per-tier slot_count_max valid");
        let t0 = pool.tier(0);
        let t1 = pool.tier(1);
        // Tier 0 : slot_count_max=32 propagated → slots array sized at 32.
        assert_eq!(t0.slots.len(), 32);
        // Tier 1 : slot_count_max=8 propagated.
        assert_eq!(t1.slots.len(), 8);
        // Initial soft cap = slot_count_initial.
        assert_eq!(t0.current_slots.load(Ordering::Acquire), 4);
        assert_eq!(t1.current_slots.load(Ordering::Acquire), 2);
    }

    /// §172.12.3.1 (B+C review B1.A3 cure verification) — validate()
    /// rejects Strategy A headroom + mlock_pool=Force combination unless
    /// huge_pages=Force. Without the gate, the operator would silently
    /// force-pin the full headroom VSZ at boot.
    #[test]
    fn payload_pool_config_validate_rejects_strategy_a_with_force_mlock_demand_paged() {
        let cfg = PayloadPoolConfig {
            slot_count: 4,
            slot_size: 1024,
            slot_count_max: 16,
            huge_pages: Toggle::Auto, // not Force
            mlock_pool: Toggle::Force,
            ..Default::default()
        };
        let err = cfg
            .validate()
            .expect_err("Force-mlock + Strategy A headroom + Auto huge must Err");
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
        assert!(
            err.to_string().contains("force-pin"),
            "error mentions force-pin ; got: {err}"
        );
    }

    /// §172.12.3.1 (R1-D2 cure : rename + accurate doc) — validate()
    /// REJECTS Strategy A headroom + mlock_pool=Force + huge_pages=Force
    /// via the PRE-EXISTING mlock×huge matrix check ("config bug — mlock
    /// no-op on kernel-pinned huge pages") which fires BEFORE the new
    /// B1.A3 Strategy A gate. This test verifies the earlier check still
    /// catches the combination after the Strategy A gate was added.
    #[test]
    fn payload_pool_config_validate_force_mlock_force_huge_rejected_by_earlier_check() {
        let cfg = PayloadPoolConfig {
            slot_count: 4,
            slot_size: 2_097_152, // 2 MiB per slot for huge_pages eligibility
            slot_count_max: 16,
            huge_pages: Toggle::Force,
            mlock_pool: Toggle::Force,
            ..Default::default()
        };
        let err = cfg
            .validate()
            .expect_err("huge=Force+mlock=Force rejected by earlier check");
        assert!(
            err.to_string().contains("mlock_pool=Force"),
            "earlier check fires first ; got: {err}"
        );
    }

    /// §172.12.3.1 (R6-D4 cure) — `push_backing_iovecs` Strategy A
    /// invariant : iterates only `[0..current_slots)` (NOT the full
    /// `effective_max` headroom) to avoid kernel `pin_user_pages` eager-
    /// faulting at boot register. Verifies the bonus discovery from
    /// B+C fix-batch 1.
    #[test]
    fn payload_pool_push_backing_iovecs_strategy_a_iterates_current_slots_only() {
        let pool = PayloadPool::new(
            PayloadPoolConfig {
                slot_count: 4,
                slot_size: 1024,
                slot_count_max: 16,
                huge_pages: Toggle::Disable,
                mlock_pool: Toggle::Disable,
                ..Default::default()
            },
            &KernelCapabilities::default(),
        )
        .expect("test pool with slot_count=4 + slot_count_max=16 valid");
        let mut iovecs: Vec<libc::iovec> = Vec::new();
        pool.push_backing_iovecs(&mut iovecs);
        assert_eq!(
            iovecs.len(),
            4,
            "push_backing_iovecs must iterate only [0..current_slots), NOT [0..effective_max)"
        );
    }

    /// §172.12.3.1 (R6-D5 cure) — `push_backing_iovecs` edge case :
    /// `current_slots == 0` after a hypothetical full shrink ; pushes
    /// zero iovecs.
    #[test]
    fn payload_pool_push_backing_iovecs_zero_current_slots_pushes_nothing() {
        let pool = PayloadPool::new(
            PayloadPoolConfig {
                slot_count: 4,
                slot_size: 1024,
                slot_count_max: 16,
                huge_pages: Toggle::Disable,
                mlock_pool: Toggle::Disable,
                ..Default::default()
            },
            &KernelCapabilities::default(),
        )
        .expect("test pool valid");
        pool.current_slots.store(0, Ordering::Release);
        let mut iovecs: Vec<libc::iovec> = Vec::new();
        pool.push_backing_iovecs(&mut iovecs);
        assert!(
            iovecs.is_empty(),
            "current_slots=0 must push zero iovecs (cold shrink-to-zero case)"
        );
    }

    /// §172.12.3.1 (R1-D2 cure : new test for the gap) — validate()
    /// ACCEPTS the canonical HFT/determinism pattern
    /// `mlock_pool=Auto + huge_pages=Force` + Strategy A headroom.
    /// `Auto` mlock degrades to no-op on HugeTLB (matrix Auto+HugePage =
    /// skip, kernel-pinned by construction). Strategy A headroom is OK
    /// because the headroom is HugeTLB-pinned by the huge_pages=Force
    /// kernel allocation, not by mlock.
    #[test]
    fn payload_pool_config_validate_accepts_strategy_a_with_auto_mlock_and_force_huge() {
        let cfg = PayloadPoolConfig {
            slot_count: 4,
            slot_size: 2_097_152, // 2 MiB per slot for huge_pages eligibility
            slot_count_max: 16,
            huge_pages: Toggle::Force,
            mlock_pool: Toggle::Auto, // matrix Auto + HugePage = skip
            ..Default::default()
        };
        assert!(
            cfg.validate().is_ok(),
            "canonical HFT pattern (Auto+Force+Strategy A) must validate"
        );
    }

    // ───────────────────────────────────────────────────────────────────
    // §172.12.3.2 Grow/Shrink core — chunk D tests
    // ───────────────────────────────────────────────────────────────────
    #[cfg(target_os = "linux")]
    mod grow_shrink_172_12_3_2 {
        use super::*;
        use crate::base::pool_multi_tier::{MultiTierPoolConfig, PoolTier};
        use crate::io::config::UringCoreConfig;
        use crate::io::linux_uring::{UringCore, MIN_IO_URING_ENTRIES};
        use crate::io::stats::IoStats;

        /// Strategy A 2-tier test pool : small (tier 0, NON-last) + large
        /// (tier 1, last). Demand-paged, no mlock (test-friendly).
        fn sa_pool(
            small_count: u32,
            small_max: u32,
            large_count: u32,
            large_max: u32,
        ) -> TieredPayloadPool {
            TieredPayloadPool::new(
                PayloadPoolConfig {
                    slot_count: small_count as usize,
                    slot_size: 64,
                    slot_count_max: small_max,
                    huge_pages: Toggle::Disable,
                    mlock_pool: Toggle::Disable,
                    ..Default::default()
                },
                PayloadPoolConfig {
                    slot_count: large_count as usize,
                    slot_size: 1024,
                    slot_count_max: large_max,
                    huge_pages: Toggle::Disable,
                    mlock_pool: Toggle::Disable,
                    ..Default::default()
                },
                &KernelCapabilities::default(),
            )
            .expect("Strategy A test pool valid")
        }

        fn gs_core() -> UringCore {
            UringCore::new(&UringCoreConfig {
                sq_entries: MIN_IO_URING_ENTRIES,
                ..UringCoreConfig::default()
            })
            .expect("test UringCore")
        }

        // ── Pure-logic helpers (no io_uring core) ───────────────────────

        #[test]
        fn effective_max_slots_reflects_strategy_a_ceiling() {
            let pool = sa_pool(4, 16, 2, 8);
            assert_eq!(pool.tier(0).effective_max_slots(), 16);
            assert_eq!(pool.tier(1).effective_max_slots(), 8);
        }

        #[test]
        fn effective_max_slots_equals_slot_count_in_legacy_mode() {
            // slot_count_max == 0 → effective_max = slot_count.
            let pool = sa_pool(4, 0, 2, 0);
            assert_eq!(pool.tier(0).effective_max_slots(), 4);
            assert_eq!(pool.tier(1).effective_max_slots(), 2);
        }

        #[test]
        fn activate_slots_pushes_range_into_free_queue() {
            let pool = sa_pool(4, 16, 2, 8);
            assert_eq!(pool.tier(0).available_slots(), 4);
            pool.tier(0).activate_slots(4, 8);
            assert_eq!(
                pool.tier(0).available_slots(),
                8,
                "4 boot slots + 4 activated = 8 free"
            );
        }

        #[test]
        fn purge_retiring_from_queue_drops_indices_at_or_above_new_count() {
            let pool = sa_pool(4, 16, 2, 8);
            // Boot queue holds {0,1,2,3}. Purge >= 2 → keeps {0,1}.
            pool.tier(0).purge_retiring_from_queue(2);
            assert_eq!(pool.tier(0).available_slots(), 2);
        }

        #[test]
        fn purge_retiring_keeps_all_when_new_count_above_max_index() {
            let pool = sa_pool(4, 16, 2, 8);
            pool.tier(0).purge_retiring_from_queue(4); // all indices < 4 kept
            assert_eq!(pool.tier(0).available_slots(), 4);
        }

        #[test]
        fn push_active_iovecs_range_emits_one_iovec_per_slot() {
            let pool = sa_pool(4, 16, 2, 8);
            let mut out: Vec<libc::iovec> = Vec::new();
            pool.tier(0).push_active_iovecs_range(0, 4, &mut out);
            assert_eq!(out.len(), 4);
            for iov in &out {
                assert_eq!(iov.iov_len, 64, "small tier slot_size");
                assert!(!iov.iov_base.is_null());
            }
        }

        #[test]
        fn rebuild_prefix_sum_publishes_base_buf_index() {
            // MultiTierPool::new path : 3 tiers, current_slots = initial.
            let mut cfg = MultiTierPoolConfig::default();
            cfg.tiers.push(PoolTier {
                slot_size: 2048,
                slot_count_initial: 16,
                slot_count_min: 4,
                slot_count_max: 64,
                huge_backing: Toggle::Disable,
                ..Default::default()
            });
            cfg.tiers.push(PoolTier {
                slot_size: 16384,
                slot_count_initial: 8,
                slot_count_min: 2,
                slot_count_max: 32,
                huge_backing: Toggle::Disable,
                ..Default::default()
            });
            let mtp = MultiTierPool::new(cfg, &KernelCapabilities::default()).expect("mtp");
            mtp.rebuild_prefix_sum();
            assert_eq!(mtp.tier(0).base_buf_index.load(Ordering::Acquire), 0);
            assert_eq!(
                mtp.tier(1).base_buf_index.load(Ordering::Acquire),
                16,
                "tier 1 offset = tier 0 current_slots (16)"
            );
        }

        #[test]
        fn tier_floor_returns_slot_count_min_on_new_path() {
            let mut cfg = MultiTierPoolConfig::default();
            cfg.tiers.push(PoolTier {
                slot_size: 2048,
                slot_count_initial: 16,
                slot_count_min: 5,
                slot_count_max: 64,
                huge_backing: Toggle::Disable,
                ..Default::default()
            });
            let mtp = MultiTierPool::new(cfg, &KernelCapabilities::default()).expect("mtp");
            assert_eq!(mtp.tier_floor(0), 5);
            assert_eq!(mtp.tier_floor(99), 0, "OOB tier_id → 0");
        }

        #[test]
        fn tier_floor_zero_on_from_pools_path() {
            // TieredPayloadPool::new → from_pools → no PoolTier floors → 0.
            let small = PayloadPool::new(
                PayloadPoolConfig {
                    slot_count: 4,
                    slot_size: 64,
                    huge_pages: Toggle::Disable,
                    mlock_pool: Toggle::Disable,
                    ..Default::default()
                },
                &KernelCapabilities::default(),
            )
            .expect("small");
            let large = PayloadPool::new(
                PayloadPoolConfig {
                    slot_count: 2,
                    slot_size: 1024,
                    huge_pages: Toggle::Disable,
                    mlock_pool: Toggle::Disable,
                    ..Default::default()
                },
                &KernelCapabilities::default(),
            )
            .expect("large");
            let tiers: SmallVec<[PayloadPool; 8]> = smallvec![small, large];
            let mtp = MultiTierPool::from_pools(tiers).expect("from_pools");
            assert_eq!(mtp.tier_floor(0), 0);
            assert_eq!(mtp.tier_floor(1), 0);
        }

        #[test]
        fn try_checkout_raw_gate_rejects_retiring_slots() {
            let pool = sa_pool(4, 16, 2, 8);
            let tier = pool.tier(0);
            // Mark slots [2..4) retiring : only slots 0,1 should be handed out.
            tier.retiring_start.store(2, Ordering::Release);
            let a = tier.try_checkout_raw().expect("slot 0");
            let b = tier.try_checkout_raw().expect("slot 1");
            assert!(
                a.slot_idx < 2 && b.slot_idx < 2,
                "handed-out slots < retiring_start"
            );
            // Queue still has {2,3} but both are retiring → rejected.
            assert!(
                matches!(tier.try_checkout_raw(), Err(PoolError::Exhausted)),
                "retiring slots are gated out"
            );
        }

        #[test]
        fn try_checkout_raw_gate_rejects_beyond_current_slots() {
            let pool = sa_pool(4, 16, 2, 8);
            let tier = pool.tier(0);
            // Simulate a leaked beyond-cap slot in the queue (defense-in-depth
            // backstop : current_slots gate drains it even with no shrink).
            tier.current_slots.store(2, Ordering::Release);
            let _ = tier.try_checkout_raw().expect("slot 0");
            let _ = tier.try_checkout_raw().expect("slot 1");
            assert!(
                matches!(tier.try_checkout_raw(), Err(PoolError::Exhausted)),
                "slot_idx >= current_slots (2) gated out"
            );
        }

        #[test]
        fn try_checkout_raw_normal_path_ungated_in_steady_state() {
            let pool = sa_pool(4, 16, 2, 8);
            let tier = pool.tier(0);
            // Steady state : retiring_start = u32::MAX, current_slots = 4.
            assert_eq!(tier.retiring_start.load(Ordering::Acquire), u32::MAX);
            for _ in 0..4 {
                assert!(tier.try_checkout_raw().is_ok());
            }
            assert!(matches!(tier.try_checkout_raw(), Err(PoolError::Exhausted)));
        }

        // ── Integration (real io_uring core) ────────────────────────────

        #[test]
        fn grow_tier_full_re_register_raises_cap_and_bumps_stats() {
            let pool = sa_pool(4, 16, 2, 8);
            let mut core = gs_core();
            let stats = IoStats::default();
            pool.grow_tier(0, 8, &mut core, &stats).expect("grow ok");
            assert_eq!(pool.tier(0).current_slots.load(Ordering::Acquire), 8);
            assert_eq!(pool.small_available(), 8, "4 boot + 4 activated free");
            // Full re-register : table = 8 (small) + 2 (large) = 10.
            assert_eq!(core.registered_buffer_count(), 10);
            assert_eq!(stats.pool_grow_events.load(Ordering::Relaxed), 1);
            assert_eq!(stats.pool_tier_current_slots[0].load(Ordering::Relaxed), 8);
        }

        #[test]
        fn grow_tier_clamps_to_effective_max() {
            let pool = sa_pool(4, 16, 2, 8);
            let mut core = gs_core();
            let stats = IoStats::default();
            pool.grow_tier(0, 100, &mut core, &stats).expect("grow ok");
            assert_eq!(
                pool.tier(0).current_slots.load(Ordering::Acquire),
                16,
                "clamped to slot_count_max"
            );
        }

        #[test]
        fn grow_tier_noop_when_target_at_or_below_current() {
            let pool = sa_pool(4, 16, 2, 8);
            let mut core = gs_core();
            let stats = IoStats::default();
            pool.grow_tier(0, 4, &mut core, &stats).expect("noop ok");
            pool.grow_tier(0, 2, &mut core, &stats).expect("noop ok");
            assert_eq!(pool.tier(0).current_slots.load(Ordering::Acquire), 4);
            assert_eq!(stats.pool_grow_events.load(Ordering::Relaxed), 0);
        }

        #[test]
        fn grow_tier_oob_tier_id_is_noop() {
            let pool = sa_pool(4, 16, 2, 8);
            let mut core = gs_core();
            let stats = IoStats::default();
            pool.grow_tier(99, 8, &mut core, &stats).expect("oob noop");
            assert_eq!(stats.pool_grow_events.load(Ordering::Relaxed), 0);
        }

        #[test]
        fn grow_tier_succeeds_without_madv_populate_write_cap() {
            let pool = sa_pool(4, 16, 2, 8);
            let mut core = gs_core();
            // Force the cap off : grow must still work (lazy fault fallback).
            let mut caps = (**core.caps()).clone();
            caps.has_madv_populate_write = false;
            core.caps = std::sync::Arc::new(caps);
            let stats = IoStats::default();
            pool.grow_tier(0, 8, &mut core, &stats)
                .expect("grow ok without cap");
            assert_eq!(pool.tier(0).current_slots.load(Ordering::Acquire), 8);
        }

        #[test]
        fn shrink_tier_lowers_cap_and_bumps_stats() {
            let pool = sa_pool(4, 16, 2, 8);
            let mut core = gs_core();
            let stats = IoStats::default();
            // Shrink tier 0 (NON-last) → full re-register.
            pool.shrink_tier(0, 2, &mut core, &stats)
                .expect("shrink ok");
            assert_eq!(pool.tier(0).current_slots.load(Ordering::Acquire), 2);
            assert_eq!(pool.small_available(), 2, "queue purged to {{0,1}}");
            assert_eq!(core.registered_buffer_count(), 4, "2 small + 2 large");
            assert_eq!(stats.pool_shrink_events.load(Ordering::Relaxed), 1);
            assert_eq!(stats.pool_tier_current_slots[0].load(Ordering::Relaxed), 2);
            assert_eq!(
                pool.tier(0).retiring_start.load(Ordering::Acquire),
                u32::MAX,
                "retiring marker cleared on success"
            );
        }

        #[test]
        fn shrink_tier_wouldblock_when_retiring_slot_held_then_retry_succeeds() {
            let pool = sa_pool(4, 16, 2, 8);
            let mut core = gs_core();
            let stats = IoStats::default();
            // Hold all 4 small slots → slots 2,3 (retiring range) are leased.
            let held: Vec<_> = (0..4)
                .map(|_| pool.try_checkout(32).expect("checkout small"))
                .collect();
            let err = pool.shrink_tier(0, 2, &mut core, &stats).unwrap_err();
            assert_eq!(err.kind(), std::io::ErrorKind::WouldBlock);
            assert_eq!(
                stats.pool_shrink_wouldblock_retries.load(Ordering::Relaxed),
                1
            );
            assert_eq!(
                pool.tier(0).current_slots.load(Ordering::Acquire),
                4,
                "cap unchanged on WouldBlock"
            );
            // Release the leases, retry → now all retiring slots are released.
            drop(held);
            pool.shrink_tier(0, 2, &mut core, &stats).expect("retry ok");
            assert_eq!(pool.tier(0).current_slots.load(Ordering::Acquire), 2);
            assert_eq!(stats.pool_shrink_events.load(Ordering::Relaxed), 1);
        }

        #[test]
        fn shrink_tier_noop_when_target_at_or_above_current() {
            let pool = sa_pool(4, 16, 2, 8);
            let mut core = gs_core();
            let stats = IoStats::default();
            pool.shrink_tier(0, 4, &mut core, &stats).expect("noop");
            pool.shrink_tier(0, 9, &mut core, &stats).expect("noop");
            assert_eq!(pool.tier(0).current_slots.load(Ordering::Acquire), 4);
            assert_eq!(stats.pool_shrink_events.load(Ordering::Relaxed), 0);
        }

        #[test]
        fn shrink_tier_oob_tier_id_is_noop() {
            let pool = sa_pool(4, 16, 2, 8);
            let mut core = gs_core();
            let stats = IoStats::default();
            pool.shrink_tier(99, 1, &mut core, &stats)
                .expect("oob noop");
            assert_eq!(stats.pool_shrink_events.load(Ordering::Relaxed), 0);
        }

        #[test]
        fn grow_then_shrink_round_trip_tier0() {
            let pool = sa_pool(4, 16, 2, 8);
            let mut core = gs_core();
            let stats = IoStats::default();
            pool.grow_tier(0, 12, &mut core, &stats).expect("grow");
            assert_eq!(pool.tier(0).current_slots.load(Ordering::Acquire), 12);
            pool.shrink_tier(0, 6, &mut core, &stats).expect("shrink");
            assert_eq!(pool.tier(0).current_slots.load(Ordering::Acquire), 6);
            assert_eq!(stats.pool_grow_events.load(Ordering::Relaxed), 1);
            assert_eq!(stats.pool_shrink_events.load(Ordering::Relaxed), 1);
        }

        #[test]
        fn last_tier_shrink_uses_partial_remove_then_regrow_partial_append() {
            // Exercises the register_buffers_update_remove + _update partial
            // fast paths on the LAST tier. Observable proof : after a partial
            // REMOVE the kernel table size (registered_buffer_count) is
            // UNCHANGED (a full re-register would have shrunk it).
            let pool = sa_pool(4, 16, 2, 8);
            let mut core = gs_core();
            let stats = IoStats::default();
            // 1. Grow the LAST tier (full re-register) → table = 4 + 6 = 10.
            pool.grow_tier(1, 6, &mut core, &stats).expect("grow large");
            assert_eq!(core.registered_buffer_count(), 10);
            // 2. Shrink the LAST tier → partial REMOVE-null tail. Table size
            //    stays 10 (proves the partial path, not full re-register).
            pool.shrink_tier(1, 2, &mut core, &stats)
                .expect("shrink large");
            assert_eq!(pool.tier(1).current_slots.load(Ordering::Acquire), 2);
            assert_eq!(
                core.registered_buffer_count(),
                10,
                "REMOVE leaves table size unchanged (partial path taken)"
            );
            // 3. Regrow the LAST tier → partial append re-fills the nulled slots.
            pool.grow_tier(1, 6, &mut core, &stats)
                .expect("regrow large");
            assert_eq!(pool.tier(1).current_slots.load(Ordering::Acquire), 6);
            assert_eq!(core.registered_buffer_count(), 10);
        }

        #[test]
        fn grow_non_last_tier_shifts_subsequent_base_buf_index() {
            let pool = sa_pool(4, 16, 2, 8);
            let mut core = gs_core();
            let stats = IoStats::default();
            // Boot : tier 1 offset = tier 0 current (4).
            pool.grow_tier(0, 10, &mut core, &stats)
                .expect("grow small");
            // Growing tier 0 to 10 shifts tier 1's base_buf_index to 10.
            assert_eq!(
                pool.tier(1).base_buf_index.load(Ordering::Acquire),
                10,
                "non-last grow shifts subsequent tier offset"
            );
        }

        #[test]
        fn scratch_reused_across_repeated_grow_shrink_without_panic() {
            let pool = sa_pool(4, 16, 2, 8);
            let mut core = gs_core();
            let stats = IoStats::default();
            for _ in 0..5 {
                pool.grow_tier(0, 16, &mut core, &stats).expect("grow");
                pool.shrink_tier(0, 4, &mut core, &stats).expect("shrink");
            }
            assert_eq!(pool.tier(0).current_slots.load(Ordering::Acquire), 4);
            assert_eq!(stats.pool_grow_events.load(Ordering::Relaxed), 5);
            assert_eq!(stats.pool_shrink_events.load(Ordering::Relaxed), 5);
        }

        #[test]
        fn checkout_works_after_grow_activates_new_slots() {
            let pool = sa_pool(2, 16, 2, 8);
            let mut core = gs_core();
            let stats = IoStats::default();
            // Boot small cap = 2 ; exhaust it.
            let _a = pool.try_checkout(32).expect("slot 0");
            let _b = pool.try_checkout(32).expect("slot 1");
            assert!(pool.try_checkout(32).is_err(), "small exhausted at cap 2");
            // Grow → new slots become checkout-able.
            pool.grow_tier(0, 6, &mut core, &stats).expect("grow");
            assert!(
                pool.try_checkout(32).is_ok(),
                "checkout succeeds after grow activated new slots"
            );
        }

        /// §172.12.3.2 CRITICAL (B+C review) — std-thread stress test of the
        /// ONE genuinely cross-thread interleaving : `release_shard_ref` on a
        /// handler thread racing `shrink_tier` on the shard thread. Validates
        /// that the `all_retiring_released` gate makes `shrink_tier` block
        /// (`WouldBlock`) while retiring slots hold live cross-thread leases —
        /// so it never reaches the deregister / `MADV_FREE` step with a live
        /// lease — then completes once they are released, AND that the
        /// post-shrink `current_slots` checkout gate never hands out a retiring
        /// slot (raw index `>= new_count`) even if a concurrent release
        /// recycled one into the queue. Best-effort interleaving (the OS may
        /// schedule the releaser early — the assertions hold either way).
        /// `loom` is N/A (the free queue is a `crossbeam` `ArrayQueue` on `std`
        /// atomics, outside loom's model — see `all_retiring_released`
        /// rustdoc) ; this is the strongest applicable check, sister-shape with
        /// the existing pool stress tests. A post-shrink survivor checkout is
        /// written + read back to confirm surviving slots stay usable.
        #[test]
        fn shrink_races_cross_thread_release_no_uaf() {
            let pool = std::sync::Arc::new(sa_pool(8, 8, 2, 8));
            let mut core = gs_core();
            let stats = IoStats::default();
            // Checkout + commit all 8 small slots → 8 live single-shard leases.
            let mut leases = Vec::with_capacity(8);
            for _ in 0..8 {
                let r = pool.try_checkout(32).expect("checkout small");
                leases.push(r.commit(16));
            }
            // Release every lease from a DIFFERENT thread (cross-thread).
            let pool_releaser = std::sync::Arc::clone(&pool);
            let releaser = std::thread::spawn(move || {
                for lease in leases {
                    let _ = pool_releaser.release_shard_ref(lease);
                }
            });
            // Shard thread : shrink tier 0 to 4, retrying on WouldBlock until
            // the releaser frees the retiring slots [4..8).
            let mut attempts = 0u32;
            loop {
                match pool.shrink_tier(0, 4, &mut core, &stats) {
                    Ok(()) => break,
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        attempts += 1;
                        assert!(attempts < 10_000_000, "shrink never converged");
                        std::thread::yield_now();
                    }
                    Err(e) => panic!("unexpected shrink error: {e}"),
                }
            }
            releaser.join().expect("releaser thread");
            assert_eq!(pool.tier(0).current_slots.load(Ordering::Acquire), 4);
            // Post-shrink : checkouts must NEVER hand out a retiring slot
            // (raw index >= 4), even if a concurrent release recycled one back
            // into the queue — the current_slots gate drains them.
            for _ in 0..8 {
                if let Ok(r) = pool.try_checkout(32) {
                    let (raw, _tier) = decode_pool_tier(r.slot_idx);
                    assert!(raw < 4, "checkout handed out retiring slot {raw} (>= 4)");
                }
            }
            // A surviving slot stays usable after the shrink : write + read-back
            // round-trip via the lease (no corruption from the re-register /
            // MADV_FREE of the retired range).
            let res = pool.try_checkout(32);
            if let Ok(r) = res {
                let lease = r.commit(5);
                let guard = pool.try_read(lease).expect("read survivor slot");
                assert_eq!(guard.as_ref().len(), 5, "committed len round-trips");
            }
        }

        // ── §172.12.3.3 — boot base_buf_index seed + read accessors ─────

        #[test]
        fn base_buf_index_seeded_at_boot_without_explicit_rebuild() {
            // MultiTierPool::new / from_pools seed `base_buf_index` at boot via
            // `rebuild_prefix_sum` (§172.12.3.3) so the migrated `submit_slot`
            // hot path reads correct offsets from tick 0 — NO explicit rebuild
            // call here.
            let pool = sa_pool(4, 16, 2, 8);
            assert_eq!(
                pool.tier(0).base_buf_index.load(Ordering::Acquire),
                0,
                "tier 0 base = 0"
            );
            assert_eq!(
                pool.tier(1).base_buf_index.load(Ordering::Acquire),
                4,
                "tier 1 base = tier 0 boot slot_count (4)"
            );
        }

        #[cfg(feature = "pool-adaptive")]
        #[test]
        fn tier_accessors_reflect_strategy_a() {
            let pool = sa_pool(4, 16, 2, 8);
            assert_eq!(pool.tier_current_slots(0), 4);
            assert_eq!(pool.tier_ceiling(0), 16);
            assert_eq!(pool.tier_current_slots(1), 2);
            assert_eq!(pool.tier_ceiling(1), 8);
            // `from_pools` path leaves the floor 0 (no PoolTier slice).
            assert_eq!(pool.tier_floor(0), 0);
            // OOB tier_id → 0 (defensive — the controller iterates in-range).
            assert_eq!(pool.tier_current_slots(99), 0);
            assert_eq!(pool.tier_ceiling(99), 0);
            assert_eq!(pool.tier_in_use_slots(99), 0);
        }

        #[cfg(feature = "pool-adaptive")]
        #[test]
        fn tier_in_use_slots_tracks_checkouts() {
            let pool = sa_pool(4, 16, 2, 8);
            assert_eq!(pool.tier_in_use_slots(0), 0, "fresh pool : nothing in use");
            let held: Vec<_> = (0..3)
                .map(|_| pool.try_checkout(32).expect("checkout small"))
                .collect();
            assert_eq!(pool.tier_in_use_slots(0), 3, "3 leased → in_use 3");
            drop(held);
            assert_eq!(pool.tier_in_use_slots(0), 0, "leases dropped → in_use 0");
        }

        // ── §172.12.3.4 — /proc/self/smaps RSS visibility ───────────────
        //
        // The §172.12.3.2 grow/shrink integration tests above assert the
        // logical effect (cap, queue, kernel-table size). These two tests
        // assert the *memory* effect of the `madvise` calls that grow/shrink
        // issue on the Strategy A demand-paged backing :
        //   - grow → the activated range becomes resident (eagerly committed by
        //     `MADV_POPULATE_WRITE`, reinforced by the io_uring register pin),
        //     observable as a per-VMA RSS bump in `/proc/self/smaps`.
        //   - shrink → `MADV_FREE` marks the retired range reclaimable
        //     (lazily — `LazyFree` in smaps), and the mapping PERSISTS (the
        //     Strategy A backing is never `munmap`-ed ; only the soft cap
        //     moves). This is the "MADV_FREE ≠ munmap" invariant.
        //
        // Skip-when-unsupported (sister-shape with the `psi.rs`
        // real-`/proc/pressure/memory` read test) : the GROW test early-returns
        // if the backing VMA is absent at its baseline read. The SHRINK test
        // instead REQUIRES the VMA present (it `expect`s, not skips — a missing
        // VMA after shrink IS its `MADV_FREE ≠ munmap` failure), and gates only
        // its `LazyFree` assertion on `has_madv_populate_write` (kernel 5.14+,
        // probed by `UringCore::new`) + the `LazyFree` smaps field (kernel
        // 4.12+). The GROW test runs its RSS-bump assertion UNCONDITIONALLY —
        // the `register_buffers` pin commits the activated range on every §172
        // kernel (5.5+), independent of the MADV cap (see its inline note).
        #[cfg(feature = "pool-adaptive")]
        mod smaps_172_12_3_4 {
            use std::sync::Mutex;

            use super::gs_core;
            use crate::base::pool::{PayloadPoolConfig, TieredPayloadPool};
            use crate::io::config::Toggle;
            use crate::io::linux_uring::capabilities::KernelCapabilities;
            use crate::io::stats::IoStats;

            /// Serialize the two smaps tests against EACH OTHER. Both map a
            /// multi-MiB anonymous tier-1 backing, and the kernel MERGES two
            /// adjacent same-prot anonymous mappings into one VMA — so
            /// `smaps_vma_for(base)` would read the merged aggregate `Rss` /
            /// `LazyFree`, contaminated by the other test if they ran
            /// concurrently (default `cargo test` is multi-threaded). The guard
            /// is acquired FIRST in each test (so it drops LAST, after the pool
            /// — the backing is `munmap`-ed before the next test maps), leaving
            /// at most a STATIC merged neighbour that cancels in the RSS delta.
            /// Sister-shape with the `udp.rs` / `preinit.rs` test serials.
            ///
            /// Why this suffices (vs the merge-immune `/proc/self/pagemap`
            /// present-bit approach) : the LazyFree assertion is intrinsically a
            /// smaps-VMA-aggregate concept (pagemap exposes no lazy-free state),
            /// so the shrink test needs merge-isolation regardless ; and the
            /// only residual cross-test risk is a NON-smaps test concurrently
            /// faulting-then-dropping a large (≥ merge-eligible) anon backing by
            /// a meaningful volume. Every other large-mmap pool backing in this
            /// crate (`pool_multi_tier`, the QUIC `test_pool`) is demand-paged
            /// and only ever faults a page or two (the odd sub-page write to a
            /// checked-out slot) — far below the multi-MiB delta this test
            /// measures, and a STATIC neighbour cancels in the before→after
            /// delta regardless. So none can deflate the delta : the serial
            /// against the sibling smaps test is the complete cure.
            static SMAPS_SERIAL: Mutex<()> = Mutex::new(());

            /// 256 KiB slot (64 × 4 KiB pages) — a growth of N slots moves RSS
            /// by `N × 256` kB, well above page-granularity noise so the
            /// `/proc/self/smaps` delta is unambiguous.
            const SMAPS_SLOT_SIZE: usize = 256 * 1024;

            /// Per-VMA fields parsed from `/proc/self/smaps`.
            struct VmaStats {
                rss_kb: u64,
                lazyfree_kb: u64,
                /// `false` when the running kernel omits the `LazyFree:` line
                /// (< 4.12) — the caller then skips the lazy-free assertion.
                lazyfree_present: bool,
            }

            /// `"   2048 kB"` → `2048`. First whitespace-separated token parsed
            /// as the kB count ; malformed → 0 (defensive).
            fn parse_kb(value: &str) -> u64 {
                value
                    .split_whitespace()
                    .next()
                    .and_then(|n| n.parse().ok())
                    .unwrap_or(0)
            }

            /// Find the smaps VMA whose `[start, end)` contains `addr` and
            /// return its `Rss` / `LazyFree`. `None` if smaps is unreadable or
            /// no VMA covers `addr`. A header line is `start-end perms …` ; a
            /// field line (`Rss:`, `LazyFree:`, …) has no `-` in its first
            /// space-delimited token, so the two never alias.
            fn smaps_vma_for(addr: usize) -> Option<VmaStats> {
                let content = std::fs::read_to_string("/proc/self/smaps").ok()?;
                let addr = addr as u64;
                let mut in_target = false;
                let mut found = false;
                let mut rss_kb = 0u64;
                let mut lazyfree_kb = 0u64;
                let mut lazyfree_present = false;
                for line in content.lines() {
                    // Header detection : first token "start-end" both-hex.
                    if let Some((range, _rest)) = line.split_once(' ') {
                        if let Some((start_s, end_s)) = range.split_once('-') {
                            if let (Ok(start), Ok(end)) = (
                                u64::from_str_radix(start_s, 16),
                                u64::from_str_radix(end_s, 16),
                            ) {
                                // New VMA header : stop once we have walked
                                // PAST the target VMA's field block.
                                if in_target {
                                    break;
                                }
                                in_target = addr >= start && addr < end;
                                found |= in_target;
                                continue;
                            }
                        }
                    }
                    if in_target {
                        if let Some(v) = line.strip_prefix("Rss:") {
                            rss_kb = parse_kb(v);
                        } else if let Some(v) = line.strip_prefix("LazyFree:") {
                            lazyfree_present = true;
                            lazyfree_kb = parse_kb(v);
                        }
                    }
                }
                found.then_some(VmaStats {
                    rss_kb,
                    lazyfree_kb,
                    lazyfree_present,
                })
            }

            /// Strategy A pool whose tier-1 (LAST) tier carries the large slot
            /// so RSS moves are measurable. Tiers are ordered small→large
            /// (`MultiTierPool::from_pools` requires non-decreasing `slot_size`
            /// — equal is legal, strictly-larger is what we use), so the large
            /// tier is tier 1 : tier 0 is a minimal 64-byte small tier, tier 1 =
            /// `SMAPS_SLOT_SIZE × large_max` demand-paged mmap
            /// (`huge_pages = Disable` ⇒ `PoolBacking::DemandPaged`, RSS ≈ 0 at
            /// boot). Grow/shrink target tier 1 ; the last-tier shrink exercises
            /// the partial REMOVE-null re-register (which unpins the retired
            /// tail before `MADV_FREE` — see `shrink_tier` step 5→6).
            fn smaps_pool(large_count: u32, large_max: u32) -> TieredPayloadPool {
                TieredPayloadPool::new(
                    // tier 0 — minimal small tier (slot_size < tier 1 : ascending).
                    PayloadPoolConfig {
                        slot_count: 1,
                        slot_size: 64,
                        slot_count_max: 1,
                        huge_pages: Toggle::Disable,
                        mlock_pool: Toggle::Disable,
                        ..Default::default()
                    },
                    // tier 1 (LAST) — large-slot tier under test.
                    PayloadPoolConfig {
                        slot_count: large_count as usize,
                        slot_size: SMAPS_SLOT_SIZE,
                        slot_count_max: large_max,
                        huge_pages: Toggle::Disable,
                        mlock_pool: Toggle::Disable,
                        ..Default::default()
                    },
                    &KernelCapabilities::default(),
                )
                .expect("smaps Strategy A test pool valid")
            }

            #[test]
            fn grow_eagerly_commits_activated_range_to_rss() {
                // Serialize vs the sibling smaps test (see SMAPS_SERIAL). Held
                // FIRST so it drops LAST — after `pool` munmaps the backing.
                let _serial = SMAPS_SERIAL.lock().unwrap_or_else(|p| p.into_inner());
                let mut core = gs_core();
                // The assertion validates the eager-commit EFFECT (the activated
                // range is resident after grow), NOT `MADV_POPULATE_WRITE` in
                // isolation : `grow_tier` commits the range via TWO mechanisms —
                // the `MADV_POPULATE_WRITE` pre-fault (kernel 5.14+, the
                // production default) AND the `register_buffers` pin
                // (`pin_user_pages`, FOLL_LONGTERM ⇒ faults it resident,
                // kernel-version-independent). So the test is NOT gated on
                // `has_madv_populate_write` : the register pin commits the range
                // on every §172 kernel (5.5+), and the test runs unconditionally
                // (no silent skip on the 5.5–5.13 sub-range). It asserts that
                // growing the soft cap commits the activated range (the
                // operator-visible RSS rise Strategy A's demand-paging produces
                // on grow), without claiming to separate the two mechanisms.
                // tier 1 : 1 boot slot, ceiling 16 → backing = 16 × 256 kB =
                // 4 MiB (virtual ; demand-paged, RSS ≈ 0 until faulted).
                let pool = smaps_pool(1, 16);
                let stats = IoStats::default();
                // Backing base = tier-1 slot-0 data ptr ; locate its smaps VMA.
                let base = pool
                    .tier(1)
                    .slice_range(0, 1)
                    .expect("slice_range slot 0")
                    .ptr as usize;
                let Some(before) = smaps_vma_for(base) else {
                    eprintln!(
                        "[smaps skip] grow commit : backing VMA not found in /proc/self/smaps"
                    );
                    return;
                };
                // Grow 1 → 9 : commits tier-1 [0..9) resident (the pre-fault
                // eager-commits [1..9) ; the full re-register pins [0..9)).
                const GROW_TO: u32 = 9;
                const GROWTH_SLOTS: u64 = (GROW_TO - 1) as u64;
                pool.grow_tier(1, GROW_TO, &mut core, &stats)
                    .expect("grow ok");
                let after = smaps_vma_for(base).expect("backing VMA present after grow");
                let delta_kb = after.rss_kb.saturating_sub(before.rss_kb);
                let growth_kb = GROWTH_SLOTS * (SMAPS_SLOT_SIZE as u64 / 1024);
                // ≥ 80 % of the growth range (slack for page-accounting rounding).
                // The serial guard ensures no concurrent smaps test mutates a
                // merged-VMA neighbour mid-measurement (a STATIC neighbour cancels
                // in the before→after delta).
                assert!(
                    delta_kb >= growth_kb * 8 / 10,
                    "grow must commit the activated range to RSS : before={} kB \
                     after={} kB delta={} kB (growth range {} kB)",
                    before.rss_kb,
                    after.rss_kb,
                    delta_kb,
                    growth_kb
                );
            }

            #[test]
            fn shrink_madv_free_visible_and_mapping_persists() {
                // Serialize vs the sibling smaps test (see SMAPS_SERIAL). Held
                // FIRST so it drops LAST — after `pool` munmaps the backing.
                let _serial = SMAPS_SERIAL.lock().unwrap_or_else(|p| p.into_inner());
                let mut core = gs_core();
                let pool = smaps_pool(1, 16);
                let stats = IoStats::default();
                let base = pool
                    .tier(1)
                    .slice_range(0, 1)
                    .expect("slice_range slot 0")
                    .ptr as usize;
                // Grow to make tier-1 [0..9) resident + dirty (pre-fault writes /
                // the register pin) so the retired range has dirty pages
                // MADV_FREE can mark lazy-free.
                const GROWN: u32 = 9;
                const SHRUNK: u32 = 1;
                pool.grow_tier(1, GROWN, &mut core, &stats)
                    .expect("grow ok");
                let pre_shrink = smaps_vma_for(base).expect("VMA present post-grow");
                // Shrink 9 → 1 : MADV_FREE tier-1 [1..9). The mapping PERSISTS
                // (the Strategy A backing is never munmap-ed) ; the kernel MAY
                // reclaim the retired pages lazily.
                pool.shrink_tier(1, SHRUNK, &mut core, &stats)
                    .expect("shrink ok");
                // (1) Mapping persists : the backing VMA is STILL mapped at the
                //     same base after shrink. Unconditional (no kernel gate) —
                //     this is the core "MADV_FREE ≠ munmap" invariant.
                let after = smaps_vma_for(base)
                    .expect("backing VMA still mapped after shrink (MADV_FREE, not munmap)");
                // (2) The MADV_FREE advisory took effect. MADV_FREE is LAZY :
                //     on a quiescent host the dirty anon pages are MARKED
                //     lazy-free (not dropped), so the deterministic signal is
                //     `LazyFree > 0` — that is the asserted primary. The kernel
                //     reclaims them outright only under memory pressure ; in that
                //     rare case RSS drops and there is nothing left to observe as
                //     LazyFree, so we SKIP-with-note rather than fold "rss
                //     dropped" into the assertion (which would let an unrelated
                //     spurious reclaim pass the test for the wrong reason). So a
                //     PASS of the assert branch always reflects an OBSERVED
                //     lazy-free marking. Gated on the LazyFree field existing
                //     (kernel 4.12+) AND the range having been pre-faulted dirty
                //     by MADV_POPULATE_WRITE (else nothing is resident to mark).
                if after.lazyfree_present && core.caps().has_madv_populate_write {
                    if after.rss_kb < pre_shrink.rss_kb {
                        eprintln!(
                            "[smaps] retired range already reclaimed under pressure \
                             (rss {} -> {} kB) — lazy-free marking not observable",
                            pre_shrink.rss_kb, after.rss_kb
                        );
                    } else {
                        assert!(
                            after.lazyfree_kb > 0,
                            "shrink MADV_FREE must mark the retired range lazy-free : \
                             LazyFree={} kB (rss {} -> {} kB, no reclaim — so the \
                             pages MUST be marked lazy-free)",
                            after.lazyfree_kb,
                            pre_shrink.rss_kb,
                            after.rss_kb
                        );
                    }
                } else {
                    eprintln!(
                        "[smaps partial] LazyFree assertion skipped \
                         (lazyfree_present={} has_madv_populate_write={}) — \
                         mapping-persists assertion still verified",
                        after.lazyfree_present,
                        core.caps().has_madv_populate_write
                    );
                }
            }
        }
    }
}
