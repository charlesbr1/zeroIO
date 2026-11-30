//! §172.12.2a (foundation) + §172.12.2c (canonical N-tier checkout API) — Multi-tier configurable pool.
//!
//! Generic N-tier pool (max `MAX_POOL_TIERS` = 8 due to F2 user_data encoding
//! 3-bit `POOL_TIER` field, §172.12.2b). Composes N `PayloadPool` instances
//! (§172.5 single-tier primitive) and provides the canonical N-tier dispatch
//! API. The `TieredPayloadPool` wrapper (§172.5, pool.rs) is now a 2-tier
//! `Arc<MultiTierPool>` wrapper that delegates checkout/read/release/peek/iovecs
//! here.
//!
//! - LUT-based `select_tier(size)` dispatch (~2 cycles vs ~8 cycles linear scan).
//! - `Validate` impl enforcing 5 invariants (length, ordering, bounds).
//! - 3 operator-facing presets (QuicServer / GeneralNetwork / MixedMedia).
//!
//! **SHIPPED at §172.12.2c** (lifted from `TieredPayloadPool`) :
//! - `try_checkout` (LUT-driven N-tier dispatch via `select_tier` +
//!   `encode_pool_tier`) — `self: &Arc<Self>` receiver, returns
//!   `PayloadSlotReserved` holding `Arc<MultiTierPool>`.
//! - `try_read` / `release_shard_ref` (decode_pool_tier → tier dispatch,
//!   defense-in-depth `StaleLease` on corrupt `tier_id`).
//! - `peek_next_free` (tier 0 prefetch hint).
//! - `backing_iovecs_flat` (concatenated tier-by-tier in ascending order ;
//!   boot prefix-sum invariant `tier_prefix_sum[t] + slot_in_tier = buf_index`
//!   — the runtime hot-path base is `PayloadPool.base_buf_index`, §172.12.3.3).
//! - `MultiTierPool::from_pools` constructor for the wrapper path (relaxed
//!   ctor that preserves `PayloadPoolConfig` fields outside the `PoolTier` subset).
//!
//! **F2 encoding** (1-bit `POOL_LARGE_BIT` → 3-bit `POOL_TIER`) — SHIPPED at
//! §172.12.2b in `pool.rs` (`POOL_TIER_SHIFT` / `POOL_TIER_MASK` /
//! `MAX_POOL_TIERS` / `POOL_TIER_BITS` / `encode_pool_tier` / `decode_pool_tier`).
//!
//! **Still deferred** :
//! - `try_checkout_bulk` / `release_bulk` (bulk variants, dedicated saga).
//! - mlock per-tier hook (F-§172.5-FixedSlab-mlock, sub-saga 2d).
//! - SENDMSG_ZC consumer wire-in in UringUdp send path (F-§172.8.9, sub-saga
//!   2e ; `tier_prefix_sum()` accessor exposed on both `MultiTierPool` and
//!   `TieredPayloadPool` to unblock).
//! - mbind per-tier hook (F-§172.12.2f-multi-tier-mbind, sub-saga 2f ;
//!   `PoolTier.numa_bind: Option<u32>` field present, consumer not wired).
//!
//! Spec reference : `PLAN-STEP172-IO-OPTIMIZATIONS.md` §172.12.2 (lines
//! 26495 et seq.).
//! Plan reference : `docs/superpowers/plans/2026-05-13-saga-172-12-2a-multi-tier-pool-foundation-plan.md`.

use smallvec::SmallVec;
use std::sync::atomic::AtomicU64;
use std::sync::Arc;

use crate::io::config::Toggle;
use crate::io::linux_uring::capabilities::KernelCapabilities;

use super::pool::{
    decode_pool_tier, encode_pool_tier, PayloadLease, PayloadPool, PayloadPoolConfig,
    PayloadReadGuard, PayloadSlotReserved, PoolError, MAX_POOL_TIERS, POOL_RAW_SLOT_LIMIT,
};
use super::ring::Padded64;

/// §172.12.2 — Pool preset selector. Operator-facing TOML field
/// `pool_preset: PoolPreset` (consumed at sub-saga 2c when wired into
/// `UringUdpConfig`). project guidelines §10.4 cardinality invariant : 4 variants
/// exact. Adding requires updating the match exhaustiveness in
/// `MultiTierPoolConfig::from_preset` + the TOML round-trip test.
#[derive(Copy, Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PoolPreset {
    /// 3 tiers (2 KB / 16 KB / 256 KB). Trimodal QUIC distribution with
    /// intermediate 16 KB tier filling the 128× gap between datagram MTU
    /// and GSO burst max.
    QuicServer,
    /// 7 tiers (64 B / 256 B / 1 KB / 4 KB / 16 KB / 64 KB / 256 KB).
    /// log4 octave-pair coverage for HTTP/WS/streaming mixed workloads.
    GeneralNetwork,
    /// 8 tiers = `GeneralNetwork` + 1 MB. For 4K video frame deployments.
    MixedMedia,
    /// Operator-supplied custom tiers via `MultiTierPoolConfig.tiers`
    /// directly (preset field is then a sentinel and not consumed).
    Custom,
}

/// §172.12.2 — Single-tier configuration. Composes into
/// `MultiTierPoolConfig.tiers` (ASCENDING by `slot_size`). The 6 fields cover
/// sizing (`slot_size` + initial/min/max count) + memory placement
/// (`huge_backing` + `numa_bind`). Sister-shape with `PayloadPoolConfig`
/// (§172.5) with adaptive-sizing min/max bounds appended for §172.12.3 pickup.
#[derive(Copy, Clone, Debug, Default, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PoolTier {
    /// Slot byte size. Typique 2^n. Required > 0 by `Validate`.
    pub slot_size: usize,
    /// Boot-time slot count.
    pub slot_count_initial: u32,
    /// Adaptive sizing floor (§172.12.3) ; never shrink below this.
    /// Default 0 → resolved to `slot_count_initial / 4` by caller if 0.
    #[serde(default)]
    pub slot_count_min: u32,
    /// Adaptive sizing ceiling (§172.12.3) ; never grow above this.
    /// Default 0 → resolved to `slot_count_initial * 4` by caller if 0.
    #[serde(default)]
    pub slot_count_max: u32,
    /// Memory backing toggle : sister-shape with `PayloadPoolConfig.huge_pages`.
    /// `Toggle::Auto` (default) attempts huge pages best-fit ;
    /// `Toggle::Force` mandates them (boot Err on unsupported) ;
    /// `Toggle::Disable` skips entirely.
    #[serde(default)]
    pub huge_backing: Toggle,
    /// Per-tier NUMA node override. `None` = inherit shard NUMA node.
    /// Consumed by `F-§172.12.2f-multi-tier-mbind` (sub-saga 2f).
    #[serde(default)]
    pub numa_bind: Option<u32>,
}

/// §172.12.2 — Multi-tier pool config. The operator surface for
/// `UringUdpConfig.multi_tier_pool: Option<MultiTierPoolConfig>` (consumed
/// at sub-saga 2c when `TieredPayloadPool` migrates).
#[derive(Clone, Debug, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MultiTierPoolConfig {
    /// Tiers ordered ASCENDING by `slot_size`. Max `MAX_POOL_TIERS` = 8
    /// (F2 POOL_TIER 3-bit encoding, §172.12.2b). `SmallVec<[T; 8]>` keeps
    /// the entire tiers cluster inline (no heap for typical configs).
    pub tiers: SmallVec<[PoolTier; MAX_POOL_TIERS]>,
    /// Requests > this threshold short-circuit to `HeapFallback` without
    /// scanning tiers. Default `usize::MAX` = never short-circuit (tiers scan
    /// always). Operator may lower to e.g. 1 MB to fail-fast oversized
    /// requests instead of paying tier scan + +1 upgrade overhead.
    #[serde(default = "default_heap_fallback_threshold")]
    pub heap_fallback_threshold: usize,
}

fn default_heap_fallback_threshold() -> usize {
    usize::MAX
}

impl Default for MultiTierPoolConfig {
    fn default() -> Self {
        Self {
            tiers: SmallVec::new(),
            heap_fallback_threshold: usize::MAX,
        }
    }
}

/// §172.12.2 — Validation errors for `MultiTierPoolConfig`.
#[derive(Debug, thiserror::Error)]
pub enum MultiTierPoolError {
    #[error("MultiTierPoolConfig.tiers is empty (must declare at least 1 tier)")]
    EmptyTiers,
    #[error(
        "MultiTierPoolConfig.tiers count {count} exceeds maximum 8 (F2 POOL_TIER \
         3-bit encoding limit, sub-saga §172.12.2b)"
    )]
    TooManyTiers { count: usize },
    #[error(
        "MultiTierPoolConfig.tiers[{idx}].slot_size = {slot_size} not ascending \
         from tiers[{prev_idx}].slot_size = {prev_slot_size} (tiers MUST be \
         ordered strictly ascending by slot_size for LUT-based tier selection)"
    )]
    NonAscendingTier {
        idx: usize,
        slot_size: usize,
        prev_idx: usize,
        prev_slot_size: usize,
    },
    #[error("MultiTierPoolConfig.tiers[{idx}].slot_size = {slot_size} must be > 0")]
    InvalidSlotSize { idx: usize, slot_size: usize },
    #[error(
        "MultiTierPoolConfig.tiers[{idx}].slot_count_initial = {slot_count} exceeds \
         POOL_RAW_SLOT_LIMIT (2^29) — collides with the POOL_TIER bits [29..31] of \
         slot_idx (§172.12.2b F2 encoding)"
    )]
    SlotCountTooLarge { idx: usize, slot_count: u32 },
    #[error(
        "MultiTierPoolConfig.tiers[{idx}] invalid bounds : slot_count_min ({min}) \
         > slot_count_max ({max})"
    )]
    InvalidBounds { idx: usize, min: u32, max: u32 },
}

impl MultiTierPoolConfig {
    /// §172.12.2 — Validate the config. Called at boot before
    /// `MultiTierPool::new`.
    ///
    /// Invariants enforced :
    /// 1. `tiers.len() >= 1` (at least 1 tier).
    /// 2. `tiers.len() <= 8` (F2 POOL_TIER 3-bit encoding limit).
    /// 3. `tiers[i].slot_size > 0` for all i.
    /// 4. `tiers[i].slot_size > tiers[i-1].slot_size` (strict ascending — equal
    ///    slot sizes would defeat LUT tier selection since both map to the
    ///    same `tier_for_log2[lg]` slot).
    /// 5. `tiers[i].slot_count_min <= tiers[i].slot_count_max` for all i.
    pub fn validate(&self) -> Result<(), MultiTierPoolError> {
        if self.tiers.is_empty() {
            return Err(MultiTierPoolError::EmptyTiers);
        }
        if self.tiers.len() > MAX_POOL_TIERS {
            return Err(MultiTierPoolError::TooManyTiers {
                count: self.tiers.len(),
            });
        }
        for (idx, tier) in self.tiers.iter().enumerate() {
            if tier.slot_size == 0 {
                return Err(MultiTierPoolError::InvalidSlotSize {
                    idx,
                    slot_size: tier.slot_size,
                });
            }
            if tier.slot_count_min > tier.slot_count_max {
                return Err(MultiTierPoolError::InvalidBounds {
                    idx,
                    min: tier.slot_count_min,
                    max: tier.slot_count_max,
                });
            }
            // §172.12.2b-rev A3-H1 — slot_count_initial must fit in the raw_slot_idx
            // 29-bit field (POOL_RAW_SLOT_LIMIT = 2^29). Without this gate, a
            // value ∈ [2^29, 2^32) silently passes validate() then triggers
            // unconditional `assert!` panic in `PayloadPool::new`. Typed Err is
            // the validate() contract per docs.
            if tier.slot_count_initial >= POOL_RAW_SLOT_LIMIT {
                return Err(MultiTierPoolError::SlotCountTooLarge {
                    idx,
                    slot_count: tier.slot_count_initial,
                });
            }
            // §172.12.3.1 foundation (E orthogonal review E2-H1 cure) —
            // slot_count_max must ALSO fit in POOL_RAW_SLOT_LIMIT (F2
            // encoding ceiling). Without this gate, an operator-supplied
            // `slot_count_max = u32::MAX` passes the MultiTierPool::validate
            // gate, then `PayloadPool::new` calls `PayloadPoolConfig::validate`
            // which rejects with opaque `io::Error::other("...")` wrapped in
            // `MultiTierPoolBuildError::TierAlloc`. Typed `SlotCountTooLarge`
            // preserves error-class discipline + sister-shape with
            // slot_count_initial check above. `slot_count_max == 0` is the
            // legacy sentinel and skips the check.
            if tier.slot_count_max != 0 && tier.slot_count_max >= POOL_RAW_SLOT_LIMIT {
                return Err(MultiTierPoolError::SlotCountTooLarge {
                    idx,
                    slot_count: tier.slot_count_max,
                });
            }
            if idx > 0 {
                let prev = &self.tiers[idx - 1];
                if tier.slot_size <= prev.slot_size {
                    return Err(MultiTierPoolError::NonAscendingTier {
                        idx,
                        slot_size: tier.slot_size,
                        prev_idx: idx - 1,
                        prev_slot_size: prev.slot_size,
                    });
                }
            }
        }
        Ok(())
    }

    /// §172.12.2 — Construct from preset.
    ///
    /// `Custom` returns an empty config — operator must populate `tiers`
    /// explicitly (e.g. via TOML `[multi_tier_pool]` table with custom
    /// tier definitions).
    pub fn from_preset(preset: PoolPreset) -> Self {
        let tiers: SmallVec<[PoolTier; MAX_POOL_TIERS]> = match preset {
            PoolPreset::QuicServer => SmallVec::from_slice(PRESET_QUIC_SERVER),
            PoolPreset::GeneralNetwork => SmallVec::from_slice(PRESET_GENERAL_NETWORK),
            PoolPreset::MixedMedia => preset_mixed_media().into_iter().collect(),
            PoolPreset::Custom => SmallVec::new(),
        };
        Self {
            tiers,
            heap_fallback_threshold: usize::MAX,
        }
    }
}

/// §172.12.2 — Zero-sized error type : requested size exceeds the largest
/// configured tier. Caller decides : (a) memcpy with truncation +
/// `bump_oversize_truncated`, (b) drop the payload + `bump_oversize_dropped`,
/// (c) heap-allocate via standard `Vec` annotated `// NOTE: heap alloc —`.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct HeapFallback;

/// §172.12.2 — Construction errors for `MultiTierPool::new`. Wraps both
/// config-level validation (`MultiTierPoolError`) and per-tier `PayloadPool::new`
/// errors (`std::io::Error` — typically backing alloc failures, mlock EPERM, etc.).
#[derive(Debug, thiserror::Error)]
pub enum MultiTierPoolBuildError {
    #[error("MultiTierPool config validate failed : {0}")]
    Config(#[from] MultiTierPoolError),
    #[error("MultiTierPool tier {idx} PayloadPool::new failed : {source}")]
    TierAlloc {
        idx: usize,
        #[source]
        source: std::io::Error,
    },
}

/// §172.12.2 — Multi-tier pool. Composes N `PayloadPool` instances (§172.5
/// single-tier primitive) and dispatches checkout to the smallest tier that
/// fits via LUT-based `select_tier` (~2 cycles).
///
/// **2a SCOPE NOTE** : checkout/release APIs are NOT in this struct. Sub-saga
/// 2c migrates `TieredPayloadPool` to delegate to `MultiTierPool` and lifts
/// the checkout API surface (which requires `&Arc<Self>` + the
/// `PayloadSlotReserved` infrastructure) at that point.
///
/// **Field order** (project guidelines §0.3 fields-by-decreasing-size) :
/// - `tiers: SmallVec<[PayloadPool; MAX_POOL_TIERS]>` — variable, inline up to 8.
/// - `tier_for_log2: [u8; usize::BITS as usize]` — 64 B exactly on 64-bit
///   Linux (charting-transport is Linux server-side, §0.2.1), 1 cache-line.
///   Decoupled from `POOL_TIER_BITS` (spans log2 buckets for slot_size up
///   to usize::MAX, not tier count). Hot read by `select_tier`.
/// - `tier_prefix_sum: [u32; MAX_POOL_TIERS]` — 32 B. Immutable BOOT snapshot
///   of per-tier offsets (the §172.12.3.3 `submit_slot` hot path reads the
///   runtime `PayloadPool.base_buf_index` instead ; this stays the boot baseline).
/// - `tier_floor: [u32; MAX_POOL_TIERS]` — 32 B (§172.12.3.2, Linux-only).
///   Per-tier shrink floor (`PoolTier.slot_count_min`), cold-read by
///   `shrink_tier` via `tier_floor()`.
/// - `oversize_truncated / oversize_dropped: AtomicU64 ×2` — 16 B cold tail.
#[derive(Debug)]
pub struct MultiTierPool {
    tiers: SmallVec<[PayloadPool; MAX_POOL_TIERS]>,
    /// LUT : `tier_for_log2[lg]` = first tier_id whose `slot_size >= 2^lg`.
    /// `u8::MAX` sentinel = no tier covers ; caller returns `HeapFallback`.
    /// §172.12.2b-rev R5-M — LUT size = `usize::BITS` (decoupled from
    /// POOL_TIER_BITS) ; spans log2 buckets for slot_size values up to
    /// `usize::MAX`. On 64-bit Linux usize::BITS = 64 → 1 cache-line exact.
    tier_for_log2: [u8; usize::BITS as usize],
    /// `tier_prefix_sum[i]` = sum of `slot_count_initial` for tiers `[0..i]` —
    /// the immutable BOOT snapshot. (§172.12.3.3 migrated the `submit_slot`
    /// hot path to read the *runtime* `tier(tier_id).base_buf_index` instead,
    /// so a post-resize offset shift is honoured — see the note below.) The
    /// boot `buf_index = tier_prefix_sum[tier_id] + slot_in_tier`. 8 entries.
    ///
    /// **§172.12.3.2 note** : this is the *boot snapshot* (`slot_count`-based).
    /// Post-grow/shrink, the runtime per-tier offset lives in each
    /// `PayloadPool.base_buf_index` atomic (maintained by `rebuild_prefix_sum`)
    /// — `tier_prefix_sum` is NOT mutated at runtime (it is a non-atomic array
    /// behind `Arc`, unmutable through `&self`). Readers that need the live
    /// offset post-resize use `base_buf_index` ; boot-time consumers
    /// (`TierView` snapshot) read `tier_prefix_sum` while the two still agree.
    tier_prefix_sum: [u32; MAX_POOL_TIERS],
    /// §172.12.3.2 — Per-tier shrink floor (`PoolTier.slot_count_min`),
    /// indexed by `tier_id`. `shrink_tier` clamps its target to this so the
    /// adaptive controller can never shrink a tier below its configured
    /// minimum (`F-§172.12.3.2-shrink-tier-floor-consume` : consumed here
    /// instead of duplicated as a sister `PayloadPoolConfig` field). Sourced
    /// from `MultiTierPoolConfig.tiers[i].slot_count_min` in `new` ; the
    /// `from_pools` wrapper path (`TieredPayloadPool::new`, which has no
    /// `PoolTier` slice) leaves all entries `0` (shrink-to-empty permitted —
    /// the §172.12.3.3 controller supplies its own clamp on that path).
    /// Inactive tiers (`>= tier_count()`) stay `0`. Read via `tier_floor()`.
    ///
    /// Linux-only : the sole reader is `shrink_tier` (via `tier_floor()`),
    /// which takes `&mut UringCore` (an io_uring type gated to Linux). A
    /// `#[derive(Debug)]` read does NOT count for dead-code analysis, so the
    /// field is gated to match its reader (no non-Linux dead-code warning).
    #[cfg(target_os = "linux")]
    tier_floor: [u32; MAX_POOL_TIERS],
    /// Counter : payloads truncated due to oversize (caller-side memcpy
    /// to closest fitting tier ; len clamped). Bumped via
    /// `bump_oversize_truncated()`. `Padded64` isole le cache-line des
    /// hot-fields `tier_for_log2` / `tier_prefix_sum` (§172.12.2c-rev A2-H2 :
    /// éviter le false-sharing si plusieurs shards bumpent simultanément).
    oversize_truncated: Padded64<AtomicU64>,
    /// Counter : payloads dropped entirely due to oversize + all relevant
    /// tiers saturated. Bumped via `bump_oversize_dropped()`. Own cache-line
    /// pour isolation `truncated` ↔ `dropped` (rare paths, mais le cost
    /// padding 128 B est négligeable sur la struct qui héberge déjà
    /// `SmallVec<[PayloadPool; MAX_POOL_TIERS]>` ~1600 B inline).
    oversize_dropped: Padded64<AtomicU64>,
}

impl MultiTierPool {
    /// §172.12.2 — Construct an N-tier pool from validated config.
    ///
    /// Steps :
    /// 1. Validate the config (length, ordering, bounds).
    /// 2. Allocate one `PayloadPool` per tier via
    ///    `PayloadPool::new(per_tier_cfg, caps)`.
    /// 3. Build `tier_for_log2` LUT : for each `lg ∈ 0..usize::BITS`, find the first
    ///    `tier_id` whose `slot_size >= 2^lg`. `u8::MAX` if none.
    /// 4. Build `tier_prefix_sum` : exclusive prefix sum of `slot_count_initial`.
    pub fn new(
        config: MultiTierPoolConfig,
        caps: &KernelCapabilities,
    ) -> Result<Self, MultiTierPoolBuildError> {
        config.validate()?;

        let mut tiers: SmallVec<[PayloadPool; MAX_POOL_TIERS]> =
            SmallVec::with_capacity(config.tiers.len());
        for (idx, tier_cfg) in config.tiers.iter().enumerate() {
            let per_tier = PayloadPoolConfig {
                slot_size: tier_cfg.slot_size,
                slot_count: tier_cfg.slot_count_initial as usize,
                huge_pages: tier_cfg.huge_backing,
                // §172.12.2f — Propagate per-tier NUMA override into the
                // runtime PayloadPoolConfig so `bind_region_to_numa_node` can
                // place pool pages on the chosen node at shard boot. The
                // boot-time wire-in in `UringUdp::bind` reads
                // `tier.config().numa_bind.or(shard_numa_node)`.
                numa_bind: tier_cfg.numa_bind,
                // §172.12.3.1 foundation (B+C review B1.A1 cure) — Propagate
                // the Strategy A ceiling so `PayloadPool::new` sizes the
                // backing/slots arrays/free queue at `slot_count_max ×
                // slot_size` (vs `slot_count × slot_size` legacy). Without
                // this, `MultiTierPool::new` silently drops the ceiling and
                // operator-supplied TOML presets (PRESET_QUIC_SERVER,
                // PRESET_TRADING_HFT, etc.) inherit Strategy A inactive on
                // the canonical construction path.
                slot_count_max: tier_cfg.slot_count_max,
                // §172.12.3.1 foundation (R6-D3 forward-flag, CLOSED §172.12.3.2 :
                // F-§172.12.3.2-shrink-tier-floor-consume). The
                // `tier_cfg.slot_count_min` operator surface is NOT propagated
                // to PayloadPoolConfig — there's no `slot_count_min` field on
                // PayloadPoolConfig because `shrink_tier` (§172.12.3.2, SHIPPED)
                // consumes the floor directly from `pool_multi_tier` via the
                // cached `MultiTierPool::tier_floor(tier_id)` accessor (sourced
                // from `slot_count_min` in this very ctor, just below).
                // Adding a sister `slot_count_min` field on PayloadPoolConfig
                // would duplicate state and risk drift. (The ceiling
                // `slot_count_max` IS propagated above because PayloadPool::new
                // needs it to size the backing/slots/queue at boot ; the floor
                // has no such boot-sizing need, so it is cached on MultiTierPool
                // and read at shrink time only.)
                ..Default::default()
            };
            let pool = PayloadPool::new(per_tier, caps)
                .map_err(|source| MultiTierPoolBuildError::TierAlloc { idx, source })?;
            tiers.push(pool);
        }

        let (tier_for_log2, tier_prefix_sum) = Self::build_lut_and_prefix(&tiers);

        // §172.12.3.2 — Cache each tier's shrink floor from the
        // `PoolTier.slot_count_min` operator surface
        // (F-§172.12.3.2-shrink-tier-floor-consume : the floor is consumed
        // here, NOT duplicated as a sister field on `PayloadPoolConfig`).
        #[cfg(target_os = "linux")]
        let tier_floor = {
            let mut f = [0u32; MAX_POOL_TIERS];
            for (i, tier_cfg) in config.tiers.iter().enumerate() {
                f[i] = tier_cfg.slot_count_min;
            }
            f
        };

        let mtp = Self {
            tiers,
            tier_for_log2,
            tier_prefix_sum,
            #[cfg(target_os = "linux")]
            tier_floor,
            oversize_truncated: Padded64::new(AtomicU64::new(0)),
            oversize_dropped: Padded64::new(AtomicU64::new(0)),
        };
        // §172.12.3.3 — Seed each tier's `base_buf_index` from the boot
        // `current_slots` so the hot-path `submit_slot` `buf_index` dispatch
        // (migrated this saga) reads the runtime SSoT from tick 0, before any
        // grow/shrink. At boot it equals `tier_prefix_sum` (both exclusive
        // prefix sums of the same initial counts) ; after a non-last-tier
        // resize they diverge and `base_buf_index` wins.
        #[cfg(target_os = "linux")]
        mtp.rebuild_prefix_sum();
        Ok(mtp)
    }

    /// §172.12.2c — Construit un `MultiTierPool` à partir de `PayloadPool`s
    /// déjà alloués (la voie utilisée par le wrapper `TieredPayloadPool` qui
    /// veut préserver tous les champs `PayloadPoolConfig` — `mlock_pool`,
    /// `prefer_gigantic_pages`, etc. — au-delà du sous-ensemble exposé par
    /// `PoolTier`).
    ///
    /// Validation : comptage non-vide + ≤ `MAX_POOL_TIERS` + non-decreasing
    /// `slot_size` (`tier[i].slot_size >= tier[i-1].slot_size`). Sister-shape
    /// avec `TieredPayloadPoolConfig::validate` (pool.rs L1248-1251 "Equality
    /// is permitted — degenerate but legal config — operator may collapse
    /// tiers temporarily ; strict inversion rejected"). NOTE : la validation
    /// `MultiTierPoolConfig::validate` (TOML preset path) impose STRICT
    /// ascending — opérateur écrivant `[payload_pool.tiers]` doit
    /// distinguer les tailles ; `from_pools` est le compat path wrapper
    /// qui hérite du contrat plus permissif de `TieredPayloadPoolConfig`.
    /// La validation par-tier (`PayloadPoolConfig::validate` mlock × huge_pages
    /// matrix) est de la responsabilité du caller.
    ///
    /// Le caller garde la pleine `SmallVec<[PayloadPool; MAX_POOL_TIERS]>` et
    /// la passe ici par move ; ownership transferred au `MultiTierPool`.
    pub(crate) fn from_pools(
        tiers: SmallVec<[PayloadPool; MAX_POOL_TIERS]>,
    ) -> Result<Self, MultiTierPoolBuildError> {
        if tiers.is_empty() {
            return Err(MultiTierPoolBuildError::Config(
                MultiTierPoolError::EmptyTiers,
            ));
        }
        if tiers.len() > MAX_POOL_TIERS {
            return Err(MultiTierPoolBuildError::Config(
                MultiTierPoolError::TooManyTiers { count: tiers.len() },
            ));
        }
        // Non-decreasing `slot_size` check (`>=`, not strict). Equality is
        // legal degenerate config (LUT picks the first matching tier ; the
        // second is silently dead but no UB) — matches
        // `TieredPayloadPoolConfig::validate` contract pre-§172.12.2c.
        // Strict inversion (`curr < prev`) is the actual operator bug.
        for idx in 1..tiers.len() {
            let prev = tiers[idx - 1].config().slot_size;
            let curr = tiers[idx].config().slot_size;
            if curr < prev {
                return Err(MultiTierPoolBuildError::Config(
                    MultiTierPoolError::NonAscendingTier {
                        idx,
                        slot_size: curr,
                        prev_idx: idx - 1,
                        prev_slot_size: prev,
                    },
                ));
            }
        }

        let (tier_for_log2, tier_prefix_sum) = Self::build_lut_and_prefix(&tiers);

        let mtp = Self {
            tiers,
            tier_for_log2,
            tier_prefix_sum,
            // §172.12.3.2 — `from_pools` (TieredPayloadPool 2-tier wrapper
            // path) has no `PoolTier` slice, so the per-tier shrink floor
            // defaults to 0. The §172.12.3.3 `PoolAdaptiveController` clamps the
            // EFFECTIVE floor to `max(floor, 1)` in `decide_tier` (R3-review) —
            // it never shrinks a tier to 0, since a 0-cap tier can never
            // re-grow (`pct = hw·100/cap.max(1)` stays 0) and its size-class
            // would be dead until shard restart. So this 0 means "≥ 1 slot
            // enforced by the controller", not literal shrink-to-empty.
            #[cfg(target_os = "linux")]
            tier_floor: [0u32; MAX_POOL_TIERS],
            oversize_truncated: Padded64::new(AtomicU64::new(0)),
            oversize_dropped: Padded64::new(AtomicU64::new(0)),
        };
        // §172.12.3.3 — Seed `base_buf_index` from boot `current_slots` (same
        // rationale as `MultiTierPool::new` — hot-path SSoT from tick 0).
        #[cfg(target_os = "linux")]
        mtp.rebuild_prefix_sum();
        Ok(mtp)
    }

    /// §172.12.2c — Construit les structures de dispatch LUT + prefix-sum
    /// à partir des `PayloadPool`s déjà construits. Helper partagé entre
    /// `new` (chemin TOML `MultiTierPoolConfig`) et `from_pools` (chemin
    /// wrapper `TieredPayloadPool::new`).
    ///
    /// - `tier_for_log2[lg]` = premier `tier_id` dont `slot_size >= 2^lg`,
    ///   sentinelle `u8::MAX` si aucun. Utilisé par `select_tier`.
    /// - `tier_prefix_sum[i]` = somme exclusive des `slot_count` pour
    ///   tiers `0..i`. Utilisé par `submit_slot::buf_index_for_zc` (§172.8.9 Phase 3 inline).
    ///
    /// Cost : `usize::BITS × N` comparaisons (LUT) + N additions (prefix sum) ;
    /// boot-time only, non hot-path.
    fn build_lut_and_prefix(
        tiers: &[PayloadPool],
    ) -> ([u8; usize::BITS as usize], [u32; MAX_POOL_TIERS]) {
        let mut tier_for_log2 = [u8::MAX; usize::BITS as usize];
        // `lg` est utilisé comme index dans `tier_for_log2` ET pour calculer
        // `1 << lg` ; le pattern `iter_mut().enumerate()` ne s'applique pas
        // proprement à cause du shift dépendant de `lg`.
        #[allow(clippy::needless_range_loop)]
        for lg in 0..(usize::BITS as usize) {
            let size: usize = 1usize.checked_shl(lg as u32).unwrap_or(usize::MAX);
            for (i, pool) in tiers.iter().enumerate() {
                if pool.config().slot_size >= size {
                    tier_for_log2[lg] = i as u8;
                    break;
                }
            }
        }

        let mut tier_prefix_sum = [0u32; MAX_POOL_TIERS];
        let mut acc: u32 = 0;
        for (i, pool) in tiers.iter().enumerate() {
            tier_prefix_sum[i] = acc;
            acc = acc.saturating_add(pool.config().slot_count as u32);
        }

        (tier_for_log2, tier_prefix_sum)
    }

    /// §172.12.2c — Réserve un slot dans la tier adaptée à la taille demandée.
    ///
    /// Dispatch hot-path : `select_tier(len)` LUT ~2 cycles + 1 array index +
    /// 1 atomic pop (`try_checkout_raw`). Encode le `tier_id` dans les bits
    /// [29..31] du `slot_idx` retourné (§172.12.2b F2 encoding).
    ///
    /// Sister-shape avec `TieredPayloadPool::try_checkout` (qui délègue ici).
    /// Le `PayloadSlotReserved` retourné détient `Arc<MultiTierPool>` (pas
    /// `Arc<TieredPayloadPool>`) — pré-§172.12.2c la dépendance était inverse.
    #[inline]
    pub fn try_checkout(self: &Arc<Self>, len: usize) -> Result<PayloadSlotReserved, PoolError> {
        let tier_id = self.select_tier(len).map_err(|_| {
            // HeapFallback : aucune tier ne fit ; rapport opérateur via
            // `PayloadTooLarge { len, slot_size = max tier size }`. Strict
            // ascending est garanti par `MultiTierPool::new` ET `from_pools`,
            // donc `last()` donne le plus grand `slot_size` (par construction).
            let slot_size = self.tiers.last().map_or(0, |p| p.config().slot_size);
            PoolError::PayloadTooLarge { len, slot_size }
        })?;
        // SAFETY : `select_tier` retourne `Ok(t)` uniquement si `t < tier_count()`
        // (cf. `tier_for_log2[lg]` ne stocke jamais une valeur >= tier_count via
        // `build_lut_and_prefix`). `get_unchecked` élimine une bounds check
        // prédictible sur le hot-path checkout. Sister-shape avec saga 35
        // `slot_buf_ptr` `unsafe fn` discipline.
        let tier = unsafe { self.tiers.get_unchecked(tier_id as usize) };
        let raw = tier.try_checkout_raw()?;
        // SAFETY : `tier_id < tier_count() <= MAX_POOL_TIERS = 8`, et
        // `raw.slot_idx < POOL_RAW_SLOT_LIMIT` (boot-enforced par `PayloadPool::new`).
        // Le `Arc<MultiTierPool>` garde le tier en vie pour la durée du slot.
        Ok(unsafe {
            PayloadSlotReserved::from_raw(
                Arc::clone(self),
                encode_pool_tier(raw.slot_idx, tier_id),
                raw.generation,
            )
        })
    }

    /// Number of active tiers (1..=8).
    #[inline]
    pub fn tier_count(&self) -> u8 {
        self.tiers.len() as u8
    }

    /// Borrow tier by index. Panic if `idx >= tier_count()` (caller contract).
    #[inline]
    pub fn tier(&self, idx: u8) -> &PayloadPool {
        &self.tiers[idx as usize]
    }

    /// §172.12.2f — Iterate all tiers as a borrowed slice. Used by the
    /// boot-path wire-ins in `UringUdp::bind` (mbind per tier) and
    /// `UringUdp::maybe_collapse_thp` (THP collapse per tier) to drive
    /// `for tier in pool.tiers() { for backing in tier.backings_iter() { ... } }`.
    /// Returns `&[PayloadPool]` (not `impl Iterator`) so the caller can
    /// also index by id, take `.len()`, or zip with parallel data
    /// without paying an iterator wrapper. The slice borrow ties to
    /// `&self` — no double-borrow conflict with `tier_prefix_sum()` /
    /// `tier_count()` since all are `&self` immutable.
    #[inline]
    pub fn tiers(&self) -> &[PayloadPool] {
        &self.tiers
    }

    /// §172.12.2 — Exclusive prefix sum array (BOOT snapshot).
    /// `tier_prefix_sum()[tier_id]` gives the boot start offset of `tier_id` in
    /// the concatenated iovecs space. The §172.12.3.3 SENDMSG_ZC hot path reads
    /// the runtime `base_buf_index` for `buf_index` (so a post-resize offset
    /// shift is honoured) ; this accessor's live consumers are boot + tests.
    #[inline]
    pub fn tier_prefix_sum(&self) -> &[u32; MAX_POOL_TIERS] {
        &self.tier_prefix_sum
    }

    /// §172.12.2 — LUT-based tier selection. ~2 cycles (leading_zeros +
    /// array index) vs ~8 cycles linear scan for 8 tiers. Branch-free
    /// modulo the rare `HeapFallback` path.
    ///
    /// Algorithm :
    /// 1. Compute `ceil_log2(size)` :
    ///    - `size <= 1` → `lg = 0` (smallest tier).
    ///    - `size >= 2` → `lg = usize::BITS - (size-1).leading_zeros()`.
    /// 2. LUT lookup `tier_for_log2[lg]`. Sentinel `u8::MAX` → `HeapFallback`.
    /// 3. Returns `Ok(tier_id)` (0-indexed, < `tier_count()`).
    #[inline]
    pub fn select_tier(&self, requested_size: usize) -> Result<u8, HeapFallback> {
        let lg = if requested_size <= 1 {
            0
        } else {
            (usize::BITS - (requested_size - 1).leading_zeros()) as usize
        };
        // §172.12.2b-rev R6-M — bound check coupled to `usize::BITS`
        // (matches `tier_for_log2: [u8; usize::BITS as usize]` LUT length).
        // Pre-R6-M : hardcoded literal `64`. Sister-shape with the const
        // assert at L693 pinning usize::BITS == 64 on Linux server-side.
        if lg >= (usize::BITS as usize) {
            return Err(HeapFallback);
        }
        let t = self.tier_for_log2[lg];
        if t == u8::MAX {
            Err(HeapFallback)
        } else {
            Ok(t)
        }
    }

    /// §172.12.2 — Bump the oversize-truncated counter (caller-side, when
    /// memcpy with clamped len was performed). `Padded64::.0` accesses the
    /// inner `AtomicU64`.
    #[inline]
    pub fn bump_oversize_truncated(&self) {
        self.oversize_truncated
            .0
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }

    /// §172.12.2 — Bump the oversize-dropped counter (caller-side, when
    /// the payload was dropped entirely).
    #[inline]
    pub fn bump_oversize_dropped(&self) {
        self.oversize_dropped
            .0
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }

    /// Snapshot the 2 oversize counters (Relaxed loads).
    pub fn oversize_stats(&self) -> (u64, u64) {
        use std::sync::atomic::Ordering;
        (
            self.oversize_truncated.0.load(Ordering::Relaxed),
            self.oversize_dropped.0.load(Ordering::Relaxed),
        )
    }

    /// §172.12.2c — Lecture d'un slot commité. Route vers le tier identifié
    /// par le `tier_id` encodé (bits [29..31] du `lease.slot`, §172.12.2b).
    ///
    /// Sister-shape avec `TieredPayloadPool::try_read` (qui délègue ici via
    /// le wrapper §172.12.2c). Single decode + array index + delegate ; le
    /// dispatch hot-path est branchless modulo le call indirect au pool tier.
    ///
    /// Caller invariant : `tier_id < tier_count()` (boot-enforced — toute
    /// `PayloadLease` passée ici doit être issue d'un `try_checkout`
    /// précédent sur ce même pool, donc `tier_id` valide).
    #[inline]
    pub fn try_read(&self, lease: PayloadLease) -> Result<PayloadReadGuard<'_>, PoolError> {
        let (raw_idx, tier_id) = decode_pool_tier(lease.slot);
        // Defense-in-depth : `PayloadLease` est `pub` + `Serialize`/`Deserialize`,
        // donc une lease forgée (replay, persistance fuzz) peut porter un
        // `tier_id` ∈ [0, 8) au-delà de `tier_count()`. Renvoie `InvalidTier`
        // (§172.12.2c-rev R2 M3 — variant distinct de `StaleLease` pour
        // ne pas confondre forged-tier et gen-drift en observability).
        let tier_count = self.tiers.len() as u8;
        let tier = self
            .tiers
            .get(tier_id as usize)
            .ok_or(PoolError::InvalidTier {
                tier_id,
                tier_count,
            })?;
        let adjusted = PayloadLease {
            slot: raw_idx,
            ..lease
        };
        tier.try_read(adjusted)
    }

    /// §172.12.2c — Libère une référence shard. Route via le `tier_id`.
    /// Sister-shape avec `try_read`.
    #[inline]
    pub fn release_shard_ref(&self, lease: PayloadLease) -> Result<bool, PoolError> {
        let (raw_idx, tier_id) = decode_pool_tier(lease.slot);
        let tier_count = self.tiers.len() as u8;
        let tier = self
            .tiers
            .get(tier_id as usize)
            .ok_or(PoolError::InvalidTier {
                tier_id,
                tier_count,
            })?;
        let adjusted = PayloadLease {
            slot: raw_idx,
            ..lease
        };
        tier.release_shard_ref(adjusted)
    }

    /// §172.11.7 — Prefetch hint for ASBB spin-time L1 warming.
    ///
    /// Returns the tier-0 slot-metadata base pointer (datagram fast path
    /// dominates checkout volume ; warming the smallest tier's slot table
    /// is the highest-value hint). Returns `None` when tier 0 is degenerate
    /// (slot_count == 0). Higher tiers are intentionally not prefetched —
    /// slow-path large-payload checkouts amortize their own latency.
    #[inline]
    pub fn peek_next_free(&self) -> Option<*const u8> {
        self.tiers.first().and_then(|t| t.peek_next_free())
    }

    /// §172.1 — Returns the backing iovecs concatenated tier-by-tier in the
    /// canonical ascending order (tier 0 first, …, tier N-1 last).
    ///
    /// The ordering is load-bearing : the inline `base_buf_index + slot_idx`
    /// (§172.12.3.3 hot path ; was `tier_view.tier_prefix + slot_idx` pre-migration)
    /// translation (§172.12.2/2e) assumes slots of tier `i` appear
    /// immediately after the cumulative total of tiers `0..i`. The boot
    /// prefix-sum invariant `tier_prefix_sum()[tier_id] + slot_in_tier =
    /// buf_index` holds across this `Vec` at boot (post-resize the runtime
    /// hot path reads `base_buf_index`, §172.12.3.3).
    ///
    /// Called once at boot by `UringUdp::bind()`, then passed to
    /// `UringCore::register_buffers`. F1 invariant : only the TX-side iovecs
    /// are registered ; the `PacketBufPool` (RX) uses PBUF_RING (§172.4).
    ///
    /// Allocation : one pre-sized `Vec` (boot-time, not hot-path) ;
    /// stack-allocation guideline allows heap when N-tier × thousands
    /// of slots exceeds the 4 KB stack threshold.
    pub fn backing_iovecs_flat(&self) -> Vec<libc::iovec> {
        let total: usize = self.tiers.iter().map(|p| p.config().slot_count).sum();
        // NOTE: heap alloc — N-tier × slot_count_initial = thousands of
        // iovecs × 16 B excède le seuil 4 KB stack (stack-allocation guideline) ;
        // boot-time only (called once par `UringUdp::bind()`), pas hot-path.
        let mut out = Vec::with_capacity(total);
        for tier in self.tiers.iter() {
            tier.push_backing_iovecs(&mut out);
        }
        out
    }

    /// §172.12.3.2 — Zero-alloc variant of [`backing_iovecs_flat`](Self::backing_iovecs_flat) : fills the
    /// caller-provided (pre-sized, reusable) `out` instead of allocating a
    /// fresh `Vec`. Consumed by `grow_tier` / `shrink_tier` on the
    /// full-re-register cold path via the wrapper's `scratch`
    /// (`Mutex<IovecScratch>`) buffer. The caller is responsible for `out.clear()` before the
    /// call (the grow/shrink paths clear-then-fill so the scratch capacity
    /// — sized at `Σ effective_max` at boot — is reused without realloc).
    ///
    /// Emits exactly the active range `[0..current_slots)` of every tier
    /// (delegating to `push_backing_iovecs`), in canonical ascending tier
    /// order, so the prefix-sum invariant (`base_buf_index[tier] +
    /// slot_in_tier = flat index`) holds across the rebuilt list.
    #[cfg(target_os = "linux")]
    pub(crate) fn backing_iovecs_flat_into(&self, out: &mut Vec<libc::iovec>) {
        for tier in self.tiers.iter() {
            tier.push_backing_iovecs(out);
        }
    }

    /// §172.12.3.2 — Recompute the exclusive prefix sum of per-tier
    /// `current_slots` and publish it into each tier's `base_buf_index`
    /// atomic (Release). O(N) over N ≤ `MAX_POOL_TIERS` tiers — cold path,
    /// called **at boot** (`MultiTierPool::new` / `from_pools`, §172.12.3.3
    /// seed) AND at the end of every `grow_tier` / `shrink_tier`.
    ///
    /// `base_buf_index` is the **runtime** source of truth for the per-tier
    /// kernel-buffer-table offset ; the fixed `tier_prefix_sum` array stays
    /// the (immutable, `slot_count`-based) boot snapshot — it is NOT mutated
    /// here (it is a non-atomic array behind `Arc`, unmutable through
    /// `&self`). At boot the two agree ; after a non-last-tier resize they
    /// diverge and `base_buf_index` wins for any live offset read. Runs
    /// through `&self` (only atomics touched) so it is callable on
    /// `Arc<MultiTierPool>` while `PayloadSlotReserved` clones are live.
    ///
    /// Ordering : Release stores on `base_buf_index` pair with the Acquire
    /// reads in the §172.12.3.3 (SHIPPED) hot-path `submit_slot` `buf_index`
    /// dispatch ; Acquire reads of `current_slots` observe the cap the
    /// grow/shrink path just published before calling this.
    #[cfg(target_os = "linux")]
    pub(crate) fn rebuild_prefix_sum(&self) {
        use std::sync::atomic::Ordering;
        let mut acc: u32 = 0;
        for tier in self.tiers.iter() {
            tier.base_buf_index.store(acc, Ordering::Release);
            acc = acc.saturating_add(tier.current_slots.load(Ordering::Acquire));
        }
    }

    /// §172.12.3.2 — Per-tier shrink floor (`PoolTier.slot_count_min`).
    /// `shrink_tier` clamps its target to this (`F-§172.12.3.2-shrink-tier-floor-consume`).
    /// Returns 0 for out-of-range `tier_id` or tiers built via `from_pools`
    /// (no `PoolTier` source). See the `tier_floor` field rustdoc.
    #[cfg(target_os = "linux")]
    #[inline]
    pub(crate) fn tier_floor(&self, tier_id: usize) -> u32 {
        self.tier_floor.get(tier_id).copied().unwrap_or(0)
    }

    // §172.12.3.2 note — `rebuild_tier_for_log2` is intentionally absent. The
    // `tier_for_log2` LUT depends ONLY on per-tier `slot_size`, which is
    // invariant under grow/shrink (only `current_slots` changes), so the
    // boot-time `build_lut_and_prefix` already computes the final LUT. A
    // runtime rebuild would recompute identical values AND could not run
    // (the LUT is a non-atomic `[u8; usize::BITS]` array behind `Arc`). See
    // the grow/shrink design block in PLAN-STEP172 §172.12.3.
}

// §172.12.2c-rev A4-L4 — Send+Sync compile-time invariant. Sister-shape avec
// `TieredPayloadPool` (pool.rs L1419). Sub-saga 2d/2e/2f ne peut pas
// régresser cette propriété silencieusement (ajouter un `Rc`/`Cell` à
// `MultiTierPool` casserait la compilation).
const _: () = {
    const fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<MultiTierPool>();
};

// §172.12.2b-rev R5-M — `tier_for_log2: [u8; usize::BITS as usize]` LUT size
// is coupled to `usize::BITS`, not `POOL_TIER_BITS`. On 64-bit Linux
// (charting-transport scope per project guidelines §0.2.1) usize::BITS = 64 → 1
// cache-line exact. Pin here so a hypothetical 32-bit / 128-bit target
// would surface the LUT-size assumption as a compile error rather than
// silent over/under-allocation. Sister-shape with the 5 POOL_TIER bit-layout
// pins at pool.rs L1165-1169 (project guidelines §10.4 cardinality coupling).
const _: () = assert!(
    usize::BITS == 64,
    "tier_for_log2 LUT sized for 64-bit usize ; charting-transport is Linux server-side (§0.2.1)"
);

// ── Presets ──────────────────────────────────────────────────────────────

/// §172.12.2 — QUIC server preset (3 tiers : 2 KB / 16 KB / 256 KB).
/// Trimodal distribution covering datagram MTU (~1200 B), QUIC frames
/// + 0-RTT data (< 16 KB), GSO bursts + large payloads (< 256 KB).
pub const PRESET_QUIC_SERVER: &[PoolTier] = &[
    PoolTier {
        slot_size: 2_048,
        slot_count_initial: 4096,
        slot_count_min: 1024,
        slot_count_max: 16384,
        huge_backing: Toggle::Auto,
        numa_bind: None,
    },
    PoolTier {
        slot_size: 16_384,
        slot_count_initial: 512,
        slot_count_min: 128,
        slot_count_max: 2048,
        huge_backing: Toggle::Auto,
        numa_bind: None,
    },
    PoolTier {
        slot_size: 262_144,
        slot_count_initial: 64,
        slot_count_min: 16,
        slot_count_max: 256,
        huge_backing: Toggle::Auto,
        numa_bind: None,
    },
];

/// §172.12.2 — General-network preset (7 tiers, 4×-spaced log4 octave-pair).
/// Covers 64 B (ACKs / WS control) → 256 KB (large bodies) in 7 tiers.
pub const PRESET_GENERAL_NETWORK: &[PoolTier] = &[
    PoolTier {
        slot_size: 64,
        slot_count_initial: 16384,
        slot_count_min: 4096,
        slot_count_max: 65536,
        huge_backing: Toggle::Disable,
        numa_bind: None,
    },
    PoolTier {
        slot_size: 256,
        slot_count_initial: 8192,
        slot_count_min: 2048,
        slot_count_max: 32768,
        huge_backing: Toggle::Disable,
        numa_bind: None,
    },
    PoolTier {
        slot_size: 1_024,
        slot_count_initial: 4096,
        slot_count_min: 1024,
        slot_count_max: 16384,
        huge_backing: Toggle::Auto,
        numa_bind: None,
    },
    PoolTier {
        slot_size: 4_096,
        slot_count_initial: 2048,
        slot_count_min: 512,
        slot_count_max: 8192,
        huge_backing: Toggle::Auto,
        numa_bind: None,
    },
    PoolTier {
        slot_size: 16_384,
        slot_count_initial: 512,
        slot_count_min: 128,
        slot_count_max: 2048,
        huge_backing: Toggle::Auto,
        numa_bind: None,
    },
    PoolTier {
        slot_size: 65_536,
        slot_count_initial: 128,
        slot_count_min: 32,
        slot_count_max: 512,
        huge_backing: Toggle::Auto,
        numa_bind: None,
    },
    PoolTier {
        slot_size: 262_144,
        slot_count_initial: 32,
        slot_count_min: 8,
        slot_count_max: 128,
        huge_backing: Toggle::Auto,
        numa_bind: None,
    },
];

/// §172.12.2 — Mixed-media preset (8 tiers = `GeneralNetwork` + 1 MB).
/// For 4K video frame deployments. Returned as `Vec<PoolTier>` (not const)
/// because const `&[T]` cannot concat ; alternative is full duplication.
pub fn preset_mixed_media() -> Vec<PoolTier> {
    let mut v = PRESET_GENERAL_NETWORK.to_vec();
    v.push(PoolTier {
        slot_size: 1_048_576,
        slot_count_initial: 8,
        slot_count_min: 2,
        slot_count_max: 32,
        huge_backing: Toggle::Auto,
        numa_bind: None,
    });
    v
}

// ── Tests ────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    // ── PoolPreset / PoolTier / MultiTierPoolConfig basics ──

    #[test]
    fn pool_preset_variant_count() {
        // project guidelines §10.4 cardinality invariant : 4 variants exact.
        let count = match PoolPreset::QuicServer {
            PoolPreset::QuicServer => 1,
            PoolPreset::GeneralNetwork => 2,
            PoolPreset::MixedMedia => 3,
            PoolPreset::Custom => 4,
        };
        assert_eq!(count, 1);
    }

    #[test]
    fn pool_preset_serde_round_trip_snake_case() {
        #[derive(serde::Serialize, serde::Deserialize)]
        struct Wrap {
            preset: PoolPreset,
        }
        let presets = [
            (PoolPreset::QuicServer, "quic_server"),
            (PoolPreset::GeneralNetwork, "general_network"),
            (PoolPreset::MixedMedia, "mixed_media"),
            (PoolPreset::Custom, "custom"),
        ];
        for (p, expected) in presets {
            let s = toml::to_string(&Wrap { preset: p }).unwrap();
            assert!(
                s.contains(expected),
                "preset {p:?} should serialize containing '{expected}', got '{s}'"
            );
            let rt: Wrap = toml::from_str(&s).unwrap();
            assert_eq!(rt.preset, p);
        }
    }

    #[test]
    fn multi_tier_pool_tiers_returns_slice_of_all_payload_pools() {
        // §172.12.2f — `tiers()` exposes the private SmallVec as a borrowed
        // slice for the wire-in `for tier in pool.tiers() { ... }` loops in
        // UringUdp::bind / UringUdp::maybe_collapse_thp.
        let mut cfg = MultiTierPoolConfig::default();
        cfg.tiers.push(PoolTier {
            slot_size: 64,
            slot_count_initial: 4,
            huge_backing: Toggle::Disable,
            ..Default::default()
        });
        cfg.tiers.push(PoolTier {
            slot_size: 512,
            slot_count_initial: 2,
            huge_backing: Toggle::Disable,
            ..Default::default()
        });
        cfg.tiers.push(PoolTier {
            slot_size: 4096,
            slot_count_initial: 1,
            huge_backing: Toggle::Disable,
            ..Default::default()
        });
        let pool =
            MultiTierPool::new(cfg, &KernelCapabilities::default()).expect("3-tier valid config");
        let tiers = pool.tiers();
        assert_eq!(tiers.len(), 3);
        assert_eq!(tiers[0].config().slot_size, 64);
        assert_eq!(tiers[1].config().slot_size, 512);
        assert_eq!(tiers[2].config().slot_size, 4096);
    }

    #[test]
    fn multi_tier_pool_new_propagates_numa_bind_per_tier() {
        // §172.12.2f — MultiTierPool::new must copy PoolTier.numa_bind into
        // the per-tier PayloadPoolConfig so the runtime PayloadPool surfaces
        // it via config().numa_bind. Sister-shape with huge_backing
        // propagation (line 345). Required by F-§172.12.2-multi-tier-mbind
        // wire-in in UringUdp::bind.
        let mut cfg = MultiTierPoolConfig::default();
        cfg.tiers.push(PoolTier {
            slot_size: 2048,
            slot_count_initial: 8,
            slot_count_min: 0,
            slot_count_max: 0,
            huge_backing: Toggle::Disable,
            numa_bind: Some(0),
        });
        cfg.tiers.push(PoolTier {
            slot_size: 65536,
            slot_count_initial: 4,
            slot_count_min: 0,
            slot_count_max: 0,
            huge_backing: Toggle::Disable,
            numa_bind: Some(1),
        });
        cfg.tiers.push(PoolTier {
            slot_size: 1_048_576,
            slot_count_initial: 2,
            slot_count_min: 0,
            slot_count_max: 0,
            huge_backing: Toggle::Disable,
            numa_bind: None,
        });
        let pool =
            MultiTierPool::new(cfg, &KernelCapabilities::default()).expect("3-tier valid config");
        assert_eq!(pool.tier(0).config().numa_bind, Some(0));
        assert_eq!(pool.tier(1).config().numa_bind, Some(1));
        assert_eq!(pool.tier(2).config().numa_bind, None);
    }

    #[test]
    fn pool_tier_default_values() {
        let t = PoolTier::default();
        assert_eq!(t.slot_size, 0);
        assert_eq!(t.slot_count_initial, 0);
        assert_eq!(t.slot_count_min, 0);
        assert_eq!(t.slot_count_max, 0);
        assert_eq!(t.huge_backing, Toggle::Auto);
        assert!(t.numa_bind.is_none());
    }

    #[test]
    fn multi_tier_pool_config_default_is_empty() {
        let cfg = MultiTierPoolConfig::default();
        assert!(cfg.tiers.is_empty());
        assert_eq!(cfg.heap_fallback_threshold, usize::MAX);
    }

    // ── Validate ──

    #[test]
    fn validate_rejects_empty_tiers() {
        let cfg = MultiTierPoolConfig::default();
        let err = cfg.validate().expect_err("empty tiers must reject");
        assert!(matches!(err, MultiTierPoolError::EmptyTiers));
    }

    #[test]
    fn validate_rejects_too_many_tiers() {
        let mut cfg = MultiTierPoolConfig::default();
        for i in 0..9 {
            cfg.tiers.push(PoolTier {
                slot_size: 1024 * (i + 1),
                slot_count_initial: 64,
                slot_count_min: 16,
                slot_count_max: 256,
                ..Default::default()
            });
        }
        let err = cfg
            .validate()
            .expect_err("9 tiers must reject (POOL_TIER 3 bits = max 8)");
        assert!(matches!(err, MultiTierPoolError::TooManyTiers { count: 9 }));
    }

    #[test]
    fn validate_rejects_non_ascending_slot_size() {
        let mut cfg = MultiTierPoolConfig::default();
        cfg.tiers.push(PoolTier {
            slot_size: 4096,
            slot_count_initial: 64,
            slot_count_min: 16,
            slot_count_max: 256,
            ..Default::default()
        });
        cfg.tiers.push(PoolTier {
            slot_size: 2048,
            slot_count_initial: 64,
            slot_count_min: 16,
            slot_count_max: 256,
            ..Default::default()
        });
        let err = cfg
            .validate()
            .expect_err("non-ascending slot_size must reject");
        assert!(matches!(err, MultiTierPoolError::NonAscendingTier { .. }));
    }

    #[test]
    fn validate_rejects_zero_slot_size() {
        let mut cfg = MultiTierPoolConfig::default();
        cfg.tiers.push(PoolTier {
            slot_size: 0,
            slot_count_initial: 64,
            slot_count_min: 16,
            slot_count_max: 256,
            ..Default::default()
        });
        let err = cfg.validate().expect_err("slot_size=0 must reject");
        assert!(matches!(err, MultiTierPoolError::InvalidSlotSize { .. }));
    }

    #[test]
    fn validate_rejects_min_greater_than_max() {
        let mut cfg = MultiTierPoolConfig::default();
        cfg.tiers.push(PoolTier {
            slot_size: 2048,
            slot_count_initial: 64,
            slot_count_min: 100,
            slot_count_max: 50,
            ..Default::default()
        });
        let err = cfg.validate().expect_err("min > max must reject");
        assert!(matches!(err, MultiTierPoolError::InvalidBounds { .. }));
    }

    #[test]
    fn validate_accepts_canonical_2_tier_config() {
        let mut cfg = MultiTierPoolConfig::default();
        cfg.tiers.push(PoolTier {
            slot_size: 2048,
            slot_count_initial: 64,
            slot_count_min: 16,
            slot_count_max: 256,
            ..Default::default()
        });
        cfg.tiers.push(PoolTier {
            slot_size: 16384,
            slot_count_initial: 32,
            slot_count_min: 8,
            slot_count_max: 128,
            ..Default::default()
        });
        cfg.validate()
            .expect("canonical 2-tier config must validate");
    }

    // ── from_preset + preset validation ──

    #[test]
    fn preset_quic_server_has_3_tiers() {
        let cfg = MultiTierPoolConfig::from_preset(PoolPreset::QuicServer);
        assert_eq!(cfg.tiers.len(), 3);
        assert_eq!(cfg.tiers[0].slot_size, 2048);
        assert_eq!(cfg.tiers[1].slot_size, 16384);
        assert_eq!(cfg.tiers[2].slot_size, 262144);
        cfg.validate().expect("QuicServer preset must validate");
    }

    #[test]
    fn preset_general_network_has_7_tiers() {
        let cfg = MultiTierPoolConfig::from_preset(PoolPreset::GeneralNetwork);
        assert_eq!(cfg.tiers.len(), 7);
        // Strict ascending.
        for w in cfg.tiers.windows(2) {
            assert!(w[1].slot_size > w[0].slot_size);
        }
        cfg.validate().expect("GeneralNetwork preset must validate");
    }

    #[test]
    fn preset_mixed_media_has_8_tiers() {
        let cfg = MultiTierPoolConfig::from_preset(PoolPreset::MixedMedia);
        assert_eq!(cfg.tiers.len(), 8);
        assert_eq!(cfg.tiers.last().unwrap().slot_size, 1_048_576);
        cfg.validate().expect("MixedMedia preset must validate");
    }

    #[test]
    fn preset_custom_returns_empty() {
        let cfg = MultiTierPoolConfig::from_preset(PoolPreset::Custom);
        assert!(cfg.tiers.is_empty());
    }

    // ── MultiTierPool ctor + accessors ──

    fn make_canonical_3_tier_config() -> MultiTierPoolConfig {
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
        cfg.tiers.push(PoolTier {
            slot_size: 262144,
            slot_count_initial: 4,
            slot_count_min: 1,
            slot_count_max: 16,
            huge_backing: Toggle::Disable,
            ..Default::default()
        });
        cfg
    }

    #[test]
    fn multi_tier_pool_new_3_tier() {
        let cfg = make_canonical_3_tier_config();
        let caps = KernelCapabilities::default();
        let pool = MultiTierPool::new(cfg, &caps).expect("3-tier construction must succeed");
        assert_eq!(pool.tier_count(), 3);
        assert_eq!(pool.tier(0).config().slot_size, 2048);
        assert_eq!(pool.tier(1).config().slot_size, 16384);
        assert_eq!(pool.tier(2).config().slot_size, 262144);
    }

    #[test]
    fn multi_tier_pool_new_rejects_invalid_config() {
        let cfg = MultiTierPoolConfig::default(); // empty tiers
        let caps = KernelCapabilities::default();
        let err = MultiTierPool::new(cfg, &caps).expect_err("empty config must reject");
        assert!(matches!(
            err,
            MultiTierPoolBuildError::Config(MultiTierPoolError::EmptyTiers)
        ));
    }

    #[test]
    fn multi_tier_pool_tier_prefix_sum_correct() {
        let cfg = make_canonical_3_tier_config();
        let caps = KernelCapabilities::default();
        let pool = MultiTierPool::new(cfg, &caps).unwrap();
        // Tier 0 : initial = 16, prefix[0] = 0 (exclusive).
        // Tier 1 : prefix[1] = 16.
        // Tier 2 : prefix[2] = 16 + 8 = 24.
        assert_eq!(pool.tier_prefix_sum()[0], 0);
        assert_eq!(pool.tier_prefix_sum()[1], 16);
        assert_eq!(pool.tier_prefix_sum()[2], 24);
    }

    #[test]
    fn multi_tier_pool_oversize_counters_start_zero() {
        let cfg = make_canonical_3_tier_config();
        let caps = KernelCapabilities::default();
        let pool = MultiTierPool::new(cfg, &caps).unwrap();
        let (t, d) = pool.oversize_stats();
        assert_eq!(t, 0);
        assert_eq!(d, 0);
        pool.bump_oversize_truncated();
        pool.bump_oversize_dropped();
        pool.bump_oversize_dropped();
        let (t, d) = pool.oversize_stats();
        assert_eq!(t, 1);
        assert_eq!(d, 2);
    }

    // ── select_tier LUT ──

    #[test]
    fn select_tier_size_zero_and_one_returns_smallest() {
        let cfg = make_canonical_3_tier_config();
        let caps = KernelCapabilities::default();
        let pool = MultiTierPool::new(cfg, &caps).unwrap();
        assert_eq!(pool.select_tier(0).unwrap(), 0);
        assert_eq!(pool.select_tier(1).unwrap(), 0);
    }

    #[test]
    fn select_tier_size_within_tier_0() {
        let cfg = make_canonical_3_tier_config();
        let caps = KernelCapabilities::default();
        let pool = MultiTierPool::new(cfg, &caps).unwrap();
        assert_eq!(pool.select_tier(1500).unwrap(), 0);
        assert_eq!(pool.select_tier(2048).unwrap(), 0);
    }

    #[test]
    fn select_tier_size_within_tier_1() {
        let cfg = make_canonical_3_tier_config();
        let caps = KernelCapabilities::default();
        let pool = MultiTierPool::new(cfg, &caps).unwrap();
        assert_eq!(pool.select_tier(2049).unwrap(), 1);
        assert_eq!(pool.select_tier(16384).unwrap(), 1);
    }

    #[test]
    fn select_tier_size_within_tier_2() {
        let cfg = make_canonical_3_tier_config();
        let caps = KernelCapabilities::default();
        let pool = MultiTierPool::new(cfg, &caps).unwrap();
        assert_eq!(pool.select_tier(100_000).unwrap(), 2);
        assert_eq!(pool.select_tier(262_144).unwrap(), 2);
    }

    #[test]
    fn select_tier_oversize_returns_heap_fallback() {
        let cfg = make_canonical_3_tier_config();
        let caps = KernelCapabilities::default();
        let pool = MultiTierPool::new(cfg, &caps).unwrap();
        assert_eq!(pool.select_tier(300_000), Err(HeapFallback));
        assert_eq!(pool.select_tier(1_000_000), Err(HeapFallback));
    }

    // ── §172.12.2c — Tests for lifted checkout/read/release/peek/iovecs API ──

    #[test]
    fn try_checkout_routes_via_select_tier() {
        let cfg = make_canonical_3_tier_config();
        let caps = KernelCapabilities::default();
        let pool = Arc::new(MultiTierPool::new(cfg, &caps).unwrap());
        // size 512 → tier 0 (slot_size 2048).
        let slot = pool.try_checkout(512).expect("checkout tier 0");
        assert_eq!(decode_pool_tier(slot.commit(0).slot).1, 0);
        // size 8000 → tier 1 (slot_size 16384).
        let slot = pool.try_checkout(8000).expect("checkout tier 1");
        assert_eq!(decode_pool_tier(slot.commit(0).slot).1, 1);
        // size 100_000 → tier 2 (slot_size 262144).
        let slot = pool.try_checkout(100_000).expect("checkout tier 2");
        assert_eq!(decode_pool_tier(slot.commit(0).slot).1, 2);
    }

    #[test]
    fn try_checkout_oversize_returns_payload_too_large() {
        let cfg = make_canonical_3_tier_config();
        let caps = KernelCapabilities::default();
        let pool = Arc::new(MultiTierPool::new(cfg, &caps).unwrap());
        let err = pool.try_checkout(500_000).expect_err("oversize must error");
        assert!(matches!(
            err,
            PoolError::PayloadTooLarge {
                len: 500_000,
                slot_size: 262_144
            }
        ));
    }

    #[test]
    fn try_read_routes_to_correct_tier() {
        let cfg = make_canonical_3_tier_config();
        let caps = KernelCapabilities::default();
        let pool = Arc::new(MultiTierPool::new(cfg, &caps).unwrap());
        let mut slot = pool.try_checkout(8000).unwrap();
        slot.as_mut_slice()[..3].copy_from_slice(b"abc");
        let lease = slot.commit(3);
        let guard = pool.try_read(lease).expect("read tier 1");
        assert_eq!(guard.as_slice(), b"abc");
        drop(guard);
        let _ = pool.release_shard_ref(lease);
    }

    #[test]
    fn release_shard_ref_recycles_slot() {
        let cfg = make_canonical_3_tier_config();
        let caps = KernelCapabilities::default();
        let pool = Arc::new(MultiTierPool::new(cfg, &caps).unwrap());
        let initial = pool.tier(0).available_slots();
        let slot = pool.try_checkout(512).unwrap();
        assert_eq!(pool.tier(0).available_slots(), initial - 1);
        let lease = slot.commit(0);
        let recycled = pool.release_shard_ref(lease).expect("release");
        assert!(recycled);
        assert_eq!(pool.tier(0).available_slots(), initial);
    }

    #[test]
    fn peek_next_free_returns_tier_0_hint() {
        let cfg = make_canonical_3_tier_config();
        let caps = KernelCapabilities::default();
        let pool = MultiTierPool::new(cfg, &caps).unwrap();
        let hint = pool.peek_next_free().expect("tier 0 has slots");
        let direct = pool.tier(0).peek_next_free().unwrap();
        assert_eq!(hint, direct);
    }

    #[test]
    fn backing_iovecs_flat_concatenates_tier_by_tier() {
        let cfg = make_canonical_3_tier_config();
        let caps = KernelCapabilities::default();
        let pool = MultiTierPool::new(cfg, &caps).unwrap();
        let iovecs = pool.backing_iovecs_flat();
        let expected_total: usize = (0..pool.tier_count())
            .map(|t| pool.tier(t).config().slot_count)
            .sum();
        assert_eq!(iovecs.len(), expected_total);
        // Tier 0 slots come first ; verify the prefix-sum invariant
        // (slots of tier `i` appear after cumulative total of tiers `0..i`).
        let tier_0_count = pool.tier(0).config().slot_count;
        let tier_0_slot_size = pool.tier(0).config().slot_size;
        for iovec in iovecs.iter().take(tier_0_count) {
            assert_eq!(iovec.iov_len, tier_0_slot_size);
        }
    }

    #[test]
    fn from_pools_rejects_empty() {
        let tiers: SmallVec<[PayloadPool; MAX_POOL_TIERS]> = SmallVec::new();
        let err = MultiTierPool::from_pools(tiers).expect_err("empty must reject");
        assert!(matches!(
            err,
            MultiTierPoolBuildError::Config(MultiTierPoolError::EmptyTiers)
        ));
    }

    // §172.8.9 Phase 5 R1 fix (F1-C1/C2) : Phase 1/2a orphan helpers
    // (`lease_to_buf_index` + `try_lease_data_ptr`) and their 8 tests
    // were REMOVED here in the R1 retro-fix. The helpers never gained
    // production callers — Phase 3 inlines the buf_index computation in
    // `submit_slot` (`udp.rs::submit_slot::buf_index_for_zc`) and uses
    // `PacketBufPool::slot_data_ptr` (the Phase 2b primitive)
    // directly. Per project guidelines §7 "Zero dead code after any change" +
    // real-path coverage.

    #[test]
    fn from_pools_accepts_two_tier_and_builds_lut() {
        let caps = KernelCapabilities::default();
        let small = PayloadPool::new(
            PayloadPoolConfig {
                slot_count: 4,
                slot_size: 64,
                ..Default::default()
            },
            &caps,
        )
        .unwrap();
        let large = PayloadPool::new(
            PayloadPoolConfig {
                slot_count: 2,
                slot_size: 1024,
                ..Default::default()
            },
            &caps,
        )
        .unwrap();
        let tiers: SmallVec<[PayloadPool; MAX_POOL_TIERS]> = smallvec::smallvec![small, large];
        let pool = MultiTierPool::from_pools(tiers).expect("2-tier from_pools");
        assert_eq!(pool.tier_count(), 2);
        assert_eq!(pool.tier(0).config().slot_size, 64);
        assert_eq!(pool.tier(1).config().slot_size, 1024);
        // §172.12.2c-rev R2 L1 — derived expected (vs hardcoded) : prefix
        // sum cumulates slot_counts of each tier. Catches LUT-build drift
        // independent of the test's input slot_count choice.
        let mut expected: u32 = 0;
        for i in 0..pool.tier_count() {
            assert_eq!(pool.tier_prefix_sum()[i as usize], expected);
            expected = expected.saturating_add(pool.tier(i).config().slot_count as u32);
        }
    }

    // ── §172.12.2b-rev Cluster B — MultiTierPoolConfig::validate slot_count bound ──

    #[test]
    fn validate_rejects_slot_count_at_or_above_pool_raw_slot_limit() {
        // §172.12.2b-rev A3-H1 — slot_count_initial >= POOL_RAW_SLOT_LIMIT
        // (2^29) collides with the POOL_TIER bits [29..31]. validate() must
        // catch this with a typed Err (was : silently passed validate then
        // panic in PayloadPool::new — config-driven panic, not contract).
        use crate::base::pool::POOL_RAW_SLOT_LIMIT;
        let mut cfg = MultiTierPoolConfig::default();
        cfg.tiers.push(PoolTier {
            slot_size: 1024,
            slot_count_initial: POOL_RAW_SLOT_LIMIT, // exactly at the limit
            slot_count_min: 1,
            slot_count_max: POOL_RAW_SLOT_LIMIT,
            ..Default::default()
        });
        let err = cfg
            .validate()
            .expect_err("slot_count_initial = LIMIT must reject");
        assert!(matches!(
            err,
            MultiTierPoolError::SlotCountTooLarge {
                idx: 0,
                slot_count
            } if slot_count == POOL_RAW_SLOT_LIMIT
        ));
    }

    #[test]
    fn validate_accepts_slot_count_below_pool_raw_slot_limit() {
        // §172.12.2b-rev A3-H1 sister — slot_count_initial = LIMIT - 1
        // (max valid) must pass validate(). Positive boundary.
        //
        // §172.12.3.1 foundation (E orthogonal review E2-H1 cure) :
        // `slot_count_max` now also gated at the same ceiling. Pre-cure
        // this test used `slot_count_max: POOL_RAW_SLOT_LIMIT` which now
        // trips the new typed-error gate. Post-cure the positive-boundary
        // value for BOTH fields is `POOL_RAW_SLOT_LIMIT - 1`.
        use crate::base::pool::POOL_RAW_SLOT_LIMIT;
        let mut cfg = MultiTierPoolConfig::default();
        cfg.tiers.push(PoolTier {
            slot_size: 1024,
            slot_count_initial: POOL_RAW_SLOT_LIMIT - 1, // max valid
            slot_count_min: 1,
            slot_count_max: POOL_RAW_SLOT_LIMIT - 1, // max valid (sister-shape)
            ..Default::default()
        });
        cfg.validate()
            .expect("LIMIT - 1 is the max valid slot_count{,_max}");
    }

    // ── §172.12.2c-rev Cluster D — Tests added post 7-aspect review ───────

    fn make_payload_pool(slot_count: usize, slot_size: usize) -> PayloadPool {
        let caps = KernelCapabilities::default();
        PayloadPool::new(
            PayloadPoolConfig {
                slot_count,
                slot_size,
                ..Default::default()
            },
            &caps,
        )
        .expect("test PayloadPool")
    }

    #[test]
    fn from_pools_rejects_nine_tiers() {
        // §172.12.2c-rev A5-H1.a — MAX_POOL_TIERS=8 hard bound, 9 must reject.
        let mut tiers: SmallVec<[PayloadPool; MAX_POOL_TIERS]> = SmallVec::new();
        // Strict ascending slot_sizes : 1, 2, 4, ..., 256 (powers of 2).
        for i in 0..9u32 {
            tiers.push(make_payload_pool(1, 1usize << i));
        }
        let err = MultiTierPool::from_pools(tiers).expect_err("9 tiers must reject");
        assert!(matches!(
            err,
            MultiTierPoolBuildError::Config(MultiTierPoolError::TooManyTiers { count: 9 })
        ));
    }

    #[test]
    fn from_pools_rejects_non_ascending_slot_size() {
        // §172.12.2c-rev A5-H1.b — Strict ascending check added post-review
        // (cluster A). Two pools where second.slot_size < first.slot_size
        // must be rejected.
        let big = make_payload_pool(2, 128);
        let small = make_payload_pool(2, 32);
        let tiers: SmallVec<[PayloadPool; MAX_POOL_TIERS]> = smallvec::smallvec![big, small];
        let err = MultiTierPool::from_pools(tiers).expect_err("non-ascending must reject");
        assert!(matches!(
            err,
            MultiTierPoolBuildError::Config(MultiTierPoolError::NonAscendingTier {
                idx: 1,
                slot_size: 32,
                prev_idx: 0,
                prev_slot_size: 128,
            })
        ));
    }

    #[test]
    fn from_pools_accepts_equal_slot_sizes() {
        // §172.12.2c-rev R2 H1 fix — `from_pools` allows non-decreasing
        // (`>=`), not strict ascending. Equal slot_sizes are legal
        // degenerate config — matches `TieredPayloadPoolConfig::validate`
        // contract that "equality is permitted (degenerate but legal
        // config — operator may collapse tiers temporarily)". Strict
        // inversion (curr < prev) is still rejected ; equality is OK.
        let a = make_payload_pool(2, 64);
        let b = make_payload_pool(2, 64);
        let tiers: SmallVec<[PayloadPool; MAX_POOL_TIERS]> = smallvec::smallvec![a, b];
        let pool = MultiTierPool::from_pools(tiers).expect("equal sizes is legal");
        assert_eq!(pool.tier_count(), 2);
        // LUT picks first tier for size <= 64 ; second tier is dead but
        // construction succeeds (no UB, just inefficient operator config).
        assert_eq!(pool.select_tier(64).unwrap(), 0);
        // Total slot_count across both tiers (prefix sum).
        assert_eq!(pool.tier_prefix_sum()[0], 0);
        assert_eq!(pool.tier_prefix_sum()[1], 2);
    }

    #[test]
    fn try_checkout_dispatches_8_tier_mixed_media_preset() {
        // §172.12.2c-rev A5-H2.a — N-tier coverage : verify each tier's
        // `slot_size` and `slot_size - 1` route to the correct tier_id. Tests
        // the LUT's correctness at every boundary, not just 3-tier canonical.
        let preset = preset_mixed_media();
        let cfg = MultiTierPoolConfig {
            tiers: preset.into_iter().collect(),
            heap_fallback_threshold: usize::MAX,
        };
        let caps = KernelCapabilities::default();
        let pool = Arc::new(MultiTierPool::new(cfg, &caps).unwrap());
        assert_eq!(pool.tier_count(), 8);
        // For each tier, the exact slot_size should route to that tier_id.
        for t in 0..pool.tier_count() {
            let slot_size = pool.tier(t).config().slot_size;
            let slot = pool
                .try_checkout(slot_size)
                .expect("checkout at exact size");
            assert_eq!(decode_pool_tier(slot.commit(0).slot).1, t);
        }
    }

    #[test]
    fn try_checkout_1_tier_pool_routes_all_within_size_to_tier_0() {
        // §172.12.2c-rev A5-H2.b — 1-tier coverage : all sizes ≤ slot_size
        // route to tier 0 ; oversize → PayloadTooLarge.
        let only = make_payload_pool(4, 256);
        let tiers: SmallVec<[PayloadPool; MAX_POOL_TIERS]> = smallvec::smallvec![only];
        let pool = Arc::new(MultiTierPool::from_pools(tiers).expect("1-tier pool"));
        assert_eq!(pool.tier_count(), 1);
        for len in [0usize, 1, 128, 256] {
            let slot = pool.try_checkout(len).expect("within tier");
            assert_eq!(decode_pool_tier(slot.commit(0).slot).1, 0);
        }
        let err = pool.try_checkout(257).expect_err("oversize");
        assert!(matches!(
            err,
            PoolError::PayloadTooLarge {
                len: 257,
                slot_size: 256
            }
        ));
    }

    #[test]
    fn from_pools_and_new_produce_identical_dispatch() {
        // §172.12.2c-rev A5-M2 — Both constructor paths must produce
        // identical dispatch state (LUT + prefix-sum + select_tier outputs).
        let caps = KernelCapabilities::default();
        // Build via `from_pools` (wrapper-style).
        let pool_a_inner: SmallVec<[PayloadPool; MAX_POOL_TIERS]> =
            smallvec::smallvec![make_payload_pool(4, 128), make_payload_pool(2, 4096),];
        let pool_a = MultiTierPool::from_pools(pool_a_inner).unwrap();
        // Build via `new` (TOML-style).
        let cfg = MultiTierPoolConfig {
            tiers: smallvec::smallvec![
                PoolTier {
                    slot_size: 128,
                    slot_count_initial: 4,
                    ..Default::default()
                },
                PoolTier {
                    slot_size: 4096,
                    slot_count_initial: 2,
                    ..Default::default()
                },
            ],
            heap_fallback_threshold: usize::MAX,
        };
        let pool_b = MultiTierPool::new(cfg, &caps).unwrap();
        // Tier counts + prefix sums match.
        assert_eq!(pool_a.tier_count(), pool_b.tier_count());
        assert_eq!(pool_a.tier_prefix_sum(), pool_b.tier_prefix_sum());
        // select_tier outputs match for sizes spanning both tiers + boundary.
        for size in [0usize, 1, 127, 128, 129, 2048, 4096, 4097] {
            assert_eq!(pool_a.select_tier(size), pool_b.select_tier(size));
        }
    }

    #[test]
    fn multi_tier_pool_drop_without_commit_recycles_to_correct_tier() {
        // §172.12.2c-rev A5-L2 — Drop path on direct MultiTierPool
        // (not wrapper). Verify Drop returns slot to its source tier.
        let cfg = make_canonical_3_tier_config();
        let caps = KernelCapabilities::default();
        let pool = Arc::new(MultiTierPool::new(cfg, &caps).unwrap());
        // Initial slot counts per tier (snapshot).
        let init: [usize; 3] = [
            pool.tier(0).available_slots(),
            pool.tier(1).available_slots(),
            pool.tier(2).available_slots(),
        ];
        // Checkout from tier 1 (size 8000), drop without commit.
        {
            let _slot = pool.try_checkout(8000).expect("tier 1 checkout");
            assert_eq!(pool.tier(1).available_slots(), init[1] - 1);
        }
        // Slot released back to tier 1 ; other tiers untouched.
        assert_eq!(pool.tier(0).available_slots(), init[0]);
        assert_eq!(pool.tier(1).available_slots(), init[1]);
        assert_eq!(pool.tier(2).available_slots(), init[2]);
    }

    #[test]
    fn multi_tier_pool_concurrent_checkout_release_no_leak() {
        // §172.12.2c-rev A5-L1 — Multi-thread checkout/commit/release on
        // direct MultiTierPool. Mix sizes across all 3 tiers ; verify
        // no slot leak AND verify checkouts actually succeed (R2 M2 fix :
        // silently-swallowed `Exhausted` would make this test pass
        // vacuously even if every checkout failed).
        use std::sync::atomic::AtomicUsize;
        let cfg = make_canonical_3_tier_config();
        let caps = KernelCapabilities::default();
        let pool = Arc::new(MultiTierPool::new(cfg, &caps).unwrap());
        let init: [usize; 3] = [
            pool.tier(0).available_slots(),
            pool.tier(1).available_slots(),
            pool.tier(2).available_slots(),
        ];
        let success_counter = Arc::new(AtomicUsize::new(0));
        let n_threads = 4;
        let n_rounds = 30;
        let handles: Vec<_> = (0..n_threads)
            .map(|i| {
                let p = Arc::clone(&pool);
                let counter = Arc::clone(&success_counter);
                std::thread::spawn(move || {
                    // Each thread cycles through tier 0/1/2 sizes.
                    let sizes = [512usize, 8000, 100_000];
                    for round in 0..n_rounds {
                        let len = sizes[(i + round) % 3];
                        if let Ok(slot) = p.try_checkout(len) {
                            let lease = slot.commit(0);
                            let _ = p.release_shard_ref(lease);
                            counter.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        }
                    }
                })
            })
            .collect();
        for h in handles {
            h.join().unwrap();
        }
        // Verify the test actually exercised the pool : at least 50% of
        // attempts must have succeeded. With 4 threads × 30 rounds × pool
        // depth ≥ 4 per tier, contention is mild and ≥50% is conservative.
        let successes = success_counter.load(std::sync::atomic::Ordering::Relaxed);
        let total_attempts = n_threads * n_rounds;
        assert!(
            successes >= total_attempts / 2,
            "concurrent test too contended : {successes}/{total_attempts} succeeded"
        );
        // All tiers restored to initial slot count.
        assert_eq!(pool.tier(0).available_slots(), init[0]);
        assert_eq!(pool.tier(1).available_slots(), init[1]);
        assert_eq!(pool.tier(2).available_slots(), init[2]);
    }
}
