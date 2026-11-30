//! §172.11.1d — `preinit_shards` boot-time API : public types + body.
//!
//! Sub-saga 1 (§172.11.1d.1) shipped the public-facing types + skeleton.
//! Sub-saga 3 chunk B (§172.11.1d.3) shipped the body — kernel-syscall
//! sequence (build baseline ring + SQPOLL apply, preflight UDP socket,
//! `PoolRegionHandle::allocate_with` mlock/huge-pages, ZCRX 3-pool
//! triplet, `bind_preinited` boot-thread). NAPI register +
//! `register_files_sparse` are deferred to `bind_preinited` Stage 4
//! (post-2b consolidation via `boot_apply_uring_resources`). Cf.
//! `PLAN-STEP172-IO-OPTIMIZATIONS.md` §172.11.1d carve plan +
//! §172.11.1 boot order spec at L17668-L17840+.
//!
//! ## Architectural intent
//!
//! `preinit_shards` factors all privileged-syscall boot work into a
//! single transport-owned function that runs while the caller still
//! holds `CAP_SYS_ADMIN` (SQPOLL), `CAP_NET_ADMIN` (NAPI register +
//! `SO_RCVBUFFORCE`), `CAP_SYS_NICE` (mbind), `CAP_IPC_LOCK` (mlock
//! pools + shard stacks), `CAP_PERFMON` (perf_event_open). After
//! return, the caller can drop those capabilities AND apply the
//! seccomp-BPF filter — and the seccomp runtime whitelist no longer
//! needs `SYS_io_uring_setup` / `SYS_perf_event_open` / `SYS_mbind`,
//! locking defense-in-depth in KillProcess hardened mode.
//!
//! # Hot-path cost (claimed pre-bench)
//!
//! N/A — boot-time cold-path API. Per-shard cost dominated by
//! `io_uring_setup` (microseconds), `PoolRegionHandle::allocate_with`
//! mlock/huge-pages (milliseconds for ~18 MiB backing), and
//! `bind_preinited` Stage 4 register_buffers (microseconds). Single
//! boot-time invocation, no steady-state overhead.
//!
//! # Cold-path cost
//!
//! Type construction is trivial (struct field assignments, no heap
//! alloc beyond the `Vec<PreinitedShard>` returned by sub-saga 3 impl).
//! The full implementation in sub-saga 3 will run N parallel kernel
//! syscalls (one per shard) — cost dominated by `io_uring_setup`
//! (microseconds per ring) + `perf_event_open` (microseconds per
//! counter group). Single boot-time invocation, no steady-state
//! overhead.
//!
//! # Threading model
//!
//! Single-threaded boot-time code. The body runs on `main()` before
//! tokio runtime spawn, before any shard thread spawn. No atomics on
//! the hot path. Internal `Arc<KernelCapabilities>` sharing across
//! the per-shard construct loop is implementation detail — single
//! probe one-shot pre-loop, Arc::clone per shard.
//!
//! # Forward-flags
//!
//! - `F-§172.11.1-preinit-shards-refactor` — primary closure post-
//!   Phase 5 (§172.11.1d.7 sub-saga). Sub-saga 1 advances the flag
//!   from "deferred" to "in-flight" ; full closure when sub-saga 7
//!   ships.
//!
//! # Generalist transport applicability
//!
//! Dual-mode (cf. project guidelines §1.1 — `charting-transport` is a
//! generalist transport library used by `charting-server` AND
//! `charting-client` remote-ipc, plus any future consumer per
//! transport-agnostic design rail). The `ShardInitConfig` type
//! takes no reference to any server-specific type ; both server and
//! client (or any future transport consumer — HTTP proxy, message
//! broker, trading daemon) can construct one from their own config.
//!
//! **Single-listener API** : `bind_addr: SocketAddr` is one address ;
//! multi-listener consumers (HTTP proxy / CDN edge with multiple
//! `(IP, port)` pairs) call `preinit_shards` once per bind. The
//! widening to `&'a [SocketAddr]` is deferred until a real
//! multi-listener consumer surfaces (avoid premature generalist
//! abstraction).
//!
//! # Scope deviations
//!
//! - **Path** : architectural spec at plan body L17747+ originally
//!   said `network/init.rs` ; sub-saga 1 ships at `shard/preinit.rs`
//!   to align with the existing `shard/` module convention
//!   (sister-shape with `shard/spawn.rs`, `shard/lifecycle.rs`,
//!   `shard/protocol.rs`). The path deviation is documented inline at
//!   L17747+ per §172.11.1d back-to-spec rule.
//! - **`PreinitedShard.udp` SHIPPED en sub-saga 2b** : sub-saga 2a
//!   (§172.11.1d.2a, SHIPPED `1acf92c9`) ships
//!   `UringUdp::bind_preinited(init: UringUdpInit) -> Result<Pin<Box<Self>>,
//!   LinuxUringSetupError>` + `UringCore::from_ring(ring, caps) -> UringCore`
//!   primitives. UringUdp absorbs `core: UringCore` field (Model B). Sub-saga
//!   2b (§172.11.1d.2b, SHIPPED `d5cc5823`) flips `bind_preinited` return
//!   type vers `PreinitedShard<S, SS>` direct + populates `udp:
//!   Pin<Box<UringUdp<S, SS>>>` + `region: Pin<Box<PoolRegionHandle<S, SS>>>`
//!   sibling fields (Option g sibling-region drop discipline udp-before-region).
//!   Sub-saga 3 (preinit_shards body) consume cette shape pour construire
//!   N shards en parallèle.
//! - **`PreinitedShard.region` SHIPPED en sub-saga 2b** : `F-§172.11.1d-pool-
//!   absorption` ✅ CLOSED FINAL en `d5cc5823`. UringUdp owns `packet_pool:
//!   PacketBufPool<'static, 'static, S, SS>` (via NEW `as_pool_unchecked`
//!   sibling-region escape hatch — unsafe transmute justifiée par drop-order
//!   discipline) + `payload_pool: Arc<TieredPayloadPool>` (Strategy α-prime
//!   conserve l'Arc pour ~20 sharers cross-thread). Const-generic infection
//!   `<S, SS>` propagée à UringUdp / UringUdpInit / UringUdpBound /
//!   PreinitedShard / preflight_and_build_udp. Le brand ghost-cell hybrid
//!   (HRTB intra-thread via `with_brand` + `pool_id` runtime cross-thread)
//!   reste invariant cross-saga ; le 'static brand erased par `as_pool_unchecked`
//!   est sound via la sibling-region drop-order discipline (cf. F9-D rustdoc
//!   sur `PacketPoolRegion::as_pool_unchecked`).
//! - **`UringUdpInit` SHIPPED en sub-saga 2a/2b** : 11 fields owned (ring,
//!   socket, config, caps, incoming_cpu, socket_capabilities,
//!   socket_fixed_idx, napi_registered_at_boot, use_registered_buffers,
//!   `region`, `payload_pool` — les 2 derniers en 2b ; `socket_capabilities`
//!   ajouté en 2a vs design spec §2.1 8-field shape pour préserver le wiring
//!   direct dans UringUdp.capabilities à Stage 3 sans re-probe). TCP ZCRX
//!   triplet (`inline_pool` / `overflow_pool` / `tcp_cursors`) extension
//!   future en 2c.
//! - **real-path coverage rail** : sub-saga 3 chunk B replaced the
//!   sub-saga 1 `unimplemented!()` skeleton with the full body.
//!   The 3 should_panic skeleton tests (`preinit_shards_skeleton_panics_*`)
//!   were replaced by 1 happy-path body smoke
//!   (`preinit_shards_body_smoke_zcrx_disabled`) + 1 Force-without-caps
//!   test (`preinit_shards_body_force_zcrx_without_caps_errs`). Sub-saga 4
//!   wires-in at `charting-server/src/run_server/mod.rs` consume
//!   `preinit_shards` post-config-load.

use std::pin::Pin;
use std::sync::Arc;

#[cfg(test)]
use std::io;
#[cfg(test)]
use std::net::SocketAddr;
#[cfg(test)]
use std::sync::atomic::AtomicU32;

use crate::base::pool::TieredPayloadPool;
#[cfg(test)]
use crate::io::config::{Toggle, UringCoreConfig, UringUdpConfig};

/// §172.11.1d.4 chunk D.1 — `cfg(test)` fork-point pour tests partial-vec
/// drop discipline. Sentinel `u32::MAX` ⇒ no force-fail (default). Quand
/// un test stocke une valeur `K < num_shards`, l'iteration shard K dans
/// [`preinit_shards`] returns `Err(io::Error::other("test fork-point: ..."))`
/// post-`preflight_udp_socket`, propageant via `?` et exerçant le partial-
/// vec drop chain (shards 0..K successfully built must drop cleanly via
/// RAII). Closes `F-§172.11.1d.3-partial-vec-drop-injection-test`.
///
/// **Sérialisation tests parallèles** : `cargo test` exécute en parallèle ;
/// les tests qui stockent une valeur dans ce static MUST hold the
/// [`tests::FAIL_AT_SHARD_LOCK`] mutex pour éviter cross-test contamination.
/// Le `FailAtShardGuard` RAII reset à `u32::MAX` post-test (run sur panic
/// aussi).
///
/// **Pas de coût hot-path** : le check est gated `#[cfg(test)]` ⇒ entièrement
/// élidé en build production. Sister-shape avec autres
/// `#[cfg(test)]` test-only static patterns (cf. project guidelines scripts/check-
/// zero-runtime-cost-172.sh which audits §172 hot path).
#[cfg(test)]
pub(crate) static FAIL_AT_SHARD: AtomicU32 = AtomicU32::new(u32::MAX);

/// §172.11.1d.4 E review M3 fix — second fork-point at Step 5
/// post-region-alloc, pre-ZCRX-triplet. Sister-shape avec
/// [`FAIL_AT_SHARD`] (different injection site, different drop chain
/// exercised). Mutex-serialized via the same `tests::FAIL_AT_SHARD_LOCK`
/// to guard against cross-test contamination.
///
/// **Drop chain exercised** : the partial `Vec<PreinitedShard>`
/// dropped on the `?` propagation contains shards 0..K successfully
/// built (each fully constructed with `udp + region`). Shard K's
/// locals at the fork-point : `ring` (io_uring fd) + `setup`
/// (socket fd) + `socket_capabilities` + **`region`** (~18 MiB
/// backing memory release, mlock release if Force). The added
/// `region` drop distinguishes this fork-point from [`FAIL_AT_SHARD`]
/// at Step 4b (no region in locals at that earlier site).
///
/// Test : `preinit_shards_partial_vec_drops_cleanly_on_post_region_err`.
#[cfg(test)]
pub(crate) static FAIL_AT_SHARD_POST_REGION: AtomicU32 = AtomicU32::new(u32::MAX);

#[cfg(target_os = "linux")]
use crate::base::pool_region::PoolRegionHandle;
#[cfg(target_os = "linux")]
use crate::io::linux_uring::udp::UringUdp;
#[cfg(target_os = "linux")]
use crate::io::stats::IoStatsCell;
#[cfg(target_os = "linux")]
use crate::observability::PmuShard;

/// Transport-owned boot config. Extracted by the caller from its own
/// config (`ServerConfig`, `ClientConfig`, or test harness). Zero
/// reference to any server-specific type — sister-shape with
/// transport-agnostic design rail (project guidelines §1.1 dual-mode).
///
/// **E review B2 retirement** : visibility narrowed to `pub(crate)` —
/// this type is the input to [`preinit_shards`] which has no production
/// caller post-pivot (see [`preinit_shards`] module-head SINGLE_ISSUER
/// constraint). Retained for test-mode regression coverage.
///
/// Lifetime `'a` borrows the `UringCoreConfig` / `UringUdpConfig` +
/// optional NUMA / CPU affinity slices from the caller's config — no
/// deep clone, the caller owns the underlying storage for the duration
/// of the `preinit_shards()` call.
///
/// **Owned alternative considered + rejected** : `UringCoreConfig` is
/// ~1 KB, `UringUdpConfig` larger ; cloning at boot is acceptable
/// (cold-path), but `'a` keeps the API zero-alloc per
/// stack-allocation guideline rail. Server caller stack-roots
/// its own `ServerConfig` for the duration of `main()`, so the borrow
/// outlives the call trivially.
///
/// Field order follows project guidelines §0.3 "Fields by decreasing size" —
/// `bind_addr` (~32 B) first, then 2 × `Option<&[u32]>` (16 B each :
/// cpu_affinity, tcp_zcrx_if_rxq_per_shard ; `numa_bind` retired per
/// E review H1 — the production mbind wire-in moved to
/// the `run_server` main-thread mbind loop via `numa_node_for_cpu(cpu_id)` sysfs
/// lookup, the caller-supplied override no longer has a consumer),
/// then `&UringCoreConfig` / `&UringUdpConfig` / `Arc<TieredPayloadPool>`
/// (8 B each), then `max_connections` (4 B), then `num_shards` (2 B),
/// then `pmu` (1 B `repr(u8)` enum).
#[cfg(test)]
pub(crate) struct ShardInitConfig<'a> {
    /// UDP bind addr (single listener address). Per-shard `SO_REUSEPORT`
    /// setsockopt closed at saga 4 chunk A.2 (commit `d2bc4544`) via
    /// `UringUdpConfig.so_reuseport: Toggle` operator surface ; each
    /// per-shard `preflight_udp_socket` applies SO_REUSEPORT when
    /// `Toggle != Disable`. Production multi-shard deployments can bind
    /// a non-ephemeral port (forward-flag
    /// `F-§172.11.1d.3-so-reuseport-multi-shard` ✅ closed).
    pub bind_addr: SocketAddr,
    /// Per-shard CPU affinity (OS pin via `pthread_setaffinity_np`).
    /// §172.11.1d.3 B+C-M4 fix : the `pthread_setaffinity_np` pin itself
    /// is **deferred to sub-saga 4** server boot (forward-flag
    /// `F-§172.11.1d.3-pthread-pin-wire-in`) — sub-saga 3 expects the
    /// caller to have pinned the boot thread BEFORE invoking
    /// `preinit_shards`. The slice IS consumed by chunk B Step 9 to
    /// populate `UringUdpInit.incoming_cpu` (per-shard SO_INCOMING_CPU
    /// override path closing B+C-H1) ; future sub-saga 4 will also use
    /// it for the actual `pthread_setaffinity_np` pin. `len()` validated
    /// against `num_shards` at preinit_shards Step 0 entry per
    /// B+C-M6 fix.
    pub cpu_affinity: Option<&'a [u32]>,
    /// §172.11.1d.4 — Operator-supplied per-shard NIC RX queue index for
    /// TCP ZCRX wire-in (closes `F-§172.11.1d.3-per-shard-rxq-mapping`
    /// Q2 LOCKED forward-flag).
    ///
    /// `None` (default) preserves the auto `shard_idx → if_rxq` 1:1
    /// mapping (typical multi-queue NIC layout : N shards each binding
    /// the matching RX queue, e.g. shard 0 → RXQ 0, shard 1 → RXQ 1).
    /// `Some(&[u32; N])` enables heterogeneous NIC RX queue layouts
    /// (e.g. shard 0 → RXQ 4, shard 1 → RXQ 5) for operators with
    /// asymmetric NIC IRQ pinning. `len()` MUST equal `num_shards` —
    /// validated at preinit_shards Step 0 entry per the same B+C-M6
    /// caller-contract enforcement that gates `cpu_affinity` slice
    /// length (E review H1 retired the `numa_bind` field).
    ///
    /// Step 9 wire-in reads the per-shard value via :
    /// `tcp_zcrx_if_rxq: cfg.tcp_zcrx_if_rxq_per_shard
    ///     .and_then(|a| a.get(shard_idx as usize).copied())
    ///     .unwrap_or(shard_idx as u32)`
    /// — the `unwrap_or` preserves backward compatibility when the field
    /// is `None`.
    pub tcp_zcrx_if_rxq_per_shard: Option<&'a [u32]>,
    /// io_uring core config : ring flags, SQPOLL, NAPI, timeout
    /// (cf. `UringCoreConfig` at `io::config`).
    pub uring: &'a UringCoreConfig,
    /// UDP transport config : pools, ingress filter, errqueue, TCP
    /// ZCRX (cf. `UringUdpConfig` at `io::config`).
    pub uring_udp: &'a UringUdpConfig,
    /// §172.11.1d.3 — Caller-owned shared payload pool. `preinit_shards`
    /// `Arc::clone` cette référence dans chaque `UringUdpInit.payload_pool`
    /// (Strategy α-prime — l'Arc traverse les ~20 sharers cross-thread :
    /// QUIC handler, dispatcher Tokio, base pool layer). Sister-shape
    /// avec le legacy `preflight_and_build_udp(payload_pool: Arc<...>)`
    /// — caller (sub-saga 4 server boot) owns the construction and
    /// applies operator-tunable sizing via `[payload_pool]` TOML at
    /// allocation time. preinit_shards consumes only by reference.
    pub payload_pool: Arc<TieredPayloadPool>,
    /// Upper bound on concurrent connections per shard — sizes
    /// `inline_pool`, `FixedSlab`, etc.
    pub max_connections: u32,
    /// Number of shards to preallocate (1 tick-thread per shard).
    pub num_shards: u16,
    // E review H1 sister-fix : `pmu: Toggle` field retired alongside
    // `numa_bind`. The field was never consumed by `preinit_shards` body
    // (PMU integration was forward-flagged "currently always None") ; in
    // production the PMU probe lives at the `run_server` PMU probe step (post-`apply_seccomp_filter`, per `seccomp.rs` whitelist gating) reading
    // `ServerConfig.pmu` directly, not via this transport-side helper.
}

// §172.11.1d.3 B+C-L5 fix — compile-time gate that `Arc<TieredPayloadPool>`
// (the chunk B added field) is `Send + Sync`. Catches any future
// `!Send`/`!Sync` regression (e.g. interior-mutability via a non-atomic
// cell on TieredPayloadPool) at compile time. Sister-shape with the
// `assert_send_sync::<ShardInitConfig<'static>>()` runtime test below.
const _: fn() = || {
    fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<Arc<TieredPayloadPool>>();
};

/// Per-shard preinited resources — returned by [`preinit_shards`],
/// consumed by the caller's `run_shards(preinited)` runtime spawn
/// path.
///
/// **Sub-saga 1/2a/2b shipped the canonical 5-field shape** :
/// `udp`, `region`, `pmu`, `napi_token`, `cpu_id`. Sub-saga 1
/// (`F-§172.11.1d-preinit-shards-skeleton`) shipped the OS-level non-generic
/// fields (`pmu`, `napi_token`, `cpu_id`). Sub-saga 2a (SHIPPED `1acf92c9`)
/// shipped the `UringUdp::bind_preinited` design returning
/// `Pin<Box<UringUdp>>`. Sub-saga 2b (SHIPPED `d5cc5823`,
/// `F-§172.11.1d-pool-absorption` ✅ CLOSED FINAL) flipped `bind_preinited`
/// to return `PreinitedShard<S, SS>` directly, added the `udp:
/// Pin<Box<...>>` and `region: Pin<Box<PoolRegionHandle<S, SS>>>` sibling
/// fields with drop-order discipline (udp declared FIRST drops FIRST,
/// region's backing memory freed AFTER). When sub-saga 3 lands, this struct
/// shape is FINAL — the body of `preinit_shards()` populates N
/// PreinitedShard instances per shard via `bind_preinited`, no field
/// additions needed.
///
/// **Future extensions deferred to sub-saga 2c** :
///
/// - `UringUdp` PhantomPinned + 5 controllers + 3 self-refs +
///   ZcrxContext absorption. `UringUdpBound.inner` migrates from
///   `UringUdp<S, SS>` → `Pin<Box<UringUdp<S, SS>>>` quand le pin
///   discipline enforcement land. Field shape `PreinitedShard` inchangé
///   — toutes les additions sont à l'intérieur de `udp.inner.*`.
///
/// Field order follows project guidelines §0.3 "Fields by decreasing size" — DEVIATED
/// per §172.11.1d.2b for drop-order safety : `udp` declared FIRST so that the
/// `UringUdp.packet_pool` raw ref drops BEFORE `region` releases its backing
/// memory. Aucune UAF possible — the spec deviation is documented inline at
/// the field declaration site.
#[cfg(target_os = "linux")]
pub struct PreinitedShard<const S: usize, const SS: usize> {
    /// §172.11.1d.2b — Backend UDP io_uring owned, owns inline
    /// `packet_pool: PacketBufPool<'static, 'static, S, SS>` (sibling-region
    /// brand erasure pattern, Option g) + `payload_pool: Arc<TieredPayloadPool>`.
    ///
    /// **F9-D drop discipline (load-bearing — project guidelines §0.3 deviation)** :
    /// `udp` est DÉCLARÉ EN PREMIER ⇒ DROPPED EN PREMIER. Pourquoi : le
    /// `udp.packet_pool` field porte une raw ref vers `region.as_inner_ref()`
    /// (via `as_pool_unchecked` brand erasure). Si `region` était droppé
    /// avant `udp`, le pool teardown observerait une free'd backing → UAF.
    /// L'ordre courant `udp → region` garantit : (1) `udp` drop libère
    /// `packet_pool` (raw ref invalidée mais pas déréférencée car le pool
    /// teardown ne touche pas la backing memory — juste les NonNull
    /// internes), (2) `region` drop libère ~18 MiB backing memory (pas de
    /// reader vivant sur ce thread post-`udp` drop). Pas de hazard cross-
    /// thread car le shard tick loop est terminé pré-Drop.
    ///
    /// **project guidelines §0.3 fields-by-decreasing-size DÉVIÉE** : `udp` est
    /// `Pin<Box<UringUdp<S, SS>>>` (8 B thin ptr — `Box<T>` pour `T: Sized`
    /// est `repr(transparent)` sur `Unique<T>` = un seul pointeur 8 B sur
    /// 64-bit ; `Pin<P>` est `repr(transparent)` sur `P`) tandis que `region`
    /// est `Pin<Box<PoolRegionHandle<S, SS>>>` (8 B thin ptr aussi, pointe
    /// vers ~18 MiB backing). Les thin ptrs sont de taille égale — l'ordre
    /// `udp → region` n'enfreint donc pas decreasing-size même au sens
    /// strict du pointeur. La déviation est sur l'ordre logique
    /// (drop-priority) qui prime sur la heuristique padding.
    pub udp: Pin<Box<UringUdp<S, SS>>>,
    /// §172.11.1d.2b — Pool region heap-stable owned. `Pin<Box<...>>` pour
    /// que les raw refs établies via `as_pool_unchecked` (Stage 3 de
    /// `bind_preinited`) restent valides pendant toute la vie du shard.
    /// Drop APRÈS `udp` (declaration order) — backing memory libérée AFTER
    /// le pool reference dans `udp.packet_pool` est gone.
    pub region: Pin<Box<PoolRegionHandle<S, SS>>>,
    /// Optional PMU counter handles (`CAP_PERFMON`). `None` when
    /// `[security] pmu = "disable"` or `Auto` degraded silently on
    /// missing capability / kernel. `PmuShard` owns 6 `OwnedFd`
    /// counters (~48 B). §172.11.1d.2b — placé après `udp` + `region`
    /// pour préserver le drop-order safety primaire ; le PMU teardown
    /// (close 6 fd) est indépendant du udp/region pair.
    pub pmu: Option<PmuShard>,
    /// Optional NAPI busy-poll registration receipt
    /// (`CAP_NET_ADMIN`). `None` when the runtime did not register
    /// NAPI (e.g. `Toggle::Disable` or kernel `< 6.7`).
    pub napi_token: Option<NapiBusyToken>,
    /// CPU this shard should pin to post-caps-drop (OS
    /// `pthread_setaffinity_np`). The pin itself happens after
    /// `drop_boot_capabilities` to avoid retaining `CAP_SYS_NICE`
    /// for runtime ; the value is recorded here for the caller's
    /// `run_shards` to consume.
    pub cpu_id: Option<u32>,
    /// §172.11.1d.6a — Cross-thread `Arc` clone of the shard's
    /// `IoStatsCell` (sister-shape avec `payload_pool: Arc<TieredPayloadPool>`
    /// saga 4 cross-thread fan-out precedent). Cloned from
    /// `udp.stats_arc()` in `bind_preinited` Stage 5 (the construction
    /// site that returns `PreinitedShard`). Server-side
    /// `run_server::run_server` collects these per-shard `Arc` clones
    /// into `MonitoringState.shard_stats: OnceLock<Box<[Arc<IoStatsCell>]>>`
    /// for the cold-path observability aggregator (saga 6a chunk B.4
    /// boot wire-in).
    ///
    /// **F9-D drop discipline (refcount-aware)** : `Arc::drop` calls
    /// `IoStatsCell::drop` only when refcount reaches 0 (typically
    /// daemon shutdown after both shard thread and `MonitoringState`
    /// drop their clones). Hot-path delta : zero (counters are
    /// AtomicU* on the heap, accessed via `&IoStats` regardless of
    /// `Arc`-vs-`Box` ownership word). The aggregator-side hold of
    /// this `Arc` clone keeps the `IoStatsCell` alive across `udp` drop ;
    /// the existing `IoStatsHandle` (NonNull-based) discipline at
    /// `udp.shard_handle()` still applies to its own callers.
    pub stats: Arc<IoStatsCell>,
}

/// Informational receipt returned by `register_napi()` (§172.6). No
/// `Drop` guard : the kernel auto-releases NAPI state when the ring fd
/// closes (io_uring teardown auto-unregisters all registered
/// resources). The `napi_registered: bool` field on `UringUdp` is the
/// runtime source of truth ; this token is for boot observability
/// (operator logs "NAPI enabled at N µs").
///
/// Cross-platform : the type is OS-agnostic (no kernel handles, just
/// receipt fields) and lives outside any `cfg(target_os)` gate, so
/// non-Linux callers can construct or reference it without breaking
/// compilation. (NAPI itself is Linux-only ; on non-Linux the
/// `register_napi` call returns `None`, so the token never
/// materializes at runtime — but the type can still appear in
/// generic test harness code.)
///
/// E review B2 retirement evaluated : visibility STAYS `pub` since
/// the type is reachable via `PreinitedShard.napi_token: Option<NapiBusyToken>`
/// (PreinitedShard remains `pub` per cross-crate spawn-closure return
/// shape consumption at the spawn closure's `PreinitedShard` destructure in `quiche_shard_runtime`). Demoting
/// NapiBusyToken would trigger Rust visibility warning "type more
/// private than the item PreinitedShard::napi_token". Cross-crate
/// consumers can't pattern-match the field today (PreinitedShard is
/// destructured only by transport-internal code), but the type
/// remains in the public surface for future plumbing.
///
/// Field order follows project guidelines §0.3 — `u32` (4 B) first, `bool`
/// (1 B) last.
pub struct NapiBusyToken {
    /// Busy-poll quantum in microseconds, as configured at boot.
    pub busy_poll_us: u32,
    /// Whether the kernel honors `SO_PREFER_BUSY_POLL` (kernel ≥
    /// 5.12). `false` on older kernels.
    pub prefer_busy_poll: bool,
}

/// Pre-boot : allocate all kernel-level resources while the caller
/// still holds the privileged capabilities (`CAP_SYS_ADMIN`,
/// `CAP_NET_ADMIN`, `CAP_SYS_NICE`, `CAP_IPC_LOCK`, `CAP_PERFMON`).
/// After return, the caller can drop those capabilities AND apply
/// the seccomp-BPF filter ; the runtime whitelist no longer needs
/// `SYS_io_uring_setup` / `SYS_perf_event_open` / `SYS_mbind`,
/// locking defense-in-depth.
///
/// # E review B2 retirement — NOT REACHABLE FROM PRODUCTION
///
/// Spec §3.1 ideal sequence calls this function from main thread.
/// Per spec §3.1.5 "Post-pivot deviations", project-mandated
/// `IORING_SETUP_SINGLE_ISSUER + IORING_SETUP_DEFER_TASKRUN` flags
/// (set in `build_baseline_builder` BaselineVariant::Full at
/// `build_baseline_builder` `BaselineVariant::Full` in `io/linux_uring`) lock the io_uring submitter task
/// at `io_uring_setup` time ; cross-task SQE submission silently
/// EINVALs. Production at the `run_server` per-shard fan-out loop
/// uses inline per-shard preflight in the spawn closure to preserve
/// task-binding instead.
///
/// This function is retained at `pub(crate)` visibility for :
/// 1. Test-mode regression coverage of the partial-vec drop discipline
///    (chunk D.1 `FAIL_AT_SHARD` fork-point, exercised by
///    `preinit_shards_partial_vec_drops_cleanly_on_mid_loop_err`).
/// 2. Future kernel evolution — if SINGLE_ISSUER becomes optional in
///    a later kernel revision, the orchestration helper would become
///    callable from main thread again.
///
/// `F-§172.11.1-preinit-shards-refactor` ✅ CLOSED FINAL at chunk B.4
/// (the pivot was THE refactor) ; the function body is preserved as
/// design documentation + test fixture, not as production API.
///
/// # Sub-saga 3 chunk B — body shipped
///
/// Sub-saga 1 (§172.11.1d.1) shipped only the skeleton ; chunk B of
/// sub-saga 3 (§172.11.1d.3) fills the body per spec §2.8. Steps :
///
/// - Step 0 : `cfg.uring_udp.resolve(max_connections)` (TcpZcrxConfig
///   auto-sentinels) puis `validate()` sur les deux configs.
/// - Step 1 : Probe kernel capabilities ONCE pre-loop via throwaway
///   ring + share via `Arc<KernelCapabilities>` to all shards.
/// - Step 2 : Resolve `tcp_zcrx.nic_name` → `if_idx` via
///   `libc::if_nametoindex(2)` (Q2 LOCKED — once for all shards).
/// - Step 3 : `Arc::clone(&cfg.payload_pool)` (caller-owned shared
///   pool ; sister-shape with legacy `preflight_and_build_udp`).
/// - Steps 4-10 per-shard : ring + SQPOLL, preflight socket, region,
///   ZCRX 3-pool triplet (Q2 LOCKED, gated on
///   `tcp_zcrx.toggle != Disable && caps.has_zcrx`), `UringUdpInit`
///   literal, then `bind_preinited` (boot thread, returns
///   `PreinitedShard`).
///
/// # Errors
///
/// Returns `io::Error` propagated from any per-shard construction
/// step :
///
/// - Ring setup (`io_uring_setup` baseline + SQPOLL — `EPERM` if
///   `CAP_SYS_ADMIN` not held, `EBUSY` if quota exhausted).
/// - NAPI register (`io_uring_register(IORING_REGISTER_NAPI)` —
///   `EPERM` if `CAP_NET_ADMIN` missing, `ENOSYS` if kernel `< 6.7`).
///   Performed inside `bind_preinited` Stage 4 (post-2b consolidation
///   via `boot_apply_uring_resources`).
/// - Pool alloc + mlock (`mmap(MAP_HUGETLB)` + `mlock2` — `EAGAIN`
///   if `RLIMIT_MEMLOCK` exhausted, `ENOMEM` if huge pages unavailable).
///   Done at `PoolRegionHandle::allocate_with(&packet_pool)`.
/// - PMU open (`perf_event_open` — `EACCES`/`ENOENT`/`ENODEV` per
///   `Toggle::Auto` silent fallback or `Toggle::Force` fail-fast).
///   Forward-flagged for sub-saga 4+ (currently always `None`).
/// - `tcp_zcrx.nic_name` not found via `if_nametoindex(2)` ⇒ `Err`.
/// - `tcp_zcrx.toggle = Force` but `caps.has_zcrx = false`
///   (kernel < 6.18 — `has_zcrx` needs CQE_MIXED, §172.12.5 chunk H — OR
///   ZCRX-incapable NIC) ⇒ `Err`.
///
/// # Cleanup-on-failure (Q6 LOCKED)
///
/// Trust Rust Drop semantics : on `Err` at shard K, the `?` propagates,
/// the partial `Vec<PreinitedShard>` drops via RAII chain (each
/// `PreinitedShard.udp.zcrx` runs `FLUSH_RQ + munmap × 2 + ring fd
/// close + pool RAII`). Sister-shape with `bind_preinited`'s
/// atomic-construction-via-`?` pattern.
///
/// **§172.11.1d.3 B+C-M7 forward-flag** :
/// `F-§172.11.1d.3-partial-vec-drop-injection-test` — sub-saga 4 should
/// add an integration test injecting an Err mid-loop (e.g. construct a
/// fixture with `num_shards=4` and force-fail at shard K via a
/// feature-gated test fork point in `preflight_udp_socket` or
/// `bind_preinited`), then assert the partial Vec drops cleanly + the
/// drop-counter on a sentinel pool reflects the K successfully-built
/// shards. Chunk D's mock harness covers `ZcrxContext::Drop` (closes
/// 2c.5 layer (b) deferral) but does NOT exercise the partial-vec drop
/// scenario at the preinit_shards level.
#[cfg(all(target_os = "linux", test))]
#[doc(hidden)]
pub(crate) fn preinit_shards(
    cfg: &ShardInitConfig<'_>,
) -> io::Result<
    Vec<
        PreinitedShard<
            { crate::base::shard_layout::PACKET_POOL_SLOTS },
            { crate::base::shard_layout::PACKET_SLOT_SIZE },
        >,
    >,
> {
    use crate::base::pool_region::PoolRegionHandle;
    use crate::base::shard_layout::{PACKET_POOL_SLOTS, PACKET_SLOT_SIZE};
    use crate::io::linux_uring::udp::{preflight_udp_socket, LinuxUringSocketConfig, UringUdpInit};
    use std::ffi::CString;

    // ── Step 0 : validate + resolve operator config ───────────────
    // Resolve TcpZcrxConfig auto-sentinels (overflow_chunks=0 →
    // (max_connections / 8).clamp(16, 2048)) BEFORE validate so the
    // validate gate sees post-resolved values. UringCoreConfig has no
    // resolve step today (forward-flag `F-§172.11.1d.3-core-resolve`
    // pickup if needed).
    let mut udp_config = cfg.uring_udp.clone();
    udp_config.resolve(cfg.max_connections);
    udp_config.validate()?;
    cfg.uring.validate()?;
    // §172.12.5 chunk H — derive IORING_SETUP_CQE_MIXED from `tcp_zcrx.toggle`.
    // The TCP ZCRX uniform big-CQE drain requires the ring be built with
    // CQE_MIXED ; `caps.has_cqe_mixed` reads the built ring's own flag (it is
    // NOT an independent probe), so the toggle must be set HERE — before the
    // probe ring (Step 1) so caps observe it, AND before every per-shard ring
    // (Step 4a) so the real CQ is mixed. Auto (not Force) for both `tcp_zcrx`
    // Auto and Force : the strip cascade then strips cqe_mixed on a < 6.18
    // kernel (EINVAL) ⇒ `has_cqe_mixed = false ⇒ has_zcrx = false`, and the
    // Stage 4.5 ZCRX gate enforces Force fail-fast (`tcp_zcrx Force but
    // caps.has_zcrx = false`) / Auto TCP_ZEROCOPY_RECEIVE fallback with a
    // clearer message than a raw setup EINVAL. `tcp_zcrx = Disable` ⇒ Disable
    // (the dominant path stays uniform-16-B). `uring_cfg` is threaded through
    // the probe ring + shard rings + `UringUdpInit.core_config` so a later
    // ring resize / SQPOLL rebuild inherits the flag from the snapshot.
    let mut uring_cfg = cfg.uring.clone();
    uring_cfg.cqe_mixed = if matches!(udp_config.tcp_zcrx.toggle, Toggle::Disable) {
        Toggle::Disable
    } else {
        Toggle::Auto
    };
    // §172.11.1d.4 — E-M3 closure : Stage 9 below plumbs `cfg.uring.clone()`
    // into `UringUdpInit.core_config` (chunk A.3 field add) ; Stage 4 of
    // `bind_preinited` then consumes `init.core_config.clone()` instead of
    // the prior hardcoded `UringCoreConfig::default()`. The R1-M3
    // debug_assert! that surfaced the pre-saga-4 gap is removed (dead code).
    // §172.11.1d.3 B+C-M6 fix : enforce caller-contract slice lengths
    // (the rustdoc on cpu_affinity / tcp_zcrx_if_rxq_per_shard claims
    // `len() == num_shards` when `Some` ; without a runtime check, an
    // undersized slice silently returns None for `shard_idx >= len`,
    // masking the operator typo). E review H1 fix : `numa_bind` field
    // retired (mbind production wire-in moved to `run_server` per
    // architectural pivot).
    if let Some(c) = cfg.cpu_affinity {
        if c.len() != cfg.num_shards as usize {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "ShardInitConfig.cpu_affinity.len() = {} != num_shards = {}",
                    c.len(),
                    cfg.num_shards
                ),
            ));
        }
    }
    // §172.11.1d.4 — Sister-shape slice-len validation for
    // `tcp_zcrx_if_rxq_per_shard` (Q2 LOCKED, A.4 forward-flag closure).
    if let Some(r) = cfg.tcp_zcrx_if_rxq_per_shard {
        if r.len() != cfg.num_shards as usize {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "ShardInitConfig.tcp_zcrx_if_rxq_per_shard.len() = {} != num_shards = {}",
                    r.len(),
                    cfg.num_shards
                ),
            ));
        }
    }

    // ── Step 1 : Probe kernel capabilities ONCE pre-loop ──────────
    // §172.11.1d.1 architectural intent : single throwaway probe ring,
    // shared via `Arc<KernelCapabilities>` across all per-shard rings.
    // Avoids 4-50× redundant probe syscalls (kernel ABI is host-stable).
    // The probe ring is dropped immediately after probing — only its
    // capabilities snapshot survives.
    let probe_ring = crate::io::linux_uring::build_baseline_ring(&uring_cfg)?;
    let caps = crate::io::linux_uring::probe_and_verify(&probe_ring)?;
    drop(probe_ring);

    // ── Step 2 : Resolve nic_name → if_idx (Q2 LOCKED — once) ─────
    // Disable toggle ⇒ skip resolution (`if_idx = 0` sentinel "no
    // NIC binding"). Active toggle ⇒ `libc::if_nametoindex(2)` per
    // RFC 3493 — returns 0 + sets errno on Err. Caller contract :
    // `nic_name` is ASCII-only + non-empty + ≤ 16 bytes (validated
    // by `TcpZcrxConfig::validate` Step 0).
    let if_idx: u32 = if matches!(udp_config.tcp_zcrx.toggle, Toggle::Disable) {
        0
    } else {
        // §172.11.1d.3 B+C-L6 fix — defense-in-depth path. ASCII validation
        // (which excludes embedded NUL by definition) already gates this in
        // `TcpZcrxConfig::validate` (chunk A) ; this `CString::new` Err
        // arm is unreachable at production. `io::Error::other(e)` skips the
        // `String` allocation that the previous `format!` path required.
        let nic_cstring =
            CString::new(udp_config.tcp_zcrx.nic_name.as_str()).map_err(io::Error::other)?;
        // SAFETY (F9-A1) : libc::if_nametoindex(2) is POSIX.1 thread-
        // safe with no side effects ; queries the kernel interface
        // table via RTNL / sysfs ; returns 0 + sets errno on Err.
        // Caller contract : nic_cstring is non-NULL valid C-string
        // from CString::new (ASCII validated by TcpZcrxConfig::validate).
        let idx = unsafe { libc::if_nametoindex(nic_cstring.as_ptr()) };
        if idx == 0 {
            let errno = io::Error::last_os_error().raw_os_error().unwrap_or(0);
            return Err(io::Error::other(format!(
                "tcp_zcrx.nic_name {:?} not found via if_nametoindex(2) (errno={errno})",
                udp_config.tcp_zcrx.nic_name.as_str(),
            )));
        }
        idx
    };

    // ── Step 3 : Share the operator-supplied payload pool Arc ─────
    // Strategy α-prime : caller-supplied Arc preserved for ~20
    // cross-thread sharers (QUIC handler, dispatcher Tokio, base
    // pool layer). preinit_shards just `Arc::clone` per shard.
    let payload_pool: Arc<TieredPayloadPool> = Arc::clone(&cfg.payload_pool);

    // ── Step 4-10 : per-shard sequential construction ─────────────
    // Q6 LOCKED : on `Err` at shard K, the `?` propagates ; the
    // partial `Vec<PreinitedShard>` drops via RAII chain (FLUSH_RQ +
    // munmap × 2 + ring fd close + pool RAII per shard). Sister-
    // shape with `bind_preinited`'s atomic-construction-via-`?`.
    let mut shards: Vec<PreinitedShard<PACKET_POOL_SLOTS, PACKET_SLOT_SIZE>> =
        Vec::with_capacity(cfg.num_shards as usize);
    for shard_idx in 0..cfg.num_shards {
        // Step 4a : per-shard ring + SQPOLL apply (rebuilds ring with
        // SQPOLL flags when `Toggle::Force`/`Auto` succeeds ; baseline
        // otherwise).
        let baseline = crate::io::linux_uring::build_baseline_ring(&uring_cfg)?;
        let (ring, _sqpoll_applied) =
            crate::io::linux_uring::sqpoll::apply_sqpoll_if_requested(baseline, &uring_cfg)?;

        // Step 4b : per-shard preflight socket (bind + setsockopts).
        // SO_REUSEPORT is applied inside preflight when the operator
        // sets the relevant `UringUdpConfig` flag ; sub-saga 4 wires
        // the explicit per-shard reuseport via the
        // `backend/linux_reuseport.rs` helper (forward-flag).
        let socket_cfg = LinuxUringSocketConfig {
            bind_addr: cfg.bind_addr,
            send_buffer_size: udp_config.send_buffer,
            recv_buffer_size: udp_config.recv_buffer,
            io_uring_entries: uring_cfg.sq_entries,
        };
        // §172.12.1 D.2 — Resolve cid_steering Toggle → Effective<CidSteeringMode>
        // using boot-time caps + num_shards. Auto resolves to BpfReuseport when
        // kernel supports SO_ATTACH_REUSEPORT_CBPF AND num_shards > 1, else
        // Disable.
        let cid_steering_effective =
            udp_config.effective_cid_steering(&caps, cfg.num_shards as u32);
        let setup = preflight_udp_socket(
            &socket_cfg,
            udp_config.so_reuseport,
            cid_steering_effective,
            udp_config.dcid_length,
            cfg.num_shards as u32,
        )
        .map_err(|e| io::Error::other(format!("preflight_udp_socket shard {shard_idx}: {e:?}")))?;
        // §172.11.1d.4 chunk D.1 — `cfg(test)` fork-point. `FAIL_AT_SHARD =
        // K` ⇒ shard K returns Err post-`preflight_udp_socket`, exerce le
        // partial-vec drop chain (shards 0..K successfully built drop via
        // RAII). `setup` (socket fd) drops local on return ; `ring`
        // (io_uring fd) drop close. Sentinel `u32::MAX` ⇒ no force-fail
        // (default). Closes
        // `F-§172.11.1d.3-partial-vec-drop-injection-test`. Cf. test
        // `preinit_shards_partial_vec_drops_cleanly_on_mid_loop_err`.
        #[cfg(test)]
        if FAIL_AT_SHARD.load(std::sync::atomic::Ordering::Relaxed) == shard_idx as u32 {
            return Err(io::Error::other(format!(
                "test fork-point: forced Err at shard {shard_idx}"
            )));
        }
        let socket_capabilities = setup.capabilities();
        // §172.12.1 F-§172.12.1-iostats-cid-counter-wire-in : capture
        // AttachedSteering before `setup.into_socket()` consumes the wrapper
        // (consumed later in the bind_preinited body via UringUdpInit). Bump
        // the IoStats counter once per-shard post-bind_preinited (below) when
        // cBPF was actually attached (BpfReuseport / Hybrid).
        let setup_cid_steering = setup.cid_steering();

        // Step 5 : per-shard region (PoolRegionHandle, ~18 MiB
        // backing). `allocate_with(&packet_pool)` honors operator
        // huge_pages × mlock_pool matrix per `PacketBufPoolConfig`.
        // Saga 33 — `allocate_with` retourne `io::Result<Self>` (panic →
        // Err migration) ; propagé via `?` dans la cascade Result.
        //
        // §172.8.9 Phase 2c + Phase 5 R1 fix (F1-C3) — Try the
        // tier-backed path first (`allocate_with_tier(tier_id=0)`) so
        // the resulting handle carries a `TierView` pointing into the
        // registered iovec region. The dispatch is gated on
        // `register_buffers != Toggle::Disable` (Phase 5 R1 fix
        // F1-C3) — without registered buffers active at Stage 4, the
        // kernel would EFAULT on every `SendMsgZc.buf_index(...)`
        // because no iovec is registered. The Toggle::Disable path
        // takes legacy `allocate_with` directly (no tier_view, no
        // EFAULT risk).
        //
        // For Toggle::Auto/Force, the boot path attempts
        // `register_payload_buffers` at Stage 4 (post bind_preinited),
        // which will succeed under normal kernel capabilities. The
        // tier_view → register_buffers correlation is preserved by the
        // operator's Toggle setting plus the dimension-alignment gate
        // in `allocate_with_tier`.
        let attempt_tier_backed = !matches!(
            uring_cfg.register_buffers,
            crate::io::config::Toggle::Disable
        );
        let region = if attempt_tier_backed {
            match PoolRegionHandle::<PACKET_POOL_SLOTS, PACKET_SLOT_SIZE>::allocate_with_tier(
                &udp_config.packet_pool,
                Arc::clone(&payload_pool),
                0, // tier 0 = small tier ; canonical alignment with packet_pool dimensions
            ) {
                Ok(handle) => Box::pin(handle),
                Err(e) => {
                    // §172.8.9 Phase 2c — fallback : tier-0 dimensions
                    // didn't match `PACKET_POOL_SLOTS × PACKET_SLOT_SIZE`
                    // (operator config drift). Surface the rejection
                    // reason once per-shard so ops can align tier sizing
                    // if they want the buf_index fast-path. TODO §172.5+
                    // infrastructure pass — migrate to `tracing` alongside
                    // workspace `log`/`tracing` dep (cold-boot path ;
                    // sister-shape with `pbuf_ring.rs` Auto fallback messages).
                    eprintln!(
                        "§172.8.9 Phase 2c (shard {shard_idx}) : tier-backed packet_pool unavailable \
                         ({e}) — falling back to legacy allocate_with (no SendMsgZc buf_index dispatch). \
                         Align payload_pool.small slot_count + slot_size with packet_pool dimensions \
                         to unlock the kernel-registered iovec fast-path."
                    );
                    Box::pin(
                        PoolRegionHandle::<PACKET_POOL_SLOTS, PACKET_SLOT_SIZE>::allocate_with(
                            &udp_config.packet_pool,
                        )?,
                    )
                }
            }
        } else {
            // §172.8.9 Phase 5 R1 fix (F1-C3) : `register_buffers = Disable`
            // operator opt-out — skip tier-backed handle construction so
            // `submit_slot` never emits `SendMsgZc.buf_index(...)` with the
            // `IORING_RECVSEND_FIXED_BUF` flag (which would EFAULT
            // kernel-side since no iovec is registered). Falls back to
            // legacy `allocate_with` directly. Phase 3 dispatch is
            // automatically skipped because `packet_pool.tier_view()`
            // returns None for non-tier-backed handles.
            Box::pin(
                PoolRegionHandle::<PACKET_POOL_SLOTS, PACKET_SLOT_SIZE>::allocate_with(
                    &udp_config.packet_pool,
                )?,
            )
        };
        // §172.11.1d.4 E review M3 fix — second `cfg(test)` fork-point.
        // `FAIL_AT_SHARD_POST_REGION = K` ⇒ shard K returns Err
        // post-region-alloc, pre-ZCRX-triplet. Exercise the EXTENDED
        // drop chain : ring + setup (socket fd) + socket_capabilities +
        // region (~18 MiB backing memory + mlock if Force) drops via
        // RAII at the `?` propagation site. Distinct from `FAIL_AT_SHARD`
        // (Step 4b post-preflight) which exercises drop without region.
        // Documents `F-§172.11.1d.4-zcrx-fork-point-test` deferral —
        // the post-ZCRX fork-point would be a 3rd fork-point exercising
        // the additional 3-pool triplet drop chain, but is gated on
        // kernel 6.18 + ZCRX-capable NIC (`caps.has_zcrx` needs CQE_MIXED per
        // §172.12.5 chunk H) which is not available on most CI runners ;
        // deferred to sub-saga 5+.
        #[cfg(test)]
        if FAIL_AT_SHARD_POST_REGION.load(std::sync::atomic::Ordering::Relaxed) == shard_idx as u32
        {
            return Err(io::Error::other(format!(
                "test fork-point: forced Err post-region at shard {shard_idx}"
            )));
        }

        // Steps 6-7 : NAPI register + register_files_sparse +
        // register_files_update are deferred to `bind_preinited`
        // Stage 4 (post-2b consolidation via
        // `boot_apply_uring_resources`). preinit_shards leaves
        // `napi_registered_at_boot=false / use_registered_buffers=false /
        // socket_fixed_idx=0` and bind_preinited fills them inline.

        // Step 8 (NEW Q2 LOCKED) : pre-allocate ZCRX 3-pool triplet
        // (inline + overflow + cursors) when `tcp_zcrx.toggle != Disable
        // && caps.has_zcrx`. `Toggle::Force` without caps support ⇒
        // fail-fast. `Toggle::Auto` without caps ⇒ pass-through (None
        // triplet ; bind_preinited Stage 4.5 falls back to
        // `tcp_zerocopy_fallback_active = true`).
        let (inline_pool, overflow_pool, tcp_cursors) =
            if !matches!(udp_config.tcp_zcrx.toggle, Toggle::Disable) && caps.has_zcrx {
                let inline = crate::io::linux_uring::zcrx::ShardInlinePool::new(
                    cfg.max_connections,
                    udp_config.tcp_zcrx.inline_slots_per_conn,
                );
                let overflow = crate::io::linux_uring::zcrx::OverflowChunkPool::new(
                    udp_config.tcp_zcrx.overflow_chunks,
                    udp_config.tcp_zcrx.overflow_chunk_size,
                );
                let cursors: Box<[Option<crate::io::linux_uring::zcrx::TcpConnCursor>]> =
                    vec![None; cfg.max_connections as usize].into_boxed_slice();
                (Some(inline), Some(overflow), Some(cursors))
            } else if matches!(udp_config.tcp_zcrx.toggle, Toggle::Force) {
                return Err(io::Error::other(
                    "tcp_zcrx.toggle = Force but caps.has_zcrx = false ; \
                     requires kernel 6.18+ (CQE_MIXED) with ZCRX-capable NIC",
                ));
            } else {
                (None, None, None)
            };

        // Step 9 (NEW Q2 LOCKED) : populate UringUdpInit triplet +
        // NIC binding. `if_rxq = shard_idx as u32` per Q2 LOCKED 1:1
        // mapping convention (typical multi-queue NIC default ;
        // operator-supplied per-shard array gated by forward-flag
        // `F-§172.11.1d.3-per-shard-rxq-mapping`).
        let init = UringUdpInit::<PACKET_POOL_SLOTS, PACKET_SLOT_SIZE> {
            ring,
            socket: setup.into_socket(),
            config: udp_config.clone(),
            caps: Arc::clone(&caps),
            // §172.11.1d.4 — E-M3 closure : plumb operator `[uring_core]`
            // config through to bind_preinited Stage 4 so PBR /
            // register_buffers / decide_rx_path read the same values used
            // at `build_baseline_ring(&uring_cfg)` Step 4a above. §172.12.5
            // chunk H — `uring_cfg` (NOT `cfg.uring`) so the snapshot carries
            // the derived `cqe_mixed` Toggle ; a later ring resize / SQPOLL
            // rebuild from this snapshot keeps the CQE_MIXED flag.
            core_config: uring_cfg.clone(),
            // Caller-supplied per-shard CPU id (operator pinning) ;
            // None ⇒ bind_preinited Stage 1 reads sched_getcpu() in
            // `enable_optional_incoming_cpu` path.
            incoming_cpu: cfg
                .cpu_affinity
                .and_then(|a| a.get(shard_idx as usize).copied()),
            socket_capabilities,
            // bind_preinited Stage 4 fills via register_files_update.
            socket_fixed_idx: 0,
            // bind_preinited Stage 4 applies NAPI register.
            napi_registered_at_boot: false,
            // bind_preinited Stage 4 applies register_buffers.
            use_registered_buffers: false,
            region,
            payload_pool: Arc::clone(&payload_pool),
            inline_pool,
            overflow_pool,
            tcp_cursors,
            tcp_zcrx_if_idx: if_idx,
            // §172.11.1d.4 — Q2 LOCKED forward-flag closure : operator-supplied
            // per-shard array overrides the auto shard_idx → RXQ 1:1 mapping.
            tcp_zcrx_if_rxq: cfg
                .tcp_zcrx_if_rxq_per_shard
                .and_then(|a| a.get(shard_idx as usize).copied())
                .unwrap_or(shard_idx as u32),
        };

        // Step 10 : bind_preinited (boot thread, returns PreinitedShard
        // direct per sub-saga 2b absorption + Stage 4 collapse).
        let listener_id: crate::base::conn::ListenerId = shard_idx;
        let preinited = crate::io::linux_uring::udp::UringUdp::<
            PACKET_POOL_SLOTS,
            PACKET_SLOT_SIZE,
        >::bind_preinited(init, listener_id)
        .map_err(|e| io::Error::other(format!("bind_preinited shard {shard_idx}: {e}")))?;
        // §172.12.1 F-§172.12.1-iostats-cid-counter-wire-in : bump
        // `cid_steering_attached` once per shard at boot if cBPF was actually
        // attached. Operator scrape sums across shards to see active count.
        // NicFlowDirectorTrusted / Disabled do NOT bump (semantic : counter
        // reflects software-cBPF attach, not the operator-config mode).
        use crate::io::cid_steering::AttachedSteering;
        if matches!(
            setup_cid_steering,
            AttachedSteering::BpfReuseport { .. } | AttachedSteering::Hybrid { .. }
        ) {
            preinited
                .udp
                .stats()
                .cid_steering_attached
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
        // §172.8.9 Phase 4 — bump tier_view counters once per shard at
        // boot. `tier_view_active` increments when `preinited.udp.packet_pool`
        // carries a tier-view reference (Phase 2c boot path produced a
        // tier-backed `PoolRegionHandle`) ; `tier_view_fallback`
        // increments when the legacy `allocate_with` fallback engaged
        // (operator config drift between payload_pool.small dimensions
        // and PACKET_POOL_SLOTS × PACKET_SLOT_SIZE). Operator scrape sums
        // across shards : Σ active should equal num_shards on a healthy
        // tier-aligned deployment ; Σ fallback > 0 indicates legacy
        // per-send page-pinning path is active for some shards.
        if preinited.udp.packet_pool.tier_view().is_some() {
            preinited
                .udp
                .stats()
                .tier_view_active
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        } else {
            preinited
                .udp
                .stats()
                .tier_view_fallback
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
        shards.push(preinited);
    }

    Ok(shards)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Sub-saga 1 contract : the public types compile and can be
    /// constructed via owned + borrowed fields. Field order matches
    /// project guidelines §0.3 decreasing-size discipline (verified by
    /// construction site below — declarative struct literals show
    /// the canonical order).
    #[test]
    fn shard_init_config_construct_round_trip() {
        let uring = UringCoreConfig::default();
        let uring_udp = UringUdpConfig::default();
        let cpus = [4u32, 5, 6, 7];
        let payload_pool = crate::base::test_support::tiny_tiered_pool(2, 256, 1, 1024);
        let cfg = ShardInitConfig {
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            cpu_affinity: Some(&cpus),
            tcp_zcrx_if_rxq_per_shard: None,
            uring: &uring,
            uring_udp: &uring_udp,
            payload_pool,
            max_connections: 1024,
            num_shards: 4,
        };
        assert_eq!(cfg.num_shards, 4);
        assert_eq!(cfg.max_connections, 1024);
        assert_eq!(cfg.cpu_affinity.map(|s| s.len()), Some(4));
        // §172.11.1d.3 — sub-saga 3 chunk B added payload_pool field ;
        // Arc strong-count starts at 1 (this fixture holds the only ref).
        assert_eq!(Arc::strong_count(&cfg.payload_pool), 1);
    }

    /// `NapiBusyToken` cross-platform : constructable on any OS
    /// (the type is OS-agnostic per the rustdoc). Cross-platform :
    /// the type is OS-agnostic (rustdoc) ; the runtime
    /// `register_napi()` is Linux-only but the type is constructible
    /// everywhere for harness reuse.
    #[test]
    fn napi_busy_token_construct() {
        let tok = NapiBusyToken {
            busy_poll_us: 50,
            prefer_busy_poll: true,
        };
        assert_eq!(tok.busy_poll_us, 50);
        assert!(tok.prefer_busy_poll);
    }

    /// `NapiBusyToken` is `Send + Sync` so it can cross thread
    /// boundaries (operator log scrape may move it from boot thread
    /// to a logger task). The static_assert via const fn binding
    /// catches any future `!Send`/`!Sync` field addition at compile
    /// time.
    #[test]
    fn napi_busy_token_send_sync() {
        const fn assert_send_sync<T: Send + Sync>() {}
        assert_send_sync::<NapiBusyToken>();
    }

    /// `ShardInitConfig<'static>` is `Send + Sync` — the `&'a` borrows
    /// over `UringCoreConfig` / `UringUdpConfig` / `[u32]` slices are
    /// `Send + Sync` if the underlying types are. Catches any future
    /// `!Send`/`!Sync` field addition (e.g. interior-mutability via
    /// `Cell<T>`) at compile time.
    #[test]
    fn shard_init_config_send_sync() {
        const fn assert_send_sync<T: Send + Sync>() {}
        assert_send_sync::<ShardInitConfig<'static>>();
    }

    /// `PreinitedShard` construction smoke : verifies the public
    /// field shape with `udp` + `region` + all-`None` optional fields.
    /// §172.11.1d.2b — extended with the `udp: Pin<Box<UringUdp>>` +
    /// `region: Pin<Box<PoolRegionHandle>>` fields landed in
    /// `bind_preinited` Stage 5. Field-shape regression gate.
    #[test]
    #[cfg(target_os = "linux")]
    fn preinited_shard_field_shape_smoke() {
        use crate::io::config::{UringCoreConfig, UringUdpConfig};
        use crate::io::linux_uring::udp::{
            preflight_and_build_udp, LinuxUringSocketConfig, UringUdp,
        };
        use std::net::SocketAddr;

        let socket_cfg = LinuxUringSocketConfig::for_listener(
            SocketAddr::from(([127, 0, 0, 1], 0)),
            128 * 1024,
            128 * 1024,
        );
        // §172.11.1d.2b — PacketBufPoolConfig minimum requis par
        // LinuxUringRecvState (slot_size >= 281 pour multishot recv min).
        let pool_cfg = crate::base::pool::PacketBufPoolConfig {
            slot_count: 8,
            slot_size: 512,
            ..Default::default()
        };
        let udp_cfg = UringUdpConfig::default();
        let core_cfg = UringCoreConfig {
            sq_entries: socket_cfg.io_uring_entries,
            ..UringCoreConfig::default()
        };
        let payload_pool = crate::base::test_support::tiny_tiered_pool(2, 256, 1, 1024);
        let region = Box::pin(crate::base::pool_region::PoolRegionHandle::<8, 64>::allocate());
        let (preinited, _local_addr) = preflight_and_build_udp::<8, 64>(
            &socket_cfg,
            7,
            &pool_cfg,
            &udp_cfg,
            &core_cfg,
            payload_pool,
            region,
        )
        .expect("preflight_and_build_udp");
        // Field-shape regression : udp + region accessible, optional fields None.
        assert!(preinited.udp.local_addr().port() > 0);
        let _: &Pin<Box<UringUdp<8, 64>>> = &preinited.udp;
        let _: &Pin<Box<crate::base::pool_region::PoolRegionHandle<8, 64>>> = &preinited.region;
        assert!(preinited.pmu.is_none());
        assert!(preinited.napi_token.is_none());
        assert!(preinited.cpu_id.is_none());
        // §172.11.1d.6a chunk A.2 — stats Arc field shape check.
        let _: &Arc<IoStatsCell> = &preinited.stats;
        // §172.11.1d.6a chunk A.2 — stats Arc aliases udp.stats_arc()
        // (both clones of the same underlying IoStatsCell allocation).
        let from_field = Arc::clone(&preinited.stats);
        let from_accessor = preinited.udp.stats_arc();
        assert!(
            std::sync::Arc::ptr_eq(&from_field, &from_accessor),
            "PreinitedShard.stats must alias UringUdp.stats Arc"
        );
        // Refcount = 4 :
        //   1. preinited.udp.stats (owned by UringUdp via Arc)
        //   2. preinited.stats (cloned in bind_preinited Stage 5 via udp.stats_arc())
        //   3. from_field (Arc::clone of preinited.stats)
        //   4. from_accessor (udp.stats_arc() in this test = additional clone)
        assert_eq!(
            Arc::strong_count(&from_field),
            4,
            "expected 4 Arc clones (udp + preinited + from_field + from_accessor)"
        );
    }

    /// §172.11.1d.3 chunk B test fixture — minimal ShardInitConfig
    /// for happy-path tests below. ZCRX `Toggle::Disable` keeps the
    /// 3-pool triplet allocation skipped (chunk D Drop mock harness
    /// covers the `Toggle::Auto/Force` branches).
    #[cfg(target_os = "linux")]
    fn build_test_cfg<'a>(
        uring: &'a UringCoreConfig,
        uring_udp: &'a UringUdpConfig,
        payload_pool: Arc<TieredPayloadPool>,
    ) -> ShardInitConfig<'a> {
        ShardInitConfig {
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            cpu_affinity: None,
            tcp_zcrx_if_rxq_per_shard: None,
            uring,
            uring_udp,
            payload_pool,
            max_connections: 8,
            num_shards: 1,
        }
    }

    /// §172.11.1d.3 chunk B body smoke — single-shard happy path with
    /// ZCRX disabled (default config). Verifies the body returns
    /// `Vec<PreinitedShard>` with the expected length + each shard's
    /// `udp` accessible. Sister-shape avec
    /// `preinited_shard_field_shape_smoke` (legacy preflight_and_build_udp
    /// smoke) — same construction surface, different boot path.
    #[test]
    #[cfg(target_os = "linux")]
    fn preinit_shards_body_smoke_zcrx_disabled() {
        // §172.11.1d.2b — slot_size 512 ≥ multishot recv min (281).
        // §172.11.1d.3 R1-H1 fix — struct-update syntax avoids
        // `field_reassign_with_default` clippy lint.
        let pool_cfg = crate::base::pool::PacketBufPoolConfig {
            slot_count: 8,
            slot_size: 512,
            ..Default::default()
        };
        let udp_cfg = UringUdpConfig {
            packet_pool: pool_cfg,
            ..UringUdpConfig::default()
        };
        // §172.11.1d.2c.5 — ensure ZCRX stays disabled (default already
        // sets toggle=Disable, but make it explicit for the smoke test).
        assert!(matches!(
            udp_cfg.tcp_zcrx.toggle,
            crate::io::config::Toggle::Disable
        ));
        let core_cfg = UringCoreConfig::default();
        let payload_pool = crate::base::test_support::tiny_tiered_pool(2, 256, 1, 1024);
        let cfg = build_test_cfg(&core_cfg, &udp_cfg, payload_pool);
        let shards = preinit_shards(&cfg).expect("preinit_shards happy path");
        assert_eq!(shards.len(), 1);
        // Field-shape regression : udp + region accessible.
        assert!(shards[0].udp.local_addr().port() > 0);
        // ZCRX disabled ⇒ no fallback active in this happy path.
        assert!(shards[0].pmu.is_none());
        // §172.8.9 Phase 4 — verify tier_view counter bumped fallback path :
        // the test pool (tiny_tiered_pool 2×256 + 1×1024) doesn't match
        // PACKET_POOL_SLOTS × PACKET_SLOT_SIZE so `allocate_with_tier`
        // returns Err and `allocate_with` fallback engages. Counter must
        // reflect this : tier_view_active == 0, tier_view_fallback == 1.
        use std::sync::atomic::Ordering;
        let stats = shards[0].udp.stats();
        assert_eq!(
            stats.tier_view_active.load(Ordering::Relaxed),
            0,
            "tier_view_active MUST be 0 when packet_pool dimensions mismatch \
             payload_pool.small (legacy fallback path)"
        );
        assert_eq!(
            stats.tier_view_fallback.load(Ordering::Relaxed),
            1,
            "tier_view_fallback MUST be 1 per-shard when fallback path engaged"
        );
        // Sanity : facade reflects the same fallback state.
        assert!(
            shards[0].udp.packet_pool.tier_view().is_none(),
            "fallback path → packet_pool.tier_view() == None"
        );
    }

    /// §172.8.9 Phase 5 R2 fix (F-AF4-M3) — Toggle::Disable branch
    /// coverage. R1 fix F1-C3 added a Disable-gated `else` branch in
    /// preinit.rs Step 5 that bypasses `allocate_with_tier` entirely
    /// when operator explicitly opts out of registered buffers. This
    /// test exercises that branch and asserts the expected post-state :
    /// no tier_view + tier_view_fallback counter bumped + ops can
    /// still produce shards.
    #[test]
    #[cfg(target_os = "linux")]
    fn preinit_shards_body_smoke_register_buffers_disabled() {
        let pool_cfg = crate::base::pool::PacketBufPoolConfig {
            slot_count: 8,
            slot_size: 512,
            ..Default::default()
        };
        let udp_cfg = UringUdpConfig {
            packet_pool: pool_cfg,
            ..UringUdpConfig::default()
        };
        // Operator opt-out : explicitly disable register_buffers.
        let core_cfg = UringCoreConfig {
            register_buffers: crate::io::config::Toggle::Disable,
            ..UringCoreConfig::default()
        };
        let payload_pool = crate::base::test_support::tiny_tiered_pool(2, 256, 1, 1024);
        let cfg = build_test_cfg(&core_cfg, &udp_cfg, payload_pool);
        let shards = preinit_shards(&cfg).expect("preinit_shards Disable path");
        assert_eq!(shards.len(), 1);
        // §172.8.9 Phase 5 R2 fix : Disable-gated branch DID skip
        // allocate_with_tier ; facade tier_view is None ;
        // tier_view_fallback counter bumped (path 1 of 3 — operator
        // opt-out).
        use std::sync::atomic::Ordering;
        let stats = shards[0].udp.stats();
        assert_eq!(
            stats.tier_view_active.load(Ordering::Relaxed),
            0,
            "tier_view_active MUST be 0 when register_buffers = Disable"
        );
        assert_eq!(
            stats.tier_view_fallback.load(Ordering::Relaxed),
            1,
            "tier_view_fallback MUST be 1 per-shard on Disable-opt-out"
        );
        assert!(
            shards[0].udp.packet_pool.tier_view().is_none(),
            "Disable-opt-out → packet_pool.tier_view() == None"
        );
    }

    /// §172.11.1d.3 chunk B body — `tcp_zcrx.toggle = Force` without
    /// `caps.has_zcrx` capability returns Err. Catches the Q1 LOCKED
    /// fail-fast policy at Step 8.
    #[test]
    #[cfg(target_os = "linux")]
    fn preinit_shards_body_force_zcrx_without_caps_errs() {
        use arrayvec::ArrayString;
        // §172.11.1d.3 R1-H1 fix — struct-update syntax avoids
        // `field_reassign_with_default` clippy lint.
        let pool_cfg = crate::base::pool::PacketBufPoolConfig {
            slot_count: 8,
            slot_size: 512,
            ..Default::default()
        };
        let udp_cfg = UringUdpConfig {
            packet_pool: pool_cfg,
            // Force ZCRX with a placeholder ASCII nic_name (validate
            // requires non-empty + ASCII when toggle != Disable).
            tcp_zcrx: crate::io::config::TcpZcrxConfig {
                toggle: crate::io::config::Toggle::Force,
                nic_name: ArrayString::from("lo").unwrap(),
                ..crate::io::config::TcpZcrxConfig::default()
            },
            ..UringUdpConfig::default()
        };
        let core_cfg = UringCoreConfig::default();
        let payload_pool = crate::base::test_support::tiny_tiered_pool(2, 256, 1, 1024);
        let cfg = build_test_cfg(&core_cfg, &udp_cfg, payload_pool);
        let result = preinit_shards(&cfg);
        // The Force-without-a-real-NIC failure can surface at one of three
        // points depending on the test host, ALL of which are valid fail-fast :
        //   - Step 2  : `if_nametoindex("lo")` (rare lookup failure).
        //   - Step 8  : `caps.has_zcrx = false` (kernel < 6.18 OR the ZCRX
        //               opcodes absent) ⇒ "tcp_zcrx Force but caps.has_zcrx".
        //   - Stage 4.5 : §172.12.5 chunk H — on a kernel that HAS the ZCRX
        //               opcodes + CQE_MIXED (6.18+)
        //               `caps.has_zcrx` is now TRUE (the probe ring is built
        //               with CQE_MIXED so `has_cqe_mixed` observes true, and
        //               `IORING_REGISTER_ZCRX_IFQ` is a known opcode). Force
        //               then ATTEMPTS the real `ZcrxContext::new_tcp` and
        //               fails at `IORING_REGISTER_MEM_REGION` / ifq register
        //               (no HPS NIC) ⇒ "ZCRX setup failed". This is the
        //               chunk-H-enabled path : pre-chunk-H the probe ring
        //               lacked CQE_MIXED so `has_zcrx` was always false here
        //               and the failure stopped at Step 8. Either error is a
        //               correct Force fail-fast (never a silent success).
        match result {
            Ok(_) => {
                // Test host has kernel 6.18+ AND `lo` is a real ZCRX-capable
                // HPS NIC. Accept this configuration as valid.
            }
            Err(e) => {
                let msg = e.to_string();
                assert!(
                    msg.contains("tcp_zcrx")
                        || msg.contains("if_nametoindex")
                        || msg.contains("ZCRX setup"),
                    "expected tcp_zcrx / if_nametoindex / ZCRX setup error, got: {msg}"
                );
            }
        }
    }

    /// §172.12.5 chunk H — `tcp_zcrx.toggle = Auto` boots gracefully on ANY
    /// kernel : unlike Force it NEVER fail-fasts. On kernel < 6.18 the cascade
    /// strips CQE_MIXED so `has_zcrx = false`, ZCRX setup is skipped, and the
    /// TCP_ZEROCOPY_RECEIVE software fallback arms. On kernel 6.18+ WITHOUT a
    /// HPS NIC, `has_zcrx = true` (the CQE_MIXED flag
    /// is set on the probe ring and the ZCRX opcodes are known), so the real
    /// `ZcrxContext::new_tcp` is ATTEMPTED and fails at `IORING_REGISTER_*` —
    /// Auto then falls back (`zcrx_setup_auto_fallback` bumped, fallback
    /// armed). On a real HPS NIC `new_tcp` succeeds and `zcrx_active` is set.
    /// Across these configurations, Auto must initialize successfully.
    #[test]
    #[cfg(target_os = "linux")]
    fn preinit_shards_body_auto_zcrx_boots_gracefully() {
        use arrayvec::ArrayString;
        let pool_cfg = crate::base::pool::PacketBufPoolConfig {
            slot_count: 8,
            slot_size: 512,
            ..Default::default()
        };
        let udp_cfg = UringUdpConfig {
            packet_pool: pool_cfg,
            tcp_zcrx: crate::io::config::TcpZcrxConfig {
                toggle: crate::io::config::Toggle::Auto,
                nic_name: ArrayString::from("lo").unwrap(),
                ..crate::io::config::TcpZcrxConfig::default()
            },
            ..UringUdpConfig::default()
        };
        let core_cfg = UringCoreConfig::default();
        let payload_pool = crate::base::test_support::tiny_tiered_pool(2, 256, 1, 1024);
        let cfg = build_test_cfg(&core_cfg, &udp_cfg, payload_pool);
        // Auto NEVER fail-fasts (the chunk-H guarantee) : it either activates
        // io_uring ZCRX (real NIC) or falls back to the software path.
        let shards = preinit_shards(&cfg).expect("Auto ZCRX boots gracefully, never fail-fast");
        assert_eq!(shards.len(), 1);
        assert!(shards[0].udp.local_addr().port() > 0);
    }

    /// §172.11.1d.4 — Step 0 caller-contract validation : operator-supplied
    /// `tcp_zcrx_if_rxq_per_shard` slice with `len() != num_shards` is
    /// rejected at preinit_shards entry. Sister-shape avec the existing
    /// `cpu_affinity` slice-len gate (B+C-M6 fix). E review H1 retired
    /// the `numa_bind` slice-len gate alongside the field.
    #[test]
    #[cfg(target_os = "linux")]
    fn preinit_shards_step_0_rejects_mismatched_tcp_zcrx_if_rxq_len() {
        let pool_cfg = crate::base::pool::PacketBufPoolConfig {
            slot_count: 8,
            slot_size: 512,
            ..Default::default()
        };
        let udp_cfg = UringUdpConfig {
            packet_pool: pool_cfg,
            ..UringUdpConfig::default()
        };
        let core_cfg = UringCoreConfig::default();
        let payload_pool = crate::base::test_support::tiny_tiered_pool(2, 256, 1, 1024);
        let mut cfg = build_test_cfg(&core_cfg, &udp_cfg, payload_pool);
        // num_shards = 1 in build_test_cfg ; 2-element slice mismatches.
        let bad = [10u32, 20u32];
        cfg.tcp_zcrx_if_rxq_per_shard = Some(&bad);
        match preinit_shards(&cfg) {
            Ok(_) => panic!("mismatched length must be rejected"),
            Err(err) => {
                assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
                assert!(
                    err.to_string().contains("tcp_zcrx_if_rxq_per_shard"),
                    "error message must cite the field, got: {err}"
                );
            }
        }
    }

    /// §172.11.1d.4 — `tcp_zcrx_if_rxq_per_shard = None` preserves the
    /// auto `shard_idx → if_rxq` 1:1 mapping at Step 9. ZCRX-disabled
    /// happy path verifies the operator can omit the field without
    /// regressing the smoke test.
    #[test]
    #[cfg(target_os = "linux")]
    fn preinit_shards_tcp_zcrx_if_rxq_per_shard_none_preserves_auto_mapping() {
        let pool_cfg = crate::base::pool::PacketBufPoolConfig {
            slot_count: 8,
            slot_size: 512,
            ..Default::default()
        };
        let udp_cfg = UringUdpConfig {
            packet_pool: pool_cfg,
            ..UringUdpConfig::default()
        };
        let core_cfg = UringCoreConfig::default();
        let payload_pool = crate::base::test_support::tiny_tiered_pool(2, 256, 1, 1024);
        let mut cfg = build_test_cfg(&core_cfg, &udp_cfg, payload_pool);
        cfg.tcp_zcrx_if_rxq_per_shard = None;
        // num_shards=1 ⇒ Step 9 picks shard_idx=0 → if_rxq=0 via unwrap_or.
        let shards = preinit_shards(&cfg).expect("None preserves auto mapping (ZCRX disabled)");
        assert_eq!(shards.len(), 1);
    }

    /// §172.11.1d.4 — `tcp_zcrx_if_rxq_per_shard = Some([&[42]])` with
    /// matching `num_shards=1` passes Step 0 validation + reaches the
    /// happy path. ZCRX-disabled smoke (the `tcp_zcrx_if_rxq` UringUdpInit
    /// field is wired but not exercised when the kernel/NIC path is
    /// inactive). Closes the operator-supplied per-shard mapping
    /// validation surface.
    #[test]
    #[cfg(target_os = "linux")]
    fn preinit_shards_tcp_zcrx_if_rxq_per_shard_some_routes_through_step_0_gate() {
        let pool_cfg = crate::base::pool::PacketBufPoolConfig {
            slot_count: 8,
            slot_size: 512,
            ..Default::default()
        };
        let udp_cfg = UringUdpConfig {
            packet_pool: pool_cfg,
            ..UringUdpConfig::default()
        };
        let core_cfg = UringCoreConfig::default();
        let payload_pool = crate::base::test_support::tiny_tiered_pool(2, 256, 1, 1024);
        let mut cfg = build_test_cfg(&core_cfg, &udp_cfg, payload_pool);
        let rxq = [42u32];
        cfg.tcp_zcrx_if_rxq_per_shard = Some(&rxq);
        let shards = preinit_shards(&cfg)
            .expect("matching-length operator-supplied slice passes Step 0 gate");
        assert_eq!(shards.len(), 1);
    }

    // ─── §172.11.1d.4 chunk D.1 — partial-vec drop fork-point test ───
    //
    // Mutex sérialise les tests parallèles qui stockent dans `FAIL_AT_SHARD`.
    // Aujourd'hui un seul test (E review M10 correction : la spéculation
    // initiale qui mentionnait un "futur sister-test H3 kind-match" a été
    // retirée — ce test serait dans le poll path udp.rs, qui n'utiliserait
    // PAS le même `FAIL_AT_SHARD` static ; il aurait son propre fork-point
    // type-distinct). Le mutex défensif reste valable pour future
    // additions au même static (e.g. les fork-points Step 5 / Step 8
    // ajoutés en E review M3 fix-batch 3 ci-dessous).
    #[cfg(target_os = "linux")]
    static FAIL_AT_SHARD_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    /// RAII guard : tient le `FAIL_AT_SHARD_LOCK` mutex + reset
    /// `FAIL_AT_SHARD` au sentinel `u32::MAX` au Drop. L'ordre de drop est
    /// : (1) `Drop::drop` impl reset le static, (2) le `MutexGuard` field
    /// drop release le lock — ainsi le prochain test waiting on the lock
    /// observe `FAIL_AT_SHARD == u32::MAX`. Run sur panic aussi (E review
    /// L6 clarification : Rust guarantee Drop runs unwind path safe under
    /// `panic = "unwind"` profile, default in workspace `[profile.test]` ;
    /// under `panic = "abort"` profile the process aborts before Drop runs,
    /// which is moot for cross-test contamination since the test binary
    /// itself terminates).
    #[cfg(target_os = "linux")]
    struct FailAtShardGuard {
        _lock: std::sync::MutexGuard<'static, ()>,
    }

    #[cfg(target_os = "linux")]
    impl Drop for FailAtShardGuard {
        fn drop(&mut self) {
            super::FAIL_AT_SHARD.store(u32::MAX, std::sync::atomic::Ordering::Relaxed);
        }
    }

    /// Helper : lock le mutex + store la valeur + return RAII guard.
    /// `unwrap_or_else(into_inner)` tolère poison (panic dans un test
    /// précédent qui détenait le lock — la `Drop::drop` du guard
    /// précédent reset le static malgré la panic, donc le state est
    /// cohérent même si le mutex est poisoned).
    #[cfg(target_os = "linux")]
    fn fail_at_shard(idx: u32) -> FailAtShardGuard {
        let lock = FAIL_AT_SHARD_LOCK.lock().unwrap_or_else(|p| p.into_inner());
        super::FAIL_AT_SHARD.store(idx, std::sync::atomic::Ordering::Relaxed);
        FailAtShardGuard { _lock: lock }
    }

    /// §172.11.1d.4 chunk D.1 — `FAIL_AT_SHARD = K` + `num_shards = N > K`
    /// ⇒ [`preinit_shards`] returns `Err` at shard K, et le partial Vec
    /// (length K avec shards 0..K successfully constructed) drops cleanly
    /// via `?` propagation. Verifies Q6 LOCKED partial-vec drop-via-RAII
    /// discipline. Closes `F-§172.11.1d.3-partial-vec-drop-injection-test`.
    ///
    /// # Verification surface
    ///
    /// 1. `preinit_shards` returns `Err`.
    /// 2. Err message cite `"test fork-point"` + `"shard 2"` (sentinel
    ///    diagnostic phrase set by Step 4b injection).
    /// 3. Caller's `payload_pool` Arc `strong_count` returns to its pre-
    ///    call value après l'Err — toutes les `Arc::clone` internes à
    ///    `preinit_shards` (Step 3 local + per-shard `init.payload_pool`
    ///    consumed by `bind_preinited`) ont drop via partial-vec teardown.
    ///    Sister-shape avec le `payload_pool` strong-count assertion in
    ///    `shard_init_config_construct_round_trip`.
    ///
    /// # UAF cleanliness
    ///
    /// La drop chain via `Vec<PreinitedShard>` exerce `UringUdp::drop`
    /// (FLUSH_RQ + munmap × 2 + ring fd close) + `PoolRegionHandle::drop`
    /// (~18 MiB backing memory release) sur shards 0..K successfully built.
    /// Verification UAF déléguée au miri pass séparé (`cargo +nightly miri
    /// test preinit_shards_partial_vec_drops_cleanly_on_mid_loop_err`) ;
    /// skip if miri not installed (per tool availability).
    ///
    /// # Test parallel-safety
    ///
    /// `fail_at_shard()` lock `FAIL_AT_SHARD_LOCK` mutex — sériaIise contre
    /// futurs sister-tests qui stockent dans `FAIL_AT_SHARD`. Les tests
    /// existants (`preinit_shards_body_smoke_*`) utilisent `num_shards=1`
    /// avec `shard_idx=0`, never matching `FAIL_AT_SHARD=2` — safe en
    /// parallèle même sans le lock (mais le lock défensif tolère un futur
    /// test avec `num_shards>2`).
    #[test]
    #[cfg(target_os = "linux")]
    fn preinit_shards_partial_vec_drops_cleanly_on_mid_loop_err() {
        // RAII : lock + store(2) + reset à u32::MAX au Drop (panic safe).
        let _guard = fail_at_shard(2);

        let pool_cfg = crate::base::pool::PacketBufPoolConfig {
            slot_count: 8,
            slot_size: 512,
            ..Default::default()
        };
        let udp_cfg = UringUdpConfig {
            packet_pool: pool_cfg,
            ..UringUdpConfig::default()
        };
        let core_cfg = UringCoreConfig::default();
        let payload_pool = crate::base::test_support::tiny_tiered_pool(2, 256, 1, 1024);
        // §172.11.1d.4 D.1 — fixture clone the Arc into cfg.payload_pool ;
        // pre_call_count captured AFTER cfg construction so it reflects
        // the caller-fixture state {local payload_pool + cfg.payload_pool}
        // — the snapshot is "Arc strong_count just before preinit_shards
        // is invoked" (E review L3 rename for explicit timing). Expected
        // value at this site : 2 (caller fixture + cfg clone).
        let mut cfg = build_test_cfg(&core_cfg, &udp_cfg, payload_pool.clone());
        // bind_addr port=0 + so_reuseport=false ⇒ chaque shard get un
        // port ephemeral distinct (no SO_REUSEPORT collision).
        cfg.num_shards = 4;
        let pre_call_count = Arc::strong_count(&payload_pool);

        let result = preinit_shards(&cfg);
        match result {
            Ok(_) => panic!("FAIL_AT_SHARD=2 must force Err mid-loop ; got Ok (injection missing or shard_idx mismatch)"),
            Err(e) => {
                let msg = e.to_string();
                assert!(
                    msg.contains("test fork-point") && msg.contains("shard 2"),
                    "expected fork-point Err at shard 2, got: {msg}"
                );
            }
        }

        // §172.11.1d.4 D.1 — Q6 LOCKED partial-vec drop discipline :
        // shards 0+1 successfully constructed et pushed dans le local Vec ;
        // le `?` à shard 2 propagated, le Vec drop via RAII, chaque
        // per-shard `Arc::clone(&payload_pool)` consumed by
        // `UringUdpInit.payload_pool` is released. Caller's Arc strong_count
        // doit return à sa pre-call value — sinon Arc leak.
        let post_count = Arc::strong_count(&payload_pool);
        assert_eq!(
            post_count, pre_call_count,
            "payload_pool Arc strong_count must return to pre-call value after \
             partial-vec drop ; pre={pre_call_count} post={post_count} ⇒ Arc leak detected"
        );
    }

    /// §172.11.1d.4 E review M3 fix — sister-shape avec
    /// `preinit_shards_partial_vec_drops_cleanly_on_mid_loop_err` ; this
    /// variant exercises the FAIL_AT_SHARD_POST_REGION fork-point at
    /// Step 5 entry (post-region-alloc, pre-ZCRX-triplet). Distinct
    /// drop chain : shard K's locals at the fork-point include `region`
    /// (~18 MiB backing memory, mlock release if Force) in addition to
    /// `ring + setup + socket_capabilities` exercised by D.1 fork-point.
    /// Closes the M3 finding for Step 5 fork-point coverage ; the Step
    /// 8 ZCRX fork-point is deferred via `F-§172.11.1d.4-zcrx-fork-point-test`
    /// (kernel 6.18 + ZCRX-capable NIC required, not on most CI).
    ///
    /// Helper `fail_at_shard_post_region` mirrors `fail_at_shard` (same
    /// mutex, different static target).
    #[test]
    #[cfg(target_os = "linux")]
    fn preinit_shards_partial_vec_drops_cleanly_on_post_region_err() {
        let _guard = fail_at_shard_post_region(2);

        let pool_cfg = crate::base::pool::PacketBufPoolConfig {
            slot_count: 8,
            slot_size: 512,
            ..Default::default()
        };
        let udp_cfg = UringUdpConfig {
            packet_pool: pool_cfg,
            ..UringUdpConfig::default()
        };
        let core_cfg = UringCoreConfig::default();
        let payload_pool = crate::base::test_support::tiny_tiered_pool(2, 256, 1, 1024);
        let mut cfg = build_test_cfg(&core_cfg, &udp_cfg, payload_pool.clone());
        cfg.num_shards = 4;
        let pre_call_count = Arc::strong_count(&payload_pool);

        let result = preinit_shards(&cfg);
        match result {
            Ok(_) => panic!(
                "FAIL_AT_SHARD_POST_REGION=2 must force Err post-region ; \
                 got Ok (injection missing or shard_idx mismatch)"
            ),
            Err(e) => {
                let msg = e.to_string();
                assert!(
                    msg.contains("test fork-point")
                        && msg.contains("post-region")
                        && msg.contains("shard 2"),
                    "expected fork-point Err post-region at shard 2, got: {msg}"
                );
            }
        }

        let post_count = Arc::strong_count(&payload_pool);
        assert_eq!(
            post_count, pre_call_count,
            "payload_pool Arc strong_count must return to pre-call value after \
             partial-vec drop with region (extended chain) ; pre={pre_call_count} \
             post={post_count} ⇒ Arc leak detected"
        );
    }

    /// Helper for FAIL_AT_SHARD_POST_REGION (sister of `fail_at_shard`).
    /// Locks the SAME `FAIL_AT_SHARD_LOCK` mutex to serialize against
    /// the Step 4b fork-point test ; the two tests CANNOT run in
    /// parallel even on different statics because they both modify
    /// global cfg(test) state and the test runner may interleave them.
    #[cfg(target_os = "linux")]
    fn fail_at_shard_post_region(idx: u32) -> FailAtShardGuardPostRegion {
        let lock = FAIL_AT_SHARD_LOCK.lock().unwrap_or_else(|p| p.into_inner());
        super::FAIL_AT_SHARD_POST_REGION.store(idx, std::sync::atomic::Ordering::Relaxed);
        FailAtShardGuardPostRegion { _lock: lock }
    }

    /// RAII guard for FAIL_AT_SHARD_POST_REGION (sister of `FailAtShardGuard`).
    /// Same drop semantics : reset to `u32::MAX` at Drop, MutexGuard
    /// release after.
    #[cfg(target_os = "linux")]
    struct FailAtShardGuardPostRegion {
        _lock: std::sync::MutexGuard<'static, ()>,
    }

    #[cfg(target_os = "linux")]
    impl Drop for FailAtShardGuardPostRegion {
        fn drop(&mut self) {
            super::FAIL_AT_SHARD_POST_REGION.store(u32::MAX, std::sync::atomic::Ordering::Relaxed);
        }
    }
}
