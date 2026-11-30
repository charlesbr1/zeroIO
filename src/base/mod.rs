/// Trait `PacketBackend` et `BackendCapabilities` — domicile canonique pour briser le cycle `base → io → base`.
pub mod backend;
/// Abstraction source mémoire : `ShardBacking` trait + `HeapBacking` cross-platform + `ShardLayoutView<B, L>` accès typé (P-a.1.4).
pub mod backing;
/// Identifiants de connexion, types d'entrée, état de connexion protocol-agnostique.
pub mod conn;
/// Conteneurs à capacité fixe : `FixedSlab`, `FixedMap`, `FixedMapEntry`, `DirtyQueue`, `DirtyMark`.
pub mod container;
/// Événements applicatifs et commandes réseau.
pub mod event;
/// `F-§172.11.4-incoming-cpu-bind-runtime-recheck` — runtime
/// `setsockopt(SO_INCOMING_CPU)` rebind probe driver. Sister-shape with
/// `kpatch` re-probe and `maybe_resurrect_errqueue` 1 Hz retry. Invoked
/// from `UringUdpBound::cold_tick_1hz` via free-function pattern (split-
/// borrow discipline). Flips `IoStats.incoming_cpu_bind_active` from
/// 0 → 1 when a previously-failed boot-time bind succeeds at runtime,
/// enabling the `SustainedTransition::Recovery` path in the
/// `IncomingCpuBindMissingShards` predicate state machine.
pub mod incoming_cpu_rebind;
/// Types backend-facing : `TxPacket`, `TxCompletion`, `RecvPacket`, batches, constantes.
pub mod io_types;
/// §172.12.4 — Kpatch awareness : `KpatchMonitor` periodic re-probe des
/// `KernelCapabilities` post-livepatch (kernel hotpatching). Owned dans
/// `UringUdp.kpatch` post-§172.11.1d.2c sub-saga.
pub mod kpatch;
/// §172.12.4 Option C — `KpatchNetlinkWatcher` : socket `AF_NETLINK` /
/// `NETLINK_KOBJECT_UEVENT` par shard, poll au cold-tick (1 Hz) pour
/// détecter un livepatch module add et forcer le re-probe immédiat
/// (réaction ≤ 1 s vs 60 s). Opt-in via `KpatchConfig.netlink_fast_path`.
/// Owned dans `UringUdp.kpatch_netlink` (Option, None si désactivé).
pub mod kpatch_netlink;
/// `Mmap<T>` — RAII wrapper unifying in-tree mmap helpers (F-mmap-raii-helper-generalize
/// SHIPPED 2026-05-17). Replaces the inline `MmappedUserpage` that lived
/// in `observability/pmu.rs`. Future PMU obs sagas with additional
/// mmap'd kernel pages reuse this type directly. Vendor io-uring sister
/// helpers (`RingLayout` cat. m + `util::Mmap`) follow the same pattern
/// but stay separate due to the crate-boundary constraint.
pub mod mmap;
/// `MockBackend` test-mock (P-a.5.1) — gated test/feature. Post §13.5 D-fix
/// (2026-04-24), ce module est `#[doc(hidden)] pub` derrière la feature
/// `test-mock` pour permettre aux benches externes d'utiliser le vrai
/// MockBackend production (pas un miroir duplicant). Consommé par :
/// - unit tests in-crate via `use crate::base::mock_backend::MockBackend;`
/// - tests d'intégration + benches via `use zero_io::base::mock_backend::*;`
///   sous feature `test-mock` (propagé par `[[bench]]` via dev-dependencies).
// NOTE: visibilité élargie pour benches (mirror-free depuis §13.5 D-fix).
#[cfg(any(test, feature = "test-mock"))]
#[doc(hidden)]
pub mod mock_backend;
/// Pools transport à capacité fixe, baux et gardes.
pub mod pool;
/// Façade user-facing `PacketBufPool` + brand HRTB + acquire/bulk + borrow_from_raw + completed_from_cqe + prefetch_slot (P-a.3.4).
///
/// Pas de re-export au crate root tant que le legacy `base::pool::PacketBufPool`
/// vit (migration P-a.7.1/7.2, items checklist 172a.2.15/2.16). Les tests unit
/// internes accèdent via `crate::base::pool_facade::PacketBufPool` ; les miri
/// tests d'intégration utilisent un miroir structurel (même pattern Tree Borrows).
pub(crate) mod pool_facade;
/// Free-stack de pool (128 B = 2 cache-lines) : `TreiberStack` + slot_state/next externalisés via offsets (P-a.2.1, packed u64 §172a.5.1).
pub(crate) mod pool_freestack;
/// §172.12.2a — Multi-tier configurable pool foundation. N-tier (max 8)
/// generic pool composing N `PayloadPool` instances + LUT-based tier
/// selection + 3 presets (QuicServer / GeneralNetwork / MixedMedia).
pub mod pool_multi_tier;
/// Pool region composite (`PacketPoolRegion` + `SlotsRegion` align 2 MiB) consommée par la façade (P-a.3.3).
pub(crate) mod pool_region;
/// §172.8.14 — Prefetch helpers cross-arch (x86_64 PREFETCHT0 / aarch64 PRFM)
/// + `prefetch_distance_for_batch` HABSS v2.1 formule branchless.
pub mod prefetch;
/// §172.12.3.3 — PSI (Pressure Stall Information) reader over
/// `/proc/pressure/memory` (kernel 4.20+). Consumed by the
/// `pool::adaptive::PoolAdaptiveController` cold tick to drive the
/// memory-pressure-aggressive shrink path + HABSS `psi_force_min` latch
/// (`F-§172.12.3-psi-force-cap`). Linux-only + `pool-adaptive`-gated : the
/// whole module compiles out (clean dead-code elim) on non-Linux or
/// `default-features = false` (HFT / embedded) — sister-shape with the
/// module-decl gate on `uname` below.
#[cfg(all(target_os = "linux", feature = "pool-adaptive"))]
pub mod psi;
/// Cache-line padding wrapper pour head/tail/read_head atomiques des rings (P-a.4.1/4.2).
pub(crate) mod ring;
/// `ShardLayout` canonique — constants ABI-load-bearing (P-a.6.1).
///
/// Le struct concret `ShardLayout` est deferred (forward deps `HabssState` §172.11.12,
/// `RawPacket` §172d.3, `TxPacket`-Copy §172 redesign) — cf. doc module `shard_layout`.
pub mod shard_layout;
/// Marqueurs typestate et helper ghost-cell pour `Slot<S>`.
pub(crate) mod slot;
/// §172a.5.3 fix C-I3 : helper `boxed_region` test partagé (mirror-free).
///
/// Saga 3 (§172.11.1d.6b bench-fixture promotion) : visibility widened
/// from `#[cfg(test)] pub(crate)` to `#[cfg(any(test, feature = "test-mock"))]
/// #[doc(hidden)] pub` so benches can consume helpers via the test-mock
/// feature gate. `#[doc(hidden)]` keeps the API out of rustdoc.
#[cfg(any(test, feature = "test-mock"))]
#[doc(hidden)]
pub mod test_support;
/// Entrée et table de timers pour la gestion des deadlines au niveau shard.
pub mod timer;
/// Treiber stack lock-free pour indices u32 — primitive pool/ring (P-a.2.1, P-a.3.3).
pub(crate) mod treiber;
/// `uname(2)` kernel version detection — generalist transport helper.
/// Linux-only (gated `#[cfg(target_os = "linux")]` at module top).
/// Consolidates the two historical uname parsers from
/// `io/linux_uring/capabilities.rs` and `io/probe.rs` into a single
/// canonical home. Plan §F5 L1739/L1953 prescribed location.
#[cfg(target_os = "linux")]
pub mod uname;
/// Réveil futex inter-thread pour le protocole de sommeil/réveil du shard.
pub mod wakeup;

pub use self::slot::{
    Borrowed, Committed, Completed, InFlight, Reserved, SharedRead, Slot, SlotState,
};
// NOTE: visibilité élargie pour benches (mirror-free depuis §13.5 D-fix) —
// signal `#[doc(hidden)]` = non API stable. Consommation benches only (pas user-facing).
#[doc(hidden)]
pub use self::pool_facade::{prefetch_slot, PacketBufPool as BenchPacketBufPool};
#[doc(hidden)]
pub use self::pool_freestack::PoolFreeStack;
// §172a.5.1 fix C#3 : déduplication des miroirs loom/miri sur le packing
// `(gen << 32) | refcount`. Promotion `pub(crate)` en source + re-export
// `#[doc(hidden)] pub` pour consommation tests externes (cf. §13.5 D-fix pattern).
#[doc(hidden)]
pub use self::pool_freestack::{pack_state, unpack_state};
// §172a.5.1 fix C#4 : observability des slots leakēs via watchdog A''
// dans Slot::Drop. Cold-path counter atomique exposé pour superviseur / probe.
#[doc(hidden)]
pub use self::pool_freestack::watchdog_leaked_slots;
// §172a.5.1 fix I5 : MAX_READERS borne supérieure runtime jusqu'à §172a.5.2
// `Slot<Borrowed>::share_into::<const N>` typestate-enforce.
#[doc(hidden)]
pub use self::pool_freestack::MAX_READERS;
#[doc(hidden)]
pub use self::pool_region::{PacketPoolRegion, SlotsRegion};
// §172a.5.4 — `PoolRegionHandle` re-export `pub` (pas `#[doc(hidden)]`) :
// surface API stable cross-crate pour bootstrap shard. Wrapper newtype
// expose `with_brand` forwarder vers `PacketPoolRegion::with_brand` HRTB
// brand-scoped tout en gardant la façade `PacketBufPool` `pub(crate)`
// (plan §2.3 DR-3 E.2).
pub use self::pool_region::PoolRegionHandle;
#[doc(hidden)]
pub use self::ring::{MpscRingRepr, SpscRingRepr};
#[doc(hidden)]
pub use self::treiber::{TreiberStack, EMPTY_HEAD};
pub use backend::{BackendCapabilities, PacketBackend};
pub use backing::{HeapBacking, ShardBacking, ShardLayoutView};
pub use conn::{
    AppConn, CloseReason, ConnEntry, ConnId, ListenerId, QuicConnKey, RawQuicState, SendId,
    ShardId, WebTransportSessionState, MAX_CONN_ID_LEN,
};
pub use container::{DirtyMark, DirtyQueue, FixedMap, FixedMapEntry, FixedSlab};
pub use event::{AppEvent, NetworkCmd, ReliableClass};
pub use io_types::{
    RecvBatch, RecvPacket, TxBatch, TxCompletion, TxCompletionBatch, TxPacket, UdpMeta,
    MAX_RX_BATCH, MAX_TX_BATCH, MAX_TX_COMPLETIONS_PER_POLL,
};
pub use mmap::Mmap;
#[cfg(all(target_os = "linux", target_pointer_width = "64"))]
pub use pool::bind_region_to_numa_node;
pub use pool::{
    PacketBufPoolConfig, PayloadLease, PayloadPool, PayloadPoolConfig, PayloadReadGuard,
    PayloadSlotReserved, PoolError, RecipientsLease, RecipientsPool, RecipientsPoolConfig,
    RecipientsReadGuard, ResponsePayload, ResponsePayloadPool, ResponsePoolConfig,
    ResponseSlotWriter, ScopedPayloadLease, TieredPayloadPool, TxBatchLease, TxBatchPool,
    TxBatchPoolConfig, TxBatchReadGuard, TxBatchWriteGuard,
};
pub use prefetch::{prefetch_distance_for_batch, prefetch_t0};
pub use shard_layout::{
    PACKET_POOL_SLOTS, PACKET_SLOT_SIZE, PAYLOAD_POOL_SLOTS, PAYLOAD_SLOT_SIZE, RING_CAPACITY,
    RING_LOG2_CAPACITY, UMEM_FRAME_COUNT, UMEM_FRAME_SIZE,
};
pub use timer::{
    TimerEntry, TimerHandle, TimerTable, TimerWheel, MAX_SLOTS_PER_TICK, SLOT_GRANULARITY_NS,
    WHEEL_SPAN_NS,
};
#[cfg(target_os = "linux")]
pub use wakeup::ShardWakeupHandle;
pub use wakeup::WakeupFutex;
