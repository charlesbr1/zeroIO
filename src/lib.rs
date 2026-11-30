mod charting_wire;

/// Linux reuseport helpers reserved for later listener-dispatcher phases.
pub mod backend;
/// Protocol-agnostic base types: pools, containers, timers, events, connections.
pub mod base;
/// §172.7 + §172.8.6 — `clock::monotonic_ns()` canonical CLOCK_MONOTONIC
/// source. Consumed by `quiche_shard_runtime` (ABS_TIMER deadline) and
/// `pbuf_ring` (drain deadline). Linux only (project guidelines §0.2.1).
#[cfg(target_os = "linux")]
pub mod clock;
/// Transport topology and listener-dispatcher configuration types.
pub mod driver;
/// I/O backend traits, types, config, and probing.
pub mod io;
/// Placeholder listener-dispatcher implementations for later plan phases.
pub mod listener_dispatcher;
/// §172.11.2 — Observability primitives (PMU `perf_event_open`, etc.).
/// Linux-only. Cf. `PLAN-STEP172-IO-OPTIMIZATIONS.md` §172.11.2.
#[cfg(target_os = "linux")]
pub mod observability;
/// Protocol implementations (QUIC, WebTransport).
pub mod protocols;
/// Shard runtime: `ProtocolHandler` trait, `ShardResources`, `run_tick()`, `TxSink`.
pub mod shard;

// ─── Surface publique : re-exports base + backend ───────────────────────

pub use base::*;

// ─── Surface publique : re-exports io + driver ───────────────────────────
pub use driver::{ListenerDispatcherMode, TransportTopologyConfig};
pub use io::{
    BackendCapabilities, PacketBackend, RecvBatch, RecvPacket, StreamBackend, TxBatch,
    TxCompletion, TxCompletionBatch, TxPacket, MAX_RX_BATCH, MAX_TX_BATCH,
    MAX_TX_COMPLETIONS_PER_POLL,
};

// ─── §172.11.1d preinit_shards public API ────────────────────────────────
// `preinit_shards` + `ShardInitConfig`
// + `NapiBusyToken` retired from public API. Per spec §3.1.5 "Post-pivot
// deviations", the project-mandated `IORING_SETUP_SINGLE_ISSUER +
// IORING_SETUP_DEFER_TASKRUN` flags lock the io_uring submitter task at
// `io_uring_setup` time ; cross-task SQE submission silently EINVALs.
// `preinit_shards` was the canonical orchestration helper for the spec
// §3.1 ideal sequence (caller allocates ring on main thread, moves into
// shard closure) which is unimplementable under those flags. Production
// uses inline per-shard preflight in the spawn closure (cf.
// `run_server` per-shard fan-out loop (post-pivot architecture)).
//
// `preinit_shards` body + tests retained at `pub(crate)` visibility for
// future kernel evolution (e.g. if SINGLE_ISSUER becomes optional in a
// later kernel revision) ; today the function is unreachable from
// production callers and is kept as test-mode regression coverage of
// the partial-vec drop discipline (chunk D.1 FAIL_AT_SHARD fork-point).
//
// `PreinitedShard` remains `pub` — it IS the return shape of
// `UringUdp::bind_preinited` consumed cross-crate by
// the spawn closure's `PreinitedShard` destructure in `quiche_shard_runtime`.
#[cfg(target_os = "linux")]
pub use shard::preinit::PreinitedShard;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::io::linux_uring::capabilities::KernelCapabilities;

    #[test]
    fn lease_types_stay_compact() {
        assert_eq!(std::mem::size_of::<PayloadLease>(), 16);
        assert_eq!(std::mem::size_of::<RecipientsLease>(), 12);
        assert_eq!(std::mem::size_of::<TxBatchLease>(), 8);
        // .6a-3c : `RecvPacket` promu canonique `RecvPacket` ; layout 96 B figé.
        assert_eq!(std::mem::size_of::<RecvPacket>(), 96);
        assert_eq!(std::mem::size_of::<TxCompletion>(), 16);
        // .6a-3b.2 Wave 2 : 104 → 120 B (Slot<Committed> 32 vs PacketBufLease 16).
        assert_eq!(std::mem::size_of::<TxPacket<'static, 'static>>(), 120);
        // PayloadSlotReserved = Arc(8) + u32(4) + u32(4) + bool(1) + pad(7) = 24B
        assert_eq!(std::mem::size_of::<PayloadSlotReserved>(), 24);
    }

    #[test]
    fn shard_state_types_stay_compact() {
        assert_eq!(std::mem::size_of::<ConnId>(), 4);
        assert_eq!(std::mem::size_of::<QuicConnKey>(), 24);
        assert_eq!(std::mem::size_of::<TimerEntry>(), 16);
        assert!(std::mem::size_of::<NetworkCmd>() <= 32);
        assert!(std::mem::size_of::<AppEvent>() <= 32);
        assert_eq!(std::mem::size_of::<ConnEntry>(), 12);
        assert_eq!(std::mem::size_of::<AppConn>(), 2);
        assert_eq!(std::mem::size_of::<CloseReason>(), 1);
    }

    #[test]
    fn topology_defaults_are_auto() {
        let topology = TransportTopologyConfig::default();
        assert_eq!(topology.network_shard_count, 0);
        assert!(topology.network_shard_cpu_affinity.is_empty());
        assert!(topology.listener_dispatcher_cpu_affinity.is_empty());
        assert!(topology.tokio_runtime_cpu_affinity.is_empty());
        assert!(topology.alert_worker_cpu_affinity.is_empty());
    }

    #[test]
    fn pool_constructors_preserve_configs() {
        let payload_cfg = PayloadPoolConfig {
            slot_count: 32,
            slot_size: 4096,
            ..Default::default()
        };
        let recipients_cfg = RecipientsPoolConfig {
            slot_count: 64,
            recipients_per_slot: 512,
        };
        let tx_cfg = TxBatchPoolConfig {
            slot_count: 16,
            packets_per_batch: MAX_TX_BATCH,
        };

        // §172.5 : PayloadPoolConfig + PacketBufPoolConfig devenus Copy ;
        // passage par valeur. RecipientsPoolConfig + TxBatchPoolConfig
        // restent Clone-only (pas de Copy upstream).
        assert_eq!(
            PayloadPool::new(payload_cfg, &KernelCapabilities::default())
                .expect("test payload_cfg valid")
                .config(),
            &payload_cfg
        );
        assert_eq!(
            RecipientsPool::new(recipients_cfg.clone(), &KernelCapabilities::default()).config(),
            &recipients_cfg
        );
        // .6a-3b.2 Wave 2 : `TxBatchPool<'p,'b>` brand-generic ; on annote
        // explicitement les lifetimes pour éviter l'inférence ambigüe.
        let tx_pool: TxBatchPool<'static, 'static> =
            TxBatchPool::new(tx_cfg.clone(), &KernelCapabilities::default());
        assert_eq!(tx_pool.config(), &tx_cfg);
    }

    #[test]
    fn pools_are_bounded() {
        let payload_pool = PayloadPool::new(
            PayloadPoolConfig {
                slot_count: 1,
                slot_size: 64,
                ..Default::default()
            },
            &KernelCapabilities::default(),
        )
        .expect("test PayloadPoolConfig valid");
        let payload_lease = payload_pool.try_lease_copy(b"payload", 1).unwrap();
        assert!(matches!(
            payload_pool.try_lease_copy(b"x", 1),
            Err(PoolError::Exhausted)
        ));
        assert!(payload_pool.release_shard_ref(payload_lease).unwrap());

        let recipients_pool = RecipientsPool::new(
            RecipientsPoolConfig {
                slot_count: 1,
                recipients_per_slot: 8,
            },
            &KernelCapabilities::default(),
        );
        let recipients_lease = recipients_pool.try_lease_copy(&[1, 2, 3]).unwrap();
        assert!(matches!(
            recipients_pool.try_lease_copy(&[4]),
            Err(PoolError::Exhausted)
        ));
        assert!(recipients_pool.release(recipients_lease).unwrap());

        // .6a-3b.2 Wave 2 : annote explicitement le brand pour TxBatchPool<'p,'b>.
        let tx_pool: TxBatchPool<'static, 'static> = TxBatchPool::new(
            TxBatchPoolConfig {
                slot_count: 1,
                packets_per_batch: 2,
            },
            &KernelCapabilities::default(),
        );
        let tx_writer = tx_pool.try_acquire_write().unwrap();
        assert!(matches!(
            tx_pool.try_acquire_write(),
            Err(PoolError::Exhausted)
        ));
        drop(tx_writer);
    }

    #[test]
    fn listener_dispatcher_mode_strings_are_stable() {
        assert_eq!(
            ListenerDispatcherMode::ColocatedShared.as_str(),
            "colocated-shared"
        );
        assert_eq!(ListenerDispatcherMode::Dedicated.as_str(), "dedicated");
    }
}
