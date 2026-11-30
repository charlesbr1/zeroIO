/// §172.12.1 — QUIC CID-based RSS steering (cBPF SO_ATTACH_REUSEPORT_CBPF
/// + NIC flow-director). Cross-platform module : Linux fournit l'impl cBPF,
/// non-Linux retourne `ErrorKind::Unsupported` pour les modes != Disable.
pub mod cid_steering;
/// Configuration des backends I/O (io_uring, kqueue, RIO).
pub mod config;
/// Filtre ingress : blocklist, rate limiting, vérification de taille.
pub mod filter;
/// §172.10.8.1.1 — Hot counters thread_local Cell + cold-tick atomic flush.
pub mod hot_counters;
/// Backend Linux io_uring : `UringCore` (ring generique) + `UringUdp` (socket UDP).
#[cfg(target_os = "linux")]
pub mod linux_uring;
/// Détection de capacités kernel et réseau (Linux io_uring).
#[cfg(target_os = "linux")]
pub mod probe;
/// §172.11.1d.6b — `SaturationSnapshot` typed wrapper closing HABSS H-4
/// contract deferral. Tick caller observes rx/tx_saturations counters and
/// drains via fetch_sub paired with observation (race-free under single-writer F9-C).
pub mod saturation_snapshot;
/// §172.8.17 — Shutdown state avec invariant I12 monotonicity (`shutdown_requested`
/// ne transitionne que `false → true`, jamais l'inverse).
pub mod shutdown;
/// Statistiques I/O par shard.
pub mod stats;
/// Traits backend : `PacketBackend` (re-export depuis `base/backend`), `StreamBackend`, `BackendCapabilities`.
pub mod traits;
/// Types I/O partagés (re-exports depuis `base/io_types`) : `RecvPacket`, `TxPacket`, `TxCompletion`, batches.
pub mod types;

pub use shutdown::ShutdownState;
pub use traits::{BackendCapabilities, PacketBackend, StreamBackend};
pub use types::{
    RecvBatch, RecvPacket, TxBatch, TxCompletion, TxCompletionBatch, TxPacket, MAX_RX_BATCH,
    MAX_TX_BATCH, MAX_TX_COMPLETIONS_PER_POLL,
};
