use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
/// Listener-dispatcher placement mode for the transport runtime.
pub enum ListenerDispatcherMode {
    /// Run listener dispatching on the same runtime as the owning shard group.
    ColocatedShared,
    /// Run listener dispatching on its own dedicated worker.
    Dedicated,
}

impl ListenerDispatcherMode {
    /// Returns the stable configuration string used in config files and metrics.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ColocatedShared => "colocated-shared",
            Self::Dedicated => "dedicated",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
/// CPU/topology knobs for the transport shard runtime.
pub struct TransportTopologyConfig {
    /// Number of network shards to start. `0` means auto-detect from host topology.
    #[serde(default)]
    pub network_shard_count: usize,
    /// Explicit CPU affinity list for the network shard threads.
    #[serde(default)]
    pub network_shard_cpu_affinity: Vec<usize>,
    /// Explicit CPU affinity list for the listener-dispatcher threads.
    #[serde(default)]
    pub listener_dispatcher_cpu_affinity: Vec<usize>,
    /// Explicit CPU affinity list for the Tokio runtime workers.
    #[serde(default)]
    pub tokio_runtime_cpu_affinity: Vec<usize>,
    /// Explicit CPU affinity list for alert-worker threads.
    #[serde(default)]
    pub alert_worker_cpu_affinity: Vec<usize>,
}
