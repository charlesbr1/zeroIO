/// Configuration de backpressure générique per-shard.
///
/// Déclaration pour les étapes suivantes. Les limites spécifiques aux protocoles
/// (bi-streams QUIC, limites WS) restent dans `protocols/quic/` et n'arrivent
/// ici que si un pattern commun émerge.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BackpressureConfig {
    /// Nombre max de connexions par shard.
    pub max_conns_per_shard: usize,
    /// Nombre max global de bi-streams actifs.
    pub max_global_bistreams: usize,
}

impl Default for BackpressureConfig {
    fn default() -> Self {
        Self {
            max_conns_per_shard: 10_000,
            max_global_bistreams: 100_000,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backpressure_config_defaults() {
        let cfg = BackpressureConfig::default();
        assert_eq!(cfg.max_conns_per_shard, 10_000);
        assert_eq!(cfg.max_global_bistreams, 100_000);
    }
}
