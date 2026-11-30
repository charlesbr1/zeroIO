//! Configuration du handler QUIC pour le shard réseau.

use crate::base::ListenerId;
use crate::io::config::Toggle;

use super::state::{QuicShardError, ALPN_CHARTING};

/// Configuration pour le driver QUIC du shard.
#[derive(Debug, Clone)]
pub struct QuicShardConfig {
    /// Identifiant du listener propriétaire.
    pub listener_id: ListenerId,
    /// Chemin vers le fichier PEM de la chaîne de certificats.
    pub cert_pem_path: String,
    /// Chemin vers le fichier PEM de la clé privée.
    pub key_pem_path: String,
    /// Idle timeout en millisecondes. 0 = pas de timeout.
    pub max_idle_timeout_ms: u64,
    /// Nombre maximal de connexions simultanées.
    pub max_connections: usize,
    /// Profondeur de la file de réception de datagrammes quiche.
    pub dgram_recv_queue_len: usize,
    /// Profondeur de la file d'émission de datagrammes quiche.
    pub dgram_send_queue_len: usize,
    /// Nombre maximal de bi-streams concurrents par connexion. 0 = pas de limite applicative.
    pub max_bistreams_per_conn: u16,
    /// Nombre maximal de bi-streams concurrents global. 0 = pas de limite.
    pub max_global_bistreams: u32,
    /// Origins autorisés pour les connexions WT (CORS-like).
    /// Vide = tout accepter (mode dev). Ex: [b"https://app.example.com"]
    pub allowed_origins: Vec<Vec<u8>>,
    /// Taille des slots du small payload pool (défaut : 2048).
    pub small_pool_slot_size: usize,
    /// Nombre de slots du small payload pool (défaut : 4096).
    pub small_pool_slot_count: usize,
    /// Taille des slots du large payload pool (défaut : 262144 = 256KB).
    pub large_pool_slot_size: usize,
    /// Nombre de slots du large payload pool (défaut : 64).
    pub large_pool_slot_count: usize,
    /// §172.5 — Toggle de mlock pour le backing du slab des connexions
    /// QUIC par-shard (`FixedSlab<QuicConn>`). Toggle × backing matrix
    /// identique à `PayloadPoolConfig::mlock_pool` mais appliquée au
    /// conn slab — qui a toujours un backing non-huge (`Box::new_uninit_slice`),
    /// donc la matrice se réduit à 3 lignes : `Disable` no-op /
    /// `Auto` `OnFault` si ≥ 1 MiB / `Force` `ForceFault`.
    ///
    /// Field cross-platform (toujours présent, serde-parsable si on
    /// dérive `Deserialize` dans le futur) — le consommateur
    /// (`apply_region_mlock` dans `QuicShardState::new`) est
    /// `#[cfg(target_os = "linux")]`. Sur non-Linux le champ est inerte,
    /// mirror de la posture de `PayloadPoolConfig::mlock_pool`.
    pub mlock_conn_slab: Toggle,
}

/// §172.5 — Borne supérieure raisonnable sur `max_connections`. Le
/// champ dimensionne QUATRE structures par shard (`FixedSlab<QuicConn>`
/// + `FixedMap<QuicConnKey, ConnId>` ×2 + `DirtyQueue` + `DirtyMark`)
/// — un opérateur passant des milliards via TOML est presque
/// certainement un typo. La borne dure absolue est
/// `FIXED_SLAB_MAX_CAPACITY` (≈ 4.29 Mds) ; la borne saine choisie ici
/// est *beaucoup* plus basse — rejet gracieux au boot avec un
/// `QuicShardError` typé plutôt que de laisser l'allocateur aborter
/// sur `Box::new_uninit_slice(absurde)`.
///
/// Valeur : 16,777,216 (16 Mi, puissance de 2). Même à ce plafond :
/// - `FixedSlab<QuicConn>` ≈ 16M × ~2 KB ≈ 32 GB (déjà trop pour la
///   plupart des opérateurs) — bien sous `FIXED_SLAB_MAX_CAPACITY` ;
/// - `FixedMap<…>` ≈ 16M × 12 B ≈ 192 MB ;
/// - `DirtyQueue`/`Mark` : ≈ 64 MB / 2 MB.
/// Tout opérateur approchant ce plafond a des problèmes
/// architecturaux plus larges ; la borne est suffisamment haute pour
/// qu'aucune config réaliste ne la déclenche.
pub const QUIC_SHARD_MAX_CONNECTIONS: usize = 16 * 1024 * 1024;

impl QuicShardConfig {
    /// §172.5 §2.2(b) — Valide les invariants au niveau du domaine.
    /// Appelé au sommet de `QuicShardState::new`, avant toute
    /// allocation.
    ///
    /// Bornes enforced :
    /// - `max_connections > 0` (zéro est une config dégénérée — le
    ///   shard n'accepterait aucune connexion).
    /// - `max_connections <= QUIC_SHARD_MAX_CONNECTIONS` (16 Mi —
    ///   plafond opérateur sain).
    ///
    /// La matrice `mlock_conn_slab × is_huge=false` n'a pas de
    /// combinaisons invalides (FixedSlab a toujours un backing
    /// non-huge) — aucune règle sur `mlock_conn_slab` seule.
    ///
    /// Sister-shape avec `PayloadPoolConfig::validate` (mirror : domain-layer
    /// config gate).
    pub fn validate(&self) -> Result<(), QuicShardError> {
        if self.max_connections == 0 {
            return Err(QuicShardError::Io(std::io::Error::other(
                "QuicShardConfig: max_connections == 0 — shard would \
                 accept no connections",
            )));
        }
        if self.max_connections > QUIC_SHARD_MAX_CONNECTIONS {
            return Err(QuicShardError::Io(std::io::Error::other(format!(
                "QuicShardConfig: max_connections = {} exceeds sane \
                 ceiling QUIC_SHARD_MAX_CONNECTIONS = {} — likely a \
                 typo / mis-configured TOML",
                self.max_connections, QUIC_SHARD_MAX_CONNECTIONS,
            ))));
        }
        Ok(())
    }
}

/// Construit un `quiche::Config` serveur à partir des paramètres du shard.
pub(super) fn build_quiche_config(cfg: &QuicShardConfig) -> Result<quiche::Config, QuicShardError> {
    let mut config = quiche::Config::new(quiche::PROTOCOL_VERSION)?;
    config.load_cert_chain_from_pem_file(&cfg.cert_pem_path)?;
    config.load_priv_key_from_pem_file(&cfg.key_pem_path)?;
    // Accepter les deux ALPNs : raw QUIC (c1) et H3 (WebTransport).
    // Le routage par ALPN se fait après le handshake TLS (process_dirty Handshaking arm).
    config.set_application_protos(&[ALPN_CHARTING, b"h3"])?;
    config.set_max_idle_timeout(cfg.max_idle_timeout_ms);
    config.enable_dgram(true, cfg.dgram_recv_queue_len, cfg.dgram_send_queue_len);
    config.set_initial_max_data(10_000_000);
    config.set_initial_max_stream_data_bidi_local(1_000_000);
    config.set_initial_max_stream_data_bidi_remote(1_000_000);
    config.set_initial_max_stream_data_uni(1_000_000);
    // Bidi streams : dérivé de la limite applicative. 0 = pas de limite → 1024 par défaut.
    let quic_bidi = if cfg.max_bistreams_per_conn > 0 {
        (cfg.max_bistreams_per_conn as u64).saturating_add(4)
    } else {
        1024
    };
    config.set_initial_max_streams_bidi(quic_bidi);
    // Uni streams : même valeur (push critique + one-shot bulk concurrents).
    config.set_initial_max_streams_uni(quic_bidi);
    config.verify_peer(false);
    config.set_disable_active_migration(true);
    config.set_cc_algorithm(quiche::CongestionControlAlgorithm::Bbr2Gcongestion);
    // Désactiver GREASE sur les connexions serveur : h3 ouvrirait un uni-stream
    // supplémentaire avec fin=true, mais quiche nettoie l'état du stream après
    // fin, rendant l'ID invisible à stream_capacity(). Le serveur gère ses propres
    // uni-streams (push critique, one-shot) et n'a pas besoin de GREASE.
    config.grease(false);
    Ok(config)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sane_config() -> QuicShardConfig {
        QuicShardConfig {
            listener_id: 1,
            cert_pem_path: String::new(),
            key_pem_path: String::new(),
            max_idle_timeout_ms: 0,
            max_connections: 100,
            dgram_recv_queue_len: 16,
            dgram_send_queue_len: 16,
            max_bistreams_per_conn: 0,
            max_global_bistreams: 0,
            allowed_origins: Vec::new(),
            small_pool_slot_size: 2048,
            small_pool_slot_count: 4096,
            large_pool_slot_size: 262144,
            large_pool_slot_count: 64,
            mlock_conn_slab: Toggle::Auto,
        }
    }

    #[test]
    fn validate_accepts_sane_config() {
        assert!(sane_config().validate().is_ok());
    }

    #[test]
    fn validate_rejects_zero_max_connections() {
        let mut c = sane_config();
        c.max_connections = 0;
        let r = c.validate();
        assert!(r.is_err());
        let msg = format!("{}", r.unwrap_err());
        assert!(msg.contains("max_connections == 0"), "msg = {msg:?}");
    }

    #[test]
    fn validate_rejects_max_connections_over_ceiling() {
        let mut c = sane_config();
        c.max_connections = QUIC_SHARD_MAX_CONNECTIONS + 1;
        let r = c.validate();
        assert!(r.is_err());
        let msg = format!("{}", r.unwrap_err());
        assert!(msg.contains("exceeds sane ceiling"), "msg = {msg:?}");
    }

    #[test]
    fn validate_accepts_max_connections_exactly_at_ceiling() {
        let mut c = sane_config();
        c.max_connections = QUIC_SHARD_MAX_CONNECTIONS;
        assert!(c.validate().is_ok());
    }
}
