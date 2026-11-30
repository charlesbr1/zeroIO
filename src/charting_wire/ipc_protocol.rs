// Spécification du protocole IPC : version, capacités, IDs de messages, MessageType enum.
// IDs groupés par catégorie avec espaces réservés pour extensibilité.

pub const PROTOCOL_VERSION: u16 = 1;
pub const MAX_MESSAGE_SIZE: usize = 16 * 1024 * 1024;
pub mod capabilities {
    pub const CANDLE_STREAM: u32 = 1 << 0;
    // bit 1 : libre (ex-INDICATORS)
    pub const ALERTS: u32 = 1 << 2;
    // bit 3 : libre (ex-REPLAY, maintenant client-local)
    pub const PATTERNS: u32 = 1 << 4;
    // bits 5-6 : libres (ex-GPU_COMPUTE, ex-COMPRESSION_ZSTD — compression toujours active)
    /// Le client/serveur supporte la livraison par datagrammes QUIC/WT (best-effort)
    pub const DATAGRAM_DELIVERY: u32 = 1 << 7;
}

/// Taille de l'en-tête datagram : 1 octet msg_type préfixé au payload
pub const DATAGRAM_HEADER_SIZE: usize = 1;

// ── IDs par catégorie ──────────────────────────────────────────────────

// Connexion (0-5)
pub const HANDSHAKE: u8 = 0;
pub const CLIENT_INIT: u8 = 1;
/// Erreur structurée au niveau stream — payload = 1 octet `IpcErrorCode`.
pub const STREAM_ERROR: u8 = 2;

// IDs 3-5 : libres

// IDs 6-7 : libres (ex-ARCHIVE_REQUEST/ARCHIVE_MANIFEST, supprimés)

// IDs 8-9 : libres (ex-HEATMAP_REQUEST/RESPONSE_LEGACY, remplacés par HISTORY_MANIFEST + HEATMAP_CHUNK)

// Live streaming (10-19)
pub const LIVE_UPDATE: u8 = 10;
pub const SUBSCRIBE_ERROR: u8 = 11;
pub const COMPACT_TICK: u8 = 12;
pub const TRADE_BATCH: u8 = 13;
pub const DEPTH_SNAPSHOT: u8 = 14;
pub const DEPTH_UPDATE: u8 = 15;

// Historique (20-29)
pub const HISTORY_MANIFEST_REQUEST: u8 = 20;
pub const HISTORY_MANIFEST: u8 = 21;
pub const HISTORY_CHUNK_REQUEST: u8 = 22;
pub const OHLC_CHUNK: u8 = 23;
pub const HEATMAP_CHUNK: u8 = 24;

// Catalog symboles (30-39)
pub const SYMBOL_LIST_REQUEST: u8 = 30;
pub const SYMBOL_LIST_RESPONSE: u8 = 31;
pub const SYMBOL_CATALOG_UPDATE: u8 = 32;

// Alertes (40-49)
pub const ALERT_UPSERT: u8 = 40;
pub const ALERT_DELETE: u8 = 41;
pub const ALERT_LIST_REQUEST: u8 = 42;
pub const ALERT_LIST_RESPONSE: u8 = 43;
pub const ALERT_TRIGGERED: u8 = 44;

// Journal (50-59)
pub const JOURNAL_UPSERT: u8 = 50;
pub const JOURNAL_DELETE: u8 = 51;
pub const JOURNAL_QUERY: u8 = 52;
pub const JOURNAL_QUERY_RESPONSE: u8 = 53;

// IDs 60-69 : libres (ex-Backtest, supprimé)

// ── MessageType enum ───────────────────────────────────────────────────

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum MessageType {
    // Connexion
    Handshake = HANDSHAKE,
    ClientInit = CLIENT_INIT,
    StreamError = STREAM_ERROR,
    // IDs 8-9 libres
    // Live streaming
    LiveUpdate = LIVE_UPDATE,
    SubscribeError = SUBSCRIBE_ERROR,
    CompactTick = COMPACT_TICK,
    TradeBatch = TRADE_BATCH,
    DepthSnapshot = DEPTH_SNAPSHOT,
    DepthUpdate = DEPTH_UPDATE,
    // Historique
    HistoryManifestRequest = HISTORY_MANIFEST_REQUEST,
    HistoryManifest = HISTORY_MANIFEST,
    HistoryChunkRequest = HISTORY_CHUNK_REQUEST,
    OhlcChunk = OHLC_CHUNK,
    HeatmapChunk = HEATMAP_CHUNK,
    // Symboles
    SymbolListRequest = SYMBOL_LIST_REQUEST,
    SymbolListResponse = SYMBOL_LIST_RESPONSE,
    SymbolCatalogUpdate = SYMBOL_CATALOG_UPDATE,
    // Alertes
    AlertUpsert = ALERT_UPSERT,
    AlertDelete = ALERT_DELETE,
    AlertListRequest = ALERT_LIST_REQUEST,
    AlertListResponse = ALERT_LIST_RESPONSE,
    AlertTriggered = ALERT_TRIGGERED,
    // Journal
    JournalUpsert = JOURNAL_UPSERT,
    JournalDelete = JOURNAL_DELETE,
    JournalQuery = JOURNAL_QUERY,
    JournalQueryResponse = JOURNAL_QUERY_RESPONSE,
}

impl MessageType {
    /// Lookup match-based (IDs non-contigus).
    pub fn from_u8(v: u8) -> Option<Self> {
        match v {
            HANDSHAKE => Some(Self::Handshake),
            CLIENT_INIT => Some(Self::ClientInit),
            STREAM_ERROR => Some(Self::StreamError),
            // IDs 8-9 libres
            // Live
            LIVE_UPDATE => Some(Self::LiveUpdate),
            SUBSCRIBE_ERROR => Some(Self::SubscribeError),
            COMPACT_TICK => Some(Self::CompactTick),
            TRADE_BATCH => Some(Self::TradeBatch),
            DEPTH_SNAPSHOT => Some(Self::DepthSnapshot),
            DEPTH_UPDATE => Some(Self::DepthUpdate),
            // Historique
            HISTORY_MANIFEST_REQUEST => Some(Self::HistoryManifestRequest),
            HISTORY_MANIFEST => Some(Self::HistoryManifest),
            HISTORY_CHUNK_REQUEST => Some(Self::HistoryChunkRequest),
            OHLC_CHUNK => Some(Self::OhlcChunk),
            HEATMAP_CHUNK => Some(Self::HeatmapChunk),
            // Symboles
            SYMBOL_LIST_REQUEST => Some(Self::SymbolListRequest),
            SYMBOL_LIST_RESPONSE => Some(Self::SymbolListResponse),
            SYMBOL_CATALOG_UPDATE => Some(Self::SymbolCatalogUpdate),
            // Alertes
            ALERT_UPSERT => Some(Self::AlertUpsert),
            ALERT_DELETE => Some(Self::AlertDelete),
            ALERT_LIST_REQUEST => Some(Self::AlertListRequest),
            ALERT_LIST_RESPONSE => Some(Self::AlertListResponse),
            ALERT_TRIGGERED => Some(Self::AlertTriggered),
            // Journal
            JOURNAL_UPSERT => Some(Self::JournalUpsert),
            JOURNAL_DELETE => Some(Self::JournalDelete),
            JOURNAL_QUERY => Some(Self::JournalQuery),
            JOURNAL_QUERY_RESPONSE => Some(Self::JournalQueryResponse),
            _ => None,
        }
    }
}

// ── Codes d'erreur IPC groupés par catégorie ──────────────────────────
//
// Chaque catégorie occupe un bloc de 16 valeurs (0x_0 à 0x_F).
// Les valeurs non assignées dans un bloc sont réservées pour extension.
// Le client utilise `from_u8()` pour décoder ; les codes inconnus
// sont traités comme erreur générique de la catégorie.

/// Code d'erreur IPC structuré — 1 octet sur le fil.
/// Transporté dans le payload d'un message `STREAM_ERROR` (ID 2).
///
/// # Catégories
///
/// | Plage | Catégorie | Description |
/// |-------|-----------|-------------|
/// | `0x00 – 0x0F` | Connexion | Version, limite clients |
/// | `0x10 – 0x1F` | Rate limiting | Sémaphores, token buckets |
/// | `0x20 – 0x2F` | Protocole | Format, taille, type inconnu |
/// | `0x30 – 0x3F` | Service | Disponibilité backend |
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
#[cfg_attr(not(test), allow(dead_code))] // Conserve le registre de codes sur le fil.
pub enum IpcErrorCode {
    // ── Connexion / transport (0x00 – 0x0F) ──────────────────────
    /// Version du protocole incompatible entre client et serveur.
    VersionMismatch = 0x00,
    /// Nombre maximal de clients distants atteint.
    MaxClientsReached = 0x01,

    // ── Rate limiting (0x10 – 0x1F) ──────────────────────────────
    /// Limite de bi-streams concurrents par client dépassée.
    ClientStreamLimit = 0x10,
    /// Sémaphore global de dispatch saturé — serveur surchargé.
    GlobalDispatchLimit = 0x11,
    /// Débit de souscriptions trop élevé (token bucket épuisé).
    SubscribeRateLimit = 0x12,
    /// Nombre maximal d'abonnements actifs par client atteint.
    SubscriptionLimit = 0x13,

    // ── Protocole (0x20 – 0x2F) ──────────────────────────────────
    /// Type de message inconnu ou non géré sur ce transport.
    UnknownMessageType = 0x20,
    /// Payload invalide — décodage impossible.
    InvalidPayload = 0x21,
    /// Message trop grand (> MAX_MESSAGE_SIZE).
    MessageTooLarge = 0x22,

    // ── Service (0x30 – 0x3F) ────────────────────────────────────
    /// Service demandé non disponible (ex: alertes désactivées).
    ServiceUnavailable = 0x30,
    /// Store de données non disponible (ex: archive non montée).
    StoreNotAvailable = 0x31,
}

#[cfg(test)]
impl IpcErrorCode {
    /// Décode un octet en code d'erreur IPC.
    #[inline]
    pub fn from_u8(v: u8) -> Option<Self> {
        match v {
            0x00 => Some(Self::VersionMismatch),
            0x01 => Some(Self::MaxClientsReached),
            0x10 => Some(Self::ClientStreamLimit),
            0x11 => Some(Self::GlobalDispatchLimit),
            0x12 => Some(Self::SubscribeRateLimit),
            0x13 => Some(Self::SubscriptionLimit),
            0x20 => Some(Self::UnknownMessageType),
            0x21 => Some(Self::InvalidPayload),
            0x22 => Some(Self::MessageTooLarge),
            0x30 => Some(Self::ServiceUnavailable),
            0x31 => Some(Self::StoreNotAvailable),
            _ => None,
        }
    }

    /// Catégorie du code (nibble haut : 0=connexion, 1=rate, 2=protocole, 3=service).
    #[inline]
    pub const fn category(self) -> u8 {
        (self as u8) >> 4
    }

    /// Indique si l'erreur est transitoire et que le client peut retenter.
    #[inline]
    pub const fn is_retryable(self) -> bool {
        matches!(
            self,
            Self::ClientStreamLimit | Self::GlobalDispatchLimit | Self::SubscribeRateLimit
        )
    }
}

// ── Codec binaire handshake (10 octets) ─────────────────────────────
//
// Format fil pour les transports distants (QUIC raw, WebTransport).
// Les champs sont les valeurs numériques du protocole historique.

/// Taille fixe du handshake binaire sur le fil.
pub const HANDSHAKE_LEN: usize = 10;

pub struct HandshakeData {
    pub capabilities: u32,
    pub protocol_version: u16,
    pub user_id: u32,
}

/// Encode un handshake applicatif en 10 octets little-endian.
#[inline]
pub fn encode_handshake_binary(hs: &HandshakeData) -> [u8; HANDSHAKE_LEN] {
    let mut buf = [0u8; HANDSHAKE_LEN];
    buf[0..2].copy_from_slice(&hs.protocol_version.to_le_bytes());
    buf[2..6].copy_from_slice(&hs.capabilities.to_le_bytes());
    buf[6..10].copy_from_slice(&hs.user_id.to_le_bytes());
    buf
}

/// Décode un handshake binaire de 10 octets. Retourne `None` si la taille est incorrecte.
#[inline]
pub fn decode_handshake_binary(buf: &[u8]) -> Option<HandshakeData> {
    if buf.len() != HANDSHAKE_LEN {
        return None;
    }
    Some(HandshakeData {
        protocol_version: u16::from_le_bytes([buf[0], buf[1]]),
        capabilities: u32::from_le_bytes([buf[2], buf[3], buf[4], buf[5]]),
        user_id: u32::from_le_bytes([buf[6], buf[7], buf[8], buf[9]]),
    })
}

// ── Codec frame IPC (8 octets d'en-tête) ────────────────────────────
//
// Format fil pour les trames de messages sur les streams fiables et bi-streams.
// [0..4] payload_len u32 LE, [4] msg_type, [5] flags, [6..8] réservé.

/// Taille fixe de l'en-tête de trame IPC.
pub const FRAME_HEADER_LEN: usize = 8;

/// Bit 0 des flags de trame : payload compressé zstd.
pub const FLAG_ZSTD_COMPRESSED: u8 = 1 << 0;

/// Seuil en octets au-delà duquel un payload est compressé avant envoi.
pub const COMPRESSION_THRESHOLD: usize = 128;

/// En-tête de trame IPC décodé.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FrameHeader {
    /// Taille du payload en octets.
    pub payload_len: usize,
    /// Type de message IPC.
    pub msg_type: u8,
    /// Flags (bit 0 = zstd).
    pub flags: u8,
}

/// Encode un en-tête de trame IPC en 8 octets. Retourne `None` si le payload
/// dépasse `MAX_MESSAGE_SIZE` ou si le type de message est inconnu.
#[inline]
pub fn encode_frame_header_binary(
    msg_type: u8,
    flags: u8,
    payload_len: usize,
) -> Option<[u8; FRAME_HEADER_LEN]> {
    if payload_len > MAX_MESSAGE_SIZE {
        return None;
    }
    MessageType::from_u8(msg_type)?;
    let mut header = [0u8; FRAME_HEADER_LEN];
    header[0..4].copy_from_slice(&(payload_len as u32).to_le_bytes());
    header[4] = msg_type;
    header[5] = flags;
    Some(header)
}

/// Variante non-faillible pour appelants qui ont déjà validé `msg_type` et
/// `payload_len` statiquement (constantes connues à la compilation, ex.
/// `encode_stream_error` qui encode toujours un payload 1 B avec un msg_type
/// `STREAM_ERROR` connu). `payload_len: u32` borne implicitement à 4 GiB
/// (≫ `MAX_MESSAGE_SIZE = 16 MiB`) ; aucune vérif runtime, encode pur.
/// Évite le `.expect()` au callsite, sister-shape avec saga 7 follow-up
/// panic-class migration.
#[inline]
#[cfg(test)]
pub const fn encode_frame_header_binary_const(
    msg_type: u8,
    flags: u8,
    payload_len: u32,
) -> [u8; FRAME_HEADER_LEN] {
    let len_bytes = payload_len.to_le_bytes();
    let mut header = [0u8; FRAME_HEADER_LEN];
    header[0] = len_bytes[0];
    header[1] = len_bytes[1];
    header[2] = len_bytes[2];
    header[3] = len_bytes[3];
    header[4] = msg_type;
    header[5] = flags;
    header
}

/// Décode un en-tête de trame IPC depuis au moins 8 octets. Retourne `None`
/// si le buffer est trop court, le payload trop grand, ou le type inconnu.
#[inline]
pub fn decode_frame_header_binary(header: &[u8]) -> Option<FrameHeader> {
    if header.len() < FRAME_HEADER_LEN {
        return None;
    }
    let payload_len = u32::from_le_bytes([header[0], header[1], header[2], header[3]]) as usize;
    let msg_type = header[4];
    let flags = header[5];
    if payload_len > MAX_MESSAGE_SIZE {
        return None;
    }
    MessageType::from_u8(msg_type)?;
    Some(FrameHeader {
        payload_len,
        msg_type,
        flags,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn message_type_is_1_byte() {
        assert_eq!(std::mem::size_of::<MessageType>(), 1);
    }

    #[test]
    fn no_id_collision() {
        let all: &[u8] = &[
            HANDSHAKE,
            CLIENT_INIT,
            STREAM_ERROR,
            LIVE_UPDATE,
            SUBSCRIBE_ERROR,
            COMPACT_TICK,
            TRADE_BATCH,
            DEPTH_SNAPSHOT,
            DEPTH_UPDATE,
            HISTORY_MANIFEST_REQUEST,
            HISTORY_MANIFEST,
            HISTORY_CHUNK_REQUEST,
            OHLC_CHUNK,
            HEATMAP_CHUNK,
            SYMBOL_LIST_REQUEST,
            SYMBOL_LIST_RESPONSE,
            SYMBOL_CATALOG_UPDATE,
            ALERT_UPSERT,
            ALERT_DELETE,
            ALERT_LIST_REQUEST,
            ALERT_LIST_RESPONSE,
            ALERT_TRIGGERED,
            JOURNAL_UPSERT,
            JOURNAL_DELETE,
            JOURNAL_QUERY,
            JOURNAL_QUERY_RESPONSE,
        ];
        for (i, &a) in all.iter().enumerate() {
            for (j, &b) in all.iter().enumerate().skip(i + 1) {
                assert_ne!(
                    a, b,
                    "collision d'IDs : index {i} et {j} ont la même valeur {a}"
                );
            }
        }
    }

    #[test]
    fn from_u8_roundtrip_all() {
        let cases: &[(u8, MessageType)] = &[
            (HANDSHAKE, MessageType::Handshake),
            (CLIENT_INIT, MessageType::ClientInit),
            (STREAM_ERROR, MessageType::StreamError),
            (LIVE_UPDATE, MessageType::LiveUpdate),
            (SUBSCRIBE_ERROR, MessageType::SubscribeError),
            (COMPACT_TICK, MessageType::CompactTick),
            (TRADE_BATCH, MessageType::TradeBatch),
            (DEPTH_SNAPSHOT, MessageType::DepthSnapshot),
            (DEPTH_UPDATE, MessageType::DepthUpdate),
            (
                HISTORY_MANIFEST_REQUEST,
                MessageType::HistoryManifestRequest,
            ),
            (HISTORY_MANIFEST, MessageType::HistoryManifest),
            (HISTORY_CHUNK_REQUEST, MessageType::HistoryChunkRequest),
            (OHLC_CHUNK, MessageType::OhlcChunk),
            (HEATMAP_CHUNK, MessageType::HeatmapChunk),
            (SYMBOL_LIST_REQUEST, MessageType::SymbolListRequest),
            (SYMBOL_LIST_RESPONSE, MessageType::SymbolListResponse),
            (SYMBOL_CATALOG_UPDATE, MessageType::SymbolCatalogUpdate),
            (ALERT_UPSERT, MessageType::AlertUpsert),
            (ALERT_DELETE, MessageType::AlertDelete),
            (ALERT_LIST_REQUEST, MessageType::AlertListRequest),
            (ALERT_LIST_RESPONSE, MessageType::AlertListResponse),
            (ALERT_TRIGGERED, MessageType::AlertTriggered),
            (JOURNAL_UPSERT, MessageType::JournalUpsert),
            (JOURNAL_DELETE, MessageType::JournalDelete),
            (JOURNAL_QUERY, MessageType::JournalQuery),
            (JOURNAL_QUERY_RESPONSE, MessageType::JournalQueryResponse),
        ];
        for &(id, expected) in cases {
            assert_eq!(
                MessageType::from_u8(id),
                Some(expected),
                "from_u8({id}) mismatch"
            );
        }
    }

    #[test]
    fn from_u8_exhaustive_256() {
        let known: &[u8] = &[
            HANDSHAKE,
            CLIENT_INIT,
            STREAM_ERROR,
            LIVE_UPDATE,
            SUBSCRIBE_ERROR,
            COMPACT_TICK,
            TRADE_BATCH,
            DEPTH_SNAPSHOT,
            DEPTH_UPDATE,
            HISTORY_MANIFEST_REQUEST,
            HISTORY_MANIFEST,
            HISTORY_CHUNK_REQUEST,
            OHLC_CHUNK,
            HEATMAP_CHUNK,
            SYMBOL_LIST_REQUEST,
            SYMBOL_LIST_RESPONSE,
            SYMBOL_CATALOG_UPDATE,
            ALERT_UPSERT,
            ALERT_DELETE,
            ALERT_LIST_REQUEST,
            ALERT_LIST_RESPONSE,
            ALERT_TRIGGERED,
            JOURNAL_UPSERT,
            JOURNAL_DELETE,
            JOURNAL_QUERY,
            JOURNAL_QUERY_RESPONSE,
        ];
        assert_eq!(known.len(), 26, "mettre à jour si ajout/suppression d'IDs");
        for v in 0..=255u8 {
            if known.contains(&v) {
                assert!(
                    MessageType::from_u8(v).is_some(),
                    "from_u8({v}) devrait être Some"
                );
            } else {
                assert!(
                    MessageType::from_u8(v).is_none(),
                    "from_u8({v}) devrait être None"
                );
            }
        }
    }

    #[test]
    fn category_ranges() {
        assert!(HANDSHAKE < 10 && CLIENT_INIT < 10 && STREAM_ERROR < 10);
        assert!((10..20).contains(&LIVE_UPDATE));
        assert!((10..20).contains(&SUBSCRIBE_ERROR));
        assert!((10..20).contains(&COMPACT_TICK));
        assert!((10..20).contains(&TRADE_BATCH));
        assert!((10..20).contains(&DEPTH_SNAPSHOT));
        assert!((10..20).contains(&DEPTH_UPDATE));
        assert!((20..30).contains(&HISTORY_MANIFEST_REQUEST));
        assert!((20..30).contains(&OHLC_CHUNK));
        assert!((20..30).contains(&HEATMAP_CHUNK));
        assert!((30..40).contains(&SYMBOL_LIST_REQUEST));
        assert!((30..40).contains(&SYMBOL_CATALOG_UPDATE));
        assert!((40..50).contains(&ALERT_UPSERT));
        assert!((40..50).contains(&ALERT_TRIGGERED));
        assert!((50..60).contains(&JOURNAL_UPSERT));
        assert!((50..60).contains(&JOURNAL_QUERY_RESPONSE));
    }

    // ── IpcErrorCode ─────────────────────────────────────────────────

    #[test]
    fn ipc_error_code_is_1_byte() {
        assert_eq!(std::mem::size_of::<IpcErrorCode>(), 1);
    }

    #[test]
    fn ipc_error_code_from_u8_roundtrip() {
        let all: &[(u8, IpcErrorCode)] = &[
            (0x00, IpcErrorCode::VersionMismatch),
            (0x01, IpcErrorCode::MaxClientsReached),
            (0x10, IpcErrorCode::ClientStreamLimit),
            (0x11, IpcErrorCode::GlobalDispatchLimit),
            (0x12, IpcErrorCode::SubscribeRateLimit),
            (0x13, IpcErrorCode::SubscriptionLimit),
            (0x20, IpcErrorCode::UnknownMessageType),
            (0x21, IpcErrorCode::InvalidPayload),
            (0x22, IpcErrorCode::MessageTooLarge),
            (0x30, IpcErrorCode::ServiceUnavailable),
            (0x31, IpcErrorCode::StoreNotAvailable),
        ];
        for &(raw, expected) in all {
            assert_eq!(
                IpcErrorCode::from_u8(raw),
                Some(expected),
                "from_u8(0x{raw:02x})"
            );
            assert_eq!(expected as u8, raw, "as u8 pour {expected:?}");
        }
    }

    #[test]
    fn ipc_error_code_categories() {
        assert_eq!(IpcErrorCode::VersionMismatch.category(), 0);
        assert_eq!(IpcErrorCode::MaxClientsReached.category(), 0);
        assert_eq!(IpcErrorCode::ClientStreamLimit.category(), 1);
        assert_eq!(IpcErrorCode::GlobalDispatchLimit.category(), 1);
        assert_eq!(IpcErrorCode::SubscribeRateLimit.category(), 1);
        assert_eq!(IpcErrorCode::SubscriptionLimit.category(), 1);
        assert_eq!(IpcErrorCode::UnknownMessageType.category(), 2);
        assert_eq!(IpcErrorCode::InvalidPayload.category(), 2);
        assert_eq!(IpcErrorCode::MessageTooLarge.category(), 2);
        assert_eq!(IpcErrorCode::ServiceUnavailable.category(), 3);
        assert_eq!(IpcErrorCode::StoreNotAvailable.category(), 3);
    }

    #[test]
    fn ipc_error_code_retryable() {
        // Exhaustif — les 11 variantes, aucune oubliée
        assert!(IpcErrorCode::ClientStreamLimit.is_retryable());
        assert!(IpcErrorCode::GlobalDispatchLimit.is_retryable());
        assert!(IpcErrorCode::SubscribeRateLimit.is_retryable());
        assert!(!IpcErrorCode::VersionMismatch.is_retryable());
        assert!(!IpcErrorCode::MaxClientsReached.is_retryable());
        assert!(!IpcErrorCode::SubscriptionLimit.is_retryable());
        assert!(!IpcErrorCode::UnknownMessageType.is_retryable());
        assert!(!IpcErrorCode::InvalidPayload.is_retryable());
        assert!(!IpcErrorCode::MessageTooLarge.is_retryable());
        assert!(!IpcErrorCode::ServiceUnavailable.is_retryable());
        assert!(!IpcErrorCode::StoreNotAvailable.is_retryable());
    }

    #[test]
    fn ipc_error_code_no_collision() {
        let all: &[u8] = &[
            0x00, 0x01, 0x10, 0x11, 0x12, 0x13, 0x20, 0x21, 0x22, 0x30, 0x31,
        ];
        for (i, &a) in all.iter().enumerate() {
            for (_j, &b) in all.iter().enumerate().skip(i + 1) {
                assert_ne!(a, b, "collision IpcErrorCode: 0x{a:02x} et 0x{b:02x}");
            }
        }
    }

    #[test]
    fn ipc_error_code_unknown_returns_none() {
        // Trous dans les catégories
        assert!(IpcErrorCode::from_u8(0x02).is_none());
        assert!(IpcErrorCode::from_u8(0x0F).is_none());
        assert!(IpcErrorCode::from_u8(0x14).is_none());
        assert!(IpcErrorCode::from_u8(0x23).is_none());
        assert!(IpcErrorCode::from_u8(0x32).is_none());
        assert!(IpcErrorCode::from_u8(0xFF).is_none());
    }

    // ── Handshake binaire ───────────────────────────────────────────

    #[test]
    fn handshake_binary_roundtrip() {
        let hs = HandshakeData {
            protocol_version: PROTOCOL_VERSION,
            capabilities: capabilities::CANDLE_STREAM
                | capabilities::ALERTS
                | capabilities::DATAGRAM_DELIVERY,
            user_id: 42,
        };
        let encoded = encode_handshake_binary(&hs);
        let decoded = decode_handshake_binary(&encoded).unwrap();
        assert_eq!(decoded.protocol_version, hs.protocol_version);
        assert_eq!(decoded.capabilities, hs.capabilities);
        assert_eq!(decoded.user_id, hs.user_id);
    }

    #[test]
    fn decode_handshake_binary_rejects_wrong_length() {
        assert!(decode_handshake_binary(&[0u8; 9]).is_none());
        assert!(decode_handshake_binary(&[0u8; 11]).is_none());
    }

    // ── Frame header binaire ───────────────────────────────────────────

    #[test]
    fn frame_header_binary_roundtrip() {
        let header = encode_frame_header_binary(COMPACT_TICK, 0, 42).unwrap();
        let decoded = decode_frame_header_binary(&header).unwrap();
        assert_eq!(decoded.payload_len, 42);
        assert_eq!(decoded.msg_type, COMPACT_TICK);
        assert_eq!(decoded.flags, 0);
    }

    #[test]
    fn frame_header_binary_with_flags() {
        let header = encode_frame_header_binary(LIVE_UPDATE, FLAG_ZSTD_COMPRESSED, 100).unwrap();
        let decoded = decode_frame_header_binary(&header).unwrap();
        assert_eq!(decoded.flags, FLAG_ZSTD_COMPRESSED);
    }

    #[test]
    fn frame_header_binary_rejects_oversized() {
        assert!(encode_frame_header_binary(COMPACT_TICK, 0, MAX_MESSAGE_SIZE + 1).is_none());
    }

    #[test]
    fn frame_header_binary_rejects_unknown_type() {
        assert!(encode_frame_header_binary(255, 0, 10).is_none());
    }

    #[test]
    fn decode_frame_header_binary_rejects_short() {
        assert!(decode_frame_header_binary(&[0u8; 7]).is_none());
    }

    // ── const-fn variant (saga 32) ─────────────────────────────────────

    #[test]
    fn frame_header_binary_const_matches_fallible_variant() {
        // Pour des inputs valides, la const variant produit l'octuple identique
        // au path Option<>::Some(...).
        for (mt, flags, len) in [
            (COMPACT_TICK, 0u8, 42u32),
            (LIVE_UPDATE, FLAG_ZSTD_COMPRESSED, 100),
            (STREAM_ERROR, 0, 1),
        ] {
            let from_const = encode_frame_header_binary_const(mt, flags, len);
            let from_option = encode_frame_header_binary(mt, flags, len as usize).unwrap();
            assert_eq!(from_const, from_option, "mt={mt} flags={flags} len={len}");
        }
    }

    #[test]
    fn frame_header_binary_const_decodes_canonically() {
        // Round-trip via le decoder canonique : la const variant produit un
        // header bien-formé pour les inputs standard du saga 32 (STREAM_ERROR
        // + 1B payload).
        let header = encode_frame_header_binary_const(STREAM_ERROR, 0, 1);
        let decoded = decode_frame_header_binary(&header).unwrap();
        assert_eq!(decoded.payload_len, 1);
        assert_eq!(decoded.msg_type, STREAM_ERROR);
        assert_eq!(decoded.flags, 0);
    }

    #[test]
    fn frame_header_binary_const_is_const_evaluable() {
        // Le qualificatif `const fn` permet l'évaluation à la compilation —
        // aucun runtime cost si l'appelant a des inputs constants.
        const HEADER: [u8; FRAME_HEADER_LEN] = encode_frame_header_binary_const(STREAM_ERROR, 0, 1);
        // Layout: [1, 0, 0, 0, STREAM_ERROR, 0, 0, 0]
        assert_eq!(HEADER[0], 1);
        assert_eq!(HEADER[1..4], [0u8; 3]);
        assert_eq!(HEADER[4], STREAM_ERROR);
        assert_eq!(HEADER[5], 0);
        assert_eq!(HEADER[6..8], [0u8; 2]);
    }
}
