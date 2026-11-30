//! Couche WebTransport minimale au-dessus de quiche::h3.
//!
//! Ce module gère le bootstrap H3 (SETTINGS + Extended CONNECT), la validation
//! de la requête CONNECT WebTransport, la validation du session_id prefix sur
//! les WT bi-streams, et les helpers de fermeture de session.
//! Le modèle est `1 session / connexion` — un seul CONNECT stream actif.
//!
//! WT n'est pas un `ProtocolHandler` séparé — il expose des fonctions
//! appelées par `protocols::quic::QuicHandler` quand l'ALPN est `h3`.

/// Configuration H3 serveur, validation CONNECT, headers de réponse.
pub mod h3;
/// Session WT : état, varint, datagrammes, uni-stream prefix, capsule CLOSE.
pub mod session;

// ── Re-exports (préserve l'API `use crate::protocols::webtransport::*`) ──

pub use h3::{
    accept_connect, create_h3_connection, h3_server_config, poll_for_connect, ConnectCheck,
    ConnectResult, H3Responses, SETTINGS_ENABLE_WEBTRANSPORT, SETTINGS_WEBTRANSPORT_MAX_SESSIONS,
};
pub use session::{
    decode_varint, decode_wt_datagram, encode_varint, encode_wt_datagram, encode_wt_uni_prefix,
    send_close_session_capsule, session_flow_id, validate_bistream_session_id, SessionIdCheck,
    WtConn, CAPSULE_CLOSE_WEBTRANSPORT_SESSION, MAX_SESSION_ID_PREFIX_LEN, WT_UNI_STREAM_TYPE,
};
