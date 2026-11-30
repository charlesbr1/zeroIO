//! Configuration H3 et validation CONNECT WebTransport.
//!
//! Ce sous-module gère le bootstrap H3 (SETTINGS + Extended CONNECT),
//! la validation de la requête CONNECT WebTransport, et les headers
//! de réponse pré-alloués. Appelé par `protocols::quic` — WT n'est pas
//! un ProtocolHandler indépendant.

use quiche::h3::NameValue;

use crate::protocols::quic::driver::QuicheBufFactory;

// ── SETTINGS WebTransport ──────────────────────────────────────────

/// SETTINGS_ENABLE_WEBTRANSPORT (RFC 9297 / draft legacy).
/// Valeur 1 = le serveur supporte WebTransport. Requis par Chrome/Firefox/Safari.
pub const SETTINGS_ENABLE_WEBTRANSPORT: u64 = 0x2b603742;

/// SETTINGS_WEBTRANSPORT_MAX_SESSIONS (RFC 9297).
/// Nombre max de sessions WT concurrentes par connexion H3.
pub const SETTINGS_WEBTRANSPORT_MAX_SESSIONS: u64 = 0xc671706a;

// ── Configuration H3 ───────────────────────────────────────────────

/// Crée la configuration H3 serveur avec Extended CONNECT + WT settings.
/// Appelée UNE SEULE FOIS à l'init du shard — le résultat est stocké dans
/// QuicShardState et réutilisé pour chaque connexion WT (0 alloc par connexion).
pub fn h3_server_config() -> Result<quiche::h3::Config, quiche::h3::Error> {
    let mut cfg = quiche::h3::Config::new()?;
    cfg.enable_extended_connect(true);
    // Annoncer le support WebTransport via les deux SETTINGS :
    // - 0x2b603742 (ENABLE_WEBTRANSPORT=1) — requis par les navigateurs actuels
    // - 0xc671706a (MAX_SESSIONS=1) — RFC 9297, 1 session max par connexion
    // quiche::h3 ne connaît pas ces settings nativement — API générique.
    // Le Vec est alloué une fois ici, pas par connexion.
    cfg.set_additional_settings(vec![
        (SETTINGS_ENABLE_WEBTRANSPORT, 1),
        (SETTINGS_WEBTRANSPORT_MAX_SESSIONS, 1),
    ])?;
    Ok(cfg)
}

/// Crée un h3::Connection serveur sur un transport QUIC établi.
/// Utilise la config H3 pré-créée du shard (0 alloc pour la config).
pub fn create_h3_connection(
    quic_conn: &mut quiche::Connection<QuicheBufFactory>,
    h3_config: &quiche::h3::Config,
) -> Result<quiche::h3::Connection, quiche::h3::Error> {
    quiche::h3::Connection::with_transport(quic_conn, h3_config)
}

/// Headers H3 pré-alloués pour les réponses CONNECT (0 alloc par connexion).
/// Créé une fois à l'init du shard, réutilisé par référence.
pub struct H3Responses {
    /// :status 200 — réponse CONNECT WT accepté.
    pub accept: [quiche::h3::Header; 1],
    /// :status 400 — requête non-WT rejetée.
    pub reject_400: [quiche::h3::Header; 1],
    /// :status 403 — origin non-autorisé.
    pub reject_403: [quiche::h3::Header; 1],
}

impl Default for H3Responses {
    fn default() -> Self {
        Self {
            accept: [quiche::h3::Header::new(b":status", b"200")],
            reject_400: [quiche::h3::Header::new(b":status", b"400")],
            reject_403: [quiche::h3::Header::new(b":status", b"403")],
        }
    }
}

impl H3Responses {
    /// Pré-alloue les 3 headers de réponse (6 petits Vec au total, une seule fois).
    pub fn new() -> Self {
        Self::default()
    }
}

// ── Validation CONNECT ─────────────────────────────────────────────

/// Résultat de poll_for_connect.
#[derive(Debug)]
pub enum ConnectResult {
    /// CONNECT WT valide détecté.
    Accepted(u64),
    /// Pas encore de CONNECT (h3::Done).
    Pending,
    /// CONNECT reçu mais origin refusée.
    OriginRejected(u64),
}

/// Résultat de la validation du CONNECT WebTransport.
#[derive(Debug, PartialEq, Eq)]
pub enum ConnectCheck {
    /// CONNECT WT valide.
    Valid,
    /// Pas un CONNECT WT (méthode ou :protocol manquant/incorrect).
    NotWebTransport,
    /// CONNECT WT mais origin refusée (sécurité cross-origin).
    OriginRejected,
}

/// Polle la connexion H3 pour détecter un CONNECT WebTransport.
/// `responses` fournit les headers pré-alloués ; `qpack_buf` est le buffer
/// scratch par shard pour l'encodage QPACK zero-alloc.
pub fn poll_for_connect(
    h3: &mut quiche::h3::Connection,
    quic_conn: &mut quiche::Connection<QuicheBufFactory>,
    allowed_origins: &[Vec<u8>],
    responses: &H3Responses,
    qpack_buf: &mut [u8],
) -> Result<ConnectResult, quiche::h3::Error> {
    loop {
        match h3.poll(quic_conn) {
            Ok((stream_id, quiche::h3::Event::Headers { list, .. })) => {
                match validate_webtransport_connect(&list, allowed_origins) {
                    ConnectCheck::Valid => return Ok(ConnectResult::Accepted(stream_id)),
                    ConnectCheck::OriginRejected => {
                        return Ok(ConnectResult::OriginRejected(stream_id))
                    }
                    ConnectCheck::NotWebTransport => {
                        // Autre requête H3 (GET, POST, etc.) → rejeter avec 400.
                        // Chemin erreur (rare) — zero-alloc via send_response_with_buf,
                        // fallback vers l'API allouante si BufferTooShort (> 4 KB headers,
                        // ne se produit pas pour un simple :status 400).
                        if let Err(quiche::h3::Error::BufferTooShort) = h3.send_response_with_buf(
                            quic_conn,
                            stream_id,
                            &responses.reject_400,
                            true,
                            qpack_buf,
                        ) {
                            // NOTE: heap alloc — fallback pour headers > 4 KB.
                            let _ =
                                h3.send_response(quic_conn, stream_id, &responses.reject_400, true);
                        }
                    }
                }
            }
            Ok(_) => continue, // Autres événements H3 (settings, etc.)
            Err(quiche::h3::Error::Done) => return Ok(ConnectResult::Pending),
            Err(e) => return Err(e),
        }
    }
}

/// Valide qu'une liste de headers est un CONNECT WebTransport légitime.
///
/// Vérifie :
/// - `:method` = CONNECT
/// - `:protocol` = webtransport
/// - `:path` est présent (navigateurs envoient le path de l'URL)
/// - `origin` header validé contre l'allowlist (défense cross-origin :
///   sans cela, une page malveillante `evil.com` pourrait se connecter
///   au serveur de trading via `new WebTransport("https://our-server/")`)
///
/// L'allowlist origin est configurable (TOML). Vide = tout accepter (dev).
fn validate_webtransport_connect(
    headers: &[quiche::h3::Header],
    allowed_origins: &[Vec<u8>],
) -> ConnectCheck {
    let mut has_connect = false;
    let mut has_wt_protocol = false;
    let mut has_path = false;
    let mut origin: Option<&[u8]> = None;
    for h in headers {
        match h.name() {
            b":method" if h.value() == b"CONNECT" => has_connect = true,
            b":protocol" if h.value() == b"webtransport" => has_wt_protocol = true,
            b":path" => has_path = true,
            b"origin" => origin = Some(h.value()),
            _ => {}
        }
    }
    if !has_connect || !has_wt_protocol || !has_path {
        return ConnectCheck::NotWebTransport;
    }
    // Validation origin (si allowlist configurée)
    if !allowed_origins.is_empty() {
        match origin {
            Some(o) if allowed_origins.iter().any(|a| a.as_slice() == o) => {}
            _ => return ConnectCheck::OriginRejected,
        }
    }
    ConnectCheck::Valid
}

/// Envoie la réponse 200 au CONNECT WebTransport.
/// Utilise le header pré-alloué `responses.accept` + `qpack_buf` partagé du
/// shard (0 alloc sur le chemin chaud). Fallback vers l'API allouante si
/// BufferTooShort (cas froid : headers > 4 KB).
pub fn accept_connect(
    h3: &mut quiche::h3::Connection,
    quic_conn: &mut quiche::Connection<QuicheBufFactory>,
    stream_id: u64,
    responses: &H3Responses,
    qpack_buf: &mut [u8],
) -> Result<(), quiche::h3::Error> {
    match h3.send_response_with_buf(quic_conn, stream_id, &responses.accept, false, qpack_buf) {
        Ok(()) => Ok(()),
        Err(quiche::h3::Error::BufferTooShort) => {
            // NOTE: heap alloc — fallback froid pour headers > 4 KB.
            h3.send_response(quic_conn, stream_id, &responses.accept, false)
        }
        Err(e) => Err(e),
    }
}

// ── Tests ──────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn h3_server_config_returns_ok() {
        // Les deux settings WT (0x2b603742 + 0xc671706a) sont acceptés par quiche
        let cfg = h3_server_config();
        assert!(cfg.is_ok(), "h3_server_config doit retourner Ok");
    }

    #[test]
    fn validate_connect_empty_allowlist_accepts_all() {
        let headers = vec![
            quiche::h3::Header::new(b":method", b"CONNECT"),
            quiche::h3::Header::new(b":protocol", b"webtransport"),
            quiche::h3::Header::new(b":path", b"/"),
            quiche::h3::Header::new(b"origin", b"https://evil.com"),
        ];
        assert_eq!(
            validate_webtransport_connect(&headers, &[]),
            ConnectCheck::Valid
        );
    }

    #[test]
    fn validate_connect_matching_origin() {
        let headers = vec![
            quiche::h3::Header::new(b":method", b"CONNECT"),
            quiche::h3::Header::new(b":protocol", b"webtransport"),
            quiche::h3::Header::new(b":path", b"/"),
            quiche::h3::Header::new(b"origin", b"https://app.example.com"),
        ];
        let allowed = vec![b"https://app.example.com".to_vec()];
        assert_eq!(
            validate_webtransport_connect(&headers, &allowed),
            ConnectCheck::Valid
        );
    }

    #[test]
    fn validate_connect_no_origin_with_allowlist() {
        // Allowlist non-vide, pas de header origin → OriginRejected
        let headers = vec![
            quiche::h3::Header::new(b":method", b"CONNECT"),
            quiche::h3::Header::new(b":protocol", b"webtransport"),
            quiche::h3::Header::new(b":path", b"/"),
        ];
        let allowed = vec![b"https://app.example.com".to_vec()];
        assert_eq!(
            validate_webtransport_connect(&headers, &allowed),
            ConnectCheck::OriginRejected
        );
    }

    #[test]
    fn validate_connect_rejected_origin() {
        let headers = vec![
            quiche::h3::Header::new(b":method", b"CONNECT"),
            quiche::h3::Header::new(b":protocol", b"webtransport"),
            quiche::h3::Header::new(b":path", b"/"),
            quiche::h3::Header::new(b"origin", b"https://evil.com"),
        ];
        let allowed = vec![b"https://app.example.com".to_vec()];
        assert_eq!(
            validate_webtransport_connect(&headers, &allowed),
            ConnectCheck::OriginRejected
        );
    }

    #[test]
    fn validate_connect_not_wt_missing_method() {
        let headers = vec![
            quiche::h3::Header::new(b":protocol", b"webtransport"),
            quiche::h3::Header::new(b":path", b"/"),
        ];
        assert_eq!(
            validate_webtransport_connect(&headers, &[]),
            ConnectCheck::NotWebTransport
        );
    }

    #[test]
    fn validate_connect_not_wt_missing_protocol() {
        let headers = vec![
            quiche::h3::Header::new(b":method", b"CONNECT"),
            quiche::h3::Header::new(b":path", b"/"),
        ];
        assert_eq!(
            validate_webtransport_connect(&headers, &[]),
            ConnectCheck::NotWebTransport
        );
    }

    #[test]
    fn validate_connect_not_wt_missing_path() {
        let headers = vec![
            quiche::h3::Header::new(b":method", b"CONNECT"),
            quiche::h3::Header::new(b":protocol", b"webtransport"),
        ];
        assert_eq!(
            validate_webtransport_connect(&headers, &[]),
            ConnectCheck::NotWebTransport
        );
    }

    #[test]
    fn h3_connect_duplicate_method_headers() {
        // :method apparaît 2 fois — le premier CONNECT suffit
        let headers = vec![
            quiche::h3::Header::new(b":method", b"CONNECT"),
            quiche::h3::Header::new(b":method", b"GET"),
            quiche::h3::Header::new(b":protocol", b"webtransport"),
            quiche::h3::Header::new(b":path", b"/"),
        ];
        assert_eq!(
            validate_webtransport_connect(&headers, &[]),
            ConnectCheck::Valid
        );
    }

    #[test]
    fn validate_connect_empty_headers() {
        assert_eq!(
            validate_webtransport_connect(&[], &[]),
            ConnectCheck::NotWebTransport
        );
    }

    // ── Nouveaux tests isolés (plan 171.4b) ─────────────────────────

    #[test]
    fn validate_connect_wrong_method() {
        // :method = GET au lieu de CONNECT → NotWebTransport
        let headers = vec![
            quiche::h3::Header::new(b":method", b"GET"),
            quiche::h3::Header::new(b":protocol", b"webtransport"),
            quiche::h3::Header::new(b":path", b"/"),
        ];
        assert_eq!(
            validate_webtransport_connect(&headers, &[]),
            ConnectCheck::NotWebTransport
        );
    }

    #[test]
    fn validate_connect_wrong_protocol() {
        // :protocol = h3 au lieu de webtransport → NotWebTransport
        let headers = vec![
            quiche::h3::Header::new(b":method", b"CONNECT"),
            quiche::h3::Header::new(b":protocol", b"h3"),
            quiche::h3::Header::new(b":path", b"/"),
        ];
        assert_eq!(
            validate_webtransport_connect(&headers, &[]),
            ConnectCheck::NotWebTransport
        );
    }

    #[test]
    fn validate_connect_multiple_allowed_origins() {
        // Plusieurs origins autorisées — la deuxième matche
        let headers = vec![
            quiche::h3::Header::new(b":method", b"CONNECT"),
            quiche::h3::Header::new(b":protocol", b"webtransport"),
            quiche::h3::Header::new(b":path", b"/ws"),
            quiche::h3::Header::new(b"origin", b"https://b.example.com"),
        ];
        let allowed = vec![
            b"https://a.example.com".to_vec(),
            b"https://b.example.com".to_vec(),
        ];
        assert_eq!(
            validate_webtransport_connect(&headers, &allowed),
            ConnectCheck::Valid
        );
    }

    #[test]
    fn validate_connect_case_sensitive_origin() {
        // Origin comparison est sensible à la casse
        let headers = vec![
            quiche::h3::Header::new(b":method", b"CONNECT"),
            quiche::h3::Header::new(b":protocol", b"webtransport"),
            quiche::h3::Header::new(b":path", b"/"),
            quiche::h3::Header::new(b"origin", b"HTTPS://APP.EXAMPLE.COM"),
        ];
        let allowed = vec![b"https://app.example.com".to_vec()];
        assert_eq!(
            validate_webtransport_connect(&headers, &allowed),
            ConnectCheck::OriginRejected
        );
    }

    #[test]
    fn h3_responses_default_values() {
        // Vérifier les headers pré-alloués
        let r = H3Responses::new();
        assert_eq!(r.accept[0].name(), b":status");
        assert_eq!(r.accept[0].value(), b"200");
        assert_eq!(r.reject_400[0].value(), b"400");
        assert_eq!(r.reject_403[0].value(), b"403");
    }

    #[test]
    fn settings_constants_match_rfc() {
        // RFC 9297 valeurs attendues
        assert_eq!(SETTINGS_ENABLE_WEBTRANSPORT, 0x2b603742);
        assert_eq!(SETTINGS_WEBTRANSPORT_MAX_SESSIONS, 0xc671706a);
    }
}
