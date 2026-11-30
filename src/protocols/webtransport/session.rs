//! Session WebTransport : état par connexion, varint QUIC, datagrammes,
//! uni-stream prefix, capsule CLOSE, et validation session_id.
//!
//! Ce sous-module gère le cycle de vie de la session WT après le CONNECT :
//! encoding/decoding des varints session_id, framing des datagrammes WT,
//! et fermeture propre via capsule CLOSE_WEBTRANSPORT_SESSION.

use crate::protocols::quic::driver::QuicheBufFactory;

// ── Constants WT ──────────────────────────────────────────────────

/// Stream type WebTransport pour les uni-streams serveur-initiated
/// (draft-ietf-webtrans-http3). Les uni-streams WT portent un préfixe
/// `[varint 0x54][varint session_id]` avant les données applicatives.
pub const WT_UNI_STREAM_TYPE: u64 = 0x54;

/// Type de la capsule CLOSE_WEBTRANSPORT_SESSION (draft-ietf-webtrans-http3 §5).
/// Envoyée sur le CONNECT stream avant de fermer la connexion pour que le
/// navigateur reçoive un code d'erreur propre (au lieu d'une erreur réseau abrupte).
pub const CAPSULE_CLOSE_WEBTRANSPORT_SESSION: u64 = 0x2843;

/// Taille max du reason dans la capsule CLOSE (limité pour rester sur la stack).
const MAX_CLOSE_REASON_LEN: usize = 128;

/// Taille maximale du varint session_id au début d'un WT bi-stream.
pub const MAX_SESSION_ID_PREFIX_LEN: usize = 8;

// ── État par connexion ─────────────────────────────────────────────

/// État H3/WebTransport par connexion.
pub struct WtConn {
    /// Connexion HTTP/3 au-dessus du transport QUIC.
    /// Utilisée pour le bootstrap (SETTINGS + CONNECT) uniquement. Après le CONNECT,
    /// h3::poll() n'est plus appelé (blocage critique : interception des WT bi-streams).
    /// Gardée vivante pour ne pas perturber l'état interne de quiche via Drop.
    pub h3: quiche::h3::Connection,
    /// Stream ID du CONNECT qui a créé la session WT (None avant accept).
    pub session_stream_id: Option<u64>,
    /// La session est-elle prête (CONNECT accepté, 200 envoyé) ?
    pub session_ready: bool,
    /// Cache de `h3.dgram_enabled_by_peer()` — figé après le CONNECT.
    /// Évite un appel de méthode (pointer chase + branch) par write_datagram.
    pub dgram_enabled: bool,
}

// ── Validation session_id prefix (WT bi-stream) ──────────────────

/// Résultat de la validation du session_id prefix sur un WT bi-stream.
#[derive(Debug, PartialEq, Eq)]
pub enum SessionIdCheck {
    /// Le session_id correspond. Contient la longueur du varint consommé.
    Valid(usize),
    /// Le varint a été décodé mais le session_id ne correspond pas.
    Mismatch,
    /// Pas assez d'octets pour décoder le varint — réessayer avec plus de données.
    Incomplete,
}

/// Vérifie si le session_id d'un WT bi-stream correspond à la session active.
pub fn validate_bistream_session_id(
    data: &[u8],
    expected_connect_stream_id: u64,
) -> SessionIdCheck {
    match decode_varint(data) {
        Some((session_id, varint_len)) => {
            if session_id == expected_connect_stream_id {
                SessionIdCheck::Valid(varint_len)
            } else {
                SessionIdCheck::Mismatch
            }
        }
        None => SessionIdCheck::Incomplete,
    }
}

// ── Varint QUIC (RFC 9000) ────────────────────────────────────────

/// Encode un entier en varint QUIC (RFC 9000). Retourne le nombre d'octets écrits.
/// Le buffer doit avoir au moins 8 octets de capacité.
#[inline]
pub fn encode_varint(value: u64, buf: &mut [u8]) -> usize {
    if value < 64 {
        buf[0] = value as u8;
        1
    } else if value < 16384 {
        buf[0] = ((value >> 8) as u8) | 0x40;
        buf[1] = value as u8;
        2
    } else if value < 1_073_741_824 {
        buf[0] = ((value >> 24) as u8) | 0x80;
        buf[1] = (value >> 16) as u8;
        buf[2] = (value >> 8) as u8;
        buf[3] = value as u8;
        4
    } else {
        buf[0] = ((value >> 56) as u8) | 0xc0;
        buf[1] = (value >> 48) as u8;
        buf[2] = (value >> 40) as u8;
        buf[3] = (value >> 32) as u8;
        buf[4] = (value >> 24) as u8;
        buf[5] = (value >> 16) as u8;
        buf[6] = (value >> 8) as u8;
        buf[7] = value as u8;
        8
    }
}

/// Décode un varint QUIC depuis le début du buffer.
/// Retourne (valeur, nombre d'octets consommés) ou None si le buffer est trop court.
#[inline]
pub fn decode_varint(buf: &[u8]) -> Option<(u64, usize)> {
    if buf.is_empty() {
        return None;
    }
    let prefix = buf[0] >> 6;
    let len = 1 << prefix;
    if buf.len() < len {
        return None;
    }
    let mut value = (buf[0] as u64) & 0x3f;
    for &b in &buf[1..len] {
        value = (value << 8) | (b as u64);
    }
    Some((value, len))
}

// ── Helpers datagram + uni-stream ─────────────────────────────────

/// Calcule le flow_id WT à partir du CONNECT stream_id.
/// flow_id = CONNECT_stream_id / 4 (quarter stream ID, RFC draft-ietf-webtrans-http3).
#[inline]
pub fn session_flow_id(connect_stream_id: u64) -> u64 {
    connect_stream_id / 4
}

/// Encode un datagramme WT : [varint flow_id][payload].
/// Écrit dans le buffer fourni. Retourne le nombre d'octets écrits ou None si trop petit.
pub fn encode_wt_datagram(connect_stream_id: u64, payload: &[u8], buf: &mut [u8]) -> Option<usize> {
    let flow_id = session_flow_id(connect_stream_id);
    if buf.len() < 8 + payload.len() {
        return None;
    }
    let varint_len = encode_varint(flow_id, buf);
    buf[varint_len..varint_len + payload.len()].copy_from_slice(payload);
    Some(varint_len + payload.len())
}

/// Décode un datagramme WT : extrait le flow_id et retourne le payload slice.
/// Retourne (flow_id, payload_slice) ou None si invalide.
pub fn decode_wt_datagram(buf: &[u8]) -> Option<(u64, &[u8])> {
    let (flow_id, varint_len) = decode_varint(buf)?;
    Some((flow_id, &buf[varint_len..]))
}

/// Encode le préfixe d'un uni-stream WT serveur-initiated :
/// `[varint 0x54][varint session_id]`. Retourne le nombre d'octets écrits
/// ou `None` si le buffer est trop petit (< 16 octets).
pub fn encode_wt_uni_prefix(connect_stream_id: u64, buf: &mut [u8]) -> Option<usize> {
    if buf.len() < 16 {
        return None;
    }
    let n1 = encode_varint(WT_UNI_STREAM_TYPE, buf);
    let n2 = encode_varint(connect_stream_id, &mut buf[n1..]);
    Some(n1 + n2)
}

// ── Capsule CLOSE ─────────────────────────────────────────────────

/// Encode et envoie une capsule CLOSE_WEBTRANSPORT_SESSION sur le CONNECT stream.
/// Format : [varint 0x2843][varint len][u32_be error_code][utf8 reason]
/// Compatible avec le mode "raw QUIC après CONNECT" — écrit via stream_send directement.
pub fn send_close_session_capsule(
    quic_conn: &mut quiche::Connection<QuicheBufFactory>,
    connect_stream_id: u64,
    error_code: u32,
    reason: &[u8],
) {
    // Buffer stack : 8 (type varint) + 8 (len varint) + 4 (error_code) + 128 (reason max)
    let mut buf = [0u8; 148];
    let reason = &reason[..reason.len().min(MAX_CLOSE_REASON_LEN)];
    let payload_len = 4 + reason.len();
    let mut off = 0;
    off += encode_varint(CAPSULE_CLOSE_WEBTRANSPORT_SESSION, &mut buf[off..]);
    off += encode_varint(payload_len as u64, &mut buf[off..]);
    buf[off..off + 4].copy_from_slice(&error_code.to_be_bytes());
    off += 4;
    buf[off..off + reason.len()].copy_from_slice(reason);
    off += reason.len();
    let _ = quic_conn.stream_send(connect_stream_id, &buf[..off], true);
}

// ── Tests ──────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn close_capsule_encode_minimal() {
        // error_code=0, reason vide → vérifier octets fil exacts
        let mut buf = [0u8; 148];
        let payload_len: u64 = 4; // 4 bytes error_code, 0 bytes reason
        let mut off = 0;
        off += encode_varint(CAPSULE_CLOSE_WEBTRANSPORT_SESSION, &mut buf[off..]);
        off += encode_varint(payload_len, &mut buf[off..]);
        buf[off..off + 4].copy_from_slice(&0u32.to_be_bytes());
        off += 4;
        // 0x2843 = 10307 → varint 2 bytes: 0x40 | (10307 >> 8), 10307 & 0xFF
        // 10307 = 0x2843 → hi = 0x28, lo = 0x43 → [0x28 | 0x40, 0x43] = [0x68, 0x43]
        assert_eq!(buf[0], 0x68); // 0x40 | (0x2843 >> 8)
        assert_eq!(buf[1], 0x43); // 0x2843 & 0xFF
        assert_eq!(buf[2], 0x04); // payload_len=4 → varint 1 byte
        assert_eq!(&buf[3..7], &[0, 0, 0, 0]); // error_code=0
        assert_eq!(off, 7); // 2 + 1 + 4 = 7 octets
    }

    #[test]
    fn close_capsule_encode_with_reason() {
        // error_code=1, reason=b"shutdown"
        let mut buf = [0u8; 148];
        let reason = b"shutdown";
        let payload_len = 4 + reason.len() as u64;
        let mut off = 0;
        off += encode_varint(CAPSULE_CLOSE_WEBTRANSPORT_SESSION, &mut buf[off..]);
        off += encode_varint(payload_len, &mut buf[off..]);
        buf[off..off + 4].copy_from_slice(&1u32.to_be_bytes());
        off += 4;
        buf[off..off + reason.len()].copy_from_slice(reason);
        off += reason.len();
        // type varint (2) + len varint (1, payload_len=12) + 4 + 8 = 15
        assert_eq!(off, 15);
        // Vérifier error_code BE
        assert_eq!(&buf[3..7], &[0, 0, 0, 1]);
        // Vérifier reason
        assert_eq!(&buf[7..15], b"shutdown");
    }

    #[test]
    fn close_capsule_reason_truncated_at_128() {
        // Reason > 128 bytes → tronqué à MAX_CLOSE_REASON_LEN
        let long_reason = vec![b'x'; 256];
        let truncated = &long_reason[..long_reason.len().min(MAX_CLOSE_REASON_LEN)];
        assert_eq!(truncated.len(), 128);
    }

    #[test]
    fn encode_varint_boundaries() {
        let mut buf = [0u8; 8];

        // 1-byte : 0 et 63 (max)
        assert_eq!(encode_varint(0, &mut buf), 1);
        assert_eq!(buf[0], 0x00);
        assert_eq!(encode_varint(63, &mut buf), 1);
        assert_eq!(buf[0], 0x3F);

        // 2-byte : 64 (min) et 16383 (max)
        assert_eq!(encode_varint(64, &mut buf), 2);
        assert_eq!(buf[..2], [0x40, 0x40]);
        assert_eq!(encode_varint(16383, &mut buf), 2);
        assert_eq!(buf[..2], [0x7F, 0xFF]);

        // 4-byte : 16384 (min) et 1073741823 (max)
        assert_eq!(encode_varint(16384, &mut buf), 4);
        assert_eq!(buf[..4], [0x80, 0x00, 0x40, 0x00]);
        assert_eq!(encode_varint(1_073_741_823, &mut buf), 4);
        assert_eq!(buf[..4], [0xBF, 0xFF, 0xFF, 0xFF]);

        // 8-byte : 1073741824 (min)
        assert_eq!(encode_varint(1_073_741_824, &mut buf), 8);
        assert_eq!(buf[0] & 0xC0, 0xC0);
        // 8-byte : 2^62 - 1 (max varint RFC 9000)
        assert_eq!(encode_varint(4_611_686_018_427_387_903, &mut buf), 8);
        assert_eq!(buf, [0xFF; 8]);
    }

    #[test]
    fn varint_encode_decode_roundtrip() {
        let mut buf = [0u8; 8];
        for val in [
            0,
            63,
            64,
            16383,
            16384,
            1_073_741_823,
            1_073_741_824,
            4_611_686_018_427_387_903,
        ] {
            let n = encode_varint(val, &mut buf);
            let (decoded, consumed) = decode_varint(&buf[..n]).unwrap();
            assert_eq!(decoded, val, "roundtrip échoué pour {val}");
            assert_eq!(consumed, n);
        }
    }

    #[test]
    fn varint_decode_empty_buffer() {
        assert!(decode_varint(&[]).is_none());
    }

    #[test]
    fn varint_decode_short_buffer() {
        // Prefix dit 2 octets (0x40) mais un seul disponible
        assert!(decode_varint(&[0x40]).is_none());
        // Prefix dit 4 octets (0x80) mais 2 disponibles
        assert!(decode_varint(&[0x80, 0x00]).is_none());
        // Prefix dit 8 octets (0xC0) mais 4 disponibles
        assert!(decode_varint(&[0xC0, 0x00, 0x00, 0x00]).is_none());
    }

    #[test]
    fn session_flow_id_computation() {
        assert_eq!(session_flow_id(0), 0);
        assert_eq!(session_flow_id(4), 1);
        assert_eq!(session_flow_id(8), 2);
        assert_eq!(session_flow_id(1_048_576), 262_144);
    }

    #[test]
    fn wt_datagram_encode_decode_roundtrip() {
        let payload = b"\x07hello"; // msg_type=7 + "hello"
        let mut buf = [0u8; 64];
        let n = encode_wt_datagram(4, payload, &mut buf).unwrap();
        let (flow_id, decoded_payload) = decode_wt_datagram(&buf[..n]).unwrap();
        assert_eq!(flow_id, 1); // session_flow_id(4) = 1
        assert_eq!(decoded_payload, payload);
    }

    #[test]
    fn encode_wt_datagram_buffer_too_small() {
        let payload = b"data";
        let mut buf = [0u8; 2]; // trop petit (8 + 4 = 12 requis)
        assert!(encode_wt_datagram(0, payload, &mut buf).is_none());
    }

    #[test]
    fn wt_datagram_flow_id_0_encode_decode() {
        // connect_stream_id=0 → flow_id=0 (varint 1 byte = 0x00)
        let payload = b"\x0Adata";
        let mut buf = [0u8; 32];
        let n = encode_wt_datagram(0, payload, &mut buf).unwrap();
        assert_eq!(buf[0], 0x00); // flow_id=0, 1 byte
        let (flow_id, decoded) = decode_wt_datagram(&buf[..n]).unwrap();
        assert_eq!(flow_id, 0);
        assert_eq!(decoded, payload);
    }

    #[test]
    fn validate_bistream_session_id_valid_1byte() {
        // session_id < 64, varint 1B → Valid(1)
        let mut buf = [0u8; 16];
        let n = encode_varint(0, &mut buf); // session_id=0 (connect_stream_id=0)
        assert_eq!(n, 1);
        assert_eq!(
            validate_bistream_session_id(&buf[..n], 0),
            SessionIdCheck::Valid(1)
        );
    }

    #[test]
    fn validate_bistream_session_id_valid_2byte() {
        // session_id = 64, varint 2B → Valid(2)
        let mut buf = [0u8; 16];
        let n = encode_varint(64, &mut buf);
        assert_eq!(n, 2);
        assert_eq!(
            validate_bistream_session_id(&buf[..n], 64),
            SessionIdCheck::Valid(2)
        );
    }

    #[test]
    fn validate_bistream_session_id_valid_8byte() {
        // session_id = 2^30 (1_073_741_824), varint 8B → Valid(8)
        let mut buf = [0u8; 16];
        let n = encode_varint(1_073_741_824, &mut buf);
        assert_eq!(n, 8);
        assert_eq!(
            validate_bistream_session_id(&buf[..n], 1_073_741_824),
            SessionIdCheck::Valid(8)
        );
    }

    #[test]
    fn validate_bistream_session_id_mismatch() {
        // Décodé mais ≠ expected → Mismatch
        let mut buf = [0u8; 8];
        encode_varint(4, &mut buf); // session_id=4
        assert_eq!(
            validate_bistream_session_id(&buf[..1], 99), // expected=99
            SessionIdCheck::Mismatch
        );
    }

    #[test]
    fn validate_bistream_session_id_incomplete() {
        // Buffer trop court pour le varint → Incomplete
        assert_eq!(
            validate_bistream_session_id(&[], 0),
            SessionIdCheck::Incomplete
        );
        // Prefix dit 2 octets (0x40) mais un seul disponible
        assert_eq!(
            validate_bistream_session_id(&[0x40], 64),
            SessionIdCheck::Incomplete
        );
    }

    #[test]
    fn encode_wt_uni_prefix_roundtrip() {
        // Encode [varint 0x54][varint session_id], decode les deux varints
        let mut buf = [0u8; 16];
        let session_id = 4u64; // CONNECT stream_id typique
        let len = encode_wt_uni_prefix(session_id, &mut buf).unwrap();
        // Décoder le premier varint (stream type 0x54)
        let (stream_type, n1) = decode_varint(&buf[..len]).unwrap();
        assert_eq!(stream_type, WT_UNI_STREAM_TYPE);
        // Décoder le deuxième varint (session_id)
        let (decoded_sid, n2) = decode_varint(&buf[n1..len]).unwrap();
        assert_eq!(decoded_sid, session_id);
        assert_eq!(n1 + n2, len);
    }

    #[test]
    fn encode_wt_uni_prefix_session_0() {
        // session_id=0 → [varint 0x54 (2B)][varint 0 (1B)] = 3 octets
        let mut buf = [0u8; 16];
        let len = encode_wt_uni_prefix(0, &mut buf).unwrap();
        // 0x54 = 84 > 63 → varint 2 bytes : [0x40 | (84>>8), 84&0xFF] = [0x40, 0x54]
        assert_eq!(buf[0], 0x40);
        assert_eq!(buf[1], 0x54);
        // session_id=0 → varint 1 byte : 0x00
        assert_eq!(buf[2], 0x00);
        assert_eq!(len, 3);
    }

    #[test]
    fn encode_wt_uni_prefix_buffer_too_small() {
        let mut buf = [0u8; 15]; // < 16 → None
        assert!(encode_wt_uni_prefix(0, &mut buf).is_none());
    }

    // ── Nouveaux tests isolés (plan 171.4b) ─────────────────────────

    #[test]
    fn varint_encode_decode_all_sizes() {
        // Vérifier chaque taille de varint (1, 2, 4, 8 bytes) aux frontières exactes
        let cases: &[(u64, usize)] = &[
            (0, 1),
            (63, 1),
            (64, 2),
            (16383, 2),
            (16384, 4),
            (1_073_741_823, 4),
            (1_073_741_824, 8),
            (4_611_686_018_427_387_903, 8),
        ];
        let mut buf = [0u8; 8];
        for &(value, expected_len) in cases {
            let n = encode_varint(value, &mut buf);
            assert_eq!(n, expected_len, "taille varint incorrecte pour {value}");
            let (decoded, consumed) = decode_varint(&buf[..n]).unwrap();
            assert_eq!(decoded, value, "valeur décodée incorrecte pour {value}");
            assert_eq!(consumed, expected_len);
        }
    }

    #[test]
    fn close_capsule_wire_format() {
        // Vérifier le format fil complet d'une capsule CLOSE avec code + reason
        let mut buf = [0u8; 148];
        let reason = b"bye";
        let payload_len = 4 + reason.len() as u64; // 7
        let mut off = 0;
        off += encode_varint(CAPSULE_CLOSE_WEBTRANSPORT_SESSION, &mut buf[off..]);
        off += encode_varint(payload_len, &mut buf[off..]);
        buf[off..off + 4].copy_from_slice(&42u32.to_be_bytes());
        off += 4;
        buf[off..off + reason.len()].copy_from_slice(reason);
        off += reason.len();
        // Décoder pour vérifier le roundtrip
        let (capsule_type, n1) = decode_varint(&buf).unwrap();
        assert_eq!(capsule_type, CAPSULE_CLOSE_WEBTRANSPORT_SESSION);
        let (plen, n2) = decode_varint(&buf[n1..]).unwrap();
        assert_eq!(plen, 7);
        let error_code = u32::from_be_bytes(buf[n1 + n2..n1 + n2 + 4].try_into().unwrap());
        assert_eq!(error_code, 42);
        assert_eq!(&buf[n1 + n2 + 4..off], b"bye");
    }

    #[test]
    fn session_id_check_transition_matrix() {
        // Matrice de transition : pour chaque (data, expected), vérifier le résultat
        let mut buf = [0u8; 16];

        // (1) session_id=0, expected=0 → Valid(1)
        let n = encode_varint(0, &mut buf);
        assert_eq!(
            validate_bistream_session_id(&buf[..n], 0),
            SessionIdCheck::Valid(1)
        );

        // (2) session_id=4, expected=4 → Valid(1)
        let n = encode_varint(4, &mut buf);
        assert_eq!(
            validate_bistream_session_id(&buf[..n], 4),
            SessionIdCheck::Valid(1)
        );

        // (3) session_id=64, expected=64 → Valid(2)
        let n = encode_varint(64, &mut buf);
        assert_eq!(
            validate_bistream_session_id(&buf[..n], 64),
            SessionIdCheck::Valid(2)
        );

        // (4) session_id=16384, expected=16384 → Valid(4)
        let n = encode_varint(16384, &mut buf);
        assert_eq!(
            validate_bistream_session_id(&buf[..n], 16384),
            SessionIdCheck::Valid(4)
        );

        // (5) session_id=4, expected=8 → Mismatch
        let n = encode_varint(4, &mut buf);
        assert_eq!(
            validate_bistream_session_id(&buf[..n], 8),
            SessionIdCheck::Mismatch
        );

        // (6) session_id=0, expected=1 → Mismatch
        let n = encode_varint(0, &mut buf);
        assert_eq!(
            validate_bistream_session_id(&buf[..n], 1),
            SessionIdCheck::Mismatch
        );

        // (7) vide → Incomplete
        assert_eq!(
            validate_bistream_session_id(&[], 0),
            SessionIdCheck::Incomplete
        );

        // (8) prefix 4-byte mais seulement 2 octets → Incomplete
        assert_eq!(
            validate_bistream_session_id(&[0x80, 0x00], 16384),
            SessionIdCheck::Incomplete
        );

        // (9) prefix 8-byte mais seulement 1 octet → Incomplete
        assert_eq!(
            validate_bistream_session_id(&[0xC0], 0),
            SessionIdCheck::Incomplete
        );
    }

    #[test]
    fn decode_wt_datagram_empty() {
        // Buffer vide → None (varint decode échoue)
        assert!(decode_wt_datagram(&[]).is_none());
    }

    #[test]
    fn wt_uni_prefix_constants() {
        assert_eq!(WT_UNI_STREAM_TYPE, 0x54);
        assert_eq!(CAPSULE_CLOSE_WEBTRANSPORT_SESSION, 0x2843);
        assert_eq!(MAX_SESSION_ID_PREFIX_LEN, 8);
    }

    #[test]
    fn encode_wt_datagram_empty_payload() {
        // Payload vide — seul le flow_id varint est écrit
        let mut buf = [0u8; 16];
        let n = encode_wt_datagram(4, &[], &mut buf).unwrap();
        // flow_id = session_flow_id(4) = 1 → varint 1 byte
        assert_eq!(n, 1);
        let (flow_id, payload) = decode_wt_datagram(&buf[..n]).unwrap();
        assert_eq!(flow_id, 1);
        assert!(payload.is_empty());
    }

    #[test]
    fn decode_wt_datagram_varint_only() {
        // Varint valide sans octets payload → payload slice vide
        let mut buf = [0u8; 8];
        let vlen = encode_varint(42, &mut buf);
        let (flow_id, payload) = decode_wt_datagram(&buf[..vlen]).unwrap();
        assert_eq!(flow_id, 42);
        assert!(payload.is_empty());
    }

    #[test]
    fn decode_varint_ignores_trailing_bytes() {
        // Le décodeur ne consomme que les octets du varint, ignore le reste
        let buf = [0x00, 0xAA, 0xBB, 0xCC]; // varint=0 (1 byte), puis garbage
        let (val, consumed) = decode_varint(&buf).unwrap();
        assert_eq!(val, 0);
        assert_eq!(consumed, 1);

        // 2-byte varint suivi de trailing bytes
        let buf2 = [0x40, 0x40, 0xFF, 0xFF]; // varint=64 (2 bytes), puis garbage
        let (val2, consumed2) = decode_varint(&buf2).unwrap();
        assert_eq!(val2, 64);
        assert_eq!(consumed2, 2);
    }

    #[test]
    fn encode_wt_uni_prefix_large_session_id() {
        // session_id 8-byte varint (>= 2^30) → préfixe total = 2 + 8 = 10 octets
        let mut buf = [0u8; 16];
        let session_id = 1_073_741_824u64; // 2^30, premier varint 8-byte
        let len = encode_wt_uni_prefix(session_id, &mut buf).unwrap();
        // stream type 0x54 → 2-byte varint, session_id 2^30 → 8-byte varint
        assert_eq!(len, 10);
        let (stream_type, n1) = decode_varint(&buf[..len]).unwrap();
        assert_eq!(stream_type, WT_UNI_STREAM_TYPE);
        let (decoded_sid, n2) = decode_varint(&buf[n1..len]).unwrap();
        assert_eq!(decoded_sid, session_id);
        assert_eq!(n1 + n2, len);
    }

    #[test]
    fn validate_bistream_session_id_valid_4byte() {
        // session_id dans la plage 4-byte varint (16384..1073741823)
        let mut buf = [0u8; 16];
        let session_id = 100_000u64;
        let n = encode_varint(session_id, &mut buf);
        assert_eq!(n, 4);
        assert_eq!(
            validate_bistream_session_id(&buf[..n], session_id),
            SessionIdCheck::Valid(4)
        );
    }
}
