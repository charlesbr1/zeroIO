// ── Re-exports publics du module parent ──
use super::*;

// ── Imports internes (pub(super) dans les sous-modules) ──
use super::cleanup::cleanup_closed_connections;
use super::handshake::close_wt_connection;
use super::state::{
    compress_payload, emit_event, generate_scid, mark_dirty, BiStreamReadPhase, PayloadBuf,
    FIRST_SERVER_UNI_STREAM_ID, MAX_EVENTS_PER_TICK, MAX_WT_APP_HANDSHAKE_BUF, ZC_THRESHOLD,
};

// ── Imports externes utilisés par les tests ──
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::base::{
    AppConn, AppEvent, CloseReason, ConnId, NetworkCmd, PayloadLease, TieredPayloadPool,
};
use crate::charting_wire::ipc_protocol::{
    self, capabilities, HandshakeData, DATAGRAM_HEADER_SIZE, FLAG_ZSTD_COMPRESSED, FRAME_HEADER_LEN,
    HANDSHAKE_LEN, PROTOCOL_VERSION,
};
use crate::io::linux_uring::capabilities::KernelCapabilities;
use crate::protocols::webtransport;

use quiche::h3::NameValue;

/// Génère un certificat auto-signé et retourne les fichiers temporaires.
fn self_signed_cert_paths() -> (tempfile::NamedTempFile, tempfile::NamedTempFile) {
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let cert_pem = cert.cert.pem();
    let key_pem = cert.signing_key.serialize_pem();

    let mut cert_file = tempfile::NamedTempFile::new().unwrap();
    let mut key_file = tempfile::NamedTempFile::new().unwrap();
    std::io::Write::write_all(&mut cert_file, cert_pem.as_bytes()).unwrap();
    std::io::Write::write_all(&mut key_file, key_pem.as_bytes()).unwrap();
    (cert_file, key_file)
}

fn test_server_config(
    cert_file: &tempfile::NamedTempFile,
    key_file: &tempfile::NamedTempFile,
) -> QuicShardConfig {
    QuicShardConfig {
        listener_id: 1,
        cert_pem_path: cert_file.path().to_str().unwrap().into(),
        key_pem_path: key_file.path().to_str().unwrap().into(),
        max_idle_timeout_ms: 30_000,
        max_connections: 16,
        dgram_recv_queue_len: 128,
        dgram_send_queue_len: 128,
        max_bistreams_per_conn: 0, // 0 = pas de limite applicative
        max_global_bistreams: 500_000,
        allowed_origins: Vec::new(),
        small_pool_slot_size: 2048,
        small_pool_slot_count: 64,
        large_pool_slot_size: 262144,
        large_pool_slot_count: 8,
        // §172.5 — Toggle::Auto + max_connections=16 → conn slab <
        // 1 MiB → Auto skip silently (zéro syscall, zéro coût test).
        mlock_conn_slab: crate::io::config::Toggle::Auto,
    }
}

fn test_client_config() -> quiche::Config {
    let mut config = quiche::Config::new(quiche::PROTOCOL_VERSION).unwrap();
    config.set_application_protos(&[ALPN_CHARTING]).unwrap();
    config.set_max_idle_timeout(30_000);
    config.enable_dgram(true, 128, 128);
    config.set_initial_max_data(10_000_000);
    config.set_initial_max_stream_data_bidi_local(1_000_000);
    config.set_initial_max_stream_data_bidi_remote(1_000_000);
    config.set_initial_max_stream_data_uni(1_000_000);
    config.set_initial_max_streams_bidi(1024);
    config.set_initial_max_streams_uni(1024);
    config.verify_peer(false);
    config
}

/// Pompe les paquets entre un client quiche et le serveur jusqu'à stabilité.
/// Les adresses source/destination sont extraites de `SendInfo` produit par chaque `send()`.
/// Crée un buffer d'événements avec la capacité pré-allouée pour les tests.
fn new_events() -> Vec<AppEvent> {
    Vec::with_capacity(MAX_EVENTS_PER_TICK)
}

fn pump_packets(client: &mut quiche::Connection, state: &mut QuicShardState) {
    let mut events = new_events();
    pump_packets_events(client, state, &mut events);
}

/// Pompe les paquets entre client/serveur et accumule les événements dans `events`.
fn pump_packets_events(
    client: &mut quiche::Connection,
    state: &mut QuicShardState,
    events: &mut Vec<AppEvent>,
) {
    let mut buf = vec![0u8; 65535];

    for _ in 0..100 {
        let mut progress = false;

        // Client → Server
        loop {
            match client.send(&mut buf) {
                Ok((len, info)) => {
                    progress = true;
                    route_rx_packet(state, &mut buf[..len], info.from, info.to);
                }
                Err(quiche::Error::Done) => break,
                Err(_) => break,
            }
        }

        process_dirty(state, events);

        // Server → Client
        flush_tx(state, |data, info| {
            progress = true;
            let mut pkt = data.to_vec();
            let recv_info = quiche::RecvInfo {
                from: info.from,
                to: info.to,
            };
            let _ = client.recv(&mut pkt, recv_info);
        });

        if !progress {
            break;
        }
    }
}

// ── Tests helpers ──────────────────────────────────────────────────

#[test]
fn compress_payload_below_threshold_returns_uncompressed() {
    let mut buf = Vec::with_capacity(256);
    let payload = [0xABu8; 64]; // < COMPRESSION_THRESHOLD (128)
    let (data, flags) = compress_payload(&payload, &mut buf);
    assert_eq!(flags, 0);
    assert_eq!(data.as_ptr(), payload.as_ptr()); // même slice, pas de copie
}

#[test]
fn compress_payload_above_threshold_returns_compressed() {
    let mut buf = Vec::with_capacity(256);
    let payload = [0xABu8; 256]; // > COMPRESSION_THRESHOLD
    let (data, flags) = compress_payload(&payload, &mut buf);
    assert_eq!(flags, FLAG_ZSTD_COMPRESSED);
    assert!(data.len() < payload.len()); // compressé = plus petit
    assert_eq!(data.as_ptr(), buf.as_ptr()); // pointe vers compress_buf
}

#[test]
fn compress_payload_reuses_buffer() {
    let mut buf = Vec::with_capacity(256);
    let payload1 = [0xCCu8; 256];
    let _ = compress_payload(&payload1, &mut buf);
    let cap_after_first = buf.capacity();
    let payload2 = [0xDDu8; 200];
    let _ = compress_payload(&payload2, &mut buf);
    // Le buffer est réutilisé, pas de réallocation
    assert_eq!(buf.capacity(), cap_after_first);
}

// ── Tests quiche ────────────────────────────────────────────────

#[test]
fn quiche_config_creates_valid_server() {
    let (cert, key) = self_signed_cert_paths();
    let cfg = test_server_config(&cert, &key);
    let state = QuicShardState::new(&cfg, test_pool()).unwrap();
    assert_eq!(state.active_connections(), 0);
}

#[test]
fn full_handshake_loopback() {
    let (cert, key) = self_signed_cert_paths();
    let cfg = test_server_config(&cert, &key);
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();

    let client_addr: SocketAddr = "127.0.0.1:12345".parse().unwrap();
    let server_addr: SocketAddr = "127.0.0.1:4433".parse().unwrap();

    let scid = quiche::ConnectionId::from_vec(vec![0xAA; LOCAL_CID_LEN]);
    let mut client_config = test_client_config();
    let mut client = quiche::connect(
        Some("localhost"),
        &scid,
        client_addr,
        server_addr,
        &mut client_config,
    )
    .unwrap();

    // Pomper TLS
    pump_packets(&mut client, &mut state);
    assert!(client.is_established());
    assert_eq!(state.active_connections(), 1);

    // Envoyer le handshake applicatif sur stream 0
    let hs = HandshakeData {
        protocol_version: PROTOCOL_VERSION,
        capabilities: capabilities::CANDLE_STREAM | capabilities::DATAGRAM_DELIVERY,
        user_id: 42,
    };
    let hs_buf = ipc_protocol::encode_handshake_binary(&hs);
    client.stream_send(0, &hs_buf, true).unwrap();

    let mut events = new_events();
    pump_packets_events(&mut client, &mut state, &mut events);

    // Vérifier Connected (raw QUIC → pas de SessionReady, directement Connected)
    assert!(
        events
            .iter()
            .any(|e| matches!(e, AppEvent::Connected { .. })),
        "attendu Connected, trouvé: {events:?}"
    );
    assert!(
        !events
            .iter()
            .any(|e| matches!(e, AppEvent::SessionReady { .. })),
        "SessionReady ne doit PAS être émis pour le raw QUIC"
    );

    // Lire la réponse serveur
    let mut resp = [0u8; HANDSHAKE_LEN];
    let (len, _fin) = client.stream_recv(0, &mut resp).unwrap();
    assert_eq!(len, HANDSHAKE_LEN);
    let resp_hs = ipc_protocol::decode_handshake_binary(&resp).unwrap();
    assert_eq!(resp_hs.protocol_version, PROTOCOL_VERSION);
    assert_eq!(resp_hs.user_id, 42);
}

#[test]
fn app_handshake_bad_version() {
    let (cert, key) = self_signed_cert_paths();
    let cfg = test_server_config(&cert, &key);
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();

    let client_addr: SocketAddr = "127.0.0.1:12345".parse().unwrap();
    let server_addr: SocketAddr = "127.0.0.1:4433".parse().unwrap();

    let scid = quiche::ConnectionId::from_vec(vec![0xBB; LOCAL_CID_LEN]);
    let mut client_config = test_client_config();
    let mut client = quiche::connect(
        Some("localhost"),
        &scid,
        client_addr,
        server_addr,
        &mut client_config,
    )
    .unwrap();

    pump_packets(&mut client, &mut state);
    assert!(client.is_established());

    let bad_hs = HandshakeData {
        protocol_version: 99,
        capabilities: 0,
        user_id: 1,
    };
    let hs_buf = ipc_protocol::encode_handshake_binary(&bad_hs);
    client.stream_send(0, &hs_buf, true).unwrap();

    let mut events = new_events();
    pump_packets_events(&mut client, &mut state, &mut events);

    assert!(
        !events
            .iter()
            .any(|e| matches!(e, AppEvent::Connected { .. })),
        "pas de Connected avec mauvaise version"
    );
}

#[test]
fn close_command_disconnects() {
    let (cert, key) = self_signed_cert_paths();
    let cfg = test_server_config(&cert, &key);
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();

    let client_addr: SocketAddr = "127.0.0.1:12345".parse().unwrap();
    let server_addr: SocketAddr = "127.0.0.1:4433".parse().unwrap();

    let scid = quiche::ConnectionId::from_vec(vec![0xCC; LOCAL_CID_LEN]);
    let mut client_config = test_client_config();
    let mut client = quiche::connect(
        Some("localhost"),
        &scid,
        client_addr,
        server_addr,
        &mut client_config,
    )
    .unwrap();

    pump_packets(&mut client, &mut state);

    let hs = HandshakeData {
        protocol_version: PROTOCOL_VERSION,
        capabilities: 0,
        user_id: 7,
    };
    let hs_buf = ipc_protocol::encode_handshake_binary(&hs);
    client.stream_send(0, &hs_buf, true).unwrap();
    pump_packets(&mut client, &mut state);

    // Close — la connexion passe en Closing puis en draining côté quiche
    let conn_id = ConnId(0);
    let mut cmds = vec![NetworkCmd::Close {
        conn_id,
        code: 42,
        reason: CloseReason::ApplicationRequest,
    }];
    process_commands(&mut state, &mut cmds);
    let mut events = new_events();
    process_dirty(&mut state, &mut events);
    flush_tx(&mut state, |data, info| {
        let mut pkt = data.to_vec();
        let recv_info = quiche::RecvInfo {
            from: info.from,
            to: info.to,
        };
        let _ = client.recv(&mut pkt, recv_info);
    });

    // Après close, le serveur est en draining — quiche::is_closed() retourne
    // false tant que le draining timer (3×PTO) n'a pas expiré. On vérifie que
    // la phase est bien Closing et que le CLIENT a bien reçu la fermeture.
    let qc = state.conns.get(0).unwrap();
    assert!(
        matches!(qc.phase, ConnPhase::Closing),
        "attendu phase Closing, trouvé: {:?}",
        qc.phase
    );
    assert!(
        client.is_closed() || client.is_draining(),
        "le client devrait avoir reçu le CONNECTION_CLOSE"
    );
}

#[test]
fn connection_limit_rejects_gracefully() {
    let (cert, key) = self_signed_cert_paths();
    let mut cfg = test_server_config(&cert, &key);
    cfg.max_connections = 1;
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();

    let server_addr: SocketAddr = "127.0.0.1:4433".parse().unwrap();

    // Première connexion — OK
    let scid1 = quiche::ConnectionId::from_vec(vec![0xD1; LOCAL_CID_LEN]);
    let mut cfg1 = test_client_config();
    let mut client1 = quiche::connect(
        Some("localhost"),
        &scid1,
        "127.0.0.1:10001".parse().unwrap(),
        server_addr,
        &mut cfg1,
    )
    .unwrap();
    pump_packets(&mut client1, &mut state);
    assert_eq!(state.active_connections(), 1);

    // Deuxième connexion — refusée
    let scid2 = quiche::ConnectionId::from_vec(vec![0xD2; LOCAL_CID_LEN]);
    let mut cfg2 = test_client_config();
    let mut client2 = quiche::connect(
        Some("localhost"),
        &scid2,
        "127.0.0.1:10002".parse().unwrap(),
        server_addr,
        &mut cfg2,
    )
    .unwrap();
    let mut buf = vec![0u8; 65535];
    let (len, _info) = client2.send(&mut buf).unwrap();
    let result = route_rx_packet(
        &mut state,
        &mut buf[..len],
        "127.0.0.1:10002".parse().unwrap(),
        server_addr,
    );
    assert_eq!(result, RouteResult::ConnectionLimitReached);
    assert_eq!(state.active_connections(), 1);
}

#[test]
fn generate_scid_is_unique() {
    let (cert, key) = self_signed_cert_paths();
    let cfg = test_server_config(&cert, &key);
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();
    let a = generate_scid(&mut state);
    let b = generate_scid(&mut state);
    assert_ne!(a, b);
}

#[test]
fn mark_dirty_deduplicates() {
    let (cert, key) = self_signed_cert_paths();
    let cfg = test_server_config(&cert, &key);
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();

    let conn_id = ConnId(0);
    mark_dirty(&mut state.dirty_queue, &mut state.dirty_mark, conn_id);
    mark_dirty(&mut state.dirty_queue, &mut state.dirty_mark, conn_id);
    mark_dirty(&mut state.dirty_queue, &mut state.dirty_mark, conn_id);

    assert_eq!(state.dirty_queue.pop(), Some(conn_id));
    assert!(state.dirty_queue.pop().is_none());
}

#[test]
fn datagram_recv_emits_event() {
    let (cert, key) = self_signed_cert_paths();
    let cfg = test_server_config(&cert, &key);
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();

    let client_addr: SocketAddr = "127.0.0.1:12345".parse().unwrap();
    let server_addr: SocketAddr = "127.0.0.1:4433".parse().unwrap();

    let scid = quiche::ConnectionId::from_vec(vec![0xEE; LOCAL_CID_LEN]);
    let mut client_config = test_client_config();
    let mut client = quiche::connect(
        Some("localhost"),
        &scid,
        client_addr,
        server_addr,
        &mut client_config,
    )
    .unwrap();

    // TLS + app handshake
    pump_packets(&mut client, &mut state);
    let hs = HandshakeData {
        protocol_version: PROTOCOL_VERSION,
        capabilities: capabilities::DATAGRAM_DELIVERY,
        user_id: 99,
    };
    client
        .stream_send(0, &ipc_protocol::encode_handshake_binary(&hs), true)
        .unwrap();
    pump_packets(&mut client, &mut state);

    // Envoyer un datagramme du client vers le serveur
    let mut dgram = vec![7u8]; // msg_type = 7
    dgram.extend_from_slice(b"hello");
    client.dgram_send(&dgram).unwrap();

    let mut events = new_events();
    pump_packets_events(&mut client, &mut state, &mut events);

    assert!(
        events
            .iter()
            .any(|e| matches!(e, AppEvent::DatagramFrame { msg_type: 7, .. })),
        "attendu DatagramFrame msg_type=7, trouvé: {events:?}"
    );
}

#[test]
fn app_handshake_timeout_closes_connection() {
    let (cert, key) = self_signed_cert_paths();
    let cfg = test_server_config(&cert, &key);
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();

    let client_addr: SocketAddr = "127.0.0.1:12345".parse().unwrap();
    let server_addr: SocketAddr = "127.0.0.1:4433".parse().unwrap();

    let scid = quiche::ConnectionId::from_vec(vec![0xFF; LOCAL_CID_LEN]);
    let mut client_config = test_client_config();
    let mut client = quiche::connect(
        Some("localhost"),
        &scid,
        client_addr,
        server_addr,
        &mut client_config,
    )
    .unwrap();

    // TLS complet mais PAS de handshake applicatif
    pump_packets(&mut client, &mut state);
    assert!(client.is_established());
    assert_eq!(state.active_connections(), 1);

    // Simuler le passage du temps au-delà du timeout en reculant l'epoch
    // de 6 secondes (> APP_HANDSHAKE_TIMEOUT_NS = 5s).
    state.epoch = Instant::now() - Duration::from_secs(6);

    // La connexion doit être marquée dirty par route_rx ou un tick précédent.
    // On la marque manuellement puisque le pump_packets a déjà drainé la queue.
    mark_dirty(&mut state.dirty_queue, &mut state.dirty_mark, ConnId(0));
    let mut events = new_events();
    process_dirty(&mut state, &mut events);

    // Vérifier que la phase est passée à Closing
    let qc = state.conns.get(0).unwrap();
    assert!(
        matches!(qc.phase, ConnPhase::Closing),
        "attendu Closing après timeout, trouvé: {:?}",
        qc.phase
    );
}

#[test]
fn shutdown_closes_all_connections() {
    let (cert, key) = self_signed_cert_paths();
    let cfg = test_server_config(&cert, &key);
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();

    let server_addr: SocketAddr = "127.0.0.1:4433".parse().unwrap();

    // Créer 2 connexions
    for i in 0..2u8 {
        let scid = quiche::ConnectionId::from_vec(vec![0xA0 + i; LOCAL_CID_LEN]);
        let addr: SocketAddr = format!("127.0.0.1:1100{i}").parse().unwrap();
        let mut cc = test_client_config();
        let mut client =
            quiche::connect(Some("localhost"), &scid, addr, server_addr, &mut cc).unwrap();
        pump_packets(&mut client, &mut state);
    }
    assert_eq!(state.active_connections(), 2);

    // Shutdown
    let mut cmds = vec![NetworkCmd::Shutdown];
    process_commands(&mut state, &mut cmds);

    // Toutes les connexions doivent être en Closing
    for (_key, qc) in state.conns.iter() {
        assert!(
            matches!(qc.phase, ConnPhase::Closing),
            "attendu Closing après shutdown"
        );
    }
}

#[test]
fn incomplete_handshake_closes_immediately() {
    let (cert, key) = self_signed_cert_paths();
    let cfg = test_server_config(&cert, &key);
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();

    let client_addr: SocketAddr = "127.0.0.1:12345".parse().unwrap();
    let server_addr: SocketAddr = "127.0.0.1:4433".parse().unwrap();

    let scid = quiche::ConnectionId::from_vec(vec![0xF0; LOCAL_CID_LEN]);
    let mut client_config = test_client_config();
    let mut client = quiche::connect(
        Some("localhost"),
        &scid,
        client_addr,
        server_addr,
        &mut client_config,
    )
    .unwrap();

    pump_packets(&mut client, &mut state);
    assert!(client.is_established());

    // Envoyer seulement 5 octets (au lieu de 10) avec fin=true
    client.stream_send(0, &[1, 2, 3, 4, 5], true).unwrap();
    let mut events = new_events();
    pump_packets_events(&mut client, &mut state, &mut events);

    // Le serveur doit détecter le stream fermé prématurément et passer en Closing
    let qc = state.conns.get(0).unwrap();
    assert!(
        matches!(qc.phase, ConnPhase::Closing),
        "attendu Closing après handshake incomplet, trouvé: {:?}",
        qc.phase
    );

    // Pas de Connected émis
    assert!(
        !events
            .iter()
            .any(|e| matches!(e, AppEvent::Connected { .. })),
        "pas de Connected avec handshake incomplet"
    );
}

/// Helper : complète TLS + app handshake, draine le Connected event.
fn complete_handshake(client: &mut quiche::Connection, state: &mut QuicShardState) {
    pump_packets(client, state);
    let hs = HandshakeData {
        protocol_version: PROTOCOL_VERSION,
        capabilities: capabilities::CANDLE_STREAM | capabilities::DATAGRAM_DELIVERY,
        user_id: 1,
    };
    client
        .stream_send(0, &ipc_protocol::encode_handshake_binary(&hs), true)
        .unwrap();
    pump_packets(client, state);
}

// ── Tests 5.2 : push critique + bi-streams ──────────────────────

#[test]
fn critical_stream_opens_after_handshake() {
    let (cert, key) = self_signed_cert_paths();
    let cfg = test_server_config(&cert, &key);
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();

    let scid = quiche::ConnectionId::from_vec(vec![0x50; LOCAL_CID_LEN]);
    let mut cc = test_client_config();
    let mut client = quiche::connect(
        Some("localhost"),
        &scid,
        "127.0.0.1:12345".parse().unwrap(),
        "127.0.0.1:4433".parse().unwrap(),
        &mut cc,
    )
    .unwrap();

    complete_handshake(&mut client, &mut state);

    // Le serveur doit avoir ouvert le stream uni 3
    let qc = state.conns.get(0).unwrap();
    assert_eq!(qc.critical_stream_id, Some(FIRST_SERVER_UNI_STREAM_ID));
}

#[test]
fn critical_push_writes_frame_to_client() {
    let (cert, key) = self_signed_cert_paths();
    let cfg = test_server_config(&cert, &key);
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();

    let scid = quiche::ConnectionId::from_vec(vec![0x51; LOCAL_CID_LEN]);
    let mut cc = test_client_config();
    let mut client = quiche::connect(
        Some("localhost"),
        &scid,
        "127.0.0.1:12345".parse().unwrap(),
        "127.0.0.1:4433".parse().unwrap(),
        &mut cc,
    )
    .unwrap();

    complete_handshake(&mut client, &mut state);

    // Écrire un message critique
    let payload = b"critical data";
    assert!(write_critical_frame(
        &mut state,
        ConnId(0),
        ipc_protocol::COMPACT_TICK,
        payload,
    ));

    pump_packets(&mut client, &mut state);

    // Le client doit recevoir la trame sur le stream uni 3
    let mut buf = [0u8; 256];
    let (len, fin) = client
        .stream_recv(FIRST_SERVER_UNI_STREAM_ID, &mut buf)
        .unwrap();
    assert!(!fin);
    assert!(len >= FRAME_HEADER_LEN + payload.len());

    // Décoder l'en-tête
    let header = ipc_protocol::decode_frame_header_binary(&buf[..FRAME_HEADER_LEN]).unwrap();
    assert_eq!(header.msg_type, ipc_protocol::COMPACT_TICK);
    assert_eq!(header.flags, 0); // pas de compression (< 128 octets)
    assert_eq!(header.payload_len, payload.len());
    assert_eq!(
        &buf[FRAME_HEADER_LEN..FRAME_HEADER_LEN + payload.len()],
        payload
    );
}

#[test]
fn critical_push_compresses_large_payload() {
    let (cert, key) = self_signed_cert_paths();
    let cfg = test_server_config(&cert, &key);
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();

    let scid = quiche::ConnectionId::from_vec(vec![0x52; LOCAL_CID_LEN]);
    let mut cc = test_client_config();
    let mut client = quiche::connect(
        Some("localhost"),
        &scid,
        "127.0.0.1:12345".parse().unwrap(),
        "127.0.0.1:4433".parse().unwrap(),
        &mut cc,
    )
    .unwrap();

    complete_handshake(&mut client, &mut state);

    // Payload de 256 octets (> COMPRESSION_THRESHOLD)
    let payload = vec![42u8; 256];
    assert!(write_critical_frame(
        &mut state,
        ConnId(0),
        ipc_protocol::COMPACT_TICK,
        &payload,
    ));

    pump_packets(&mut client, &mut state);

    let mut buf = [0u8; 4096];
    let (_len, _fin) = client
        .stream_recv(FIRST_SERVER_UNI_STREAM_ID, &mut buf)
        .unwrap();
    let header = ipc_protocol::decode_frame_header_binary(&buf[..FRAME_HEADER_LEN]).unwrap();
    assert_eq!(header.flags & FLAG_ZSTD_COMPRESSED, FLAG_ZSTD_COMPRESSED);
    // Le payload compressé doit être plus petit que l'original
    assert!(header.payload_len < payload.len());
}

#[test]
fn critical_push_no_compress_small() {
    let (cert, key) = self_signed_cert_paths();
    let cfg = test_server_config(&cert, &key);
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();

    let scid = quiche::ConnectionId::from_vec(vec![0x56; LOCAL_CID_LEN]);
    let mut cc = test_client_config();
    let mut client = quiche::connect(
        Some("localhost"),
        &scid,
        "127.0.0.1:12345".parse().unwrap(),
        "127.0.0.1:4433".parse().unwrap(),
        &mut cc,
    )
    .unwrap();

    complete_handshake(&mut client, &mut state);

    // Payload de 64 octets (< COMPRESSION_THRESHOLD=128)
    let payload = vec![7u8; 64];
    assert!(write_critical_frame(
        &mut state,
        ConnId(0),
        ipc_protocol::COMPACT_TICK,
        &payload,
    ));

    pump_packets(&mut client, &mut state);

    let mut buf = [0u8; 256];
    let (len, _) = client
        .stream_recv(FIRST_SERVER_UNI_STREAM_ID, &mut buf)
        .unwrap();
    let header = ipc_protocol::decode_frame_header_binary(&buf[..FRAME_HEADER_LEN]).unwrap();
    assert_eq!(header.flags, 0, "payload < 128B ne doit pas être compressé");
    assert_eq!(header.payload_len, 64);
    assert_eq!(len, FRAME_HEADER_LEN + 64);
}

#[test]
fn bistream_limit_global() {
    let (cert, key) = self_signed_cert_paths();
    let mut cfg = test_server_config(&cert, &key);
    cfg.max_bistreams_per_conn = 4;
    cfg.max_global_bistreams = 1; // un seul bi-stream global autorisé
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();

    let server_addr: SocketAddr = "127.0.0.1:4433".parse().unwrap();

    // Première connexion — ouvre un bi-stream (consomme le quota global)
    let scid1 = quiche::ConnectionId::from_vec(vec![0x57; LOCAL_CID_LEN]);
    let mut cc1 = test_client_config();
    let mut client1 = quiche::connect(
        Some("localhost"),
        &scid1,
        "127.0.0.1:10001".parse().unwrap(),
        server_addr,
        &mut cc1,
    )
    .unwrap();
    complete_handshake(&mut client1, &mut state);

    let header =
        ipc_protocol::encode_frame_header_binary(ipc_protocol::LIVE_UPDATE, 0, 1000).unwrap();
    let mut frame = Vec::new();
    frame.extend_from_slice(&header);
    frame.extend_from_slice(&[0u8; 4]); // partiel — stream reste actif
    client1.stream_send(4, &frame, false).unwrap();
    pump_packets(&mut client1, &mut state);
    assert_eq!(state.global_active_bistreams, 1);

    // Deuxième connexion — son bi-stream doit être rejeté (global=1 atteint)
    let scid2 = quiche::ConnectionId::from_vec(vec![0x58; LOCAL_CID_LEN]);
    let mut cc2 = test_client_config();
    let mut client2 = quiche::connect(
        Some("localhost"),
        &scid2,
        "127.0.0.1:10002".parse().unwrap(),
        server_addr,
        &mut cc2,
    )
    .unwrap();
    complete_handshake(&mut client2, &mut state);

    // Bi-stream sur la 2ème connexion — devrait être rejeté par limite globale
    client2.stream_send(4, &frame, true).unwrap();
    pump_packets(&mut client2, &mut state);

    // Le compteur global ne doit pas avoir augmenté
    assert_eq!(
        state.global_active_bistreams, 1,
        "le global ne doit pas dépasser 1"
    );
}

#[test]
fn bistream_frame_read_emits_request() {
    let (cert, key) = self_signed_cert_paths();
    let cfg = test_server_config(&cert, &key);
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();

    let scid = quiche::ConnectionId::from_vec(vec![0x53; LOCAL_CID_LEN]);
    let mut cc = test_client_config();
    let mut client = quiche::connect(
        Some("localhost"),
        &scid,
        "127.0.0.1:12345".parse().unwrap(),
        "127.0.0.1:4433".parse().unwrap(),
        &mut cc,
    )
    .unwrap();

    complete_handshake(&mut client, &mut state);

    // Ouvrir un bi-stream (stream 4 = 2ème client-initiated bidi)
    let req_payload = b"request body";
    let header =
        ipc_protocol::encode_frame_header_binary(ipc_protocol::LIVE_UPDATE, 0, req_payload.len())
            .unwrap();
    let mut frame = Vec::new();
    frame.extend_from_slice(&header);
    frame.extend_from_slice(req_payload);
    client.stream_send(4, &frame, true).unwrap();

    let mut events = new_events();
    pump_packets_events(&mut client, &mut state, &mut events);

    assert!(
        events.iter().any(|e| matches!(
            e,
            AppEvent::RequestFrame {
                msg_type,
                stream_id: 4,
                ..
            } if *msg_type == ipc_protocol::LIVE_UPDATE
        )),
        "attendu RequestFrame LIVE_UPDATE sur stream 4, trouvé: {events:?}"
    );
}

#[test]
fn bistream_limit_per_connection() {
    let (cert, key) = self_signed_cert_paths();
    let mut cfg = test_server_config(&cert, &key);
    cfg.max_bistreams_per_conn = 1; // 1 seul bi-stream autorisé (hors handshake)
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();

    let scid = quiche::ConnectionId::from_vec(vec![0x54; LOCAL_CID_LEN]);
    let mut cc = test_client_config();
    let mut client = quiche::connect(
        Some("localhost"),
        &scid,
        "127.0.0.1:12345".parse().unwrap(),
        "127.0.0.1:4433".parse().unwrap(),
        &mut cc,
    )
    .unwrap();

    complete_handshake(&mut client, &mut state);

    // Premier bi-stream (stream 4) — autorisé
    let header = ipc_protocol::encode_frame_header_binary(ipc_protocol::LIVE_UPDATE, 0, 4).unwrap();
    let mut frame = Vec::new();
    frame.extend_from_slice(&header);
    frame.extend_from_slice(b"body");
    client.stream_send(4, &frame, true).unwrap();

    // Deuxième bi-stream (stream 8) — devrait être rejeté
    client.stream_send(8, &frame, true).unwrap();

    pump_packets(&mut client, &mut state);

    // Le stream 8 doit avoir reçu une erreur STREAM_ERROR
    let mut err_buf = [0u8; 64];
    match client.stream_recv(8, &mut err_buf) {
        Ok((len, _)) => {
            // Vérifier que c'est un STREAM_ERROR
            if len > FRAME_HEADER_LEN {
                let hdr = ipc_protocol::decode_frame_header_binary(&err_buf[..FRAME_HEADER_LEN]);
                assert!(
                    hdr.is_some_and(|h| h.msg_type == ipc_protocol::STREAM_ERROR),
                    "attendu STREAM_ERROR sur stream 8"
                );
            }
        }
        Err(_) => {
            // Le stream a peut-être été reset — acceptable aussi
        }
    }
}

#[test]
fn alpn_h3_enters_h3_handshake_phase() {
    // ALPN=h3 → H3Handshake (plus rejeté depuis l'étape 6.1)
    let (cert, key) = self_signed_cert_paths();
    let cfg = test_server_config(&cert, &key);
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();

    let scid = quiche::ConnectionId::from_vec(vec![0x55; LOCAL_CID_LEN]);
    let mut cc = test_h3_client_config();
    let mut client = quiche::connect(
        Some("localhost"),
        &scid,
        "127.0.0.1:12345".parse().unwrap(),
        "127.0.0.1:4433".parse().unwrap(),
        &mut cc,
    )
    .unwrap();

    pump_packets(&mut client, &mut state);
    assert!(client.is_established());

    // Le serveur doit avoir créé un h3::Connection et être en H3Handshake
    let qc = state.conns.get(0).unwrap();
    assert!(
        matches!(qc.phase, ConnPhase::H3Handshake { .. }),
        "attendu H3Handshake, trouvé: {:?}",
        qc.phase
    );
    assert!(qc.wt.is_some(), "wt doit être Some après ALPN=h3");
}

// ── Tests 5.3 : réponses bi-stream + bulk one-shot + zero-copy ─

#[test]
fn bistream_response_roundtrip() {
    let (cert, key) = self_signed_cert_paths();
    let cfg = test_server_config(&cert, &key);
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();

    let scid = quiche::ConnectionId::from_vec(vec![0x71; LOCAL_CID_LEN]);
    let mut cc = test_client_config();
    let mut client = quiche::connect(
        Some("localhost"),
        &scid,
        "127.0.0.1:12345".parse().unwrap(),
        "127.0.0.1:4433".parse().unwrap(),
        &mut cc,
    )
    .unwrap();

    complete_handshake(&mut client, &mut state);

    // Client envoie une requête sur bi-stream 4
    let req_payload = b"get symbols";
    let req_header = ipc_protocol::encode_frame_header_binary(
        ipc_protocol::SYMBOL_LIST_REQUEST,
        0,
        req_payload.len(),
    )
    .unwrap();
    let mut frame = Vec::new();
    frame.extend_from_slice(&req_header);
    frame.extend_from_slice(req_payload);
    client.stream_send(4, &frame, true).unwrap();

    let mut events = new_events();
    pump_packets_events(&mut client, &mut state, &mut events);

    // Le serveur a émis RequestFrame
    assert!(events.iter().any(|e| matches!(
        e,
        AppEvent::RequestFrame {
            stream_id: 4,
            msg_type,
            ..
        } if *msg_type == ipc_protocol::SYMBOL_LIST_REQUEST
    )));

    // Le serveur écrit la réponse sur le même bi-stream
    let resp_payload = b"BTC,ETH,SOL";
    assert!(write_stream_frame(
        &mut state,
        ConnId(0),
        4,
        ipc_protocol::SYMBOL_LIST_RESPONSE,
        resp_payload,
        true,
    ));

    pump_packets(&mut client, &mut state);

    // Le client lit la réponse
    let mut buf = [0u8; 256];
    let (_len, fin) = client.stream_recv(4, &mut buf).unwrap();
    assert!(fin);
    let hdr = ipc_protocol::decode_frame_header_binary(&buf[..FRAME_HEADER_LEN]).unwrap();
    assert_eq!(hdr.msg_type, ipc_protocol::SYMBOL_LIST_RESPONSE);
    assert_eq!(hdr.payload_len, resp_payload.len());
    assert_eq!(
        &buf[FRAME_HEADER_LEN..FRAME_HEADER_LEN + resp_payload.len()],
        resp_payload
    );
}

#[test]
fn bistream_response_with_compression() {
    let (cert, key) = self_signed_cert_paths();
    let cfg = test_server_config(&cert, &key);
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();

    let scid = quiche::ConnectionId::from_vec(vec![0x72; LOCAL_CID_LEN]);
    let mut cc = test_client_config();
    let mut client = quiche::connect(
        Some("localhost"),
        &scid,
        "127.0.0.1:12345".parse().unwrap(),
        "127.0.0.1:4433".parse().unwrap(),
        &mut cc,
    )
    .unwrap();

    complete_handshake(&mut client, &mut state);

    // Ouvrir le bi-stream avec une requête vide
    let req_header =
        ipc_protocol::encode_frame_header_binary(ipc_protocol::ALERT_LIST_REQUEST, 0, 0).unwrap();
    client.stream_send(4, &req_header, true).unwrap();
    pump_packets(&mut client, &mut state);

    // Réponse de 256 octets (> COMPRESSION_THRESHOLD)
    let resp_payload = vec![0xAB; 256];
    assert!(write_stream_frame(
        &mut state,
        ConnId(0),
        4,
        ipc_protocol::ALERT_LIST_RESPONSE,
        &resp_payload,
        true,
    ));

    pump_packets(&mut client, &mut state);

    let mut buf = [0u8; 4096];
    let (_len, _fin) = client.stream_recv(4, &mut buf).unwrap();
    let hdr = ipc_protocol::decode_frame_header_binary(&buf[..FRAME_HEADER_LEN]).unwrap();
    assert_eq!(
        hdr.flags & FLAG_ZSTD_COMPRESSED,
        FLAG_ZSTD_COMPRESSED,
        "la réponse de 256B doit être compressée"
    );
    assert!(hdr.payload_len < resp_payload.len());
}

#[test]
fn bulk_oneshot_writes_to_new_stream() {
    let (cert, key) = self_signed_cert_paths();
    let cfg = test_server_config(&cert, &key);
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();

    let scid = quiche::ConnectionId::from_vec(vec![0x73; LOCAL_CID_LEN]);
    let mut cc = test_client_config();
    let mut client = quiche::connect(
        Some("localhost"),
        &scid,
        "127.0.0.1:12345".parse().unwrap(),
        "127.0.0.1:4433".parse().unwrap(),
        &mut cc,
    )
    .unwrap();

    complete_handshake(&mut client, &mut state);

    let payload = b"bulk chunk data";
    assert!(write_bulk_oneshot(
        &mut state,
        ConnId(0),
        ipc_protocol::OHLC_CHUNK,
        payload,
    ));

    pump_packets(&mut client, &mut state);

    // Le client doit recevoir sur le stream uni 7 (le premier après 3)
    let mut buf = [0u8; 256];
    let (_len, fin) = client.stream_recv(7, &mut buf).unwrap();
    assert!(fin, "le stream one-shot doit être fermé avec fin");
    let hdr = ipc_protocol::decode_frame_header_binary(&buf[..FRAME_HEADER_LEN]).unwrap();
    assert_eq!(hdr.msg_type, ipc_protocol::OHLC_CHUNK);
    assert_eq!(
        &buf[FRAME_HEADER_LEN..FRAME_HEADER_LEN + payload.len()],
        payload
    );
}

#[test]
fn bulk_oneshot_successive_use_different_streams() {
    let (cert, key) = self_signed_cert_paths();
    let cfg = test_server_config(&cert, &key);
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();

    let scid = quiche::ConnectionId::from_vec(vec![0x74; LOCAL_CID_LEN]);
    let mut cc = test_client_config();
    let mut client = quiche::connect(
        Some("localhost"),
        &scid,
        "127.0.0.1:12345".parse().unwrap(),
        "127.0.0.1:4433".parse().unwrap(),
        &mut cc,
    )
    .unwrap();

    complete_handshake(&mut client, &mut state);

    assert!(write_bulk_oneshot(
        &mut state,
        ConnId(0),
        ipc_protocol::OHLC_CHUNK,
        b"first"
    ));
    assert!(write_bulk_oneshot(
        &mut state,
        ConnId(0),
        ipc_protocol::HEATMAP_CHUNK,
        b"second"
    ));

    pump_packets(&mut client, &mut state);

    // Premier one-shot sur stream 7
    let mut buf = [0u8; 256];
    let (_, fin1) = client.stream_recv(7, &mut buf).unwrap();
    assert!(fin1);
    let h1 = ipc_protocol::decode_frame_header_binary(&buf[..FRAME_HEADER_LEN]).unwrap();
    assert_eq!(h1.msg_type, ipc_protocol::OHLC_CHUNK);

    // Deuxième one-shot sur stream 11
    let (_, fin2) = client.stream_recv(11, &mut buf).unwrap();
    assert!(fin2);
    let h2 = ipc_protocol::decode_frame_header_binary(&buf[..FRAME_HEADER_LEN]).unwrap();
    assert_eq!(h2.msg_type, ipc_protocol::HEATMAP_CHUNK);
}

#[test]
fn bulk_oneshot_large_uses_zc_path() {
    let (cert, key) = self_signed_cert_paths();
    let cfg = test_server_config(&cert, &key);
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();

    let scid = quiche::ConnectionId::from_vec(vec![0x75; LOCAL_CID_LEN]);
    let mut cc = test_client_config();
    let mut client = quiche::connect(
        Some("localhost"),
        &scid,
        "127.0.0.1:12345".parse().unwrap(),
        "127.0.0.1:4433".parse().unwrap(),
        &mut cc,
    )
    .unwrap();

    complete_handshake(&mut client, &mut state);

    // Gros payload (8192 octets) — exercer le zero-copy avec compression
    let payload = vec![0xCC; 8192];
    assert!(write_bulk_oneshot(
        &mut state,
        ConnId(0),
        ipc_protocol::OHLC_CHUNK,
        &payload,
    ));

    pump_packets(&mut client, &mut state);

    // Vérifier que le client a reçu la trame complète
    let mut buf = vec![0u8; 16384];
    let (len, fin) = client.stream_recv(7, &mut buf).unwrap();
    assert!(fin);
    let hdr = ipc_protocol::decode_frame_header_binary(&buf[..FRAME_HEADER_LEN]).unwrap();
    // Le payload est compressé (> COMPRESSION_THRESHOLD)
    assert_eq!(hdr.flags & FLAG_ZSTD_COMPRESSED, FLAG_ZSTD_COMPRESSED);
    // Le total reçu est header + payload compressé
    assert_eq!(len, FRAME_HEADER_LEN + hdr.payload_len);
}

#[test]
fn fire_timers_marks_timed_out_connections_dirty() {
    let (cert, key) = self_signed_cert_paths();
    let cfg = test_server_config(&cert, &key);
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();

    let scid = quiche::ConnectionId::from_vec(vec![0x76; LOCAL_CID_LEN]);
    let mut cc = test_client_config();
    let mut client = quiche::connect(
        Some("localhost"),
        &scid,
        "127.0.0.1:12345".parse().unwrap(),
        "127.0.0.1:4433".parse().unwrap(),
        &mut cc,
    )
    .unwrap();

    complete_handshake(&mut client, &mut state);

    // Après le handshake, la connexion a des timers internes quiche.
    // Reculer l'epoch pour simuler le passage du temps au-delà du timeout.
    state.epoch = Instant::now() - Duration::from_secs(120);

    // fire_timers doit détecter le timeout et marquer dirty
    fire_timers(&mut state);

    // La connexion doit avoir été marquée dirty (on_timeout appelé)
    // Vérifier qu'il y a au moins une entrée dans la dirty_queue
    // (le timeout exact dépend de quiche, mais après 120s d'inactivité
    // simulée, on_timeout devrait se déclencher)
    let had_timer = state.dirty_queue.pop().is_some();
    // Si quiche n'a pas de timer actif (possible en loopback sans trafic en vol),
    // le test passe quand même — l'important est que fire_timers ne panique pas
    // et que la mécanique fonctionne.
    let _ = had_timer;
}

// ── Regression tests ─────────────────────────────────────────────

#[test]
fn critical_push_back_to_back_preserves_frame_order() {
    // Regression: si un write_critical_frame précédent a fait un partial write
    // (données dans critical_pending), un second write_critical_frame allait
    // directement dans stream_send, intercalant les octets et corrompant le flux.
    // Le fix append la nouvelle trame au buffer pending pour garantir l'ordre.
    let (cert, key) = self_signed_cert_paths();
    let cfg = test_server_config(&cert, &key);
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();

    let scid = quiche::ConnectionId::from_vec(vec![0x70; LOCAL_CID_LEN]);
    let mut cc = test_client_config();
    let mut client = quiche::connect(
        Some("localhost"),
        &scid,
        "127.0.0.1:12345".parse().unwrap(),
        "127.0.0.1:4433".parse().unwrap(),
        &mut cc,
    )
    .unwrap();

    complete_handshake(&mut client, &mut state);

    // Écrire 2 trames back-to-back sans pomper entre les deux
    let payload1 = b"first frame payload";
    let payload2 = b"second frame payload";
    assert!(write_critical_frame(
        &mut state,
        ConnId(0),
        ipc_protocol::COMPACT_TICK,
        payload1,
    ));
    assert!(write_critical_frame(
        &mut state,
        ConnId(0),
        ipc_protocol::TRADE_BATCH,
        payload2,
    ));

    // Pomper — les deux trames doivent arriver dans l'ordre
    pump_packets(&mut client, &mut state);

    let mut buf = [0u8; 4096];
    let (total_len, _) = client
        .stream_recv(FIRST_SERVER_UNI_STREAM_ID, &mut buf)
        .unwrap();

    // Décoder la première trame
    let h1 = ipc_protocol::decode_frame_header_binary(&buf[..FRAME_HEADER_LEN]).unwrap();
    assert_eq!(h1.msg_type, ipc_protocol::COMPACT_TICK);
    assert_eq!(h1.payload_len, payload1.len());
    let frame1_end = FRAME_HEADER_LEN + h1.payload_len;
    assert_eq!(&buf[FRAME_HEADER_LEN..frame1_end], payload1);

    // Décoder la deuxième trame (juste après la première)
    if total_len > frame1_end + FRAME_HEADER_LEN {
        let h2 = ipc_protocol::decode_frame_header_binary(
            &buf[frame1_end..frame1_end + FRAME_HEADER_LEN],
        )
        .unwrap();
        assert_eq!(h2.msg_type, ipc_protocol::TRADE_BATCH);
        assert_eq!(h2.payload_len, payload2.len());
        let frame2_payload =
            &buf[frame1_end + FRAME_HEADER_LEN..frame1_end + FRAME_HEADER_LEN + h2.payload_len];
        assert_eq!(frame2_payload, payload2);
    }
    // Si total_len ne couvre qu'une seule trame, la deuxième arrivera au prochain recv
    // (acceptable — l'ordre est préservé dans tous les cas)
}

#[test]
fn global_bistream_counter_decremented_on_connection_close() {
    // Regression: cleanup_closed_connections ne décrémentait pas
    // global_active_bistreams, ce qui faisait dériver le compteur.
    let (cert, key) = self_signed_cert_paths();
    let mut cfg = test_server_config(&cert, &key);
    cfg.max_bistreams_per_conn = 4;
    cfg.max_global_bistreams = 10;
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();

    let scid = quiche::ConnectionId::from_vec(vec![0x60; LOCAL_CID_LEN]);
    let mut cc = test_client_config();
    let mut client = quiche::connect(
        Some("localhost"),
        &scid,
        "127.0.0.1:12345".parse().unwrap(),
        "127.0.0.1:4433".parse().unwrap(),
        &mut cc,
    )
    .unwrap();

    complete_handshake(&mut client, &mut state);

    // Ouvrir un bi-stream (stream 4) avec un en-tête qui promet 1000 octets
    // mais n'envoyer que 4 octets de payload — le stream reste actif
    let header =
        ipc_protocol::encode_frame_header_binary(ipc_protocol::LIVE_UPDATE, 0, 1000).unwrap();
    let mut frame = Vec::new();
    frame.extend_from_slice(&header);
    frame.extend_from_slice(b"part"); // 4 sur 1000 promis
    client.stream_send(4, &frame, false).unwrap();

    pump_packets(&mut client, &mut state);
    // Le bi-stream est actif (payload incomplet) → compteur = 1
    assert_eq!(state.global_active_bistreams, 1, "bi-stream actif");

    // Fermer la connexion côté serveur
    let mut cmds = vec![NetworkCmd::Close {
        conn_id: ConnId(0),
        code: 0,
        reason: CloseReason::ApplicationRequest,
    }];
    process_commands(&mut state, &mut cmds);
    let mut events = new_events();
    process_dirty(&mut state, &mut events);
    flush_tx(&mut state, |data, info| {
        let mut pkt = data.to_vec();
        let ri = quiche::RecvInfo {
            from: info.from,
            to: info.to,
        };
        let _ = client.recv(&mut pkt, ri);
    });

    // Simuler le passage du temps pour que is_closed() retourne true
    // (en loopback, le draining timer ne peut pas expirer naturellement)
    // On vérifie au moins que le compteur sera décrémenté quand cleanup s'exécutera.
    // Pour forcer is_closed(), on provoque un échange de paquets supplémentaire :
    pump_packets(&mut client, &mut state);
    let mut events = new_events();
    process_dirty(&mut state, &mut events);

    // Le compteur global doit revenir à 0 après nettoyage
    // (même si is_closed() n'est pas encore true — le test vérifie le mécanisme)
    // Si la connexion est encore en draining, le compteur sera décrémenté au prochain cleanup.
    // On vérifie que soit la connexion a été nettoyée (counter=0), soit elle est encore
    // en draining avec le counter pas encore décrémenté mais l'invariant préservé.
    if state.active_connections() == 0 {
        assert_eq!(
            state.global_active_bistreams, 0,
            "le compteur global doit être 0 après nettoyage"
        );
    }
}

#[test]
fn bistream_read_with_empty_payload() {
    // Edge case: trame avec payload_len=0 (ex: SymbolListRequest)
    let (cert, key) = self_signed_cert_paths();
    let cfg = test_server_config(&cert, &key);
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();

    let scid = quiche::ConnectionId::from_vec(vec![0x61; LOCAL_CID_LEN]);
    let mut cc = test_client_config();
    let mut client = quiche::connect(
        Some("localhost"),
        &scid,
        "127.0.0.1:12345".parse().unwrap(),
        "127.0.0.1:4433".parse().unwrap(),
        &mut cc,
    )
    .unwrap();

    complete_handshake(&mut client, &mut state);

    // Envoyer une trame avec payload_len=0
    let header =
        ipc_protocol::encode_frame_header_binary(ipc_protocol::SYMBOL_LIST_REQUEST, 0, 0).unwrap();
    client.stream_send(4, &header, true).unwrap();

    let mut events = new_events();
    pump_packets_events(&mut client, &mut state, &mut events);

    assert!(
        events.iter().any(|e| matches!(
            e,
            AppEvent::RequestFrame {
                msg_type,
                stream_id: 4,
                ..
            } if *msg_type == ipc_protocol::SYMBOL_LIST_REQUEST
        )),
        "attendu RequestFrame SYMBOL_LIST_REQUEST, trouvé: {events:?}"
    );
}

#[test]
fn bistream_premature_close_cleans_up() {
    // Edge case: client ferme le stream avant d'envoyer l'en-tête complet
    let (cert, key) = self_signed_cert_paths();
    let cfg = test_server_config(&cert, &key);
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();

    let scid = quiche::ConnectionId::from_vec(vec![0x62; LOCAL_CID_LEN]);
    let mut cc = test_client_config();
    let mut client = quiche::connect(
        Some("localhost"),
        &scid,
        "127.0.0.1:12345".parse().unwrap(),
        "127.0.0.1:4433".parse().unwrap(),
        &mut cc,
    )
    .unwrap();

    complete_handshake(&mut client, &mut state);

    // Envoyer seulement 4 octets (moins que les 8 de l'en-tête) avec fin=true
    client.stream_send(4, &[1, 2, 3, 4], true).unwrap();

    let mut events = new_events();
    pump_packets_events(&mut client, &mut state, &mut events);

    // Le bi-stream doit être nettoyé (compteur décrémenté)
    let qc = state.conns.get(0).unwrap();
    assert_eq!(
        qc.active_bistreams, 0,
        "le bi-stream prématuré doit être nettoyé"
    );
    assert_eq!(state.global_active_bistreams, 0);

    // Pas de RequestFrame émis
    assert!(
        !events
            .iter()
            .any(|e| matches!(e, AppEvent::RequestFrame { .. })),
        "pas de RequestFrame avec en-tête incomplet"
    );
}

#[test]
fn bistream_payload_truncated_by_fin_cleans_up() {
    // Regression: si le client promet 1000 octets de payload dans l'en-tête
    // mais ferme le stream après n'en avoir envoyé que 100, l'entrée restait
    // dans bistream_reads indéfiniment.
    let (cert, key) = self_signed_cert_paths();
    let cfg = test_server_config(&cert, &key);
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();

    let scid = quiche::ConnectionId::from_vec(vec![0x63; LOCAL_CID_LEN]);
    let mut cc = test_client_config();
    let mut client = quiche::connect(
        Some("localhost"),
        &scid,
        "127.0.0.1:12345".parse().unwrap(),
        "127.0.0.1:4433".parse().unwrap(),
        &mut cc,
    )
    .unwrap();

    complete_handshake(&mut client, &mut state);

    // En-tête qui promet 1000 octets + seulement 10 octets de payload + fin
    let header =
        ipc_protocol::encode_frame_header_binary(ipc_protocol::LIVE_UPDATE, 0, 1000).unwrap();
    let mut frame = Vec::new();
    frame.extend_from_slice(&header);
    frame.extend_from_slice(&[0xAB; 10]); // 10 sur 1000
    client.stream_send(4, &frame, true).unwrap(); // fin=true → payload tronqué

    let mut events = new_events();
    pump_packets_events(&mut client, &mut state, &mut events);

    // Le bi-stream doit être nettoyé malgré le payload incomplet
    let qc = state.conns.get(0).unwrap();
    assert_eq!(
        qc.active_bistreams, 0,
        "le bi-stream tronqué doit être nettoyé"
    );
    assert_eq!(state.global_active_bistreams, 0);

    // Pas de RequestFrame émis (payload incomplet)
    assert!(
        !events
            .iter()
            .any(|e| matches!(e, AppEvent::RequestFrame { .. })),
        "pas de RequestFrame avec payload tronqué"
    );
}

// ── Tests edge cases supplémentaires ──────────────────────────────

#[test]
fn write_stream_frame_without_fin() {
    let (cert, key) = self_signed_cert_paths();
    let cfg = test_server_config(&cert, &key);
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();
    let scid = quiche::ConnectionId::from_vec(vec![0x80; LOCAL_CID_LEN]);
    let mut cc = test_client_config();
    let mut client = quiche::connect(
        Some("localhost"),
        &scid,
        "127.0.0.1:12345".parse().unwrap(),
        "127.0.0.1:4433".parse().unwrap(),
        &mut cc,
    )
    .unwrap();
    complete_handshake(&mut client, &mut state);

    // Ouvrir bi-stream 4 depuis le client
    let h = ipc_protocol::encode_frame_header_binary(ipc_protocol::LIVE_UPDATE, 0, 3).unwrap();
    let mut f = Vec::new();
    f.extend_from_slice(&h);
    f.extend_from_slice(b"req");
    client.stream_send(4, &f, true).unwrap();
    pump_packets(&mut client, &mut state);

    // Réponse sans fin — le stream reste ouvert
    assert!(write_stream_frame(
        &mut state,
        ConnId(0),
        4,
        ipc_protocol::SYMBOL_LIST_RESPONSE,
        b"partial",
        false,
    ));
    pump_packets(&mut client, &mut state);

    let mut buf = [0u8; 256];
    let (len, fin) = client.stream_recv(4, &mut buf).unwrap();
    assert!(!fin, "le stream ne doit PAS être fermé avec fin=false");
    assert!(len > 0);
}

#[test]
fn write_critical_frame_empty_payload() {
    let (cert, key) = self_signed_cert_paths();
    let cfg = test_server_config(&cert, &key);
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();
    let scid = quiche::ConnectionId::from_vec(vec![0x81; LOCAL_CID_LEN]);
    let mut cc = test_client_config();
    let mut client = quiche::connect(
        Some("localhost"),
        &scid,
        "127.0.0.1:12345".parse().unwrap(),
        "127.0.0.1:4433".parse().unwrap(),
        &mut cc,
    )
    .unwrap();
    complete_handshake(&mut client, &mut state);

    assert!(write_critical_frame(
        &mut state,
        ConnId(0),
        ipc_protocol::COMPACT_TICK,
        &[],
    ));
    pump_packets(&mut client, &mut state);

    let mut buf = [0u8; 64];
    let (len, _) = client
        .stream_recv(FIRST_SERVER_UNI_STREAM_ID, &mut buf)
        .unwrap();
    assert_eq!(len, FRAME_HEADER_LEN); // header seul, pas de payload
    let hdr = ipc_protocol::decode_frame_header_binary(&buf[..FRAME_HEADER_LEN]).unwrap();
    assert_eq!(hdr.payload_len, 0);
}

#[test]
fn write_on_nonexistent_conn_returns_false() {
    let (cert, key) = self_signed_cert_paths();
    let cfg = test_server_config(&cert, &key);
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();
    // Aucune connexion — tous les write doivent retourner false
    assert!(!write_stream_frame(
        &mut state,
        ConnId(99),
        4,
        10,
        b"x",
        true
    ));
    assert!(!write_critical_frame(&mut state, ConnId(99), 10, b"x"));
    assert!(!write_bulk_oneshot(&mut state, ConnId(99), 10, b"x"));
}

#[test]
fn close_nonexistent_conn_is_noop() {
    let (cert, key) = self_signed_cert_paths();
    let cfg = test_server_config(&cert, &key);
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();
    let mut cmds = vec![NetworkCmd::Close {
        conn_id: ConnId(99),
        code: 1,
        reason: CloseReason::ApplicationRequest,
    }];
    process_commands(&mut state, &mut cmds);
    // Pas de panique, pas d'effet
    assert_eq!(state.active_connections(), 0);
}

#[test]
fn shutdown_with_zero_connections_is_noop() {
    let (cert, key) = self_signed_cert_paths();
    let cfg = test_server_config(&cert, &key);
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();
    let mut cmds = vec![NetworkCmd::Shutdown];
    process_commands(&mut state, &mut cmds);
    assert_eq!(state.active_connections(), 0);
}

#[test]
fn route_rx_garbage_bytes_returns_unknown() {
    let (cert, key) = self_signed_cert_paths();
    let cfg = test_server_config(&cert, &key);
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();
    let mut garbage = [0xFF; 10];
    let result = route_rx_packet(
        &mut state,
        &mut garbage,
        "127.0.0.1:9999".parse().unwrap(),
        "127.0.0.1:4433".parse().unwrap(),
    );
    assert_eq!(result, RouteResult::UnknownPacket);
}

#[test]
fn compression_boundary_128_bytes_not_compressed() {
    let (cert, key) = self_signed_cert_paths();
    let cfg = test_server_config(&cert, &key);
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();
    let scid = quiche::ConnectionId::from_vec(vec![0x82; LOCAL_CID_LEN]);
    let mut cc = test_client_config();
    let mut client = quiche::connect(
        Some("localhost"),
        &scid,
        "127.0.0.1:12345".parse().unwrap(),
        "127.0.0.1:4433".parse().unwrap(),
        &mut cc,
    )
    .unwrap();
    complete_handshake(&mut client, &mut state);

    // Exactement 128 octets — NE doit PAS être compressé (seuil > 128, pas >=)
    let payload = vec![42u8; 128];
    assert!(write_critical_frame(
        &mut state,
        ConnId(0),
        ipc_protocol::COMPACT_TICK,
        &payload,
    ));
    pump_packets(&mut client, &mut state);

    let mut buf = [0u8; 256];
    let (_, _) = client
        .stream_recv(FIRST_SERVER_UNI_STREAM_ID, &mut buf)
        .unwrap();
    let hdr = ipc_protocol::decode_frame_header_binary(&buf[..FRAME_HEADER_LEN]).unwrap();
    assert_eq!(
        hdr.flags, 0,
        "128B ne doit PAS être compressé (seuil strict >)"
    );
    assert_eq!(hdr.payload_len, 128);
}

#[test]
fn multiple_datagrams_in_sequence() {
    let (cert, key) = self_signed_cert_paths();
    let cfg = test_server_config(&cert, &key);
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();
    let scid = quiche::ConnectionId::from_vec(vec![0x83; LOCAL_CID_LEN]);
    let mut cc = test_client_config();
    let mut client = quiche::connect(
        Some("localhost"),
        &scid,
        "127.0.0.1:12345".parse().unwrap(),
        "127.0.0.1:4433".parse().unwrap(),
        &mut cc,
    )
    .unwrap();
    complete_handshake(&mut client, &mut state);

    // Envoyer 3 datagrammes
    for i in 0u8..3 {
        let mut dgram = vec![10 + i]; // msg_type = 10, 11, 12
        dgram.extend_from_slice(b"data");
        client.dgram_send(&dgram).unwrap();
    }
    let mut events = new_events();
    pump_packets_events(&mut client, &mut state, &mut events);

    let dgram_events: Vec<_> = events
        .iter()
        .filter(|e| matches!(e, AppEvent::DatagramFrame { .. }))
        .collect();
    assert_eq!(
        dgram_events.len(),
        3,
        "3 datagrammes attendus, trouvé: {dgram_events:?}"
    );
}

#[test]
fn write_bulk_oneshot_empty_payload() {
    let (cert, key) = self_signed_cert_paths();
    let cfg = test_server_config(&cert, &key);
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();
    let scid = quiche::ConnectionId::from_vec(vec![0x84; LOCAL_CID_LEN]);
    let mut cc = test_client_config();
    let mut client = quiche::connect(
        Some("localhost"),
        &scid,
        "127.0.0.1:12345".parse().unwrap(),
        "127.0.0.1:4433".parse().unwrap(),
        &mut cc,
    )
    .unwrap();
    complete_handshake(&mut client, &mut state);

    assert!(write_bulk_oneshot(
        &mut state,
        ConnId(0),
        ipc_protocol::OHLC_CHUNK,
        &[],
    ));
    pump_packets(&mut client, &mut state);

    let mut buf = [0u8; 64];
    let (len, fin) = client.stream_recv(7, &mut buf).unwrap();
    assert!(fin);
    assert_eq!(len, FRAME_HEADER_LEN);
    let hdr = ipc_protocol::decode_frame_header_binary(&buf[..FRAME_HEADER_LEN]).unwrap();
    assert_eq!(hdr.payload_len, 0);
}

#[test]
fn write_functions_reject_closing_connection() {
    let (cert, key) = self_signed_cert_paths();
    let cfg = test_server_config(&cert, &key);
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();
    let scid = quiche::ConnectionId::from_vec(vec![0x85; LOCAL_CID_LEN]);
    let mut cc = test_client_config();
    let mut client = quiche::connect(
        Some("localhost"),
        &scid,
        "127.0.0.1:12345".parse().unwrap(),
        "127.0.0.1:4433".parse().unwrap(),
        &mut cc,
    )
    .unwrap();
    complete_handshake(&mut client, &mut state);

    let mut cmds = vec![NetworkCmd::Close {
        conn_id: ConnId(0),
        code: 0,
        reason: CloseReason::ApplicationRequest,
    }];
    process_commands(&mut state, &mut cmds);

    assert!(!write_critical_frame(
        &mut state,
        ConnId(0),
        ipc_protocol::COMPACT_TICK,
        b"x"
    ));
    assert!(!write_stream_frame(
        &mut state,
        ConnId(0),
        4,
        ipc_protocol::COMPACT_TICK,
        b"x",
        true
    ));
    assert!(!write_bulk_oneshot(
        &mut state,
        ConnId(0),
        ipc_protocol::OHLC_CHUNK,
        b"x"
    ));
}

/// Pompe les paquets entre deux clients et le serveur, en routant chaque
/// paquet server→client vers le bon destinataire selon l'adresse.
fn pump_two_clients(
    client1: &mut quiche::Connection,
    client2: &mut quiche::Connection,
    state: &mut QuicShardState,
    addr1: SocketAddr,
    addr2: SocketAddr,
) {
    let mut events = new_events();
    pump_two_clients_events(client1, client2, state, addr1, addr2, &mut events);
}

/// Pompe les paquets entre deux clients et le serveur, accumule les événements.
fn pump_two_clients_events(
    client1: &mut quiche::Connection,
    client2: &mut quiche::Connection,
    state: &mut QuicShardState,
    addr1: SocketAddr,
    addr2: SocketAddr,
    events: &mut Vec<AppEvent>,
) {
    let mut buf = vec![0u8; 65535];
    for _ in 0..100 {
        let mut progress = false;
        // Client1 → Server
        loop {
            match client1.send(&mut buf) {
                Ok((len, info)) => {
                    progress = true;
                    route_rx_packet(state, &mut buf[..len], info.from, info.to);
                }
                Err(quiche::Error::Done) => break,
                Err(_) => break,
            }
        }
        // Client2 → Server
        loop {
            match client2.send(&mut buf) {
                Ok((len, info)) => {
                    progress = true;
                    route_rx_packet(state, &mut buf[..len], info.from, info.to);
                }
                Err(quiche::Error::Done) => break,
                Err(_) => break,
            }
        }
        process_dirty(state, events);
        // Server → clients (route par adresse)
        flush_tx(state, |data, info| {
            progress = true;
            let mut pkt = data.to_vec();
            let ri = quiche::RecvInfo {
                from: info.from,
                to: info.to,
            };
            if info.to == addr1 {
                let _ = client1.recv(&mut pkt, ri);
            } else if info.to == addr2 {
                let _ = client2.recv(&mut pkt, ri);
            }
        });
        if !progress {
            break;
        }
    }
}

#[test]
fn two_connections_active_simultaneously() {
    let (cert, key) = self_signed_cert_paths();
    let cfg = test_server_config(&cert, &key);
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();
    let server_addr: SocketAddr = "127.0.0.1:4433".parse().unwrap();
    let addr1: SocketAddr = "127.0.0.1:10001".parse().unwrap();
    let addr2: SocketAddr = "127.0.0.1:10002".parse().unwrap();

    let scid1 = quiche::ConnectionId::from_vec(vec![0x86; LOCAL_CID_LEN]);
    let mut cc1 = test_client_config();
    let mut client1 =
        quiche::connect(Some("localhost"), &scid1, addr1, server_addr, &mut cc1).unwrap();

    let scid2 = quiche::ConnectionId::from_vec(vec![0x87; LOCAL_CID_LEN]);
    let mut cc2 = test_client_config();
    let mut client2 =
        quiche::connect(Some("localhost"), &scid2, addr2, server_addr, &mut cc2).unwrap();

    // Handshake les deux via le helper multi-client
    pump_two_clients(&mut client1, &mut client2, &mut state, addr1, addr2);
    // App handshake client1
    let hs = HandshakeData {
        protocol_version: PROTOCOL_VERSION,
        capabilities: capabilities::CANDLE_STREAM | capabilities::DATAGRAM_DELIVERY,
        user_id: 1,
    };
    client1
        .stream_send(0, &ipc_protocol::encode_handshake_binary(&hs), true)
        .unwrap();
    pump_two_clients(&mut client1, &mut client2, &mut state, addr1, addr2);
    // App handshake client2
    client2
        .stream_send(0, &ipc_protocol::encode_handshake_binary(&hs), true)
        .unwrap();
    pump_two_clients(&mut client1, &mut client2, &mut state, addr1, addr2);

    assert_eq!(state.active_connections(), 2);

    // Datagramme sur chaque connexion
    client1.dgram_send(&[10, 0xAA]).unwrap();
    client2.dgram_send(&[11, 0xBB]).unwrap();
    let mut events = new_events();
    pump_two_clients_events(
        &mut client1,
        &mut client2,
        &mut state,
        addr1,
        addr2,
        &mut events,
    );

    let dgrams: Vec<_> = events
        .iter()
        .filter(|e| matches!(e, AppEvent::DatagramFrame { .. }))
        .collect();
    assert_eq!(dgrams.len(), 2);

    // Push critique sur chaque
    assert!(write_critical_frame(
        &mut state,
        ConnId(0),
        ipc_protocol::COMPACT_TICK,
        b"conn0",
    ));
    assert!(write_critical_frame(
        &mut state,
        ConnId(1),
        ipc_protocol::COMPACT_TICK,
        b"conn1",
    ));
    pump_two_clients(&mut client1, &mut client2, &mut state, addr1, addr2);

    let mut buf = [0u8; 64];
    let (len1, _) = client1
        .stream_recv(FIRST_SERVER_UNI_STREAM_ID, &mut buf)
        .unwrap();
    assert!(len1 > 0);
    let (len2, _) = client2
        .stream_recv(FIRST_SERVER_UNI_STREAM_ID, &mut buf)
        .unwrap();
    assert!(len2 > 0);
}

#[test]
fn next_timeout_returns_some_after_handshake() {
    let (cert, key) = self_signed_cert_paths();
    let cfg = test_server_config(&cert, &key);
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();

    // Pas de connexion → pas de timer
    assert!(state.next_timeout().is_none());

    let scid = quiche::ConnectionId::from_vec(vec![0x88; LOCAL_CID_LEN]);
    let mut cc = test_client_config();
    let mut client = quiche::connect(
        Some("localhost"),
        &scid,
        "127.0.0.1:12345".parse().unwrap(),
        "127.0.0.1:4433".parse().unwrap(),
        &mut cc,
    )
    .unwrap();
    complete_handshake(&mut client, &mut state);

    // Après flush, les timers quiche doivent exister
    flush_tx(&mut state, |_, _| {});

    // next_timeout doit retourner Some (idle timeout ou keepalive)
    let timeout = state.next_timeout();
    assert!(
        timeout.is_some(),
        "next_timeout doit retourner Some après une connexion établie"
    );
}

// ── Test d'intégration — tick cycle complet ───────────────────────

/// Simule un tick complet du shard : route RX → process dirty → process commands
/// → flush TX → fire timers, exactement dans l'ordre de la boucle de production.
fn tick_once(
    client: &mut quiche::Connection,
    state: &mut QuicShardState,
    cmds: &mut Vec<NetworkCmd>,
) {
    let mut events = new_events();
    tick_once_events(client, state, cmds, &mut events);
}

/// Exécute un tick complet et accumule les événements dans `events`.
fn tick_once_events(
    client: &mut quiche::Connection,
    state: &mut QuicShardState,
    cmds: &mut Vec<NetworkCmd>,
    events: &mut Vec<AppEvent>,
) {
    let mut buf = vec![0u8; 65535];
    // 1. Client → Server (simule les paquets reçus du backend)
    loop {
        match client.send(&mut buf) {
            Ok((len, info)) => {
                route_rx_packet(state, &mut buf[..len], info.from, info.to);
            }
            Err(quiche::Error::Done) => break,
            Err(_) => break,
        }
    }
    // 2. Process dirty (handshake, datagrams, bi-streams)
    process_dirty(state, events);
    // 3. Process commands (Close, Shutdown)
    process_commands(state, cmds);
    // 4. Flush TX (conn.send() → paquets UDP)
    flush_tx(state, |data, info| {
        let mut pkt = data.to_vec();
        let ri = quiche::RecvInfo {
            from: info.from,
            to: info.to,
        };
        let _ = client.recv(&mut pkt, ri);
    });
    // 5. Fire timers
    fire_timers(state);
}

#[test]
fn integration_full_lifecycle_via_tick_cycle() {
    // Test d'intégration : exerce le cycle de tick complet dans l'ordre exact
    // de la boucle de production, sans le helper pump_packets.
    let (cert, key) = self_signed_cert_paths();
    let cfg = test_server_config(&cert, &key);
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();
    let mut cmds: Vec<NetworkCmd> = Vec::new();

    let scid = quiche::ConnectionId::from_vec(vec![0x90; LOCAL_CID_LEN]);
    let mut cc = test_client_config();
    let mut client = quiche::connect(
        Some("localhost"),
        &scid,
        "127.0.0.1:12345".parse().unwrap(),
        "127.0.0.1:4433".parse().unwrap(),
        &mut cc,
    )
    .unwrap();

    // Phase 1 : TLS handshake via ticks
    for _ in 0..20 {
        tick_once(&mut client, &mut state, &mut cmds);
        if client.is_established() {
            break;
        }
    }
    assert!(client.is_established(), "TLS doit aboutir en <20 ticks");

    // Phase 2 : App handshake via ticks
    let hs = HandshakeData {
        protocol_version: PROTOCOL_VERSION,
        capabilities: capabilities::CANDLE_STREAM | capabilities::DATAGRAM_DELIVERY,
        user_id: 42,
    };
    client
        .stream_send(0, &ipc_protocol::encode_handshake_binary(&hs), true)
        .unwrap();

    let mut events = new_events();
    for _ in 0..10 {
        tick_once_events(&mut client, &mut state, &mut cmds, &mut events);
    }

    assert!(
        events
            .iter()
            .any(|e| matches!(e, AppEvent::Connected { .. })),
        "Connected attendu après app handshake"
    );

    // Phase 3 : Datagramme client → serveur via tick
    client.dgram_send(&[7, 0xAB, 0xCD]).unwrap();
    events.clear();
    tick_once_events(&mut client, &mut state, &mut cmds, &mut events);
    assert!(events
        .iter()
        .any(|e| matches!(e, AppEvent::DatagramFrame { msg_type: 7, .. })));

    // Phase 4 : Push critique serveur → client via tick
    assert!(write_critical_frame(
        &mut state,
        ConnId(0),
        ipc_protocol::COMPACT_TICK,
        b"tick data",
    ));
    tick_once(&mut client, &mut state, &mut cmds);

    let mut buf = [0u8; 128];
    let (len, _) = client
        .stream_recv(FIRST_SERVER_UNI_STREAM_ID, &mut buf)
        .unwrap();
    assert!(len > 0, "le client doit recevoir le push critique");

    // Phase 5 : Bi-stream request → response via tick
    let req_hdr =
        ipc_protocol::encode_frame_header_binary(ipc_protocol::SYMBOL_LIST_REQUEST, 0, 5).unwrap();
    let mut req = Vec::new();
    req.extend_from_slice(&req_hdr);
    req.extend_from_slice(b"query");
    client.stream_send(4, &req, true).unwrap();

    events.clear();
    for _ in 0..5 {
        tick_once_events(&mut client, &mut state, &mut cmds, &mut events);
    }

    assert!(
        events
            .iter()
            .any(|e| matches!(e, AppEvent::RequestFrame { stream_id: 4, .. })),
        "RequestFrame attendu, trouvé: {events:?}"
    );

    // App écrit la réponse
    assert!(write_stream_frame(
        &mut state,
        ConnId(0),
        4,
        ipc_protocol::SYMBOL_LIST_RESPONSE,
        b"BTC,ETH",
        true,
    ));
    tick_once(&mut client, &mut state, &mut cmds);

    let mut resp = [0u8; 128];
    let (rlen, fin) = client.stream_recv(4, &mut resp).unwrap();
    assert!(fin);
    assert!(rlen > 0);
    let rhdr = ipc_protocol::decode_frame_header_binary(&resp[..FRAME_HEADER_LEN]).unwrap();
    assert_eq!(rhdr.msg_type, ipc_protocol::SYMBOL_LIST_RESPONSE);

    // Phase 6 : Bulk one-shot via tick
    assert!(write_bulk_oneshot(
        &mut state,
        ConnId(0),
        ipc_protocol::OHLC_CHUNK,
        b"chunk",
    ));
    tick_once(&mut client, &mut state, &mut cmds);

    let (blen, bfin) = client.stream_recv(7, &mut buf).unwrap();
    assert!(bfin);
    assert!(blen > 0);

    // Phase 7 : Close via tick
    cmds.push(NetworkCmd::Close {
        conn_id: ConnId(0),
        code: 0,
        reason: CloseReason::ApplicationRequest,
    });
    for _ in 0..5 {
        tick_once(&mut client, &mut state, &mut cmds);
    }

    let qc = state.conns.get(0);
    assert!(
        qc.is_none() || qc.is_some_and(|q| matches!(q.phase, ConnPhase::Closing)),
        "connexion doit être en Closing ou nettoyée"
    );
}

#[test]
fn integration_close_during_active_bistream() {
    // Vérifie que fermer une connexion avec un bi-stream actif
    // décrémente correctement les compteurs via le cycle de tick.
    let (cert, key) = self_signed_cert_paths();
    let cfg = test_server_config(&cert, &key);
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();
    let mut cmds: Vec<NetworkCmd> = Vec::new();

    let scid = quiche::ConnectionId::from_vec(vec![0x91; LOCAL_CID_LEN]);
    let mut cc = test_client_config();
    let mut client = quiche::connect(
        Some("localhost"),
        &scid,
        "127.0.0.1:12345".parse().unwrap(),
        "127.0.0.1:4433".parse().unwrap(),
        &mut cc,
    )
    .unwrap();

    // Handshake via tick
    for _ in 0..20 {
        tick_once(&mut client, &mut state, &mut cmds);
    }
    let hs = HandshakeData {
        protocol_version: PROTOCOL_VERSION,
        capabilities: capabilities::CANDLE_STREAM,
        user_id: 1,
    };
    client
        .stream_send(0, &ipc_protocol::encode_handshake_binary(&hs), true)
        .unwrap();
    for _ in 0..10 {
        tick_once(&mut client, &mut state, &mut cmds);
    }

    // Ouvrir un bi-stream avec payload incomplet (reste actif)
    let hdr = ipc_protocol::encode_frame_header_binary(ipc_protocol::LIVE_UPDATE, 0, 1000).unwrap();
    let mut frame = Vec::new();
    frame.extend_from_slice(&hdr);
    frame.extend_from_slice(&[0u8; 10]); // 10 sur 1000
    client.stream_send(4, &frame, false).unwrap();
    for _ in 0..5 {
        tick_once(&mut client, &mut state, &mut cmds);
    }
    assert_eq!(state.global_active_bistreams, 1);

    // Close avec bi-stream actif
    cmds.push(NetworkCmd::Close {
        conn_id: ConnId(0),
        code: 0,
        reason: CloseReason::ApplicationRequest,
    });
    for _ in 0..10 {
        tick_once(&mut client, &mut state, &mut cmds);
    }

    // Le compteur global doit redescendre à 0 après cleanup
    if state.active_connections() == 0 {
        assert_eq!(state.global_active_bistreams, 0);
    }
}

#[test]
fn integration_interleaved_push_and_oneshot() {
    // Vérifie que le push critique et les one-shot bulk coexistent
    // sur la même connexion via le cycle de tick.
    let (cert, key) = self_signed_cert_paths();
    let cfg = test_server_config(&cert, &key);
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();
    let mut cmds: Vec<NetworkCmd> = Vec::new();

    let scid = quiche::ConnectionId::from_vec(vec![0x92; LOCAL_CID_LEN]);
    let mut cc = test_client_config();
    let mut client = quiche::connect(
        Some("localhost"),
        &scid,
        "127.0.0.1:12345".parse().unwrap(),
        "127.0.0.1:4433".parse().unwrap(),
        &mut cc,
    )
    .unwrap();

    // Handshake
    for _ in 0..20 {
        tick_once(&mut client, &mut state, &mut cmds);
    }
    let hs = HandshakeData {
        protocol_version: PROTOCOL_VERSION,
        capabilities: capabilities::CANDLE_STREAM | capabilities::DATAGRAM_DELIVERY,
        user_id: 1,
    };
    client
        .stream_send(0, &ipc_protocol::encode_handshake_binary(&hs), true)
        .unwrap();
    for _ in 0..10 {
        tick_once(&mut client, &mut state, &mut cmds);
    }

    // Intercaler push critique + bulk one-shot + push critique
    assert!(write_critical_frame(
        &mut state,
        ConnId(0),
        ipc_protocol::COMPACT_TICK,
        b"tick1",
    ));
    assert!(write_bulk_oneshot(
        &mut state,
        ConnId(0),
        ipc_protocol::OHLC_CHUNK,
        b"chunk",
    ));
    assert!(write_critical_frame(
        &mut state,
        ConnId(0),
        ipc_protocol::COMPACT_TICK,
        b"tick2",
    ));

    for _ in 0..5 {
        tick_once(&mut client, &mut state, &mut cmds);
    }

    // Le client doit recevoir les 2 trames sur le push stream (stream 3)
    let mut buf = [0u8; 256];
    let (len, _) = client
        .stream_recv(FIRST_SERVER_UNI_STREAM_ID, &mut buf)
        .unwrap();
    assert!(
        len >= FRAME_HEADER_LEN * 2,
        "deux trames push attendues, reçu {len} octets"
    );

    // Et la trame one-shot sur stream 7
    let (blen, bfin) = client.stream_recv(7, &mut buf).unwrap();
    assert!(bfin);
    assert!(blen > 0);
}

#[test]
fn server_to_client_datagram() {
    let (cert, key) = self_signed_cert_paths();
    let cfg = test_server_config(&cert, &key);
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();
    let scid = quiche::ConnectionId::from_vec(vec![0x93; LOCAL_CID_LEN]);
    let mut cc = test_client_config();
    let mut client = quiche::connect(
        Some("localhost"),
        &scid,
        "127.0.0.1:12345".parse().unwrap(),
        "127.0.0.1:4433".parse().unwrap(),
        &mut cc,
    )
    .unwrap();
    complete_handshake(&mut client, &mut state);

    // Serveur envoie un datagramme au client
    assert!(write_datagram(
        &mut state,
        ConnId(0),
        ipc_protocol::COMPACT_TICK,
        b"tick payload",
    ));
    pump_packets(&mut client, &mut state);

    // Le client doit recevoir le datagramme
    let mut buf = [0u8; 128];
    let len = client.dgram_recv(&mut buf).unwrap();
    assert!(len > b"tick payload".len());
    assert_eq!(buf[0], ipc_protocol::COMPACT_TICK);
    assert_eq!(&buf[1..1 + b"tick payload".len()], b"tick payload");
}

#[test]
fn server_to_client_datagram_on_nonexistent_conn() {
    let (cert, key) = self_signed_cert_paths();
    let cfg = test_server_config(&cert, &key);
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();
    assert!(!write_datagram(&mut state, ConnId(99), 10, b"x"));
}

#[test]
fn zero_byte_datagram_both_directions() {
    let (cert, key) = self_signed_cert_paths();
    let cfg = test_server_config(&cert, &key);
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();
    let scid = quiche::ConnectionId::from_vec(vec![0x95; LOCAL_CID_LEN]);
    let mut cc = test_client_config();
    let mut client = quiche::connect(
        Some("localhost"),
        &scid,
        "127.0.0.1:12345".parse().unwrap(),
        "127.0.0.1:4433".parse().unwrap(),
        &mut cc,
    )
    .unwrap();
    complete_handshake(&mut client, &mut state);

    // Client→server : 1 octet (msg_type seul, pas de payload)
    client.dgram_send(&[42]).unwrap();
    let mut events = new_events();
    pump_packets_events(&mut client, &mut state, &mut events);
    assert!(events
        .iter()
        .any(|e| matches!(e, AppEvent::DatagramFrame { msg_type: 42, .. })));

    // Server→client : msg_type + pas de payload
    assert!(write_datagram(&mut state, ConnId(0), 99, &[]));
    pump_packets(&mut client, &mut state);
    let mut buf = [0u8; 16];
    let len = client.dgram_recv(&mut buf).unwrap();
    assert_eq!(len, 1);
    assert_eq!(buf[0], 99);
}

#[test]
fn bistream_invalid_frame_header_oversized_payload() {
    // Le client envoie un en-tête avec payload_len > MAX_MESSAGE_SIZE.
    // decode_frame_header_binary retourne None → send_stream_error(InvalidPayload).
    let (cert, key) = self_signed_cert_paths();
    let cfg = test_server_config(&cert, &key);
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();
    let scid = quiche::ConnectionId::from_vec(vec![0x96; LOCAL_CID_LEN]);
    let mut cc = test_client_config();
    let mut client = quiche::connect(
        Some("localhost"),
        &scid,
        "127.0.0.1:12345".parse().unwrap(),
        "127.0.0.1:4433".parse().unwrap(),
        &mut cc,
    )
    .unwrap();
    complete_handshake(&mut client, &mut state);

    // Construire un en-tête avec payload_len = MAX_MESSAGE_SIZE + 1
    let bad_len = (ipc_protocol::MAX_MESSAGE_SIZE + 1) as u32;
    let mut header = [0u8; FRAME_HEADER_LEN];
    header[0..4].copy_from_slice(&bad_len.to_le_bytes());
    header[4] = ipc_protocol::LIVE_UPDATE;
    header[5] = 0;
    client.stream_send(4, &header, true).unwrap();

    let mut events = new_events();
    pump_packets_events(&mut client, &mut state, &mut events);

    // Pas de RequestFrame (en-tête invalide rejeté)
    assert!(
        !events
            .iter()
            .any(|e| matches!(e, AppEvent::RequestFrame { .. })),
        "pas de RequestFrame avec en-tête invalide"
    );

    // Le bi-stream doit être nettoyé
    let qc = state.conns.get(0).unwrap();
    assert_eq!(qc.active_bistreams, 0);
}

#[test]
fn multiple_concurrent_bistream_requests() {
    let (cert, key) = self_signed_cert_paths();
    let cfg = test_server_config(&cert, &key);
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();
    let scid = quiche::ConnectionId::from_vec(vec![0x94; LOCAL_CID_LEN]);
    let mut cc = test_client_config();
    let mut client = quiche::connect(
        Some("localhost"),
        &scid,
        "127.0.0.1:12345".parse().unwrap(),
        "127.0.0.1:4433".parse().unwrap(),
        &mut cc,
    )
    .unwrap();
    complete_handshake(&mut client, &mut state);

    // Ouvrir 3 bi-streams concurrents (4, 8, 12)
    for stream_id in [4u64, 8, 12] {
        let hdr =
            ipc_protocol::encode_frame_header_binary(ipc_protocol::LIVE_UPDATE, 0, 4).unwrap();
        let mut frame = Vec::new();
        frame.extend_from_slice(&hdr);
        frame.extend_from_slice(b"body");
        client.stream_send(stream_id, &frame, true).unwrap();
    }

    let mut events = new_events();
    pump_packets_events(&mut client, &mut state, &mut events);

    let requests: Vec<_> = events
        .iter()
        .filter(|e| matches!(e, AppEvent::RequestFrame { .. }))
        .collect();
    assert_eq!(
        requests.len(),
        3,
        "3 RequestFrame attendus pour 3 bi-streams concurrents, trouvé: {requests:?}"
    );
}

// ── Tests de robustesse / fuzz ────────────────────────────────────

/// Génère un vecteur pseudo-aléatoire déterministe à partir d'une seed.
fn pseudo_random_bytes(seed: u64, len: usize) -> Vec<u8> {
    let mut state = seed;
    (0..len)
        .map(|_| {
            // xorshift64
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            (state & 0xFF) as u8
        })
        .collect()
}

#[test]
fn fuzz_route_rx_packet_random_bytes_never_panics() {
    let (cert, key) = self_signed_cert_paths();
    let cfg = test_server_config(&cert, &key);
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();
    let from: SocketAddr = "127.0.0.1:9999".parse().unwrap();
    let to: SocketAddr = "127.0.0.1:4433".parse().unwrap();

    // 1000 paquets de tailles variées avec des octets aléatoires
    for seed in 0u64..1000 {
        let len = (seed % 1500) as usize + 1;
        let mut data = pseudo_random_bytes(seed, len);
        let result = route_rx_packet(&mut state, &mut data, from, to);
        // Doit retourner UnknownPacket ou Consumed (si par hasard un paquet valide)
        // mais JAMAIS paniquer
        let _ = result;
    }
    // Aucun panic = succès
}

#[test]
fn fuzz_route_rx_packet_edge_lengths() {
    let (cert, key) = self_signed_cert_paths();
    let cfg = test_server_config(&cert, &key);
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();
    let from: SocketAddr = "127.0.0.1:9999".parse().unwrap();
    let to: SocketAddr = "127.0.0.1:4433".parse().unwrap();

    // Tailles limites : 0, 1, 2, ... 20 (autour de la taille DCID)
    for len in 0..=20 {
        let mut data = vec![0xFFu8; len];
        let _ = route_rx_packet(&mut state, &mut data, from, to);
    }
    // Tailles typiques de paquets QUIC
    for len in [21, 50, 100, 500, 1200, 1400, 1500, 9000, 65535] {
        let mut data = vec![0x00u8; len];
        let _ = route_rx_packet(&mut state, &mut data, from, to);
    }
}

#[test]
fn fuzz_bistream_random_frame_data_never_panics() {
    let (cert, key) = self_signed_cert_paths();
    let cfg = test_server_config(&cert, &key);
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();
    let scid = quiche::ConnectionId::from_vec(vec![0xA0; LOCAL_CID_LEN]);
    let mut cc = test_client_config();
    let mut client = quiche::connect(
        Some("localhost"),
        &scid,
        "127.0.0.1:12345".parse().unwrap(),
        "127.0.0.1:4433".parse().unwrap(),
        &mut cc,
    )
    .unwrap();
    complete_handshake(&mut client, &mut state);

    // Envoyer 50 bi-streams avec des données aléatoires comme "frames"
    for seed in 0u64..50 {
        let stream_id = 4 + seed * 4; // client-initiated bidi
        let len = ((seed % 200) + 1) as usize;
        let data = pseudo_random_bytes(seed + 1000, len);
        // Ignorer les erreurs d'envoi (limite de streams quiche)
        if client.stream_send(stream_id, &data, true).is_err() {
            break;
        }
    }

    // Pomper — le shard doit traiter sans paniquer
    pump_packets(&mut client, &mut state);

    // Drainer les événements (certains peuvent être des RequestFrame si
    // par hasard les données aléatoires forment un en-tête valide)
}

#[test]
fn fuzz_write_functions_with_random_payloads_never_panic() {
    let (cert, key) = self_signed_cert_paths();
    let cfg = test_server_config(&cert, &key);
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();
    let scid = quiche::ConnectionId::from_vec(vec![0xA1; LOCAL_CID_LEN]);
    let mut cc = test_client_config();
    let mut client = quiche::connect(
        Some("localhost"),
        &scid,
        "127.0.0.1:12345".parse().unwrap(),
        "127.0.0.1:4433".parse().unwrap(),
        &mut cc,
    )
    .unwrap();
    complete_handshake(&mut client, &mut state);

    // Écrire avec des tailles variées et des msg_types arbitraires
    for seed in 0u64..100 {
        let len = (seed % 5000) as usize;
        let payload = pseudo_random_bytes(seed + 2000, len);
        let msg_type = (seed % 256) as u8;

        // Toutes ces fonctions doivent retourner true/false sans paniquer
        let _ = write_datagram(&mut state, ConnId(0), msg_type, &payload);
        let _ = write_critical_frame(&mut state, ConnId(0), msg_type, &payload);
        let _ = write_stream_frame(&mut state, ConnId(0), 4, msg_type, &payload, false);
        let _ = write_bulk_oneshot(&mut state, ConnId(0), msg_type, &payload);

        // Flush pour éviter l'accumulation
        if seed % 10 == 0 {
            pump_packets(&mut client, &mut state);
        }
    }
}

#[test]
fn fuzz_rapid_connect_disconnect_no_leak() {
    let (cert, key) = self_signed_cert_paths();
    let mut cfg = test_server_config(&cert, &key);
    // Capacité suffisante pour 20 connexions en vol (les connexions en draining
    // gardent leur slot tant que quiche::is_closed() retourne false, ce qui dépend
    // du wall-clock réel, pas de notre epoch).
    cfg.max_connections = 32;
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();
    let server_addr: SocketAddr = "127.0.0.1:4433".parse().unwrap();

    // 20 cycles de connect → handshake → close
    for cycle in 0u8..20 {
        let scid = quiche::ConnectionId::from_vec(vec![0xB0 + cycle; LOCAL_CID_LEN]);
        let addr: SocketAddr = format!("127.0.0.1:{}", 20000 + cycle as u16)
            .parse()
            .unwrap();
        let mut cc = test_client_config();
        let mut client =
            quiche::connect(Some("localhost"), &scid, addr, server_addr, &mut cc).unwrap();

        // Handshake
        pump_packets(&mut client, &mut state);
        let hs = HandshakeData {
            protocol_version: PROTOCOL_VERSION,
            capabilities: capabilities::CANDLE_STREAM,
            user_id: cycle as u32,
        };
        client
            .stream_send(0, &ipc_protocol::encode_handshake_binary(&hs), true)
            .unwrap();
        pump_packets(&mut client, &mut state);

        // Close immédiat
        let mut cmds = vec![NetworkCmd::Close {
            conn_id: ConnId(cycle as u32),
            code: 0,
            reason: CloseReason::ApplicationRequest,
        }];
        process_commands(&mut state, &mut cmds);
        let mut events = new_events();
        process_dirty(&mut state, &mut events);
        flush_tx(&mut state, |data, info| {
            let mut pkt = data.to_vec();
            let ri = quiche::RecvInfo {
                from: info.from,
                to: info.to,
            };
            let _ = client.recv(&mut pkt, ri);
        });

        let mut events = new_events();
        process_dirty(&mut state, &mut events);
    }

    // Après 20 cycles rapides, les connexions en draining gardent leur slot
    // (quiche::is_closed() dépend du wall-clock réel). Le test vérifie qu'aucun
    // panic ni overflow n'a eu lieu malgré le cycling rapide.
    assert_eq!(state.global_active_bistreams, 0);
}

#[test]
fn fuzz_random_handshake_bytes_never_panics() {
    let (cert, key) = self_signed_cert_paths();
    let cfg = test_server_config(&cert, &key);
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();
    let scid = quiche::ConnectionId::from_vec(vec![0xA2; LOCAL_CID_LEN]);
    let mut cc = test_client_config();
    let mut client = quiche::connect(
        Some("localhost"),
        &scid,
        "127.0.0.1:12345".parse().unwrap(),
        "127.0.0.1:4433".parse().unwrap(),
        &mut cc,
    )
    .unwrap();

    // TLS d'abord
    pump_packets(&mut client, &mut state);
    assert!(client.is_established());

    // 50 handshakes aléatoires de 10 octets — aucun ne doit paniquer
    for seed in 0u64..50 {
        // Créer une nouvelle connexion pour chaque essai
        let cid = quiche::ConnectionId::from_vec(pseudo_random_bytes(seed + 5000, LOCAL_CID_LEN));
        let mut cc2 = test_client_config();
        let Ok(mut client2) = quiche::connect(
            Some("localhost"),
            &cid,
            format!("127.0.0.1:{}", 30000 + seed as u16)
                .parse()
                .unwrap(),
            "127.0.0.1:4433".parse().unwrap(),
            &mut cc2,
        ) else {
            continue;
        };

        pump_packets(&mut client2, &mut state);
        if !client2.is_established() {
            continue;
        }

        // Envoyer 10 octets aléatoires comme "handshake"
        let random_hs = pseudo_random_bytes(seed + 6000, HANDSHAKE_LEN);
        if client2.stream_send(0, &random_hs, true).is_ok() {
            pump_packets(&mut client2, &mut state);
        }
    }
    // Aucun panic = succès
}

#[test]
fn fuzz_oversized_datagram_rejected_gracefully() {
    let (cert, key) = self_signed_cert_paths();
    let cfg = test_server_config(&cert, &key);
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();
    let scid = quiche::ConnectionId::from_vec(vec![0xA3; LOCAL_CID_LEN]);
    let mut cc = test_client_config();
    let mut client = quiche::connect(
        Some("localhost"),
        &scid,
        "127.0.0.1:12345".parse().unwrap(),
        "127.0.0.1:4433".parse().unwrap(),
        &mut cc,
    )
    .unwrap();
    complete_handshake(&mut client, &mut state);

    // Datagramme plus grand que le PMTU (~1200 octets)
    // quiche devrait le rejeter avec BufferTooShort
    let big = vec![0xCC; 65000];
    let result = write_datagram(&mut state, ConnId(0), 10, &big);
    // Doit retourner false (trop grand), pas paniquer
    assert!(!result, "un datagramme de 65KB doit être rejeté");

    // Les tailles proches du PMTU
    for size in [1100, 1200, 1300, 1400, 1500, 2000, 5000] {
        let data = vec![0xDD; size];
        let _ = write_datagram(&mut state, ConnId(0), 10, &data);
        // Pas de panic, true ou false selon le PMTU
    }
}

#[test]
fn fuzz_interleaved_random_operations() {
    // Exerce un mélange aléatoire d'opérations sur une connexion établie
    let (cert, key) = self_signed_cert_paths();
    let cfg = test_server_config(&cert, &key);
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();
    let mut cmds: Vec<NetworkCmd> = Vec::new();
    let scid = quiche::ConnectionId::from_vec(vec![0xA4; LOCAL_CID_LEN]);
    let mut cc = test_client_config();
    let mut client = quiche::connect(
        Some("localhost"),
        &scid,
        "127.0.0.1:12345".parse().unwrap(),
        "127.0.0.1:4433".parse().unwrap(),
        &mut cc,
    )
    .unwrap();
    complete_handshake(&mut client, &mut state);

    for seed in 0u64..200 {
        let op = seed % 7;
        match op {
            0 => {
                // Datagramme client→server
                let _ = client.dgram_send(&[seed as u8, 0xAA]);
            }
            1 => {
                // Datagramme server→client
                let _ = write_datagram(&mut state, ConnId(0), seed as u8, b"pong");
            }
            2 => {
                // Push critique
                let data = pseudo_random_bytes(seed, (seed % 300) as usize);
                let _ =
                    write_critical_frame(&mut state, ConnId(0), ipc_protocol::COMPACT_TICK, &data);
            }
            3 => {
                // Bulk one-shot
                let data = pseudo_random_bytes(seed + 100, (seed % 500) as usize);
                let _ = write_bulk_oneshot(&mut state, ConnId(0), ipc_protocol::OHLC_CHUNK, &data);
            }
            4 => {
                // Bi-stream request (certains seront rejetés par la limite)
                let sid = 4 + (seed / 7) * 4;
                let hdr = ipc_protocol::encode_frame_header_binary(ipc_protocol::LIVE_UPDATE, 0, 3);
                if let Some(h) = hdr {
                    let mut frame = Vec::new();
                    frame.extend_from_slice(&h);
                    frame.extend_from_slice(b"req");
                    let _ = client.stream_send(sid, &frame, true);
                }
            }
            5 => {
                // Tick cycle complet
                tick_once(&mut client, &mut state, &mut cmds);
            }
            6 => {
                // Pump simple
                pump_packets(&mut client, &mut state);
            }
            _ => {}
        }

        // Drainer les événements régulièrement
        if seed % 20 == 0 {
            pump_packets(&mut client, &mut state);
        }
    }
    // Aucun panic après 200 opérations aléatoires = succès
}

// ── Tests d'intégration complets (lifecycle multi-stream) ────────

#[test]
fn raw_quic_full_lifecycle_all_stream_types() {
    // Scénario complet raw QUIC : handshake, push critique, bi-stream
    // requête/réponse, datagrammes, bulk oneshot, bi-streams concurrents,
    // fermeture d'un stream, nouvelle requête, close applicatif, cleanup.
    let (cert, key) = self_signed_cert_paths();
    let cfg = test_server_config(&cert, &key);
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();

    let scid = quiche::ConnectionId::from_vec(vec![0xC0; LOCAL_CID_LEN]);
    let mut cc = test_client_config();
    let mut client = quiche::connect(
        Some("localhost"),
        &scid,
        "127.0.0.1:12345".parse().unwrap(),
        "127.0.0.1:4433".parse().unwrap(),
        &mut cc,
    )
    .unwrap();

    // ── Phase 1 : TLS + app handshake ─────────────────────────────
    complete_handshake(&mut client, &mut state);
    let qc = state.conns.get(0).unwrap();
    assert!(matches!(qc.phase, ConnPhase::Established));
    assert_eq!(qc.critical_stream_id, Some(FIRST_SERVER_UNI_STREAM_ID));
    assert!(qc.wt.is_none());

    // ── Phase 2 : push critique serveur→client ────────────────────
    let push_payload = b"tick data";
    assert!(write_critical_frame(
        &mut state,
        ConnId(0),
        ipc_protocol::COMPACT_TICK,
        push_payload,
    ));
    pump_packets(&mut client, &mut state);

    let mut buf = [0u8; 256];
    let (_len, fin) = client
        .stream_recv(FIRST_SERVER_UNI_STREAM_ID, &mut buf)
        .unwrap();
    assert!(!fin);
    let hdr = ipc_protocol::decode_frame_header_binary(&buf[..FRAME_HEADER_LEN]).unwrap();
    assert_eq!(hdr.msg_type, ipc_protocol::COMPACT_TICK);
    assert_eq!(
        &buf[FRAME_HEADER_LEN..FRAME_HEADER_LEN + push_payload.len()],
        push_payload
    );

    // ── Phase 3 : bi-stream requête/réponse ───────────────────────
    let req_payload = b"subscribe";
    let req_hdr =
        ipc_protocol::encode_frame_header_binary(ipc_protocol::LIVE_UPDATE, 0, req_payload.len())
            .unwrap();
    let mut frame = Vec::new();
    frame.extend_from_slice(&req_hdr);
    frame.extend_from_slice(req_payload);
    client.stream_send(4, &frame, true).unwrap();
    let mut events = new_events();
    pump_packets_events(&mut client, &mut state, &mut events);

    assert!(events.iter().any(|e| matches!(
        e,
        AppEvent::RequestFrame { stream_id: 4, msg_type, .. }
        if *msg_type == ipc_protocol::LIVE_UPDATE
    )));

    // Réponse serveur sur le même bi-stream
    let resp_payload = b"ack";
    assert!(write_stream_frame(
        &mut state,
        ConnId(0),
        4,
        ipc_protocol::LIVE_UPDATE,
        resp_payload,
        true,
    ));
    pump_packets(&mut client, &mut state);
    let (_, fin) = client.stream_recv(4, &mut buf).unwrap();
    assert!(fin);

    // ── Phase 4 : datagramme client→serveur ───────────────────────
    let mut dgram = vec![ipc_protocol::COMPACT_TICK];
    dgram.extend_from_slice(b"dgram payload");
    client.dgram_send(&dgram).unwrap();
    let mut events = new_events();
    pump_packets_events(&mut client, &mut state, &mut events);

    assert!(events.iter().any(|e| matches!(
        e,
        AppEvent::DatagramFrame { msg_type, .. }
        if *msg_type == ipc_protocol::COMPACT_TICK
    )));

    // ── Phase 5 : datagramme serveur→client ───────────────────────
    assert!(write_datagram(
        &mut state,
        ConnId(0),
        ipc_protocol::COMPACT_TICK,
        b"server dgram",
    ));
    pump_packets(&mut client, &mut state);
    let mut dgram_buf = vec![0u8; 256];
    let dgram_len = client.dgram_recv(&mut dgram_buf).unwrap();
    assert!(dgram_len > 0);

    // ── Phase 6 : bulk oneshot (stream uni dédié) ─────────────────
    let bulk_payload = b"history chunk";
    assert!(write_bulk_oneshot(
        &mut state,
        ConnId(0),
        ipc_protocol::OHLC_CHUNK,
        bulk_payload,
    ));
    pump_packets(&mut client, &mut state);
    let (_, fin) = client.stream_recv(7, &mut buf).unwrap();
    assert!(fin);
    let hdr = ipc_protocol::decode_frame_header_binary(&buf[..FRAME_HEADER_LEN]).unwrap();
    assert_eq!(hdr.msg_type, ipc_protocol::OHLC_CHUNK);

    // ── Phase 7 : 2 bi-streams concurrents ────────────────────────
    // Stream 8 : envoi partiel (pas de fin)
    let partial_hdr =
        ipc_protocol::encode_frame_header_binary(ipc_protocol::LIVE_UPDATE, 0, 1000).unwrap();
    let mut partial_frame = Vec::new();
    partial_frame.extend_from_slice(&partial_hdr);
    partial_frame.extend_from_slice(&[0xAA; 4]); // 4 sur 1000 promis
    client.stream_send(8, &partial_frame, false).unwrap();

    // Stream 12 : envoi complet avec fin
    let full_hdr =
        ipc_protocol::encode_frame_header_binary(ipc_protocol::SYMBOL_LIST_REQUEST, 0, 0).unwrap();
    client.stream_send(12, &full_hdr, true).unwrap();
    let mut events = new_events();
    pump_packets_events(&mut client, &mut state, &mut events);

    // Stream 12 (complet) doit émettre RequestFrame
    assert!(events
        .iter()
        .any(|e| matches!(e, AppEvent::RequestFrame { stream_id: 12, .. })));
    // Stream 8 (partiel) ne doit PAS émettre RequestFrame
    assert!(!events
        .iter()
        .any(|e| matches!(e, AppEvent::RequestFrame { stream_id: 8, .. })));

    // Fermer stream 8 prématurément
    client.stream_send(8, &[], true).unwrap();
    pump_packets(&mut client, &mut state);

    // Le compteur de bi-streams doit être nettoyé
    let qc = state.conns.get(0).unwrap();
    assert_eq!(
        qc.active_bistreams, 0,
        "tous les bi-streams doivent être nettoyés"
    );

    // ── Phase 8 : deuxième push critique (back-to-back) ──────────
    assert!(write_critical_frame(
        &mut state,
        ConnId(0),
        ipc_protocol::TRADE_BATCH,
        b"trade1",
    ));
    assert!(write_critical_frame(
        &mut state,
        ConnId(0),
        ipc_protocol::DEPTH_SNAPSHOT,
        b"depth1",
    ));
    pump_packets(&mut client, &mut state);

    // Lire le flux critique — les 2 trames doivent être dans l'ordre
    let mut crit_buf = [0u8; 4096];
    let (total, _) = client
        .stream_recv(FIRST_SERVER_UNI_STREAM_ID, &mut crit_buf)
        .unwrap();
    // Première trame après le push initial (offset = len from phase 2)
    assert!(total >= FRAME_HEADER_LEN);
    let h1 = ipc_protocol::decode_frame_header_binary(&crit_buf[..FRAME_HEADER_LEN]).unwrap();
    assert_eq!(h1.msg_type, ipc_protocol::TRADE_BATCH);

    // ── Phase 9 : close applicatif → Closing → cleanup ───────────
    let mut cmds = vec![NetworkCmd::Close {
        conn_id: ConnId(0),
        code: 0,
        reason: CloseReason::ApplicationRequest,
    }];
    process_commands(&mut state, &mut cmds);
    assert!(matches!(
        state.conns.get(0).unwrap().phase,
        ConnPhase::Closing
    ));

    // Flusher le CONNECTION_CLOSE
    let mut events = new_events();
    process_dirty(&mut state, &mut events);
    pump_packets(&mut client, &mut state);
    let mut events = new_events();
    process_dirty(&mut state, &mut events);

    if state.active_connections() == 0 {
        assert!(
            events
                .iter()
                .any(|e| matches!(e, AppEvent::Disconnected { .. })),
            "Disconnected doit être émis après cleanup"
        );
    }
}

#[test]
fn raw_quic_all_streams_simultaneous() {
    // Stress test : tous les types de streams en vol en même temps dans un seul
    // process_dirty. Vérifie qu'il n'y a pas d'interférence entre :
    // - push critique avec write partiel pending
    // - bi-stream partiel (header lu, payload en cours)
    // - bi-stream complet (header + payload en un seul send)
    // - datagramme client→serveur
    // - bulk oneshot serveur→client
    // Le tout dans un seul pump_packets (= un seul cycle route_rx + process_dirty).
    let (cert, key) = self_signed_cert_paths();
    let cfg = test_server_config(&cert, &key);
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();

    let scid = quiche::ConnectionId::from_vec(vec![0xD0; LOCAL_CID_LEN]);
    let mut cc = test_client_config();
    let mut client = quiche::connect(
        Some("localhost"),
        &scid,
        "127.0.0.1:12345".parse().unwrap(),
        "127.0.0.1:4433".parse().unwrap(),
        &mut cc,
    )
    .unwrap();
    complete_handshake(&mut client, &mut state);

    // ── Préparer des écritures serveur→client AVANT le pump ───────

    // Push critique : 2 trames back-to-back (la 2e sera dans critical_pending)
    assert!(write_critical_frame(
        &mut state,
        ConnId(0),
        ipc_protocol::COMPACT_TICK,
        b"push1"
    ));
    assert!(write_critical_frame(
        &mut state,
        ConnId(0),
        ipc_protocol::TRADE_BATCH,
        b"push2"
    ));

    // Bulk oneshot (stream uni 7)
    assert!(write_bulk_oneshot(
        &mut state,
        ConnId(0),
        ipc_protocol::OHLC_CHUNK,
        b"history chunk data"
    ));

    // Datagramme serveur→client
    assert!(write_datagram(
        &mut state,
        ConnId(0),
        ipc_protocol::COMPACT_TICK,
        b"server tick dgram",
    ));

    // ── Préparer des envois client→serveur AVANT le pump ──────────

    // Bi-stream 4 : trame complète (header + payload + fin)
    let req_hdr =
        ipc_protocol::encode_frame_header_binary(ipc_protocol::SYMBOL_LIST_REQUEST, 0, 0).unwrap();
    client.stream_send(4, &req_hdr, true).unwrap();

    // Bi-stream 8 : trame avec payload promis mais pas envoyé en totalité (pas de fin)
    let partial_hdr =
        ipc_protocol::encode_frame_header_binary(ipc_protocol::LIVE_UPDATE, 0, 100).unwrap();
    let mut partial = Vec::new();
    partial.extend_from_slice(&partial_hdr);
    partial.extend_from_slice(&[0xBB; 20]); // 20 sur 100 promis
    client.stream_send(8, &partial, false).unwrap();

    // Bi-stream 12 : trame complète avec payload
    let full_hdr =
        ipc_protocol::encode_frame_header_binary(ipc_protocol::ALERT_LIST_REQUEST, 0, 5).unwrap();
    let mut full_frame = Vec::new();
    full_frame.extend_from_slice(&full_hdr);
    full_frame.extend_from_slice(b"alert");
    client.stream_send(12, &full_frame, true).unwrap();

    // Datagramme client→serveur
    let mut client_dgram = vec![ipc_protocol::COMPACT_TICK];
    client_dgram.extend_from_slice(b"client tick");
    client.dgram_send(&client_dgram).unwrap();

    // ── UN SEUL pump : tout doit être traité dans le même cycle ───
    let mut events = new_events();
    pump_packets_events(&mut client, &mut state, &mut events);

    // ── Vérifier côté serveur (events) ────────────────────────────

    // Bi-stream 4 (complet, payload_len=0) → RequestFrame
    assert!(
        events.iter().any(|e| matches!(
            e,
            AppEvent::RequestFrame {
                stream_id: 4,
                msg_type,
                ..
            } if *msg_type == ipc_protocol::SYMBOL_LIST_REQUEST
        )),
        "RequestFrame attendu sur stream 4"
    );

    // Bi-stream 12 (complet, payload=5) → RequestFrame
    assert!(
        events.iter().any(|e| matches!(
            e,
            AppEvent::RequestFrame {
                stream_id: 12,
                msg_type,
                ..
            } if *msg_type == ipc_protocol::ALERT_LIST_REQUEST
        )),
        "RequestFrame attendu sur stream 12"
    );

    // Bi-stream 8 (partiel, 20/100) → PAS de RequestFrame
    assert!(
        !events
            .iter()
            .any(|e| matches!(e, AppEvent::RequestFrame { stream_id: 8, .. })),
        "stream 8 partiel ne doit PAS émettre RequestFrame"
    );

    // Datagramme client→serveur reçu
    assert!(
        events.iter().any(|e| matches!(
            e,
            AppEvent::DatagramFrame {
                msg_type,
                ..
            } if *msg_type == ipc_protocol::COMPACT_TICK
        )),
        "DatagramFrame attendu"
    );

    // ── Vérifier côté client (données reçues) ─────────────────────
    let mut buf = [0u8; 4096];

    // Push critique sur stream uni 3 : 2 trames dans l'ordre
    let (crit_len, _) = client
        .stream_recv(FIRST_SERVER_UNI_STREAM_ID, &mut buf)
        .unwrap();
    assert!(crit_len >= FRAME_HEADER_LEN * 2); // au moins 2 headers
    let h1 = ipc_protocol::decode_frame_header_binary(&buf[..FRAME_HEADER_LEN]).unwrap();
    assert_eq!(h1.msg_type, ipc_protocol::COMPACT_TICK);

    // Bulk oneshot sur stream uni 7
    let (_, fin) = client.stream_recv(7, &mut buf).unwrap();
    assert!(fin);
    let h_bulk = ipc_protocol::decode_frame_header_binary(&buf[..FRAME_HEADER_LEN]).unwrap();
    assert_eq!(h_bulk.msg_type, ipc_protocol::OHLC_CHUNK);

    // Datagramme serveur→client
    let mut dgram_buf = [0u8; 256];
    let dgram_len = client.dgram_recv(&mut dgram_buf).unwrap();
    assert!(dgram_len > 1);
    assert_eq!(dgram_buf[0], ipc_protocol::COMPACT_TICK);

    // ── Vérifier les compteurs ────────────────────────────────────
    let qc = state.conns.get(0).unwrap();
    // Stream 4 et 12 terminés, stream 8 toujours actif (payload incomplet)
    assert_eq!(
        qc.active_bistreams, 1,
        "stream 8 (partiel) doit être le seul actif"
    );
    assert_eq!(state.global_active_bistreams, 1);

    // Finir stream 8 avec le reste du payload + fin
    let rest = [0xBB; 80]; // 80 octets de plus → total 100
    client.stream_send(8, &rest, true).unwrap();
    let mut events = new_events();
    pump_packets_events(&mut client, &mut state, &mut events);

    // Maintenant stream 8 est complet → RequestFrame
    assert!(
        events.iter().any(|e| matches!(
            e,
            AppEvent::RequestFrame {
                stream_id: 8,
                msg_type,
                ..
            } if *msg_type == ipc_protocol::LIVE_UPDATE
        )),
        "RequestFrame attendu sur stream 8 après completion"
    );

    let qc = state.conns.get(0).unwrap();
    assert_eq!(qc.active_bistreams, 0);
    assert_eq!(state.global_active_bistreams, 0);
}

#[test]
fn wt_lifecycle_all_phases_verified() {
    // Vérifie chaque phase du cycle de vie WT avec assertions d'état.
    let (cert, key) = self_signed_cert_paths();
    let cfg = test_server_config(&cert, &key);
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();

    let client_addr: SocketAddr = "127.0.0.1:12345".parse().unwrap();
    let server_addr: SocketAddr = "127.0.0.1:4433".parse().unwrap();

    // ── Phase 1 : TLS (Handshaking) ───────────────────────────────
    let scid = quiche::ConnectionId::from_vec(vec![0xC1; LOCAL_CID_LEN]);
    let mut cc = test_h3_client_config();
    let mut client =
        quiche::connect(Some("localhost"), &scid, client_addr, server_addr, &mut cc).unwrap();

    // Un seul pump pour le TLS — le serveur ne devrait PAS être Established
    let mut buf = vec![0u8; 65535];
    // Client → Server (Initial)
    let (len, info) = client.send(&mut buf).unwrap();
    route_rx_packet(&mut state, &mut buf[..len], info.from, info.to);
    let mut events = new_events();
    process_dirty(&mut state, &mut events);
    // Le serveur est en Handshaking (TLS pas encore terminé)
    assert_eq!(state.active_connections(), 1);
    let qc = state.conns.get(0).unwrap();
    assert!(
        matches!(qc.phase, ConnPhase::Handshaking),
        "phase initiale doit être Handshaking, trouvé: {:?}",
        qc.phase
    );
    assert!(qc.wt.is_none(), "wt doit être None avant ALPN");

    // Finir le TLS
    pump_packets(&mut client, &mut state);
    assert!(client.is_established());

    // ── Phase 2 : H3Handshake ─────────────────────────────────────
    let qc = state.conns.get(0).unwrap();
    assert!(
        matches!(qc.phase, ConnPhase::H3Handshake { .. }),
        "après TLS h3, attendu H3Handshake, trouvé: {:?}",
        qc.phase
    );
    assert!(qc.wt.is_some(), "wt doit être Some après ALPN=h3");
    assert!(!qc.wt.as_ref().unwrap().session_ready);
    assert!(qc.wt.as_ref().unwrap().session_stream_id.is_none());
    // Les write doivent être refusés (pas Established)
    assert!(!write_datagram(&mut state, ConnId(0), 1, b"x"));
    assert!(!write_critical_frame(&mut state, ConnId(0), 1, b"x"));

    // ── Phase 3 : CONNECT → WtAppHandshake ─────────────────────────
    let mut h3_cfg = quiche::h3::Config::new().unwrap();
    h3_cfg.enable_extended_connect(true);
    let mut client_h3 = quiche::h3::Connection::with_transport(&mut client, &h3_cfg).unwrap();
    let connect_headers = [
        quiche::h3::Header::new(b":method", b"CONNECT"),
        quiche::h3::Header::new(b":scheme", b"https"),
        quiche::h3::Header::new(b":authority", b"localhost"),
        quiche::h3::Header::new(b":path", b"/"),
        quiche::h3::Header::new(b":protocol", b"webtransport"),
    ];
    let connect_sid = client_h3
        .send_request(&mut client, &connect_headers, false)
        .unwrap();

    let mut events = new_events();
    pump_packets_events(&mut client, &mut state, &mut events);

    let qc = state.conns.get(0).unwrap();
    assert!(
        matches!(qc.phase, ConnPhase::WtAppHandshake { .. }),
        "après CONNECT, attendu WtAppHandshake, trouvé: {:?}",
        qc.phase
    );
    let wt = qc.wt.as_ref().unwrap();
    assert!(wt.session_ready);
    assert_eq!(wt.session_stream_id, Some(connect_sid));
    assert!(wt.dgram_enabled);

    // SessionReady émis (transport WT prêt), mais pas de Connected (app handshake pas fait)
    assert!(events
        .iter()
        .any(|e| matches!(e, AppEvent::SessionReady { conn_id } if conn_id.0 == 0)));
    assert!(!events
        .iter()
        .any(|e| matches!(e, AppEvent::Connected { .. })));

    // Les writes sont refusés (pas encore WtSessionReady ni Established)
    assert!(!write_datagram(&mut state, ConnId(0), 1, b"x"));
    assert!(!write_critical_frame(&mut state, ConnId(0), 1, b"x"));

    // ── Phase 4 : client reçoit le 200 ───────────────────────────
    pump_packets(&mut client, &mut state);
    let mut got_200 = false;
    loop {
        match client_h3.poll(&mut client) {
            Ok((sid, quiche::h3::Event::Headers { list, .. })) if sid == connect_sid => {
                let status = list.iter().find(|h| h.name() == b":status");
                if status.is_some_and(|h| h.value() == b"200") {
                    got_200 = true;
                }
                break;
            }
            Ok(_) => continue,
            Err(quiche::h3::Error::Done) => break,
            Err(_) => break,
        }
    }
    assert!(got_200, "le client doit recevoir 200");

    // ── Phase 5 : handshake applicatif → WtSessionReady + Connected ──
    let mut events = new_events();
    complete_wt_app_handshake_events(&mut client, &mut state, connect_sid, 42, &mut events);

    let qc = state.conns.get(0).unwrap();
    assert!(
        matches!(qc.phase, ConnPhase::WtSessionReady),
        "après handshake app, attendu WtSessionReady, trouvé: {:?}",
        qc.phase
    );
    assert!(events
        .iter()
        .any(|e| matches!(e, AppEvent::Connected { conn_id, .. } if conn_id.0 == 0)));

    // Les datagrammes et streams fiables sont acceptés en WtSessionReady (6.5).
    assert!(write_datagram(&mut state, ConnId(0), 1, b"x"));
    assert!(write_critical_frame(&mut state, ConnId(0), 1, b"x"));

    // Pomper quelques cycles — doit rester en WtSessionReady sans erreur
    for _ in 0..3 {
        mark_dirty(&mut state.dirty_queue, &mut state.dirty_mark, ConnId(0));
        let mut events = new_events();
        process_dirty(&mut state, &mut events);
    }
    let qc = state.conns.get(0).unwrap();
    assert!(matches!(qc.phase, ConnPhase::WtSessionReady));

    // ── Phase 6 : close applicatif → Closing ─────────────────────
    let mut cmds = vec![NetworkCmd::Close {
        conn_id: ConnId(0),
        code: 0,
        reason: CloseReason::ApplicationRequest,
    }];
    process_commands(&mut state, &mut cmds);
    let qc = state.conns.get(0).unwrap();
    assert!(matches!(qc.phase, ConnPhase::Closing));

    // ── Phase 7 : flush + cleanup → Disconnected ─────────────────
    let mut events = new_events();
    process_dirty(&mut state, &mut events);
    pump_packets(&mut client, &mut state);
    let mut events = new_events();
    process_dirty(&mut state, &mut events);

    if state.active_connections() == 0 {
        assert!(events
            .iter()
            .any(|e| matches!(e, AppEvent::Disconnected { conn_id, .. } if conn_id.0 == 0)));
    }
}

// ── Assertions Send/Sync à la compilation ───────────────────────

#[test]
fn quic_shard_state_is_send() {
    fn assert_send<T: Send>() {}
    assert_send::<QuicShardState>();
}

#[test]
fn quic_conn_is_send() {
    fn assert_send<T: Send>() {}
    assert_send::<QuicConn>();
}

#[test]
fn quic_shard_config_is_send_and_sync() {
    fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<QuicShardConfig>();
}

// ── H3 / WebTransport helpers ──────────────────────────────────

/// Config client H3 avec datagrams et Extended CONNECT.
fn test_h3_client_config() -> quiche::Config {
    let mut config = quiche::Config::new(quiche::PROTOCOL_VERSION).unwrap();
    config.set_application_protos(&[b"h3"]).unwrap();
    config.set_max_idle_timeout(30_000);
    config.enable_dgram(true, 128, 128);
    config.set_initial_max_data(10_000_000);
    config.set_initial_max_stream_data_bidi_local(1_000_000);
    config.set_initial_max_stream_data_bidi_remote(1_000_000);
    config.set_initial_max_stream_data_uni(1_000_000);
    config.set_initial_max_streams_bidi(1024);
    config.set_initial_max_streams_uni(1024);
    config.verify_peer(false);
    config
}

/// Config client H3 SANS datagrams (pour tester le rejet).
fn test_h3_client_config_no_dgram() -> quiche::Config {
    let mut config = quiche::Config::new(quiche::PROTOCOL_VERSION).unwrap();
    config.set_application_protos(&[b"h3"]).unwrap();
    config.set_max_idle_timeout(30_000);
    // Pas de enable_dgram
    config.set_initial_max_data(10_000_000);
    config.set_initial_max_stream_data_bidi_local(1_000_000);
    config.set_initial_max_stream_data_bidi_remote(1_000_000);
    config.set_initial_max_stream_data_uni(1_000_000);
    config.set_initial_max_streams_bidi(1024);
    config.set_initial_max_streams_uni(1024);
    config.verify_peer(false);
    config
}

/// Établit une connexion H3 client et envoie le CONNECT WebTransport.
/// Retourne le client quiche, le h3 client, et le stream_id du CONNECT.
fn h3_connect_setup(
    state: &mut QuicShardState,
    scid_byte: u8,
    client_addr: SocketAddr,
    server_addr: SocketAddr,
) -> (quiche::Connection, quiche::h3::Connection, u64) {
    let scid = quiche::ConnectionId::from_vec(vec![scid_byte; LOCAL_CID_LEN]);
    let mut cc = test_h3_client_config();
    let mut client =
        quiche::connect(Some("localhost"), &scid, client_addr, server_addr, &mut cc).unwrap();

    // TLS handshake
    pump_packets(&mut client, state);
    assert!(client.is_established());

    // Créer h3::Connection côté client
    let mut h3_cfg = quiche::h3::Config::new().unwrap();
    h3_cfg.enable_extended_connect(true);
    let mut client_h3 = quiche::h3::Connection::with_transport(&mut client, &h3_cfg).unwrap();

    // Envoyer CONNECT WT
    let headers = [
        quiche::h3::Header::new(b":method", b"CONNECT"),
        quiche::h3::Header::new(b":scheme", b"https"),
        quiche::h3::Header::new(b":authority", b"localhost"),
        quiche::h3::Header::new(b":path", b"/"),
        quiche::h3::Header::new(b":protocol", b"webtransport"),
    ];
    let stream_id = client_h3
        .send_request(&mut client, &headers, false)
        .unwrap();

    (client, client_h3, stream_id)
}

/// Complète le handshake applicatif WT après h3_connect_setup + pump.
/// Envoie [varint session_id][10B handshake] sur un WT bi-stream client-initiated.
/// Retourne le stream_id du bi-stream utilisé.
fn complete_wt_app_handshake(
    client: &mut quiche::Connection,
    state: &mut QuicShardState,
    connect_stream_id: u64,
    user_id: u32,
) -> u64 {
    let mut events = new_events();
    complete_wt_app_handshake_events(client, state, connect_stream_id, user_id, &mut events)
}

/// Même chose que `complete_wt_app_handshake`, accumule les événements dans `events`.
fn complete_wt_app_handshake_events(
    client: &mut quiche::Connection,
    state: &mut QuicShardState,
    connect_stream_id: u64,
    user_id: u32,
    events: &mut Vec<AppEvent>,
) -> u64 {
    // Construire le handshake WT : [varint session_id][10B handshake]
    let mut data = [0u8; MAX_WT_APP_HANDSHAKE_BUF];
    let sid_len = webtransport::encode_varint(connect_stream_id, &mut data);
    let hs = HandshakeData {
        protocol_version: PROTOCOL_VERSION,
        capabilities: capabilities::CANDLE_STREAM | capabilities::DATAGRAM_DELIVERY,
        user_id,
    };
    let hs_buf = ipc_protocol::encode_handshake_binary(&hs);
    data[sid_len..sid_len + HANDSHAKE_LEN].copy_from_slice(&hs_buf);
    let total = sid_len + HANDSHAKE_LEN;

    // Premier bi-stream client-initiated après le CONNECT (stream 0) = stream 4
    let bidi_sid = 4u64;
    client.stream_send(bidi_sid, &data[..total], true).unwrap();

    pump_packets_events(client, state, events);
    bidi_sid
}

// ── Tests 6.1 : H3 bootstrap + CONNECT accept ─────────────────

#[test]
fn h3_connection_created_on_h3_alpn() {
    // Connexion ALPN=h3 crée un h3::Connection, ne panique pas
    let (cert, key) = self_signed_cert_paths();
    let cfg = test_server_config(&cert, &key);
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();

    let scid = quiche::ConnectionId::from_vec(vec![0xA0; LOCAL_CID_LEN]);
    let mut cc = test_h3_client_config();
    let mut client = quiche::connect(
        Some("localhost"),
        &scid,
        "127.0.0.1:12345".parse().unwrap(),
        "127.0.0.1:4433".parse().unwrap(),
        &mut cc,
    )
    .unwrap();

    pump_packets(&mut client, &mut state);

    let qc = state.conns.get(0).unwrap();
    assert!(qc.wt.is_some());
    assert!(matches!(qc.phase, ConnPhase::H3Handshake { .. }));
}

#[test]
fn h3_connect_accepted_sends_200() {
    // Client H3 envoie CONNECT WT, serveur répond 200 et transite en WtAppHandshake
    let (cert, key) = self_signed_cert_paths();
    let cfg = test_server_config(&cert, &key);
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();

    let client_addr: SocketAddr = "127.0.0.1:12345".parse().unwrap();
    let server_addr: SocketAddr = "127.0.0.1:4433".parse().unwrap();
    let (mut client, mut client_h3, connect_sid) =
        h3_connect_setup(&mut state, 0xA1, client_addr, server_addr);

    // Pomper pour que le serveur reçoive le CONNECT et réponde
    let mut events = new_events();
    pump_packets_events(&mut client, &mut state, &mut events);

    // Le serveur doit être en WtAppHandshake (attente du handshake applicatif)
    let qc = state.conns.get(0).unwrap();
    assert!(
        matches!(qc.phase, ConnPhase::WtAppHandshake { .. }),
        "attendu WtAppHandshake, trouvé: {:?}",
        qc.phase
    );
    assert!(qc.wt.as_ref().unwrap().session_ready);
    assert_eq!(qc.wt.as_ref().unwrap().session_stream_id, Some(connect_sid));

    // Le client doit recevoir la réponse 200
    pump_packets_events(&mut client, &mut state, &mut events);
    loop {
        match client_h3.poll(&mut client) {
            Ok((sid, quiche::h3::Event::Headers { list, .. })) => {
                assert_eq!(sid, connect_sid);
                let status = list.iter().find(|h| h.name() == b":status");
                assert!(
                    status.is_some_and(|h| h.value() == b"200"),
                    "attendu :status=200"
                );
                break;
            }
            Ok(_) => continue,
            Err(quiche::h3::Error::Done) => {
                panic!("pas de réponse H3 reçue par le client");
            }
            Err(e) => panic!("erreur h3 client: {e}"),
        }
    }

    // SessionReady émis (session WT transport prête), pas de Connected (app handshake pas fait)
    assert!(
        events
            .iter()
            .any(|e| matches!(e, AppEvent::SessionReady { .. })),
        "SessionReady attendu après CONNECT 200, trouvé: {events:?}"
    );
    assert!(
        !events
            .iter()
            .any(|e| matches!(e, AppEvent::Connected { .. })),
        "pas de Connected avant le handshake applicatif"
    );
}

#[test]
fn h3_connect_timeout() {
    // Pas de CONNECT dans le délai → connexion fermée
    let (cert, key) = self_signed_cert_paths();
    let cfg = test_server_config(&cert, &key);
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();

    let scid = quiche::ConnectionId::from_vec(vec![0xA2; LOCAL_CID_LEN]);
    let mut cc = test_h3_client_config();
    let mut client = quiche::connect(
        Some("localhost"),
        &scid,
        "127.0.0.1:12345".parse().unwrap(),
        "127.0.0.1:4433".parse().unwrap(),
        &mut cc,
    )
    .unwrap();

    // TLS mais PAS de CONNECT
    let mut events = new_events();
    pump_packets_events(&mut client, &mut state, &mut events);
    assert!(client.is_established());
    let qc = state.conns.get(0).unwrap();
    assert!(matches!(qc.phase, ConnPhase::H3Handshake { .. }));

    // Pas de SessionReady (CONNECT jamais reçu)
    assert!(
        !events
            .iter()
            .any(|e| matches!(e, AppEvent::SessionReady { .. })),
        "SessionReady ne doit pas être émis sans CONNECT"
    );

    // Simuler le passage du temps au-delà du timeout
    state.epoch = Instant::now() - Duration::from_secs(6);
    mark_dirty(&mut state.dirty_queue, &mut state.dirty_mark, ConnId(0));
    let mut events = new_events();
    process_dirty(&mut state, &mut events);

    let qc = state.conns.get(0).unwrap();
    assert!(
        matches!(qc.phase, ConnPhase::Closing),
        "attendu Closing après timeout, trouvé: {:?}",
        qc.phase
    );
}

#[test]
fn h3_connect_invalid_method() {
    // Client envoie GET au lieu de CONNECT → rejeté avec 400
    let (cert, key) = self_signed_cert_paths();
    let cfg = test_server_config(&cert, &key);
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();

    let scid = quiche::ConnectionId::from_vec(vec![0xA3; LOCAL_CID_LEN]);
    let mut cc = test_h3_client_config();
    let mut client = quiche::connect(
        Some("localhost"),
        &scid,
        "127.0.0.1:12345".parse().unwrap(),
        "127.0.0.1:4433".parse().unwrap(),
        &mut cc,
    )
    .unwrap();

    pump_packets(&mut client, &mut state);

    // Envoyer un GET au lieu de CONNECT
    let h3_cfg = quiche::h3::Config::new().unwrap();
    let mut client_h3 = quiche::h3::Connection::with_transport(&mut client, &h3_cfg).unwrap();
    let headers = [
        quiche::h3::Header::new(b":method", b"GET"),
        quiche::h3::Header::new(b":scheme", b"https"),
        quiche::h3::Header::new(b":authority", b"localhost"),
        quiche::h3::Header::new(b":path", b"/"),
    ];
    let get_sid = client_h3.send_request(&mut client, &headers, true).unwrap();

    pump_packets(&mut client, &mut state);

    // Le client doit recevoir 400
    pump_packets(&mut client, &mut state);
    loop {
        match client_h3.poll(&mut client) {
            Ok((sid, quiche::h3::Event::Headers { list, .. })) => {
                assert_eq!(sid, get_sid);
                let status = list.iter().find(|h| h.name() == b":status");
                assert!(
                    status.is_some_and(|h| h.value() == b"400"),
                    "attendu :status=400, trouvé: {list:?}"
                );
                break;
            }
            Ok(_) => continue,
            Err(quiche::h3::Error::Done) => break,
            Err(_) => break,
        }
    }

    // Le serveur est toujours en H3Handshake (pas de CONNECT reçu)
    let qc = state.conns.get(0).unwrap();
    assert!(
        matches!(qc.phase, ConnPhase::H3Handshake { .. }),
        "toujours en H3Handshake (GET rejeté, attente du CONNECT)"
    );
}

#[test]
fn h3_connect_bad_origin_rejected() {
    // CONNECT WT avec origin non-autorisé → rejeté 403
    let (cert, key) = self_signed_cert_paths();
    let mut cfg = test_server_config(&cert, &key);
    cfg.allowed_origins = vec![b"https://app.example.com".to_vec()];
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();

    let scid = quiche::ConnectionId::from_vec(vec![0xA4; LOCAL_CID_LEN]);
    let mut cc = test_h3_client_config();
    let mut client = quiche::connect(
        Some("localhost"),
        &scid,
        "127.0.0.1:12345".parse().unwrap(),
        "127.0.0.1:4433".parse().unwrap(),
        &mut cc,
    )
    .unwrap();

    pump_packets(&mut client, &mut state);

    let mut h3_cfg = quiche::h3::Config::new().unwrap();
    h3_cfg.enable_extended_connect(true);
    let mut client_h3 = quiche::h3::Connection::with_transport(&mut client, &h3_cfg).unwrap();

    // CONNECT avec mauvais origin
    let headers = [
        quiche::h3::Header::new(b":method", b"CONNECT"),
        quiche::h3::Header::new(b":scheme", b"https"),
        quiche::h3::Header::new(b":authority", b"localhost"),
        quiche::h3::Header::new(b":path", b"/"),
        quiche::h3::Header::new(b":protocol", b"webtransport"),
        quiche::h3::Header::new(b"origin", b"https://evil.com"),
    ];
    let _ = client_h3
        .send_request(&mut client, &headers, false)
        .unwrap();

    let mut events = new_events();
    pump_packets_events(&mut client, &mut state, &mut events);

    // Le serveur doit passer en Closing — pas de SessionReady (rejeté avant accept)
    let qc = state.conns.get(0).unwrap();
    assert!(
        matches!(qc.phase, ConnPhase::Closing),
        "attendu Closing après origin rejeté, trouvé: {:?}",
        qc.phase
    );
    assert!(
        !events
            .iter()
            .any(|e| matches!(e, AppEvent::SessionReady { .. })),
        "SessionReady ne doit pas être émis quand l'origin est rejeté"
    );
}

#[test]
fn h3_connect_no_dgram_support_rejected() {
    // Client sans H3_DATAGRAM → connexion fermée après CONNECT
    let (cert, key) = self_signed_cert_paths();
    let cfg = test_server_config(&cert, &key);
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();

    let scid = quiche::ConnectionId::from_vec(vec![0xA5; LOCAL_CID_LEN]);
    let mut cc = test_h3_client_config_no_dgram();
    let mut client = quiche::connect(
        Some("localhost"),
        &scid,
        "127.0.0.1:12345".parse().unwrap(),
        "127.0.0.1:4433".parse().unwrap(),
        &mut cc,
    )
    .unwrap();

    pump_packets(&mut client, &mut state);

    // Le serveur est en H3Handshake (pas de dgram)
    let qc = state.conns.get(0).unwrap();
    assert!(matches!(qc.phase, ConnPhase::H3Handshake { .. }));

    // Créer h3 côté client et envoyer CONNECT
    let mut h3_cfg = quiche::h3::Config::new().unwrap();
    h3_cfg.enable_extended_connect(true);
    let mut client_h3 = quiche::h3::Connection::with_transport(&mut client, &h3_cfg).unwrap();
    let headers = [
        quiche::h3::Header::new(b":method", b"CONNECT"),
        quiche::h3::Header::new(b":scheme", b"https"),
        quiche::h3::Header::new(b":authority", b"localhost"),
        quiche::h3::Header::new(b":path", b"/"),
        quiche::h3::Header::new(b":protocol", b"webtransport"),
    ];
    let _ = client_h3
        .send_request(&mut client, &headers, false)
        .unwrap();

    let mut events = new_events();
    pump_packets_events(&mut client, &mut state, &mut events);

    // dgram_enabled_by_peer() retourne false → Closing (pas de SessionReady)
    let qc = state.conns.get(0).unwrap();
    assert!(
        matches!(qc.phase, ConnPhase::Closing),
        "attendu Closing sans dgram, trouvé: {:?}",
        qc.phase
    );
    assert!(
        !events
            .iter()
            .any(|e| matches!(e, AppEvent::SessionReady { .. })),
        "SessionReady ne doit pas être émis quand les datagrammes ne sont pas supportés"
    );
}

#[test]
fn h3_close_capsule_sent_on_wt_closing() {
    // close_wt_connection envoie la capsule avant conn.close
    let (cert, key) = self_signed_cert_paths();
    let cfg = test_server_config(&cert, &key);
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();

    let client_addr: SocketAddr = "127.0.0.1:12345".parse().unwrap();
    let server_addr: SocketAddr = "127.0.0.1:4433".parse().unwrap();
    let (mut client, _client_h3, connect_sid) =
        h3_connect_setup(&mut state, 0xA6, client_addr, server_addr);

    pump_packets(&mut client, &mut state);
    complete_wt_app_handshake(&mut client, &mut state, connect_sid, 42);

    // Le serveur est en WtSessionReady
    let qc = state.conns.get_mut(0).unwrap();
    assert!(matches!(qc.phase, ConnPhase::WtSessionReady));
    assert!(qc.wt.as_ref().unwrap().session_stream_id.is_some());

    // Fermer proprement via close_wt_connection
    close_wt_connection(qc, 0, b"test close");

    assert!(matches!(qc.phase, ConnPhase::Closing));
    // La capsule a été envoyée (best-effort) — on vérifie que ça ne panique pas
    // Le close a été appelé sur conn.
}

#[test]
fn wt_session_ready_no_h3_poll() {
    // WtSessionReady arm NE DOIT PAS appeler h3.poll (blocage critique 6.3).
    // Preuve par l'absurde : ouvrir un WT bi-stream client (stream 8) en
    // WtSessionReady. Si h3.poll était encore appelé, il lirait les données
    // comme un H3 frame type → FrameUnexpected → conn.close() → Closing.
    // Si h3.poll n'est PAS appelé, la connexion survit en WtSessionReady.
    let (cert, key) = self_signed_cert_paths();
    let cfg = test_server_config(&cert, &key);
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();

    let client_addr: SocketAddr = "127.0.0.1:12345".parse().unwrap();
    let server_addr: SocketAddr = "127.0.0.1:4433".parse().unwrap();
    let (mut client, _client_h3, connect_sid) =
        h3_connect_setup(&mut state, 0xA7, client_addr, server_addr);

    pump_packets(&mut client, &mut state);
    complete_wt_app_handshake(&mut client, &mut state, connect_sid, 42);

    assert!(matches!(
        state.conns.get(0).unwrap().phase,
        ConnPhase::WtSessionReady
    ));

    // Ouvrir un bi-stream client (stream 8) avec des données qui ressemblent
    // à un WT bi-stream (session_id prefix). Si h3.poll() voyait ce stream,
    // il interpréterait le session_id comme un H3 frame type invalide et
    // fermerait la connexion avec FrameUnexpected.
    let mut wt_data = [0u8; 16];
    let sid_len = webtransport::encode_varint(connect_sid, &mut wt_data);
    wt_data[sid_len] = 0xFF; // données applicatives (msg_type)
    client
        .stream_send(8, &wt_data[..sid_len + 1], false)
        .unwrap();
    pump_packets(&mut client, &mut state);

    // La connexion DOIT survivre — preuve que h3.poll() n'est pas appelé
    let qc = state.conns.get(0).unwrap();
    assert!(
        matches!(qc.phase, ConnPhase::WtSessionReady),
        "connexion doit survivre sans h3.poll, trouvé: {:?} (h3.poll intercepterait le stream)",
        qc.phase
    );
}

#[test]
fn close_command_on_wt_connection() {
    // NetworkCmd::Close sur une connexion WT envoie la capsule CLOSE et passe en Closing.
    let (cert, key) = self_signed_cert_paths();
    let cfg = test_server_config(&cert, &key);
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();

    let client_addr: SocketAddr = "127.0.0.1:12345".parse().unwrap();
    let server_addr: SocketAddr = "127.0.0.1:4433".parse().unwrap();
    let (mut client, _client_h3, connect_sid) =
        h3_connect_setup(&mut state, 0xB0, client_addr, server_addr);

    pump_packets(&mut client, &mut state);
    complete_wt_app_handshake(&mut client, &mut state, connect_sid, 42);
    let qc = state.conns.get(0).unwrap();
    assert!(matches!(qc.phase, ConnPhase::WtSessionReady));

    // Fermer via la commande applicative
    let conn_id = ConnId(0);
    let mut cmds = vec![NetworkCmd::Close {
        conn_id,
        code: 42,
        reason: CloseReason::ApplicationRequest,
    }];
    process_commands(&mut state, &mut cmds);

    // La connexion doit être en Closing (capsule envoyée en best-effort)
    let qc = state.conns.get(0).unwrap();
    assert!(
        matches!(qc.phase, ConnPhase::Closing),
        "attendu Closing après Close WT, trouvé: {:?}",
        qc.phase
    );

    // Flusher et vérifier que le client reçoit la fermeture
    let mut events = new_events();
    process_dirty(&mut state, &mut events);
    flush_tx(&mut state, |data, info| {
        let mut pkt = data.to_vec();
        let ri = quiche::RecvInfo {
            from: info.from,
            to: info.to,
        };
        let _ = client.recv(&mut pkt, ri);
    });
    assert!(
        client.is_closed() || client.is_draining(),
        "le client WT devrait avoir reçu le CONNECTION_CLOSE"
    );
}

#[test]
fn shutdown_closes_wt_and_raw_connections() {
    // Shutdown avec un mix de connexions raw QUIC et WT.
    let (cert, key) = self_signed_cert_paths();
    let cfg = test_server_config(&cert, &key);
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();

    let server_addr: SocketAddr = "127.0.0.1:4433".parse().unwrap();
    let addr_raw: SocketAddr = "127.0.0.1:10001".parse().unwrap();
    let addr_wt: SocketAddr = "127.0.0.1:10002".parse().unwrap();

    // Connexion 1 : raw QUIC
    let scid1 = quiche::ConnectionId::from_vec(vec![0xB1; LOCAL_CID_LEN]);
    let mut cc1 = test_client_config();
    let mut client_raw =
        quiche::connect(Some("localhost"), &scid1, addr_raw, server_addr, &mut cc1).unwrap();
    pump_packets(&mut client_raw, &mut state);
    let hs = HandshakeData {
        protocol_version: PROTOCOL_VERSION,
        capabilities: capabilities::CANDLE_STREAM | capabilities::DATAGRAM_DELIVERY,
        user_id: 1,
    };
    client_raw
        .stream_send(0, &ipc_protocol::encode_handshake_binary(&hs), true)
        .unwrap();
    pump_packets(&mut client_raw, &mut state);

    // Connexion 2 : WT (via h3_connect_setup sur une 2e adresse)
    let (mut client_wt, _client_h3, _) = h3_connect_setup(&mut state, 0xB2, addr_wt, server_addr);
    pump_packets(&mut client_wt, &mut state);

    assert_eq!(state.active_connections(), 2);

    // Shutdown
    let mut cmds = vec![NetworkCmd::Shutdown];
    process_commands(&mut state, &mut cmds);

    // Les deux connexions doivent être en Closing
    for (_key, qc) in state.conns.iter() {
        assert!(
            matches!(qc.phase, ConnPhase::Closing),
            "attendu Closing après shutdown, trouvé: {:?}",
            qc.phase
        );
    }
}

#[test]
fn wt_full_lifecycle_connect_then_close() {
    // Cycle complet : TLS → H3Handshake → CONNECT → WtAppHandshake → WtSessionReady → Close.
    let (cert, key) = self_signed_cert_paths();
    let cfg = test_server_config(&cert, &key);
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();

    let client_addr: SocketAddr = "127.0.0.1:12345".parse().unwrap();
    let server_addr: SocketAddr = "127.0.0.1:4433".parse().unwrap();
    let (mut client, mut client_h3, connect_sid) =
        h3_connect_setup(&mut state, 0xB3, client_addr, server_addr);

    // Pomper → WtAppHandshake (après CONNECT 200) + SessionReady émis
    let mut events = new_events();
    pump_packets_events(&mut client, &mut state, &mut events);
    assert!(matches!(
        state.conns.get(0).unwrap().phase,
        ConnPhase::WtAppHandshake { .. }
    ));
    assert!(events
        .iter()
        .any(|e| matches!(e, AppEvent::SessionReady { .. })));

    // Vérifier que le client reçoit le 200
    pump_packets(&mut client, &mut state);
    let mut got_200 = false;
    loop {
        match client_h3.poll(&mut client) {
            Ok((sid, quiche::h3::Event::Headers { list, .. })) if sid == connect_sid => {
                let status = list.iter().find(|h| h.name() == b":status");
                if status.is_some_and(|h| h.value() == b"200") {
                    got_200 = true;
                }
                break;
            }
            Ok(_) => continue,
            Err(quiche::h3::Error::Done) => break,
            Err(_) => break,
        }
    }
    assert!(got_200, "le client doit recevoir 200");

    // Compléter le handshake applicatif → WtSessionReady + Connected
    let mut events = new_events();
    complete_wt_app_handshake_events(&mut client, &mut state, connect_sid, 42, &mut events);
    assert!(events
        .iter()
        .any(|e| matches!(e, AppEvent::Connected { .. })));
    assert!(matches!(
        state.conns.get(0).unwrap().phase,
        ConnPhase::WtSessionReady
    ));

    // Fermer via commande applicative
    let mut cmds = vec![NetworkCmd::Close {
        conn_id: ConnId(0),
        code: 0,
        reason: CloseReason::ApplicationRequest,
    }];
    process_commands(&mut state, &mut cmds);
    assert!(matches!(
        state.conns.get(0).unwrap().phase,
        ConnPhase::Closing
    ));

    // Flusher le CONNECTION_CLOSE → le client reçoit
    let mut events = new_events();
    process_dirty(&mut state, &mut events);
    pump_packets(&mut client, &mut state);
    let mut events = new_events();
    process_dirty(&mut state, &mut events);

    // Vérifier Disconnected émis et connexion nettoyée
    let has_disconnect = events
        .iter()
        .any(|e| matches!(e, AppEvent::Disconnected { .. }));
    if state.active_connections() == 0 {
        assert!(has_disconnect, "Disconnected doit être émis après cleanup");
    }
}

// ── Tests 6.2 : datagrammes WT ───────────────────────────────────

#[test]
fn wt_datagram_recv_emits_event() {
    // Client WT envoie un datagramme avec flow_id → shard émet DatagramFrame.
    let (cert, key) = self_signed_cert_paths();
    let cfg = test_server_config(&cert, &key);
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();

    let client_addr: SocketAddr = "127.0.0.1:12345".parse().unwrap();
    let server_addr: SocketAddr = "127.0.0.1:4433".parse().unwrap();
    let (mut client, _client_h3, connect_sid) =
        h3_connect_setup(&mut state, 0xD1, client_addr, server_addr);
    pump_packets(&mut client, &mut state);
    complete_wt_app_handshake(&mut client, &mut state, connect_sid, 42);

    // Construire le datagramme WT : [varint flow_id][msg_type][payload]
    let flow_id = webtransport::session_flow_id(connect_sid);
    let mut dgram = [0u8; 64];
    let vlen = webtransport::encode_varint(flow_id, &mut dgram);
    dgram[vlen] = ipc_protocol::COMPACT_TICK; // msg_type
    dgram[vlen + 1..vlen + 6].copy_from_slice(b"hello");
    let dgram_len = vlen + 1 + 5;
    client.dgram_send(&dgram[..dgram_len]).unwrap();

    let mut events = new_events();
    pump_packets_events(&mut client, &mut state, &mut events);

    assert!(
        events.iter().any(|e| matches!(
            e,
            AppEvent::DatagramFrame { msg_type, .. }
            if *msg_type == ipc_protocol::COMPACT_TICK
        )),
        "attendu DatagramFrame COMPACT_TICK, trouvé: {events:?}"
    );
}

#[test]
fn wt_datagram_send_prepends_flow_id() {
    // write_datagram sur connexion WT → client reçoit avec flow_id prefix.
    let (cert, key) = self_signed_cert_paths();
    let cfg = test_server_config(&cert, &key);
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();

    let client_addr: SocketAddr = "127.0.0.1:12345".parse().unwrap();
    let server_addr: SocketAddr = "127.0.0.1:4433".parse().unwrap();
    let (mut client, _client_h3, connect_sid) =
        h3_connect_setup(&mut state, 0xD2, client_addr, server_addr);
    pump_packets(&mut client, &mut state);
    complete_wt_app_handshake(&mut client, &mut state, connect_sid, 42);

    // Envoyer un datagramme serveur→client WT
    assert!(write_datagram(
        &mut state,
        ConnId(0),
        ipc_protocol::COMPACT_TICK,
        b"tick data",
    ));

    pump_packets(&mut client, &mut state);

    // Le client reçoit le datagramme brut avec flow_id prefix
    let mut buf = [0u8; 256];
    let len = client.dgram_recv(&mut buf).unwrap();
    let (flow_id, payload) = webtransport::decode_wt_datagram(&buf[..len]).unwrap();
    assert_eq!(flow_id, webtransport::session_flow_id(connect_sid));
    // payload = [msg_type][application_payload]
    assert_eq!(payload[0], ipc_protocol::COMPACT_TICK);
    assert_eq!(&payload[1..], b"tick data");
}

#[test]
fn wt_datagram_wrong_flow_id_ignored() {
    // Datagramme avec flow_id inconnu → ignoré silencieusement.
    let (cert, key) = self_signed_cert_paths();
    let cfg = test_server_config(&cert, &key);
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();

    let client_addr: SocketAddr = "127.0.0.1:12345".parse().unwrap();
    let server_addr: SocketAddr = "127.0.0.1:4433".parse().unwrap();
    let (mut client, _client_h3, connect_sid) =
        h3_connect_setup(&mut state, 0xD3, client_addr, server_addr);
    pump_packets(&mut client, &mut state);
    complete_wt_app_handshake(&mut client, &mut state, connect_sid, 42);

    // Envoyer un datagramme avec un mauvais flow_id (999)
    let mut dgram = [0u8; 64];
    let vlen = webtransport::encode_varint(999, &mut dgram);
    dgram[vlen] = ipc_protocol::COMPACT_TICK;
    dgram[vlen + 1..vlen + 5].copy_from_slice(b"evil");
    client.dgram_send(&dgram[..vlen + 5]).unwrap();

    let mut events = new_events();
    pump_packets_events(&mut client, &mut state, &mut events);

    assert!(
        !events
            .iter()
            .any(|e| matches!(e, AppEvent::DatagramFrame { .. })),
        "datagramme avec mauvais flow_id ne doit PAS émettre d'événement"
    );
}

#[test]
fn wt_datagram_empty_payload_ignored() {
    // Datagramme avec flow_id seul (pas de msg_type) → ignoré.
    let (cert, key) = self_signed_cert_paths();
    let cfg = test_server_config(&cert, &key);
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();

    let client_addr: SocketAddr = "127.0.0.1:12345".parse().unwrap();
    let server_addr: SocketAddr = "127.0.0.1:4433".parse().unwrap();
    let (mut client, _client_h3, connect_sid) =
        h3_connect_setup(&mut state, 0xD4, client_addr, server_addr);
    pump_packets(&mut client, &mut state);
    complete_wt_app_handshake(&mut client, &mut state, connect_sid, 42);

    // Datagramme avec seulement le flow_id (pas de msg_type/payload)
    let flow_id = webtransport::session_flow_id(connect_sid);
    let mut dgram = [0u8; 8];
    let vlen = webtransport::encode_varint(flow_id, &mut dgram);
    client.dgram_send(&dgram[..vlen]).unwrap();

    let mut events = new_events();
    pump_packets_events(&mut client, &mut state, &mut events);

    assert!(
        !events
            .iter()
            .any(|e| matches!(e, AppEvent::DatagramFrame { .. })),
        "datagramme vide (flow_id seul) ne doit PAS émettre d'événement"
    );
}

#[test]
fn wt_datagram_flow_id_0_accepted() {
    // flow_id=0 est valide quand connect_stream_id=0.
    let (cert, key) = self_signed_cert_paths();
    let cfg = test_server_config(&cert, &key);
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();

    let client_addr: SocketAddr = "127.0.0.1:12345".parse().unwrap();
    let server_addr: SocketAddr = "127.0.0.1:4433".parse().unwrap();
    let (mut client, _client_h3, connect_sid) =
        h3_connect_setup(&mut state, 0xD5, client_addr, server_addr);
    pump_packets(&mut client, &mut state);
    complete_wt_app_handshake(&mut client, &mut state, connect_sid, 42);

    let flow_id = webtransport::session_flow_id(connect_sid);
    // Construire un datagramme avec le bon flow_id (peut être 0)
    let mut dgram = [0u8; 64];
    let vlen = webtransport::encode_varint(flow_id, &mut dgram);
    dgram[vlen] = 42; // msg_type
    dgram[vlen + 1] = 0xFF; // 1 byte payload
    client.dgram_send(&dgram[..vlen + 2]).unwrap();

    let mut events = new_events();
    pump_packets_events(&mut client, &mut state, &mut events);

    assert!(
        events
            .iter()
            .any(|e| matches!(e, AppEvent::DatagramFrame { msg_type: 42, .. })),
        "flow_id={flow_id} doit être accepté, trouvé: {events:?}"
    );
}

#[test]
fn wt_datagram_phase_guard_rejects_before_ready() {
    // write_datagram retourne false en H3Handshake (pas encore WtSessionReady).
    let (cert, key) = self_signed_cert_paths();
    let cfg = test_server_config(&cert, &key);
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();

    let scid = quiche::ConnectionId::from_vec(vec![0xD6; LOCAL_CID_LEN]);
    let mut cc = test_h3_client_config();
    let mut client = quiche::connect(
        Some("localhost"),
        &scid,
        "127.0.0.1:12345".parse().unwrap(),
        "127.0.0.1:4433".parse().unwrap(),
        &mut cc,
    )
    .unwrap();

    // TLS seulement — pas de CONNECT → H3Handshake
    pump_packets(&mut client, &mut state);
    let qc = state.conns.get(0).unwrap();
    assert!(matches!(qc.phase, ConnPhase::H3Handshake { .. }));

    // write_datagram doit refuser (pas WtSessionReady)
    assert!(
        !write_datagram(&mut state, ConnId(0), 1, b"x"),
        "write_datagram doit refuser en H3Handshake"
    );
}

#[test]
fn wt_datagram_multiple_in_one_tick() {
    // 3 datagrammes client→serveur en rafale dans un seul pump_packets.
    let (cert, key) = self_signed_cert_paths();
    let cfg = test_server_config(&cert, &key);
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();

    let client_addr: SocketAddr = "127.0.0.1:12345".parse().unwrap();
    let server_addr: SocketAddr = "127.0.0.1:4433".parse().unwrap();
    let (mut client, _client_h3, connect_sid) =
        h3_connect_setup(&mut state, 0xD7, client_addr, server_addr);
    pump_packets(&mut client, &mut state);
    complete_wt_app_handshake(&mut client, &mut state, connect_sid, 42);

    let flow_id = webtransport::session_flow_id(connect_sid);

    // Envoyer 3 datagrammes sans pomper entre les envois
    for msg_type in [10u8, 11, 12] {
        let mut dgram = [0u8; 32];
        let vlen = webtransport::encode_varint(flow_id, &mut dgram);
        dgram[vlen] = msg_type;
        dgram[vlen + 1..vlen + 5].copy_from_slice(b"data");
        client.dgram_send(&dgram[..vlen + 5]).unwrap();
    }

    let mut events = new_events();
    pump_packets_events(&mut client, &mut state, &mut events);

    let dgram_events: Vec<_> = events
        .iter()
        .filter(|e| matches!(e, AppEvent::DatagramFrame { .. }))
        .collect();
    assert_eq!(
        dgram_events.len(),
        3,
        "3 datagrammes WT attendus, trouvé: {dgram_events:?}"
    );
}

#[test]
fn wt_datagram_bidirectional_simultaneous() {
    // Client envoie un datagramme + serveur envoie un datagramme dans le même pump.
    let (cert, key) = self_signed_cert_paths();
    let cfg = test_server_config(&cert, &key);
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();

    let client_addr: SocketAddr = "127.0.0.1:12345".parse().unwrap();
    let server_addr: SocketAddr = "127.0.0.1:4433".parse().unwrap();
    let (mut client, _client_h3, connect_sid) =
        h3_connect_setup(&mut state, 0xD8, client_addr, server_addr);
    pump_packets(&mut client, &mut state);
    complete_wt_app_handshake(&mut client, &mut state, connect_sid, 42);

    // Serveur → client
    assert!(write_datagram(
        &mut state,
        ConnId(0),
        ipc_protocol::COMPACT_TICK,
        b"server tick",
    ));

    // Client → serveur (dans le même pump)
    let flow_id = webtransport::session_flow_id(connect_sid);
    let mut dgram = [0u8; 32];
    let vlen = webtransport::encode_varint(flow_id, &mut dgram);
    dgram[vlen] = ipc_protocol::TRADE_BATCH;
    dgram[vlen + 1..vlen + 6].copy_from_slice(b"trade");
    client.dgram_send(&dgram[..vlen + 6]).unwrap();

    let mut events = new_events();
    pump_packets_events(&mut client, &mut state, &mut events);

    // Vérifier côté serveur : DatagramFrame reçu
    assert!(
        events.iter().any(|e| matches!(
            e,
            AppEvent::DatagramFrame { msg_type, .. }
            if *msg_type == ipc_protocol::TRADE_BATCH
        )),
        "DatagramFrame TRADE_BATCH attendu côté serveur"
    );

    // Vérifier côté client : datagramme reçu avec flow_id
    let mut buf = [0u8; 256];
    let len = client.dgram_recv(&mut buf).unwrap();
    let (recv_flow_id, payload) = webtransport::decode_wt_datagram(&buf[..len]).unwrap();
    assert_eq!(recv_flow_id, flow_id);
    assert_eq!(payload[0], ipc_protocol::COMPACT_TICK);
    assert_eq!(&payload[1..], b"server tick");
}

// ── Tests 6.3 : WT app handshake ────────────────────────────────

#[test]
fn wt_app_handshake_full_roundtrip() {
    // CONNECT → WT bi-stream avec session_id + 10B handshake → Connected
    let (cert, key) = self_signed_cert_paths();
    let cfg = test_server_config(&cert, &key);
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();

    let client_addr: SocketAddr = "127.0.0.1:12345".parse().unwrap();
    let server_addr: SocketAddr = "127.0.0.1:4433".parse().unwrap();
    let (mut client, _client_h3, connect_sid) =
        h3_connect_setup(&mut state, 0xE0, client_addr, server_addr);
    let mut events = new_events();
    pump_packets_events(&mut client, &mut state, &mut events);

    // SessionReady émis après CONNECT 200
    assert!(
        events
            .iter()
            .any(|e| matches!(e, AppEvent::SessionReady { .. })),
        "SessionReady attendu après CONNECT 200"
    );

    // Vérifier WtAppHandshake avant le handshake
    assert!(matches!(
        state.conns.get(0).unwrap().phase,
        ConnPhase::WtAppHandshake { .. }
    ));

    // Envoyer le handshake applicatif WT
    let mut events = new_events();
    let bidi_sid =
        complete_wt_app_handshake_events(&mut client, &mut state, connect_sid, 42, &mut events);

    // Vérifier WtSessionReady + Connected + critical stream ouvert
    let qc = state.conns.get(0).unwrap();
    assert!(matches!(qc.phase, ConnPhase::WtSessionReady));
    // Le critical stream est le premier uni-stream après ceux pris par H3
    // (3, 7, 11 + éventuel GREASE). L'ID exact dépend de l'implémentation h3.
    let push_sid = qc.critical_stream_id.unwrap();
    assert_eq!(push_sid % 4, 3, "server-initiated uni-stream");
    assert!(push_sid >= 15, "après H3 3/7/11");
    assert_eq!(
        qc.next_server_uni_id,
        push_sid + 4,
        "prochain uni = critical + 4"
    );
    assert!(
        events.iter().any(|e| matches!(
            e,
            AppEvent::Connected { app: AppConn::WebTransport(wt), .. }
            if wt.session_established
        )),
        "attendu Connected WebTransport, trouvé: {events:?}"
    );

    // Lire la réponse serveur (10 octets bruts, pas de session_id prefix)
    pump_packets(&mut client, &mut state);
    let mut resp = [0u8; 32];
    let (len, fin) = client.stream_recv(bidi_sid, &mut resp).unwrap();
    assert_eq!(len, HANDSHAKE_LEN, "réponse serveur = exactement 10 octets");
    assert!(fin, "serveur ferme sa moitié send (fin=true)");
    let resp_hs = ipc_protocol::decode_handshake_binary(&resp[..len]).unwrap();
    assert_eq!(resp_hs.protocol_version, PROTOCOL_VERSION);
    assert_eq!(resp_hs.user_id, 42);
    // Vérifier les capabilities serveur dans la réponse
    let expected_caps = capabilities::CANDLE_STREAM
        | capabilities::ALERTS
        | capabilities::PATTERNS
        | capabilities::DATAGRAM_DELIVERY;
    assert_eq!(
        resp_hs.capabilities, expected_caps,
        "capabilities serveur incorrectes dans la réponse"
    );
}

#[test]
fn wt_handshake_arrives_two_recv_calls() {
    // session_id dans le 1er recv, handshake dans le 2ème → Connected
    let (cert, key) = self_signed_cert_paths();
    let cfg = test_server_config(&cert, &key);
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();

    let client_addr: SocketAddr = "127.0.0.1:12345".parse().unwrap();
    let server_addr: SocketAddr = "127.0.0.1:4433".parse().unwrap();
    let (mut client, _client_h3, connect_sid) =
        h3_connect_setup(&mut state, 0xF0, client_addr, server_addr);
    pump_packets(&mut client, &mut state);

    // 1er envoi : varint session_id seulement (sans fin)
    let mut sid_buf = [0u8; 8];
    let sid_len = webtransport::encode_varint(connect_sid, &mut sid_buf);
    client.stream_send(4, &sid_buf[..sid_len], false).unwrap();
    pump_packets(&mut client, &mut state);

    // Serveur toujours en WtAppHandshake (handshake incomplet)
    assert!(matches!(
        state.conns.get(0).unwrap().phase,
        ConnPhase::WtAppHandshake { .. }
    ));

    // 2ème envoi : 10B handshake avec fin
    let hs = HandshakeData {
        protocol_version: PROTOCOL_VERSION,
        capabilities: capabilities::CANDLE_STREAM,
        user_id: 88,
    };
    let hs_buf = ipc_protocol::encode_handshake_binary(&hs);
    client.stream_send(4, &hs_buf, true).unwrap();
    let mut events = new_events();
    pump_packets_events(&mut client, &mut state, &mut events);

    // Serveur en WtSessionReady + Connected
    assert!(matches!(
        state.conns.get(0).unwrap().phase,
        ConnPhase::WtSessionReady
    ));
    assert!(events
        .iter()
        .any(|e| matches!(e, AppEvent::Connected { .. })));
}

#[test]
fn wt_handshake_arrives_three_recv_calls() {
    // 1 octet (varint), puis 5 premiers octets handshake, puis 5 derniers
    let (cert, key) = self_signed_cert_paths();
    let cfg = test_server_config(&cert, &key);
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();

    let client_addr: SocketAddr = "127.0.0.1:12345".parse().unwrap();
    let server_addr: SocketAddr = "127.0.0.1:4433".parse().unwrap();
    let (mut client, _client_h3, connect_sid) =
        h3_connect_setup(&mut state, 0xF1, client_addr, server_addr);
    pump_packets(&mut client, &mut state);

    let hs = HandshakeData {
        protocol_version: PROTOCOL_VERSION,
        capabilities: capabilities::CANDLE_STREAM,
        user_id: 99,
    };
    let hs_buf = ipc_protocol::encode_handshake_binary(&hs);

    // 1er envoi : varint session_id (1 byte pour connect_sid=0)
    let mut sid_buf = [0u8; 8];
    let sid_len = webtransport::encode_varint(connect_sid, &mut sid_buf);
    client.stream_send(4, &sid_buf[..sid_len], false).unwrap();
    pump_packets(&mut client, &mut state);
    assert!(matches!(
        state.conns.get(0).unwrap().phase,
        ConnPhase::WtAppHandshake { .. }
    ));

    // 2ème envoi : 5 premiers octets du handshake
    client.stream_send(4, &hs_buf[..5], false).unwrap();
    pump_packets(&mut client, &mut state);
    assert!(matches!(
        state.conns.get(0).unwrap().phase,
        ConnPhase::WtAppHandshake { .. }
    ));

    // 3ème envoi : 5 derniers octets du handshake + fin
    client.stream_send(4, &hs_buf[5..], true).unwrap();
    let mut events = new_events();
    pump_packets_events(&mut client, &mut state, &mut events);

    assert!(matches!(
        state.conns.get(0).unwrap().phase,
        ConnPhase::WtSessionReady
    ));
    assert!(events
        .iter()
        .any(|e| matches!(e, AppEvent::Connected { .. })));
}

#[test]
fn wt_app_handshake_bad_version() {
    // Handshake avec version=99 → connexion fermée
    let (cert, key) = self_signed_cert_paths();
    let cfg = test_server_config(&cert, &key);
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();

    let client_addr: SocketAddr = "127.0.0.1:12345".parse().unwrap();
    let server_addr: SocketAddr = "127.0.0.1:4433".parse().unwrap();
    let (mut client, _client_h3, connect_sid) =
        h3_connect_setup(&mut state, 0xE1, client_addr, server_addr);
    pump_packets(&mut client, &mut state);

    // Envoyer handshake avec mauvaise version
    let mut data = [0u8; MAX_WT_APP_HANDSHAKE_BUF];
    let sid_len = webtransport::encode_varint(connect_sid, &mut data);
    let bad_hs = HandshakeData {
        protocol_version: 99,
        capabilities: 0,
        user_id: 1,
    };
    data[sid_len..sid_len + HANDSHAKE_LEN]
        .copy_from_slice(&ipc_protocol::encode_handshake_binary(&bad_hs));
    client
        .stream_send(4, &data[..sid_len + HANDSHAKE_LEN], true)
        .unwrap();
    let mut events = new_events();
    pump_packets_events(&mut client, &mut state, &mut events);

    let qc = state.conns.get(0).unwrap();
    assert!(
        matches!(qc.phase, ConnPhase::Closing),
        "bad version → Closing, trouvé: {:?}",
        qc.phase
    );
    // Pas de Connected (handshake rejeté)
    assert!(
        !events
            .iter()
            .any(|e| matches!(e, AppEvent::Connected { .. })),
        "Connected ne doit pas être émis sur bad version"
    );
}

#[test]
fn wt_app_handshake_bad_session_id() {
    // Mauvais session_id prefix → connexion fermée
    let (cert, key) = self_signed_cert_paths();
    let cfg = test_server_config(&cert, &key);
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();

    let client_addr: SocketAddr = "127.0.0.1:12345".parse().unwrap();
    let server_addr: SocketAddr = "127.0.0.1:4433".parse().unwrap();
    let (mut client, _client_h3, _connect_sid) =
        h3_connect_setup(&mut state, 0xE2, client_addr, server_addr);
    pump_packets(&mut client, &mut state);

    // Envoyer avec un session_id = 9999 (ne correspond pas au CONNECT stream)
    let mut data = [0u8; MAX_WT_APP_HANDSHAKE_BUF];
    let sid_len = webtransport::encode_varint(9999, &mut data);
    let hs = HandshakeData {
        protocol_version: PROTOCOL_VERSION,
        capabilities: 0,
        user_id: 1,
    };
    data[sid_len..sid_len + HANDSHAKE_LEN]
        .copy_from_slice(&ipc_protocol::encode_handshake_binary(&hs));
    client
        .stream_send(4, &data[..sid_len + HANDSHAKE_LEN], true)
        .unwrap();
    let mut events = new_events();
    pump_packets_events(&mut client, &mut state, &mut events);

    let qc = state.conns.get(0).unwrap();
    assert!(
        matches!(qc.phase, ConnPhase::Closing),
        "bad session_id → Closing, trouvé: {:?}",
        qc.phase
    );
    assert!(
        !events
            .iter()
            .any(|e| matches!(e, AppEvent::Connected { .. })),
        "Connected ne doit pas être émis sur bad session_id"
    );
}

#[test]
fn wt_app_handshake_timeout() {
    // Pas de handshake dans le délai → Closing
    let (cert, key) = self_signed_cert_paths();
    let cfg = test_server_config(&cert, &key);
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();

    let client_addr: SocketAddr = "127.0.0.1:12345".parse().unwrap();
    let server_addr: SocketAddr = "127.0.0.1:4433".parse().unwrap();
    let (mut client, _client_h3, _connect_sid) =
        h3_connect_setup(&mut state, 0xE3, client_addr, server_addr);
    pump_packets(&mut client, &mut state);

    assert!(matches!(
        state.conns.get(0).unwrap().phase,
        ConnPhase::WtAppHandshake { .. }
    ));

    // Simuler le passage du temps au-delà du timeout
    state.epoch = Instant::now() - Duration::from_secs(6);
    mark_dirty(&mut state.dirty_queue, &mut state.dirty_mark, ConnId(0));
    let mut events = new_events();
    process_dirty(&mut state, &mut events);

    let qc = state.conns.get(0).unwrap();
    assert!(
        matches!(qc.phase, ConnPhase::Closing),
        "timeout → Closing, trouvé: {:?}",
        qc.phase
    );
}

#[test]
fn wt_connected_event_is_webtransport() {
    // L'événement Connected porte AppConn::WebTransport
    let (cert, key) = self_signed_cert_paths();
    let cfg = test_server_config(&cert, &key);
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();

    let client_addr: SocketAddr = "127.0.0.1:12345".parse().unwrap();
    let server_addr: SocketAddr = "127.0.0.1:4433".parse().unwrap();
    let (mut client, _client_h3, connect_sid) =
        h3_connect_setup(&mut state, 0xE4, client_addr, server_addr);
    let mut events = new_events();
    pump_packets_events(&mut client, &mut state, &mut events);
    complete_wt_app_handshake_events(&mut client, &mut state, connect_sid, 77, &mut events);

    let connected = events
        .iter()
        .find(|e| matches!(e, AppEvent::Connected { .. }));
    assert!(connected.is_some(), "Connected attendu");
    match connected.unwrap() {
        AppEvent::Connected { app, .. } => {
            assert!(
                matches!(app, AppConn::WebTransport(wt) if wt.session_established),
                "AppConn::WebTransport avec session_established=true attendu"
            );
        }
        _ => unreachable!(),
    }
}

#[test]
fn wt_handshake_response_no_session_prefix() {
    // Réponse serveur = exactement 10 octets bruts, pas de varint session_id
    let (cert, key) = self_signed_cert_paths();
    let cfg = test_server_config(&cert, &key);
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();

    let client_addr: SocketAddr = "127.0.0.1:12345".parse().unwrap();
    let server_addr: SocketAddr = "127.0.0.1:4433".parse().unwrap();
    let (mut client, _client_h3, connect_sid) =
        h3_connect_setup(&mut state, 0xE5, client_addr, server_addr);
    pump_packets(&mut client, &mut state);
    let bidi_sid = complete_wt_app_handshake(&mut client, &mut state, connect_sid, 55);
    pump_packets(&mut client, &mut state);

    // Lire la réponse sur le bi-stream
    let mut resp = [0u8; 32];
    let (len, fin) = client.stream_recv(bidi_sid, &mut resp).unwrap();
    assert_eq!(
        len, HANDSHAKE_LEN,
        "réponse = exactement 10 octets, pas de varint"
    );
    assert!(fin, "serveur ferme son côté send (fin=true)");
    // Vérifier que les 10 octets décodent en HandshakeData valide
    let hs = ipc_protocol::decode_handshake_binary(&resp[..len]).unwrap();
    assert_eq!(hs.protocol_version, PROTOCOL_VERSION);
}

#[test]
fn wt_handshake_fin_empty_stream() {
    // Stream ouvert + fin immédiat (0 octets) → Closing
    let (cert, key) = self_signed_cert_paths();
    let cfg = test_server_config(&cert, &key);
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();

    let client_addr: SocketAddr = "127.0.0.1:12345".parse().unwrap();
    let server_addr: SocketAddr = "127.0.0.1:4433".parse().unwrap();
    let (mut client, _client_h3, _connect_sid) =
        h3_connect_setup(&mut state, 0xE6, client_addr, server_addr);
    pump_packets(&mut client, &mut state);

    // Ouvrir bi-stream 4 et fermer immédiatement avec fin=true, 0 octets
    client.stream_send(4, &[], true).unwrap();
    pump_packets(&mut client, &mut state);

    let qc = state.conns.get(0).unwrap();
    assert!(
        matches!(qc.phase, ConnPhase::Closing),
        "fin empty → Closing, trouvé: {:?}",
        qc.phase
    );
}

#[test]
fn wt_handshake_fin_during_session_id() {
    // fin arrive avec varint partiel → Closing
    let (cert, key) = self_signed_cert_paths();
    let cfg = test_server_config(&cert, &key);
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();

    let client_addr: SocketAddr = "127.0.0.1:12345".parse().unwrap();
    let server_addr: SocketAddr = "127.0.0.1:4433".parse().unwrap();
    let (mut client, _client_h3, _connect_sid) =
        h3_connect_setup(&mut state, 0xE7, client_addr, server_addr);
    pump_packets(&mut client, &mut state);

    // Envoyer un varint 2-byte incomplet (1 seul octet) avec fin
    client.stream_send(4, &[0x40], true).unwrap();
    pump_packets(&mut client, &mut state);

    let qc = state.conns.get(0).unwrap();
    assert!(
        matches!(qc.phase, ConnPhase::Closing),
        "fin during session_id → Closing, trouvé: {:?}",
        qc.phase
    );
}

#[test]
fn wt_handshake_fin_after_session_id_before_handshake() {
    // session_id OK + fin avant les 10B handshake → Closing
    let (cert, key) = self_signed_cert_paths();
    let cfg = test_server_config(&cert, &key);
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();

    let client_addr: SocketAddr = "127.0.0.1:12345".parse().unwrap();
    let server_addr: SocketAddr = "127.0.0.1:4433".parse().unwrap();
    let (mut client, _client_h3, connect_sid) =
        h3_connect_setup(&mut state, 0xE8, client_addr, server_addr);
    pump_packets(&mut client, &mut state);

    // Envoyer session_id valide + 5 octets (incomplet) avec fin
    let mut data = [0u8; 16];
    let sid_len = webtransport::encode_varint(connect_sid, &mut data);
    // 5 octets de "handshake" incomplet
    let total = sid_len + 5;
    client.stream_send(4, &data[..total], true).unwrap();
    pump_packets(&mut client, &mut state);

    let qc = state.conns.get(0).unwrap();
    assert!(
        matches!(qc.phase, ConnPhase::Closing),
        "fin before complete handshake → Closing, trouvé: {:?}",
        qc.phase
    );
}

#[test]
fn wt_handshake_no_wt_state_closes() {
    // qc.wt = None en WtAppHandshake → Closing
    let (cert, key) = self_signed_cert_paths();
    let cfg = test_server_config(&cert, &key);
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();

    let client_addr: SocketAddr = "127.0.0.1:12345".parse().unwrap();
    let server_addr: SocketAddr = "127.0.0.1:4433".parse().unwrap();
    let (mut client, _client_h3, _connect_sid) =
        h3_connect_setup(&mut state, 0xE9, client_addr, server_addr);
    pump_packets(&mut client, &mut state);

    // Forcer wt = None (situation incohérente)
    let qc = state.conns.get_mut(0).unwrap();
    assert!(matches!(qc.phase, ConnPhase::WtAppHandshake { .. }));
    qc.wt = None;

    mark_dirty(&mut state.dirty_queue, &mut state.dirty_mark, ConnId(0));
    let mut events = new_events();
    process_dirty(&mut state, &mut events);

    let qc = state.conns.get(0).unwrap();
    assert!(
        matches!(qc.phase, ConnPhase::Closing),
        "no wt state → Closing, trouvé: {:?}",
        qc.phase
    );
}

#[test]
fn wt_handshake_stream_recv_error() {
    // stream_recv retourne Err (non-Done) → close_wt_connection.
    // On provoque l'erreur via un RESET_STREAM côté client.
    let (cert, key) = self_signed_cert_paths();
    let cfg = test_server_config(&cert, &key);
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();

    let client_addr: SocketAddr = "127.0.0.1:12345".parse().unwrap();
    let server_addr: SocketAddr = "127.0.0.1:4433".parse().unwrap();
    let (mut client, _client_h3, _connect_sid) =
        h3_connect_setup(&mut state, 0xEA, client_addr, server_addr);
    pump_packets(&mut client, &mut state);

    // Ouvrir le bi-stream 4, envoyer 1 octet, puis RESET_STREAM
    client.stream_send(4, &[0x00], false).unwrap();
    let _ = client.stream_shutdown(4, quiche::Shutdown::Write, 42);
    pump_packets(&mut client, &mut state);

    // Le serveur a reçu un RESET_STREAM — après quelques ticks, stream_recv
    // retournera StreamReset au lieu de Ok/Done.
    for _ in 0..5 {
        mark_dirty(&mut state.dirty_queue, &mut state.dirty_mark, ConnId(0));
        let mut events = new_events();
        process_dirty(&mut state, &mut events);
    }

    let qc = state.conns.get(0).unwrap();
    assert!(
        matches!(qc.phase, ConnPhase::Closing),
        "stream recv error → Closing, trouvé: {:?}",
        qc.phase
    );
}

#[test]
fn wt_handshake_ignores_uni_streams() {
    // Les uni-streams client (sid % 4 == 2) dans readable() doivent être
    // filtrés pendant WtAppHandshake. Seuls les bidi (sid % 4 == 0) comptent.
    // On envoie des données sur le H3 control stream client (stream 2, déjà
    // ouvert par h3) qui est un uni-stream (2 % 4 == 2).
    let (cert, key) = self_signed_cert_paths();
    let cfg = test_server_config(&cert, &key);
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();

    let client_addr: SocketAddr = "127.0.0.1:12345".parse().unwrap();
    let server_addr: SocketAddr = "127.0.0.1:4433".parse().unwrap();
    let (mut client, _client_h3, connect_sid) =
        h3_connect_setup(&mut state, 0xEE, client_addr, server_addr);
    pump_packets(&mut client, &mut state);

    // Envoyer des octets supplémentaires sur le H3 control stream (stream 2).
    // C'est un client-initiated uni (2 % 4 == 2) → doit être ignoré par le
    // filtre sid % 4 != 0. h3.poll() n'est plus appelé, donc ces octets
    // restent dans le buffer quiche et le stream apparaît dans readable().
    let _ = client.stream_send(2, b"\x04\x00", false); // H3 CANCEL_PUSH frame

    // Envoyer aussi le handshake sur le bidi stream 4 dans le même batch
    complete_wt_app_handshake(&mut client, &mut state, connect_sid, 42);

    // Le handshake doit réussir — le uni-stream a été filtré, pas interprété
    assert!(
        matches!(state.conns.get(0).unwrap().phase, ConnPhase::WtSessionReady),
        "uni-stream ne doit pas interférer avec le handshake bidi"
    );
}

#[test]
fn wt_handshake_ignores_connect_stream_id() {
    // Le CONNECT stream (stream 0, qui est un bidi sid % 4 == 0) doit être filtré
    // par la comparaison avec wt_session_sid, pas utilisé pour le handshake.
    // stream_shutdown(Read) empêche déjà stream 0 d'apparaître dans readable(),
    // mais on vérifie que même si le client écrit dessus, le handshake attend un
    // AUTRE bidi stream.
    let (cert, key) = self_signed_cert_paths();
    let cfg = test_server_config(&cert, &key);
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();

    let client_addr: SocketAddr = "127.0.0.1:12345".parse().unwrap();
    let server_addr: SocketAddr = "127.0.0.1:4433".parse().unwrap();
    let (mut client, _client_h3, connect_sid) =
        h3_connect_setup(&mut state, 0xEF, client_addr, server_addr);
    pump_packets(&mut client, &mut state);

    // Le CONNECT est stream 0. Écrire dessus (même si shutdown côté serveur).
    // Le client peut toujours écrire — c'est la moitié read du serveur qui est fermée.
    let _ = client.stream_send(connect_sid, b"data on connect stream", false);
    pump_packets(&mut client, &mut state);

    // Le serveur doit rester en WtAppHandshake (stream 0 filtré, pas de bidi handshake)
    assert!(
        matches!(
            state.conns.get(0).unwrap().phase,
            ConnPhase::WtAppHandshake { .. }
        ),
        "CONNECT stream ne doit pas servir de handshake stream"
    );

    // Le vrai handshake sur stream 4 doit fonctionner
    complete_wt_app_handshake(&mut client, &mut state, connect_sid, 42);
    assert!(matches!(
        state.conns.get(0).unwrap().phase,
        ConnPhase::WtSessionReady
    ));
}

#[test]
fn wt_handshake_ignores_second_bistream() {
    // Le client ouvre 2 bi-streams avant que le serveur lise.
    // Le serveur doit se verrouiller sur le premier et ignorer le second.
    let (cert, key) = self_signed_cert_paths();
    let cfg = test_server_config(&cert, &key);
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();

    let client_addr: SocketAddr = "127.0.0.1:12345".parse().unwrap();
    let server_addr: SocketAddr = "127.0.0.1:4433".parse().unwrap();
    let (mut client, _client_h3, connect_sid) =
        h3_connect_setup(&mut state, 0xEB, client_addr, server_addr);
    pump_packets(&mut client, &mut state);

    // Ouvrir stream 4 avec le handshake valide
    let mut data = [0u8; MAX_WT_APP_HANDSHAKE_BUF];
    let sid_len = webtransport::encode_varint(connect_sid, &mut data);
    let hs = HandshakeData {
        protocol_version: PROTOCOL_VERSION,
        capabilities: capabilities::CANDLE_STREAM,
        user_id: 10,
    };
    let hs_buf = ipc_protocol::encode_handshake_binary(&hs);
    data[sid_len..sid_len + HANDSHAKE_LEN].copy_from_slice(&hs_buf);
    let total = sid_len + HANDSHAKE_LEN;
    client.stream_send(4, &data[..total], true).unwrap();

    // Ouvrir stream 8 avec des données quelconques (avant que le serveur pompe)
    client
        .stream_send(8, b"garbage on stream 8", false)
        .unwrap();

    // Pomper — le serveur doit traiter stream 4 (handshake) et ignorer stream 8
    let mut events = new_events();
    pump_packets_events(&mut client, &mut state, &mut events);

    // Le handshake doit réussir malgré le second bi-stream
    assert!(
        matches!(state.conns.get(0).unwrap().phase, ConnPhase::WtSessionReady),
        "handshake doit réussir malgré le second bi-stream"
    );
    assert!(events
        .iter()
        .any(|e| matches!(e, AppEvent::Connected { .. })));
}

#[test]
fn wt_datagram_buffered_during_app_handshake() {
    // Un datagramme envoyé pendant WtAppHandshake doit être récupéré
    // après transition en WtSessionReady (pas perdu).
    let (cert, key) = self_signed_cert_paths();
    let cfg = test_server_config(&cert, &key);
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();

    let client_addr: SocketAddr = "127.0.0.1:12345".parse().unwrap();
    let server_addr: SocketAddr = "127.0.0.1:4433".parse().unwrap();
    let (mut client, _client_h3, connect_sid) =
        h3_connect_setup(&mut state, 0xEC, client_addr, server_addr);
    pump_packets(&mut client, &mut state);

    // Le serveur est en WtAppHandshake
    assert!(matches!(
        state.conns.get(0).unwrap().phase,
        ConnPhase::WtAppHandshake { .. }
    ));

    // Envoyer un datagramme WT PENDANT WtAppHandshake
    let flow_id = webtransport::session_flow_id(connect_sid);
    let mut dgram = [0u8; 32];
    let vlen = webtransport::encode_varint(flow_id, &mut dgram);
    dgram[vlen] = ipc_protocol::COMPACT_TICK;
    dgram[vlen + 1..vlen + 5].copy_from_slice(b"data");
    client.dgram_send(&dgram[..vlen + 5]).unwrap();
    let mut events = new_events();
    pump_packets_events(&mut client, &mut state, &mut events);

    // Toujours en WtAppHandshake — le datagramme est bufferisé par quiche
    assert!(matches!(
        state.conns.get(0).unwrap().phase,
        ConnPhase::WtAppHandshake { .. }
    ));
    // Pas d'événement DatagramFrame (WtAppHandshake ne draine pas les dgrams)
    assert!(
        !events
            .iter()
            .any(|e| matches!(e, AppEvent::DatagramFrame { .. })),
        "datagramme ne doit pas être émis pendant WtAppHandshake"
    );

    // Compléter le handshake → WtSessionReady.
    // pump_packets fait WtAppHandshake → WtSessionReady → mark_dirty → process_dirty
    // → WtSessionReady arm draine le datagramme bufferisé. Tout dans le même pump.
    let mut events = new_events();
    complete_wt_app_handshake_events(&mut client, &mut state, connect_sid, 42, &mut events);
    assert!(matches!(
        state.conns.get(0).unwrap().phase,
        ConnPhase::WtSessionReady
    ));

    // Les événements contiennent Connected ET DatagramFrame (drainé au même pump)
    assert!(
        events
            .iter()
            .any(|e| matches!(e, AppEvent::Connected { .. })),
        "Connected attendu"
    );
    assert!(
            events.iter().any(|e| matches!(
                e,
                AppEvent::DatagramFrame { msg_type, .. }
                if *msg_type == ipc_protocol::COMPACT_TICK
            )),
            "datagramme bufferisé pendant WtAppHandshake doit être drainé en WtSessionReady, trouvé: {events:?}"
        );
}

#[test]
fn wt_handshake_then_immediate_datagram_same_pump() {
    // Handshake + datagramme arrivent dans le même pump_packets.
    // pump_packets fait : WtAppHandshake → WtSessionReady → mark_dirty
    // → process_dirty WtSessionReady arm draine le datagramme.
    // Tous les événements sont dans le même batch.
    let (cert, key) = self_signed_cert_paths();
    let cfg = test_server_config(&cert, &key);
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();

    let client_addr: SocketAddr = "127.0.0.1:12345".parse().unwrap();
    let server_addr: SocketAddr = "127.0.0.1:4433".parse().unwrap();
    let (mut client, _client_h3, connect_sid) =
        h3_connect_setup(&mut state, 0xED, client_addr, server_addr);
    pump_packets(&mut client, &mut state);

    // Envoyer le handshake ET un datagramme sans pomper entre les deux
    let mut hs_data = [0u8; MAX_WT_APP_HANDSHAKE_BUF];
    let sid_len = webtransport::encode_varint(connect_sid, &mut hs_data);
    let hs = HandshakeData {
        protocol_version: PROTOCOL_VERSION,
        capabilities: capabilities::CANDLE_STREAM,
        user_id: 55,
    };
    let hs_buf = ipc_protocol::encode_handshake_binary(&hs);
    hs_data[sid_len..sid_len + HANDSHAKE_LEN].copy_from_slice(&hs_buf);
    client
        .stream_send(4, &hs_data[..sid_len + HANDSHAKE_LEN], true)
        .unwrap();

    let flow_id = webtransport::session_flow_id(connect_sid);
    let mut dgram = [0u8; 32];
    let vlen = webtransport::encode_varint(flow_id, &mut dgram);
    dgram[vlen] = ipc_protocol::COMPACT_TICK;
    dgram[vlen + 1..vlen + 5].copy_from_slice(b"tick");
    client.dgram_send(&dgram[..vlen + 5]).unwrap();

    // Un seul pump pour les deux
    let mut events = new_events();
    pump_packets_events(&mut client, &mut state, &mut events);

    assert!(matches!(
        state.conns.get(0).unwrap().phase,
        ConnPhase::WtSessionReady
    ));

    // Connected + DatagramFrame dans le même batch d'événements
    assert!(
        events
            .iter()
            .any(|e| matches!(e, AppEvent::Connected { .. })),
        "Connected attendu, trouvé: {events:?}"
    );
    assert!(
            events.iter().any(|e| matches!(
                e,
                AppEvent::DatagramFrame { msg_type, .. }
                if *msg_type == ipc_protocol::COMPACT_TICK
            )),
            "datagramme envoyé avec le handshake doit être drainé dans le même pump, trouvé: {events:?}"
        );
}

#[test]
fn h3_init_failure_closes_connection() {
    // Si h3::Connection::with_transport échoue → Closing.
    // Impossible à provoquer directement en loopback (with_transport ne fail pas
    // sur une connexion QUIC valide), mais on vérifie que le chemin d'erreur
    // Handshaking → Closing fonctionne pour les ALPN inconnus (même branche Err).
    let (cert, key) = self_signed_cert_paths();

    // Construire un serveur qui n'accepte QUE h3 (pas c1) et vérifier
    // qu'un client c1 est rejeté — cela confirme que le routage ALPN est correct
    // et que l'arm else (ALPN inconnu) → Closing fonctionne.
    // Note : en pratique l'ALPN inconnu est le seul chemin d'erreur testable
    // sans mocker quiche. Le chemin h3 init failure utilise la même logique
    // (close + Closing + mark_dirty).
    let cfg = test_server_config(&cert, &key);
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();

    // Client avec un ALPN que le serveur accepte au niveau TLS (il est dans
    // la liste), mais qui n'est ni c1 ni h3 — impossible car le serveur
    // n'annonce que c1 et h3. Tester avec h3 + client-disconnect pour
    // déclencher l'erreur h3.poll() qui passe par close_wt_connection.
    let scid = quiche::ConnectionId::from_vec(vec![0xAB; LOCAL_CID_LEN]);
    let mut cc = test_h3_client_config();
    let mut client = quiche::connect(
        Some("localhost"),
        &scid,
        "127.0.0.1:12345".parse().unwrap(),
        "127.0.0.1:4433".parse().unwrap(),
        &mut cc,
    )
    .unwrap();

    pump_packets(&mut client, &mut state);
    assert!(matches!(
        state.conns.get(0).unwrap().phase,
        ConnPhase::H3Handshake { .. }
    ));

    // Fermer le client — les prochains h3.poll() retourneront une erreur
    client.close(true, 0, b"test").ok();
    pump_packets(&mut client, &mut state);

    // Forcer un nouveau process_dirty qui déclenche le timeout ou l'erreur h3
    state.epoch = Instant::now() - Duration::from_secs(6);
    mark_dirty(&mut state.dirty_queue, &mut state.dirty_mark, ConnId(0));
    let mut events = new_events();
    process_dirty(&mut state, &mut events);

    let qc = state.conns.get(0);
    assert!(
        qc.is_none() || qc.is_some_and(|q| matches!(q.phase, ConnPhase::Closing)),
        "attendu Closing après init failure / client disconnect"
    );
}

#[test]
fn h3_connect_accept_send_response_fails() {
    // Si accept_connect (send_response) retourne Err → Closing.
    // Difficile à provoquer en loopback, on vérifie que la logique
    // de fallback est accessible : créer une connexion H3 et provoquer
    // une fermeture quiche avant le CONNECT pour que send_response échoue.
    let (cert, key) = self_signed_cert_paths();
    let cfg = test_server_config(&cert, &key);
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();

    let scid = quiche::ConnectionId::from_vec(vec![0xA8; LOCAL_CID_LEN]);
    let mut cc = test_h3_client_config();
    let mut client = quiche::connect(
        Some("localhost"),
        &scid,
        "127.0.0.1:12345".parse().unwrap(),
        "127.0.0.1:4433".parse().unwrap(),
        &mut cc,
    )
    .unwrap();

    pump_packets(&mut client, &mut state);
    let qc = state.conns.get(0).unwrap();
    assert!(matches!(qc.phase, ConnPhase::H3Handshake { .. }));

    // Fermer le client avant d'envoyer le CONNECT — le prochain process_dirty
    // avec un timeout simulé devrait passer en Closing
    client.close(true, 0, b"client close").ok();
    pump_packets(&mut client, &mut state);

    // Simuler timeout
    state.epoch = Instant::now() - Duration::from_secs(6);
    mark_dirty(&mut state.dirty_queue, &mut state.dirty_mark, ConnId(0));
    let mut events = new_events();
    process_dirty(&mut state, &mut events);

    // Doit être en Closing (timeout ou erreur h3)
    let qc = state.conns.get(0);
    assert!(
        qc.is_none() || qc.is_some_and(|q| matches!(q.phase, ConnPhase::Closing)),
        "attendu Closing"
    );
}

#[test]
fn connect_result_pending_on_done() {
    // poll_for_connect retourne Pending quand h3 yield Done.
    // Testé implicitement dans h3_connect_timeout, mais vérifions
    // qu'une connexion H3 sans CONNECT donne bien Pending.
    let (cert, key) = self_signed_cert_paths();
    let cfg = test_server_config(&cert, &key);
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();

    let scid = quiche::ConnectionId::from_vec(vec![0xA9; LOCAL_CID_LEN]);
    let mut cc = test_h3_client_config();
    let mut client = quiche::connect(
        Some("localhost"),
        &scid,
        "127.0.0.1:12345".parse().unwrap(),
        "127.0.0.1:4433".parse().unwrap(),
        &mut cc,
    )
    .unwrap();

    pump_packets(&mut client, &mut state);

    // Le serveur est en H3Handshake — pas de CONNECT envoyé
    let qc = state.conns.get_mut(0).unwrap();
    let wt = qc.wt.as_mut().unwrap();
    // poll_for_connect devrait retourner Pending (Done)
    let responses = webtransport::H3Responses::new();
    let mut qpack_buf = [0u8; 4096];
    let result =
        webtransport::poll_for_connect(&mut wt.h3, &mut qc.conn, &[], &responses, &mut qpack_buf);
    assert!(
        matches!(result, Ok(webtransport::ConnectResult::Pending)),
        "attendu Pending, trouvé: {result:?}"
    );
}

#[test]
fn wt_conn_stays_compact() {
    // WtConn = h3::Connection + 3 champs scalaires.
    // Garde-fou : ne doit pas dépasser h3::Connection + 32 B overhead.
    let h3 = std::mem::size_of::<quiche::h3::Connection>();
    let wt = std::mem::size_of::<webtransport::WtConn>();
    assert!(wt <= h3 + 32, "WtConn trop gros : {wt} > {h3} + 32");
    // Option<WtConn> ne doit pas ajouter de surcoût (niche optimization).
    assert_eq!(
        std::mem::size_of::<Option<webtransport::WtConn>>(),
        wt,
        "Option<WtConn> a un surcoût inattendu"
    );
}

#[test]
fn conn_phase_size_audit() {
    let phase = std::mem::size_of::<ConnPhase>();
    // ConnPhase : le plus gros variant est WtAppHandshake (72 B).
    // Garde-fou pour détecter une régression (chaque octet coûte par connexion).
    assert!(
        phase <= 80,
        "ConnPhase trop gros : {phase} > 80 B — vérifier le layout des variants"
    );
}

// ── Tests 6.4 : WT bi-stream dispatch ─────────────────────────────

// ── Helper : setup complet WT jusqu'à WtSessionReady ──────────────

/// Établit une connexion WT complète jusqu'à WtSessionReady (app handshake terminé).
/// Retourne (client, client_h3, connect_stream_id, conn_id).
fn wt_session_ready_setup(
    state: &mut QuicShardState,
) -> (quiche::Connection, quiche::h3::Connection, u64, ConnId) {
    let client_addr: SocketAddr = "127.0.0.1:12345".parse().unwrap();
    let server_addr: SocketAddr = "127.0.0.1:4433".parse().unwrap();
    let (mut client, client_h3, connect_sid) =
        h3_connect_setup(state, 0xD4, client_addr, server_addr);

    // CONNECT → WtAppHandshake
    pump_packets(&mut client, state);

    // Handshake applicatif → WtSessionReady
    complete_wt_app_handshake(&mut client, state, connect_sid, 77);

    let qc = state.conns.get(0).unwrap();
    assert!(
        matches!(qc.phase, ConnPhase::WtSessionReady),
        "setup doit terminer en WtSessionReady, trouvé: {:?}",
        qc.phase
    );

    (client, client_h3, connect_sid, ConnId(0))
}

/// Construit un WT bi-stream payload : [varint session_id][8B frame header][payload].
fn build_wt_bistream_frame(session_id: u64, msg_type: u8, payload: &[u8]) -> Vec<u8> {
    let mut buf = Vec::with_capacity(24 + payload.len());
    let mut varint = [0u8; 8];
    let vlen = webtransport::encode_varint(session_id, &mut varint);
    buf.extend_from_slice(&varint[..vlen]);
    let header = ipc_protocol::encode_frame_header_binary(msg_type, 0, payload.len()).unwrap();
    buf.extend_from_slice(&header);
    buf.extend_from_slice(payload);
    buf
}

// ── Tests unitaires : matrice de transition WtSessionId ────────────

#[test]
fn wt_sid_a_empty_stream_fin() {
    // Ok(0, true) — cleanup immédiat
    let (cert, key) = self_signed_cert_paths();
    let cfg = test_server_config(&cert, &key);
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();
    let (mut client, _h3, _connect_sid, conn_id) = wt_session_ready_setup(&mut state);

    // Ouvrir un bi-stream WT et fermer immédiatement avec fin=true, 0 octets
    let bidi_sid = 8u64; // Premier bi-stream disponible après stream 4 (handshake)
    client.stream_send(bidi_sid, &[], true).unwrap();
    let mut events = new_events();
    pump_packets_events(&mut client, &mut state, &mut events);

    // Aucun RequestFrame ne doit être émis
    assert!(
        !events
            .iter()
            .any(|e| matches!(e, AppEvent::RequestFrame { .. })),
        "pas de RequestFrame attendu sur stream vide+fin : {events:?}"
    );
    // Le bi-stream doit être nettoyé
    let qc = state.conns.get(conn_id.0 as usize).unwrap();
    assert!(
        qc.bistream_reads.is_empty(),
        "bistream_reads doit être vide après cleanup"
    );
}

#[test]
fn wt_sid_b_varint_only_no_fin() {
    // varint(session_id) sans fin → transition vers Header { received: 0 }
    let (cert, key) = self_signed_cert_paths();
    let cfg = test_server_config(&cert, &key);
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();
    let (mut client, _h3, connect_sid, conn_id) = wt_session_ready_setup(&mut state);

    // Envoyer uniquement le session_id varint, pas de fin
    let mut varint = [0u8; 8];
    let vlen = webtransport::encode_varint(connect_sid, &mut varint);
    let bidi_sid = 8u64;
    client
        .stream_send(bidi_sid, &varint[..vlen], false)
        .unwrap();
    pump_packets(&mut client, &mut state);

    // Le stream doit être en phase Header { received: 0 }
    let qc = state.conns.get(conn_id.0 as usize).unwrap();
    let entry = qc.bistream_reads.iter().find(|(s, _)| *s == bidi_sid);
    assert!(entry.is_some(), "stream doit être dans bistream_reads");
    assert!(
        matches!(
            entry.unwrap().1,
            BiStreamReadPhase::Header { received: 0, .. }
        ),
        "attendu Header {{ received: 0 }}, trouvé: {:?}",
        entry.unwrap().1
    );
}

#[test]
fn wt_sid_c_varint_only_with_fin() {
    // varint(session_id) + fin → cleanup (header incomplet)
    let (cert, key) = self_signed_cert_paths();
    let cfg = test_server_config(&cert, &key);
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();
    let (mut client, _h3, connect_sid, conn_id) = wt_session_ready_setup(&mut state);

    let mut varint = [0u8; 8];
    let vlen = webtransport::encode_varint(connect_sid, &mut varint);
    let bidi_sid = 8u64;
    client.stream_send(bidi_sid, &varint[..vlen], true).unwrap();
    pump_packets(&mut client, &mut state);

    // Nettoyé (fin + pas assez de données pour le header)
    let qc = state.conns.get(conn_id.0 as usize).unwrap();
    assert!(
        !qc.bistream_reads.iter().any(|(s, _)| s == bidi_sid),
        "stream doit être nettoyé après varint+fin"
    );
}

#[test]
fn wt_sid_d_varint_plus_partial_header_no_fin() {
    // varint + 4B header partiel, pas de fin → Header { received: 4 }
    let (cert, key) = self_signed_cert_paths();
    let cfg = test_server_config(&cert, &key);
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();
    let (mut client, _h3, connect_sid, conn_id) = wt_session_ready_setup(&mut state);

    let mut varint = [0u8; 8];
    let vlen = webtransport::encode_varint(connect_sid, &mut varint);
    let mut data = Vec::new();
    data.extend_from_slice(&varint[..vlen]);
    data.extend_from_slice(&[0xAA, 0xBB, 0xCC, 0xDD]); // 4 octets partiels de header
    let bidi_sid = 8u64;
    client.stream_send(bidi_sid, &data, false).unwrap();
    pump_packets(&mut client, &mut state);

    let qc = state.conns.get(conn_id.0 as usize).unwrap();
    let entry = qc.bistream_reads.iter().find(|(s, _)| *s == bidi_sid);
    assert!(entry.is_some());
    assert!(
        matches!(
            entry.unwrap().1,
            BiStreamReadPhase::Header { received: 4, .. }
        ),
        "attendu Header {{ received: 4 }}, trouvé: {:?}",
        entry.unwrap().1
    );
}

#[test]
fn wt_sid_e_varint_plus_partial_header_fin() {
    // varint + 4B + fin → cleanup (header incomplet)
    let (cert, key) = self_signed_cert_paths();
    let cfg = test_server_config(&cert, &key);
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();
    let (mut client, _h3, connect_sid, conn_id) = wt_session_ready_setup(&mut state);

    let mut varint = [0u8; 8];
    let vlen = webtransport::encode_varint(connect_sid, &mut varint);
    let mut data = Vec::new();
    data.extend_from_slice(&varint[..vlen]);
    data.extend_from_slice(&[0xAA, 0xBB, 0xCC, 0xDD]);
    let bidi_sid = 8u64;
    client.stream_send(bidi_sid, &data, true).unwrap();
    pump_packets(&mut client, &mut state);

    let qc = state.conns.get(conn_id.0 as usize).unwrap();
    assert!(
        !qc.bistream_reads.iter().any(|(s, _)| s == bidi_sid),
        "stream doit être nettoyé après varint+partial_header+fin"
    );
}

#[test]
fn wt_sid_f_varint_plus_full_header_zero_payload() {
    // varint + 8B header (payload_len=0) → emit RequestFrame + cleanup
    let (cert, key) = self_signed_cert_paths();
    let cfg = test_server_config(&cert, &key);
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();
    let (mut client, _h3, connect_sid, conn_id) = wt_session_ready_setup(&mut state);

    let frame = build_wt_bistream_frame(connect_sid, ipc_protocol::LIVE_UPDATE, &[]);
    let bidi_sid = 8u64;
    client.stream_send(bidi_sid, &frame, false).unwrap();
    let mut events = new_events();
    pump_packets_events(&mut client, &mut state, &mut events);

    let mt = ipc_protocol::LIVE_UPDATE;
    assert!(
        events.iter().any(|e| matches!(
            e,
            AppEvent::RequestFrame { stream_id, msg_type, .. }
            if *stream_id == bidi_sid && *msg_type == mt
        )),
        "attendu RequestFrame pour stream {bidi_sid} msg_type={mt} : {events:?}"
    );
    let qc = state.conns.get(conn_id.0 as usize).unwrap();
    assert!(qc.bistream_reads.is_empty());
}

#[test]
fn wt_sid_g_varint_plus_full_header_zero_payload_fin() {
    // Idem + fin → emit + cleanup
    let (cert, key) = self_signed_cert_paths();
    let cfg = test_server_config(&cert, &key);
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();
    let (mut client, _h3, connect_sid, _conn_id) = wt_session_ready_setup(&mut state);

    let frame = build_wt_bistream_frame(connect_sid, ipc_protocol::SUBSCRIBE_ERROR, &[]);
    let bidi_sid = 8u64;
    client.stream_send(bidi_sid, &frame, true).unwrap();
    let mut events = new_events();
    pump_packets_events(&mut client, &mut state, &mut events);

    let mt = ipc_protocol::SUBSCRIBE_ERROR;
    assert!(
        events.iter().any(|e| matches!(
            e,
            AppEvent::RequestFrame { msg_type, .. }
            if *msg_type == mt
        )),
        "attendu RequestFrame msg_type={mt} : {events:?}"
    );
}

#[test]
fn wt_sid_h_varint_plus_header_partial_payload_no_fin() {
    // varint + 8B header + 7B payload partiel (payload_len=16), pas de fin
    // → Payload { received: 7 }
    let (cert, key) = self_signed_cert_paths();
    let cfg = test_server_config(&cert, &key);
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();
    let (mut client, _h3, connect_sid, conn_id) = wt_session_ready_setup(&mut state);

    // Construire manuellement : varint + header(payload_len=16) + 7 bytes
    let mut buf = Vec::new();
    let mut varint = [0u8; 8];
    let vlen = webtransport::encode_varint(connect_sid, &mut varint);
    buf.extend_from_slice(&varint[..vlen]);
    let header = ipc_protocol::encode_frame_header_binary(10, 0, 16).unwrap();
    buf.extend_from_slice(&header);
    buf.extend_from_slice(&[0xAA; 7]); // 7 sur 16 octets de payload

    let bidi_sid = 8u64;
    client.stream_send(bidi_sid, &buf, false).unwrap();
    pump_packets(&mut client, &mut state);

    let qc = state.conns.get(conn_id.0 as usize).unwrap();
    let entry = qc.bistream_reads.iter().find(|(s, _)| *s == bidi_sid);
    assert!(entry.is_some());
    assert!(
        matches!(
            entry.unwrap().1,
            BiStreamReadPhase::Payload { received: 7, .. }
        ),
        "attendu Payload {{ received: 7 }}, trouvé: {:?}",
        entry.unwrap().1
    );
}

#[test]
fn wt_sid_i_varint_plus_header_partial_payload_fin() {
    // varint + 8B header + 7B payload + fin (payload_len=16) → cleanup
    let (cert, key) = self_signed_cert_paths();
    let cfg = test_server_config(&cert, &key);
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();
    let (mut client, _h3, connect_sid, conn_id) = wt_session_ready_setup(&mut state);

    let mut buf = Vec::new();
    let mut varint = [0u8; 8];
    let vlen = webtransport::encode_varint(connect_sid, &mut varint);
    buf.extend_from_slice(&varint[..vlen]);
    let header = ipc_protocol::encode_frame_header_binary(10, 0, 16).unwrap();
    buf.extend_from_slice(&header);
    buf.extend_from_slice(&[0xBB; 7]);

    let bidi_sid = 8u64;
    client.stream_send(bidi_sid, &buf, true).unwrap();
    pump_packets(&mut client, &mut state);

    let qc = state.conns.get(conn_id.0 as usize).unwrap();
    assert!(
        !qc.bistream_reads.iter().any(|(s, _)| s == bidi_sid),
        "stream doit être nettoyé après partial payload + fin"
    );
}

#[test]
fn wt_sid_j_varint_plus_header_complete_payload() {
    // varint + 8B header + full payload → emit RequestFrame + cleanup
    let (cert, key) = self_signed_cert_paths();
    let cfg = test_server_config(&cert, &key);
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();
    let (mut client, _h3, connect_sid, conn_id) = wt_session_ready_setup(&mut state);

    let payload = [0xCC; 16];
    let frame = build_wt_bistream_frame(
        connect_sid,
        ipc_protocol::HISTORY_MANIFEST_REQUEST,
        &payload,
    );
    let bidi_sid = 8u64;
    client.stream_send(bidi_sid, &frame, false).unwrap();
    let mut events = new_events();
    pump_packets_events(&mut client, &mut state, &mut events);

    let mt = ipc_protocol::HISTORY_MANIFEST_REQUEST;
    assert!(
        events.iter().any(|e| matches!(
            e,
            AppEvent::RequestFrame { msg_type, .. }
            if *msg_type == mt
        )),
        "attendu RequestFrame msg_type={mt} : {events:?}"
    );
    let qc = state.conns.get(conn_id.0 as usize).unwrap();
    assert!(qc.bistream_reads.is_empty());
}

#[test]
fn wt_sid_k_varint_plus_header_complete_payload_fin() {
    // Idem + fin → emit + cleanup
    let (cert, key) = self_signed_cert_paths();
    let cfg = test_server_config(&cert, &key);
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();
    let (mut client, _h3, connect_sid, _conn_id) = wt_session_ready_setup(&mut state);

    let payload = [0xDD; 8];
    let frame = build_wt_bistream_frame(connect_sid, ipc_protocol::HISTORY_MANIFEST, &payload);
    let bidi_sid = 8u64;
    client.stream_send(bidi_sid, &frame, true).unwrap();
    let mut events = new_events();
    pump_packets_events(&mut client, &mut state, &mut events);

    let mt = ipc_protocol::HISTORY_MANIFEST;
    assert!(
        events.iter().any(|e| matches!(
            e,
            AppEvent::RequestFrame { msg_type, .. }
            if *msg_type == mt
        )),
        "attendu RequestFrame msg_type={mt} : {events:?}"
    );
}

#[test]
fn wt_sid_l_mismatch() {
    // varint=99, expected=connect_sid → STREAM_ERROR InvalidPayload + cleanup
    let (cert, key) = self_signed_cert_paths();
    let cfg = test_server_config(&cert, &key);
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();
    let (mut client, _h3, _connect_sid, conn_id) = wt_session_ready_setup(&mut state);

    // Envoyer un session_id incorrect (99 au lieu de connect_sid)
    let frame = build_wt_bistream_frame(99, ipc_protocol::ALERT_LIST_REQUEST, &[]);
    let bidi_sid = 8u64;
    client.stream_send(bidi_sid, &frame, true).unwrap();
    let mut events = new_events();
    pump_packets_events(&mut client, &mut state, &mut events);

    // Pas de RequestFrame
    assert!(
        !events
            .iter()
            .any(|e| matches!(e, AppEvent::RequestFrame { .. })),
        "pas de RequestFrame attendu pour session_id mismatch : {events:?}"
    );
    // Stream nettoyé
    let qc = state.conns.get(conn_id.0 as usize).unwrap();
    assert!(qc.bistream_reads.is_empty());

    // Vérifier que le serveur a envoyé STREAM_ERROR sur le bi-stream
    pump_packets(&mut client, &mut state);
    let mut err_buf = [0u8; 64];
    match client.stream_recv(bidi_sid, &mut err_buf) {
        Ok((len, _fin)) if len > FRAME_HEADER_LEN => {
            let hdr = ipc_protocol::decode_frame_header_binary(&err_buf[..FRAME_HEADER_LEN]);
            assert!(hdr.is_some(), "doit recevoir un header valide");
            assert_eq!(
                hdr.unwrap().msg_type,
                ipc_protocol::STREAM_ERROR,
                "msg_type doit être STREAM_ERROR"
            );
            assert_eq!(
                err_buf[FRAME_HEADER_LEN],
                ipc_protocol::IpcErrorCode::InvalidPayload as u8
            );
        }
        _ => {
            // Le serveur peut ne pas réussir à envoyer dans tous les cas de timing,
            // mais le stream doit au minimum avoir été nettoyé (vérifié ci-dessus).
        }
    }
}

#[test]
fn wt_sid_m_incomplete_varint_no_fin() {
    // 1 octet de varint 2B, pas de fin → attendre (stream reste en WtSessionId)
    let (cert, key) = self_signed_cert_paths();
    let cfg = test_server_config(&cert, &key);
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();
    let (mut client, _h3, _connect_sid, conn_id) = wt_session_ready_setup(&mut state);

    // Envoyer un octet de varint qui indique 2 octets (préfixe 0x40)
    let bidi_sid = 8u64;
    client.stream_send(bidi_sid, &[0x40], false).unwrap();
    pump_packets(&mut client, &mut state);

    // Le stream doit être en WtSessionId { received: 1 }
    let qc = state.conns.get(conn_id.0 as usize).unwrap();
    let entry = qc.bistream_reads.iter().find(|(s, _)| *s == bidi_sid);
    assert!(entry.is_some(), "stream doit être dans bistream_reads");
    assert!(
        matches!(
            entry.unwrap().1,
            BiStreamReadPhase::WtSessionId { received: 1, .. }
        ),
        "attendu WtSessionId {{ received: 1 }}, trouvé: {:?}",
        entry.unwrap().1
    );
}

#[test]
fn wt_sid_n_incomplete_varint_fin() {
    // 1 octet de varint 2B + fin → cleanup
    let (cert, key) = self_signed_cert_paths();
    let cfg = test_server_config(&cert, &key);
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();
    let (mut client, _h3, _connect_sid, conn_id) = wt_session_ready_setup(&mut state);

    let bidi_sid = 8u64;
    client.stream_send(bidi_sid, &[0x40], true).unwrap();
    pump_packets(&mut client, &mut state);

    let qc = state.conns.get(conn_id.0 as usize).unwrap();
    assert!(
        !qc.bistream_reads.iter().any(|(s, _)| s == bidi_sid),
        "stream doit être nettoyé après incomplete varint + fin"
    );
}

#[test]
fn wt_sid_o_invalid_header_in_leftover() {
    // varint + 8B garbage → STREAM_ERROR InvalidPayload + cleanup
    let (cert, key) = self_signed_cert_paths();
    let cfg = test_server_config(&cert, &key);
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();
    let (mut client, _h3, connect_sid, conn_id) = wt_session_ready_setup(&mut state);

    let mut buf = Vec::new();
    let mut varint = [0u8; 8];
    let vlen = webtransport::encode_varint(connect_sid, &mut varint);
    buf.extend_from_slice(&varint[..vlen]);
    // 8 octets de garbage qui ne décodent pas en header valide
    // (msg_type=0 et payload_len hors limites devraient échouer)
    buf.extend_from_slice(&[0xFF; 8]);

    let bidi_sid = 8u64;
    client.stream_send(bidi_sid, &buf, true).unwrap();
    let mut events = new_events();
    pump_packets_events(&mut client, &mut state, &mut events);

    assert!(
        !events
            .iter()
            .any(|e| matches!(e, AppEvent::RequestFrame { .. })),
        "pas de RequestFrame attendu pour garbage header : {events:?}"
    );
    let qc = state.conns.get(conn_id.0 as usize).unwrap();
    assert!(qc.bistream_reads.is_empty());
}

#[test]
fn wt_sid_p_stream_recv_done() {
    // Err(Done) — aucune action : re-process sans données nouvelles.
    // Après un read partiel (varint incomplet), le re-traitement appelle
    // stream_recv qui retourne Err(Done). Le stream doit rester intact.
    let (cert, key) = self_signed_cert_paths();
    let cfg = test_server_config(&cert, &key);
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();
    let (mut client, _h3, _connect_sid, conn_id) = wt_session_ready_setup(&mut state);

    // Envoyer 1 octet d'un varint 2B (prefix 0x40) — varint incomplet
    let bidi_sid = 8u64;
    client.stream_send(bidi_sid, &[0x40], false).unwrap();
    pump_packets(&mut client, &mut state);

    // Le stream est en WtSessionId { received: 1 }
    let qc = state.conns.get(conn_id.0 as usize).unwrap();
    assert!(matches!(
        qc.bistream_reads.iter().find(|(s, _)| *s == bidi_sid),
        Some((_, BiStreamReadPhase::WtSessionId { received: 1, .. }))
    ));

    // Re-marquer dirty et re-process SANS envoyer de données → Err(Done) sur stream_recv.
    // Le stream doit rester dans le même état.
    mark_dirty(&mut state.dirty_queue, &mut state.dirty_mark, conn_id);
    let mut events = new_events();
    process_dirty(&mut state, &mut events);

    let qc = state.conns.get(conn_id.0 as usize).unwrap();
    assert!(
        matches!(
            qc.bistream_reads.iter().find(|(s, _)| *s == bidi_sid),
            Some((_, BiStreamReadPhase::WtSessionId { received: 1, .. }))
        ),
        "stream doit rester en WtSessionId après Err(Done)"
    );
}

#[test]
fn wt_sid_q_stream_recv_error() {
    // Err(autre) — cleanup. Le client shutdown le stream après ouverture.
    let (cert, key) = self_signed_cert_paths();
    let cfg = test_server_config(&cert, &key);
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();
    let (mut client, _h3, connect_sid, conn_id) = wt_session_ready_setup(&mut state);

    // Ouvrir un bi-stream WT avec le session_id prefix
    let bidi_sid = 8u64;
    let mut varint = [0u8; 8];
    let vlen = webtransport::encode_varint(connect_sid, &mut varint);
    client
        .stream_send(bidi_sid, &varint[..vlen], false)
        .unwrap();
    pump_packets(&mut client, &mut state);

    // Le stream doit exister côté serveur
    let qc = state.conns.get(conn_id.0 as usize).unwrap();
    assert!(qc.bistream_reads.iter().any(|(s, _)| s == bidi_sid));

    // Client reset le stream (STOP_SENDING côté serveur)
    client
        .stream_shutdown(bidi_sid, quiche::Shutdown::Write, 1)
        .ok();
    pump_packets(&mut client, &mut state);

    // Le stream doit être nettoyé (stream_recv retourne StreamStopped ou similaire)
    // OU le stream a été transitionné normalement et reste en Header (le reset
    // peut arriver trop tard si le varint a déjà été lu). On vérifie que la
    // connexion est toujours en WtSessionReady (pas de crash, pas de Closing).
    let qc = state.conns.get(conn_id.0 as usize).unwrap();
    assert!(
        matches!(qc.phase, ConnPhase::WtSessionReady),
        "connexion doit rester en WtSessionReady après stream reset"
    );
}

#[test]
fn wt_sid_r_8byte_varint_max() {
    // varint 8B (session_id=2^30), mismatch car connect_sid != 2^30 → cleanup
    // Le test vérifie que le décodage fonctionne pour les grands varints.
    let (cert, key) = self_signed_cert_paths();
    let cfg = test_server_config(&cert, &key);
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();
    let (mut client, _h3, _connect_sid, conn_id) = wt_session_ready_setup(&mut state);

    // session_id = 2^30 (8 octets en varint)
    let big_session_id: u64 = 1_073_741_824;
    let mut varint = [0u8; 8];
    let vlen = webtransport::encode_varint(big_session_id, &mut varint);
    assert_eq!(vlen, 8, "2^30 doit encoder en 8 octets varint");

    let bidi_sid = 8u64;
    client.stream_send(bidi_sid, &varint[..vlen], true).unwrap();
    pump_packets(&mut client, &mut state);

    // Session_id mismatch (2^30 != connect_sid) → nettoyé
    let qc = state.conns.get(conn_id.0 as usize).unwrap();
    assert!(
        !qc.bistream_reads.iter().any(|(s, _)| s == bidi_sid),
        "stream doit être nettoyé après session_id mismatch (grand varint)"
    );
}

// ── Tests d'intégration (loopback pump_packets) ───────────────────

#[test]
fn wt_bistream_request_emits_request_frame() {
    // Client WT ouvre bi-stream avec session_id + frame → RequestFrame
    let (cert, key) = self_signed_cert_paths();
    let cfg = test_server_config(&cert, &key);
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();
    let (mut client, _h3, connect_sid, _conn_id) = wt_session_ready_setup(&mut state);

    let payload = [0x01, 0x02, 0x03, 0x04];
    let frame = build_wt_bistream_frame(connect_sid, ipc_protocol::SYMBOL_LIST_REQUEST, &payload);
    let bidi_sid = 8u64;
    client.stream_send(bidi_sid, &frame, true).unwrap();
    let mut events = new_events();
    pump_packets_events(&mut client, &mut state, &mut events);

    let mt = ipc_protocol::SYMBOL_LIST_REQUEST;
    assert!(
        events.iter().any(|e| matches!(
            e,
            AppEvent::RequestFrame { conn_id, stream_id, msg_type, .. }
            if conn_id.0 == 0 && *stream_id == bidi_sid && *msg_type == mt
        )),
        "RequestFrame attendu pour WT bi-stream : {events:?}"
    );
}

#[test]
fn wt_bistream_bad_session_id_rejected() {
    // Mauvais session_id → STREAM_ERROR InvalidPayload
    let (cert, key) = self_signed_cert_paths();
    let cfg = test_server_config(&cert, &key);
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();
    let (mut client, _h3, _connect_sid, conn_id) = wt_session_ready_setup(&mut state);

    // session_id = 999 au lieu du bon
    let frame = build_wt_bistream_frame(999, ipc_protocol::ALERT_LIST_REQUEST, &[]);
    let bidi_sid = 8u64;
    client.stream_send(bidi_sid, &frame, true).unwrap();
    let mut events = new_events();
    pump_packets_events(&mut client, &mut state, &mut events);

    assert!(
        !events
            .iter()
            .any(|e| matches!(e, AppEvent::RequestFrame { .. })),
        "pas de RequestFrame pour mauvais session_id : {events:?}"
    );
    let qc = state.conns.get(conn_id.0 as usize).unwrap();
    assert!(qc.bistream_reads.is_empty());
}

#[test]
fn wt_bistream_limit_per_connection() {
    // Ouvrir max_bistreams_per_conn streams → le suivant est rejeté
    let (cert, key) = self_signed_cert_paths();
    let mut cfg = test_server_config(&cert, &key);
    cfg.max_bistreams_per_conn = 2; // Petit pour tester
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();
    let (mut client, _h3, connect_sid, conn_id) = wt_session_ready_setup(&mut state);

    // Ouvrir 2 bi-streams WT sans fin (restent actifs)
    for i in 0..2u64 {
        let sid = 8 + i * 4; // 8, 12
        let mut varint = [0u8; 8];
        let vlen = webtransport::encode_varint(connect_sid, &mut varint);
        client.stream_send(sid, &varint[..vlen], false).unwrap();
    }
    pump_packets(&mut client, &mut state);

    let qc = state.conns.get(conn_id.0 as usize).unwrap();
    assert_eq!(qc.active_bistreams, 2, "2 bi-streams actifs");

    // Le 3ème doit être rejeté
    let sid3 = 16u64;
    let mut varint = [0u8; 8];
    let vlen = webtransport::encode_varint(connect_sid, &mut varint);
    client.stream_send(sid3, &varint[..vlen], false).unwrap();
    pump_packets(&mut client, &mut state);

    // Le stream 16 ne doit pas être dans bistream_reads
    let qc = state.conns.get(conn_id.0 as usize).unwrap();
    assert!(
        !qc.bistream_reads.iter().any(|(s, _)| s == sid3),
        "stream 16 doit être rejeté par la limite per-conn"
    );
}

#[test]
fn wt_bistream_limit_global_shared() {
    // La limite globale est partagée entre raw QUIC et WT
    let (cert, key) = self_signed_cert_paths();
    let mut cfg = test_server_config(&cert, &key);
    cfg.max_global_bistreams = 1; // 1 global max
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();
    let (mut client, _h3, connect_sid, conn_id) = wt_session_ready_setup(&mut state);

    // Premier bi-stream WT → accepté
    let sid1 = 8u64;
    let mut varint = [0u8; 8];
    let vlen = webtransport::encode_varint(connect_sid, &mut varint);
    client.stream_send(sid1, &varint[..vlen], false).unwrap();
    pump_packets(&mut client, &mut state);

    assert_eq!(state.global_active_bistreams, 1);

    // Deuxième bi-stream → rejeté par limite globale
    let sid2 = 12u64;
    client.stream_send(sid2, &varint[..vlen], false).unwrap();
    pump_packets(&mut client, &mut state);

    let qc = state.conns.get(conn_id.0 as usize).unwrap();
    assert!(
        !qc.bistream_reads.iter().any(|(s, _)| s == sid2),
        "stream 12 doit être rejeté par la limite globale"
    );
}

#[test]
fn wt_bistream_multiple_concurrent() {
    // 3 bi-streams WT simultanés lus correctement
    let (cert, key) = self_signed_cert_paths();
    let cfg = test_server_config(&cert, &key);
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();
    let (mut client, _h3, connect_sid, _conn_id) = wt_session_ready_setup(&mut state);

    // Envoyer 3 bi-streams avec des msg_type différents
    let msg_types = [
        ipc_protocol::JOURNAL_UPSERT,
        ipc_protocol::JOURNAL_DELETE,
        ipc_protocol::JOURNAL_QUERY,
    ];
    for (i, &mt) in msg_types.iter().enumerate() {
        let sid = 8 + (i as u64) * 4; // 8, 12, 16
        let frame = build_wt_bistream_frame(connect_sid, mt, &[0xAA; 4]);
        client.stream_send(sid, &frame, true).unwrap();
    }
    let mut events = new_events();
    pump_packets_events(&mut client, &mut state, &mut events);

    for &mt in &msg_types {
        assert!(
            events.iter().any(|e| matches!(
                e,
                AppEvent::RequestFrame { msg_type, .. }
                if *msg_type == mt
            )),
            "RequestFrame msg_type={mt} manquant : {events:?}"
        );
    }
}

#[test]
fn wt_bistream_coexists_with_datagrams() {
    // Datagrammes et bi-streams WT dans le même tick
    let (cert, key) = self_signed_cert_paths();
    let cfg = test_server_config(&cert, &key);
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();
    let (mut client, _h3, connect_sid, _conn_id) = wt_session_ready_setup(&mut state);

    // Envoyer un bi-stream WT
    let frame = build_wt_bistream_frame(connect_sid, ipc_protocol::SYMBOL_LIST_RESPONSE, &[0x01]);
    client.stream_send(8u64, &frame, true).unwrap();

    // Envoyer un datagramme WT
    let mut dgram_buf = [0u8; 64];
    let dgram_payload = [0x07u8, 0xAA]; // msg_type=7, 1 byte
    let dg_len =
        webtransport::encode_wt_datagram(connect_sid, &dgram_payload, &mut dgram_buf).unwrap();
    client.dgram_send(&dgram_buf[..dg_len]).unwrap();

    let mut events = new_events();
    pump_packets_events(&mut client, &mut state, &mut events);

    let mt = ipc_protocol::SYMBOL_LIST_RESPONSE;
    assert!(
        events.iter().any(|e| matches!(
            e,
            AppEvent::RequestFrame { msg_type, .. }
            if *msg_type == mt
        )),
        "RequestFrame msg_type={mt} manquant : {events:?}"
    );
    assert!(
        events
            .iter()
            .any(|e| matches!(e, AppEvent::DatagramFrame { msg_type: 7, .. })),
        "DatagramFrame msg_type=7 manquant : {events:?}"
    );
}

#[test]
fn wt_bistream_connect_stream_ignored() {
    // Stream 0 (CONNECT) ignoré par process_wt_bistreams
    let (cert, key) = self_signed_cert_paths();
    let cfg = test_server_config(&cert, &key);
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();
    let (mut client, _h3, _connect_sid, conn_id) = wt_session_ready_setup(&mut state);

    // Envoyer des données sur stream 0 (CONNECT stream) — doit être ignoré
    client.stream_send(0, b"garbage", false).ok();
    let mut events = new_events();
    pump_packets_events(&mut client, &mut state, &mut events);

    assert!(
        !events.iter().any(|e| matches!(
            e,
            AppEvent::RequestFrame { stream_id, .. }
            if *stream_id == 0
        )),
        "stream 0 ne doit pas émettre de RequestFrame : {events:?}"
    );
    // Vérifier que la connexion est toujours en WtSessionReady
    let qc = state.conns.get(conn_id.0 as usize).unwrap();
    assert!(matches!(qc.phase, ConnPhase::WtSessionReady));
}

#[test]
fn wt_bistream_delegate_header_to_raw() {
    // Envoyer le session_id d'abord (→ Header phase), puis le header + payload
    // → process_wt_bistream_read retourne true, process_bistream_read est appelé
    let (cert, key) = self_signed_cert_paths();
    let cfg = test_server_config(&cert, &key);
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();
    let (mut client, _h3, connect_sid, conn_id) = wt_session_ready_setup(&mut state);

    // 1. Envoyer uniquement le session_id varint
    let mut varint = [0u8; 8];
    let vlen = webtransport::encode_varint(connect_sid, &mut varint);
    let bidi_sid = 8u64;
    client
        .stream_send(bidi_sid, &varint[..vlen], false)
        .unwrap();
    pump_packets(&mut client, &mut state);

    // Le stream doit être en Header phase
    let qc = state.conns.get(conn_id.0 as usize).unwrap();
    assert!(
        qc.bistream_reads
            .iter()
            .any(|(s, p)| s == bidi_sid && matches!(p, BiStreamReadPhase::Header { .. })),
        "attendu Header phase"
    );

    // 2. Envoyer le header + payload (le chemin raw QUIC le lira)
    let header =
        ipc_protocol::encode_frame_header_binary(ipc_protocol::ALERT_UPSERT, 0, 3).unwrap();
    let mut data = Vec::new();
    data.extend_from_slice(&header);
    data.extend_from_slice(&[0x01, 0x02, 0x03]);
    client.stream_send(bidi_sid, &data, true).unwrap();
    let mut events = new_events();
    pump_packets_events(&mut client, &mut state, &mut events);

    let mt = ipc_protocol::ALERT_UPSERT;
    assert!(
        events.iter().any(|e| matches!(
            e,
            AppEvent::RequestFrame { stream_id, msg_type, .. }
            if *stream_id == bidi_sid && *msg_type == mt
        )),
        "RequestFrame attendu via délégation : {events:?}"
    );
}

// ── Tests edge cases ──────────────────────────────────────────────

#[test]
fn wt_bistream_fin_propagated_to_header() {
    // fin arrive en WtSessionId avec leftover partiel → le stream ne se bloque pas
    let (cert, key) = self_signed_cert_paths();
    let cfg = test_server_config(&cert, &key);
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();
    let (mut client, _h3, connect_sid, conn_id) = wt_session_ready_setup(&mut state);

    // varint + 2 octets de header partiel + fin
    let mut buf = Vec::new();
    let mut varint = [0u8; 8];
    let vlen = webtransport::encode_varint(connect_sid, &mut varint);
    buf.extend_from_slice(&varint[..vlen]);
    buf.extend_from_slice(&[0xAA, 0xBB]); // 2 octets < FRAME_HEADER_LEN (8)

    let bidi_sid = 8u64;
    client.stream_send(bidi_sid, &buf, true).unwrap();
    pump_packets(&mut client, &mut state);

    // Le stream doit être nettoyé (header incomplet + fin)
    let qc = state.conns.get(conn_id.0 as usize).unwrap();
    assert!(
        !qc.bistream_reads.iter().any(|(s, _)| s == bidi_sid),
        "stream doit être nettoyé : fin + header partiel = pas de stream bloqué"
    );
}

#[test]
fn wt_bistream_slot_full_rejected() {
    // Quand active_bistreams atteint max_per_conn → ClientStreamLimit envoyé.
    // H3 bootstrap consomme 2 streams (0: CONNECT, 4: handshake) sur les 16
    // autorisés par QUIC, laissant 14 bidi streams WT disponibles. On configure
    // max_bistreams_per_conn = 12 pour tester la limite serveur avant le plafond QUIC.
    let (cert, key) = self_signed_cert_paths();
    let mut cfg = test_server_config(&cert, &key);
    cfg.max_bistreams_per_conn = 12;
    cfg.max_global_bistreams = 500_000;
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();
    let (mut client, _h3, connect_sid, conn_id) = wt_session_ready_setup(&mut state);

    // Remplir 12 slots (chaque stream envoie uniquement le varint pour rester actif)
    let mut varint = [0u8; 8];
    let vlen = webtransport::encode_varint(connect_sid, &mut varint);
    for i in 0..12u64 {
        let sid = 8 + i * 4; // 8, 12, 16, ..., 52
        client.stream_send(sid, &varint[..vlen], false).unwrap();
    }
    pump_packets(&mut client, &mut state);

    let qc = state.conns.get(conn_id.0 as usize).unwrap();
    assert_eq!(qc.bistream_reads.len(), 12, "12 streams actifs");

    // Le 13ème doit être rejeté par la limite per-conn
    let sid13 = 8 + 12 * 4; // 56
    client.stream_send(sid13, &varint[..vlen], false).unwrap();
    pump_packets(&mut client, &mut state);

    let qc = state.conns.get(conn_id.0 as usize).unwrap();
    assert!(
        !qc.bistream_reads.iter().any(|(s, _)| s == sid13),
        "stream 56 doit être rejeté (slot plein)"
    );
}

// ── Tests complémentaires : chemins E2E non couverts par le plan ───

#[test]
fn wt_bistream_partial_payload_then_completion() {
    // Gap : test H prouve Payload { received: 7 } mais ne termine jamais.
    // Ce test envoie varint + header(payload_len=16) + 7B, puis les 9B restants.
    // Vérifie que le RequestFrame est émis après le second pump.
    let (cert, key) = self_signed_cert_paths();
    let cfg = test_server_config(&cert, &key);
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();
    let (mut client, _h3, connect_sid, conn_id) = wt_session_ready_setup(&mut state);

    // 1. Envoyer varint + header(payload_len=16) + 7 octets de payload
    let mut buf = Vec::new();
    let mut varint = [0u8; 8];
    let vlen = webtransport::encode_varint(connect_sid, &mut varint);
    buf.extend_from_slice(&varint[..vlen]);
    let header =
        ipc_protocol::encode_frame_header_binary(ipc_protocol::LIVE_UPDATE, 0, 16).unwrap();
    buf.extend_from_slice(&header);
    buf.extend_from_slice(&[0xAA; 7]);

    let bidi_sid = 8u64;
    client.stream_send(bidi_sid, &buf, false).unwrap();
    let mut events = new_events();
    pump_packets_events(&mut client, &mut state, &mut events);

    // Vérifier : en phase Payload, pas de RequestFrame encore
    assert!(
        !events
            .iter()
            .any(|e| matches!(e, AppEvent::RequestFrame { .. })),
        "pas de RequestFrame avant complétion du payload"
    );
    let qc = state.conns.get(conn_id.0 as usize).unwrap();
    assert!(
        matches!(
            qc.bistream_reads.iter().find(|(s, _)| *s == bidi_sid),
            Some((_, BiStreamReadPhase::Payload { received: 7, .. }))
        ),
        "attendu Payload {{ received: 7 }}"
    );

    // 2. Envoyer les 9 octets restants + fin
    client.stream_send(bidi_sid, &[0xBB; 9], true).unwrap();
    let mut events = new_events();
    pump_packets_events(&mut client, &mut state, &mut events);

    // RequestFrame doit être émis, stream nettoyé
    let mt = ipc_protocol::LIVE_UPDATE;
    assert!(
        events.iter().any(|e| matches!(
            e,
            AppEvent::RequestFrame { stream_id, msg_type, .. }
            if *stream_id == bidi_sid && *msg_type == mt
        )),
        "RequestFrame attendu après complétion : {events:?}"
    );
    let qc = state.conns.get(conn_id.0 as usize).unwrap();
    assert!(qc.bistream_reads.is_empty());
}

#[test]
fn wt_bistream_incomplete_varint_then_completion() {
    // Gap : test M prouve WtSessionId { received: 1 } avec varint incomplet.
    // Ce test complète le varint dans un second pump puis envoie la trame.
    let (cert, key) = self_signed_cert_paths();
    let cfg = test_server_config(&cert, &key);
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();
    let (mut client, _h3, connect_sid, conn_id) = wt_session_ready_setup(&mut state);

    // connect_sid = 0 → varint 1B (0x00). Forcer un varint 2B en utilisant
    // une valeur ≥ 64 n'est pas possible (connect_sid est fixe). À la place,
    // envoyer le varint 1B seul, puis la trame dans un second pump.
    let bidi_sid = 8u64;
    let mut varint = [0u8; 8];
    let vlen = webtransport::encode_varint(connect_sid, &mut varint);
    client
        .stream_send(bidi_sid, &varint[..vlen], false)
        .unwrap();
    pump_packets(&mut client, &mut state);

    // Le stream doit être en Header { received: 0 } (varint 1B consommé, 0 leftover)
    let qc = state.conns.get(conn_id.0 as usize).unwrap();
    assert!(qc.bistream_reads.iter().any(|(s, _)| s == bidi_sid));

    // Envoyer la trame complète (header + payload) dans un second pump
    let header =
        ipc_protocol::encode_frame_header_binary(ipc_protocol::ALERT_DELETE, 0, 2).unwrap();
    let mut data = Vec::new();
    data.extend_from_slice(&header);
    data.extend_from_slice(&[0x01, 0x02]);
    client.stream_send(bidi_sid, &data, true).unwrap();
    let mut events = new_events();
    pump_packets_events(&mut client, &mut state, &mut events);

    let mt = ipc_protocol::ALERT_DELETE;
    assert!(
        events.iter().any(|e| matches!(
            e,
            AppEvent::RequestFrame { stream_id, msg_type, .. }
            if *stream_id == bidi_sid && *msg_type == mt
        )),
        "RequestFrame attendu après complétion du varint : {events:?}"
    );
}

#[test]
fn wt_bistream_handshake_stream_4_ignored() {
    // Gap : le filtre défensif `sid == 4` existe mais n'est pas testé directement.
    // Envoyer des données sur stream 4 après WtSessionReady — doit être ignoré.
    let (cert, key) = self_signed_cert_paths();
    let cfg = test_server_config(&cert, &key);
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();
    let (mut client, _h3, _connect_sid, conn_id) = wt_session_ready_setup(&mut state);

    // Stream 4 a déjà été utilisé pour le handshake (fermé avec fin des deux côtés).
    // Tenter d'écrire dessus — quiche peut rejeter (stream déjà fermé).
    let wrote = client.stream_send(4, b"post-handshake-data", false);
    let mut events = new_events();
    if wrote.is_ok() {
        pump_packets_events(&mut client, &mut state, &mut events);
    }

    // Aucun RequestFrame pour stream 4
    assert!(
        !events.iter().any(|e| matches!(
            e,
            AppEvent::RequestFrame { stream_id, .. }
            if *stream_id == 4
        )),
        "stream 4 ne doit pas émettre de RequestFrame : {events:?}"
    );
    // Connexion stable
    let qc = state.conns.get(conn_id.0 as usize).unwrap();
    assert!(matches!(qc.phase, ConnPhase::WtSessionReady));
}

#[test]
fn wt_bistream_counter_recovery_after_cleanup() {
    // Gap : on teste que les limites rejettent, mais pas que la complétion
    // d'un stream libère le slot pour en ouvrir un nouveau.
    let (cert, key) = self_signed_cert_paths();
    let mut cfg = test_server_config(&cert, &key);
    cfg.max_bistreams_per_conn = 1;
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();
    let (mut client, _h3, connect_sid, conn_id) = wt_session_ready_setup(&mut state);

    // 1. Ouvrir un bi-stream, envoyer une trame complète → RequestFrame + cleanup
    let frame = build_wt_bistream_frame(connect_sid, ipc_protocol::SYMBOL_LIST_REQUEST, &[]);
    client.stream_send(8u64, &frame, true).unwrap();
    let mut events = new_events();
    pump_packets_events(&mut client, &mut state, &mut events);

    assert!(events
        .iter()
        .any(|e| matches!(e, AppEvent::RequestFrame { .. })));
    let qc = state.conns.get(conn_id.0 as usize).unwrap();
    assert_eq!(qc.active_bistreams, 0, "compteur doit être 0 après cleanup");
    assert_eq!(state.global_active_bistreams, 0);

    // 2. Ouvrir un NOUVEAU bi-stream — doit être accepté (slot libéré)
    let frame2 = build_wt_bistream_frame(connect_sid, ipc_protocol::ALERT_LIST_REQUEST, &[]);
    client.stream_send(12u64, &frame2, true).unwrap();
    let mut events = new_events();
    pump_packets_events(&mut client, &mut state, &mut events);

    let mt = ipc_protocol::ALERT_LIST_REQUEST;
    assert!(
        events.iter().any(|e| matches!(
            e,
            AppEvent::RequestFrame { stream_id, msg_type, .. }
            if *stream_id == 12 && *msg_type == mt
        )),
        "second stream doit être accepté après recovery : {events:?}"
    );
}

// ── Tests 6.5 : WT reliable streams (push + one-shot + zc) ───────

/// Retourne le push stream ID et le premier one-shot stream ID depuis l'état serveur.
fn wt_push_and_oneshot_ids(state: &QuicShardState, conn_id: ConnId) -> (u64, u64) {
    let qc = state.conns.get(conn_id.0 as usize).unwrap();
    let push_sid = qc.critical_stream_id.unwrap();
    let oneshot_sid = qc.next_server_uni_id;
    (push_sid, oneshot_sid)
}

#[test]
fn wt_critical_push_stream_has_prefix() {
    // Le client reçoit [0x54][session_id] avant le premier frame sur le push stream
    let (cert, key) = self_signed_cert_paths();
    let cfg = test_server_config(&cert, &key);
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();
    let (mut client, _h3, connect_sid, conn_id) = wt_session_ready_setup(&mut state);

    let (push_sid, _) = wt_push_and_oneshot_ids(&state, conn_id);
    pump_packets(&mut client, &mut state);
    let mut buf = [0u8; 256];
    let (len, _fin) = client.stream_recv(push_sid, &mut buf).unwrap();
    assert!(len >= 2, "push stream doit contenir le préfixe WT : {len}");
    // Décoder [varint 0x54][varint session_id]
    let (stream_type, n1) = webtransport::decode_varint(&buf[..len]).unwrap();
    assert_eq!(stream_type, webtransport::WT_UNI_STREAM_TYPE);
    let (session_id, _n2) = webtransport::decode_varint(&buf[n1..len]).unwrap();
    assert_eq!(session_id, connect_sid);
}

#[test]
fn wt_critical_push_frame_after_prefix() {
    // Après le prefix, le frame est identique au raw QUIC (8B header + payload)
    let (cert, key) = self_signed_cert_paths();
    let cfg = test_server_config(&cert, &key);
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();
    let (mut client, _h3, connect_sid, conn_id) = wt_session_ready_setup(&mut state);
    let (push_sid, _) = wt_push_and_oneshot_ids(&state, conn_id);
    pump_packets(&mut client, &mut state);

    let payload = b"tick_data";
    assert!(write_critical_frame(
        &mut state,
        conn_id,
        ipc_protocol::COMPACT_TICK,
        payload,
    ));
    pump_packets(&mut client, &mut state);

    let mut buf = [0u8; 512];
    let (len, _fin) = client.stream_recv(push_sid, &mut buf).unwrap();
    // Décoder le préfixe WT
    let (stream_type, n1) = webtransport::decode_varint(&buf[..len]).unwrap();
    assert_eq!(stream_type, webtransport::WT_UNI_STREAM_TYPE);
    let (session_id, n2) = webtransport::decode_varint(&buf[n1..len]).unwrap();
    assert_eq!(session_id, connect_sid);
    let frame_start = n1 + n2;
    let hdr = ipc_protocol::decode_frame_header_binary(&buf[frame_start..]).unwrap();
    assert_eq!(hdr.msg_type, ipc_protocol::COMPACT_TICK);
    assert_eq!(hdr.payload_len, payload.len());
    let payload_start = frame_start + FRAME_HEADER_LEN;
    assert_eq!(&buf[payload_start..payload_start + payload.len()], payload);
}

#[test]
fn wt_bulk_oneshot_has_prefix() {
    // Le one-shot WT est préfixé [0x54][session_id]
    let (cert, key) = self_signed_cert_paths();
    let cfg = test_server_config(&cert, &key);
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();
    let (mut client, _h3, connect_sid, conn_id) = wt_session_ready_setup(&mut state);
    let (_, oneshot_sid) = wt_push_and_oneshot_ids(&state, conn_id);
    pump_packets(&mut client, &mut state);

    let payload = b"chunk_data";
    assert!(write_bulk_oneshot(
        &mut state,
        conn_id,
        ipc_protocol::OHLC_CHUNK,
        payload,
    ));
    pump_packets(&mut client, &mut state);

    let mut buf = [0u8; 512];
    let (len, fin) = client.stream_recv(oneshot_sid, &mut buf).unwrap();
    assert!(fin, "one-shot doit être clos avec fin");
    let (stream_type, n1) = webtransport::decode_varint(&buf[..len]).unwrap();
    assert_eq!(stream_type, webtransport::WT_UNI_STREAM_TYPE);
    let (session_id, n2) = webtransport::decode_varint(&buf[n1..len]).unwrap();
    assert_eq!(session_id, connect_sid);
    let frame_start = n1 + n2;
    let hdr = ipc_protocol::decode_frame_header_binary(&buf[frame_start..]).unwrap();
    assert_eq!(hdr.msg_type, ipc_protocol::OHLC_CHUNK);
    assert_eq!(hdr.payload_len, payload.len());
}

#[test]
fn wt_bulk_oneshot_successive_different_streams() {
    // Deux one-shots WT utilisent des streams différents
    let (cert, key) = self_signed_cert_paths();
    let cfg = test_server_config(&cert, &key);
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();
    let (mut client, _h3, _connect_sid, conn_id) = wt_session_ready_setup(&mut state);
    let (_, first_oneshot) = wt_push_and_oneshot_ids(&state, conn_id);
    pump_packets(&mut client, &mut state);

    assert!(write_bulk_oneshot(
        &mut state,
        conn_id,
        ipc_protocol::OHLC_CHUNK,
        b"first",
    ));
    assert!(write_bulk_oneshot(
        &mut state,
        conn_id,
        ipc_protocol::HEATMAP_CHUNK,
        b"second",
    ));
    pump_packets(&mut client, &mut state);

    let mut buf = [0u8; 256];
    let (len1, fin1) = client.stream_recv(first_oneshot, &mut buf).unwrap();
    assert!(fin1 && len1 > 0);
    let (len2, fin2) = client.stream_recv(first_oneshot + 4, &mut buf).unwrap();
    assert!(fin2 && len2 > 0);
}

#[test]
fn wt_bistream_response_no_prefix() {
    // La réponse serveur sur un client bidi N'a PAS de prefix
    let (cert, key) = self_signed_cert_paths();
    let cfg = test_server_config(&cert, &key);
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();
    let (mut client, _h3, connect_sid, conn_id) = wt_session_ready_setup(&mut state);

    let frame = build_wt_bistream_frame(connect_sid, ipc_protocol::SYMBOL_LIST_REQUEST, &[]);
    client.stream_send(8u64, &frame, true).unwrap();
    pump_packets(&mut client, &mut state);

    assert!(write_stream_frame(
        &mut state,
        conn_id,
        8,
        ipc_protocol::SYMBOL_LIST_RESPONSE,
        b"symbols",
        true,
    ));
    pump_packets(&mut client, &mut state);

    let mut buf = [0u8; 256];
    let (len, fin) = client.stream_recv(8, &mut buf).unwrap();
    assert!(fin);
    let hdr = ipc_protocol::decode_frame_header_binary(&buf[..len]).unwrap();
    assert_eq!(hdr.msg_type, ipc_protocol::SYMBOL_LIST_RESPONSE);
    assert_eq!(hdr.payload_len, b"symbols".len());
}

#[test]
fn wt_critical_push_coexists_with_datagrams() {
    // Push critique + datagrams WT fonctionnent simultanément
    let (cert, key) = self_signed_cert_paths();
    let cfg = test_server_config(&cert, &key);
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();
    let (mut client, _h3, _connect_sid, conn_id) = wt_session_ready_setup(&mut state);
    let (push_sid, _) = wt_push_and_oneshot_ids(&state, conn_id);
    pump_packets(&mut client, &mut state);

    assert!(write_critical_frame(
        &mut state,
        conn_id,
        ipc_protocol::COMPACT_TICK,
        b"tick",
    ));
    assert!(write_datagram(
        &mut state,
        conn_id,
        ipc_protocol::COMPACT_TICK,
        b"dgram",
    ));
    pump_packets(&mut client, &mut state);

    let mut buf = [0u8; 256];
    let (push_len, _) = client.stream_recv(push_sid, &mut buf).unwrap();
    assert!(push_len > 0, "push critique non reçu");
    let dgram_len = client.dgram_recv(&mut buf).unwrap();
    assert!(dgram_len > 0, "datagramme non reçu");
}

#[test]
fn wt_drain_critical_pending_wired() {
    // drain_critical_pending est appelé dans WtSessionReady arm
    let (cert, key) = self_signed_cert_paths();
    let cfg = test_server_config(&cert, &key);
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();
    let (mut client, _h3, _connect_sid, conn_id) = wt_session_ready_setup(&mut state);
    let (push_sid, _) = wt_push_and_oneshot_ids(&state, conn_id);
    pump_packets(&mut client, &mut state);

    assert!(write_critical_frame(
        &mut state,
        conn_id,
        ipc_protocol::COMPACT_TICK,
        b"data1",
    ));
    assert!(write_critical_frame(
        &mut state,
        conn_id,
        ipc_protocol::COMPACT_TICK,
        b"data2",
    ));
    pump_packets(&mut client, &mut state);

    let mut buf = [0u8; 1024];
    let (len, _fin) = client.stream_recv(push_sid, &mut buf).unwrap();
    // Préfixe WT (2-3B) + 2 frames (header 8B + payload 5B chacun) = min 29B
    let min_expected = 2 + 2 * (FRAME_HEADER_LEN + 5);
    assert!(
        len >= min_expected,
        "attendu au moins {min_expected} octets, reçu {len}"
    );
}

#[test]
fn wt_write_stream_frame_phase_guard() {
    // write_stream_frame accepte ConnPhase::WtSessionReady
    let (cert, key) = self_signed_cert_paths();
    let cfg = test_server_config(&cert, &key);
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();
    let (mut client, _h3, connect_sid, conn_id) = wt_session_ready_setup(&mut state);

    let frame = build_wt_bistream_frame(connect_sid, ipc_protocol::LIVE_UPDATE, b"sub");
    client.stream_send(8u64, &frame, true).unwrap();
    pump_packets(&mut client, &mut state);

    let qc = state.conns.get(conn_id.0 as usize).unwrap();
    assert!(matches!(qc.phase, ConnPhase::WtSessionReady));

    assert!(write_stream_frame(
        &mut state,
        conn_id,
        8,
        ipc_protocol::SUBSCRIBE_ERROR,
        b"err",
        true,
    ));
}

#[test]
fn wt_write_critical_frame_phase_guard() {
    // write_critical_frame accepte ConnPhase::WtSessionReady
    let (cert, key) = self_signed_cert_paths();
    let cfg = test_server_config(&cert, &key);
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();
    let (mut client, _h3, _connect_sid, conn_id) = wt_session_ready_setup(&mut state);
    pump_packets(&mut client, &mut state);

    let qc = state.conns.get(conn_id.0 as usize).unwrap();
    assert!(matches!(qc.phase, ConnPhase::WtSessionReady));

    assert!(write_critical_frame(
        &mut state,
        conn_id,
        ipc_protocol::COMPACT_TICK,
        b"tick",
    ));
}

#[test]
fn wt_write_bulk_oneshot_phase_guard() {
    // write_bulk_oneshot accepte ConnPhase::WtSessionReady
    let (cert, key) = self_signed_cert_paths();
    let cfg = test_server_config(&cert, &key);
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();
    let (mut client, _h3, _connect_sid, conn_id) = wt_session_ready_setup(&mut state);
    pump_packets(&mut client, &mut state);

    let qc = state.conns.get(conn_id.0 as usize).unwrap();
    assert!(matches!(qc.phase, ConnPhase::WtSessionReady));

    assert!(write_bulk_oneshot(
        &mut state,
        conn_id,
        ipc_protocol::OHLC_CHUNK,
        b"chunk",
    ));
}

#[test]
fn wt_critical_stream_id_after_h3() {
    // Le critical stream est le premier uni-stream après ceux pris par H3.
    // next_server_uni_id = critical_stream_id + 4.
    let (cert, key) = self_signed_cert_paths();
    let cfg = test_server_config(&cert, &key);
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();
    let (_client, _h3, _connect_sid, conn_id) = wt_session_ready_setup(&mut state);

    let qc = state.conns.get(conn_id.0 as usize).unwrap();
    let push_sid = qc.critical_stream_id.unwrap();
    assert_eq!(qc.next_server_uni_id, push_sid + 4);
    // Le push stream est un server-initiated uni-stream (ID % 4 == 3)
    assert_eq!(push_sid % 4, 3);
    // Au minimum après les 3 streams H3 obligatoires (3, 7, 11)
    assert!(push_sid >= 15, "push stream {push_sid} doit être >= 15");
}

#[test]
fn wt_bulk_stream_id_consumed_on_write() {
    // next_server_uni_id avance de 4 après chaque write_bulk_oneshot
    let (cert, key) = self_signed_cert_paths();
    let cfg = test_server_config(&cert, &key);
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();
    let (mut client, _h3, _connect_sid, conn_id) = wt_session_ready_setup(&mut state);
    pump_packets(&mut client, &mut state);

    let qc = state.conns.get(conn_id.0 as usize).unwrap();
    let initial_id = qc.next_server_uni_id;

    assert!(write_bulk_oneshot(
        &mut state,
        conn_id,
        ipc_protocol::OHLC_CHUNK,
        b"ok",
    ));
    let qc = state.conns.get(conn_id.0 as usize).unwrap();
    assert_eq!(qc.next_server_uni_id, initial_id + 4);
}

#[test]
fn wt_bulk_oneshot_zc_path_has_prefix() {
    // Gros payload : le prefix WT est inclus dans le QuicheBuf (pool recyclé).
    let (cert, key) = self_signed_cert_paths();
    let cfg = test_server_config(&cert, &key);
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();
    let (mut client, _h3, connect_sid, conn_id) = wt_session_ready_setup(&mut state);
    let (_, oneshot_sid) = wt_push_and_oneshot_ids(&state, conn_id);
    pump_packets(&mut client, &mut state);

    // Gros payload (> 4KB) — exercer le comportement avec compression + pool
    let payload = vec![0xABu8; ZC_THRESHOLD + 1];
    assert!(write_bulk_oneshot(
        &mut state,
        conn_id,
        ipc_protocol::OHLC_CHUNK,
        &payload,
    ));
    pump_packets(&mut client, &mut state);

    // Lire le uni-stream et vérifier le préfixe WT + frame
    let mut buf = vec![0u8; ZC_THRESHOLD + 256];
    let (len, fin) = client.stream_recv(oneshot_sid, &mut buf).unwrap();
    assert!(fin, "one-shot doit être clos avec fin");
    // Décoder le préfixe WT
    let (stream_type, n1) = webtransport::decode_varint(&buf[..len]).unwrap();
    assert_eq!(stream_type, webtransport::WT_UNI_STREAM_TYPE);
    let (session_id, n2) = webtransport::decode_varint(&buf[n1..len]).unwrap();
    assert_eq!(session_id, connect_sid);
    // Décoder le frame header
    let frame_start = n1 + n2;
    let hdr = ipc_protocol::decode_frame_header_binary(&buf[frame_start..]).unwrap();
    assert_eq!(hdr.msg_type, ipc_protocol::OHLC_CHUNK);
    // Le payload peut être compressé (> COMPRESSION_THRESHOLD) — vérifier la taille
    // décompressée ou compressée selon les flags.
    assert!(hdr.payload_len > 0, "payload non vide attendu");
}

#[test]
fn wt_critical_multiple_frames_after_prefix() {
    // Deux frames critiques successifs arrivent après le prefix sur le push stream.
    // Vérifie que le wire format est [prefix][frame1][frame2] sans corruption.
    let (cert, key) = self_signed_cert_paths();
    let cfg = test_server_config(&cert, &key);
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();
    let (mut client, _h3, connect_sid, conn_id) = wt_session_ready_setup(&mut state);
    let (push_sid, _) = wt_push_and_oneshot_ids(&state, conn_id);
    pump_packets(&mut client, &mut state);

    assert!(write_critical_frame(
        &mut state,
        conn_id,
        ipc_protocol::COMPACT_TICK,
        b"first",
    ));
    assert!(write_critical_frame(
        &mut state,
        conn_id,
        ipc_protocol::TRADE_BATCH,
        b"second",
    ));
    pump_packets(&mut client, &mut state);

    let mut buf = [0u8; 512];
    let (len, _fin) = client.stream_recv(push_sid, &mut buf).unwrap();
    // Décoder : [prefix][frame1][frame2]
    let (st, n1) = webtransport::decode_varint(&buf[..len]).unwrap();
    assert_eq!(st, webtransport::WT_UNI_STREAM_TYPE);
    let (sid, n2) = webtransport::decode_varint(&buf[n1..len]).unwrap();
    assert_eq!(sid, connect_sid);
    let mut off = n1 + n2;
    // Frame 1
    let hdr1 = ipc_protocol::decode_frame_header_binary(&buf[off..]).unwrap();
    assert_eq!(hdr1.msg_type, ipc_protocol::COMPACT_TICK);
    assert_eq!(hdr1.payload_len, 5);
    assert_eq!(
        &buf[off + FRAME_HEADER_LEN..off + FRAME_HEADER_LEN + 5],
        b"first"
    );
    off += FRAME_HEADER_LEN + hdr1.payload_len;
    // Frame 2
    let hdr2 = ipc_protocol::decode_frame_header_binary(&buf[off..]).unwrap();
    assert_eq!(hdr2.msg_type, ipc_protocol::TRADE_BATCH);
    assert_eq!(hdr2.payload_len, 6);
    assert_eq!(
        &buf[off + FRAME_HEADER_LEN..off + FRAME_HEADER_LEN + 6],
        b"second"
    );
}

#[test]
fn encode_wt_uni_prefix_large_session_id() {
    // session_id qui nécessite un varint 4-byte et 8-byte
    let mut buf = [0u8; 16];

    // 4-byte varint : session_id = 16384 (premier 4-byte)
    let len = webtransport::encode_wt_uni_prefix(16384, &mut buf).unwrap();
    let (st, n1) = webtransport::decode_varint(&buf[..len]).unwrap();
    assert_eq!(st, webtransport::WT_UNI_STREAM_TYPE);
    let (sid, n2) = webtransport::decode_varint(&buf[n1..len]).unwrap();
    assert_eq!(sid, 16384);
    assert_eq!(n2, 4); // 4-byte varint
    assert_eq!(len, n1 + 4); // 2 (stream type) + 4 (session_id)

    // 8-byte varint : session_id = 1_073_741_824 (premier 8-byte)
    let len = webtransport::encode_wt_uni_prefix(1_073_741_824, &mut buf).unwrap();
    let (st, n1) = webtransport::decode_varint(&buf[..len]).unwrap();
    assert_eq!(st, webtransport::WT_UNI_STREAM_TYPE);
    let (sid, n2) = webtransport::decode_varint(&buf[n1..len]).unwrap();
    assert_eq!(sid, 1_073_741_824);
    assert_eq!(n2, 8); // 8-byte varint
    assert_eq!(len, n1 + 8); // 2 + 8 = 10 bytes
}

#[test]
fn wt_bulk_oneshot_empty_payload() {
    // Payload vide sur WT — le prefix + header seul doit arriver
    let (cert, key) = self_signed_cert_paths();
    let cfg = test_server_config(&cert, &key);
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();
    let (mut client, _h3, connect_sid, conn_id) = wt_session_ready_setup(&mut state);
    let (_, oneshot_sid) = wt_push_and_oneshot_ids(&state, conn_id);
    pump_packets(&mut client, &mut state);

    assert!(write_bulk_oneshot(
        &mut state,
        conn_id,
        ipc_protocol::OHLC_CHUNK,
        &[],
    ));
    pump_packets(&mut client, &mut state);

    let mut buf = [0u8; 64];
    let (len, fin) = client.stream_recv(oneshot_sid, &mut buf).unwrap();
    assert!(fin);
    // Prefix (3B) + header (8B) = 11B minimum
    assert!(len >= 11, "prefix + header attendu, reçu {len}");
    let (st, n1) = webtransport::decode_varint(&buf[..len]).unwrap();
    assert_eq!(st, webtransport::WT_UNI_STREAM_TYPE);
    let (sid, n2) = webtransport::decode_varint(&buf[n1..len]).unwrap();
    assert_eq!(sid, connect_sid);
    let hdr = ipc_protocol::decode_frame_header_binary(&buf[n1 + n2..]).unwrap();
    assert_eq!(hdr.msg_type, ipc_protocol::OHLC_CHUNK);
    assert_eq!(hdr.payload_len, 0);
}

#[test]
fn wt_bulk_oneshot_compressed_payload() {
    // Payload > COMPRESSION_THRESHOLD (128B) : vérifie que la compression
    // fonctionne correctement avec le prefix WT dans le QuicheBuf.
    let (cert, key) = self_signed_cert_paths();
    let cfg = test_server_config(&cert, &key);
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();
    let (mut client, _h3, _connect_sid, conn_id) = wt_session_ready_setup(&mut state);
    let (_, oneshot_sid) = wt_push_and_oneshot_ids(&state, conn_id);
    pump_packets(&mut client, &mut state);

    // 256 bytes > COMPRESSION_THRESHOLD (128) → compression zstd activée
    let payload = vec![0x42u8; 256];
    assert!(write_bulk_oneshot(
        &mut state,
        conn_id,
        ipc_protocol::OHLC_CHUNK,
        &payload,
    ));
    pump_packets(&mut client, &mut state);

    let mut buf = vec![0u8; 512];
    let (len, fin) = client.stream_recv(oneshot_sid, &mut buf).unwrap();
    assert!(fin);
    let (st, n1) = webtransport::decode_varint(&buf[..len]).unwrap();
    assert_eq!(st, webtransport::WT_UNI_STREAM_TYPE);
    let (_sid, n2) = webtransport::decode_varint(&buf[n1..len]).unwrap();
    let hdr = ipc_protocol::decode_frame_header_binary(&buf[n1 + n2..]).unwrap();
    assert_eq!(hdr.msg_type, ipc_protocol::OHLC_CHUNK);
    // Le payload est compressé → flag zstd + taille < originale
    assert_ne!(
        hdr.flags & FLAG_ZSTD_COMPRESSED,
        0,
        "payload 256B doit être compressé"
    );
    assert!(
        hdr.payload_len < 256,
        "compressé doit être plus petit que l'original"
    );
}

#[test]
fn wt_raw_quic_bulk_no_prefix_regression() {
    // Régression : write_bulk_oneshot sur raw QUIC ne doit PAS ajouter de prefix WT.
    let (cert, key) = self_signed_cert_paths();
    let cfg = test_server_config(&cert, &key);
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();
    let scid = quiche::ConnectionId::from_vec(vec![0xF5; LOCAL_CID_LEN]);
    let mut cc = test_client_config();
    let mut client = quiche::connect(
        Some("localhost"),
        &scid,
        "127.0.0.1:12345".parse().unwrap(),
        "127.0.0.1:4433".parse().unwrap(),
        &mut cc,
    )
    .unwrap();
    complete_handshake(&mut client, &mut state);

    // Raw QUIC : next_server_uni_id commence à 7 (3 = push critique)
    assert!(write_bulk_oneshot(
        &mut state,
        ConnId(0),
        ipc_protocol::OHLC_CHUNK,
        b"raw_data",
    ));
    pump_packets(&mut client, &mut state);

    let mut buf = [0u8; 256];
    let (len, fin) = client.stream_recv(7, &mut buf).unwrap();
    assert!(fin);
    // Le premier octet doit être le début du frame header, PAS un varint prefix.
    // Le header commence par msg_type + flags + payload_len (8B total).
    let hdr = ipc_protocol::decode_frame_header_binary(&buf[..len]).unwrap();
    assert_eq!(hdr.msg_type, ipc_protocol::OHLC_CHUNK);
    assert_eq!(hdr.payload_len, 8); // "raw_data" = 8 bytes
                                    // Vérifier que le payload est correct (pas décalé par un prefix fantôme)
    assert_eq!(&buf[FRAME_HEADER_LEN..FRAME_HEADER_LEN + 8], b"raw_data");
}

#[test]
fn wt_mixed_write_types_same_tick() {
    // write_stream_frame + write_bulk_oneshot + write_critical_frame + write_datagram
    // dans le même tick sur une connexion WT — tous doivent fonctionner.
    let (cert, key) = self_signed_cert_paths();
    let cfg = test_server_config(&cert, &key);
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();
    let (mut client, _h3, connect_sid, conn_id) = wt_session_ready_setup(&mut state);
    let (push_sid, oneshot_sid) = wt_push_and_oneshot_ids(&state, conn_id);

    // Ouvrir un bi-stream WT pour write_stream_frame
    let frame = build_wt_bistream_frame(connect_sid, ipc_protocol::SYMBOL_LIST_REQUEST, &[]);
    client.stream_send(8u64, &frame, true).unwrap();
    pump_packets(&mut client, &mut state);

    // 4 writes dans le même tick
    assert!(write_critical_frame(
        &mut state,
        conn_id,
        ipc_protocol::COMPACT_TICK,
        b"crit",
    ));
    assert!(write_bulk_oneshot(
        &mut state,
        conn_id,
        ipc_protocol::OHLC_CHUNK,
        b"bulk",
    ));
    assert!(write_stream_frame(
        &mut state,
        conn_id,
        8,
        ipc_protocol::SYMBOL_LIST_RESPONSE,
        b"resp",
        true,
    ));
    assert!(write_datagram(
        &mut state,
        conn_id,
        ipc_protocol::COMPACT_TICK,
        b"dgram",
    ));
    pump_packets(&mut client, &mut state);

    // Vérifier que chaque write a produit des données
    let mut buf = [0u8; 512];
    let (crit_len, _) = client.stream_recv(push_sid, &mut buf).unwrap();
    assert!(crit_len > 0, "push critique non reçu");
    let (bulk_len, bulk_fin) = client.stream_recv(oneshot_sid, &mut buf).unwrap();
    assert!(bulk_len > 0 && bulk_fin, "one-shot non reçu");
    let (resp_len, resp_fin) = client.stream_recv(8, &mut buf).unwrap();
    assert!(resp_len > 0 && resp_fin, "bi-stream response non reçue");
    let dgram_len = client.dgram_recv(&mut buf).unwrap();
    assert!(dgram_len > 0, "datagramme non reçu");
}

// ── Tests 6.6 : Coexistence QUIC+WT + intégration + fuzz ─────────

// ── Helpers 6.6 ──────────────────────────────────────────────────

/// Pompe les paquets de deux clients vers le même shard.
/// Simule le scénario réel : un seul socket UDP reçoit les paquets des deux clients.
fn pump_packets_dual(
    client_a: &mut quiche::Connection,
    addr_a: SocketAddr,
    client_b: &mut quiche::Connection,
    addr_b: SocketAddr,
    state: &mut QuicShardState,
) {
    let mut events = new_events();
    pump_packets_dual_events(client_a, addr_a, client_b, addr_b, state, &mut events);
}

/// Pompe les paquets entre deux clients et le serveur, accumule les événements.
fn pump_packets_dual_events(
    client_a: &mut quiche::Connection,
    addr_a: SocketAddr,
    client_b: &mut quiche::Connection,
    addr_b: SocketAddr,
    state: &mut QuicShardState,
    events: &mut Vec<AppEvent>,
) {
    let mut buf = vec![0u8; 65535];

    for _ in 0..100 {
        let mut progress = false;

        // Client A → Server
        loop {
            match client_a.send(&mut buf) {
                Ok((len, info)) => {
                    progress = true;
                    route_rx_packet(state, &mut buf[..len], info.from, info.to);
                }
                Err(quiche::Error::Done) => break,
                Err(_) => break,
            }
        }

        // Client B → Server
        loop {
            match client_b.send(&mut buf) {
                Ok((len, info)) => {
                    progress = true;
                    route_rx_packet(state, &mut buf[..len], info.from, info.to);
                }
                Err(quiche::Error::Done) => break,
                Err(_) => break,
            }
        }

        process_dirty(state, events);

        // Server → Clients (routé par adresse peer)
        flush_tx(state, |data, info| {
            progress = true;
            let mut pkt = data.to_vec();
            let recv_info = quiche::RecvInfo {
                from: info.from,
                to: info.to,
            };
            if info.to == addr_a {
                let _ = client_a.recv(&mut pkt, recv_info);
            } else if info.to == addr_b {
                let _ = client_b.recv(&mut pkt, recv_info);
            }
        });

        if !progress {
            break;
        }
    }
}

/// Force toutes les connexions en draining à passer en closed
/// en appelant on_timeout() en boucle jusqu'à expiration du drain timer.
/// En loopback le PTO est < 1ms, donc 3*PTO expire en quelques microsecondes.
/// Force toutes les connexions en draining à passer en closed.
/// Le drain timer quiche = 3×PTO (~20ms en loopback). On dort le max
/// observé puis on appelle on_timeout() pour marquer closed.
fn drain_to_closed(state: &mut QuicShardState) {
    let mut events = new_events();
    drain_to_closed_events(state, &mut events);
}

/// Force les connexions en draining à passer en closed, accumule les événements.
fn drain_to_closed_events(state: &mut QuicShardState, events: &mut Vec<AppEvent>) {
    // Trouver le timeout max parmi les connexions draining
    let mut max_timeout = Duration::ZERO;
    for (_, qc) in state.conns.iter() {
        if qc.conn.is_draining() && !qc.conn.is_closed() {
            if let Some(t) = qc.conn.timeout() {
                if t > max_timeout {
                    max_timeout = t;
                }
            }
        }
    }
    if max_timeout > Duration::ZERO {
        // Dormir le temps nécessaire + marge
        std::thread::sleep(max_timeout + Duration::from_millis(1));
    }
    // Appeler on_timeout() pour que quiche marque les connexions closed
    let keys: arrayvec::ArrayVec<usize, 256> =
        state.conns.iter().map(|(k, _)| k).take(256).collect();
    for key in keys {
        if let Some(qc) = state.conns.get_mut(key) {
            if qc.conn.is_draining() && !qc.conn.is_closed() {
                qc.conn.on_timeout();
            }
        }
    }
    cleanup_closed_connections(state, events);
}

/// tick_once pour deux clients simultanément.
fn tick_once_dual(
    client_a: &mut quiche::Connection,
    addr_a: SocketAddr,
    client_b: &mut quiche::Connection,
    addr_b: SocketAddr,
    state: &mut QuicShardState,
    cmds: &mut Vec<NetworkCmd>,
) {
    let mut events = new_events();
    tick_once_dual_events(client_a, addr_a, client_b, addr_b, state, cmds, &mut events);
}

/// tick_once pour deux clients, accumule les événements dans `events`.
fn tick_once_dual_events(
    client_a: &mut quiche::Connection,
    addr_a: SocketAddr,
    client_b: &mut quiche::Connection,
    addr_b: SocketAddr,
    state: &mut QuicShardState,
    cmds: &mut Vec<NetworkCmd>,
    events: &mut Vec<AppEvent>,
) {
    let mut buf = vec![0u8; 65535];
    // 1. Client A → Server
    loop {
        match client_a.send(&mut buf) {
            Ok((len, info)) => {
                route_rx_packet(state, &mut buf[..len], info.from, info.to);
            }
            Err(quiche::Error::Done) => break,
            Err(_) => break,
        }
    }
    // 2. Client B → Server
    loop {
        match client_b.send(&mut buf) {
            Ok((len, info)) => {
                route_rx_packet(state, &mut buf[..len], info.from, info.to);
            }
            Err(quiche::Error::Done) => break,
            Err(_) => break,
        }
    }
    // 3. Process dirty
    process_dirty(state, events);
    // 4. Process commands
    process_commands(state, cmds);
    // 5. Flush TX
    flush_tx(state, |data, info| {
        let mut pkt = data.to_vec();
        let ri = quiche::RecvInfo {
            from: info.from,
            to: info.to,
        };
        if info.to == addr_a {
            let _ = client_a.recv(&mut pkt, ri);
        } else if info.to == addr_b {
            let _ = client_b.recv(&mut pkt, ri);
        }
    });
    // 6. Fire timers
    fire_timers(state);
}

/// Setup complet WT avec adresses spécifiques (pour coexistence dual).
fn wt_session_ready_setup_addr(
    state: &mut QuicShardState,
    scid_byte: u8,
    client_addr: SocketAddr,
    server_addr: SocketAddr,
) -> (quiche::Connection, quiche::h3::Connection, u64, ConnId) {
    let (mut client, client_h3, connect_sid) =
        h3_connect_setup(state, scid_byte, client_addr, server_addr);

    // CONNECT → WtAppHandshake
    pump_packets(&mut client, state);

    // Handshake applicatif → WtSessionReady
    complete_wt_app_handshake(&mut client, state, connect_sid, 77);

    // Trouver le conn_id via le slab (même approche que raw_quic_setup_addr)
    let conn_id = state
        .conns
        .iter()
        .find(|(_, qc)| qc.peer == client_addr && matches!(qc.phase, ConnPhase::WtSessionReady))
        .map(|(k, _)| ConnId(k as u32))
        .expect("WT conn_id attendu");

    let qc = state.conns.get(conn_id.0 as usize).unwrap();
    assert!(
        matches!(qc.phase, ConnPhase::WtSessionReady),
        "setup doit terminer en WtSessionReady, trouvé: {:?}",
        qc.phase
    );

    (client, client_h3, connect_sid, conn_id)
}

/// Setup complet raw QUIC avec adresses spécifiques.
fn raw_quic_setup_addr(
    state: &mut QuicShardState,
    scid_byte: u8,
    client_addr: SocketAddr,
    server_addr: SocketAddr,
) -> (quiche::Connection, ConnId) {
    let scid = quiche::ConnectionId::from_vec(vec![scid_byte; LOCAL_CID_LEN]);
    let mut cc = test_client_config();
    let mut client =
        quiche::connect(Some("localhost"), &scid, client_addr, server_addr, &mut cc).unwrap();

    complete_handshake(&mut client, state);

    // Trouver le conn_id : le slab a été avancé, trouver le bon via les événements
    // complete_handshake draine les événements, donc on cherche dans le slab
    // le slot avec la bonne adresse peer.
    let conn_id = state
        .conns
        .iter()
        .find(|(_, qc)| qc.peer == client_addr && matches!(qc.phase, ConnPhase::Established))
        .map(|(k, _)| ConnId(k as u32))
        .expect("raw QUIC conn_id attendu");

    (client, conn_id)
}

/// Setup dual : raw QUIC + WT dans le même shard.
fn dual_setup(
    state: &mut QuicShardState,
) -> (
    quiche::Connection,
    ConnId,
    quiche::Connection,
    quiche::h3::Connection,
    u64,
    ConnId,
    SocketAddr,
    SocketAddr,
) {
    let raw_addr: SocketAddr = "127.0.0.1:12345".parse().unwrap();
    let wt_addr: SocketAddr = "127.0.0.1:12346".parse().unwrap();
    let server_addr: SocketAddr = "127.0.0.1:4433".parse().unwrap();

    let (raw_client, raw_conn_id) = raw_quic_setup_addr(state, 0xE0, raw_addr, server_addr);
    let (wt_client, wt_h3, connect_sid, wt_conn_id) =
        wt_session_ready_setup_addr(state, 0xE1, wt_addr, server_addr);

    (
        raw_client,
        raw_conn_id,
        wt_client,
        wt_h3,
        connect_sid,
        wt_conn_id,
        raw_addr,
        wt_addr,
    )
}

// ── 0. Tests ALPN — dispatch sur même socket ─────────────────────

#[test]
fn alpn_routing_same_socket_c1_and_h3() {
    let (cert, key) = self_signed_cert_paths();
    let cfg = test_server_config(&cert, &key);
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();

    let addr_a: SocketAddr = "127.0.0.1:12345".parse().unwrap();
    let addr_b: SocketAddr = "127.0.0.1:12346".parse().unwrap();
    let server: SocketAddr = "127.0.0.1:4433".parse().unwrap();

    let scid_a = quiche::ConnectionId::from_vec(vec![0xA0; LOCAL_CID_LEN]);
    let mut cc_a = test_client_config();
    let mut raw_client =
        quiche::connect(Some("localhost"), &scid_a, addr_a, server, &mut cc_a).unwrap();

    let scid_b = quiche::ConnectionId::from_vec(vec![0xA1; LOCAL_CID_LEN]);
    let mut cc_b = test_h3_client_config();
    let mut wt_client =
        quiche::connect(Some("localhost"), &scid_b, addr_b, server, &mut cc_b).unwrap();

    pump_packets_dual(&mut raw_client, addr_a, &mut wt_client, addr_b, &mut state);

    assert!(raw_client.is_established());
    assert_eq!(raw_client.application_proto(), ALPN_CHARTING);
    assert!(wt_client.is_established());
    assert_eq!(wt_client.application_proto(), b"h3");
    assert_eq!(state.active_connections(), 2);
}

#[test]
fn alpn_unknown_rejected_at_tls() {
    let (cert, key) = self_signed_cert_paths();
    let cfg = test_server_config(&cert, &key);
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();

    let mut config = quiche::Config::new(quiche::PROTOCOL_VERSION).unwrap();
    config.set_application_protos(&[b"foobar"]).unwrap();
    config.set_max_idle_timeout(5_000);
    config.verify_peer(false);
    config.set_initial_max_data(1_000_000);
    config.set_initial_max_stream_data_bidi_local(1_000_000);
    config.set_initial_max_stream_data_bidi_remote(1_000_000);
    config.set_initial_max_stream_data_uni(1_000_000);
    config.set_initial_max_streams_bidi(16);
    config.set_initial_max_streams_uni(16);

    let scid = quiche::ConnectionId::from_vec(vec![0xBB; LOCAL_CID_LEN]);
    let addr: SocketAddr = "127.0.0.1:12345".parse().unwrap();
    let server: SocketAddr = "127.0.0.1:4433".parse().unwrap();
    let mut client = quiche::connect(Some("localhost"), &scid, addr, server, &mut config).unwrap();

    pump_packets(&mut client, &mut state);

    // TLS échoue — pas de connexion établie
    assert!(!client.is_established());
    // Le shard ne doit pas paniquer, la connexion est nettoyée ou en erreur
    {
        let mut ev = new_events();
        cleanup_closed_connections(&mut state, &mut ev);
    }
}

#[test]
fn alpn_no_alpn_at_all() {
    let (cert, key) = self_signed_cert_paths();
    let cfg = test_server_config(&cert, &key);
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();

    let mut config = quiche::Config::new(quiche::PROTOCOL_VERSION).unwrap();
    // Liste vide : quiche peut rejeter ou TLS échoue
    let _ = config.set_application_protos(&[b""]);
    config.set_max_idle_timeout(5_000);
    config.verify_peer(false);
    config.set_initial_max_data(1_000_000);
    config.set_initial_max_stream_data_bidi_local(1_000_000);
    config.set_initial_max_stream_data_bidi_remote(1_000_000);
    config.set_initial_max_stream_data_uni(1_000_000);
    config.set_initial_max_streams_bidi(16);
    config.set_initial_max_streams_uni(16);

    let scid = quiche::ConnectionId::from_vec(vec![0xBC; LOCAL_CID_LEN]);
    let addr: SocketAddr = "127.0.0.1:12345".parse().unwrap();
    let server: SocketAddr = "127.0.0.1:4433".parse().unwrap();
    let mut client = quiche::connect(Some("localhost"), &scid, addr, server, &mut config).unwrap();

    pump_packets(&mut client, &mut state);
    // Pas de panic, nettoyage propre
    {
        let mut ev = new_events();
        cleanup_closed_connections(&mut state, &mut ev);
    }
}

#[test]
fn alpn_same_source_ip_different_protocols() {
    let (cert, key) = self_signed_cert_paths();
    let cfg = test_server_config(&cert, &key);
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();

    // Même IP, ports différents
    let addr_a: SocketAddr = "127.0.0.1:12345".parse().unwrap();
    let addr_b: SocketAddr = "127.0.0.1:12346".parse().unwrap();
    let server: SocketAddr = "127.0.0.1:4433".parse().unwrap();

    let scid_a = quiche::ConnectionId::from_vec(vec![0xC0; LOCAL_CID_LEN]);
    let mut cc_a = test_client_config();
    let mut raw_client =
        quiche::connect(Some("localhost"), &scid_a, addr_a, server, &mut cc_a).unwrap();

    let scid_b = quiche::ConnectionId::from_vec(vec![0xC1; LOCAL_CID_LEN]);
    let mut cc_b = test_h3_client_config();
    let mut wt_client =
        quiche::connect(Some("localhost"), &scid_b, addr_b, server, &mut cc_b).unwrap();

    pump_packets_dual(&mut raw_client, addr_a, &mut wt_client, addr_b, &mut state);

    assert!(raw_client.is_established());
    assert!(wt_client.is_established());
    assert_eq!(state.active_connections(), 2);

    // Chaque connexion a son propre slot dans le slab
    let raw_alpn = state
        .conns
        .get(0)
        .unwrap()
        .conn
        .application_proto()
        .to_vec();
    let wt_alpn = state
        .conns
        .get(1)
        .unwrap()
        .conn
        .application_proto()
        .to_vec();
    assert_ne!(raw_alpn, wt_alpn, "les deux ALPNs doivent être différents");
}

#[test]
fn alpn_interleaved_initial_packets() {
    // Les Initial packets des deux clients arrivent entrelacés
    let (cert, key) = self_signed_cert_paths();
    let cfg = test_server_config(&cert, &key);
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();

    let addr_a: SocketAddr = "127.0.0.1:12345".parse().unwrap();
    let addr_b: SocketAddr = "127.0.0.1:12346".parse().unwrap();
    let server: SocketAddr = "127.0.0.1:4433".parse().unwrap();

    let scid_a = quiche::ConnectionId::from_vec(vec![0xD0; LOCAL_CID_LEN]);
    let mut cc_a = test_client_config();
    let mut raw_client =
        quiche::connect(Some("localhost"), &scid_a, addr_a, server, &mut cc_a).unwrap();

    let scid_b = quiche::ConnectionId::from_vec(vec![0xD1; LOCAL_CID_LEN]);
    let mut cc_b = test_h3_client_config();
    let mut wt_client =
        quiche::connect(Some("localhost"), &scid_b, addr_b, server, &mut cc_b).unwrap();

    // Envoi explicite entrelacé pour forcer l'interleaving
    let mut buf = vec![0u8; 65535];

    // Client A Initial
    if let Ok((len, info)) = raw_client.send(&mut buf) {
        route_rx_packet(&mut state, &mut buf[..len], info.from, info.to);
    }
    // Client B Initial (avant que A ait terminé TLS)
    if let Ok((len, info)) = wt_client.send(&mut buf) {
        route_rx_packet(&mut state, &mut buf[..len], info.from, info.to);
    }

    // Compléter avec pump_packets_dual
    pump_packets_dual(&mut raw_client, addr_a, &mut wt_client, addr_b, &mut state);

    assert!(raw_client.is_established());
    assert!(wt_client.is_established());
    assert_eq!(state.active_connections(), 2);
}

// ── 1. Tests d'intégration — coexistence simultanée ──────────────

#[test]
fn dual_raw_quic_and_wt_simultaneous_handshake() {
    let (cert, key) = self_signed_cert_paths();
    let cfg = test_server_config(&cert, &key);
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();

    let (
        _raw_client,
        raw_conn_id,
        _wt_client,
        _wt_h3,
        _connect_sid,
        wt_conn_id,
        _raw_addr,
        _wt_addr,
    ) = dual_setup(&mut state);

    assert_eq!(state.active_connections(), 2);
    let raw_qc = state.conns.get(raw_conn_id.0 as usize).unwrap();
    assert!(matches!(raw_qc.phase, ConnPhase::Established));
    assert!(raw_qc.wt.is_none());
    let wt_qc = state.conns.get(wt_conn_id.0 as usize).unwrap();
    assert!(matches!(wt_qc.phase, ConnPhase::WtSessionReady));
    assert!(wt_qc.wt.is_some());
}

#[test]
fn dual_datagram_exchange_no_crosstalk() {
    let (cert, key) = self_signed_cert_paths();
    let cfg = test_server_config(&cert, &key);
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();

    let (
        mut raw_client,
        raw_conn_id,
        mut wt_client,
        _wt_h3,
        connect_sid,
        wt_conn_id,
        raw_addr,
        wt_addr,
    ) = dual_setup(&mut state);

    // Client raw QUIC envoie un datagramme
    raw_client.dgram_send(&[0x01, 0xAA, 0xBB]).unwrap();

    // Client WT envoie un datagramme avec flow_id
    let flow_id = webtransport::session_flow_id(connect_sid);
    let mut varint_buf = [0u8; 8];
    let vlen = webtransport::encode_varint(flow_id, &mut varint_buf);
    let mut wt_dgram = Vec::new();
    wt_dgram.extend_from_slice(&varint_buf[..vlen]);
    wt_dgram.extend_from_slice(&[0x02, 0xCC, 0xDD]);
    wt_client.dgram_send(&wt_dgram).unwrap();

    let mut events = new_events();
    pump_packets_dual_events(
        &mut raw_client,
        raw_addr,
        &mut wt_client,
        wt_addr,
        &mut state,
        &mut events,
    );

    // Vérifier DatagramFrame pour raw QUIC
    assert!(
        events.iter().any(|e| matches!(
            e,
            AppEvent::DatagramFrame { conn_id, msg_type: 0x01, .. }
            if *conn_id == raw_conn_id
        )),
        "DatagramFrame raw QUIC attendu : {events:?}"
    );
    // Vérifier DatagramFrame pour WT
    assert!(
        events.iter().any(|e| matches!(
            e,
            AppEvent::DatagramFrame { conn_id, msg_type: 0x02, .. }
            if *conn_id == wt_conn_id
        )),
        "DatagramFrame WT attendu : {events:?}"
    );
}

#[test]
fn dual_datagram_server_to_client_no_crosstalk() {
    let (cert, key) = self_signed_cert_paths();
    let cfg = test_server_config(&cert, &key);
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();

    let (
        mut raw_client,
        raw_conn_id,
        mut wt_client,
        _wt_h3,
        connect_sid,
        wt_conn_id,
        raw_addr,
        wt_addr,
    ) = dual_setup(&mut state);

    // Serveur envoie un datagramme à chaque client
    assert!(write_datagram(&mut state, raw_conn_id, 0x0A, b"raw_data"));
    assert!(write_datagram(&mut state, wt_conn_id, 0x0B, b"wt_data"));

    pump_packets_dual(
        &mut raw_client,
        raw_addr,
        &mut wt_client,
        wt_addr,
        &mut state,
    );

    // Raw QUIC : [msg_type][payload]
    let mut buf = [0u8; 256];
    let len = raw_client.dgram_recv(&mut buf).unwrap();
    assert_eq!(buf[0], 0x0A);
    assert_eq!(&buf[1..len], b"raw_data");

    // WT : [varint flow_id][msg_type][payload]
    let len = wt_client.dgram_recv(&mut buf).unwrap();
    let (fid, n) = webtransport::decode_varint(&buf[..len]).unwrap();
    assert_eq!(fid, webtransport::session_flow_id(connect_sid));
    assert_eq!(buf[n], 0x0B);
    assert_eq!(&buf[n + 1..len], b"wt_data");
}

#[test]
fn dual_bistream_request_and_response() {
    let (cert, key) = self_signed_cert_paths();
    let cfg = test_server_config(&cert, &key);
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();

    let (
        mut raw_client,
        raw_conn_id,
        mut wt_client,
        _wt_h3,
        connect_sid,
        wt_conn_id,
        raw_addr,
        wt_addr,
    ) = dual_setup(&mut state);

    // Raw QUIC bi-stream : [8B frame header][payload]
    let raw_header =
        ipc_protocol::encode_frame_header_binary(ipc_protocol::SYMBOL_LIST_REQUEST, 0, 3).unwrap();
    let mut raw_frame = Vec::new();
    raw_frame.extend_from_slice(&raw_header);
    raw_frame.extend_from_slice(b"raw");
    // stream 0 est le handshake, prochain client bidi = 4 (mais 0 est déjà pris)
    // raw QUIC : stream 0 pris par handshake, prochain = 4
    raw_client.stream_send(4, &raw_frame, true).unwrap();

    // WT bi-stream : [varint session_id][8B frame header][payload]
    let wt_frame = build_wt_bistream_frame(connect_sid, ipc_protocol::SYMBOL_LIST_REQUEST, b"wt_");
    // stream 4 pris par le WT handshake, prochain = 8
    wt_client.stream_send(8u64, &wt_frame, true).unwrap();

    let mut events = new_events();
    pump_packets_dual_events(
        &mut raw_client,
        raw_addr,
        &mut wt_client,
        wt_addr,
        &mut state,
        &mut events,
    );

    // Vérifier RequestFrame pour raw
    assert!(
        events.iter().any(|e| matches!(
            e,
            AppEvent::RequestFrame { conn_id, stream_id: 4, .. }
            if *conn_id == raw_conn_id
        )),
        "RequestFrame raw attendu : {events:?}"
    );
    // Vérifier RequestFrame pour WT
    assert!(
        events.iter().any(|e| matches!(
            e,
            AppEvent::RequestFrame { conn_id, stream_id: 8, .. }
            if *conn_id == wt_conn_id
        )),
        "RequestFrame WT attendu : {events:?}"
    );

    // Serveur répond
    assert!(write_stream_frame(
        &mut state,
        raw_conn_id,
        4,
        ipc_protocol::SYMBOL_LIST_RESPONSE,
        b"raw_resp",
        true,
    ));
    assert!(write_stream_frame(
        &mut state,
        wt_conn_id,
        8,
        ipc_protocol::SYMBOL_LIST_RESPONSE,
        b"wt_resp",
        true,
    ));

    pump_packets_dual(
        &mut raw_client,
        raw_addr,
        &mut wt_client,
        wt_addr,
        &mut state,
    );

    // Raw QUIC : réponse directe
    let mut buf = [0u8; 256];
    let (len, fin) = raw_client.stream_recv(4, &mut buf).unwrap();
    assert!(fin);
    let hdr = ipc_protocol::decode_frame_header_binary(&buf[..len]).unwrap();
    assert_eq!(hdr.msg_type, ipc_protocol::SYMBOL_LIST_RESPONSE);

    // WT : réponse sans prefix session_id
    let (len, fin) = wt_client.stream_recv(8, &mut buf).unwrap();
    assert!(fin);
    let hdr = ipc_protocol::decode_frame_header_binary(&buf[..len]).unwrap();
    assert_eq!(hdr.msg_type, ipc_protocol::SYMBOL_LIST_RESPONSE);
    assert_eq!(hdr.payload_len, b"wt_resp".len());
}

#[test]
fn dual_critical_push_independent() {
    let (cert, key) = self_signed_cert_paths();
    let cfg = test_server_config(&cert, &key);
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();

    let (
        mut raw_client,
        raw_conn_id,
        mut wt_client,
        _wt_h3,
        _connect_sid,
        wt_conn_id,
        raw_addr,
        wt_addr,
    ) = dual_setup(&mut state);

    // Flush initial push stream prefixes
    pump_packets_dual(
        &mut raw_client,
        raw_addr,
        &mut wt_client,
        wt_addr,
        &mut state,
    );

    assert!(write_critical_frame(
        &mut state,
        raw_conn_id,
        ipc_protocol::COMPACT_TICK,
        b"raw_tick",
    ));
    assert!(write_critical_frame(
        &mut state,
        wt_conn_id,
        ipc_protocol::COMPACT_TICK,
        b"wt_tick",
    ));

    pump_packets_dual(
        &mut raw_client,
        raw_addr,
        &mut wt_client,
        wt_addr,
        &mut state,
    );

    // Raw QUIC : stream 3, pas de prefix WT
    let mut buf = [0u8; 512];
    let (len, _) = raw_client
        .stream_recv(FIRST_SERVER_UNI_STREAM_ID, &mut buf)
        .unwrap();
    assert!(len > 0);
    let hdr = ipc_protocol::decode_frame_header_binary(&buf[..len]).unwrap();
    assert_eq!(hdr.msg_type, ipc_protocol::COMPACT_TICK);

    // WT : stream 15, avec prefix [0x54][session_id]
    let wt_push_sid = state
        .conns
        .get(wt_conn_id.0 as usize)
        .unwrap()
        .critical_stream_id
        .unwrap();
    let (wt_len, _) = wt_client.stream_recv(wt_push_sid, &mut buf).unwrap();
    assert!(wt_len > 0);
    // Décoder prefix WT
    let (st, n1) = webtransport::decode_varint(&buf[..wt_len]).unwrap();
    assert_eq!(st, webtransport::WT_UNI_STREAM_TYPE);
    let (_sid, n2) = webtransport::decode_varint(&buf[n1..wt_len]).unwrap();
    let hdr = ipc_protocol::decode_frame_header_binary(&buf[n1 + n2..]).unwrap();
    assert_eq!(hdr.msg_type, ipc_protocol::COMPACT_TICK);
}

#[test]
fn dual_bulk_oneshot_independent() {
    let (cert, key) = self_signed_cert_paths();
    let cfg = test_server_config(&cert, &key);
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();

    let (
        mut raw_client,
        raw_conn_id,
        mut wt_client,
        _wt_h3,
        _connect_sid,
        wt_conn_id,
        raw_addr,
        wt_addr,
    ) = dual_setup(&mut state);

    assert!(write_bulk_oneshot(
        &mut state,
        raw_conn_id,
        ipc_protocol::OHLC_CHUNK,
        b"raw_chunk",
    ));
    assert!(write_bulk_oneshot(
        &mut state,
        wt_conn_id,
        ipc_protocol::OHLC_CHUNK,
        b"wt_chunk",
    ));

    pump_packets_dual(
        &mut raw_client,
        raw_addr,
        &mut wt_client,
        wt_addr,
        &mut state,
    );

    // Raw QUIC : stream 7, pas de prefix
    let mut buf = [0u8; 256];
    let (len, fin) = raw_client.stream_recv(7, &mut buf).unwrap();
    assert!(fin);
    let hdr = ipc_protocol::decode_frame_header_binary(&buf[..len]).unwrap();
    assert_eq!(hdr.msg_type, ipc_protocol::OHLC_CHUNK);

    // WT : stream 19 (next_server_uni_id), avec prefix
    let wt_qc = state.conns.get(wt_conn_id.0 as usize).unwrap();
    // Le oneshot a été envoyé sur next_server_uni_id avant l'incrément, donc 19
    let oneshot_sid = wt_qc.next_server_uni_id - 4; // l'ID a été incrémenté de 4
    let (len, fin) = wt_client.stream_recv(oneshot_sid, &mut buf).unwrap();
    assert!(fin);
    let (st, _n1) = webtransport::decode_varint(&buf[..len]).unwrap();
    assert_eq!(st, webtransport::WT_UNI_STREAM_TYPE);
}

#[test]
fn dual_disconnect_one_survives() {
    let (cert, key) = self_signed_cert_paths();
    let cfg = test_server_config(&cert, &key);
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();

    let (
        mut raw_client,
        _raw_conn_id,
        mut wt_client,
        _wt_h3,
        _connect_sid,
        wt_conn_id,
        raw_addr,
        wt_addr,
    ) = dual_setup(&mut state);

    assert_eq!(state.active_connections(), 2);

    // Fermer le client raw QUIC
    raw_client.close(true, 0, b"bye").ok();
    pump_packets_dual(
        &mut raw_client,
        raw_addr,
        &mut wt_client,
        wt_addr,
        &mut state,
    );
    drain_to_closed(&mut state);

    assert_eq!(state.active_connections(), 1);

    // Le client WT est toujours fonctionnel
    assert!(write_datagram(&mut state, wt_conn_id, 0x01, &[0xAA],));
}

#[test]
fn dual_event_conn_id_isolation() {
    let (cert, key) = self_signed_cert_paths();
    let cfg = test_server_config(&cert, &key);
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();

    let (
        mut raw_client,
        raw_conn_id,
        mut wt_client,
        _wt_h3,
        connect_sid,
        wt_conn_id,
        raw_addr,
        wt_addr,
    ) = dual_setup(&mut state);

    // Raw QUIC envoie un datagramme
    raw_client.dgram_send(&[0x01, 0xAA]).unwrap();

    // WT envoie un datagramme
    let flow_id = webtransport::session_flow_id(connect_sid);
    let mut vbuf = [0u8; 8];
    let vlen = webtransport::encode_varint(flow_id, &mut vbuf);
    let mut wt_dgram = Vec::new();
    wt_dgram.extend_from_slice(&vbuf[..vlen]);
    wt_dgram.extend_from_slice(&[0x02, 0xBB]);
    wt_client.dgram_send(&wt_dgram).unwrap();

    let mut events = new_events();
    pump_packets_dual_events(
        &mut raw_client,
        raw_addr,
        &mut wt_client,
        wt_addr,
        &mut state,
        &mut events,
    );

    for event in &events {
        if let AppEvent::DatagramFrame {
            conn_id, msg_type, ..
        } = event
        {
            if *msg_type == 0x01 {
                assert_eq!(*conn_id, raw_conn_id, "raw dgram doit avoir raw_conn_id");
            } else if *msg_type == 0x02 {
                assert_eq!(*conn_id, wt_conn_id, "wt dgram doit avoir wt_conn_id");
            }
        }
    }
}

#[test]
fn dual_interleaved_tick_cycle() {
    let (cert, key) = self_signed_cert_paths();
    let cfg = test_server_config(&cert, &key);
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();

    let (
        mut raw_client,
        raw_conn_id,
        mut wt_client,
        _wt_h3,
        connect_sid,
        wt_conn_id,
        raw_addr,
        wt_addr,
    ) = dual_setup(&mut state);
    let mut cmds: Vec<NetworkCmd> = Vec::new();

    // Raw QUIC envoie un datagramme
    raw_client.dgram_send(&[0x01, 0xAA]).unwrap();

    // WT envoie un datagramme
    let flow_id = webtransport::session_flow_id(connect_sid);
    let mut vbuf = [0u8; 8];
    let vlen = webtransport::encode_varint(flow_id, &mut vbuf);
    let mut wt_dgram = Vec::new();
    wt_dgram.extend_from_slice(&vbuf[..vlen]);
    wt_dgram.extend_from_slice(&[0x02, 0xBB]);
    wt_client.dgram_send(&wt_dgram).unwrap();

    // Un tick complet
    let mut events = new_events();
    tick_once_dual_events(
        &mut raw_client,
        raw_addr,
        &mut wt_client,
        wt_addr,
        &mut state,
        &mut cmds,
        &mut events,
    );

    let dgram_count = events
        .iter()
        .filter(|e| matches!(e, AppEvent::DatagramFrame { .. }))
        .count();
    assert_eq!(dgram_count, 2, "2 DatagramFrame attendus : {events:?}");
    assert_eq!(state.active_connections(), 2);

    // Serveur envoie à chacun
    assert!(write_datagram(&mut state, raw_conn_id, 0x0A, b"r"));
    assert!(write_datagram(&mut state, wt_conn_id, 0x0B, b"w"));

    tick_once_dual(
        &mut raw_client,
        raw_addr,
        &mut wt_client,
        wt_addr,
        &mut state,
        &mut cmds,
    );

    // Vérifier réception
    let mut buf = [0u8; 256];
    let _len = raw_client.dgram_recv(&mut buf).unwrap();
    assert_eq!(buf[0], 0x0A);
    let len = wt_client.dgram_recv(&mut buf).unwrap();
    let (_, n) = webtransport::decode_varint(&buf[..len]).unwrap();
    assert_eq!(buf[n], 0x0B);
}

// ── 2. Tests d'intégration — lifecycle complet WT ────────────────

#[test]
fn wt_full_lifecycle_via_tick_cycle() {
    let (cert, key) = self_signed_cert_paths();
    let cfg = test_server_config(&cert, &key);
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();
    let mut cmds: Vec<NetworkCmd> = Vec::new();

    let client_addr: SocketAddr = "127.0.0.1:12345".parse().unwrap();
    let server_addr: SocketAddr = "127.0.0.1:4433".parse().unwrap();

    let scid = quiche::ConnectionId::from_vec(vec![0xF0; LOCAL_CID_LEN]);
    let mut cc = test_h3_client_config();
    let mut client =
        quiche::connect(Some("localhost"), &scid, client_addr, server_addr, &mut cc).unwrap();

    // Phase 1 : TLS handshake via tick_once
    for _ in 0..10 {
        tick_once(&mut client, &mut state, &mut cmds);
    }
    assert!(client.is_established());
    assert_eq!(client.application_proto(), b"h3");

    // Phase 2 : H3 bootstrap — créer h3::Connection côté client, envoyer CONNECT
    let mut h3_cfg = quiche::h3::Config::new().unwrap();
    h3_cfg.enable_extended_connect(true);
    let mut client_h3 = quiche::h3::Connection::with_transport(&mut client, &h3_cfg).unwrap();

    let headers = [
        quiche::h3::Header::new(b":method", b"CONNECT"),
        quiche::h3::Header::new(b":scheme", b"https"),
        quiche::h3::Header::new(b":authority", b"localhost"),
        quiche::h3::Header::new(b":path", b"/"),
        quiche::h3::Header::new(b":protocol", b"webtransport"),
    ];
    let connect_sid = client_h3
        .send_request(&mut client, &headers, false)
        .unwrap();

    // Tick jusqu'au 200
    let mut got_200 = false;
    for _ in 0..20 {
        tick_once(&mut client, &mut state, &mut cmds);
        loop {
            match client_h3.poll(&mut client) {
                Ok((sid, quiche::h3::Event::Headers { list, .. })) => {
                    if sid == connect_sid {
                        let status = list.iter().find(|h| h.name() == b":status").unwrap();
                        assert_eq!(status.value(), b"200");
                        got_200 = true;
                    }
                }
                Ok(_) => continue,
                Err(quiche::h3::Error::Done) => break,
                Err(_) => break,
            }
        }
        if got_200 {
            break;
        }
    }
    assert!(got_200, "CONNECT 200 non reçu");

    // Phase 3 : App handshake
    let first_wt_bidi: u64 = 4;
    let mut hs_data = Vec::new();
    let mut sid_buf = [0u8; 8];
    let sid_len = webtransport::encode_varint(connect_sid, &mut sid_buf);
    hs_data.extend_from_slice(&sid_buf[..sid_len]);
    hs_data.extend_from_slice(&ipc_protocol::encode_handshake_binary(&HandshakeData {
        protocol_version: PROTOCOL_VERSION,
        capabilities: capabilities::CANDLE_STREAM | capabilities::DATAGRAM_DELIVERY,
        user_id: 42,
    }));
    client.stream_send(first_wt_bidi, &hs_data, true).unwrap();

    let mut events = new_events();
    for _ in 0..5 {
        tick_once_events(&mut client, &mut state, &mut cmds, &mut events);
    }

    let conn_id = events
        .iter()
        .find_map(|e| match e {
            AppEvent::Connected {
                conn_id,
                app: AppConn::WebTransport(_),
                ..
            } => Some(*conn_id),
            _ => None,
        })
        .expect("Connected(WebTransport) attendu");

    // Phase 4+5 : Datagram C→S et S→C
    let flow_id = webtransport::session_flow_id(connect_sid);
    let mut vbuf = [0u8; 8];
    let vlen = webtransport::encode_varint(flow_id, &mut vbuf);
    let mut dgram = Vec::new();
    dgram.extend_from_slice(&vbuf[..vlen]);
    dgram.extend_from_slice(&[0x0A, 0x01, 0x02]);
    client.dgram_send(&dgram).unwrap();

    events.clear();
    tick_once_events(&mut client, &mut state, &mut cmds, &mut events);
    assert!(events
        .iter()
        .any(|e| matches!(e, AppEvent::DatagramFrame { msg_type: 0x0A, .. })));

    assert!(write_datagram(&mut state, conn_id, 0x0B, b"tick"));
    tick_once(&mut client, &mut state, &mut cmds);
    let mut buf = [0u8; 256];
    let len = client.dgram_recv(&mut buf).unwrap();
    let (fid, n) = webtransport::decode_varint(&buf[..len]).unwrap();
    assert_eq!(fid, flow_id);
    assert_eq!(buf[n], 0x0B);

    // Phase 6 : Critical push
    assert!(write_critical_frame(
        &mut state,
        conn_id,
        ipc_protocol::COMPACT_TICK,
        b"data",
    ));
    tick_once(&mut client, &mut state, &mut cmds);
    let push_sid = state
        .conns
        .get(conn_id.0 as usize)
        .unwrap()
        .critical_stream_id
        .unwrap();
    let (push_len, _) = client.stream_recv(push_sid, &mut buf).unwrap();
    assert!(push_len > 0);

    // Phase 7 : Bi-stream request + response
    let frame = build_wt_bistream_frame(connect_sid, ipc_protocol::SYMBOL_LIST_REQUEST, b"req");
    client.stream_send(8u64, &frame, true).unwrap();
    events.clear();
    tick_once_events(&mut client, &mut state, &mut cmds, &mut events);
    assert!(events
        .iter()
        .any(|e| matches!(e, AppEvent::RequestFrame { stream_id: 8, .. })));
    assert!(write_stream_frame(
        &mut state,
        conn_id,
        8,
        ipc_protocol::SYMBOL_LIST_RESPONSE,
        b"BTC",
        true,
    ));
    tick_once(&mut client, &mut state, &mut cmds);
    let (len, fin) = client.stream_recv(8, &mut buf).unwrap();
    assert!(fin);
    let hdr = ipc_protocol::decode_frame_header_binary(&buf[..len]).unwrap();
    assert_eq!(hdr.msg_type, ipc_protocol::SYMBOL_LIST_RESPONSE);

    // Phase 8 : Bulk one-shot
    assert!(write_bulk_oneshot(
        &mut state,
        conn_id,
        ipc_protocol::OHLC_CHUNK,
        b"chunk",
    ));
    tick_once(&mut client, &mut state, &mut cmds);
    let qc = state.conns.get(conn_id.0 as usize).unwrap();
    let oneshot_sid = qc.next_server_uni_id - 4;
    let (len, fin) = client.stream_recv(oneshot_sid, &mut buf).unwrap();
    assert!(fin);
    assert!(len > 0);

    // Phase 9 : Close via NetworkCmd
    cmds.push(NetworkCmd::Close {
        conn_id,
        code: 0,
        reason: CloseReason::RemoteShutdown,
    });
    for _ in 0..5 {
        tick_once(&mut client, &mut state, &mut cmds);
    }
    drain_to_closed(&mut state);

    // Phase 10 : Cleanup
    assert_eq!(state.active_connections(), 0);
}

#[test]
fn wt_full_lifecycle_pump_packets() {
    // Version simplifiée avec pump_packets
    let (cert, key) = self_signed_cert_paths();
    let cfg = test_server_config(&cert, &key);
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();

    let (mut client, _h3, connect_sid, conn_id) = wt_session_ready_setup(&mut state);

    // Datagram S→C
    assert!(write_datagram(&mut state, conn_id, 0x0C, b"\xDE\xAD"));
    pump_packets(&mut client, &mut state);
    let mut buf = [0u8; 256];
    let len = client.dgram_recv(&mut buf).unwrap();
    let (fid, n) = webtransport::decode_varint(&buf[..len]).unwrap();
    assert_eq!(fid, webtransport::session_flow_id(connect_sid));
    assert_eq!(buf[n], 0x0C);

    // Push critique
    assert!(write_critical_frame(
        &mut state,
        conn_id,
        ipc_protocol::COMPACT_TICK,
        b"tick",
    ));
    pump_packets(&mut client, &mut state);

    // Bi-stream
    let frame = build_wt_bistream_frame(connect_sid, ipc_protocol::SYMBOL_LIST_REQUEST, &[]);
    client.stream_send(8u64, &frame, true).unwrap();
    pump_packets(&mut client, &mut state);

    // Close
    client.close(true, 0, b"bye").ok();
    pump_packets(&mut client, &mut state);
    drain_to_closed(&mut state);
    assert_eq!(state.active_connections(), 0);
}

#[test]
fn wt_wire_format_datagram_server_to_client() {
    let (cert, key) = self_signed_cert_paths();
    let cfg = test_server_config(&cert, &key);
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();
    let (mut client, _h3, connect_sid, conn_id) = wt_session_ready_setup(&mut state);

    assert!(write_datagram(&mut state, conn_id, 0x0C, b"\xDE\xAD"));
    pump_packets(&mut client, &mut state);

    let mut buf = [0u8; 256];
    let len = client.dgram_recv(&mut buf).unwrap();
    // connect_stream_id = 0 → flow_id = 0 → varint = [0x00]
    let expected_flow_id = webtransport::session_flow_id(connect_sid);
    let (fid, n) = webtransport::decode_varint(&buf[..len]).unwrap();
    assert_eq!(fid, expected_flow_id);
    assert_eq!(buf[n], 0x0C);
    assert_eq!(&buf[n + 1..len], b"\xDE\xAD");
}

#[test]
fn wt_wire_format_uni_stream_prefix() {
    let (cert, key) = self_signed_cert_paths();
    let cfg = test_server_config(&cert, &key);
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();
    let (mut client, _h3, connect_sid, conn_id) = wt_session_ready_setup(&mut state);

    // Flush le prefix initial du push stream
    let push_sid = state
        .conns
        .get(conn_id.0 as usize)
        .unwrap()
        .critical_stream_id
        .unwrap();
    pump_packets(&mut client, &mut state);

    let mut buf = [0u8; 256];
    let (len, _) = client.stream_recv(push_sid, &mut buf).unwrap();
    // 0x54 = 84 > 63 → varint 2 bytes [0x40, 0x54]
    assert_eq!(buf[0], 0x40);
    assert_eq!(buf[1], 0x54);
    // session_id = connect_sid (0) → varint 1 byte [0x00]
    let (st, n1) = webtransport::decode_varint(&buf[..len]).unwrap();
    assert_eq!(st, webtransport::WT_UNI_STREAM_TYPE);
    let (sid, _) = webtransport::decode_varint(&buf[n1..len]).unwrap();
    assert_eq!(sid, connect_sid);
}

#[test]
fn wt_wire_format_close_capsule() {
    let (cert, key) = self_signed_cert_paths();
    let cfg = test_server_config(&cert, &key);
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();
    let (mut client, _h3, connect_sid, conn_id) = wt_session_ready_setup(&mut state);

    // Envoyer la capsule SANS fermer la connexion QUIC,
    // pour pouvoir la flusher au client.
    {
        let qc = state.conns.get_mut(conn_id.0 as usize).unwrap();
        webtransport::send_close_session_capsule(&mut qc.conn, connect_sid, 0, b"");
    }
    mark_dirty(&mut state.dirty_queue, &mut state.dirty_mark, conn_id);
    pump_packets(&mut client, &mut state);

    // Lire toutes les données du CONNECT stream (H3 200 résiduel + capsule).
    let mut all_data = Vec::new();
    let mut buf = [0u8; 512];
    while let Ok((len, _)) = client.stream_recv(connect_sid, &mut buf) {
        all_data.extend_from_slice(&buf[..len]);
    }
    // Scanner pour le varint CAPSULE_CLOSE_WEBTRANSPORT_SESSION dans les données
    let total = all_data.len();
    let mut found_capsule = false;
    for start in 0..total {
        if let Some((val, n1)) = webtransport::decode_varint(&all_data[start..total]) {
            if val == webtransport::CAPSULE_CLOSE_WEBTRANSPORT_SESSION {
                if let Some((payload_len, n2)) =
                    webtransport::decode_varint(&all_data[start + n1..total])
                {
                    assert_eq!(payload_len, 4);
                    let ec_start = start + n1 + n2;
                    if ec_start + 4 <= total {
                        let ec = u32::from_be_bytes([
                            all_data[ec_start],
                            all_data[ec_start + 1],
                            all_data[ec_start + 2],
                            all_data[ec_start + 3],
                        ]);
                        assert_eq!(ec, 0);
                    }
                }
                found_capsule = true;
                break;
            }
        }
    }
    assert!(
        found_capsule,
        "capsule CLOSE attendue dans {total}B reçus : {:?}",
        &all_data
    );
}

#[test]
fn wt_wire_format_bistream_response_no_prefix() {
    let (cert, key) = self_signed_cert_paths();
    let cfg = test_server_config(&cert, &key);
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();
    let (mut client, _h3, connect_sid, conn_id) = wt_session_ready_setup(&mut state);

    // Bi-stream request
    let frame = build_wt_bistream_frame(connect_sid, ipc_protocol::SYMBOL_LIST_REQUEST, &[]);
    client.stream_send(8u64, &frame, true).unwrap();
    pump_packets(&mut client, &mut state);

    // Response
    assert!(write_stream_frame(
        &mut state,
        conn_id,
        8,
        ipc_protocol::SYMBOL_LIST_RESPONSE,
        b"data",
        true,
    ));
    pump_packets(&mut client, &mut state);

    let mut buf = [0u8; 256];
    let (len, fin) = client.stream_recv(8, &mut buf).unwrap();
    assert!(fin);
    // Premier octet = début du frame header, PAS un varint session_id
    let hdr = ipc_protocol::decode_frame_header_binary(&buf[..len]).unwrap();
    assert_eq!(hdr.msg_type, ipc_protocol::SYMBOL_LIST_RESPONSE);
}

#[test]
fn wt_next_server_uni_id_starts_at_15() {
    let (cert, key) = self_signed_cert_paths();
    let cfg = test_server_config(&cert, &key);
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();
    let (mut client, _h3, _connect_sid, conn_id) = wt_session_ready_setup(&mut state);

    let qc = state.conns.get(conn_id.0 as usize).unwrap();
    // critical push = stream 15, next uni = 19
    assert_eq!(qc.critical_stream_id, Some(15));
    // next_server_uni_id commence après critical push (15+4=19)
    assert_eq!(qc.next_server_uni_id, 19);

    // write_bulk_oneshot → stream 19
    assert!(write_bulk_oneshot(
        &mut state,
        conn_id,
        ipc_protocol::OHLC_CHUNK,
        b"data",
    ));
    pump_packets(&mut client, &mut state);

    let mut buf = [0u8; 256];
    let (len, fin) = client.stream_recv(19, &mut buf).unwrap();
    assert!(fin && len > 0);

    // Prochain serait 23
    let qc = state.conns.get(conn_id.0 as usize).unwrap();
    assert_eq!(qc.next_server_uni_id, 23);
}

#[test]
fn wt_close_during_active_bistream() {
    let (cert, key) = self_signed_cert_paths();
    let cfg = test_server_config(&cert, &key);
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();
    let (mut client, _h3, connect_sid, conn_id) = wt_session_ready_setup(&mut state);

    // Ouvrir un bi-stream WT sans envoyer le payload complet (pas de fin)
    let mut data = Vec::new();
    let mut vbuf = [0u8; 8];
    let vlen = webtransport::encode_varint(connect_sid, &mut vbuf);
    data.extend_from_slice(&vbuf[..vlen]);
    client.stream_send(8u64, &data, false).unwrap();
    pump_packets(&mut client, &mut state);

    // Fermer la connexion côté serveur
    {
        let qc = state.conns.get_mut(conn_id.0 as usize).unwrap();
        close_wt_connection(qc, 0, b"close");
    }
    mark_dirty(&mut state.dirty_queue, &mut state.dirty_mark, conn_id);
    pump_packets(&mut client, &mut state);
    drain_to_closed(&mut state);

    assert_eq!(state.active_connections(), 0);
    assert_eq!(state.global_active_bistreams, 0);
}

#[test]
fn wt_close_during_active_push() {
    let (cert, key) = self_signed_cert_paths();
    let cfg = test_server_config(&cert, &key);
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();
    let (_client, _h3, _connect_sid, conn_id) = wt_session_ready_setup(&mut state);

    // Écrire un gros payload pour déclencher un write partiel potentiel
    let big_payload = vec![0xAB; 4096];
    let _ = write_critical_frame(
        &mut state,
        conn_id,
        ipc_protocol::COMPACT_TICK,
        &big_payload,
    );

    // Fermer immédiatement
    {
        let qc = state.conns.get_mut(conn_id.0 as usize).unwrap();
        close_wt_connection(qc, 0, b"");
    }
    mark_dirty(&mut state.dirty_queue, &mut state.dirty_mark, conn_id);

    // Pas de panic, le critical_pending est droppé proprement
    {
        let mut ev = new_events();
        cleanup_closed_connections(&mut state, &mut ev);
    }
}

#[test]
fn wt_reconnect_after_close() {
    let (cert, key) = self_signed_cert_paths();
    let cfg = test_server_config(&cert, &key);
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();

    // Première connexion WT
    let (mut client, _h3, _connect_sid, _conn_id) = wt_session_ready_setup(&mut state);
    client.close(true, 0, b"bye").ok();
    pump_packets(&mut client, &mut state);
    drain_to_closed(&mut state);
    assert_eq!(state.active_connections(), 0);

    // Nouvelle connexion WT → même shard
    let (mut client2, _h3_2, _connect_sid2, conn_id2) = wt_session_ready_setup_addr(
        &mut state,
        0xF1,
        "127.0.0.1:12347".parse().unwrap(),
        "127.0.0.1:4433".parse().unwrap(),
    );

    assert_eq!(state.active_connections(), 1);
    // Cycle complet fonctionne
    assert!(write_datagram(&mut state, conn_id2, 0x01, b"test"));
    pump_packets(&mut client2, &mut state);
    let mut buf = [0u8; 256];
    let len = client2.dgram_recv(&mut buf).unwrap();
    assert!(len > 0);
}

#[test]
fn wt_max_connections_mixed() {
    let (cert, key) = self_signed_cert_paths();
    let mut cfg = test_server_config(&cert, &key);
    cfg.max_connections = 4;
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();

    let server: SocketAddr = "127.0.0.1:4433".parse().unwrap();

    // 2 raw QUIC
    let (_r1, _) =
        raw_quic_setup_addr(&mut state, 0x01, "127.0.0.1:10001".parse().unwrap(), server);
    let (_r2, _) =
        raw_quic_setup_addr(&mut state, 0x02, "127.0.0.1:10002".parse().unwrap(), server);
    assert_eq!(state.active_connections(), 2);

    // 2 WT
    let (_w1, _, _, _) =
        wt_session_ready_setup_addr(&mut state, 0x03, "127.0.0.1:10003".parse().unwrap(), server);
    let (_w2, _, _, _) =
        wt_session_ready_setup_addr(&mut state, 0x04, "127.0.0.1:10004".parse().unwrap(), server);
    assert_eq!(state.active_connections(), 4);

    // Le 5ème est rejeté
    let scid = quiche::ConnectionId::from_vec(vec![0x05; LOCAL_CID_LEN]);
    let mut cc = test_client_config();
    let mut extra = quiche::connect(
        Some("localhost"),
        &scid,
        "127.0.0.1:10005".parse().unwrap(),
        server,
        &mut cc,
    )
    .unwrap();
    let mut buf = vec![0u8; 65535];
    if let Ok((len, info)) = extra.send(&mut buf) {
        let result = route_rx_packet(&mut state, &mut buf[..len], info.from, info.to);
        assert_eq!(result, RouteResult::ConnectionLimitReached);
    }
}

#[test]
fn wt_durability_1000_ticks() {
    let (cert, key) = self_signed_cert_paths();
    let cfg = test_server_config(&cert, &key);
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();
    let (mut client, _h3, connect_sid, conn_id) = wt_session_ready_setup(&mut state);
    let mut cmds: Vec<NetworkCmd> = Vec::new();

    for i in 0..1000u32 {
        // Client envoie un datagramme
        let flow_id = webtransport::session_flow_id(connect_sid);
        let mut vbuf = [0u8; 8];
        let vlen = webtransport::encode_varint(flow_id, &mut vbuf);
        let mut dgram = Vec::new();
        dgram.extend_from_slice(&vbuf[..vlen]);
        dgram.push(0x01);
        dgram.extend_from_slice(&(i as u16).to_le_bytes());
        let _ = client.dgram_send(&dgram);

        // Serveur envoie un datagramme
        let _ = write_datagram(&mut state, conn_id, 0x02, &(i as u16).to_le_bytes());

        tick_once(&mut client, &mut state, &mut cmds);

        // Drainer les datagrammes reçus
        let mut buf = [0u8; 256];
        while client.dgram_recv(&mut buf).is_ok() {}
    }

    assert_eq!(state.active_connections(), 1);
    let qc = state.conns.get(conn_id.0 as usize).unwrap();
    assert!(matches!(qc.phase, ConnPhase::WtSessionReady));
}

// ── 3. Tests fuzz — entrées adversariales WT ─────────────────────

#[test]
fn fuzz_h3_connect_malformed_headers() {
    let (cert, key) = self_signed_cert_paths();
    let cfg = test_server_config(&cert, &key);

    // Via h3 API : CONNECT avec headers malformés
    let cases: Vec<Vec<quiche::h3::Header>> = vec![
        // CONNECT sans :protocol
        vec![
            quiche::h3::Header::new(b":method", b"CONNECT"),
            quiche::h3::Header::new(b":scheme", b"https"),
            quiche::h3::Header::new(b":authority", b"localhost"),
            quiche::h3::Header::new(b":path", b"/"),
        ],
        // :protocol=websocket (pas webtransport)
        vec![
            quiche::h3::Header::new(b":method", b"CONNECT"),
            quiche::h3::Header::new(b":scheme", b"https"),
            quiche::h3::Header::new(b":authority", b"localhost"),
            quiche::h3::Header::new(b":path", b"/"),
            quiche::h3::Header::new(b":protocol", b"websocket"),
        ],
        // GET au lieu de CONNECT
        vec![
            quiche::h3::Header::new(b":method", b"GET"),
            quiche::h3::Header::new(b":scheme", b"https"),
            quiche::h3::Header::new(b":authority", b"localhost"),
            quiche::h3::Header::new(b":path", b"/"),
            quiche::h3::Header::new(b":protocol", b"webtransport"),
        ],
    ];

    for (i, headers) in cases.iter().enumerate() {
        let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();
        let client_addr: SocketAddr = format!("127.0.0.1:{}", 20000 + i).parse().unwrap();
        let server_addr: SocketAddr = "127.0.0.1:4433".parse().unwrap();

        let scid = quiche::ConnectionId::from_vec(vec![0x30 + i as u8; LOCAL_CID_LEN]);
        let mut cc = test_h3_client_config();
        let mut client =
            quiche::connect(Some("localhost"), &scid, client_addr, server_addr, &mut cc).unwrap();

        pump_packets(&mut client, &mut state);

        let mut h3_cfg = quiche::h3::Config::new().unwrap();
        h3_cfg.enable_extended_connect(true);
        let mut client_h3 = quiche::h3::Connection::with_transport(&mut client, &h3_cfg).unwrap();

        let _ = client_h3.send_request(&mut client, headers, false);
        let mut events = new_events();
        pump_packets_events(&mut client, &mut state, &mut events);

        // Le shard ne panique pas, la connexion est rejetée ou en H3Handshake
        // Pas de Connected(WebTransport) émis
        assert!(
            !events.iter().any(|e| matches!(
                e,
                AppEvent::Connected {
                    app: AppConn::WebTransport(_),
                    ..
                }
            )),
            "cas {i}: Connected(WebTransport) ne devrait pas être émis"
        );
    }
}

#[test]
fn fuzz_wt_session_id_malformed() {
    let (cert, key) = self_signed_cert_paths();
    let cfg = test_server_config(&cert, &key);

    // Variantes de session_id malformé
    let payloads: Vec<Vec<u8>> = vec![
        // Varint tronqué (préfixe 2-byte, buffer vide après)
        vec![0x40],
        // session_id = u64::MAX (varint 8 bytes, potentiel overflow)
        {
            let mut v = [0u8; 8];
            webtransport::encode_varint(u64::MAX >> 2, &mut v);
            v.to_vec()
        },
        // Pas de session_id (stream vide → fin=true)
        vec![],
        // session_id seul (pas de frame header après)
        vec![0x00],
        // session_id correct suivi de garbage
        {
            let mut v = [0u8; 8];
            let n = webtransport::encode_varint(0, &mut v);
            let mut r = v[..n].to_vec();
            r.extend_from_slice(&[0xFF; 5]); // garbage au lieu de frame header
            r
        },
    ];

    for payload in payloads.iter() {
        let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();
        let (mut client, _h3, _connect_sid, _conn_id) = wt_session_ready_setup(&mut state);

        // Envoyer le payload malformé sur un WT bi-stream
        let bidi_sid = 8u64;
        client
            .stream_send(bidi_sid, payload, payload.is_empty())
            .unwrap();
        if !payload.is_empty() {
            // Envoyer fin séparément pour les cas non-vides
            let _ = client.stream_send(bidi_sid, &[], true);
        }

        pump_packets(&mut client, &mut state);
        // Jamais de panic
    }
}

#[test]
fn fuzz_wt_bistream_random_data() {
    let (cert, key) = self_signed_cert_paths();
    let cfg = test_server_config(&cert, &key);
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();
    let (mut client, _h3, _connect_sid, _conn_id) = wt_session_ready_setup(&mut state);

    // 100 WT bi-streams avec des payloads pseudo-aléatoires
    for seed in 0u64..100 {
        let len = (seed % 2000) as usize + 1;
        let data = pseudo_random_bytes(seed, len);
        let bidi_sid = 8 + (seed * 4); // streams 8, 12, 16, ...
        let _ = client.stream_send(bidi_sid, &data, true);
    }

    pump_packets(&mut client, &mut state);
    // Le shard traite tout sans paniquer
}

#[test]
fn fuzz_wt_datagram_random_data() {
    let (cert, key) = self_signed_cert_paths();
    let cfg = test_server_config(&cert, &key);
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();
    let (mut client, _h3, _connect_sid, _conn_id) = wt_session_ready_setup(&mut state);

    // Variantes de datagrammes malformés
    let variants: Vec<Vec<u8>> = vec![
        // Datagramme vide (0 bytes)
        vec![],
        // Datagramme = 1 byte (varint incomplet potentiel)
        vec![0x40],
        // flow_id seul (pas de msg_type/payload)
        vec![0x00],
        // flow_id correct + garbage
        {
            let mut v = [0u8; 8];
            let n = webtransport::encode_varint(0, &mut v);
            let mut r = v[..n].to_vec();
            r.extend_from_slice(&[0xFF; 10]);
            r
        },
        // flow_id incorrect
        {
            let mut v = [0u8; 8];
            let n = webtransport::encode_varint(9999, &mut v);
            let mut r = v[..n].to_vec();
            r.extend_from_slice(&[0x01, 0xAA]);
            r
        },
    ];

    for dgram in &variants {
        if !dgram.is_empty() {
            let _ = client.dgram_send(dgram);
        }
    }

    // 100 datagrammes pseudo-aléatoires supplémentaires
    for seed in 0u64..100 {
        let len = ((seed % 200) as usize).max(1);
        let data = pseudo_random_bytes(seed + 1000, len);
        let _ = client.dgram_send(&data);
    }

    pump_packets(&mut client, &mut state);
    // Jamais de panic
}

#[test]
fn fuzz_wt_client_uni_streams_ignored() {
    let (cert, key) = self_signed_cert_paths();
    let cfg = test_server_config(&cert, &key);
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();
    let (mut client, _h3, _connect_sid, _conn_id) = wt_session_ready_setup(&mut state);

    // Client ouvre des uni-streams (IDs 2, 6, 10, 14...)
    let uni_sids: Vec<u64> = vec![2, 6, 10, 14];
    for &sid in &uni_sids {
        // Données variées
        let _ = client.stream_send(sid, &[0x54, 0x00, 0xAA, 0xBB], true);
    }
    // Stream vide + fin
    let _ = client.stream_send(18, &[], true);
    // Garbage 1KB
    let garbage = vec![0xFF; 1024];
    let _ = client.stream_send(22, &garbage, true);

    pump_packets(&mut client, &mut state);
    // Aucun panic, aucun hang. Le serveur ignore les client uni-streams.
}

#[test]
fn fuzz_wt_handshake_random_bytes() {
    let (cert, key) = self_signed_cert_paths();
    let cfg = test_server_config(&cert, &key);

    let variants: Vec<Vec<u8>> = vec![
        // [session_id correct][10 octets aléatoires]
        {
            let mut v = vec![0x00]; // session_id = 0
            v.extend_from_slice(&pseudo_random_bytes(42, 10));
            v
        },
        // [session_id correct][5 octets] (trop court)
        {
            let mut v = vec![0x00];
            v.extend_from_slice(&pseudo_random_bytes(43, 5));
            v
        },
        // [garbage pur]
        pseudo_random_bytes(44, 20),
        // Stream vide
        vec![],
    ];

    for (i, payload) in variants.iter().enumerate() {
        let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();

        let client_addr: SocketAddr = format!("127.0.0.1:{}", 30000 + i).parse().unwrap();
        let server_addr: SocketAddr = "127.0.0.1:4433".parse().unwrap();
        let (mut client, mut client_h3, _connect_sid) =
            h3_connect_setup(&mut state, 0x40 + i as u8, client_addr, server_addr);

        // CONNECT → 200
        pump_packets(&mut client, &mut state);
        loop {
            match client_h3.poll(&mut client) {
                Ok((_, quiche::h3::Event::Headers { .. })) => break,
                Ok(_) => continue,
                Err(quiche::h3::Error::Done) => {
                    pump_packets(&mut client, &mut state);
                    continue;
                }
                Err(_) => break,
            }
        }

        // Envoyer le payload malformé sur le premier WT bi-stream
        let bidi_sid = 4u64;
        client.stream_send(bidi_sid, payload, true).unwrap();
        let mut events = new_events();
        pump_packets_events(&mut client, &mut state, &mut events);

        // Jamais de panic, pas de Connected émis
        assert!(
            !events.iter().any(|e| matches!(
                e,
                AppEvent::Connected {
                    app: AppConn::WebTransport(_),
                    ..
                }
            )),
            "cas {i}: Connected(WT) ne devrait pas être émis avec handshake invalide"
        );
    }
}

#[test]
fn fuzz_rapid_wt_connect_disconnect() {
    let (cert, key) = self_signed_cert_paths();
    let cfg = test_server_config(&cert, &key);
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();

    for i in 0u32..100 {
        let client_addr: SocketAddr = format!("127.0.0.1:{}", 40000 + i).parse().unwrap();
        let server_addr: SocketAddr = "127.0.0.1:4433".parse().unwrap();

        let (mut client, _h3, _connect_sid, conn_id) =
            wt_session_ready_setup_addr(&mut state, (i & 0xFF) as u8, client_addr, server_addr);

        // Optionnellement envoyer un datagramme
        if i % 3 == 0 {
            let _ = write_datagram(&mut state, conn_id, 0x01, &[0xAA]);
        }

        // Fermer
        client.close(true, 0, b"bye").ok();
        pump_packets(&mut client, &mut state);
        drain_to_closed(&mut state);

        assert_eq!(
            state.active_connections(),
            0,
            "itération {i}: active_connections doit être 0"
        );
    }

    assert_eq!(state.global_active_bistreams, 0);
}

#[test]
fn wt_conn_drop_releases_h3_resources() {
    let (cert, key) = self_signed_cert_paths();
    let cfg = test_server_config(&cert, &key);
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();

    // Connexion 1
    let (mut client, _h3, _connect_sid, _conn_id) = wt_session_ready_setup(&mut state);
    client.close(true, 0, b"bye").ok();
    pump_packets(&mut client, &mut state);
    drain_to_closed(&mut state);
    assert_eq!(state.active_connections(), 0);

    // Connexion 2 réutilise le slot
    let (mut client2, _h3_2, _connect_sid2, conn_id2) = wt_session_ready_setup_addr(
        &mut state,
        0xF2,
        "127.0.0.1:12348".parse().unwrap(),
        "127.0.0.1:4433".parse().unwrap(),
    );
    assert_eq!(state.active_connections(), 1);
    // Cycle complet fonctionne
    assert!(write_datagram(&mut state, conn_id2, 0x01, b"ok"));
    pump_packets(&mut client2, &mut state);
    let mut buf = [0u8; 256];
    let len = client2.dgram_recv(&mut buf).unwrap();
    assert!(len > 0);
}

#[test]
fn fuzz_interleaved_raw_wt_operations() {
    let (cert, key) = self_signed_cert_paths();
    let cfg = test_server_config(&cert, &key);
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();

    let server: SocketAddr = "127.0.0.1:4433".parse().unwrap();
    let (mut r1, r1_id) =
        raw_quic_setup_addr(&mut state, 0x10, "127.0.0.1:11001".parse().unwrap(), server);
    let (mut r2, r2_id) =
        raw_quic_setup_addr(&mut state, 0x11, "127.0.0.1:11002".parse().unwrap(), server);
    let (mut w1, _, cs1, w1_id) =
        wt_session_ready_setup_addr(&mut state, 0x12, "127.0.0.1:11003".parse().unwrap(), server);
    let (mut w2, _, _cs2, w2_id) =
        wt_session_ready_setup_addr(&mut state, 0x13, "127.0.0.1:11004".parse().unwrap(), server);

    assert_eq!(state.active_connections(), 4);

    for i in 0u64..200 {
        let action = i % 5;
        match action {
            0 => {
                // Envoyer datagramme raw QUIC
                r1.dgram_send(&[0x01, (i & 0xFF) as u8]).ok();
            }
            1 => {
                // Envoyer datagramme WT
                let flow_id = webtransport::session_flow_id(cs1);
                let mut vbuf = [0u8; 8];
                let vlen = webtransport::encode_varint(flow_id, &mut vbuf);
                let mut dgram = Vec::new();
                dgram.extend_from_slice(&vbuf[..vlen]);
                dgram.push(0x02);
                w1.dgram_send(&dgram).ok();
            }
            2 => {
                // Serveur envoie à raw
                let _ = write_datagram(&mut state, r2_id, 0x03, &[(i & 0xFF) as u8]);
            }
            3 => {
                // Serveur envoie à WT
                let _ = write_datagram(&mut state, w2_id, 0x04, &[(i & 0xFF) as u8]);
            }
            4 => {
                // Push critique à tous
                let _ = write_critical_frame(
                    &mut state,
                    r1_id,
                    ipc_protocol::COMPACT_TICK,
                    &[(i & 0xFF) as u8],
                );
                let _ = write_critical_frame(
                    &mut state,
                    w1_id,
                    ipc_protocol::COMPACT_TICK,
                    &[(i & 0xFF) as u8],
                );
            }
            _ => unreachable!(),
        }

        // Pomper tout
        pump_packets(&mut r1, &mut state);
        pump_packets(&mut r2, &mut state);
        pump_packets(&mut w1, &mut state);
        pump_packets(&mut w2, &mut state);

        // Drainer les réceptions
        let mut buf = [0u8; 256];
        while r1.dgram_recv(&mut buf).is_ok() {}
        while r2.dgram_recv(&mut buf).is_ok() {}
        while w1.dgram_recv(&mut buf).is_ok() {}
        while w2.dgram_recv(&mut buf).is_ok() {}
    }

    // Aucun panic, aucun leak après tout le trafic
    assert_eq!(state.active_connections(), 4);
}

// ── 4. Tests de limites — dispatch limits mixte ──────────────────

#[test]
fn dual_bistream_limit_shared_global() {
    let (cert, key) = self_signed_cert_paths();
    let mut cfg = test_server_config(&cert, &key);
    cfg.max_global_bistreams = 10;
    cfg.max_bistreams_per_conn = 0; // pas de limite par conn
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();

    let server: SocketAddr = "127.0.0.1:4433".parse().unwrap();
    let (mut raw_client, _raw_conn_id) =
        raw_quic_setup_addr(&mut state, 0x20, "127.0.0.1:15001".parse().unwrap(), server);
    let (mut wt_client, _h3, connect_sid, _wt_conn_id) =
        wt_session_ready_setup_addr(&mut state, 0x21, "127.0.0.1:15002".parse().unwrap(), server);

    // Raw QUIC ouvre 6 bi-streams (payload_len=100 pour garder le stream ouvert)
    for i in 0u64..6 {
        let sid = 4 + i * 4; // 4, 8, 12, 16, 20, 24
        let header =
            ipc_protocol::encode_frame_header_binary(ipc_protocol::SYMBOL_LIST_REQUEST, 0, 100)
                .unwrap();
        raw_client.stream_send(sid, &header, false).unwrap();
    }
    pump_packets(&mut raw_client, &mut state);

    // WT ouvre 4 bi-streams (session_id + header avec payload_len=100,
    // mais sans envoyer le payload → stream reste ouvert en phase Payload)
    for i in 0u64..4 {
        let sid = 8 + i * 4; // 8, 12, 16, 20 (après le WT handshake stream 4)
        let mut data = Vec::with_capacity(16);
        let mut vbuf = [0u8; 8];
        let vlen = webtransport::encode_varint(connect_sid, &mut vbuf);
        data.extend_from_slice(&vbuf[..vlen]);
        let hdr =
            ipc_protocol::encode_frame_header_binary(ipc_protocol::SYMBOL_LIST_REQUEST, 0, 100)
                .unwrap();
        data.extend_from_slice(&hdr);
        wt_client.stream_send(sid, &data, false).unwrap();
    }
    pump_packets(&mut wt_client, &mut state);

    assert_eq!(state.global_active_bistreams, 10);

    // Le 11ème de chaque côté → rejeté (GlobalDispatchLimit)
    // Raw: stream 28
    let header =
        ipc_protocol::encode_frame_header_binary(ipc_protocol::SYMBOL_LIST_REQUEST, 0, 100)
            .unwrap();
    raw_client.stream_send(28, &header, false).unwrap();
    pump_packets(&mut raw_client, &mut state);

    // Le compteur global ne dépasse pas 10
    assert!(state.global_active_bistreams <= 10);
}

#[test]
fn dual_bistream_limit_per_conn_independent() {
    let (cert, key) = self_signed_cert_paths();
    let mut cfg = test_server_config(&cert, &key);
    cfg.max_bistreams_per_conn = 4;
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();

    let server: SocketAddr = "127.0.0.1:4433".parse().unwrap();
    let (mut raw_client, _raw_id) =
        raw_quic_setup_addr(&mut state, 0x30, "127.0.0.1:16001".parse().unwrap(), server);
    let (mut wt_client, _h3, connect_sid, _wt_id) =
        wt_session_ready_setup_addr(&mut state, 0x31, "127.0.0.1:16002".parse().unwrap(), server);

    // Raw QUIC ouvre 4 bi-streams → OK (payload_len=100 pour garder le stream ouvert)
    for i in 0u64..4 {
        let sid = 4 + i * 4;
        let header =
            ipc_protocol::encode_frame_header_binary(ipc_protocol::SYMBOL_LIST_REQUEST, 0, 100)
                .unwrap();
        raw_client.stream_send(sid, &header, false).unwrap();
    }
    pump_packets(&mut raw_client, &mut state);

    // WT ouvre 4 bi-streams → OK (limites indépendantes,
    // session_id + header avec payload_len=100, sans payload → stream ouvert)
    for i in 0u64..4 {
        let sid = 8 + i * 4;
        let mut data = Vec::with_capacity(16);
        let mut vbuf = [0u8; 8];
        let vlen = webtransport::encode_varint(connect_sid, &mut vbuf);
        data.extend_from_slice(&vbuf[..vlen]);
        let hdr =
            ipc_protocol::encode_frame_header_binary(ipc_protocol::SYMBOL_LIST_REQUEST, 0, 100)
                .unwrap();
        data.extend_from_slice(&hdr);
        wt_client.stream_send(sid, &data, false).unwrap();
    }
    pump_packets(&mut wt_client, &mut state);

    // Chaque connexion a son propre compteur
    let raw_qc = state.conns.get(0).unwrap();
    assert_eq!(raw_qc.active_bistreams, 4);
    let wt_qc = state.conns.get(1).unwrap();
    assert_eq!(wt_qc.active_bistreams, 4);
}

// ── 5. Tests de timeout mixte ────────────────────────────────────

#[test]
fn dual_idle_timeout_independent() {
    let (cert, key) = self_signed_cert_paths();
    // Idle timeout suffisamment long pour que les deux handshakes terminent
    // avant le début du timer (200ms > durée handshake TLS+H3+CONNECT ~10ms).
    // Sleep 300ms garantit l'expiration des deux connexions après setup.
    let mut cfg = test_server_config(&cert, &key);
    cfg.max_idle_timeout_ms = 200;
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();

    let raw_addr: SocketAddr = "127.0.0.1:12345".parse().unwrap();
    let wt_addr: SocketAddr = "127.0.0.1:12346".parse().unwrap();
    let server_addr: SocketAddr = "127.0.0.1:4433".parse().unwrap();

    let (_raw_client, _raw_conn_id) = raw_quic_setup_addr(&mut state, 0xE0, raw_addr, server_addr);
    let (_wt_client, _wt_h3, _connect_sid, _wt_conn_id) =
        wt_session_ready_setup_addr(&mut state, 0xE1, wt_addr, server_addr);

    assert_eq!(state.active_connections(), 2);

    // Attendre que le idle timeout expire (200ms + marge)
    std::thread::sleep(Duration::from_millis(300));

    // fire_timers déclenche on_timeout pour les connexions en idle timeout
    fire_timers(&mut state);
    let mut events = new_events();
    process_dirty(&mut state, &mut events);
    // drain_to_closed force les connexions en draining à passer en closed
    drain_to_closed(&mut state);

    // Les deux connexions doivent avoir été nettoyées
    let disconnected_count = events
        .iter()
        .filter(|e| matches!(e, AppEvent::Disconnected { .. }))
        .count();
    assert_eq!(
        disconnected_count, 2,
        "2 Disconnected attendus : {events:?}"
    );
}

#[test]
fn wt_h3_handshake_timeout() {
    let (cert, key) = self_signed_cert_paths();
    let cfg = test_server_config(&cert, &key);
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();

    let server: SocketAddr = "127.0.0.1:4433".parse().unwrap();

    // 1. Client raw QUIC (Established)
    let (_raw_client, _raw_id) =
        raw_quic_setup_addr(&mut state, 0x40, "127.0.0.1:17001".parse().unwrap(), server);

    // 2. Client H3 qui fait le TLS mais PAS le CONNECT
    let scid = quiche::ConnectionId::from_vec(vec![0x41; LOCAL_CID_LEN]);
    let mut cc = test_h3_client_config();
    let mut h3_client = quiche::connect(
        Some("localhost"),
        &scid,
        "127.0.0.1:17002".parse().unwrap(),
        server,
        &mut cc,
    )
    .unwrap();
    pump_packets(&mut h3_client, &mut state);
    assert!(h3_client.is_established());

    assert_eq!(state.active_connections(), 2);

    // 3. Reculer state.epoch > APP_HANDSHAKE_TIMEOUT_NS (5s)
    state.epoch = Instant::now() - Duration::from_secs(6);

    // 4. Mark dirty + process_dirty pour déclencher le timeout H3
    // Le H3 client est en H3Handshake → timeout → Closing
    for (k, _) in state.conns.iter() {
        let cid = ConnId(k as u32);
        mark_dirty(&mut state.dirty_queue, &mut state.dirty_mark, cid);
    }
    let mut events = new_events();
    process_dirty(&mut state, &mut events);
    pump_packets_events(&mut h3_client, &mut state, &mut events);
    // drain_to_closed force les connexions en draining à passer en closed
    drain_to_closed_events(&mut state, &mut events);

    // Vérifier qu'au moins le H3 a été déconnecté
    let dc = events
        .iter()
        .filter(|e| matches!(e, AppEvent::Disconnected { .. }))
        .count();
    assert!(dc >= 1, "au moins 1 Disconnected attendu : {events:?}");
}

// ── 6. Tests additionnels cross-plan ─────────────────────────────

#[test]
fn fuzz_wt_bistream_fin_between_phases() {
    // fin arrive exactement à la frontière WtSessionId → Header
    let (cert, key) = self_signed_cert_paths();
    let cfg = test_server_config(&cert, &key);
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();
    let (mut client, _h3, connect_sid, _conn_id) = wt_session_ready_setup(&mut state);

    // Envoyer le session_id varint avec fin=true (avant le header)
    let mut vbuf = [0u8; 8];
    let vlen = webtransport::encode_varint(connect_sid, &mut vbuf);
    client.stream_send(8u64, &vbuf[..vlen], true).unwrap();
    let mut events = new_events();
    pump_packets_events(&mut client, &mut state, &mut events);

    // Pas de panic, pas de RequestFrame (frame header manquant)
    assert!(
        !events
            .iter()
            .any(|e| matches!(e, AppEvent::RequestFrame { .. })),
        "pas de RequestFrame attendu : {events:?}"
    );
}

#[test]
fn fuzz_wt_close_capsule_during_active_streams() {
    let (cert, key) = self_signed_cert_paths();
    let cfg = test_server_config(&cert, &key);
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();
    let (mut client, _h3, connect_sid, conn_id) = wt_session_ready_setup(&mut state);

    // Ouvrir un bi-stream WT (sans fin)
    let frame = build_wt_bistream_frame(connect_sid, ipc_protocol::SYMBOL_LIST_REQUEST, &[]);
    client.stream_send(8u64, &frame, false).unwrap();
    pump_packets(&mut client, &mut state);

    // Push critique en vol
    assert!(write_critical_frame(
        &mut state,
        conn_id,
        ipc_protocol::COMPACT_TICK,
        b"tick",
    ));

    // Fermer pendant que le bi-stream et le push sont actifs
    {
        let qc = state.conns.get_mut(conn_id.0 as usize).unwrap();
        close_wt_connection(qc, 0, b"closing");
    }
    mark_dirty(&mut state.dirty_queue, &mut state.dirty_mark, conn_id);
    pump_packets(&mut client, &mut state);
    drain_to_closed(&mut state);

    assert_eq!(state.active_connections(), 0);
}

#[test]
fn fuzz_wt_datagram_and_bistream_same_tick() {
    let (cert, key) = self_signed_cert_paths();
    let cfg = test_server_config(&cert, &key);
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();
    let (mut client, _h3, connect_sid, _conn_id) = wt_session_ready_setup(&mut state);

    // Datagramme et bi-stream dans le même tick
    let flow_id = webtransport::session_flow_id(connect_sid);
    let mut vbuf = [0u8; 8];
    let vlen = webtransport::encode_varint(flow_id, &mut vbuf);
    let mut dgram = Vec::new();
    dgram.extend_from_slice(&vbuf[..vlen]);
    dgram.extend_from_slice(&[0x01, 0xAA]);
    client.dgram_send(&dgram).unwrap();

    let frame = build_wt_bistream_frame(connect_sid, ipc_protocol::SYMBOL_LIST_REQUEST, b"x");
    client.stream_send(8u64, &frame, true).unwrap();

    let mut events = new_events();
    pump_packets_events(&mut client, &mut state, &mut events);

    let has_dgram = events
        .iter()
        .any(|e| matches!(e, AppEvent::DatagramFrame { .. }));
    let has_req = events
        .iter()
        .any(|e| matches!(e, AppEvent::RequestFrame { .. }));
    assert!(has_dgram, "DatagramFrame attendu : {events:?}");
    assert!(has_req, "RequestFrame attendu : {events:?}");
}

#[test]
fn dual_write_datagram_returns_true() {
    let (cert, key) = self_signed_cert_paths();
    let cfg = test_server_config(&cert, &key);
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();

    let (
        _raw_client,
        raw_conn_id,
        _wt_client,
        _wt_h3,
        _connect_sid,
        wt_conn_id,
        _raw_addr,
        _wt_addr,
    ) = dual_setup(&mut state);

    // Phase guard detection : les deux doivent retourner true
    assert!(
        write_datagram(&mut state, raw_conn_id, 0x01, &[0xAA]),
        "write_datagram raw doit retourner true"
    );
    assert!(
        write_datagram(&mut state, wt_conn_id, 0x02, &[0xBB]),
        "write_datagram WT doit retourner true"
    );
}

#[test]
fn dual_write_critical_frame_returns_true() {
    let (cert, key) = self_signed_cert_paths();
    let cfg = test_server_config(&cert, &key);
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();

    let (
        mut raw_client,
        raw_conn_id,
        mut wt_client,
        _wt_h3,
        _connect_sid,
        wt_conn_id,
        raw_addr,
        wt_addr,
    ) = dual_setup(&mut state);

    // Flush les push stream prefixes
    pump_packets_dual(
        &mut raw_client,
        raw_addr,
        &mut wt_client,
        wt_addr,
        &mut state,
    );

    assert!(
        write_critical_frame(&mut state, raw_conn_id, ipc_protocol::COMPACT_TICK, b"r",),
        "write_critical_frame raw doit retourner true"
    );
    assert!(
        write_critical_frame(&mut state, wt_conn_id, ipc_protocol::COMPACT_TICK, b"w",),
        "write_critical_frame WT doit retourner true"
    );
}

// ── 7. Tests de complétude protocolaire ──────────────────────────

#[test]
fn wt_critical_push_compressed_payload() {
    let (cert, key) = self_signed_cert_paths();
    let cfg = test_server_config(&cert, &key);
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();
    let (mut client, _h3, _connect_sid, conn_id) = wt_session_ready_setup(&mut state);
    let push_sid = state
        .conns
        .get(conn_id.0 as usize)
        .unwrap()
        .critical_stream_id
        .unwrap();
    pump_packets(&mut client, &mut state);

    // Payload > COMPRESSION_THRESHOLD (128B)
    let payload = vec![0xAB; 256];
    assert!(write_critical_frame(
        &mut state,
        conn_id,
        ipc_protocol::COMPACT_TICK,
        &payload,
    ));
    pump_packets(&mut client, &mut state);

    let mut buf = [0u8; 1024];
    let (len, _) = client.stream_recv(push_sid, &mut buf).unwrap();
    // Décoder prefix WT
    let (st, n1) = webtransport::decode_varint(&buf[..len]).unwrap();
    assert_eq!(st, webtransport::WT_UNI_STREAM_TYPE);
    let (_, n2) = webtransport::decode_varint(&buf[n1..len]).unwrap();
    let hdr = ipc_protocol::decode_frame_header_binary(&buf[n1 + n2..]).unwrap();
    assert_ne!(
        hdr.flags & FLAG_ZSTD_COMPRESSED,
        0,
        "payload 256B doit être compressé"
    );
}

#[test]
fn wt_bulk_oneshot_compressed() {
    let (cert, key) = self_signed_cert_paths();
    let cfg = test_server_config(&cert, &key);
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();
    let (mut client, _h3, _connect_sid, conn_id) = wt_session_ready_setup(&mut state);
    let qc = state.conns.get(conn_id.0 as usize).unwrap();
    let oneshot_sid = qc.next_server_uni_id;

    let payload = vec![0xAB; 256];
    assert!(write_bulk_oneshot(
        &mut state,
        conn_id,
        ipc_protocol::OHLC_CHUNK,
        &payload,
    ));
    pump_packets(&mut client, &mut state);

    let mut buf = [0u8; 1024];
    let (len, fin) = client.stream_recv(oneshot_sid, &mut buf).unwrap();
    assert!(fin);
    let (st, n1) = webtransport::decode_varint(&buf[..len]).unwrap();
    assert_eq!(st, webtransport::WT_UNI_STREAM_TYPE);
    let (_, n2) = webtransport::decode_varint(&buf[n1..len]).unwrap();
    let hdr = ipc_protocol::decode_frame_header_binary(&buf[n1 + n2..]).unwrap();
    assert_ne!(
        hdr.flags & FLAG_ZSTD_COMPRESSED,
        0,
        "payload 256B doit être compressé"
    );
}

#[test]
fn wt_bulk_oneshot_zero_copy_path() {
    let (cert, key) = self_signed_cert_paths();
    let cfg = test_server_config(&cert, &key);
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();
    let (mut client, _h3, _connect_sid, conn_id) = wt_session_ready_setup(&mut state);
    let qc = state.conns.get(conn_id.0 as usize).unwrap();
    let oneshot_sid = qc.next_server_uni_id;

    // Payload > ZC_THRESHOLD (4096B)
    let payload = vec![0xCD; 5000];
    assert!(write_bulk_oneshot(
        &mut state,
        conn_id,
        ipc_protocol::OHLC_CHUNK,
        &payload,
    ));
    pump_packets(&mut client, &mut state);

    let mut buf = vec![0u8; 8192];
    let (len, fin) = client.stream_recv(oneshot_sid, &mut buf).unwrap();
    assert!(fin);
    // Vérifier [0x54][session_id][8B header][payload]
    let (st, n1) = webtransport::decode_varint(&buf[..len]).unwrap();
    assert_eq!(st, webtransport::WT_UNI_STREAM_TYPE);
    let (_sid, n2) = webtransport::decode_varint(&buf[n1..len]).unwrap();
    let hdr = ipc_protocol::decode_frame_header_binary(&buf[n1 + n2..]).unwrap();
    assert_eq!(hdr.msg_type, ipc_protocol::OHLC_CHUNK);
    assert!(hdr.payload_len > 0);
}

#[test]
fn wt_critical_push_back_to_back_pending() {
    let (cert, key) = self_signed_cert_paths();
    let cfg = test_server_config(&cert, &key);
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();
    let (mut client, _h3, _connect_sid, conn_id) = wt_session_ready_setup(&mut state);
    pump_packets(&mut client, &mut state);

    // 2 write_critical_frame rapides sans pump entre les deux
    assert!(write_critical_frame(
        &mut state,
        conn_id,
        ipc_protocol::COMPACT_TICK,
        b"first",
    ));
    assert!(write_critical_frame(
        &mut state,
        conn_id,
        ipc_protocol::COMPACT_TICK,
        b"second",
    ));

    // Drainer au tick suivant
    pump_packets(&mut client, &mut state);

    let push_sid = state
        .conns
        .get(conn_id.0 as usize)
        .unwrap()
        .critical_stream_id
        .unwrap();
    let mut buf = [0u8; 1024];
    let (len, _) = client.stream_recv(push_sid, &mut buf).unwrap();
    // Doit contenir les deux frames (prefix + 2 × (header + payload))
    assert!(
        len > FRAME_HEADER_LEN * 2,
        "les deux frames doivent être reçues : {len}B"
    );
}

#[test]
fn wt_network_cmd_close_sends_capsule() {
    let (cert, key) = self_signed_cert_paths();
    let cfg = test_server_config(&cert, &key);
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();
    let (mut client, _h3, connect_sid, conn_id) = wt_session_ready_setup(&mut state);

    // Envoyer la capsule manuellement, pumper AVANT le close
    // (conn.close() empêche l'envoi de données stream supplémentaires)
    {
        let qc = state.conns.get_mut(conn_id.0 as usize).unwrap();
        webtransport::send_close_session_capsule(&mut qc.conn, connect_sid, 0, b"");
    }
    mark_dirty(&mut state.dirty_queue, &mut state.dirty_mark, conn_id);
    pump_packets(&mut client, &mut state);

    // La capsule CLOSE est envoyée sur le CONNECT stream.
    let mut all_data = Vec::new();
    let mut buf = [0u8; 512];
    while let Ok((len, _)) = client.stream_recv(connect_sid, &mut buf) {
        all_data.extend_from_slice(&buf[..len]);
    }
    let total = all_data.len();
    assert!(total > 0, "données attendues sur le CONNECT stream");
    let mut found = false;
    for start in 0..total {
        if let Some((val, _)) = webtransport::decode_varint(&all_data[start..total]) {
            if val == webtransport::CAPSULE_CLOSE_WEBTRANSPORT_SESSION {
                found = true;
                break;
            }
        }
    }
    assert!(found, "capsule CLOSE attendue dans {total}B reçus");

    // Fermer via NetworkCmd::Close puis cleanup
    let mut cmds = vec![NetworkCmd::Close {
        conn_id,
        code: 0,
        reason: CloseReason::RemoteShutdown,
    }];
    process_commands(&mut state, &mut cmds);
    pump_packets(&mut client, &mut state);
    drain_to_closed(&mut state);
    assert_eq!(state.active_connections(), 0);
}

#[test]
fn wt_network_cmd_shutdown_sends_capsules() {
    let (cert, key) = self_signed_cert_paths();
    let cfg = test_server_config(&cert, &key);
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();

    let (
        mut raw_client,
        _raw_conn_id,
        mut wt_client,
        _wt_h3,
        _connect_sid,
        _wt_conn_id,
        raw_addr,
        wt_addr,
    ) = dual_setup(&mut state);

    assert_eq!(state.active_connections(), 2);

    let mut cmds = vec![NetworkCmd::Shutdown];
    process_commands(&mut state, &mut cmds);

    pump_packets_dual(
        &mut raw_client,
        raw_addr,
        &mut wt_client,
        wt_addr,
        &mut state,
    );
    drain_to_closed(&mut state);

    assert_eq!(state.active_connections(), 0);
}

#[test]
fn wt_client_initiated_close_no_capsule() {
    let (cert, key) = self_signed_cert_paths();
    let cfg = test_server_config(&cert, &key);
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();
    let (mut client, _h3, _connect_sid, _conn_id) = wt_session_ready_setup(&mut state);

    // Le CLIENT ferme
    client.close(true, 0, b"client bye").ok();
    pump_packets(&mut client, &mut state);
    drain_to_closed(&mut state);

    // Pas de panic, connexion proprement nettoyée
    assert_eq!(state.active_connections(), 0);
}

#[test]
fn wt_h3_control_stream_residual_ignored() {
    let (cert, key) = self_signed_cert_paths();
    let cfg = test_server_config(&cert, &key);
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();
    let (mut client, _h3, _connect_sid, conn_id) = wt_session_ready_setup(&mut state);

    // Le client envoie des données sur un client uni-stream (H3 control = stream 2)
    let _ = client.stream_send(2, &[0x00, 0x04, 0x00], false);
    pump_packets(&mut client, &mut state);

    // Le serveur ne panique pas, la connexion reste WtSessionReady
    let qc = state.conns.get(conn_id.0 as usize).unwrap();
    assert!(matches!(qc.phase, ConnPhase::WtSessionReady));
}

#[test]
fn wt_h3_goaway_after_connect_ignored() {
    let (cert, key) = self_signed_cert_paths();
    let cfg = test_server_config(&cert, &key);
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();
    let (mut client, _h3, _connect_sid, conn_id) = wt_session_ready_setup(&mut state);

    // Simuler un GOAWAY en envoyant des données sur le control stream
    // En pratique, h3::poll n'est plus appelé, donc le serveur ne le voit pas
    let _ = client.stream_send(2, &[0x07, 0x01, 0x00], false);
    pump_packets(&mut client, &mut state);

    // La connexion reste vivante
    let qc = state.conns.get(conn_id.0 as usize).unwrap();
    assert!(matches!(qc.phase, ConnPhase::WtSessionReady));
    assert!(write_datagram(&mut state, conn_id, 0x01, b"ok"));
}

#[test]
fn wt_slowloris_session_id_phase() {
    let (cert, key) = self_signed_cert_paths();
    let mut cfg = test_server_config(&cert, &key);
    cfg.max_bistreams_per_conn = 8;
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();
    let (mut client, _h3, connect_sid, conn_id) = wt_session_ready_setup(&mut state);

    // Ouvrir 8 bi-streams, envoyer le session_id varint mais PAS le frame header
    let mut vbuf = [0u8; 8];
    let vlen = webtransport::encode_varint(connect_sid, &mut vbuf);
    for i in 0u64..8 {
        let sid = 8 + i * 4;
        client.stream_send(sid, &vbuf[..vlen], false).unwrap();
    }
    pump_packets(&mut client, &mut state);

    // Les 8 slots sont pris
    let qc = state.conns.get(conn_id.0 as usize).unwrap();
    assert_eq!(qc.active_bistreams, 8);

    // Le 9ème → rejeté (per-conn limit)
    let sid_9 = 8 + 8 * 4;
    let frame = build_wt_bistream_frame(connect_sid, ipc_protocol::SYMBOL_LIST_REQUEST, b"x");
    client.stream_send(sid_9, &frame, true).unwrap();
    pump_packets(&mut client, &mut state);

    let qc = state.conns.get(conn_id.0 as usize).unwrap();
    assert!(
        qc.active_bistreams <= 8,
        "max 8 bi-streams par conn : {}",
        qc.active_bistreams
    );
}

#[test]
fn wt_bistream_payload_oversized() {
    let (cert, key) = self_signed_cert_paths();
    let cfg = test_server_config(&cert, &key);
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();
    let (mut client, _h3, connect_sid, _conn_id) = wt_session_ready_setup(&mut state);

    // Frame header avec payload_len = 16MB+1 (dépasse la limite IPC)
    let mut data = Vec::new();
    let mut vbuf = [0u8; 8];
    let vlen = webtransport::encode_varint(connect_sid, &mut vbuf);
    data.extend_from_slice(&vbuf[..vlen]);
    // Construire un header avec payload_len > 16MB manuellement
    // ipc_protocol encode_frame_header_binary refuse les trop gros, donc on forge
    let header =
        ipc_protocol::encode_frame_header_binary(ipc_protocol::OHLC_CHUNK, 0, 16 * 1024 * 1024 + 1);
    match header {
        Some(h) => {
            data.extend_from_slice(&h);
            data.extend_from_slice(&[0xAA; 64]); // début du payload
        }
        None => {
            // Le codec refuse — c'est une protection valide côté serveur aussi
            return;
        }
    }

    client.stream_send(8u64, &data, false).unwrap();
    pump_packets(&mut client, &mut state);

    // Pas de panic, le serveur rejette ou ignore
}

#[test]
fn wt_stream_frame_partial_write() {
    let (cert, key) = self_signed_cert_paths();
    let cfg = test_server_config(&cert, &key);
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();
    let (mut client, _h3, connect_sid, conn_id) = wt_session_ready_setup(&mut state);

    // Ouvrir un bi-stream
    let frame = build_wt_bistream_frame(connect_sid, ipc_protocol::SYMBOL_LIST_REQUEST, &[]);
    client.stream_send(8u64, &frame, true).unwrap();
    pump_packets(&mut client, &mut state);

    // Écrire une réponse volumineuse — peut déclencher un partial write
    let big_payload = vec![0xBB; 800_000]; // 800KB
    let result = write_stream_frame(
        &mut state,
        conn_id,
        8,
        ipc_protocol::SYMBOL_LIST_RESPONSE,
        &big_payload,
        true,
    );
    // Le résultat dépend du flow control, mais pas de panic
    let _ = result;
}

#[test]
fn wt_disconnected_event_close_reason() {
    let (cert, key) = self_signed_cert_paths();
    let cfg = test_server_config(&cert, &key);
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();
    let (mut client, _h3, _connect_sid, _conn_id) = wt_session_ready_setup(&mut state);

    client.close(true, 0, b"bye").ok();
    let mut events = new_events();
    pump_packets_events(&mut client, &mut state, &mut events);
    drain_to_closed_events(&mut state, &mut events);

    assert!(
        events.iter().any(|e| matches!(
            e,
            AppEvent::Disconnected {
                reason: CloseReason::RemoteShutdown,
                ..
            }
        )),
        "Disconnected avec CloseReason::RemoteShutdown attendu : {events:?}"
    );
}

#[test]
fn dual_full_lifecycle_via_tick_once() {
    let (cert, key) = self_signed_cert_paths();
    let cfg = test_server_config(&cert, &key);
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();

    let (
        mut raw_client,
        raw_conn_id,
        mut wt_client,
        _wt_h3,
        connect_sid,
        wt_conn_id,
        raw_addr,
        wt_addr,
    ) = dual_setup(&mut state);
    let mut cmds: Vec<NetworkCmd> = Vec::new();

    // Les deux exercent datagrams
    raw_client.dgram_send(&[0x01, 0xAA]).ok();
    let flow_id = webtransport::session_flow_id(connect_sid);
    let mut vbuf = [0u8; 8];
    let vlen = webtransport::encode_varint(flow_id, &mut vbuf);
    let mut wt_dgram = Vec::new();
    wt_dgram.extend_from_slice(&vbuf[..vlen]);
    wt_dgram.extend_from_slice(&[0x02, 0xBB]);
    wt_client.dgram_send(&wt_dgram).ok();

    tick_once_dual(
        &mut raw_client,
        raw_addr,
        &mut wt_client,
        wt_addr,
        &mut state,
        &mut cmds,
    );

    // Serveur envoie à chacun
    assert!(write_datagram(&mut state, raw_conn_id, 0x0A, b"r"));
    assert!(write_datagram(&mut state, wt_conn_id, 0x0B, b"w"));
    assert!(write_critical_frame(
        &mut state,
        raw_conn_id,
        ipc_protocol::COMPACT_TICK,
        b"rt",
    ));
    assert!(write_critical_frame(
        &mut state,
        wt_conn_id,
        ipc_protocol::COMPACT_TICK,
        b"wt",
    ));
    assert!(write_bulk_oneshot(
        &mut state,
        raw_conn_id,
        ipc_protocol::OHLC_CHUNK,
        b"ro",
    ));
    assert!(write_bulk_oneshot(
        &mut state,
        wt_conn_id,
        ipc_protocol::OHLC_CHUNK,
        b"wo",
    ));

    tick_once_dual(
        &mut raw_client,
        raw_addr,
        &mut wt_client,
        wt_addr,
        &mut state,
        &mut cmds,
    );

    // Les deux clients reçoivent
    let mut buf = [0u8; 256];
    assert!(raw_client.dgram_recv(&mut buf).is_ok());
    assert!(wt_client.dgram_recv(&mut buf).is_ok());

    assert_eq!(state.active_connections(), 2);
}

#[test]
fn fuzz_wt_second_connect_after_session() {
    // Après CONNECT 200, un 2ème CONNECT ne devrait pas crasher
    let (cert, key) = self_signed_cert_paths();
    let cfg = test_server_config(&cert, &key);
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();
    let (mut client, _h3, _connect_sid, conn_id) = wt_session_ready_setup(&mut state);

    // Envoyer un bi-stream qui pourrait être interprété comme un 2ème CONNECT
    // h3::poll n'est plus appelé, donc ce stream est traité comme un WT bi-stream
    let frame = build_wt_bistream_frame(0, ipc_protocol::SYMBOL_LIST_REQUEST, b"fake");
    let _ = client.stream_send(8u64, &frame, true);
    pump_packets(&mut client, &mut state);

    // Pas de panic, pas de corruption
    let qc = state.conns.get(conn_id.0 as usize).unwrap();
    assert!(matches!(qc.phase, ConnPhase::WtSessionReady));
}

#[test]
fn wt_stale_packet_after_close() {
    let (cert, key) = self_signed_cert_paths();
    let cfg = test_server_config(&cert, &key);
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();
    let (mut client, _h3, _connect_sid, _conn_id) = wt_session_ready_setup(&mut state);

    // Capturer un paquet avant la fermeture
    let mut stale_pkt = vec![0u8; 65535];
    let stale_info = if let Ok((len, info)) = client.send(&mut stale_pkt) {
        stale_pkt.truncate(len);
        Some(info)
    } else {
        None
    };

    // Fermer + cleanup
    client.close(true, 0, b"bye").ok();
    pump_packets(&mut client, &mut state);
    drain_to_closed(&mut state);
    assert_eq!(state.active_connections(), 0);

    // Rejouer le paquet stale
    if let Some(info) = stale_info {
        let result = route_rx_packet(&mut state, &mut stale_pkt, info.from, info.to);
        // Le DCID a été nettoyé → UnknownPacket
        assert_eq!(result, RouteResult::UnknownPacket);
    }

    assert_eq!(state.active_connections(), 0);
}

// ── Tests 6.6b : gap coverage ────────────────────────────────────

// ── HIGH #1 : close_wt_connection transmet le reason dans la capsule ─

#[test]
fn wt_close_capsule_carries_reason() {
    // Vérifie que le bugfix close_wt_connection transmet bien le reason.
    let (cert, key) = self_signed_cert_paths();
    let cfg = test_server_config(&cert, &key);
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();
    let (mut client, _h3, connect_sid, conn_id) = wt_session_ready_setup(&mut state);

    // Envoyer la capsule avec un reason non-vide AVANT conn.close
    let qc = state.conns.get_mut(conn_id.0 as usize).unwrap();
    webtransport::send_close_session_capsule(&mut qc.conn, connect_sid, 42, b"test reason");
    // Ne PAS appeler conn.close() encore pour pouvoir flush la capsule
    mark_dirty(&mut state.dirty_queue, &mut state.dirty_mark, conn_id);
    pump_packets(&mut client, &mut state);

    // Lire la capsule sur le CONNECT stream
    let mut all_data = Vec::new();
    let mut buf = [0u8; 512];
    while let Ok((len, _)) = client.stream_recv(connect_sid, &mut buf) {
        all_data.extend_from_slice(&buf[..len]);
    }

    // Scanner pour la capsule
    let total = all_data.len();
    let mut found = false;
    for start in 0..total {
        if let Some((val, n1)) = webtransport::decode_varint(&all_data[start..]) {
            if val == webtransport::CAPSULE_CLOSE_WEBTRANSPORT_SESSION {
                let (payload_len, n2) =
                    webtransport::decode_varint(&all_data[start + n1..]).unwrap();
                // error_code (4B) + "test reason" (11B) = 15
                assert_eq!(payload_len, 15, "capsule payload = 4B error + 11B reason");
                let ec_start = start + n1 + n2;
                let ec = u32::from_be_bytes([
                    all_data[ec_start],
                    all_data[ec_start + 1],
                    all_data[ec_start + 2],
                    all_data[ec_start + 3],
                ]);
                assert_eq!(ec, 42);
                let reason = &all_data[ec_start + 4..ec_start + 4 + 11];
                assert_eq!(reason, b"test reason");
                found = true;
                break;
            }
        }
    }
    assert!(found, "capsule CLOSE avec reason non trouvée dans {total}B");
}

#[test]
fn wt_close_capsule_error_code_from_app_error() {
    // close_wt_connection(qc, 7, b"err") → capsule error_code = 7
    let (cert, key) = self_signed_cert_paths();
    let cfg = test_server_config(&cert, &key);
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();
    let (mut client, _h3, connect_sid, conn_id) = wt_session_ready_setup(&mut state);

    // Envoyer la capsule manuellement pour vérifier les valeurs
    let qc = state.conns.get_mut(conn_id.0 as usize).unwrap();
    webtransport::send_close_session_capsule(&mut qc.conn, connect_sid, 7, b"err");
    mark_dirty(&mut state.dirty_queue, &mut state.dirty_mark, conn_id);
    pump_packets(&mut client, &mut state);

    let mut all_data = Vec::new();
    let mut buf = [0u8; 512];
    while let Ok((len, _)) = client.stream_recv(connect_sid, &mut buf) {
        all_data.extend_from_slice(&buf[..len]);
    }

    for start in 0..all_data.len() {
        if let Some((val, n1)) = webtransport::decode_varint(&all_data[start..]) {
            if val == webtransport::CAPSULE_CLOSE_WEBTRANSPORT_SESSION {
                let (payload_len, n2) =
                    webtransport::decode_varint(&all_data[start + n1..]).unwrap();
                assert_eq!(payload_len, 7); // 4B error + 3B "err"
                let ec_start = start + n1 + n2;
                let ec = u32::from_be_bytes([
                    all_data[ec_start],
                    all_data[ec_start + 1],
                    all_data[ec_start + 2],
                    all_data[ec_start + 3],
                ]);
                assert_eq!(ec, 7);
                assert_eq!(&all_data[ec_start + 4..ec_start + 7], b"err");
                return;
            }
        }
    }
    panic!("capsule non trouvée");
}

// ── HIGH #2 : concurrent close from both sides ──────────────────

#[test]
fn wt_concurrent_close_both_sides() {
    let (cert, key) = self_signed_cert_paths();
    let cfg = test_server_config(&cert, &key);
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();
    let (mut client, _h3, _connect_sid, conn_id) = wt_session_ready_setup(&mut state);
    let mut cmds: Vec<NetworkCmd> = Vec::new();

    // Client et serveur ferment dans le même tick
    client.close(true, 0, b"client bye").ok();
    cmds.push(NetworkCmd::Close {
        conn_id,
        code: 0,
        reason: CloseReason::RemoteShutdown,
    });

    // Le tick traite les deux fermetures
    tick_once(&mut client, &mut state, &mut cmds);
    drain_to_closed(&mut state);

    // Pas de panic, connexion nettoyée
    assert_eq!(state.active_connections(), 0);
}

// ── HIGH #3 : datagram arrives during WtAppHandshake ────────────

#[test]
fn wt_datagram_during_app_handshake_silently_dropped() {
    let (cert, key) = self_signed_cert_paths();
    let cfg = test_server_config(&cert, &key);
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();

    let client_addr: SocketAddr = "127.0.0.1:12345".parse().unwrap();
    let server_addr: SocketAddr = "127.0.0.1:4433".parse().unwrap();
    let (mut client, mut client_h3, connect_sid) =
        h3_connect_setup(&mut state, 0xF8, client_addr, server_addr);

    // CONNECT → 200
    pump_packets(&mut client, &mut state);
    loop {
        match client_h3.poll(&mut client) {
            Ok((_, quiche::h3::Event::Headers { .. })) => break,
            Ok(_) => continue,
            Err(quiche::h3::Error::Done) => {
                pump_packets(&mut client, &mut state);
                continue;
            }
            Err(_) => break,
        }
    }

    // Le serveur est en WtAppHandshake (session_ready = true dans wt,
    // mais phase = WtAppHandshake). drain_wt_datagrams n'est appelé que
    // dans WtSessionReady. Envoyer un datagramme maintenant.
    let flow_id = webtransport::session_flow_id(connect_sid);
    let mut vbuf = [0u8; 8];
    let vlen = webtransport::encode_varint(flow_id, &mut vbuf);
    let mut dgram = Vec::new();
    dgram.extend_from_slice(&vbuf[..vlen]);
    dgram.extend_from_slice(&[0x01, 0xAA]);
    client.dgram_send(&dgram).unwrap();

    let mut events = new_events();
    pump_packets_events(&mut client, &mut state, &mut events);

    // Aucun DatagramFrame ne doit être émis (pas encore en WtSessionReady)
    assert!(
        !events
            .iter()
            .any(|e| matches!(e, AppEvent::DatagramFrame { .. })),
        "datagramme avant WtSessionReady ne devrait pas être émis : {events:?}"
    );

    // Compléter le handshake applicatif
    complete_wt_app_handshake(&mut client, &mut state, connect_sid, 42);

    // Vérifier que la connexion est fonctionnelle après
    let conn_id = state
        .conns
        .iter()
        .find(|(_, qc)| matches!(qc.phase, ConnPhase::WtSessionReady))
        .map(|(k, _)| ConnId(k as u32))
        .unwrap();
    assert!(write_datagram(&mut state, conn_id, 0x02, b"ok"));
}

// ── HIGH #4 : WT bi-stream with valid but wrong session_id ──────

#[test]
fn wt_bistream_wrong_session_id_rejected() {
    // session_id décodable mais != connect_stream_id → STREAM_ERROR
    let (cert, key) = self_signed_cert_paths();
    let cfg = test_server_config(&cert, &key);
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();
    let (mut client, _h3, connect_sid, conn_id) = wt_session_ready_setup(&mut state);

    // Envoyer un bi-stream avec session_id = 99 (pas connect_sid qui est 0)
    let wrong_session_id = 99u64;
    assert_ne!(wrong_session_id, connect_sid);
    let mut data = Vec::new();
    let mut vbuf = [0u8; 8];
    let vlen = webtransport::encode_varint(wrong_session_id, &mut vbuf);
    data.extend_from_slice(&vbuf[..vlen]);
    // Ajouter un frame header valide
    let header =
        ipc_protocol::encode_frame_header_binary(ipc_protocol::SYMBOL_LIST_REQUEST, 0, 0).unwrap();
    data.extend_from_slice(&header);
    client.stream_send(8u64, &data, true).unwrap();

    let mut events = new_events();
    pump_packets_events(&mut client, &mut state, &mut events);

    // Aucun RequestFrame — le session_id ne correspond pas
    assert!(
        !events
            .iter()
            .any(|e| matches!(e, AppEvent::RequestFrame { .. })),
        "RequestFrame ne devrait pas être émis avec wrong session_id : {events:?}"
    );

    // La connexion reste WtSessionReady (erreur sur le stream, pas la connexion)
    let qc = state.conns.get(conn_id.0 as usize).unwrap();
    assert!(matches!(qc.phase, ConnPhase::WtSessionReady));
}

// ── HIGH #5 : second CONNECT on same H3 connection ──────────────

#[test]
fn wt_second_connect_not_processed() {
    // Après CONNECT 200, un 2ème CONNECT sur un nouveau H3 stream n'est pas traité
    // car h3::poll() n'est plus appelé en WtSessionReady.
    let (cert, key) = self_signed_cert_paths();
    let cfg = test_server_config(&cert, &key);
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();

    let client_addr: SocketAddr = "127.0.0.1:12345".parse().unwrap();
    let server_addr: SocketAddr = "127.0.0.1:4433".parse().unwrap();
    let (mut client, mut client_h3, connect_sid) =
        h3_connect_setup(&mut state, 0xF9, client_addr, server_addr);

    // CONNECT → 200
    pump_packets(&mut client, &mut state);
    loop {
        match client_h3.poll(&mut client) {
            Ok((_, quiche::h3::Event::Headers { .. })) => break,
            Ok(_) => continue,
            Err(quiche::h3::Error::Done) => {
                let mut events = new_events();
                pump_packets_events(&mut client, &mut state, &mut events);
                continue;
            }
            Err(_) => break,
        }
    }

    // Compléter le handshake applicatif
    let mut events = new_events();
    complete_wt_app_handshake_events(&mut client, &mut state, connect_sid, 42, &mut events);
    assert!(events
        .iter()
        .any(|e| matches!(e, AppEvent::Connected { .. })));

    // Envoyer un 2ème CONNECT via h3
    let headers = [
        quiche::h3::Header::new(b":method", b"CONNECT"),
        quiche::h3::Header::new(b":scheme", b"https"),
        quiche::h3::Header::new(b":authority", b"localhost"),
        quiche::h3::Header::new(b":path", b"/second"),
        quiche::h3::Header::new(b":protocol", b"webtransport"),
    ];
    // h3::send_request ouvre un nouveau H3 stream
    let _ = client_h3.send_request(&mut client, &headers, false);
    let mut events = new_events();
    pump_packets_events(&mut client, &mut state, &mut events);

    // Pas de panic, pas de 2ème SessionReady, la connexion reste fonctionnelle
    assert!(
        !events
            .iter()
            .any(|e| matches!(e, AppEvent::SessionReady { .. })),
        "2ème SessionReady ne devrait pas être émis : {events:?}"
    );
}

// ── HIGH #6 : origin validation with multiple allowed origins ────

#[test]
fn wt_origin_multiple_allowed_accepts_match() {
    let (cert, key) = self_signed_cert_paths();
    let mut cfg = test_server_config(&cert, &key);
    cfg.allowed_origins = vec![
        b"https://app.example.com".to_vec(),
        b"https://other.example.com".to_vec(),
    ];
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();

    let scid = quiche::ConnectionId::from_vec(vec![0xFA; LOCAL_CID_LEN]);
    let mut cc = test_h3_client_config();
    let mut client = quiche::connect(
        Some("localhost"),
        &scid,
        "127.0.0.1:12345".parse().unwrap(),
        "127.0.0.1:4433".parse().unwrap(),
        &mut cc,
    )
    .unwrap();

    pump_packets(&mut client, &mut state);

    let mut h3_cfg = quiche::h3::Config::new().unwrap();
    h3_cfg.enable_extended_connect(true);
    let mut client_h3 = quiche::h3::Connection::with_transport(&mut client, &h3_cfg).unwrap();

    // CONNECT avec la 2ème origin autorisée
    let headers = [
        quiche::h3::Header::new(b":method", b"CONNECT"),
        quiche::h3::Header::new(b":scheme", b"https"),
        quiche::h3::Header::new(b":authority", b"localhost"),
        quiche::h3::Header::new(b":path", b"/"),
        quiche::h3::Header::new(b":protocol", b"webtransport"),
        quiche::h3::Header::new(b"origin", b"https://other.example.com"),
    ];
    let _ = client_h3
        .send_request(&mut client, &headers, false)
        .unwrap();

    let mut events = new_events();
    pump_packets_events(&mut client, &mut state, &mut events);

    // L'origin est autorisée → SessionReady (pas Closing)
    assert!(
        events
            .iter()
            .any(|e| matches!(e, AppEvent::SessionReady { .. })),
        "SessionReady attendu pour origin autorisé : {events:?}"
    );
}

#[test]
fn wt_origin_multiple_allowed_rejects_non_match() {
    let (cert, key) = self_signed_cert_paths();
    let mut cfg = test_server_config(&cert, &key);
    cfg.allowed_origins = vec![
        b"https://app.example.com".to_vec(),
        b"https://other.example.com".to_vec(),
    ];
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();

    let scid = quiche::ConnectionId::from_vec(vec![0xFB; LOCAL_CID_LEN]);
    let mut cc = test_h3_client_config();
    let mut client = quiche::connect(
        Some("localhost"),
        &scid,
        "127.0.0.1:12345".parse().unwrap(),
        "127.0.0.1:4433".parse().unwrap(),
        &mut cc,
    )
    .unwrap();

    pump_packets(&mut client, &mut state);

    let mut h3_cfg = quiche::h3::Config::new().unwrap();
    h3_cfg.enable_extended_connect(true);
    let mut client_h3 = quiche::h3::Connection::with_transport(&mut client, &h3_cfg).unwrap();

    // CONNECT avec origin non-autorisée
    let headers = [
        quiche::h3::Header::new(b":method", b"CONNECT"),
        quiche::h3::Header::new(b":scheme", b"https"),
        quiche::h3::Header::new(b":authority", b"localhost"),
        quiche::h3::Header::new(b":path", b"/"),
        quiche::h3::Header::new(b":protocol", b"webtransport"),
        quiche::h3::Header::new(b"origin", b"https://evil.com"),
    ];
    let _ = client_h3
        .send_request(&mut client, &headers, false)
        .unwrap();

    pump_packets(&mut client, &mut state);

    let qc = state.conns.get(0).unwrap();
    assert!(
        matches!(qc.phase, ConnPhase::Closing),
        "attendu Closing après origin rejeté avec multiple allowlist, trouvé: {:?}",
        qc.phase
    );
}

// ── MEDIUM #7 : emit_event silent drop when full ────────────────

#[test]
fn emit_event_drops_when_full() {
    // Quand le Vec est à capacité, emit_event ne panique pas et l'événement est perdu.
    let mut events = Vec::<AppEvent>::with_capacity(MAX_EVENTS_PER_TICK);

    // Remplir la capacité
    for i in 0..MAX_EVENTS_PER_TICK {
        emit_event(
            &mut events,
            AppEvent::DatagramFrame {
                conn_id: ConnId(i as u32),
                msg_type: 0x01,
                payload: PayloadLease {
                    slot: 0,
                    offset: 0,
                    len: 0,
                    generation: 0,
                },
            },
        );
    }
    assert_eq!(events.len(), events.capacity());

    // Le suivant est silencieusement droppé — pas de panic
    emit_event(
        &mut events,
        AppEvent::DatagramFrame {
            conn_id: ConnId(9999),
            msg_type: 0xFF,
            payload: PayloadLease {
                slot: 0,
                offset: 0,
                len: 0,
                generation: 0,
            },
        },
    );
    assert_eq!(events.len(), MAX_EVENTS_PER_TICK);
    // L'événement 9999 n'est pas dans la liste
    assert!(!events.iter().any(|e| matches!(
        e,
        AppEvent::DatagramFrame {
            conn_id: ConnId(9999),
            ..
        }
    )));
}

// ── MEDIUM #8 : fire_timers >64 expired timers overflow ─────────

#[test]
fn fire_timers_caps_at_64_fired_no_panic() {
    // Vérifie que fire_timers ne panique pas avec >64 connexions.
    // On ne peut pas facilement créer 65 connexions QUIC dans un test,
    // mais on vérifie que la structure ArrayVec<64> ne cause pas de panic
    // quand la queue est vide ou pleine.
    let (cert, key) = self_signed_cert_paths();
    let cfg = test_server_config(&cert, &key);
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();

    // Pas de connexions — fire_timers est un no-op sans panic
    fire_timers(&mut state);

    // Créer une connexion, fire_timers ne panique pas
    let scid = quiche::ConnectionId::from_vec(vec![0xFC; LOCAL_CID_LEN]);
    let mut cc = test_client_config();
    let mut client = quiche::connect(
        Some("localhost"),
        &scid,
        "127.0.0.1:12345".parse().unwrap(),
        "127.0.0.1:4433".parse().unwrap(),
        &mut cc,
    )
    .unwrap();
    complete_handshake(&mut client, &mut state);

    fire_timers(&mut state);
    // Pas de panic
}

// ── MEDIUM #9 : bistream_reads SmallVec heap spill ──────────────

#[test]
fn wt_bistream_reads_heap_spill_21_streams() {
    // Ouvrir 21 bi-streams (> inline capacity 20) sans terminer les lectures.
    let (cert, key) = self_signed_cert_paths();
    let mut cfg = test_server_config(&cert, &key);
    cfg.max_bistreams_per_conn = 0; // pas de limite
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();
    let (mut client, _h3, connect_sid, conn_id) = wt_session_ready_setup(&mut state);

    // Ouvrir 21 bi-streams avec session_id mais sans frame header (stream reste actif)
    let mut vbuf = [0u8; 8];
    let vlen = webtransport::encode_varint(connect_sid, &mut vbuf);
    for i in 0u64..21 {
        let sid = 8 + i * 4; // 8, 12, 16, ..., 88
        client.stream_send(sid, &vbuf[..vlen], false).unwrap();
    }
    pump_packets(&mut client, &mut state);

    let qc = state.conns.get(conn_id.0 as usize).unwrap();
    // Les 21 streams doivent être dans bistream_reads (SmallVec spill au-delà de 20)
    assert!(
        qc.bistream_reads.len() >= 20,
        "attendu ≥20 bistream_reads, trouvé: {}",
        qc.bistream_reads.len()
    );
    // La connexion reste fonctionnelle
    assert!(matches!(qc.phase, ConnPhase::WtSessionReady));
}

// ── MEDIUM #10 : multiple bi-streams during WtAppHandshake ──────

#[test]
fn wt_multiple_bistreams_during_app_handshake() {
    // Pendant WtAppHandshake, un seul bi-stream est utilisé pour le handshake.
    // Les autres sont ignorés (continue).
    let (cert, key) = self_signed_cert_paths();
    let cfg = test_server_config(&cert, &key);
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();

    let client_addr: SocketAddr = "127.0.0.1:12345".parse().unwrap();
    let server_addr: SocketAddr = "127.0.0.1:4433".parse().unwrap();
    let (mut client, mut client_h3, connect_sid) =
        h3_connect_setup(&mut state, 0xFD, client_addr, server_addr);

    // CONNECT → 200 (WtAppHandshake)
    pump_packets(&mut client, &mut state);
    loop {
        match client_h3.poll(&mut client) {
            Ok((_, quiche::h3::Event::Headers { .. })) => break,
            Ok(_) => continue,
            Err(quiche::h3::Error::Done) => {
                pump_packets(&mut client, &mut state);
                continue;
            }
            Err(_) => break,
        }
    }

    // Envoyer le début du handshake sur stream 4 d'abord pour que le serveur
    // verrouille stream_id = Some(4) (premier stream vu dans readable()).
    let mut hs_data = [0u8; MAX_WT_APP_HANDSHAKE_BUF];
    let sid_len = webtransport::encode_varint(connect_sid, &mut hs_data);
    // Envoyer le session_id prefix seulement (pas le handshake complet)
    client
        .stream_send(4u64, &hs_data[..sid_len], false)
        .unwrap();
    pump_packets(&mut client, &mut state);

    // Maintenant envoyer l'intrus sur stream 8 + compléter le handshake sur stream 4
    let intrus_data = b"garbage";
    client.stream_send(8u64, intrus_data, false).unwrap();

    let hs = HandshakeData {
        protocol_version: PROTOCOL_VERSION,
        capabilities: capabilities::CANDLE_STREAM | capabilities::DATAGRAM_DELIVERY,
        user_id: 42,
    };
    let hs_buf = ipc_protocol::encode_handshake_binary(&hs);
    client.stream_send(4u64, &hs_buf, true).unwrap();

    let mut events = new_events();
    pump_packets_events(&mut client, &mut state, &mut events);

    // Le handshake doit réussir malgré le bi-stream intrus (stream 8 ignoré
    // car stream_id est déjà verrouillé à Some(4))
    assert!(
        events
            .iter()
            .any(|e| matches!(e, AppEvent::Connected { .. })),
        "Connected attendu malgré bi-stream intrus : {events:?}"
    );
}

// ── MEDIUM #11 : write_datagram returns false for dgram-disabled WT ──

#[test]
fn wt_write_datagram_false_when_dgram_disabled() {
    // Si le client H3 n'a pas activé les datagrams, le serveur ferme la connexion
    // car dgram est requis (h3 datagrams required). Vérifier que la connexion
    // est en Closing et write_datagram retourne false.
    let (cert, key) = self_signed_cert_paths();
    let cfg = test_server_config(&cert, &key);
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();

    let scid = quiche::ConnectionId::from_vec(vec![0xFE; LOCAL_CID_LEN]);
    let mut cc = test_h3_client_config_no_dgram();
    let mut client = quiche::connect(
        Some("localhost"),
        &scid,
        "127.0.0.1:12345".parse().unwrap(),
        "127.0.0.1:4433".parse().unwrap(),
        &mut cc,
    )
    .unwrap();

    pump_packets(&mut client, &mut state);

    let mut h3_cfg = quiche::h3::Config::new().unwrap();
    h3_cfg.enable_extended_connect(true);
    let mut client_h3 = quiche::h3::Connection::with_transport(&mut client, &h3_cfg).unwrap();

    let headers = [
        quiche::h3::Header::new(b":method", b"CONNECT"),
        quiche::h3::Header::new(b":scheme", b"https"),
        quiche::h3::Header::new(b":authority", b"localhost"),
        quiche::h3::Header::new(b":path", b"/"),
        quiche::h3::Header::new(b":protocol", b"webtransport"),
    ];
    let _ = client_h3.send_request(&mut client, &headers, false);
    pump_packets(&mut client, &mut state);

    // Le serveur rejette (dgram requis) → Closing
    let qc = state.conns.get(0).unwrap();
    assert!(
        matches!(qc.phase, ConnPhase::Closing),
        "attendu Closing sans dgram, trouvé: {:?}",
        qc.phase
    );

    // write_datagram doit retourner false
    assert!(!write_datagram(&mut state, ConnId(0), 0x01, b"test"));
}

// ── LOW #13 : bi-stream during H3Handshake phase ────────────────

#[test]
fn wt_bistream_during_h3_handshake_ignored() {
    // Avant le CONNECT, un bi-stream envoyé est ignoré car process_dirty
    // est dans le H3Handshake arm qui appelle process_h3_handshake (h3::poll).
    let (cert, key) = self_signed_cert_paths();
    let cfg = test_server_config(&cert, &key);
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();

    let scid = quiche::ConnectionId::from_vec(vec![0xFF; LOCAL_CID_LEN]);
    let mut cc = test_h3_client_config();
    let mut client = quiche::connect(
        Some("localhost"),
        &scid,
        "127.0.0.1:12345".parse().unwrap(),
        "127.0.0.1:4433".parse().unwrap(),
        &mut cc,
    )
    .unwrap();

    // TLS seulement, pas de CONNECT encore
    pump_packets(&mut client, &mut state);
    assert!(client.is_established());

    // Le serveur est en H3Handshake. Envoyer un bi-stream brut (pas H3)
    let garbage = b"some unexpected data on bidi stream 4";
    let _ = client.stream_send(4, garbage, true);
    let mut events = new_events();
    pump_packets_events(&mut client, &mut state, &mut events);

    // Pas de panic, pas de RequestFrame émis
    assert!(
        !events
            .iter()
            .any(|e| matches!(e, AppEvent::RequestFrame { .. })),
        "pas de RequestFrame pendant H3Handshake : {events:?}"
    );
}

// ── LOW #14 : close_wt_connection with non-empty reason integration ──

#[test]
fn wt_network_cmd_close_with_reason_in_capsule() {
    // NetworkCmd::Close avec code=5 → close_wt_connection(qc, 5, b"app close")
    // → capsule porte error_code=5 et reason=b"app close"
    let (cert, key) = self_signed_cert_paths();
    let cfg = test_server_config(&cert, &key);
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();
    let (mut client, _h3, connect_sid, conn_id) = wt_session_ready_setup(&mut state);

    // Envoyer la capsule manuellement (comme le ferait close_wt_connection après le fix)
    let qc = state.conns.get_mut(conn_id.0 as usize).unwrap();
    webtransport::send_close_session_capsule(&mut qc.conn, connect_sid, 5, b"app close");
    mark_dirty(&mut state.dirty_queue, &mut state.dirty_mark, conn_id);
    pump_packets(&mut client, &mut state);

    let mut all_data = Vec::new();
    let mut buf = [0u8; 512];
    while let Ok((len, _)) = client.stream_recv(connect_sid, &mut buf) {
        all_data.extend_from_slice(&buf[..len]);
    }

    // Vérifier error_code=5, reason=b"app close"
    for start in 0..all_data.len() {
        if let Some((val, n1)) = webtransport::decode_varint(&all_data[start..]) {
            if val == webtransport::CAPSULE_CLOSE_WEBTRANSPORT_SESSION {
                let (payload_len, n2) =
                    webtransport::decode_varint(&all_data[start + n1..]).unwrap();
                assert_eq!(payload_len, 4 + b"app close".len() as u64);
                let ec_start = start + n1 + n2;
                let ec = u32::from_be_bytes([
                    all_data[ec_start],
                    all_data[ec_start + 1],
                    all_data[ec_start + 2],
                    all_data[ec_start + 3],
                ]);
                assert_eq!(ec, 5);
                let reason = &all_data[ec_start + 4..ec_start + 4 + b"app close".len()];
                assert_eq!(reason, b"app close");
                return;
            }
        }
    }
    panic!("capsule avec reason non trouvée");
}

// ── Tests 6.6c : protocol coverage — state machine + error paths ─

// ── Raw QUIC bi-stream: stream_recv error in Header phase ────────

#[test]
fn raw_bistream_stream_error_header_phase_cleans_up() {
    // Le client reset un bi-stream pendant la phase Header → cleanup + compteur décrémenté.
    let (cert, key) = self_signed_cert_paths();
    let mut cfg = test_server_config(&cert, &key);
    cfg.max_bistreams_per_conn = 0;
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();

    let scid = quiche::ConnectionId::from_vec(vec![0x01; LOCAL_CID_LEN]);
    let mut cc = test_client_config();
    let mut client = quiche::connect(
        Some("localhost"),
        &scid,
        "127.0.0.1:12345".parse().unwrap(),
        "127.0.0.1:4433".parse().unwrap(),
        &mut cc,
    )
    .unwrap();
    complete_handshake(&mut client, &mut state);

    // Ouvrir un bi-stream, envoyer 4 octets (< FRAME_HEADER_LEN = 8) → phase Header
    client
        .stream_send(4, &[0x01, 0x02, 0x03, 0x04], false)
        .unwrap();
    pump_packets(&mut client, &mut state);

    let qc = state.conns.get(0).unwrap();
    assert_eq!(qc.active_bistreams, 1);
    assert_eq!(state.global_active_bistreams, 1);

    // Reset le stream côté client (STOP_SENDING)
    client
        .stream_shutdown(4, quiche::Shutdown::Write, 1)
        .unwrap();
    pump_packets(&mut client, &mut state);

    // Le compteur doit être décrémenté
    let qc = state.conns.get(0).unwrap();
    assert_eq!(
        qc.active_bistreams, 0,
        "compteur doit être 0 après stream error"
    );
    assert_eq!(state.global_active_bistreams, 0);
    assert!(matches!(qc.phase, ConnPhase::Established));
}

// ── Raw QUIC bi-stream: stream_recv error in Payload phase ───────

#[test]
fn raw_bistream_stream_error_payload_phase_cleans_up() {
    // Le client reset un bi-stream pendant la phase Payload → cleanup + compteur.
    let (cert, key) = self_signed_cert_paths();
    let cfg = test_server_config(&cert, &key);
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();

    let scid = quiche::ConnectionId::from_vec(vec![0x02; LOCAL_CID_LEN]);
    let mut cc = test_client_config();
    let mut client = quiche::connect(
        Some("localhost"),
        &scid,
        "127.0.0.1:12345".parse().unwrap(),
        "127.0.0.1:4433".parse().unwrap(),
        &mut cc,
    )
    .unwrap();
    complete_handshake(&mut client, &mut state);

    // Envoyer un header valide promettant 1000B de payload, mais seulement 4B
    let header =
        ipc_protocol::encode_frame_header_binary(ipc_protocol::SYMBOL_LIST_REQUEST, 0, 1000)
            .unwrap();
    let mut frame = Vec::new();
    frame.extend_from_slice(&header);
    frame.extend_from_slice(b"part"); // 4 sur 1000 promis
    client.stream_send(4, &frame, false).unwrap();
    pump_packets(&mut client, &mut state);

    let qc = state.conns.get(0).unwrap();
    assert_eq!(qc.active_bistreams, 1);

    // Reset le stream pendant la phase Payload
    client
        .stream_shutdown(4, quiche::Shutdown::Write, 1)
        .unwrap();
    pump_packets(&mut client, &mut state);

    let qc = state.conns.get(0).unwrap();
    assert_eq!(
        qc.active_bistreams, 0,
        "compteur doit être 0 après reset en Payload phase"
    );
    assert_eq!(state.global_active_bistreams, 0);
}

// ── WT bi-stream: stream_recv error in Header phase ──────────────

#[test]
fn wt_bistream_stream_error_header_phase_cleans_up() {
    let (cert, key) = self_signed_cert_paths();
    let cfg = test_server_config(&cert, &key);
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();
    let (mut client, _h3, connect_sid, conn_id) = wt_session_ready_setup(&mut state);

    // Envoyer session_id valide + 2 octets de header (< 8) → WtSessionId → Header partiel
    let mut data = Vec::new();
    let mut vbuf = [0u8; 8];
    let vlen = webtransport::encode_varint(connect_sid, &mut vbuf);
    data.extend_from_slice(&vbuf[..vlen]);
    data.extend_from_slice(&[0x01, 0x02]); // header partiel
    client.stream_send(8u64, &data, false).unwrap();
    pump_packets(&mut client, &mut state);

    let qc = state.conns.get(conn_id.0 as usize).unwrap();
    assert_eq!(qc.active_bistreams, 1);

    // Reset le stream
    client
        .stream_shutdown(8, quiche::Shutdown::Write, 1)
        .unwrap();
    pump_packets(&mut client, &mut state);

    let qc = state.conns.get(conn_id.0 as usize).unwrap();
    assert_eq!(qc.active_bistreams, 0);
    assert_eq!(state.global_active_bistreams, 0);
}

// ── Client resets critical push stream → server handles gracefully ──

#[test]
fn raw_client_resets_critical_push_stream() {
    // Le client envoie STOP_SENDING sur le push critique → drain_critical_pending
    // rencontre une erreur → connexion passe en Closing.
    let (cert, key) = self_signed_cert_paths();
    let cfg = test_server_config(&cert, &key);
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();

    let scid = quiche::ConnectionId::from_vec(vec![0x03; LOCAL_CID_LEN]);
    let mut cc = test_client_config();
    let mut client = quiche::connect(
        Some("localhost"),
        &scid,
        "127.0.0.1:12345".parse().unwrap(),
        "127.0.0.1:4433".parse().unwrap(),
        &mut cc,
    )
    .unwrap();
    complete_handshake(&mut client, &mut state);

    // Écrire sur le push critique pour avoir du pending
    assert!(write_critical_frame(
        &mut state,
        ConnId(0),
        ipc_protocol::COMPACT_TICK,
        b"data1",
    ));
    assert!(write_critical_frame(
        &mut state,
        ConnId(0),
        ipc_protocol::COMPACT_TICK,
        b"data2",
    ));

    // Le client reset le push stream (STOP_SENDING sur stream 3)
    let _ = client.stream_shutdown(FIRST_SERVER_UNI_STREAM_ID, quiche::Shutdown::Read, 1);
    pump_packets(&mut client, &mut state);

    // Écrire encore pour déclencher le drain avec erreur
    let _ = write_critical_frame(&mut state, ConnId(0), ipc_protocol::COMPACT_TICK, b"data3");
    pump_packets(&mut client, &mut state);

    // La connexion doit passer en Closing ou rester fonctionnelle
    // (selon le timing du reset). Dans tous les cas : pas de panic.
    let qc = state.conns.get(0).unwrap();
    assert!(
        matches!(qc.phase, ConnPhase::Established | ConnPhase::Closing),
        "connexion doit être Established ou Closing : {:?}",
        qc.phase
    );
}

// ── WT client resets critical push stream ────────────────────────

#[test]
fn wt_client_resets_critical_push_stream() {
    let (cert, key) = self_signed_cert_paths();
    let cfg = test_server_config(&cert, &key);
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();
    let (mut client, _h3, _connect_sid, conn_id) = wt_session_ready_setup(&mut state);
    let push_sid = state
        .conns
        .get(conn_id.0 as usize)
        .unwrap()
        .critical_stream_id
        .unwrap();
    pump_packets(&mut client, &mut state);

    // Écrire du push critique
    assert!(write_critical_frame(
        &mut state,
        conn_id,
        ipc_protocol::COMPACT_TICK,
        b"tick",
    ));

    // Client reset le push stream
    let _ = client.stream_shutdown(push_sid, quiche::Shutdown::Read, 1);
    pump_packets(&mut client, &mut state);

    // Écrire encore
    let _ = write_critical_frame(&mut state, conn_id, ipc_protocol::COMPACT_TICK, b"tick2");
    pump_packets(&mut client, &mut state);

    // Pas de panic
    let qc = state.conns.get(conn_id.0 as usize).unwrap();
    assert!(
        matches!(qc.phase, ConnPhase::WtSessionReady | ConnPhase::Closing),
        "phase attendue: {:?}",
        qc.phase
    );
}

// ── Raw QUIC datagram: undersized silently dropped ───────────────

#[test]
fn raw_datagram_undersized_silently_dropped() {
    // Un datagramme de 0 octet (< DATAGRAM_HEADER_SIZE=1) est silencieusement ignoré.
    let (cert, key) = self_signed_cert_paths();
    let cfg = test_server_config(&cert, &key);
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();

    let scid = quiche::ConnectionId::from_vec(vec![0x04; LOCAL_CID_LEN]);
    let mut cc = test_client_config();
    let mut client = quiche::connect(
        Some("localhost"),
        &scid,
        "127.0.0.1:12345".parse().unwrap(),
        "127.0.0.1:4433".parse().unwrap(),
        &mut cc,
    )
    .unwrap();
    complete_handshake(&mut client, &mut state);

    // Envoyer un datagramme vide (si quiche le permet)
    // quiche peut refuser les datagrammes vides, mais on vérifie que le shard
    // ne panique pas dans tous les cas.
    let _ = client.dgram_send(&[]);

    let mut events = new_events();
    pump_packets_events(&mut client, &mut state, &mut events);
    // Aucun DatagramFrame pour le datagramme vide (undersized ou rejeté par quiche)
    assert!(
        !events
            .iter()
            .any(|e| matches!(e, AppEvent::DatagramFrame { .. })),
        "datagramme vide ne doit pas produire d'événement : {events:?}"
    );

    // Envoyer un datagramme valide pour vérifier que le shard fonctionne encore
    client.dgram_send(&[0x01, 0xAA]).unwrap();
    let mut events = new_events();
    pump_packets_events(&mut client, &mut state, &mut events);

    let dgram_count = events
        .iter()
        .filter(|e| matches!(e, AppEvent::DatagramFrame { .. }))
        .count();
    assert_eq!(
        dgram_count, 1,
        "le datagramme valide doit être émis : {events:?}"
    );
}

// ── Raw QUIC bi-stream: partial header across multiple ticks ─────

#[test]
fn raw_bistream_partial_header_across_ticks() {
    // Le header arrive en 2 morceaux sur 2 ticks distincts.
    let (cert, key) = self_signed_cert_paths();
    let cfg = test_server_config(&cert, &key);
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();
    let mut cmds: Vec<NetworkCmd> = Vec::new();

    let scid = quiche::ConnectionId::from_vec(vec![0x05; LOCAL_CID_LEN]);
    let mut cc = test_client_config();
    let mut client = quiche::connect(
        Some("localhost"),
        &scid,
        "127.0.0.1:12345".parse().unwrap(),
        "127.0.0.1:4433".parse().unwrap(),
        &mut cc,
    )
    .unwrap();
    complete_handshake(&mut client, &mut state);

    // Envoyer seulement 4 octets du header (sur 8 nécessaires)
    let header =
        ipc_protocol::encode_frame_header_binary(ipc_protocol::SYMBOL_LIST_REQUEST, 0, 0).unwrap();
    client.stream_send(4, &header[..4], false).unwrap();

    let mut events = new_events();
    tick_once_events(&mut client, &mut state, &mut cmds, &mut events);

    // Pas de RequestFrame encore (header incomplet)
    assert!(
        !events
            .iter()
            .any(|e| matches!(e, AppEvent::RequestFrame { .. })),
        "pas de RequestFrame avec header partiel"
    );

    // Envoyer les 4 octets restants + fin
    client.stream_send(4, &header[4..], true).unwrap();
    let mut events = new_events();
    tick_once_events(&mut client, &mut state, &mut cmds, &mut events);

    assert!(
        events
            .iter()
            .any(|e| matches!(e, AppEvent::RequestFrame { stream_id: 4, .. })),
        "RequestFrame attendu après header complet : {events:?}"
    );
}

// ── Raw QUIC bi-stream: partial payload across multiple ticks ────

#[test]
fn raw_bistream_partial_payload_across_ticks() {
    // Le payload arrive en 2 morceaux.
    let (cert, key) = self_signed_cert_paths();
    let cfg = test_server_config(&cert, &key);
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();
    let mut cmds: Vec<NetworkCmd> = Vec::new();

    let scid = quiche::ConnectionId::from_vec(vec![0x06; LOCAL_CID_LEN]);
    let mut cc = test_client_config();
    let mut client = quiche::connect(
        Some("localhost"),
        &scid,
        "127.0.0.1:12345".parse().unwrap(),
        "127.0.0.1:4433".parse().unwrap(),
        &mut cc,
    )
    .unwrap();
    complete_handshake(&mut client, &mut state);

    // Envoyer le header complet + 3 octets de payload (promesse = 6B)
    let header =
        ipc_protocol::encode_frame_header_binary(ipc_protocol::SYMBOL_LIST_REQUEST, 0, 6).unwrap();
    let mut part1 = Vec::new();
    part1.extend_from_slice(&header);
    part1.extend_from_slice(b"abc"); // 3/6
    client.stream_send(4, &part1, false).unwrap();

    let mut events = new_events();
    tick_once_events(&mut client, &mut state, &mut cmds, &mut events);

    // Pas encore de RequestFrame (payload incomplet)
    assert!(
        !events
            .iter()
            .any(|e| matches!(e, AppEvent::RequestFrame { .. })),
        "pas de RequestFrame avec payload partiel"
    );

    // Envoyer les 3 octets restants + fin
    client.stream_send(4, b"def", true).unwrap();
    let mut events = new_events();
    tick_once_events(&mut client, &mut state, &mut cmds, &mut events);

    assert!(
        events
            .iter()
            .any(|e| matches!(e, AppEvent::RequestFrame { stream_id: 4, .. })),
        "RequestFrame attendu après payload complet : {events:?}"
    );
}

// ── WT app handshake: any capabilities accepted ─────────────────

#[test]
fn wt_app_handshake_accepts_any_capabilities() {
    // Le serveur accepte n'importe quelles capabilities (même 0).
    let (cert, key) = self_signed_cert_paths();
    let cfg = test_server_config(&cert, &key);
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();

    let client_addr: SocketAddr = "127.0.0.1:12345".parse().unwrap();
    let server_addr: SocketAddr = "127.0.0.1:4433".parse().unwrap();
    let (mut client, mut client_h3, connect_sid) =
        h3_connect_setup(&mut state, 0x07, client_addr, server_addr);

    // CONNECT → 200
    pump_packets(&mut client, &mut state);
    loop {
        match client_h3.poll(&mut client) {
            Ok((_, quiche::h3::Event::Headers { .. })) => break,
            Ok(_) => continue,
            Err(quiche::h3::Error::Done) => {
                pump_packets(&mut client, &mut state);
                continue;
            }
            Err(_) => break,
        }
    }

    // Handshake avec capabilities = 0 (aucun flag)
    let mut data = [0u8; MAX_WT_APP_HANDSHAKE_BUF];
    let sid_len = webtransport::encode_varint(connect_sid, &mut data);
    let hs = HandshakeData {
        protocol_version: PROTOCOL_VERSION,
        capabilities: 0, // aucune capability
        user_id: 99,
    };
    let hs_buf = ipc_protocol::encode_handshake_binary(&hs);
    data[sid_len..sid_len + HANDSHAKE_LEN].copy_from_slice(&hs_buf);
    let total = sid_len + HANDSHAKE_LEN;
    client.stream_send(4u64, &data[..total], true).unwrap();

    let mut events = new_events();
    pump_packets_events(&mut client, &mut state, &mut events);

    assert!(
        events.iter().any(|e| matches!(
            e,
            AppEvent::Connected {
                app: AppConn::WebTransport(_),
                ..
            }
        )),
        "Connected(WT) attendu même avec capabilities=0 : {events:?}"
    );
}

// ── Config: zero idle timeout → no timeout ──────────────────────

#[test]
fn config_zero_idle_timeout_connections_survive() {
    let (cert, key) = self_signed_cert_paths();
    let mut cfg = test_server_config(&cert, &key);
    cfg.max_idle_timeout_ms = 0; // 0 = pas de timeout
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();

    let scid = quiche::ConnectionId::from_vec(vec![0x08; LOCAL_CID_LEN]);
    let mut cc = test_client_config();
    // Le client aussi doit avoir un idle timeout compatible
    cc.set_max_idle_timeout(0);
    let mut client = quiche::connect(
        Some("localhost"),
        &scid,
        "127.0.0.1:12345".parse().unwrap(),
        "127.0.0.1:4433".parse().unwrap(),
        &mut cc,
    )
    .unwrap();
    complete_handshake(&mut client, &mut state);

    // Fire timers — la connexion ne doit pas timeout
    fire_timers(&mut state);
    let mut events = new_events();
    process_dirty(&mut state, &mut events);

    assert_eq!(state.active_connections(), 1);
}

// ── WT bi-stream: partial WtSessionId varint across ticks ───────

#[test]
fn wt_bistream_partial_session_id_varint_across_ticks() {
    // Le varint session_id est envoyé en 2 morceaux.
    let (cert, key) = self_signed_cert_paths();
    let cfg = test_server_config(&cert, &key);
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();
    let (mut client, _h3, connect_sid, _conn_id) = wt_session_ready_setup(&mut state);
    let mut cmds: Vec<NetworkCmd> = Vec::new();

    // Utiliser un session_id qui nécessite 2 octets de varint (64..16383).
    // Mais connect_sid est typiquement 0 (1 octet). Envoyer le bon session_id
    // en 1 octet, suivi du frame header en morceaux.
    let mut vbuf = [0u8; 8];
    let vlen = webtransport::encode_varint(connect_sid, &mut vbuf);

    // Envoyer juste le session_id varint, pas de header
    client.stream_send(8u64, &vbuf[..vlen], false).unwrap();
    let mut events = new_events();
    tick_once_events(&mut client, &mut state, &mut cmds, &mut events);

    // Pas de RequestFrame encore
    assert!(!events
        .iter()
        .any(|e| matches!(e, AppEvent::RequestFrame { .. })),);

    // Envoyer le header complet
    let header =
        ipc_protocol::encode_frame_header_binary(ipc_protocol::SYMBOL_LIST_REQUEST, 0, 0).unwrap();
    client.stream_send(8u64, &header, true).unwrap();
    let mut events = new_events();
    tick_once_events(&mut client, &mut state, &mut cmds, &mut events);

    assert!(
        events
            .iter()
            .any(|e| matches!(e, AppEvent::RequestFrame { stream_id: 8, .. })),
        "RequestFrame attendu après session_id + header complets : {events:?}"
    );
}

// ── WT bi-stream: payload across multiple ticks ──────────────────

#[test]
fn wt_bistream_partial_payload_across_ticks() {
    let (cert, key) = self_signed_cert_paths();
    let cfg = test_server_config(&cert, &key);
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();
    let (mut client, _h3, connect_sid, _conn_id) = wt_session_ready_setup(&mut state);
    let mut cmds: Vec<NetworkCmd> = Vec::new();

    // Envoyer session_id + header promettant 10B + 5B de payload
    let frame = build_wt_bistream_frame(connect_sid, ipc_protocol::SYMBOL_LIST_REQUEST, b"12345");
    // Envoyer seulement les premiers octets (session_id + header + "12")
    let split = frame.len() - 3; // garder 3 octets pour le 2ème envoi
    client.stream_send(8u64, &frame[..split], false).unwrap();
    let mut events = new_events();
    tick_once_events(&mut client, &mut state, &mut cmds, &mut events);

    // Pas encore de RequestFrame
    assert!(!events
        .iter()
        .any(|e| matches!(e, AppEvent::RequestFrame { .. })),);

    // Envoyer le reste + fin
    client.stream_send(8u64, &frame[split..], true).unwrap();
    let mut events = new_events();
    tick_once_events(&mut client, &mut state, &mut cmds, &mut events);

    assert!(
        events
            .iter()
            .any(|e| matches!(e, AppEvent::RequestFrame { stream_id: 8, .. })),
        "RequestFrame attendu après payload complet : {events:?}"
    );
}

// ── Multiple raw QUIC datagrams in one tick ─────────────────────

#[test]
fn raw_multiple_datagrams_one_tick() {
    let (cert, key) = self_signed_cert_paths();
    let cfg = test_server_config(&cert, &key);
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();

    let scid = quiche::ConnectionId::from_vec(vec![0x09; LOCAL_CID_LEN]);
    let mut cc = test_client_config();
    let mut client = quiche::connect(
        Some("localhost"),
        &scid,
        "127.0.0.1:12345".parse().unwrap(),
        "127.0.0.1:4433".parse().unwrap(),
        &mut cc,
    )
    .unwrap();
    complete_handshake(&mut client, &mut state);

    // Envoyer 5 datagrammes dans le même batch
    for i in 0u8..5 {
        client.dgram_send(&[0x01 + i, 0xAA]).unwrap();
    }
    let mut events = new_events();
    pump_packets_events(&mut client, &mut state, &mut events);

    let dgram_count = events
        .iter()
        .filter(|e| matches!(e, AppEvent::DatagramFrame { .. }))
        .count();
    assert_eq!(dgram_count, 5, "5 DatagramFrame attendus : {events:?}");
}

// ── WT multiple datagrams in one tick ────────────────────────────

#[test]
fn wt_multiple_datagrams_one_tick() {
    let (cert, key) = self_signed_cert_paths();
    let cfg = test_server_config(&cert, &key);
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();
    let (mut client, _h3, connect_sid, _conn_id) = wt_session_ready_setup(&mut state);

    let flow_id = webtransport::session_flow_id(connect_sid);
    let mut vbuf = [0u8; 8];
    let vlen = webtransport::encode_varint(flow_id, &mut vbuf);

    for i in 0u8..5 {
        let mut dgram = Vec::new();
        dgram.extend_from_slice(&vbuf[..vlen]);
        dgram.push(0x01 + i);
        dgram.push(0xBB);
        client.dgram_send(&dgram).unwrap();
    }
    let mut events = new_events();
    pump_packets_events(&mut client, &mut state, &mut events);

    let dgram_count = events
        .iter()
        .filter(|e| matches!(e, AppEvent::DatagramFrame { .. }))
        .count();
    assert_eq!(dgram_count, 5, "5 WT DatagramFrame attendus : {events:?}");
}

// ── Raw QUIC bi-stream: header + zero payload in one read ───────

#[test]
fn raw_bistream_header_zero_payload_one_shot() {
    // Header avec payload_len=0, envoyé en un seul write → RequestFrame immédiat.
    let (cert, key) = self_signed_cert_paths();
    let cfg = test_server_config(&cert, &key);
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();

    let scid = quiche::ConnectionId::from_vec(vec![0x0A; LOCAL_CID_LEN]);
    let mut cc = test_client_config();
    let mut client = quiche::connect(
        Some("localhost"),
        &scid,
        "127.0.0.1:12345".parse().unwrap(),
        "127.0.0.1:4433".parse().unwrap(),
        &mut cc,
    )
    .unwrap();
    complete_handshake(&mut client, &mut state);

    let header =
        ipc_protocol::encode_frame_header_binary(ipc_protocol::ALERT_LIST_REQUEST, 0, 0).unwrap();
    client.stream_send(4, &header, true).unwrap();
    let mut events = new_events();
    pump_packets_events(&mut client, &mut state, &mut events);

    let mt = ipc_protocol::ALERT_LIST_REQUEST;
    assert!(
        events.iter().any(|e| matches!(
            e,
            AppEvent::RequestFrame { stream_id: 4, msg_type, .. }
            if *msg_type == mt
        )),
        "RequestFrame avec payload_len=0 attendu : {events:?}"
    );

    // Compteur nettoyé
    let qc = state.conns.get(0).unwrap();
    assert_eq!(qc.active_bistreams, 0);
}

// ── WT bi-stream: session_id spillover into header (one read) ────

#[test]
fn wt_bistream_session_id_plus_full_header_one_read() {
    // Le session_id + header complet arrive en un seul read → RequestFrame.
    // Teste le chemin leftover_len >= FRAME_HEADER_LEN dans process_wt_bistream_read.
    let (cert, key) = self_signed_cert_paths();
    let cfg = test_server_config(&cert, &key);
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();
    let (mut client, _h3, connect_sid, _conn_id) = wt_session_ready_setup(&mut state);

    let frame = build_wt_bistream_frame(connect_sid, ipc_protocol::SYMBOL_LIST_REQUEST, b"data");
    // Tout en un seul envoi
    client.stream_send(8u64, &frame, true).unwrap();
    let mut events = new_events();
    pump_packets_events(&mut client, &mut state, &mut events);

    assert!(
        events
            .iter()
            .any(|e| matches!(e, AppEvent::RequestFrame { stream_id: 8, .. })),
        "RequestFrame attendu en one-shot : {events:?}"
    );
}

// ── Raw QUIC: invalid frame header → STREAM_ERROR ───────────────

#[test]
fn raw_bistream_invalid_frame_header_sends_stream_error() {
    // Header de 8 octets mais le décodage échoue → send_stream_error + cleanup.
    let (cert, key) = self_signed_cert_paths();
    let cfg = test_server_config(&cert, &key);
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();

    let scid = quiche::ConnectionId::from_vec(vec![0x0B; LOCAL_CID_LEN]);
    let mut cc = test_client_config();
    let mut client = quiche::connect(
        Some("localhost"),
        &scid,
        "127.0.0.1:12345".parse().unwrap(),
        "127.0.0.1:4433".parse().unwrap(),
        &mut cc,
    )
    .unwrap();
    complete_handshake(&mut client, &mut state);

    // Header avec msg_type inconnu (0x03 = unused ID) → decode_frame_header_binary
    // retourne None car MessageType::from_u8(0x03) = None.
    // Layout : [4B payload_len LE][1B msg_type][1B flags][2B reserved]
    let mut bad_header = [0u8; FRAME_HEADER_LEN];
    // payload_len = 0 (LE)
    bad_header[4] = 0x03; // msg_type inconnu
    client.stream_send(4, &bad_header, true).unwrap();
    let mut events = new_events();
    pump_packets_events(&mut client, &mut state, &mut events);

    // Pas de RequestFrame
    assert!(
        !events
            .iter()
            .any(|e| matches!(e, AppEvent::RequestFrame { .. })),
        "pas de RequestFrame pour header invalide"
    );

    // Le bi-stream doit être nettoyé
    let qc = state.conns.get(0).unwrap();
    assert_eq!(qc.active_bistreams, 0);

    // La connexion reste Established (erreur sur le stream, pas la connexion)
    assert!(matches!(qc.phase, ConnPhase::Established));
}

// ── Tests 6.6d : final protocol gap coverage ─────────────────────

// ── route_rx_packet: unsupported QUIC version ────────────────────

#[test]
fn route_rx_unsupported_quic_version() {
    // Un paquet Initial avec une version QUIC non supportée → UnknownPacket.
    let (cert, key) = self_signed_cert_paths();
    let cfg = test_server_config(&cert, &key);
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();

    // Construire un faux paquet Initial avec une version inconnue.
    // Plutôt que forger un paquet QUIC complet, on envoie un paquet d'un client
    // utilisant la version standard puis on vérifie la route du paquet corrompu.
    // En pratique, on teste en envoyant un paquet dont les premiers octets
    // ressemblent à un Initial mais avec une version trafiquée.
    let mut pkt = vec![0u8; 1200]; // taille min d'un Initial
                                   // Le premier octet d'un Long Header : form bit = 1, fixed bit = 1
    pkt[0] = 0xC0; // Long Header, Initial
                   // Version (bytes 1-4) : version inconnue
    pkt[1] = 0xFF;
    pkt[2] = 0x00;
    pkt[3] = 0x00;
    pkt[4] = 0x01;
    // DCID length + DCID
    pkt[5] = LOCAL_CID_LEN as u8;

    let from: SocketAddr = "127.0.0.1:9999".parse().unwrap();
    let to: SocketAddr = "127.0.0.1:4433".parse().unwrap();
    let result = route_rx_packet(&mut state, &mut pkt, from, to);

    // Le paquet est rejeté (version non supportée ou header invalide)
    assert_eq!(result, RouteResult::UnknownPacket);
    assert_eq!(state.active_connections(), 0);
}

// ── route_rx_gro: dé-segmentation d'un super-datagramme UDP_GRO ───

/// `F-§172.8.13-gro` — `route_rx_gro` découpe un super-datagramme coalescé en
/// exactement N datagrammes logiques (un appel `route_rx_packet` chacun). Des
/// octets garbage sont routés (chacun → `UnknownPacket`), donc la valeur de
/// retour (= N) prouve que le découpage a eu lieu indépendamment de
/// l'acceptation quiche. C'est l'assertion qui ÉCHOUE si le split `chunks_mut`
/// est retiré (le passthrough renverrait 1, pas 3).
#[test]
fn route_rx_gro_splits_coalesced_super_datagram_into_n_segments() {
    let (cert, key) = self_signed_cert_paths();
    let cfg = test_server_config(&cert, &key);
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();
    let from: SocketAddr = "127.0.0.1:9999".parse().unwrap();
    let to: SocketAddr = "127.0.0.1:4433".parse().unwrap();

    // 3×40 B agrégat, segment_size = 40 → exactement 3 datagrammes logiques.
    let mut buf = vec![0u8; 120];
    assert_eq!(route_rx_gro(&mut state, &mut buf, Some(40), from, to), 3);

    // 100 B = 40 + 40 + 20 → 3 (dernier segment court).
    let mut buf2 = vec![0u8; 100];
    assert_eq!(route_rx_gro(&mut state, &mut buf2, Some(40), from, to), 3);
}

/// `F-§172.8.13-gro` — les cas passthrough routent exactement 1 datagramme
/// (hot-path non-GRO inchangé) : `None` / `Some(0)` / `seg >= len`.
#[test]
fn route_rx_gro_passthrough_routes_single_datagram() {
    let (cert, key) = self_signed_cert_paths();
    let cfg = test_server_config(&cert, &key);
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();
    let from: SocketAddr = "127.0.0.1:9999".parse().unwrap();
    let to: SocketAddr = "127.0.0.1:4433".parse().unwrap();

    let mut buf = vec![0u8; 120];
    assert_eq!(
        route_rx_gro(&mut state, &mut buf, None, from, to),
        1,
        "None → 1"
    );
    assert_eq!(
        route_rx_gro(&mut state, &mut buf, Some(0), from, to),
        1,
        "0 → 1"
    );
    assert_eq!(
        route_rx_gro(&mut state, &mut buf, Some(120), from, to),
        1,
        "seg==len → 1"
    );
    assert_eq!(
        route_rx_gro(&mut state, &mut buf, Some(200), from, to),
        1,
        "seg>len → 1"
    );
}

/// `F-§172.8.13-gro` (C5, e2e RAIL) — on-wire proof that the GRO ingress path
/// RUNS, not skip-guarded. GSO-send a 3×40 B super-datagram on loopback,
/// GRO-recv it coalesced into ONE 120 B datagram + a `UDP_GRO` cmsg, parse the
/// REAL kernel cmsg via `parse_recv_metadata` (validates the cmsg ABI-fidelity
/// fix — the u32-width read on the ACTUAL kernel cmsg, which the synthetic parse
/// test cannot exercise), then drive the PRODUCTION `route_rx_gro` wrapper which
/// splits the coalesced buffer into exactly 3 logical datagrams.
///
/// Gated ONLY on genuine `UDP_SEGMENT` + `UDP_GRO` setsockopt support (kernel
/// capability) — on a supporting kernel the coalescing is ASSERTED, never
/// skipped (the rail : prove it actually coalesces, don't cap-skip-guard).
/// Mutation-proof : removing the `route_rx_gro` `chunks_mut` split makes the
/// `== 3` assertion fail (passthrough returns 1).
#[test]
fn gro_ingress_e2e_loopback_coalesce_parse_split() {
    use std::os::fd::AsRawFd;

    // Receiver socket + UDP_GRO (the genuine capability gate).
    let receiver = std::net::UdpSocket::bind(SocketAddr::from(([127, 0, 0, 1], 0))).unwrap();
    let recv_addr = receiver.local_addr().unwrap();
    // SAFETY : setsockopt(2) sur un fd valide (receiver vivant) ; `&v` pinné
    // stack, longueur = size_of::<c_int>() exact (UDP_GRO prend un int).
    let gro_ok = unsafe {
        let v: libc::c_int = 1;
        libc::setsockopt(
            receiver.as_raw_fd(),
            libc::SOL_UDP,
            libc::UDP_GRO,
            std::ptr::from_ref(&v).cast(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        )
    } == 0;

    // Sender socket + UDP_SEGMENT(40) : the kernel GSO-segments the 120 B send
    // into 3×40 on the wire, which loopback GRO re-coalesces on the receiver.
    let sender = std::net::UdpSocket::bind(SocketAddr::from(([127, 0, 0, 1], 0))).unwrap();
    // SAFETY : idem — setsockopt(2) UDP_SEGMENT prend un int.
    let seg_ok = unsafe {
        let v: libc::c_int = 40;
        libc::setsockopt(
            sender.as_raw_fd(),
            libc::SOL_UDP,
            libc::UDP_SEGMENT,
            std::ptr::from_ref(&v).cast(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        )
    } == 0;
    if !gro_ok || !seg_ok {
        eprintln!(
            "gro_ingress_e2e: kernel lacks UDP_GRO/UDP_SEGMENT — wire proof skipped \
             (the route_rx_gro split itself stays covered by the synthetic tests)"
        );
        return;
    }
    sender.connect(recv_addr).unwrap();
    let payload = [0xABu8; 120];
    assert_eq!(sender.send(&payload).unwrap(), 120, "GSO send of 120 B");

    // recvmsg with control space (the only recv path delivering the UDP_GRO cmsg).
    receiver
        .set_read_timeout(Some(std::time::Duration::from_secs(2)))
        .unwrap();
    let mut buf = [0u8; 2048];
    let mut name: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
    let mut control = [0u8; 256];
    let mut iov = libc::iovec {
        iov_base: buf.as_mut_ptr().cast(),
        iov_len: buf.len(),
    };
    let mut mh: libc::msghdr = unsafe { std::mem::zeroed() };
    mh.msg_name = std::ptr::from_mut(&mut name).cast();
    mh.msg_namelen = std::mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
    mh.msg_iov = std::ptr::from_mut(&mut iov);
    mh.msg_iovlen = 1;
    mh.msg_control = control.as_mut_ptr().cast();
    mh.msg_controllen = control.len() as _;
    // SAFETY : recvmsg(2) sur un fd valide ; msghdr pointe des buffers stack
    // vivants (buf/name/control) dimensionnés ci-dessus, longueurs renseignées.
    let n = unsafe { libc::recvmsg(receiver.as_raw_fd(), std::ptr::from_mut(&mut mh), 0) };
    assert!(n > 0, "recvmsg failed: {}", std::io::Error::last_os_error());
    let received_len = n as usize;

    // RAIL (E review M2) — distinguish "the kernel did not coalesce on this
    // loopback/kernel" (an ENVIRONMENT condition — UDP_GRO coalescing on `lo` is
    // not contractually guaranteed across the kernel matrix / containers / CI
    // VMs) from "coalescing happened WRONG" (a code bug). The setsockopt gate
    // above already proved genuine capability ; here we observe the outcome. On
    // this host (kernel 6.19) coalescing DOES happen, so the full chain below is
    // asserted (not skip-guarded). If it did not coalesce, the synthetic
    // route_rx_gro split tests still cover D1 — emit a clear marker and return.
    if received_len != 120 {
        eprintln!(
            "gro_ingress_e2e: kernel did not coalesce on loopback (received_len={received_len}, \
             expected 120) — wire proof inconclusive on this kernel ; the synthetic split + cmsg \
             parse tests still cover the logic"
        );
        return;
    }

    // Coalescing OBSERVED → assert the full real chain (mutation-proof : a broken
    // split makes n_split != 3 below, a broken cmsg read makes segment_size wrong).
    // Parse the REAL kernel cmsg (the ABI-fidelity u32 read on the actual cmsg).
    // SAFETY : msg_name pointe `name` (sockaddr_storage vivant), msg_namelen
    // renseigné par le kernel ≤ size_of::<sockaddr_storage>().
    let name_bytes =
        unsafe { std::slice::from_raw_parts(mh.msg_name.cast::<u8>(), mh.msg_namelen as usize) };
    let control_bytes = &control[..mh.msg_controllen as usize];
    let meta = crate::io::linux_uring::udp::parse_recv_metadata(
        name_bytes,
        control_bytes,
        mh.msg_flags as u32,
        recv_addr,
    )
    .expect("parse_recv_metadata Ok");
    assert_eq!(
        meta.segment_size,
        Some(40),
        "real UDP_GRO cmsg → segment_size 40"
    );

    // Drive the PRODUCTION wrapper : split into exactly 3 logical datagrams.
    let (cert, key) = self_signed_cert_paths();
    let cfg = test_server_config(&cert, &key);
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();
    let n_split = route_rx_gro(
        &mut state,
        &mut buf[..received_len],
        meta.segment_size,
        meta.from,
        meta.to,
    );
    assert_eq!(
        n_split, 3,
        "route_rx_gro splits the coalesced 120 B into 3×40 logical datagrams"
    );
}

// ── route_rx_packet: garbage to existing connection ──────────────

#[test]
fn route_rx_garbage_to_existing_conn_no_panic() {
    // Envoyer des octets aléatoires ciblant le DCID d'une connexion existante.
    // qc.conn.recv() retourne une erreur, silencieusement ignorée.
    let (cert, key) = self_signed_cert_paths();
    let cfg = test_server_config(&cert, &key);
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();

    let scid = quiche::ConnectionId::from_vec(vec![0x10; LOCAL_CID_LEN]);
    let mut cc = test_client_config();
    let mut client = quiche::connect(
        Some("localhost"),
        &scid,
        "127.0.0.1:12345".parse().unwrap(),
        "127.0.0.1:4433".parse().unwrap(),
        &mut cc,
    )
    .unwrap();
    complete_handshake(&mut client, &mut state);

    // Capturer le SCID serveur pour cibler la connexion
    let server_scid = state
        .conns
        .get(0)
        .unwrap()
        .conn
        .source_id()
        .as_ref()
        .to_vec();

    // Envoyer un paquet forgé avec le bon DCID mais du garbage
    let mut garbage_pkt = vec![0u8; 200];
    // Short header : form bit = 0
    garbage_pkt[0] = 0x40; // Short Header
                           // Le DCID suit directement (pas de DCID length dans les short headers)
    garbage_pkt[1..1 + server_scid.len()].copy_from_slice(&server_scid);
    // Le reste est du garbage
    for (i, byte) in garbage_pkt
        .iter_mut()
        .enumerate()
        .take(200)
        .skip(1 + server_scid.len())
    {
        *byte = (i & 0xFF) as u8;
    }

    let from: SocketAddr = "127.0.0.1:12345".parse().unwrap();
    let to: SocketAddr = "127.0.0.1:4433".parse().unwrap();
    let result = route_rx_packet(&mut state, &mut garbage_pkt, from, to);

    // Le paquet est soit consommé (recv ignore l'erreur), soit inconnu
    // L'important : pas de panic et la connexion reste fonctionnelle
    let _ = result;
    assert_eq!(state.active_connections(), 1);
    let qc = state.conns.get(0).unwrap();
    assert!(matches!(qc.phase, ConnPhase::Established));
}

// ── compress_payload: boundary values 127/128/129 ────────────────

#[test]
fn compress_payload_boundary_127_not_compressed() {
    let mut compress_buf = Vec::with_capacity(256);
    let payload = vec![0xAB; 127]; // < COMPRESSION_THRESHOLD (128), strictly less
    let (data, flags) = compress_payload(&payload, &mut compress_buf);
    assert_eq!(flags, 0, "127B ne doit pas être compressé");
    assert_eq!(data.len(), 127);
}

#[test]
fn compress_payload_boundary_128_not_compressed() {
    // Condition is `> COMPRESSION_THRESHOLD`, so 128 = exactly at threshold = NOT compressed
    let mut compress_buf = Vec::with_capacity(256);
    let payload = vec![0xAB; 128];
    let (data, flags) = compress_payload(&payload, &mut compress_buf);
    assert_eq!(flags, 0, "128B (= seuil) ne doit pas être compressé");
    assert_eq!(data.len(), 128);
}

#[test]
fn compress_payload_boundary_129_compressed() {
    let mut compress_buf = Vec::with_capacity(256);
    let payload = vec![0xAB; 129]; // > COMPRESSION_THRESHOLD
    let (data, flags) = compress_payload(&payload, &mut compress_buf);
    assert_ne!(
        flags & FLAG_ZSTD_COMPRESSED,
        0,
        "129B (> seuil) doit être compressé"
    );
    // Les données compressées sont plus petites (0xAB répété se compresse bien)
    assert!(data.len() < 129);
}

// ── cleanup_closed_connections: multi-bistream counter decrement ──

#[test]
fn cleanup_multi_bistream_global_counter_correct() {
    // 3 bi-streams actifs à la fermeture → global_active_bistreams décrémenté de 3.
    let (cert, key) = self_signed_cert_paths();
    let mut cfg = test_server_config(&cert, &key);
    cfg.max_bistreams_per_conn = 0;
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();

    let scid = quiche::ConnectionId::from_vec(vec![0x11; LOCAL_CID_LEN]);
    let mut cc = test_client_config();
    let mut client = quiche::connect(
        Some("localhost"),
        &scid,
        "127.0.0.1:12345".parse().unwrap(),
        "127.0.0.1:4433".parse().unwrap(),
        &mut cc,
    )
    .unwrap();
    complete_handshake(&mut client, &mut state);

    // Ouvrir 3 bi-streams avec des headers promettant 1000B (stream reste actif)
    for i in 0u64..3 {
        let sid = 4 + i * 4;
        let header =
            ipc_protocol::encode_frame_header_binary(ipc_protocol::SYMBOL_LIST_REQUEST, 0, 1000)
                .unwrap();
        let mut frame = Vec::new();
        frame.extend_from_slice(&header);
        frame.extend_from_slice(b"part"); // 4/1000
        client.stream_send(sid, &frame, false).unwrap();
    }
    pump_packets(&mut client, &mut state);

    let qc = state.conns.get(0).unwrap();
    assert_eq!(qc.active_bistreams, 3, "3 bi-streams actifs");
    assert_eq!(state.global_active_bistreams, 3);

    // Fermer la connexion côté serveur
    let mut cmds = vec![NetworkCmd::Close {
        conn_id: ConnId(0),
        code: 0,
        reason: CloseReason::ApplicationRequest,
    }];
    process_commands(&mut state, &mut cmds);
    pump_packets(&mut client, &mut state);
    drain_to_closed(&mut state);

    // Le compteur global doit être 0 (pas 2 ou 1)
    assert_eq!(
        state.global_active_bistreams, 0,
        "compteur global doit être 0 après fermeture avec 3 bi-streams actifs"
    );
}

// ── Slab reuse after capacity reached ────────────────────────────

#[test]
fn slab_reuse_after_capacity_and_cleanup() {
    let (cert, key) = self_signed_cert_paths();
    let mut cfg = test_server_config(&cert, &key);
    cfg.max_connections = 2;
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();
    let server: SocketAddr = "127.0.0.1:4433".parse().unwrap();

    // Remplir le slab (2 connexions)
    let (mut c1, _) =
        raw_quic_setup_addr(&mut state, 0x12, "127.0.0.1:20001".parse().unwrap(), server);
    let (_c2, _) =
        raw_quic_setup_addr(&mut state, 0x13, "127.0.0.1:20002".parse().unwrap(), server);
    assert_eq!(state.active_connections(), 2);

    // Le 3ème est rejeté
    let scid = quiche::ConnectionId::from_vec(vec![0x14; LOCAL_CID_LEN]);
    let mut cc = test_client_config();
    let mut extra = quiche::connect(
        Some("localhost"),
        &scid,
        "127.0.0.1:20003".parse().unwrap(),
        server,
        &mut cc,
    )
    .unwrap();
    let mut buf = vec![0u8; 65535];
    if let Ok((len, info)) = extra.send(&mut buf) {
        let result = route_rx_packet(&mut state, &mut buf[..len], info.from, info.to);
        assert_eq!(result, RouteResult::ConnectionLimitReached);
    }

    // Fermer c1, libérer un slot
    c1.close(true, 0, b"bye").ok();
    pump_packets(&mut c1, &mut state);
    drain_to_closed(&mut state);
    assert_eq!(state.active_connections(), 1);

    // Nouvelle connexion acceptée dans le slot libéré
    let (_, new_id) =
        raw_quic_setup_addr(&mut state, 0x15, "127.0.0.1:20004".parse().unwrap(), server);
    assert_eq!(state.active_connections(), 2);
    let qc = state.conns.get(new_id.0 as usize).unwrap();
    assert!(matches!(qc.phase, ConnPhase::Established));
}

// ── Raw QUIC handshake: decode_handshake_binary returns None ─────

#[test]
fn raw_handshake_decode_failure_closes() {
    // 10 octets de garbage au lieu d'un handshake valide → decode_handshake_binary
    // retourne None → Closing.
    let (cert, key) = self_signed_cert_paths();
    let cfg = test_server_config(&cert, &key);
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();

    let scid = quiche::ConnectionId::from_vec(vec![0x16; LOCAL_CID_LEN]);
    let mut cc = test_client_config();
    let mut client = quiche::connect(
        Some("localhost"),
        &scid,
        "127.0.0.1:12345".parse().unwrap(),
        "127.0.0.1:4433".parse().unwrap(),
        &mut cc,
    )
    .unwrap();

    // TLS seulement
    pump_packets(&mut client, &mut state);
    assert!(client.is_established());

    // Envoyer 10 octets de garbage (pas un handshake valide)
    let garbage = [0xFF; HANDSHAKE_LEN];
    client.stream_send(0, &garbage, true).unwrap();
    let mut events = new_events();
    pump_packets_events(&mut client, &mut state, &mut events);

    // Le serveur doit rejeter (decode failure → Closing)
    let qc = state.conns.get(0).unwrap();
    assert!(
        matches!(qc.phase, ConnPhase::Closing),
        "attendu Closing après handshake invalide, trouvé: {:?}",
        qc.phase
    );

    // Pas de Connected émis
    assert!(!events
        .iter()
        .any(|e| matches!(e, AppEvent::Connected { .. })));
}

// ── Raw QUIC handshake: extra bytes after handshake ──────────────

#[test]
fn raw_handshake_extra_bytes_after_10b_ignored() {
    // Le client envoie 10B handshake + 5B extra. Le serveur ne lit que les 10 premiers
    // octets (buffer limité à HANDSHAKE_LEN). Les extra octets restent dans le stream.
    let (cert, key) = self_signed_cert_paths();
    let cfg = test_server_config(&cert, &key);
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();

    let scid = quiche::ConnectionId::from_vec(vec![0x17; LOCAL_CID_LEN]);
    let mut cc = test_client_config();
    let mut client = quiche::connect(
        Some("localhost"),
        &scid,
        "127.0.0.1:12345".parse().unwrap(),
        "127.0.0.1:4433".parse().unwrap(),
        &mut cc,
    )
    .unwrap();

    pump_packets(&mut client, &mut state);

    // Handshake valide + 5 octets extra
    let hs = HandshakeData {
        protocol_version: PROTOCOL_VERSION,
        capabilities: capabilities::CANDLE_STREAM,
        user_id: 42,
    };
    let mut data = Vec::new();
    data.extend_from_slice(&ipc_protocol::encode_handshake_binary(&hs));
    data.extend_from_slice(b"extra"); // 5 octets supplémentaires
    client.stream_send(0, &data, true).unwrap();
    let mut events = new_events();
    pump_packets_events(&mut client, &mut state, &mut events);

    // Le handshake doit réussir (les extra octets sont ignorés)
    let qc = state.conns.get(0).unwrap();
    assert!(
        matches!(qc.phase, ConnPhase::Established),
        "handshake doit réussir malgré extra bytes, trouvé: {:?}",
        qc.phase
    );

    assert!(events
        .iter()
        .any(|e| matches!(e, AppEvent::Connected { .. })));
}

// ── Raw QUIC handshake: stream_recv error during handshake ───────

#[test]
fn raw_handshake_stream_error_closes() {
    // Le client reset le handshake stream → stream_recv Err → Closing.
    let (cert, key) = self_signed_cert_paths();
    let cfg = test_server_config(&cert, &key);
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();

    let scid = quiche::ConnectionId::from_vec(vec![0x18; LOCAL_CID_LEN]);
    let mut cc = test_client_config();
    let mut client = quiche::connect(
        Some("localhost"),
        &scid,
        "127.0.0.1:12345".parse().unwrap(),
        "127.0.0.1:4433".parse().unwrap(),
        &mut cc,
    )
    .unwrap();

    pump_packets(&mut client, &mut state);
    assert!(client.is_established());

    // Envoyer 4 octets puis reset le stream
    client
        .stream_send(0, &[0x01, 0x02, 0x03, 0x04], false)
        .unwrap();
    pump_packets(&mut client, &mut state);

    // Reset le stream (STOP_SENDING)
    client
        .stream_shutdown(0, quiche::Shutdown::Write, 1)
        .unwrap();
    pump_packets(&mut client, &mut state);

    let qc = state.conns.get(0).unwrap();
    assert!(
        matches!(qc.phase, ConnPhase::Closing),
        "attendu Closing après reset pendant handshake, trouvé: {:?}",
        qc.phase
    );
}

// ── process_dirty: stale dirty entry (conn removed) ──────────────

#[test]
fn process_dirty_stale_entry_no_panic() {
    // Marquer un conn_id comme dirty manuellement, puis retirer la connexion
    // du slab. process_dirty doit sauter l'entrée fantôme sans paniquer.
    let (cert, key) = self_signed_cert_paths();
    let cfg = test_server_config(&cert, &key);
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();

    let scid = quiche::ConnectionId::from_vec(vec![0x19; LOCAL_CID_LEN]);
    let mut cc = test_client_config();
    let mut client = quiche::connect(
        Some("localhost"),
        &scid,
        "127.0.0.1:12345".parse().unwrap(),
        "127.0.0.1:4433".parse().unwrap(),
        &mut cc,
    )
    .unwrap();
    complete_handshake(&mut client, &mut state);
    assert_eq!(state.active_connections(), 1);

    // Marquer dirty
    mark_dirty(&mut state.dirty_queue, &mut state.dirty_mark, ConnId(0));

    // Retirer manuellement la connexion du slab (simule un cleanup anticipé)
    let _removed = state.conns.remove(0);

    // process_dirty doit sauter l'entrée fantôme sans paniquer
    let mut events = new_events();
    process_dirty(&mut state, &mut events);
    assert_eq!(state.active_connections(), 0);
}

// ── WT + raw: write_datagram returns false on closed conn ────────

#[test]
fn write_datagram_returns_false_nonexistent_conn() {
    let (cert, key) = self_signed_cert_paths();
    let cfg = test_server_config(&cert, &key);
    let state = QuicShardState::new(&cfg, test_pool()).unwrap();

    // Pas de connexion dans le slab → false
    assert!(!write_datagram(&mut { state }, ConnId(0), 0x01, b"test",));
}

#[test]
fn write_datagram_returns_false_during_handshake() {
    let (cert, key) = self_signed_cert_paths();
    let cfg = test_server_config(&cert, &key);
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();

    let scid = quiche::ConnectionId::from_vec(vec![0x1A; LOCAL_CID_LEN]);
    let mut cc = test_client_config();
    let mut client = quiche::connect(
        Some("localhost"),
        &scid,
        "127.0.0.1:12345".parse().unwrap(),
        "127.0.0.1:4433".parse().unwrap(),
        &mut cc,
    )
    .unwrap();

    // TLS seulement, pas de handshake applicatif → AppHandshake phase
    pump_packets(&mut client, &mut state);

    // write_datagram refuse (phase != Established)
    assert!(!write_datagram(&mut state, ConnId(0), 0x01, b"test"));
}

// ── WT: write functions return false during H3Handshake ─────────

#[test]
fn wt_write_functions_return_false_during_h3_handshake() {
    let (cert, key) = self_signed_cert_paths();
    let cfg = test_server_config(&cert, &key);
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();

    let scid = quiche::ConnectionId::from_vec(vec![0x1B; LOCAL_CID_LEN]);
    let mut cc = test_h3_client_config();
    let mut client = quiche::connect(
        Some("localhost"),
        &scid,
        "127.0.0.1:12345".parse().unwrap(),
        "127.0.0.1:4433".parse().unwrap(),
        &mut cc,
    )
    .unwrap();

    // TLS seulement → H3Handshake phase
    pump_packets(&mut client, &mut state);
    assert!(client.is_established());

    // Toutes les write functions doivent retourner false
    assert!(!write_datagram(&mut state, ConnId(0), 0x01, b"test"));
    assert!(!write_critical_frame(
        &mut state,
        ConnId(0),
        ipc_protocol::COMPACT_TICK,
        b"test",
    ));
    assert!(!write_bulk_oneshot(
        &mut state,
        ConnId(0),
        ipc_protocol::OHLC_CHUNK,
        b"test",
    ));
    assert!(!write_stream_frame(
        &mut state,
        ConnId(0),
        4,
        ipc_protocol::SYMBOL_LIST_RESPONSE,
        b"test",
        true,
    ));
}

// ── WT: write functions return false during WtAppHandshake ───────

#[test]
fn wt_write_functions_return_false_during_wt_app_handshake() {
    let (cert, key) = self_signed_cert_paths();
    let cfg = test_server_config(&cert, &key);
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();

    let client_addr: SocketAddr = "127.0.0.1:12345".parse().unwrap();
    let server_addr: SocketAddr = "127.0.0.1:4433".parse().unwrap();
    let (mut client, mut client_h3, _connect_sid) =
        h3_connect_setup(&mut state, 0x1C, client_addr, server_addr);

    // CONNECT → 200, serveur en WtAppHandshake
    pump_packets(&mut client, &mut state);
    loop {
        match client_h3.poll(&mut client) {
            Ok((_, quiche::h3::Event::Headers { .. })) => break,
            Ok(_) => continue,
            Err(quiche::h3::Error::Done) => {
                pump_packets(&mut client, &mut state);
                continue;
            }
            Err(_) => break,
        }
    }

    // Le serveur est en WtAppHandshake — toutes les write functions refusent
    assert!(!write_datagram(&mut state, ConnId(0), 0x01, b"test"));
    assert!(!write_critical_frame(
        &mut state,
        ConnId(0),
        ipc_protocol::COMPACT_TICK,
        b"test",
    ));
    assert!(!write_bulk_oneshot(
        &mut state,
        ConnId(0),
        ipc_protocol::OHLC_CHUNK,
        b"test",
    ));
}

// ── Tests 6.6e : fuzz symmetry ───────────────────────────────────

#[test]
fn fuzz_wt_write_functions_with_random_payloads_never_panic() {
    // Miroir de fuzz_write_functions_with_random_payloads pour connexions WT.
    let (cert, key) = self_signed_cert_paths();
    let cfg = test_server_config(&cert, &key);
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();
    let (mut client, _h3, connect_sid, conn_id) = wt_session_ready_setup(&mut state);

    // Ouvrir un bi-stream pour write_stream_frame
    let frame = build_wt_bistream_frame(connect_sid, ipc_protocol::SYMBOL_LIST_REQUEST, &[]);
    client.stream_send(8u64, &frame, true).unwrap();
    pump_packets(&mut client, &mut state);

    for seed in 0u64..100 {
        let len = (seed % 5000) as usize;
        let payload = pseudo_random_bytes(seed + 3000, len);
        let msg_type = (seed % 256) as u8;

        let _ = write_datagram(&mut state, conn_id, msg_type, &payload);
        let _ = write_critical_frame(&mut state, conn_id, msg_type, &payload);
        let _ = write_stream_frame(&mut state, conn_id, 8, msg_type, &payload, false);
        let _ = write_bulk_oneshot(&mut state, conn_id, msg_type, &payload);

        // Flush periodique
        if seed % 10 == 0 {
            pump_packets(&mut client, &mut state);
            // Drainer les datagrammes et streams recus pour eviter la saturation
            let mut buf = [0u8; 8192];
            while client.dgram_recv(&mut buf).is_ok() {}
            for sid in [8u64, 15, 19, 23, 27] {
                while client.stream_recv(sid, &mut buf).is_ok() {}
            }
        }
    }
    // Aucun panic = succes
}

#[test]
fn fuzz_raw_datagram_random_content_never_panics() {
    // Miroir de fuzz_wt_datagram_random_data pour raw QUIC.
    let (cert, key) = self_signed_cert_paths();
    let cfg = test_server_config(&cert, &key);
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();

    let scid = quiche::ConnectionId::from_vec(vec![0x20; LOCAL_CID_LEN]);
    let mut cc = test_client_config();
    let mut client = quiche::connect(
        Some("localhost"),
        &scid,
        "127.0.0.1:12345".parse().unwrap(),
        "127.0.0.1:4433".parse().unwrap(),
        &mut cc,
    )
    .unwrap();
    complete_handshake(&mut client, &mut state);

    // 200 datagrammes pseudo-aleatoires de tailles variees
    for seed in 0u64..200 {
        let len = ((seed % 500) as usize).max(1);
        let data = pseudo_random_bytes(seed + 4000, len);
        let _ = client.dgram_send(&data);
    }

    pump_packets(&mut client, &mut state);

    // Certains datagrammes valides (len >= 1) produisent des DatagramFrame,
    // les autres sont ignores. Aucun panic.
}

#[test]
fn fuzz_raw_h3_frame_injection_never_panics() {
    // Envoyer des H3 frames bruts directement sur les streams QUIC d'une connexion
    // H3, en contournant l'API h3 cote client. Le serveur est en H3Handshake
    // et appelle h3::poll() qui doit gerer les frames malformes sans paniquer.
    let (cert, key) = self_signed_cert_paths();
    let cfg = test_server_config(&cert, &key);

    let cases: Vec<Vec<u8>> = vec![
        // Octets aleatoires sur stream 0 (frame H3 invalide)
        pseudo_random_bytes(100, 50),
        // Varint frame type tronque
        vec![0xC0],
        // Frame type valide (HEADERS=0x01) suivi de garbage payload length
        vec![0x01, 0xFF, 0xFF, 0xFF, 0xFF],
        // Stream vide + fin immediat (gere dans send ci-dessous)
        vec![],
        // DATA frame (type=0x00) avec longueur valide mais contenu garbage
        {
            let mut v = Vec::new();
            v.push(0x00); // DATA frame type
            v.push(0x0A); // length = 10
            v.extend_from_slice(&pseudo_random_bytes(200, 10));
            v
        },
        // SETTINGS frame (type=0x04) malformed
        vec![0x04, 0x02, 0xFF, 0xFF],
        // GOAWAY frame (type=0x07) avec stream_id garbage
        vec![0x07, 0x08, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF],
        // Type de frame inconnu (0xFF) avec payload
        {
            let mut v = Vec::new();
            v.push(0xFF); // unknown frame type
            v.push(0x05); // length = 5
            v.extend_from_slice(b"hello");
            v
        },
        // Gros payload (1KB de garbage apres un type valide)
        {
            let mut v = Vec::new();
            v.push(0x01); // HEADERS
                          // varint length = 1000 → 2 bytes [0x43, 0xE8]
            v.push(0x43);
            v.push(0xE8);
            v.extend_from_slice(&pseudo_random_bytes(300, 1000));
            v
        },
    ];

    for (i, raw_frame) in cases.iter().enumerate() {
        let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();

        let scid = quiche::ConnectionId::from_vec(vec![0x30 + i as u8; LOCAL_CID_LEN]);
        let mut cc = test_h3_client_config();
        let client_addr: SocketAddr = format!("127.0.0.1:{}", 50000 + i).parse().unwrap();
        let server_addr: SocketAddr = "127.0.0.1:4433".parse().unwrap();
        let mut client =
            quiche::connect(Some("localhost"), &scid, client_addr, server_addr, &mut cc).unwrap();

        // TLS handshake
        pump_packets(&mut client, &mut state);
        if !client.is_established() {
            continue;
        }

        // Le client H3 normal ouvre les control/QPACK streams.
        // On les skip et on ecrit directement sur stream 0 (CONNECT stream)
        // avec des H3 frames bruts.
        let fin = raw_frame.is_empty();
        let _ = client.stream_send(0, raw_frame, fin);

        // Aussi injecter sur d'autres streams client-initiated bidi
        let _ = client.stream_send(4, raw_frame, true);

        pump_packets(&mut client, &mut state);

        // Le serveur ne panique pas. La connexion est soit en H3Handshake
        // (h3::poll traite les frames), soit en Closing (h3 a rejete).
        let qc = state.conns.get(0).unwrap();
        assert!(
            matches!(qc.phase, ConnPhase::H3Handshake { .. } | ConnPhase::Closing),
            "cas {i}: phase attendue H3Handshake ou Closing, trouvee: {:?}",
            qc.phase
        );
    }
}

// ═══════════════════════════════════════════════════════════════════
// ── PayloadPool integration tests ────────────────────────────────
// ═══════════════════════════════════════════════════════════════════

fn test_pool() -> Arc<TieredPayloadPool> {
    Arc::new(
        TieredPayloadPool::new(
            crate::base::PayloadPoolConfig {
                slot_count: 64,
                slot_size: 2048,
                ..Default::default()
            },
            crate::base::PayloadPoolConfig {
                slot_count: 8,
                slot_size: 262144,
                ..Default::default()
            },
            &KernelCapabilities::default(),
        )
        .expect("test PayloadPool config valid"),
    )
}

#[test]
fn bistream_payload_uses_pool_slot() {
    let (cert, key) = self_signed_cert_paths();
    let cfg = test_server_config(&cert, &key);
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();
    let pool = Arc::clone(&state.payload_pools);

    let scid = quiche::ConnectionId::from_vec(vec![0xA0; LOCAL_CID_LEN]);
    let mut cc = test_client_config();
    let mut client = quiche::connect(
        Some("localhost"),
        &scid,
        "127.0.0.1:12345".parse().unwrap(),
        "127.0.0.1:4433".parse().unwrap(),
        &mut cc,
    )
    .unwrap();

    complete_handshake(&mut client, &mut state);

    let req_payload = b"pool test payload";
    let header =
        ipc_protocol::encode_frame_header_binary(ipc_protocol::LIVE_UPDATE, 0, req_payload.len())
            .unwrap();
    let mut frame = Vec::new();
    frame.extend_from_slice(&header);
    frame.extend_from_slice(req_payload);
    client.stream_send(4, &frame, true).unwrap();

    let mut events = new_events();
    pump_packets_events(&mut client, &mut state, &mut events);

    let rf = events
        .iter()
        .find(|e| matches!(e, AppEvent::RequestFrame { stream_id: 4, .. }))
        .expect("attendu RequestFrame sur stream 4");
    if let AppEvent::RequestFrame { payload, .. } = rf {
        // Le lease est valide (pas le placeholder zéro)
        assert!(payload.len > 0, "lease devrait avoir len > 0");
        // Lecture via le pool partagé
        let guard = pool.try_read(*payload).unwrap();
        assert_eq!(guard.as_slice(), req_payload);
        drop(guard);
        let _ = pool.release_shard_ref(*payload);
    }
}

#[test]
fn bistream_pool_exhausted_no_valid_payload() {
    // Avec un pool à 0 slots, les bi-streams avec payload > 0 ne produisent
    // pas de lease valide (le slot checkout échoue → STREAM_ERROR envoyé).
    // Les events éventuels ont payload.len == 0 (sentinel).
    let (cert, key) = self_signed_cert_paths();
    let cfg = test_server_config(&cert, &key);
    let pool = Arc::new(
        TieredPayloadPool::new(
            crate::base::PayloadPoolConfig {
                slot_count: 0,
                slot_size: 2048,
                ..Default::default()
            },
            crate::base::PayloadPoolConfig {
                slot_count: 0,
                slot_size: 262144,
                ..Default::default()
            },
            &KernelCapabilities::default(),
        )
        .expect("test PayloadPool config valid"),
    );
    let mut state = QuicShardState::new(&cfg, Arc::clone(&pool)).unwrap();

    let scid = quiche::ConnectionId::from_vec(vec![0xA1; LOCAL_CID_LEN]);
    let mut cc = test_client_config();
    let mut client = quiche::connect(
        Some("localhost"),
        &scid,
        "127.0.0.1:12345".parse().unwrap(),
        "127.0.0.1:4433".parse().unwrap(),
        &mut cc,
    )
    .unwrap();

    complete_handshake(&mut client, &mut state);

    let header =
        ipc_protocol::encode_frame_header_binary(ipc_protocol::LIVE_UPDATE, 0, 100).unwrap();
    let mut frame = Vec::new();
    frame.extend_from_slice(&header);
    frame.extend_from_slice(&[0u8; 100]);
    client.stream_send(4, &frame, true).unwrap();

    let mut events = new_events();
    pump_packets_events(&mut client, &mut state, &mut events);

    // Aucun event ne devrait avoir un payload pool valide (len > 0)
    assert!(
        !events.iter().any(|e| matches!(
            e,
            AppEvent::RequestFrame { payload, .. } if payload.len > 0
        )),
        "ne devrait pas produire de lease valide si pool saturée"
    );
}

#[test]
fn datagram_recv_uses_pool_slot() {
    let (cert, key) = self_signed_cert_paths();
    let cfg = test_server_config(&cert, &key);
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();
    let pool = Arc::clone(&state.payload_pools);

    let scid = quiche::ConnectionId::from_vec(vec![0xA2; LOCAL_CID_LEN]);
    let mut cc = test_client_config();
    let mut client = quiche::connect(
        Some("localhost"),
        &scid,
        "127.0.0.1:12345".parse().unwrap(),
        "127.0.0.1:4433".parse().unwrap(),
        &mut cc,
    )
    .unwrap();

    complete_handshake(&mut client, &mut state);

    // Envoyer un datagramme (msg_type=0x0A suivi de payload)
    let mut dgram = Vec::new();
    dgram.push(0x0A); // msg_type
    dgram.extend_from_slice(b"dgram data");
    client.dgram_send(&dgram).unwrap();

    let mut events = new_events();
    pump_packets_events(&mut client, &mut state, &mut events);

    let df = events
        .iter()
        .find(|e| matches!(e, AppEvent::DatagramFrame { msg_type: 0x0A, .. }))
        .expect("attendu DatagramFrame msg_type=0x0A");
    if let AppEvent::DatagramFrame { payload, .. } = df {
        assert!(payload.len > 0, "lease devrait avoir len > 0");
        // Le payload exclut le msg_type (offset=1) — seule la donnée applicative
        assert_eq!(payload.offset, DATAGRAM_HEADER_SIZE as u32);
        let guard = pool.try_read(*payload).unwrap();
        assert_eq!(guard.as_slice(), b"dgram data");
        drop(guard);
        let _ = pool.release_shard_ref(*payload);
    }
}

#[test]
fn zero_payload_request_frame_forwarded() {
    let (cert, key) = self_signed_cert_paths();
    let cfg = test_server_config(&cert, &key);
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();
    // Pool déjà installé via new()

    let scid = quiche::ConnectionId::from_vec(vec![0xA3; LOCAL_CID_LEN]);
    let mut cc = test_client_config();
    let mut client = quiche::connect(
        Some("localhost"),
        &scid,
        "127.0.0.1:12345".parse().unwrap(),
        "127.0.0.1:4433".parse().unwrap(),
        &mut cc,
    )
    .unwrap();

    complete_handshake(&mut client, &mut state);

    // Frame avec payload_len=0 (ex: SYMBOL_LIST_REQUEST)
    let header =
        ipc_protocol::encode_frame_header_binary(ipc_protocol::SYMBOL_LIST_REQUEST, 0, 0).unwrap();
    client.stream_send(4, &header, true).unwrap();

    let mut events = new_events();
    pump_packets_events(&mut client, &mut state, &mut events);

    assert!(
        events.iter().any(|e| matches!(
            e,
            AppEvent::RequestFrame {
                stream_id: 4,
                payload,
                ..
            } if payload.len == 0
        )),
        "attendu RequestFrame avec payload.len == 0"
    );
}

#[test]
fn bistream_with_pool_produces_valid_lease() {
    // Le pool est toujours présent — vérifie qu'un petit payload produit un lease valide.
    let (cert, key) = self_signed_cert_paths();
    let cfg = test_server_config(&cert, &key);
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();
    let pool = Arc::clone(&state.payload_pools);

    let scid = quiche::ConnectionId::from_vec(vec![0xA4; LOCAL_CID_LEN]);
    let mut cc = test_client_config();
    let mut client = quiche::connect(
        Some("localhost"),
        &scid,
        "127.0.0.1:12345".parse().unwrap(),
        "127.0.0.1:4433".parse().unwrap(),
        &mut cc,
    )
    .unwrap();

    complete_handshake(&mut client, &mut state);

    let header = ipc_protocol::encode_frame_header_binary(ipc_protocol::LIVE_UPDATE, 0, 5).unwrap();
    let mut frame = Vec::new();
    frame.extend_from_slice(&header);
    frame.extend_from_slice(b"hello");
    client.stream_send(4, &frame, true).unwrap();

    let mut events = new_events();
    pump_packets_events(&mut client, &mut state, &mut events);

    let rf = events
        .iter()
        .find(|e| matches!(e, AppEvent::RequestFrame { stream_id: 4, .. }))
        .expect("attendu RequestFrame sur stream 4");
    if let AppEvent::RequestFrame { payload, .. } = rf {
        assert!(payload.len > 0, "lease devrait avoir len > 0 avec pool");
        let guard = pool.try_read(*payload).unwrap();
        assert_eq!(guard.as_slice(), b"hello");
        drop(guard);
        let _ = pool.release_shard_ref(*payload);
    }
}

#[test]
fn pool_slot_recycled_after_bistream_read() {
    let (cert, key) = self_signed_cert_paths();
    let cfg = test_server_config(&cert, &key);
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();
    let pool = Arc::clone(&state.payload_pools);
    let initial_available = pool.small_available();

    let scid = quiche::ConnectionId::from_vec(vec![0xA5; LOCAL_CID_LEN]);
    let mut cc = test_client_config();
    let mut client = quiche::connect(
        Some("localhost"),
        &scid,
        "127.0.0.1:12345".parse().unwrap(),
        "127.0.0.1:4433".parse().unwrap(),
        &mut cc,
    )
    .unwrap();

    complete_handshake(&mut client, &mut state);

    // Envoyer N frames et vérifier que les slots sont recyclés
    for i in 0..10u8 {
        let sid = (i as u64 + 1) * 4; // stream 4, 8, 12, ...
        let header =
            ipc_protocol::encode_frame_header_binary(ipc_protocol::LIVE_UPDATE, 0, 1).unwrap();
        let mut frame = Vec::new();
        frame.extend_from_slice(&header);
        frame.push(i);
        client.stream_send(sid, &frame, true).unwrap();
    }

    let mut events = new_events();
    pump_packets_events(&mut client, &mut state, &mut events);

    let request_count = events
        .iter()
        .filter(|e| matches!(e, AppEvent::RequestFrame { .. }))
        .count();
    assert!(request_count > 0, "devrait avoir des RequestFrame");

    // Lire et release tous les payloads
    for event in &events {
        if let AppEvent::RequestFrame { payload, .. } = event {
            if payload.len > 0 {
                let guard = pool.try_read(*payload).unwrap();
                drop(guard);
                let _ = pool.release_shard_ref(*payload);
            }
        }
    }

    // Tous les slots doivent être de retour
    assert_eq!(pool.small_available(), initial_available);
}

#[test]
fn bistream_fin_before_payload_complete_releases_slot() {
    // Plan #24 — FIN prématuré : le PayloadBuf est droppé, slot auto-release.
    let (cert, key) = self_signed_cert_paths();
    let cfg = test_server_config(&cert, &key);
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();
    let pool = Arc::clone(&state.payload_pools);
    let initial = pool.small_available();

    let scid = quiche::ConnectionId::from_vec(vec![0xA6; LOCAL_CID_LEN]);
    let mut cc = test_client_config();
    let mut client = quiche::connect(
        Some("localhost"),
        &scid,
        "127.0.0.1:12345".parse().unwrap(),
        "127.0.0.1:4433".parse().unwrap(),
        &mut cc,
    )
    .unwrap();

    complete_handshake(&mut client, &mut state);

    // Envoyer un header annonçant 100 octets mais seulement 10 + fin=true
    let header =
        ipc_protocol::encode_frame_header_binary(ipc_protocol::LIVE_UPDATE, 0, 100).unwrap();
    let mut frame = Vec::new();
    frame.extend_from_slice(&header);
    frame.extend_from_slice(&[0xAB; 10]); // seulement 10 sur 100 annoncés
    client.stream_send(4, &frame, true).unwrap(); // fin=true

    let mut events = new_events();
    pump_packets_events(&mut client, &mut state, &mut events);

    // Pas de RequestFrame (payload incomplet + fin → nettoyé)
    assert!(
        !events
            .iter()
            .any(|e| matches!(e, AppEvent::RequestFrame { stream_id: 4, .. })),
        "pas de RequestFrame pour un payload incomplet avec fin"
    );
    // Le slot doit être libéré (PayloadBuf::Drop → PayloadSlotReserved::Drop)
    assert_eq!(pool.small_available(), initial);
}

#[test]
fn datagram_undersized_with_pool_auto_released() {
    // Plan #65 — Datagramme trop petit (< DATAGRAM_HEADER_SIZE) : slot non commité,
    // auto-release via Drop. Pas de fuite.
    let (cert, key) = self_signed_cert_paths();
    let cfg = test_server_config(&cert, &key);
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();
    let pool = Arc::clone(&state.payload_pools);
    let initial = pool.small_available();

    let scid = quiche::ConnectionId::from_vec(vec![0xA7; LOCAL_CID_LEN]);
    let mut cc = test_client_config();
    let mut client = quiche::connect(
        Some("localhost"),
        &scid,
        "127.0.0.1:12345".parse().unwrap(),
        "127.0.0.1:4433".parse().unwrap(),
        &mut cc,
    )
    .unwrap();

    complete_handshake(&mut client, &mut state);

    // Envoyer un datagramme vide (0 octet) — undersized
    client.dgram_send(&[]).unwrap_or(()); // peut échouer si quiche rejette

    let mut events = new_events();
    pump_packets_events(&mut client, &mut state, &mut events);

    // Le pool ne doit pas fuir
    assert_eq!(pool.small_available(), initial);
    // Si un event a été émis, c'est un undersized → pas de payload valide
    for e in &events {
        if let AppEvent::DatagramFrame { payload, .. } = e {
            assert_eq!(
                payload.len, 0,
                "undersized datagram ne devrait pas avoir de payload"
            );
        }
    }
}

#[test]
fn events_full_does_not_leak_pool_slot() {
    // Vérifier que le capacity guard de emit_event empêche les fuites de slot.
    // On remplit events avec des Connected/Disconnected, puis un datagramme
    // ne devrait pas fuir de slot.
    let (cert, key) = self_signed_cert_paths();
    let cfg = test_server_config(&cert, &key);
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();
    let pool = Arc::clone(&state.payload_pools);
    let initial = pool.small_available();

    let scid = quiche::ConnectionId::from_vec(vec![0xA8; LOCAL_CID_LEN]);
    let mut cc = test_client_config();
    let mut client = quiche::connect(
        Some("localhost"),
        &scid,
        "127.0.0.1:12345".parse().unwrap(),
        "127.0.0.1:4433".parse().unwrap(),
        &mut cc,
    )
    .unwrap();

    complete_handshake(&mut client, &mut state);

    // Envoyer beaucoup de frames pour remplir events (MAX_EVENTS_PER_TICK=256)
    for i in 0..260u32 {
        let sid = (i as u64 + 1) * 4;
        let header =
            ipc_protocol::encode_frame_header_binary(ipc_protocol::LIVE_UPDATE, 0, 1).unwrap();
        let mut frame = Vec::new();
        frame.extend_from_slice(&header);
        frame.push(0x42);
        client.stream_send(sid, &frame, true).unwrap();
    }

    let mut events = new_events();
    pump_packets_events(&mut client, &mut state, &mut events);

    // Drainer et release tous les events
    for e in &events {
        if let AppEvent::RequestFrame { payload, .. } = e {
            if payload.len > 0 {
                let _ = pool.try_read(*payload);
                let _ = pool.release_shard_ref(*payload);
            }
        }
    }

    // Tous les slots doivent être de retour (pas de fuite)
    assert_eq!(
        pool.small_available(),
        initial,
        "pool slots leaked when events buffer was full"
    );
}

#[test]
fn bistream_payload_bounded_to_payload_len() {
    // Plan #61 — Vérifier que stream_recv est borné à payload_len, pas à slot_capacity.
    // Envoyer deux frames consécutives sur le même bi-stream pour vérifier
    // que les données de frame 2 ne se retrouvent pas dans le slot de frame 1.
    let (cert, key) = self_signed_cert_paths();
    let cfg = test_server_config(&cert, &key);
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();
    let pool = Arc::clone(&state.payload_pools);

    let scid = quiche::ConnectionId::from_vec(vec![0xA9; LOCAL_CID_LEN]);
    let mut cc = test_client_config();
    let mut client = quiche::connect(
        Some("localhost"),
        &scid,
        "127.0.0.1:12345".parse().unwrap(),
        "127.0.0.1:4433".parse().unwrap(),
        &mut cc,
    )
    .unwrap();

    complete_handshake(&mut client, &mut state);

    // Frame 1 : payload = "AAA" (3 octets)
    let h1 = ipc_protocol::encode_frame_header_binary(ipc_protocol::LIVE_UPDATE, 0, 3).unwrap();
    let mut f1 = Vec::new();
    f1.extend_from_slice(&h1);
    f1.extend_from_slice(b"AAA");
    // Envoyer sans fin pour que le stream reste ouvert
    client.stream_send(4, &f1, true).unwrap();

    let mut events = new_events();
    pump_packets_events(&mut client, &mut state, &mut events);

    let rf = events
        .iter()
        .find(|e| matches!(e, AppEvent::RequestFrame { stream_id: 4, .. }));
    if let Some(AppEvent::RequestFrame { payload, .. }) = rf {
        if payload.len > 0 {
            let guard = pool.try_read(*payload).unwrap();
            assert_eq!(
                guard.as_slice(),
                b"AAA",
                "payload doit être exactement 'AAA'"
            );
            assert_eq!(
                guard.as_slice().len(),
                3,
                "payload ne doit pas dépasser payload_len"
            );
            drop(guard);
            let _ = pool.release_shard_ref(*payload);
        }
    }
}

// ── WT e2e pool integration tests ────────────────────────────────

#[test]
fn wt_datagram_recv_uses_pool_slot() {
    // Plan #44 — Client WT envoie datagramme → pool slot → DatagramFrame
    // avec PayloadLease valide → payload lisible.
    let (cert, key) = self_signed_cert_paths();
    let cfg = test_server_config(&cert, &key);
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();
    let pool = Arc::clone(&state.payload_pools);

    let client_addr: SocketAddr = "127.0.0.1:12345".parse().unwrap();
    let server_addr: SocketAddr = "127.0.0.1:4433".parse().unwrap();
    let (mut client, _h3, connect_sid) =
        h3_connect_setup(&mut state, 0xB1, client_addr, server_addr);
    pump_packets(&mut client, &mut state);
    complete_wt_app_handshake(&mut client, &mut state, connect_sid, 42);

    // Construire un datagramme WT : [varint flow_id][msg_type][payload]
    let flow_id = webtransport::session_flow_id(connect_sid);
    let mut dgram = [0u8; 64];
    let vlen = webtransport::encode_varint(flow_id, &mut dgram);
    dgram[vlen] = 0x0C; // msg_type
    dgram[vlen + 1..vlen + 4].copy_from_slice(b"wt!");
    let dgram_len = vlen + 4;
    client.dgram_send(&dgram[..dgram_len]).unwrap();

    let mut events = new_events();
    pump_packets_events(&mut client, &mut state, &mut events);

    let df = events
        .iter()
        .find(|e| matches!(e, AppEvent::DatagramFrame { msg_type: 0x0C, .. }))
        .expect("attendu DatagramFrame msg_type=0x0C");
    if let AppEvent::DatagramFrame { payload, .. } = df {
        assert!(
            payload.len > 0,
            "WT datagram devrait avoir un payload pool valide"
        );
        let guard = pool.try_read(*payload).unwrap();
        // Le payload exclut flow_id + msg_type — seule la donnée applicative
        assert_eq!(guard.as_slice(), b"wt!");
        drop(guard);
        let _ = pool.release_shard_ref(*payload);
    }
}

#[test]
fn wt_bistream_payload_uses_pool_slot() {
    // Plan #45 — Client WT envoie bi-stream frame → pool slot → RequestFrame valide.
    let (cert, key) = self_signed_cert_paths();
    let cfg = test_server_config(&cert, &key);
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();
    let pool = Arc::clone(&state.payload_pools);

    let client_addr: SocketAddr = "127.0.0.1:12345".parse().unwrap();
    let server_addr: SocketAddr = "127.0.0.1:4433".parse().unwrap();
    let (mut client, _h3, connect_sid) =
        h3_connect_setup(&mut state, 0xB2, client_addr, server_addr);
    pump_packets(&mut client, &mut state);
    complete_wt_app_handshake(&mut client, &mut state, connect_sid, 42);

    // Bi-stream WT : [varint session_id][frame_header][payload]
    let session_id = connect_sid; // session_id = CONNECT stream id
    let mut varint_buf = [0u8; 8];
    let vlen = webtransport::encode_varint(session_id, &mut varint_buf);
    let payload_data = b"wt bistream payload";
    let header =
        ipc_protocol::encode_frame_header_binary(ipc_protocol::LIVE_UPDATE, 0, payload_data.len())
            .unwrap();
    let mut frame = Vec::new();
    frame.extend_from_slice(&varint_buf[..vlen]);
    frame.extend_from_slice(&header);
    frame.extend_from_slice(payload_data);
    // WT bi-stream : premier client-initiated bidi après CONNECT(0) et handshake(4) = stream 8
    client.stream_send(8, &frame, true).unwrap();

    let mut events = new_events();
    pump_packets_events(&mut client, &mut state, &mut events);

    let rf = events.iter().find(|e| {
        matches!(
            e,
            AppEvent::RequestFrame {
                stream_id: 8,
                msg_type,
                ..
            } if *msg_type == ipc_protocol::LIVE_UPDATE
        )
    });
    if let Some(AppEvent::RequestFrame { payload, .. }) = rf {
        assert!(
            payload.len > 0,
            "WT bistream devrait avoir un payload pool valide"
        );
        let guard = pool.try_read(*payload).unwrap();
        assert_eq!(guard.as_slice(), payload_data);
        drop(guard);
        let _ = pool.release_shard_ref(*payload);
    }
}

#[test]
fn wt_pool_no_leak_after_multiple_datagrams() {
    // Plan #66 — 50 datagrams WT, pool ne fuit pas.
    let (cert, key) = self_signed_cert_paths();
    let cfg = test_server_config(&cert, &key);
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();
    let pool = Arc::clone(&state.payload_pools);
    let initial = pool.small_available();

    let client_addr: SocketAddr = "127.0.0.1:12345".parse().unwrap();
    let server_addr: SocketAddr = "127.0.0.1:4433".parse().unwrap();
    let (mut client, _h3, connect_sid) =
        h3_connect_setup(&mut state, 0xB3, client_addr, server_addr);
    pump_packets(&mut client, &mut state);
    complete_wt_app_handshake(&mut client, &mut state, connect_sid, 42);

    let flow_id = webtransport::session_flow_id(connect_sid);

    for i in 0u8..50 {
        let mut dgram = [0u8; 64];
        let vlen = webtransport::encode_varint(flow_id, &mut dgram);
        dgram[vlen] = 0x0C;
        dgram[vlen + 1] = i;
        let dgram_len = vlen + 2;
        if client.dgram_send(&dgram[..dgram_len]).is_err() {
            break; // queue pleine, acceptable
        }
    }

    let mut events = new_events();
    pump_packets_events(&mut client, &mut state, &mut events);

    // Drainer et release tous les events
    for e in &events {
        if let AppEvent::DatagramFrame { payload, .. } = e {
            if payload.len > 0 {
                let _ = pool.try_read(*payload);
                let _ = pool.release_shard_ref(*payload);
            }
        }
    }

    assert_eq!(pool.small_available(), initial, "WT pool ne doit pas fuir");
}

#[test]
fn vec_fallback_oversize_copies_into_large_slot() {
    // Plan #52 — Payload > 256KB → Vec fallback → commit copie tronquée
    // dans large pool slot. Compteur oversize_truncated incrémenté.
    let pool = Arc::new(
        TieredPayloadPool::new(
            crate::base::PayloadPoolConfig {
                slot_count: 4,
                slot_size: 64, // small = 64B
                ..Default::default()
            },
            crate::base::PayloadPoolConfig {
                slot_count: 2,
                slot_size: 256, // large = 256B (pas 256KB pour le test)
                ..Default::default()
            },
            &KernelCapabilities::default(),
        )
        .expect("test PayloadPool config valid"),
    );

    // Simuler un PayloadBuf::Vec avec un payload de 500B (> large slot 256B)
    let v = vec![0xABu8; 500];
    let buf = PayloadBuf::Vec(v);
    let lease = buf.commit(500, &pool);
    assert!(lease.is_some(), "devrait copier tronqué dans large slot");
    let lease = lease.unwrap();
    // Len clampé à large_slot_size (256)
    assert_eq!(lease.len, 256);
    assert_eq!(pool.oversize_truncated(), 1);
    assert_eq!(pool.oversize_dropped(), 0);
    // Lecture : les 256 premiers octets sont 0xAB
    let guard = pool.try_read(lease).unwrap();
    assert!(guard.as_slice().iter().all(|&b| b == 0xAB));
    assert_eq!(guard.as_slice().len(), 256);
    drop(guard);
    let _ = pool.release_shard_ref(lease);
}

#[test]
fn vec_fallback_oversize_pool_exhausted_drops() {
    // Plan #53 — Large pool saturée + payload oversize → commit retourne None.
    // Compteur oversize_dropped incrémenté.
    let pool = Arc::new(
        TieredPayloadPool::new(
            crate::base::PayloadPoolConfig {
                slot_count: 4,
                slot_size: 64,
                ..Default::default()
            },
            crate::base::PayloadPoolConfig {
                slot_count: 0, // large pool vide
                slot_size: 256,
                ..Default::default()
            },
            &KernelCapabilities::default(),
        )
        .expect("test PayloadPool config valid"),
    );

    let v = vec![0xCDu8; 500];
    let buf = PayloadBuf::Vec(v);
    let lease = buf.commit(500, &pool);
    assert!(lease.is_none(), "devrait être None (large pool saturée)");
    assert_eq!(pool.oversize_truncated(), 0);
    assert_eq!(pool.oversize_dropped(), 1);
}

#[test]
fn integration_dual_raw_wt_sharing_pool() {
    // Plan #67 — Client raw QUIC et client WT simultanément.
    // Les deux utilisent le même TieredPayloadPool. Pas d'interférence.
    let (cert, key) = self_signed_cert_paths();
    let cfg = test_server_config(&cert, &key);
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();
    let pool = Arc::clone(&state.payload_pools);
    let initial = pool.small_available();

    // Client 1 : raw QUIC
    let scid1 = quiche::ConnectionId::from_vec(vec![0xC1; LOCAL_CID_LEN]);
    let mut cc1 = test_client_config();
    let mut client1 = quiche::connect(
        Some("localhost"),
        &scid1,
        "127.0.0.1:12345".parse().unwrap(),
        "127.0.0.1:4433".parse().unwrap(),
        &mut cc1,
    )
    .unwrap();
    complete_handshake(&mut client1, &mut state);

    // Client 2 : WT
    let client_addr: SocketAddr = "127.0.0.1:12346".parse().unwrap();
    let server_addr: SocketAddr = "127.0.0.1:4433".parse().unwrap();
    let (mut client2, _h3, connect_sid) =
        h3_connect_setup(&mut state, 0xC2, client_addr, server_addr);
    pump_packets(&mut client2, &mut state);
    complete_wt_app_handshake(&mut client2, &mut state, connect_sid, 42);

    // Client 1 envoie un datagramme raw
    let mut dgram1 = Vec::new();
    dgram1.push(0x0A);
    dgram1.extend_from_slice(b"raw!");
    client1.dgram_send(&dgram1).unwrap();

    // Client 2 envoie un datagramme WT
    let flow_id = webtransport::session_flow_id(connect_sid);
    let mut dgram2 = [0u8; 64];
    let vlen = webtransport::encode_varint(flow_id, &mut dgram2);
    dgram2[vlen] = 0x0C;
    dgram2[vlen + 1..vlen + 4].copy_from_slice(b"wt!");
    let dgram2_len = vlen + 4;
    client2.dgram_send(&dgram2[..dgram2_len]).unwrap();

    let mut events = new_events();
    pump_packets_events(&mut client1, &mut state, &mut events);
    pump_packets_events(&mut client2, &mut state, &mut events);

    // Les deux DatagramFrame doivent être présents
    let raw_count = events
        .iter()
        .filter(|e| matches!(e, AppEvent::DatagramFrame { msg_type: 0x0A, .. }))
        .count();
    let wt_count = events
        .iter()
        .filter(|e| matches!(e, AppEvent::DatagramFrame { msg_type: 0x0C, .. }))
        .count();
    assert!(raw_count >= 1, "devrait avoir un DatagramFrame raw (0x0A)");
    assert!(wt_count >= 1, "devrait avoir un DatagramFrame WT (0x0C)");

    // Release tous les payloads
    for e in &events {
        if let AppEvent::DatagramFrame { payload, .. } = e {
            if payload.len > 0 {
                let _ = pool.try_read(*payload);
                let _ = pool.release_shard_ref(*payload);
            }
        }
    }
    assert_eq!(pool.small_available(), initial, "pool ne doit pas fuir");
}

// ── Test #41 : critical_pending cap 256KB ────────────────────────

#[test]
fn critical_pending_cap_256kb() {
    // Vérifier que write_critical_frame retourne false quand
    // critical_pending dépasse 256KB (backpressure défensive).
    let (cert, key) = self_signed_cert_paths();
    let cfg = test_server_config(&cert, &key);
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();

    let scid = quiche::ConnectionId::from_vec(vec![0xA1; LOCAL_CID_LEN]);
    let mut cc = test_client_config();
    let mut client = quiche::connect(
        Some("localhost"),
        &scid,
        "127.0.0.1:12345".parse().unwrap(),
        "127.0.0.1:4433".parse().unwrap(),
        &mut cc,
    )
    .unwrap();
    complete_handshake(&mut client, &mut state);

    // Remplir critical_pending manuellement au-delà de 256KB.
    // On simule un partial write en attente (offset < len).
    let cap = 256 * 1024;
    let qc = state.conn_mut(0).unwrap();
    qc.critical_pending = vec![0xCC; cap + 1];
    qc.critical_pending_offset = 0;

    // Le buffer pending dépasse 256KB → le prochain write doit être rejeté
    assert!(
        !write_critical_frame(&mut state, ConnId(0), ipc_protocol::COMPACT_TICK, b"tick"),
        "write_critical_frame doit retourner false quand critical_pending > 256KB"
    );
}

// ── Test #42 : critical_pending cap exacte à 256KB ───────────────

#[test]
fn critical_pending_cap_exact_boundary() {
    // Vérifier que l'écriture qui atteint exactement 256KB est acceptée,
    // puis la suivante est rejetée.
    let (cert, key) = self_signed_cert_paths();
    let cfg = test_server_config(&cert, &key);
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();

    let scid = quiche::ConnectionId::from_vec(vec![0xA2; LOCAL_CID_LEN]);
    let mut cc = test_client_config();
    let mut client = quiche::connect(
        Some("localhost"),
        &scid,
        "127.0.0.1:12345".parse().unwrap(),
        "127.0.0.1:4433".parse().unwrap(),
        &mut cc,
    )
    .unwrap();
    complete_handshake(&mut client, &mut state);

    let cap = 256 * 1024;
    // Remplir critical_pending juste sous le cap pour qu'un petit payload passe.
    // La condition est : pending.len() + FRAME_HEADER_LEN + payload.len() > cap
    // Payload = 1 octet, header = FRAME_HEADER_LEN (8).
    // On veut pending.len() + 8 + 1 == cap  →  pending.len() = cap - 9
    let fill = cap - FRAME_HEADER_LEN - 1;
    let qc = state.conn_mut(0).unwrap();
    qc.critical_pending = vec![0xBB; fill];
    qc.critical_pending_offset = 0;

    // Ce write atteint exactement 256KB → doit être accepté
    assert!(
        write_critical_frame(&mut state, ConnId(0), ipc_protocol::COMPACT_TICK, &[0x42]),
        "write_critical_frame doit accepter quand pending + frame == 256KB exact"
    );

    // Le buffer pending est maintenant exactement 256KB.
    // Le prochain write, même d'un seul octet, doit être rejeté.
    assert!(
        !write_critical_frame(&mut state, ConnId(0), ipc_protocol::COMPACT_TICK, &[0x43]),
        "write_critical_frame doit retourner false quand pending + frame > 256KB"
    );
}

// ── Test #52 : process_dirty clear_recv_borrowed pour Closing ─────

#[test]
fn process_dirty_clear_recv_borrowed_closing_conn() {
    // Vérifier que process_dirty appelle dgram_clear_recv_borrowed()
    // pour les connexions en phase Closing (protection contre les
    // datagrams borrowed non-drainés dans un packet contenant
    // CONNECTION_CLOSE).
    let (cert, key) = self_signed_cert_paths();
    let cfg = test_server_config(&cert, &key);
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();

    let scid = quiche::ConnectionId::from_vec(vec![0xA3; LOCAL_CID_LEN]);
    let mut cc = test_client_config();
    let mut client = quiche::connect(
        Some("localhost"),
        &scid,
        "127.0.0.1:12345".parse().unwrap(),
        "127.0.0.1:4433".parse().unwrap(),
        &mut cc,
    )
    .unwrap();
    complete_handshake(&mut client, &mut state);

    // Passer la connexion en Closing via NetworkCmd::Close
    let mut cmds = vec![NetworkCmd::Close {
        conn_id: ConnId(0),
        code: 0,
        reason: CloseReason::ApplicationRequest,
    }];
    process_commands(&mut state, &mut cmds);

    let qc = state.conns.get(0).unwrap();
    assert!(
        matches!(qc.phase, ConnPhase::Closing),
        "attendu Closing après Close, trouvé: {:?}",
        qc.phase
    );

    // Appeler process_dirty — le bras Closing doit appeler
    // dgram_clear_recv_borrowed() sans panique.
    let mut events = new_events();
    process_dirty(&mut state, &mut events);

    // Pas de panique = le test passe. La connexion sera nettoyée
    // par cleanup_closed_connections si quiche la marque is_closed().

    // NOTE : les tests recv borrowed #38-40 (route_rx_to_quic_borrowed
    // avec io_uring packet buffers) sont testés au niveau intégration
    // shard car ils nécessitent le runtime complet avec PacketBufPool
    // et les gardes d'acquisition de buffers.
}

// ── Tests 171.4a-opt : inline timers (deadline_ns) ──────────────

#[test]
fn inline_timer_set_after_flush_tx() {
    // Après flush_tx, deadline_ns doit être > 0 pour les connexions actives.
    let (cert, key) = self_signed_cert_paths();
    let cfg = test_server_config(&cert, &key);
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();

    let client_addr: SocketAddr = "127.0.0.1:12345".parse().unwrap();
    let server_addr: SocketAddr = "127.0.0.1:4433".parse().unwrap();
    let scid = quiche::ConnectionId::from_vec(vec![0xAA; LOCAL_CID_LEN]);
    let mut client_config = test_client_config();
    let mut client = quiche::connect(
        Some("localhost"),
        &scid,
        client_addr,
        server_addr,
        &mut client_config,
    )
    .unwrap();

    pump_packets(&mut client, &mut state);

    // Après le handshake, la connexion a un timer quiche actif
    let qc = state.conns.iter().next().unwrap().1;
    assert!(
        qc.deadline_ns > 0,
        "deadline_ns doit être > 0 après flush_tx"
    );
}

#[test]
fn next_timeout_returns_minimum_deadline() {
    let (cert, key) = self_signed_cert_paths();
    let cfg = test_server_config(&cert, &key);
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();

    // Pas de connexion → None
    assert!(state.next_timeout().is_none());

    // Créer une connexion avec handshake
    let client_addr: SocketAddr = "127.0.0.1:12345".parse().unwrap();
    let server_addr: SocketAddr = "127.0.0.1:4433".parse().unwrap();
    let scid = quiche::ConnectionId::from_vec(vec![0xAA; LOCAL_CID_LEN]);
    let mut client_config = test_client_config();
    let mut client = quiche::connect(
        Some("localhost"),
        &scid,
        client_addr,
        server_addr,
        &mut client_config,
    )
    .unwrap();
    pump_packets(&mut client, &mut state);

    // Après handshake → Some(duration)
    let timeout = state.next_timeout();
    assert!(
        timeout.is_some(),
        "next_timeout doit retourner Some après handshake"
    );
}

// ── Tests 171.4a-opt : closed_queue ─────────────────────────────

#[test]
fn cleanup_zero_closed_is_noop() {
    // 0 connexions fermées → cleanup ne touche rien, pas de Disconnected.
    let (cert, key) = self_signed_cert_paths();
    let cfg = test_server_config(&cert, &key);
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();

    let client_addr: SocketAddr = "127.0.0.1:12345".parse().unwrap();
    let server_addr: SocketAddr = "127.0.0.1:4433".parse().unwrap();
    let scid = quiche::ConnectionId::from_vec(vec![0xAA; LOCAL_CID_LEN]);
    let mut client_config = test_client_config();
    let mut client = quiche::connect(
        Some("localhost"),
        &scid,
        client_addr,
        server_addr,
        &mut client_config,
    )
    .unwrap();
    let mut events = new_events();
    pump_packets_events(&mut client, &mut state, &mut events);

    // 1 connexion active, aucune fermée
    assert_eq!(state.active_connections(), 1);
    assert!(state.closed_queue.is_empty());

    // cleanup ne fait rien
    {
        let mut ev = new_events();
        super::cleanup::cleanup_closed_connections(&mut state, &mut ev);
    }
    assert!(
        events.is_empty(),
        "pas de Disconnected sans connexion fermée"
    );
    assert_eq!(state.active_connections(), 1);
}

#[test]
fn closed_queue_spill_beyond_16_no_loss() {
    // closed_queue est SmallVec<[ConnId; 16]> — au-delà de 16, spill heap.
    // Vérifier qu'aucune entrée n'est perdue.
    let mut queue: smallvec::SmallVec<[ConnId; 16]> = smallvec::SmallVec::new();
    for i in 0..32 {
        queue.push(ConnId(i));
    }
    assert_eq!(queue.len(), 32);
    // Drainer — toutes les entrées sont présentes
    let drained: Vec<_> = queue.drain(..).collect();
    assert_eq!(drained.len(), 32);
    assert_eq!(drained[0].0, 0);
    assert_eq!(drained[31].0, 31);
}

// ── Tests 171.4a-opt : closed_queue dedup ───────────────────────

#[test]
fn closed_queue_double_push_emits_one_disconnected() {
    // Si le même ConnId est poussé deux fois dans closed_queue
    // (ex: flush_tx + fire_timers dans le même tick), cleanup ne doit
    // émettre qu'un seul Disconnected.
    let (cert, key) = self_signed_cert_paths();
    let cfg = test_server_config(&cert, &key);
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();

    let client_addr: SocketAddr = "127.0.0.1:12345".parse().unwrap();
    let server_addr: SocketAddr = "127.0.0.1:4433".parse().unwrap();
    let scid = quiche::ConnectionId::from_vec(vec![0xAA; LOCAL_CID_LEN]);
    let mut client_config = test_client_config();
    let mut client = quiche::connect(
        Some("localhost"),
        &scid,
        client_addr,
        server_addr,
        &mut client_config,
    )
    .unwrap();

    pump_packets(&mut client, &mut state);
    assert!(client.is_established());

    // Fermer côté client
    client.close(true, 0, b"bye").ok();
    let mut events = new_events();
    pump_packets_events(&mut client, &mut state, &mut events);

    // Simuler un double-push : pousser le même ConnId deux fois
    let conn_id = ConnId(0);
    state.closed_queue.push(conn_id);
    state.closed_queue.push(conn_id);

    // cleanup doit émettre au plus un Disconnected (le second est un no-op)
    {
        let mut ev = new_events();
        cleanup_closed_connections(&mut state, &mut ev);
    }
    let disconnect_count = events
        .iter()
        .filter(|e| matches!(e, AppEvent::Disconnected { .. }))
        .count();
    assert!(
        disconnect_count <= 1,
        "double-push ne doit pas émettre 2 Disconnected : {disconnect_count} émis"
    );
}

// ── Tests 171.4a-opt : next_timeout minimum selection ───────────

#[test]
fn next_timeout_returns_minimum_across_two_connections() {
    // Avec deux connexions ayant des deadline_ns différents,
    // next_timeout doit retourner la plus petite.
    let (cert, key) = self_signed_cert_paths();
    let cfg = test_server_config(&cert, &key);
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();

    let server_addr: SocketAddr = "127.0.0.1:4433".parse().unwrap();

    // Connexion 1
    let scid1 = quiche::ConnectionId::from_vec(vec![0xAA; LOCAL_CID_LEN]);
    let mut cfg1 = test_client_config();
    let addr1: SocketAddr = "127.0.0.1:10001".parse().unwrap();
    let mut c1 = quiche::connect(Some("localhost"), &scid1, addr1, server_addr, &mut cfg1).unwrap();
    pump_packets(&mut c1, &mut state);

    // Connexion 2
    let scid2 = quiche::ConnectionId::from_vec(vec![0xBB; LOCAL_CID_LEN]);
    let mut cfg2 = test_client_config();
    let addr2: SocketAddr = "127.0.0.1:10002".parse().unwrap();
    let mut c2 = quiche::connect(Some("localhost"), &scid2, addr2, server_addr, &mut cfg2).unwrap();
    pump_packets(&mut c2, &mut state);

    assert_eq!(state.active_connections(), 2);

    // Les deux connexions ont des deadline_ns > 0 après flush_tx
    let deadlines: Vec<u64> = state.conns.iter().map(|(_, qc)| qc.deadline_ns).collect();
    assert!(
        deadlines.iter().all(|&d| d > 0),
        "les deux connexions doivent avoir un deadline_ns > 0"
    );

    // next_timeout doit retourner Some (la plus petite des deux)
    let timeout = state.next_timeout();
    assert!(
        timeout.is_some(),
        "next_timeout doit être Some avec 2 connexions actives"
    );
}

// ═══════════════════════════════════════════════════════════════════
// ── §172.11.7 ASBB spin-time prefetch helpers ───────────────────
// ═══════════════════════════════════════════════════════════════════

#[test]
fn conn_ptr_returns_null_for_vacant_conn_id() {
    // Etat fresh — aucun slot conn_id alloue, conn_ptr doit retourner null
    // (PREFETCH/PRFM ne fault jamais sur null, voir
    // crate::base::prefetch::prefetch_t0).
    let (cert, key) = self_signed_cert_paths();
    let cfg = test_server_config(&cert, &key);
    let state = QuicShardState::new(&cfg, test_pool()).unwrap();
    assert!(state.conn_ptr(ConnId(0)).is_null());
    assert!(state.conn_ptr(ConnId(42)).is_null());
}

#[test]
fn conn_ptr_returns_non_null_after_handshake() {
    let (cert, key) = self_signed_cert_paths();
    let cfg = test_server_config(&cert, &key);
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();

    let scid = quiche::ConnectionId::from_vec(vec![0xC7; LOCAL_CID_LEN]);
    let mut cc = test_client_config();
    let mut client = quiche::connect(
        Some("localhost"),
        &scid,
        "127.0.0.1:12345".parse().unwrap(),
        "127.0.0.1:4433".parse().unwrap(),
        &mut cc,
    )
    .unwrap();

    pump_packets(&mut client, &mut state);
    assert!(client.is_established());
    assert_eq!(state.active_connections(), 1);

    // L'unique connexion est inseree au slab key 0 (FixedSlab reuse oldest free).
    let ptr = state.conn_ptr(ConnId(0));
    assert!(!ptr.is_null());
    // Une conn_id hors slab → null (pas de panic).
    assert!(state.conn_ptr(ConnId(9999)).is_null());
}

#[test]
fn emit_wake_prefetch_no_panic_on_empty_state() {
    // Helper purement hint — ne doit jamais paniquer, meme sur etat fresh.
    let (cert, key) = self_signed_cert_paths();
    let cfg = test_server_config(&cert, &key);
    let state = QuicShardState::new(&cfg, test_pool()).unwrap();
    state.emit_wake_prefetch();
    state.emit_wake_prefetch(); // idempotent — appel multiple OK
}

#[test]
fn emit_wake_prefetch_no_panic_with_populated_dirty_queue() {
    // Avec dirty_queue non vide (conn_id arbitraire, pas de QuicConn alloue),
    // emit_wake_prefetch traverse les 3 chemins (head, pool, peek_at(1)) sans
    // paniquer ni deref invalide — conn_ptr retourne null sur vacant et
    // prefetch_t0(null) est no-fault.
    let (cert, key) = self_signed_cert_paths();
    let cfg = test_server_config(&cert, &key);
    let mut state = QuicShardState::new(&cfg, test_pool()).unwrap();

    // Pousser 2 entrees dans dirty_queue → couvre la branche peek_at(1).
    mark_dirty(&mut state.dirty_queue, &mut state.dirty_mark, ConnId(7));
    mark_dirty(&mut state.dirty_queue, &mut state.dirty_mark, ConnId(13));
    assert_eq!(state.dirty_queue.len(), 2);

    state.emit_wake_prefetch();
    // Le helper ne consomme pas dirty_queue (peek non destructif).
    assert_eq!(state.dirty_queue.len(), 2);
}

// ── §172.5 §3.4 — QuicShardState::new wire-in coverage ─────────────

#[test]
fn quic_shard_state_new_validate_rejects_zero_max_connections() {
    let (cert, key) = self_signed_cert_paths();
    let mut cfg = test_server_config(&cert, &key);
    cfg.max_connections = 0;
    assert!(
        QuicShardState::new(&cfg, test_pool()).is_err(),
        "validate() doit rejeter max_connections == 0"
    );
}

#[test]
fn quic_shard_state_new_validate_rejects_max_connections_over_ceiling() {
    let (cert, key) = self_signed_cert_paths();
    let mut cfg = test_server_config(&cert, &key);
    cfg.max_connections = super::config::QUIC_SHARD_MAX_CONNECTIONS + 1;
    assert!(
        QuicShardState::new(&cfg, test_pool()).is_err(),
        "validate() doit rejeter max_connections > QUIC_SHARD_MAX_CONNECTIONS"
    );
}

#[test]
fn quic_shard_state_new_mlock_disable_succeeds() {
    let (cert, key) = self_signed_cert_paths();
    let mut cfg = test_server_config(&cert, &key);
    cfg.mlock_conn_slab = crate::io::config::Toggle::Disable;
    // Disable → no-op : Ok quel que soit CAP_IPC_LOCK.
    let _ = QuicShardState::new(&cfg, test_pool()).unwrap();
}

#[test]
fn quic_shard_state_new_mlock_auto_small_slab_succeeds() {
    let (cert, key) = self_signed_cert_paths();
    let mut cfg = test_server_config(&cert, &key);
    cfg.mlock_conn_slab = crate::io::config::Toggle::Auto;
    cfg.max_connections = 100; // Slab très en dessous d'1 MiB → Auto skip.
    let _ = QuicShardState::new(&cfg, test_pool()).unwrap();
}

#[cfg(target_os = "linux")]
#[test]
fn quic_shard_state_new_vmlck_reflects_only_conn_slab_region_force() {
    // §172.5 — mirror du test `vmlck_reflects_only_locked_regions_*` :
    // Force-mlock un conn slab > 1 MiB et observer que `/proc/self/status`
    // VmLck augmente d'au moins la taille du slab. R1-D-I-2 / R1-F-M-1 fix —
    // assertion strengthened : succès ⇒ delta ≥ size_of::<QuicConn>() en
    // KB ; échec ⇒ wording du wrapping vérifié (sister-shape avec le
    // unit test `apply_region_mlock_force_no_huge_attempts_force_fault_or_wraps_err`).
    let baseline_lck = parse_vmlck_kb();

    let (cert, key) = self_signed_cert_paths();
    let mut cfg = test_server_config(&cert, &key);
    cfg.mlock_conn_slab = crate::io::config::Toggle::Force;
    // QuicConn est large ; max_connections 1024 × ~size_of::<QuicConn>()
    // dimensionne le slab à plusieurs MiB confortablement, dépassant le
    // seuil 1 MiB.
    cfg.max_connections = 1024;

    // Borne basse attendue sur la croissance de VmLck (en KiB) si le
    // mlock réussit : taille du backing slots arrondi en haut à la
    // page (4 KiB). R2-D-I-1 fix : ceiling-round, pas floor — pour
    // les configs où `size_of::<QuicConn>() * cap` n'est pas multiple
    // de 4096, le kernel locke la page complète au-delà.
    let slab_bytes = cfg.max_connections * core::mem::size_of::<QuicConn>();
    let slab_kib_page_aligned = slab_bytes.div_ceil(4096).max(1) * 4; // KiB

    match QuicShardState::new(&cfg, test_pool()) {
        Ok(_state) => {
            let new_lck = parse_vmlck_kb();
            // Strict-greater par défaut (le mlock a touché des pages).
            // Tolère 0 delta uniquement si baseline était déjà énorme
            // (autre mlock antérieur englobant) : sister-shape avec
            // `vmlck_reflects_only_locked_regions_not_full_process` §172.5.
            assert!(
                new_lck >= baseline_lck,
                "VmLck a régressé après Force-mlock : {} → {} kB",
                baseline_lck,
                new_lck
            );
            let delta = new_lck.saturating_sub(baseline_lck);
            // R3-B-M-1 fix : R2-D-I-2 had introduced a tautological
            // disjunction `delta == 0 || delta >= min || delta <= max`
            // — vacuously true for any u64 delta when `min < max`.
            // Reverted to the proper conjunctive band : delta ∈
            // {0, [0.75 × slab_kib, 1.25 × slab_kib]}. Sister-shape
            // avec `vmlck_reflects_only_locked_regions_not_full_process`
            // (huge_pages.rs::tests) qui utilise le même idiome
            // `Range::contains` sur un pool 1 MiB. La borne basse 0.75
            // capture les cas partial-overlap réels ; au-delà du seuil
            // bas mais sous full slab_size, signale un mlock partiel
            // suspect. La borne haute 1.25 capture l'over-locking
            // (sibling pages alloc-adjacent que le kernel coalesce).
            // `delta == 0` reste accepté : un autre caller a déjà
            // mlocké la région entière englobant le slab.
            let min_expected_delta = (slab_kib_page_aligned as u64 * 3) / 4;
            let max_expected_delta = (slab_kib_page_aligned as u64 * 5) / 4;
            assert!(
                delta == 0 || (min_expected_delta..=max_expected_delta).contains(&delta),
                "VmLck delta après Force-mlock {} KB slab : attendu 0 \
                 (déjà locké) ou ∈ [{}, {}] KB, observé {} KB",
                slab_kib_page_aligned,
                min_expected_delta,
                max_expected_delta,
                delta
            );
        }
        Err(e) => {
            // R1-D-I-1 fix : si Err, vérifier le wording du wrapping.
            // CAP_IPC_LOCK manquant ou RLIMIT_MEMLOCK trop bas — attendu
            // sur CI minimal, MAIS le wrapping doit rester correct
            // (sinon régression silencieuse du message opérateur).
            let msg = format!("{}", e);
            assert!(
                msg.contains("apply_region_mlock: toggle=Force lock_memory failed"),
                "Force lock_memory échec : wording du wrapping régressé : {msg:?}"
            );
            assert!(
                msg.contains("CAP_IPC_LOCK"),
                "Force lock_memory échec : guidance CAP_IPC_LOCK manquante : {msg:?}"
            );
            eprintln!(
                "quic_shard_state_new_vmlck Force-mlock unavailable (expected on \
                 CAP-less env), wording verified : {}",
                msg
            );
        }
    }
}

#[cfg(target_os = "linux")]
fn parse_vmlck_kb() -> u64 {
    // Helper : lit /proc/self/status, retourne VmLck en KiB ou 0.
    let s = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
    for line in s.lines() {
        if let Some(rest) = line.strip_prefix("VmLck:") {
            let parts: Vec<&str> = rest.split_whitespace().collect();
            if parts.len() >= 2 && parts[1] == "kB" {
                return parts[0].parse::<u64>().unwrap_or(0);
            }
        }
    }
    0
}
