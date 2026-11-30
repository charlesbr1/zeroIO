//! Acceptation et routage des paquets QUIC entrants.

use std::net::SocketAddr;

use crate::base::io_types::gro_chunk_len;
use crate::base::{AppConn, ConnEntry, ConnId, QuicConnKey, RawQuicState};

use super::driver::QuicheBufFactory;
use super::state::{
    generate_scid, mark_dirty, BiStreamReadMap, ConnPhase, QuicConn, QuicShardState, RouteResult,
    LOCAL_CID_LEN,
};

/// Route un paquet UDP reçu vers une connexion existante ou en accepte une nouvelle.
///
/// `packet_data` est le contenu brut du datagramme UDP (mutable pour `quiche::recv`).
pub fn route_rx_packet(
    state: &mut QuicShardState,
    packet_data: &mut [u8],
    from: SocketAddr,
    to: SocketAddr,
) -> RouteResult {
    // Parse l'en-tête QUIC
    let hdr = match quiche::Header::from_slice(packet_data, LOCAL_CID_LEN) {
        Ok(h) => h,
        Err(_) => return RouteResult::UnknownPacket,
    };

    // Cherche une connexion existante par DCID
    let conn_key = match QuicConnKey::new(state.listener_id, hdr.dcid.as_ref()) {
        Some(k) => k,
        None => return RouteResult::UnknownPacket,
    };

    if let Some(&conn_id) = state.conn_index.get(&conn_key) {
        if let Some(qc) = state.conns.get_mut(conn_id.0 as usize) {
            let info = quiche::RecvInfo { from, to };
            let _ = qc.conn.recv(packet_data, info);
            mark_dirty(&mut state.dirty_queue, &mut state.dirty_mark, conn_id);
            return RouteResult::Consumed;
        }
        return RouteResult::UnknownPacket;
    }

    // Seuls les paquets Initial créent une connexion
    if hdr.ty != quiche::Type::Initial {
        return RouteResult::UnknownPacket;
    }

    if !quiche::version_is_supported(hdr.version) {
        // Version non supportée — drop silencieux. Le paquet de négociation de version
        // (optionnel par RFC 9000) nécessite un chemin TX stateless hors connexion,
        // non câblé tant que le shard ne possède pas sa propre socket.
        return RouteResult::UnknownPacket;
    }

    if state.conns.len() >= state.conns.capacity() {
        return RouteResult::ConnectionLimitReached;
    }

    // Générer un server CID et accepter
    let scid_bytes = generate_scid(state);
    let scid = quiche::ConnectionId::from_ref(&scid_bytes);
    let conn = match quiche::accept_with_buf_factory::<QuicheBufFactory>(
        &scid,
        None,
        to,
        from,
        &mut state.config,
    ) {
        Ok(c) => c,
        Err(_) => return RouteResult::UnknownPacket,
    };

    let qc = QuicConn {
        conn,
        phase: ConnPhase::Handshaking,
        peer: from,
        local: to,
        entry: ConnEntry {
            client_id: None,
            app: AppConn::RawQuic(RawQuicState {
                critical_stream_open: false,
            }),
        },
        initial_dcid: Some(conn_key),
        critical_stream_id: None,
        critical_pending: Vec::new(),
        critical_pending_offset: 0,
        active_bistreams: 0,
        bistream_reads: BiStreamReadMap::new(),
        deadline_ns: 0,
        next_server_uni_id: 7, // 3 est pris par le push critique
        wt: None,
    };

    let (slab_key, qc) = match state.conns.insert_with_ref(qc) {
        Ok(pair) => pair,
        Err(_) => return RouteResult::ConnectionLimitReached,
    };
    let conn_id = ConnId(slab_key as u32);

    // Indexer par SCID serveur
    if let Some(k) = QuicConnKey::new(state.listener_id, &scid_bytes) {
        let _ = state.conn_index.insert(k, conn_id);
    }
    // Indexer aussi par DCID client original
    let _ = state.conn_index.insert(conn_key, conn_id);

    // Injecter le paquet Initial — pas de re-lookup grâce à insert_with_ref
    let info = quiche::RecvInfo { from, to };
    let _ = qc.conn.recv(packet_data, info);
    mark_dirty(&mut state.dirty_queue, &mut state.dirty_mark, conn_id);
    RouteResult::Consumed
}

/// `F-§172.8.13-gro` — dé-segmente un super-datagramme UDP_GRO en N datagrammes
/// logiques (zero-copy via `chunks_mut`) et route chacun vers quiche par
/// [`route_rx_packet`]. `segment_size = None` / `0` / `>= data.len()` → 1 seul
/// datagramme (passthrough ; hot-path non-GRO inchangé) ; `data` vide → 0
/// (un datagramme UDP de longueur nulle ne route rien, comme avant — quiche le
/// rejetterait de toute façon).
///
/// Le kernel UDP_GRO coalesce des datagrammes consécutifs de même `(from, to)`
/// dans un seul buffer RX et rapporte la taille par segment via le cmsg
/// `UDP_GRO`. Sans cette dé-segmentation, le super-datagramme entier est passé
/// tel quel à `quiche::recv` qui le mis-parse comme UN paquet et jette
/// silencieusement les N-1 segments suivants (cf. SPEC §0 verdict (C)).
///
/// Tous les segments partagent `from`/`to` (même 4-tuple coalescé). Chaque
/// segment est un datagramme UDP d'origine (qui peut porter des paquets QUIC
/// coalescés — quiche gère la coalescence intra-datagramme en interne). Le
/// dernier segment peut être plus court (`total_len % seg`).
///
/// Retourne le nombre de datagrammes logiques routés (= N) — utile aux
/// assertions de test ; les sites serveur l'ignorent.
pub fn route_rx_gro(
    state: &mut QuicShardState,
    data: &mut [u8],
    segment_size: Option<u16>,
    from: SocketAddr,
    to: SocketAddr,
) -> usize {
    let seg = gro_chunk_len(data.len(), segment_size);
    let mut routed = 0usize;
    for chunk in data.chunks_mut(seg) {
        // `route_rx_packet` écrit en place (decrypt quiche) ; `chunks_mut` cède
        // des sous-tranches mutables disjointes du même slot emprunté — aucune
        // alloc, aucune libération de slot supplémentaire (le `Slot<Borrowed>`
        // couvre tout l'agrégat).
        let _ = route_rx_packet(state, chunk, from, to);
        routed += 1;
    }
    routed
}
