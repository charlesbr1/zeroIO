//! Handshake TLS et applicatif pour les connexions QUIC et WebTransport.

use arrayvec::ArrayVec;

use crate::charting_wire::ipc_protocol::{
    self, capabilities, HandshakeData, HANDSHAKE_LEN, PROTOCOL_VERSION,
};

use crate::base::{AppConn, AppEvent, ConnId, DirtyMark, DirtyQueue, RawQuicState};
use crate::protocols::webtransport;

use super::state::{
    emit_event, mark_dirty, ConnPhase, QuicConn, APP_HANDSHAKE_TIMEOUT_NS,
    FIRST_SERVER_UNI_STREAM_ID, MAX_WT_APP_HANDSHAKE_BUF,
};

/// Traite le handshake applicatif pour une connexion en phase AppHandshake.
///
/// Chaque transition vers `Closing` est suivie d'un `mark_dirty` pour garantir que
/// le CONNECTION_CLOSE sera flushé par `flush_tx` au prochain tick.
pub(super) fn process_app_handshake(
    qc: &mut QuicConn,
    conn_id: ConnId,
    now_ns: u64,
    events: &mut Vec<AppEvent>,
    dirty_queue: &mut DirtyQueue,
    dirty_mark: &mut DirtyMark,
) {
    let ConnPhase::AppHandshake {
        ref mut buf,
        ref mut received,
        ref mut stream_id,
        deadline_ns,
    } = qc.phase
    else {
        return;
    };

    // Chercher un stream lisible — au plus quelques streams pendant le handshake
    let readable: ArrayVec<u64, 8> = qc.conn.readable().take(8).collect();
    for sid in readable {
        if stream_id.is_none() {
            *stream_id = Some(sid);
        }
        if Some(sid) != *stream_id {
            continue;
        }

        let remaining = HANDSHAKE_LEN - *received;
        if remaining == 0 {
            break;
        }
        match qc.conn.stream_recv(sid, &mut buf[*received..HANDSHAKE_LEN]) {
            Ok((n, fin)) => {
                *received += n;
                // Stream fermé avant d'avoir reçu les 10 octets — handshake incomplet
                if fin && *received < HANDSHAKE_LEN {
                    qc.conn.close(true, 1, b"incomplete handshake").ok();
                    qc.phase = ConnPhase::Closing;
                    mark_dirty(dirty_queue, dirty_mark, conn_id);
                    return;
                }
            }
            Err(quiche::Error::Done) => break,
            Err(_) => {
                qc.conn.close(true, 1, b"handshake read error").ok();
                qc.phase = ConnPhase::Closing;
                mark_dirty(dirty_queue, dirty_mark, conn_id);
                return;
            }
        }
    }

    // Handshake complet ?
    if *received == HANDSHAKE_LEN {
        let hs_buf: [u8; HANDSHAKE_LEN] = *buf;
        let hs_stream = stream_id.unwrap_or(0);

        match ipc_protocol::decode_handshake_binary(&hs_buf) {
            Some(hs) if hs.protocol_version == PROTOCOL_VERSION => {
                let server_caps = capabilities::CANDLE_STREAM
                    | capabilities::ALERTS
                    | capabilities::PATTERNS
                    | capabilities::DATAGRAM_DELIVERY;
                let response = HandshakeData {
                    protocol_version: PROTOCOL_VERSION,
                    capabilities: server_caps,
                    user_id: hs.user_id,
                };
                let resp_buf = ipc_protocol::encode_handshake_binary(&response);
                let _ = qc.conn.stream_send(hs_stream, &resp_buf, true);

                qc.phase = ConnPhase::Established;

                // Ouvrir le stream uni-directionnel serveur→client pour le push critique
                let critical_sid = FIRST_SERVER_UNI_STREAM_ID;
                let _ = qc.conn.stream_send(critical_sid, &[], false);
                qc.critical_stream_id = Some(critical_sid);

                qc.entry.app = AppConn::RawQuic(RawQuicState {
                    critical_stream_open: true,
                });
                mark_dirty(dirty_queue, dirty_mark, conn_id);
                emit_event(
                    events,
                    AppEvent::Connected {
                        conn_id,
                        client_id: None,
                        user_id: hs.user_id,
                        app: qc.entry.app,
                    },
                );
            }
            Some(_) => {
                qc.conn.close(true, 1, b"unsupported protocol version").ok();
                qc.phase = ConnPhase::Closing;
                mark_dirty(dirty_queue, dirty_mark, conn_id);
            }
            None => {
                qc.conn.close(true, 1, b"invalid handshake").ok();
                qc.phase = ConnPhase::Closing;
                mark_dirty(dirty_queue, dirty_mark, conn_id);
            }
        }
        return;
    }

    // Timeout ?
    if now_ns > deadline_ns {
        qc.conn.close(true, 2, b"handshake timeout").ok();
        qc.phase = ConnPhase::Closing;
        mark_dirty(dirty_queue, dirty_mark, conn_id);
    }
}

/// Traite la phase H3Handshake : polle h3 pour le CONNECT WT, valide, accepte ou rejette.
///
/// `#[allow(clippy::too_many_arguments)]` justifié : 9 paramètres mappent l'état
/// distinct du h3-handshake — connection (`qc` + `conn_id`), timing
/// (`now_ns` + `deadline_ns`), nego ALPN/origin (`allowed_origins`), réponses
/// WebTransport partagées (`responses`), event/dirty dispatching (`events` +
/// `dirty_queue` + `dirty_mark`), et scratch QPACK (`qpack_buf`). Chaque
/// argument a une ownership / lifetime distincte ; refactor en context struct
/// ajoute une couche d'indirection pour 1 call-site interne (process_tick),
/// sans réduction sémantique. Pattern miroir de
/// `prepare_tx_slot_fields` (udp.rs:2541-2559).
#[allow(clippy::too_many_arguments)]
pub(super) fn process_h3_handshake(
    qc: &mut QuicConn,
    conn_id: ConnId,
    now_ns: u64,
    deadline_ns: u64,
    allowed_origins: &[Vec<u8>],
    responses: &webtransport::H3Responses,
    events: &mut Vec<AppEvent>,
    dirty_queue: &mut DirtyQueue,
    dirty_mark: &mut DirtyMark,
    qpack_buf: &mut [u8],
) {
    let Some(ref mut wt) = qc.wt else { return };

    match webtransport::poll_for_connect(
        &mut wt.h3,
        &mut qc.conn,
        allowed_origins,
        responses,
        qpack_buf,
    ) {
        Ok(webtransport::ConnectResult::Accepted(stream_id)) => {
            // CONNECT WT valide — cacher dgram_enabled (figé après SETTINGS)
            let dgram_ok = wt.h3.dgram_enabled_by_peer(&qc.conn);
            wt.dgram_enabled = dgram_ok;
            if !dgram_ok {
                qc.conn.close(true, 1, b"h3 datagrams required").ok();
                qc.phase = ConnPhase::Closing;
                mark_dirty(dirty_queue, dirty_mark, conn_id);
            } else if webtransport::accept_connect(
                &mut wt.h3,
                &mut qc.conn,
                stream_id,
                responses,
                qpack_buf,
            )
            .is_ok()
            {
                wt.session_stream_id = Some(stream_id);
                wt.session_ready = true;
                // Arrêter de recevoir des données sur le CONNECT stream body.
                // Sans cela, le client pourrait écrire des capsules indéfiniment et
                // quiche bufferiserait jusqu'à 1MB (flow control) de données non lues.
                let _ = qc
                    .conn
                    .stream_shutdown(stream_id, quiche::Shutdown::Read, 0);
                // Transitionner vers WtAppHandshake — attente du handshake applicatif
                // sur le premier WT bi-stream (session_id varint + 10B handshake).
                qc.phase = ConnPhase::WtAppHandshake {
                    buf: [0u8; MAX_WT_APP_HANDSHAKE_BUF],
                    received: 0,
                    stream_id: None,
                    session_id_len: None,
                    fin_received: false,
                    deadline_ns: now_ns + APP_HANDSHAKE_TIMEOUT_NS,
                };
                emit_event(events, AppEvent::SessionReady { conn_id });
                mark_dirty(dirty_queue, dirty_mark, conn_id);
            } else {
                // send_response a échoué
                qc.conn.close(true, 1, b"h3 accept failed").ok();
                qc.phase = ConnPhase::Closing;
                mark_dirty(dirty_queue, dirty_mark, conn_id);
            }
        }
        Ok(webtransport::ConnectResult::OriginRejected(stream_id)) => {
            // Chemin erreur — zero-alloc via send_response_with_buf, fallback
            // vers l'API allouante si BufferTooShort (headers > 4 KB, n'arrive
            // jamais pour :status 403).
            if let Err(quiche::h3::Error::BufferTooShort) = wt.h3.send_response_with_buf(
                &mut qc.conn,
                stream_id,
                &responses.reject_403,
                true,
                qpack_buf,
            ) {
                // NOTE: heap alloc — fallback pour headers > 4 KB.
                let _ = wt
                    .h3
                    .send_response(&mut qc.conn, stream_id, &responses.reject_403, true);
            }
            qc.conn.close(true, 1, b"origin rejected").ok();
            qc.phase = ConnPhase::Closing;
            mark_dirty(dirty_queue, dirty_mark, conn_id);
        }
        Ok(webtransport::ConnectResult::Pending) => {
            if now_ns > deadline_ns {
                qc.conn.close(true, 2, b"h3 connect timeout").ok();
                qc.phase = ConnPhase::Closing;
                mark_dirty(dirty_queue, dirty_mark, conn_id);
            }
        }
        Err(_) => {
            close_wt_connection(qc, 1, b"h3 error");
            mark_dirty(dirty_queue, dirty_mark, conn_id);
        }
    }
}

/// Ferme proprement une connexion WT : envoie la capsule CLOSE, puis conn.close().
pub(super) fn close_wt_connection(qc: &mut QuicConn, app_error: u64, reason: &[u8]) {
    // Capsule best-effort — si stream_send échoue, on ferme quand même.
    // Le error_code dans la capsule est tronqué à u32 (spec WT), le reason est
    // transmis tel quel (tronqué à 128B dans send_close_session_capsule).
    if let Some(ref wt) = qc.wt {
        if let Some(connect_sid) = wt.session_stream_id {
            webtransport::send_close_session_capsule(
                &mut qc.conn,
                connect_sid,
                app_error as u32,
                reason,
            );
        }
    }
    qc.conn.close(true, app_error, reason).ok();
    qc.phase = ConnPhase::Closing;
}

/// Traite le handshake applicatif WT : [varint session_id][10B handshake] sur le
/// premier WT bi-stream. Similaire à `process_app_handshake` du raw QUIC, avec le
/// parsing du session_id prefix en plus.
///
/// Après le CONNECT 200, on ne rappelle PLUS `h3::poll()` — les WT bi-streams sont
/// traités comme des streams QUIC bruts (cf. blocage critique documenté dans le plan 6.3).
pub(super) fn process_wt_app_handshake(
    qc: &mut QuicConn,
    conn_id: ConnId,
    now_ns: u64,
    events: &mut Vec<AppEvent>,
    dirty_queue: &mut DirtyQueue,
    dirty_mark: &mut DirtyMark,
) {
    let ConnPhase::WtAppHandshake {
        ref mut buf,
        ref mut received,
        ref mut stream_id,
        ref mut session_id_len,
        ref mut fin_received,
        deadline_ns,
    } = qc.phase
    else {
        return;
    };

    // Extraire session_stream_id comme u64 (Copy) pour libérer le borrow de qc.wt.
    let wt_session_sid = qc.wt.as_ref().and_then(|wt| wt.session_stream_id);
    if qc.wt.is_none() {
        // Pas de WT state → phase incohérente, fermer
        qc.conn.close(true, 1, b"no wt state").ok();
        qc.phase = ConnPhase::Closing;
        mark_dirty(dirty_queue, dirty_mark, conn_id);
        return;
    }

    // NE PAS appeler h3::poll() — blocage critique documenté dans le plan 6.3.
    // Après le CONNECT 200, on travaille directement au niveau QUIC.

    // 1. Chercher un stream lisible (WT bi-stream avec session_id prefix)
    let readable: ArrayVec<u64, 8> = qc.conn.readable().take(8).collect();
    for sid in readable {
        if sid % 4 != 0 {
            continue;
        }
        if Some(sid) == wt_session_sid {
            continue;
        }

        if stream_id.is_none() {
            *stream_id = Some(sid);
        }
        if Some(sid) != *stream_id {
            continue;
        }

        // 2. Lire dans le buffer d'accumulation
        let remaining = MAX_WT_APP_HANDSHAKE_BUF - *received;
        if remaining == 0 {
            break;
        }
        match qc
            .conn
            .stream_recv(sid, &mut buf[*received..MAX_WT_APP_HANDSHAKE_BUF])
        {
            Ok((n, fin)) => {
                *received += n;
                if fin {
                    *fin_received = true;
                }
            }
            Err(quiche::Error::Done) => break,
            Err(_) => {
                close_wt_connection(qc, 1, b"stream error");
                mark_dirty(dirty_queue, dirty_mark, conn_id);
                return;
            }
        }
    }

    // 3. Essayer de décoder le session_id si pas encore fait
    if session_id_len.is_none() && *received > 0 {
        match webtransport::validate_bistream_session_id(
            &buf[..*received],
            wt_session_sid.unwrap_or(u64::MAX),
        ) {
            webtransport::SessionIdCheck::Valid(len) => {
                *session_id_len = Some(len);
            }
            webtransport::SessionIdCheck::Mismatch => {
                close_wt_connection(qc, 1, b"invalid wt session id");
                mark_dirty(dirty_queue, dirty_mark, conn_id);
                return;
            }
            webtransport::SessionIdCheck::Incomplete => {
                // Pas assez d'octets — attendre plus de données
            }
        }
    }

    // 4. Si session_id décodé, vérifier si le handshake est complet
    if let Some(sid_len) = *session_id_len {
        let handshake_start = sid_len;
        let handshake_received = received.saturating_sub(handshake_start);
        if handshake_received >= HANDSHAKE_LEN {
            let hs_buf = &buf[handshake_start..handshake_start + HANDSHAKE_LEN];

            match ipc_protocol::decode_handshake_binary(hs_buf) {
                Some(hs) if hs.protocol_version == PROTOCOL_VERSION => {
                    // Réponse serveur : 10 octets bruts (PAS de session_id prefix
                    // côté serveur — seul l'initiateur préfixe).
                    let server_caps = capabilities::CANDLE_STREAM
                        | capabilities::ALERTS
                        | capabilities::PATTERNS
                        | capabilities::DATAGRAM_DELIVERY;
                    let resp_buf = ipc_protocol::encode_handshake_binary(&HandshakeData {
                        protocol_version: PROTOCOL_VERSION,
                        capabilities: server_caps,
                        user_id: hs.user_id,
                    });
                    let hs_stream = stream_id.unwrap_or(0);
                    let _ = qc.conn.stream_send(hs_stream, &resp_buf, true);

                    // Ouvrir le push critique uni-stream WT.
                    let mut critical_sid = None;
                    let mut probe_id = FIRST_SERVER_UNI_STREAM_ID;
                    for _ in 0..64 {
                        match qc.conn.stream_capacity(probe_id) {
                            Err(quiche::Error::InvalidStreamState(_)) => {
                                critical_sid = Some(probe_id);
                                break;
                            }
                            _ => probe_id += 4,
                        }
                    }
                    if let Some(csid) = critical_sid {
                        let mut prefix_buf = [0u8; 16];
                        if let Some(prefix_len) = webtransport::encode_wt_uni_prefix(
                            wt_session_sid.unwrap_or(0),
                            &mut prefix_buf,
                        ) {
                            qc.critical_stream_id = Some(csid);
                            qc.critical_pending.clear();
                            qc.critical_pending
                                .extend_from_slice(&prefix_buf[..prefix_len]);
                            qc.critical_pending_offset = 0;
                        }
                        qc.next_server_uni_id = csid + 4;
                    } else {
                        qc.next_server_uni_id = probe_id;
                    }

                    qc.entry.app = AppConn::WebTransport(crate::base::WebTransportSessionState {
                        session_established: true,
                    });
                    qc.phase = ConnPhase::WtSessionReady;
                    mark_dirty(dirty_queue, dirty_mark, conn_id);
                    emit_event(
                        events,
                        AppEvent::Connected {
                            conn_id,
                            client_id: None,
                            user_id: hs.user_id,
                            app: qc.entry.app,
                        },
                    );
                    return;
                }
                Some(_) => {
                    close_wt_connection(qc, 1, b"bad version");
                    mark_dirty(dirty_queue, dirty_mark, conn_id);
                    return;
                }
                None => {
                    close_wt_connection(qc, 1, b"invalid handshake");
                    mark_dirty(dirty_queue, dirty_mark, conn_id);
                    return;
                }
            }
        }
    }

    // 5. Fin prématuré : stream fermé mais handshake incomplet
    if *fin_received {
        close_wt_connection(qc, 1, b"incomplete wt handshake");
        mark_dirty(dirty_queue, dirty_mark, conn_id);
        return;
    }

    // 6. Timeout
    if now_ns > deadline_ns {
        close_wt_connection(qc, 2, b"wt handshake timeout");
        mark_dirty(dirty_queue, dirty_mark, conn_id);
    }
}
