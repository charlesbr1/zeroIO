//! Traitement des bi-streams QUIC et WebTransport.
//!
//! Lecture incrémentale des trames (header + payload), dispatch des requêtes,
//! écriture des réponses bi-stream, et envoi one-shot sur uni-streams.

use std::sync::Arc;

use arrayvec::ArrayVec;

use crate::charting_wire::ipc_protocol::{self, FRAME_HEADER_LEN};

use crate::base::{AppEvent, ConnId, PayloadLease, PoolError, TieredPayloadPool};
use crate::protocols::webtransport;

use super::driver::{QuicheBuf, QUICHE_PREFIX_CAPACITY};
use super::state::{
    compress_payload, emit_event, mark_dirty, BiStreamReadPhase, ConnPhase, PayloadBuf, QuicConn,
    QuicShardState, MAX_READABLE_PER_TICK,
};

/// Traite les bi-streams entrants : enregistrement, limites, lecture de trames.
pub(super) fn process_bistreams(
    qc: &mut QuicConn,
    conn_id: ConnId,
    events: &mut Vec<AppEvent>,
    global_active: &mut u32,
    max_per_conn: u16,
    max_global: u32,
    pools: &Arc<TieredPayloadPool>,
) {
    // Collecter les streams lisibles (client-initiated bidi = sid % 4 == 0)
    let readable: ArrayVec<u64, MAX_READABLE_PER_TICK> =
        qc.conn.readable().take(MAX_READABLE_PER_TICK).collect();

    for sid in readable {
        if sid % 4 != 0 {
            continue;
        }
        // Le stream 0 est le handshake applicatif — déjà consommé et fermé.
        if sid == 0 {
            continue;
        }

        // Nouveau bi-stream ?
        if !qc.bistream_reads.contains(sid) {
            if max_per_conn > 0 && qc.active_bistreams >= max_per_conn {
                send_stream_error(qc, sid, ipc_protocol::IpcErrorCode::ClientStreamLimit);
                continue;
            }
            if max_global > 0 && *global_active >= max_global {
                send_stream_error(qc, sid, ipc_protocol::IpcErrorCode::GlobalDispatchLimit);
                continue;
            }
            qc.active_bistreams = qc.active_bistreams.saturating_add(1);
            *global_active = global_active.saturating_add(1);
            if !qc.bistream_reads.insert(
                sid,
                BiStreamReadPhase::Header {
                    buf: [0u8; FRAME_HEADER_LEN],
                    received: 0,
                },
            ) {
                // Capacité BiStreamReadMap dépassée — rejeter le stream
                send_stream_error(qc, sid, ipc_protocol::IpcErrorCode::ClientStreamLimit);
                qc.active_bistreams = qc.active_bistreams.saturating_sub(1);
                *global_active = global_active.saturating_sub(1);
                continue;
            }
        }

        process_bistream_read(qc, sid, conn_id, events, global_active, pools);
    }
}

/// Lit les données d'un bi-stream et émet AppEvent::RequestFrame quand la trame est complète.
pub(super) fn process_bistream_read(
    qc: &mut QuicConn,
    stream_id: u64,
    conn_id: ConnId,
    events: &mut Vec<AppEvent>,
    global_active: &mut u32,
    pools: &Arc<TieredPayloadPool>,
) {
    // Boucle pour enchaîner Header→Payload dans le même appel.
    for _ in 0..2 {
        let Some(phase) = qc.bistream_reads.get_mut(stream_id) else {
            return;
        };

        match phase {
            BiStreamReadPhase::Header { buf, received } => {
                match qc.conn.stream_recv(stream_id, &mut buf[*received..]) {
                    Ok((n, fin)) => {
                        *received += n;
                        if fin && *received < FRAME_HEADER_LEN {
                            cleanup_bistream(qc, stream_id, global_active);
                            return;
                        }
                        if *received >= FRAME_HEADER_LEN {
                            if let Some(header) = ipc_protocol::decode_frame_header_binary(buf) {
                                if header.payload_len == 0 {
                                    emit_event(
                                        events,
                                        AppEvent::RequestFrame {
                                            conn_id,
                                            stream_id,
                                            msg_type: header.msg_type,
                                            payload: PayloadLease {
                                                slot: 0,
                                                offset: 0,
                                                len: 0,
                                                generation: 0,
                                            },
                                        },
                                    );
                                    cleanup_bistream(qc, stream_id, global_active);
                                    return;
                                }
                                let payload_buf = match pools.try_checkout(header.payload_len) {
                                    Ok(slot) => PayloadBuf::Pool(slot),
                                    Err(PoolError::PayloadTooLarge { .. }) => {
                                        // NOTE: heap alloc — payload > 256KB, rare.
                                        PayloadBuf::Vec(vec![0u8; header.payload_len])
                                    }
                                    Err(PoolError::Exhausted) => {
                                        send_stream_error(
                                            qc,
                                            stream_id,
                                            ipc_protocol::IpcErrorCode::GlobalDispatchLimit,
                                        );
                                        cleanup_bistream(qc, stream_id, global_active);
                                        return;
                                    }
                                    Err(_) => {
                                        cleanup_bistream(qc, stream_id, global_active);
                                        return;
                                    }
                                };
                                *phase = BiStreamReadPhase::Payload {
                                    header,
                                    buf: payload_buf,
                                    received: 0,
                                };
                                continue;
                            }
                            send_stream_error(
                                qc,
                                stream_id,
                                ipc_protocol::IpcErrorCode::InvalidPayload,
                            );
                            cleanup_bistream(qc, stream_id, global_active);
                            return;
                        }
                    }
                    Err(quiche::Error::Done) => {}
                    Err(_) => {
                        cleanup_bistream(qc, stream_id, global_active);
                    }
                }
                return;
            }
            BiStreamReadPhase::Payload {
                header,
                buf,
                received,
            } => {
                let remaining = header.payload_len - *received;
                match qc.conn.stream_recv(
                    stream_id,
                    &mut buf.as_mut_slice()[*received..*received + remaining],
                ) {
                    Ok((n, fin)) => {
                        *received += n;
                        if fin && *received < header.payload_len {
                            cleanup_bistream(qc, stream_id, global_active);
                            return;
                        }
                        if *received >= header.payload_len {
                            let completed = std::mem::replace(
                                phase,
                                BiStreamReadPhase::Header {
                                    buf: [0u8; FRAME_HEADER_LEN],
                                    received: 0,
                                },
                            );
                            if let BiStreamReadPhase::Payload {
                                header: h,
                                buf: payload_buf,
                                received: n,
                            } = completed
                            {
                                if events.len() >= events.capacity() {
                                    cleanup_bistream(qc, stream_id, global_active);
                                    return;
                                }
                                let lease = payload_buf.commit(n, pools);
                                if let Some(lease) = lease {
                                    emit_event(
                                        events,
                                        AppEvent::RequestFrame {
                                            conn_id,
                                            stream_id,
                                            msg_type: h.msg_type,
                                            payload: lease,
                                        },
                                    );
                                }
                            }
                            cleanup_bistream(qc, stream_id, global_active);
                            return;
                        }
                    }
                    Err(quiche::Error::Done) => {}
                    Err(_) => {
                        cleanup_bistream(qc, stream_id, global_active);
                    }
                }
                return;
            }
            // WtSessionId est géré par process_wt_bistream_read, jamais par le chemin raw.
            BiStreamReadPhase::WtSessionId { .. } => return,
        }
    }
}

/// Traite les bi-streams WT entrants : session_id prefix + dispatch applicatif.
pub(super) fn process_wt_bistreams(
    qc: &mut QuicConn,
    conn_id: ConnId,
    events: &mut Vec<AppEvent>,
    global_active: &mut u32,
    max_per_conn: u16,
    max_global: u32,
    pools: &Arc<TieredPayloadPool>,
) {
    let session_sid = match qc.wt.as_ref().and_then(|wt| wt.session_stream_id) {
        Some(sid) => sid,
        None => return,
    };

    let readable: ArrayVec<u64, MAX_READABLE_PER_TICK> =
        qc.conn.readable().take(MAX_READABLE_PER_TICK).collect();

    for sid in readable {
        // Filtrage : uniquement les bi-streams client-initiated
        if sid % 4 != 0 {
            continue;
        }

        // Ignorer le CONNECT stream (session_stream_id = stream 0 en pratique).
        if sid == 0 || sid == session_sid {
            continue;
        }
        // Le stream 4 est le handshake bi-stream (premier client-initiated bidi après
        // le CONNECT sur stream 0). Ce stream a été consommé et fermé avec fin=true
        // des deux côtés pendant la phase WtAppHandshake — filtrage défensif.
        if sid == 4 {
            continue;
        }

        if !qc.bistream_reads.contains(sid) {
            if max_per_conn > 0 && qc.active_bistreams >= max_per_conn {
                send_stream_error(qc, sid, ipc_protocol::IpcErrorCode::ClientStreamLimit);
                continue;
            }
            if max_global > 0 && *global_active >= max_global {
                send_stream_error(qc, sid, ipc_protocol::IpcErrorCode::GlobalDispatchLimit);
                continue;
            }
            qc.active_bistreams = qc.active_bistreams.saturating_add(1);
            *global_active = global_active.saturating_add(1);
            if !qc.bistream_reads.insert(
                sid,
                BiStreamReadPhase::WtSessionId {
                    buf: [0u8; 16],
                    received: 0,
                },
            ) {
                send_stream_error(qc, sid, ipc_protocol::IpcErrorCode::ClientStreamLimit);
                qc.active_bistreams = qc.active_bistreams.saturating_sub(1);
                *global_active = global_active.saturating_sub(1);
                continue;
            }
        }

        let delegate_to_raw =
            process_wt_bistream_read(qc, sid, conn_id, events, global_active, session_sid, pools);
        if delegate_to_raw {
            process_bistream_read(qc, sid, conn_id, events, global_active, pools);
        }
    }
}

/// Traite un bi-stream WT en phase WtSessionId ou délègue au chemin raw QUIC.
///
/// Retourne `true` si le stream est en phase Header/Payload (= déléguer à
/// `process_bistream_read`).
fn process_wt_bistream_read(
    qc: &mut QuicConn,
    stream_id: u64,
    conn_id: ConnId,
    events: &mut Vec<AppEvent>,
    global_active: &mut u32,
    expected_session_id: u64,
    pools: &Arc<TieredPayloadPool>,
) -> bool {
    let Some(phase) = qc.bistream_reads.get_mut(stream_id) else {
        return false;
    };

    match phase {
        BiStreamReadPhase::Header { .. } | BiStreamReadPhase::Payload { .. } => {
            return true;
        }
        BiStreamReadPhase::WtSessionId { buf, received } => {
            match qc.conn.stream_recv(stream_id, &mut buf[*received..]) {
                Ok((n, fin)) => {
                    *received += n;
                    if fin && *received == 0 {
                        cleanup_bistream(qc, stream_id, global_active);
                        return false;
                    }
                    match webtransport::validate_bistream_session_id(
                        &buf[..*received],
                        expected_session_id,
                    ) {
                        webtransport::SessionIdCheck::Valid(varint_len) => {
                            let leftover_start = varint_len;
                            let leftover_end = *received;
                            let leftover_len = leftover_end - leftover_start;

                            if leftover_len >= FRAME_HEADER_LEN {
                                let header_slice =
                                    &buf[leftover_start..leftover_start + FRAME_HEADER_LEN];
                                if let Some(header) =
                                    ipc_protocol::decode_frame_header_binary(header_slice)
                                {
                                    if header.payload_len == 0 {
                                        emit_event(
                                            events,
                                            AppEvent::RequestFrame {
                                                conn_id,
                                                stream_id,
                                                msg_type: header.msg_type,
                                                payload: PayloadLease {
                                                    slot: 0,
                                                    offset: 0,
                                                    len: 0,
                                                    generation: 0,
                                                },
                                            },
                                        );
                                        cleanup_bistream(qc, stream_id, global_active);
                                    } else {
                                        let payload_start = leftover_start + FRAME_HEADER_LEN;
                                        let payload_leftover_len = leftover_end - payload_start;
                                        let copied = payload_leftover_len.min(header.payload_len);
                                        if copied >= header.payload_len {
                                            if events.len() < events.capacity() {
                                                if let Ok(mut slot) =
                                                    pools.try_checkout(header.payload_len)
                                                {
                                                    slot.as_mut_slice()[..copied].copy_from_slice(
                                                        &buf[payload_start..payload_start + copied],
                                                    );
                                                    let lease = slot.commit(copied);
                                                    emit_event(
                                                        events,
                                                        AppEvent::RequestFrame {
                                                            conn_id,
                                                            stream_id,
                                                            msg_type: header.msg_type,
                                                            payload: lease,
                                                        },
                                                    );
                                                }
                                            }
                                            cleanup_bistream(qc, stream_id, global_active);
                                        } else if fin {
                                            cleanup_bistream(qc, stream_id, global_active);
                                        } else {
                                            let payload_buf = match pools
                                                .try_checkout(header.payload_len)
                                            {
                                                Ok(mut slot) => {
                                                    slot.as_mut_slice()[..copied].copy_from_slice(
                                                        &buf[payload_start..payload_start + copied],
                                                    );
                                                    PayloadBuf::Pool(slot)
                                                }
                                                Err(PoolError::PayloadTooLarge { .. }) => {
                                                    // NOTE: heap alloc — payload > 256KB
                                                    let mut v = vec![0u8; header.payload_len];
                                                    v[..copied].copy_from_slice(
                                                        &buf[payload_start..payload_start + copied],
                                                    );
                                                    PayloadBuf::Vec(v)
                                                }
                                                Err(PoolError::Exhausted) => {
                                                    send_stream_error(
                                                        qc,
                                                        stream_id,
                                                        ipc_protocol::IpcErrorCode::GlobalDispatchLimit,
                                                    );
                                                    cleanup_bistream(qc, stream_id, global_active);
                                                    // false : le stream a été nettoyé, pas de
                                                    // délégation à process_bistream_read.
                                                    return false;
                                                }
                                                Err(_) => {
                                                    cleanup_bistream(qc, stream_id, global_active);
                                                    return false;
                                                }
                                            };
                                            *phase = BiStreamReadPhase::Payload {
                                                header,
                                                buf: payload_buf,
                                                received: copied,
                                            };
                                            // Déléguer à process_bistream_read
                                            // pour compléter la lecture Payload.
                                            return true;
                                        }
                                    }
                                } else {
                                    send_stream_error(
                                        qc,
                                        stream_id,
                                        ipc_protocol::IpcErrorCode::InvalidPayload,
                                    );
                                    cleanup_bistream(qc, stream_id, global_active);
                                }
                            } else if fin {
                                cleanup_bistream(qc, stream_id, global_active);
                            } else {
                                let mut header_buf = [0u8; FRAME_HEADER_LEN];
                                header_buf[..leftover_len]
                                    .copy_from_slice(&buf[leftover_start..leftover_end]);
                                *phase = BiStreamReadPhase::Header {
                                    buf: header_buf,
                                    received: leftover_len,
                                };
                                // Déléguer à process_bistream_read
                                // pour compléter la lecture Header.
                                return true;
                            }
                            // Tous les chemins ci-dessus qui appellent cleanup_bistream
                            // n'ont pas de travail à déléguer — ne pas appeler
                            // process_bistream_read.
                            return false;
                        }
                        webtransport::SessionIdCheck::Mismatch => {
                            send_stream_error(
                                qc,
                                stream_id,
                                ipc_protocol::IpcErrorCode::InvalidPayload,
                            );
                            cleanup_bistream(qc, stream_id, global_active);
                            return false;
                        }
                        webtransport::SessionIdCheck::Incomplete => {
                            if fin {
                                cleanup_bistream(qc, stream_id, global_active);
                            }
                        }
                    }
                }
                Err(quiche::Error::Done) => {}
                Err(_) => {
                    cleanup_bistream(qc, stream_id, global_active);
                }
            }
        }
    }
    false
}

/// Écrit une trame de réponse sur un bi-stream existant.
pub fn write_stream_frame(
    state: &mut QuicShardState,
    conn_id: ConnId,
    stream_id: u64,
    msg_type: u8,
    payload: &[u8],
    fin: bool,
) -> bool {
    let slab_key = conn_id.0 as usize;
    let QuicShardState {
        ref mut conns,
        ref mut compress_buf,
        ref mut frame_buf,
        ref mut dirty_queue,
        ref mut dirty_mark,
        ..
    } = *state;

    let Some(qc) = conns.get_mut(slab_key) else {
        return false;
    };
    if !matches!(qc.phase, ConnPhase::Established | ConnPhase::WtSessionReady) {
        return false;
    }

    let (data, flags) = compress_payload(payload, compress_buf);

    let Some(header) = ipc_protocol::encode_frame_header_binary(msg_type, flags, data.len()) else {
        return false;
    };
    frame_buf.clear();
    frame_buf.extend_from_slice(&header);
    frame_buf.extend_from_slice(data);

    match qc.conn.stream_send(stream_id, frame_buf, false) {
        Ok(n) if n == frame_buf.len() => {
            if fin {
                let _ = qc.conn.stream_send(stream_id, &[], true);
            }
            mark_dirty(dirty_queue, dirty_mark, conn_id);
            true
        }
        Ok(_) | Err(quiche::Error::Done) => {
            mark_dirty(dirty_queue, dirty_mark, conn_id);
            false
        }
        Err(_) => false,
    }
}

/// Envoie un payload one-shot sur un nouveau uni-stream serveur→client.
pub fn write_bulk_oneshot(
    state: &mut QuicShardState,
    conn_id: ConnId,
    msg_type: u8,
    payload: &[u8],
) -> bool {
    let slab_key = conn_id.0 as usize;
    let QuicShardState {
        ref mut conns,
        ref mut compress_buf,
        ref mut dirty_queue,
        ref mut dirty_mark,
        ..
    } = *state;

    let Some(qc) = conns.get_mut(slab_key) else {
        return false;
    };
    if !matches!(qc.phase, ConnPhase::Established | ConnPhase::WtSessionReady) {
        return false;
    }

    let stream_id = qc.next_server_uni_id;
    qc.next_server_uni_id += 4;

    let (data, flags) = compress_payload(payload, compress_buf);

    let Some(header) = ipc_protocol::encode_frame_header_binary(msg_type, flags, data.len()) else {
        return false;
    };

    // Préfixe WT pour les uni-streams serveur-initiated
    let mut wt_prefix_len = 0;
    let mut wt_prefix_buf = [0u8; 16];
    if let Some(ref wt) = qc.wt {
        let session_sid = wt.session_stream_id.unwrap_or(0);
        match webtransport::encode_wt_uni_prefix(session_sid, &mut wt_prefix_buf) {
            Some(n) => wt_prefix_len = n,
            None => return false,
        }
    }

    let total = wt_prefix_len + header.len() + data.len();
    let mut inner = super::driver::acquire_zc_buf(QUICHE_PREFIX_CAPACITY + total);
    inner.resize(QUICHE_PREFIX_CAPACITY, 0);
    if wt_prefix_len > 0 {
        inner.extend_from_slice(&wt_prefix_buf[..wt_prefix_len]);
    }
    inner.extend_from_slice(&header);
    inner.extend_from_slice(data);
    let qbuf = QuicheBuf::new_raw(inner, QUICHE_PREFIX_CAPACITY);
    match qc.conn.stream_send_zc(stream_id, qbuf, None, false) {
        Ok((_n, None)) => {
            let _ = qc.conn.stream_send(stream_id, &[], true);
            mark_dirty(dirty_queue, dirty_mark, conn_id);
            true
        }
        Ok((_n, Some(_remaining))) => {
            mark_dirty(dirty_queue, dirty_mark, conn_id);
            false
        }
        Err(quiche::Error::Done) => {
            mark_dirty(dirty_queue, dirty_mark, conn_id);
            false
        }
        Err(_) => false,
    }
}

/// Nettoie un bi-stream terminé ou en erreur, décrémente les compteurs.
pub(super) fn cleanup_bistream(qc: &mut QuicConn, stream_id: u64, global_active: &mut u32) {
    if qc.bistream_reads.remove(stream_id).is_some() {
        qc.active_bistreams = qc.active_bistreams.saturating_sub(1);
        *global_active = global_active.saturating_sub(1);
    }
}

/// Envoie une trame STREAM_ERROR (8B header + 1B code) sur un bi-stream et le ferme.
pub(super) fn send_stream_error(
    qc: &mut QuicConn,
    stream_id: u64,
    code: ipc_protocol::IpcErrorCode,
) {
    if let Some(header) = ipc_protocol::encode_frame_header_binary(ipc_protocol::STREAM_ERROR, 0, 1)
    {
        let mut frame = [0u8; FRAME_HEADER_LEN + 1];
        frame[..FRAME_HEADER_LEN].copy_from_slice(&header);
        frame[FRAME_HEADER_LEN] = code as u8;
        let _ = qc.conn.stream_send(stream_id, &frame, true);
    }
}
