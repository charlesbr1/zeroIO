//! Envoi et réception de datagrammes QUIC et WebTransport.

use std::sync::Arc;

use crate::charting_wire::ipc_protocol::DATAGRAM_HEADER_SIZE;

use crate::base::{AppEvent, ConnId, PayloadLease, TieredPayloadPool};
use crate::protocols::webtransport;

use super::state::{emit_event, mark_dirty, ConnPhase, QuicConn, QuicShardState};

/// Envoie un datagramme vers un client (raw QUIC ou WT).
///
/// Raw QUIC : `[1B msg_type][payload]`.
/// WT : `[varint flow_id][1B msg_type][payload]` (encapsulation RFC draft-ietf-webtrans-http3).
pub fn write_datagram(
    state: &mut QuicShardState,
    conn_id: ConnId,
    msg_type: u8,
    payload: &[u8],
) -> bool {
    let slab_key = conn_id.0 as usize;
    let Some(qc) = state.conns.get_mut(slab_key) else {
        return false;
    };
    if !matches!(qc.phase, ConnPhase::Established | ConnPhase::WtSessionReady) {
        return false;
    }

    state.frame_buf.clear();

    if let Some(ref wt) = qc.wt {
        // Chemin WT : [varint flow_id][msg_type][payload]
        if !wt.dgram_enabled {
            return false;
        }
        let Some(session_sid) = wt.session_stream_id else {
            return false;
        };
        let mut varint_buf = [0u8; 8];
        let vlen = webtransport::encode_varint(
            webtransport::session_flow_id(session_sid),
            &mut varint_buf,
        );
        state.frame_buf.extend_from_slice(&varint_buf[..vlen]);
        state.frame_buf.push(msg_type);
        state.frame_buf.extend_from_slice(payload);
    } else {
        // Chemin raw QUIC : [msg_type][payload]
        state.frame_buf.push(msg_type);
        state.frame_buf.extend_from_slice(payload);
    }

    match qc.conn.dgram_send(&state.frame_buf) {
        Ok(()) => {
            mark_dirty(&mut state.dirty_queue, &mut state.dirty_mark, conn_id);
            true
        }
        Err(_) => false,
    }
}

/// Drainer les datagrammes WT entrants (refactorisé depuis le WtSessionReady arm).
pub(super) fn drain_wt_datagrams(
    qc: &mut QuicConn,
    conn_id: ConnId,
    events: &mut Vec<AppEvent>,
    pools: &Arc<TieredPayloadPool>,
) {
    // Extraire session_stream_id et session_ready comme Copy pour ne pas
    // garder un borrow de qc.wt pendant qc.conn.dgram_recv.
    let (session_sid, session_ready) = match qc.wt.as_ref() {
        Some(wt) => (wt.session_stream_id, wt.session_ready),
        None => return,
    };
    // as_ref() borrow libéré ici — session_sid: Option<u64>, session_ready: bool

    if !session_ready {
        return;
    }
    let Some(sid) = session_sid else { return };
    let expected_flow_id = webtransport::session_flow_id(sid);

    // Drain borrowed (zero-copy via BorrowedRecvScope — clear automatique au Drop)
    {
        let mut scope = super::borrowed::BorrowedRecvScope::new(&mut qc.conn);
        while let Ok(data) = scope.recv_next() {
            if let Some((flow_id, payload)) = webtransport::decode_wt_datagram(data) {
                if flow_id == expected_flow_id && payload.len() >= DATAGRAM_HEADER_SIZE {
                    if events.len() >= events.capacity() {
                        break;
                    }
                    let len = data.len();
                    let flow_id_len = len - payload.len();
                    let msg_type = payload[0];
                    let dgram_hint = pools.small_config().slot_size;
                    let Ok(mut slot) = pools.try_checkout(dgram_hint) else {
                        break;
                    };
                    let copy_len = len.min(slot.as_mut_slice().len());
                    slot.as_mut_slice()[..copy_len].copy_from_slice(&data[..copy_len]);
                    let lease = slot.commit(copy_len);
                    // Longueur utile = octets copiés - flow_id - msg_type.
                    // Utilise copy_len (pas payload.len()) pour refléter la
                    // troncature éventuelle si le slot < datagramme.
                    let header_len = flow_id_len + DATAGRAM_HEADER_SIZE;
                    let usable = copy_len.saturating_sub(header_len);
                    emit_event(
                        events,
                        AppEvent::DatagramFrame {
                            conn_id,
                            msg_type,
                            payload: PayloadLease {
                                offset: header_len as u32,
                                len: usable as u32,
                                ..lease
                            },
                        },
                    );
                }
            }
        }
    } // ← scope drop : dgram_clear_recv_borrowed() automatique

    // Drain owned résiduel (datagrams arrivés avant dgram_recv_set_borrowed)
    {
        let dgram_hint = pools.small_config().slot_size;
        loop {
            let Ok(mut slot) = pools.try_checkout(dgram_hint) else {
                let mut drain_buf = [0u8; 1500];
                while qc.conn.dgram_recv(&mut drain_buf).is_ok() {}
                break;
            };
            match qc.conn.dgram_recv(slot.as_mut_slice()) {
                Ok(len) => {
                    if let Some((flow_id, payload)) =
                        webtransport::decode_wt_datagram(&slot.as_mut_slice()[..len])
                    {
                        if flow_id == expected_flow_id && payload.len() >= DATAGRAM_HEADER_SIZE {
                            if events.len() >= events.capacity() {
                                break;
                            }
                            let flow_id_len = len - payload.len();
                            let payload_len = payload.len();
                            let msg_type = payload[0];
                            let lease = slot.commit(len);
                            let header_len = flow_id_len + DATAGRAM_HEADER_SIZE;
                            emit_event(
                                events,
                                AppEvent::DatagramFrame {
                                    conn_id,
                                    msg_type,
                                    payload: PayloadLease {
                                        offset: header_len as u32,
                                        len: (payload_len - DATAGRAM_HEADER_SIZE) as u32,
                                        ..lease
                                    },
                                },
                            );
                        }
                    }
                }
                Err(quiche::Error::Done) => break,
                Err(_) => break,
            }
        }
    }
}

/// Drain les datagrammes raw QUIC (Established arm de process_dirty).
/// Borrowed recv path + owned résiduel.
pub(super) fn drain_raw_datagrams(
    qc: &mut QuicConn,
    conn_id: ConnId,
    events: &mut Vec<AppEvent>,
    pools: &Arc<TieredPayloadPool>,
) {
    // 3a. Drain borrowed (zero-copy via BorrowedRecvScope — clear automatique au Drop)
    {
        let mut scope = super::borrowed::BorrowedRecvScope::new(&mut qc.conn);
        while let Ok(data) = scope.recv_next() {
            if data.len() < DATAGRAM_HEADER_SIZE {
                continue;
            }
            if events.len() >= events.capacity() {
                break;
            }
            let len = data.len();
            let msg_type = data[0];
            let dgram_hint = pools.small_config().slot_size;
            let Ok(mut slot) = pools.try_checkout(dgram_hint) else {
                break;
            };
            let copy_len = len.min(slot.as_mut_slice().len());
            slot.as_mut_slice()[..copy_len].copy_from_slice(&data[..copy_len]);
            let lease = slot.commit(copy_len);
            let payload = PayloadLease {
                offset: DATAGRAM_HEADER_SIZE as u32,
                len: (copy_len - DATAGRAM_HEADER_SIZE) as u32,
                ..lease
            };
            emit_event(
                events,
                AppEvent::DatagramFrame {
                    conn_id,
                    msg_type,
                    payload,
                },
            );
        }
    } // ← scope drop : dgram_clear_recv_borrowed() automatique

    // 3b. Drain owned résiduel (datagrams arrivés avant dgram_recv_set_borrowed)
    {
        let dgram_hint = pools.small_config().slot_size;
        loop {
            let Ok(mut slot) = pools.try_checkout(dgram_hint) else {
                // Pool saturée — drainer les datagrammes restants sans traiter
                let mut drain_buf = [0u8; 1500];
                while qc.conn.dgram_recv(&mut drain_buf).is_ok() {}
                break;
            };
            match qc.conn.dgram_recv(slot.as_mut_slice()) {
                Ok(len) if len >= DATAGRAM_HEADER_SIZE => {
                    if events.len() >= events.capacity() {
                        break;
                    }
                    let msg_type = slot.as_mut_slice()[0];
                    let lease = slot.commit(len);
                    let payload = PayloadLease {
                        offset: DATAGRAM_HEADER_SIZE as u32,
                        len: (len - DATAGRAM_HEADER_SIZE) as u32,
                        ..lease
                    };
                    emit_event(
                        events,
                        AppEvent::DatagramFrame {
                            conn_id,
                            msg_type,
                            payload,
                        },
                    );
                }
                Ok(_) => {}
                Err(quiche::Error::Done) => break,
                Err(_) => break,
            }
        }
    }
}
