//! Push critique : écriture de trames sur le stream uni-directionnel persistant.

use crate::charting_wire::ipc_protocol::{self, FRAME_HEADER_LEN};

use crate::base::{ConnId, DirtyMark, DirtyQueue};

use super::state::{compress_payload, mark_dirty, ConnPhase, QuicConn, QuicShardState};

/// Écrit une trame (8B header + payload) sur le push stream critique d'une connexion.
///
/// Fonctionne pour les connexions raw QUIC (Established) et WT (WtSessionReady).
/// Pour WT, le préfixe `[0x54][session_id]` est envoyé à l'ouverture du stream
/// via `critical_pending` — les trames écrites ici suivent directement après.
/// Si le payload dépasse `COMPRESSION_THRESHOLD`, il est compressé avec zstd.
/// Si `stream_send` ne peut pas écrire la totalité, le reste est stocké dans
/// `critical_pending` et sera drainé au prochain `process_dirty` tick.
pub fn write_critical_frame(
    state: &mut QuicShardState,
    conn_id: ConnId,
    msg_type: u8,
    payload: &[u8],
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
    let Some(critical_sid) = qc.critical_stream_id else {
        return false;
    };
    if !matches!(qc.phase, ConnPhase::Established | ConnPhase::WtSessionReady) {
        return false;
    }

    // Plafond défensif : si le buffer pending dépasse 256KB, backpressure.
    const CRITICAL_PENDING_CAP: usize = 256 * 1024;

    // Si un write partiel précédent est en attente, on ne peut pas écrire directement
    // sur le stream sans corrompre l'ordre des octets. On append au buffer pending.
    if qc.critical_pending_offset < qc.critical_pending.len() {
        if qc.critical_pending.len() + FRAME_HEADER_LEN + payload.len() > CRITICAL_PENDING_CAP {
            return false;
        }
        let (data, flags) = compress_payload(payload, compress_buf);
        let Some(header) = ipc_protocol::encode_frame_header_binary(msg_type, flags, data.len())
        else {
            return false;
        };
        qc.critical_pending.extend_from_slice(&header);
        qc.critical_pending.extend_from_slice(data);
        mark_dirty(dirty_queue, dirty_mark, conn_id);
        return true;
    }

    let (data, flags) = compress_payload(payload, compress_buf);

    // Encoder la trame complète
    let Some(header) = ipc_protocol::encode_frame_header_binary(msg_type, flags, data.len()) else {
        return false;
    };
    frame_buf.clear();
    frame_buf.extend_from_slice(&header);
    frame_buf.extend_from_slice(data);

    // Écrire sur le push stream
    match qc.conn.stream_send(critical_sid, frame_buf, false) {
        Ok(n) if n == frame_buf.len() => {
            mark_dirty(dirty_queue, dirty_mark, conn_id);
            true
        }
        Ok(n) => {
            // Écriture partielle — stocker le reste
            qc.critical_pending.clear();
            qc.critical_pending.extend_from_slice(&frame_buf[n..]);
            qc.critical_pending_offset = 0;
            mark_dirty(dirty_queue, dirty_mark, conn_id);
            true
        }
        Err(quiche::Error::Done) => {
            qc.critical_pending.clear();
            qc.critical_pending.extend_from_slice(frame_buf);
            qc.critical_pending_offset = 0;
            mark_dirty(dirty_queue, dirty_mark, conn_id);
            true
        }
        Err(_) => false,
    }
}

/// Draine les écritures partielles en attente sur le push stream critique.
pub(super) fn drain_critical_pending(
    qc: &mut QuicConn,
    conn_id: ConnId,
    dirty_queue: &mut DirtyQueue,
    dirty_mark: &mut DirtyMark,
) {
    if qc.critical_pending_offset >= qc.critical_pending.len() {
        return;
    }
    let Some(critical_sid) = qc.critical_stream_id else {
        return;
    };
    let remaining = &qc.critical_pending[qc.critical_pending_offset..];
    match qc.conn.stream_send(critical_sid, remaining, false) {
        Ok(n) => {
            qc.critical_pending_offset += n;
            if qc.critical_pending_offset >= qc.critical_pending.len() {
                qc.critical_pending.clear();
                qc.critical_pending_offset = 0;
            } else {
                mark_dirty(dirty_queue, dirty_mark, conn_id);
            }
        }
        Err(quiche::Error::Done) => {
            mark_dirty(dirty_queue, dirty_mark, conn_id);
        }
        Err(_) => {
            qc.phase = ConnPhase::Closing;
            mark_dirty(dirty_queue, dirty_mark, conn_id);
        }
    }
}
