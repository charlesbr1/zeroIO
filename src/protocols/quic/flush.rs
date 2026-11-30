//! Flush des paquets de sortie QUIC (conn.send → callback ou TxSink).

use arrayvec::ArrayVec;

use crate::base::ConnId;
use crate::shard::protocol::TxSink;

use super::state::{mark_dirty, ConnPhase, QuicShardState};

/// Flush les paquets de sortie de toutes les connexions et met à jour les timers.
///
/// Le callback `on_packet` reçoit chaque paquet UDP à transmettre avec ses métadonnées.
pub fn flush_tx<F>(state: &mut QuicShardState, mut on_packet: F)
where
    F: FnMut(&[u8], quiche::SendInfo),
{
    let now_ns = state.epoch.elapsed().as_nanos() as u64;
    let keys: ArrayVec<usize, 256> = state.conns.iter().map(|(k, _)| k).take(256).collect();

    for key in keys {
        // Borrow split : conns, send_buf, dirty_queue, dirty_mark, closed_queue séparément
        let QuicShardState {
            ref mut conns,
            ref mut send_buf,
            ref mut dirty_queue,
            ref mut dirty_mark,
            ref mut closed_queue,
            ..
        } = *state;

        let Some(qc) = conns.get_mut(key) else {
            continue;
        };

        loop {
            match qc.conn.send(send_buf) {
                Ok((len, info)) => {
                    on_packet(&send_buf[..len], info);
                }
                Err(quiche::Error::Done) => break,
                Err(_) => {
                    qc.phase = ConnPhase::Closing;
                    mark_dirty(dirty_queue, dirty_mark, ConnId(key as u32));
                    break;
                }
            }
        }

        // Timer inline dans QuicConn — O(1) au lieu de TimerTable::upsert O(n).
        if let Some(timeout) = qc.conn.timeout() {
            qc.deadline_ns = now_ns + timeout.as_nanos() as u64;
        } else {
            qc.deadline_ns = 0;
        }

        // Connexion fermée après le flush → pousser dans closed_queue pour cleanup O(k).
        if qc.conn.is_closed() {
            closed_queue.push(ConnId(key as u32));
        }
    }
}

/// Flush via `TxSink` (ProtocolHandler path). Zero-copie : `conn.send()` écrit
/// directement dans `Slot<Reserved>` (pool slot facade). 0 memcpy applicatif.
///
/// Brand-generic via §13.25 hook `TxBuf<'p,'b>` — Rust infère `'p, 'b, S, SS`
/// au call site sans turbofish.
pub(super) fn flush_tx_sink<'p, 'b, const S: usize, const SS: usize, Snk>(
    state: &mut QuicShardState,
    sink: &mut Snk,
) where
    Snk: TxSink<'p, 'b, S, SS>,
{
    let now_ns = state.epoch.elapsed().as_nanos() as u64;
    let keys: ArrayVec<usize, 256> = state.conns.iter().map(|(k, _)| k).take(256).collect();
    let mut pool_exhausted = false;

    for key in keys {
        let QuicShardState {
            ref mut conns,
            ref mut dirty_queue,
            ref mut dirty_mark,
            ref mut closed_queue,
            ..
        } = *state;

        let Some(qc) = conns.get_mut(key) else {
            continue;
        };

        // Si le pool est épuisé, ne plus appeler conn.send() — quiche avance
        // son état interne (pacing, loss recovery) à chaque send() réussi.
        // Appeler send() puis dropper le paquet causerait un stall inutile.
        if !pool_exhausted {
            loop {
                // Acquérir le slot AVANT conn.send() pour ne pas avancer l'état
                // quiche d'un paquet qu'on ne peut pas transmettre.
                let Some(mut buf) = sink.acquire() else {
                    pool_exhausted = true;
                    break;
                };
                // Zero-copie : conn.send() écrit directement dans le slot pool.
                // Les paquets QUIC sont toujours ≤ max_send_udp_payload_size (~1350B),
                // qui tient dans un pool slot (défaut 1500B).
                //
                // SAFETY : F9-D — `Slot<Reserved>` exclusif via `&mut buf` ;
                // quiche conn.send() écrit chaque byte du `&mut [u8]` retourné
                // avant de retourner `len` valides. Les bytes au-delà de `len`
                // restent uninitialized mais ne sont jamais lus (commit clamp).
                let dst = unsafe { buf.as_mut_slice_raw() };
                match qc.conn.send(dst) {
                    Ok((len, info)) => {
                        sink.commit(buf, len, info.from, info.to);
                    }
                    Err(quiche::Error::Done) => {
                        sink.abort(buf);
                        break;
                    }
                    Err(e) => {
                        sink.abort(buf);
                        if matches!(e, quiche::Error::BufferTooShort) {
                            // Ne devrait jamais arriver : slot_size (1500) > max_send_udp_payload_size (~1350).
                            // Si atteint : config slot_size trop petite ou max_send_udp_payload_size mal configurée.
                        }
                        qc.phase = ConnPhase::Closing;
                        mark_dirty(dirty_queue, dirty_mark, ConnId(key as u32));
                        break;
                    }
                }
            }
        }

        // Timer + closed_queue même si pool exhausted (état quiche à jour).
        if let Some(timeout) = qc.conn.timeout() {
            qc.deadline_ns = now_ns + timeout.as_nanos() as u64;
        } else {
            qc.deadline_ns = 0;
        }

        if qc.conn.is_closed() {
            closed_queue.push(ConnId(key as u32));
        }
    }
}
