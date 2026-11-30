//! Dispatch des commandes réseau et traitement des connexions dirty.

use arrayvec::ArrayVec;

use crate::charting_wire::ipc_protocol::HANDSHAKE_LEN;

use crate::base::{AppEvent, ConnId, NetworkCmd};
use crate::protocols::webtransport;

use super::cleanup::cleanup_closed_connections;
use super::critical::drain_critical_pending;
use super::datagrams::{drain_raw_datagrams, drain_wt_datagrams};
use super::handshake::{
    close_wt_connection, process_app_handshake, process_h3_handshake, process_wt_app_handshake,
};
use super::state::{
    mark_dirty, ConnPhase, QuicShardState, ALPN_CHARTING, APP_HANDSHAKE_TIMEOUT_NS,
};
use super::streams::{process_bistreams, process_wt_bistreams};

/// Traite toutes les connexions marquées dirty.
pub fn process_dirty(state: &mut QuicShardState, events: &mut Vec<AppEvent>) {
    let now_ns = state.epoch.elapsed().as_nanos() as u64;
    let pools = &state.payload_pools;

    // Drain la dirty_queue dans un buffer local pour éviter les conflits de borrow.
    let mut pending = ArrayVec::<ConnId, 256>::new();
    while !pending.is_full() {
        let Some(conn_id) = state.dirty_queue.pop() else {
            break;
        };
        state.dirty_mark.clear(conn_id.0 as usize);
        pending.push(conn_id);
    }

    for conn_id in pending {
        let slab_key = conn_id.0 as usize;
        let Some(qc) = state.conns.get_mut(slab_key) else {
            continue;
        };

        match qc.phase {
            ConnPhase::Handshaking => {
                if qc.conn.is_established() {
                    let alpn = qc.conn.application_proto();
                    if alpn == ALPN_CHARTING {
                        qc.phase = ConnPhase::AppHandshake {
                            buf: [0u8; HANDSHAKE_LEN],
                            received: 0,
                            stream_id: None,
                            deadline_ns: now_ns + APP_HANDSHAKE_TIMEOUT_NS,
                        };
                    } else if alpn == b"h3" {
                        match webtransport::create_h3_connection(&mut qc.conn, &state.h3_config) {
                            Ok(h3) => {
                                qc.wt = Some(webtransport::WtConn {
                                    h3,
                                    dgram_enabled: false,
                                    session_stream_id: None,
                                    session_ready: false,
                                });
                                qc.phase = ConnPhase::H3Handshake {
                                    deadline_ns: now_ns + APP_HANDSHAKE_TIMEOUT_NS,
                                };
                            }
                            Err(_) => {
                                qc.conn.close(true, 1, b"h3 init failed").ok();
                                qc.phase = ConnPhase::Closing;
                                mark_dirty(&mut state.dirty_queue, &mut state.dirty_mark, conn_id);
                            }
                        }
                    } else {
                        qc.conn.close(true, 1, b"unsupported ALPN").ok();
                        qc.phase = ConnPhase::Closing;
                        mark_dirty(&mut state.dirty_queue, &mut state.dirty_mark, conn_id);
                    }
                }
            }

            ConnPhase::AppHandshake { .. } => {
                process_app_handshake(
                    qc,
                    conn_id,
                    now_ns,
                    events,
                    &mut state.dirty_queue,
                    &mut state.dirty_mark,
                );
            }

            ConnPhase::H3Handshake { deadline_ns } => {
                process_h3_handshake(
                    qc,
                    conn_id,
                    now_ns,
                    deadline_ns,
                    &state.allowed_origins,
                    &state.h3_responses,
                    events,
                    &mut state.dirty_queue,
                    &mut state.dirty_mark,
                    &mut state.qpack_buf,
                );
            }

            ConnPhase::WtAppHandshake { .. } => {
                process_wt_app_handshake(
                    qc,
                    conn_id,
                    now_ns,
                    events,
                    &mut state.dirty_queue,
                    &mut state.dirty_mark,
                );
            }

            ConnPhase::WtSessionReady => {
                // NE PAS appeler h3.poll() — blocage critique documenté dans le plan 6.3 :
                // h3::poll() intercepte TOUS les streams et fermerait la connexion sur les
                // WT bi-streams (FrameUnexpected). h3::Connection est conservée mais ne sert
                // plus après le CONNECT.

                // 1. Drainer les écritures partielles du push critique
                drain_critical_pending(qc, conn_id, &mut state.dirty_queue, &mut state.dirty_mark);

                // 2. Traiter les bi-streams WT entrants
                process_wt_bistreams(
                    qc,
                    conn_id,
                    events,
                    &mut state.global_active_bistreams,
                    state.max_bistreams_per_conn,
                    state.max_global_bistreams,
                    pools,
                );

                // 3. Drainer les datagrammes WT
                drain_wt_datagrams(qc, conn_id, events, pools);
            }

            ConnPhase::Established => {
                // 1. Drainer les écritures partielles du push critique
                drain_critical_pending(qc, conn_id, &mut state.dirty_queue, &mut state.dirty_mark);

                // 2. Traiter les bi-streams entrants
                process_bistreams(
                    qc,
                    conn_id,
                    events,
                    &mut state.global_active_bistreams,
                    state.max_bistreams_per_conn,
                    state.max_global_bistreams,
                    pools,
                );

                // 3. Drainer les datagrammes reçus (borrowed + owned)
                drain_raw_datagrams(qc, conn_id, events, pools);
            }

            ConnPhase::Closing => {
                // Clear borrowed recv — protège le cas DATAGRAM + CONNECTION_CLOSE
                qc.conn.dgram_clear_recv_borrowed();
            }
        }

        // Pousser dans closed_queue si quiche considère la connexion fermée
        // (CONNECTION_CLOSE reçu du peer, drain period expiré, ou conn.close() + flush).
        // Vérifié APRÈS le traitement de chaque phase pour capturer les transitions
        // survenues dans route_rx_packet (recv), on_timeout, ou conn.send.
        if let Some(qc) = state.conns.get(conn_id.0 as usize) {
            if qc.conn.is_closed() {
                state.closed_queue.push(conn_id);
            }
        }
    }

    cleanup_closed_connections(state, events);
}

/// Traite les commandes réseau entrantes.
pub fn process_commands(state: &mut QuicShardState, cmds: &mut Vec<NetworkCmd>) {
    for cmd in cmds.drain(..) {
        match cmd {
            NetworkCmd::Close {
                conn_id,
                code,
                reason: _,
            } => {
                if let Some(qc) = state.conns.get_mut(conn_id.0 as usize) {
                    if qc.wt.is_some() {
                        close_wt_connection(qc, code, b"app close");
                    } else {
                        qc.conn.close(true, code, b"app close").ok();
                        qc.phase = ConnPhase::Closing;
                    }
                    mark_dirty(&mut state.dirty_queue, &mut state.dirty_mark, conn_id);
                }
            }

            NetworkCmd::Shutdown => {
                let keys: ArrayVec<usize, 256> =
                    state.conns.iter().map(|(k, _)| k).take(256).collect();
                for key in keys {
                    let conn_id = ConnId(key as u32);
                    if let Some(qc) = state.conns.get_mut(key) {
                        if qc.wt.is_some() {
                            close_wt_connection(qc, 0, b"shutdown");
                        } else {
                            qc.conn.close(true, 0, b"shutdown").ok();
                            qc.phase = ConnPhase::Closing;
                        }
                        mark_dirty(&mut state.dirty_queue, &mut state.dirty_mark, conn_id);
                    }
                }
            }

            _ => debug_assert!(
                false,
                "broadcasts consumed by runtime, not process_commands"
            ),
        }
    }
}
