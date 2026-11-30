//! Nettoyage des connexions fermées et gestion des timers.

use arrayvec::ArrayVec;

use crate::base::{AppEvent, CloseReason, ConnId, QuicConnKey};

use super::state::{emit_event, mark_dirty, QuicShardState};

/// Supprime les connexions fermées du slab, de l'index, et émet Disconnected.
///
/// Phase 1 : draine `closed_queue` (poussée par `flush_tx`, `fire_timers`,
/// `process_dirty` Closing arm) — couvre la majorité des cas en O(k).
/// Phase 2 : scan résiduel du slab pour capturer les connexions fermées non
/// signalées (ex: `is_closed()` devenu vrai entre les push points). Ce scan
/// est typiquement vide (k == 0) quand les push points sont exhaustifs.
pub(super) fn cleanup_closed_connections(state: &mut QuicShardState, events: &mut Vec<AppEvent>) {
    // Phase 1 : drainer closed_queue
    let queue: ArrayVec<ConnId, 64> = state.closed_queue.drain(..).take(64).collect();

    for conn_id in queue {
        remove_closed_conn(state, conn_id, events);
    }

    // Phase 2 : scan résiduel — rattrape les connexions fermées non poussées
    // dans closed_queue (ex: is_closed() vrai après recv() hors du Closing arm).
    let mut residual = ArrayVec::<usize, 64>::new();
    for (key, qc) in state.conns.iter() {
        if qc.conn.is_closed() {
            if residual.is_full() {
                break;
            }
            residual.push(key);
        }
    }
    for key in residual {
        remove_closed_conn(state, ConnId(key as u32), events);
    }
}

/// Retire une connexion fermée du slab et émet Disconnected.
/// Précondition : tous les push points vérifient `is_closed()` avant de pousser.
/// Le garde `is_closed()` ici est défensif contre un éventuel reuse de slab key
/// si le tick ordering devait changer.
fn remove_closed_conn(state: &mut QuicShardState, conn_id: ConnId, events: &mut Vec<AppEvent>) {
    let key = conn_id.0 as usize;
    let Some(qc_ref) = state.conns.get(key) else {
        return; // Double-close défensif : déjà retiré
    };
    if !qc_ref.conn.is_closed() {
        // Slab key réutilisé par une nouvelle connexion — ne pas toucher.
        // Ne devrait pas arriver avec le tick ordering actuel (cleanup avant route_rx),
        // mais protège contre un refactoring du tick loop.
        return;
    }
    let Some(qc) = state.conns.remove(key) else {
        // Slot déjà vacant — défensif (le guard `state.conns.get(key)`
        // ci-dessus garantit l'occupation au moment de l'appel ; ce
        // pattern total protège un futur refactor du tick ordering).
        return;
    };

    emit_event(
        events,
        AppEvent::Disconnected {
            conn_id,
            reason: CloseReason::RemoteShutdown,
        },
    );

    // Retirer le SCID serveur du conn_index
    if let Some(k) = QuicConnKey::new(state.listener_id, qc.conn.source_id().as_ref()) {
        state.conn_index.remove(&k);
    }
    // Retirer le DCID client original du conn_index (évite une fuite d'entrée)
    if let Some(ref k) = qc.initial_dcid {
        state.conn_index.remove(k);
    }
    // Décrémenter le compteur global de bi-streams actifs
    state.global_active_bistreams = state
        .global_active_bistreams
        .saturating_sub(qc.active_bistreams as u32);
}

/// Traite les timers quiche expirés et marque les connexions comme dirty.
/// Les connexions devenues fermées après `on_timeout()` sont poussées
/// dans `closed_queue` pour un cleanup O(k).
pub fn fire_timers(state: &mut QuicShardState) {
    let keys: ArrayVec<usize, 256> = state.conns.iter().map(|(k, _)| k).take(256).collect();
    let mut fired = ArrayVec::<ConnId, 64>::new();

    for key in keys {
        if let Some(qc) = state.conns.get_mut(key) {
            if qc.conn.timeout().is_some_and(|t| t.is_zero()) {
                qc.conn.on_timeout();
                let conn_id = ConnId(key as u32);
                if !fired.is_full() {
                    fired.push(conn_id);
                }
                // Si la connexion est fermée après on_timeout, la signaler pour cleanup
                if qc.conn.is_closed() {
                    state.closed_queue.push(conn_id);
                }
            }
        }
    }

    for conn_id in fired {
        mark_dirty(&mut state.dirty_queue, &mut state.dirty_mark, conn_id);
    }
}
