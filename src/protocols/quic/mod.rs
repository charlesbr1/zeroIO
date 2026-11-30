//! Protocole QUIC pour le shard réseau (portable, indépendant du backend OS).
//!
//! Ce module implémente la sémantique QUIC complète au-dessus de `quiche` :
//! accept, routage ALPN (c1 → raw QUIC, h3 → WebTransport), handshake applicatif,
//! datagrammes, stream critique persistant, limites de dispatch bi-stream,
//! réponses bi-stream, one-shot bulk avec chemin zero-copy (`stream_send_zc`),
//! et gestion des timers.

mod accept;
pub(crate) mod borrowed;
mod cleanup;
mod commands;
mod config;
mod critical;
mod datagrams;
pub mod driver;
mod flush;
mod handshake;
mod state;
mod streams;

#[cfg(test)]
mod tests;

// ── Re-exports publics ─────────────────────────────────────────────

// Types et constantes (state.rs)
pub use state::{
    ConnPhase, QuicConn, QuicShardError, QuicShardState, RouteResult, ALPN_CHARTING,
    APP_HANDSHAKE_TIMEOUT_NS, LOCAL_CID_LEN,
};

// Configuration (config.rs)
// §172.5 R1-E-I-3 : re-export QUIC_SHARD_MAX_CONNECTIONS aux côtés de
// QuicShardConfig — la borne est operator-facing (config-bug ceiling)
// et mérite la même surface publique que le struct config.
pub use config::{QuicShardConfig, QUIC_SHARD_MAX_CONNECTIONS};

// Acceptation (accept.rs)
pub use accept::{route_rx_gro, route_rx_packet};

// Tick cycle (commands.rs, flush.rs, cleanup.rs)
pub use cleanup::fire_timers;
pub use commands::{process_commands, process_dirty};
pub use flush::flush_tx;

// Écriture streams (critical.rs, streams.rs, datagrams.rs)
pub use critical::write_critical_frame;
pub use datagrams::write_datagram;
pub use streams::{write_bulk_oneshot, write_stream_frame};

// Wrappers borrowed (borrowed.rs)
pub use borrowed::send_borrowed;

// Driver (driver.rs) — re-export des types publics
pub use driver::{
    acquire_zc_buf, send_info, QuicheBuf, QuicheBufFactory, RecyclableBuf, QUICHE_PREFIX_CAPACITY,
};

// ── QuicHandler : ProtocolHandler pour le protocole QUIC ────────────

use std::time::{Duration, Instant};

use crate::base::conn::{ConnEntry, ConnId};
use crate::base::io_types::RecvPacket;
use crate::shard::protocol::TxSink;
use crate::shard::{ProtocolHandler, ShardResources};

/// Handler QUIC implémentant `ProtocolHandler`. Possède tout l'état connexion
/// via `QuicShardState`. Pluggable dans le tick loop générique `run_tick()`.
///
/// Le serveur actuel appelle les free functions directement (route_rx_gro,
/// process_dirty, etc.). `QuicHandler` est le bridge vers le trait
/// `ProtocolHandler` utilisé par `run_tick()` et les tests d'intégration.
pub struct QuicHandler {
    state: QuicShardState,
}

impl QuicHandler {
    /// Crée un handler QUIC à partir de l'état initialisé.
    pub fn new(state: QuicShardState) -> Self {
        Self { state }
    }

    /// Accès mutable à l'état interne (pour les callers legacy qui utilisent
    /// les free functions directement pendant la transition vers ProtocolHandler).
    pub fn state_mut(&mut self) -> &mut QuicShardState {
        &mut self.state
    }

    /// Accès immutable à l'état interne.
    pub fn state(&self) -> &QuicShardState {
        &self.state
    }
}

impl ProtocolHandler for QuicHandler {
    fn route_packet<'p, 'b, const S: usize, const SS: usize>(
        &mut self,
        res: &mut ShardResources<'p, 'b, S, SS>,
        packet: RecvPacket,
    ) {
        // .6a-3b.3 Wave C : body REAL — `pool.borrow_from_raw(&packet) ->
        // Slot<'p,'b,Borrowed>`. Si bounds/gen check échouent (kernel bug
        // ou descripteur stale), on drop silencieusement (None) — le slot
        // façade n'a pas été acquis pour ce descripteur. Le path
        // production complet (route_rx_gro QUIC) attend Task 4 (.6a-3b.4)
        // qui adapte les 8 bootstrap sites du serveur ; ici on boucle juste
        // le routage borrowed pour que les benches/E2E passent à travers
        // la façade. quiche_raw::route_rx_gro sera appelé en Task 4.
        let Some(borrowed) = res.packet_pool().borrow_from_raw(&packet) else {
            return;
        };
        // Les paramètres `from`/`to` sont déjà capturés dans `packet` —
        // route_rx_gro est appelé côté server avec les bytes du slot
        // (cf. quiche_shard_runtime.rs Task 4). Ici la borrow garantit que
        // le slot reste vivant pendant la durée du route_packet ; le drop
        // auto-release renvoie le slot au pool.
        let _ = borrowed.as_slice();
        drop(borrowed);
    }

    fn process_dirty<'p, 'b, const S: usize, const SS: usize>(
        &mut self,
        res: &mut ShardResources<'p, 'b, S, SS>,
    ) {
        commands::process_dirty(&mut self.state, &mut res.events);
    }

    fn flush_tx<'p, 'b, const S: usize, const SS: usize, Snk: TxSink<'p, 'b, S, SS>>(
        &mut self,
        _res: &mut ShardResources<'p, 'b, S, SS>,
        sink: &mut Snk,
    ) {
        flush::flush_tx_sink::<S, SS, Snk>(&mut self.state, sink);
    }

    fn fire_timers<'p, 'b, const S: usize, const SS: usize>(
        &mut self,
        _res: &mut ShardResources<'p, 'b, S, SS>,
        _now: Instant,
    ) {
        cleanup::fire_timers(&mut self.state);
    }

    fn next_timeout(&self) -> Option<Duration> {
        self.state.next_timeout()
    }

    fn conn_entry(&self, id: ConnId) -> Option<&ConnEntry> {
        self.state.conns.get(id.0 as usize).map(|qc| &qc.entry)
    }

    fn conn_count(&self) -> usize {
        self.state.conns.len()
    }

    fn conn_capacity(&self) -> usize {
        self.state.conns.capacity()
    }
}
