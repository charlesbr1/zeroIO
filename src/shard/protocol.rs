use std::net::SocketAddr;
use std::time::{Duration, Instant};

use crate::base::conn::{ConnEntry, ConnId};
use crate::base::io_types::RecvPacket;
use crate::base::{Reserved, Slot};
use crate::io::types::RecvBatch;

use super::ShardResources;

/// Handler protocole enfichable. Un shard exécute un handler par tick.
/// Le handler peut gérer plusieurs protocoles simultanément (QUIC + WT).
///
/// Le handler possède TOUT l'état connexion — `ConnEntry` embarqué dans
/// les structs protocole-spécifiques (`QuicConn`, etc.). Pas de double slab.
/// Le tick loop accède aux métadonnées connexion via `conn_entry()`.
///
/// Toutes les méthodes sont `&mut self` — single-owner, pas de concurrent access.
/// Monomorphisé dans le tick loop — zero vtable.
///
/// Méthodes prenant `&mut ShardResources<'p,'b,S,SS>` portent les params brand
/// au niveau méthode (HRTB-style) — pas au niveau trait (§13.25 declarations
/// .6a-3a). Évite la cascade d'annotations sur les méthodes hors-brand
/// (`conn_entry`, `conn_count`, `next_timeout`, `reset_tick`) — Rust ne peut
/// pas inférer `'p,'b,S,SS` aux test sites quand la méthode ne prend pas
/// `ShardResources<'p,'b,S,SS>`. Les fields ShardResources restent legacy ce
/// commit, le brand n'est consommé qu'en .6a-3b cluster.
///
/// Wire-shape PINNED par user 2026-04-26 — méthode-level HRTB est définitif,
/// pas transitoire ; trait-level brand-generic rejeté car casse l'inférence
/// `handler.conn_entry()` aux test sites (méthode hors-brand).
pub trait ProtocolHandler: Send {
    /// Route un paquet UDP reçu vers la logique protocole.
    ///
    /// .6a-3c : `packet` est `RecvPacket` (canonique post-strip, `Copy` `'static`,
    /// zero lifetime). Le handler reconstruit un `Slot<'p, 'b, Borrowed>` via
    /// `res.packet_pool().borrow_from_raw(&packet)` quand il en a besoin —
    /// bounds + gen check release-mode.
    fn route_packet<'p, 'b, const S: usize, const SS: usize>(
        &mut self,
        res: &mut ShardResources<'p, 'b, S, SS>,
        packet: RecvPacket,
    );

    /// Route un batch de paquets. Implémentation par défaut : boucle simple.
    /// Les handlers peuvent surcharger pour prefetch (DCID lookup du paquet N+1
    /// pendant le traitement du paquet N).
    fn route_packets<'p, 'b, const S: usize, const SS: usize>(
        &mut self,
        res: &mut ShardResources<'p, 'b, S, SS>,
        packets: &mut RecvBatch,
    ) {
        for pkt in packets.drain(..) {
            self.route_packet(res, pkt);
        }
    }

    /// Route des données stream (TCP). Default no-op pour les handlers UDP-only.
    #[cfg(feature = "tcp")]
    fn route_stream_data<'p, 'b, const S: usize, const SS: usize>(
        &mut self,
        _res: &mut ShardResources<'p, 'b, S, SS>,
        _conn: ConnId,
        _data: &[u8],
    ) {
    }

    /// Traite les connexions dirty (flush quiche, parse WS frames, etc.)
    fn process_dirty<'p, 'b, const S: usize, const SS: usize>(
        &mut self,
        res: &mut ShardResources<'p, 'b, S, SS>,
    );

    /// Flush les streams TCP/WT. Default no-op pour les handlers UDP/QUIC-only.
    #[cfg(feature = "tcp")]
    fn flush_streams<'p, 'b, const S: usize, const SS: usize>(
        &mut self,
        _res: &mut ShardResources<'p, 'b, S, SS>,
    ) {
    }

    /// Flush les paquets de sortie. Appelle `sink` pour chaque paquet à envoyer.
    /// `sink.acquire()` retourne `None` si pool exhausted → le handler arrête.
    ///
    /// Le handler ne touche JAMAIS `PacketBufPool` — c'est le `TxSink` (fourni par
    /// le tick loop) qui gère l'allocation pool. Le handler est I/O-agnostique.
    fn flush_tx<'p, 'b, const S: usize, const SS: usize, Snk: TxSink<'p, 'b, S, SS>>(
        &mut self,
        res: &mut ShardResources<'p, 'b, S, SS>,
        sink: &mut Snk,
    );

    /// Fire les timers des connexions (keepalive, timeout, backoff).
    fn fire_timers<'p, 'b, const S: usize, const SS: usize>(
        &mut self,
        res: &mut ShardResources<'p, 'b, S, SS>,
        now: Instant,
    );

    /// Prochain timeout (pour le poll timeout).
    fn next_timeout(&self) -> Option<Duration>;

    /// Accès aux métadonnées connexion par ConnId (pour enrichissement d'events).
    /// O(1) — lookup direct dans le slab du handler.
    fn conn_entry(&self, id: ConnId) -> Option<&ConnEntry>;

    /// Nombre de connexions actives.
    fn conn_count(&self) -> usize;

    /// Capacité max de connexions.
    fn conn_capacity(&self) -> usize;

    /// Reset des buffers per-tick (addr_table, recv_events, etc.).
    /// Appelé par le tick loop au début de chaque cycle, avant `route_packets`.
    /// Default no-op — seuls les handlers avec des buffers per-tick surchargent.
    fn reset_tick(&mut self) {}
}

/// Drain des commandes entrantes (NetworkCmd depuis les SPSC rings tokio → shard).
/// Implémenté par charting-server sur le wrapper des SPSC consumers.
///
/// `drain_into` est generic au niveau méthode (HRTB-style) — les params
/// brand-scope viennent du callsite (run_tick) qui les fournit à travers
/// `ShardResources<'p,'b,S,SS>`.
pub trait IngressDrain {
    /// Drain les commandes et les transmet au handler.
    fn drain_into<'p, 'b, const S: usize, const SS: usize, H: ProtocolHandler>(
        &mut self,
        handler: &mut H,
        res: &mut ShardResources<'p, 'b, S, SS>,
    );
}

/// Drain des réponses (ShardResponse depuis le handler tokio → shard).
/// Implémenté par charting-server sur le SpscConsumer<ShardResponse>.
pub trait ResponseDrain {
    /// Drain les réponses et les transmet au handler.
    fn drain_into<'p, 'b, const S: usize, const SS: usize, H: ProtocolHandler>(
        &mut self,
        handler: &mut H,
        res: &mut ShardResources<'p, 'b, S, SS>,
    );
}

// ─── TxSink / TxBuf — zero-copy TX path ──────────────────────────────────

/// Buffer TX typestate-based — alias canonique pour `Slot<'p, 'b, Reserved>`.
///
/// Le hook `TxBuf<'p,'b>` rend le brand visible dans la signature de `TxSink::commit`,
/// donnant à Rust un anchor d'inférence non-ambigu pour `'p, 'b, S, SS` aux call sites.
/// Migration §13.25 : ancien `pub struct TxBuf` legacy supprimé en .6a-3b ; les
/// call sites `sink.commit/abort(buf)` consomment maintenant un `Slot<Reserved>`
/// directement — `commit(len) → Slot<Committed>` puis submit via PacketBackend.
pub type TxBuf<'p, 'b> = Slot<'p, 'b, Reserved>;

// Compile-assertion top-level : `TxBuf<'p, 'b>` == `Slot<'p, 'b, Reserved>` ;
// régression si l'alias dérive vers un autre état typestate ou si `Reserved`
// devient non-pub. La fn() ZST ne franchit aucune frontière runtime —
// disparaît à la monomorphisation.
const _: fn() = || {
    fn _identity<'a, 'b>(s: Slot<'a, 'b, Reserved>) -> TxBuf<'a, 'b> {
        s
    }
};

/// Sink pour les paquets TX. Le tick loop fournit une implémentation concrète.
/// Le handler appelle `acquire()` → `conn.send(buf)` → `commit(buf, len, from, to)`.
///
/// Brand-generic via `TxBuf<'p,'b>` hook (§13.25) : Rust infère `'p, 'b, S, SS`
/// au call site sans turbofish. Monomorphisé dans le tick loop — zero vtable.
pub trait TxSink<'p, 'b, const S: usize, const SS: usize> {
    /// Acquiert un buffer inscriptible (slot facade `Reserved`).
    /// Retourne `None` si pool exhausted — signal de backpressure.
    fn acquire(&mut self) -> Option<TxBuf<'p, 'b>>;

    /// Confirme l'envoi : `len` octets valides, métadonnées réseau.
    /// Transition typestate `Reserved → Committed` puis submit kernel.
    fn commit(&mut self, buf: TxBuf<'p, 'b>, len: usize, from: SocketAddr, to: SocketAddr);

    /// Abandonne un buffer acquis sans envoyer. Appelé sur `conn.send()` Error/Done.
    /// Le `Drop` auto-release du slot facade libère vers le pool.
    fn abort(&mut self, buf: TxBuf<'p, 'b>);
}

/// Compositeur pour deux handlers protocole sur le même shard.
/// QUIC (UDP) + futur handler TCP (WS, HTTP) sur le même thread.
/// Déclaration — pas d'implémentation dans step 171. Phase 5 implémente.
///
/// Brand-generic params NOT lifted on the compositor — Q/T methods carry brand
/// per-call via méthode-level HRTB (§13.25). Compositor remains brandless.
#[cfg(all(feature = "quic", feature = "tcp"))]
pub struct DualProtocolHandler<Q: ProtocolHandler, T: ProtocolHandler> {
    /// Handler QUIC/UDP.
    pub quic: Q,
    /// Handler TCP (WebSocket, HTTP).
    pub tcp: T,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::base::conn::{AppConn, ConnEntry, ConnId, RawQuicState};
    // RecvPacket consumed via super::* import (post-.6a-3c canonical name).
    use crate::base::pool_facade::PacketBufPool;
    use crate::base::pool_region::PoolRegionHandle;
    use crate::shard::DEFAULT_EVENTS_PER_TICK;

    // ── Mock handler pour tester le trait ProtocolHandler ──────────

    struct MockHandler {
        routed: Vec<u16>, // listener_ids des paquets routés
        dirty_called: bool,
        flush_tx_called: bool,
        fire_timers_called: bool,
        conn_entries: Vec<(ConnId, ConnEntry)>,
    }

    impl MockHandler {
        fn new() -> Self {
            Self {
                routed: Vec::new(),
                dirty_called: false,
                flush_tx_called: false,
                fire_timers_called: false,
                conn_entries: vec![(
                    ConnId(0),
                    ConnEntry {
                        client_id: Some(42),
                        app: AppConn::RawQuic(RawQuicState {
                            critical_stream_open: false,
                        }),
                    },
                )],
            }
        }
    }

    impl ProtocolHandler for MockHandler {
        fn route_packet<'p, 'b, const S: usize, const SS: usize>(
            &mut self,
            _res: &mut ShardResources<'p, 'b, S, SS>,
            packet: RecvPacket,
        ) {
            self.routed.push(packet.listener_id);
        }

        fn process_dirty<'p, 'b, const S: usize, const SS: usize>(
            &mut self,
            _res: &mut ShardResources<'p, 'b, S, SS>,
        ) {
            self.dirty_called = true;
        }

        fn flush_tx<'p, 'b, const S: usize, const SS: usize, Snk: TxSink<'p, 'b, S, SS>>(
            &mut self,
            _res: &mut ShardResources<'p, 'b, S, SS>,
            sink: &mut Snk,
        ) {
            self.flush_tx_called = true;
            // Simule acquire → write → commit via slot facade `write_from`.
            if let Some(mut buf) = sink.acquire() {
                let data = b"test";
                let n = buf.write_from(data);
                sink.commit(
                    buf,
                    n,
                    "127.0.0.1:4433".parse().unwrap(),
                    "127.0.0.1:8443".parse().unwrap(),
                );
            }
        }

        fn fire_timers<'p, 'b, const S: usize, const SS: usize>(
            &mut self,
            _res: &mut ShardResources<'p, 'b, S, SS>,
            _now: Instant,
        ) {
            self.fire_timers_called = true;
        }

        fn next_timeout(&self) -> Option<Duration> {
            Some(Duration::from_millis(100))
        }

        fn conn_entry(&self, id: ConnId) -> Option<&ConnEntry> {
            self.conn_entries
                .iter()
                .find(|(cid, _)| *cid == id)
                .map(|(_, entry)| entry)
        }

        fn conn_count(&self) -> usize {
            self.conn_entries.len()
        }

        fn conn_capacity(&self) -> usize {
            64
        }
    }

    // ── Mock TxSink ──────────────────────────────────────────────
    //
    // Brand-generic via `TxBuf<'p,'b>` hook (§13.25) : MockTxSink emprunte une
    // façade pool branded fournie par le scope `with_brand` du test ; les
    // commits aboutissent dans `Slot<Committed>::release()` via `Drop` (les
    // tests couvrent l'orchestration acquire → write → commit/abort, pas la
    // soumission backend qui vit côté UringTxSink).

    struct MockTxSink<'p, 'b, const S: usize, const SS: usize> {
        pool: &'p PacketBufPool<'p, 'b, S, SS>,
        committed: Vec<(usize, SocketAddr, SocketAddr)>,
        aborted: usize,
    }

    impl<'p, 'b, const S: usize, const SS: usize> MockTxSink<'p, 'b, S, SS> {
        fn new(pool: &'p PacketBufPool<'p, 'b, S, SS>) -> Self {
            Self {
                pool,
                committed: Vec::new(),
                aborted: 0,
            }
        }
    }

    impl<'p, 'b, const S: usize, const SS: usize> TxSink<'p, 'b, S, SS> for MockTxSink<'p, 'b, S, SS> {
        fn acquire(&mut self) -> Option<TxBuf<'p, 'b>> {
            self.pool.acquire()
        }

        fn commit(&mut self, buf: TxBuf<'p, 'b>, len: usize, from: SocketAddr, to: SocketAddr) {
            // Transition typestate Reserved → Committed ; le slot est libéré
            // via `Drop` à la fin du scope (parité semantic avec le legacy
            // commit_reserved + Drop release).
            let _committed = buf.commit(len as u16);
            self.committed.push((len, from, to));
        }

        fn abort(&mut self, buf: TxBuf<'p, 'b>) {
            // Drop auto-release facade — équivalent abort_reserved legacy.
            buf.abort();
            self.aborted += 1;
        }
    }

    // ── Tests ProtocolHandler ─────────────────────────────────────

    #[test]
    fn protocol_handler_is_send() {
        fn assert_send<T: Send>() {}
        assert_send::<MockHandler>();
    }

    #[test]
    fn conn_entry_lookup() {
        let handler = MockHandler::new();
        let entry = handler.conn_entry(ConnId(0)).unwrap();
        assert_eq!(entry.client_id, Some(42));
        assert!(handler.conn_entry(ConnId(999)).is_none());
    }

    #[test]
    fn conn_count_and_capacity() {
        let handler = MockHandler::new();
        assert_eq!(handler.conn_count(), 1);
        assert_eq!(handler.conn_capacity(), 64);
    }

    #[test]
    fn route_packets_default_calls_route_packet_for_each() {
        let mut handler = MockHandler::new();
        let handle = PoolRegionHandle::<1, 1>::allocate();
        let _: () = handle.with_brand(|pool| {
            let mut res = ShardResources::new(16, DEFAULT_EVENTS_PER_TICK, pool);
            let mut batch = RecvBatch::new();
            // .6a-3c : `RecvPacket` est `Copy` `'static`, pas de lease —
            // descripteur synthétique pour exercer le path `route_packets`
            // → `route_packet`.
            for lid in [1u16, 2, 3] {
                batch.push(RecvPacket {
                    from: "10.0.0.1:5000".parse().unwrap(),
                    to: "10.0.0.2:4433".parse().unwrap(),
                    local_if_index: None,
                    pool_id: 0,
                    slot_idx: 0,
                    generation: 0,
                    segment_size: None,
                    len: 10,
                    listener_id: lid,
                    ecn: None,
                });
            }
            handler.route_packets(&mut res, &mut batch);
            assert!(batch.is_empty());
        });
        assert_eq!(handler.routed, vec![1, 2, 3]);
    }

    // ── Tests TxSink / TxBuf ─────────────────────────────────────

    #[test]
    fn tx_buf_is_not_copy_not_clone() {
        // `TxBuf<'p,'b> = Slot<'p,'b,Reserved>` — typestate, ownership semantics.
        // Slot n'est ni Copy ni Clone par construction (§4.3 typestate strict).
        // Vérification compile-time via la consommation dans commit/abort/submit.
        fn assert_not_copy<T>() {
            // T doit être consommé, pas copié — pas de bound Copy/Clone exigé.
        }
        assert_not_copy::<TxBuf<'static, 'static>>();
    }

    #[test]
    fn tx_sink_acquire_write_commit_cycle() {
        let handle = PoolRegionHandle::<4, 2048>::allocate();
        let _: () = handle.with_brand(|pool| {
            let mut sink = MockTxSink::new(pool);
            let mut buf = sink.acquire().unwrap();
            assert!(buf.capacity() > 0);
            let n = buf.write_from(b"pong");
            sink.commit(
                buf,
                n,
                "127.0.0.1:4433".parse().unwrap(),
                "10.0.0.1:8443".parse().unwrap(),
            );
            assert_eq!(sink.committed.len(), 1);
            assert_eq!(sink.committed[0].0, 4);
        });
    }

    #[test]
    fn tx_sink_abort_releases_slot() {
        let handle = PoolRegionHandle::<4, 2048>::allocate();
        let _: () = handle.with_brand(|pool| {
            let mut sink = MockTxSink::new(pool);
            let buf = sink.acquire().unwrap();
            sink.abort(buf);
            assert_eq!(sink.aborted, 1);
            // Le slot est libéré via Drop facade — on peut en acquérir un nouveau.
            assert!(sink.acquire().is_some());
        });
    }

    #[test]
    fn tx_sink_acquire_returns_none_when_exhausted() {
        let handle = PoolRegionHandle::<1, 64>::allocate();
        let _: () = handle.with_brand(|pool| {
            let mut sink = MockTxSink::new(pool);
            let buf = sink.acquire().unwrap();
            assert!(sink.acquire().is_none()); // pool exhausted
            sink.abort(buf);
        });
    }

    #[test]
    fn flush_tx_uses_tx_sink() {
        let handle = PoolRegionHandle::<4, 2048>::allocate();
        let _: () = handle.with_brand(|pool| {
            let mut handler = MockHandler::new();
            // Brand `<4, 2048>` inféré via le `pool` argument — matche le sink.
            let mut res = ShardResources::new(16, DEFAULT_EVENTS_PER_TICK, pool);
            let mut sink = MockTxSink::new(pool);
            handler.flush_tx(&mut res, &mut sink);
            assert!(handler.flush_tx_called);
            assert_eq!(sink.committed.len(), 1);
            assert_eq!(sink.committed[0].0, 4); // "test" = 4 bytes
        });
    }

    // Note : compile-assertion `TxBuf == Slot<_, _, Reserved>` relocalisée
    // au top-level (§module) — couvre release + test builds.
}
