use std::sync::Arc;
use std::time::Instant;

use crate::base::container::{DirtyMark, DirtyQueue};
use crate::base::event::AppEvent;
use crate::base::pool::TieredPayloadPool;
use crate::base::pool_facade::PacketBufPool;

/// §172.7 — Adaptive controllers shared by §172.7 (TimeoutController),
/// BAIFC §172.10.8.2 (NapiController), ASBB §172.10.10.3 (SpinController).
/// `ArrivalStats` (F3 forward-flag) is the cross-controller single source
/// of truth for p95 interarrival.
pub mod adaptive;
/// Generic per-shard backpressure limits.
pub mod backpressure;
/// Generic helpers for connection lifecycle.
pub mod lifecycle;
/// §172.11.1d — `preinit_shards` boot-time API : factors all
/// privileged-syscall boot work (SQPOLL ring construct, NAPI register,
/// mlock pools, mbind NUMA, perf_event_open) into a single
/// transport-owned function so that the caller can drop boot caps +
/// apply seccomp filter post-preinit. Sub-saga 1 (§172.11.1d.1) ships
/// public types + skeleton ; sub-saga 3 (§172.11.1d.3) ships the body.
/// Cf. `PLAN-STEP172-IO-OPTIMIZATIONS.md` §172.11.1d carve plan.
pub mod preinit;
/// Protocol traits: `ProtocolHandler`, `TxSink`, `TxBuf`, `IngressDrain`, `ResponseDrain`.
pub mod protocol;
/// §172.11.3 — Spawn helpers for shard threads with huge-TLB-backed
/// stacks. Linux only ; non-Linux targets fall back to the standard
/// pthread default stack. IMPL bundle `0c8cdc3b` ship les primitives
/// `alloc_huge_stack` + `HugeStack` ; runtime wire-in deferred via
/// forward-flag `F-§172.11.3-shard-spawn-wire`.
#[cfg(target_os = "linux")]
pub mod spawn;

pub use protocol::{IngressDrain, ProtocolHandler, ResponseDrain, TxBuf, TxSink};

/// Erreur signalée par un handler au tick loop via `ShardResources.handler_error`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HandlerError {
    /// Condition fatale — le shard doit s'arrêter.
    Fatal,
    /// Pool de payloads épuisé — log + compteur, continue.
    PoolExhausted,
}

/// Résultat d'un tick de shard retourné par `run_tick()`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TickResult {
    /// Le tick s'est déroulé normalement — continuer la boucle.
    Continue,
    /// Le handler a demandé un arrêt propre.
    Shutdown,
    /// Le handler a signalé une condition fatale.
    Fatal,
}

/// Capacité par défaut du buffer d'événements par tick.
pub const DEFAULT_EVENTS_PER_TICK: usize = 256;

/// Ressources partagées du shard, possédées par le tick loop.
/// Le protocol handler y accède via `&mut ShardResources`.
///
/// Volontairement fin : seuls les composants partagés entre le tick loop
/// et le handler vivent ici. L'état connexion (slab, timers) est possédé
/// par le handler — pas de double slab, pas de double lookup.
///
/// .6a-3b.2 Wave 3 : `packet_pool` migre vers `&'p PacketBufPool<'p,'b,S,SS>`
/// brand-scoped (façade `pool_facade`, plan §2.3 DR-3 E.2). Le brand
/// `'p,'b,S,SS` est porté directement par le champ — `_phantom` retiré (le
/// PhantomData ghost-cell anchor n'est plus nécessaire, le `&'p PacketBufPool`
/// invariantise lui-même les paramètres). Pool référence non-Option : Wave 3
/// fait du pool un invariant structurel (§4.3 correctness-by-compiler) — la
/// construction de `ShardResources` requiert un pool à la signature.
pub struct ShardResources<'p, 'b, const S: usize = 0, const SS: usize = 0> {
    dirty: DirtyQueue,
    dirty_mark: DirtyMark,
    payload_pool: Option<Arc<TieredPayloadPool>>,
    /// Référence façade brand-scoped vers le pool de paquets RX/TX du shard.
    /// Le pool vit dans la frame du tick loop (`with_brand` closure côté
    /// serveur, plan §2.3 DR-3 E.2) — borrow `'p` garantit que `ShardResources`
    /// ne survit pas au pool. `'p,'b,S,SS` portés par cette référence.
    packet_pool: &'p PacketBufPool<'p, 'b, S, SS>,
    /// Signal handler → tick loop. Vérifié par `run_tick()` après `process_dirty`.
    handler_error: Option<HandlerError>,
    /// Timestamp unique par tick. Positionné par `run_tick()` au début.
    /// Évite 3-5 appels `Instant::now()` redondants par tick.
    tick_now: Instant,
    /// Buffer d'événements partagé. Les handlers poussent via `emit_event` pendant
    /// `route_packet` et `process_dirty`. Lu par le caller après `run_tick`.
    /// Vidé au début de `run_tick`.
    pub(crate) events: Vec<AppEvent>,
    /// Nombre de ticks où le buffer d'événements était saturé (capacité atteinte).
    /// Cumulatif. > 0 signifie que des événements ont été droppés par le capacity guard
    /// de `emit_event`. Action : augmenter `event_capacity`.
    pub(crate) events_saturated_ticks: u64,
}

impl<'p, 'b, const S: usize, const SS: usize> ShardResources<'p, 'b, S, SS> {
    /// Crée des ressources shard brand-scoped pour le tick loop (S/SS load-bearing).
    ///
    /// `packet_pool` est borrowé pour `'p` depuis le `with_brand` closure du shard
    /// runtime (plan §2.3 DR-3 E.2) — `ShardResources` ne survit pas au pool.
    /// Single constructor consolidé (§13.22 no parallel anchors) : Wave 3 supprime
    /// le split `new` <0,0> + `new_branded` <S,SS> hérité de .6a-3a (l'inférence
    /// turbofish-free passe par les call sites en `with_brand` qui fixent S/SS).
    pub fn new(
        dirty_capacity: usize,
        event_capacity: usize,
        packet_pool: &'p PacketBufPool<'p, 'b, S, SS>,
    ) -> Self {
        Self {
            dirty: DirtyQueue::with_capacity(dirty_capacity),
            dirty_mark: DirtyMark::with_capacity(dirty_capacity),
            payload_pool: None,
            packet_pool,
            handler_error: None,
            tick_now: Instant::now(),
            events: Vec::with_capacity(event_capacity),
            events_saturated_ticks: 0,
        }
    }

    /// Accès mutable à la dirty queue.
    pub fn dirty(&mut self) -> &mut DirtyQueue {
        &mut self.dirty
    }

    /// Accès mutable au dirty bitmap.
    pub fn dirty_mark(&mut self) -> &mut DirtyMark {
        &mut self.dirty_mark
    }

    /// Configure le pool de payloads partagé.
    pub fn set_payload_pool(&mut self, pool: Arc<TieredPayloadPool>) {
        self.payload_pool = Some(pool);
    }

    /// Accès au pool de payloads (si configuré).
    pub fn payload_pool(&self) -> Option<&Arc<TieredPayloadPool>> {
        self.payload_pool.as_ref()
    }

    /// Accès au pool de paquets brand-scoped — invariant structurel post Wave 3.
    /// Hot path : référence façade, zero-cost (pas de Arc clone, pas d'atomique).
    #[inline(always)]
    pub fn packet_pool(&self) -> &'p PacketBufPool<'p, 'b, S, SS> {
        self.packet_pool
    }

    /// Signale une erreur handler pour le tick loop.
    pub fn set_handler_error(&mut self, error: HandlerError) {
        self.handler_error = Some(error);
    }

    /// Timestamp du tick courant (positionné par `run_tick()` ou le caller).
    pub fn tick_now(&self) -> Instant {
        self.tick_now
    }

    /// Met à jour le timestamp du tick courant.
    /// Appelé par `run_tick()` ou par le caller inline (charting-server).
    pub fn update_tick_now(&mut self) {
        self.tick_now = Instant::now();
    }

    /// Vide les événements du tick précédent (conserve la capacité pré-allouée).
    pub fn clear_events(&mut self) {
        self.events.clear();
    }

    /// Extrait les événements du tick (swap avec un Vec vide).
    /// Le caller traite les événements puis DOIT appeler `restore_events`
    /// pour remettre le Vec avant toute opération handler (process_dirty, route_packet).
    /// Entre take et restore, `emit_event` rejette silencieusement (debug_assert en dev).
    pub fn take_events(&mut self) -> Vec<AppEvent> {
        std::mem::take(&mut self.events)
    }

    /// Remet le Vec d'événements après traitement (conserve la capacité pré-allouée).
    pub fn restore_events(&mut self, events: Vec<AppEvent>) {
        self.events = events;
    }

    /// Nombre cumulatif de ticks avec saturation du buffer d'événements.
    /// > 0 indique une pression d'événements — augmenter `event_capacity`.
    pub fn events_saturated_ticks(&self) -> u64 {
        self.events_saturated_ticks
    }
}

/// Exécute un tick du shard. Appelable depuis n'importe quel thread.
/// Pas de tokio, pas d'async. Le caller boucle et gère sleep/wakeup.
///
/// **Platform-agnostique** — ne référence aucun type I/O spécifique
/// (pas de UringCore, KqueueCore, RioCore). Le caller (tick loop dans
/// charting-server) gère le poll/drain/submit autour de `run_tick`.
///
/// Tous les paramètres sont monomorphisés — zero vtable, zero indirection.
///
/// Retourne `TickResult` pour guider le caller (continue, shutdown, fatal).
///
/// Ordonnancement : A (ingress) → B (responses) → C (dirty + events + flush) → D (timers).
/// Les opérations I/O (poll, drain CQEs, route packets, arm recv) se font AUTOUR de
/// ce bloc, pas dedans.
#[inline]
pub fn run_tick<'p, 'b, const S: usize, const SS: usize, H, I, D, Snk>(
    handler: &mut H,
    resources: &mut ShardResources<'p, 'b, S, SS>,
    ingress: &mut I,
    responses: &mut D,
    tx_sink: &mut Snk,
) -> TickResult
where
    H: ProtocolHandler,
    I: IngressDrain,
    D: ResponseDrain,
    Snk: TxSink<'p, 'b, S, SS>,
{
    // Timestamp unique pour ce tick — évite les appels Instant::now() redondants.
    resources.tick_now = Instant::now();

    // Vider les événements du tick précédent avant d'accumuler les nouveaux.
    resources.clear_events();

    // Phase A : drain ingress + process commands
    ingress.drain_into(handler, resources);

    // Phase B : drain responses
    responses.drain_into(handler, resources);

    // Phase C : process dirty + flush TX
    handler.process_dirty(resources);

    // Compteur de saturation : si le buffer est plein, des événements ont été droppés
    // par le capacity guard de emit_event. Le caller peut monitorer via events_saturated_ticks().
    if resources.events.len() >= resources.events.capacity() {
        resources.events_saturated_ticks = resources.events_saturated_ticks.saturating_add(1);
    }

    // Vérifier handler_error après process_dirty (seule phase qui peut signaler
    // une erreur à l'intérieur de run_tick — route_packet est appelé par le caller).
    if let Some(e) = resources.handler_error.take() {
        match e {
            HandlerError::Fatal => return TickResult::Fatal,
            HandlerError::PoolExhausted => {
                // Log + compteur géré par le caller. Continue.
            }
        }
    }

    // Flush TX via TxSink (zero copie après 171.4a-opt).
    handler.flush_tx(resources, tx_sink);

    // Phase D : fire timers (utilise resources.tick_now, pas Instant::now())
    let now = resources.tick_now;
    handler.fire_timers(resources, now);

    TickResult::Continue
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::base::conn::{ConnEntry, ConnId};
    use crate::base::io_types::RecvPacket;
    use crate::base::pool_region::PoolRegionHandle;
    use std::time::Duration;

    /// Pool minimal pour les tests qui n'exercent PAS la sémantique du pool —
    /// porte uniquement le brand `'p,'b,1,1` requis par `ShardResources::new`
    /// post-Wave 3. ~257 octets heap (1 slot × 1 octet + headers + padding).
    /// Les tests qui exercent réellement le pool (TX sink, RX) utilisent les
    /// dimensions de production via `PoolRegionHandle::<S, SS>::allocate()`.
    fn brand_handle() -> PoolRegionHandle<1, 1> {
        PoolRegionHandle::<1, 1>::allocate()
    }

    // ── Tracking mock pour vérifier l'ordre des phases ──────────
    // Utilise des Vec<&str> internes (pas de RefCell partagé, Send-compatible).

    struct TrackingHandler {
        order: Vec<&'static str>,
    }

    impl ProtocolHandler for TrackingHandler {
        fn route_packet<'p, 'b, const S: usize, const SS: usize>(
            &mut self,
            _res: &mut ShardResources<'p, 'b, S, SS>,
            _packet: RecvPacket,
        ) {
        }
        fn process_dirty<'p, 'b, const S: usize, const SS: usize>(
            &mut self,
            _res: &mut ShardResources<'p, 'b, S, SS>,
        ) {
            self.order.push("process_dirty");
        }
        fn flush_tx<'p, 'b, const S: usize, const SS: usize, Snk: TxSink<'p, 'b, S, SS>>(
            &mut self,
            _res: &mut ShardResources<'p, 'b, S, SS>,
            _sink: &mut Snk,
        ) {
            self.order.push("flush_tx");
        }
        fn fire_timers<'p, 'b, const S: usize, const SS: usize>(
            &mut self,
            _res: &mut ShardResources<'p, 'b, S, SS>,
            _now: Instant,
        ) {
            self.order.push("fire_timers");
        }
        fn next_timeout(&self) -> Option<Duration> {
            None
        }
        fn conn_entry(&self, _id: ConnId) -> Option<&ConnEntry> {
            None
        }
        fn conn_count(&self) -> usize {
            0
        }
        fn conn_capacity(&self) -> usize {
            0
        }
    }

    struct TrackingIngress {
        called: bool,
    }
    impl IngressDrain for TrackingIngress {
        fn drain_into<'p, 'b, const S: usize, const SS: usize, H: ProtocolHandler>(
            &mut self,
            _h: &mut H,
            _res: &mut ShardResources<'p, 'b, S, SS>,
        ) {
            self.called = true;
        }
    }

    struct TrackingResponses {
        called: bool,
    }
    impl ResponseDrain for TrackingResponses {
        fn drain_into<'p, 'b, const S: usize, const SS: usize, H: ProtocolHandler>(
            &mut self,
            _h: &mut H,
            _res: &mut ShardResources<'p, 'b, S, SS>,
        ) {
            self.called = true;
        }
    }

    struct NullSink;
    impl<'p, 'b, const S: usize, const SS: usize> TxSink<'p, 'b, S, SS> for NullSink {
        fn acquire(&mut self) -> Option<TxBuf<'p, 'b>> {
            None
        }
        fn commit(&mut self, _buf: TxBuf<'p, 'b>, _len: usize, _from: SocketAddr, _to: SocketAddr) {
        }
        fn abort(&mut self, _buf: TxBuf<'p, 'b>) {}
    }

    use std::net::SocketAddr;

    // ── Tests ShardResources ──────────────────────────────────────

    #[test]
    fn shard_resources_construction() {
        let handle = brand_handle();
        let _: () = handle.with_brand(|pool| {
            let res = ShardResources::new(32, DEFAULT_EVENTS_PER_TICK, pool);
            assert_eq!(res.dirty.capacity(), 32);
            assert_eq!(res.dirty_mark.capacity(), 32);
            assert!(res.payload_pool().is_none());
        });
    }

    #[test]
    fn shard_resources_set_payload_pool() {
        use crate::base::pool::PayloadPoolConfig;
        use crate::io::linux_uring::capabilities::KernelCapabilities;
        let handle = brand_handle();
        let _: () = handle.with_brand(|pool| {
            let mut res = ShardResources::new(8, DEFAULT_EVENTS_PER_TICK, pool);
            let payload_pool = Arc::new(
                TieredPayloadPool::new(
                    PayloadPoolConfig {
                        slot_count: 4,
                        slot_size: 64,
                        ..Default::default()
                    },
                    PayloadPoolConfig {
                        slot_count: 2,
                        slot_size: 256,
                        ..Default::default()
                    },
                    &KernelCapabilities::default(),
                )
                .expect("test PayloadPool config valid"),
            );
            res.set_payload_pool(payload_pool);
            assert!(res.payload_pool().is_some());
        });
    }

    #[test]
    fn shard_resources_handler_error_signal() {
        let handle = brand_handle();
        let _: () = handle.with_brand(|pool| {
            let mut res = ShardResources::new(8, DEFAULT_EVENTS_PER_TICK, pool);
            assert!(res.handler_error.is_none());
            res.set_handler_error(HandlerError::PoolExhausted);
            assert_eq!(res.handler_error.take(), Some(HandlerError::PoolExhausted));
            assert!(res.handler_error.is_none()); // take() consomme
        });
    }

    // ── Tests events lifecycle ─────────────────────────────────────

    #[test]
    fn clear_events_preserves_capacity() {
        let handle = brand_handle();
        let _: () = handle.with_brand(|pool| {
            let mut res = ShardResources::new(8, 64, pool);
            assert_eq!(res.events.capacity(), 64);
            res.events
                .push(AppEvent::SessionReady { conn_id: ConnId(0) });
            res.events
                .push(AppEvent::SessionReady { conn_id: ConnId(1) });
            assert_eq!(res.events.len(), 2);
            res.clear_events();
            assert_eq!(res.events.len(), 0);
            assert_eq!(res.events.capacity(), 64);
        });
    }

    #[test]
    fn take_events_leaves_zero_capacity() {
        let handle = brand_handle();
        let _: () = handle.with_brand(|pool| {
            let mut res = ShardResources::new(8, 64, pool);
            res.events
                .push(AppEvent::SessionReady { conn_id: ConnId(0) });
            let taken = res.take_events();
            assert_eq!(taken.len(), 1);
            assert_eq!(taken.capacity(), 64);
            // ShardResources a maintenant un Vec vide sans capacité
            assert_eq!(res.events.len(), 0);
            assert_eq!(res.events.capacity(), 0);
        });
    }

    #[test]
    fn restore_events_restores_capacity() {
        let handle = brand_handle();
        let _: () = handle.with_brand(|pool| {
            let mut res = ShardResources::new(8, 64, pool);
            res.events
                .push(AppEvent::SessionReady { conn_id: ConnId(0) });
            let mut taken = res.take_events();
            taken.clear();
            res.restore_events(taken);
            assert_eq!(res.events.len(), 0);
            assert_eq!(res.events.capacity(), 64);
        });
    }

    #[test]
    fn events_saturated_ticks_increments_when_full() {
        // Handler qui remplit le buffer d'événements au-delà de la capacité.
        struct FloodHandler;
        impl ProtocolHandler for FloodHandler {
            fn route_packet<'p, 'b, const S: usize, const SS: usize>(
                &mut self,
                _r: &mut ShardResources<'p, 'b, S, SS>,
                _p: RecvPacket,
            ) {
            }
            fn process_dirty<'p, 'b, const S: usize, const SS: usize>(
                &mut self,
                res: &mut ShardResources<'p, 'b, S, SS>,
            ) {
                // Pousser plus d'événements que la capacité (capacity guard inline)
                for i in 0..10 {
                    let event = AppEvent::SessionReady { conn_id: ConnId(i) };
                    if res.events.len() < res.events.capacity() {
                        res.events.push(event);
                    }
                }
            }
            fn flush_tx<'p, 'b, const S: usize, const SS: usize, Snk: TxSink<'p, 'b, S, SS>>(
                &mut self,
                _r: &mut ShardResources<'p, 'b, S, SS>,
                _s: &mut Snk,
            ) {
            }
            fn fire_timers<'p, 'b, const S: usize, const SS: usize>(
                &mut self,
                _r: &mut ShardResources<'p, 'b, S, SS>,
                _n: Instant,
            ) {
            }
            fn next_timeout(&self) -> Option<Duration> {
                None
            }
            fn conn_entry(&self, _id: ConnId) -> Option<&ConnEntry> {
                None
            }
            fn conn_count(&self) -> usize {
                0
            }
            fn conn_capacity(&self) -> usize {
                0
            }
        }

        struct EmptyIngress;
        impl IngressDrain for EmptyIngress {
            fn drain_into<'p, 'b, const S: usize, const SS: usize, H: ProtocolHandler>(
                &mut self,
                _h: &mut H,
                _r: &mut ShardResources<'p, 'b, S, SS>,
            ) {
            }
        }
        struct EmptyResponses;
        impl ResponseDrain for EmptyResponses {
            fn drain_into<'p, 'b, const S: usize, const SS: usize, H: ProtocolHandler>(
                &mut self,
                _h: &mut H,
                _r: &mut ShardResources<'p, 'b, S, SS>,
            ) {
            }
        }

        let mut handler = FloodHandler;
        let mut ingress = EmptyIngress;
        let mut responses = EmptyResponses;
        let mut sink = NullSink;

        let handle = brand_handle();
        let _: () = handle.with_brand(|pool| {
            // Capacité 4 — le handler pousse 10 → 6 droppés, buffer saturé
            let mut res = ShardResources::new(8, 4, pool);
            assert_eq!(res.events_saturated_ticks(), 0);

            run_tick(
                &mut handler,
                &mut res,
                &mut ingress,
                &mut responses,
                &mut sink,
            );
            assert_eq!(res.events.len(), 4); // capacité atteinte
            assert_eq!(res.events_saturated_ticks(), 1);

            // Deuxième tick — re-saturé
            run_tick(
                &mut handler,
                &mut res,
                &mut ingress,
                &mut responses,
                &mut sink,
            );
            assert_eq!(res.events_saturated_ticks(), 2);
        });
    }

    #[test]
    fn events_saturated_ticks_stays_zero_when_not_full() {
        let mut handler = TrackingHandler { order: Vec::new() };
        let mut ingress = TrackingIngress { called: false };
        let mut responses = TrackingResponses { called: false };
        let mut sink = NullSink;

        let handle = brand_handle();
        let _: () = handle.with_brand(|pool| {
            let mut res = ShardResources::new(16, 256, pool);
            run_tick(
                &mut handler,
                &mut res,
                &mut ingress,
                &mut responses,
                &mut sink,
            );
            assert_eq!(res.events_saturated_ticks(), 0);
        });
    }

    // ── Tests run_tick ────────────────────────────────────────────

    #[test]
    fn run_tick_returns_continue_on_normal_tick() {
        let mut handler = TrackingHandler { order: Vec::new() };
        let mut ingress = TrackingIngress { called: false };
        let mut responses = TrackingResponses { called: false };
        let mut sink = NullSink;

        let handle = brand_handle();
        let _: () = handle.with_brand(|pool| {
            let mut res = ShardResources::new(16, DEFAULT_EVENTS_PER_TICK, pool);
            let result = run_tick(
                &mut handler,
                &mut res,
                &mut ingress,
                &mut responses,
                &mut sink,
            );
            assert_eq!(result, TickResult::Continue);
            assert!(ingress.called);
            assert!(responses.called);
        });
    }

    #[test]
    fn run_tick_phases_execute_in_order() {
        let mut handler = TrackingHandler { order: Vec::new() };
        let mut ingress = TrackingIngress { called: false };
        let mut responses = TrackingResponses { called: false };
        let mut sink = NullSink;

        let handle = brand_handle();
        let _: () = handle.with_brand(|pool| {
            let mut res = ShardResources::new(16, DEFAULT_EVENTS_PER_TICK, pool);
            run_tick(
                &mut handler,
                &mut res,
                &mut ingress,
                &mut responses,
                &mut sink,
            );
        });

        // Le handler voit les phases dans l'ordre C (process_dirty, flush_tx)
        // puis D (fire_timers). Les phases A/B (ingress, responses) sont vérifiées via called.
        assert!(ingress.called);
        assert!(responses.called);
        assert_eq!(
            handler.order,
            vec!["process_dirty", "flush_tx", "fire_timers"]
        );
    }

    #[test]
    fn run_tick_sets_tick_now() {
        let mut handler = TrackingHandler { order: Vec::new() };
        let mut ingress = TrackingIngress { called: false };
        let mut responses = TrackingResponses { called: false };
        let mut sink = NullSink;

        let handle = brand_handle();
        let _: () = handle.with_brand(|pool| {
            let mut res = ShardResources::new(8, DEFAULT_EVENTS_PER_TICK, pool);
            let before = Instant::now();
            run_tick(
                &mut handler,
                &mut res,
                &mut ingress,
                &mut responses,
                &mut sink,
            );
            let after = Instant::now();

            assert!(res.tick_now() >= before);
            assert!(res.tick_now() <= after);
        });
    }

    #[test]
    fn run_tick_returns_fatal_on_handler_error() {
        struct FatalHandler;
        impl ProtocolHandler for FatalHandler {
            fn route_packet<'p, 'b, const S: usize, const SS: usize>(
                &mut self,
                _r: &mut ShardResources<'p, 'b, S, SS>,
                _p: RecvPacket,
            ) {
            }
            fn process_dirty<'p, 'b, const S: usize, const SS: usize>(
                &mut self,
                res: &mut ShardResources<'p, 'b, S, SS>,
            ) {
                res.set_handler_error(HandlerError::Fatal);
            }
            fn flush_tx<'p, 'b, const S: usize, const SS: usize, Snk: TxSink<'p, 'b, S, SS>>(
                &mut self,
                _r: &mut ShardResources<'p, 'b, S, SS>,
                _s: &mut Snk,
            ) {
            }
            fn fire_timers<'p, 'b, const S: usize, const SS: usize>(
                &mut self,
                _r: &mut ShardResources<'p, 'b, S, SS>,
                _n: Instant,
            ) {
            }
            fn next_timeout(&self) -> Option<Duration> {
                None
            }
            fn conn_entry(&self, _id: ConnId) -> Option<&ConnEntry> {
                None
            }
            fn conn_count(&self) -> usize {
                0
            }
            fn conn_capacity(&self) -> usize {
                0
            }
        }

        struct EmptyIngress;
        impl IngressDrain for EmptyIngress {
            fn drain_into<'p, 'b, const S: usize, const SS: usize, H: ProtocolHandler>(
                &mut self,
                _h: &mut H,
                _r: &mut ShardResources<'p, 'b, S, SS>,
            ) {
            }
        }
        struct EmptyResponses;
        impl ResponseDrain for EmptyResponses {
            fn drain_into<'p, 'b, const S: usize, const SS: usize, H: ProtocolHandler>(
                &mut self,
                _h: &mut H,
                _r: &mut ShardResources<'p, 'b, S, SS>,
            ) {
            }
        }

        let mut handler = FatalHandler;
        let mut ingress = EmptyIngress;
        let mut responses = EmptyResponses;
        let mut sink = NullSink;

        let handle = brand_handle();
        let _: () = handle.with_brand(|pool| {
            let mut res = ShardResources::new(8, DEFAULT_EVENTS_PER_TICK, pool);
            let result = run_tick(
                &mut handler,
                &mut res,
                &mut ingress,
                &mut responses,
                &mut sink,
            );
            assert_eq!(result, TickResult::Fatal);
        });
    }

    #[test]
    fn run_tick_continues_on_pool_exhausted() {
        struct PoolExhaustedHandler;
        impl ProtocolHandler for PoolExhaustedHandler {
            fn route_packet<'p, 'b, const S: usize, const SS: usize>(
                &mut self,
                _r: &mut ShardResources<'p, 'b, S, SS>,
                _p: RecvPacket,
            ) {
            }
            fn process_dirty<'p, 'b, const S: usize, const SS: usize>(
                &mut self,
                res: &mut ShardResources<'p, 'b, S, SS>,
            ) {
                res.set_handler_error(HandlerError::PoolExhausted);
            }
            fn flush_tx<'p, 'b, const S: usize, const SS: usize, Snk: TxSink<'p, 'b, S, SS>>(
                &mut self,
                _r: &mut ShardResources<'p, 'b, S, SS>,
                _s: &mut Snk,
            ) {
            }
            fn fire_timers<'p, 'b, const S: usize, const SS: usize>(
                &mut self,
                _r: &mut ShardResources<'p, 'b, S, SS>,
                _n: Instant,
            ) {
            }
            fn next_timeout(&self) -> Option<Duration> {
                None
            }
            fn conn_entry(&self, _id: ConnId) -> Option<&ConnEntry> {
                None
            }
            fn conn_count(&self) -> usize {
                0
            }
            fn conn_capacity(&self) -> usize {
                0
            }
        }

        struct EmptyIngress;
        impl IngressDrain for EmptyIngress {
            fn drain_into<'p, 'b, const S: usize, const SS: usize, H: ProtocolHandler>(
                &mut self,
                _h: &mut H,
                _r: &mut ShardResources<'p, 'b, S, SS>,
            ) {
            }
        }
        struct EmptyResponses;
        impl ResponseDrain for EmptyResponses {
            fn drain_into<'p, 'b, const S: usize, const SS: usize, H: ProtocolHandler>(
                &mut self,
                _h: &mut H,
                _r: &mut ShardResources<'p, 'b, S, SS>,
            ) {
            }
        }

        let mut handler = PoolExhaustedHandler;
        let mut ingress = EmptyIngress;
        let mut responses = EmptyResponses;
        let mut sink = NullSink;

        let handle = brand_handle();
        let _: () = handle.with_brand(|pool| {
            let mut res = ShardResources::new(8, DEFAULT_EVENTS_PER_TICK, pool);
            let result = run_tick(
                &mut handler,
                &mut res,
                &mut ingress,
                &mut responses,
                &mut sink,
            );
            // PoolExhausted → continue (pas fatal)
            assert_eq!(result, TickResult::Continue);
        });
    }
}
