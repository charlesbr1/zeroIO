//! Types fondamentaux et état du protocole QUIC pour le shard réseau.
//!
//! Ce module contient les structures d'état (`QuicShardState`, `QuicConn`),
//! les enums de phase (`ConnPhase`, `BiStreamReadPhase`), les constantes
//! et les helpers partagés utilisés par tous les sous-modules du handler QUIC.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use arrayvec::ArrayVec;
use smallvec::SmallVec;

use crate::charting_wire::ipc_protocol::{
    self, COMPRESSION_THRESHOLD, FLAG_ZSTD_COMPRESSED, FRAME_HEADER_LEN, HANDSHAKE_LEN,
};

use crate::base::prefetch::prefetch_t0;
use crate::base::{
    AppEvent, ConnEntry, ConnId, DirtyMark, DirtyQueue, FixedMap, FixedSlab, ListenerId,
    PayloadLease, QuicConnKey, TieredPayloadPool,
};
use crate::protocols::webtransport;

use super::config::{build_quiche_config, QuicShardConfig};
use super::driver::QuicheBufFactory;

// ── Constantes ──────────────────────────────────────────────────────

/// Longueur des server connection IDs générés par ce serveur.
pub const LOCAL_CID_LEN: usize = 16;

/// Identifiant de protocole ALPN annoncé par le serveur.
pub const ALPN_CHARTING: &[u8] = b"c1";

/// Délai maximal (ns) pour compléter le handshake applicatif après TLS.
pub const APP_HANDSHAKE_TIMEOUT_NS: u64 = 5_000_000_000;

/// Taille max du buffer d'accumulation pour le handshake WT
/// (varint session_id max 8 octets + handshake 10 octets).
pub(super) const MAX_WT_APP_HANDSHAKE_BUF: usize =
    webtransport::MAX_SESSION_ID_PREFIX_LEN + HANDSHAKE_LEN;

/// Capacité maximale d'événements accumulés par tick (utilisé par les tests).
#[cfg(test)]
pub(super) const MAX_EVENTS_PER_TICK: usize = 256;

/// Plafond défensif de streams lisibles traités par tick par connexion.
/// Le `ArrayVec<u64, N>` local qui collecte `readable()` est sur la stack d'appel
/// de `process_dirty` (256 × 8B = 2KB). Au-delà, les restants sont traités au tick suivant.
pub(super) const MAX_READABLE_PER_TICK: usize = 256;

/// Taille du buffer de sortie pour `quiche::Connection::send()`.
pub(super) const SEND_BUF_CAPACITY: usize = 65535;

/// Premier stream ID uni-directionnel initié par le serveur (QUIC spec : type bits 0b11).
pub(super) const FIRST_SERVER_UNI_STREAM_ID: u64 = 3;

/// Taille de payload utilisée dans les tests pour exercer les gros payloads
/// (compression, zero-copy avec pool).
#[cfg(test)]
pub(super) const ZC_THRESHOLD: usize = 4096;

// ── Erreurs ─────────────────────────────────────────────────────────

/// Résultat du routage d'un paquet UDP entrant.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RouteResult {
    /// Le paquet a été consommé par une connexion existante ou nouvellement acceptée.
    Consumed,
    /// Le paquet n'a pas pu être routé (en-tête invalide, CID inconnu, version non supportée).
    /// Comportement attendu en QUIC : le paquet est silencieusement ignoré.
    UnknownPacket,
    /// Un paquet Initial valide a été reçu mais la limite de connexions du shard est atteinte.
    /// Le caller devrait compter cet événement pour le monitoring de capacité.
    ConnectionLimitReached,
}

/// Erreurs renvoyées par le driver QUIC du shard.
#[derive(Debug)]
pub enum QuicShardError {
    /// Erreur interne `quiche`.
    Quiche(quiche::Error),
    /// Erreur HTTP/3 (init h3::Config ou h3::Connection).
    H3(quiche::h3::Error),
    /// Erreur I/O du backend (io_uring, kqueue).
    Io(std::io::Error),
    /// Erreur d'accès aux pools de payloads ou de recipients.
    Pool(crate::base::PoolError),
}

impl std::fmt::Display for QuicShardError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Quiche(e) => write!(f, "quiche: {e}"),
            Self::H3(e) => write!(f, "h3: {e}"),
            Self::Io(e) => write!(f, "io: {e}"),
            Self::Pool(e) => write!(f, "pool: {e:?}"),
        }
    }
}

impl std::error::Error for QuicShardError {}

impl From<quiche::Error> for QuicShardError {
    fn from(e: quiche::Error) -> Self {
        Self::Quiche(e)
    }
}

impl From<quiche::h3::Error> for QuicShardError {
    fn from(e: quiche::h3::Error) -> Self {
        Self::H3(e)
    }
}

impl From<std::io::Error> for QuicShardError {
    fn from(e: std::io::Error) -> Self {
        Self::Io(e)
    }
}

impl From<crate::base::PoolError> for QuicShardError {
    fn from(e: crate::base::PoolError) -> Self {
        Self::Pool(e)
    }
}

// ── État par connexion ──────────────────────────────────────────────

/// Phase du cycle de vie d'une connexion QUIC.
#[derive(Debug)]
pub enum ConnPhase {
    /// Handshake TLS en cours (quiche pas encore établi).
    Handshaking,
    /// TLS terminé, en attente du handshake applicatif sur le premier bi-stream.
    AppHandshake {
        /// Buffer d'accumulation du handshake 10 octets.
        buf: [u8; HANDSHAKE_LEN],
        /// Nombre d'octets reçus jusqu'ici.
        received: usize,
        /// Stream ID du handshake (client-initiated bidi = 0).
        stream_id: Option<u64>,
        /// Deadline monotonique (ns) au-delà de laquelle le handshake expire.
        deadline_ns: u64,
    },
    /// Négociation H3 en cours — h3::Connection créée, attente du CONNECT.
    H3Handshake {
        /// Deadline monotonique (ns) pour le CONNECT (même timeout que l'app handshake).
        deadline_ns: u64,
    },
    /// TLS + H3 + CONNECT accepté, attente du handshake applicatif sur le premier
    /// WT bi-stream. Le stream porte un préfixe varint session_id avant le handshake.
    WtAppHandshake {
        /// Buffer d'accumulation : session_id prefix + 10 octets handshake.
        buf: [u8; MAX_WT_APP_HANDSHAKE_BUF],
        /// Nombre d'octets reçus jusqu'ici.
        received: usize,
        /// Stream ID du bi-stream porteur du handshake (None tant que pas détecté).
        stream_id: Option<u64>,
        /// Longueur du varint session_id (connue après décodage du prefix).
        session_id_len: Option<usize>,
        /// Le client a fermé sa moitié send (fin reçu dans stream_recv).
        fin_received: bool,
        /// Deadline monotonique (ns) pour le handshake.
        deadline_ns: u64,
    },
    /// Session WT pleinement établie (handshake applicatif terminé).
    /// Phase de fonctionnement pour les features WT (datagrammes, bi-streams, push critique,
    /// one-shot bulk). NE PAS utiliser ConnPhase::Established qui déclencherait le code raw QUIC.
    WtSessionReady,
    /// Connexion pleinement établie — trafic datagram et stream actif.
    Established,
    /// Connexion en cours de fermeture — plus de nouveau travail accepté.
    Closing,
}

/// Buffer de payload pour les bi-streams. Pool-backed quand possible,
/// Vec fallback pour les payloads oversize (> large_pool_slot_size).
pub(super) enum PayloadBuf {
    /// Slot réservé depuis le PayloadPool (zero-alloc, zero-copy).
    Pool(crate::base::PayloadSlotReserved),
    /// Fallback Vec pour les payloads > large_pool_slot_size.
    /// NOTE: heap alloc documenté. Rare (< 0.1% des frames).
    Vec(Vec<u8>),
}

impl PayloadBuf {
    /// Vue mutable du buffer sous-jacent (pool slot ou Vec).
    #[inline]
    pub(super) fn as_mut_slice(&mut self) -> &mut [u8] {
        match self {
            PayloadBuf::Pool(slot) => slot.as_mut_slice(),
            PayloadBuf::Vec(v) => v.as_mut_slice(),
        }
    }

    /// Commit le payload et retourne le `PayloadLease`.
    /// - Pool : commit direct (0 alloc).
    /// - Vec fallback : copie (tronquée à large_slot_size) dans un large pool slot.
    ///   Retourne `None` si le large pool est saturé (event droppé).
    pub(super) fn commit(self, len: usize, pools: &Arc<TieredPayloadPool>) -> Option<PayloadLease> {
        match self {
            PayloadBuf::Pool(slot) => Some(slot.commit(len)),
            PayloadBuf::Vec(v) => {
                // Payload > large_pool_slot_size : copier les premiers octets
                // dans un large pool slot (tronqué). Le handler reçoit un payload partiel.
                match pools.try_checkout(pools.large_config().slot_size) {
                    Ok(mut slot) => {
                        let copy_len = len.min(slot.capacity());
                        slot.as_mut_slice()[..copy_len].copy_from_slice(&v[..copy_len]);
                        pools.record_oversize_truncated();
                        // NOTE: heap alloc — le Vec `v` est droppé ici (free).
                        Some(slot.commit(copy_len))
                    }
                    Err(_) => {
                        pools.record_oversize_dropped();
                        None
                    }
                }
            }
        }
    }
}

impl std::fmt::Debug for PayloadBuf {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            PayloadBuf::Pool(s) => f.debug_tuple("Pool").field(s).finish(),
            PayloadBuf::Vec(v) => f.debug_tuple("Vec").field(&v.len()).finish(),
        }
    }
}

/// État de lecture incrémental pour un bi-stream en cours de réception.
#[derive(Debug)]
pub(super) enum BiStreamReadPhase {
    /// Accumulation de l'en-tête de trame (8 octets).
    Header {
        buf: [u8; FRAME_HEADER_LEN],
        received: usize,
    },
    /// En-tête décodé, accumulation du payload dans un buffer pool-backed
    /// (PayloadBuf::Pool, zero-alloc) ou heap-allocated (PayloadBuf::Vec, fallback oversize).
    Payload {
        header: ipc_protocol::FrameHeader,
        buf: PayloadBuf,
        received: usize,
    },
    /// (WT) Lecture du varint session_id prefix sur un bi-stream WT.
    /// Buffer de 16 octets : 8 (varint max) + 8 (frame header) pour gérer
    /// le cas où stream_recv retourne le varint + le début du header en un seul read.
    WtSessionId { buf: [u8; 16], received: usize },
}

/// Compact array pour les phases de lecture bi-stream.
/// Indexé par `stream_id >> 2` (les 2 bits bas = type/direction QUIC).
/// O(1) get/insert/remove par clé stream_id.
pub(super) struct BiStreamReadMap {
    phases: ArrayVec<Option<BiStreamReadPhase>, 32>,
}

impl BiStreamReadMap {
    /// Crée une map vide. Les slots sont alloués lazily à l'insertion.
    pub(super) fn new() -> Self {
        Self {
            phases: ArrayVec::new(),
        }
    }

    /// Retourne true si le stream est déjà suivi.
    #[inline]
    pub(super) fn contains(&self, stream_id: u64) -> bool {
        self.phases
            .get((stream_id >> 2) as usize)
            .is_some_and(|s| s.is_some())
    }

    /// Retourne une référence mutable à la phase du stream, ou `None` s'il n'est pas suivi.
    /// Le décalage `>> 2` convertit un QUIC stream_id en index de slot (bits bas = type/dir).
    #[inline]
    pub(super) fn get_mut(&mut self, stream_id: u64) -> Option<&mut BiStreamReadPhase> {
        self.phases.get_mut((stream_id >> 2) as usize)?.as_mut()
    }

    /// Insère une phase pour le stream donné. Retourne false si l'index dépasse
    /// la capacité (32 slots) — le caller DOIT envoyer STOP_SENDING sur le stream.
    /// Le cap de 32 est un plafond effectif même si `max_bistreams_per_conn == 0`.
    #[inline]
    pub(super) fn insert(&mut self, stream_id: u64, phase: BiStreamReadPhase) -> bool {
        // Invariant : seuls les client-initiated bidi (sid % 4 == 0) sont trackés.
        // iter() reconstruit le stream_id via idx << 2, ce qui ne fonctionne que
        // si les 2 bits bas sont zéro. Les callers filtrent avec `sid % 4 != 0`.
        debug_assert_eq!(
            stream_id & 3,
            0,
            "BiStreamReadMap n'accepte que les client-initiated bidi (stream_id % 4 == 0)"
        );
        let idx = (stream_id >> 2) as usize;
        // Borne défensive : quiche limite les streams via initial_max_streams_bidi,
        // mais on refuse les IDs hors capacité pour éviter un resize illimité.
        if idx >= self.phases.capacity() {
            return false;
        }
        while self.phases.len() <= idx {
            self.phases.push(None);
        }
        self.phases[idx] = Some(phase);
        true
    }

    /// Retourne true si aucun bi-stream n'est suivi.
    #[cfg(test)]
    #[inline]
    pub(super) fn is_empty(&self) -> bool {
        self.phases.iter().all(|s| s.is_none())
    }

    /// Nombre de bi-streams actifs.
    #[cfg(test)]
    #[inline]
    pub(super) fn len(&self) -> usize {
        self.phases.iter().filter(|s| s.is_some()).count()
    }

    /// Itère les (stream_id, phase) actifs. stream_id reconstruit depuis l'index.
    #[cfg(test)]
    pub(super) fn iter(&self) -> impl Iterator<Item = (u64, &BiStreamReadPhase)> {
        self.phases
            .iter()
            .enumerate()
            .filter_map(|(idx, slot)| slot.as_ref().map(|phase| ((idx as u64) << 2, phase)))
    }

    /// Retire et retourne la phase du stream, ou `None` s'il n'était pas suivi.
    #[inline]
    pub(super) fn remove(&mut self, stream_id: u64) -> Option<BiStreamReadPhase> {
        self.phases.get_mut((stream_id >> 2) as usize)?.take()
    }
}

impl std::fmt::Debug for BiStreamReadMap {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let active = self.phases.iter().filter(|s| s.is_some()).count();
        f.debug_struct("BiStreamReadMap")
            .field("active", &active)
            .field("len", &self.phases.len())
            .finish()
    }
}

/// État QUIC par connexion stocké dans le slab parallèle du shard.
pub struct QuicConn {
    /// Handle de connexion quiche.
    pub conn: quiche::Connection<QuicheBufFactory>,
    /// Phase courante du cycle de vie.
    pub phase: ConnPhase,
    /// Adresse distante (cachée depuis l'accept).
    pub peer: SocketAddr,
    /// Adresse locale du listener.
    pub local: SocketAddr,
    /// Métadonnées connexion pour le shard runtime (AppConn, client_id, listener_id).
    /// Embedée dans QuicConn pour un accès O(1) via conn_entry() — pas de double slab.
    pub entry: ConnEntry,
    /// DCID client original reçu dans le paquet Initial (pour nettoyage du conn_index).
    pub(super) initial_dcid: Option<QuicConnKey>,
    /// Stream ID du push critique persistant (None tant que le stream n'est pas ouvert).
    pub(super) critical_stream_id: Option<u64>,
    /// Buffer de write partiel pour le push critique (vidé au prochain tick writable).
    pub(super) critical_pending: Vec<u8>,
    /// Offset déjà envoyé dans critical_pending.
    pub(super) critical_pending_offset: usize,
    /// Compteur de bi-streams actifs par connexion (remplace le Semaphore Tokio).
    pub(super) active_bistreams: u16,
    /// Phases de lecture bi-stream en cours. O(1) via index stream_id >> 2.
    pub(super) bistream_reads: BiStreamReadMap,
    /// Deadline quiche du prochain timeout (ns monotonique). 0 = pas de timer.
    pub(super) deadline_ns: u64,
    /// Prochain stream ID uni-directionnel serveur→client pour les one-shot bulk.
    /// Raw QUIC : commence à 7 (3 pris par le push critique).
    /// WT : commence à critical_sid + 4 (après les streams H3 + push critique).
    /// Incrémenté de 4 par usage.
    pub(super) next_server_uni_id: u64,
    /// État WebTransport (None pour les connexions raw QUIC).
    pub wt: Option<webtransport::WtConn>,
}

impl std::fmt::Debug for QuicConn {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("QuicConn")
            .field("phase", &self.phase)
            .field("peer", &self.peer)
            .field("local", &self.local)
            .finish_non_exhaustive()
    }
}

// ── État shard ──────────────────────────────────────────────────────

/// État du protocole QUIC colocalisé avec un shard runtime.
pub struct QuicShardState {
    /// Configuration quiche serveur (partagée entre toutes les connexions).
    pub(super) config: quiche::Config,
    /// Slab parallèle des connexions QUIC, indexé par ConnId.0.
    pub(super) conns: FixedSlab<QuicConn>,
    /// Index QuicConnKey → ConnId pour le routage des paquets entrants.
    pub(super) conn_index: FixedMap<QuicConnKey, ConnId>,
    /// File de connexions à flusher.
    pub(super) dirty_queue: DirtyQueue,
    /// Bitmap de déduplication pour dirty_queue.
    pub(super) dirty_mark: DirtyMark,
    /// File de connexions fermées à nettoyer (O(k) au lieu de scanner le slab O(n)).
    /// NOTE: heap alloc si > 16 connexions ferment dans le même tick (rare, mass disconnect).
    pub(super) closed_queue: SmallVec<[ConnId; 16]>,
    /// Instant de référence pour les deadlines monotoniques.
    pub(super) epoch: Instant,
    /// Buffer pré-alloué pour `quiche::Connection::send()`.
    pub(super) send_buf: Vec<u8>,
    /// RNG pour la génération de SCID aléatoires (reproductible si seedé).
    pub(super) scid_rng: fastrand::Rng,
    /// Identifiant du listener propriétaire.
    pub(super) listener_id: ListenerId,
    /// Compteur global de bi-streams actifs (remplace le Semaphore Tokio global).
    pub(super) global_active_bistreams: u32,
    /// Limite par connexion.
    pub(super) max_bistreams_per_conn: u16,
    /// Limite globale.
    pub(super) max_global_bistreams: u32,
    /// Buffer de compression réutilisable (shard mono-thread).
    pub(super) compress_buf: Vec<u8>,
    /// Buffer d'encodage de trame réutilisable.
    pub(super) frame_buf: Vec<u8>,
    /// Config H3 serveur pré-créée à l'init du shard.
    /// Réutilisée pour chaque connexion WT (0 alloc par connexion).
    pub(super) h3_config: quiche::h3::Config,
    /// Headers H3 pré-alloués pour les réponses CONNECT (0 alloc par connexion).
    pub(super) h3_responses: webtransport::H3Responses,
    /// Origins autorisés pour les connexions WT.
    pub(super) allowed_origins: Vec<Vec<u8>>,
    /// Pool tiré pour les payloads entrants (requis au construction).
    pub payload_pools: Arc<TieredPayloadPool>,
    /// Buffer QPACK pré-alloué par shard (shard single-threaded, une seule
    /// emission HEADERS à la fois). Réutilisé par toutes les connexions pour
    /// tous les appels `*_with_buf` de quiche H3. Contenu scratch — jamais lu
    /// après le retour de send_*_with_buf. Sizing : 4KB couvre 99 % des cas ;
    /// fallback `Vec` via l'API allouante si `BufferTooShort`.
    pub(super) qpack_buf: [u8; 4096],
}

impl QuicShardState {
    /// Crée un nouvel état QUIC à partir de la configuration et du pool de payloads.
    ///
    /// §172.5 — Validation au boot puis (Linux) wire-in `apply_region_mlock`
    /// sur le backing de `conns` avant le move dans `Self`. NUMA-correct :
    /// `new` tourne sur le thread shard pinné (cf. `quiche_shard_runtime.rs`
    /// comment "4d. Créer l'état QUIC + handler (first-touch : TLS, slab,
    /// tables)") — l'allocation Box + le mlock atterrissent sur le node
    /// NUMA local.
    pub fn new(
        cfg: &QuicShardConfig,
        payload_pools: Arc<TieredPayloadPool>,
    ) -> Result<Self, QuicShardError> {
        // §172.5 §2.2(b) — Validation domaine AVANT toute allocation.
        // Rejette absurde max_connections gracieusement (typed error) plutôt
        // que de laisser l'allocateur aborter sur Box::new_uninit_slice(absurde).
        cfg.validate()?;

        let config = build_quiche_config(cfg)?;
        let h3_config = webtransport::h3_server_config()?;

        // §172.5 — Build conns dans une local pour que le mlock puisse
        // l'observer avant le move dans Self.
        let conns: FixedSlab<QuicConn> = FixedSlab::with_capacity(cfg.max_connections);

        // §172.5 §3.4 — Apply la Toggle × backing matrix au backing de `conns`.
        // Linux-only (mlock2 / mlock sont des syscalls Linux) ; sur non-Linux
        // ce bloc est cfg'd out et mlock_conn_slab reste inerte (mirror de
        // mlock_pool). Pour FixedSlab le backing est toujours Box::new_uninit_slice
        // → is_huge=false → la matrice se collapse à 3 lignes :
        // Disable=no-op / Auto=OnFault si ≥ 1 MiB / Force=ForceFault.
        #[cfg(target_os = "linux")]
        {
            // R1-E-N-1 : `IS_HUGE_BACKING = false` est intrinsèque à
            // FixedSlab (Box::new_uninit_slice n'est jamais MAP_HUGETLB),
            // pas un argument variable. Constante locale plus idiomatique
            // que le magic comment `/*is_huge=*/false`.
            const IS_HUGE_BACKING: bool = false;

            let (ptr, len) = conns.backing_region();
            // SAFETY : F9-A — ptr/len viennent du backing de `conns`
            // juste alloué ; le slab est vivant pour la suite de cette
            // fonction (move dans Self plus bas). Aucun problème
            // d'aliasing : mlock2 / mlock prennent le kernel comme
            // borrower, pas une référence Rust.
            unsafe {
                crate::io::linux_uring::huge_pages::apply_region_mlock(
                    ptr,
                    len,
                    IS_HUGE_BACKING,
                    cfg.mlock_conn_slab,
                )
            }
            .map_err(QuicShardError::Io)?;
        }

        Ok(Self {
            config,
            conns,
            conn_index: FixedMap::with_capacity(cfg.max_connections * 2),
            dirty_queue: DirtyQueue::with_capacity(cfg.max_connections),
            dirty_mark: DirtyMark::with_capacity(cfg.max_connections),
            closed_queue: SmallVec::new(),
            epoch: Instant::now(),
            send_buf: vec![0u8; SEND_BUF_CAPACITY],
            scid_rng: fastrand::Rng::new(),
            listener_id: cfg.listener_id,
            global_active_bistreams: 0,
            max_bistreams_per_conn: cfg.max_bistreams_per_conn,
            max_global_bistreams: cfg.max_global_bistreams,
            compress_buf: Vec::with_capacity(4096),
            frame_buf: Vec::with_capacity(4096),
            h3_config,
            h3_responses: webtransport::H3Responses::new(),
            allowed_origins: cfg.allowed_origins.clone(),
            payload_pools,
            qpack_buf: [0u8; 4096],
        })
    }

    /// Active l'interception borrowed recv sur toutes les connexions existantes.
    /// Appelé par le shard runtime après route_rx_to_quic_borrowed pour que les
    /// nouvelles connexions acceptées utilisent la queue borrowed.
    pub fn enable_borrowed_recv_all(&mut self) {
        for (_, qc) in self.conns.iter_mut() {
            qc.conn.dgram_recv_set_borrowed();
        }
    }

    /// Retourne le nombre de connexions actives.
    pub fn active_connections(&self) -> usize {
        self.conns.len()
    }

    /// Accès mutable à une connexion par index slab (pour enrichir les events).
    pub fn conn_mut(&mut self, slab_key: usize) -> Option<&mut QuicConn> {
        self.conns.get_mut(slab_key)
    }

    /// Retourne la prochaine deadline en Duration, ou None.
    /// Scan les connexions pour le minimum de deadline_ns (inline, O(n) — même
    /// complexité que l'ancien TimerTable::earliest(), sans la structure auxiliaire).
    pub fn next_timeout(&self) -> Option<Duration> {
        let now_ns = self.epoch.elapsed().as_nanos() as u64;
        let mut earliest: Option<u64> = None;
        for (_, qc) in self.conns.iter() {
            if qc.deadline_ns > 0 {
                earliest = Some(match earliest {
                    Some(e) => e.min(qc.deadline_ns),
                    None => qc.deadline_ns,
                });
            }
        }
        earliest.map(|d| Duration::from_nanos(d.saturating_sub(now_ns)))
    }

    /// §172.11.7 — raw pointer to a `QuicConn` for ASBB spin-time prefetch.
    ///
    /// Returns the address of the slab entry indexed by `conn_id`, or
    /// `core::ptr::null()` when the slot is vacant. The pointer is
    /// non-owning and only valid for `prefetch_t0` (never for load /
    /// store / construct a `&QuicConn`). PREFETCH/PRFM never fault, even
    /// on `null` — see `crate::base::prefetch::prefetch_t0` SAFETY.
    ///
    /// **Spec deviation §172.11.7**: the plan body assumed a
    /// `Vec<Option<QuicConn>>` storage shape per a §172.8.3 design
    /// that did not materialize. Actual storage is `FixedSlab<QuicConn>`
    /// (§172.5 post-rewrite : `Box<[MaybeUninit<QuicConn>]>` + occupancy
    /// bitmap + sidecar free-list ; pre-2026-05-15 : `slab::Slab` inside)
    /// — `conn_ptr` returns a null pointer when the slot is vacant rather
    /// than `Option<*const QuicConn>` so the caller can feed the result
    /// directly to `prefetch_t0` without an `Option::unwrap_or` branch.
    #[inline]
    pub fn conn_ptr(&self, conn_id: ConnId) -> *const QuicConn {
        match self.conns.get(conn_id.0 as usize) {
            Some(c) => c as *const QuicConn,
            None => core::ptr::null(),
        }
    }

    /// §172.11.7 — emit prefetch hints for the wake path during ASBB spin.
    ///
    /// Called once at the start of the spin window (before the work-detect
    /// busy loop) so the structures touched immediately at wake — head of
    /// `dirty_queue`, the next pool slot, and the second `dirty_queue`
    /// entry — are L1-hot when the spin breaks on `IORING_SQ_TASKRUN`
    /// or a `dirty_queue` push. Wake-path gain ~50-100 ns per cycle
    /// (cache-hot pointers at the first post-spin access).
    ///
    /// This emits prefetch hints only — it does **not** replace the
    /// canonical §172.10.10.3 spin-loop work-detect gate (R-log iter 135
    /// Agent 14 audit C). The shard tick wire-in
    /// (`F-§172.10.10.3-shard-tick-wire`) calls this helper once before
    /// entering the busy loop, then runs the canonical
    /// `IORING_SQ_TASKRUN` / `dirty_queue.is_empty()` gate.
    ///
    /// **Spec deviation §172.11.7**: the plan body placed this helper
    /// in `io::linux_uring::spin_controller`. We host it on
    /// `QuicShardState` instead — the ASBB spin lives in the io_uring
    /// shard tick loop but the targets (`dirty_queue`, `payload_pools`,
    /// `conns`) all belong to the QUIC protocol layer. Keeping the
    /// helper here preserves layering (`spin_controller` does not depend
    /// on `protocols::quic`) and lets the helper read `pub(super)`
    /// fields without forwarding accessors.
    #[inline]
    pub fn emit_wake_prefetch(&self) {
        // SAFETY: F9-D non-owning. `prefetch_t0` is a pure cache hint —
        // PREFETCH/PRFM never fault, even on null or unmapped pointers
        // (see `crate::base::prefetch::prefetch_t0` SAFETY).
        unsafe {
            if let Some(head) = self.dirty_queue.peek() {
                prefetch_t0(self.conn_ptr(head));
            }
            if let Some(p) = self.payload_pools.peek_next_free() {
                prefetch_t0(p);
            }
            if self.dirty_queue.len() > 1 {
                if let Some(next) = self.dirty_queue.peek_at(1) {
                    prefetch_t0(self.conn_ptr(next));
                }
            }
        }
    }
}

// ── Helpers internes ────────────────────────────────────────────────

/// Génère un server connection ID aléatoire.
/// [0..8] = octets aléatoires, [8..10] = listener_id, [10..16] = aléatoire.
pub(super) fn generate_scid(state: &mut QuicShardState) -> [u8; LOCAL_CID_LEN] {
    let mut scid = [0u8; LOCAL_CID_LEN];
    let r0 = state.scid_rng.u64(..).to_ne_bytes();
    scid[..8].copy_from_slice(&r0);
    scid[8..10].copy_from_slice(&state.listener_id.to_le_bytes());
    let r1 = state.scid_rng.u64(..).to_ne_bytes();
    scid[10..16].copy_from_slice(&r1[..6]);
    scid
}

/// Compresse le payload si > COMPRESSION_THRESHOLD. Retourne (data, flags).
/// Le buffer `compress_buf` est réutilisé entre les appels (pré-alloué sur le shard).
#[inline]
pub(super) fn compress_payload<'a>(
    payload: &'a [u8],
    compress_buf: &'a mut Vec<u8>,
) -> (&'a [u8], u8) {
    if payload.len() > COMPRESSION_THRESHOLD {
        compress_buf.clear();
        if crate::charting_wire::zstd_ctx::compress_into(payload, 1, compress_buf) {
            return (compress_buf.as_slice(), FLAG_ZSTD_COMPRESSED);
        }
    }
    (payload, 0)
}

/// Marks a QUIC connection dirty with bitmap-based dedup.
///
/// §172.8 C-B3 — bitmap is set ONLY after a successful `push`. If the queue
/// is full, the mark is not applied so the next call has a chance to retry.
/// The previous implementation set the bit before push (via the side-effect
/// of `mark()`) — when push failed the dedup gate permanently starved the
/// connection.
#[inline]
pub(super) fn mark_dirty(
    dirty_queue: &mut DirtyQueue,
    dirty_mark: &mut DirtyMark,
    conn_id: ConnId,
) {
    let idx = conn_id.0 as usize;
    if let Some(true) = dirty_mark.is_marked(idx) {
        return;
    }
    if dirty_queue.push(conn_id) {
        let _ = dirty_mark.mark(idx);
    }
}

/// Pousse un événement si la capacité le permet (zero-alloc guard).
/// Tous les sites d'émission DOIVENT passer par cette fonction — un `events.push()`
/// direct contournerait le guard et provoquerait une réallocation Vec (heap alloc hot path).
#[inline]
pub(super) fn emit_event(events: &mut Vec<AppEvent>, event: AppEvent) {
    debug_assert!(
        events.capacity() > 0,
        "emit_event appelé sur un Vec sans capacité — take_events sans restore_events ?"
    );
    if events.len() < events.capacity() {
        events.push(event);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::charting_wire::ipc_protocol::FRAME_HEADER_LEN;

    // ── BiStreamReadMap ──────────────────────────────────────────────

    fn header_phase() -> BiStreamReadPhase {
        BiStreamReadPhase::Header {
            buf: [0u8; FRAME_HEADER_LEN],
            received: 0,
        }
    }

    fn wt_session_phase() -> BiStreamReadPhase {
        BiStreamReadPhase::WtSessionId {
            buf: [0u8; 16],
            received: 0,
        }
    }

    #[test]
    fn bistream_map_insert_get_remove_client_bidi() {
        // Client bidi IDs : 0, 4, 8, 12, ...
        let mut map = BiStreamReadMap::new();
        assert!(map.is_empty());

        assert!(map.insert(0, header_phase()));
        assert!(map.insert(4, header_phase()));
        assert!(map.insert(8, header_phase()));
        assert_eq!(map.len(), 3);

        assert!(map.contains(0));
        assert!(map.contains(4));
        assert!(map.contains(8));
        assert!(!map.contains(12));

        assert!(map.get_mut(4).is_some());
        assert!(map.get_mut(12).is_none());

        // Remove stream 4
        let removed = map.remove(4);
        assert!(removed.is_some());
        assert!(!map.contains(4));
        assert_eq!(map.len(), 2);

        // Remove stream 0 et 8
        assert!(map.remove(0).is_some());
        assert!(map.remove(8).is_some());
        assert!(map.is_empty());
    }

    #[test]
    fn bistream_map_wt_streams_session_id_phase() {
        // WT bi-streams : client bidi IDs typiques 8, 12, 16, 20, ...
        // (0 = CONNECT, 4 = handshake, 8+ = données)
        let mut map = BiStreamReadMap::new();
        assert!(map.insert(8, wt_session_phase()));
        assert!(map.insert(12, wt_session_phase()));
        assert!(map.insert(16, header_phase()));
        assert_eq!(map.len(), 3);

        // Vérifier les index : 8→2, 12→3, 16→4
        assert!(map.contains(8));
        assert!(map.contains(12));
        assert!(map.contains(16));
        assert!(!map.contains(4)); // filtré en amont
        assert!(!map.contains(20)); // pas encore inséré

        // Mélange Header + WtSessionId coexiste
        assert!(matches!(
            map.get_mut(8).unwrap(),
            BiStreamReadPhase::WtSessionId { .. }
        ));
        assert!(matches!(
            map.get_mut(16).unwrap(),
            BiStreamReadPhase::Header { .. }
        ));
    }

    #[test]
    fn bistream_map_remove_nonexistent_returns_none() {
        let mut map = BiStreamReadMap::new();
        // Map vide — pas de panic
        assert!(map.remove(0).is_none());
        assert!(map.remove(100).is_none());
        assert!(map.remove(128).is_none()); // hors capacité, retourne None

        // Insérer puis retirer deux fois
        assert!(map.insert(4, header_phase()));
        assert!(map.remove(4).is_some());
        assert!(map.remove(4).is_none()); // déjà retiré

        // Index dans la plage du Vec interne mais slot None
        assert!(map.remove(0).is_none()); // idx 0, mais jamais inséré
    }

    #[test]
    fn bistream_map_insert_beyond_capacity_returns_false() {
        let mut map = BiStreamReadMap::new();
        // Capacité = 32 slots. stream_id >> 2 >= 32 → false.
        // stream_id = 128 → idx = 32 → hors capacité (premier client bidi hors range)
        assert!(!map.insert(128, header_phase()));
        // stream_id = 256 → idx = 64 → largement hors capacité
        assert!(!map.insert(256, header_phase()));
        assert!(map.is_empty());

        // stream_id = 124 → idx = 31 → dernier slot valide
        assert!(map.insert(124, header_phase()));
        assert!(map.contains(124));
    }

    #[test]
    fn bistream_map_overwrite_existing_slot() {
        let mut map = BiStreamReadMap::new();
        assert!(map.insert(4, header_phase()));
        // Ré-insérer au même index écrase l'ancien
        assert!(map.insert(4, wt_session_phase()));
        assert_eq!(map.len(), 1);
        // Vérifier que c'est bien la nouvelle phase
        let phase = map.get_mut(4).unwrap();
        assert!(matches!(phase, BiStreamReadPhase::WtSessionId { .. }));
    }

    #[test]
    fn bistream_map_iter_reconstructs_stream_ids() {
        let mut map = BiStreamReadMap::new();
        assert!(map.insert(0, header_phase())); // idx 0 → stream_id 0
        assert!(map.insert(8, header_phase())); // idx 2 → stream_id 8
        assert!(map.insert(12, header_phase())); // idx 3 → stream_id 12

        let ids: Vec<u64> = map.iter().map(|(s, _)| s).collect();
        assert_eq!(ids, vec![0, 8, 12]);
    }
}
