# Proposition d’API publique ZeroIO

> Cette proposition décrit l’API `Io`, ses événements et ses tampons. Les signatures, les garanties et le support des plateformes constituent des objectifs de conception.

## Représentation des paquets et des événements

- `RecvPacket` (96 octets) est produit par le backend dans `RecvBatch` et reste limité au cycle courant. Il contient les adresses, l’index de slot, la génération, l’identifiant du pool, la longueur et les métadonnées du paquet. `pool.borrow_from_raw(&rp)` reconstitue un `Slot<'p, 'b, Borrowed>` après contrôle des bornes, de la génération et du pool.
- `IoEvent` est un descripteur `Copy` de 32 octets au plus pour la file SPSC. Il porte un `PayloadDescriptor` de 16 octets pour le pool de paquets, ou un `PayloadLease` de 16 octets pour le pool partagé. `next_event()` reconstruit un emprunt sur le slot à partir du descripteur.
- `OwnedSlot` permet de garder un slot emprunté au-delà du cycle courant. Les invariants de possession et de partage restent ceux du typestate du pool.

## Choix de routage

Le format QUIC-LB Plaintext minimal utilise un identifiant serveur sur 14 bits. Le noyau distribue les paquets initiaux par hachage du quadruplet réseau. Les paquets de handshake et 1-RTT utilisent l’identifiant serveur. La rotation de configuration, les tags d’intégrité et le filtrage DDoS dans le programme BPF sont reportés. La section sur le routage multi-shard décrit cette variante sous le nom R3.7.

---

## Contexte

Le moteur fournit déjà `ProtocolHandler`, `TxSink`, `ShardResources` et `run_tick()`. La proposition ajoute une façade synchrone `Io`, des événements indépendants du protocole et une interface de réception et d’envoi adossée au pool. La première intégration envisagée est UDP, puis un client QUIC.

### Capacités visées par plateforme

Les "Trois Zeros" (zero alloc, zero copy, zero lock) sont des proprietes de
l'architecture. Les **gains absolus** dependent du backend I/O :

| Capacite | Linux (`io_uring`) | macOS (`kqueue`, proposé) | Windows (RIO, proposé) |
|----------|-------------------|-------------------------|------------------------|
| Zero-copy RX (pool → user) | ✅ lifetime-scoped | ✅ lifetime-scoped | ✅ lifetime-scoped |
| Zero-copy TX (user → kernel) | ✅ sendmsg_zc | ❌ 1 memcpy (sendmsg) | ✅ RIO registered bufs |
| Registered buffers (skip get_user_pages) | ✅ io_uring | ❌ non disponible | ✅ RIO registered bufs |
| Provided buffer ring (0 SQE/recv) | ✅ io_uring 5.19+ | ❌ non disponible | ❌ non disponible |
| SQPOLL (0 syscall) | ✅ io_uring | ❌ non disponible | ❌ non disponible |
| Batch submit | ✅ io_uring (N ops/enter) | ❌ 1 kevent par op | ✅ RIO (dequeued batch) |
| Futex wakeup via I/O ring | ✅ IORING_OP_FUTEX_WAIT | ❌ pipe/eventfd fallback | ❌ Event fallback |
| **Kernel minimum** | **>= 6.7** (futex2 + pbuf ring) | **>= 14 (Sonoma)** | **>= 10 1809** (RIO) |

La façade vise des types communs aux trois plateformes. Les chemins critiques et les capacités effectives dépendent du backend.

**Kernel minimum :** Linux >= 6.7 est le plancher (requis par `IORING_OP_FUTEX_WAIT`
step 7.1b). Toutes les optimisations io_uring (pbuf ring, registered bufs, SQPOLL)
sont disponibles a ce niveau. Pas de fallback pour kernels anciens.

---

## Choix de conception

| # | Decision | Choix |
|---|----------|-------|
| 1 | Nom du crate | `zero-io` (Rust ident: `zero_io`) |
| 2 | AppEvent → IoEvent | Remplacement en place. IoEvent est protocol-agnostique, ≤32B Copy. |
| 3 | Structure crate | Un seul crate. Modules engine `pub` pour usage avance. `Io` pour usage simple. |
| 4 | API publique | Synchrone : `poll()` + `next_event()`. Pas d'async, pas de callbacks. |
| 5 | Zero-copy recv | `Event<'poll>` avec references scopees dans les pool slots. |
| 6 | Zero-copy send | `SendBuffer` wrappe un `TxBuf` — IS le pool slot. |

---

## Modules proposés

La façade `Io` et ses types publics seraient regroupés dans `src/public/`, avec des modules dédiés aux événements, aux tampons d’envoi et à la configuration.

---

## Sous-etape 173.3 — Generaliser AppEvent → IoEvent

### 173.3a — Definir IoEvent

Remplacer `AppEvent` (5 variants QUIC-specifiques) par `IoEvent` (protocol-agnostique).

Note : TCP et QUIC utilisent le meme modele push — `StreamFrame` (donnees dans
PayloadLease). Toutes les plateformes (io_uring, kqueue, RIO) font recv dans un
pool slot. Pas de modele pull (StreamReadable supprime). Kernel minimum : Linux >= 6.7.

Note : `flush_streams<T: StreamSink>()` est defini dans step 171.3 (amendement)
sur le trait `ProtocolHandler` avec default no-op. (`route_stream_data` est dead code
dans le modele push-only — conserve comme default no-op pour compatibilite forward.)

```rust
/// Evenement protocol-agnostique emis par tout handler.
/// ≤ 32 bytes, Copy, pour efficacite SPSC ring.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IoEvent {
    /// Datagramme brut recu sur un endpoint lie (UDP). Pas de connexion.
    /// Le descripteur de 16 octets est construit à partir du slot emprunté.
    DatagramRecv {
        endpoint: EndpointId,    // 2B
        from: u32,               // 4B — index dans la addr table per-tick
        payload: PayloadLease,   // 16B — zero-copy dans le pool slot (§172a.5.8 propagation)
    },

    /// Connexion etablie (QUIC, TCP, WT).
    Connected {
        conn_id: ConnId,         // 4B
        protocol: Protocol,      // 1B
    },

    /// Connexion fermee. error_code = QUIC/H3 error code (0 = no error).
    /// reason_idx = index dans une table per-tick (resolu en &[u8] dans Event<'poll>).
    Disconnected {
        conn_id: ConnId,         // 4B
        error_code: u64,         // 8B — QUIC APPLICATION_CLOSE / TRANSPORT_CLOSE code
        reason_idx: u16,         // 2B — index dans reason table (resolu en &'poll [u8])
    },
    // total: 1 + 4 + 8 + 2 = 15B ≤ 32B ✓

    /// Datagramme recu sur une connexion (QUIC, WT).
    ConnDatagram {
        conn_id: ConnId,         // 4B
        kind: MessageKind,       // 1B (typed — voir §"Nouveaux types associes")
        payload: PayloadLease,   // 16B
    },

    /// Frame fiable recue sur un stream (QUIC, TCP, WT).
    StreamFrame {
        conn_id: ConnId,         // 4B
        stream_id: u32,          // 4B — voir note alignement L322 (Option B retenue)
        kind: MessageKind,       // 1B (typed — WsText/WsBinary/MqttPacket/...)
        payload: PayloadLease,   // 16B
    },

    // StreamReadable et StreamWritable SUPPRIMES (amendment 2026-04-13).
    // Toutes les plateformes (io_uring, kqueue, RIO) font recv dans un pool slot
    // et emettent StreamFrame. Pas de modele pull. Kernel minimum >= 6.7.

    /// Session transport prete (WT: H3 CONNECT 200 accepte).
    SessionReady {
        conn_id: ConnId,         // 4B
    },

    // ── QUIC avance (step 175.7-175.9) ─────────────────
    // Variantes declarees dans step 173, implementees dans step 175.

    /// Chemin de connexion migre (client IP changed, RFC 9000 §9). QUIC only.
    PathMigration {
        conn_id: ConnId,         // 4B
        old_peer: u32,           // 4B — index dans addr table per-tick
        new_peer: u32,           // 4B — index dans addr table per-tick
    },
    // total: 1 + 4 + 4 + 4 = 13B ≤ 32B ✓

    /// Donnees 0-RTT recues avant handshake complet (RFC 9000 §4.6.1). QUIC only.
    EarlyData {
        conn_id: ConnId,         // 4B
        stream_id: u32,          // 4B — Option B (cf. note alignement)
        payload: PayloadLease,   // 16B
    },
    // total: 1 + 4 + 4 + 16 = 25B ≤ 32B ✓

    // ── Stream lifecycle (RFC 9000 §19.4, §19.5) ─────
    // Emis quand le peer reset un stream ou demande l'arret d'envoi.

    /// Stream reset par le peer (RESET_STREAM recu, RFC 9000 §19.4).
    /// Le stream est ferme dans la direction recv. error_code = code applicatif.
    StreamReset {
        conn_id: ConnId,         // 4B
        stream_id: u32,          // 4B — Option B
        error_code: u64,         // 8B
    },
    // total: 1 + 4 + 4 + 8 = 17B ≤ 32B ✓

    /// Peer demande l'arret d'envoi sur un stream (STOP_SENDING, RFC 9000 §19.5).
    /// Le stream est ferme dans la direction send. error_code = code applicatif.
    StopSending {
        conn_id: ConnId,         // 4B
        stream_id: u32,          // 4B — Option B
        error_code: u64,         // 8B
    },
    // total: 1 + 4 + 4 + 8 = 17B ≤ 32B ✓

    // ── Pool pressure ──
    // RETIRE de IoEvent. PoolPressure n'est pas un event reseau — il n'a pas
    // de ConnId, ce qui casse la niche optimization du compilateur et risque
    // de pousser size_of::<IoEvent>() au-dela de 32B.
    // La pression pool est signalee via Io::pool_pressure() (methode pull,
    // appelee par l'utilisateur apres poll()) ou via un callback optionnel.
    // Voir section 173.7 pour le design.

    // ── HTTP (feature "http") ───────────────────────────
    // Ces variantes sont DECLAREES dans step 173 (ici) pour figer le design
    // IoEvent ≤32B et la stabilite ABI. L'IMPLEMENTATION (emission des events,
    // parsing HTTP, resolution dans Event<'poll>) est dans step 179.
    // En step 173, ces variantes existent dans l'enum mais ne sont jamais emises.
    //
    // Le pattern meta_idx : les headers/path sont trop gros pour 32B,
    // donc un index dans une table per-tick (ArrayVec<HttpMeta, 256>) est
    // utilise. 256 = MAX_EVENTS_PER_TICK (HTTP/2 SETTINGS_MAX_CONCURRENT_STREAMS
    // default = 100, certains servers vont a 1000+). Saturation = drop event +
    // counter `http_meta_table_overflow` ; documente dans step 178/179.
    // Le public Event<'poll> resout l'index en references.

    /// Requete HTTP recue (server). feature "http".
    #[cfg(feature = "http")]
    HttpRequest {
        conn_id: ConnId,         // 4B
        request_id: u32,         // 4B
        method: HttpMethod,      // 1B
        meta_idx: u16,           // 2B — index dans HttpMeta table per-tick
    },
    // total: 1 + 4 + 4 + 1 + 2 = 12B ≤ 32B ✓

    /// Reponse HTTP recue (client). feature "http".
    #[cfg(feature = "http")]
    HttpResponse {
        conn_id: ConnId,         // 4B
        request_id: u32,         // 4B
        status: u16,             // 2B
        meta_idx: u16,           // 2B
    },
    // total: 1 + 4 + 4 + 2 + 2 = 13B ≤ 32B ✓

    /// Chunk body HTTP streaming. feature "http".
    #[cfg(feature = "http")]
    HttpBodyChunk {
        conn_id: ConnId,         // 4B
        request_id: u32,         // 4B
        payload: PayloadLease,   // 16B — zero-copy
        fin: bool,               // 1B
    },
    // total: 1 + 4 + 4 + 16 + 1 = 26B ≤ 32B ✓
}

// Assertion compile-time inconditionnelle (pas derriere #[cfg(test)]).
// Verifiee pour TOUTES les combinaisons de features via `cargo check --all-features`.
// Si padding pousse au-dela de 32B, shrink request_id u32 → u16 (65535 suffisant).
const _: () = assert!(std::mem::size_of::<IoEvent>() <= 32);

> **Amendment DX 2026-04-15:** Resolution: `#[non_exhaustive]` on public `Event<'poll>` (which has
> references, not size-constrained). `IoEvent` (internal, Copy, SPSC ring) does NOT get
> `#[non_exhaustive]` — it keeps the strict `size_of <= 32` invariant. New IoEvent variants require
> explicit size audit. This separation resolves the tension: the public API is extensible,
> the internal transport is fixed-size.

// ⚠️ ATTENTION ALIGNEMENT (audit correctness 2026-04-14, mise a jour 2026-04-25) :
// Les totaux par-variant ci-dessus sont les DONNEES brutes, pas la taille enum.
// Sous `#[repr(C, u8)]` Rust lower l'enum a `{ tag: u8, fields: union<...> }` ou
// le tag est OUTSIDE le union, et l'union prend l'alignement maximal des variants.
// Avec stream_id: u64, align(union) = 8 → tag(1) + pad(7) + union(>=24) = 40B.
//
// L'Option A initialement proposee ([u8 disc][u8 kind][u16 pad][u32 conn_id][u64 stream_id]
// [PayloadLease 16B] = 32B) est mathematiquement INCORRECTE — elle place le tag
// dans la variant, ce qui ne correspond pas au layout `repr(C, u8)`. Verifie avec
// rustc 1.87 + size_of: le const assert L303 echoue. Option A ABANDONNEE.
//
// DECISION RETENUE : Option B (stream_id: u32). align(union) = 4 → tag(1) + pad(3) +
// union(<=24) <= 28B avec marge. PayloadLease est align 4 (16B). conn_id u32 align 4.
// MessageKind u8. Total enum size verifie a 28B sur x86_64 et aarch64.
//
// Cout Option B : QUIC RFC 9000 §2.1 autorise stream_id jusqu'a 2^62. u32 = 2^32 streams
// par connexion. En pratique, une connexion HTTP/2 ou QUIC voit < 1M streams sur sa
// duree de vie ; u32 wrap (apres ~4G streams ouverts) signifierait une connexion ouverte
// pendant des annees a haute frequence. Documente comme limite v1 ; un step v2 ulterieur
// peut etendre via PayloadLease packing (Option C) ou repr explicite si requis.
//
// CI gate : `cargo check --all-features` exerce le const assert sur tous les targets
// (Linux x86_64, Linux aarch64, macOS aarch64, Windows x86_64). Toute regression
// echoue le build.
```

**Backend output vs IoEvent persistence model post-§172a.5 :** // §172a.5.8 propagation

Le backend et la file d’événements utilisent deux représentations distinctes.

1. **`RecvPacket` (96 octets)** est produit par le backend dans `RecvBatch`.
   Une assertion à la compilation vérifie sa taille de 96 octets
   (slot_idx + generation + pool_id + offsets + addr SocketAddr×2 + listener_id +
   segment_size). Pas Copy strictement parlant — porte SocketAddr — mais traversé
   par valeur dans le tick-frame du shard, jamais persisté hors tick.

2. **`PayloadLease` 16 B = descripteur IoEvent** (Copy, niveau handler/SPSC ring).
   Reconstruit depuis le `Slot<SharedRead>` ou `Slot<Borrowed>` via `slot.to_lease(offset, len)`
   au moment du push IoEvent. Vit dans IoEvent (qui DOIT être Copy ≤ 32 B pour SPSC ring,
   cf. const_assert L348). Un `PayloadLease` = slot_idx + generation + pool_id + offset +
   len = 16 B. C'est le descripteur IPC remote-ipc + handler-level persistence layer.

**Pipeline complet (path RX UDP)** :

```
NIC → io_uring CQE → backend route_rx_packet → RecvPacket 96 B → RecvBatch[]
                                                      │
                                                      ▼
                                    handler `pool.borrow_from_raw(&rp)`
                                                      │
                                                      ▼
                                   Slot<'p,'b,Borrowed> (typestate single-owner)
                                                      │
                                          [optionnel : share_into::<N>]
                                                      │
                                                      ▼
                          [Slot<'p,'b,SharedRead>; N] (GRO fanout, §172a.5.5)
                                                      │
                                          slot.to_lease(offset, len)
                                                      │
                                                      ▼
                                       PayloadLease 16 B → IoEvent (Copy)
                                                      │
                                                      ▼
                                     SPSC ring → handler dispatch
```

**Pourquoi cette séparation** : RecvPacket porte les métadonnées source réseau (from/to
SocketAddr ×2 = 32 B chacun = 64 B juste pour les addrs) qui n'ont pas leur place dans
chaque IoEvent ≤ 32 B (perdraient l'invariant SPSC ring efficient). À la place, l'addr
table per-tick (§174 `addr_table: ArrayVec<SocketAddr, 256>`) résout `from: u32` →
`SocketAddr` au moment du `Event<'poll>` public. Le descripteur 16 B `PayloadLease`
suffit pour le payload (slot+gen+offset+len) ; les addrs vivent dans la table.

**Typestate single-owner garanti** : `borrow_from_raw` retourne `Option<Slot<Borrowed>>`
(typestate single-owner ; brand-lifetime garantit cross-pool-defense compile-time +
`pool_id` defense-in-depth runtime). `share_into::<const N>(self)` consume le Slot et
retourne `[Slot<SharedRead>; N]` owned array (sig production
`src/base/slot.rs::Slot<Borrowed>::share_into`). `TxPacket<'p, 'b>` 120 B porte directement
`Slot<'p, 'b, Committed>` (32 B typestate, brand-generic) sur le path TX — pas de
descriptor 16 B distinct côté TX (le batch garde l'ownership typestate full).

`Slot<'pool, 'brand, S: SlotState>` (32 B, cf. 172a §172a.1) est le **wrapper
typestate** user-facing : `Reserved → Committed → InFlight → Completed →
Borrowed → SharedRead`. Auto-release Drop. `TxBuf<'p, 'b> = Slot<'p, 'b, Reserved>`.

Le public `Event<'poll>` résout `PayloadLease` en `&'poll [u8]` via le facade pool
(`pool.borrow_from_lease(...)` ou équivalent), retournant un `Slot<Borrowed>` qui
borrow-walks le slot ptr — l'utilisateur voit le `&[u8]` final, jamais le descriptor
ni le `Slot`. Pour conserver les données au-delà du cycle poll : `Io::detach_event_data()
-> OwnedSlot` qui prend `Slot<Borrowed>` (Send via 172a.5 brand seal, !Sync per
audit-shared-read invariant ; post-§172a.5.5 `share_into::<N>` GRO fanout primitive).

172a §STEP174 dit "UdpHandler utilise Slot<S> nativement. Zero usage PacketBufLease (legacy)."
→ applique au layer **handler runtime** (le slot typestate est l'ownership canonique).
Le layer **IoEvent** (Copy ≤ 32 B SPSC ring) reste sur descripteur 16 B
`PayloadDescriptor` (slot_idx + generation + pool_id + offset + len) reconstruit
depuis le `Slot<Borrowed>` via accessors `slot.slot_idx() / .pool_id() /
.generation()` — distinct du `PayloadLease` 16 B (`base/pool.rs`) qui sert
le `PayloadPool` RAM-shared (refcount applicatif `remaining_shards`). Helper
`Slot::to_payload_descriptor` à wirer côté code lors du 174.1 implementation.
L'invariant taille SPSC ring (Copy ≤ 32 B) est non-négociable.

Nouveaux types associes :

```rust
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
#[non_exhaustive]
pub enum Protocol {
    Udp = 0,
    Tcp = 1,
    Quic = 2,
    WebTransport = 3,
    WebSocket = 4,
    /// Unix Domain Socket. Ajoute en step 176.8 (`uds_listen`/`uds_connect`).
    /// Visible ici pour figer la table de discriminants ; emission en 176.
    Unix = 5,
}

/// Type de message pour les protocoles cadres (WebSocket, gRPC, MQTT, ...).
/// Remplace l'ancien `msg_type: u8` opaque dans `Event::StreamFrame` /
/// `Event::ConnDatagram`. Typed = 0 mistake possible quand le consumer
/// route entre protocoles.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
#[non_exhaustive]
pub enum MessageKind {
    /// Stream binaire generique (TCP brut, QUIC stream sans framing applicatif).
    Binary = 0,
    /// WebSocket text frame (UTF-8). Voir RFC 6455 opcode 0x1.
    WsText = 1,
    /// WebSocket binary frame. Voir RFC 6455 opcode 0x2.
    WsBinary = 2,
    /// MQTT control packet header byte (PUBLISH, SUBSCRIBE, etc.). Voir 188b.
    MqttPacket = 3,
    /// gRPC frame (5B header + protobuf). Voir 186.
    GrpcFrame = 4,
    /// FIX text message (tag=value). Voir 193.
    FixText = 5,
    /// SBE binary message (fixed-offset flyweight). Voir 194.
    Sbe = 6,
    /// Application-defined. Le u8 brut peut etre extrait via `kind.as_u8()`.
    /// Espace reserve [128..=255] pour usage user-defined.
    User(u8) = 7,
}

impl MessageKind {
    pub const fn as_u8(self) -> u8 {
        match self {
            MessageKind::Binary => 0,
            MessageKind::WsText => 1,
            MessageKind::WsBinary => 2,
            MessageKind::MqttPacket => 3,
            MessageKind::GrpcFrame => 4,
            MessageKind::FixText => 5,
            MessageKind::Sbe => 6,
            MessageKind::User(b) => b,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(transparent)]
pub struct EndpointId(pub u16);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(transparent)]
pub struct StreamId(pub u64);

#[cfg(feature = "http")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum HttpMethod {
    Get = 0, Post = 1, Put = 2, Delete = 3, Patch = 4,
    Head = 5, Options = 6, Connect = 7, Trace = 8,
}
```

- [ ] Definir `IoEvent` + `Protocol` + `EndpointId` + `StreamId`
- [ ] Assertion taille : `const _: () = assert!(size_of::<IoEvent>() <= 32);` (lib.rs, unconditional, all-features ; remplace l'ancienne Kani P2.1 — RETIRE en 172c car const-assert suffit)
- [ ] Invariant addr_table index : structurel (`from = table.len()` avant push) — note 172c P2.4 RETIRE, unit test seulement
- [ ] Supprimer `AppEvent`, `AppConn`, `RawQuicState`, `WebTransportSessionState`
- [ ] Les variantes `#[cfg(feature = "http")]` (HttpRequest, HttpResponse, HttpBodyChunk)
  sont declarees dans l'enum mais jamais emises en step 173. Elles seront emises par
  HttpHandler dans step 179. Leur presence ici fige le design ≤32B et la stabilite ABI.

### 173.3b — Production des événements QUIC

Correspondance :
- `AppEvent::Connected { conn_id, client_id, app }` → `IoEvent::Connected { conn_id, protocol: Protocol::Quic }` (ou `WebTransport`)
- `AppEvent::Disconnected { conn_id, reason }` → `IoEvent::Disconnected { conn_id, error_code, reason_idx }`
  (`error_code` vient de `quiche::Connection::peer_error()` ou `local_error()`.
   `reason_idx` pointe dans une table per-tick `ArrayVec<ArrayVec<u8, 128>, 64>`
   pour la reason phrase — 64 disconnections par tick (anciennement 16, eleve pour
   reset storms et DDoS). Saturation : reason_idx = u16::MAX → reason resolue en `b""`
   plutot que dropper l'event ; counter `disconnect_reason_overflow`. Table stockee
   dans le handler (QuicHandler.reason_table), clear par reset_tick() au debut du
   cycle suivant.)
- `AppEvent::RequestFrame` → `IoEvent::StreamFrame`
- `AppEvent::DatagramFrame` → `IoEvent::ConnDatagram`
- `AppEvent::SessionReady` → `IoEvent::SessionReady`
- Nouveau : `IoEvent::StreamReset` — emis quand quiche signale RESET_STREAM dans `process_dirty`
- Nouveau : `IoEvent::StopSending` — emis quand quiche signale STOP_SENDING dans `process_dirty`

Le transport expose le protocole de chaque connexion. L’application reste responsable de ses propres identifiants et métadonnées.

- [ ] Adapter les appels à `emit_event` dans le protocole QUIC.
- [ ] Mettre a jour `drain_events` : `ArrayVec<IoEvent, 256>`
- [ ] Mettre a jour `QuicShardState.events` : `ArrayVec<IoEvent, MAX_EVENTS_PER_TICK>`

### Vérification proposée

- Couvrir la production et la consommation des événements dans les tests QUIC et WebTransport.
- Vérifier à la compilation que `size_of::<IoEvent>() <= 32`.

---

## Sous-etape 173.4 — Public Event<'poll> (zero-copy scope)

Le `IoEvent` interne est Copy (pour SPSC rings). Le public `Event<'poll>` resout
les leases en references `&'poll [u8]` scopees.

**Garantie d'ordre :** au sein d'une meme connexion, les events sont en ordre causal
(Connected avant StreamFrame, StreamFrame avant StreamReset). Entre connexions
differentes, l'ordre n'est pas garanti — les events de conn A et conn B peuvent
etre entrelaces dans n'importe quel ordre. Documente dans step 178.

```rust
/// Evenement public avec references zero-copy.
/// La lifetime `'poll` est liee au cycle poll courant.
/// Toutes les references invalidees au prochain io.poll().
pub enum Event<'poll> {
    UdpRecv { endpoint: EndpointId, from: SocketAddr, data: &'poll [u8] },
    Connected { conn: ConnId, peer: SocketAddr, protocol: Protocol },
    Disconnected { conn: ConnId, error_code: u64, reason: &'poll [u8] },
    Datagram { conn: ConnId, data: &'poll [u8] },
    StreamFrame { conn: ConnId, stream: StreamId, kind: MessageKind, data: &'poll [u8] },
    // StreamReadable et StreamWritable SUPPRIMES — push-only model.
    SessionReady { conn: ConnId },

    // ── Stream lifecycle ──
    StreamReset { conn: ConnId, stream: StreamId, error_code: u64 },
    StopSending { conn: ConnId, stream: StreamId, error_code: u64 },

    // ── QUIC avance (step 175) ──
    PathMigration { conn: ConnId, old_peer: SocketAddr, new_peer: SocketAddr },
    EarlyData { conn: ConnId, stream: StreamId, data: &'poll [u8] },

    // ── Pool pressure : RETIRE de Event — voir Io::pool_pressure() ──

    // ── HTTP (feature "http", ajoutes en step 179) ──
    // Note implementation : `headers: &'poll [(&'poll str, &'poll str)]` necessite
    // un buffer scratch per-poll dans Io pour stocker les tuples (&str, &str) convertis
    // depuis HttpRequestMeta.headers (ArrayVec<(ArrayString, ArrayString)>).
    // Alternative si trop complexe : changer en `headers: HeadersRef<'poll>` (custom type
    // avec iterator, evite le buffer contigu). Decision finale dans step 179.
    #[cfg(feature = "http")]
    HttpRequest {
        conn: ConnId, request_id: u32, method: HttpMethod,
        path: &'poll str,
        headers: &'poll [(&'poll str, &'poll str)],
        body: Option<&'poll [u8]>,
    },
    #[cfg(feature = "http")]
    HttpResponse {
        conn: ConnId, request_id: u32, status: u16,
        headers: &'poll [(&'poll str, &'poll str)],
        body: Option<&'poll [u8]>,
    },
    #[cfg(feature = "http")]
    HttpBodyChunk { conn: ConnId, request_id: u32, data: &'poll [u8], fin: bool },
}
```

- [ ] Creer `zero-io/src/public/event.rs`
- [ ] Tests : construction Event avec mock data, verification lifetime scoping
- [ ] Tests : IoEvent est Copy + Clone (static assert compile-time)

#### 173.4b — Compile-fail test suite Event<'poll> (amendment 2026-04-14 — audit recommendation)

> **Motivation (audit 2026-04-14) :** le lifetime-scoping de `Event<'poll>` est la propriete
> de securite la plus importante de l'API publique — elle garantit le zero-copy sans
> use-after-free. Mais c'est aussi le principal footgun pour les nouveaux utilisateurs.
> Un unique test trybuild "ne compile pas" ne suffit pas — il faut couvrir chaque pattern
> d'erreur pour que les messages du compilateur guident l'utilisateur vers la solution.
> Ces tests servent aussi de documentation executable des patterns valides et invalides.

**Dependance :** `trybuild = "1"` dans `[dev-dependencies]`.

**Structure :**

```
zero-io/tests/compile_fail/
├── event_stored_across_poll.rs          # Le cas de base : stocker Event, appeler poll, utiliser
├── event_sent_to_thread.rs             # Event<'poll> n'est pas Send — impossible de spawn
├── event_data_stored_in_struct.rs      # Stocker &[u8] dans une struct long-lived
├── event_data_returned_from_fn.rs      # Retourner &[u8] depuis une fonction qui appelle next_event
├── event_cloned_reference.rs           # Cloner la reference ne prolonge pas la lifetime
├── event_in_vec.rs                     # Pousser Event dans un Vec<Event> qui survit poll()
├── event_in_closure.rs                 # Capturer Event dans une closure envoyee a un thread
├── event_in_refcell.rs                 # NEW : RefCell<Option<Event<'poll>>> — interior mutability hole
├── event_held_across_await.rs          # NEW : Event<'poll> tenu cross .await (Pin/future lifetime)
├── event_data_leaked_static.rs         # NEW : Box::leak / Vec::leak / thread_local promotion to 'static
├── event_hrtb_static_escape.rs         # NEW : for<'a> fn(Event<'a>) -> &'static [u8] HRTB coercion
├── owned_slot_correct_usage.rs         # POSITIVE : OwnedSlot est Send, survit poll()
├── event_immediate_use_ok.rs           # POSITIVE : utiliser Event entre next_event et poll
└── detach_then_use_ok.rs              # POSITIVE : detach_event_data → OwnedSlot → cross-thread
```

**Exemples de fichiers :**

```rust
// event_stored_across_poll.rs — DOIT NE PAS COMPILER
fn main() {
    let mut io = zero_io::Io::new(zero_io::Config::default()).unwrap();
    io.udp_bind("127.0.0.1:0".parse().unwrap()).unwrap();
    io.poll(std::time::Duration::from_millis(0)).unwrap();
    let event = io.next_event(); // emprunte &mut io
    io.poll(std::time::Duration::from_millis(0)).unwrap(); // erreur : double &mut
    let _ = event; // utilisation apres poll → use-after-free si ca compilait
}

// event_data_stored_in_struct.rs — DOIT NE PAS COMPILER
struct MyState<'a> {
    last_data: &'a [u8], // essaie de garder la reference
}
fn main() {
    let mut io = zero_io::Io::new(zero_io::Config::default()).unwrap();
    io.udp_bind("127.0.0.1:0".parse().unwrap()).unwrap();
    io.poll(std::time::Duration::from_millis(0)).unwrap();
    let mut state = MyState { last_data: &[] };
    while let Some(event) = io.next_event() {
        if let zero_io::Event::UdpRecv { data, .. } = event {
            state.last_data = data; // emprunte io, stocke dans struct
        }
    }
    io.poll(std::time::Duration::from_millis(0)).unwrap(); // erreur
    let _ = state.last_data; // dangling si ca compilait
}

// owned_slot_correct_usage.rs — DOIT COMPILER (test positif)
// Pattern canonique : inspecter l'Event, copier les metadata, drop(event),
// puis detach_event_data(). NLL (Non-Lexical Lifetimes, Rust 2018+) libere
// le &mut borrow a drop(event), pas a la fin du scope. detach_event_data()
// prend un nouveau &mut sans conflit.
fn main() {
    let mut io = zero_io::Io::new(zero_io::Config::default()).unwrap();
    io.udp_bind("127.0.0.1:0".parse().unwrap()).unwrap();
    io.poll(std::time::Duration::from_millis(0)).unwrap();
    let (tx, _rx) = std::sync::mpsc::channel();
    while let Some(event) = io.next_event() {
        // 1. Inspecter l'Event (emprunte &mut io via Event<'_>)
        let should_detach = matches!(&event, zero_io::Event::UdpRecv { .. });
        // 2. Copier les metadata Copy (conn_id, endpoint, etc.)
        let endpoint = match &event {
            zero_io::Event::UdpRecv { endpoint, .. } => Some(*endpoint),
            _ => None,
        };
        // 3. drop(event) — NLL libere le &mut borrow ICI, pas a `}`
        drop(event);
        // 4. detach_event_data() prend un nouveau &mut io — pas de conflit
        if should_detach {
            if let Some(owned) = io.detach_event_data() {
                tx.send((endpoint.unwrap(), owned)).unwrap(); // OwnedSlot est Send
            }
        }
    }
    io.poll(std::time::Duration::from_millis(0)).unwrap(); // OK — OwnedSlot survit dans le channel
}

// event_immediate_use_ok.rs — DOIT COMPILER (test positif)
// Utiliser Event<'poll> entre next_event et poll — le cas normal.
fn main() {
    let mut io = zero_io::Io::new(zero_io::Config::default()).unwrap();
    io.udp_bind("127.0.0.1:0".parse().unwrap()).unwrap();
    io.poll(std::time::Duration::from_millis(0)).unwrap();
    while let Some(event) = io.next_event() {
        // Inspecter l'event — references &[u8] valides dans ce scope
        match &event {
            zero_io::Event::UdpRecv { data, from, .. } => {
                let _len = data.len(); // OK — data est valide
                let _addr = from; // OK — copie de SocketAddr
            }
            _ => {}
        }
        // Event droppe en fin de scope — borrow libere
    }
    // Prochain poll() — current_hold relâché, pool slot recyclé
    io.poll(std::time::Duration::from_millis(0)).unwrap();
}

// detach_then_use_ok.rs — DOIT COMPILER (test positif)
// detach_event_data → OwnedSlot → envoyer a un autre thread
fn main() {
    let mut io = zero_io::Io::new(zero_io::Config::default()).unwrap();
    io.udp_bind("127.0.0.1:0".parse().unwrap()).unwrap();
    io.poll(std::time::Duration::from_millis(0)).unwrap();
    let handle = io.handle(); // IoHandle pour le worker thread
    // Simuler un worker thread qui recoit les OwnedSlots
    let worker = std::thread::spawn(move || {
        // OwnedSlot est Send + Sync — accessible depuis un autre thread
        // handle est Clone + Send — peut envoyer des commandes au shard
        let _ = handle;
    });
    while let Some(event) = io.next_event() {
        drop(event); // libere le &mut borrow (NLL)
        if let Some(_owned) = io.detach_event_data() {
            // Ici on enverrait _owned au worker via un channel
            // _owned: OwnedSlot — Deref<[u8]>, Send, survit past poll()
        }
    }
    io.poll(std::time::Duration::from_millis(0)).unwrap(); // OK
    worker.join().unwrap();
}
```

**Test runner :**

```rust
// zero-io/tests/compile_fail_tests.rs
#[test]
fn compile_fail_event_lifetime() {
    let t = trybuild::TestCases::new();
    // Tests negatifs (ne doivent PAS compiler)
    t.compile_fail("tests/compile_fail/event_stored_across_poll.rs");
    t.compile_fail("tests/compile_fail/event_sent_to_thread.rs");
    t.compile_fail("tests/compile_fail/event_data_stored_in_struct.rs");
    t.compile_fail("tests/compile_fail/event_data_returned_from_fn.rs");
    t.compile_fail("tests/compile_fail/event_cloned_reference.rs");
    t.compile_fail("tests/compile_fail/event_in_vec.rs");
    t.compile_fail("tests/compile_fail/event_in_closure.rs");
    t.compile_fail("tests/compile_fail/event_in_refcell.rs");
    t.compile_fail("tests/compile_fail/event_held_across_await.rs");
    t.compile_fail("tests/compile_fail/event_data_leaked_static.rs");
    t.compile_fail("tests/compile_fail/event_hrtb_static_escape.rs");
    // Tests positifs (DOIVENT compiler)
    t.pass("tests/compile_fail/owned_slot_correct_usage.rs");
    t.pass("tests/compile_fail/event_immediate_use_ok.rs");
    t.pass("tests/compile_fail/detach_then_use_ok.rs");
}
```

- [ ] Ajouter `trybuild = "1"` dans `[dev-dependencies]` de `zero-io/Cargo.toml`
- [ ] Creer `zero-io/tests/compile_fail/` avec les 14 fichiers ci-dessus (11 negatifs + 3 positifs)
- [ ] Creer `zero-io/tests/compile_fail_tests.rs` avec le test runner
- [ ] Verifier : 11 tests negatifs ne compilent pas avec des messages d'erreur clairs
- [ ] Verifier : 3 tests positifs compilent et passent
- [ ] Verifier : les messages d'erreur mentionnent `Event<'poll>` ou la lifetime constraint
  (si les messages sont cryptiques, ajouter des attributs `#[diagnostic]` dans Event/Io)
- [ ] Documenter les patterns valides/invalides dans step 178 (docs/event-loop.md)

---

## Sous-etape 173.5 — SendBuffer (zero-copy send)

```rust
/// Buffer d'envoi zero-copy. EST un pool slot.
/// L'utilisateur ecrit dedans, puis le passe a une methode send.
/// Non-Copy — consomme par send.
///
/// **Drop behavior :** si un SendBuffer est droppe sans etre envoye,
/// le pool slot sous-jacent est automatiquement retourne au pool.
/// Pas de leak. Le TxBuf interne impl Drop pour recycler le slot.
#[must_use = "SendBuffer is dropped without sending — pool slot recycled silently. Call a send method to transmit."]
pub struct SendBuffer {
    pub(crate) buf: TxBuf,
    written: usize,
}

impl SendBuffer {
    pub fn write(&mut self, data: &[u8]) -> usize { ... }
    pub fn as_mut_slice(&mut self) -> &mut [u8] { ... }
    pub fn capacity(&self) -> usize { ... }
    pub fn len(&self) -> usize { self.written }
    pub fn is_empty(&self) -> bool { self.written == 0 }
}

// Drop est gere par TxBuf (impl Drop → retourne le slot au pool brand-generic
// `PacketBufPool<'p,'b,S,SS>` via `Slot<'p,'b,Reserved>::Drop` blanket =
// `return_slot` Treiber LIFO chain, post-§172a.5.6a-3c). SendBuffer n'a pas
// besoin d'un Drop explicite — TxBuf le fait. Invariant : tout SendBuffer
// cree via io.send_buffer() est eventuellement soit consomme par send
// (slot transfere au kernel via typestate `Reserved → Committed → InFlight`)
// soit droppe (slot recycle via Drop blanket).
```

- [ ] Creer `zero-io/src/public/send_buffer.rs`
- [ ] Verifier que TxBuf impl Drop (retourne slot au pool)
- [ ] Tests : write, capacity, non-Copy assertion
- [ ] Tests : drop sans send → slot recycle (pool.available augmente)

---

## Sous-etape 173.6 — Config

**Note :** la definition complete de Config avec tous les champs (60+ parametres,
4 couches, builders) est dans **PLAN-STEP173b-ZERO-IO-CONFIG.md**. La version
ci-dessous est le squelette minimal pour que step 173 compile. Step 173b
l'etend immediatement apres.

```rust
pub struct Config {
    // ── Pool sizing ──
    pub pool_slot_count: usize,      // defaut: 256 (nombre de slots `PacketBufPool<'p,'b,S,SS>` brand-generic facade)
    pub pool_slot_size: usize,       // defaut: 2048 (bytes par slot, couvre 1 paquet MTU + marge)

    // ── Limites ──
    pub max_connections: usize,      // defaut: 1024
    pub max_events_per_poll: usize,  // defaut: 256

    // ── Pool pressure ──
    pub pool_pressure_pct: u8,       // defaut: 80 (80%). 0 = desactive.
                                     // u8 au lieu de f32 — evite le floating-point dans poll().
                                     // Check : available * 100 < total * pool_pressure_pct

    // ── OwnedSlot limits (amendment DX 2026-04-15) ──
    pub max_detached_per_conn: usize, // defaut: 64. Max OwnedSlots in-flight per connection.
                                      // 0 = unlimited. Prevents single conn from exhausting pool.
                                      // (amendment DX 2026-04-15 — was mentioned in OwnedSlot doc but never defined)

    // ── Convenience send (amendment perf 2026-04-15) ──
    /// Capacité du buffer inline pour les envois convenience (udp_send_bytes).
    /// 0 = désactivé (réutilise les pool slots — mémoire minimale).
    /// Défaut: 32. Chaque slot inline coûte ~1532B.
    pub convenience_send_slots: usize,  // défaut: 32. 0 = pool slot reuse.

    // ── Platform-specifique (optionnel, nested) ──
    #[cfg(target_os = "linux")]
    pub uring: UringCoreConfig,      // io_uring config — voir 173b pour les champs complets.
}

impl Default for Config {
    fn default() -> Self {
        Self {
            pool_slot_count: 256,
            pool_slot_size: 2048,
            max_connections: 1024,
            max_events_per_poll: 256,
            pool_pressure_pct: 80,
            max_detached_per_conn: 64,
            convenience_send_slots: 32,
            #[cfg(target_os = "linux")]
            uring: UringCoreConfig::default(),
        }
    }
}
```

- [ ] Creer `zero-io/src/public/config.rs`
- [ ] Implementer `Config::validate() -> Result<(), ConfigError>` :
  - `pool_slot_size >= min` — minimum conditionnel (1200 si feature "quic", 64 sinon)
  - `pool_slot_count > 0`
  - `max_connections > 0`
  - `max_events_per_poll > 0`
  - Appele dans `Io::new(config)` — erreur si invalide, pas de panic
- [ ] Config::validate : minimum pool_slot_size conditionnel (1200 si feature "quic", 64 sinon)

---

## Sous-etape 173.7 — Io struct (squelette)

```rust
pub struct Io<'p, 'b, const S: usize, const SS: usize> {
    // Champs internes ajoutes incrementalement par les steps 174-177.
    // Step 173 : squelette qui compile.

    // ── Eager slot release post-§172a.5.6a-3c (rewrite §172a.5.8 propagation 2026-04-28) ──
    // Tient le `Slot<'p,'b,Borrowed>` de l'Event courant. Relâché au prochain
    // next_event() via Drop blanket (RAII = `return_slot` Treiber LIFO chain).
    // Transféré à OwnedSlot via detach_event_data() si l'utilisateur veut
    // conserver les données au-delà du cycle poll.
    // §172a.5.6a-3c : `current_hold: Option<PacketBufHold>` (legacy lease-based)
    // remplacé par typestate `Option<Slot<'p,'b,Borrowed>>` ; suppression
    // complète de la famille `PacketBufLease`/`PacketBufHold`/`release_held`.
    current_borrowed: Option<Slot<'p, 'b, Borrowed>>,
    current_data_ptr: *const u8,
    current_data_len: usize,
}

impl<'p, 'b, const S: usize, const SS: usize> Io<'p, 'b, S, SS> {
    pub fn new(config: Config) -> std::io::Result<Self> { todo!() }
    /// Creer un Io a partir d'un socket existant (utilise par IoCluster ReusePortCbpf).
    pub fn from_socket(socket: UdpSocket, config: Config) -> std::io::Result<Self> { todo!() }
    pub fn poll(&mut self, timeout: Duration) -> std::io::Result<()> {
        // (rewrite §172a.5.8 propagation 2026-04-28) Squelette — implémenté dans step 174.
        // 1. Relâcher le `Slot<Borrowed>` du cycle précédent via Drop blanket
        //    (RAII = `return_slot` Treiber LIFO chain — pas de release_held).
        let _ = self.current_borrowed.take();
        self.event_cursor = 0;
        self.resources.events.clear();

        // 2. Backend I/O ...
        todo!()
    }
    pub fn next_event(&mut self) -> Option<Event<'_>> {
        // (rewrite §172a.5.8 propagation 2026-04-28) Squelette — implémenté dans step 174.
        // Relâcher le slot de l'event précédent (sauf si detach_event_data l'a pris).
        // Drop blanket = `return_slot` (RAII typestate single-owner §172a.5).
        let _ = self.current_borrowed.take();

        if self.event_cursor >= self.resources.events.len() {
            return None;
        }
        let io_event = self.resources.events[self.event_cursor];
        self.event_cursor += 1;

        match io_event {
            IoEvent::DatagramRecv { endpoint, from, payload } => {
                let from_addr = self.handler.udp().tick.addr_table[from as usize];
                // Reconstruction `Slot<Borrowed>` via la facade — bounds + gen +
                // pool_id check release-mode (`base/pool_facade.rs::PacketBufPool::borrow_from_raw`).
                // Generation mismatch (slot recycle entre push event et resolution) :
                // retourne `None` ; au lieu de `None` silencieusement, increment counter
                // et tenter l'event suivant. Le `None` final n'est emis que si le ring
                // est vide.
                let rp_image = payload.to_recv_packet_image();
                let borrowed = match self.packet_pool.borrow_from_raw(&rp_image) {
                    Some(b) => b,
                    None => {
                        self.stats.events_dropped_stale_gen += 1;
                        return self.next_event();  // tail-call : essayer event suivant
                    }
                };
                let slice = borrowed.as_slice();
                self.current_data_ptr = slice.as_ptr();
                self.current_data_len = slice.len();
                // Stocker le slot pour Drop au prochain `next_event` —
                // typestate ownership traverse, pas de raw `into_hold`.
                self.current_borrowed = Some(borrowed);
                // SAFETY: ptr pointe dans le pool slot tenu par current_borrowed.
                // Slot vivant tant que le `Option<Slot<Borrowed>>` existe.
                // Relâché au prochain `next_event()` via Drop blanket, moment
                // où `Event<'_>` est déjà droppé (borrow checker enforce).
                let data = unsafe { std::slice::from_raw_parts(self.current_data_ptr, self.current_data_len) };
                Some(Event::UdpRecv { endpoint, from: from_addr, data })
            }
            // ...
        }
    }
    pub fn send_buffer(&mut self, min_capacity: usize) -> std::io::Result<SendBuffer> { todo!() }
```

> **Note GRO (step 174.8) :** quand GRO coalesce N datagrammes dans un slot,
> le handler émet N events sur le même slot via `Slot<Borrowed>::share_into::<N>`
> (§172a.5.5 sealed seal — chaque sibling `Slot<SharedRead>` materialise un
> descripteur 16 B IoEvent). Le refcount `shared_readers: AtomicU32` interne
> (cf. `slot.rs::SlotState`) garantit que le slot n'est pas recyclé tant qu'un
> sibling vit (last sibling Drop = `return_slot`). Le caller ne fait pas de
> «next-same-slot peek» applicatif — le typestate gère le lifecycle atomique
> end-to-end (rewrite §172a.5.8 propagation 2026-04-28 : ancien
> `active_readers` PacketBufPool refcount supprimé, `shared_readers` Slot
> typestate sealed seal le remplace).

```rust
    // ── Zero-copy async bridge (amendment 2026-04-13) ──

    /// Detache les donnees du dernier event retourne par next_event().
    /// (amendment perf 2026-04-15) Prend le hold de current_hold.
    /// Transfere la propriete du pool slot vers un OwnedSlot (Send + Sync).
    /// Le pool slot n'est PAS libere au prochain next_event() — il vit jusqu'au Drop
    /// de l'OwnedSlot.
    ///
    /// **Pre-conditions / errors** : la version Option originale collapsait
    /// trois cas distincts en `None`. Result distingue :
    /// - `Err(DetachError::NoCurrentEvent)` : aucun event courant (pas de
    ///   `next_event()` ou retourne None).
    /// - `Err(DetachError::EventNotPoolBacked)` : event sans donnees (Connected,
    ///   Disconnected, SessionReady, StreamReset, StopSending, PathMigration).
    /// - `Err(DetachError::AlreadyDetached)` : `detach_event_data` deja appele
    ///   sur cet event.
    ///
    /// Backpressure naturelle : trop d'OwnedSlots en vol → pool_pressure() signale,
    /// recv arming reduit. Auto-regulant.
    pub fn detach_event_data(&mut self) -> Result<OwnedSlot, DetachError> {
        let hold = self.current_hold.take().ok_or(DetachError::detach_state(self))?;
        Ok(OwnedSlot {
            hold,
            pool: Arc::clone(&self.packet_pool),
            ptr: self.current_data_ptr,
            len: self.current_data_len,
        })
    }

    /// Retourne le fd qui devient lisible quand des completions I/O sont disponibles.
    /// Linux: io_uring ring fd. macOS: kqueue fd. Windows: RIO completion port.
    /// Permet l'integration async runtime-agnostique :
    /// - tokio: `AsyncFd::new(io.as_fd().as_raw_fd())`
    /// - smol: `Async::new(io.as_fd())`
    /// - autre: tout API de readiness basee sur fd
    ///
    /// Pattern same-thread async (zero-copy, pas besoin d'OwnedSlot) :
    /// ```
    /// let async_fd = AsyncFd::new(io.as_raw_fd())?;
    /// loop {
    ///     async_fd.readable().await?;
    ///     io.poll(Duration::ZERO)?;  // non-bloquant, drain completions
    ///     while let Some(event) = io.next_event() {
    ///         // Event<'poll> references valides — meme thread, meme cycle poll
    ///     }
    /// }
    /// ```
    /// Note plateforme : `BorrowedFd` sur Unix. Sur Windows, utiliser
    /// `Io::as_handle() -> BorrowedHandle<'_>` (RIO completion port).
    #[cfg(unix)]
    pub fn as_fd(&self) -> BorrowedFd<'_> { todo!() }
    #[cfg(windows)]
    pub fn as_handle(&self) -> BorrowedHandle<'_> { todo!() }

    // ── Connection lifecycle ──

    /// Fermer une connexion avec un error code applicatif et une reason phrase.
    /// QUIC : envoie CONNECTION_CLOSE (error_code + reason).
    /// TCP : shutdown + close.
    /// error_code=0 + reason=b"" = fermeture propre sans erreur.
    pub fn close(&mut self, conn: ConnId, error_code: u64, reason: &[u8]) -> io::Result<()> { todo!() }

    /// Fermeture gracieuse : arreter d'accepter de nouveaux streams/requetes,
    /// finir les streams existants, puis fermer. H3 : envoie GOAWAY.
    /// QUIC raw : drain + CONNECTION_CLOSE(NO_ERROR) apres drain.
    pub fn close_graceful(&mut self, conn: ConnId) -> io::Result<()> { todo!() }

    // ── Stream operations ──

    /// Ouvrir un nouveau stream bidirectionnel. Retourne le StreamId alloue.
    /// QUIC : client-initiated bidi (0, 4, 8...) ou server-initiated (1, 5, 9...).
    pub fn open_bidi_stream(&mut self, conn: ConnId) -> io::Result<StreamId> { todo!() }

    /// Ouvrir un nouveau stream unidirectionnel.
    pub fn open_uni_stream(&mut self, conn: ConnId) -> io::Result<StreamId> { todo!() }

    /// Fermer un stream dans une direction avec un error code applicatif.
    /// direction=Send : envoie RESET_STREAM (arrete d'envoyer).
    /// direction=Recv : envoie STOP_SENDING (demande au peer d'arreter).
    /// direction=Both : les deux.
    pub fn stream_shutdown(&mut self, conn: ConnId, stream: StreamId,
        direction: Direction, error_code: u64) -> io::Result<()> { todo!() }

    // ── Per-stream backpressure (push-only model) ──

    /// Suspendre la reception sur un stream — utile pour TCP byte-stream et
    /// QUIC quand un consumer lent veut ralentir l'expediteur sans fermer la
    /// connexion. Modele push-only : sans ca, un slow consumer sur conn A peut
    /// pressuriser le pool entier du shard, head-of-line bloquant conn B.
    ///
    /// QUIC : envoie MAX_STREAM_DATA(0) — le peer cesse d'envoyer.
    /// TCP : `recv()` reste suspendu cote zero-io (kernel SO_RCVBUF se remplit,
    ///       backpressure TCP propage automatiquement via window=0).
    /// WebSocket : pause au niveau de la frame queue applicative.
    ///
    /// Resume via `stream_resume`. Idempotent.
    pub fn stream_pause(&mut self, conn: ConnId, stream: StreamId) -> Result<(), IoError> { todo!() }

    /// Reprendre la reception sur un stream prealablement pause.
    pub fn stream_resume(&mut self, conn: ConnId, stream: StreamId) -> Result<(), IoError> { todo!() }

    // ── Queries ──

    /// Taille max d'un datagramme pour cette connexion (PMTU-dependant).
    /// Retourne None si les datagrams ne sont pas actives sur la connexion.
    pub fn max_datagram_size(&self, conn: ConnId) -> Option<usize> { todo!() }

    /// Statistiques de connexion (RTT, cwnd, bytes, packets, losses).
    pub fn conn_stats(&self, conn: ConnId) -> io::Result<ConnStats> { todo!() }

    /// Nombre de connexions actives.
    pub fn conn_count(&self) -> usize { todo!() }

    /// Adresse du peer pour une connexion.
    pub fn peer_addr(&self, conn: ConnId) -> io::Result<SocketAddr> { todo!() }

    /// Adresse locale pour une connexion.
    pub fn local_addr(&self, conn: ConnId) -> io::Result<SocketAddr> { todo!() }

    // ── Pool monitoring ──

    pub fn pool_pressure(&self) -> Option<PoolPressureInfo> { todo!() }
    pub fn pool_stats(&self) -> PoolStats { todo!() }

    // ── Async bridge ──

    /// Cree un handle clonable pour interagir avec le shard depuis d'autres threads.
    /// Permet d'integrer zero-io avec un runtime async (tokio, smol, etc.) :
    /// le shard thread fait le I/O synchrone, les workers async envoient des
    /// commandes via l'IoHandle.
    ///
    /// L'IoHandle est thread-safe (Send + Sync) et lock-free (SPSC ring + futex wakeup).
    ///
    /// Pattern d'integration async :
    /// ```rust
    /// let mut io = Io::new(Config::default())?;
    /// let handle = io.handle();  // clonable, Send+Sync
    ///
    /// // Shard thread — I/O synchrone
    /// std::thread::spawn(move || loop {
    ///     io.poll(Duration::from_millis(100)).unwrap();
    ///     while let Some(event) = io.next_event() {
    ///         match event {
    ///             Event::StreamFrame { conn, data, .. } => {
    ///                 // Zero-copy : transferer le pool slot au worker async
    ///                 let owned = io.detach_event_data().unwrap();
    ///                 tokio_tx.send((conn, owned)).unwrap();
    ///                 // Ou convenience (1 copie) : let owned = data.to_vec();
    ///             }
    ///             _ => {}
    ///         }
    ///     }
    /// });
    ///
    /// // Worker async — traite les requetes, envoie les reponses via handle.
    /// tokio::spawn(async move {
    ///     while let Some((conn, slot)) = tokio_rx.recv().await {
    ///         let response = process(&slot).await;  // Deref<[u8]>, zero-copy
    ///         handle.send_datagram(conn, &response).unwrap();  // wakes shard
    ///     }
    /// });
    /// ```
    pub fn handle(&self) -> IoHandle { todo!() }

    // Methodes endpoint (udp_bind, quic_listen, etc.) ajoutees dans les steps suivants.
    // Methodes stream (stream_write, stream_read, send_datagram) dans step 175.
}

/// Pool slot dont la propriete est transferee hors du cycle poll.
/// Send + Sync. Deref<Target = [u8]> pour lecture zero-copy.
/// Drop retourne le slot au pool atomiquement (thread-safe).
///
/// Cree par `Io::detach_event_data()`. Permet le bridge async zero-copy :
/// le shard thread detache le slot, l'envoie au worker async via channel,
/// le worker lit les donnees sans copie, le Drop recycle le slot.
///
/// Backpressure : trop d'OwnedSlots en vol → pool pression → recv arming reduit.
///
/// **Risque starvation :** si les workers async sont lents (DB I/O, etc.), les OwnedSlots
/// s'accumulent et le pool peut etre epuise pour TOUTES les connexions du shard (head-of-line
/// blocking). Mitigations :
/// - Monitorer `io.pool_pressure()` depuis le worker async et dropper les slots anciens
/// - Limiter le nombre d'OwnedSlots par connexion (configurable via Config.max_detached_per_conn)
/// - Timeout optionnel : OwnedSlot::with_timeout(Duration) → auto-drop apres expiration
/// - Le pool_pressure mechanism reduit le recv arming, ce qui ralentit l'ingestion (backpressure)
// §172a.5.6a-3c — `hold: PacketBufHold` (legacy lease-based) DELETED ;
// canonical : `borrowed: Slot<'p,'b,Borrowed>` typestate single-owner. Le
// Drop blanket libère via `return_slot` (Treiber LIFO chain, RAII §172a.5).
// `pool: Arc<PacketBufPool>` retiré — le `Slot<Borrowed>` porte déjà
// `pool_state: NonNull<PoolFreeStack>` non-Owning sous brand HRTB ; le pool
// vit pendant `'p` (lifetime du shard layout via `with_brand`).
pub struct OwnedSlot<'p, 'b> {
    borrowed: Slot<'p, 'b, Borrowed>, // typestate single-owner ; Drop = return_slot
    ptr: *const u8,                   // pointeur dans le pool slot
    len: usize,                       // longueur des données
}

/// Erreur retournee par `Io::detach_event_data`. Distingue les trois cas
/// echec (anciennement collapses en `None`) pour debugging plus precis.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DetachError {
    /// Aucun event courant — pas de next_event() appele, ou il a retourne None.
    NoCurrentEvent,
    /// Event courant n'a pas de donnees pool-backed (ex: Connected,
    /// Disconnected, SessionReady, StreamReset, StopSending, PathMigration).
    EventNotPoolBacked,
    /// detach_event_data deja appele sur cet event.
    AlreadyDetached,
}

impl DetachError {
    /// Determine le variant d'erreur via inspection de l'etat Io.
    /// (Implementation interne — l'utilisateur reste sur les variants publics.)
    fn detach_state(io: &Io) -> Self {
        if io.event_cursor == 0 { Self::NoCurrentEvent }
        else if !io.last_event_was_pool_backed { Self::EventNotPoolBacked }
        else { Self::AlreadyDetached }
    }
}

impl<'p, 'b> std::ops::Deref for OwnedSlot<'p, 'b> {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        // SAFETY: ptr pointe dans le pool slot tenu par self.borrowed.
        // Le slot est vivant tant que le `Slot<Borrowed>` existe (typestate
        // single-owner ; Drop = return_slot RAII).
        unsafe { std::slice::from_raw_parts(self.ptr, self.len) }
    }
}

// SAFETY Send + Sync — requiert les invariants suivants sur Slot<'p,'b,Borrowed>
// (post-§172a.5.6a-3c, was PacketBufHold legacy step 171) :
// 1. Drop est thread-safe : `return_slot` (Treiber LIFO push avec gen bump) utilise
//    des opérations atomiques release-mode CAS pour retourner le slot au pool. Pas
//    de lock, pas de référence partagée mutable.
// 2. Le backing memory du pool slot est stable : le pool vit pendant `'p` (lifetime
//    capturé par `with_brand` closure cf. `base/shard/mod.rs::ShardResources::new`) ;
//    le `Slot<Borrowed>` porte `pool_state: NonNull<PoolFreeStack>` non-owning ;
//    le brand HRTB `'b` empêche le slot de survivre au pool.
// 3. Le generation counter prévient l'ABA : un slot recyclé avec une nouvelle
//    generation ne match pas l'ancien `Slot<Borrowed>.generation` — use-after-recycle
//    impossible (validation à `borrow_from_raw` puis Drop bumpe la gen).
// 4. Deref retourne &[u8] (immutable via ptr/len) — pas de DerefMut sur OwnedSlot,
//    pas de mutation cross-thread.
// 5. ptr est valide tant que `Slot<Borrowed>` existe — le pool slot n'est pas recyclé.
unsafe impl<'p, 'b> Send for OwnedSlot<'p, 'b> {}
unsafe impl Sync for OwnedSlot {}

/// Handle thread-safe pour interagir avec un shard Io depuis d'autres threads.
/// Clonable, Send+Sync. Utilise une file MPSC sans verrou et un réveil futex.
///
/// Chaque commande envoyee via IoHandle reveille le shard (si endormi).
/// Le shard draine les commandes au debut de chaque poll().
///
/// Methodes disponibles : send_datagram, stream_write, close, close_graceful,
/// plus les variantes zero-copy _buffer (amendment 2026-04-13).
/// Les commandes qui retournent des donnees (conn_stats, etc.) ne sont PAS
/// sur IoHandle — elles necessitent &self sur Io (meme thread).
#[derive(Clone)]
pub struct IoHandle<'p, 'b, const S: usize, const SS: usize> {
    // La réservation par CAS permet à plusieurs producteurs de partager la file.
    cmd_ring: Arc<MpscProducer<NetworkCmd>>,
    wakeup: ShardWakeupHandle,
    // §172a.5.6a-3c — `Arc<PacketBufPool>` (legacy refcount-counted) →
    // `&'p PacketBufPool<'p,'b,S,SS>` brand-generic facade référence non-mut.
    // Le pool vit pendant `'p` (lifetime capturé par `with_brand` closure cf.
    // `base/shard/mod.rs::ShardResources::new`). Les checkouts atomiques se
    // font via `pool.try_acquire() -> Option<Slot<Reserved>>` typestate.
    pool: &'p PacketBufPool<'p, 'b, S, SS>,
}

impl IoHandle {
    // ── Convenience (1 memcpy) ──
    pub fn send_datagram(&self, conn: ConnId, data: &[u8]) -> io::Result<()> { todo!() }
    pub fn stream_write(&self, conn: ConnId, stream: StreamId, data: &[u8]) -> io::Result<()> { todo!() }

> **Amendment DX 2026-04-15:** IoHandle command ring overflow must return `Err(IoError::CommandRingFull)`
> instead of silently dropping. All IoHandle methods (`send_datagram`, `stream_write`, `close`, etc.)
> must propagate ring-full as an explicit error. The caller can then apply backpressure (slow down,
> drop, or buffer). Silent drop is unacceptable for a production API.

    // ── Zero-copy (amendment 2026-04-13) ──

    /// Checkout un pool slot depuis un autre thread (atomique).
    /// Le worker async ecrit dedans, puis appelle send_datagram_buffer
    /// ou stream_write_buffer pour envoyer zero-copy.
    pub fn send_buffer(&self, min_capacity: usize) -> io::Result<SendBuffer> { todo!() }

    /// Envoie un datagramme via un SendBuffer pre-rempli. Zero-copy.
    /// Le handle du SendBuffer est pousse dans le command ring.
    /// Le shard thread le lit et appelle dgram_send_borrowed.
    pub fn send_datagram_buffer(&self, conn: ConnId, buf: SendBuffer) -> io::Result<()> { todo!() }

    /// Envoie des donnees stream via un SendBuffer pre-rempli. Zero-copy.
    pub fn stream_write_buffer(&self, conn: ConnId, stream: StreamId, buf: SendBuffer) -> io::Result<()> { todo!() }

    // ── Lifecycle ──
    pub fn close(&self, conn: ConnId, error_code: u64, reason: &[u8]) -> io::Result<()> { todo!() }
    pub fn close_graceful(&self, conn: ConnId) -> io::Result<()> { todo!() }
    /// Reveille le shard thread si endormi (utile apres un batch de commandes).
    pub fn wakeup(&self) { self.wakeup.request_wakeup(); }
}

/// Direction pour stream_shutdown.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Direction { Send, Recv, Both }

/// Statistiques de connexion. Expose les metriques quiche::Stats pour QUIC,
/// TCP_INFO pour TCP. Les champs non-applicables sont 0.
/// peer_addr et protocol ne sont PAS ici — utiliser io.peer_addr(conn) et
/// l'event Connected.protocol. ConnStats = metriques pures, pas d'identite.
#[derive(Debug, Clone, Copy, Default)]
pub struct ConnStats {
    /// Smoothed RTT. `None` quand non-applicable (TCP pre-handshake, UDP raw).
    /// `Duration::ZERO` distinct de `None` ne fait pas sens — separer evite
    /// l'ambiguite "0 ns mesure" vs "non disponible".
    pub rtt: Option<Duration>,
    pub min_rtt: Option<Duration>,
    pub cwnd: Option<usize>,        // None pour UDP raw / TCP pre-ESTABLISHED
    pub bytes_sent: u64,
    pub bytes_recv: u64,
    pub packets_sent: u64,
    pub packets_recv: u64,
    pub packets_lost: u64,
    pub bytes_in_flight: usize,     // Bytes envoyes non-acquittes (0 si non applicable)
    pub sampled_at: Instant,         // When this snapshot was taken (amendment DX 2026-04-15)
}

/// Signalement de pression pool. Retourne par Io::pool_pressure().
#[derive(Debug, Clone, Copy)]
pub struct PoolPressureInfo {
    pub pool: PoolKind,
    pub available: usize,
    pub total: usize,
    pub threshold_pct: u8,
}

/// Statistiques d'utilisation des pools et de la memoire.
/// Retourne par Io::pool_stats(). Snapshot coherent (SeqlockStats read).
///
/// **ABI stability** : tous les champs sont declares inconditionnellement
/// (pas de `#[cfg(feature = ...)]`). Si un feature n'est pas active, le
/// champ correspondant lit 0. Cela evite les structs ABI-incompatibles
/// quand deux crates dependent de zero-io avec features differents
/// (sans cette regle, `Clone + Copy` cross-crate produit du UB au link).
///
/// **Cross-platform** : `pool_committed_pages` utilise `mincore(2)` sur Linux
/// et macOS (best-effort sur macOS), `QueryWorkingSetEx` sur Windows. Champ
/// est `Option<u64>` pour permettre `None` quand le syscall echoue ou n'est
/// pas disponible (rare).
#[derive(Debug, Clone, Copy)]
pub struct PoolStats {
    // ── Pool slot utilization (toutes plateformes) ──
    pub packet_buf_available: usize,
    pub packet_buf_total: usize,
    pub payload_small_available: usize,
    pub payload_small_total: usize,
    pub payload_large_available: usize,
    pub payload_large_total: usize,

    // ── Memory backing (amendment 2026-04-14 — audit memoire) ──
    pub pool_configured_bytes: u64,    // taille configuree totale (demand-paged + huge pages)
    pub pool_committed_pages: Option<u64>, // pages physiques committees (mincore Linux/macOS, QueryWorkingSetEx Windows ; None si syscall echoue)

    // ── FixedSlab utilization ──
    pub slab_capacity: u32,            // max_connections
    pub slab_occupied: u32,            // connexions actives
    pub slab_high_water: u32,          // pages touchees (ne decroit jamais)

    // ── WriteBufferPool (toujours present ; 0 quand feature "tcp" off) ──
    pub write_pool_checked_out: u32,   // buffers en cours d'utilisation (0 sans tcp)
    pub write_pool_free: u32,          // buffers libres dans le pool (0 sans tcp)
    pub write_pool_total_allocs: u64,  // Vec::with_capacity appeles (cumul) (0 sans tcp)
    pub write_pool_total_returns: u64, // return_buf appeles (cumul) (0 sans tcp)
    pub write_pool_shrinks: u64,       // buffers shrink_to par depassement 2x (0 sans tcp)
    pub write_pool_drops: u64,         // buffers drops par depassement max_free (0 sans tcp)
}

/// Identification du pool.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum PoolKind { PacketBuf = 0, PayloadSmall = 1, PayloadLarge = 2 }
```

- [ ] Creer `zero-io/src/public/mod.rs` avec re-exports
- [ ] Creer `zero-io/src/public/types.rs` (EndpointId, StreamId, Protocol, ConnId re-export depuis core/conn.rs)
  (Note : CloseReason supprime — remplace par error_code: u64 + reason: &[u8] dans IoEvent/Event)
- [ ] Mettre a jour `zero-io/src/lib.rs` : `pub mod public; pub use public::*;`
- [ ] Verifier : `cargo check -p zero-io`
- [ ] Tests : PoolStats slot fields accessibles et > 0 apres init
- [ ] Tests : PoolStats.pool_configured_bytes == sum des pool sizes
- [ ] Tests : PoolStats.slab_occupied == nombre de connexions actives
- [ ] Tests : PoolStats.slab_high_water >= slab_occupied (invariant monotone)
- [ ] Tests (feature tcp) : PoolStats.write_pool_checked_out + write_pool_free coherent
- [ ] Tests : pool_pressure() retourne None quand usage < seuil
- [ ] Tests : pool_pressure() retourne Some quand usage > seuil (pool_pressure_pct)
- [ ] Note : les methodes Io sont `todo!()` en step 173 — les tests pool_pressure/pool_stats
  testent les structs PoolStats/PoolPressureInfo directement, pas via Io (cable en step 174).

---

## Sous-etape 173.8 — IoError enum + actionable diagnostics (amendment DX 2026-04-14)

> **Motivation :** les erreurs zero-io doivent guider le developpeur vers la solution,
> pas juste signaler le probleme. Chaque erreur doit etre actionable : dire quoi faire,
> pas juste ce qui a echoue. Ceci est la difference entre "Permission denied" et
> "AF_XDP requires CAP_NET_ADMIN + CAP_BPF + CAP_IPC_LOCK. Run with `sudo`, or: `setcap cap_net_admin,cap_bpf,cap_ipc_lock+ep ./myapp`".

### 173.8a — IoError enum (structured, actionable)

```rust
/// Erreur zero-io. Chaque variante porte le contexte necessaire pour diagnostiquer
/// ET corriger le probleme. Display impl genere un message actionable.
#[derive(Debug)]
pub enum IoError {
    // ── Configuration ──
    Config(ConfigError),

    // ── Capabilities (runtime detection) ──
    /// Kernel trop ancien pour le backend demande.
    KernelTooOld {
        required: &'static str,    // ex: "Linux >= 6.7"
        detected: ArrayString<32>, // ex: "Linux 5.15.0"
        feature: &'static str,     // ex: "io_uring IORING_OP_FUTEX_WAIT"
    },
    /// Capacite systeme manquante.
    MissingCapability {
        capability: &'static str,  // ex: "CAP_NET_ADMIN"
        operation: &'static str,   // ex: "AF_XDP socket bind"
        fix_hint: &'static str,    // ex: "Run with sudo, or: setcap cap_net_admin,cap_bpf,cap_ipc_lock+ep ./myapp"
    },
    /// Feature compile-time requise mais pas activee.
    FeatureNotEnabled {
        feature: &'static str,     // ex: "ebpf"
        operation: &'static str,   // ex: "XdpBackend::new"
    },

    // ── Pool ──
    /// Pool epuise — pas de slot disponible.
    PoolExhausted {
        pool: PoolKind,
        available: usize,
        total: usize,
        hint: &'static str,       // ex: "Increase Config.pool_slot_count or reduce in-flight OwnedSlots"
    },

    // ── Connection ──
    /// ConnId invalide (connexion fermee ou inexistante).
    InvalidConn(ConnId),
    /// StreamId invalide ou stream deja ferme.
    InvalidStream { conn: ConnId, stream: StreamId },
    /// Trop de connexions (max_connections atteint).
    TooManyConnections { max: usize },

    // ── Endpoint ──
    /// Bind echoue (adresse deja utilisee, etc.).
    BindFailed {
        addr: SocketAddr,
        source: std::io::Error,
        hint: &'static str,       // ex: "Address already in use. Check for other processes on this port."
    },

    // ── Protocol ──
    /// Erreur TLS (handshake echoue, cert invalide, etc.).
    Tls {
        detail: ArrayString<128>,
        hint: &'static str,       // ex: "Check certificate validity: openssl x509 -in cert.pem -text"
    },

    // ── IoHandle / cross-thread ──
    /// IoHandle command ring satured (DX 2026-04-15). Caller doit appliquer
    /// backpressure (slow down, drop, ou buffer applicatif).
    CommandRingFull {
        pending: usize,
        capacity: usize,
    },

    // ── Stream model mismatch ──
    /// `stream_read` appele sur un protocole push-only (TCP, WS) — donnees
    /// arrivent via `Event::StreamFrame`. Cf. §173.12 doc-disambiguation.
    StreamNotPullable {
        protocol: Protocol,
    },

    /// Operation non supportee sur ce protocole (ex: `open_bidi_stream` sur TCP,
    /// `close(error_code, reason)` sur TCP avec valeurs non-zero).
    Unsupported {
        protocol: Protocol,
        operation: &'static str,
    },

    // ── Platform ──
    /// Erreur I/O systeme avec contexte zero-io.
    System {
        operation: &'static str,   // ex: "io_uring_enter"
        source: std::io::Error,
    },
}

impl std::fmt::Display for IoError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Config(e) =>
                write!(f, "configuration invalid: {e}. Fix the value in Config or ClusterConfig before Io::new()."),
            Self::KernelTooOld { required, detected, feature } =>
                write!(f, "{feature} requires {required}, but detected {detected}. Upgrade the kernel or run on a host that meets the floor."),
            Self::MissingCapability { capability, operation, fix_hint } =>
                write!(f, "{operation} requires {capability}. {fix_hint}"),
            Self::FeatureNotEnabled { feature, operation } =>
                write!(f, "{operation} requires Cargo feature `{feature}`. Add `features = [\"{feature}\"]` to your Cargo.toml dependency on zero-io and rebuild."),
            Self::PoolExhausted { pool, available, total, hint } =>
                write!(f, "{pool:?} pool exhausted ({available}/{total} available). {hint}"),
            Self::InvalidConn(id) =>
                write!(f, "ConnId({id:?}) invalid — connection closed or never existed. Always check that an event for this ConnId arrived before using it."),
            Self::InvalidStream { conn, stream } =>
                write!(f, "Stream({stream:?}) invalid on Conn({conn:?}) — stream closed or never opened. Use Event::StreamReset / StopSending to track stream lifecycle."),
            Self::TooManyConnections { max } =>
                write!(f, "max_connections ({max}) reached. Close idle connections or raise Config.max_connections."),
            Self::BindFailed { addr, source, hint } =>
                write!(f, "bind({addr}) failed: {source}. {hint}"),
            Self::Tls { detail, hint } =>
                write!(f, "TLS error: {detail}. {hint}"),
            Self::CommandRingFull { pending, capacity } =>
                write!(f, "IoHandle command ring full ({pending}/{capacity}). Apply backpressure: slow producer, batch via wakeup(), or buffer in your app."),
            Self::StreamNotPullable { protocol } =>
                write!(f, "stream_read() not supported on {protocol:?} (push-only protocol). Data arrives via Event::StreamFrame — match on it instead."),
            Self::Unsupported { protocol, operation } =>
                write!(f, "{operation} not supported on {protocol:?}. See docs/protocol-matrix.md (step 178) for the per-protocol API surface."),
            Self::System { operation, source } =>
                write!(f, "{operation} failed: {source}"),
        }
    }
}

impl std::error::Error for IoError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Config(e) => Some(e),
            Self::BindFailed { source, .. } | Self::System { source, .. } => Some(source),
            _ => None,
        }
    }
}

/// Conversion io::Error → IoError avec contexte.
/// Usage interne : `io_uring_enter(...).map_err(|e| IoError::System { operation: "io_uring_enter", source: e })?`
/// Les methodes publiques Io retournent Result<T, IoError>.
/// Pour compatibilite std::io::Result, impl From<IoError> for io::Error en preservant
/// le ErrorKind quand possible (au lieu de tout collapse vers `Other`).
impl From<IoError> for std::io::Error {
    fn from(e: IoError) -> Self {
        use std::io::ErrorKind;
        let kind = match &e {
            IoError::KernelTooOld { .. } | IoError::FeatureNotEnabled { .. }
                | IoError::StreamNotPullable { .. } | IoError::Unsupported { .. } => ErrorKind::Unsupported,
            IoError::MissingCapability { .. } => ErrorKind::PermissionDenied,
            IoError::PoolExhausted { .. } | IoError::TooManyConnections { .. } => ErrorKind::OutOfMemory,
            IoError::InvalidConn(_) | IoError::InvalidStream { .. } => ErrorKind::NotFound,
            IoError::CommandRingFull { .. } => ErrorKind::WouldBlock,
            IoError::BindFailed { source, .. } | IoError::System { source, .. } => source.kind(),
            IoError::Config(_) | IoError::Tls { .. } => ErrorKind::InvalidInput,
        };
        std::io::Error::new(kind, e)
    }
}
```

### 173.8b — Capability detection at Io::new()

```rust
impl Io {
    pub fn new(config: Config) -> Result<Self, IoError> {
        config.validate().map_err(IoError::Config)?;

        // ── Kernel version probe (Linux) ──
        #[cfg(target_os = "linux")]
        {
            let kver = detect_kernel_version(); // uname().release → (major, minor)
            if kver < (6, 7) {
                return Err(IoError::KernelTooOld {
                    required: "Linux >= 6.7",
                    detected: format_kernel_version(kver),
                    feature: "io_uring IORING_OP_FUTEX_WAIT (required by zero-io)",
                });
            }

            // io_uring probe : verifier que les opcodes requis par les pools / pbuf ring
            // sont disponibles. Le floor 6.7 ci-dessus implique deja PBUF_RING (5.19+) et
            // PROVIDE_BUFFERS (5.7+), donc cette branche est defensive uniquement —
            // utile si un kernel custom 6.7+ n'a pas backporte le ring.
            let probe = io_uring_probe()?;
            if !probe.is_supported(IORING_REGISTER_PBUF_RING) {
                return Err(IoError::KernelTooOld {
                    required: "Linux >= 5.19 (provided buffer ring)",
                    detected: format_kernel_version(kver),
                    feature: "IORING_REGISTER_PBUF_RING (zero-copy recv)",
                });
            }

            // RLIMIT_MEMLOCK probe : io_uring registered buffers, AF_XDP UMEM, huge pages
            // tous comptent sur cette limite. Echec tardif (init pool) sans cette probe.
            let memlock = getrlimit(RLIMIT_MEMLOCK)?;
            let needed_memlock = config.estimated_memlock_bytes();
            if memlock.rlim_cur < needed_memlock {
                return Err(IoError::MissingCapability {
                    capability: "RLIMIT_MEMLOCK",
                    operation: "pool / UMEM / huge pages allocation",
                    fix_hint: "Increase via `ulimit -l unlimited`, /etc/security/limits.conf, or grant CAP_IPC_LOCK: setcap cap_ipc_lock+ep ./myapp",
                });
            }
        }

        // ── macOS version probe ──
        #[cfg(target_os = "macos")]
        {
            let osver = detect_macos_version(); // kern.osrelease
            if osver < (23, 0) { // macOS 14 Sonoma = Darwin 23.x
                return Err(IoError::KernelTooOld {
                    required: "macOS >= 14 (Sonoma)",
                    detected: format_macos_version(osver),
                    feature: "kqueue features required by zero-io",
                });
            }
        }

        // ── Windows version probe (RIO) ──
        #[cfg(target_os = "windows")]
        {
            // RIO (Registered I/O) requires Windows 10 1809+ (build >= 17763).
            // Detect via WSAIoctl SIO_GET_EXTENSION_FUNCTION_POINTER for WSAID_MULTIPLE_RIO.
            let rio_ok = detect_rio_extension();
            if !rio_ok {
                return Err(IoError::KernelTooOld {
                    required: "Windows 10 1809 (build 17763) or Windows Server 2019",
                    detected: format_windows_build(),
                    feature: "RIO (Registered I/O) extension",
                });
            }
        }

        // ── AF_XDP capability check (si feature ebpf) ──
        #[cfg(all(target_os = "linux", feature = "ebpf"))]
        if config.xdp.is_some() {
            // Verifier les 3 caps requises par 172a §STEP174b : CAP_NET_ADMIN,
            // CAP_BPF (kernel >= 5.8), CAP_IPC_LOCK (UMEM mlock).
            for cap in [CAP_NET_ADMIN, CAP_BPF, CAP_IPC_LOCK] {
                if !has_capability(cap) {
                    return Err(IoError::MissingCapability {
                        capability: cap.name(),
                        operation: "AF_XDP socket + UMEM creation",
                        fix_hint: "Run with sudo, or: setcap cap_net_admin,cap_bpf,cap_ipc_lock+ep ./myapp",
                    });
                }
            }
            // sysctl kernel.unprivileged_bpf_disabled bloque BPF prog load meme avec CAP_BPF
            // sur Ubuntu hardened (default since 20.04).
            if read_sysctl("kernel.unprivileged_bpf_disabled")? > 0 && !has_capability(CAP_SYS_ADMIN) {
                return Err(IoError::MissingCapability {
                    capability: "kernel.unprivileged_bpf_disabled=0 OR CAP_SYS_ADMIN",
                    operation: "AF_XDP BPF program load",
                    fix_hint: "echo 0 | sudo tee /proc/sys/kernel/unprivileged_bpf_disabled, or grant CAP_SYS_ADMIN",
                });
            }
        }

        // ... reste de l'init
        todo!()
    }
}
```

### 173.8c — #[diagnostic] attributes on key traits

```rust
// Sur les traits que l'utilisateur pourrait mal implementer :

#[diagnostic::on_unimplemented(
    message = "`{Self}` cannot be used as a zero-io protocol handler",
    label = "this type does not implement `ProtocolHandler`",
    note = "See docs/advanced/custom-handlers.md for how to implement a custom protocol handler"
)]
pub trait ProtocolHandler { ... }

// Sur Event<'poll> — guider l'utilisateur quand il essaie de stocker un event :
// Note : #[diagnostic::on_unimplemented] ne s'applique qu'aux traits, pas aux enums.
// L'amelioration des messages rustc pour Event<'poll> passe par :
// 1. La compile-fail test suite (173.4b) qui documente les messages d'erreur
// 2. Des commentaires doc riches sur Event<'poll> avec des exemples de patterns valides
// 3. Le guide Event<'poll> lifetime patterns (178.6b) qui explique chaque message rustc
```

- [ ] Definir `IoError` enum dans `zero-io/src/public/error.rs`
- [ ] Implementer `Display` avec messages actionables pour chaque variante
- [ ] Implementer `std::error::Error` avec `source()` chaining
- [ ] Implementer `From<IoError> for std::io::Error`
- [ ] Implementer `From<ConfigError> for IoError`
- [ ] Changer les signatures Io : `io::Result<T>` → `Result<T, IoError>` pour les methodes publiques
- [ ] Capability detection dans `Io::new()` : kernel version, io_uring probe, CAP_NET_ADMIN
- [ ] `detect_kernel_version()` : parse `uname().release` → `(u32, u32)`
- [ ] `io_uring_probe()` : `IORING_REGISTER_PROBE` pour verifier opcodes
- [ ] `detect_macos_version()` : `sysctl kern.osrelease` → `(u32, u32)`
- [ ] Ajouter `#[diagnostic::on_unimplemented]` sur `ProtocolHandler`
- [ ] Tests : `Io::new()` retourne `KernelTooOld` si kernel mock < 6.7
- [ ] Tests : `IoError::Display` genere des messages lisibles avec hint
- [ ] Tests : `IoError` chaining via `source()` pour les erreurs wrappees

---

## Vérification de la façade proposée

- Éprouver la taille maximale de `IoEvent` avec toutes les fonctionnalités activées.
- Vérifier la portée de `Event<'poll>` et les invariants de `OwnedSlot`, de `SendBuffer` et de `IoHandle`.
- Tester la détection des capacités et la chaîne de causes des diagnostics `IoError`.
- Couvrir les événements avec les tests de bout en bout QUIC et WebTransport.

---

## Sous-etape 173.10 — `QuicStack` sans-io trait (insurance contre quiche fork drift)

> Audit 2026-04-25 : zero-io depend de quiche via 2 vendor patches actifs
> (§8.2 dgram-borrowed, §8.4 QPACK in-place — §8.5 NEW_TOKEN retire de v1
> 2026-04-24, breadcrumb `[features] quiche-patch-8-5-new-token` reserve
> pour v2 daemon-mode si SLA 0-RTT-across-reload requis). Chaque bump
> quiche = ~400 lignes de patches a rebaser. quinn-proto + h3 crate
> sont structurellement sans-io et ne demanderaient pas ces patches. La
> migration n'est pas planifiee maintenant (perf comparable, WT plus mature
> chez quiche), mais un trait interne isole le code applicatif du choix.

```rust
/// Sans-io abstraction sur la pile QUIC + H3 + WT. Implementee par quiche
/// today, par quinn-proto + h3 + h3-webtransport demain si la dette
/// vendor-patch devient ingerable.
///
/// **Aucune syscall ne traverse ce trait.** Le runtime shard ouvre les
/// sockets, fait recv/send, et alimente l'instance via `handle_packet` /
/// recupere les paquets sortants via `poll_transmit`.
pub trait QuicStack: Send {
    type Connection: QuicConnection;
    type Config: Send;

    /// Accepter un paquet QUIC entrant (Initial/Handshake/Short).
    /// Retourne `Some(conn_id)` si nouvelle connexion ; `None` si paquet
    /// pour une connexion existante (a router via `connection_mut`).
    fn handle_packet(&mut self, packet: &[u8], from: SocketAddr, to: SocketAddr)
        -> Option<ConnectionId>;

    fn connection_mut(&mut self, id: ConnectionId) -> Option<&mut Self::Connection>;

    /// Drain des paquets sortants dans le buffer fourni. Zero-alloc.
    /// Retourne `(written, segment_size, destination)` ou `Ok(None)` si rien.
    fn poll_transmit(&mut self, out: &mut [u8])
        -> io::Result<Option<TransmitInfo>>;

    /// Driver timers (loss recovery, idle timeout, ...).
    fn handle_timer(&mut self, now: Instant);
    fn next_timer(&self) -> Option<Instant>;
}

/// Connection identifier carried by `QuicStack::handle_packet` return /
/// `connection_mut` lookup. Wraps the 16-byte CID format from §3.1.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(transparent)]
pub struct ConnectionId(pub [u8; 16]);

/// Outbound packet metadata produced by `poll_transmit`. Zero-alloc — buffer
/// caller-owned, this struct is plain Copy.
#[derive(Debug, Clone, Copy)]
pub struct TransmitInfo {
    pub len: usize,                 // bytes ecrits dans `out`
    pub dst: SocketAddr,            // peer destination
    pub from: Option<SocketAddr>,   // local source post path migration ; None = default
    pub segment_size: Option<u16>,  // GSO segment size (None = un seul datagramme)
    pub ecn: Option<u8>,            // ECN codepoint si emis (RFC 3168)
}

pub trait QuicConnection: Send {
    // ── Stream / datagram I/O ──
    fn stream_send(&mut self, sid: u64, buf: &[u8], fin: bool) -> io::Result<usize>;
    fn stream_recv(&mut self, sid: u64, out: &mut [u8]) -> io::Result<(usize, bool)>;
    /// Capacite de send pour un stream (flow control window). Cf. quiche::Connection::stream_capacity.
    fn stream_capacity(&self, sid: u64) -> io::Result<usize>;
    /// Iterator des streams readable (RFC 9000 stream readable set). Pour eviter scan.
    fn readable_streams(&self) -> Box<dyn Iterator<Item = u64> + '_>;

    fn dgram_send(&mut self, buf: &[u8]) -> io::Result<()>;
    fn dgram_recv(&mut self, out: &mut [u8]) -> io::Result<usize>;

    // ── Lifecycle & state ──
    /// True quand handshake complete (1-RTT ready).
    fn is_established(&self) -> bool;
    /// True quand 0-RTT data autorisee (pre-handshake-complete).
    fn is_in_early_data(&self) -> bool;
    /// ALPN negocie (cf. quiche::Connection::application_proto).
    fn application_proto(&self) -> &[u8];
    /// Erreur close emise par le peer (CONNECTION_CLOSE recu).
    fn peer_error(&self) -> Option<(bool, u64, &[u8])>;
    /// Erreur close emise localement (CONNECTION_CLOSE envoye).
    fn local_error(&self) -> Option<(bool, u64, &[u8])>;
    /// Stats de path actif (RTT, cwnd, bytes sent/recv, etc.).
    fn path_stats(&self) -> PathStats;
    fn close(&mut self, app: bool, error_code: u64, reason: &[u8]) -> io::Result<()>;

    // ── Connection ID rotation (RFC 9000 §5.1.1) ──
    /// Combien de SCIDs disponibles pour emettre (server-side).
    fn scids_left(&self) -> usize;
    /// Allouer un nouveau SCID (NEW_CONNECTION_ID emis au prochain poll_transmit).
    fn new_scid(&mut self, scid: ConnectionId, reset_token: [u8; 16]) -> io::Result<()>;
    /// Retirer un SCID (RETIRE_CONNECTION_ID emis).
    fn retire_scids(&mut self, sequence: u64) -> io::Result<()>;
}

/// Path statistics (per-path, support multipath QUIC RFC 9440 ulterieur).
#[derive(Debug, Clone, Copy, Default)]
pub struct PathStats {
    pub rtt: Duration, pub min_rtt: Duration, pub cwnd: usize,
    pub bytes_sent: u64, pub bytes_recv: u64,
    pub packets_sent: u64, pub packets_recv: u64, pub packets_lost: u64,
}
```

- [ ] Definir `QuicStack` + `QuicConnection` dans `zero-io/src/quic_stack.rs`
- [ ] Implementer `QuicheStack` (wrapper sur `quiche::Connection` +
  `quiche::Config`). Re-utilise les patches vendor §8.2 (dgram-borrowed) + §8.4 (QPACK in-place). §8.5 retire de v1.
- [ ] Le runtime shard appelle UNIQUEMENT le trait, jamais `quiche::*`
  directement (sauf dans `quiche_stack.rs`).
- [ ] Tests : E2E sur `QuicheStack` confirment parite avec l'integration
  directe pre-trait.
- [ ] Pas de bench obligatoire — l'indirection est statique (trait avec
  associated type, generique mono-impl), zero cost a l'execution.

Cout immediat : ~200 lignes de wrapper. Benefit : un eventuel `QuinnProtoStack`
+ `H3Stack` peut substituer sans toucher au shard ni aux protocol handlers.

---

## Sous-etape 173.11 — `MulticastGroup` typed wrapper

L'API `multicast_join(endpoint, IpAddr, Option<IpAddr>)` (174.6b) est
appelee par mDNS (192) et SBE (194). Le tuple `(IpAddr, Option<IpAddr>)`
est ambigu : interface ? source ? Le typed wrapper rend l'intent explicite
et permet d'exiger SSM (RFC 4607) la ou il faut.

```rust
pub enum MulticastGroup {
    /// Any-Source Multicast (RFC 1112). Recoit de tout sender. Risque
    /// security (spoofing). Acceptable pour mDNS local link.
    AnySource {
        group: IpAddr,
        interface: Option<IpAddr>,
        /// IP_MULTICAST_TTL (v4) / IPV6_MULTICAST_HOPS (v6). Defaut 1 (link-local).
        ttl: u8,
        /// IP_MULTICAST_LOOP. Defaut true (recevoir ses propres emissions, comportement BSD historique).
        loopback: bool,
    },
    /// Source-Specific Multicast (RFC 4607). Filtre kernel-level a un
    /// sender connu. Obligatoire pour CME/Eurex feeds (194).
    SourceSpecific {
        group: IpAddr,
        source: IpAddr,
        interface: Option<IpAddr>,
        ttl: u8,
        loopback: bool,
    },
}

impl MulticastGroup {
    /// Helper : ASM link-local (mDNS, etc.) avec TTL=1, loopback off.
    pub const fn link_local(group: IpAddr) -> Self {
        Self::AnySource { group, interface: None, ttl: 1, loopback: false }
    }
    /// Helper : SSM avec TTL=64 (org-local), loopback off (feeds).
    pub const fn ssm(group: IpAddr, source: IpAddr) -> Self {
        Self::SourceSpecific { group, source, interface: None, ttl: 64, loopback: false }
    }
}

impl Io {
    #[cfg(feature = "udp")]
    pub fn multicast_join(&mut self, endpoint: EndpointId, group: MulticastGroup)
        -> io::Result<()>;

    #[cfg(feature = "udp")]
    pub fn multicast_leave(&mut self, endpoint: EndpointId, group: MulticastGroup)
        -> io::Result<()>;
}
```

- [ ] Remplacer la signature actuelle dans 174.6b par `MulticastGroup`
- [ ] mDNS (192) utilise `AnySource { group: 224.0.0.251, ... }` (link-local)
- [ ] SBE (194) utilise `SourceSpecific { source: exchange_ip, ... }` —
  enforce par 194.3 amendment ; le typed wrapper rend la regle
  visible dans le type plutot qu'en commentaire.
- [ ] Tests : ASM + SSM roundtrip ; SSM avec mauvaise source → kernel rejette

---

## Sous-etape 173.12 — Stream API doc-disambiguation (QUIC pull vs TCP push)

`stream_write` / `stream_read` existent pour QUIC (175). TCP (176) a un
modele push : pas de `stream_read` cote TCP, le RX surface via
`Event::StreamFrame`. WebSocket (179b) reutilise `Event::StreamFrame`
avec `kind: MessageKind::WsText | WsBinary`. Risque pour le consumer :
appeler `stream_read` sur un `ConnId` TCP, panique a runtime.

Decisions :

1. **Documentation explicite sur chaque methode** (`#[doc = "..."]`) avec
   matrice des protocoles supportes. Voir step 178.
2. **Type-state alternatif evalue mais rejete pour 1.0** : `QuicStreamId(u64)`
   + `TcpConnId(ConnId)` newtypes. Avantage : compile-time enforcement.
   Inconvenient : un seul `ConnId` couvre 5+ protocoles (UDP/TCP/QUIC/WT/WS/UDS)
   au compile-time ; un type-state forkerait la surface API publique 5× — chaque
   methode (close, stream_*, dgram_*, datagram_send) devrait exister par-protocole
   (`io.tcp_close(c) / io.quic_close(c) / io.ws_close(c)...`). Cout ergonomique
   et de doc tres eleve pour un gain marginal vs le runtime check (tester un
   `ConnId.protocol()` = 1 instruction). Laisser pour 2.0 si retours utilisateur
   demontrent que les bugs cross-protocole sont frequents.
3. **Runtime check** : `stream_read(conn, ...)` retourne
   `IoError::StreamNotPullable { protocol: Tcp }` plutot que panique. Le
   message indique le replacement (`use Event::StreamFrame`).
4. **Cross-ref doc** : 175 mentionne 176 (et inversement) sur les diffs
   de model.

- [ ] Doc comments sur `Io::stream_write` / `stream_read` avec table
  protocol-support
- [ ] `IoError::StreamNotPullable { protocol: Protocol }` ajoutee dans
  173.8a
- [ ] Cross-ref dans 175 et 176 (geree en edits separes)
- [ ] Tests : `stream_read` sur TCP `ConnId` → erreur structuree

---

## Forward design : Multi-shard (step 10)

> Reference anticipee pour step 10. L'API `Io` (single-shard) doit etre
> compatible avec ce design pour eviter un refactoring futur.

### 1. Probleme

N shards (1 par coeur), chacun avec son propre tick loop. QUIC exige que
tous les paquets d'une connexion arrivent au meme shard (quiche::Connection
est single-threaded). Le kernel ne sait pas router par DCID — il faut
une couche de dispatch.

### 2. Strategies de routing

> **Cross-platform** : les variantes ci-dessous sont **Linux uniquement** (BPF/io_uring).
> macOS et Windows ont leurs propres mecanismes — voir variantes `Kqueue*` et `Rio*`
> ci-dessous gates `cfg(target_os)`. Pour multi-shard production v1, Linux reste la
> cible principale ; macOS/Windows v1 → cluster degrade `SingleShard` ou `KqueueAffinity` /
> `RioAffinity`. Phase 5 du master plan (`PLAN-QUICHE-NETWORK-SHARD.md` §1632) detaille.

```rust
pub enum RoutingStrategy {
    // ── Linux : SO_REUSEPORT + BPF/CBPF/XDP ──
    /// **Defaut Linux.** SO_REUSEPORT + CBPF kernel routing par DCID.
    /// Chaque shard a son propre socket. Zero dispatcher, zero latence.
    /// Pas de CAP_NET_ADMIN. Kernel >= 4.6.
    #[cfg(target_os = "linux")]
    ReusePortCbpf,

    /// Thread dispatcher dedie, zero-copy via pbuf ring.
    /// Point central pour rate limiting, DDoS filtering, metrics, routing adaptatif.
    #[cfg(target_os = "linux")]
    DcidDispatch,

    /// SO_REUSEPORT hash 4-tuple (pas de BPF). QUIC migration casse l'affinite.
    /// UDP-only ou connexions ephemeres seulement.
    #[cfg(target_os = "linux")]
    ReusePortHash,

    /// eBPF avance (SOCKARRAY map). Logique arbitraire. CAP_BPF. Kernel >= 4.19.
    #[cfg(all(target_os = "linux", feature = "ebpf"))]
    ReusePortEbpf,

    /// XDP/AF_XDP. Zero copy absolue. CAP_NET_ADMIN + driver support.
    #[cfg(all(target_os = "linux", feature = "ebpf"))]
    XdpDcid,

    // ── macOS : kqueue per-shard sockets (Phase 5 master plan) ──
    /// macOS multi-shard via SO_REUSEPORT (BSD-style) + kqueue per-shard.
    /// Pas de classification BPF cote kernel (macOS n'expose pas REUSEPORT_EBPF) ;
    /// le hash 4-tuple kernel par defaut suffit pour UDP/TCP non-QUIC. Pour QUIC,
    /// userspace `DcidDispatch` (cf. `KqueueDispatch` ci-dessous) est requis si
    /// stickiness post-handshake desiree.
    #[cfg(target_os = "macos")]
    KqueueAffinity,

    /// macOS userspace dispatcher (analog DcidDispatch sur kqueue).
    #[cfg(target_os = "macos")]
    KqueueDispatch,

    // ── Windows : RIO per-shard + IOCP affinity (Phase 5 master plan) ──
    /// Windows multi-shard via SO_REUSEPORT-equivalent (RIO group) + per-shard
    /// completion port. Hash 4-tuple kernel par defaut.
    #[cfg(target_os = "windows")]
    RioAffinity,

    /// Windows userspace dispatcher (analog DcidDispatch sur RIO).
    #[cfg(target_os = "windows")]
    RioDispatch,

    // ── Universal fallback ──
    /// Single shard (degrade) : aucun routing, 1 thread, fonctionnel sur toutes
    /// plateformes. Defaut si aucune autre strategie disponible.
    SingleShard,
}
```

| | ReusePortCbpf (defaut) | DcidDispatch |
|---|---|---|
| Thread dispatcher | Non | Oui (1 dedie) |
| Memoire partagee | Non (per-shard, NUMA-local) | Oui (shared pbuf ring, SPSC rings) |
| Latence ajoutee | ~5 ns/pkt (BPF) | ~40 ns/pkt (BPF + SPSC hop) |
| TX contention | Zero (per-shard socket) | lock_sock() partage |
| NUMA concerns | Non | Oui |
| Rate limiting central | Non (via DDoS filter BPF opt-in) | **Oui** |
| Routing adaptatif | Non (statique BPF) | **Oui** |
| Config Rotation (hot rescale) | **Oui** (BPF map update atomic) | **Oui** (userspace map update) |
| Cap shards (QUIC) | **16384** (QUIC-LB Plaintext ServerID 14b) | **16384** (idem, userspace parse) |
| Cap shards (UDP/TCP sans QUIC) | **65536** (SO_REUSEPORT kernel limit) | **65536** (idem) |
| Kernel minimum (eBPF) | >= 5.8 (CAP_BPF) | >= 5.19 |
| Kernel fallback (CBPF) | >= 4.6 (sans Config Rotation dynamique) | N/A |

### 3. Design commun — QUIC-LB Plaintext minimal (simplified R3.7)

> **R3.7 simplification radicale.** Apres 6 passes de review et 119+ findings,
> la racine du probleme n'etait pas les bugs individuels mais l'**accumulation
> de complexite** (Config Rotation, SipHash integrity, key rotation, DDoS
> filter BPF, 3-tuple hash, control channels, dual-stack, multi-crate deps).
>
> R3.7 conserve uniquement l'essentiel : **router QUIC packets vers le bon
> shard, jusqu'a 16384 shards, avec interop standard QUIC-LB draft-20**. Tout
> le reste est reporte a des steps futurs quand le besoin reel emerge.

#### 3.1 Format du CID (16 bytes, QUIC-LB Plaintext strict)

```
byte 0    bytes 1-2     bytes 3-15
┌────────┬──────────────┬──────────────────────────────┐
│ rsvd   │ Server ID    │ 13 random bytes (entropy)    │
│ = 0    │ (16b, 14 utl)│ 2^104 forgery infaisable     │
└────────┴──────────────┴──────────────────────────────┘
```

- **byte 0** : reserved 8 bits, set to 0. Peut porter Config Rotation en v2.
- **bytes 1-2** : Server ID big-endian, 14 bits utiles (bits 15-14 reserves).
  Conforme QUIC-LB draft-20 §4.1 Plaintext Server ID a offset 1.
- **bytes 3-15** : 13 random bytes via `getrandom(2)`. Nonce au sens
  QUIC-LB + unicite CID RFC 9000. Forgery requiert 2^104 essais = infaisable.

**Security rationale** : pas de SipHash tag car :
- 13 random bytes dans un CID emis = 2^104 probabilite de forger un CID
  valide pour un server_id donne (attacker doit deviner EXACTEMENT les 13
  bytes pour avoir un CID qui passe a travers quiche::recv).
- En pratique, l'attaquant qui forge un CID random au byte 1-2 tombe sur un
  shard random (pas contrôle). quiche drop le paquet car CID inconnu.
- Defense additionnelle : per-IP rate limit (§172.11) existe deja.
- Tag SipHash devient justifie quand : 1) on stock le CID en cache et une
  forgery ferait match sur un CID valide historique, 2) on fait de la
  migration cross-shard. Ni l'un ni l'autre en v1.

**Si SipHash integrity est requis** : feature `quic-lb-integrity` optionnelle,
implementee en future step (numero TBD) avec key rotation mature.

#### 3.2 Generation SCID

```rust
// src/base/quic_cid.rs

pub const SERVER_ID_MASK: u16 = 0x3FFF;           // 14 bits
pub const MAX_SHARD_COUNT_QUIC: u16 = 0x4000;     // 16384

pub struct ScidGenerator {
    server_id: u16,   // shard_id, pre-masque
}

impl ScidGenerator {
    pub fn new(shard_id: u16) -> Self {
        debug_assert!(shard_id < MAX_SHARD_COUNT_QUIC);
        Self { server_id: shard_id & SERVER_ID_MASK }
    }

    /// Genere un CID 16 bytes. ~100 ns (dominee par getrandom syscall).
    pub fn generate(&self) -> [u8; 16] {
        let mut scid = [0u8; 16];
        // byte 0 reserved = 0 (default).
        // bytes 1-2: Server ID big-endian
        scid[1..3].copy_from_slice(&self.server_id.to_be_bytes());
        // bytes 3-15: 13 random bytes pour unicite + anti-forgery
        getrandom::getrandom(&mut scid[3..16])
            .expect("getrandom must not fail — OS entropy exhausted?");
        scid
    }
}
```

**Pas de counter, pas de key, pas de SipHash, pas de Config Rotation.**

**Dependance** : `getrandom = "0.2"` (deja utilisee ailleurs dans le projet).

#### 3.3 Decision tree routing (coté shard)

```
Paquet recu par un shard (via routing BPF ou DcidDispatch) :
│
├─ 1. Extract DCID depuis le paquet.
│
├─ 2. Lookup ConnId(DCID) dans la shard-local table.
│      │
│      ├─ HIT → quiche::recv directement.
│      │
│      └─ MISS :
│          │
│          ├─ Si Initial packet → quiche::recv crée etat.
│          │
│          └─ Si non-Initial :
│              ├─ Si DCID.server_id == self.shard_id :
│              │   → CID emis par ce shard, etat perdu (crash recovery) →
│              │     stateless reset. Client reconnecte proprement.
│              │
│              └─ Sinon : DCID pour autre shard (routing transit) →
│                  DROP silent. BPF corrigera au prochain paquet.
```

Pas de verify SipHash — le DCID est valide des que son ServerID
correspond au shard. Si un attaquant forge un CID avec mon server_id mais
random bytes 3-15, il tombe sur un CID aleatoire inconnu de ma table
ConnId → stateless reset → meme effet qu'une connexion expiree.
**Pas d'amplification** (le stateless reset fait 1 paquet, pas un flood).

#### 3.4 Routing BPF (sk_reuseport, parite logique avec STEP174b xdp_steer)

> Les programmes `qlb_route` et `xdp_steer` appliqueraient les mêmes règles de
> lecture et de classification. Le test `bpf_xdp_routing_parity_test`, décrit
> dans la section 13, vérifierait leur équivalence.
>
> **Note semantique kernel** : `sk_reuseport_md::data` pour UDP pointe au debut
> de l'**UDP header** (kernel `__udp4_lib_rcv` ne `pskb_pull` pas avant
> `bpf_run_sk_reuseport`). Donc skip 8 bytes pour atteindre le QUIC header.
> En XDP par contre, `xdp_md::data` pointe au debut Ethernet ; 174b parse
> L2/L3/L4 jusqu'au QUIC payload. CBPF (§6 fallback) tourne post-`pskb_pull` →
> data au debut QUIC payload (offset 0). Trois contextes, trois conventions.

**BPF map unique** :

```c
struct {
    __uint(type, BPF_MAP_TYPE_REUSEPORT_SOCKARRAY);
    __uint(max_entries, 16384);
    __type(key, u32);
    __type(value, u64);  // sock fd
} reuseport_sockets SEC(".maps");
```

**Programme eBPF** (`src/base/bpf/qlb_route.bpf.c` —
fichier distinct de l'XDP `xdp_steer` cote 174b mais parite logique) :

```c
// Offsets dans ctx->data (sk_reuseport_md pointe au debut UDP header).
// UDP header = 8 bytes [sport(2) dport(2) len(2) csum(2)].
// Apres UDP : QUIC header byte.
// QUIC long header : [hdr_byte(1) version(4) dcid_len(1) DCID...]  → DCID@6
// QUIC short header: [hdr_byte(1) DCID...]                          → DCID@1
// ServerID est DCID[1..3] BE (apres byte 0 reserved).

SEC("sk_reuseport")
int qlb_route(struct sk_reuseport_md *ctx) {
    if (ctx->ip_protocol != IPPROTO_UDP) return SK_PASS;

    void *data = ctx->data;
    void *end = ctx->data_end;
    // Need UDP header (8) + QUIC hdr byte (long: 6+3=9, short: 1+3=4 minimum
    // pour ServerID accessible)
    if (data + 8 + 1 > end) return SK_DROP;

    u8 *quic = (u8*)data + 8;
    u8 hdr = quic[0];

    // RFC 9000 §17.2 Fixed Bit (bit 6) — must be 1 pour QUIC v1. Sinon
    // c'est du non-QUIC sur ce port (forge / mistake / version inconnue) → drop.
    // Parite avec 174b xdp_steer A-3.
    if ((hdr & 0x40) == 0) return SK_DROP;

    bool is_long = (hdr & 0x80) != 0;

    // RFC 9000 §17.2 Long Header type bits (bits 4-5) :
    //   00 = Initial, 01 = 0-RTT, 10 = Handshake, 11 = Retry
    // Retry packets ne sont jamais inbound cote serveur (server-emitted only) —
    // si on en recoit, c'est forge → drop. Parite avec 174b A-3.
    u8 type_bits = is_long ? ((hdr >> 4) & 0x03) : 0;
    if (is_long && type_bits == 0x03) return SK_DROP;  // Retry inbound → drop

    u32 shard_id;
    bool is_initial_or_0rtt = is_long && (type_bits <= 0x01);

    if (is_initial_or_0rtt) {
        // Initial / 0-RTT : DCID choisi par client (random). Utiliser kernel's
        // built-in 4-tuple hash via ctx->hash — deterministe pour retry du meme
        // 4-tuple, kernel rebalance RSS ne l'affecte pas.
        //
        // Note : 174b xdp_steer utilise `ctx->rx_queue_index & SHARD_MASK` (NIC
        // RSS-driven directly). En sk_reuseport `ctx->rx_queue_index` n'est pas
        // expose ; on utilise `ctx->hash` (Toeplitz 4-tuple post-flow_dissector).
        // Memes deterministe properties pour un meme 4-tuple, distribution
        // uniforme legerement differente. Acceptable parite logique.
        //
        // Note NAT rebinding : si client change src_port, ctx->hash change
        // → nouveau shard. Acceptable car pendant un handshake complet,
        // src_port reste stable (sauf NAT agressif). Post-handshake, le
        // client utilise notre SCID → routing via ServerID, stable.
        shard_id = ctx->hash & shard_mask;
    } else {
        // Handshake (long type 0x02) ou Short header : ServerID-driven via
        // DCID[1..3] BE & SHARD_MASK.
        u32 dcid_off = is_long ? 6 : 1;
        if ((void*)(quic + dcid_off + 3) > end) return SK_DROP;
        u16 server_id = ((u16)quic[dcid_off + 1] << 8 | (u16)quic[dcid_off + 2])
                        & 0x3FFF;
        shard_id = (u32)server_id & shard_mask;
    }

    return bpf_sk_select_reuseport(ctx, &reuseport_sockets, &shard_id, 0)
        == 0 ? SK_PASS : SK_DROP;
}
```

**~35 instructions BPF hot path, ~6-9 ns.** Pas de map lookups supplementaires,
pas de SipHash, pas d'extraction 4-tuple. Le kernel fournit deja `ctx->hash`
(Toeplitz 4-tuple fait par NIC RSS ou kernel flow_dissector). Validations
RFC 9000 §17.2 (Fixed Bit + type bits) ajoutent ~3 ns mais bloquent forge/scan.

**Shard_mask injection** : compile-time constant via libbpf `.rodata` section
(mise a jour avant attach — recompile BPF object si shard_count change). Pour
v1 R3.7 (pas de Config Rotation), `.rodata` est preferable a une ARRAY map
1-element : zero indirection + verifier-friendly. Si scale-out dynamique
emerge en v2 (future step, numero TBD), bascule vers ARRAY.

**Parite 174b xdp_steer** : meme classification (Fixed Bit, type bits, Retry drop),
meme extraction Server_ID, mask 0x3FFF, source d'entropy Initials differente
(`ctx->hash` ici vs `ctx->rx_queue_index` en XDP). Test `bpf_xdp_routing_parity`
(§13) injecte 10K paquets identiques dans les 2 programmes et asserte la meme
shard pour Handshake/Short ; pour Initial/0-RTT verifie distribution uniforme
(les sources d'entropy different mais les deux donnent une distribution chi-squared-
acceptable).

#### 3.5 Routing userspace (DcidDispatch)

```rust
impl DcidDispatch {
    #[inline]
    pub fn route_packet(&self, pkt: &[u8], hash_4tuple: u32) -> usize {
        if pkt.len() < 4 { return 0; }

        let hdr = pkt[0];
        let is_long = (hdr & 0x80) != 0;
        let is_initial = is_long && (hdr & 0x30) == 0x00;

        let shard_mask = self.shard_mask;  // shard_count - 1

        if is_initial {
            // Initial : hash 4-tuple deterministe (fourni par io_uring/kernel).
            (hash_4tuple as usize) & (shard_mask as usize)
        } else {
            let dcid_off = if is_long { 6 } else { 1 };
            if pkt.len() < dcid_off + 3 { return 0; }
            let server_id = u16::from_be_bytes([pkt[dcid_off + 1], pkt[dcid_off + 2]])
                            & SERVER_ID_MASK;
            (server_id as usize) & (shard_mask as usize)
        }
    }
}
```

**~20 lignes Rust. Pas d'Arc, pas de Mutex, pas de Config Rotation lookup.**

Le `hash_4tuple` est extrait une fois par paquet via kernel cmsg (SOL_IP
IP_PKTINFO) ou via `sk_buff->hash` quand io_uring supporte — fallback sur
`SipHasher::hash_one(&(saddr, daddr, dport))` avec cle statique interne si
besoin (non-requis v1).

#### 3.6 UDP/TCP pur (non-QUIC) — 4-tuple kernel hash

Pour UDP pur et TCP via io_uring : reutilise **kernel built-in 4-tuple hash**
via `SO_REUSEPORT` default policy. **Aucun BPF custom necessaire** v1.

```rust
// Dans Io::udp_bind_with / Io::tcp_listen_with avec IoCluster :
setsockopt(fd, SOL_SOCKET, SO_REUSEPORT, &1)?;
// Kernel distribue par 4-tuple hash. Sticky par connexion (TCP) ou paquet (UDP).
```

Cap shards UDP/TCP pur : **65536** (SO_REUSEPORT kernel limit).

#### 3.7 Sous-taches R3.7

**Generation + extraction :**
- [ ] `base/quic_cid.rs::ScidGenerator::new(shard_id: u16)` + `generate() -> [u8; 16]`
- [ ] `base/quic_cid.rs::extract_server_id(dcid: &[u8; 16]) -> u16` (tests unit)

**BPF programmes (parite logique 173↔174b, fichiers distincts post-R3.7) :**
- [ ] `src/base/bpf/qlb_route.bpf.c` — sk_reuseport entry,
  classification Fixed Bit + type bits + Retry drop + ServerID extraction. ~40 lignes C.
- [ ] 174b §174b.4 `xdp_steer` (inline dans 174b, fichier dedie) — XDP entry,
  meme classification + `bpf_redirect_map(&xsk_map, shard_idx, XDP_PASS)`.
- [ ] **Pas de module partage** : 174b R3.7 (L13567-L13580) a retire
  `base/bpf/quic_shard.bpf.c`. Test `bpf_xdp_routing_parity` (§13) garantit
  l'equivalence de classification entre les deux programmes.
- [ ] `build.rs` libbpf-rs pour compile + skeleton generation.
- [ ] `shard_mask` exposed via `.rodata` ou 1-entry ARRAY map selon scale-out
  needs (decision step-level).

**BPF attachment :**
- [ ] Probe `SO_ATTACH_REUSEPORT_EBPF` (kernel >= 5.8 + CAP_BPF).
- [ ] Fallback : laisser kernel default 4-tuple hash (perte affinite connection
  migration, acceptable v1 — client reconnecte si drop).
- [ ] Populate `reuseport_sockets` map apres creation des shards listeners.

**DcidDispatch :**
- [ ] `DcidDispatch::route_packet` avec hash_4tuple param (fourni par caller).
- [ ] Pas de drain_control channel (pas de state dynamique).

**Tests :**
- [ ] Round-trip generate → extract_server_id pour 10K CIDs.
- [ ] BPF routing distribution test : 4 shards, 10K Initials → distribution
  uniforme via kernel hash (chi-squared).
- [ ] E2E : 4 shards QUIC server + client, verify connection stickiness.
- [ ] Interop QUIC-LB : `quic-lb-tool` valide le format Plaintext.

#### 3.8 Features deferred (steps futurs)

> **Note numerotation (2026-05-04)** : au moment de R3.7 (2026-04-22), les
> placeholders "step 183" et "step 184" etaient libres. Depuis, 183 = STARTTLS
> et 184 = SMTP. Les features ci-dessous attendent une assignation propre
> (numero TBD — probablement >= 200 pour eviter d'autres collisions).

| Feature | Step | Motivation |
|---------|------|------------|
| **Config Rotation** (hot scaling sans dropped connections) | Future step (TBD) | Operational nicety. v1 : scale via restart GOAWAY. |
| **SipHash integrity tag** (anti-forgery) | Future step (TBD, depends on TLS step) | Security harden. v1 : 2^104 random suffisant pour services non-hostiles. |
| **Key rotation + previous-grace** | Future step (TBD) | Depends on SipHash. |
| **DDoS filter BPF** (per-IP rate limit + tag verify) | Future step (TBD) | Operational. v1 : rate limit userspace (§172.11) suffit. |
| **CidFormat::Compact** (8-byte CIDs) | Future step (TBD) | Niche (low-throughput tests). |
| **DcidDispatch control channel** (runtime reconfig) | Future step (TBD) | Requires Config Rotation. |

**Retours** quand ces features seront ajoutees : chaque step rajoute son
design incremental sans casser v1. Interoperabilite QUIC-LB garantie car
byte 0 reserved peut porter CR v2 sans rupture.

#### 3.9 Trade-offs assumes

| R3.7 choix | Cost | Gain |
|------------|------|------|
| Pas de Config Rotation | Scaling = restart (downtime ~seconds) | 300 lignes de moins, 4 bugs elimines |
| Pas de SipHash tag | Forgery possible si attacker brute-force 2^104 | 200 lignes de moins, 3 bugs elimines |
| Pas de 3-tuple custom hash | NAT rebinding = new conn (rare, client retry) | 100 lignes de moins, 1 bug elimine |
| Kernel 4-tuple hash pour Initials | Moins de control sur distribution | Simplicity BPF enorme |
| Pas de key/rotation/channels | Pas de rotation crypto | 150 lignes de moins |

**Net gain** : 750 lignes de code en moins, ~9 bugs elimines par construction,
BPF verifier risk eliminated, simpler mental model, faster boot, fewer deps.

#### 3.10 Migration path v1 → v2 (futur)

Quand Config Rotation sera ajoute (future step, numero TBD) :
1. Byte 0 du CID passe de `reserved=0` a `CR(3b) | reserved(5b)`.
2. BPF program ajoute lookup `cr_tables[CR]` apres extraction CR bits.
3. Clients existants : CIDs v1 ont CR=0 implicite → toujours valides.
4. Nouveaux clients : CIDs v2 avec CR non-zero → routing via cr_tables.
5. Co-existence naturelle. Zero downtime migration.

Quand SipHash tag sera ajoute (future step, numero TBD) :
1. Bytes 3-15 sont encore random dans v1 → `verify_with_key` retourne
   toujours `None` (tag absent). CIDs v1 inutilisables avec tag verify.
2. Transition : emettre les **deux** formats pendant grace window
   (v1 et v2 actifs), puis couper v1. Clients en vol terminent via v1.
3. Alternative simple : accepter les CIDs v1 sans verify si `byte 0 == 0`
   (signal "no CR, no tag"), appliquer verify seulement si byte 0 != 0.

Ces migrations sont **planifiees** mais pas implementees en v1 — on
concrétise quand le besoin reel emerge, pas par anticipation speculative.

---

### 4. API publique unifiee

> **Decision : `Io` vs `IoCluster` (2026-04-25 amendment).**
>
> Pour 1 shard, utiliser `Io` directement. Plus simple, pas de dispatcher,
> pas d'orchestration cross-thread.
>
> Pour > 1 shard, utiliser `IoCluster` qui possede les N sockets reuseport
> (ou la socket partagee + dispatcher pour DcidDispatch) et expose la meme
> surface (`quic_listen`, `tcp_listen`, etc.) **deleguee a chaque shard**.
> Ne PAS instancier N `Io` a la main — vous n'aurez pas le routing
> SO_REUSEPORT correct ni le partage des `pbuf` rings cross-shard.
>
> Regle pratique : `Io` exists for tests, single-core deploys, and tools.
> `IoCluster` is the production server entry point. Le doc step 178
> documente ce choix sous "Choosing your entry point".

```rust
pub struct IoCluster {
    config: ClusterConfig,
    shards: Vec<ShardIo>,
    dispatcher_handle: Option<JoinHandle<()>>,
}

/// Declaration upfront des protocoles que le cluster va utiliser. Requis
/// pour que `validate()` puisse calculer le cap shard_count correct.
/// Resoud le chicken-and-egg : validate est appele a `new()`, avant que
/// quic_listen/tcp_listen/... aient ete invoques.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct ExpectedProtocols {
    pub quic: bool,
    pub udp: bool,
    pub tcp: bool,
    pub http: bool,   // HTTP/1.1 ou HTTP/2 via TCP
    pub websocket: bool,
    pub webtransport: bool,  // implique quic
}

impl ExpectedProtocols {
    /// Helper : declare QUIC + WT (cas frequent).
    pub const fn quic_server() -> Self {
        Self { quic: true, udp: false, tcp: false, http: false,
               websocket: false, webtransport: false }
    }
    pub const fn web_server() -> Self {
        Self { quic: true, udp: false, tcp: true, http: true,
               websocket: true, webtransport: true }
    }

    /// True si un endpoint QUIC-based (QUIC ou WebTransport) est attendu.
    /// Drive le cap shard_count.
    #[inline]
    pub const fn uses_quic_routing(&self) -> bool {
        self.quic || self.webtransport
    }

    /// B68/B73 : verifier la coherence des dependances inter-protocoles.
    /// E.g., websocket sans tcp impossible (WS = upgrade HTTP = TCP).
    pub(crate) fn validate(&self) -> Result<(), ConfigError> {
        if self.http && !self.tcp {
            return Err(ConfigError::ProtocolDependency("http requires tcp"));
        }
        if self.websocket && !self.tcp {
            return Err(ConfigError::ProtocolDependency("websocket requires tcp"));
        }
        if self.webtransport && !self.quic {
            return Err(ConfigError::ProtocolDependency("webtransport requires quic"));
        }
        Ok(())
    }
}

pub struct ClusterConfig {
    pub shard_count: usize,             // defaut: num_cpus. Power of 2.
                                        // Cap dynamique — cf. validate() §4.1.
    pub routing: RoutingStrategy,       // defaut Linux: ReusePortCbpf ; macOS: KqueueAffinity ;
                                        //        Windows: RioAffinity ; autre: SingleShard
    pub base_config: Config,            // herite par chaque shard
    pub cpu_affinity: bool,             // defaut: true
    pub dispatcher_cpu: Option<usize>,  // DcidDispatch only. defaut: None.
    pub pbuf_ring_slots: usize,         // DcidDispatch only. defaut: 4096 (8 MB).
    pub dispatcher_ring_capacity: usize,// DcidDispatch only. defaut: 4096 (64 KB/ring).
    pub tx_strategy: TxStrategy,        // DcidDispatch only. defaut: SharedSocket.

    // ── Declaration upfront des protocoles (drive le cap shard_count) ──
    pub expected_protocols: ExpectedProtocols,

    // R3.7 simplification: removed hmac_key_rotation, grace_period, cid_format,
    // ddos_filter. Those features moved to a future step (numero TBD) when needed.
}

// ── Daemon mode (172d §172d.4-§172d.5) ──
//
// `IoCluster` est l'API embedded — un seul process. Le daemon mode
// (privilege isolation + hot-reload via execve) **wrappe** un IoCluster
// externally : c'est un binaire separe `zero-io-daemon` qui possede les FDs
// privileges (CAP_NET_ADMIN, CAP_BPF, raw sockets, UMEM, TLS keys), et
// expose les sockets configures vers l'app unprivileged via SCM_RIGHTS sur
// un Unix Domain Socket. L'app unprivileged construit un IoCluster a partir
// des FDs recus (cf. `Io::from_socket` ligne 855 etendu pour les listener fds).
//
// Cf. 172d §172d.4 "Daemon handshake via SCM_RIGHTS" pour le protocole UDS,
// 172d §172d.5 "Hot-reload execve preservation" pour le flow de bascule.
// Pas de champ `mode: Embedded | Daemon` dans ClusterConfig — la separation
// est au niveau du binaire, pas du config struct.

impl Default for ClusterConfig {
    fn default() -> Self {
        Self {
            shard_count: num_cpus::get(),
            routing: RoutingStrategy::ReusePortCbpf,
            base_config: Config::default(),
            cpu_affinity: true,
            dispatcher_cpu: None,
            pbuf_ring_slots: 4096,
            dispatcher_ring_capacity: 4096,
            tx_strategy: TxStrategy::SharedSocket,
            expected_protocols: ExpectedProtocols::default(),  // all false
        }
    }
}

// R3.7: CidFormat supprime. v1 utilise un format fixe 16 bytes
// (cf. §3.1). Peut reapparaitre en future step (numero TBD) avec variante Compact.

#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    #[error("shard_count {0} must be a power of two")]
    ShardCountNotPowerOfTwo(usize),
    #[error("shard_count {requested} exceeds max {max} ({reason})")]
    TooManyShards {
        requested: usize,
        max: usize,
        reason: &'static str,
    },
    #[error("shard_count 0 invalid")]
    ZeroShardCount,
    #[error("protocol dependency violation: {0}")]
    ProtocolDependency(&'static str),
    // R3.7: removed CidFormat / GracePeriodExceedsKeyRotation (deferred features).
}

impl ClusterConfig {
    /// §4.1 Cap dynamique selon routing × protocoles declares.
    /// R3.7 simplification : plus de grace_period / hmac_key_rotation check.
    pub(crate) fn validate(&self) -> Result<(), ConfigError> {
        self.expected_protocols.validate()?;

        if self.shard_count == 0 {
            return Err(ConfigError::ZeroShardCount);
        }
        if !self.shard_count.is_power_of_two() {
            return Err(ConfigError::ShardCountNotPowerOfTwo(self.shard_count));
        }

        let max = self.effective_max_shards();
        if self.shard_count > max {
            return Err(ConfigError::TooManyShards {
                requested: self.shard_count,
                max,
                reason: self.cap_reason(),
            });
        }

        self.base_config.validate()
    }

    /// Cap effectif = min(cap routing, cap protocole le plus restrictif).
    /// Utilise `expected_protocols` (declare upfront) au lieu d'inspecter
    /// `base_config.quic_endpoints_present` qui est toujours false a `new()`.
    fn effective_max_shards(&self) -> usize {
        use RoutingStrategy::*;
        let uses_quic = self.expected_protocols.uses_quic_routing();
        match self.routing {
            ReusePortCbpf | DcidDispatch => {
                // QUIC-LB Plaintext CID : Server_ID = 16 bits, 14 utiles.
                // Si QUIC declare : 16384. Sinon : taille SO_REUSEPORT kernel.
                if uses_quic { MAX_SHARD_COUNT_QUIC as usize } else { 65_536 }
            }
            ReusePortHash => 65_536,   // UDP pur, hash 4-tuple
            #[cfg(feature = "ebpf")]
            ReusePortEbpf => 65_536,   // eBPF avance, pas de cap BPF
            #[cfg(feature = "ebpf")]
            XdpDcid => 1_024,          // xsk_map max_entries (BPF verifier hard cap)
            Manual => usize::MAX,      // user assumes responsibility
        }
    }

    fn cap_reason(&self) -> &'static str {
        use RoutingStrategy::*;
        let uses_quic = self.expected_protocols.uses_quic_routing();
        match (self.routing, uses_quic) {
            (ReusePortCbpf | DcidDispatch, true) =>
                "QUIC-LB Plaintext Server_ID 14 bits utiles (16384 shards max). \
                 Pour aller au-dela : XdpDcid (backend AF-XDP, cap 1024) ou \
                 multi-processus avec L4 load balancer.",
            (ReusePortCbpf | DcidDispatch | ReusePortHash, false) =>
                "SO_REUSEPORT kernel group size (65536 sockets max).",
            #[cfg(feature = "ebpf")]
            (ReusePortEbpf, _) => "SO_REUSEPORT kernel group size (65536 sockets max).",
            #[cfg(feature = "ebpf")]
            (XdpDcid, _) => "BPF xsk_map max_entries = 1024 (kernel BPF verifier limit).",
            (Manual, _) => "Unlimited (Manual routing — user responsibility).",
        }
    }
}

/// Au moment de `quic_listen()` ou `wt_connect()`, verifier que QUIC est
/// declare dans expected_protocols. Sinon : fail-fast (bug applicatif).
impl IoCluster {
    pub fn quic_listen(&mut self, addr: SocketAddr, cert: &[u8], key: &[u8])
        -> io::Result<EndpointId>
    {
        if !self.config.expected_protocols.quic {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "QUIC endpoint requested but expected_protocols.quic = false. \
                 Set expected_protocols.quic = true in ClusterConfig before \
                 calling IoCluster::new(). This lets validate() enforce the \
                 QUIC shard_count cap (16384) at construction, before you \
                 discover you can't scale."
            ));
        }
        // ... rest of implementation
    }
}

/// ShardIo — meme API que Io. Le code utilisateur est identique quelle que soit la strategie.
pub struct ShardIo {
    inner: ShardInner,
    shard_id: u8,
}

/// Enum interne — le code utilisateur ne voit pas la difference.
/// §172a.5.6a-3c — `SpscConsumer<PacketBufLease>` (legacy 16 B refcount lease)
/// remplacé par `SpscConsumer<RecvPacket>` (96 B Copy `'static` descriptor).
/// `Arc<PacketBufPool>` (legacy refcount-counted) → `&'p PacketBufPool<'p,'b,S,SS>`
/// brand-generic facade (le pool vit pendant `'p` capturé par `with_brand` ;
/// le brand HRTB `'b` empêche cross-pool injection au compile-time). Le
/// dispatched Io reconstruit `Slot<Borrowed>` localement via `borrow_from_raw(&rp)`.
enum ShardInner<'p, 'b, const S: usize, const SS: usize> {
    /// ReusePortCbpf — Io standard, propre socket, totalement independant.
    Standalone(Io<'p, 'b, S, SS>),
    /// DcidDispatch — recoit via SPSC ring, envoie via shared socket fd.
    Dispatched {
        io: Io<'p, 'b, S, SS>,
        ingress: SpscConsumer<RecvPacket>,
        shared_pbuf: &'p PacketBufPool<'p, 'b, S, SS>,
        shared_socket_fd: RawFd,
    },
}

impl ShardIo {
    pub fn poll(&mut self, timeout: Duration) -> io::Result<()> {
        match &mut self.inner {
            ShardInner::Standalone(io) => io.poll(timeout),
            ShardInner::Dispatched { io, ingress, shared_pbuf, .. } => {
                // 1. Drain ingress ring → pour chaque RecvPacket 96 B :
                //    `let borrowed = shared_pbuf.borrow_from_raw(&rp)?;`
                //    `quiche::Connection::recv(borrowed.as_mut_slice())` puis
                //    drop(borrowed) IMMEDIATEMENT — Drop blanket = `return_slot`
                //    (quiche ne garde pas de reference apres retour ; typestate
                //    single-owner libère via Treiber LIFO chain RAII).
                // 2. io.poll_internal() (process_dirty, drain_events, flush_tx)
            }
        }
    }
    pub fn next_event(&mut self) -> Option<Event<'_>> {
        match &mut self.inner {
            ShardInner::Standalone(io) => io.next_event(),
            ShardInner::Dispatched { io, .. } => io.next_event(),
        }
    }
    pub fn shard_id(&self) -> u8 { self.shard_id }
}
```

### 5. Usage

```rust
// ── Single-shard (inchange) ──
let mut io = Io::new(Config::default())?;
io.quic_listen("0.0.0.0:4433", cert, key)?;
loop {
    io.poll(Duration::from_millis(100))?;
    while let Some(event) = io.next_event() { /* ... */ }
}

// ── Multi-shard (defaut ReusePortCbpf, 4 cores) ──
let cluster = IoCluster::new(ClusterConfig {
    shard_count: 4,
    ..Default::default()  // routing: ReusePortCbpf
})?;
cluster.quic_listen("0.0.0.0:4433", cert, key)?;
let handles: Vec<_> = cluster.into_shards()
    .map(|mut shard| std::thread::spawn(move || {
        loop {
            shard.poll(Duration::from_millis(100)).unwrap();
            while let Some(event) = shard.next_event() {
                // Code identique au single-shard.
            }
        }
    })).collect();

// ── Multi-shard avec DcidDispatch (central control) ──
let cluster = IoCluster::new(ClusterConfig {
    shard_count: 4,
    routing: RoutingStrategy::DcidDispatch,
    ..Default::default()
})?;
// Meme code apres — transparent pour l'utilisateur.
```

### 6. ReusePortCbpf — design interne

```
                    SO_REUSEPORT group (port 4433)
                    + eBPF qlb_route (attached via SO_ATTACH_REUSEPORT_EBPF)
                                │
          ┌─────────────────────┼─────────────────────┐
          ▼                     ▼                     ▼
   ┌────────────┐       ┌────────────┐       ┌────────────┐
   │ Socket 0   │       │ Socket 1   │       │ Socket N   │
   │ Shard 0    │       │ Shard 1    │       │ Shard N    │
   │ own uring  │       │ own uring  │       │ own uring  │
   │ own pools  │       │ own pools  │       │ own pools  │
   │ recv+send  │       │ recv+send  │       │ recv+send  │
   └────────────┘       └────────────┘       └────────────┘
```

**eBPF program (`base/bpf/qlb_route.bpf.c`, cf. §3.4 — distinct du `xdp_steer` 174b mais parite logique testee) :**
- ~30 instructions hot path, ~5-10 ns/paquet sur x86_64 moderne.
- Requiert CAP_BPF (kernel >= 5.8) ou CAP_SYS_ADMIN (plus ancien).
- 1 seule BPF map : `reuseport_sockets` (REUSEPORT_SOCKARRAY).
- Attache via `setsockopt(SO_ATTACH_REUSEPORT_EBPF, &prog_fd)`.

**Fallback CBPF (kernel 4.6+ ou sans CAP_BPF) :**

CBPF classique n'a pas les BPF maps et pas de `bpf_sk_select_reuseport`.
Fallback : laisser le kernel default SO_REUSEPORT distribuer via son
hash 4-tuple. Perte de stickiness sur Handshake/1-RTT (routing non-deterministe
par DCID) → acceptable v1 avec reconnexion client. Initial
packets (DCID client-random) : pas de `bpf_map_lookup_elem` en CBPF donc pas
de 4-tuple SipHash via cle partagee → fallback kernel hash REUSEPORT default
(4-tuple hash non-keyed). Acceptable comme fallback minimal, documente.

**Note critique : le champ ServerID occupe DCID bytes [1..3]**, pas byte 0
(R3.7 layout, cf. §3.1). Byte 0 = reserved=0 (5 bits CR + 3 bits reserve
deferres a v2 future step, numero TBD). Byte 1 = ServerID MSB (2 bits reserves haut + 6
bits shard_id haut). Byte 2 = ServerID LSB (8 bits shard_id bas).

**Offsets UDP payload (apres strip L2/L3/L4) :**

| Paquet | Offset `header_byte` | Offset DCID[0]=rsvd | Offset DCID[1..3]=ServerID |
|--------|----------------------|---------------------|----------------------------|
| Short  | 0                    | 1                   | **2..4**                   |
| Long   | 0                    | 6                 | **7..9**                   |

Long = byte 0 (hdr) + bytes 1..4 (version) + byte 5 (dcid_len) + bytes 6..
(DCID).

```c
// CBPF 9 instructions, pas de Config Rotation dynamique.
// SHARD_MASK = shard_count - 1, cap a 0x3FFF (16383) pour respecter les
// 14 bits utiles du ServerID (bits 15-14 reserves, ecrits a 0 par generate).
//
// Flow :
//   0: A = pkt[0]
//   1: A &= 0x80                   (isole long/short form bit)
//   2: if A == 0 : fallthrough (short block @3-5)
//      else      : jump +3 (long block @6-8)
//   3-5: short block — LD_H pkt[2..4], AND mask, RET A
//   6-8: long block  — LD_H pkt[7..9], AND mask, RET A
struct sock_filter quic_fallback_route[] = {
    /* 0 */ BPF_STMT(BPF_LD  | BPF_B | BPF_ABS, 0),         // A = header_byte
    /* 1 */ BPF_STMT(BPF_ALU | BPF_AND | BPF_K, 0x80),      // A &= 0x80
    /* 2 */ BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 0, 0, 3),   // if A==0 fallthrough (short), else skip 3 → long
    // --- Short header block (3 instructions) ---
    /* 3 */ BPF_STMT(BPF_LD  | BPF_H | BPF_ABS, 2),         // A = ntohs(pkt[2..4]) = ServerID BE
    /* 4 */ BPF_STMT(BPF_ALU | BPF_AND | BPF_K, SHARD_MASK),// shard_id = ServerID & mask
    /* 5 */ BPF_STMT(BPF_RET | BPF_A, 0),
    // --- Long header block (3 instructions) ---
    /* 6 */ BPF_STMT(BPF_LD  | BPF_H | BPF_ABS, 7),         // A = ntohs(pkt[7..9]) = ServerID BE
    /* 7 */ BPF_STMT(BPF_ALU | BPF_AND | BPF_K, SHARD_MASK),
    /* 8 */ BPF_STMT(BPF_RET | BPF_A, 0),
};
// Malformed (BPF_LD_ABS fail packet too short) → return 0 (shard 0). Initial
// packets : DCID[1..3] est random client side → shard_id aleatoire mais
// deterministe (meme paquet → meme shard). Retry Initial avec meme 4-tuple
// peut tomber sur un shard different si le paquet differe → handshake echoue,
// client reessaie. Acceptable fallback degrade.
```

**Note technique `BPF_LD|BPF_H|BPF_ABS`** : lit 2 bytes en network byte order
et les convertit automatiquement en host endianness dans A (classic BPF
semantics, verifie par `tools/testing/selftests/bpf/test_bpf.c`). Donc
`pkt[2..4] & SHARD_MASK` lit ServerID en big-endian cote wire et applique
le mask directement en host order. Les 2 bits reserves (bits 15-14 du
ServerID wire = bits 13-14 du mot host) DOIVENT etre 0 cote generation
(cf. §3.2 `shard_id & 0x3FFF`) → SHARD_MASK max = `0x3FFF` (16383).

### 7. DcidDispatch — design interne (simplified R3.7)

```
                ┌─────────────────────────────────────────┐
  UDP packets → │  DcidDispatcher (1 thread)              │
  (port 4433)   │  io_uring recv → shared pbuf ring       │
                │  parse DCID → shard_idx → transfer handle│
                └──────┬────────┬────────┬────────────────┘
                       │        │        │  SPSC rings (16B handles)
                ┌──────┴─┐ ┌────┴───┐ ┌──┴─────┐
                │ Shard 0 │ │ Shard 1 │ │ Shard N │
                └────────┘ └────────┘ └────────┘
```

**Zero-copy :** le kernel ecrit dans un pbuf ring slot. Le dispatcher
transfère le `RecvPacket` 96 B Copy `'static` descripteur — pas les
donnees (slot data restent in-place dans le pool slot). Le shard
reconstruit `Slot<'p,'b,Borrowed>` via `pool.borrow_from_raw(&rp)`
localement et lit via `as_slice()`. Release au Drop blanket du
`Slot<Borrowed>` apres `quiche::recv` (typestate RAII = `return_slot`
Treiber LIFO chain — quiche copie en interne, le slot peut être recyclé).

**DcidDispatch struct (R3.7, minimal — §172a.5.6a-3c migration 2026-04-28)** :

```rust
pub struct DcidDispatch<'p, 'b, const S: usize, const SS: usize> {
    /// shard_count - 1, power-of-2 mask. Static apres bootstrap.
    shard_mask: u16,

    /// SPSC rings vers les shards (1 par shard). §172a.5.6a-3c —
    /// `SpscProducer<PacketBufLease>` (legacy 16 B refcount lease) remplacé
    /// par `SpscProducer<RecvPacket>` (96 B Copy `'static` descripteur).
    shard_rings: Vec<SpscProducer<RecvPacket>>,

    /// Shared packet buffer pool. §172a.5.6a-3c — `Arc<PacketBufPool>`
    /// (legacy refcount-counted) → `&'p PacketBufPool<'p,'b,S,SS>` brand-
    /// generic facade référence non-mut (`with_brand` closure capture le
    /// HRTB brand pour empêcher cross-pool injection au compile-time).
    shared_pbuf: &'p PacketBufPool<'p, 'b, S, SS>,

    /// Shared socket fd pour TX.
    shared_socket_fd: RawFd,
}

impl<'p, 'b, const S: usize, const SS: usize> DcidDispatch<'p, 'b, S, SS> {
    /// Route un paquet. `hash_4tuple` fourni par le caller via cmsg IP_PKTINFO
    /// ou sk_buff->hash (io_uring). Sinon fallback siphash maison (non-critical).
    #[inline]
    pub fn route_packet(&self, pkt: &[u8], hash_4tuple: u32) -> usize {
        if pkt.len() < 4 { return 0; }

        let hdr = pkt[0];
        let is_long = (hdr & 0x80) != 0;
        let is_initial = is_long && (hdr & 0x30) == 0x00;

        if is_initial {
            // Initial : kernel 4-tuple hash (fourni par caller).
            (hash_4tuple as usize) & (self.shard_mask as usize)
        } else {
            // Non-Initial : ServerID direct depuis DCID[1..3] BE.
            let dcid_off = if is_long { 6 } else { 1 };
            if pkt.len() < dcid_off + 3 { return 0; }
            let server_id = u16::from_be_bytes([pkt[dcid_off + 1], pkt[dcid_off + 2]])
                            & SERVER_ID_MASK;
            (server_id as usize) & (self.shard_mask as usize)
        }
    }
}
```

**~20 lignes Rust. Pas de cr_tables, current_cr, control_rx, hmac_store,
AtomicU8.** Le static `shard_mask` suffit car pas de Config Rotation v1.

**Wakeup coalesce :** bitmask `[u64; SHARD_BITMASK_WORDS]` ou `Vec<u64>` dimensionne sur shard_count (1 bit par shard, `trailing_zeros` iteration). Single u64 sufficient pour shard_count <= 64 ; pour DcidDispatch jusqu'au cap protocole (16384 QUIC / 65536 UDP/TCP), allouer `(shard_count + 63) / 64` mots. Cout: 1 mot supplementaire par 64 shards.

**Capacite :** ~25 Mpps sur 1 core (~40ns/pkt).

**Pbuf ring sizing :** `peak_pps × max_shard_busy_ms / 1000`. Defaut 4096 slots (8 MB).

**TX :** SharedSocket (defaut, lock_sock partage, 0.008% core avec GSO) ou
PerShardSocket (SO_REUSEPORT default kernel hash, zero contention).

### 8. Empreinte mémoire estimée par stratégie (4 shards)

| | ReusePortCbpf | DcidDispatch |
|---|---|---|
| Per shard (minimal) | ~2 MB | ~2 MB |
| Par shard (haute capacité) | ~25 MB | ~25 MB |
| Dispatcher | 0 | ~3 MB (uring + pbuf ring overhead) |
| Shared pbuf ring | 0 | 8 MB (4096 slots × 2KB) |
| SPSC rings | 0 | 256 KB (4 × 64 KB) |
| **Total minimal** | **~8 MB** | **~19 MB** |
| **Total haute capacité** | **~100 MB** | **~111 MB** |

### 9. Resilience par strategie

| Scenario | ReusePortCbpf | DcidDispatch |
|----------|--------------|-------------|
| Shard panic | Autres shards inaffectes. Connexions du shard perdu timeout. | Idem. |
| Dispatcher panic | N/A (pas de dispatcher) | Shards detectent (heartbeat timeout). Fallback SO_REUSEPORT hash. |
| CBPF detach | Kernel fallback hash 4-tuple. Affinite perdue, shards drop packets inconnus, clients retransmettent. Self-healing. | N/A |
| pbuf ring plein | N/A | Backpressure naturelle (kernel socket buffer). |
| SPSC ring plein | N/A | Dispatcher drop + release slot. quiche retransmet. |

### 10. Kernel requirements par strategie

| Feature | ReusePortCbpf | DcidDispatch |
|---------|--------------|-------------|
| `SO_ATTACH_REUSEPORT_EBPF` + BPF maps | **>= 5.8** (CAP_BPF) | Non utilise |
| `SO_ATTACH_REUSEPORT_CBPF` (fallback) | >= 4.6 (routing statique) | Non utilise |
| `IORING_REGISTER_PBUF_RING` | Non requis | **>= 5.19** (zero-copy). Fallback: 2 copies. |
| Multishot recv + pbuf ring | Non requis | >= 6.0. Fallback: oneshot recv. |
| `IORING_OP_FUTEX_WAIT` | Non requis | >= 6.7. Fallback: eventfd. |
| `getrandom(2)` pour CID entropy bytes 3-15 | >= 3.17 (trivial) | >= 3.17 |

**Hierarchie de fallback au boot (strategie de probe) :**

```
1. eBPF REUSEPORT (routing optimal sk_reuseport)
   └─ kernel >= 5.8 ET CAP_BPF → mode optimal R3.7
2. CBPF REUSEPORT (fallback minimal, routing statique)
   └─ kernel >= 4.6 ET CAP_NET_ADMIN → scaling statique seulement
3. DcidDispatch userspace (bypass BPF)
   └─ kernel >= 5.19 (io_uring features) → scaling dynamique, +40 ns latence
4. Single-shard (fallback ultime)
   └─ toujours → performance dégradée mais fonctionnel
```

Le mode actif est **logge explicitement** au boot :
`[zero-io] multi-shard routing: eBPF REUSEPORT (R3.7 minimal, no Config Rotation, no DDoS filter — features deferred to future step, numero TBD)`

### 11. Shutdown par strategie

**ReusePortCbpf :**
```
1. Main thread set shutdown flag (AtomicBool per shard)
2. Chaque shard detecte, ferme connexions (GOAWAY), flush TX
3. Chaque shard close son socket, exit le loop
4. Main thread join() tous les shard threads
```

**DcidDispatch :**
```
1. Main thread set dispatcher.shutdown = true
2. Dispatcher envoie SENTINEL (slot=u32::MAX) sur chaque SPSC ring
3. Dispatcher drain les derniers CQEs, exit
4. Chaque shard detecte SENTINEL, ferme connexions (GOAWAY), flush TX, exit
5. Main thread join() dispatcher + shard threads
```

Timeout 5s (configurable) dans les deux cas.

### 12. Edge case routing (commun aux deux strategies)

| Type de paquet | Routing | Resultat |
|----------------|---------|----------|
| Short Header (>95%) | `ServerID(DCID[1..3]) & cr_table[CR].mask` | Correct (DCID = notre SCID structure) |
| Initial (nouveau client) | `siphash_4tuple() & global_mask` | Distribution deterministe (retry stable) |
| Handshake | `ServerID(DCID[1..3]) & mask` (DCID = SCID emis) | Correct |
| 0-RTT | `ServerID(DCID[1..3]) & mask` (DCID = SCID ticket cache client) | Correct si shard actif |
| Retry / Version Neg | Emis par shard (TX) | N/A |
| Stateless Reset | DCID = bytes random (RFC 9000 §10.3) | Route random, shard drop si CID inconnu. Correct. |
| Malformed (< 4 bytes) | return shard 0 | Safe |
| Coalesced (RFC 9000 §12.2) | Route par DCID du 1er paquet | Initial+Handshake coalesces : premier paquet (Initial) route via kernel 4-tuple hash, datagram entier arrive au meme shard. `quiche::recv` parse sequentiellement. Si Handshake.DCID = notre SCID (emis par ce shard) → OK ; sinon → quiche drop, client retransmet separement. |
| NAT rebinding pendant handshake | kernel 4-tuple change → nouveau shard | Si src_port change mid-handshake (NAT CGN rare), le client atterrit potentiellement sur un autre shard et doit reconnecter. Acceptable edge-case v1. |
| CID forge random | server_id random atterrit sur shard aleatoire → CID inconnu → stateless reset | 2^104 essais pour forger un CID valide (bytes 3-15 random). Infaisable en pratique. |

### 13. Tests (R3.7 simplified)

**Communs — routing correctness :**
- `scid_generate_extract_roundtrip` (unit, 10K CIDs : extract_server_id(generate(s)) == s)
- `parse_dcid_short_long_header` (unit : bounds, malformed, both header forms)
- `initial_distribution` (chi-squared, 10K Initials → distribution uniforme kernel hash, p > 0.01)
- `coalesced_initial_handshake` (E2E : Initial+Handshake coalesces, connection stable)
- `malformed_fuzz` (cargo-fuzz, 24h run, 0 crash)
- `connection_stickiness` (E2E : client IP stable, DCID emis = meme shard continue)
- `shutdown_graceful` (E2E)
- `load_balance_4_shards` (E2E : 4 shards × 1000 clients → distribution ±10%)
- `bpf_xdp_routing_parity` (NEW : 10K paquets identiques → meme shard via qlb_route (sk_reuseport) ET xdp_steer (174b §174b.4) pour Handshake/Short ; distribution uniforme verifiee pour Initial/0-RTT meme si sources d'entropy different — `ctx->hash` vs `ctx->rx_queue_index`)
- `forgery_no_amplification` (NEW : injecter 10K random CIDs avec ServerID forge → server stateless-reset (1 reply per packet, no flood). Verifie absence amplification.)
- `fixed_bit_drop` (NEW : packet sans Fixed Bit (RFC 9000 §17.2) → SK_DROP, parite avec 174b A-3)
- `retry_inbound_drop` (NEW : packet Long type 0x03 inbound → SK_DROP, parite avec 174b A-3)

**Communs — QUIC-LB conformance :**
- `qlb_plaintext_server_id_at_offset_1` (ServerID dans bytes 1-2, byte 0 reserved)
- `interop_haproxy_qlb_plaintext` (HAProxy 3.x QUIC-LB Plaintext config requise : `server_id_length=2 server_id_offset=1` — sans `server_id_offset=1` HAProxy lit byte 0 (reserved=0) et tous les CIDs routent vers shard 0. Documente dans step 178.)
- `quic_lb_tool_validator` (Cloudflare quic-lb-tool sur nos CIDs avec `--server-id-offset=1 --server-id-length=2`)

**ReusePortCbpf :**
- `ebpf_attachment_cap_bpf` (integration : CAP_BPF present)
- `ebpf_routing_hot_path_bench` (bench : < 10 ns/paquet)
- `bpf_sk_select_reuseport_returns_shard` (integration : BPF routing functional)

**DcidDispatch :**
- `zero_copy_slot_lifecycle` (loom)
- `dispatcher_panic_fallback` (E2E)
- `spsc_ring_full_drop` (loom+miri)
- `dispatcher_utilization` (bench : ~25 Mpps single-core)

**AF-XDP (reference STEP174b) :**
- `xdp_scid_routing_100mpps` (bench : hardware 100 GbE)

### 14. Impact sur step 173 (R3.7)

- **ConnId** : u32 slab index per-shard. Pas d'encodage cross-shard.
- **SCID format** : 16 bytes QUIC-LB Plaintext minimal (byte 0 reserved,
  bytes 1-2 ServerID BE 14b, bytes 3-15 random). Cf. §3.1.
- **ShardInner** : enum `Standalone(Io)` vs `Dispatched { io, ingress, pbuf, fd }`.
- **Feature gate** : `multi-shard` optionnel.
- **Nouveaux modules** :
  - `src/base/bpf/qlb_route.bpf.c` : sk_reuseport BPF
    program R3.7 (~40 lignes, classification Fixed Bit + type bits + Retry drop +
    ServerID extraction). Distinct du XDP `xdp_steer` cote 174b §174b.4 (parite
    logique testee, pas de fichier partage — cf. 174b R3.7 L13567-L13580).
  - `base/quic_cid.rs` : `ScidGenerator::new(shard_id)`, `generate()`,
    `extract_server_id(dcid)` (~30 lignes total)
- **Cross-plan impact** :
  - STEP172a (Foundations) → `Slot<S>` typestate + `PacketBackend` trait + `ShardBacking` adoptés. IoEvent emporte un descripteur 16 B (`PayloadDescriptor` packet-pool variant + `PayloadLease` PayloadPool RAM-shared variant — distincts) ; Slot<Borrowed> au layer user-facing data via `pool.borrow_from_raw(&rp_image)` (cf. 172a §STEP174 et §STEP173)
  - STEP172c (Kani) → P2.1 + P2.4 retires (const-assert + invariant structurel suffisent), P2.2 (client_id mapping) + P2.3 (SymbolId roundtrip) actifs
  - STEP172d (Daemon + Wakeup ZST) → IoHandle.wakeup pointe sur `W: Wakeup` impl (FutexWakeup ZST par defaut, EventfdWakeup pour la signalisation par descripteur, SpinWakeup pour ultra-low-latency). Daemon mode wraps IoCluster externally — cf. 172d §172d.4 SCM_RIGHTS handshake.
  - STEP174 UDP → SO_REUSEPORT default kernel 4-tuple hash (pas de BPF custom)
  - STEP174b AF-XDP → `xdp_steer` inline §174b.4 (logique parite mais fichier distinct, cf. 174b R3.7 L13567-L13580)
  - STEP174c F-Stack TCP → RSS steering kernel
  - STEP175 (QUIC client) → vendor §8.6 SCID hook (quiche `new_scid_generator` patch) — decision finale en 175
  - STEP176 TCP kernel → SO_REUSEPORT default kernel 5-tuple hash
  - STEP178 docs → tableau caps par routing×protocole (simple)
- **Integration quiche SCID hook** : quiche 0.28 genere ses propres SCIDs
  via `Connection::new_scid_len()`. Options :
  1. Vendor patch hookant `new_scid_generator` → decision pour step 175.
  2. Intercepter NEW_CONNECTION_ID emission → fragile.
  Decision differee a step 175 (QUIC client).
- **Cap inclusif** : `shard_count <= 16384`. Max `shard_id = 16383 = 0x3FFF`
  exactement 14 bits.
- **`PacketBufPool<'p,'b,S,SS>`** est une façade qui encode l’identité du pool dans ses types. Deux modes sont prévus.
  - **Per-shard (ReusePortCbpf)** : pool propre au shard, single-owner via
    `with_brand` closure capture. Le brand HRTB `'b` empêche cross-pool
    injection au compile-time.
  - **Shared (DcidDispatch)** : pool listener-level partagé. Le dispatcher
    possède le pool ; les shards reçoivent une référence non-mut
    `&'p PacketBufPool<'p,'b,S,SS>` via channel post-bootstrap. Les shards
    release cross-thread via Drop blanket de leurs `Slot<'p,'b,Borrowed>`
    locaux (`return_slot` Treiber LIFO atomique CAS-based).
- **Dependances Cargo** : `getrandom = "0.2"` uniquement (ajout). Pas de
  siphasher, arc-swap, crossbeam-channel en v1.
- **Benchmarks attendus R3.7** (a valider bench CI apres impl) :
  - **ReusePortCbpf eBPF routing hot path** :
    - Non-Initial : `parse DCID[1..3]` (~4 ns) + `& shard_mask` (~1 ns) +
      `bpf_sk_select_reuseport` (~5 ns) = **~10 ns/paquet**
    - Initial : `ctx->hash & shard_mask` (~2 ns) + select (~5 ns) = **~7 ns/paquet**
    - XDP (sans sk_select helper) : ~5-8 ns
  - **SCID generation userspace** : ~100 ns par CID (dominee par `getrandom`
    syscall pour 13 bytes random)
  - **Cap shards QUIC** : 16384 (vs 64 R0) = **256×**
  - **Memory BPF** :
    - `reuseport_sockets` : REUSEPORT_SOCKARRAY 16384 × 8 bytes = 128 KB
      (populated only up to shard_count, reste NULL)
    - Rust state : shard_mask `u16` = 2 bytes. Negligeable.
  - **Zero overhead par connexion** (pas de key, counter, map lookup).
  - **Net R3.7 vs R0 ad-hoc byte0=shard_id** : ~5 ns de plus pour le BPF
    helper `bpf_sk_select_reuseport`. Gain : interop QUIC-LB + cap 256×.
- **Securite R3.7** :
  - Forgery probability : 2^104 (bytes 3-15 random = 13 bytes = 104 bits).
    Infaisable en pratique — attacker tombe sur shard aleatoire, CID
    inconnu → stateless reset (1 paquet de reponse, pas d'amplification).
  - Pas de key/rotation/tag en v1. Features deferrees a une future step (numero TBD) si besoin.
  - DDoS mitigation : per-IP rate limit userspace (§172.11). BPF DDoS
    filter deferred a une future step (numero TBD).

---

## Première intégration proposée

UDP servirait de première intégration de bout en bout de la façade `Io`. `UdpHandler` implémenterait `ProtocolHandler` et alimenterait `Io::poll()` et `Io::next_event()`.
