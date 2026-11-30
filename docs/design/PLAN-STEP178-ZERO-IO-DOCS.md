# Proposition de documentation de l’API ZeroIO

> Ce plan décrit les guides, exemples et vérifications à produire à mesure que la façade `Io` et les protocoles seront implémentés. Les capacités mentionnées correspondent aux objectifs de la feuille de route.

## Périmètre

Le plan couvre le crate `zero-io` et le pont asynchrone `zero-io-async` envisagé. Les guides sont prévus pour UDP, TCP, QUIC, WebTransport, HTTP, WebSocket, DNS et TLS à mesure que les implémentations correspondantes seront disponibles. Les crates de haut niveau `zero-rest` et `zero-smtp` auraient leur propre documentation.

---

## Structure de la documentation

```
zero-io/
├── README.md                    # Vue d'ensemble, trois zeros, quick start, benchmarks
├── CHANGELOG.md                 # Historique des versions
├── docs/
│   ├── getting-started.md       # Tutoriel 5 minutes, installation → echo UDP → echo QUIC
│   ├── architecture.md          # 4 couches, engine, data flow, threading model
│   ├── zero-copy.md             # Event<'poll> lifetimes, SendBuffer, pool slots, diagrams
│   ├── event-loop.md            # poll() cycle, event resolution, guard lifecycle
│   ├── protocols/
│   │   ├── udp.md               # Guide UDP complet : bind, send, recv, multi-endpoint
│   │   ├── quic.md              # QUIC server+client, streams, datagrams, TLS, migration
│   │   ├── webtransport.md      # WT server+client, sessions, H3, browser compat
│   │   ├── tcp.md               # TCP listen/connect, stream_write (TCP push model — recv via StreamFrame events), flow control
│   │   ├── http.md              # HTTP/1.1+2, httparse, vendor h2 HPACK+frame, body streaming
│   │   └── websocket.md         # WebSocket server+client, upgrade via httparse, framing
│   ├── configuration.md         # TOUS les champs Config documentes, tuning guide
│   ├── pool-system.md           # PayloadPool, pool_facade::PacketBufPool<'p,'b,S,SS> brand-generic, Slot<'p,'b,S> typestate (Reserved/Committed/InFlight/Completed/Borrowed/SharedRead), sizing // §172a.5.8 propagation
│   ├── tls.md                   # TlsServerConfig/TlsClientConfig, cert setup, ALPN, CA roots
│   ├── error-handling.md        # Error types, recovery strategies, backpressure
│   ├── advanced/
│   │   ├── async-bridge.md      # OwnedSlot + IoHandle + as_fd — 3 tiers async zero-copy (IMPORTANT)
│   │   ├── custom-handlers.md   # Implementer ProtocolHandler, TxSink, custom protocols
│   │   ├── engine-direct.md     # Acces direct au shard engine, ShardResources, run_tick
│   │   ├── multi-shard.md       # Guide complet multi-shard (voir section 178.13 ci-dessous)
│   │   └── platform-notes.md   # Linux io_uring, macOS kqueue, Windows RIO — PERFORMANCE MATRIX
│   ├── migration/
│   │   ├── from-tokio.md        # Equivalences tokio → zero-io, async → sync patterns
│   │   ├── from-mio.md          # Equivalences mio → zero-io, Token → EndpointId
│   │   └── from-quinn.md        # Equivalences quinn → zero-io, QUIC API mapping
│   ├── msrv.md                  # Politique MSRV (N-2 stable Rust)
│   ├── semver.md                # Politique versioning + stabilite API
│   ├── errors.md                # Catalogue d'erreurs complet avec solutions
│   ├── diagnostics.md           # Guide ZERO_IO_DEBUG + leak detector + tracing
│   ├── faq.md                   # Questions frequentes + reponses
│   ├── troubleshooting.md       # Problemes courants + solutions
│   └── benchmarks.md            # Resultats benchmarks, methodologie, comparaisons
├── examples/
│   ├── udp_echo.rs              # Echo UDP (~20 lignes)
│   ├── udp_multicast.rs         # UDP multicast send/recv
│   ├── quic_server.rs           # Serveur QUIC avec streams + datagrams
│   ├── quic_client.rs           # Client QUIC connecte au serveur
│   ├── quic_file_transfer.rs    # Transfert fichier via QUIC stream
│   ├── wt_client.rs             # Client WebTransport
│   ├── wt_server.rs             # Serveur WebTransport minimal
│   ├── multi_protocol.rs        # UDP + QUIC sur le meme event loop
│   ├── tcp_echo.rs              # Echo TCP
│   ├── tcp_proxy.rs             # Proxy TCP simple (accept → connect → relay)
│   ├── http_server.rs           # Serveur HTTP basique (GET, POST)
│   ├── http_client.rs           # Client HTTP (GET, POST JSON)
│   ├── async_bridge.rs           # Shard thread + tokio workers via IoHandle (IMPORTANT)
│   ├── websocket_echo.rs        # Echo WebSocket
│   ├── send_buffer.rs           # Demonstration SendBuffer zero-copy
│   ├── config_tuning.rs         # Demonstration Config avancee (pool sizing, etc.)
│   ├── multi_shard_quic.rs      # 4-shard QUIC echo (ReusePortCbpf)
│   ├── multi_shard_dispatch.rs  # 4-shard avec DcidDispatch + DispatcherStats
│   ├── multi_shard_http.rs      # 4-shard HTTP server
│   └── graceful_shutdown.rs     # GOAWAY + drain + close sequence (DX 2026-04-15)
```

---

## Sous-etapes

### 178.1 — README.md

- [ ] Vue d'ensemble du projet (1 paragraphe)
- [ ] Les Trois Zeros : explication breve de chaque zero avec diagram
- [ ] **Performance par plateforme** (IMPORTANT — en evidence dans le README) :
  - Tableau Linux/macOS/Windows avec les capacites backend (zero-copy TX, registered bufs, SQPOLL, etc.)
  - Message clair : "zero-io atteint ses performances maximales sur Linux 5.19+ (io_uring). L'API est
    identique sur toutes les plateformes, mais les optimisations I/O kernel-specifiques (zero-copy TX,
    registered buffers, provided buffer ring, SQPOLL) ne sont disponibles que sur Linux."
  - Lien vers docs/advanced/platform-notes.md pour le detail
  - **Kernel minimum** (en evidence) : Linux >= 6.7, macOS >= 14 (Sonoma), Windows >= 10 1809.
    Rationale : Linux 6.7 requis par IORING_OP_FUTEX_WAIT (step 7.1b) et provided buffer ring.
    Pas de fallback pour kernels anciens — decision architecturale (amendment 2026-04-13).
- [ ] **Multi-shard cap table** (R3.7, en evidence dans la section perf) :
  | Protocole / backend | Cap shards | Contrainte |
  |---|---|---|
  | QUIC (ReusePortCbpf eBPF / DcidDispatch) | 16384 | Server_ID 14b utiles (QUIC-LB Plaintext) |
  | QUIC (AF-XDP XdpDcid) | 1024 | xsk_map BPF verifier |
  | UDP pur (sans QUIC meme cluster) | 65536 | SO_REUSEPORT kernel limit |
  | TCP kernel (io_uring + SO_REUSEPORT) | 65536 | SO_REUSEPORT kernel limit |
  | TCP F-Stack (AF-XDP) | 1024 | xsk_map BPF verifier |
  Remplace l'ancienne mention "max 64 shards partout" — caps par protocole×backend.
- [ ] **Async integration** : documenter le pattern IoHandle + shard thread + async worker.
  Montrer un exemple tokio + zero-io (shard I/O → channel → tokio handler → IoHandle response).
- [ ] Quick start : UDP echo en ~20 lignes de code
- [ ] Comparaison vs mio/tokio/quinn (tableau simplicite + performance)
- [ ] Feature flags : quels protocoles sont actives par defaut
- [ ] License, contributing, links

### 178.2 — Getting started guide

- [ ] Installation (Cargo.toml)
- [ ] Premier programme : UDP echo pas a pas
- [ ] Deuxieme programme : QUIC client-server
- [ ] Concepts cles : Io, Event, SendBuffer, poll loop
- [ ] Gestion des erreurs

### 178.3 — Architecture guide (avec diagrammes ASCII)

- [ ] Diagram des 4 couches :
```
┌─────────────────────────────────────────────────────┐
│  Layer 1: Public API                                 │
│  Io, Event<'poll>, SendBuffer, Config               │
│  udp_bind, quic_listen, quic_connect, tcp_listen    │
├─────────────────────────────────────────────────────┤
│  Layer 2: Protocol Handlers                          │
│  UdpHandler, QuicHandler, TcpHandler, HttpHandler   │
│  (impl ProtocolHandler)                              │
├─────────────────────────────────────────────────────┤
│  Layer 3: Shard Engine                               │
│  ShardResources, run_tick(), TxSink, StreamSink     │
│  TimerWheel, DirtyQueue, IoEvent                    │
├─────────────────────────────────────────────────────┤
│  Layer 4: I/O Backends                               │
│  Linux: UringCore + UringUdp + UringTcp             │
│  macOS: KqueueCore + KqueueUdp + KqueueTcp          │
│  Windows: RioCore + RioUdp + RioTcp                  │
└─────────────────────────────────────────────────────┘
```

- [ ] Diagram data flow zero-copy :
```
RX: NIC → DMA → kernel buffer → io_uring CQE → pool slot → Event.data (&[u8])
    ~~~~ 0 copy from pool slot to user ~~~~
    
TX: user → SendBuffer (= pool slot) → io_uring SQE → kernel → DMA → NIC
    ~~~~ 0 copy from user write to kernel send ~~~~
```

- [ ] Diagram event loop cycle :
```
poll() ──→ release guards ──→ I/O wait ──→ drain CQEs ──→ route packets
  │         (prev cycle)     (io_uring)   (completions)   (handlers)
  │
  └─→ process_dirty ──→ drain events ──→ flush TX ──→ fire timers
       (state machines)  (IoEvent buf)   (TxSink)     (TimerWheel)
```

- [ ] Pool system : PayloadPool, `pool_facade::PacketBufPool<'p,'b,S,SS>` brand-generic facade, slot lifecycle (`Slot<'p,'b,S>` typestate 6 states : Reserved/Committed/InFlight/Completed/Borrowed/SharedRead), generation tracking, brand-lifetime + `with_brand` HRTB closure pattern + `share_into<N>` GRO fanout primitive (§172a.5.5)
- [ ] Threading model : single-threaded shard, no async, optional multi-shard
- [ ] Feature gate matrix : quelles features activent quels protocoles
- [ ] **BPF module layout** (R3.7 minimal) :
```
src/base/bpf/
├── qlb_route.bpf.c       # sk_reuseport routing (step 173 R3.7) — kernel built-in
│                         #   4-tuple hash pour Initials + ServerID direct pour
│                         #   Handshake/1-RTT. 1 BPF map (reuseport_sockets).
└── (xdp_steer programs — step 174b AF_XDP, parite logique testee vs qlb_route)
```
  Documenter le hachage noyau des paquets initiaux, le routage par identifiant serveur pour le handshake et 1-RTT, et la parité logique entre XDP et `SK_REUSEPORT`.

### 178.4 — Zero-copy guide

- [ ] `Event<'poll>` : comment le lifetime scoping fonctionne
- [ ] `SendBuffer` : comment ecrire directement dans un pool slot
- [ ] Quand les donnees sont-elles copiees (et quand non)
- [ ] Diagram du data flow avec annotations "0 copy" / "1 copy"
- [ ] FAQ : "puis-je garder data apres poll?" → non, to_vec() si besoin

### 178.4b — Cross-platform parity policy

zero-io vise 3 plateformes mais avec des **niveaux de support et de
maturite different**. Documenter explicitement evite que "zero-io is
cross-platform" devienne une promesse implicite mal calibree.

| Tier | Plateforme | Backends | Statut features | CI |
|------|-----------|----------|-----------------|------|
| 1 | Linux 6.7+ | `io_uring`, AF_XDP optionnel | Couverture complète visée | Obligatoire |
| 2 | macOS 14+ | kqueue (PLAN-QUICHE-NETWORK-SHARD §8) | parity-target | obligatoire mais non-gating jusqu'a tier promotion |
| 3 | Windows 10 1809+ | RIO + IOCP (PLAN-QUICHE-NETWORK-SHARD §9) | parity-target | obligatoire mais non-gating |

- **Tier 1 (Linux)** est le seul ou les guarantees "Zero IO" (zero
  alloc / zero lock / zero copy) sont mesurees sur le hot path et CI-gated
  via les tests `zero_alloc_proof` et bench equivalents.
- **Tier 2 / 3** beneficient de la meme API et des memes types publics,
  mais (a) AF_XDP / F-Stack ne sont pas portables, (b) les fonctions
  Linux-only (`multicast_join` SSM, `cert_hot_reload` kTLS, `splice`)
  retournent `IoError::NotSupportedOnPlatform { platform }` plutot que
  de paniquer.
- **Promotion Tier 2 → Tier 1** se fait quand les benchs cross-platform
  sont a +/- 30% du Tier 1 sur les protocoles couverts ET la matrice CI
  est verte 30 jours consecutifs.
- **Cargo features Linux-only** sont nommees explicitement
  (`linux-af-xdp`, `linux-kTLS`, `linux-splice`) et `compile_error!`
  hors target Linux.

- [ ] Section dans `docs/architecture.md` : "Platform support tiers"
- [ ] Cross-ref dans `README.md` (badge "Tier 1: Linux. Tier 2: macOS, Windows.")
- [ ] Chaque protocole guide (178.5) liste features cross-platform vs
  Linux-only vs platform-specific dans une table en haut de page

### 178.4c — Low-overhead recipe (alternative a axum)

> Pour les utilisateurs qui veulent les chiffres "zero-io headline" sans
> payer la taxe `HeaderMap` axum (640 B/req, voir step 181).

- [ ] Section dans `docs/getting-started.md` : "Choosing a router"
- [ ] Trois chemins documentes :
  1. `run_sync` + match-arm-routing → 0 alloc, exemple ~30 LOC
  2. `run_tower` + matchit::Router → 64 B alloc, exemple ~50 LOC
  3. `zero_io_axum::serve` → ~640 B alloc, drop-in axum compat
- [ ] Tableau decision (recopie de step 181) avec recommandations explicites
- [ ] FAQ : "I want axum middleware but not its alloc cost" → use
  `tower-http-compat` feature OR write zero-io native middleware
  (CORS, auth, tracing, compression) — examples linkes

### 178.5 — Protocol guides (6 fichiers — amendment 2026-04-14)

- [ ] UDP guide : bind, send, recv, multi-endpoint
- [ ] QUIC guide : listen, connect, streams, datagrams, TLS config, connection migration, 0-RTT,
  format SCID QUIC-LB Plaintext minimal R3.7 (16 bytes : `byte 0 reserved | bytes 1-2 ServerID BE 14b | bytes 3-15 random 13B`, 2^104 forgery resistance, conformite draft-20),
  interop avec LB externes (F5 / HAProxy / nginx-quic). Pas de Config Rotation / SipHash tag / DDoS filter en v1 (deferres a step futur).
- [ ] WebTransport guide : wt_connect, sessions, datagrams, streams, WtConnectConfig
- [ ] TCP guide : listen, connect, stream_write (TCP push model — recv via StreamFrame events), flow control
- [ ] HTTP guide : ResponseBuilder (scatter-gather body/body_file/body_buffer), HttpPool (connection pool),
  OutputFilter (compression zstd/gzip, chunked), kTLS (zero-copy HTTPS file serving),
  OpenFileCache (fd+mmap cache), directio (O_DIRECT page cache protection),
  CacheStore (proxy cache — lookup/store/purge, stale-while-revalidate, cache lock),
  HTTP/2 (h2spec, rapid reset, HPACK), HTTP/1.1 pipelining, multishot accept, TCP_DEFER_ACCEPT
- [ ] WebSocket guide : ws_listen, ws_connect, ws_send, framing, upgrade handshake,
  Ping/Pong auto, fragmentation, kTLS pour wss://

### 178.6 — Event loop guide

- [ ] Cycle poll() detaille : chaque phase avec explication
- [ ] Guard lifecycle : quand les &[u8] deviennent invalides
- [ ] Que faire si on veut garder les donnees → `data.to_vec()` explicit copy
- [ ] Nested poll() : interdit, explique pourquoi
- [ ] Timeout strategies : quand utiliser 0ms, 100ms, Duration::MAX

#### 178.6b — Event<'poll> lifetime patterns guide (amendment 2026-04-14 — audit recommendation)

> **Motivation (audit 2026-04-14) :** la compile-fail test suite (step 173.4b) fournit
> la verification automatisee. Ce guide transforme ces tests en documentation utilisable.
> Chaque pattern invalide est explique avec le message d'erreur du compilateur et la
> solution recommandee. C'est ce qui fait la difference entre "clever API" et "usable API".

**Structure de la section dans docs/event-loop.md :**

```markdown
## Event<'poll> — Lifetime Patterns

### Rule: Events die at the next poll()

Every `Event<'poll>` borrows `&mut Io`. The borrow ends when you call
`io.poll()` again. The compiler enforces this — you cannot store events
or their data references across poll cycles.

### Pattern: Process immediately (recommended)
✅ Valid — process the event before the next poll()
[code example from event_immediate_use_ok.rs]

### Anti-pattern: Store event across poll
❌ Won't compile — the borrow checker catches this
[code example from event_stored_across_poll.rs]
[compiler error message]
Fix: process the event immediately, or use detach_event_data().

### Anti-pattern: Store &[u8] in a struct
❌ Won't compile — the reference is tied to the poll cycle
[code example from event_data_stored_in_struct.rs]
[compiler error message]
Fix: call data.to_vec() (1 copy) or use detach_event_data() (0 copies).

### Pattern: Zero-copy cross-thread via OwnedSlot
✅ Valid — OwnedSlot is Send + Sync, survives past poll()
[code example from owned_slot_correct_usage.rs]

### Anti-pattern: Send Event to a thread
❌ Won't compile — Event<'poll> is not Send
[code example from event_sent_to_thread.rs]
[compiler error message]
Fix: use detach_event_data() to get an OwnedSlot, which IS Send.

### Decision tree
Need to keep data past poll()?
  └→ No → use Event<'poll> directly (0 copies)
  └→ Yes → Same thread?
       └→ Yes → data.to_vec() (1 copy, simplest)
       └→ No → io.detach_event_data() → OwnedSlot (0 copies, Send)
```

- [ ] Rediger la section "Event<'poll> — Lifetime Patterns" dans docs/event-loop.md
- [ ] Inclure le message d'erreur rustc pour chaque anti-pattern (extrait de trybuild .stderr)
- [ ] Inclure le decision tree (copie vs detach vs immediate)
- [ ] Cross-reference avec la compile-fail test suite (step 173.4b)
- [ ] Cross-reference avec docs/advanced/async-bridge.md pour le pattern OwnedSlot + IoHandle

### 178.7 — Pool system guide

- [ ] PayloadPool vs `pool_facade::PacketBufPool<'p,'b,S,SS>` : differences et usages (brand-generic, single-owner typestate post-§172a.5.6a-3c) // §172a.5.8 propagation
- [ ] Slot lifecycle diagram : free → reserved → committed → read → released → free
- [ ] Sizing guide : combien de slots pour N connexions a M pps
- [ ] Pool exhaustion : que se passe-t-il, comment diagnostiquer, comment tuner
- [ ] Huge pages : quand et comment activer (Linux, macOS)

### 178.8 — TLS guide

- [ ] TlsConfig server : generer cert, self-signed pour dev, Let's Encrypt pour prod
- [ ] TlsConfig client : CA roots systeme, custom CA, insecure mode dev
- [ ] ALPN : comment choisir c1 vs h3, ce que ca change
- [ ] Mutual TLS : comment configurer (si supporte)
- [ ] Troubleshooting : erreurs TLS courantes et solutions

### 178.9 — Error handling guide

- [ ] Types d'erreurs : io::Error, TransportError, RestError
- [ ] Recovery strategies : reconnexion auto, backoff, failover
- [ ] Backpressure : pool exhaustion, send queue full, que faire
- [ ] Graceful shutdown : comment fermer proprement toutes les connexions

### 178.10 — Configuration guide (docs/configuration.md)

Ce guide est le document de reference pour les 60+ parametres configurables.
Organise par couche (global → endpoint → connexion → stream).
Voir PLAN-STEP173b-ZERO-IO-CONFIG.md pour le design.

- [ ] **Simple vs avancee :** documenter le pattern `method()` + `method_with()` :
  ```rust
  // Simple — 1-3 args, tous defaults
  io.udp_bind("0.0.0.0:8080")?;
  io.quic_listen("0.0.0.0:4433", cert, key)?;
  io.tcp_listen("0.0.0.0:80")?;
  
  // Avance — builder quand on veut tuner
  io.udp_bind_with(UdpEndpointConfig::new("...").send_buffer(4_000_000))?;
  io.quic_listen_with(QuicListenConfig::from_pem("...").congestion(Bbr2))?;
  ```
- [ ] **Global Config** : table complete de Config + UringConfig avec defaut/min/max/effet
- [ ] **UDP config** : table UdpEndpointConfig (SO_SNDBUF, SO_RCVBUF, GSO, GRO, ZC, bind_device, fwmark)
- [ ] **QUIC config** : table QuicListenConfig + QuicConnectConfig (idle_timeout, max_streams,
  flow control, congestion, keepalive, datagrams, H3, WT)
- [ ] **TCP config** : table TcpListenConfig + TcpConnectConfig (nodelay, keepalive, backlog,
  fastopen, user_timeout, per-conn buffer size)
- [ ] **HTTP config** : table HttpListenConfig (max_headers, body_inline_threshold, H2 SETTINGS,
  rst_stream_threshold, mmap_threshold, directio_threshold, directio_buf_size,
  open_file_cache_capacity, splice_pipe_size, ktls_rx) — amendment 2026-04-14
- [ ] **HTTP client config** : HttpConnectConfig, HttpPoolConfig (max_idle, max_connections,
  idle_timeout_ms, h2_preferred) — amendment 2026-04-14
- [ ] **HTTP cache config** : CacheConfig (dir, max_size, max_entries, default_ttl_ms,
  min_uses, stale_while_revalidate, cache_lock, cache_lock_timeout_ms) — amendment 2026-04-14
- [ ] **Compression config** : compression_threshold global (Config), per-connection
  (Io::set_compression_threshold), per-protocol overrides via user-provided TOML — amendment 2026-04-14
- [ ] **TLS config** : TlsServerConfig + TlsClientConfig (cert setup, CA roots, ALPN, verify)
  + kTLS offload (feature tls-ktls, Linux, key extraction, KeyUpdate limitation)
- [ ] **Stream priority** : StreamPriority (urgency, incremental, RFC 9218)
- [ ] **Escape hatch** : raw_sockopt(level, name, value) pour options non-typees
- [ ] **Pool pressure** : pool_pressure_threshold, PoolPressure event, pool_stats()
- [ ] Pool sizing calculator : formule pour N connexions × M pps × K bytes/pkt
- [ ] CPU affinity : comment configurer pour multi-shard, NUMA awareness
- [ ] Advanced custom handler : guide pas a pas pour implementer ProtocolHandler
- [ ] Advanced engine direct : quand et comment utiliser ShardResources, run_tick
- [ ] Advanced multi-shard : **voir 178.13** (section dediee ci-dessous)
- [ ] **ClusterConfig champs R3.7** :
  - `expected_protocols` : declarer upfront QUIC/UDP/TCP/HTTP/WS/WT — DOIT etre mis a true pour chaque protocole avant `IoCluster::new()`, sinon `quic_listen` / `udp_bind` / `tcp_listen` echouent fail-fast (only new R3.7 field — `hmac_key_rotation` / `grace_period` / `cid_format` / `ddos_filter` were explicitly removed in R3.7)
- [ ] Platform notes : Linux io_uring features (>= 6.7), macOS kqueue (>= 14), Windows RIO (>= 10 1809)
- [ ] Kernel minimum requis documente en evidence (README + platform-notes) avec rationale
- [ ] Migration from tokio : async → sync patterns, TcpStream → Io, equivalences
- [ ] Migration from mio : Token → EndpointId, Registry → Io, equivalences
- [ ] Migration from quinn : Endpoint → Io, Connection → ConnId, equivalences

### 178.11 — FAQ + Troubleshooting

- [ ] FAQ : 20+ questions frequentes avec reponses
  - "Puis-je utiliser zero-io avec tokio?" → oui, via AsyncFd bridge
  - "Pourquoi pas async?" → philosophie, overhead, ref docs/architecture.md
  - "Comment envoyer > 1500 bytes?" → QUIC streams, TCP, pas datagrams
  - "Combien de connexions simultanees?" → Config.max_connections, default 1024
  - "Est-ce que ca marche sur macOS/Windows?" → oui avec kqueue/RIO backends
  - "Pourquoi QUIC-LB Plaintext minimal ?" → conformite draft-20, perf (calcul stateless), interop avec LB externes ; 13 bytes random suffisent (2^104 forgery infaisable) sans SipHash tag custom (R3.7)
  - "Au-dela de 16384 shards ?" → multi-processus + L4 LB en amont (HAProxy / Envoy en mode TCP/UDP, plus zero-io derriere) (R3.7)
  - etc.
- [ ] Troubleshooting : 10+ problemes courants
  - "poll() bloque indefiniment" → verifier timeout, verifier arm_recv
  - "next_event() retourne toujours None" → verifier que poll() est appele
  - "SendBuffer trop petit" → augmenter Config.pool_slot_size
  - "Pool exhausted" → augmenter Config.pool_slot_count
  - etc.

### 178.12 — Benchmarks document

- [ ] Methodologie : machine specs, kernel version, test scenarios
- [ ] Resultats UDP : pps vs sendmsg/recvmsg bruts
- [ ] Resultats QUIC : comparaison vs quinn, s2n-quic
- [ ] Resultats HTTP : comparaison vs **nginx**, hyper, actix-web (amendment 2026-04-14)
  - Benchmark "Hello World" HTTP/1.1 : overhead baseline (req/sec)
  - Benchmark 1KB JSON response : typical API workload
  - Benchmark 1MB file download (cleartext + HTTPS/kTLS) : static file serving
  - Benchmark reverse proxy relay : splice throughput
  - Benchmark latency p50/p99 under load
  - nginx est la reference principale — les Rust frameworks sont secondaires
- [ ] Resultats REST : comparaison vs axum, actix-web
- [ ] allocs/tick : resultat counting allocator
- [ ] memcpy/pkt : resultat zero-copy mesure
- [ ] Resultats multi-shard : scaling 1→2→4→8 shards (pps, latency p50/p99)
- [ ] ReusePortCbpf vs DcidDispatch : comparaison latence, throughput, CPU usage
- [ ] PerShardSocket vs SharedSocket : TX contention a 1M/5M/10M pps

#### 178.12b — Public benchmark methodology & CI link (amendment 2026-04-14 — audit recommendation)

> **Motivation (audit 2026-04-14) :** les performances revendiquees ("zero alloc",
> "zero copy", "2-4x faster than Quinn") doivent etre des faits publics, pas des
> affirmations. Ce supplement documente les resultats du benchmark CI gate (step 172.9b)
> et les rend accessibles dans la documentation publique.

**Ajouts au benchmarks.md :**

- [ ] **Lien CI** : pointer vers le workflow CI `bench-regression` (step 172.9b).
  "Ces chiffres sont verifies automatiquement a chaque commit. Une regression > 15-20%
  (selon le scenario — voir step 172.9b pour les seuils par benchmark) bloque le merge."

- [ ] **Machine de reference** : documenter le hardware exact (CPU model, RAM, NIC,
  kernel version, io_uring version, quiche version). Les benchmarks ne sont reproductibles
  que si les conditions sont connues.

- [ ] **Tableau comparatif public** (les chiffres remplaceront les "~" apres step 172.9) :

  | Scenario | Zero I/O | Quinn 0.11 | tokio UDP | Raw io_uring |
  |----------|----------|------------|-----------|--------------|
  | UDP echo 1200B (pps, single core) | ~X | N/A | ~Y | ~Z |
  | QUIC dgram echo (ns/roundtrip) | ~X | ~Y | N/A | N/A |
  | QUIC stream 1MB (MB/s) | ~X | ~Y | N/A | N/A |
  | allocs/100 ticks (QUIC established) | **0** | ~Z | N/A | 0 |
  | memcpy/pkt TX | **0** | ~2-3 | 1 | 0 |
  | Memory per 1K conns (KB) | ~X | ~Y | N/A | N/A |

  "Run `cargo bench -p zero-io` to reproduce. Machine specs: see Methodology."

- [ ] **Reproductibilite** : documenter la commande exacte pour reproduire chaque benchmark.
  Inclure les variables d'environnement, sysctl, et kernel config relevants.

- [ ] **GRO impact** : documenter le gain GRO (step 174.8) dans les resultats UDP.
  Tableau avant/apres GRO a 200K pps.

### 178.13 — Multi-shard guide (docs/advanced/multi-shard.md)

Ce guide est le document de reference pour le multi-shard. Il couvre les deux
strategies tier-1 (ReusePortCbpf, DcidDispatch) avec exemples complets,
diagrammes, decision tree, et tuning. Voir PLAN-STEP173 "Forward design:
Multi-shard" pour le design interne.

**Structure du guide :**

- [ ] **Introduction : pourquoi multi-shard**
  - Quand utiliser Io (single-shard) vs IoCluster (multi-shard)
  - Regle simple : si 1 core n'est pas sature, rester single-shard
  - Diagramme : single-shard throughput ceiling vs multi-shard scaling
  
- [ ] **Quick start : 4-shard QUIC server en ~15 lignes**
  ```rust
  let cluster = IoCluster::new(ClusterConfig {
      shard_count: 4,
      ..Default::default()  // ReusePortCbpf, cpu_affinity: true
  })?;
  cluster.quic_listen("0.0.0.0:4433", cert, key)?;
  let handles: Vec<_> = cluster.into_shards()
      .map(|mut s| std::thread::spawn(move || {
          loop {
              s.poll(Duration::from_millis(100)).unwrap();
              while let Some(ev) = s.next_event() { /* ... */ }
          }
      })).collect();
  ```

- [ ] **Decision tree : quelle strategie choisir**
  ```
  Besoin de central rate limiting / DDoS filtering ?
    Oui → DcidDispatch
    Non → Besoin de routing adaptatif (load-aware Initials) ?
      Oui → DcidDispatch
      Non → ReusePortCbpf (defaut, recommande)
  ```

- [ ] **ReusePortCbpf — guide detaille**
  - Comment ca marche : SO_REUSEPORT + CBPF filter, chaque shard a son socket
  - Diagramme ASCII : kernel BPF → shard socket → shard io_uring → poll()
  - Le programme CBPF (9 instructions) explique instruction par instruction
  - QUIC header format (Short vs Long, bit 7, DCID position)
  - SCID byte 0 = shard_id : pourquoi, comment generate_scid fonctionne
  - Connection migration : DCID inchange → meme shard automatiquement
  - Initial packet routing : distribution aleatoire, pourquoi c'est OK
  - Limites : shard_count doit etre power-of-2, cap selon protocole×backend (voir cap table §178.1 — 16384 pour QUIC ReusePortCbpf via QUIC-LB Plaintext Server_ID 14b)
  - Troubleshooting : CBPF attachment failure → auto-fallback DcidDispatch

- [ ] **DcidDispatch — guide detaille**
  - Comment ca marche : 1 thread dispatcher, pbuf ring partage, SPSC rings
  - Diagramme ASCII complet (du plan step 173)
  - Zero-copy flow : kernel → pbuf slot → handle transfer → shard reads → release
  - Dispatcher capacity : ~25 Mpps, utilization metric
  - Shared pbuf ring sizing formula : `peak_pps × max_busy_ms / 1000`
  - NUMA considerations : MAP_INTERLEAVE pour serveurs 2+ socket
  - TX path : chaque shard envoie via shared fd (ou PerShardSocket si >5M pps)
  - PerShardSocket : quand l'activer, comment SO_REUSEPORT + CBPF steering marche
  - Shutdown protocol : SENTINEL, drain, GOAWAY, join
  - Troubleshooting : dispatcher saturation, pbuf ring exhaustion, SPSC ring drops

- [ ] **ClusterConfig reference : tous les champs** (R3.7 actualise — minimal post-simplification)
  | Champ | Type | Defaut | Description |
  |-------|------|--------|-------------|
  | `shard_count` | usize | num_cpus | Nombre de shards (power of 2, cap par protocole×backend — voir §178.1) |
  | `routing` | RoutingStrategy | ReusePortCbpf | Strategie de routing (ReusePortCbpf / DcidDispatch / XdpDcid) |
  | `base_config` | Config | Default | Config heritee par chaque shard |
  | `cpu_affinity` | bool | true | Pin shards to cores |
  | `dispatcher_cpu` | Option<usize> | None | CPU pour dispatcher (DcidDispatch) |
  | `pbuf_ring_slots` | usize | 4096 | Slots pbuf ring (DcidDispatch) |
  | `dispatcher_ring_capacity` | usize | 4096 | SPSC ring capacity (DcidDispatch) |
  | `tx_strategy` | TxStrategy | SharedSocket | SharedSocket ou PerShardSocket |
  | `expected_protocols` | ExpectedProtocols | empty (all false) | Declarer upfront QUIC/UDP/TCP/HTTP/WS/WT — fail-fast si listen sur protocole non declare. **Seul nouveau champ R3.7.** |

  > R3.7 simplification : `hmac_key_rotation`, `grace_period`, `cid_format`, `ddos_filter`
  > explicitement supprimes (cf. plan 173 R3.7 ligne 54). Features deferred a un step
  > futur (numero TBD — les anciennes refs `step 183/184` sont obsoletes, ces numeros
  > sont occupes par STARTTLS et SMTP).

- [ ] **CPU affinity et NUMA**
  - Comment le pinning fonctionne : pthread_setaffinity_np apres thread spawn
  - First-touch allocation : le shard alloue ses pools APRES le pin
  - Diagramme NUMA : quels composants sont locaux, lesquels sont partages
  - Quand desactiver le pinning (VMs, containers avec cpuset)

- [ ] **Monitoring et metriques**
  - DispatcherStats : packets_routed, dropped_dispatch, per_shard[], busy_ns/total_ns
  - Per-shard pool_stats() : disponibilite des pools
  - pool_pressure() : detection de saturation
  - Comment exposer les metriques via HTTP monitoring endpoint

- [ ] **Comparaison des strategies (table)**
  Table complete de 10+ dimensions (thread, memoire, latence, TX, NUMA,
  rate limiting, metrics, kernel, privileges, use case)

- [ ] **Migration single-shard → multi-shard**
  - Etape 1 : remplacer `Io::new()` par `IoCluster::new()`
  - Etape 2 : remplacer la boucle poll/next_event par N threads
  - Le code dans la boucle ne change PAS (meme API ShardIo = Io)
  - Piege : shared state entre shards → utiliser des structures per-shard
    ou Arc<> avec synchronisation explicite

- [ ] **FAQ multi-shard**
  - "Combien de shards ?" → num_cpus, ou mesurer le throughput single-shard
  - "Pourquoi power-of-2 ?" → shard_mask = shard_count - 1, bitwise AND
  - "Les connexions migrent entre shards ?" → non, DCID = shard affinity
  - "Un shard est surcharge, les autres idle ?" → monitorer per_shard[], considerer DcidDispatch load-aware
  - "Ca marche avec tokio ?" → oui, chaque shard thread est independant, le code applicatif peut spawn tokio tasks
  - "Multi-shard + multi-machine ?" → au-dela du scope de zero-io, utiliser un load balancer L4 (HAProxy, Envoy)

### 178.14 — Exemples multi-shard

- [ ] `multi_shard_quic.rs` : 4-shard QUIC server, echo datagram
  - Cree un IoCluster avec ReusePortCbpf
  - Spawn 4 threads, chacun poll + echo
  - ~25 lignes, le plus simple possible
  
- [ ] `multi_shard_dispatch.rs` : meme mais avec DcidDispatch
  - Montre la difference de config (1 ligne change)
  - Montre DispatcherStats apres 10 secondes

- [ ] `multi_shard_http.rs` : 4-shard HTTP server
  - Chaque shard sert les memes routes
  - Demonstre que le code applicatif est identique au single-shard

### 178.15 — Exemples (19 fichiers — amendment 2026-04-14)

Chaque exemple doit :
- Compiler (`cargo build --examples`)
- Etre executable (`cargo run --example udp_echo`)
- Etre court (< 50 lignes sauf quic_server, http_server)
- Avoir des commentaires explicatifs

- [ ] `udp_echo.rs` : ~20 lignes, le plus simple possible
- [ ] `udp_multicast.rs` : UDP multicast send/recv (`multicast_join` SSM Linux-only)
- [ ] `quic_server.rs` : serveur QUIC avec stream echo
- [ ] `quic_client.rs` : client QUIC connecte au serveur
- [ ] `quic_file_transfer.rs` : transfert fichier via QUIC stream
- [ ] `wt_client.rs` : client WebTransport
- [ ] `multi_protocol.rs` : UDP + QUIC dans le meme event loop
- [ ] `tcp_echo.rs` : echo TCP
- [ ] `send_buffer.rs` : demonstration zero-copy avec SendBuffer
- [ ] `async_bridge.rs` : shard thread + tokio workers via OwnedSlot + IoHandle (IMPORTANT —
  montre detach_event_data, as_fd/AsyncFd, IoHandle::send_buffer pour les 3 tiers async)
- [ ] `http_server.rs` : serveur HTTP avec ResponseBuilder (GET, POST, body_file)
- [ ] `http_client.rs` : client HTTP via HttpPool (GET, POST JSON, connection reuse)
- [ ] `websocket_echo.rs` : echo WebSocket (ws_listen + ws_send)
- [ ] `config_tuning.rs` : demonstration Config avancee (pool sizing, compression, io_uring)
- [ ] `wt_server.rs` : serveur WebTransport minimal (complement a wt_client.rs)
- [ ] `tcp_proxy.rs` : proxy TCP simple (accept → connect → relay via splice)
- [ ] `multi_shard_quic.rs` : 4-shard QUIC echo (ReusePortCbpf, ~25 lignes)
- [ ] `multi_shard_dispatch.rs` : 4-shard avec DcidDispatch + stats
- [ ] `multi_shard_http.rs` : 4-shard HTTP server
- [ ] `graceful_shutdown.rs` : demonstration complete shutdown sequence — GOAWAY on all connections,
  drain in-flight requests, wait for stream completion, close sockets, join threads.
  (amendment DX 2026-04-15 — graceful shutdown is the hardest pattern to implement correctly)

### 178.16 — Doc comments sur les types publics

> **Amendment DX 2026-04-15:** Add `#![deny(missing_docs)]` to `zero-io/src/lib.rs` as the first
> task of 178.16. This is the only mechanical guarantee that documentation coverage does not regress.
> All public types/methods must have doc comments before this gate passes.

- [ ] Add #![deny(missing_docs)] to zero-io/src/lib.rs

Chaque type et methode publique recoit un doc comment avec :
- Resume 1 ligne
- Propriete Zero IO satisfaite (si pertinent)
- Exemple d'utilisation (doc test compilable)
- Section Errors/Panics si applicable

Types concernes :
- `Io` : new, from_socket, poll, next_event, send_buffer, udp_bind, udp_send,
  quic_listen, quic_connect, wt_connect, tcp_listen, tcp_connect, send_datagram,
  stream_write, stream_read (QUIC-only — TCP uses push model via StreamFrame), open_bidi_stream, open_uni_stream, stream_shutdown,
  close, close_graceful, max_datagram_size, conn_stats, conn_count,
  peer_addr, local_addr, pool_pressure, pool_stats
- `Event<'poll>` : chaque variante
- `SendBuffer` : write, as_mut_slice, capacity, len
- `Config` : chaque champ
- `EndpointId`, `ConnId`, `StreamId`, `Protocol`, `Direction`
- `ConnStats` : rtt, cwnd, bytes_sent/recv, packets_sent/recv/lost, bytes_in_flight
- `TlsServerConfig` : from_pem, from_pem_files
- `TlsClientConfig` : new, with_ca, insecure, enable_early_data
- `IoCluster` : new, quic_listen, into_shards
- `ShardIo` : poll, next_event (meme API que Io)
- `ClusterConfig` : chaque champ, shard_count, routing, tx_strategy
- `RoutingStrategy` : chaque variante avec quand l'utiliser
- `TxStrategy` : SharedSocket vs PerShardSocket, quand switcher
- `DispatcherStats` : packets_routed, dropped_dispatch, utilization

### 178.17 — Doc tests

> **Amendment DX 2026-04-15:** Doc tests that call `Io::new()` will panic on todo!() stubs during
> intermediate steps (173-177). Strategy: use `# // no_run` on examples that require a running
> backend. Convert to runnable doc tests progressively as steps are implemented. Tag with
> `// FIXME(step-N): convert to runnable doc test when step N is implemented`.

- [ ] `cargo test --doc -p zero-io` compile et passe
- [ ] Chaque doc test est un vrai test, pas juste un `ignore`

### 178.18 — Developer Experience (amendment DX 2026-04-14)

> **Motivation :** la DX (developer experience) est ce qui fait la difference entre
> une lib "puissante que personne n'utilise" et une lib "adoptee massivement".
> Les developpeurs evaluent une lib en 5 minutes : le premier programme compile-t-il ?
> L'erreur quand ca casse est-elle comprehensible ? Les invariants sont-ils documentes ?

#### 178.18a — MSRV Policy (docs/msrv.md)

```markdown
# Minimum Supported Rust Version (MSRV)

zero-io follows a **N-2 MSRV policy**: we support the current stable Rust
release and the two preceding releases.

| zero-io version | MSRV | Rust features used |
|---|---|---|
| 0.1.x | 1.XX | `#[diagnostic::on_unimplemented]` (1.78+) |

## Why N-2?

- Keeps the proposed support window aligned with widely available Rust toolchains
- Covers CI runners (GitHub Actions, GitLab CI) without nightly pinning
- Allows using recent language features (diagnostic attributes, async-in-trait)
  without forcing bleeding-edge toolchains

## Testing

MSRV is verified in CI via `cargo +$MSRV check --all-features`.
If a PR breaks MSRV, the CI gate fails.

## Bumping MSRV

MSRV bumps are **minor version bumps** (e.g., 0.2.0, not 0.1.1).
They are announced in CHANGELOG.md and the PR title includes `[msrv]`.
```

- [ ] Rediger `docs/msrv.md` avec la politique N-2
- [ ] Ajouter `rust-version = "1.XX"` dans `zero-io/Cargo.toml`
- [ ] Ajouter CI step `cargo +$MSRV check --all-features`
- [ ] Documenter dans README.md (badge MSRV + lien vers docs/msrv.md)

#### 178.18b — Semver Policy (docs/semver.md)

```markdown
# Versioning & Stability

zero-io follows [Semantic Versioning 2.0](https://semver.org/).

## Pre-1.0 (current)

During 0.x development:
- **0.x.y → 0.x.(y+1)**: backwards-compatible bug fixes and additions
- **0.x → 0.(x+1)**: may contain breaking changes (documented in CHANGELOG)

## Post-1.0 (future)

After 1.0:
- Public API is stable. Breaking changes require a major version bump.
- Internal modules (`pub(crate)`) are not part of the public API.
- `#[doc(hidden)]` items are not part of the public API.

## What counts as the public API?

- All types, functions, and methods in `pub` modules without `#[doc(hidden)]`
- The `Event<'poll>` enum variants and their fields
- The `IoError` enum variants (new variants may be added in minor versions
  — use `_ =>` in match arms)
- Config struct fields (new fields may be added with `#[non_exhaustive]`)
- Feature flag names and their effects

## What does NOT count?

- `engine::` submodules (advanced, may change)
- Exact error messages (use error types, not string matching)
- Performance characteristics (optimizations may change behavior timing)
- Debug output format (may change without notice)
```

- [ ] Rediger `docs/semver.md`
- [ ] Ajouter `#[non_exhaustive]` sur `IoError`, `IoEvent`, `Config` (permet d'ajouter des variantes/champs)
- [ ] Documenter dans README.md

> **Amendment DX 2026-04-15:** Add `cargo-semver-checks` to CI pipeline. Automated detection of
> accidental semver breaks before they ship. CI step: `cargo semver-checks check-release`
> on every PR that modifies `zero-io/src/`. **Enable at 1.0** — during 0.x, breaking changes
> are expected per semver. Pre-1.0: run in advisory mode (warn, don't fail).

- [ ] Add cargo-semver-checks CI step for automated semver break detection

#### 178.18c — Error Catalog (docs/errors.md)

Reference complete de toutes les erreurs zero-io avec causes et solutions.

```markdown
# Error Catalog

Every error in zero-io is designed to be **actionable**: the message tells you
what happened, why, and what to do about it.

## Quick reference

| Error | Cause | Fix |
|---|---|---|
| `KernelTooOld` | Kernel doesn't support required features | Upgrade kernel to >= 6.7 (Linux) or >= 14 (macOS) |
| `MissingCapability` | Process lacks OS capability | `sudo` or `setcap cap_net_admin+ep ./app` |
| `PoolExhausted` | No pool slots available | Increase `pool_slot_count` or reduce in-flight `OwnedSlot`s |
| `InvalidConn` | Connection ID doesn't exist | Connection was closed or never existed |
| `TooManyConnections` | `max_connections` limit reached | Increase limit or close idle connections |
| `BindFailed` | Address in use or permission denied | Check port availability, use `SO_REUSEADDR` |
| `Tls` | Certificate or handshake error | Check cert validity: `openssl x509 -in cert.pem -text` |
| `FeatureNotEnabled` | Compile-time feature missing | Add feature to `Cargo.toml`: `zero-io = { features = ["..."] }` |
| `Config(PoolSlotTooSmall)` | `pool_slot_size < 1200` | Increase to >= 1200 (QUIC minimum) |
| `ProtocolDependency` | `quic_listen` / `udp_bind` / etc. called for protocol not declared in `expected_protocols` | Add the protocol to `ClusterConfig::expected_protocols` before `IoCluster::new()` (R3.7) |
| `TooManyShards { reason }` | `shard_count` exceeds cap for backend | Voir cap table §178.1 — 16384 max QUIC eBPF, 1024 max AF-XDP, 65536 max UDP/TCP-kernel (R3.7) |

## Detailed error descriptions

### KernelTooOld

**When:** `Io::new()` detects the kernel is below the minimum version.

**Message example:**
```
io_uring IORING_OP_FUTEX_WAIT requires Linux >= 6.7, but detected Linux 5.15.0
```

**Fix:** Upgrade your kernel. zero-io requires:
- Linux >= 6.7 (for io_uring futex support)
- macOS >= 14 Sonoma (for kqueue features)
- Windows >= 10 1809 (for RIO)

[... similar detail for each error ...]
```

- [ ] Rediger `docs/errors.md` avec toutes les variantes IoError
- [ ] Chaque erreur : message example, cause, fix, quand elle se produit
- [ ] Cross-reference avec les sections troubleshooting et configuration
- [ ] Ajouter un lien vers docs/errors.md dans le README

#### 178.18d — Diagnostic Guide (docs/diagnostics.md)

```markdown
# Diagnostics & Debugging

zero-io includes a built-in diagnostic mode that logs internal state
without requiring code changes.

## Quick start: ZERO_IO_DEBUG

```bash
# Basic diagnostics (poll phases, pool stats, events)
ZERO_IO_DEBUG=1 ./myapp

# Verbose (includes ring operations and timer wheel)
ZERO_IO_DEBUG=verbose ./myapp
```

## What you see

```
[zero-io] startup: kernel=6.9.2 io_uring=✓ pbuf_ring=✓ sqpoll=✓ sendmsg_zc=✓
[zero-io] poll: drain=12 route=12 flush=3 timers=0 elapsed_us=42
[zero-io] pool: packet_buf=240/256(93%) payload_small=4090/4096(99%)
[zero-io] event: UdpRecv endpoint=0 from=192.0.2.5:43210 len=1200
[zero-io] event: Connected conn=7 protocol=Quic peer=198.51.100.1:4433
```

## Programmatic control

```rust
let config = Config::default().debug(DebugConfig {
    enabled: true,
    trace_poll_phases: true,
    trace_pool_stats: true,
    trace_events: true,
    trace_rings: false,      // verbose: ring fill/drain
    trace_timers: false,     // verbose: timer insert/fire
    leak_detector: true,     // OwnedSlot leak warnings (debug builds)
    startup_report: true,    // kernel capability report
    ..Default::default()
});
let io = Io::new(config)?;
```

## Pool leak detector

In debug builds, zero-io tracks how many `OwnedSlot`s are in flight.
If the count exceeds `pool_slot_count / 2`, a warning is logged:

```
[zero-io] WARN: 130 OwnedSlots outstanding (threshold=128) — possible leak. Oldest detached 5200ms ago.
```

**Common causes:**
- Async worker not dropping OwnedSlots after processing
- Channel buffer growing without bound
- Deadlock preventing worker from consuming slots

**Fix:** Monitor `io.pool_stats()` and ensure OwnedSlots are dropped promptly.

## Startup capability report

When `startup_report` is enabled, `Io::new()` logs all detected capabilities:

```
[zero-io] startup: kernel=6.9.2 io_uring=✓ pbuf_ring=✓ sqpoll=✓ sendmsg_zc=✓ futex_wait=✓ gso=✓ gro=✓ zerocopy=✓
```

This helps diagnose why a feature isn't working — if a capability shows `✗`,
the corresponding optimization is automatically disabled.

## Integration with tracing

If the `tracing` feature is enabled, diagnostics are emitted as `tracing` events
(target: `zero_io`, level: `DEBUG`). This integrates with the tracing ecosystem:

```rust
tracing_subscriber::fmt()
    .with_target(true)
    .with_env_filter("zero_io=debug")
    .init();
```

Without `tracing`, diagnostics go to stderr via `eprintln!`.
```

- [ ] Rediger `docs/diagnostics.md`
- [ ] Documenter `ZERO_IO_DEBUG` env var avec exemples
- [ ] Documenter le format de sortie (chaque ligne explicable)
- [ ] Documenter le leak detector avec causes communes et fixes
- [ ] Documenter le startup capability report
- [ ] Documenter l'integration tracing
- [ ] Cross-reference depuis docs/troubleshooting.md et README.md

#### 178.18e — Enhanced troubleshooting (update to 178.11)

Ajouts au troubleshooting existant (178.11) pour integrer les diagnostics :

- [ ] Ajouter "First step: enable diagnostics" en tete de chaque section troubleshooting :
  `Before investigating, run with ZERO_IO_DEBUG=1 to see internal state.`
- [ ] Ajouter les patterns diagnostics communs :
  - "pool exhaustion" → `[zero-io] pool: packet_buf=0/256(0%)` + fix
  - "events not delivered" → check `drain=0` in poll trace → arm_recv missing
  - "slow poll" → `elapsed_us=50000` → find bottleneck (flush? timers? route?)
  - "connection leak" → OwnedSlot warning + `pool_stats()` monitoring
  - "kernel feature missing" → startup report shows `✗` + IoError::KernelTooOld
  - "AF_XDP permission" → startup report + IoError::MissingCapability + `setcap` fix

#### 178.18f — Cross-references README

- [x] Tree de documentation deja a jour (msrv.md, semver.md, errors.md, diagnostics.md present aux lignes 58-61 du tree)
- [ ] Ajouter les liens croises dans `README.md` vers msrv.md, semver.md, errors.md, diagnostics.md (badges + section "Reference docs")

---

### 178.19 — Note : metrics export (amendment 2026-04-14)

> **Future step (numero TBD — 184 etait un placeholder, maintenant occupe par SMTP) : metrics export (Prometheus / OpenTelemetry).**
> zero-io collecte deja des compteurs internes (packets routed, dropped, pool usage,
> connection counts, etc.) mais ne les expose pas dans un format standard.
> Un step dedie ajoutera un endpoint `/metrics` (Prometheus text format) et/ou
> un export OpenTelemetry (OTLP gRPC/HTTP) pour l'integration avec les stacks
> d'observabilite existantes (Grafana, Datadog, etc.).
> Ce guide (178) devra documenter la configuration metrics quand le step sera implemente.

---

## Verification finale 178

```bash
cargo doc -p zero-io --no-deps --open  # documentation HTML generee
cargo test --doc -p zero-io             # doc tests passent
cargo build -p zero-io --examples       # exemples compilent
cargo clippy -p zero-io --all-targets -- -D warnings

# DX verification (amendment 2026-04-14)
# - rust-version dans Cargo.toml correspond a la politique N-2
# - docs/msrv.md, docs/semver.md, docs/errors.md, docs/diagnostics.md existent
# - #[non_exhaustive] sur IoError, Config, IoEvent
# - Chaque variante IoError documentee dans docs/errors.md
# - ZERO_IO_DEBUG=1 documente dans docs/diagnostics.md et docs/troubleshooting.md
# - README contient badge MSRV + liens vers les 4 nouveaux docs
```
