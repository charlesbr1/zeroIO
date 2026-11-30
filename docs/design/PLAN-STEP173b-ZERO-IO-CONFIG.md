# Proposition de configuration ZeroIO

> Cette proposition définit les types et règles de validation envisagés pour la façade `Io`. Les signatures et les valeurs par défaut sont des choix de conception.

Le suivi des fuites proposé associe chaque instance à son propre `PacketBufPool<'p, 'b, S, SS>`. Le pool est identifié par un type et chaque `Slot<'p, 'b, S>` possède un propriétaire unique. Ce modèle permet de distinguer les instances sans ajouter de comptage de références au pool.

---

## Contexte

Step 173 definit `Config { pool_slot_count, pool_slot_size, max_connections, max_events_per_poll }`.
C'est insuffisant — un developpeur ne peut pas configurer les buffers socket, les
parametres QUIC, les options TCP, les toggles io_uring, ni les settings HTTP.

L'inventaire complet revele **60+ parametres** repartis sur 4 couches :
- Couche 1 : Global (pools, shard, io_uring)
- Couche 2 : Per-endpoint (socket options, protocol defaults)
- Couche 3 : Per-connexion (QUIC transport params, TLS, timeouts)
- Couche 4 : Per-stream (priorite, classe de fiabilite)

Step 173b definit le systeme de configuration pour toutes ces couches.

---

## Principes de design

| # | Principe | Raison |
|---|----------|--------|
| 1 | **Simple par defaut, puissant si besoin** | `io.udp_bind("0.0.0.0:8080".parse()?)` marche. Pas besoin de config struct pour le cas simple. |
| 2 | **`impl Into<Config>` partout** | Les methodes acceptent `impl Into<XConfig>`. `SocketAddr` et `XConfig` sont acceptes. `&str` → `parse::<SocketAddr>()` avant d'appeler. |
| 3 | **Builder pour l'avance** | `UdpEndpointConfig::new("...".parse()?).send_buffer(4_000_000)` quand on veut tuner. |
| 4 | **Zero-alloc** | Tous les config structs sont stack. Pas de String, pas de Vec. |
| 5 | **Sensible defaults** | Chaque champ a un defaut documente. `0` = OS default pour les options socket. |
| 6 | **Validation au bind/listen/connect** | Pas de validation a la construction du config. **Chaque per-endpoint config a sa propre `fn validate(&self) -> Result<(), ConfigError>`** appele en debut de `Io::xxx_with(config)` — verifie les invariants applicatifs (`backlog > 0`, `dgram_*_queue_len > 0`, `idle_timeout_ms > 0`, etc.) AVANT de toucher au kernel. Erreur structuree retournee plutot qu'erreur `setsockopt` opaque. |
| 7 | **Platform-agnostique** | Les configs sont les memes sur Linux/macOS/Windows. Les options non-supportees sont ignorees silencieusement ou erreur si `Toggle::Force`. |
| 8 | **Extensible** | `raw_sockopt(level, name, value)` pour les options non-typees. |

### Comparaison avec les APIs existantes

```rust
// ── zero-io : le plus simple possible ──
let mut io = Io::new()?;                              // 0 config
let udp = io.udp_bind("0.0.0.0:8080".parse()?)?;              // 1 arg
let quic = io.quic_listen("0.0.0.0:4433".parse()?, cert, key)?; // 3 args
let conn = io.quic_connect("127.0.0.1:4433".parse()?)?;       // 1 arg
let tcp = io.tcp_listen("0.0.0.0:80".parse()?)?;               // 1 arg
let conn = io.tcp_connect("127.0.0.1:443".parse()?)?;    // 1 arg

// ── tokio : similaire pour TCP, mais async + runtime overhead ──
let listener = TcpListener::bind("0.0.0.0:8080").await?;

// ── quinn : verbose meme pour le cas simple ──
let mut config = ServerConfig::with_single_cert(certs, key)?;
let transport = Arc::new(TransportConfig::default());  // extra struct
let endpoint = Endpoint::server(config, "0.0.0.0:4433".parse()?)?;

// ── mio : le plus verbose ──
let mut listener = TcpListener::bind("0.0.0.0:8080".parse()?)?;
poll.registry().register(&mut listener, Token(0), Interest::READABLE)?;

// ── zero-io avance : builder quand on veut tuner ──
let udp = io.udp_bind(
    UdpEndpointConfig::new("0.0.0.0:8080".parse()?)
        .send_buffer(4_000_000)
        .gso(Toggle::Force)
)?;
let quic = io.quic_listen(
    QuicListenConfig::new("0.0.0.0:4433".parse()?, cert, key)
        .idle_timeout_ms(60_000)
        .congestion(CongestionControl::Bbr2)
        .max_streams_bidi(256)
)?;
```

---

## Couche 1 : Global Config

```rust
/// Configuration globale de l'instance Io. Passee a Io::new().
#[non_exhaustive]
#[derive(Debug, Clone)]
pub struct Config {
    // ── Pool sizing ──
    pub pool_slot_count: usize,      // defaut: 256
    pub pool_slot_size: usize,       // defaut: 2048 (>= 1200 pour QUIC)
    pub huge_pages: Toggle,          // defaut: Auto (active si pool > 2MB)

    // ── Broadcast champs deplaces vers ClusterConfig (173 main §4) ──
    // `recipients_pool_slot_count` (64) et `recipients_per_slot` (1024) sont
    // multi-shard only — ils vivent maintenant sur `ClusterConfig`, pas sur
    // le `Config` single-shard (eviter les champs morts en mode `Io::new`).
    // 1024 destinataires par slot couvrent une diffusion à environ 1000 clients.

    // ── Limites ──
    pub max_connections: usize,      // defaut: 1024
    pub max_events_per_poll: usize,  // defaut: 256

    // ── Pool pressure ──
    pub pool_pressure_pct: u8,       // defaut: 80 (80%). 0 = desactive.
    // Seuil pour la backpressure recv (step 174) et le signalement pool_pressure().
    // Quand les slots disponibles < (100 - pool_pressure_pct)% du total,
    // le budget arm_recv est reduit proportionnellement aux slots libres.

    // ── Compression (amendment 2026-04-14) ──
    pub compression_threshold: usize, // defaut: 128. Seuil global zstd (zero-io-wide).
    // Precedence (du plus specifique au plus general) :
    //   1. Per-stream API call (Io::set_stream_compression_threshold) — wins
    //   2. Per-connection (Io::set_compression_threshold(conn, n))
    //   3. Per-endpoint (HttpListenConfig.compression_threshold, etc.) — wins sur Config si endpoint http
    //   4. Global Config.compression_threshold (cette valeur) — fallback
    // Voir step 172.8.4 pour le trade-off table.

    // ── Convenience send (amendment perf 2026-04-15) ──
    /// Capacité du buffer inline pour les envois convenience (udp_send_bytes).
    /// 0 = désactivé (réutilise les pool slots — mémoire minimale).
    /// Défaut: 32. Chaque slot inline coûte ~1532B.
    pub convenience_send_slots: usize,  // défaut: 32. 0 = pool slot reuse.

    // ── io_uring (Linux only — autres OS voient le champ absent) ──
    // Cross-platform code DOIT utiliser le builder `Config::with_uring(uring)` qui
    // est no-op sur non-Linux, plutot que d'acceder le champ directement.
    // Sinon le code casse a la compilation sur macOS/Windows.
    #[cfg(target_os = "linux")]
    pub uring: UringConfig,

    pub debug: DebugConfig,
}

impl Config {
    /// Cross-platform helper : applique UringConfig sur Linux, no-op ailleurs.
    /// Permet `Config::default().with_uring(UringConfig::default())` cross-platform.
    #[cfg(target_os = "linux")]
    pub fn with_uring(mut self, uring: UringConfig) -> Self { self.uring = uring; self }
    #[cfg(not(target_os = "linux"))]
    pub fn with_uring(self, _uring: UringConfig) -> Self { self }
}

> **Amendment DX 2026-04-15:** `#[non_exhaustive]` from the start — adding fields (like
> `debug: DebugConfig`) is a breaking change without it. Users must use `Config::default()`
> + builder methods, never struct literal construction.

/// Configuration io_uring. Expose les toggles de step 172.
/// Sur Linux : structure complete avec tous les toggles. Sur macOS/Windows : ZST stub
/// pour permettre au code cross-platform de referencer le type sans `cfg`.
#[cfg(target_os = "linux")]
#[derive(Debug, Clone, Copy)]
pub struct UringConfig {
    pub sq_entries: u32,              // defaut: 256
    pub register_buffers: Toggle,     // defaut: Auto
    pub register_files: Toggle,       // defaut: Auto
    pub pbuf_ring: Toggle,            // defaut: Auto
    pub sqpoll: Toggle,               // defaut: Disable (consomme 1 CPU)
    pub sq_thread_idle_ms: u32,       // defaut: 1000
    pub sq_thread_cpu: Option<u32>,   // defaut: None
    pub napi_busy_poll_us: u32,       // defaut: 0 (desactive)
    pub napi_prefer_busy_poll: bool,  // defaut: false
    pub adaptive_timeout: bool,       // defaut: true
}

/// Stub cross-platform : code reference `UringConfig` librement, no-op sur non-Linux.
#[cfg(not(target_os = "linux"))]
#[derive(Debug, Clone, Copy, Default)]
pub struct UringConfig;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Toggle { Auto, Force, Disable }

/// Ergonomic shortcut : `gso(true)` → Force, `gso(false)` → Disable. Auto reste explicite.
impl From<bool> for Toggle {
    fn from(b: bool) -> Self { if b { Toggle::Force } else { Toggle::Disable } }
}

impl Default for Config {
    fn default() -> Self {
        Self {
            pool_slot_count: 256,
            pool_slot_size: 2048,
            huge_pages: Toggle::Auto,
            max_connections: 1024,
            max_events_per_poll: 256,
            pool_pressure_pct: 80,
            compression_threshold: 128,
            convenience_send_slots: 32,
            #[cfg(target_os = "linux")]
            uring: UringConfig::default(),
            debug: DebugConfig::default(),
        }
    }
}

#[cfg(target_os = "linux")]
impl Default for UringConfig {
    fn default() -> Self {
        Self {
            sq_entries: 256,
            register_buffers: Toggle::Auto,
            register_files: Toggle::Auto,
            pbuf_ring: Toggle::Auto,
            sqpoll: Toggle::Disable,
            sq_thread_idle_ms: 1000,
            sq_thread_cpu: None,
            napi_busy_poll_us: 0,
            napi_prefer_busy_poll: false,
            adaptive_timeout: true,
        }
    }
}

impl Default for Toggle {
    fn default() -> Self { Toggle::Auto }
}

impl Config {
    pub fn new() -> Self { Self::default() }
    pub fn pool_slot_count(mut self, n: usize) -> Self { self.pool_slot_count = n; self }
    pub fn pool_slot_size(mut self, n: usize) -> Self { self.pool_slot_size = n; self }
    pub fn max_connections(mut self, n: usize) -> Self { self.max_connections = n; self }
    pub fn convenience_send_slots(mut self, n: usize) -> Self { self.convenience_send_slots = n; self }
    // ... etc builder chain

    /// Valider la config. Appele par Io::new().
    pub(crate) fn validate(&self) -> Result<(), ConfigError> {
        // Minimum conditionnel : 1200B pour QUIC (RFC 9000 §14.1), 64B sinon.
        let min_slot = if cfg!(feature = "quic") { 1200 } else { 64 };
        if self.pool_slot_size < min_slot {
            return Err(ConfigError::PoolSlotTooSmall { min: min_slot, got: self.pool_slot_size });
        }
        if self.pool_slot_count == 0 { return Err(ConfigError::ZeroPoolSlots); }
        if self.max_connections == 0 { return Err(ConfigError::ZeroMaxConnections); }
        if self.max_events_per_poll == 0 { return Err(ConfigError::ZeroMaxEvents); }
        Ok(())
    }
}
```

---

## Couche 2 : Per-Endpoint Configs

### UdpEndpointConfig

```rust
/// Configuration d'un endpoint UDP. Passe a Io::udp_bind().
#[derive(Debug, Clone, Copy)]
pub struct UdpEndpointConfig {
    // ── Adresse ──
    addr: SocketAddr,

    // ── Socket options ──
    pub send_buffer: usize,       // SO_SNDBUF. 0 = OS default.
    pub recv_buffer: usize,       // SO_RCVBUF. 0 = OS default.
    pub reuse_addr: bool,         // SO_REUSEADDR. defaut: true.
    pub reuse_port: bool,         // SO_REUSEPORT. defaut: false. **NOTE multi-shard** :
                                  // si l'utilisateur passe `Config` a un `IoCluster` avec
                                  // `routing = ReusePortCbpf`/`ReusePortHash`/`KqueueAffinity`/
                                  // `RioAffinity`, le cluster force `reuse_port = true` sur
                                  // tous les sockets shard (override de cette valeur).
    pub tos: u8,                  // IP_TOS / DSCP. defaut: 0 (best effort).

    // ── Linux UDP optimisations ──
    pub gso: Toggle,              // UDP_SEGMENT (GSO). defaut: Auto.
    pub gro: Toggle,              // UDP_GRO. defaut: Auto. Note v1: differe (step 174 — pas de
                                  // splitting userspace). Auto → ignore + warning log en v1.
    pub zerocopy: Toggle,         // SO_ZEROCOPY + SENDMSG_ZC. defaut: Auto.
    pub zerocopy_min_bytes: usize, // seuil min pour ZC. defaut: 2048.

    // ── Avance (generalement pas touche) ──
    pub bind_device: Option<ArrayString<32>>, // SO_BINDTODEVICE ("eth0", "utun0", VLAN ifname). defaut: None.
                                              // Cap 32 (vs Linux IFNAMSIZ=16) couvre ifnames longs sur macOS + tags VLAN.
    pub fwmark: u32,              // SO_MARK. 0 = pas de mark. defaut: 0.
    pub priority: u32,            // SO_PRIORITY. 0 = default. defaut: 0.
}

impl UdpEndpointConfig {
    pub fn new(addr: SocketAddr) -> Self { ... }
    pub fn send_buffer(mut self, bytes: usize) -> Self { self.send_buffer = bytes; self }
    pub fn recv_buffer(mut self, bytes: usize) -> Self { self.recv_buffer = bytes; self }
    // ... builder chain pour chaque champ
}

/// Permet `io.udp_bind("0.0.0.0:8080".parse()?)` — SocketAddr, pas de DNS.
/// Note : PAS de `impl From<&str>` ni `impl From<impl ToSocketAddrs>` —
/// `ToSocketAddrs` peut declencher une resolution DNS bloquante sur le shard thread.
/// L'utilisateur resout le DNS avant d'appeler (ou utilise une IP directement).
impl From<SocketAddr> for UdpEndpointConfig {
    fn from(addr: SocketAddr) -> Self { Self::new(addr) }
}
```

**Signature Io :**
```rust
impl Io {
    pub fn udp_bind(&mut self, config: impl Into<UdpEndpointConfig>) -> io::Result<EndpointId> {
        let config = config.into();
        // ... apply config
    }
}

// Les deux marchent :
io.udp_bind("0.0.0.0:8080".parse()?)?;                          // simple
io.udp_bind(UdpEndpointConfig::new("0.0.0.0:8080".parse()?).gso(Force))?; // avance
```

### QuicListenConfig

> **Amendment DX 2026-04-15:** QuicListenConfig duplicates all socket fields from UdpEndpointConfig
> (send_buffer, recv_buffer, reuse_addr, reuse_port, gso, gro, zerocopy). This is a maintenance
> hazard. Refactor to compose: `pub udp: UdpEndpointConfig` with delegation. The `quic_listen()`
> implementation already constructs a UdpEndpointConfig from these fields — composition makes this
> explicit and eliminates field synchronization bugs.

```rust
/// Configuration d'un endpoint QUIC serveur. Passe a Io::quic_listen().
#[cfg(feature = "quic")]
#[derive(Debug, Clone)]
pub struct QuicListenConfig {
    // ── Adresse + TLS ──
    addr: SocketAddr,
    tls: TlsServerConfig,

    // ── Socket options (memes que UdpEndpointConfig) ──
    pub send_buffer: usize,
    pub recv_buffer: usize,
    pub reuse_addr: bool,
    pub reuse_port: bool,
    pub gso: Toggle,
    pub gro: Toggle,
    pub zerocopy: Toggle,

    // ── QUIC transport parameters (RFC 9000 §18.2) ──
    pub idle_timeout_ms: u64,                    // defaut: 30_000
    pub max_streams_bidi: u64,                   // defaut: 128
    pub max_streams_uni: u64,                    // defaut: 128
    pub initial_max_data: u64,                   // defaut: 10_000_000 (10MB)
    pub max_stream_data_bidi_local: u64,         // defaut: 1_000_000 (1MB)
    pub max_stream_data_bidi_remote: u64,        // defaut: 1_000_000 (1MB)
    pub max_stream_data_uni: u64,                // defaut: 1_000_000 (1MB)
    pub max_send_udp_payload_size: usize,        // defaut: 1252 (match quiche default ; IPv6+VPN+GRE safe)
    pub congestion: CongestionControl,           // defaut: Bbr2 (voir CongestionControl pour rationale)
    pub disable_active_migration: bool,          // defaut: false
    pub grease: bool,                            // defaut: false
    pub keepalive_interval_ms: Option<u64>,      // defaut: None (desactive)
    pub initial_rtt_ms: Option<u64>,             // defaut: None (quiche default)

    // ── Address validation (anti-amplification, RFC 9000 §8) ──
    pub retry_enabled: bool,                     // defaut: false. Active Retry pour valider l'adresse.
    pub retry_token_lifetime_secs: u32,          // defaut: 60. Duree de validite du token Retry.

    // ── Datagram ──
    pub enable_datagrams: bool,                  // defaut: true
    pub dgram_recv_queue_len: usize,             // defaut: 256
    pub dgram_send_queue_len: usize,             // defaut: 256

    // ── H3 / WebTransport (si feature active) ──
    #[cfg(feature = "webtransport")]
    pub enable_webtransport: bool,               // defaut: false
    #[cfg(feature = "webtransport")]
    pub wt_max_sessions: u64,                    // defaut: 1
    #[cfg(feature = "http")]
    pub h3_max_field_section_size: u64,          // defaut: 16384
    #[cfg(feature = "http")]
    pub h3_qpack_max_table_capacity: u64,        // defaut: 0 (static only, pas de dynamic)
    #[cfg(feature = "http")]
    pub h3_qpack_blocked_streams: u64,           // defaut: 0

    // ── Allowed origins (WT validation) ──
    #[cfg(feature = "webtransport")]
    pub allowed_origins: ArrayVec<ArrayString<128>, 16>, // defaut: vide (tout accepte)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum CongestionControl {
    /// RFC 5681 (TCP Reno). Historique, peu utilise en production. Disponible
    /// pour reproduire des conditions experimentales ou tests d'interop.
    Reno,
    /// RFC 9438 (CUBIC). Defaut Linux kernel + quiche, loss-based, decennies
    /// de tuning production. Sub-optimal sur reseaux high-BDP (long RTT × high
    /// bandwidth) car wait-for-loss ; aggrave le bufferbloat (remplit les buffers
    /// router). Choisir pour : datacenter avec lien fiable, conformite "default
    /// ecosysteme", interop avec flux CUBIC concurrents.
    Cubic,
    /// **Defaut** — BBR2 (drafts ietf-ccwg-bbr-02+). Model-based : sonde
    /// bandwidth + min-RTT plutot qu'attendre la loss. Production : YouTube,
    /// Cloudflare edge, Spotify, Akamai. **+20-50% throughput vs CUBIC sur
    /// Internet typique** (mesures Google) — surtout sur lien lossy (mobile/
    /// WiFi), high-BDP, et environnements bufferbloated (la majorite des routeurs
    /// consumer). Anti-bufferbloat by design.
    ///
    /// **Fairness** : BBRv1 etait genuinely injuste vs CUBIC concurrent
    /// (starvation documentee). BBRv2 corrige via integration des signals loss
    /// + ECN — proche-fair vs CUBIC dans les benchmarks recents (Google, CMU
    /// 2023). Pas parfait, mais acceptable pour Internet-facing.
    ///
    /// Choisir CUBIC plutot si : (a) deploiement datacenter pur sans lien WAN,
    /// (b) coexistence avec un parc legacy de flux CUBIC tres charge ou la
    /// fairness exacte est critique, (c) conformite reglementaire stricte sur
    /// l'algo (rare).
    Bbr2,
}

impl Default for CongestionControl {
    /// Bbr2 — meilleure perf Internet typique pour un transport generaliste
    /// (HTTP proxy / CDN / broker / streaming). zero-io n'est pas quiche — pas
    /// de raison de heriter du choix conservateur Cloudflare-team. Override via
    /// `QuicListenConfig::congestion(CongestionControl::Cubic)` si besoin.
    fn default() -> Self { Self::Bbr2 }
}

impl QuicListenConfig {
    pub fn new(addr: SocketAddr, tls: TlsServerConfig) -> Self { ... }
    /// Raccourci : cert + key PEM inline, tous les defaults QUIC.
    pub fn from_pem(addr: SocketAddr, cert_pem: &[u8], key_pem: &[u8]) -> Result<Self, TlsError> {
        Ok(Self::new(addr, TlsServerConfig::from_pem(cert_pem, key_pem)?))
    }
    pub fn idle_timeout_ms(mut self, ms: u64) -> Self { self.idle_timeout_ms = ms; self }
    pub fn max_streams_bidi(mut self, n: u64) -> Self { self.max_streams_bidi = n; self }
    pub fn congestion(mut self, cc: CongestionControl) -> Self { self.congestion = cc; self }
    // ... builder chain
}
```

**Signatures Io pour QUIC :**
```rust
impl Io {
    /// QUIC listen — forme simple (cert + key, tous defaults).
    pub fn quic_listen(
        &mut self,
        addr: SocketAddr,
        cert_pem: &[u8],
        key_pem: &[u8],
    ) -> io::Result<EndpointId> {
        self.quic_listen_with(QuicListenConfig::from_pem(addr, cert_pem, key_pem)?)
    }

    /// QUIC listen — forme avancee (config builder).
    pub fn quic_listen_with(&mut self, config: QuicListenConfig) -> io::Result<EndpointId> {
        // ... apply config
    }

    /// QUIC connect — forme simple (server name, system CA, tous defaults).
    pub fn quic_connect(&mut self, addr: SocketAddr) -> io::Result<ConnId> {
        self.quic_connect_with(QuicConnectConfig::new(addr, TlsClientConfig::system_roots()))
    }

    /// QUIC connect — forme avancee.
    pub fn quic_connect_with(&mut self, config: QuicConnectConfig) -> io::Result<ConnId> {
        // ... apply config
    }
}

// Simple : 1-3 args, defaults pour tout
io.quic_listen("0.0.0.0:4433".parse()?, cert, key)?;
io.quic_connect("127.0.0.1:4433".parse()?)?;

// Avance : builder quand on veut tuner
io.quic_listen_with(
    QuicListenConfig::from_pem("0.0.0.0:4433".parse()?, cert, key)?
        .congestion(CongestionControl::Bbr2)
        .idle_timeout_ms(60_000)
)?;
```

**Meme pattern pour TCP, HTTP, WT :**
```rust
impl Io {
    // TCP — simple
    pub fn tcp_listen(&mut self, addr: SocketAddr) -> io::Result<EndpointId> {
        self.tcp_listen_with(TcpListenConfig::new(addr))
    }
    pub fn tcp_listen_with(&mut self, config: TcpListenConfig) -> io::Result<EndpointId> { ... }

    pub fn tcp_connect(&mut self, addr: SocketAddr) -> io::Result<ConnId> {
        self.tcp_connect_with(TcpConnectConfig::new(addr))
    }
    pub fn tcp_connect_with(&mut self, config: TcpConnectConfig) -> io::Result<ConnId> { ... }

    // HTTP — defaut HTTPS, cleartext via methode explicite.
    /// HTTP listen avec TLS (forme simple recommandee — HTTP/2 + HTTP/1.1 over TLS).
    #[cfg(feature = "http")]
    pub fn http_listen(&mut self, addr: SocketAddr, cert: &[u8], key: &[u8]) -> io::Result<EndpointId> {
        self.http_listen_with(HttpListenConfig::with_tls(addr, TlsServerConfig::from_pem(cert, key)?))
    }
    /// HTTP listen cleartext — doit etre **explicite** (security posture).
    /// A reserver pour : reverse-proxy derriere TLS terminator, dev/test, intra-host loopback.
    /// Log un warning au boot.
    #[cfg(feature = "http")]
    pub fn http_listen_cleartext(&mut self, addr: SocketAddr) -> io::Result<EndpointId> {
        tracing::warn!("http_listen_cleartext on {addr} — cleartext HTTP exposes payloads. \
                        Use http_listen(addr, cert, key) unless behind a TLS terminator.");
        self.http_listen_with(HttpListenConfig::new(addr))
    }
    #[cfg(feature = "http")]
    pub fn http_listen_with(&mut self, config: HttpListenConfig) -> io::Result<EndpointId> { ... }

    // WT — simple
    pub fn wt_connect(&mut self, addr: SocketAddr, path: &str) -> io::Result<ConnId> {
        self.wt_connect_with(WtConnectConfig::new(addr, path))
    }
    pub fn wt_connect_with(&mut self, config: WtConnectConfig) -> io::Result<ConnId> { ... }
}
```

**Regle de nommage :** methode simple = `verb()`, methode avancee = `verb_with(config)`.

### QuicConnectConfig

```rust
/// Configuration d'une connexion QUIC client. Passe a Io::quic_connect().
#[cfg(feature = "quic")]
#[derive(Debug, Clone)]
pub struct QuicConnectConfig {
    // ── Adresse + TLS ──
    server_addr: SocketAddr,
    tls: TlsClientConfig,

    // ── QUIC transport parameters (memes que listen, cote client) ──
    pub idle_timeout_ms: u64,
    pub max_streams_bidi: u64,
    pub max_streams_uni: u64,
    pub initial_max_data: u64,
    pub max_stream_data_bidi_local: u64,
    pub max_stream_data_bidi_remote: u64,
    pub max_stream_data_uni: u64,
    pub congestion: CongestionControl,
    pub keepalive_interval_ms: Option<u64>,
    pub initial_rtt_ms: Option<u64>,
    pub enable_datagrams: bool,
    pub dgram_recv_queue_len: usize,
    pub dgram_send_queue_len: usize,

    // ── Local bind ──
    pub local_addr: Option<SocketAddr>,          // defaut: None (bind 0.0.0.0:0)
}

impl QuicConnectConfig {
    pub fn new(addr: SocketAddr, tls: TlsClientConfig) -> Self { ... }
    // ... builder chain
}
```

### TcpListenConfig

```rust
/// Configuration d'un endpoint TCP serveur. Passe a Io::tcp_listen().
#[derive(Debug, Clone, Copy)]
pub struct TcpListenConfig {
    addr: SocketAddr,

    // ── Socket options ──
    pub send_buffer: usize,       // SO_SNDBUF. 0 = OS default.
    pub recv_buffer: usize,       // SO_RCVBUF. 0 = OS default.
    pub reuse_addr: bool,         // defaut: true
    pub reuse_port: bool,         // defaut: false
    pub backlog: u32,             // listen backlog. defaut: 128.

    // ── TCP options (portability annotations) ──
    pub nodelay: bool,            // TCP_NODELAY. defaut: true (pas de Nagle). Cross-platform.
    pub keepalive_secs: Option<u32>, // TCP_KEEPIDLE (Linux/macOS) / TCP_KEEPALIVE (Windows). None = OS default.
    pub user_timeout_ms: Option<u32>, // TCP_USER_TIMEOUT (Linux only ; ignore + warning sur macOS/Windows).
    pub fastopen: Option<u32>,    // TCP_FASTOPEN queue length. Linux ≥ 3.7 + macOS ≥ 10.11 (server-side
                                  // semantics differ slightly) ; Windows ne supporte PAS server-side TFO.
                                  // None = desactive. defaut: None.
    pub quickack: bool,           // TCP_QUICKACK (Linux only ; ignore sur macOS/Windows). defaut: false.

    // ── Avance ──
    pub bind_device: Option<ArrayString<32>>, // SO_BINDTODEVICE. defaut: None. Cap 32 cross-platform.

    // ── Write buffer pool (amendment 2026-04-14 — audit memoire) ──
    pub per_conn_write_buf: usize, // capacite du buffer quand checked out du pool. defaut: 4096.
    //   NOTE: n'est plus pre-alloue per-connexion — checkout depuis WriteBufferPool au premier write.
    //   Connexions idle n'occupent pas de buffer. Voir PLAN-STEP176 WriteBufferPool.
    pub write_buf_pool_max: usize, // nombre max de buffers libres retenus dans le pool. defaut: 256.
    //   Au-dela de cette limite, les buffers retournes sont drops (memoire liberee).
    //   Le pool est cree au premier tcp_listen/tcp_connect. Si plusieurs listeners sont crees
    //   avec des valeurs differentes, le premier gagne (le pool est partage par le TcpHandler unique).
    //
    // > **Amendment DX 2026-04-15:** Log a warning if `tcp_listen_with()` is called with pool config
    // > values different from the already-created TcpHandler pool. Silent "first wins" is a footgun.
    // > `tracing::warn!("TcpListenConfig.write_buf_pool_max={} ignored — pool already created with {}", new, existing)`
    pub write_buf_idle_ticks: u16, // ticks idle avant retour au pool. defaut: 8. 0 = retour immediat.
}

impl TcpListenConfig {
    pub fn new(addr: SocketAddr) -> Self { ... }
    pub fn nodelay(mut self, v: bool) -> Self { self.nodelay = v; self }
    pub fn backlog(mut self, n: u32) -> Self { self.backlog = n; self }
    pub fn write_buf_pool_max(mut self, n: usize) -> Self { self.write_buf_pool_max = n; self }
    pub fn write_buf_idle_ticks(mut self, n: u16) -> Self { self.write_buf_idle_ticks = n; self }
    // ... builder chain
}
```

### TcpConnectConfig

```rust
/// Configuration d'une connexion TCP client. Passe a Io::tcp_connect().
#[derive(Debug, Clone, Copy)]
pub struct TcpConnectConfig {
    server_addr: SocketAddr,

    // ── TCP options ──
    pub nodelay: bool,
    pub keepalive_secs: Option<u32>,
    pub user_timeout_ms: Option<u32>,
    pub connect_timeout_ms: Option<u64>,   // defaut: 5000 (5s)

    // ── Local bind ──
    pub local_addr: Option<SocketAddr>,    // defaut: None (OS chooses)
    pub send_buffer: usize,                // 0 = OS default
    pub recv_buffer: usize,                // 0 = OS default

    // ── Write buffer pool (amendment 2026-04-14 — audit memoire) ──
    pub per_conn_write_buf: usize,         // capacite buffer checked out du pool. defaut: 4096.
    //   NOTE: voir TcpListenConfig pour write_buf_pool_max (configure cote handler, pas per-conn).
}

impl TcpConnectConfig {
    pub fn new(addr: SocketAddr) -> Self { ... }
    // ... builder chain
}
```

### HttpListenConfig

```rust
/// Configuration d'un endpoint HTTP serveur. Passe a Io::http_listen().
#[cfg(feature = "http")]
#[derive(Debug, Clone)]
pub struct HttpListenConfig {
    // ── Base TCP ──
    tcp: TcpListenConfig,

    // ── TLS (optionnel — cleartext HTTP/1.1 si None) ──
    tls: Option<TlsServerConfig>,

    // ── HTTP/1.1 ──
    pub max_header_count: usize,           // defaut: 128
    pub max_header_size: usize,            // defaut: 16384 (16KB total headers)
    pub max_body_inline: usize,            // defaut: 4096. Body > ce seuil → streaming
                                           // via `Event::HttpBodyChunk { conn, request_id, data, fin }`
                                           // (cf. step 173 main IoEvent + step 179 HttpHandler).
    pub request_timeout_ms: Option<u64>,   // defaut: 30000. **NOTE** : applique au
                                           // header+small-body. Pour streaming uploads (>max_body_inline),
                                           // le timeout couvre seulement les headers ; le body streaming
                                           // n'a pas de timeout interne — l'application gere via
                                           // `Io::stream_pause` ou close si idle (cf. step 179).

    // ── HTTP/2 (si tls active, ALPN h2) ──
    pub h2_max_concurrent_streams: u32,    // defaut: 256. Annonce dans SETTINGS. (amendment 179: 128→256)
    pub h2_initial_window_size: u32,       // defaut: 65535. **NOTE** : RFC 7540 default.
                                           // BDP = bandwidth × RTT — pour 1Gbps × 100ms = 12.5MB,
                                           // 64KB initial window force ~200 round-trips au demarrage.
                                           // Servers haute-throughput (CDN, transfert) doivent bumper
                                           // a 1MB+ via builder. Trade-off : memoire per-stream.
    pub h2_max_frame_size: u32,            // defaut: 16384
    pub h2_max_header_list_size: u32,      // defaut: 16384

    // ── Compression (si feature "http") ──
    pub compression_threshold: usize,      // defaut: 128 (amendment 172: 512→128, configurable per-connection)
}

impl HttpListenConfig {
    pub fn new(addr: SocketAddr) -> Self { ... }
    pub fn with_tls(addr: SocketAddr, tls: TlsServerConfig) -> Self { ... }
    pub fn h2_max_concurrent_streams(mut self, n: u32) -> Self { ... }
    // ... builder chain
}
```

---

## Couche 3 : TLS Config (separe server/client)

```rust
/// TLS serveur (certificat + cle privee).
/// Vec<u8> pour cert/key — cold path (1 alloc au startup, jamais en hot path).
/// ArrayVec<u8, 8192> serait ~13KB par config sur la stack → risque de stack
/// overflow si plusieurs configs sont crees (functions imbriquees, petit stack).
#[derive(Debug, Clone)]
pub struct TlsServerConfig {
    pub cert_pem: Vec<u8>,                  // certificat PEM (pas de limite de taille)
    pub key_pem: Vec<u8>,                   // cle privee PEM
    pub alpn: ArrayVec<ArrayVec<u8, 16>, 4>, // ALPN protocols (IANA registry, max 16B/protocol).
                                             // Defaut: vide — l'application doit declarer
                                             // explicitement (`["h3"]` pour QUIC server, `["h2","http/1.1"]`
                                             // pour HTTPS, etc.). Pas de defaut applicatif (zero-io
                                             // est generaliste, pas de protocole "maison" implicite).
}

/// TLS client (CA roots + server name).
#[derive(Debug, Clone)]
pub struct TlsClientConfig {
    pub server_name: ArrayString<256>,     // SNI. requis.
    pub ca_pem: Option<Vec<u8>>,           // CA certs PEM. None = system roots.
    pub alpn: ArrayVec<ArrayVec<u8, 16>, 4>,  // ALPN protocols (IANA registry, max 16B/protocol).
                                              // Defaut: vide — application declare explicitement.
    pub verify_peer: bool,                 // defaut: true. false = insecure (dev only).
}

impl TlsServerConfig {
    pub fn from_pem(cert: &[u8], key: &[u8]) -> Result<Self, TlsError> { ... }
    pub fn from_pem_files(cert_path: &str, key_path: &str) -> Result<Self, TlsError> { ... }
}

impl TlsClientConfig {
    pub fn new(server_name: &str) -> Self { ... }  // system CA roots
    pub fn with_ca(server_name: &str, ca_pem: &[u8]) -> Self { ... }
    pub fn insecure(server_name: &str) -> Self { ... }  // verify_peer = false
}
```

Note : les PEM sont dans `Vec<u8>` — cold path uniquement (1 alloc par
`quic_listen`/`quic_connect`, jamais dans le tick loop). Le principe zero-alloc
s'applique au hot path (recv/send/poll), pas au setup one-shot.

**Changement SocketAddr pour les formes simples :**
Les formes simples (`quic_listen`, `tcp_listen`, etc.) acceptent `SocketAddr`
directement au lieu de `impl ToSocketAddrs`. Raison : `ToSocketAddrs` peut
declencher une resolution DNS bloquante, ce qui gele le shard thread.
Le DNS est la responsabilite de l'utilisateur — il resout avant d'appeler.
Les formes `_with()` acceptent toujours `SocketAddr` (jamais ToSocketAddrs).

---

## Couche 4 : Per-Stream Config

```rust
/// Priorite d'un stream (RFC 9218, HTTP/3 + QUIC).
#[derive(Debug, Clone, Copy)]
pub struct StreamPriority {
    pub urgency: u8,       // 0 (highest) - 7 (lowest). defaut: 3.
    pub incremental: bool, // true = donnees utiles en parties. defaut: false.
}

impl StreamPriority {
    pub fn new(urgency: u8, incremental: bool) -> Self { ... }
    pub fn default() -> Self { Self { urgency: 3, incremental: false } }
}

/// Application sur un stream existant.
impl Io {
    pub fn stream_set_priority(
        &mut self, conn: ConnId, stream: StreamId, priority: StreamPriority,
    ) -> io::Result<()> { ... }
}
```

---

## Hors scope v1

- **STARTTLS / direct TLS-on-TCP** (SMTP STARTTLS, IMAP STARTTLS, Postgres SSL, MQTT TLS direct) —
  pas de `TlsTcpListenConfig` en v1. Le pattern STARTTLS necessite un upgrade dynamique
  cleartext→TLS sur une connexion TCP existante ; design report a step v2 ou plugin custom
  via `raw_sockopt_callback` + handshake applicatif.
- **TLS direct over TCP non-HTTP** (e.g., binary protocol over TLS) — meme report v2.
  HTTPS via `http_listen` couvre 95% des cas v1.

---

## Cycle de vie des endpoints

`Io::xxx_listen` / `xxx_bind` / `xxx_connect` retournent `EndpointId` ou `ConnId`.
Pour fermer un endpoint avant le drop de Io :

```rust
impl Io {
    /// Ferme un endpoint et libere les ressources (socket, BPF program, queues).
    /// Connexions actives sur cet endpoint recoivent FIN/CONNECTION_CLOSE selon protocole.
    pub fn endpoint_close(&mut self, ep: EndpointId) -> Result<(), IoError> { ... }
}
```

Drop de `Io` ferme automatiquement tous les endpoints (RAII).

---

## Escape hatch : raw socket options

Pour les options non-typees (futures, OS-specifiques, experimentales) :

```rust
impl UdpEndpointConfig {
    /// Ajouter une option socket brute. Appliquee apres toutes les options typees.
    /// Pour les options non couvertes par les champs types.
    pub fn raw_sockopt(mut self, level: i32, name: i32, value: &[u8]) -> Self {
        if self.raw_sockopts_count < 8 {
            self.raw_sockopts[self.raw_sockopts_count] = RawSockopt {
                level, name, value: ArrayVec::from_slice(value),
            };
            self.raw_sockopts_count += 1;
        }
        self
    }
}

struct RawSockopt {
    level: i32,
    name: i32,
    value: ArrayVec<u8, 128>,  // 128B couvre BPF prog attach (~80B), SO_INCOMING_CPU
                                // arrays, struct linger, SO_PEERCRED, etc. Pour des
                                // payloads >128B (rare), utiliser raw_sockopt_callback.
}

impl UdpEndpointConfig {
    /// Escape hatch ultime : callback FnOnce qui recoit le RawFd post-bind et
    /// peut faire n'importe quel syscall (setsockopt arbitraire, ioctl, BPF
    /// attach via syscall direct, etc.). Stack-allocated via Box<dyn FnOnce>
    /// — 16B pointer en config (cold path, pas dans le hot loop).
    /// Appele apres tous les setsockopt typed + raw_sockopts mais AVANT bind().
    pub raw_sockopt_callback: Option<Box<dyn FnOnce(RawFd) -> io::Result<()> + Send>>,
}
```

Capacite : 8 options brutes par config + 1 callback. Couvre les cas rares
sans ajouter de champs types. `ArrayVec<u8, 128>` sur la stack ; le callback
optionnel est `Box<dyn FnOnce>` (16B, cold setup path uniquement, jamais
dans le hot loop).

---

## Comment les configs sont appliquees

> **Note de scope** : 173b est un plan de **schemas de config** (structs + builders +
> validation). Les blocs `Io::udp_bind` et `Io::quic_listen` ci-dessous sont des
> esquisses **informationnelles** — la logique reelle (probe_udp_capabilities,
> setsockopt sequence, endpoint registration) vit dans **step 174 §174.3** (UDP
> handler) et **step 175** (QUIC client/listen wiring). Cette section sert
> uniquement a montrer la chaine config → kernel pour valider la completude des
> schemas.

### Io::udp_bind(config)

```rust
pub fn udp_bind(&mut self, config: UdpEndpointConfig) -> io::Result<EndpointId> {
    let socket = Socket::new(Domain::for_address(config.addr), Type::DGRAM, None)?;

    // 1. Options socket (setsockopt)
    socket.set_reuse_address(config.reuse_addr)?;
    if config.reuse_port { socket.set_reuse_port(true)?; }
    if config.send_buffer > 0 { socket.set_send_buffer_size(config.send_buffer)?; }
    if config.recv_buffer > 0 { socket.set_recv_buffer_size(config.recv_buffer)?; }
    if config.tos > 0 { setsockopt(fd, IPPROTO_IP, IP_TOS, &config.tos)?; }

    // 2. Options avancees
    if let Some(ref dev) = config.bind_device {
        setsockopt(fd, SOL_SOCKET, SO_BINDTODEVICE, dev.as_bytes())?;
    }
    if config.fwmark > 0 { setsockopt(fd, SOL_SOCKET, SO_MARK, &config.fwmark)?; }
    if config.priority > 0 { setsockopt(fd, SOL_SOCKET, SO_PRIORITY, &config.priority)?; }

    // 3. Cmsg reception (requis pour pktinfo, ECN)
    enable_cmsg_recv(fd, config.addr)?;  // IP_PKTINFO, IP_RECVTOS, etc.

    // 4. Linux UDP optimisations (probed)
    let capabilities = probe_udp_capabilities(fd, &config)?;
    if config.gso != Toggle::Disable && capabilities.gso {
        setsockopt(fd, SOL_UDP, UDP_SEGMENT, &1200u16)?;
    }
    if config.gro != Toggle::Disable && capabilities.gro {
        setsockopt(fd, SOL_UDP, UDP_GRO, &1i32)?;
    }
    if config.zerocopy != Toggle::Disable && capabilities.zerocopy {
        setsockopt(fd, SOL_SOCKET, SO_ZEROCOPY, &1i32)?;
    }

    // 5. Raw sockopts (escape hatch)
    for i in 0..config.raw_sockopts_count {
        let opt = &config.raw_sockopts[i];
        setsockopt(fd, opt.level, opt.name, &opt.value)?;
    }

    // 6. Bind
    socket.bind(&config.addr.into())?;

    // 7. Register dans UringUdp + endpoint map
    let udp = UringUdp::from_socket(socket, &config, &mut self.core)?;
    let endpoint_id = self.register_endpoint(udp);
    Ok(endpoint_id)
}
```

### Io::quic_listen(config) — delegation a quiche::Config

```rust
pub fn quic_listen(&mut self, config: QuicListenConfig) -> io::Result<EndpointId> {
    // 1. Creer le socket UDP avec les options socket de config
    let udp_config = UdpEndpointConfig {
        addr: config.addr,
        send_buffer: config.send_buffer,
        recv_buffer: config.recv_buffer,
        reuse_addr: config.reuse_addr,
        reuse_port: config.reuse_port,
        gso: config.gso,
        gro: config.gro,
        zerocopy: config.zerocopy,
        ..UdpEndpointConfig::default()
    };
    // ... bind le socket

    // 2. Construire quiche::Config depuis QuicListenConfig
    let mut quiche_config = quiche::Config::new(quiche::PROTOCOL_VERSION)?;
    quiche_config.load_cert_chain_from_pem(&config.tls.cert_pem)?;
    quiche_config.load_priv_key_from_pem(&config.tls.key_pem)?;
    quiche_config.set_application_protos(&config.tls.alpn_bytes())?;
    quiche_config.set_max_idle_timeout(config.idle_timeout_ms);
    quiche_config.set_initial_max_data(config.initial_max_data);
    quiche_config.set_initial_max_stream_data_bidi_local(config.max_stream_data_bidi_local);
    quiche_config.set_initial_max_stream_data_bidi_remote(config.max_stream_data_bidi_remote);
    quiche_config.set_initial_max_stream_data_uni(config.max_stream_data_uni);
    quiche_config.set_initial_max_streams_bidi(config.max_streams_bidi);
    quiche_config.set_initial_max_streams_uni(config.max_streams_uni);
    quiche_config.set_disable_active_migration(config.disable_active_migration);
    quiche_config.set_cc_algorithm(config.congestion.to_quiche());
    if config.enable_datagrams {
        quiche_config.enable_dgram(true, config.dgram_recv_queue_len, config.dgram_send_queue_len);
    }
    quiche_config.verify_peer(false); // serveur ne verifie pas le client
    quiche_config.grease(config.grease);

    // 3. H3 / WT config si features actives
    #[cfg(feature = "webtransport")]
    let h3_config = if config.enable_webtransport {
        Some(build_wt_h3_config(&config)?)
    } else { None };

    // 4. Creer QuicHandler avec la config
    let handler = QuicHandler::new(quiche_config, h3_config, ...)?;

    // 5. Register endpoint
    ...
}
```

---

## Couche 5 : Debug & Diagnostics Config (amendment DX 2026-04-14)

> **Motivation :** zero-io est un poll-based engine avec des pool slots, event rings,
> timer wheels, et des backend-specifiques (io_uring/kqueue/RIO). Quand quelque chose
> ne marche pas, le developpeur ne peut pas mettre un breakpoint dans le kernel.
> Il a besoin d'un mode diagnostic qui lui dit ce qui se passe sans avoir a modifier
> son code. Ceci est la difference entre une lib "puissante" et une lib "utilisable".

### DebugConfig (field de Config)

```rust
/// Diagnostics runtime. Active par `Config.debug` ou `ZERO_IO_DEBUG=1` env var.
/// Desactive par defaut en production. Zero overhead quand desactive
/// (branch prediction + `#[cold]` sur les paths de log).
#[derive(Debug, Clone, Copy)]
pub struct DebugConfig {
    /// Active le mode debug. Aussi activable via ZERO_IO_DEBUG=1.
    pub enabled: bool,                     // defaut: false (ou ZERO_IO_DEBUG=1)

    /// Log les phases du poll loop (drain, route, flush, timers).
    /// Permet de voir ou le temps est passe dans chaque tick.
    pub trace_poll_phases: bool,           // defaut: true (si enabled)

    /// Log les stats pool apres chaque poll (available/total, pressure).
    /// Permet de diagnostiquer les pool exhaustion et les leaks OwnedSlot.
    pub trace_pool_stats: bool,            // defaut: true (si enabled)

    /// Log les events emis (type, conn_id, taille payload).
    /// NE LOG PAS le contenu des payloads (securite).
    pub trace_events: bool,                // defaut: true (si enabled)

    /// Log les operations ring (fill/drain count, wrap-around).
    pub trace_rings: bool,                 // defaut: false (verbose)

    /// Log les operations timer wheel (insert, fire, cancel).
    pub trace_timers: bool,                // defaut: false (verbose)

    /// Active le pool leak detector (debug builds only, #[cfg(debug_assertions)]).
    /// Track les OwnedSlots en vol via un AtomicUsize compteur.
    /// Si > seuil (defaut: pool_slot_count / 2), log un warning
    /// avec "N OwnedSlots outstanding — possible leak. Oldest detached Nms ago."
    pub leak_detector: bool,               // defaut: true (si enabled + debug build)

    /// Seuil du leak detector (nombre d'OwnedSlots en vol avant warning).
    /// 0 = pool_slot_count / 2.
    pub leak_threshold: usize,             // defaut: 0 (auto)

    /// Active le capability report au demarrage (log les features kernel detectees).
    /// "io_uring: 6.9.2, pbuf_ring: ✓, sqpoll: ✓, sendmsg_zc: ✓, futex_wait: ✓"
    pub startup_report: bool,              // defaut: true (si enabled)

    /// **Sentinel interne** : `true` si une methode builder de Config a touche
    /// `debug` explicitement. Permet a `apply_env_defaults` de NE PAS ecraser les
    /// valeurs code-set (amendment DX 2026-04-15 : env=defaults, code=overrides).
    /// Pas pub : modifie par `Config::debug()` builder uniquement.
    pub(crate) explicit: bool,             // defaut: false
}

impl Default for DebugConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            trace_poll_phases: true,
            trace_pool_stats: true,
            trace_events: true,
            trace_rings: false,
            trace_timers: false,
            leak_detector: true,
            leak_threshold: 0,
            startup_report: true,
            explicit: false,
        }
    }
}
```

### Env var : `ZERO_IO_DEBUG`

```rust
impl Config {
    /// Applique ZERO_IO_DEBUG comme **defauts** : si l'utilisateur n'a pas touche
    /// `config.debug` via builder (sentinel `explicit == false`), l'env applique.
    /// Si l'utilisateur a code-set, l'env est ignore. Match tokio (TOKIO_WORKER_THREADS)
    /// / tracing (RUST_LOG) conventions (amendment DX 2026-04-15 — env defaults,
    /// code overrides). Cold path, appele dans Io::new juste apres validate().
    fn apply_env_defaults(&mut self) {
        if self.debug.explicit { return; }  // code wins
        if let Ok(val) = std::env::var("ZERO_IO_DEBUG") {
            match val.as_str() {
                "1" | "true" => self.debug.enabled = true,
                "verbose" => {
                    self.debug.enabled = true;
                    self.debug.trace_rings = true;
                    self.debug.trace_timers = true;
                }
                "0" | "false" => self.debug.enabled = false,
                _ => {} // ignore valeurs inconnues
            }
        }
    }

    /// Builder method : marque debug comme explicit (env ignore par la suite).
    pub fn debug(mut self, debug: DebugConfig) -> Self {
        self.debug = debug;
        self.debug.explicit = true;
        self
    }
}
```

### Diagnostic output format

Les diagnostics utilisent `tracing` si le feature `tracing` est active, sinon `eprintln!`.
Format structure pour filtrabilite :

```
[zero-io] poll: drain=12 route=12 flush=3 timers=0 elapsed_us=42
[zero-io] pool: packet_buf=240/256(93%) payload_small=4090/4096(99%) pressure=none
[zero-io] event: UdpRecv endpoint=0 from=192.0.2.5:43210 len=1200
[zero-io] event: Connected conn=7 protocol=Quic peer=198.51.100.1:4433
[zero-io] WARN: 130 OwnedSlots outstanding (threshold=128) — possible leak. Oldest detached 5200ms ago.
[zero-io] startup: kernel=6.9.2 io_uring=✓ pbuf_ring=✓ sqpoll=✓ sendmsg_zc=✓ futex_wait=✓ gso=✓ gro=✓
```

### Zero overhead quand desactive

```rust
/// Macro conditionelle — zero overhead quand debug desactive.
/// Le compilateur elimine le branch car `self.debug.enabled` est connu au JIT.
/// `#[cold]` sur le path de log empeche l'inlining du path lent.
macro_rules! zio_trace {
    ($io:expr, $($arg:tt)*) => {
        if $io.debug_enabled() {
            $crate::debug::emit_trace($io, format_args!($($arg)*));
        }
    };
}

impl Io {
    /// Fast check — single bool field, branch predicted false.
    #[inline(always)]
    fn debug_enabled(&self) -> bool { self.debug.enabled }
}

#[cold]
#[inline(never)]
fn emit_trace(io: &Io, args: std::fmt::Arguments<'_>) {
    #[cfg(feature = "tracing")]
    tracing::debug!(target: "zero_io", "{}", args);
    #[cfg(not(feature = "tracing"))]
    eprintln!("[zero-io] {}", args);
}
```

### Pool leak detector (debug builds)

```rust
/// Compteur **per-Io-instance** d'OwnedSlots en vol (NE PAS faire global static —
/// multiple Io en tests / multi-tenant partagent et faussent les warnings).
/// Vit dans `pool_facade::PacketBufPool<'p,'b,S,SS>` (brand-generic facade post-§172a.5.6a-3c ;
/// each Io a son propre brand fresh via `with_brand` HRTB closure ; pas d'Arc, structural
/// invariant). // §172a.5.8 propagation
/// Seulement en debug builds.
#[cfg(debug_assertions)]
pub struct LeakTracker {
    in_flight: AtomicUsize,
    oldest_detach_ms: AtomicU64,
}

impl Io {
    pub fn detach_event_data(&mut self) -> Result<OwnedSlot, DetachError> {
        let slot = /* ... detach logic ... */;
        #[cfg(debug_assertions)]
        {
            let tracker = &self.packet_pool.leak_tracker;
            let count = tracker.in_flight.fetch_add(1, Ordering::Relaxed) + 1;
            let now_ms = /* monotonic clock */;
            // Amendment bugfix 2026-04-15: track oldest via CAS loop on minimum.
            // fetch_max stored the NEWEST, not oldest — wrong.
            // NOTE: CAS-on-minimum is best-effort — once the oldest OwnedSlot is freed,
            // the stored minimum becomes stale (never increases). Acceptable for debug
            // diagnostic: value means "at least one slot was detached >= N ms ago."
            let prev = tracker.oldest_detach_ms.load(Ordering::Relaxed);
            if prev == 0 || now_ms < prev {
                let _ = tracker.oldest_detach_ms.compare_exchange(
                    prev, now_ms, Ordering::Relaxed, Ordering::Relaxed,
                );
            }
            if self.debug_enabled() && count > self.leak_threshold() {
                emit_trace(self, format_args!(
                    "WARN: {} OwnedSlots outstanding (threshold={}) — possible leak (instance {:p})",
                    count, self.leak_threshold(), self.packet_pool.as_ref() as *const _,
                ));
            }
        }
        Ok(slot)
    }
}

impl Drop for OwnedSlot {
    fn drop(&mut self) {
        #[cfg(debug_assertions)]
        // Le `pool` ref dans OwnedSlot pointe sur le meme pool_facade::PacketBufPool que Io
        // (brand-generic, structural invariant) — tracker.in_flight decremente sur la bonne
        // instance via brand-discrimination compile-time. // §172a.5.8 propagation
        self.pool.leak_tracker.in_flight.fetch_sub(1, Ordering::Relaxed);
        // ... release slot to pool ...
    }
}
```

---

## Sous-etapes

### 173b.1 — Config structs + builders

- [ ] Definir `Config` (global) avec validation
- [ ] Definir `UdpEndpointConfig` avec builder
- [ ] Definir `QuicListenConfig` avec builder
- [ ] Definir `QuicConnectConfig` avec builder
- [ ] Definir `TcpListenConfig` avec builder
- [ ] Definir `TcpConnectConfig` avec builder
- [ ] Definir `HttpListenConfig` avec builder (feature "http")
- [ ] Definir `TlsServerConfig` et `TlsClientConfig`
- [ ] Definir `StreamPriority`
- [ ] Definir `CongestionControl` enum
- [ ] Definir `Toggle` enum
- [ ] Definir `RawSockopt` + escape hatch
- [ ] Tests : Default pour chaque config produit des valeurs sensees
- [ ] Tests : `TcpListenConfig::default()` — `write_buf_pool_max == 256`, `write_buf_idle_ticks == 8`, `per_conn_write_buf == 4096`
- [ ] Tests : `TcpListenConfig::new(addr).write_buf_pool_max(512)` — valeur appliquee
- [ ] Tests : `TcpListenConfig::new(addr).write_buf_idle_ticks(0)` — valeur appliquee
- [ ] Tests : Builder chain produit les bonnes valeurs
- [ ] Tests : Config::validate() rejette pool_slot_size < 1200
- [ ] Tests : Config::validate() rejette pool_slot_count = 0
- [ ] Tests : Config::validate() rejette max_connections = 0
- [ ] Tests : Config::validate() rejette max_events_per_poll = 0
- [ ] Tests : Config::validate() accepte Config::default()
- [ ] Tests : per-endpoint validate() existe (`UdpEndpointConfig::validate`,
  `QuicListenConfig::validate`, `TcpListenConfig::validate`) et rejette les
  invariants applicatifs (backlog=0, dgram_*_queue_len=0, idle_timeout_ms=0).
- [ ] Compile-fail tests (trybuild) : builder typos courants doivent produire
  des messages d'erreur clairs :
  - `idle_timeout(60_000)` au lieu de `idle_timeout_ms(60_000)` → `no method named idle_timeout`
  - `gso(true)` doit compiler grace a `From<bool> for Toggle` → POSITIVE test
  - `congestion("bbr")` au lieu de `congestion(CongestionControl::Bbr2)` → mismatch type
  - `pool_slot_size(2048u64)` au lieu de `pool_slot_size(2048usize)` → integer type mismatch
- [ ] Tests : `tcp_listen_with()` avec `write_buf_pool_max` different du pool deja
  cree → log warning explicite (amendment DX 2026-04-15 §TcpListenConfig).

### 173b.2 — Application des configs dans Io

- [ ] Implementer la logique setsockopt dans `Io::udp_bind`
- [ ] Implementer la traduction `QuicListenConfig → quiche::Config`
- [ ] Implementer la traduction `QuicConnectConfig → quiche::Config`
- [ ] Implementer `TcpListenConfig → setsockopt + listen`
- [ ] Implementer `TcpConnectConfig → setsockopt + connect`
- [ ] Tests : UDP setsockopt (SO_SNDBUF, SO_RCVBUF) appliques — verifier via getsockopt
- [ ] Tests : UDP SO_REUSEPORT activable via config
- [ ] Tests : UDP IP_TOS applique si > 0
- [ ] Tests : UDP SO_BINDTODEVICE applique si Some
- [ ] Tests : TCP TCP_NODELAY applique — verifier via getsockopt
- [ ] Tests : TCP backlog respecte dans listen()
- [ ] Tests : TCP TCP_KEEPALIVE applique si Some
- [ ] Tests : TCP TCP_FASTOPEN applique si Some (skip si non supporte)
- [ ] Tests : quiche::Config idle_timeout, max_streams, congestion corrects apres traduction
- [ ] Tests : raw_sockopt applique et lisible via getsockopt

### 173b.3 — DebugConfig + diagnostic runtime (amendment DX 2026-04-14)

- [ ] Definir `DebugConfig` avec Default
- [ ] Ajouter `debug: DebugConfig` a `Config`
- [ ] Implementer `Config::apply_env_defaults()` — parse `ZERO_IO_DEBUG` env var avec sentinel `explicit` (env=defaults, code=overrides convention)
- [ ] Implementer `zio_trace!` macro conditionnelle (zero overhead quand desactive)
- [ ] Implementer `emit_trace()` avec `#[cold]` + fallback `eprintln!` / `tracing`
- [ ] Instrumenter `poll()` phases : drain, route, flush, timers, elapsed_us
- [ ] Instrumenter pool stats apres chaque poll (available/total, pressure)
- [ ] Instrumenter event emission (type, conn_id, len — PAS le contenu payload)
- [ ] Implementer startup capability report (`startup_report`)
- [ ] Implementer pool leak detector **per-`pool_facade::PacketBufPool<'p,'b,S,SS>`** (`#[cfg(debug_assertions)]`) // §172a.5.8 propagation
  - `LeakTracker { in_flight: AtomicUsize, oldest_detach_ms: AtomicU64 }` field sur `pool_facade::PacketBufPool<'p,'b,S,SS>` (brand-generic, post-§172a.5.6a-3c)
  - **PAS un global static** — multi-instance Io (tests, multi-tenant) doivent voir des compteurs distincts via brand-discrimination compile-time
  - Warning quand count > threshold, inclut pointer instance pour disambiguation logs
- [ ] Tests : `ZERO_IO_DEBUG=1` active le mode debug
- [ ] Tests : `ZERO_IO_DEBUG=verbose` active rings + timers
- [ ] Tests : `ZERO_IO_DEBUG=0` est ignore si `config.debug.explicit == true` (code-set wins)
- [ ] Tests : `ZERO_IO_DEBUG=1` applique seulement si `config.debug.explicit == false`
- [ ] Tests : leak detector warning quand seuil depasse (debug build)
- [ ] Tests : zero overhead benchmark — poll() latency identique avec debug=false
- [ ] Tests : startup report contient les features kernel detectees

### 173b.4 — Docs configuration

- [ ] Documenter chaque champ de chaque config avec doc comments
- [ ] Ajouter `docs/configuration.md` au plan 178 avec tous les parametres
- [ ] Documenter `DebugConfig` et `ZERO_IO_DEBUG` dans docs/troubleshooting.md

---

## Verification

```bash
cargo fmt --all --check
cargo test -p zero-io -- config
cargo test -p zero-io -- debug
cargo clippy -p zero-io --all-targets -- -D warnings
# Chaque config struct est <= 512 bytes (stack, pas de Box)
# Tous les defaults sont valides (Config::default().validate() == Ok)
# Builder chains sont ergonomiques (doc tests compilent)
# ZERO_IO_DEBUG=1 active les diagnostics
# Poll loop latency identique avec debug=false (zero overhead bench)
# Leak detector warning fonctionne en debug build
```

---

## Resume

| Couche | Config struct | Scope | Params |
|--------|-------------|-------|--------|
| 1. Global | `Config` | `Io::new()` | pool, limits, io_uring |
| 2. UDP endpoint | `UdpEndpointConfig` | `udp_bind()` | socket, GSO/GRO/ZC, device, mark |
| 2. QUIC listen | `QuicListenConfig` | `quic_listen()` | socket + all QUIC transport params + H3/WT |
| 2. TCP listen | `TcpListenConfig` | `tcp_listen()` | socket + TCP options + per-conn buffers |
| 2. HTTP listen | `HttpListenConfig` | `http_listen()` | TCP base + H2 SETTINGS + compression |
| 3. QUIC connect | `QuicConnectConfig` | `quic_connect()` | QUIC params client-side |
| 3. TCP connect | `TcpConnectConfig` | `tcp_connect()` | TCP options + timeout + local bind |
| 3. WT connect | `WtConnectConfig` | `wt_connect()` | QUIC base + path + origin |
| 3. TLS server | `TlsServerConfig` | listen endpoints | cert + key + ALPN |
| 3. TLS client | `TlsClientConfig` | connect endpoints | server_name + CA + verify |
| 4. Stream | `StreamPriority` | `stream_set_priority()` | urgency + incremental |
| Escape | `raw_sockopt()` | any endpoint config | level + name + value |
