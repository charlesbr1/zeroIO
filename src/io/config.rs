use std::io;

use arrayvec::ArrayString;
use serde::{Deserialize, Serialize};

use crate::base::pool::PacketBufPoolConfig;

/// Sélecteur à trois états pour les fonctionnalités optionnelles du backend.
///
/// `#[repr(u8)]` per project guidelines §0.3 (C-like enum, no variant data → 1 byte
/// instead of 4). `#[derive(Default)]` + `#[default]` sur `Auto` per plan
/// §172.5 "Configuration consolidée" Toggle::Auto canonical defaults
/// (canonique : Toggle::Auto pour `huge_pages` / `mlock_pool` /
/// `prefer_gigantic_pages`).
///
/// `#[serde(rename_all = "lowercase")]` (R1-B-1 fix) — accepte
/// `huge_pages = "auto" | "force" | "disable"` dans le TOML operateur,
/// aligne avec les exemples du runbook canonique §172.12.2 L28058+. Sans
/// ce rename, `huge_pages = "auto"` echoue avec `unknown variant 'auto',
/// expected one of 'Auto', 'Force', 'Disable'` — footgun sur les 4 nouveaux
/// champs TOML B-E3 (packet/payload_pool_huge_pages/_mlock).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
#[serde(rename_all = "lowercase")]
pub enum Toggle {
    /// Le backend décide automatiquement en fonction des capacités détectées.
    #[default]
    Auto,
    /// Forcer l'activation (erreur au boot si non supporté).
    Force,
    /// Désactiver explicitement.
    Disable,
}

/// §172.12.1 — Resolution source of an `Effective<T>` value. Distinguishes
/// `Auto` (resolver computed from capabilities + topology) from `Override`
/// (operator forced via TOML). Sister-shape with `charting-server`'s
/// `ConfigSource`, lives in transport for use by `effective_cid_steering`
/// without a cross-crate refactor.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum ConfigSource {
    Auto,
    Override,
}

/// §172.12.1 — Effective value with its resolution source. Returned by
/// `UringUdpConfig::effective_cid_steering(caps, shard_count)` to give
/// callers (preflight_udp_socket) the data needed for Auto-downgrade
/// signaling on `ErrorKind::Unsupported`.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Effective<T> {
    pub value: T,
    pub source: ConfigSource,
}

/// §172.10.3 — Selecteur Hardware vs Software pour SO_TIMESTAMPING.
///
/// `Hardware` (Option A, defaut) consomme `SOF_TIMESTAMPING_TX_HARDWARE |
/// RX_HARDWARE | RAW_HARDWARE | TX_SOFTWARE | SOFTWARE | OPT_TSONLY |
/// OPT_ID | OPT_TX_SWHW`. Step 1 de §172.10.3 utilise CLOCK_REALTIME comme
/// clock domain submit-side (Option A "REALTIME both sides", forward-flag
/// `F-§172.10.3-phc-clockid-resolution` pour la résolution PHC raw via
/// `/dev/ptpN` + `FD_TO_CLOCKID`).
///
/// `Software` (Option B) consomme `SOF_TIMESTAMPING_TX_SOFTWARE |
/// RX_SOFTWARE | SOFTWARE | OPT_TSONLY | OPT_ID`. Précision µs au lieu de
/// ns ; pas de PHC requis (déploiement sans phc2sys).
///
/// `#[repr(u8)]` per project guidelines §0.3 (C-like enum, no variant data → 1 byte
/// instead of 4). `#[serde(rename_all = "lowercase")]` aligne avec le
/// runbook canonique (`hw_timestamping_mode = "hardware"|"software"`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
#[serde(rename_all = "lowercase")]
pub enum HwTsMode {
    /// Option A — TX_HARDWARE / RX_HARDWARE / RAW_HARDWARE flags. Lit
    /// `ts[2]` (raw PHC) ou `ts[0]` (CLOCK_REALTIME) selon le clockid
    /// configuré au boot. Step 1 utilise CLOCK_REALTIME both sides.
    #[default]
    Hardware,
    /// Option B — TX_SOFTWARE / RX_SOFTWARE / SOFTWARE flags. Lit `ts[0]`
    /// (kernel CLOCK_REALTIME). Pas de PHC, µs precision.
    Software,
}

/// UAPI ceiling (`include/uapi/linux/io_uring.h`): `cq_entries_multiplier`
/// is bounded above to avoid `setup_cqsize(sq * mult)` overflow and to
/// reject boots with a runaway CQ ring (kernel memory scales with CQ size).
/// The kernel clamps rings to 32 K via `IORING_SETUP_CLAMP`; a multiplier
/// above 16 exceeds the canonical CQ/SQ ratio with no measured benefit.
pub const CQ_ENTRIES_MULTIPLIER_MAX: u32 = 16;

/// UAPI ceiling (`include/uapi/linux/io_uring.h`): `IORING_MAX_FIXED_FILES`
/// = 32_768. The kernel rejects `register_files_sparse(nr)` with EINVAL
/// when `nr > 32_768`; the explicit bound surfaces a clear message at
/// validation time before the syscall.
pub const IORING_MAX_FIXED_FILES: u32 = 32_768;

/// Configuration §172.3 — SQPOLL + IOWQ worker cap (sub-config carve-out).
//
// §172.3 architectural split (project guidelines §0.3 fence) — la combinaison §172.1
// + §172.2 + §172.3 (ajout `iowq_cap`/`iowq_max_bounded`/`iowq_max_unbounded`,
// +9 B) faisait franchir le plafond F7 32 B de `UringCoreConfig`. Plutôt
// que relever le plafond sans frontière logique, on extrait les tunables
// SQPOLL + IOWQ — qui forment déjà un cluster cohérent côté apply/probe
// (§172.3 `apply_sqpoll_if_requested` les consomme ensemble) — dans un
// sous-config dédié. Champs ordonnés par taille décroissante : `sq_thread_cpu`
// `Option<u32>` (8 B niche), `sq_thread_idle_ms`/`iowq_max_bounded`/
// `iowq_max_unbounded` (4 B chacun), `sqpoll`/`iowq_cap` (Toggle 1 B chacun)
// → 8 + 12 + 2 = 22 B + 2 B padding alignement 4 = 24 B. Sous le plafond
// F7 32 B ; `Copy` mandatory per project guidelines §0.3 attribute discipline.
//
// §172.3 saga drift consolidée §172.6 Step 7 (E-I1) : plan canonical
// `Configuration consolidée` (`UringCoreConfig` `sqpoll_iowq` field
// declaration) + `[uring.sqpoll_iowq]` TOML sub-section réécrits in-place
// pour refléter le sub-config `sqpoll_iowq` (vs flat fields historiques).
// Voir Appendix A R-log §172.3 R7 pour saga plan-vs-code archivée. Refs
// symboliques per §172.5 R5-I-5 / R6-I-2 cadence (drift-resistant —
// section/sub-section titles survive line renumbering).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UringSqpollConfig {
    /// CPU dedicated to the SQPOLL thread (`IORING_SETUP_SQ_AFF`, kernel 5.1+).
    pub sq_thread_cpu: Option<u32>,
    /// Idle timeout for the SQ thread (kernel 5.13+, milliseconds). Default
    /// 200 ms — long-tail workload will pay one wakeup syscall after this
    /// expiration ; lower = more accurate burst recovery, higher = lower
    /// kernel CPU when idle.
    pub sq_thread_idle_ms: u32,
    /// Per-NUMA-node cap for io-wq bounded workers (file I/O). Default 0
    /// (no bounded workers — UDP/QUIC/TCP do not use file path).
    pub iowq_max_bounded: u32,
    /// Per-NUMA-node cap for io-wq unbounded workers (sockets). Default 16.
    /// DoS hardening : a flood cannot inflate kernel thread count above
    /// `iowq_max_unbounded * num_numa_nodes` (typ. 16-32).
    pub iowq_max_unbounded: u32,
    /// SQPOLL mode (`IORING_SETUP_SQPOLL`, kernel 5.13+ unprivileged).
    /// Default `Disable` — SQPOLL consumes one whole CPU core, opt-in only.
    pub sqpoll: Toggle,
    /// `IORING_REGISTER_IOWQ_MAX_WORKERS` toggle (kernel 5.15+). Default
    /// `Auto` : applied silently when the kernel supports the syscall,
    /// fallback log-warn otherwise.
    pub iowq_cap: Toggle,
}

// §172.3 F7 — assertion de taille adjacente au sub-config : 8 + 3×4 + 2 + 2
// padding = 24 B ≤ 32 B threshold Copy/project guidelines §0.3.
const _: () = assert!(std::mem::size_of::<UringSqpollConfig>() <= 32);

/// Configuration §172.6 — NAPI busy poll at the io_uring ring level
/// (sub-config carve-out, §172.3 R5 canonical pattern).
//
// §172.6 architectural split (project guidelines §0.3 fence) — `UringCoreConfig`
// agrège déjà 9 fields (§172.1 + §172.2 + §172.1b + sub-config sqpoll_iowq
// 24 B) ; ajouter register_napi + napi_busy_poll_us + napi_prefer_busy_poll
// flat ferait franchir le seuil de cohérence. Le sub-config groupe les
// 3 toggles ensemble car ils consomment tous le même probe boot
// (`IORING_REGISTER_NAPI` kernel 6.9+) et sont appliqués atomique par
// `apply_napi_if_requested`. Pattern issu de §172.3 `UringSqpollConfig`
// (cluster apply/probe → carve-out) et §172.4 `UringPbrConfig` (PBR cluster).
//
// Le controller adaptatif BAIFC §172.10.8.2 consommera ce sub-config tel
// quel : `register_napi` Toggle pour le probe boot, `busy_poll_us` comme
// seed initial, `prefer_busy_poll` pour la prioritisation IRQ vs spin.
//
// Champs ordonnés par taille décroissante (project guidelines §0.3) : `busy_poll_us`
// u32 (4 B), `register_napi` Toggle (1 B), `prefer_busy_poll` bool (1 B).
// Total : 4 + 2×1 + 2 padding = 8 B (rustc-verified), sous le plafond
// F7 16 B (sub-config Copy single-cache-line ≪).
//
// §172.6 Step 7 (E-B2) : `Serialize + Deserialize + deny_unknown_fields`
// obligatoires pour que [uring.napi] dans le TOML opérateur soit consommé
// (cf. plan canonical L26063+). Sans ces dérives, `toml::from_str` ne
// peut pas hydrater le sous-config et tous les champs sont silencieusement
// ignorés (E-B1 unblocked).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UringNapiConfig {
    /// Static busy-poll duration in microseconds (kernel 6.9+).
    /// Default 0 = disabled. Typical 50-100 µs for latency-critical shards.
    /// BAIFC controller (§172.10.8.2) overrides dynamically when active.
    pub busy_poll_us: u32,
    /// `IORING_REGISTER_NAPI` toggle (kernel 6.9+).
    /// Default `Auto` : applied silently when supported, fallback log-warn
    /// otherwise.
    pub register_napi: Toggle,
    /// Prioritize NAPI busy-poll over IRQ even under system pressure.
    /// SO_BUSY_POLL has no equivalent. Default `false` (let the scheduler
    /// arbitrate); operators flip to `true` only on dedicated
    /// latency-critical shards.
    pub prefer_busy_poll: bool,
}

// §172.6 F7 — assertion de taille adjacente : 4 + 1 + 1 + 2 padding = 8 B
// ≤ 16 B threshold (sub-config Copy single-cache-line ≪).
const _: () = assert!(std::mem::size_of::<UringNapiConfig>() <= 16);

impl Default for UringNapiConfig {
    fn default() -> Self {
        Self {
            // §172.6 plan L7183 — défaut 0 = désactivé statiquement.
            // BAIFC §172.10.8.2 prend la main au premier tick cold quand il
            // est actif ; l'opérateur peut activer manuellement avec
            // 50-100 µs typique pour shards latence-critiques.
            busy_poll_us: 0,
            // §172.6 plan L7189 — Auto = probe kernel 6.9+ silencieux,
            // fallback eprintln si non supporté.
            register_napi: Toggle::Auto,
            // §172.6 plan L7190 — false défaut : ne pas prioriser le busy
            // poll sous pression système (laisse le scheduler arbitrer).
            prefer_busy_poll: false,
        }
    }
}

/// §172.7 + §172.11.1d.3 + F3 — Helper for `#[serde(default = "...")]` on
/// `UringCoreConfig.arrival_stats_min_samples` AND
/// `ArrivalStatsConfig.min_samples` (single source of truth for the BAIFC
/// SOTA seed). Default value 1000 comes from BAIFC SOTA (interarrival noise
/// resistance; cf. plan L26146).
const fn default_arrival_stats_min_samples() -> u32 {
    1000
}

/// §172.12.5 chunk H (R3 LOW) — Helper for `#[serde(default = "...")]` on
/// `UringCoreConfig.cqe_mixed`. WITHOUT this, `#[serde(default)]` would resolve
/// to `<Toggle as Default>::default()` = `Toggle::Auto` (the `#[default]` is on
/// `Auto`), so a TOML omitting `cqe_mixed` would hydrate `Auto` while
/// `UringCoreConfig::default()` (code) gives `Disable` — a default skew. Since
/// `cqe_mixed` is a derived-not-operator field (the shard bootstrap overwrites
/// it from `tcp_zcrx.toggle`), `Disable` is the surprise-free omit default,
/// matching both the struct `Default` and the field rustdoc.
const fn default_cqe_mixed() -> Toggle {
    Toggle::Disable
}

/// Configuration §172.7 — TimeoutController (heartbeat ceiling + p95-derived
/// batching) sub-config.
//
// §172.7 architectural split (project guidelines §0.3 fence) — Phase A pattern :
// 5 fields (`heartbeat_min_us`, `heartbeat_max_us`, `p95_safety_multiplier`,
// `min_wait_divider`, `min_wait_max_us`) clusterisent autour du
// `TimeoutController` stateless (cf. `shard/adaptive/timeout.rs`).
// Sister sub-configs §172.3 `UringSqpollConfig` (24 B) / §172.6
// `UringNapiConfig` (8 B) / §172.4 `UringPbrConfig` (6 B) — F7 ceiling
// discipline maintenue. Le sub-config groupe les 5 tunables ensemble car
// ils consomment tous le même path (`TimeoutController::next_timeout_us`
// + `min_wait_usec`) ; pas de carve-out flat = parité avec NAPI/SQPOLL.
//
// Champs ordonnés par taille décroissante (project guidelines §0.3) : 5 × u32
// (4 B chacun) = 20 B (no padding, align 4 — rustc-verified). Sous le
// plafond F7 32 B (sub-config Copy single-cache-line ≪).
//
// §172.7 Step 2 — `Serialize + Deserialize + deny_unknown_fields` ;
// uniformité avec sister `UringSqpollConfig` / `UringNapiConfig` /
// `UringPbrConfig` (le sub-config doit pouvoir être hydraté depuis
// `[uring.timeout]` TOML opérateur).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UringTimeoutConfig {
    /// Heartbeat floor (µs). Default 1_000 (1 ms). The effective
    /// `next_timeout_us` ceiling saturates to ≥ `heartbeat_min_us` regardless
    /// of p95 — prevents syscall thrashing under ultra-high load.
    pub heartbeat_min_us: u32,
    /// Heartbeat ceiling (µs). Default 100_000 (100 ms). The effective
    /// `next_timeout_us` ceiling clamps to ≤ `heartbeat_max_us` — guarantees
    /// clean SIGTERM shutdown (~100 ms responsiveness) + monitoring scrape
    /// (~1 s reactivity).
    pub heartbeat_max_us: u32,
    /// Safety multiplier in fixed-point (×100). Default 200 = 2.0 ×.
    /// Cost asymmetry: overshoot = free CQE wakeup (cheap), undershoot =
    /// wasted syscall. 2× covers 95% of p95 fluctuations under variable
    /// load.
    pub p95_safety_multiplier: u32,
    /// Batching window divider
    /// (`min_wait_usec = p95_us / min_wait_divider`). Default 10 = 10% of
    /// p95. Calibrated to capture ~90% of arrivals in the batching window
    /// (reduces syscalls/sec under stable high-load regime).
    pub min_wait_divider: u32,
    /// Cap on `min_wait_usec` (µs). Default 500 µs. Prevents extreme p95
    /// values (idle or pathological) from inflating the batching window to
    /// the point of masking urgent completions.
    pub min_wait_max_us: u32,
}

// §172.7 F7 — assertion de taille adjacente : 5 × 4 = 20 B (no padding,
// align 4 — rustc-verified) ≤ 32 B threshold Copy/project guidelines §0.3.
const _: () = assert!(std::mem::size_of::<UringTimeoutConfig>() <= 32);

impl Default for UringTimeoutConfig {
    fn default() -> Self {
        Self {
            // §172.7 plan L26280-L26284 — 1 ms plancher : minimum sleep
            // pour éviter syscall thrashing en regime saturé (p95 ≪ 1 ms).
            heartbeat_min_us: 1_000,
            // §172.7 plan L26280-L26284 — 100 ms plafond : SIGTERM ~100 ms
            // responsiveness + monitoring scrape ~1 s.
            heartbeat_max_us: 100_000,
            // §172.7 plan L26280-L26284 — 2× p95 (cost asymmetry).
            p95_safety_multiplier: 200,
            // §172.7 plan L26280-L26284 — 10% p95 (90% batch capture).
            min_wait_divider: 10,
            // §172.7 plan L26280-L26284 — 500 µs cap.
            min_wait_max_us: 500,
        }
    }
}

impl UringTimeoutConfig {
    /// Validates the timeout sub-config. Called by `UringCoreConfig::validate`
    /// (§172.7).
    ///
    /// Fails if:
    /// - `heartbeat_min_us == 0` (timeout=0 defeats the heartbeat purpose,
    ///   busy-spin risk if no CQE arrives immediately).
    /// - `heartbeat_max_us < heartbeat_min_us` (incoherent matrix — the
    ///   effective ceiling clamped to max < floor means ceiling always
    ///   collapses to floor, max value ignored).
    /// - `p95_safety_multiplier == 0` (no p95 targeting; ceiling always
    ///   falls on heartbeat_max — equivalent to no adaptation).
    /// - `min_wait_divider == 0` (the `min_wait_usec` helper saturates to 1
    ///   internally via `.max(1)`, but `0` in config expresses a silent
    ///   default; explicit refusal rather than invisible clamp).
    pub fn validate(&self) -> io::Result<()> {
        // §172.7 Step 3 fix C-I12 — Operator-facing error messages translated
        // to English (mirror sister UringSqpollConfig + UringNapiConfig
        // convention). C-I9 — `format!` heap allocation annotated below.
        if self.heartbeat_min_us == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "heartbeat_min_us == 0 — busy-spin risk (heartbeat purpose defeated)",
            ));
        }
        if self.heartbeat_max_us < self.heartbeat_min_us {
            // NOTE: heap alloc — `format!` allocates a `String` for the error
            // message; cold-path validate() runs once at boot, no hot-path
            // impact. Pattern shared with sister UringSqpollConfig::validate
            // L611-L625 + UringNapiConfig::validate L315-L321 (operator UX).
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "heartbeat_max_us ({}) < heartbeat_min_us ({}) — ceiling clamped to floor, max value ignored",
                    self.heartbeat_max_us, self.heartbeat_min_us,
                ),
            ));
        }
        if self.p95_safety_multiplier == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "p95_safety_multiplier == 0 — no p95 adaptation, equivalent to no controller",
            ));
        }
        if self.min_wait_divider == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "min_wait_divider == 0 — internal saturation masks the error; set to 1 or higher",
            ));
        }
        Ok(())
    }
}

impl UringNapiConfig {
    /// Validates the NAPI sub-config. Called by
    /// `UringCoreConfig::validate` (§172.6).
    ///
    /// Fails if `register_napi == Disable` is paired with `busy_poll_us > 0`
    /// or `prefer_busy_poll = true` — operator wrote tunables that the
    /// boot helper will silently ignore (E-B3 fix). Surface a typed error
    /// at validate time rather than letting the operator believe NAPI is
    /// active because they set `busy_poll_us = 50`. The kernel never sees
    /// the values so the syscall doesn't catch this — only validate does.
    ///
    /// `Force + busy_poll_us == 0` is intentionally not rejected here: the
    /// helper `apply_napi_if_requested` documents this as the BAIFC seed
    /// path (the kernel may EINVAL — Force propagates fail-fast).
    pub fn validate(&self) -> io::Result<()> {
        // §172.6 Step 7 (E-B3) — `Disable + busy_poll_us > 0 / prefer_busy_poll`
        // est un config bug à surfacer typed : le helper boot ignore les
        // champs (Disable retourne early), l'opérateur croit avoir activé
        // NAPI parce que les valeurs sont écrites ; refus explicite pour
        // détecter l'erreur au boot plutôt qu'au troubleshooting prod.
        if matches!(self.register_napi, Toggle::Disable)
            && (self.busy_poll_us > 0 || self.prefer_busy_poll)
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "register_napi = Disable but busy_poll_us = {} / \
                     prefer_busy_poll = {}: fields silently ignored. Set \
                     register_napi = \"auto\" (BAIFC seed) or zero them.",
                    self.busy_poll_us, self.prefer_busy_poll,
                ),
            ));
        }
        Ok(())
    }
}

impl Default for UringSqpollConfig {
    fn default() -> Self {
        Self {
            sq_thread_cpu: None,
            // §172.3 plan L4287-4295 — 200 ms est meilleur compromis qu'1 s
            // pour workload latence-sensible (SQPOLL thread dort après idle
            // → premier nouveau SQE post-idle paye un wakeup syscall).
            sq_thread_idle_ms: 200,
            // §172.3 plan L4600-4602 — pas de file I/O dans transport, cap
            // bounded à 0 prévient tout spawn.
            iowq_max_bounded: 0,
            // §172.3 plan L4600-4602 — cap conservateur pour edge cases async
            // poll fallback (FAST_POLL insuffisant).
            iowq_max_unbounded: 16,
            // §172.3 plan L4297-4299 — SQPOLL consomme 1 CPU entier, opt-in
            // seulement (pas auto-detect).
            sqpoll: Toggle::Disable,
            iowq_cap: Toggle::Auto,
        }
    }
}

/// Configuration du ring io_uring.
//
// §172.1 + §172.2 + §172.3 + §172.6 + §172.7 — Champs ordonnés par taille
// décroissante (alignement 4-aligned struct → sub-configs en tête, puis 4B,
// puis 1B, per quality bar §4.2). `sqpoll_iowq` = 24 B (alignement 4 — niche
// `Option<u32>` interne plus efficace en tête), `timeout` = 20 B (cluster
// TimeoutController §172.7), `napi` = 8 B (cluster NAPI §172.6),
// `sq_entries`/`cq_entries_multiplier`/`max_registered_files` = 4B chacun,
// `register_buffers`/`register_files`/`no_mmap`/`no_sqarray` = 1B chacun
// (Toggle niche-tracking Rust ABI : 3 variants unit coalescent en u8 par
// optimisation, pas garanti par spec — Toggle reste `repr(Rust)` au
// config.rs:6).
//
// §172.3 F7 ceiling raised to 64 B (single cache line) — sub-config
// `UringSqpollConfig` carved out (project guidelines §0.3 fence) but the consolidated
// UringCoreConfig still aggregates 7 §172.x phases. Per plan "Configuration
// consolidée" L25886+, the canonical end-state has 18+ fields
// (UringTimeoutConfig, NapiControllerConfig, etc. as sub-configs).
//
// §172.6 — NAPI cluster (busy_poll_us, register_napi, prefer_busy_poll)
// extracted in `UringNapiConfig` (8 B sub-config) BEFORE F7 64 B re-trips :
// kickoff hazard signaled flat fields would push UringCoreConfig past the
// ceiling. Pattern §172.3 R5 sub-config split applied (cluster apply/probe →
// carve-out, identical to UringSqpollConfig). The 8 B cost adds onto the
// 44 B post-§172.3 size → 52 B post-§172.6, still ≤ 64 B threshold.
//
// §172.7 — TimeoutController cluster (5 × u32 = 20 B `UringTimeoutConfig`)
// remplace l'ancien `adaptive_timeout: bool` (1 B) — sub-config split
// AVANT F7 64 B re-trips (kickoff hazard "§172.7 timeout sub-config split
// candidate"). Le bool legacy était purement déclaratif (jamais consommé
// par le shard runtime) ; le sub-config porte les 5 tunables consommés par
// `TimeoutController` stateless (cf. `shard/adaptive/timeout.rs`). Le 20 B
// cost adds onto the 52 B post-§172.6 size → 71 B avec padding align 4
// → DROPPER Copy (Clone seulement, ≤ 128 B threshold pratique pour
// Clone-only sub-configs aggregating). Sister `UringUdpConfig` est déjà
// Clone-only (cf. config.rs L572).
//
// §172.6 Step 7 (E-B2) : `Serialize + Deserialize + deny_unknown_fields` ;
// sans ces dérives, `ServerConfig.uring_core: UringCoreConfig` (E-B1 wiring)
// ne pourrait pas être hydraté depuis le TOML. `deny_unknown_fields` empêche
// les typos dans `[uring]` de passer silencieusement (mirror §172.5 R1
// matrix Toggle).
//
// §172.7 — `Copy` retiré (UringTimeoutConfig 20 B + agrégat passe 64 B
// threshold cache-line). `Clone` seul, parité avec `UringUdpConfig` (déjà
// Clone-only). Tous les call sites consomment des `&UringCoreConfig` ou
// clones explicites — pas de dépendance au Copy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UringCoreConfig {
    /// SQPOLL + IOWQ worker cap sub-config (§172.3). Carved out of
    /// UringCoreConfig to keep each Copy struct under the F7 ceiling — see
    /// `UringSqpollConfig` doc. Apply path consumes the cluster atomically
    /// via `apply_sqpoll_if_requested` (mod.rs).
    pub sqpoll_iowq: UringSqpollConfig,
    /// TimeoutController sub-config (§172.7, heartbeat ceiling + p95-derived
    /// batching). 5 × u32 = 20 B sub-config. Replaces legacy
    /// `adaptive_timeout: bool` (1 B, never consumed). Apply path:
    /// `TimeoutController::new(config.timeout)` then
    /// `next_timeout_us(quic_timeout, &arrival_stats)` on each shard tick.
    /// BAIFC §172.10.8.2 + ASBB §172.10.10.3 consume `ArrivalStats`
    /// (F3 stub) in parallel — no 3-way drift, single source of truth p95.
    /// ASBB ships its own `SpinConfig` standalone today (instantiated
    /// directly by the shard loop) ; ascending it as a sibling sub-config
    /// here is forward-flagged `F-§172.10.10.3-config-wire-in` (sister to
    /// BAIFC `NapiControllerConfig` which is also not yet a sub-config of
    /// `UringCoreConfig`).
    pub timeout: UringTimeoutConfig,
    /// NAPI busy poll sub-config (§172.6, baseline statique). Apply path
    /// consumes the cluster atomically via `apply_napi_if_requested`
    /// (linux_uring/napi.rs). The BAIFC controller (§172.10.8.2) consumes
    /// the same fields dynamically — `busy_poll_us` is the seed value and
    /// the controller re-registers via `UringCore::register_napi` on
    /// trigger.
    pub napi: UringNapiConfig,
    /// Requested SQ depth.
    pub sq_entries: u32,
    /// CQ multiplier: `cq_entries = sq_entries * cq_entries_multiplier` (§172.1).
    /// Valid range: `1..=CQ_ENTRIES_MULTIPLIER_MAX`. Default 4.
    pub cq_entries_multiplier: u32,
    /// Sparse table size for `IORING_REGISTER_FILES_SPARSE` (§172.2). The
    /// kernel pre-alloue `max_registered_files` slots, all `-1` (vide),
    /// demand-paged. Recommended size: `max_connections + 16` (1 UDP
    /// listener + 1 TCP listener slot + spares for control fds).
    /// Sentinel `0` = "auto-derive from `max_connections`" (resolved by
    /// `ServerConfig::resolve` — see plan L25985-25992). Bounded above
    /// by `IORING_MAX_FIXED_FILES` (32 K).
    pub max_registered_files: u32,
    /// §172.7 + F3 forward-flag — Minimum interarrival sample threshold
    /// before `ArrivalStats::p95_ns()` returns `Some(_)`. Default 1000
    /// (BAIFC SOTA — ~1000 samples needed for interarrival noise resistance,
    /// see plan L26146). Below this threshold, adaptive controllers
    /// (TimeoutController §172.7, BAIFC §172.10.8.2, ASBB §172.10.10.3)
    /// gracefully fall back (heartbeat max + no batching).
    ///
    /// `#[serde(default)]` per §172.7 — operator can omit the TOML field
    /// (default 1000 hydrated). Sub-configs already have their own default
    /// via `Default::default()`; the serde-level default is needed only on
    /// flat fields newly introduced without existing TOML coverage.
    #[serde(default = "default_arrival_stats_min_samples")]
    pub arrival_stats_min_samples: u32,
    /// Fixed-buffer registration (§172.1, `IORING_REGISTER_BUFFERS`).
    pub register_buffers: Toggle,
    /// Fixed-file registration (§172.2, `IORING_REGISTER_FILES`).
    pub register_files: Toggle,
    /// `IORING_SETUP_NO_MMAP` (§172.1b, kernel >= 6.5).
    pub no_mmap: Toggle,
    /// `IORING_SETUP_NO_SQARRAY` (§172.1b, kernel >= 6.6).
    pub no_sqarray: Toggle,
    /// `IORING_SETUP_REGISTERED_FD_ONLY` (§172.10.9.3, kernel >= 6.7). Auto-
    /// register the io_uring ring fd at setup time. When active, the explicit
    /// `register_ring_fd()` call (§172.2) is skipped and
    /// `IORING_REGISTER_USE_REGISTERED_RING` becomes mandatory on every
    /// subsequent `io_uring_register(2)` call (the kernel enforces this — see
    /// `IORING_FEAT_REG_REG_RING` §172.10.9.4).
    ///
    /// **Kernel pre-requisite: `IORING_SETUP_NO_MMAP` (§172.1b cat. m) MUST
    /// be active** (kernel rejects with EINVAL otherwise — see
    /// `io_uring_setup_validate` upstream). Cat. m §8.9 SHIPPED 2026-05-09 —
    /// `no_mmap: Toggle::Auto` now activates the flag and switches to
    /// `Builder::build_with_layout` via `build_ring_from_builder`
    /// (`mod.rs::build_baseline_ring`). When NO_MMAP cascade strips
    /// (kernel < 6.5 OR RLIMIT_MEMLOCK exhausted), `registered_fd_only`
    /// transitively strips per the §172.1b R1 cascade matrix.
    ///
    /// **Forward-flags** :
    /// - `F-§172.10.9.3-no-mmap-prerequisite` — vendor pre-requisite
    ///   SHIPPED 2026-05-09 §8.9 (cat. m).
    /// - `F-§172.10.9.3-vendor-owned-fd-drop` — saga 9 fix shipped
    ///   2026-05-10 (cat. p §8.11 `ManuallyDrop<OwnedFd>` Drop
    ///   discriminator) prevents IO Safety violation panic.
    /// - `F-§172.10.9.3-full-register-enter-with-flags` (NEW saga 10
    ///   finding 2026-05-10) — OPEN. Default flip Disable → Auto
    ///   blocked on a full vendor refactor : every io_uring_register
    ///   call needs `IORING_REGISTER_USE_REGISTERED_RING` flag, and
    ///   io_uring_enter needs `IORING_ENTER_REGISTERED_RING`, when
    ///   REGISTERED_FD_ONLY is active. ~50-100 callsites across vendor
    ///   `submit.rs` + `lib.rs`. Cat. p alone is insufficient —
    ///   transport test suite hits EOPNOTSUPP on
    ///   register_payload_buffers / IOWQ / PBR.
    /// Default remains `Toggle::Disable`. Cascade in
    /// `build_baseline_ring` handles either default.
    ///
    /// `Toggle::Force` propagates the error fail-fast at boot (useful for
    /// regression tests or pre-deployment post-cat. m). `Toggle::Auto`
    /// absorbs EINVAL/ENOSYS via `build_baseline_ring`.
    ///
    /// `#[serde(default)]` per the §172.10.9.3 convention — operators may omit
    /// the TOML field (Disable is hydrated). Pre-existing TOML configs keep
    /// loading without modification.
    #[serde(default)]
    pub registered_fd_only: Toggle,
    /// `IORING_SETUP_CQE_MIXED` (§172.12.5 chunk H, kernel >= 6.18). When set,
    /// the completion queue holds 16-B headers with optional 16-B big-CQE
    /// extensions tagged via `IORING_CQE_F_32` — REQUIRED for the TCP ZCRX
    /// uniform drain (the `OP_RECV_ZC` offset rides in the big-CQE).
    ///
    /// **Not an independent operator knob** : the shard bootstrap
    /// (`shard::preinit::preinit_shards`) derives this from
    /// `UringUdpConfig.tcp_zcrx.toggle` (Disable ⇒ `Disable`, else ⇒ `Auto`)
    /// BEFORE building the probe + per-shard rings, so `KernelCapabilities`
    /// (probed from the ring's own `params().flags()`) can observe
    /// `has_cqe_mixed`. The build-time gate is the config toggle alone —
    /// `has_cqe_mixed` is circular (it reads the built ring's flag), so
    /// kernel-version support is resolved by the strip cascade
    /// (`build_baseline_ring` strips `cqe_mixed` FIRST on EINVAL/ENOSYS,
    /// highest kernel floor 6.18+). On a < 6.18 kernel the strip leaves
    /// `has_cqe_mixed = false ⇒ has_zcrx = false`, and the Stage 4.5 ZCRX
    /// gate (`tcp_zcrx = Force ⇒ fail-fast` / `Auto ⇒ TCP_ZEROCOPY_RECEIVE
    /// fallback`) takes over.
    ///
    /// Default `Toggle::Disable` (matches `tcp_zcrx` default) — every ring
    /// built from a bare `UringCoreConfig::default()` stays uniform-16-B, so
    /// the dominant production path is unchanged. `Toggle::Force` would
    /// propagate a < 6.18 EINVAL fail-fast at boot (cascade skips Force) —
    /// preinit never sets Force here, leaving the clear `tcp_zcrx Force but
    /// caps.has_zcrx = false` error to the Stage 4.5 gate instead.
    ///
    /// `#[serde(default = "default_cqe_mixed")]` hydrates `Disable` (NOT the
    /// `Toggle::Auto` a bare `#[serde(default)]` would pick) when a TOML omits
    /// the field — matching the struct `Default` + this rustdoc (R3 LOW).
    #[serde(default = "default_cqe_mixed")]
    pub cqe_mixed: Toggle,
}

// §172.3 + §172.6 + §172.7 + §172.10.9.3 + §172.12.5 F7 — assertion de taille
// adjacente : 24 (sqpoll_iowq) + 20 (timeout) + 8 (napi) + 4×4 (sq/cq/max_reg/
// arrival_stats_min_samples) + 6×Toggle (6 B) → struct-level align(4) from
// u32 fields adds 2 B trailing pad → 76 B total. Assertion `<= 128` preserved.
// §172.10.9.3 Step ajoute `registered_fd_only: Toggle` (+1 B), §172.12.5 chunk H
// ajoute `cqe_mixed: Toggle` (+1 B) — les deux absorbés par le padding
// d'alignement existant (6 Toggle bytes tiennent dans les 4 B de pad post-u32).
// §172.7 Step 3 fix B-I5 — comment précédent disait "= 68 B" omettant
// `arrival_stats_min_samples` u32 (4 B) ajouté §172.7 Step 1. Le plafond
// §172.6 64 B est dépassé par le sub-config `UringTimeoutConfig` (§172.7 plan
// L26280-L26284 + sub-config split kickoff hazard) — pattern "drop Copy →
// Clone seulement" anticipé en §172.6 (L301 commit history). Sister
// `UringUdpConfig` est déjà Clone-only (cf. config.rs L572) ; ce switch
// maintient la cohérence Clone des configs aggregating sub-configs
// non-trivials.
const _: () = assert!(std::mem::size_of::<UringCoreConfig>() <= 128);

impl Default for UringCoreConfig {
    fn default() -> Self {
        Self {
            sqpoll_iowq: UringSqpollConfig::default(),
            timeout: UringTimeoutConfig::default(),
            napi: UringNapiConfig::default(),
            sq_entries: 256,
            cq_entries_multiplier: 4,
            // Sentinel `0` = "auto-derive `max_connections + 16` au resolve
            // ServerConfig" (cf. plan L25985-25992). UringCore ne connaît pas
            // `max_connections` (cross-struct ServerConfig field) ; le caller
            // doit soit résoudre soit fournir une valeur explicite avant
            // `register_files_sparse(...)`.
            max_registered_files: 0,
            // §172.7 plan L26146 — BAIFC SOTA ~1000 samples résistance bruit.
            arrival_stats_min_samples: 1000,
            register_buffers: Toggle::Auto,
            register_files: Toggle::Disable,
            no_mmap: Toggle::Auto,
            no_sqarray: Toggle::Auto,
            // §172.10.9.3 — Auto par defaut (saga 12 close-out 2026-05-10
            // post saga 11 vendor cat. q register_dispatch refactor).
            // Cat. m §8.9 SHIPPED 2026-05-09 + §172.1b consumer wire-in
            // TERMINAL CONVERGENCE `e07cbe89` + cat. p §8.11
            // `ManuallyDrop<OwnedFd>` discriminator (saga 9) + cat. q §8.12
            // `Submitter::register_dispatch` REGISTERED_FD_ONLY-aware
            // dispatch + `enter()` parallel discrimination (saga 11, this
            // commit). All 3 forward-flags now CLOSED :
            // - F-§172.10.9.3-no-mmap-prerequisite (cat. m §8.9).
            // - F-§172.10.9.3-vendor-owned-fd-drop (cat. p §8.11).
            // - F-§172.10.9.3-full-register-enter-with-flags (cat. q §8.12).
            // Cascade safety confirmed across all kernel paths : kernel
            // 6.7+ activates REGISTERED_FD_ONLY first try, kernel 6.5-6.6
            // strips REGISTERED_FD_ONLY (NO_MMAP retained), kernel < 6.5
            // strips both transitively via NO_MMAP fallback. Boot saving :
            // ~10 ns per shard at register_ring_fd elision + ~7-15 ns per
            // io_uring_register call via FEAT_REG_REG_RING fast path.
            registered_fd_only: Toggle::Auto,
            // §172.12.5 chunk H — Disable par défaut (mirror `tcp_zcrx`
            // default). Le shard bootstrap (`preinit_shards`) bascule sur
            // `Auto` quand `tcp_zcrx.toggle != Disable`. Un ring construit
            // depuis `UringCoreConfig::default()` reste uniform-16-B.
            cqe_mixed: Toggle::Disable,
        }
    }
}

impl UringCoreConfig {
    /// §172.11.1d.4 — Resolve auto-sentinels. Currently :
    /// `max_registered_files == 0 ⇒ max_registered_files = max_connections + 16`
    /// (room for the canonical fixed-fd table : 1 UDP listener + 1 TCP
    /// listener + spares for control fds + per-connection slot growth).
    ///
    /// Idempotent : a second call is a no-op once `max_registered_files > 0`.
    /// Called by `ServerConfig::resolve` (sub-saga 4 chunk A.7) BEFORE
    /// `validate()` so the validate gate sees the resolved value (multi-layer
    /// defense per dedicated validation tools). Closes
    /// `F-§172.11.1d.3-core-resolve` forward-flag.
    ///
    /// Saturating arithmetic : `max_connections + 16` saturates at `u32::MAX`
    /// to avoid overflow on operator-supplied gigantic max_connections (the
    /// downstream `validate()` clamp at `IORING_MAX_FIXED_FILES = 32 K` is
    /// the canonical operator-friendly ceiling).
    pub fn resolve(&mut self, max_connections: u32) {
        if self.max_registered_files == 0 {
            self.max_registered_files = max_connections.saturating_add(16);
        }
    }

    /// Validates the configuration. Called at boot before `UringCore::new`.
    ///
    /// Fails if:
    /// - `sq_entries == 0` (kernel UAPI requires non-zero ring size).
    /// - `cq_entries_multiplier == 0` (empty CQ ring → every CQE dropped).
    /// - `cq_entries_multiplier > CQ_ENTRIES_MULTIPLIER_MAX` (overflow `sq * mult`).
    /// - `sq_entries * cq_entries_multiplier` overflows `u32`.
    pub fn validate(&self) -> io::Result<()> {
        if self.sq_entries == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "sq_entries must be >= 1 (kernel UAPI requires non-zero ring size)",
            ));
        }
        if self.cq_entries_multiplier == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "cq_entries_multiplier == 0 (empty CQ ring)",
            ));
        }
        if self.cq_entries_multiplier > CQ_ENTRIES_MULTIPLIER_MAX {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "cq_entries_multiplier ({}) > CQ_ENTRIES_MULTIPLIER_MAX ({CQ_ENTRIES_MULTIPLIER_MAX})",
                    self.cq_entries_multiplier
                ),
            ));
        }
        if self
            .sq_entries
            .checked_mul(self.cq_entries_multiplier)
            .is_none()
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "sq_entries ({}) × cq_entries_multiplier ({}) overflow u32",
                    self.sq_entries, self.cq_entries_multiplier
                ),
            ));
        }
        // §172.2 — `max_registered_files == 0` est sentinel "auto-derive
        // ServerConfig" (cf. plan L25985-25992) ; on accepte tel quel,
        // c'est au caller de résoudre avant register. Bound supérieur
        // = `IORING_MAX_FIXED_FILES` (UAPI ceiling 32 K).
        if self.max_registered_files > IORING_MAX_FIXED_FILES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "max_registered_files ({}) > IORING_MAX_FIXED_FILES ({IORING_MAX_FIXED_FILES})",
                    self.max_registered_files
                ),
            ));
        }
        // §172.3 — recurse dans le sous-config SQPOLL + IOWQ.
        self.sqpoll_iowq.validate()?;
        // §172.6 — recurse dans le sous-config NAPI (parité sister
        // sub-configs ; stub aujourd'hui, futur-proof pour bound checks).
        self.napi.validate()?;
        // §172.7 — recurse dans le sous-config TimeoutController. Bound
        // checks sur les 5 tunables p95-derived heartbeat ceiling + batching.
        self.timeout.validate()?;
        // §172.7 — `arrival_stats_min_samples == 0` would disable the F3
        // confidence threshold (controllers would see a p95 from the very
        // first sample, noisy non-actionable signal). Typed refusal.
        // §172.7 Step 3 fix C-I12 — Operator-facing error in English.
        if self.arrival_stats_min_samples == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "arrival_stats_min_samples == 0 — disables F3 confidence threshold (noisy non-actionable signal)",
            ));
        }
        Ok(())
    }
}

impl UringSqpollConfig {
    /// Validates the SQPOLL + IOWQ sub-config. Called by
    /// `UringCoreConfig::validate` (§172.3).
    ///
    /// Fails if:
    /// - `sqpoll == Toggle::Force` and `sq_thread_idle_ms == 0` (kernel
    ///   accepts 0 but it defeats the SQPOLL benefit — every SQE pays
    ///   wakeup syscall ; surfaced typed at boot rather than silent).
    /// - `sq_thread_cpu` is `Some(cpu)` with `cpu >= libc::CPU_SETSIZE`
    ///   (kernel rejects the affinity request opaquely).
    /// - §172.6 R1-I-2 — `sqpoll == Toggle::Disable` and
    ///   `sq_thread_cpu = Some(_)` (helper boot ignores the field because
    ///   Disable returns early; operator believes the SQPOLL thread has
    ///   been pinned). The default `sq_thread_cpu = None` so this rule
    ///   only fires on explicit operator opt-in. The other fields
    ///   (`sq_thread_idle_ms`, `iowq_max_bounded`, `iowq_max_unbounded`)
    ///   have non-zero defaults that do not distinguish "operator set"
    ///   from "default" — no matrix guard is possible without `Option<_>`.
    pub fn validate(&self) -> io::Result<()> {
        // §172.3 — `sq_thread_idle_ms == 0` avec `sqpoll = Force` annule
        // l'optimisation (chaque SQE post-idle paye un wakeup) ; refus
        // explicite plutôt que dégradation silencieuse runtime.
        if matches!(self.sqpoll, Toggle::Force) && self.sq_thread_idle_ms == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "sq_thread_idle_ms == 0 with sqpoll = Force defeats SQPOLL benefit",
            ));
        }
        // §172.6 R1-I-2 — Sister matrix protection NAPI E-B3 : `Disable +
        // sq_thread_cpu = Some(_)` est un config bug à surfacer typed
        // (helper boot ignore le champ ; opérateur croit avoir pinned le
        // SQPOLL thread). Default `sq_thread_cpu = None` ⇒ la garde ne
        // fire que sur opt-in operateur explicite. `sq_thread_idle_ms`
        // et `iowq_max_*` ont des defaults non-zero (200 / 0 / 16) qui
        // empêchent la distinction "operator set" vs "default" sans une
        // refacto Option<_> — out of scope §172.6 R1.
        if matches!(self.sqpoll, Toggle::Disable) && self.sq_thread_cpu.is_some() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "sqpoll = Disable but sq_thread_cpu = {:?}: field silently ignored. \
                     Set sqpoll = \"auto\" or remove sq_thread_cpu.",
                    self.sq_thread_cpu,
                ),
            ));
        }
        // §172.3 — `sq_thread_cpu = Some(cpu)` avec `cpu >= CPU_SETSIZE` :
        // kernel rejette l'affinité opaquement (EINVAL). Borne explicite
        // pour message clair (CPU_SETSIZE = 1024 sur Linux x86_64 typique).
        if let Some(cpu) = self.sq_thread_cpu {
            if cpu >= libc::CPU_SETSIZE as u32 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!(
                        "sq_thread_cpu ({}) >= CPU_SETSIZE ({})",
                        cpu,
                        libc::CPU_SETSIZE
                    ),
                ));
            }
        }
        Ok(())
    }
}

/// §172.4 — UAPI ceiling on PBR ring entries (`io_uring_register_buf_ring(2)`).
/// The kernel rejects `register_buf_ring` with `EINVAL` for `ring_entries >
/// 32768` (the ABI tail/head pair is `u16`, and the kernel reserves bit 15
/// for sign internally). The explicit ceiling surfaces a typed message at
/// validation time before the syscall.
pub const PBR_MAX_RING_ENTRIES: u16 = 1 << 15;

/// Configuration §172.4 — Provided buffer ring + recv bundle + drain hint
/// (sub-config carve-out, §172.3 R5 canonical pattern).
//
// §172.4 architectural split (project guidelines §0.3 fence) — `UringUdpConfig` already
// aggregates 8 baseline fields (§171) ; ajouter pbuf_ring + recv_bundle +
// sock_nonempty + pbuf_status_probe + bgid en flat ferait franchir le seuil
// de cohérence du cluster RX kernel-side. Le sub-config groupe les 5 toggles
// ensemble car ils consomment tous le même probe boot (kernel 5.19+ pour PBR,
// 6.10+ pour bundle, 5.19+ pour SOCK_NONEMPTY) et sont appliqués atomique
// par `apply_pbuf_ring_if_requested` (consume cluster). Champs ordonnés par
// taille décroissante : `bgid` u16 (2 B), `pbuf_ring` / `recv_bundle` /
// `sock_nonempty_track` Toggle (1 B chacun), `pbuf_status_probe` bool (1 B).
// Total : 2 + 3×1 + 1 = 6 B (no padding, align 2 — rustc-verified), sous le
// plafond F7 32 B (Copy single cache line ≪).
//
// §172.6 Step 7 (E-B2) : `Serialize + Deserialize + deny_unknown_fields` ;
// uniformité avec sister `UringSqpollConfig` / `UringNapiConfig` (le
// sub-config doit pouvoir être hydraté depuis `[uring_udp.pbr]` TOML
// opérateur).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UringPbrConfig {
    /// Buffer group ID alloué pour le PBR (`io_uring_register_buf_ring(2)`).
    /// Le kernel utilise le bgid pour router les buffers entre rings PBR
    /// distincts. Default `0` = "single PBR per UringCore" (suffisant pour
    /// notre architecture single-shard).
    pub bgid: u16,
    /// `IORING_REGISTER_PBUF_RING` (kernel 5.19+). Default `Auto` :
    /// activé silencieusement si le kernel supporte, fallback `ProvideBuffers`
    /// (§172.4 hot-path bridge — pas dans ce step) sinon.
    pub pbuf_ring: Toggle,
    /// `IORING_RECVSEND_BUNDLE` flag sur `Recv` SQE (kernel 6.10+).
    /// Default `Disable` — activer seulement après que le handler CQE traite
    /// `CQE_F_BUF_MORE` ET que le gate `has_bundle_compat()` retourne true
    /// (cf. plan §172.4 Section 6 — incompat avec `OP_RECVMSG`).
    pub recv_bundle: Toggle,
    /// `IORING_CQE_F_SOCK_NONEMPTY` (kernel 5.19+) hint observation. Default
    /// `Auto` : compteur incrementé sur CQE flag set ; usage principal en
    /// oneshot path (re-arm immediat sans submit_and_wait). Avec multishot,
    /// le kernel re-arm automatiquement — flag informatif. Cf. plan §172.4
    /// Section 7.
    pub sock_nonempty_track: Toggle,
    /// `IORING_REGISTER_PBUF_STATUS` (kernel 6.15+) periodic probe pour
    /// cross-check `rx_pool_high_water_mark`. Default `true` — activé
    /// silencieusement si supporté (probe tentative au boot, sinon skip).
    pub pbuf_status_probe: bool,
}

// §172.4 F7 — assertion de taille adjacente : 2 + 3×1 + 1 = 6 B (no padding,
// align 2 — rustc-verified, sister L472) ≤ 32 B threshold Copy/project guidelines §0.3.
const _: () = assert!(std::mem::size_of::<UringPbrConfig>() <= 32);

impl Default for UringPbrConfig {
    fn default() -> Self {
        Self {
            bgid: 0,
            // §172.4 plan L4742-4743 — Auto = probe kernel 5.19+ silencieux.
            pbuf_ring: Toggle::Auto,
            // §172.4 plan L5510-5512 — Disable défaut : activer seulement
            // après que le handler CQE_F_BUF_MORE est livré ET le gate
            // `has_bundle_compat()` permet (no recvmsg consumer).
            recv_bundle: Toggle::Disable,
            // §172.4 plan L5516-5527 — Auto défaut : compteur incrementé sur
            // observation, gain principal sur oneshot path.
            sock_nonempty_track: Toggle::Auto,
            // §172.4 plan L5549-5552 — true défaut : observability, skip si
            // kernel < 6.15 (probe absorption).
            pbuf_status_probe: true,
        }
    }
}

impl UringPbrConfig {
    /// Validates the PBR sub-config. Called by `UringUdpConfig::validate`
    /// (§172.4).
    ///
    /// Fails if:
    /// - `pbuf_ring == Toggle::Force` and the operator-supplied `bgid` clashes
    ///   with kernel-reserved values (kernel reserves nothing today but
    ///   surfacing typed boots-time message keeps room for future).
    /// - `recv_bundle == Toggle::Force` and the operator has not flipped
    ///   `pbuf_ring != Toggle::Disable` (bundle requires PBR ring).
    pub fn validate(&self) -> io::Result<()> {
        // §172.4 plan L5494-5511 — bundle requires PBR active path. Force
        // bundle without PBR is a config bug : surface explicite plutôt que
        // silent fallback runtime.
        if matches!(self.recv_bundle, Toggle::Force) && matches!(self.pbuf_ring, Toggle::Disable) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "recv_bundle = Force requires pbuf_ring != Disable (bundle consumes PBR slots)",
            ));
        }
        Ok(())
    }
}

/// Configuration du backend UDP io_uring.
//
// §172.6 R1-B-2 — `Serialize + Deserialize + deny_unknown_fields` ; sans ces
// dérives, `ServerConfig.uring_udp_config: UringUdpConfig` (R1-B-2 wiring) ne
// pourrait pas être hydraté depuis le TOML opérateur. `deny_unknown_fields`
// empêche les typos dans `[uring_udp]` de passer silencieusement (mirror
// §172.6 Step 7 E-B2 sister sub-configs `UringCoreConfig` /
// `UringNapiConfig` / `UringSqpollConfig` / `UringPbrConfig`).
//
// `PacketBufPoolConfig` (sub-field) doit déjà dériver Serialize/Deserialize
// pour que la TOML round-trip fonctionne ; vérifié via le test E2E
// `uring_udp_config_deserializes_from_toml_with_pbr_sub_section` ajouté en
// R1-B-2.
// §172.10.4 — `Eq` retiré : le sous-config `errqueue: ErrqueueConfig`
// porte des f64 (`icmp_rate_sustain`, `icmp_rate_burst`) → `Eq` impossible.
// `PartialEq` retenu pour les tests round-trip TOML.
//
// §172.10.4 — `Eq` derive removed: `ErrqueueConfig.icmp_rate_{sustain,burst}: f64`
// breaks total equality. No known external consumer compares `UringUdpConfig` by `==`
// (verified via grep). If a future consumer needs equality, they should check
// `PartialEq` first or define their own canonical-form comparator.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UringUdpConfig {
    /// Taille SO_SNDBUF demandée.
    pub send_buffer: usize,
    /// Taille SO_RCVBUF demandée.
    pub recv_buffer: usize,
    /// Segmentation GSO (UDP_SEGMENT).
    pub gso: Toggle,
    /// §172.8.13 — Plafond de segments par burst GSO egress (UDP_SEGMENT).
    /// `0` = auto : résolu au boot via `caps.udp_max_segments` (64 si kernel
    /// < 6.9, 128 si >= 6.9). Borné `[0, 128]` par `validate()`. Le coalescer
    /// egress flush un burst à ce plafond OU au changement de taille/dest.
    ///
    /// **Plafond effectif** : le coalescer prend `min(ce champ,
    /// GSO_COALESCE_MAX_RUN = 32)` — le run-buffer de groupage est un `ArrayVec`
    /// stack borné à 32 entrées (§0.2 budget 4 KB). Une valeur 33–128 est donc
    /// silencieusement capée à 32 (un flush de N > 32 paquets same-dest émet
    /// plusieurs bursts de ≤ 32 — toujours une réduction massive de syscalls).
    ///
    /// `#[serde(default)]` (= 0 = auto) sister-shape avec `thp_collapse` /
    /// `shard_numa_node` — un TOML existant peut omettre le champ.
    #[serde(default)]
    pub udp_max_segments: u32,
    /// Coalescence GRO (UDP_GRO).
    pub gro: Toggle,
    /// Envoi zero-copy (SendMsgZc).
    pub zerocopy: Toggle,
    /// Taille minimale de payload pour tenter le zero-copy.
    pub zerocopy_min_bytes: usize,
    /// Nombre minimal de paquets dans un batch pour tenter le zero-copy.
    pub zerocopy_min_batch: usize,
    /// §172.8.9b-inline-release — `submit_slot` inline-release threshold
    /// gating the SKIP_SUCCESS optimization on the non-ZC SendMsg path.
    ///
    /// When `S >= inline_release_min_pool_size && self > 0 && !use_zero_copy
    /// && caps.feat_cqe_skip`, `submit_slot` releases the facade payload
    /// pool slot inline (post-`core.submit() Ok` via
    /// `completed_from_cqe.map(drop)`) and emits the SQE with
    /// `IOSQE_CQE_SKIP_SUCCESS` + a marker bit (user_data bit 57). The
    /// kernel suppresses success CQEs ; only error CQEs reach the drain,
    /// which routes inline-released error CQEs to
    /// `sends_inline_released_errors` (bypassing the legacy preserve
    /// branch). Successful inline-released submits are counted via
    /// `sends_cqe_skipped` (INTENT counter bumped at submit time) ;
    /// `tx_packets` / `tx_bytes` are NOT bumped on this path (R1-M2 fix —
    /// the pre-R1 inline bump conflicted with the canonical accounting
    /// formula at `stats.rs` `sends_cqe_skipped` rustdoc block).
    ///
    /// **Threshold rationale (R1-M5 fix).** The threshold guarantees the
    /// FACADE pool rotation period `min(S, threshold) / send_rate`. At
    /// default operator-configured `packet_pool.slot_count = 512` and
    /// 100K sends/sec, the rotation period is 5.12 ms — comfortable
    /// margin vs ~1 ms typical kernel completion latency. At
    /// operator-shrunk pool `slot_count = 300` (just above the
    /// threshold), the margin shrinks to ~3 ms — still safe but closer
    /// to the kernel completion latency. Operators with smaller facade
    /// pools should reduce their target send rate OR disable
    /// inline-release (`inline_release_min_pool_size = 0`). Pre-R1 the
    /// rustdoc framed the property as "256 ≈ 2.56 ms" alone ; the actual
    /// margin scales with the OPERATOR-CONFIGURED `slot_count`. See
    /// `default_inline_release_min_pool_size()` rustdoc for the canonical
    /// rationale block.
    ///
    /// **0 = disable.** Sentinel for operator opt-out. The legacy
    /// CQE-driven release path stays active ; `submit_slot` never sets
    /// SKIP_SUCCESS, never sets the marker bit, never bumps
    /// `sends_cqe_skipped` for the submit_slot path. Test fixtures with
    /// `S < threshold` exercise this sentinel via the natural condition
    /// failure.
    ///
    /// **SQPOLL boot guard (R1-C1 fix).** Under `IORING_SETUP_SQPOLL`, the
    /// boot path forces `inline_release_min_pool_size = 0` regardless of
    /// the operator config value. The kernel SQ thread reads SQEs
    /// asynchronously ; the inline-release path's `take_free_tx_slots`
    /// reuse pattern would race the SQ thread's msghdr read. Operators
    /// who choose SQPOLL trade enter()-syscall elision for losing
    /// inline-release.
    ///
    /// **Gain.** ~0.3-0.5% CPU at 100K sends/sec (~3-5 ms/sec saved by
    /// suppressing the success CQE drain).
    #[serde(default = "default_inline_release_min_pool_size")]
    pub inline_release_min_pool_size: u32,
    /// Réception multishot (RecvMsgMulti).
    pub recv_multishot: Toggle,
    /// Pourcentage max du pool RX utilisable avant back-pressure.
    pub rx_pool_ceiling_pct: u8,
    /// Configuration du pool de buffers paquets.
    pub packet_pool: PacketBufPoolConfig,
    /// §172.4 — PBR + recv_bundle + SOCK_NONEMPTY sub-config (carved out per
    /// §172.3 R5 sub-config split pattern). The 5 toggles share the same
    /// kernel probe boot path and are applied atomically via
    /// `apply_pbuf_ring_if_requested`.
    pub pbr: UringPbrConfig,
    /// §172.8.17 — Deadline (ms) for draining pending CQEs at shutdown.
    ///
    /// Without a deadline, a kernel bug or a stuck ZC NOTIF would block
    /// shutdown indefinitely; the systemd `SIGKILL` after 90 s would
    /// leave the system in an undefined state (FLUSH_RQ skipped → DMA
    /// UAF window). Default 5000 ms (covers nominal shutdowns ~100 ms +
    /// pathological cases). Bounds:
    ///
    /// - `< 1000 ms`: too short, rejects legitimate CQEs.
    /// - `> 30_000 ms`: exceeds the systemd `SIGTERM` → `SIGKILL` default
    ///   (90 s) with little headroom; risks the `SIGKILL` that causes
    ///   exactly the UAF we are trying to avoid.
    pub shutdown_deadline_ms: u32,
    /// §172.10.2 / §172.7.5 — Explicit NUMA node for pool backings. `Some(n)`
    /// triggers `bind_region_to_numa_node(backing.ptr(), backing.mapped_len(), n)`
    /// on every `PoolBacking` after `alloc_pool_backing` and before
    /// `register_buffers` (the `IORING_REGISTER_BUFFERS` path touches pages,
    /// locking placement). `None` → first-touch only (kernel allocates pages
    /// on the NUMA node where the first faulting CPU lives, safe baseline
    /// for shards pinned to a single core).
    ///
    /// Operator override: `[uring_udp] shard_numa_node = 1` in TOML. When
    /// absent, the boot path auto-detects the local node via
    /// `detect_local_numa_node()` (sysfs read of
    /// `/sys/devices/system/cpu/cpuN/numa_node`). `ServerConfig.explicit_numa_bind
    /// = false` short-circuits even when this field is `Some(...)`.
    ///
    /// `Option<u32>` shape mirror of `huge_page_size: Option<usize>` (sister
    /// canonical caller pattern, plan §172.7.5 `### Implementation` snippet).
    #[serde(default)]
    pub shard_numa_node: Option<u32>,
    /// §172.10.5 / §172.7.5 — `madvise(MADV_COLLAPSE)` post-warmup gate.
    ///
    /// Toggle semantics consumed by `UringUdpBound::maybe_collapse_thp(now_ns)`:
    /// - `Toggle::Auto` (default) — silent attempt at the 30 s + 10 K-packets
    ///   gate ; success rate observable via `IoStats.thp_collapses_*`.
    /// - `Toggle::Force` — runtime equivalent of `Auto` for now (boot-time
    ///   probe `probe_madv_collapse` not yet shipped, sister `F-§172.10.5`
    ///   pickup §F5).
    /// - `Toggle::Disable` — short-circuits the cold-tick call (THP-agnostic
    ///   benchmarks, environments where the synthesis latency ~10–50 ms
    ///   perturbs a strict P99 SLA).
    ///
    /// Sister field shape mirror of `gso: Toggle` / `gro: Toggle`
    /// (project guidelines §0.3 attribute discipline + plan §172.7.5 `### Tests`
    /// canonical forward-flag pattern).
    #[serde(default)]
    pub thp_collapse: Toggle,
    /// §172.10.4 — MSG_ERRQUEUE / IP_RECVERR sub-config (PMTU bounds, ICMP
    /// rate-limit, dead-flag threshold). `serde(default)` so an existing
    /// TOML without `[uring_udp.errqueue]` deserialises to defaults
    /// (pmtu_floor_v4=576 / pmtu_floor_v6=1280 / pmtu_ceiling=9000 /
    /// 1K sustain / 10K burst / 10 dead threshold).
    #[serde(default)]
    pub errqueue: ErrqueueConfig,
    /// §172.10.3 — `SO_TIMESTAMPING` enable. Default `Disable` (NIC-dependent,
    /// opt-in operator). When `Auto`, `decide_rx_path` selects
    /// `RecvMsgOneshot` if PBUF_RING is unavailable (silent downgrade); when
    /// `Force`, boot fails fast unless PBUF_RING is active. `Disable`
    /// preserves the `ReadFixed` path (registered buffers RX gain).
    #[serde(default)]
    pub hw_timestamping: Toggle,
    /// §172.10.3 — Hardware (Option A, ts[2] raw PHC OR ts[0] CLOCK_REALTIME)
    /// vs Software (Option B, ts[0] CLOCK_REALTIME). Default `Hardware`.
    /// Sister field shape mirror of `gso: Toggle` (project guidelines §0.3 attribute
    /// discipline).
    #[serde(default)]
    pub hw_timestamping_mode: HwTsMode,
    /// §172.10.3 — `TxTsKeyTracker` ring buffer size (power-of-2). Indexed
    /// by tskey & (entries-1). Default 4096 (covers 100K–500K pps with
    /// p99 hw_ts delay 1–2 ms × safety factor 2). Bounds [16, 65536].
    /// If `tx_ts_late_arrival > 1%` of `hw_timestamps_tx` → bump this value.
    #[serde(default = "default_tx_ts_tracker_entries")]
    pub tx_ts_tracker_entries: u32,
    /// §172.11.4 — ECN cmsg observability gate (RX setsockopt
    /// `IP_RECVTOS` / `IPV6_RECVTCLASS`, kernel ≥ 2.6). Default
    /// `Auto` (silent fallback if kernel rejects with ENOPROTOOPT/
    /// EOPNOTSUPP/EINVAL — collapsed via the canonical
    /// `setsockopt_errno_is_unsupported` classifier ; covers older
    /// kernels and IPv6-disabled namespaces). Sister-shape with
    /// `huge_stack: Toggle` (operator opt-out only — observability-positive
    /// primitive). Disable short-circuits the setsockopt entirely (testing
    /// or measurement workloads that want ECN-blind RX). Force fails the
    /// boot if kernel does not advertise the option (operator-explicit
    /// requirement, e.g. monitored congestion-aware deployment).
    ///
    /// The TX path always honours `UdpMeta::ecn` regardless of this toggle :
    /// the toggle gates only the kernel-advertised RX cmsg, not the
    /// userspace TX cmsg pack which is per-packet metadata supplied by
    /// the caller.
    ///
    /// `F-§172.11.4-livez-readyz-pickup` — **CLOSED 2026-05-18** :
    /// the per-codepoint counters
    /// (`ecn_ect0_rx`/`ecn_ect1_rx`/`ecn_ce_marks_rx` in `IoStats` cold
    /// tail) are aggregated in `AggregateSnapshot` (`ecn_ect0_total` /
    /// `ecn_ect1_total` Σ + reuse of existing `ecn_ce_marks_total`)
    /// and consumed by the `EcnNotEctRatio` predicate at ordinal 1,
    /// reachable via the `/readyz` endpoint built by
    /// `F-§172.11.2-livez-readyz-endpoints` (CLOSED 2026-05-18).
    #[serde(default)]
    pub ecn: Toggle,
    /// §172.11.4 — `SO_INCOMING_CPU` per-socket isolation (kernel ≥ 4.4
    /// for setsockopt writability ; getsockopt read-only since kernel
    /// 3.19). When set, the kernel routes RX packets toward the socket
    /// whose `SO_INCOMING_CPU` matches the soft-IRQ CPU (combined with
    /// NIC RSS hashing + SO_REUSEPORT, this enables full per-CPU shard
    /// isolation : NIC RSS → soft-IRQ CPU N → socket on shard N → no
    /// cross-CPU cache-line bouncing).
    ///
    /// **Caveat — SO_REUSEPORT dependency :** SO_INCOMING_CPU only takes
    /// effect when multiple sockets are bound to the same port via
    /// SO_REUSEPORT (the kernel then dispatches each RX packet to the
    /// SO_REUSEPORT socket whose `incoming_cpu` matches the soft-IRQ
    /// CPU). Without SO_REUSEPORT (single-socket bind), the option is a
    /// no-op because the kernel has only one destination socket. The
    /// §172.11.4 IMPL ships the setsockopt as plumbing for the future
    /// SO_REUSEPORT shard refactor (cf. `F-§172.11.4-rss-tuning-runbook`
    /// alongside `backend/linux_reuseport.rs`) ; until that lands,
    /// expect the boot mirror counter `IoStats::incoming_cpu_bind_active`
    /// to settle at 1 on boot but no measurable RX-side performance change.
    ///
    /// Default `Auto` : the bind path queries `sched_getcpu(2)` post-pin
    /// (so the result reflects the pinned shard CPU); silent fallback if
    /// kernel rejects with one of `{ENOPROTOOPT, EOPNOTSUPP, EINVAL}`
    /// (collapsed via the canonical `setsockopt_errno_is_unsupported`
    /// classifier — covers kernels antérieurs 4.4) or `sched_getcpu`
    /// returns `-1` (CPU set saturated, no VDSO `getcpu`). `Force` fails
    /// fast on any error. `Disable` short-circuits the setsockopt —
    /// pre-pin or single-CPU bind paths do not benefit. Effective only
    /// on Linux ≥ 4.4 with NIC supporting RSS + future SO_REUSEPORT
    /// runtime.
    ///
    /// Forward-flag `F-§172.11.4-shard-cpu-source` documents the
    /// alternative wire-in : if the shard pinning evolves toward
    /// multi-CPU cpuset (instead of 1:1 affinity), read the explicit
    /// `shard_cpu_id` from `TransportTopologyConfig.network_shard_cpu_affinity`
    /// rather than `sched_getcpu(2)`.
    #[serde(default)]
    pub incoming_cpu_bind: Toggle,
    /// §172.11.1d.4 — `SO_REUSEPORT` toggle for multi-shard same-port bind.
    /// Closes `F-§172.11.1d.3-so-reuseport-multi-shard` (sub-saga 3 forward-flag).
    ///
    /// **Multi-shard semantics.** When N shards each bind a UDP socket to the
    /// same `(addr, port)` with `SO_REUSEPORT`, the Linux kernel installs a
    /// SO_REUSEPORT bucket and hash-distributes incoming datagrams across
    /// the bucket via `hash(saddr, sport, daddr, dport)` (or by eBPF program
    /// when one is attached, cf. `SO_ATTACH_REUSEPORT_EBPF` — out of scope
    /// here). Without `SO_REUSEPORT`, only one shard may bind ; the others
    /// see `EADDRINUSE`. The §172.11.1d sub-saga relies on the bucket as
    /// the kernel-side load-balancer for `network_shard_count > 1`.
    ///
    /// **Pre-bind requirement.** `SO_REUSEPORT` MUST be set BEFORE `bind(2)`
    /// (kernel rejects post-bind setsockopt with `EINVAL`). The setsockopt
    /// is therefore applied inside `preflight_udp_socket` between the
    /// `SO_RCVBUF` setsockopt and the `bind(2)` call. Sister precedent :
    /// `SO_REUSEADDR` is also pre-bind (already in `preflight_udp_socket`).
    ///
    /// **Toggle semantics.**
    /// - `Auto` (default) : try `setsockopt(SOL_SOCKET, SO_REUSEPORT, 1)` ;
    ///   silent fallback on `ENOPROTOOPT` / `EOPNOTSUPP` / `EINVAL` (covers
    ///   kernel < 3.9). Single-shard deployments tolerate the no-op.
    /// - `Force` : apply unconditionally ; fail-fast on any setsockopt
    ///   error. Operator-explicit gate for multi-shard deployments where
    ///   sharing the port is a hard requirement.
    /// - `Disable` : skip the setsockopt entirely. Single-shard or
    ///   measurement workloads that want canonical EADDRINUSE on a second
    ///   bind attempt.
    ///
    /// **Generalist applicability** (cf. transport-agnostic design) :
    /// any UDP-level network app (DNS server, QUIC reverse-proxy, RTP
    /// gateway, stat broker) sharding by socket needs this toggle.
    /// Default `Auto` mirrors the SOTA "best-effort multi-shard ready"
    /// posture without forcing single-shard operators to opt out.
    #[serde(default)]
    pub so_reuseport: Toggle,
    /// §172.12.4 + §172.11.1d.2c — Kpatch awareness sub-config (periodic
    /// re-probe des `KernelCapabilities` post-livepatch). Default disabled
    /// (opt-in opérateur surface). Quand `enabled = true`, le cold-tick
    /// 1 Hz appelle `kpatch_tick(udp, now_ns)` qui re-probe selon
    /// `reprobe_interval_ns` (default 60 s) et applique
    /// `feature_loss_policy` (Warn / Disable / FailFast) via
    /// `kpatch_reconcile` quand une feature kernel disparaît.
    ///
    /// Sister-shape avec `errqueue: ErrqueueConfig` (sub-config dédiée)
    /// — la config kpatch vit en sub-struct pour permettre un override
    /// granulaire TOML `[uring_udp.kpatch]`.
    #[serde(default)]
    pub kpatch: crate::base::kpatch::KpatchConfig,
    /// §172.11.1d.3 — ArrivalStats config (replaces hardcoded
    /// `ArrivalStats::new(1000)` from 2c `bind_preinited` Stage 1). Single
    /// field `min_samples` ; default 1000 mirrors the BAIFC SOTA seed.
    /// Wired to `bind_preinited` Stage 1 in chunk C (closes
    /// `F-§172.11.1d.2c-controller-config-wire`).
    #[serde(default)]
    pub arrival_stats: ArrivalStatsConfig,
    // §172.11.1d.3 — DELETED in saga 38 cleanup : `pub timeout`,
    // `pub napi`, `pub spin` 3 dead sub-configs. The chunk C consumers
    // were retired in saga 37 (UringUdp dead controller cleanup) ; the
    // active controllers live on `QuicheShardRuntime` consuming
    // `ServerConfig.{napi_controller, spin_controller}` (top-level) +
    // `ServerConfig.uring_core_config.timeout` instead. Operator now
    // gets explicit `unknown field` serde error on `[uring_udp.timeout]`
    // / `[uring_udp.napi]` / `[uring_udp.spin]` (was silently ignored
    // pre-saga 38). Sister-shape consolidation completes the saga 36
    // ASBB shard-tick-wire / saga 37 dead controller cleanup arc.
    /// §172.11.1d.3 — TCP ZCRX (Zero-Copy Receive) full operator-tunable
    /// sub-config. REPLACES the 2c.5 chunk C flat `tcp_zcrx_toggle: Toggle`
    /// field with the full surface (NIC binding via `nic_name`, sizing via
    /// `refill_ring_entries` / `area_len` / `slot_size` /
    /// `inline_slots_per_conn` / `overflow_chunks` / `overflow_chunk_size`,
    /// drop deadline via `drop_deadline_ms`). Default `toggle = Disable`
    /// (opt-in opérateur surface ; requires kernel 6.18+ (CQE_MIXED) with
    /// ZCRX-capable NIC). When operator opts in via TOML `[uring_udp.tcp_zcrx]`,
    /// `preinit_shards` Step 8 pre-allocates the per-shard 3-pool triplet
    /// (inline, overflow, cursors) sized from this sub-config. Closes
    /// forward-flags `F-§172.11.1d.2c.5-tcp-zcrx-config-tunable` and
    /// `F-§172.11.1d.2c.5-tcp-zcrx-config-validate`.
    #[serde(default)]
    pub tcp_zcrx: TcpZcrxConfig,
    /// §172.12.6 Path A — External-buffer `SENDMSG_ZC` send sub-config
    /// (GUP-pinned user-memory egress for payloads exceeding the largest
    /// tier). Default `allow_external_zc = Disable` (opt-in). `bind_preinited`
    /// resolves it via `apply_toggle(external_send.allow_external_zc,
    /// "EXTERNAL_SEND_ZC", caps.has_send_zc, …)` into
    /// `UringUdp.external_send: Option<ExternalSendContext>`. Placed next to
    /// `tcp_zcrx` for readability (both are kernel-zero-copy opt-in surfaces).
    #[serde(default)]
    pub external_send: ExternalSendConfig,
    /// §172.11.1d.6b — HABSS RX direction adaptive batch sizing config.
    /// Sister-shape with existing 5 sub-controllers (timeout/napi/spin/
    /// kpatch/arrival_stats). Default : `HabssConfig::default()` (cap_min=4,
    /// cap_max=512, target_drain_us=50, saturation_threshold_per_tick=3,
    /// hysteresis_pct=15, tick_interval_us=10000=100Hz). Wired to UringUdp
    /// via `bind_preinited` Stage 4 in chunk B.2.
    #[serde(default)]
    pub rx_habss: crate::io::linux_uring::habss::HabssConfig,
    /// §172.11.1d.6b — HABSS TX direction symmetric.
    #[serde(default)]
    pub tx_habss: crate::io::linux_uring::habss::HabssConfig,
    /// §172.12.1 — QUIC CID-based RSS steering. Override the kernel 5-tuple
    /// hash with a hash computed on the QUIC Destination Connection ID
    /// (DCID), which is stable across NAT rebinding / connection migration.
    ///
    /// `Auto` (default) probes `SO_ATTACH_REUSEPORT_CBPF` capability at boot
    /// and enables `BpfReuseport` only if `shard_count > 1` AND `kernel ≥ 4.5`.
    /// Otherwise downgrades to `Disable` (kernel default 5-tuple hash).
    ///
    /// Operator override via TOML : `cid_steering = "force"` to require
    /// activation (boot fails fast on unsupported kernel) ; `cid_steering = "disable"`
    /// to opt out. The actual mode (BpfReuseport / NicFlowDirector / Hybrid)
    /// when forced is selected via `cid_steering_mode` companion field.
    ///
    /// Sister-shape with `so_reuseport: Toggle` ; the resolver
    /// `effective_cid_steering(caps, shard_count)` returns
    /// `Effective<CidSteeringMode>` for boot logging + Auto downgrade signaling.
    #[serde(default)]
    pub cid_steering: Toggle,
    /// §172.12.1 — Mode selected when `cid_steering = "force"`. Ignored on
    /// `Auto` (resolver picks BpfReuseport or Disable based on caps) and
    /// `Disable` (forced to CidSteeringMode::Disable). Default `BpfReuseport`
    /// (the recommended software-cBPF path).
    #[serde(default = "default_cid_steering_mode")]
    pub cid_steering_mode: crate::io::cid_steering::CidSteeringMode,
    /// §172.12.1 — Length of the DCID emitted by THIS server in short-header
    /// packets. cBPF program is generated with this value at boot ; runtime
    /// change requires restart. The server MUST emit CIDs of exactly this
    /// length — otherwise routing breaks.
    ///
    /// Default 8 bytes. Valid range 1..=20 (RFC 9000 §17.2 / §17.3 limits).
    #[serde(default = "default_dcid_length")]
    pub dcid_length: u8,
    /// `F-§172.11.4-incoming-cpu-bind-runtime-recheck` — Runtime
    /// `setsockopt(SO_INCOMING_CPU)` rebind probe sub-config. The probe
    /// fires from `cold_tick_1hz` (sister-shape with `kpatch_tick` +
    /// `maybe_resurrect_errqueue` 1 Hz retry) and is gated by 3
    /// short-circuit conditions : (a) `incoming_cpu_bind == Toggle::Disable`,
    /// (b) `incoming_cpu_bind_active != 0` (already bound),
    /// (c) `now_ns - last < interval_ns` (rate-limit gate). On firing :
    /// bumps `IoStats.incoming_cpu_bind_rebind_attempts`, re-invokes the
    /// boot-time `enable_optional_incoming_cpu` helper, and on success
    /// flips `incoming_cpu_bind_active` from 0 → 1 + bumps
    /// `IoStats.incoming_cpu_bind_rebind_successes`. The 0 → 1 flip
    /// enables the `SustainedTransition::Recovery` path in the
    /// `IncomingCpuBindMissingShards` predicate state machine.
    ///
    /// Sister-shape with `KpatchConfig::reprobe_interval_ns` (60 s default).
    /// Operator-tunable via TOML `[uring_udp.incoming_cpu_rebind]
    /// interval_ns = ...`. Single field ; range 1 s ≤ x ≤ 1 h enforced
    /// at `validate`.
    #[serde(default)]
    pub incoming_cpu_rebind: IncomingCpuRebindConfig,
    /// §172.12.3.3 — Adaptive pool sizing policy (PSI + watermark cold-tick
    /// controller). Default `mode = Static` (no runtime resize). Always
    /// present (config parsing + boot fail-fast are feature-independent) ;
    /// only the controller machinery is `pool-adaptive`-gated.
    /// `#[serde(default)]` (sister-shape with every other sub-config) so a
    /// TOML omitting `[uring_udp.pool_adaptive]` parses to the Static default.
    #[serde(default)]
    pub pool_adaptive: PoolAdaptiveConfig,
}

/// §172.12.1 — Default cid_steering_mode = BpfReuseport (the recommended
/// software-cBPF path ; only consumed when cid_steering = Force).
fn default_cid_steering_mode() -> crate::io::cid_steering::CidSteeringMode {
    crate::io::cid_steering::CidSteeringMode::BpfReuseport
}

/// §172.12.1 — Default DCID length = 8 bytes (matches our QUIC server CID
/// generator output).
fn default_dcid_length() -> u8 {
    8
}

/// §172.10.3 — Default `tx_ts_tracker_entries = 4096` (power-of-2, ~64 KB
/// per shard at 16 B per entry). Covers 100K-500K pps with p99 hw_ts delay
/// 1-2 ms × safety factor 2. Sized formula: `ENTRIES =
/// next_power_of_two(peak_tx_pps × p99_hw_ts_delay_s × 2)`.
const fn default_tx_ts_tracker_entries() -> u32 {
    4_096
}

/// §172.8.9b-inline-release — Default 256 slots. The protective property
/// is that the FACADE pool rotation period exceeds typical kernel
/// completion latency. The threshold guarantees the rotation period
/// `min(S, threshold) / send_rate` — pre-R1 the rustdoc claimed
/// "256 ≈ 2.56 ms at 100K sends/sec" as if the threshold alone provided
/// the safety margin, but the actual margin scales with S (operator's
/// configured `packet_pool.slot_count`, typically 512 or 1024).
///
/// At default `packet_pool.slot_count = 512` and 100K sends/sec, the
/// rotation period is 5.12 ms — comfortable margin vs ~1 ms kernel
/// completion. At operator-shrunk pool size `slot_count = 300` (just
/// above the threshold), the margin shrinks to ~3 ms — still safe but
/// closer to the kernel completion latency. Operators with smaller
/// facade pools should reduce their target send rate or disable
/// inline-release (set threshold to 0).
///
/// Operator override via TOML `[uring_udp] inline_release_min_pool_size = N` ;
/// 0 disables the feature entirely (legacy CQE-driven release path always
/// active). Sister R1-L4 fix : values > 65_536 likely indicate operator
/// typo (the facade pool slot count is typically ≤ 4096) — `validate()`
/// rejects with operator-friendly message.
const fn default_inline_release_min_pool_size() -> u32 {
    256
}

/// §172.10.4 — Sub-config for the MSG_ERRQUEUE / IP_RECVERR pipeline
/// (PMTU bounds + ICMP rate-limit + dead-flag threshold).
///
/// Defense layers (cf. `handle_icmp_error` in `io/linux_uring/udp.rs`):
/// - **#1 PMTU bounds**: `ee_info ∈ [floor, ceiling]` per IP family. IPv4
///   floor = 576 (RFC 791), IPv6 floor = 1280 (RFC 8201), shared ceiling =
///   9000 (jumbo frame max). Out-of-bounds = forged packet → drop.
/// - **#2 Token bucket**: `icmp_rate_sustain` tokens/s, `icmp_rate_burst`
///   max tokens. Absorbs legitimate bursts (routing changes), blocks
///   sustained DDoS.
/// - **#3 Per-dst throttle**: delegated to `IngressFilter` (§172.4.4) via
///   `notify_quic_path_error`; not a field here.
///
/// `rearm_dead_threshold` controls cold-tick resurrection: after N
/// consecutive `arm_errqueue_recv` failures, the `ErrqueueContext.dead`
/// flag is set and the cold tick driver re-attempts at 1 Hz.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ErrqueueConfig {
    /// PMTU floor for IPv4 (RFC 791 minimum = 576 B). Below this, the
    /// `FRAG_NEEDED` event is treated as forged and dropped.
    #[serde(default = "ErrqueueConfig::default_pmtu_floor_v4")]
    pub pmtu_floor_v4: u16,
    /// PMTU floor for IPv6 (RFC 8201 minimum = 1280 B). Below this, the
    /// `FRAG_NEEDED` event is treated as forged and dropped.
    #[serde(default = "ErrqueueConfig::default_pmtu_floor_v6")]
    pub pmtu_floor_v6: u16,
    /// Shared PMTU ceiling (jumbo frame max = 9000 B). Above this, the
    /// `FRAG_NEEDED` event is treated as forged and dropped.
    #[serde(default = "ErrqueueConfig::default_pmtu_ceiling")]
    pub pmtu_ceiling: u16,
    /// ICMP token-bucket sustained rate (tokens per second). Default
    /// `1000.0` ICMP/s.
    #[serde(default = "ErrqueueConfig::default_icmp_rate_sustain")]
    pub icmp_rate_sustain: f64,
    /// ICMP token-bucket burst capacity (max tokens). Default `10000.0`.
    #[serde(default = "ErrqueueConfig::default_icmp_rate_burst")]
    pub icmp_rate_burst: f64,
    /// Consecutive re-arm failures before flagging the errqueue context
    /// `dead` (cold-tick resurrection takes over). Default `10`.
    #[serde(default = "ErrqueueConfig::default_rearm_dead_threshold")]
    pub rearm_dead_threshold: u32,
}

impl ErrqueueConfig {
    const fn default_pmtu_floor_v4() -> u16 {
        576
    }
    const fn default_pmtu_floor_v6() -> u16 {
        1280
    }
    const fn default_pmtu_ceiling() -> u16 {
        9000
    }
    const fn default_icmp_rate_sustain() -> f64 {
        1_000.0
    }
    const fn default_icmp_rate_burst() -> f64 {
        10_000.0
    }
    const fn default_rearm_dead_threshold() -> u32 {
        10
    }

    /// Validates the errqueue sub-config. Called transitively from
    /// `UringUdpConfig::validate`.
    pub fn validate(&self) -> io::Result<()> {
        if self.pmtu_floor_v4 < 576 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "errqueue.pmtu_floor_v4 {} < 576: violates RFC 791 minimum",
                    self.pmtu_floor_v4
                ),
            ));
        }
        if self.pmtu_floor_v6 < 1280 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "errqueue.pmtu_floor_v6 {} < 1280: violates RFC 8201 minimum",
                    self.pmtu_floor_v6
                ),
            ));
        }
        let max_floor = self.pmtu_floor_v4.max(self.pmtu_floor_v6);
        if self.pmtu_ceiling < max_floor {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "errqueue.pmtu_ceiling {} < max(floor_v4 {}, floor_v6 {}): bounds inverted",
                    self.pmtu_ceiling, self.pmtu_floor_v4, self.pmtu_floor_v6
                ),
            ));
        }
        if self.pmtu_ceiling > 9000 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "errqueue.pmtu_ceiling {} > 9000: exceeds jumbo frame max",
                    self.pmtu_ceiling
                ),
            ));
        }
        if self.icmp_rate_sustain <= 0.0 || self.icmp_rate_sustain.is_nan() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "errqueue.icmp_rate_sustain {} <= 0: bucket would never refill",
                    self.icmp_rate_sustain
                ),
            ));
        }
        if self.icmp_rate_burst < self.icmp_rate_sustain {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "errqueue.icmp_rate_burst {} < icmp_rate_sustain {}: burst must \
                     be >= sustain to allow at least 1 s worth of capacity",
                    self.icmp_rate_burst, self.icmp_rate_sustain
                ),
            ));
        }
        if self.rearm_dead_threshold == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "errqueue.rearm_dead_threshold == 0: would mark dead on the first \
                 transient failure, defeating cold-tick resurrection",
            ));
        }
        Ok(())
    }
}

impl Default for ErrqueueConfig {
    fn default() -> Self {
        Self {
            pmtu_floor_v4: Self::default_pmtu_floor_v4(),
            pmtu_floor_v6: Self::default_pmtu_floor_v6(),
            pmtu_ceiling: Self::default_pmtu_ceiling(),
            icmp_rate_sustain: Self::default_icmp_rate_sustain(),
            icmp_rate_burst: Self::default_icmp_rate_burst(),
            rearm_dead_threshold: Self::default_rearm_dead_threshold(),
        }
    }
}

// `Eq` impossible (f64 fields). PartialEq + Hash absent — la sub-config
// vit dans `UringUdpConfig: Eq`, qui DOIT donc retirer son derive `Eq` :
// ce changement est appliqué localement (#derive Eq retiré sur
// UringUdpConfig).

// ─── §172.11.1d.3 sub-saga 3 chunk A — ArrivalStatsConfig + TcpZcrxConfig ───
//
// Two NEW sub-configs landing in chunk A (foundations) :
// - `ArrivalStatsConfig` : single-field `min_samples` (default 1000) consumed
//   by the per-shard `ArrivalStats` instance — replaces the 2c hardcoded
//   `ArrivalStats::new(1000)` at `bind_preinited` Stage 1 (chunk C wires it).
// - `TcpZcrxConfig` : full operator-tunable surface for TCP ZCRX (kernel
//   6.18+ CQE_MIXED) — REPLACES the 2c.5 chunk C `UringUdpConfig.tcp_zcrx_toggle:
//   Toggle` flat field with `tcp_zcrx: TcpZcrxConfig` sub-config sister-
//   shape avec `kpatch: KpatchConfig`. Operator TOML migrates from
//   `tcp_zcrx_toggle = "force"` to `[uring_udp.tcp_zcrx]` toggle = "force".
//   Stage 4.5 wiring reads `init.config.tcp_zcrx.{toggle, refill_ring_entries,
//   area_len, slot_size}` instead of the magic numbers.

/// §172.11.1d.3 — Default helper for `TcpZcrxConfig.toggle` serde field.
/// Produces `Toggle::Disable` (opt-in operator surface ; sister-shape avec
/// `KpatchConfig::default().enabled = false`).
const fn default_disable_toggle() -> Toggle {
    Toggle::Disable
}

/// §172.12.6 Path A — `ExternalSendConfig.external_notif_capacity` default
/// (256). Power-of-2 ≥ 64 gate enforced by `ExternalSendConfig::validate`.
/// Sizes the per-shard `ExternalSendContext` in-flight slot-table — one slot
/// per concurrent `send_external_zc` awaiting its NOTIF CQE.
const fn default_external_notif_capacity() -> u32 {
    256
}

/// §172.12.6 Path A — H2 fix-batch — Policy for the cold-tick external-send
/// WATCHDOG. The watchdog (`reclaim_external_send` → `detect_stuck_in_flight`)
/// fires when a send is detected STUCK `InFlight` across ≥ 1 cold-tick interval
/// (≈ 1 s) — i.e. its terminal CQE never arrived (kernel wedge / non-draining
/// consumer). It does NOT reclaim the slot (that would free GUP-pinned memory)
/// and it does NOT fire for completed sends (those are reclaimed directly on
/// their terminal CQE). This policy controls only the diagnostics cadence for
/// that stuck-detection signal.
///
/// `#[repr(u8)]` per project guidelines §0.3 (C-like enum, no variant data → 1 byte).
/// `#[serde(rename_all = "snake_case")]` for the TOML runbook (e.g.
/// `zc_token_drop_policy = "warn"`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
#[serde(rename_all = "snake_case")]
pub enum TokenDropPolicy {
    /// Auto (default) — the watchdog counts `zc_token_drop_pending` and emits
    /// an `eprintln!` diagnostic when it detects a stuck-in-flight send
    /// (runtime-agnostic — `eprintln!`, never `log`/`tracing`).
    #[default]
    Auto,
    /// Panic — debug builds only ; reserved for tests that want a hard failure
    /// on a stuck-in-flight send. (Production never panics — the watchdog
    /// degrades to `Warn` semantics in release.)
    Panic,
    /// Warn — always emit the `eprintln!` diagnostic on a stuck-in-flight send,
    /// in both debug and release.
    Warn,
    /// Ignore — silent (counter still bumped ; no diagnostic).
    Ignore,
}

/// §172.12.6 Path A — External-buffer `SENDMSG_ZC` send tuning (cloned from
/// the `TcpZcrxConfig` shape). Operator opt-in surface for the generalist
/// large-payload zero-copy send primitive (`send_external_zc` / `_owned`).
///
/// # Default rationale
/// `allow_external_zc = Disable` (opt-in ; requires kernel 6.1+ `SENDMSG_ZC`,
/// probed at `bind_preinited` via `caps.has_send_zc`). When the operator opts
/// in via TOML `[uring_udp.external_send]`, `bind_preinited` allocates the
/// per-shard `ExternalSendContext` in-flight slot-table sized at
/// `external_notif_capacity`.
///
/// # Threading model
/// Operator-supplied at config-load (single-thread, immutable post-boot).
/// The runtime slot-table is single-shard-owned via `&mut UringUdp`.
///
/// # Hot-path cost
/// N/A — boot-time only. The send/drain hot path reads the resolved
/// `Option<ExternalSendContext>` field, not this config.
///
/// # Forward-flags
/// Path C dynamic-register fields (`allow_dynamic_register` /
/// `external_register_slots`) are NOT added here — they land with the Path C
/// chunk (`F-§172.12.6` chunk C).
//
// project guidelines §0.3 fields-by-decreasing-size ordering :
//   1. external_notif_capacity : u32      (4 B, align 4)
//   2. allow_external_zc : Toggle         (1 B, align 1)
//   3. zc_token_drop_policy : TokenDropPolicy (1 B, align 1)
// Total : ~8 B post-alignment. Clone (not Copy) for sister-shape parity with
// the other UringUdpConfig sub-configs (TcpZcrxConfig / KpatchConfig).
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ExternalSendConfig {
    /// Operator toggle for the external-buffer `SENDMSG_ZC` path. Default
    /// `Disable` (opt-in ; requires kernel 6.1+ `SENDMSG_ZC`). `Force`
    /// propagates a boot error if the kernel lacks the capability ; `Auto`
    /// silently falls back to the non-ZC copy path (`send_external_non_zc`)
    /// when the capability is absent.
    #[serde(default = "default_disable_toggle")]
    pub allow_external_zc: Toggle,
    /// In-flight slot-table capacity. Default 256 ; must be power-of-2 and
    /// ≥ 64 (Q-LOCKED gate, sister-shape `tcp_zcrx.refill_ring_entries`).
    /// One slot per concurrent `send_external_zc` awaiting its NOTIF CQE ;
    /// `alloc` returns `None` (→ `WouldBlock` + `external_send_slot_exhausted`)
    /// when all slots are in-flight.
    #[serde(default = "default_external_notif_capacity")]
    pub external_notif_capacity: u32,
    /// H2 fix-batch — Diagnostics policy for the cold-tick external-send
    /// watchdog (a send STUCK `InFlight` across ≥ 1 cold-tick interval ; its
    /// terminal CQE never arrived). Default `Auto`. This only gates the
    /// watchdog's `eprintln!` cadence — it does not reclaim stuck slots.
    #[serde(default)]
    pub zc_token_drop_policy: TokenDropPolicy,
}

impl Default for ExternalSendConfig {
    fn default() -> Self {
        Self {
            allow_external_zc: Toggle::Disable,
            external_notif_capacity: default_external_notif_capacity(),
            zc_token_drop_policy: TokenDropPolicy::Auto,
        }
    }
}

impl ExternalSendConfig {
    /// §172.12.6 Path A — Validate the external-send tunables at config-load
    /// (multi-layer defense per dedicated validation tools). Sister-shape
    /// with [`TcpZcrxConfig::validate`] : short-circuit `Ok(())` when the
    /// feature is disabled, then gate the capacity invariant.
    ///
    /// Gates:
    /// - `allow_external_zc == Disable` ⇒ short-circuit (placeholder values
    ///   accepted for non-Linux dev builds).
    /// - `external_notif_capacity` : power-of-2 AND in `[64, 65536]`.
    pub fn validate(&self) -> io::Result<()> {
        if matches!(self.allow_external_zc, Toggle::Disable) {
            return Ok(());
        }
        if !self.external_notif_capacity.is_power_of_two() || self.external_notif_capacity < 64 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "external_send.external_notif_capacity {} must be a power-of-2 ≥ 64",
                    self.external_notif_capacity
                ),
            ));
        }
        // M3 fix-batch — UPPER bound : each slot is ~200 B (iovec + msghdr +
        // sockaddr_storage + Option<Arc> + state), so an unbounded operator
        // value (e.g. 2^31) would allocate ~400 GB at boot → OOM. Cap at 65536
        // (≈ 13 MB per shard), comfortably above any realistic concurrent
        // in-flight external-send count.
        if self.external_notif_capacity > 65_536 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "external_send.external_notif_capacity {} must be ≤ 65536 (per-slot ~200 B; \
                     larger risks boot OOM)",
                    self.external_notif_capacity
                ),
            ));
        }
        Ok(())
    }
}

/// §172.11.1d.3 — Default helper for `TcpZcrxConfig.refill_ring_entries`.
/// 1024 = production seed (Q2 LOCKED gate : power-of-2 in (0, 2^31]).
const fn default_refill_ring_entries() -> u32 {
    1024
}

/// §172.11.1d.3 — Default helper for `TcpZcrxConfig.area_len` (bytes).
/// 16 MB covers ~4096 slots × 4 KB at the default `slot_size`.
const fn default_area_len() -> usize {
    16 * 1024 * 1024
}

/// §172.11.1d.3 — Default helper for `TcpZcrxConfig.slot_size` (bytes).
/// 4096 = page-size on x86_64 / aarch64 4K configs ; ARM 16K/64K validate
/// via `sysconf(_SC_PAGESIZE)` probe (E H3 SOTA fix at validate time).
const fn default_slot_size() -> u32 {
    4096
}

/// §172.11.1d.3 — Default helper for `TcpZcrxConfig.inline_slots_per_conn`.
/// 64 = production seed for typical TCP connection burst patterns.
const fn default_inline_slots_per_conn() -> u16 {
    64
}

/// §172.11.1d.3 — Default helper for `TcpZcrxConfig.overflow_chunk_size`.
/// 64 = sister-shape avec `inline_slots_per_conn` (matched cache-line group).
const fn default_overflow_chunk_size() -> u16 {
    64
}

/// §172.11.1d.3 — Default helper for `TcpZcrxConfig.drop_deadline_ms`.
/// 5000 ms = sister-shape avec `UringUdpConfig.shutdown_deadline_ms`
/// (§172.8.17) — both bound the FLUSH_RQ + munmap × 2 sequence at Drop.
const fn default_drop_deadline_ms() -> u32 {
    5_000
}

/// §172.12.5 — Default helper for `TcpZcrxConfig.window_update_threshold`
/// (bytes). 65536 (64 KB) = 1/4 of a typical 256 KB rcvbuf ;
/// `tcp_zcrx_consume` accumulates consumed-and-refilled bytes and signals
/// the kernel to advance `rcv_wnd` once this threshold is crossed. Seeds
/// each `TcpConnCursor.window_update_threshold` at `accept_tcp_zcrx_conn`.
const fn default_window_update_threshold() -> u32 {
    65_536
}

/// §172.12.5 — Default helper for `TcpZcrxConfig.stall_deadline_ticks`.
/// 30 ticks = 30 s at the 1 Hz `cold_tick_1hz` cadence. The
/// `tick_tcp_zcrx_watchdog` force-closes a connection whose consumer has
/// not drained (`stream_pos - consumed_pos > rcvbuf/2`) for this many
/// consecutive ticks (Task #52 / I11 release-build enforcement).
const fn default_stall_deadline_ticks() -> u16 {
    30
}

/// §172.12.5 — Default helper for `TcpZcrxConfig.zerocopy_fallback` serde
/// field. `Toggle::Auto` : attempt the `TCP_ZEROCOPY_RECEIVE` getsockopt
/// software zero-copy path (kernel 4.18+, any NIC) when the io_uring
/// `OP_RECV_ZC` hardware path is unavailable (kernel < 6.18 — `has_zcrx` needs
/// CQE_MIXED per §172.12.5 chunk H — non-HPS NIC, or `toggle == Disable`).
/// Sister-shape avec the other `Toggle::Auto`
/// best-effort defaults (`huge_pages` / `mlock_pool` / `register_napi`).
const fn default_auto_toggle() -> Toggle {
    Toggle::Auto
}

/// §172.11.1d.3 — ArrivalStats operator config sub-struct.
///
/// # Sub-saga ownership
/// Sub-saga 3 chunk A introduces this single-field sub-config (sister-shape
/// avec `KpatchConfig` minimal sub-struct). The single tunable
/// `min_samples` controls the F3 confidence threshold for the per-shard
/// `ArrivalStats` instance consumed by the BAIFC (`NapiController`) and
/// ASBB (`SpinController`) controllers.
///
/// # Default rationale
/// `min_samples = 1000` mirrors `UringCoreConfig.arrival_stats_min_samples`
/// (BAIFC SOTA — ~1000 samples needed for interarrival noise resistance,
/// plan L26146). The pre-sub-saga-3 `bind_preinited` Stage 1 hardcoded
/// `ArrivalStats::new(1000)` ; sub-saga 3 chunk C wires the value from
/// `init.config.arrival_stats.min_samples` (closes
/// `F-§172.11.1d.2c-controller-config-wire`).
///
/// # Threading model
/// Operator-supplied at config-load (single-thread, immutable post-boot).
/// `ArrivalStats` (the runtime consumer) is `!Sync` per
/// `assert_not_impl_any!` discipline ; this config is only read at
/// `bind_preinited` Stage 1 to seed the runtime instance.
///
/// # Forward-flags
/// `F-§172.11.1d.2c-controller-config-wire` ✅ closed FINAL en sub-saga 3
/// chunk C (this sub-config + 3 sister sub-configs `timeout` / `napi` /
/// `spin` wired in `bind_preinited` Stage 1). Saga 37 cleanup retired the
/// `timeout` / `napi` / `spin` consumers (now redundant duplicates of
/// `ServerConfig.{napi_controller, spin_controller}` consumed via
/// `QuicheShardSpawnConfig` post-saga 36 ASBB shard-tick-wire) ; only the
/// `arrival_stats` consumer (this sub-config) remains active on
/// `bind_preinited`. The 3 retired sub-configs remain on `UringUdpConfig`
/// for TOML schema stability ; future saga to converge with the top-level
/// fields is forward-flagged.
///
/// # Generalist transport applicability
/// Pattern réutilisable for any single-tunable confidence threshold of an
/// adaptive controller. HTTP server p99 latency tracker / CDN edge stat
/// aggregator / broker rate limiter designs consume identique structure.
///
/// # Scope deviations
/// None — design as locked in spec §0 Q5 SOTA.
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ArrivalStatsConfig {
    /// Minimum sample count for adaptive smoothing. Default 1000 (matches
    /// hardcoded value in 2c `bind_preinited` Stage 1 — preserves existing
    /// behavior when operator doesn't override). Lower than 1000 = noisy
    /// p95 estimate ; higher = slower controller reaction at boot warm-up.
    /// Bounded above (1_000_000) to catch operator typos.
    #[serde(default = "default_arrival_stats_min_samples")]
    pub min_samples: u32,
}

impl Default for ArrivalStatsConfig {
    fn default() -> Self {
        Self {
            min_samples: default_arrival_stats_min_samples(),
        }
    }
}

impl ArrivalStatsConfig {
    /// Validates the arrival-stats sub-config. Called transitively from
    /// `UringUdpConfig::validate`.
    ///
    /// Fails if:
    /// - `min_samples == 0` : disables F3 confidence threshold ; controllers
    ///   would see a p95 from the very first sample (noisy non-actionable
    ///   signal). Sister-shape avec
    ///   `UringCoreConfig::validate` rejection of zero `arrival_stats_min_samples`.
    /// - `min_samples > 1_000_000` : would never converge under any realistic
    ///   shard load (operator typo guard).
    pub fn validate(&self) -> io::Result<()> {
        if self.min_samples == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "arrival_stats.min_samples == 0 — disables F3 confidence \
                 threshold (noisy non-actionable signal)",
            ));
        }
        if self.min_samples > 1_000_000 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "arrival_stats.min_samples {} > 1_000_000 — would never \
                     converge under realistic shard load (operator typo?)",
                    self.min_samples
                ),
            ));
        }
        Ok(())
    }
}

/// §172.11.1d.3 — TCP ZCRX (Zero-Copy Receive) operator config sub-struct.
///
/// # Sub-saga ownership
/// Sub-saga 3 chunk A introduces this sub-config. REPLACES the 2c.5 chunk C
/// `UringUdpConfig.tcp_zcrx_toggle: Toggle` flat field with the full
/// operator-tunable surface : NIC binding (`nic_name`) + sizing
/// (`refill_ring_entries` / `area_len` / `slot_size` / `inline_slots_per_conn`
/// / `overflow_chunks` / `overflow_chunk_size`) + drop deadline
/// (`drop_deadline_ms`). Sister-shape avec `KpatchConfig` sub-config of
/// `UringUdpConfig` (granular operator override via TOML
/// `[uring_udp.tcp_zcrx]`).
///
/// # Default rationale
/// `toggle = Disable` (opt-in opérateur surface ; requires kernel 6.18+
/// (CQE_MIXED) + ZCRX-capable NIC). When operator opts in via TOML, the boot-time
/// `preinit_shards` (sub-saga 3 chunk B) resolves `nic_name` → `if_idx`
/// via `libc::if_nametoindex(2)` and pre-allocates the per-shard ZCRX
/// pool triplet (inline + overflow + cursors) in Step 8.
///
/// # Threading model
/// Operator-supplied at config-load (single-thread, immutable post-boot).
/// Per-shard `if_rxq` defaults to `shard_idx` (1:1 mapping convention —
/// sister-shape avec most multi-queue NIC RSS layouts) ; future
/// operator-supplied per-shard array gated by forward-flag
/// `F-§172.11.1d.3-per-shard-rxq-mapping`.
///
/// # Hot-path cost
/// N/A — boot-time only. `preinit_shards` resolution + pool allocation are
/// O(N_shards) one-shot cost.
///
/// # Forward-flags
/// `F-§172.11.1d.2c.5-tcp-zcrx-config-tunable` ✅ closed FINAL en sub-saga 3
/// chunk A (this sub-config replaces the hardcoded 1024/16 MB/4096 magic
/// numbers from 2c.5 chunk C Stage 4.5 wiring).
/// `F-§172.11.1d.2c.5-tcp-zcrx-config-validate` ✅ closed FINAL en sub-saga 3
/// chunk A (`validate()` mirrors `ZcrxContext::new_tcp` constructor gate
/// at config-load time).
/// `F-§172.11.1d.3-per-shard-rxq-mapping` (NEW) — operator-supplied
/// `if_rxq` array vs auto-mapping `shard_idx` ; future evolution if
/// multi-NIC heterogeneous queue mapping needed.
///
/// # Generalist transport applicability
/// Pattern réutilisable for any operator-tunable kernel zero-copy primitive
/// requiring NIC binding + slot sizing + drop deadline. AF_XDP (§174b) +
/// io_uring fixed-buffer recv (§172.4) designs consume identique structure.
///
/// # Scope deviations
/// Q1 LOCKED `drop_deadline_ms` range [1000, 30000] mirrors
/// `shutdown_deadline_ms` (§172.8.17) — both gate Drop semantics in the
/// FLUSH_RQ path. Q2 LOCKED operator-supplied `nic_name` resolved
/// once-per-boot in `preinit_shards` Step 2 (vs once-per-shard at
/// `bind_preinited` ; the spec rejected the latter as redundant work).
/// Q7 LOCKED validate gate mirrors constructor (multi-layer defense
/// per dedicated validation tools).
//
// project guidelines §0.3 fields-by-decreasing-size ordering (`f64 before f32 before u8` heuristic) :
//    1. nic_name : ArrayString<16>     (20 B, align 4)
//    2. area_len : usize                (8  B, align 8)
//    3. refill_ring_entries : u32       (4  B, align 4)
//    4. slot_size : u32                 (4  B, align 4)
//    5. drop_deadline_ms : u32          (4  B, align 4)
//    6. window_update_threshold : u32   (4  B, align 4)  §172.12.5
//    7. inline_slots_per_conn : u16     (2  B, align 2)
//    8. overflow_chunks : u16           (2  B, align 2)
//    9. overflow_chunk_size : u16       (2  B, align 2)
//   10. stall_deadline_ticks : u16      (2  B, align 2)  §172.12.5
//   11. toggle : Toggle                 (1  B, align 1)
//   12. zerocopy_fallback : Toggle      (1  B, align 1)  §172.12.5
// Total : ~56 B post-alignment (largest field at align 8 forces 8-multiple).
// > 32 B threshold per project guidelines §0.3 ⇒ Clone-only (no Copy derive).
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct TcpZcrxConfig {
    /// NIC interface name (e.g. `"eth0"`, `"ens1f0"`). Resolved to `if_idx`
    /// via `libc::if_nametoindex(2)` at `preinit_shards` Step 2 (once for
    /// all shards, sub-saga 3 chunk B). Empty when `toggle == Disable`.
    /// ASCII-only (kernel C-string interface rejects non-ASCII). Max 16
    /// bytes per `IFNAMSIZ` kernel limit ; `ArrayString<16>` stack-
    /// allocated zero-alloc.
    #[serde(default)]
    pub nic_name: ArrayString<16>,
    /// ZCRX area size in bytes. Default 16 MB. Must be page-multiple
    /// (`area_len % slot_size == 0`, no partial slot at end). Larger area
    /// = more in-flight DMA buffers ; smaller = lower NIC ring pressure
    /// at the cost of refill rate.
    #[serde(default = "default_area_len")]
    pub area_len: usize,
    /// Refill ring entries (Q2 LOCKED gate : power-of-2 in (0, 2^31]).
    /// Default 1024. Production 1024-4096 typical. Mirrors the kernel
    /// `IORING_ZCRX_RQ_ENTRIES` parameter.
    #[serde(default = "default_refill_ring_entries")]
    pub refill_ring_entries: u32,
    /// ZCRX slot size in bytes. Default 4096 (page-size on x86_64 / aarch64
    /// 4K configs). Must be ≥ page-size + page-multiple. ARM 16K/64K page
    /// configs validate via `sysconf(_SC_PAGESIZE)` probe at runtime
    /// (E H3 SOTA fix).
    #[serde(default = "default_slot_size")]
    pub slot_size: u32,
    /// Q1 LOCKED Drop deadline (ms). Default 5000 ; range [1000, 30000].
    /// Sister-shape avec `shutdown_deadline_ms` (§172.8.17) — both bound
    /// the FLUSH_RQ + munmap × 2 sequence at `ZcrxContext::Drop`.
    #[serde(default = "default_drop_deadline_ms")]
    pub drop_deadline_ms: u32,
    /// §172.12.5 — Window-update threshold (bytes). Default 65536 (64 KB) ;
    /// range (0, `area_len`]. `tcp_zcrx_consume` accumulates consumed-and-
    /// refilled bytes and signals the kernel to advance `rcv_wnd` once this
    /// many bytes are crossed (refill == implicit TCP window update). Seeds
    /// `TcpConnCursor.window_update_threshold` at `accept_tcp_zcrx_conn`.
    /// NOTE (E-review FB-m7) : this only gates the `charting_tcp_zcrx_window_updates_total`
    /// COUNTER cadence (one increment per threshold of bytes) — refills still
    /// happen per consumed slot regardless. A value approaching `area_len`
    /// batches so aggressively the counter reads ~0 while window advances
    /// continue ; keep it ≪ `area_len` (default 64 KB ≈ 1/4 of a 256 KB rcvbuf)
    /// for a meaningful metric.
    #[serde(default = "default_window_update_threshold")]
    pub window_update_threshold: u32,
    /// Tier 1 inline slots per connection. Default 64 ; cap 4096. Consumed
    /// at `preinit_shards` Step 8 to size the per-shard `ShardInlinePool`.
    #[serde(default = "default_inline_slots_per_conn")]
    pub inline_slots_per_conn: u16,
    /// Tier 2 overflow chunks count. `0` = auto-resolve at `resolve()` time
    /// from `(max_connections / 8).clamp(16, 2048)` when `toggle != Disable`.
    /// Operator can override with explicit value.
    #[serde(default)]
    pub overflow_chunks: u16,
    /// Tier 2 overflow chunk size (slots per chunk). Default 64 ; range
    /// [16, 1024]. Consumed at `preinit_shards` Step 8 to size each
    /// `OverflowChunkPool` chunk.
    #[serde(default = "default_overflow_chunk_size")]
    pub overflow_chunk_size: u16,
    /// §172.12.5 — Stall watchdog deadline (1 Hz `cold_tick_1hz` ticks).
    /// Default 30 ; range [1, 3600]. `tick_tcp_zcrx_watchdog` force-closes a
    /// connection whose consumer has not drained (`stream_pos - consumed_pos
    /// > rcvbuf/2`) for this many consecutive ticks (Task #52 / I11
    /// release-build enforcement). `0` is rejected (would force-close on the
    /// first stalled tick) ; disable the watchdog via `toggle == Disable`.
    #[serde(default = "default_stall_deadline_ticks")]
    pub stall_deadline_ticks: u16,
    /// Operator-supplied toggle. Default `Disable` (opt-in surface ;
    /// requires kernel 6.18+ (CQE_MIXED) + ZCRX-capable NIC). `Force` propagates
    /// `LinuxUringSetupError::ZcrxSetup` Err if pools missing or kernel
    /// rejects ; `Auto` falls back to `TCP_ZEROCOPY_RECEIVE` setsockopt
    /// with `udp.tcp_zerocopy_fallback_active = true` and counter
    /// `zcrx_setup_auto_fallback` bumped.
    #[serde(default = "default_disable_toggle")]
    pub toggle: Toggle,
    /// §172.12.5 — `TCP_ZEROCOPY_RECEIVE` getsockopt software-fallback path
    /// selector (kernel 4.18+, any NIC). Arms `tcp_zerocopy_fallback_active`
    /// (B+C-review FB3 semantics, wired at `bind_preinited` Stage 4.5) :
    /// - `Auto` (default) : arm ONLY as a fallback when an io_uring `OP_RECV_ZC`
    ///   attempt was made (`toggle != Disable`) and failed. The DEFAULT pairing
    ///   `toggle = Disable` + `Auto` does NOT arm — it means "no TCP ZCRX
    ///   intent", so a plain UDP/QUIC shard never spuriously arms a TCP path.
    /// - `Force` : explicit software-only intent — arm whenever the io_uring
    ///   path is inactive, INCLUDING `toggle = Disable` (run the software path
    ///   alone, no HPS NIC). This is how you select the standalone fallback.
    /// - `Disable` : never arm (classic `recvmsg`).
    ///
    /// Orthogonal to `toggle` (the io_uring path) : run io_uring ZCRX with
    /// `zerocopy_fallback = Disable`, or the software path alone with
    /// `toggle = Disable` + `zerocopy_fallback = Force`.
    #[serde(default = "default_auto_toggle")]
    pub zerocopy_fallback: Toggle,
}

impl Default for TcpZcrxConfig {
    fn default() -> Self {
        Self {
            nic_name: ArrayString::new(),
            area_len: default_area_len(),
            refill_ring_entries: default_refill_ring_entries(),
            slot_size: default_slot_size(),
            drop_deadline_ms: default_drop_deadline_ms(),
            window_update_threshold: default_window_update_threshold(),
            inline_slots_per_conn: default_inline_slots_per_conn(),
            // Auto-resolve at `resolve(max_connections)` ; explicit 0 sentinel.
            overflow_chunks: 0,
            overflow_chunk_size: default_overflow_chunk_size(),
            stall_deadline_ticks: default_stall_deadline_ticks(),
            toggle: Toggle::Disable,
            zerocopy_fallback: default_auto_toggle(),
        }
    }
}

impl TcpZcrxConfig {
    /// §172.11.1d.3 — Resolve auto-sentinels. Currently :
    /// `overflow_chunks == 0 && toggle != Disable` ⇒
    /// `overflow_chunks = (max_connections / 8).clamp(16, 2048)`.
    /// Idempotent : a second call with the same `max_connections` is a
    /// no-op once `overflow_chunks > 0`. Called by
    /// `UringUdpConfig::resolve(max_connections)` BEFORE `validate()` so
    /// the validate gate sees the resolved value.
    pub fn resolve(&mut self, max_connections: u32) {
        if self.overflow_chunks == 0 && !matches!(self.toggle, Toggle::Disable) {
            let auto = (max_connections / 8).clamp(16, 2048);
            self.overflow_chunks = auto as u16;
        }
    }

    /// §172.11.1d.3 + Q7 LOCKED — Mirrors `ZcrxContext::new_tcp`
    /// constructor gate at config-load time per
    /// dedicated validation tools multi-layer defense rail. Operator
    /// gets early errors at boot config-load instead of mid-shard-spawn.
    ///
    /// Gates (sister-shape avec `ZcrxContext::new_tcp` Step 1 + Step 1.5) :
    /// - `toggle == Disable` ⇒ short-circuit (config can be pre-staged with
    ///   placeholder values for non-Linux dev builds).
    /// - `refill_ring_entries` : power-of-2 in (0, 2^31] (Q2 LOCKED).
    /// - `slot_size` : ≥ runtime `sysconf(_SC_PAGESIZE)` + page-multiple
    ///   (E H3 SOTA — ARM 16K/64K page support).
    /// - `area_len` : > 0 + divisible by `slot_size` (B+C M8 — no partial
    ///   slot at end).
    /// - `nic_name` : non-empty + ASCII-only (`if_nametoindex(2)` C-string).
    /// - `inline_slots_per_conn` : in (0, 4096].
    /// - `overflow_chunk_size` : in [16, 1024].
    /// - `drop_deadline_ms` : in [1000, 30000].
    /// - `window_update_threshold` : in (0, `area_len`] (§172.12.5).
    /// - `stall_deadline_ticks` : in [1, 3600] (§172.12.5).
    pub fn validate(&self) -> io::Result<()> {
        if matches!(self.toggle, Toggle::Disable) {
            return Ok(());
        }
        // Q2 LOCKED refill mask invariant.
        if self.refill_ring_entries == 0
            || !self.refill_ring_entries.is_power_of_two()
            || self.refill_ring_entries > (1u32 << 31)
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "tcp_zcrx.refill_ring_entries {} must be power-of-2 in (0, 2^31]",
                    self.refill_ring_entries
                ),
            ));
        }
        // E H3 SOTA — runtime page-size probe (ARM 16K/64K compat).
        // Non-Unix builds (Windows dev path) fallback to the canonical 4096.
        let page_size: usize = {
            #[cfg(unix)]
            {
                // SAFETY (F9-A1) : sysconf(2) is POSIX.1 thread-safe with no
                // side effects ; returns -1 on Err with errno set, treated
                // as fallback to 4096 (worst case : pessimistic on ARM 64K
                // but doesn't break the gate).
                let raw = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
                if raw <= 0 {
                    4096_usize
                } else {
                    raw as usize
                }
            }
            #[cfg(not(unix))]
            {
                4096_usize
            }
        };
        if self.slot_size == 0
            || (self.slot_size as usize) < page_size
            || !(self.slot_size as usize).is_multiple_of(page_size)
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "tcp_zcrx.slot_size {} must be >= {} (sysconf page-size) and page-multiple",
                    self.slot_size, page_size
                ),
            ));
        }
        // B+C M8 — area_len + slot_size divisibility (no partial slot at end).
        if self.area_len == 0 || !self.area_len.is_multiple_of(self.slot_size as usize) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "tcp_zcrx.area_len {} must be > 0 and divisible by slot_size {} (no partial slot at area end)",
                    self.area_len, self.slot_size
                ),
            ));
        }
        // nic_name validation (mirrored at preinit_shards Step 2).
        if self.nic_name.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "tcp_zcrx.nic_name must be non-empty when toggle != Disable",
            ));
        }
        if !self.nic_name.chars().all(|c| c.is_ascii() && c != '\0') {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "tcp_zcrx.nic_name {:?} must be ASCII-only (if_nametoindex C-string compat)",
                    self.nic_name.as_str()
                ),
            ));
        }
        // Tier 1 sizing.
        if self.inline_slots_per_conn == 0 || self.inline_slots_per_conn > 4096 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "tcp_zcrx.inline_slots_per_conn {} must be in (0, 4096]",
                    self.inline_slots_per_conn
                ),
            ));
        }
        // Tier 2 chunk size bounds.
        if !(16..=1024).contains(&self.overflow_chunk_size) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "tcp_zcrx.overflow_chunk_size {} must be in [16, 1024]",
                    self.overflow_chunk_size
                ),
            ));
        }
        // E C1 drop deadline bounds (sister with shutdown_deadline_ms §172.8.17).
        if !(1_000..=30_000).contains(&self.drop_deadline_ms) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "tcp_zcrx.drop_deadline_ms {} must be in [1000, 30000] ms (sister-shape avec shutdown_deadline_ms §172.8.17)",
                    self.drop_deadline_ms
                ),
            ));
        }
        // §172.12.5 — window-update threshold : (0, area_len]. A zero
        // threshold would request a window update every byte (pathological) ;
        // a value above `area_len` can never be reached (the whole shard area
        // bounds the bytes a connection can have outstanding).
        if self.window_update_threshold == 0
            || (self.window_update_threshold as usize) > self.area_len
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "tcp_zcrx.window_update_threshold {} must be in (0, area_len={}]",
                    self.window_update_threshold, self.area_len
                ),
            ));
        }
        // §172.12.5 — stall watchdog deadline : [1, 3600] ticks (1 Hz). `0`
        // would force-close on the first stalled tick ; 3600 = 1 h ceiling
        // (disable the watchdog via `toggle == Disable`, not a near-infinite
        // deadline). Sister-shape avec the `incoming_cpu_rebind.interval_ns`
        // [1 s, 1 h] bound rationale.
        if !(1..=3_600).contains(&self.stall_deadline_ticks) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "tcp_zcrx.stall_deadline_ticks {} must be in [1, 3600] (1 Hz ticks)",
                    self.stall_deadline_ticks
                ),
            ));
        }
        Ok(())
    }
}

/// `F-§172.11.4-incoming-cpu-bind-runtime-recheck` — Sub-config for the
/// runtime `setsockopt(SO_INCOMING_CPU)` rebind probe driver (see
/// `charting-transport/src/base/incoming_cpu_rebind.rs`). Sister-shape with
/// `KpatchConfig` minimal sub-struct (`UringUdpConfig.kpatch`). Single
/// field `interval_ns` — gates the rate-limit cadence between successive
/// probes when the boot-time bind failed.
///
/// # Default rationale
/// `interval_ns = 60 s` — sister-shape with `KpatchConfig::reprobe_interval_ns`
/// (also 60 s) ; cold-path cost ~1 syscall per minute when bind is still
/// failing, ~3 cycles per `cold_tick_1hz` invocation when already bound
/// (gate 2 short-circuit). Operators rarely need to override.
///
/// # Validation gate
/// `interval_ns` must be in `[1 s, 1 h]` :
/// - Lower bound 1 s avoids pathological tight loops (e.g. operator TOML
///   typo `interval_ns = 60` interpreted as 60 ns).
/// - Upper bound 1 h prevents effective-disable via configuration —
///   operators should set `incoming_cpu_bind = Toggle::Disable` to
///   disable the probe entirely (boot-time + runtime) rather than
///   slowing it to a near-zero rate.
///
/// # Threading model
/// Operator-supplied at config-load (single-thread, immutable post-boot).
/// Captured by `bind_preinited` Stage 1 into `UringUdp.incoming_cpu_rebind_interval_ns` ;
/// the rebind tick reads this field from the shard owner.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IncomingCpuRebindConfig {
    /// Rate-limit interval in nanoseconds between successive rebind probe
    /// attempts. Default 60_000_000_000 (60 s). Sister-shape with
    /// `KpatchConfig::reprobe_interval_ns` default. Validated `1 s ≤ x ≤ 1 h`.
    #[serde(default = "default_incoming_cpu_rebind_interval_ns")]
    pub interval_ns: u64,
}

fn default_incoming_cpu_rebind_interval_ns() -> u64 {
    60_000_000_000
}

impl Default for IncomingCpuRebindConfig {
    fn default() -> Self {
        Self {
            interval_ns: default_incoming_cpu_rebind_interval_ns(),
        }
    }
}

impl IncomingCpuRebindConfig {
    /// `F-§172.11.4-incoming-cpu-bind-runtime-recheck` — Validate the
    /// `interval_ns` bound `[1 s, 1 h]`. Called by `UringUdpConfig::validate`
    /// via `self.incoming_cpu_rebind.validate().map_err(...)` wrapper that
    /// prepends `uring_udp.incoming_cpu_rebind :` context (sister-shape
    /// with the `rx_habss.validate().map_err(...)` + `tx_habss.validate().map_err(...)`
    /// wrapper pattern ; gated by
    /// `uring_udp_config_propagates_incoming_cpu_rebind_validation_errors`
    /// test).
    pub fn validate(&self) -> io::Result<()> {
        const MIN_INTERVAL_NS: u64 = 1_000_000_000;
        const MAX_INTERVAL_NS: u64 = 3_600_000_000_000;
        if self.interval_ns < MIN_INTERVAL_NS || self.interval_ns > MAX_INTERVAL_NS {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "incoming_cpu_rebind.interval_ns {} must be in [{}, {}] (1 s to 1 h)",
                    self.interval_ns, MIN_INTERVAL_NS, MAX_INTERVAL_NS
                ),
            ));
        }
        Ok(())
    }
}

// ── §172.12.3.3 — Pool adaptive sizing controller config ────────────────
//
// `PoolAdaptiveConfig` + `PoolAdaptiveMode` are ALWAYS compiled (NOT behind
// `#[cfg(feature = "pool-adaptive")]`) : TOML parsing + the boot fail-fast
// (`Adaptive` mode requested while the feature is compiled out → reject)
// must see these types unconditionally. Only the consumer machinery
// (`base::psi::PsiReader`, `base::pool::adaptive::PoolAdaptiveController`,
// the `UringUdp.adaptive_controller` field + cold-tick call) is feature-gated.

/// §172.12.3.3 — Pool adaptive sizing mode. Selects whether the per-shard
/// [`PoolAdaptiveController`] resizes payload-pool tiers at runtime.
///
/// Default = [`Static`](Self::Static) (trading / HFT : predictable memory, no
/// jitter, zero PSI syscall). [`Adaptive`](Self::Adaptive) is the
/// general-network opt-in (PSI + watermark-driven grow/shrink).
///
/// [`PoolAdaptiveController`]: crate::base::pool::adaptive::PoolAdaptiveController
// `Default` derived via `#[default]` on `Static` (sister-shape with `Toggle`'s
// `#[default] Auto`) — trading default : no surprise reconfiguration under load.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PoolAdaptiveMode {
    /// TOML `"static"` — no runtime adaptation ; pools stay at
    /// `slot_count_initial` for the shard lifetime (trading preset).
    #[default]
    Static,
    /// TOML `"adaptive"` — grow/shrink tiers via PSI + watermarks on the
    /// 1 Hz cold tick. Requires the `pool-adaptive` Cargo feature (boot
    /// fail-fast otherwise).
    Adaptive,
}

/// §172.12.3.3 — Operator-tunable thresholds for the per-shard
/// [`PoolAdaptiveController`] (cold-tick payload-pool resize policy).
///
/// Consumed at shard boot by `PoolAdaptiveController::new` and on every
/// controller cold tick. `min_reconfigure_interval_ns` debounces grow/shrink
/// (no resize fires within this window of the previous one).
///
/// [`PoolAdaptiveController`]: crate::base::pool::adaptive::PoolAdaptiveController
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PoolAdaptiveConfig {
    /// Static (default, trading) vs Adaptive (general network).
    pub mode: PoolAdaptiveMode,
    /// Grow when per-tier utilisation `> grow_watermark_pct %` (of the
    /// runtime cap) is sustained for `grow_sustained_ticks` ticks. Default 75.
    pub grow_watermark_pct: u8,
    /// Number of consecutive cold ticks utilisation must stay above
    /// `grow_watermark_pct` before a grow fires (debounces spikes). Default 3.
    pub grow_sustained_ticks: u32,
    /// Grow step as a percentage of the current cap (`new = cap × (100 +
    /// factor) / 100`, clamped to the tier ceiling). Default 50 (= ×1.5).
    pub grow_factor_pct: u32,
    /// Shrink when utilisation `< shrink_watermark_pct %` is sustained for
    /// `shrink_sustained_ticks` ticks. Default 25.
    pub shrink_watermark_pct: u8,
    /// Consecutive low-utilisation ticks before a (non-pressure) shrink fires.
    /// Longer than grow's (shrink is conservative — keep headroom). Default 30.
    pub shrink_sustained_ticks: u32,
    /// Shrink step as a percentage of the current cap (`new = cap × (100 −
    /// factor) / 100`, clamped UP to the tier floor). Default 25 (= ×0.75).
    pub shrink_factor_pct: u32,
    /// PSI `some avg10` threshold (`%`) above which a shrink is forced
    /// aggressively (`shrink_sustained_ticks` bypassed → 1 tick) AND the
    /// HABSS `psi_force_min` backpressure latch is set
    /// (`F-§172.12.3-psi-force-cap`). Default 80.
    pub pressure_shrink_threshold_psi: u8,
    /// Minimum nanoseconds between two resizes (grow OR shrink), shard-wide.
    /// Debounces flapping. Default 5 s.
    pub min_reconfigure_interval_ns: u64,
}

impl Default for PoolAdaptiveConfig {
    fn default() -> Self {
        Self {
            mode: PoolAdaptiveMode::Static, // trading default
            grow_watermark_pct: 75,
            grow_sustained_ticks: 3,
            grow_factor_pct: 50,
            shrink_watermark_pct: 25,
            shrink_sustained_ticks: 30,
            shrink_factor_pct: 25,
            pressure_shrink_threshold_psi: 80,
            min_reconfigure_interval_ns: 5_000_000_000, // 5 s
        }
    }
}

impl PoolAdaptiveConfig {
    /// §172.12.3.3 — Validate the adaptive thresholds. Called by
    /// `UringUdpConfig::validate` via `self.pool_adaptive.validate().map_err(...)`
    /// (sister-shape with the `incoming_cpu_rebind` / `rx_habss` wrappers).
    ///
    /// Bounds are anti-overflow / anti-underflow guards on the `tick()`
    /// arithmetic `cap × (100 ± factor) / 100` (a `shrink_factor_pct ≥ 100`
    /// would underflow `100 − factor` ; a runaway `grow_factor_pct` would
    /// overflow). Validation runs even when `pool-adaptive` is compiled out
    /// (the config is always parsed).
    pub fn validate(&self) -> io::Result<()> {
        // §172.12.3.3 — Boot fail-fast : `Adaptive` requested but the
        // controller machinery is compiled out. Refuse rather than silently
        // running Static (operator asked for adaptation ; honour it or stop).
        // `ErrorKind::Unsupported` is the canonical "feature absent" signal
        // (cf. config.rs L49). When `pool-adaptive` IS compiled this branch
        // vanishes (zero cost).
        #[cfg(not(feature = "pool-adaptive"))]
        if self.mode == PoolAdaptiveMode::Adaptive {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "pool_adaptive.mode = adaptive requires the `pool-adaptive` Cargo feature (compiled out in this build)",
            ));
        }
        if self.grow_watermark_pct <= self.shrink_watermark_pct || self.grow_watermark_pct > 99 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "pool_adaptive.grow_watermark_pct {} must satisfy shrink_watermark_pct ({}) < grow_watermark_pct <= 99",
                    self.grow_watermark_pct, self.shrink_watermark_pct
                ),
            ));
        }
        if self.shrink_factor_pct == 0 || self.shrink_factor_pct > 99 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "pool_adaptive.shrink_factor_pct {} must be in [1, 99] (0 = no-op, >= 100 underflows the cap × (100 - factor) arithmetic)",
                    self.shrink_factor_pct
                ),
            ));
        }
        if self.grow_factor_pct == 0 || self.grow_factor_pct > 1000 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "pool_adaptive.grow_factor_pct {} must be in [1, 1000] (0 = no-op, > 1000% per tick = unrealistic)",
                    self.grow_factor_pct
                ),
            ));
        }
        if self.pressure_shrink_threshold_psi > 100 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "pool_adaptive.pressure_shrink_threshold_psi {} must be in [0, 100] (PSI some avg10 is a percentage)",
                    self.pressure_shrink_threshold_psi
                ),
            ));
        }
        Ok(())
    }
}

impl Default for UringUdpConfig {
    fn default() -> Self {
        Self {
            send_buffer: 2 * 1024 * 1024,
            recv_buffer: 2 * 1024 * 1024,
            gso: Toggle::Auto,
            udp_max_segments: 0, // auto → caps.udp_max_segments au boot
            gro: Toggle::Auto,
            zerocopy: Toggle::Auto,
            zerocopy_min_bytes: 2048,
            zerocopy_min_batch: 4,
            // §172.8.9b-inline-release — default 256 (= min facade pool
            // rotation guarantee at the threshold). Actual rotation period
            // = `min(S, threshold) / send_rate` where S is the operator-
            // configured `packet_pool.slot_count` ; default S=512 + 100K/sec
            // → 5.12 ms vs ~1 ms kernel completion. 0 disables. See
            // `default_inline_release_min_pool_size()` rustdoc canonical
            // rationale + R1-M5 fix.
            inline_release_min_pool_size: default_inline_release_min_pool_size(),
            recv_multishot: Toggle::Auto,
            rx_pool_ceiling_pct: 75,
            packet_pool: PacketBufPoolConfig {
                slot_count: 512,
                slot_size: 2048,
                ..Default::default()
            },
            pbr: UringPbrConfig::default(),
            shutdown_deadline_ms: 5_000,
            // §172.10.2 — `None` = first-touch only ; le caller (shard
            // runtime) substitue par `detect_local_numa_node()` au boot
            // quand l'opérateur n'a pas surchargé via TOML.
            shard_numa_node: None,
            // §172.10.5 — `Auto` = silent attempt post warmup gate.
            thp_collapse: Toggle::Auto,
            // §172.10.4 — Default sub-config (PMTU bounds + ICMP rate-limit).
            errqueue: ErrqueueConfig::default(),
            // §172.10.3 — defaut `Disable` : NIC-dependent (PHC + ethtool -T
            // probe operateur). Opt-in via TOML quand l'operateur a verifie
            // SOF_TIMESTAMPING_TX_HARDWARE / RX_HARDWARE.
            hw_timestamping: Toggle::Disable,
            // §172.10.3 — Hardware (Option A, defaut). Bascule Software via
            // TOML quand PHC indisponible (deploiement sans phc2sys).
            hw_timestamping_mode: HwTsMode::default(),
            // §172.10.3 — 4096 entries (~64 KB par shard). Couvre confortablement
            // 100K-500K pps. Bumper en TOML si tx_ts_late_arrival > 1%.
            tx_ts_tracker_entries: default_tx_ts_tracker_entries(),
            // §172.11.4 — Auto : silent fallback si kernel sans IP_RECVTOS
            // (observability-positive primitive). Sister-shape avec huge_stack.
            ecn: Toggle::Auto,
            // §172.11.4 — Auto : silent fallback si kernel < 3.19 ou
            // sched_getcpu echoue ; aucune obligation operateur de pinner
            // les shards 1:1 (multi-shard sur cpuset partage reste valide).
            incoming_cpu_bind: Toggle::Auto,
            // §172.11.1d.4 — Auto : best-effort SO_REUSEPORT multi-shard
            // ready ; silent fallback ENOPROTOOPT/EOPNOTSUPP/EINVAL pour
            // single-shard ou kernel < 3.9. Force pour operator-explicit
            // multi-shard requirement, Disable pour bind-exclusif.
            so_reuseport: Toggle::Auto,
            // §172.12.4 + §172.11.1d.2c — Default disabled (opt-in
            // opérateur surface, kpatch awareness only utile si l'host
            // a livepatch active).
            kpatch: crate::base::kpatch::KpatchConfig::default(),
            // §172.11.1d.3 — `arrival_stats` sub-config (sister-shape
            // avec kpatch sub-config). Saga 38 retired the 3 sister
            // sub-configs `timeout` / `napi` / `spin` (consumers dropped
            // in saga 37 ; active config lives on top-level `ServerConfig`).
            arrival_stats: ArrivalStatsConfig::default(),
            // §172.11.1d.3 — Default Disable (opt-in opérateur surface —
            // requires kernel 6.18+ (CQE_MIXED) + ZCRX-capable NIC + per-shard
            // NIC RX queue assignment via UringUdpInit triplet). REPLACES 2c.5
            // chunk C flat `tcp_zcrx_toggle: Toggle::Disable`.
            tcp_zcrx: TcpZcrxConfig::default(),
            // §172.12.6 Path A — external-buffer SENDMSG_ZC send sub-config
            // default (allow_external_zc = Disable, opt-in).
            external_send: ExternalSendConfig::default(),
            // §172.11.1d.6b — HABSS sub-controllers per direction. Default
            // canonical (cap_min=4, cap_max=512, 100 Hz tick gate). Sister-
            // shape with arrival_stats/timeout/napi/spin/kpatch defaults.
            rx_habss: crate::io::linux_uring::habss::HabssConfig::default(),
            tx_habss: crate::io::linux_uring::habss::HabssConfig::default(),
            // §172.12.1 — Auto : probe SO_ATTACH_REUSEPORT_CBPF + shard_count > 1.
            // BpfReuseport mode by default when forced (recommended software-cBPF
            // path). 8-byte DCID matches our QUIC server CID generator.
            cid_steering: Toggle::Auto,
            cid_steering_mode: crate::io::cid_steering::CidSteeringMode::BpfReuseport,
            dcid_length: 8,
            // `F-§172.11.4-incoming-cpu-bind-runtime-recheck` — Default
            // 60 s interval (sister-shape with KpatchConfig::reprobe_interval_ns).
            // Operator-tunable via TOML `[uring_udp.incoming_cpu_rebind]`.
            incoming_cpu_rebind: IncomingCpuRebindConfig::default(),
            // §172.12.3.3 — Default `mode = Static` (trading : no runtime
            // pool resize). Operator opts into Adaptive via TOML
            // `[uring_udp.pool_adaptive]` (requires the `pool-adaptive`
            // feature — boot fail-fast otherwise).
            pool_adaptive: PoolAdaptiveConfig::default(),
        }
    }
}

impl UringUdpConfig {
    /// §172.11.1d.3 — Resolve auto-sentinels in sub-configs. Called by the
    /// caller (sub-saga 4 server boot wire-in) BEFORE `validate()` so the
    /// validate gate sees the resolved values. Currently propagates only
    /// to `tcp_zcrx.resolve(max_connections)` (auto-resolves
    /// `overflow_chunks=0` to `(max_connections / 8).clamp(16, 2048)`).
    pub fn resolve(&mut self, max_connections: u32) {
        self.tcp_zcrx.resolve(max_connections);
    }

    /// Validates the UDP backend config. Called at boot before
    /// `preflight_and_build_udp`.
    ///
    /// Recurses into `pbr.validate()` (§172.4), `packet_pool.validate()`
    /// (§172.5 mlock × huge_pages matrix), `errqueue.validate()` (§172.10.4),
    /// and the 5 §172.11.1d.3 sub-configs (`arrival_stats` / `timeout` /
    /// `napi` / `spin` / `tcp_zcrx`).
    pub fn validate(&self) -> io::Result<()> {
        // §172.4 — recurse dans le sous-config PBR.
        self.pbr.validate()?;
        // §172.5 — recurse dans le sous-config packet_pool (matrice
        // mlock_pool × huge_pages — Force+Force = config bug).
        self.packet_pool.validate()?;
        // §172.8.13 — udp_max_segments borne [0, 128] (0 = auto). Le kernel
        // refuse > UDP_MAX_SEGMENTS (128 depuis 6.9, 64 avant) ; un plafond
        // config > 128 produirait un EINVAL silencieux au premier sendmsg GSO.
        if self.udp_max_segments > 128 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "udp_max_segments {} > 128: kernel UDP_MAX_SEGMENTS ceiling \
                     (128 since 6.9). Use 0 (auto) or 1..=128.",
                    self.udp_max_segments
                ),
            ));
        }
        // §172.8.17 — shutdown_deadline_ms bounds.
        if self.shutdown_deadline_ms < 1_000 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "shutdown_deadline_ms {} ms < 1000 ms: too short, rejects legitimate CQEs",
                    self.shutdown_deadline_ms
                ),
            ));
        }
        if self.shutdown_deadline_ms > 30_000 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "shutdown_deadline_ms {} ms > 30000 ms: exceeds the systemd SIGTERM→SIGKILL default (90s) with little headroom, risks the SIGKILL that causes the UAF we are trying to avoid",
                    self.shutdown_deadline_ms
                ),
            ));
        }
        // §172.10.2 / §172.7.5 — `shard_numa_node` range check. The
        // current `bind_region_to_numa_node` helper packs the nodemask in a
        // single `u64` (64-bit pointer-width gate) ; nodes ≥ 64 silently
        // fall through to `Ok(())` without binding (cf. helper comment
        // L412-418 — machines > 64 nœuds, e.g. AMD EPYC Genoa 192T,
        // requirent un nodemask array, deferred). Surfacing the effective
        // cap at boot via `validate()` avoids the silent no-op runtime
        // path. The kernel `MAX_NUMA_NODES` (typically 1024 on 6.x builds)
        // is the upper bound — `[64, 1023]` will become valid once the
        // helper grows a nodemask array (sister forward-flag implicit in
        // helper comment).
        if let Some(node) = self.shard_numa_node {
            if node >= 64 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!(
                        "shard_numa_node {node} >= 64: silent no-op in \
                         current bind_region_to_numa_node helper (u64 \
                         nodemask cap). Operator typo? Valid range is \
                         [0, 63] until the helper grows a nodemask array."
                    ),
                ));
            }
        }
        // §172.10.4 — recurse dans le sous-config errqueue (PMTU bounds + ICMP rate-limit).
        self.errqueue.validate()?;
        // §172.10.3 — `tx_ts_tracker_entries` doit etre power-of-2 (ring
        // mask = entries-1) et borne dans [16, 65536] (16 = sanity floor,
        // 65536 = 1 MB par shard ceiling). Sans la verification pow2,
        // `next_tskey & mask` mapperait deux tskeys distincts au meme slot
        // → corruption silencieuse du ring.
        if !self.tx_ts_tracker_entries.is_power_of_two() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "tx_ts_tracker_entries {} is not a power of two: ring mask \
                     would alias multiple tskeys → silent slot corruption. \
                     Use 16, 32, 64, ..., 65536.",
                    self.tx_ts_tracker_entries
                ),
            ));
        }
        if self.tx_ts_tracker_entries < 16 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "tx_ts_tracker_entries {} < 16: ring too small to absorb \
                     any realistic burst (kernel can deliver tskeys faster \
                     than the shard drains the errqueue at this size)",
                    self.tx_ts_tracker_entries
                ),
            ));
        }
        if self.tx_ts_tracker_entries > 65_536 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "tx_ts_tracker_entries {} > 65536: exceeds 1 MB per shard \
                     (16 B/entry × 65536 = 1 MB). Use a smaller ring or \
                     accept tx_ts_late_arrival > 0 as the natural overflow \
                     observability signal.",
                    self.tx_ts_tracker_entries
                ),
            ));
        }
        // §172.8.9b-inline-release R1-L4 fix — `inline_release_min_pool_size`
        // sanity-check upper bound. Values > 65_536 are operator typos (the
        // facade pool `slot_count` is typically ≤ 4096 ; any threshold
        // above 65_536 silently disables inline-release with no operator
        // signal, indistinguishable from a `slot_count` config bug).
        // Sister-shape with `tx_ts_tracker_entries > 65_536` validate above.
        // `0` (sentinel disable) AND `[1, 65_536]` are accepted.
        if self.inline_release_min_pool_size > 65_536 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "inline_release_min_pool_size {} > 65536: likely operator typo \
                     (facade pool slot_count is typically ≤ 4096). Use 0 to disable \
                     inline-release explicitly, or a smaller threshold (default 256, \
                     typical operator override range [16, 8192]).",
                    self.inline_release_min_pool_size
                ),
            ));
        }
        // §172.11.1d.3 — recurse into the `arrival_stats` sub-config
        // (the 3 sister sub-configs `timeout` / `napi` / `spin` were
        // retired in saga 38 — consumers live on top-level
        // `ServerConfig` instead, validated there).
        self.arrival_stats.validate()?;
        self.tcp_zcrx.validate()?;
        // §172.12.6 Path A — external-buffer SENDMSG_ZC send validation
        // (capacity power-of-2 ≥ 64 when allow_external_zc != Disable).
        self.external_send.validate()?;
        // `F-§172.11.4-incoming-cpu-bind-runtime-recheck` — recurse into
        // the `incoming_cpu_rebind` sub-config (interval bound 1 s ≤ x ≤ 1 h).
        self.incoming_cpu_rebind.validate().map_err(|e| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("uring_udp.incoming_cpu_rebind : {e}"),
            )
        })?;
        // §172.11.1d.6b — HABSS sub-controllers per direction. Validate
        // both ; first error wins. cap_min ≥ 1 invariant is enforced inside
        // HabssConfig::validate. R0 batch 2 finding 5 — wrap with direction
        // context so operators see `uring_udp.rx_habss` vs `uring_udp.tx_habss`
        // in the error message (parity with spec §2.4 ConfigError variant
        // intent ; deviation #1 chose io::Result<()> over a custom enum but
        // the direction context must be preserved for operator UX).
        self.rx_habss.validate().map_err(|e| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("uring_udp.rx_habss : {e}"),
            )
        })?;
        self.tx_habss.validate().map_err(|e| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("uring_udp.tx_habss : {e}"),
            )
        })?;
        // §172.12.3.3 — adaptive pool sizing thresholds (anti-overflow /
        // anti-underflow on the tick() resize arithmetic). Wrapped with
        // direction context (sister-shape with rx_habss / incoming_cpu_rebind).
        self.pool_adaptive.validate().map_err(|e| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("uring_udp.pool_adaptive : {e}"),
            )
        })?;
        // §172.12.1 — dcid_length range 1..=20 (RFC 9000 §17.2/§17.3).
        if self.dcid_length == 0 || self.dcid_length > 20 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!(
                    "uring_udp.dcid_length = {} outside RFC 9000 valid range 1..=20",
                    self.dcid_length
                ),
            ));
        }
        Ok(())
    }

    /// §172.12.1 — Resolve `Toggle::Auto` to a concrete `CidSteeringMode` using
    /// `KernelCapabilities` boot probe + `shard_count`. Returns `Effective<T>`
    /// carrying both the resolved value and the resolution source (Auto vs
    /// Override) for boot logging and Auto-downgrade signaling.
    ///
    /// Resolution logic :
    /// - `Toggle::Disable` → `Disable` (Source::Override).
    /// - `Toggle::Force` → `cid_steering_mode` field (Source::Override).
    /// - `Toggle::Auto` :
    ///   - `caps.has_so_attach_reuseport_cbpf && shard_count > 1` → `BpfReuseport`.
    ///   - Otherwise → `Disable`.
    pub fn effective_cid_steering(
        &self,
        caps: &crate::io::linux_uring::capabilities::KernelCapabilities,
        shard_count: u32,
    ) -> Effective<crate::io::cid_steering::CidSteeringMode> {
        use crate::io::cid_steering::CidSteeringMode;
        match self.cid_steering {
            Toggle::Disable => Effective {
                value: CidSteeringMode::Disable,
                source: ConfigSource::Override,
            },
            Toggle::Force => Effective {
                value: self.cid_steering_mode,
                source: ConfigSource::Override,
            },
            Toggle::Auto => {
                let value = if caps.has_so_attach_reuseport_cbpf && shard_count > 1 {
                    CidSteeringMode::BpfReuseport
                } else {
                    CidSteeringMode::Disable
                };
                Effective {
                    value,
                    source: ConfigSource::Auto,
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uring_core_config_default_values() {
        let cfg = UringCoreConfig::default();
        assert_eq!(cfg.sq_entries, 256);
        assert_eq!(cfg.cq_entries_multiplier, 4);
        assert_eq!(cfg.register_buffers, Toggle::Auto);
        assert_eq!(cfg.register_files, Toggle::Disable);
        assert_eq!(cfg.max_registered_files, 0);
        assert_eq!(cfg.sqpoll_iowq.sqpoll, Toggle::Disable);
        assert_eq!(cfg.no_mmap, Toggle::Auto);
        assert_eq!(cfg.no_sqarray, Toggle::Auto);
        // §172.3 — défaut 200 ms (vs 1 s historique) per plan L4287-4295.
        assert_eq!(cfg.sqpoll_iowq.sq_thread_idle_ms, 200);
        assert_eq!(cfg.sqpoll_iowq.sq_thread_cpu, None);
        assert_eq!(cfg.sqpoll_iowq.iowq_cap, Toggle::Auto);
        assert_eq!(cfg.sqpoll_iowq.iowq_max_bounded, 0);
        assert_eq!(cfg.sqpoll_iowq.iowq_max_unbounded, 16);
        // §172.6 — défauts sub-config NAPI per plan L7181-L7197.
        assert_eq!(cfg.napi.busy_poll_us, 0);
        assert_eq!(cfg.napi.register_napi, Toggle::Auto);
        assert!(!cfg.napi.prefer_busy_poll);
        // §172.7 — défauts sub-config TimeoutController per plan L26280-L26284.
        assert_eq!(cfg.timeout.heartbeat_min_us, 1_000);
        assert_eq!(cfg.timeout.heartbeat_max_us, 100_000);
        assert_eq!(cfg.timeout.p95_safety_multiplier, 200);
        assert_eq!(cfg.timeout.min_wait_divider, 10);
        assert_eq!(cfg.timeout.min_wait_max_us, 500);
    }

    #[test]
    fn uring_core_config_validate_accepts_max_registered_files_sentinel() {
        // §172.2 — `max_registered_files == 0` est sentinel "auto-derive
        // ServerConfig" et NE DOIT PAS être rejeté par validate(). Le
        // caller (ServerConfig::resolve) le remplace par
        // `max_connections + 16` AVANT register_files_sparse.
        let cfg = UringCoreConfig {
            max_registered_files: 0,
            ..UringCoreConfig::default()
        };
        cfg.validate().expect("sentinel 0 doit passer validate");
    }

    #[test]
    fn uring_core_config_validate_accepts_max_registered_files_typical() {
        // §172.2 — typical sparse table size : `max_connections (1024) + 16
        // = 1040`. Couverture de la valeur recommandée par plan L4026-4028.
        let cfg = UringCoreConfig {
            max_registered_files: 1040,
            ..UringCoreConfig::default()
        };
        cfg.validate().expect("1040 (max_conn=1024+16) doit passer");
    }

    /// §172.11.1d.4 — `resolve(max_connections)` auto-derives
    /// `max_registered_files = max_connections + 16` when sentinel 0.
    /// Sister-shape avec `TcpZcrxConfig::resolve` (chunk A of sub-saga 3).
    #[test]
    fn core_config_resolve_max_registered_files_zero_auto_resolves() {
        let mut cfg = UringCoreConfig::default();
        assert_eq!(cfg.max_registered_files, 0, "Default sentinel");
        cfg.resolve(1024);
        assert_eq!(cfg.max_registered_files, 1040, "1024 + 16 spares");
    }

    /// §172.11.1d.4 — `resolve` is idempotent : second call is a no-op
    /// once `max_registered_files > 0`. Operator overrides survive.
    #[test]
    fn core_config_resolve_idempotent() {
        let mut cfg = UringCoreConfig {
            max_registered_files: 2048, // operator override
            ..UringCoreConfig::default()
        };
        cfg.resolve(1024);
        assert_eq!(cfg.max_registered_files, 2048, "operator override sticky");
        // Run resolve again with a different max_connections — still no-op.
        cfg.resolve(8192);
        assert_eq!(cfg.max_registered_files, 2048, "second resolve is a no-op");
    }

    #[test]
    fn uring_core_config_validate_rejects_max_registered_files_above_uapi_ceiling() {
        // §172.2 — kernel UAPI ceiling `IORING_MAX_FIXED_FILES` (32 K).
        // Au-dessus, le kernel rejette EINVAL ; on bord le case explicite
        // pour message clair.
        let cfg = UringCoreConfig {
            max_registered_files: IORING_MAX_FIXED_FILES + 1,
            ..UringCoreConfig::default()
        };
        let err = cfg.validate().unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        assert!(err.to_string().contains("IORING_MAX_FIXED_FILES"));
    }

    #[test]
    fn uring_udp_config_default_values() {
        let cfg = UringUdpConfig::default();
        assert_eq!(cfg.send_buffer, 2 * 1024 * 1024);
        assert_eq!(cfg.recv_buffer, 2 * 1024 * 1024);
        assert_eq!(cfg.gso, Toggle::Auto);
        assert_eq!(cfg.gro, Toggle::Auto);
        assert_eq!(cfg.zerocopy, Toggle::Auto);
        assert_eq!(cfg.zerocopy_min_bytes, 2048);
        assert_eq!(cfg.zerocopy_min_batch, 4);
        assert_eq!(cfg.recv_multishot, Toggle::Auto);
        assert_eq!(cfg.rx_pool_ceiling_pct, 75);
        assert_eq!(cfg.packet_pool.slot_count, 512);
        assert_eq!(cfg.packet_pool.slot_size, 2048);
        // §172.10.3 — defauts SO_TIMESTAMPING.
        assert_eq!(cfg.hw_timestamping, Toggle::Disable);
        assert_eq!(cfg.hw_timestamping_mode, HwTsMode::Hardware);
        assert_eq!(cfg.tx_ts_tracker_entries, 4_096);
        // §172.12.1 — defaults cid_steering + dcid_length.
        assert_eq!(cfg.cid_steering, Toggle::Auto);
        assert_eq!(
            cfg.cid_steering_mode,
            crate::io::cid_steering::CidSteeringMode::BpfReuseport
        );
        assert_eq!(cfg.dcid_length, 8);
        // §172.8.9b-inline-release — threshold for the submit_slot
        // inline-release optimization gate. Default 256 slots ; actual
        // rotation period scales with the operator-configured
        // `packet_pool.slot_count` per `min(S, threshold) / send_rate`
        // (R1-M5 fix : the protective property is the rotation MINIMUM,
        // not the threshold constant alone). Default operator config
        // S=512 + 100K/sec → 5.12 ms vs ~1 ms kernel completion. 0 =
        // operator opt-out (legacy CQE-driven path always active).
        assert_eq!(cfg.inline_release_min_pool_size, 256);
    }

    /// §172.8.9b-inline-release — sentinel 0 = explicit disable
    /// (operator opt-out for paranoid configs or pre-5.17 kernels).
    /// validate() must accept zero.
    #[test]
    fn uring_udp_config_validate_accepts_inline_release_min_pool_size_zero() {
        let cfg = UringUdpConfig {
            inline_release_min_pool_size: 0,
            ..UringUdpConfig::default()
        };
        cfg.validate()
            .expect("inline_release_min_pool_size = 0 (disable) must pass validate");
    }

    /// §172.8.9b-inline-release R1-L4 fix — `inline_release_min_pool_size`
    /// upper-bound sanity check : > 65_536 rejected (operator typo guard,
    /// sister-shape with `tx_ts_tracker_entries > 65_536` validate).
    #[test]
    fn uring_udp_config_validate_rejects_inline_release_min_pool_size_above_ceiling() {
        let cfg = UringUdpConfig {
            inline_release_min_pool_size: 65_537,
            ..UringUdpConfig::default()
        };
        let err = cfg.validate().unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        assert!(err.to_string().contains("inline_release_min_pool_size"));
        assert!(err.to_string().contains("65536"));
        // Just below ceiling : valid.
        let cfg_ok = UringUdpConfig {
            inline_release_min_pool_size: 65_536,
            ..UringUdpConfig::default()
        };
        cfg_ok
            .validate()
            .expect("threshold = 65536 (boundary) must pass");
    }

    /// §172.8.9b-inline-release — operator override for stricter safety
    /// margin (1024 slots ≈ 10 ms rotation vs ~1 ms kernel latency = 10×).
    #[test]
    fn uring_udp_config_validate_accepts_inline_release_min_pool_size_typical() {
        let cfg = UringUdpConfig {
            inline_release_min_pool_size: 1024,
            ..UringUdpConfig::default()
        };
        cfg.validate()
            .expect("inline_release_min_pool_size = 1024 (typical override) must pass validate");
    }

    /// §172.12.1 C.3 — Auto resolver returns BpfReuseport when kernel supports
    /// + multi-shard ; Disable otherwise.
    #[test]
    fn effective_cid_steering_auto_bpf_when_supported_and_multi_shard() {
        use crate::io::cid_steering::CidSteeringMode;
        use crate::io::linux_uring::capabilities::KernelCapabilities;
        let cfg = UringUdpConfig::default();
        let caps = KernelCapabilities {
            has_so_attach_reuseport_cbpf: true,
            ..KernelCapabilities::default()
        };
        let resolved = cfg.effective_cid_steering(&caps, 4);
        assert_eq!(resolved.value, CidSteeringMode::BpfReuseport);
        assert_eq!(resolved.source, ConfigSource::Auto);
    }

    #[test]
    fn effective_cid_steering_auto_disable_when_single_shard() {
        use crate::io::cid_steering::CidSteeringMode;
        use crate::io::linux_uring::capabilities::KernelCapabilities;
        let cfg = UringUdpConfig::default();
        let caps = KernelCapabilities {
            has_so_attach_reuseport_cbpf: true,
            ..KernelCapabilities::default()
        };
        let resolved = cfg.effective_cid_steering(&caps, 1);
        assert_eq!(resolved.value, CidSteeringMode::Disable);
        assert_eq!(resolved.source, ConfigSource::Auto);
    }

    #[test]
    fn effective_cid_steering_auto_disable_when_kernel_unsupported() {
        use crate::io::cid_steering::CidSteeringMode;
        use crate::io::linux_uring::capabilities::KernelCapabilities;
        let cfg = UringUdpConfig::default();
        let caps = KernelCapabilities {
            has_so_attach_reuseport_cbpf: false,
            ..KernelCapabilities::default()
        };
        let resolved = cfg.effective_cid_steering(&caps, 4);
        assert_eq!(resolved.value, CidSteeringMode::Disable);
        assert_eq!(resolved.source, ConfigSource::Auto);
    }

    #[test]
    fn effective_cid_steering_force_uses_cid_steering_mode() {
        use crate::io::cid_steering::CidSteeringMode;
        use crate::io::linux_uring::capabilities::KernelCapabilities;
        let cfg = UringUdpConfig {
            cid_steering: Toggle::Force,
            cid_steering_mode: CidSteeringMode::NicFlowDirector,
            ..UringUdpConfig::default()
        };
        let caps = KernelCapabilities::default();
        let resolved = cfg.effective_cid_steering(&caps, 1);
        assert_eq!(resolved.value, CidSteeringMode::NicFlowDirector);
        assert_eq!(resolved.source, ConfigSource::Override);
    }

    #[test]
    fn effective_cid_steering_disable_returns_disable() {
        use crate::io::cid_steering::CidSteeringMode;
        use crate::io::linux_uring::capabilities::KernelCapabilities;
        let cfg = UringUdpConfig {
            cid_steering: Toggle::Disable,
            ..UringUdpConfig::default()
        };
        let caps = KernelCapabilities {
            has_so_attach_reuseport_cbpf: true,
            ..KernelCapabilities::default()
        };
        let resolved = cfg.effective_cid_steering(&caps, 4);
        assert_eq!(resolved.value, CidSteeringMode::Disable);
        assert_eq!(resolved.source, ConfigSource::Override);
    }

    #[test]
    fn validate_rejects_dcid_length_zero() {
        let cfg = UringUdpConfig {
            dcid_length: 0,
            ..UringUdpConfig::default()
        };
        let err = cfg.validate().unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        assert!(err.to_string().contains("dcid_length"));
    }

    #[test]
    fn validate_rejects_dcid_length_above_20() {
        let cfg = UringUdpConfig {
            dcid_length: 21,
            ..UringUdpConfig::default()
        };
        let err = cfg.validate().unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        assert!(err.to_string().contains("dcid_length"));
    }

    // ─── §172.12.3.3 — PoolAdaptiveConfig validate + serde ─────────────

    #[test]
    fn pool_adaptive_config_validate_accepts_default() {
        assert!(PoolAdaptiveConfig::default().validate().is_ok());
    }

    #[test]
    fn pool_adaptive_config_validate_rejects_grow_le_shrink_watermark() {
        let cfg = PoolAdaptiveConfig {
            grow_watermark_pct: 25,
            shrink_watermark_pct: 25, // grow must be strictly > shrink
            ..PoolAdaptiveConfig::default()
        };
        let err = cfg.validate().unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        assert!(err.to_string().contains("grow_watermark_pct"));
    }

    #[test]
    fn pool_adaptive_config_validate_rejects_grow_watermark_above_99() {
        let cfg = PoolAdaptiveConfig {
            grow_watermark_pct: 100,
            ..PoolAdaptiveConfig::default()
        };
        assert!(cfg.validate().is_err());
    }

    #[test]
    fn pool_adaptive_config_validate_rejects_shrink_factor_out_of_range() {
        for bad in [0u32, 100, 200] {
            let cfg = PoolAdaptiveConfig {
                shrink_factor_pct: bad,
                ..PoolAdaptiveConfig::default()
            };
            let err = cfg.validate().unwrap_err();
            assert!(
                err.to_string().contains("shrink_factor_pct"),
                "shrink_factor_pct={bad} must be rejected"
            );
        }
    }

    #[test]
    fn pool_adaptive_config_validate_rejects_grow_factor_out_of_range() {
        for bad in [0u32, 1001] {
            let cfg = PoolAdaptiveConfig {
                grow_factor_pct: bad,
                ..PoolAdaptiveConfig::default()
            };
            let err = cfg.validate().unwrap_err();
            assert!(
                err.to_string().contains("grow_factor_pct"),
                "grow_factor_pct={bad} must be rejected"
            );
        }
    }

    #[test]
    fn pool_adaptive_config_validate_rejects_psi_threshold_above_100() {
        let cfg = PoolAdaptiveConfig {
            pressure_shrink_threshold_psi: 101,
            ..PoolAdaptiveConfig::default()
        };
        let err = cfg.validate().unwrap_err();
        assert!(err.to_string().contains("pressure_shrink_threshold_psi"));
    }

    #[test]
    fn uring_udp_config_propagates_pool_adaptive_validation_errors() {
        let cfg = UringUdpConfig {
            pool_adaptive: PoolAdaptiveConfig {
                grow_factor_pct: 0, // invalid
                ..PoolAdaptiveConfig::default()
            },
            ..UringUdpConfig::default()
        };
        let err = cfg.validate().unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        // map_err wrapper prepends the `uring_udp.pool_adaptive :` context.
        assert!(
            err.to_string().contains("uring_udp.pool_adaptive"),
            "parent validate must prepend direction context ; got: {err}"
        );
    }

    #[test]
    fn pool_adaptive_config_toml_round_trip() {
        let cfg = PoolAdaptiveConfig {
            mode: PoolAdaptiveMode::Adaptive,
            grow_watermark_pct: 80,
            shrink_sustained_ticks: 12,
            ..PoolAdaptiveConfig::default()
        };
        let toml = toml::to_string(&cfg).expect("serialize");
        let back: PoolAdaptiveConfig = toml::from_str(&toml).expect("deserialize");
        assert_eq!(back, cfg);
        // snake_case enum rendering : mode = "adaptive".
        assert!(toml.contains("mode = \"adaptive\""), "got: {toml}");
    }

    #[test]
    fn uring_udp_config_pool_adaptive_round_trips_and_defaults_static() {
        // Round-trip a default UringUdpConfig : pool_adaptive serializes and
        // deserializes back to the Static default. The absent-section → default
        // path (a TOML omitting `[uring_udp.pool_adaptive]`) is covered by the
        // `uring_udp_config_*_absent_from_toml_uses_default` tests, which omit
        // the section and rely on this field's `#[serde(default)]`.
        let cfg = UringUdpConfig::default();
        let toml = toml::to_string(&cfg).expect("serialize");
        let back: UringUdpConfig = toml::from_str(&toml).expect("deserialize");
        assert_eq!(back.pool_adaptive.mode, PoolAdaptiveMode::Static);
        assert_eq!(back.pool_adaptive, PoolAdaptiveConfig::default());
    }

    /// Boot fail-fast : `Adaptive` requested while the `pool-adaptive` feature
    /// is compiled out → `ErrorKind::Unsupported`. Only meaningful (and only
    /// compiled) under `--no-default-features` ; the default build has the
    /// feature and this branch vanishes.
    #[cfg(not(feature = "pool-adaptive"))]
    #[test]
    fn pool_adaptive_config_validate_rejects_adaptive_without_feature() {
        let cfg = PoolAdaptiveConfig {
            mode: PoolAdaptiveMode::Adaptive,
            ..PoolAdaptiveConfig::default()
        };
        let err = cfg.validate().unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::Unsupported);
        assert!(err.to_string().contains("pool-adaptive"));
    }

    /// §172.10.3 — `tx_ts_tracker_entries` doit etre power-of-2 (ring mask
    /// = entries-1, sans pow2 → aliasing silencieux multi-tskey).
    #[test]
    fn uring_udp_config_validate_rejects_tx_ts_tracker_non_pow2() {
        let cfg = UringUdpConfig {
            tx_ts_tracker_entries: 1000, // pas pow2
            ..UringUdpConfig::default()
        };
        let err = cfg.validate().unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        assert!(err.to_string().contains("power of two"));
    }

    /// §172.10.3 — `tx_ts_tracker_entries < 16` rejected (ring trop petit
    /// pour absorber le moindre burst).
    #[test]
    fn uring_udp_config_validate_rejects_tx_ts_tracker_below_floor() {
        let cfg = UringUdpConfig {
            tx_ts_tracker_entries: 8, // < 16
            ..UringUdpConfig::default()
        };
        let err = cfg.validate().unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        assert!(err.to_string().contains("< 16"));
    }

    /// §172.10.3 — `tx_ts_tracker_entries > 65536` rejected (1 MB par shard
    /// ceiling).
    #[test]
    fn uring_udp_config_validate_rejects_tx_ts_tracker_above_ceiling() {
        let cfg = UringUdpConfig {
            tx_ts_tracker_entries: 131_072, // > 65536
            ..UringUdpConfig::default()
        };
        let err = cfg.validate().unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        assert!(err.to_string().contains("> 65536"));
    }

    /// §172.10.3 — `HwTsMode` round-trip TOML serde (lowercase).
    #[test]
    fn hw_ts_mode_toml_round_trip_lowercase() {
        #[derive(Deserialize, Serialize)]
        struct Wrapper {
            mode: HwTsMode,
        }
        let hardware: Wrapper = toml::from_str(r#"mode = "hardware""#).expect("hardware OK");
        let software: Wrapper = toml::from_str(r#"mode = "software""#).expect("software OK");
        assert_eq!(hardware.mode, HwTsMode::Hardware);
        assert_eq!(software.mode, HwTsMode::Software);
        // Round-trip serialize → toml.
        let s = toml::to_string(&Wrapper {
            mode: HwTsMode::Hardware,
        })
        .expect("serialize OK");
        assert!(s.contains("\"hardware\""));
    }

    #[test]
    fn toggle_variants_are_distinct() {
        assert_ne!(Toggle::Auto, Toggle::Force);
        assert_ne!(Toggle::Auto, Toggle::Disable);
        assert_ne!(Toggle::Force, Toggle::Disable);
    }

    /// R1-B-1 fix — `Toggle` deserialize en lowercase per `#[serde(rename_all
    /// = "lowercase")]`. Le runbook canonique §172.12.2 L28058+ utilise les
    /// variantes lowercase (`auto`/`force`/`disable`) ; sans ce rename,
    /// `huge_pages = "auto"` echoue avec `unknown variant 'auto'`.
    #[test]
    fn toggle_deserializes_lowercase_canonical_variants() {
        #[derive(Deserialize)]
        struct Wrapper {
            field: Toggle,
        }
        let auto: Wrapper = toml::from_str(r#"field = "auto""#).expect("auto OK");
        let force: Wrapper = toml::from_str(r#"field = "force""#).expect("force OK");
        let disable: Wrapper = toml::from_str(r#"field = "disable""#).expect("disable OK");
        assert_eq!(auto.field, Toggle::Auto);
        assert_eq!(force.field, Toggle::Force);
        assert_eq!(disable.field, Toggle::Disable);
    }

    /// R1-B-1 fix — Capitalized variants (`"Auto"`/`"Force"`/`"Disable"`)
    /// sont desormais REJECTED apres l'ajout du rename_all. Test materialise
    /// le breaking change : tout TOML existant avec capitalized doit migrer
    /// vers lowercase. Comme les 4 champs B-E3 n'ont aucun deploiement
    /// existant (Step 7 add), aucune migration ops requise.
    #[test]
    fn toggle_rejects_capitalized_variants_post_rename() {
        #[derive(Deserialize)]
        struct Wrapper {
            #[allow(dead_code)]
            field: Toggle,
        }
        let r: Result<Wrapper, _> = toml::from_str(r#"field = "Auto""#);
        assert!(r.is_err(), "capitalized Auto doit etre rejected");
    }

    #[test]
    fn uring_udp_rx_pool_ceiling_pct_within_valid_range() {
        // rx_pool_ceiling_pct doit être ≤ 100 (pourcentage).
        // Le défaut 75 laisse 25% de marge pour les fluctuations.
        let cfg = UringUdpConfig::default();
        assert!(cfg.rx_pool_ceiling_pct <= 100);
        assert!(cfg.rx_pool_ceiling_pct > 0);
        // Un ceiling de 0 serait absurde (aucun recv armé), 100 ne laisse aucune marge.
        // Le défaut 75 est un compromis raisonnable.
        assert_eq!(cfg.rx_pool_ceiling_pct, 75);
    }

    #[test]
    fn uring_core_config_validate_default_ok() {
        let cfg = UringCoreConfig::default();
        cfg.validate().expect("default config doit être valide");
    }

    #[test]
    fn uring_core_config_validate_rejects_zero_multiplier() {
        let cfg = UringCoreConfig {
            cq_entries_multiplier: 0,
            ..UringCoreConfig::default()
        };
        let err = cfg.validate().unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        assert!(err.to_string().contains("cq_entries_multiplier == 0"));
    }

    #[test]
    fn uring_core_config_validate_rejects_oversize_multiplier() {
        let cfg = UringCoreConfig {
            cq_entries_multiplier: CQ_ENTRIES_MULTIPLIER_MAX + 1,
            ..UringCoreConfig::default()
        };
        let err = cfg.validate().unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        assert!(err.to_string().contains("CQ_ENTRIES_MULTIPLIER_MAX"));
    }

    #[test]
    fn uring_core_config_validate_rejects_overflow() {
        // sq_entries près de u32::MAX × multiplier 4 = overflow.
        let cfg = UringCoreConfig {
            sq_entries: u32::MAX / 2,
            cq_entries_multiplier: 4,
            ..UringCoreConfig::default()
        };
        let err = cfg.validate().unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        assert!(err.to_string().contains("overflow"));
    }

    #[test]
    fn uring_core_config_validate_rejects_zero_sq_entries() {
        // §172.1 F10 — `sq_entries == 0` viole la contrainte UAPI (ring
        // taille zéro non supporté). Validation explicite vs reliance sur
        // le clamp `MIN_IO_URING_ENTRIES` côté `build_baseline_ring`.
        let cfg = UringCoreConfig {
            sq_entries: 0,
            ..UringCoreConfig::default()
        };
        let err = cfg.validate().unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        assert!(err.to_string().contains("sq_entries"));
    }

    // ── §172.3 Tests : SQPOLL + IOWQ sub-config ─────────────────────────

    #[test]
    fn uring_sqpoll_config_default_matches_plan() {
        // §172.3 — défauts canoniques per plan L25960-25964.
        let cfg = UringSqpollConfig::default();
        assert_eq!(cfg.sqpoll, Toggle::Disable);
        assert_eq!(cfg.sq_thread_idle_ms, 200);
        assert_eq!(cfg.sq_thread_cpu, None);
        assert_eq!(cfg.iowq_cap, Toggle::Auto);
        assert_eq!(cfg.iowq_max_bounded, 0);
        assert_eq!(cfg.iowq_max_unbounded, 16);
    }

    #[test]
    fn uring_sqpoll_config_validate_rejects_force_with_zero_idle() {
        // §172.3 — `sq_thread_idle_ms == 0` avec sqpoll Force annule
        // l'optimisation : refus explicite vs dégradation runtime.
        let cfg = UringSqpollConfig {
            sqpoll: Toggle::Force,
            sq_thread_idle_ms: 0,
            ..UringSqpollConfig::default()
        };
        let err = cfg.validate().unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        assert!(err.to_string().contains("sq_thread_idle_ms"));
    }

    #[test]
    fn uring_sqpoll_config_validate_accepts_disable_with_zero_idle() {
        // §172.3 — sqpoll Disable + idle_ms 0 est OK : champ idle_ms
        // jamais consommé (le builder ne pose pas le flag SQPOLL).
        let cfg = UringSqpollConfig {
            sqpoll: Toggle::Disable,
            sq_thread_idle_ms: 0,
            ..UringSqpollConfig::default()
        };
        cfg.validate()
            .expect("Disable + idle 0 doit passer validate");
    }

    #[test]
    fn uring_sqpoll_config_validate_rejects_cpu_above_cpu_setsize() {
        // §172.3 — `sq_thread_cpu >= CPU_SETSIZE` : borne UAPI symétrique
        // avec `set_iowq_affinity` ; message typed avant tentative kernel.
        // §172.6 R1-I-2 — `sqpoll = Auto` requis : la garde matrix Disable +
        // sq_thread_cpu = Some(_) firerait sinon avant la borne CPU_SETSIZE.
        let cfg = UringSqpollConfig {
            sqpoll: Toggle::Auto,
            sq_thread_cpu: Some(libc::CPU_SETSIZE as u32),
            ..UringSqpollConfig::default()
        };
        let err = cfg.validate().unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        assert!(err.to_string().contains("CPU_SETSIZE"));
    }

    /// §172.6 R1-I-2 — Sister matrix protection mirrors NAPI E-B3:
    /// `sqpoll = Disable + sq_thread_cpu = Some(_)` is a config bug that
    /// must surface typed (the helper boot ignores the field). Default
    /// `sq_thread_cpu = None` ⇒ the guard only fires on explicit operator
    /// opt-in.
    #[test]
    fn uring_sqpoll_config_validate_rejects_disable_with_sq_thread_cpu_some() {
        // sq_thread_cpu = Some(3) + Disable → reject.
        let cfg = UringSqpollConfig {
            sqpoll: Toggle::Disable,
            sq_thread_cpu: Some(3),
            ..UringSqpollConfig::default()
        };
        let err = cfg.validate().unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        assert!(err.to_string().contains("Disable"));
        assert!(err.to_string().contains("silently ignored"));

        // Disable + sq_thread_cpu = None (default) → OK (matrice non violée).
        let cfg = UringSqpollConfig {
            sqpoll: Toggle::Disable,
            sq_thread_cpu: None,
            ..UringSqpollConfig::default()
        };
        cfg.validate()
            .expect("Disable + None doit passer (matrice respectée)");

        // Auto + sq_thread_cpu = Some(_) → OK (helper consomme la valeur).
        let cfg = UringSqpollConfig {
            sqpoll: Toggle::Auto,
            sq_thread_cpu: Some(3),
            ..UringSqpollConfig::default()
        };
        cfg.validate().expect("Auto + Some(3) doit passer");

        // Force + sq_thread_cpu = Some(_) → OK (helper-allowed).
        let cfg = UringSqpollConfig {
            sqpoll: Toggle::Force,
            sq_thread_cpu: Some(3),
            sq_thread_idle_ms: 200, // Non-zero pour échapper à la garde Force+0.
            ..UringSqpollConfig::default()
        };
        cfg.validate().expect("Force + Some(3) doit passer");
    }

    #[test]
    fn uring_sqpoll_config_size_is_under_f7_ceiling() {
        // §172.3 F7 — sub-config doit rester ≤ 32 B (Copy, single cache
        // line ≪). Si une future étape ajoute un field qui fait franchir,
        // le const_assert top-of-module le détecte au build.
        assert!(std::mem::size_of::<UringSqpollConfig>() <= 32);
    }

    #[test]
    fn uring_core_config_size_is_under_f7_ceiling_post_split() {
        // §172.3 + §172.6 + §172.7 F7 — UringCoreConfig post-split avec
        // 3 sub-configs (sqpoll_iowq 24 B + timeout 20 B + napi 8 B = 52 B) +
        // 4 × u32 (sq_entries + cq_entries_multiplier + max_registered_files
        // + arrival_stats_min_samples = 16 B) + 4 × Toggle (register_buffers
        // + register_files + no_mmap + no_sqarray = 4 B) = 72 B total
        // (no padding pour 4-aligned struct, rustc-verified). Clone-only
        // post-§172.7 (UringTimeoutConfig 20 B push agrégat au-delà du Copy
        // ceiling 64 B §172.6). Sister `UringUdpConfig` Clone-only depuis
        // §172.4. Threshold 128 B pour Clone-only sub-configs aggregating.
        // §172.7 Step 3 fix B-I5 — comment précédent disait "= ~68 B" mais
        // réel post-§172.7 = 72 B (4 B `arrival_stats_min_samples` ajouté).
        assert!(std::mem::size_of::<UringCoreConfig>() <= 128);
    }

    // ── §172.6 Tests : NAPI sub-config ──────────────────────────────────

    #[test]
    fn uring_napi_config_default_matches_plan() {
        // §172.6 plan L7181-L7197 — défauts canoniques.
        let cfg = UringNapiConfig::default();
        assert_eq!(cfg.busy_poll_us, 0);
        assert_eq!(cfg.register_napi, Toggle::Auto);
        assert!(!cfg.prefer_busy_poll);
    }

    #[test]
    fn uring_napi_config_size_is_under_f7_ceiling() {
        // §172.6 F7 — sub-config doit rester ≤ 16 B (Copy, single cache
        // line ≪). Si une future étape ajoute un field qui fait franchir,
        // le const_assert top-of-module le détecte au build.
        assert!(std::mem::size_of::<UringNapiConfig>() <= 16);
    }

    #[test]
    fn uring_core_config_validate_recurses_into_sub_config() {
        // §172.3 — `UringCoreConfig::validate()` doit recurser dans
        // `sqpoll_iowq.validate()` ; un sous-config invalide doit faire
        // échouer la validation parent.
        let cfg = UringCoreConfig {
            sqpoll_iowq: UringSqpollConfig {
                sqpoll: Toggle::Force,
                sq_thread_idle_ms: 0,
                ..UringSqpollConfig::default()
            },
            ..UringCoreConfig::default()
        };
        let err = cfg.validate().unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        assert!(err.to_string().contains("sq_thread_idle_ms"));
    }

    /// §172.6 Step 7 (E-B2) — `UringNapiConfig` round-trip TOML.
    /// Covers the `Serialize + Deserialize + #[serde(deny_unknown_fields)]`
    /// derives added for the E-B1 wiring. Without this coverage, an
    /// accidental future drop of the derives would pass silently
    /// (`ServerConfig.uring_core` would become an opaque struct).
    #[test]
    fn uring_napi_config_toml_round_trip() {
        let toml_in = r#"
busy_poll_us = 50
register_napi = "force"
prefer_busy_poll = true
"#;
        let cfg: UringNapiConfig = toml::from_str(toml_in).expect("TOML doit parser");
        assert_eq!(cfg.busy_poll_us, 50);
        assert_eq!(cfg.register_napi, Toggle::Force);
        assert!(cfg.prefer_busy_poll);
    }

    /// §172.6 Step 7 (E-B2) — `deny_unknown_fields` rejects typos.
    /// `bizy_poll_us` (intentional typo) must fail deserialization rather
    /// than be silently ignored (mirrors the §172.5 R1 matrix Toggle
    /// protection).
    #[test]
    fn uring_napi_config_toml_rejects_unknown_field() {
        let toml_in = r#"
bizy_poll_us = 50
"#;
        let result: Result<UringNapiConfig, _> = toml::from_str(toml_in);
        assert!(
            result.is_err(),
            "typo doit être rejected (deny_unknown_fields)"
        );
    }

    /// §172.6 Step 7 (E-B3) — `Disable + busy_poll_us > 0` is a config bug
    /// (the helper boot ignores the fields because Disable returns early;
    /// the operator believes NAPI is active). Validate rejects explicitly
    /// rather than silently.
    #[test]
    fn uring_napi_config_validate_rejects_disable_with_populated_fields() {
        // busy_poll_us > 0 + Disable → reject.
        let cfg = UringNapiConfig {
            register_napi: Toggle::Disable,
            busy_poll_us: 50,
            prefer_busy_poll: false,
        };
        let err = cfg.validate().unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        assert!(err.to_string().contains("Disable"));
        assert!(err.to_string().contains("silently ignored"));

        // prefer_busy_poll = true + Disable → reject.
        let cfg = UringNapiConfig {
            register_napi: Toggle::Disable,
            busy_poll_us: 0,
            prefer_busy_poll: true,
        };
        let err = cfg.validate().unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        assert!(err.to_string().contains("Disable"));

        // Disable + tous champs neutres → OK (pas de matrice violée).
        let cfg = UringNapiConfig {
            register_napi: Toggle::Disable,
            busy_poll_us: 0,
            prefer_busy_poll: false,
        };
        cfg.validate().expect("Disable + 0 + false doit passer");

        // Auto + busy_poll_us > 0 → OK (helper consomme la valeur).
        let cfg = UringNapiConfig {
            register_napi: Toggle::Auto,
            busy_poll_us: 50,
            prefer_busy_poll: true,
        };
        cfg.validate().expect("Auto + 50 + true doit passer");

        // Force + busy_poll_us = 0 → OK (helper-allowed BAIFC seed).
        let cfg = UringNapiConfig {
            register_napi: Toggle::Force,
            busy_poll_us: 0,
            prefer_busy_poll: false,
        };
        cfg.validate()
            .expect("Force + 0 doit passer (helper-allowed)");
    }

    /// §172.6 Step 7 (E-I7) — `UringCoreConfig::validate()` recurses into
    /// `napi.validate()`; an invalid NAPI sub-config must fail the parent
    /// (parity with the sister `*_recurses_into_sub_config` SQPOLL test).
    #[test]
    fn uring_core_config_validate_recurses_into_napi_sub_config() {
        let cfg = UringCoreConfig {
            napi: UringNapiConfig {
                register_napi: Toggle::Disable,
                busy_poll_us: 50,
                prefer_busy_poll: false,
            },
            ..UringCoreConfig::default()
        };
        let err = cfg.validate().unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        assert!(err.to_string().contains("Disable"));
    }

    /// §172.6 Step 7 (E-B2) — `UringCoreConfig` parent round-trip TOML.
    /// Without this coverage, the `napi` sub-config could lose its derives
    /// undetected (`ServerConfig.uring_core` would then load with defaults
    /// only, ignoring the operator config).
    ///
    /// §172.7 — Extended to cover the `[timeout]` sub-config (parity with
    /// `[napi]` / `[sqpoll_iowq]`). The legacy `adaptive_timeout = true` was
    /// retired (never consumed); the controller now consumes
    /// `UringTimeoutConfig` (5 tunables).
    #[test]
    fn uring_core_config_toml_round_trip_with_napi_sub_section() {
        let toml_in = r#"
sq_entries = 512
cq_entries_multiplier = 4
max_registered_files = 1040
arrival_stats_min_samples = 500
register_buffers = "auto"
register_files = "disable"
no_mmap = "auto"
no_sqarray = "auto"

[sqpoll_iowq]
sq_thread_idle_ms = 200
iowq_max_bounded = 0
iowq_max_unbounded = 16
sqpoll = "disable"
iowq_cap = "auto"

[napi]
busy_poll_us = 75
register_napi = "force"
prefer_busy_poll = true

[timeout]
heartbeat_min_us = 500
heartbeat_max_us = 50_000
p95_safety_multiplier = 150
min_wait_divider = 5
min_wait_max_us = 250
"#;
        let cfg: UringCoreConfig = toml::from_str(toml_in).expect("UringCoreConfig TOML");
        assert_eq!(cfg.sq_entries, 512);
        assert_eq!(cfg.napi.busy_poll_us, 75);
        assert_eq!(cfg.napi.register_napi, Toggle::Force);
        assert!(cfg.napi.prefer_busy_poll);
        assert_eq!(cfg.sqpoll_iowq.sq_thread_idle_ms, 200);
        // §172.7 — Sub-config timeout chargé depuis [timeout].
        assert_eq!(cfg.timeout.heartbeat_min_us, 500);
        assert_eq!(cfg.timeout.heartbeat_max_us, 50_000);
        assert_eq!(cfg.timeout.p95_safety_multiplier, 150);
        assert_eq!(cfg.timeout.min_wait_divider, 5);
        assert_eq!(cfg.timeout.min_wait_max_us, 250);
        // §172.7 + F3 — flat field arrival_stats_min_samples.
        assert_eq!(cfg.arrival_stats_min_samples, 500);
        // §172.12.5 chunk H (R3 LOW) — the TOML above omits `cqe_mixed`, so its
        // `#[serde(default = "default_cqe_mixed")]` must hydrate `Disable` (the
        // struct Default), NOT the `Toggle::Auto` a bare `#[serde(default)]`
        // would have picked from `<Toggle as Default>::default()`.
        assert_eq!(cfg.cqe_mixed, Toggle::Disable);
    }

    // ── §172.7 Tests : TimeoutController sub-config ─────────────────────

    #[test]
    fn uring_timeout_config_default_matches_plan() {
        // §172.7 plan L26280-L26284 — défauts canoniques.
        let cfg = UringTimeoutConfig::default();
        assert_eq!(cfg.heartbeat_min_us, 1_000);
        assert_eq!(cfg.heartbeat_max_us, 100_000);
        assert_eq!(cfg.p95_safety_multiplier, 200);
        assert_eq!(cfg.min_wait_divider, 10);
        assert_eq!(cfg.min_wait_max_us, 500);
    }

    #[test]
    fn uring_timeout_config_size_is_under_f7_ceiling() {
        // §172.7 F7 — sub-config doit rester ≤ 32 B (Copy, single cache
        // line ≪). Si une future étape ajoute un field qui fait franchir,
        // le const_assert top-of-module le détecte au build.
        assert!(std::mem::size_of::<UringTimeoutConfig>() <= 32);
    }

    #[test]
    fn uring_timeout_config_validate_default_ok() {
        let cfg = UringTimeoutConfig::default();
        cfg.validate()
            .expect("default Timeout config doit être valide");
    }

    #[test]
    fn uring_timeout_config_validate_rejects_zero_heartbeat_min() {
        // §172.7 — heartbeat_min_us == 0 défait le purpose heartbeat (busy-spin
        // si CQE pas arrivé immédiatement).
        let cfg = UringTimeoutConfig {
            heartbeat_min_us: 0,
            ..UringTimeoutConfig::default()
        };
        let err = cfg.validate().unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        assert!(err.to_string().contains("heartbeat_min_us"));
        assert!(err.to_string().contains("busy-spin"));
    }

    #[test]
    fn uring_timeout_config_validate_rejects_max_below_min() {
        // §172.7 — heartbeat_max_us < heartbeat_min_us : matrice incohérente.
        let cfg = UringTimeoutConfig {
            heartbeat_min_us: 5_000,
            heartbeat_max_us: 1_000,
            ..UringTimeoutConfig::default()
        };
        let err = cfg.validate().unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        assert!(err.to_string().contains("heartbeat_max_us"));
        assert!(err.to_string().contains("heartbeat_min_us"));
    }

    #[test]
    fn uring_timeout_config_validate_rejects_zero_p95_safety_multiplier() {
        // §172.7 — p95_safety_multiplier == 0 défait l'adaptation p95.
        let cfg = UringTimeoutConfig {
            p95_safety_multiplier: 0,
            ..UringTimeoutConfig::default()
        };
        let err = cfg.validate().unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        assert!(err.to_string().contains("p95_safety_multiplier"));
    }

    #[test]
    fn uring_timeout_config_validate_rejects_zero_min_wait_divider() {
        // §172.7 — min_wait_divider == 0 : refus explicite plutôt que
        // saturation interne masquant l'erreur (.max(1) implicite).
        let cfg = UringTimeoutConfig {
            min_wait_divider: 0,
            ..UringTimeoutConfig::default()
        };
        let err = cfg.validate().unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        assert!(err.to_string().contains("min_wait_divider"));
    }

    /// §172.7 — `UringCoreConfig::validate()` recurses into
    /// `timeout.validate()`; an invalid timeout sub-config must fail the
    /// parent (parity sister `*_recurses_into_sub_config` SQPOLL/NAPI tests).
    #[test]
    fn uring_core_config_validate_recurses_into_timeout_sub_config() {
        let cfg = UringCoreConfig {
            timeout: UringTimeoutConfig {
                heartbeat_min_us: 0,
                ..UringTimeoutConfig::default()
            },
            ..UringCoreConfig::default()
        };
        let err = cfg.validate().unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        assert!(err.to_string().contains("heartbeat_min_us"));
    }

    /// §172.7 + F3 — `arrival_stats_min_samples == 0` rejected (signal noisy).
    #[test]
    fn uring_core_config_validate_rejects_zero_arrival_stats_min_samples() {
        let cfg = UringCoreConfig {
            arrival_stats_min_samples: 0,
            ..UringCoreConfig::default()
        };
        let err = cfg.validate().unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        assert!(err.to_string().contains("arrival_stats_min_samples"));
    }

    /// §172.7 — `UringTimeoutConfig` round-trip TOML.
    /// Covers the `Serialize + Deserialize + #[serde(deny_unknown_fields)]`
    /// derives.
    #[test]
    fn uring_timeout_config_toml_round_trip() {
        let toml_in = r#"
heartbeat_min_us = 2_000
heartbeat_max_us = 50_000
p95_safety_multiplier = 150
min_wait_divider = 8
min_wait_max_us = 1_000
"#;
        let cfg: UringTimeoutConfig = toml::from_str(toml_in).expect("TOML doit parser");
        assert_eq!(cfg.heartbeat_min_us, 2_000);
        assert_eq!(cfg.heartbeat_max_us, 50_000);
        assert_eq!(cfg.p95_safety_multiplier, 150);
        assert_eq!(cfg.min_wait_divider, 8);
        assert_eq!(cfg.min_wait_max_us, 1_000);
    }

    /// §172.7 — `deny_unknown_fields` rejects typos.
    #[test]
    fn uring_timeout_config_toml_rejects_unknown_field() {
        let toml_in = r#"
heart_beat_min_us = 2_000
"#;
        let result: Result<UringTimeoutConfig, _> = toml::from_str(toml_in);
        assert!(
            result.is_err(),
            "typo doit être rejected (deny_unknown_fields)"
        );
    }

    // ── §172.4 Tests : PBR sub-config ──────────────────────────────────

    #[test]
    fn uring_pbr_config_default_matches_plan() {
        // §172.4 plan L4742-L5552 — défauts canoniques.
        let cfg = UringPbrConfig::default();
        assert_eq!(cfg.bgid, 0);
        assert_eq!(cfg.pbuf_ring, Toggle::Auto);
        assert_eq!(cfg.recv_bundle, Toggle::Disable);
        assert_eq!(cfg.sock_nonempty_track, Toggle::Auto);
        assert!(cfg.pbuf_status_probe);
    }

    #[test]
    fn uring_pbr_config_size_is_under_f7_ceiling() {
        // §172.4 F7 — sub-config doit rester ≤ 32 B (Copy, single cache
        // line ≪). Si une future étape ajoute un field qui fait franchir,
        // le const_assert top-of-module le détecte au build.
        assert!(std::mem::size_of::<UringPbrConfig>() <= 32);
    }

    #[test]
    fn uring_pbr_config_validate_default_ok() {
        let cfg = UringPbrConfig::default();
        cfg.validate().expect("default PBR config doit être valide");
    }

    #[test]
    fn uring_pbr_config_validate_rejects_force_bundle_without_pbr() {
        // §172.4 plan L5494-L5511 — bundle Force requires PBR != Disable.
        // Bundle consume des PBR slots ; sans ring c'est un config bug à
        // surfacer typed.
        let cfg = UringPbrConfig {
            recv_bundle: Toggle::Force,
            pbuf_ring: Toggle::Disable,
            ..UringPbrConfig::default()
        };
        let err = cfg.validate().unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        assert!(err.to_string().contains("recv_bundle"));
        assert!(err.to_string().contains("pbuf_ring"));
    }

    #[test]
    fn uring_pbr_config_validate_accepts_force_bundle_with_pbr_auto() {
        // §172.4 — bundle Force + pbuf_ring Auto = OK (PBR potentiellement
        // actif, ne sera pas Force-rejected ici).
        let cfg = UringPbrConfig {
            recv_bundle: Toggle::Force,
            pbuf_ring: Toggle::Auto,
            ..UringPbrConfig::default()
        };
        cfg.validate().expect("Force bundle + Auto PBR doit passer");
    }

    #[test]
    fn uring_udp_config_default_includes_pbr() {
        // §172.4 — UringUdpConfig embarque maintenant le sub-config PBR.
        let cfg = UringUdpConfig::default();
        assert_eq!(cfg.pbr.pbuf_ring, Toggle::Auto);
        assert_eq!(cfg.pbr.recv_bundle, Toggle::Disable);
    }

    #[test]
    fn uring_udp_config_validate_recurses_into_pbr() {
        // §172.4 — UringUdpConfig::validate() doit recurser dans
        // pbr.validate() ; un sous-config invalide doit faire échouer le
        // parent.
        let cfg = UringUdpConfig {
            pbr: UringPbrConfig {
                recv_bundle: Toggle::Force,
                pbuf_ring: Toggle::Disable,
                ..UringPbrConfig::default()
            },
            ..UringUdpConfig::default()
        };
        let err = cfg.validate().unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        assert!(err.to_string().contains("recv_bundle"));
    }

    #[test]
    fn validate_recurses_into_uring_udp_config_packet_pool() {
        // §172.6 R3-I-1 — UringUdpConfig::validate() doit aussi recurser
        // dans packet_pool.validate() (matrice mlock_pool × huge_pages,
        // §172.5). Sans cette recursion, opérateur posant `[uring_udp.
        // packet_pool] mlock_pool = "force" + huge_pages = "force"` passe
        // le load et ne fail qu'au boot via apply_pool_backing.
        let cfg = UringUdpConfig {
            packet_pool: PacketBufPoolConfig {
                slot_count: 512,
                slot_size: 2048,
                mlock_pool: Toggle::Force,
                huge_pages: Toggle::Force,
                ..PacketBufPoolConfig::default()
            },
            ..UringUdpConfig::default()
        };
        let err = cfg.validate().unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        assert!(err
            .to_string()
            .contains("mlock_pool=Force + huge_pages=Force"));
    }

    /// §172.10.1 R1-M1 — `UringUdpConfig::validate` doit aussi recurser
    /// dans `packet_pool.validate` pour la matrice
    /// `prefer_gigantic_pages=Force + huge_pages=Disable` (sister de la
    /// matrice `mlock_pool=Force + huge_pages=Force` couverte par
    /// `validate_recurses_into_uring_udp_config_packet_pool`). Sans
    /// cette recursion, opérateur posant
    /// `[uring_udp.packet_pool] prefer_gigantic_pages = "force" +
    /// huge_pages = "disable"` passe le load et ne fail qu'au boot via
    /// `apply_pool_backing` (ou silently force=>auto fallback selon le
    /// dispatch). Le branch `if matches!(self.prefer_gigantic_pages,
    /// Toggle::Force) && matches!(self.huge_pages, Toggle::Disable)`
    /// (pool.rs:1678) doit etre exerce typed.
    #[test]
    fn validate_recurses_into_uring_udp_config_packet_pool_prefer_gigantic_force_disable() {
        let cfg = UringUdpConfig {
            packet_pool: PacketBufPoolConfig {
                slot_count: 512,
                slot_size: 2048,
                huge_pages: Toggle::Disable,
                prefer_gigantic_pages: Toggle::Force,
                ..PacketBufPoolConfig::default()
            },
            ..UringUdpConfig::default()
        };
        let err = cfg.validate().unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        assert!(err
            .to_string()
            .contains("prefer_gigantic_pages=Force + huge_pages=Disable"));
    }

    #[test]
    fn pbr_max_ring_entries_is_kernel_uapi_ceiling() {
        // §172.4 — plafond UAPI io_uring_register_buf_ring(2) :
        // ring_entries <= 2^15 = 32_768.
        assert_eq!(PBR_MAX_RING_ENTRIES, 32_768);
    }

    /// §172.10.2 / §172.7.5 — `shard_numa_node` field default is `None`
    /// (first-touch only baseline ; sister-shape mirror plan §172.7.5
    /// `### Implementation` snippet `shard_numa_node: Option<u32>` line).
    #[test]
    fn uring_udp_config_default_shard_numa_node_is_none() {
        let cfg = UringUdpConfig::default();
        assert_eq!(cfg.shard_numa_node, None);
    }

    /// §172.10.5 / §172.7.5 — `thp_collapse` field default is `Toggle::Auto`
    /// (silent post-warmup attempt ; sister-shape mirror gso/gro defaults).
    #[test]
    fn uring_udp_config_default_thp_collapse_is_auto() {
        let cfg = UringUdpConfig::default();
        assert_eq!(cfg.thp_collapse, Toggle::Auto);
    }

    /// §172.8.13 — `udp_max_segments` default is `0` (= auto, resolved at boot
    /// to `caps.udp_max_segments`). Sister-shape mirror `thp_collapse` default.
    #[test]
    fn uring_udp_config_default_udp_max_segments_is_zero_auto() {
        let cfg = UringUdpConfig::default();
        assert_eq!(cfg.udp_max_segments, 0);
    }

    /// §172.8.13 — `udp_max_segments` is `#[serde(default)]` : an existing TOML
    /// that omits the field hydrates `0` (= auto), not a parse error.
    #[test]
    fn uring_udp_config_udp_max_segments_absent_from_toml_uses_default() {
        let toml_in = r#"
send_buffer = 2097152
recv_buffer = 2097152
gso = "auto"
gro = "auto"
zerocopy = "auto"
zerocopy_min_bytes = 2048
zerocopy_min_batch = 4
recv_multishot = "auto"
rx_pool_ceiling_pct = 75
shutdown_deadline_ms = 5000

[packet_pool]
slot_count = 512
slot_size = 2048

[pbr]
bgid = 0
pbuf_ring = "auto"
recv_bundle = "disable"
sock_nonempty_track = "auto"
pbuf_status_probe = true
"#;
        let cfg: UringUdpConfig = toml::from_str(toml_in).expect("TOML doit parser");
        assert_eq!(cfg.udp_max_segments, 0);
    }

    /// §172.8.13 — `udp_max_segments` round-trips through TOML serde. Operator
    /// override `[uring_udp] udp_max_segments = 64` must hydrate `64`.
    #[test]
    fn uring_udp_config_udp_max_segments_toml_round_trip() {
        let toml_in = r#"
send_buffer = 2097152
recv_buffer = 2097152
gso = "auto"
udp_max_segments = 64
gro = "auto"
zerocopy = "auto"
zerocopy_min_bytes = 2048
zerocopy_min_batch = 4
recv_multishot = "auto"
rx_pool_ceiling_pct = 75
shutdown_deadline_ms = 5000

[packet_pool]
slot_count = 512
slot_size = 2048

[pbr]
bgid = 0
pbuf_ring = "auto"
recv_bundle = "disable"
sock_nonempty_track = "auto"
pbuf_status_probe = true
"#;
        let cfg: UringUdpConfig = toml::from_str(toml_in).expect("TOML doit parser");
        assert_eq!(cfg.udp_max_segments, 64);
    }

    /// §172.8.13 — `validate()` rejects `udp_max_segments > 128` (kernel
    /// `UDP_MAX_SEGMENTS` ceiling) and accepts the `1` / `128` boundaries +
    /// `0` (auto). A config > 128 would produce a silent `EINVAL` at the first
    /// GSO `sendmsg`.
    #[test]
    fn uring_udp_config_udp_max_segments_bounds() {
        let cfg_over = UringUdpConfig {
            udp_max_segments: 129,
            ..UringUdpConfig::default()
        };
        let err = cfg_over
            .validate()
            .expect_err("udp_max_segments = 129 doit être rejeté");
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        assert!(
            err.to_string().contains("udp_max_segments"),
            "message d'erreur doit mentionner le field : {err}"
        );
        for ok in [0u32, 1, 64, 128] {
            UringUdpConfig {
                udp_max_segments: ok,
                ..UringUdpConfig::default()
            }
            .validate()
            .unwrap_or_else(|e| panic!("udp_max_segments = {ok} doit être accepté : {e}"));
        }
    }

    /// §172.10.2 / §172.7.5 — `shard_numa_node` round-trips through TOML
    /// serde. Operator override `[uring_udp] shard_numa_node = 1` must
    /// hydrate the field as `Some(1)`.
    #[test]
    fn uring_udp_config_shard_numa_node_toml_round_trip() {
        let toml_in = r#"
send_buffer = 2097152
recv_buffer = 2097152
gso = "auto"
gro = "auto"
zerocopy = "auto"
zerocopy_min_bytes = 2048
zerocopy_min_batch = 4
recv_multishot = "auto"
rx_pool_ceiling_pct = 75
shutdown_deadline_ms = 5000
shard_numa_node = 1
thp_collapse = "disable"

[packet_pool]
slot_count = 512
slot_size = 2048

[pbr]
bgid = 0
pbuf_ring = "auto"
recv_bundle = "disable"
sock_nonempty_track = "auto"
pbuf_status_probe = true
"#;
        let cfg: UringUdpConfig = toml::from_str(toml_in).expect("TOML doit parser");
        assert_eq!(cfg.shard_numa_node, Some(1));
        assert_eq!(cfg.thp_collapse, Toggle::Disable);
    }

    /// §172.10.2 / §172.7.5 — `validate()` rejects a `shard_numa_node` at
    /// or above 64 (effective u64-nodemask cap of the current
    /// `bind_region_to_numa_node` helper). Above the cap, the helper
    /// falls through silently — surfacing the operator typo at boot is
    /// cheaper than a runtime audit.
    #[test]
    fn uring_udp_config_shard_numa_node_rejects_above_max_numa_nodes() {
        let cfg = UringUdpConfig {
            shard_numa_node: Some(64),
            ..UringUdpConfig::default()
        };
        let err = cfg.validate().expect_err("node >= 64 doit être rejeté");
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        assert!(
            err.to_string().contains("shard_numa_node"),
            "message d'erreur doit mentionner le field : {err}"
        );
        // Just below cap : valid.
        let cfg_ok = UringUdpConfig {
            shard_numa_node: Some(63),
            ..UringUdpConfig::default()
        };
        cfg_ok
            .validate()
            .expect("node = 63 doit être accepté (just below cap)");
        // None : valid (first-touch baseline).
        let cfg_none = UringUdpConfig {
            shard_numa_node: None,
            ..UringUdpConfig::default()
        };
        cfg_none
            .validate()
            .expect("None doit être accepté (first-touch baseline)");
    }

    /// §172.10.2 / §172.7.5 — Absence du field `shard_numa_node` dans le
    /// TOML utilise le default `None` (operator-friendly : pas besoin de
    /// surcharger explicitement).
    #[test]
    fn uring_udp_config_shard_numa_node_absent_from_toml_uses_default() {
        let toml_in = r#"
send_buffer = 2097152
recv_buffer = 2097152
gso = "auto"
gro = "auto"
zerocopy = "auto"
zerocopy_min_bytes = 2048
zerocopy_min_batch = 4
recv_multishot = "auto"
rx_pool_ceiling_pct = 75
shutdown_deadline_ms = 5000

[packet_pool]
slot_count = 512
slot_size = 2048

[pbr]
bgid = 0
pbuf_ring = "auto"
recv_bundle = "disable"
sock_nonempty_track = "auto"
pbuf_status_probe = true
"#;
        let cfg: UringUdpConfig = toml::from_str(toml_in).expect("TOML doit parser");
        assert_eq!(cfg.shard_numa_node, None);
        assert_eq!(cfg.thp_collapse, Toggle::Auto);
    }

    /// §172.8.9b-inline-release — TOML round-trip exercises the
    /// `#[serde(default = "default_inline_release_min_pool_size")]`
    /// annotation. Operator override 1024 must survive a parse/serialize
    /// cycle. Sister-shape with `uring_udp_config_shard_numa_node_toml_round_trip`.
    #[test]
    fn uring_udp_config_inline_release_min_pool_size_toml_round_trip() {
        let toml_in = r#"
send_buffer = 2097152
recv_buffer = 2097152
gso = "auto"
gro = "auto"
zerocopy = "auto"
zerocopy_min_bytes = 2048
zerocopy_min_batch = 4
inline_release_min_pool_size = 1024
recv_multishot = "auto"
rx_pool_ceiling_pct = 75
shutdown_deadline_ms = 5000

[packet_pool]
slot_count = 512
slot_size = 2048

[pbr]
bgid = 0
pbuf_ring = "auto"
recv_bundle = "disable"
sock_nonempty_track = "auto"
pbuf_status_probe = true
"#;
        let cfg: UringUdpConfig = toml::from_str(toml_in).expect("TOML doit parser");
        assert_eq!(cfg.inline_release_min_pool_size, 1024);
    }

    /// §172.8.9b-inline-release — Absence du field dans le TOML utilise
    /// le default `256` (operator-friendly : pas besoin de surcharger
    /// explicitement pour les configs typiques).
    #[test]
    fn uring_udp_config_inline_release_min_pool_size_absent_from_toml_uses_default() {
        let toml_in = r#"
send_buffer = 2097152
recv_buffer = 2097152
gso = "auto"
gro = "auto"
zerocopy = "auto"
zerocopy_min_bytes = 2048
zerocopy_min_batch = 4
recv_multishot = "auto"
rx_pool_ceiling_pct = 75
shutdown_deadline_ms = 5000

[packet_pool]
slot_count = 512
slot_size = 2048

[pbr]
bgid = 0
pbuf_ring = "auto"
recv_bundle = "disable"
sock_nonempty_track = "auto"
pbuf_status_probe = true
"#;
        let cfg: UringUdpConfig = toml::from_str(toml_in).expect("TOML doit parser");
        assert_eq!(cfg.inline_release_min_pool_size, 256);
    }

    /// §172.8.9b-inline-release — Sentinel `0` via TOML accepted (operator
    /// opt-out for paranoid configs or pre-5.17 kernels).
    #[test]
    fn uring_udp_config_inline_release_min_pool_size_zero_sentinel_toml() {
        let toml_in = r#"
send_buffer = 2097152
recv_buffer = 2097152
gso = "auto"
gro = "auto"
zerocopy = "auto"
zerocopy_min_bytes = 2048
zerocopy_min_batch = 4
inline_release_min_pool_size = 0
recv_multishot = "auto"
rx_pool_ceiling_pct = 75
shutdown_deadline_ms = 5000

[packet_pool]
slot_count = 512
slot_size = 2048

[pbr]
bgid = 0
pbuf_ring = "auto"
recv_bundle = "disable"
sock_nonempty_track = "auto"
pbuf_status_probe = true
"#;
        let cfg: UringUdpConfig = toml::from_str(toml_in).expect("TOML doit parser");
        assert_eq!(cfg.inline_release_min_pool_size, 0);
        cfg.validate().expect("0 sentinel must pass validate");
    }

    // ── §172.11.1d.3 chunk D — ArrivalStatsConfig validate gate paths ──

    /// Default value passes validate (1000 is in (0, 1_000_000]).
    #[test]
    fn arrival_stats_config_default_validates() {
        ArrivalStatsConfig::default()
            .validate()
            .expect("default must pass");
    }

    /// `min_samples == 0` rejected (disables F3 confidence threshold).
    #[test]
    fn arrival_stats_config_validate_rejects_zero_min_samples() {
        let cfg = ArrivalStatsConfig { min_samples: 0 };
        let err = cfg.validate().unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        assert!(err.to_string().contains("min_samples"));
    }

    /// `min_samples > 1_000_000` rejected (operator typo guard).
    #[test]
    fn arrival_stats_config_validate_rejects_excessive_min_samples() {
        let cfg = ArrivalStatsConfig {
            min_samples: 1_000_001,
        };
        let err = cfg.validate().unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        assert!(err.to_string().contains("min_samples"));
    }

    // ── §172.11.1d.3 chunk D — TcpZcrxConfig validate gate paths ──

    /// `Toggle::Disable` short-circuits all gates (config can be pre-staged
    /// with placeholder/invalid values when feature is off).
    #[test]
    fn tcp_zcrx_config_validate_disable_skips_all_gates() {
        let cfg = TcpZcrxConfig {
            toggle: Toggle::Disable,
            // Deliberately invalid values that would fail every gate.
            refill_ring_entries: 0,
            slot_size: 1,
            area_len: 1,
            inline_slots_per_conn: 0,
            overflow_chunk_size: 0,
            drop_deadline_ms: 0,
            ..TcpZcrxConfig::default()
        };
        cfg.validate()
            .expect("Disable toggle short-circuits validate");
    }

    /// Default config with `toggle = Force` (or Auto) requires nic_name.
    /// Empty nic_name is the default ⇒ rejected.
    #[test]
    fn tcp_zcrx_config_validate_force_empty_nic_rejected() {
        let cfg = TcpZcrxConfig {
            toggle: Toggle::Force,
            ..TcpZcrxConfig::default()
        };
        let err = cfg.validate().unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        assert!(err.to_string().contains("nic_name"));
    }

    /// `refill_ring_entries == 0` rejected (Q2 LOCKED gate).
    #[test]
    fn tcp_zcrx_config_validate_rejects_zero_refill_entries() {
        let cfg = TcpZcrxConfig {
            toggle: Toggle::Force,
            nic_name: ArrayString::from("eth0").unwrap(),
            refill_ring_entries: 0,
            ..TcpZcrxConfig::default()
        };
        let err = cfg.validate().unwrap_err();
        assert!(err.to_string().contains("refill_ring_entries"));
        assert!(err.to_string().contains("power-of-2"));
    }

    /// `refill_ring_entries` non-power-of-2 rejected (Q2 LOCKED).
    #[test]
    fn tcp_zcrx_config_validate_rejects_non_power_of_2_refill() {
        let cfg = TcpZcrxConfig {
            toggle: Toggle::Force,
            nic_name: ArrayString::from("eth0").unwrap(),
            refill_ring_entries: 1023, // not a power of 2
            ..TcpZcrxConfig::default()
        };
        let err = cfg.validate().unwrap_err();
        assert!(err.to_string().contains("refill_ring_entries"));
    }

    /// `slot_size == 0` rejected.
    #[test]
    fn tcp_zcrx_config_validate_rejects_zero_slot_size() {
        let cfg = TcpZcrxConfig {
            toggle: Toggle::Force,
            nic_name: ArrayString::from("eth0").unwrap(),
            slot_size: 0,
            ..TcpZcrxConfig::default()
        };
        let err = cfg.validate().unwrap_err();
        assert!(err.to_string().contains("slot_size"));
    }

    /// `slot_size = 100` (sub-page on 4K systems) rejected.
    #[test]
    fn tcp_zcrx_config_validate_rejects_sub_page_slot_size() {
        let cfg = TcpZcrxConfig {
            toggle: Toggle::Force,
            nic_name: ArrayString::from("eth0").unwrap(),
            slot_size: 100, // < 4096 page size on x86_64 / aarch64-4K
            ..TcpZcrxConfig::default()
        };
        let err = cfg.validate().unwrap_err();
        assert!(err.to_string().contains("slot_size"));
    }

    /// `area_len = 0` rejected.
    #[test]
    fn tcp_zcrx_config_validate_rejects_zero_area_len() {
        let cfg = TcpZcrxConfig {
            toggle: Toggle::Force,
            nic_name: ArrayString::from("eth0").unwrap(),
            area_len: 0,
            ..TcpZcrxConfig::default()
        };
        let err = cfg.validate().unwrap_err();
        assert!(err.to_string().contains("area_len"));
    }

    /// `area_len` not divisible by `slot_size` rejected (B+C M8).
    #[test]
    fn tcp_zcrx_config_validate_rejects_non_divisible_area_len() {
        let cfg = TcpZcrxConfig {
            toggle: Toggle::Force,
            nic_name: ArrayString::from("eth0").unwrap(),
            slot_size: 4096,
            area_len: 4096 + 1, // not a multiple of 4096
            ..TcpZcrxConfig::default()
        };
        let err = cfg.validate().unwrap_err();
        assert!(err.to_string().contains("area_len"));
        assert!(err.to_string().contains("slot_size"));
    }

    /// nic_name with non-ASCII char rejected (`if_nametoindex` C-string compat).
    #[test]
    fn tcp_zcrx_config_validate_rejects_non_ascii_nic_name() {
        // ArrayString accepts UTF-8 ; we craft a non-ASCII string to test
        // the validate gate (the actual character isn't important — the
        // ASCII check is what matters).
        let cfg = TcpZcrxConfig {
            toggle: Toggle::Force,
            nic_name: ArrayString::from("eth\u{00e9}").unwrap(), // 'é' is non-ASCII
            ..TcpZcrxConfig::default()
        };
        let err = cfg.validate().unwrap_err();
        assert!(err.to_string().contains("nic_name"));
        assert!(err.to_string().contains("ASCII"));
    }

    /// `inline_slots_per_conn == 0` rejected.
    #[test]
    fn tcp_zcrx_config_validate_rejects_zero_inline_slots() {
        let cfg = TcpZcrxConfig {
            toggle: Toggle::Force,
            nic_name: ArrayString::from("eth0").unwrap(),
            inline_slots_per_conn: 0,
            ..TcpZcrxConfig::default()
        };
        let err = cfg.validate().unwrap_err();
        assert!(err.to_string().contains("inline_slots_per_conn"));
    }

    /// `inline_slots_per_conn > 4096` rejected.
    #[test]
    fn tcp_zcrx_config_validate_rejects_excessive_inline_slots() {
        let cfg = TcpZcrxConfig {
            toggle: Toggle::Force,
            nic_name: ArrayString::from("eth0").unwrap(),
            inline_slots_per_conn: 4097,
            ..TcpZcrxConfig::default()
        };
        let err = cfg.validate().unwrap_err();
        assert!(err.to_string().contains("inline_slots_per_conn"));
    }

    /// `overflow_chunk_size < 16` rejected.
    #[test]
    fn tcp_zcrx_config_validate_rejects_low_overflow_chunk_size() {
        let cfg = TcpZcrxConfig {
            toggle: Toggle::Force,
            nic_name: ArrayString::from("eth0").unwrap(),
            overflow_chunk_size: 15,
            ..TcpZcrxConfig::default()
        };
        let err = cfg.validate().unwrap_err();
        assert!(err.to_string().contains("overflow_chunk_size"));
    }

    /// `overflow_chunk_size > 1024` rejected.
    #[test]
    fn tcp_zcrx_config_validate_rejects_high_overflow_chunk_size() {
        let cfg = TcpZcrxConfig {
            toggle: Toggle::Force,
            nic_name: ArrayString::from("eth0").unwrap(),
            overflow_chunk_size: 1025,
            ..TcpZcrxConfig::default()
        };
        let err = cfg.validate().unwrap_err();
        assert!(err.to_string().contains("overflow_chunk_size"));
    }

    /// `drop_deadline_ms < 1000` rejected (E C1 range).
    #[test]
    fn tcp_zcrx_config_validate_rejects_short_drop_deadline() {
        let cfg = TcpZcrxConfig {
            toggle: Toggle::Force,
            nic_name: ArrayString::from("eth0").unwrap(),
            drop_deadline_ms: 999,
            ..TcpZcrxConfig::default()
        };
        let err = cfg.validate().unwrap_err();
        assert!(err.to_string().contains("drop_deadline_ms"));
    }

    /// `drop_deadline_ms > 30000` rejected (sister-shape avec
    /// `shutdown_deadline_ms` §172.8.17).
    #[test]
    fn tcp_zcrx_config_validate_rejects_long_drop_deadline() {
        let cfg = TcpZcrxConfig {
            toggle: Toggle::Force,
            nic_name: ArrayString::from("eth0").unwrap(),
            drop_deadline_ms: 30_001,
            ..TcpZcrxConfig::default()
        };
        let err = cfg.validate().unwrap_err();
        assert!(err.to_string().contains("drop_deadline_ms"));
    }

    // ── §172.12.5 — data-path config field gates ──

    /// All §172.12.5 data-path defaults pass `validate` under a valid base
    /// (`window_update_threshold = 64 KB ≤ 16 MB area`, `stall_deadline_ticks
    /// = 30 ∈ [1, 3600]`). Guards against a default that fails its own gate.
    #[test]
    fn tcp_zcrx_config_validate_datapath_defaults_pass() {
        let cfg = TcpZcrxConfig {
            toggle: Toggle::Force,
            nic_name: ArrayString::from("eth0").unwrap(),
            ..TcpZcrxConfig::default()
        };
        cfg.validate()
            .expect("§172.12.5 data-path defaults must pass validate");
    }

    /// `window_update_threshold == 0` rejected (would request a window update
    /// every byte).
    #[test]
    fn tcp_zcrx_config_validate_rejects_zero_window_update_threshold() {
        let cfg = TcpZcrxConfig {
            toggle: Toggle::Force,
            nic_name: ArrayString::from("eth0").unwrap(),
            window_update_threshold: 0,
            ..TcpZcrxConfig::default()
        };
        let err = cfg.validate().unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        assert!(err.to_string().contains("window_update_threshold"));
    }

    /// `window_update_threshold > area_len` rejected (unreachable threshold —
    /// the whole shard area bounds outstanding bytes).
    #[test]
    fn tcp_zcrx_config_validate_rejects_window_update_threshold_above_area() {
        let cfg = TcpZcrxConfig {
            toggle: Toggle::Force,
            nic_name: ArrayString::from("eth0").unwrap(),
            slot_size: 4096,
            area_len: 4096,
            window_update_threshold: 4097, // > area_len
            ..TcpZcrxConfig::default()
        };
        let err = cfg.validate().unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        assert!(err.to_string().contains("window_update_threshold"));
        assert!(err.to_string().contains("area_len"));
    }

    /// `stall_deadline_ticks == 0` rejected (would force-close on first tick).
    #[test]
    fn tcp_zcrx_config_validate_rejects_zero_stall_deadline_ticks() {
        let cfg = TcpZcrxConfig {
            toggle: Toggle::Force,
            nic_name: ArrayString::from("eth0").unwrap(),
            stall_deadline_ticks: 0,
            ..TcpZcrxConfig::default()
        };
        let err = cfg.validate().unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        assert!(err.to_string().contains("stall_deadline_ticks"));
    }

    /// `stall_deadline_ticks > 3600` rejected (disable via `toggle`, not a
    /// near-infinite deadline).
    #[test]
    fn tcp_zcrx_config_validate_rejects_excessive_stall_deadline_ticks() {
        let cfg = TcpZcrxConfig {
            toggle: Toggle::Force,
            nic_name: ArrayString::from("eth0").unwrap(),
            stall_deadline_ticks: 3601,
            ..TcpZcrxConfig::default()
        };
        let err = cfg.validate().unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        assert!(err.to_string().contains("stall_deadline_ticks"));
    }

    /// Serde defaults : a TOML omitting the §172.12.5 data-path fields gets
    /// `window_update_threshold = 65536`, `stall_deadline_ticks = 30`,
    /// `zerocopy_fallback = Auto`.
    #[test]
    fn tcp_zcrx_config_serde_datapath_defaults() {
        // Empty TOML table → all serde defaults.
        let cfg: TcpZcrxConfig = toml::from_str("").expect("empty TOML parses");
        assert_eq!(cfg.window_update_threshold, 65_536);
        assert_eq!(cfg.stall_deadline_ticks, 30);
        assert_eq!(cfg.zerocopy_fallback, Toggle::Auto);
        // Default::default() agrees with serde defaults.
        let d = TcpZcrxConfig::default();
        assert_eq!(d.window_update_threshold, 65_536);
        assert_eq!(d.stall_deadline_ticks, 30);
        assert_eq!(d.zerocopy_fallback, Toggle::Auto);
    }

    /// `resolve(max_connections)` auto-resolves `overflow_chunks=0` to
    /// clamp(16, 2048) when toggle != Disable.
    #[test]
    fn tcp_zcrx_config_resolve_auto_clamps_overflow_chunks() {
        let mut cfg = TcpZcrxConfig {
            toggle: Toggle::Force,
            nic_name: ArrayString::from("eth0").unwrap(),
            overflow_chunks: 0,
            ..TcpZcrxConfig::default()
        };
        // max_connections=128 → 128/8 = 16, clamp(16, 2048) = 16.
        cfg.resolve(128);
        assert_eq!(cfg.overflow_chunks, 16);
        // Idempotent : second call doesn't change the resolved value.
        cfg.resolve(128);
        assert_eq!(cfg.overflow_chunks, 16);
    }

    /// `resolve(max_connections)` clamps to upper bound 2048.
    #[test]
    fn tcp_zcrx_config_resolve_clamps_high() {
        let mut cfg = TcpZcrxConfig {
            toggle: Toggle::Auto,
            nic_name: ArrayString::from("eth0").unwrap(),
            overflow_chunks: 0,
            ..TcpZcrxConfig::default()
        };
        // max_connections=100_000 → 100_000/8 = 12_500, clamp(16, 2048) = 2048.
        cfg.resolve(100_000);
        assert_eq!(cfg.overflow_chunks, 2048);
    }

    /// `resolve(max_connections)` skips when toggle == Disable.
    #[test]
    fn tcp_zcrx_config_resolve_skips_disable() {
        let mut cfg = TcpZcrxConfig {
            toggle: Toggle::Disable,
            overflow_chunks: 0,
            ..TcpZcrxConfig::default()
        };
        cfg.resolve(1_024);
        // Disabled ⇒ overflow_chunks stays 0 (no auto-resolve).
        assert_eq!(cfg.overflow_chunks, 0);
    }

    // ── §172.11.1d.3 chunk D — UringUdpConfig::validate recursion ──

    /// Invalid `arrival_stats` sub-config bubbles up.
    #[test]
    fn uring_udp_config_validate_recurses_into_arrival_stats() {
        let cfg = UringUdpConfig {
            arrival_stats: ArrivalStatsConfig { min_samples: 0 },
            ..UringUdpConfig::default()
        };
        let err = cfg.validate().unwrap_err();
        assert!(err.to_string().contains("arrival_stats"));
    }

    // Saga 38 cleanup : `uring_udp_config_validate_recurses_into_timeout`
    // test deleted. The `timeout` sub-config of `UringUdpConfig` is no
    // longer present (consumer retired in saga 37 ; field retired in
    // saga 38). The active `UringTimeoutConfig` validate cascade is on
    // `UringCoreConfig.timeout` instead, covered by
    // `uring_core_config_validate_recurses_into_timeout_sub_config`
    // (production path).

    /// Invalid `tcp_zcrx` sub-config bubbles up via UringUdpConfig validate.
    /// Force without nic_name is the canonical sad path.
    #[test]
    fn uring_udp_config_validate_recurses_into_tcp_zcrx() {
        let cfg = UringUdpConfig {
            tcp_zcrx: TcpZcrxConfig {
                toggle: Toggle::Force,
                ..TcpZcrxConfig::default()
            },
            ..UringUdpConfig::default()
        };
        let err = cfg.validate().unwrap_err();
        assert!(err.to_string().contains("tcp_zcrx"));
    }

    /// `UringUdpConfig::resolve` propagates to `tcp_zcrx.resolve` (verified
    /// via the auto-resolved overflow_chunks value).
    #[test]
    fn uring_udp_config_resolve_propagates_to_tcp_zcrx() {
        let mut cfg = UringUdpConfig {
            tcp_zcrx: TcpZcrxConfig {
                toggle: Toggle::Auto,
                nic_name: ArrayString::from("eth0").unwrap(),
                overflow_chunks: 0,
                ..TcpZcrxConfig::default()
            },
            ..UringUdpConfig::default()
        };
        cfg.resolve(128);
        assert_eq!(cfg.tcp_zcrx.overflow_chunks, 16);
    }

    /// Default `UringUdpConfig` passes validate (all sub-configs default OK).
    #[test]
    fn uring_udp_config_default_validates() {
        UringUdpConfig::default()
            .validate()
            .expect("default must pass");
    }

    /// §172.11.1d.6b chunk B.1 — UringUdpConfig.rx_habss + tx_habss
    /// sub-config fields exist with HabssConfig type ; default impl
    /// returns valid config that passes Validate.
    #[test]
    fn uring_udp_config_includes_habss_sub_configs_and_validates() {
        let cfg = UringUdpConfig::default();
        // Both fields present and accessible :
        let _rx: &crate::io::linux_uring::habss::HabssConfig = &cfg.rx_habss;
        let _tx: &crate::io::linux_uring::habss::HabssConfig = &cfg.tx_habss;
        // Default values pass Validate (HABSS Default + UringUdp validates) :
        cfg.validate()
            .expect("default UringUdpConfig must validate");
    }

    /// §172.11.1d.6b chunk B.1 — Validate propagates HABSS sub-config
    /// errors up the chain (cap_min = 0 violates HabssConfig invariant).
    /// R0 batch 2 finding 5 — verify direction substring appears in the
    /// wrapped error message (`uring_udp.rx_habss : ...` vs
    /// `uring_udp.tx_habss : ...`) so operators can identify which
    /// direction's sub-config is misconfigured.
    #[test]
    fn uring_udp_config_propagates_habss_validation_errors() {
        let mut cfg = UringUdpConfig::default();
        cfg.rx_habss.cap_min = 0; // HabssConfig invariant : cap_min >= 1
        let err = cfg.validate().unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
        assert!(
            err.to_string().contains("cap_min"),
            "expected cap_min error, got: {err}"
        );
        assert!(
            err.to_string().contains("rx_habss"),
            "expected rx_habss direction substring, got: {err}"
        );

        // Sister test : tx_habss path must surface tx direction substring,
        // not rx. Independent code path (rx_habss validates OK with default,
        // then tx_habss fails).
        let mut cfg2 = UringUdpConfig::default();
        cfg2.tx_habss.cap_min = 0;
        let err2 = cfg2.validate().unwrap_err();
        assert_eq!(err2.kind(), std::io::ErrorKind::InvalidInput);
        assert!(
            err2.to_string().contains("tx_habss"),
            "expected tx_habss direction substring, got: {err2}"
        );
        assert!(
            !err2.to_string().contains("rx_habss"),
            "tx_habss error must NOT contain rx_habss substring, got: {err2}"
        );
    }

    /// `F-§172.11.4-incoming-cpu-bind-runtime-recheck` — Default
    /// `IncomingCpuRebindConfig` has `interval_ns = 60 s` (sister-shape
    /// with `KpatchConfig::reprobe_interval_ns` default).
    #[test]
    fn incoming_cpu_rebind_config_default_60s() {
        let cfg = IncomingCpuRebindConfig::default();
        assert_eq!(cfg.interval_ns, 60_000_000_000);
    }

    /// `F-§172.11.4-incoming-cpu-bind-runtime-recheck` — Boundary check
    /// rejects `interval_ns < 1 s` (anti-pathological-tight-loop gate).
    #[test]
    fn incoming_cpu_rebind_config_validate_rejects_sub_second_interval() {
        let cfg = IncomingCpuRebindConfig {
            interval_ns: 999_999_999,
        };
        let err = cfg
            .validate()
            .expect_err("sub-1s interval must fail validate");
        assert!(
            err.to_string().contains("interval_ns"),
            "expected interval_ns substring, got: {err}"
        );
    }

    /// `F-§172.11.4-incoming-cpu-bind-runtime-recheck` — Boundary check
    /// rejects `interval_ns > 1 h` (effective-disable-via-misconfiguration gate).
    /// Operator should set `incoming_cpu_bind = Toggle::Disable` to disable
    /// the probe entirely rather than slowing to near-zero rate.
    #[test]
    fn incoming_cpu_rebind_config_validate_rejects_super_hour_interval() {
        let cfg = IncomingCpuRebindConfig {
            interval_ns: 3_600_000_000_001,
        };
        let err = cfg
            .validate()
            .expect_err("super-1h interval must fail validate");
        assert!(
            err.to_string().contains("interval_ns"),
            "expected interval_ns substring, got: {err}"
        );
    }

    /// `F-§172.11.4-incoming-cpu-bind-runtime-recheck` — Boundary accept
    /// both inclusive limits (1 s and 1 h).
    #[test]
    fn incoming_cpu_rebind_config_validate_accepts_inclusive_bounds() {
        let cfg_min = IncomingCpuRebindConfig {
            interval_ns: 1_000_000_000,
        };
        cfg_min
            .validate()
            .expect("1 s lower bound must pass validate");
        let cfg_max = IncomingCpuRebindConfig {
            interval_ns: 3_600_000_000_000,
        };
        cfg_max
            .validate()
            .expect("1 h upper bound must pass validate");
    }

    /// `F-§172.11.4-incoming-cpu-bind-runtime-recheck` — `UringUdpConfig`
    /// default carries the `IncomingCpuRebindConfig::default()` interval (60 s).
    #[test]
    fn uring_udp_config_default_carries_incoming_cpu_rebind_60s() {
        let cfg = UringUdpConfig::default();
        assert_eq!(cfg.incoming_cpu_rebind.interval_ns, 60_000_000_000);
    }

    /// `F-§172.11.4-incoming-cpu-bind-runtime-recheck` — `UringUdpConfig::validate`
    /// wraps `IncomingCpuRebindConfig::validate` errors with the
    /// `uring_udp.incoming_cpu_rebind :` context prefix (sister-shape with
    /// the `rx_habss` / `tx_habss` wrapper at L2204). Sister test :
    /// `uring_udp_config_propagates_habss_validation_errors`.
    #[test]
    fn uring_udp_config_propagates_incoming_cpu_rebind_validation_errors() {
        // Sub-second interval → IncomingCpuRebindConfig::validate fails ;
        // wrapper prepends "uring_udp.incoming_cpu_rebind :" context.
        let mut cfg = UringUdpConfig::default();
        cfg.incoming_cpu_rebind.interval_ns = 999_999_999;
        let err = cfg
            .validate()
            .expect_err("sub-1s interval must fail validate");
        let msg = err.to_string();
        assert!(
            msg.contains("uring_udp.incoming_cpu_rebind"),
            "expected wrapper context substring, got: {msg}"
        );
        assert!(
            msg.contains("interval_ns"),
            "expected inner key substring, got: {msg}"
        );
    }
}
