//! §172.12.4 — Kpatch awareness : périodique re-probe `KernelCapabilities`
//! pour détecter une dérive post-livepatch.
//!
//! # Why
//! Linux Livepatch (ex-kpatch / kGraft) applique des patches kernel sans
//! reboot. En production (Cloudflare / Google / Meta), c'est utilisé pour
//! les CVE security hotfixes. Le plan transport actuel n'est pas
//! kpatch-aware : les `KernelCapabilities` cachées au boot peuvent devenir
//! stale après un livepatch, causant :
//! - Feature disappeared (CVE-induced disable) → code-path UB car probe
//!   boot-time disait "supported"
//! - Feature appeared (rare, kpatch surtout bug-fix) → plan ignore
//!
//! # SOTA industrial
//! Cloudflare / Google / Meta : trust kpatch préserve UAPI (99 % vrai), pas
//! de userspace reaction spécifique. Pour 1 % des cas pathologiques :
//! periodic cap re-probe sur cold-tick (1 Hz) — la solution implémentée ici.
//!
//! # Threading model
//! Single-shard owner — `KpatchMonitor` vit dans `UringUdp.kpatch`, accédé
//! via le cold-tick free-function `kpatch_tick(udp, now_ns)` (sub-saga 2c
//! chunk B). Pas de cross-thread access ; les compteurs observability
//! (`IoStats.kpatch_caps_diff` / `kpatch_features_lost` /
//! `kpatch_features_gained` [§172.12.4 info-only] / `kpatch_probe_errors`)
//! sont AtomicU64 Relaxed pour lecture par le monitoring side-channel
//! (émis Σ-across-shards via `charting_kpatch_*_total` à `/metrics`).
//!
//! # Cold-path cost
//! Un appel `KernelCapabilities::probe(&ring)` ≈ 11 syscalls + 5
//! setsockopt probes + hugepages sysfs walk. Coût ~100 µs typique. Gated
//! par `reprobe_interval_ns` (default 60 s) → < 0.001 % CPU at idle.
//!
//! # Forward-flags
//! `kpatch_tick` (sub-saga 2c chunk B) + `kpatch_reconcile` FailFast/
//! Disable wire-ins (sub-saga 3 chunk C) SHIPPED. ✅ Closed FINAL :
//! `F-§172.11.1d.2c-kpatch-failfast-shutdown` +
//! `F-§172.11.1d.2c-kpatch-disable-policy-wire` (R3-R6-M3 fix —
//! module-level rustdoc cleanup post forward-flag closure).

use crate::io::linux_uring::capabilities::KernelCapabilities;

/// Monitor de kpatch awareness. Tient une snapshot des `KernelCapabilities`
/// observées au boot (ou à la dernière re-probe) et un timer pour
/// déclencher les re-probes périodiques.
///
/// Pas de Drop side-effect : tous les fields sont POD-compatible (Clone
/// pour KernelCapabilities, u64 / KpatchConfig / u32 plain).
///
/// Sister-shape avec les autres controllers (`ArrivalStats`,
/// `TimeoutController`, `NapiController`, `SpinController`) : owned dans
/// `UringUdp` post-§172.11.1d.2c sub-saga.
#[derive(Clone, Debug)]
pub struct KpatchMonitor {
    /// Snapshot des capabilities boot-time (ou last re-probe). Comparé à
    /// `KernelCapabilities::probe(&ring)` au cold-tick suivant pour
    /// détecter le drift. Sub-saga 2c chunk B `kpatch_tick` mutate via
    /// `std::mem::replace(&mut kpatch.caps, fresh)` (atomic swap, pas de
    /// clone hot-path).
    pub caps: KernelCapabilities,
    /// Timestamp ns du dernier re-probe (CLOCK_MONOTONIC via
    /// `crate::clock::monotonic_ns`). `0` au boot, mis à jour à chaque
    /// firing du gate `reprobe_interval_ns`.
    pub last_reprobe_ns: u64,
    /// Config opérateur (enabled flag + reprobe interval +
    /// FeatureLossPolicy). Default = disabled (kpatch est opt-in).
    pub config: KpatchConfig,
    /// Compteur cumulatif de re-probes ayant détecté un diff vs caps
    /// snapshot. Rapporté observability via `IoStats.kpatch_caps_diff`
    /// AtomicU64 (incrementé par `kpatch_tick` chunk B).
    pub stats_diffs: u32,
}

impl KpatchMonitor {
    /// Constructor pour `bind_preinited` Stage 1 (sub-saga 2c chunk B).
    /// `caps` est typiquement `(*init.caps).clone()` (deep clone du Arc
    /// — coût one-shot boot acceptable, KernelCapabilities ~50 fields).
    ///
    /// # Hot-path cost
    /// N/A — appelé une fois au boot dans `bind_preinited` Stage 1.
    /// Coût : 1 KernelCapabilities clone (~50 field copies, no syscall) +
    /// 4 field assigns. ~100 ns total — invisible boot-time.
    ///
    /// # Cold-path cost
    /// Identique au hot-path : un appel one-shot. Pas de réinvocation
    /// post-boot (sub-saga 3 preinit_shards créé KpatchMonitor par shard
    /// au démarrage, jamais re-créé pendant la lifetime du shard).
    ///
    /// # Threading model
    /// Single-shard owner — créé sur le boot thread, moved cross-thread
    /// vers le shard thread via `Pin<Box<UringUdp>>: Send` (l'owner
    /// `UringUdp` porte le `KpatchMonitor` field). Pas de cross-thread
    /// access concurrent : `KpatchMonitor` reste accédé exclusivement par
    /// le shard owner via `&mut UringUdp` exclusivity.
    ///
    /// # Forward-flags
    /// Sub-saga 3 preinit_shards remplacera `(*init.caps).clone()` par
    /// `Arc::clone(&init.caps).as_ref().clone()` ou similaire si une
    /// optimisation Arc-shared se justifie. Pour 2c : deep clone direct
    /// (Strategy α-prime conservation Arc cost ~négligeable au boot).
    ///
    /// # Generalist transport applicability
    /// Pattern réutilisable cross-protocol pour tout backend kernel-cap-
    /// cached avec livepatch awareness (E L3 fix : généralisation — tout
    /// pinned self-ref I/O state machine consume ce pattern, e.g.
    /// HTTP/QUIC/CDN/broker designs). Le constructor signature
    /// `new(config, caps_snapshot) -> Self` est sister-shape avec d'autres
    /// controllers du transport (`ArrivalStats::new(...)`,
    /// `TimeoutController::new(...)`, `NapiController::new(...)?`,
    /// `SpinController::new(...)?`).
    ///
    /// # Scope deviations
    /// Aucune. Constructor minimal infallible (vs `NapiController::new` /
    /// `SpinController::new` qui sont fallibles `io::Result<Self>`) —
    /// `KpatchMonitor` ne fait aucune syscall au constructor (la probe
    /// happens lazily dans `kpatch_tick` cold path).
    #[inline]
    pub fn new(config: KpatchConfig, caps: KernelCapabilities) -> Self {
        Self {
            caps,
            last_reprobe_ns: 0,
            config,
            stats_diffs: 0,
        }
    }
}

/// Cold-tick free function (split-borrow discipline per plan §172.12.4 fix
/// L26375-L26384) — destructure UringUdp en disjoint fields.
///
/// # Why a free function (not a method on KpatchMonitor)
/// Une `impl KpatchMonitor { fn tick(&mut self, udp: &mut UringUdp) }`
/// emprunterait `&mut self` *sur* `udp.kpatch` ET `&mut udp` simultanément
/// — borrow conflict.
///
/// **Pattern (B+C H3 clarification)** : le caller passe un SEUL `&mut
/// UringUdp` (e.g. `cold_tick_1hz` invoque `kpatch_tick(self.pin_get_inner_mut(),
/// now_ns)` — voir `udp.rs::cold_tick_1hz`). Le split-borrow disjoint sub-
/// field happens **à l'intérieur** du callee body : `let UringUdp { kpatch,
/// core, stats, .. } = udp;` produit 3 disjoint bindings que le borrow-
/// checker accepte. Le caller n'a pas besoin de destructurer — il passe
/// juste `&mut UringUdp`. Pas d'`unsafe`, pas de RefCell, pas de wrapping
/// au site d'appel. Sister-shape avec `maybe_resurrect_errqueue` (méthode
/// privée sur UringUdpBound qui suit le même pattern interne).
///
/// # Hot-path cost
/// Gate cold-tick 1 Hz + `enabled = false` par défaut → **0 cycles** at
/// idle. Quand activé, `now_ns - last_reprobe_ns < reprobe_interval_ns`
/// (default 60 s) → 1 compare + 1 branch = ~3 cycles, prédictable taken
/// 99 % du temps.
///
/// # Cold-path cost
/// `KernelCapabilities::probe(&core.ring)` ≈ 11 syscalls + 5 setsockopt
/// probes + hugepages sysfs walk. ~100 µs typique. Une fois par
/// reprobe_interval_ns (60 s default) → < 0.001 % CPU.
///
/// # Threading model
/// Single-shard owner via &mut UringUdp exclusivity. Pas de cross-thread
/// access. Les compteurs observability `IoStats.kpatch_caps_diff` +
/// `kpatch_features_lost` sont AtomicU64 Relaxed pour lecture concurrente
/// par le monitoring side-channel (single-writer / multi-reader).
///
/// # Forward-flags
/// `kpatch_reconcile` (free function, sister-shape) dispatch sur
/// `FeatureLossPolicy` quand un diff caps est détecté.
///
/// # Generalist transport applicability
/// Pattern réutilisable cross-protocol pour tout backend kernel-cap-cached
/// avec livepatch awareness (E L3 fix : généralisation — toute pinned
/// self-ref I/O state machine consume ce pattern). Cold-tick gating +
/// free-function split-borrow s'appliquent identiquement.
///
/// # Scope deviations
/// Pas un `&mut self` method per discussion ci-dessus.
pub fn kpatch_tick<const S: usize, const SS: usize>(
    udp: &mut crate::io::linux_uring::udp::UringUdp<S, SS>,
    now_ns: u64,
) {
    use crate::io::linux_uring::udp::UringUdp;
    let UringUdp {
        kpatch,
        kpatch_netlink,
        core,
        stats,
        ..
    } = udp;
    if !kpatch.config.enabled {
        return;
    }
    // §172.12.4 Option C — netlink fast path. Poll the per-shard uevent watcher
    // (when `netlink_fast_path` opened it) BEFORE the interval gate ; on a
    // `livepatch_`/`klp_` module add, back-date `last_reprobe_ns` by one full
    // interval so the gate below fires THIS tick (reaction ≤ 1 s vs ≤
    // `reprobe_interval_ns`). `kpatch_netlink` is split-borrow-disjoint from
    // `kpatch`/`core`/`stats`. `poll()` never blocks (MSG_DONTWAIT) ; a poll
    // error is ignored — best-effort accelerator, the 60 s periodic gate still
    // fires. (Realistic livepatches occur in steady state, uptime ≫ interval,
    // so `saturating_sub` reaching 0 below `interval` at boot is a non-issue.)
    if let Some(watcher) = kpatch_netlink.as_ref() {
        if matches!(watcher.poll(), Ok(true)) {
            kpatch.last_reprobe_ns = now_ns.saturating_sub(kpatch.config.reprobe_interval_ns);
        }
    }
    if now_ns.saturating_sub(kpatch.last_reprobe_ns) < kpatch.config.reprobe_interval_ns {
        return;
    }
    kpatch.last_reprobe_ns = now_ns;
    // §172.11.1d.2c B+C H2 — Surface probe failures via dedicated counter.
    // Sister-shape avec kpatch_caps_diff + kpatch_features_lost cold-tail
    // observability. Sans ce compteur, des Err permanents (ENOMEM,
    // Landlock denial, ring fd corruption post-livepatch) seraient silently
    // rate-limited à 1 attempt par reprobe_interval_ns sans signal.
    let fresh = match KernelCapabilities::probe(&core.ring) {
        Ok(c) => c,
        Err(_) => {
            stats
                .fields()
                .kpatch_probe_errors
                .fetch_add(1, core::sync::atomic::Ordering::Relaxed);
            return;
        }
    };
    if fresh == kpatch.caps {
        return;
    }
    // Diff détecté — incrémente compteurs observability.
    kpatch.stats_diffs = kpatch.stats_diffs.saturating_add(1);
    stats
        .fields()
        .kpatch_caps_diff
        .fetch_add(1, core::sync::atomic::Ordering::Relaxed);
    // Atomic swap (KernelCapabilities pas Copy à cause de SmallVec ;
    // mem::replace évite clone).
    let old_caps = core::mem::replace(&mut kpatch.caps, fresh);
    // bindings drop ici (NLL) ; udp ré-empruntable pour kpatch_reconcile.
    // §172.11.1d.3 — `now_ns` propagé pour FailFast wire-in
    // (`udp.request_shutdown(now_ns)` sur drift détecté).
    kpatch_reconcile(udp, &old_caps, now_ns);
}

/// Réconcilie les disparitions de features kernel post-livepatch selon
/// `FeatureLossPolicy`. Sister-shape avec `kpatch_tick` : free function
/// pour permettre disjoint sub-field borrows sur UringUdp.
///
/// # Policy dispatch (post §172.11.1d.3 chunk C)
///
/// - **Warn** : counter only — `kpatch_features_lost` AtomicU64 incrémenté
///   par feature lost. Caller (server) maps le counter → log/metric/alert
///   selon son runtime ; transport reste runtime-agnostic per
///   transport-agnostic design.
/// - **Disable** (Q4 LOCKED) : counter + per-feature `handle_disable_loss`
///   atomic clear de l'état UringUdp affecté (single `&mut` block,
///   préserve les invariants e.g. `zcrx_active ⟹ zcrx.is_some()`).
///   `F-§172.11.1d.2c-kpatch-disable-policy-wire` ✅ closed FINAL en
///   sub-saga 3 chunk C (R3-R6-L2 fix — sister-shape closure marker).
/// - **FailFast** (Q4 LOCKED + B+C-L3 fix) : counter +
///   `udp.request_shutdown(now_ns)` sur LOSS detected only
///   (`losses > 0` ; gains do NOT trigger shutdown).
///   `F-§172.11.1d.2c-kpatch-failfast-shutdown` ✅ closed FINAL en
///   sub-saga 3 chunk C (R3-R6-L2 fix — sister-shape closure marker).
fn kpatch_reconcile<const S: usize, const SS: usize>(
    udp: &mut crate::io::linux_uring::udp::UringUdp<S, SS>,
    old: &KernelCapabilities,
    now_ns: u64,
) {
    let policy = udp.kpatch.config.feature_loss_policy;
    // §172.11.1d.3 B+C-L3 fix : track LOSS count (not just any drift) for
    // the FailFast wire-in below. A kernel UPGRADE that GAINS a feature
    // (`!old.X && fresh.X`) should NOT trigger shard shutdown — only
    // genuine LOSSES (`old.X && !fresh.X`) reflect the operationally-
    // dangerous "feature disappeared mid-flight" case the FailFast policy
    // is designed for. Counter resides on the stack (cold path 1 Hz max).
    let mut losses: u8 = 0;
    // §172.12.4 — Single-pass per-field drift handler covering BOTH
    // directions in one field-pair read (cold-path 1 Hz ; efficiency is
    // moot, but DRY beats two parallel macros). The LOSS branch is
    // byte-identical with the pre-§172.12.4 `handle_loss!` (policy dispatch
    // + `losses` accounting unchanged) ; the GAIN branch (`else if`) is
    // INFO-ONLY — it bumps `kpatch_features_gained` and never touches
    // `losses` nor `policy` (a kernel feature APPEARING is benign and must
    // not trigger Disable/FailFast ; adopting it needs a clean re-init,
    // restart-worthy — see `kpatch_features_gained` rustdoc in `stats.rs`).
    // A field cannot both lose and gain in one re-probe, so `else if` is
    // exhaustive-and-disjoint.
    macro_rules! handle_drift {
        ($field:ident) => {
            // §172.11.1d.3 — borrow `fresh` LOCALLY per macro invocation
            // (vs shared `let fresh = &udp.kpatch.caps` which would conflict
            // with the `&mut udp` reborrow inside `handle_disable_loss`).
            // The compile-time read of `udp.kpatch.caps.$field` is cheap
            // (NLL drops the borrow at end of `if` predicate).
            if old.$field && !udp.kpatch.caps.$field {
                losses = losses.saturating_add(1);
                udp.stats
                    .fields()
                    .kpatch_features_lost
                    .fetch_add(1, core::sync::atomic::Ordering::Relaxed);
                // §172.11.1d.3 Q4 LOCKED — Disable per-feature wire-in.
                if matches!(policy, FeatureLossPolicy::Disable) {
                    handle_disable_loss(udp, stringify!($field));
                }
            } else if !old.$field && udp.kpatch.caps.$field {
                // §172.12.4 — GAIN (info-only). No policy interaction.
                udp.stats
                    .fields()
                    .kpatch_features_gained
                    .fetch_add(1, core::sync::atomic::Ordering::Relaxed);
            }
        };
    }
    // §172.11.1d.2c E M3 fix — Handle 14 critical features per plan
    // §172.12.4 reconcile coverage. Subset des 36 KernelCapabilities has_*
    // fields qui matérialisent une feature "load-bearing" pour le hot path
    // UringUdp post-boot. Exclusions documentées (cannot drift live OR
    // not consumed by hot path) :
    //
    // - Setup flags (has_single_issuer/has_coop_taskrun/has_taskrun_flag/
    //   has_submit_all/has_clamp/has_no_mmap/has_no_sqarray/has_sq_rewind/
    //   has_registered_fd_only) : boot-time setsockopt — kernel ne peut pas
    //   "désactiver" un setup flag déjà appliqué au ring courant. EXCEPTIONS
    //   ci-dessous : single_issuer + defer_taskrun + cqe_mixed sont
    //   load-bearing pour le hot path drain semantics — les signaler
    //   permet à l'opérateur de planifier un restart-rolling pour
    //   re-baseline le ring sur la nouvelle UAPI.
    // - SQPOLL family (has_sqpoll/has_iowq_max_workers) : configuré au
    //   boot ; un livepatch ne reconfigurerait pas le SQPOLL kernel side.
    // - Registry helpers (has_register_buffers_update/has_register_files_sparse/
    //   has_register_query/has_register_resize_rings/has_register_mem_region/
    //   has_register_zcrx_ifq/has_register_zcrx_ctrl) : les ZCRX-related
    //   sont couverts via has_zcrx composite ; les autres sont
    //   register-once-at-boot.
    // - Cancel/sync (has_sync_cancel/has_async_cancel_all) : shutdown path
    //   uniquement, pas hot path drain.
    handle_drift!(has_send_zc);
    handle_drift!(has_register_pbuf_ring);
    handle_drift!(has_pbuf_ring); // alias has_register_pbuf_ring composite
    handle_drift!(has_zcrx);
    handle_drift!(has_cqe_mixed); // ZCRX 6.18+ prereq, paired with has_zcrx
    handle_drift!(has_register_napi);
    handle_drift!(has_register_buffers);
    handle_drift!(has_udp_segment); // GSO/USO TX path
    handle_drift!(has_udp_gro); // RX GRO segmentation
    handle_drift!(has_so_timestamping_new); // HW ts cmsg-consumer path
    handle_drift!(has_ip_recverr); // errqueue arming preconditions
    handle_drift!(has_madv_collapse); // THP collapse cold-tick driver
    handle_drift!(has_single_issuer); // hot path drain semantics
    handle_drift!(has_defer_taskrun); // hot path SQE submit semantics

    // §172.11.1d.3 Q4 LOCKED — FailFast wire-in. §172.11.1d.3 B+C-L3 fix :
    // triggered only when at least one LOSS was observed (not on
    // capability gains via kernel upgrade). `kpatch_tick` upstream guard
    // ensures `fresh != udp.kpatch.caps` before invoking reconcile, but
    // that drift may be a gain — only the LOSS branch of `handle_drift!`
    // increments `losses` (the §172.12.4 info-only GAIN branch does not).
    // Single Q3 SOTA `request_shutdown` call sets `udp.shutdown_requested
    // = true` (plain bool, single-shard thread invariant) + stores
    // `now_ns` in `IoStats.shutdown_requested_at_ns` (Relaxed) for
    // monitoring scrape.
    if matches!(policy, FeatureLossPolicy::FailFast) && losses > 0 {
        udp.request_shutdown(now_ns);
    }
}

/// §172.11.1d.3 Q4 LOCKED — Disable per-feature wire-in. Clears the
/// affected feature's UringUdp state atomically (single `&mut` block) +
/// preserves invariants (e.g. `zcrx_active ⟹ zcrx.is_some()` enforced
/// by `debug_assert!` in `drain_zcrx_cqes`).
///
/// Sister-shape avec `kpatch_reconcile` : free function for caller-
/// supplied borrow control (the macro `handle_drift!` reborrows `udp` for
/// each feature).
///
/// # Per-feature mapping
/// - `has_zcrx` : `zcrx_active = false` + `zcrx.take()` (RAII Drop runs
///   FLUSH_RQ + munmap × 2 ; ~50-200 ms on cold tick, acceptable since
///   kpatch is 1 Hz) + `tcp_zerocopy_fallback_active = true` (E H2
///   invariant preserved).
/// - `has_send_zc` / `has_udp_segment` / `has_udp_gro` : flip the
///   corresponding `udp.capabilities.*` bool (LinuxUringCapabilities).
/// - `has_register_pbuf_ring` / `has_pbuf_ring` : `pbr_recv_active = false`.
/// - `has_so_timestamping_new` : `rx_hw_ts_active = false`.
/// - Other features (has_register_napi / has_register_buffers /
///   has_madv_collapse / has_single_issuer / has_defer_taskrun /
///   has_cqe_mixed / has_ip_recverr) : counter-only via the existing
///   `kpatch_features_lost` (already bumped by `handle_drift!` macro).
///   They have no direct UringUdp runtime-mutable state ; the counter
///   suffices for monitoring observability.
fn handle_disable_loss<const S: usize, const SS: usize>(
    udp: &mut crate::io::linux_uring::udp::UringUdp<S, SS>,
    feature: &str,
) {
    match feature {
        "has_zcrx" => {
            // §172.11.1d.3 B+C-M2 fix — gate `tcp_zerocopy_fallback_active`
            // on prior ZCRX-active state. When operator configured
            // `Toggle::Disable`, `zcrx_active` was always false and
            // `zcrx == None` from the start ; flipping the fallback flag
            // would mislabel the shard as "fell back to setsockopt path"
            // when no fallback ever happened. The flag's documented
            // semantics (udp.rs `tcp_zerocopy_fallback_active` rustdoc)
            // require true ⟺ a real ZCRX→setsockopt fallback transition.
            // `std::mem::take(&mut bool)` returns the previous value +
            // resets to false in one expression — branch-free, single
            // store on aarch64.
            let was_active = std::mem::take(&mut udp.zcrx_active);
            // RAII Drop runs FLUSH_RQ + munmap × 2 + drop_deadline_ms
            // timeout policy per §172.10.5. Cold-tick path tolerates
            // ~50-200 ms. `take()` is a no-op when zcrx is None (no Drop
            // runs) — sister-shape with the "transition-only flag" gate.
            let _ = udp.zcrx.take();
            if was_active {
                udp.tcp_zerocopy_fallback_active = true;
            }
        }
        "has_send_zc" => {
            udp.capabilities.send_msg_zc = false;
        }
        "has_udp_segment" => {
            udp.capabilities.udp_segment = false;
        }
        "has_udp_gro" => {
            udp.capabilities.udp_gro = false;
        }
        "has_register_pbuf_ring" | "has_pbuf_ring" => {
            udp.pbr_recv_active = false;
        }
        "has_so_timestamping_new" => {
            udp.rx_hw_ts_active = false;
        }
        // Other features : counter-only (already bumped by handle_drift!).
        // No direct UringUdp runtime-mutable state ; sub-saga 4+ may add
        // wire-in if operator harness surfaces a need (forward-flag
        // implicit in `_ => {}` — sister-shape avec
        // `pool_facade::ShardBacking` empty-default pattern).
        _ => {}
    }
}

/// Config opérateur pour `KpatchMonitor`. Sub-config de `UringUdpConfig`
/// (ajoutée en sub-saga 2c chunk A).
///
/// Default = disabled : kpatch est opt-in opérateur surface, le user doit
/// explicitement activer (typiquement en production deploy avec
/// livepatch active sur l'host).
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KpatchConfig {
    /// Master toggle. `false` = `kpatch_tick` no-op au premier branch.
    pub enabled: bool,
    /// Intervalle minimum entre deux re-probes (ns). Default 60_000_000_000
    /// (60 s) = ~0.001 % CPU at idle. Le gate utilise
    /// `now_ns.saturating_sub(last_reprobe_ns) < reprobe_interval_ns`.
    pub reprobe_interval_ns: u64,
    /// Politique appliquée quand `kpatch_reconcile` détecte qu'une
    /// feature a disparu (boot caps `true` → fresh caps `false`).
    pub feature_loss_policy: FeatureLossPolicy,
    /// §172.12.4 Option C — fast path : ouvre un socket `AF_NETLINK` /
    /// `NETLINK_KOBJECT_UEVENT` par shard et le poll au cold-tick (1 Hz)
    /// pour détecter un `livepatch_`/`klp_` module add ; sur détection,
    /// force le re-probe au tick courant au lieu d'attendre jusqu'à
    /// `reprobe_interval_ns` (réaction ≤ 1 s vs 60 s). `false` par défaut
    /// (opt-in : N sockets netlink, un par shard ; n'a d'effet que si
    /// `enabled = true`). `#[serde(default)]` pour que les TOML existants
    /// (sans ce champ) parsent toujours sous `deny_unknown_fields`. La
    /// variante io_uring `OP_RECV` sur le fd netlink est rejetée en v1
    /// (coût hot-path injustifié pour un évènement ~mensuel) —
    /// forward-flag `F-§172.12.4-netlink-io-uring-op-type`.
    #[serde(default)]
    pub netlink_fast_path: bool,
}

impl Default for KpatchConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            reprobe_interval_ns: 60_000_000_000,
            feature_loss_policy: FeatureLossPolicy::Warn,
            // §172.12.4 — netlink fast path opt-in (off by default).
            netlink_fast_path: false,
        }
    }
}

/// Politique de réconciliation quand une feature kernel disparaît
/// post-livepatch.
///
/// Conservative-first : `Warn` est le default (pas d'action automatique,
/// juste log). `Disable` désactive la feature côté UringUdp (e.g.
/// `use_zerocopy = false`). `FailFast` request shutdown du shard via
/// `udp.request_shutdown()` (pour les déploiements zero-tolerance).
///
/// Sub-saga 2c chunk B ship le `kpatch_reconcile` qui dispatch sur cette
/// politique via `handle_drift!` macro.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum FeatureLossPolicy {
    /// Log warn et continue. Default — préserve le shard live, opérateur
    /// décide manuellement.
    Warn,
    /// Désactive la feature côté UringUdp (e.g. `use_zerocopy = false`,
    /// `napi_registered = false`). Le shard reste live mais dégradé.
    Disable,
    /// Request shard shutdown via `udp.request_shutdown()`. Pour les
    /// SLA zero-tolerance où dégradation silencieuse est inacceptable.
    FailFast,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kpatch_config_default_disabled() {
        let cfg = KpatchConfig::default();
        assert!(!cfg.enabled);
        assert_eq!(cfg.reprobe_interval_ns, 60_000_000_000);
        assert_eq!(cfg.feature_loss_policy, FeatureLossPolicy::Warn);
        // §172.12.4 — netlink fast path opt-in (off by default).
        assert!(!cfg.netlink_fast_path);
    }

    #[test]
    fn kpatch_monitor_new_zero_init() {
        let cfg = KpatchConfig::default();
        let caps = KernelCapabilities::default();
        let mon = KpatchMonitor::new(cfg, caps.clone());
        assert_eq!(mon.last_reprobe_ns, 0);
        assert_eq!(mon.stats_diffs, 0);
        assert_eq!(mon.caps, caps);
    }

    #[test]
    fn feature_loss_policy_variants() {
        // §10.4 cardinality enum sweep — 3 variants.
        let policies = [
            FeatureLossPolicy::Warn,
            FeatureLossPolicy::Disable,
            FeatureLossPolicy::FailFast,
        ];
        assert_eq!(policies.len(), 3);
    }

    // ── §172.11.1d.3 B+C-H3 fix — kpatch_reconcile policy wire-in tests ──

    /// Helper : build a `PreinitedShard<8, 64>` via the legacy boot path
    /// (sister-shape with `udp.rs::test_setup`). Used by all kpatch
    /// behavioral tests below to exercise reconcile policies on a real
    /// UringUdp (loopback bind ; no kernel ZCRX needed).
    #[cfg(target_os = "linux")]
    fn shard_for_kpatch_test() -> crate::shard::preinit::PreinitedShard<8, 64> {
        use crate::io::config::{UringCoreConfig, UringUdpConfig};
        use crate::io::linux_uring::udp::{preflight_and_build_udp, LinuxUringSocketConfig};
        use std::net::SocketAddr;
        let socket_cfg = LinuxUringSocketConfig::for_listener(
            SocketAddr::from(([127, 0, 0, 1], 0)),
            128 * 1024,
            128 * 1024,
        );
        let pool_cfg = crate::base::pool::PacketBufPoolConfig {
            slot_count: 8,
            slot_size: 512,
            ..Default::default()
        };
        let udp_cfg = UringUdpConfig::default();
        let core_cfg = UringCoreConfig {
            sq_entries: socket_cfg.io_uring_entries,
            ..UringCoreConfig::default()
        };
        let payload_pool = crate::base::test_support::tiny_tiered_pool(2, 256, 1, 1024);
        let region = Box::pin(crate::base::pool_region::PoolRegionHandle::<8, 64>::allocate());
        let (preinited, _) = preflight_and_build_udp::<8, 64>(
            &socket_cfg,
            7,
            &pool_cfg,
            &udp_cfg,
            &core_cfg,
            payload_pool,
            region,
        )
        .expect("preflight_and_build_udp");
        preinited
    }

    /// §172.11.1d.3 chunk C — `kpatch_reconcile` FailFast + actual feature
    /// LOSS triggers `udp.request_shutdown(now_ns)`. §172.11.1d.3 B+C-L3
    /// fix : FailFast is gated on `losses > 0` (not just any drift),
    /// preventing capability-gain false positives.
    #[test]
    #[cfg(target_os = "linux")]
    fn kpatch_reconcile_failfast_on_loss_triggers_shutdown() {
        use std::pin::Pin;
        let preinited = shard_for_kpatch_test();
        let _region = preinited.region;
        let mut udp = preinited.udp;
        // SAFETY : test-only Pin::get_unchecked_mut on heap-stable Box
        // (no move, no relocation).
        let udp_mut = unsafe { Pin::get_unchecked_mut(udp.as_mut()) };
        udp_mut.kpatch.config.feature_loss_policy = FeatureLossPolicy::FailFast;
        // Pre-condition.
        assert!(!udp_mut.shutdown_requested);
        // Construct old caps with one feature true that fresh has false
        // (genuine loss).
        let mut old_caps = udp_mut.kpatch.caps.clone();
        old_caps.has_send_zc = true;
        udp_mut.kpatch.caps.has_send_zc = false;
        super::kpatch_reconcile(udp_mut, &old_caps, 555_555);
        assert!(
            udp_mut.shutdown_requested,
            "FailFast policy + has_send_zc loss must call request_shutdown"
        );
        assert_eq!(
            udp_mut
                .stats
                .fields()
                .shutdown_requested_at_ns
                .load(core::sync::atomic::Ordering::Relaxed),
            555_555
        );
    }

    /// §172.11.1d.3 chunk C + B+C-L3 fix — `kpatch_reconcile` FailFast on
    /// capability GAIN (not loss) does NOT trigger shutdown. Operationally
    /// rejecting kernel upgrades that ADD a feature is anti-goal.
    #[test]
    #[cfg(target_os = "linux")]
    fn kpatch_reconcile_failfast_on_gain_skips_shutdown() {
        use std::pin::Pin;
        let preinited = shard_for_kpatch_test();
        let _region = preinited.region;
        let mut udp = preinited.udp;
        let udp_mut = unsafe { Pin::get_unchecked_mut(udp.as_mut()) };
        udp_mut.kpatch.config.feature_loss_policy = FeatureLossPolicy::FailFast;
        // Old caps : has_send_zc false ; current caps has_send_zc true (gain).
        let mut old_caps = udp_mut.kpatch.caps.clone();
        old_caps.has_send_zc = false;
        udp_mut.kpatch.caps.has_send_zc = true;
        super::kpatch_reconcile(udp_mut, &old_caps, 777_777);
        assert!(
            !udp_mut.shutdown_requested,
            "FailFast on capability GAIN must NOT trigger shutdown"
        );
    }

    /// §172.12.4 — `kpatch_reconcile` GAIN branch bumps the info-only
    /// `kpatch_features_gained` counter (over the same 14 load-bearing
    /// features as the loss path) WITHOUT touching `kpatch_features_lost`,
    /// the Disable wire-in, or shutdown. Two features gained → counter = 2.
    /// Mutation-proof : deleting the `handle_drift!` gain branch (or
    /// mis-counting) flips this ; a stray loss-counter bump fails the
    /// `lost == 0` assertion.
    #[test]
    #[cfg(target_os = "linux")]
    fn kpatch_reconcile_gain_bumps_features_gained_info_counter() {
        use core::sync::atomic::Ordering::Relaxed;
        use std::pin::Pin;
        let preinited = shard_for_kpatch_test();
        let _region = preinited.region;
        let mut udp = preinited.udp;
        let udp_mut = unsafe { Pin::get_unchecked_mut(udp.as_mut()) };
        // Warn policy : gains are info-only regardless of policy.
        udp_mut.kpatch.config.feature_loss_policy = FeatureLossPolicy::Warn;
        // Two load-bearing features (both in the handle_drift! set) APPEAR.
        let mut old_caps = udp_mut.kpatch.caps.clone();
        old_caps.has_send_zc = false;
        old_caps.has_udp_gro = false;
        udp_mut.kpatch.caps.has_send_zc = true;
        udp_mut.kpatch.caps.has_udp_gro = true;
        super::kpatch_reconcile(udp_mut, &old_caps, 0);
        assert_eq!(
            udp_mut.stats.fields().kpatch_features_gained.load(Relaxed),
            2,
            "2 capability gains must bump kpatch_features_gained by 2"
        );
        assert_eq!(
            udp_mut.stats.fields().kpatch_features_lost.load(Relaxed),
            0,
            "gains must NOT touch the lost counter"
        );
        assert!(
            !udp_mut.shutdown_requested,
            "gains must never request shutdown"
        );
    }

    /// §172.12.4 Option C — `kpatch_tick` netlink fast path forces a re-probe
    /// THIS tick when the watcher detects a livepatch uevent, EVEN THOUGH the
    /// `reprobe_interval_ns` gate would otherwise skip (last re-probe was just
    /// 1 ns ago). Drives the REAL poll→parse→back-date→gate→re-probe path via
    /// a socketpair pre-loaded with a synthetic livepatch uevent (no env seam,
    /// no kernel livepatch). Mutation-proof : without the netlink force-wiring
    /// in `kpatch_tick`, the interval gate skips and `kpatch_caps_diff` stays
    /// unchanged — the sister negative test (quiet watcher) pins that the force
    /// fires ONLY on detection.
    #[test]
    #[cfg(target_os = "linux")]
    fn kpatch_tick_netlink_force_reprobes_despite_recent_interval() {
        use core::sync::atomic::Ordering::Relaxed;
        use std::pin::Pin;
        let preinited = shard_for_kpatch_test();
        let _region = preinited.region;
        let mut udp = preinited.udp;
        let udp_mut = unsafe { Pin::get_unchecked_mut(udp.as_mut()) };
        udp_mut.kpatch.config.enabled = true;
        udp_mut.kpatch.config.reprobe_interval_ns = 60_000_000_000;
        // Make the interval gate "just fired" — a normal tick 1 ns later SKIPS.
        udp_mut.kpatch.last_reprobe_ns = 1_000_000_000_000;
        // Flip a cap so the FORCED re-probe (real KernelCapabilities::probe of
        // the test ring) observes a drift → bumps kpatch_caps_diff.
        let real = udp_mut.kpatch.caps.has_send_zc;
        udp_mut.kpatch.caps.has_send_zc = !real;
        // Install a netlink watcher pre-loaded with a livepatch uevent.
        udp_mut.kpatch_netlink = Some(crate::base::kpatch_netlink::watcher_preloaded_for_test(
            b"add@/module/livepatch_cve\0ACTION=add\0SUBSYSTEM=module\0",
        ));
        let before = udp_mut.stats.fields().kpatch_caps_diff.load(Relaxed);
        // now_ns only 1 ns after last_reprobe — gate would skip WITHOUT the force.
        super::kpatch_tick(udp_mut, 1_000_000_000_001);
        let after = udp_mut.stats.fields().kpatch_caps_diff.load(Relaxed);
        assert_eq!(
            after,
            before + 1,
            "netlink livepatch uevent must force a re-probe despite the recent interval"
        );
    }

    /// §172.12.4 Option C sister — `kpatch_tick` does NOT force a re-probe when
    /// the netlink watcher is quiet (no uevent). Same recent-interval setup as
    /// the positive test ; pins that the force is gated on actual detection
    /// (the interval gate still governs the no-event case).
    #[test]
    #[cfg(target_os = "linux")]
    fn kpatch_tick_netlink_quiet_does_not_force_reprobe() {
        use core::sync::atomic::Ordering::Relaxed;
        use std::pin::Pin;
        let preinited = shard_for_kpatch_test();
        let _region = preinited.region;
        let mut udp = preinited.udp;
        let udp_mut = unsafe { Pin::get_unchecked_mut(udp.as_mut()) };
        udp_mut.kpatch.config.enabled = true;
        udp_mut.kpatch.config.reprobe_interval_ns = 60_000_000_000;
        udp_mut.kpatch.last_reprobe_ns = 1_000_000_000_000;
        let real = udp_mut.kpatch.caps.has_send_zc;
        udp_mut.kpatch.caps.has_send_zc = !real;
        // Watcher with a NON-livepatch uevent → poll() returns false → no force.
        udp_mut.kpatch_netlink = Some(crate::base::kpatch_netlink::watcher_preloaded_for_test(
            b"add@/devices/pci/net/eth0\0ACTION=add\0SUBSYSTEM=net\0",
        ));
        let before = udp_mut.stats.fields().kpatch_caps_diff.load(Relaxed);
        super::kpatch_tick(udp_mut, 1_000_000_000_001);
        let after = udp_mut.stats.fields().kpatch_caps_diff.load(Relaxed);
        assert_eq!(
            after, before,
            "a non-livepatch uevent must NOT force a re-probe (interval gate governs)"
        );
    }

    /// §172.11.1d.3 Q4 LOCKED — `kpatch_reconcile` Disable policy +
    /// has_zcrx loss runs the per-feature handle_disable_loss helper :
    /// when ZCRX was previously active (`zcrx_active=true`),
    /// `tcp_zerocopy_fallback_active` flips to true (transition signal).
    /// §172.11.1d.3 B+C-M2 fix : the flip is gated on `was_active` —
    /// see sister test below for the inactive-shard path.
    #[test]
    #[cfg(target_os = "linux")]
    fn kpatch_reconcile_disable_zcrx_loss_when_active_sets_fallback() {
        use std::pin::Pin;
        let preinited = shard_for_kpatch_test();
        let _region = preinited.region;
        let mut udp = preinited.udp;
        let udp_mut = unsafe { Pin::get_unchecked_mut(udp.as_mut()) };
        udp_mut.kpatch.config.feature_loss_policy = FeatureLossPolicy::Disable;
        // Synthesize "ZCRX was active before the loss".
        udp_mut.zcrx_active = true;
        let mut old_caps = udp_mut.kpatch.caps.clone();
        old_caps.has_zcrx = true;
        udp_mut.kpatch.caps.has_zcrx = false;
        super::kpatch_reconcile(udp_mut, &old_caps, 0);
        assert!(
            !udp_mut.zcrx_active,
            "Disable: zcrx_active flipped to false"
        );
        assert!(
            udp_mut.tcp_zerocopy_fallback_active,
            "Disable + was-active: tcp_zerocopy_fallback_active flipped to true"
        );
        // Non-FailFast policy : no shutdown.
        assert!(!udp_mut.shutdown_requested);
    }

    /// §172.11.1d.3 B+C-M2 fix sister — `kpatch_reconcile` Disable +
    /// has_zcrx loss on a shard that was NEVER active (operator
    /// configured Disable from boot) does NOT mislabel the shard as
    /// "fell back" : `tcp_zerocopy_fallback_active` stays false.
    #[test]
    #[cfg(target_os = "linux")]
    fn kpatch_reconcile_disable_zcrx_loss_when_inactive_no_mislabel() {
        use std::pin::Pin;
        let preinited = shard_for_kpatch_test();
        let _region = preinited.region;
        let mut udp = preinited.udp;
        let udp_mut = unsafe { Pin::get_unchecked_mut(udp.as_mut()) };
        udp_mut.kpatch.config.feature_loss_policy = FeatureLossPolicy::Disable;
        // Shard never had ZCRX active (operator Disable or kernel pre-6.18 —
        // has_zcrx needs CQE_MIXED per §172.12.5 chunk H).
        assert!(!udp_mut.zcrx_active);
        assert!(!udp_mut.tcp_zerocopy_fallback_active);
        let mut old_caps = udp_mut.kpatch.caps.clone();
        old_caps.has_zcrx = true;
        udp_mut.kpatch.caps.has_zcrx = false;
        super::kpatch_reconcile(udp_mut, &old_caps, 0);
        assert!(!udp_mut.zcrx_active);
        assert!(
            !udp_mut.tcp_zerocopy_fallback_active,
            "B+C-M2 fix: never-active shard does not get mislabeled as fallback"
        );
    }
}
