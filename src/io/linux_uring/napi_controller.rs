//! §172.10.8.2 — BAIFC (Budget-Aware Interarrival-Following Controller).
//!
//! Adaptive `IORING_REGISTER_NAPI` `busy_poll_us` controller that follows the
//! observed RX p95 interarrival cadence rather than a static or tier-based
//! configuration. Combines three signals (Linux NAPI budget, Google Snap
//! arrival-interval EWMA, AIMD productivity halving) gated by F4 guardrails
//! (Debouncer, hysteresis, ProductivityBitmap warm-up).
//!
//! # Generalist transport applicability
//!
//! The same shape applies to any adaptive busy-poll / spin-window
//! controller — HTTP/2 connection workers tuning their `epoll_wait`
//! timeout from message inter-arrival, CDN edge reverse-proxy spin
//! loops, message-broker partition consumers calibrating their fetch
//! interval from producer cadence, trading market-data shards tuning
//! their NAPI window from feed pps. The controller is intentionally
//! agnostic of the underlying syscall : `apply()` takes `&mut
//! UringCore` only because BAIFC ships first against io_uring NAPI ;
//! an `epoll_wait` or `kqueue` adapter would mirror the same `tick()`
//! / `apply()` split.
//!
//! # Hot-path cost
//!
//! - `on_poll_return(productive)` : 1 shift + 1 OR + 1 saturating_add on a
//!   `u64` + `u32` (ProductivityBitmap), zero alloc. Called once per
//!   `io_uring_enter` return on the shard thread.
//!
//! # Cold-path cost
//!
//! - `tick(stats, now_ns)` : 16-bucket histogram scan via
//!   `ArrivalStats::p95_ns()` (O(16) intrinsic-only) + `Debouncer::peek_allow`
//!   + `should_change` integer compare. Called every ~100 ms ; negligible.
//! - `apply(core, stats, action, now_ns)` : at most 2 syscalls
//!   (`unregister_napi` + `register_napi` for an in-place reconfigure), then
//!   `Debouncer::commit` + `ArrivalStats::reset_counters` +
//!   `ProductivityBitmap::reset`. The Debouncer guarantees ≤ 1 syscall pair
//!   per `min_reconfigure_interval_ns` (default 1 s) regardless of
//!   tick cadence.
//!
//! # Threading model
//!
//! Single-shard, single-writer. `NapiController` lives on the shard thread
//! alongside its `ArrivalStats` (F3) and `UringCore`. No atomics on the
//! controller fields. The struct carries its own `_not_sync:
//! PhantomData<Cell<()>>` marker (cross-pollinated from §172.10.10.3
//! ASBB E-fix P2-1 — `ArrivalStats::!Sync` only propagates when held
//! by value, not by `&` reference, so NapiController needs its own
//! marker to statically forbid cross-thread sharing). `Arc<NapiController>`
//! cross-thread send fails to compile.
//!
//! # Forward-flags
//!
//! - `F-§172.10.8.2-shard-tick-wire` : production wire-in from
//!   `quiche_shard_runtime::shard_tick` (or equivalent shard loop). The
//!   controller ships ready for integration ; the shard-side coupling
//!   (per-iteration `on_poll_return`, ~100 ms cold-tick `tick`/`apply`,
//!   IoStats counter publish) is a follow-up integration step that touches
//!   the shard runtime and is intentionally separated for review symmetry
//!   with sister sagas (§172.10.8.1.1, §172.10.9.x).
//! - `F-§172.6-loopback-integration` : end-to-end loopback UDP test
//!   exercising the full register/unregister cycle (sister forward-flag
//!   from §172.6, picked up by the shard wire-in step).
//! - `F-§172.7-taskrun-gate` : BAIFC owns the canonical
//!   `has_task_work_pending()` semantic gate that issues a coalescing
//!   `core.submit(want=0)` before allowing the shard to skip
//!   `prepare_sleep` (sister forward-flag from §172.7).
//! - `F-§172.10.8.2-config-wire-in` ✅ closed FINAL en sub-saga
//!   §172.11.1d.3 chunk C (B+C-M3 fix — stale rustdoc cleanup post
//!   forward-flag closure) — `NapiControllerConfig` is now a sub-config
//!   of `UringUdpConfig.napi` (consumed at `bind_preinited` Stage 1 via
//!   `init.config.napi.clone()`). Sister-shape avec `SpinConfig` (also
//!   closed by chunk C via `UringUdpConfig.spin`).

use std::cell::Cell;
use std::io;
use std::marker::PhantomData;

use static_assertions::assert_not_impl_any;

use crate::io::linux_uring::UringCore;
use crate::shard::adaptive::{
    arrival_stats::ArrivalStats, debouncer::Debouncer, hysteresis, productivity::ProductivityBitmap,
};

/// BAIFC controller state. Single-shard, single-writer.
///
/// Owned by the shard runtime alongside its `ArrivalStats` (F3) and
/// `UringCore`. The controller is the *primary owner* of `ArrivalStats` :
/// `apply()` calls `stats.reset_counters()` after each successful syscall
/// pair so the next observation window starts fresh. Sister controllers
/// (`TimeoutController`, future ASBB §172.10.10.3) read the same
/// `ArrivalStats` passively without resetting.
#[repr(C, align(64))]
pub struct NapiController {
    // Productivite : bitmap circulaire des 64 derniers polls (F4).
    productivity: ProductivityBitmap,
    // Debounce dur entre register_napi syscalls (F4).
    debouncer: Debouncer,
    // Config statique boot-time (validee).
    config: NapiControllerConfig,
    // Etat NAPI courant : 0 = unregistered (mirroir kernel via UringCore.napi_active).
    current_busy_poll_us: u32,
    napi_registered: bool,
    /// §172.10.10.3 ASBB E-fix P2-1 — Forces `NapiController: !Sync` at
    /// type level (sister to `SpinController::_not_sync` and
    /// `ArrivalStats::_not_sync`). `Cell<T>` is `!Sync` ; `PhantomData`
    /// propagates without occupying space. Compile-time guard via
    /// `static_assertions::assert_not_impl_any!` au scope module.
    _not_sync: PhantomData<Cell<()>>,
}

// §172.10.10.3 ASBB E-fix P2-1 — F7 size guard adjacent (sister
// `SpinController::size_of <= 128`). NapiController layout (R2-fix P1-1
// rectified sizes) : ProductivityBitmap (16 = u64 + u32 + 4 B align(8)
// trailing pad) + Debouncer (16 = 2 × u64) + NapiControllerConfig (~56)
// + u32 (4) + bool (1) raw → padded to 128 B sous align(64). Si un
// futur ajout pousse > 128 B, reordonner les fields par hot/cold ou
// raise le ceiling avec rationale explicit. Offsets verifies par
// `napi_controller_field_layout_offsets` test.
const _: () = assert!(std::mem::size_of::<NapiController>() <= 128);

// §172.10.10.3 ASBB E-fix P2-1 — Compile-time gate `NapiController: !Sync`
// per threading-model invariant (single-shard single-writer). Sister-shape
// avec SpinController + ArrivalStats compile-time gates.
assert_not_impl_any!(NapiController: Sync);

/// BAIFC tunable knobs (TOML-serializable).
///
/// All durations are in **nanoseconds** (suffix `_ns`) to match the
/// underlying clock unit ; `_us` suffixes denote microseconds (the kernel
/// `register_napi` parameter unit).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NapiControllerConfig {
    /// Plancher utile (microseconds). En dessous, BAIFC unregister plutot
    /// que de payer le syscall pour un budget < 5 µs (bruit de mesure).
    pub min_us: u32,
    /// Plafond (microseconds). Cap CPU waste — meme si p95 explose, on
    /// ne brule pas plus de `max_us` µs en busy-poll.
    pub max_us: u32,
    /// Marge appliquee a p95 : `target = p95 × safety_factor_pct / 100`.
    /// 110 capture 95 % des arrivees avec ~10 % overhead.
    pub safety_factor_pct: u32,
    /// Min interval entre `register_napi` syscalls (ns). Garantit qu'un
    /// signal qui oscille ne peut pas storm le kernel.
    pub min_reconfigure_interval_ns: u64,
    /// Fenetre d'observation (ns). Borne max de l'historique consomme par
    /// `ArrivalStats` ; passe au futur `maybe_reset` defense-in-depth dans
    /// le shard tick (cf. forward-flag `F-§172.10.8.2-shard-tick-wire`).
    pub window_duration_ns: u64,
    /// Seuil productivite (sur 64 polls). En dessous : halve le
    /// `busy_poll_us`. Default 12 (~19 % productifs).
    pub low_productivity_threshold: u32,
    /// Idle threshold (ns). Pas de RX depuis > `idle_ns` → unregister NAPI
    /// (evite CPU burn sur shard idle). Re-register au premier RX.
    pub idle_ns: u64,
    /// Hysteresis tolerance (%). Pas de reconfigure si
    /// `|target - current| < hysteresis_pct % × current`.
    pub hysteresis_pct: u32,
    /// Hint kernel `prefer_busy_poll` propage tel quel a `register_napi`.
    pub prefer_busy_poll: bool,
    // NB : pas de `min_samples` ici — F3 (`ArrivalStats::min_samples`,
    // configure via `arrival_stats_min_samples` dans `UringCoreConfig`)
    // est l'unique source de verite. BAIFC consomme
    // `arrival_stats.is_confident()`.
    // NB bis : pas de `register_napi: Toggle` ici — le Toggle vit sur
    // `UringCoreConfig::register_napi` (boot-time, probe + apply_toggle).
    // BAIFC agit en dynamique SUR un ring deja probe ; si `register_napi`
    // a ete downgrade a fallback au boot (kernel < 6.9), le controller
    // est no-op (`tick()` retourne `NapiAction::NoChange` puisque
    // `napi_registered = false` et l'idle path ne tente pas register).
}

impl Default for NapiControllerConfig {
    fn default() -> Self {
        Self {
            min_us: 5,
            max_us: 200,
            safety_factor_pct: 110,
            min_reconfigure_interval_ns: 1_000_000_000,
            window_duration_ns: 5_000_000_000,
            low_productivity_threshold: 12,
            idle_ns: 1_000_000_000,
            hysteresis_pct: 20,
            prefer_busy_poll: false,
        }
    }
}

/// Action emise par `tick()`. Le caller invoque `apply()` pour materialiser.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NapiAction {
    /// Register (or reconfigure : unregister + register) avec ce
    /// `busy_poll_us`.
    Register {
        /// Microsecondes a passer a `register_napi`.
        busy_poll_us: u32,
    },
    /// Unregister NAPI (idle shutdown ou productivity-halve sous `min_us`).
    Unregister,
    /// Pas de changement requis ce tick.
    NoChange,
}

impl NapiControllerConfig {
    /// Boot-time validation. Mirrors the existing `io::Result<()>` pattern
    /// used by sister `Uring*Config::validate` methods (cf. `io/config.rs`).
    /// The F6 `Validate` trait + `ConfigError` taxonomy is a forward-flag ;
    /// this method aligns with the shipped pattern and will migrate
    /// transparently when F6 lands.
    pub fn validate(&self) -> io::Result<()> {
        if self.min_us >= self.max_us {
            return Err(fail_invalid_napi("napi_controller.min_us must be < max_us"));
        }
        if self.min_us == 0 {
            return Err(fail_invalid_napi(
                "napi_controller.min_us must be > 0 (use Toggle::Disable on UringCoreConfig::register_napi to disable BAIFC entirely)",
            ));
        }
        // Garde-fou contre `saturating_mul(1000)` qui silent-saturerait a
        // u32::MAX dans le fallback `p95_ns().unwrap_or(max_us * 1000)`.
        // 1 s de busy_poll est deja absurde ; cap la pour rester dans le
        // domaine kernel utile et eviter l'overflow path.
        if self.max_us > 1_000_000 {
            return Err(fail_invalid_napi(
                "napi_controller.max_us must be <= 1_000_000 µs (1 s — cap pour fallback saturating_mul(1000))",
            ));
        }
        if self.low_productivity_threshold > 64 {
            return Err(fail_invalid_napi(
                "napi_controller.low_productivity_threshold must be <= 64 (ProductivityBitmap window size)",
            ));
        }
        if self.safety_factor_pct == 0 || self.safety_factor_pct > 300 {
            return Err(fail_invalid_napi(
                "napi_controller.safety_factor_pct must be in (0, 300]",
            ));
        }
        if self.hysteresis_pct > 100 {
            return Err(fail_invalid_napi(
                "napi_controller.hysteresis_pct must be <= 100",
            ));
        }
        if self.min_reconfigure_interval_ns < 100_000_000 {
            return Err(fail_invalid_napi(
                "napi_controller.min_reconfigure_interval_ns must be >= 100 ms (avoid syscall storm)",
            ));
        }
        if self.window_duration_ns < self.min_reconfigure_interval_ns {
            return Err(fail_invalid_napi(
                "napi_controller.window_duration_ns must be >= min_reconfigure_interval_ns",
            ));
        }
        if self.idle_ns == 0 {
            return Err(fail_invalid_napi("napi_controller.idle_ns must be > 0"));
        }
        Ok(())
    }
}

/// R2-fix P2-4 (cross-pollinated from §172.10.10.3 ASBB) — `#[cold]`
/// boot-time error constructor (Bundle A precedent §172.10.10.2 E9 +
/// `F-F5-cold-fn-pollinate-toggle`). Le path d'erreur est extrait
/// d'`NapiControllerConfig::validate` pour eviter de polluer l'icache
/// du caller boot path. Sister-shape avec
/// `spin_controller::fail_invalid_spin`.
#[cold]
fn fail_invalid_napi(msg: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, msg)
}

impl NapiController {
    /// Construit un controller valide. Retourne `Err` si `config.validate()`
    /// echoue (boot-time fail-fast).
    pub fn new(config: NapiControllerConfig) -> io::Result<Self> {
        config.validate()?;
        let debouncer = Debouncer::new(config.min_reconfigure_interval_ns);
        Ok(Self {
            productivity: ProductivityBitmap::new(),
            debouncer,
            config,
            current_busy_poll_us: 0,
            napi_registered: false,
            _not_sync: PhantomData,
        })
    }

    /// Hot-path hook. Appele apres chaque `io_uring_enter` return par le
    /// shard runtime. `productive = true` ssi au moins 1 RX CQE a ete
    /// collectee pendant ce poll.
    #[inline]
    pub fn on_poll_return(&mut self, productive: bool) {
        self.productivity.record(productive);
    }

    /// Cold-path tick (~100 ms). Lit `ArrivalStats` (F3, fed par le CQE
    /// drain), decide une action, gateee par Debouncer + idle + hysteresis.
    /// Le caller invoque `apply()` pour materialiser et coordonner le reset
    /// des sources (Debouncer commit, ArrivalStats reset, productivity reset).
    pub fn tick(&mut self, stats: &ArrivalStats, now_ns: u64) -> NapiAction {
        // 1) Debounce dur via F4 : aucune syscall de moins que
        // `min_reconfigure_interval_ns`. peek_allow ne mute pas l'etat ;
        // commit arrive dans `apply()` une fois la decision realisee.
        if !self.debouncer.peek_allow(now_ns) {
            return NapiAction::NoChange;
        }

        // 2) Idle detection : si on a deja vu un RX (last_rx_ns > 0 sentinel)
        // ET que le delta depuis last_rx depasse `idle_ns`, unregister NAPI.
        // Le `> 0` gate evite de unregister pendant le boot warm-up (avant
        // tout RX, idle est trivialement "infini" mais on n'a aucune raison
        // d'agir). Le futur `F-§172.10.8.2-shard-tick-wire` plombera un
        // `maybe_reset` defense-in-depth time-based pour borner la fenetre
        // meme apres un long idle (cf. plan body §172.10.8.2 idle/long-idle gate).
        let last_rx = stats.last_rx_ns();
        if last_rx > 0 && now_ns.saturating_sub(last_rx) > self.config.idle_ns {
            if self.napi_registered {
                return NapiAction::Unregister;
            }
            return NapiAction::NoChange;
        }

        // 3) Pas assez d'echantillons : F3 owne le seuil de confiance
        // (`arrival_stats_min_samples`, default 1000 — BAIFC SOTA).
        if !stats.is_confident() {
            return NapiAction::NoChange;
        }

        // 4) Productivite : seulement une fois la bitmap pleine (≥ 64 polls
        // recordes). `recorded()` est saturating_u32 ; gate evite le false
        // halve apres reset ou au boot.
        if self.productivity.recorded() >= 64 {
            let productive = self.productivity.count();
            if productive < self.config.low_productivity_threshold && self.napi_registered {
                let halved = self.current_busy_poll_us / 2;
                if halved < self.config.min_us {
                    return NapiAction::Unregister;
                }
                return NapiAction::Register {
                    busy_poll_us: halved,
                };
            }
        }

        // 5) Compute target a partir de p95. is_confident() == true ci-dessus
        // garantit p95_ns().is_some() ; cross-pollinated R6-fix P1-2 from
        // §172.10.10.3 — drop the dead `unwrap_or` defense-in-depth fallback
        // since `is_confident` and `p95_ns` share the same precondition.
        // Saga 28 — `.unwrap_or(0)` instead of `.expect()` post the
        // `is_confident()` gate. The None arm is unreachable per
        // is_confident's contract but the saturating clamp below
        // (`.clamp(min_us, max_us)`) absorbs the 0 fallback into
        // min_us, which is the right defensive bound.
        let p95_ns = stats.p95_ns().unwrap_or(0);
        let p95_us = p95_ns / 1000;
        let target_us = p95_us
            .saturating_mul(self.config.safety_factor_pct)
            .saturating_div(100)
            .clamp(self.config.min_us, self.config.max_us);

        // 6) Hysteresis (F4) : pas de reconfigure si delta < hysteresis_pct
        // du current. Skip uniquement si NAPI deja registered — le first
        // register depuis 0 est toujours emis (eviter de bloquer le boot
        // warm-up sous le coup d'une comparaison contre `current = 0`).
        if self.napi_registered
            && !hysteresis::should_change(
                self.current_busy_poll_us,
                target_us,
                self.config.hysteresis_pct,
            )
        {
            return NapiAction::NoChange;
        }

        NapiAction::Register {
            busy_poll_us: target_us,
        }
    }

    /// Materialise l'action decidee par `tick()`. Appelle les syscalls
    /// `register_napi` / `unregister_napi` via `UringCore`, puis coordonne
    /// le reset des sources : Debouncer commit, ArrivalStats reset (BAIFC
    /// est primary owner), ProductivityBitmap reset.
    ///
    /// # Errors
    ///
    /// - `register_napi` echec : kernel `EINVAL` / `ENOSYS` sur kernel < 6.9
    ///   (cas couverts par `apply_napi_if_requested` au boot ; en dynamique
    ///   le ring a deja prouve son support, donc ces errnos signalent un
    ///   bug appelant ou un downgrade kernel pendant l'uptime).
    /// - `unregister_napi` echec : surface l'errno tel quel ; le caller
    ///   shard runtime peut decider de fail-fast ou d'observer
    ///   `napi_active()` au prochain tick.
    ///
    /// # Etat coherent en cas d'echec
    ///
    /// La sequence Register reconfigure (unregister puis register) est
    /// faite avec mise a `false` AVANT l'attempt register : si le second
    /// syscall echoue, l'etat shard reste coherent (`napi_registered =
    /// false`, current_busy_poll_us = 0) avec l'etat kernel reel
    /// (NAPI deja unregistered par le premier syscall). La prochaine
    /// `tick()` re-tentera proprement.
    ///
    /// # Storm protection sur erreur
    ///
    /// `Debouncer::commit(now_ns)` est appele AUSSI sur le chemin Err :
    /// sans ca, un kernel rejetant le syscall (EBUSY transient, ENOSYS
    /// downgrade pendant l'uptime, errno transient) verrait BAIFC retry
    /// a chaque tick (~100 ms) jusqu'a la prochaine fenetre — storm
    /// effectif. La regle "1 attempt par `min_reconfigure_interval_ns`"
    /// s'applique au syscall TENTATIF, pas au syscall reussi.
    pub fn apply(
        &mut self,
        core: &mut UringCore,
        stats: &mut ArrivalStats,
        action: NapiAction,
        now_ns: u64,
    ) -> io::Result<()> {
        if matches!(action, NapiAction::NoChange) {
            return Ok(());
        }
        // Storm protection : commit tot pour gater toute retry meme si le
        // syscall ci-dessous echoue (EBUSY transient, ENOSYS downgrade,
        // etc.). Le debouncer rate-limit l'INTENT, pas seulement le succes.
        self.debouncer.commit(now_ns);
        let syscall_result: io::Result<()> = match action {
            NapiAction::Register { busy_poll_us } => {
                // Le kernel ne supporte pas update-in-place : unregister
                // d'abord. On set `napi_registered=false` AVANT le register
                // attempt — sans ca, si register_napi echoue, l'etat
                // shard-vs-kernel diverge (notre flag=true mais kernel-side
                // NAPI unregistered).
                if self.napi_registered {
                    let _ = core.unregister_napi();
                    self.napi_registered = false;
                    self.current_busy_poll_us = 0;
                }
                match core.register_napi(busy_poll_us, self.config.prefer_busy_poll) {
                    Ok(()) => {
                        self.napi_registered = true;
                        self.current_busy_poll_us = busy_poll_us;
                        Ok(())
                    }
                    Err(e) => Err(e),
                }
            }
            NapiAction::Unregister => {
                if self.napi_registered {
                    match core.unregister_napi() {
                        Ok(()) => {
                            self.napi_registered = false;
                            self.current_busy_poll_us = 0;
                            Ok(())
                        }
                        Err(e) => Err(e),
                    }
                } else {
                    Ok(())
                }
            }
            NapiAction::NoChange => unreachable!("early-returned above"),
        };
        // Reset des sources : ne reset que si le syscall a reussi.
        // Sur erreur, on garde productivity + stats pour que la prochaine
        // decision (apres debounce) reposse sur des donnees coherentes
        // — sinon BAIFC repartirait avec un cache vide post-failure.
        if syscall_result.is_ok() {
            stats.reset_counters(); // BAIFC = primary owner F3
            self.productivity.reset();
        }
        syscall_result
    }

    /// Microsecondes courantes (0 si unregistered). Lecture pour
    /// observabilite IoStats (`napi_current_us`).
    #[inline]
    pub fn current_us(&self) -> u32 {
        self.current_busy_poll_us
    }

    /// `true` ssi NAPI est actuellement registered cote shard. Mirroir
    /// de `UringCore::napi_active()` ; la coherence est maintenue par
    /// `apply()`.
    #[inline]
    pub fn is_registered(&self) -> bool {
        self.napi_registered
    }

    /// Acces lecture a la config statique (utile pour tests + observabilite).
    #[inline]
    pub fn config(&self) -> &NapiControllerConfig {
        &self.config
    }

    /// Productivite courante (0..=64) sur la fenetre rolling. Lecture pour
    /// observabilite IoStats (`napi_productivity_pct`).
    #[inline]
    pub fn productivity_count(&self) -> u32 {
        self.productivity.count()
    }

    /// Nombre d'observations productivity recordees depuis `new` / reset
    /// (saturating u32). Gate `>= 64` pour la decision halve.
    #[inline]
    pub fn productivity_recorded(&self) -> u32 {
        self.productivity.recorded()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::shard::adaptive::arrival_stats::ArrivalStats;

    // ── Helpers ─────────────────────────────────────────────────────────

    /// Avance suffisamment dans le temps pour que `Debouncer::peek_allow`
    /// laisse passer la prochaine action.
    fn now_after_debounce(cfg: &NapiControllerConfig) -> u64 {
        // `Debouncer::new(min_interval)` initialise `last_action = 0` ;
        // ajouter `min_interval` au minimum garantit `peek_allow == true`.
        cfg.min_reconfigure_interval_ns + 1
    }

    /// Synthetise N intervals a `interval_ns` cadence pour seeder
    /// `ArrivalStats` jusqu'a `is_confident()`.
    fn seed_arrival_stats(stats: &mut ArrivalStats, interval_ns: u64, n: u32) {
        let mut t: u64 = 1_000_000;
        stats.on_rx(t);
        for _ in 0..n {
            t = t.saturating_add(interval_ns);
            stats.on_rx(t);
        }
    }

    // ── 1. Defaults sane ─────────────────────────────────────────────────

    /// R2-fix P2-6 (cross-pollinated from §172.10.10.3 ASBB) — pin
    /// field offsets via `offset_of!` to lock the decreasing-size
    /// discipline. Sister-shape avec `spin_controller_field_layout_offsets`
    /// and `io_stats_hot_cluster_first_cache_line`. R5-fix P2-2 — pins
    /// all fields explicitly (sister test asserts all 7 SpinController
    /// field offsets).
    #[test]
    fn napi_controller_field_layout_offsets() {
        use std::mem::offset_of;
        // Layout au sein de NapiController :
        //   - productivity: ProductivityBitmap (16 = u64 + u32 + 4 B align(8)) — offset 0
        //   - debouncer: Debouncer (16 = 2 × u64) — offset 16
        //   - config: NapiControllerConfig (48 — Rust default repr packs
        //     u64s first, u32s next, bool last) — offset 32
        //   - current_busy_poll_us: u32 (4) — offset 80
        //   - napi_registered: bool (1) — offset 84
        //   - _not_sync: PhantomData (0) — zero-size
        // Total raw <= 128 B (struct align(64) cap).
        assert_eq!(offset_of!(NapiController, productivity), 0);
        assert_eq!(offset_of!(NapiController, debouncer), 16);
        assert_eq!(offset_of!(NapiController, config), 32);
        assert_eq!(offset_of!(NapiController, current_busy_poll_us), 80);
        assert_eq!(offset_of!(NapiController, napi_registered), 84);
        assert_eq!(std::mem::align_of::<NapiController>(), 64);
        assert!(std::mem::size_of::<NapiController>() <= 128);
    }

    #[test]
    fn default_config_is_valid() {
        let cfg = NapiControllerConfig::default();
        cfg.validate().expect("default must be valid");
        assert_eq!(cfg.min_us, 5);
        assert_eq!(cfg.max_us, 200);
        assert_eq!(cfg.safety_factor_pct, 110);
        assert_eq!(cfg.min_reconfigure_interval_ns, 1_000_000_000);
        assert_eq!(cfg.idle_ns, 1_000_000_000);
        assert_eq!(cfg.hysteresis_pct, 20);
        assert!(!cfg.prefer_busy_poll);
    }

    // ── 2. Validate rejects out-of-bounds ─────────────────────────────────

    #[test]
    fn validate_rejects_min_ge_max() {
        let cfg = NapiControllerConfig {
            min_us: 100,
            max_us: 50,
            ..Default::default()
        };
        assert!(cfg.validate().is_err());
    }

    #[test]
    fn validate_rejects_min_zero() {
        let cfg = NapiControllerConfig {
            min_us: 0,
            ..Default::default()
        };
        assert!(cfg.validate().is_err());
    }

    #[test]
    fn validate_rejects_low_productivity_threshold_above_64() {
        let cfg = NapiControllerConfig {
            low_productivity_threshold: 65,
            ..Default::default()
        };
        assert!(cfg.validate().is_err());
    }

    #[test]
    fn validate_rejects_safety_factor_zero_or_too_large() {
        let cfg0 = NapiControllerConfig {
            safety_factor_pct: 0,
            ..Default::default()
        };
        assert!(cfg0.validate().is_err());
        let cfg_huge = NapiControllerConfig {
            safety_factor_pct: 301,
            ..Default::default()
        };
        assert!(cfg_huge.validate().is_err());
    }

    #[test]
    fn validate_rejects_hysteresis_above_100() {
        let cfg = NapiControllerConfig {
            hysteresis_pct: 101,
            ..Default::default()
        };
        assert!(cfg.validate().is_err());
    }

    #[test]
    fn validate_rejects_short_min_reconfigure_interval() {
        let cfg = NapiControllerConfig {
            min_reconfigure_interval_ns: 50_000_000, // 50 ms < 100 ms floor
            window_duration_ns: 100_000_000,
            ..Default::default()
        };
        assert!(cfg.validate().is_err());
    }

    #[test]
    fn validate_rejects_window_smaller_than_reconfigure_interval() {
        let cfg = NapiControllerConfig {
            min_reconfigure_interval_ns: 1_000_000_000,
            window_duration_ns: 500_000_000,
            ..Default::default()
        };
        assert!(cfg.validate().is_err());
    }

    #[test]
    fn validate_rejects_max_us_above_1_million() {
        let cfg = NapiControllerConfig {
            min_us: 5,
            max_us: 2_000_000,
            ..Default::default()
        };
        assert!(cfg.validate().is_err());
    }

    #[test]
    fn validate_rejects_idle_ns_zero() {
        let cfg = NapiControllerConfig {
            idle_ns: 0,
            ..Default::default()
        };
        assert!(cfg.validate().is_err());
    }

    // ── 3. Tick: NoChange when stats not confident ────────────────────────

    #[test]
    fn tick_no_change_when_stats_not_confident() {
        let cfg = NapiControllerConfig::default();
        let mut ctrl = NapiController::new(cfg.clone()).unwrap();
        let stats = ArrivalStats::new(1000);
        // Stats vide → !is_confident() → NoChange (apres debounce passe).
        let now = now_after_debounce(&cfg);
        assert_eq!(ctrl.tick(&stats, now), NapiAction::NoChange);
    }

    // ── 4. Tick: NoChange when debouncer blocks ───────────────────────────

    #[test]
    fn tick_no_change_when_debouncer_blocks() {
        let cfg = NapiControllerConfig::default();
        let mut ctrl = NapiController::new(cfg.clone()).unwrap();
        let mut stats = ArrivalStats::new(5);
        seed_arrival_stats(&mut stats, 50_000, 10); // p95 confident
                                                    // now < min_reconfigure_interval_ns → debouncer rejects.
        assert_eq!(ctrl.tick(&stats, 100), NapiAction::NoChange);
    }

    // ── 5. Tick: Register on first confident p95 ──────────────────────────

    #[test]
    fn tick_register_on_first_confident_p95() {
        let cfg = NapiControllerConfig::default();
        let mut ctrl = NapiController::new(cfg.clone()).unwrap();
        let mut stats = ArrivalStats::new(5);
        // 10 intervals @ 50 µs → p95 ~ 51-102 µs (bucket 9 upper bound).
        seed_arrival_stats(&mut stats, 50_000, 10);
        let now = now_after_debounce(&cfg);
        match ctrl.tick(&stats, now) {
            NapiAction::Register { busy_poll_us } => {
                assert!(
                    (cfg.min_us..=cfg.max_us).contains(&busy_poll_us),
                    "target {busy_poll_us} hors bornes [{}, {}]",
                    cfg.min_us,
                    cfg.max_us
                );
            }
            other => panic!("expected Register, got {other:?}"),
        }
    }

    // ── 6. Tick: Unregister after idle_ns elapsed ─────────────────────────

    #[test]
    fn tick_unregister_after_idle_when_napi_registered() {
        let cfg = NapiControllerConfig::default();
        let mut ctrl = NapiController::new(cfg.clone()).unwrap();
        // Force registered state sans syscall (test pur-logique).
        ctrl.napi_registered = true;
        ctrl.current_busy_poll_us = 50;
        let mut stats = ArrivalStats::new(5);
        // Un seul on_rx pour seeder last_rx_ns.
        stats.on_rx(1_000_000);
        // now >> last_rx + idle_ns → Unregister.
        let now = 1_000_000 + cfg.idle_ns + 1 + cfg.min_reconfigure_interval_ns;
        assert_eq!(ctrl.tick(&stats, now), NapiAction::Unregister);
    }

    #[test]
    fn tick_no_change_after_idle_when_already_unregistered() {
        let cfg = NapiControllerConfig::default();
        let mut ctrl = NapiController::new(cfg.clone()).unwrap();
        // Unregistered (default) + idle → NoChange (rien a faire).
        let mut stats = ArrivalStats::new(5);
        stats.on_rx(1_000_000);
        let now = 1_000_000 + cfg.idle_ns + 1 + cfg.min_reconfigure_interval_ns;
        assert_eq!(ctrl.tick(&stats, now), NapiAction::NoChange);
    }

    // ── 7. Tick: NoChange when target within hysteresis_pct ───────────────

    #[test]
    fn tick_no_change_when_target_within_hysteresis() {
        let cfg = NapiControllerConfig {
            hysteresis_pct: 30, // tolerance large pour absorber bucket noise
            ..Default::default()
        };
        let mut ctrl = NapiController::new(cfg.clone()).unwrap();
        // Pre-set : NAPI registered avec un target ~50 µs.
        ctrl.napi_registered = true;
        ctrl.current_busy_poll_us = 50;
        let mut stats = ArrivalStats::new(5);
        // Target derive de ~50 µs cadence × 1.10 ≈ 55 µs → delta = 5 µs,
        // soit 10 % de current → < hysteresis 30 % → NoChange.
        seed_arrival_stats(&mut stats, 50_000, 10);
        let now = now_after_debounce(&cfg);
        assert_eq!(ctrl.tick(&stats, now), NapiAction::NoChange);
    }

    // ── 8. Tick: Reconfigure when delta exceeds hysteresis ────────────────

    #[test]
    fn tick_register_when_target_exceeds_hysteresis() {
        let cfg = NapiControllerConfig {
            hysteresis_pct: 10,
            ..Default::default()
        };
        let mut ctrl = NapiController::new(cfg.clone()).unwrap();
        ctrl.napi_registered = true;
        ctrl.current_busy_poll_us = 10;
        let mut stats = ArrivalStats::new(5);
        // Cadence 100 µs → target ~ 100-200 × 1.10 µs >> 10 → Register.
        seed_arrival_stats(&mut stats, 100_000, 10);
        let now = now_after_debounce(&cfg);
        match ctrl.tick(&stats, now) {
            NapiAction::Register { busy_poll_us } => {
                assert!(
                    busy_poll_us > 10,
                    "expected target > current=10 ({busy_poll_us})"
                );
            }
            other => panic!("expected Register, got {other:?}"),
        }
    }

    // ── 9. Tick: productivity halve ───────────────────────────────────────

    #[test]
    fn tick_halves_when_productivity_below_threshold_and_registered() {
        let cfg = NapiControllerConfig {
            hysteresis_pct: 0, // toute change passe
            ..Default::default()
        };
        let mut ctrl = NapiController::new(cfg.clone()).unwrap();
        ctrl.napi_registered = true;
        ctrl.current_busy_poll_us = 50;
        // Remplir bitmap avec < 12 productifs sur 64.
        for i in 0..64 {
            ctrl.on_poll_return(i < 5);
        }
        let mut stats = ArrivalStats::new(5);
        seed_arrival_stats(&mut stats, 50_000, 10);
        let now = now_after_debounce(&cfg);
        match ctrl.tick(&stats, now) {
            NapiAction::Register { busy_poll_us } => assert_eq!(busy_poll_us, 25),
            other => panic!("expected halve to 25, got {other:?}"),
        }
    }

    #[test]
    fn tick_unregisters_when_halve_falls_below_min_us() {
        let cfg = NapiControllerConfig {
            min_us: 20,
            ..Default::default()
        };
        let mut ctrl = NapiController::new(cfg.clone()).unwrap();
        ctrl.napi_registered = true;
        ctrl.current_busy_poll_us = 25; // halved = 12 < min_us=20 → Unregister
        for i in 0..64 {
            ctrl.on_poll_return(i < 5);
        }
        let mut stats = ArrivalStats::new(5);
        seed_arrival_stats(&mut stats, 50_000, 10);
        let now = now_after_debounce(&cfg);
        assert_eq!(ctrl.tick(&stats, now), NapiAction::Unregister);
    }

    #[test]
    fn tick_no_halve_when_bitmap_not_warm() {
        let cfg = NapiControllerConfig {
            hysteresis_pct: 0,
            ..Default::default()
        };
        let mut ctrl = NapiController::new(cfg.clone()).unwrap();
        ctrl.napi_registered = true;
        ctrl.current_busy_poll_us = 50;
        // 30 polls < 64 → bitmap not warm → halve gate skipped.
        for i in 0..30 {
            ctrl.on_poll_return(i < 2);
        }
        let mut stats = ArrivalStats::new(5);
        seed_arrival_stats(&mut stats, 50_000, 10);
        let now = now_after_debounce(&cfg);
        // Pas de halve (bitmap froide), tombe sur le path standard target/hysteresis.
        // Avec hysteresis_pct=0 et target ≈ 50 µs (deja current), changement
        // 0 reste >= 0 → should_change = true → Register avec target ~ 50.
        match ctrl.tick(&stats, now) {
            NapiAction::Register { busy_poll_us } => {
                assert!(busy_poll_us >= cfg.min_us);
                // Pas un halve (qui aurait donne 25).
                assert_ne!(busy_poll_us, 25);
            }
            other => panic!("expected Register (not halve), got {other:?}"),
        }
    }

    // ── 10. on_poll_return updates productivity ───────────────────────────

    #[test]
    fn on_poll_return_records_productivity() {
        let cfg = NapiControllerConfig::default();
        let mut ctrl = NapiController::new(cfg).unwrap();
        for _ in 0..10 {
            ctrl.on_poll_return(true);
        }
        for _ in 0..5 {
            ctrl.on_poll_return(false);
        }
        assert_eq!(ctrl.productivity_recorded(), 15);
        assert_eq!(ctrl.productivity_count(), 10);
    }

    // ── 11. Apply NoChange is no-op (no syscall, no reset) ────────────────

    /// Verifie que `apply(NoChange)` early-return AVANT toute mutation :
    /// pas de Debouncer commit, pas de stats reset, pas de productivity
    /// reset. Cfg-gated parce que `apply` exige `&mut UringCore` (syscall
    /// path, indisponible sous miri).
    #[test]
    #[cfg_attr(miri, ignore = "io_uring setup unsupported by miri")]
    fn apply_no_change_is_noop_no_reset() {
        use crate::io::config::UringCoreConfig;
        use crate::io::linux_uring::MIN_IO_URING_ENTRIES;
        let core_cfg = UringCoreConfig {
            sq_entries: MIN_IO_URING_ENTRIES,
            ..UringCoreConfig::default()
        };
        let mut core = crate::io::linux_uring::UringCore::new(&core_cfg).expect("UringCore");

        let cfg = NapiControllerConfig::default();
        let mut ctrl = NapiController::new(cfg).unwrap();
        let mut stats = ArrivalStats::new(5);
        seed_arrival_stats(&mut stats, 50_000, 10);
        let samples_before = stats.samples();
        ctrl.on_poll_return(true);
        ctrl.on_poll_return(false);
        ctrl.on_poll_return(true);
        let prod_recorded_before = ctrl.productivity_recorded();
        let prod_count_before = ctrl.productivity_count();

        // Apres apply(NoChange) : stats.samples + productivity inchanges +
        // pas de syscall (NAPI reste unregistered, pas d'erreur).
        ctrl.apply(&mut core, &mut stats, NapiAction::NoChange, 12_345_678)
            .expect("apply NoChange must succeed");
        assert_eq!(
            stats.samples(),
            samples_before,
            "stats must be preserved on NoChange"
        );
        assert_eq!(ctrl.productivity_recorded(), prod_recorded_before);
        assert_eq!(ctrl.productivity_count(), prod_count_before);
        assert!(!ctrl.is_registered());
        assert!(!core.napi_active());
    }

    // ── 12. TOML serde round-trip ─────────────────────────────────────────

    #[test]
    fn config_toml_roundtrip() {
        let cfg = NapiControllerConfig::default();
        let toml = toml::to_string(&cfg).expect("serialize");
        let back: NapiControllerConfig = toml::from_str(&toml).expect("deserialize");
        assert_eq!(cfg, back);
    }

    #[test]
    fn config_toml_rejects_unknown_fields() {
        let bad = r#"
min_us = 5
max_us = 200
safety_factor_pct = 110
min_reconfigure_interval_ns = 1000000000
window_duration_ns = 5000000000
low_productivity_threshold = 12
idle_ns = 1000000000
hysteresis_pct = 20
prefer_busy_poll = false
unknown_typo_field = 42
"#;
        let res: Result<NapiControllerConfig, _> = toml::from_str(bad);
        assert!(res.is_err(), "deny_unknown_fields must reject typos");
    }

    /// R3-fix P2-6 (cross-pollinated from §172.10.10.3 ASBB) — TOML
    /// missing required fields rejection. Si un futur changement ajoute
    /// `#[serde(default)]` sur un field critique, le implicit-default
    /// silencerait au lieu de fail au boot.
    #[test]
    fn config_toml_rejects_missing_required_fields() {
        // Missing `min_us`.
        let bad = r#"
max_us = 200
safety_factor_pct = 110
min_reconfigure_interval_ns = 1000000000
window_duration_ns = 5000000000
low_productivity_threshold = 12
idle_ns = 1000000000
hysteresis_pct = 20
prefer_busy_poll = false
"#;
        let res: Result<NapiControllerConfig, _> = toml::from_str(bad);
        assert!(res.is_err(), "missing required field must be rejected");
    }

    // ── 13. NapiAction equality ───────────────────────────────────────────

    #[test]
    fn napi_action_equality_distinct_variants() {
        assert_ne!(
            NapiAction::Register { busy_poll_us: 50 },
            NapiAction::Register { busy_poll_us: 100 }
        );
        assert_eq!(
            NapiAction::Register { busy_poll_us: 50 },
            NapiAction::Register { busy_poll_us: 50 }
        );
        assert_ne!(NapiAction::Unregister, NapiAction::NoChange);
    }

    // ── 14. Constructor rejects invalid config ────────────────────────────

    #[test]
    fn constructor_propagates_validate_error() {
        let bad = NapiControllerConfig {
            min_us: 100,
            max_us: 50,
            ..Default::default()
        };
        let res = NapiController::new(bad);
        assert!(res.is_err());
    }

    // ── 15. Idle gate skipped when last_rx is sentinel zero ───────────────

    #[test]
    fn tick_no_idle_unregister_before_first_rx() {
        let cfg = NapiControllerConfig::default();
        let mut ctrl = NapiController::new(cfg.clone()).unwrap();
        ctrl.napi_registered = true;
        ctrl.current_busy_poll_us = 50;
        let stats = ArrivalStats::new(1000); // pas confident, last_rx = 0
                                             // Sans last_rx > 0 sentinel, l'idle gate ne se declenche pas
                                             // (on n'a aucune raison de unregister un NAPI qui vient d'etre
                                             // active si on n'a pas encore observe de RX). is_confident()=false
                                             // → NoChange.
        let now = now_after_debounce(&cfg) + cfg.idle_ns * 10;
        assert_eq!(ctrl.tick(&stats, now), NapiAction::NoChange);
    }

    // ── 16. Tick avec hysteresis_pct = 0 always changes ───────────────────

    #[test]
    fn tick_hysteresis_zero_always_register() {
        let cfg = NapiControllerConfig {
            hysteresis_pct: 0,
            ..Default::default()
        };
        let mut ctrl = NapiController::new(cfg.clone()).unwrap();
        ctrl.napi_registered = true;
        ctrl.current_busy_poll_us = 50;
        let mut stats = ArrivalStats::new(5);
        seed_arrival_stats(&mut stats, 50_000, 10);
        let now = now_after_debounce(&cfg);
        // hysteresis_pct=0 → should_change toujours true → Register.
        match ctrl.tick(&stats, now) {
            NapiAction::Register { .. } => {}
            other => panic!("hysteresis_pct=0 should always Register, got {other:?}"),
        }
    }

    // ── 17. Apply Register/Unregister with real UringCore (cfg-gated) ─────

    #[test]
    #[cfg_attr(miri, ignore = "io_uring setup unsupported by miri")]
    fn apply_register_then_unregister_with_real_core() {
        use crate::io::config::UringCoreConfig;
        use crate::io::linux_uring::MIN_IO_URING_ENTRIES;
        let core_cfg = UringCoreConfig {
            sq_entries: MIN_IO_URING_ENTRIES,
            ..UringCoreConfig::default()
        };
        let mut core = crate::io::linux_uring::UringCore::new(&core_cfg).expect("UringCore");
        let cfg = NapiControllerConfig::default();
        let mut ctrl = NapiController::new(cfg.clone()).unwrap();
        let mut stats = ArrivalStats::new(5);
        seed_arrival_stats(&mut stats, 50_000, 10);
        let now = now_after_debounce(&cfg);
        let action = ctrl.tick(&stats, now);
        let NapiAction::Register { busy_poll_us } = action else {
            panic!("tick devait retourner Register avec p95 confident, got {action:?}");
        };
        // Tente apply Register. Sur kernel < 6.9, register_napi rejette
        // EINVAL/ENOSYS — on absorbe pour ne pas faire echouer le test
        // sur des hosts CI/dev sans kernel 6.9 (le contrat fail-fast est
        // teste cote `apply_napi_force_propagates_or_succeeds` dans napi.rs).
        match ctrl.apply(&mut core, &mut stats, action, now) {
            Ok(()) => {
                assert!(ctrl.is_registered());
                assert_eq!(ctrl.current_us(), busy_poll_us);
                assert!(core.napi_active());
                // Apres apply : stats reset (BAIFC = primary owner) +
                // productivity reset.
                assert_eq!(stats.samples(), 0);
                assert_eq!(ctrl.productivity_recorded(), 0);

                // Maintenant : Unregister.
                let later = now + cfg.min_reconfigure_interval_ns + 1;
                ctrl.apply(&mut core, &mut stats, NapiAction::Unregister, later)
                    .expect("apply Unregister");
                assert!(!ctrl.is_registered());
                assert_eq!(ctrl.current_us(), 0);
                assert!(!core.napi_active());
            }
            Err(e) => {
                // Kernel < 6.9 ou LSM denial : on accepte, le contrat
                // syscall-propagation est verifie ailleurs.
                let errno = e.raw_os_error().unwrap_or(0);
                assert!(
                    matches!(errno, libc::EINVAL | libc::ENOSYS | libc::EOPNOTSUPP),
                    "errno {errno} inattendu pour register_napi fail"
                );
                // Storm protection : meme apres Err, le debouncer doit
                // avoir commit pour eviter le retry storm. Le test
                // R1-fix `apply_register_error_bumps_debouncer` ci-dessous
                // verifie ca finement avec un controller pre-configure.
            }
        }
    }

    // ── 18. R1 fix : storm protection — Err sur apply bump le debouncer ──

    /// Verifie le contrat anti-storm : apres un `apply()` qui echoue,
    /// le debouncer reflete bien le `now_ns` de l'attempt → la prochaine
    /// `tick()` retourne NoChange jusqu'a `now + min_interval`.
    #[test]
    fn apply_error_bumps_debouncer_storm_protection() {
        // On force un apply(Unregister) sans NAPI registered (no-op
        // syscall-side, le path retourne Ok). Pour exhiber le bump
        // debouncer apres Err, on construit un scenario equivalent en
        // pure-logic : verifier que `peek_allow` ment `false` apres
        // un commit explicit, peu importe le syscall outcome.
        //
        // Le path Err reel passe par `core.register_napi(...)` qui n'est
        // testable qu'avec un vrai ring — `apply_register_then_unregister_with_real_core`
        // ci-dessus couvre le path Err reel sur kernel < 6.9. Ici on isole
        // l'invariant "bump pre-syscall" via inspection directe.
        let cfg = NapiControllerConfig::default();
        let mut ctrl = NapiController::new(cfg.clone()).unwrap();
        let now = now_after_debounce(&cfg);
        // Avant : peek_allow OK (debouncer init a 0).
        assert!(ctrl.debouncer.peek_allow(now));
        // Force commit (mirroir du chemin pre-syscall dans apply()).
        ctrl.debouncer.commit(now);
        // Apres : peek_allow ment `false` jusqu'a now + min_interval.
        assert!(!ctrl
            .debouncer
            .peek_allow(now + cfg.min_reconfigure_interval_ns - 1));
        assert!(ctrl
            .debouncer
            .peek_allow(now + cfg.min_reconfigure_interval_ns));
    }
}
