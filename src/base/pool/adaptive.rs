//! §172.12.3.3 — Per-shard adaptive pool sizing controller.
//!
//! [`PoolAdaptiveController`] runs on the shard's 1 Hz cold tick
//! ([`UringUdpBound::cold_tick_1hz`]) and resizes the payload-pool tiers
//! based on two signals :
//!
//! 1. **Per-tier utilisation watermarks** — a rolling window of the
//!    instantaneous in-use slot count (peak over the last 16 ticks). When
//!    utilisation stays above `grow_watermark_pct` for `grow_sustained_ticks`
//!    the tier grows ; when it stays below `shrink_watermark_pct` for
//!    `shrink_sustained_ticks` it shrinks. **Grow is suppressed while signal 2
//!    (memory pressure) is active** — pressure wins (growing would worsen the
//!    very pressure being shed), routing instead to the aggressive shrink.
//! 2. **Memory pressure** ([`PsiReader`], `/proc/pressure/memory`) — when the
//!    `some avg10` PSI exceeds `pressure_shrink_threshold_psi` the controller
//!    shrinks aggressively (one tick, not `shrink_sustained_ticks`) AND raises
//!    the HABSS `psi_force_min` backpressure latch (`F-§172.12.3-psi-force-cap`,
//!    set by the cold-tick wire-in via `PoolAdaptiveController::psi_pressure_high`).
//!
//! # Design notes (refined from the PLAN pedagogical snippet)
//!
//! - **High-water producer** : the controller *samples* the instantaneous
//!   in-use count via [`TieredPayloadPool::tier_in_use_slots`], feeds it into
//!   the rolling window, and *publishes* the window peak to
//!   `IoStats.pool_tier_high_water_mark[tier]` (it does NOT read that stat back
//!   as the decision input — the stat is the observability mirror, the window
//!   is the SSoT).
//! - **No separate `Debouncer` type** : the min-interval-between-resizes is an
//!   inline `last_resize_ns` compare (carve plan : 3 NEW structs only —
//!   `PsiReader` / `PoolAdaptiveController` / `TierAdaptiveState`).
//! - **PSI read before reschedule** : the freshest reading drives both the
//!   next poll interval and the force-cap latch (no 1-tick lag).
//!
//! # Single-threaded by design
//!
//! The controller is owned by `UringUdp` and ticked only from the shard
//! thread's cold tick. It never crosses threads (no atomics on its own state ;
//! the pool's atomics handle the cross-thread `release_shard_ref` race per
//! [`TieredPayloadPool::shrink_tier`]).
//!
//! [`UringUdpBound::cold_tick_1hz`]: crate::io::linux_uring::udp::UringUdpBound
//! [`PsiReader`]: crate::base::psi::PsiReader
//! [`TieredPayloadPool::tier_in_use_slots`]: crate::base::pool::TieredPayloadPool::tier_in_use_slots
//! [`TieredPayloadPool::shrink_tier`]: crate::base::pool::TieredPayloadPool::shrink_tier

use std::sync::atomic::Ordering;

use smallvec::SmallVec;

use super::{TieredPayloadPool, MAX_POOL_TIERS};
use crate::base::psi::PsiReader;
use crate::io::config::{PoolAdaptiveConfig, PoolAdaptiveMode};
use crate::io::linux_uring::udp::UringUdp;
use crate::io::linux_uring::UringCore;
use crate::io::stats::IoStats;

/// Longueur de la fenêtre glissante d'utilisation par tier : les 16 derniers
/// ticks FIRED du contrôleur. Le span temporel varie avec la cadence adaptive
/// (~16 s à haute pression où l'on fire chaque cold tick, jusqu'à ~160 s au
/// repos où l'on fire 1 cold tick sur 10). DOIT être une puissance de 2
/// (masque `& (HW_WINDOW - 1)` pour l'index circulaire).
const HW_WINDOW: usize = 16;

// Le masque circulaire `& (HW_WINDOW - 1)` exige une puissance de 2.
const _: () = assert!(
    HW_WINDOW.is_power_of_two(),
    "HW_WINDOW must be a power of two for the `& (HW_WINDOW - 1)` ring mask"
);

// §172.12.3.3 (B+C review M3) : the controller is driven from the 1 Hz
// `cold_tick_1hz` gate (`COLD_TICK_INTERVAL_NS = 1 s`), so the poll intervals
// are MULTIPLES of that 1 s period — `should_fire` SKIPS whole cold ticks at
// low pressure (saving the PSI read + per-tier scan) and fires every cold tick
// under pressure. Sub-1 s values would be inert (the next cold tick always
// satisfies them ⇒ the controller would run every 1 s regardless of bucket).
/// High PSI pressure → poll every cold tick (1 s, react fast).
const POLL_INTERVAL_HIGH_NS: u64 = 1_000_000_000; // 1 s = 1 cold tick
/// Warming pressure → poll every 3rd cold tick.
const POLL_INTERVAL_WARM_NS: u64 = 3_000_000_000; // 3 s
/// Idle → poll every 10th cold tick (eco : skip 9/10 PSI reads + tier scans).
const POLL_INTERVAL_IDLE_NS: u64 = 10_000_000_000; // 10 s

/// État adaptatif par tier (pas de `current_slots` ici : la SSoT est
/// `PayloadPool.current_slots`, lue via `TieredPayloadPool::tier_current_slots`
/// — synchroniser 2 copies serait une classe de bug).
#[derive(Debug, Default, Clone)]
struct TierAdaptiveState {
    /// Derniers `HW_WINDOW` échantillons d'utilisation instantanée (slots
    /// in-use). Le pic de cette fenêtre pilote la décision grow/shrink.
    high_water_window: [u32; HW_WINDOW],
    /// Index circulaire d'écriture dans `high_water_window` (`& (HW_WINDOW-1)`).
    window_idx: u8,
    /// Nombre de ticks consécutifs sous le watermark de shrink (sustained-low
    /// avant qu'un shrink non-pressure ne se déclenche).
    shrink_idle_ticks: u32,
}

impl TierAdaptiveState {
    /// §172.12.3.3 (B+C review M1) — Clear the rolling window after a
    /// successful resize. The window stores ABSOLUTE in-use counts ; once
    /// `cap` changes, pre-resize samples are mis-scaled (a stale peak from the
    /// old, larger cap would make `pct = hw·100/new_cap` spike and fire a
    /// spurious opposite-direction resize). Resetting forces the next
    /// `sustained()` decision to refill from fresh post-resize samples — a
    /// natural anti-oscillation debounce on top of `min_reconfigure_interval_ns`.
    #[inline]
    fn reset_window(&mut self) {
        self.high_water_window = [0; HW_WINDOW];
        self.window_idx = 0;
    }
}

/// §172.12.3.3 — Contrôleur adaptatif de dimensionnement du pool (cf. module
/// rustdoc). Owned par `UringUdp.adaptive_controller`, tické depuis le cold
/// tick 1 Hz du shard.
#[derive(Debug)]
pub struct PoolAdaptiveController {
    /// État par tier (taille = `tier_count` du pool, ≤ `MAX_POOL_TIERS`).
    tiers: SmallVec<[TierAdaptiveState; MAX_POOL_TIERS]>,
    /// Reader `/proc/pressure/memory` (`None` si PSI absent ou mode Static).
    pressure: Option<PsiReader>,
    /// Seuils opérateur (mode + watermarks + facteurs + seuil PSI + debounce).
    config: PoolAdaptiveConfig,
    /// Timestamp monotone du dernier resize (grow OU shrink) — debounce inline
    /// (`min_reconfigure_interval_ns`). Init 0 (autorise le premier resize).
    last_resize_ns: u64,
    /// Prochain tick réel (`should_fire` gate). `u64::MAX` en mode Static
    /// (ne fire jamais) ; reprogrammé par `reschedule_next_check` selon la
    /// pression PSI courante en mode Adaptive.
    next_check_at_ns: u64,
    /// Dernière pression PSI lue (`some avg10`, %). Cache pour
    /// `reschedule_next_check` + `psi_pressure_high` (force-cap latch) sans
    /// re-lire le fichier hors du tick.
    last_psi_pct: u8,
}

/// Decision returned by [`PoolAdaptiveController::decide_tier`] (the pure
/// per-tier logic) and applied by `tick_inner` (the pool-IO effect). Carries
/// the clamped target slot count.
#[derive(Debug, PartialEq, Eq)]
enum TierAction {
    /// No resize this tick (in-band utilisation, or sustained-count not met).
    None,
    /// Grow the tier to this many slots (already clamped to the ceiling).
    Grow(u32),
    /// Shrink the tier to this many slots (already clamped to the EFFECTIVE
    /// floor `max(floor, 1)` — never 0, so the tier stays recoverable).
    Shrink(u32),
}

impl PoolAdaptiveController {
    /// Construit le contrôleur pour un pool à `tier_count` tiers.
    ///
    /// `has_psi` = [`KernelCapabilities::has_psi`] : le `PsiReader` n'est
    /// ouvert qu'en mode `Adaptive` ET si le kernel expose PSI (sinon
    /// `pressure = None` → dégradation watermark-only, pas de shrink agressif).
    /// `next_check_at_ns` init = `0` en Adaptive (fire au premier tick),
    /// `u64::MAX` en Static (ne fire jamais).
    ///
    /// [`KernelCapabilities::has_psi`]: crate::io::linux_uring::capabilities::KernelCapabilities
    pub fn new(tier_count: usize, has_psi: bool, config: PoolAdaptiveConfig) -> Self {
        let n = tier_count.min(MAX_POOL_TIERS);
        let mut tiers = SmallVec::new();
        for _ in 0..n {
            tiers.push(TierAdaptiveState::default());
        }
        let adaptive = config.mode == PoolAdaptiveMode::Adaptive;
        // PSI reader : ouvert seulement si utile (Adaptive + kernel PSI). Un
        // échec d'open (course rare, fd exhaustion) → None = dégradation
        // watermark-only, pas de panic.
        let pressure = if adaptive && has_psi {
            PsiReader::open().ok()
        } else {
            None
        };
        let next_check_at_ns = if adaptive { 0 } else { u64::MAX };
        Self {
            tiers,
            pressure,
            config,
            last_resize_ns: 0,
            next_check_at_ns,
            last_psi_pct: 0,
        }
    }

    /// Test-only : inject a (typically memfd-backed) `PsiReader` so a test can
    /// drive a controlled PSI value through the REAL `tick` path — used by the
    /// `pool_adaptive_tick` wire-in test (udp.rs) to verify force-cap
    /// propagation to both HABSS directions.
    #[cfg(test)]
    pub(crate) fn set_pressure_for_test(&mut self, p: Option<PsiReader>) {
        self.pressure = p;
    }

    /// Gate à appeler AVANT [`tick`](Self::tick) : `false` ⇒ caller skip le
    /// split-borrow coûteux. Zéro coût en mode Static (`next_check_at_ns =
    /// u64::MAX` ⇒ toujours `false`).
    #[inline]
    pub fn should_fire(&self, now_ns: u64) -> bool {
        now_ns >= self.next_check_at_ns
    }

    /// `true` si la dernière pression PSI lue dépasse le seuil
    /// `pressure_shrink_threshold_psi`. Lu par le wire-in cold-tick APRÈS
    /// `tick()` pour piloter le latch HABSS `psi_force_min`
    /// (`F-§172.12.3-psi-force-cap`). En mode Static `last_psi_pct` reste 0
    /// (PSI jamais lu) ⇒ `false`.
    #[inline]
    pub fn psi_pressure_high(&self) -> bool {
        self.last_psi_pct > self.config.pressure_shrink_threshold_psi
    }

    /// Tick cold-path (1 Hz). Lit PSI (mode Adaptive uniquement) puis délègue à
    /// `tick_inner`. Le caller de production est le free fn `pool_adaptive_tick`
    /// (`pub(crate)`, ce module) — split-borrow de 4 champs disjoints de
    /// `UringUdp` : `&mut adaptive_controller`, `&payload_pool`, `&mut core`,
    /// `&stats`) appelé depuis `cold_tick_1hz` après le gate `should_fire` :
    ///
    /// ```ignore
    /// // base::pool::adaptive::pool_adaptive_tick(udp, now_ns) :
    /// if udp.adaptive_controller.should_fire(now_ns) {
    ///     udp.adaptive_controller.tick(&udp.payload_pool, &mut udp.core,
    ///                                  udp.stats.fields(), now_ns);
    ///     // … puis propage psi_pressure_high() au latch HABSS psi_force_min.
    /// }
    /// ```
    ///
    /// Au plus UN resize par tick (grow OU shrink) — `return` après le premier
    /// succès pour borner le coût cold-path + laisser le tick suivant
    /// réévaluer sur l'état publié. `grow`/`shrink` sont `&self` (§172.12.3.2 :
    /// owner `Arc<TieredPayloadPool>`).
    pub fn tick(
        &mut self,
        pool: &TieredPayloadPool,
        core: &mut UringCore,
        stats: &IoStats,
        now_ns: u64,
    ) {
        // Lire PSI seulement en mode Adaptive (Static skip le syscall). En
        // Static `tick_inner` reprogramme `next_check_at_ns = u64::MAX` et
        // early-return. Lecture AVANT `tick_inner` : `last_psi_pct` frais ⇒ pas
        // de lag d'un tick sur reschedule + `psi_pressure_high`.
        let psi_pct = if self.config.mode == PoolAdaptiveMode::Adaptive {
            self.pressure.as_mut().map_or(0, PsiReader::some_avg10)
        } else {
            0
        };
        self.tick_inner(pool, core, stats, now_ns, psi_pct);
    }

    /// Cœur du tick avec la lecture PSI injectée (séparée du syscall pour des
    /// tests déterministes — sister-shape avec l'extraction `parse_some_avg10`
    /// de `psi.rs`). Le `tick()` public lit PSI puis appelle ceci ; les tests
    /// passent un `psi_pct` contrôlé.
    fn tick_inner(
        &mut self,
        pool: &TieredPayloadPool,
        core: &mut UringCore,
        stats: &IoStats,
        now_ns: u64,
        psi_pct: u8,
    ) {
        // Mode Static : ne rien faire, mais reprogrammer (u64::MAX) au cas où
        // le caller appelle tick() sans passer par should_fire (tests).
        if self.config.mode != PoolAdaptiveMode::Adaptive {
            self.reschedule_next_check(now_ns);
            return;
        }
        self.last_psi_pct = psi_pct;
        // Reprogramme le prochain tick AVANT tout early-return (sinon le
        // contrôleur fire à chaque tick shard, sans rate-limiting).
        self.reschedule_next_check(now_ns);
        let pressure_hi = psi_pct > self.config.pressure_shrink_threshold_psi;

        // Debounce : un resize récent gèle l'ACTION grow/shrink — PAS
        // l'échantillonnage de la fenêtre ni la publication observabilité
        // (B+C review M2 : un `return` ici figerait `sustained` sur des
        // données stale à l'expiration du debounce ET gèlerait les jauges
        // high-water / current_slots jusqu'à `min_reconfigure_interval_ns`).
        let resize_debounced =
            now_ns.saturating_sub(self.last_resize_ns) < self.config.min_reconfigure_interval_ns;

        for tier_idx in 0..self.tiers.len() {
            let cap = pool.tier_current_slots(tier_idx);
            let used = pool.tier_in_use_slots(tier_idx);
            let ceiling = pool.tier_ceiling(tier_idx);
            let floor = pool.tier_floor(tier_idx);

            // Décision pure (met à jour la fenêtre + shrink_idle_ticks) —
            // s'exécute MÊME en debounce (échantillonnage continu).
            let (hw, action) = Self::decide_tier(
                &mut self.tiers[tier_idx],
                cap,
                used,
                ceiling,
                floor,
                pressure_hi,
                &self.config,
            );
            // Publie l'observabilité CL12 à CHAQUE tick fired (B+C review
            // M2/M4) : high-water (pic fenêtre) + current_slots (cap runtime).
            // Le seed boot couvre Static + le pré-premier-tick ; ceci garde la
            // jauge fraîche en Adaptive entre resizes. Un resize réussi
            // grow/shrink republie le nouveau cap juste après (last-write-wins).
            stats.pool_tier_high_water_mark[tier_idx].store(hw, Ordering::Relaxed);
            stats.pool_tier_current_slots[tier_idx].store(cap, Ordering::Relaxed);

            // Effet : un resize par tick, gelé par le debounce.
            if resize_debounced {
                continue;
            }
            match action {
                TierAction::Grow(new_slots) => {
                    match pool.grow_tier(tier_idx, new_slots, core, stats) {
                        Ok(()) => {
                            // Fenêtre reset (anti-oscillation M1) + debounce arm.
                            self.tiers[tier_idx].reset_window();
                            self.last_resize_ns = now_ns;
                            return;
                        }
                        // Cold-path diagnostic (transport n'a pas de dep `log` —
                        // eprintln! sister-shape avec les warnings cold-path udp.rs).
                        Err(e) => eprintln!("pool adaptive: grow tier {tier_idx} failed: {e}"),
                    }
                }
                TierAction::Shrink(new_slots) => {
                    match pool.shrink_tier(tier_idx, new_slots, core, stats) {
                        Ok(()) => {
                            // Reset du compteur sustained-low + de la fenêtre
                            // (effets, pas décision).
                            self.tiers[tier_idx].shrink_idle_ticks = 0;
                            self.tiers[tier_idx].reset_window();
                            self.last_resize_ns = now_ns;
                            if pressure_hi {
                                stats
                                    .pool_pressure_triggered_shrinks
                                    .fetch_add(1, Ordering::Relaxed);
                            }
                            return;
                        }
                        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                            // Slots retiring pas encore released : retry au
                            // prochain tick (pool_shrink_wouldblock_retries déjà
                            // incrémenté par shrink_tier ; le marqueur retiring
                            // reste posé, purge idempotente ; shrink_idle_ticks
                            // reste à `req` ⇒ re-déclenche au prochain tick).
                        }
                        Err(e) => {
                            eprintln!("pool adaptive: shrink tier {tier_idx} failed: {e}")
                        }
                    }
                }
                TierAction::None => {}
            }
        }
    }

    /// Décision pure pour UN tier (aucune IO pool/core) : met à jour la fenêtre
    /// glissante + `shrink_idle_ticks`, retourne `(high_water_à_publier,
    /// action)`. Testable directement sur des entrées synthétiques (pas besoin
    /// d'io_uring ni de checkout) — c'est l'intérêt de la séparation
    /// décision/effet.
    ///
    /// `cap` = soft-cap runtime, `used` = slots in-use instantanés, `ceiling` /
    /// `floor` = bornes par tier. L'arithmétique saturating est défensive :
    /// `PoolAdaptiveConfig::validate` borne déjà `grow_factor_pct ∈ [1, 1000]`
    /// (⇒ `100 + factor ≤ 1100`, produit `≤ 1100 × u32::MAX < u64::MAX`) et
    /// `shrink_factor_pct ∈ [1, 99]` (⇒ `100 - factor ∈ [1, 99]`, pas
    /// d'underflow) ; les `saturating_*` parent un build où Validate serait
    /// bypassé.
    fn decide_tier(
        state: &mut TierAdaptiveState,
        cap: u32,
        used: u32,
        ceiling: u32,
        floor: u32,
        pressure_hi: bool,
        config: &PoolAdaptiveConfig,
    ) -> (u32, TierAction) {
        // Met à jour la fenêtre glissante avec l'échantillon instantané.
        state.high_water_window[state.window_idx as usize] = used;
        state.window_idx = (state.window_idx + 1) & (HW_WINDOW as u8 - 1);
        // Pic de la fenêtre = high-water observé sur la fenêtre.
        let hw = state.high_water_window.iter().copied().max().unwrap_or(0);
        // B+C review M1 : clamp à 100 AVANT le cast u8. `hw` est un compte
        // absolu ; juste après un shrink la fenêtre garde des samples
        // pré-shrink > new_cap, donc `hw·100/cap` peut dépasser 255 et wrap.
        // `reset_window` (sur resize réussi) limite déjà la staleness ; ce
        // clamp est la défense finale (pct est un pourcentage, borné [0, 100]).
        let pct = (hw as u64 * 100 / cap.max(1) as u64).min(100) as u8;

        // ── Grow ────────────────────────────────────────────────────────
        // E-review M1 : suppress grow under memory pressure — growing the pool
        // (activating + pre-faulting slots) would worsen the very pressure the
        // controller is shedding. `pressure_hi` therefore routes to the
        // aggressive shrink below even when utilisation is sustained-high
        // (the PLAN's "pressure ⇒ shrink aggressively" — grow must not win).
        if !pressure_hi
            && pct > config.grow_watermark_pct
            && Self::sustained(
                state,
                cap,
                config.grow_watermark_pct,
                config.grow_sustained_ticks,
            )
            && cap < ceiling
        {
            // B+C review M5 : un grow remet le compteur sustained-low à zéro
            // (le tier n'est pas idle s'il grossit) — symétrie avec le reset du
            // shrink ci-dessous + le `else`.
            state.shrink_idle_ticks = 0;
            let target = (cap as u64)
                .saturating_mul(100u64.saturating_add(config.grow_factor_pct as u64))
                .checked_div(100)
                .unwrap_or(u64::MAX)
                .min(u32::MAX as u64) as u32;
            // B+C review H1 : garantir un progrès réel. `target` peut floorer à
            // `<= cap` quand `cap < 100/grow_factor_pct` (ex. cap=1, factor=50
            // ⇒ 1) ⇒ grow_tier no-op MAIS `tick_inner` traiterait l'Ok comme un
            // resize (arme le debounce + `return` ⇒ starve les tiers suivants).
            // `max(cap + 1)` force au moins +1 slot ; le gate `cap < ceiling`
            // assure `cap + 1 <= ceiling` donc le `.min(ceiling)` ne régresse pas.
            return (hw, TierAction::Grow(target.max(cap + 1).min(ceiling)));
        }

        // ── Shrink (watermark régulier OU pression-agressif) ─────────────
        // R3-review : floor EFFECTIF = max(floor, 1). Le contrôleur ne shrink
        // JAMAIS un tier à 0. Un tier cap=0 est un piège de liveness : grow ne
        // peut plus jamais re-fire (`pct = hw·100/cap.max(1)` avec `hw ≤ cap = 0`
        // ⇒ pct = 0 < grow_watermark), la size-class serait morte jusqu'au
        // restart du shard (le routing checkout est size-based, sans fallback
        // tier voisin). Le chemin `from_pools` laisse `floor = 0` ; ce clamp est
        // le "controller supplies its own clamp" promis par le rustdoc
        // `from_pools` — garde ≥1 slot pour que le tier puisse re-grow (son
        // garde de progrès grow `max(cap+1)` le fait remonter ensuite).
        let eff_floor = floor.max(1);
        let shrink_trigger = pct < config.shrink_watermark_pct || pressure_hi;
        if shrink_trigger && cap > eff_floor {
            state.shrink_idle_ticks = state.shrink_idle_ticks.saturating_add(1);
            // Pression mémoire : shrink immédiat (1 tick) ; sinon attendre
            // shrink_sustained_ticks de sous-utilisation soutenue.
            let req = if pressure_hi {
                1
            } else {
                config.shrink_sustained_ticks
            };
            if state.shrink_idle_ticks >= req {
                let target = (cap as u64)
                    .saturating_mul(100u64.saturating_sub(config.shrink_factor_pct as u64))
                    .checked_div(100)
                    .unwrap_or(0) as u32;
                return (hw, TierAction::Shrink(target.max(eff_floor)));
            }
        } else {
            // Utilisation remontée au-dessus du watermark : reset le compteur.
            state.shrink_idle_ticks = 0;
        }
        (hw, TierAction::None)
    }

    /// Reprogramme `next_check_at_ns` selon `last_psi_pct`. Appelé dans
    /// `tick()` ; en mode Static force `u64::MAX` (ne fire jamais, évite même
    /// la lecture PSI).
    ///
    /// Le contrôleur est piloté par le cold tick **1 Hz** ; les intervalles
    /// sont des multiples de cette période, donc `should_fire` SAUTE des cold
    /// ticks entiers à basse pression (économie PSI read + scan par tier) et
    /// fire chaque cold tick sous pression. Seuils relatifs à
    /// `pressure_shrink_threshold_psi` :
    /// - `psi < threshold/2`            → 10 s (idle : 1 cold tick sur 10)
    /// - `psi ∈ [threshold/2, 4·t/5)`   →  3 s (warming : 1 sur 3)
    /// - `psi ≥ 4·threshold/5`          →  1 s (high : chaque cold tick)
    fn reschedule_next_check(&mut self, now_ns: u64) {
        if self.config.mode != PoolAdaptiveMode::Adaptive {
            self.next_check_at_ns = u64::MAX;
            return;
        }
        let threshold = self.config.pressure_shrink_threshold_psi.max(1) as u64;
        let psi = self.last_psi_pct as u64;
        let interval_ns: u64 = if psi * 5 >= threshold * 4 {
            POLL_INTERVAL_HIGH_NS
        } else if psi * 2 >= threshold {
            POLL_INTERVAL_WARM_NS
        } else {
            POLL_INTERVAL_IDLE_NS
        };
        self.next_check_at_ns = now_ns.saturating_add(interval_ns);
    }

    /// Vérifie que les `ticks` derniers échantillons de la fenêtre glissante
    /// sont tous `≥ threshold_pct × cap / 100`. O(16) inline (négligeable
    /// cold tick). `cap` lu par le caller depuis `tier_current_slots`.
    fn sustained(state: &TierAdaptiveState, cap: u32, threshold_pct: u8, ticks: u32) -> bool {
        let win_len = state.high_water_window.len();
        let n = (ticks as usize).min(win_len);
        let cap = cap.max(1);
        let threshold_slots = (cap as u64 * threshold_pct as u64 / 100) as u32;
        // Back-walk circulaire depuis le dernier échantillon écrit
        // (`window_idx - 1`) vers le passé sur `n` éléments.
        let start = state.window_idx as usize;
        for i in 0..n {
            let idx = (start + win_len - 1 - i) & (win_len - 1);
            if state.high_water_window[idx] < threshold_slots {
                return false;
            }
        }
        true
    }
}

/// §172.12.3.3 — Cold-tick sub-driver : fire the adaptive controller (gated by
/// [`should_fire`](PoolAdaptiveController::should_fire)) then propagate the PSI
/// pressure verdict to both HABSS directions' `psi_force_min` latch
/// (`F-§172.12.3-psi-force-cap`).
///
/// Free function (split-borrow discipline, sister-shape with
/// `crate::base::kpatch::kpatch_tick` / `crate::base::incoming_cpu_rebind::incoming_cpu_rebind_tick`) :
/// `adaptive_controller` / `payload_pool` / `core` / `stats` / `rx_habss` /
/// `tx_habss` are disjoint `UringUdp` fields, so the borrow checker accepts the
/// `&mut adaptive_controller` + `&payload_pool` + `&mut core` + `&stats` split
/// in the single `tick` call expression.
///
/// Invoked from [`UringUdpBound::cold_tick_1hz`](crate::io::linux_uring::udp::UringUdpBound)
/// after the 1 Hz gate. `should_fire` keeps the per-call cost near-zero in mode
/// `Static` (`next_check_at_ns = u64::MAX`).
pub(crate) fn pool_adaptive_tick<const S: usize, const SS: usize>(
    udp: &mut UringUdp<S, SS>,
    now_ns: u64,
) {
    if !udp.adaptive_controller.should_fire(now_ns) {
        return;
    }
    udp.adaptive_controller
        .tick(&udp.payload_pool, &mut udp.core, udp.stats.fields(), now_ns);
    // F-§172.12.3-psi-force-cap : propagate the pressure verdict to both HABSS
    // directions (the latch is respected by `HabssController::tick`, which pins
    // `current_target` to `cap_min` while set). `false` releases it when
    // pressure recedes. Same shard thread as the HABSS tick ⇒ F9-C holds.
    let psi_hi = udp.adaptive_controller.psi_pressure_high();
    udp.rx_habss.note_psi_pressure(psi_hi);
    udp.tx_habss.note_psi_pressure(psi_hi);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::base::pool::PayloadPoolConfig;
    use crate::io::config::{Toggle, UringCoreConfig};
    use crate::io::linux_uring::capabilities::KernelCapabilities;
    use crate::io::linux_uring::{UringCore, MIN_IO_URING_ENTRIES};

    const IDLE_NS: u64 = POLL_INTERVAL_IDLE_NS;
    const WARM_NS: u64 = POLL_INTERVAL_WARM_NS;
    const HIGH_NS: u64 = POLL_INTERVAL_HIGH_NS;

    fn adaptive_cfg(
        grow_sustain: u32,
        shrink_sustain: u32,
        min_interval_ns: u64,
    ) -> PoolAdaptiveConfig {
        PoolAdaptiveConfig {
            mode: PoolAdaptiveMode::Adaptive,
            grow_watermark_pct: 75,
            grow_sustained_ticks: grow_sustain,
            grow_factor_pct: 50,
            shrink_watermark_pct: 25,
            shrink_sustained_ticks: shrink_sustain,
            shrink_factor_pct: 25,
            pressure_shrink_threshold_psi: 80,
            min_reconfigure_interval_ns: min_interval_ns,
        }
    }

    fn static_cfg() -> PoolAdaptiveConfig {
        PoolAdaptiveConfig {
            mode: PoolAdaptiveMode::Static,
            ..PoolAdaptiveConfig::default()
        }
    }

    // ── Pure-logic tests (no pool / no io_uring) ────────────────────────

    #[test]
    fn should_fire_static_never_fires() {
        let c = PoolAdaptiveController::new(2, false, static_cfg());
        assert!(!c.should_fire(0));
        assert!(!c.should_fire(1_000_000_000_000));
        assert_eq!(c.next_check_at_ns, u64::MAX, "Static seeds u64::MAX");
    }

    #[test]
    fn should_fire_adaptive_fires_at_boot() {
        let c = PoolAdaptiveController::new(2, false, adaptive_cfg(2, 2, 0));
        assert!(
            c.should_fire(0),
            "Adaptive seeds next_check = 0 (fire first tick)"
        );
    }

    #[test]
    fn new_sizes_tier_states_clamped_to_max() {
        let c = PoolAdaptiveController::new(99, false, adaptive_cfg(2, 2, 0));
        assert_eq!(c.tiers.len(), MAX_POOL_TIERS, "clamped to MAX_POOL_TIERS");
    }

    #[test]
    fn new_no_psi_reader_in_static_mode() {
        // Static + has_psi=true must NOT open a reader (no point ; saves the fd).
        let c = PoolAdaptiveController::new(2, true, static_cfg());
        assert!(c.pressure.is_none(), "Static mode opens no PsiReader");
    }

    #[test]
    fn reschedule_idle_warm_high_intervals() {
        let mut c = PoolAdaptiveController::new(1, false, adaptive_cfg(2, 2, 0));
        // threshold = 80. idle : psi*2 < 80 (psi < 40) → 10 s (IDLE_NS).
        c.last_psi_pct = 0;
        c.reschedule_next_check(1_000);
        assert_eq!(c.next_check_at_ns, 1_000 + IDLE_NS);
        // warm : psi*2 >= 80 (psi >= 40) AND psi*5 < 320 (psi < 64) → 3 s (WARM_NS).
        c.last_psi_pct = 40;
        c.reschedule_next_check(1_000);
        assert_eq!(c.next_check_at_ns, 1_000 + WARM_NS);
        // high : psi*5 >= 320 (psi >= 64) → 1 s (HIGH_NS, every cold tick).
        c.last_psi_pct = 64;
        c.reschedule_next_check(1_000);
        assert_eq!(c.next_check_at_ns, 1_000 + HIGH_NS);
    }

    #[test]
    fn reschedule_static_forces_max() {
        let mut c = PoolAdaptiveController::new(1, false, static_cfg());
        c.last_psi_pct = 99; // would map to HIGH if it were Adaptive
        c.reschedule_next_check(1_000);
        assert_eq!(c.next_check_at_ns, u64::MAX);
    }

    #[test]
    fn psi_pressure_high_strict_above_threshold() {
        let mut c = PoolAdaptiveController::new(1, false, adaptive_cfg(2, 2, 0)); // threshold 80
        c.last_psi_pct = 81;
        assert!(c.psi_pressure_high());
        c.last_psi_pct = 80;
        assert!(!c.psi_pressure_high(), "strict > threshold (80 not high)");
        c.last_psi_pct = 0;
        assert!(!c.psi_pressure_high());
    }

    #[test]
    fn sustained_all_above_threshold_true() {
        let state = TierAdaptiveState {
            high_water_window: [4; HW_WINDOW],
            ..Default::default()
        };
        // threshold_slots = 75% of 4 = 3. all 4 >= 3 → true.
        assert!(PoolAdaptiveController::sustained(&state, 4, 75, 2));
    }

    #[test]
    fn sustained_one_recent_below_threshold_false() {
        let mut state = TierAdaptiveState {
            high_water_window: [4; HW_WINDOW],
            ..Default::default()
        };
        // window_idx = 0 ⇒ last written index = 15 ; set it below threshold.
        state.high_water_window[HW_WINDOW - 1] = 0;
        assert!(!PoolAdaptiveController::sustained(&state, 4, 75, 2));
    }

    #[test]
    fn decide_tier_grow_after_sustained_high() {
        let cfg = adaptive_cfg(2, 2, 0);
        let mut state = TierAdaptiveState::default();
        // used=4, cap=4, ceiling=64 : pct=100>75 but not sustained yet (tick 1).
        let (_, a1) = PoolAdaptiveController::decide_tier(&mut state, 4, 4, 64, 0, false, &cfg);
        assert_eq!(a1, TierAction::None);
        // tick 2 : last 2 window samples both 4 ≥ 3 → sustained → grow.
        let (hw, a2) = PoolAdaptiveController::decide_tier(&mut state, 4, 4, 64, 0, false, &cfg);
        assert_eq!(hw, 4);
        assert_eq!(
            a2,
            TierAction::Grow(6),
            "4 × (100+50)/100 = 6, < ceiling 64"
        );
    }

    #[test]
    fn decide_tier_no_grow_at_ceiling() {
        let cfg = adaptive_cfg(2, 2, 0);
        let mut state = TierAdaptiveState::default();
        // cap == ceiling : the `cap < ceiling` gate blocks grow even when full.
        for _ in 0..4 {
            let (_, a) =
                PoolAdaptiveController::decide_tier(&mut state, 64, 64, 64, 0, false, &cfg);
            assert_eq!(a, TierAction::None);
        }
    }

    #[test]
    fn decide_tier_grow_target_clamped_to_ceiling() {
        let cfg = adaptive_cfg(2, 2, 0);
        let mut state = TierAdaptiveState::default();
        // cap=5, ceiling=6 : target 5×1.5=7 clamped to 6.
        PoolAdaptiveController::decide_tier(&mut state, 5, 5, 6, 0, false, &cfg);
        let (_, a) = PoolAdaptiveController::decide_tier(&mut state, 5, 5, 6, 0, false, &cfg);
        assert_eq!(a, TierAction::Grow(6), "target 7 clamped to ceiling 6");
    }

    #[test]
    fn decide_tier_shrink_after_sustained_low() {
        let cfg = adaptive_cfg(2, 2, 0);
        let mut state = TierAdaptiveState::default();
        // used=0, cap=4 : pct=0<25 → shrink_trigger ; needs 2 idle ticks.
        let (_, a1) = PoolAdaptiveController::decide_tier(&mut state, 4, 0, 64, 0, false, &cfg);
        assert_eq!(a1, TierAction::None, "idle tick 1 < shrink_sustained 2");
        let (_, a2) = PoolAdaptiveController::decide_tier(&mut state, 4, 0, 64, 0, false, &cfg);
        assert_eq!(a2, TierAction::Shrink(3), "4 × (100-25)/100 = 3");
    }

    #[test]
    fn decide_tier_pressure_aggressive_shrink_one_tick() {
        // shrink_sustained = 30 (so only pressure can fire fast).
        let cfg = adaptive_cfg(2, 30, 0);
        let mut state = TierAdaptiveState::default();
        // pressure_hi = true ⇒ req = 1 ⇒ shrink on the very first tick.
        let (_, a) = PoolAdaptiveController::decide_tier(&mut state, 4, 0, 64, 0, true, &cfg);
        assert_eq!(
            a,
            TierAction::Shrink(3),
            "pressure bypasses shrink_sustained_ticks"
        );
    }

    #[test]
    fn decide_tier_no_shrink_at_floor() {
        let cfg = adaptive_cfg(2, 2, 0);
        let mut state = TierAdaptiveState::default();
        // cap == floor (4) ⇒ eff_floor 4 ; the `cap > eff_floor` gate blocks shrink.
        for _ in 0..4 {
            let (_, a) = PoolAdaptiveController::decide_tier(&mut state, 4, 0, 64, 4, false, &cfg);
            assert_eq!(a, TierAction::None);
        }
    }

    #[test]
    fn decide_tier_shrink_target_clamped_to_floor() {
        let cfg = adaptive_cfg(2, 2, 0);
        let mut state = TierAdaptiveState::default();
        // cap=4, floor=3 : target 4×0.75=3 (= floor) ; floor 5 would clamp up.
        PoolAdaptiveController::decide_tier(&mut state, 4, 0, 64, 3, false, &cfg);
        let (_, a) = PoolAdaptiveController::decide_tier(&mut state, 4, 0, 64, 3, false, &cfg);
        assert_eq!(a, TierAction::Shrink(3));
    }

    #[test]
    fn decide_tier_never_shrinks_below_one_slot() {
        // R3-review : on the `from_pools` path (floor=0) the controller must NOT
        // shrink a tier to 0 — a 0-cap tier can never re-grow
        // (pct = hw·100/cap.max(1) stays 0), so its size-class would be dead
        // until restart. Effective floor = max(floor, 1).
        let cfg = adaptive_cfg(2, 1, 0); // shrink_sustained = 1
                                         // cap=1, floor=0 ⇒ eff_floor=1, gate `cap > 1` false ⇒ no shrink.
        let mut s1 = TierAdaptiveState::default();
        let (_, a1) = PoolAdaptiveController::decide_tier(&mut s1, 1, 0, 64, 0, false, &cfg);
        assert_eq!(
            a1,
            TierAction::None,
            "cap=1 is the effective floor — no shrink to 0"
        );
        // cap=2, floor=0 ⇒ Shrink to max(target=1, eff_floor=1) = 1, NEVER 0.
        let mut s2 = TierAdaptiveState::default();
        let (_, a2) = PoolAdaptiveController::decide_tier(&mut s2, 2, 0, 64, 0, false, &cfg);
        assert_eq!(
            a2,
            TierAction::Shrink(1),
            "shrinks to 1, never 0 (recoverable)"
        );
    }

    #[test]
    fn decide_tier_in_band_no_action_and_resets_idle() {
        let cfg = adaptive_cfg(2, 2, 0);
        let mut state = TierAdaptiveState::default();
        // pct between shrink (25) and grow (75) : used=2 of cap=4 = 50%.
        // Build an idle streak then push into-band → idle resets.
        PoolAdaptiveController::decide_tier(&mut state, 4, 0, 64, 0, false, &cfg);
        assert_eq!(state.shrink_idle_ticks, 1);
        let (_, a) = PoolAdaptiveController::decide_tier(&mut state, 4, 2, 64, 0, false, &cfg);
        assert_eq!(a, TierAction::None);
        assert_eq!(
            state.shrink_idle_ticks, 0,
            "in-band sample resets idle streak"
        );
    }

    // ── Integration tests (real pool + io_uring core) ───────────────────

    /// Strategy A 2-tier test pool (sister-shape with pool.rs `sa_pool`).
    fn mk_pool(
        small_count: u32,
        small_max: u32,
        large_count: u32,
        large_max: u32,
    ) -> TieredPayloadPool {
        TieredPayloadPool::new(
            PayloadPoolConfig {
                slot_count: small_count as usize,
                slot_size: 64,
                slot_count_max: small_max,
                huge_pages: Toggle::Disable,
                mlock_pool: Toggle::Disable,
                ..Default::default()
            },
            PayloadPoolConfig {
                slot_count: large_count as usize,
                slot_size: 1024,
                slot_count_max: large_max,
                huge_pages: Toggle::Disable,
                mlock_pool: Toggle::Disable,
                ..Default::default()
            },
            &KernelCapabilities::default(),
        )
        .expect("Strategy A test pool valid")
    }

    fn mk_core() -> UringCore {
        UringCore::new(&UringCoreConfig {
            sq_entries: MIN_IO_URING_ENTRIES,
            ..UringCoreConfig::default()
        })
        .expect("test UringCore")
    }

    #[test]
    fn tick_inner_grow_fires_on_real_pool() {
        let pool = mk_pool(4, 64, 2, 8);
        let mut core = mk_core();
        let stats = IoStats::default();
        let mut c =
            PoolAdaptiveController::new(pool.tier_count() as usize, false, adaptive_cfg(2, 2, 0));
        // Check out all 4 tier-0 slots ⇒ used = 4 (100 % util).
        let held: Vec<_> = (0..4)
            .map(|_| pool.try_checkout(32).expect("checkout small"))
            .collect();
        c.tick_inner(&pool, &mut core, &stats, 1_000, 0); // sustained 1 < 2 : no grow
        assert_eq!(pool.tier_current_slots(0), 4, "no grow on tick 1");
        c.tick_inner(&pool, &mut core, &stats, 2_000, 0); // sustained 2 : grow
        assert_eq!(pool.tier_current_slots(0), 6, "tier 0 grew 4 → 6");
        assert_eq!(stats.pool_grow_events.load(Ordering::Relaxed), 1);
        drop(held);
    }

    #[test]
    fn tick_inner_shrink_fires_on_real_pool() {
        let pool = mk_pool(8, 64, 2, 8);
        let mut core = mk_core();
        let stats = IoStats::default();
        let mut c =
            PoolAdaptiveController::new(pool.tier_count() as usize, false, adaptive_cfg(2, 2, 0));
        // No checkout ⇒ used = 0 ⇒ shrink after 2 idle ticks (tier 0 first).
        c.tick_inner(&pool, &mut core, &stats, 1_000, 0);
        assert_eq!(pool.tier_current_slots(0), 8, "no shrink on idle tick 1");
        c.tick_inner(&pool, &mut core, &stats, 2_000, 0);
        assert_eq!(pool.tier_current_slots(0), 6, "tier 0 shrank 8 → 6");
        assert_eq!(stats.pool_shrink_events.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn tick_inner_pressure_aggressive_shrink_bumps_counter() {
        let pool = mk_pool(8, 64, 2, 8);
        let mut core = mk_core();
        let stats = IoStats::default();
        // shrink_sustained = 30 : only PSI pressure can fire fast.
        let mut c =
            PoolAdaptiveController::new(pool.tier_count() as usize, false, adaptive_cfg(2, 30, 0));
        // psi 81 > threshold 80 ⇒ pressure shrink in ONE tick.
        c.tick_inner(&pool, &mut core, &stats, 1_000, 81);
        assert_eq!(
            pool.tier_current_slots(0),
            6,
            "pressure shrank 8 → 6 in 1 tick"
        );
        assert_eq!(
            stats
                .pool_pressure_triggered_shrinks
                .load(Ordering::Relaxed),
            1,
            "pressure-triggered shrink counter bumped"
        );
    }

    #[test]
    fn tick_inner_debounce_blocks_second_resize() {
        let pool = mk_pool(8, 64, 2, 8);
        let mut core = mk_core();
        let stats = IoStats::default();
        let mut c = PoolAdaptiveController::new(
            pool.tier_count() as usize,
            false,
            adaptive_cfg(2, 30, 1_000_000_000), // 1 s debounce
        );
        // First fire at now = 1 s : 1e9 - 0 ≥ 1e9 ⇒ not debounced.
        c.tick_inner(&pool, &mut core, &stats, 1_000_000_000, 81);
        let after_first = pool.tier_current_slots(0);
        assert!(after_first < 8, "first pressure shrink fired");
        // Second fire 1 ms later : 1e6 < 1e9 ⇒ debounced.
        c.tick_inner(&pool, &mut core, &stats, 1_001_000_000, 81);
        assert_eq!(
            pool.tier_current_slots(0),
            after_first,
            "debounce blocked the second resize within min_reconfigure_interval"
        );
    }

    #[test]
    fn tick_inner_static_mode_never_resizes() {
        let pool = mk_pool(8, 64, 2, 8);
        let mut core = mk_core();
        let stats = IoStats::default();
        let mut c = PoolAdaptiveController::new(pool.tier_count() as usize, false, static_cfg());
        // Even with high PSI, Static early-returns (no resize, no PSI read path).
        c.tick_inner(&pool, &mut core, &stats, 1_000, 99);
        assert_eq!(pool.tier_current_slots(0), 8);
        assert_eq!(stats.pool_shrink_events.load(Ordering::Relaxed), 0);
        assert_eq!(stats.pool_grow_events.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn tick_inner_publishes_high_water_mark() {
        let pool = mk_pool(8, 64, 2, 8);
        let mut core = mk_core();
        let stats = IoStats::default();
        let mut c =
            PoolAdaptiveController::new(pool.tier_count() as usize, false, adaptive_cfg(2, 30, 0));
        // Check out 5 tier-0 slots ⇒ used = 5 ⇒ high-water peak 5.
        let held: Vec<_> = (0..5)
            .map(|_| pool.try_checkout(32).expect("checkout small"))
            .collect();
        c.tick_inner(&pool, &mut core, &stats, 1_000, 0);
        assert_eq!(
            stats.pool_tier_high_water_mark[0].load(Ordering::Relaxed),
            5,
            "high-water = instantaneous in-use peak over the window"
        );
        drop(held);
    }

    // ── B+C review fix-batch behaviors ──────────────────────────────────

    #[test]
    fn decide_tier_grow_guarantees_progress_at_cap_one() {
        // H1 : cap=1, factor=50 ⇒ raw target = 1×150/100 = 1 (floor, a no-op).
        // `max(cap + 1)` forces Grow(2) so the tier actually advances (a no-op
        // grow would arm the debounce + starve higher tiers via the early
        // return). threshold_slots = 75% × 1 = 0 ⇒ sustained trivially true.
        let cfg = adaptive_cfg(2, 2, 0);
        let mut state = TierAdaptiveState::default();
        let (_, a) = PoolAdaptiveController::decide_tier(&mut state, 1, 1, 64, 0, false, &cfg);
        assert_eq!(
            a,
            TierAction::Grow(2),
            "grow must make progress, not Grow(1) no-op"
        );
    }

    #[test]
    fn decide_tier_clamps_pct_prevents_u8_wrap() {
        // M1 : a stale window sample (used=6) against a small cap=2 makes the
        // raw ratio 6×100/2 = 300 ; `as u8` alone would wrap to 44 (in-band ⇒
        // missed grow). The `.min(100)` clamp keeps pct=100 ⇒ grow fires once
        // sustained. (In production `reset_window` clears such stale samples ;
        // the clamp is the belt-and-suspenders defense.)
        let cfg = adaptive_cfg(2, 30, 0);
        let mut state = TierAdaptiveState::default();
        PoolAdaptiveController::decide_tier(&mut state, 2, 6, 64, 0, false, &cfg);
        let (_, a) = PoolAdaptiveController::decide_tier(&mut state, 2, 6, 64, 0, false, &cfg);
        assert!(
            matches!(a, TierAction::Grow(_)),
            "clamped pct=100 → grow ; un-clamped pct=44 would wrongly be in-band"
        );
    }

    #[test]
    fn decide_tier_grow_resets_shrink_idle_ticks() {
        // M5 : accumulate an idle streak, then a sustained-high tick fires grow
        // (grow_sustained=1) — the grow branch returns early (skipping the
        // shrink `else` reset), so it must reset shrink_idle_ticks itself.
        let cfg = adaptive_cfg(1, 30, 0);
        let mut state = TierAdaptiveState::default();
        for _ in 0..3 {
            PoolAdaptiveController::decide_tier(&mut state, 10, 0, 64, 0, false, &cfg);
        }
        assert_eq!(state.shrink_idle_ticks, 3, "idle streak accumulated");
        let (_, a) = PoolAdaptiveController::decide_tier(&mut state, 10, 10, 64, 0, false, &cfg);
        assert!(
            matches!(a, TierAction::Grow(_)),
            "sustained-high (grow_sustained=1) fires grow"
        );
        assert_eq!(
            state.shrink_idle_ticks, 0,
            "grow resets the sustained-low counter"
        );
    }

    #[test]
    fn reset_window_clears_samples_and_index() {
        let mut state = TierAdaptiveState {
            high_water_window: [5; HW_WINDOW],
            window_idx: 7,
            ..Default::default()
        };
        state.reset_window();
        assert!(state.high_water_window.iter().all(|&v| v == 0));
        assert_eq!(state.window_idx, 0);
    }

    #[test]
    fn tick_inner_publishes_observability_during_debounce() {
        // M2 + M4 : even when the resize ACTION is debounced, the window is
        // sampled and BOTH gauges (high_water + current_slots) are published.
        let pool = mk_pool(8, 64, 2, 8);
        let mut core = mk_core();
        let stats = IoStats::default();
        let mut c = PoolAdaptiveController::new(
            pool.tier_count() as usize,
            false,
            adaptive_cfg(2, 30, 1_000_000_000), // 1 s debounce
        );
        let held: Vec<_> = (0..5)
            .map(|_| pool.try_checkout(32).expect("checkout small"))
            .collect();
        // now=1 ms : last_resize_ns=0 ⇒ 1e6 < 1e9 ⇒ ACTION debounced.
        c.tick_inner(&pool, &mut core, &stats, 1_000_000, 81);
        assert_eq!(
            pool.tier_current_slots(0),
            8,
            "no resize fired (action debounced)"
        );
        assert_eq!(stats.pool_shrink_events.load(Ordering::Relaxed), 0);
        // …but observability was still published.
        assert_eq!(
            stats.pool_tier_high_water_mark[0].load(Ordering::Relaxed),
            5,
            "high-water published despite debounce"
        );
        assert_eq!(
            stats.pool_tier_current_slots[0].load(Ordering::Relaxed),
            8,
            "current_slots gauge published despite debounce"
        );
        drop(held);
    }

    // ── E-review fix-batch behaviors ────────────────────────────────────

    #[test]
    fn decide_tier_pressure_suppresses_grow_and_shrinks_at_high_util() {
        // E-M1 : memory pressure must NOT grow even at 100 % utilisation — it
        // sheds via shrink. used=4 of cap=4 (pct=100, would grow without
        // pressure) ; pressure_hi=true ⇒ grow suppressed, aggressive shrink.
        let cfg = adaptive_cfg(2, 30, 0);
        let mut state = TierAdaptiveState::default();
        let (_, a) = PoolAdaptiveController::decide_tier(&mut state, 4, 4, 64, 0, true, &cfg);
        assert_eq!(
            a,
            TierAction::Shrink(3),
            "pressure suppresses grow + forces shrink at 100% util"
        );
    }

    #[test]
    fn decide_tier_no_pressure_grows_at_high_util() {
        // Sister of the above : same high-util inputs, pressure_hi=false ⇒ grows
        // (confirms the guard keys on pressure, not on utilisation).
        let cfg = adaptive_cfg(1, 30, 0); // grow_sustained=1 → grow on first tick
        let mut state = TierAdaptiveState::default();
        let (_, a) = PoolAdaptiveController::decide_tier(&mut state, 4, 4, 64, 0, false, &cfg);
        assert_eq!(a, TierAction::Grow(6), "no pressure → grows at high util");
    }

    #[test]
    fn tick_inner_one_resize_per_tick_skips_later_tier() {
        // E-M2 : the early `return` after tier 0's resize skips tier 1 the same
        // tick. Both tiers idle ⇒ tier 0 (idx 0) shrinks on tick 2 + returns,
        // leaving tier 1 untouched that tick.
        let pool = mk_pool(8, 64, 8, 64);
        let mut core = mk_core();
        let stats = IoStats::default();
        let mut c =
            PoolAdaptiveController::new(pool.tier_count() as usize, false, adaptive_cfg(2, 2, 0));
        c.tick_inner(&pool, &mut core, &stats, 1_000, 0);
        c.tick_inner(&pool, &mut core, &stats, 2_000, 0);
        assert!(pool.tier_current_slots(0) < 8, "tier 0 shrank");
        assert_eq!(
            pool.tier_current_slots(1),
            8,
            "tier 1 NOT resized the same tick (one resize per tick)"
        );
    }

    #[test]
    fn tick_inner_shrink_wouldblock_retry_preserves_state() {
        // E-M3 : a pressure shrink whose retiring slots are still leased returns
        // WouldBlock — the controller leaves the cap unchanged, bumps the retry
        // counter, and does NOT arm the debounce ; the next tick re-fires.
        let pool = mk_pool(8, 64, 2, 8);
        let mut core = mk_core();
        let stats = IoStats::default();
        let mut c =
            PoolAdaptiveController::new(pool.tier_count() as usize, false, adaptive_cfg(2, 30, 0));
        // Hold every slot in BOTH tiers ⇒ the retiring tail of each is leased.
        let h0: Vec<_> = (0..8)
            .map(|_| pool.try_checkout(32).expect("tier 0"))
            .collect();
        let h1: Vec<_> = (0..2)
            .map(|_| pool.try_checkout(512).expect("tier 1"))
            .collect();
        // psi 99 ⇒ pressure shrink in 1 tick ; both tiers WouldBlock.
        c.tick_inner(&pool, &mut core, &stats, 1_000, 99);
        assert_eq!(
            pool.tier_current_slots(0),
            8,
            "tier 0 cap unchanged on WouldBlock"
        );
        assert_eq!(
            pool.tier_current_slots(1),
            2,
            "tier 1 cap unchanged on WouldBlock"
        );
        assert!(
            stats.pool_shrink_wouldblock_retries.load(Ordering::Relaxed) >= 1,
            "WouldBlock retry counter bumped"
        );
        // Release → a subsequent pressure tick now succeeds.
        drop(h0);
        drop(h1);
        c.tick_inner(&pool, &mut core, &stats, 2_000, 99);
        assert!(
            pool.tier_current_slots(0) < 8 || pool.tier_current_slots(1) < 2,
            "shrink succeeds after the retiring leases are released"
        );
    }

    #[test]
    fn tick_inner_reset_window_no_immediate_reverse_resize_after_grow() {
        // E-M4 : after a grow, the window is reset + shrink_idle_ticks zeroed, so
        // the very next tick does NOT immediately shrink back from stale
        // pre-grow samples (anti-oscillation).
        let pool = mk_pool(4, 64, 2, 8);
        let mut core = mk_core();
        let stats = IoStats::default();
        let mut c =
            PoolAdaptiveController::new(pool.tier_count() as usize, false, adaptive_cfg(2, 2, 0));
        let held: Vec<_> = (0..4)
            .map(|_| pool.try_checkout(32).expect("checkout"))
            .collect();
        c.tick_inner(&pool, &mut core, &stats, 1_000, 0);
        c.tick_inner(&pool, &mut core, &stats, 2_000, 0);
        assert_eq!(pool.tier_current_slots(0), 6, "tier 0 grew 4 → 6");
        drop(held); // utilisation drops to 0
                    // Immediately post-grow : window reset + idle counter 0 ⇒ one low tick
                    // is not yet a sustained-low shrink.
        c.tick_inner(&pool, &mut core, &stats, 3_000, 0);
        assert_eq!(
            pool.tier_current_slots(0),
            6,
            "no immediate reverse shrink right after grow (window reset)"
        );
    }

    /// §172.12.3.4 (chunk C) — controller-level cross-thread shrink stress.
    ///
    /// The §172.12.3.2 `shrink_races_cross_thread_release_no_uaf` test
    /// (pool.rs) validates the POOL primitive : `shrink_tier` blocks on
    /// `all_retiring_released` while a `release_shard_ref` runs on another
    /// thread. This test validates the CONTROLLER's consumption of that
    /// primitive — that `tick_inner`'s `Err(WouldBlock) => {}` retry arm (which
    /// leaves the cap unchanged, does NOT arm the debounce, and re-fires next
    /// tick) drives a pressure shrink to completion under the REAL production
    /// interleaving : the controller on the shard thread, `release_shard_ref`
    /// on a handler thread.
    ///
    /// The WouldBlock arm is exercised DETERMINISTICALLY : the leases are held
    /// on this thread for the first tick (so the retiring slots are guaranteed
    /// leased), then moved to the releaser. `loom` is N/A — the free queue is a
    /// `crossbeam` `ArrayQueue` on `std` atomics, outside loom's model (loom
    /// lives on `PoolFreeStack`) ; this is the strongest applicable check
    /// (std-thread stress), sister-shape with the §172.12.3.2 pool stress test.
    #[test]
    fn controller_drives_shrink_under_cross_thread_release() {
        let pool = std::sync::Arc::new(mk_pool(8, 8, 2, 8));
        let mut core = mk_core();
        let stats = IoStats::default();
        // shrink_sustained = 1 + min_interval = 0 : pressure shrinks fire every
        // tick with no debounce, so the retry loop is bounded only by the
        // releaser's progress.
        let mut c =
            PoolAdaptiveController::new(pool.tier_count() as usize, false, adaptive_cfg(2, 1, 0));
        // Check out + commit all 8 tier-0 slots → the retiring tail [6..8) of a
        // shrink-to-6 is leased. Held on THIS thread for the first tick.
        let leases: Vec<_> = (0..8)
            .map(|_| pool.try_checkout(32).expect("checkout tier 0").commit(16))
            .collect();

        // First tick (leases held here) : tier 0's pressure shrink hits
        // WouldBlock deterministically (retiring slots 6,7 leased). The cap is
        // unchanged and the WouldBlock retry counter is bumped.
        c.tick_inner(&pool, &mut core, &stats, 1_000, 99);
        assert_eq!(
            pool.tier_current_slots(0),
            8,
            "tier 0 cap unchanged — retiring slots still leased (WouldBlock)"
        );
        // `>= 1` is intentional (NOT lax) : tier 0 WouldBlocks on this first
        // tick, and whether a later tick also WouldBlocks before convergence
        // depends on the releaser's interleaving — so the exact count is not
        // determinate. The meaningful claim is "the arm fired at least once".
        assert!(
            stats.pool_shrink_wouldblock_retries.load(Ordering::Relaxed) >= 1,
            "controller exercised the WouldBlock retry arm"
        );

        // Hand the leases to a releaser thread (cross-thread release_shard_ref).
        let pool_releaser = std::sync::Arc::clone(&pool);
        let releaser = std::thread::spawn(move || {
            for lease in leases {
                let _ = pool_releaser.release_shard_ref(lease);
            }
        });

        // Shard thread : re-fire the controller until the retiring slots are
        // released and the shrink completes (8 → 6, factor 25 %).
        let mut now = 2_000u64;
        let mut attempts = 0u32;
        loop {
            c.tick_inner(&pool, &mut core, &stats, now, 99);
            now += 1;
            if pool.tier_current_slots(0) < 8 {
                break;
            }
            attempts += 1;
            assert!(attempts < 10_000_000, "controller shrink never converged");
            std::thread::yield_now();
        }
        releaser.join().expect("releaser thread");
        assert_eq!(
            pool.tier_current_slots(0),
            6,
            "controller drove the shrink 8 → 6 to completion once leases released"
        );
        // A surviving slot stays usable after the shrink : with all 8 leases
        // released + the cap at 6, a checkout is DETERMINISTICALLY available
        // (6 free slots ; the current_slots gate drains only the 2 retired
        // ones), so `expect` — not a soft `if let Ok` that would silently skip
        // the usability proof if a checkout-gate regression rejected every
        // slot. Write + read-back the committed len (sister-shape with the
        // §172.12.3.2 `shrink_races_cross_thread_release_no_uaf` survivor check)
        // to confirm no corruption from the re-register / MADV_FREE of the
        // retired range.
        let r = pool
            .try_checkout(32)
            .expect("survivor checkout must succeed after shrink (6 free slots)");
        let lease = r.commit(5);
        let guard = pool.try_read(lease).expect("read survivor slot");
        assert_eq!(
            guard.as_ref().len(),
            5,
            "committed len round-trips on a survivor slot after the shrink"
        );
    }
}
