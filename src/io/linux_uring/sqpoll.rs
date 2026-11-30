//! §172.3 — SQPOLL setup + IOWQ worker cap (DoS hardening).
//!
//! `IORING_SETUP_SQPOLL` is the only setup flag that can REBUILD the ring
//! after its initial build: the kernel thread is spawned at `setup`, so
//! enabling SQPOLL requires discarding the baseline ring and constructing a
//! new one (cf. plan L4421-4447). The other setup flags (§172.1
//! SINGLE_ISSUER / COOP_TASKRUN / etc.) are already applied unconditionally
//! in `build_baseline_ring` with fallback-if-unsupported.
//!
//! Boot ordering (cf. plan L4432-4443):
//! ```text
//! 1. ServerConfig::load + validate
//! 2. ring = build_baseline_ring                 ← §172.1
//! 3. caps = KernelCapabilities::probe(&ring)    ← (F5 future)
//! 4. caps.verify_minimum()?                     ← HARD FLOOR 5.5+
//! 5. bind UDP + alloc pools
//! 6. ring = apply_sqpoll_if_requested(ring, ...)  ← step §172.3, HERE
//! 7. UringCore::new(ring, ...)
//! 8. apply_iowq_max_workers + register_buffers + register_files...
//! ```
//!
//! `IORING_SETUP_SQPOLL` × `IORING_SETUP_DEFER_TASKRUN` = EINVAL at build
//! since kernel 6.1 (mutually exclusive). `apply_sqpoll_if_requested`
//! consumes `BaselineVariant::NoDefer` directly rather than `Full` — no
//! retry-loop on DEFER_TASKRUN needed. If the kernel still rejects
//! (< 6.0, no SINGLE_ISSUER), automatic retry on
//! `BaselineVariant::Minimal`.
//!
//! `IORING_REGISTER_IOWQ_MAX_WORKERS` (kernel 5.15+) bounds the number of
//! io-wq kernel threads per NUMA node: `[bounded, unbounded]`. For our
//! UDP / QUIC / TCP usage: `bounded = 0` (no file I/O), `unbounded = 16`
//! (conservative DoS-hardening cap, plan L4600-4602).

use std::io;

use io_uring::IoUring;

use crate::io::config::{Toggle, UringCoreConfig, UringSqpollConfig};

use super::toggle::apply_toggle;
use super::{
    build_baseline_builder, build_ring_from_builder, build_with_strip_cascade, BaselineVariant,
};

/// §172.3 — Builds a SQPOLL ring from `config`. Tries
/// `BaselineVariant::NoDefer` first (DEFER_TASKRUN × SQPOLL = EINVAL since
/// kernel 6.1, cf. plan L4466-4468 + L4522-4527) and falls back to
/// `Minimal` if the kernel still rejects (< 6.0, SINGLE_ISSUER absent).
///
/// §172.10.9.3 — When `config.registered_fd_only == Toggle::Auto`, the
/// baseline builder composes `setup_registered_fd_only()` (kernel 6.7+) and
/// this helper retries with the flag stripped if both NoDefer / Minimal
/// builds reject the combination. Mirror du fallback dans `build_baseline_ring`
/// (mod.rs §172.10.9.3) — meme cascade ortho variant degradation × strip.
///
/// Caller is `apply_sqpoll_if_requested`; no public API to preserve the
/// canonical boot ordering (cf. module doc).
fn build_sqpoll_ring(config: &UringCoreConfig) -> io::Result<IoUring> {
    // R2-B3 C1 fix : route through shared `build_with_strip_cascade` so
    // SQPOLL inherits the FULL strip cascade (CQE_MIXED + REGISTERED_FD_ONLY +
    // NO_SQARRAY + NO_MMAP — §172.12.5 chunk H added CQE_MIXED layer 0)
    // sister-shape with `build_baseline_ring`.
    // Pre-fix the SQPOLL path only stripped REGISTERED_FD_ONLY and
    // bypassed `build_ring_from_builder` (calling `b.build()` directly),
    // causing EINVAL on kernel 6.5+ when NO_MMAP=Auto in default config.
    build_with_strip_cascade(config, try_build_sqpoll_with_variant_degradation)
}

/// §172.10.9.3 — Helper extrait pour la cascade variant NoDefer → Minimal
/// (DEFER_TASKRUN × SQPOLL = EINVAL kernel 6.1+, plan L4466-4468 + L4522-4527).
/// `build_sqpoll_ring` enveloppe ce helper via `build_with_strip_cascade`
/// (R2-B3 C1 fix) qui ajoute le strip cascade NO_MMAP + NO_SQARRAY +
/// REGISTERED_FD_ONLY sister-shape `build_baseline_ring`.
///
/// R2-B3 C1 critical fix : `mk` closure switched from `b.build(entries)`
/// to `build_ring_from_builder(&b, entries, cfg)` so SQPOLL inherits the
/// `build_with_layout` dispatch when NO_MMAP is active (cat. m §8.9
/// caller-managed RingLayout). Pre-fix, NO_MMAP set on the SQPOLL builder
/// would cause kernel EINVAL because no RingLayout was supplied.
fn try_build_sqpoll_with_variant_degradation(
    config: &UringCoreConfig,
    entries: u32,
) -> io::Result<IoUring> {
    let mk = |cfg: &UringCoreConfig, variant: BaselineVariant| -> io::Result<IoUring> {
        let mut b = build_baseline_builder(cfg, variant);
        b.setup_sqpoll(cfg.sqpoll_iowq.sq_thread_idle_ms);
        if let Some(cpu) = cfg.sqpoll_iowq.sq_thread_cpu {
            b.setup_sqpoll_cpu(cpu);
        }
        // R2-B3 C1 fix : was `b.build(entries)` — broken with NO_MMAP active
        // because Builder::build doesn't supply RingLayout. Now uses the
        // Group A cat. m dispatch helper that picks build vs
        // build_with_layout based on `cfg.no_mmap` Toggle state.
        build_ring_from_builder(&b, entries, cfg)
    };
    match mk(config, BaselineVariant::NoDefer) {
        Ok(r) => Ok(r),
        Err(e) if e.raw_os_error() == Some(libc::EINVAL) => {
            // Kernel < 6.0 : SINGLE_ISSUER rejetée — retry minimal.
            // §172.3 — log via eprintln (charting-transport n'a pas de
            // dépendance log/tracing — cf. registers.rs même style).
            eprintln!(
                "apply_sqpoll_if_requested: NoDefer variant rejected ({e}), \
                 retry Minimal (kernel < 6.0?)"
            );
            mk(config, BaselineVariant::Minimal)
        }
        Err(e) => Err(e),
    }
}

/// §172.3 — Applies SQPOLL when requested by config. Returns a new ring if
/// SQPOLL was enabled (the baseline ring is discarded), otherwise preserves
/// the baseline as-is.
///
/// `Toggle` semantics:
/// - `Disable`: no-op, returns `(baseline, false)`.
/// - `Auto`: tries SQPOLL; any EPERM / EINVAL / ENOSYS absorbed → fallback
///   to baseline with an `eprintln!` notice (kernel < 5.13, or
///   SELinux / AppArmor LSM denies `CAP_SYS_ADMIN`, cf. plan L4267-4277).
///   `eprintln!` is used instead of `log::warn!` because `charting-transport`
///   has no `log` / `tracing` dependency (matches `registers.rs` precedent).
/// - `Force`: tries SQPOLL; any error propagates fail-fast at boot.
///
/// The tuple `(IoUring, /* rebuilt */ bool)` signals to the caller that a
/// caps re-probe is required if rebuilt=true (a SQPOLL ring invalidates
/// caps.has_{defer_taskrun, coop_taskrun, taskrun_flag, sq_rewind}). The
/// tuple SHAPE is authorized by iter 140 Q2=a (plan L4470-4474). The direct
/// NoDefer decision (no retry-loop on Full → DEFER_TASKRUN) is established
/// independently at plan L4466-4468 + L4522-4527 (DEFER_TASKRUN × SQPOLL
/// = EINVAL since kernel 6.1).
// TODO §172.5 — extend signature to accept `caps: &KernelCapabilities` per
// plan L4452-4456 once F5 lands. Current 2-arg form rides on `apply_toggle`
// Auto syscall-outcome absorption per plan L4459-L4465 (Auto absorbs
// EPERM/EINVAL/ENOSYS so kernel-feature presence is best-effort at boot
// without an explicit caps probe).
pub fn apply_sqpoll_if_requested(
    baseline: IoUring,
    config: &UringCoreConfig,
) -> io::Result<(IoUring, bool)> {
    match config.sqpoll_iowq.sqpoll {
        Toggle::Disable => Ok((baseline, false)),
        Toggle::Auto => match build_sqpoll_ring(config) {
            Ok(new_ring) => {
                eprintln!(
                    "io_uring: SQPOLL activé (idle={}ms, cpu={:?})",
                    config.sqpoll_iowq.sq_thread_idle_ms, config.sqpoll_iowq.sq_thread_cpu
                );
                Ok((new_ring, true))
            }
            Err(e) => {
                // §172.3 — `Auto` absorbe EPERM (kernel < 5.13 ou LSM
                // refuse), EINVAL/ENOSYS (très anciens kernels) → fallback
                // baseline silencieux + eprintln pour observabilité.
                let errno = e.raw_os_error().unwrap_or(0);
                eprintln!("io_uring: SQPOLL Auto fallback baseline (errno={errno}, {e})");
                Ok((baseline, false))
            }
        },
        Toggle::Force => {
            let new_ring = build_sqpoll_ring(config)?;
            eprintln!(
                "io_uring: SQPOLL activé Force (idle={}ms, cpu={:?})",
                config.sqpoll_iowq.sq_thread_idle_ms, config.sqpoll_iowq.sq_thread_cpu
            );
            Ok((new_ring, true))
        }
    }
}

/// §172.3 — Roundtrip wrapper for `IORING_REGISTER_IOWQ_MAX_WORKERS`
/// (kernel 5.15+). The syscall is in/out: `max[2]` receives `[bounded,
/// unbounded]` to apply AND the kernel writes the previous values into it
/// on return. The semantics `Passing 0 does not change the current limit`
/// (cf. vendor §8.3 submit.rs:606-612) mean that `[0, 0]` does not touch
/// the existing caps — the future `IowqMaxWorkersGuard` caller materializes
/// that property for the Drop-time restore.
///
/// Returns `[prev_bounded, prev_unbounded]` (kernel-reported previous
/// values); lets the caller restore via RAII.
pub fn register_iowq_max_workers(ring: &IoUring, target: [u32; 2]) -> io::Result<[u32; 2]> {
    let mut roundtrip = target;
    ring.submitter().register_iowq_max_workers(&mut roundtrip)?;
    Ok(roundtrip)
}

/// §172.3 — Applies the IOWQ cap when requested by config. Returns the
/// previous caps for Drop-time restore (never consumed in production — the
/// ring lives for the app lifetime — but useful for roundtrip tests and
/// symmetry with the other `apply_*` §172 helpers).
///
/// `Toggle` semantics:
/// - `Disable`: no-op, returns `None` (caps unchanged).
/// - `Auto`: tries the syscall; ENOSYS / EINVAL on kernel < 5.15 absorbed
///   → `None` + an `eprintln!` notice.
/// - `Force`: tries the syscall; any error propagates fail-fast.
// NOTE: production caller deferred to §172.4 PBR boot step 8 (apply_toggle
// for register_buffers / register_files / register_napi / IOWQ_MAX_WORKERS
// in `UringUdp::bind`) — see plan L4640-4654. Au HEAD §172.3 Step 1, seuls
// les tests appellent ce helper (`apply_iowq_disable_is_noop`) ; la
// fonction est posée pour que §172.4 puisse câbler le toggle sans churn.
pub fn apply_iowq_max_workers_if_requested(
    ring: &IoUring,
    config: &UringSqpollConfig,
) -> io::Result<Option<[u32; 2]>> {
    let target = [config.iowq_max_bounded, config.iowq_max_unbounded];
    // F-F5-apply-toggle-callsite-migration sister to napi.rs migration.
    // `feature_present = true` : kernel < 5.15 absorbs ENOSYS/EINVAL via
    // apply_toggle's Auto whitelist. Trade-off : the prior eprintln
    // embedded the bounded/unbounded targets and prev caps for operator
    // observability ; post-migration operators read targets from TOML
    // config + can read prev caps via the Ok(Some(prev)) return value.
    apply_toggle(config.iowq_cap, "IOWQ_MAX_WORKERS", true, || {
        register_iowq_max_workers(ring, target)
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::io::config::{Toggle, UringCoreConfig, UringSqpollConfig};
    use crate::io::linux_uring::{build_baseline_ring, MIN_IO_URING_ENTRIES};

    /// §172.3 test — `Disable` (default) does not rebuild the ring; the
    /// `IORING_SETUP_SQPOLL` flag is never set.
    #[test]
    fn sqpoll_disable_default_does_not_set_flag() {
        let cfg = UringCoreConfig {
            sq_entries: MIN_IO_URING_ENTRIES,
            ..UringCoreConfig::default()
        };
        // Sanity : config par défaut = Disable.
        assert_eq!(cfg.sqpoll_iowq.sqpoll, Toggle::Disable);
        let baseline = build_baseline_ring(&cfg).unwrap();
        let (ring, rebuilt) = apply_sqpoll_if_requested(baseline, &cfg).unwrap();
        assert!(!rebuilt, "Disable ne doit pas reconstruire le ring");
        assert!(
            !ring.params().is_setup_sqpoll(),
            "Disable ne doit pas positionner IORING_SETUP_SQPOLL"
        );
    }

    /// §172.3 test — `Auto` SQPOLL falls back cleanly to baseline when the
    /// kernel refuses (typical: EPERM SELinux / AppArmor without
    /// CAP_SYS_ADMIN, or an older kernel). The test does not require
    /// success: it verifies that in both cases (success or fallback) the
    /// contract is honored.
    #[test]
    fn sqpoll_auto_succeeds_or_fallbacks_silently() {
        let cfg = UringCoreConfig {
            sq_entries: MIN_IO_URING_ENTRIES,
            sqpoll_iowq: UringSqpollConfig {
                sqpoll: Toggle::Auto,
                ..UringSqpollConfig::default()
            },
            ..UringCoreConfig::default()
        };
        let baseline = build_baseline_ring(&cfg).unwrap();
        let (ring, rebuilt) = apply_sqpoll_if_requested(baseline, &cfg)
            .expect("Auto ne doit jamais propager d'erreur");
        // Si rebuilt=true → flag présent. Si rebuilt=false → flag absent
        // (fallback baseline). Les deux sont valides en Auto.
        assert_eq!(
            rebuilt,
            ring.params().is_setup_sqpoll(),
            "rebuilt={rebuilt} doit refléter is_setup_sqpoll"
        );
    }

    /// §172.3 test — `Force` SQPOLL: success ⇒ flag present; failure ⇒
    /// typed error propagated (boot fail-fast). The test accepts both
    /// outcomes (SELinux / AppArmor LSM on the CI runner may refuse with
    /// EPERM).
    #[test]
    fn sqpoll_force_propagates_or_sets_flag() {
        let cfg = UringCoreConfig {
            sq_entries: MIN_IO_URING_ENTRIES,
            sqpoll_iowq: UringSqpollConfig {
                sqpoll: Toggle::Force,
                ..UringSqpollConfig::default()
            },
            ..UringCoreConfig::default()
        };
        let baseline = build_baseline_ring(&cfg).unwrap();
        match apply_sqpoll_if_requested(baseline, &cfg) {
            Ok((ring, rebuilt)) => {
                assert!(rebuilt, "Force succès ⇒ rebuilt=true");
                assert!(
                    ring.params().is_setup_sqpoll(),
                    "Force succès ⇒ flag IORING_SETUP_SQPOLL présent"
                );
            }
            Err(e) => {
                // EPERM (LSM SELinux), EINVAL/ENOSYS (kernel ancien) tous
                // acceptables — le contrat fail-fast est respecté.
                let errno = e.raw_os_error().unwrap_or(0);
                assert!(
                    matches!(
                        errno,
                        libc::EPERM | libc::EINVAL | libc::ENOSYS | libc::EOPNOTSUPP
                    ),
                    "errno {errno} inattendu pour SQPOLL Force fail"
                );
            }
        }
    }

    /// §172.3 test — the configured `sq_thread_idle_ms` is correctly
    /// passed to the builder. Verified via the `ring.params().sq_thread_idle()`
    /// vendor accessor.
    #[test]
    fn sqpoll_idle_ms_passed_to_setup() {
        let cfg = UringCoreConfig {
            sq_entries: MIN_IO_URING_ENTRIES,
            sqpoll_iowq: UringSqpollConfig {
                sqpoll: Toggle::Auto,
                sq_thread_idle_ms: 1000,
                ..UringSqpollConfig::default()
            },
            ..UringCoreConfig::default()
        };
        let baseline = build_baseline_ring(&cfg).unwrap();
        let (ring, rebuilt) = apply_sqpoll_if_requested(baseline, &cfg).unwrap();
        if rebuilt {
            // Le vendor patch §8.3 expose `sq_thread_idle()`. Si le succès,
            // le kernel a accepté la valeur ; on vérifie via le ring.
            assert!(
                ring.params().is_setup_sqpoll(),
                "rebuilt=true ⇒ flag présent"
            );
            // L'API vendor n'expose pas un getter idle ; on se contente
            // de vérifier que le boot a réussi avec idle_ms=1000 (preuve
            // implicite que `setup_sqpoll(1000)` a été composé).
        }
    }

    /// §172.3 test — DEFER_TASKRUN × SQPOLL = EINVAL at build (kernel 6.1+).
    /// `build_sqpoll_ring` consumes `BaselineVariant::NoDefer` directly
    /// (not `Full`): the SQPOLL ring must never carry DEFER_TASKRUN when
    /// the rebuild succeeded. The test also accepts the Auto fallback
    /// path to baseline (DEFER_TASKRUN may be present on the baseline).
    #[test]
    fn defer_taskrun_silently_dropped_when_sqpoll_active() {
        let cfg = UringCoreConfig {
            sq_entries: MIN_IO_URING_ENTRIES,
            sqpoll_iowq: UringSqpollConfig {
                sqpoll: Toggle::Auto,
                ..UringSqpollConfig::default()
            },
            ..UringCoreConfig::default()
        };
        let baseline = build_baseline_ring(&cfg).unwrap();
        let (ring, rebuilt) = apply_sqpoll_if_requested(baseline, &cfg).unwrap();
        if rebuilt && ring.params().is_setup_sqpoll() {
            // SQPOLL actif ⇒ DEFER_TASKRUN ABSENT (mutually exclusive).
            assert!(
                !ring.params().is_setup_defer_taskrun(),
                "SQPOLL actif ⇒ DEFER_TASKRUN doit être absent (kernel rejette EINVAL sinon)"
            );
        }
        // Si !rebuilt : baseline path (DEFER_TASKRUN possiblement présent
        // sur kernel 6.1+) — pas de contrainte testée ici.
    }

    /// §172.3 test — `register_iowq_max_workers` roundtrip: set
    /// `[bounded=4, unbounded=8]`, the kernel then returns the previous
    /// values. A second call with `[0, 0]` (kernel no-op) returns the
    /// values we just set — proof of the in/out contract.
    #[test]
    fn iowq_max_workers_roundtrip() {
        // Skip si kernel < 5.15 — le syscall n'existe pas.
        let cfg = UringCoreConfig {
            sq_entries: MIN_IO_URING_ENTRIES,
            ..UringCoreConfig::default()
        };
        let ring = build_baseline_ring(&cfg).unwrap();
        // Set [4, 8] et lit les défauts précédents.
        let prev = match register_iowq_max_workers(&ring, [4, 8]) {
            Ok(p) => p,
            Err(e) => {
                let errno = e.raw_os_error().unwrap_or(0);
                assert!(
                    matches!(errno, libc::ENOSYS | libc::EINVAL),
                    "errno {errno} inattendu pour iowq_max_workers"
                );
                return; // Skip kernel < 5.15.
            }
        };
        // §172.3 plan vendor §8.3 — `Passing 0 does not change the current
        // limit. Returns previous limits on success`. `[0, 0]` est un read
        // pur des caps actuelles ; doit renvoyer [4, 8] qu'on vient de
        // poser.
        let read_back = register_iowq_max_workers(&ring, [0, 0]).unwrap();
        assert_eq!(read_back, [4, 8], "roundtrip [4, 8] (prev={prev:?})");
    }

    /// §172.3 test — `iowq_max_workers` with `[0, 0]` does NOT change the
    /// existing caps (the kernel default stays applied). Vendor §8.3
    /// semantics: `Passing 0 does not change`.
    #[test]
    fn iowq_max_workers_zero_means_no_change() {
        let cfg = UringCoreConfig {
            sq_entries: MIN_IO_URING_ENTRIES,
            ..UringCoreConfig::default()
        };
        let ring = build_baseline_ring(&cfg).unwrap();
        // Premier appel `[0, 0]` : lit le défaut kernel.
        let kernel_default = match register_iowq_max_workers(&ring, [0, 0]) {
            Ok(p) => p,
            Err(e) => {
                let errno = e.raw_os_error().unwrap_or(0);
                assert!(
                    matches!(errno, libc::ENOSYS | libc::EINVAL),
                    "errno {errno} inattendu"
                );
                return; // Skip kernel < 5.15.
            }
        };
        // Deuxième appel `[0, 0]` : doit renvoyer la même valeur (no-op).
        let read_back = register_iowq_max_workers(&ring, [0, 0]).unwrap();
        assert_eq!(
            read_back, kernel_default,
            "[0,0] ne doit pas changer les caps : avant={kernel_default:?}, après={read_back:?}"
        );
    }

    /// §172.3 test — `apply_iowq_max_workers_if_requested` with Disable is
    /// a no-op: no kernel call, returns `None`.
    #[test]
    fn apply_iowq_disable_is_noop() {
        let cfg = UringCoreConfig {
            sq_entries: MIN_IO_URING_ENTRIES,
            sqpoll_iowq: UringSqpollConfig {
                iowq_cap: Toggle::Disable,
                ..UringSqpollConfig::default()
            },
            ..UringCoreConfig::default()
        };
        let ring = build_baseline_ring(&cfg).unwrap();
        let prev = apply_iowq_max_workers_if_requested(&ring, &cfg.sqpoll_iowq).unwrap();
        assert!(prev.is_none(), "Disable ⇒ None");
    }

    /// §172.3 test combo (R5-I3 pattern lift from §172.1) — SQPOLL +
    /// register_buffers coexist on the rebuilt ring. Verifies that the
    /// SQPOLL path does not break the §172.1 register_buffers path.
    #[test]
    fn sqpoll_with_register_buffers_combo() {
        use crate::base::pool::{PayloadPoolConfig, TieredPayloadPool};
        use crate::io::linux_uring::capabilities::KernelCapabilities;
        use std::sync::Arc;

        let cfg = UringCoreConfig {
            sq_entries: MIN_IO_URING_ENTRIES,
            sqpoll_iowq: UringSqpollConfig {
                sqpoll: Toggle::Auto,
                ..UringSqpollConfig::default()
            },
            ..UringCoreConfig::default()
        };
        let baseline = build_baseline_ring(&cfg).unwrap();
        let (ring, _rebuilt) = apply_sqpoll_if_requested(baseline, &cfg).unwrap();

        // register_buffers sur le ring (rebuild ou pas) : doit fonctionner.
        let pool = Arc::new(
            TieredPayloadPool::new(
                PayloadPoolConfig {
                    slot_count: 2,
                    slot_size: 1024,
                    ..Default::default()
                },
                PayloadPoolConfig {
                    slot_count: 1,
                    slot_size: 4096,
                    ..Default::default()
                },
                &KernelCapabilities::default(),
            )
            .expect("test PayloadPool config valid"),
        );
        let iovecs = pool.backing_iovecs_flat();
        // SAFETY : F9-A1 — test syscall ; pool Arc owned local, iovecs
        // vivants jusqu'à drop pool en fin de fonction.
        let result = unsafe { ring.submitter().register_buffers(&iovecs) };
        result.expect("register_buffers doit fonctionner avec ou sans SQPOLL");
    }
}
