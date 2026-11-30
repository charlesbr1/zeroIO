//! `F-§172.11.4-incoming-cpu-bind-runtime-recheck` — periodic
//! `setsockopt(SO_INCOMING_CPU)` rebind probe for shards whose boot-time
//! bind failed.
//!
//! # Why
//! The boot-time `setsockopt(SO_INCOMING_CPU)` (invoked by `bind_preinited`
//! Stage 1) may fail in three classes :
//! - Kernel rejects the option (`ENOPROTOOPT` / `EOPNOTSUPP` / `EINVAL`)
//!   on very old kernels (pre-4.5, where SO_INCOMING_CPU is upstream).
//! - `sched_getcpu(2)` returns -1 (VDSO unavailable on extremely old
//!   kernels — sister-shape with the silent fallback documented in
//!   `enable_optional_incoming_cpu`).
//! - Cold-boot ordering race : the shard thread is not yet migrated to its
//!   pinned CPU when the setsockopt runs (rare ; resolves on retry).
//!
//! In the first two classes, the probe continues to fail at runtime
//! (persistent kernel-side condition) — operators should switch
//! `incoming_cpu_bind` to `Toggle::Disable` to avoid the periodic no-op
//! cost. In the third class, the first retry succeeds and
//! `IoStats.incoming_cpu_bind_active` flips 0 → 1, triggering the
//! `SustainedTransition::Recovery` path in the
//! `IncomingCpuBindMissingShards` predicate state machine (in
//! `charting-server`).
//!
//! # SOTA industrial
//! The "1 Hz retry kernel-side resurrection" pattern is canonical for
//! shard cold-tick driver design : see also `maybe_resurrect_errqueue`
//! (§172.10.4) and `kpatch_tick` (§172.12.4). Each driver guards a single
//! kernel-side state with a short-circuit gate (already-good fast path),
//! a rate-limit gate (cold-tick cadence), and the firing action (single
//! kernel call). Idle-cost dominates by design : ~3 cycles per
//! invocation when the gate elides.
//!
//! # Threading model
//! Single-shard owner — invoked from `UringUdpBound::cold_tick_1hz`
//! (sister of `kpatch_tick`, `maybe_resurrect_errqueue`,
//! `maybe_collapse_thp`) via free-function pattern (split-borrow
//! discipline ; `&mut UringUdp` projected from
//! `self.pin_get_inner_mut()`). No cross-thread access ; the 2 observability
//! counters (`IoStats.incoming_cpu_bind_rebind_attempts` +
//! `incoming_cpu_bind_rebind_successes`) are AtomicU64 Relaxed for
//! single-writer + multi-reader (monitoring side-channel scrape).
//!
//! # Cold-path cost
//! Idle path (any of 3 short-circuit gates hit) : ~5 cycles total
//! (3 branch predictions, near-perfect taken when already bound).
//! Firing path : ~1 syscall (`setsockopt(2)`) + optionally 1 VDSO
//! `sched_getcpu()` if `explicit_cpu == None`. Rate-limited via
//! `UringUdp.incoming_cpu_rebind_interval_ns` (default 60 s) →
//! < 0.0001 % CPU at idle.
//!
//! # Forward-flags
//! Closes `F-§172.11.4-incoming-cpu-bind-runtime-recheck` end-to-end :
//! enables `SustainedTransition::Recovery` for the
//! `IncomingCpuBindMissingShards` predicate in production deployments.
//! 2 mention-only candidates documented in spec §6 :
//! `F-§172.11.x-runtime-config-reload` (Toggle hot-swap) and
//! `F-§172.11.4-rebind-backoff-policy` (exponential backoff vs current
//! linear cadence).
//!
//! # Generalist transport applicability
//! Pattern reusable cross-protocol for any operator-tunable kernel
//! socket option that may transiently fail at boot but succeed at
//! runtime. AF_XDP `XSK_UMEM__DEFAULT_*` socket options (§174b future)
//! + io_uring `IORING_REGISTER_*` extensions (any kernel 6.x+ feature
//! gated behind capability detection) consume identical structure.

use crate::io::config::Toggle;
use crate::io::linux_uring::udp::{enable_optional_incoming_cpu, UringUdp};
use core::sync::atomic::Ordering;
use std::ffi::OsStr;
use std::os::fd::AsRawFd;

/// `F-§172.11.4-incoming-cpu-bind-runtime-recheck` — cold-tick periodic
/// re-bind probe driver for `SO_INCOMING_CPU`. Sister-shape with
/// `crate::base::kpatch::kpatch_tick` and
/// `UringUdpBound::maybe_resurrect_errqueue` 1 Hz retry discipline.
///
/// # Short-circuit gates (any one returns early)
/// 1. `udp.incoming_cpu_toggle == Toggle::Disable` — operator opted out
///    of the bind entirely ; the probe is moot.
/// 2. `udp.stats.fields().incoming_cpu_bind_active.load(Relaxed) != 0`
///    — already bound at boot OR at a previous tick firing ; no further
///    probe needed.
/// 3. `udp.last_incoming_cpu_rebind_ns != 0 && now_ns - last <
///    interval_ns` — rate-limit gate (default 60 s, operator-tunable via
///    `IncomingCpuRebindConfig::interval_ns`). First call (last == 0
///    sentinel) always fires.
///
/// # Side effects on firing (any of 3 gates DID NOT hit)
/// 1. `udp.last_incoming_cpu_rebind_ns = now_ns` — updated BEFORE the
///    syscall so a panic in the syscall path (unreachable absent
///    seccomp regression) doesn't wedge the rate-limit gate.
/// 2. `IoStats.incoming_cpu_bind_rebind_attempts.fetch_add(1, Relaxed)`.
/// 3. Invoke `enable_optional_incoming_cpu(socket_fd, explicit_cpu)`
///    (re-using the same boot-time helper for behavioural equivalence).
/// 4. On `Ok(true)` (kernel accepted the setsockopt) :
///    - `IoStats.incoming_cpu_bind_active.store(1, Relaxed)` — flips
///      the predicate source counter that drives the
///      `SustainedTransition::Recovery` path in
///      `IncomingCpuBindMissingShards`.
///    - `IoStats.incoming_cpu_bind_rebind_successes.fetch_add(1, Relaxed)`.
/// 5. On `Ok(false)` (kernel silent-fallback, e.g. `sched_getcpu = -1`)
///    or `Err(_)` (kernel rejection) : `incoming_cpu_bind_active` stays
///    at 0 ; `attempts` already bumped ; `successes` left unchanged.
///
/// # Why no `Toggle::Force` escalation at runtime
/// Boot-time `Toggle::Force` fail-fasts before
/// `IoStats.incoming_cpu_bind_active` is even readable (the boot returns
/// `LinuxUringSetupError::SocketOption`). Therefore the runtime probe
/// only ever sees shards with `Toggle::Auto` (and `incoming_cpu_bind_active
/// == 0` after a silent boot-time failure). No runtime escalation path
/// is needed.
///
/// # Generalist transport applicability
/// Pattern reusable cross-protocol for any operator-tunable kernel
/// socket option that may transiently fail at boot but succeed at
/// runtime. Sister-shape with `kpatch::kpatch_tick` (livepatch awareness)
/// and `UringUdpBound::maybe_resurrect_errqueue` (MSG_ERRQUEUE 1 Hz
/// resurrection). Future sagas adding similar runtime-retry drivers
/// for AF_XDP `XSK_UMEM__DEFAULT_*` socket options (§174b) or
/// io_uring `IORING_REGISTER_*` extensions consume identical structure
/// (3-gate short-circuit, observability counter bump, linear cadence).
pub(crate) fn incoming_cpu_rebind_tick<const S: usize, const SS: usize>(
    udp: &mut UringUdp<S, SS>,
    now_ns: u64,
) {
    // Gate 1 : opérateur a désactivé via Toggle::Disable.
    if udp.incoming_cpu_toggle == Toggle::Disable {
        return;
    }
    // Gate 2 : déjà bound (succès boot OU tick précédent réussi).
    if udp
        .stats
        .fields()
        .incoming_cpu_bind_active
        .load(Ordering::Relaxed)
        != 0
    {
        return;
    }
    // Gate 3 : rate-limit (sentinelle premier appel : last == 0 fire toujours).
    if udp.last_incoming_cpu_rebind_ns != 0
        && now_ns.saturating_sub(udp.last_incoming_cpu_rebind_ns)
            < udp.incoming_cpu_rebind_interval_ns
    {
        return;
    }

    // Firing path : MAJ timestamp rate-limit AVANT le syscall (panic safety)
    // + bump attempts counter inconditionnellement (invariant observability
    // `successes <= attempts`).
    udp.last_incoming_cpu_rebind_ns = now_ns;
    udp.stats
        .fields()
        .incoming_cpu_bind_rebind_attempts
        .fetch_add(1, Ordering::Relaxed);

    let socket_fd = udp.socket.as_raw_fd();
    // Injection synthétique test-only — sister-shape avec le pattern
    // `PMU_TEST_FORCE_FAIL=1` (`charting-transport/src/observability/pmu.rs`
    // saga `F-§172.11.2-attach-failure-injection-test`). Permet aux unit
    // tests d'exercer la branche `attempts += 1, successes inchangé` de
    // manière déterministe sur kernels qui pourraient silently accept des
    // CPU ids hors plage. Production ne set jamais cet env var.
    //
    // Coût : `std::env::var_os` retourne `Option<OsString>` ; worst-case
    // 1 `getenv(2)` par firing-path execution + 1 alloc OsString IFF
    // l'env var EST set (test only ; production = 0 alloc).
    // Operator-worst-case (64 shards × persistent boot failures ×
    // `interval_ns = 1 s` minimum) ≈ ~64 getenv()/sec aggregate — négligeable.
    let force_fail =
        std::env::var_os("INCOMING_CPU_REBIND_TEST_FORCE_FAIL").as_deref() == Some(OsStr::new("1"));
    let result = if force_fail {
        Ok(false)
    } else {
        enable_optional_incoming_cpu(socket_fd, udp.incoming_cpu_explicit_cpu)
    };
    if let Ok(true) = result {
        udp.stats
            .fields()
            .incoming_cpu_bind_active
            .store(1, Ordering::Relaxed);
        udp.stats
            .fields()
            .incoming_cpu_bind_rebind_successes
            .fetch_add(1, Ordering::Relaxed);
    }
    // Ok(false) ou Err(_) : attempts déjà bumped, successes inchangé.
}
