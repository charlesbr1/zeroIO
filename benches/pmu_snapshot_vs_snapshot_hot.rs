//! §172.11.2-rdpmc-bench-criterion — Criterion bench falsifying two
//! shipped perf claims from the §172.11.2 PMU-observability cluster.
//!
//! ## Claims under test
//!
//! - **Claim A** : `PmuShard::snapshot_hot()` saves ~20 ns/snapshot vs
//!   `PmuShard::snapshot()` when `RdpmcState::Available`. Claim wording
//!   appears in four anchors in `pmu.rs` (per project guidelines §10.2
//!   function-name anchor convention) : the module rustdoc Forward-flags
//!   block (`F-§172.11.2-rdpmc-userspace-read` entry), the `rdpmc`
//!   unsafe-asm fn rustdoc, the `PmuShard` struct SOTA rustdoc
//!   paragraph, and the `PmuShard::snapshot_hot` rustdoc. All four were
//!   added by `F-§172.11.2-rdpmc-userspace-read` saga TERMINAL
//!   `0e2c564b`. Theoretical numbers suggest the actual saving is
//!   ~120-400 ns — an order of magnitude larger than the codebase
//!   wording. This bench is designed to surface the truth empirically
//!   when run on a PMU-capable host.
//! - **Claim B** : `read_leader_with_timing_seqlocked` adds near-zero
//!   overhead vs the pre-saga `read_leader_seqlocked` (claim implicit
//!   in `F-§172.11.2-pmu-multiplex-scaling` saga TERMINAL `d90e651d` —
//!   2 extra `read_volatile` from the same cache line as `offset`).
//!   Designed to be falsified by absolute-time bench of the primitive ;
//!   absence of magnitude regression (<30 ns) validates by inference
//!   when run on a PMU-capable host.
//!
//! ## Scenarios
//!
//! - `pmu_snapshot/syscall/read_group` : `pmu.snapshot()` (syscall path)
//! - `pmu_snapshot/snapshot_hot/dispatched` : `pmu.snapshot_hot()`
//!   (RDPMC or syscall fallback per `RdpmcState` — init log prints which)
//! - `pmu_primitives/leader_with_timing/seqlocked` :
//!   `pmu.bench_read_leader_timing()` (skipped on `SyscallOnly` hosts)
//!
//! ## Skip semantics
//!
//! - `perf_event_open(2)` fails (paranoid=3, container without
//!   `CAP_PERFMON`, vPMU disabled — or any structural perf_event_open
//!   failure : the impl catches the full `Err(_)` arm without errno
//!   discrimination, so EINVAL/ENOMEM/EBUSY/EOPNOTSUPP also degrade
//!   gracefully) → all 3 benches skip with eprintln.
//! - `cap_user_rdpmc=0` on the 5 HW counters → bench reports
//!   `rdpmc=SyscallOnly` ; Groups 1-2 still run (Group 2 measures the
//!   syscall fallback path of `snapshot_hot`) ; Group 3 skips.
//!
//! ## Cross-host portability caveat
//!
//! PMU absolute numbers vary heavily (Intel vs AMD vs ARM, vPMU vs
//! bare-metal, paranoid level, SMT). Baselines must be per-host ; the
//! `bench-regression.sh` gate runs in warn-only mode (default
//! `BENCH_GATE_STRICT=0`) until baselines stabilize on the canonical
//! dev machine.
//!
//! ## Measurement-quality discipline (benchmark CPU isolation)
//!
//! - Run with `-j $(($(nproc) - 1))` to leave 1 CPU free.
//! - Run under `taskset -c <isolated-core>` if available.
//! - `ps` audit pre+post is handled by `scripts/bench-regression.sh`.
//! - Quiet machine recommended (governor=performance, SMT off).
//!
//! ## Invocation
//!
//! ```bash
//! cargo bench -p charting-transport --bench pmu_snapshot_vs_snapshot_hot \
//!     --features test-fixtures
//! ```
//!
//! See spec `docs/superpowers/specs/2026-05-17-rdpmc-bench-criterion-design.md`
//! for full design rationale, falsification methodology, and the
//! sister forward-flag `F-§172.11.2-rdpmc-bench-baseline-capture` for
//! the per-machine baseline capture follow-up.

#![cfg(target_os = "linux")]

use std::sync::OnceLock;

use zero_io::observability::PmuShard;
use criterion::{black_box, criterion_group, criterion_main, Criterion};

// ─── Shared PMU init ──────────────────────────────────────────────────────

static PMU_SHARED: OnceLock<Option<PmuShard>> = OnceLock::new();

fn pmu() -> Option<&'static PmuShard> {
    PMU_SHARED.get_or_init(init_pmu).as_ref()
}

fn init_pmu() -> Option<PmuShard> {
    pin_to_current_cpu_or_warn();
    // SAFETY: gettid thread-safe, no preconditions (F9-A1).
    let tid = unsafe { libc::gettid() };
    match PmuShard::attach_to_tid(tid) {
        Ok(p) => {
            let rdpmc_label = if p.bench_read_leader_timing().is_some() {
                "Available"
            } else {
                "SyscallOnly"
            };
            eprintln!("[bench pmu] attached tid={tid} rdpmc={rdpmc_label}");
            Some(p)
        }
        Err(e) => {
            eprintln!("[bench pmu SKIP] attach failed: {e}");
            eprintln!("[bench pmu SKIP] check: /proc/sys/kernel/perf_event_paranoid + CAP_PERFMON");
            None
        }
    }
}

fn pin_to_current_cpu_or_warn() {
    // SAFETY: sched_getcpu / sched_setaffinity thread-safe, no preconditions.
    let cur = unsafe { libc::sched_getcpu() };
    if cur < 0 {
        eprintln!("[bench pmu WARN] sched_getcpu failed; skipping CPU pin");
        return;
    }
    // SAFETY: cpu_set_t is a POD bitmask ; zeroed is the valid empty set.
    let mut set: libc::cpu_set_t = unsafe { std::mem::zeroed() };
    // SAFETY: CPU_SET expects an in-range CPU index ; sched_getcpu returned
    // a valid current-CPU index.
    unsafe { libc::CPU_SET(cur as usize, &mut set) };
    // SAFETY: 0 = caller thread ; size + ptr valid for cpu_set_t.
    let r = unsafe { libc::sched_setaffinity(0, std::mem::size_of::<libc::cpu_set_t>(), &set) };
    if r != 0 {
        eprintln!("[bench pmu WARN] sched_setaffinity failed; RDPMC noise possible");
    } else {
        eprintln!("[bench pmu] pinned bench thread to cpu={cur}");
    }
}

// ─── Bench fns ────────────────────────────────────────────────────────────

/// Group 1 — `pmu_snapshot/syscall/read_group` : measures the kernel
/// `read(2)` + `perf_event_read_group` path. Always available when
/// `attach_to_tid` succeeds.
fn bench_pmu_snapshot_syscall(c: &mut Criterion) {
    let Some(pmu) = pmu() else {
        return;
    };
    let mut group = c.benchmark_group("pmu_snapshot/syscall");
    group.bench_function("read_group", |b| {
        b.iter(|| black_box(pmu.snapshot()));
    });
    group.finish();
}

/// Group 2 — `pmu_snapshot/snapshot_hot/dispatched` : measures
/// `snapshot_hot()` which dispatches on `RdpmcState`. When Available,
/// uses the RDPMC + seqlock path ; when SyscallOnly, falls back to the
/// same kernel `read(2)` as Group 1 (with ~1 ns dispatch overhead).
/// The init log printed at attach time tells the operator which path
/// is being measured this run.
fn bench_pmu_snapshot_hot(c: &mut Criterion) {
    let Some(pmu) = pmu() else {
        return;
    };
    let mut group = c.benchmark_group("pmu_snapshot/snapshot_hot");
    group.bench_function("dispatched", |b| {
        b.iter(|| black_box(pmu.snapshot_hot()));
    });
    group.finish();
}

/// Group 3 — `pmu_primitives/leader_with_timing/seqlocked` : measures
/// `read_leader_with_timing_seqlocked` in isolation via the bench
/// accessor. Skipped when `RdpmcState::SyscallOnly` (accessor returns
/// `None` ; no syscall fallback exists for this primitive — the syscall
/// path lives at a different abstraction level).
fn bench_pmu_primitive_leader_with_timing(c: &mut Criterion) {
    let Some(pmu) = pmu() else {
        return;
    };
    if pmu.bench_read_leader_timing().is_none() {
        eprintln!(
            "[bench skip pmu_primitives/leader_with_timing] RDPMC unavailable; SyscallOnly host"
        );
        return;
    }
    let mut group = c.benchmark_group("pmu_primitives/leader_with_timing");
    group.bench_function("seqlocked", |b| {
        b.iter(|| black_box(pmu.bench_read_leader_timing()));
    });
    group.finish();
}

criterion_group!(
    benches,
    bench_pmu_snapshot_syscall,
    bench_pmu_snapshot_hot,
    bench_pmu_primitive_leader_with_timing,
);
criterion_main!(benches);
