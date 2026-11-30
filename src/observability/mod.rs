//! §172.11.2 — Observability primitives (Linux only).
//!
//! Hardware performance counters via `perf_event_open(2)` (kernel 2.6.31+) :
//! cycles, instructions, LLC misses, L1-D misses, branch mispredicts, context
//! switches. Per-shard-thread attach (caller fournit le tid). Snapshot
//! cold-path (1 Hz monitoring scrape) via 6 `read(2)` syscalls.
//!
//! ## Privileges
//!
//! `CAP_PERFMON` (kernel 5.8+) suffit pour ouvrir des HW counters
//! unprivileged. Sans cap : la creation reussit seulement si
//! `kernel.perf_event_paranoid <= 2` (Ubuntu/Debian default = 4 durci ;
//! RHEL/Fedora + upstream kernel default = 2 permissif). `Pmu::probe`
//! teste la disponibilite au boot via une attempt de creation+close ;
//! si EACCES/EPERM, le caller doit degrade vers `Toggle::Disable`.
//!
//! ## Cross-platform
//!
//! Module entier `#[cfg(target_os = "linux")]` (project guidelines §0.2.1 — §172+
//! Linux-only). Sur cibles non-Linux, le module n'existe pas ; les call
//! sites cross-platform doivent gate via `#[cfg(target_os = "linux")]`
//! OU consommer un `Toggle::Disable` no-op equivalent.

pub mod pmu;

pub use pmu::{
    cycles_to_bucket_idx, Pmu, PmuConsumeConfig, PmuShard, PmuSnapshot, SamplingCounter,
    BUCKET_LE_LABELS, PMU_CYCLES_HIST_BUCKETS,
};
