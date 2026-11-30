//! §172.7 adaptive controllers — primitives shared by the shard
//! controllers (TimeoutController, BAIFC §172.10.8.2, ASBB §172.10.10.3).
//!
//! This module hosts:
//! - `ArrivalStats` (F3 forward-flag) — stateless accumulator of p95 inter-
//!   arrival for RX packets. Consumed by `TimeoutController` (§172.7),
//!   `NapiController` (BAIFC §172.10.8.2), `SpinController` (ASBB §172.10.10.3).
//!   The current stub implements a naive quantile via a logarithmic-class
//!   histogram (16 buckets) → §172.11.5 for the O(1) streaming P²
//!   (P-square marker) version. Interface is stable: `samples()` returns the
//!   number of accumulated samples, `p95_ns()` returns `None` while
//!   `samples < min_samples` (BAIFC SOTA ~1000 samples required for
//!   resistance to interarrival noise).
//! - `TimeoutController` (§172.7) — heartbeat ceiling + p95-derived batching.
//!   Stateless by design: no tier enum, no hysteresis. Reads
//!   `ArrivalStats.p95_ns()` directly on each call. Cost asymmetry: overshoot
//!   cheap (CQE wakeup), undershoot wasteful (syscall).
//! - `EwmaNs` (F4) — branch-free shift-based EWMA (`α = 1 / 2^log2`) for
//!   ASBB park-overhead smoothing (§172.10.10.3 `ewma_park_overhead`).
//! - `ProductivityBitmap` (F4) — circular ring of last 64 booleans
//!   (single `u64` + `count_ones`) for BAIFC `poll_productivity`
//!   (§172.10.8.2 forward-flag) and ASBB `spin_hits`
//!   (§172.10.10.3 `SpinController` field).
//! - `hysteresis::should_change` (F4) — free function gating reconfigure
//!   churn within a tolerance band. Used by BAIFC `register_napi`
//!   reconfigure gate (§172.10.8.2 forward-flag).
//! - `Debouncer` (F4) — min-interval gate between two costly actions.
//!   Used by BAIFC `min_reconfigure_interval_ns` syscall debounce
//!   (§172.10.8.2 forward-flag).
//! - `RetryBackoff` (F4) — bounded exponential retry helper with capped
//!   delay and `is_last` no-sleep gate. Used by §172.10.7
//!   `try_re_register_*_with_retry` (forward-flag).
//!
//! This module is cross-platform pure Rust (project guidelines §0.2.1 §172a Foundations).
//! The ABS_TIMER + NO_IOWAIT + SQ_TASKRUN gate integration with the io_uring
//! ring is gated `#[cfg(target_os = "linux")]` on the `io/linux_uring/mod.rs`
//! side.

pub mod arrival_stats;
pub mod debouncer;
pub mod ewma;
pub mod hysteresis;
pub mod productivity;
pub mod retry_backoff;
pub mod timeout;

pub use arrival_stats::ArrivalStats;
pub use debouncer::Debouncer;
pub use ewma::EwmaNs;
pub use hysteresis::should_change;
pub use productivity::ProductivityBitmap;
pub use retry_backoff::RetryBackoff;
pub use timeout::TimeoutController;
