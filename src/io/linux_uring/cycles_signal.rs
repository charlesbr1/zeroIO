// HOT-PATH §172.11.13 — Ultra-strict mode discipline lints. Active via
// Cargo feature `ultra-strict` (CI bench-perf pipeline). Refuse compile
// sur Box collections / Vec<Box> / large stack arrays / missing inline
// sur public hot path items / needless_collect / if_then_some_else_none.
#![cfg_attr(feature = "ultra-strict", deny(clippy::box_collection))]
#![cfg_attr(feature = "ultra-strict", deny(clippy::vec_box))]
#![cfg_attr(feature = "ultra-strict", deny(clippy::large_stack_arrays))]
#![cfg_attr(feature = "ultra-strict", deny(clippy::missing_inline_in_public_items))]
#![cfg_attr(feature = "ultra-strict", deny(clippy::needless_collect))]
#![cfg_attr(feature = "ultra-strict", deny(clippy::if_then_some_else_none))]

//! §172.11.12.1 — Cycles/pkt feedback signal for HABSS adaptive batch sizing.
//!
//! HABSS v2.1 (`§172.11.12`) tunes the kernel-ring drain batch size from
//! `mean_ns_ewma()` alone — Little's Law via interarrival rate. That covers
//! the *arrival* dimension but is blind to the *processing* dimension : the
//! same arrival rate can be served by a CPU-light pipeline (UDP echo,
//! ~60 cycles/pkt) or a CPU-heavy one (QUIC 1-RTT handshake, ~300 cycles/pkt
//! ; bulk-forward with parsing, ~250 cycles/pkt). Picking the same batch
//! for all three is sub-optimal — the heavier path wants a bigger batch
//! to amortise the syscall overhead, the lighter path wants a smaller
//! batch to keep latency low.
//!
//! `CyclesSignal` is the second-dimension input HABSS reads at tick time :
//! a `Q16.16` fixed-point EWMA of `cycles / pkt` measured around each drain
//! batch. Q16.16 avoids floating-point register pollution on context
//! switches (HW float regs are saved/restored on syscalls — measurable
//! overhead on the hot path).
//!
//! # Hot-path cost (claimed pre-bench)
//!
//! `record_batch(t0, t1, n_pkts)` is `#[inline(always)]` and emits :
//! - 1 saturating subtract (1 cycle)
//! - 1 division `delta / n_pkts` (~10-20 cycles, amortised : per-batch, not
//!   per-packet ; at batch=64 → 0.15-0.3 cycles/pkt)
//! - 1 EWMA shift-update (3 cycles)
//! - 1 `Cell::set` (1 cycle)
//!
//! `read_cycles()` is `#[inline(always)]` and uses :
//! - x86_64 : `__rdtscp` (load-ordered — waits for prior instructions to
//!   retire and prior loads to be globally visible ; not full serialising
//!   in the Intel sense). ~30 cycles.
//! - aarch64 : `mrs cntvct_el0` (architectural system counter, EL0
//!   accessible by default on ARMv8). ~5 cycles.
//! - other : fallback to `OnceLock<Instant>` epoch monotonic counter —
//!   slower (~30-50 cycles) but portable. Production deployments target
//!   only x86_64 / aarch64.
//!
//! Total per-batch overhead : 2× `read_cycles()` + 1× `record_batch` =
//! ~22-42 cycles absolute on x86_64. At batch=64 that amortises to
//! 0.35-0.65 cycles/pkt — claimed unmeasurable. Numbers are upper-bound
//! budget targets ; actual benches forward-flagged via
//! `F-§172.11.14-perf-cycles-thresholds`.
//!
//! # Cold-path cost
//!
//! HABSS reads `cycles_per_pkt()` (1 shift = 1 cycle) + `age_us()` (1
//! saturating_sub = 1 cycle) once per cold tick (~100 Hz). At ~3 cycles
//! per HABSS tick × 100 Hz = ~300 cycles/sec ≈ 0.000003 % CPU. Negligible.
//!
//! # Threading model
//!
//! `CyclesSignal` carries `Cell<T>` interior mutability and is shard-thread-
//! local. The `_not_send: PhantomData<*const ()>` marker locks the
//! invariant at compile time (raw pointer = `!Send + !Sync`). Anyone trying
//! to move the signal across threads (e.g. into a `tokio::spawn`) gets a
//! type-checker error pointing at the marker — no runtime races possible.
//!
//! Hot-path writer (drain loop, `record_batch` + `touch`) and cold-path
//! reader (HABSS tick, `cycles_per_pkt` + `age_us`) are the **same shard
//! thread** — single-writer / single-reader, no atomics needed.
//! Cross-thread monitoring scrape (forward-flagged via
//! `F-§172.11.12-iostats-cache-line-4`) reads through `IoStats` snapshots,
//! not through `CyclesSignal` directly — eventually consistent.
//!
//! # Generalist transport applicability
//!
//! The `record_batch` / `cycles_per_pkt` / Q16.16 EWMA shape is reusable
//! by any single-shard event loop wanting CPU-profile-aware batch sizing :
//! HTTP/2 frame drain, CDN edge response batcher, message broker partition
//! consumer, market-data shard. Only the `read_cycles` arch matrix is
//! specific to the cycle-counter hardware.
//!
//! # Forward-flags
//!
//! `F-§172.11.12.1-cycles-wire-in` — the drain hot path
//! (`§172.8.14 CQE drain` + `§174b AF_XDP RX`) wraps each batch with :
//!
//! ```text
//! let t0 = CyclesSignal::read_cycles();
//! let n = self.drain_batch();   // existing drain logic
//! let t1 = CyclesSignal::read_cycles();
//! self.cycles_signal.record_batch(t0, t1, n);
//! self.cycles_signal.touch(now_us);
//! ```
//!
//! The HABSS tick then reads `cycles_signal.cycles_per_pkt()` +
//! `cycles_signal.age_us(now_us)` and feeds them as `cycles_per_pkt` /
//! `cycles_age_us` arguments to `HabssController::tick`.

use std::cell::Cell;
use std::marker::PhantomData;

/// §172.11.12.1 — Per-shard CPU profile signal consumed by HABSS.
///
/// `!Send + !Sync` (the `_not_send` PhantomData marker locks the shard-
/// thread-only invariant at compile time). Q16.16 fixed-point EWMA with
/// `α = 1 / 16` (shift 4) — convergence in ~32 samples (~150 samples for
/// 99 % settling). At 100 Hz tick + ~10 batches/tick that is ~1.5 s
/// settling time, well above the `cycles_signal_age_max_us` 100 ms
/// staleness threshold consumed by HABSS.
///
/// **L-2 fix** : pre-fix used `#[repr(C, align(64))]` (full cache line)
/// for a 12-byte struct (`Cell<u32>` + `Cell<u64>` + `PhantomData`) —
/// wasting 52 B per shard. Sister `EwmaNs` (`shard/adaptive/ewma.rs`) uses
/// natural 8 B alignment with no `align(...)` annotation. We inherit
/// from there : `align(8)` matches the inner `Cell<u64>` alignment
/// requirement. False-sharing avoidance is not needed because the only
/// neighbour to `CyclesSignal` is the parent `UringUdp` struct
/// (forward-flagged composition) and the parent struct's layout is
/// per-shard heap-aligned.
///
/// `align(8)` is the natural alignment derived from the `Cell<u64>`
/// field ; the explicit pin guards a future field reordering placing
/// `Cell<u32>` last (which would otherwise reduce the natural alignment
/// to 4 silently and break the `last_update_us` 8-byte atomic load
/// guarantee on aarch64).
#[repr(C, align(8))]
pub struct CyclesSignal {
    /// EWMA cycles/pkt in Q16.16 fixed-point. Range `[0, 65536)` cycles
    /// per packet with precision `1/65536`.
    ewma_q16_16: Cell<u32>,
    /// Last `record_batch` (or `touch`) timestamp in microseconds — used
    /// by HABSS for the staleness check.
    last_update_us: Cell<u64>,
    /// `!Send + !Sync` marker — raw pointers do not implement `Send` /
    /// `Sync`, so the whole struct inherits the negation.
    _not_send: PhantomData<*const ()>,
}

// `Cell<T>` already makes `CyclesSignal` `!Sync`. The PhantomData marker
// closes the `!Send` half. Removing either invariant breaks shard-thread
// isolation : keep the static asserts as the canonical guard.
static_assertions::assert_not_impl_any!(CyclesSignal: Send);
static_assertions::assert_not_impl_any!(CyclesSignal: Sync);

// §172.11.12.1 R1-L3 — Layout guard. `Cell<u32>` (4 B) + `Cell<u64>` (8 B,
// 8-aligned) + `PhantomData<*const ()>` (0 B) = 12 B raw → padded to 16 B
// under `align(8)`. Without this guard, a future field reorder breaking
// the layout would compile silently. Sister-shape with
// `HabssState` `static_assert!(size == 24, align == 8)` at habss.rs.
const _: () = assert!(std::mem::size_of::<CyclesSignal>() == 16);
const _: () = assert!(std::mem::align_of::<CyclesSignal>() == 8);

impl Default for CyclesSignal {
    fn default() -> Self {
        Self::new()
    }
}

impl CyclesSignal {
    /// §172.11.12.1 — Construct a signal with EWMA bootstrapped at 0
    /// (treated as "no observation yet" by HABSS — neutral factor 100).
    pub const fn new() -> Self {
        Self {
            ewma_q16_16: Cell::new(0),
            last_update_us: Cell::new(0),
            _not_send: PhantomData,
        }
    }

    /// §172.11.12.1 — HOT PATH : called by the drain loop after each batch.
    ///
    /// Computes `cycles_per_pkt = (t1 - t0) / n_pkts`, folds into the
    /// Q16.16 EWMA via shift-arithmetic (α = 1/16, no division on the
    /// EWMA update path).
    ///
    /// **TSC anomaly defence (M1)** : `t1.saturating_sub(t0)` instead of
    /// `t1 - t0`. Non-invariant TSC (older hardware, VMs migrating cross-
    /// socket, Apple Silicon big↔little core migration) can return
    /// `t1 < t0` on a context migration. Without saturation that wraps
    /// to `u64::MAX`, polluting the EWMA and pinning `cycles_per_pkt`
    /// at saturation indefinitely → HABSS clamps batch to `cap_max`
    /// forever. `saturating_sub` collapses the bad sample to 0 → skipped
    /// by the `delta == 0` early return below.
    #[inline(always)]
    pub fn record_batch(&self, t0: u64, t1: u64, n_pkts: u32) {
        if n_pkts == 0 {
            return;
        }
        let delta = t1.saturating_sub(t0);
        if delta == 0 {
            // CPU migration / TSC anomaly — drop the sample.
            return;
        }
        let cycles_per_pkt = (delta / n_pkts as u64).min(u32::MAX as u64) as u32;
        // EWMA α = 1/16 (shift 4) :
        //   new = old × 15/16 + sample × 1/16
        //       = (old × 15 + sample) >> 4
        // Q16.16 input/output : sample shifted left by 16 bits to match.
        let old = self.ewma_q16_16.get() as u64;
        let sample_q = (cycles_per_pkt as u64) << 16;
        let new = (old.wrapping_mul(15).wrapping_add(sample_q)) >> 4;
        self.ewma_q16_16.set(new as u32);
    }

    /// §172.11.12.1 — Cross-arch cycle counter read.
    ///
    /// **Portability caveat** : x86_64 cycles (typical CPU clock ~3 GHz)
    /// and aarch64 `CNTVCT` ticks (~1 GHz on Graviton 4 ; varies per
    /// `CNTFRQ_EL0`) are **not** directly comparable. Operator thresholds
    /// configured via `CyclesFactorThresholds` (in `HabssConfig`) MUST be
    /// arch-specific — benchmark baseline distinct between x86_64 and
    /// aarch64. Convert via `ns = cycles / freq_hz × 1e9` if a portable
    /// scale is needed.
    #[cfg(target_arch = "x86_64")]
    #[inline(always)]
    pub fn read_cycles() -> u64 {
        // SAFETY : F9-A — `__rdtscp` is a hardware intrinsic that reads the
        // 64-bit TSC. Per Intel SDM Vol 2B (RDTSCP entry) it is
        // **load-ordered** : waits for prior instructions to retire and
        // prior loads to be globally visible. It is NOT a full serialising
        // instruction in the Intel sense (`CPUID; RDTSC` is) — prior
        // *stores* can still be in flight when the TSC is read. For our
        // drain-batch measurement this is sufficient (we measure a chunk
        // of work bounded by retirement, not by store visibility). vs raw
        // `_rdtsc` which can be reordered by the OoO core around the code
        // we want to measure (no retirement guarantee at all). The `aux`
        // out-parameter carries a CPU_ID — irrelevant here because shard
        // threads are pinned (so we never observe a TSC migration
        // mid-batch).
        let mut aux: u32 = 0;
        unsafe { core::arch::x86_64::__rdtscp(&mut aux as *mut u32) }
    }

    /// §172.11.12.1 — Cross-arch cycle counter read (aarch64).
    #[cfg(target_arch = "aarch64")]
    #[inline(always)]
    pub fn read_cycles() -> u64 {
        // SAFETY : F9-A — `MRS x, CNTVCT_EL0` reads the architectural
        // system counter. Accessible from EL0 by default on ARMv8 ;
        // stable cross-core on the same cluster. The `nomem` /
        // `preserves_flags` annotations let LLVM dead-code-eliminate
        // dependent reads when the result is unused (cold-path tests).
        let cntvct: u64;
        unsafe {
            core::arch::asm!(
                "mrs {0}, cntvct_el0",
                out(reg) cntvct,
                options(nomem, nostack, preserves_flags),
            );
        }
        cntvct
    }

    /// §172.11.12.1 — Cross-arch cycle counter read (fallback).
    ///
    /// Slower (~30-50 cycles via `clock_gettime`) but portable. Production
    /// deployments target x86_64 / aarch64 — this path is NOT the hot path
    /// in production, kept callable for cross-platform unit tests.
    ///
    /// **L-7 fix** : pre-fix this returned `Instant::now().elapsed()` which
    /// measures the time taken by `now()` itself (~0 ns), NOT a monotonic
    /// counter — broke the EWMA differential. Post-fix : a static
    /// `EPOCH: OnceLock<Instant>` lazy-initialised at first call, returning
    /// `epoch.elapsed().as_nanos() as u64` — a true monotonic counter.
    /// Per-arch thresholds must still be tuned (returns ns here, cycles
    /// elsewhere — incompatible scales).
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    #[inline(always)]
    pub fn read_cycles() -> u64 {
        use std::sync::OnceLock;
        use std::time::Instant;
        static EPOCH: OnceLock<Instant> = OnceLock::new();
        let epoch = EPOCH.get_or_init(Instant::now);
        epoch.elapsed().as_nanos() as u64
    }

    /// §172.11.12.1 — Read cycles/pkt EWMA (integer part, frac discarded).
    ///
    /// Returns 0 when no batch has been recorded yet — HABSS treats this
    /// as a neutral signal (factor 100, no scaling).
    #[inline]
    pub fn cycles_per_pkt(&self) -> u32 {
        self.ewma_q16_16.get() >> 16
    }

    /// §172.11.12.1 — Update timestamp (called once per batch by the
    /// drain hot path so the HABSS tick can detect a stale signal).
    #[inline]
    pub fn touch(&self, now_us: u64) {
        self.last_update_us.set(now_us);
    }

    /// §172.11.12.1 — Microseconds since the last `record_batch` / `touch`.
    /// Saturates to 0 when `now_us < last_update_us` (defensive — should
    /// not happen on a monotonic clock).
    #[inline]
    pub fn age_us(&self, now_us: u64) -> u64 {
        now_us.saturating_sub(self.last_update_us.get())
    }
}

impl std::fmt::Debug for CyclesSignal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CyclesSignal")
            .field("cycles_per_pkt", &self.cycles_per_pkt())
            .field("ewma_q16_16", &self.ewma_q16_16.get())
            .field("last_update_us", &self.last_update_us.get())
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fresh_signal_reports_zero() {
        let s = CyclesSignal::new();
        assert_eq!(s.cycles_per_pkt(), 0);
        assert_eq!(s.age_us(0), 0);
        assert_eq!(s.age_us(100_000), 100_000);
    }

    #[test]
    fn record_batch_with_zero_pkts_no_op() {
        let s = CyclesSignal::new();
        s.record_batch(100, 200, 0);
        assert_eq!(s.cycles_per_pkt(), 0);
    }

    #[test]
    fn record_batch_with_tsc_anomaly_no_op() {
        // M1 fix : t1 < t0 (CPU migration / TSC drift) → saturating_sub → 0
        // → early return, no EWMA poisoning.
        let s = CyclesSignal::new();
        s.record_batch(200, 100, 64);
        assert_eq!(s.cycles_per_pkt(), 0);
    }

    #[test]
    fn record_batch_ewma_converges_to_steady_sample() {
        // M-3 fix : test name + comment now match what is actually verified
        // (EWMA convergence to a steady sample over 100 batches), NOT
        // "first sample dominates" which was a stale draft assertion.
        // EWMA seeded at 0 ; samples at 4096/64 = 64 cy/pkt. After 100
        // updates with α=1/16 (settling time ~32 samples), the EWMA
        // converges to ~64 ± a few units (Q16.16 rounding noise + some
        // headroom for asymmetric shift truncation).
        let s = CyclesSignal::new();
        // 100 batches of 64 pkts × 64 cycles each = 4096 cycles per batch.
        for _ in 0..100 {
            s.record_batch(0, 4096, 64);
        }
        // Expected EWMA convergence toward 64 cy/pkt.
        let ewma = s.cycles_per_pkt();
        assert!(
            (60..=68).contains(&ewma),
            "EWMA after 100 samples at 64 cy/pkt should converge to ~64, got {ewma}"
        );
    }

    #[test]
    fn record_batch_ewma_smooths_step_change() {
        // Seed EWMA high (200 cy/pkt) then send 200 samples at 60 cy/pkt —
        // EWMA should monotonically decrease toward 60.
        let s = CyclesSignal::new();
        for _ in 0..200 {
            s.record_batch(0, 200 * 64, 64); // 200 cy/pkt
        }
        let high = s.cycles_per_pkt();
        assert!(
            (190..=210).contains(&high),
            "EWMA at 200 cy/pkt should settle near 200, got {high}"
        );

        for _ in 0..200 {
            s.record_batch(0, 60 * 64, 64); // 60 cy/pkt
        }
        let low = s.cycles_per_pkt();
        assert!(
            (55..=75).contains(&low),
            "EWMA after step-down should converge near 60, got {low}"
        );
    }

    #[test]
    fn touch_updates_age() {
        let s = CyclesSignal::new();
        s.touch(1_000_000);
        assert_eq!(s.age_us(1_000_000), 0);
        assert_eq!(s.age_us(1_000_500), 500);
    }

    #[test]
    fn record_batch_does_not_update_age_timestamp() {
        // L-3 rename for clarity. record_batch updates ewma_q16_16 ONLY ;
        // the `touch` is a separate call so the wire-in can decouple
        // "I observed a batch" from "the signal is fresh". Verify
        // last_update_us untouched by record_batch.
        let s = CyclesSignal::new();
        s.record_batch(0, 4096, 64);
        // No `touch` → age stays = now - 0 = now.
        assert_eq!(s.age_us(1_000_000), 1_000_000);
    }

    #[test]
    fn read_cycles_is_monotonic_within_thread() {
        // CNTVCT / TSC are monotonic on a single thread (we are pinned in
        // production) — verify two consecutive reads do not regress.
        let a = CyclesSignal::read_cycles();
        let b = CyclesSignal::read_cycles();
        assert!(
            b >= a,
            "read_cycles should be monotonic on a single thread (a={a}, b={b})"
        );
    }

    // M-8 fix : the previous `signal_is_not_send_or_sync` test had an
    // empty body and gave false confidence (test count +1, test value 0).
    // The compile-time invariant is enforced by the
    // `static_assertions::assert_not_impl_any!(CyclesSignal: Send | Sync)`
    // calls at module scope. No runtime test needed.
}
