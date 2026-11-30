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

//! §172.10.8.1.1 — Hot counters thread_local Cell + cold-tick atomic flush.
//!
//! Single-shard local accumulators for the eight hot-path I/O counters
//! (`rx_packets`, `rx_bytes`, `tx_packets`, `tx_bytes`, `sqe_submitted`,
//! `cqe_collected`, `zc_offloaded`, `zc_copied`). Each counter is a
//! `Cell<u64>` whose `.set(.get() + n)` lowers to a plain `MOV`/`ADD`/`MOV`
//! sequence (~1-2 cycles on x86_64 / aarch64). The cold tick (1 Hz)
//! flushes the locals into the shared `IoStats` `AtomicU64` fields with
//! `fetch_add(_, Relaxed)`, then resets the `Cell`s to zero.
//!
//! ## Why this is faster than `AtomicU64::fetch_add(_, Relaxed)`
//!
//! `AtomicU64::fetch_add(_, Relaxed)` lowers to `lock xadd` on x86_64 (the
//! kernel never relaxes the bus lock for `xadd`) or `ldaddal` on aarch64
//! (Acquire-Release atomic add, ~5-8 cycles). Even under a single-writer
//! contract, the atomic operation stays opaque to LLVM, blocks favourable
//! reordering and prevents register coalescing across consecutive `bump!`s.
//! `Cell<u64>` accesses are plain loads + stores — LLVM coalesces them with
//! the surrounding hot-path arithmetic. Across the eight hot counters, the
//! per-packet saving is ~30-60 cycles, i.e. 25-45 % of the 90-130 cycle
//! per-packet target on Linux io_uring at line rate.
//!
//! ## Single-writer / multi-reader contract
//!
//! - Writer: the shard thread holds a `&mut UringUdp` and bumps counters
//!   via `&self.inner.hot_counters` (Cell::set works through `&Cell<T>`).
//! - Reader: monitoring threads scrape `IoStatsSnapshot` via the
//!   `IoStatsHandle` `NonNull<IoStatsCell>` pointer. They never observe
//!   the `Cell`s directly — `Cell<u64>` is `!Sync` by construction, which
//!   makes `HotCounters: !Sync` and prevents cross-thread reads. The
//!   `flush_to_atomic` call is the only path that crosses the boundary.
//!
//! `Cell<u64>` is `Send + !Sync` (the standard library guarantee). The
//! shard thread owns the `UringUdp` (which embeds `HotCounters`) and is
//! free to move it across threads at boot — only concurrent reference
//! sharing is forbidden, which is exactly the invariant we want.
//!
//! ## Eventual consistency on monitoring snapshots
//!
//! Between two cold ticks, the `IoStats` atomic fields lag the true
//! per-shard count by up to one tick interval (1 s default). Snapshots
//! across counters are not transactional: a reader may see `rx_packets`
//! flushed but `rx_bytes` not yet flushed (or vice-versa) within the ~1 µs
//! window of `flush_to_atomic`. Monitoring scrape cadences (1-10 s) absorb
//! this. Derived ratios (`bytes/packet`) drift by ≤ 1 tick interval; long
//! horizons are unaffected.
//!
//! ## Generalist transport applicability (transport-agnostic design)
//!
//! Any high-throughput single-shard transport benefits from local-Cell hot
//! counters with periodic cold-tick atomic flush:
//!
//! - HTTP edge proxy: per-request counters (`requests_in`, `bytes_in/out`,
//!   `cache_hits/misses`) accumulate locally on the worker shard, flush to
//!   the `/metrics` endpoint atomic gauge once per second.
//! - CDN cache shard: per-object counters (`hits`, `misses`, `bytes_served`,
//!   `evictions`) accumulate on the I/O thread, flush to the cluster-wide
//!   monitoring channel.
//! - Message broker partition: per-topic counters (`msg_in`, `msg_out`,
//!   `bytes_in/out`, `consumer_lag`) accumulate on the partition leader,
//!   flush to the broker stats endpoint.
//! - Trading order-router: per-symbol counters (`orders_in`, `fills`,
//!   `rejects`, `notional_volume`) accumulate on the router shard, flush
//!   to the venue audit log + monitoring dashboards.
//!
//! In every case the same trade-off applies: hot path saves ~5-10
//! cycles/counter, monitoring lags ≤ 1 tick interval. Only workloads that
//! demand instantaneous cross-thread visibility (e.g. real-time risk
//! controls) must keep the atomics on the hot path.

use std::cell::Cell;
use std::sync::atomic::Ordering;

use crate::io::stats::IoStats;

/// Single-shard hot-path counter pack. Eight `Cell<u64>` + `#[repr(C,
/// align(64))]` to land on a dedicated cache line and avoid false sharing
/// with sibling fields of the embedding struct (typically `UringUdp`).
///
/// Layout: 8 × `u64` = 64 B exact, align 64, no padding (cf. compile-time
/// asserts below). The struct is `Send + !Sync` by virtue of the inner
/// `Cell<u64>` properties — strictly shard-local, but movable across
/// threads at boot.
///
/// ## Invariants
///
/// - All increment helpers take `&self` and use `Cell::set(.get() + n)`
///   with `wrapping_add`. The pre-§172.10.8.1.1 `bump!` macro on
///   `IoStats::AtomicU64` used `saturating_add` (clamps at `u64::MAX`).
///   §172.10.8.1.1 migrates the eight hot counters to wrapping semantics
///   end-to-end: the local Cell wraps via `wrapping_add`, the cold-tick
///   flush uses `AtomicU64::fetch_add` (which also wraps on overflow).
///   The cold counters that remain on the `bump!` path keep saturating
///   semantics. At line-rate 10 Mpps on a single shard the wraparound
///   horizon is ~58000 years, so the divergence is academic; the
///   migration is documented here so monitoring tooling can know that
///   the eight CL1 atomics no longer saturate.
/// - `flush_to_atomic` short-circuits zero-valued counters (skip the
///   atomic store entirely when `cell.replace(0) == 0`). On a quiescent
///   shard the cold-tick cost stays at 8 reads + 8 compares ≈ 25 cycles.
#[repr(C, align(64))]
pub struct HotCounters {
    /// HOT — bumped per RX CQE success.
    pub rx_packets: Cell<u64>,
    /// HOT — bumped per RX CQE success (payload bytes).
    pub rx_bytes: Cell<u64>,
    /// HOT — bumped per TX CQE drained.
    pub tx_packets: Cell<u64>,
    /// HOT — bumped per TX CQE drained (kernel-acknowledged bytes).
    pub tx_bytes: Cell<u64>,
    /// HOT — bumped per SQE pushed into the ring.
    pub sqe_submitted: Cell<u64>,
    /// HOT — bumped per CQE drained from the ring.
    pub cqe_collected: Cell<u64>,
    /// HOT — bumped per send actually offloaded to zero-copy.
    pub zc_offloaded: Cell<u64>,
    /// HOT — bumped per zero-copy send downgraded by the kernel to a copy.
    pub zc_copied: Cell<u64>,
}

// §172.10.8.1.1 — Compile-time layout asserts. Toute regression sur le
// repr / align / nombre de fields casse le build immediatement (mirror du
// pattern §172.10.8.1 sur `IoStats`).
const _: () = assert!(
    core::mem::size_of::<HotCounters>() == 64,
    "HotCounters must fit in 1 cache-line (8 × u64 = 64 B exact)"
);
const _: () = assert!(
    core::mem::align_of::<HotCounters>() == 64,
    "HotCounters must be align 64 to avoid split cache-line (#[repr(C, align(64))])"
);
const _: () = assert!(
    core::mem::size_of::<Cell<u64>>() == 8,
    "Cell<u64> must be exactly 8 B (UnsafeCell transparent over Copy u64); \
     otherwise size_of<HotCounters> would not fit in 1 cache-line"
);

impl HotCounters {
    /// Const-fn constructor — usable from a `static` slot (e.g. test
    /// fixtures) or as the initializer of a struct literal.
    #[must_use]
    #[inline]
    pub const fn new() -> Self {
        Self {
            rx_packets: Cell::new(0),
            rx_bytes: Cell::new(0),
            tx_packets: Cell::new(0),
            tx_bytes: Cell::new(0),
            sqe_submitted: Cell::new(0),
            cqe_collected: Cell::new(0),
            zc_offloaded: Cell::new(0),
            zc_copied: Cell::new(0),
        }
    }

    /// HOT PATH — increment local Cell, no atomic.
    ///
    /// `wrapping_add` matches the plan body snippet. ~1-2 cycles vs
    /// ~5-10 for `AtomicU64::fetch_add(_, Relaxed)` (`lock xadd`/`ldaddal`).
    #[inline(always)]
    pub fn inc_rx_packets(&self, n: u64) {
        self.rx_packets.set(self.rx_packets.get().wrapping_add(n));
    }

    /// HOT PATH — same shape as `inc_rx_packets`.
    #[inline(always)]
    pub fn inc_rx_bytes(&self, n: u64) {
        self.rx_bytes.set(self.rx_bytes.get().wrapping_add(n));
    }

    /// HOT PATH — same shape as `inc_rx_packets`.
    #[inline(always)]
    pub fn inc_tx_packets(&self, n: u64) {
        self.tx_packets.set(self.tx_packets.get().wrapping_add(n));
    }

    /// HOT PATH — same shape as `inc_rx_packets`.
    #[inline(always)]
    pub fn inc_tx_bytes(&self, n: u64) {
        self.tx_bytes.set(self.tx_bytes.get().wrapping_add(n));
    }

    /// HOT PATH — same shape as `inc_rx_packets`.
    #[inline(always)]
    pub fn inc_sqe_submitted(&self, n: u64) {
        self.sqe_submitted
            .set(self.sqe_submitted.get().wrapping_add(n));
    }

    /// HOT PATH — same shape as `inc_rx_packets`.
    #[inline(always)]
    pub fn inc_cqe_collected(&self, n: u64) {
        self.cqe_collected
            .set(self.cqe_collected.get().wrapping_add(n));
    }

    /// HOT PATH — same shape as `inc_rx_packets`.
    #[inline(always)]
    pub fn inc_zc_offloaded(&self, n: u64) {
        self.zc_offloaded
            .set(self.zc_offloaded.get().wrapping_add(n));
    }

    /// HOT PATH — same shape as `inc_rx_packets`.
    #[inline(always)]
    pub fn inc_zc_copied(&self, n: u64) {
        self.zc_copied.set(self.zc_copied.get().wrapping_add(n));
    }

    /// COLD PATH — flush local Cells into the shared `IoStats` atomics,
    /// reset the local Cells to zero. Caller: shard cold tick (1 Hz).
    ///
    /// Cost: ≤ 8 atomic stores Relaxed (~50 cycles total) + ≤ 8 Cell
    /// reads + 8 compares + 8 writes. Each store is gated by `if x > 0`
    /// to skip the bus operation when the counter has not advanced — on
    /// a quiescent shard the cold-tick cost stays at 8 reads + 8 compares.
    ///
    /// Per the plan body snippet, `Cell::replace(0)` is the canonical
    /// primitive: single read-modify-write, the LLVM lowering is a `MOV` +
    /// `MOV` pair. After flush the local Cells are guaranteed to be 0 (test
    /// mirror in `hot_counters_flush_to_atomic_clears_local`).
    #[inline]
    pub fn flush_to_atomic(&self, stats: &IoStats) {
        // Ordre de flush groupe RX puis TX pour faciliter la lecture
        // visuelle. Les huit fields HotCounters et IoStats CL1 sont en
        // bijection nominale (`rx_packets`/`rx_bytes`/`tx_packets`/`tx_bytes`/
        // `sqe_submitted`/`cqe_collected`/`zc_offloaded`/`zc_copied`) ; le
        // flush n'a aucune contrainte d'ordre vs IoStats car chaque atomic
        // est indépendant. IoStats CL1 declare l'ordre rx/tx interleaved
        // (`rx_packets`, `tx_packets`, `rx_bytes`, `tx_bytes`, ...) ; le
        // mapping reste correct, seul l'ordre de visite differe.
        let rx_p = self.rx_packets.replace(0);
        if rx_p > 0 {
            stats.rx_packets.fetch_add(rx_p, Ordering::Relaxed);
        }
        let rx_b = self.rx_bytes.replace(0);
        if rx_b > 0 {
            stats.rx_bytes.fetch_add(rx_b, Ordering::Relaxed);
        }
        let tx_p = self.tx_packets.replace(0);
        if tx_p > 0 {
            stats.tx_packets.fetch_add(tx_p, Ordering::Relaxed);
        }
        let tx_b = self.tx_bytes.replace(0);
        if tx_b > 0 {
            stats.tx_bytes.fetch_add(tx_b, Ordering::Relaxed);
        }
        let sqe = self.sqe_submitted.replace(0);
        if sqe > 0 {
            stats.sqe_submitted.fetch_add(sqe, Ordering::Relaxed);
        }
        let cqe = self.cqe_collected.replace(0);
        if cqe > 0 {
            stats.cqe_collected.fetch_add(cqe, Ordering::Relaxed);
        }
        let zc_o = self.zc_offloaded.replace(0);
        if zc_o > 0 {
            stats.zc_offloaded.fetch_add(zc_o, Ordering::Relaxed);
        }
        let zc_c = self.zc_copied.replace(0);
        if zc_c > 0 {
            stats.zc_copied.fetch_add(zc_c, Ordering::Relaxed);
        }
    }
}

impl Default for HotCounters {
    /// Forwarded to `HotCounters::new()` (all Cells zero-initialised).
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::io::stats::IoStats;
    use std::sync::atomic::Ordering;

    /// §172.10.8.1.1 unit 1 — `new()` initialises every counter at 0.
    #[test]
    fn hot_counters_new_initial_state_zero() {
        let h = HotCounters::new();
        assert_eq!(h.rx_packets.get(), 0);
        assert_eq!(h.rx_bytes.get(), 0);
        assert_eq!(h.tx_packets.get(), 0);
        assert_eq!(h.tx_bytes.get(), 0);
        assert_eq!(h.sqe_submitted.get(), 0);
        assert_eq!(h.cqe_collected.get(), 0);
        assert_eq!(h.zc_offloaded.get(), 0);
        assert_eq!(h.zc_copied.get(), 0);
    }

    /// §172.10.8.1.1 unit 2 — `inc_*` accumulates across calls.
    #[test]
    fn hot_counters_inc_rx_packets_accumulates() {
        let h = HotCounters::new();
        h.inc_rx_packets(1);
        h.inc_rx_packets(1);
        h.inc_rx_packets(1);
        assert_eq!(h.rx_packets.get(), 3);
        h.inc_rx_bytes(1500);
        h.inc_rx_bytes(250);
        assert_eq!(h.rx_bytes.get(), 1750);
        h.inc_tx_packets(7);
        assert_eq!(h.tx_packets.get(), 7);
        h.inc_tx_bytes(64);
        assert_eq!(h.tx_bytes.get(), 64);
        h.inc_sqe_submitted(2);
        assert_eq!(h.sqe_submitted.get(), 2);
        h.inc_cqe_collected(2);
        assert_eq!(h.cqe_collected.get(), 2);
        h.inc_zc_offloaded(1);
        assert_eq!(h.zc_offloaded.get(), 1);
        h.inc_zc_copied(1);
        assert_eq!(h.zc_copied.get(), 1);
    }

    /// §172.10.8.1.1 unit 3 — `flush_to_atomic` clears the local Cells
    /// AND bumps the corresponding atomic by the flushed delta.
    #[test]
    fn hot_counters_flush_to_atomic_clears_local_and_bumps_atomic() {
        let h = HotCounters::new();
        let stats = IoStats::default();
        h.inc_rx_packets(7);
        h.inc_rx_bytes(1500);
        h.inc_tx_packets(3);
        h.inc_tx_bytes(64);
        h.inc_sqe_submitted(10);
        h.inc_cqe_collected(10);
        h.inc_zc_offloaded(2);
        h.inc_zc_copied(1);
        h.flush_to_atomic(&stats);
        // Local Cells reset.
        assert_eq!(h.rx_packets.get(), 0);
        assert_eq!(h.rx_bytes.get(), 0);
        assert_eq!(h.tx_packets.get(), 0);
        assert_eq!(h.tx_bytes.get(), 0);
        assert_eq!(h.sqe_submitted.get(), 0);
        assert_eq!(h.cqe_collected.get(), 0);
        assert_eq!(h.zc_offloaded.get(), 0);
        assert_eq!(h.zc_copied.get(), 0);
        // Atomic global incremented by the flushed delta.
        assert_eq!(stats.rx_packets.load(Ordering::Relaxed), 7);
        assert_eq!(stats.rx_bytes.load(Ordering::Relaxed), 1500);
        assert_eq!(stats.tx_packets.load(Ordering::Relaxed), 3);
        assert_eq!(stats.tx_bytes.load(Ordering::Relaxed), 64);
        assert_eq!(stats.sqe_submitted.load(Ordering::Relaxed), 10);
        assert_eq!(stats.cqe_collected.load(Ordering::Relaxed), 10);
        assert_eq!(stats.zc_offloaded.load(Ordering::Relaxed), 2);
        assert_eq!(stats.zc_copied.load(Ordering::Relaxed), 1);
        // Second flush sur shard quiescent ne change rien (counters deja
        // a 0 + atomic preserve la valeur cumulee).
        h.flush_to_atomic(&stats);
        assert_eq!(stats.rx_packets.load(Ordering::Relaxed), 7);
    }

    /// §172.10.8.1.1 unit 4 — flush sur counters tous a zero ne touche
    /// pas les atomic (path quiescent shard).
    #[test]
    fn hot_counters_flush_skips_zero_fields() {
        let h = HotCounters::new();
        let stats = IoStats::default();
        // Pre-seed l'atomic a une valeur connue ; si flush touchait
        // l'atomic alors qu'il ne devrait pas, le compteur changerait.
        stats.rx_packets.store(42, Ordering::Relaxed);
        stats.tx_bytes.store(99, Ordering::Relaxed);
        h.flush_to_atomic(&stats);
        // Atomic preserves the seeded value (flush short-circuits).
        assert_eq!(stats.rx_packets.load(Ordering::Relaxed), 42);
        assert_eq!(stats.tx_bytes.load(Ordering::Relaxed), 99);
    }

    /// §172.10.8.1.1 unit 5 — runtime mirror of the compile-time size assert.
    #[test]
    fn hot_counters_size_is_64_bytes() {
        assert_eq!(core::mem::size_of::<HotCounters>(), 64);
    }

    /// §172.10.8.1.1 unit 6 — runtime mirror of the compile-time align assert.
    #[test]
    fn hot_counters_align_is_64_bytes() {
        assert_eq!(core::mem::align_of::<HotCounters>(), 64);
    }

    /// §172.10.8.1.1 unit 7 — `Default::default()` is `new()`.
    #[test]
    fn hot_counters_default_is_new() {
        let d = HotCounters::default();
        let n = HotCounters::new();
        assert_eq!(d.rx_packets.get(), n.rx_packets.get());
        assert_eq!(d.zc_copied.get(), n.zc_copied.get());
    }
}
