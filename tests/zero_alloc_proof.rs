//! §172.9 zero-alloc CI gate — proves the IoStats per-field atomic hot
//! path (writer-side `bump!` macro + reader-side `IoStatsCell::read`)
//! allocates ZERO bytes after warmup.
//!
//! ## Why thread-local counters (Cell<u64>), not global atomics
//!
//! Naive impl `static COUNTING_ACTIVE: AtomicBool` + `static ALLOC_COUNT:
//! AtomicU64` races under `cargo test` in parallel (default `--test-threads`).
//! Each test runs in its own thread but the global atomics are shared — one
//! test disabling tracking while another measures the reset to zero, or
//! polluting the counter. Symptom: intermittent flakiness (~5% failure rate
//! under `--test-threads=8`).
//!
//! Fix (plan §172.9 « Counting allocator : thread-local, pas global »
//! subsection): thread-local counters via `Cell`. Each thread accesses
//! only its own slot — no borrow conflict, zero overhead in inactive mode
//! (branch predict on `active.get()` always false outside the proof
//! window).
//!
//! ## Hot path covered
//!
//! Plan §172.9 « Test zero_alloc_proof — CI gate » subsection describes 6
//! categories of CQEs simulated on the hot path (cf. the enumerated list
//! `route_packet`/`process_dirty`/`flush_tx`/`fire_timers`/`drain_cqes`
//! with sub-CQEs main+NOTIF+RECV). §172.9 Step 1 limits the surface to:
//! per-field atomic store + load (the IoStats data path) — the canonical
//! writer pattern via `bump!` and the canonical reader pattern via
//! `IoStatsCell::read()`. Backend integration (mock backend CQE injection)
//! is reserved for §172.10 (BAIFC controller wiring) which consumes IoStats.
//!
//! ## Parallel-friendliness regression guard
//!
//! Plan §172.9 « Validation empirique : 10 runs consecutifs » paragraph —
//! 10 consecutive runs under `cargo test --test zero_alloc_proof
//! --test-threads=8` must pass 10/10. Multi-tick test under
//! `--test-threads=8` has no race thanks to the thread-local design.

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::sync::atomic::Ordering;

use zero_io::bump;
use zero_io::io::stats::{IoStats, IoStatsCell, IoStatsSnapshot};

thread_local! {
    /// Counter incremented on each `alloc()` / `realloc()` while
    /// `LOCAL_COUNTING_ACTIVE.get() == true`. `Cell<u64>` suffices — no
    /// borrow conflict possible (single-thread access).
    static LOCAL_ALLOC_COUNT: Cell<u64> = const { Cell::new(0) };
    /// Gate flag — when false, the allocator is a transparent passthrough.
    /// `Cell<bool>` zero-overhead branch predict (always false outside the
    /// proof window).
    static LOCAL_COUNTING_ACTIVE: Cell<bool> = const { Cell::new(false) };
}

/// Counting allocator that wraps `System` and increments
/// `LOCAL_ALLOC_COUNT` on alloc/realloc when `LOCAL_COUNTING_ACTIVE` is set.
struct CountingAllocator;

unsafe impl GlobalAlloc for CountingAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        LOCAL_COUNTING_ACTIVE.with(|active| {
            if active.get() {
                LOCAL_ALLOC_COUNT.with(|c| c.set(c.get() + 1));
            }
        });
        System.alloc(layout)
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // Pas de count sur dealloc — le test mesure l'absence d'allocation
        // (pas le bilan net). Free path est lui-même no-op pour le compteur.
        System.dealloc(ptr, layout)
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        LOCAL_COUNTING_ACTIVE.with(|active| {
            if active.get() {
                LOCAL_ALLOC_COUNT.with(|c| c.set(c.get() + 1));
            }
        });
        System.alloc_zeroed(layout)
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        LOCAL_COUNTING_ACTIVE.with(|active| {
            if active.get() {
                LOCAL_ALLOC_COUNT.with(|c| c.set(c.get() + 1));
            }
        });
        System.realloc(ptr, layout, new_size)
    }
}

#[global_allocator]
static GLOBAL: CountingAllocator = CountingAllocator;

/// Helper — resets the thread-local counter and activates tracking.
fn start_counting() {
    LOCAL_ALLOC_COUNT.with(|c| c.set(0));
    LOCAL_COUNTING_ACTIVE.with(|c| c.set(true));
}

/// Helper — disables tracking, returns the final counter value.
fn stop_counting() -> u64 {
    LOCAL_COUNTING_ACTIVE.with(|c| c.set(false));
    LOCAL_ALLOC_COUNT.with(|c| c.get())
}

/// §172.9 zero_alloc_proof 1 — `bump!(field)` increment is alloc-free.
#[test]
fn bump_increment_zero_alloc() {
    let cell = IoStatsCell::default();

    // Warmup (cell construction, any latent allocations).
    crate::bump!(cell.rx_packets);
    let _ = cell.read();

    // Counter active period: 100 ticks.
    start_counting();
    for _ in 0..100 {
        bump!(cell.rx_packets);
        bump!(cell.tx_packets);
        bump!(cell.rx_bytes, 1500u64);
        bump!(cell.tx_bytes, 1500u64);
        bump!(cell.sqe_submitted);
        bump!(cell.cqe_collected);
        bump!(cell.sq_full_ticks);
        bump!(cell.timer_wheel_fast_forward);
    }
    let allocs = stop_counting();

    assert_eq!(
        allocs, 0,
        "100 ticks × 8 bump! ops must allocate 0 bytes — got {allocs}"
    );

    // Sanity: counters effectively incremented (otherwise dead code).
    assert_eq!(cell.rx_packets.load(Ordering::Relaxed), 101);
    assert_eq!(cell.tx_packets.load(Ordering::Relaxed), 100);
}

/// §172.9 zero_alloc_proof 2 — `IoStatsCell::read()` snapshot is alloc-free.
#[test]
fn snapshot_read_zero_alloc() {
    let cell = IoStatsCell::default();
    bump!(cell.rx_packets, 42u64);
    bump!(cell.tx_packets, 17u64);

    // Warmup
    let _ = cell.read();

    start_counting();
    let snap = cell.read();
    let allocs = stop_counting();

    assert_eq!(
        allocs, 0,
        "IoStatsCell::read() must allocate 0 — got {allocs}"
    );
    assert_eq!(snap.rx_packets, 42);
    assert_eq!(snap.tx_packets, 17);
}

/// §172.9 zero_alloc_proof 3 — `IoStatsSnapshot::load_relaxed` direct call
/// is alloc-free (POD construction without intermediate Vec/Box).
#[test]
fn snapshot_load_relaxed_zero_alloc() {
    let stats = IoStats::default();
    bump!(stats.rx_packets, 7u64);
    bump!(stats.zc_offloaded, 3u64);

    // Warmup
    let _ = IoStatsSnapshot::load_relaxed(&stats);

    start_counting();
    for _ in 0..100 {
        let _snap = IoStatsSnapshot::load_relaxed(&stats);
    }
    let allocs = stop_counting();

    assert_eq!(
        allocs, 0,
        "100 × IoStatsSnapshot::load_relaxed must allocate 0 — got {allocs}"
    );
}

/// §172.9 zero_alloc_proof 4 — Concurrent writer + reader hot path
/// is alloc-free. Single-writer shard `bump!` + single-reader monitoring
/// `read()` interleaved.
#[test]
fn concurrent_writer_reader_zero_alloc() {
    use std::sync::Arc;
    use std::thread;

    let cell = Arc::new(IoStatsCell::default());

    // Warmup with 1 cycle on each side.
    bump!(cell.rx_packets);
    let _ = cell.read();

    // Writer + reader threads do NOT share the thread-local counter ;
    // each thread tracks its own allocs. Test-thread must not allocate
    // either (the spawn allocates, but we measure inside the closure
    // post-warmup).
    let writer_cell = Arc::clone(&cell);
    let reader_cell = Arc::clone(&cell);

    let writer = thread::spawn(move || {
        // Pre-spawn allocs ignored ; track only the inner loop.
        start_counting();
        for _ in 0..1000 {
            bump!(writer_cell.rx_packets);
            bump!(writer_cell.rx_bytes, 64u64);
        }
        stop_counting()
    });
    let reader = thread::spawn(move || {
        start_counting();
        for _ in 0..1000 {
            let _ = reader_cell.read();
        }
        stop_counting()
    });

    let writer_allocs = writer.join().unwrap();
    let reader_allocs = reader.join().unwrap();

    assert_eq!(
        writer_allocs, 0,
        "writer 1000 × bump! must allocate 0 — got {writer_allocs}"
    );
    assert_eq!(
        reader_allocs, 0,
        "reader 1000 × read() must allocate 0 — got {reader_allocs}"
    );
    // Sanity: writer effectively wrote.
    assert_eq!(cell.rx_packets.load(Ordering::Relaxed), 1001);
}

/// §172.9 zero_alloc_proof 5 — Saturating arithmetic in `bump!` is
/// alloc-free even at u64::MAX boundary.
#[test]
fn bump_saturating_at_max_zero_alloc() {
    let stats = IoStats::default();
    stats.rx_packets.store(u64::MAX - 1, Ordering::Relaxed);

    // Warmup.
    bump!(stats.rx_packets);

    start_counting();
    for _ in 0..100 {
        bump!(stats.rx_packets);
    }
    let allocs = stop_counting();

    assert_eq!(
        allocs, 0,
        "100 × bump! at u64 MAX boundary must allocate 0 — got {allocs}"
    );
    assert_eq!(stats.rx_packets.load(Ordering::Relaxed), u64::MAX);
}
