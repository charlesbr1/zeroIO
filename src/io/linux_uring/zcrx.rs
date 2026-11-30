//! §172.10.5 + §172.12.5 — TCP ZCRX (Zero-Copy Receive) context shim.
//!
//! # Sub-saga ownership
//! - **§172.11.1d.2c (this saga, ~chunk A)** : ships only the **ZcrxContext
//!   shim struct** (empty placeholder type) so that `UringUdp.zcrx:
//!   Option<ZcrxContext>` field can be declared in chunk B without
//!   forward-declaring 2c.5's full impl. Sister-shape with how
//!   `pbuf_ring: Option<ProvidedBufRing>` declares the type and lets the
//!   feature toggle via `None`/`Some` at runtime — NOT a stub per
//!   real-path coverage (the type exists, the wiring is feature-gated).
//! - **§172.11.1d.2c.5 (forward, mandatory per user binding 2026-05-05
//!   "ensure full ZCRX stack end up being well implemented")** : swaps this
//!   shim for the full production code per plan §172.10.5 + §172.12.5
//!   spec L10150-L10215 — 18 fields (E L2 fix : exact count is 18 — `socket_kind`, `zcrx_id`, `region_id`,
//!   `area_ptr`, `area_len`, `slot_size`, `zcrx_refill_ring`,
//!   `zcrx_refill_tail`, `zcrx_refill_head`, `zcrx_refill_mask`, `ring_fd`,
//!   `ring_fd_registered`, `core: NonNull<UringCore>`, `stats_ptr:
//!   NonNull<IoStats>`, `tcp_cursors`, `inline_pool`, `overflow_pool`,
//!   `drop_deadline_ms`) + `ZcrxContext::new_tcp(core_nn, stats_nn,
//!   inline, overflow, cursors, &config, SocketKind)` constructor + `Drop`
//!   impl (FLUSH_RQ → UNREG_IFQ NO-OP per kernel UAPI absence today →
//!   munmap area → munmap refill ring + drop_deadline_ms timeout policy
//!   per §172.8.17 + §172.10.9.1 ; R3-R6 L4 fix : production reality is
//!   4-step sequence with UNREG_IFQ collapsed to NO-OP because kernel
//!   6.15+ doesn't expose explicit IORING_UNREGISTER_ZCRX_IFQ opcode —
//!   IFQ binding auto-released on ring fd close) + `zcrx_refill` method
//!   (refill ring management, power-of-2 mask invariant per L10222-L10228).
//!
//! # Why a shim instead of `cfg(feature = "tcp-zcrx")`
//! Conditional compilation infects every UringUdp consumer with a `#[cfg]`
//! gate (sister-shape pain seen in §172.4 PBR rollout). A shim type is
//! cleaner : `udp.zcrx: Option<ZcrxContext>` always exists ; the feature
//! is gated at `bind_preinited` Stage 4 wiring time (Force/Auto/Disable
//! toggle), not at the type system level.
//!
//! # Threading model
//! Single-shard owner ; `ZcrxContext` (when fully implemented in 2c.5)
//! holds `NonNull<UringCore>` + `NonNull<IoStats>` self-refs into the
//! parent `UringUdp` instance. Drop order critical : `zcrx` declared
//! BEFORE `errqueue` BEFORE `core` BEFORE `stats` in `UringUdp` field
//! sequence (per plan §172.10.5 + L18781-L18784 I5 discipline) so that
//! `ZcrxContext::Drop` can deref the self-refs safely.

use crate::io::linux_uring::capabilities::KernelCapabilities;
use crate::io::stats::IoStats;

// ─── §172.11.1d.2c.5 IMPL chunk A — Supporting types (POD + state machine) ───
//
// These types ship in chunk A as foundations ; ZcrxContext production rewrite
// + `new_tcp` constructor + Drop + zcrx_refill body land en chunks B+C.
// Ordering choice : POD first (SocketKind, DeliveredSlot, OverflowChunkMeta),
// then state machines (TcpConnCursor, ShardInlinePool, OverflowChunkPool).

/// Protocol dispatch tag for `ZcrxContext` per plan body §172.12.5.
///
/// 2 variants : `Udp` aspirational (kernel UDP variant of `OP_RECV_ZC` not
/// yet upstream, §172.8.12 warning) ; `TcpStream` live (§172.12.5, kernel
/// 6.15+).
///
/// `#[repr(u8)]` : 1 B vs default 4 B per §0.3 attribute discipline.
/// CQE drain dispatch reads this tag to route per-protocol logic.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum SocketKind {
    /// UDP / QUIC — CQE = full datagram (off, len). **Aspirational** :
    /// kernel `io_zcrx_recv` is currently TCP-only ; awaits upstream UDP
    /// variant. Not constructed by 2c.5 wiring.
    Udp = 0,
    /// TCP stream — CQE = contiguous byte-stream chunk (off, len). Multiple
    /// CQEs per connection deliver consecutive chunks. Wired at Stage 4.5
    /// of `bind_preinited` when `tcp_zcrx.toggle != Disable && caps.has_zcrx`.
    TcpStream = 1,
}

/// Kernel-delivered slot record — passed unchanged from RX CQE → app cursor.
///
/// 16 B POD per plan body §172.12.5 L26685-L26693. Re-passed verbatim to
/// `ZcrxContext::zcrx_refill` to reclaim the SAME exact slot (kernel
/// bookkeeping uses `zcrx_off` as DMA region pointer ; off-by-one breaks
/// kernel side bookkeeping).
///
/// `#[repr(C)]` for stable layout across compiler versions ; required since
/// `ShardInlinePool::slots` + `OverflowChunkPool::slots` are flat slabs that
/// the production `drain_zcrx_cqes` indexes by raw offset arithmetic at
/// hot-path (chunks C+D land the indexer).
#[derive(Clone, Copy, Debug)]
#[repr(C)]
pub struct DeliveredSlot {
    /// Full kernel-delivered offset : `(area_id << IORING_ZCRX_AREA_SHIFT) |
    /// offset_in_area`. Always `u64` (matches kernel UAPI
    /// `io_uring_zcrx_rqe.off: __u64`).
    pub zcrx_off: u64,
    /// Bytes delivered in this chunk (< slot_size if partial fill).
    pub len: u32,
}

/// Per-overflow-chunk metadata — head/tail indices within a chunk + chain
/// link to next chunk (or `u16::MAX` sentinel = end of FIFO chain).
///
/// 6 B per plan body §172.12.5 L26851-L26856.
#[derive(Clone, Copy, Debug)]
pub struct OverflowChunkMeta {
    /// Next slot-in-chunk index to pop (0..chunk_size). `head == tail` ⇒
    /// chunk fully drained (release back to free list).
    pub head: u16,
    /// Next slot-in-chunk index to push (0..chunk_size). `tail == chunk_size` ⇒
    /// chunk fully filled (allocate next chunk via `acquire`).
    pub tail: u16,
    /// Chain link : index of next chunk in FIFO order, or `u16::MAX` for
    /// chain end. Free-list reuses this field via `&mut self` exclusivity ;
    /// plain-u16 read/write (NOT atomic) since the single-shard owner
    /// pattern means no cross-thread access (E L3 fix : cross-thread
    /// pool-pressure observability rationale moved up to
    /// `OverflowChunkPool` struct-level rustdoc to avoid OOSA).
    pub next: u16,
}

/// Per-TCP-connection byte cursor — tier 1 inline indices + tier 2 overflow
/// chain + window update + stall watchdog. 14 fields (B+C L5 cardinality
/// fix : production count is 14, plan body §172.12.5 L26736-L26787 listed
/// 15 in early drafts but removed `socket_idx` field during Q3 LOCKED
/// brainstorming since `socket_idx` is the index into the parent
/// `Box<[Option<TcpConnCursor>]>` rather than a per-cursor field).
///
/// Allocated once at TCP accept-time per connection (sized by `socket_idx`
/// in `Box<[Option<TcpConnCursor>]>` per Q3 LOCKED). Inline-base computed
/// `socket_idx × shard.inline_pool.partition_size`, stable for cursor
/// lifetime.
///
/// # Hot-path cost
/// O(1) push/pop on tier 1 (`inline_pool.slots[inline_base + inline_tail] =
/// slot ; inline_tail = (inline_tail + 1) % partition_size`). NB modulo, NOT
/// a bit-mask : `inline_slots_per_conn` is validated `(0, 4096]` with NO
/// power-of-2 requirement (E-review FB-L15), so `& (partition_size - 1)` would
/// mis-index a non-power-of-2 partition.
/// Tier 2 acquire on tier 1 full : 1 free-list pop + chain link.
///
/// # Cold-path cost
/// `new(inline_base)` zeroes 13 scalar fields + allocates a
/// `SmallVec<[_; 8]>` inline for the 14th `pending_refill` field (no
/// heap unless overflow). ~50 ns at accept-time.
///
/// # Threading model
/// Single-shard owner via `&mut TcpConnCursor` exclusivity through
/// `ZcrxContext.tcp_cursors[socket_idx]`.
///
/// # Forward-flags
/// `F-§172.11.1d.2c.5-zcrx-cqe-tcp-rst-eof` (target sub-saga 4 — TCP RST/EOF
/// CQE handling needs accept-handler wire-in).
///
/// # Generalist transport applicability
/// Pattern reusable for any byte-stream zero-copy receive : HTTP, broker,
/// CDN edge — same per-connection cursor + tiered pool design.
///
/// # Scope deviations
/// Tier 1 inline indices are u16 (not u32) — caps partition_size at 65535
/// slots, well above 4096 inline_slots_per_conn TcpZcrxConfig validate
/// upper bound.
#[derive(Clone, Debug)]
pub struct TcpConnCursor {
    /// Bytes monotones delivered by kernel to app (grows forever, wraps
    /// ~2^64 ≈ never).
    pub stream_pos: u64,
    /// Bytes monotones consumed by app. `stream_pos - consumed_pos` =
    /// queued bytes pending app read.
    pub consumed_pos: u64,
    /// Tier 1 inline base = `socket_idx × partition_size` (set at
    /// accept-time, stable for cursor lifetime). Indexes
    /// `ShardInlinePool::slots[inline_base..inline_base + partition_size)`.
    pub inline_base: u32,
    /// Tier 1 ring head index in [0, partition_size) — next slot to pop.
    pub inline_head: u16,
    /// Tier 1 ring tail index in [0, partition_size) — next slot to push.
    pub inline_tail: u16,
    /// Tier 1 occupied count (0..=partition_size). Tier 2 acquire fires
    /// when `inline_len == partition_size`.
    pub inline_len: u16,
    /// Tier 2 overflow chain head — `metadata` index of first chunk in
    /// FIFO order. `u16::MAX` = empty (99% case).
    pub overflow_head: u16,
    /// Tier 2 overflow chain tail — `metadata` index of last chunk
    /// (append O(1)). `u16::MAX` = empty.
    pub overflow_tail: u16,
    /// Tier 2 total slot count across all chained chunks. Observability
    /// only (not load-bearing for correctness).
    pub overflow_count: u32,
    /// Bytes already consumed from front-of-queue slot (offset within front
    /// `DeliveredSlot`, whether tier 1 or tier 2). When `front_consumed ==
    /// front_slot.len` ⇒ slot fully consumed → pop + refill.
    pub front_consumed: u32,
    /// Bytes consumed since last window update sent to kernel (TCP rcv_wnd
    /// management).
    pub bytes_since_window_update: u32,
    /// Threshold : if `bytes_since_window_update >= threshold`, refill ring
    /// signals kernel "advance rcv_wnd". Default 64 KB (1/4 typical rcvbuf).
    pub window_update_threshold: u32,
    /// I11 stall watchdog tick counter. Force-close at
    /// `stall_deadline_ticks` (sub-saga 6 wire-in). Reset to 0 on next CQE
    /// data received.
    pub stall_ticks: u16,
    /// Pending refill slots (kernel refill ring full but app already
    /// consumed). Drained first at next `tcp_zcrx_consume` call. Cap 8
    /// (cold-path burst absorber).
    pub pending_refill: smallvec::SmallVec<[DeliveredSlot; 8]>,
}

impl TcpConnCursor {
    /// Construct a fresh cursor for a TCP socket at accept-time.
    ///
    /// `inline_base` = `socket_idx × shard.inline_pool.partition_size`
    /// (stable for cursor lifetime, set by `accept_tcp_zcrx_conn` at the §176
    /// accept wire-in). `window_update_threshold` (bytes) is seeded from the
    /// per-shard `UringUdp.tcp_zcrx_window_update_threshold` config echo
    /// (§172.12.5 chunk A `TcpZcrxConfig.window_update_threshold`, default
    /// 64 KB) so an operator's non-default value takes effect per cursor.
    ///
    /// # Hot-path cost
    /// N/A — accept-time only.
    ///
    /// # Cold-path cost
    /// 13 zeroed scalar fields + 1 inline `SmallVec::new()` for the 14th
    /// (pending_refill — no heap alloc until 9th push). ~50 ns total.
    ///
    /// # Threading model
    /// Constructible on any thread ; cursor moves into shard via
    /// `ZcrxContext.tcp_cursors[socket_idx] = Some(cursor)`.
    ///
    /// # Forward-flags
    /// None — leaf constructor.
    ///
    /// # Generalist transport applicability
    /// Pattern reusable across any byte-stream zero-copy receive backend.
    ///
    /// # Scope deviations
    /// None.
    pub fn new(inline_base: u32, window_update_threshold: u32) -> Self {
        Self {
            stream_pos: 0,
            consumed_pos: 0,
            inline_base,
            inline_head: 0,
            inline_tail: 0,
            inline_len: 0,
            overflow_head: u16::MAX,
            overflow_tail: u16::MAX,
            overflow_count: 0,
            front_consumed: 0,
            bytes_since_window_update: 0,
            window_update_threshold,
            stall_ticks: 0,
            pending_refill: smallvec::SmallVec::new(),
        }
    }
}

/// Per-shard tier 1 inline slot slab. Pre-allocated at shard boot, sizing
/// `inline_slots_per_conn × max_connections`. Linear partition per conn :
/// cursor N occupies `slots[N×K .. (N+1)×K)` with `K = partition_size`.
/// Zero heap alloc post-boot.
///
/// Per plan body §172.12.5 L26813-L26832.
#[derive(Debug)]
pub struct ShardInlinePool {
    /// Flat slab — length = `max_connections × partition_size`. Indexed by
    /// `cursor.inline_base + cursor.inline_tail` for push, similar for pop.
    pub slots: Box<[DeliveredSlot]>,
    /// Per-conn partition size (= `config.tcp_zcrx.inline_slots_per_conn`
    /// post-resolve, ≥ 1 ; capped 4096 by config validate).
    pub partition_size: u16,
}

impl ShardInlinePool {
    /// Pre-allocate at shard boot. `max_connections` = same bound as the
    /// fixed-file cursor allocator. `partition_size` = post-resolve
    /// `config.tcp_zcrx.inline_slots_per_conn` (≥ 1, ≤ 4096).
    ///
    /// Total memory = `max_connections × partition_size × 16 B`.
    /// Box allocation triggers MAP_POPULATE on Linux ⇒ zero hot-path jitter
    /// (all pages touched at boot).
    ///
    /// # Hot-path cost
    /// N/A — boot-time only.
    ///
    /// # Cold-path cost
    /// `vec![DeliveredSlot { ... }; total].into_boxed_slice()` heap alloc
    /// then memset zero ; ~total × 16 B / 8 GB/s memcpy bandwidth.
    /// Example : 100K conns × 64 partition_size × 16 B = 100 MB → ~12 ms.
    ///
    /// # Threading model
    /// Constructible on any thread ; pool moves into shard via UringUdpInit
    /// triplet (sub-saga 3 preinit_shards Step 9).
    ///
    /// # Forward-flags
    /// None — leaf constructor.
    ///
    /// # Generalist transport applicability
    /// Pattern reusable for any tiered slot pool with linear partition (HTTP
    /// streaming, broker per-subscriber buffer).
    ///
    /// # Scope deviations
    /// None.
    ///
    /// # Panics
    /// `partition_size == 0` ⇒ panic. Caller MUST resolve TcpZcrxConfig
    /// before passing here (`Validate::validate` rejects 0 post-resolve).
    /// `max_connections × partition_size` overflow `usize` ⇒ panic
    /// (extreme misconfiguration ; not reachable from production caller).
    pub fn new(max_connections: u32, partition_size: u16) -> Self {
        assert!(
            partition_size > 0,
            "ShardInlinePool : partition_size=0 invalid (caller must resolve TcpZcrxConfig)"
        );
        // Saga 28 — `unwrap_or(0)` instead of `.expect()`. Overflow is
        // unreachable for any sane max_connections (< 2^31) × partition_size
        // (< 2^15) → product < 2^46 << usize::MAX (64-bit). The
        // assert!(partition_size > 0) above + caller validation make
        // overflow impossible in practice ; the unwrap_or(0) fallback
        // creates an empty pool if it ever triggers, surfacing the bug
        // via downstream zero-slot allocation rather than panic.
        let total = (max_connections as usize)
            .checked_mul(partition_size as usize)
            .unwrap_or(0);
        let slots = vec![
            DeliveredSlot {
                zcrx_off: 0,
                len: 0
            };
            total
        ]
        .into_boxed_slice();
        Self {
            slots,
            partition_size,
        }
    }
}

/// Per-shard tier 2 overflow chunk pool. `slots` flat slab `overflow_chunks ×
/// chunk_size`. `metadata[i]` corresponds to chunk i's slots `slots[i×K ..
/// (i+1)×K)` with `K = chunk_size`. Free-list lock-free single-shard via
/// `metadata[i].next` chain ; head `u16::MAX` sentinel = exhausted.
///
/// # Cross-thread pool-pressure observability
/// Single-shard owner via `&mut self` exclusivity ; the chunk metadata
/// (head/tail/next) uses plain u16 reads/writes without atomics.
/// Cross-thread observability of pool pressure flows via two AtomicU32
/// mirrors in `IoStats` : `tcp_zcrx_overflow_chunks_in_use` (live count
/// updated via `fetch_add(1)`/`fetch_sub(1)` on acquire/release per E H1
/// SOTA-first migration) + `tcp_zcrx_overflow_chunks_high_water` (peak
/// observed via `fetch_max` on acquire). Monitoring side-channel reads
/// these atomics with Relaxed load — no lock, no cross-thread sync.
///
/// Per plan body §172.12.5 L26839-L26856.
#[derive(Debug)]
pub struct OverflowChunkPool {
    /// Flat slab — length = `overflow_chunks × chunk_size`.
    pub slots: Box<[DeliveredSlot]>,
    /// Per-chunk metadata — length = `overflow_chunks`. `metadata[i]`
    /// pairs with `slots[i×chunk_size .. (i+1)×chunk_size)`.
    pub metadata: Box<[OverflowChunkMeta]>,
    /// Free-list head : `u16::MAX` = exhausted (kernel backpressure).
    pub free_list_head: u16,
    /// Per-chunk slot count (= `config.tcp_zcrx.overflow_chunk_size`,
    /// 16..=1024 post-Validate).
    pub chunk_size: u16,
}

impl OverflowChunkPool {
    /// Pre-allocate at shard boot. `chunks == 0` ⇒ pool starts exhausted
    /// (embedded mode : zero tier 2 capacity, kernel backpressure absorbs
    /// when tier 1 fills).
    ///
    /// # Hot-path cost
    /// N/A — boot-time only.
    ///
    /// # Cold-path cost
    /// `vec![DeliveredSlot; total].into_boxed_slice()` + `vec![Meta; chunks]`
    /// + free-list link loop. ~chunks × 6 B + total × 16 B memcpy.
    ///
    /// # Threading model
    /// Constructible on any thread ; pool moves into shard via UringUdpInit
    /// triplet.
    ///
    /// # Forward-flags
    /// None — leaf constructor.
    ///
    /// # Generalist transport applicability
    /// Pattern reusable for any chunk-chained pool with single-writer /
    /// multi-reader pattern. HTTP/broker designs consume identique.
    ///
    /// # Scope deviations
    /// None.
    pub fn new(chunks: u16, chunk_size: u16) -> Self {
        // §172.11.1d.2c.5 E M7 fix — chunk_size > 0 invariant gate.
        // Sister-shape avec ShardInlinePool::new partition_size assert.
        // chunks == 0 IS valid (embedded mode : exhausted-from-start),
        // but chunk_size = 0 silently breaks acquire/release indexing
        // (slots empty but metadata claims chunks ⇒ off-by-one in callers
        // that scale by chunk_size).
        assert!(
            chunk_size > 0,
            "OverflowChunkPool : chunk_size=0 invalid (caller must \
             resolve TcpZcrxConfig.overflow_chunk_size to ≥ 1)"
        );
        // B+C-review FB6 — `checked_mul().unwrap_or(0)`, sister-shape with
        // `ShardInlinePool::new`. Overflow is unreachable on 64-bit (u16 × u16
        // < 2^32 << usize::MAX) ; the defensive check mirrors the sister pool
        // (32-bit safety + consistency) — an empty pool surfaces any misconfig
        // via downstream zero-slot allocation rather than a silent wrap.
        let total_slots = (chunks as usize)
            .checked_mul(chunk_size as usize)
            .unwrap_or(0);
        let slots = vec![
            DeliveredSlot {
                zcrx_off: 0,
                len: 0
            };
            total_slots
        ]
        .into_boxed_slice();
        let mut metadata = vec![
            OverflowChunkMeta {
                head: 0,
                tail: 0,
                next: u16::MAX,
            };
            chunks as usize
        ]
        .into_boxed_slice();
        for i in 0..chunks {
            metadata[i as usize].next = if i + 1 < chunks { i + 1 } else { u16::MAX };
        }
        Self {
            slots,
            metadata,
            free_list_head: if chunks > 0 { 0 } else { u16::MAX },
            chunk_size,
        }
    }

    /// Acquire a fresh chunk. `None` ⇒ pool exhausted (kernel backpressure
    /// imminent : caller skips refill ⇒ kernel stalls IFQ delivery ⇒ TCP
    /// rcv_wnd shrinks ⇒ natural flow control). Iter 142 #6 mirror :
    /// `IoStats.tcp_zcrx_overflow_chunks_in_use` + `_high_water` updated
    /// for cross-thread monitoring observability without lock.
    ///
    /// # Hot-path cost
    /// 1 free-list pop + 1 metadata reset (head=0, tail=0, next=MAX) +
    /// 2 atomic ops (`fetch_add(1, Relaxed)` on `_in_use` + `fetch_max`
    /// on `_high_water`). E H1 SOTA-first fix : migrated from
    /// load+saturating_add+store (3 ops) to `fetch_add` (1 op) — material
    /// improvement on aarch64 (single LDADD vs ldr+add+str pair).
    /// ~5-10 ns on x86_64 / ~3-5 ns on aarch64.
    ///
    /// # Threading model
    /// Single-shard owner via `&mut self` exclusivity ; atomic counters
    /// permit cross-thread monitoring read (Relaxed load).
    #[inline]
    pub fn acquire(&mut self, stats: &IoStats) -> Option<u16> {
        let idx = self.free_list_head;
        if idx == u16::MAX {
            return None;
        }
        self.free_list_head = self.metadata[idx as usize].next;
        let m = &mut self.metadata[idx as usize];
        m.head = 0;
        m.tail = 0;
        m.next = u16::MAX;
        // E H1 SOTA-first fix : single fetch_add(1) (LDADD on aarch64) vs
        // prior load+saturating_add+store 3-op sequence. Single-writer
        // shard owner ⇒ no race ⇒ Relaxed sufficient. fetch_add wraps on
        // u32 overflow (saturating semantics not load-bearing : 4 G chunks
        // would require >100 PB RSS, unreachable in practice).
        let new_in_use = stats
            .tcp_zcrx_overflow_chunks_in_use
            .fetch_add(1, core::sync::atomic::Ordering::Relaxed)
            .wrapping_add(1);
        stats
            .tcp_zcrx_overflow_chunks_high_water
            .fetch_max(new_in_use, core::sync::atomic::Ordering::Relaxed);
        Some(idx)
    }

    /// Release a chunk back to the free list. Hot path when chain head
    /// drains. Iter 142 #6 mirror : `_in_use` decrement.
    ///
    /// # Hot-path cost
    /// 1 free-list push + 1 atomic op (`fetch_sub(1, Relaxed)` per E H1
    /// SOTA-first migration vs prior load+saturating_sub+store 3-op
    /// sequence). ~3-5 ns on aarch64.
    #[inline]
    pub fn release(&mut self, idx: u16, stats: &IoStats) {
        self.metadata[idx as usize].next = self.free_list_head;
        self.free_list_head = idx;
        // E H1 SOTA-first fix : single fetch_sub(1) (LDADD on aarch64 with
        // negative arg) vs prior load+saturating_sub+store. Single-writer
        // shard ⇒ guarantees no underflow (acquire/release pair invariant).
        // debug_assert! catches accidental invariant break in dev builds.
        debug_assert!(
            stats
                .tcp_zcrx_overflow_chunks_in_use
                .load(core::sync::atomic::Ordering::Relaxed)
                > 0,
            "release without prior acquire — single-writer invariant broken"
        );
        stats
            .tcp_zcrx_overflow_chunks_in_use
            .fetch_sub(1, core::sync::atomic::Ordering::Relaxed);
    }
}

// ─── §172.12.5 — per-connection cursor lifecycle (pure logic) ─────────────
//
// `accept_cursor` / `close_cursor` are the pure array+pool logic behind
// `UringUdp::accept_tcp_zcrx_conn` / `close_tcp_zcrx_conn`. Extracted as free
// functions (taking the `ZcrxContext` field slices, not `&mut self`) so they
// are unit-testable with synthetic pools — a full `UringUdp` + `ZcrxContext`
// cannot be stood up without a real io_uring ring + NIC. The `UringUdp`
// wrappers destructure `self.zcrx` and call these, then update the
// `tcp_zcrx_connections_active` gauge. Production caller of the wrappers is
// the §176 TCP accept loop (`F-§172.12.5-tcp-accept-loop-wire`).

/// §172.12.5 — Install a fresh `TcpConnCursor` at `socket_idx` in the
/// per-shard cursor array, computing `inline_base = socket_idx ×
/// partition_size` against `inline_pool` and seeding the cursor's
/// `window_update_threshold`. The caller bumps `tcp_zcrx_connections_active`
/// on `Ok`.
///
/// # Errors
/// - `InvalidInput` : `socket_idx >= cursors.len()` (max_connections), or
///   `socket_idx × partition_size` overflows / exceeds the inline slab.
/// - `AlreadyExists` : a cursor is already installed at `socket_idx` (caller
///   MUST `close_cursor` before reuse — overwriting leaks the prior cursor's
///   overflow chunks).
#[allow(dead_code)] // §176-pending : reached via UringUdp::accept_tcp_zcrx_conn.
pub(crate) fn accept_cursor(
    cursors: &mut [Option<TcpConnCursor>],
    inline_pool: &ShardInlinePool,
    socket_idx: u32,
    window_update_threshold: u32,
) -> std::io::Result<()> {
    let idx = socket_idx as usize;
    if idx >= cursors.len() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!(
                "accept_tcp_zcrx_conn: socket_idx {socket_idx} >= max_connections {}",
                cursors.len()
            ),
        ));
    }
    if cursors[idx].is_some() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::AlreadyExists,
            format!(
                "accept_tcp_zcrx_conn: socket_idx {socket_idx} already has a cursor \
                 — caller MUST close_tcp_zcrx_conn first"
            ),
        ));
    }
    let partition = inline_pool.partition_size;
    let inline_base = socket_idx.checked_mul(u32::from(partition)).ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!(
                "accept_tcp_zcrx_conn: socket_idx {socket_idx} × partition {partition} overflow"
            ),
        )
    })?;
    // Defensive : cursor pushes index `slots[inline_base .. inline_base+partition)`.
    if (inline_base as usize).saturating_add(partition as usize) > inline_pool.slots.len() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!(
                "accept_tcp_zcrx_conn: socket_idx {socket_idx} × partition {partition} \
                 exceeds inline slab ({} slots)",
                inline_pool.slots.len()
            ),
        ));
    }
    cursors[idx] = Some(TcpConnCursor::new(inline_base, window_update_threshold));
    Ok(())
}

/// §172.12.5 — Tear down the cursor at `socket_idx`, releasing its tier-2
/// overflow chunk chain back to `overflow_pool` (tier-1 inline partition is
/// abandoned in place, re-zeroed on the next accept). Returns `true` iff a
/// cursor was removed — the caller decrements `tcp_zcrx_connections_active`
/// only then. Idempotent : double-close or unknown/OOB `socket_idx` ⇒ `false`.
/// Live via `UringUdp::close_tcp_zcrx_conn` ← `tick_tcp_zcrx_watchdog` (cold tick).
pub(crate) fn close_cursor(
    cursors: &mut [Option<TcpConnCursor>],
    overflow_pool: &mut OverflowChunkPool,
    stats: &IoStats,
    socket_idx: u32,
) -> bool {
    let idx = socket_idx as usize;
    if idx >= cursors.len() {
        return false;
    }
    let Some(cursor) = cursors[idx].take() else {
        return false;
    };
    let mut chain = cursor.overflow_head;
    while chain != u16::MAX {
        let next = overflow_pool.metadata[chain as usize].next;
        overflow_pool.release(chain, stats);
        chain = next;
    }
    // pending_refill drops with `cursor` — moot (socket closed ⇒ kernel GC
    // reclaims its refill-ring slots).
    true
}

/// §172.12.5 — Outcome of `push_recv_slot` (one RECV_ZC CQE → cursor).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RecvSlotOutcome {
    /// Slot recorded in the cursor (tier 1 inline or tier 2 overflow) ;
    /// `stream_pos` advanced, `stall_ticks` reset. Caller counts the bytes.
    Pushed,
    /// Both tiers exhausted — the `DeliveredSlot` was NOT recorded. The kernel
    /// slot is left un-refilled (the refill ring depletes ⇒ the kernel can no
    /// longer hand out slots ⇒ the TCP receive window shrinks ⇒ the sender
    /// backs off — natural flow control). No memory corruption (the kernel
    /// never DMA-overwrites an un-refilled slot) ; the un-recorded delivery is
    /// dropped for the application (a slow, refill-ring-bounded leak under
    /// sustained backpressure, reclaimed at socket close). Caller bumps
    /// `tcp_zcrx_backpressure_events` and does NOT count the bytes.
    Backpressure,
    /// No cursor at `socket_idx` (accept-handler did not run before the first
    /// CQE, or `socket_idx` is out of range). Caller bumps `recv_zc_orphan`.
    NoCursor,
}

/// §172.12.5 — Record one kernel-delivered RECV_ZC chunk `(zcrx_off, len)` for
/// `socket_idx` into its cursor's tier-1 inline partition (fast path) or
/// tier-2 overflow chain (on tier-1 fill). Pure array+pool logic behind
/// `UringUdp::handle_recv_zc_tcp` — extracted as a free function so it is
/// unit-testable with synthetic pools and a CQE-injection harness
/// without an HPS NIC.
///
/// `zcrx_off` is the FULL kernel-delivered offset `(area_id << SHIFT) |
/// offset_in_area` — stored verbatim in the `DeliveredSlot` so `tcp_zcrx_consume`
/// can refill the SAME exact slot (Task #13 redesign — zero home-grown
/// area-offset arithmetic).
///
/// # Hot-path cost
/// Tier 1 : 1 array write + 3 scalar updates (~5-10 ns). Tier 2 (rare) : +1
/// `OverflowChunkPool::acquire` on chunk fill (~10-15 ns). Branchless tier
/// selection (single `if cursor.inline_len < partition`).
#[inline]
pub(crate) fn push_recv_slot(
    cursors: &mut [Option<TcpConnCursor>],
    inline_pool: &mut ShardInlinePool,
    overflow_pool: &mut OverflowChunkPool,
    stats: &IoStats,
    socket_idx: u32,
    zcrx_off: u64,
    len: u32,
) -> RecvSlotOutcome {
    let idx = socket_idx as usize;
    if idx >= cursors.len() {
        return RecvSlotOutcome::NoCursor;
    }
    let Some(cursor) = cursors[idx].as_mut() else {
        return RecvSlotOutcome::NoCursor;
    };
    let slot = DeliveredSlot { zcrx_off, len };
    let partition = inline_pool.partition_size;
    // B+C-review FB1 (FIFO correctness) : push to tier 1 ONLY when there is
    // free inline room AND no overflow chain is live. Once any slot has spilled
    // to tier 2, ALL subsequent slots MUST also go to tier 2 — otherwise a
    // slot pushed into a tier-1 gap freed by a consume would be read AHEAD of
    // the older tier-2 slots (the drain reads tier 1 before tier 2), silently
    // reordering the TCP byte stream. Tier 1 resumes only once the overflow
    // chain fully drains (`overflow_head == u16::MAX`).
    let pushed = if cursor.inline_len < partition && cursor.overflow_head == u16::MAX {
        // Tier 1 : write to the inline slab at (base + tail % partition).
        let i = cursor.inline_base as usize + (cursor.inline_tail % partition) as usize;
        inline_pool.slots[i] = slot;
        cursor.inline_tail = (cursor.inline_tail + 1) % partition;
        cursor.inline_len += 1;
        true
    } else {
        // Tier 2 : append to the overflow chain (acquire a fresh chunk if the
        // tail chunk is full / absent).
        let chunk_size = overflow_pool.chunk_size;
        let need_new_chunk = cursor.overflow_tail == u16::MAX
            || overflow_pool.metadata[cursor.overflow_tail as usize].tail >= chunk_size;
        let tail_chunk_idx = if need_new_chunk {
            match overflow_pool.acquire(stats) {
                Some(new_idx) => {
                    if cursor.overflow_tail != u16::MAX {
                        overflow_pool.metadata[cursor.overflow_tail as usize].next = new_idx;
                    } else {
                        cursor.overflow_head = new_idx;
                    }
                    cursor.overflow_tail = new_idx;
                    Some(new_idx)
                }
                None => None, // pool exhausted → backpressure
            }
        } else {
            Some(cursor.overflow_tail)
        };
        if let Some(chunk_idx) = tail_chunk_idx {
            let meta = &mut overflow_pool.metadata[chunk_idx as usize];
            let off = chunk_idx as usize * chunk_size as usize + meta.tail as usize;
            overflow_pool.slots[off] = slot;
            meta.tail += 1;
            cursor.overflow_count += 1;
            true
        } else {
            false
        }
    };
    if pushed {
        cursor.stream_pos = cursor.stream_pos.saturating_add(u64::from(len));
        cursor.stall_ticks = 0; // fresh data ⇒ consumer not stalled
        RecvSlotOutcome::Pushed
    } else {
        RecvSlotOutcome::Backpressure
    }
}

// ─── §172.12.5 — peek / consume (pure logic) ──────────────────────────────
//
// `peek_front_slice` / `pop_consumed_slots` are the pure logic behind
// `UringUdp::peek_bytes` / `tcp_zcrx_consume`. Free functions so they are
// unit-testable with a synthetic `area` (a `Vec<u8>` standing in for the mmap'd
// ZCRX region) + synthetic cursor/pools — no real `ZcrxContext` (mmap + IFQ
// register) needed. The `tcp_zcrx_consume` wrapper drives Phase 1 here, then
// Phase 2 (`ZcrxContext::zcrx_refill`, already loom-tested) on the popped slots.

/// §172.12.5 — Area-local offset mask : `(1 << IORING_ZCRX_AREA_SHIFT) - 1`.
/// `IORING_ZCRX_AREA_SHIFT == 48` per `include/uapi/linux/io_uring.h` (verified
/// against vendor `sys_*.rs::IORING_ZCRX_AREA_SHIFT`). A `DeliveredSlot.zcrx_off`
/// is the FULL kernel-delivered `(area_id << 48) | offset_in_area` ; masking
/// recovers `offset_in_area` (area_id == 0 today — single area per context).
/// Declared locally (sister-shape with `registers.rs` local ZCRX types) to
/// avoid coupling to the private upstream `io_uring::sys` module.
const ZCRX_AREA_OFFSET_MASK: u64 = (1u64 << 48) - 1;

/// §172.12.5 — Front-of-queue `DeliveredSlot` for a cursor + its tier
/// (`true` = tier-1 inline, `false` = tier-2 overflow). Returns the tier-1
/// inline head if any, else the tier-2 overflow-chain head, else `None` (empty
/// queue). The SINGLE front-of-queue lookup shared by `peek_front_slice` (which
/// ignores the tier) and `pop_consumed_slots` (which needs it to pick which
/// tier to pop) — B+C-review FB7 deduped the two prior copies to kill drift.
#[allow(dead_code)] // §176-pending : reached via peek_front_slice / UringUdp::peek_bytes.
#[inline]
fn front_slot(
    cursor: &TcpConnCursor,
    inline_pool: &ShardInlinePool,
    overflow_pool: &OverflowChunkPool,
) -> Option<(DeliveredSlot, bool)> {
    if cursor.inline_len > 0 {
        let partition = inline_pool.partition_size;
        let i = cursor.inline_base as usize + (cursor.inline_head % partition) as usize;
        Some((inline_pool.slots[i], true))
    } else if cursor.overflow_head != u16::MAX {
        let chunk_idx = cursor.overflow_head as usize;
        let head = overflow_pool.metadata[chunk_idx].head as usize;
        let off = chunk_idx * overflow_pool.chunk_size as usize + head;
        Some((overflow_pool.slots[off], false))
    } else {
        None
    }
}

/// §172.12.5 — Zero-copy slice over the front-of-queue chunk's unconsumed
/// bytes (`[front_consumed .. len)`), pointing into the ZCRX mmap `area`.
/// Returns `None` on an empty queue, a fully-consumed front slot, or a
/// defensive out-of-area bound. Pure logic behind `UringUdp::peek_bytes`.
///
/// # Safety / lifetime
/// `'a` is tied to the `cursor: &'a TcpConnCursor` borrow (B+C-review FB5) —
/// the cursor lives inside the `ZcrxContext.tcp_cursors` slab, so a slice bound
/// by `'a` provably cannot outlive the `ZcrxContext` (hence its mmap `area`).
/// This is type-enforced soundness rather than the prior convention-only
/// unbounded-`'a`. `area_ptr` MUST still be that context's mmap'd ZCRX area,
/// valid for `area_len` bytes ; the function bounds-checks `[start,
/// start+avail) <= area_len` before constructing the slice.
#[allow(dead_code)] // §176-pending : reached via UringUdp::peek_bytes (TCP app reader).
pub(crate) fn peek_front_slice<'a>(
    cursor: &'a TcpConnCursor,
    inline_pool: &ShardInlinePool,
    overflow_pool: &OverflowChunkPool,
    area_ptr: *const u8,
    area_len: usize,
) -> Option<&'a [u8]> {
    let (front, _from_inline) = front_slot(cursor, inline_pool, overflow_pool)?;
    let offset_in_area = (front.zcrx_off & ZCRX_AREA_OFFSET_MASK) as usize;
    let start = offset_in_area.checked_add(cursor.front_consumed as usize)?;
    let avail = front.len.checked_sub(cursor.front_consumed)? as usize;
    if avail == 0 {
        return None;
    }
    // Defensive : the kernel must never deliver a slot beyond the area.
    if start.checked_add(avail)? > area_len {
        return None;
    }
    // SAFETY (F9-C) : `area_ptr` is the mmap'd ZCRX area valid for `area_len`
    // bytes for the ZcrxContext lifetime ; `[start, start+avail)` is within
    // bounds (checked above) ; single-shard reader after the kernel's Release
    // (CQE tail publish). `'a` is bound by the caller to its `&self` borrow.
    Some(unsafe { std::slice::from_raw_parts(area_ptr.add(start), avail) })
}

/// §172.12.5 — Phase 1 of `tcp_zcrx_consume` : advance the cursor by `n_bytes`,
/// popping fully-consumed `DeliveredSlot`s from tier 1 / tier 2 into `to_refill`
/// (in FIFO order) for the caller's Phase-2 kernel refill. Releases drained
/// overflow chunks back to the pool. Pure logic (no `zcrx_refill` — that needs
/// the mmap'd refill ring) so it is unit-testable with synthetic state.
///
/// # Errors
/// `Other` if `n_bytes > 0` but the queue is empty (consumer asked for more
/// bytes than were delivered).
#[allow(dead_code)] // §176-pending : reached via UringUdp::tcp_zcrx_consume.
pub(crate) fn pop_consumed_slots(
    cursor: &mut TcpConnCursor,
    inline_pool: &ShardInlinePool,
    overflow_pool: &mut OverflowChunkPool,
    stats: &IoStats,
    mut n_bytes: u32,
    to_refill: &mut smallvec::SmallVec<[DeliveredSlot; 8]>,
) -> std::io::Result<()> {
    let partition = inline_pool.partition_size;
    while n_bytes > 0 {
        // Peek front via the shared `front_slot` lookup (FB7 dedup) — `&mut`
        // args reborrow as `&` for the read, then the pop below mutates.
        let Some((slot, from_inline)) = front_slot(cursor, inline_pool, overflow_pool) else {
            return Err(std::io::Error::other("tcp_zcrx_consume: no delivered bytes"));
        };
        let avail = slot.len - cursor.front_consumed;
        let take = avail.min(n_bytes);
        cursor.front_consumed += take;
        cursor.consumed_pos = cursor.consumed_pos.saturating_add(u64::from(take));
        n_bytes -= take;
        if cursor.front_consumed == slot.len {
            // Front slot fully consumed : pop from its tier + stash for refill.
            if from_inline {
                cursor.inline_head = (cursor.inline_head + 1) % partition;
                cursor.inline_len -= 1;
            } else {
                let chunk_idx = cursor.overflow_head as usize;
                let meta = &mut overflow_pool.metadata[chunk_idx];
                meta.head += 1;
                cursor.overflow_count -= 1;
                if meta.head == meta.tail {
                    // Chunk drained : advance the chain + release the chunk.
                    let next = meta.next;
                    overflow_pool.release(cursor.overflow_head, stats);
                    cursor.overflow_head = next;
                    if cursor.overflow_head == u16::MAX {
                        cursor.overflow_tail = u16::MAX;
                    }
                }
            }
            cursor.front_consumed = 0;
            to_refill.push(slot);
        }
    }
    Ok(())
}

/// §172.12.5 — Window-update accounting (E-review FB-M3, extracted from
/// `tcp_zcrx_consume` Phase 3 so the batching logic is unit-testable without a
/// real `ZcrxContext`). Accumulate `window_bytes` (just refilled to the kernel)
/// into the cursor's running tally, then emit ONE `tcp_zcrx_window_updates`
/// increment per full `window_update_threshold` crossed (a batched `rcv_wnd`
/// advance), carrying the residual to the next call. `threshold` is floored at
/// 1 (config validates ≥ 1 ; defensive against a 0 that would loop forever).
#[allow(dead_code)] // §176-pending : reached via UringUdp::tcp_zcrx_consume.
pub(crate) fn account_window_updates(
    cursor: &mut TcpConnCursor,
    window_bytes: u32,
    stats: &IoStats,
) {
    cursor.bytes_since_window_update =
        cursor.bytes_since_window_update.saturating_add(window_bytes);
    let threshold = cursor.window_update_threshold.max(1);
    while cursor.bytes_since_window_update >= threshold {
        cursor.bytes_since_window_update -= threshold;
        stats
            .tcp_zcrx_window_updates
            .fetch_add(1, Ordering::Relaxed);
    }
}

/// §172.12.5 — Stall-watchdog scan (Task #52 / I11). For each live cursor, if
/// the unconsumed backlog (`stream_pos - consumed_pos`) exceeds half the
/// per-connection buffer proxy `rcvbuf_per_conn`, increment `stall_ticks` ;
/// reset to 0 otherwise (the consumer is keeping up). Collects the `socket_idx`
/// of every cursor whose `stall_ticks` reached `stall_deadline_ticks` into
/// `to_close` for the caller to tear down. Pure logic (no force-close) so it is
/// unit-testable with synthetic cursors. Release-build enforcement (a
/// `debug_assert!` would compile out — a stuck consumer must be caught in prod).
pub(crate) fn scan_stalled_cursors(
    cursors: &mut [Option<TcpConnCursor>],
    rcvbuf_per_conn: u64,
    stall_deadline_ticks: u16,
    to_close: &mut smallvec::SmallVec<[u32; 8]>,
) {
    let half = rcvbuf_per_conn / 2;
    for (idx, slot) in cursors.iter_mut().enumerate() {
        let Some(c) = slot.as_mut() else { continue };
        let unconsumed = c.stream_pos.saturating_sub(c.consumed_pos);
        if unconsumed > half {
            c.stall_ticks = c.stall_ticks.saturating_add(1);
            if c.stall_ticks >= stall_deadline_ticks {
                to_close.push(idx as u32);
            }
        } else {
            c.stall_ticks = 0;
        }
    }
}

// ─── §172.11.1d.2c.5 IMPL chunk B — ZcrxContext production type ───────────
//
// Replaces the 2c chunk A shim with the full 18-field production type per
// plan body §172.10.5 + §172.12.5 + Q1-Q6 LOCKED brainstorming decisions.
// new_tcp constructor with RAII recovery + Drop with Q1 LOCKED FLUSH_RQ
// retry-until-deadline + zcrx_refill with Q2 LOCKED debug_assert! mask
// invariant. drain_zcrx_cqes + UringUdpInit triplet + Stage 4.5 wiring
// land en chunk C ; miri Drop mock harness + loom variant land en chunk D.

use crate::io::linux_uring::registers::{
    register_mem_region, register_zcrx_ifq, zcrx_flush_rq, IoUringMemRegionReg, IoUringZcrxIfqReg,
    IoUringZcrxRqe,
};
use crate::io::linux_uring::udp::{LinuxUringSetupError, ZcrxSetupErrKind};
use crate::io::linux_uring::UringCore;
use core::ptr::NonNull;
use core::sync::atomic::{AtomicU32, Ordering};
use std::os::fd::RawFd;

/// TCP ZCRX (Zero-Copy Receive) context — production type.
///
/// 18 fields per plan body §172.10.5 + §172.12.5 + Q1-Q6 LOCKED. Owns the
/// kernel-bound resources (IFQ, mem region, mmap'd refill ring + zcrx area)
/// and the userspace cursor + tier 1 + tier 2 pools that mirror kernel
/// delivery state.
///
/// # Cardinality (§10.4 enum sweep grep evidence)
/// Field count = 18, enumerated : `socket_kind` (1), `zcrx_id` (2),
/// `region_id` (3), `area_ptr` (4), `area_len` (5), `slot_size` (6),
/// `zcrx_refill_ring` (7), `zcrx_refill_tail` (8), `zcrx_refill_head` (9),
/// `zcrx_refill_mask` (10), `ring_fd` (11), `ring_fd_registered` (12),
/// `core` (13), `stats_ptr` (14), `tcp_cursors` (15), `inline_pool` (16),
/// `overflow_pool` (17), `drop_deadline_ms` (18). Verified via
/// `grep -cE '^\s+pub\(crate\) [a-z_]+:' zcrx.rs` against the canonical
/// struct decl.
///
/// # Field declaration order (project guidelines §0.3 deviation rationale)
/// Fields are grouped by **logical purpose** (protocol dispatch → kernel
/// IFQ identifiers → mmap'd area + refill ring → ring fd registration →
/// self-refs → userspace cursor + pools → drop deadline) rather than by
/// strict decreasing size per §0.3. This deviation is intentional :
/// (a) `repr(Rust)` (no `#[repr(C)]`) ⇒ compiler reorders fields freely
/// for optimal layout regardless of source order ;
/// (b) source-level grouping aids reviewer audit (kernel ABI fields visible
/// as a contiguous block, self-refs as another block, pools as a third) ;
/// (c) drop order is determined by the **outer** UringUdp struct's field
/// declaration sequence (zcrx-BEFORE-core-BEFORE-stats per §172.10.5 +
/// L18781-L18784 I5), not by ZcrxContext's internal field order.
///
/// # Sub-saga 2c.5 ship contract
/// IMPL chunk B (this commit) lands the struct + `new_tcp` constructor +
/// `Drop` + `zcrx_refill` ; chunk C wires Stage 4.5 + UringUdpInit triplet
/// + `drain_zcrx_cqes` dispatcher ; chunk D adds miri Drop mock harness
/// + loom refill ring cross-thread tests.
///
/// # Hot-path cost
/// Per RECV_ZC CQE : 1 cursor lookup `tcp_cursors[socket_idx]` (Q3 LOCKED
/// O(1) Box-indexed) + 1 refill ring write (`zcrx_refill` : 3 atomic ops +
/// 2 volatile writes ≈ 10-20 ns) + 1 inline-pool push OR 1 overflow chunk
/// acquire+push (≈ 5-15 ns). ~50-80 ns per CQE typical.
///
/// # Cold-path cost
/// `new_tcp` : 2 mmap + 2 register syscalls ≈ 200-500 µs. `Drop` : 1
/// FLUSH_RQ retry-until-deadline (typical < 100 ms post-cancel, capped
/// at `drop_deadline_ms`) + 2 munmap. ~50-200 ms total at shutdown.
///
/// # Threading model
/// Single-shard owner. Raw pointers (`area_ptr`, `zcrx_refill_ring`)
/// auto-derive `!Send + !Sync` ⇒ ZcrxContext stays on the shard thread.
/// Caller (`bind_preinited` Stage 4.5) constructs ZcrxContext AFTER
/// UringUdp cross-thread move at shard spawn ⇒ no auto-trait conflict.
/// `unsafe impl Send for UringUdp` SAFETY arg covers the field via I5
/// drop order + Pin invariant (extension at chunk C bullet 8).
///
/// # Forward-flags
/// - `F-§172.11.1d.2c-zcrx-wiring` (master) — closed at 2c.5 R7.
/// - `F-§172.11.1d.2c.5-real-nic-integration` (post-2c.5 operator harness).
/// - `F-§172.11.1d.2c.5-zcrx-cqe-tcp-rst-eof` (sub-saga 4 accept-handler).
/// - `F-§172.11.1d.2c.5-udp-zcrx-path` (post-upstream UDP variant).
///
/// # Generalist transport applicability
/// Pattern réutilisable pour tout backend kernel zero-copy receive avec
/// refill ring + IFQ register/unregister + mmap area + drop-deadline
/// policy. HTTP proxy / CDN / message broker designs consume identique.
///
/// # Scope deviations
/// - `socket_kind: SocketKind::Udp` path aspirational per plan §172.8.12
///   — UDP variant of `OP_RECV_ZC` not yet upstream. No `new_udp`
///   constructor exists today ; `SocketKind::Udp` variant is reserved for
///   forward-flag `F-§172.11.1d.2c.5-udp-zcrx-path` activation when the
///   upstream kernel UDP ZCRX opcode lands.
/// - `region_id: u32` reserved for future kernel-side region identifier
///   evolution ; current ZCRX kernel API identifies mem region via
///   `region_uptr` (the userspace pointer) — `region_id` always 0 today.
#[derive(Debug)]
#[allow(dead_code)] // R1 MINOR-2 : la dispatch (handle_recv_zc_tcp / push_recv_slot)
                    // + le watchdog lisent désormais leurs champs (chunk H live) ;
                    // les champs restants non-lus (region_id, refill ring, area_ptr)
                    // ont leurs lecteurs côté §176 (peek_bytes / tcp_zcrx_consume).
pub(crate) struct ZcrxContext {
    /// Protocol dispatch (§172.12.5). `Udp` aspirational ; `TcpStream` live.
    pub(crate) socket_kind: SocketKind,
    /// IFQ id renvoyé par `IORING_REGISTER_ZCRX_IFQ` (op 32, kernel 6.15+).
    pub(crate) zcrx_id: u32,
    /// Mem region id (reserved, always 0 today — kernel UAPI identifies
    /// region via `region_uptr` directly, not a separate id).
    pub(crate) region_id: u32,
    /// mmap area for ZCRX pool (NIC DMA target).
    pub(crate) area_ptr: *mut u8,
    /// Bytes mmap'd for `area_ptr`.
    pub(crate) area_len: usize,
    /// Slot size (4 KB typical, multiple of page size). `zcrx_refill(off,
    /// len)` decode `off` against `area_ptr` + `slot_size` bookkeeping.
    pub(crate) slot_size: u32,
    /// Refill ring mmap (separate from `area_ptr` — kernel writes the
    /// `head` pointer into this region, userspace writes `rqe` entries +
    /// advances `tail`).
    pub(crate) zcrx_refill_ring: *mut u8,
    /// Userspace-owned tail (advance on refill).
    pub(crate) zcrx_refill_tail: AtomicU32,
    /// Mirror read-only of kernel head (Acquire load to detect kernel
    /// consume).
    pub(crate) zcrx_refill_head: AtomicU32,
    /// `capacity - 1`, power-of-2 invariant per Q2 LOCKED.
    pub(crate) zcrx_refill_mask: u32,
    /// Ring fd for ZCRX_CTRL + register/unregister syscalls.
    pub(crate) ring_fd: RawFd,
    /// `true` if `ring_fd` is a registered ring index (cf. §172.2
    /// register_ring_fd) ⇒ `IORING_REGISTER_USE_REGISTERED_RING` OR'd
    /// into opcode.
    pub(crate) ring_fd_registered: bool,
    /// Non-owning self-ref to parent UringUdp.core. Valid throughout
    /// ZcrxContext lifetime via UringUdp field declaration order (zcrx
    /// declared BEFORE core ⇒ zcrx drops BEFORE core).
    ///
    /// SAFETY (F9-C + Q6 LOCKED) : valid-from-construction at Stage 4.5
    /// (post-Box address stable + UringUdp `!Unpin` since 2c). NO I13
    /// dangling-overwrite needed. Pin invariant ⇒ heap address never
    /// changes post-Box::into_pin.
    pub(crate) core: NonNull<UringCore>,
    /// Non-owning self-ref to parent UringUdp.stats.fields() (atomic-fielded
    /// IoStats post-§172.9 migration).
    ///
    /// SAFETY (F9-C + Q6 LOCKED) : valid-from-construction. Field order
    /// zcrx-BEFORE-stats ⇒ stats outlives zcrx through Drop.
    pub(crate) stats_ptr: NonNull<IoStats>,
    /// **Q3 LOCKED** : `Box<[Option<TcpConnCursor>]>` indexed by
    /// `socket_idx` (0..max_connections). Empty `Box<[]>` for
    /// `SocketKind::Udp`. O(1) lookup, MAP_POPULATE via `Box::new`.
    pub(crate) tcp_cursors: Box<[Option<TcpConnCursor>]>,
    /// Tier 1 inline pool. `None` for `SocketKind::Udp` OR if disabled.
    pub(crate) inline_pool: Option<ShardInlinePool>,
    /// Tier 2 overflow chunk pool. `None` if disabled OR `overflow_chunks
    /// == 0` (embedded mode, kernel backpressure absorbs).
    pub(crate) overflow_pool: Option<OverflowChunkPool>,
    /// **Q1 LOCKED** : Drop deadline (ms) for FLUSH_RQ retry-until-deadline
    /// then accept-leak post-deadline. `None` → 5000 ms default per plan
    /// body §172.10.9.1.
    pub(crate) drop_deadline_ms: Option<u32>,
}

// SAFETY auto-derive : raw pointers (`area_ptr`, `zcrx_refill_ring`) make
// ZcrxContext `!Send + !Sync` automatically. Compile-time gate :
static_assertions::assert_not_impl_any!(ZcrxContext: Send, Sync);

// §172.11.1d.2c.5 E M1 fix — spec §5/§9 mandated compile-time gates :
// runtime tests `delivered_slot_size_is_16` / `overflow_chunk_meta_size_is_6`
// fire at test-execution time only ; static_assertions catch the regression
// at COMPILE time, immediately. Sister-shape avec the existing
// `assert_not_impl_any!(ZcrxContext: Send, Sync)` gate above.
static_assertions::assert_eq_size!(DeliveredSlot, [u8; 16]);
static_assertions::assert_eq_size!(OverflowChunkMeta, [u8; 6]);
static_assertions::const_assert!(core::mem::size_of::<TcpConnCursor>() < 256);

// §172.11.1d.2c.5 E L4 fix — replaced blanket #[allow(dead_code)] on impl
// block with method-level allows. Wiring status (refreshed §172.12.5) :
// `new_tcp` is wired by Stage 4.5 (`bind_preinited`) ; `set_drop_deadline_ms`
// is wired by Stage 4.5 (§172.11.1d.3 chunk A, propagating the operator-tunable
// `TcpZcrxConfig.drop_deadline_ms`) ; `zcrx_refill` is wired by
// `UringUdp::tcp_zcrx_consume` (§172.12.5 chunk E). All three retain a
// method-level `#[allow(dead_code)]` only because their reachable callers are
// themselves §176-pending (`F-§172.12.5-tcp-accept-loop-wire`) — no live prod
// path arms `OP_RECV_ZC` / accepts a TCP conn yet ; the wiring + unit tests
// exist. The allow preserves the dead-code signal for future additions.
impl ZcrxContext {
    /// TCP ZCRX (kernel 6.15+ ifq + 6.18+ CQE_MIXED). Constructs the kernel-
    /// bound resources (mmap × 2 + register × 2) + consumes the 3 pools +
    /// cursor slab from caller. Q2 LOCKED gate refuses non-power-of-2 or
    /// out-of-range refill capacity pre-syscall.
    ///
    /// # Hot-path cost
    /// N/A — boot-time only (Stage 4.5 of `bind_preinited`).
    ///
    /// # Cold-path cost
    /// ~200-500 µs : mmap refill ring (~50 µs) + register_zcrx_ifq (~100 µs)
    /// + register_mem_region (~100 µs) + mmap zcrx area (~150 µs).
    ///
    /// # Threading model
    /// Constructible on the boot thread (Stage 4.5 inside `bind_preinited`
    /// runs BEFORE the cross-thread move at shard spawn). The resulting
    /// `Some(ZcrxContext)` is embedded into `Pin<Box<UringUdp>>` ⇒ the
    /// `unsafe impl Send for UringUdp` blanket override (bullet 8 per
    /// §172.11.1d.2c.5 SAFETY arg extension) covers cross-thread move
    /// via the Pin invariant + heap-stable address argument. ZcrxContext
    /// itself is `!Send + !Sync` auto-derive (raw pointer fields), but
    /// the parent UringUdp's manual unsafe impl extends Send to the
    /// embedded field. Once on the shard thread, ZcrxContext stays there
    /// for its lifetime (single-shard owner via `&mut UringUdpBound`
    /// exclusivity).
    ///
    /// # Forward-flags
    /// `F-§172.11.1d.2c-zcrx-wiring` ✅ CLOSED FINAL at 2c.5 R7.
    ///
    /// # Generalist transport applicability
    /// Pattern réutilisable for any kernel zero-copy receive backend with
    /// refill ring + IFQ register + mmap area pre-construction + RAII
    /// recovery on partial failure.
    ///
    /// # Scope deviations
    /// `cursors` shape `Box<[Option<TcpConnCursor>]>` per Q3 LOCKED
    /// (supersedes plan body L19116 `FxHashMap<u32, TcpConnCursor>`).
    /// `refill_ring_entries: u32` taken as primitive parameter (chunks
    /// C+ unify via TcpZcrxConfig + UringUdpInit triplet wiring).
    /// `if_idx + if_rxq + area_len + slot_size` taken as primitive
    /// parameters at chunk B ; chunk C plumbs via TcpZcrxConfig +
    /// caller-derived NIC binding.
    ///
    /// # Errors
    /// `LinuxUringSetupError::ZcrxSetup { kind, source }` for :
    /// - `InvalidRefillCapacity` (Q2 LOCKED gate failure : 0, non-power-of-2,
    ///   or > 2^31).
    /// - `MmapAreaFailed` (mmap zcrx area returned MAP_FAILED).
    /// - `MmapRefillRingFailed` (mmap refill ring returned MAP_FAILED).
    /// - `RegisterMemRegionFailed` (IORING_REGISTER_MEM_REGION returned < 0).
    /// - `RegisterIfqFailed` (IORING_REGISTER_ZCRX_IFQ returned < 0).
    ///
    /// # Atomic construction (RAII recovery)
    /// Every Err path inline-cleans the resources allocated up to that
    /// point :
    /// - Pre-Q2-gate : nothing reserved, no rollback.
    /// - Post-mmap-area / pre-mmap-refill : munmap area before Err.
    /// - Post-mmap-refill / pre-register-mem : munmap area + munmap refill
    ///   before Err.
    /// - Post-register-mem / pre-register-ifq : ZCRX_CTRL UNREG_IFQ unsupported
    ///   (kernel auto-releases mem region on ring close), so just munmap × 2
    ///   before Err.
    /// - Post-register-ifq : Drop owns the cleanup (caller can `?` on Err
    ///   safely without leaks).
    ///
    /// Counters bumped on each cleanup-on-Err step : `zcrx_munmap_failures`
    /// for any munmap that itself returns Err during cleanup (extremely
    /// rare ; only on already-corrupted mmap state).
    ///
    /// Argument count (13) intentionally above clippy's default 7 cap
    /// because each parameter is load-bearing : 5 owned resources
    /// (core/stats NonNull self-refs + 3 pools) + 6 kernel-binding inputs
    /// (ring_fd / ring_fd_registered / if_idx / if_rxq /
    /// refill_ring_entries / area_len / slot_size) + 1 protocol tag.
    /// Chunks C+ refactor via TcpZcrxConfig wrapper pattern (sister-shape
    /// with `KpatchMonitor::new(config, caps)`).
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new_tcp(
        core: NonNull<UringCore>,
        stats: NonNull<IoStats>,
        inline_pool: ShardInlinePool,
        overflow_pool: OverflowChunkPool,
        cursors: Box<[Option<TcpConnCursor>]>,
        ring_fd: RawFd,
        ring_fd_registered: bool,
        if_idx: u32,
        if_rxq: u32,
        refill_ring_entries: u32,
        area_len: usize,
        slot_size: u32,
        socket_kind: SocketKind,
    ) -> Result<Self, LinuxUringSetupError> {
        // ─── Step 1 : Q2 LOCKED refill capacity gate (pre-syscall) ───────
        if refill_ring_entries == 0
            || !refill_ring_entries.is_power_of_two()
            || refill_ring_entries > (1u32 << 31)
        {
            return Err(LinuxUringSetupError::ZcrxSetup {
                kind: ZcrxSetupErrKind::InvalidRefillCapacity,
                source: std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    format!(
                        "refill_ring_entries={refill_ring_entries} must be \
                         power-of-2 in (0, 2^31]"
                    ),
                ),
            });
        }
        // §172.11.1d.2c.5 B+C M8 + E H3 fix — area_len + slot_size validation
        // (pre-syscall) with runtime page-size probe. Misconfigured caller
        // (slot_size not page-multiple OR doesn't divide area_len) would
        // create a partial-slot at the end of area → off-by-one in NIC DMA.
        // Sister-shape avec the Q2 LOCKED gate above.
        //
        // E H3 SOTA-first fix : page size probed at runtime via
        // `sysconf(_SC_PAGESIZE)` to support ARM 16K/64K page configurations
        // (Apple Silicon, ARM64 servers with `CONFIG_ARM64_64K_PAGES=y`).
        // Hardcoded 4096 was a regression on these platforms — kernel mmap
        // would round to 16K/64K but the slot_size=4096 boundary would
        // misalign DMA. SAFETY (F9-A1) : sysconf(2) is a thread-safe pure
        // syscall with no side effects ; returns -1 on Err with errno set,
        // which we treat as fallback to 4096 (worst case : pessimistic on
        // ARM 64K, but doesn't break the gate).
        // SAFETY: sysconf(_SC_PAGESIZE) is documented thread-safe (POSIX.1).
        let page_size = {
            let raw = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
            if raw <= 0 {
                4096
            } else {
                raw as usize
            }
        };
        if area_len == 0
            || slot_size == 0
            || (slot_size as usize) < page_size
            || !(slot_size as usize).is_multiple_of(page_size)
            || !area_len.is_multiple_of(slot_size as usize)
        {
            return Err(LinuxUringSetupError::ZcrxSetup {
                kind: ZcrxSetupErrKind::InvalidRefillCapacity,
                source: std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    format!(
                        "area_len={area_len} / slot_size={slot_size} must satisfy: \
                         both > 0 ; slot_size >= {page_size} (page-size from sysconf) ; \
                         slot_size % {page_size} == 0 (page-multiple) ; \
                         area_len % slot_size == 0 (no partial slot at area end)"
                    ),
                ),
            });
        }
        let zcrx_refill_mask = refill_ring_entries - 1;
        let refill_size = (refill_ring_entries as usize) * core::mem::size_of::<IoUringZcrxRqe>();

        // ─── Step 2 : mmap zcrx area (NIC DMA target backing) ────────────
        // SAFETY : F9-A1 — mmap(2) syscall ; PROT_READ|WRITE + MAP_PRIVATE +
        // MAP_ANONYMOUS + MAP_POPULATE. Returns MAP_FAILED on Err (= -1usize).
        let area_ptr = unsafe {
            libc::mmap(
                core::ptr::null_mut(),
                area_len,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS | libc::MAP_POPULATE,
                -1,
                0,
            )
        };
        if area_ptr == libc::MAP_FAILED {
            return Err(LinuxUringSetupError::ZcrxSetup {
                kind: ZcrxSetupErrKind::MmapAreaFailed,
                source: std::io::Error::last_os_error(),
            });
        }

        // ─── Step 3 : mmap refill ring (kernel↔user shared memory) ───────
        // SAFETY : F9-A1 — mmap(2) ; same flags as area mmap.
        let refill_ring_ptr = unsafe {
            libc::mmap(
                core::ptr::null_mut(),
                refill_size,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS | libc::MAP_POPULATE,
                -1,
                0,
            )
        };
        if refill_ring_ptr == libc::MAP_FAILED {
            // RAII cleanup-on-Err : munmap area before propagation.
            // SAFETY : F9-A1 — munmap(2) ; area_ptr/area_len from successful prior mmap.
            unsafe {
                libc::munmap(area_ptr, area_len);
            }
            return Err(LinuxUringSetupError::ZcrxSetup {
                kind: ZcrxSetupErrKind::MmapRefillRingFailed,
                source: std::io::Error::last_os_error(),
            });
        }

        // ─── Step 4 : register_mem_region (kernel pins area pages) ───────
        let mut mem_reg = IoUringMemRegionReg {
            region_uptr: area_ptr as u64,
            flags: 0, // future ZCRX-specific flags; kernel 6.15 accepts 0.
            __resv: [0; 2],
        };
        // SAFETY : F9-A1 — IORING_REGISTER_MEM_REGION syscall ; ring_fd valid
        // by caller contract, mem_reg layout UAPI-conform via const_assert.
        if let Err(e) = unsafe {
            register_mem_region(
                ring_fd,
                &mut mem_reg as *mut IoUringMemRegionReg as *mut libc::c_void,
                ring_fd_registered,
            )
        } {
            // RAII cleanup-on-Err : munmap × 2 before propagation.
            // SAFETY : F9-A1 — munmap(2) ; both pointers from successful mmap.
            unsafe {
                libc::munmap(area_ptr, area_len);
                libc::munmap(refill_ring_ptr, refill_size);
            }
            return Err(LinuxUringSetupError::ZcrxSetup {
                kind: ZcrxSetupErrKind::RegisterMemRegionFailed,
                source: e,
            });
        }

        // ─── Step 5 : register_zcrx_ifq (binds IFQ + refill ring + area) ─
        let mut ifq_reg = IoUringZcrxIfqReg {
            if_idx,
            if_rxq,
            rq_entries: refill_ring_entries,
            flags: 0,
            area_ptr: area_ptr as u64,
            region_ptr: area_ptr as u64, // mem region == area (pre-pinned via Step 4)
            offsets: Default::default(), // kernel populates head/tail/rqes
            zcrx_id: 0,                  // kernel assigns
            __resv2: 0,
            __resv: [0; 3],
        };
        // SAFETY : F9-A1 — IORING_REGISTER_ZCRX_IFQ syscall ; layout UAPI-conform.
        if let Err(e) = unsafe { register_zcrx_ifq(ring_fd, &mut ifq_reg, ring_fd_registered) } {
            // RAII cleanup-on-Err : munmap × 2 before propagation. Kernel
            // auto-releases the mem region binding on ring fd close ; no
            // explicit unregister-mem-region needed (kernel UAPI doesn't
            // expose one anyway).
            // SAFETY : F9-A1 — munmap(2) ; both pointers from successful mmap.
            unsafe {
                libc::munmap(area_ptr, area_len);
                libc::munmap(refill_ring_ptr, refill_size);
            }
            return Err(LinuxUringSetupError::ZcrxSetup {
                kind: ZcrxSetupErrKind::RegisterIfqFailed,
                source: e,
            });
        }

        // ─── Step 6 : assemble the production ZcrxContext ────────────────
        Ok(Self {
            socket_kind,
            zcrx_id: ifq_reg.zcrx_id,
            region_id: 0, // reserved, kernel UAPI doesn't expose region id today
            area_ptr: area_ptr as *mut u8,
            area_len,
            slot_size,
            zcrx_refill_ring: refill_ring_ptr as *mut u8,
            zcrx_refill_tail: AtomicU32::new(0),
            zcrx_refill_head: AtomicU32::new(0),
            zcrx_refill_mask,
            ring_fd,
            ring_fd_registered,
            core,
            stats_ptr: stats,
            tcp_cursors: cursors,
            inline_pool: Some(inline_pool),
            overflow_pool: Some(overflow_pool),
            drop_deadline_ms: None,
        })
    }

    /// §172.11.1d.2c.5 E C1 fix — operator-tunable Drop deadline override.
    /// Sets the FLUSH_RQ retry-until-deadline window in ms (Q1 LOCKED).
    /// `None` reverts to the 5000 ms default.
    ///
    /// # Hot-path cost
    /// N/A — cold-path setter, called only at sub-saga 3 wire-in time
    /// (post-construction operator config application).
    ///
    /// # Cold-path cost
    /// 1 range check + 1 conditional `Some(deadline_ms)` store. ~5 ns
    /// total. Err path constructs an `io::Error::new` (heap alloc for
    /// the format string) — only taken on out-of-range values, not in
    /// production happy path.
    ///
    /// # Range validation
    /// Sister-shape avec `UringUdpConfig::validate` for `shutdown_deadline_ms`
    /// (`§172.8.17` rationale 1000-30000 ms bound) :
    ///
    /// `< 1000 ms` : too short, kernel may legitimately need ≥ 100-500 ms
    /// to drain post-cancel — accepting < 1 s risks accept-leak on healthy
    /// shutdown.
    ///
    /// `> 30_000 ms` : exceeds typical systemd SIGTERM→SIGKILL grace
    /// (90 s) with little headroom ; the SIGKILL would cause exactly the
    /// DMA UAF the deadline policy aims to avoid.
    ///
    /// Out-of-range values return `InvalidInput` Err without mutating
    /// state ; caller can retry with a valid value.
    ///
    /// # Threading model
    /// Single-shard owner via `&mut ZcrxContext` (typically called via
    /// `pin_get_inner_mut().zcrx.as_mut().set_drop_deadline_ms(N)`).
    ///
    /// # Forward-flags
    /// Sub-saga 3 `preinit_shards` may wire operator-supplied `tcp_zcrx.
    /// drop_deadline_ms` from `TcpZcrxConfig` post-construction
    /// (`F-§172.11.1d.2c.5-tcp-zcrx-config-tunable`).
    ///
    /// # Generalist transport applicability
    /// Pattern réutilisable for any deadline-bounded teardown policy where
    /// caller may need to override the default for SLA-specific scenarios
    /// (e.g. zero-tolerance shutdown ⇒ tight 1000 ms deadline ; kernel-
    /// debug ⇒ extended 30_000 ms tolerance). HTTP proxy / CDN / broker
    /// designs consume identique pattern with their own per-shard timeout.
    ///
    /// # Scope deviations
    /// None — setter is leaf API with single-purpose validation. No
    /// observability counter on Err (caller decides to retry vs propagate ;
    /// failed configuration is a config-time concern, not runtime).
    #[allow(dead_code)] // E L4 + C1 fix : reserved for sub-saga 3 wire-in.
    pub(crate) fn set_drop_deadline_ms(&mut self, deadline_ms: u32) -> std::io::Result<()> {
        if !(1_000..=30_000).contains(&deadline_ms) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!(
                    "drop_deadline_ms={deadline_ms} out of range [1000, 30000] ; \
                     sister-shape avec shutdown_deadline_ms §172.8.17 rationale"
                ),
            ));
        }
        self.drop_deadline_ms = Some(deadline_ms);
        Ok(())
    }

    /// Refill a kernel-delivered slot back into the refill ring per plan
    /// body §172.10.5 + Q2 LOCKED. Returns `false` if the refill ring is
    /// full (kernel has not yet consumed older entries) — caller MUST defer
    /// or drop the slot ; NEVER overwrite (overwriting causes NIC DMA on
    /// wrong area = userspace UAF).
    ///
    /// # Hot-path cost
    /// 3 atomic ops (Relaxed load tail + Acquire load head + Release store
    /// tail) + 3 volatile writes (rqe.off + rqe.len + rqe.__pad=0) +
    /// 1 compiler_fence. ~10-20 ns on x86_64 / aarch64. The `__pad=0`
    /// write is defensive : MAP_ANONYMOUS pages are zero-initialized at
    /// mmap time, but the refill ring is circular ⇒ slot reuse on
    /// wraparound ; explicit zeroing guarantees kernel-side ABI conformance
    /// for kernels that may assert `__pad == 0` on subsequent reads.
    ///
    /// # Cold-path cost
    /// Q2 LOCKED `debug_assert!` zero-cost in release.
    ///
    /// # Threading model
    /// Single-shard owner (`!Send + !Sync` via raw pointers). Refill ring is
    /// shared with kernel via mmap : userspace is sole writer of `tail` ;
    /// kernel is sole writer of `head`. Release store on tail pairs with
    /// kernel's Acquire load on tail (kernel reads tail then reads rqe).
    ///
    /// # Forward-flags
    /// None — leaf method, no forward dependencies.
    ///
    /// # Generalist transport applicability
    /// Identical refill ring pattern reused by HTTP zero-copy receive,
    /// CDN edge backend, broker. The 3 atomic ops are kernel-shared-memory
    /// sister-shape with PBUF_RING refill (§172.4) — same Release/Acquire
    /// pattern across the userspace-kernel boundary.
    ///
    /// # Scope deviations
    /// None.
    #[must_use]
    #[allow(dead_code)] // §176-pending : reached via UringUdp::tcp_zcrx_consume
                        // (the TCP app reader refills consumed slots). R1 MINOR-2 :
                        // the F-§172.11.1d.2c.5-zcrx-cqe-dispatch-impl flag is
                        // CLOSED by chunk H ; this carrier is transitively dead via
                        // its still-§176 caller, not the closed drain flag.
    pub(crate) fn zcrx_refill(&self, slot_offset: u64, len: u32, stats: &IoStats) -> bool {
        // Q2 LOCKED — hot-path debug_assert (zero-cost in release).
        debug_assert!(
            self.zcrx_refill_mask.wrapping_add(1).is_power_of_two(),
            "Q2 LOCKED invariant violation: mask+1 must be power-of-2"
        );
        let tail = self.zcrx_refill_tail.load(Ordering::Relaxed);
        let head = self.zcrx_refill_head.load(Ordering::Acquire);
        let used = tail.wrapping_sub(head);
        if used >= self.zcrx_refill_mask.wrapping_add(1) {
            stats.zcrx_refill_full.fetch_add(1, Ordering::Relaxed);
            return false;
        }
        let idx = (tail as usize) & (self.zcrx_refill_mask as usize);
        // SAFETY : F9-B — `zcrx_refill_ring` from successful mmap, valid
        // throughout ZcrxContext lifetime (Drop munmaps at end). `idx`
        // bounded by `zcrx_refill_mask` (capacity power-of-2 invariant Q2).
        let entry_ptr = unsafe { (self.zcrx_refill_ring as *mut IoUringZcrxRqe).add(idx) };
        // SAFETY : F9-B — write_volatile to mmap'd refill ring shared with
        // kernel. Compiler MUST NOT reorder these writes across the Release
        // store on tail (kernel reads tail then reads rqe — Release store
        // enforces happens-before).
        unsafe {
            core::ptr::write_volatile(&mut (*entry_ptr).off, slot_offset);
            core::ptr::write_volatile(&mut (*entry_ptr).len, len);
            core::ptr::write_volatile(&mut (*entry_ptr).__pad, 0);
        }
        core::sync::atomic::compiler_fence(Ordering::Release);
        self.zcrx_refill_tail
            .store(tail.wrapping_add(1), Ordering::Release);
        true
    }
}

/// §172.11.1d.3 chunk D — Cfg-gated trait abstraction over the kernel
/// syscalls used by `ZcrxContext::Drop`. Closes
/// `F-§172.11.1d.2c-i13-partial-failure-drop-test` PARTIAL : the trait
/// allows miri pure-logic tests to substitute mock implementations
/// (returning Ok/Err per scenario) without invoking real kernel
/// syscalls. Production code uses `LibcKernelOps` (zero-cost
/// monomorphized static dispatch — `&impl DropKernelOps` resolves to
/// concrete calls at compile time).
///
/// # Threading model
/// Stateless trait ; impls hold no mutable state on the production path
/// (`LibcKernelOps`). Test impls use `RefCell` for single-thread
/// recording (tests are single-threaded by Rust convention).
///
/// # Forward-flags
/// `F-§172.11.1d.2c-i13-partial-failure-drop-test` PARTIAL ⇒ closes the
/// "logic shape" portion via this harness ; the "real-kernel integration"
/// portion remains gated by F-§172.11.1d.2c.5-real-nic-integration
/// (operator harness, out-of-scope for sub-saga 3).
///
/// # Generalist transport applicability
/// Pattern réutilisable pour toute teardown RAII kernel-syscall ayant
/// besoin d'une miri-testable mock harness. AF_XDP `xdp_program` Drop
/// (munmap UMEM + `BPF_MAP_DELETE_ELEM` close), futex ring teardown
/// (`futex_waitv` unblock + munmap), io_uring `register_buffers` close
/// path, BPF map close paths, Landlock ruleset destroy, perf_event_open
/// fd close — tous consomment identique structure : trait cfg-gated
/// avec 2-5 `unsafe fn` méthodes de signatures kernel-mirroring + impl
/// Libc* zero-cost monomorphized + impl Mock* avec `RefCell` pour
/// recording + scripted FIFO responses. Cross-protocol pattern crystallisé
/// en sub-saga 3 chunk D ; sister-shape avec
/// `crate::base::pool::DropOps` qui est le forward-flag équivalent
/// pool-side (à activer post-sub-saga 4 si besoin similaire émerge).
pub(crate) trait DropKernelOps {
    /// Mirrors `zcrx_flush_rq` signature. Mock impls return synthetic
    /// responses without invoking the kernel.
    ///
    /// # Safety
    /// Same contract as `zcrx_flush_rq` : caller guarantees `ring_fd`
    /// validity. Mock impls do NOT deref `ring_fd` ; production
    /// `LibcKernelOps` delegates to the real syscall.
    unsafe fn flush_rq(
        &self,
        ring_fd: RawFd,
        zcrx_id: u32,
        registered: bool,
    ) -> std::io::Result<()>;

    /// Mirrors `libc::munmap` signature. Mock impls return synthetic
    /// status without touching `ptr`.
    ///
    /// # Safety
    /// Same contract as `libc::munmap` : caller guarantees `ptr`/`len`
    /// come from a successful prior `mmap`. Mock impls do NOT deref
    /// `ptr` ; production `LibcKernelOps` delegates to the real syscall.
    unsafe fn munmap(&self, ptr: *mut libc::c_void, len: usize) -> i32;
}

/// §172.11.1d.3 chunk D — Production impl wrapping the real `libc` /
/// `zcrx_flush_rq` syscalls. `Drop` impl on `ZcrxContext` passes
/// `&LibcKernelOps` to `execute_drop_steps` ; the `&impl DropKernelOps`
/// generic resolves to direct calls at compile time, so there is zero
/// codegen cost vs the pre-extraction inline body.
///
/// # Threading model
/// Stateless trait impl (zero-sized struct, no fields, no interior
/// mutability). Constructable on any thread, freely shared via `&self`
/// (auto-Sync). Production usage is single-shard owner via the
/// `Drop::drop(&mut self)` body of `ZcrxContext`.
///
/// # Hot-path cost
/// N/A — Drop path only (cold-path teardown when shard exits).
///
/// # Cold-path cost
/// Zero overhead vs the pre-extraction inline `Drop` body. `&impl
/// DropKernelOps` is monomorphized to direct `zcrx_flush_rq(...)` /
/// `libc::munmap(...)` calls at compile time (no virtual dispatch, no
/// indirection). Same syscall count + cycles as before chunk D.
///
/// # Forward-flags
/// None. The `LibcKernelOps` impl is the canonical production binding ;
/// future kernel-syscall additions to `DropKernelOps` (e.g.
/// `IORING_UNREGISTER_ZCRX_IFQ` once kernel exposes the opcode per
/// `F-§172.11.1d.2c.5-zcrx-unregister-syscall-when-kernel-exposes-it`)
/// extend both the trait and this impl in lockstep.
///
/// # Generalist transport applicability
/// Pattern réutilisable pour any libc-binding production wrapper feeding
/// a trait-based mock-testable harness. Sister-shape with hypothetical
/// `XdpKernelOps::Libc`, `FutexKernelOps::Libc`, `BpfKernelOps::Libc`
/// production impls — all share the same "zero-sized struct + delegated
/// unchanged unsafe block + monomorphized" pattern.
pub(crate) struct LibcKernelOps;

impl DropKernelOps for LibcKernelOps {
    unsafe fn flush_rq(
        &self,
        ring_fd: RawFd,
        zcrx_id: u32,
        registered: bool,
    ) -> std::io::Result<()> {
        // SAFETY (F9-A1) : delegated unchanged — `ring_fd` validity is the
        // caller's contract (originates from `ZcrxContext::ring_fd`, set
        // by `new_tcp` Step 5 from `UringCore.ring`'s raw fd).
        unsafe { zcrx_flush_rq(ring_fd, zcrx_id, registered) }
    }

    unsafe fn munmap(&self, ptr: *mut libc::c_void, len: usize) -> i32 {
        // SAFETY (F9-A1) : delegated unchanged — `ptr`/`len` originate
        // from `new_tcp` Step 2 / Step 3 successful prior `mmap` calls.
        unsafe { libc::munmap(ptr, len) }
    }
}

/// §172.11.1d.3 chunk D — Drop sequence executor (parametric over
/// `DropKernelOps`). Shared by both production `Drop` impl (which
/// passes `&LibcKernelOps`) and miri pure-logic tests (which pass a
/// `MockKernelOps` recording calls + returning synthetic responses).
/// Closes `F-§172.11.1d.2c-i13-partial-failure-drop-test` PARTIAL.
///
/// # Drop sequence per plan body §172.8.17 + §172.10.9.1
///
/// 1. FLUSH_RQ retry-until-deadline (5000 ms default per `drop_deadline_ms`).
/// 2. ZCRX_CTRL UNREG_IFQ — currently NO-OP (kernel ABI not yet stable
///    for explicit IFQ unregister ; auto-released on ring fd close).
/// 3. munmap area (Step 3 raw — `area_ptr` / `area_len`).
/// 4. munmap refill ring (Step 4 raw — `zcrx_refill_ring` / `mask+1 ×
///    sizeof(rqe)`).
///
/// # Threading model
/// Single-shard owner via `&mut ZcrxContext` (parent UringUdp `Drop`
/// runs on the shard tick thread post-runtime-shutdown). Mock tests run
/// single-thread.
///
/// # Hot-path cost
/// N/A — Drop path only.
///
/// # Cold-path cost
/// FLUSH_RQ syscall (microseconds) + 2 × munmap (microseconds-ms for
/// large area) + retry budget (5 s deadline cap per Q1 LOCKED).
///
/// # Forward-flags
/// `F-§172.11.1d.2c-i13-partial-failure-drop-test` ✅ closed PARTIAL
/// (logic-shape via mock harness ; real-kernel integration deferred to
/// `F-§172.11.1d.2c.5-real-nic-integration` operator harness).
/// `F-§172.11.1d.2c.5-zcrx-unregister-syscall-when-kernel-exposes-it`
/// (post-upstream-kernel UNREG_IFQ + mem region opcodes — Step 2 of this
/// helper currently NO-OP, will gain a `unsafe fn unreg_ifq(...)` method
/// on `DropKernelOps` when kernel UAPI lands).
///
/// # Generalist transport applicability
/// Single-source-of-truth pattern for parametric kernel-syscall RAII
/// teardown sequences shared between production `Drop` and miri pure-
/// logic tests. The 10-argument signature lets the helper run on
/// synthetic ZcrxContext-like state in tests without reaching into the
/// struct's private fields (the production `Drop::drop(&mut self)` body
/// extracts the 8 state values via `self.X` reads, the test harness
/// constructs them on the stack with synthetic non-null ptrs). Sister-
/// shape with hypothetical `xdp_execute_drop_steps`,
/// `futex_execute_drop_steps`, etc. for any RAII teardown requiring the
/// same dual production/test path.
///
/// Argument count (10) intentionally above clippy's default 7 cap : each
/// param is load-bearing — 3 kernel-binding inputs (ring_fd / zcrx_id /
/// ring_fd_registered) + 1 deadline + 4 mmap-state inputs (area_ptr /
/// area_len / refill_ring / refill_mask) + 1 stats ref + 1 ops ref.
/// Sister-shape with `ZcrxContext::new_tcp` (13 args, also `#[allow]`).
#[allow(clippy::too_many_arguments)]
pub(crate) fn execute_drop_steps(
    ring_fd: RawFd,
    zcrx_id: u32,
    ring_fd_registered: bool,
    drop_deadline_ms: u32,
    area_ptr: *mut libc::c_void,
    area_len: usize,
    zcrx_refill_ring: *mut libc::c_void,
    zcrx_refill_mask: u32,
    stats: &IoStats,
    ops: &impl DropKernelOps,
) {
    // ─── Step 1 : FLUSH_RQ retry-until-deadline (Q1 LOCKED) ──────────
    let deadline =
        std::time::Instant::now() + std::time::Duration::from_millis(drop_deadline_ms as u64);
    // §172.12.5 (E-review FB-M1) : track whether FLUSH_RQ left the kernel
    // wedged (EBUSY persisted past the deadline). If so, the NIC may still
    // DMA into the ZCRX area ⇒ Steps 3-4 take the accept-leak path (SKIP
    // munmap, leak the pages) rather than risk a NIC-DMA-into-freed-pages
    // UAF. Task #15 / Q1 LOCKED accept-leak policy.
    let mut kernel_wedged = false;
    loop {
        // SAFETY : delegated to `DropKernelOps::flush_rq` impl. Production
        // `LibcKernelOps` invokes `zcrx_flush_rq` (F9-A1) ; mock impls
        // return synthetic responses without syscall.
        match unsafe { ops.flush_rq(ring_fd, zcrx_id, ring_fd_registered) } {
            Ok(()) => break,
            Err(e)
                if e.raw_os_error() == Some(libc::EBUSY)
                    && std::time::Instant::now() < deadline =>
            {
                std::thread::sleep(std::time::Duration::from_millis(10));
                continue;
            }
            // E M5 fix : split EBUSY-past-deadline (kernel wedged) from
            // non-EBUSY Err (kernel API misuse). Operator needs the
            // distinction to triage : deadline-hit ⇒ check kernel/NIC
            // driver, protocol-failure ⇒ check userspace API contract.
            Err(e) if e.raw_os_error() == Some(libc::EBUSY) => {
                // Deadline expired with EBUSY persistent ⇒ kernel-wedged ⇒
                // accept-leak (Steps 3-4 skip munmap).
                stats
                    .zcrx_flush_rq_deadline_hits
                    .fetch_add(1, Ordering::Relaxed);
                kernel_wedged = true;
                break;
            }
            Err(_) => {
                // Non-EBUSY Err ⇒ kernel API misuse / stale IFQ /
                // programmer bug. The NIC is NOT reported busy, so munmap is
                // still safe (distinct from the EBUSY-wedged leak path).
                stats.zcrx_flush_rq_failures.fetch_add(1, Ordering::Relaxed);
                break;
            }
        }
    }

    // ─── Step 2 : UNREG_IFQ (NO-OP today — kernel auto-release on close) ─
    // Kernel UAPI for kernel 6.15+ does NOT expose an explicit
    // `IORING_UNREGISTER_ZCRX_IFQ` opcode. The IFQ binding is auto-
    // released when the ring fd closes (`io_uring_release` →
    // `io_unregister_zcrx_ifqs`). Future kernel may add an explicit
    // unreg via ZCRX_CTRL — wire-in deferred to that point.

    // ─── Steps 3-4 : munmap area + munmap refill ring ────────────────
    // §172.11.1d.2c.5 E L1 fix — invariants enforced by `new_tcp`
    // construction (Step 6 sets non-null pointers + populates lens).
    // debug_assert! catches accidental invariant break in dev builds.
    debug_assert!(!area_ptr.is_null() && area_len > 0);
    debug_assert!(!zcrx_refill_ring.is_null());
    if kernel_wedged {
        // §172.12.5 (E-review FB-M1) accept-leak : FLUSH_RQ never drained the
        // NIC (EBUSY past `drop_deadline_ms`). Unmapping now would free pages
        // the NIC may still DMA into (UAF). Intentionally leak both regions —
        // the kernel reclaims them on task exit. Bump the leak counter for
        // operator visibility (a non-zero `charting_zcrx_munmap_leak_total`
        // ⇒ investigate a stuck NIC IFQ / driver).
        stats.zcrx_munmap_leak.fetch_add(1, Ordering::Relaxed);
        return;
    }
    let refill_size = ((zcrx_refill_mask as usize) + 1) * core::mem::size_of::<IoUringZcrxRqe>();
    // SAFETY : delegated to `DropKernelOps::munmap` impl. Clean teardown :
    // FLUSH_RQ drained the NIC (Ok, or a non-EBUSY error that does not signal
    // ongoing DMA), so the pages are safe to unmap.
    let area_failed = unsafe { ops.munmap(area_ptr, area_len) } != 0;
    if area_failed {
        stats.zcrx_munmap_failures.fetch_add(1, Ordering::Relaxed);
    }
    let refill_failed = unsafe { ops.munmap(zcrx_refill_ring, refill_size) } != 0;
    if refill_failed {
        stats.zcrx_munmap_failures.fetch_add(1, Ordering::Relaxed);
    }
    if !area_failed && !refill_failed {
        // Both unmapped cleanly ⇒ a successful, leak-free teardown.
        stats.zcrx_munmap_ok.fetch_add(1, Ordering::Relaxed);
    }
}

impl Drop for ZcrxContext {
    /// Q1 LOCKED — Best-effort cleanup with FLUSH_RQ retry-until-deadline +
    /// accept-leak post-deadline. Sister-shape with `errqueue.dead`
    /// rationale (transport runtime-agnostic, counter-only observability).
    /// Each step bumps a dedicated `zcrx_*_failures` counter on Err ;
    /// counters never block shard teardown.
    ///
    /// §172.11.1d.3 chunk D — body extracted into `execute_drop_steps`
    /// helper parametric over `DropKernelOps` so miri pure-logic tests
    /// can substitute `MockKernelOps`. Production passes `&LibcKernelOps`
    /// (monomorphized static dispatch ⇒ zero codegen cost). Drop sequence
    /// docs live on the helper. UringUdp field order `zcrx → errqueue →
    /// core → stats` (§172.10.5 + L18781-L18784 I5) guarantees the
    /// `stats_ptr` self-ref is valid throughout this body.
    fn drop(&mut self) {
        // SAFETY : F9-C — `stats_ptr` valid throughout Drop via UringUdp
        // field order (zcrx drops BEFORE stats per §172.10.5 + I5
        // discipline).
        let stats: &IoStats = unsafe { self.stats_ptr.as_ref() };
        execute_drop_steps(
            self.ring_fd,
            self.zcrx_id,
            self.ring_fd_registered,
            self.drop_deadline_ms.unwrap_or(5000),
            self.area_ptr as *mut libc::c_void,
            self.area_len,
            self.zcrx_refill_ring as *mut libc::c_void,
            self.zcrx_refill_mask,
            stats,
            &LibcKernelOps,
        );
        // Auto-drop tail : `tcp_cursors`, `inline_pool`, `overflow_pool`
        // RAII-released (heap-only Box<[]> backing). `zcrx_refill_tail` +
        // `zcrx_refill_head` AtomicU32 are POD ; `core` + `stats_ptr`
        // NonNull are non-owning (parent UringUdp drops them).
    }
}

/// Compile-time forward-declared dependency on `KernelCapabilities`. Future
/// sub-saga 3 `preinit_shards` Step 8 reads `caps.has_zcrx` (composite of
/// `has_cqe_mixed && has_register_zcrx_ifq && has_register_zcrx_ctrl`,
/// kernel 6.18+ per `capabilities.rs` L406-L407) before allocating the
/// 3-pool triplet — at that point Stage 4.5 wiring receives `Some`
/// triplets only when caps support ZCRX. Stage 4.5 itself gates only on
/// `tcp_zcrx.toggle != Disable` ; the caps gate sits at sub-saga 3 design
/// time. Keeping this `pub(crate) const fn` use here documents the dep
/// without dead-code warnings (E M3 fix : reads canonical composite
/// `has_zcrx`, sister-shape with `kpatch_tick` reading `has_register_pbuf_ring`).
#[doc(hidden)]
const _ASSERT_CAPS_REACHABLE: fn(&KernelCapabilities) -> bool = |c: &KernelCapabilities| c.has_zcrx;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::io::stats::IoStatsCell;

    /// §172.11.1d.2c.5 IMPL chunk B — `Option<ZcrxContext>` type compiles
    /// (production type from chunk B). Construction itself goes through
    /// `new_tcp` which requires real syscalls ; this test only verifies the
    /// type-shape carries `None` correctly.
    #[test]
    fn zcrx_context_option_type_none_compiles() {
        let _o: Option<ZcrxContext> = None;
    }

    // ─── §172.11.1d.2c.5 IMPL chunk B — Q2 LOCKED gate tests ─────────────
    //
    // `new_tcp` Q2 gate fails BEFORE any syscall ⇒ testable without a real
    // kernel/NIC. Pass dangling NonNull values for `core` + `stats` (never
    // derefed in failure path). Pass empty Box<[]> for cursors. Real-syscall
    // success path is exercised via mock harness in chunk D Q5 layer (b).

    fn dummy_pools() -> (
        ShardInlinePool,
        OverflowChunkPool,
        Box<[Option<TcpConnCursor>]>,
    ) {
        let inline = ShardInlinePool::new(0, 1); // partition_size=1, 0 conns
        let overflow = OverflowChunkPool::new(0, 16); // exhausted
        let cursors: Box<[Option<TcpConnCursor>]> = Box::new([]);
        (inline, overflow, cursors)
    }

    /// Q2 LOCKED gate : `refill_ring_entries == 0` ⇒
    /// `ZcrxSetupErrKind::InvalidRefillCapacity`. Pre-syscall failure ⇒ no
    /// kernel state touched, no deref of `core` / `stats` NonNull. Safe to
    /// call with `NonNull::dangling()` placeholders since the gate returns
    /// Err BEFORE any field deref.
    #[test]
    fn zcrx_context_new_tcp_zero_capacity_returns_err() {
        let (inline, overflow, cursors) = dummy_pools();
        let core = NonNull::<UringCore>::dangling();
        let stats = NonNull::<IoStats>::dangling();
        let result = ZcrxContext::new_tcp(
            core,
            stats,
            inline,
            overflow,
            cursors,
            /*ring_fd=*/ -1,
            /*ring_fd_registered=*/ false,
            /*if_idx=*/ 0,
            /*if_rxq=*/ 0,
            /*refill_ring_entries=*/ 0,
            /*area_len=*/ 4096,
            /*slot_size=*/ 4096,
            SocketKind::TcpStream,
        );
        match result {
            Err(LinuxUringSetupError::ZcrxSetup { kind, .. }) => {
                assert_eq!(kind, ZcrxSetupErrKind::InvalidRefillCapacity);
            }
            Err(other) => panic!("expected InvalidRefillCapacity, got {other:?}"),
            Ok(_) => panic!("Q2 gate must reject capacity=0"),
        }
    }

    /// Q2 LOCKED gate : non-power-of-2 capacity (e.g. 1023) ⇒ Err.
    #[test]
    fn zcrx_context_new_tcp_non_power_of_2_returns_err() {
        let (inline, overflow, cursors) = dummy_pools();
        let core = NonNull::<UringCore>::dangling();
        let stats = NonNull::<IoStats>::dangling();
        let result = ZcrxContext::new_tcp(
            core,
            stats,
            inline,
            overflow,
            cursors,
            -1,
            false,
            0,
            0,
            /*refill_ring_entries=*/ 1023,
            4096,
            4096,
            SocketKind::TcpStream,
        );
        assert!(matches!(
            result,
            Err(LinuxUringSetupError::ZcrxSetup {
                kind: ZcrxSetupErrKind::InvalidRefillCapacity,
                ..
            })
        ));
    }

    /// Q2 LOCKED gate : `u32::MAX` is non-power-of-2 ⇒ Err. Note : the upper
    /// bound `> 2^31` branch is technically unreachable via power-of-2-only
    /// values in `u32` (largest power-of-2 in u32 is exactly `2^31`), so
    /// any value > `2^31` must also be non-power-of-2 ⇒ rejected by the
    /// is_power_of_two check first. The `<= 2^31` upper-bound check is
    /// belt-and-suspenders defensive depth.
    #[test]
    fn zcrx_context_new_tcp_excessive_capacity_returns_err() {
        let (inline, overflow, cursors) = dummy_pools();
        let core = NonNull::<UringCore>::dangling();
        let stats = NonNull::<IoStats>::dangling();
        let result = ZcrxContext::new_tcp(
            core,
            stats,
            inline,
            overflow,
            cursors,
            -1,
            false,
            0,
            0,
            /*refill_ring_entries=*/ u32::MAX,
            4096,
            4096,
            SocketKind::TcpStream,
        );
        assert!(matches!(
            result,
            Err(LinuxUringSetupError::ZcrxSetup {
                kind: ZcrxSetupErrKind::InvalidRefillCapacity,
                ..
            })
        ));
    }

    /// §172.11.1d.2c.5 B+C M8 fix — area/slot validation gate. Tests the
    /// 4 invariants : `area_len > 0`, `slot_size > 0`, `slot_size >=
    /// PAGE_SIZE` (page-multiple), `area_len % slot_size == 0`. Each
    /// failure mode returns `InvalidRefillCapacity` Err pre-syscall.
    #[test]
    fn zcrx_context_new_tcp_area_slot_validation_returns_err() {
        let core = NonNull::<UringCore>::dangling();
        let stats = NonNull::<IoStats>::dangling();
        // Case 1 : area_len = 0
        {
            let (inline, overflow, cursors) = dummy_pools();
            let result = ZcrxContext::new_tcp(
                core,
                stats,
                inline,
                overflow,
                cursors,
                -1,
                false,
                0,
                0,
                1024,
                /*area_len=*/ 0,
                /*slot_size=*/ 4096,
                SocketKind::TcpStream,
            );
            assert!(matches!(
                result,
                Err(LinuxUringSetupError::ZcrxSetup {
                    kind: ZcrxSetupErrKind::InvalidRefillCapacity,
                    ..
                })
            ));
        }
        // Case 2 : slot_size = 0
        {
            let (inline, overflow, cursors) = dummy_pools();
            let result = ZcrxContext::new_tcp(
                core,
                stats,
                inline,
                overflow,
                cursors,
                -1,
                false,
                0,
                0,
                1024,
                4096,
                /*slot_size=*/ 0,
                SocketKind::TcpStream,
            );
            assert!(matches!(
                result,
                Err(LinuxUringSetupError::ZcrxSetup {
                    kind: ZcrxSetupErrKind::InvalidRefillCapacity,
                    ..
                })
            ));
        }
        // Case 3 : slot_size < PAGE_SIZE (e.g. 2048 < 4096)
        {
            let (inline, overflow, cursors) = dummy_pools();
            let result = ZcrxContext::new_tcp(
                core,
                stats,
                inline,
                overflow,
                cursors,
                -1,
                false,
                0,
                0,
                1024,
                4096,
                /*slot_size=*/ 2048,
                SocketKind::TcpStream,
            );
            assert!(matches!(
                result,
                Err(LinuxUringSetupError::ZcrxSetup {
                    kind: ZcrxSetupErrKind::InvalidRefillCapacity,
                    ..
                })
            ));
        }
        // Case 4 : slot_size not page-multiple (e.g. 5000 = page+page+padding)
        {
            let (inline, overflow, cursors) = dummy_pools();
            let result = ZcrxContext::new_tcp(
                core,
                stats,
                inline,
                overflow,
                cursors,
                -1,
                false,
                0,
                0,
                1024,
                10_000,
                /*slot_size=*/ 5000,
                SocketKind::TcpStream,
            );
            assert!(matches!(
                result,
                Err(LinuxUringSetupError::ZcrxSetup {
                    kind: ZcrxSetupErrKind::InvalidRefillCapacity,
                    ..
                })
            ));
        }
        // Case 5 : area_len not divisible by slot_size (e.g. 5000 % 4096 ≠ 0)
        {
            let (inline, overflow, cursors) = dummy_pools();
            let result = ZcrxContext::new_tcp(
                core,
                stats,
                inline,
                overflow,
                cursors,
                -1,
                false,
                0,
                0,
                1024,
                /*area_len=*/ 5000,
                4096,
                SocketKind::TcpStream,
            );
            assert!(matches!(
                result,
                Err(LinuxUringSetupError::ZcrxSetup {
                    kind: ZcrxSetupErrKind::InvalidRefillCapacity,
                    ..
                })
            ));
        }
    }

    /// §10.4 cardinality enum sweep — `ZcrxSetupErrKind` has exactly 5 variants.
    #[test]
    fn zcrx_setup_err_kind_variants_count_5() {
        let variants = [
            ZcrxSetupErrKind::InvalidRefillCapacity,
            ZcrxSetupErrKind::MmapRefillRingFailed,
            ZcrxSetupErrKind::RegisterIfqFailed,
            ZcrxSetupErrKind::RegisterMemRegionFailed,
            ZcrxSetupErrKind::MmapAreaFailed,
        ];
        assert_eq!(variants.len(), 5);
    }

    // ─── §172.11.1d.2c.5 IMPL chunk A — supporting type tests ─────────────

    /// §10.4 cardinality enum sweep — `SocketKind` has exactly 2 variants.
    #[test]
    fn socket_kind_variants_count_2() {
        let variants = [SocketKind::Udp, SocketKind::TcpStream];
        assert_eq!(variants.len(), 2);
        assert_ne!(SocketKind::Udp, SocketKind::TcpStream);
    }

    /// `DeliveredSlot` is 16 B POD per plan body §172.12.5 L26685-L26693.
    /// `repr(C)` ⇒ stable layout for raw-offset arithmetic at hot path.
    #[test]
    fn delivered_slot_size_is_16() {
        assert_eq!(core::mem::size_of::<DeliveredSlot>(), 16);
        assert_eq!(core::mem::align_of::<DeliveredSlot>(), 8); // u64-aligned for zcrx_off
    }

    /// `OverflowChunkMeta` is 6 B per plan body §172.12.5 L26851-L26856.
    #[test]
    fn overflow_chunk_meta_size_is_6() {
        assert_eq!(core::mem::size_of::<OverflowChunkMeta>(), 6);
    }

    /// `TcpConnCursor::new(inline_base)` zeroes 13 scalar fields + initializes
    /// the 14th (`pending_refill`) to empty SmallVec. Field count = 14
    /// total per §10.4 cardinality enum sweep verified inline below
    /// (stream_pos, consumed_pos, inline_base, inline_head, inline_tail,
    /// inline_len, overflow_head, overflow_tail, overflow_count,
    /// front_consumed, bytes_since_window_update, window_update_threshold,
    /// stall_ticks, pending_refill). Sister-shape with `KpatchMonitor::new`
    /// zero-init test.
    #[test]
    fn tcp_conn_cursor_new_zero_init() {
        let cursor = TcpConnCursor::new(42, 65_536);
        assert_eq!(cursor.stream_pos, 0);
        assert_eq!(cursor.consumed_pos, 0);
        assert_eq!(cursor.inline_base, 42);
        assert_eq!(cursor.inline_head, 0);
        assert_eq!(cursor.inline_tail, 0);
        assert_eq!(cursor.inline_len, 0);
        assert_eq!(cursor.overflow_head, u16::MAX);
        assert_eq!(cursor.overflow_tail, u16::MAX);
        assert_eq!(cursor.overflow_count, 0);
        assert_eq!(cursor.front_consumed, 0);
        assert_eq!(cursor.bytes_since_window_update, 0);
        assert_eq!(cursor.window_update_threshold, 65_536);
        assert_eq!(cursor.stall_ticks, 0);
        assert!(cursor.pending_refill.is_empty());
    }

    /// `TcpConnCursor.pending_refill` SmallVec inline cap = 8 (no heap until
    /// 9th push, per plan body §172.12.5 L26786).
    #[test]
    fn tcp_conn_cursor_pending_refill_inline_cap_8() {
        let cursor = TcpConnCursor::new(0, 65_536);
        // SmallVec<[T; 8]> inline_size() returns 8 ; verify via type sig.
        // (Direct compile-time check : pending_refill type is exactly
        // SmallVec<[DeliveredSlot; 8]> — any change to cap breaks signature.)
        assert_eq!(cursor.pending_refill.inline_size(), 8);
    }

    /// `ShardInlinePool::new(0, partition_size)` returns empty slab — degenerate
    /// but valid (0 max_connections ⇒ 0 slots, no panic).
    #[test]
    fn shard_inline_pool_new_zero_max_connections_round_trip() {
        let pool = ShardInlinePool::new(0, 8);
        assert_eq!(pool.slots.len(), 0);
        assert_eq!(pool.partition_size, 8);
    }

    /// `ShardInlinePool::new(N, K)` allocates `N × K` slots, MAP_POPULATE
    /// (Linux Box::new triggers kernel touch all pages).
    #[test]
    fn shard_inline_pool_new_round_trip() {
        let pool = ShardInlinePool::new(4, 16);
        assert_eq!(pool.slots.len(), 64);
        assert_eq!(pool.partition_size, 16);
        // Spot check : zero-init slots
        assert_eq!(pool.slots[0].zcrx_off, 0);
        assert_eq!(pool.slots[63].len, 0);
    }

    /// `ShardInlinePool::new(_, 0)` panics — caller MUST resolve TcpZcrxConfig
    /// before construction (Validate rejects 0 post-resolve).
    #[test]
    #[should_panic(expected = "partition_size=0 invalid")]
    fn shard_inline_pool_new_zero_partition_size_panics() {
        let _pool = ShardInlinePool::new(8, 0);
    }

    /// `OverflowChunkPool::new(0, _)` is valid (embedded mode : zero tier 2,
    /// kernel backpressure absorbs).
    #[test]
    fn overflow_chunk_pool_new_zero_chunks_exhausted() {
        let pool = OverflowChunkPool::new(0, 16);
        assert_eq!(pool.slots.len(), 0);
        assert_eq!(pool.metadata.len(), 0);
        assert_eq!(pool.free_list_head, u16::MAX); // exhausted sentinel
        assert_eq!(pool.chunk_size, 16);
    }

    /// `OverflowChunkPool::new(N, K)` initializes free-list with linear
    /// chain ; `acquire` pops in order, `release` pushes back.
    #[test]
    fn overflow_chunk_pool_acquire_release_round_trip() {
        let cell = IoStatsCell::default();
        let mut pool = OverflowChunkPool::new(3, 8);
        // Initial state : free_list = [0 → 1 → 2 → MAX]
        assert_eq!(pool.free_list_head, 0);
        assert_eq!(pool.metadata[0].next, 1);
        assert_eq!(pool.metadata[1].next, 2);
        assert_eq!(pool.metadata[2].next, u16::MAX);
        // Acquire all 3 chunks
        let a = pool.acquire(cell.fields()).expect("chunk 0");
        assert_eq!(a, 0);
        let b = pool.acquire(cell.fields()).expect("chunk 1");
        assert_eq!(b, 1);
        let c = pool.acquire(cell.fields()).expect("chunk 2");
        assert_eq!(c, 2);
        // Pool exhausted
        assert!(pool.acquire(cell.fields()).is_none());
        assert_eq!(pool.free_list_head, u16::MAX);
        // High-water mirrored to IoStats — direct atomic read (Snapshot
        // doesn't mirror these fields, sister-shape with kpatch counters).
        let stats = cell.fields();
        let in_use = stats
            .tcp_zcrx_overflow_chunks_in_use
            .load(core::sync::atomic::Ordering::Relaxed);
        let high_water = stats
            .tcp_zcrx_overflow_chunks_high_water
            .load(core::sync::atomic::Ordering::Relaxed);
        assert_eq!(in_use, 3);
        assert_eq!(high_water, 3);
        // Release in arbitrary order
        pool.release(b, stats);
        pool.release(a, stats);
        // Acquire again : LIFO order (release pushes to free_list_head)
        assert_eq!(pool.acquire(stats).unwrap(), 0); // last released, first acquired
        assert_eq!(pool.acquire(stats).unwrap(), 1);
        // High-water did NOT regress on release
        let high_water2 = stats
            .tcp_zcrx_overflow_chunks_high_water
            .load(core::sync::atomic::Ordering::Relaxed);
        assert_eq!(high_water2, 3);
    }

    /// `OverflowChunkPool::acquire` resets metadata head/tail/next on each
    /// acquire (avoid stale state from previous use).
    #[test]
    fn overflow_chunk_pool_acquire_resets_metadata() {
        let cell = IoStatsCell::default();
        let mut pool = OverflowChunkPool::new(2, 16);
        // Mark metadata[0] as "used" with stale state
        pool.metadata[0].head = 7;
        pool.metadata[0].tail = 12;
        // Acquire and release+acquire : should reset head/tail/next
        let _ = pool.acquire(cell.fields());
        pool.release(0, cell.fields());
        let idx = pool.acquire(cell.fields()).unwrap();
        assert_eq!(idx, 0); // LIFO release pushes to head
        assert_eq!(pool.metadata[0].head, 0);
        assert_eq!(pool.metadata[0].tail, 0);
        assert_eq!(pool.metadata[0].next, u16::MAX);
    }

    // ── §172.12.5 — accept_cursor / close_cursor (cursor lifecycle) ──────

    /// `accept_cursor` installs a cursor at `socket_idx`, computes
    /// `inline_base = socket_idx × partition_size`, and seeds the operator-
    /// supplied `window_update_threshold` (not a hardcoded default).
    #[test]
    fn accept_cursor_installs_inline_base_and_threshold() {
        let mut cursors: Vec<Option<TcpConnCursor>> = vec![None; 4];
        let inline_pool = ShardInlinePool::new(4, 8); // 4 conns × 8 slots/conn
        accept_cursor(&mut cursors, &inline_pool, 2, 131_072).expect("install at idx 2");
        let c = cursors[2].as_ref().expect("cursor present at idx 2");
        assert_eq!(c.inline_base, 2 * 8, "inline_base = socket_idx × partition_size");
        assert_eq!(c.window_update_threshold, 131_072, "operator threshold seeded");
        assert_eq!(c.stream_pos, 0);
        assert_eq!(c.consumed_pos, 0);
        // Sibling slots untouched.
        assert!(cursors[0].is_none() && cursors[1].is_none() && cursors[3].is_none());
    }

    /// `accept_cursor` rejects a duplicate install (`AlreadyExists`) and an
    /// out-of-bounds `socket_idx` (`InvalidInput`) — both leave state intact.
    #[test]
    fn accept_cursor_rejects_dup_and_oob() {
        let mut cursors: Vec<Option<TcpConnCursor>> = vec![None; 2];
        let inline_pool = ShardInlinePool::new(2, 8);
        accept_cursor(&mut cursors, &inline_pool, 0, 65_536).expect("first install");
        let dup = accept_cursor(&mut cursors, &inline_pool, 0, 65_536).unwrap_err();
        assert_eq!(dup.kind(), std::io::ErrorKind::AlreadyExists);
        let oob = accept_cursor(&mut cursors, &inline_pool, 2, 65_536).unwrap_err(); // idx 2 >= len 2
        assert_eq!(oob.kind(), std::io::ErrorKind::InvalidInput);
        assert!(cursors[0].is_some(), "idx 0 cursor survives the rejected dup/oob");
        assert!(cursors[1].is_none());
    }

    /// `close_cursor` releases the cursor's tier-2 overflow chain back to the
    /// pool, returns `true` once, and is idempotent (`false` on re-close / OOB).
    #[test]
    fn close_cursor_releases_overflow_chain_and_is_idempotent() {
        let cell = IoStatsCell::default();
        let stats = cell.fields();
        let mut cursors: Vec<Option<TcpConnCursor>> = vec![None; 2];
        let inline_pool = ShardInlinePool::new(2, 4);
        let mut overflow = OverflowChunkPool::new(8, 4);
        accept_cursor(&mut cursors, &inline_pool, 1, 65_536).expect("install");
        // Attach a 2-chunk overflow chain to the cursor to exercise release.
        let ch0 = overflow.acquire(stats).expect("chunk 0");
        let ch1 = overflow.acquire(stats).expect("chunk 1");
        overflow.metadata[ch0 as usize].next = ch1;
        overflow.metadata[ch1 as usize].next = u16::MAX;
        {
            let c = cursors[1].as_mut().unwrap();
            c.overflow_head = ch0;
            c.overflow_tail = ch1;
            c.overflow_count = 2;
        }
        assert_eq!(
            stats
                .tcp_zcrx_overflow_chunks_in_use
                .load(core::sync::atomic::Ordering::Relaxed),
            2
        );
        // First close : releases both chunks + reports removed.
        assert!(
            close_cursor(&mut cursors, &mut overflow, stats, 1),
            "first close removes the cursor"
        );
        assert!(cursors[1].is_none(), "cursor slot cleared");
        assert_eq!(
            stats
                .tcp_zcrx_overflow_chunks_in_use
                .load(core::sync::atomic::Ordering::Relaxed),
            0,
            "both overflow chunks released back to the pool"
        );
        // Idempotent : re-close + OOB are no-ops (must NOT panic / under-count).
        assert!(
            !close_cursor(&mut cursors, &mut overflow, stats, 1),
            "re-close of an empty slot is a no-op"
        );
        assert!(
            !close_cursor(&mut cursors, &mut overflow, stats, 99),
            "OOB socket_idx close is a no-op"
        );
    }

    // ── §172.12.5 — push_recv_slot CQE-injection harness ─────────────────
    //
    // Hardware receive requires an HPS NIC. Without one,
    // the io_uring hardware receive path is exercised by injecting synthetic
    // `(zcrx_off, len)` chunks directly into `push_recv_slot` and asserting the
    // cursor / pool / counter state machine — the same logic the live
    // `handle_recv_zc_tcp` runs, with the kernel CQE source replaced.

    /// Tier-1 fast path : the chunk is written to the inline slab at
    /// `inline_base`, `inline_len`/`stream_pos` advance, `stall_ticks` resets.
    #[test]
    fn push_recv_slot_tier1_records_and_advances() {
        let cell = IoStatsCell::default();
        let stats = cell.fields();
        let mut cursors: Vec<Option<TcpConnCursor>> = vec![None; 2];
        let mut inline_pool = ShardInlinePool::new(2, 4); // partition 4
        let mut overflow = OverflowChunkPool::new(4, 4);
        accept_cursor(&mut cursors, &inline_pool, 1, 65_536).expect("accept");
        // Pre-set stall_ticks to prove fresh data resets it.
        cursors[1].as_mut().unwrap().stall_ticks = 3;
        let out = push_recv_slot(
            &mut cursors,
            &mut inline_pool,
            &mut overflow,
            stats,
            1,
            0xDEAD_0000,
            1500,
        );
        assert_eq!(out, RecvSlotOutcome::Pushed);
        let c = cursors[1].as_ref().unwrap();
        assert_eq!(c.inline_len, 1);
        assert_eq!(c.stream_pos, 1500);
        assert_eq!(c.stall_ticks, 0, "fresh data resets the stall watchdog");
        // Slot recorded at inline_base = socket_idx 1 × partition 4 = 4.
        let base = 4usize;
        assert_eq!(inline_pool.slots[base].zcrx_off, 0xDEAD_0000);
        assert_eq!(inline_pool.slots[base].len, 1500);
    }

    /// Tier-2 overflow : once tier 1 fills, the next chunk acquires an overflow
    /// chunk and appends ; `overflow_count` + the in-use gauge reflect it.
    #[test]
    fn push_recv_slot_overflows_to_tier2_on_inline_fill() {
        let cell = IoStatsCell::default();
        let stats = cell.fields();
        let mut cursors: Vec<Option<TcpConnCursor>> = vec![None; 1];
        let mut inline_pool = ShardInlinePool::new(1, 2); // partition 2
        let mut overflow = OverflowChunkPool::new(4, 4);
        accept_cursor(&mut cursors, &inline_pool, 0, 65_536).expect("accept");
        for (off, len) in [(100u64, 10u32), (200, 20)] {
            assert_eq!(
                push_recv_slot(&mut cursors, &mut inline_pool, &mut overflow, stats, 0, off, len),
                RecvSlotOutcome::Pushed
            );
        }
        // 3rd push : tier 1 full (2 slots) → tier 2 acquires a chunk.
        assert_eq!(
            push_recv_slot(&mut cursors, &mut inline_pool, &mut overflow, stats, 0, 300, 30),
            RecvSlotOutcome::Pushed
        );
        let c = cursors[0].as_ref().unwrap();
        assert_eq!(c.inline_len, 2, "tier 1 saturated at partition_size");
        assert_eq!(c.overflow_count, 1, "1 slot spilled to tier 2");
        assert_ne!(c.overflow_head, u16::MAX, "overflow chain head set");
        assert_eq!(c.stream_pos, 60, "10 + 20 + 30");
        assert_eq!(
            stats
                .tcp_zcrx_overflow_chunks_in_use
                .load(core::sync::atomic::Ordering::Relaxed),
            1
        );
    }

    /// Backpressure : tier 1 full + tier 2 exhausted (0 chunks) ⇒ the chunk is
    /// NOT recorded, `stream_pos` does NOT advance (caller skips the refill).
    #[test]
    fn push_recv_slot_backpressure_when_tiers_exhausted() {
        let cell = IoStatsCell::default();
        let stats = cell.fields();
        let mut cursors: Vec<Option<TcpConnCursor>> = vec![None; 1];
        let mut inline_pool = ShardInlinePool::new(1, 1); // partition 1
        let mut overflow = OverflowChunkPool::new(0, 4); // tier 2 disabled
        accept_cursor(&mut cursors, &inline_pool, 0, 65_536).expect("accept");
        assert_eq!(
            push_recv_slot(&mut cursors, &mut inline_pool, &mut overflow, stats, 0, 1, 5),
            RecvSlotOutcome::Pushed
        );
        // Tier 1 full + no tier 2 ⇒ Backpressure.
        assert_eq!(
            push_recv_slot(&mut cursors, &mut inline_pool, &mut overflow, stats, 0, 2, 7),
            RecvSlotOutcome::Backpressure
        );
        let c = cursors[0].as_ref().unwrap();
        assert_eq!(c.inline_len, 1);
        assert_eq!(
            c.stream_pos, 5,
            "backpressure must NOT advance stream_pos (only the recorded chunk counts)"
        );
    }

    /// No cursor (never accepted, or OOB `socket_idx`) ⇒ `NoCursor` (caller
    /// bumps `recv_zc_orphan`), no panic.
    #[test]
    fn push_recv_slot_no_cursor_is_orphan() {
        let cell = IoStatsCell::default();
        let stats = cell.fields();
        let mut cursors: Vec<Option<TcpConnCursor>> = vec![None; 2];
        let mut inline_pool = ShardInlinePool::new(2, 4);
        let mut overflow = OverflowChunkPool::new(4, 4);
        assert_eq!(
            push_recv_slot(&mut cursors, &mut inline_pool, &mut overflow, stats, 0, 1, 5),
            RecvSlotOutcome::NoCursor,
            "idx 0 never accepted"
        );
        assert_eq!(
            push_recv_slot(&mut cursors, &mut inline_pool, &mut overflow, stats, 99, 1, 5),
            RecvSlotOutcome::NoCursor,
            "OOB socket_idx"
        );
    }

    // ── §172.12.5 — peek_front_slice / pop_consumed_slots ────────────────

    /// `peek_front_slice` returns a slice into the synthetic `area` covering
    /// the front chunk's unconsumed range ; `front_consumed` advances the start.
    #[test]
    fn peek_front_slice_returns_unconsumed_window() {
        let cell = IoStatsCell::default();
        let stats = cell.fields();
        // Synthetic ZCRX area : byte i = i as u8 (so slices are identifiable).
        let area: Vec<u8> = (0..256u32).map(|i| i as u8).collect();
        let mut cursors: Vec<Option<TcpConnCursor>> = vec![None; 1];
        let mut inline_pool = ShardInlinePool::new(1, 4);
        let mut overflow = OverflowChunkPool::new(4, 4);
        accept_cursor(&mut cursors, &inline_pool, 0, 65_536).expect("accept");
        // Kernel delivered 20 bytes at area offset 10.
        assert_eq!(
            push_recv_slot(&mut cursors, &mut inline_pool, &mut overflow, stats, 0, 10, 20),
            RecvSlotOutcome::Pushed
        );
        {
            let c = cursors[0].as_ref().unwrap();
            let slice =
                peek_front_slice(c, &inline_pool, &overflow, area.as_ptr(), area.len()).unwrap();
            assert_eq!(slice, &area[10..30], "full unconsumed window [off, off+len)");
        }
        // Simulate a 5-byte partial consume — peek advances the start.
        cursors[0].as_mut().unwrap().front_consumed = 5;
        {
            let c = cursors[0].as_ref().unwrap();
            let slice =
                peek_front_slice(c, &inline_pool, &overflow, area.as_ptr(), area.len()).unwrap();
            assert_eq!(slice, &area[15..30], "front_consumed advances the slice start");
        }
        // Empty queue ⇒ None.
        let empty = TcpConnCursor::new(0, 65_536);
        assert!(peek_front_slice(&empty, &inline_pool, &overflow, area.as_ptr(), area.len()).is_none());
    }

    /// B+C-review FB8 : `peek_front_slice` strips the `area_id` high bits via
    /// `ZCRX_AREA_OFFSET_MASK` — a `zcrx_off` with `area_id != 0` must still
    /// decode to the same `offset_in_area`. Locks the mask behavior (the
    /// happy-path test only used area_id=0).
    #[test]
    fn peek_front_slice_masks_area_id_high_bits() {
        let cell = IoStatsCell::default();
        let stats = cell.fields();
        let area: Vec<u8> = (0..256u32).map(|i| i as u8).collect();
        let mut cursors: Vec<Option<TcpConnCursor>> = vec![None; 1];
        let mut inline_pool = ShardInlinePool::new(1, 4);
        let mut overflow = OverflowChunkPool::new(4, 4);
        accept_cursor(&mut cursors, &inline_pool, 0, 65_536).expect("accept");
        // FULL kernel offset with area_id = 1 in the high bits ; offset_in_area = 10.
        let zcrx_off = (1u64 << 48) | 10;
        assert_eq!(
            push_recv_slot(&mut cursors, &mut inline_pool, &mut overflow, stats, 0, zcrx_off, 20),
            RecvSlotOutcome::Pushed
        );
        let c = cursors[0].as_ref().unwrap();
        let slice =
            peek_front_slice(c, &inline_pool, &overflow, area.as_ptr(), area.len()).unwrap();
        assert_eq!(
            slice,
            &area[10..30],
            "area_id high bits stripped ; slice decoded at offset_in_area=10"
        );
    }

    /// `pop_consumed_slots` advances `consumed_pos`/`front_consumed`, pops only
    /// FULLY-consumed slots into `to_refill` (FIFO), and errors on an empty
    /// queue. Partial consume leaves the front slot in place.
    #[test]
    fn pop_consumed_slots_full_partial_and_empty() {
        let cell = IoStatsCell::default();
        let stats = cell.fields();
        let mut cursors: Vec<Option<TcpConnCursor>> = vec![None; 1];
        let mut inline_pool = ShardInlinePool::new(1, 4);
        let mut overflow = OverflowChunkPool::new(4, 4);
        accept_cursor(&mut cursors, &inline_pool, 0, 65_536).expect("accept");
        // 2 tier-1 slots : (off 0, len 10), (off 100, len 30).
        push_recv_slot(&mut cursors, &mut inline_pool, &mut overflow, stats, 0, 0, 10);
        push_recv_slot(&mut cursors, &mut inline_pool, &mut overflow, stats, 0, 100, 30);
        let mut to_refill: smallvec::SmallVec<[DeliveredSlot; 8]> = smallvec::SmallVec::new();
        // Consume 4 bytes : partial on slot 1 ⇒ nothing popped yet.
        {
            let c = cursors[0].as_mut().unwrap();
            pop_consumed_slots(c, &inline_pool, &mut overflow, stats, 4, &mut to_refill)
                .expect("partial consume");
            assert_eq!(c.consumed_pos, 4);
            assert_eq!(c.front_consumed, 4);
            assert_eq!(c.inline_len, 2, "no slot popped on partial consume");
        }
        assert!(to_refill.is_empty(), "partial consume pops nothing");
        // Consume 16 more : finishes slot 1 (6 left) + partial slot 2 (10).
        {
            let c = cursors[0].as_mut().unwrap();
            pop_consumed_slots(c, &inline_pool, &mut overflow, stats, 16, &mut to_refill)
                .expect("cross-slot consume");
            assert_eq!(c.consumed_pos, 20);
            assert_eq!(c.inline_len, 1, "slot 1 fully consumed + popped");
            assert_eq!(c.front_consumed, 10, "10 bytes into slot 2");
        }
        assert_eq!(to_refill.len(), 1, "slot 1 staged for refill");
        assert_eq!(to_refill[0].zcrx_off, 0);
        assert_eq!(to_refill[0].len, 10);
        // Consume beyond the queue ⇒ Err (20 left, ask for 21).
        {
            let c = cursors[0].as_mut().unwrap();
            let err = pop_consumed_slots(c, &inline_pool, &mut overflow, stats, 21, &mut to_refill)
                .unwrap_err();
            assert_eq!(err.kind(), std::io::ErrorKind::Other);
        }
    }

    /// `pop_consumed_slots` releases a drained tier-2 overflow chunk back to the
    /// pool as the chain head advances.
    #[test]
    fn pop_consumed_slots_releases_drained_overflow_chunk() {
        let cell = IoStatsCell::default();
        let stats = cell.fields();
        let mut cursors: Vec<Option<TcpConnCursor>> = vec![None; 1];
        let mut inline_pool = ShardInlinePool::new(1, 1); // partition 1 ⇒ tier 2 quickly
        let mut overflow = OverflowChunkPool::new(4, 1); // chunk_size 1 ⇒ 1 slot/chunk
        accept_cursor(&mut cursors, &inline_pool, 0, 65_536).expect("accept");
        // Slot A → tier 1 ; slot B → tier 2 chunk (1 slot).
        push_recv_slot(&mut cursors, &mut inline_pool, &mut overflow, stats, 0, 0, 5);
        push_recv_slot(&mut cursors, &mut inline_pool, &mut overflow, stats, 0, 64, 5);
        assert_eq!(
            stats
                .tcp_zcrx_overflow_chunks_in_use
                .load(core::sync::atomic::Ordering::Relaxed),
            1
        );
        // Consume both (10 bytes) : tier-1 slot popped, tier-2 chunk drained+released.
        let mut to_refill: smallvec::SmallVec<[DeliveredSlot; 8]> = smallvec::SmallVec::new();
        {
            let c = cursors[0].as_mut().unwrap();
            pop_consumed_slots(c, &inline_pool, &mut overflow, stats, 10, &mut to_refill)
                .expect("consume all");
            assert_eq!(c.inline_len, 0);
            assert_eq!(c.overflow_head, u16::MAX, "overflow chain emptied");
            assert_eq!(c.overflow_tail, u16::MAX);
        }
        assert_eq!(to_refill.len(), 2, "both slots staged for refill");
        assert_eq!(
            stats
                .tcp_zcrx_overflow_chunks_in_use
                .load(core::sync::atomic::Ordering::Relaxed),
            0,
            "drained overflow chunk released back to the pool"
        );
    }

    /// B+C-review FB1 regression : a slot pushed into a tier-1 gap freed by a
    /// consume, WHILE an overflow chain is live, must NOT be read ahead of the
    /// older tier-2 slots. Asserts the popped (refill) order is strict FIFO by
    /// `zcrx_off`. FAILS with the pre-fix tier-1 gate (`inline_len < partition`
    /// alone → read order 10,20,40,30) ; PASSES with the gate that also requires
    /// `overflow_head == u16::MAX`.
    #[test]
    fn push_recv_slot_preserves_fifo_across_overflow_then_consume_then_push() {
        let cell = IoStatsCell::default();
        let stats = cell.fields();
        let mut cursors: Vec<Option<TcpConnCursor>> = vec![None; 1];
        let mut inline_pool = ShardInlinePool::new(1, 2); // partition 2
        let mut overflow = OverflowChunkPool::new(8, 4);
        accept_cursor(&mut cursors, &inline_pool, 0, 65_536).expect("accept");
        // Arrival order A(10) B(20) C(30) : A,B → tier 1 ; C → tier 2.
        for off in [10u64, 20, 30] {
            assert_eq!(
                push_recv_slot(&mut cursors, &mut inline_pool, &mut overflow, stats, 0, off, 10),
                RecvSlotOutcome::Pushed
            );
        }
        let mut to_refill: smallvec::SmallVec<[DeliveredSlot; 8]> = smallvec::SmallVec::new();
        // Consume A (10 bytes) → frees a tier-1 gap (overflow chain still live).
        pop_consumed_slots(
            cursors[0].as_mut().unwrap(),
            &inline_pool,
            &mut overflow,
            stats,
            10,
            &mut to_refill,
        )
        .expect("consume A");
        // D(40) arrives AFTER C — must land in tier 2 (FIFO), not the tier-1 gap.
        assert_eq!(
            push_recv_slot(&mut cursors, &mut inline_pool, &mut overflow, stats, 0, 40, 10),
            RecvSlotOutcome::Pushed
        );
        // Drain the rest (B,C,D = 30 bytes) and check strict FIFO refill order.
        pop_consumed_slots(
            cursors[0].as_mut().unwrap(),
            &inline_pool,
            &mut overflow,
            stats,
            30,
            &mut to_refill,
        )
        .expect("consume B,C,D");
        let order: Vec<u64> = to_refill.iter().map(|s| s.zcrx_off).collect();
        assert_eq!(
            order,
            vec![10, 20, 30, 40],
            "refill (= delivery) order must be strict FIFO ; got reordered stream"
        );
    }

    /// E-review FB-M3 : `account_window_updates` batches by threshold and
    /// carries the residual — one `tcp_zcrx_window_updates` per full threshold
    /// crossed, zero on a sub-threshold add. Mutation-resistant (a regression
    /// in the residual carry or the loop count fails this).
    #[test]
    fn account_window_updates_batches_by_threshold_with_residual() {
        let cell = IoStatsCell::default();
        let stats = cell.fields();
        let mut c = TcpConnCursor::new(0, 100); // window_update_threshold = 100
        // 250 bytes ⇒ 2 full thresholds (200), residual 50.
        account_window_updates(&mut c, 250, stats);
        assert_eq!(stats.tcp_zcrx_window_updates.load(core::sync::atomic::Ordering::Relaxed), 2);
        assert_eq!(c.bytes_since_window_update, 50);
        // +60 ⇒ residual 110 ⇒ 1 more threshold, residual 10.
        account_window_updates(&mut c, 60, stats);
        assert_eq!(stats.tcp_zcrx_window_updates.load(core::sync::atomic::Ordering::Relaxed), 3);
        assert_eq!(c.bytes_since_window_update, 10);
        // Sub-threshold add ⇒ no increment, residual accrues.
        account_window_updates(&mut c, 0, stats);
        assert_eq!(stats.tcp_zcrx_window_updates.load(core::sync::atomic::Ordering::Relaxed), 3);
        assert_eq!(c.bytes_since_window_update, 10);
    }

    // ── §172.12.5 — scan_stalled_cursors (watchdog) ─────────────────────

    /// A stalled cursor (unconsumed > half rcvbuf) accrues `stall_ticks` and is
    /// collected once it reaches `stall_deadline_ticks` ; a healthy cursor never
    /// accrues ; a cursor that drains resets to 0.
    #[test]
    fn scan_stalled_cursors_trips_at_deadline_and_resets_on_drain() {
        let mut cursors: Vec<Option<TcpConnCursor>> = vec![None; 2];
        // cursor 0 : stalled — unconsumed 200 > half(256) = 128.
        let mut c0 = TcpConnCursor::new(0, 65_536);
        c0.stream_pos = 200;
        cursors[0] = Some(c0);
        // cursor 1 : healthy — unconsumed 50 < 128.
        let mut c1 = TcpConnCursor::new(8, 65_536);
        c1.stream_pos = 50;
        cursors[1] = Some(c1);
        let rcvbuf = 256u64;
        let deadline = 3u16;
        let mut to_close: smallvec::SmallVec<[u32; 8]> = smallvec::SmallVec::new();
        // Ticks 1 + 2 : accrue, not yet at deadline.
        scan_stalled_cursors(&mut cursors, rcvbuf, deadline, &mut to_close);
        scan_stalled_cursors(&mut cursors, rcvbuf, deadline, &mut to_close);
        assert!(to_close.is_empty(), "2 < deadline 3");
        assert_eq!(cursors[0].as_ref().unwrap().stall_ticks, 2);
        assert_eq!(
            cursors[1].as_ref().unwrap().stall_ticks,
            0,
            "healthy conn never accrues"
        );
        // Tick 3 : cursor 0 hits the deadline → collected for force-close.
        scan_stalled_cursors(&mut cursors, rcvbuf, deadline, &mut to_close);
        assert_eq!(to_close.as_slice(), &[0u32], "stalled cursor 0 collected");
        // cursor 0 now drains (consumed catches up) → stall_ticks resets.
        cursors[0].as_mut().unwrap().consumed_pos = 200; // unconsumed → 0
        let mut to_close2: smallvec::SmallVec<[u32; 8]> = smallvec::SmallVec::new();
        scan_stalled_cursors(&mut cursors, rcvbuf, deadline, &mut to_close2);
        assert!(to_close2.is_empty(), "drained conn not collected");
        assert_eq!(
            cursors[0].as_ref().unwrap().stall_ticks,
            0,
            "drained conn resets stall_ticks"
        );
    }

    // ── §172.11.1d.3 chunk D — Drop mock harness tests ──────────────────
    //
    // Closes `F-§172.11.1d.2c-i13-partial-failure-drop-test` PARTIAL via
    // the `DropKernelOps` cfg-gated trait abstraction. Tests verify the
    // Drop sequence (FLUSH_RQ retry-until-deadline + munmap × 2) under
    // synthetic kernel responses without invoking real syscalls.

    use std::cell::{Cell, RefCell};

    /// §172.11.1d.3 chunk D — Test impl of `DropKernelOps`. Records call
    /// counts + returns scripted responses (FIFO from the response Vecs).
    /// Empty Vec ⇒ default behavior (Ok / 0 success).
    struct MockKernelOps {
        flush_rq_responses: RefCell<Vec<std::io::Result<()>>>,
        munmap_responses: RefCell<Vec<i32>>,
        flush_rq_calls: Cell<u32>,
        munmap_calls: Cell<u32>,
    }

    impl MockKernelOps {
        fn new(flush: Vec<std::io::Result<()>>, munmap: Vec<i32>) -> Self {
            Self {
                flush_rq_responses: RefCell::new(flush),
                munmap_responses: RefCell::new(munmap),
                flush_rq_calls: Cell::new(0),
                munmap_calls: Cell::new(0),
            }
        }
    }

    impl DropKernelOps for MockKernelOps {
        unsafe fn flush_rq(
            &self,
            _ring_fd: RawFd,
            _zcrx_id: u32,
            _registered: bool,
        ) -> std::io::Result<()> {
            self.flush_rq_calls.set(self.flush_rq_calls.get() + 1);
            let mut resp = self.flush_rq_responses.borrow_mut();
            if resp.is_empty() {
                Ok(())
            } else {
                resp.remove(0)
            }
        }

        unsafe fn munmap(&self, _ptr: *mut libc::c_void, _len: usize) -> i32 {
            self.munmap_calls.set(self.munmap_calls.get() + 1);
            let mut resp = self.munmap_responses.borrow_mut();
            if resp.is_empty() {
                0
            } else {
                resp.remove(0)
            }
        }
    }

    /// Helper : non-null but synthetic pointer (mock impls don't deref it,
    /// `debug_assert!(!ptr.is_null())` passes). §172.11.1d.3 R1-L1 fix —
    /// `std::ptr::dangling_mut` over `0x1 as *mut _` (clippy-idiomatic +
    /// self-documenting, Rust 1.84+ stable API).
    fn dummy_nonnull_ptr() -> *mut libc::c_void {
        std::ptr::dangling_mut::<libc::c_void>()
    }

    /// Drop happy path : flush_rq Ok + munmap × 2 success ⇒ 0 failures.
    #[test]
    fn drop_steps_happy_path_zero_failures() {
        let stats = IoStats::default();
        let mock = MockKernelOps::new(vec![Ok(())], vec![0, 0]);
        execute_drop_steps(
            /*ring_fd=*/ -1,
            /*zcrx_id=*/ 0,
            /*registered=*/ false,
            /*deadline_ms=*/ 5000,
            dummy_nonnull_ptr(),
            /*area_len=*/ 4096,
            dummy_nonnull_ptr(),
            /*refill_mask=*/ 1023,
            &stats,
            &mock,
        );
        assert_eq!(mock.flush_rq_calls.get(), 1);
        assert_eq!(mock.munmap_calls.get(), 2);
        assert_eq!(stats.zcrx_flush_rq_failures.load(Ordering::Relaxed), 0);
        assert_eq!(stats.zcrx_flush_rq_deadline_hits.load(Ordering::Relaxed), 0);
        assert_eq!(stats.zcrx_munmap_failures.load(Ordering::Relaxed), 0);
        // E-review FB-M1 : clean teardown (both munmaps OK, not wedged) ⇒
        // munmap_ok = 1, no leak.
        assert_eq!(stats.zcrx_munmap_ok.load(Ordering::Relaxed), 1);
        assert_eq!(stats.zcrx_munmap_leak.load(Ordering::Relaxed), 0);
    }

    /// Drop munmap failure × 2 ⇒ `zcrx_munmap_failures = 2`. Counter-only
    /// observability ; Drop continues past errors.
    #[test]
    fn drop_steps_munmap_failures_recorded() {
        let stats = IoStats::default();
        let mock = MockKernelOps::new(vec![Ok(())], vec![-1, -1]);
        execute_drop_steps(
            -1,
            0,
            false,
            5000,
            dummy_nonnull_ptr(),
            4096,
            dummy_nonnull_ptr(),
            1023,
            &stats,
            &mock,
        );
        assert_eq!(mock.munmap_calls.get(), 2);
        assert_eq!(stats.zcrx_munmap_failures.load(Ordering::Relaxed), 2);
        // E-review FB-M1 : a failed munmap is NOT a clean teardown ⇒ munmap_ok
        // stays 0 ; not wedged ⇒ no leak.
        assert_eq!(stats.zcrx_munmap_ok.load(Ordering::Relaxed), 0);
        assert_eq!(stats.zcrx_munmap_leak.load(Ordering::Relaxed), 0);
    }

    /// Drop flush_rq non-EBUSY Err ⇒ `zcrx_flush_rq_failures = 1`. No
    /// retry, single failure recorded, Drop continues to munmap.
    #[test]
    fn drop_steps_flush_rq_non_ebusy_err_recorded() {
        let stats = IoStats::default();
        let mock = MockKernelOps::new(
            vec![Err(std::io::Error::from_raw_os_error(libc::EINVAL))],
            vec![0, 0],
        );
        execute_drop_steps(
            -1,
            0,
            false,
            5000,
            dummy_nonnull_ptr(),
            4096,
            dummy_nonnull_ptr(),
            1023,
            &stats,
            &mock,
        );
        assert_eq!(mock.flush_rq_calls.get(), 1);
        assert_eq!(stats.zcrx_flush_rq_failures.load(Ordering::Relaxed), 1);
        // EINVAL is not deadline-related ; deadline_hits stays 0.
        assert_eq!(stats.zcrx_flush_rq_deadline_hits.load(Ordering::Relaxed), 0);
        // munmap × 2 still ran (Drop continues past a non-EBUSY flush_rq Err —
        // it does NOT signal ongoing NIC DMA, so munmap is safe).
        assert_eq!(mock.munmap_calls.get(), 2);
        // E-review FB-M1 : non-EBUSY err is NOT wedged ⇒ clean munmap ⇒
        // munmap_ok = 1, no leak.
        assert_eq!(stats.zcrx_munmap_ok.load(Ordering::Relaxed), 1);
        assert_eq!(stats.zcrx_munmap_leak.load(Ordering::Relaxed), 0);
    }

    /// Drop flush_rq EBUSY past deadline ⇒ kernel-wedged ⇒ ACCEPT-LEAK
    /// (E-review FB-M1) : `zcrx_flush_rq_deadline_hits = 1`, munmap is SKIPPED
    /// (the NIC may still DMA into the area — unmapping would risk a UAF), and
    /// `zcrx_munmap_leak = 1`. Deadline of 0 ms forces the immediate
    /// "past deadline" path on the first EBUSY response.
    #[test]
    fn drop_steps_flush_rq_ebusy_past_deadline_accept_leaks() {
        let stats = IoStats::default();
        let mock = MockKernelOps::new(
            vec![Err(std::io::Error::from_raw_os_error(libc::EBUSY))],
            vec![0, 0],
        );
        execute_drop_steps(
            -1,
            0,
            false,
            /*deadline_ms=*/ 0, // immediate past-deadline on EBUSY
            dummy_nonnull_ptr(),
            4096,
            dummy_nonnull_ptr(),
            1023,
            &stats,
            &mock,
        );
        assert_eq!(mock.flush_rq_calls.get(), 1);
        // EBUSY past deadline ⇒ deadline_hits, NOT failures.
        assert_eq!(stats.zcrx_flush_rq_deadline_hits.load(Ordering::Relaxed), 1);
        assert_eq!(stats.zcrx_flush_rq_failures.load(Ordering::Relaxed), 0);
        // Accept-leak : munmap is SKIPPED entirely (no UAF), leak counted.
        assert_eq!(mock.munmap_calls.get(), 0, "wedged ⇒ munmap skipped (accept-leak)");
        assert_eq!(stats.zcrx_munmap_leak.load(Ordering::Relaxed), 1);
        assert_eq!(stats.zcrx_munmap_ok.load(Ordering::Relaxed), 0);
        assert_eq!(stats.zcrx_munmap_failures.load(Ordering::Relaxed), 0);
    }

    /// Drop flush_rq mixed failure + 1 munmap failure ⇒ counters split
    /// across distinct fields per E M5 disambiguation rationale.
    #[test]
    fn drop_steps_mixed_failures_split_correctly() {
        let stats = IoStats::default();
        let mock = MockKernelOps::new(
            vec![Err(std::io::Error::from_raw_os_error(libc::EFAULT))],
            vec![0, -1], // first munmap Ok, second munmap Err
        );
        execute_drop_steps(
            -1,
            0,
            false,
            5000,
            dummy_nonnull_ptr(),
            4096,
            dummy_nonnull_ptr(),
            1023,
            &stats,
            &mock,
        );
        assert_eq!(stats.zcrx_flush_rq_failures.load(Ordering::Relaxed), 1);
        assert_eq!(stats.zcrx_munmap_failures.load(Ordering::Relaxed), 1);
        assert_eq!(stats.zcrx_flush_rq_deadline_hits.load(Ordering::Relaxed), 0);
        // E-review FB-M1 : EFAULT is non-EBUSY (not wedged) ⇒ munmap ran ; one
        // failed ⇒ munmap_ok stays 0, no leak.
        assert_eq!(stats.zcrx_munmap_ok.load(Ordering::Relaxed), 0);
        assert_eq!(stats.zcrx_munmap_leak.load(Ordering::Relaxed), 0);
    }
}
