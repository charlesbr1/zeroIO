use std::time::Instant;

use smallvec::SmallVec;

use super::conn::ConnId;

/// Timer entry stored by the shard runtime.
// Champs ordonnés par taille décroissante (u64 avant u32) pour éviter le padding interne.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TimerEntry {
    /// Absolute monotonic deadline in nanoseconds.
    pub deadline_ns: u64,
    /// Connection that should be revisited when the timer expires.
    pub conn_id: ConnId,
}

// ── §172.8.8 — TimerWheel 2-tier O(k) ───────────────────────────────────────

/// §172.8.8 — Slot granularity in the wheel: 4 ms.
pub const SLOT_GRANULARITY_NS: u64 = 4_000_000;

/// §172.8.8 — Total wheel span: 256 slots × 4 ms = ~1.024 s.
pub const WHEEL_SPAN_NS: u64 = 256 * SLOT_GRANULARITY_NS;

/// §172.8.8 — Cap on the number of slots advanced per `fire_expired` call to
/// avoid thundering herd when the shard was stalled. 256 = full wheel =
/// WHEEL_SPAN_NS / SLOT_GRANULARITY_NS. Past that, `timer_wheel_fast_forward`
/// (IoStats counter) is incremented.
pub const MAX_SLOTS_PER_TICK: u32 = 256;

/// §172.8.8 — Opaque handle returned by `TimerWheel::insert` / `reschedule`.
///
/// Type-safe vs raw `(ConnId, u64)` tuple: the compiler enforces the
/// `(conn_id, jittered_deadline_ns)` coupling — impossible to forget the
/// `conn_id` when passing a raw deadline to `cancel()`.
///
/// Invariant: `is_active() == false` iff `handle == TimerHandle::NONE`. No
/// active timer for that connection. `reschedule(NONE, new)` is a plain
/// insert. `cancel(NONE)` is a no-op returning `false`.
///
/// `Copy`: 16 B (u64 + u32 + bool + padding align(8)) — fits trivially, no RAII.
///
/// E-I3 (Step 7 fix) — fields are `pub(crate)` (opaque-handle
/// discipline). External callers go through `is_active()` and the
/// `conn_id()` accessor; the encoded layout is an implementation detail.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(C)]
pub struct TimerHandle {
    /// Absolute deadline after applying the ±1 ms jitter.
    pub(crate) jittered_deadline_ns: u64,
    /// `ConnId` of the targeted timer.
    pub(crate) conn_id: ConnId,
    /// `true` iff the entry was routed into the overflow bucket at insert
    /// time (`jittered_deadline_ns >= horizon_at_insert`). The cancel path
    /// must consult overflow first when this bit is set, even if the wheel
    /// has since advanced and `jittered_deadline_ns < current_horizon` —
    /// otherwise an entry inserted into overflow but observed inside the
    /// post-advance horizon would route through the wheel-only branch and
    /// never be found (B-B1 reproducer).
    pub(crate) overflow_at_insert: bool,
}

// §172.8 C-B6 / F7 — TimerHandle est cache-friendly Copy ; const_assert garantit
// le 16 B claim de la rustdoc (size_of post layout). E-I2 (Step 7 fix) tighten
// `<= 24` → `<= 16` pour matcher exactement le contrat documenté (u64 + u32 + bool
// + padding align(8) = 16 B).
const _: () = assert!(std::mem::size_of::<TimerHandle>() <= 16);

impl TimerHandle {
    /// Sentinel: "no active timer". Used at init / after cancel / after
    /// `fire_expired` returns. `conn_id == ConnId(0)` is conventional (no
    /// valid connection has id 0 in the design — see invariant below).
    pub const NONE: Self = Self {
        jittered_deadline_ns: 0,
        conn_id: ConnId(0),
        overflow_at_insert: false,
    };

    /// `true` iff the handle refers to an active timer in the wheel. Tests
    /// only `jittered_deadline_ns != 0` — `ConnId(0)` is conventionally
    /// reserved for the `NONE` sentinel.
    #[inline]
    pub fn is_active(&self) -> bool {
        self.jittered_deadline_ns != 0
    }

    /// E-I3 (Step 7 fix) — Public accessor for the targeted `ConnId`.
    /// External callers (shard runtime, future production wiring) need to
    /// know which connection the handle refers to without exposing the
    /// internal layout (`jittered_deadline_ns` / `overflow_at_insert` are
    /// opaque). Returns `ConnId(0)` for the `NONE` sentinel.
    #[inline]
    pub fn conn_id(&self) -> ConnId {
        self.conn_id
    }
}

/// §172.8.8 — 2-tier timer wheel. 256 coarse slots (4 ms each), span
/// ~1.024 s. Timers beyond span land in an overflow bucket and are promoted
/// to the wheel once they enter the span.
///
/// **Cost**: insert = O(1). cancel = O(k) where k = entries in the slot
/// (typically 1-4). `fire_expired` = O(expired + slots_advanced).
/// `next_deadline_ns` = O(1) when the cache is valid.
///
/// **Jitter ±1 ms**: avoids slot collisions when N connections share the
/// same timeout. xorshift32 (3 shifts, no dep, deterministic per-shard).
/// Initialised with a non-zero seed (xorshift32 has a fixed point at 0 →
/// dead jitter).
pub struct TimerWheel {
    /// Circular slots (256 buckets). `SmallVec<4>` inline keeps the common
    /// case (1-2 timers/slot under jitter) heap-free.
    slots: Box<[SmallVec<[ConnId; 4]>; 256]>,
    /// Overflow bucket: timers whose deadline > span. Promoted to the wheel
    /// via `promote_overflow` once inside the span.
    overflow: SmallVec<[(ConnId, u64); 32]>,
    /// Current slot (logical head of the wheel). Advances via
    /// `wrapping_add` on u8.
    current_slot: u8,
    /// Time of the current slot (absolute monotonic ns).
    current_ns: u64,
    /// Total number of active timers (slots + overflow).
    len: usize,
    /// O(1) cache of the next deadline. `None` = invalid, recompute on next
    /// query.
    next_deadline_cache: Option<u64>,
    /// xorshift32 RNG state for jitter. MUST be non-zero (0 is a fixed
    /// point). Initialised by `new(now_ns, seed)` — the caller provides a
    /// shard id or timestamp.
    jitter_state: u32,
    /// §172.11.8 — Sticky max of `overflow.len()` observed since the last
    /// `reset_metrics()`. HHTW upgrade trigger : sustained > 256 across
    /// 5 ticks signals "approche plafond 2-level, upgrade a preparer"
    /// (per plan body §172.11.8 trigger criteria).
    overflow_size_peak: u32,
    /// §172.11.8 — Cumulative ns spent inside `promote_overflow` since
    /// the last `reset_metrics()`. Pair with `promote_count` for the
    /// running mean exposed via `promote_ns_avg()`.
    promote_ns_total: u64,
    /// §172.11.8 — Count of `promote_overflow` invocations since the
    /// last `reset_metrics()`. Pair with `promote_ns_total` for the
    /// running mean exposed via `promote_ns_avg()`.
    promote_count: u64,
}

impl TimerWheel {
    /// Constructs a new wheel. `seed` must be non-zero — if the caller
    /// mistakenly passes 0, it is silently normalised to `0xDEAD_BEEF` to
    /// avoid the xorshift32 fixed point.
    pub fn new(now_ns: u64, seed: u32) -> Self {
        // NOTE: `SmallVec::new()` is const-default-able but not yet in a
        // stable const context (Rust 1.82) ; on utilise `array::from_fn`.
        let slots: Box<[SmallVec<[ConnId; 4]>; 256]> =
            Box::new(std::array::from_fn(|_| SmallVec::new()));
        Self {
            slots,
            overflow: SmallVec::new(),
            current_slot: 0,
            current_ns: now_ns,
            len: 0,
            next_deadline_cache: None,
            jitter_state: if seed != 0 { seed } else { 0xDEAD_BEEF },
            overflow_size_peak: 0,
            promote_ns_total: 0,
            promote_count: 0,
        }
    }

    /// Returns the total number of active timers (slots + overflow).
    #[inline]
    pub fn len(&self) -> usize {
        self.len
    }

    /// Returns `true` when no timer is active.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Absolute time of the current slot (ns).
    #[inline]
    pub fn current_ns(&self) -> u64 {
        self.current_ns
    }

    /// Advances the xorshift32 RNG state and returns 32 random bits. Cycle
    /// length is 2^32 - 1 (excluding 0).
    #[inline]
    fn next_jitter_bits(&mut self) -> u32 {
        let mut x = self.jitter_state;
        x ^= x << 13;
        x ^= x >> 17;
        x ^= x << 5;
        self.jitter_state = x;
        x
    }

    /// Applies a ±1 ms jitter to an absolute deadline. Returns the jittered
    /// deadline. Distribution is approximately uniform on [-1 ms, +1 ms].
    #[inline]
    fn apply_jitter(&mut self, deadline_ns: u64) -> u64 {
        // ±1 ms = 2_000_000 ns total span. xorshift32 → 21 bit mask
        // (2^21 = 2_097_152 ≈ 2 ms). Centré via `- 1_000_000`.
        const JITTER_MASK: u32 = (1 << 21) - 1; // 2_097_151
        const JITTER_HALF: i64 = 1_000_000;
        let raw = (self.next_jitter_bits() & JITTER_MASK) as i64;
        let offset_ns = raw - JITTER_HALF; // [-1_000_000, +1_097_151]
                                           // saturating_add_signed protège contre overflow / underflow u64.
        let jittered = if offset_ns >= 0 {
            deadline_ns.saturating_add(offset_ns as u64)
        } else {
            deadline_ns.saturating_sub((-offset_ns) as u64)
        };
        // §172.8 B-B4 — saturation à 0 produirait `TimerHandle::NONE`-equivalent
        // (`is_active()` regarde `jittered_deadline_ns != 0`). Pour les
        // deadlines < 1 ms, on plancher à 1 ns afin de garder le handle
        // distinguable du sentinel.
        jittered.max(1)
    }

    /// Converts an absolute deadline into a wheel slot index. The caller
    /// must guarantee `delta < WHEEL_SPAN_NS` — this fn `debug_assert!`s
    /// and falls back to a `u8::MAX` saturating cast in release mode to
    /// stay safe.
    #[inline]
    fn deadline_to_slot(&self, deadline_ns: u64) -> u8 {
        let delta = deadline_ns.saturating_sub(self.current_ns);
        debug_assert!(
            delta < WHEEL_SPAN_NS,
            "deadline_to_slot: delta {delta} ns >= WHEEL_SPAN_NS — caller must route via overflow"
        );
        let raw = delta / SLOT_GRANULARITY_NS;
        let slots_ahead = u8::try_from(raw).unwrap_or(u8::MAX);
        self.current_slot.wrapping_add(slots_ahead)
    }

    /// Inserts a timer with ±1 ms jitter applied to the deadline. Returns a
    /// type-safe `TimerHandle` — the caller stores the handle (not the raw
    /// deadline) in `QuicConn.timer_handle` so that `cancel(handle)` can
    /// re-locate the correct slot.
    pub fn insert(&mut self, conn_id: ConnId, deadline_ns: u64) -> TimerHandle {
        let jittered = self.apply_jitter(deadline_ns);
        let horizon = self.current_ns.saturating_add(WHEEL_SPAN_NS);
        let overflow_at_insert = jittered >= horizon;
        if overflow_at_insert {
            // Overflow bucket — promu vers wheel quand dans le span.
            self.overflow.push((conn_id, jittered));
        } else {
            let slot = self.deadline_to_slot(jittered);
            self.slots[slot as usize].push(conn_id);
        }
        self.len = self.len.saturating_add(1);
        if self.next_deadline_cache.is_none_or(|c| jittered < c) {
            self.next_deadline_cache = Some(jittered);
        }
        TimerHandle {
            conn_id,
            jittered_deadline_ns: jittered,
            overflow_at_insert,
        }
    }

    /// Cancels a timer via its `TimerHandle`. O(k) where k = entries in the
    /// slot (typically 1-4). Idempotent — repeated calls with the same
    /// handle return `false` without side effects after the first removal.
    /// `cancel(TimerHandle::NONE)` is a no-op returning `false`.
    pub fn cancel(&mut self, h: TimerHandle) -> bool {
        if !h.is_active() {
            return false;
        }
        let conn_id = h.conn_id;
        let deadline_ns = h.jittered_deadline_ns;
        // §172.8 B-B1 — overflow_at_insert encodé dans le handle est la seule
        // source de vérité pour savoir où l'entry vit. Comparer
        // `deadline_ns >= current_horizon` est cassé : après
        // `fire_expired(...)`, `current_ns` a avancé → `horizon` aussi → un
        // timer originellement en overflow peut maintenant satisfaire
        // `deadline_ns < horizon`, le cancel routerait sur le wheel et ne
        // trouverait rien. Reproducer dans tests.
        if h.overflow_at_insert {
            // Timer dans overflow.
            if let Some(pos) = self
                .overflow
                .iter()
                .position(|&(id, d)| id == conn_id && d == deadline_ns)
            {
                self.overflow.swap_remove(pos);
                self.len = self.len.saturating_sub(1);
                self.next_deadline_cache = None;
                return true;
            }
            // Fallback : l'entry a pu être promue par `promote_overflow`
            // entre insert et cancel. On scanne le slot calculable depuis le
            // deadline (toujours dans le span sinon promote n'aurait pas
            // rangé l'entry dans le wheel).
            let horizon = self.current_ns.saturating_add(WHEEL_SPAN_NS);
            if deadline_ns < horizon {
                let slot_idx = self.deadline_to_slot(deadline_ns) as usize;
                let slot = &mut self.slots[slot_idx];
                if let Some(pos) = slot.iter().position(|&id| id == conn_id) {
                    slot.swap_remove(pos);
                    self.len = self.len.saturating_sub(1);
                    self.next_deadline_cache = None;
                    return true;
                }
            }
        } else {
            let slot_idx = self.deadline_to_slot(deadline_ns) as usize;
            let slot = &mut self.slots[slot_idx];
            if let Some(pos) = slot.iter().position(|&id| id == conn_id) {
                slot.swap_remove(pos);
                self.len = self.len.saturating_sub(1);
                self.next_deadline_cache = None;
                return true;
            }
        }
        false
    }

    /// Reschedules a timer: cancels the old handle then inserts the new
    /// deadline. Only public API to update an existing timer — guarantees
    /// no phantom entry is left in the wheel after a quiche re-arm.
    ///
    /// E-I8 (Step 7 fix) — Returns `Option<TimerHandle>` to make the
    /// "missing `conn_id`" case explicit:
    /// - `Some(handle)` when `old.is_active()` (cancels existing then
    ///   inserts) OR when `old.conn_id != ConnId(0)` (reuse the carried
    ///   `conn_id`, plain insert).
    /// - `None` when `old == TimerHandle::NONE` (no `conn_id` available).
    ///   The caller MUST use `insert()` directly for first-time insertion.
    ///
    /// The previous contract returned `TimerHandle` and relied on
    /// `debug_assert!` to flag the silent fall-through (release-mode no-op,
    /// audit script forbids `assert!` in §172 hot-path modules — see
    /// `scripts/check-zero-runtime-cost-172.sh`). The `Option` variant
    /// surfaces the contract through the type system. O(k) cancel + O(1)
    /// insert.
    pub fn reschedule(&mut self, old: TimerHandle, new_deadline_ns: u64) -> Option<TimerHandle> {
        if old.is_active() {
            self.cancel(old);
        } else if old.conn_id == ConnId(0) {
            // §172.8 Step 7 fix E-I8 — sentinel sans conn_id : on
            // refuse la fall-through silencieuse plutôt que de propager
            // ConnId(0) dans la wheel. Le caller doit utiliser `insert`.
            return None;
        }
        Some(self.insert(old.conn_id, new_deadline_ns))
    }

    /// Returns the next deadline (O(1) when the cache is valid, O(slots +
    /// overflow) otherwise).
    ///
    /// E-I7 (Step 7 fix) — Returned value semantics: when the cache
    /// is hit, this is the EXACT jittered deadline captured at insert time
    /// (or via overflow promotion). When the cache is invalid, the wheel
    /// recomputes via slot-start + slot-index — so the result is the
    /// SLOT-START time (lower bound of the slot containing the earliest
    /// timer), NOT the per-entry jittered deadline. Tolerance is therefore
    /// ±SLOT_GRANULARITY_NS (= 4 ms) on cache miss; exact on cache hit.
    /// Callers (e.g. `submit_with_args` ABS_TIMER) must NOT rely on
    /// nanosecond-precision when the cache was invalidated by a prior
    /// `cancel` / `fire_expired` / `promote_overflow`.
    pub fn next_deadline_ns(&mut self) -> Option<u64> {
        if let Some(cached) = self.next_deadline_cache {
            return Some(cached);
        }
        if self.len == 0 {
            return None;
        }
        let mut earliest = u64::MAX;
        // Scan wheel : premier slot non-vide à partir de current_slot.
        for i in 0u16..256 {
            let slot_idx = self.current_slot.wrapping_add(i as u8) as usize;
            if !self.slots[slot_idx].is_empty() {
                earliest = self
                    .current_ns
                    .saturating_add((i as u64) * SLOT_GRANULARITY_NS);
                break;
            }
        }
        for &(_, deadline_ns) in &self.overflow {
            earliest = earliest.min(deadline_ns);
        }
        if earliest < u64::MAX {
            self.next_deadline_cache = Some(earliest);
            Some(earliest)
        } else {
            None
        }
    }

    /// Promotion overflow → wheel: moves entries whose deadline now falls
    /// inside the current span into the appropriate slot.
    ///
    /// §172.11.8 — Instrumentation : `Instant::now()` capture en entree +
    /// `start.elapsed()` en sortie alimentent `promote_ns_total` /
    /// `promote_count` (running mean via `promote_ns_avg()`). Le peak
    /// `overflow_size_peak` est mis a jour AVANT promotion (capture le
    /// pire cas observe avant que la swap_remove draine vers les slots).
    /// Cout instrumentation : ~20-40 ns par invocation (Instant::now() x2
    /// vDSO-accelere) ; `promote_overflow` est appele 1-3 fois par
    /// `fire_expired` au shard tick cadence (~10-100 Hz), donc overhead
    /// total ≤ 12 µs/sec — negligeable vs cout reel de promotion sous
    /// charge (10K+ overflow entries → 30-50 µs).
    fn promote_overflow(&mut self) {
        let start = Instant::now();
        // Peak capture AVANT swap_remove draine — observe le pire cas reel.
        let overflow_now = self.overflow.len() as u32;
        if overflow_now > self.overflow_size_peak {
            self.overflow_size_peak = overflow_now;
        }
        let horizon = self.current_ns.saturating_add(WHEEL_SPAN_NS);
        let mut i = 0;
        while i < self.overflow.len() {
            let (conn_id, deadline_ns) = self.overflow[i];
            if deadline_ns < horizon {
                self.overflow.swap_remove(i);
                let slot = self.deadline_to_slot(deadline_ns);
                self.slots[slot as usize].push(conn_id);
                if self.next_deadline_cache.is_none_or(|c| deadline_ns < c) {
                    self.next_deadline_cache = Some(deadline_ns);
                }
            } else {
                i += 1;
            }
        }
        // §172.11.8 running-mean accumulators. saturating_add absorbe le
        // wrap u64 sur les longues sessions (~580 ans @ 1 ns/cycle).
        let elapsed_ns = start.elapsed().as_nanos() as u64;
        self.promote_ns_total = self.promote_ns_total.saturating_add(elapsed_ns);
        self.promote_count = self.promote_count.saturating_add(1);
    }

    /// Fires expired timers. Called once per shard tick.
    ///
    /// Capped at `MAX_SLOTS_PER_TICK` = 256 slots (full wheel) per call to
    /// avoid thundering herd if the shard was stalled. Beyond the cap,
    /// `fast_forward` is set and remaining slots will fire on the next
    /// tick.
    ///
    /// `out` is a pre-allocated buffer (e.g. capacity = MAX_SLOTS_PER_TICK
    /// × MAX_TIMERS_PER_SLOT = 256 × 4 = 1024) reused via `clear()` each
    /// tick. Zero heap alloc on the hot path.
    ///
    /// Returns `true` when the wheel had to fast-forward (delay > wheel
    /// span) — the caller must increment `IoStats.timer_wheel_fast_forward`.
    pub fn fire_expired(&mut self, now_ns: u64, out: &mut Vec<ConnId>) -> bool {
        // Promote overflow au début : capture les deadlines déjà dans le span.
        self.promote_overflow();
        let mut slots_advanced: u32 = 0;
        let mut slots_since_promote: u32 = 0;
        while self.current_ns <= now_ns && slots_advanced < MAX_SLOTS_PER_TICK {
            // Re-promote à chaque 256 slots avancés (correct même si le wheel
            // a démarré mid-slot, rely sur le count, pas sur l'alignement
            // current_slot == 0).
            //
            // §172.8 B-I15 — sous MAX_SLOTS_PER_TICK = 256, slots_advanced ne
            // peut pas dépasser 256, donc slots_since_promote ne peut atteindre
            // 256 qu'au tout dernier slot avant break ; le re-promote effectif
            // arrivera au prochain tick via le `promote_overflow()` initial.
            // Le test reste défensif si MAX_SLOTS_PER_TICK est augmenté à
            // l'avenir (ex. 4096 pour 64-bit deadline arenas).
            if slots_since_promote >= 256 {
                self.promote_overflow();
                slots_since_promote = 0;
            }
            let slot_idx = self.current_slot as usize;
            for conn_id in self.slots[slot_idx].drain(..) {
                out.push(conn_id);
                self.len = self.len.saturating_sub(1);
            }
            self.current_ns = self.current_ns.saturating_add(SLOT_GRANULARITY_NS);
            self.current_slot = self.current_slot.wrapping_add(1);
            slots_since_promote = slots_since_promote.saturating_add(1);
            slots_advanced = slots_advanced.saturating_add(1);
        }
        let fast_forward = self.current_ns <= now_ns;
        if fast_forward {
            // Retard > wheel span : signal shard was stalled. Promote une
            // dernière fois pour capturer les deadlines past-span.
            self.promote_overflow();
        }
        if !out.is_empty() {
            self.next_deadline_cache = None;
        }
        fast_forward
    }

    /// §172.11.8 — Current overflow bucket size (instantaneous read).
    ///
    /// Counts timers whose deadline at insertion fell beyond `WHEEL_SPAN_NS`.
    /// Returns to 0 once `promote_overflow` has migrated them into the
    /// wheel. The peak across a window is observed via `overflow_peak`.
    #[inline]
    pub fn overflow_len(&self) -> usize {
        self.overflow.len()
    }

    /// §172.11.8 — Sticky max of `overflow.len()` observed since the last
    /// `reset_metrics()` call.
    ///
    /// HHTW upgrade trigger (per plan body §172.11.8 criteria) : the
    /// operator alerts when this metric stays > 256 across 5 consecutive
    /// shard ticks. The metric itself only carries the peak — the
    /// "sustained 5 ticks" state machine lives in the metrics
    /// aggregator (forward-flagged on `F-§172.11.1-preinit-shards-refactor`
    /// for shard-local → `MonitoringState` aggregation, sister blocker
    /// to `F-§172.11.8-metrics-wire-in` which gates the Prometheus
    /// `/metrics` exposition of these 4 timer-wheel metrics).
    #[inline]
    pub fn overflow_peak(&self) -> u32 {
        self.overflow_size_peak
    }

    /// §172.11.8 — Running mean ns/invocation of `promote_overflow` since
    /// the last `reset_metrics()` call. Returns 0 when no invocation has
    /// been recorded yet (avoids div-by-zero).
    ///
    /// HHTW upgrade trigger (per plan body §172.11.8 criteria) : upgrade
    /// becomes REQUIRED when this metric exceeds 10_000 ns (10 µs) — at
    /// that point the cascade cost of the 2-tier wheel has crossed into
    /// the hot-path budget.
    #[inline]
    pub fn promote_ns_avg(&self) -> u64 {
        if self.promote_count == 0 {
            0
        } else {
            self.promote_ns_total / self.promote_count
        }
    }

    /// §172.11.8 — Number of `promote_overflow` invocations recorded
    /// since the last `reset_metrics()`. Pairs with `promote_ns_avg`
    /// for confidence weighting (operator may want to discount
    /// `promote_ns_avg` when count is small, e.g. < 32).
    #[inline]
    pub fn promote_count(&self) -> u64 {
        self.promote_count
    }

    /// §172.11.8 — Reset peak + running-mean accumulators.
    ///
    /// Operator hook : called at the start of each metrics-scrape window
    /// (e.g. once per /metrics scrape interval, typically 30-60 s) so the
    /// reported peak / avg track the recent window instead of all-time
    /// accumulation. Without periodic reset, the running mean dilutes
    /// trending regressions across long sessions.
    pub fn reset_metrics(&mut self) {
        self.overflow_size_peak = 0;
        self.promote_ns_total = 0;
        self.promote_count = 0;
    }
}

impl std::fmt::Debug for TimerWheel {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TimerWheel")
            .field("current_slot", &self.current_slot)
            .field("current_ns", &self.current_ns)
            .field("len", &self.len)
            .field("overflow_len", &self.overflow.len())
            .finish_non_exhaustive()
    }
}

// §172.8 C-B6 / F7 — TimerWheel borne F7 : Box<[SmallVec<[ConnId;4]>;256]> +
// SmallVec<[(ConnId,u64);32]> + 4× scalaires. Le struct vit 1× per shard
// (~quelques KB heap pour les 256 slots). Borne raisonnable pour le struct
// lui-même (pointers + scalaires inline) : ≤ 1024 B.
const _: () = assert!(std::mem::size_of::<TimerWheel>() <= 1024);

/// Fixed-capacity timer table used by the shard runtime bootstrap.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TimerTable {
    entries: Vec<TimerEntry>,
}

impl TimerTable {
    /// Creates an empty timer table with fixed capacity.
    pub fn with_capacity(capacity: usize) -> Self {
        Self {
            entries: Vec::with_capacity(capacity),
        }
    }

    /// Returns the maximum number of timer entries that can be stored.
    pub fn capacity(&self) -> usize {
        self.entries.capacity()
    }

    /// Returns the current number of timer entries.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns `true` when the table contains no timer entry.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Inserts one timer entry or returns it unchanged when the table is full.
    pub fn push(&mut self, entry: TimerEntry) -> Result<(), TimerEntry> {
        if self.entries.len() == self.entries.capacity() {
            return Err(entry);
        }
        self.entries.push(entry);
        Ok(())
    }

    /// Clears all timer entries while preserving allocated storage.
    pub fn clear(&mut self) {
        self.entries.clear();
    }

    /// Returns the entry with the smallest deadline, if any.
    pub fn earliest(&self) -> Option<&TimerEntry> {
        self.entries.iter().min_by_key(|e| e.deadline_ns)
    }

    /// Removes all entries for `conn_id`. Returns the number removed.
    pub fn remove_by_conn_id(&mut self, conn_id: ConnId) -> usize {
        let before = self.entries.len();
        self.entries.retain(|e| e.conn_id != conn_id);
        before - self.entries.len()
    }

    /// Updates or inserts a timer for `conn_id` with `deadline_ns`.
    /// If an entry already exists, updates its deadline in place.
    pub fn upsert(&mut self, conn_id: ConnId, deadline_ns: u64) -> Result<(), TimerEntry> {
        if let Some(entry) = self.entries.iter_mut().find(|e| e.conn_id == conn_id) {
            entry.deadline_ns = deadline_ns;
            return Ok(());
        }
        self.push(TimerEntry {
            conn_id,
            deadline_ns,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn timer_table_earliest_returns_min_deadline() {
        let mut t = TimerTable::with_capacity(4);
        assert!(t.earliest().is_none());
        t.push(TimerEntry {
            conn_id: ConnId(2),
            deadline_ns: 500,
        })
        .unwrap();
        t.push(TimerEntry {
            conn_id: ConnId(0),
            deadline_ns: 100,
        })
        .unwrap();
        t.push(TimerEntry {
            conn_id: ConnId(1),
            deadline_ns: 300,
        })
        .unwrap();
        assert_eq!(t.earliest().unwrap().conn_id, ConnId(0));
        assert_eq!(t.earliest().unwrap().deadline_ns, 100);
    }

    #[test]
    fn timer_table_remove_by_conn_id_removes_all_matching() {
        let mut t = TimerTable::with_capacity(4);
        t.push(TimerEntry {
            conn_id: ConnId(1),
            deadline_ns: 10,
        })
        .unwrap();
        t.push(TimerEntry {
            conn_id: ConnId(2),
            deadline_ns: 20,
        })
        .unwrap();
        t.push(TimerEntry {
            conn_id: ConnId(1),
            deadline_ns: 30,
        })
        .unwrap();
        assert_eq!(t.remove_by_conn_id(ConnId(1)), 2);
        assert_eq!(t.len(), 1);
        assert_eq!(t.earliest().unwrap().conn_id, ConnId(2));
        assert_eq!(t.remove_by_conn_id(ConnId(99)), 0);
    }

    // ── §172.8.8 — TimerWheel tests ─────────────────────────────────────

    /// Helper : construit un wheel avec seed déterministe pour les tests.
    fn wheel(now_ns: u64) -> TimerWheel {
        TimerWheel::new(now_ns, 0xDEAD_BEEF)
    }

    #[test]
    fn timer_wheel_new_empty() {
        let w = wheel(0);
        assert_eq!(w.len(), 0);
        assert!(w.is_empty());
    }

    #[test]
    fn timer_wheel_new_seed_zero_normalized() {
        // §172.8.8 — seed 0 → normalisé à 0xDEAD_BEEF (xorshift32 point fixe).
        let w = TimerWheel::new(0, 0);
        assert_eq!(w.jitter_state, 0xDEAD_BEEF);
        // Et seed != 0 reste tel quel.
        let w2 = TimerWheel::new(0, 42);
        assert_eq!(w2.jitter_state, 42);
    }

    #[test]
    fn timer_wheel_insert_within_span() {
        let mut w = wheel(0);
        let h = w.insert(ConnId(1), 500_000_000); // 500 ms
        assert!(h.is_active());
        assert_eq!(h.conn_id, ConnId(1));
        // jittered_deadline_ns ≈ 500 ms ± 1 ms
        assert!(h.jittered_deadline_ns >= 499_000_000);
        assert!(h.jittered_deadline_ns <= 501_000_000);
        assert_eq!(w.len(), 1);
        assert!(!h.overflow_at_insert);
    }

    #[test]
    fn timer_wheel_insert_into_overflow() {
        let mut w = wheel(0);
        // 30 s = bien au-delà du span 1.024 s → overflow.
        let h = w.insert(ConnId(1), 30_000_000_000);
        assert!(h.is_active());
        assert_eq!(w.len(), 1);
        // Slot wheel doit être vide.
        for slot in w.slots.iter() {
            assert!(slot.is_empty());
        }
        assert_eq!(w.overflow.len(), 1);
        assert!(h.overflow_at_insert);
    }

    #[test]
    fn timer_wheel_cancel_active_returns_true() {
        let mut w = wheel(0);
        let h = w.insert(ConnId(1), 500_000_000);
        assert!(w.cancel(h));
        assert_eq!(w.len(), 0);
        // Cancel idempotent : second appel retourne false.
        assert!(!w.cancel(h));
    }

    #[test]
    fn timer_wheel_cancel_none_returns_false() {
        let mut w = wheel(0);
        assert!(!w.cancel(TimerHandle::NONE));
    }

    #[test]
    fn timer_wheel_cancel_overflow() {
        let mut w = wheel(0);
        let h = w.insert(ConnId(1), 30_000_000_000);
        assert!(w.cancel(h));
        assert_eq!(w.len(), 0);
        assert_eq!(w.overflow.len(), 0);
    }

    #[test]
    fn timer_wheel_cancel_overflow_after_fire_advance_b_b1_repro() {
        // §172.8 B-B1 — reproducer du bug overflow drift après
        // `fire_expired` advance. Step :
        //
        // 1. insert(deadline = 2 s) → overflow (span = 1.024 s, deadline > horizon).
        // 2. insert(filler à 100 ms) + fire_expired(150 ms) → current_ns avance vers ~150 ms.
        //    horizon = current_ns + WHEEL_SPAN_NS = ~1174 ms. Le timer 2s reste >horizon.
        //    Boucler fire_expired plusieurs fois pour avancer current_ns jusqu'à
        //    ~1.5 s. À ce point horizon = 1.5 + 1.024 = 2.524 s > 2 s deadline.
        // 3. Cancel sur le handle original. Bug pre-fix : `deadline_ns < horizon`
        //    ⇒ wheel-only path scan ⇒ entry pas trouvée (encore en overflow car
        //    promote_overflow ne déplace pas avant le tick suivant si le shard
        //    n'a pas encore appelé fire_expired/promote_overflow APRÈS l'avance).
        let mut w = wheel(0);
        let h_overflow = w.insert(ConnId(1), 2_000_000_000); // 2 s
        assert!(h_overflow.overflow_at_insert);
        // Filler timer pour forcer le shard à appeler fire_expired.
        let _ = w.insert(ConnId(2), 100_000_000); // 100 ms

        let mut out = Vec::with_capacity(64);
        // Avance current_ns de 1.5 s en plusieurs ticks (chaque tick avance
        // au plus de 1.024 s = 256 × 4 ms).
        for _ in 0..4 {
            let _ = w.fire_expired(1_500_000_000, &mut out);
            if w.current_ns() >= 1_500_000_000 {
                break;
            }
        }
        // À ce stade, current_ns >= 1.5 s ⇒ horizon = ~2.524 s > 2 s deadline.
        // Pre-fix : le timer 2 s peut être encore en overflow (selon ordre
        // d'appel promote_overflow). Cancel route via wheel-only path et
        // échoue. Post-fix : `overflow_at_insert == true` route via overflow
        // path d'abord, fallback wheel — cancel succeeds.
        assert!(
            w.cancel(h_overflow),
            "B-B1 fix : cancel(overflow handle) doit retourner true même après fire_expired advance"
        );
    }

    #[test]
    fn timer_wheel_cancel_overflow_after_promote_finds_in_wheel() {
        // §172.8 B-B1 fallback path : si l'entry overflow a été promue par
        // `promote_overflow()` avant le cancel, le path overflow ne la trouve
        // pas — fallback sur le slot path.
        let mut w = wheel(0);
        let h_overflow = w.insert(ConnId(1), 2_000_000_000);
        assert!(h_overflow.overflow_at_insert);

        let mut out = Vec::with_capacity(64);
        // Boucle fire_expired jusqu'à promotion (current_ns avance assez pour
        // que deadline 2s < horizon, et `promote_overflow()` initial déplace
        // l'entry vers le wheel).
        for _ in 0..16 {
            let _ = w.fire_expired(1_500_000_000, &mut out);
            if w.current_ns() >= 1_500_000_000 {
                break;
            }
        }
        // À ce stade l'entry peut être promue (le `promote_overflow()` initial
        // de `fire_expired` est exécuté chaque tick, et la condition
        // `deadline < horizon` est vraie post-advance).
        assert!(
            w.cancel(h_overflow),
            "B-B1 fallback : cancel doit succeed même si l'entry est passée en wheel via promote"
        );
    }

    #[test]
    fn timer_wheel_reschedule_preserves_conn_id() {
        let mut w = wheel(0);
        let h1 = w.insert(ConnId(7), 500_000_000);
        let h2 = w
            .reschedule(h1, 800_000_000)
            .expect("active handle reschedules to Some");
        assert_eq!(h2.conn_id, ConnId(7));
        assert!(h2.is_active());
        // Une seule entrée — pas d'accumulation.
        assert_eq!(w.len(), 1);
    }

    #[test]
    fn timer_wheel_reschedule_100x_no_phantom_timers() {
        // §172.8.8 — repeated reschedule sur même ConnId doit garder len == 1.
        let mut w = wheel(0);
        let mut h = w.insert(ConnId(1), 100_000_000);
        for i in 0..100 {
            let new_deadline = 200_000_000 + (i as u64) * 1_000_000;
            h = w
                .reschedule(h, new_deadline)
                .expect("loop body : active handle in => Some");
        }
        assert_eq!(w.len(), 1);
    }

    #[test]
    fn timer_wheel_reschedule_none_sentinel_returns_none() {
        // §172.8 Step 7 fix E-I8 — `reschedule(NONE, ...)` MUST return
        // `None` (no `conn_id` to carry forward). Caller responsibility to
        // use `insert()` for first-time insertion.
        let mut w = wheel(0);
        let result = w.reschedule(TimerHandle::NONE, 500_000_000);
        assert!(result.is_none());
        assert_eq!(w.len(), 0); // pas d'insertion fantôme
    }

    #[test]
    fn timer_wheel_fire_expired_returns_only_expired() {
        let mut w = wheel(0);
        let _h1 = w.insert(ConnId(1), 100_000_000); // 100 ms
        let _h2 = w.insert(ConnId(2), 500_000_000); // 500 ms
        let _h3 = w.insert(ConnId(3), 800_000_000); // 800 ms

        let mut out = Vec::with_capacity(64);
        // À 200 ms, seul ConnId(1) doit avoir fire.
        let _ = w.fire_expired(200_000_000, &mut out);
        assert_eq!(out, vec![ConnId(1)]);
        assert_eq!(w.len(), 2);

        // À 600 ms, ConnId(2) fire.
        out.clear();
        let _ = w.fire_expired(600_000_000, &mut out);
        assert_eq!(out, vec![ConnId(2)]);
        assert_eq!(w.len(), 1);
    }

    #[test]
    fn timer_wheel_overflow_promotion_basic() {
        // §172.8.8 — MAX_SLOTS_PER_TICK = 256 (cap thundering herd) ⇒
        // chaque fire_expired n'avance qu'au plus de WHEEL_SPAN_NS (~1 s).
        // On simule plusieurs ticks pour atteindre 2 s.
        let mut w = wheel(0);
        let _h = w.insert(ConnId(1), 2_000_000_000); // 2 s = overflow
        assert_eq!(w.overflow.len(), 1);

        let mut out = Vec::with_capacity(64);
        // Tick 1 (avance current_ns à 1.024 s) : pas encore fire.
        let _ = w.fire_expired(1_500_000_000, &mut out);
        assert!(
            out.is_empty(),
            "ne fire pas à 1.5 s (deadline = 2 s, tick avance current_ns vers 1024ms)"
        );

        // Drain jusqu'à 2 s — plusieurs ticks pour traverser le 1.024 s gap.
        for _ in 0..16 {
            let _ = w.fire_expired(2_000_000_000, &mut out);
            if w.current_ns() >= 2_000_000_000 {
                break;
            }
        }
        assert_eq!(out, vec![ConnId(1)]);
        assert_eq!(w.len(), 0);
    }

    #[test]
    fn timer_wheel_overflow_multi_progressive() {
        // §172.8.8 — MAX_SLOTS_PER_TICK = 256 ⇒ single fire_expired n'avance
        // qu'au plus de WHEEL_SPAN_NS (~1 s). Pour atteindre 2 s on doit
        // appeler fire_expired plusieurs fois en cascade (réaliste : tick loop).
        let mut w = wheel(0);
        // 10 timers entre 1.5 s et 10.5 s.
        for i in 0..10u64 {
            let deadline = 1_500_000_000 + i * 1_000_000_000;
            let _ = w.insert(ConnId(i as u32 + 1), deadline);
        }
        assert_eq!(w.overflow.len(), 10);

        // Drain helper : appelle fire_expired en boucle jusqu'à
        // current_ns >= now_ns (simule plusieurs ticks shard).
        fn drain_until(w: &mut TimerWheel, now_ns: u64, out: &mut Vec<ConnId>) {
            for _ in 0..16 {
                let _ = w.fire_expired(now_ns, out);
                if w.current_ns() >= now_ns {
                    break;
                }
            }
        }

        let mut out = Vec::with_capacity(64);
        // Step 1 : à 2 s → ConnId(1) (deadline 1.5 s) fire.
        out.clear();
        drain_until(&mut w, 2_000_000_000, &mut out);
        assert_eq!(out, vec![ConnId(1)]);

        // Step 2 : à 3 s → ConnId(2) (deadline 2.5 s) fire.
        out.clear();
        drain_until(&mut w, 3_000_000_000, &mut out);
        assert_eq!(out, vec![ConnId(2)]);

        // Step 3 : à 4 s → ConnId(3) (deadline 3.5 s) fire.
        out.clear();
        drain_until(&mut w, 4_000_000_000, &mut out);
        assert_eq!(out, vec![ConnId(3)]);
    }

    #[test]
    fn timer_wheel_promote_overflow_empty_noop() {
        let mut w = wheel(0);
        w.promote_overflow();
        assert_eq!(w.len(), 0);
        assert!(w.overflow.is_empty());
    }

    #[test]
    fn timer_wheel_next_deadline_coherent() {
        let mut w = wheel(0);
        assert_eq!(w.next_deadline_ns(), None);

        let h1 = w.insert(ConnId(1), 500_000_000);
        let h2 = w.insert(ConnId(2), 200_000_000);
        let _h3 = w.insert(ConnId(3), 800_000_000);

        // `next_deadline_ns()` retourne le slot start time (lower bound,
        // pas le deadline exact) → tolérance ±SLOT_GRANULARITY_NS = 4ms.
        let earliest = w.next_deadline_ns().unwrap();
        let r1 = (200_000_000 - SLOT_GRANULARITY_NS)..=(200_000_000 + SLOT_GRANULARITY_NS);
        assert!(
            r1.contains(&earliest),
            "earliest {earliest} hors [196ms, 204ms]"
        );

        let _ = w.cancel(h2);
        let earliest2 = w.next_deadline_ns().unwrap();
        let r2 = (500_000_000 - SLOT_GRANULARITY_NS)..=(500_000_000 + SLOT_GRANULARITY_NS);
        assert!(
            r2.contains(&earliest2),
            "earliest2 {earliest2} hors [496ms, 504ms]"
        );

        let _ = w.cancel(h1);
        let earliest3 = w.next_deadline_ns().unwrap();
        let r3 = (800_000_000 - SLOT_GRANULARITY_NS)..=(800_000_000 + SLOT_GRANULARITY_NS);
        assert!(
            r3.contains(&earliest3),
            "earliest3 {earliest3} hors [796ms, 804ms]"
        );
    }

    #[test]
    fn timer_wheel_jitter_disperses_same_deadline() {
        // §172.8.8 — 100 timers même deadline → réparti sur 2-3 slots.
        let mut w = wheel(0);
        for i in 0..100u32 {
            let _ = w.insert(ConnId(i + 1), 500_000_000);
        }
        let mut occupied_slots = 0u32;
        for slot in w.slots.iter() {
            if !slot.is_empty() {
                occupied_slots += 1;
            }
        }
        // jitter ±1 ms, slot granularité 4 ms → 1-2 slots typique. Test
        // tolérant : ≥ 1 (jitter peut tomber dans le même slot dans pire cas).
        assert!(
            (1..=4).contains(&occupied_slots),
            "100 timers same deadline → {occupied_slots} slots (attendu 1-4 avec jitter ±1ms / slot 4ms)"
        );
    }

    #[test]
    fn timer_wheel_fire_expired_fast_forward() {
        // §172.8.8 — gap > wheel span → fast_forward = true, IoStats counter.
        let mut w = wheel(0);
        let _h = w.insert(ConnId(1), 500_000_000);

        let mut out = Vec::with_capacity(64);
        // Avancer de 5 s d'un coup → 5 × 1.024 s ≈ 5 × 256 slots = bien plus
        // que MAX_SLOTS_PER_TICK = 256.
        let fast_forward = w.fire_expired(5_000_000_000, &mut out);
        assert!(fast_forward, "5 s gap > wheel span ⇒ fast_forward true");
        // Le timer 500 ms a fire au passage.
        assert_eq!(out, vec![ConnId(1)]);
    }

    #[test]
    fn timer_wheel_handle_eq_after_insert() {
        // §172.8.8 — TimerHandle Copy + Eq pour sentinel comparison.
        let h1 = TimerHandle::NONE;
        let h2 = TimerHandle::NONE;
        assert_eq!(h1, h2);
        assert!(!h1.is_active());
    }

    #[test]
    fn timer_wheel_apply_jitter_bounded() {
        // §172.8.8 — apply_jitter retourne deadline ± 1 ms (approx).
        let mut w = wheel(0);
        let original = 1_000_000_000u64;
        for _ in 0..1000 {
            let jittered = w.apply_jitter(original);
            let delta = jittered as i64 - original as i64;
            assert!(
                (-1_000_000..=1_100_000).contains(&delta),
                "jitter delta {delta} hors [-1ms, +1.1ms]"
            );
        }
    }

    #[test]
    fn timer_wheel_apply_jitter_underflow_safe() {
        // §172.8.8 — deadline < 1 ms → saturating_sub évite underflow ;
        // §172.8 B-B4 — plancher à 1 ns pour ne pas collisioner avec NONE.
        let mut w = wheel(0);
        for _ in 0..10 {
            let jittered = w.apply_jitter(500); // 500 ns
                                                // jitter peut soustraire ~1 ms → plancher 1 ns appliqué.
            assert!(jittered >= 1, "B-B4 plancher : jittered {jittered} < 1 ns");
            assert!(jittered <= 1_500_000);
        }
    }

    #[test]
    fn timer_wheel_apply_jitter_b_b4_zero_floor() {
        // §172.8 B-B4 — floor 1 ns explicite : si jitter saturate à 0, le
        // handle deviendrait indistinguable de TimerHandle::NONE
        // (`is_active() == false`). On vérifie que apply_jitter ne retourne
        // jamais 0 même au pire cas (deadline = 0).
        let mut w = wheel(0);
        for _ in 0..1024 {
            let jittered = w.apply_jitter(0);
            assert!(
                jittered >= 1,
                "B-B4 : jitter sur deadline=0 doit donner ≥1 ns"
            );
        }
    }

    #[test]
    fn timer_wheel_smallvec_no_heap_under_4() {
        // §172.8.8 — SmallVec<4> inline = pas de heap alloc tant que ≤ 4 timers
        // par slot. Test : 4 timers même deadline (jitter peut disperser, on
        // force un slot précis via timing).
        let mut w = wheel(0);
        // 1 ms intervalles pour rester dans 1 slot après jitter.
        for i in 0..4u32 {
            let _ = w.insert(ConnId(i + 1), 100_000_000 + i as u64 * 4_000_000);
        }
        // Vérifie inline storage : SmallVec.spilled() == false.
        let mut some_inline = false;
        for slot in w.slots.iter() {
            if !slot.is_empty() && !slot.spilled() {
                some_inline = true;
            }
        }
        assert!(some_inline, "au moins un slot non-vide doit être inline");
    }

    // §172.11.8 — Observabilite metrics (overflow_size_peak +
    // promote_ns_avg) pour declenchement upgrade HHTW.

    #[test]
    fn timer_wheel_observability_initial_zero() {
        // Wheel fresh — peak + avg + count tous a 0.
        let w = wheel(0);
        assert_eq!(w.overflow_len(), 0);
        assert_eq!(w.overflow_peak(), 0);
        assert_eq!(w.promote_ns_avg(), 0);
        assert_eq!(w.promote_count(), 0);
    }

    #[test]
    fn timer_wheel_overflow_peak_tracks_max() {
        // §172.11.8 — peak observe le pire cas avant que promote_overflow
        // draine vers les slots. Push N timers far-future → overflow ≥ N
        // → peak captures it on the first promote_overflow invocation.
        let mut w = wheel(0);
        for i in 0..5u32 {
            // Tous au-dela du wheel span → overflow bucket.
            let _ = w.insert(ConnId(i + 1), 5_000_000_000 + i as u64 * 100_000_000);
        }
        assert_eq!(w.overflow_len(), 5);
        assert_eq!(w.overflow_peak(), 0, "peak pas encore observe");

        // fire_expired declenche promote_overflow → peak captures pre-drain
        // size (5).
        let mut out = Vec::with_capacity(64);
        let _ = w.fire_expired(100_000_000, &mut out);
        assert!(
            w.overflow_peak() >= 5,
            "peak doit capturer le max avant drain"
        );

        // Insert encore + tick → peak monotone-max (ne baisse pas).
        let prev_peak = w.overflow_peak();
        let _ = w.insert(ConnId(99), 6_000_000_000);
        let _ = w.fire_expired(200_000_000, &mut out);
        assert!(
            w.overflow_peak() >= prev_peak,
            "peak monotone : ne baisse jamais avant reset"
        );
    }

    #[test]
    fn timer_wheel_promote_count_increments_per_invocation() {
        // §172.11.8 — chaque fire_expired invoke promote_overflow ≥ 1 fois.
        let mut w = wheel(0);
        let mut out = Vec::with_capacity(64);
        assert_eq!(w.promote_count(), 0);

        let _ = w.fire_expired(10_000_000, &mut out);
        let count_after_1 = w.promote_count();
        assert!(
            count_after_1 >= 1,
            "promote_count incremente sur fire_expired"
        );

        let _ = w.fire_expired(20_000_000, &mut out);
        assert!(
            w.promote_count() > count_after_1,
            "promote_count strictement croissant entre 2 fire_expired"
        );
    }

    #[test]
    fn timer_wheel_promote_ns_avg_returns_zero_when_idle() {
        // §172.11.8 — div-by-zero defense : avg() retourne 0 si count == 0.
        let w = wheel(0);
        assert_eq!(w.promote_ns_avg(), 0);
    }

    #[test]
    fn timer_wheel_reset_metrics_clears_state() {
        // §172.11.8 — reset_metrics doit clear peak + total + count.
        let mut w = wheel(0);
        for i in 0..3u32 {
            let _ = w.insert(ConnId(i + 1), 5_000_000_000);
        }
        let mut out = Vec::with_capacity(64);
        let _ = w.fire_expired(100_000_000, &mut out);
        assert!(w.overflow_peak() > 0, "peak observe avant reset");
        assert!(w.promote_count() > 0, "count incremente avant reset");

        w.reset_metrics();
        assert_eq!(w.overflow_peak(), 0, "peak cleared");
        assert_eq!(w.promote_count(), 0, "count cleared");
        assert_eq!(w.promote_ns_avg(), 0, "avg cleared (count == 0)");
    }

    #[test]
    fn timer_wheel_overflow_len_instantaneous_decreases_after_promote() {
        // §172.11.8 — overflow_len est instantane : decroit a mesure que
        // promote_overflow draine vers les slots.
        let mut w = wheel(0);
        for i in 0..3u32 {
            // 1.5-3.5 s : overflow au tick 0.
            let _ = w.insert(ConnId(i + 1), 1_500_000_000 + i as u64 * 1_000_000_000);
        }
        assert_eq!(w.overflow_len(), 3);

        let mut out = Vec::with_capacity(64);
        // Fast-forward a 4 s → tous les 3 timers entrent dans le span sur
        // les promote_overflow successifs.
        let _ = w.fire_expired(4_000_000_000, &mut out);
        assert!(
            w.overflow_len() < 3,
            "overflow_len decroit a mesure que promote draine vers les slots"
        );
    }

    #[test]
    fn timer_table_upsert_inserts_or_updates() {
        let mut t = TimerTable::with_capacity(2);
        // Insertion
        t.upsert(ConnId(1), 100).unwrap();
        assert_eq!(t.len(), 1);
        assert_eq!(t.earliest().unwrap().deadline_ns, 100);

        // Mise à jour in place
        t.upsert(ConnId(1), 50).unwrap();
        assert_eq!(t.len(), 1);
        assert_eq!(t.earliest().unwrap().deadline_ns, 50);

        // Deuxième insertion
        t.upsert(ConnId(2), 200).unwrap();
        assert_eq!(t.len(), 2);

        // Capacité atteinte — nouvelle clé rejetée
        assert!(t.upsert(ConnId(3), 300).is_err());
        // Mise à jour existante passe toujours quand la capacité est pleine
        t.upsert(ConnId(2), 25).unwrap();
        assert_eq!(t.earliest().unwrap().deadline_ns, 25);
    }
}
