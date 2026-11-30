//! Completion Queue

use std::fmt::{self, Debug};
use std::mem;
use std::mem::MaybeUninit;
use std::sync::atomic;

use crate::sys;
use crate::util::{private, unsync_load, Mmap};

pub(crate) struct Inner<E: EntryMarker> {
    head: *const atomic::AtomicU32,
    tail: *const atomic::AtomicU32,
    ring_mask: u32,
    ring_entries: u32,

    overflow: *const atomic::AtomicU32,

    cqes: *const E,

    #[allow(dead_code)]
    flags: *const atomic::AtomicU32,
}

/// An io_uring instance's completion queue. This stores all the I/O operations that have completed.
pub struct CompletionQueue<'a, E: EntryMarker = Entry> {
    head: u32,
    tail: u32,
    queue: &'a Inner<E>,
}

/// A completion queue entry (CQE), representing a complete I/O operation.
///
/// This is implemented for [`Entry`] and [`Entry32`].
pub trait EntryMarker: Clone + Debug + Into<Entry> + private::Sealed {
    const BUILD_FLAGS: u32;
}

/// A 16-byte completion queue entry (CQE), representing a complete I/O operation.
#[repr(C)]
pub struct Entry(pub(crate) sys::io_uring_cqe);

/// A 32-byte completion queue entry (CQE), representing a complete I/O operation.
#[repr(C)]
#[derive(Clone)]
pub struct Entry32(pub(crate) Entry, pub(crate) [u64; 2]);

#[test]
fn test_entry_sizes() {
    assert_eq!(mem::size_of::<Entry>(), 16);
    assert_eq!(mem::size_of::<Entry32>(), 32);
}

#[test]
fn test_entry_from_raw_for_test_round_trip() {
    // Vendor patch (charting-view) : verifies the test-only `from_raw_for_test`
    // constructor stores fields and that flag accessors (`is_skip`, `is_32byte`)
    // detect the corresponding bits. Used downstream by the F_SKIP positive
    // integration test (cf. `F-§172.10.10.1-fskip-injection-test` close-out).
    let plain = Entry::from_raw_for_test(0xDEAD_BEEF_BABE_F00D, -42, 0);
    assert_eq!(plain.user_data(), 0xDEAD_BEEF_BABE_F00D);
    assert_eq!(plain.result(), -42);
    assert_eq!(plain.flags(), 0);
    assert!(!plain.is_skip());
    assert!(!plain.is_32byte());

    let skip_only = Entry::from_raw_for_test(0, 0, sys::IORING_CQE_F_SKIP);
    assert!(skip_only.is_skip());
    assert!(!skip_only.is_32byte());

    let big_only = Entry::from_raw_for_test(0, 0, sys::IORING_CQE_F_32);
    assert!(!big_only.is_skip());
    assert!(big_only.is_32byte());

    // Defense-in-depth : if the kernel ever combined SKIP + F_32 (current
    // contract says it doesn't), both detectors fire — the drain loop's
    // big-vs-single advance branch then keys off `is_32byte()` while the
    // skip filter still drops the entry via `is_skip()`.
    let combined = Entry::from_raw_for_test(0, 0, sys::IORING_CQE_F_SKIP | sys::IORING_CQE_F_32);
    assert!(combined.is_skip());
    assert!(combined.is_32byte());
}

impl<E: EntryMarker> Inner<E> {
    #[rustfmt::skip]
    pub(crate) unsafe fn new(cq_mmap: &Mmap, p: &sys::io_uring_params) -> Self {
        // Vendor patch Cat. m : delegate to `new_at` so the kernel-mmap +
        // caller-layout paths share the offset math.
        unsafe { Self::new_at(cq_mmap.as_mut_ptr() as *mut u8, p) }
    }

    /// Vendor patch Cat. m (charting-view) — construct a CompletionQueue
    /// `Inner` from a raw pointer into a caller-provided rings region.
    /// Used by the NO_MMAP path (`Builder::build_with_layout`) ; the
    /// kernel-mmap path goes through `new` which delegates here.
    ///
    /// In NO_MMAP mode the SQ ring + CQ ring share a single user-allocated
    /// region (kernel ABI : `params.cq_off.user_addr` points to the start ;
    /// `cq_off.head` / `cq_off.tail` / `cq_off.cqes` etc. are byte offsets
    /// from that base). The same `rings_base` pointer is therefore passed
    /// to both `squeue::Inner::new_at` and this function.
    #[rustfmt::skip]
    pub(crate) unsafe fn new_at(rings_base: *mut u8, p: &sys::io_uring_params) -> Self {
        let head         = rings_base.add(p.cq_off.head         as usize) as *const atomic::AtomicU32;
        let tail         = rings_base.add(p.cq_off.tail         as usize) as *const atomic::AtomicU32;
        let ring_mask    = (rings_base.add(p.cq_off.ring_mask   as usize) as *const u32).read();
        let ring_entries = (rings_base.add(p.cq_off.ring_entries as usize) as *const u32).read();
        let overflow     = rings_base.add(p.cq_off.overflow     as usize) as *const atomic::AtomicU32;
        let cqes         = rings_base.add(p.cq_off.cqes         as usize) as *const E;
        let flags        = rings_base.add(p.cq_off.flags        as usize) as *const atomic::AtomicU32;

        Self {
            head,
            tail,
            ring_mask,
            ring_entries,
            overflow,
            cqes,
            flags,
        }
    }

    #[inline]
    pub(crate) unsafe fn borrow_shared(&self) -> CompletionQueue<'_, E> {
        CompletionQueue {
            head: unsync_load(self.head),
            tail: (*self.tail).load(atomic::Ordering::Acquire),
            queue: self,
        }
    }

    #[inline]
    pub(crate) fn borrow(&mut self) -> CompletionQueue<'_, E> {
        unsafe { self.borrow_shared() }
    }
}

impl<E: EntryMarker> CompletionQueue<'_, E> {
    /// Synchronize this type with the real completion queue.
    ///
    /// This will flush any entries consumed in this iterator and will make available new entries
    /// in the queue if the kernel has produced some entries in the meantime.
    #[inline]
    pub fn sync(&mut self) {
        unsafe {
            (*self.queue.head).store(self.head, atomic::Ordering::Release);
            self.tail = (*self.queue.tail).load(atomic::Ordering::Acquire);
        }
    }

    /// If queue is full and [`is_feature_nodrop`](crate::Parameters::is_feature_nodrop) is not set,
    /// new events may be dropped. This records the number of dropped events.
    pub fn overflow(&self) -> u32 {
        unsafe { (*self.queue.overflow).load(atomic::Ordering::Acquire) }
    }

    /// Whether eventfd notifications are disabled when a request is completed and queued to the CQ
    /// ring. This library currently does not provide a way to set it, so this will always be
    /// `false`.
    pub fn eventfd_disabled(&self) -> bool {
        unsafe {
            (*self.queue.flags).load(atomic::Ordering::Acquire) & sys::IORING_CQ_EVENTFD_DISABLED
                != 0
        }
    }

    /// Get the total number of entries in the completion queue ring buffer.
    #[inline]
    pub fn capacity(&self) -> usize {
        self.queue.ring_entries as usize
    }

    /// Returns `true` if there are no completion queue events to be processed.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Returns `true` if the completion queue is at maximum capacity. If
    /// [`is_feature_nodrop`](crate::Parameters::is_feature_nodrop) is not set, this will cause any
    /// new completion queue events to be dropped by the kernel.
    #[inline]
    pub fn is_full(&self) -> bool {
        self.len() == self.capacity()
    }

    #[inline]
    pub fn fill<'a>(&mut self, entries: &'a mut [MaybeUninit<E>]) -> &'a mut [E] {
        let len = std::cmp::min(self.len(), entries.len());

        for entry in &mut entries[..len] {
            entry.write(unsafe { self.pop() });
        }

        unsafe { std::slice::from_raw_parts_mut(entries as *mut _ as *mut E, len) }
    }

    #[inline]
    unsafe fn pop(&mut self) -> E {
        let entry = &*self
            .queue
            .cqes
            .add((self.head & self.queue.ring_mask) as usize);
        self.head = self.head.wrapping_add(1);
        entry.clone()
    }
}

impl<E: EntryMarker> Drop for CompletionQueue<'_, E> {
    #[inline]
    fn drop(&mut self) {
        unsafe { &*self.queue.head }.store(self.head, atomic::Ordering::Release);
    }
}

impl<E: EntryMarker> Iterator for CompletionQueue<'_, E> {
    type Item = E;

    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        if self.head != self.tail {
            Some(unsafe { self.pop() })
        } else {
            None
        }
    }

    #[inline]
    fn size_hint(&self) -> (usize, Option<usize>) {
        (self.len(), Some(self.len()))
    }
}

impl<E: EntryMarker> ExactSizeIterator for CompletionQueue<'_, E> {
    #[inline]
    fn len(&self) -> usize {
        self.tail.wrapping_sub(self.head) as usize
    }
}

impl Entry {
    /// The operation-specific result code. For example, for a [`Read`](crate::opcode::Read)
    /// operation this is equivalent to the return value of the `read(2)` system call.
    #[inline]
    pub fn result(&self) -> i32 {
        self.0.res
    }

    /// The user data of the request, as set by
    /// [`Entry::user_data`](crate::squeue::Entry::user_data) on the submission queue event.
    #[inline]
    pub fn user_data(&self) -> u64 {
        self.0.user_data
    }

    /// Metadata related to the operation.
    ///
    /// This is currently used for:
    /// - Storing the selected buffer ID, if one was selected. See
    ///   [`BUFFER_SELECT`](crate::squeue::Flags::BUFFER_SELECT) for more info.
    #[inline]
    pub fn flags(&self) -> u32 {
        self.0.flags
    }

    /// Vendor patch (charting-view) : returns `true` if this CQE is a 32-byte big-CQE
    /// posting (flag `IORING_CQE_F_32`). Only meaningful for rings setup with
    /// `IORING_SETUP_CQE_MIXED`. Used by the mixed-size drain loop.
    #[inline]
    #[must_use]
    pub fn is_32byte(&self) -> bool {
        self.0.flags & sys::IORING_CQE_F_32 != 0
    }

    /// Vendor patch (charting-view) : returns `true` if the kernel requests this CQE
    /// to be ignored (flag `IORING_CQE_F_SKIP`). The drain loop should skip dispatch
    /// for these CQEs (they are kernel-internal bookkeeping).
    #[inline]
    #[must_use]
    pub fn is_skip(&self) -> bool {
        self.0.flags & sys::IORING_CQE_F_SKIP != 0
    }

    /// Vendor patch (charting-view) : test-only constructor for synthesising an `Entry` from
    /// raw `user_data` / `res` / `flags`. Allows downstream tests to exercise the drain
    /// loop's flag-filter logic (e.g. `is_skip()` / `is_32byte()`) on synthetic CQEs
    /// without involving a real io_uring kernel ring. `#[doc(hidden)]` because the upstream
    /// API surface expects `Entry` instances to come from the kernel-shared completion ring ;
    /// this constructor is meaningful only in test contexts.
    ///
    /// `big_cqe` is filled with `__IncompleteArrayField::new()` (zero-sized placeholder for
    /// the C flexible array member ; semantically unused for 16-byte `Entry` since the
    /// trailing data lives in `Entry32`'s second field, cf. `Entry32` upstream).
    #[inline]
    #[doc(hidden)]
    #[must_use]
    pub fn from_raw_for_test(user_data: u64, res: i32, flags: u32) -> Self {
        Entry(sys::io_uring_cqe {
            user_data,
            res,
            flags,
            big_cqe: sys::__IncompleteArrayField::new(),
        })
    }
}

impl private::Sealed for Entry {}

impl EntryMarker for Entry {
    const BUILD_FLAGS: u32 = 0;
}

impl Clone for Entry {
    fn clone(&self) -> Entry {
        // io_uring_cqe doesn't implement Clone due to the 'big_cqe' incomplete array field.
        Entry(unsafe { mem::transmute_copy(&self.0) })
    }
}

impl Debug for Entry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Entry")
            .field("result", &self.result())
            .field("user_data", &self.user_data())
            .field("flags", &self.flags())
            .finish()
    }
}

impl Entry32 {
    /// The operation-specific result code. For example, for a [`Read`](crate::opcode::Read)
    /// operation this is equivalent to the return value of the `read(2)` system call.
    #[inline]
    pub fn result(&self) -> i32 {
        self.0 .0.res
    }

    /// The user data of the request, as set by
    /// [`Entry::user_data`](crate::squeue::Entry::user_data) on the submission queue event.
    #[inline]
    pub fn user_data(&self) -> u64 {
        self.0 .0.user_data
    }

    /// Metadata related to the operation.
    ///
    /// This is currently used for:
    /// - Storing the selected buffer ID, if one was selected. See
    ///   [`BUFFER_SELECT`](crate::squeue::Flags::BUFFER_SELECT) for more info.
    #[inline]
    pub fn flags(&self) -> u32 {
        self.0 .0.flags
    }

    /// Additional data available in 32-byte completion queue entries (CQEs).
    #[inline]
    pub fn big_cqe(&self) -> &[u64; 2] {
        &self.1
    }
}

impl private::Sealed for Entry32 {}

impl EntryMarker for Entry32 {
    const BUILD_FLAGS: u32 = sys::IORING_SETUP_CQE32;
}

impl From<Entry32> for Entry {
    fn from(entry32: Entry32) -> Self {
        entry32.0
    }
}

impl Debug for Entry32 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Entry32")
            .field("result", &self.result())
            .field("user_data", &self.user_data())
            .field("flags", &self.flags())
            .field("big_cqe", &self.big_cqe())
            .finish()
    }
}

/// Return whether the buffer will be reused by future CQE completions
///
/// This corresponds to the `IORING_CQE_BUF_MORE` flag, and it signals to
/// the consumer that it should expect further completions involging the
/// related buffer ID when the registered buffer ring was setup with
/// the `IOU_PBUF_RING_INC` flag.
pub fn buffer_more(flags: u32) -> bool {
    flags & sys::IORING_CQE_F_BUF_MORE != 0
}

/// Return which dynamic buffer was used by this operation.
///
/// This corresponds to the `IORING_CQE_F_BUFFER` flag (and related bit-shifting),
/// and it signals to the consumer which provided contains the result of this
/// operation.
pub fn buffer_select(flags: u32) -> Option<u16> {
    if flags & sys::IORING_CQE_F_BUFFER != 0 {
        let id = flags >> sys::IORING_CQE_BUFFER_SHIFT;

        // FIXME
        //
        // Should we return u16? maybe kernel will change value of `IORING_CQE_BUFFER_SHIFT` in future.
        Some(id as u16)
    } else {
        None
    }
}

/// Return whether further completion events will be submitted for
/// this same operation.
///
/// This corresponds to the `IORING_CQE_F_MORE` flag, and it signals to
/// the consumer that it should expect further CQE entries after this one,
/// still from the same original SQE request (e.g. for multishot operations).
pub fn more(flags: u32) -> bool {
    flags & sys::IORING_CQE_F_MORE != 0
}

/// Return whether socket has more data ready to read.
///
/// This corresponds to the `IORING_CQE_F_SOCK_NONEMPTY` flag, and it signals to
/// the consumer that the socket has more data that can be read immediately.
///
/// The io_uring documentation says recv, recv-multishot, recvmsg, and recvmsg-multishot
/// can provide this bit in their respective CQE.
pub fn sock_nonempty(flags: u32) -> bool {
    flags & sys::IORING_CQE_F_SOCK_NONEMPTY != 0
}

/// Returns whether this completion event is a notification.
///
/// This corresponds to the `IORING_CQE_F_NOTIF` flag,
/// currently used by the [SendZc](crate::opcode::SendZc) operation.
pub fn notif(flags: u32) -> bool {
    flags & sys::IORING_CQE_F_NOTIF != 0
}

// ────────────────────────────────────────────────────────────────────────────
// Vendor patch (charting-view) : CompletionQueueMixed for IORING_SETUP_CQE_MIXED
// ────────────────────────────────────────────────────────────────────────────
//
// In mixed-size mode, the ring holds 16B CQEs by default. A CQE with
// IORING_CQE_F_32 flag occupies an additional 16B slot (big_cqe) in the next
// ring position. The head/tail pointers advance by 1 or 2 slots accordingly.
//
// This API exposes peek-then-advance semantics so the consumer can inspect the
// header before deciding on advance granularity. Uniform-size rings (Entry or
// Entry32) use the standard iterator-based CompletionQueue.

/// Completion queue for mixed-size CQE mode (IORING_SETUP_CQE_MIXED).
///
/// Each logical slot is 16 bytes. A CQE with `IORING_CQE_F_32` set occupies
/// 2 consecutive slots: the header (16B standard CQE) + big_cqe (16B extra).
///
/// # Drain pattern
///
/// ```ignore
/// loop {
///     let Some(cqe) = cq.peek_header() else { break };
///     let cqe = *cqe;  // copy 16B header (Entry is Clone, not Copy; re-read)
///     if cqe.is_skip() {
///         cq.advance_single();
///         continue;
///     }
///     if cqe.is_32byte() {
///         let big = unsafe { cq.peek_big_cqe_unchecked() };
///         // Process big_cqe (e.g., ZCRX offset)
///         cq.advance_big();
///     } else {
///         // Process standard CQE
///         cq.advance_single();
///     }
/// }
/// cq.sync();
/// ```
pub struct CompletionQueueMixed<'a> {
    head: u32, // logical slot position (16B units)
    tail: u32, // tail in 16B units (loaded from kernel)
    queue: &'a Inner<Entry>,
}

impl Inner<Entry> {
    /// Vendor patch (charting-view) : borrow the completion queue in mixed-size mode.
    ///
    /// # Safety
    /// The ring must have been set up with `IORING_SETUP_CQE_MIXED`. Calling this on
    /// a uniform-16B or uniform-32B ring will misinterpret CQE boundaries.
    ///
    /// The caller must ensure no other `CompletionQueueMixed` or `CompletionQueue`
    /// borrows exist concurrently (same contract as `borrow_shared`).
    #[inline]
    pub(crate) unsafe fn borrow_shared_mixed(&self) -> CompletionQueueMixed<'_> {
        CompletionQueueMixed {
            head: unsync_load(self.head),
            tail: (*self.tail).load(atomic::Ordering::Acquire),
            queue: self,
        }
    }

    #[inline]
    pub(crate) fn borrow_mixed(&mut self) -> CompletionQueueMixed<'_> {
        unsafe { self.borrow_shared_mixed() }
    }
}

// Compile-time guarantees for CompletionQueueMixed :
//
// 1. Size : u32 head + u32 tail + 8-byte ref = 16 B exactly (on 64-bit).
//    Fits in ¼ cache line. Any future field addition fails this assertion.
//
// 2. !Send + !Sync : auto-derived from field types.
//    `Inner<Entry>` contains `*const AtomicU32` (raw pointer fields), which are
//    `!Send + !Sync` by default. Therefore `&Inner<Entry>` is `!Send + !Sync`,
//    and `CompletionQueueMixed<'a>` is `!Send + !Sync`.
//
//    Concurrency contract : single-threaded consumer. Only ONE CQ view may
//    exist per ring (enforced by `&mut self` on `borrow_mixed` OR by unsafe
//    contract on `borrow_shared_mixed`).
//
//    Matches upstream `CompletionQueue<E>` design. Do not add
//    `unsafe impl Send/Sync` — that would break the single-consumer invariant
//    since the local `head`/`tail` fields are unsynchronized.
#[cfg(target_pointer_width = "64")]
const _: () = {
    assert!(std::mem::size_of::<CompletionQueueMixed<'static>>() == 16);
    assert!(std::mem::align_of::<CompletionQueueMixed<'static>>() == 8);
};
#[cfg(target_pointer_width = "32")]
const _: () = {
    assert!(std::mem::size_of::<CompletionQueueMixed<'static>>() == 12);
    assert!(std::mem::align_of::<CompletionQueueMixed<'static>>() == 4);
};

impl<'a> CompletionQueueMixed<'a> {
    /// Peek the 16B CQE header at the current head position WITHOUT advancing.
    /// Returns `None` if the queue is empty.
    ///
    /// # Aliasing
    /// The returned `&Entry` is a **shared reference** — its contents must not
    /// be mutated via any pointer derived from this reference (strict Rust
    /// aliasing rule). The CQE slot is kernel-owned memory ; reading is safe,
    /// mutating via user code is UB even if the slot was already consumed.
    ///
    /// # Lifetime
    /// Tied to `&self`, so any `advance_*` or `sync` call (which takes
    /// `&mut self`) will invalidate prior references — enforced by the
    /// borrow checker at compile time.
    #[inline]
    #[must_use]
    pub fn peek_header(&self) -> Option<&Entry> {
        if self.head == self.tail {
            return None;
        }
        // SAFETY : ring_mask + head bitmask guarantees in-bounds of the CQE
        // array (allocated for ring_entries = power-of-2 slots in Inner::new).
        // cqes.add(idx) preserves provenance of the original mmap allocation.
        // Lifetime tied to &self → no dangling reference.
        unsafe {
            let ptr = self
                .queue
                .cqes
                .add((self.head & self.queue.ring_mask) as usize);
            Some(&*ptr)
        }
    }

    /// Peek the big_cqe (16B extra) at `head + 1` without advancing.
    ///
    /// # Safety
    /// Caller MUST have verified ALL of :
    /// 1. The header at `head` has `IORING_CQE_F_32` set
    ///    (check via `peek_header()?.is_32byte()`)
    /// 2. The slot at `head + 1` is logically valid — i.e. `len() >= 2` at call
    ///    time (the big_cqe slot has been written by the kernel before it
    ///    released tail via Release store). Our Acquire-load of tail at borrow
    ///    time establishes happens-before to that kernel write.
    ///
    /// Reading without (1) → garbage data (not UB, but semantically wrong).
    /// Reading without (2) → stale / kernel-recycled data (can be UB if the
    /// kernel is concurrently writing that slot — extremely unlikely since
    /// kernel increments tail BEFORE writing, but defense in depth).
    ///
    /// # Aliasing
    /// Returns `&[u64; 2]` reading the SAME 16B memory as an `Entry` would
    /// read if peek_header pointed there. Same slot viewed via two types is
    /// NOT aliasing as long as only ONE view is held at a time (Rust borrow
    /// checker enforces via `&self` lifetime on both). The F_32 marker
    /// semantically partitions the ring : slot N = header, slot N+1 = big_cqe
    /// (no conflict).
    ///
    /// # Memory ordering
    /// No explicit atomic load here — the tail's Acquire at borrow time
    /// already synchronized with the kernel's Release, making slots [head,
    /// head+len()) safely readable.
    #[inline]
    #[must_use]
    pub unsafe fn peek_big_cqe_unchecked(&self) -> &[u64; 2] {
        let slot_idx = (self.head.wrapping_add(1) & self.queue.ring_mask) as usize;
        let ptr = self.queue.cqes.add(slot_idx);
        // Entry is 16B (io_uring_cqe); big_cqe is [u64; 2] = 16B. Same layout +
        // same alignment (u64 → 8B, io_uring_cqe → 8B). Cast is valid.
        debug_assert_eq!(std::mem::size_of::<Entry>(), 16);
        debug_assert_eq!(std::mem::size_of::<[u64; 2]>(), 16);
        debug_assert_eq!(std::mem::align_of::<Entry>(), 8);
        debug_assert_eq!(std::mem::align_of::<[u64; 2]>(), 8);
        &*(ptr as *const [u64; 2])
    }

    /// Advance head by 1 slot (16 bytes). Call after processing a standard
    /// (non-F_32) CQE or a kernel-skip CQE.
    #[inline]
    pub fn advance_single(&mut self) {
        self.head = self.head.wrapping_add(1);
    }

    /// Advance head by 2 slots (32 bytes). Call after processing a F_32 CQE
    /// (header + big_cqe consumed as one logical entry).
    #[inline]
    pub fn advance_big(&mut self) {
        self.head = self.head.wrapping_add(2);
    }

    /// Sync head to the kernel-visible position and reload tail.
    /// Called once at the end of a drain pass to release consumed slots.
    #[inline]
    pub fn sync(&mut self) {
        unsafe {
            (*self.queue.head).store(self.head, atomic::Ordering::Release);
            self.tail = (*self.queue.tail).load(atomic::Ordering::Acquire);
        }
    }

    /// Number of 16B slots available to consume. A F_32 CQE counts as 2 slots.
    #[inline]
    #[must_use]
    pub fn len(&self) -> u32 {
        self.tail.wrapping_sub(self.head)
    }

    /// Returns `true` if no CQEs available.
    #[inline]
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.head == self.tail
    }

    /// Total ring capacity in 16B slots.
    #[inline]
    #[must_use]
    pub fn capacity(&self) -> usize {
        self.queue.ring_entries as usize
    }

    /// Overflow counter (same as standard `CompletionQueue::overflow`).
    #[inline]
    #[must_use]
    pub fn overflow(&self) -> u32 {
        unsafe { (*self.queue.overflow).load(atomic::Ordering::Acquire) }
    }
}

impl<'a> Drop for CompletionQueueMixed<'a> {
    /// Sync local head to the shared (kernel-visible) ring head.
    ///
    /// # Panic safety
    /// This Drop impl performs only a single atomic store on `*const AtomicU32`.
    /// `AtomicU32::store` cannot fail/panic. Safe to run during stack unwinding.
    ///
    /// # Memory ordering
    /// Release store : pairs with kernel's Acquire read of head. Kernel sees
    /// all our local head advances *and* knows all CQEs up to `self.head` have
    /// been consumed (slot reuse is now safe kernel-side).
    #[inline]
    fn drop(&mut self) {
        // SAFETY : self.queue.head is a *const AtomicU32 pointing into mmap'd
        // kernel-shared memory. Lifetime 'a ensures Inner outlives us, so the
        // pointer is valid. AtomicU32 operations on raw *const are sound.
        unsafe {
            (*self.queue.head).store(self.head, atomic::Ordering::Release);
        }
    }
}
