//! Submission Queue

use std::error::Error;
use std::fmt::{self, Debug, Display, Formatter};
use std::mem;
use std::sync::atomic;

use crate::sys;
use crate::util::{private, unsync_load, Mmap};

use bitflags::bitflags;

pub(crate) struct Inner<E: EntryMarker> {
    pub(crate) head: *const atomic::AtomicU32,
    pub(crate) tail: *const atomic::AtomicU32,
    pub(crate) ring_mask: u32,
    pub(crate) ring_entries: u32,
    pub(crate) flags: *const atomic::AtomicU32,
    dropped: *const atomic::AtomicU32,

    pub(crate) sqes: *mut E,
}

/// An io_uring instance's submission queue. This is used to send I/O requests to the kernel.
pub struct SubmissionQueue<'a, E: EntryMarker = Entry> {
    head: u32,
    tail: u32,
    queue: &'a Inner<E>,
}

/// A submission queue entry (SQE), representing a request for an I/O operation.
///
/// This is implemented for [`Entry`] and [`Entry128`].
pub trait EntryMarker: Clone + Debug + From<Entry> + private::Sealed {
    const BUILD_FLAGS: u32;
}

/// A 64-byte submission queue entry (SQE), representing a request for an I/O operation.
///
/// These can be created via opcodes in [`opcode`](crate::opcode).
#[repr(C)]
pub struct Entry(pub(crate) sys::io_uring_sqe);

/// A 128-byte submission queue entry (SQE), representing a request for an I/O operation.
///
/// These can be created via opcodes in [`opcode`](crate::opcode).
#[repr(C)]
#[derive(Clone)]
pub struct Entry128(pub(crate) Entry, pub(crate) [u8; 64]);

#[test]
fn test_entry_sizes() {
    assert_eq!(mem::size_of::<Entry>(), 64);
    assert_eq!(mem::size_of::<Entry128>(), 128);
}

bitflags! {
    /// Submission flags
    #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
    pub struct Flags: u8 {
        /// When this flag is specified,
        /// `fd` is an index into the files array registered with the io_uring instance.
        #[doc(hidden)]
        const FIXED_FILE = 1 << sys::IOSQE_FIXED_FILE_BIT;

        /// When this flag is specified,
        /// the SQE will not be started before previously submitted SQEs have completed,
        /// and new SQEs will not be started before this one completes.
        const IO_DRAIN = 1 << sys::IOSQE_IO_DRAIN_BIT;

        /// When this flag is specified,
        /// it forms a link with the next SQE in the submission ring.
        /// That next SQE will not be started before this one completes.
        const IO_LINK = 1 << sys::IOSQE_IO_LINK_BIT;

        /// Like [`IO_LINK`](Self::IO_LINK), but it doesn’t sever regardless of the completion
        /// result.
        const IO_HARDLINK = 1 << sys::IOSQE_IO_HARDLINK_BIT;

        /// Normal operation for io_uring is to try and issue an sqe as non-blocking first,
        /// and if that fails, execute it in an async manner.
        ///
        /// To support more efficient overlapped operation of requests
        /// that the application knows/assumes will always (or most of the time) block,
        /// the application can ask for an sqe to be issued async from the start.
        const ASYNC = 1 << sys::IOSQE_ASYNC_BIT;

        /// Conceptually the kernel holds a set of buffers organized into groups. When you issue a
        /// request with this flag and set `buf_group` to a valid buffer group ID (e.g.
        /// [`buf_group` on `Read`](crate::opcode::Read::buf_group)) then once the file descriptor
        /// becomes ready the kernel will try to take a buffer from the group.
        ///
        /// If there are no buffers in the group, your request will fail with `-ENOBUFS`. Otherwise,
        /// the corresponding [`cqueue::Entry::flags`](crate::cqueue::Entry::flags) will contain the
        /// chosen buffer ID, encoded with:
        ///
        /// ```text
        /// (buffer_id << IORING_CQE_BUFFER_SHIFT) | IORING_CQE_F_BUFFER
        /// ```
        ///
        /// You can use [`buffer_select`](crate::cqueue::buffer_select) to take the buffer ID.
        ///
        /// The buffer will then be removed from the group and won't be usable by other requests
        /// anymore.
        ///
        /// You can provide new buffers in a group with
        /// [`ProvideBuffers`](crate::opcode::ProvideBuffers).
        ///
        /// See also [the LWN thread on automatic buffer
        /// selection](https://lwn.net/Articles/815491/).
        const BUFFER_SELECT = 1 << sys::IOSQE_BUFFER_SELECT_BIT;

        /// Don't post CQE if request succeeded.
        const SKIP_SUCCESS = 1 << sys::IOSQE_CQE_SKIP_SUCCESS_BIT;
    }
}

impl<E: EntryMarker> Inner<E> {
    #[rustfmt::skip]
    pub(crate) unsafe fn new(
        sq_mmap: &Mmap,
        sqe_mmap: &Mmap,
        p: &sys::io_uring_params,
    ) -> Self {
        // Vendor patch Cat. m : delegate to `new_at` with the mmap base
        // pointers ; both code paths share the offset math so the
        // NO_SQARRAY guard (added below) covers both.
        unsafe {
            Self::new_at(sq_mmap.as_mut_ptr() as *mut u8, sqe_mmap.as_mut_ptr() as *mut u8, p)
        }
    }

    /// Vendor patch Cat. m (charting-view) — construct a SubmissionQueue
    /// `Inner` from raw pointers into a caller-provided rings region
    /// (`rings_base`) and SQE region (`sqes_base`). Used by the NO_MMAP
    /// path (`Builder::build_with_layout`) ; the kernel-mmap path
    /// (`Builder::build`) goes through `new` which delegates here.
    ///
    /// **NO_SQARRAY guard** : when `IORING_SETUP_NO_SQARRAY` is set in
    /// `p.flags`, the kernel does NOT allocate space for the sq_array in
    /// the rings region (`p.sq_off.array == 0`) ; writing into it would
    /// corrupt the io_rings header. Skip the array init in that case.
    /// (Latent bug fix : pre-Cat.m, calling `setup_no_sqarray()` on the
    /// kernel-mmap path would write to offset 0 of the SQ ring page,
    /// trashing the head/tail fields. The fix shipped with Cat. m
    /// because Cat. m is the first user that legitimately combines
    /// NO_SQARRAY with the rest of the API surface.)
    #[rustfmt::skip]
    pub(crate) unsafe fn new_at(
        rings_base: *mut u8,
        sqes_base: *mut u8,
        p: &sys::io_uring_params,
    ) -> Self {
        let head         = rings_base.add(p.sq_off.head         as usize) as *const atomic::AtomicU32;
        let tail         = rings_base.add(p.sq_off.tail         as usize) as *const atomic::AtomicU32;
        let ring_mask    = (rings_base.add(p.sq_off.ring_mask   as usize) as *const u32).read();
        let ring_entries = (rings_base.add(p.sq_off.ring_entries as usize) as *const u32).read();
        let flags        = rings_base.add(p.sq_off.flags        as usize) as *const atomic::AtomicU32;
        let dropped      = rings_base.add(p.sq_off.dropped      as usize) as *const atomic::AtomicU32;

        let sqes         = sqes_base as *mut E;

        // Vendor patch Cat. m : skip the identity-map sq_array init when
        // NO_SQARRAY is active — the kernel ignores the array entirely
        // (and may not have allocated space for it).
        let no_sqarray = p.flags & sys::IORING_SETUP_NO_SQARRAY != 0;
        if !no_sqarray {
            let array = rings_base.add(p.sq_off.array as usize) as *mut u32;
            for i in 0..ring_entries {
                array.add(i as usize).write_volatile(i);
            }
        }

        Self {
            head,
            tail,
            ring_mask,
            ring_entries,
            flags,
            dropped,
            sqes,
        }
    }

    #[inline]
    pub(crate) unsafe fn borrow_shared(&self) -> SubmissionQueue<'_, E> {
        SubmissionQueue {
            head: (*self.head).load(atomic::Ordering::Acquire),
            tail: unsync_load(self.tail),
            queue: self,
        }
    }

    #[inline]
    pub(crate) fn borrow(&mut self) -> SubmissionQueue<'_, E> {
        unsafe { self.borrow_shared() }
    }
}

impl<E: EntryMarker> SubmissionQueue<'_, E> {
    /// Synchronize this type with the real submission queue.
    ///
    /// This will flush any entries added by [`push`](Self::push) or
    /// [`push_multiple`](Self::push_multiple) and will update the queue's length if the kernel has
    /// consumed some entries in the meantime.
    #[inline]
    pub fn sync(&mut self) {
        unsafe {
            (*self.queue.tail).store(self.tail, atomic::Ordering::Release);
            self.head = (*self.queue.head).load(atomic::Ordering::Acquire);
        }
    }

    /// When [`is_setup_sqpoll`](crate::Parameters::is_setup_sqpoll) is set, whether the kernel
    /// threads has gone to sleep and requires a system call to wake it up.
    ///
    /// A result of `false` is only meaningful if the function was called after the latest update
    /// to the queue head. Other interpretations could lead to a race condition where the kernel
    /// concurrently put the device to sleep and no further progress is made.
    #[inline]
    pub fn need_wakeup(&self) -> bool {
        // See discussions that happened in [#197] and its linked threads in liburing. We need to
        // ensure that writes to the head have been visible _to the kernel_ if this load results in
        // decision to sleep. This is solved with a SeqCst fence. There is no common modified
        // memory location that would provide alternative synchronization.
        //
        // The kernel, from its sequencing, first writes the wake flag, then performs a full
        // barrier (`smp_mb`, or `smp_mb__after_atomic`), then reads the head. We assume that our
        // user first writes the head and then reads the `need_wakeup` flag as documented. It is
        // necessary to ensure that at least one observes the other write. By establishing a point
        // of sequential consistency on both sides between their respective write and read, at
        // least one coherency order holds. With regards to the interpretation of the atomic memory
        // model of Rust (that is, that of C++20) we're assuming that an `smp_mb` provides at least
        // the effect of a `fence(SeqCst)`.
        //
        // [#197]: https://github.com/tokio-rs/io-uring/issues/197
        atomic::fence(atomic::Ordering::SeqCst);
        unsafe {
            (*self.queue.flags).load(atomic::Ordering::Relaxed) & sys::IORING_SQ_NEED_WAKEUP != 0
        }
    }

    /// The effect of [`Self::need_wakeup`], after synchronization work performed by the caller.
    ///
    /// This function should only be called if the caller can guarantee that a `SeqCst` fence has
    /// been inserted after the last write to the queue's head. The function is then a little more
    /// efficient by avoiding to perform one itself.
    ///
    /// Failure to uphold the precondition can result in an effective dead-lock due to a sleeping
    /// device.
    #[inline]
    pub fn need_wakeup_after_intermittent_seqcst(&self) -> bool {
        unsafe {
            (*self.queue.flags).load(atomic::Ordering::Relaxed) & sys::IORING_SQ_NEED_WAKEUP != 0
        }
    }

    /// The number of invalid submission queue entries that have been encountered in the ring
    /// buffer.
    pub fn dropped(&self) -> u32 {
        unsafe { (*self.queue.dropped).load(atomic::Ordering::Acquire) }
    }

    /// Returns `true` if the completion queue ring is overflown.
    pub fn cq_overflow(&self) -> bool {
        unsafe {
            (*self.queue.flags).load(atomic::Ordering::Acquire) & sys::IORING_SQ_CQ_OVERFLOW != 0
        }
    }

    /// Returns `true` if completions are pending that should be processed. Only relevant when used
    /// in conjuction with the `setup_taskrun_flag` function. Available since 5.19.
    pub fn taskrun(&self) -> bool {
        unsafe { (*self.queue.flags).load(atomic::Ordering::Acquire) & sys::IORING_SQ_TASKRUN != 0 }
    }

    /// Get the total number of entries in the submission queue ring buffer.
    #[inline]
    pub fn capacity(&self) -> usize {
        self.queue.ring_entries as usize
    }

    /// Get the number of submission queue events in the ring buffer.
    #[inline]
    pub fn len(&self) -> usize {
        self.tail.wrapping_sub(self.head) as usize
    }

    /// Returns `true` if the submission queue ring buffer is empty.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Returns `true` if the submission queue ring buffer has reached capacity, and no more events
    /// can be added before the kernel consumes some.
    #[inline]
    pub fn is_full(&self) -> bool {
        self.len() == self.capacity()
    }

    /// Attempts to push an entry into the queue.
    /// If the queue is full, an error is returned.
    ///
    /// # Safety
    ///
    /// Developers must ensure that parameters of the entry (such as buffer) are valid and will
    /// be valid for the entire duration of the operation, otherwise it may cause memory problems.
    #[inline]
    pub unsafe fn push(&mut self, entry: &E) -> Result<(), PushError> {
        if !self.is_full() {
            self.push_unchecked(entry);
            Ok(())
        } else {
            Err(PushError)
        }
    }

    /// Attempts to push several entries into the queue.
    /// If the queue does not have space for all of the entries, an error is returned.
    ///
    /// # Safety
    ///
    /// Developers must ensure that parameters of all the entries (such as buffer) are valid and
    /// will be valid for the entire duration of the operation, otherwise it may cause memory
    /// problems.
    #[inline]
    pub unsafe fn push_multiple(&mut self, entries: &[E]) -> Result<(), PushError> {
        if self.capacity() - self.len() < entries.len() {
            return Err(PushError);
        }

        for entry in entries {
            self.push_unchecked(entry);
        }

        Ok(())
    }

    #[inline]
    unsafe fn push_unchecked(&mut self, entry: &E) {
        *self
            .queue
            .sqes
            .add((self.tail & self.queue.ring_mask) as usize) = entry.clone();
        self.tail = self.tail.wrapping_add(1);
    }

    /// Vendor patch Cat. m Phase 3 (charting-view) — push an entry into
    /// the SQ ring AND eagerly publish the new tail to the kernel via a
    /// `Release` store on the shared atomic. Use when running with
    /// `IORING_SETUP_NO_SQARRAY` (kernel 6.6+) and you want each push to
    /// be immediately visible to the kernel without waiting for the
    /// `SubmissionQueue` to drop.
    ///
    /// Behaviour relative to [`push`](Self::push) :
    /// - **Same** : writes the entry to `sqes[tail & ring_mask]` and
    ///   bumps the LOCAL tail. With NO_SQARRAY active the kernel reads
    ///   SQEs directly from this slot (no `sq_array[]` indirection) ;
    ///   with `sq_array` active the identity-mapped array (initialised
    ///   once in `Inner::new`) makes the indirection a no-op.
    /// - **Different** : after the local update, this method also
    ///   publishes the new tail to the kernel-shared atomic via
    ///   [`atomic::Ordering::Release`] — equivalent to dropping the
    ///   `SubmissionQueue` after every push, but without the type-system
    ///   ceremony of dropping/re-borrowing.
    ///
    /// # When to use this vs [`push`](Self::push)
    ///
    /// - **Batch submission** : prefer `push()` and let the `Drop` impl
    ///   on `SubmissionQueue` publish the tail once at the end. This is
    ///   the canonical io_uring pattern (one Release store per batch).
    /// - **Single-shot / low-latency** : `push_direct` makes the SQE
    ///   visible to the kernel synchronously. Useful when you can't
    ///   afford the drop/re-borrow round-trip (e.g. timer-driven NOP
    ///   submissions, kernel-poll patterns where the kernel sweeps the
    ///   tail and you want minimal user-side staleness).
    ///
    /// The `Release` store is idempotent with the existing `Drop` impl
    /// (which also stores the same value at the same atomic) — calling
    /// `push_direct` then dropping the `SubmissionQueue` is safe and
    /// simply redundant on the publish side.
    ///
    /// # Safety
    ///
    /// Same as [`push`](Self::push) — entry buffers must remain valid
    /// for the operation's lifetime. The `Release` store ordering is
    /// the same as the `Drop` impl, so no additional safety burden.
    #[inline]
    pub unsafe fn push_direct(&mut self, entry: &E) -> Result<(), PushError> {
        if self.is_full() {
            return Err(PushError);
        }
        // Local write — same path as push_unchecked (already direct in
        // the sense that it writes to sqes, never to sq_array).
        *self
            .queue
            .sqes
            .add((self.tail & self.queue.ring_mask) as usize) = entry.clone();
        self.tail = self.tail.wrapping_add(1);
        // Eager publish : Release-store the local tail to the shared
        // atomic so the kernel sees the new SQE immediately. Mirrors
        // the existing Drop impl below ; calling both is idempotent.
        unsafe { &*self.queue.tail }.store(self.tail, atomic::Ordering::Release);
        Ok(())
    }
}

impl<E: EntryMarker> Drop for SubmissionQueue<'_, E> {
    #[inline]
    fn drop(&mut self) {
        unsafe { &*self.queue.tail }.store(self.tail, atomic::Ordering::Release);
    }
}

impl Entry {
    /// Set the submission event's [flags](Flags).
    #[inline]
    pub fn flags(mut self, flags: Flags) -> Entry {
        self.0.flags |= flags.bits();
        self
    }

    /// Clear the submission event's [flags](Flags).
    #[inline]
    pub fn clear_flags(mut self) -> Entry {
        self.0.flags = 0;
        self
    }

    /// Set the user data. This is an application-supplied value that will be passed straight
    /// through into the [completion queue entry](crate::cqueue::Entry::user_data).
    #[inline]
    pub fn user_data(mut self, user_data: u64) -> Entry {
        self.0.user_data = user_data;
        self
    }

    /// Set the user_data without consuming the entry.
    #[inline]
    pub fn set_user_data(&mut self, user_data: u64) {
        self.0.user_data = user_data;
    }

    /// Get the previously application-supplied user data.
    #[inline]
    pub fn get_user_data(&self) -> u64 {
        self.0.user_data
    }

    /// Get the opcode associated with this entry.
    #[inline]
    pub fn get_opcode(&self) -> u32 {
        self.0.opcode.into()
    }

    /// Set the personality of this event. You can obtain a personality using
    /// [`Submitter::register_personality`](crate::Submitter::register_personality).
    pub fn personality(mut self, personality: u16) -> Entry {
        self.0.personality = personality;
        self
    }

    /// Vendor patch Cat. l (charting-view) — test-only accessor exposing the
    /// `(opcode, ioprio, __bindgen_anon_4.buf_index)` triplet from the wrapped
    /// `io_uring_sqe`. Used by `tests/patch_tests.rs::sendmsg_zc_*` to verify
    /// that `SendMsgZc::buf_index(idx)` correctly sets the buffer index field
    /// AND ORs `IORING_RECVSEND_FIXED_BUF` into `ioprio` (sister-shape with
    /// `cqueue::Entry::from_raw_for_test` discipline).
    ///
    /// `#[doc(hidden)]` because this exposes a kernel-private union read that
    /// is only meaningful for opcodes whose `__bindgen_anon_4` slot encodes
    /// `buf_index` (Send/Recv variants — Read/Write would return `buf_group`).
    /// Not part of the upstream API contract.
    #[doc(hidden)]
    pub fn opcode_ioprio_buf_index_for_test(&self) -> (u8, u16, u16) {
        // Reading from a bindgen anon-union field is unsafe ; the safety contract
        // for this accessor is that callers only invoke it on entries where the
        // `__bindgen_anon_4.buf_index` slot is populated (Send/Recv opcodes).
        let buf_index = unsafe { self.0.__bindgen_anon_4.buf_index };
        (self.0.opcode, self.0.ioprio, buf_index)
    }

    /// **Test-only** accessor exposing the SQE flags byte (`io_uring_sqe.flags`).
    ///
    /// `#[doc(hidden)]` because the flags field is normally consumed kernel-side
    /// only — the upstream public API offers setters (`flags(Flags)`,
    /// `clear_flags()`) but no getter. This accessor is the canonical
    /// kernel-private union read for the SQE flags byte, sister-shape with
    /// [`opcode_ioprio_buf_index_for_test`](Self::opcode_ioprio_buf_index_for_test)
    /// (cat. l). Required by the §172.8.9b consumer wire-in to assert
    /// `IOSQE_CQE_SKIP_SUCCESS = 1 << 6` (`Flags::SKIP_SUCCESS`) is correctly
    /// applied on non-ZC `SendMsg` entries without standing up a full
    /// io_uring ring + socket + stats scaffold. Not part of the upstream API
    /// contract.
    ///
    /// The returned `u8` is the raw flags byte ; callers AND/test against
    /// the canonical `Flags::*.bits()` constants to inspect specific bits
    /// (`SKIP_SUCCESS`, `FIXED_FILE`, `IO_LINK`, ...).
    #[doc(hidden)]
    pub fn flags_for_test(&self) -> u8 {
        self.0.flags
    }
}

impl private::Sealed for Entry {}

impl EntryMarker for Entry {
    const BUILD_FLAGS: u32 = 0;
}

impl Clone for Entry {
    #[inline(always)]
    fn clone(&self) -> Entry {
        // io_uring_sqe doesn't implement Clone due to the 'cmd' incomplete array field.
        Entry(unsafe { mem::transmute_copy(&self.0) })
    }
}

impl Debug for Entry {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("Entry")
            .field("op_code", &self.0.opcode)
            .field("flags", &self.0.flags)
            .field("user_data", &self.0.user_data)
            .finish()
    }
}

impl Entry128 {
    /// Set the submission event's [flags](Flags).
    #[inline]
    pub fn flags(mut self, flags: Flags) -> Entry128 {
        self.0 .0.flags |= flags.bits();
        self
    }

    /// Clear the submission event's [flags](Flags).
    #[inline]
    pub fn clear_flags(mut self) -> Entry128 {
        self.0 .0.flags = 0;
        self
    }

    /// Set the user data. This is an application-supplied value that will be passed straight
    /// through into the [completion queue entry](crate::cqueue::Entry::user_data).
    #[inline]
    pub fn user_data(mut self, user_data: u64) -> Entry128 {
        self.0 .0.user_data = user_data;
        self
    }

    /// Set the user data without consuming the entry.
    #[inline]
    pub fn set_user_data(&mut self, user_data: u64) {
        self.0 .0.user_data = user_data;
    }

    /// Set the personality of this event. You can obtain a personality using
    /// [`Submitter::register_personality`](crate::Submitter::register_personality).
    #[inline]
    pub fn personality(mut self, personality: u16) -> Entry128 {
        self.0 .0.personality = personality;
        self
    }

    /// Get the opcode associated with this entry.
    #[inline]
    pub fn get_opcode(&self) -> u32 {
        self.0 .0.opcode.into()
    }
}

impl private::Sealed for Entry128 {}

impl EntryMarker for Entry128 {
    const BUILD_FLAGS: u32 = sys::IORING_SETUP_SQE128;
}

impl From<Entry> for Entry128 {
    fn from(entry: Entry) -> Entry128 {
        Entry128(entry, [0u8; 64])
    }
}

impl Debug for Entry128 {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("Entry128")
            .field("op_code", &self.0 .0.opcode)
            .field("flags", &self.0 .0.flags)
            .field("user_data", &self.0 .0.user_data)
            .finish()
    }
}

/// An error pushing to the submission queue due to it being full.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct PushError;

impl Display for PushError {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.write_str("submission queue is full")
    }
}

impl Error for PushError {}

impl<E: EntryMarker> Debug for SubmissionQueue<'_, E> {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        let mut d = f.debug_list();
        let mut pos = self.head;
        while pos != self.tail {
            let entry: &E = unsafe { &*self.queue.sqes.add((pos & self.queue.ring_mask) as usize) };
            d.entry(&entry);
            pos = pos.wrapping_add(1);
        }
        d.finish()
    }
}
