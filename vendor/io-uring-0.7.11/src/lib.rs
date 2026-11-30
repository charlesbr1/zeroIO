//! The `io_uring` library for Rust.
//!
//! The crate only provides a summary of the parameters.
//! For more detailed documentation, see manpage.
//!
//! ## Supported Architectures
//!
//! ### Default Support
//!
//! The following architectures are supported by default with prebuilt bindings:
//!
//! * `x86_64`
//! * `aarch64`
//! * `riscv64`
//! * `loongarch64`
//! * `powerpc64`
//!
//! ### Custom Bindings for Unsupported Architectures
//!
//! If you need to build for a target architecture that is not supported by default, you have two options:
//!
//! **Option 1: Use the `bindgen` feature**
//!
//! ```toml
//! [dependencies]
//! io-uring = { version = "0.7", features = ["bindgen"] }
//! ```
//!
//! This will generate bindings at build time for your specific architecture.
//!
//! **Option 2: Use your own bindings with `io_uring_use_own_sys`**
//!
//! If you have custom bindings that you want to use:
//!
//! 1. Generate or obtain the appropriate `sys.rs` bindings for your target architecture
//! 2. Set the `IO_URING_OWN_SYS_BINDING` environment variable to point to your binding file
//! 3. Build with the `io_uring_use_own_sys` cfg flag:
//!
//! ```bash
//! export IO_URING_OWN_SYS_BINDING=/path/to/your/custom/sys.rs
//! cargo build --cfg io_uring_use_own_sys
//! ```
//!
//! This approach allows you to provide your own bindings without relying on bindgen or the prebuilt bindings.

#[macro_use]
mod util;
pub mod cqueue;
pub mod opcode;
pub mod register;
// Vendor patch Cat. m (charting-view) : caller-side mmap layout for
// IORING_SETUP_NO_MMAP. See `ring_layout::RingLayout` + Builder::build_with_layout.
pub mod ring_layout;
pub mod squeue;
mod submit;
mod sys;
pub mod types;

use std::marker::PhantomData;
use std::mem::ManuallyDrop;
use std::os::unix::io::{AsRawFd, FromRawFd, RawFd};
use std::{cmp, io, mem};

#[cfg(feature = "io_safety")]
use std::os::unix::io::{AsFd, BorrowedFd};

pub use cqueue::CompletionQueue;
// Vendor patch (charting-view) : mixed-size CQE drain API for IORING_SETUP_CQE_MIXED.
pub use cqueue::CompletionQueueMixed;
pub use register::Probe;
pub use squeue::SubmissionQueue;
pub use submit::EnterFlags;
pub use submit::Submitter;
use util::{Mmap, OwnedFd};

// Vendor patch (charting-view) : public re-export of the kernel-shared CQE flags so
// downstream crates can reference them by canonical name (e.g. when constructing
// synthetic `cqueue::Entry` instances via `Entry::from_raw_for_test` for filter-logic
// tests). Upstream keeps `mod sys` private ; the F_SKIP + F_32 bits are documented
// kernel UAPI (linux/io_uring.h) so re-exporting them does not commit us to any new
// internal surface.
pub use sys::{IORING_CQE_F_32, IORING_CQE_F_SKIP};

// Vendor patch Cat. l (charting-view) : public re-export of IORING_RECVSEND_FIXED_BUF —
// the ioprio bit set by the SendZc/SendMsgZc::buf_index setters when a registered
// buffer index is provided. Required by §172.8.9 multi-tier pool wire-in tests so the
// caller can mask the bit out of `ioprio` for assertion. Same UAPI rationale as the
// CQE flags above (linux/io_uring.h).
pub use sys::IORING_RECVSEND_FIXED_BUF;

// Vendor patch Cat. m (charting-view) : public re-export of IORING_SETUP_NO_MMAP and
// IORING_SETUP_NO_SQARRAY for caller-side feature-gating, plus the RingLayout +
// RingLayoutSpec types from the new `ring_layout` module so callers can allocate
// caller-managed ring memory before invoking `Builder::build_with_layout`.
pub use ring_layout::{RingLayout, RingLayoutSpec};
pub use sys::{IORING_SETUP_NO_MMAP, IORING_SETUP_NO_SQARRAY};

/// IoUring instance
///
/// - `S`: The ring's submission queue entry (SQE) type, either [`squeue::Entry`] or
///   [`squeue::Entry128`];
/// - `C`: The ring's completion queue entry (CQE) type, either [`cqueue::Entry`] or
///   [`cqueue::Entry32`].
pub struct IoUring<S = squeue::Entry, C = cqueue::Entry>
where
    S: squeue::EntryMarker,
    C: cqueue::EntryMarker,
{
    sq: squeue::Inner<S>,
    cq: cqueue::Inner<C>,
    // Vendor patch Cat. p (charting-view, §172.10.9.3 saga 9 unblock) :
    // `fd` wrapped in `ManuallyDrop` so the custom `Drop` impl can
    // discriminate on `params.is_setup_registered_fd_only()`. When
    // REGISTERED_FD_ONLY is active, `io_uring_setup` returns a registered-
    // ring slot index per kernel commit cd32c343 (`io_ring_install`
    // branch in `io_uring/register.c`), NOT a userspace file descriptor —
    // calling `close()` on that integer corrupts stdin/stdout/stderr (when
    // index ∈ {0, 1, 2}) or hits EBADF + IO Safety violation panic. The
    // OwnedFd Drop must be SKIPPED in that mode ; the kernel auto-cleans
    // the registered ring slot on task exit (default per-task limit 8 per
    // commit cd32c343 ; bump via `sysctl io_uring.max_registered_rings`
    // for high-volume scenarios).
    fd: ManuallyDrop<OwnedFd>,
    params: Parameters,
    // Vendor patch Cat. m : memory variant — kernel-mmap (default upstream
    // behaviour) vs caller-provided RingLayout (NO_MMAP path). Both variants
    // need to be dropped before `fd` so the rings/sqes pages are released
    // before the io_uring fd is closed (defensive ordering ; the kernel
    // cleans up on close anyway, but munmap-then-close mirrors the create
    // ordering and avoids any window where the fd is gone but pages remain).
    memory: ManuallyDrop<MemorySource>,
    /// Vendor patch: index retourne par register_ring_fd(). Passe au Submitter.
    ring_fd_registered: Option<libc::c_int>,
}

#[allow(dead_code)]
struct MemoryMap {
    sq_mmap: Mmap,
    sqe_mmap: Mmap,
    cq_mmap: Option<Mmap>,
}

// Vendor patch Cat. m (charting-view) : the IoUring's memory either comes
// from the kernel's mmap (default) or from a caller-provided `RingLayout`
// (when `IORING_SETUP_NO_MMAP` is active and the ring was built via
// `Builder::build_with_layout`). Both variants release their pages on
// Drop ; the `IoUring` Drop runs `ManuallyDrop::drop` which dispatches to
// the correct variant. The `CallerLayout` field is stored for its Drop
// side-effect (munmap) — direct reads happen via the squeue/cqueue Inner
// raw pointers initialised at construction time.
#[allow(dead_code)]
enum MemorySource {
    KernelMmap(MemoryMap),
    CallerLayout(RingLayout),
}

/// IoUring build params
#[derive(Clone, Default)]
pub struct Builder<S = squeue::Entry, C = cqueue::Entry>
where
    S: squeue::EntryMarker,
    C: cqueue::EntryMarker,
{
    dontfork: bool,
    params: sys::io_uring_params,
    phantom: PhantomData<(S, C)>,
}

/// The parameters that were used to construct an [`IoUring`].
///
/// This type is a transparent wrapper over the system structure `io_uring_params`. A value can be
/// (unsafely) created from any properly laid-out and initialized memory representation.
#[derive(Clone)]
#[repr(transparent)]
pub struct Parameters(sys::io_uring_params);

unsafe impl<S: squeue::EntryMarker, C: cqueue::EntryMarker> Send for IoUring<S, C> {}
unsafe impl<S: squeue::EntryMarker, C: cqueue::EntryMarker> Sync for IoUring<S, C> {}

impl IoUring<squeue::Entry, cqueue::Entry> {
    /// Create a new `IoUring` instance with default configuration parameters. See [`Builder`] to
    /// customize it further.
    ///
    /// The `entries` sets the size of queue,
    /// and its value should be the power of two.
    pub fn new(entries: u32) -> io::Result<Self> {
        Self::builder().build(entries)
    }

    /// Create an `IoUring` instance from a pre-opened file descriptor.
    ///
    /// # Safety
    ///
    /// The caller must uphold that the file descriptor is owned and refers to a uring. The
    /// `params` argument must be equivalent to the those previously filled in by the kernel when
    /// the provided ring was created.
    pub unsafe fn from_fd(fd: RawFd, params: Parameters) -> io::Result<Self> {
        Self::with_fd_and_params(OwnedFd::from_raw_fd(fd), params.0)
    }
}

impl<S: squeue::EntryMarker, C: cqueue::EntryMarker> IoUring<S, C> {
    /// Create a [`Builder`] for an `IoUring` instance.
    ///
    /// This allows for further customization than [`new`](Self::new).
    ///
    /// Unlike [`IoUring::new`], this function is available for any combination of submission
    /// queue entry (SQE) and completion queue entry (CQE) types.
    #[must_use]
    pub fn builder() -> Builder<S, C> {
        Builder {
            dontfork: false,
            params: sys::io_uring_params {
                flags: S::BUILD_FLAGS | C::BUILD_FLAGS,
                ..Default::default()
            },
            phantom: PhantomData,
        }
    }

    fn with_params(entries: u32, mut p: sys::io_uring_params) -> io::Result<Self> {
        let fd: OwnedFd = unsafe { OwnedFd::from_raw_fd(sys::io_uring_setup(entries, &mut p)?) };
        unsafe { Self::with_fd_and_params(fd, p) }
    }

    /// Vendor patch Cat. p (charting-view) : `fd` is wrapped in `ManuallyDrop`
    /// at storage time. The custom `Drop` impl on `IoUring` discriminates on
    /// `params.is_setup_registered_fd_only()` to decide whether to call close()
    /// (regular fd) or skip it (registered-ring slot index per kernel commit
    /// cd32c343). The constructor still receives a plain `OwnedFd` so callers
    /// (`with_params`, `from_fd`) keep the existing API surface.
    unsafe fn with_fd_and_params(fd: OwnedFd, p: sys::io_uring_params) -> io::Result<Self> {
        // NOTE: The `SubmissionQueue` and `CompletionQueue` are references,
        // and their lifetime can never exceed `MemoryMap`.
        //
        // The memory mapped regions of `MemoryMap` never move,
        // so `SubmissionQueue` and `CompletionQueue` are `Unpin`.
        //
        // I really hope that Rust can safely use self-reference types.
        #[inline]
        unsafe fn setup_queue<S: squeue::EntryMarker, C: cqueue::EntryMarker>(
            fd: &OwnedFd,
            p: &sys::io_uring_params,
        ) -> io::Result<(MemoryMap, squeue::Inner<S>, cqueue::Inner<C>)> {
            let sq_len = p.sq_off.array as usize + p.sq_entries as usize * mem::size_of::<u32>();
            let cq_len = p.cq_off.cqes as usize + p.cq_entries as usize * mem::size_of::<C>();
            let sqe_len = p.sq_entries as usize * mem::size_of::<S>();
            let sqe_mmap = Mmap::new(fd, sys::IORING_OFF_SQES as _, sqe_len)?;

            if p.features & sys::IORING_FEAT_SINGLE_MMAP != 0 {
                let scq_mmap =
                    Mmap::new(fd, sys::IORING_OFF_SQ_RING as _, cmp::max(sq_len, cq_len))?;

                let sq = squeue::Inner::new(&scq_mmap, &sqe_mmap, p);
                let cq = cqueue::Inner::new(&scq_mmap, p);
                let mm = MemoryMap {
                    sq_mmap: scq_mmap,
                    cq_mmap: None,
                    sqe_mmap,
                };

                Ok((mm, sq, cq))
            } else {
                let sq_mmap = Mmap::new(fd, sys::IORING_OFF_SQ_RING as _, sq_len)?;
                let cq_mmap = Mmap::new(fd, sys::IORING_OFF_CQ_RING as _, cq_len)?;

                let sq = squeue::Inner::new(&sq_mmap, &sqe_mmap, p);
                let cq = cqueue::Inner::new(&cq_mmap, p);
                let mm = MemoryMap {
                    cq_mmap: Some(cq_mmap),
                    sq_mmap,
                    sqe_mmap,
                };

                Ok((mm, sq, cq))
            }
        }

        let (mm, sq, cq) = unsafe { setup_queue(&fd, &p)? };

        Ok(IoUring {
            sq,
            cq,
            // Cat. p (saga 9) : wrap fd in ManuallyDrop for REGISTERED_FD_ONLY-aware Drop.
            fd: ManuallyDrop::new(fd),
            params: Parameters(p),
            memory: ManuallyDrop::new(MemorySource::KernelMmap(mm)),
            ring_fd_registered: None,
        })
    }

    // Vendor patch Cat. m (charting-view) : NO_MMAP construction path.
    //
    // The caller provides the rings + SQE memory via `RingLayout`. We fill
    // `params.cq_off.user_addr` (rings region) + `params.sq_off.user_addr`
    // (sqes region) before invoking `io_uring_setup`. The kernel pins the
    // user pages and writes the per-field offsets back into `sq_off.*` /
    // `cq_off.*`. We then construct the `squeue::Inner` / `cqueue::Inner`
    // pointing at the user-provided memory rather than at kernel-mapped
    // pages.
    //
    // The `RingLayout` is moved into the `IoUring` and freed via Drop when
    // the ring is dropped — RAII chain guaranteeing the kernel pages stay
    // pinned for the ring's full lifetime.
    fn with_layout(
        entries: u32,
        mut p: sys::io_uring_params,
        layout: RingLayout,
    ) -> io::Result<Self> {
        // The kernel reads these BEFORE the setup call returns, so we must
        // populate them on the params copy that gets handed to the syscall.
        p.sq_off.user_addr = layout.sqes_user_addr();
        p.cq_off.user_addr = layout.rings_user_addr();
        let fd: OwnedFd = unsafe { OwnedFd::from_raw_fd(sys::io_uring_setup(entries, &mut p)?) };
        // SAFETY : `with_fd_params_and_layout` consumes `layout` and stores
        // it in `IoUring::memory` ; the rings/sqes pages remain pinned by
        // the kernel for as long as the layout is alive.
        unsafe { Self::with_fd_params_and_layout(fd, p, layout) }
    }

    unsafe fn with_fd_params_and_layout(
        fd: OwnedFd,
        p: sys::io_uring_params,
        layout: RingLayout,
    ) -> io::Result<Self> {
        let rings_ptr = layout.rings_ptr();
        let sqes_ptr = layout.sqes_ptr();
        let sq = squeue::Inner::<S>::new_at(rings_ptr, sqes_ptr, &p);
        let cq = cqueue::Inner::<C>::new_at(rings_ptr, &p);
        Ok(IoUring {
            sq,
            cq,
            // Cat. p (saga 9) : wrap fd in ManuallyDrop for REGISTERED_FD_ONLY-aware Drop.
            fd: ManuallyDrop::new(fd),
            params: Parameters(p),
            memory: ManuallyDrop::new(MemorySource::CallerLayout(layout)),
            ring_fd_registered: None,
        })
    }

    /// Get the submitter of this io_uring instance, which can be used to submit submission queue
    /// events to the kernel for execution and to register files or buffers with it.
    #[inline]
    pub fn submitter(&self) -> Submitter<'_> {
        Submitter::new(
            &self.fd,
            &self.params,
            self.sq.head,
            self.sq.tail,
            self.sq.flags,
            self.ring_fd_registered,
        )
    }

    /// Get the parameters that were used to construct this instance.
    #[inline]
    pub fn params(&self) -> &Parameters {
        &self.params
    }

    // ── Vendor patch: charting-view ──────────────────────────────────────

    /// Enregistre le ring fd. Voir [`Submitter::register_ring_fd`].
    /// L'index est stocke dans l'IoUring et transmis a chaque Submitter cree
    /// par submitter() et split().
    ///
    /// Available since 5.18.
    pub fn register_ring_fd(&mut self) -> io::Result<libc::c_int> {
        let mut sub = Submitter::new(
            &self.fd, &self.params,
            self.sq.head, self.sq.tail, self.sq.flags,
            self.ring_fd_registered,
        );
        let idx = sub.register_ring_fd()?;
        self.ring_fd_registered = Some(idx);
        Ok(idx)
    }

    /// Desenregistre le ring fd. Voir [`Submitter::unregister_ring_fd`].
    pub fn unregister_ring_fd(&mut self) -> io::Result<()> {
        let mut sub = Submitter::new(
            &self.fd, &self.params,
            self.sq.head, self.sq.tail, self.sq.flags,
            self.ring_fd_registered,
        );
        sub.unregister_ring_fd()?;
        // Le ? propage l'erreur si le kernel echoue — ring_fd_registered reste Some.
        // Si succes, clear cote IoUring.
        self.ring_fd_registered = None;
        Ok(())
    }

    /// Initiate asynchronous I/O. See [`Submitter::submit`] for more details.
    #[inline]
    pub fn submit(&self) -> io::Result<usize> {
        self.submitter().submit()
    }

    /// Initiate and/or complete asynchronous I/O. See [`Submitter::submit_and_wait`] for more
    /// details.
    #[inline]
    pub fn submit_and_wait(&self, want: usize) -> io::Result<usize> {
        self.submitter().submit_and_wait(want)
    }

    /// Get the submitter, submission queue and completion queue of the io_uring instance. This can
    /// be used to operate on the different parts of the io_uring instance independently.
    ///
    /// If you use this method to obtain `sq` and `cq`,
    /// please note that you need to `drop` or `sync` the queue before and after submit,
    /// otherwise the queue will not be updated.
    #[inline]
    pub fn split(
        &mut self,
    ) -> (
        Submitter<'_>,
        SubmissionQueue<'_, S>,
        CompletionQueue<'_, C>,
    ) {
        let submit = Submitter::new(
            &self.fd,
            &self.params,
            self.sq.head,
            self.sq.tail,
            self.sq.flags,
            self.ring_fd_registered,
        );
        (submit, self.sq.borrow(), self.cq.borrow())
    }

    /// Get the submission queue of the io_uring instance. This is used to send I/O requests to the
    /// kernel.
    #[inline]
    pub fn submission(&mut self) -> SubmissionQueue<'_, S> {
        self.sq.borrow()
    }

    /// Get the submission queue of the io_uring instance from a shared reference.
    ///
    /// # Safety
    ///
    /// No other [`SubmissionQueue`]s may exist when calling this function.
    #[inline]
    pub unsafe fn submission_shared(&self) -> SubmissionQueue<'_, S> {
        self.sq.borrow_shared()
    }

    /// Get completion queue of the io_uring instance. This is used to receive I/O completion
    /// events from the kernel.
    #[inline]
    pub fn completion(&mut self) -> CompletionQueue<'_, C> {
        self.cq.borrow()
    }

    /// Get the completion queue of the io_uring instance from a shared reference.
    ///
    /// # Safety
    ///
    /// No other [`CompletionQueue`]s may exist when calling this function.
    #[inline]
    pub unsafe fn completion_shared(&self) -> CompletionQueue<'_, C> {
        self.cq.borrow_shared()
    }
}

// Vendor patch (charting-view) : mixed-size CQE drain API.
// Only available when C = cqueue::Entry (16B base). In CQE_MIXED mode, the ring
// stores 16B headers with optional 16B big_cqe extensions tagged via F_32 flag.
impl<S: squeue::EntryMarker> IoUring<S, cqueue::Entry> {
    /// Get the completion queue in mixed-size mode. Use when the ring was set
    /// up with `Builder::setup_cqe_mixed()`. See [`CompletionQueueMixed`] for
    /// the drain pattern.
    ///
    /// # Safety
    /// The ring must have been created with `IORING_SETUP_CQE_MIXED`. Calling
    /// this on a uniform-16B ring is not UB but misinterprets any CQE with
    /// the `F_32` flag (not expected in uniform mode, but defensive).
    #[inline]
    pub unsafe fn completion_mixed(&mut self) -> CompletionQueueMixed<'_> {
        self.cq.borrow_mixed()
    }

    /// Shared-reference variant of [`completion_mixed`]. No other
    /// [`CompletionQueueMixed`] or [`CompletionQueue`] borrows may exist.
    ///
    /// # Safety
    /// Same as [`completion_mixed`], plus no concurrent CQ borrows.
    #[inline]
    pub unsafe fn completion_shared_mixed(&self) -> CompletionQueueMixed<'_> {
        self.cq.borrow_shared_mixed()
    }
}

impl<S: squeue::EntryMarker, C: cqueue::EntryMarker> Drop for IoUring<S, C> {
    fn drop(&mut self) {
        // Ensure that `MemoryMap` is released before `fd`.
        unsafe {
            ManuallyDrop::drop(&mut self.memory);
        }
        // Vendor patch Cat. p (charting-view, §172.10.9.3 saga 9 unblock) :
        // discriminate on `IORING_SETUP_REGISTERED_FD_ONLY` per kernel
        // commit cd32c343. When NOT set, `self.fd` wraps a regular
        // userspace file descriptor — drop normally (close()). When SET,
        // `self.fd` wraps a registered-ring slot index returned by the
        // `io_ring_install` kernel branch — close() on it would corrupt
        // stdin/stdout/stderr (when index ∈ {0, 1, 2}) or hit EBADF +
        // IO Safety violation panic. SKIP the close ; the kernel
        // auto-cleans the registered slot on task exit.
        //
        // Per-task registered-ring limit : default 8 (kernel commit
        // cd32c343), bump via `sysctl io_uring.max_registered_rings`
        // for high-volume scenarios. This patch is conservative — a
        // future cat. p+ extension could call
        // `IORING_UNREGISTER_RING_FDS` syscall to actively release
        // the slot, but the current behaviour matches the kernel's
        // documented auto-cleanup contract.
        if !self.params.is_setup_registered_fd_only() {
            unsafe {
                ManuallyDrop::drop(&mut self.fd);
            }
        }
    }
}

impl<S: squeue::EntryMarker, C: cqueue::EntryMarker> Builder<S, C> {
    /// Do not make this io_uring instance accessible by child processes after a fork.
    pub fn dontfork(&mut self) -> &mut Self {
        self.dontfork = true;
        self
    }

    /// Perform busy-waiting for I/O completion events, as opposed to getting notifications via an
    /// asynchronous IRQ (Interrupt Request). This will reduce latency, but increases CPU usage.
    ///
    /// This is only usable on file systems that support polling and files opened with `O_DIRECT`.
    pub fn setup_iopoll(&mut self) -> &mut Self {
        self.params.flags |= sys::IORING_SETUP_IOPOLL;
        self
    }

    /// Use a kernel thread to perform submission queue polling. This allows your application to
    /// issue I/O without ever context switching into the kernel, however it does use up a lot more
    /// CPU. You should use it when you are expecting very large amounts of I/O.
    ///
    /// After `idle` milliseconds, the kernel thread will go to sleep and you will have to wake it up
    /// again with a system call (this is handled by [`Submitter::submit`] and
    /// [`Submitter::submit_and_wait`] automatically).
    ///
    /// Before version 5.11 of the Linux kernel, to successfully use this feature, the application
    /// must register a set of files to be used for IO through io_uring_register(2) using the
    /// IORING_REGISTER_FILES opcode. Failure to do so will result in submitted IO being errored
    /// with EBADF. The presence of this feature can be detected by the IORING_FEAT_SQPOLL_NONFIXED
    /// feature flag. In version 5.11 and later, it is no longer necessary to register files to use
    /// this feature. 5.11 also allows using this as non-root, if the user has the CAP_SYS_NICE
    /// capability. In 5.13 this requirement was also relaxed, and no special privileges are needed
    /// for SQPOLL in newer kernels. Certain stable kernels older than 5.13 may also support
    /// unprivileged SQPOLL.
    pub fn setup_sqpoll(&mut self, idle: u32) -> &mut Self {
        self.params.flags |= sys::IORING_SETUP_SQPOLL;
        self.params.sq_thread_idle = idle;
        self
    }

    /// Bind the kernel's poll thread to the specified cpu. This flag is only meaningful when
    /// [`Builder::setup_sqpoll`] is enabled.
    pub fn setup_sqpoll_cpu(&mut self, cpu: u32) -> &mut Self {
        self.params.flags |= sys::IORING_SETUP_SQ_AFF;
        self.params.sq_thread_cpu = cpu;
        self
    }

    /// Create the completion queue with the specified number of entries. The value must be greater
    /// than `entries`, and may be rounded up to the next power-of-two.
    pub fn setup_cqsize(&mut self, entries: u32) -> &mut Self {
        self.params.flags |= sys::IORING_SETUP_CQSIZE;
        self.params.cq_entries = entries;
        self
    }

    /// Clamp the sizes of the submission queue and completion queue at their maximum values instead
    /// of returning an error when you attempt to resize them beyond their maximum values.
    pub fn setup_clamp(&mut self) -> &mut Self {
        self.params.flags |= sys::IORING_SETUP_CLAMP;
        self
    }

    /// Share the asynchronous worker thread backend of this io_uring with the specified io_uring
    /// file descriptor instead of creating a new thread pool.
    pub fn setup_attach_wq(&mut self, fd: RawFd) -> &mut Self {
        self.params.flags |= sys::IORING_SETUP_ATTACH_WQ;
        self.params.wq_fd = fd as _;
        self
    }

    /// Start the io_uring instance with all its rings disabled. This allows you to register
    /// restrictions, buffers and files before the kernel starts processing submission queue
    /// events. You are only able to [register restrictions](Submitter::register_restrictions) when
    /// the rings are disabled due to concurrency issues. You can enable the rings with
    /// [`Submitter::register_enable_rings`]. Available since 5.10.
    pub fn setup_r_disabled(&mut self) -> &mut Self {
        self.params.flags |= sys::IORING_SETUP_R_DISABLED;
        self
    }

    /// Normally io_uring stops submitting a batch of request, if one of these requests results in
    /// an error. This can cause submission of less than what is expected, if a request ends in
    /// error while being submitted. If the ring is created with this flag, io_uring_enter(2) will
    /// continue submitting requests even if it encounters an error submitting a request. CQEs are
    /// still posted for errored request regardless of whether or not this flag is set at ring
    /// creation time, the only difference is if the submit sequence is halted or continued when an
    /// error is observed. Available since 5.18.
    pub fn setup_submit_all(&mut self) -> &mut Self {
        self.params.flags |= sys::IORING_SETUP_SUBMIT_ALL;
        self
    }

    /// By default, io_uring will interrupt a task running in userspace when a completion event
    /// comes in. This is to ensure that completions run in a timely manner. For a lot of use
    /// cases, this is overkill and can cause reduced performance from both the inter-processor
    /// interrupt used to do this, the kernel/user transition, the needless interruption of the
    /// tasks userspace activities, and reduced batching if completions come in at a rapid rate.
    /// Most applications don't need the forceful interruption, as the events are processed at any
    /// kernel/user transition. The exception are setups where the application uses multiple
    /// threads operating on the same ring, where the application waiting on completions isn't the
    /// one that submitted them. For most other use cases, setting this flag will improve
    /// performance. Available since 5.19.
    pub fn setup_coop_taskrun(&mut self) -> &mut Self {
        self.params.flags |= sys::IORING_SETUP_COOP_TASKRUN;
        self
    }

    /// Used in conjunction with IORING_SETUP_COOP_TASKRUN, this provides a flag,
    /// IORING_SQ_TASKRUN, which is set in the SQ ring flags whenever completions are pending that
    /// should be processed. As an example, liburing will check for this flag even when doing
    /// io_uring_peek_cqe(3) and enter the kernel to process them, and applications can do the
    /// same. This makes IORING_SETUP_TASKRUN_FLAG safe to use even when applications rely on a
    /// peek style operation on the CQ ring to see if anything might be pending to reap. Available
    /// since 5.19.
    pub fn setup_taskrun_flag(&mut self) -> &mut Self {
        self.params.flags |= sys::IORING_SETUP_TASKRUN_FLAG;
        self
    }

    /// By default, io_uring will process all outstanding work at the end of any system call or
    /// thread interrupt. This can delay the application from making other progress. Setting this
    /// flag will hint to io_uring that it should defer work until an io_uring_enter(2) call with
    /// the IORING_ENTER_GETEVENTS flag set. This allows the application to request work to run
    /// just just before it wants to process completions. This flag requires the
    /// IORING_SETUP_SINGLE_ISSUER flag to be set, and also enforces that the call to
    /// io_uring_enter(2) is called from the same thread that submitted requests. Note that if this
    /// flag is set then it is the application's responsibility to periodically trigger work (for
    /// example via any of the CQE waiting functions) or else completions may not be delivered.
    /// Available since 6.1.
    pub fn setup_defer_taskrun(&mut self) -> &mut Self {
        self.params.flags |= sys::IORING_SETUP_DEFER_TASKRUN;
        self
    }

    /// Hint the kernel that a single task will submit requests. Used for optimizations. This is
    /// enforced by the kernel, and request that don't respect that will fail with -EEXIST.
    /// If [`Builder::setup_sqpoll`] is enabled, the polling task is doing the submissions and multiple
    /// userspace tasks can call [`Submitter::enter`] and higher level APIs. Available since 6.0.
    pub fn setup_single_issuer(&mut self) -> &mut Self {
        self.params.flags |= sys::IORING_SETUP_SINGLE_ISSUER;
        self
    }

    // ── Vendor patch: charting-view ──────────────────────────────────────

    /// Permet au kernel d'utiliser de la memoire fournie par le caller pour les
    /// descripteurs SQ/CQ ring au lieu de mmap interne. Permet l'utilisation de
    /// huge pages pour les ring arrays.
    ///
    /// Available since 6.5.
    pub fn setup_no_mmap(&mut self) -> &mut Self {
        self.params.flags |= sys::IORING_SETUP_NO_MMAP;
        self
    }

    /// Supprime l'indirection SQ array (le kernel lit directement les SQEs depuis
    /// le ring sans passer par un tableau d'index intermediaire). Economise ~1
    /// cache line par soumission.
    ///
    /// Available since 6.6.
    pub fn setup_no_sqarray(&mut self) -> &mut Self {
        self.params.flags |= sys::IORING_SETUP_NO_SQARRAY;
        self
    }

    /// Vendor patch (charting-view §172.10.9.3): auto-registers the ring fd
    /// into the kernel's registered files table at `io_uring_setup` time.
    /// The caller no longer needs to invoke `register_ring_fd()` separately.
    ///
    /// Once this flag is active, `IORING_REGISTER_USE_REGISTERED_RING` (1<<31)
    /// becomes mandatory for every `io_uring_register()` call (the kernel
    /// enforces it). `IORING_FEAT_REG_REG_RING` (kernel 6.7+) signals this
    /// coordinated behaviour.
    ///
    /// Constraint: the raw fd can no longer be used after setup (typically:
    /// no fork-then-inherit). For our io_uring single-issuer shard, no impact.
    ///
    /// Available since kernel 6.7. Constant already present in `sys` (all
    /// architectures, since upstream `cd32c34`).
    pub fn setup_registered_fd_only(&mut self) -> &mut Self {
        self.params.flags |= sys::IORING_SETUP_REGISTERED_FD_ONLY;
        self
    }

    /// Active le mode mixed-size CQE : le ring peut contenir des CQEs 16B (standard)
    /// ET 32B (big_cqe, marques via `IORING_CQE_F_32`). REQUIS pour ZCRX
    /// (`IORING_OP_RECV_ZC`) qui stocke l'offset dans le big_cqe.
    ///
    /// En mode mixed, le drain loop doit :
    /// 1. Lire le CQE header (16B) au head
    /// 2. Check `flags & IORING_CQE_F_32` — si set, lire les 16B suivants comme big_cqe
    /// 3. Avancer head de 1 slot (16B CQE) OU 2 slots (32B CQE)
    ///
    /// Utiliser `IoUring::completion_mixed()` (au lieu de `completion()`) pour le drain.
    ///
    /// Available since 6.18. Incompatible avec `setup_cqe32()` (uniform 32B).
    pub fn setup_cqe_mixed(&mut self) -> &mut Self {
        self.params.flags |= sys::IORING_SETUP_CQE_MIXED;
        self
    }

    /// Active le mode non-circulaire SQ : le kernel lit toujours les SQEs depuis
    /// l'index 0. L'application place tous les SQEs d'un batch au debut du ring et
    /// passe le count a `io_uring_enter`. Les N premieres cache lines du SQ restent
    /// hot en L1 (pas d'eviction cyclique).
    ///
    /// Pre-requis : `setup_no_sqarray()` DOIT etre actif (kernel enforce EINVAL sinon).
    /// Incompatible avec `setup_sqpoll()`.
    ///
    /// Available since 6.18.
    pub fn setup_sq_rewind(&mut self) -> &mut Self {
        self.params.flags |= sys::IORING_SETUP_SQ_REWIND;
        self
    }

    /// Build an [IoUring], with the specified number of entries in the submission queue and
    /// completion queue unless [`setup_cqsize`](Self::setup_cqsize) has been called.
    pub fn build(&self, entries: u32) -> io::Result<IoUring<S, C>> {
        let ring = IoUring::with_params(entries, self.params)?;

        if self.dontfork {
            // Vendor patch Cat. m : dontfork only applies to kernel-mmap'd
            // pages ; for the caller-managed RingLayout path, the caller
            // chose the mmap flags themselves (could request MAP_PRIVATE
            // or whatever they need). `build()` produces KernelMmap so
            // this match is total in this code path, but pattern-match
            // keeps it explicit + future-proofs against new variants.
            match &*ring.memory {
                MemorySource::KernelMmap(mm) => {
                    mm.sq_mmap.dontfork()?;
                    mm.sqe_mmap.dontfork()?;
                    if let Some(cq_mmap) = mm.cq_mmap.as_ref() {
                        cq_mmap.dontfork()?;
                    }
                }
                MemorySource::CallerLayout(_) => {
                    // Unreachable from `build()` ; only `build_with_layout`
                    // produces CallerLayout. Defensive no-op.
                }
            }
        }

        Ok(ring)
    }

    /// Vendor patch Cat. m (charting-view) — build an [`IoUring`] using the
    /// caller-provided `layout` for the SQ/CQ rings and SQE entries instead
    /// of kernel-mapped memory. Requires [`setup_no_mmap`](Self::setup_no_mmap)
    /// to be set on the builder ; returns `InvalidInput` otherwise (the
    /// kernel rejects with `EINVAL` if the addresses don't match the flag).
    ///
    /// The `layout` is moved into the resulting `IoUring` and the
    /// underlying rings/sqes pages are freed (`munmap`) when the `IoUring`
    /// is dropped — RAII chain.
    ///
    /// Required by §172.1b NO_MMAP + NO_SQARRAY consumer wire-in (huge
    /// pages, NUMA-local placement, custom `madvise` advice). See
    /// CLAUDE.md §8.9 (Cat. m row).
    pub fn build_with_layout(
        &self,
        entries: u32,
        layout: RingLayout,
    ) -> io::Result<IoUring<S, C>> {
        if self.params.flags & sys::IORING_SETUP_NO_MMAP == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "build_with_layout requires Builder::setup_no_mmap() to be set",
            ));
        }
        // dontfork: same caveat as above — caller picks mmap flags themselves.
        IoUring::with_layout(entries, self.params, layout)
    }
}

impl Parameters {
    /// Whether a kernel thread is performing queue polling. Enabled with [`Builder::setup_sqpoll`].
    pub fn is_setup_sqpoll(&self) -> bool {
        self.0.flags & sys::IORING_SETUP_SQPOLL != 0
    }

    /// Whether waiting for completion events is done with a busy loop instead of using IRQs.
    /// Enabled with [`Builder::setup_iopoll`].
    pub fn is_setup_iopoll(&self) -> bool {
        self.0.flags & sys::IORING_SETUP_IOPOLL != 0
    }

    /// Whether the single issuer hint is enabled. Enabled with [`Builder::setup_single_issuer`].
    pub fn is_setup_single_issuer(&self) -> bool {
        self.0.flags & sys::IORING_SETUP_SINGLE_ISSUER != 0
    }

    /// Vendor patch (charting-view §172.1) : whether `IORING_SETUP_COOP_TASKRUN` is enabled.
    /// Available since 5.19. See [`Builder::setup_coop_taskrun`].
    pub fn is_setup_coop_taskrun(&self) -> bool {
        self.0.flags & sys::IORING_SETUP_COOP_TASKRUN != 0
    }

    /// Vendor patch (charting-view §172.1) : whether `IORING_SETUP_TASKRUN_FLAG` is enabled.
    /// Available since 5.19. See [`Builder::setup_taskrun_flag`].
    pub fn is_setup_taskrun_flag(&self) -> bool {
        self.0.flags & sys::IORING_SETUP_TASKRUN_FLAG != 0
    }

    /// Vendor patch (charting-view §172.1) : whether `IORING_SETUP_DEFER_TASKRUN` is enabled.
    /// Available since 6.1. See [`Builder::setup_defer_taskrun`].
    pub fn is_setup_defer_taskrun(&self) -> bool {
        self.0.flags & sys::IORING_SETUP_DEFER_TASKRUN != 0
    }

    /// Vendor patch (charting-view §172.1) : whether `IORING_SETUP_SUBMIT_ALL` is enabled.
    /// Available since 5.18. See [`Builder::setup_submit_all`].
    pub fn is_setup_submit_all(&self) -> bool {
        self.0.flags & sys::IORING_SETUP_SUBMIT_ALL != 0
    }

    /// Vendor patch (charting-view §172.1) : whether `IORING_SETUP_CLAMP` is enabled.
    /// Available since 5.6. See [`Builder::setup_clamp`].
    pub fn is_setup_clamp(&self) -> bool {
        self.0.flags & sys::IORING_SETUP_CLAMP != 0
    }

    /// Vendor patch (charting-view §172.1b) : whether `IORING_SETUP_NO_MMAP` is enabled.
    /// Available since 6.5. See [`Builder::setup_no_mmap`].
    pub fn is_setup_no_mmap(&self) -> bool {
        self.0.flags & sys::IORING_SETUP_NO_MMAP != 0
    }

    /// Vendor patch (charting-view §172.1b) : whether `IORING_SETUP_NO_SQARRAY` is enabled.
    /// Available since 6.6. See [`Builder::setup_no_sqarray`].
    pub fn is_setup_no_sqarray(&self) -> bool {
        self.0.flags & sys::IORING_SETUP_NO_SQARRAY != 0
    }

    /// Vendor patch (charting-view §172.10.9.3) : whether
    /// `IORING_SETUP_REGISTERED_FD_ONLY` is enabled. Available since kernel 6.7.
    /// See [`Builder::setup_registered_fd_only`].
    pub fn is_setup_registered_fd_only(&self) -> bool {
        self.0.flags & sys::IORING_SETUP_REGISTERED_FD_ONLY != 0
    }

    /// If this flag is set, the SQ and CQ rings were mapped with a single `mmap(2)` call. This
    /// means that only two syscalls were used instead of three.
    pub fn is_feature_single_mmap(&self) -> bool {
        self.0.features & sys::IORING_FEAT_SINGLE_MMAP != 0
    }

    /// If this flag is set, io_uring supports never dropping completion events. If a completion
    /// event occurs and the CQ ring is full, the kernel stores the event internally until such a
    /// time that the CQ ring has room for more entries.
    pub fn is_feature_nodrop(&self) -> bool {
        self.0.features & sys::IORING_FEAT_NODROP != 0
    }

    /// If this flag is set, applications can be certain that any data for async offload has been
    /// consumed when the kernel has consumed the SQE.
    pub fn is_feature_submit_stable(&self) -> bool {
        self.0.features & sys::IORING_FEAT_SUBMIT_STABLE != 0
    }

    /// If this flag is set, applications can specify offset == -1 with [`Readv`](opcode::Readv),
    /// [`Writev`](opcode::Writev), [`ReadFixed`](opcode::ReadFixed),
    /// [`WriteFixed`](opcode::WriteFixed), [`Read`](opcode::Read) and [`Write`](opcode::Write),
    /// which behaves exactly like setting offset == -1 in `preadv2(2)` and `pwritev2(2)`: it’ll use
    /// (and update) the current file position.
    ///
    /// This obviously comes with the caveat that if the application has multiple reads or writes in flight,
    /// then the end result will not be as expected.
    /// This is similar to threads sharing a file descriptor and doing IO using the current file position.
    pub fn is_feature_rw_cur_pos(&self) -> bool {
        self.0.features & sys::IORING_FEAT_RW_CUR_POS != 0
    }

    /// If this flag is set, then io_uring guarantees that both sync and async execution of
    /// a request assumes the credentials of the task that called [`Submitter::enter`] to queue the requests.
    /// If this flag isn’t set, then requests are issued with the credentials of the task that originally registered the io_uring.
    /// If only one task is using a ring, then this flag doesn’t matter as the credentials will always be the same.
    ///
    /// Note that this is the default behavior, tasks can still register different personalities
    /// through [`Submitter::register_personality`].
    pub fn is_feature_cur_personality(&self) -> bool {
        self.0.features & sys::IORING_FEAT_CUR_PERSONALITY != 0
    }

    /// Whether async pollable I/O is fast.
    ///
    /// See [the commit message that introduced
    /// it](https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/commit/?id=d7718a9d25a61442da8ee8aeeff6a0097f0ccfd6)
    /// for more details.
    ///
    /// If this flag is set, then io_uring supports using an internal poll mechanism to drive
    /// data/space readiness. This means that requests that cannot read or write data to a file no
    /// longer need to be punted to an async thread for handling, instead they will begin operation
    /// when the file is ready. This is similar to doing poll + read/write in userspace, but
    /// eliminates the need to do so. If this flag is set, requests waiting on space/data consume a
    /// lot less resources doing so as they are not blocking a thread. Available since kernel 5.7.
    pub fn is_feature_fast_poll(&self) -> bool {
        self.0.features & sys::IORING_FEAT_FAST_POLL != 0
    }

    /// Whether poll events are stored using 32 bits instead of 16. This allows the user to use
    /// `EPOLLEXCLUSIVE`.
    ///
    /// If this flag is set, the IORING_OP_POLL_ADD command accepts the full 32-bit range of epoll
    /// based flags. Most notably EPOLLEXCLUSIVE which allows exclusive (waking single waiters)
    /// behavior. Available since kernel 5.9.
    pub fn is_feature_poll_32bits(&self) -> bool {
        self.0.features & sys::IORING_FEAT_POLL_32BITS != 0
    }

    /// If this flag is set, the IORING_SETUP_SQPOLL feature no longer requires the use of fixed
    /// files. Any normal file descriptor can be used for IO commands without needing registration.
    /// Available since kernel 5.11.
    pub fn is_feature_sqpoll_nonfixed(&self) -> bool {
        self.0.features & sys::IORING_FEAT_SQPOLL_NONFIXED != 0
    }

    /// If this flag is set, then the io_uring_enter(2) system call supports passing in an extended
    /// argument instead of just the sigset_t of earlier kernels. This extended argument is of type
    /// struct io_uring_getevents_arg and allows the caller to pass in both a sigset_t and a
    /// timeout argument for waiting on events. The struct layout is as follows:
    ///
    /// // struct io_uring_getevents_arg {
    /// //     __u64 sigmask;
    /// //     __u32 sigmask_sz;
    /// //     __u32 pad;
    /// //     __u64 ts;
    /// // };
    ///
    /// and a pointer to this struct must be passed in if IORING_ENTER_EXT_ARG is set in the flags
    /// for the enter system call. Available since kernel 5.11.
    pub fn is_feature_ext_arg(&self) -> bool {
        self.0.features & sys::IORING_FEAT_EXT_ARG != 0
    }

    /// If this flag is set, io_uring is using native workers for its async helpers. Previous
    /// kernels used kernel threads that assumed the identity of the original io_uring owning task,
    /// but later kernels will actively create what looks more like regular process threads
    /// instead. Available since kernel 5.12.
    pub fn is_feature_native_workers(&self) -> bool {
        self.0.features & sys::IORING_FEAT_NATIVE_WORKERS != 0
    }

    /// Whether the kernel supports tagging resources.
    ///
    /// If this flag is set, then io_uring supports a variety of features related to fixed files
    /// and buffers. In particular, it indicates that registered buffers can be updated in-place,
    /// whereas before the full set would have to be unregistered first. Available since kernel
    /// 5.13.
    pub fn is_feature_resource_tagging(&self) -> bool {
        self.0.features & sys::IORING_FEAT_RSRC_TAGS != 0
    }

    /// Whether the kernel supports `IOSQE_CQE_SKIP_SUCCESS`.
    ///
    /// This feature allows skipping the generation of a CQE if a SQE executes normally. Available
    /// since kernel 5.17.
    pub fn is_feature_skip_cqe_on_success(&self) -> bool {
        self.0.features & sys::IORING_FEAT_CQE_SKIP != 0
    }

    /// Whether the kernel supports deferred file assignment.
    ///
    /// If this flag is set, then io_uring supports sane assignment of files for SQEs that have
    /// dependencies. For example, if a chain of SQEs are submitted with IOSQE_IO_LINK, then
    /// kernels without this flag will prepare the file for each link upfront. If a previous link
    /// opens a file with a known index, eg if direct descriptors are used with open or accept,
    /// then file assignment needs to happen post execution of that SQE. If this flag is set, then
    /// the kernel will defer file assignment until execution of a given request is started.
    /// Available since kernel 5.17.
    pub fn is_feature_linked_file(&self) -> bool {
        self.0.features & sys::IORING_FEAT_LINKED_FILE != 0
    }

    /// Whether the kernel supports `IORING_RECVSEND_BUNDLE`.
    ///
    /// This feature allows sending and recieving multiple buffers as a single bundle. Available
    /// since kernel 6.10.
    pub fn is_feature_recvsend_bundle(&self) -> bool {
        self.0.features & sys::IORING_FEAT_RECVSEND_BUNDLE != 0
    }

    /// If this flag is set, applications can use the
    /// [`SubmitArgs::min_wait_usec`](types::SubmitArgs::min_wait_usec) method to specify a timeout
    /// after which the kernel will return as soon as a single completion is received instead of
    /// waiting for the minimum specified by the application. Available since kernel 6.12.
    pub fn is_feature_min_timeout(&self) -> bool {
        self.0.features & sys::IORING_FEAT_MIN_TIMEOUT != 0
    }

    /// Vendor patch (charting-view) : si ce flag est set, le shard thread peut passer
    /// `EnterFlags::NO_IOWAIT` a `io_uring_enter` pour ne pas etre compte comme "in iowait"
    /// dans les stats kernel (/proc/stat, cgroup). Utile pour les serveurs reseau
    /// latency-critical ou les stats iowait seraient trompeuses (le thread n'attend pas de
    /// disk I/O). Available since kernel 6.13.
    pub fn is_feature_no_iowait(&self) -> bool {
        self.0.features & sys::IORING_FEAT_NO_IOWAIT != 0
    }

    /// Vendor patch (charting-view): when this flag is set,
    /// `io_uring_register(2)` itself can be called with the
    /// `IORING_REGISTER_USE_REGISTERED_RING` flag to use the registered ring
    /// fd instead of the raw fd (eliminates `fdget`/`fdput`, ~10 ns per call).
    /// Complements `register_ring_fd()`.
    ///
    /// Use case: after `register_ring_fd()`, probe this feature. If true,
    /// every subsequent `io_uring_register` call can OR this flag to avoid
    /// fdget/fdput. Used by charting-transport/io/linux_uring/registers.rs
    /// via the `registered: bool` parameter.
    ///
    /// Available since kernel 6.7.
    pub fn is_feature_reg_reg_ring(&self) -> bool {
        self.0.features & sys::IORING_FEAT_REG_REG_RING != 0
    }

    /// The number of submission queue entries allocated.
    pub fn sq_entries(&self) -> u32 {
        self.0.sq_entries
    }

    /// The idle time of the SQ poll thread in milliseconds.
    pub fn sq_thread_idle(&self) -> u32 {
        self.0.sq_thread_idle
    }

    /// The number of completion queue entries allocated.
    pub fn cq_entries(&self) -> u32 {
        self.0.cq_entries
    }

    /// Vendor patch (charting-view §172.10.7) : raw `IORING_SETUP_*` flag
    /// bitmask passed to `io_uring_setup(2)`. Mirrors `io_uring_params.flags`.
    ///
    /// Used by `IORING_REGISTER_RESIZE_RINGS` (kernel 6.13+) which expects
    /// callers to re-supply the original setup flags via `io_uring_params`.
    /// Upstream only exposes per-flag predicates (`is_setup_*`) — none of
    /// them returns the raw bitmask, so this accessor is required by the
    /// resize_rings helper. Available since kernel 5.1 (initial release).
    pub fn flags(&self) -> u32 {
        self.0.flags
    }

    /// Vendor patch (charting-view §172.10.7) : raw `IORING_FEAT_*` bitmask
    /// reported by the kernel after ring construction. Mirrors
    /// `io_uring_params.features`.
    ///
    /// Sister of `flags()` — observability for the full feature bitmask
    /// without enumerating every `is_feature_*` predicate. Available since
    /// kernel 5.4 (`IORING_FEAT_*` introduced).
    pub fn features(&self) -> u32 {
        self.0.features
    }
}

impl std::fmt::Debug for Parameters {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Parameters")
            .field("is_setup_sqpoll", &self.is_setup_sqpoll())
            .field("is_setup_iopoll", &self.is_setup_iopoll())
            .field("is_setup_single_issuer", &self.is_setup_single_issuer())
            // Vendor patch (charting-view §172.1) : 7 setup-flag accessors below.
            .field("is_setup_coop_taskrun", &self.is_setup_coop_taskrun())
            .field("is_setup_taskrun_flag", &self.is_setup_taskrun_flag())
            .field("is_setup_defer_taskrun", &self.is_setup_defer_taskrun())
            .field("is_setup_submit_all", &self.is_setup_submit_all())
            .field("is_setup_clamp", &self.is_setup_clamp())
            .field("is_setup_no_mmap", &self.is_setup_no_mmap())
            .field("is_setup_no_sqarray", &self.is_setup_no_sqarray())
            .field(
                "is_setup_registered_fd_only",
                &self.is_setup_registered_fd_only(),
            )
            .field("is_feature_single_mmap", &self.is_feature_single_mmap())
            .field("is_feature_nodrop", &self.is_feature_nodrop())
            .field("is_feature_submit_stable", &self.is_feature_submit_stable())
            .field("is_feature_rw_cur_pos", &self.is_feature_rw_cur_pos())
            .field(
                "is_feature_cur_personality",
                &self.is_feature_cur_personality(),
            )
            .field("is_feature_poll_32bits", &self.is_feature_poll_32bits())
            .field("sq_entries", &self.0.sq_entries)
            .field("cq_entries", &self.0.cq_entries)
            .finish()
    }
}

impl<S: squeue::EntryMarker, C: cqueue::EntryMarker> AsRawFd for IoUring<S, C> {
    fn as_raw_fd(&self) -> RawFd {
        self.fd.as_raw_fd()
    }
}

#[cfg(feature = "io_safety")]
impl<S: squeue::EntryMarker, C: cqueue::EntryMarker> AsFd for IoUring<S, C> {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.fd.as_fd()
    }
}
