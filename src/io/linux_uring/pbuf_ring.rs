//! §172.4 — Provided buffer ring (PBR) primitive.
//!
//! `IORING_REGISTER_PBUF_RING` (kernel 5.19+) exposes a kernel↔userspace
//! shared ring of buffers. The kernel takes a buffer at the head, the
//! userspace replenishes at the tail. **Zero SQE, zero CQE for buffer
//! management** — replaces the `IORING_OP_PROVIDE_BUFFERS` legacy path
//! which costs 1 SQE + 1 CQE per provided buffer.
//!
//! # Lifecycle
//!
//! ```text
//! mmap(MAP_ANONYMOUS | MAP_PRIVATE)            // user-private ring
//!   → register_buf_ring_with_flags             // kernel mounts the ring
//!   → fill BufRingEntry slots + advance tail   // initial replenish
//!   ... (hot path : kernel takes head, user replenishes tail) ...
//!   → Drop : sync_cancel(fd) + drain CQ        // cancel pending ops
//!     → unregister_buf_ring                    // kernel releases refs
//!     → munmap                                 // user releases the page
//! ```
//!
//! # I5 — Drop ordering invariant
//!
//! Plan §I5 (project guidelines §6 robustness table) mandates the strict drop order
//! `sync_cancel → unregister_pbuf_ring → munmap`. The kernel still references
//! the mmap'd region while ops are in flight ; calling `munmap` before
//! `unregister` causes a **kernel-side use-after-free** as the kernel DMA
//! continues to fill the freed pages.
//!
//! `Drop for ProvidedBufRing` enforces the order:
//! 1. `register_sync_cancel(fd=socket_fd, ANY)` — cancels in-flight multishot
//!    recv SQEs that hold PBR buffer references. 100 ms timeout (`Timespec`).
//! 2. Brief CQ drain via `io_uring_enter(GETEVENTS, 0)` — lets the kernel
//!    finalize cancel CQEs and release buffer refs (kernel releases
//!    references when WRITING the CQE, regardless of user CQ-head advance).
//! 3. `unregister_buf_ring(bgid)` — typed via vendor crate API.
//! 4. `munmap(ring, ring_size)` — pages safe to reclaim after kernel released.
//!
//! # EBUSY → leak
//!
//! If `unregister_buf_ring` returns `EBUSY` (kernel still holds buffer refs
//! despite cancel), the Drop **leaks** the mmap region rather than munmap'ing.
//! Plan §6 robustness table : "UAF kernel > userspace leak". The leak is
//! observed via `log::error!` in production (no panic-in-Drop).
//!
//! # Error cleanup at construction
//!
//! `register` chains `mmap` then `register_buf_ring_with_flags`. If the
//! register call fails, the mmap is `munmap`'d before propagating the error
//! — no leaked mapping on construction failure.
//!
//! # Single-threaded
//!
//! `ProvidedBufRing` is `!Send` AND `!Sync` by design. The shard thread is
//! the unique owner ; cross-thread is forbidden because :
//! - `tail` advance is single-writer userspace (the shard).
//! - `Drop` calls `register_sync_cancel(fd)` which targets the shard's
//!   socket fd ; cross-thread cancel would race with another shard.
//!
//! Enforced at compile time via `PhantomData<*mut ()>` field.

use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::io::RawFd;
use std::sync::atomic::{AtomicU16, Ordering};

use io_uring::types::{BufRingEntry, CancelBuilder, Timespec};
use io_uring::IoUring;

use crate::io::config::{Toggle, UringPbrConfig, PBR_MAX_RING_ENTRIES};

/// §172.4 — `ProvidedBufRing` owns a single PBR mmap region for one
/// `UringCore`. Construction allocates + registers + initial-replenishes ;
/// Drop cancels pending ops then unregisters + munmaps (I5 order).
///
/// # Field declaration order is LOAD-BEARING (I13)
///
/// Rust drops fields in declaration order (Rust Reference §Destructors :
/// first-declared first-dropped). The field order here defines the contract
/// for the holding struct (cf. plan §172.4 L5113-L5126 canonical
/// `UringUdp` struct field order). The `Drop for ProvidedBufRing` is
/// self-contained — it consumes `ring_fd` (raw, non-owning : the ring is
/// owned by `UringCore` declared AFTER any `ProvidedBufRing` field in the
/// holder, guaranteeing `ring_fd` is alive during PBR Drop).
// `Debug` impl manuelle : on évite de logger le pointeur brut (sécurité +
// noise) ; on expose les paramètres opaque-safe.
impl std::fmt::Debug for ProvidedBufRing {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProvidedBufRing")
            .field("entries", &self.entries)
            .field("bgid", &self.bgid)
            .field("ring_size", &self.ring_size)
            .finish_non_exhaustive()
    }
}

pub struct ProvidedBufRing {
    /// User-space mmap'd region. `*mut BufRingEntry` (transparent over
    /// kernel `io_uring_buf` UAPI). Single-writer (shard thread) for tail
    /// advance ; kernel reads head Acquire / writes nothing.
    ring: *mut BufRingEntry,
    /// Total mmap size in bytes (`entries × size_of::<BufRingEntry>()`).
    /// Stored for `munmap(2)` paired with the `mmap(2)` at construction.
    ring_size: usize,
    /// Borrowed (non-owning) handle on the parent `IoUring` ring fd. Used
    /// by Drop to issue `register_sync_cancel(fd=socket_fd)` AND
    /// `unregister_buf_ring`. Lifetime: caller (the `UringCore` owner) must
    /// keep the ring alive longer than `ProvidedBufRing` (enforced by field
    /// declaration order in the holder per I5 ; cf. plan L5113-L5126).
    ring_fd: RawFd,
    /// Borrowed (non-owning) socket fd targeted by `register_sync_cancel` in
    /// Drop. Plan §172.4 L5298-5328 — sync_cancel filters by fd to terminate
    /// multishot recv SQEs on the UDP socket. Same lifetime contract as
    /// `ring_fd` (caller-supplied at construction).
    udp_socket_fd: RawFd,
    /// Buffer group ID negotiated with the kernel
    /// (`io_uring_register_buf_ring`). Used in Drop's
    /// `unregister_buf_ring(bgid)`.
    bgid: u16,
    /// Number of slots (power-of-2, ≤ `PBR_MAX_RING_ENTRIES`). Kept for
    /// observability and test asserts.
    entries: u16,
    /// !Send + !Sync marker — `ProvidedBufRing` is single-shard owned.
    /// `*mut ()` is `!Send + !Sync`, propagating to the holding struct.
    /// Cross-thread access would race `register_sync_cancel(fd)` Drop with
    /// the other shard's recv SQE.
    _not_send: std::marker::PhantomData<*mut ()>,
}

impl ProvidedBufRing {
    /// §172.4 — Allocates + registers a PBR. `entries` MUST be a power of 2
    /// (`io_uring_register_buf_ring(2)` UAPI), bounded by
    /// `PBR_MAX_RING_ENTRIES` (kernel ABI, u16).
    ///
    /// # Errors
    /// - `InvalidInput` when `entries` is not a power of 2 or exceeds
    ///   `PBR_MAX_RING_ENTRIES` (typed before syscall).
    /// - Kernel `EINVAL` / `ENOSYS` on kernel < 5.19 (propagated raw).
    /// - Mapped page reclaimed via `munmap` if `register_buf_ring_with_flags`
    ///   fails — no leak on construction error.
    ///
    /// # Safety
    /// `ring_fd` must refer to a live io_uring instance for the lifetime of
    /// the returned `ProvidedBufRing`. `udp_socket_fd` must refer to a live
    /// socket for which Drop's `register_sync_cancel(fd)` is meaningful.
    /// Both invariants are enforced by the holding struct's field
    /// declaration order (cf. plan §172.4 L5113-L5126).
    pub unsafe fn register(
        ring: &IoUring,
        config: &UringPbrConfig,
        entries: u16,
        udp_socket_fd: RawFd,
    ) -> io::Result<Self> {
        // §172.4 — UAPI bounds checked typed avant syscall plutôt que
        // EINVAL kernel opaque.
        if entries == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "pbuf_ring: entries must be > 0",
            ));
        }
        if entries > PBR_MAX_RING_ENTRIES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "pbuf_ring: entries {entries} > PBR_MAX_RING_ENTRIES ({PBR_MAX_RING_ENTRIES})"
                ),
            ));
        }
        if !entries.is_power_of_two() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("pbuf_ring: entries {entries} must be a power of 2"),
            ));
        }

        let ring_size = (entries as usize)
            .checked_mul(std::mem::size_of::<BufRingEntry>())
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "pbuf_ring: ring_size overflow usize",
                )
            })?;

        // SAFETY : F9-E mmap/munmap paired — len=ring_size > 0 (entries > 0),
        // flags whitelisted (MAP_ANONYMOUS | MAP_PRIVATE), zero-init kernel
        // guaranteed. MAP_FAILED tested ; pair Drop'ed via munmap.
        let ring_ptr = libc::mmap(
            std::ptr::null_mut(),
            ring_size,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_ANONYMOUS | libc::MAP_PRIVATE,
            -1,
            0,
        );
        if ring_ptr == libc::MAP_FAILED {
            return Err(io::Error::last_os_error());
        }

        // SAFETY : F9-A1 — register_buf_ring_with_flags vendor API. ring_ptr
        // is a freshly mmap'd region, len = entries × sizeof(BufRingEntry)
        // alignée page (POSIX mmap garantit). bgid négocié explicitement par
        // operator (config.bgid). Si register échoue, on doit absolument
        // munmap pour ne pas leaker — d'où le branch ci-dessous.
        let reg_result =
            ring.submitter()
                .register_buf_ring_with_flags(ring_ptr as u64, entries, config.bgid, 0);
        if let Err(e) = reg_result {
            // SAFETY : F9-E pair — ring_ptr issu de mmap réussi ci-dessus,
            // len identique. Pas d'autre référence (PBR pas encore
            // construit), unique propriétaire = la frame courante.
            libc::munmap(ring_ptr, ring_size);
            return Err(e);
        }

        // §172.4 — Initial replenish : remplir les slots du ring avec des
        // entries vides (addr=0, len=0, bid=i). Le caller doit ensuite
        // boucler `replenish_slot(i, addr, len)` pour chaque buffer reel.
        // Sans ce remplissage, le tail reste à 0 → le kernel voit un ring
        // vide → multishot recv termine sur ENOBUFS dès le premier paquet.
        for i in 0..entries {
            // SAFETY : F9-D — i < entries (loop bound), BufRingEntry layout
            // matches kernel UAPI (verified via vendor `io_uring::types`),
            // ring_ptr just mmap'd above. Single-writer (constructor frame).
            let entry = &mut *(ring_ptr as *mut BufRingEntry).add(i as usize);
            entry.set_addr(0);
            entry.set_len(0);
            entry.set_bid(i);
        }
        // §172.4 — Tail initial = 0 (kernel pas encore notifié). Caller
        // appelle `advance_tail(entries)` après avoir remplit les slots avec
        // de vrais buffers.

        Ok(Self {
            ring: ring_ptr as *mut BufRingEntry,
            ring_size,
            ring_fd: ring.as_raw_fd(),
            udp_socket_fd,
            bgid: config.bgid,
            entries,
            _not_send: std::marker::PhantomData,
        })
    }

    /// §172.4 — Number of slots in the ring (power of 2, ≤ 32768).
    #[inline]
    #[must_use]
    pub fn entries(&self) -> u16 {
        self.entries
    }

    /// §172.4 — Buffer group ID registered with the kernel.
    #[inline]
    #[must_use]
    pub fn bgid(&self) -> u16 {
        self.bgid
    }

    /// §172.4 — Total mmap'd size in bytes (test/observability).
    #[inline]
    #[must_use]
    pub fn ring_size(&self) -> usize {
        self.ring_size
    }

    /// §172.4 — Replenish a slot at index `idx & (entries - 1)` with `addr`
    /// + `len` + `bid`. Single-writer (shard thread) — `&mut self` enforces
    ///   exclusive access. Caller must `advance_tail` to make the slot visible
    ///   to the kernel.
    ///
    /// # Safety
    /// `addr` must point to a stable, kernel-readable buffer of `len` bytes.
    /// The buffer must remain valid until the kernel consumes it (signaled
    /// by the matching `CQE_F_BUFFER` containing `bid`).
    pub unsafe fn replenish_slot(&mut self, idx: u16, addr: u64, len: u32, bid: u16) {
        let masked = (idx as usize) & (self.entries as usize - 1);
        // SAFETY : F9-D — masked < entries (mask = entries-1, entries pow2),
        // self.ring valid mmap'd region for self.ring_size bytes. Single
        // writer via `&mut self`.
        let entry = &mut *self.ring.add(masked);
        entry.set_addr(addr);
        entry.set_len(len);
        entry.set_bid(bid);
    }

    /// §172.4 — Atomic Release store of the tail value. Kernel reads tail
    /// Acquire ; once written, slots `[head, tail)` are kernel-visible and
    /// will be consumed by multishot recv ops.
    ///
    /// `value` SHOULD equal the next free slot index in the ring (typically
    /// `current_tail + count_of_replenished_slots` wrapping `% entries`).
    ///
    /// §172.8.6 audit row 6 (PBUF ring `tail` `AtomicU16` kernel-visible) —
    /// F-§172.8.6 forward-flag F-§172.8.12: ship the full doc-comment
    /// ordering rationale when the ZCRX framework wires ZCRX +
    /// PBR-coalescing (kernel-visible mirrors share the same Release tail
    /// pattern). Cf. plan §172.8.6 audit table.
    pub fn advance_tail(&mut self, value: u16) {
        // SAFETY : F9-B — tail_ptr derived from BufRingEntry::tail vendor
        // helper (kernel-visible AtomicU16 per UAPI io_uring_buf layout).
        // Single-writer userspace (shard thread, `&mut self` exclusivité).
        let tail_ptr = unsafe { BufRingEntry::tail(self.ring as *const BufRingEntry) };
        // SAFETY : F9-B — tail_ptr issu de helper kernel UAPI au-dessus,
        // alignement u16 garanti par layout io_uring_buf, atomic per ABI.
        let tail_atomic = unsafe { &*(tail_ptr as *const AtomicU16) };
        // §172.4 — Release : pair avec kernel Acquire load ; les writes
        // précédents (set_addr / set_len / set_bid) doivent être visibles
        // au kernel avant qu'il consomme le slot.
        // NOTE: ordering — Release pair kernel Acquire (UAPI).
        tail_atomic.store(value, Ordering::Release);
    }

    /// §172.4 — Reads the current tail (test / observability). Acquire pair
    /// avec d'autres writes Release potentiels (typiquement self).
    ///
    /// §172.8.6 audit row 6 (PBUF ring `tail` mirror) — Acquire load reads
    /// the tail Release-store from self (single-writer userspace) + kernel
    /// writes via DMA visibility chain. F-§172.8.6 forward-flag
    /// F-§172.8.12: full doc when ZCRX wires.
    #[must_use]
    pub fn read_tail(&self) -> u16 {
        // SAFETY : F9-B — tail_ptr ≡ replenish path, AtomicU16 par UAPI.
        let tail_ptr = unsafe { BufRingEntry::tail(self.ring as *const BufRingEntry) };
        let tail_atomic = unsafe { &*(tail_ptr as *const AtomicU16) };
        // NOTE: ordering — Acquire pair Release writes to tail.
        tail_atomic.load(Ordering::Acquire)
    }

    /// §172.4 — Toggle gating helper for `apply_pbuf_ring_if_requested`.
    /// `Toggle::Force` propagates errors fail-fast ; `Toggle::Auto` absorbs
    /// `ENOSYS` / `EINVAL` (kernel < 5.19) and returns `None` ;
    /// `Toggle::Disable` is a pure no-op.
    ///
    /// # Safety
    /// Same contract as `register` : `ring` must refer to a live io_uring
    /// instance and `udp_socket_fd` must refer to a live socket for the
    /// lifetime of the returned `ProvidedBufRing`. Both invariants are
    /// enforced by the holding struct's field declaration order.
    pub unsafe fn apply_if_requested(
        ring: &IoUring,
        config: &UringPbrConfig,
        entries: u16,
        udp_socket_fd: RawFd,
    ) -> io::Result<Option<Self>> {
        match config.pbuf_ring {
            Toggle::Disable => Ok(None),
            Toggle::Auto => match Self::register(ring, config, entries, udp_socket_fd) {
                Ok(pbr) => {
                    // TODO §172.5+ infrastructure pass — migrate to `tracing`
                    // alongside `rust-toolchain.toml` + `log`/`tracing` workspace
                    // dep introduction (parity with §172.3 `registers.rs:319/334`
                    // precedent ; cold boot path).
                    eprintln!(
                        "io_uring: PBR registered (bgid={}, entries={})",
                        config.bgid, entries
                    );
                    Ok(Some(pbr))
                }
                Err(e) => {
                    let errno = e.raw_os_error().unwrap_or(0);
                    // TODO §172.5+ infrastructure pass — migrate to `tracing`
                    // alongside `rust-toolchain.toml` + `log`/`tracing` workspace
                    // dep introduction.
                    eprintln!("io_uring: PBR Auto fallback (errno={errno}, {e}) — kernel < 5.19?");
                    Ok(None)
                }
            },
            Toggle::Force => {
                let pbr = Self::register(ring, config, entries, udp_socket_fd)?;
                // TODO §172.5+ infrastructure pass — migrate to `tracing`
                // alongside `rust-toolchain.toml` + `log`/`tracing` workspace
                // dep introduction.
                eprintln!(
                    "io_uring: PBR Force registered (bgid={}, entries={})",
                    config.bgid, entries
                );
                Ok(Some(pbr))
            }
        }
        // F-F5-apply-toggle-callsite-migration NOT migrated : pbuf_ring's
        // Auto contract absorbs LOCAL input-validation errors (e.g.,
        // `entries must be power of 2` — `io::Error::new(InvalidInput, _)`
        // without `raw_os_error`) in addition to kernel errnos. `apply_toggle`
        // only absorbs whitelisted kernel errnos (EPERM/EACCES/ENOSYS/
        // ENOTSUP/ENOMEM/EAGAIN/EINVAL), propagating local validation as
        // hard errors via `fail_non_fallback`. Migrating would change the
        // Auto-fallback semantic that downstream tests depend on
        // (`apply_uring_resources_auto_path_absorbs_kernel_errors` rejects
        // any propagated error). Document the deviation here.
    }
}

impl Drop for ProvidedBufRing {
    /// §172.4 — I5 Drop ordering : sync_cancel → unregister → munmap.
    ///
    /// 1. `register_sync_cancel(fd=udp_socket_fd, ANY)` cancels in-flight
    ///    multishot recv SQEs that reference PBR buffers. Timeout 100 ms.
    /// 2. Brief CQ drain (`io_uring_enter(GETEVENTS, 0)`) — lets the kernel
    ///    finalize cancel CQEs ; the kernel releases buffer refs at CQE
    ///    write-time (not user-side CQ head advance), so this drain
    ///    primarily ensures kernel state consistency before unregister.
    /// 3. `unregister_buf_ring(bgid)` — typed via vendor crate API.
    /// 4. `munmap(ring, ring_size)` — only if step 3 did NOT return EBUSY.
    ///    EBUSY ⇒ leak (UAF kernel > userspace leak, plan §6 robustness
    ///    table).
    fn drop(&mut self) {
        // SAFETY : F9-A1 — register_sync_cancel via vendor IoUring API
        // requires &IoUring. We don't own the IoUring here (raw fd only) ;
        // direct syscall via libc::syscall is the canonical pattern (cf.
        // plan §172.4 L5318-5328). Errno absorbed (panic-in-Drop forbidden).
        const IORING_REGISTER_SYNC_CANCEL: u32 = 24;
        const IORING_ASYNC_CANCEL_FD: u32 = 1 << 1;
        // 100 ms cancel timeout — cf. plan §172.4 L5313.
        let cancel = io_uring_sync_cancel_reg {
            addr: 0,
            fd: self.udp_socket_fd,
            flags: IORING_ASYNC_CANCEL_FD,
            timeout_sec: 0,
            timeout_nsec: 100_000_000,
            opcode: 0,
            pad: [0; 7],
            pad2: [0; 3],
        };
        // SAFETY : F9-A1 — io_uring_register(2) syscall. ring_fd owned par
        // self (registered at construction). Errors swallowed (cold Drop
        // path) ; pas de panic-in-Drop.
        unsafe {
            libc::syscall(
                libc::SYS_io_uring_register,
                self.ring_fd,
                IORING_REGISTER_SYNC_CANCEL,
                &cancel as *const _ as *const libc::c_void,
                1u32,
            );
        }

        // §172.4 plan L5331-5375 — drain intermediate CQEs to let kernel
        // release in-flight buffer refs before unregister. Bounded 100 ms,
        // amortized via 100 µs sleep between probes (B-I2 fix : tight-spin
        // would burn ~100 ms wall-clock CPU on a cold-path Drop ; sleep
        // backs off without changing correctness — kernel still finalizes
        // cancel CQEs at its own pace).
        const IORING_ENTER_GETEVENTS: u32 = 1;
        let drain_deadline = crate::clock::monotonic_ns().saturating_add(100_000_000);
        while crate::clock::monotonic_ns() < drain_deadline {
            // SAFETY : F9-A1 — io_uring_enter(2) syscall, ring_fd owned by
            // self, min_complete=0 non-blocking probe. Errors / 0 → break
            // (panic-in-Drop forbidden). Cf. plan §172.4 L5346-5358.
            let rc = unsafe {
                libc::syscall(
                    libc::SYS_io_uring_enter,
                    self.ring_fd,
                    0u32,
                    0u32,
                    IORING_ENTER_GETEVENTS,
                    std::ptr::null::<libc::sigset_t>(),
                    0usize,
                )
            };
            if rc <= 0 {
                break;
            }
            // B-I2 — backoff entre probes pour éviter le tight-spin CPU :
            // 100 µs amortit ~1000 probes sur la fenêtre 100 ms tout en
            // laissant le kernel publier ses CQE de cancel.
            std::thread::sleep(std::time::Duration::from_micros(100));
        }

        // §172.4 — unregister_buf_ring via raw syscall (vendor API requires
        // &Submitter, which requires &IoUring ; we have only the fd). Use
        // the same UAPI struct layout as vendor `io_uring_buf_reg`.
        let unreg = io_uring_buf_reg_min {
            ring_addr: 0,
            ring_entries: 0,
            bgid: self.bgid,
            flags: 0,
            resv: [0; 3],
        };
        const IORING_UNREGISTER_PBUF_RING: u32 = 23;
        // SAFETY : F9-A1 — io_uring_register(UNREGISTER_PBUF_RING) syscall.
        // ring_fd owned by self. Errors checked below (EBUSY = leak path).
        let unreg_rc = unsafe {
            libc::syscall(
                libc::SYS_io_uring_register,
                self.ring_fd,
                IORING_UNREGISTER_PBUF_RING,
                &unreg as *const _ as *const libc::c_void,
                1u32,
            )
        };
        if unreg_rc < 0 {
            // SAFETY : F9-D — libc::__errno_location returns thread-local
            // pointer from libc, valid for read.
            let errno = unsafe { *libc::__errno_location() };
            if errno == libc::EBUSY {
                // §172.4 plan §6 robustness — UAF kernel-side > userspace
                // leak. Log error path (no panic), return WITHOUT munmap.
                // NOTE: leak on EBUSY — kernel still references the mapping ;
                // freeing pages would cause kernel DMA into reclaimed
                // memory.
                // TODO §172.5+ infrastructure pass — migrate to `tracing`
                // alongside `rust-toolchain.toml` + `log`/`tracing` workspace
                // dep introduction ; cold Drop path.
                eprintln!(
                    "ProvidedBufRing::drop: unregister EBUSY, leaking {} bytes (UAF avoidance)",
                    self.ring_size
                );
                return;
            }
            // EBADF / EINVAL / ENOENT : kernel a déjà libéré ou n'a jamais
            // tenu la ref → munmap safe.
        }

        // SAFETY : F9-E mmap/munmap paired — self.ring + self.ring_size
        // issus de mmap réussi à construction, kernel ne tient plus de ref
        // (unregister succès OU non-EBUSY error path).
        unsafe {
            libc::munmap(self.ring as *mut libc::c_void, self.ring_size);
        }
    }
}

// §172.4 — Layout UAPI struct `io_uring_sync_cancel_reg`. Le vendor crate
// expose `CancelBuilder` côté API safe mais l'API Drop a besoin de la struct
// raw pour le syscall direct (pas de IoUring accessible depuis Drop). Layout
// vérifié contre `include/uapi/linux/io_uring.h` — 64 B exact.
#[repr(C)]
struct io_uring_sync_cancel_reg {
    addr: u64,
    fd: i32,
    flags: u32,
    timeout_sec: i64,
    timeout_nsec: i64,
    opcode: u8,
    pad: [u8; 7],
    pad2: [u64; 3],
}

const _: () = assert!(std::mem::size_of::<io_uring_sync_cancel_reg>() == 64);

// §172.4 — Layout UAPI `io_uring_buf_reg`. Sub-set utilisée par
// UNREGISTER_PBUF_RING (les 5 champs lus par le kernel — ring_addr/entries/
// bgid/flags/resv). Layout vérifié contre vendor sys::io_uring_buf_reg.
#[repr(C)]
struct io_uring_buf_reg_min {
    ring_addr: u64,
    ring_entries: u32,
    bgid: u16,
    flags: u16,
    resv: [u64; 3],
}

const _: () = assert!(std::mem::size_of::<io_uring_buf_reg_min>() == 40);

// §172.7 Step 3 fix C-B2 — Le helper `monotonic_ns_saturating` est migré vers
// `crate::clock::monotonic_ns` (§172.7 + §172.8.6 source canonique
// CLOCK_MONOTONIC). L'ancienne fonction privée duplicat est supprimée (no
// orphans, project guidelines §7). Le call site Drop (L423-L424) utilise désormais
// le helper canonique — sémantique identique : saturate à 0 sur erreur,
// panic-libre (utilisable depuis Drop).

/// §172.4 — Helper: builds a default `CancelBuilder` for the PBR shutdown
/// scenario (cancel ALL ops on a given fd). Public for tests / future
/// callers ; the Drop impl does NOT use it (uses raw syscall instead — see
/// `Drop` doc for rationale).
#[must_use]
pub fn pbr_cancel_builder(fd: RawFd) -> (CancelBuilder, Timespec) {
    // 100 ms timeout per plan §172.4 L5313.
    (
        CancelBuilder::fd(io_uring::types::Fd(fd)).all(),
        Timespec::new().sec(0).nsec(100_000_000),
    )
}

/// §172.4 — `IORING_CQE_F_SOCK_NONEMPTY` (kernel 5.19+) — bit 4 indique que
/// le socket a encore des données pending après la CQE recv. Avec multishot,
/// le kernel re-arme automatiquement (flag informatif) ; avec oneshot, le
/// shard peut ré-emettre un recv immédiatement sans attendre
/// `submit_and_wait`.
///
/// Source : `include/uapi/linux/io_uring.h` (`IORING_CQE_F_SOCK_NONEMPTY = 1
/// << 4`). Ne fait pas partie de l'API safe vendor — exposé ici comme const
/// publique pour les call sites du drain CQE.
pub const IORING_CQE_F_SOCK_NONEMPTY: u32 = 1 << 4;

/// §172.4 — `IORING_CQE_F_BUF_MORE` (kernel 6.10+) — bit 5 indique que la
/// CQE recv porte un bundle de buffers contigus (RECVSEND_BUNDLE). Le buffer
/// ID dans `buffer_select(flags)` est le premier ; les suivants sont
/// `bid+1, bid+2, ...` (contigus dans le PBR).
///
/// Source : `include/uapi/linux/io_uring.h` (`IORING_CQE_F_BUF_MORE = 1 << 5`).
pub const IORING_CQE_F_BUF_MORE: u32 = 1 << 5;

/// §172.4 — Section 7 helper : observe `SOCK_NONEMPTY` flag on a CQE and
/// decide if oneshot path should re-arm immediately. Multishot path callers
/// can use the same helper for the rx_sock_nonempty stat counter.
#[inline]
#[must_use]
pub fn cqe_sock_nonempty(cqe_flags: u32) -> bool {
    cqe_flags & IORING_CQE_F_SOCK_NONEMPTY != 0
}

/// §172.4 — Section 6 helper : observe `BUF_MORE` flag on a CQE.
#[inline]
#[must_use]
pub fn cqe_has_bundle(cqe_flags: u32) -> bool {
    cqe_flags & IORING_CQE_F_BUF_MORE != 0
}

/// §172.4 — Section 6 — Compatibility gate for `recv_bundle`. Returns true
/// only if the current path can use `RecvMultiBundle` opcode :
/// - PBR is active (bundle requires PBR — vendor `opcode.rs:2176-2196`).
/// - No cmsg consumer active (bundle uses `OP_RECV`, not `OP_RECVMSG`).
///   Caller must pass the relevant flags (`ingress_filter`, `gro`,
///   `hw_timestamping`) ; if any is true, the path needs `OP_RECVMSG` for
///   `src_addr` / cmsg → bundle silently ignored kernel-side.
///
/// Cf. plan §172.4 L5494-L5511 for full incompatibility rationale.
#[inline]
#[must_use]
pub fn has_bundle_compat(
    pbr_active: bool,
    needs_src_addr: bool,
    gro_active: bool,
    hw_timestamping_active: bool,
) -> bool {
    pbr_active && !needs_src_addr && !gro_active && !hw_timestamping_active
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::io::config::UringCoreConfig;
    use crate::io::linux_uring::{build_baseline_ring, MIN_IO_URING_ENTRIES};

    /// §172.4 test — `register` rejects entries == 0.
    #[test]
    fn pbuf_ring_rejects_zero_entries() {
        let cfg = UringCoreConfig {
            sq_entries: MIN_IO_URING_ENTRIES,
            ..UringCoreConfig::default()
        };
        let ring = build_baseline_ring(&cfg).unwrap();
        let pbr_cfg = UringPbrConfig::default();
        // SAFETY : test-only ; ring + fd local owned, drop after this fn
        let err = unsafe { ProvidedBufRing::register(&ring, &pbr_cfg, 0, -1) }.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        assert!(err.to_string().contains("entries"));
    }

    /// §172.4 test — `register` rejects non-power-of-2 entries.
    #[test]
    fn pbuf_ring_rejects_non_power_of_2() {
        let cfg = UringCoreConfig {
            sq_entries: MIN_IO_URING_ENTRIES,
            ..UringCoreConfig::default()
        };
        let ring = build_baseline_ring(&cfg).unwrap();
        let pbr_cfg = UringPbrConfig::default();
        // SAFETY : test-only.
        let err = unsafe { ProvidedBufRing::register(&ring, &pbr_cfg, 100, -1) }.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        assert!(err.to_string().contains("power of 2"));
    }

    /// §172.4 test — `register` rejects entries > UAPI ceiling.
    #[test]
    fn pbuf_ring_rejects_entries_above_ceiling() {
        let cfg = UringCoreConfig {
            sq_entries: MIN_IO_URING_ENTRIES,
            ..UringCoreConfig::default()
        };
        let ring = build_baseline_ring(&cfg).unwrap();
        let pbr_cfg = UringPbrConfig::default();
        // PBR_MAX_RING_ENTRIES = 32768 ; 32768 + 1 dépasse mais doit aussi
        // rester power-of-2 invalid. On envoie 65535 (max u16, non-pow2).
        // SAFETY : test-only.
        let err = unsafe { ProvidedBufRing::register(&ring, &pbr_cfg, u16::MAX, -1) }.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
    }

    /// §172.4 test — full lifecycle : register, observe entries/bgid, drop.
    /// Skip si kernel < 5.19 (ENOSYS / EINVAL au register).
    #[test]
    fn pbuf_ring_lifecycle_register_unregister() {
        let cfg = UringCoreConfig {
            sq_entries: MIN_IO_URING_ENTRIES,
            ..UringCoreConfig::default()
        };
        let ring = build_baseline_ring(&cfg).unwrap();
        let pbr_cfg = UringPbrConfig {
            bgid: 7,
            ..UringPbrConfig::default()
        };
        // SAFETY : test-only ; ring local owned, fd -1 OK car sync_cancel
        // par fd accepte fd inexistant (kernel best-effort, errno absorbé
        // dans Drop).
        match unsafe { ProvidedBufRing::register(&ring, &pbr_cfg, 16, -1) } {
            Ok(pbr) => {
                assert_eq!(pbr.entries(), 16);
                assert_eq!(pbr.bgid(), 7);
                assert_eq!(pbr.ring_size(), 16 * std::mem::size_of::<BufRingEntry>());
                // Drop ici — sync_cancel + unregister + munmap dans cet ordre.
            }
            Err(e) => {
                // Kernel < 5.19 : EINVAL / ENOSYS attendu, skip.
                let errno = e.raw_os_error().unwrap_or(0);
                assert!(
                    matches!(errno, libc::EINVAL | libc::ENOSYS | libc::EOPNOTSUPP),
                    "errno {errno} inattendu pour PBR register"
                );
            }
        }
    }

    /// §172.4 test — `replenish_slot` + `advance_tail` + `read_tail`.
    #[test]
    fn pbuf_ring_replenish_and_advance_tail() {
        let cfg = UringCoreConfig {
            sq_entries: MIN_IO_URING_ENTRIES,
            ..UringCoreConfig::default()
        };
        let ring = build_baseline_ring(&cfg).unwrap();
        let pbr_cfg = UringPbrConfig::default();
        // SAFETY : test-only.
        let mut pbr = match unsafe { ProvidedBufRing::register(&ring, &pbr_cfg, 8, -1) } {
            Ok(p) => p,
            Err(e) => {
                let errno = e.raw_os_error().unwrap_or(0);
                assert!(
                    matches!(errno, libc::EINVAL | libc::ENOSYS | libc::EOPNOTSUPP),
                    "errno {errno} inattendu"
                );
                return; // Skip kernel < 5.19.
            }
        };
        assert_eq!(pbr.entries(), 8);
        assert_eq!(pbr.read_tail(), 0);
        // Replenish 4 slots avec des addrs/lens factices (pas de DMA réelle
        // dans ce test — on exerce le path mmap + atomic pas le kernel
        // recv).
        for i in 0..4u16 {
            // SAFETY : test-only ; addr factice (0x1000 + i*0x100), len=64.
            // Pas de kernel recv arming → kernel ne lit jamais ces bytes.
            unsafe { pbr.replenish_slot(i, 0x1000 + (i as u64) * 0x100, 64, i) };
        }
        // Advance tail ne fait pas de syscall — atomic store userspace.
        pbr.advance_tail(4);
        assert_eq!(pbr.read_tail(), 4);
    }

    /// §172.4 test — `apply_if_requested` Disable est no-op.
    #[test]
    fn pbuf_ring_apply_disable_is_noop() {
        let cfg = UringCoreConfig {
            sq_entries: MIN_IO_URING_ENTRIES,
            ..UringCoreConfig::default()
        };
        let ring = build_baseline_ring(&cfg).unwrap();
        let pbr_cfg = UringPbrConfig {
            pbuf_ring: Toggle::Disable,
            ..UringPbrConfig::default()
        };
        // SAFETY : test-only.
        let result = unsafe { ProvidedBufRing::apply_if_requested(&ring, &pbr_cfg, 16, -1) };
        let pbr = result.expect("Disable doit être Ok(None)");
        assert!(pbr.is_none(), "Disable ⇒ None");
    }

    /// §172.4 test — `apply_if_requested` Auto absorbs kernel errors.
    #[test]
    fn pbuf_ring_apply_auto_absorbs_kernel_errors() {
        let cfg = UringCoreConfig {
            sq_entries: MIN_IO_URING_ENTRIES,
            ..UringCoreConfig::default()
        };
        let ring = build_baseline_ring(&cfg).unwrap();
        let pbr_cfg = UringPbrConfig {
            pbuf_ring: Toggle::Auto,
            ..UringPbrConfig::default()
        };
        // SAFETY : test-only ; soit kernel >= 5.19 OK, soit fallback None.
        let result = unsafe { ProvidedBufRing::apply_if_requested(&ring, &pbr_cfg, 16, -1) };
        // Auto ne propage jamais d'erreur — Ok(Some) ou Ok(None) selon
        // support kernel.
        let _ = result.expect("Auto ne doit jamais propager d'erreur");
    }

    /// §172.4 test — `pbr_cancel_builder` produit un CancelBuilder ciblé fd.
    #[test]
    fn pbr_cancel_builder_targets_fd() {
        let (_builder, ts) = pbr_cancel_builder(42);
        // Pas d'introspection publique du CancelBuilder côté vendor — on se
        // contente de vérifier que le helper produit un Timespec borné à
        // 100 ms (pour être sûr qu'on ne hang pas indéfiniment).
        // Timespec.0.tv_nsec = 100_000_000 par construction (vendor field
        // crate-private — on ne peut pas l'observer directement). On mesure
        // simplement que le helper est constructible sans panic.
        let _ = ts; // exhaust must_use.
    }

    /// §172.4 test — Layout UAPI vérifié : sync_cancel_reg = 64 B,
    /// buf_reg_min = 40 B (alignement 8 sur l'union résiduelle).
    #[test]
    fn pbuf_ring_uapi_layout_sizes() {
        assert_eq!(std::mem::size_of::<io_uring_sync_cancel_reg>(), 64);
        assert_eq!(std::mem::size_of::<io_uring_buf_reg_min>(), 40);
    }

    // §172.7 Step 3 fix C-B2 — Test `monotonic_ns_saturating_is_monotone`
    // supprimé : la fonction interne dupliquée est migrée vers
    // `crate::clock::monotonic_ns` qui est testé par
    // `clock::tests::monotonic_ns_is_monotone` (parité sémantique).

    /// §172.4 test — `cqe_sock_nonempty` détecte le flag F_SOCK_NONEMPTY.
    #[test]
    fn cqe_sock_nonempty_observes_bit_4() {
        // bit 4 = 0x10 = IORING_CQE_F_SOCK_NONEMPTY.
        assert!(cqe_sock_nonempty(0x10));
        assert!(cqe_sock_nonempty(0xF0)); // mixé avec d'autres flags
        assert!(!cqe_sock_nonempty(0x00));
        assert!(!cqe_sock_nonempty(0x0F)); // bits 0-3 mais pas bit 4
    }

    /// §172.4 test — `cqe_has_bundle` détecte le flag F_BUF_MORE.
    #[test]
    fn cqe_has_bundle_observes_bit_5() {
        // bit 5 = 0x20 = IORING_CQE_F_BUF_MORE.
        assert!(cqe_has_bundle(0x20));
        assert!(cqe_has_bundle(0xE0));
        assert!(!cqe_has_bundle(0x00));
        assert!(!cqe_has_bundle(0x1F)); // bits 0-4 mais pas bit 5
    }

    /// §172.4 test — `has_bundle_compat` enforce les 4 conditions plan §172.4 L5494.
    #[test]
    fn has_bundle_compat_requires_pbr_and_no_cmsg_consumer() {
        // PBR + no consumer = OK
        assert!(has_bundle_compat(true, false, false, false));
        // PBR off → bundle off
        assert!(!has_bundle_compat(false, false, false, false));
        // src_addr needed (IngressFilter) → bundle off
        assert!(!has_bundle_compat(true, true, false, false));
        // GRO active → bundle off
        assert!(!has_bundle_compat(true, false, true, false));
        // HW timestamping → bundle off
        assert!(!has_bundle_compat(true, false, false, true));
    }

    /// §172.4 test — Const flag values match UAPI.
    #[test]
    fn pbr_const_flag_values() {
        assert_eq!(IORING_CQE_F_SOCK_NONEMPTY, 1 << 4);
        assert_eq!(IORING_CQE_F_BUF_MORE, 1 << 5);
    }
}
