//! §172.12.5 — `TCP_ZEROCOPY_RECEIVE` getsockopt software-fallback path.
//!
//! Zero-copy TCP receive WITHOUT io_uring `OP_RECV_ZC` / HPS NIC : the kernel
//! `getsockopt(TCP_ZEROCOPY_RECEIVE)` (kernel 4.18+, ANY NIC) maps received
//! full pages into a caller-provided mmap region, so the application reads the
//! payload with zero kernel→user copy. Slower than the io_uring ZCRX hardware
//! path (one syscall per read, no batching) but ~3× faster than classic
//! `recvmsg` and available on every modern production kernel.
//!
//! # Scope (§172.12.5)
//! This module ships the FFI struct + the `TcpZcRecvFallback` wrapper. The
//! production caller — the TCP read loop that owns the socket — is the §176 TCP
//! handler (`F-§172.12.5-tcp-accept-loop-wire`). The wrapper is selected over
//! the io_uring path by the `TcpZcrxConfig.zerocopy_fallback` toggle (Auto when
//! the io_uring ZCRX path is unavailable : kernel < 6.18 — `has_zcrx` needs
//! CQE_MIXED per §172.12.5 chunk H — / non-HPS NIC).
//!
//! # SOTA refinement over the plan body
//! `recv` returns the kernel's `recv_skip_hint` (the unaligned leading bytes
//! the kernel could NOT page-map — the caller drains them via a regular
//! `recv()` before the next zero-copy call). The plan-body sketch ignored it,
//! which silently dropped the unaligned remainder. The `copybuf` remainder-copy
//! optimization (kernel 5.4+, one fewer syscall) is forward-flagged to the §176
//! read loop (`F-§172.12.5-zerocopy-fallback-copybuf`) — the struct carries the
//! ABI fields but `recv` leaves `copybuf_*` zero today.
//!
//! # §172 Linux-only
//! Inherits the `#[cfg(target_os = "linux")]` gate on the parent `linux_uring`
//! module (`io/mod.rs`). `getsockopt(TCP_ZEROCOPY_RECEIVE)` is Linux UAPI.

use crate::io::stats::IoStats;
use core::sync::atomic::Ordering;
use std::os::fd::RawFd;

/// Kernel `TCP_ZEROCOPY_RECEIVE` socket option (linux/tcp.h). NOT exposed by
/// libc 0.2.x — declared locally (sister-shape with the `OP_TYPE_*` /
/// `SO_TIMESTAMPING_*` local UAPI constants in `udp.rs`). Used with
/// `getsockopt` at level `IPPROTO_TCP`.
pub const TCP_ZEROCOPY_RECEIVE: libc::c_int = 35;

/// Kernel UAPI `struct tcp_zerocopy_receive` (linux/tcp.h). NOT exposed by libc
/// 0.2.x — declared locally. Layout verified field-by-field against
/// `include/uapi/linux/tcp.h` (`bindgen_test_layout`-style asserts in the test
/// module below). `#[repr(C)]` to match the kernel ABI exactly.
///
/// Field availability by kernel : `address` / `length` / `recv_skip_hint`
/// (4.18+) ; `inq` / `err` / `copybuf_address` / `copybuf_len` / `flags`
/// (5.4+) ; `msg_control` / `msg_controllen` / `msg_flags` (5.13+) ;
/// `reserved` padding (must be 0). Total 64 B.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct TcpZerocopyReceive {
    /// Userspace mmap address the kernel maps received pages into (input).
    pub address: u64,
    /// In : region capacity ; out : bytes the kernel page-mapped (zero-copy).
    pub length: u32,
    /// Out : leading unaligned bytes the kernel could NOT map — drain via a
    /// regular `recv()` before the next zero-copy call.
    pub recv_skip_hint: u32,
    /// Out : input-queue size hint (kernel 5.4+).
    pub inq: u32,
    /// Out : error code (kernel 5.4+).
    pub err: i32,
    /// In : fallback copy buffer address (kernel 5.4+ ; 0 = unused).
    pub copybuf_address: u64,
    /// In : copy buffer capacity ; out : bytes copied (kernel 5.4+).
    pub copybuf_len: i32,
    /// In/out : flags (kernel 5.4+).
    pub flags: u32,
    /// In : cmsg out buffer (kernel 5.13+).
    pub msg_control: u64,
    /// In : cmsg out buffer length (kernel 5.13+).
    pub msg_controllen: u64,
    /// Out : cmsg flags (kernel 5.13+).
    pub msg_flags: u32,
    /// Reserved padding — must be 0.
    pub reserved: u32,
}

impl TcpZerocopyReceive {
    /// Zeroed request pointed at `[address, address + length)`. `copybuf_*` and
    /// the cmsg fields are left 0 (forward-flag `F-§172.12.5-zerocopy-fallback-copybuf`).
    #[inline]
    fn for_region(address: u64, length: u32) -> Self {
        Self {
            address,
            length,
            recv_skip_hint: 0,
            inq: 0,
            err: 0,
            copybuf_address: 0,
            copybuf_len: 0,
            flags: 0,
            msg_control: 0,
            msg_controllen: 0,
            msg_flags: 0,
            reserved: 0,
        }
    }
}

/// §172.12.5 — Result of one `TcpZcRecvFallback::recv`.
#[derive(Debug)]
pub struct ZcRecvResult<'a> {
    /// Zero-copy bytes mapped into the fallback region `[region, region + len)`.
    /// Valid until the next `recv` overwrites the region (the `&mut self` borrow
    /// on `recv` enforces this — the slice holds the borrow).
    pub zero_copy: &'a [u8],
    /// Kernel `recv_skip_hint` : leading unaligned bytes NOT page-mapped. The
    /// §176 read loop drains them via a regular `recv()` before calling again.
    pub skip_hint: u32,
    /// Kernel `inq` : bytes still queued in the socket recv buffer after this
    /// call (≥ 0). The §176 read loop uses it to decide whether to issue
    /// another `recv` immediately (kernel 5.4+ ; 0 on older kernels).
    pub inq: u32,
}

/// §172.12.5 — `TCP_ZEROCOPY_RECEIVE` software-fallback receiver. Owns a single
/// page-aligned mmap region the kernel maps received pages into. One
/// `getsockopt` per `recv` (no io_uring batching) — the non-HPS / pre-6.18
/// (`has_zcrx` needs CQE_MIXED per §172.12.5 chunk H) alternative to
/// `OP_RECV_ZC`.
///
/// # Threading model
/// Single-shard owner (raw region pointer ⇒ `!Send + !Sync` auto-derive). The
/// §176 read loop drives `recv` on the shard thread.
#[derive(Debug)]
pub struct TcpZcRecvFallback {
    /// The TCP socket : both the `mmap` SOURCE and the `getsockopt` target. The
    /// region MUST be mmap'd from this fd — `getsockopt(TCP_ZEROCOPY_RECEIVE)`
    /// rejects (EINVAL) any region whose `vma->vm_ops != &tcp_vm_ops`, so an
    /// anonymous mmap does NOT work. Borrowed, NOT owned : the §176 accept loop
    /// owns the fd lifecycle ; `Drop` munmaps the region but never closes the fd.
    socket_fd: RawFd,
    /// Region mmap'd FROM `socket_fd` (`PROT_READ | MAP_SHARED`) — its
    /// `tcp_vm_ops` VMA is where the kernel remaps received full pages.
    region: *mut u8,
    /// Bytes mmap'd for `region` (page-multiple).
    region_len: usize,
}

// Raw region pointer ⇒ auto `!Send + !Sync` (single-shard owner). Compile-time
// gate, sister-shape with the `ZcrxContext` `assert_not_impl_any!`.
static_assertions::assert_not_impl_any!(TcpZcRecvFallback: Send, Sync);

impl TcpZcRecvFallback {
    /// mmap the TCP `socket_fd` (`PROT_READ | MAP_SHARED`, offset 0) to obtain
    /// a `tcp_vm_ops` VMA — the ONLY region kind `getsockopt(TCP_ZEROCOPY_RECEIVE)`
    /// will remap received pages into. `region_len` should be a page-multiple
    /// and ≥ 1 page. The fd is BORROWED (never closed on `Drop`).
    ///
    /// # Errors
    /// `io::Error` if `region_len == 0` or `mmap(socket_fd)` fails (e.g.
    /// `ENODEV` if the kernel lacks TCP mmap support).
    pub fn for_socket(socket_fd: RawFd, region_len: usize) -> std::io::Result<Self> {
        if region_len == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "TcpZcRecvFallback: region_len must be > 0",
            ));
        }
        // SAFETY (F9-A1) : mmap the TCP socket fd (PROT_READ | MAP_SHARED) ; the
        // kernel's `tcp_mmap` installs a `tcp_vm_ops` VMA of `region_len` bytes,
        // page-aligned, or returns MAP_FAILED. No aliasing of existing memory.
        let region = unsafe {
            libc::mmap(
                core::ptr::null_mut(),
                region_len,
                libc::PROT_READ,
                libc::MAP_SHARED,
                socket_fd,
                0,
            )
        };
        if region == libc::MAP_FAILED {
            return Err(std::io::Error::last_os_error());
        }
        Ok(Self {
            socket_fd,
            region: region as *mut u8,
            region_len,
        })
    }

    /// Issue one `getsockopt(TCP_ZEROCOPY_RECEIVE)` on the owned `socket_fd`.
    /// Returns the zero-copy bytes the kernel mapped into the region + its
    /// `recv_skip_hint`. Bumps `tcp_zerocopy_fallback_syscalls` (per call) and
    /// `tcp_zerocopy_fallback_bytes` (by the mapped byte count).
    ///
    /// # Errors
    /// `io::Error` from `getsockopt` (e.g. `EINVAL` if the socket is not TCP /
    /// the kernel is < 4.18, `ENOTCONN`).
    pub fn recv(&mut self, stats: &IoStats) -> std::io::Result<ZcRecvResult<'_>> {
        let mut zc = TcpZerocopyReceive::for_region(self.region as u64, self.region_len as u32);
        let mut optlen = core::mem::size_of::<TcpZerocopyReceive>() as libc::socklen_t;
        // SAFETY (F9-A1) : getsockopt with a TcpZerocopyReceive request whose
        // `optlen` matches its size ; the kernel reads/writes exactly the ABI
        // struct. `address` points at our valid mmap region of `region_len`.
        let ret = unsafe {
            libc::getsockopt(
                self.socket_fd,
                libc::IPPROTO_TCP,
                TCP_ZEROCOPY_RECEIVE,
                (&raw mut zc).cast::<libc::c_void>(),
                &mut optlen,
            )
        };
        stats
            .tcp_zerocopy_fallback_syscalls
            .fetch_add(1, Ordering::Relaxed);
        if ret < 0 {
            return Err(std::io::Error::last_os_error());
        }
        // B+C-review FB4 : getsockopt can return 0 while reporting a socket
        // error in the out-param `zc.err` (e.g. an ECONNRESET that raced the
        // call). Surface it as an Err so the §176 read loop closes the conn —
        // otherwise a "successful" getsockopt would silently hide the error.
        if zc.err != 0 {
            return Err(std::io::Error::from_raw_os_error(zc.err));
        }
        // Defensive : clamp the kernel-reported length to the region (the kernel
        // never maps beyond `length`, but never trust a kernel out-param blindly
        // before a raw-pointer slice).
        let mapped = (zc.length as usize).min(self.region_len);
        stats
            .tcp_zerocopy_fallback_bytes
            .fetch_add(mapped as u64, Ordering::Relaxed);
        // SAFETY (F9-C) : the kernel mapped `mapped` bytes of received TCP
        // payload into `[region, region + mapped)` ⊆ our region ; single-shard
        // reader after the syscall return (happens-before). The `&mut self`
        // borrow ties the slice lifetime so it cannot outlive the next `recv`.
        let zero_copy = unsafe { std::slice::from_raw_parts(self.region as *const u8, mapped) };
        Ok(ZcRecvResult {
            zero_copy,
            skip_hint: zc.recv_skip_hint,
            inq: zc.inq,
        })
    }
}

impl Drop for TcpZcRecvFallback {
    fn drop(&mut self) {
        // SAFETY (F9-A1) : `region` came from `mmap` of `region_len` bytes and
        // is unmapped exactly once (this Drop). No outstanding slice can exist
        // (the `&mut self` recv borrow is released before Drop).
        let ret = unsafe { libc::munmap(self.region as *mut libc::c_void, self.region_len) };
        if ret != 0 {
            // Runtime-agnostic transport : eprintln on the exceptional path only
            // (sister-shape with the kpatch netlink / ZcrxContext Drop diagnostics).
            eprintln!(
                "TcpZcRecvFallback::drop: munmap({:p}, {}) failed: {}",
                self.region,
                self.region_len,
                std::io::Error::last_os_error()
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::io::stats::IoStatsCell;

    /// FFI ABI : `TcpZerocopyReceive` is exactly 64 B with the kernel field
    /// offsets (`include/uapi/linux/tcp.h`). A layout drift would silently
    /// corrupt the `getsockopt` call.
    #[test]
    fn tcp_zerocopy_receive_abi_layout() {
        use core::mem::offset_of;
        assert_eq!(core::mem::size_of::<TcpZerocopyReceive>(), 64);
        assert_eq!(offset_of!(TcpZerocopyReceive, address), 0);
        assert_eq!(offset_of!(TcpZerocopyReceive, length), 8);
        assert_eq!(offset_of!(TcpZerocopyReceive, recv_skip_hint), 12);
        assert_eq!(offset_of!(TcpZerocopyReceive, inq), 16);
        assert_eq!(offset_of!(TcpZerocopyReceive, err), 20);
        assert_eq!(offset_of!(TcpZerocopyReceive, copybuf_address), 24);
        assert_eq!(offset_of!(TcpZerocopyReceive, copybuf_len), 32);
        assert_eq!(offset_of!(TcpZerocopyReceive, flags), 36);
        assert_eq!(offset_of!(TcpZerocopyReceive, msg_control), 40);
        assert_eq!(offset_of!(TcpZerocopyReceive, msg_controllen), 48);
        assert_eq!(offset_of!(TcpZerocopyReceive, msg_flags), 56);
        assert_eq!(offset_of!(TcpZerocopyReceive, reserved), 60);
    }

    /// A connected loopback TCP pair `(server, client)` on an ephemeral port.
    fn connected_loopback() -> (std::net::TcpStream, std::net::TcpStream) {
        let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).expect("bind");
        let addr = listener.local_addr().unwrap();
        let client = std::net::TcpStream::connect(addr).expect("connect");
        let (server, _) = listener.accept().expect("accept");
        (server, client)
    }

    /// `for_socket` mmaps the TCP fd into a page-aligned region ; `Drop` munmaps
    /// it (no leak/panic). Exercises the corrected `tcp_vm_ops`-VMA setup.
    #[test]
    fn fallback_for_socket_allocates_page_aligned_region() {
        use std::os::fd::AsRawFd;
        let (server, _client) = connected_loopback();
        let page = 4096usize;
        let fb = TcpZcRecvFallback::for_socket(server.as_raw_fd(), page).expect("mmap socket fd");
        assert_eq!(fb.region_len, page);
        assert!(!fb.region.is_null());
        assert_eq!(fb.region as usize % page, 0, "mmap region is page-aligned");
        assert_eq!(fb.socket_fd, server.as_raw_fd(), "fd stored (borrowed, not owned)");
        // Drop munmaps here ; the borrowed socket fd is NOT closed.
    }

    /// `for_socket(_, 0)` is rejected before the mmap.
    #[test]
    fn fallback_for_socket_zero_len_rejected() {
        use std::os::fd::AsRawFd;
        let (server, _client) = connected_loopback();
        let err = TcpZcRecvFallback::for_socket(server.as_raw_fd(), 0).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
    }

    /// `SO_ZEROCOPY` / `MSG_ZEROCOPY` (NOT in libc 0.2.x) — local UAPI consts.
    const SO_ZEROCOPY: libc::c_int = 60;
    const MSG_ZEROCOPY: libc::c_int = 0x0400_0000;

    /// e2e : a loopback TCP connection delivers multiple full pages via the REAL
    /// `getsockopt(TCP_ZEROCOPY_RECEIVE)`, with the SENDER using `MSG_ZEROCOPY`
    /// from a page-aligned buffer so the receiver's recv queue holds
    /// page-aligned skbs the kernel can remap (a plain `write()` over loopback
    /// does NOT page-align — it all goes to `recv_skip_hint`). Runs on any
    /// kernel ≥ 4.18. The software path needs no HPS NIC.
    ///
    /// Asserts OBSERVED behavior (real bytes zero-copy-mapped, NOT a tautology /
    /// dead-but-green) : `assert!(n > 0)` proves the kernel actually remapped
    /// pages into our `tcp_vm_ops` VMA, and the mapped bytes are compared to the
    /// sent payload. A hard getsockopt failure panics (bug, not env-skip).
    #[test]
    fn fallback_recv_loopback_tcp_zero_copy() {
        use std::os::fd::AsRawFd;

        let cell = IoStatsCell::default();
        let stats = cell.fields();
        let (server, client) = connected_loopback();
        let page = 4096usize;
        let total = 8 * page; // 32 KB ≫ the MSG_ZEROCOPY copy-fallback threshold

        // Page-aligned send buffer (mmap) filled with identifiable bytes.
        let send_region = unsafe {
            libc::mmap(
                core::ptr::null_mut(),
                total,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_ANONYMOUS | libc::MAP_PRIVATE,
                -1,
                0,
            )
        };
        assert_ne!(send_region, libc::MAP_FAILED, "send mmap");
        let send_buf = unsafe { std::slice::from_raw_parts_mut(send_region as *mut u8, total) };
        for (i, b) in send_buf.iter_mut().enumerate() {
            *b = (i % 251) as u8;
        }
        // Enable MSG_ZEROCOPY on the sender.
        let one: libc::c_int = 1;
        let so = unsafe {
            libc::setsockopt(
                client.as_raw_fd(),
                libc::SOL_SOCKET,
                SO_ZEROCOPY,
                (&raw const one).cast::<libc::c_void>(),
                core::mem::size_of::<libc::c_int>() as libc::socklen_t,
            )
        };
        assert_eq!(so, 0, "SO_ZEROCOPY: {}", std::io::Error::last_os_error());
        // Send the whole page-aligned buffer with MSG_ZEROCOPY (loop on short
        // sends). The buffer is NOT reused, so we need not drain the errqueue
        // completions for this one-shot test.
        let mut sent = 0usize;
        while sent < total {
            let n = unsafe {
                libc::send(
                    client.as_raw_fd(),
                    send_buf[sent..].as_ptr().cast::<libc::c_void>(),
                    total - sent,
                    MSG_ZEROCOPY,
                )
            };
            assert!(n > 0, "send MSG_ZEROCOPY: {}", std::io::Error::last_os_error());
            sent += n as usize;
        }

        // Block until ALL bytes are buffered receiver-side (MSG_PEEK, no consume).
        let mut peekbuf = vec![0u8; total];
        loop {
            let n = unsafe {
                libc::recv(
                    server.as_raw_fd(),
                    peekbuf.as_mut_ptr().cast::<libc::c_void>(),
                    total,
                    libc::MSG_PEEK,
                )
            };
            assert!(n >= 0, "MSG_PEEK: {}", std::io::Error::last_os_error());
            if n as usize >= total {
                break;
            }
            std::thread::yield_now();
        }

        let mut fb = TcpZcRecvFallback::for_socket(server.as_raw_fd(), total).expect("mmap fd");
        let res = fb.recv(stats).unwrap_or_else(|e| {
            panic!("TCP_ZEROCOPY_RECEIVE getsockopt failed on a connected TCP socket: {e}");
        });
        let n = res.zero_copy.len();
        // OBSERVED-behavior assertions (NOT dead-but-green) :
        assert!(
            n > 0,
            "kernel must zero-copy-map ≥1 page of the {total}-byte MSG_ZEROCOPY payload (got 0)"
        );
        assert_eq!(n % page, 0, "zero-copy length is page-aligned");
        assert_eq!(
            res.zero_copy,
            &send_buf[..n],
            "zero-copy bytes must match the sent payload prefix"
        );
        assert_eq!(stats.tcp_zerocopy_fallback_syscalls.load(Ordering::Relaxed), 1);
        assert_eq!(
            stats.tcp_zerocopy_fallback_bytes.load(Ordering::Relaxed),
            n as u64
        );

        // SAFETY : unmap the send buffer (test cleanup ; not perf-sensitive).
        unsafe {
            libc::munmap(send_region, total);
        }
    }

    /// E-review FB-m9 : exercises the SOTA `recv_skip_hint` surfacing on its
    /// NONZERO path. Sub-page data (< 1 page, plain `write`) can NOT be
    /// page-mapped, so `getsockopt(TCP_ZEROCOPY_RECEIVE)` returns 0 mapped bytes
    /// and reports the whole remainder via `recv_skip_hint` — the §176 read loop
    /// drains it with a regular `recv`. Validates that recv() surfaces a
    /// nonzero skip_hint (the plan-body sketch dropped it) and that a regular
    /// recv then yields exactly those bytes.
    #[test]
    fn fallback_recv_reports_skip_hint_for_subpage_data() {
        use std::io::Write;
        use std::os::fd::AsRawFd;
        let cell = IoStatsCell::default();
        let stats = cell.fields();
        let (server, mut client) = connected_loopback();
        // Sub-page payload (100 B ≪ 4096) ⇒ no full page to zero-copy-map.
        let payload: Vec<u8> = (0..100u32).map(|i| (i % 251) as u8).collect();
        client.write_all(&payload).expect("write");
        client.flush().ok();
        let mut peek = [0u8; 100];
        loop {
            let n = unsafe {
                libc::recv(
                    server.as_raw_fd(),
                    peek.as_mut_ptr().cast::<libc::c_void>(),
                    100,
                    libc::MSG_PEEK,
                )
            };
            assert!(n >= 0, "MSG_PEEK: {}", std::io::Error::last_os_error());
            if n as usize >= 100 {
                break;
            }
            std::thread::yield_now();
        }
        let mut fb = TcpZcRecvFallback::for_socket(server.as_raw_fd(), 4096).expect("mmap fd");
        let res = fb
            .recv(stats)
            .unwrap_or_else(|e| panic!("TCP_ZEROCOPY_RECEIVE getsockopt failed: {e}"));
        // No full page ⇒ 0 zero-copy bytes ; the remainder is reported via skip_hint.
        assert_eq!(res.zero_copy.len(), 0, "sub-page data maps 0 full pages");
        assert!(res.skip_hint > 0, "remainder reported via recv_skip_hint (got 0)");
        // A regular recv then drains exactly the sub-page bytes.
        let mut got = vec![0u8; 100];
        let n = unsafe {
            libc::recv(
                server.as_raw_fd(),
                got.as_mut_ptr().cast::<libc::c_void>(),
                100,
                0,
            )
        };
        assert_eq!(n, 100, "regular recv drains the skip_hint remainder");
        assert_eq!(got, payload, "drained bytes match the sent payload");
    }
}
