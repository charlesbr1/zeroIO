//! §172.12.4 Option C — `AF_NETLINK` / `NETLINK_KOBJECT_UEVENT` watcher for
//! sub-second kpatch detection.
//!
//! # Why
//! The §172.12.4 periodic re-probe (`kpatch_tick`) polls `KernelCapabilities`
//! every `reprobe_interval_ns` (default 60 s). A livepatch that drops a
//! load-bearing kernel feature is therefore detected up to 60 s late. This
//! watcher subscribes to kobject uevents and, on a `livepatch_`/`klp_`
//! module add, forces the next `kpatch_tick` to re-probe immediately —
//! reaction ≤ 1 s (the cold-tick cadence) instead of ≤ 60 s.
//!
//! # SOTA — cold-tick poll, NOT a hot-path io_uring op
//! The watcher is polled from `UringUdpBound::cold_tick_1hz` (1 Hz) with a
//! non-blocking `recv(MSG_DONTWAIT)` drain — NOT registered as an io_uring
//! `OP_RECV` in the hot drain loop. A livepatch is a ~monthly event ; burning
//! a hot-path op-type + per-CQE dispatch branch on it would tax every packet
//! for no real latency win (1 s → µs is worthless here). The 1 Hz poll already
//! delivers the "≤ 1 s vs 60 s" benefit Option C promises. The io_uring
//! variant is forward-flagged (`F-§172.12.4-netlink-io-uring-op-type`) for a
//! hypothetical future sub-second-reaction SLA only.
//!
//! # Threading model
//! Single-shard owner — one watcher per shard, owned in `UringUdp.kpatch_netlink`
//! (`Option`, `None` unless `KpatchConfig { enabled, netlink_fast_path }` both
//! true). Polled exclusively from the shard cold-tick via `&mut UringUdp`
//! exclusivity. The socket is `SOCK_NONBLOCK | SOCK_CLOEXEC`. No cross-thread
//! access ; `OwnedFd` is `Send` so the watcher moves to the shard thread inside
//! its owning `Pin<Box<UringUdp>>`.
//!
//! # Cold-path cost
//! One `recv(MSG_DONTWAIT)` per cold-tick (1 Hz) when enabled : ~1 syscall
//! returning `EAGAIN` on a quiet host. A uevent storm is bounded by
//! `MAX_DRAIN_PER_POLL` datagrams per tick (the remainder drains next tick).
//! Compiled out entirely when `netlink_fast_path = false` (watcher is `None`).
//!
//! # Generalist transport applicability
//! The "subscribe to a kernel notification socket, classify with a pure fn,
//! trigger a cold-path re-probe" pattern is reusable for any backend that
//! caches kernel state and wants prompt invalidation (e.g. a CDN/proxy
//! watching NIC up/down uevents, or a broker watching cgroup pressure
//! notifications). The classifier is a pure `&[u8] -> bool` ; the IO is a
//! single non-blocking drain.

use crate::base::kpatch::KpatchConfig;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

/// Upper bound on uevent datagrams drained per `poll()` call — defends the
/// cold-tick against a pathological uevent storm wedging the loop. The
/// remainder (if any) drains on the next cold-tick. 256 × 8 KiB worst-case
/// read = ~2 MiB scanned per tick, still sub-millisecond.
const MAX_DRAIN_PER_POLL: usize = 256;

/// §172.12.4 Option C — per-shard `NETLINK_KOBJECT_UEVENT` watcher. Holds the
/// netlink socket ; `poll()` drains pending uevents and reports whether any
/// was a livepatch module add.
pub(crate) struct KpatchNetlinkWatcher {
    socket: OwnedFd,
}

impl KpatchNetlinkWatcher {
    /// Build a watcher IFF the operator opted in (`enabled && netlink_fast_path`).
    /// Best-effort : a netlink-socket failure degrades GRACEFULLY to the 60 s
    /// periodic re-probe (returns `None` + an `eprintln!` boot warning, the
    /// transport-crate convention for boot-time degradation per §172.8.9 /
    /// `RingLayout::Drop`) rather than failing the whole shard over an
    /// OPTIONAL accelerator. The shard stays correct ; only the reaction
    /// latency reverts to `reprobe_interval_ns`.
    pub(crate) fn for_config(cfg: &KpatchConfig) -> Option<Self> {
        if !(cfg.enabled && cfg.netlink_fast_path) {
            return None;
        }
        match Self::new() {
            Ok(w) => Some(w),
            Err(e) => {
                // NOTE: heap alloc — boot-path one-shot eprintln (degradation
                // audit trail) ; not a hot-path allocation. Runtime-agnostic
                // (no `log`/`tracing` dep in transport per transport-agnostic design).
                eprintln!(
                    "kpatch netlink fast-path disabled (init failed; falling back to {} s periodic re-probe): {e}",
                    cfg.reprobe_interval_ns / 1_000_000_000
                );
                None
            }
        }
    }

    /// Open + bind an `AF_NETLINK` / `NETLINK_KOBJECT_UEVENT` socket subscribed
    /// to all kobject uevents (`nl_groups = 1`). `SOCK_NONBLOCK | SOCK_CLOEXEC`.
    pub(crate) fn new() -> io::Result<Self> {
        // SAFETY: socket(2) with constant args ; the return value is checked
        // before any use ; the raw fd is immediately wrapped in OwnedFd for
        // RAII close (no leak on the bind error path below).
        let fd = unsafe {
            libc::socket(
                libc::AF_NETLINK,
                libc::SOCK_RAW | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
                libc::NETLINK_KOBJECT_UEVENT,
            )
        };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `fd` is a fresh, valid, owned descriptor from socket(2).
        let socket = unsafe { OwnedFd::from_raw_fd(fd) };
        // SAFETY: sockaddr_nl is plain-old-data ; all-zero is a valid initial
        // state. We set only the meaningful fields ; `nl_pad` (libc models it
        // as `Padding<u16>`) and `nl_pid` (0 = kernel assigns a port id) stay
        // zero.
        let mut addr: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
        addr.nl_family = libc::AF_NETLINK as u16;
        // multicast group bitmask : all kobject uevents.
        addr.nl_groups = 1;
        // SAFETY: `addr` is a fully-initialised sockaddr_nl ; the pointer cast
        // is the canonical sockaddr type-pun ; the length matches the struct ;
        // `socket` is a valid bound-able fd.
        let rc = unsafe {
            libc::bind(
                socket.as_raw_fd(),
                &addr as *const libc::sockaddr_nl as *const libc::sockaddr,
                std::mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t,
            )
        };
        if rc < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Self { socket })
    }

    /// Non-blocking drain : `recv(MSG_DONTWAIT)` until `EAGAIN` (or the
    /// `MAX_DRAIN_PER_POLL` cap), classifying each datagram. Returns `true` if
    /// ANY drained uevent was a livepatch module add. Never blocks. Continues
    /// draining after the first match to clear the socket buffer (so a later
    /// quiet tick isn't tripped by a stale backlog).
    ///
    /// # Silent caps (both unreachable for kobject module events ; backstopped)
    /// (1) A datagram larger than the 8 KiB buffer is `recv`-truncated (we do
    /// not set/inspect `MSG_TRUNC`) — the classifier sees only the first 8 KiB.
    /// (2) A uevent storm exceeding `MAX_DRAIN_PER_POLL` defers the remainder to
    /// the next cold-tick. Kobject module uevents are ~100–300 B (≈ 25× under
    /// the buffer) and livepatches are ~monthly, so neither cap is hit in
    /// practice ; either way the watcher is a best-effort accelerator and the
    /// 60 s periodic `kpatch_tick` re-probe is the correctness backstop.
    pub(crate) fn poll(&self) -> io::Result<bool> {
        let mut buf = [0u8; 8192];
        let mut found = false;
        let fd = self.socket.as_raw_fd();
        for _ in 0..MAX_DRAIN_PER_POLL {
            // SAFETY: `buf` is a valid writable region of `buf.len()` bytes ;
            // `fd` is a valid socket descriptor ; MSG_DONTWAIT guarantees
            // non-blocking semantics regardless of the fd's O_NONBLOCK flag.
            let n = unsafe {
                libc::recv(
                    fd,
                    buf.as_mut_ptr() as *mut libc::c_void,
                    buf.len(),
                    libc::MSG_DONTWAIT,
                )
            };
            if n < 0 {
                let e = io::Error::last_os_error();
                match e.kind() {
                    io::ErrorKind::WouldBlock => return Ok(found),
                    io::ErrorKind::Interrupted => continue,
                    _ => return Err(e),
                }
            }
            if n == 0 {
                return Ok(found);
            }
            if uevent_is_livepatch(&buf[..n as usize]) {
                found = true;
            }
        }
        Ok(found)
    }

    /// Test-only constructor wrapping an arbitrary `OwnedFd` (e.g. one end of a
    /// `socketpair`) so unit tests can drive the REAL `poll()` recv+parse path
    /// with a synthetic uevent — no env-var seam, no global state, no kernel
    /// livepatch required.
    #[cfg(test)]
    pub(crate) fn from_owned_fd_for_test(fd: OwnedFd) -> Self {
        Self { socket: fd }
    }
}

/// Pure classifier : a kobject uevent is a livepatch event iff it concerns the
/// `module` subsystem AND names a `livepatch_`/`klp_` module. Kernel uevents
/// are NUL-separated `KEY=VALUE` records ; we substring-match the raw buffer
/// (cheap, robust to field ordering and to the leading `action@devpath`
/// header line). Pure `&[u8] -> bool` — fully unit-testable without a socket.
pub(crate) fn uevent_is_livepatch(buf: &[u8]) -> bool {
    contains_subslice(buf, b"SUBSYSTEM=module")
        && (contains_subslice(buf, b"livepatch_") || contains_subslice(buf, b"klp_"))
}

/// Byte-substring search (no `[u8]::contains(&[u8])` in std). O(n·m) but
/// n ≤ 8 KiB and m ≤ 16 — trivially fast on the cold path. Panic-safe :
/// `windows(0)` would panic, so an empty needle short-circuits to `false`.
#[inline]
fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && haystack.windows(needle.len()).any(|w| w == needle)
}

/// Test fixture (shared with `base::kpatch`'s `kpatch_tick` integration test) :
/// build a watcher whose socket is pre-loaded with a single `uevent` datagram
/// via an `AF_UNIX` `SOCK_DGRAM` socketpair. The writer end is dropped after
/// the send — queued AF_UNIX datagrams survive sender close, so the returned
/// watcher's `poll()` reads the datagram via the real `recv(MSG_DONTWAIT)`
/// path. Lets sibling test modules drive the full poll→parse→force wiring
/// without an env-var seam or a real kernel livepatch.
#[cfg(test)]
pub(crate) fn watcher_preloaded_for_test(uevent: &[u8]) -> KpatchNetlinkWatcher {
    let mut fds = [0i32; 2];
    // SAFETY: socketpair(2) with constant args + a valid 2-elem out array.
    let rc = unsafe { libc::socketpair(libc::AF_UNIX, libc::SOCK_DGRAM, 0, fds.as_mut_ptr()) };
    assert_eq!(rc, 0, "socketpair failed: {}", io::Error::last_os_error());
    // SAFETY: both fds are fresh, valid, owned descriptors from socketpair(2).
    let writer = unsafe { OwnedFd::from_raw_fd(fds[0]) };
    let reader = unsafe { OwnedFd::from_raw_fd(fds[1]) };
    // SAFETY: `writer` valid ; `uevent` is a valid readable region.
    let n = unsafe {
        libc::send(
            writer.as_raw_fd(),
            uevent.as_ptr() as *const libc::c_void,
            uevent.len(),
            0,
        )
    };
    assert_eq!(
        n,
        uevent.len() as isize,
        "send: {}",
        io::Error::last_os_error()
    );
    drop(writer); // queued datagram survives in `reader`'s recv buffer
    KpatchNetlinkWatcher::from_owned_fd_for_test(reader)
}

#[cfg(test)]
mod tests {
    use super::*;

    // ── Pure classifier (uevent_is_livepatch) ──────────────────────────

    #[test]
    fn uevent_livepatch_module_add_matches() {
        // Real-shaped uevent : header line + NUL-separated KEY=VALUE records.
        let msg = b"add@/devices/virtual/module/livepatch_cve_2026\0ACTION=add\0\
                    DEVPATH=/module/livepatch_cve_2026\0SUBSYSTEM=module\0SEQNUM=42\0";
        assert!(uevent_is_livepatch(msg));
    }

    #[test]
    fn uevent_klp_module_add_matches() {
        let msg = b"add@/module/klp_patch_1\0ACTION=add\0SUBSYSTEM=module\0";
        assert!(uevent_is_livepatch(msg), "klp_ prefix must also match");
    }

    #[test]
    fn uevent_net_subsystem_does_not_match() {
        // A NIC hotplug : module substring absent → not a livepatch.
        let msg = b"add@/devices/pci/net/eth0\0ACTION=add\0SUBSYSTEM=net\0";
        assert!(!uevent_is_livepatch(msg));
    }

    #[test]
    fn uevent_ordinary_module_load_does_not_match() {
        // A normal module (not livepatch) : SUBSYSTEM=module but no livepatch_/klp_.
        let msg = b"add@/module/nvme\0ACTION=add\0SUBSYSTEM=module\0";
        assert!(
            !uevent_is_livepatch(msg),
            "ordinary module load must NOT trip the livepatch classifier"
        );
    }

    #[test]
    fn uevent_empty_buffer_does_not_match() {
        assert!(!uevent_is_livepatch(b""));
        assert!(!uevent_is_livepatch(&[]));
    }

    #[test]
    fn contains_subslice_edge_cases() {
        assert!(contains_subslice(b"abcdef", b"cd"));
        assert!(contains_subslice(b"abc", b"abc"));
        assert!(!contains_subslice(b"abc", b"abcd")); // needle longer than haystack
        assert!(!contains_subslice(b"abc", b"")); // empty needle → false (panic-safe)
        assert!(!contains_subslice(b"", b"x"));
    }

    // ── Real poll() recv+parse path via socketpair ─────────────────────

    /// Build a connected `AF_UNIX` `SOCK_DGRAM` socketpair ; `(writer, reader)`.
    /// Datagram semantics mirror netlink's message boundaries closely enough to
    /// exercise the real `recv(MSG_DONTWAIT)` drain in `poll()`.
    fn dgram_socketpair() -> (OwnedFd, OwnedFd) {
        let mut fds = [0i32; 2];
        // SAFETY: socketpair(2) with constant args + a valid 2-elem out array.
        let rc = unsafe { libc::socketpair(libc::AF_UNIX, libc::SOCK_DGRAM, 0, fds.as_mut_ptr()) };
        assert_eq!(rc, 0, "socketpair failed: {}", io::Error::last_os_error());
        // SAFETY: both fds are fresh, valid, owned descriptors from socketpair(2).
        unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) }
    }

    fn send_datagram(fd: &OwnedFd, bytes: &[u8]) {
        // SAFETY: `fd` valid ; `bytes` is a valid readable region of bytes.len().
        let n = unsafe {
            libc::send(
                fd.as_raw_fd(),
                bytes.as_ptr() as *const libc::c_void,
                bytes.len(),
                0,
            )
        };
        assert_eq!(
            n,
            bytes.len() as isize,
            "send: {}",
            io::Error::last_os_error()
        );
    }

    #[test]
    fn poll_quiet_socket_returns_false() {
        let (_writer, reader) = dgram_socketpair();
        let watcher = KpatchNetlinkWatcher::from_owned_fd_for_test(reader);
        // No datagrams queued → recv(MSG_DONTWAIT) → EAGAIN → Ok(false).
        assert!(!watcher.poll().unwrap());
    }

    #[test]
    fn poll_drains_livepatch_uevent_returns_true() {
        let (writer, reader) = dgram_socketpair();
        send_datagram(
            &writer,
            b"add@/module/livepatch_x\0ACTION=add\0SUBSYSTEM=module\0DEVPATH=/module/livepatch_x\0",
        );
        let watcher = KpatchNetlinkWatcher::from_owned_fd_for_test(reader);
        assert!(
            watcher.poll().unwrap(),
            "a queued livepatch uevent must be detected by the real recv+parse path"
        );
        // Buffer drained : a second poll on the now-quiet socket is false.
        assert!(!watcher.poll().unwrap(), "buffer must be drained");
    }

    #[test]
    fn poll_drains_non_livepatch_uevent_returns_false() {
        let (writer, reader) = dgram_socketpair();
        send_datagram(
            &writer,
            b"add@/devices/pci/net/eth0\0ACTION=add\0SUBSYSTEM=net\0",
        );
        let watcher = KpatchNetlinkWatcher::from_owned_fd_for_test(reader);
        assert!(
            !watcher.poll().unwrap(),
            "a NIC uevent must not be classified as livepatch"
        );
    }

    #[test]
    fn poll_finds_livepatch_among_multiple_datagrams() {
        let (writer, reader) = dgram_socketpair();
        // Two benign uevents then a livepatch one — poll drains all, returns true.
        send_datagram(&writer, b"add@/devices/.../net/eth0\0SUBSYSTEM=net\0");
        send_datagram(
            &writer,
            b"remove@/module/nvme\0SUBSYSTEM=module\0ACTION=remove\0",
        );
        send_datagram(&writer, b"add@/module/klp_fix\0SUBSYSTEM=module\0\0");
        let watcher = KpatchNetlinkWatcher::from_owned_fd_for_test(reader);
        assert!(watcher.poll().unwrap());
    }

    /// `new()` opens a real `NETLINK_KOBJECT_UEVENT` socket (unprivileged on
    /// Linux). `for_config` gating : `None` unless both `enabled` &&
    /// `netlink_fast_path`. Mutation-proof on the two-flag gate.
    #[test]
    #[cfg(target_os = "linux")]
    fn for_config_gating_and_real_socket_open() {
        let mut cfg = KpatchConfig::default();
        assert!(
            KpatchNetlinkWatcher::for_config(&cfg).is_none(),
            "default (disabled) → None"
        );
        cfg.enabled = true;
        assert!(
            KpatchNetlinkWatcher::for_config(&cfg).is_none(),
            "enabled but netlink_fast_path off → None"
        );
        cfg.netlink_fast_path = true;
        // enabled && netlink_fast_path → real AF_NETLINK socket opens.
        assert!(
            KpatchNetlinkWatcher::for_config(&cfg).is_some(),
            "enabled + netlink_fast_path → Some (real netlink socket)"
        );
    }
}
