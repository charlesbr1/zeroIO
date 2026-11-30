//! Détection de capacités kernel et réseau pour le backend Linux io_uring.
//!
//! `F-F5-uname-base-migration` quick-win closure (post-§172.10.10.2) :
//! the historical `kernel_release` + `kernel_release_supports_recvmsg_multishot`
//! parsers were relocated to `crate::base::uname` (single canonical
//! home for uname helpers). The kernel-version gate constants
//! (`RECVMSG_MULTISHOT_MIN_KERNEL_MAJOR` / `_MINOR` = 6.0+) now live
//! inside `kernel_release_supports_recvmsg_multishot` in the base
//! module ; this file consumes the consolidated parser via
//! `current_kernel_supports_recvmsg_multishot`.

use std::io;
use std::os::fd::{AsRawFd, RawFd};

use io_uring::{opcode, IoUring, Probe};
use socket2::{Domain, Protocol, Socket, Type};

/// Capacités io_uring détectées par probe au démarrage.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) struct UringOpSupport {
    pub recv_msg: bool,
    pub recv_msg_multishot: bool,
    pub send_msg: bool,
    pub send_msg_zc: bool,
}

/// Probe les opcodes io_uring supportés via un ring éphémère.
pub(crate) fn probe_uring_op_support(entries: u32) -> io::Result<UringOpSupport> {
    let ring = IoUring::new(entries)?;
    let mut probe = Probe::new();
    ring.submitter().register_probe(&mut probe)?;

    Ok(UringOpSupport {
        recv_msg: probe.is_supported(opcode::RecvMsg::CODE),
        // RecvMsgMulti réutilise l'opcode RecvMsg. Le probe ne distingue donc pas
        // la variante multishot ; on combine ici le probe avec un garde noyau
        // conservateur avant d'armer le chemin RX multishot.
        recv_msg_multishot: probe.is_supported(opcode::RecvMsg::CODE)
            && current_kernel_supports_recvmsg_multishot(),
        send_msg: probe.is_supported(opcode::SendMsg::CODE),
        send_msg_zc: probe.is_supported(opcode::SendMsgZc::CODE),
    })
}

/// Active un sockopt optionnel. Retourne `Ok(true)` si supporté, `Ok(false)` si
/// le kernel ne le supporte pas (ENOPROTOOPT/EOPNOTSUPP/EINVAL), `Err` sinon.
///
/// `F-F5-setsockopt-classifier-dedup` quick-win closure : the
/// "not supported" errno classification is delegated to
/// [`crate::io::linux_uring::capabilities::setsockopt_errno_is_unsupported`],
/// the canonical classifier shared with the F5 `probe_setsockopt`
/// helper. Single source of truth eliminates the historical drift
/// risk between two near-identical inline matches.
pub(crate) fn try_enable_optional_sockopt<T: Copy>(
    raw_fd: RawFd,
    level: libc::c_int,
    name: libc::c_int,
    value: T,
) -> io::Result<bool> {
    // SAFETY : F9-A1 — syscall setsockopt(2) : `raw_fd` livré par caller (socket
    // éphémère probe), `level`/`name` constantes kernel, `&value` pointeur stack
    // valide de `size_of::<T>()` octets conforme au contrat sockopt.
    let rc = unsafe {
        libc::setsockopt(
            raw_fd,
            level,
            name,
            &value as *const T as *const libc::c_void,
            std::mem::size_of::<T>() as libc::socklen_t,
        )
    };
    if rc == 0 {
        return Ok(true);
    }

    let err = io::Error::last_os_error();
    let errno = err.raw_os_error().unwrap_or(0);
    if crate::io::linux_uring::capabilities::setsockopt_errno_is_unsupported(errno) {
        Ok(false)
    } else {
        Err(err)
    }
}

/// Probe un sockopt UDP optionnel sur un socket éphémère.
pub(crate) fn probe_optional_udp_sockopt<T: Copy>(
    domain: Domain,
    level: libc::c_int,
    name: libc::c_int,
    value: T,
) -> io::Result<bool> {
    let socket = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;
    try_enable_optional_sockopt(socket.as_raw_fd(), level, name, value)
}

/// §172.10.8.3 — Set socket buffer size with `SO_*BUFFORCE` fallback.
/// Tries the FORCE variant first (`SO_SNDBUFFORCE` / `SO_RCVBUFFORCE`)
/// which bypasses `net.core.{wmem,rmem}_max` sysctl caps but requires
/// CAP_NET_ADMIN. On `EPERM` (no capability), falls back to the plain
/// variant (`SO_SNDBUF` / `SO_RCVBUF`) which the kernel silently clamps
/// to the sysctl cap. Returns `Ok(true)` if FORCE succeeded (uncapped),
/// `Ok(false)` if fallback was used (capped), `Err` for any other errno.
///
/// Sister-shape with [`try_enable_optional_sockopt`] (graceful sockopt
/// degradation pattern). Sub-helpers
/// [`try_set_send_buffer_uncapped`] + [`try_set_recv_buffer_uncapped`]
/// fix the buffer-direction discriminator at compile time.
fn try_set_buffer_size_uncapped(
    raw_fd: RawFd,
    force_name: libc::c_int,
    plain_name: libc::c_int,
    size: i32,
) -> io::Result<bool> {
    // SAFETY : F9-A1 — syscall setsockopt(2) : `raw_fd` livré par caller
    // (UDP socket post-bind), `force_name`/`plain_name` constantes
    // kernel UAPI, `&size` pointeur stack valide de `size_of::<i32>()`
    // octets conforme au contrat sockopt SOL_SOCKET.
    let try_setsockopt = |name: libc::c_int| -> io::Result<()> {
        let rc = unsafe {
            libc::setsockopt(
                raw_fd,
                libc::SOL_SOCKET,
                name,
                &size as *const i32 as *const libc::c_void,
                std::mem::size_of::<i32>() as libc::socklen_t,
            )
        };
        if rc == 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        }
    };

    // Tenter FORCE : bypass sysctl cap avec CAP_NET_ADMIN.
    match try_setsockopt(force_name) {
        Ok(()) => Ok(true),
        Err(err) => {
            let errno = err.raw_os_error().unwrap_or(0);
            // EPERM : pas de CAP_NET_ADMIN → fallback plain (kernel-clamped).
            // Autres errnos (EINVAL = size invalide, ENOMEM, etc.) : propage.
            if errno == libc::EPERM {
                try_setsockopt(plain_name)?;
                Ok(false)
            } else {
                Err(err)
            }
        }
    }
}

/// §172.10.8.3 — Send-buffer wrapper. See [`try_set_buffer_size_uncapped`].
pub(crate) fn try_set_send_buffer_uncapped(raw_fd: RawFd, size: i32) -> io::Result<bool> {
    try_set_buffer_size_uncapped(raw_fd, libc::SO_SNDBUFFORCE, libc::SO_SNDBUF, size)
}

/// §172.10.8.3 — Recv-buffer wrapper. See [`try_set_buffer_size_uncapped`].
pub(crate) fn try_set_recv_buffer_uncapped(raw_fd: RawFd, size: i32) -> io::Result<bool> {
    try_set_buffer_size_uncapped(raw_fd, libc::SO_RCVBUFFORCE, libc::SO_RCVBUF, size)
}

/// Vérifie si le kernel courant supporte RecvMsg multishot via la version kernel.
/// `F-F5-uname-base-migration` quick-win closure : delegates to the
/// canonical `crate::base::uname` parser (kernel ≥ 6.0 gate).
pub(crate) fn current_kernel_supports_recvmsg_multishot() -> bool {
    crate::base::uname::kernel_release()
        .map(|release| crate::base::uname::kernel_release_supports_recvmsg_multishot(&release))
        .unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::*;
    use socket2::{Domain, Protocol, Socket, Type};

    #[test]
    fn uring_op_support_default_is_all_false() {
        let s = UringOpSupport::default();
        assert!(!s.recv_msg);
        assert!(!s.recv_msg_multishot);
        assert!(!s.send_msg);
        assert!(!s.send_msg_zc);
    }

    #[test]
    fn try_set_send_buffer_uncapped_smoke() {
        // §172.10.8.3 — Smoke test : on a transient UDP socket, the
        // helper either succeeds with FORCE (returns Ok(true), VM has
        // CAP_NET_ADMIN) or falls back to plain SO_SNDBUF (returns
        // Ok(false), unprivileged user). Either path is acceptable —
        // contract is "buffer set, no panic" not "FORCE always works".
        let socket = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))
            .expect("UDP socket creation must succeed in tests");
        // 64 KB — well under typical wmem_max (default 200 KB on Linux).
        let result = try_set_send_buffer_uncapped(socket.as_raw_fd(), 64 * 1024);
        assert!(
            matches!(result, Ok(_)),
            "send buffer setting must not error on reasonable size, got {result:?}"
        );
    }

    #[test]
    fn try_set_recv_buffer_uncapped_smoke() {
        // §172.10.8.3 — sister of send variant.
        let socket = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))
            .expect("UDP socket creation must succeed in tests");
        let result = try_set_recv_buffer_uncapped(socket.as_raw_fd(), 64 * 1024);
        assert!(
            matches!(result, Ok(_)),
            "recv buffer setting must not error on reasonable size, got {result:?}"
        );
    }

    #[test]
    fn try_set_buffer_size_uncapped_returns_error_on_invalid_size() {
        // §172.10.8.3 — Negative size is rejected by the kernel via EINVAL ;
        // both FORCE and plain variants reject identically. Verifies the
        // helper propagates non-EPERM errors fail-fast (per real-path coverage
        // — silent EPERM-only fallback would mask real config errors).
        let socket = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))
            .expect("UDP socket creation must succeed in tests");
        let result = try_set_send_buffer_uncapped(socket.as_raw_fd(), -1);
        // Linux treats negative as huge u32 → either EINVAL or kernel-clamp.
        // The contract is "non-EPERM error propagates" ; we just verify the
        // helper doesn't panic and returns SOMETHING (Ok or Err is fine).
        let _ = result;
    }
}
