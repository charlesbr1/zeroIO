## Kernel & version requirements

The Linux backend probes individual `io_uring` capabilities. This page
also lists design baselines for the planned facade and other platforms.

### Design baselines

| Platform | Version | Hard requirement reason |
|---|---|---|
| Linux | **6.7** | `IORING_OP_FUTEX_WAIT` for cross-process wakeup |
| macOS | **14 Sonoma** | `__ulock_wait2` semantics + `kqueue` modern flags |
| Windows | **10 1809** | RIO + IOCP combination + `WaitOnAddress` |

The proposed `Io::new()` reports an unsupported baseline with
`IoError::KernelTooOld { required, found }`. For example:

```
io_uring IORING_OP_FUTEX_WAIT requires Linux >= 6.7, but detected Linux 5.15.0.
Upgrade your kernel.
```

We don't fall back to older interfaces. There is no `epoll` mode on Linux. If
you're stuck on a kernel below 6.7, this library is not for you ; use what
your kernel supports.

### Linux feature × kernel matrix

These are the io_uring features we use and the kernel they landed in. All
present in 6.7+ ; we don't drop below.

| Feature | Kernel | What it enables |
|---|---|---|
| `IORING_OP_RECVMSG` / `SENDMSG` | 5.5 | UDP I/O via the ring |
| `IORING_REGISTER_BUFFERS` | 5.6 | Pre-registered TX buffers |
| `IORING_OP_PROVIDE_BUFFERS` | 5.7 | First version of provided buffers (deprecated) |
| `IORING_FEAT_FAST_POLL` | 5.7 | No epoll roundtrip on hot socket |
| `IORING_OP_LINKED_TIMEOUT` | 5.5 | Per-op timeout linking |
| `IORING_OP_ACCEPT` | 5.5 | Accept via the ring |
| `IORING_OP_ACCEPT_MULTI` | 5.19 | Multishot accept (one SQE → many CQEs) |
| `IORING_OP_RECV_MULTISHOT` | 6.0 | Multishot recv |
| `IORING_BUF_RING` (`BUF_RING`) | 5.19 | True zero-copy RX, modern provided-buffers |
| `IORING_OP_SENDMSG_ZC` | 6.0 | Zero-copy sendmsg |
| `IORING_SETUP_SQPOLL` | 5.5 | Kernel-side SQ polling |
| `IORING_SETUP_SUBMIT_ALL` | 5.18 | Submit all queued SQEs in one enter |
| `IORING_SETUP_COOP_TASKRUN` | 5.19 | Lower wakeup overhead |
| `IORING_SETUP_DEFER_TASKRUN` | 6.1 | Even lower wakeup overhead |
| `IORING_OP_FUTEX_WAIT` / `WAKE` | **6.7** | **Cross-process wakeup without syscall on wakee** ← our floor |

Kernel ≥ 6.7 is what we test and CI-gate on. Newer kernels enable additional
optimizations (NAPI busy-poll has been stable since 5.x, `IORING_OP_FUTEX*`
in 6.7), and we use them when present.

### What each Linux version brings (6.7 → 6.19)

Capability probe at boot picks up whatever the running kernel supports.
The table is per-version delta — what each release adds on top of the
previous. Versions ship roughly every 9-10 weeks. Sources : `linux-next`
release notes + io_uring CHANGELOG ; mirrored in
[the backend capability probe](../../../src/io/linux_uring/capabilities.rs).

| Kernel | Released | What zero-io picks up |
|---|---|---|
| **6.7** ← floor | Jan 2024 | `IORING_OP_FUTEX_WAIT` / `_WAKE` / `_WAITV` (cross-process wakeup without syscall on wakee), `IORING_SETUP_REGISTERED_FD_ONLY`, `IORING_FEAT_REG_REG_RING` (register registered ring) |
| 6.8 | Mar 2024 | `IORING_OP_INSTALL_FD` (install pre-existing fd into the ring), various NAPI busy-poll fixes |
| 6.9 | May 2024 | `IORING_REGISTER_NAPI` (per-ring NAPI ID for busy-poll), `IORING_SETUP_SINGLE_ISSUER` count bumped to 128 (was 32) |
| 6.10 | Jul 2024 | `IORING_FEAT_RECVSEND_BUNDLE` (vectorized recv/send with multiple buffers in one CQE), `IORING_OP_BIND` / `_LISTEN` (TCP setup via the ring) |
| 6.11 | Sep 2024 | Various perf fixes ; nothing in our hot path |
| 6.12 | Nov 2024 | `IORING_FEAT_MIN_TIMEOUT` (don't wake on absolute timeout if no completions yet — prevents spurious wakeups), multishot timer ops |
| 6.13 | Jan 2025 | `IORING_REGISTER_RESIZE_RINGS` (grow SQ/CQ in-place without recreating the ring — useful for live tuning), `IORING_OP_FIXED_FD_INSTALL` |
| 6.14 | Mar 2025 | Network stack fixes ; nothing in our hot path |
| 6.15 | May 2025 | `IORING_FEAT_NO_IOWAIT` (don't enter iowait state — frees the CPU for other tasks during quiet ticks), `IORING_REGISTER_MEM_REGION` (register a memory region for ZCRX), `IORING_REGISTER_ZCRX_IFQ` (zero-copy RX preview — kernel writes directly into a userspace-pinned region without going through socket buffers) |
| 6.16 | Jul 2025 | ZCRX iteration ; multi-NIC support |
| 6.17 | Sep 2025 | ZCRX maturation, broader NIC driver coverage |
| 6.18 | Nov 2025 | `IORING_SETUP_SQ_REWIND` (rewind SQ tail on submit failure — avoids losing already-prepared SQEs), `IORING_SETUP_CQE_MIXED` (mixed-size CQE for ZCRX, prerequisite for production-ready zero-copy receive) |
| 6.19 | Jan 2026 | (latest stable as of writing — ZCRX continues to mature ; capability probe picks up whatever the running kernel actually supports) |

You don't need to track this table manually. `Io::new()` boot logs name
each capability detected on your machine, and `Io::caps()` returns a
runtime-queryable struct. The takeaway : kernels 6.13+ are noticeably
nicer (live ring resize, no-iowait, ZCRX preview), kernels 6.18+ unlock
production-grade zero-copy RX.

### Detection at boot

`Io::new()` runs a capability probe and logs a one-line report :

```
[zero-io] startup: kernel=6.9.2 io_uring=✓ pbuf_ring=✓ sqpoll=✓ sendmsg_zc=✓ \
                   futex_wait=✓ gso=✓ gro=✓ multishot_accept=✓
```

Any feature that probes `✗` is auto-disabled. We won't silently use a fallback
that breaks the perf story ; we just don't enable that optimization for this
boot. The full capability struct is queryable at runtime via `Io::caps()` if
you need to gate higher-level logic.

### Optional features and their version asks

| Feature | Min kernel | Notes |
|---|---|---|
| AF_XDP backend (`linux-af-xdp`) | 5.4 (we cap at 6.7+ uniformly) | Requires `CAP_NET_ADMIN` and a NIC driver with XDP native mode |
| Userspace TCP stack (`linux-userspace-tcp`) | 5.4 (we cap at 6.7+) | Experimental, AF_XDP-based, FreeBSD-ported |
| kTLS offload (`linux-ktls`) | 5.10 | TLS 1.2/1.3 ; needs OpenSSL or our `rustls` integration |
| `splice` zero-copy (`linux-splice`) | always | Used for HTTPS file serving with kTLS |
| Multicast SSM (`linux-multicast-ssm`) | always | Source-Specific IGMPv3 joins |

### macOS feature × version matrix

| Feature | macOS | Notes |
|---|---|---|
| `__ulock_wait2` (Apple's futex) | 14 Sonoma | For cross-process wakeup |
| `kqueue` `EVFILT_READ` / `WRITE` / `TIMER` | 10.6 (always there) | Core readiness |
| `EVFILT_USER` | 10.6 | User-triggered events |
| `SO_REUSEPORT` | 10.7 | Per-socket multi-shard binding |
| `SO_REUSEPORT_LB` | 14 Sonoma | Load-balanced reuseport variant we exploit |

The proposed macOS baseline centers on `__ulock_wait2` and
`SO_REUSEPORT_LB`. The facade design would use the same error shape as Linux.

### Windows feature × version matrix

| Feature | Windows | Notes |
|---|---|---|
| RIO basic | 8 / Server 2012 | Available since then but feature-poor |
| RIO + IOCP combination | 10 1809 (RS5) | Stable enough for production |
| `WaitOnAddress` (futex-equivalent) | 8 | We use it from 10 1809+ |
| Modern threadpool API | 10 1809 | For shard thread management |

The design targets RIO with IOCP on Windows 10 version 1809 and Windows
Server 2019 or later.

### Summary

Linux is the current build and test platform. The macOS and Windows sections describe proposed backend requirements. See the [platform roadmap](13-tiers.md) for implementation status.
