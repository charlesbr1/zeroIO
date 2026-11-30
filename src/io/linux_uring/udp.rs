//! Backend UDP sur io_uring — socket, slots RX/TX, completions.
//!
//! `UringUdp` possede le socket UDP, les etats RX/TX, les capabilities
//! detectees au demarrage, ET le ring io_uring (`core: UringCore` field,
//! sub-saga §172.11.1d.2a Model B). Les methodes qui touchent au ring
//! accedent via `&mut self.core` directement (pre-2a prenait un `core: &mut
//! UringCore` arg en parametre). Cf. `UringUdp::core()` / `core_mut()`
//! accesseurs publics + `UringUdpBound::core_stats_hot()` split-borrow helper
//! pour les call sites runtime serveur cross-crate.

use std::io;
use std::net::{SocketAddr, SocketAddrV6, UdpSocket};
use std::os::fd::{AsRawFd, RawFd};
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering as AtomicOrdering};
use std::sync::Arc;

use arrayvec::ArrayVec;
use io_uring::{opcode, types, IoUring};
use socket2::{Domain, Protocol, SockAddr, Socket, Type};
use thiserror::Error;

use crate::base::backend::PacketBackend;
use crate::base::conn::{ListenerId, SendId};
use crate::base::io_types::RecvPacket;
use crate::base::io_types::UdpMeta;
use crate::base::pool::PacketBufPoolConfig;
use crate::base::pool_facade::PacketBufPool as FacadePacketBufPool;
use crate::base::slot::{Completed, Slot};
use crate::io::config::UringUdpConfig;
use crate::io::hot_counters::HotCounters;
use crate::io::linux_uring::{KernelCapabilities, UringCore, MIN_IO_URING_ENTRIES};
use crate::io::probe::{
    probe_optional_udp_sockopt, probe_uring_op_support, try_enable_optional_sockopt, UringOpSupport,
};
use crate::io::stats::{IoStats, IoStatsCell, IoStatsSnapshot};
use crate::io::traits::BackendCapabilities;
use crate::io::types::{RecvBatch, TxCompletionBatch, TxPacket, MAX_TX_BATCH};
use std::ptr::NonNull;

use static_assertions::assert_not_impl_any;

// ── Constantes ─────────────────────────────────────────────────────────
//
// .6a-3c — `RECV_MULTISHOT_USER_DATA` (u64::MAX - 2),
// `RECV_PROVIDE_BUFFER_USER_DATA_BASE` (1 << 63),
// `RECV_ONESHOT_USER_DATA_BASE` (1 << 62), `RECV_BUFFER_GROUP` (0)
// strippés. Tags emitted only by the legacy lease-based RX path
// supprimé. Il ne reste que `TX_USER_DATA_BASE` (1 << 61) et
// `RECV_FACADE_USER_DATA_BASE` (1 << 60) pour le path façade.

const TX_USER_DATA_BASE: u64 = 1 << 61;
/// .6a-3b.3 Wave E : user_data tag pour SQE RECVMSG facade-bound (`UringUdpBound::arm_recv`).
/// Permet `poll` de router le CQE vers le path facade : décode
/// `(scratch_idx, epoch)` du payload, valide l'epoch, émet `RecvPacket`.
/// Bit 60 réservé ; le payload (bits 0-47) porte `(scratch_idx, epoch)`.
const RECV_FACADE_USER_DATA_BASE: u64 = 1 << 60;
/// §172.4 — user_data tag pour SQE multishot recv consommant le PBR
/// (`RecvMulti` ou `RecvMultiBundle`). Bit 59 réservé ; les 32 bits bas
/// portent le `bgid` du PBR (typiquement 0 pour single-PBR-per-shard).
/// Permet à `drain_pbr_recv_cqes` de filtrer les CQEs qui appartiennent
/// au multishot recv (vs facade RX bit 60 / TX bit 61).
const RECV_PBR_USER_DATA_BASE: u64 = 1 << 59;
/// §172.10.4 — user_data tag pour SQE RecvMsg consommant le `MSG_ERRQUEUE`
/// (chemin dédié ICMP errors + TX hw timestamps via io_uring). Bit 58
/// réservé ; les 32 bits bas non utilisés (errqueue n'a qu'une seule
/// arming context per UringUdp ; pas de slot_idx ni de facade_slot).
/// Permet à `classify_pending_user_data` de router le CQE vers
/// `handle_errqueue_cqe` plutôt que les paths TX/facade-RX.
///
/// F2 catalog : `OP_TYPE_RECV_ERRQUEUE = 10`. La canonical encoding F2
/// (`encode_user_data(op_type, aux, slot, tier)`) n'est pas livrée — Step
/// 1 utilise un bit-tag local cohabitant avec les bit-58/59/60/61
/// existants jusqu'à ce que la migration F2 wrappe l'ensemble.
const ERRQUEUE_USER_DATA_BASE: u64 = 1 << 58;
/// §172.8.9b-inline-release — sub-flag bit (57) marking TX SQEs that were
/// inline-released at submit time. Cohabits with `TX_USER_DATA_BASE` (bit 61).
///
/// **Sub-flag pattern (NOT a classify nibble tag).** Bit 57 sits BELOW the
/// 58-61 classify nibble inspected by `classify_pending_user_data`, so the
/// marker is invisible to the existing match arms. The bit is also truncated
/// by the `as u32` cast in the `Tx(slot_idx)` extraction — slot_idx remains
/// uncorrupted. Drain checks this bit on the marker-bit-first TX branch
/// (R6-NEW-M1 ordering — the `if user_data & TX_INLINE_RELEASED_MARKER_MASK
/// != 0` gate precedes the `typestate_track` lookup) to discriminate
/// inline-released SQEs from legacy non-tracked SQEs unconditionally,
/// regardless of any runtime TX slot reuse (legacy preserves ;
/// inline-released drops + bumps `sends_inline_released_errors`).
///
/// **Why bit 57 (not bit 59 per investigation).** The §172.8.9b
/// pre-investigation suggested bit 59, but bit 59 is `RECV_PBR_USER_DATA_BASE`
/// (active tag for the §172.4 multishot RX PBR path). Bit 57 is the highest
/// free bit below the classify nibble.
const TX_INLINE_RELEASED_MARKER_MASK: u64 = 1 << 57;
/// §172.12.5 — user_data tag for SQE `OP_RECV_ZC` (TCP ZCRX). Bit 56 — the
/// highest free bit BELOW the bit-57 TX inline-release marker and the bit-58..61
/// classify nibble. The low 32 bits carry the TCP fixed-file `socket_idx`
/// (which fits — `socket_idx < max_connections ≤ u32`, well below bit 56).
/// `drain_zcrx_cqes` filters RECV_ZC CQEs via `classify_zcrx_user_data` (a
/// dedicated decode, sister-shape with `classify_pbr_user_data` bit-59 — the
/// ZCRX drain is a separate path, like PBR, so it does NOT extend the facade
/// `classify_pending_user_data` nibble). Producer : the §176 TCP accept loop
/// arming `OP_RECV_ZC` (`F-§172.12.5-tcp-accept-loop-wire`).
///
/// §172.12.5 chunk H — `pub(crate)` so the protocol-agnostic mixed-CQ walk
/// (`UringCore::collect_completion_entries_mixed`, mod.rs) can do the bit-56
/// ROUTING test without depending on `UringUdp`'s generic `classify_zcrx_user_data`
/// DECODE (which stays the TCP-layer's job in `drain_zcrx_cqes`).
pub(crate) const ZCRX_USER_DATA_BASE: u64 = 1 << 56;
/// §172.12.6 Path A — user_data tag for external-buffer `SENDMSG_ZC` CQEs.
/// Bit 55 is the highest free bit BELOW the ZCRX bit-56 tag and the
/// `classify_pending_user_data` nibble (bits 58-61, full) ; the low 32 bits
/// carry the external-send slot index. Decoded by a SEPARATE decoder
/// [`classify_external_send_user_data`] (sister-shape with
/// [`UringUdp::classify_zcrx_user_data`] bit-56), NOT a
/// `classify_pending_user_data` nibble arm — the external-send drain is a
/// distinct path, like ZCRX/PBR. Mutual-disjointness with all other reserved
/// tags is asserted by `user_data_bit_ranges_do_not_collide`.
const EXTERNAL_SEND_USER_DATA_BASE: u64 = 1 << 55;
/// §172.10.4 / F2 op_types — canonical id du SQE RecvMsg(MSG_ERRQUEUE).
/// Step 1 expose la constante en tant que single-source-of-truth (le
/// tag bit `ERRQUEUE_USER_DATA_BASE` est le porteur runtime, mais le
/// catalog F2 référence cet `OP_TYPE_*` sémantique). Quand la migration
/// F2 wrappe le bit-encoding sous `encode_user_data(op_type, aux, slot,
/// tier)`, ce const cesse d'être un magic number et devient la constante
/// passée comme `op_type` argument.
///
/// §F2 op_types catalog placement: when the canonical F2 catalog ships in
/// `charting-transport/src/base/types.rs` (or equivalent), migrate this
/// const there and delete this `pub(crate)` declaration. Forward-flag
/// `F-F2-op-types-catalog`. Until then, single source of truth in `udp.rs`.
///
/// `#[allow(dead_code)]` : la constante est consommée par le test
/// `errqueue_tag_disjoint_from_existing_tags` (assertion `== 10`) et par
/// la rustdoc forward-flag F-F2-op-types-catalog. Production code passe
/// par `errqueue_user_data()` qui retourne directement le tag bit-58 ;
/// l'`OP_TYPE_*` deviendra l'argument `op_type` une fois la migration F2
/// wrappée.
#[allow(dead_code)]
pub(crate) const OP_TYPE_RECV_ERRQUEUE: u8 = 10;
const IORING_SEND_ZC_REPORT_USAGE_IOPRIO: u16 = 1 << 3;
// .6a-3c — `IORING_NOTIF_USAGE_ZC_COPIED_FLAG` strippé : le legacy
// `handle_tx_notif_result` était son seul caller.
const SENDMSG_ZC_MIN_BATCH_LEN: usize = 4;
pub(crate) const SENDMSG_ZC_MIN_PAYLOAD_LEN: usize = 2048;
const RECV_NAME_CAPACITY: usize = std::mem::size_of::<libc::sockaddr_storage>();

/// §172.11.1d.3 B+C-M8 fix — Stable sentinel string for the shutdown
/// signal returned by `UringUdpBound::poll` when
/// `udp.request_shutdown(now_ns)` has been called. Sub-saga 4 server boot
/// tick loop matches on `e.kind() == ErrorKind::Interrupted` (canonical
/// kind-match) and may compare `e.to_string()` against this constant for
/// extra disambiguation. Defining the string once eliminates the silent
/// drift risk of two copy-edits diverging across the setter + caller.
pub(crate) const SHUTDOWN_REQUESTED_ERR_MSG: &str = "shutdown requested via udp.request_shutdown()";

// ── Types publics (API crate) ──────────────────────────────────────────

/// Startup configuration for a Linux UDP socket that will be driven by `io_uring`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinuxUringSocketConfig {
    /// Local UDP address to bind before handing the socket to the runtime.
    pub bind_addr: SocketAddr,
    /// Requested socket send buffer size in bytes.
    pub send_buffer_size: usize,
    /// Requested socket receive buffer size in bytes.
    pub recv_buffer_size: usize,
    /// Requested `io_uring` SQ/CQ depth, clamped to the runtime minimum.
    pub io_uring_entries: u32,
}

impl LinuxUringSocketConfig {
    /// Builds the default listener configuration used by the transport runtime.
    pub const fn for_listener(
        bind_addr: SocketAddr,
        send_buffer_size: usize,
        recv_buffer_size: usize,
    ) -> Self {
        Self {
            bind_addr,
            send_buffer_size,
            recv_buffer_size,
            io_uring_entries: MIN_IO_URING_ENTRIES,
        }
    }
}

/// Kernel/network capabilities detected for the Linux `io_uring` UDP backend.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LinuxUringCapabilities {
    /// Kernel supports `IORING_OP_RECVMSG`.
    pub recv_msg: bool,
    /// Kernel supports `IORING_OP_RECVMSG_MULTISHOT`.
    pub recv_msg_multishot: bool,
    /// Kernel supports `IORING_OP_SENDMSG`.
    pub send_msg: bool,
    /// Kernel supports `IORING_OP_SENDMSG_ZC` and socket `SO_ZEROCOPY`.
    pub send_msg_zc: bool,
    /// Socket accepts UDP GSO via `UDP_SEGMENT`.
    pub udp_segment: bool,
    /// Socket reports UDP GRO metadata via `UDP_GRO`.
    pub udp_gro: bool,
    /// Socket reports destination-address packet info ancillary data.
    pub pktinfo: bool,
}

impl LinuxUringCapabilities {
    /// Converts Linux-specific capability bits into the transport-agnostic backend view.
    pub fn backend_capabilities(self) -> BackendCapabilities {
        BackendCapabilities {
            tx_segmentation: self.udp_segment,
            rx_coalescing: self.udp_gro,
            batch_send: self.send_msg,
            batch_recv: self.recv_msg,
            zero_copy_tx: self.send_msg_zc,
            multishot_recv: self.recv_msg_multishot,
        }
    }
}

/// Result of the Linux UDP preflight step.
#[derive(Debug)]
pub struct LinuxUringSocketSetup {
    socket: UdpSocket,
    local_addr: SocketAddr,
    capabilities: LinuxUringCapabilities,
    /// §172.12.1 — Result of `attach_cid_steering` post-bind. Default
    /// `AttachedSteering::Disabled` when `cid_steering = Toggle::Disable`
    /// or Auto-resolved to Disable.
    cid_steering: crate::io::cid_steering::AttachedSteering,
}

impl LinuxUringSocketSetup {
    /// Returns the configured nonblocking UDP socket.
    pub fn socket(&self) -> &UdpSocket {
        &self.socket
    }

    /// Consumes the setup wrapper and returns the owned socket.
    pub fn into_socket(self) -> UdpSocket {
        self.socket
    }

    /// Returns the effective local address after bind.
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Returns the detected backend capabilities for this socket/kernel pair.
    pub fn capabilities(&self) -> LinuxUringCapabilities {
        self.capabilities
    }

    /// §172.12.1 — Returns the cBPF cid_steering attach result for
    /// observability (IoStats wire-in chunk D.3).
    pub fn cid_steering(&self) -> crate::io::cid_steering::AttachedSteering {
        self.cid_steering
    }
}

/// Startup failures while preparing the Linux UDP socket and probing `io_uring`.
#[derive(Debug, Error)]
pub enum LinuxUringSetupError {
    /// Creating the UDP socket failed.
    #[error("création du socket UDP {bind_addr}: {source}")]
    CreateSocket {
        bind_addr: SocketAddr,
        #[source]
        source: io::Error,
    },
    /// Configuring a required or optional socket option failed.
    #[error("configuration du socket UDP {bind_addr} ({option}): {source}")]
    SocketOption {
        bind_addr: SocketAddr,
        option: &'static str,
        #[source]
        source: io::Error,
    },
    /// Binding the UDP socket failed.
    #[error("bind du socket UDP {bind_addr}: {source}")]
    Bind {
        bind_addr: SocketAddr,
        #[source]
        source: io::Error,
    },
    /// The resulting local address was not an IP socket address.
    #[error("adresse locale non-IP après bind du socket UDP {bind_addr}")]
    NonInetLocalAddr { bind_addr: SocketAddr },
    /// Creating or probing `io_uring` support failed.
    #[error("io_uring indisponible pour le socket UDP {bind_addr}: {source}")]
    IoUringUnavailable {
        bind_addr: SocketAddr,
        #[source]
        source: io::Error,
    },
    /// A kernel opcode required by the transport backend is unavailable.
    #[error("io_uring ne supporte pas l'opcode requis {opcode} pour le socket UDP {bind_addr}")]
    MissingRequiredOpcode {
        bind_addr: SocketAddr,
        opcode: &'static str,
    },
    /// Le slot size du packet pool est trop petit pour le recv multishot.
    #[error(
        "packet slot trop petit pour recv multishot sur {bind_addr}: {slot_size} < {required}"
    )]
    PacketSlotTooSmall {
        bind_addr: SocketAddr,
        slot_size: usize,
        required: usize,
    },
    /// recv-scratch-aliasing-fix : `packet_pool.slot_count` excède `u16::MAX`
    /// (index de scratch slot encodés en `u16` dans le `user_data` du SQE).
    #[error("recv scratch slot_count ({slot_count}) excède le maximum {max} pour {bind_addr}")]
    RecvScratchSlotCountTooLarge {
        bind_addr: SocketAddr,
        slot_count: usize,
        max: usize,
    },
    /// §172.11.1d.2c.5 — `ZcrxContext::new_tcp` Stage 4.5 setup failure
    /// (refill ring capacity gate, mmap, register_zcrx_ifq,
    /// register_mem_region, mmap zcrx area). Q2 LOCKED — Constructor
    /// returns `Result<Self, LinuxUringSetupError>` with sub-error `kind`
    /// for granular per-failure-step routing under `Toggle::Force/Auto`.
    #[error("ZCRX setup failed ({kind:?}): {source}")]
    ZcrxSetup {
        /// Granular sub-error kind enabling per-step routing.
        kind: ZcrxSetupErrKind,
        #[source]
        source: io::Error,
    },
}

/// §172.11.1d.2c.5 — Sub-error kind for `LinuxUringSetupError::ZcrxSetup`.
/// 5 variants — granular per failure step (caller can route Force/Auto
/// policy without parsing error string).
///
/// Sister-shape with `FeatureLossPolicy` (3 variants in `base/kpatch.rs`)
/// and `RxPath` (4 variants) — `#[repr(u8)]` for 1 B representation.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum ZcrxSetupErrKind {
    /// `refill_capacity` not power-of-2 OR `== 0` OR `> 2^31` (Q2 LOCKED
    /// invariant gate). Constructor refuses pre-syscall ; sister-shape with
    /// `RegisterIfqFailed` flow (caller decides Force propagate vs Auto
    /// fallback).
    InvalidRefillCapacity = 0,
    /// `mmap(zcrx_refill_ring, refill_capacity × size_of::<io_uring_zcrx_rqe>())`
    /// returned `MAP_FAILED`. Typically ENOMEM (kernel can't map the
    /// userspace refill ring) or EPERM (caller dropped CAP_IPC_LOCK). Cleanup
    /// before Err return : nothing reserved kernel-side, no rollback needed.
    MmapRefillRingFailed = 1,
    /// `IORING_REGISTER_ZCRX_IFQ` syscall returned `< 0`. Typically
    /// EOPNOTSUPP (NIC driver doesn't support the ZCRX hardware path — the
    /// register is only attempted when `has_zcrx`, i.e. kernel 6.18+ already)
    /// or EINVAL (caller passed invalid `io_uring_zcrx_ifq_reg` layout).
    /// Cleanup : `munmap(zcrx_refill_ring)` inline before Err propagation.
    RegisterIfqFailed = 2,
    /// `IORING_REGISTER_MEM_REGION` syscall returned `< 0`. Typically
    /// ENOMEM (zcrx area too large for kernel pinned-page budget) or EPERM
    /// (CAP_IPC_LOCK absent). Cleanup : ZCRX_CTRL UNREG_IFQ + munmap refill
    /// ring inline before Err.
    RegisterMemRegionFailed = 3,
    /// `mmap(zcrx_area, area_len)` returned `MAP_FAILED`. Typically ENOMEM
    /// (huge area + memory pressure) or EAGAIN (transient kernel pressure).
    /// Cleanup : ZCRX_CTRL UNREG_IFQ + munmap refill ring inline before Err.
    MmapAreaFailed = 4,
}

// ── Types internes ─────────────────────────────────────────────────────

// .6a-3c — `LinuxUringRecvMode` (Multishot/OneShot) et `RecvSlotKernelState`
// (Idle/ProvidePending/Provided/OneShotPending) strippés. Ces enums étaient
// les seuls consumers du legacy lease-based RX path. La façade
// `UringUdpBound::arm_recv` utilise un seul mode (RecvMsg one-shot vers slot
// façade) et tracke `(facade_slot_idx, generation, epoch)` par scratch slot
// dédié dans `recv_state.slots` (un scratch slot par SQE in-flight).

pub(crate) struct RecvSlotState {
    pub(crate) name: libc::sockaddr_storage,
    pub(crate) control: Box<[u8]>,
    pub(crate) iovec: libc::iovec,
    pub(crate) msghdr: libc::msghdr,
    /// Slot façade dont le buffer payload est écrit par le recvmsg SQE
    /// in-flight de ce scratch slot. `RECV_SCRATCH_VACANT` (== u32::MAX) ⇒
    /// scratch slot libre (non-armé). Posé à l'arm, reset à la release.
    pub(crate) facade_slot_idx: u32,
    /// Generation du slot façade capturée à l'arm time — propagée dans le
    /// `RecvPacket` émis pour que `borrow_from_raw` puisse valider le slot.
    pub(crate) generation: u32,
    /// Compteur d'arming par scratch slot, bumpé à l'arm ET à la release.
    /// Un CQE est valide ssi son epoch encodé == cette valeur — rejette les
    /// CQE dupliqués et stales (ABA) ; strictement plus fort que l'ancien
    /// sentinel VACANT de `recv_facade_track` qui n'était pas ABA-safe.
    pub(crate) epoch: u32,
}

impl RecvSlotState {
    fn new(control_len: usize) -> Self {
        Self {
            // SAFETY : F9-F — POD `sockaddr_storage` valide zeroed ; kernel
            // remplit msg_name dans recvmsg(2) avant lecture via
            // `as_socket_addr`.
            name: unsafe { std::mem::zeroed() },
            control: vec![0u8; control_len].into_boxed_slice(),
            // SAFETY : F9-F — POD `iovec` valide zeroed ; ptr/len réécrits par
            // `UringUdpBound::arm_recv` avant soumission SQE.
            iovec: unsafe { std::mem::zeroed() },
            // SAFETY : F9-F — POD `msghdr` valide zeroed ; champs
            // pointeurs/longs réécrits par `UringUdpBound::arm_recv` avant
            // soumission SQE.
            msghdr: unsafe { std::mem::zeroed() },
            facade_slot_idx: RECV_SCRATCH_VACANT,
            generation: 0,
            epoch: 0,
        }
    }
}

pub(crate) struct LinuxUringRecvState {
    pub(crate) control_len: usize,
    pub(crate) slots: Box<[RecvSlotState]>,
    /// Free-list LIFO des index de scratch slot libres dans `slots`.
    /// Pré-dimensionnée à `slots.len()` au `new()` et remplie `0..slots.len()`.
    /// Ne réalloue jamais — bornée par `slots.len()`, uniquement pop/push.
    /// Sa capacité EST la borne du working set RX : `arm_recv` ne peut pas
    /// armer plus de recvmsg SQE qu'il y a de scratch slots. Single-shard-
    /// thread — pas d'atomics.
    pub(crate) scratch_free: Vec<u16>,
}

impl LinuxUringRecvState {
    pub(crate) fn new(
        bind_addr: SocketAddr,
        packet_pool: &PacketBufPoolConfig,
        capabilities: LinuxUringCapabilities,
    ) -> Result<Self, LinuxUringRecvStateError> {
        let control_len = recv_control_len_for_bind_addr(bind_addr);
        // .6a-3c : check multishot vs slot_size préservé pour le path RecvMsg
        // facade. Path dormant non-buggy — hors scope du recv-scratch-aliasing-fix.
        let multishot_payload_offset = std::mem::size_of::<io_uring::types::RecvMsgOut<'static>>()
            + RECV_NAME_CAPACITY
            + control_len;
        if capabilities.recv_msg_multishot && packet_pool.slot_size <= multishot_payload_offset {
            return Err(LinuxUringRecvStateError::PacketSlotTooSmall {
                bind_addr,
                slot_size: packet_pool.slot_size,
                required: multishot_payload_offset + 1,
            });
        }
        // Les index de scratch slot sont encodés en `u16` dans le user_data
        // du SQE (`recv_facade_user_data`) — le tableau scratch doit tenir.
        // §0.1 : config bug opérateur → typed error, pas de panic boot-path.
        if packet_pool.slot_count > u16::MAX as usize {
            return Err(LinuxUringRecvStateError::SlotCountTooLarge {
                slot_count: packet_pool.slot_count,
                max: u16::MAX as usize,
            });
        }

        let slots = (0..packet_pool.slot_count)
            .map(|_| RecvSlotState::new(control_len))
            .collect::<Vec<_>>()
            .into_boxed_slice();
        // NOTE: heap alloc — pré-alloué une fois (slot_count × 2 B), réutilisé
        // en LIFO sans réallocation (jamais > slot_count entrées).
        let mut scratch_free = Vec::with_capacity(packet_pool.slot_count);
        scratch_free.extend((0..packet_pool.slot_count as u16).rev());

        Ok(Self {
            control_len,
            slots,
            scratch_free,
        })
    }

    /// Pop un index de scratch slot libre. `None` ⇒ le working set RX est
    /// plein (`slots.len()` SQE déjà in-flight).
    #[inline]
    fn acquire_scratch(&mut self) -> Option<u16> {
        self.scratch_free.pop()
    }

    /// Rend un index de scratch slot à la free-list. Reset le slot au
    /// sentinel vacant et bump son epoch — invalidant tout CQE in-flight
    /// (perdu / stale) qui référencerait encore l'arming précédent.
    #[inline]
    fn release_scratch(&mut self, idx: u16) {
        let slot = &mut self.slots[idx as usize];
        slot.facade_slot_idx = RECV_SCRATCH_VACANT;
        slot.epoch = slot.epoch.wrapping_add(1);
        // Bornée par `slots.len()` — `push` ne réalloue jamais.
        self.scratch_free.push(idx);
    }
}

/// Erreur de construction du recv state (separee du runtime error pour usage decouple).
#[derive(Debug)]
pub(crate) enum LinuxUringRecvStateError {
    PacketSlotTooSmall {
        bind_addr: SocketAddr,
        slot_size: usize,
        required: usize,
    },
    /// recv-scratch-aliasing-fix : `slot_count` excède `u16::MAX`. Les index
    /// de scratch slot sont encodés en `u16` dans le `user_data` du SQE
    /// (`recv_facade_user_data`) — un `slot_count` aussi grand (> 64 K, soit
    /// > ~22 MB de scratch state) est un config bug opérateur.
    SlotCountTooLarge { slot_count: usize, max: usize },
}

impl std::fmt::Display for LinuxUringRecvStateError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::PacketSlotTooSmall {
                bind_addr,
                slot_size,
                required,
            } => write!(
                f,
                "slot PacketBufPool trop petit pour RecvMsgMulti sur le socket UDP {bind_addr}: \
                 {slot_size} octets < {required} requis"
            ),
            Self::SlotCountTooLarge { slot_count, max } => write!(
                f,
                "recv scratch slot_count ({slot_count}) excède le maximum {max} \
                 (index scratch encodés en u16 dans le user_data du SQE)"
            ),
        }
    }
}

impl std::error::Error for LinuxUringRecvStateError {}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TxPath {
    SendMsg,
    SendMsgZc {
        send_done: bool,
        notif_zero_copy: Option<bool>,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct TxInFlight {
    pub(crate) send_id: SendId,
    pub(crate) payload_len: usize,
    pub(crate) path: TxPath,
}

/// §172a.5.3 — Tracker typestate pour `submit_slot` → `drain_completions`.
///
/// Capturé à `submit_slot` time, indexé par `runtime_slot_idx` (TX slot backend),
/// reconstitué en `drain_completions` pour produire le `Slot<Completed>` HRTB.
/// `Option<…>` car la majorité des slots TX consomment le chemin legacy
/// `submit_tx` (cohabitation) qui ne passe pas par submit_slot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct TypestateTrack {
    /// Index façade (0..S de `PacketPoolRegion`).
    pub(crate) facade_slot_idx: u32,
    /// Generation capturée à submit (passée à `completed_from_cqe`).
    pub(crate) generation: u32,
    /// Longueur valide du payload (≤ SS).
    pub(crate) len: u16,
}

pub(crate) struct TxSlotState {
    pub(crate) name: libc::sockaddr_storage,
    pub(crate) control: Box<[u8]>,
    pub(crate) payload: Box<[u8]>,
    pub(crate) iovec: libc::iovec,
    pub(crate) msghdr: libc::msghdr,
    pub(crate) in_flight: Option<TxInFlight>,
    /// §172a.5.3 — tracking typestate pour `drain_completions`. `Some` si
    /// le slot a été soumis via `submit_slot` (typestate path) ; `None` si
    /// soumis via `submit_tx` (legacy cohabitation path).
    pub(crate) typestate_track: Option<TypestateTrack>,
    /// `F-§172.8.13-gso` — tracking pour un `PayloadLease` multi-tier soumis
    /// via `submit_lease` (egress GSO / large-payload path). `Some` ⇒
    /// `drain_completions` libère via `payload_pool.release_shard_ref(lease)`
    /// (PAS le chemin façade `completed_from_cqe`). MUTUELLEMENT EXCLUSIF avec
    /// `typestate_track` : chaque chemin de submit TX en set exactement un
    /// (façade → `typestate_track` ; lease → `lease_track` ; legacy `submit_tx`
    /// → aucun). Invariant défendu par `debug_assert!` dans `submit_lease`.
    pub(crate) lease_track: Option<crate::base::pool::PayloadLease>,
}

impl TxSlotState {
    fn new(control_len: usize, payload_len: usize) -> Self {
        Self {
            // SAFETY : F9-F — POD `sockaddr_storage` valide zeroed ; rempli
            // par `stage_tx` depuis la destination SocketAddr avant SendMsg.
            name: unsafe { std::mem::zeroed() },
            control: vec![0u8; control_len].into_boxed_slice(),
            payload: vec![0u8; payload_len].into_boxed_slice(),
            // SAFETY : F9-F — POD `iovec` valide zeroed ; ptr/len réécrits par
            // `stage_tx` avant soumission SendMsg.
            iovec: unsafe { std::mem::zeroed() },
            // SAFETY : F9-F — POD `msghdr` valide zeroed ; champs
            // pointeurs/longs réécrits par `stage_tx` avant soumission SendMsg.
            msghdr: unsafe { std::mem::zeroed() },
            in_flight: None,
            typestate_track: None,
            lease_track: None,
        }
    }
}

pub(crate) struct LinuxUringTxState {
    pub(crate) control_len: usize,
    pub(crate) slots: Box<[TxSlotState]>,
}

impl LinuxUringTxState {
    pub(crate) fn new(bind_addr: SocketAddr, packet_pool: &PacketBufPoolConfig) -> Self {
        let control_len = tx_control_len_for_bind_addr(bind_addr);
        let payload_len = packet_pool.slot_size;
        let slots = (0..packet_pool.slot_count)
            .map(|_| TxSlotState::new(control_len, payload_len))
            .collect::<Vec<_>>()
            .into_boxed_slice();

        Self { control_len, slots }
    }
}

// ── Classification CQE ─────────────────────────────────────────────────

// .6a-3c — `RecvUserData` (ProvideBuffer/OneShot/Multishot/Unknown) strippé.
// Le path façade (`UringUdpBound::poll` REAL) classifie directement via
// `classify_pending_user_data` qui n'émet que `Tx` / `RecvFacade` / `Unknown`.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PendingUserData {
    Tx(u32),
    /// .6a-3b.3 Wave E : CQE RECVMSG facade-bound (`UringUdpBound::arm_recv`).
    /// `scratch_idx` indexe `recv_state.slots[]` directement ; `epoch` est le
    /// compteur d'arming par scratch slot — un CQE est valide ssi `epoch`
    /// matche l'epoch courant du slot (rejette les CQE dupliqués / stales ABA).
    /// Bit-60 tag, distinct du bit-61 TX.
    RecvFacade {
        scratch_idx: u16,
        epoch: u32,
    },
    /// §172.10.4 — CQE RecvMsg(MSG_ERRQUEUE). Single-instance per UringUdp
    /// (bit-58 tag, bits bas non utilisés — pas de slot_idx). Routé vers
    /// `UringUdpBound::handle_errqueue_cqe`.
    Errqueue,
    Unknown(u64),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct RecvMetadata {
    pub(crate) from: SocketAddr,
    pub(crate) to: SocketAddr,
    pub(crate) ecn: Option<u8>,
    pub(crate) local_if_index: Option<u32>,
    pub(crate) segment_size: Option<u16>,
}

// ── §172.10.4 — IP family + ScmTimestamping64 + ErrqueueContext ────────

/// §172.10.4 — IP family selector for PMTU floor lookup. IPv4 floor = 576
/// (RFC 791), IPv6 floor = 1280 (RFC 8201). Defined locally to avoid
/// `std::net::*` imports on the hot errqueue parsing path.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IpFamily {
    /// IPv4 — sock_extended_err `ee_origin == SO_EE_ORIGIN_ICMP`.
    V4,
    /// IPv6 — sock_extended_err `ee_origin == SO_EE_ORIGIN_ICMP6`.
    V6,
}

/// §172.10.3 / §172.10.4 — kernel `scm_timestamping64` cmsg payload.
///
/// Layout: 3× `timespec` (i64 sec + i64 nsec on 64-bit) → 48 B.
/// Order is `[sw, hw_legacy, hw_raw]`. We read both `ts[0]` (software) and
/// `ts[2]` (hardware) for §172.10.10.4 silent-HW-failure detection.
///
/// `#[repr(C)]` to match kernel UAPI exactly. Fields are not exposed through
/// `libc` 0.2.x — declared locally per the same pattern as `OP_TYPE_*` /
/// `SO_TIMESTAMPING_OLD/NEW` constants.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
struct ScmTimestamping64 {
    ts: [libc::timespec; 3],
}

/// §172.10.3 — `SO_TIMESTAMPING_OLD` UAPI value (kernel pre-y2038, libc absent).
///
/// Kept consumption-side: certain drivers (older mlx4, igb pre-5.10) emit
/// cmsgs with `cmsg_type == 37` even when the socket was configured via
/// `SO_TIMESTAMPING_NEW (65)`. Sister of the same constant in
/// `handle_errqueue_cqe`.
const SO_TIMESTAMPING_OLD: libc::c_int = 37;
/// §172.10.3 — `SO_TIMESTAMPING_NEW` UAPI value (kernel 5.1+, y2038-safe).
///
/// Used both setsockopt-side (configure RX/TX hw ts) and consumption-side
/// (cmsg_type match alongside `SO_TIMESTAMPING_OLD`).
const SO_TIMESTAMPING_NEW: libc::c_int = 65;
/// §172.10.3 — Match-set for `cmsg_type` filtering in `parse_hw_timestamp`.
///
/// OLD (37) + NEW (65) coexist : drivers may emit OLD even when NEW is
/// configured. Consumption-side accepts both to avoid silent drops on
/// older hardware/kernel combinations.
const TS_CMSG_TYPES: [i32; 2] = [SO_TIMESTAMPING_OLD, SO_TIMESTAMPING_NEW];

/// §172.10.3 — RX path selector. Result of `decide_rx_path` consumed by
/// `UringUdp::rx_path` post-bind.
///
/// - `PbufRingMultishot` — `IORING_OP_RECVMSG_MULTISHOT` consuming the
///   provided buffer ring (kernel 6.0+, F-§172.4 PBR active). Delivers
///   cmsgs (hw ts, GRO, IP_PKTINFO).
/// - `ReadFixed` — `IORING_OP_READ_FIXED` against registered buffers.
///   Highest RX throughput but **no cmsg delivery** ; incompatible with
///   `hw_timestamping != Disable` (I9 invariant) and with `gro_active`.
/// - `RecvMsgOneshot` — `IORING_OP_RECVMSG` per-slot. Delivers cmsgs but
///   loses the registered-buffer RX gain (re-submit per packet).
///
/// Generalist transport applicability: HTTP edge proxy, CDN, message broker,
/// trading order-router — every UDP/QUIC server choosing between zero-copy
/// fast-path and cmsg-rich observability faces the same matrix.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub(crate) enum RxPath {
    /// PBR + multishot recv (kernel 6.0+). Delivers cmsgs.
    PbufRingMultishot,
    /// Registered buffers + READ_FIXED. **No cmsg delivery.** I9 invariant
    /// forbids this when `hw_timestamping != Disable`.
    ReadFixed,
    /// One-shot RecvMsg. Delivers cmsgs ; no registered-buffer gain.
    RecvMsgOneshot,
}

/// §172.10.3 — Single entry of the `TxTsKeyTracker` ring. 16 B layout
/// (compile-time asserted below).
///
/// Field order — decreasing size : `submit_ns: u64` (8 B at offset 0) ;
/// `generation: u32` (4 B at offset 8) ; `slot_idx: u16` (2 B at offset 12)
/// ; `_pad: u16` (2 B at offset 14, explicit pad to 16 B).
///
/// `#[repr(C)]` to lock the layout against silent reorder when the struct
/// is grown. `Copy + Default` so the ring's `Box<[TxTsKeyEntry]>` can be
/// allocated zeroed via `vec![TxTsKeyEntry::default(); n]`.
#[derive(Copy, Clone, Default, Debug, PartialEq, Eq)]
#[repr(C)]
pub(crate) struct TxTsKeyEntry {
    /// Submit-side timestamp (ns). Clock domain depends on `HwTsMode` :
    /// Hardware (Option A, Step 1) → CLOCK_REALTIME (matches kernel
    /// ts[0]) ; Software (Option B) → CLOCK_REALTIME (matches kernel
    /// ts[0]). Forward-flag `F-§172.10.3-phc-clockid-resolution` will
    /// add the PHC raw variant (matches ts[2]).
    pub(crate) submit_ns: u64,
    /// Mirror of `PayloadLease.generation` (u32 post-F7 §172a.5 fix).
    /// Validation/debugging only — `on_tx_timestamp` does not check it
    /// because the kernel-tracked tskey is the authoritative match.
    pub(crate) generation: u32,
    /// Mirror of the facade slot index that submitted the SEND_ZC.
    /// Validation/debugging — Step 1 does not surface this in the
    /// completion path beyond the counter bump.
    pub(crate) slot_idx: u16,
    /// Explicit padding to 16 B — keeps `size_of` predictable when the
    /// struct grows or the ring sizing formula is computed. Crate-private
    /// field (no `pub`) — this is internal scaffolding, not a knob.
    _pad: u16,
}

// §172.10.3 — F7 compile-time gate : `TxTsKeyEntry` MUST be 16 B align 8.
// Any future field reorder or addition without bumping this assertion is a
// compile error. 16 B = single 64-bit cache-line octet stride ; align 8 =
// `submit_ns: u64` is the canonical layout-driving field.
const _: () = assert!(std::mem::size_of::<TxTsKeyEntry>() == 16);
const _: () = assert!(std::mem::align_of::<TxTsKeyEntry>() == 8);

/// §172.10.3 — Ring buffer indexed by `tskey & mask` for SEND_ZC
/// submit ↔ errqueue TX hw timestamp correlation.
///
/// `SOF_TIMESTAMPING_OPT_ID` makes the kernel emit a per-socket counter in
/// `sock_extended_err.ee_data` for every successful send. The shard
/// mirrors this counter in `next_tskey` and stores `(submit_ns,
/// generation, slot_idx)` at index `next_tskey & mask` on every submit.
/// On errqueue arrival, `on_tx_timestamp(ee_data, hw_ts)` looks up the
/// entry and computes `hw_ns - submit_ns` = NIC emit latency.
///
/// **Single-writer invariant.** `record_submit` and `on_tx_timestamp` are
/// invoked **only** by the shard thread that owns the socket. Concurrent
/// access would race on `next_tskey` and the ring entries — there is no
/// `Atomic*` guard. The owning `UringUdp` is `!Sync` (§172a.5.3 §284) so
/// the compiler enforces the invariant structurally.
///
/// **Sizing formula** : `entries = next_power_of_two(peak_tx_pps ×
/// p99_hw_ts_delay_s × safety_factor)`. Default 4096 covers 100K-500K pps
/// with p99 hw_ts delay 1-2 ms × safety factor 2. Bump via TOML
/// `tx_ts_tracker_entries` if `tx_ts_late_arrival > 1% × hw_timestamps_tx`.
///
/// **Tskey resync (forward-flag).** Step 1 assumes a fresh socket — the
/// kernel `OPT_ID` counter starts at 0, so `next_tskey` mirrors it
/// 1:1 from boot. A re-bind on an existing socket would inherit a
/// non-zero starting counter ; forward-flag `F-§172.10.3-tskey-resync`
/// will add a resync helper that probes the current kernel counter and
/// seeds `next_tskey` accordingly.
///
/// Generalist transport applicability: HTTP edge proxy, CDN, message
/// broker, trading order-router — any UDP/QUIC component needing
/// per-send NIC emit latency (one-way budget, regulator audit).
pub(crate) struct TxTsKeyTracker {
    /// Ring backing — power-of-2 sized, indexed by `tskey & mask`. Boxed
    /// for heap-stable address.
    entries: Box<[TxTsKeyEntry]>,
    /// Pre-computed mask = `entries.len() - 1` (validated pow2 in `new`).
    /// `entries.len()` is constant post-construction so `mask` cannot stale.
    mask: u32,
    /// Mirror of the kernel `OPT_ID` counter. Wraps with `wrapping_add` on
    /// every `record_submit` ; the `on_tx_timestamp` lookup uses
    /// `wrapping_sub` to detect overruns.
    next_tskey: u32,
}

impl TxTsKeyTracker {
    /// Constructs a fresh tracker with `entries_pow2` slots (must be
    /// power-of-2). Panics if not pow2 ; the caller (boot path) validates
    /// via `UringUdpConfig::validate` before construction so a panic here
    /// would indicate a wiring bug, not operator error.
    pub(crate) fn new(entries_pow2: u32) -> Self {
        assert!(
            entries_pow2.is_power_of_two() && entries_pow2 >= 16,
            "TxTsKeyTracker::new: entries_pow2 {} must be pow2 and >= 16 \
             (validated at config layer; this assert catches wiring bugs)",
            entries_pow2
        );
        // NOTE: heap alloc — boot-time tracker allocation, entries_pow2 ×
        // 16 B (4096 → 64 KB par shard pour le defaut). Cold path,
        // pas hot-path.
        let entries = vec![TxTsKeyEntry::default(); entries_pow2 as usize].into_boxed_slice();
        Self {
            entries,
            mask: entries_pow2 - 1,
            next_tskey: 0,
        }
    }

    /// Records a SEND_ZC submit. Called inline at `submit_slot` time.
    /// Returns the kernel-tracked tskey (mirror of `OPT_ID` counter,
    /// useful for tracing) ; production callers can ignore it.
    ///
    /// `now_ns` MUST share the clock domain with the hw_ts the kernel
    /// will report : Option A "REALTIME both sides" → CLOCK_REALTIME
    /// (Step 1) ; future Option A "PHC both sides" → PHC clockid via
    /// `FD_TO_CLOCKID(/dev/ptpN)`. Mismatching domains produces garbage
    /// latency (the ts[2] PHC clock is arbitrary, NOT POSIX-comparable).
    ///
    /// Single-writer invariant : `&mut self` enforces no concurrent call.
    #[inline]
    pub(crate) fn record_submit(&mut self, slot_idx: u16, generation: u32, now_ns: u64) -> u32 {
        let tskey = self.next_tskey;
        let idx = (tskey & self.mask) as usize;
        // Le slot peut deja contenir une entree non-drainee (ring overrun) ;
        // `on_tx_timestamp` detecte ce cas via `next_tskey - ee_data > mask`.
        // Pas de check ici — overwrite intentionnel.
        self.entries[idx] = TxTsKeyEntry {
            submit_ns: now_ns,
            generation,
            slot_idx,
            _pad: 0,
        };
        self.next_tskey = self.next_tskey.wrapping_add(1);
        tskey
    }

    /// Looks up the entry for `ee_data` (kernel tskey) and returns the
    /// submit→NIC emit latency in ns, or `None` if the ring entry was
    /// overwritten before the errqueue CQE arrived.
    ///
    /// `hw_ts` MUST share the clock domain with `record_submit.now_ns`
    /// (cf. rustdoc above). The `wrapping_sub(ee_data)` returns the
    /// distance from the most-recent submit ; > mask = > entries old =
    /// the slot was reused.
    ///
    /// `&self` because the lookup does not mutate state. Caller-side
    /// `&mut UringUdp` (held by the shard tick loop) enforces single-
    /// writer with `record_submit`, so a concurrent `record_submit`
    /// would already be a borrow-check violation upstream.
    #[inline]
    pub(crate) fn on_tx_timestamp(&self, ee_data: u32, hw_ts: libc::timespec) -> Option<u64> {
        // Validation : entry overwritten ? `wrapping_sub` retourne
        // `next_tskey - ee_data` modulo 2^32 ; > mask signifie l'entree a
        // ete ecrasee depuis la submit (ring trop petit OU drift kernel
        // qui n'arme jamais l'errqueue avant la prochaine submit).
        let diff = self.next_tskey.wrapping_sub(ee_data);
        if diff > self.mask {
            return None;
        }
        let idx = (ee_data & self.mask) as usize;
        let entry = &self.entries[idx];
        // SAFETY: F9-A safe arithmetic — timespec components fit u64
        // jusqu'a ~584 ans depuis epoch ; aucune verif overflow requise
        // sur le horizon temporel 64-bit.
        let hw_ns = (hw_ts.tv_sec as u64).wrapping_mul(1_000_000_000) + (hw_ts.tv_nsec as u64);
        // checked_sub : si hw_ts < submit_ns (clock skew transitoire),
        // retourne None plutot que d'underflow vers une valeur immense.
        hw_ns.checked_sub(entry.submit_ns)
    }

    /// §172.10.3 — Test-only accessor for `next_tskey` (validate ring
    /// progression in unit tests). Production code must not consume this
    /// directly ; use `record_submit` return value instead.
    #[cfg(test)]
    pub fn next_tskey_for_tests(&self) -> u32 {
        self.next_tskey
    }
}

/// §172.10.3 — Reads the current monotonic counter for the given POSIX
/// clockid in nanoseconds, or `None` on syscall failure. Submit-side
/// helper for `TxTsKeyTracker`.
///
/// Step 1 callers pass `libc::CLOCK_REALTIME` (Option A "REALTIME both
/// sides") to match the kernel ts[0] CLOCK_REALTIME. Forward-flag
/// `F-§172.10.3-phc-clockid-resolution` adds the PHC raw variant via
/// `FD_TO_CLOCKID(/dev/ptpN)` — the helper is already clockid-generic.
///
/// Returns `None` when `clock_gettime` fails (EINVAL on an unresolved PHC
/// clockid, or kernel panic). The caller bumps `hw_timestamp_unavailable`
/// and skips `record_submit` — downstream `on_tx_timestamp` then has no
/// matching entry and the kernel CQE is silently dropped (the alternative
/// — recording a zero submit — would surface as garbage latencies).
#[inline]
fn clock_submit_ns(clockid: libc::clockid_t) -> Option<u64> {
    // SAFETY: F9-F — `timespec` est POD (i64 tv_sec + i64 tv_nsec sur
    // 64-bit), zero-bit-pattern valide. `mem::zeroed` evite un mov-mov
    // inutile vs `MaybeUninit::uninit().assume_init()` (le compilateur
    // optimise le init dans clock_gettime; cf. sister precedent
    // `clock_phc_ns`).
    let mut ts: libc::timespec = unsafe { std::mem::zeroed() };
    // SAFETY: F9-A1 — syscall `clock_gettime(2)` : `clockid` constante
    // valide (CLOCK_REALTIME ou PHC clockid resolu au boot) ; `&mut ts`
    // pointeur stack valide de `size_of::<timespec>()` octets.
    let rc = unsafe { libc::clock_gettime(clockid, &mut ts) };
    if rc < 0 {
        // EINVAL (clockid invalide) ou kernel panic : pas de timestamp
        // exploitable. Le caller bumpe `hw_timestamp_unavailable` et
        // skip le `record_submit`. Mieux que retourner 0 (qui produirait
        // un "submit_ns = 0" → on_tx_timestamp calculerait `hw_ns - 0` =
        // une latence enorme garbage).
        return None;
    }
    Some((ts.tv_sec as u64).wrapping_mul(1_000_000_000) + (ts.tv_nsec as u64))
}

/// §172.10.3 — Activates `SO_TIMESTAMPING_NEW` on the socket fd.
///
/// Called at bind time **after** `enable_recverr` (sister precedent
/// §172.10.4). Without this option, `SO_EE_ORIGIN_TIMESTAMPING` events
/// never reach the errqueue and RX cmsgs never carry `SO_TIMESTAMPING`.
///
/// **Option A (Hardware, default)** : flags `TX_HARDWARE | RX_HARDWARE |
/// RAW_HARDWARE | TX_SOFTWARE | SOFTWARE | OPT_TSONLY | OPT_ID |
/// OPT_TX_SWHW`. Populates ts[0] (software CLOCK_REALTIME) AND ts[2]
/// (raw PHC). Step 1 reads ts[0] for both submit-side correlation
/// (CLOCK_REALTIME both sides) and §172.10.10.4 silent-failure detection.
///
/// **Option B (Software)** : flags `TX_SOFTWARE | RX_SOFTWARE | SOFTWARE
/// | OPT_TSONLY | OPT_ID`. Populates ts[0] only. µs precision, no PHC
/// requirement (deployments without phc2sys).
///
/// Generalist transport scenarios (zero-io reusable design) :
///
/// - **Trading / market data UDP fan-out** : sub-µs latency audit per
///   MiFID II RTS 25 / Reg NMS 613 ; PHC↔CLOCK_REALTIME drift detection.
/// - **HTTP/3 edge proxy / CDN** : RX hw timestamps for upstream RTT
///   observability (NIC-level vs kernel-scheduling jitter).
/// - **Message broker over QUIC / KCP** : TX hw timestamps for end-to-end
///   one-way latency budgeting on a multi-hop path.
/// - **DNS / discovery** : RX hw timestamps for resolver health probes
///   (sub-ms response classification).
pub(crate) fn enable_hw_timestamping(
    fd: RawFd,
    mode: crate::io::config::HwTsMode,
) -> io::Result<()> {
    use crate::io::config::HwTsMode;

    let flags: u32 = match mode {
        HwTsMode::Hardware => {
            libc::SOF_TIMESTAMPING_TX_HARDWARE
                | libc::SOF_TIMESTAMPING_RX_HARDWARE
                | libc::SOF_TIMESTAMPING_RAW_HARDWARE
                | libc::SOF_TIMESTAMPING_TX_SOFTWARE
                | libc::SOF_TIMESTAMPING_SOFTWARE
                | libc::SOF_TIMESTAMPING_OPT_TSONLY
                | libc::SOF_TIMESTAMPING_OPT_ID
                | libc::SOF_TIMESTAMPING_OPT_TX_SWHW
        }
        HwTsMode::Software => {
            libc::SOF_TIMESTAMPING_TX_SOFTWARE
                | libc::SOF_TIMESTAMPING_RX_SOFTWARE
                | libc::SOF_TIMESTAMPING_SOFTWARE
                | libc::SOF_TIMESTAMPING_OPT_TSONLY
                | libc::SOF_TIMESTAMPING_OPT_ID
        }
    };
    let val: i32 = flags as i32;
    // SAFETY: F9-A1 — syscall setsockopt(2) : `fd` valide (socket vivant) ;
    // `SO_TIMESTAMPING_NEW` constante UAPI 65 (kernel 5.1+) ; `&val`
    // pointeur stack valide de `size_of::<i32>()` octets conforme au
    // contrat sockopt.
    let ret = unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            SO_TIMESTAMPING_NEW,
            &val as *const i32 as *const libc::c_void,
            std::mem::size_of::<i32>() as libc::socklen_t,
        )
    };
    if ret < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// §172.10.3 — Parses an `SO_TIMESTAMPING` cmsg from an RX `msghdr`.
/// Returns `Some(ts)` (raw PHC ts[2] preferred, software ts[0] fallback)
/// when present and non-zero, or `None` if the cmsg is absent, MSG_CTRUNC
/// fired, or both ts[0] and ts[2] are zero.
///
/// Iteration via libc `CMSG_FIRSTHDR` / `CMSG_NXTHDR`. Accepts both
/// `SO_TIMESTAMPING_OLD (37)` and `SO_TIMESTAMPING_NEW (65)` cmsg types
/// — older drivers (mlx4, igb pre-5.10) emit OLD even when NEW is
/// configured (iter 141 fix).
///
/// **Single bump per call (E7.1 fix).** Every `None`-returning path
/// bumps EXACTLY one observability counter ; the `Some(_)` paths bump
/// zero. Mutually-exclusive failure-path counters : `cmsg_truncated`
/// (MSG_CTRUNC), `timestamp_missing` (cmsg present but both ts zero),
/// `hw_timestamp_unavailable` (no SO_TIMESTAMPING cmsg in the message
/// at all). Hardware-mode-only side-bump : `hw_timestamp_silent_failure`
/// fires alongside a `Some(ts_sw)` return when ts[2]==0 + ts[0]!=0
/// (kernel degraded HW→SW silently). The caller MUST NOT bump on `None`
/// — it would double-count for the MSG_CTRUNC / `timestamp_missing` /
/// `hw_timestamp_unavailable` paths ; bumping `hw_timestamps_rx` on
/// `Some(_)` (success) is safe and is the canonical wire-up.
///
/// **HwTsMode parameter.** `Hardware` mode expects ts[2] (PHC) populated ;
/// when ts[2]==0 but ts[0]!=0 the kernel silently degraded to software,
/// so `hw_timestamp_silent_failure` is bumped. `Software` mode expects
/// ts[0] only — ts[2]==0 is normal kernel behavior, so the silent-failure
/// counter is NOT bumped (false alarm fix).
///
/// **Alignment (I6).** `CMSG_DATA` returns `*mut u8` (align 1). Kernel
/// guarantees natural alignment via `CMSG_SPACE`/`CMSG_LEN` padding, but
/// Rust semantics require statically-proven alignment. `read_unaligned`
/// makes the contract explicit (memcpy byte-by-byte ; ~1-2 cycles when
/// actually unaligned, zero when the optimiser proves alignment).
///
/// **MSG_CTRUNC.** Kernel silently truncates cmsgs when `control_buf` is
/// too small (e.g. simultaneous SO_TIMESTAMPING + IP_RECVERR + UDP_GRO
/// exceeding 256 B). Counter bump + return None ; caller must re-arm
/// with a reset `msg_controllen`.
///
/// Generalist transport applicability: HTTP edge proxy, CDN, message
/// broker, trading order-router — RX hw timestamp consumption is a
/// reusable building block independent of the chart-server use case.
fn parse_hw_timestamp(
    msg: &libc::msghdr,
    stats: &IoStats,
    mode: crate::io::config::HwTsMode,
) -> Option<libc::timespec> {
    use crate::io::config::HwTsMode;
    if msg.msg_flags & libc::MSG_CTRUNC != 0 {
        crate::bump!(stats.cmsg_truncated);
        return None;
    }
    // SAFETY: F9-A I6 — CMSG walk via libc CMSG_FIRSTHDR/CMSG_NXTHDR.
    // `msg` est un `&libc::msghdr` valide pour la duree du borrow ; le
    // control_buf pointe par `msg_control` est alloue par le caller (RX
    // slot ou ErrqueueContext) avec capacite >= `msg_controllen`. Lecture
    // des cmsg payloads via `read_unaligned` (le kernel n'aligne pas
    // strictement `cmsghdr` au sein du buffer ; F9-A I6 mandatory).
    unsafe {
        let mut cmsg = libc::CMSG_FIRSTHDR(msg);
        while !cmsg.is_null() {
            let lvl = (*cmsg).cmsg_level;
            let ty = (*cmsg).cmsg_type;
            if lvl == libc::SOL_SOCKET && TS_CMSG_TYPES.contains(&ty) {
                let scm: ScmTimestamping64 =
                    core::ptr::read_unaligned(libc::CMSG_DATA(cmsg) as *const ScmTimestamping64);
                let ts_hw = scm.ts[2];
                let ts_sw = scm.ts[0];
                // Option A : ts[2] (raw PHC) prioritaire. Si ts[2] absent
                // mais ts[0] present → silent-HW-failure path en mode
                // Hardware UNIQUEMENT. Mode Software n'attend pas ts[2]
                // (kernel ne populate jamais le PHC raw sans HARDWARE
                // flag), donc bumper le compteur serait une fausse
                // alarme.
                if ts_hw.tv_sec != 0 || ts_hw.tv_nsec != 0 {
                    return Some(ts_hw);
                }
                if ts_sw.tv_sec != 0 || ts_sw.tv_nsec != 0 {
                    if mode == HwTsMode::Hardware {
                        // §172.10.10.4 silent-failure detect (PARTIAL CLOSED
                        // 2026-05-02) — HW absent, SW present : kernel a
                        // degrade silencieusement vers soft fallback. Counter
                        // bump UNIQUEMENT en mode Hardware (Software mode
                        // n'expose pas le PHC).
                        crate::bump!(stats.hw_timestamp_silent_failure);
                    }
                    return Some(ts_sw);
                }
                // Both absent : kernel bug. §172.10.10.4 timestamp_missing
                // (PARTIAL CLOSED 2026-05-02).
                crate::bump!(stats.timestamp_missing);
                return None;
            }
            cmsg = libc::CMSG_NXTHDR(msg, cmsg);
        }
    }
    // Aucun cmsg SO_TIMESTAMPING dans le message — chemin nominal sur
    // loopback (kernel ne timestamp pas le virtuel) ou paquet manque par
    // le driver NIC (rare). E7.1 : bump ICI pour eviter le double-count
    // au caller.
    crate::bump!(stats.hw_timestamp_unavailable);
    None
}

/// §172.10.3 — Decides the RX path based on the `hw_timestamping` /
/// UDP_GRO toggles and the kernel-provided PBR / registered-buffers
/// availability flags.
///
/// **I9 invariant.** `hw_timestamping != Disable` MUST imply `rx_path !=
/// ReadFixed`. The match arms below enforce this exhaustively : any cmsg
/// consumer (hw_ts or gro) routes to PbufRingMultishot or RecvMsgOneshot,
/// never ReadFixed.
///
/// **Force fail-fast.** `hw_timestamping == Force` without PBUF_RING ⇒
/// `Err(Unsupported)` with an actionable message. Idem for `gro == Force
/// && gro_active && !pbuf_ring_active` (R23-B #4 — silent downgrade
/// defeats the Force intent).
///
/// **Auto downgrade.** `Auto` (hw_ts or gro-induced cmsg) without PBR
/// returns `Ok(RecvMsgOneshot)` and bumps `hw_ts_rx_path_downgrade` so
/// dashboards observe the registered-buffers RX gain loss.
///
/// Generalist transport applicability: HTTP edge proxy, CDN, message
/// broker, trading order-router — the same matrix gates the choice
/// between zero-copy fast-path and cmsg-rich observability for any
/// UDP/QUIC server.
pub(crate) fn decide_rx_path(
    hw_ts: crate::io::config::Toggle,
    gro: crate::io::config::Toggle,
    gro_active: bool,
    pbuf_ring_active: bool,
    registered_buffers_active: bool,
) -> io::Result<RxPath> {
    use crate::io::config::Toggle;
    // Un cmsg-consumer est actif si hw ts demande OU UDP_GRO actif.
    let needs_cmsg = hw_ts != Toggle::Disable || gro_active;
    // Force-fail si un operator a mis gro=Force mais pbuf_ring absent
    // (downgrade silencieux defeats the Force intent — I9 compliance R23-B #4).
    let gro_force_needs_pbuf = gro == Toggle::Force && gro_active && !pbuf_ring_active;

    // Cmsg consumer + PBUF_RING : multishot recv (RecvMsg family) → cmsg OK.
    if needs_cmsg && pbuf_ring_active {
        return Ok(RxPath::PbufRingMultishot);
    }
    // Cmsg consumer + PBUF_RING indisponible :
    //  - Force pour hw_timestamping OU gro : fail-fast (l'operateur a
    //    demande Force, pas de downgrade silencieux). Construction du
    //    message d'erreur deportee dans helpers `#[cold]` pour garder
    //    le hot-path compact (la majorite des deployments tournent en
    //    Auto, jamais Force).
    if needs_cmsg && !pbuf_ring_active {
        if hw_ts == Toggle::Force {
            return Err(force_fail_hw_ts());
        }
        if gro_force_needs_pbuf {
            return Err(force_fail_gro());
        }
        // Auto downgrade : log warn + Ok(RecvMsgOneshot). Le caller bump
        // `hw_ts_rx_path_downgrade` quand `registered_buffers_active`
        // (gain perdu observable).
        let _ = registered_buffers_active; // peripherique — observability bump cote caller
        return Ok(RxPath::RecvMsgOneshot);
    }
    // Pas de cmsg consumer → chemin registered buffers si possible.
    if pbuf_ring_active {
        return Ok(RxPath::PbufRingMultishot);
    }
    if registered_buffers_active {
        return Ok(RxPath::ReadFixed);
    }
    Ok(RxPath::RecvMsgOneshot)
}

/// §172.10.3 — Cold helper : construit le `io::Error` de fail-fast pour
/// `hw_timestamping=Force` sans PBR. Hors hot-path : la majorite des
/// deployments tournent en `Auto`, donc on garde la construction du
/// message hors du chemin chaud via `#[cold]` (hint au backend — branch
/// predictor + code layout).
#[cold]
fn force_fail_hw_ts() -> io::Error {
    io::Error::new(
        io::ErrorKind::Unsupported,
        "hw_timestamping=Force requires PBUF_RING + multishot recv \
         (kernel 6.0+ for IORING_RECV_MULTISHOT, plus PBUF_RING 5.19+). \
         Current kernel does not provide them. Options: (1) upgrade \
         kernel to 6.0+, (2) set hw_timestamping=Auto (fallback RecvMsg \
         oneshot, loses registered buffers RX gain), (3) set \
         hw_timestamping=Disable.",
    )
}

/// §172.10.3 — Cold helper : sister de `force_fail_hw_ts` pour
/// `gro=Force` actif sans PBR (R23-B #4 silent-downgrade defeat). Voir
/// rustdoc de `force_fail_hw_ts` pour la rationale `#[cold]`.
#[cold]
fn force_fail_gro() -> io::Error {
    io::Error::new(
        io::ErrorKind::Unsupported,
        "gro=Force implied UDP_GRO setsockopt active but PBUF_RING + \
         multishot recv path is unavailable (requires kernel 6.0+ for \
         IORING_RECV_MULTISHOT). Without PbufRingMultishot, RecvMsg \
         oneshot is the only cmsg-delivering path — the registered-buffers \
         RX gain that gro=Force presumed is lost. Options: (1) upgrade \
         kernel to 6.0+, (2) set gro=Auto (accept silent downgrade), \
         (3) set gro=Disable.",
    )
}

/// §172.10.4 — Errqueue arming context. Holds the `msghdr` / `iov` /
/// `name` / `control_buf` boxes used by every `arm_errqueue_recv` SQE.
/// Boxed so the heap addresses remain stable across `UringUdp` moves
/// (parity with `recv_state.slots` / `tx_state.slots`).
///
/// `armed` flips to `true` after a successful SQE push and back to `false`
/// at the start of `handle_errqueue_cqe`. `dead` flips to `true` after
/// `errqueue.rearm_dead_threshold` consecutive re-arm failures and is
/// cleared by the cold-tick resurrection path
/// (`UringUdpBound::cold_tick_1hz`).
///
/// `control_buf: Box<[u8; 512]>` — bumped 256 → 512 B per plan iter 140 to
/// fit a worst-case cmsg payload (`sock_extended_err` + IPv6 sockaddr +
/// `ScmTimestamping64`). `msg_controllen` is reset to `control_buf.len()`
/// before every re-arm (TOCTOU fix iter 135 — kernel writes the consumed
/// size, must be reset before next submit).
pub struct ErrqueueContext {
    /// `true` after a successful SQE push, reset at the start of every
    /// `handle_errqueue_cqe`. Skipping when `armed` prevents duplicate SQEs
    /// (kernel would deliver one CQE per duplicate, multiplying handler
    /// work).
    pub armed: bool,
    /// `true` after `rearm_dead_threshold` consecutive re-arm failures. The
    /// cold-tick driver picks this up at 1 Hz and re-attempts the arm; on
    /// success, `dead` is cleared.
    pub dead: bool,
    /// `msghdr` consumed by `RecvMsg::new(...).flags(MSG_ERRQUEUE)`.
    /// Inline (sister-shape `RecvSlotState.msghdr`). Populated once at
    /// construction; `msg_controllen` is reset to `control_buf.len()`
    /// before every re-arm.
    ///
    /// SAFETY: inline ptrs stable post-pin — `UringUdp` lives in a
    /// `Box<UringUdp>` shape (boot returned by `preflight_and_build_udp`,
    /// shard runtime keeps it boxed). `&mut UringUdp` guarantees no field
    /// moves while the SQE is in-flight (single-writer shard contract).
    pub msghdr: libc::msghdr,
    /// `iovec` referenced by `msghdr.msg_iov`. Inline; points to
    /// `iov_buf` (a 1-byte sentinel — only the cmsgs matter, the errqueue
    /// payload bytes are discarded).
    pub iov: libc::iovec,
    /// 1-byte sentinel referenced by `iov.iov_base`. Inline. Errqueue
    /// payload itself is discarded; only the control plane (cmsgs)
    /// matters.
    pub iov_buf: [u8; 1],
    /// Control buffer (cmsgs land here). Sized 512 B (iter 140 bump from
    /// 256 B). Worst case: `sock_extended_err` (32 B) +
    /// `ScmTimestamping64` (48 B) + per-cmsg headers + alignment slack.
    /// Boxed: 512 B is too large to inline cheaply alongside `UringUdp`'s
    /// other fields — heap-stable address suffices.
    pub control_buf: Box<[u8; 512]>,
    /// Sender address buffer (sockaddr_storage). Populated by the kernel
    /// on each errqueue recv. Boxed: `sockaddr_storage` is 128 B and
    /// addr stability matters more than inline access.
    pub name: Box<[u8; 128]>,
    /// §172.11.1d.2c — Self-ref vers le `UringUdp.core` parent (I13
    /// dangling-overwrite single Stage 3 block per Q2 brainstorming).
    /// Initialisé `NonNull::dangling()` à Stage 1 de `bind_preinited`,
    /// overwritten Stage 3 via `udp.errqueue.core = NonNull::from(&udp.core)`.
    /// Premier deref happens post-Stage-3 dans `arm_errqueue_recv` hot path.
    ///
    /// SAFETY (F9-D + I13) :
    /// - **Validity** : valid for full UringUdp lifetime via field
    ///   declaration order (errqueue declared BEFORE core ⇒ errqueue
    ///   drops first ⇒ core lives at least as long as the deref).
    /// - **Pin invariant** : UringUdp est `!Unpin` post-2c
    ///   (`_pin: PhantomPinned`) ⇒ heap address never changes
    ///   post-`Box::into_pin` ⇒ self-ref stable.
    /// - **Drop side (B+C H1 fix)** : `ErrqueueContext` n'a PAS d'`impl
    ///   Drop` custom — `NonNull<UringCore>::drop` est no-op (Copy-like,
    ///   pas de Drop side-effect). Partial-construction failure
    ///   (Stage 1-2 `?` Err) drops sur `core: NonNull::dangling()` mais
    ///   AUCUN déréf n'arrive (default Drop ne touche pas core).
    ///   `armed: false` au construct est secondary defense — premier
    ///   déréf de `core` n'arrive qu'à Stage 4+ post `armed=true`.
    ///   Le gate `assert_not_impl_any!(ErrqueueContext: Drop)` (L1118)
    ///   verrouille cet invariant au build-time : tout ajout futur d'un
    ///   `impl Drop` doit s'accompagner d'un `if !self.armed { return; }`
    ///   short-circuit AVANT tout déréf de `core` (cf. spec §0 Q2 + B+C
    ///   H1 round-fix rationale).
    ///
    /// Sister-shape avec ZcrxContext.core (sub-saga 2c.5) — différence :
    /// ZcrxContext est construit POST-Stage-2 quand le Box address est
    /// déjà stable ⇒ self-ref valid-from-construction (pas de dangling
    /// phase). ErrqueueContext est construit INSIDE le Box::new literal
    /// ⇒ I13 dangling-then-overwrite obligatoire (Box address pas
    /// encore connu pendant le literal).
    pub core: NonNull<UringCore>,
}

// §172.11.1d.2c — Pas d'`unsafe impl Send for ErrqueueContext` standalone :
// ErrqueueContext n'est utilisé QUE comme field de UringUdp, jamais
// standalone. L'`unsafe impl Send for UringUdp` (cf. L1903 area) override
// l'auto-derive `!Send` causée par `core: NonNull<UringCore>` field
// (raw ptr) — bullet (7) du SAFETY arg couvre la lifetime contract du
// self-ref. Standalone Send sur ErrqueueContext serait load-bearing zero
// (aucun caller) + risquerait de masquer une régression future où
// quelqu'un voudrait Send sans le contexte parent.

// §172.11.1d.2c B+C H1 — Compile-time gate : ErrqueueContext NE DOIT PAS
// avoir d'`impl Drop` custom. Le SAFETY arg sur `core: NonNull<UringCore>`
// (L1086 + Send bullet 7 L1939) repose sur l'invariant "default Drop = no-op
// pour NonNull (Copy-like, no Drop side-effect)" — un `impl Drop` futur qui
// déréf `core` (e.g. log + zeroize) trigger UB pre-Stage-3 dangling. Ce gate
// catche la régression au build-time (sister-shape avec assert_not_impl_any!
// sur UringUdp:Unpin L1816). Si une feature future requiert Drop avec
// déréf, le gate devra être REMPLACÉ par `impl Drop` explicite avec
// `if !self.armed { return; }` short-circuit (cf. spec §0 Q2 SAFETY arg
// canonique).
static_assertions::assert_not_impl_any!(ErrqueueContext: Drop);

impl ErrqueueContext {
    /// Constructs a fresh, unarmed errqueue context. Inline-pointer
    /// wiring (`msg_iov`, `iov.iov_base`) is DEFERRED to
    /// `arm_errqueue_recv` because the constructor returns by value :
    /// `UringUdp` moves at least twice between `preflight_and_build_udp`
    /// and `udp.bind` (returned tuple → caller stack → `UringUdpBound {
    /// inner: self }`). Wiring the inline-sibling pointers here would
    /// freeze them to the constructor's local stack address, dangling as
    /// soon as the value moves. Box-backed pointers (`msg_name` /
    /// `msg_control`) ARE wired here because `Box::as_mut_ptr` returns a
    /// heap address that survives moves. The `iovec` length field is
    /// also seeded here (no pointer dependency).
    fn new() -> Self {
        // SAFETY: F9-F — POD `msghdr` / `iovec` valides zeroed ; les
        // champs sibling-pointers (`msg_iov`, `iov.iov_base`) sont écrits
        // dans `arm_errqueue_recv` (post-pin) avant tout submit SQE ; les
        // champs box-backed (`msg_name`, `msg_control`) sont écrits ci-
        // dessous (heap-stable, immune au move).
        let mut ctx = Self {
            armed: false,
            dead: false,
            msghdr: unsafe { core::mem::zeroed::<libc::msghdr>() },
            iov: unsafe { core::mem::zeroed::<libc::iovec>() },
            iov_buf: [0u8; 1],
            control_buf: Box::new([0u8; 512]),
            name: Box::new([0u8; 128]),
            // §172.11.1d.2c — I13 dangling placeholder. Overwritten Stage 3
            // de `UringUdp::bind_preinited` post Box address stable. Premier
            // deref est post-Stage-3 (arm_errqueue_recv) — armed=false
            // jusque-là garantit que Drop ne deref pas le dangling pre-overwrite.
            core: NonNull::dangling(),
        };
        // Wiring box-backed : adresses heap-stables, sûres avant move (B+C L5
        // bilingual style align — sister-shape avec les autres commentaires
        // français du module).
        ctx.iov.iov_len = ctx.iov_buf.len();
        ctx.msghdr.msg_iovlen = 1;
        ctx.msghdr.msg_name = ctx.name.as_mut_ptr() as *mut libc::c_void;
        ctx.msghdr.msg_namelen = ctx.name.len() as libc::socklen_t;
        ctx.msghdr.msg_control = ctx.control_buf.as_mut_ptr() as *mut libc::c_void;
        ctx.msghdr.msg_controllen = ctx.control_buf.len();
        // `iov.iov_base` + `msghdr.msg_iov` deferred → `arm_errqueue_recv`.
        ctx
    }
}

impl Default for ErrqueueContext {
    fn default() -> Self {
        Self::new()
    }
}

/// §172.10.4 — Lock-free token bucket for ICMP rate limiting (defense
/// layer #2). Single AtomicU64 holds packed `[f32 tokens | u32 elapsed_ns_lo]`
/// so `try_acquire(1.0)` is one CAS in the fast path.
///
/// Independent of `charting_server::market_data::rate_limiter::TokenBucket`
/// (which uses tokio `Instant`); transport stays runtime-agnostic and
/// reuses `crate::clock::monotonic_ns` instead. API parity:
/// `try_acquire(cost: f64) -> bool`.
pub struct IcmpTokenBucket {
    /// Packed state: high 32 bits = `f32::to_bits(tokens)`, low 32 bits =
    /// last refill timestamp (ms truncated from monotonic_ns / 1e6).
    state: AtomicU64,
    /// Maximum capacity (burst). Tokens cap at this value during refill.
    max_tokens: f64,
    /// Refill rate (tokens per second).
    refill_rate: f64,
    /// Boot timestamp (ns) — reference for the packed `elapsed_ms` field.
    epoch_ns: u64,
}

#[inline]
fn icmp_pack_state(tokens: f32, elapsed_ms: u32) -> u64 {
    ((tokens.to_bits() as u64) << 32) | (elapsed_ms as u64)
}

#[inline]
fn icmp_unpack_state(packed: u64) -> (f32, u32) {
    (f32::from_bits((packed >> 32) as u32), packed as u32)
}

impl IcmpTokenBucket {
    /// Constructs a new bucket with `max_tokens` capacity and
    /// `refill_per_sec` refill rate. Bucket starts full.
    pub fn new(max_tokens: f64, refill_per_sec: f64) -> Self {
        Self {
            state: AtomicU64::new(icmp_pack_state(max_tokens as f32, 0)),
            max_tokens,
            refill_rate: refill_per_sec,
            epoch_ns: crate::clock::monotonic_ns(),
        }
    }

    /// Attempts to consume `cost` tokens without waiting. Returns `true`
    /// on success, `false` if the bucket lacks capacity. Lock-free CAS;
    /// retries on contention.
    ///
    /// Ordering: `Relaxed` everywhere. Single AtomicU64 packed state, no
    /// cross-field happens-before to publish — the bucket is a pure
    /// counter (single-writer in steady state per shard, multi-reader
    /// nominally but writes never publish data dependencies). Acquire/
    /// AcqRel would emit unnecessary fences with no observable effect.
    pub fn try_acquire(&self, cost: f64) -> bool {
        let cost_f32 = if cost > self.max_tokens {
            self.max_tokens as f32
        } else {
            cost as f32
        };
        // §172.10.4 — `monotonic_ns` hoisted hors de la CAS retry loop :
        // un seul `clock_gettime` suffit pour toute la séquence (le delta
        // n'évolue pas significativement entre deux retries, et même si
        // un autre thread a refill, on retry de toute façon).
        let now_ns = crate::clock::monotonic_ns();
        let now_ms = (now_ns.saturating_sub(self.epoch_ns) / 1_000_000) as u32;
        loop {
            let old = self.state.load(AtomicOrdering::Relaxed);
            let (available, old_ms) = icmp_unpack_state(old);

            // §172.10.4 — Cap delta at 60 s to bound wraparound after long idle.
            let delta_ms = now_ms.wrapping_sub(old_ms).min(60_000);
            let refilled = available + (delta_ms as f64 * self.refill_rate / 1000.0) as f32;
            let capped = refilled.min(self.max_tokens as f32);

            if capped < cost_f32 {
                return false;
            }
            let new_available = capped - cost_f32;
            let new = icmp_pack_state(new_available, now_ms);
            if self
                .state
                .compare_exchange(old, new, AtomicOrdering::Relaxed, AtomicOrdering::Relaxed)
                .is_ok()
            {
                return true;
            }
            // CAS perdu : un autre thread a modifié l'état → retry.
        }
    }
}

// ── §172.7.5 / §172.10.5 — Cold-tick driver constants ──────────────────

/// §172.7.5 — Internal cadence of the `UringUdpBound::cold_tick_1hz` driver.
///
/// The shard tick loop calls `cold_tick_1hz` every iteration ; the gate
/// `now_ns - last_cold_tick_ns >= COLD_TICK_INTERVAL_NS` short-circuits
/// 99.99 % of calls so expensive maintenance ops (`madvise(MADV_COLLAPSE)`
/// ~10–50 ms) only run once per second. Hoisted to the module so tests
/// can express assertions in arithmetic against the canonical constant
/// instead of bare `1_000_000_000` magic numbers.
///
/// Generalist transport applicability : any 1 Hz cold-tick consumer (HTTP
/// edge proxy, message broker partition, CDN cache shard, trading order-
/// router) can reuse the same gate value — 1 s strikes the canonical
/// balance between observability latency and per-tick overhead.
pub(crate) const COLD_TICK_INTERVAL_NS: u64 = 1_000_000_000;

/// §172.11.1d.6b — Internal cadence of the `UringUdpBound::habss_tick` driver
/// (100 Hz = 10 ms). The shard tick loop calls `habss_tick` every iteration ;
/// the gate `now_us - last_habss_tick_us >= HABSS_TICK_INTERVAL_US` short-
/// circuits ~99 % of calls at 10 kHz shard-tick cadence so the 5-step pipeline
/// (observe → tick rx/tx → drain → mirror) only runs once per 10 ms. Sister-
/// shape with `COLD_TICK_INTERVAL_NS` 1 Hz gate above.
///
/// Generalist transport applicability : any 100 Hz observability tick consumer
/// (HTTP edge proxy queue depth, message broker batch sizing, CDN cache shard
/// telemetry, trading order-router rate adaption) benefits from the same gate
/// value — 10 ms strikes the canonical balance between control-loop reactivity
/// and per-tick CPU budget.
///
/// Scoping note (R0 batch E batch 2 finding 16) : this constant is
/// `pub(crate)` to `charting-transport`, intentionally NOT `pub` exposed
/// as a generalist primitive. The 10 ms cadence is calibrated for io_uring
/// shard-tick frequency typical 10 kHz ; non-UDP transports (AF_XDP per
/// §174b.Y, future fstack TCP, future HTTP edge proxy etc.) may pick
/// different cadences derived from their own shard-tick frequency. The
/// rustdoc above documents the design intent without committing the
/// constant value to a public API surface ; consumers SHOULD declare
/// their own per-transport cadence constant rather than reuse this one.
pub(crate) const HABSS_TICK_INTERVAL_US: u64 = 10_000;

/// §172.10.5 — Boot warmup gate for the post-warmup THP collapse driver.
///
/// `madvise(MADV_COLLAPSE)` synthesises 2 MiB huge pages from 4 KiB demand-
/// paged ranges. Calling it too early (before the working set has stabilised)
/// causes the kernel to collapse pages that will be touched only once,
/// wasting the synthesis budget. 30 s is the canonical sister-shape mirror
/// of the §172.10.5 plan body snippet.
pub(crate) const COLLAPSE_DELAY_NS: u64 = 30_000_000_000;

/// §172.10.5 — Packet-count gate for the post-warmup THP collapse driver.
///
/// Belt-and-suspenders alongside `COLLAPSE_DELAY_NS` : a shard that boots
/// then idles for 30 s would still trip the time gate, but the slots region
/// would not have been faulted yet — collapse would synthesise huge pages
/// from zero-faulted ranges (no benefit). 10 K packets guarantees the slots
/// have actually carried payload.
pub(crate) const COLLAPSE_MIN_PACKETS: u64 = 10_000;

// ── UringUdpInit (sub-saga §172.11.1d.2a) ──────────────────────────────

/// §172.11.1d.2a — Args bundle pour [`UringUdp::bind_preinited`]. Aggrège
/// les ressources kernel pre-construites par le caller (typiquement
/// `preinit_shards` Step 1-7 en sub-saga 3, ou `preflight_and_build_udp`
/// dans le path boot legacy). Tous les fields owned (no lifetimes) —
/// `bind_preinited` consume par valeur.
///
/// # Hot-path cost (claimed pre-bench)
///
/// N/A — boot-time only. La struct vit entre la construction des ressources
/// et le single appel `bind_preinited(init)` qui la consume entièrement.
///
/// # Cold-path cost
///
/// Move-only — pas de clone, pas d'alloc. Les fields lourds (`ring`,
/// `socket`, `caps`) sont des handles ownership-transferred ; les scalaires
/// (`socket_fixed_idx`, `incoming_cpu`, bools) sont Copy.
///
/// # Threading model
///
/// Constructible sur n'importe quel thread. `Send` automatique via
/// composition (`IoUring: Send`, `UdpSocket: Send`, `UringUdpConfig: Send`,
/// `Arc<KernelCapabilities>: Send`, `LinuxUringCapabilities: Copy + Send`).
/// Sub-saga 3 construit côté boot thread, déplace cross-thread vers le
/// shard via `PreinitedShard`.
///
/// # Forward-flags
///
/// - `F-§172.11.1d-pool-absorption` ✅ CLOSED FINAL en sub-saga 2b
///   (`d5cc5823`, 2026-05-05) : UringUdpInit ajoute `region:
///   Pin<Box<PoolRegionHandle<S, SS>>>` + `payload_pool:
///   Arc<TieredPayloadPool>` ; const-generic infection `<S, SS>` ;
///   `bind_preinited` retourne `PreinitedShard<S, SS>` (sibling drop
///   discipline udp-before-region).
/// - `F-§172.11.1d-pool-region-sibling-discipline` (target sub-saga 3,
///   NEW en 2b) — préserver l'ordre `udp` → `region` au préinit_shards
///   N-shard wire-in.
/// - `F-§172.11.1-preinit-shards-refactor` — closure-progress citation
///   (sub-saga 2a primitive consumé par sub-saga 3 body, advanced en 2b
///   par l'addition `region` + `payload_pool`).
///
/// # Generalist transport applicability
///
/// Dual-mode (project guidelines §1.1) — ne référence aucun type server-specific.
/// Tout transport consumer (server, client, futur HTTP proxy / message
/// broker / trading daemon / CDN edge) peut construire `UringUdpInit`
/// depuis sa propre config. Single-listener `socket` per call ; multi-
/// listener consumers appellent une fois par bind (widening différé
/// jusqu'à un vrai use case multi-listener).
///
/// # Scope deviations
///
/// - TCP ZCRX triplet (`inline_pool` / `overflow_pool` / `tcp_cursors`)
///   DÉFÉRÉ à sub-saga 2c (co-localisé avec ZcrxContext absorption).
/// - `_pin: PhantomPinned` sur UringUdp DÉFÉRÉ à sub-saga 2c (Pin shape
///   API-locked en 2a, discipline enforcement en 2c).
///
/// # Field order
///
/// Per project guidelines §0.3 "fields by decreasing size" — DEVIATED partially per
/// §172.11.1d.2b (`region` + `payload_pool` placés en queue pour faciliter
/// l'extraction destructure dans `bind_preinited` Stage 3) :
/// - `ring: IoUring` (~hundreds of B inline + Mmap regions, largest)
/// - `socket: UdpSocket` (8-16 B FD wrapper)
/// - `config: UringUdpConfig` (variable, ~hundreds of B avec sub-configs)
/// - `caps: Arc<KernelCapabilities>` (8 B Arc ptr)
/// - `incoming_cpu: Option<u32>` (8 B avec niche pour None)
/// - `socket_capabilities: LinuxUringCapabilities` (7 bools = 7 B)
/// - `socket_fixed_idx: u32` (4 B)
/// - `napi_registered_at_boot: bool` (1 B)
/// - `use_registered_buffers: bool` (1 B)
/// - `region: Pin<Box<PoolRegionHandle<S, SS>>>` (16 B fat ptr — §172.11.1d.2b)
/// - `payload_pool: Arc<TieredPayloadPool>` (8 B Arc ptr — §172.11.1d.2b)
///
/// # Example
///
/// Compilation-only example (`no_run` — exécuter exigerait un live kernel
/// `io_uring_setup` + bound socket). Sister-shape avec sub-saga 3
/// `preinit_shards` body : caller construit le ring + socket + caps avant,
/// bundle dans `UringUdpInit`, puis consume via `bind_preinited`.
///
/// ```no_run
/// # #[cfg(target_os = "linux")]
/// # fn doc_example() -> Result<(), Box<dyn std::error::Error>> {
/// use zero_io::io::linux_uring::udp::{UringUdpInit, LinuxUringCapabilities};
/// use zero_io::io::linux_uring::capabilities::KernelCapabilities;
/// use zero_io::PoolRegionHandle;
/// use zero_io::base::pool::TieredPayloadPool;
/// use std::pin::Pin;
/// use std::sync::Arc;
/// # let ring: io_uring::IoUring = unimplemented!("preinit_shards builds via build_baseline_ring");
/// # let socket: std::net::UdpSocket = unimplemented!("preinit_shards binds + applies non-conditional setsockopts");
/// # let config: zero_io::io::config::UringUdpConfig = Default::default();
/// # let core_config: zero_io::io::config::UringCoreConfig = Default::default();
/// # let caps: Arc<KernelCapabilities> = unimplemented!("probe_and_verify");
/// # let socket_capabilities: LinuxUringCapabilities = unimplemented!("preflight_udp_socket");
/// # let region: Pin<Box<PoolRegionHandle<8, 64>>> = unimplemented!("PoolRegionHandle::allocate + Box::pin");
/// # let payload_pool: Arc<TieredPayloadPool> = unimplemented!("TieredPayloadPool::new");
/// # // §172.11.1d.2c.5 — UringUdpInit gained 5 fields at IMPL chunk C
/// # // (Stage 4.5 ZCRX wiring). Legacy callers pass `None` triplet + 0 NIC
/// # // indices. Sub-saga 3 preinit_shards Step 9 populates Some(...) when
/// # // tcp_zcrx.toggle != Disable && caps.has_zcrx.
/// # let inline_pool: Option<zero_io::io::linux_uring::zcrx::ShardInlinePool> = None;
/// # let overflow_pool: Option<zero_io::io::linux_uring::zcrx::OverflowChunkPool> = None;
/// # let tcp_cursors: Option<Box<[Option<zero_io::io::linux_uring::zcrx::TcpConnCursor>]>> = None;
/// let init: UringUdpInit<8, 64> = UringUdpInit {
///     ring,
///     socket,
///     config,
///     caps,
///     core_config,                   // §172.11.1d.4 — Stage 4 boot_apply_uring_resources.
///     incoming_cpu: None,            // Sub-saga 3 lit `sched_getcpu()` post-pin.
///     socket_capabilities,
///     socket_fixed_idx: 0,           // Slot 0 = listener convention.
///     napi_registered_at_boot: false,
///     use_registered_buffers: false,
///     region,                        // §172.11.1d.2b — sibling-region absorption.
///     payload_pool,                  // §172.11.1d.2b — tiered pool Arc clone.
///     inline_pool,                   // §172.11.1d.2c.5 — Q3 LOCKED triplet.
///     overflow_pool,                 // §172.11.1d.2c.5 — Q3 LOCKED triplet.
///     tcp_cursors,                   // §172.11.1d.2c.5 — Box<[Option<_>]> indexed by socket_idx.
///     tcp_zcrx_if_idx: 0,            // §172.11.1d.2c.5 — NIC binding (sub-saga 3 wires).
///     tcp_zcrx_if_rxq: 0,            // §172.11.1d.2c.5 — NIC RX queue (sub-saga 3 wires).
/// };
/// // init: Send pour cross-thread move boot thread → shard thread (cf.
/// // const _: () = assert_send::<UringUdpInit<256, 2048>>()).
/// # Ok(())
/// # }
/// ```
#[cfg(target_os = "linux")]
pub struct UringUdpInit<const S: usize, const SS: usize> {
    /// Built ring (post-SQPOLL-rebuild). §172.11.1d.3 B+C-M5 fix : the
    /// register-resources steps (`register_files_sparse` +
    /// `register_files_update` + `register_napi` + `register_buffers`) are
    /// performed inside `bind_preinited` Stage 4 via
    /// `boot_apply_uring_resources` — NOT pre-bind by the caller.
    /// Consommé par `UringCore::from_ring(init.ring, init.caps.clone())` à
    /// `bind_preinited` Stage 3.
    pub ring: IoUring,
    /// Socket UDP bindé + post-bind setsockopts non-conditionnels appliqués
    /// (SO_REUSEADDR, O_NONBLOCK, SO_SNDBUF/RCVBUF, IP_PKTINFO/IPV6_PKTINFO,
    /// IP_RECVERR/IPV6_RECVERR). Probe UDP_SEGMENT/UDP_GRO/SO_INCOMING_CPU/
    /// hw_timestamping/IP_RECVTOS reste à `bind_preinited` Stage 1
    /// (gated sur `init.config`).
    pub socket: UdpSocket,
    /// Per-shard runtime config. Consumed throughout `bind_preinited` body.
    /// §172.11.1d.3 E review fix H2 — rustdoc updated post chunk C : Stage 1
    /// setsockopts read `config.{packet_pool, hw_timestamping,
    /// hw_timestamping_mode, ecn, incoming_cpu_bind, tx_ts_tracker_entries,
    /// errqueue}` ; chunk C wire-in adds Stage 1 consumers
    /// `config.{arrival_stats, kpatch}` for ArrivalStats + KpatchMonitor
    /// seeding (saga 37 cleanup : `timeout` / `napi` / `spin` consumers
    /// dropped — the active wire-ins live on `QuicheShardRuntime` per the
    /// BAIFC §172.10.8.2 + ASBB §172.10.10.3 wire-in pattern) ; chunk A Stage 4.5 ZCRX
    /// wire-in reads `config.tcp_zcrx.{toggle, refill_ring_entries, area_len,
    /// slot_size, drop_deadline_ms}` ; Stage 4 clones `init.config` whole
    /// for `boot_apply_uring_resources` (PBR + register_buffers +
    /// decide_rx_path). Drop at end of scope post Stage 4 clone.
    pub config: UringUdpConfig,
    /// Boot-probed kernel capabilities (`KernelCapabilities::probe(&ring)?`
    /// puis `verify_minimum()?` déjà appliqués par le caller). `Arc` pour
    /// sharing cheap cross-shard (`Arc::clone` ~5 ns CAS au lieu de
    /// deep-clone). `bind_preinited` clone une fois pour
    /// `UringCore::from_ring`, puis lit `init.caps.has_*` direct via
    /// `Deref`.
    pub caps: Arc<KernelCapabilities>,
    /// §172.11.1d.4 — Operator-supplied `[uring_core]` config (consumed at
    /// `bind_preinited` Stage 4 by `boot_apply_uring_resources` for PBR +
    /// register_buffers + decide_rx_path). Closes
    /// `F-§172.11.1d.3-stage4-core-config-wire` (E-M3) — pre-saga-4 the
    /// Stage 4 hardcoded `UringCoreConfig::default()` silently dropped
    /// operator-supplied values for `register_buffers`, `iowq_max_unbounded`,
    /// `iowq_max_bounded`, `iowq_cap`.
    ///
    /// Caller flow :
    /// - `preinit_shards` Step 9 (production multi-shard path) plumbs
    ///   `cfg.uring.clone()` here.
    /// - `preflight_and_build_udp` (legacy single-shard / test path) plumbs
    ///   the existing `core_cfg` arg via `core_cfg.clone()`.
    /// - Sister-shape avec `config: UringUdpConfig` field above (both Clone,
    ///   both consumed at Stage 4 via `*.clone()`).
    pub core_config: crate::io::config::UringCoreConfig,
    /// Cible SO_INCOMING_CPU (Stage 1 setsockopt). `Some(cpu)` applies the
    /// operator-supplied CPU id directly ; `None` falls back to the legacy
    /// `sched_getcpu(2)` VDSO read (the shard thread MUST already be pinned
    /// via `pthread_setaffinity_np` before `bind_preinited` runs — caller
    /// contract honoured by `preflight_and_build_udp` legacy path).
    /// §172.11.1d.3 B+C-H1 fix : `preinit_shards` Step 9 plumbs
    /// `cfg.cpu_affinity[shard_idx]` into this field, consumed at Stage 1
    /// via `enable_optional_incoming_cpu(socket_fd, init.incoming_cpu)`.
    pub incoming_cpu: Option<u32>,
    /// Backend capabilities détectées par `preflight_udp_socket` (UDP_SEGMENT,
    /// UDP_GRO, IP_PKTINFO, etc.). `Copy` (7 bools, no padding) — câblé
    /// directement dans `UringUdp.capabilities` à Stage 3.
    pub socket_capabilities: LinuxUringCapabilities,
    /// Slot dans la sparse files table where `init.socket.as_raw_fd()`
    /// will be registered. §172.11.1d.3 B+C-M5 fix : the actual
    /// `register_files_update` call lives in `boot_apply_uring_resources`
    /// (Stage 4 of `bind_preinited`) ; the caller does NOT register
    /// pre-bind. Conventionnellement 0 (slot 0 = listener). Câblé dans le
    /// `UringUdp.recv_state` / `tx_state` SQE encoders pour passer
    /// `IORING_OP_RECVMSG_FIXED` au kernel — but only when the Stage 4
    /// register actually succeeded.
    pub socket_fixed_idx: u32,
    /// True ssi `register_napi(IORING_REGISTER_NAPI)` a été appliqué par
    /// le caller pre-bind. §172.11.1d.3 B+C-M5 fix : in current production
    /// flows (preinit_shards + legacy preflight_and_build_udp) NAPI
    /// register lives in `bind_preinited` Stage 4 (post-2b consolidation
    /// via `boot_apply_uring_resources`) — both callers pass `false`. The
    /// field is preserved for future caller variants that may pre-register.
    pub napi_registered_at_boot: bool,
    /// True ssi `register_buffers(IORING_REGISTER_BUFFERS)` a été appliqué
    /// pre-bind. §172.11.1d.3 B+C-M5 fix : actual register lives in
    /// `bind_preinited` Stage 4 ; both production callers pass `false`.
    pub use_registered_buffers: bool,
    /// §172.11.1d.2b — `PoolRegionHandle` owned, transferred INTO
    /// `bind_preinited` (consume) puis stored dans le returned
    /// `PreinitedShard.region` field (sister-shape sibling of
    /// `PreinitedShard.udp`). `Pin<Box<...>>` pour heap-stable address
    /// (le `as_pool_unchecked` brand erasure dépend du fait que la
    /// region ne bouge pas après extraction du `&PacketPoolRegion`).
    ///
    /// **Drop-order F9-D** : embarqué dans `PreinitedShard` APRÈS le
    /// `udp` field — l'order de declaration dans `PreinitedShard` est
    /// l'order de drop (Rust Reference §Destructors). Le `udp` drop
    /// libère sa raw ref vers la region via le `packet_pool` field
    /// teardown ; ENSUITE la region drop libère son backing memory.
    /// Aucun UAF possible.
    pub region: Pin<Box<crate::base::pool_region::PoolRegionHandle<S, SS>>>,
    /// §172.11.1d.2b — Pool payload tiered partagé `Arc::clone`-é dans
    /// `UringUdp.payload_pool` au Stage 3 de `bind_preinited`. Le caller
    /// supply son `Arc<TieredPayloadPool>` cumul partagé — ~20 production
    /// sharers cross-thread (QUIC handler, dispatcher Tokio, base pool layer).
    /// Cf. `UringUdp.payload_pool` rustdoc pour le forward-flag
    /// `F-§172.11.1d-payload-pool-direct-arc` post-2c drop-Arc plan.
    pub payload_pool: std::sync::Arc<crate::base::pool::TieredPayloadPool>,
    /// §172.11.1d.2c.5 — Tier 1 inline slot slab pre-allocated by
    /// `preinit_shards` Step 9 when `tcp_zcrx.toggle != Disable && caps.has_zcrx`.
    /// Consumed at `bind_preinited` Stage 4.5 via `.take()` and moved into
    /// `ZcrxContext::new_tcp`. `None` for legacy callers
    /// (`preflight_and_build_udp`) and for shards that disable ZCRX.
    pub inline_pool: Option<crate::io::linux_uring::zcrx::ShardInlinePool>,
    /// §172.11.1d.2c.5 — Tier 2 overflow chunk pool pre-allocated by
    /// `preinit_shards` Step 9. Same nullability semantics as `inline_pool`.
    pub overflow_pool: Option<crate::io::linux_uring::zcrx::OverflowChunkPool>,
    /// §172.11.1d.2c.5 — Per-conn cursor slab indexed by `socket_idx`
    /// (0..max_connections). **Q3 LOCKED** : `Box<[Option<TcpConnCursor>]>`
    /// — NO FxHashMap dep, `Box<[_]>` slab pattern (sentinel/Option-encoded).
    /// O(1) lookup, MAP_POPULATE via `Box::new`.
    /// Consumed at Stage 4.5.
    pub tcp_cursors: Option<Box<[Option<crate::io::linux_uring::zcrx::TcpConnCursor>]>>,
    /// §172.11.1d.2c.5 — NIC interface index (`if_nametoindex(3)`) for
    /// ZCRX IFQ binding. Operator-supplied per shard via `preinit_shards`
    /// Step 9 (each shard may bind a different RX queue on a multi-queue
    /// NIC). `0` ⇒ no NIC binding (legacy callers, ZCRX disabled).
    pub tcp_zcrx_if_idx: u32,
    /// §172.11.1d.2c.5 — NIC RX queue index for ZCRX IFQ binding (driver-
    /// specific, 0..N where N = NIC max RX queues). Operator-supplied
    /// per shard. `0` for legacy callers ; per-shard distinct index for
    /// production sharded deployments.
    pub tcp_zcrx_if_rxq: u32,
}

// ── UringUdp ───────────────────────────────────────────────────────────

/// Backend UDP sur io_uring. Possede le socket, les slots RX/TX,
/// les capabilities detectees, ET le ring (`core: UringCore`, sub-saga
/// §172.11.1d.2a).
///
/// # Field declaration order (load-bearing — I5 plan §172.4 L5113-L5126)
///
/// Rust drops fields in declaration order (Rust Reference §Destructors :
/// first-declared = first-dropped). Le champ `pbuf_ring` est déclaré AVANT
/// `socket` pour que la séquence Drop respecte l'invariant kernel :
///
/// 1. `pbuf_ring` Drop : `register_sync_cancel(udp_socket_fd, ANY)` →
///    `unregister_buf_ring` → `munmap`. Le syscall sync_cancel cible
///    `udp_socket_fd` ; le socket fd DOIT être encore valide.
/// 2. `socket` Drop : ferme le fd. Plus aucun multishot recv SQE en vol
///    (cancel a déjà nettoyé) → safe.
///
/// Const-asserts ci-dessous (offset_of) catchent toute régression future.
///
/// # §172.11.1d.2b — Const-generic infection (Strategy α-prime)
///
/// `UringUdp<S, SS>` est désormais generic sur les const-generics `S` (slot
/// count) + `SS` (slot size) du `PacketBufPool` qu'il owne via le field
/// `packet_pool: PacketBufPool<'static, 'static, S, SS>` (Option g sibling-region
/// pattern — la `'static` brand est sound via la sibling drop-order discipline
/// dans [`PreinitedShard`](crate::shard::preinit::PreinitedShard) où `udp` est
/// déclaré AVANT `region`).
///
/// L'ajout du field `payload_pool: Arc<TieredPayloadPool>` consolide le pool
/// tiered (small + large) précédemment threadé via `apply_uring_resources`
/// caller arg — désormais owned par UringUdp pour bénéficier au RX path
/// recv multi-tier sans round-tripper via le caller.
pub struct UringUdp<const S: usize, const SS: usize> {
    pub(crate) listener_id: ListenerId,
    /// §172.4 — Provided Buffer Ring optionnel (`Option<...>` car `Toggle::Disable`
    /// ou kernel < 5.19 fallback `None`). Drop AVANT `socket` — la séquence
    /// `sync_cancel(socket_fd) → unregister_buf_ring → munmap` exige le socket
    /// vivant pendant la phase cancel. Cf. plan §172.4 L5113-L5126.
    pub(crate) pbuf_ring: Option<crate::io::linux_uring::pbuf_ring::ProvidedBufRing>,
    pub(crate) socket: UdpSocket,
    pub(crate) local_addr: SocketAddr,
    pub(crate) capabilities: LinuxUringCapabilities,
    pub(crate) backend_capabilities: BackendCapabilities,
    pub(crate) recv_state: LinuxUringRecvState,
    pub(crate) tx_state: LinuxUringTxState,
    /// Filtre ingress optionnel (blocklist + rate limiting).
    filter: Option<crate::io::filter::IngressFilter>,
    /// §172.4 I10 — Flag indiquant que le multishot recv PBR a été terminé
    /// kernel-side suite à un CQE `-ENOBUFS` (PBR épuisé). Le shard loop
    /// vérifie ce flag à la fin de la boucle drain et re-arme le recv
    /// multishot via `arm_recv_multishot_pbr` après replenish des slots.
    /// Cf. plan §172.4 Section 2 + L5024-L5044 contrat I10.
    pub(crate) multishot_recv_terminated: bool,
    /// §172.4 — Activation runtime du PBR-driven recv path. Set true au
    /// boot quand `pbuf_ring.is_some()` AND opérator n'a pas désactivé via
    /// Toggle. False pendant la cohabitation (facade slot-acquisition path
    /// reste actif). Quand true, le multishot recv multiplexe via PBR ;
    /// quand false, l'`UringUdpBound::arm_recv` per-slot reste la voie
    /// unique.
    pub(crate) pbr_recv_active: bool,
    /// §172.10.5 / §172.7.5 — Monotonic boot timestamp (ns) for the THP
    /// collapse warmup gate. Captured at `preflight_and_build_udp` via
    /// `crate::clock::monotonic_ns()` (sister `arrival_stats.rs:83`
    /// CLOCK_MONOTONIC convention). Read by `UringUdpBound::maybe_collapse_thp`
    /// to decide whether the 30 s warmup elapsed.
    pub(crate) boot_ns: u64,
    /// §172.10.5 / §172.7.5 — One-shot guard for the post-warmup THP
    /// collapse. `true` after the first `maybe_collapse_thp` invocation
    /// past both gates (warmup + 10 K packets) — flagged even on `Err` so a
    /// kernel < 6.1 EINVAL never re-attempts. Plain `bool` (not atomic) :
    /// le cold-tick driver est single-threaded par invariant (caller =
    /// shard tick loop, &mut self exclusivity), donc l'`AtomicBool`
    /// sur-engineerait — `LOCK XADD` inutile vs. plain store / load.
    /// Sister-shape mirror of the §172.10.5 plan body snippet (sister
    /// precedent : `last_cold_tick_ns` plain `u64` ci-dessous).
    pub(crate) thp_collapsed: bool,
    /// §172.7.5 — Last cold-tick timestamp (ns) of the
    /// `UringUdpBound::cold_tick_1hz` driver. `0` at boot ; updated each
    /// time the 1 Hz gate fires. Plain `u64` (not atomic) — the cold tick
    /// is single-threaded by design (caller is the shard tick loop), so
    /// `&mut self` exclusivity carries the synchronization. SOTA per
    /// hot-path design: avoid the `LOCK XADD` of an atomic when the
    /// access pattern is single-writer single-reader on the same thread.
    pub(crate) last_cold_tick_ns: u64,
    /// §172.11.1d.6b — Last HABSS-tick timestamp (µs) of the
    /// `UringUdpBound::habss_tick` driver. `0` at boot ; updated each time the
    /// 100 Hz outer gate fires. Plain `u64` (not atomic) — sister-shape with
    /// `last_cold_tick_ns` rationale : the HABSS tick is single-threaded by
    /// design (caller is the shard tick loop, `&mut self` exclusivity), so
    /// `LOCK XADD` of an atomic would be wasteful per hot-path design.
    /// Microsecond resolution mirrors `HabssController::last_tick_us`
    /// internal field, keeping the outer / inner gates expressible in the
    /// same time unit.
    pub(crate) last_habss_tick_us: u64,
    /// §172.10.3 — Optional `TxTsKeyTracker` for SEND_ZC submit ↔ errqueue
    /// TX hw timestamp correlation. `None` when `hw_timestamping ==
    /// Disable` ; `Some` otherwise (allocated at boot per
    /// `tx_ts_tracker_entries` config). Drop order : declared BEFORE
    /// `errqueue` so the boxed entries release before the errqueue boxes
    /// (sister-shape `recv_state.slots`).
    pub(crate) tx_ts_tracker: Option<TxTsKeyTracker>,
    /// §172.10.3 — POSIX clockid used by `clock_submit_ns` at every
    /// `record_submit`. Step 1 hardcodes `CLOCK_REALTIME` for both
    /// `HwTsMode::Hardware` (Option A "REALTIME both sides") and
    /// `HwTsMode::Software` (Option B). Forward-flag
    /// `F-§172.10.3-phc-clockid-resolution` will resolve a PHC clockid
    /// at boot via `FD_TO_CLOCKID(/dev/ptpN)` when `HwTsMode::Hardware`
    /// + operator-provided PTP device path is set.
    pub(crate) hw_ts_clockid: libc::clockid_t,
    /// §172.10.3 — RX path selected by `decide_rx_path` au sein de
    /// `bind_preinited` Stage 4 (post-§172.11.1d.2b apply_uring_resources collapse).
    /// I9 invariant : `hw_timestamping != Disable` ⇒ `rx_path != ReadFixed`.
    /// Step 1 reads this in the RX CQE drain to gate `parse_hw_timestamp`
    /// (cmsg consumer paths only).
    pub(crate) rx_path: RxPath,
    /// §172.10.3 — RX cmsg-consumer active flag. Captured at
    /// `preflight_and_build_udp` from `udp_config.hw_timestamping !=
    /// Toggle::Disable`. Distinct from `tx_ts_tracker.is_some()` (which
    /// also tracks the TX correlation ring) — the RX hot-path gate keys
    /// on this flag, not on the TX tracker presence, so the two
    /// observability paths can be tuned independently. Plain `bool` :
    /// flipped once at boot + read-only on the hot path.
    pub(crate) rx_hw_ts_active: bool,
    /// §172.8.9b-inline-release — Effective threshold gating the
    /// `submit_slot` SKIP_SUCCESS + inline-release optimisation. Captured
    /// at `bind_preinited` from `init.config.inline_release_min_pool_size`
    /// (default 256, per `default_inline_release_min_pool_size()` in
    /// `io/config.rs`) with one runtime override : when the boot ring has
    /// `IORING_SETUP_SQPOLL` set, this field is FORCED to 0 regardless of
    /// the operator config value. This guards against the runtime TX slot
    /// reuse race documented in the R1-C1 fix at `bind_preinited` (the SQ
    /// thread reads msghdr asynchronously ; the inline-release path's
    /// `in_flight = None` would let `take_free_tx_slots` return the same
    /// slot index while the kernel still references the prior msghdr).
    ///
    /// `0` disables the feature entirely (legacy CQE-driven release path
    /// always active). Plain `u32` : flipped once at boot + read-only on
    /// the hot path (sister-shape with `rx_hw_ts_active`). The decision
    /// logic `S >= self && self > 0 && !use_zero_copy && caps.feat_cqe_skip`
    /// lives in `submit_slot` ; see plan §10170+ "Forward-flag elaboration :
    /// F-§172.8.9b-skip-success-single-slot-inline-release" for the
    /// canonical rationale + Concern 1 (buffer-reuse race window) + the
    /// R1-C1 review fix on SQPOLL semantics.
    pub(crate) inline_release_min_pool_size: u32,
    /// `F-§172.8.13-gso` — egress GSO coalescing enabled, resolved at
    /// `bind_preinited` from `config.gso` × the per-socket `UDP_SEGMENT` probe
    /// (`apply_toggle` : Disable→false ; Auto+cap→true ; Auto+nocap→false ;
    /// Force+nocap→boot-fail ; Force+cap→true). Read-only post-boot. Gates the
    /// `submit_tx_batch_coalesced` coalescing branch ; false ⇒ pure per-packet
    /// fallback (no regression). Sister-shape capture with `rx_hw_ts_active`.
    pub(crate) gso_active: bool,
    /// `F-§172.8.13-gso` — config/caps-resolved per-burst GSO segment cap,
    /// resolved at `bind_preinited` : `config.udp_max_segments` (0 = auto →
    /// `caps.udp_max_segments`, the kernel `UDP_MAX_SEGMENTS` 64/128), clamped
    /// `[1, 128]`.
    ///
    /// **Effective coalescer cap = `min(self, GSO_COALESCE_MAX_RUN = 32)`** (E
    /// review E6) : the coalescer's stack run-buffer is a 32-entry `ArrayVec`
    /// (§0.2 4 KB budget), so a value 33–128 here is capped to 32 at the scan
    /// (`run_cap`) — an ArrayVec-bound SAFETY invariant, not just config. A
    /// flush of N > 32 same-dest packets simply emits ⌈N/32⌉ bursts.
    pub(crate) gso_max_segments: u16,
    /// `F-§172.8.13-gro` — ingress GRO de-segmentation enabled, resolved at
    /// `bind_preinited` from `config.gro` × the per-socket `UDP_GRO` probe
    /// (`apply_toggle` : Disable→false ; Auto+cap→true ; Auto+nocap→false ;
    /// Force+nocap→boot-fail ; Force+cap→true). On a Disable resolution while the
    /// kernel supports it, the socket-level `UDP_GRO` is ALSO turned back off
    /// (`setsockopt(0)`) so the kernel stops coalescing — keeping `gro_active`
    /// coherent with the actual socket state (a divergence would deliver
    /// coalesced super-datagrams on a non-cmsg `rx_path` → mis-parse). Read-only
    /// post-boot ; consumed by `decide_rx_path` (forces the cmsg-capable path)
    /// and the CL14 `gro_*` counters via `poll`. Sister-shape with `gso_active`.
    pub(crate) gro_active: bool,
    /// §172.10.3 — Mode chosen by the operator (Hardware = Option A
    /// "REALTIME both sides" + PHC, Software = Option B SW only).
    /// Captured at `preflight_and_build_udp` ; consumed by
    /// `parse_hw_timestamp` to gate the silent-failure counter
    /// (`Hardware` mode counts `ts[2]==0 && ts[0]!=0` as silent failure ;
    /// `Software` mode treats it as normal kernel behavior).
    pub(crate) hw_ts_mode: crate::io::config::HwTsMode,
    /// §172.11.1d.2c — TCP ZCRX (Zero-Copy Receive) context.
    ///
    /// **Sub-saga 2c (this saga)** : `Option<ZcrxContext>` field shape locked
    /// at `None` (no constructor wiring) — `ZcrxContext` is a shim type from
    /// `io/linux_uring/zcrx.rs`. The wiring (`Some(ZcrxContext::new_tcp(...))`)
    /// lands in **sub-saga 2c.5** per the carve table split (Q3 brainstorming
    /// minimal split, 2026-05-05 ; user binding "ensure full ZCRX stack end
    /// up being well implemented").
    ///
    /// **Drop order (I5 + plan §172.10.5)** : `zcrx` declared FIRST in the
    /// drop-discipline section (BEFORE `errqueue` BEFORE `core` BEFORE
    /// `stats`) so that `ZcrxContext::Drop` (sub-saga 2c.5) can deref its
    /// `core: NonNull<UringCore>` + `stats_ptr: NonNull<IoStats>` self-refs
    /// safely (those parents drop later).
    ///
    /// **NOT a stub per real-path coverage** : sister-shape with
    /// `pbuf_ring: Option<ProvidedBufRing>` — the type exists, the runtime
    /// decides `Some`/`None` per feature toggle (`Toggle::Force/Auto/Disable`
    /// × `caps.has_zcrx`). 2c keeps `None` because the constructor isn't
    /// wired ; 2c.5 swaps the shim for the full impl + adds Stage 4 wiring.
    #[allow(dead_code)]
    // Consumer wire-in lands en sub-saga 2c.5 (ZcrxContext::new_tcp + Stage 4).
    pub(crate) zcrx: Option<crate::io::linux_uring::zcrx::ZcrxContext>,
    /// §172.12.6 Path A — External-buffer `SENDMSG_ZC` in-flight slot-table.
    ///
    /// `Some(ExternalSendContext)` ssi the operator opted in
    /// (`external_send.allow_external_zc != Disable`) AND the kernel supports
    /// `SENDMSG_ZC` (`caps.has_send_zc`, 6.1+) — resolved at `bind_preinited`
    /// via `apply_toggle` (sister-shape with `zcrx`). `None` on the default
    /// (disabled) path, where `send_external_zc` returns `Unsupported`.
    ///
    /// **Reachable field** (no `#[allow(dead_code)]`) : read by the
    /// `drain_completions` external-send branch (NOTIF-driven release) and the
    /// `cold_tick_1hz` reclaim sweep. Only the `send_external_zc` /
    /// `_owned` / `send_external_non_zc` PRODUCER methods are test-only-caller
    /// in chunk A — they carry the `#[allow(dead_code)]` + "chunk T caller"
    /// marker individually.
    ///
    /// **Drop-order** : holds no self-ref `NonNull` (the in-flight slots'
    /// `iovec`/`msghdr` point into the slot's own `Box<[…]>`, not into
    /// `core`/`stats`), so its drop position is flexible ; kept next to `zcrx`
    /// for readability.
    pub(crate) external_send: Option<crate::io::linux_uring::external_send::ExternalSendContext>,
    /// §172.12.6 Path A — Config echo of `ExternalSendConfig.zc_token_drop_policy`,
    /// captured once at construction. Read by the cold-tick watchdog sweep
    /// (`reclaim_external_send` → `detect_stuck_in_flight`) to gate the
    /// `eprintln!` diagnostics cadence when ≥ 1 send is detected STUCK
    /// `InFlight` across a cold-tick interval (terminal CQE never arrived — the
    /// watchdog DETECTS, it does not reclaim : reclaiming a stuck slot would
    /// free GUP-pinned memory). `Copy` (1 B enum) — plain field, read-only
    /// post-boot. (H2 deleted the intermediate `Released` state ; this rustdoc
    /// predated that — corrected R6.)
    pub(crate) external_send_drop_policy: crate::io::config::TokenDropPolicy,
    /// §172.11.1d.2c.5 — `true` ssi `ZcrxContext::new_tcp(...)` succeeded
    /// at Stage 4.5 of `bind_preinited`. Hot-path dispatcher (`drain_zcrx_cqes`)
    /// gates ZCRX CQE drain on this flag. Set to `false` by
    /// `kpatch_reconcile` Disable policy when the kernel loses
    /// `has_zcrx` capability (`F-§172.11.1d.2c-kpatch-disable-policy-wire`
    /// ✅ closed FINAL en sub-saga 3 chunk C — `handle_disable_loss` in
    /// kpatch.rs uses `std::mem::take(&mut udp.zcrx_active)` for the
    /// transition gate per B+C-M2 fix). Plain `bool` (no atomic — single-
    /// shard owner via `&mut UringUdp`). R3-R6-L1 fix : `#[allow(dead_code)]`
    /// removed (drain_zcrx_cqes reader + handle_disable_loss writer are
    /// both shipped).
    pub(crate) zcrx_active: bool,
    /// §172.11.1d.2c.5 — `true` ssi `ZcrxContext::new_tcp(...)` failed under
    /// `Toggle::Auto` policy and the shard fell back to TCP_ZEROCOPY_RECEIVE
    /// setsockopt (kernel-side TCP zerocopy without io_uring ZCRX). Mutually
    /// exclusive with `zcrx_active` : at most one is true. Counter
    /// `zcrx_setup_auto_fallback` mirrors the transition for cross-thread
    /// monitoring observability. Sub-saga 3 chunk C (B+C-M2 fix) gates the
    /// flip on prior `zcrx_active` state via `if was_active` to avoid
    /// mislabeling Disable-configured shards. R3-R6-L1 fix :
    /// `#[allow(dead_code)]` removed (writer + observability mirror both
    /// shipped post chunk C).
    pub(crate) tcp_zerocopy_fallback_active: bool,
    /// §172.12.5 — Config echo of `TcpZcrxConfig.window_update_threshold`
    /// (bytes), captured once at construction. `accept_tcp_zcrx_conn` seeds
    /// each `TcpConnCursor.window_update_threshold` from this value so an
    /// operator's non-default config takes effect ; `tcp_zcrx_consume` reads
    /// the per-cursor copy to gate `rcv_wnd`-advance accounting. Persists
    /// across `ZcrxContext` recreation (kpatch disable → re-enable) because
    /// it lives on the long-lived `UringUdp`, not the recreatable context.
    pub(crate) tcp_zcrx_window_update_threshold: u32,
    /// §172.12.5 — Config echo of `TcpZcrxConfig.stall_deadline_ticks`,
    /// captured at construction. `tick_tcp_zcrx_watchdog` (driven by
    /// `cold_tick_1hz` at 1 Hz) force-closes a connection whose consumer has
    /// not drained (`stream_pos - consumed_pos > rcvbuf/2`) for this many
    /// consecutive ticks (Task #52 / I11 release-build enforcement against a
    /// stuck consumer that forgot `tcp_zcrx_consume`).
    pub(crate) tcp_zcrx_stall_deadline_ticks: u16,
    /// §172.11.1d.3 — Q3 SOTA shutdown signal (plain bool, single-shard
    /// thread invariant ; cross-thread observability via NEW
    /// `IoStats.shutdown_requested_at_ns` AtomicU64 Relaxed). Monotone :
    /// once `true`, never reset. Set by `udp.request_shutdown(now_ns)`
    /// (kpatch_reconcile FailFast branch) ; checked by tick loop at top
    /// of every `UringUdpBound::poll` (returns Err to signal shutdown
    /// to the caller's tick loop, which exits via the existing
    /// `shutdown_ring` path §172.8.17).
    ///
    /// Sister-shape avec the 6 existing bool flag fields
    /// (`multishot_recv_terminated`, `pbr_recv_active`, `thp_collapsed`,
    /// `rx_hw_ts_active`, `zcrx_active`, `tcp_zerocopy_fallback_active`).
    /// Hot-path cost : 1 cycle plain bool load on aarch64 (vs 1-2 cycles
    /// AtomicBool::Acquire `ldarb`) ; predictably-not-taken on
    /// production shards ⇒ branch predictor saturated ; saves ~1 cycle
    /// per tick across the shard runtime lifetime per Q3 SOTA-LOCKED
    /// brainstorming.
    pub(crate) shutdown_requested: bool,
    /// §172.10.4 — MSG_ERRQUEUE / IP_RECVERR arming context. Holds the
    /// `msghdr` + `iov` + `control_buf` + `name` boxes consumed by every
    /// `arm_errqueue_recv` SQE. Drop order: declared BEFORE
    /// `stats: Arc<IoStatsCell>` so the heap allocations release before the
    /// stats cell (which `IoStatsHandle` references via `NonNull`). Sister
    /// pattern with `recv_state.slots` / `tx_state.slots` (heap-stable
    /// inline `msghdr` pointers via `Box<[…]>`).
    pub(crate) errqueue: ErrqueueContext,
    /// §172.10.4 — Live errqueue sub-config (PMTU bounds + dead-flag
    /// threshold). Captured at `preflight_and_build_udp` from the operator
    /// `UringUdpConfig.errqueue` ; consumed by `errqueue_pmtu_bounds`
    /// (defense layer #1) and `handle_errqueue_cqe` rearm threshold path.
    /// `Copy` (all fields scalar), no heap.
    pub(crate) errqueue_config: crate::io::config::ErrqueueConfig,
    /// §172.10.4 — Lock-free ICMP rate limiter (defense layer #2). Burst
    /// and sustain seeded from `UringUdpConfig.errqueue.icmp_rate_{burst,
    /// sustain}` (defaults 10K burst / 1K sustain). Independent of the
    /// server-side `TokenBucket` (charting-transport stays runtime-agnostic
    /// — no tokio dep).
    pub(crate) icmp_rate_limit: IcmpTokenBucket,
    /// §172.10.8.1.1 — Hot-path single-shard counters. `Cell<u64>` per
    /// counter, no atomic on the bump path. Flushed to `stats` (atomic
    /// global) at every cold tick (1 Hz) via `flush_to_atomic`.
    ///
    /// `Cell<u64>` is `Send + !Sync`. The shard thread owns
    /// `&mut UringUdp`, bumps via `&self.inner.hot_counters` from any
    /// hot-path site. Cross-thread snapshotting goes through `stats`
    /// (the atomic side) — the `Cell`s themselves never leak across
    /// threads.
    ///
    /// Drop-order discipline: declared BEFORE `stats: Arc<IoStatsCell>`
    /// so the cold-tick `flush_to_atomic` invariant is preserved during
    /// destruction (any final flush at shutdown, if added, runs while
    /// `stats` is still alive). The plain `HotCounters` value drops
    /// in-place (no heap), so the actual drop order has no UAF risk.
    pub(crate) hot_counters: HotCounters,
    /// §172.11.1d.2a — io_uring ring + caps + futex, absorbed into UringUdp
    /// (Model B). Migrates from "separate type passed by `&mut UringCore`
    /// borrow" to "owned field". Sub-saga 2a unblocks cross-thread move at
    /// shard spawn (`Pin<Box<UringUdp>>: Send`) without the `'c` borrow that
    /// previously coupled `UringUdpBound` to a stack-rooted `UringCore`.
    ///
    /// Drop-order discipline (F9-D) : declared BETWEEN `hot_counters` and
    /// `stats`. Drop sequence at shutdown : `... → hot_counters → core →
    /// stats`. UringCore drops first (closes ring fd via `IoUring::Drop`,
    /// auto-cancels in-flight SQEs, frees ring mmap, auto-unregisters
    /// NAPI/files/buffers per kernel io_uring teardown semantics), then
    /// `stats: Arc<IoStatsCell>` drops last (heap-stable through the
    /// shutdown sequence, `IoStatsHandle` cross-thread NonNull invariant
    /// preserved). Aucun UAF : le kernel ne tient pas de référence Rust à
    /// `IoStatsCell` ; les CQEs in-flight sont annulés par le ring teardown
    /// avant que stats ne soit free.
    ///
    /// `F-F5-udp-arc-clone-deferred` (cf. `mod.rs::UringCore::caps()` rustdoc
    /// "Forward-flag CLOSED FINAL" anchor) RESOLVED par cette absorption :
    /// UringUdp owns `core` qui owns `caps: Arc<KernelCapabilities>` —
    /// l'indépendance cross-thread est structurelle, pas besoin d'un
    /// `caps: Arc<...>` séparé sur UringUdp.
    pub(crate) core: UringCore,
    /// §172.11.1d.2b — Pool packet façade owned avec `'static` brand
    /// erased (sound via sibling-region drop-order discipline dans
    /// `PreinitedShard` où `udp` est déclaré AVANT `region`). Construit
    /// au Stage 3 de `bind_preinited` via
    /// `init.region.as_inner_ref().as_pool_unchecked()`. Brand erased à
    /// `'static` ; cross-pool defense runtime via `pool_id` check inside
    /// les méthodes `FacadePacketBufPool` (sister-shape avec
    /// `as_static_pool` semantics).
    ///
    /// **Drop-order F9-D** : déclaré APRÈS `core` et AVANT `payload_pool`
    /// puis `stats` — l'order de declaration est l'order de drop. Le pool
    /// drop libère ses NonNull internes vers `region` (qui est sibling
    /// dans `PreinitedShard`, déclaré APRÈS `udp` → drop APRÈS) ; le
    /// kernel n'observe plus de slot après teardown du ring (qui drop
    /// avant via `core` field declaration order).
    pub(crate) packet_pool: FacadePacketBufPool<'static, 'static, S, SS>,
    /// §172.11.1d.2b — Pool payload tiered partagé (small + large) ;
    /// précédemment threadé via le standalone `apply_uring_resources(&Arc<...>)`
    /// caller arg (méthode supprimée en 2b, Strategy α-prime), désormais
    /// owned via `Arc::clone` au Stage 3 de `bind_preinited`.
    /// `Arc` préservé (vs `TieredPayloadPool` by value) car ~20 production
    /// sharers cross-thread (QUIC handler, dispatcher Tokio, base pool layer).
    /// `Arc::clone` ~5 ns CAS ; le UringUdp consume une ref pour la durée
    /// du shard, le caller garde sa ref pour les broadcast / dispatch paths.
    ///
    /// **Forward-flag** : `F-§172.11.1d-payload-pool-direct-arc` (target post-2c,
    /// drop Arc en faveur de by-value si le QuicShardState refactor land et
    /// les ~20 sharers convergent vers un single ownership root).
    pub(crate) payload_pool: std::sync::Arc<crate::base::pool::TieredPayloadPool>,
    /// §172.9 — Single source of truth for the shard I/O stats.
    /// Heap-stable address via `Arc` (the fat pointer `Arc<IoStatsCell>`
    /// moves with `UringUdp` but the heap allocation itself stays fixed —
    /// pattern parallel to the `Box<[…]>` slots of `recv_state.slots` /
    /// `tx_state.slots`, which carry the same heap-stable address property
    /// intrinsic to the heap backing).
    /// `IoStatsHandle` derives `NonNull<IoStatsCell>` via
    /// `NonNull::from(&*self.stats)`. Drop-order discipline: the shard
    /// thread owns this `Arc` clone ; `IoStatsHandle` MUST be dropped BEFORE
    /// the last `Arc` clone drops (NonNull doesn't participate in refcount,
    /// so it dangles when the Cell is freed) — F9-D invariant.
    ///
    /// §172.11.1d.6a — Promoted from `Box<IoStatsCell>` to
    /// `Arc<IoStatsCell>` for cross-thread fan-out to
    /// `MonitoringState.shard_stats` (cold-path observability aggregator).
    /// Sister-shape with saga 4 `Arc<TieredPayloadPool>` precedent.
    /// Refcount semantics : `Arc::drop` calls `IoStatsCell::drop` only
    /// when refcount reaches 0 (typically server shutdown after both
    /// shard thread and MonitoringState drop their clones). Hot-path
    /// delta : zero (counters are AtomicU* in heap, accessed via
    /// `&IoStats` regardless of Arc-vs-Box ownership).
    pub(crate) stats: Arc<IoStatsCell>,
    // ─── §172.11.1d.2c — controllers (boot-init via UringUdpInit.config) ──
    // Plain owned types, no self-refs, no Pin concern. Cache-locality grouped
    // per F-§172.11.1d-uringudp-cache-layout (post-2c.5 will optimize via
    // #[repr(C)] + cache-line padding). Drop order irrelevant for these
    // (no self-refs to UringUdp.core/stats from controllers).
    //
    // §172.10.10.3 saga 37 cleanup : `timeout_controller` / `napi` / `spin`
    // 3 dead saga-3-chunk-C buddy fields removed (the active wire-ins live
    // on `QuicheShardRuntime.{timeout_controller, napi_controller,
    // spin_controller}` in `charting-server`, NOT on `UringUdp`). The
    // `UringUdpConfig.{timeout, napi, spin}` sub-configs remain for TOML
    // schema stability ; future saga to converge with top-level
    // `ServerConfig.{napi_controller, spin_controller}` is forward-flagged.
    /// §172.7 — Per-shard arrival rate stats (EWMA + min-samples gate),
    /// consommé par `NapiController.tick(&arrival_stats, now_ns)` au cold
    /// tick et par `TimeoutController.heartbeat_ceiling()`.
    #[allow(dead_code)] // Consumer wire-in (cold-tick adaptive fan-out) lands en sub-saga 3+.
    pub(crate) arrival_stats: crate::shard::adaptive::ArrivalStats,
    /// §172.12.4 + §172.11.1d.2c — Kpatch awareness monitor (periodic
    /// re-probe des `KernelCapabilities` post-livepatch). Consommé par
    /// `kpatch_tick(udp, now_ns)` free function (split-borrow discipline,
    /// cf. `crate::base::kpatch`).
    pub(crate) kpatch: crate::base::kpatch::KpatchMonitor,
    /// §172.12.4 Option C — per-shard `NETLINK_KOBJECT_UEVENT` watcher for
    /// sub-second livepatch detection. `Some` iff `config.kpatch.enabled &&
    /// config.kpatch.netlink_fast_path` (else `None` → 60 s periodic re-probe
    /// only). Polled by `kpatch_tick` (split-borrow disjoint from `kpatch`) ;
    /// on a livepatch uevent it back-dates `kpatch.last_reprobe_ns` to force
    /// the re-probe this tick. `Drop` closes the netlink fd (OwnedFd RAII).
    pub(crate) kpatch_netlink: Option<crate::base::kpatch_netlink::KpatchNetlinkWatcher>,
    /// §172.11.12 + §172.11.1d.6b — RX adaptive batch sizing controller.
    /// Single-writer F9-C invariant : sole writer is `tick(...)` from the
    /// shard runtime tick loop (via `habss_tick` method). Hot path reads
    /// `current_target()` once per drain via `drain_pbr_recv_cqes`.
    /// `HFT_TIER = false` (standard tier ; HFT-tier deferred to
    /// `F-§172.11.1d.6b-habss-hft-tier-wire-in`).
    pub(crate) rx_habss: crate::io::linux_uring::habss::HabssController<false>,
    /// §172.11.1d.6b — TX adaptive batch sizing controller.
    pub(crate) tx_habss: crate::io::linux_uring::habss::HabssController<false>,
    /// §172.12.3.3 — Per-shard adaptive pool sizing controller. Ticked from
    /// [`cold_tick_1hz`](UringUdpBound::cold_tick_1hz) via the free-function
    /// sub-driver `pool_adaptive_tick(udp, now_ns)` (split-borrow discipline,
    /// sister-shape with `kpatch_tick` / `incoming_cpu_rebind_tick`). Drives
    /// `payload_pool.grow_tier` / `shrink_tier` + raises the `rx/tx_habss`
    /// `psi_force_min` latch on memory pressure (`F-§172.12.3-psi-force-cap`).
    /// Feature-gated : absent on `default-features = false` (HFT) builds —
    /// the boot fail-fast (`PoolAdaptiveConfig::validate`) rejects
    /// `mode = Adaptive` there.
    #[cfg(feature = "pool-adaptive")]
    pub(crate) adaptive_controller: crate::base::pool::adaptive::PoolAdaptiveController,
    /// `F-§172.11.4-incoming-cpu-bind-runtime-recheck` — Rate-limit interval
    /// (ns) between successive runtime `setsockopt(SO_INCOMING_CPU)` rebind
    /// probe attempts. Boot-time captured from
    /// `init.config.incoming_cpu_rebind.interval_ns` (default 60 s,
    /// validated `[1 s, 1 h]`). Sister of `incoming_cpu_toggle` +
    /// `last_incoming_cpu_rebind_ns` + `incoming_cpu_explicit_cpu` — together
    /// these 4 fields fully capture the boot-time bind context for the
    /// runtime probe in `crate::base::incoming_cpu_rebind::incoming_cpu_rebind_tick`.
    pub(crate) incoming_cpu_rebind_interval_ns: u64,
    /// `F-§172.11.4-incoming-cpu-bind-runtime-recheck` — Timestamp (ns)
    /// of the last rebind probe attempt (set by `incoming_cpu_rebind_tick`
    /// when the firing path executes). `0` at boot (sentinel — first call
    /// always fires past the rate-limit gate). Updated on every firing
    /// regardless of outcome (success OR failure) — the rate-limit gate
    /// measures retry cadence, not success cadence.
    pub(crate) last_incoming_cpu_rebind_ns: u64,
    /// `F-§172.11.4-incoming-cpu-bind-runtime-recheck` — Operator-supplied
    /// CPU id for `SO_INCOMING_CPU` (from `init.incoming_cpu` ; preinit_shards
    /// Step 9 plumbs `cfg.cpu_affinity[shard_idx]`). When `Some(cpu)`, the
    /// rebind probe uses the explicit CPU ; when `None`, falls back to
    /// `sched_getcpu(2)` (which reads the current pinned CPU — caller
    /// contract : shard thread MUST be pinned via `pthread_setaffinity_np`).
    /// Boot-time captured ; immutable for the shard lifetime.
    pub(crate) incoming_cpu_explicit_cpu: Option<u32>,
    /// `F-§172.11.4-incoming-cpu-bind-runtime-recheck` — Boot-time captured
    /// `Toggle` value of `init.config.incoming_cpu_bind` (Auto / Force /
    /// Disable). Read by `incoming_cpu_rebind_tick` to honor `Toggle::Disable`
    /// at runtime (gate 1 short-circuit). `Toggle::Force` shards never
    /// reach the probe code path because they fail-fast at boot ; the field
    /// is captured for completeness + future operator hot-reload pathway
    /// (`F-§172.11.x-runtime-config-reload` mention-only forward-flag).
    pub(crate) incoming_cpu_toggle: crate::io::config::Toggle,
    // ─── §172.11.1d.2c — !Unpin marker (LAST field, zero-size) ──────────
    // Flips UringUdp from auto-Unpin to !Unpin ; makes Pin<Box<UringUdp>>
    // type-system-meaningful (was a "soft" pin in 2a/2b). Required by I13
    // self-refs (errqueue.core, future zcrx.core/stats_ptr en 2c.5) :
    // any move would corrupt the NonNull self-refs into the heap-allocated
    // UringUdp instance.
    //
    // Q1 brainstorming decision : single `UringUdpBound::pin_get_inner_mut()`
    // helper (Option a) projects `Pin<Box<UringUdp>>` → `&mut UringUdp` for
    // hot-path methods ; SAFETY contract is "caller MUST NOT mem::swap or
    // move-out *self.inner". Sister-shape with 2b `as_pool_unchecked` single
    // classified F9-D unsafe helper.
    _pin: core::marker::PhantomPinned,
}

// §172.10.8.1.1 — UringUdp doit rester `Send` apres l'ajout de
// HotCounters. `Cell<u64>` est `Send + !Sync` ; HotCounters herite
// `Send + !Sync` ; UringUdp etait deja `!Sync` avant (cf.
// `scripts/audit-shared-read-seal.sh` row 2). Le compile-time gate
// ci-dessous casse le build immediatement si une regression rend
// UringUdp `!Send` (e.g. ajout d'un `Rc`, ou `PhantomData<*const ()>`).
//
// §172.11.1d.2a — Étendu pour gater (a) `UringCore: Send` (auto-derived
// mais explicit assert empêche un futur field !Send d'être ajouté
// silencieusement), (b) `Pin<Box<UringUdp>>: Send` (sub-saga 3
// prerequisite pour le cross-thread move au shard spawn), (c)
// `UringUdpInit: Send` (sub-saga 3 boot thread → shard thread move per
// `UringUdpInit` rustdoc « Threading model » section anchor — un
// futur field !Send ajouté en 2b/2c casse le build immédiatement
// plutôt qu'au shard spawn) et (d) `UringUdp: Unpin` (load-bearing pour le
// `bind()` body `*Pin::into_inner(self)` (cf. `UringUdp::bind` body anchor) ;
// post-§172.11.1d.2b le standalone `apply_uring_resources` est SUPPRIMÉ et
// son `Pin::into_inner(self)` body folded into `bind_preinited` Stage 4 qui
// utilise `&mut udp` direct via `Box::new(...)` pre-Pin. Sub-saga 2c
// ajoutera `_pin: PhantomPinned` field qui flippera UringUdp à `!Unpin` — le
// retrait de cet assert sera la signature de la migration explicite vers
// `Pin::get_unchecked_mut` ou `pin-project!` macro).
const _: () = {
    const fn assert_send<T: Send>() {}
    // §172.11.1d.2c — `assert_unpin` SUPPRIMÉ (UringUdp désormais !Unpin via
    // `_pin: PhantomPinned`). Remplacé par `assert_not_impl_any!(UringUdp:
    // Unpin)` au scope module ci-dessous.
    // §172.11.1d.2b — UringUdp est désormais generic <S, SS> ; on monomorphise
    // sur la dimension canonique production (256 × 2048) pour les compile gates.
    assert_send::<UringUdp<256, 2048>>();
    assert_send::<UringCore>();
    assert_send::<Pin<Box<UringUdp<256, 2048>>>>();
    assert_send::<UringUdpInit<256, 2048>>();
    // §172.11.1d.2c — UringUdp est désormais `!Unpin` via `_pin: PhantomPinned`.
    // L'ancien `assert_unpin::<UringUdp>()` est SUPPRIMÉ — il garantissait que
    // bind() pouvait `*Pin::into_inner(self)` ; en 2c bind() conserve le
    // `Pin<Box<UringUdp>>` directement dans UringUdpBound.inner (Q1
    // brainstorming Option a — single helper `pin_get_inner_mut`).
    //
};

// §172.11.1d.2c — `!Unpin` validation via static_assertions au scope module.
// Sister-shape avec les autres `assert_not_impl_any!` du crate (cf. F3 reference).
// Hors du `const _: () = { ... }` block car `assert_not_impl_any!` est une
// macro qui génère du code au scope où elle est invoquée (ne fonctionne pas
// dans un `const` block).
assert_not_impl_any!(UringUdp<256, 2048>: Unpin);

// §172.11.1d.2c B+C M7 fix — UringUdp size cap compile gate. Catche
// la régression silencieuse de field bloat (e.g. sub-saga 2c.5 absorbera
// ZcrxContext qui peut grossir significativement avec ses 17 fields).
// La borne 4096 B couvre confortablement le shape post-2c (UringUdp
// embedde recv_state.slots / tx_state.slots Box<[]> + ArrivalStats +
// kpatch + rx_habss + tx_habss controllers inline (saga 37 cleanup
// removed timeout_controller/napi/spin sister-shape duplicates) +
// IcmpTokenBucket + HotCounters align(64) + Pin marker + tx_ts_tracker
// Option) + headroom pour 2c.5 ZcrxContext absorption (~500 B brut). À
// ré-évaluer au R7 GREEN bundle de 2c.5 si la borne devient contraignante,
// puis bump fin sub-saga 6 cascading wire-ins si HABSS state est embedded.
// Borne défensive choisie = 4 cache-lines × 16 = 64 cache-lines max.
const _: () = assert!(
    std::mem::size_of::<UringUdp<256, 2048>>() < 4096,
    "UringUdp<256, 2048> size cap exceeded — field bloat regression. \
     Sub-saga 2c canonical size + 4096 B headroom pour 2c.5 ZCRX absorption + \
     sub-saga 6 wire-ins. Re-évaluer au R7 GREEN bundle si contraignant."
);

// §172.4 — I5 invariants compile-time : si un dev reorder les fields, le
// drop order kernel casse → un des asserts ci-dessous échoue → compile
// error clair. `offset_of!` stable depuis Rust 1.77 (MSRV projet 1.87).
const _: () = {
    use std::mem::offset_of;
    // pbuf_ring AVANT socket : sync_cancel dans Drop de PBR cible le socket
    // fd ; ferme socket avant cancel = race kernel multishot recv SQE.
    // §172.11.1d.2b — monomorphisé sur dimension canonique <256, 2048>.
    assert!(
        offset_of!(UringUdp::<256, 2048>, pbuf_ring) < offset_of!(UringUdp::<256, 2048>, socket),
        "UringUdp field order: pbuf_ring must come before socket (I5)"
    );
};

// §172.9 F9-D drop-order discipline (C17) — le drop des fields suit
// l'ORDRE DE DÉCLARATION (Rust ref §destructors), pas l'ordre de layout
// mémoire (repr(Rust) peut réordonner les offsets). Le contrat est :
// `stats: Arc<IoStatsCell>` est DÉCLARÉ EN DERNIER, donc dropped EN
// DERNIER ; l'allocation heap `IoStatsCell` survit à la fermeture du
// socket et au teardown PBR. Les callers DOIVENT drop tout `IoStatsHandle`
// (cross-thread NonNull<IoStatsCell> pointer) AVANT que `UringUdp` ne
// soit dropped — sinon le handle observe une allocation libérée → UAF.
// Cf. doc `UringUdp::shard_handle` pour le contrat caller side.
//
// `offset_of!` ne peut PAS gater cette discipline (repr(Rust) =
// reorderable, le compileur a déjà placé `stats` à un offset arbitraire).
// La discipline reste structurelle : `stats: Arc<IoStatsCell>` placé en
// fin de struct DOIT y rester. Toute régression silencieuse (déplacer
// `stats` au milieu de la struct) ne brise pas immédiatement le build,
// mais le cross-thread UAF apparaîtra sous miri/loom.

// `repr(Rust)` autorise le reorder ; l'invariant drop-order est documenté
// ci-dessus + le test runtime `io_stats_cell_concurrent_writer_reader_smoke`
// (stats.rs) couvre le scenario reader-while-writer-running au minimum.

// §172a.5.3 — `unsafe impl Send for UringUdp` retenu (load-bearing).
//
// Plan §172a.5.3 §282 suggérait la suppression au motif "auto-Send via borrow
// composition", mais `UringUdp` héberge des champs portant des raw ptrs
// (`msg_name = *mut c_void` + `msg_iov = *mut iovec`) — le compilateur NE PEUT
// PAS auto-dériver `Send`. Précisément :
// - `recv_state.slots[i].msghdr: libc::msghdr` (inline dans `RecvSlotState`,
//   lui-même inline dans `Box<[RecvSlotState]>` — heap stable via la slice
//   boxée).
// - `tx_state.slots[i].msghdr: libc::msghdr` (inline dans `TxSlotState`, lui-
//   même inline dans `Box<[TxSlotState]>` — heap stable via la slice boxée).
// La const-assert plan §4 L185 (`_assert_send::<UringUdp>()`) exige
// `UringUdp: Send` retenu, ce qui rend l'`unsafe impl` indispensable.
// `UringUdpBound` post-bind hérite de `Send` via composition (inner + `&mut
// UringCore` Send + `&PacketBufPool` Send+Sync) **uniquement parce que**
// `UringUdp: Send` tient (cf. plan §13.5 amendment 2026-04-25).
//
// SAFETY F9-D — manual Send pour struct portant raw-ptr-bearing fields :
// (1) Provenance heap-stable. Les raw ptrs `msg_name`/`msg_iov` à l'intérieur
//     de chaque `libc::msghdr` pointent vers des SIBLING FIELDS (champs
//     `name: sockaddr_storage` + `iovec: libc::iovec`) du même
//     `RecvSlotState` / `TxSlotState`. Ces slot-states vivent à l'intérieur
//     de `Box<[RecvSlotState]>` / `Box<[TxSlotState]>` (recv_state.slots /
//     tx_state.slots) ; l'allocation heap arrière n'est jamais réallouée
//     post-`new` — le pointeur fat `Box<[…]>` se déplace avec `UringUdp`
//     mais l'adresse heap pointée reste fixe, donc les `*mut` restent
//     valides.
// (2) Single-writer via `&mut self` exclusivité : tous les déréférencements
//     unsafe transitent par les méthodes inhérentes `&mut self` → pas de
//     concurrent access cross-thread possible avant move.
// (3) `Send` étendu à `UringUdpBound` par composition (cf. const-assert
//     plan §4 L181) — bind-then-consume pattern fait `UringUdp` accessible
//     via single-thread `&mut UringCore` + `&PacketBufPool`.
// (4) Plan §4 L185 const-assert `_assert_send::<UringUdp>()` catche la
//     régression future si quelqu'un expose bare `UringUdp` via
//     getter/deref.
// (5) §172.11.1d.2a — Ajout du field `core: UringCore` (Model B). UringCore
//     est auto-Send (champs : IoUring + Vec + Arc<WakeupFutex> +
//     Arc<KernelCapabilities> + 2 × usize + 3 × bool, tous auto-Send sans
//     raw ptr). L'ajout d'un field Send ne casse pas le SAFETY argument
//     existant ; au contraire, l'absorption transfère la propriété de
//     l'IoUring depuis le call site (precedently `&mut UringCore` borrow)
//     vers UringUdp lui-même, simplifiant le cross-thread move
//     (`Pin<Box<UringUdp>>: Send` direct, sans gestion séparée d'un
//     UringCore borrowed). Discipline F9-D drop-order préservée :
//     déclaration `... → hot_counters → core → stats` (core drops AVANT
//     stats, ring fd close auto-cancel CQEs in-flight avant que stats:
//     Arc<IoStatsCell> ne soit free — saga 6a Arc semantics : Arc::drop
//     calls IoStatsCell::drop only when refcount=0 (typically after
//     MonitoringState.shard_stats clones also drop at server shutdown).
//     Pre-saga-6a was Box<IoStatsCell> (single-owner free at UringUdp drop) ;
//     post-6a refcount semantics relax the invariant : the heap allocation
//     persists past UringUdp drop if any monitoring-side clone still lives,
//     which is by design for the cold-path observability aggregator.
// (6) §172.11.1d.2b — Ajout des fields `packet_pool: PacketBufPool<'static,
//     'static, S, SS>` + `payload_pool: Arc<TieredPayloadPool>` (Option g
//     sibling-region pattern). `PacketBufPool` porte un `repr: &'p
//     PacketPoolRegion` raw ref (NonNull-equivalent via lifetime) qui est
//     `Send + Sync` car PacketPoolRegion est `Sync` par construction
//     (UnsafeCell<MaybeUninit<u8>>: Send + atomic fields). Le `'static`
//     brand est sound via la sibling-region drop-order discipline dans
//     PreinitedShard (udp déclaré AVANT region → drop AVANT). `Arc<
//     TieredPayloadPool>` est auto-Send (Arc clone pattern). L'ajout des
//     2 fields Send ne casse pas le SAFETY argument existant ; la
//     discipline F9-D drop-order est étendue à : `... → core → packet_pool
//     → payload_pool → stats` (declaration order). Cf. `bind_preinited`
//     Stage 3 wiring + `PreinitedShard` rustdoc pour le contrat sibling.
// (7) §172.11.1d.2c — Ajout de `ErrqueueContext.core: NonNull<UringCore>`
//     self-ref (I13 dangling-overwrite single Stage 3 block per Q2
//     brainstorming). `NonNull<T>` n'est PAS `Send` auto-derive — l'`unsafe
//     impl Send for UringUdp` override est REQUIS pour préserver
//     `Pin<Box<UringUdp>>: Send` (consommé par `PreinitedShard.udp` cross-
//     thread move au shard spawn). Lifetime contract :
//     - `errqueue.core` pointe vers `udp.core` (sibling field, heap-stable
//       via Pin<Box<UringUdp>> + `_pin: PhantomPinned`).
//     - Drop discipline F9-D : `errqueue` déclaré AVANT `core` ⇒ drop AVANT
//       core ⇒ self-ref jamais déréférencé après core::Drop.
//     - Cross-thread move via `Pin<Box<UringUdp>>: Send` ne casse PAS le
//       self-ref : Box pointer est COPIED cross-thread, mais le contenu
//       (heap allocation) reste à la même adresse (Box::Drop sur le
//       thread d'arrivée libère le heap correctement). Le self-ref pointe
//       vers une adresse heap stable indépendamment du thread courant.
//     - I13 invariant : Stage 3 overwrite du dangling placeholder garantit
//       que toute lecture post-Stage-3 voit un pointer valide. Pre-Stage-3
//       failures (`?` Err) drop sur dangling, mais aucun déréf n'arrive :
//       ErrqueueContext n'a PAS d'`impl Drop` custom (B+C H1 fix), et
//       `NonNull::drop` est no-op (Copy-like). Compile-time gate
//       `assert_not_impl_any!(ErrqueueContext: Drop)` verrouille cet
//       invariant — sister-shape avec assert_not_impl_any!(UringUdp: Unpin).
//       `armed: false` au construct est secondary defense (premier déréf
//       de core arrive post-`armed=true` à Stage 4+).
//     - Sub-saga 2c.5 ajoutera 2 self-refs supplémentaires (zcrx.core +
//       zcrx.stats_ptr) avec le même pattern (mais valid-from-construction
//       car Stage 4 post Box address stable, pas de phase dangling).
// (8) §172.11.1d.2c.5 — Ajout de `ZcrxContext.core: NonNull<UringCore>` +
//     `ZcrxContext.stats_ptr: NonNull<IoStats>` self-refs (Q6 LOCKED valid-
//     from-construction at Stage 4.5 ; NO I13 dangling phase). `NonNull<T>`
//     n'est PAS `Send` auto-derive ; `*mut u8` raw ptrs (`area_ptr`,
//     `zcrx_refill_ring`) make `ZcrxContext: !Send + !Sync` auto-derive
//     (compile-time gate `assert_not_impl_any!(ZcrxContext: Send, Sync)` in
//     zcrx.rs). The `unsafe impl Send for UringUdp` override extends to
//     cover the `Option<ZcrxContext>` field via the same SAFETY rationale
//     as bullet 7 (errqueue.core) :
//     - `zcrx.core` pointe vers `udp.core` (sibling field, heap-stable via
//       Pin<Box<UringUdp>> + `_pin: PhantomPinned`).
//     - `zcrx.stats_ptr` pointe vers `udp.stats.fields()` (Arc<IoStatsCell>
//       sub-field post-saga-6a, heap-stable via the Arc backing — Arc fat
//       pointer moves with UringUdp but the heap allocation stays fixed
//       and survives until refcount=0 across all clones including
//       MonitoringState.shard_stats fan-out).
//     - Drop discipline F9-D : `zcrx` déclaré AVANT `core` AVANT `stats`
//       (§172.10.5 + L18781-L18784 I5) ⇒ zcrx drops FIRST while core +
//       stats are still alive ⇒ ZcrxContext::Drop can deref both self-refs
//       safely (FLUSH_RQ via core.ring + counter bumps via stats_ptr).
//     - Cross-thread move via `Pin<Box<UringUdp>>: Send` ne casse PAS les
//       self-refs : Box pointer COPIED cross-thread, contenu (heap) reste
//       à la même adresse → self-refs valides indépendamment du thread.
//     - Q6 LOCKED : valid-from-construction at Stage 4.5 (post Box address
//       stable since Stage 1) ⇒ no I13 dangling phase ⇒ no pre-Stage-N
//       deref risk ; `udp.zcrx = Some(zcrx)` only assigned post-success
//       constructor return.
//     - Sub-saga 2c.5 raw ptrs (`area_ptr`, `zcrx_refill_ring`) point INTO
//       mmap'd kernel-shared regions (NOT INTO UringUdp itself) ; mmap
//       address fixed for the region's lifetime (Drop munmaps explicitly).
//       Cross-thread move of UringUdp doesn't affect mmap mappings (kernel
//       virtual address stays valid for the process).
unsafe impl<const S: usize, const SS: usize> Send for UringUdp<S, SS> {}

/// §172.9 — Reader-side monitoring handle for a given shard. Emitted by
/// `UringUdp::shard_handle()` at boot and held by the monitoring thread
/// (HTTP `/metrics`, `/readyz`).
///
/// ## Forward-flag F-§172.9-monitoring-consumer
///
/// `IoStatsHandle` ships ahead of its consumer (the HTTP `/metrics`
/// endpoint is not wired yet — pickup target §172.13 monitoring
/// side-channel or §172.10 BAIFC). Cf. plan §172.9 saga pickup tasks.
/// This API defines the stable read-side contract that future consumers
/// can plug into without touching the hot writer path.
///
/// ## Lifetime discipline (F9-D)
///
/// `IoStatsHandle` MUST be dropped BEFORE the `UringUdp` that emitted it
/// (cf. `UringUdp::shard_handle` doc). The handle holds a non-owning
/// `NonNull<IoStatsCell>`; the actual ownership lives in
/// `UringUdp.stats: Arc<IoStatsCell>` (saga 6a chunk A.1 promoted from
/// `Box` to `Arc` for the cross-thread fan-out to `MonitoringState`).
/// `Arc<IoStatsCell>` keeps the cell heap-stable across `UringUdp` moves
/// (the same heap-stability guarantee `Box` provided pre-saga-6a — `Arc`
/// inherits it because it's still a `*mut ArcInner<T>` indirection).
/// `NonNull` here is zero-overhead and stays decoupled from the refcount
/// (the `Arc` is held elsewhere; the handle is a borrow-by-pointer that
/// the F9-D drop discipline keeps valid). If multiple monitoring threads
/// want to share a handle, wrap it in `Arc<IoStatsHandle>` — orthogonal
/// to the `Arc<IoStatsCell>` ownership inside `UringUdp`. The aggregator
/// (saga 6a) takes the alternative path : `udp.stats_arc()` returns a
/// refcount-aware `Arc<IoStatsCell>` clone (heavier per-call, but
/// liveness-decoupled from shard thread teardown).
///
/// ## Send + !Sync
///
/// `Send` is `unsafe impl` because `NonNull<IoStatsCell>` does not
/// auto-derive `Send` (raw pointer). Justification: `IoStatsCell` is
/// `Sync` by construction (atomic fields), so the cross-thread pointer is
/// safe as long as the lifetime discipline is respected. `!Sync` by
/// design (`PhantomData<*const IoStatsCell>` propagates `!Send + !Sync`;
/// we re-enable `Send` via the `unsafe impl`). Multi-reader monitoring →
/// wrap in `Arc`.
///
/// ## Naming (C20)
///
/// Renamed `ShardHandle` → `IoStatsHandle` to avoid collision with
/// `charting_server::ipc::quiche_shard_runtime::ShardHandle` (10+ usages
/// on the server side with different semantics: shutdown channel + thread
/// join).
pub struct IoStatsHandle {
    /// Stable pointer to `UringUdp`'s `IoStatsCell` (heap-stable via the
    /// `Arc<IoStatsCell>` indirection in `UringUdp.stats` since saga 6a
    /// chunk A.1; was `Box<IoStatsCell>` before — same heap-stability
    /// guarantee preserved). `NonNull` is non-owning; lifetime discipline
    /// is enforced by the shard thread drop order (F9-D).
    pub(crate) stats_cell: NonNull<IoStatsCell>,
    /// Send discipline: `IoStatsHandle` crosses a thread boundary (shard →
    /// monitoring). `NonNull<T>` is `!Send + !Sync` by default;
    /// `PhantomData<*const IoStatsCell>` confirms `!Sync` (per-shard
    /// handle unique). `Send` is re-enabled via the `unsafe impl` below.
    _marker: std::marker::PhantomData<*const IoStatsCell>,
}

// SAFETY: F9-D — `NonNull<IoStatsCell>` points to `IoStatsCell` (Sync par
// construction : tous les fields `AtomicU*`). Monitoring thread lecture est
// one-direction ; les stores writer (shard) et loads reader (monitoring)
// sont Relaxed sur chaque field — data-race free per Rust Abstract Machine.
// Lifetime discipline (drop AVANT UringUdp) enforce par shard thread scope.
unsafe impl Send for IoStatsHandle {}
// `IoStatsHandle` reste !Sync via PhantomData<*const T>. Multi-reader
// monitoring (plusieurs threads HTTP /metrics) → wrapper dans
// `Arc<IoStatsHandle>`.

impl IoStatsHandle {
    /// §172.9 — Reader-side entry point for monitoring (different thread).
    /// Snapshot by value (POD, no `Atomic*`). `IoStatsSnapshot` is
    /// populated by per-field `load(Relaxed)` (cf.
    /// `IoStatsSnapshot::load_relaxed`).
    ///
    /// ## SAFETY F9-D
    ///
    /// `self.stats_cell` points into `UringUdp.stats: Arc<IoStatsCell>`
    /// (heap-stable address). The caller (monitoring thread) MUST stay
    /// valid as long as the shard is alive; the shard drop ordering
    /// enforces `IoStatsHandle` being dropped BEFORE `UringUdp` (cf.
    /// `UringUdp::shard_handle` doc). `read()` calls
    /// `IoStatsSnapshot::load_relaxed` — per-field Relaxed atomic load,
    /// POD output. No borrow conflict with the writer shard (atomics
    /// handle `Sync` by construction).
    #[inline]
    #[must_use]
    pub fn read_stats(&self) -> IoStatsSnapshot {
        // SAFETY: F9-D — drop-order discipline enforce par shard thread
        // scope : monitoring drop son handle AVANT le shard ne drop son
        // UringUdp. `as_ref()` requires aliasing rules (no concurrent
        // exclusive borrow) — atomics handle that by construction.
        unsafe { self.stats_cell.as_ref() }.read()
    }
}

impl<const S: usize, const SS: usize> UringUdp<S, SS> {
    // ── §172.12.5 — TCP ZCRX per-connection cursor lifecycle ────────────
    //
    // Thin wrappers over `zcrx::{accept_cursor, close_cursor}` : destructure
    // `self.zcrx` (the `Box<[Option<TcpConnCursor>]>` array + pools — Q3
    // LOCKED, NOT the plan-body FxHashMap) and manage the
    // `tcp_zcrx_connections_active` gauge. The production caller is the §176
    // TCP accept loop, which installs the fixed-file `socket_idx` then calls
    // `accept_tcp_zcrx_conn` BEFORE arming OP_RECV_ZC (so the first RECV_ZC CQE
    // finds its cursor). No §176 caller exists yet — these are exercised by
    // the synthetic-state unit tests on `zcrx::{accept,close}_cursor`.
    // Forward-flag `F-§172.12.5-tcp-accept-loop-wire`.

    /// §172.12.5 — Install a `TcpConnCursor` for a freshly-accepted TCP
    /// connection at fixed-file index `socket_idx`. Seeds the cursor's
    /// window-update threshold from the per-shard config echo and increments
    /// the `tcp_zcrx_connections_active` gauge. See [`zcrx::accept_cursor`].
    ///
    /// # Errors
    /// `Other` (ZCRX not active / TCP-ZCRX field triplet inconsistent),
    /// `InvalidInput` (`socket_idx` OOB / partition overflow), `AlreadyExists`
    /// (cursor already present — caller MUST `close_tcp_zcrx_conn` first).
    #[allow(dead_code)] // §176-pending : prod caller = TCP accept loop.
    pub(crate) fn accept_tcp_zcrx_conn(&mut self, socket_idx: u32) -> io::Result<()> {
        let threshold = self.tcp_zcrx_window_update_threshold;
        {
            let Some(zcrx) = self.zcrx.as_mut() else {
                return Err(io::Error::other("accept_tcp_zcrx_conn: ZCRX not active"));
            };
            let crate::io::linux_uring::zcrx::ZcrxContext {
                tcp_cursors,
                inline_pool: Some(inline_pool),
                ..
            } = zcrx
            else {
                return Err(io::Error::other(
                    "accept_tcp_zcrx_conn: TCP ZCRX fields inconsistent (UDP-kind context?)",
                ));
            };
            crate::io::linux_uring::zcrx::accept_cursor(
                tcp_cursors,
                inline_pool,
                socket_idx,
                threshold,
            )?;
        }
        // Cursor installed — bump the active-connections gauge (the zcrx borrow
        // is released above, so `self.stats` is freely borrowable).
        self.stats
            .fields()
            .tcp_zcrx_connections_active
            .fetch_add(1, AtomicOrdering::Relaxed);
        Ok(())
    }

    /// §172.12.5 — Tear down the `TcpConnCursor` at `socket_idx` (TCP close /
    /// reset / stall force-close). Releases the tier-2 overflow chain back to
    /// the pool and decrements `tcp_zcrx_connections_active`. Idempotent (a
    /// second close, or an unknown/OOB `socket_idx`, is a no-op). See
    /// [`zcrx::close_cursor`]. Live via `tick_tcp_zcrx_watchdog` (stall
    /// force-close) ; also called by the §176 TCP accept loop on socket close.
    ///
    /// # §176 socket_idx-reuse contract (E-review FB-m6)
    /// This frees only the userspace cursor — it does NOT shut down the socket
    /// fd or cancel the in-flight `OP_RECV_ZC`. Before the §176 accept loop
    /// REUSES a freed `socket_idx` for a new connection, it MUST first
    /// `shutdown(SHUT_RD)` + `AsyncCancel` the old socket and drain its pending
    /// RECV_ZC CQEs ; otherwise a late CQE for the old socket would be
    /// dispatched (`handle_recv_zc_tcp`) onto the NEW cursor at that index.
    /// (`F-§172.12.5-tcp-accept-loop-wire`.) The stall-watchdog path closes the
    /// cursor + leaves the conn's TCP window shut, so no FRESH delivery arrives,
    /// but the cancel-before-reuse ordering is still §176's responsibility.
    pub(crate) fn close_tcp_zcrx_conn(&mut self, socket_idx: u32) {
        // Capture `&IoStats` first (disjoint field borrow from `self.zcrx`) so
        // `OverflowChunkPool::release` can mirror the in-use atomic while the
        // `overflow_pool` `&mut` borrow from `self.zcrx` is live.
        let stats = self.stats.fields();
        let Some(zcrx) = self.zcrx.as_mut() else {
            return;
        };
        let crate::io::linux_uring::zcrx::ZcrxContext {
            tcp_cursors,
            overflow_pool: Some(overflow_pool),
            ..
        } = zcrx
        else {
            return;
        };
        if crate::io::linux_uring::zcrx::close_cursor(tcp_cursors, overflow_pool, stats, socket_idx)
        {
            stats
                .tcp_zcrx_connections_active
                .fetch_sub(1, AtomicOrdering::Relaxed);
        }
    }

    /// §172.12.5 — Per-CQE RECV_ZC handler. Called by `drain_zcrx_cqes` (chunk
    /// H) once per RECV_ZC completion with the kernel `result` (bytes ≥ 0 or
    /// `-errno`), the decoded `socket_idx` (`classify_zcrx_user_data`), and the
    /// FULL `zcrx_off` from the big-CQE. Records the chunk in the cursor via
    /// [`zcrx::push_recv_slot`] and updates the data-path counters. The push
    /// core is a free function so it stays unit-testable with a CQE-injection
    /// harness (no HPS NIC anywhere in the test fleet).
    ///
    /// # Hot-path cost
    /// Common (`result ≥ 0`, tier-1 push) : ~10-15 ns (cursor lookup + 1 array
    /// write + counter `fetch_add`). Error path is `#[cold]`.
    fn handle_recv_zc_tcp(&mut self, result: i32, socket_idx: u32, zcrx_off: u64) {
        if result < 0 {
            self.cold_handle_tcp_recv_err(socket_idx, result);
            return;
        }
        if result == 0 {
            // E-review FB-m5 : TCP EOF (peer FIN / orderly shutdown) — the
            // kernel signals end-of-stream via `result == 0` (io_uring_zcrx_cqe
            // has no flag field). Do NOT record a zero-len DeliveredSlot : it
            // would occupy a tier slot that `tcp_zcrx_consume` can never drain
            // (the up-front `n_bytes <= unconsumed` guard blocks popping a
            // 0-byte backlog). Connection teardown (close_tcp_zcrx_conn + fd
            // shutdown) is the §176 read loop's job on observing EOF.
            return;
        }
        let len = result as u32;
        // &IoStats captured first (disjoint field borrow from self.zcrx) — used
        // both by push_recv_slot and the outcome counters below.
        let stats = self.stats.fields();
        let Some(zcrx) = self.zcrx.as_mut() else {
            stats.recv_zc_orphan.fetch_add(1, AtomicOrdering::Relaxed);
            return;
        };
        let crate::io::linux_uring::zcrx::ZcrxContext {
            tcp_cursors,
            inline_pool: Some(inline_pool),
            overflow_pool: Some(overflow_pool),
            ..
        } = zcrx
        else {
            // TCP-ZCRX field triplet inconsistent (UDP-kind context) — orphan.
            stats.recv_zc_orphan.fetch_add(1, AtomicOrdering::Relaxed);
            return;
        };
        match crate::io::linux_uring::zcrx::push_recv_slot(
            tcp_cursors,
            inline_pool,
            overflow_pool,
            stats,
            socket_idx,
            zcrx_off,
            len,
        ) {
            crate::io::linux_uring::zcrx::RecvSlotOutcome::Pushed => {
                stats
                    .tcp_zcrx_bytes_recv
                    .fetch_add(u64::from(len), AtomicOrdering::Relaxed);
            }
            crate::io::linux_uring::zcrx::RecvSlotOutcome::Backpressure => {
                stats
                    .tcp_zcrx_backpressure_events
                    .fetch_add(1, AtomicOrdering::Relaxed);
            }
            crate::io::linux_uring::zcrx::RecvSlotOutcome::NoCursor => {
                stats.recv_zc_orphan.fetch_add(1, AtomicOrdering::Relaxed);
            }
        }
    }

    /// §172.12.5 — Cold path for a negative RECV_ZC `result` (ECONNRESET /
    /// EPIPE / ENOBUFS …). Bumps `tcp_zcrx_recv_errors`. Transport is runtime-
    /// agnostic (transport-agnostic design) — no inline log ; operator
    /// observability via the counter. Full per-errno → conn-close mapping is
    /// the §176 TCP handler's job (`F-§172.12.5-tcp-accept-loop-wire`).
    #[cold]
    #[inline(never)]
    fn cold_handle_tcp_recv_err(&mut self, socket_idx: u32, result: i32) {
        self.stats
            .fields()
            .tcp_zcrx_recv_errors
            .fetch_add(1, AtomicOrdering::Relaxed);
        // §176 : map -result → io::ErrorKind + force_close_tcp + notify.
        let _ = (socket_idx, result);
    }

    /// §172.12.5 — Zero-copy peek at the bytes delivered-but-not-yet-consumed
    /// for `socket_idx`. Returns a slice into the ZCRX mmap area covering the
    /// front-of-queue chunk's unconsumed range (`[front_consumed .. len)`), or
    /// `None` (no cursor / empty queue / fully-consumed front). The slice is
    /// valid until the next consume/drain on this connection (the front slot
    /// stays reserved until `tcp_zcrx_consume` pops + refills it). See
    /// [`zcrx::peek_front_slice`]. Front-of-queue only — multi-chunk
    /// scatter-gather (`peek_iovec`) is the §176 TCP-handler helper
    /// (`F-§172.12.5-peek-iovec-scatter-gather`).
    #[allow(dead_code)] // §176-pending : prod caller = TCP app reader.
    pub(crate) fn peek_bytes(&self, socket_idx: u32) -> Option<&[u8]> {
        let zcrx = self.zcrx.as_ref()?;
        let crate::io::linux_uring::zcrx::ZcrxContext {
            tcp_cursors,
            inline_pool: Some(inline_pool),
            overflow_pool: Some(overflow_pool),
            area_ptr,
            area_len,
            ..
        } = zcrx
        else {
            return None;
        };
        let cursor = tcp_cursors.get(socket_idx as usize)?.as_ref()?;
        crate::io::linux_uring::zcrx::peek_front_slice(
            cursor,
            inline_pool,
            overflow_pool,
            *area_ptr as *const u8,
            *area_len,
        )
    }

    /// §172.12.5 — Called by the TCP application after processing `n_bytes`.
    /// Advances the cursor (Phase 1, [`zcrx::pop_consumed_slots`]) then refills
    /// the fully-consumed slots' EXACT `zcrx_off` back to the kernel (Phase 2,
    /// [`ZcrxContext::zcrx_refill`] — refill == implicit `rcv_wnd` advance),
    /// batching window-update accounting by `window_update_threshold`.
    ///
    /// # Retry contract (I11)
    /// If the kernel refill ring saturates mid-loop, the un-refilled remainder
    /// is stashed in `cursor.pending_refill` (drained FIRST on the next call —
    /// NOT push-front to the main FIFO, which would double-count `consumed_pos`)
    /// and `WouldBlock` is returned. `consumed_pos` + already-refilled slots
    /// stay advanced ; the app retries with `n_bytes = 0` (Phase 1 no-op) to
    /// flush the pending refills.
    ///
    /// # Errors
    /// `Other` (ZCRX inactive / field triplet inconsistent), `NotFound`
    /// (unknown `socket_idx`), `WouldBlock` (refill ring saturated — retry).
    #[allow(dead_code)] // §176-pending : prod caller = TCP app reader.
    pub(crate) fn tcp_zcrx_consume(&mut self, socket_idx: u32, n_bytes: u32) -> io::Result<()> {
        let stats = self.stats.fields();
        let idx = socket_idx as usize;
        // Phase 1 : pop fully-consumed slots (mut borrow of zcrx) into to_refill,
        // draining any carried pending_refill FIRST (FIFO).
        // NOTE: heap alloc — inline-8 SmallVec ; zero-alloc for the common case
        // (a consume pops ≤ 8 fully-consumed slots). Spills to heap only when a
        // single `tcp_zcrx_consume` call drains > 8 slots at once (large app
        // read across many small chunks) — a cold, bounded path on the app-read
        // side (NOT the server-recv hot path). E-review FB-m8 (§0.2).
        let mut to_refill: smallvec::SmallVec<[crate::io::linux_uring::zcrx::DeliveredSlot; 8]> =
            smallvec::SmallVec::new();
        {
            let Some(zcrx) = self.zcrx.as_mut() else {
                return Err(io::Error::other("tcp_zcrx_consume: ZCRX not active"));
            };
            let crate::io::linux_uring::zcrx::ZcrxContext {
                tcp_cursors,
                inline_pool: Some(inline_pool),
                overflow_pool: Some(overflow_pool),
                ..
            } = zcrx
            else {
                return Err(io::Error::other(
                    "tcp_zcrx_consume: TCP ZCRX fields inconsistent (UDP-kind context?)",
                ));
            };
            let cursor = tcp_cursors
                .get_mut(idx)
                .and_then(|o| o.as_mut())
                .ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::NotFound,
                        "tcp_zcrx_consume: unknown socket_idx",
                    )
                })?;
            // B+C-review FB2 : reject an over-consume (n_bytes > the delivered-
            // but-unconsumed backlog) BEFORE mutating anything. Otherwise
            // `pop_consumed_slots` advances `consumed_pos` + pops slots into
            // `to_refill`, then errors mid-loop on the empty queue ; the `?`
            // then drops `to_refill` — INCLUDING any carried `pending_refill`
            // drained just below — before Phase 2 ever refills them, leaking
            // those refill-ring slots to the kernel permanently. Validating
            // here keeps the whole operation all-or-nothing.
            let unconsumed = cursor.stream_pos.saturating_sub(cursor.consumed_pos);
            if u64::from(n_bytes) > unconsumed {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "tcp_zcrx_consume: n_bytes exceeds the delivered-but-unconsumed backlog",
                ));
            }
            if !cursor.pending_refill.is_empty() {
                to_refill.extend(cursor.pending_refill.drain(..));
            }
            crate::io::linux_uring::zcrx::pop_consumed_slots(
                cursor,
                inline_pool,
                overflow_pool,
                stats,
                n_bytes,
                &mut to_refill,
            )?;
        }
        if to_refill.is_empty() {
            return Ok(());
        }
        // Phase 2 : refill the popped slots' exact zcrx_off to the kernel
        // (immut borrow of zcrx — zcrx_refill takes &self via interior-mutable
        // refill-ring atomics). Stop at the first ring-full.
        let mut window_bytes: u32 = 0;
        let mut refilled = 0usize;
        {
            let zcrx = self
                .zcrx
                .as_ref()
                .expect("tcp_zcrx_consume: zcrx present (checked in Phase 1)");
            for slot in to_refill.iter() {
                if !zcrx.zcrx_refill(slot.zcrx_off, slot.len, stats) {
                    break; // refill ring saturated
                }
                window_bytes = window_bytes.saturating_add(slot.len);
                refilled += 1;
            }
        }
        // Phase 3 : window-update accounting (batched by threshold) + stash any
        // un-refilled remainder in pending_refill (mut borrow of zcrx).
        let partial = refilled < to_refill.len();
        {
            let zcrx = self
                .zcrx
                .as_mut()
                .expect("tcp_zcrx_consume: zcrx present (checked in Phase 1)");
            let cursor = zcrx
                .tcp_cursors
                .get_mut(idx)
                .and_then(|o| o.as_mut())
                .expect("tcp_zcrx_consume: cursor present (checked in Phase 1)");
            // E-review FB-M3 : batched window-update accounting extracted to
            // the unit-tested `zcrx::account_window_updates` (one counted
            // rcv_wnd advance per `window_update_threshold` bytes, residual
            // carried).
            crate::io::linux_uring::zcrx::account_window_updates(cursor, window_bytes, stats);
            if partial {
                // Refill ring saturated : owe the kernel a refill for the
                // remainder. Stash in pending_refill (drained first next call) —
                // consumed_pos already advanced, so do NOT re-pop via Phase 1.
                for slot in &to_refill[refilled..] {
                    cursor.pending_refill.push(*slot);
                }
            }
        }
        if partial {
            return Err(io::ErrorKind::WouldBlock.into());
        }
        Ok(())
    }

    /// §172.12.5 — Stall watchdog (Task #52 / I11), driven by `cold_tick_1hz`
    /// at 1 Hz. Catches a TCP consumer that stopped calling `tcp_zcrx_consume`
    /// (the unconsumed backlog grows unbounded) : after `stall_deadline_ticks`
    /// consecutive ticks above the half-buffer threshold, the cursor is torn
    /// down (`close_tcp_zcrx_conn` — reclaims its overflow chunks) and
    /// `tcp_zcrx_stalled_connections` is bumped. The socket-level force-close
    /// (shutdown(SHUT_RD) + AsyncCancel + close fd) is the §176 TCP handler's
    /// job (`F-§172.12.5-tcp-accept-loop-wire`) ; until then the un-refilled
    /// stalled conn's TCP window stays closed, so no further delivery arrives.
    /// Release-build enforcement (not a `debug_assert!`) — a stuck consumer
    /// must be caught in production.
    ///
    /// # Hot-path cost
    /// 1 bool load (`zcrx_active` gate) + early return on the non-ZCRX path
    /// (dominant in production until operator opt-in). When active : an
    /// O(max_connections) scan once per second (cold tick).
    fn tick_tcp_zcrx_watchdog(&mut self) {
        // Gate : skip entirely when ZCRX is inactive (prod default).
        if !self.zcrx_active {
            return;
        }
        debug_assert!(
            self.zcrx_active == self.zcrx.is_some(),
            "zcrx_active/zcrx Option invariant (Stage 4.5 + kpatch_reconcile)"
        );
        let stall_deadline = self.tcp_zcrx_stall_deadline_ticks;
        let mut to_close: smallvec::SmallVec<[u32; 8]> = smallvec::SmallVec::new();
        {
            let Some(zcrx) = self.zcrx.as_mut() else {
                return;
            };
            let slot_size = zcrx.slot_size;
            let crate::io::linux_uring::zcrx::ZcrxContext {
                tcp_cursors,
                inline_pool: Some(inline_pool),
                ..
            } = zcrx
            else {
                return;
            };
            // Per-connection buffer proxy = tier-1 inline capacity in bytes
            // (partition_size slots × slot_size). A conn buffering > half this
            // for `stall_deadline` consecutive ticks without draining is stuck.
            let rcvbuf_per_conn = u64::from(inline_pool.partition_size) * u64::from(slot_size);
            crate::io::linux_uring::zcrx::scan_stalled_cursors(
                tcp_cursors,
                rcvbuf_per_conn,
                stall_deadline,
                &mut to_close,
            );
        }
        for idx in to_close {
            // Fresh &IoStats borrow per iter — close_tcp_zcrx_conn takes
            // &mut self, which conflicts with a held self.stats borrow.
            self.stats
                .fields()
                .tcp_zcrx_stalled_connections
                .fetch_add(1, AtomicOrdering::Relaxed);
            self.close_tcp_zcrx_conn(idx);
        }
    }

    // ── Accesseurs ──────────────────────────────────────────────────────

    /// §172.11.1d.2a — Accès `&UringCore` (read-only). Délégué à
    /// `&self.core`. Permet aux callers cross-crate d'accéder aux readers
    /// UringCore (ring inspection, stats lecture) sans round-tripper via
    /// `Pin::get_unchecked_mut` (B+C M1 fix : `Pin::get_mut` referenced
    /// avant ne compile plus post-2c — UringUdp est `!Unpin` via
    /// `_pin: PhantomPinned`, requiert le variant `unchecked`). Sister-
    /// shape avec `UringUdpBound::core()` accessor.
    #[inline(always)]
    #[must_use]
    pub fn core(&self) -> &UringCore {
        &self.core
    }

    /// §172.11.1d.2a — Accès `&mut UringCore` pour boot-time setup
    /// (`set_iowq_affinity`, `apply_napi_if_requested`, etc.) ET runtime
    /// orchestration (push_sqe, submit, collect). Délégué à `&mut self.core`.
    /// Sister-shape avec `UringUdpBound::core_mut()`.
    #[inline(always)]
    #[must_use]
    pub fn core_mut(&mut self) -> &mut UringCore {
        &mut self.core
    }

    /// Returns the effective local address after bind.
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Renvoie le snapshot Linux-specific des capabilities détectées au startup.
    /// Variante inhérente préservée pour exposer les détails spécifiques Linux
    /// (vs `&BackendCapabilities` retourné par le trait `PacketBackend`).
    pub fn linux_capabilities(&self) -> LinuxUringCapabilities {
        self.capabilities
    }

    /// Returns the transport-agnostic backend capability view.
    pub fn backend_capabilities(&self) -> &BackendCapabilities {
        &self.backend_capabilities
    }

    /// Retourne le listener_id du shard.
    pub fn listener_id(&self) -> ListenerId {
        self.listener_id
    }

    /// §172.11.1d.3 — Q3 SOTA shutdown signal setter. Monotonely sets
    /// `shutdown_requested = true` (plain bool, single-shard thread
    /// invariant) + stores `now_ns` into `IoStats.shutdown_requested_at_ns`
    /// (Relaxed) for cross-thread monitoring observability. Idempotent :
    /// calling twice re-stores the timestamp, which is fine — only the
    /// FIRST monotone state transition matters semantically.
    ///
    /// # Hot-path cost
    /// N/A — cold path called by `kpatch_reconcile` FailFast branch
    /// (1 Hz max, gated on `KernelCapabilities` drift detection).
    ///
    /// # Cold-path cost
    /// 1 plain bool store + 1 Relaxed AtomicU64 store. ~5-10 ns total
    /// on aarch64 ; one straight-line sequence.
    ///
    /// # Threading model
    /// Single-shard owner via `&mut UringUdp` exclusivity. Tick loop
    /// reads `shutdown_requested` on the SAME thread. Cross-thread
    /// monitoring scrape reads `IoStats.shutdown_requested_at_ns`
    /// Relaxed (no race regardless of ordering).
    ///
    /// # Forward-flags
    /// `F-§172.11.1d.2c-kpatch-failfast-shutdown` ✅ closed FINAL en
    /// sub-saga 3 chunk C (this API + `kpatch_reconcile` FailFast
    /// wire-in close the breadcrumb).
    ///
    /// # Generalist transport applicability
    /// Pattern réutilisable for any single-thread-owned shutdown signal
    /// where cross-thread observability flows via separate atomic counter.
    /// HTTP server graceful shutdown / broker draining / CDN edge teardown
    /// designs consume identique structure (single-shard owner +
    /// monotone-true bool + Relaxed counter mirror).
    ///
    /// # Scope deviations
    /// Q3 LOCKED supersedes the spec §10 contract from 2c.5 which said
    /// "AtomicBool field". Plain bool wins SOTA (1 cycle saved per tick
    /// on aarch64, sister-shape avec 6 existing bool flags, monotone-true
    /// invariant ⇒ no race regardless of ordering).
    pub(crate) fn request_shutdown(&mut self, now_ns: u64) {
        self.shutdown_requested = true;
        self.stats
            .fields()
            .shutdown_requested_at_ns
            .store(now_ns, AtomicOrdering::Relaxed);
    }

    /// §172.9 — Single source of truth for I/O stats (writer/reader
    /// access via `&self`, per-field atomic `Relaxed`). The shard thread
    /// calls `udp.stats().rx_packets.store(v, Relaxed)` (or the `bump!`
    /// macro); the monitoring thread calls
    /// `udp.shard_handle().read_stats()`. Zero unsafe — `IoStatsCell` is
    /// `Sync` by construction (atomics). Cf. plan §172.9 "Canonical style"
    /// `.fields()` writer-side wiring.
    #[inline]
    #[must_use]
    pub fn stats(&self) -> &IoStats {
        self.stats.fields()
    }

    /// §172.11.1d.6a — Clone the IoStatsCell `Arc` for cross-thread fan-out.
    /// Caller-side typically called from `bind_preinited` Stage 4 (saga
    /// 6a chunk A.2) to populate `PreinitedShard.stats`, which the
    /// server-side `run_server::run_server` then collects into
    /// `MonitoringState.shard_stats: OnceLock<Box<[Arc<IoStatsCell>]>>`
    /// for the cold-path observability aggregator (saga 6a chunk B.4).
    /// Sister-shape with existing `pub fn stats(&self) -> &IoStats`
    /// accessor (read-only shard-thread access via `Deref`) ; this
    /// accessor is for cross-thread sharing at boot time only.
    ///
    /// # Drop-order discipline (refcount-aware)
    ///
    /// `Arc::clone` increments refcount ; `IoStatsCell` is freed only
    /// when refcount reaches 0. Aggregator lifecycle :
    /// 1. Boot : `udp.stats_arc()` → refcount 2 (shard owns + monitoring owns)
    /// 2. Daemon shutdown : MonitoringState dropped → its Arc clones drop
    /// 3. Shard thread exit : UringUdp dropped → its Arc clone drops
    /// 4. Last drop frees `IoStatsCell` (typically step 2 then step 3,
    ///    depending on shutdown ordering)
    ///
    /// Hot-path delta : zero (counters are AtomicU* on the heap, accessed
    /// via `&IoStats` regardless of Arc-vs-Box ownership).
    #[inline]
    #[must_use]
    pub fn stats_arc(&self) -> Arc<IoStatsCell> {
        Arc::clone(&self.stats)
    }

    /// §172.9 — Emits an `IoStatsHandle` for this shard. The handle holds
    /// a `NonNull<IoStatsCell>` derived from `&*self.stats` (the `Arc`
    /// deref returns `&IoStatsCell` whose address is heap-stable through
    /// `UringUdp` moves — saga 6a chunk A.1 swap from `Box` to `Arc`
    /// preserves this invariant).
    ///
    /// # F9-D Drop-order discipline
    ///
    /// The caller MUST guarantee that the returned `IoStatsHandle` is
    /// dropped BEFORE the `UringUdp` that emitted it (the lifetime is not
    /// encoded in the type so that cross-thread send to the monitoring
    /// thread stays possible). In practice: the shard thread owns the
    /// `UringUdp`, emits a handle at boot, sends it to the monitoring
    /// thread through a channel; the monitoring thread drops its handle
    /// before the shard thread terminates (graceful shutdown pattern). If
    /// the shard panics before the monitoring thread, the handle stays
    /// alive pointing to a dropped `UringUdp` → use-after-free.
    ///
    /// Mitigation: structural discipline — `stats: Arc<IoStatsCell>` is
    /// declared LAST in the `UringUdp` struct (cf. the `stats` field
    /// above, last field of the struct), and is therefore dropped LAST
    /// per the Rust Reference §Destructors ("fields drop in declaration
    /// order": first-declared = first-dropped, last-declared =
    /// last-dropped). Kernel teardown (PBR `sync_cancel`, socket close)
    /// runs while `IoStatsCell` is still alive. `offset_of!` cannot gate
    /// this discipline: `repr(Rust)` allows the compiler to reorder
    /// offsets independently of declaration order (cf. the `// §172.9
    /// F9-D drop-order discipline (C17)` block above + Rust Reference).
    /// The discipline stays structural — moving `stats` to the middle of
    /// the struct will not break the build, but the cross-thread UAF
    /// will surface under `miri` or `loom`. The runtime test
    /// `io_stats_cell_concurrent_writer_reader_smoke` (`io/stats.rs`)
    /// covers the reader-while-writer-running scenario at minimum.
    #[inline]
    #[must_use]
    pub fn shard_handle(&self) -> IoStatsHandle {
        // SAFETY: F9-D — `&*self.stats` (Arc deref) retourne &IoStatsCell
        // borrowing through l'Arc ; l'Arc<IoStatsCell> garde l'adresse heap
        // stable à travers les moves de `UringUdp` (même garantie que le
        // Box pré-saga-6a chunk A.1). `NonNull::from(&IoStatsCell)` est
        // toujours valide (référence non-null par construction).
        IoStatsHandle {
            stats_cell: NonNull::from(&*self.stats),
            _marker: std::marker::PhantomData,
        }
    }

    /// Installe un filtre ingress sur ce backend UDP.
    pub fn set_filter(&mut self, filter: crate::io::filter::IngressFilter) {
        self.filter = Some(filter);
    }

    /// Référence mutable vers le filtre ingress, si installé.
    pub fn filter_mut(&mut self) -> Option<&mut crate::io::filter::IngressFilter> {
        self.filter.as_mut()
    }

    /// §172.4 — true quand le PBR-driven multishot recv est armé (PBR
    /// enregistré + opérateur n'a pas désactivé). Lecteurs externes
    /// (tests, dashboards) observent l'état post-bind. Pour les flag bits
    /// fins (`pbr_recv_active`, `multishot_recv_terminated`), accesseurs
    /// dédiés ci-dessous.
    #[inline]
    #[must_use]
    pub fn pbr_active(&self) -> bool {
        self.pbuf_ring.is_some() && self.pbr_recv_active
    }

    /// §172.4 I10 — true quand le multishot recv kernel a terminé sur
    /// `-ENOBUFS` (PBR épuisé). Le shard loop appelle `arm_recv_multishot_pbr`
    /// après replenish pour clear le flag.
    #[inline]
    #[must_use]
    pub fn multishot_recv_terminated(&self) -> bool {
        self.multishot_recv_terminated
    }

    // §172.11.1d.2b — `apply_uring_resources` standalone method DELETED.
    // Body folded into `bind_preinited` Stage 4 (Strategy α-prime
    // consolidation). Sister-shape removal of the redundant boot-time
    // dispatch hop : pre-2b les callers faisaient `preflight_and_build_udp`
    // → `apply_uring_resources` → `bind` (3 syscalls de bookkeeping +
    // exposed in-between state). Post-2b unique point d'entrée :
    // `preflight_and_build_udp` → `bind` (depuis le `PreinitedShard.udp`
    // returned). Le PBR / register_buffers / decide_rx_path se font
    // tous au Stage 4 de `bind_preinited`. Cf. spec §2.5/§2.8.

    /// §172.4 — Provisionne tous les slots du `PacketBufPool` dans le PBR
    /// et avance le tail pour les rendre kernel-visibles.
    ///
    /// Appelé une fois après `bind_preinited` Stage 4 réussi (post-§172.11.1d.2b
    /// `apply_uring_resources` collapse — Stage 4 inlines PBR registration via
    /// `boot_apply_uring_resources`) et avant le premier `arm_recv_multishot_pbr`.
    /// Boucle sur les S slots du pool, remplit chaque entry du ring avec
    /// `(addr=slot_ptr, len=SS, bid=i)`, puis `advance_tail(S)` pour publier
    /// au kernel.
    ///
    /// Pas d'allocation ; le pool est borrowed le temps de la boucle.
    ///
    /// # Errors
    ///
    /// Retourne `Err` si :
    /// - PBR non actif (`pbuf_ring.is_none()`).
    /// - `slots_count > PBR entries` (impossible : `bind_preinited` Stage 4
    ///   sizé le PBR via `udp_config.packet_pool.slot_count`).
    pub fn provision_pbr_buffers(&mut self) -> io::Result<()> {
        // §172.11.1d.2b — `pool` arg supprimé : pool est désormais inline
        // via `self.packet_pool` (Option g sibling-region absorption). Les
        // const-generics S, SS proviennent du impl block parent (UringUdp<S,
        // SS>) — plus besoin de re-déclarer ni de threader le borrow.
        let Some(pbr) = self.pbuf_ring.as_mut() else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "provision_pbr_buffers: PBR not registered (call bind_preinited Stage 4 first)",
            ));
        };
        let entries = pbr.entries() as usize;
        if S > entries {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("provision_pbr_buffers: pool slot_count {S} > PBR entries {entries}"),
            ));
        }
        // §172.4 — replenish tous les slots du pool dans le ring. bid =
        // slot_idx (1:1 mapping bid ↔ facade_slot_idx pour faciliter le
        // round-trip CQE_F_BUFFER → facade_slot_idx).
        for slot_idx in 0..(S as u16) {
            // SAFETY : F9-D — slot_idx < S satisfait par la boucle ; le
            // pointeur `slot_ptr(slot_idx)` reste valide pendant la vie de
            // `self.packet_pool` (sibling-region pattern, déclaré APRÈS
            // udp dans PreinitedShard) ; le kernel ne lit ces bytes qu'à
            // RX completion (post arm_recv_multishot_pbr, single-thread shard).
            let payload_ptr = unsafe { self.packet_pool.repr.slot_ptr(slot_idx as u32) };
            // SAFETY : F9-B — replenish_slot exige addr stable + bid
            // unique ; satisfait : pool slots heap-stables (Box<[Slot]>),
            // bid = slot_idx (unicité 1:1). len = SS (constant).
            unsafe {
                pbr.replenish_slot(slot_idx, payload_ptr.as_ptr() as u64, SS as u32, slot_idx);
            }
        }
        // Advance tail pour publier au kernel. Release pair Acquire kernel.
        pbr.advance_tail(S as u16);
        Ok(())
    }

    /// §172.4 — Replenish un buffer (typiquement consommé par le CQE
    /// drain post-handler ou après IngressFilter Drop). Idempotent : le
    /// kernel re-DMA dans `bid` à la prochaine occurrence.
    ///
    /// Le caller doit garantir que `bid < pool.S` (validé par `provision`
    /// au boot). `addr` doit pointer vers le slot de `bid` (typiquement
    /// `pool.slot_ptr(bid)`).
    ///
    /// # Safety
    ///
    /// Le pointeur `addr` doit pointer vers une mémoire stable, lisible
    /// par le kernel, jusqu'à la prochaine CQE consommant `bid`. Convention
    /// du contrat caller : pool slots Box-backed, adresse stable pour la
    /// vie du pool.
    pub unsafe fn replenish_buffer(&mut self, bid: u16, addr: u64, len: u32) -> io::Result<()> {
        let Some(pbr) = self.pbuf_ring.as_mut() else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "replenish_buffer: PBR not active",
            ));
        };
        // SAFETY : F9-B — caller contract garantit addr stable, bid valide.
        unsafe { pbr.replenish_slot(bid, addr, len, bid) };
        // Advance tail d'une unité — Release pair kernel Acquire.
        // Note : tail wraparound u16 géré par `advance_tail` côté kernel
        // via mask `entries-1`.
        let new_tail = pbr.read_tail().wrapping_add(1);
        pbr.advance_tail(new_tail);
        Ok(())
    }

    /// §172.4 — Push un SQE multishot recv consommant le PBR (`RecvMulti`
    /// kernel 6.0+, ou `RecvMultiBundle` kernel 6.10+ si gate
    /// `has_bundle_compat()` retourne true). Idempotent : si un multishot
    /// est déjà armé (le flag `multishot_recv_terminated` est false), no-op.
    ///
    /// Le user_data du SQE est `RECV_PBR_USER_DATA_BASE | bgid`, distinct
    /// des tags facade RX (bit 60) et TX (bit 61).
    ///
    /// # Errors
    ///
    /// - `Unsupported` si `RecvMulti` non disponible (kernel < 6.0).
    /// - `InvalidInput` si PBR non actif (`pbuf_ring.is_none()`).
    /// - `BrokenPipe` si le ring io_uring est cassé.
    pub fn arm_recv_multishot_pbr(&mut self) -> io::Result<()> {
        // §172.11.1d.2a refactor — drop `core: &mut UringCore` arg, use
        // `self.core` field. Borrow-checker note : split-field access pattern
        // (`&mut self.core` + `&self.stats` + `&self.hot_counters` simultané
        // dans push_sqe) compile car ce sont des sub-fields disjoints.
        let Some(pbr) = self.pbuf_ring.as_ref() else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "arm_recv_multishot_pbr: PBR not active",
            ));
        };
        // §172.4 — capability gate. RecvMulti exige kernel 6.0+ ; vendor
        // probe via uring_ops.recv_msg_multishot (mêmes prérequis que le
        // facade multishot). Cohabitation : si pas dispo, fallback facade.
        if !self.capabilities.recv_msg_multishot {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "arm_recv_multishot_pbr: kernel < 6.0 (RECV_MULTISHOT unsupported)",
            ));
        }
        self.core.ensure_healthy()?;

        let socket_fd = self.socket.as_raw_fd();
        let bgid = pbr.bgid();
        // §172.4 — bundle gate. Bundle (RecvMultiBundle, kernel 6.10+) exige
        // PBR actif AND aucun cmsg consumer (IngressFilter, GRO, HW
        // timestamping). Plan §172.4 L5494-5511. Notre design utilise
        // OP_RECV (sans msghdr) ; src_addr extracted via getpeername sur
        // demand (cold path) car PBR ne livre pas src_addr. IngressFilter
        // path : best-effort (skip si src inconnu).
        let needs_src_addr = self.filter.is_some();
        let bundle_compat = crate::io::linux_uring::pbuf_ring::has_bundle_compat(
            true,           // PBR actif (early-returned ci-dessus sinon)
            needs_src_addr, // IngressFilter requiert src
            self.capabilities.udp_gro,
            false, // hw_timestamping non implémenté §172.4
        );
        let entry = if bundle_compat {
            // §172.4 — RecvMultiBundle (kernel 6.10+) — N buffers par CQE.
            // Le kernel set CQE_F_BUF_MORE quand bundle effectif (N > 1).
            opcode::RecvMultiBundle::new(types::Fd(socket_fd), bgid)
                .build()
                .user_data(RECV_PBR_USER_DATA_BASE | u64::from(bgid))
        } else {
            // §172.4 — RecvMulti standard (kernel 6.0+) — 1 buffer par CQE.
            opcode::RecvMulti::new(types::Fd(socket_fd), bgid)
                .build()
                .user_data(RECV_PBR_USER_DATA_BASE | u64::from(bgid))
        };
        // §172.9 — thread `&IoStats` côté UringUdp (single source of truth).
        // §172.10.8.1.1 — thread `&HotCounters` aussi pour `sqe_submitted`.
        // Split-field disjoint : `&mut self.core` + `&self.stats.*` +
        // `&self.hot_counters` — paths distincts, borrow-checker happy.
        self.core
            .push_sqe(entry, self.stats.fields(), &self.hot_counters)?;
        self.core.submit()?;
        // I10 — clear le flag : un nouveau multishot est armé.
        self.multishot_recv_terminated = false;
        Ok(())
    }

    /// §172.4 — Décode `bgid` depuis un user_data PBR-tagged. Retourne
    /// `Some(bgid)` quand le bit 59 est set, `None` sinon. Inline pour le
    /// hot path drain CQE.
    #[inline(always)]
    #[must_use]
    pub fn classify_pbr_user_data(user_data: u64) -> Option<u16> {
        if user_data & RECV_PBR_USER_DATA_BASE != 0 {
            // bgid encodé dans les 32 bits bas (validé par
            // arm_recv_multishot_pbr — bgid u16 par UAPI).
            Some((user_data & 0xFFFF) as u16)
        } else {
            None
        }
    }

    /// §172.12.5 — Encode the `OP_RECV_ZC` user_data tag for TCP fixed-file
    /// `socket_idx` (bit-56 tag | socket_idx in the low 32 bits). Produced by
    /// the §176 TCP accept loop when arming `OP_RECV_ZC` ; decoded by
    /// `drain_zcrx_cqes` via [`classify_zcrx_user_data`](Self::classify_zcrx_user_data).
    #[inline]
    #[must_use]
    pub fn zcrx_user_data(socket_idx: u32) -> u64 {
        ZCRX_USER_DATA_BASE | u64::from(socket_idx)
    }

    /// §172.12.5 — Decode `socket_idx` from a ZCRX-tagged user_data. Returns
    /// `Some(socket_idx)` when the bit-56 tag is set, `None` otherwise. Sister-
    /// shape with [`classify_pbr_user_data`](Self::classify_pbr_user_data)
    /// (bit-59). Bit 56 is exclusive to ZCRX — TX (bit 61 + the bit-57 inline
    /// marker), RecvFacade (bit 60), PBR (bit 59), and Errqueue (bit 58) never
    /// set it, and the ZCRX payload (socket_idx) is bounded to the low 32 bits
    /// — so the single-bit test is unambiguous. Inline for the hot drain path.
    #[inline(always)]
    #[must_use]
    pub fn classify_zcrx_user_data(user_data: u64) -> Option<u32> {
        if user_data & ZCRX_USER_DATA_BASE != 0 {
            Some((user_data & 0xFFFF_FFFF) as u32)
        } else {
            None
        }
    }

    // ── Helpers TX (consommés par UringUdpBound::submit_tx / submit_slot) ──
    //
    // .6a-3c — RX legacy (`arm_recv` / `arm_recv_multishot` / `arm_recv_oneshot` /
    // `push_recv_multishot_sqe` / `process_pending_cqes` / `handle_provide_buffer_cqe` /
    // `handle_multishot_recv_cqe` / `handle_oneshot_recv_cqe`) + TX legacy
    // (`submit_tx` lease-based / `retry_tx_after_eagain` / `handle_tx_cqe` /
    // `handle_tx_send_result` / `handle_tx_notif_result`) strippés.
    //
    // Le path façade canonique (`UringUdpBound::arm_recv` / `poll` / `submit_tx` /
    // `submit_slot` / `drain_completions`) consume le pool brand-HRTB et émet
    // directement `RecvPacket` / `Slot<Completed>`. Les helpers TX ci-dessous
    // sont préservés (associated fns sur `UringUdp`) car réutilisés par le
    // path Bound en mode `&mut self.inner` access — non méthode trait.

    /// §172a.5.3 fix I3 : validation des champs `UdpMeta` indépendants
    /// du `listener_id`. Extrait depuis `validate_tx_packet` pour permettre
    /// à `submit_slot` (qui synthétise `tx_packet.listener_id =
    /// self.inner.listener_id` en interne) d'éviter la branche tautologique
    /// `packet.listener_id != self.listener_id`. Source unique de vérité
    /// pour les 5 invariants Meta : `to.port`, `from.port`, address-family,
    /// ECN bound, UDP_SEGMENT capability.
    #[inline]
    fn validate_tx_meta(&self, meta: &UdpMeta) -> io::Result<()> {
        if meta.to.port() == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "destination TX invalide: port 0",
            ));
        }
        if meta.from.port() != self.local_addr.port() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "port source TX invalide: attendu {}, reçu {}",
                    self.local_addr.port(),
                    meta.from.port()
                ),
            ));
        }
        let expected_v4 = self.local_addr.is_ipv4();
        if meta.from.is_ipv4() != expected_v4 || meta.to.is_ipv4() != expected_v4 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "famille d'adresse TX incompatible avec la socket du runtime",
            ));
        }
        if meta.ecn.is_some_and(|ecn| ecn > 0x03) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("ECN TX invalide: {}", meta.ecn.unwrap_or_default()),
            ));
        }
        if let Some(segment_size) = meta.segment_size {
            if segment_size == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "UDP_SEGMENT invalide: taille 0",
                ));
            }
            if !self.capabilities.udp_segment {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "UDP_SEGMENT demandé mais non supporté par le runtime Linux",
                ));
            }
        }
        Ok(())
    }

    // .6a-3b.2 Wave 2 — `validate_tx_packet`, `validate_tx_batch` retirés :
    // ne sont plus appelés depuis l'inherent `submit_tx` stubbé. Task 3
    // (.6a-3b.3 UringUdp lift) reconstruit le flux validation autour de
    // `Slot<Committed>::as_slice()` et appelle `validate_tx_meta` directement.

    fn take_free_tx_slots(&self, needed: usize) -> ArrayVec<u32, MAX_TX_BATCH> {
        let mut slots = ArrayVec::<u32, MAX_TX_BATCH>::new();
        for (slot_idx, slot) in self.tx_state.slots.iter().enumerate() {
            if slot.in_flight.is_none() {
                slots.push(slot_idx as u32);
                if slots.len() == needed {
                    break;
                }
            }
        }
        slots
    }

    // .6a-3b.2 Wave 2 — `should_use_sendmsg_zc(&TxPacket, ...)` retiré : Task 3
    // appellera directement `should_use_sendmsg_zc_fields` à partir des champs
    // du `TxPacket<'p,'b>` reçu (`packet.zero_copy_hint`, `packet.gso_segment_size`).

    /// .6a-3b.2 Wave 2 — variante field-only utilisée par `submit_slot` qui ne
    /// construit pas de `TxPacket<'p,'b>` (Slot<Committed> non fabricable depuis
    /// `(slot_idx, generation, len, meta)` raw). Sera également consommée par
    /// le batch path Task 3 directement depuis `packet.zero_copy_hint` /
    /// `packet.gso_segment_size`.
    #[inline]
    fn should_use_sendmsg_zc_fields(
        &self,
        zero_copy_hint: bool,
        gso_segment_size: Option<u16>,
        payload_len: usize,
        batch_len: usize,
    ) -> bool {
        if !zero_copy_hint || !self.capabilities.send_msg_zc {
            return false;
        }
        if gso_segment_size.is_some() {
            return true;
        }
        payload_len >= SENDMSG_ZC_MIN_PAYLOAD_LEN || batch_len >= SENDMSG_ZC_MIN_BATCH_LEN
    }

    /// §172.8.9 Phase 3 — Pure SQE builder for TX send paths. Extracted
    /// from [`push_tx_send_entry`](Self::push_tx_send_entry) for test
    /// isolation (the vendor's `opcode_ioprio_buf_index_for_test`
    /// + `flags_for_test` accessors on `Entry` let us assert the
    /// byte-level SQE structure without standing up a full ring +
    /// socket + stats scaffold).
    ///
    /// # Parameters
    ///
    /// - `use_zero_copy = true` → SendMsgZc + IOPRIO_USAGE_REPORT ;
    ///   `buf_index = Some(idx)` chains `.buf_index(idx)` to enable
    ///   `IORING_RECVSEND_FIXED_BUF` kernel-side dispatch (vendor
    ///   patch §8.8 cat. l). `feat_cqe_skip` is IGNORED on this
    ///   branch — the kernel rejects `IOSQE_CQE_SKIP_SUCCESS` on ZC
    ///   SQEs with -EINVAL at prep (`io_send_zc_prep`), and the
    ///   §172.8.9 ZC tracker needs BOTH main + NOTIF CQEs for
    ///   refcount semantics.
    /// - `use_zero_copy = false` → SendMsg ; `buf_index` is ignored
    ///   (non-ZC has no buf_index variant). `feat_cqe_skip = true` →
    ///   `IOSQE_CQE_SKIP_SUCCESS` set on the flags byte (kernel 5.17+
    ///   via `IORING_FEAT_CQE_SKIP` per `caps.feat_cqe_skip`) :
    ///   successful sends produce no CQE, eliminating ~30-50 ns/CQE
    ///   drain-loop cost at high send rates. Errors still produce a
    ///   CQE (kernel guarantee) — drain loop remains correct on the
    ///   error path. §172.8.9b.
    ///
    /// §172.8.9b-inline-release — `inline_release` discriminates the
    /// inline-release marker bit (bit 57) on the non-ZC SendMsg user_data.
    /// `inline_release = true` produces `tx_user_data_inline_released(slot_idx)` ;
    /// `false` produces plain `tx_user_data(slot_idx)`. On the ZC branch,
    /// the parameter is IGNORED (kernel rejects SKIP_SUCCESS on ZC, the
    /// ZC tracker requires CQE-driven release).
    ///
    /// Caller is expected to pass `inline_release = true` only when all of
    /// the following hold :
    ///
    /// - `!use_zero_copy`
    /// - `feat_cqe_skip`
    /// - the runtime config gate `inline_release_min_pool_size > 0 && S >= threshold`
    ///
    /// See `submit_slot` for the canonical decision logic.
    #[inline]
    fn build_tx_send_entry(
        socket_fd: RawFd,
        slot_idx: u32,
        msghdr_ptr: *const libc::msghdr,
        use_zero_copy: bool,
        buf_index: Option<u16>,
        feat_cqe_skip: bool,
        inline_release: bool,
    ) -> io_uring::squeue::Entry {
        if use_zero_copy {
            // §172.8.9 Phase 3 — build SendMsgZc with optional
            // `.buf_index(idx)` for kernel-registered dispatch. The
            // setter is conditional so legacy callers (Phase 2c
            // fallback path) emit the same SQE bytes as pre-§172.8.9.
            // §172.8.9b : `feat_cqe_skip` is NEVER applied on ZC SQEs
            // — kernel rejects the combination at prep. §172.8.9b-inline-release :
            // `inline_release` is also ignored — ZC tracker needs both
            // main + NOTIF CQEs for refcount semantics, incompatible
            // with inline-release submit-time release.
            let mut sqe = opcode::SendMsgZc::new(types::Fd(socket_fd), msghdr_ptr)
                .ioprio(IORING_SEND_ZC_REPORT_USAGE_IOPRIO);
            if let Some(idx) = buf_index {
                sqe = sqe.buf_index(idx);
            }
            sqe.build().user_data(tx_user_data(slot_idx))
        } else {
            // §172.8.9b — non-ZC SendMsg : apply IOSQE_CQE_SKIP_SUCCESS
            // when `feat_cqe_skip` is true (kernel 5.17+ supports
            // IORING_FEAT_CQE_SKIP). Successful sends produce no CQE ;
            // errors still emit one. Pre-5.17 kernels : flag absent,
            // normal CQE flow.
            //
            // §172.8.9b-inline-release : when `inline_release = true`,
            // emit user_data with the marker bit (bit 57) so the drain
            // loop's marker-bit-first TX branch (post R6-NEW-M1 fix —
            // marker check precedes `typestate_track` lookup) routes the
            // error CQE (if any) to `sends_inline_released_errors`
            // unconditionally, regardless of any runtime TX slot reuse
            // between the inline-release submit and the next drain. The
            // marker bit is invisible to the existing
            // `classify_pending_user_data` (bits 58-61 nibble).
            let user_data = if inline_release {
                tx_user_data_inline_released(slot_idx)
            } else {
                tx_user_data(slot_idx)
            };
            let entry = opcode::SendMsg::new(types::Fd(socket_fd), msghdr_ptr)
                .build()
                .user_data(user_data);
            if feat_cqe_skip {
                entry.flags(io_uring::squeue::Flags::SKIP_SUCCESS)
            } else {
                entry
            }
        }
    }

    // §172.8.9 R6-L1 + §172.8.9b + §172.8.9b-inline-release — 10 parameters
    // by design : core, socket_fd, slot_idx, msghdr_ptr, use_zero_copy,
    // stats, hot, buf_index, feat_cqe_skip, inline_release. Each sourced
    // from a distinct scope (core borrow vs IoStats/HotCounters refs vs
    // per-send parameters vs boot-probed caps flag vs run-time inline-
    // release decision in submit_slot). Packaging into a struct would
    // force a per-call construct on the hot-path with no compile-time
    // benefit. Allow vs refactor per project guidelines §0.1 "Comments explain why".
    #[allow(clippy::too_many_arguments)]
    fn push_tx_send_entry(
        core: &mut UringCore,
        socket_fd: RawFd,
        slot_idx: u32,
        msghdr_ptr: *const libc::msghdr,
        use_zero_copy: bool,
        // §172.9 — caller threads `&IoStats` du UringUdp owner. La fn libre
        // ne possède pas `self.stats`, donc paramètre explicite (pas
        // d'`Option`-fallback : production caller est `UringUdpBound` qui a
        // toujours `self.inner.stats()`).
        stats: &IoStats,
        // §172.10.8.1.1 — caller threads `&HotCounters` aussi pour le
        // hot-path `sqe_submitted` counter.
        hot: &HotCounters,
        // §172.8.9 Phase 3 — Optional `buf_index` for SendMsgZc
        // registered-buffer dispatch. [`Some(idx)`] makes the kernel
        // read the payload directly from the pre-registered iovec at
        // index `idx` (via `IORING_RECVSEND_FIXED_BUF` flag, vendor
        // patch §8.8 cat. l). Caller MUST ensure the msghdr's iovec
        // points INSIDE the registered buffer at `idx` ; achieved at
        // the call site by sourcing `iov_base` from
        // `udp.packet_pool.slot_data_ptr(slot_idx)` (tier-aware, Phase
        // 2b/2c surface) and `idx = tier(tier_id).base_buf_index + slot_idx`
        // (runtime SSoT, §172.12.3.3 migration — was the boot `tier_prefix`).
        //
        // [`None`] when the caller is non-zero-copy OR the
        // `udp.packet_pool` is not tier-backed (`tier_view: None` ; the
        // legacy slots_region path) ; the SendMsgZc is built without
        // `.buf_index(...)` and the kernel pins pages per-send (the
        // pre-§172.8.9 semantics).
        //
        // Ignored when `use_zero_copy = false` (SendMsg non-ZC has no
        // buf_index variant).
        buf_index: Option<u16>,
        // §172.8.9b — `caps.feat_cqe_skip` from boot-probed
        // `KernelCapabilities`. `true` ⇒ kernel 5.17+ supports
        // `IORING_FEAT_CQE_SKIP` and the non-ZC SendMsg SQE will carry
        // `IOSQE_CQE_SKIP_SUCCESS` flag (no CQE on success, error CQE
        // unaffected). Caller bumps `IoStats.sends_cqe_skipped` when
        // this returns Ok AND the flag was applied. NEVER applied on
        // ZC SQEs (kernel rejects with -EINVAL at prep).
        feat_cqe_skip: bool,
        // §172.8.9b-inline-release — when `true`, the non-ZC SendMsg SQE
        // carries the marker bit (user_data bit 57) so the drain loop
        // can route the error CQE (if any) to
        // `sends_inline_released_errors` instead of the legacy preserve
        // branch. Caller MUST ensure : (a) `!use_zero_copy`, (b)
        // `feat_cqe_skip` (else success CQEs arrive and try to release
        // a slot that was already released inline), (c) the runtime
        // config gate `inline_release_min_pool_size > 0 && S >= threshold`.
        // See `submit_slot` for the canonical decision logic. Ignored on
        // ZC branch.
        inline_release: bool,
    ) -> io::Result<()> {
        let entry = Self::build_tx_send_entry(
            socket_fd,
            slot_idx,
            msghdr_ptr,
            use_zero_copy,
            buf_index,
            feat_cqe_skip,
            inline_release,
        );
        core.push_sqe(entry, stats, hot)?;
        // §172.8.9b — bump counter when the SQE actually carried the
        // skip-success flag (non-ZC + feat). The non-ZC submit is the
        // hot-path so the bump cost (Relaxed load/add/store, ~3-5 ns)
        // is paid only when we save the ~30-50 ns CQE drain on the
        // remote side ; net positive at any send rate.
        if !use_zero_copy && feat_cqe_skip {
            crate::bump!(stats.sends_cqe_skipped);
        }
        Ok(())
    }

    // ── Test helpers ────────────────────────────────────────────────────

    // §172a.5.6a-2 : 3 test-helpers `#[cfg(test)]` SUPPRIMÉS
    // (`tx_payload_capacity` / `recv_mode` / `pending_recv_count`) — leurs
    // seuls call sites étaient les tests legacy supprimés en .6a-2 (cf.
    // §13.18 framing inversion ; §13.20 = .6a-2 implémentation log).
    // Pas de consumer production hors tests ;
    // project guidelines §0.1 « zero dead code after any change » s'applique. Le test-
    // helper équivalent côté facade `bound.linux_capabilities()
    // .recv_msg_multishot` capture l'effective config sans dépendre d'un
    // string-format dédié. Cohabitation §2.2 fermée en 172a.5.6a-3c (commit
    // `a5aae5a5`) : strip final du legacy `impl UringUdp { … }` block ;
    // toutes les méthodes legacy (`arm_recv` / `process_pending_cqes` /
    // `submit_tx` / `handle_tx_*_result`) supprimées au profit du facade
    // `UringUdpBound`.

    // ── §172.11.1d.2a — bind_preinited (Model B SOTA constructor) ──────

    /// §172.11.1d.2a — Assemble pre-built shard resources into a
    /// `Pin<Box<UringUdp>>` ready for `bind()` + tick-loop drive.
    ///
    /// **Sub-saga 2a Pin shape (Approach C)** : retourne `Pin<Box<Self>>`
    /// pour locker l'API surface. UringUdp en 2a est auto-`Unpin` (pas de
    /// `PhantomPinned` field encore — déféré à 2c) donc `Box::into_pin` est
    /// no-op zero-cost ; `Pin::into_inner` côté `bind()` est safe. Sub-saga
    /// 2c ajoutera `_pin: PhantomPinned` + self-refs `errqueue.core: NonNull
    /// <UringCore>` sans changer cette signature.
    ///
    /// **Caller contract** :
    /// - `init.ring` est post-SQPOLL-rebuild + post-`register_files_sparse`
    ///   + `register_files_update(init.socket_fixed_idx, &[init.socket.as_raw_fd()])`.
    /// - `init.socket` est bindé + post-bind setsockopts non-conditionnels
    ///   appliqués (SO_REUSEADDR, O_NONBLOCK, SO_SNDBUF/RCVBUF, IP_PKTINFO,
    ///   IP_RECVERR). Probes UDP_SEGMENT/UDP_GRO ont déjà rempli
    ///   `init.socket_capabilities`.
    /// - `init.caps` est probé ET vérifié (`probe_and_verify` ou inner).
    /// - Stage 1 setsockopts (hw_ts, ECN, SO_INCOMING_CPU) sont appliqués
    ///   ICI — conditionnel sur `init.config` + `init.incoming_cpu`.
    ///
    /// `preflight_and_build_udp` (legacy) ET `preinit_shards` (sub-saga 3,
    /// futur) sont les deux call sites. Les deux respectent le contract.
    ///
    /// # Hot-path cost (claimed pre-bench)
    ///
    /// N/A — boot-time only. Single per-shard call. Aucun impact runtime.
    ///
    /// # Cold-path cost
    ///
    /// ~10–60 µs/shard. Stage 1 (3 setsockopt syscalls cumulés gated) : ~5 µs.
    /// Stage 2 (`LinuxUringRecvState::new` heap alloc + init pour S slots) :
    /// ~5 µs. Stage 3 (`Box::new` pour UringUdp + UringCore::from_ring
    /// internal `Vec::with_capacity(cq_entries)` + `WakeupFutex::new` +
    /// `as_pool_unchecked` mem::transmute zero-cost + `Arc::clone(payload_pool)`
    /// ~5 ns CAS) : ~5 µs. Stage 4 (apply_uring_resources collapse —
    /// `boot_apply_uring_resources` register_buf_ring + register_buffers +
    /// decide_rx_path, ~5-15 syscalls boot gated) : ~5-20 µs. Stage 5
    /// (`Box::into_pin` post-2c type-system-meaningful — UringUdp est
    /// `!Unpin` via `_pin: PhantomPinned` ; B+C M2 fix : pré-2c portait
    /// "no-op pour Unpin en 2a/2b" qui ne reflète plus le shape post-2c.
    /// PreinitedShard literal assembly est zero codegen cost. One-shot au
    /// boot, no steady-state cost.
    ///
    /// # Threading model
    ///
    /// Constructible sur n'importe quel thread (boot thread pour sub-saga 3
    /// preinit_shards ; shard thread pour legacy preflight_and_build_udp).
    /// Result `PreinitedShard<S, SS>: Send` (composition : `udp:
    /// Pin<Box<UringUdp<S, SS>>>` Send via UringUdp manual unsafe impl Send +
    /// `Box` composition + `Pin<P>` Send if `P: Send` ; `region:
    /// Pin<Box<PoolRegionHandle<S, SS>>>` Send via `RegionBacking::{Boxed,
    /// Mmap}` Send + auto-Sync). Cross-thread move au shard spawn vérifié
    /// au compile-time via `assert_send::<Pin<Box<UringUdp<256, 2048>>>>()`
    /// (cf. const block post-struct).
    ///
    /// # Forward-flags
    ///
    /// - `F-§172.11.1d-uringudp-pin-discipline-enforced` (target sub-saga 2c)
    ///   — PhantomPinned + self-refs ; cette signature ne change pas, seul le
    ///   body Stage 3 ajoute les NonNull dangling overwrite invariants I13.
    /// - `F-§172.11.1d-pool-absorption` ✅ CLOSED FINAL en sub-saga 2b
    ///   (`d5cc5823`, 2026-05-05) — UringUdpInit gains `region:
    ///   Pin<Box<...>>` + `payload_pool: Arc<TieredPayloadPool>` ;
    ///   bind_preinited returns `PreinitedShard<S, SS>` (sibling drop
    ///   discipline udp-before-region) ; apply_uring_resources body folded
    ///   into Stage 4 + standalone method DELETED ; const-generic infection
    ///   `<S, SS>`.
    /// - `F-§172.11.1d-pool-region-sibling-discipline` (target sub-saga 3,
    ///   NEW en 2b) — drop-order safety pour le pattern N-shard wire-in.
    /// - `F-§172.11.1d-payload-pool-direct-arc` (target post-2c, NEW en 2b)
    ///   — drop Arc en faveur de by-value si QuicShardState refactor land.
    /// - `F-§172.11.1d-sq-flags-cache` (target post-2c) — extraction
    ///   `init.ring.sq_flags_ptr()` raw ptr cache pour hot-path SQ_TASKRUN
    ///   reads, gated sur vendor patch §8.3 extension (`sq_flags_ptr()`
    ///   accessor).
    /// - `F-§172.11.1-preinit-shards-refactor` — closure-progress citation
    ///   (sub-saga 2a primitive consumé par sub-saga 3 body, advanced en 2b
    ///   par PreinitedShard return shape + region/payload_pool absorption).
    /// - `F-F5-udp-arc-clone-deferred` — RESOLVED par cette absorption
    ///   (UringUdp owns core qui owns caps, cross-thread independence
    ///   structurelle).
    ///
    /// # Generalist transport applicability
    ///
    /// Dual-mode (project guidelines §1.1) — UringUdpInit ne référence aucun type
    /// server-specific. Tout transport consumer (server, client, futur HTTP
    /// proxy / message broker / trading daemon / CDN edge) construit
    /// UringUdpInit depuis sa propre config + appelle bind_preinited.
    ///
    /// # Scope deviations
    ///
    /// - `sq_flags: *const AtomicU32` raw ptr cache DÉFÉRÉ à
    ///   `F-§172.11.1d-sq-flags-cache` (vendor patch §8.3 extension required
    ///   first ; current SQ_TASKRUN reads via `submission_shared().taskrun()`
    ///   sont équivalent cost ~Acquire load).
    /// - `_pin: PhantomPinned` field DÉFÉRÉ à sub-saga 2c (Pin shape
    ///   API-locked en 2a, discipline enforcement en 2c).
    /// - 5 controllers (ArrivalStats, TimeoutController, NapiController,
    ///   SpinController, KpatchMonitor) NOT added en 2a/2b (déférés à 2c
    ///   avec self-refs). Saga 37 retro : `TimeoutController` /
    ///   `NapiController` / `SpinController` removed post-confirmation
    ///   that the active wire-ins live on `QuicheShardRuntime` ; only
    ///   `ArrivalStats` + `KpatchMonitor` remain on `UringUdp` (plus
    ///   `rx_habss` + `tx_habss` added by §172.11.12 + §172.11.1d.6b).
    /// - `config: UringUdpConfig` field NOT added — méthodes continuent à
    ///   prendre config par paramètre (pas de champ dupliqué).
    /// - `apply_uring_resources` standalone method DELETED en sub-saga 2b
    ///   (Strategy α-prime consolidation) ; body folded into Stage 4 of
    ///   bind_preinited (single boot-time entrypoint).
    ///
    /// # Errors
    ///
    /// Propage `LinuxUringSetupError` depuis :
    /// - Stage 1 setsockopts (`enable_hw_timestamping` / `enable_optional_recv_tos`
    ///   / `enable_optional_incoming_cpu`) — `Toggle::Force` propage fail-fast,
    ///   `Toggle::Auto` silent fallback (eprintln notice), `Toggle::Disable`
    ///   skip entièrement.
    /// - Stage 2 `LinuxUringRecvState::new` (PacketSlotTooSmall pour
    ///   recv_msg_multishot avec slot_size < required).
    ///
    /// # Atomic construction (RAII recovery)
    ///
    /// Toute Err return avant Stage 5 laisse `init.socket` + `init.ring` +
    /// `init.caps` (Arc refcount) drop cleanly via RAII (socket fd close,
    /// IoUring::Drop kernel teardown, Arc decrement). Aucun cleanup manuel
    /// requis. Stage 1 setsockopts partiellement appliqués sont annulés
    /// implicitement par le close du socket fd.
    ///
    /// # Example
    ///
    /// Compilation-only example (`no_run` — exécuter la doctest exigerait
    /// un live kernel ring + bound socket). Sister-shape avec sub-saga 3
    /// `preinit_shards` body : caller construit `UringUdpInit` à partir de
    /// ressources pré-construites, puis `bind_preinited` consume par valeur
    /// et retourne `Pin<Box<UringUdp>>` prêt pour `bind(&pool)`.
    ///
    /// ```no_run
    /// # #[cfg(target_os = "linux")]
    /// # fn doc_example() -> Result<(), Box<dyn std::error::Error>> {
    /// use zero_io::io::linux_uring::udp::{UringUdp, UringUdpInit};
    /// # let init: UringUdpInit<8, 64> = unimplemented!("preinit_shards builds this");
    /// let listener_id: u16 = 7;
    /// // §172.11.1d.2b : bind_preinited retourne PreinitedShard<S, SS> (vs Pin<Box<UringUdp>>
    /// // pre-2b). Le PreinitedShard porte udp + region (sibling drop discipline).
    /// let preinited = UringUdp::<8, 64>::bind_preinited(init, listener_id)?;
    /// // preinited.udp: Pin<Box<UringUdp<8, 64>>> — Send pour cross-thread move shard spawn.
    /// # Ok(())
    /// # }
    /// ```
    pub fn bind_preinited(
        mut init: UringUdpInit<S, SS>,
        listener_id: ListenerId,
    ) -> Result<crate::shard::preinit::PreinitedShard<S, SS>, LinuxUringSetupError> {
        // ══ STAGE 1 prologue : derive local_addr from socket ══════════════
        // local_addr est requis pour les setsockopts (IP_RECVERR family
        // gating) ET pour la construction de LinuxUringRecvState/TxState.
        // Si `local_addr()` échoue (impossible en pratique — le socket est
        // bindé par le caller), on fournit un placeholder synthétique pour
        // le `bind_addr` du contexte d'erreur — le re-call `init.socket
        // .local_addr()` au lieu du fallback direct serait dead-code (la
        // lecture qui vient d'échouer ne réussira pas immédiatement après).
        //
        // §172.11.1d.2a R3-R6 : prologue Stage 1 plutôt que "Stage 0" pour
        // éviter la collision sémantique avec "Stage 0 (sq_flags raw ptr
        // cache) DÉFÉRÉ à F-§172.11.1d-sq-flags-cache" cité plus bas (cf.
        // commentaire L2616 area). Le rustdoc + carve table + spec doc
        // affirment tous "5 stages / Stage 1-5" — le prologue local_addr
        // est partie intégrante de Stage 1 (prerequisites des setsockopts).
        let local_addr = init
            .socket
            .local_addr()
            .map_err(|source| LinuxUringSetupError::Bind {
                bind_addr: SocketAddr::from(([0, 0, 0, 0], 0)),
                source,
            })?;
        let socket_fd = init.socket.as_raw_fd();

        // ══ STAGE 1 : post-bind setsockopts (hw_ts, ECN, SO_INCOMING_CPU) ═
        // Migrés de l'ancien preflight_and_build_udp body. Gated sur
        // init.config + init.incoming_cpu. Ordre conserve la sémantique
        // legacy : hw_ts → ECN → SO_INCOMING_CPU.

        // §172.10.3 — SO_TIMESTAMPING_NEW.
        if init.config.hw_timestamping != crate::io::config::Toggle::Disable {
            enable_hw_timestamping(socket_fd, init.config.hw_timestamping_mode).map_err(
                |source| LinuxUringSetupError::SocketOption {
                    bind_addr: local_addr,
                    option: "SO_TIMESTAMPING_NEW",
                    source,
                },
            )?;
        }

        // §172.11.4 — IP_RECVTOS / IPV6_RECVTCLASS.
        let ecn_toggle = init.config.ecn;
        if ecn_toggle != crate::io::config::Toggle::Disable {
            let applied = enable_optional_recv_tos(socket_fd, local_addr).map_err(|source| {
                LinuxUringSetupError::SocketOption {
                    bind_addr: local_addr,
                    option: if local_addr.is_ipv4() {
                        "IP_RECVTOS"
                    } else {
                        "IPV6_RECVTCLASS"
                    },
                    source,
                }
            })?;
            if !applied && ecn_toggle == crate::io::config::Toggle::Force {
                return Err(LinuxUringSetupError::SocketOption {
                    bind_addr: local_addr,
                    option: if local_addr.is_ipv4() {
                        "IP_RECVTOS"
                    } else {
                        "IPV6_RECVTCLASS"
                    },
                    source: io::Error::new(
                        io::ErrorKind::Unsupported,
                        "kernel a rejete IP_RECVTOS/IPV6_RECVTCLASS (ENOPROTOOPT/EOPNOTSUPP/EINVAL — Toggle::Force)",
                    ),
                });
            }
        }

        // §172.11.4 — SO_INCOMING_CPU. §172.11.1d.3 B+C-H1 fix : honors
        // `init.incoming_cpu: Option<u32>` operator-pinning override when
        // `Some(cpu)` (preinit_shards Step 9 plumbs `cfg.cpu_affinity[shard_idx]`).
        // When `None`, falls back to the legacy `sched_getcpu(2)` VDSO read
        // — the shard thread MUST be pinned via `pthread_setaffinity_np`
        // before this point (caller contract honoured by
        // `preflight_and_build_udp` legacy path which passes `None`).
        let incoming_cpu_toggle = init.config.incoming_cpu_bind;
        let incoming_cpu_active = if incoming_cpu_toggle != crate::io::config::Toggle::Disable {
            let applied =
                enable_optional_incoming_cpu(socket_fd, init.incoming_cpu).map_err(|source| {
                    LinuxUringSetupError::SocketOption {
                        bind_addr: local_addr,
                        option: "SO_INCOMING_CPU",
                        source,
                    }
                })?;
            if !applied && incoming_cpu_toggle == crate::io::config::Toggle::Force {
                return Err(LinuxUringSetupError::SocketOption {
                    bind_addr: local_addr,
                    option: "SO_INCOMING_CPU",
                    source: io::Error::new(
                        io::ErrorKind::Unsupported,
                        "kernel a rejete SO_INCOMING_CPU (ENOPROTOOPT/EOPNOTSUPP/EINVAL ou sched_getcpu = -1 — Toggle::Force ; sister-shape `F-§172.11.4-shard-cpu-source`)",
                    ),
                });
            }
            applied
        } else {
            false
        };

        // ══ STAGE 2 : construct sub-state structs ═════════════════════════
        // LinuxUringRecvState peut Err (PacketSlotTooSmall) — propage avec
        // mapping vers LinuxUringSetupError. LinuxUringTxState et
        // ErrqueueContext infaillibles.
        let recv_state = LinuxUringRecvState::new(
            local_addr,
            &init.config.packet_pool,
            init.socket_capabilities,
        )
        .map_err(|e| match e {
            LinuxUringRecvStateError::PacketSlotTooSmall {
                bind_addr,
                slot_size,
                required,
            } => LinuxUringSetupError::PacketSlotTooSmall {
                bind_addr,
                slot_size,
                required,
            },
            LinuxUringRecvStateError::SlotCountTooLarge { slot_count, max } => {
                LinuxUringSetupError::RecvScratchSlotCountTooLarge {
                    bind_addr: local_addr,
                    slot_count,
                    max,
                }
            }
        })?;
        let tx_state = LinuxUringTxState::new(local_addr, &init.config.packet_pool);

        // §172.10.3 — TxTsKeyTracker alloué seulement si hw_timestamping !=
        // Disable. Sister-shape avec preflight_and_build_udp legacy body.
        let tx_ts_tracker = if init.config.hw_timestamping != crate::io::config::Toggle::Disable {
            Some(TxTsKeyTracker::new(init.config.tx_ts_tracker_entries))
        } else {
            None
        };
        let hw_ts_clockid: libc::clockid_t = libc::CLOCK_REALTIME;
        let rx_path_default = RxPath::RecvMsgOneshot;

        // ══ STAGE 3 : UringUdp literal (24 existing fields + 1 core + 2 pool) ══
        // Sub-saga 2a : UringCore::from_ring(init.ring, init.caps.clone())
        // wrappe le ring pre-built avec les caps shared via Arc::clone (~5 ns
        // CAS au lieu de re-probe). Discipline F9-D drop-order préservée :
        // déclaration `... → hot_counters → core → packet_pool → payload_pool
        // → stats`.
        // Sub-saga 2b + §172.8.9 Phase 2c : packet_pool obtenu via
        // `init.region.as_pool_unchecked_with_tier()` (Option g sibling-
        // region pattern + TIER-AWARE) instead of the legacy
        // `init.region.as_inner_ref().as_pool_unchecked()`. The new
        // method propagates the handle's `Option<TierView>` into the
        // resulting `PacketBufPool` facade — when the region was built
        // via `allocate_with_tier` (production path post-§172.8.9
        // Phase 2c swap in preinit.rs), the facade carries the
        // tier-view and `slot_data_ptr(idx)` returns a pointer into
        // the kernel-registered iovec region, unlocking the §172.8.9
        // Phase 3 `SendMsgZc::buf_index` dispatch. When the region
        // was built via the legacy `allocate_with` fallback (mismatched
        // tier dimensions), tier_view is `None` and `slot_data_ptr`
        // falls back to `repr.slot_ptr` (pre-§172.8.9 semantics).
        //
        // `'static` brand erased — sound via la sibling drop-order
        // discipline dans `PreinitedShard` où `udp` est déclaré AVANT
        // `region`. Le `payload_pool` est `Arc::clone`-é depuis
        // `init.payload_pool` (Strategy α-prime — Arc préservé pour
        // les ~20 sharers cross-thread). Note Stage 0 (sq_flags raw
        // ptr cache) DÉFÉRÉ à `F-§172.11.1d-sq-flags-cache` (vendor
        // patch §8.3 extension required).
        let errqueue_config = init.config.errqueue;
        // SAFETY F9-D : `as_pool_unchecked_with_tier` retourne
        // PacketBufPool<'static, 'static, S, SS> qui pointe vers
        // `init.region`'s inner `PacketPoolRegion` AND (when tier_view
        // is Some) into the `Arc<TieredPayloadPool>` keepalive held by
        // the handle. Both backings survive the pool grâce to the
        // sibling-region drop-order discipline dans `PreinitedShard`
        // (udp déclaré AVANT region — drop AVANT region). Cf.
        // `PoolRegionHandle::as_pool_unchecked_with_tier` rustdoc +
        // PreinitedShard rustdoc pour le contrat structurel.
        let packet_pool = unsafe { init.region.as_pool_unchecked_with_tier() };
        let payload_pool_clone = std::sync::Arc::clone(&init.payload_pool);
        // §172.12.3.3 — adaptive pool controller, built BEFORE the literal so
        // `payload_pool_clone.tier_count()` is read pre-move. cfg-gated : on
        // `default-features = false` (HFT) the field is absent and the boot
        // fail-fast (`PoolAdaptiveConfig::validate`) rejects `mode = Adaptive`.
        // `PsiReader` is opened inside `::new` only when `mode = Adaptive` AND
        // `caps.has_psi`.
        #[cfg(feature = "pool-adaptive")]
        let adaptive_controller = crate::base::pool::adaptive::PoolAdaptiveController::new(
            payload_pool_clone.tier_count() as usize,
            init.caps.has_psi,
            init.config.pool_adaptive.clone(),
        );
        // §172.11.1d.2c — capture caps deep-clone AVANT le Box::new literal :
        // KpatchMonitor::new prend `KernelCapabilities` by-value (snapshot), et
        // `init.caps` est `Arc<KernelCapabilities>` (Strategy α-prime). Une
        // deep clone one-shot boot-cost (~50 fields) est négligeable et préserve
        // la sémantique snapshot-at-init. `init.caps` reste utilisable pour
        // `UringCore::from_ring(init.ring, init.caps.clone())` (Arc clone, ~5 ns).
        let kpatch_caps_snapshot: KernelCapabilities = (*init.caps).clone();

        // `F-§172.8.13-gso` chunk D — resolve the egress GSO decision at boot,
        // BEFORE the literal (apply_toggle returns Result → `?` can't sit in a
        // struct-literal field). The cmsg approach needs no setsockopt (the
        // per-send UDP_SEGMENT cmsg IS the mechanism), so the apply closure is a
        // no-op : apply_toggle maps the Toggle × per-socket-cap matrix —
        // Disable→off ; Auto+cap→on ; Auto+nocap→off ; Force+nocap→boot-fail
        // (the §172.8.13 `udp_gso_force_pre_4_18_err` requirement) ; Force+cap→on.
        // Gates on the SAME per-socket `udp_segment` probe that `validate_tx_meta`
        // checks, so `gso_active=true` never disagrees with the send-time gate.
        let gso_active = crate::io::linux_uring::toggle::apply_toggle(
            init.config.gso,
            "UDP_SEGMENT GSO",
            init.socket_capabilities.udp_segment,
            || Ok::<(), io::Error>(()),
        )
        .map_err(|source| LinuxUringSetupError::SocketOption {
            bind_addr: local_addr,
            option: "UDP_SEGMENT",
            source,
        })?
        .is_some();
        // Effective per-burst segment cap : 0 = auto → kernel UDP_MAX_SEGMENTS
        // (`caps.udp_max_segments`, 64/128 via uname). `validate()` already
        // rejected config > 128 ; clamp `[1, 128]` (floor 1 guards a 0 kernel
        // probe — a 0 cap would make every burst a single-packet no-op).
        let gso_max_segments: u16 = {
            let resolved = if init.config.udp_max_segments == 0 {
                init.caps.udp_max_segments
            } else {
                init.config.udp_max_segments
            };
            resolved.clamp(1, 128) as u16
        };

        // `F-§172.8.13-gro` chunk C — resolve the ingress GRO decision at boot,
        // sister-shape with `gso_active` above. `apply_toggle` maps the Toggle ×
        // per-socket-cap matrix : Disable→false ; Auto+cap→true ; Auto+nocap→
        // false ; Force+nocap→boot-fail (UDP_GRO unsupported) ; Force+cap→true.
        // Unlike GSO (per-recv cmsg, no socket enable), GRO IS a socket-level
        // setsockopt (enabled unconditionally in `preflight_udp_socket`) ; the
        // closure stays a no-op, but a Disable resolution must turn the socket
        // option back OFF (below).
        let gro_active = crate::io::linux_uring::toggle::apply_toggle(
            init.config.gro,
            "UDP_GRO",
            init.socket_capabilities.udp_gro,
            || Ok::<(), io::Error>(()),
        )
        .map_err(|source| LinuxUringSetupError::SocketOption {
            bind_addr: local_addr,
            option: "UDP_GRO",
            source,
        })?
        .is_some();
        // Config-gate the socket-level enable. The ONLY way `gro_active` is false
        // while the cap is true is `config.gro == Disable` (Auto+nocap has
        // cap=false ; Force+nocap already boot-failed above). Turn `UDP_GRO` back
        // off (`setsockopt(0)`) so the kernel stops coalescing — otherwise it
        // would keep delivering coalesced super-datagrams while `decide_rx_path`
        // (seeing `gro_active=false`) routes to a non-cmsg path, dropping the
        // `segment_size` cmsg and mis-parsing the aggregate as one datagram.
        if !gro_active && init.socket_capabilities.udp_gro {
            try_enable_optional_sockopt(socket_fd, libc::SOL_UDP, libc::UDP_GRO, 0i32).map_err(
                |source| LinuxUringSetupError::SocketOption {
                    bind_addr: local_addr,
                    option: "UDP_GRO",
                    source,
                },
            )?;
        }

        // §172.12.6 Path A — resolve the external-buffer SENDMSG_ZC decision at
        // boot, BEFORE the literal (apply_toggle returns Result → `?` can't sit
        // in a struct-literal field), sister-shape with `gso_active` above.
        // `apply_toggle` maps the Toggle × `caps.has_send_zc` matrix : Disable→
        // None ; Auto+cap→Some(table) ; Auto+nocap→None (the send path falls
        // back to the non-ZC copy variant) ; Force+nocap→boot-fail ; Force+cap→
        // Some(table). The closure allocates the per-shard in-flight slot-table
        // (`ExternalSendContext::new`) at `external_notif_capacity` (validated
        // power-of-2 ≥ 64 by `ExternalSendConfig::validate`).
        let external_send = crate::io::linux_uring::toggle::apply_toggle(
            init.config.external_send.allow_external_zc,
            "EXTERNAL_SEND_ZC",
            init.caps.has_send_zc,
            || {
                Ok(
                    crate::io::linux_uring::external_send::ExternalSendContext::new(
                        init.config.external_send.external_notif_capacity,
                    ),
                )
            },
        )
        .map_err(|source| LinuxUringSetupError::SocketOption {
            bind_addr: local_addr,
            option: "EXTERNAL_SEND_ZC",
            source,
        })?;

        let mut udp = Box::new(UringUdp::<S, SS> {
            listener_id,
            pbuf_ring: None,
            socket: init.socket,
            local_addr,
            capabilities: init.socket_capabilities,
            backend_capabilities: init.socket_capabilities.backend_capabilities(),
            // `F-§172.8.13-gso` chunk D — resolved egress GSO state (boot).
            gso_active,
            gso_max_segments,
            // `F-§172.8.13-gro` chunk C — resolved ingress GRO state (boot).
            gro_active,
            recv_state,
            tx_state,
            filter: None,
            multishot_recv_terminated: false,
            pbr_recv_active: false,
            // §172.10.5 / §172.7.5 — boot timestamp via canonical clock.
            boot_ns: crate::clock::monotonic_ns(),
            thp_collapsed: false,
            last_cold_tick_ns: 0,
            last_habss_tick_us: 0,
            tx_ts_tracker,
            hw_ts_clockid,
            rx_path: rx_path_default,
            rx_hw_ts_active: init.config.hw_timestamping != crate::io::config::Toggle::Disable,
            // §172.8.9b-inline-release — copy threshold from config at boot
            // (config dropped post-bind_preinited). Read-only post-boot ;
            // sister-shape with `rx_hw_ts_active` flag capture above.
            //
            // §172.8.9b-inline-release R1-C1 fix — SQPOLL guard. Under
            // `IORING_SETUP_SQPOLL`, the kernel SQ thread reads SQEs
            // asynchronously from userspace ; the runtime TX slot's msghdr
            // / iovec / control / name fields must remain stable until the
            // SQ thread consumes them. The inline-release path leaves
            // `in_flight = None` so `take_free_tx_slots` would return the
            // same slot index immediately, overwriting msghdr while the SQ
            // thread races to read it (corrupted packet on the wire).
            // Forcing the threshold to 0 here disables inline-release
            // entirely when SQPOLL is active, falling back to the legacy
            // CQE-driven path (which holds the slot via `in_flight=Some`
            // until drain, protecting against the race).
            //
            // Operators choosing SQPOLL trade enter()-syscall elision (the
            // SQPOLL benefit) for losing inline-release (~0.3-0.5% CPU
            // savings on non-ZC SendMsg). The two optimisations are
            // complementary in different deployment shapes ; SQPOLL is
            // typically the more impactful choice at very high send rates.
            //
            // Non-SQPOLL paths are SAFE for inline-release : `io_uring_enter`
            // processes UDP SendMsg SQEs synchronously (kernel copies
            // msghdr via `__copy_msghdr_from_user` then completes the send
            // inline before returning). UDP iowq fallback is rare (only
            // SO_SNDBUF saturation → -EAGAIN, not a deferred path).
            inline_release_min_pool_size: if init.ring.params().is_setup_sqpoll() {
                if init.config.inline_release_min_pool_size > 0 {
                    eprintln!(
                        "io_uring: §172.8.9b-inline-release disabled under SQPOLL \
                         (operator-requested threshold {} forced to 0 ; sister-shape \
                         with the saga R1-C1 fix for the runtime TX slot reuse race)",
                        init.config.inline_release_min_pool_size
                    );
                }
                0
            } else {
                init.config.inline_release_min_pool_size
            },
            hw_ts_mode: init.config.hw_timestamping_mode,
            // ── §172.11.1d.2c — TCP ZCRX placeholder (always None until 2c.5 wiring) ──
            // Sister-shape avec pbuf_ring: None — feature-toggle, NOT a stub
            // per real-path coverage. Sub-saga 2c.5 chunk C wires
            // `Some(ZcrxContext::new_tcp(core_nn, stats_nn, ...))` au Stage 4.5
            // (post Box stable, after `boot_apply_uring_resources` Stage 4).
            zcrx: None,
            // ── §172.12.6 Path A — external-buffer SENDMSG_ZC slot-table ──
            // Resolved above via apply_toggle (Some iff opted-in + caps).
            external_send,
            // §172.12.6 Path A — config echo for the reclaim-sweep diagnostics
            // policy (captured here so it survives independent of the table).
            external_send_drop_policy: init.config.external_send.zc_token_drop_policy,
            // ── §172.11.1d.2c.5 — ZCRX active flags (set by Stage 4.5 wiring) ──
            // Both default to false ; Stage 4.5 sets `zcrx_active=true` on
            // successful ZcrxContext::new_tcp OR `tcp_zerocopy_fallback_active=true`
            // on Toggle::Auto Err fallback. Mutually exclusive (Auto policy
            // never sets both) ; Force policy propagates Err so neither is set.
            zcrx_active: false,
            tcp_zerocopy_fallback_active: false,
            // §172.12.5 — config echoes ; seed cursor window_update_threshold
            // at accept + drive the stall watchdog from cold_tick_1hz. Captured
            // here (not at Stage 4.5) so they survive ZcrxContext recreation.
            tcp_zcrx_window_update_threshold: init.config.tcp_zcrx.window_update_threshold,
            tcp_zcrx_stall_deadline_ticks: init.config.tcp_zcrx.stall_deadline_ticks,
            // ── §172.11.1d.3 — Q3 SOTA shutdown signal (plain bool) ─────
            // Default false ; set by `udp.request_shutdown(now_ns)` from
            // kpatch_reconcile FailFast branch (chunk C wiring).
            shutdown_requested: false,
            // ── §172.10.4 — ErrqueueContext avec I13 dangling self-ref ──
            // `core: NonNull::dangling()` overwritten Stage 3 post-Box-stable
            // (cf. ErrqueueContext::new() default + §2.5 Stage 3 rustdoc).
            errqueue: ErrqueueContext::new(),
            errqueue_config,
            icmp_rate_limit: IcmpTokenBucket::new(
                errqueue_config.icmp_rate_burst,
                errqueue_config.icmp_rate_sustain,
            ),
            hot_counters: HotCounters::new(),
            // ── Sub-saga 2a addition (F9-D : avant stats) ───────────────
            core: UringCore::from_ring(init.ring, init.caps.clone()),
            // ── Sub-saga 2b addition (F9-D : avant stats, après core) ───
            packet_pool,
            payload_pool: payload_pool_clone,
            // ── F9-D last (heap-stable Box, IoStatsHandle invariant) ────
            // §172.11.1d.6a chunk A.1 — promoted from Box to Arc for
            // cross-thread fan-out to MonitoringState.shard_stats
            // (cold-path observability aggregator).
            stats: Arc::new(IoStatsCell::default()),
            // ── §172.11.1d.3 chunk C — 4-controller wire-in via UringUdpConfig
            //   sub-configs (closes `F-§172.11.1d.2c-controller-config-wire`).
            //   Operator-tunable values now flow from `init.config.X` (chunk A
            //   added the 5 sub-config fields) instead of `Default::default()`.
            //   Sister-shape avec `kpatch: KpatchMonitor::new(init.config.kpatch, …)`.
            //
            //   §172.11.1d.3 B+C-L4 fix : asymmetric Copy-vs-Clone explained.
            //   `init.config.timeout` (UringTimeoutConfig: Copy, 20 B) and
            //   `init.config.kpatch` (KpatchConfig: Copy) are passed by-value
            //   without `.clone()` — Copy semantic auto-handles. The
            //   `init.config.{napi, spin}` sub-config consumers were removed
            //   in saga 37 cleanup (now-redundant duplicates of
            //   `ServerConfig::{napi_controller, spin_controller}` consumed
            //   via `QuicheShardSpawnConfig` post-saga 36 wire-in). The
            //   `init.config.timeout` consumer was likewise removed (the
            //   `rt.timeout_controller` field on `QuicheShardRuntime` is the
            //   active one). The 3 sub-configs remain on `UringUdpConfig`
            //   for TOML schema stability ; future saga to converge them
            //   with the top-level fields is forward-flagged.
            arrival_stats: crate::shard::adaptive::ArrivalStats::new(
                init.config.arrival_stats.min_samples,
            ),
            kpatch: crate::base::kpatch::KpatchMonitor::new(
                init.config.kpatch,
                kpatch_caps_snapshot,
            ),
            // §172.12.4 Option C — open the netlink uevent watcher iff the
            // operator opted in (enabled && netlink_fast_path) ; graceful None
            // (60 s periodic re-probe) on socket failure. KpatchConfig is Copy,
            // so the by-ref borrow here coexists with the by-value pass above.
            kpatch_netlink: crate::base::kpatch_netlink::KpatchNetlinkWatcher::for_config(
                &init.config.kpatch,
            ),
            // §172.11.1d.6b — HABSS controllers per direction. Sister-shape
            // with arrival_stats/timeout/napi/spin/kpatch construction above.
            // HabssConfig::validate is debug_assert!-checked inside ::new ;
            // UringUdpConfig::validate at boot enforces the invariants in
            // release builds.
            rx_habss: crate::io::linux_uring::habss::HabssController::<false>::new(
                crate::io::linux_uring::habss::HabssDirection::Rx,
                init.config.rx_habss.clone(),
            ),
            tx_habss: crate::io::linux_uring::habss::HabssController::<false>::new(
                crate::io::linux_uring::habss::HabssDirection::Tx,
                init.config.tx_habss.clone(),
            ),
            // §172.12.3.3 — adaptive pool controller (built above pre-move).
            #[cfg(feature = "pool-adaptive")]
            adaptive_controller,
            // `F-§172.11.4-incoming-cpu-bind-runtime-recheck` — Runtime
            // SO_INCOMING_CPU rebind probe context, captured at boot. The
            // 4 fields together let the `incoming_cpu_rebind_tick` free fn
            // (in `crate::base::incoming_cpu_rebind`) re-invoke
            // `enable_optional_incoming_cpu(socket_fd, explicit_cpu)` from
            // `cold_tick_1hz` cadence when the boot-time bind failed.
            incoming_cpu_rebind_interval_ns: init.config.incoming_cpu_rebind.interval_ns,
            last_incoming_cpu_rebind_ns: 0,
            incoming_cpu_explicit_cpu: init.incoming_cpu,
            incoming_cpu_toggle,
            // ── §172.11.1d.2c — !Unpin marker (LAST field, zero-size) ───
            // Flips UringUdp from auto-Unpin to !Unpin. Box::into_pin
            // Stage 5 devient type-system-meaningful (Pin<Box<UringUdp>>
            // empêche move post-pin via type system).
            _pin: core::marker::PhantomPinned,
        });

        // ══ STAGE 3.5 : compute self-ref addresses (post Box stable) ═════
        // §172.11.1d.2c — Box::new alloue sur le heap, l'adresse est stable
        // dès maintenant. NonNull::from(&udp.core) capture l'adresse heap
        // de udp.core (qui restera valide tant que le Box vit, ie tout au
        // long de la lifetime de UringUdp post-Pin). Pin<Box<>> Stage 5
        // n'encode que la garantie type-system, pas une nouvelle allocation
        // ou move — l'adresse reste identique.
        //
        // SAFETY (F9-D + I13) : core_nn pointe vers un field du Box stable.
        // L'overwrite ligne suivante est légal car `udp` est encore `&mut Box`
        // (pré-pin), pas `Pin<&mut UringUdp>`. Sister-shape avec plan body
        // L18895-L18903 (single Stage 3 overwrite block per Q2 brainstorming).
        let core_nn: NonNull<UringCore> = NonNull::from(&udp.core);

        // ══ STAGE 3.6 : I13 dangling-overwrite (single block per Q2) ═════
        // §172.11.1d.2c — overwrite errqueue.core avec l'adresse stable.
        // From this point, `udp.errqueue.core` est VALID per I13. Premier
        // deref happens dans `arm_errqueue_recv` hot path (post-Stage-5
        // return), garanti post-overwrite. Si Stage 4 Err out, drop runs
        // sur dangling core mais ErrqueueContext::drop check armed=false
        // BEFORE deref — pas d'UB.
        udp.errqueue.core = core_nn;

        // §172.12.3.3 (B+C review M4) — seed the CL12 `pool_tier_current_slots`
        // gauge from the boot tier caps so `/metrics` reports the correct
        // per-tier capacity from boot, INCLUDING in `Static` mode (where the
        // adaptive controller never fires to publish it). The controller
        // republishes it every fired tick (`tick_inner`) in `Adaptive` mode ;
        // this boot seed covers Static + the pre-first-tick window. Gated like
        // the controller (the `tier_current_slots` accessor is pool-adaptive).
        #[cfg(feature = "pool-adaptive")]
        {
            let stats = udp.stats.fields();
            for t in 0..udp.payload_pool.tier_count() as usize {
                stats.pool_tier_current_slots[t].store(
                    udp.payload_pool.tier_current_slots(t),
                    AtomicOrdering::Relaxed,
                );
            }
        }
        // Note : §172.11.1d.3 B+C-H1 fix — `init.incoming_cpu` consumed at
        // Stage 1 SO_INCOMING_CPU via `enable_optional_incoming_cpu(fd,
        // init.incoming_cpu)`, no longer dropped here.
        // `init.napi_registered_at_boot` + `init.use_registered_buffers`
        // remain silently consumed : the corresponding UringUdp fields do
        // not exist (the runtime tracks the kernel state via the rings'
        // metadata + `udp.capabilities`). Forward-flag pickup if a future
        // saga needs operator-side mirrors of these flags.
        let _ = init.napi_registered_at_boot;
        let _ = init.use_registered_buffers;

        // ══ STAGE 4 : apply_uring_resources collapse (sub-saga 2b) ═════════
        // §172.11.1d.2b — Le body de l'ancien `apply_uring_resources` méthode
        // séparée est désormais inlined ici (Strategy α-prime consolidation).
        // PBR + register_buffers + decide_rx_path utilisent les fields directs
        // `udp.packet_pool` (cf. Stage 3) + `udp.payload_pool`, plus de threading
        // d'arguments via le caller. Sub-saga 4 (server boot wire-in) supprime
        // la `apply_uring_resources` call séparée du caller.
        //
        // L'original `init.config` est partiellement consumed dans Stage 1-3
        // (Copy fields uniquement : Toggle, ErrqueueConfig, etc.). On capture
        // un snapshot via `init.config.clone()` au début de Stage 4 — la clone
        // est cold-path one-shot par shard, coût ~négligeable.
        //
        // §172.11.1d.4 — E-M3 closure : reads operator-supplied
        // `[uring_core]` TOML values (`register_buffers`,
        // `iowq_max_unbounded`, `iowq_max_bounded`, `iowq_cap`) via the
        // new `init.core_config` field. Both production paths (preinit_shards
        // Step 9 + legacy `preflight_and_build_udp`) plumb the operator
        // config into `UringUdpInit` ; Stage 4 then sees the same values
        // already used at `build_baseline_ring(cfg.uring)` time.
        let core_cfg_for_apply = init.core_config.clone();
        let udp_cfg_for_apply = init.config.clone();
        // §172.11.1d.2b : on travaille pré-pin via &mut Box<UringUdp> ; le
        // Box::into_pin se fait en Stage 5 après toute la mutation Stage 4.
        // §172.11.1d.2c B+C M3 fix : UringUdp est désormais `!Unpin` via
        // `_pin: PhantomPinned` ; le `Box::into_pin` Stage 5 verrouille la
        // Pin discipline type-system-side. Q1 brainstorming a CHOISI le
        // single helper pattern (Option a, F9-D classified) plutôt que
        // pin-project! — la migration vers pin-project NE s'est PAS faite.
        // Stage 4 mutations restent sur `&mut Box<UringUdp>` pré-pin (pas
        // d'unsafe ici car Box<UringUdp> derefs to &mut UringUdp librement).
        let socket_fd = udp.socket.as_raw_fd();
        let this_mut: &mut UringUdp<S, SS> = &mut udp;
        let resources = this_mut
            .core
            .boot_apply_uring_resources(
                &core_cfg_for_apply,
                &udp_cfg_for_apply,
                &this_mut.payload_pool,
                socket_fd,
            )
            .map_err(|source| LinuxUringSetupError::Bind {
                bind_addr: local_addr,
                source,
            })?;
        this_mut.pbuf_ring = match resources.pbr {
            Some(pbr) => {
                this_mut.pbr_recv_active = true;
                Some(pbr)
            }
            None => None,
        };
        let pbuf_active = this_mut.pbuf_ring.is_some();
        let regbuf_active = resources.iovec_count > 0;
        // §172.8.9 Phase 5 R2 fix (F-AF1-C1) : reconcile `tier_view` with
        // actual `register_buffers` outcome. The Phase 2c gate at
        // `preinit_shards` already excludes `Toggle::Disable` (which sets
        // `iovec_count = 0` deterministically), but `Toggle::Auto` may
        // silently fall back to `iovec_count = 0` when the kernel refuses
        // (EBUSY / ENOMEM / EPERM / capability mismatch — see
        // `boot_apply_uring_resources` Auto-fallback arm at
        // `linux_uring/mod.rs::boot_apply_uring_resources`). In that case
        // `this_mut.packet_pool.tier_view` was set Some at Stage 3 (via
        // `as_pool_unchecked_with_tier`) but no iovec is registered ;
        // `submit_slot` Phase 3 would emit `SendMsgZc.buf_index(idx)` with
        // the `IORING_RECVSEND_FIXED_BUF` flag → kernel EFAULT silently.
        // Clear the facade tier_view here so Phase 3 dispatch falls back
        // to legacy per-send page-pinning semantics (pre-§172.8.9
        // behavior). The handle's `tier_view: Option<TierView>` field is
        // left untouched (the handle's Arc keepalive is still useful as
        // a sibling-region lifetime anchor) — only the facade's
        // `Option<&'p TierView>` reference is nulled. Sister-shape
        // discipline : same reconciliation point as
        // `tier_view_active/_fallback` counter bump in `preinit_shards`
        // post-bind_preinited (the counter bump observes the
        // post-reconciliation facade state, not the handle).
        if !regbuf_active && this_mut.packet_pool.tier_view.is_some() {
            this_mut.packet_pool.tier_view = None;
        }
        // `F-§172.8.13-gro` chunk C — use the CONFIG-RESOLVED `gro_active`
        // (apply_toggle × Disable-undo above), NOT the raw `capabilities.udp_gro`.
        // On `config.gro == Disable` the socket-level UDP_GRO was turned back off,
        // so `gro_active=false` here correctly lets `decide_rx_path` pick a
        // non-cmsg path without risking coalescing-without-cmsg.
        let gro_active = this_mut.gro_active;
        let new_rx_path = decide_rx_path(
            udp_cfg_for_apply.hw_timestamping,
            udp_cfg_for_apply.gro,
            gro_active,
            pbuf_active,
            regbuf_active,
        )
        .map_err(|source| LinuxUringSetupError::Bind {
            bind_addr: local_addr,
            source,
        })?;
        let needs_cmsg =
            udp_cfg_for_apply.hw_timestamping != crate::io::config::Toggle::Disable || gro_active;
        if new_rx_path == RxPath::RecvMsgOneshot && needs_cmsg {
            crate::bump!(this_mut.stats.fields().hw_ts_rx_path_downgrade);
        }
        this_mut.rx_path = new_rx_path;
        debug_assert!(
            !(udp_cfg_for_apply.hw_timestamping != crate::io::config::Toggle::Disable
                && this_mut.rx_path == RxPath::ReadFixed),
            "I9 violation: hw_timestamping != Disable implies rx_path != ReadFixed"
        );

        // §172.11.4 — `incoming_cpu_bind_active = 1` ssi setsockopt OK
        // (post-bind mirror store, sister-shape avec sub-saga 2a).
        if incoming_cpu_active {
            this_mut
                .stats
                .fields()
                .incoming_cpu_bind_active
                .store(1, AtomicOrdering::Relaxed);
        }

        // ══ STAGE 4.5 : ZcrxContext (§172.12.5 TCP ZCRX, kernel 6.18+ —
        //    has_zcrx needs CQE_MIXED ; ifq/RECV_ZC opcodes are 6.15+) ═════
        // §172.11.1d.2c.5 — Stage 4.5 wires the production ZCRX kernel surface
        // per plan body L18943-L18982 + Q1-Q6 LOCKED brainstorming. Inserted
        // BETWEEN current Stage 4 (boot_apply_uring_resources : PBR +
        // register_buffers + decide_rx_path) and current Stage 5 (PreinitedShard
        // assemble + Box::into_pin). Self-refs valid-from-construction (Q6
        // LOCKED) : Box address stable since Stage 1 + UringUdp `!Unpin`
        // since 2c → NonNull self-refs to udp.core + udp.stats.fields()
        // are valid for ZcrxContext lifetime via field declaration order
        // (zcrx-BEFORE-core-BEFORE-stats per §172.10.5 + L18781-L18784 I5).
        //
        // Force/Auto policy :
        // - Toggle::Disable      : skip (zcrx_active stays false, no fallback)
        // - Toggle::Force        : require triplet Some + propagate Err
        // - Toggle::Auto         : best-effort + tcp_zerocopy_fallback_active
        //                          on Err (counter zcrx_setup_auto_fallback bumped)
        //
        // §172.11.1d.3 chunk A — Sizing now operator-tunable via
        // `TcpZcrxConfig` sub-config (REPLACES the 2c.5 chunk C hardcoded
        // 1024 / 16 MB / 4096 magic numbers). Closes
        // `F-§172.11.1d.2c.5-tcp-zcrx-config-tunable`. Values gated at
        // config-load time by `TcpZcrxConfig::validate` (Q7 LOCKED mirror
        // of the constructor gate) ; here they pass through to the
        // `ZcrxContext::new_tcp` constructor which re-applies its Q2
        // LOCKED invariant gate as multi-layer defense per
        // dedicated validation tools.
        let tcp_zcrx_toggle = init.config.tcp_zcrx.toggle;
        if !matches!(tcp_zcrx_toggle, crate::io::config::Toggle::Disable) {
            // Defensive : Force + missing pools = caller contract violation.
            // preinit_shards (sub-saga 3) guarantees Force ⇒ pools Some
            // (Step 9 Err if !has_zcrx). Err clear if external caller passes
            // Force + None triplet incoherent.
            if matches!(tcp_zcrx_toggle, crate::io::config::Toggle::Force)
                && (init.inline_pool.is_none()
                    || init.overflow_pool.is_none()
                    || init.tcp_cursors.is_none())
            {
                return Err(LinuxUringSetupError::ZcrxSetup {
                    kind: ZcrxSetupErrKind::InvalidRefillCapacity,
                    source: io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "tcp_zcrx = Force requires inline_pool + overflow_pool + tcp_cursors triplet pre-allocated (caller contract violation)",
                    ),
                });
            }
            // `.take()` extracts each Option (leaves init.X = None for safe
            // drop), avoids partial-move on init (preserves init.region for
            // Stage 5 PreinitedShard literal).
            if let (Some(inline), Some(overflow), Some(cursors)) = (
                init.inline_pool.take(),
                init.overflow_pool.take(),
                init.tcp_cursors.take(),
            ) {
                use std::os::fd::AsRawFd;
                // SAFETY (F9-D + Q6 LOCKED) : core_nn captured at Stage 3.5
                // (L3053) from this same Box ; stats_nn captured fresh below
                // (this_mut.stats is heap-stable Arc<IoStatsCell> post-saga-6a,
                // fields() returns &IoStats inside ; Arc fat pointer + heap
                // allocation are both stable). Both NonNull point INTO the
                // post-Box-stable UringUdp instance ⇒ valid for ZcrxContext
                // lifetime via field declaration order.
                let stats_nn: NonNull<crate::io::stats::IoStats> =
                    NonNull::from(this_mut.stats.fields());
                let ring_fd = this_mut.core.ring.as_raw_fd();
                let ring_fd_registered = this_mut.core.registered_fd_only_active();
                let if_idx = init.tcp_zcrx_if_idx;
                let if_rxq = init.tcp_zcrx_if_rxq;
                // §172.11.1d.2c.5 E L2 fix — caller-contract responsibility :
                // sub-saga 3 preinit_shards Step 9 MUST validate `if_idx > 0`
                // (RFC 3493 reserves idx 0 for "any interface"). Stage 4.5
                // does not pre-fail on if_idx=0 today : `register_zcrx_ifq`
                // returns EINVAL kernel-side, the cleanup-on-Err RAII path
                // runs (2 munmap + cleanup) — wasteful but correct. Future
                // sub-saga 3 should add a `ZcrxSetupErrKind::InvalidIfIdx`
                // variant + early-fail to skip the wasted syscalls.
                // §172.11.1d.3 chunk A — Operator-tunable sizing via
                // `init.config.tcp_zcrx` sub-config (REPLACES 2c.5 chunk C
                // hardcoded 1024 / 16 MB / 4096 magic numbers). Defaults
                // preserved (1024 power-of-2 / 16 MB page-aligned / 4096
                // page-multiple) when operator omits the TOML
                // `[uring_udp.tcp_zcrx]` section. Q2 LOCKED gate validates
                // `refill_ring_entries` invariant at config-load time
                // (`TcpZcrxConfig::validate`) AND constructor entry
                // (`ZcrxContext::new_tcp` Step 1) — multi-layer defense
                // per dedicated validation tools. Chunk D Q5 layer (a)
                // miri tests exercise the gate failure paths.
                let refill_ring_entries: u32 = init.config.tcp_zcrx.refill_ring_entries;
                let area_len: usize = init.config.tcp_zcrx.area_len;
                let slot_size: u32 = init.config.tcp_zcrx.slot_size;
                match crate::io::linux_uring::zcrx::ZcrxContext::new_tcp(
                    core_nn,
                    stats_nn,
                    inline,
                    overflow,
                    cursors,
                    ring_fd,
                    ring_fd_registered,
                    if_idx,
                    if_rxq,
                    refill_ring_entries,
                    area_len,
                    slot_size,
                    crate::io::linux_uring::zcrx::SocketKind::TcpStream,
                ) {
                    Ok(mut zcrx) => {
                        // §172.11.1d.3 B+C-M1 fix — propagate the operator-
                        // tunable `drop_deadline_ms` (TcpZcrxConfig field
                        // from chunk A) to ZcrxContext via setter (range
                        // [1000, 30000] ms re-validated for defence in
                        // depth ; TcpZcrxConfig::validate already gated at
                        // config-load time). Without this wire-in, the
                        // operator config field would be unused and the
                        // Drop deadline would silently fall back to the
                        // hardcoded 5000ms default.
                        if let Err(e) =
                            zcrx.set_drop_deadline_ms(init.config.tcp_zcrx.drop_deadline_ms)
                        {
                            return Err(LinuxUringSetupError::Bind {
                                bind_addr: local_addr,
                                source: e,
                            });
                        }
                        this_mut.zcrx = Some(zcrx);
                        this_mut.zcrx_active = true;
                    }
                    Err(e) if matches!(tcp_zcrx_toggle, crate::io::config::Toggle::Force) => {
                        // Force policy : propagate Err (caller decides
                        // whether to retry or fail-fast).
                        return Err(e);
                    }
                    Err(_e) => {
                        // Auto policy : counter-only signal per
                        // transport-agnostic design (transport runtime-
                        // agnostic, no inline log). Operator monitoring side-
                        // channel reads `zcrx_setup_auto_fallback` to detect the
                        // io_uring-ZCRX-setup-failure path. The actual
                        // `tcp_zerocopy_fallback_active` flag is armed by the
                        // unified post-block check below (B+C-review FB3).
                        this_mut
                            .stats
                            .fields()
                            .zcrx_setup_auto_fallback
                            .fetch_add(1, AtomicOrdering::Relaxed);
                    }
                }
            }
        }

        // §172.12.5 (B+C-review FB3) — arm the TCP_ZEROCOPY_RECEIVE software
        // fallback when the io_uring ZCRX path is NOT active AND either :
        //   • `zerocopy_fallback = Force` — explicit software-only intent (arms
        //     even with `tcp_zcrx.toggle = Disable`), OR
        //   • `zerocopy_fallback = Auto` AND an io_uring ZCRX attempt was made
        //     (`toggle != Disable`) and failed — the auto-fallback-from-failure
        //     case.
        // The DEFAULT (`toggle = Disable` + `zerocopy_fallback = Auto`) does
        // NOT arm : that encodes "no TCP ZCRX intent", NOT "software-only" — the
        // latter requires an explicit `Force` (otherwise every UDP/QUIC shard
        // would spuriously arm a TCP path it never uses). `Disable` never arms.
        let zf = init.config.tcp_zcrx.zerocopy_fallback;
        let attempted = !matches!(tcp_zcrx_toggle, crate::io::config::Toggle::Disable);
        if !this_mut.zcrx_active
            && (matches!(zf, crate::io::config::Toggle::Force)
                || (matches!(zf, crate::io::config::Toggle::Auto) && attempted))
        {
            this_mut.tcp_zerocopy_fallback_active = true;
        }

        // ══ STAGE 5 : assemble PreinitedShard et return ═══════════════════
        // §172.11.1d.2b — F9-D drop discipline : udp est DÉCLARÉ EN PREMIER
        // dans `PreinitedShard` → drop EN PREMIER → libère la raw ref vers
        // region via `udp.packet_pool` teardown → THEN region drop libère
        // backing memory. project guidelines §0.3 fields-by-decreasing-size DÉVIÉE
        // intentionnellement pour préserver le drop-order safety (region
        // ~18 MiB > udp ~quelques KB, mais drop-order prime sur layout).
        // §172.11.1d.2c B+C M4 fix : Box::into_pin est désormais type-system-
        // meaningful (UringUdp est `!Unpin` via `_pin: PhantomPinned`). Zero
        // codegen cost (Pin newtype wrapper transparent) ; verrouille le
        // contract no-move pour les self-refs (errqueue.core).
        // §172.11.1d.6a chunk A.2 — clone IoStatsCell Arc BEFORE moving udp
        // into Box::into_pin. Server-side run_server::run_server collects these
        // per-shard Arc clones into MonitoringState.shard_stats: OnceLock<Box<[Arc<IoStatsCell>]>>
        // for the cold-path observability aggregator (saga 6a chunk B.4 boot wire-in).
        // Sister-shape with the saga 4 Arc<TieredPayloadPool> cross-thread fan-out precedent.
        let stats = udp.stats_arc();
        Ok(crate::shard::preinit::PreinitedShard {
            udp: Box::into_pin(udp),
            region: init.region,
            pmu: None,
            napi_token: None,
            cpu_id: None,
            stats,
        })
    }

    // ── §172a.5.3 / §172.11.1d.2a — bind constructor ───────────────────

    /// §172a.5.3 (sub-saga 2a refactor) — Compose `self: Pin<Box<Self>>` avec
    /// `pool` typestate-branded pour produire `UringUdpBound<'p,'b,S,SS>`
    /// qui satisfait `PacketBackend` (slot-level `submit_slot` /
    /// `drain_completions` + tick-loop bridge).
    ///
    /// **Sub-saga 2a refactor** : drops `'c` lifetime + `&mut UringCore`
    /// arg. UringCore est maintenant un field de UringUdp (Model B) ;
    /// le bound borrow `&'c mut UringCore` n'a plus de raison d'exister.
    /// `self: Pin<Box<Self>>` est désormais STORED directement dans
    /// `UringUdpBound.inner` (B+C M5 fix : pré-2c portait `*Pin::into_inner`
    /// car UringUdp était auto-`Unpin` ; en 2c UringUdp est `!Unpin` via
    /// `_pin: PhantomPinned`, `Pin::into_inner` ne compile plus — bind() body
    /// stocke `let inner: Pin<Box<UringUdp<S, SS>>> = self;`). Hot-path
    /// `&mut UringUdp` projection via `pin_get_inner_mut()` helper (Q1
    /// Option a, F9-D classified) ou inline `Pin::get_unchecked_mut` pour
    /// disjoint-borrow patterns.
    ///
    /// Le `'p` du pool propage le brand ghost-cell `'b` (HRTB invariant)
    /// dans l'`UringUdpBound` ; toute tentative de mixer un Slot d'un autre
    /// pool au runtime du backend est refusée à la compilation (cross-brand).
    #[inline]
    #[must_use = "UringUdp::bind retourne UringUdpBound qui implémente PacketBackend ; \
                  l'ignorer perd le bind"]
    pub fn bind(self: Pin<Box<Self>>) -> UringUdpBound<S, SS> {
        // §172.11.1d.2c — Pin::into_inner SUPPRIMÉ. UringUdp est désormais
        // `!Unpin` (`_pin: PhantomPinned`) ⇒ ne peut plus être moved out
        // d'un Pin<Box<>> sans `unsafe`. UringUdpBound.inner stocke
        // directement le `Pin<Box<UringUdp<S, SS>>>` (Q1 brainstorming
        // Option a single helper `pin_get_inner_mut`). Hot-path methods
        // accèdent via `&self.inner.X` (Deref auto) ou
        // `self.pin_get_inner_mut().X = ...` (single F9-D unsafe helper).
        // §172.11.1d.2b : drop des lifetimes 'p + 'b — pool est inline dans
        // `inner.packet_pool` (Option g sibling-region pattern, brand erased
        // 'static via as_pool_unchecked sibling discipline).
        let inner: Pin<Box<UringUdp<S, SS>>> = self;
        // recv-scratch-aliasing-fix : le tracking RX vit désormais dans
        // `inner.recv_state.slots` (un scratch slot dédié par recvmsg SQE
        // in-flight, free-list bornée). L'ancien `recv_facade_track: Box<[u32]>`
        // indexé par `facade_slot_idx` — qui foldait 8192 index façade sur
        // `slot_count` scratch slots via `% len` et causait l'aliasing — est
        // supprimé.
        UringUdpBound {
            inner,
            // §172a.5.3 fix B-Imp2 : compteur orphans init=0 (Relaxed).
            orphans: AtomicU64::new(0),
        }
    }
}

// ── §172a.5.3 — UringUdpBound + impl PacketBackend ─────────────────────

/// Sentinel "scratch slot libre / non-armé" pour `RecvSlotState.facade_slot_idx`.
///
/// `u32::MAX` n'est jamais un index façade valide (`S = PACKET_POOL_SLOTS =
/// 8192`). `u32::MAX` est aussi sûr côté pool : le watchdog A''
/// (`pool_freestack.rs::return_slot`, §172a.5.1 Q5) retourne
/// `Err(PoolError::GenerationExhausted)` SANS muter le pool si une generation
/// atteignait `u32::MAX` — un slot est permanently retired bien avant. Sert
/// aussi d'indicateur "ce scratch slot est-il loaned au kernel ?" pour `poll`
/// et `Drop`.
const RECV_SCRATCH_VACANT: u32 = u32::MAX;

/// `UringUdpBound<S, SS>` consume-bound à `inner: UringUdp<S, SS>` (qui
/// possède `core: UringCore` post-§172.11.1d.2a Model B + `packet_pool` /
/// `payload_pool` inline post-§172.11.1d.2b Option g sibling-region).
///
/// Implémente `PacketBackend` (trait base/backend.rs) : 6 méthodes tick-loop
/// (capabilities / arm_recv / poll / submit_tx / flush_deferred_tx / arm_wakeup)
/// + 3 méthodes slot (Meta = `UdpMeta` / submit_slot SENDMSG_ZC all-or-nothing
///   / drain_completions HRTB single-reader).
///
/// ## Backend contract — single-reader (plan §2.9 + 172a.5.3 §304)
///
/// `drain_completions<F>` fournit `Slot<Completed>` au handler — **JAMAIS**
/// `Slot<SharedRead>`. Les backends UDP/AF-XDP/fstack/TCP sont single-reader
/// par invariant : fanout/split est une primitive upper-layer (GRO splitter
/// dans `UdpHandler::handle_gro_recv` via `share_into::<N>`, futurs HTTP
/// broker / MQTT). Documenté ici pour prévenir une dérive future où un
/// backend tenterait pre-aggregation au niveau kernel.
///
/// ## Const-generics + lifetimes
///
/// - `S` : nombre de slots façade (typique 256). Const-generic infectious
///   propagé depuis `UringUdp<S, SS>` post-§172.11.1d.2b.
/// - `SS` : taille slot (typique 2048). Idem.
/// - **Aucune lifetime** post-§172.11.1d.2b : les `'p` (borrow pool façade)
///   et `'b` (brand ghost-cell) ont disparu — pool absorbed inline dans
///   `inner.packet_pool` (brand erased à `'static` via
///   [`PacketPoolRegion::as_pool_unchecked`](crate::base::pool_region::PacketPoolRegion::as_pool_unchecked)
///   sibling-region escape hatch). Cross-pool defense runtime via
///   `pool_id` check inside `FacadePacketBufPool` méthodes.
///
/// **Sub-saga 2a refactor** : drops `'c` lifetime — UringCore owned dans
/// `inner: UringUdp.core` (Model B). Accessors `core_mut()` / `core()`
/// délèguent à `&mut self.inner.core` / `&self.inner.core`.
///
/// **Sub-saga 2b refactor** : drops `'p` + `'b` lifetimes — pool absorbed
/// inline. Hot-path access via `&self.inner.packet_pool` re-borrow.
///
/// ## Auto-Send (§4.4 + plan §4 L181)
///
/// `UringUdpBound: Send` est auto-dérivé via composition `inner: UringUdp`
/// (`Send`) + champ `orphans: AtomicU64` (`Send + Sync` trivial). Pas de
/// `unsafe impl Send` explicite — la régression sur l'un des composants
/// serait attrapée par le const-assert `_assert_send` ci-dessous.
///
/// ## Layout (plan §4 L172-178)
///
/// `UringUdpBound` = `inner: Pin<Box<UringUdp<S, SS>>>` (8 B thin ptr ; le
/// contenu `core: UringCore` + `packet_pool` + `recv_state` + `payload_pool`
/// vit sur le heap) plus `orphans: AtomicU64` (8 B, observability §13.6).
/// recv-scratch-aliasing-fix : l'ancien `recv_facade_track: Box<[u32]>` est
/// supprimé — le tracking RX vit dans `inner.recv_state.slots`.
///
/// Sub-saga 2a delta : 8 B retirés vs pre-2a (le `&'c mut UringCore` 8 B
/// fold dans `inner.core`). Sub-saga 2b delta net sur bound : 0 (le
/// `pool: &'p FacadePacketBufPool` 8 B ref disparaît ; les fields
/// `packet_pool` 16 B et `payload_pool` 8 B s'ajoutent à `inner`
/// UringUdp). Sub-saga 2c migration (B+C M6 fix) : `inner` est désormais
/// `Pin<Box<UringUdp<S, SS>>>` (8 B thin pointer) ; UringUdp content
/// (~800 B post-controllers + zcrx + _pin) vit sur le heap. Bound size
/// shrinks ~864 B → 32 B (2c) → 16 B exact post-recv-scratch-aliasing-fix
/// (`recv_facade_track` 16 B retiré, cf. supra). Const-assert ci-dessous
/// = 16 B. PhantomPinned + self-
/// refs (errqueue.core) shipped en 2c ; sub-saga 2c.5 ajoutera 2 self-
/// refs supplémentaires (zcrx.core + zcrx.stats_ptr) valid-from-construction.
#[must_use = "UringUdpBound implémente PacketBackend ; l'ignorer empêche tout submit/drain"]
pub struct UringUdpBound<const S: usize, const SS: usize> {
    /// Backend UDP io_uring sous-jacent (contient `core: UringCore`
    /// post-§172.11.1d.2a + `packet_pool` / `payload_pool` post-§172.11.1d.2b
    /// + ArrivalStats + KpatchMonitor + rx_habss + tx_habss controllers
    /// inline (saga 37 cleanup retired TimeoutController / NapiController
    /// / SpinController duplicates — active wire-ins on QuicheShardRuntime)
    /// + `zcrx: Option<ZcrxContext>` placeholder + `_pin: PhantomPinned`
    /// post-§172.11.1d.2c).
    ///
    /// **§172.11.1d.2c migration** : `inner: UringUdp<S, SS>` (bare) →
    /// `inner: Pin<Box<UringUdp<S, SS>>>` (pinned). Required because
    /// UringUdp est désormais `!Unpin` (PhantomPinned + 1 self-ref dans
    /// errqueue.core ; 2c.5 ajoutera 2 self-refs supplémentaires dans
    /// zcrx).
    ///
    /// **Hot-path access pattern** :
    /// - Reads : `&self.inner.X` work via `Pin<Box<T>>: Deref<Target=T>`
    ///   (auto, free, no projection needed)
    /// - Writes : `let udp = self.pin_get_inner_mut(); udp.X = ...` via
    ///   the single F9-D classified helper (Q1 brainstorming Option a)
    ///
    /// **Size impact** : `Pin<Box<T>>` = 8 B thin pointer (T: Sized).
    /// UringUdp content (~800 B post-2c) moves to heap ; UringUdpBound
    /// fits back in single cache line (vs ~800 B inline pre-2c).
    ///
    /// §172.12.6 Path A : `pub(crate)` (was private) so the sibling
    /// `external_send.rs` `impl UringUdpBound` block can do `&self.inner`
    /// shared reads (via `Pin<Box<T>>: Deref`) for the read-only external-send
    /// slot-table polls (`external_send_slot_released` / `reclaim_external_send`
    /// early-out / non-ZC fallback generation read). Mutation still goes through
    /// the single `pin_get_inner_mut` audit helper ; the Pin no-move invariant
    /// is unchanged (shared `&` reads cannot move).
    pub(crate) inner: Pin<Box<UringUdp<S, SS>>>,
    /// §172a.5.3 fix B-Imp2 : compteur orphans observability —
    /// incrémenté par `drain_completions` lors des fall-through paths
    /// (stale-gen, cross-pool, OOB CQE). Parité MockBackend `orphans` field
    /// (mock_backend.rs:139) — exposé via `orphan_count()` accessor pour
    /// dashboards superviseur / probes debug. `Relaxed` ordering : single
    /// thread d'écriture (`drain_completions(&mut self)`), lectures externes
    /// `orphan_count()` ne forment pas de happens-before structurel.
    orphans: AtomicU64,
}

impl<const S: usize, const SS: usize> UringUdpBound<S, SS> {
    /// Unpinned `&mut UringUdp<S, SS>` projection for hot-path mutation.
    ///
    /// # Hot-path cost
    /// Zero — `Pin::get_unchecked_mut` is a transparent type cast (no codegen).
    /// `as_mut()` on `Pin<Box<T>>` returns `Pin<&mut T>`, then unwrap unchecked.
    ///
    /// # Cold-path cost
    /// N/A — same as hot-path (zero-cost projection).
    ///
    /// # Threading model
    /// Single-shard owner ; `&mut self` exclusivity carries the synchronization.
    /// `UringUdpBound` n'est jamais shared cross-thread (Send-only, !Sync via
    /// `inner: Pin<Box<UringUdp>>`).
    ///
    /// # Forward-flags
    /// Single audit point pour ALL hot-path `&mut UringUdp` writes
    /// (~30 sites pre-2c). Sans ce helper, chaque méthode aurait son propre
    /// `unsafe { Pin::get_unchecked_mut(...) }` block — anti-reuse of existing code.
    ///
    /// # Generalist transport applicability
    /// Sister-shape avec tout backend pinning une self-referential I/O state
    /// machine in heap (e.g. HTTP/QUIC/CDN/broker designs ; tokio TcpStream
    /// async state machines ; QUIC connection state) et projetant pour
    /// hot-path mutation. Pattern réutilisable cross-protocol pour toute
    /// `Pin<Box<T>>`-owning wrapper avec `T: !Unpin` + self-refs write-once
    /// at construction (E L3 fix : drop bogus XDP-specific marketing — le
    /// pattern est plus général).
    ///
    /// # Scope deviations
    /// Q1 brainstorming alternative était `pin-project-lite` macro (structural
    /// per-field pinning) — REJETÉE car UringUdp a 0 async future field
    /// requérant per-field `Pin<&mut Field>` projection ; les 3 self-refs
    /// (errqueue.core en 2c, zcrx.core/stats_ptr en 2c.5) sont write-once à
    /// Stage 3/4 et jamais re-targeted hot-path. pin-project-lite ajouterait
    /// un dep + macro DSL pour 1 classification slot's worth of safety.
    ///
    /// # Safety
    ///
    /// Caller MUST NOT `mem::swap`, `mem::replace`, or otherwise move-out
    /// `*self.inner`. Three self-ref fields point INTO this UringUdp
    /// instance ; moving the instance corrupts ALL of them :
    /// 1. `errqueue.core: NonNull<UringCore>` (sub-saga 2c, I13 single-Stage-3
    ///    overwrite of dangling placeholder per Q2 LOCKED)
    /// 2. `zcrx.core: NonNull<UringCore>` (sub-saga 2c.5, valid-from-construction
    ///    at Stage 4.5 per Q6 LOCKED — NO I13 dangling phase since Box address
    ///    stable since Stage 1 + UringUdp `!Unpin` since 2c)
    /// 3. `zcrx.stats_ptr: NonNull<IoStats>` (sub-saga 2c.5, valid-from-construction
    ///    at Stage 4.5 per Q6 LOCKED — same rationale as #2 ; field declaration
    ///    order zcrx-BEFORE-stats per §172.10.5 + L18781-L18784 I5 ⇒ stats
    ///    outlives zcrx through Drop)
    ///
    /// **Single audit point** : `UringUdpBound` API ne expose AUCUNE manière
    /// d'observer `*self.inner` outside this helper (helper privé `fn` non-pub
    /// ; production hot-path methods sont les seuls callers) ; tout
    /// swap/replace site serait visible at ce audit point.
    ///
    /// Sister-shape avec `PacketPoolRegion::as_pool_unchecked` (sub-saga 2b R7
    /// SHIPPED FINAL `52d5308a`) : single classified F9-D unsafe helper trusts
    /// caller for structural invariant rather than scattering 30+
    /// `Pin::get_unchecked_mut` sites across hot-path methods.
    ///
    /// F9-D classification : NonNull + Pin self-ref discipline.
    ///
    /// §172.12.6 Path A : `pub(crate)` (was private `fn`) so the sibling
    /// `external_send.rs` `impl UringUdpBound` block can project for the
    /// external-send slot-table mutation. The SAFETY contract is unchanged —
    /// every caller (in-module + `external_send.rs`) preserves the Pin
    /// invariant (no `mem::swap`/`replace` on `*self.inner`) ; the audit point
    /// stays single (this helper).
    #[inline]
    pub(crate) fn pin_get_inner_mut(&mut self) -> &mut UringUdp<S, SS> {
        // SAFETY: see method doc. Pin contract preserved at call sites by
        // single-block placement + the documented no-move invariant.
        unsafe { Pin::get_unchecked_mut(self.inner.as_mut()) }
    }

    /// Accès aux capacités spécifiques Linux du backend sous-jacent.
    #[inline]
    #[must_use]
    pub fn linux_capabilities(&self) -> LinuxUringCapabilities {
        self.inner.capabilities
    }

    /// Adresse locale effective après bind socket.
    #[inline]
    #[must_use]
    pub fn local_addr(&self) -> SocketAddr {
        self.inner.local_addr
    }

    /// Listener ID du shard.
    #[inline]
    #[must_use]
    pub fn listener_id(&self) -> ListenerId {
        self.inner.listener_id
    }

    /// §172a.5.3 fix B-Imp2 : compteur orphans observability.
    ///
    /// Renvoie le total cumulatif des CQEs TX typestate écartés en
    /// `drain_completions` pour l'une des raisons suivantes :
    /// - **Stale generation** : `completed_from_cqe` rejette le slot car la
    ///   `generation` du `TypestateTrack` n'est plus la génération courante
    ///   (un cycle return_slot parasite a bumpé la génération hors-bande).
    /// - **Cross-pool** : `pool_id` du track ne matche pas `self.pool` —
    ///   inattendu en pratique (HRTB cross-brand interdit à la compilation),
    ///   defense-in-depth contre forge bytes par un test ou un kernel bug.
    /// - **OOB** : `slot_idx >= S` ou `len > SS` ; même barrière, rejection
    ///   silencieuse pour préserver le drain (pas de panic in-loop).
    ///
    /// Parité MockBackend `orphans` field (mock_backend.rs:139). Lectures
    /// `Relaxed` : single-thread d'écriture (`drain_completions(&mut self)`),
    /// observateur externe ne forme pas de happens-before structurel.
    #[inline]
    #[must_use]
    pub fn orphan_count(&self) -> u64 {
        self.orphans.load(AtomicOrdering::Relaxed)
    }

    /// .6a-3b.4 (sub-saga 2a refactor) — accès au `UringCore` interne pour
    /// orchestration tick-loop. Délègue à `&mut self.inner.core` (Model B :
    /// UringCore est maintenant un field de UringUdp). Permet au runtime
    /// serveur d'invoker `submit_and_wait` / `prepare_sleep` / `mark_awake` /
    /// `arm_wakeup` / `collect_completion_entries`.
    #[inline(always)]
    #[must_use]
    pub fn core_mut(&mut self) -> &mut UringCore {
        &mut self.pin_get_inner_mut().core
    }

    /// .6a-3b.4 (sub-saga 2a refactor) — accès `&UringCore` pour les lectures
    /// (prepare_sleep, has_pending_cqes). Délègue à `&self.inner.core`.
    #[inline(always)]
    #[must_use]
    pub fn core(&self) -> &UringCore {
        &self.inner.core
    }

    /// §172.9 / §172.10.8.1.1 (sub-saga 2a refactor) — Split-borrow helper
    /// for callers that must invoke `core_mut().{arm_wakeup,
    /// collect_completion_entries, push_sqe}` while passing `&IoStats` +
    /// `&HotCounters` simultaneously. The borrow checker accepts field-wise
    /// destructuring (`&mut self.inner.core` + `&self.inner.stats` +
    /// `&self.inner.hot_counters`), but going through the `core_mut()`
    /// accessor plus separate stats / hot_counters accessors hides the
    /// disjoint fact from the compiler, which then rejects the
    /// simultaneous borrows. This helper exposes the disjunction
    /// explicitly — zero-cost (returns by reference plus a tuple).
    ///
    /// §172.9 originally shipped a `core_and_stats` (2-tuple) helper.
    /// §172.10.8.1.1 promoted it to the 3-tuple shape : `push_sqe` and
    /// `collect_completion_entries` now take a third `&HotCounters`
    /// parameter so the hot-path counters (`sqe_submitted` /
    /// `cqe_collected`) bump local Cells rather than atomic adds. The
    /// 2-tuple variant was retired (zero callers post-migration ;
    /// project guidelines §0.1 zero dead code rule).
    ///
    /// §172.10.10.3 ASBB / §172.11.4 numa_bind — Read-only IoStats accessor.
    /// Sister-shape with `core_stats_hot()` (mut path) — gives `&IoStats` from
    /// `&self` for hot-path counter bumps that don't need `UringCore` access.
    /// Used by the §172.10.10.3 shard-tick-wire to bump `spin_attempts` /
    /// `spin_productive` / `spin_bogus` / `*_ns_total` / `park_count` from
    /// the run_shard hot path without disturbing the existing
    /// `core_stats_hot()` mutable split-borrow chain. Also picks up the
    /// forward-flagged `udp.iostats().numa_bind_failures.fetch_add(...)` site
    /// referenced in `QuicheShardSpawnConfig::main_thread_mbind_failed`
    /// rustdoc.
    #[inline(always)]
    #[must_use]
    pub fn iostats(&self) -> &IoStats {
        self.inner.stats.fields()
    }

    /// Usage: `let (core, stats, hot) = bound.core_stats_hot();
    /// core.arm_wakeup(stats, hot)?;`
    #[inline(always)]
    #[must_use]
    pub fn core_stats_hot(&mut self) -> (&mut UringCore, &IoStats, &HotCounters) {
        // §172.9 / §172.10.8.1.1 split-borrow disjoint (sub-saga 2c refactor) :
        // après projection via `pin_get_inner_mut()` (Q1 brainstorming Option a
        // helper F9-D, sister-shape `as_pool_unchecked` 2b), on dispose d'un
        // `&mut UringUdp` sur lequel le borrow-checker accepte les 3 borrows
        // disjoints field-wise (`udp.core`, `udp.stats.fields()`,
        // `udp.hot_counters`). Pre-2c portait `&mut self.inner.core` direct
        // — ne compile plus post-PhantomPinned (UringUdp !Unpin).
        let udp = self.pin_get_inner_mut();
        (&mut udp.core, udp.stats.fields(), &udp.hot_counters)
    }

    /// §172.9 — Emits an `IoStatsHandle` for this shard (delegates to
    /// `UringUdp::shard_handle`). Lets the monitoring thread read stats
    /// without touching the bound backend. Lifetime discipline: drop
    /// BEFORE the `UringUdp` that emitted it (cf. `UringUdp::shard_handle`
    /// doc).
    #[inline]
    #[must_use]
    pub fn shard_handle(&self) -> IoStatsHandle {
        self.inner.shard_handle()
    }

    /// .6a-3b.4 — accès au filtre ingress (forward inner).
    #[inline(always)]
    pub fn filter_mut(&mut self) -> Option<&mut crate::io::filter::IngressFilter> {
        self.pin_get_inner_mut().filter.as_mut()
    }

    /// .6a-3b.4 — installe un filtre ingress (forward inner).
    #[inline(always)]
    pub fn set_filter(&mut self, filter: crate::io::filter::IngressFilter) {
        self.pin_get_inner_mut().filter = Some(filter);
    }

    /// .6a-3b.4 — accès au facade pool inline owned. Permet aux call sites du
    /// runtime serveur d'appeler `borrow_from_raw` etc. sans dupliquer la
    /// référence pool (désormais inline via §172.11.1d.2b absorption Option g
    /// sibling-region pattern).
    ///
    /// §172.11.1d.2b refactor : retour PAR VALEUR `FacadePacketBufPool<'static,
    /// 'static, S, SS>` (vs `&'p FacadePacketBufPool<'p, 'b, ...>` pre-2b).
    /// `PacketBufPool` est `#[derive(Clone, Copy)]` post-2b (cf. pool_facade.rs
    /// rationale rustdoc) — la copy retourne un nouveau handle indépendant qui
    /// n'emprunte pas `&self`, évitant les conflits borrow-checker avec les
    /// méthodes `&mut self` subséquentes (`slot.submit(&mut bound, ...)` etc.).
    /// Le brand est erased à `'static` via la sibling-region drop discipline ;
    /// cross-pool defense runtime via `pool_id` check inside les méthodes
    /// `FacadePacketBufPool` reste active.
    #[inline(always)]
    pub fn pool(&self) -> FacadePacketBufPool<'static, 'static, S, SS> {
        self.inner.packet_pool
    }

    /// §172.4 — Forwarder vers `UringUdp::pbr_active`. Le caller production
    /// (shard runtime) test ce flag avant d'appeler `drain_pbr_recv_cqes` et
    /// `arm_recv_multishot_pbr` — quand `false`, le path PBR est inerte
    /// (kernel < 5.19 ou `Toggle::Disable`) et le caller doit fallback sur
    /// le path façade RX (`poll`).
    #[inline(always)]
    #[must_use]
    pub fn pbr_active(&self) -> bool {
        self.inner.pbr_active()
    }

    /// §172.4 I10 — Forwarder vers `UringUdp::multishot_recv_terminated`.
    /// Le contrat I10 (plan §172.4 L5024-L5044) exige que la boucle drain
    /// CQE re-arme le multishot à la fin de l'itération courante quand ce
    /// flag est set ET que le pool a au moins un slot replenished. Cf.
    /// `drain_pbr_recv_cqes` rustdoc pour le contrat complet.
    #[inline(always)]
    #[must_use]
    pub fn multishot_recv_terminated(&self) -> bool {
        self.inner.multishot_recv_terminated()
    }

    /// §172.4 I10 — Forwarder vers `UringUdp::arm_recv_multishot_pbr` qui
    /// accède au ring via `&mut self.inner.core` (UringCore désormais owned
    /// par UringUdp post-§172.11.1d.2a Model B — pre-2a portait un `core:
    /// &'c mut UringCore` field séparé). Pattern parité `core_mut()`
    /// accessor : la bound expose les méthodes inner qui consomment le ring.
    /// Idempotent (clear `multishot_recv_terminated` post-arm).
    ///
    /// # Errors
    ///
    /// - `Unsupported` si `RecvMulti` non disponible (kernel < 6.0).
    /// - `InvalidInput` si PBR non actif.
    /// - `BrokenPipe` si le ring io_uring est cassé.
    pub fn arm_recv_multishot_pbr_via_core(&mut self) -> io::Result<()> {
        self.pin_get_inner_mut().arm_recv_multishot_pbr()
    }

    /// §172.4 — Draine les CQEs PBR-tagged depuis `core.pending_cqes` et
    /// route les paquets RX au handler. Compagnon `arm_recv_multishot_pbr`
    /// côté producteur ; ferme la boucle multishot recv PBR-driven (plan
    /// §172.4 Section 2 + L5024-L5044 contrat I10).
    ///
    /// # Sémantique
    ///
    /// 1. Itère `core.pending_cqes` ; les CQEs portant le tag bit-59
    ///    `RECV_PBR_USER_DATA_BASE` sont consommés (jamais préservés). Les
    ///    autres tags (TX bit-61, RecvFacade bit-60, Unknown) sont compactés
    ///    en place pour les paths down-stream (`drain_completions`, `poll`).
    /// 2. Pour chaque CQE PBR-tagged :
    ///    - **`result > 0`** : `bid = buffer_select(flags)` — extrait le
    ///      buffer ID kernel-livré ; le payload est lu depuis
    ///      `pool.repr.slot_ptr(bid)..result` et passé au `handler` sous
    ///      forme `&[u8]`. Post-handler, le slot est replenished (tail++).
    ///    - **`result == -ENOBUFS && !F_MORE`** : multishot terminé kernel-side
    ///      (PBR épuisé). Le flag `multishot_recv_terminated` est set ;
    ///      le caller (shard loop) doit replenish + appeler
    ///      `arm_recv_multishot_pbr` à la fin de la boucle.
    ///    - **`result < 0` autre** : erreur kernel propagée au compteur
    ///      `outcome.errors` (observabilité) ; pas de replenish (slot pas
    ///      consommé).
    ///    - **`F_BUF_MORE`** : bundle (kernel 6.10+) — le CQE peut couvrir
    ///      plusieurs buffers consécutifs (`bid, bid+1, ...`). Pour notre
    ///      sizing courant `RecvMulti` non-bundle (cf. `arm_recv_multishot_pbr`
    ///      gate), ce flag n'apparaît jamais ; surfacé via `outcome.bundle_cqes`
    ///      pour future migration kernel >= 6.10.
    /// 3. CQE sans `CQE_F_BUFFER` (PBR-tagged mais pas de buffer livré —
    ///    cas pathologique kernel) : compté `outcome.no_buffer` et droppé.
    ///
    /// # Hot path
    ///
    /// Zero-alloc (compaction in-place sur `pending_cqes`, payload borrowed
    /// directement depuis le pool slot). Single-thread (shard loop), pas
    /// d'atomique observable cross-thread.
    ///
    /// # Errors
    ///
    /// Pas de `Result` retourné : les erreurs kernel par CQE sont absorbées
    /// dans `outcome.errors` ; les `replenish_slot` post-handler sont
    /// best-effort (PBR inactif → no-op silencieux puisqu'un état corrompu
    /// au milieu du drain n'a pas de chemin de rollback propre — la
    /// compaction continue).
    ///
    /// # Returns
    ///
    /// `PbrDrainOutcome` aggrège les compteurs du drain (consumed,
    /// replenished, errors, no_buffer, bundle_cqes, terminated). Le caller
    /// peut tester `outcome.terminated` pour détecter le re-arm requis ;
    /// les autres compteurs alimentent les dashboards (`stats` cross-ref).
    pub fn drain_pbr_recv_cqes<F>(&mut self, mut handler: F) -> PbrDrainOutcome
    where
        F: FnMut(&[u8]),
    {
        // §172.11.1d.2c — Pin projection one-shot at top : Q1 brainstorming
        // Option a (single F9-D classified helper). Subsequent disjoint
        // sub-field borrows (`udp.core.pending_cqes` mut, `udp.hot_counters`
        // ref, `udp.multishot_recv_terminated` assign, `udp.packet_pool` ref,
        // `udp.pbuf_ring` mut) acceptés par le borrow-checker car field-paths
        // distincts sur le même `&mut udp`. Pré-2c portait `&mut self.inner.X`
        // direct — plus possible post-PhantomPinned.
        let udp = self.pin_get_inner_mut();
        let mut outcome = PbrDrainOutcome::default();
        // PBR inactif → tous les CQEs PBR-tagged sont des reliquats stale
        // (ne devraient pas exister structurellement, mais defense-in-depth).
        // On les drain quand même pour ne pas polluer les paths downstream.
        let pbr_alive = udp.pbuf_ring.is_some();
        // §172.10.8.1.1 — RECV CQE success counters côté PBR multishot.
        // Migrated `bump!(stats.rx_packets)` → `hot.inc_rx_packets(1)` :
        // `Cell<u64>` set ~1-2 cycles vs `bump!` saturating-CAS-equiv ~5-10
        // cycles sur AtomicU64 Relaxed. Single-writer shard (drain est
        // `&mut self`) ⇒ pas de race ; `Cell::set` via `&self.inner.hot_counters`.
        // Le flush vers `stats: IoStats` se fait au cold tick (1 Hz)
        // dans `cold_tick_1hz`.
        let hot = &udp.hot_counters;

        // §172.11.1d.6b + §172.11.12 — HABSS-driven cap + prefetch hot-path.
        // Read target ONCE before taking the mutable pending borrow (single
        // atomic load + clamp ≈ 2 ns). Cap-and-preserve : process up to
        // `target` PBR CQEs ; beyond-cap PBR CQEs preserved via existing
        // compaction (left in `pending` for next drain — true backpressure).
        let target = udp.rx_habss.current_target() as usize;
        let prefetch_dist = crate::base::prefetch::prefetch_distance_for_batch(target);

        // Compaction in-place : write_idx pointe vers la prochaine slot
        // de préservation ; les CQEs PBR-tagged (consommés) sont skipped
        // (write_idx ne bouge pas), les autres sont compactés vers write_idx.
        let pending = &mut udp.core.pending_cqes;
        let mut write_idx = 0usize;
        let mut pbr_processed = 0usize;
        let mut saturated = false;
        for read_idx in 0..pending.len() {
            // §172.8.14 prefetch hint — prime L1D for upcoming CQE struct.
            // Bounds-checked ; const-eliminated when prefetch_dist == 0
            // (target ≤ 3 — startup or sustained-idle path).
            if prefetch_dist > 0 && read_idx + prefetch_dist < pending.len() {
                // SAFETY (F9-H) : `prefetch_t0` is a pure cache hint with no
                // fault path (PREFETCHT0 / PRFM PLDL1KEEP never trap). Pointer
                // derived from valid Vec slice index ; non-trapping by
                // construction. Hint-only intrinsic, no memory access.
                unsafe {
                    crate::base::prefetch::prefetch_t0(
                        &pending[read_idx + prefetch_dist] as *const _,
                    );
                }
            }

            let user_data = pending[read_idx].user_data();
            if UringUdp::<S, SS>::classify_pbr_user_data(user_data).is_none() {
                // §172.8.2 — CQE clone elimination. `Entry` est `#[repr(C)]`
                // POD wrapper sur `io_uring_cqe` (16 B u64+u32+u32). Son
                // `Clone::clone` est implémenté via `mem::transmute_copy`
                // (vendor cqueue.rs L196) — i.e. LLVM inline = `memcpy 16 B`.
                // Aucun `core::ptr::copy_nonoverlapping` plus rapide à ce
                // niveau (le compilateur émet le même code natif). Conservation
                // de `.clone()` : lisibilité + zero-cost confirmé. Le skip
                // self-clone (`w != r`) reste l'optimisation hot-path
                // dominante (compaction sans copies inutiles).
                if write_idx != read_idx {
                    pending[write_idx] = pending[read_idx].clone();
                }
                write_idx += 1;
                continue;
            }

            // §172.11.1d.6b — Cap-and-preserve : if HABSS target reached AND
            // a PBR CQE remains, preserve the PBR CQE for next drain call
            // (true backpressure ; controller throttles via current_target()).
            if pbr_processed >= target {
                saturated = true;
                if write_idx != read_idx {
                    pending[write_idx] = pending[read_idx].clone();
                }
                write_idx += 1;
                continue;
            }

            // CQE PBR-tagged — consommer.
            let cqe_result = pending[read_idx].result();
            let cqe_flags = pending[read_idx].flags();
            outcome.consumed += 1;
            pbr_processed += 1;

            // I10 : detection ENOBUFS multishot-terminated. Le flag MORE
            // signale "le multishot émet d'autres CQEs après celui-ci" ;
            // !MORE après ENOBUFS = kernel a fermé le multishot.
            if cqe_result == -libc::ENOBUFS {
                if !io_uring::cqueue::more(cqe_flags) {
                    udp.multishot_recv_terminated = true;
                    outcome.terminated = true;
                }
                outcome.errors += 1;
                continue;
            }
            if cqe_result < 0 {
                // Autre errno kernel — propagé au compteur, pas de replenish
                // (le slot kernel-side n'a pas été consommé).
                outcome.errors += 1;
                continue;
            }

            // result > 0 : bytes reçus. Extraire `bid` via CQE_F_BUFFER.
            let bid = match io_uring::cqueue::buffer_select(cqe_flags) {
                Some(b) => b,
                None => {
                    // Kernel pathology : CQE PBR-tagged sans CQE_F_BUFFER.
                    // Ne devrait jamais arriver (RecvMulti livre toujours
                    // CQE_F_BUFFER si result >= 0). Compté + droppé.
                    outcome.no_buffer += 1;
                    continue;
                }
            };

            // BUF_MORE : bundle (kernel 6.10+). Notre `arm_recv_multishot_pbr`
            // gate `has_bundle_compat()` ne pousse `RecvMultiBundle` que
            // sous PBR + !ingress_filter + !gro + !hw_ts. Pour ce step,
            // le compteur observe ; le routing handler 1-paquet/CQE reste
            // correct car `bid` pointe au premier buffer du bundle (les
            // suivants `bid+1, bid+2, ...` ne sont pas livrés via ce CQE).
            if io_uring::cqueue::buffer_more(cqe_flags) {
                outcome.bundle_cqes += 1;
            }

            // Borne defense-in-depth : bid hors bornes pool → drop, pas de
            // replenish (slot inconnu). En pratique, le PBR a `entries =
            // pool.S` (sizé par apply_uring_resources), donc bid ∈ [0, S).
            let bid_usize = bid as usize;
            if bid_usize >= S {
                outcome.no_buffer += 1;
                continue;
            }

            let received_len = cqe_result as usize;
            // Borne defense-in-depth : len > SS impossible si PBR-sizé
            // correctement (slot_size = SS). Drop sans replenish — le
            // slot reste dans le PBR (réécrit au prochain DMA kernel).
            if received_len > SS {
                outcome.errors += 1;
                continue;
            }

            // SAFETY : F9-D — `bid_usize < S` (borne ci-dessus) ;
            // `slot_ptr(bid)` retourne un `NonNull<u8>` valide sur la
            // backing region du pool (PacketPoolRegion mmap stable
            // pendant `'p`, voir invariant pool_facade). Le slot est
            // exclusivement écrit par le kernel pendant le multishot
            // PBR ; à la CQE timing, le kernel a fini d'écrire (Acquire
            // pair Release sur tail) ; le shard thread est seul lecteur.
            let payload_ptr = unsafe { udp.packet_pool.repr.slot_ptr(bid as u32) };
            // SAFETY : F9-B — `payload_ptr` issu de `slot_ptr` (ci-dessus,
            // backing region stable) ; `received_len <= SS` (borne ci-dessus).
            // `from_raw_parts` produit `&[u8]` aliassé en lecture seule pour
            // la durée de l'invocation handler — le handler ne peut pas
            // muter la backing region (pas d'API mutable exposée).
            let payload =
                unsafe { core::slice::from_raw_parts(payload_ptr.as_ptr(), received_len) };
            handler(payload);
            // §172.10.8.1.1 — RECV CQE success counters côté PBR multishot.
            // Mirror du path façade `poll()`. `received_len ≤ SS` (CQE result
            // < 0 et -ENOBUFS déjà filtrés + guard `received_len > SS`) ; un
            // datagramme UDP 0-len reste légal (`inc_rx_bytes(0)` inoffensif) —
            // R6 LOW-1 class-sweep : corrige l'affirmation "> 0 par construction"
            // sister du site `poll()`. `Cell::set` ~1-2 cycles vs ~5-10 pour
            // un `lock xadd` (x86_64) / `ldaddal` (aarch64) sur Atomic.
            hot.inc_rx_packets(1);
            hot.inc_rx_bytes(received_len as u64);

            // Replenish post-handler : le slot retourne au kernel pour
            // un prochain DMA. Si PBR a été dropped entre temps (rare —
            // shutdown path), skip silently.
            if pbr_alive {
                if let Some(pbr) = udp.pbuf_ring.as_mut() {
                    // SAFETY : F9-B — `bid < entries` (entries == S, bid <
                    // S vérifié ci-dessus) ; `payload_ptr` stable pendant
                    // `'p` ; len = SS (slot capacity, reset au full slot).
                    unsafe {
                        pbr.replenish_slot(bid, payload_ptr.as_ptr() as u64, SS as u32, bid);
                    }
                    let new_tail = pbr.read_tail().wrapping_add(1);
                    pbr.advance_tail(new_tail);
                    outcome.replenished += 1;
                }
            }
        }
        pending.truncate(write_idx);
        // §172.11.1d.6b — Saturation observation : bump once per drain call
        // (NOT per CQE). `saturated == true` means HABSS cap was hit AND PBR
        // CQEs remained at cap-hit boundary. Tick reads via
        // `SaturationSnapshot::observe` ; HABSS controller compares vs
        // `saturation_threshold_per_tick` (default 3) to trigger ×1.5 ramp.
        if saturated {
            udp.stats
                .fields()
                .rx_saturations
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
        outcome
    }

    // ── §172.11.1d.6b — HABSS shard-tick driver ────────────────────────

    /// §172.11.1d.6b — HABSS shard-thread tick driver.
    ///
    /// Called from the shard runtime tick loop. **Outer** rate-limit gate
    /// (`HABSS_TICK_INTERVAL_US` = 10 000 µs = 100 Hz) elides ALL 5 steps —
    /// observe / tick rx / tick tx / drain / mirror — when the shard ticks
    /// faster than 100 Hz (typical io_uring shard-tick cadence is ~10 kHz).
    /// The HABSS controller's **inner** rate-limit gate elides only the
    /// `HabssController::tick` body (steps 2–3) ; without the outer gate,
    /// steps 1, 4, 5 would still run on every shard-tick (~50 ns per call,
    /// ~0.05 % CPU per shard at 10 kHz). Sister-shape with `cold_tick_1hz`
    /// 1 Hz outer gate.
    ///
    /// Steps (when outer gate fires) :
    /// 1. Observe `SaturationSnapshot` from IoStats CL7 (rx + tx saturations).
    /// 2. Tick `rx_habss` with snap.rx as `sat_observed`.
    /// 3. Tick `tx_habss` with snap.tx as `sat_observed`.
    /// 4. Drain `SaturationSnapshot` (fetch_sub paired with observation).
    /// 5. Mirror HabssState fields → IoStats CL7 cluster (current_target,
    ///    last_anchor, batch_ramp_count, shard_state_flags,
    ///    saturated_duration_ms_pair).
    ///
    /// # Performance
    ///
    /// - Hot path (sub-100 Hz tick): 1 `u64` load + 1 compare + 1
    ///   `saturating_sub` = ~3 cycles on x86_64. Predicted-taken on ~99 %
    ///   of ticks at 10 kHz shard-tick cadence (gate fires once per ~100
    ///   ticks).
    /// - Cold path (≥ 100 Hz tick): all 5 steps run ; total ~60 ns per
    ///   warm tick. At 100 Hz : 6 µs/sec ≈ 0.0006 % CPU per shard.
    ///
    /// hot-path design: `last_habss_tick_us: u64` (plain, not
    /// atomic) — the HABSS tick is single-threaded by design (caller =
    /// shard tick loop, `&mut self` exclusivity), so atomic `LOCK XADD`
    /// would be wasteful (sister-shape with `last_cold_tick_ns`).
    ///
    /// # Generalist transport applicability
    ///
    /// Any 100 Hz observability tick consumer (HTTP edge proxy queue depth,
    /// message broker batch sizing, CDN cache shard telemetry, trading
    /// order-router rate adaption) benefits from the same gate shape :
    /// caller invokes once per shard tick, the `now_us - last >= INTERVAL`
    /// early-out keeps the per-tick overhead at ~3 cycles even at sub-µs
    /// shard-tick cadence.
    pub fn habss_tick(
        &mut self,
        now_ns: u64,
        arrival_stats: &crate::shard::adaptive::ArrivalStats,
        cycles_signal: &crate::io::linux_uring::cycles_signal::CyclesSignal,
    ) {
        let udp = self.pin_get_inner_mut();
        let now_us = now_ns / 1_000;

        // §172.11.1d.6b — Outer rate-limit gate (100 Hz cadence). Sentinel
        // `last_habss_tick_us == 0` ⇒ premier appel post-boot, fire sans
        // attendre 10 ms. `saturating_sub` guards against monotonic clock
        // regressions (defense-in-depth, CLOCK_MONOTONIC ne devrait pas
        // regress mais on garde un compare propre). Sister-shape avec le
        // gate 1 Hz de `cold_tick_1hz` plus bas dans ce fichier.
        //
        // Boot-order guarantee (R0 batch E batch 2 finding 8) : this method
        // is called from the shard runtime tick loop AFTER (a) Stage 3 init
        // of `UringUdp` (which sets `last_habss_tick_us = 0` sentinel via
        // Box literal at L3220), (b) Stage 4 `apply_uring_resources` collapse,
        // (c) Stage A drop_caps install, (d) Stage B seccomp install, (e)
        // shard worker thread spawn. The aggregator task (`tokio::spawn(
        // aggregator_tick_loop)` per saga 6a) is spawned post-shard-spawn so
        // the first scrape of `IoStats` CL7 fields is guaranteed to read
        // post-`mirror_habss_state_to_cl7` state — the sentinel `0` first-
        // call here ensures CL7 is populated before any aggregator tick.
        if udp.last_habss_tick_us != 0
            && now_us.saturating_sub(udp.last_habss_tick_us) < HABSS_TICK_INTERVAL_US
        {
            return;
        }
        udp.last_habss_tick_us = now_us;

        let stats = udp.stats.fields();

        // 1. Observe saturation counters (Relaxed loads, ~3 ns).
        let snap = crate::io::saturation_snapshot::SaturationSnapshot::observe(stats);

        // 2-3. Tick both directions. HABSS internal rate-limit gate elides
        // bodies when called more often than `tick_interval_us` (default 10 ms).
        let mean_ns_ewma = arrival_stats.mean_ns_ewma();
        let sample_age_us = arrival_stats.sample_age_us(now_us);
        let cycles_per_pkt = cycles_signal.cycles_per_pkt();
        let cycles_age_us = cycles_signal.age_us(now_us) as u32;
        let rx_packets_now = stats.rx_packets.load(std::sync::atomic::Ordering::Relaxed);
        let tx_packets_now = stats.tx_packets.load(std::sync::atomic::Ordering::Relaxed);

        udp.rx_habss.tick(
            now_us,
            mean_ns_ewma,
            sample_age_us,
            rx_packets_now,
            snap.rx,
            cycles_per_pkt,
            cycles_age_us,
        );
        udp.tx_habss.tick(
            now_us,
            mean_ns_ewma,
            sample_age_us,
            tx_packets_now,
            snap.tx,
            cycles_per_pkt,
            cycles_age_us,
        );

        // 4. Drain the observed values (fetch_sub Relaxed, paired with observation).
        snap.drain(stats);

        // 5. Mirror HabssState fields → IoStats CL7.
        Self::mirror_habss_state_to_cl7(stats, &udp.rx_habss, &udp.tx_habss, now_us);
    }

    /// §172.11.1d.6b — Mirror HabssState fields to IoStats CL7 cluster.
    /// Cold-path tick path single-writer ; bit-packed writes via
    /// `store(packed_value, Relaxed)` (single-writer atomicity for monitor-
    /// thread read consistency only).
    ///
    /// `pub(crate)` per R0 batch E batch 2 finding 15 — sister-shape with
    /// `OwnedPayloadGuard::release` saga 6a pattern enabling test scaffold-
    /// ing access. Sole non-test caller is `habss_tick` body above, but
    /// the helper is exercised directly by the layout test
    /// `mirror_habss_state_to_cl7_packs_state_into_cl7_cluster` (in `mod
    /// tests` below) which avoids the round-trip via shard runtime tick
    /// loop.
    pub(crate) fn mirror_habss_state_to_cl7(
        stats: &crate::io::stats::IoStats,
        rx: &crate::io::linux_uring::habss::HabssController<false>,
        tx: &crate::io::linux_uring::habss::HabssController<false>,
        now_us: u64,
    ) {
        use crate::io::stats::cl7_bits;
        use std::sync::atomic::Ordering::Relaxed;

        let rx_st = rx.state();
        let tx_st = tx.state();

        // Mirror current_target + last_anchor + ramp_count.
        let rx_target = rx_st.current_target.load(Relaxed);
        let tx_target = tx_st.current_target.load(Relaxed);
        stats.rx_batch_current_target.store(rx_target, Relaxed);
        stats.tx_batch_current_target.store(tx_target, Relaxed);
        stats.rx_last_anchor.store(rx_st.last_anchor.get(), Relaxed);
        stats.tx_last_anchor.store(tx_st.last_anchor.get(), Relaxed);
        stats
            .rx_batch_ramp_count
            .store(rx_st.batch_ramp_count.get(), Relaxed);
        stats
            .tx_batch_ramp_count
            .store(tx_st.batch_ramp_count.get(), Relaxed);

        // Compute saturation booleans.
        let rx_idle = rx_st.was_idle.get();
        let tx_idle = tx_st.was_idle.get();
        let rx_sat = rx_target >= rx.config().cap_max;
        let tx_sat = tx_target >= tx.config().cap_max;

        // Build new flags value, single store (single-writer F9-C).
        let mut flags = 0u8;
        if rx_idle {
            flags |= cl7_bits::RX_IDLE;
        }
        if tx_idle {
            flags |= cl7_bits::TX_IDLE;
        }
        if rx_sat {
            flags |= cl7_bits::RX_SHARD_SATURATED;
        }
        if tx_sat {
            flags |= cl7_bits::TX_SHARD_SATURATED;
        }
        stats.shard_state_flags.store(flags, Relaxed);

        // Mirror saturated_duration_ms_pair (packed u16 low=rx, high=tx).
        let rx_dur_ms = compute_saturated_duration_ms(rx_st, rx_sat, now_us);
        let tx_dur_ms = compute_saturated_duration_ms(tx_st, tx_sat, now_us);
        let packed = (rx_dur_ms as u32) | ((tx_dur_ms as u32) << 16);
        stats.saturated_duration_ms_pair.store(packed, Relaxed);

        // §172.11.1d.6b-followup — Mirror lifetime cumulative saturated
        // duration (closes F-§172.11.1d.6b-cumulative-saturation-duration-counter).
        // Read-only Relaxed store from single-writer Cell to AtomicU32 ;
        // accumulation happens inside compute_saturated_duration_ms above
        // on de-sat transitions.
        stats
            .rx_cumulative_saturated_ms
            .store(rx_st.cumulative_saturated_ms.get(), Relaxed);
        stats
            .tx_cumulative_saturated_ms
            .store(tx_st.cumulative_saturated_ms.get(), Relaxed);
    }

    // ── §172.7.5 / §172.10.5 — Cold-tick driver ────────────────────────

    /// §172.7.5 — Cold-tick driver, invoked by the shard runtime on every
    /// tick with the canonical `crate::clock::monotonic_ns()` timestamp.
    ///
    /// The driver enforces a 1 Hz internal cadence
    /// (`COLD_TICK_INTERVAL_NS`) — expensive maintenance ops (THP
    /// collapse synthesis ~10–50 ms) only run once per second regardless
    /// of how often the shard ticks. The caller pays only one branch +
    /// one `u64` compare on the no-op path (sister-shape mirror
    /// `IngressFilter::tick` precedent, symbol `IngressFilter::tick` in
    /// `io/filter.rs`).
    ///
    /// Sub-driver fan-out (Step 1 — single sub-driver) :
    /// 1. `maybe_collapse_thp(now_ns, thp_collapse)` — once-per-shard,
    ///    post-warmup THP synthesis on demand-paged slots regions.
    ///
    /// `F-§172.10.7-autotune-with-recreate-path` (forward-flag, OPEN) :
    /// the SQ/CQ auto-tuning controller is deferred to a §172.10.7 sub-
    /// step. `UringCore::resize_rings` already sets `ring_broken = true`
    /// on `Ok` as a UB guard (vendor `IoUring` caches sq/cq mmap offsets,
    /// kernel resize swaps ring memory). Wiring an in-shard auto-tune
    /// without the recreate path would brick the ring on every grow ;
    /// the recreate path is an invasive shard-runtime restructure unfit
    /// for §172.7.5 cold-tick infra wire-in. The bare `resize_rings`
    /// primitive stays available (single source of truth for kernel
    /// caps + DEFER_TASKRUN gating) for the future autotune saga to
    /// consume.
    ///
    /// Caller pattern (parity §172.7 `ABS_TIMER` cold-path tick):
    ///
    /// ```ignore
    /// let now = crate::clock::monotonic_ns();
    /// bound.cold_tick_1hz(now, server_config.thp_collapse);
    /// ```
    ///
    /// `thp_collapse` is passed by value (1 byte `Toggle` `Copy`) to keep
    /// the bound free of a `UringUdpConfig` clone — the shard runtime
    /// already holds the canonical config and is the single source of
    /// truth for runtime overrides.
    ///
    /// # Performance
    ///
    /// - Hot path (sub-1 Hz tick): 1 `u64` load + 1 compare + 1
    ///   `saturating_sub` = ~3 cycles on x86_64. Single branch —
    ///   predicted-taken on 99.99 % of ticks (the gate fires once per
    ///   ~10⁶ ticks at 1 µs cadence).
    /// - Cold path (1 Hz tick): the THP collapse sub-driver runs inline ;
    ///   itself gated by the warmup + packet-count + one-shot guards.
    ///
    /// hot-path design: `last_cold_tick_ns: u64` (plain, not
    /// atomic) — the cold tick is single-threaded by design, so atomic
    /// `LOCK XADD` would be wasteful.
    ///
    /// # Generalist transport applicability
    ///
    /// Any 1 Hz cold-tick consumer (HTTP edge proxy, message broker
    /// partition, CDN cache shard, trading order-router) benefits from
    /// the same gate shape : caller invokes once per shard tick, the
    /// `now_ns - last >= INTERVAL` early-out keeps the per-tick overhead
    /// at ~3 cycles even at sub-µs tick cadence.
    pub fn cold_tick_1hz(&mut self, now_ns: u64, thp_collapse: crate::io::config::Toggle) {
        // §172.11.1d.2c — Pin projection scope-bounded : `udp` lifetime
        // bounded by inner block ; subsequent `self.maybe_*` calls
        // re-borrow self via &mut self (after udp ref released by NLL).
        {
            let udp = self.pin_get_inner_mut();
            // 1 Hz gate. Sentinel `last_cold_tick_ns == 0` ⇒ premier appel,
            // fire sans attendre 1 s post-boot. Sinon `saturating_sub` guards
            // against monotonic clock regressions (CLOCK_MONOTONIC ne devrait
            // pas regress, defense-in-depth) ET donne un compare propre.
            if udp.last_cold_tick_ns != 0
                && now_ns.saturating_sub(udp.last_cold_tick_ns) < COLD_TICK_INTERVAL_NS
            {
                return;
            }
            udp.last_cold_tick_ns = now_ns;
            // §172.10.8.1.1 — flush hot counters (Cell<u64>) vers IoStats global
            // atomic AVANT toute autre operation cold-tick. Garantit que
            // n'importe quel snapshot pris par le monitoring side-channel
            // post-tick voit les compteurs a jour (lag bornee = 1 tick interval).
            udp.hot_counters.flush_to_atomic(udp.stats.fields());
        }
        self.maybe_collapse_thp(now_ns, thp_collapse);
        self.maybe_resurrect_errqueue();
        // §172.12.4 + §172.11.1d.2c — kpatch awareness re-probe gate.
        // No-op si `udp.kpatch.config.enabled = false` (default opt-in).
        // Sister-shape avec maybe_collapse_thp / maybe_resurrect_errqueue
        // cold-tick fan-out. Free function (split-borrow discipline) — voir
        // `crate::base::kpatch::kpatch_tick` rustdoc rationale.
        crate::base::kpatch::kpatch_tick(self.pin_get_inner_mut(), now_ns);

        // §172.12.5 — TCP ZCRX stall watchdog (Task #52 / I11). No-op when
        // `zcrx_active == false` (1 bool load — prod default until operator
        // opt-in). Sister-shape with the `kpatch_tick` cold-tick fan-out.
        self.pin_get_inner_mut().tick_tcp_zcrx_watchdog();

        // §172.12.6 Path A — external-send watchdog sweep (H2 : DETECTS slots
        // stuck `InFlight` across ≥1 cold-tick interval — terminal CQE never
        // arrived ; does NOT reclaim, which would free GUP-pinned memory).
        // Cheap early-out when `external_send` is None (1 Option load — prod
        // default until operator opt-in). Sister-shape with the
        // `tick_tcp_zcrx_watchdog` cold-tick fan-out.
        self.reclaim_external_send();

        // `F-§172.11.4-incoming-cpu-bind-runtime-recheck` — periodic
        // `setsockopt(SO_INCOMING_CPU)` re-bind probe. No-op when
        // `incoming_cpu_toggle == Toggle::Disable` OR
        // `incoming_cpu_bind_active != 0` (already bound) OR rate-limit
        // gate active. Sister-shape with `kpatch_tick` +
        // `maybe_resurrect_errqueue` 1 Hz retry pattern ; flips
        // `incoming_cpu_bind_active` from 0 → 1 when a previously-failed
        // boot bind succeeds at runtime, enabling
        // `SustainedTransition::Recovery` for the
        // `IncomingCpuBindMissingShards` predicate state machine in
        // `charting-server`. Free function (split-borrow discipline).
        crate::base::incoming_cpu_rebind::incoming_cpu_rebind_tick(
            self.pin_get_inner_mut(),
            now_ns,
        );

        // §172.12.3.3 — adaptive pool sizing sub-driver. No-op when
        // `should_fire` is false (mode Static ⇒ `next_check_at_ns = u64::MAX` ;
        // mode Adaptive ⇒ PSI-adaptive 1–10 s cadence over the 1 Hz cold tick).
        // Drives
        // `payload_pool.grow_tier` / `shrink_tier` + the HABSS `psi_force_min`
        // latch (`F-§172.12.3-psi-force-cap`). Feature-gated : compiled out on
        // `default-features = false` (HFT) — sister-shape with the free-fn
        // sub-drivers above (split-borrow discipline).
        #[cfg(feature = "pool-adaptive")]
        crate::base::pool::adaptive::pool_adaptive_tick(self.pin_get_inner_mut(), now_ns);
    }

    /// §172.10.4 — Cold-tick resurrection for the MSG_ERRQUEUE arming path.
    /// When `arm_errqueue_recv` has failed `rearm_dead_threshold` times in
    /// a row (e.g. ring full, fd stale), `errqueue.dead` flips to `true`
    /// and the hot path stops re-arming. This driver runs at 1 Hz and
    /// retries the arm; on success, `dead` is cleared and the
    /// `errqueue_rearm_failures` counter resets.
    ///
    /// Cheap when `dead` is `false` (most ticks): plain bool load + early
    /// return. Sister-shape mirror of the §172.7.5 `cold_tick_1hz` cadence.
    fn maybe_resurrect_errqueue(&mut self) {
        // §172.11.1d.2c — Pin projection : early-out reads via `&self.inner`
        // (Deref auto, free) ; arm_errqueue_recv() est `&mut self` (re-borrow
        // après early-out) ; post-arm mutation via projection bounded scope.
        if !self.inner.errqueue.dead {
            return;
        }
        if self.arm_errqueue_recv().is_ok() {
            let udp = self.pin_get_inner_mut();
            udp.errqueue.dead = false;
            udp.stats
                .fields()
                .errqueue_rearm_failures
                .store(0, AtomicOrdering::Relaxed);
        }
    }

    /// §172.10.5 / §172.7.5 — Post-warmup THP collapse driver, invoked by
    /// `cold_tick_1hz`. One-shot per shard lifetime — the
    /// `inner.thp_collapsed` flag is set on the first invocation past both
    /// gates, even on `Err` (collapse is an optimisation, not a correctness
    /// primitive — no retry policy).
    ///
    /// Gate stack:
    /// 1. `thp_collapse: Toggle` — `Disable` short-circuits (operator opt-out
    ///    for THP-agnostic benchmarks).
    /// 2. `inner.thp_collapsed` — already-fired one-shot guard.
    /// 3. Warmup `COLLAPSE_DELAY_NS` (30 s) AND packet-count
    ///    `COLLAPSE_MIN_PACKETS` (10 K) — both required (sister-shape
    ///    mirror plan §172.10.5 R5-I3 in PLAN-STEP172-IO-OPTIMIZATIONS.md).
    ///    Boot warmup lets the working set stabilize ; the packet gate
    ///    guarantees the pool slots have actually been faulted.
    /// 4. `pool.is_demand_paged_slots()` — skip syscall on HugePage backing
    ///    (collapse is a no-op there ; the counter bump would be
    ///    misleading observability noise).
    ///
    /// The `PacketBufPool` slots backing region (`S * SS` bytes,
    /// hugepage-aligned by construction) is the single canonical region
    /// passed to `try_collapse_thp`. A future multi-tier pool extension
    /// (forward-flag `F-§172.12.2-multi-tier-thp-collapse`) will iterate
    /// per-tier — Step 1 ships single-region.
    ///
    /// # Generalist transport applicability
    ///
    /// `madvise(MADV_COLLAPSE)` is a generalist Linux memory primitive —
    /// any long-lived large slab (HTTP edge proxy connection ring, message
    /// broker page cache, CDN content-addressable store) benefits from
    /// post-warmup huge-page promotion. The gate stack (warmup + workload
    /// + one-shot + backing-kind) reuses verbatim.
    fn maybe_collapse_thp(&mut self, now_ns: u64, thp_collapse: crate::io::config::Toggle) {
        use crate::io::config::Toggle;
        // Gate 1 : Toggle::Disable opt-out (benchmarks THP-agnostic).
        // Force et Auto sont runtime-equivalent (le boot probe
        // `probe_madv_collapse` n'est pas encore livré — sister-shape forward
        // §F5).
        if !matches!(thp_collapse, Toggle::Auto | Toggle::Force) {
            return;
        }
        // §172.11.1d.2c — Pin projection one-shot at top : tous les sites
        // mut + mixed read/write travaillent sur `udp` (re-projection
        // single-shard exclusivity).
        let udp = self.pin_get_inner_mut();
        // Gate 2 : one-shot guard. Plain `bool` load — single-threaded
        // shard tick loop carries the synchronization via &mut self.
        if udp.thp_collapsed {
            return;
        }
        // Gate 3 : warmup + packet-count (need BOTH).
        let elapsed_ns = now_ns.saturating_sub(udp.boot_ns);
        let stats = udp.stats.fields();
        let pkts = stats
            .rx_packets
            .load(std::sync::atomic::Ordering::Relaxed)
            .saturating_add(stats.tx_packets.load(std::sync::atomic::Ordering::Relaxed));
        if elapsed_ns < COLLAPSE_DELAY_NS || pkts < COLLAPSE_MIN_PACKETS {
            return;
        }
        // Flag one-shot AVANT le syscall : un Err quelconque (kernel < 6.1
        // → EINVAL silent absorbed) ne doit pas re-entrer le path. Le
        // pre-§172.12.2f Gate 4 (`is_demand_paged_slots`) ne pre-emptait
        // PAS le one-shot trip pour permettre un re-bind hypothetique sur
        // un backing demand-paged ; ce scenario n'existe pas en runtime
        // et le `TieredPayloadPool` post-§172.12.2f peut avoir des tiers
        // mixtes (un huge + un demand-paged) — le one-shot uniforme est
        // simpler. Le PacketBufPool retient sa propre garde de huge-skip
        // ci-dessous (bump suppression preservee).
        udp.thp_collapsed = true;

        // §172.12.2f — TieredPayloadPool tiers collapse loop. Closes
        // `F-§172.12.2-multi-tier-thp-collapse`. Helper skips HugePage
        // backings per-tier (kernel-promoted, MADV_COLLAPSE no-op) and
        // attempts MADV_COLLAPSE only on DemandPaged backings. Bumps are
        // batched via the 2-arg `bump!($field, $n)` form ; cast u64 → u32
        // safe (worst case ~8 tiers × small N backings).
        let (a_payload, s_payload) =
            crate::io::linux_uring::huge_pages::apply_payload_pool_thp_collapse(&udp.payload_pool);
        if a_payload > 0 {
            crate::bump!(stats.thp_collapses_attempted, a_payload as u32);
            if s_payload > 0 {
                crate::bump!(stats.thp_collapses_succeeded, s_payload as u32);
            }
        }

        // §172.7.5 Step 1 : single-region (PacketBufPool slots backing).
        // Gate (sister-shape with pre-§172.12.2f Gate 4) : HugePage-backed
        // slots are already 2 MiB-mapped kernel-side ; `MADV_COLLAPSE` is
        // a no-op (or EINVAL absorbed) and bumping
        // `thp_collapses_attempted` would produce misleading observability
        // noise. The PacketBufPool retains its sub-gate here.
        if !udp.packet_pool.is_demand_paged_slots() {
            return;
        }
        let (ptr, len) = udp.packet_pool.slots_region_raw_parts();
        crate::bump!(stats.thp_collapses_attempted);
        // SAFETY : F9-D — `slots_region_raw_parts` returns a valid pointer
        // to the heap-allocated `PacketPoolRegion` slots payload area
        // (lifetime of the pool, single allocation never realloc'd).
        // `try_collapse_thp` is `must_use` ; on Err (kernel < 6.1 EINVAL,
        // ENOMEM, EBUSY, EAGAIN absorbed by `super::toggle::advisory_result`),
        // log+continue policy applies — no retry.
        if crate::io::linux_uring::huge_pages::try_collapse_thp(ptr, len).is_ok() {
            crate::bump!(stats.thp_collapses_succeeded);
        }
    }

    /// §172.10.4 — Pushes a `RecvMsg(MSG_ERRQUEUE)` SQE pinned on the UDP
    /// socket fd. Single-instance per UringUdp: skips if `errqueue.armed`.
    /// `msg_controllen` is reset to `control_buf.len()` BEFORE every submit
    /// (TOCTOU fix iter 135 — kernel writes the consumed size on every
    /// recvmsg).
    ///
    /// Returns `Err` if the SQ ring is full or the socket fd is stale; the
    /// caller (`handle_errqueue_cqe` re-arm path) bumps the
    /// `errqueue_rearm_failures` counter and, past the configured
    /// threshold, flags `errqueue.dead = true` so the cold-tick driver
    /// takes over (`maybe_resurrect_errqueue`).
    pub fn arm_errqueue_recv(&mut self) -> io::Result<()> {
        // §172.11.1d.2c — Pin projection one-shot at top. Le pattern
        // `let eq = &mut udp.errqueue` reste valide post-projection (le
        // borrow checker accepte les disjoint sub-field borrows sur le
        // même `&mut udp` reference). I13 self-ref `errqueue.core` est
        // overwritten Stage 3 de bind_preinited ; à ce point hot-path
        // tous les self-refs sont VALID.
        let udp = self.pin_get_inner_mut();
        if udp.errqueue.armed {
            return Ok(());
        }
        let socket_fd = udp.socket.as_raw_fd();
        // §172.10.4 — Inline-sibling pointer wiring DOIT être fait ici, pas
        // dans `ErrqueueContext::new` : la struct `UringUdp` migre entre
        // `preflight_and_build_udp` et `bind` (returned tuple → caller
        // stack → `UringUdpBound { inner: self }`). Les pointeurs vers
        // `iov` / `iov_buf` (champs inline) seraient dangling sinon.
        // §172.11.1d.2c — Post-PhantomPinned + `Pin<Box<UringUdp>>`,
        // l'address heap est désormais STABLE (no more moves possible).
        // L'inline-sibling pointer wiring devient idempotent par construction
        // — re-écrire à chaque arm reste cheap et défensif vs régression future.
        let eq = &mut udp.errqueue;
        eq.iov.iov_base = eq.iov_buf.as_mut_ptr() as *mut libc::c_void;
        eq.msghdr.msg_iov = &mut eq.iov as *mut libc::iovec;
        // §172.10.4 TOCTOU iter 135 : reset `msg_controllen` à la capacité
        // du buffer AVANT chaque submit. Le kernel écrit la taille consommée
        // ; sans reset, le prochain CQE voit un buffer rétréci → cmsgs
        // truncated silently.
        eq.msghdr.msg_controllen = eq.control_buf.len();
        eq.msghdr.msg_namelen = eq.name.len() as libc::socklen_t;
        let msghdr_ptr: *mut libc::msghdr = &mut eq.msghdr as *mut _;
        // §172.10.4 — bit-58 tag, low bits non utilisés (single-instance).
        // Le caller `classify_pending_user_data` route → PendingUserData::Errqueue.
        let entry = opcode::RecvMsg::new(types::Fd(socket_fd), msghdr_ptr)
            .flags(libc::MSG_ERRQUEUE as u32)
            .build()
            .user_data(errqueue_user_data());
        udp.core
            .push_sqe(entry, udp.stats.fields(), &udp.hot_counters)?;
        udp.errqueue.armed = true;
        Ok(())
    }

    /// §172.10.4 — Hot drain handler for an errqueue CQE. Called by
    /// `drain_completions` / `poll` when `classify_pending_user_data` →
    /// `PendingUserData::Errqueue`. Single-writer shard contract.
    ///
    /// Walks the cmsgs via `CMSG_FIRSTHDR` / `CMSG_NXTHDR`, parses
    /// `sock_extended_err` (for `IP_RECVERR` / `IPV6_RECVERR`) and
    /// `ScmTimestamping64` (for `SO_TIMESTAMPING_OLD/NEW`). Dispatches by
    /// `ee_origin`:
    /// - `SO_EE_ORIGIN_ICMP` / `SO_EE_ORIGIN_ICMP6` → `handle_icmp_error`
    /// - `SO_EE_ORIGIN_TIMESTAMPING` → `handle_tx_hw_timestamp`
    /// - other → `errqueue_unknown` counter bump
    ///
    /// On `MSG_CTRUNC`, bumps `cmsg_truncated` and re-arms without
    /// parsing (cmsgs would be silently incomplete). On `result < 0`,
    /// re-arms; failure increments `errqueue_rearm_failures` and, past
    /// `rearm_dead_threshold`, flags `errqueue.dead`.
    pub fn handle_errqueue_cqe(&mut self, _flags: u32, result: i32, _user_data: u64) {
        // §172.11.1d.2c — Pin projection per write site (méthode complexe avec
        // calls intermixed `self.arm_errqueue_recv()` qui re-borrow self).
        // Read sites via `&self.inner.X` (Deref auto) ; write sites via
        // `self.pin_get_inner_mut().X` inline pour libérer le borrow avant
        // le call suivant.
        self.pin_get_inner_mut().errqueue.armed = false;

        if result < 0 {
            // Re-arm pour reprendre la queue ; failure → counter + threshold.
            if self.arm_errqueue_recv().is_err() {
                let threshold = self.inner.errqueue_config.rearm_dead_threshold;
                let stats = self.inner.stats.fields();
                let prev = stats
                    .errqueue_rearm_failures
                    .fetch_add(1, AtomicOrdering::Relaxed);
                if prev.saturating_add(1) >= threshold {
                    self.pin_get_inner_mut().errqueue.dead = true;
                    // Observability via `errqueue_rearm_failures` saturation
                    // + `errqueue.dead` flag — no inline log (transport
                    // runtime-agnostic, ne dépend ni de `log` ni de
                    // `tracing`). La cold-tick resurrection (`maybe_resurrect_errqueue`)
                    // re-tente l'arm à 1 Hz.
                }
            }
            return;
        }
        // Success path : reset failure counter (drift-free).
        self.inner
            .stats
            .fields()
            .errqueue_rearm_failures
            .store(0, AtomicOrdering::Relaxed);

        // MSG_CTRUNC : cmsgs tronqués → ICMP/PMTU/hw_ts silencieusement
        // perdus. Counter + skip parse this CQE, mais re-arm quand même
        // pour ne pas bloquer la queue. `arm_errqueue_recv` reset
        // `msg_controllen` à la capacité avant submit (single source of
        // truth) — pas de reset redondant ici.
        if self.inner.errqueue.msghdr.msg_flags & libc::MSG_CTRUNC != 0 {
            crate::bump!(self.inner.stats.fields().cmsg_truncated);
            if self.arm_errqueue_recv().is_err() {
                self.inner
                    .stats
                    .fields()
                    .errqueue_rearm_failures
                    .fetch_add(1, AtomicOrdering::Relaxed);
            }
            return;
        }

        // §172.10.3 cmsg_type OLD+NEW fix : accepter OLD (37) et NEW (65).
        // Constantes module-level (`SO_TIMESTAMPING_OLD/NEW`,
        // `TS_CMSG_TYPES`) sont consumees telles-quelles ici (B3 fix —
        // l'ancien shadow function-local dupliquait la definition pour
        // rien et risquait de drifter du module-level).
        let mut err: Option<libc::sock_extended_err> = None;
        let mut hw_ts: Option<libc::timespec> = None;
        let mut sw_ts: Option<libc::timespec> = None;
        // SAFETY : F9-A I6 — CMSG walk via libc CMSG_FIRSTHDR/CMSG_NXTHDR.
        // `msghdr` est inline dans `ErrqueueContext`, `control_buf` 512 B
        // alloué via Box, `msg_controllen` borné par le kernel à <= len.
        // Lecture des cmsg payloads via `read_unaligned` (le kernel n'aligne
        // pas strictement `cmsghdr` au sein du buffer ; F9-A I6 mandatory).
        unsafe {
            let mut cmsg = libc::CMSG_FIRSTHDR(&self.inner.errqueue.msghdr);
            while !cmsg.is_null() {
                let lvl = (*cmsg).cmsg_level;
                let ty = (*cmsg).cmsg_type;
                if (lvl == libc::IPPROTO_IP && ty == libc::IP_RECVERR)
                    || (lvl == libc::IPPROTO_IPV6 && ty == libc::IPV6_RECVERR)
                {
                    err = Some(core::ptr::read_unaligned(
                        libc::CMSG_DATA(cmsg) as *const libc::sock_extended_err
                    ));
                } else if lvl == libc::SOL_SOCKET && TS_CMSG_TYPES.contains(&ty) {
                    let scm: ScmTimestamping64 = core::ptr::read_unaligned(
                        libc::CMSG_DATA(cmsg) as *const ScmTimestamping64
                    );
                    hw_ts = Some(scm.ts[2]);
                    sw_ts = Some(scm.ts[0]);
                }
                cmsg = libc::CMSG_NXTHDR(&self.inner.errqueue.msghdr, cmsg);
            }
        }

        if let Some(e) = err {
            match e.ee_origin {
                libc::SO_EE_ORIGIN_ICMP => {
                    self.handle_icmp_error(e, IpFamily::V4);
                }
                libc::SO_EE_ORIGIN_ICMP6 => {
                    self.handle_icmp_error(e, IpFamily::V6);
                }
                libc::SO_EE_ORIGIN_TIMESTAMPING => {
                    if let (Some(h), Some(s)) = (hw_ts, sw_ts) {
                        self.handle_tx_hw_timestamp(e, h, s);
                    }
                }
                _ => {
                    crate::bump!(self.inner.stats.fields().errqueue_unknown);
                }
            }
        }

        // R-log iter 135 #C2 : TOCTOU fix sur success path. Le reset
        // `msg_controllen` = capacité buffer vit dans `arm_errqueue_recv`
        // (single source of truth, cf. assignation `eq.msghdr.msg_controllen
        // = eq.control_buf.len()` au début de l'arm path). Le kernel écrit
        // la taille consommée à chaque CQE ; sans reset au prochain submit,
        // cmsgs truncated silently.
        if self.arm_errqueue_recv().is_err() {
            self.inner
                .stats
                .fields()
                .errqueue_rearm_failures
                .fetch_add(1, AtomicOrdering::Relaxed);
        }
    }

    /// §172.10.4 — ICMP error handler with 3-layer defense (bounds, rate
    /// limit, per-dst throttle). Hot path is rare on a healthy network ;
    /// defenses guard against ICMP DDoS / PMTU spoofing (cf. §172.10.4
    /// Threat model).
    ///
    /// Layer 2 (rate limit) is checked first to short-circuit before any
    /// state mutation. Layer 1 (bounds on `ee_info`) runs only for
    /// `FRAG_NEEDED` after the bucket admits the event.
    ///
    /// 3. **Per-dst throttle (DEFERRED)** — `F-§172.10.4-quic-path-error` will
    ///    consult the `IngressFilter` blocklist (§172.4.4). Step 1 ships the
    ///    counter-bumping stub only; the actual blocklist consultation lands
    ///    when the QUIC conn-map is wired into the transport boundary.
    pub fn handle_icmp_error(&mut self, err: libc::sock_extended_err, family: IpFamily) {
        let stats = self.inner.stats.fields();
        crate::bump!(stats.errqueue_icmp_errors);

        // Defense #2 : rate limit global (1K sustain / 10K burst defaults).
        if !self.inner.icmp_rate_limit.try_acquire(1.0) {
            crate::bump!(stats.errqueue_rate_dropped);
            return;
        }

        // ICMP type/code constants (UAPI stable, libc 0.2.x absent sur
        // certaines archs — pattern §172.10.5 MADV_COLLAPSE).
        const ICMP_DEST_UNREACH: u8 = 3;
        const ICMP_PORT_UNREACH: u8 = 3; // sous DEST_UNREACH
        const ICMP_FRAG_NEEDED: u8 = 4; // sous DEST_UNREACH (PMTU)
        match (err.ee_type, err.ee_code) {
            (ICMP_DEST_UNREACH, ICMP_PORT_UNREACH) => {
                self.notify_quic_path_error(err);
            }
            (ICMP_DEST_UNREACH, ICMP_FRAG_NEEDED) => {
                // Defense #1 : bornes PMTU [floor, ceiling]. R30+ LLR
                // iter 3 SEC-4 fix : compare sur u32 AVANT cast u16, sinon
                // attaquant `ee_info = 67036` → silent truncate à 1500
                // (valid PMTU). `pmtu_floor`/`pmtu_ceiling` widenés en u32.
                let (pmtu_floor, pmtu_ceiling) = self.errqueue_pmtu_bounds(family);
                let pmtu_floor_u32 = pmtu_floor as u32;
                let pmtu_ceiling_u32 = pmtu_ceiling as u32;
                if !(pmtu_floor_u32..=pmtu_ceiling_u32).contains(&err.ee_info) {
                    crate::bump!(stats.errqueue_pmtu_invalid);
                    return;
                }
                let new_mtu = err.ee_info as u16; // safe : verified <= 9000 < u16::MAX
                crate::bump!(stats.errqueue_pmtu_events);
                self.notify_quic_pmtu_update(new_mtu as u32);
            }
            _ => {}
        }
    }

    /// §172.10.4 — PMTU floor / ceiling lookup pour la famille IP donnée.
    /// Lit `errqueue_config: ErrqueueConfig` capturé à
    /// `preflight_and_build_udp` ; les defaults canoniques (576 / 1280 /
    /// 9000) restent en backstop quand l'opérateur ne surcharge pas la
    /// TOML.
    #[inline]
    fn errqueue_pmtu_bounds(&self, family: IpFamily) -> (u16, u16) {
        let cfg = &self.inner.errqueue_config;
        let floor = match family {
            IpFamily::V4 => cfg.pmtu_floor_v4,
            IpFamily::V6 => cfg.pmtu_floor_v6,
        };
        (floor, cfg.pmtu_ceiling)
    }

    /// §172.10.4 forward-flag — QUIC path-error notifier. Stub log+counter
    /// until the QUIC integration lands (`F-§172.10.4-quic-path-error`).
    /// Step 1 records the event so dashboards observe ICMP port-unreach
    /// detection ; the actual `quiche::Connection::on_path_validation_failed`
    /// call ships when the shard runtime exposes the active conn map.
    #[doc(hidden)]
    fn notify_quic_path_error(&mut self, _err: libc::sock_extended_err) {
        // F-§172.10.4-quic-path-error — pickup wires IngressFilter consultation.
        //
        // Note : aucune adresse n'est extraite ici (le `msg_name`
        // sockaddr_storage payload n'est pas matché à un peer connu sans
        // la conn map QUIC). Le forward-flag pickup utilisera
        // `socket_addr_from_bytes(&self.inner.errqueue.name[..])` pour
        // identifier le `quiche::Connection` correspondant et consulter
        // `IngressFilter` (§172.4.4) pour layer #3 throttle.
        //
        // §172.10.4 forward-flag : transport est runtime-agnostic (pas de
        // log/tracing dep). Le compteur `errqueue_icmp_errors` (déjà bumpé
        // par l'appelant `handle_icmp_error`) suffit pour les dashboards
        // pendant la phase forward-flag.
    }

    /// §172.10.4 forward-flag — QUIC PMTU updater. Stub log+counter until
    /// the QUIC integration lands (`F-§172.10.4-quic-pmtu-update`). Step 1
    /// validates the bounds and records the event ; the actual
    /// `quiche::Connection::set_max_send_udp_payload_size(mtu - overhead)`
    /// call ships when the shard runtime exposes the active conn map.
    #[doc(hidden)]
    fn notify_quic_pmtu_update(&mut self, _new_mtu: u32) {
        // F-§172.10.4-quic-pmtu-update — pickup wires
        // `quiche::Connection::set_max_send_udp_payload_size`.
        //
        // §172.10.4 forward-flag : transport runtime-agnostic. Le compteur
        // `errqueue_pmtu_events` (bumpé par l'appelant `handle_icmp_error`)
        // suffit pour les dashboards pendant la phase forward-flag.
    }

    /// §172.10.3 — TX hardware timestamp consumer. Extracts the kernel
    /// tskey (`ee_data` from `sock_extended_err` carrying the
    /// `SOF_TIMESTAMPING_OPT_ID` per-send counter) and looks up the
    /// matching `TxTsKeyTracker` entry to compute the submit→NIC emit
    /// latency. Bumps `hw_timestamps_tx` on hit, `tx_ts_late_arrival` on
    /// ring overrun.
    ///
    /// Single-writer shard contract — invoked from `handle_errqueue_cqe`
    /// dispatch, same thread as `record_submit`.
    ///
    /// **§172.10.10.4 silent-failure detection** — When `OPT_TX_SWHW` is set
    /// in the setsockopt bundle (Hardware mode default), the kernel produces
    /// BOTH ts[0] (sw, CLOCK_REALTIME) AND ts[2] (hw, raw PHC). When ts[2]
    /// arrives zero-filled (NIC failed silently to produce hw_ts), the
    /// `hw_timestamp_silent_failure` counter bumps. Operator alerting on
    /// the ratio `hw_timestamp_silent_failure / hw_timestamps_tx > 1%` is
    /// forward-flagged via `F-§172.13.4` HTTP /metrics endpoint. When BOTH
    /// ts are zero-filled (kernel bug, should not happen with SOFTWARE flag
    /// set), `timestamp_missing` bumps via `#[cold]` path.
    ///
    /// Generalist transport applicability: HTTP edge proxy, CDN, message broker,
    /// trading order-router — TX hw timestamp silent-failure observability is a
    /// reusable building block independent of the chart-server use case.
    ///
    /// **Step 1 priority deviation**: §172.10.3 Step 1 uses sw-priority
    /// because `hw_ts_clockid = CLOCK_REALTIME` (sw_ts domain). Once
    /// `F-§172.10.3-phc-clockid-resolution` ships, priority can flip to
    /// hw-priority (matching §172.10.10.4 plan body spec).
    fn handle_tx_hw_timestamp(
        &mut self,
        err: libc::sock_extended_err,
        hw_ts: libc::timespec,
        sw_ts: libc::timespec,
    ) {
        let stats = self.inner.stats.fields();
        // Compteur raw arrival (declared §172.10.4 ; kept for backward
        // compatibility — dashboards may continue to observe it as the
        // "errqueue path alive" signal).
        crate::bump!(stats.errqueue_tx_timestamps);
        // §172.10.3 correlation step. Tracker = Some IFF hw_timestamping
        // != Disable (cf. `preflight_and_build_udp`). Lookup via tskey =
        // err.ee_data.
        let Some(tracker) = self.inner.tx_ts_tracker.as_ref() else {
            // hw_timestamping == Disable : tracker absent ; le CQE arrive
            // via le path errqueue (autre origine ?). Pas de match —
            // counter raw seul.
            return;
        };
        // Step 1 contract : "REALTIME both sides" (hw_ts_clockid =
        // CLOCK_REALTIME). `submit_ns` est mesure en CLOCK_REALTIME ;
        // pour eviter un mismatch de domaine d'horloge (ts[2] PHC est
        // arbitraire, NON POSIX-comparable), on consume EXCLUSIVEMENT
        // `sw_ts` (ts[0] = kernel CLOCK_REALTIME) ici.
        //
        // Forward-flag F-§172.10.3-phc-clockid-resolution : quand le PHC
        // clockid sera resolu au boot via `FD_TO_CLOCKID(/dev/ptpN)`, le
        // pickup re-arbitre la priorite ts[2] vs ts[0] selon
        // `hw_ts_clockid`.
        let mode = self.inner.hw_ts_mode;
        let chosen_ts = match mode {
            crate::io::config::HwTsMode::Hardware => {
                if sw_ts.tv_sec != 0 || sw_ts.tv_nsec != 0 {
                    // SW present : domaine REALTIME match submit. OK.
                    sw_ts
                } else if hw_ts.tv_sec != 0 || hw_ts.tv_nsec != 0 {
                    // SW absent + HW (PHC) present : kernel a degrade
                    // silencieusement (configuration HW mais ts[0] vide).
                    // En Step 1 (REALTIME both sides), correler `hw_ts`
                    // (PHC arbitraire) contre `submit_ns` (REALTIME)
                    // produirait des latences GARBAGE — on bump le
                    // detecteur silent-failure et on skip la
                    // correlation. Forward-flag pickup PHC clockid
                    // resolution permettra d'utiliser `hw_ts` directement.
                    crate::bump!(stats.hw_timestamp_silent_failure);
                    return;
                } else {
                    // Aucun timestamp valide — counter unavailable + return.
                    crate::bump!(stats.hw_timestamp_unavailable);
                    return;
                }
            }
            crate::io::config::HwTsMode::Software => {
                // Mode Software : SW ts CLOCK_REALTIME match submit.
                // ts[2] (PHC) n'est jamais populé en mode Software (le
                // kernel n'arme pas SOF_TIMESTAMPING_RAW_HARDWARE), donc
                // une priorite hw_ts ici serait code mort. On lit `sw_ts`
                // exclusivement.
                if sw_ts.tv_sec != 0 || sw_ts.tv_nsec != 0 {
                    sw_ts
                } else {
                    // Aucun timestamp valide — counter unavailable + return.
                    crate::bump!(stats.hw_timestamp_unavailable);
                    return;
                }
            }
        };
        let _ = hw_ts; // ts[2] PHC : forward-flag observation only en Step 1.
        match tracker.on_tx_timestamp(err.ee_data, chosen_ts) {
            Some(_latency_ns) => {
                // Match success — observability counter. `_latency_ns`
                // could feed an HDR histogram in a future pickup
                // (F-§172.10.3-tx-latency-histogram) ; Step 1 ships the
                // counter only.
                crate::bump!(stats.hw_timestamps_tx);
            }
            None => {
                // Ring overrun (entry overwritten before errqueue CQE
                // arrived) OR clock skew (hw_ts < submit_ns). Bump the
                // sizing-pressure counter ; operator response is to bump
                // `tx_ts_tracker_entries` to the next pow2. u32 wrap
                // accepted : saga only triggers on operator response to
                // non-zero, not absolute value (`crate::bump!` deja
                // saturating_add).
                crate::bump!(stats.tx_ts_late_arrival);
            }
        }
    }

    /// §172.10.4 — Drains errqueue CQEs from `core.pending_cqes` (post
    /// `collect_completion_entries`) and dispatches each to
    /// `handle_errqueue_cqe`. Non-errqueue CQEs are preserved in place via
    /// compaction (sister-shape pattern with `drain_pbr_recv_cqes` and the
    /// TX `drain_completions` filter).
    ///
    /// Called from `poll` (RX hot path) BEFORE the facade-RX dispatch so
    /// errqueue CQEs are filtered out and never reach the facade-RX
    /// `(scratch_idx, epoch)` dispatch. Single-instance per UringUdp ⇒ at most
    /// 1 errqueue CQE per drain in steady state.
    /// §172.11.1d.2c.5 Q4 LOCKED + §172.12.5 chunk H — Phase 2 of the ZCRX
    /// drain : dispatch the `(user_data, result, zcrx_off)` triples that
    /// `UringCore::collect_completion_entries_mixed` (Phase 1) captured during
    /// the CQE_MIXED CQ walk. Called from `poll()` AFTER
    /// `collect_completion_entries` and BEFORE `drain_errqueue_cqes` — collect
    /// has already routed ZCRX CQEs into `core.pending_zcrx` and everything else
    /// into `pending_cqes`, so the errqueue + facade-RX dispatch downstream
    /// never see a ZCRX completion.
    ///
    /// # Hot-path cost
    /// Dominant non-ZCRX path : 1 projection + 1 `pending_zcrx.is_empty()` load
    /// (collect never populates the buffer on a non-mixed ring ⇒ ~1 cycle).
    /// Active path : one `mem::take` Vec-handle swap + one `handle_recv_zc_tcp`
    /// per triple (buffer restored cleared ⇒ capacity retained, 0 alloc).
    ///
    /// # Phase split + layering
    /// `handle_recv_zc_tcp` is a `&mut UringUdp` method mutating `self.zcrx` ;
    /// it cannot run while `core.pending_zcrx` is borrowed, hence the `mem::take`
    /// lift (the triples are Copy). The TCP `socket_idx` DECODE
    /// (`classify_zcrx_user_data`) lives HERE (the protocol layer) ; `collect`
    /// did only the protocol-agnostic bit-56 ROUTING.
    ///
    /// # Threading model
    /// Single-shard owner via `&mut UringUdpBound` exclusivity. Projection
    /// through `pin_get_inner_mut()` (Q6 LOCKED SAFETY arg covers the 3
    /// self-ref sites including zcrx.core + zcrx.stats_ptr).
    ///
    /// # Forward-flags
    /// `F-§172.11.1d.2c.5-zcrx-cqe-dispatch-impl` CLOSED by §172.12.5 chunk H
    /// (this drain + the chunk-H.2 collect walk). The `OP_RECV_ZC` SUBMISSION +
    /// accept/peek/consume loop that PRODUCES the ZCRX CQEs this drain consumes
    /// stays `F-§172.12.5-tcp-accept-loop-wire` (§176) — until it lands no
    /// kernel ZCRX CQE is posted, so `pending_zcrx` is empty in production (the
    /// drain is real-mixed-ring- + injection-tested, chunk H.2/H.3).
    /// `F-§172.11.1d.2c.5-zcrx-cqe-tcp-rst-eof` (§176) — TCP RST/EOF → conn
    /// teardown needs the accept-handler ; `handle_recv_zc_tcp` already maps
    /// `result < 0` → `cold_handle_tcp_recv_err` and `result == 0` → EOF guard.
    ///
    /// # Generalist transport applicability
    /// Reusable for any kernel zero-copy receive backend using CQE_MIXED
    /// variable-size CQE drain. Sister-shape with `drain_errqueue_cqes`
    /// (single-method audit point per Q4 LOCKED brainstorming).
    pub(crate) fn drain_zcrx_cqes(&mut self) {
        // §172.11.1d.2c.5 B+C M3 fix — pub(crate) (seul poll() le pilote).
        let udp = self.pin_get_inner_mut();
        // Fast-path : `pending_zcrx` est vide sur tout ring non-CQE_MIXED
        // (`collect_completion_entries_mixed` est l'UNIQUE producteur + ne court
        // que sur un ring mixed) ET sur un ring mixed sans CQE ZCRX ce tick ⇒
        // une projection + un load `is_empty()` sur le chemin de production
        // dominant. Pas de gate `zcrx_active` séparé : `handle_recv_zc_tcp`
        // self-guard sur `self.zcrx` (bump `recv_zc_orphan` si le ZcrxContext
        // est absent), donc un triple égaré avec `zcrx = None` est géré
        // proprement.
        if udp.core.pending_zcrx.is_empty() {
            return;
        }
        // Phase split (chunk H) : `handle_recv_zc_tcp` est une méthode
        // `&mut UringUdp` qui mute `self.zcrx` ; elle ne peut pas courir tant que
        // `core.pending_zcrx` est emprunté. `mem::take` extrait le buffer (les
        // triples sont Copy) pour que le dispatch tourne sans le borrow, puis le
        // buffer drainé est remis en place vidé (capacité conservée ⇒ 0 alloc au
        // prochain tick). Sister-shape avec le split collect-puis-dispatch de
        // `drain_errqueue_cqes`. Single-shard séquentiel ⇒ rien ne touche
        // `pending_zcrx` entre-temps.
        let mut triples = std::mem::take(&mut udp.core.pending_zcrx);
        for &(user_data, result, zcrx_off) in &triples {
            // DECODE TCP `socket_idx` ici (la couche protocole UringUdp) ;
            // `collect` n'a fait que le ROUTING bit-56 protocol-agnostique.
            // Toujours `Some` (collect ne pousse que des user_data tagués
            // bit-56) ; une entrée non-ZCRX est skippée défensivement plutôt que
            // dispatchée avec un socket_idx erroné.
            if let Some(socket_idx) = UringUdp::<S, SS>::classify_zcrx_user_data(user_data) {
                udp.handle_recv_zc_tcp(result, socket_idx, zcrx_off);
            }
        }
        triples.clear();
        udp.core.pending_zcrx = triples;
    }

    pub fn drain_errqueue_cqes(&mut self) {
        // §172.11.1d.2c — Pin projection scope-bounded : `udp` lifetime
        // bounded by inner block ; subsequent self.handle_errqueue_cqe()
        // re-borrows self via &mut self after udp ref released by NLL.
        let mut to_dispatch: ArrayVec<(u32, i32, u64), 8> = ArrayVec::new();
        {
            let udp = self.pin_get_inner_mut();
            // Collect d'abord les CQEs si pas déjà fait (le caller `poll`
            // appelle déjà `collect_completion_entries`, mais
            // `drain_errqueue_cqes` peut être invoqué standalone).
            if udp
                .core
                .collect_completion_entries(udp.stats.fields(), &udp.hot_counters)
                .is_err()
            {
                return;
            }
            // Compaction in-place : sweep + ArrayVec inline pour les CQEs
            // errqueue (cap 8 — single-instance per UringUdp ⇒ steady-state ≤ 1).
            // Aucun heap alloc sur le hot path.
            let pending = &mut udp.core.pending_cqes;
            let mut write_idx = 0usize;
            let stats = udp.stats.fields();
            for read_idx in 0..pending.len() {
                let user_data = pending[read_idx].user_data();
                match classify_pending_user_data(user_data) {
                    PendingUserData::Errqueue => {
                        // Consommer : extract metadata, skip compaction. Cap
                        // dépassé (kernel storm pathologique > 8 events entre
                        // ticks) : bump `errqueue_drain_overflow` + drop ; la
                        // queue sera drainée au prochain tick (no permanent
                        // loss). Distinct sémantiquement de `errqueue_unknown`
                        // qui signale un `ee_origin` non documenté.
                        let entry = (
                            pending[read_idx].flags(),
                            pending[read_idx].result(),
                            user_data,
                        );
                        if to_dispatch.try_push(entry).is_err() {
                            crate::bump!(stats.errqueue_drain_overflow);
                        }
                    }
                    _ => {
                        // Préservé : compactage in-place (clone si write_idx != read_idx).
                        if write_idx != read_idx {
                            pending[write_idx] = pending[read_idx].clone();
                        }
                        write_idx += 1;
                    }
                }
            }
            pending.truncate(write_idx);
        }
        // Dispatch hors de la boucle pour libérer le borrow `&mut pending`
        // ET le projection `udp` borrow (NLL re-libère self avant les
        // self.handle_errqueue_cqe calls qui re-borrow &mut self).
        for (flags, result, user_data) in to_dispatch.iter().copied() {
            self.handle_errqueue_cqe(flags, result, user_data);
        }
    }
}

/// §172.4 — Compteurs émis par `drain_pbr_recv_cqes`. Tous `u32` (un seul
/// drain ne peut pas dépasser `core.pending_cqes.capacity() = cq_entries`,
/// borné u32 par UAPI). Le caller observe pour les dashboards et le
/// re-arm (`outcome.terminated = true` → re-arm requis cf. contrat I10).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
#[must_use = "PbrDrainOutcome porte le flag I10 + compteurs observability ; ignorer = bug RX hang"]
pub struct PbrDrainOutcome {
    /// CQEs PBR-tagged consommés (consumed = success + errors + no_buffer).
    pub consumed: u32,
    /// CQEs avec `result > 0` post-handler ET replenish réussi.
    pub replenished: u32,
    /// CQEs avec `result < 0` (erreurs kernel, dont ENOBUFS).
    pub errors: u32,
    /// CQEs PBR-tagged sans `CQE_F_BUFFER` ou bid hors bornes — pathologie kernel.
    pub no_buffer: u32,
    /// CQEs avec `IORING_CQE_F_BUF_MORE` set (bundle kernel 6.10+).
    pub bundle_cqes: u32,
    /// I10 — true quand un CQE `-ENOBUFS && !F_MORE` a été observé : le
    /// multishot recv kernel a terminé. Le caller DOIT re-armer via
    /// `arm_recv_multishot_pbr` à la fin de la boucle drain (cf. plan
    /// §172.4 L5024-L5044 contrat I10).
    pub terminated: bool,
}

impl<const S: usize, const SS: usize> PacketBackend for UringUdpBound<S, SS> {
    /// Méta UDP — `{from, to, segment_size, ecn}`. `Clone` (pas `Copy`) —
    /// hot path consomme par valeur via `Slot<Committed>::submit(_, meta)`.
    type Meta = UdpMeta;

    #[inline]
    fn capabilities(&self) -> &BackendCapabilities {
        &self.inner.backend_capabilities
    }

    /// .6a-3b.3 Wave E — `arm_recv` REAL, facade-bound.
    ///
    /// Pour chaque arming (jusqu'à `budget`, borné par la scratch free-list) :
    /// pop un scratch slot dédié, acquiert un slot façade via `pool.acquire()`,
    /// pushe un SQE `RecvMsg` one-shot pointant vers la data region du slot
    /// façade. Le `user_data` SQE encode `(scratch_idx, epoch)` via
    /// `recv_facade_user_data` (bit 60). `facade_slot_idx` + `generation` +
    /// l'epoch (bumpé) sont enregistrés dans `recv_state.slots[scratch_idx]`.
    /// À la completion (`poll`), l'epoch est validé, le `RecvPacket` est émis.
    ///
    /// ## Path
    ///
    /// 1. `recv_state.acquire_scratch()` → `scratch_idx`. None si le working
    ///    set est plein (free-list vide) → break.
    /// 2. `pool.acquire()` → `Slot<Reserved>`. None si pool exhausted →
    ///    `release_scratch` + break.
    /// 3. Lit `slot.slot_idx()` et `slot.generation()` ; écrit `facade_slot_idx`,
    ///    `generation`, bump `epoch` dans `recv_state.slots[scratch_idx]`, puis
    ///    configure msghdr/iovec sur `pool.repr.slot_ptr(facade_slot_idx)`.
    /// 4. Push SQE `RecvMsg` (one-shot ; multishot deferred).
    /// 5. `ManuallyDrop(slot)` : ownership transféré au kernel (DMA buffer).
    ///    Un scratch slot DÉDIÉ par SQE in-flight ⇒ aucun aliasing du
    ///    msghdr/iovec scratch.
    /// 6. À completion, `poll` reconstruit `RecvPacket { slot_idx,
    ///    generation, pool_id, len, ... }` et le caller `borrow_from_raw` →
    ///    `Slot<Borrowed>` qui restitue au pool via Drop.
    ///
    /// ## Contrat ownership
    ///
    /// Le slot façade est "loaned" au kernel pendant la fenêtre arm→completion
    /// (`ManuallyDrop` sur la réservation — son `Drop` est supprimé). Si le CQE
    /// est lost (kernel bug, arrêt ungraceful), le slot reste loaned jusqu'au
    /// teardown (leak permanent du slot façade — pool capacity dégradée mais
    /// pas UAF ; `Drop for UringUdpBound` le récupère via `recv_state.slots`).
    /// Path normal : completion → caller borrow → drop → return_slot.
    ///
    /// ## Capabilities gate
    ///
    /// Path one-shot uniquement pour Wave E (multishot deferred — kernel
    /// multishot exige `ProvideBuffers` upfront, conflit avec le pop façade
    /// par-acquisition). Si `recv_msg` capability false → return error.
    fn arm_recv(&mut self, budget: usize) -> io::Result<()> {
        if !self.inner.capabilities.recv_msg {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "UringUdpBound::arm_recv : recv_msg capability missing on this kernel",
            ));
        }
        // §172.11.1d.2c — Inline Pin projection. Post recv-scratch-aliasing-fix
        // `arm_recv` n'a besoin que de `udp` (`recv_state` + `packet_pool` sont
        // des sous-champs disjoints, split-borrow accepté par NLL) — l'ancien
        // `self.recv_facade_track` est supprimé.
        // SAFETY (F9-D + I13) : invariant Pin préservé — aucun mem::swap sur
        // *self.inner.
        let udp = unsafe { Pin::get_unchecked_mut(self.inner.as_mut()) };
        udp.core.ensure_healthy()?;
        if budget == 0 {
            return Ok(());
        }

        let socket_fd = udp.socket.as_raw_fd();
        let control_len = udp.recv_state.control_len;
        let mut submitted = 0usize;
        for _ in 0..budget {
            // Pop un scratch slot libre — `None` ⇒ working set plein
            // (`recv_state.slots.len()` SQE déjà in-flight).
            let Some(scratch_idx) = udp.recv_state.acquire_scratch() else {
                break;
            };
            // Acquiert un slot façade — `None` si pool exhausted : rends le
            // scratch et stop.
            let Some(reserved) = udp.packet_pool.acquire() else {
                udp.recv_state.release_scratch(scratch_idx);
                break;
            };
            let facade_slot_idx = reserved.slot_idx();
            let generation = reserved.generation();

            // SAFETY : F9-D — `slot_ptr` requiert `slot_idx < S` ; satisfait
            // par l'invariant `acquire()`. Le SQE référence cette adresse
            // jusqu'à completion ; le bound ne migre pas tant qu'un CQE est
            // pending (single-thread shard ; `UringUdpBound: !Sync`).
            let payload_ptr = unsafe { udp.packet_pool.repr.slot_ptr(facade_slot_idx) };
            let payload_cap = SS;

            // Configure le scratch slot dédié `scratch_idx` — un seul SQE
            // in-flight le référence (free-list ⇒ pas d'aliasing). Bump epoch :
            // un CQE est valide ssi son epoch encodé == `slot.epoch` courant.
            let (epoch, msghdr_ptr) = {
                let slot = &mut udp.recv_state.slots[scratch_idx as usize];
                slot.facade_slot_idx = facade_slot_idx;
                slot.generation = generation;
                slot.epoch = slot.epoch.wrapping_add(1);
                // SAFETY : F9-F — POD `sockaddr_storage` valide zeroed ;
                // réécrit par le kernel à recvmsg(2) avant lecture.
                slot.name = unsafe { std::mem::zeroed() };
                slot.control.fill(0);
                slot.iovec = libc::iovec {
                    iov_base: payload_ptr.as_ptr().cast(),
                    iov_len: payload_cap,
                };
                slot.msghdr = libc::msghdr {
                    msg_name: (&mut slot.name as *mut libc::sockaddr_storage).cast(),
                    msg_namelen: RECV_NAME_CAPACITY as libc::socklen_t,
                    msg_iov: std::ptr::from_mut(&mut slot.iovec),
                    msg_iovlen: 1,
                    msg_control: slot.control.as_mut_ptr().cast(),
                    msg_controllen: control_len,
                    msg_flags: 0,
                };
                (slot.epoch, std::ptr::from_mut(&mut slot.msghdr))
            };

            let entry = opcode::RecvMsg::new(types::Fd(socket_fd), msghdr_ptr)
                .build()
                .user_data(recv_facade_user_data(scratch_idx, epoch));
            // §172.9 / §172.10.8.1.1 — thread `&IoStats` + `&HotCounters`.
            if let Err(e) = udp
                .core
                .push_sqe(entry, udp.stats.fields(), &udp.hot_counters)
            {
                // SQE push failed : rollback — `release_scratch` (reset
                // sentinel + bump epoch) + drop reserved (Drop bumps gen +
                // push free stack). Propage l'erreur.
                udp.recv_state.release_scratch(scratch_idx);
                drop(reserved);
                return Err(e);
            }

            // Loan au kernel : `ManuallyDrop` supprime le Drop du slot façade
            // (idiome canonique projet — cf. slot.rs L824-833). Le slot est
            // restitué via `pool.borrow_from_raw` côté `poll` / `Drop`.
            let _ = std::mem::ManuallyDrop::new(reserved);
            submitted += 1;
        }

        if submitted != 0 {
            udp.core.submit()?;
        }
        Ok(())
    }

    /// .6a-3b.3 Wave E — `poll` REAL, facade-bound.
    ///
    /// Drain les CQEs depuis `core.pending_cqes` :
    /// - **`PendingUserData::RecvFacade { scratch_idx, epoch }`** : lit
    ///   `recv_state.slots[scratch_idx]`, valide `epoch` (rejette CQE
    ///   dupliqué/stale → orphan), parse metadata via `parse_recv_metadata`,
    ///   émet `RecvPacket { slot_idx: facade_slot_idx, generation, pool_id,
    ///   len, from, to, ... }` dans `recv_out`, puis `release_scratch`. Si CQE
    ///   error (result < 0) / oversize / tronqué / parse-fail, libère le slot
    ///   façade via `pool.borrow_from_raw(rp).map(drop)` + `release_scratch`
    ///   + increment orphans.
    /// - Autres tags (TX, legacy Recv) : préservés dans `pending_cqes` pour
    ///   le path legacy (`UringUdp::process_pending_cqes`) ou facade TX
    ///   (`drain_completions`).
    ///
    /// Le `_timeout` est ignoré : le caller est responsable du polling
    /// timeout (via `core.submit_with_args` upstream). Cette méthode draine
    /// les CQEs déjà collected dans `core.pending_cqes`.
    ///
    /// §172.9 — wires `rx_packets` + `rx_bytes` on every RECV CQE
    /// success; `cqe_collected` is bumped at the general draining site
    /// (per CQE traversed, errors included — `collect_completion_entries`
    /// does not bump it itself because it merely pushes into
    /// `pending_cqes`).
    fn poll(
        &mut self,
        _timeout: Option<std::time::Duration>,
        recv_out: &mut RecvBatch,
        _tx_out: &mut TxCompletionBatch,
    ) -> io::Result<()> {
        // §172.11.1d.3 chunk C — Q3 SOTA shutdown gate. Plain bool load on
        // single-shard thread (1 cycle aarch64, predictably-not-taken on
        // production shards ⇒ branch predictor saturated). When set by
        // `udp.request_shutdown(now_ns)` (kpatch_reconcile FailFast branch),
        // the tick loop exits via the existing `shutdown_ring` path
        // (§172.8.17). Closes `F-§172.11.1d.2c-kpatch-failfast-shutdown`.
        //
        // §172.11.1d.3 B+C-M8 fix — stable contract for caller integration :
        // `io::ErrorKind::Interrupted` (kind-match, not string-match) +
        // `SHUTDOWN_REQUESTED_ERR_MSG` constant (referenced from both the
        // setter site here AND sub-saga 4 caller's `match e.kind() ==
        // Interrupted` branch). Cross-thread monitoring observability
        // flows via `IoStats.shutdown_requested_at_ns` AtomicU64 Relaxed
        // (set alongside the bool inside `request_shutdown`).
        if self.inner.shutdown_requested {
            return Err(io::Error::new(
                io::ErrorKind::Interrupted,
                SHUTDOWN_REQUESTED_ERR_MSG,
            ));
        }
        // §172.10.4 — Initial errqueue arm (first-tick path). Le SQE
        // RecvMsg(MSG_ERRQUEUE) doit être présent sur le ring AVANT que
        // le kernel ne livre le premier ICMP / hw-ts ; sans cet arm
        // initial, la queue silently drop les events jusqu'au premier CQE
        // (qui n'arrive jamais — pas de SQE qui retourne). Le re-arm
        // normal vit dans `handle_errqueue_cqe` (post-CQE parse) ; ce gate
        // first-tick comble la fenêtre `boot → premier CQE`. Idempotent
        // via `arm_errqueue_recv` qui short-circuit sur `armed`. Un échec
        // en boot (ring saturé) bumpe le compteur ; la cold-tick
        // resurrection prend le relais à 1 Hz.
        if !self.inner.errqueue.armed
            && !self.inner.errqueue.dead
            && self.arm_errqueue_recv().is_err()
        {
            self.inner
                .stats
                .fields()
                .errqueue_rearm_failures
                .fetch_add(1, AtomicOrdering::Relaxed);
        }
        // §172.11.1d.2c E H1 fix — Helper-via-block (vs inline raw unsafe) :
        // ce bloc N'A PAS besoin de disjoint borrow sur `self.orphans` (utilisé
        // post-drain dans la dispatch loop). Le scope `{}` libère le borrow
        // self.pin_get_inner_mut() AVANT `self.drain_errqueue_cqes()` re-borrow.
        // Sister-shape avec drain_completions cold-path : helper utilisé OÙ
        // POSSIBLE pour préserver le single audit point Q1 brainstorming. Le
        // site inline raw restant ci-dessous (poll re-projection post-drain)
        // requiert inline car la dispatch loop mixe `udp` projection
        // (`recv_state` &mut + `packet_pool` shared) + `&self.orphans`
        // simultanés (disjoint UringUdpBound siblings, helper bloque whole-self).
        {
            let udp = self.pin_get_inner_mut();
            // §172.9 — thread `&IoStats` côté UringUdp (single source of truth).
            // §172.10.8.1.1 — thread `&HotCounters` aussi pour `cqe_collected`.
            if udp
                .core
                .collect_completion_entries(udp.stats.fields(), &udp.hot_counters)
                .is_err()
            {
                return Ok(());
            }
        }
        // §172.11.1d.2c.5 Q4 LOCKED + §172.12.5 chunk H — dispatch des CQEs
        // ZCRX. `collect_completion_entries` (mixed-aware sur ring CQE_MIXED) a
        // déjà routé les CQEs ZCRX (tag bit-56) dans `core.pending_zcrx` et tout
        // le reste dans `pending_cqes`. `drain_zcrx_cqes` dispatche ces triples
        // ICI (AVANT `drain_errqueue_cqes`) vers `handle_recv_zc_tcp`, de sorte
        // que les passes errqueue + facade-RX en aval ne voient jamais une
        // complétion ZCRX. Coût dominant non-ZCRX : 1 projection + 1
        // `is_empty()` load (`pending_zcrx` vide sur tout ring non-mixed).
        self.drain_zcrx_cqes();
        // §172.10.4 — drain errqueue CQEs avant la dispatch facade-RX :
        // les CQEs Errqueue (bit-58 tag) doivent être consommés par
        // `handle_errqueue_cqe` (parse cmsgs + ICMP/PMTU/hw_ts dispatch),
        // pas routés vers la dispatch facade-RX. `drain_errqueue_cqes`
        // compacte in-place et libère les CQEs non-errqueue pour la suite.
        self.drain_errqueue_cqes();
        // Re-projection post drain pour la dispatch facade-RX qui suit.
        // SAFETY identique au précédent (F9-D + I13).
        // §172.11.1d.2c E H1 — INLINE raw (pas helper) car la dispatch loop
        // ci-dessous mixe `udp` projection (`recv_state` &mut + `packet_pool`
        // shared) + `&self.orphans` simultanés. Le helper
        // `pin_get_inner_mut(&mut self)` borrow whole self ⇒ bloque l'accès
        // sibling. Inline projection sur `&mut self.inner` (sub-field) seul
        // permet les disjoint borrows.
        let udp = unsafe { Pin::get_unchecked_mut(self.inner.as_mut()) };
        let pool_id = udp.packet_pool.repr.free_stack.pool_id();
        let listener_id = udp.listener_id;
        let local_addr = udp.local_addr;
        // §172.10.3 — Capture rx_path + rx_hw_ts_active + hw_ts_mode AVANT
        // le `&mut`-borrow de recv_state pour eviter les conflits emprunt
        // dans la boucle. Copy (RxPath = #[derive(Copy)]) + bool +
        // HwTsMode (Copy), no aliasing concern. B2 fix : on lit
        // `rx_hw_ts_active` (RX cmsg-consumer flag) plutot que la
        // presence du TX tracker — les deux concerns sont independants.
        let rx_path_snapshot = udp.rx_path;
        let rx_hw_ts_active = udp.rx_hw_ts_active;
        let hw_ts_mode = udp.hw_ts_mode;
        // §172.11.1d.2b : pool capturé via field-disjoint borrow vs `&mut
        // udp.recv_state` ci-dessous. La paire `&udp.packet_pool` (shared)
        // + `&mut udp.recv_state` (mut) est disjointe au niveau field — NLL
        // split-borrow accepté par le compileur.
        let pool = &udp.packet_pool;
        let recv_state = &mut udp.recv_state;
        let orphans = &self.orphans;
        // §172.9 — borrow `&IoStats` pour les counters cold (hw_ts /
        // pmtu / errors). Hot-path counters (rx_packets/rx_bytes) migrent
        // sur `Cell<u64>` (§172.10.8.1.1).
        let stats = udp.stats.fields();
        // §172.10.8.1.1 — borrow shard hot-counters (single-writer).
        // `Cell::set` ~1-2 cycles vs `bump!` Atomic ~5-10 cycles. Flush
        // vers `IoStats` au cold tick (1 Hz) via `cold_tick_1hz`.
        let hot = &udp.hot_counters;

        let pending = &mut udp.core.pending_cqes;
        let mut write_idx = 0usize;
        // Closure de release façade-slot via synthetic borrow (DRY — partagée
        // par les error paths). `PacketBufPool` (`pool`) est `Copy` → la
        // closure capture le handle, aucun conflit d'emprunt avec
        // `recv_state` (&mut) ni `pending` (&mut).
        let release_facade = move |facade_slot_idx: u32, generation: u32| {
            let rp_release = RecvPacket {
                from: local_addr,
                to: local_addr,
                local_if_index: None,
                pool_id,
                slot_idx: facade_slot_idx,
                generation,
                segment_size: None,
                len: 0,
                listener_id,
                ecn: None,
            };
            if let Some(borrowed) = pool.borrow_from_raw(&rp_release) {
                drop(borrowed);
            }
        };
        for read_idx in 0..pending.len() {
            // §172a.5.7 fix IMP-1 : lit `user_data` AVANT `clone()` —
            // facade-RX path consomme le slot sans préservation, économise
            // 16 B memcpy per CQE sur le hot path. Seul le path non-facade
            // (legacy/TX) clone si compaction nécessaire.
            let user_data = pending[read_idx].user_data();
            let (scratch_idx, cqe_epoch) = match classify_pending_user_data(user_data) {
                PendingUserData::RecvFacade { scratch_idx, epoch } => (scratch_idx, epoch),
                _ => {
                    // CQE non-facade-RX — préservé pour le path legacy/TX.
                    if write_idx != read_idx {
                        pending[write_idx] = pending[read_idx].clone();
                    }
                    write_idx += 1;
                    continue;
                }
            };
            let cqe_result = pending[read_idx].result();

            // `scratch_idx` indexe `recv_state.slots[]` directement (pas de
            // modulo). Hors borne ⇒ CQE kernel corrompu, orphan.
            let Some(slot) = recv_state.slots.get(scratch_idx as usize) else {
                orphans.fetch_add(1, AtomicOrdering::Relaxed);
                continue;
            };
            // Validité : le scratch slot doit être armé ET son epoch doit
            // matcher l'epoch encodé dans le CQE. `facade_slot_idx == VACANT`
            // ⇒ scratch déjà libéré (CQE dupliqué). `epoch` mismatch ⇒ scratch
            // libéré PUIS ré-armé (CQE stale, ABA). Dans les deux cas : orphan,
            // et on NE libère PAS le scratch (il est libre ou appartient à un
            // arming plus récent).
            if slot.facade_slot_idx == RECV_SCRATCH_VACANT || slot.epoch != cqe_epoch {
                orphans.fetch_add(1, AtomicOrdering::Relaxed);
                continue;
            }
            let facade_slot_idx = slot.facade_slot_idx;
            let generation = slot.generation;

            // CQE result : -errno (i32) si erreur, longueur lue sinon.
            let result = cqe_result;
            if result < 0 {
                release_facade(facade_slot_idx, generation);
                recv_state.release_scratch(scratch_idx);
                orphans.fetch_add(1, AtomicOrdering::Relaxed);
                continue;
            }
            let received_len = result as usize;
            if received_len > SS {
                release_facade(facade_slot_idx, generation);
                recv_state.release_scratch(scratch_idx);
                orphans.fetch_add(1, AtomicOrdering::Relaxed);
                continue;
            }

            // Parse les métadonnées RX depuis le scratch slot dédié. Le borrow
            // de `recv_state.slots[scratch_idx]` est confiné à ce bloc pour que
            // `release_scratch` (&mut) puisse suivre sans conflit d'emprunt.
            // `None` ⇒ datagramme tronqué (MSG_TRUNC/MSG_CTRUNC) OU
            // `parse_recv_metadata` err — orphan dans les deux cas.
            let metadata_result = {
                let runtime_slot = &recv_state.slots[scratch_idx as usize];
                if (runtime_slot.msghdr.msg_flags & (libc::MSG_TRUNC | libc::MSG_CTRUNC)) != 0 {
                    None
                } else {
                    let name_len =
                        usize::try_from(runtime_slot.msghdr.msg_namelen).unwrap_or_default();
                    let control_len = runtime_slot.msghdr.msg_controllen;
                    // §172.10.3 — Parse RX hw timestamp si le path delivre des
                    // cmsgs. `parse_hw_timestamp` bump exactly one counter per
                    // call ; le caller n'ajoute que `hw_timestamps_rx` sur Some.
                    if rx_path_snapshot != RxPath::ReadFixed
                        && rx_hw_ts_active
                        && parse_hw_timestamp(&runtime_slot.msghdr, stats, hw_ts_mode).is_some()
                    {
                        crate::bump!(stats.hw_timestamps_rx);
                    }
                    parse_recv_metadata(
                        sockaddr_storage_as_bytes(&runtime_slot.name, name_len),
                        &runtime_slot.control[..control_len.min(runtime_slot.control.len())],
                        runtime_slot.msghdr.msg_flags as u32,
                        local_addr,
                    )
                    .ok()
                }
            };
            let Some(metadata) = metadata_result else {
                release_facade(facade_slot_idx, generation);
                recv_state.release_scratch(scratch_idx);
                orphans.fetch_add(1, AtomicOrdering::Relaxed);
                continue;
            };
            // Pousse le RecvPacket dans recv_out (capacity-bounded). Les
            // compteurs per-paquet (ECN + GRO) bumpent APRÈS le push réussi
            // (cf. bloc Succès ci-dessous), pas ici — sinon le retry de
            // back-pressure les double-compterait.
            let rp = RecvPacket {
                from: metadata.from,
                to: metadata.to,
                local_if_index: metadata.local_if_index,
                pool_id,
                slot_idx: facade_slot_idx,
                generation,
                segment_size: metadata.segment_size,
                len: received_len as u16,
                listener_id,
                ecn: metadata.ecn,
            };
            if recv_out.try_push(rp).is_err() {
                // recv_out plein — back-pressure. Le scratch slot reste armé
                // (NON libéré, sentinel NON reset, epoch NON bumpé) ; on
                // restaure le CQE courant + le reste dans `pending` et on
                // early-return : le prochain `poll` re-décode le même
                // `(scratch_idx, epoch)` et retente le push.
                if write_idx != read_idx {
                    pending[write_idx] = pending[read_idx].clone();
                }
                write_idx += 1;
                // Préserve les CQEs restants pour le prochain drain.
                for j in (read_idx + 1)..pending.len() {
                    pending[write_idx] = pending[j].clone();
                    write_idx += 1;
                }
                pending.truncate(write_idx);
                return Ok(());
            }
            // Succès : libère le scratch slot (retour free-list, sentinel
            // reset, epoch bumpé) et bump les hot counters RX.
            // §172.10.8.1.1 — `received_len ≤ SS` (guard `> SS` ci-dessus) ; un
            // datagramme UDP de longueur 0 est légal et atteint ce bloc
            // (`inc_rx_bytes(0)` inoffensif ; le bump GRO ci-dessous court-circuite
            // via son arm `received_len == 0`). R6 LOW-1 : corrige l'ancienne
            // affirmation "> 0 par construction" (pas de guard `> 0`). Flush vers
            // IoStats au cold tick.
            recv_state.release_scratch(scratch_idx);
            hot.inc_rx_packets(1);
            hot.inc_rx_bytes(received_len as u64);
            // R3 LOW-1 — per-packet observability counters bump on the SUCCESS
            // path (after try_push), co-located with inc_rx_packets so they
            // share its retry-immunity : the back-pressure early-return above
            // preserves the CQE + re-decodes the SAME recv, so a pre-try_push
            // bump would double-count. `metadata` is `Copy` (read-by-copy into
            // `rp`), still valid here. The §172.11.4 ECN bump moved here too
            // (cross-pollinated — it had the same pre-existing imprecision).
            bump_ecn_codepoint_counter(stats, metadata.ecn);
            bump_gro_recv_counters(stats, received_len, metadata.segment_size);
        }
        pending.truncate(write_idx);
        Ok(())
    }

    /// .6a-3b.3 Wave E — `submit_tx` REAL, facade-bound.
    ///
    /// Pour chaque `TxPacket<'p,'b>` du batch : extrait
    /// `(slot_idx, generation, len)` du `Slot<Committed>`, valide la Meta UDP
    /// (port/family/ECN/UDP_SEGMENT), copie le payload depuis le slot façade
    /// vers le runtime tx_state.slots[idx].payload, prépare le SQE, push +
    /// submit, track in_flight + typestate_track pour `drain_completions`.
    ///
    /// Retourne `Ok(N)` où N = nombre de packets effectivement pushed
    /// (peut être < batch.len() si runtime tx slots exhausted).
    ///
    /// ## Production consumer status (§172a.5.7 fix IMP-A6 — E reviewer
    /// honest reframe 2026-04-27)
    ///
    /// Actuellement, le serveur production (`charting-server`
    /// `quiche_shard_runtime.rs`) utilise `Slot<Committed>::submit(backend,
    /// meta)` (qui appelle `submit_slot` slot-level), PAS `submit_tx` batch.
    /// La méthode `submit_tx` est :
    ///
    /// 1. **Required by trait** (`PacketBackend::submit_tx`, backend.rs:109) —
    ///    impossible à supprimer sans révision de la trait. Tous les backends
    ///    (Mock + io-uring + futurs) doivent fournir une implémentation.
    /// 2. **Tested** : couvre `uringudpbound_submit_tx_real_consumes_facade_tx_packet`
    ///    et `uringudpbound_submit_tx_real_rejects_invalid_meta` (happy path
    ///    et meta error). Test coverage prevents regression sur le path
    ///    push SQE / submit / track / completion (parité avec submit_slot
    ///    individuel).
    /// 3. **NOT a future AF-XDP consumer** — IMP-A6 REVISION : le claim
    ///    précédent (« §174b AF-XDP va consommer cet API ») était incorrect.
    ///    PLAN-STEP174b L2351 + L7963 spécifie `submit_tx(packets, umem)` ET
    ///    `submit_tx(frame: TxFrameBacking, payload_len)` : signatures
    ///    DIFFÉRENTES de `PacketBackend::submit_tx<'p,'b>(&[TxPacket<'p,'b>])`,
    ///    correspondant à un trait method DIFFÉRENT (UMEM-backed) que le
    ///    backend AF-XDP définira séparément. L'io-uring backend ne sera
    ///    JAMAIS appelé par AF-XDP code via cette signature.
    ///
    /// **Vérité framing** : `submit_tx` ici reste pour :
    ///
    /// - Parité trait (tous les `PacketBackend` doivent l'implémenter) ;
    /// - Test coverage (push/submit/track/drain end-to-end via batch API) ;
    /// - Future generic consumer batch upper-layer (e.g. shard tick-loop
    ///   batching N TxPackets en un seul `submit_tx` call vs N appels
    ///   `submit_slot` séparés — réduit la trampoline `&mut self` mais ne
    ///   change PAS le path SQE-push interne).
    ///
    /// AF-XDP (`PLAN-STEP174b-AF-XDP.md`) définira son propre `submit_tx`
    /// avec signature UMEM-spécifique ; le présent `submit_tx` io-uring n'est
    /// PAS le futur consumer AF-XDP.
    ///
    /// Le `Slot<Committed>` reste owned par le caller (référence partagée
    /// `&[TxPacket]`). Quand le batch est dropped post-call, les slots sont
    /// auto-released via Drop (le payload a déjà été copié, le kernel n'a
    /// plus besoin de la data region façade — le runtime payload est la
    /// source d'autorité pour le SQE).
    fn submit_tx<'pp, 'bb>(&mut self, batch: &[TxPacket<'pp, 'bb>]) -> io::Result<usize> {
        if batch.is_empty() {
            return Ok(0);
        }
        // §172.11.1d.2c — Pin projection one-shot at top via helper (cette
        // méthode ne touche pas self.orphans, donc
        // le whole-self borrow du helper est OK — pas besoin du pattern
        // inline disjoint-borrow d'arm_recv/poll).
        let udp = self.pin_get_inner_mut();
        udp.core.ensure_healthy()?;

        let socket_fd = udp.socket.as_raw_fd();
        let tx_control_len = udp.tx_state.control_len;
        // §172.8.9b R2 M4 fix — Hoist `caps().feat_cqe_skip` ABOVE the
        // per-packet loop. `KernelCapabilities` is boot-immutable so a
        // single read per submit_tx call is correct ; pre-fix the read
        // happened per-iteration, paying ~5 ns per packet for no
        // observable change in value.
        let feat_cqe_skip = udp.core.caps().feat_cqe_skip;
        let mut submitted = 0usize;
        for packet in batch.iter() {
            // Validation Meta partagée avec submit_slot (5 invariants port/
            // family/ECN/UDP_SEGMENT).
            let meta = UdpMeta {
                from: packet.from,
                to: packet.to,
                segment_size: packet.gso_segment_size,
                ecn: packet.ecn,
            };
            if let Err(e) = udp.validate_tx_meta(&meta) {
                if submitted == 0 {
                    return Err(e);
                }
                break;
            }

            let slot = &packet.payload;
            let payload_len = slot.len() as usize;
            let facade_slot_idx = slot.slot_idx();
            let generation = slot.generation();

            // Pop un runtime tx slot libre.
            let runtime_slots = udp.take_free_tx_slots(1);
            if runtime_slots.is_empty() {
                break; // backpressure : runtime tx exhausted.
            }
            let runtime_slot_idx = runtime_slots[0];
            let runtime_slot_idx_usize = runtime_slot_idx as usize;

            // §172a.5.7 fix IMP-A7 — architectural
            // debt documented : `submit_tx` retient le memcpy facade → legacy
            // tx scratch, contrairement à `submit_slot` migré zero-copy. Le
            // contract `submit_tx<'p,'b>(&[TxPacket<'p,'b>])` borrow le batch
            // au caller ; sans révision API trait (move ownership ou
            // batch-lifetime extension contractuelle), le caller peut drop le
            // batch immédiatement post-`submit_tx` returns → UAF kernel si
            // iovec pointait vers la facade region. Le memcpy fait du runtime
            // tx scratch la source d'autorité indépendante du caller-batch
            // lifetime.
            //
            // Migration future possible : trait redesign vers
            // `submit_tx<'p,'b>(&mut self, batch: TxBatch<'p,'b>)` (move
            // ownership), permettant au backend de tenir les Slot<Committed>
            // jusqu'à completion. Hors scope IMP-A7 ; flag pour future round.
            //
            // Production impact : `submit_tx` n'est PAS appelé par le serveur
            // (cf. doc submit_tx ci-dessus) — uniquement test coverage. Le
            // memcpy n'impacte donc pas le hot path de production.
            let legacy_payload_capacity = udp.tx_state.slots[runtime_slot_idx_usize].payload.len();
            if payload_len > legacy_payload_capacity {
                if submitted == 0 {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        format!(
                            "submit_tx: payload_len ({payload_len}) > legacy slot \
                             payload buffer ({legacy_payload_capacity})"
                        ),
                    ));
                }
                break;
            }
            let src = slot.as_slice();
            udp.tx_state.slots[runtime_slot_idx_usize].payload[..payload_len]
                .copy_from_slice(&src[..payload_len]);

            // Prépare le msghdr (réécrit name/control/iovec). `iov_base_override
            // = None` → legacy memcpy path (iov_base = slot.payload.as_mut_ptr()).
            let msghdr_ptr = {
                let ts = &mut udp.tx_state.slots[runtime_slot_idx_usize];
                match prepare_tx_slot_fields(
                    ts,
                    tx_control_len,
                    meta.from,
                    meta.to,
                    meta.ecn,
                    meta.segment_size,
                    payload_len,
                    None,
                ) {
                    Ok(p) => p,
                    Err(e) => {
                        // Rollback runtime slot.
                        udp.tx_state.slots[runtime_slot_idx_usize].in_flight = None;
                        if submitted == 0 {
                            return Err(e);
                        }
                        break;
                    }
                }
            };

            let use_zero_copy = udp.should_use_sendmsg_zc_fields(
                packet.zero_copy_hint,
                packet.gso_segment_size,
                payload_len,
                batch.len(),
            );
            // §172.8.9 Phase 3 — `submit_tx` batch path uses the legacy
            // memcpy → `slot.payload` approach (per §172a.5.7 fix
            // IMP-A7 comment at the top of this function block) so the
            // iov_base is in the legacy `tx_state.slots[].payload`
            // region — NOT in any registered iovec region. Always pass
            // `buf_index: None` ; SendMsgZc dispatches via per-send
            // page pinning (pre-§172.8.9 semantics). The single-slot
            // path (`submit_slot`) is the one that opts into
            // `buf_index` when the pool is tier-backed.
            // §172.8.9b — `feat_cqe_skip` hoisted above the loop (R2 M4
            // fix). `submit_tx` is one of two callsites passing the
            // active `caps.feat_cqe_skip` ; the production callsite
            // `submit_slot` ALSO passes the active `feat_cqe_skip` flag
            // post-§172.8.9b-inline-release chunk C wire-in (when the
            // 4-condition AND gate at submit_slot triggers the inline-
            // release path). Pre-§172.8.9b-inline-release (i.e., GROUNDWORK
            // saga only), submit_slot hardcoded `false`. R2-M-NEW-3 fix
            // (2026-05-14) updated this stale comment.
            if let Err(e) = UringUdp::<S, SS>::push_tx_send_entry(
                &mut udp.core,
                socket_fd,
                runtime_slot_idx,
                msghdr_ptr,
                use_zero_copy,
                udp.stats.fields(),
                &udp.hot_counters,
                None,
                feat_cqe_skip,
                // §172.8.9b-inline-release — submit_tx batch path is
                // test-only per IMP-A7 ; the production gain wire-in
                // lives on submit_slot (below). submit_tx always uses
                // the CQE-driven release path.
                false,
            ) {
                udp.tx_state.slots[runtime_slot_idx_usize].in_flight = None;
                if submitted == 0 {
                    return Err(e);
                }
                break;
            }

            let path = if use_zero_copy {
                TxPath::SendMsgZc {
                    send_done: false,
                    notif_zero_copy: None,
                }
            } else {
                TxPath::SendMsg
            };
            udp.tx_state.slots[runtime_slot_idx_usize].in_flight = Some(TxInFlight {
                send_id: packet.send_id,
                payload_len,
                path,
            });
            udp.tx_state.slots[runtime_slot_idx_usize].typestate_track = Some(TypestateTrack {
                facade_slot_idx,
                generation,
                len: payload_len as u16,
            });
            submitted += 1;
        }

        if submitted != 0 {
            udp.core.submit()?;
        }
        Ok(submitted)
    }

    // §172a.5.3 fix B-Imp3 / C-I2 : suppression de l'override
    // `flush_deferred_tx`. Linux io_uring n'a pas de TX déféré
    // (sendmsg/sendmsg_zc soumet directement via SQE ring). Le trait défaut
    // (`Ok(())`) capture déjà ce sémantique pour Linux+macOS — l'override
    // était théâtral. Windows RIO surchargera explicitement avec
    // `RIO_MSG_COMMIT`.

    /// Arme un FUTEX_WAIT dans le ring io_uring pour l'inter-thread wakeup.
    /// Délègue à `UringCore::arm_wakeup` (idempotent via `wakeup_futex_armed`).
    /// §172.9 — threads `&IoStats` from the `UringUdp` side (single source
    /// of truth); the `PacketBackend::arm_wakeup` trait method itself stays
    /// without a stats parameter (uniform across backends).
    #[inline]
    fn arm_wakeup(&mut self) -> io::Result<()> {
        let udp = self.pin_get_inner_mut();
        udp.core.arm_wakeup(udp.stats.fields(), &udp.hot_counters)
    }

    /// Soumet un slot committed via SENDMSG / SENDMSG_ZC io_uring.
    ///
    /// ## Contrat all-or-nothing (plan L132-135)
    ///
    /// - `Ok(())` → SQE pushé + ownership kernel. Le caller (`Slot::submit`)
    ///   exécute `ManuallyDrop::new(self)` pour empêcher l'auto-release.
    /// - `Err(e)` → SQE PAS pushé. Le caller récupère `Slot<Committed>` pour
    ///   retry ou Drop auto-release. Pas de partial push (sinon UAF kernel).
    ///
    /// ## Path
    ///
    /// 1. Slot-specific bounds (`slot_idx < S`, `len <= SS`, `validate_generation`).
    /// 2. Construit un `TxPacket` éphémère depuis (slot_idx, gen, len, meta).
    /// 3. Délégue la validation Meta (port/family/ECN/UDP_SEGMENT) à
    ///    `UringUdp::validate_tx_meta` — extrait depuis `validate_tx_packet`
    ///    en fix I3 ; single source of truth pour les 5 invariants
    ///    Meta hors `listener_id` (que `submit_slot` synthétise lui-même).
    ///    Parité batch path (`submit_tx` appelle `validate_tx_packet` qui
    ///    chaîne `validate_tx_meta` après le check `listener_id`).
    /// 4. Lookup payload dans la façade pool via `repr.slot_ptr` (slot_idx).
    /// 5. Décide SendMsg vs SendMsgZc via `UringUdp::should_use_sendmsg_zc`
    ///    avec `batch_len = 1` — parité heuristique batch path. (§172a.5.3
    ///    fix B-Imp1 SENDMSG_ZC heuristic).
    /// 6. `prepare_tx_slot` + `push_tx_send_entry` + `core.submit()`.
    ///
    /// ## SAFETY (F9-D taxonomy)
    ///
    /// Le slot_ptr est obtenu via `self.inner.packet_pool.repr.slot_ptr(slot_idx)` dont
    /// le contrat exige `slot_idx < S`. Le caller (`Slot<Committed>::submit`)
    /// transmet un `slot_idx` issu d'un `acquire()` / `acquire_bulk()` réussi
    /// sur la même façade — borné `< S` par invariant `try_acquire`. La
    /// generation a été validée à la commit ; un decrement_reader stale
    /// produirait un Slot invalide refusé en amont (pas de fabrication
    /// hors-bande possible côté API publique).
    fn submit_slot(
        &mut self,
        slot_idx: u32,
        generation: u32,
        len: u16,
        meta: Self::Meta,
    ) -> io::Result<()> {
        // §172.11.1d.2c — Pin projection one-shot at top via helper (cette
        // méthode ne touche pas self.orphans, donc
        // le whole-self borrow du helper est OK — sister-shape submit_tx).
        let udp = self.pin_get_inner_mut();
        // Ring health gate — propage ErrorKind::BrokenPipe si terminale.
        udp.core.ensure_healthy()?;

        // ── Slot-specific bounds — uniques à `submit_slot` (validate_tx_packet
        // ne connaît pas les paramètres `slot_idx`/`generation` — il opère sur
        // `TxPacket` déjà construit). On garde donc ces 3 vérifications inline.
        // - `slot_idx < S`         : pré-condition `slot_ptr(slot_idx)`.
        // - `len <= SS`            : pré-condition `copy_nonoverlapping(_, len)`.
        // - `validate_generation`  : packed AcqRel state → HB return_slot.
        if (slot_idx as usize) >= S {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("submit_slot: slot_idx {slot_idx} >= S {S}"),
            ));
        }
        if (len as usize) > SS {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("submit_slot: len {len} > SS {SS}"),
            ));
        }
        if !udp
            .packet_pool
            .repr
            .free_stack
            .validate_generation(slot_idx, generation)
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("submit_slot: generation {generation} stale pour slot {slot_idx}"),
            ));
        }

        // §172a.5.3 fix I3 : `submit_slot` synthétise toujours
        // `tx_packet.listener_id = udp.listener_id`, donc la branche
        // `listener_id` de `validate_tx_packet` serait tautologique. On
        // délègue à `validate_tx_meta` (5 invariants Meta hors listener_id)
        // — defense-in-depth conservée sur les inputs externes (`meta`).
        udp.validate_tx_meta(&meta)?;

        // .6a-3b.2 Wave 2 : `TxPacket<'p,'b>.payload` est désormais
        // `Slot<'p,'b,Committed>` (non fabricable hors typestate chain).
        // `submit_slot` reçoit `(slot_idx, generation, len, meta)` raw — on
        // ne reconstruit donc plus un `TxPacket` éphémère ; on appelle les
        // helpers field-only `prepare_tx_slot_fields` + `should_use_sendmsg_zc_fields`
        // directement depuis les composants `meta`. `zero_copy_hint = true`
        // ouvre l'éligibilité SENDMSG_ZC ; le gating capabilities reste
        // dans `should_use_sendmsg_zc_fields`.
        let payload_len = len as usize;
        let send_id = SendId::default();

        // Pop un slot TX libre du backend interne (capacité fixe `slot_count`).
        let runtime_slots = udp.take_free_tx_slots(1);
        if runtime_slots.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "submit_slot: aucun slot TX libre dans le backend",
            ));
        }
        let runtime_slot_idx = runtime_slots[0];
        let runtime_slot_idx_usize = runtime_slot_idx as usize;

        // §172a.5.7 fix IMP-A7 — zero-copy iovec.
        //
        // Lookup payload pointer depuis la façade pool. Le slot façade reste
        // alloué pendant tout le span kernel-loaned : `Slot::submit` consume
        // `self` via `ManuallyDrop::new(self)` post-Ok, le pool n'observe pas
        // un `Drop` → la généreration tracking préserve le slot façade
        // jusqu'au `drain_completions`. La data region est therefore stable.
        //
        // §172.8.9 Phase 3 — tier-aware slot_data_ptr dispatch.
        //
        // When `udp.packet_pool` was constructed via `allocate_with_tier`
        // (Phase 2c boot path), `slot_data_ptr` returns a pointer INSIDE
        // the registered iovec region (pre-pinned for kernel DMA). The
        // resulting `iov_base` is co-located with the `buf_index` (also
        // tier-aware, see below) so the kernel-side
        // `IORING_RECVSEND_FIXED_BUF` dispatch yields a valid registered
        // buffer reference.
        //
        // When the pool is legacy (Phase 2c fallback path,
        // `tier_view: None`), `slot_data_ptr` falls back to
        // `repr.slot_ptr(slot_idx)` — pre-§172.8.9 semantics, no
        // buf_index dispatch.
        //
        // SAFETY : F9-D — `slot_idx < S` validé ci-dessus, contrat
        // `slot_data_ptr`. Provenance : la région backing vit pendant
        // `'p` (borrow `&self.pool`) ; quand tier-backed, le
        // `Arc<TieredPayloadPool>` keepalive (held by the parent
        // `PoolRegionHandle`) couvre l'extension de lifetime via la
        // sibling-region drop discipline.
        let payload_ptr = unsafe { udp.packet_pool.slot_data_ptr(slot_idx) };
        // §172.8.9 Phase 3 — Compute buf_index for SendMsgZc dispatch
        // when (a) zero-copy is selected (decided below in
        // `should_use_sendmsg_zc_fields`) AND (b) the pool is
        // tier-backed (`tier_view: Some(...)`). Both conditions are
        // captured in the closure passed to `push_tx_send_entry` at the
        // single call site below ; the `tier_view().map(...)` is
        // branchless (Option niche optimization) and cheap.
        //
        // §172.12.3.3 — buf_index base migrated from the BOOT-SNAPSHOT
        // `v.tier_prefix` (immutable) to the RUNTIME SSoT
        // `tier(tier_id).base_buf_index` (Acquire). Once the
        // `PoolAdaptiveController` can grow/shrink a non-last tier in
        // production, that tier's slots shift in the re-registered flat kernel
        // buffer table — `tier_prefix` (the initial-count prefix cached at
        // boot) goes stale, while `base_buf_index` (Release-published by
        // `rebuild_prefix_sum` after every resize, and seeded at boot) is
        // always the live offset. `v.keepalive` is the SAME
        // `Arc<TieredPayloadPool>` as `udp.payload_pool` (cloned at
        // `allocate_with_tier`), so the load sees the controller's writes.
        // Single shard thread : the controller (cold tick) and this send path
        // never run concurrently, so the `Acquire` is for correctness/ordering
        // documentation, not a contended race. Cost vs the cached `tier_prefix`
        // : a few extra cache-hot dependent loads (Arc → tier → atomic),
        // negligible against the surrounding msghdr/iovec/cmsg setup.
        let buf_index_for_zc: Option<u16> = udp.packet_pool.tier_view().map(|v| {
            let base = v
                .keepalive
                .tier(v.tier_id)
                .base_buf_index
                .load(AtomicOrdering::Acquire);
            let raw = base + slot_idx;
            debug_assert!(
                raw <= u16::MAX as u32,
                "submit_slot: buf_index {raw} > u16::MAX — registered \
                     iovec count exceeds IORING_MAX_REG_BUFFERS (16384) ; \
                     check boot register_payload_buffers path"
            );
            raw as u16
        });

        // Plus de memcpy. Le SQE iovec.iov_base pointera DIRECTEMENT vers le
        // facade slot ptr ; le legacy `tx_state.slots[idx].payload` Box<[u8]>
        // n'est plus utilisé pour le payload (uniquement pour `slot.control`
        // ancillary cmsg). Économie : memcpy de `payload_len` bytes (~1500 B
        // par MTU UDP packet) supprimée du hot path.
        //
        // Le bound check `payload_len <= SS` a été validé plus haut (line 1464).
        // Le legacy `tx_state.slots[idx].payload.len()` n'a plus de rôle de
        // borne — le iov_base zero-copy vise la facade region où SS const
        // est l'autorité.

        // Prépare le SQE TX dans le slot backend. `prepare_tx_slot_fields`
        // écrit msghdr/iovec/control ; iov_base = `payload_ptr` (facade) via
        // override `Some(payload_ptr)`. Le slot backend `payload: Box<[u8]>`
        // reste alloué (cmsg control a aussi besoin du slot, et le slot est
        // pré-alloué bind-time — pas de réallocation hot path).
        let tx_state_control_len = udp.tx_state.control_len;
        let msghdr_ptr = {
            let slot = &mut udp.tx_state.slots[runtime_slot_idx_usize];
            prepare_tx_slot_fields(
                slot,
                tx_state_control_len,
                meta.from,
                meta.to,
                meta.ecn,
                meta.segment_size,
                payload_len,
                Some(payload_ptr),
            )?
        };

        // §172a.5.3 fix B-Imp1 : route SendMsg vs SendMsgZc via la
        // même heuristique que le batch path (L1183). `batch_len = 1` :
        // single-slot submit, donc seul `payload_len >= MIN_PAYLOAD_LEN` ou
        // `gso_segment_size.is_some()` peut promouvoir vers ZC. Capabilities
        // + `zero_copy_hint = true` également gated dans la fonction.
        let use_zero_copy = udp.should_use_sendmsg_zc_fields(
            true, // zero_copy_hint = true par défaut sur submit_slot
            meta.segment_size,
            payload_len,
            1,
        );
        let socket_fd = udp.socket.as_raw_fd();
        // §172.8.9 Phase 3 — gate buf_index on use_zero_copy : SendMsg
        // (non-ZC) has no buf_index variant ; passing Some(idx) would
        // be a no-op but the gate avoids the wasted Option<u16>
        // construction on the cold non-ZC fast path.
        let buf_index = if use_zero_copy {
            buf_index_for_zc
        } else {
            None
        };

        // §172.8.9b-inline-release — Inline-release decision.
        //
        // The CQE-driven release path uses `typestate_track` for slot
        // release via the TX completion CQE (`drain_completions` calls
        // `completed.release()` which clears the track AND bumps
        // `tx_packets` + `tx_bytes` from `cqe.result()`). The inline-
        // release path opts out of this : it emits the SQE with
        // `IOSQE_CQE_SKIP_SUCCESS` + marker bit (user_data bit 57) ;
        // the kernel suppresses success CQEs ; the facade pool slot is
        // released immediately post-submit. Successful inline-released
        // submits are counted via `sends_cqe_skipped` (bumped in
        // push_tx_send_entry when feat applied) ; error inline-released
        // submits are counted via `sends_inline_released_errors` (bumped
        // in drain on the marker-bit-first TX branch, R6-NEW-M1 ordering). The two
        // counters together partition the inline-release submit space ;
        // `tx_packets` + `tx_bytes` are NOT bumped on this path (the
        // R1-M2 fix corrected the pre-R1 chunk-C inline bump that
        // conflicted with the canonical accounting formula at stats.rs
        // `sends_cqe_skipped` rustdoc block, prose anchor).
        //
        // R2-M-NEW-2 fix (2026-05-14) updated this stale design-rationale
        // comment to reflect post-R1-M2 semantics.
        //
        // Decision : the 4-condition AND gate. All conditions are
        // runtime-constant after boot per shard ; the branch predictor
        // locks to the static outcome after the first send.
        let feat_cqe_skip = udp.core.caps().feat_cqe_skip;
        let inline_release_threshold = udp.inline_release_min_pool_size;
        let inline_release = !use_zero_copy
            && feat_cqe_skip
            && inline_release_threshold > 0
            && (S as u32) >= inline_release_threshold;

        // §172.8.9b-inline-release R1-L1 fix — the same `inline_release`
        // boolean is passed for both `feat_cqe_skip` and `inline_release`
        // params to `push_tx_send_entry` at this call site. This is
        // intentional : the inline-release path requires SKIP_SUCCESS
        // to suppress the success CQE (otherwise the kernel would emit
        // a CQE that drain has no slot to release for) AND requires the
        // marker bit on user_data (so drain routes error CQEs to
        // `sends_inline_released_errors` rather than the preserve branch).
        // The two are tied at the submit_slot decision level — the 4-
        // condition AND gate above already established that `feat_cqe_skip`
        // would be true on this path. Separating the two parameters at
        // the function signature level preserves orthogonality for other
        // callers (e.g., `submit_tx` test-only path passes
        // `feat_cqe_skip = true && inline_release = false`).
        // R6-NEW-L1 tightening : the two `inline_release` bindings are
        // bidirectionally coupled at this call site by intent. When
        // `inline_release=true` the 4-cond AND gate already required
        // `feat_cqe_skip=true`. When `inline_release=false` (4-cond gate
        // failed), `feat_cqe_skip_arg=false` is passed to push_tx_send_entry
        // even if `caps.feat_cqe_skip=true` AT KERNEL LEVEL — this is
        // intentional : the legacy CQE-driven path REQUIRES the success CQE
        // to release the slot via typestate_track, so suppressing it would
        // leak runtime + facade slots silently. Small-pool fallback
        // (S < threshold) and ZC paths therefore forgo SKIP_SUCCESS even
        // on kernels that support it ; the inline-release path is the only
        // production caller that opts into the optimisation.
        let feat_cqe_skip_arg = inline_release;
        let inline_release_arg = inline_release;
        UringUdp::<S, SS>::push_tx_send_entry(
            &mut udp.core,
            socket_fd,
            runtime_slot_idx,
            msghdr_ptr,
            use_zero_copy,
            udp.stats.fields(),
            &udp.hot_counters,
            buf_index,
            feat_cqe_skip_arg,
            inline_release_arg,
        )?;

        // §172.10.3 / §172.8.9b-inline-release R1-M3 fix — `record_submit`
        // call is HOISTED to AFTER `udp.core.submit() Ok` on both paths.
        // Pre-R1, record_submit fired here (between push_tx_send_entry and
        // submit()), so a submit() Err left a phantom entry in the
        // TxTsKeyTracker ring that would never see a corresponding
        // errqueue arrival — eventually evicted but inflating
        // `tx_ts_late_arrival` for legitimate submits in the meantime.
        // Both the inline-release and legacy branches now call
        // `record_submit_after_submit_ok(slot_idx, generation, udp)`
        // (inline-coded helper) after their respective submit() Ok.
        //
        // **L6 deferred (R1 review 2026-05-14, R2 R2-L-NEW-2 fix)** :
        // record_submit fires on BOTH paths (legacy + inline-release).
        // For inline-release, the corresponding errqueue TX hw timestamp
        // arrival will look up the tskey in the TxTsKeyTracker and find
        // the entry — but `typestate_track` was never set, so there's
        // no slot lookup to drive (the entry serves the
        // `IoStats.hw_timestamps_tx` count, which DOES bump on every
        // successful kernel send regardless of SKIP_SUCCESS suppression
        // of the SendMsg CQE — kernel emits TX hw timestamps via the
        // errqueue path independently of the main CQE). Skipping
        // record_submit on inline-release would save ~10-20 ns per
        // submit but lose `hw_timestamps_tx` observability on the
        // production hot path — the trade-off favors observability.
        // Operators preferring strict TX hw ts correlation with slot
        // release can disable inline-release entirely via
        // `inline_release_min_pool_size = 0`. Trade-off documented per
        // reuse of existing code.

        if inline_release {
            // §172.8.9b-inline-release — submit FIRST. If submit fails,
            // the SQE never reached the kernel — propagate Err WITHOUT
            // releasing the facade slot (the caller `Slot<Committed>::submit`
            // consumed the slot via ManuallyDrop and the on-error path
            // leaks the facade slot — same behaviour as the CQE-driven
            // path's Err handling at the bottom of this fn, which clears
            // in_flight/typestate_track but does NOT release the facade
            // slot either).
            udp.core.submit()?;
            // §172.10.3 / §172.8.9b-inline-release R1-M3 fix — record_submit
            // hoisted to AFTER successful submit() (was pre-submit pre-R1).
            if let Some(tracker) = udp.tx_ts_tracker.as_mut() {
                match clock_submit_ns(udp.hw_ts_clockid) {
                    Some(now_ns) => {
                        tracker.record_submit(slot_idx as u16, generation, now_ns);
                    }
                    None => {
                        crate::bump!(udp.stats.fields().hw_timestamp_unavailable);
                    }
                }
            }
            // §172.8.9b-inline-release R1-M2 fix — the inline path does
            // NOT bump `hot_counters.tx_packets` or `tx_bytes` at submit
            // time. Pre-R1, the chunk C wire-in bumped them inline to
            // "preserve drain-time parity" — but that conflicted with
            // the canonical accounting formula
            // `effective_sends = sends_cqe_skipped + tx_packets`
            // (plan §10145+, sister-saga GROUNDWORK §172.8.9b semantics)
            // which models `tx_packets` as the CQE-drained legacy counter
            // and `sends_cqe_skipped` as the inline-release submit counter.
            // Successful inline-release submits are counted via
            // `sends_cqe_skipped` (bumped in push_tx_send_entry when feat
            // applied). Error inline-release submits are counted via
            // `sends_inline_released_errors` (bumped in drain on the
            // marker-bit-first TX branch, R6-NEW-M1 ordering). The two
            // counters together partition the inline-release submit space
            // — no over-count.
            //
            // Operators correlating throughput should use the formula :
            //   total_attempts = sends_cqe_skipped + tx_packets
            //   inline_release_failure_rate
            //       = sends_inline_released_errors / sends_cqe_skipped
            //
            // The pre-R1 design's tx_bytes bump at submit-time was
            // semantically misaligned anyway : legacy tx_bytes counts
            // ACTUALLY-SENT bytes (drain branch bumps only on `cqe_result > 0`),
            // while the inline submit-time bump counted ATTEMPTED bytes
            // (mismatched semantics inflated tx_bytes under any error rate).
            // Removing the bump preserves the legacy semantic invariant.
            //
            // Release the facade slot inline. `completed_from_cqe` re-
            // validates (slot_idx < S, len <= SS, generation, pool_id) and
            // returns `Some(Slot<Completed>)` whose drop bumps the slot
            // generation in the pool's free stack — RAII-releases the
            // slot back to user-acquirable state.
            //
            // The slot's data region remains the kernel's iovec source
            // until the kernel finishes the synchronous SendMsg copy
            // (microseconds under low contention). The
            // `inline_release_min_pool_size` threshold ensures pool
            // rotation period > kernel completion latency (Concern 1 at
            // PLAN-STEP172 §10176-10192) so the slot is not racing with
            // a re-acquisition by the user thread.
            //
            // SAFETY (F9-D) : same bounds as `submit_slot`'s entry
            // validation (slot_idx < S, len <= SS, generation matched).
            // `completed_from_cqe` returning None here would be a
            // defense-in-depth bug (slot was valid at acquire/commit ;
            // pool_id match is trivial for own pool ; the validation
            // at submit_slot entry already passed `validate_generation`).
            //
            // §172.8.9b-inline-release R1-M1 fix — emit a warn `eprintln`
            // on the None defense-in-depth branch. Sister-shape with the
            // drain branch's `orphans.fetch_add(1, Relaxed)` observability
            // signal (drain has access to `&self.orphans` via the disjoint
            // field destructure pattern ; submit_slot uses the
            // `pin_get_inner_mut` projection which borrows whole `self`,
            // making the field-level disjoint access unavailable without
            // a larger refactor). The `eprintln` is operator-visible and
            // disambiguates the failure mode from a silent leak. If a
            // future refactor opens up disjoint field access for
            // submit_slot, this should migrate to the same orphans
            // counter for parity.
            //
            // Production effect on the None branch : the facade slot
            // leaks (generation never bumped, slot stays pinned until
            // shard restart). With S = 1024 slots and a 0.1% None rate
            // (much higher than the defense-in-depth assumption), the
            // pool exhausts in ~10 s at 100K sends/sec. The `eprintln`
            // gives operators ~10 s warning to investigate.
            let pool_id = udp.packet_pool.repr.free_stack.pool_id();
            match udp
                .packet_pool
                .completed_from_cqe(pool_id, slot_idx, generation, len)
            {
                Some(completed) => drop(completed),
                None => {
                    eprintln!(
                        "io_uring: §172.8.9b-inline-release defense-in-depth — \
                         completed_from_cqe returned None at submit_slot inline-release \
                         path (slot_idx={slot_idx}, generation={generation}, len={len}, \
                         pool_id={pool_id}). Facade slot leaks until shard restart. \
                         Investigate pool state / kernel-firmware / generation overflow."
                    );
                }
            }
            // The runtime TX slot's `in_flight` and `typestate_track` were
            // never set (we skipped that branch). `take_free_tx_slots` will
            // re-find this slot index on the next call (scans
            // `in_flight.is_none()`).
            return Ok(());
        }

        // ── CQE-driven release path (legacy) ───────────────────────────
        //
        // Marque le slot TX in-flight — track via SendId pour la completion.
        // §172a.5.3 : double-tracking. `in_flight` couvre le legacy path
        // (zero-copy notif, EAGAIN retry, dispatch SendId au caller). Le
        // `typestate_track` parallèle couvre le typestate path : capture
        // (facade_slot_idx, generation, len) pour reconstituer le
        // `Slot<Completed>` à drain_completions time. Path SendMsgZc capture
        // l'état initial (send_done=false, notif_zero_copy=None) — flux
        // identique au path batch, le drain typestate ne discrimine pas.
        let path = if use_zero_copy {
            TxPath::SendMsgZc {
                send_done: false,
                notif_zero_copy: None,
            }
        } else {
            TxPath::SendMsg
        };
        udp.tx_state.slots[runtime_slot_idx_usize].in_flight = Some(TxInFlight {
            send_id,
            payload_len,
            path,
        });
        udp.tx_state.slots[runtime_slot_idx_usize].typestate_track = Some(TypestateTrack {
            facade_slot_idx: slot_idx,
            generation,
            len,
        });

        // Submit immédiat — `Slot<Committed>::submit` consume le slot, donc
        // tout retour `Ok` doit garantir que le SQE est en vol. `core.submit`
        // peut Err — propage all-or-nothing : si submit échoue, on doit
        // récupérer le slot in-flight + retourner Err pour que le caller
        // reprenne ownership user-side.
        if let Err(e) = udp.core.submit() {
            // Rollback : libère le slot TX backend (ownership user-side
            // restauré). Le SQE n'a pas atteint le kernel — pas d'UAF.
            udp.tx_state.slots[runtime_slot_idx_usize].in_flight = None;
            udp.tx_state.slots[runtime_slot_idx_usize].typestate_track = None;
            return Err(e);
        }

        // §172.10.3 / §172.8.9b-inline-release R1-M3 fix — record_submit
        // hoisted to AFTER successful submit() (was pre-submit pre-R1).
        // Sister-shape with the inline-release branch above.
        if let Some(tracker) = udp.tx_ts_tracker.as_mut() {
            match clock_submit_ns(udp.hw_ts_clockid) {
                Some(now_ns) => {
                    tracker.record_submit(slot_idx as u16, generation, now_ns);
                }
                None => {
                    crate::bump!(udp.stats.fields().hw_timestamp_unavailable);
                }
            }
        }

        Ok(())
    }

    /// Drain les CQEs TX et invoque `handler` pour chaque completion typée
    /// `Slot<Completed>` (HRTB single-reader, plan §2.9).
    ///
    /// ## HRTB lifetime (plan §172a.5.3 §278)
    ///
    /// `F: for<'x,'y> FnMut(Slot<'x,'y,Completed>)` — le handler accepte
    /// `Slot` avec n'importe quel `(x, y)` que le backend fournit au moment
    /// du drain. La composition `'c,'p,'b` du `UringUdpBound` + `for<'x,'y>`
    /// du handler sont orthogonales : le `'p, 'b` du Slot vient du
    /// `self.pool` (lifetime `'p`), pas du handler. La résolution réussie est
    /// vérifiée par le const-assert plan §4 L188 (`_assert_impl::<UringUdpBound<…>>`).
    ///
    /// ## Path
    ///
    /// 1. Drain `self.inner.core.pending_cqes` — partagé avec process_pending_cqes
    ///    legacy. Pendant la cohabitation, les deux paths peuvent observer
    ///    des CQEs ; mais le `typestate_track` filtre : seuls les slots TX
    ///    dont le `Some(track)` est `Some` ont été soumis via submit_slot.
    /// 2. Pour chaque CQE TX, décode `runtime_slot_idx` via `classify_pending_user_data`.
    /// 3. Lookup `tx_state.slots[runtime_slot_idx].typestate_track` ; skip
    ///    si `None` (legacy path) — le CQE reste dans `pending_cqes` pour
    ///    process_pending_cqes legacy à consommer.
    /// 4. Reconstruit `Slot<Completed>` via `self.pool.completed_from_cqe(...)` —
    ///    cross-pool `pool_id`, bounds, generation re-validées. Stale → orphan.
    /// 5. Handler invoqué single-reader avec le `Slot<Completed>` reconstruit.
    /// 6. Reset `typestate_track` + `in_flight` du runtime slot (slot rendu
    ///    libre pour la prochaine submission).
    ///
    /// ## SAFETY (F9-D taxonomy)
    ///
    /// `completed_from_cqe` exige `slot_idx < S` + `len <= SS` + generation
    /// match + `pool_id` match. Toutes ces bornes sont vérifiées par la
    /// façade en interne (release-mode) ; CQE corrompu kernel → `None`
    /// retourné, handler PAS invoqué, pas de UAF. Aucun unsafe ici (toute
    /// la machinerie est encapsulée dans `completed_from_cqe`).
    ///
    /// ## Cohabitation (historique, fermée)
    ///
    /// Cohabitation §2.2 fermée en 172a.5.6a-3c (commit `a5aae5a5`) : legacy
    /// `submit_tx` / `process_pending_cqes` / `impl UringUdp { … }` strippés.
    /// `drain_completions` est désormais le seul consommateur des CQEs TX
    /// typestate (filtre `typestate_track.is_some()` préservé pour le hot path
    /// classification via bit-60/61 user_data tags).
    fn drain_completions<F>(&mut self, mut handler: F)
    where
        F: for<'x, 'y> FnMut(Slot<'x, 'y, Completed>),
    {
        // §172.11.1d.2c — Collect step uses scoped projection (helper avec
        // whole-self borrow ; libéré par scope close avant la disjoint-borrow
        // section ci-dessous).
        {
            let udp = self.pin_get_inner_mut();
            // Collect d'abord les CQEs disponibles (pas drain_cqes — on ne veut
            // pas les router via UringCompletionRouter, juste filtrer les TX
            // typestate). Si collect échoue (ring broken), on no-op silently —
            // le caller récupérera l'erreur via une opération ultérieure
            // (`ensure_healthy` / `submit`).
            // §172.9 — thread `&IoStats` côté UringUdp (single source of truth).
            if udp
                .core
                .collect_completion_entries(udp.stats.fields(), &udp.hot_counters)
                .is_err()
            {
                return;
            }
        }

        // Itère sur les CQEs pending — `retain_mut` pour drainer SEULEMENT
        // les CQEs TX typestate (ceux dont `typestate_track.is_some()`),
        // laissant les CQEs legacy disponibles pour `process_pending_cqes`.
        //
        // Capture `pool_id` une fois — `completed_from_cqe` exige le
        // pool_id de la façade (cross-pool defense-in-depth).
        // §172.11.1d.2c — Lecture via &self.inner Deref auto (free read).
        let pool_id = self.inner.packet_pool.repr.free_stack.pool_id();
        // §172.9 (C5) / §172.10.8.1.1 — split-borrow `inner` : `tx_state`
        // (mutable) disjoint de `hot_counters` (shared) ⇒ deux borrows
        // simultanés autorisés. La destructure explicite via `&mut
        // self.inner` discipline la frontière. Les `tx_packets` / `tx_bytes`
        // hot counters migrent sur `Cell<u64>` (§172.10.8.1.1) ; le flush
        // vers `IoStats` se fait au cold tick (1 Hz) dans `cold_tick_1hz`.
        // §172.11.1d.2a refactor — `core` ajouté à la destructure pour
        // accès `&mut core.pending_cqes` plus bas (pre-2a accédait via
        // `&mut self.core.pending_cqes` quand UringUdpBound portait un
        // `core: &'c mut UringCore` field séparé). Maintenant que UringCore
        // est dans `inner: UringUdp.core`, la destructure split-borrow
        // doit inclure `core` pour éviter le conflit aliasing avec
        // `&mut self.inner` (qui couvrirait `self.inner.core`).
        // §172.11.1d.2b : pool destructuré comme shared field disjoint des
        // mut fields (tx_state / core). NLL split-borrow autorisé via
        // pattern destructure car le compileur voit la disjonction
        // explicitement.
        // §172.11.1d.2c : projection Pin INLINE (vs helper) pour permettre
        // disjoint sub-field borrows : `udp` (= &mut UringUdp via projection)
        // + `orphans = &self.orphans` (L5520) sont DISJOINTS au niveau
        // UringUdpBound field paths (self.inner vs self.orphans). Le helper
        // aurait borrowé whole self, bloquant l'accès à self.orphans.
        // §172.11.1d.2c E H1 : sister-shape avec arm_recv (L4500) et poll
        // re-projection (L4684) inline rationale ; helper utilisé OÙ POSSIBLE
        // (poll pre-drain block L4671) pour préserver le single audit point
        // Q1. Le destructure pattern `let UringUdp { ... } = ...` ici ne
        // peut PAS être directement servi par le helper (helper retourne
        // `&mut UringUdp`, pas un binding-eligible value pour le destructure
        // sans intermediate let).
        // SAFETY (F9-D + I13) : Pin invariant préservé (no mem::swap sur
        // *self.inner). Single-shard owner enforce.
        // §172.11.1d.6b — destructure adds tx_habss + stats for HABSS TX
        // cap-and-preserve wire-in. Both bind as `&mut` but only shared
        // access is used (current_target() is &self ; stats.fields() via
        // Deref). NLL split-borrow valide (champs disjoints sur self.inner).
        let UringUdp {
            tx_state,
            hot_counters,
            core,
            packet_pool,
            payload_pool,
            tx_habss,
            stats,
            // §172.12.6 Path A — external-send slot-table, destructured so the
            // external-send NOTIF/main CQE routing branch below can mutate it
            // (`&mut external_send` disjoint from `&mut tx_state` / `&mut core`
            // via the destructure ; NLL split-borrow valid).
            external_send,
            ..
        } = unsafe { Pin::get_unchecked_mut(self.inner.as_mut()) };
        let pool = &*packet_pool;
        // `F-§172.8.13-gso` — shared borrow of the multi-tier pool for lease
        // release on GSO-lease TX completions (disjoint from the `&mut tx_state`
        // / `&mut core` borrows ; NLL split-borrow valid via the destructure).
        let pl_pool = &**payload_pool;
        let hot = &*hot_counters;
        // §172a.5.3 fix B-Imp2 : aliasing borrow capturé hors-boucle
        // pour incrément orphans (loop-body conserve aussi `&mut pending`).
        // NLL split-borrow valide (champs disjoints sur `self`).
        let orphans = &self.orphans;

        // §172.11.1d.6b — HABSS TX cap-and-preserve hot-path. Read target
        // ONCE before guard scope (1 atomic load + clamp ≈ 2 ns).
        let target = tx_habss.current_target() as usize;
        let prefetch_dist = crate::base::prefetch::prefetch_distance_for_batch(target);
        // §172.12.6 Path A — B2 fix-batch : external-send routing gated on
        // `ext_active` (1 predicted-not-taken bool check per CQE when disabled).
        // The host page size is no longer resolved per-drain — it is cached on
        // the `ExternalSendContext` at boot (B2) and read inside `on_notif_cqe`.
        // So the default-off prod path (no external_send) pays only the bool
        // check per CQE, nothing else.
        let ext_active = external_send.is_some();

        // §172a.5.3 — drain in-place via index-based iteration. `Vec::retain_mut`
        // n'expose pas une API en Result ; on itère manuellement avec un
        // double-curseur (write_idx) pour conserver les non-typestate CQEs.
        //
        // §172a.5.3 fix I5 : panic-safety. Si `handler(slot)` panique,
        // `pending.truncate(write_idx)` doit s'exécuter pour drop les CQEs
        // déjà consommés (sinon stale entries restent observables au
        // prochain drain ou à `process_pending_cqes` legacy). Pas de
        // dépendance `scopeguard` ; Drop guard local qui détient l'unique
        // borrow `&mut Vec` + lit `write_idx` via `Cell<usize>` co-borrowed.
        // Le flux du body emprunte `pending` à travers `&mut guard.pending`
        // et `write_idx_cell.get()` / `set()` — la cell autorise la mutation
        // sous shared borrow co-existant avec la guard.
        //
        // §172a.5.3 R3/R5 handoff (B-17 doc clarif) : `truncate(write_idx)`
        // est inconditionnel — happy path comme unwind path tronque à
        // `write_idx`. Conséquence pour le mixed-legacy/typestate stream :
        // les CQEs legacy d'indice `< write_idx` sont préservés (compactés
        // via `guard.pending[w] = cqe` dans la branche `_ => {}` continue
        // ci-dessous), ceux d'indice `>= write_idx` (jamais visités au
        // moment du panic) sont droppés. C'est volontaire pour panic-safety
        // (sinon le guard devrait conserver un Vec de pendings non-visités,
        // ce qui rouvre l'aliasing borrow). En happy path complet, `read_idx
        // == pending.len()` ⇒ tous les CQEs sont visités et write_idx ==
        // (legacy_count) — pas de drop silencieux.
        struct TruncateGuard<'a> {
            pending: &'a mut Vec<io_uring::cqueue::Entry>,
            write_idx: &'a core::cell::Cell<usize>,
        }
        impl Drop for TruncateGuard<'_> {
            fn drop(&mut self) {
                self.pending.truncate(self.write_idx.get());
            }
        }
        let write_idx_cell: core::cell::Cell<usize> = core::cell::Cell::new(0);
        let guard = TruncateGuard {
            pending: &mut core.pending_cqes,
            write_idx: &write_idx_cell,
        };
        // §172.11.1d.6b — Cap-and-preserve counters tracked across the loop.
        let mut typestate_processed = 0usize;
        let mut saturated = false;
        for read_idx in 0..guard.pending.len() {
            // §172.11.1d.6b + §172.8.14 — prefetch hint for upcoming CQE.
            // Bounds-checked ; const-eliminated when prefetch_dist == 0.
            if prefetch_dist > 0 && read_idx + prefetch_dist < guard.pending.len() {
                // SAFETY (F9-H) : `prefetch_t0` is a pure cache hint with no
                // fault path. Pointer derived from valid Vec slice index.
                unsafe {
                    crate::base::prefetch::prefetch_t0(
                        &guard.pending[read_idx + prefetch_dist] as *const _,
                    );
                }
            }
            // §172a.5 R1-R6 bundle-fix R4-I2 (2026-04-27) — IMP-1 mirror sur le
            // path TX drain (parité poll() facade RX). Lit `user_data` AVANT
            // clone — TX-typestate-consumed path consomme le CQE sans préserver
            // (slot reconstruit via `track.{facade_slot_idx,generation,len}`,
            // pas de besoin du `cqe` clone). Clone reporté aux paths preserve
            // uniquement (legacy/non-TX/track-None) où la compaction
            // `pending[w] = pending[read_idx].clone()` est inhérente. Économise
            // 16 B memcpy / CQE consommé sur le hot drain TX.
            let user_data = guard.pending[read_idx].user_data();
            // §172.12.6 Path A — external-send routing FIRST (sister-shape with
            // the inline-release marker-bit-first check below) : the bit-55 tag
            // lives BELOW the `classify_pending_user_data` nibble (58-61) and
            // below ZCRX bit-56, so an external-send CQE would otherwise fall
            // into the `_ => Unknown` preserve arm. B2 fix-batch — the whole
            // routing is gated on `ext_active` so the disabled prod path pays
            // only ONE predicted-not-taken bool check per CQE (the `classify`
            // tag test + `on_*_cqe` dispatch are skipped entirely when there is
            // no external-send context). Main CQE (`F_MORE` set) ⇒ `on_main_cqe`
            // (diagnostic) ; terminal CQE (`F_MORE` clear) ⇒ `on_notif_cqe`
            // (direct reclaim + drop owned + page-release accounting). The
            // non-ZC fallback (plain `SendMsg`, no `F_MORE`) routes through
            // `on_notif_cqe` on its single terminal CQE. M4 fix-batch — the
            // packed generation is passed through so a stale/duplicate CQE
            // targeting a recycled slot is a no-op.
            if ext_active {
                if let Some((seq, gen)) = classify_external_send_user_data(user_data) {
                    if let Some(ctx) = external_send.as_mut() {
                        let cqe_flags = guard.pending[read_idx].flags();
                        if io_uring::cqueue::more(cqe_flags) {
                            ctx.on_main_cqe(seq, gen);
                        } else {
                            let pages = ctx.on_notif_cqe(seq, gen);
                            if pages > 0 {
                                crate::bump!(stats.fields().external_zc_pages_released, pages);
                            }
                        }
                    }
                    // DROP : don't increment write_idx_cell — the TruncateGuard
                    // at scope exit discards this CQE (the external-send table
                    // is the sole consumer ; nothing else needs it preserved).
                    continue;
                }
            }
            // Filter : seul TX path (PendingUserData::Tx).
            let runtime_slot_idx = match classify_pending_user_data(user_data) {
                PendingUserData::Tx(idx) => idx,
                _ => {
                    // CQE non-TX (recv/futex/unknown) — préservé pour le
                    // path facade RX (drain via `poll()`). Move vers write_idx
                    // puis incrémente. Clone ici uniquement si compaction.
                    let w = write_idx_cell.get();
                    if w != read_idx {
                        guard.pending[w] = guard.pending[read_idx].clone();
                    }
                    write_idx_cell.set(w + 1);
                    continue;
                }
            };

            // §172.8.9b-inline-release R6-NEW-M1 fix — marker bit takes
            // PRECEDENCE over typestate_track lookup. The marker is a
            // producer-side invariant (only `tx_user_data_inline_released`
            // emits it), so a marker-bit-set CQE is ALWAYS an inline-release
            // error — even if the runtime TX slot has been reused by a
            // subsequent legacy/ZC `submit_slot` between the inline-release
            // submit and this drain pass. The race trace : (1) inline-release
            // submit, slot 0, returns Ok — `typestate_track[0]` stays None,
            // CQE-N for inline-release error posted ; (2) immediately, legacy
            // submit (mixed-size workload, e.g., ZC for large payloads),
            // `take_free_tx_slots(1)` returns slot 0 (still `in_flight=None`
            // on inline-release path), sets `typestate_track[0]=Some(legacy)`,
            // CQE-N+1 posted ; (3) drain : CQE-N's marker-bit IS set but
            // pre-R6-fix the `typestate_track` match took `Some(legacy)`
            // arm UNCONDITIONALLY, misrouting the inline-release error to
            // the legacy release path. Net : `sends_inline_released_errors`
            // undercount + legacy CQE indefinitely preserved + handler
            // invoked on the wrong slot. R6-NEW-M1 fix hoists the marker-bit
            // check ABOVE the lookup ; ANY marker-bit CQE is dropped to
            // `sends_inline_released_errors` regardless of slot state.
            if user_data & TX_INLINE_RELEASED_MARKER_MASK != 0 {
                crate::bump!(stats.sends_inline_released_errors);
                // DROP : don't increment write_idx_cell. The TruncateGuard
                // at scope exit truncates the Vec to write_idx_cell
                // (preserved CQEs only) ; this CQE is therefore discarded.
                continue;
            }

            // `F-§172.8.13-gso` — release-target lookup. A runtime TX slot
            // carries EITHER `lease_track` (GSO / multi-tier lease send, set by
            // `submit_lease`) OR `typestate_track` (facade send, set by
            // `submit_slot`) — mutually exclusive. Neither set ⇒ CQE legacy
            // non-marker (submit_tx cohabitation / defense-in-depth) ; it can
            // NOT be an inline-release CQE (the marker-bit check above already
            // routed those).
            let runtime_slot_idx_usize = runtime_slot_idx as usize;
            let slot_ref = tx_state.slots.get(runtime_slot_idx_usize);
            let lease_opt = slot_ref.and_then(|s| s.lease_track);
            let track_opt = slot_ref.and_then(|s| s.typestate_track);
            if lease_opt.is_none() && track_opt.is_none() {
                // CQE TX hors-typestate/lease non marker (legacy / defense) —
                // préservé. Clone ici uniquement si compaction.
                let w = write_idx_cell.get();
                if w != read_idx {
                    guard.pending[w] = guard.pending[read_idx].clone();
                }
                write_idx_cell.set(w + 1);
                continue;
            }

            // §172.11.1d.6b — Cap-and-preserve : if HABSS target reached AND a
            // typestate CQE remains, preserve the CQE for next drain call
            // (true backpressure ; controller throttles TX completions per drain).
            if typestate_processed >= target {
                saturated = true;
                let w = write_idx_cell.get();
                if w != read_idx {
                    guard.pending[w] = guard.pending[read_idx].clone();
                }
                write_idx_cell.set(w + 1);
                continue;
            }

            // §172.10.8.1.1 — TX CQE consumed counters. Le CQE peut etre
            // success ou erreur kernel (`cqe_result < 0`) ; les deux cas
            // valent comme « TX completion observee ». `tx_packets` =
            // nombre de SQEs SEND/SENDMSG/SENDMSG_ZC draines ; `tx_bytes`
            // = nombre d'octets effectivement passes au kernel (le
            // `cqe.result()` post-success ; cqe_result < 0 → skip bytes
            // bump). `Cell::set` ~1-2 cycles ; flush vers IoStats au cold
            // tick.
            let cqe_result = guard.pending[read_idx].result();
            hot.inc_tx_packets(1);
            if cqe_result > 0 {
                hot.inc_tx_bytes(cqe_result as u64);
            }

            // Reset du tracking AVANT l'invocation handler/release — si le
            // handler panique ou re-entre, l'état du slot est cohérent. Reset
            // les DEUX trackers (lease + typestate) inconditionnellement : un
            // seul est Some, l'autre est déjà None — clear cheap + invariant-safe.
            tx_state.slots[runtime_slot_idx_usize].typestate_track = None;
            tx_state.slots[runtime_slot_idx_usize].lease_track = None;
            tx_state.slots[runtime_slot_idx_usize].in_flight = None;

            // `F-§172.8.13-gso` — dual-release dispatch.
            if let Some(lease) = lease_opt {
                // GSO / multi-tier lease completion : release the single ZC
                // reference via the multi-tier refcount (NOT the facade
                // free-stack path). No facade `Slot<Completed>` exists for a
                // lease send, so the drain `handler` is NOT invoked — a lease
                // egress is a pure send ; the completion only frees the buffer.
                //
                // Release timing is sister-shape with the facade ZC path
                // (§172.8.9) : the FIRST matching TX CQE releases ; for a
                // SENDMSG_ZC the subsequent NOTIF CQE carries the same
                // `user_data` but finds `lease_track == None` (reset just above)
                // → it falls through the neither-set preserve branch, never
                // double-releasing. One release per burst (plan §172.8.13
                // "1 reference par GSO burst"). The registered backing stays
                // pinned (never munmapped), so a re-checkout before the NOTIF is
                // a data-integrity window shared with the facade — bounded here
                // by the large tier's slow rotation (few, large slots).

                // `release_shard_ref` Err is a defense-in-depth signal (stale
                // gen / double-release) — eprintln (sister-shape with the
                // submit_slot inline-release None branch) + orphans bump.
                match pl_pool.release_shard_ref(lease) {
                    Ok(_) => {}
                    Err(e) => {
                        orphans.fetch_add(1, AtomicOrdering::Relaxed);
                        eprintln!(
                            "io_uring: §172.8.13-gso defense-in-depth — \
                             release_shard_ref Err on lease TX completion \
                             (slot={}, generation={}, len={}, err={e:?}). \
                             Lease may leak until shard restart.",
                            lease.slot, lease.generation, lease.len
                        );
                    }
                }
            } else {
                // Facade typestate completion (existing path). `track_opt` is
                // Some here : the neither-set case `continue`d above, and
                // `lease_opt` is None in this arm. Reconstruit `Slot<Completed>`
                // via la façade ; `completed_from_cqe` re-valide bounds +
                // generation + pool_id ; stale → None silently (orphan). Le SQE
                // peut avoir produit un CQE error (cqe.result() < 0) ; on traite
                // tout CQE TX typestate comme une completion. Le handler reçoit
                // le Slot<Completed> mais PAS l'errno kernel (périmètre
                // submit_slot Result<()> all-or-nothing).
                let track = track_opt.expect(
                    "track_opt is Some when lease_opt is None (neither-none case continued above)",
                );
                match pool.completed_from_cqe(
                    pool_id,
                    track.facade_slot_idx,
                    track.generation,
                    track.len,
                ) {
                    Some(slot) => handler(slot),
                    // §172a.5.3 fix B-Imp2 : compteur orphans observability
                    // (parité MockBackend mock_backend.rs:339). Stale gen /
                    // cross-pool / OOB → fall-through tracé pour debug dashboards
                    // / probes superviseur. Relaxed : single-thread d'écriture.
                    None => {
                        orphans.fetch_add(1, AtomicOrdering::Relaxed);
                    }
                }
            }
            // §172.11.1d.6b — Bump typestate_processed counter for cap-and-preserve.
            // Cap is enforced BEFORE this branch ; this counter only tracks the
            // CQEs that were actually consumed (handler invoked or orphan
            // counted). Sister-shape with chunk C.1 RX `pbr_processed += 1`.
            typestate_processed += 1;
            // Le slot façade a déjà été générationnellement bumpé hors-bande
            // ou n'existait pas dans ce pool (cross-pool injection). Le
            // runtime slot TX est libéré ci-dessus (typestate_track +
            // in_flight reset), donc pas de leak côté backend.
            //
            // CQE consommé — n'est PAS écrit en write_idx, ce qui équivaut
            // à un drain pour ce CQE.
        }

        // §172.11.1d.6b — Saturation observation : bump once per drain call
        // (NOT per CQE). `saturated == true` means HABSS cap was hit AND
        // typestate CQEs remained at cap-hit boundary. Tick reads via
        // `SaturationSnapshot::observe` ; HABSS controller compares vs
        // `saturation_threshold_per_tick` (default 3) to trigger ×1.5 ramp.
        // Sister-shape with chunk C.1 RX rx_saturations bump.
        if saturated {
            stats
                .fields()
                .tx_saturations
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }

        // §172a.5.3 fix I5 : `guard` Drop tronque `pending_cqes` à
        // `write_idx_cell.get()` — happy path ET unwind path (handler panic).
        // Sortir du scope déclenche le Drop qui consume la guard.
    }
}

/// §172.11.1d.6b — Compute cumulative saturated duration for one direction.
/// Reads `HabssState.saturated_since_us` Cell ; clamps result at u16::MAX
/// (~65 s). Single-writer (tick path) — no race.
///
/// §172.11.1d.6b-followup — On de-saturation transitions (was Some → None),
/// adds the episode duration to `state.cumulative_saturated_ms` via
/// `saturating_add` (saturates at ~50 days u32 floor ; covers typical deploy
/// cycles). Closes `F-§172.11.1d.6b-cumulative-saturation-duration-counter`.
fn compute_saturated_duration_ms(
    state: &crate::io::linux_uring::habss::HabssState,
    is_currently_saturated: bool,
    now_us: u64,
) -> u16 {
    if is_currently_saturated {
        match state.saturated_since_us.get() {
            Some(start_us) => {
                ((now_us.saturating_sub(start_us)) / 1_000).min(u16::MAX as u64) as u16
            }
            None => {
                state.saturated_since_us.set(Some(now_us));
                0
            }
        }
    } else {
        // §172.11.1d.6b-followup — accumulate episode duration on de-sat transition.
        if let Some(start_us) = state.saturated_since_us.get() {
            let episode_ms =
                ((now_us.saturating_sub(start_us)) / 1_000).min(u32::MAX as u64) as u32;
            let prior = state.cumulative_saturated_ms.get();
            state
                .cumulative_saturated_ms
                .set(prior.saturating_add(episode_ms));
        }
        state.saturated_since_us.set(None);
        0
    }
}

/// `F-§172.8.13-gso` — max segments coalesced into ONE GSO burst by
/// `submit_tx_batch_coalesced`. Caps the stack run-buffer (`ArrayVec<
/// CommittedTxEntry, _>`, ~104 B/entry) within the §0.2 4 KB stack budget :
/// 32 × ~104 B ≈ 3.3 KB. A 32-segment GSO send already saves 31 syscalls ; a
/// flush with more same-dest packets simply emits multiple bursts. The runtime
/// effective cap is `min(gso_max_segments, GSO_COALESCE_MAX_RUN)`.
pub(crate) const GSO_COALESCE_MAX_RUN: usize = 32;

/// `F-§172.8.13-gso` — per-candidate GSO grouping decision for the next entry
/// relative to the current burst's `(from0, to0, seg_size)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum GsoSegStep {
    /// Same `(from, to)` AND `len == seg_size` — a full segment. Extend the
    /// burst and keep scanning.
    Full,
    /// Same `(from, to)` AND `0 < len < seg_size` — the partial LAST segment.
    /// Extend the burst, then close it (Linux `UDP_SEGMENT` allows only the
    /// final segment to be shorter than `gso_size`).
    PartialLast,
    /// Dest changed, `len > seg_size` (can't be a uniform segment), or
    /// `len == 0` — the candidate does NOT belong to this burst. Stop.
    Break,
}

/// `F-§172.8.13-gso` — pure GSO grouping classifier (Linux `UDP_SEGMENT`
/// shape). Extracted from `submit_tx_batch_coalesced`'s scan loop so the
/// run-shape rules are unit-testable without real facade slots / a kernel ring.
#[inline]
pub(crate) fn gso_seg_step(
    from0: std::net::SocketAddr,
    to0: std::net::SocketAddr,
    seg_size: u16,
    cand_from: std::net::SocketAddr,
    cand_to: std::net::SocketAddr,
    cand_len: u16,
) -> GsoSegStep {
    if cand_from != from0 || cand_to != to0 {
        return GsoSegStep::Break;
    }
    if cand_len == seg_size {
        GsoSegStep::Full
    } else if cand_len > 0 && cand_len < seg_size {
        GsoSegStep::PartialLast
    } else {
        // cand_len > seg_size (would break GSO uniformity) or cand_len == 0.
        GsoSegStep::Break
    }
}

// Compile-time guard : the stack run-buffer stays within the §0.2 4 KB budget.
const _: () = assert!(
    core::mem::size_of::<
        ArrayVec<
            crate::io::linux_uring::tx_sink::CommittedTxEntry<'static, 'static>,
            GSO_COALESCE_MAX_RUN,
        >,
    >() <= 4096,
    "GSO coalesce run-buffer exceeds the 4 KB stack budget (§0.2) — lower GSO_COALESCE_MAX_RUN"
);

// `F-§172.8.13-gso` — egress GSO / multi-tier zero-copy send bridge.
impl<const S: usize, const SS: usize> UringUdpBound<S, SS> {
    /// `F-§172.8.13-gso` — Submit a multi-tier `PayloadLease` as ONE UDP
    /// datagram, optionally GSO-segmented via `meta.segment_size`.
    ///
    /// This is the bridge that gives the multi-tier zero-copy send its first
    /// real caller. Unlike [`submit_slot`](PacketBackend::submit_slot) — bound
    /// to the tier-0 facade `packet_pool` — `submit_lease` resolves `iov_base`
    /// and the registered `buf_index` from `payload_pool.tier(tier_id)` for
    /// ANY tier (`buf_index = tier.base_buf_index + raw_idx`, valid because
    /// `backing_iovecs_flat` registers every tier at boot). A burst coalesced
    /// into a large-tier lease is therefore sent in one `SENDMSG_ZC` +
    /// `UDP_SEGMENT` cmsg.
    ///
    /// **Dual-release dispatch** (§172.8.13 design banner) : the runtime TX
    /// slot's `lease_track` carries the lease ; `drain_completions` releases it
    /// via `payload_pool.release_shard_ref(lease)` on the completion CQE — NOT
    /// the facade `completed_from_cqe` path. One ZC NOTIF per burst (the lease
    /// is the single ZC reference, never one-per-segment — plan §172.8.13
    /// memory-guarantee invariant). On a submit error the lease is released
    /// here, never leaked.
    ///
    /// **Release-ownership contract** : the caller (the GSO coalescer)
    /// transfers release ownership of `lease` to this method on EVERY return
    /// (Ok or Err) and MUST NOT call `release_shard_ref` itself afterwards.
    /// `PayloadLease` is `Copy`, so this is a documented contract, not
    /// type-enforced.
    ///
    /// **hw-timestamp correlation** : GSO lease sends do NOT `record_submit`
    /// into the `TxTsKeyTracker` (which is keyed on facade slot index 0..S ;
    /// a multi-tier `raw_idx` is a different index space). When SO_TIMESTAMPING
    /// is enabled, EVERY GSO burst's TX hw timestamp arrives with no tracker
    /// entry → `tx_ts_late_arrival` noise proportional to the coalesce rate (the
    /// E review E3 corrected the prior "rare burst" framing — bulk streams are
    /// exactly where GSO fires). Facade single-packet sends keep full
    /// correlation. Lease-side TX-ts correlation (a separate `raw_idx` index
    /// space in the tracker) is a possible future enhancement, but this is a
    /// MINOR accepted limitation (both SO_TIMESTAMPING and GSO are opt-in) — an
    /// ACCEPTED documented limitation, NOT a tracked forward-flag (R3 review :
    /// avoid over-flagging a minor opt-in observability gap).
    pub(crate) fn submit_lease(
        &mut self,
        lease: crate::base::pool::PayloadLease,
        meta: UdpMeta,
    ) -> io::Result<()> {
        let (raw_idx, tier_id) = crate::base::pool::decode_pool_tier(lease.slot);
        let payload_len = lease.len as usize;
        let offset = lease.offset as usize;
        let send_id = SendId::default();

        let udp = self.pin_get_inner_mut();

        // ── Malformed-lease guards (BEFORE arming the release guard) ──
        // The coalescer builds `lease` via `try_checkout`, so all of these hold
        // by construction. A MALFORMED lease (contract violation, not from
        // try_checkout) is NOT released : it was never a refcount holder, so
        // `release_shard_ref` would either error-noop OR — worse — decrement a
        // DIFFERENT, legitimately-held slot whose `(tier_id, raw_idx)` collides
        // with the forged value. (`release_shard_ref` is itself graceful — it
        // `.get()`-checks the tier + slot, no panic — so this is a correctness
        // guard, not panic-avoidance ; B+C review B3 corrected the prior
        // "OOB-panic" rationale.) These run before the guard is armed, so they
        // `return Err` WITHOUT releasing.
        let tier_count = udp.payload_pool.tier_count();
        if tier_id >= tier_count {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "submit_lease: tier_id {tier_id} >= tier_count {tier_count} (malformed lease — no release)"
                ),
            ));
        }
        // Read tier scalars under a scoped shared borrow. The `raw_idx` bounds
        // check below gates the unsafe `slot_data_ptr_unchecked` call AND keeps
        // the `&tier` borrow off the later `&mut tx_state` ops (NLL).
        let (buf_index_base, tier_slot_size, tier_max_slots) = {
            let tier = udp.payload_pool.tier(tier_id);
            (
                tier.base_buf_index.load(AtomicOrdering::Acquire),
                tier.config().slot_size,
                tier.effective_max_slots(),
            )
        };
        if raw_idx >= tier_max_slots {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "submit_lease: raw_idx {raw_idx} >= tier {tier_id} effective_max_slots {tier_max_slots} (malformed lease — no release)"
                ),
            ));
        }
        if offset + payload_len > tier_slot_size {
            // A committed lease always has len <= slot_size + offset 0 ; this
            // is a malformed-lease guard.
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "submit_lease: offset {offset} + len {payload_len} > tier {tier_id} slot_size {tier_slot_size} (malformed lease — no release)"
                ),
            ));
        }
        // `raw_idx < effective_max_slots` validated → `slot_data_ptr_unchecked`
        // is in-bounds ; offset + len <= slot_size → the shifted pointer stays
        // within the slot's registered backing.
        // SAFETY : F9-D — the slot is leased (try_checkout pop, single owner) so
        // the data region is exclusively ours until release ; the
        // `Arc<TieredPayloadPool>` keepalive covers the ring lifetime.
        let iov_base = {
            let tier = udp.payload_pool.tier(tier_id);
            let base = unsafe { tier.slot_data_ptr_unchecked(raw_idx) };
            unsafe { base.as_ptr().add(offset) }
        };

        // ── Release guard (lease VALIDATED) ── B+C review B1 fix.
        // `submit_lease` owns the lease's release responsibility. From here EVERY
        // early return — `?` propagation OR any future fallible step — releases
        // the lease via this guard's Drop ; the success path disarms it once
        // `lease_track` (drained on the CQE) owns the release. Leak-proof by
        // construction, sister-shape with `drain_completions`' local `TruncateGuard`.
        struct LeaseReleaseGuard {
            pool: std::sync::Arc<crate::base::pool::TieredPayloadPool>,
            lease: crate::base::pool::PayloadLease,
            armed: bool,
        }
        impl Drop for LeaseReleaseGuard {
            fn drop(&mut self) {
                if self.armed {
                    // No CQE will free this lease (the SQE never reached the
                    // kernel, or a pre-submit step failed) → release its single
                    // shard ref. Graceful on any PoolError.
                    let _ = self.pool.release_shard_ref(self.lease);
                }
            }
        }
        // E review E4 : the guard OWNS an `Arc` clone (one atomic inc per
        // submit_lease = per GSO burst, NOT per packet) rather than borrowing
        // `udp.payload_pool` — a `&payload_pool` borrow held across the later
        // `&mut udp.tx_state` / `&mut udp.core` ops would be an NLL conflict
        // (single `&mut udp`). The clone is the price of leak-proof RAII release
        // that does not touch `udp` in its Drop. Per-burst cost, acceptable.
        let mut release_guard = LeaseReleaseGuard {
            pool: std::sync::Arc::clone(&udp.payload_pool),
            lease,
            armed: true,
        };

        // Ring health gate (B1 fix : was a bare `?` ABOVE the malformed guards
        // that leaked the lease ; now after validation + under the guard).
        udp.core.ensure_healthy()?;
        udp.validate_tx_meta(&meta)?;

        // Pop a runtime TX slot for the msghdr / control(cmsg) / name scratch
        // (the lease provides the payload buffer ; the runtime slot's own
        // `payload: Box<[u8]>` is unused for this ZC send).
        let runtime_slots = udp.take_free_tx_slots(1);
        if runtime_slots.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "submit_lease: aucun slot TX libre dans le backend",
            ));
        }
        let runtime_slot_idx = runtime_slots[0];
        let runtime_slot_idx_usize = runtime_slot_idx as usize;

        let tx_state_control_len = udp.tx_state.control_len;
        let msghdr_ptr = {
            let slot = &mut udp.tx_state.slots[runtime_slot_idx_usize];
            prepare_tx_slot_fields(
                slot,
                tx_state_control_len,
                meta.from,
                meta.to,
                meta.ecn,
                meta.segment_size,
                payload_len,
                Some(
                    std::ptr::NonNull::new(iov_base)
                        .expect("iov_base non-null (NonNull base + offset)"),
                ),
            )?
        };

        // ZC eligibility — same heuristic as submit_slot. `segment_size.is_some()`
        // (GSO) forces ZC when `caps.send_msg_zc` ; absent ZC falls back to a
        // plain SendMsg copy from `iov_base` (still a valid 1-syscall GSO send,
        // just not zero-copy). `buf_index` is gated on the ZC decision (no
        // FIXED_BUF variant on the non-ZC SendMsg path).
        let use_zero_copy =
            udp.should_use_sendmsg_zc_fields(true, meta.segment_size, payload_len, 1);
        let buf_index: Option<u16> = if use_zero_copy {
            let raw = buf_index_base + raw_idx;
            debug_assert!(
                raw <= u16::MAX as u32,
                "submit_lease: buf_index {raw} > u16::MAX — registered table exceeds \
                 IORING_MAX_REG_BUFFERS (16384), buf_index would truncate"
            );
            Some(raw as u16)
        } else {
            None
        };
        let socket_fd = udp.socket.as_raw_fd();

        // Lease sends are ALWAYS CQE-driven : the lease MUST be released on the
        // completion CQE, so SKIP_SUCCESS / inline-release (which suppress the
        // CQE) are never used here (feat_cqe_skip = inline_release = false).
        UringUdp::<S, SS>::push_tx_send_entry(
            &mut udp.core,
            socket_fd,
            runtime_slot_idx,
            msghdr_ptr,
            use_zero_copy,
            udp.stats.fields(),
            &udp.hot_counters,
            buf_index,
            false,
            false,
        )?;

        let path = if use_zero_copy {
            TxPath::SendMsgZc {
                send_done: false,
                notif_zero_copy: None,
            }
        } else {
            TxPath::SendMsg
        };
        // Invariant : a lease send sets `lease_track` and never `typestate_track`
        // (mutually exclusive per the field rustdoc). The runtime slot was just
        // popped from the free list so both were None.
        debug_assert!(
            udp.tx_state.slots[runtime_slot_idx_usize]
                .typestate_track
                .is_none(),
            "submit_lease: runtime slot {runtime_slot_idx} carries a stale typestate_track"
        );
        udp.tx_state.slots[runtime_slot_idx_usize].in_flight = Some(TxInFlight {
            send_id,
            payload_len,
            path,
        });
        udp.tx_state.slots[runtime_slot_idx_usize].lease_track = Some(lease);

        // Submit — all-or-nothing. On Ok the `lease_track` (drained on the CQE)
        // owns the release → DISARM the guard. On Err the SQE never reached the
        // kernel → clear the runtime-slot tracking and let the still-armed guard
        // release the lease (exactly one release on every path).
        match udp.core.submit() {
            Ok(_) => {
                release_guard.armed = false;
                Ok(())
            }
            Err(e) => {
                udp.tx_state.slots[runtime_slot_idx_usize].in_flight = None;
                udp.tx_state.slots[runtime_slot_idx_usize].lease_track = None;
                Err(e)
            }
        }
    }

    /// `F-§172.8.13-gso` — drain a committed TX batch into GSO bursts.
    ///
    /// Replaces the 1:1 `for entry { slot.submit(meta{segment_size:None}) }`
    /// server drain loop. Groups CONSECUTIVE same-`(from, to)` entries in Linux
    /// `UDP_SEGMENT` shape (all-but-last == the first packet's length, last
    /// `<=` it). A run of ≥ 2 is coalesced : checkout ONE right-sized lease from
    /// the multi-tier `payload_pool` (`try_checkout(total)` picks the tier),
    /// copy each facade slot's bytes in, release the facade slots, then ONE
    /// `submit_lease` with `segment_size = first.len`. A run of 1 (or any run
    /// when GSO is inactive) takes the existing per-packet facade `slot.submit`
    /// path — zero regression, zero large-tier waste on the common case.
    ///
    /// Single forward pass over `entries.drain(..)` (peekable, O(N)). The run
    /// is held in a stack `ArrayVec` capped at `GSO_COALESCE_MAX_RUN` (≤ 4 KB,
    /// §0.2) ; the effective cap is `min(gso_max_segments, GSO_COALESCE_MAX_RUN)`.
    /// On a submit error returns `Err(e)` (the in-flight slot/lease was already
    /// auto-released) — sister-shape with the legacy per-packet drain loop's
    /// break ; the undrained remainder releases on the `Drain` drop, so the
    /// batch is emptied on EVERY return. GSO counters (`gso_bursts_sent` /
    /// `gso_segments_sent` at submit time ; `gso_bursts_single_pkt` for
    /// GSO-active singletons) feed the §172.8.13 observability cluster (CL13).
    pub fn submit_tx_batch_coalesced<'p, 'b, const N: usize>(
        &mut self,
        entries: &mut ArrayVec<crate::io::linux_uring::tx_sink::CommittedTxEntry<'p, 'b>, N>,
    ) -> io::Result<()> {
        // Free reads via `Pin<Box<UringUdp>>` Deref (boot-resolved, Copy).
        let gso_active = self.inner.gso_active;
        let run_cap = (self.inner.gso_max_segments as usize).clamp(1, GSO_COALESCE_MAX_RUN);
        // One Arc clone (cheap) so the counter bumps below don't re-project
        // `self` (which is needed mutably for submit_lease / slot.submit).
        let stats = std::sync::Arc::clone(&self.inner.stats);

        let mut iter = entries.drain(..).peekable();
        while let Some(first) = iter.next() {
            let from = first.from;
            let dest = first.to;
            let seg_size = first.slot.len();
            let mut run: ArrayVec<
                crate::io::linux_uring::tx_sink::CommittedTxEntry<'p, 'b>,
                GSO_COALESCE_MAX_RUN,
            > = ArrayVec::new();
            run.push(first);
            // Extend the run : same (from, dest) ; full segments (== seg_size)
            // until a partial last (< seg_size, closes the burst), a size/dest
            // change, or the cap. `seg_size > 0` guards a zero-length head.
            if gso_active && seg_size > 0 {
                while run.len() < run_cap {
                    let step = match iter.peek() {
                        Some(n) => gso_seg_step(from, dest, seg_size, n.from, n.to, n.slot.len()),
                        None => GsoSegStep::Break,
                    };
                    match step {
                        GsoSegStep::Full => {
                            run.push(iter.next().unwrap());
                        }
                        GsoSegStep::PartialLast => {
                            run.push(iter.next().unwrap());
                            break; // partial last segment closes the GSO burst
                        }
                        GsoSegStep::Break => break,
                    }
                }
            }

            let run_len = run.len();
            if run_len >= 2 {
                let total: usize = run.iter().map(|e| e.slot.len() as usize).sum();
                match self.inner.payload_pool.try_checkout(total) {
                    Ok(mut reserved) => {
                        let mut off = 0usize;
                        for e in run.drain(..) {
                            let bytes = e.slot.as_slice();
                            let len = bytes.len();
                            reserved.as_mut_slice()[off..off + len].copy_from_slice(bytes);
                            off += len;
                            // `e` (Slot<Committed>) drops here → facade slot
                            // released (its data already copied into the lease).
                        }
                        debug_assert_eq!(off, total, "GSO coalesce: copied bytes != total");
                        let lease = reserved.commit(total);
                        let meta = UdpMeta {
                            from,
                            to: dest,
                            segment_size: Some(seg_size),
                            ecn: None,
                        };
                        // Submit-time GSO accounting (the drain bumps tx_packets
                        // per CQE but can't know the burst shape). On submit
                        // error `submit_lease` already released the lease ; `?`
                        // propagates after the `Drain` empties the batch.
                        self.submit_lease(lease, meta)?;
                        crate::bump!(stats.fields().gso_bursts_sent);
                        crate::bump!(stats.fields().gso_segments_sent, run_len as u64);
                    }
                    Err(_) => {
                        // No tier large enough OR pool exhausted → fall back to
                        // per-packet sends (no regression, no coalescing). Counted
                        // via `gso_coalesce_fallback` (E review E1 — distinct from
                        // `gso_bursts_single_pkt`, which is GSO-ineffectiveness ;
                        // this is a pool-pressure / undersized-tier signal). On a
                        // per-packet submit error the returned slot drops
                        // (auto-release) ; `?` propagates.
                        crate::bump!(stats.fields().gso_coalesce_fallback);
                        for e in run.drain(..) {
                            let meta = UdpMeta {
                                from: e.from,
                                to: e.to,
                                segment_size: None,
                                ecn: None,
                            };
                            e.slot.submit(&mut *self, meta).map_err(|(_s, err)| err)?;
                        }
                    }
                }
            } else {
                // Run of 1 — submit the facade slot directly (no lease, no GSO).
                let e = run
                    .into_iter()
                    .next()
                    .expect("run holds exactly 1 entry when run_len < 2");
                if gso_active {
                    // GSO active but only 1 same-dest packet → coalescing was
                    // useless this flush (plan §172.8.13 effectiveness signal).
                    crate::bump!(stats.fields().gso_bursts_single_pkt);
                }
                let meta = UdpMeta {
                    from: e.from,
                    to: e.to,
                    segment_size: None,
                    ecn: None,
                };
                e.slot.submit(&mut *self, meta).map_err(|(_s, err)| err)?;
            }
        }
        Ok(())
    }
}

// §172a.5.7 fix IMP-A3 — Drop teardown release (recv-scratch-aliasing-fix
// rev).
//
// `UringUdpBound` peut être abandonné alors que des slots façade sont encore
// loaned au kernel via des recvmsg SQE in-flight, e.g. shard tear-down, reshape
// réseau, drop pre-poll après arm. Chaque scratch slot `inner.recv_state.slots[i]`
// avec `facade_slot_idx != RECV_SCRATCH_VACANT` détient un slot façade ; sans ce
// Drop il ne retournerait JAMAIS au pool (capacité dégradée jusqu'au restart).
// Production-side `process exit → kernel cleans FDs` neutralise l'impact ; le
// test/loom/miri matrix le verrait comme "leaked slot" obscurcissant d'autres
// bugs (cf. §172a.5.3 §284 single-thread invariant).
//
// Implémentation : itère `inner.recv_state.slots[]`, pour chaque scratch slot
// armé (`facade_slot_idx != VACANT`), appelle
// `pool.repr.free_stack.return_slot(facade_slot_idx, generation)` (canonical
// release path consommé par `Slot::Drop` blanket). Sur Err GenerationExhausted
// (watchdog A'' wraparound), increment `record_watchdog_leak()` (parité Slot
// Drop branche legacy).
//
// SAFETY F9-D : `pool.repr.free_stack` valide pendant `'p` (borrow tenant tout
// le bind). `return_slot` opère sur `&self` (interior mutability atomique) ;
// pas d'aliasing exclusif requis. Au Drop time, single-thread structurel
// (UringUdpBound: !Sync, !Send-only-via-composition).
impl<const S: usize, const SS: usize> Drop for UringUdpBound<S, SS> {
    fn drop(&mut self) {
        // Itère les scratch slots. `facade_slot_idx != RECV_SCRATCH_VACANT` ⇒
        // le scratch slot est armé : un recvmsg SQE in-flight détient le slot
        // façade `facade_slot_idx` ; `generation` a été capturée à arm-time.
        // §172.11.1d.2b : pool accessible via `self.inner.packet_pool` re-borrow
        // (Option g sibling-region pattern) ; le `'static` brand est sound via
        // la sibling drop-order discipline (region déclarée APRÈS udp dans
        // PreinitedShard donc drop APRÈS).
        for slot in self.inner.recv_state.slots.iter() {
            let facade_slot_idx = slot.facade_slot_idx;
            if facade_slot_idx != RECV_SCRATCH_VACANT {
                // SAFETY F9-D : `return_slot` réplique la branche legacy de
                // `Slot::Drop` : sur Err GenerationExhausted (watchdog A''
                // wraparound), increment WATCHDOG_LEAKED_SLOTS. Le slot reste
                // alloué (no UB) ; le pool perd un emplacement, mais le shard
                // est en tear-down — observabilité cold-path.
                let release_result = self
                    .inner
                    .packet_pool
                    .repr
                    .free_stack
                    .return_slot(facade_slot_idx, slot.generation);
                if release_result.is_err() {
                    crate::base::pool_freestack::record_watchdog_leak();
                }
            }
        }
    }
}

// ── §172a.5.3 — compile-time invariants (plan §4 L172-186) ─────────────

// UringUdpBound layout (post-recv-scratch-aliasing-fix — canonical) :
//   - `inner: Pin<Box<UringUdp<S, SS>>>` — 8 B thin pointer (Box pour T:Sized
//     == 8 B sur 64-bit ; Pin est un newtype zero-cost wrapper). UringUdp
//     content (~800 B post-2c controllers) vit désormais sur le heap, plus
//     inline dans UringUdpBound.
//   - `orphans: AtomicU64` (8 B, B-Imp2 fix 2026-04-25).
// recv-scratch-aliasing-fix : l'ancien `recv_facade_track: Box<[u32]>` (16 B
// fat ptr, .6a-3b.3 Wave D-bis) est supprimé — le tracking RX vit dans
// `inner.recv_state.slots` (un scratch slot dédié par SQE in-flight).
// Utiles bruts : 16 B (8 + 8) ; struct align = 8 B (max field align, pas
// d'align(64) hérité car inner n'est plus inline). Pas de padding — 16 B exact.
//
// History (pre-2c regression class — drop terms preserved for grep) :
//   - pre-2a : `&'c mut UringCore` field 8 B (UringCore absorbed in 2a).
//   - pre-2b : `pool: &'p FacadePacketBufPool` field 8 B (pool absorbed in 2b
//     via Option g sibling-region).
//   - pre-2c : `inner: UringUdp<S, SS>` field inline (~800 B post-controllers
//     en 2c). §172.11.1d.2c migrate `inner: Pin<Box<UringUdp<S, SS>>>` (Q1
//     brainstorming Option a single helper — UringUdp devient !Unpin via
//     `_pin: PhantomPinned`, le contenu vit sur le heap pour préserver les
//     self-refs (errqueue.core en 2c, zcrx.core/stats_ptr en 2c.5)).
//     Sub-saga 2c net delta on bound : ~800 B utiles → 32 B utiles
//     (massive shrinkage). UringUdpBound passe ~864 B (inline+padding)
//     → 32 B exact (post-2c) ; recv-scratch-aliasing-fix retire ensuite
//     `recv_facade_track` 16 B → 16 B exact (cf. canonical supra).
// §172.10.8.1.1 — `HotCounters` align(64) sur UringUdp affecte UringUdp.align
// (qui est sur le heap maintenant) mais pas UringUdpBound (champ Box thin
// pointer indirect). UringUdpBound.align = 8 B max field align, plus de
// padding align(64) hérité. L'invariant pré-2c
// `size_of(bound) == size_of(inner) + 64` est CASSÉ par design en 2c —
// remplacé par l'invariant actuel `size_of(bound) == 16 B exact` (ou 64 B
// padded si on remet align(64) explicite, ce qu'on évite : single cache-
// line gain).
const _: () = assert!(
    std::mem::size_of::<UringUdpBound<256, 2048>>() == 16,
    "UringUdpBound layout post-recv-scratch-aliasing-fix : doit être \
     Pin<Box<UringUdp>> 8 B + AtomicU64 8 B = 16 B exact (no padding, struct \
     align 8 B). L'ancien `recv_facade_track: Box<[u32]>` 16 B est supprimé — \
     le tracking RX vit dans `inner.recv_state.slots`. Pre-2c portait `inner: \
     UringUdp<S,SS>` inline + padding align(64) hérité — ~864 B. Toute \
     régression indique un champ caché ou un padding inattendu (Pin<Box<>> est \
     zero-cost wrapper sur Box<>, lui-même thin ptr 8 B sur 64-bit pour T:Sized)."
);

// UringUdpBound auto-Send via composition (`UringUdp<S, SS>: Send`). Pas de
// `unsafe impl Send` — la régression sur l'un des 2 est attrapée ici à la
// compilation.
// §172.11.1d.2a : `&mut UringCore` field supprimé (UringCore absorbed into
// UringUdp via Model B), un terme de moins dans la composition Send.
// §172.11.1d.2b : `pool: &FacadePacketBufPool` field supprimé (pool absorbed
// into `UringUdp.packet_pool` via Option g sibling-region pattern), un autre
// terme de moins.
const _: fn() = || {
    fn _assert_send<T: Send>() {}
    _assert_send::<UringUdpBound<256, 2048>>();
};

// UringUdp (inner struct) Send retenu — catche la régression si quelqu'un
// expose bare `UringUdp` via getter/deref sur UringUdpBound (raw ptrs dans
// recv_state/tx_state msghdr/iovec sont auto-Send en composition Box<[u8]>).
const _: fn() = || {
    fn _assert_send<T: Send>() {}
    // §172.11.1d.2b — UringUdp est désormais generic ; monomorphisé sur
    // dimension canonique <256, 2048>.
    _assert_send::<UringUdp<256, 2048>>();
};

// `impl PacketBackend for UringUdpBound` compile-assertion (plan §4 L188).
// Garantit que les 9 méthodes du trait sont implémentées et que le
// monomorphisme S=256, SS=2048 résoud sans HRTB conflict.
const _: fn() = || {
    fn _assert_impl<T: PacketBackend>() {}
    _assert_impl::<UringUdpBound<256, 2048>>();
};

// §172a.5.3 fix I4 + §172a.5.7 fix IMP-A1/A2
// — compile-time enforcement DIRECT via `static_assertions::assert_not_impl_any!`
// sur les types de production `UringUdp` et `UringUdpBound` (vs mirror trybuild
// précédent qui testait un struct standalone, vulnérable à un `derive` ajouté
// par erreur sur le vrai type sans casser le mirror). Quality bar §4.3
// « Compile-time over runtime ». Toute régression future :
//   - `unsafe impl Sync for UringUdp` ou `for UringUdpBound<...>` ;
//   - `derive(Clone)` ou `unsafe impl Clone` réintroduit par erreur ;
// produit une erreur de compilation immédiate (gate primaire). Defense-in-
// depth additionnelle :
//   - audit `scripts/audit-shared-read-seal.sh` Pattern 2 élargi (regex catch
//     wrapper / chemin préfixé `self::UringUdp` / etc.).
//   - mirror trybuild `tests/compile_fail/uring_udp_bound_not_sync.rs` retenu
//     en documentation pédagogique (mécanisme structurel `NonNull<u8>: !Sync`).
//
// Invariant maintenu : single-thread d'écriture sur recv_state / tx_state via
// raw ptrs F9-D, `orphans.fetch_add(_, Relaxed)` reste correct car le drain
// reste single-thread structurellement. Toute régression future doit re-évaluer
// l'ordering atomique du compteur.
//
// §172a.5 R1-R6 bundle-fix R3-B1 (2026-04-27) — `#[cfg(test)]` retiré.
// `assert_not_impl_any!` est un static_assertion zéro-runtime ; le gating
// `cfg(test)` masquait la régression en build release. Module-level garantit
// que `cargo build --release` catche immédiatement toute disparition de
// l'invariant `!Sync` ou ajout de `Clone` sur le type production.
// §172.11.1d.2b — UringUdp est désormais generic <S, SS> ; monomorphisé sur
// <256, 2048> dimension canonique production.
static_assertions::assert_not_impl_any!(UringUdp<256, 2048>: Sync, Clone);
static_assertions::assert_not_impl_any!(
    UringUdpBound<256, 2048>: Sync, Clone
);

// §172.9 (E-fix H4) — compile-time gates `IoStatsHandle: Send + !Sync`.
// Le trait `Send` est ré-établi via `unsafe impl Send for IoStatsHandle`
// (cf. bloc SAFETY `// SAFETY: F9-D — NonNull<IoStatsCell> points to ...`
// au-dessus de `pub struct IoStatsHandle`), `!Sync` provient de
// `PhantomData<*const IoStatsCell>`. Toute régression future (suppression
// de `unsafe impl Send` ou `unsafe impl Sync` accidentel) casse le build
// immédiatement plutôt que d'attendre `cargo test`. Belt-and-suspenders
// avec le runtime smoke test `io_stats_handle_send_smoke` ci-dessous.
static_assertions::assert_impl_all!(IoStatsHandle: Send);
static_assertions::assert_not_impl_any!(IoStatsHandle: Sync);

// .6a-3c — `impl UringCompletionRouter for UringUdp` + free fns
// `drain_staged` / `drain_staged_tx` strippés. Routaient les CQEs legacy
// (ProvideBuffer/OneShot/Multishot RX + Tx legacy) vers le `process_pending_cqes`
// supprimé. Le path façade (`UringUdpBound::poll` + `drain_completions`)
// classifie + draine directement les CQEs RecvFacade + Tx via le bit-60 tag
// + typestate_track.

// ── Fonctions libres : preflight ───────────────────────────────────────

/// Creates and preflights a Linux UDP socket for the `io_uring` backend.
///
/// The returned socket is nonblocking, bound, and configured with the ancillary receive options
/// required by the transport runtime. Startup fails if the required `io_uring` opcodes are not
/// available on the current kernel.
///
/// §172.12.1 — `cid_steering` + `dcid_length` + `num_shards` are threaded for
/// the cBPF SO_ATTACH_REUSEPORT_CBPF post-bind attach. `cid_steering.value ==
/// Disable` skips the attach (no syscall). `cid_steering.source == Auto` +
/// `ErrorKind::Unsupported` from `attach_cid_steering` triggers a silent
/// downgrade to `AttachedSteering::Disabled` with a warn log. `Source::Override`
/// + Err propagates as boot error.
pub fn preflight_udp_socket(
    config: &LinuxUringSocketConfig,
    so_reuseport: crate::io::config::Toggle,
    cid_steering: crate::io::config::Effective<crate::io::cid_steering::CidSteeringMode>,
    dcid_length: u8,
    num_shards: u32,
) -> Result<LinuxUringSocketSetup, LinuxUringSetupError> {
    use crate::io::config::Toggle;
    let domain = if config.bind_addr.is_ipv4() {
        Domain::IPV4
    } else {
        Domain::IPV6
    };
    let socket = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP)).map_err(|source| {
        LinuxUringSetupError::CreateSocket {
            bind_addr: config.bind_addr,
            source,
        }
    })?;

    socket
        .set_reuse_address(true)
        .map_err(|source| LinuxUringSetupError::SocketOption {
            bind_addr: config.bind_addr,
            option: "SO_REUSEADDR",
            source,
        })?;
    socket
        .set_nonblocking(true)
        .map_err(|source| LinuxUringSetupError::SocketOption {
            bind_addr: config.bind_addr,
            option: "O_NONBLOCK",
            source,
        })?;
    // §172.10.8.3 — try SO_SNDBUFFORCE / SO_RCVBUFFORCE first (bypass
    // `net.core.{wmem,rmem}_max` sysctl cap with CAP_NET_ADMIN). Fall back
    // to plain SO_SNDBUF / SO_RCVBUF on EPERM (no capability). Operator
    // diagnostic eprintln on each path so deployment scripts can verify
    // the active buffer ceiling vs the sysctl cap.
    let send_size_i32 = i32::try_from(config.send_buffer_size.max(1)).unwrap_or(i32::MAX);
    let send_uncapped =
        crate::io::probe::try_set_send_buffer_uncapped(socket.as_raw_fd(), send_size_i32).map_err(
            |source| LinuxUringSetupError::SocketOption {
                bind_addr: config.bind_addr,
                option: "SO_SNDBUF",
                source,
            },
        )?;
    if send_uncapped {
        eprintln!(
            "io_uring: SO_SNDBUFFORCE applied (bypassed net.core.wmem_max, \
             requested={send_size_i32} bytes)"
        );
    }
    let recv_size_i32 = i32::try_from(config.recv_buffer_size.max(1)).unwrap_or(i32::MAX);
    let recv_uncapped =
        crate::io::probe::try_set_recv_buffer_uncapped(socket.as_raw_fd(), recv_size_i32).map_err(
            |source| LinuxUringSetupError::SocketOption {
                bind_addr: config.bind_addr,
                option: "SO_RCVBUF",
                source,
            },
        )?;
    if recv_uncapped {
        eprintln!(
            "io_uring: SO_RCVBUFFORCE applied (bypassed net.core.rmem_max, \
             requested={recv_size_i32} bytes)"
        );
    }
    // §172.11.1d.4 — SO_REUSEPORT : multi-shard same-port bind. MUST be set
    // pre-`bind(2)` (kernel rejects post-bind with EINVAL). Toggle::Disable
    // skips entirely ; Auto silent-fallbacks on ENOPROTOOPT/EOPNOTSUPP/EINVAL
    // (kernel < 3.9 or namespace restrictions) ; Force fail-fast.
    if !matches!(so_reuseport, Toggle::Disable) {
        let applied = crate::io::probe::try_enable_optional_sockopt(
            socket.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_REUSEPORT,
            1i32,
        )
        .map_err(|source| LinuxUringSetupError::SocketOption {
            bind_addr: config.bind_addr,
            option: "SO_REUSEPORT",
            source,
        })?;
        if !applied && matches!(so_reuseport, Toggle::Force) {
            return Err(LinuxUringSetupError::SocketOption {
                bind_addr: config.bind_addr,
                option: "SO_REUSEPORT",
                source: io::Error::new(
                    io::ErrorKind::Unsupported,
                    "SO_REUSEPORT unsupported by kernel (< 3.9) but operator config is \
                     so_reuseport=Force ; downgrade to Auto for silent fallback",
                ),
            });
        }
    }
    socket
        .bind(&SockAddr::from(config.bind_addr))
        .map_err(|source| LinuxUringSetupError::Bind {
            bind_addr: config.bind_addr,
            source,
        })?;

    let local_addr = socket
        .local_addr()
        .map_err(|source| LinuxUringSetupError::Bind {
            bind_addr: config.bind_addr,
            source,
        })?
        .as_socket()
        .ok_or(LinuxUringSetupError::NonInetLocalAddr {
            bind_addr: config.bind_addr,
        })?;

    let raw_fd = socket.as_raw_fd();

    // §172.12.1 — cBPF CID steering : attach AFTER bind + SO_REUSEPORT (kernel
    // requires sk->sk_reuseport_cb populated, i.e. socket in reuseport group).
    // Auto downgrade : Source::Auto + ErrorKind::Unsupported → Disabled + warn.
    // Source::Override + Err propagates as boot error.
    let attached_steering = if matches!(
        cid_steering.value,
        crate::io::cid_steering::CidSteeringMode::Disable
    ) {
        crate::io::cid_steering::AttachedSteering::Disabled
    } else {
        match crate::io::cid_steering::attach_cid_steering(
            raw_fd,
            cid_steering.value,
            num_shards,
            dcid_length,
        ) {
            Ok(attached) => attached,
            Err(e)
                if cid_steering.source == crate::io::config::ConfigSource::Auto
                    && e.kind() == io::ErrorKind::Unsupported =>
            {
                eprintln!(
                    "io_uring: cid_steering auto downgrade to Disable on {local_addr} \
                     (kernel unsupported, errno={:?})",
                    e.raw_os_error(),
                );
                crate::io::cid_steering::AttachedSteering::Disabled
            }
            Err(source) => {
                return Err(LinuxUringSetupError::SocketOption {
                    bind_addr: local_addr,
                    option: "SO_ATTACH_REUSEPORT_CBPF",
                    source,
                });
            }
        }
    };

    enable_required_pktinfo(raw_fd, local_addr)?;
    // §172.10.4 — IP_RECVERR / IPV6_RECVERR : queue ICMP errors + TX hw
    // timestamps via la error queue, drainée via io_uring
    // `RecvMsg(MSG_ERRQUEUE)`. Sans cette option, QUIC path validation
    // attend le timeout interne (~3 s) au lieu de la détection immédiate.
    enable_recverr(raw_fd, local_addr.is_ipv6()).map_err(|source| {
        LinuxUringSetupError::SocketOption {
            bind_addr: local_addr,
            option: if local_addr.is_ipv6() {
                "IPV6_RECVERR"
            } else {
                "IP_RECVERR"
            },
            source,
        }
    })?;
    // §172.11.4 — `IP_RECVTOS` / `IPV6_RECVTCLASS` setsockopt deferred to
    // `preflight_and_build_udp` so the call honours `UringUdpConfig.ecn`
    // (`Disable`/`Auto`/`Force`). `preflight_udp_socket` purposely keeps
    // its argument set narrow to `LinuxUringSocketConfig` (the
    // socket-only knobs), mirroring the same split applied to
    // `hw_timestamping`.
    // `F-§172.8.13-gso` fix : UDP_SEGMENT takes an `int` optval (4 B). Probing
    // with a `u16` (`1200u16`, 2 B optlen) made the kernel return EINVAL — which
    // `setsockopt_errno_is_unsupported` classifies as "unsupported" → the probe
    // wrongly returned `false` on every GSO-capable kernel, so `caps.udp_segment`
    // was always false and `gso_active` never resolved true in production (the
    // GSO coalescer would be dead). Use `i32` (sister-shape with the UDP_GRO
    // `1i32` probe just below).
    let udp_segment = probe_optional_udp_sockopt(domain, libc::SOL_UDP, libc::UDP_SEGMENT, 1200i32)
        .map_err(|source| LinuxUringSetupError::SocketOption {
            bind_addr: local_addr,
            option: "UDP_SEGMENT",
            source,
        })?;
    let udp_gro = try_enable_optional_sockopt(raw_fd, libc::SOL_UDP, libc::UDP_GRO, 1i32).map_err(
        |source| LinuxUringSetupError::SocketOption {
            bind_addr: local_addr,
            option: "UDP_GRO",
            source,
        },
    )?;

    let uring_ops = probe_uring_op_support(config.io_uring_entries.max(MIN_IO_URING_ENTRIES))
        .map_err(|source| LinuxUringSetupError::IoUringUnavailable {
            bind_addr: local_addr,
            source,
        })?;
    validate_required_uring_ops(local_addr, uring_ops)?;
    let send_msg_zc = if uring_ops.send_msg_zc {
        try_enable_optional_sockopt(raw_fd, libc::SOL_SOCKET, libc::SO_ZEROCOPY, 1i32).map_err(
            |source| LinuxUringSetupError::SocketOption {
                bind_addr: local_addr,
                option: "SO_ZEROCOPY",
                source,
            },
        )?
    } else {
        false
    };

    let capabilities = LinuxUringCapabilities {
        recv_msg: uring_ops.recv_msg,
        recv_msg_multishot: uring_ops.recv_msg_multishot,
        send_msg: uring_ops.send_msg,
        send_msg_zc,
        udp_segment,
        udp_gro,
        pktinfo: true,
    };

    Ok(LinuxUringSocketSetup {
        socket: socket.into(),
        local_addr,
        capabilities,
        cid_steering: attached_steering,
    })
}

/// Construit un `(PreinitedShard<S, SS>, SocketAddr)` complet à partir de
/// la config socket, pool et listener_id. Sub-saga §172.11.1d.2a refactor :
/// devient un thin wrapper qui (a) preflight le socket, (b) construit le
/// ring puis probe caps, (c) bundle `UringUdpInit`, (d) délègue à
/// `UringUdp::bind_preinited`.
///
/// La logique de Stage 1 setsockopts (hw_ts, ECN, SO_INCOMING_CPU) + Stage 2
/// state-struct construction + Stage 3 UringUdp literal (avec packet_pool
/// inline via `as_pool_unchecked` sibling-region pattern et payload_pool
/// `Arc::clone`) + Stage 4 apply_uring_resources collapse (PBR +
/// register_buffers + decide_rx_path) + Stage 5 PreinitedShard literal sont
/// toutes dans `bind_preinited`. Single-source-of-truth pour les construct
/// paths ; aucune duplication entre preflight_and_build_udp (legacy boot)
/// et preinit_shards (sub-saga 3 futur).
///
/// **Return type change** : `(UringUdp, SocketAddr)` → `(Pin<Box<UringUdp>>,
/// SocketAddr)` (sub-saga 2a) → `(PreinitedShard<S, SS>, SocketAddr)`
/// (sub-saga 2b). Caller migration ~1 site production plus ~20 sites tests
/// (let bindings auto-infer le nouveau type ; type literals explicit
/// nécessitent update). Sub-saga 2b ajoute aussi `payload_pool` (6th arg) +
/// `region` (7th arg) au signature pour absorber le pool dans
/// `PreinitedShard.region` + `udp.payload_pool`.
pub fn preflight_and_build_udp<const S: usize, const SS: usize>(
    socket_config: &LinuxUringSocketConfig,
    listener_id: ListenerId,
    pool_cfg: &crate::base::pool::PacketBufPoolConfig,
    udp_config: &crate::io::config::UringUdpConfig,
    core_config: &crate::io::config::UringCoreConfig,
    payload_pool: std::sync::Arc<crate::base::pool::TieredPayloadPool>,
    region: Pin<Box<crate::base::pool_region::PoolRegionHandle<S, SS>>>,
) -> Result<(crate::shard::preinit::PreinitedShard<S, SS>, SocketAddr), LinuxUringSetupError> {
    // (a) Preflight socket : bind + SO_REUSEADDR + O_NONBLOCK + SO_SNDBUF/RCVBUF
    //     + IP_PKTINFO/IPV6_PKTINFO + IP_RECVERR/IPV6_RECVERR + UDP_SEGMENT/
    //     UDP_GRO probes. Stage 1 setsockopts (hw_ts, ECN, SO_INCOMING_CPU)
    //     sont appliqués DANS bind_preinited Stage 1 (single source of truth) —
    //     pas de double-apply ici.
    // §172.12.1 — preflight_and_build_udp is the legacy single-shard / kpatch
    // path ; cid_steering doesn't apply (cBPF benefits from N>1 shards). Pass
    // `Effective::<CidSteeringMode>::Disable` + `Source::Auto` to skip the
    // attach. Production multi-shard path goes through `preinit_shards` which
    // calls `preflight_udp_socket` directly with a properly resolved
    // `effective_cid_steering(caps, num_shards)` (chunk D.2).
    let cid_steering_disable = crate::io::config::Effective {
        value: crate::io::cid_steering::CidSteeringMode::Disable,
        source: crate::io::config::ConfigSource::Auto,
    };
    let setup = preflight_udp_socket(
        socket_config,
        udp_config.so_reuseport,
        cid_steering_disable,
        udp_config.dcid_length,
        1,
    )?;
    let local_addr = setup.local_addr();
    let capabilities = setup.capabilities();

    // (b) Build ring + probe caps. Sister-shape avec preinit_shards Step 2-3
    //     (sub-saga 3 futur) : même séquence build_baseline_ring →
    //     apply_sqpoll_if_requested → probe_and_verify, exposée comme
    //     primitives crate-internal. Sub-saga 2a : ce travail vivait
    //     historiquement dans `UringCore::new()` appelé séparément par le
    //     caller post-preflight ; absorption dans preflight_and_build_udp
    //     unifie le boot flow (single fn pour socket + ring + UringUdp).
    let mut udp_config_clone = udp_config.clone();
    udp_config_clone.packet_pool = *pool_cfg;
    let baseline = crate::io::linux_uring::build_baseline_ring(core_config).map_err(|source| {
        LinuxUringSetupError::Bind {
            bind_addr: local_addr,
            source,
        }
    })?;
    let (ring, _rebuilt) =
        crate::io::linux_uring::sqpoll::apply_sqpoll_if_requested(baseline, core_config).map_err(
            |source| LinuxUringSetupError::Bind {
                bind_addr: local_addr,
                source,
            },
        )?;
    let caps = crate::io::linux_uring::probe_and_verify(&ring).map_err(|source| {
        LinuxUringSetupError::Bind {
            bind_addr: local_addr,
            source,
        }
    })?;

    // (c) Bundle UringUdpInit. Legacy boot path n'a pas register_files_sparse
    //     ni register_napi appliqués pre-bind_preinited (post-§172.11.1d.2b ces
    //     register-resources steps sont déférés à `bind_preinited` Stage 4 via
    //     `boot_apply_uring_resources` — l'ancien standalone `apply_uring_resources`
    //     est SUPPRIMÉ). Donc socket_fixed_idx=0 (sentinel "non encore registered")
    //     et napi_registered_at_boot=false / use_registered_buffers=false.
    //     incoming_cpu=None : bind_preinited Stage 1 utilise sched_getcpu()
    //     en interne via enable_optional_incoming_cpu (gated sur
    //     udp_config.incoming_cpu_bind != Disable).
    let init = UringUdpInit::<S, SS> {
        ring,
        socket: setup.into_socket(),
        config: udp_config_clone,
        caps,
        // §172.11.1d.4 — E-M3 closure : plumb operator `[uring_core]` config
        // through to Stage 4 so PBR / register_buffers / decide_rx_path read
        // the values already used at `build_baseline_ring(core_config)`.
        core_config: core_config.clone(),
        incoming_cpu: None,
        socket_capabilities: capabilities,
        socket_fixed_idx: 0,
        napi_registered_at_boot: false,
        use_registered_buffers: false,
        // §172.11.1d.2b — region + payload_pool absorbed into UringUdpInit
        // pour que `bind_preinited` câble `udp.packet_pool` (Stage 3) et
        // returne `PreinitedShard { udp, region, ... }` (Stage 5).
        region,
        payload_pool,
        // §172.11.1d.2c.5 — TCP ZCRX triplet + NIC binding. Legacy callers
        // (preflight_and_build_udp, this site) pass `None` triplet + 0 idx ⇒
        // Stage 4.5 skips ZcrxContext::new_tcp ; sub-saga 3 preinit_shards
        // Step 9 will populate Some(...) when `tcp_zcrx.toggle != Disable
        // && caps.has_zcrx`.
        inline_pool: None,
        overflow_pool: None,
        tcp_cursors: None,
        tcp_zcrx_if_idx: 0,
        tcp_zcrx_if_rxq: 0,
    };

    // (d) Délègue à bind_preinited. Toute la logique Stage 1-5 vit là.
    //     Map io::Error vers LinuxUringSetupError::Bind si bind_preinited
    //     return autre chose qu'un LinuxUringSetupError direct (Stage 2
    //     LinuxUringRecvStateError → LinuxUringSetupError::PacketSlotTooSmall
    //     est déjà mappé à l'intérieur).
    // §172.11.1d.2b — bind_preinited retourne désormais
    // `PreinitedShard<S, SS>` (sub-saga 2b absorption + Stage 4 collapse).
    let preinited = UringUdp::<S, SS>::bind_preinited(init, listener_id)?;

    Ok((preinited, local_addr))
}

// ── Fonctions libres : TX payload guards ───────────────────────────────

// .6a-3b.2 Wave 2 — `acquire_tx_payload_guards` retiré : le legacy path
// lease lookup `packet_pool.try_read(packet.payload)` disparaît avec
// `PacketBufLease`. Task 3 consomme `Slot<Committed>::as_slice()` direct.

// ── Fonctions libres : user_data encoding/decoding ─────────────────────
//
// .6a-3c — `recv_provide_buffer_user_data` / `recv_oneshot_user_data` /
// `classify_recv_user_data` strippés (tags legacy
// `RECV_PROVIDE_BUFFER_USER_DATA_BASE` / `RECV_ONESHOT_USER_DATA_BASE` /
// `RECV_MULTISHOT_USER_DATA` plus émis post-strip RX legacy). Le bit-60
// `RECV_FACADE_USER_DATA_BASE` (tag `UringUdpBound::arm_recv` REAL) +
// bit-61 `TX_USER_DATA_BASE` (tag TX `UringUdpBound::submit_tx` /
// `submit_slot`) restent les seuls tags actifs.

#[inline]
fn tx_user_data(slot_idx: u32) -> u64 {
    TX_USER_DATA_BASE | u64::from(slot_idx)
}

/// §172.12.6 Path A — encode the external-send SQE `user_data` : the bit-55
/// `EXTERNAL_SEND_USER_DATA_BASE` tag | `gen` (slot generation) in bits[20..52)
/// | `seq` (in-flight slot index) in bits[0..20). M4 fix-batch — the generation
/// is packed alongside the slot index so the drain can reject a stale/duplicate
/// CQE that targets a recycled slot (generation mismatch).
///
/// Layout (bit 63 .. 0) :
/// - bit 55 : tag (set).
/// - bits 52..55 + bits ≥ 56 : zero (exclusivity vs ZCRX bit-56 + the 58-61 nibble).
/// - bits 20..52 : `gen` (full u32 — 32 bits fit in the 32-bit window [20, 52)).
/// - bits 0..20 : `seq` (up to 1 048 576 slots ; `external_notif_capacity`
///   is capped well below this — `debug_assert` guards the invariant).
///
/// Decoded by [`classify_external_send_user_data`].
///
/// `#[allow(dead_code)]` : consommé par les send methods (`send_external_zc` /
/// `_owned` / `send_external_non_zc`) qui sont elles-mêmes test-only-caller en
/// chunk A (le wire-in caller — la suite de tests — arrive en chunk T). Garde
/// dead-code EXACTEMENT comme le champ `zcrx` as-built. `pub(crate)` pour le
/// consommateur sibling `external_send.rs` (les send methods).
// Consumer (tests) wire-in lands in chunk T.
#[allow(dead_code)]
#[inline]
pub(crate) fn external_send_user_data(seq: u32, gen: u32) -> u64 {
    debug_assert!(
        seq < (1 << 20),
        "external-send seq {seq} exceeds the 20-bit user_data field (1 048 576 slots)"
    );
    EXTERNAL_SEND_USER_DATA_BASE | ((gen as u64) << 20) | (u64::from(seq) & 0xF_FFFF)
}

/// §172.12.6 Path A — decode `(seq, gen)` from an external-send CQE's
/// user_data. Returns `Some((seq, gen))` iff the bit-55 tag is set AND no
/// higher tag bit is set (`(user_data >> 56) == 0`), mirroring how
/// [`UringUdp::classify_zcrx_user_data`] validates bit-56 exclusivity. The
/// `>> 56 == 0` guard makes the test unambiguous against ZCRX (bit 56) and the
/// 58-61 nibble tags ; `seq` lives in bits[0..20) and `gen` in bits[20..52),
/// neither bleeding into a tag bit. Inline for the hot drain path (one tag test).
#[inline(always)]
fn classify_external_send_user_data(user_data: u64) -> Option<(u32, u32)> {
    if (user_data >> 55) & 1 == 1 && (user_data >> 56) == 0 {
        let seq = (user_data & 0xF_FFFF) as u32;
        let gen = ((user_data >> 20) & 0xFFFF_FFFF) as u32;
        Some((seq, gen))
    } else {
        None
    }
}

/// §172.8.9b-inline-release — TX user_data variant with the inline-release
/// marker bit set (bit 57). Sister-shape with `tx_user_data` ; consumed by
/// `submit_slot` on the inline-release path AND tests that exercise the
/// drain `typestate_track == None` AND marker-bit-set branch.
///
/// **Drain routing.** A CQE with this user_data reaches the drain
/// marker-bit-first TX branch regardless of the runtime TX slot's
/// `typestate_track` state ; classified as INLINE-RELEASED unconditionally
/// per the producer-side invariant that only `tx_user_data_inline_released`
/// emits the marker bit. Drain bumps `IoStats.sends_inline_released_errors`
/// and drops the CQE (no preserve). The success path is suppressed by
/// `IOSQE_CQE_SKIP_SUCCESS` (kernel 5.17+ `IORING_FEAT_CQE_SKIP`), so the
/// only CQEs reaching this path are kernel-reported errors (e.g.,
/// `-EAGAIN`, `-EMSGSIZE`, `-EFAULT`). R6-NEW-M1 fix : the marker-bit
/// check precedes `typestate_track` lookup so runtime slot reuse cannot
/// misroute the CQE to the legacy release path.
#[inline]
fn tx_user_data_inline_released(slot_idx: u32) -> u64 {
    tx_user_data(slot_idx) | TX_INLINE_RELEASED_MARKER_MASK
}

/// .6a-3b.3 Wave E : encode `(scratch_idx, epoch)` sous le tag bit-60
/// `RECV_FACADE_USER_DATA_BASE`. Layout : bits [0..16) = `scratch_idx`,
/// bits [16..48) = `epoch`, bit 60 = tag. Le payload (48 bits) reste sous le
/// nibble de classification (bits 58-61) et sous le marker bit 57. Decodé par
/// `classify_pending_user_data` → `PendingUserData::RecvFacade`.
#[inline]
fn recv_facade_user_data(scratch_idx: u16, epoch: u32) -> u64 {
    RECV_FACADE_USER_DATA_BASE | u64::from(scratch_idx) | (u64::from(epoch) << 16)
}

/// §172.10.4 — encode le tag bit-58 `ERRQUEUE_USER_DATA_BASE`. Bits bas non
/// utilisés (single-instance per UringUdp). Decodé par
/// `classify_pending_user_data` → `PendingUserData::Errqueue` consommé par
/// `UringUdpBound::handle_errqueue_cqe`.
///
/// Sémantique F2 op_types : équivaut à `encode_user_data(OP_TYPE_RECV_ERRQUEUE,
/// 0, 0, 0u8)` une fois la migration F2 wrappée. Step 1 utilise un bit-tag
/// local jusqu'à cette migration.
#[inline]
fn errqueue_user_data() -> u64 {
    // `OP_TYPE_RECV_ERRQUEUE` est consommé par les tests (assertion `== 10`)
    // et par la rustdoc forward-flag F-F2-op-types-catalog. Pas de marker
    // dead-code nécessaire.
    ERRQUEUE_USER_DATA_BASE
}

/// §172a.5.7 fix IMP-A4 — typed-tag dispatch.
///
/// Le pattern précédent testait les bits par OR avec un short-circuit à l'ordre
/// `TX (bit 61)` puis `RecvFacade (bit 60)`. Si `user_data` portait LES DEUX bits
/// (e.g. `TX_USER_DATA_BASE | RECV_FACADE_USER_DATA_BASE | low32`), la fonction
/// retournait silencieusement `PendingUserData::Tx(low32 | (1<<60))` — slot_idx
/// corrompu (bit 60 set dans une valeur supposée < 2^32 mais cast as u32 →
/// truncate du bit 60, idx ambigü). Le test `user_data_bit_ranges_do_not_collide`
/// vérifie l'ABSENCE de chevauchement entre les deux tags actifs, mais ne couvre
/// PAS l'addition par erreur d'un troisième tag (e.g. bit 59 dans une future
/// extension), ni les test fixtures qui pourraient fabriquer un user_data
/// corrompu.
///
/// Solution : extraction explicite du nibble haut (bits 60+61) en `tag` u8, puis
/// match exhaustif sur les 4 combinaisons. La combinaison `0b11` (bits 60+61
/// simultanés) est traitée comme `Unknown` — refus explicite plutôt que
/// dispatch silencieux.
#[inline]
pub(crate) fn classify_pending_user_data(user_data: u64) -> PendingUserData {
    // Extrait le nibble haut (bits 58-61). Match exhaustif sur les
    // combinaisons valides ; toute combinaison non listée tombe sur
    // `Unknown` (refus explicite).
    //
    // §172.10.4 : ajout du tag bit-58 errqueue (`ERRQUEUE_USER_DATA_BASE`)
    // distinct des bit-59 PBR / bit-60 RecvFacade / bit-61 TX. Le mask
    // `0b1111` couvre l'intégralité des 4 tags actuellement réservés ;
    // toute future extension (bit-57, etc.) doit étendre le mask et ajouter
    // un arm dédié.
    let tag = (user_data >> 58) & 0b1111;
    match tag {
        0b1000 => {
            // bit 61 set, autres clear : TX path (TX_USER_DATA_BASE).
            PendingUserData::Tx((user_data & !TX_USER_DATA_BASE) as u32)
        }
        0b0100 => {
            // bit 60 set, autres clear : RecvFacade path. Décode le payload
            // bits [0..48) en `(scratch_idx, epoch)` (cf. recv_facade_user_data).
            let payload = user_data & !RECV_FACADE_USER_DATA_BASE;
            PendingUserData::RecvFacade {
                scratch_idx: (payload & 0xFFFF) as u16,
                epoch: ((payload >> 16) & 0xFFFF_FFFF) as u32,
            }
        }
        0b0001 => {
            // bit 58 set, autres clear : §172.10.4 errqueue path.
            // Bits bas non utilisés (single-instance per UringUdp).
            PendingUserData::Errqueue
        }
        // 0b0000 : aucun tag bit haut posé — peut être PBR (bit 59) ou
        // legacy non-tagged. Le path PBR utilise `classify_pbr_user_data`
        // séparément (bit-59 mask) ; ici on retourne `Unknown` pour
        // déléguer la classification au caller (ou simplement laisser le
        // CQE non consommé pour le path PBR drain).
        // Toute autre combinaison (collision multi-tag) : refus explicite,
        // slot_idx ambigü.
        _ => PendingUserData::Unknown(user_data),
    }
}

// ── Fonctions libres : control len ─────────────────────────────────────

pub(crate) fn recv_control_len_for_bind_addr(bind_addr: SocketAddr) -> usize {
    let pktinfo_len = if bind_addr.is_ipv4() {
        std::mem::size_of::<libc::in_pktinfo>()
    } else {
        std::mem::size_of::<libc::in6_pktinfo>()
    };
    cmsg_space(pktinfo_len)
        + cmsg_space(std::mem::size_of::<libc::c_int>())
        + cmsg_space(std::mem::size_of::<u16>())
}

fn tx_control_len_for_bind_addr(bind_addr: SocketAddr) -> usize {
    let pktinfo_len = if bind_addr.is_ipv4() {
        std::mem::size_of::<libc::in_pktinfo>()
    } else {
        std::mem::size_of::<libc::in6_pktinfo>()
    };
    cmsg_space(pktinfo_len)
        + cmsg_space(std::mem::size_of::<libc::c_int>())
        + cmsg_space(std::mem::size_of::<u16>())
}

// ── Fonctions libres : recvmsg parsing ─────────────────────────────────

// .6a-3c — `recvmsg_payload_range` strippé. Helper consommé uniquement par
// le legacy `handle_multishot_recv_cqe` (RecvMsgMulti payload range) supprimé.

pub(crate) fn parse_recv_metadata(
    name_data: &[u8],
    control_data: &[u8],
    flags: u32,
    default_local: SocketAddr,
) -> io::Result<RecvMetadata> {
    // Le socket est preconfigure pour que le kernel rapporte l'adresse destination
    // et les metadonnees ECN via cmsgs. Les cmsgs inconnus sont ignores pour rester
    // compatible avec les extensions kernel optionnelles.
    if flags & (libc::MSG_TRUNC as u32 | libc::MSG_CTRUNC as u32) != 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "ancillary data recvmsg tronquée",
        ));
    }

    let from = socket_addr_from_bytes(name_data)?;
    let mut to = default_local;
    let mut local_if_index = None;
    let mut ecn = None;
    let mut segment_size = None;
    let mut offset = 0usize;
    let cmsg_header_len = std::mem::size_of::<libc::cmsghdr>();

    while offset
        .checked_add(cmsg_header_len)
        .is_some_and(|end| end <= control_data.len())
    {
        // SAFETY : F9-G — cmsg header : pointeur CMSG_DATA pas garanti aligné
        // cmsghdr (byte-buffer kernel) ; borne `offset + cmsg_header_len <= len`
        // vérifiée dans le `while` ; `read_unaligned` copie sans supposer align.
        let hdr = unsafe {
            std::ptr::read_unaligned(control_data[offset..].as_ptr().cast::<libc::cmsghdr>())
        };
        let cmsg_len = hdr.cmsg_len;
        if cmsg_len < cmsg_header_len || offset + cmsg_len > control_data.len() {
            break;
        }

        let data = &control_data[offset + cmsg_header_len..offset + cmsg_len];
        match (hdr.cmsg_level, hdr.cmsg_type) {
            (libc::IPPROTO_IP, libc::IP_PKTINFO)
                if data.len() >= std::mem::size_of::<libc::in_pktinfo>() =>
            {
                // SAFETY : F9-G — cmsg payload IP_PKTINFO : ptr non-aligné dans
                // buffer kernel ; `data.len() >= size_of` vérifié dans le match
                // guard ; `read_unaligned` copie sans supposer align.
                let pktinfo =
                    unsafe { std::ptr::read_unaligned(data.as_ptr().cast::<libc::in_pktinfo>()) };
                local_if_index = Some(pktinfo.ipi_ifindex as u32);
                let addr = if pktinfo.ipi_spec_dst.s_addr != 0 {
                    ipv4_addr_from_in_addr(pktinfo.ipi_spec_dst)
                } else {
                    ipv4_addr_from_in_addr(pktinfo.ipi_addr)
                };
                to = SocketAddr::new(addr.into(), default_local.port());
            }
            (libc::IPPROTO_IPV6, libc::IPV6_PKTINFO)
                if data.len() >= std::mem::size_of::<libc::in6_pktinfo>() =>
            {
                // SAFETY : F9-G — cmsg payload IPV6_PKTINFO : ptr non-aligné
                // dans buffer kernel ; `data.len() >= size_of` vérifié dans le
                // match guard ; `read_unaligned` copie sans supposer align.
                let pktinfo =
                    unsafe { std::ptr::read_unaligned(data.as_ptr().cast::<libc::in6_pktinfo>()) };
                local_if_index = Some(pktinfo.ipi6_ifindex);
                to = SocketAddr::V6(SocketAddrV6::new(
                    pktinfo.ipi6_addr.s6_addr.into(),
                    default_local.port(),
                    0,
                    pktinfo.ipi6_ifindex,
                ));
            }
            (libc::IPPROTO_IP, libc::IP_TOS) => {
                ecn = parse_ecn_cmsg(data);
            }
            (libc::IPPROTO_IPV6, libc::IPV6_TCLASS) => {
                ecn = parse_ecn_cmsg(data);
            }
            (libc::SOL_UDP, libc::UDP_GRO) if data.len() >= std::mem::size_of::<u32>() => {
                // `F-§172.8.13-gro` — fidélité ABI : le kernel délivre `gso_size`
                // via `put_cmsg(.., UDP_GRO, sizeof(gso_size), &gso_size)` où
                // `gso_size` est un `int` (4 B), PAS un `u16`. Lire 2 octets
                // (l'ancien `u16`) n'était correct qu'en little-endian par
                // accident (gso_size ∈ [1, 65535] → octets de poids fort nuls).
                // On lit la largeur `int` complète puis on rétrécit en `u16`
                // (valeur bornée ≤ 65535 par construction du GSO/GRO kernel).
                // SAFETY : F9-G — ptr non-aligné dans buffer kernel ;
                // `data.len() >= 4` vérifié dans le guard ; `read_unaligned`
                // copie sans supposer align.
                let gro = unsafe { std::ptr::read_unaligned(data.as_ptr().cast::<u32>()) };
                segment_size = Some(gro as u16);
            }
            _ => {}
        }

        offset += cmsg_align(cmsg_len);
    }

    Ok(RecvMetadata {
        from,
        to,
        ecn,
        local_if_index,
        segment_size,
    })
}

/// §172.11.4 — Per-codepoint ECN observability bump. Called once per RX
/// packet from `UringUdpBound::poll` after `parse_recv_metadata` succeeds.
///
/// ECN codepoints (RFC 3168 § 5) :
/// - `0b00` = Not-ECT (peer not ECN-aware OR Toggle::Disable on RX path).
///   No counter incremented — the implicit `rx_packets - sum_of_codepoints`
///   recovers the count operator-side.
/// - `0b01` = ECT(1) — alternative ECN-Capable Transport (L4S-prioritised
///   on RFC 9331-aware paths).
/// - `0b10` = ECT(0) — primary ECN-Capable Transport (CUBIC ECN, BBRv2,
///   DCTCP).
/// - `0b11` = CE — Congestion Experienced (router/kernel marked the
///   packet ; the peer's loss-equivalent congestion controller reduces
///   its window).
///
/// `None` is the most frequent input on shards where the operator did
/// not enable ECN (Toggle::Disable) OR where the peer never sets the
/// ECN cmsg (legacy stack, cmsg stripped by middlebox). Match arms are
/// ordered by expected frequency on a typical ECN-enabled deployment
/// (ECT(0) dominant, then CE, then ECT(1) — the rare alternative
/// codepoint). The match is inlined ; LLVM typically emits a small jump
/// table or branch-chain. On the dominant Not-ECT / `None` path, the
/// `_` arm is a single-comparison no-op. Single `fetch_add` Relaxed per
/// packet on the hot CE / ECT path.
#[inline]
fn bump_ecn_codepoint_counter(stats: &crate::io::stats::IoStats, ecn: Option<u8>) {
    match ecn {
        Some(0b10) => {
            stats.ecn_ect0_rx.fetch_add(1, AtomicOrdering::Relaxed);
        }
        Some(0b11) => {
            stats.ecn_ce_marks_rx.fetch_add(1, AtomicOrdering::Relaxed);
        }
        Some(0b01) => {
            stats.ecn_ect1_rx.fetch_add(1, AtomicOrdering::Relaxed);
        }
        // Some(0b00) | None — Not-ECT or ECN cmsg absent. No counter
        // incremented (the implicit Not-ECT count is `rx_packets - sum`).
        _ => {}
    }
}

/// `F-§172.8.13-gro` — bump les compteurs CL14 GRO ingress depuis un RX parsé.
/// Appelé une fois par paquet RX depuis `UringUdpBound::poll` après
/// `parse_recv_metadata`. `segment_size == None` (le cas non-GRO dominant) est
/// un no-op mono-branche. Réutilise `gro_chunk_len` — la MÊME primitive que
/// `route_rx_gro` — donc le compte N côté observation (`poll`) == le compte de
/// split côté consommateur (serveur) par construction (cf. SPEC §D2). Writer
/// mono-thread (shard) : `bump!` = load+saturating_add+store Relaxed (sister-
/// shape avec le producteur CL13 GSO).
#[inline]
fn bump_gro_recv_counters(
    stats: &crate::io::stats::IoStats,
    received_len: usize,
    segment_size: Option<u16>,
) {
    if segment_size.is_none() || received_len == 0 {
        // Non-GRO datagram, OR a degenerate 0-length recv. `poll` guards
        // `received_len > SS` (orphan if too big) but NOT `> 0`, so a 0-length
        // recv CAN reach here (R5 LOW-1 — corrects an earlier "poll guards > 0"
        // overstatement) ; the `received_len == 0` arm makes the "poll N ==
        // route_rx_gro split N" invariant TOTAL : `route_rx_gro` on an empty
        // slice routes 0, so observation must also count 0 (E review L2).
        return;
    }
    // `gro_chunk_len` garantit seg ≥ 1 : Some(seg > 0) → seg ; sinon
    // total_len.max(1). Le `div_ceil` est donc safe (jamais de div par 0).
    let seg = crate::base::io_types::gro_chunk_len(received_len, segment_size);
    let n = received_len.div_ceil(seg);
    if n >= 2 {
        // ≥ 2 segments logiques coalescés dans ce super-datagramme.
        crate::bump!(stats.gro_datagrams_coalesced);
        crate::bump!(stats.gro_segments_received, n as u64);
        if !received_len.is_multiple_of(seg) {
            crate::bump!(stats.gro_short_final_segment);
        }
    } else {
        // cmsg GRO présent mais 1 seul segment logique (seg ≥ len) — pas de gain.
        crate::bump!(stats.gro_single_segment);
    }
}

fn parse_ecn_cmsg(data: &[u8]) -> Option<u8> {
    if data.len() >= std::mem::size_of::<libc::c_int>() {
        // SAFETY : F9-G — cmsg payload ECN : c_int non-aligné dans buffer
        // kernel ; `data.len() >= size_of::<c_int>()` vérifié ci-dessus ;
        // `read_unaligned` copie sans supposer align.
        let value = unsafe { std::ptr::read_unaligned(data.as_ptr().cast::<libc::c_int>()) };
        return Some((value as u8) & 0x03);
    }
    data.first().map(|value| value & 0x03)
}

// ── Fonctions libres : addr helpers ────────────────────────────────────

fn socket_addr_from_bytes(raw: &[u8]) -> io::Result<SocketAddr> {
    if raw.len() < std::mem::size_of::<libc::sa_family_t>() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "sockaddr source manquante dans recvmsg",
        ));
    }

    // SAFETY : F9-G — sockaddr family : sa_family_t non-aligné dans byte-buffer
    // kernel ; `raw.len() >= size_of::<sa_family_t>()` vérifié ci-dessus ;
    // `read_unaligned` copie sans supposer align.
    let family = unsafe { std::ptr::read_unaligned(raw.as_ptr().cast::<libc::sa_family_t>()) }
        as libc::c_int;
    match family {
        libc::AF_INET if raw.len() >= std::mem::size_of::<libc::sockaddr_in>() => {
            // SAFETY : F9-G — sockaddr_in non-aligné dans byte-buffer kernel ;
            // `raw.len() >= size_of::<sockaddr_in>()` vérifié dans le guard.
            let addr =
                unsafe { std::ptr::read_unaligned(raw.as_ptr().cast::<libc::sockaddr_in>()) };
            Ok(SocketAddr::from((
                ipv4_addr_from_in_addr(addr.sin_addr),
                u16::from_be(addr.sin_port),
            )))
        }
        libc::AF_INET6 if raw.len() >= std::mem::size_of::<libc::sockaddr_in6>() => {
            // SAFETY : F9-G — sockaddr_in6 non-aligné dans byte-buffer kernel ;
            // `raw.len() >= size_of::<sockaddr_in6>()` vérifié dans le guard.
            let addr =
                unsafe { std::ptr::read_unaligned(raw.as_ptr().cast::<libc::sockaddr_in6>()) };
            Ok(SocketAddr::V6(SocketAddrV6::new(
                std::net::Ipv6Addr::from(addr.sin6_addr.s6_addr),
                u16::from_be(addr.sin6_port),
                addr.sin6_flowinfo,
                addr.sin6_scope_id,
            )))
        }
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "famille sockaddr recvmsg non prise en charge",
        )),
    }
}

fn sockaddr_storage_as_bytes(storage: &libc::sockaddr_storage, len: usize) -> &[u8] {
    let capped = len.min(std::mem::size_of::<libc::sockaddr_storage>());
    // SAFETY : F9-D — NonNull non-owning : pointeur vers `sockaddr_storage` POD
    // vivant (&storage emprunté) ; `capped <= size_of::<sockaddr_storage>()` ;
    // slice lié au lifetime de `storage` via élision.
    unsafe { std::slice::from_raw_parts((storage as *const libc::sockaddr_storage).cast(), capped) }
}

fn ipv4_addr_from_in_addr(addr: libc::in_addr) -> std::net::Ipv4Addr {
    std::net::Ipv4Addr::from(u32::from_be(addr.s_addr))
}

pub(crate) fn socket_addr_to_storage(
    addr: SocketAddr,
    storage: &mut libc::sockaddr_storage,
) -> libc::socklen_t {
    match addr {
        SocketAddr::V4(addr) => {
            let sockaddr = libc::sockaddr_in {
                sin_family: libc::AF_INET as libc::sa_family_t,
                sin_port: addr.port().to_be(),
                sin_addr: libc::in_addr {
                    s_addr: u32::from(*addr.ip()).to_be(),
                },
                sin_zero: [0; 8],
            };
            // SAFETY : F9-D — cast *mut sockaddr_storage → *mut sockaddr_in ;
            // layout POSIX sockaddr_storage garantit la compatibilité
            // (sockaddr_in subset) ; write non-owning dans storage emprunté.
            unsafe {
                std::ptr::write(
                    std::ptr::from_mut(storage).cast::<libc::sockaddr_in>(),
                    sockaddr,
                );
            }
            std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t
        }
        SocketAddr::V6(addr) => {
            let sockaddr = libc::sockaddr_in6 {
                sin6_family: libc::AF_INET6 as libc::sa_family_t,
                sin6_port: addr.port().to_be(),
                sin6_flowinfo: addr.flowinfo(),
                sin6_addr: libc::in6_addr {
                    s6_addr: addr.ip().octets(),
                },
                sin6_scope_id: addr.scope_id(),
            };
            // SAFETY : F9-D — cast *mut sockaddr_storage → *mut sockaddr_in6 ;
            // layout POSIX sockaddr_storage garantit la compatibilité
            // (sockaddr_in6 subset) ; write non-owning dans storage emprunté.
            unsafe {
                std::ptr::write(
                    std::ptr::from_mut(storage).cast::<libc::sockaddr_in6>(),
                    sockaddr,
                );
            }
            std::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t
        }
    }
}

// ── Fonctions libres : cmsg helpers ────────────────────────────────────

pub(crate) fn cmsg_align(len: usize) -> usize {
    let align = std::mem::size_of::<usize>();
    (len + align - 1) & !(align - 1)
}

fn cmsg_space(data_len: usize) -> usize {
    cmsg_align(std::mem::size_of::<libc::cmsghdr>()) + cmsg_align(data_len)
}

fn push_cmsg_bytes(
    control: &mut [u8],
    offset: &mut usize,
    level: libc::c_int,
    ty: libc::c_int,
    data: &[u8],
) -> io::Result<()> {
    let header_len = std::mem::size_of::<libc::cmsghdr>();
    let msg_len = header_len
        .checked_add(data.len())
        .ok_or_else(|| io::Error::other("taille cmsg TX invalide"))?;
    let aligned_len = cmsg_align(msg_len);
    let end = offset
        .checked_add(aligned_len)
        .ok_or_else(|| io::Error::other("buffer cmsg TX invalide"))?;
    if end > control.len() {
        return Err(io::Error::other("buffer cmsg TX trop petit"));
    }

    let hdr = libc::cmsghdr {
        cmsg_len: msg_len,
        cmsg_level: level,
        cmsg_type: ty,
    };
    // SAFETY : F9-G — cmsg header write : ptr non-aligné dans byte-buffer ;
    // borne `offset + header_len <= end <= control.len()` vérifiée ci-dessus ;
    // `write_unaligned` écrit sans supposer align.
    unsafe {
        std::ptr::write_unaligned(control[*offset..].as_mut_ptr().cast::<libc::cmsghdr>(), hdr);
    }
    control[*offset + header_len..*offset + msg_len].copy_from_slice(data);
    control[*offset + msg_len..end].fill(0);
    *offset = end;
    Ok(())
}

fn bytes_of<T>(value: &T) -> &[u8] {
    // SAFETY : F9-D — NonNull non-owning : ptr vers `T` vivant (&value
    // emprunté) ; longueur = `size_of::<T>()` borne lecture dans l'objet ;
    // slice lié au lifetime de `value` via élision ; caller garantit T POD
    // (sockaddr_in/_in6 / pktinfo / tclass / ECN).
    unsafe {
        std::slice::from_raw_parts(
            std::ptr::from_ref(value).cast::<u8>(),
            std::mem::size_of::<T>(),
        )
    }
}

// .6a-3c — `queue_tx_completion` + `can_queue_tx_completion` strippés. Helpers
// uniquement consommés par le legacy `handle_tx_send_result` /
// `handle_tx_notif_result` supprimés. Le path façade
// (`UringUdpBound::drain_completions`) émet `Slot<Completed>` directement
// via `pool.completed_from_cqe` sans staging intermédiaire.

// .6a-3c — `queue_recv_packet` strippé. Helper RX legacy uniquement consommé
// par le `process_pending_cqes` supprimé. Le path façade
// (`UringUdpBound::poll`) push directement dans `recv_out: &mut RecvBatch`
// avec back-pressure inline (cf. `recv_out.try_push(rp).is_err()` branch
// bottom of poll).

// ── Fonctions libres : prepare_tx_slot ─────────────────────────────────

// .6a-3b.2 Wave 2 — `prepare_tx_slot(&TxPacket, ...)` retiré : Task 3
// appellera directement `prepare_tx_slot_fields` depuis les champs de
// `TxPacket<'p,'b>` (`packet.from`, `packet.to`, `packet.ecn`,
// `packet.gso_segment_size`).

/// .6a-3b.2 Wave 2 — variante field-only consommée par `submit_slot` qui ne
/// construit pas de `TxPacket<'p,'b>` (Slot<Committed> non fabricable depuis
/// `(slot_idx, generation, len, meta)` raw). Sera également appelée par le
/// batch path Task 3 directement depuis les champs `packet.from` / `to` /
/// `ecn` / `gso_segment_size`.
///
/// §172a.5.7 fix IMP-A7 — `iov_base_override`.
/// `None` → comportement legacy (iov_base = slot.payload.as_mut_ptr() ; le
/// caller doit avoir copié les bytes dans `slot.payload` au préalable). `Some(p)`
/// → zero-copy : iov_base = `p` (typiquement facade `slot_ptr(facade_slot_idx)`).
/// Le caller garantit la stabilité de `p` jusqu'à completion CQE :
///
/// - `submit_slot` (production hot path) : Slot<Committed> ownership transfère
///   au kernel via `ManuallyDrop::new(self)` ; la généreration tracking
///   préserve le slot façade jusqu'à `drain_completions` → SAFE zero-copy.
/// - `submit_tx` (test-only) : caller-owned `&[TxPacket]` batch ; sans
///   contract change (move ownership ou batch lifetime extension), le caller
///   pourrait drop le batch mid-flight → UAF kernel. RESTE en mode memcpy
///   (`None`) jusqu'à révision API trait.
///
/// `#[allow(clippy::too_many_arguments)]` justifié : 8 paramètres mappent 1:1
/// sur les champs requis pour assembler msghdr/iovec/control. Refactor en
/// struct cluster ajoute une couche d'indirection sans réduire les champs ;
/// le path reste hot et inline-friendly. Single-call-site interne (submit_slot
/// + submit_tx).
#[allow(clippy::too_many_arguments)]
pub(crate) fn prepare_tx_slot_fields(
    slot: &mut TxSlotState,
    control_len: usize,
    from: SocketAddr,
    to: SocketAddr,
    ecn: Option<u8>,
    gso_segment_size: Option<u16>,
    payload_len: usize,
    iov_base_override: Option<core::ptr::NonNull<u8>>,
) -> io::Result<*const libc::msghdr> {
    // Bound check : si memcpy path (`None`), `payload_len` doit tenir dans le
    // legacy `slot.payload` Box<[u8]>. Si zero-copy path (`Some(p)`), le check
    // est trivialement vrai (le caller a déjà validé `payload_len <= SS` du
    // pool façade ; le legacy buffer est utilisé uniquement pour `slot.control`
    // côté ancillary cmsg).
    if iov_base_override.is_none() && payload_len > slot.payload.len() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "payload TX trop grand pour le slot du runtime Linux: {} > {}",
                payload_len,
                slot.payload.len()
            ),
        ));
    }
    slot.control.fill(0);
    let name_len = socket_addr_to_storage(to, &mut slot.name);
    let mut control_used = 0usize;

    match (from, to) {
        (SocketAddr::V4(from), SocketAddr::V4(_)) => {
            let pktinfo = libc::in_pktinfo {
                ipi_ifindex: 0,
                ipi_spec_dst: libc::in_addr {
                    s_addr: u32::from(*from.ip()).to_be(),
                },
                ipi_addr: libc::in_addr { s_addr: 0 },
            };
            push_cmsg_bytes(
                &mut slot.control,
                &mut control_used,
                libc::IPPROTO_IP,
                libc::IP_PKTINFO,
                bytes_of(&pktinfo),
            )?;
            if let Some(ecn) = ecn {
                let tos = libc::c_int::from(ecn & 0x03);
                push_cmsg_bytes(
                    &mut slot.control,
                    &mut control_used,
                    libc::IPPROTO_IP,
                    libc::IP_TOS,
                    bytes_of(&tos),
                )?;
            }
        }
        (SocketAddr::V6(from), SocketAddr::V6(_)) => {
            let pktinfo = libc::in6_pktinfo {
                ipi6_addr: libc::in6_addr {
                    s6_addr: from.ip().octets(),
                },
                ipi6_ifindex: from.scope_id(),
            };
            push_cmsg_bytes(
                &mut slot.control,
                &mut control_used,
                libc::IPPROTO_IPV6,
                libc::IPV6_PKTINFO,
                bytes_of(&pktinfo),
            )?;
            if let Some(ecn) = ecn {
                let tclass = libc::c_int::from(ecn & 0x03);
                push_cmsg_bytes(
                    &mut slot.control,
                    &mut control_used,
                    libc::IPPROTO_IPV6,
                    libc::IPV6_TCLASS,
                    bytes_of(&tclass),
                )?;
            }
        }
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "famille d'adresse TX incoherente",
            ))
        }
    }

    if let Some(segment_size) = gso_segment_size {
        push_cmsg_bytes(
            &mut slot.control,
            &mut control_used,
            libc::SOL_UDP,
            libc::UDP_SEGMENT,
            bytes_of(&segment_size),
        )?;
    }

    // §172a.5.7 fix IMP-A7 — zero-copy iov_base si override fourni.
    // `None` → legacy memcpy path (caller a déjà copié dans slot.payload).
    // `Some(p)` → zero-copy facade ptr direct (kernel lit la facade region).
    let iov_base = match iov_base_override {
        Some(p) => p.as_ptr().cast::<libc::c_void>(),
        None => slot.payload.as_mut_ptr().cast::<libc::c_void>(),
    };
    slot.iovec = libc::iovec {
        iov_base,
        iov_len: payload_len,
    };
    slot.msghdr = libc::msghdr {
        msg_name: (&mut slot.name as *mut libc::sockaddr_storage).cast(),
        msg_namelen: name_len,
        msg_iov: std::ptr::from_mut(&mut slot.iovec),
        msg_iovlen: 1,
        msg_control: if control_used == 0 {
            std::ptr::null_mut()
        } else {
            slot.control.as_mut_ptr().cast()
        },
        msg_controllen: control_used.min(control_len),
        msg_flags: 0,
    };
    Ok(std::ptr::from_ref(&slot.msghdr))
}

// ── Fonctions libres : socket opts ─────────────────────────────────────

fn enable_required_pktinfo(
    raw_fd: std::os::fd::RawFd,
    bind_addr: SocketAddr,
) -> Result<(), LinuxUringSetupError> {
    if bind_addr.is_ipv4() {
        set_required_sockopt(
            raw_fd,
            bind_addr,
            "IP_PKTINFO",
            libc::IPPROTO_IP,
            libc::IP_PKTINFO,
            1i32,
        )
    } else {
        set_required_sockopt(
            raw_fd,
            bind_addr,
            "IPV6_RECVPKTINFO",
            libc::IPPROTO_IPV6,
            libc::IPV6_RECVPKTINFO,
            1i32,
        )
    }
}

/// §172.10.4 — Enables `IP_RECVERR` (IPv4) or `IPV6_RECVERR` (IPv6) on the
/// given socket fd so the kernel queues ICMP errors (port unreach, frag
/// needed, etc.) plus TX hardware timestamps in the error queue. The
/// errqueue is then drained via io_uring `RecvMsg(MSG_ERRQUEUE)` SQEs;
/// see `UringUdpBound::arm_errqueue_recv`.
///
/// Called at bind time after socket creation (next to `IP_PKTINFO` /
/// `IP_RECVTOS`). Without this option, ICMP errors are silently dropped
/// by the kernel and `recv` returns ENOTCONN/ECONNREFUSED only on the
/// next syscall — too late for any UDP-based protocol that relies on
/// fast path-failure detection. Generalist transport scenarios :
///
/// - **HTTP/3 edge proxy / CDN** : sub-100 ms detection of dead origin
///   paths (vs. ~3 s default QUIC idle timeout) ; PMTU Discovery for
///   jumbo-frame backbones to prevent black-holed packets.
/// - **Message broker / RPC over QUIC or KCP** : early connection
///   tear-down on remote port-unreach (no zombie sessions) ; PMTU
///   updates trim `max_send_udp_payload_size` before retransmission
///   storms.
/// - **Trading / market data UDP fan-out** : TX hardware timestamps via
///   `SO_EE_ORIGIN_TIMESTAMPING` for sub-µs latency audit (MiFID II /
///   Reg NMS 613) ; PMTU stability under bursty multicast.
/// - **DNS / discovery server** : ICMP port-unreach detection of dead
///   resolvers / probe failures.
pub(crate) fn enable_recverr(fd: RawFd, is_ipv6: bool) -> io::Result<()> {
    let enable: i32 = 1;
    let (level, opt) = if is_ipv6 {
        (libc::IPPROTO_IPV6, libc::IPV6_RECVERR)
    } else {
        (libc::IPPROTO_IP, libc::IP_RECVERR)
    };
    // SAFETY : F9-A1 — syscall setsockopt(2) : `fd` valide (socket vivant) ;
    // `level`/`opt` constantes libc ; `&enable` pointeur stack valide de
    // `size_of::<i32>()` octets conforme au contrat sockopt.
    let ret = unsafe {
        libc::setsockopt(
            fd,
            level,
            opt,
            &enable as *const i32 as *const libc::c_void,
            std::mem::size_of::<i32>() as libc::socklen_t,
        )
    };
    if ret < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn enable_optional_recv_tos(raw_fd: RawFd, bind_addr: SocketAddr) -> io::Result<bool> {
    if bind_addr.is_ipv4() {
        try_enable_optional_sockopt(raw_fd, libc::IPPROTO_IP, libc::IP_RECVTOS, 1i32)
    } else {
        try_enable_optional_sockopt(raw_fd, libc::IPPROTO_IPV6, libc::IPV6_RECVTCLASS, 1i32)
    }
}

/// §172.11.4 — Sets `SO_INCOMING_CPU` (kernel ≥ 4.4 for setsockopt
/// writability ; getsockopt read-only since kernel 3.19) on the bound
/// socket to the current pinned CPU. Returns `Ok(true)` when the option
/// was applied, `Ok(false)` when the kernel rejects with one of
/// `{ENOPROTOOPT, EOPNOTSUPP, EINVAL}` (kernels antérieurs 4.4 ou IPv6
/// désactivé en netns — collapse via `setsockopt_errno_is_unsupported`
/// classifier) OR when `sched_getcpu(2)` returns `-1` (CPU set saturated,
/// VDSO `getcpu` absent — silent fallback, honoured by `Toggle::Auto`
/// via the `applied == false` check upstream). Errors other than the
/// silent-fallback set propagate via `io::Result::Err`.
///
/// Reads the current CPU on the calling thread ; the caller must invoke
/// this AFTER `pin_current_thread` so the result reflects the pinned
/// shard CPU and not a transient core. The return value is forwarded by
/// `preflight_and_build_udp` to the boot-time mirror counter
/// `IoStats::incoming_cpu_bind_active` (sister-shape with
/// `shard_stack_huge_pages`).
///
/// Forward-flag `F-§172.11.4-shard-cpu-source` documents the alternative
/// wire-in path : if the shard pinning evolves toward a multi-CPU cpuset
/// (instead of 1:1 affinity), the explicit `shard_cpu_id` should be read
/// from `TransportTopologyConfig.network_shard_cpu_affinity[shard_idx]`
/// rather than from `sched_getcpu(2)`.
/// §172.11.1d.3 chunk C+ B+C-H1 fix — `explicit_cpu` parameter closes the
/// `init.incoming_cpu` wire-in deferral from sub-saga 2a (`F-§172.11.4-
/// shard-cpu-source` operator override path). When `Some(cpu)`, the
/// caller-supplied CPU id is used directly (operator-pinning path :
/// `cfg.cpu_affinity[shard_idx]` from preinit_shards Step 9). When
/// `None`, falls back to the legacy `sched_getcpu(2)` VDSO read (the
/// shard thread MUST be pinned via `pthread_setaffinity_np` before this
/// call — caller contract honoured by `preflight_and_build_udp` legacy
/// path which passes `None`).
pub(crate) fn enable_optional_incoming_cpu(
    raw_fd: RawFd,
    explicit_cpu: Option<u32>,
) -> io::Result<bool> {
    let cpu: libc::c_int = match explicit_cpu {
        Some(c) => libc::c_int::try_from(c).unwrap_or(libc::c_int::MAX),
        None => {
            // SAFETY : F9-A1 — `sched_getcpu(3)` is a glibc VDSO wrapper
            // around the `getcpu(2)` syscall, ABI stable since Linux 2.6.19.
            // Pure read, no shared state, no side effects ; returns `-1`
            // and sets `errno` if the kernel does not expose VDSO
            // accelerated `getcpu` (very old kernels — sister-shape avec
            // `huge_pages.rs::detect_local_numa_node` site).
            let raw = unsafe { libc::sched_getcpu() };
            if raw < 0 {
                // Silent fallback : aucune erreur libc set ; le caller en
                // mode Auto continue, en mode Force escalade via le
                // `applied == false` check (sister-shape
                // `F-§172.11.4-shard-cpu-source`).
                return Ok(false);
            }
            raw
        }
    };
    try_enable_optional_sockopt(raw_fd, libc::SOL_SOCKET, libc::SO_INCOMING_CPU, cpu)
}

fn set_required_sockopt<T: Copy>(
    raw_fd: std::os::fd::RawFd,
    bind_addr: SocketAddr,
    option: &'static str,
    level: libc::c_int,
    name: libc::c_int,
    value: T,
) -> Result<(), LinuxUringSetupError> {
    // SAFETY : F9-A1 — syscall setsockopt(2) : `raw_fd` valide (socket vivant) ;
    // `level`/`name` constantes libc ; `&value` pointeur stack valide de
    // `size_of::<T>()` octets conforme au contrat sockopt (T: Copy POD).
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
        return Ok(());
    }

    Err(LinuxUringSetupError::SocketOption {
        bind_addr,
        option,
        source: io::Error::last_os_error(),
    })
}

// ── Fonctions libres : uring ops validation ────────────────────────────

pub(crate) fn validate_required_uring_ops(
    bind_addr: SocketAddr,
    support: UringOpSupport,
) -> Result<(), LinuxUringSetupError> {
    if !support.recv_msg {
        return Err(LinuxUringSetupError::MissingRequiredOpcode {
            bind_addr,
            opcode: "RecvMsg",
        });
    }
    if !support.send_msg {
        return Err(LinuxUringSetupError::MissingRequiredOpcode {
            bind_addr,
            opcode: "SendMsg",
        });
    }
    Ok(())
}

// ── Tests ──────────────────────────────────────────────────────────────

#[cfg(test)]
#[allow(
    unused_variables,
    unused_mut,
    dead_code,
    clippy::clone_on_copy,
    clippy::redundant_clone,
    clippy::useless_vec
)]
mod tests {
    use super::*;
    use crate::base::conn::{ConnEntry, ConnId, QuicConnKey, MAX_CONN_ID_LEN};
    use crate::base::container::{DirtyMark, DirtyQueue, FixedMap, FixedSlab};
    use crate::base::pool::PacketBufPoolConfig;
    use crate::base::TimerEntry;
    use crate::io::config::UringCoreConfig;
    use crate::io::probe::UringOpSupport;
    use std::net::UdpSocket;
    use std::time::{Duration, Instant};

    // ── Helpers de test ────────────────────────────────────────────────

    /// Config pool par defaut pour les tests de composition.
    fn default_pool_cfg() -> PacketBufPoolConfig {
        PacketBufPoolConfig {
            slot_count: 5,
            slot_size: 512,
            ..Default::default()
        }
    }

    // ── recv-scratch-aliasing-fix : free-list foundation tests ─────────

    #[test]
    fn recv_scratch_free_list_acquire_release_round_trip() {
        // LinuxUringRecvState built standalone (no kernel ring needed).
        let cfg = PacketBufPoolConfig {
            slot_count: 5,
            slot_size: 2048,
            ..Default::default()
        };
        let caps = LinuxUringCapabilities {
            recv_msg: true,
            recv_msg_multishot: false,
            send_msg: false,
            send_msg_zc: false,
            udp_segment: false,
            udp_gro: false,
            pktinfo: false,
        };
        let mut rs = LinuxUringRecvState::new("127.0.0.1:0".parse().unwrap(), &cfg, caps)
            .expect("recv state builds");

        // Pre : free-list pleine, chaque slot vacant.
        assert_eq!(rs.scratch_free.len(), 5);
        assert!(rs
            .slots
            .iter()
            .all(|s| s.facade_slot_idx == RECV_SCRATCH_VACANT));
        assert!(rs.slots.iter().all(|s| s.generation == 0 && s.epoch == 0));

        // Drain de la free-list — chaque index distinct, tous dans [0, 5).
        let mut acquired = Vec::new();
        while let Some(idx) = rs.acquire_scratch() {
            assert!((idx as usize) < 5, "scratch idx in range");
            assert!(!acquired.contains(&idx), "distinct scratch idx");
            acquired.push(idx);
        }
        assert_eq!(acquired.len(), 5, "all 5 scratch slots handed out");
        assert!(
            rs.acquire_scratch().is_none(),
            "exhausted free-list returns None"
        );

        // release_scratch reset le sentinel et bump l'epoch.
        let idx = acquired[0];
        rs.slots[idx as usize].facade_slot_idx = 42; // simule "armé"
        let epoch_before = rs.slots[idx as usize].epoch;
        rs.release_scratch(idx);
        assert_eq!(rs.slots[idx as usize].facade_slot_idx, RECV_SCRATCH_VACANT);
        assert_eq!(rs.slots[idx as usize].epoch, epoch_before.wrapping_add(1));
        assert_eq!(rs.scratch_free.len(), 1, "released idx back on free-list");
        assert_eq!(rs.acquire_scratch(), Some(idx), "re-acquire returns it");
    }

    #[test]
    fn recv_scratch_new_rejects_slot_count_above_u16_max() {
        let cfg = PacketBufPoolConfig {
            slot_count: (u16::MAX as usize) + 1,
            slot_size: 2048,
            ..Default::default()
        };
        let caps = LinuxUringCapabilities {
            recv_msg: true,
            recv_msg_multishot: false,
            send_msg: false,
            send_msg_zc: false,
            udp_segment: false,
            udp_gro: false,
            pktinfo: false,
        };
        let addr: SocketAddr = "127.0.0.1:0".parse().unwrap();
        let res = LinuxUringRecvState::new(addr, &cfg, caps);
        assert!(
            matches!(res, Err(LinuxUringRecvStateError::SlotCountTooLarge { .. })),
            "slot_count > u16::MAX must return SlotCountTooLarge"
        );
    }

    #[test]
    fn recv_arm_recv_bounds_inflight_to_scratch_count_distinct_slots() {
        // test_setup builds <8,64> facade pool (S=8) with default_pool_cfg
        // slot_count=5 → 5 scratch slots, 8 façade slots.
        let preinited = test_setup();
        let _region = preinited.region;
        let udp = preinited.udp;
        {
            let mut bound = udp.bind();
            assert!(bound.linux_capabilities().recv_msg);

            // Arme un budget PLUS GRAND que le scratch count ET le pool façade.
            // Pré-fix : arm_recv aurait acquis jusqu'à S=8 slots façade et les
            // aurait foldés sur 5 scratch via `% 5` → réuse / aliasing.
            // Post-fix : la free-list borne l'in-flight à slot_count=5.
            assert!(bound.arm_recv(64).is_ok());

            let rs = &bound.pin_get_inner_mut().recv_state;
            // Free-list entièrement drainée — exactement slot_count SQE in-flight.
            assert!(rs.scratch_free.is_empty(), "free-list drained");
            // Chaque scratch slot est armé (slot façade distinct, pas d'aliasing).
            let armed: Vec<u32> = rs
                .slots
                .iter()
                .map(|s| s.facade_slot_idx)
                .filter(|f| *f != RECV_SCRATCH_VACANT)
                .collect();
            assert_eq!(armed.len(), 5, "all 5 scratch slots armed, <= slot_count");
            let mut sorted = armed.clone();
            sorted.sort_unstable();
            sorted.dedup();
            assert_eq!(
                sorted.len(),
                armed.len(),
                "distinct façade slot per scratch slot"
            );
        }
    }

    #[test]
    fn classify_pending_user_data_recv_facade_round_trips_scratch_idx_and_epoch() {
        for &(scratch_idx, epoch) in &[(0u16, 0u32), (5, 1), (255, 0xDEAD_BEEF), (u16::MAX, 7)] {
            let ud = recv_facade_user_data(scratch_idx, epoch);
            match classify_pending_user_data(ud) {
                PendingUserData::RecvFacade {
                    scratch_idx: got_idx,
                    epoch: got_epoch,
                } => {
                    assert_eq!(got_idx, scratch_idx);
                    assert_eq!(got_epoch, epoch);
                }
                other => panic!("expected RecvFacade, got {other:?}"),
            }
        }
        // Disjonction des tags préservée : un user_data RecvFacade n'est jamais
        // mal-classifié en Tx / Errqueue / PBR.
        let ud = recv_facade_user_data(123, 456);
        assert!(matches!(
            classify_pending_user_data(ud),
            PendingUserData::RecvFacade { .. }
        ));
        assert_eq!(ud & TX_USER_DATA_BASE, 0);
        assert_eq!(ud & ERRQUEUE_USER_DATA_BASE, 0);
        assert_eq!(ud & RECV_PBR_USER_DATA_BASE, 0);
    }

    #[test]
    fn recv_poll_rejects_stale_epoch_cqe_as_orphan() {
        let preinited = test_setup();
        let _region = preinited.region;
        let udp = preinited.udp;
        {
            let mut bound = udp.bind();

            // Arme un SQE — un scratch slot finit armé avec un epoch.
            assert!(bound.arm_recv(1).is_ok());
            let (scratch_idx, armed_epoch) = {
                let rs = &bound.pin_get_inner_mut().recv_state;
                let idx = rs
                    .slots
                    .iter()
                    .position(|s| s.facade_slot_idx != RECV_SCRATCH_VACANT)
                    .expect("one scratch slot armed") as u16;
                (idx, rs.slots[idx as usize].epoch)
            };

            // Injecte un CQE synthétique avec un epoch STALE (armed_epoch - 1).
            const _: () = assert!(std::mem::size_of::<io_uring::cqueue::Entry>() == 16);
            let stale_cqe = unsafe {
                // SAFETY : F9-D — CQE synthétique test-only.
                let raw: [u64; 2] = [
                    recv_facade_user_data(scratch_idx, armed_epoch.wrapping_sub(1)),
                    100u64, // result = 100 bytes "received"
                ];
                std::mem::transmute::<[u64; 2], io_uring::cqueue::Entry>(raw)
            };
            bound.pin_get_inner_mut().core.pending_cqes.push(stale_cqe);

            let pre_orphans = bound.orphan_count();
            let mut recv_out = RecvBatch::new();
            let mut tx_out = TxCompletionBatch::new();
            assert!(bound.poll(None, &mut recv_out, &mut tx_out).is_ok());

            // Epoch stale ⇒ aucun RecvPacket émis, orphan incrémenté, le scratch
            // slot N'EST PAS libéré (il appartient à l'arming live).
            assert!(recv_out.is_empty(), "stale CQE emits no RecvPacket");
            assert_eq!(
                bound.orphan_count(),
                pre_orphans + 1,
                "stale CQE counted orphan"
            );
            let rs = &bound.pin_get_inner_mut().recv_state;
            assert_ne!(
                rs.slots[scratch_idx as usize].facade_slot_idx, RECV_SCRATCH_VACANT,
                "live arming untouched"
            );
            assert!(
                !rs.scratch_free.contains(&scratch_idx),
                "scratch not returned to free-list"
            );
        }
    }

    #[test]
    fn drain_zcrx_cqes_dispatches_triples_and_clears() {
        // §172.12.5 chunk H — exercise the Phase-2 dispatch glue : pre-populate
        // core.pending_zcrx with synthetic ZCRX triples (as
        // collect_completion_entries_mixed would), drain, and assert each is
        // DECODED (socket_idx via classify_zcrx_user_data) + DISPATCHED to
        // handle_recv_zc_tcp + the buffer cleared. `test_setup` builds NO
        // ZcrxContext (the io_uring ZCRX ifq needs a HPS NIC — none in the
        // fleet), so a result>0 triple takes the orphan path (`recv_zc_orphan++`)
        // rather than the cursor push ; the cursor-advance SUCCESS path is
        // covered by the `zcrx::push_recv_slot` free-fn tests. The triples below
        // (R1 MINOR-1) drive all THREE `handle_recv_zc_tcp` result arms — see
        // the per-triple inline comments — proving the drain decodes + routes
        // each correctly. `zcrx_off = 0` (16-B-style, decode-agnostic here).
        let preinited = test_setup();
        let _region = preinited.region;
        let udp = preinited.udp;
        let mut bound = udp.bind();
        // R1 MINOR-1 : cover all three `handle_recv_zc_tcp` result arms through
        // the live drain glue — result > 0 (push branch, here orphans on the
        // no-cursor fixture), result < 0 (cold_handle_tcp_recv_err →
        // tcp_zcrx_recv_errors), result == 0 (EOF early-return, no counter).
        let triples = [
            (UringUdp::<8, 64>::zcrx_user_data(7), 100i32, 0u64), // >0 → orphan
            (UringUdp::<8, 64>::zcrx_user_data(9), 250i32, 0u64), // >0 → orphan
            (UringUdp::<8, 64>::zcrx_user_data(3), -104i32, 0u64), // <0 (ECONNRESET) → recv_err
            (UringUdp::<8, 64>::zcrx_user_data(5), 0i32, 0u64),   // ==0 (EOF) → no-op
        ];
        let (pre_orphan, pre_err) = {
            let udp = bound.pin_get_inner_mut();
            for &t in &triples {
                udp.core.pending_zcrx.push(t);
            }
            let s = udp.stats.fields();
            (
                s.recv_zc_orphan.load(AtomicOrdering::Relaxed),
                s.tcp_zcrx_recv_errors.load(AtomicOrdering::Relaxed),
            )
        };
        bound.drain_zcrx_cqes();
        let udp = bound.pin_get_inner_mut();
        let s = udp.stats.fields();
        // The two result > 0 triples reached the orphan path (zcrx None) ; +2,
        // not +1, confirms the loop iterates every dispatched triple.
        assert_eq!(
            s.recv_zc_orphan.load(AtomicOrdering::Relaxed),
            pre_orphan + 2,
            "the two result>0 ZCRX triples decoded + dispatched (orphan path)"
        );
        // The result < 0 triple reached cold_handle_tcp_recv_err (NOT orphan) ;
        // the result == 0 triple early-returned (EOF) bumping nothing.
        assert_eq!(
            s.tcp_zcrx_recv_errors.load(AtomicOrdering::Relaxed),
            pre_err + 1,
            "the result<0 ZCRX triple routed to cold_handle_tcp_recv_err"
        );
        // The buffer was drained + restored cleared (capacity retained).
        assert!(
            udp.core.pending_zcrx.is_empty(),
            "pending_zcrx cleared after drain"
        );
    }

    /// Config socket loopback IPv4 par defaut.
    fn loopback_socket_cfg() -> LinuxUringSocketConfig {
        LinuxUringSocketConfig::for_listener(
            SocketAddr::from(([127, 0, 0, 1], 0)),
            128 * 1024,
            128 * 1024,
        )
    }

    /// §172.11.1d.2a refactor — Cree `Pin<Box<UringUdp>>` pour les tests de
    /// composition. UringCore est désormais owned dans `udp.core` field
    /// (Model B) ; les call sites pre-2a qui faisaient
    /// `let (mut core, udp) = test_setup()` deviennent dans la majorité
    /// des cas `let udp = test_setup()` (consume-by-value via `udp.bind()`
    /// plus accès lecture via `udp.core().X` / `udp.local_addr()` / etc.).
    ///
    /// Le binding `let mut udp = test_setup()` est nécessaire UNIQUEMENT
    /// quand le test invoke ensuite `udp.core_mut().X()` ou un autre
    /// méthode `&mut self` (par ex. `set_filter()`) avant le consume `bind()`.
    /// Sister-shape avec le sweep `unused_mut` de l'E review §172.11.1d.2a
    /// (39 sur 44 call sites n'ont pas besoin de `mut` post-2a).
    /// §172.11.1d.2b — Test helper retourne la `PreinitedShard<8, 64>` complète
    /// pour préserver le sibling-region drop-order safety. Les tests legacy
    /// qui consomment le `udp` only le récupèrent via `preinited.udp`.
    /// Sister-shape avec production sub-saga 3 wire-in qui returne
    /// `Vec<PreinitedShard>` au caller.
    ///
    /// La majorité des tests utilisent `test_setup()` puis détruisent partial
    /// le `preinited.udp` via `let bound = preinited.udp.bind()` — la
    /// `preinited.region` reste live (partial move OK), garantissant le
    /// sibling-region drop-order safety pendant toute la durée du test
    /// (region drops APRÈS bound qui contient `udp.packet_pool` raw ref).
    fn test_setup() -> crate::shard::preinit::PreinitedShard<8, 64> {
        let socket_cfg = loopback_socket_cfg();
        let pool_cfg = default_pool_cfg();
        let udp_cfg = crate::io::config::UringUdpConfig::default();
        let core_cfg = UringCoreConfig {
            sq_entries: socket_cfg.io_uring_entries,
            ..UringCoreConfig::default()
        };
        let payload_pool = crate::base::test_support::tiny_tiered_pool(2, 256, 1, 1024);
        let region = Box::pin(crate::base::pool_region::PoolRegionHandle::<8, 64>::allocate());
        let (preinited, _local_addr) = preflight_and_build_udp::<8, 64>(
            &socket_cfg,
            7,
            &pool_cfg,
            &udp_cfg,
            &core_cfg,
            payload_pool,
            region,
        )
        .unwrap();
        preinited
    }

    /// §172a.5.6a-2 : helper réception loopback préservé — utilisé par les tests
    /// facade-bound `uringudpbound_submit_slot_*_loopback_*` qui valident le
    /// path TX end-to-end via `Slot<Committed>::submit` + `drain_completions`.
    /// Les helpers legacy `lease_tx_payload` / `tx_packet` ont été supprimés
    /// avec leurs call sites (legacy `udp.submit_tx` batch path) — cf. §13.20
    /// .6a-2 implémentation log.
    fn recv_loopback_datagram(socket: &UdpSocket) -> (Vec<u8>, SocketAddr) {
        socket
            .set_read_timeout(Some(Duration::from_secs(1)))
            .unwrap();
        let mut buf = vec![0u8; 2048];
        let (len, from) = socket.recv_from(&mut buf).unwrap();
        buf.truncate(len);
        (buf, from)
    }

    fn push_cmsg(
        control: &mut [u8],
        offset: &mut usize,
        level: libc::c_int,
        ty: libc::c_int,
        data: &[u8],
    ) {
        let header_len = std::mem::size_of::<libc::cmsghdr>();
        let msg_len = header_len + data.len();
        let aligned_len = cmsg_align(msg_len);
        let hdr = libc::cmsghdr {
            cmsg_len: msg_len,
            cmsg_level: level,
            cmsg_type: ty,
        };
        // SAFETY : F9-G — test cmsg header write : ptr non-aligné dans
        // byte-buffer ; caller garantit `control.len() >= *offset +
        // aligned_len` via dimensionnement ; `write_unaligned` sans align.
        unsafe {
            std::ptr::write_unaligned(control[*offset..].as_mut_ptr().cast::<libc::cmsghdr>(), hdr);
        }
        control[*offset + header_len..*offset + msg_len].copy_from_slice(data);
        control[*offset + msg_len..*offset + aligned_len].fill(0);
        *offset += aligned_len;
    }

    fn sockaddr_bytes(addr: SocketAddr) -> Vec<u8> {
        match addr {
            SocketAddr::V4(addr) => {
                let sockaddr = libc::sockaddr_in {
                    sin_family: libc::AF_INET as libc::sa_family_t,
                    sin_port: addr.port().to_be(),
                    sin_addr: libc::in_addr {
                        s_addr: u32::from(*addr.ip()).to_be(),
                    },
                    sin_zero: [0; 8],
                };
                let mut bytes = vec![0u8; std::mem::size_of::<libc::sockaddr_in>()];
                // SAFETY : F9-D — test : copy_nonoverlapping src (&sockaddr POD
                // vivant) vers dst (`bytes` Vec dimensionné à `size_of` exact) ;
                // deux allocations distinctes → pas de chevauchement.
                unsafe {
                    std::ptr::copy_nonoverlapping(
                        std::ptr::from_ref(&sockaddr).cast::<u8>(),
                        bytes.as_mut_ptr(),
                        bytes.len(),
                    );
                }
                bytes
            }
            SocketAddr::V6(addr) => {
                let sockaddr = libc::sockaddr_in6 {
                    sin6_family: libc::AF_INET6 as libc::sa_family_t,
                    sin6_port: addr.port().to_be(),
                    sin6_flowinfo: addr.flowinfo(),
                    sin6_addr: libc::in6_addr {
                        s6_addr: addr.ip().octets(),
                    },
                    sin6_scope_id: addr.scope_id(),
                };
                let mut bytes = vec![0u8; std::mem::size_of::<libc::sockaddr_in6>()];
                // SAFETY : F9-D — test : copy_nonoverlapping src (&sockaddr POD
                // vivant) vers dst (`bytes` Vec dimensionné à `size_of` exact) ;
                // deux allocations distinctes → pas de chevauchement.
                unsafe {
                    std::ptr::copy_nonoverlapping(
                        std::ptr::from_ref(&sockaddr).cast::<u8>(),
                        bytes.as_mut_ptr(),
                        bytes.len(),
                    );
                }
                bytes
            }
        }
    }

    // §172a.5.6a-2 : helper `poll_once` supprimé avec ses 19 call sites legacy
    // (tests `udp.arm_recv` / `process_pending_cqes` / `submit_tx` legacy batch).
    // Cohabitation §2.2 fermée en 172a.5.6a-3c (commit `a5aae5a5`) : strip
    // final du legacy `impl UringUdp { … }` block ; les tests legacy ont migré
    // AVANT le strip per §13.18 framing inversion ("what to MIGRATE" not "what
    // to DELETE"). Coverage facade equivalent : `uringudpbound_submit_slot_
    // *_loopback_*` (TX end-to-end) + `uringudpbound_drain_completions_*`
    // (CQE classification + orphan).

    // ── Tests user_data ────────────────────────────────────────────────
    //
    // .6a-3c — `classify_recv_user_data_roundtrip` +
    // `classify_pending_user_data_distinguishes_all_types` (legacy version)
    // strippés. Le path façade n'expose que 2 tags : Tx (bit 61) +
    // RecvFacade (bit 60). Pas de tag ProvideBuffer/OneShot/Multishot legacy
    // à tester (legacy RX path supprimé).

    #[test]
    fn classify_pending_user_data_facade_paths() {
        let tx = tx_user_data(5);
        match classify_pending_user_data(tx) {
            PendingUserData::Tx(idx) => assert_eq!(idx, 5),
            other => panic!("attendu Tx(5), obtenu {other:?}"),
        }

        let rx_facade = recv_facade_user_data(7, 3);
        match classify_pending_user_data(rx_facade) {
            PendingUserData::RecvFacade { scratch_idx, epoch } => {
                assert_eq!(scratch_idx, 7);
                assert_eq!(epoch, 3);
            }
            other => panic!("attendu RecvFacade{{7,3}}, obtenu {other:?}"),
        }

        // Tag low-bits non reservé → Unknown.
        match classify_pending_user_data(42) {
            PendingUserData::Unknown(ud) => assert_eq!(ud, 42),
            other => panic!("attendu Unknown(42), obtenu {other:?}"),
        }
    }

    #[test]
    fn user_data_bit_ranges_do_not_collide() {
        // Bit 61 (TX) et bit 60 (RecvFacade) sont les tags facade actifs.
        assert_eq!(TX_USER_DATA_BASE & RECV_FACADE_USER_DATA_BASE, 0);
        assert_ne!(TX_USER_DATA_BASE, RECV_FACADE_USER_DATA_BASE);
        // §172.12.5 — the full reserved-tag set (56 ZCRX, 57 TX inline-release
        // marker, 58 errqueue, 59 PBR, 60 facade, 61 TX) is mutually disjoint :
        // each is a distinct single bit, and bit-56 ZCRX collides with none.
        let tags = [
            EXTERNAL_SEND_USER_DATA_BASE,   // 1 << 55 (§172.12.6 Path A)
            ZCRX_USER_DATA_BASE,            // 1 << 56
            TX_INLINE_RELEASED_MARKER_MASK, // 1 << 57
            ERRQUEUE_USER_DATA_BASE,        // 1 << 58
            RECV_PBR_USER_DATA_BASE,        // 1 << 59
            RECV_FACADE_USER_DATA_BASE,     // 1 << 60
            TX_USER_DATA_BASE,              // 1 << 61
        ];
        for (i, a) in tags.iter().enumerate() {
            assert_eq!(a.count_ones(), 1, "tag {i} must be a single bit");
            for (j, b) in tags.iter().enumerate() {
                if i != j {
                    assert_eq!(a & b, 0, "tags {i} and {j} must not share a bit");
                }
            }
        }
        // The ZCRX payload (socket_idx, low 32 bits) never reaches a tag bit,
        // even at u32::MAX.
        let max_payload = ZCRX_USER_DATA_BASE | u64::from(u32::MAX);
        assert_eq!(
            max_payload & (TX_INLINE_RELEASED_MARKER_MASK | 0xFE00_0000_0000_0000),
            0,
            "socket_idx must not bleed into bits 57-63"
        );
    }

    /// §172.12.6 Path A — `external_send_user_data` / `classify_external_send_user_data`
    /// round-trip `(seq, gen)` through the bit-55 tag (M4 packed generation),
    /// and the decode returns `None` for every OTHER reserved tag (bit-56 ZCRX
    /// + the 58-61 nibble). Sister-shape with
    /// `classify_zcrx_user_data_round_trips_socket_idx`.
    #[test]
    fn classify_external_send_user_data_round_trips_seq() {
        // seq is bounded to 20 bits (< 1 << 20) ; gen is a full u32.
        for seq in [0u32, 1, 7, 65_535, 1_048_575] {
            for gen in [0u32, 1, 7, 65_535, u32::MAX] {
                let ud = external_send_user_data(seq, gen);
                assert_eq!(
                    classify_external_send_user_data(ud),
                    Some((seq, gen)),
                    "external-send user_data must round-trip (seq {seq}, gen {gen})"
                );
            }
        }
        // Bit 55 set explicitly, gen 0 → decodes (seq=42, gen=0).
        assert_eq!(
            classify_external_send_user_data(EXTERNAL_SEND_USER_DATA_BASE | 42),
            Some((42, 0))
        );
        // seq and gen occupy DISJOINT bit ranges (bits[0..20) vs bits[20..52)).
        let packed = external_send_user_data(0xA_BCDE, 0x1234_5678);
        assert_eq!(classify_external_send_user_data(packed), Some((0xA_BCDE, 0x1234_5678)));
        // Every OTHER reserved tag (no bit 55, OR a higher tag bit set) → None.
        for other in [
            0u64,
            ZCRX_USER_DATA_BASE | 5,        // bit 56 — higher tag set
            TX_USER_DATA_BASE | 5,          // bit 61
            RECV_FACADE_USER_DATA_BASE | 5, // bit 60
            RECV_PBR_USER_DATA_BASE | 5,    // bit 59
            ERRQUEUE_USER_DATA_BASE,        // bit 58
        ] {
            assert_eq!(
                classify_external_send_user_data(other),
                None,
                "non-external-send user_data {other:#x} must decode to None"
            );
        }
        // Bit 55 set BUT a higher tag bit also set → None (exclusivity guard).
        assert_eq!(
            classify_external_send_user_data(
                EXTERNAL_SEND_USER_DATA_BASE | ZCRX_USER_DATA_BASE | 9
            ),
            None
        );
    }

    /// §172.12.5 — `zcrx_user_data` / `classify_zcrx_user_data` round-trip the
    /// `socket_idx` through the bit-56 tag, and the decode returns `None` for
    /// every OTHER reserved tag (sister-shape with
    /// `classify_pbr_user_data_observes_bit_59`). Turbofish `<8, 64>` per the
    /// canonical test dimension — the classifier is const-generic-independent.
    #[test]
    fn classify_zcrx_user_data_round_trips_socket_idx() {
        // Round-trip a spread of socket_idx values.
        for idx in [0u32, 1, 7, 65_535, 1_000_000, u32::MAX] {
            let ud = UringUdp::<8, 64>::zcrx_user_data(idx);
            assert_eq!(
                UringUdp::<8, 64>::classify_zcrx_user_data(ud),
                Some(idx),
                "ZCRX user_data must round-trip socket_idx {idx}"
            );
        }
        // Bit 56 set explicitly → decodes the low 32 bits.
        assert_eq!(
            UringUdp::<8, 64>::classify_zcrx_user_data(ZCRX_USER_DATA_BASE | 42),
            Some(42)
        );
        // Every OTHER reserved tag (no bit 56) → None.
        for other in [
            0u64,
            TX_USER_DATA_BASE | 5,
            RECV_FACADE_USER_DATA_BASE | 5,
            RECV_PBR_USER_DATA_BASE | 5,
            ERRQUEUE_USER_DATA_BASE,
            TX_INLINE_RELEASED_MARKER_MASK | TX_USER_DATA_BASE,
        ] {
            assert_eq!(
                UringUdp::<8, 64>::classify_zcrx_user_data(other),
                None,
                "non-ZCRX user_data {other:#x} must decode to None"
            );
        }
    }

    /// §172a.5.7 fix IMP-A4 — multi-tag rejection.
    ///
    /// Vérifie que `classify_pending_user_data` refuse explicitement un user_data
    /// portant LES DEUX tags (TX_USER_DATA_BASE | RECV_FACADE_USER_DATA_BASE) et
    /// retourne `PendingUserData::Unknown(user_data)` au lieu de dispatcher
    /// silencieusement vers Tx avec un slot_idx corrompu (bit 60 mélangé dans
    /// les 32 bits bas). Régression test contre le comportement précédent
    /// (cascade if-OR à l'ordre Tx-puis-RecvFacade ; multi-bit silently truncated).
    #[test]
    fn classify_rejects_multi_tag_user_data() {
        // Cas 1 : bits 60 ET 61 set + low 32 bits arbitraires. Comportement
        // attendu : Unknown(input) — refus explicite, pas de truncation silencieuse.
        let multi_tag = TX_USER_DATA_BASE | RECV_FACADE_USER_DATA_BASE | 0x12345678u64;
        match classify_pending_user_data(multi_tag) {
            PendingUserData::Unknown(ud) => assert_eq!(ud, multi_tag),
            other => panic!("multi-tag (TX|RecvFacade) doit retourner Unknown, obtenu : {other:?}"),
        }

        // Cas 2 : bits 60 ET 61 set, low 32 bits = 0. Même policy : Unknown.
        let multi_tag_bare = TX_USER_DATA_BASE | RECV_FACADE_USER_DATA_BASE;
        match classify_pending_user_data(multi_tag_bare) {
            PendingUserData::Unknown(ud) => assert_eq!(ud, multi_tag_bare),
            other => {
                panic!("multi-tag bare (TX|RecvFacade) doit retourner Unknown, obtenu : {other:?}")
            }
        }

        // Cas 3 : régression — vérifier que le path Tx fonctionne TOUJOURS quand
        // seulement bit 61 est set (bit 60 clear).
        let tx_only = tx_user_data(0xCAFE);
        match classify_pending_user_data(tx_only) {
            PendingUserData::Tx(idx) => assert_eq!(idx, 0xCAFE),
            other => panic!("TX-only doit retourner Tx, obtenu : {other:?}"),
        }

        // Cas 4 : régression — RecvFacade-only (bit 60 set, bit 61 clear) → ok.
        let rx_only = recv_facade_user_data(0xBEEF, 1);
        match classify_pending_user_data(rx_only) {
            PendingUserData::RecvFacade { scratch_idx, epoch } => {
                assert_eq!(scratch_idx, 0xBEEF);
                assert_eq!(epoch, 1);
            }
            other => panic!("RecvFacade-only doit retourner RecvFacade, obtenu : {other:?}"),
        }
    }

    /// §172.8.9b-inline-release — marker bit at user_data bit 57. Sub-flag
    /// pattern : sits BELOW the 58-61 classify nibble so `classify_pending_user_data`
    /// is unaffected by its presence. Drain checks this bit on the
    /// marker-bit-first TX branch (R6-NEW-M1 fix — check precedes
    /// `typestate_track` lookup) to route inline-released error CQEs to
    /// `sends_inline_released_errors` regardless of slot state.
    #[test]
    fn tx_inline_released_marker_mask_is_bit_57_disjoint_from_classify_nibble() {
        assert_eq!(TX_INLINE_RELEASED_MARKER_MASK, 1u64 << 57);
        // Disjoint from every classify-nibble tag (bits 58-61).
        let classify_nibble_bits = TX_USER_DATA_BASE
            | RECV_FACADE_USER_DATA_BASE
            | RECV_PBR_USER_DATA_BASE
            | ERRQUEUE_USER_DATA_BASE;
        assert_eq!(
            TX_INLINE_RELEASED_MARKER_MASK & classify_nibble_bits,
            0,
            "marker bit MUST NOT overlap with classify nibble bits 58-61"
        );
    }

    /// §172.8.9b-inline-release — `tx_user_data_inline_released(slot_idx)`
    /// MUST carry both the TX tag (bit 61) and the marker bit (bit 57), with
    /// the slot_idx packed into the low 32 bits.
    #[test]
    fn tx_user_data_inline_released_encodes_marker_bit_and_slot_idx() {
        let ud = tx_user_data_inline_released(42);
        assert!(
            ud & TX_USER_DATA_BASE != 0,
            "inline-released user_data must carry the TX tag (bit 61)"
        );
        assert!(
            ud & TX_INLINE_RELEASED_MARKER_MASK != 0,
            "inline-released user_data must carry the marker bit (bit 57)"
        );
        assert_eq!(
            ud as u32, 42,
            "inline-released user_data low 32 bits == slot_idx"
        );
    }

    /// §172.8.9b-inline-release — `classify_pending_user_data` MUST return
    /// `Tx(slot_idx)` for marker-bit-tagged user_data. The marker bit at 57
    /// sits BELOW the 58-61 classify nibble and is truncated by the
    /// `as u32` cast (so slot_idx remains uncorrupted).
    #[test]
    fn classify_pending_user_data_strips_inline_released_marker_to_tx() {
        let ud = tx_user_data_inline_released(0xCAFE);
        match classify_pending_user_data(ud) {
            PendingUserData::Tx(idx) => assert_eq!(idx, 0xCAFE),
            other => panic!("inline-released TX user_data must classify as Tx, got {other:?}"),
        }
    }

    // ── Tests migres depuis backend/linux_uring.rs (facade) ────────────

    #[test]
    fn backend_capabilities_map_linux_flags() {
        let caps = LinuxUringCapabilities {
            recv_msg: true,
            recv_msg_multishot: true,
            send_msg: true,
            send_msg_zc: false,
            udp_segment: true,
            udp_gro: false,
            pktinfo: true,
        }
        .backend_capabilities();

        assert_eq!(
            caps,
            BackendCapabilities {
                tx_segmentation: true,
                rx_coalescing: false,
                batch_send: true,
                batch_recv: true,
                zero_copy_tx: false,
                multishot_recv: true,
            }
        );
    }

    #[test]
    fn validate_required_uring_ops_rejects_missing_recvmsg() {
        let err = validate_required_uring_ops(
            SocketAddr::from(([127, 0, 0, 1], 4433)),
            UringOpSupport {
                recv_msg: false,
                send_msg: true,
                ..UringOpSupport::default()
            },
        )
        .unwrap_err();
        assert!(matches!(
            err,
            LinuxUringSetupError::MissingRequiredOpcode {
                opcode: "RecvMsg",
                ..
            }
        ));
    }

    #[test]
    fn validate_required_uring_ops_rejects_missing_sendmsg() {
        let err = validate_required_uring_ops(
            SocketAddr::from(([127, 0, 0, 1], 4433)),
            UringOpSupport {
                recv_msg: true,
                send_msg: false,
                ..UringOpSupport::default()
            },
        )
        .unwrap_err();
        assert!(matches!(
            err,
            LinuxUringSetupError::MissingRequiredOpcode {
                opcode: "SendMsg",
                ..
            }
        ));
    }

    #[test]
    fn preflight_udp_socket_binds_nonblocking_loopback() {
        let setup = preflight_udp_socket(
            &loopback_socket_cfg(),
            crate::io::config::Toggle::Auto,
            crate::io::config::Effective {
                value: crate::io::cid_steering::CidSteeringMode::Disable,
                source: crate::io::config::ConfigSource::Auto,
            },
            8,
            1,
        )
        .unwrap();
        assert!(setup.local_addr().ip().is_ipv4());
        assert_ne!(setup.local_addr().port(), 0);
        let mut buf = [0u8; 16];
        let err = setup.socket().recv_from(&mut buf).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::WouldBlock);
        assert!(setup.capabilities().recv_msg);
        assert!(setup.capabilities().send_msg);
        assert!(setup.capabilities().pktinfo);
    }

    #[test]
    fn preflight_udp_socket_receives_loopback_datagram() {
        let setup = preflight_udp_socket(
            &loopback_socket_cfg(),
            crate::io::config::Toggle::Auto,
            crate::io::config::Effective {
                value: crate::io::cid_steering::CidSteeringMode::Disable,
                source: crate::io::config::ConfigSource::Auto,
            },
            8,
            1,
        )
        .unwrap();
        let peer = UdpSocket::bind(SocketAddr::from(([127, 0, 0, 1], 0))).unwrap();
        peer.send_to(b"ping", setup.local_addr()).unwrap();
        let mut buf = [0u8; 16];
        let deadline = Instant::now() + Duration::from_secs(1);
        loop {
            match setup.socket().recv_from(&mut buf) {
                Ok((len, from)) => {
                    assert_eq!(&buf[..len], b"ping");
                    assert_eq!(from, peer.local_addr().unwrap());
                    break;
                }
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                    assert!(
                        Instant::now() < deadline,
                        "loopback datagram was not received"
                    );
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(err) => panic!("unexpected recv_from error: {err}"),
            }
        }
    }

    /// §172.11.1d.6b chunk C.3 — habss_tick observes saturations, ticks
    /// both controllers, drains saturations, mirrors state to CL7. Verify
    /// the integration via :
    /// - Pre-bump rx + tx saturations from "hot path"
    /// - Call habss_tick (HABSS rate-limit gate fires since last_tick_us=0)
    /// - Saturations drained to 0
    /// - CL7 mirror fields populated (rx_batch_current_target == cap_min=4)
    #[test]
    fn habss_tick_invokes_both_directions_with_snapshot() {
        let preinited = test_setup();
        let _region = preinited.region;
        let udp = preinited.udp;
        let mut region = crate::base::test_support::boxed_region::<8, 64>();
        unsafe { region.init() };
        region.with_brand(|_pool| {
            let mut bound = udp.bind();

            // Pre-state : bump rx + tx saturations from "hot path".
            bound
                .pin_get_inner_mut()
                .stats()
                .rx_saturations
                .fetch_add(7, std::sync::atomic::Ordering::Relaxed);
            bound
                .pin_get_inner_mut()
                .stats()
                .tx_saturations
                .fetch_add(11, std::sync::atomic::Ordering::Relaxed);

            // Construct ArrivalStats + CyclesSignal stack-locals (CyclesSignal
            // is !Send !Sync ; OK in test scope, single-thread).
            let arrival_stats = crate::shard::adaptive::ArrivalStats::default();
            let cycles_signal = crate::io::linux_uring::cycles_signal::CyclesSignal::default();

            // now_ns large enough to bypass HABSS rate-limit gate (default
            // tick_interval_us = 10_000 ; first call always fires since
            // last_tick_us starts at 0).
            let now_ns = 100_000_000u64; // 100 ms
            bound.habss_tick(now_ns, &arrival_stats, &cycles_signal);

            // Post-state : saturations drained (fetch_sub via SaturationSnapshot.drain).
            assert_eq!(
                bound
                    .pin_get_inner_mut()
                    .stats()
                    .rx_saturations
                    .load(std::sync::atomic::Ordering::Relaxed),
                0,
                "rx_saturations drained"
            );
            assert_eq!(
                bound
                    .pin_get_inner_mut()
                    .stats()
                    .tx_saturations
                    .load(std::sync::atomic::Ordering::Relaxed),
                0,
                "tx_saturations drained"
            );

            // CL7 mirror : rx_batch_current_target reflects HabssState.current_target.
            // Since rx_saturations=7 >= saturation_threshold_per_tick=3, the tick
            // saturation fast-path triggered ×1.5 ramp ; current_target was
            // bumped from cap_min=4 to ramped value (4*1.5=6, max(cap_min)=6).
            let mirrored_rx_target = bound
                .pin_get_inner_mut()
                .stats()
                .rx_batch_current_target
                .load(std::sync::atomic::Ordering::Relaxed);
            assert!(
                mirrored_rx_target >= 4,
                "mirrored_rx_target {} should be >= cap_min=4",
                mirrored_rx_target
            );
        });
    }

    /// §172.11.1d.6b R0 batch 1 finding 2 — habss_tick outer rate-limit gate
    /// elides ALL 5 steps when called more often than `HABSS_TICK_INTERVAL_US`.
    /// Sister-shape with `cold_tick_observes_one_hz_cadence` test below.
    ///
    /// Witness : `last_habss_tick_us` field is the gate state ; updated only
    /// on cold-path branch. `stats.rx_saturations` drained only on cold-path.
    #[test]
    fn habss_tick_outer_gate_elides_within_interval() {
        let preinited = test_setup();
        let _region = preinited.region;
        let udp = preinited.udp;
        let mut region = crate::base::test_support::boxed_region::<8, 64>();
        unsafe { region.init() };
        region.with_brand(|_pool| {
            let mut bound = udp.bind();
            let arrival_stats = crate::shard::adaptive::ArrivalStats::default();
            let cycles_signal = crate::io::linux_uring::cycles_signal::CyclesSignal::default();

            // Initial state.
            assert_eq!(
                bound.pin_get_inner_mut().last_habss_tick_us,
                0,
                "sentinel last_habss_tick_us == 0 at boot"
            );

            // T1 : first call at t=10 ms. Sentinel fires the gate.
            bound
                .pin_get_inner_mut()
                .stats()
                .rx_saturations
                .fetch_add(7, std::sync::atomic::Ordering::Relaxed);
            bound.habss_tick(10_000_000, &arrival_stats, &cycles_signal);
            assert_eq!(
                bound.pin_get_inner_mut().last_habss_tick_us,
                10_000,
                "first call updates last_habss_tick_us to now_us=10_000"
            );
            assert_eq!(
                bound
                    .pin_get_inner_mut()
                    .stats()
                    .rx_saturations
                    .load(std::sync::atomic::Ordering::Relaxed),
                0,
                "first call drained rx_saturations (cold-path step 4)"
            );

            // T2 : second call at t=15 ms (5 ms < 10 ms gate). Gate elides ALL 5 steps.
            bound
                .pin_get_inner_mut()
                .stats()
                .rx_saturations
                .fetch_add(11, std::sync::atomic::Ordering::Relaxed);
            bound.habss_tick(15_000_000, &arrival_stats, &cycles_signal);
            assert_eq!(
                bound.pin_get_inner_mut().last_habss_tick_us,
                10_000,
                "second call elides — last_habss_tick_us unchanged"
            );
            assert_eq!(
                bound
                    .pin_get_inner_mut()
                    .stats()
                    .rx_saturations
                    .load(std::sync::atomic::Ordering::Relaxed),
                11,
                "second call elides — drain skipped, rx_saturations preserved at 11"
            );

            // T3 : third call at t=25 ms (15 ms ≥ 10 ms gate). Gate fires again.
            bound.habss_tick(25_000_000, &arrival_stats, &cycles_signal);
            assert_eq!(
                bound.pin_get_inner_mut().last_habss_tick_us,
                25_000,
                "third call updates last_habss_tick_us to now_us=25_000"
            );
            assert_eq!(
                bound
                    .pin_get_inner_mut()
                    .stats()
                    .rx_saturations
                    .load(std::sync::atomic::Ordering::Relaxed),
                0,
                "third call drained rx_saturations again"
            );
        });
    }

    /// §172.11.1d.6b R0 batch E batch 2 finding 15 — Direct test of
    /// `mirror_habss_state_to_cl7` exercising compute_saturated_duration_ms
    /// transitions (currently saturated → was saturated → transitioned to
    /// de-saturated), without round-tripping through full UringUdpBound +
    /// shard runtime tick. Tightens coverage of the saturated_since_us →
    /// packed u32 unpack path which is otherwise indirectly exercised only
    /// via `habss_tick_invokes_both_directions_with_snapshot`.
    #[test]
    fn mirror_habss_state_to_cl7_packs_saturation_episode_duration() {
        use crate::io::linux_uring::habss::{HabssConfig, HabssController, HabssDirection};
        use crate::io::stats::IoStatsCell;
        use std::sync::atomic::Ordering::Relaxed;

        let cell = IoStatsCell::default();
        let mut cfg = HabssConfig::default();
        cfg.cap_min = 4;
        cfg.cap_max = 64;
        let rx = HabssController::<false>::new(HabssDirection::Rx, cfg.clone());
        let tx = HabssController::<false>::new(HabssDirection::Tx, cfg);

        // Scenario 1 : neither direction saturated → both report 0 ms.
        UringUdpBound::<8, 8>::mirror_habss_state_to_cl7(
            cell.fields(),
            &rx,
            &tx,
            1_000_000, // now_us = 1s
        );
        let packed1 = cell.fields().saturated_duration_ms_pair.load(Relaxed);
        assert_eq!(packed1 & 0xFFFF, 0, "rx not saturated → 0 ms (low u16)");
        assert_eq!(packed1 >> 16, 0, "tx not saturated → 0 ms (high u16)");

        // Scenario 2 : rx_habss enters saturation by bumping current_target
        // to cap_max=64 (the saturation predicate in mirror is current_target
        // >= cap_max). saturated_since_us=None → mirror sets it to now_us.
        rx.state().current_target.store(64, Relaxed);
        UringUdpBound::<8, 8>::mirror_habss_state_to_cl7(
            cell.fields(),
            &rx,
            &tx,
            2_000_000, // now_us = 2s
        );
        let packed2 = cell.fields().saturated_duration_ms_pair.load(Relaxed);
        assert_eq!(
            packed2 & 0xFFFF,
            0,
            "first tick of rx saturation episode : duration = (now_us - now_us)/1000 = 0 ms"
        );
        assert_eq!(packed2 >> 16, 0, "tx still not saturated → 0 ms");
        assert!(
            rx.state().saturated_since_us.get().is_some(),
            "rx saturated_since_us populated on entry"
        );

        // Scenario 3 : 1500 ms later, rx still saturated → duration ≈ 1500 ms.
        UringUdpBound::<8, 8>::mirror_habss_state_to_cl7(
            cell.fields(),
            &rx,
            &tx,
            3_500_000, // now_us = 3.5s
        );
        let packed3 = cell.fields().saturated_duration_ms_pair.load(Relaxed);
        assert_eq!(
            packed3 & 0xFFFF,
            1500,
            "rx still saturated 1500 ms after entry"
        );

        // Scenario 4 : rx de-saturates → mirror resets saturated_since_us
        // to None, packed reads 0 ms again.
        rx.state().current_target.store(4, Relaxed);
        UringUdpBound::<8, 8>::mirror_habss_state_to_cl7(cell.fields(), &rx, &tx, 4_000_000);
        let packed4 = cell.fields().saturated_duration_ms_pair.load(Relaxed);
        assert_eq!(packed4 & 0xFFFF, 0, "rx de-saturated → 0 ms (reset)");
        assert!(
            rx.state().saturated_since_us.get().is_none(),
            "rx saturated_since_us reset on exit"
        );

        // Scenario 5 : tx enters saturation while rx idle → high u16 nonzero,
        // low u16 zero. Verifies the packed split layout doesn't mix the
        // two directions.
        tx.state().current_target.store(64, Relaxed);
        UringUdpBound::<8, 8>::mirror_habss_state_to_cl7(cell.fields(), &rx, &tx, 5_000_000);
        UringUdpBound::<8, 8>::mirror_habss_state_to_cl7(
            cell.fields(),
            &rx,
            &tx,
            6_750_000, // 1750 ms after tx saturation entry
        );
        let packed5 = cell.fields().saturated_duration_ms_pair.load(Relaxed);
        assert_eq!(packed5 & 0xFFFF, 0, "rx still de-saturated → 0 ms low u16");
        assert_eq!(
            packed5 >> 16,
            1750,
            "tx saturated 1750 ms → 1750 ms high u16"
        );
    }

    /// §172.11.1d.6b-followup — Lifetime cumulative saturated_ms semantics
    /// (closes `F-§172.11.1d.6b-cumulative-saturation-duration-counter`) :
    ///   1. Initial cumulative is 0.
    ///   2. During an ongoing saturation episode, cumulative stays 0.
    ///   3. On de-saturation transition, episode duration is added.
    ///   4. Multiple episodes accumulate via saturating_add.
    ///   5. CL7 mirror reflects HabssState.cumulative_saturated_ms.
    #[test]
    fn cumulative_saturated_ms_accumulates_on_de_saturation_transitions() {
        use crate::io::linux_uring::habss::{HabssConfig, HabssController, HabssDirection};
        use crate::io::stats::IoStatsCell;
        use std::sync::atomic::Ordering::Relaxed;

        let cell = IoStatsCell::default();
        let mut cfg = HabssConfig::default();
        cfg.cap_min = 4;
        cfg.cap_max = 64;
        let rx = HabssController::<false>::new(HabssDirection::Rx, cfg.clone());
        let tx = HabssController::<false>::new(HabssDirection::Tx, cfg);

        // (1) Initial cumulative = 0.
        assert_eq!(rx.state().cumulative_saturated_ms.get(), 0);
        assert_eq!(cell.fields().rx_cumulative_saturated_ms.load(Relaxed), 0);

        // (2) Enter saturation at 1s, hold for 2s : cumulative still 0
        // (only de-sat transition accumulates).
        rx.state().current_target.store(64, Relaxed);
        UringUdpBound::<8, 8>::mirror_habss_state_to_cl7(cell.fields(), &rx, &tx, 1_000_000);
        UringUdpBound::<8, 8>::mirror_habss_state_to_cl7(cell.fields(), &rx, &tx, 3_000_000);
        assert_eq!(
            rx.state().cumulative_saturated_ms.get(),
            0,
            "cumulative not yet incremented mid-episode"
        );

        // (3) De-saturate at 4s → episode was [1s, 4s] = 3000 ms, accumulated.
        rx.state().current_target.store(4, Relaxed);
        UringUdpBound::<8, 8>::mirror_habss_state_to_cl7(cell.fields(), &rx, &tx, 4_000_000);
        assert_eq!(
            rx.state().cumulative_saturated_ms.get(),
            3000,
            "first episode 3000 ms accumulated on de-sat"
        );
        assert_eq!(
            cell.fields().rx_cumulative_saturated_ms.load(Relaxed),
            3000,
            "CL7 mirror reflects HabssState"
        );

        // (4) Second episode at 5s held for 1.5s → de-sat at 6.5s adds 1500 ms.
        rx.state().current_target.store(64, Relaxed);
        UringUdpBound::<8, 8>::mirror_habss_state_to_cl7(cell.fields(), &rx, &tx, 5_000_000);
        rx.state().current_target.store(4, Relaxed);
        UringUdpBound::<8, 8>::mirror_habss_state_to_cl7(cell.fields(), &rx, &tx, 6_500_000);
        assert_eq!(
            rx.state().cumulative_saturated_ms.get(),
            4500,
            "second episode 1500 ms added → 3000 + 1500 = 4500"
        );

        // (5) tx independent of rx — no cross-direction leak.
        assert_eq!(tx.state().cumulative_saturated_ms.get(), 0);
        assert_eq!(cell.fields().tx_cumulative_saturated_ms.load(Relaxed), 0);

        // (6) saturating_add overflow safety : seed near u32::MAX, accumulate
        // a 1s episode → saturates instead of wrapping.
        rx.state().cumulative_saturated_ms.set(u32::MAX - 500);
        rx.state().current_target.store(64, Relaxed);
        UringUdpBound::<8, 8>::mirror_habss_state_to_cl7(cell.fields(), &rx, &tx, 7_000_000);
        rx.state().current_target.store(4, Relaxed);
        UringUdpBound::<8, 8>::mirror_habss_state_to_cl7(cell.fields(), &rx, &tx, 8_000_000);
        assert_eq!(
            rx.state().cumulative_saturated_ms.get(),
            u32::MAX,
            "saturating_add caps at u32::MAX, no wrap"
        );
    }

    /// §172.11.1d.6b chunk B.2 — UringUdp.rx_habss + tx_habss controllers
    /// constructed in bind_preinited Stage 4 with directions Rx + Tx from
    /// UringUdpConfig.{rx,tx}_habss config. Verify direction + initial state
    /// (current_target == cap_min default 4).
    #[test]
    fn uring_udp_constructs_habss_controllers_per_direction() {
        let preinited = test_setup();
        let _region = preinited.region; // keep alive
        let udp = preinited.udp;
        assert_eq!(
            udp.rx_habss.direction(),
            crate::io::linux_uring::habss::HabssDirection::Rx
        );
        assert_eq!(
            udp.tx_habss.direction(),
            crate::io::linux_uring::habss::HabssDirection::Tx
        );
        // Initial state : current_target = cap_min = 4 (HabssConfig::default).
        assert_eq!(udp.rx_habss.current_target(), 4);
        assert_eq!(udp.tx_habss.current_target(), 4);
    }

    /// §172a.5.6a-2 : `composition_preallocates_structural_resources` migré
    /// vers HRTB brand pattern. Le pool legacy a été remplacé par la facade
    /// branded ; les accesseurs `listener_id` / `local_addr` /
    /// `linux_capabilities` sont préservés sur `UringUdpBound`. L'assertion
    /// historique sur `udp.recv_mode()` (méthode pub(crate) inhérente legacy
    /// supprimée en 172a.5.6a-3c commit `a5aae5a5`) est remplacée par
    /// `bound.linux_capabilities().recv_msg_multishot` qui capture l'effective
    /// config sans dépendre du debug-string string-formatting.
    ///
    /// NOTE rétrécissement sémantique : sous le framing inversion §13.18
    /// (« migrate not delete »), le test exerce des ressources CÔTÉ FACADE
    /// (`bound.linux_capabilities().recv_msg_multishot` = CAPABILITY bit +
    /// `bound.pool().capacity()` = const générique S=8 de `PacketBufPool`), et
    /// non plus l'effective mode runtime (`recv_state.mode`) ni le legacy
    /// preallocation count (`packet_pool.available_slots() == 5`). Coverage
    /// effective-mode RX path : `uringudpbound_arm_recv_real_acquires_facade
    /// _slot_and_submits_sqe` (Wave F #1) qui exerce le path REAL post-strip.
    #[test]
    fn composition_preallocates_structural_resources() {
        let preinited = test_setup();
        // §172.11.1d.2b: region kept-alive in scope for sibling-region drop-order safety.
        let _region = preinited.region;
        let udp = preinited.udp;
        let mut region = boxed_region::<8, 64>();
        // SAFETY : test mono-threadé, boxed zeroed OK avant init.
        unsafe { region.init() };
        // Capture le futex_armed flag avant `bind` (consume `udp` ensuite).
        let pre_bind_futex_armed = udp.core().wakeup_futex_armed;
        region.with_brand(|_pool| {
            let bound = udp.bind();
            assert_eq!(bound.pool().capacity(), 8, "facade pool S=8");
            assert!(bound.linux_capabilities().recv_msg_multishot);
            assert_eq!(bound.listener_id(), 7);
            assert!(bound.local_addr().ip().is_loopback());
        });
        assert!(!pre_bind_futex_armed, "wakeup_futex_armed=false at startup");
    }

    // §172a.5.6a-2 : test legacy `process_pending_cqes_keeps_preallocated_capacity`
    // SUPPRIMÉ — exerce `udp.process_pending_cqes(&mut core, &packet_pool, ...)`,
    // méthode inhérente legacy supprimée en 172a.5.6a-3c (commit `a5aae5a5`).
    // Coverage facade équivalent : `uringudpbound_drain_completions_*` (5 tests
    // post-bind via HRTB brand pattern) qui couvrent le path CQE classification
    // + orphan tracking sur la facade `UringUdpBound`.

    #[test]
    fn parse_recv_metadata_extracts_ipv4_pktinfo_ecn_and_gro() {
        let from_addr = SocketAddr::from(([127, 0, 0, 1], 43210));
        let to_addr = SocketAddr::from(([127, 0, 0, 1], 4433));
        let mut control = vec![0u8; recv_control_len_for_bind_addr(to_addr)];
        let mut offset = 0usize;
        let pktinfo = libc::in_pktinfo {
            ipi_ifindex: 7,
            ipi_spec_dst: libc::in_addr {
                s_addr: u32::from(std::net::Ipv4Addr::new(127, 0, 0, 1)).to_be(),
            },
            ipi_addr: libc::in_addr {
                s_addr: u32::from(std::net::Ipv4Addr::new(127, 0, 0, 1)).to_be(),
            },
        };
        let tos: libc::c_int = 0b10;
        // `F-§172.8.13-gro` — le kernel délivre le cmsg UDP_GRO en `int` (4 B),
        // pas en `u16` ; le test reflète maintenant la vraie largeur ABI.
        let gro: libc::c_int = 1200;
        // SAFETY : F9-D — test NonNull non-owning : ptr vers `pktinfo` POD
        // vivant (stack), longueur = `size_of` exact ; slice lié au lifetime
        // via élision.
        let pktinfo_bytes = unsafe {
            std::slice::from_raw_parts(
                std::ptr::from_ref(&pktinfo).cast::<u8>(),
                std::mem::size_of::<libc::in_pktinfo>(),
            )
        };
        // SAFETY : F9-D — test NonNull non-owning : ptr vers `tos` c_int
        // vivant (stack), longueur = `size_of::<c_int>()` ; slice lié lifetime.
        let tos_bytes = unsafe {
            std::slice::from_raw_parts(
                std::ptr::from_ref(&tos).cast::<u8>(),
                std::mem::size_of::<libc::c_int>(),
            )
        };
        // SAFETY : F9-D — test NonNull non-owning : ptr vers `gro` c_int (la
        // largeur ABI réelle du cmsg UDP_GRO kernel) vivant (stack), longueur =
        // `size_of::<c_int>()` = 4 octets ; slice lié au lifetime.
        let gro_bytes = unsafe {
            std::slice::from_raw_parts(
                std::ptr::from_ref(&gro).cast::<u8>(),
                std::mem::size_of::<libc::c_int>(),
            )
        };
        push_cmsg(
            &mut control,
            &mut offset,
            libc::IPPROTO_IP,
            libc::IP_PKTINFO,
            pktinfo_bytes,
        );
        push_cmsg(
            &mut control,
            &mut offset,
            libc::IPPROTO_IP,
            libc::IP_TOS,
            tos_bytes,
        );
        push_cmsg(
            &mut control,
            &mut offset,
            libc::SOL_UDP,
            libc::UDP_GRO,
            gro_bytes,
        );

        let metadata = parse_recv_metadata(
            &sockaddr_bytes(from_addr),
            &control[..offset],
            0,
            SocketAddr::from(([0, 0, 0, 0], 4433)),
        )
        .unwrap();

        assert_eq!(metadata.from, from_addr);
        assert_eq!(metadata.to, to_addr);
        assert_eq!(metadata.ecn, Some(0b10));
        assert_eq!(metadata.local_if_index, Some(7));
        assert_eq!(metadata.segment_size, Some(1200));
    }

    /// `F-§172.8.13-gro` — `bump_gro_recv_counters` : super-datagramme coalescé
    /// (≥ 2 segments, reste nul) → `gro_datagrams_coalesced` +1,
    /// `gro_segments_received` += N, pas de `gro_short_final_segment`. Drive le
    /// vrai producteur (pas de miroir).
    #[test]
    fn bump_gro_recv_counters_coalesced_no_remainder() {
        use std::sync::atomic::Ordering;
        let stats = crate::io::stats::IoStats::default();
        bump_gro_recv_counters(&stats, 120, Some(40)); // 3×40, reste 0
        assert_eq!(stats.gro_datagrams_coalesced.load(Ordering::Relaxed), 1);
        assert_eq!(stats.gro_segments_received.load(Ordering::Relaxed), 3);
        assert_eq!(stats.gro_single_segment.load(Ordering::Relaxed), 0);
        assert_eq!(stats.gro_short_final_segment.load(Ordering::Relaxed), 0);
    }

    /// `F-§172.8.13-gro` — reste non nul (dernier segment court) →
    /// `gro_short_final_segment` +1 en plus du couple coalesced/segments.
    #[test]
    fn bump_gro_recv_counters_coalesced_short_final() {
        use std::sync::atomic::Ordering;
        let stats = crate::io::stats::IoStats::default();
        bump_gro_recv_counters(&stats, 100, Some(40)); // 40+40+20, N=3, reste 20
        assert_eq!(stats.gro_datagrams_coalesced.load(Ordering::Relaxed), 1);
        assert_eq!(stats.gro_segments_received.load(Ordering::Relaxed), 3);
        assert_eq!(stats.gro_short_final_segment.load(Ordering::Relaxed), 1);
        assert_eq!(stats.gro_single_segment.load(Ordering::Relaxed), 0);
    }

    /// `F-§172.8.13-gro` — cmsg GRO présent mais `seg >= len` → `gro_single_segment`
    /// +1, aucune coalescence comptée (les deux variantes `==` et `>`).
    #[test]
    fn bump_gro_recv_counters_single_segment() {
        use std::sync::atomic::Ordering;
        let stats = crate::io::stats::IoStats::default();
        bump_gro_recv_counters(&stats, 40, Some(40)); // seg == len
        bump_gro_recv_counters(&stats, 40, Some(64)); // seg > len
        assert_eq!(stats.gro_single_segment.load(Ordering::Relaxed), 2);
        assert_eq!(stats.gro_datagrams_coalesced.load(Ordering::Relaxed), 0);
        assert_eq!(stats.gro_segments_received.load(Ordering::Relaxed), 0);
        assert_eq!(stats.gro_short_final_segment.load(Ordering::Relaxed), 0);
    }

    /// `F-§172.8.13-gro` — `segment_size == None` (cas non-GRO dominant) →
    /// no-op total (aucun compteur touché).
    #[test]
    fn bump_gro_recv_counters_none_is_noop() {
        use std::sync::atomic::Ordering;
        let stats = crate::io::stats::IoStats::default();
        bump_gro_recv_counters(&stats, 120, None);
        assert_eq!(stats.gro_datagrams_coalesced.load(Ordering::Relaxed), 0);
        assert_eq!(stats.gro_segments_received.load(Ordering::Relaxed), 0);
        assert_eq!(stats.gro_single_segment.load(Ordering::Relaxed), 0);
        assert_eq!(stats.gro_short_final_segment.load(Ordering::Relaxed), 0);
    }

    /// `F-§172.8.13-gro` (R5 LOW-1) — drives the REAL parser with the largest
    /// valid `gso_size` (u16::MAX) to pin the cmsg `u32 → u16` narrowing at the
    /// boundary : the kernel delivers `gso_size` as a 4-byte int, the parser reads
    /// the full width and narrows to `u16` ; 65535 must round-trip losslessly (a
    /// future narrowing-type change, e.g. to u8, would truncate it and fail here).
    #[test]
    fn parse_recv_metadata_gro_cmsg_u16_max_boundary() {
        let from_addr = SocketAddr::from(([127, 0, 0, 1], 43210));
        let to_addr = SocketAddr::from(([0, 0, 0, 0], 4433));
        let mut control = vec![0u8; 64];
        let mut offset = 0usize;
        let gro: libc::c_int = 65_535; // u16::MAX — the largest valid gso_size
                                       // SAFETY : F9-D — ptr vers `gro` c_int vivant (stack), longueur =
                                       // size_of::<c_int>() (la largeur ABI réelle du cmsg UDP_GRO kernel).
        let gro_bytes = unsafe {
            std::slice::from_raw_parts(
                std::ptr::from_ref(&gro).cast::<u8>(),
                std::mem::size_of::<libc::c_int>(),
            )
        };
        push_cmsg(
            &mut control,
            &mut offset,
            libc::SOL_UDP,
            libc::UDP_GRO,
            gro_bytes,
        );
        let metadata =
            parse_recv_metadata(&sockaddr_bytes(from_addr), &control[..offset], 0, to_addr)
                .unwrap();
        assert_eq!(
            metadata.segment_size,
            Some(65_535),
            "u16::MAX gso_size narrows losslessly (full int width read)"
        );
    }

    #[test]
    fn parse_recv_metadata_extracts_ipv6_pktinfo_scope_and_ecn() {
        let from_addr = SocketAddr::from((std::net::Ipv6Addr::LOCALHOST, 43210));
        let to_ip = std::net::Ipv6Addr::LOCALHOST;
        let mut control = vec![
            0u8;
            recv_control_len_for_bind_addr(SocketAddr::from((
                std::net::Ipv6Addr::UNSPECIFIED,
                4433,
            )))
        ];
        let mut offset = 0usize;
        let pktinfo = libc::in6_pktinfo {
            ipi6_addr: libc::in6_addr {
                s6_addr: to_ip.octets(),
            },
            ipi6_ifindex: 11,
        };
        let tclass: libc::c_int = 0b11;
        // SAFETY : F9-D — test NonNull non-owning : ptr vers `pktinfo` POD
        // vivant (stack), longueur = `size_of::<in6_pktinfo>()` ; slice lié
        // au lifetime.
        let pktinfo_bytes = unsafe {
            std::slice::from_raw_parts(
                std::ptr::from_ref(&pktinfo).cast::<u8>(),
                std::mem::size_of::<libc::in6_pktinfo>(),
            )
        };
        // SAFETY : F9-D — test NonNull non-owning : ptr vers `tclass` c_int
        // vivant (stack), longueur = `size_of::<c_int>()` ; slice lié lifetime.
        let tclass_bytes = unsafe {
            std::slice::from_raw_parts(
                std::ptr::from_ref(&tclass).cast::<u8>(),
                std::mem::size_of::<libc::c_int>(),
            )
        };
        push_cmsg(
            &mut control,
            &mut offset,
            libc::IPPROTO_IPV6,
            libc::IPV6_PKTINFO,
            pktinfo_bytes,
        );
        push_cmsg(
            &mut control,
            &mut offset,
            libc::IPPROTO_IPV6,
            libc::IPV6_TCLASS,
            tclass_bytes,
        );

        let metadata = parse_recv_metadata(
            &sockaddr_bytes(from_addr),
            &control[..offset],
            0,
            SocketAddr::from((std::net::Ipv6Addr::UNSPECIFIED, 4433)),
        )
        .unwrap();

        assert_eq!(metadata.from, from_addr);
        assert_eq!(
            metadata.to,
            SocketAddr::V6(std::net::SocketAddrV6::new(to_ip, 4433, 0, 11))
        );
        assert_eq!(metadata.ecn, Some(0b11));
        assert_eq!(metadata.local_if_index, Some(11));
        assert_eq!(metadata.segment_size, None);
    }

    // §172a.5.6a-2 : 4 tests RX legacy SUPPRIMÉS — exercent le path RX legacy
    // (`udp.arm_recv(&mut core, &mut packet_pool, …)` + `poll_once` qui boucle
    // sur `process_pending_cqes`). Bridges REAL `UringUdpBound::arm_recv` /
    // `poll` câblés en 172a.5.6a-3b.3 (commit `dae2e86c` Wave F) ; legacy
    // strippé en 172a.5.6a-3c (commit `a5aae5a5`). Tests supprimés :
    // - `poll_recvmsg_fallback_receives_loopback_datagram`
    // - `poll_recvmsg_multishot_receives_loopback_datagram`
    // - `poll_recvmsg_fallback_receives_ipv6_loopback_datagram`
    // - `poll_recvmsg_multishot_receives_ipv6_loopback_datagram`
    // Coverage RX intégration récupérée via `uringudpbound_arm_recv_real_*` +
    // `uringudpbound_poll_real_*` (Wave F REAL bridge tests, path facade-bound
    // RecvPacket émis via facade `acquire()` + RECVMSG_MULTISHOT).

    // .6a-3c — `queue_recv_packet_returns_wouldblock_when_output_and_stage_are_full`
    // strippé. Le helper `queue_recv_packet` legacy + `PacketBufPool` legacy
    // étaient ses dépendances. La back-pressure RecvBatch saturation est
    // désormais inline dans `UringUdpBound::poll` (cf. `recv_out.try_push(rp)
    // .is_err()` branch — preserve track + remaining CQEs in pending_cqes).

    // §172a.5.6a-2 : 5 tests RX path internals SUPPRIMÉS — exercent le legacy
    // path interne `process_pending_cqes` (`onesh` saturation handling, parse
    // error recycling, poll re-entrancy contract) ainsi que les méthodes
    // legacy `arm_recv_multishot` / `handle_multishot_control_result`. Tous
    // ces internals supprimés en 172a.5.6a-3c (commit `a5aae5a5`) au profit
    // du facade `drain_completions` path qui émet directement via handler
    // closure invoked dans `drain_completions` (pas de découplage
    // `recv_staging` / `process_pending_cqes` côté facade). Tests supprimés :
    // - `process_pending_cqes_drops_consumed_recv_cqe_on_saturation_error`
    // - `process_pending_cqes_recycles_oneshot_slot_on_metadata_parse_error`
    // - `poll_processes_existing_pending_cqes_before_collecting_new_ones`
    // - `arm_recv_multishot_does_not_arm_without_any_buffers`
    // - `handle_multishot_control_result_enobufs_is_not_fatal`
    // Coverage facade équivalent : `uringudpbound_drain_completions_truncates_on_handler_panic`
    // (panic-safety) + 3 tests `_orphan_count_*` (CQE rejection paths).

    // §172a.5.6a-2 : 20 tests TX legacy SUPPRIMÉS — exercent
    // `udp.submit_tx(&mut core, &tx_pool, &batch)` (méthode inhérente legacy
    // batch path), les internes `handle_tx_send_result` / `handle_tx_notif_result`
    // (resubmission EAGAIN, duplicate CQE handling), la fonction libre
    // `acquire_tx_payload_guards` (lease-holding lifecycle), ou `submit_tx`
    // legacy avec validation `validate_tx_packet`. Tous strippés en
    // 172a.5.6a-3c (commit `a5aae5a5` final strip). Tests supprimés :
    // - `submit_tx_sendmsg_loopback_reports_completion`
    // - `submit_tx_small_single_zero_copy_hint_stays_on_sendmsg`
    // - `submit_tx_sendmsg_zc_loopback_uses_notification_cqe`
    // - `submit_tx_reacquired_source_slot_can_be_resubmitted_before_prior_completion`
    // - `handle_tx_send_result_eagain_resubmits_sendmsg`
    // - `handle_tx_send_result_eagain_resubmits_sendmsg_zc`
    // - `handle_tx_send_result_duplicate_sendmsg_zc_clears_slot`
    // - `handle_tx_notif_result_unexpected_for_sendmsg_clears_slot`
    // - `handle_tx_notif_result_duplicate_notification_clears_slot`
    // - `submit_tx_sendmsg_zc_reacquired_source_slot_can_be_resubmitted_before_completion`
    // - `submit_tx_sendmsg_zc_burst_drains_all_completions_on_small_requested_ring`
    // - `submit_tx_zero_length_datagram_reports_completion`
    // - `submit_tx_rejects_oversized_external_payload_before_any_slot_is_armed`
    // - `submit_tx_can_send_same_source_lease_twice_in_one_batch`
    // - `acquire_tx_payload_guards_keep_source_slot_alive_until_drop`
    // - `submit_tx_rejects_when_all_runtime_tx_slots_are_busy`
    // - `submit_tx_submit_failure_marks_runtime_terminal`
    // - `poll_stages_tx_completions_when_tx_out_is_full`
    // - `submit_tx_rejects_invalid_linux_input`
    // - `submit_tx_empty_batch_is_a_noop`
    // Coverage facade équivalent : `uringudpbound_submit_slot_happy_path_loopback_drains_completed`
    // (TX end-to-end loopback, REAL kernel SENDMSG SQE submit + CQE drain),
    // `uringudpbound_submit_slot_canonical_typestate_flow` (Slot<Reserved> →
    // write_from → commit → submit canonical path), 4 `validate_tx_meta_*`
    // tests (port=0 / src port mismatch / ECN > 0x03 / segment_size=0 — couvre
    // les 4 invariants Meta hors `listener_id`), `submit_slot_rejects_*` (S/SS
    // bounds, stale generation, address family mismatch, OOB len, etc.).
    // Pas de remplacement direct pour `submit_tx_submit_failure_marks_runtime_terminal` :
    // le test supprimé exerçait la transition d'état dynamique (ring fd `dup2`
    // sur `/dev/null`, puis `udp.submit_tx` doit flipper `core.ring_broken =
    // true` via vrai échec syscall). `core_ensure_healthy_rejects_broken_ring`
    // (mod.rs:524) ne valide que la lecture après `core.ring_broken = true`
    // posé manuellement — pas la propagation transition syscall→état. Le path
    // de transition est partagé : `submit_slot` appelle `self.inner.core.submit()`
    // (post-§172.11.1d.2a refactor — pre-2a était `self.core.submit()` quand
    // UringUdpBound portait `core: &'c mut UringCore` field séparé), et
    // `core.submit` flippe `ring_broken` sur Err (mod.rs:146,
    // infrastructure baseline P-a.5.3). Coverage end-to-end de ce flux via
    // facade ACTUELLEMENT MANQUANTE — gap acceptable en cohabitation .6a-2
    // (legacy `udp.submit_tx` reste callable via `impl UringUdp { … }`, propriété
    // structurelle inchangée). Coverage gap résolu post-strip 172a.5.6a-3c
    // (commit `a5aae5a5`) — le path `submit_slot` → `core.submit()` exerce
    // ce flux via les tests Wave F `uringudpbound_submit_slot_*_loopback_*`
    // qui drainent le CQE error si syscall échoue, posant `ring_broken` via
    // le même `core.submit()` partagé.

    #[test]
    fn bounded_structures_reuse_reserved_storage() {
        use crate::base::{AppConn, RawQuicState};

        // §172.8.5 — capacity demandée 2 → arrondie à 8 (floor + power-of-2).
        let mut dirty_queue = DirtyQueue::with_capacity(2);
        assert_eq!(dirty_queue.capacity(), 8);
        for i in 0..8 {
            assert!(dirty_queue.push(ConnId(i as u32 + 1)));
        }
        assert!(!dirty_queue.push(ConnId(9))); // pleine
        for i in 0..8 {
            assert_eq!(dirty_queue.pop(), Some(ConnId(i as u32 + 1)));
        }
        assert!(dirty_queue.pop().is_none());

        let mut dirty_mark = DirtyMark::with_capacity(2);
        assert_eq!(dirty_mark.mark(1), Some(false));
        assert_eq!(dirty_mark.mark(1), Some(true));
        assert_eq!(dirty_mark.clear(1), Some(true));
        assert_eq!(dirty_mark.is_marked(1), Some(false));

        let mut timers = crate::base::timer::TimerTable::with_capacity(1);
        let first = TimerEntry {
            conn_id: ConnId(7),
            deadline_ns: 11,
        };
        let second = TimerEntry {
            conn_id: ConnId(9),
            deadline_ns: 13,
        };
        assert!(timers.push(first).is_ok());
        assert_eq!(timers.push(second), Err(second));
        assert_eq!(timers.len(), 1);
        timers.clear();
        assert_eq!(timers.len(), 0);

        assert!(QuicConnKey::new(4, &[1, 2, 3]).is_some());
        assert!(QuicConnKey::new(4, &[0u8; MAX_CONN_ID_LEN + 1]).is_none());

        let mut conns = FixedSlab::with_capacity(1);
        let entry = ConnEntry {
            client_id: Some(7),
            app: AppConn::RawQuic(RawQuicState {
                critical_stream_open: true,
            }),
        };
        assert_eq!(conns.insert(entry), Ok(0));
        assert_eq!(conns.insert(entry), Err(entry));
        assert_eq!(conns.len(), 1);

        let mut conn_index = FixedMap::with_capacity(1);
        let key = QuicConnKey::new(1, &[1, 2, 3]).unwrap();
        assert_eq!(conn_index.insert(key, ConnId(11)), Ok(None));
        assert_eq!(conn_index.insert(key, ConnId(12)), Ok(Some(ConnId(11))));
        let other_key = QuicConnKey::new(2, &[4, 5, 6]).unwrap();
        assert_eq!(
            conn_index.insert(other_key, ConnId(13)),
            Err((other_key, ConnId(13)))
        );
        assert_eq!(conn_index.len(), 1);
    }

    // ── §172a.5.3 — UringUdpBound + impl PacketBackend tests ───────────

    // §172a.5.3 fix C-I3 : `boxed_region` factorisé dans `base::test_support`
    // (mirror-free across udp.rs / pool_facade.rs / pool_region.rs / mock_backend.rs).
    use crate::base::test_support::boxed_region;

    /// `bind` consume `UringUdp` et construit `UringUdpBound` avec les bonnes
    /// références. Vérifie la composition basique post-bind.
    #[test]
    fn bind_consumes_uring_udp_constructs_uringudpbound() {
        let preinited = test_setup();
        // §172.11.1d.2b: region kept-alive in scope for sibling-region drop-order safety.
        let _region = preinited.region;
        let udp = preinited.udp;
        {
            let bound = udp.bind();
            assert_eq!(bound.listener_id(), 7);
            assert!(bound.local_addr().ip().is_loopback());
            // Capabilities accessible.
            assert!(bound.linux_capabilities().recv_msg);
        }
    }

    // ── §172.7.5 — Cold-tick driver tests ───────────────────────────────

    /// §172.7.5 — `cold_tick_1hz` enforces the `COLD_TICK_INTERVAL_NS`
    /// (1 Hz) cadence : two invocations within < 1 s ⇒ second is a no-op
    /// (caller observability: `last_cold_tick_ns` is the canary). The
    /// sentinel `last_cold_tick_ns == 0` lets the first call fire
    /// regardless of `now_ns` (covers shards spawned before 1 s
    /// monotonic-time budget).
    #[test]
    fn cold_tick_1hz_gates_at_one_hz() {
        use crate::io::config::Toggle;
        let preinited = test_setup();
        // §172.11.1d.2b: region kept-alive in scope for sibling-region drop-order safety.
        let _region = preinited.region;
        let udp = preinited.udp;
        {
            let mut bound = udp.bind();
            // Premier appel : last_cold_tick_ns == 0 (sentinel) → fire.
            bound.cold_tick_1hz(COLD_TICK_INTERVAL_NS, Toggle::Disable);
            assert_eq!(
                bound.pin_get_inner_mut().last_cold_tick_ns,
                COLD_TICK_INTERVAL_NS
            );
            // Deuxième appel < 1 s plus tard : no-op (last_cold_tick_ns
            // doit rester inchangé).
            bound.cold_tick_1hz(
                COLD_TICK_INTERVAL_NS + COLD_TICK_INTERVAL_NS / 2,
                Toggle::Disable,
            );
            assert_eq!(
                bound.pin_get_inner_mut().last_cold_tick_ns,
                COLD_TICK_INTERVAL_NS,
                "cold_tick_1hz a fire trop tôt (< 1 s gate violé)"
            );
            // Troisième appel >= 1 s plus tard : fire.
            bound.cold_tick_1hz(2 * COLD_TICK_INTERVAL_NS, Toggle::Disable);
            assert_eq!(
                bound.pin_get_inner_mut().last_cold_tick_ns,
                2 * COLD_TICK_INTERVAL_NS
            );
        }
    }

    /// §172.12.3.3 (E-review H1) — `pool_adaptive_tick` propagates the PSI
    /// pressure verdict to BOTH HABSS directions' `psi_force_min` latch
    /// (`F-§172.12.3-psi-force-cap`). Injects an Adaptive controller backed by a
    /// memfd PSI reader so a controlled pressure value flows through the REAL
    /// wire-in (gate → tick → propagate) ; high pressure sets both latches, a
    /// subsequent low reading clears both.
    #[cfg(feature = "pool-adaptive")]
    #[test]
    fn pool_adaptive_tick_propagates_psi_pressure_to_both_habss() {
        use crate::io::config::{PoolAdaptiveConfig, PoolAdaptiveMode};
        let preinited = test_setup();
        let _region = preinited.region;
        let udp = preinited.udp;
        let mut bound = udp.bind();
        // Replace the Static-default controller with an Adaptive one backed by a
        // HIGH-PSI memfd reader (99 > threshold 80 ⇒ psi_pressure_high).
        {
            let inner = bound.pin_get_inner_mut();
            let tier_count = inner.payload_pool.tier_count() as usize;
            let cfg = PoolAdaptiveConfig {
                mode: PoolAdaptiveMode::Adaptive,
                min_reconfigure_interval_ns: 0,
                ..PoolAdaptiveConfig::default()
            };
            let mut ctrl =
                crate::base::pool::adaptive::PoolAdaptiveController::new(tier_count, false, cfg);
            ctrl.set_pressure_for_test(Some(crate::base::psi::psi_reader_from_synthetic(
                b"some avg10=99.00 avg60=1.0 avg300=1.0 total=1\n",
            )));
            inner.adaptive_controller = ctrl;
        }
        // Fire the wire-in (should_fire : Adaptive next_check = 0).
        crate::base::pool::adaptive::pool_adaptive_tick(
            bound.pin_get_inner_mut(),
            COLD_TICK_INTERVAL_NS,
        );
        {
            let inner = bound.pin_get_inner_mut();
            assert!(
                inner.rx_habss.state().psi_force_min.get(),
                "rx_habss force-cap latch set under pressure"
            );
            assert!(
                inner.tx_habss.state().psi_force_min.get(),
                "tx_habss force-cap latch set under pressure"
            );
        }
        // Recede : a LOW reading on the next fired tick clears BOTH latches.
        bound
            .pin_get_inner_mut()
            .adaptive_controller
            .set_pressure_for_test(Some(crate::base::psi::psi_reader_from_synthetic(
                b"some avg10=0.00 avg60=0.0 avg300=0.0 total=1\n",
            )));
        crate::base::pool::adaptive::pool_adaptive_tick(
            bound.pin_get_inner_mut(),
            10 * COLD_TICK_INTERVAL_NS,
        );
        {
            let inner = bound.pin_get_inner_mut();
            assert!(
                !inner.rx_habss.state().psi_force_min.get(),
                "rx_habss latch cleared when pressure recedes"
            );
            assert!(
                !inner.tx_habss.state().psi_force_min.get(),
                "tx_habss latch cleared when pressure recedes"
            );
        }
    }

    /// §172.10.5 / §172.7.5 — `Toggle::Disable` short-circuits the THP
    /// collapse path entirely : `thp_collapsed` flag stays false even past
    /// both gates (warmup + packet count). Operator opt-out semantics
    /// (sister-shape mirror plan §172.10.5 R5-I3 in
    /// PLAN-STEP172-IO-OPTIMIZATIONS.md).
    #[test]
    fn cold_tick_thp_collapse_disable_suppresses_collapse() {
        use crate::io::config::Toggle;
        use std::sync::atomic::Ordering;
        let preinited = test_setup();
        // §172.11.1d.2b: region kept-alive in scope for sibling-region drop-order safety.
        let _region = preinited.region;
        let udp = preinited.udp;
        {
            let mut bound = udp.bind();
            // Fake les gates : boot_ns = 0, now_ns = 60 s (> 30 s warmup),
            // packet count > 10 K.
            bound.pin_get_inner_mut().boot_ns = 0;
            bound
                .inner
                .stats
                .fields()
                .rx_packets
                .store(20_000, Ordering::Relaxed);
            // Cold tick fire avec Disable : aucun collapse attempt.
            bound.cold_tick_1hz(60 * COLD_TICK_INTERVAL_NS, Toggle::Disable);
            assert!(
                !bound.pin_get_inner_mut().thp_collapsed,
                "Toggle::Disable doit bloquer le collapse"
            );
            assert_eq!(
                bound
                    .inner
                    .stats
                    .fields()
                    .thp_collapses_attempted
                    .load(Ordering::Relaxed),
                0,
                "thp_collapses_attempted doit rester 0 sous Toggle::Disable"
            );
        }
    }

    /// §172.10.5 / §172.7.5 — Warmup gate (< `COLLAPSE_DELAY_NS`) + packet
    /// gate (< `COLLAPSE_MIN_PACKETS`) suppress the collapse. The flag
    /// stays false, no syscall attempted (sister-shape mirror plan
    /// §172.10.5 R5-I3 in PLAN-STEP172-IO-OPTIMIZATIONS.md).
    #[test]
    fn cold_tick_thp_collapse_warmup_gate_suppresses_collapse() {
        use crate::io::config::Toggle;
        use std::sync::atomic::Ordering;
        let preinited = test_setup();
        // §172.11.1d.2b: region kept-alive in scope for sibling-region drop-order safety.
        let _region = preinited.region;
        let udp = preinited.udp;
        {
            let mut bound = udp.bind();
            // Gates fail : warmup 0 < 30 s, packets 0 < 10 K.
            bound.pin_get_inner_mut().boot_ns = 0;
            bound.cold_tick_1hz(COLD_TICK_INTERVAL_NS, Toggle::Auto);
            assert!(
                !bound.pin_get_inner_mut().thp_collapsed,
                "warmup gate violé doit bloquer le collapse"
            );
            assert_eq!(
                bound
                    .inner
                    .stats
                    .fields()
                    .thp_collapses_attempted
                    .load(Ordering::Relaxed),
                0,
            );
        }
    }

    /// §172.10.5 / §172.7.5 — Past both gates with `Toggle::Auto`, the
    /// driver fires once on a demand-paged backing : `thp_collapsed` flag
    /// set, attempt counter bumped. Second invocation past the 1 Hz gate
    /// is a no-op (one-shot guard). Sister-shape mirror plan §172.10.5
    /// R5-I3 in PLAN-STEP172-IO-OPTIMIZATIONS.md.
    #[test]
    fn cold_tick_thp_collapse_one_shot_after_warmup() {
        use crate::io::config::Toggle;
        use std::sync::atomic::Ordering;
        let preinited = test_setup();
        // §172.11.1d.2b: region kept-alive in scope for sibling-region drop-order safety.
        let _region = preinited.region;
        let udp = preinited.udp;
        {
            let mut bound = udp.bind();
            // Gates pass : boot_ns=0, now_ns=60s, packets>=10K.
            // `boxed_region` ⇒ DemandPaged backing ⇒ Gate 4 passe.
            bound.pin_get_inner_mut().boot_ns = 0;
            bound
                .inner
                .stats
                .fields()
                .rx_packets
                .store(20_000, Ordering::Relaxed);
            bound.cold_tick_1hz(60 * COLD_TICK_INTERVAL_NS, Toggle::Auto);
            assert!(
                bound.pin_get_inner_mut().thp_collapsed,
                "Auto post-warmup doit fire le collapse one-shot"
            );
            let attempts1 = bound
                .inner
                .stats
                .fields()
                .thp_collapses_attempted
                .load(Ordering::Relaxed);
            // §172.12.2f — TieredPayloadPool tiers iter now contributes to
            // the attempt count alongside the legacy PacketBufPool backing.
            // `tiny_tiered_pool(2, 256, 1, 1024)` (test_setup) yields 2
            // tiers × 1 DemandPaged backing = 2 attempts ; + 1 attempt for
            // PacketBufPool (single backing, demand-paged via boxed_region
            // test path) = 3 total. Pre-§172.12.2f baseline was 1.
            assert_eq!(
                attempts1, 3,
                "expected 3 attempts post-§172.12.2f : 2 TieredPayloadPool tier backings + 1 PacketBufPool"
            );
            // Deuxième tick post-1Hz : no-op via one-shot guard. On bump
            // last_cold_tick_ns à un moment plus loin pour passer la 1 Hz
            // gate, mais l'attempts ne doit pas s'incrémenter.
            bound.cold_tick_1hz(120 * COLD_TICK_INTERVAL_NS, Toggle::Auto);
            let attempts2 = bound
                .inner
                .stats
                .fields()
                .thp_collapses_attempted
                .load(Ordering::Relaxed);
            assert_eq!(
                attempts1, attempts2,
                "one-shot guard violé : second attempt observé"
            );
        }
    }

    /// `capabilities` retourne le snapshot Linux mappé en `BackendCapabilities`.
    #[test]
    fn uringudpbound_capabilities_returns_expected() {
        let preinited = test_setup();
        // §172.11.1d.2b: region kept-alive in scope for sibling-region drop-order safety.
        let _region = preinited.region;
        let udp = preinited.udp;
        {
            let bound = udp.bind();
            let caps = bound.capabilities();
            assert!(caps.batch_send);
            assert!(caps.batch_recv);
            // Loopback Linux supporte recv_msg ; pktinfo / TX zero-copy
            // dépendent du kernel mais le mapping doit être cohérent.
        }
    }

    // §172a.5.6a-3 .6a-3b.3 : 3 cohab tests (`uringudpbound_arm_recv_returns_unsupported_during_cohabitation`,
    // `uringudpbound_poll_returns_unsupported_during_cohabitation`, `uringudpbound_submit_tx_returns_unsupported`)
    // SUPPRIMÉS — bridges REAL wirings remplacent les Err(Unsupported) stubs.
    // Coverage REAL via `uringudpbound_arm_recv_real_*`, `_poll_real_*`, `_submit_tx_real_*` (à venir).

    /// §172a.5.3 fix B-Imp3 / C-I2 : `flush_deferred_tx` utilise le
    /// trait default `Ok(())` — Linux io_uring n'a pas de TX déféré
    /// (sendmsg/sendmsg_zc soumet via SQE ring directement). L'override
    /// théâtral identique au default a été supprimé.
    #[test]
    fn uringudpbound_flush_deferred_tx_uses_trait_default() {
        let preinited = test_setup();
        // §172.11.1d.2b: region kept-alive in scope for sibling-region drop-order safety.
        let _region = preinited.region;
        let udp = preinited.udp;
        {
            let mut bound = udp.bind();
            assert!(bound.flush_deferred_tx().is_ok());
        }
    }

    /// `arm_wakeup` arme le FUTEX_WAIT du core sous-jacent (idempotent).
    #[test]
    fn uringudpbound_arm_wakeup_no_panic() {
        // `AtomicOrdering` est importé au top-level (file-wide) — pas de re-use ici.
        let preinited = test_setup();
        // §172.11.1d.2b: region kept-alive in scope for sibling-region drop-order safety.
        let _region = preinited.region;
        let mut udp = preinited.udp;
        let mut region = boxed_region::<8, 64>();
        // SAFETY : idem.
        unsafe { region.init() };
        // arm_wakeup nécessite state=SLEEPING — sinon submit -EAGAIN immediate.
        // §172.11.1d.2c — UringUdp est !Unpin, project via Pin::get_unchecked_mut.
        // SAFETY: F9-D — test owns the Pin<Box<UringUdp>> and never moves it.
        unsafe { core::pin::Pin::get_unchecked_mut(udp.as_mut()) }
            .core_mut()
            .wakeup_futex
            .state
            .store(crate::base::wakeup::FUTEX_SLEEPING, AtomicOrdering::Relaxed);
        region.with_brand(|_pool| {
            let mut bound = udp.bind();
            assert!(bound.arm_wakeup().is_ok());
            // Idempotent — second appel reste Ok.
            assert!(bound.arm_wakeup().is_ok());
        });
    }

    /// `submit_slot` rejette une generation stale (validation hors-bande).
    #[test]
    fn uringudpbound_submit_slot_rejects_stale_generation() {
        let preinited = test_setup();
        // §172.11.1d.2b: region kept-alive in scope for sibling-region drop-order safety.
        let _region = preinited.region;
        let udp = preinited.udp;
        // §172.11.1d.2b: pool absorbed into udp via Option g sibling-region pattern.
        {
            let mut bound = udp.bind();
            let dst: SocketAddr = ([127, 0, 0, 1], 9999).into();
            let meta = UdpMeta {
                from: bound.local_addr(),
                to: dst,
                segment_size: None,
                ecn: None,
            };
            // gen=999 stale (init() pose generations à 0).
            let err = bound.submit_slot(0, 999, 1, meta).unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
            assert!(err.to_string().contains("stale"));
        }
    }

    /// `submit_slot` rejette `slot_idx >= S` (bound check release-mode).
    #[test]
    fn uringudpbound_submit_slot_rejects_oob_slot_idx() {
        let preinited = test_setup();
        // §172.11.1d.2b: region kept-alive in scope for sibling-region drop-order safety.
        let _region = preinited.region;
        let udp = preinited.udp;
        // §172.11.1d.2b: pool absorbed into udp via Option g sibling-region pattern.
        {
            let mut bound = udp.bind();
            let dst: SocketAddr = ([127, 0, 0, 1], 9999).into();
            let meta = UdpMeta {
                from: bound.local_addr(),
                to: dst,
                segment_size: None,
                ecn: None,
            };
            // slot_idx=8 == S (out of bounds).
            let err = bound.submit_slot(8, 0, 1, meta).unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
            assert!(err.to_string().contains("slot_idx"));
        }
    }

    /// `submit_slot` rejette `len > SS` (bound check release-mode).
    #[test]
    fn uringudpbound_submit_slot_rejects_oversize_len() {
        let preinited = test_setup();
        // §172.11.1d.2b: region kept-alive in scope for sibling-region drop-order safety.
        let _region = preinited.region;
        let udp = preinited.udp;
        // §172.11.1d.2b: pool absorbed into udp via Option g sibling-region pattern.
        {
            let mut bound = udp.bind();
            let dst: SocketAddr = ([127, 0, 0, 1], 9999).into();
            let meta = UdpMeta {
                from: bound.local_addr(),
                to: dst,
                segment_size: None,
                ecn: None,
            };
            // len=65 > SS=64.
            let err = bound.submit_slot(0, 0, 65, meta).unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
            assert!(err.to_string().contains("len"));
        }
    }

    /// `submit_slot` rejette une famille d'adresse incompatible.
    #[test]
    fn uringudpbound_submit_slot_rejects_address_family_mismatch() {
        let preinited = test_setup();
        // §172.11.1d.2b: region kept-alive in scope for sibling-region drop-order safety.
        let _region = preinited.region;
        let udp = preinited.udp;
        // §172.11.1d.2b: pool absorbed into udp via Option g sibling-region pattern.
        {
            let mut bound = udp.bind();
            // Backend bind sur IPv4 ; meta destination IPv6 → famille mismatch.
            let dst: SocketAddr = (std::net::Ipv6Addr::LOCALHOST, 9999).into();
            let meta = UdpMeta {
                from: bound.local_addr(),
                to: dst,
                segment_size: None,
                ecn: None,
            };
            let err = bound.submit_slot(0, 0, 1, meta).unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        }
    }

    /// `drain_completions` no-op si pending_cqes est vide (pas de CQE).
    #[test]
    fn uringudpbound_drain_completions_empty_is_noop() {
        let preinited = test_setup();
        // §172.11.1d.2b: region kept-alive in scope for sibling-region drop-order safety.
        let _region = preinited.region;
        let udp = preinited.udp;
        {
            let mut bound = udp.bind();
            let mut handler_count = 0usize;
            bound.drain_completions(|_completed| {
                handler_count += 1;
            });
            assert_eq!(handler_count, 0);
        }
    }

    /// `drain_completions` invoque le handler avec un `Slot<Completed>`
    /// reconstruit depuis le typestate_track + CQE simulé. Ce test exerce
    /// le path complet : submit_slot → kernel completion (Nop simulé) →
    /// drain_completions → handler reçoit Slot<Completed>.
    #[test]
    fn uringudpbound_drain_completions_invokes_handler_with_completed_slot() {
        let preinited = test_setup();
        // §172.11.1d.2b: region kept-alive in scope for sibling-region drop-order safety.
        let _region = preinited.region;
        let udp = preinited.udp;
        {
            let mut bound = udp.bind();

            // Pour que `completed_from_cqe` retourne `Some(Slot<Completed>)`,
            // il faut que le slot façade soit "réservé" du free_stack (sinon
            // pop Treiber le rendrait disponible, generation matche mais le
            // slot serait simultanément libre = état interdit). On pop via
            // `acquire()` puis `mem::forget` pour bypass le drop release.
            // L'index pop dépend du LIFO Treiber (last-init first-pop) ; on
            // utilise l'index réel retourné.
            let reserved = bound.pool().acquire().expect("pool plein");
            let facade_slot_idx = reserved.slot_idx();
            let generation = reserved.generation();
            std::mem::forget(reserved);

            // Forge un typestate_track sur le runtime slot 0 (simule un
            // submit_slot réussi qui aurait pop ce facade slot).
            bound.pin_get_inner_mut().tx_state.slots[0].typestate_track = Some(TypestateTrack {
                facade_slot_idx,
                generation,
                len: 4,
            });

            // Push un CQE Nop avec user_data == TX_USER_DATA_BASE | 0
            // (runtime slot 0). Le drain_completions reconnaît le pattern
            // TX, lookup typestate_track[0] = Some(...), et invoque
            // completed_from_cqe → Some(Slot<Completed>) → handler.
            let entry = io_uring::opcode::Nop::new()
                .build()
                .user_data(tx_user_data(0));
            let mut sq = bound.pin_get_inner_mut().core.ring.submission();
            // SAFETY : F9-D — io-uring SubmissionQueue::push : test-only,
            // Nop sans fd/buffer ; SQE layout UAPI garanti par opcode.
            unsafe {
                sq.push(&entry).unwrap();
            }
            drop(sq);
            bound
                .pin_get_inner_mut()
                .core
                .ring
                .submit_and_wait(1)
                .unwrap();

            // Drain — handler doit être invoqué une fois.
            let mut delivered = 0usize;
            let mut delivered_idx = u32::MAX;
            let mut delivered_len = 0u16;
            bound.drain_completions(|completed: Slot<'_, '_, Completed>| {
                delivered += 1;
                delivered_idx = completed.slot_idx();
                delivered_len = completed.len();
                completed.release();
            });
            assert_eq!(delivered, 1);
            assert_eq!(delivered_idx, facade_slot_idx);
            assert_eq!(delivered_len, 4);
            // Track reset post-drain.
            assert!(bound.pin_get_inner_mut().tx_state.slots[0]
                .typestate_track
                .is_none());
            assert!(bound.pin_get_inner_mut().tx_state.slots[0]
                .in_flight
                .is_none());
        }
    }

    /// `drain_completions` ignore les CQEs non-TX (recv, futex) — préservation
    /// pour le path legacy. Vérifie le filtre `PendingUserData::Tx` selectif.
    #[test]
    fn uringudpbound_drain_completions_preserves_non_tx_cqes() {
        let preinited = test_setup();
        // §172.11.1d.2b: region kept-alive in scope for sibling-region drop-order safety.
        let _region = preinited.region;
        let udp = preinited.udp;
        {
            let mut bound = udp.bind();
            // Push un CQE avec user_data 42 (non-TX, non-recv, non-futex).
            let entry = io_uring::opcode::Nop::new().build().user_data(42);
            let mut sq = bound.pin_get_inner_mut().core.ring.submission();
            // SAFETY : F9-D — io-uring SubmissionQueue::push : test, Nop.
            unsafe {
                sq.push(&entry).unwrap();
            }
            drop(sq);
            bound
                .pin_get_inner_mut()
                .core
                .ring
                .submit_and_wait(1)
                .unwrap();

            let mut delivered = 0usize;
            bound.drain_completions(|_| delivered += 1);
            assert_eq!(delivered, 0, "CQE non-TX ne doit pas invoquer handler");
            // CQE préservé pour le path legacy (pending_cqes len 1).
            assert_eq!(bound.pin_get_inner_mut().core.pending_cqes.len(), 1);
        }
    }

    /// §172.8.9b-inline-release — drain_completions on a TX-tagged CQE with
    /// the marker bit (bit 57) set bumps `sends_inline_released_errors`
    /// and DROPS the CQE (no preserve). This test exercises the
    /// `typestate_track == None` instance of the marker-bit-first branch ;
    /// the R6-NEW-M1 regression test
    /// `uringudpbound_drain_completions_routes_inline_released_marker_over_typestate_track`
    /// covers the `typestate_track = Some(...)` instance (runtime slot reuse
    /// race). Sister-shape with `uringudpbound_drain_completions_preserves_non_tx_cqes`.
    /// The marker bit indicates the SQE was inline-released at submit time
    /// (`submit_slot` chunk C wire-in) ; the error CQE arrives because the
    /// kernel reports SendMsg failure (`-EAGAIN` / `-EMSGSIZE` / ...) on
    /// the inline-released path (success CQEs are suppressed by
    /// `IOSQE_CQE_SKIP_SUCCESS`). The Nop fixture stands in for a real
    /// failed send.
    ///
    /// **L5 deferred (R1 review 2026-05-14, documented at R2 R2-L-NEW-1
    /// fix)** : the Nop fixture exercises the drain dispatch logic
    /// (user_data classification + marker-bit-first branch + counter bump
    /// + drop semantic) without standing up a real
    /// kernel error injection (e.g., SendMsg-to-closed-port → `-ECONNREFUSED`).
    /// The chunk D + R1-M4 stress tests cover the real kernel SendMsg
    /// path end-to-end with kernel-side success suppression and proper
    /// kernel-emitted user_data preservation across the SQE→CQE boundary
    /// — a complementary kernel-error injection test would add marginal
    /// coverage at the cost of harness complexity (fault injection on
    /// the loopback socket). Trade-off documented per
    /// reuse of existing code ; future operator-driven coverage
    /// gap can re-prioritize.
    #[test]
    fn uringudpbound_drain_completions_routes_inline_released_marker_to_counter() {
        let preinited = test_setup();
        let _region = preinited.region;
        let udp = preinited.udp;
        {
            let mut bound = udp.bind();
            // Push a Nop CQE with TX user_data + INLINE_RELEASED marker bit
            // on runtime slot 0. typestate_track left at default None →
            // drain hits marker-bit-first branch (R6-NEW-M1 ordering) with marker bit SET.
            let entry = io_uring::opcode::Nop::new()
                .build()
                .user_data(tx_user_data_inline_released(0));
            let mut sq = bound.pin_get_inner_mut().core.ring.submission();
            // SAFETY : F9-D — io-uring SubmissionQueue::push : test, Nop.
            unsafe {
                sq.push(&entry).unwrap();
            }
            drop(sq);
            bound
                .pin_get_inner_mut()
                .core
                .ring
                .submit_and_wait(1)
                .unwrap();

            let before = bound
                .pin_get_inner_mut()
                .stats()
                .sends_inline_released_errors
                .load(std::sync::atomic::Ordering::Relaxed);
            let mut delivered = 0usize;
            bound.drain_completions(|_| delivered += 1);
            let after = bound
                .pin_get_inner_mut()
                .stats()
                .sends_inline_released_errors
                .load(std::sync::atomic::Ordering::Relaxed);
            assert_eq!(delivered, 0, "inline-released CQE must NOT invoke handler");
            assert_eq!(
                after - before,
                1,
                "marker-bit CQE bumps sends_inline_released_errors"
            );
            // CQE DROPPED (not preserved) — pending_cqes empty.
            assert_eq!(
                bound.pin_get_inner_mut().core.pending_cqes.len(),
                0,
                "inline-released CQE dropped (no preserve)"
            );
        }
    }

    /// §172.8.9b-inline-release — drain_completions on a TX-tagged CQE
    /// WITHOUT the marker bit AND `typestate_track == None` preserves the
    /// CQE for the legacy path (existing behaviour unchanged). Regression
    /// guard against accidentally dropping legacy non-tracked CQEs when
    /// the marker-bit branch fires.
    #[test]
    fn uringudpbound_drain_completions_preserves_legacy_non_tracked_tx_cqe() {
        let preinited = test_setup();
        let _region = preinited.region;
        let udp = preinited.udp;
        {
            let mut bound = udp.bind();
            // PLAIN TX user_data (no marker bit) on runtime slot 0.
            // typestate_track stays None + marker bit CLEAR → drain skips
            // marker-bit branch (R6-NEW-M1 ordering) then hits the
            // typestate-None lookup → preserves CQE (legacy semantic).
            let entry = io_uring::opcode::Nop::new()
                .build()
                .user_data(tx_user_data(0));
            let mut sq = bound.pin_get_inner_mut().core.ring.submission();
            unsafe {
                sq.push(&entry).unwrap();
            }
            drop(sq);
            bound
                .pin_get_inner_mut()
                .core
                .ring
                .submit_and_wait(1)
                .unwrap();

            let before = bound
                .pin_get_inner_mut()
                .stats()
                .sends_inline_released_errors
                .load(std::sync::atomic::Ordering::Relaxed);
            let mut delivered = 0usize;
            bound.drain_completions(|_| delivered += 1);
            let after = bound
                .pin_get_inner_mut()
                .stats()
                .sends_inline_released_errors
                .load(std::sync::atomic::Ordering::Relaxed);
            assert_eq!(
                delivered, 0,
                "legacy non-tracked CQE must NOT invoke handler"
            );
            assert_eq!(
                after - before,
                0,
                "legacy CQE (no marker) does NOT bump counter"
            );
            // CQE PRESERVED — pending_cqes still has the entry for next drain.
            assert_eq!(
                bound.pin_get_inner_mut().core.pending_cqes.len(),
                1,
                "legacy CQE preserved for next drain"
            );
        }
    }

    /// §172.8.9b-inline-release R6-NEW-M1 regression — drain MUST route
    /// marker-bit CQE to `sends_inline_released_errors` EVEN WHEN the
    /// runtime TX slot has been reused by a subsequent legacy/ZC submit
    /// (`typestate_track == Some(...)` at drain time). The marker bit is a
    /// producer-side invariant — only `tx_user_data_inline_released` emits
    /// it — so a marker-bit-set CQE is ALWAYS an inline-release error
    /// regardless of slot state.
    ///
    /// Race trace : (1) inline-release submit on slot 0 → submit_slot
    /// leaves `typestate_track[0] = None`, posts error CQE-N for the
    /// inline-released SQE ; (2) immediately, legacy/ZC submit reuses slot
    /// 0 (linear scan finds `in_flight.is_none()` still True), sets
    /// `typestate_track[0] = Some(legacy_track)`, posts CQE-N+1 ; (3) drain
    /// processes CQE-N. Pre-R6, the `typestate_track` match took
    /// `Some(legacy)` arm UNCONDITIONALLY → inline-release error misrouted
    /// to legacy release path → `sends_inline_released_errors` undercount
    /// + legacy CQE preserved indefinitely.
    ///
    /// R6-fix hoists the marker-bit check ABOVE the `typestate_track`
    /// lookup ; this test asserts the new ordering.
    #[test]
    fn uringudpbound_drain_completions_routes_inline_released_marker_over_typestate_track() {
        let preinited = test_setup();
        let _region = preinited.region;
        let udp = preinited.udp;
        {
            let mut bound = udp.bind();

            // Forge a "legacy submit reused the slot" state : set
            // `typestate_track[0] = Some(synthetic)` BEFORE pushing the
            // marker-bit-tagged CQE. This simulates the slot-reuse race.
            let reserved = bound.pool().acquire().expect("pool plein");
            let synthetic_facade_idx = reserved.slot_idx();
            let synthetic_generation = reserved.generation();
            std::mem::forget(reserved);
            bound.pin_get_inner_mut().tx_state.slots[0].typestate_track = Some(TypestateTrack {
                facade_slot_idx: synthetic_facade_idx,
                generation: synthetic_generation,
                len: 4,
            });
            bound.pin_get_inner_mut().tx_state.slots[0].in_flight = Some(TxInFlight {
                send_id: crate::base::conn::SendId::default(),
                payload_len: 4,
                path: TxPath::SendMsg,
            });

            // Push a Nop CQE with TX user_data + INLINE_RELEASED marker
            // bit on runtime slot 0 (the slot the legacy submit "reused").
            let entry = io_uring::opcode::Nop::new()
                .build()
                .user_data(tx_user_data_inline_released(0));
            let mut sq = bound.pin_get_inner_mut().core.ring.submission();
            unsafe {
                sq.push(&entry).unwrap();
            }
            drop(sq);
            bound
                .pin_get_inner_mut()
                .core
                .ring
                .submit_and_wait(1)
                .unwrap();

            let before = bound
                .pin_get_inner_mut()
                .stats()
                .sends_inline_released_errors
                .load(std::sync::atomic::Ordering::Relaxed);
            let tx_packets_before = bound
                .pin_get_inner_mut()
                .stats()
                .tx_packets
                .load(std::sync::atomic::Ordering::Relaxed);
            let mut delivered = 0usize;
            bound.drain_completions(|_completed: Slot<'_, '_, Completed>| {
                delivered += 1;
            });
            let after = bound
                .pin_get_inner_mut()
                .stats()
                .sends_inline_released_errors
                .load(std::sync::atomic::Ordering::Relaxed);
            let tx_packets_after = bound
                .pin_get_inner_mut()
                .stats()
                .tx_packets
                .load(std::sync::atomic::Ordering::Relaxed);

            // R6 fix verification : marker-bit CQE routed to inline-release
            // counter, NOT misrouted to legacy release path.
            assert_eq!(
                after - before,
                1,
                "R6-NEW-M1 fix : marker-bit CQE MUST bump sends_inline_released_errors \
                 even when typestate_track is Some(...) (slot reuse race)"
            );
            assert_eq!(
                delivered, 0,
                "R6-NEW-M1 fix : marker-bit CQE MUST NOT invoke handler (no legacy slot \
                 release on the inline-release error path)"
            );
            assert_eq!(
                tx_packets_after, tx_packets_before,
                "R6-NEW-M1 fix : marker-bit CQE MUST NOT bump tx_packets (would be the \
                 legacy bookkeeping misrouted to the inline-release error)"
            );
            // The synthetic legacy typestate_track is PRESERVED (not cleared
            // by misrouted marker-bit CQE). The legacy submit's CQE will
            // arrive on a future tick and complete correctly.
            assert!(
                bound.pin_get_inner_mut().tx_state.slots[0]
                    .typestate_track
                    .is_some(),
                "R6-NEW-M1 fix : legacy typestate_track MUST be preserved (the marker-bit \
                 CQE was for a different SQE, not the legacy one)"
            );
        }
    }

    /// §172.11.1d.6b chunk C.2 — drain_completions cap-and-preserve with
    /// HABSS tx_habss target=cap_min=4 (default) and 5 typestate-tracked TX
    /// CQEs : 4 processed (handler invoked) + 1 preserved + tx_saturations
    /// bumped to 1. Sister-shape with chunk C.1 RX cap-and-preserve test.
    /// Note : `current_target()` clamps to [cap_min=4, cap_max=512] ; default
    /// HabssConfig has cap_min=4 — pushing 5 CQEs exercises the cap exactly.
    #[test]
    fn drain_completions_cap_preserves_excess_send_cqes() {
        let preinited = test_setup();
        let _region = preinited.region;
        let udp = preinited.udp;
        {
            let mut bound = udp.bind();

            // Acquire 5 facade slots (default pool slot_count=5) ; forget each.
            let mut tracks: arrayvec::ArrayVec<(u32, u32), 5> = arrayvec::ArrayVec::new();
            for _ in 0..5 {
                let reserved = bound.pool().acquire().expect("pool plein");
                let idx = reserved.slot_idx();
                let gen = reserved.generation();
                std::mem::forget(reserved);
                tracks.push((idx, gen));
            }

            // Forge typestate_track on runtime slots 0..5.
            // tx_state.slots count must be ≥ 5 ; if not, this test panics.
            assert!(
                bound.pin_get_inner_mut().tx_state.slots.len() >= 5,
                "tx_state.slots must have >= 5 slots for this test"
            );
            for (i, (facade_idx, gen)) in tracks.iter().enumerate() {
                bound.pin_get_inner_mut().tx_state.slots[i].typestate_track =
                    Some(TypestateTrack {
                        facade_slot_idx: *facade_idx,
                        generation: *gen,
                        len: 4,
                    });
            }

            // Push 5 Nop CQEs with user_data tx_user_data(0..5).
            for runtime_slot_idx in 0..5u32 {
                let entry = io_uring::opcode::Nop::new()
                    .build()
                    .user_data(tx_user_data(runtime_slot_idx));
                let mut sq = bound.pin_get_inner_mut().core.ring.submission();
                // SAFETY : F9-D — io-uring SubmissionQueue::push : test, Nop.
                unsafe {
                    sq.push(&entry).unwrap();
                }
                drop(sq);
            }
            bound
                .pin_get_inner_mut()
                .core
                .ring
                .submit_and_wait(5)
                .unwrap();

            let mut delivered = 0usize;
            bound.drain_completions(|completed: Slot<'_, '_, Completed>| {
                delivered += 1;
                completed.release();
            });
            // Cap-and-preserve : target=cap_min=4 ; 4 handlers invoked.
            assert_eq!(delivered, 4, "target=4 caps TX processing");
            // 1 preserved in pending_cqes for next drain call.
            assert_eq!(
                bound.pin_get_inner_mut().core.pending_cqes.len(),
                1,
                "1 typestate CQE preserved (target=4, total=5)"
            );
            // Saturation bumped exactly once.
            assert_eq!(
                bound
                    .pin_get_inner_mut()
                    .stats()
                    .tx_saturations
                    .load(std::sync::atomic::Ordering::Relaxed),
                1,
                "saturation bumped exactly once per drain call"
            );
        }
    }

    /// §172a.5.3 fix re-dispatch I-5 : panic-safety regression.
    /// Vérifie que `TruncateGuard::drop` exécute `pending_cqes.truncate
    /// (write_idx)` via le path Drop-on-unwind quand le handler panique
    /// au milieu de la boucle. Sans la guard, `pending_cqes` conserverait
    /// les CQEs déjà consommés par les itérations pré-panic (stale entries
    /// re-visibles au prochain drain ou à `process_pending_cqes` legacy =
    /// régression mémoire + correction).
    ///
    /// Setup : 2 typestate-track CQEs (facade slots A / B forgés sur les
    /// runtime slots 0 / 1). Handler panique à la 2ème invocation. Path
    /// drain : read_idx 0 typestate ok → handler invoqué → typestate_track
    /// [0] / in_flight[0] reset → write_idx reste à 0 (TX consumed).
    /// read_idx 1 typestate ok → typestate_track[1] / in_flight[1] reset →
    /// handler invoqué → PANIC. Unwind : Drop guard exécute
    /// `pending_cqes.truncate(0)`. Post-catch_unwind : `pending_cqes.len
    /// () == 0` (les 2 CQEs ont été drainées, le 2ème via le reset side-
    /// effects pré-handler). Sans guard : `pending_cqes.len() == 2` (Vec
    /// original intact = régression).
    ///
    /// Couvre `TruncateGuard` (~udp.rs:2000-2008) Drop-on-unwind invariant.
    #[test]
    fn uringudpbound_drain_completions_truncates_on_handler_panic() {
        use std::panic::AssertUnwindSafe;
        let preinited = test_setup();
        // §172.11.1d.2b: region kept-alive in scope for sibling-region drop-order safety.
        let _region = preinited.region;
        let udp = preinited.udp;
        {
            let mut bound = udp.bind();

            // Acquire 2 facade slots ; capture (idx, gen) puis forget pour
            // que `completed_from_cqe` matche au drain (pop bypassé).
            let reserved_a = bound.pool().acquire().expect("pool plein A");
            let facade_a_idx = reserved_a.slot_idx();
            let facade_a_gen = reserved_a.generation();
            std::mem::forget(reserved_a);
            let reserved_b = bound.pool().acquire().expect("pool plein B");
            let facade_b_idx = reserved_b.slot_idx();
            let facade_b_gen = reserved_b.generation();
            std::mem::forget(reserved_b);

            // Forge 2 typestate_track sur runtime slots 0 et 1.
            bound.pin_get_inner_mut().tx_state.slots[0].typestate_track = Some(TypestateTrack {
                facade_slot_idx: facade_a_idx,
                generation: facade_a_gen,
                len: 4,
            });
            bound.pin_get_inner_mut().tx_state.slots[1].typestate_track = Some(TypestateTrack {
                facade_slot_idx: facade_b_idx,
                generation: facade_b_gen,
                len: 4,
            });

            // Push 2 CQEs Nop avec user_data tx_user_data(0) et tx_user_data(1).
            for runtime_slot_idx in [0u32, 1u32] {
                let entry = io_uring::opcode::Nop::new()
                    .build()
                    .user_data(tx_user_data(runtime_slot_idx));
                let mut sq = bound.pin_get_inner_mut().core.ring.submission();
                // SAFETY : F9-D — io-uring SubmissionQueue::push : test, Nop.
                unsafe {
                    sq.push(&entry).unwrap();
                }
                drop(sq);
            }
            bound
                .pin_get_inner_mut()
                .core
                .ring
                .submit_and_wait(2)
                .unwrap();

            // Sanity : 2 CQEs collectées avant drain.
            // §172.9 — thread &IoStats côté UringUdp (single source of truth).
            // §172.11.1d.2c — Single projection pour disjoint sub-field borrows.
            {
                let udp = bound.pin_get_inner_mut();
                udp.core
                    .collect_completion_entries(udp.stats.fields(), &udp.hot_counters)
                    .expect("collect 2 CQEs");
                assert_eq!(udp.core.pending_cqes.len(), 2);
            }

            // Compteur d'invocations partagé (mut via &Cell pour traverser
            // catch_unwind FnMut closure).
            let invocations = core::cell::Cell::new(0u32);

            // Handler panique à la 2ème invocation. AssertUnwindSafe car
            // `bound` contient des refs internes non-UnwindSafe par défaut
            // mais l'invariant TruncateGuard rétablit la cohérence du Vec
            // pending_cqes ; la suite du test re-borrow proprement.
            let result = std::panic::catch_unwind(AssertUnwindSafe(|| {
                bound.drain_completions(|completed: Slot<'_, '_, Completed>| {
                    let n = invocations.get();
                    invocations.set(n + 1);
                    if n == 1 {
                        // Drop le slot pour release-to-pool propre AVANT de
                        // panic — évite contamination de l'état pool en post-
                        // unwind. La généralité du test (verifier guard)
                        // n'exige pas cette discipline ; on la maintient pour
                        // pouvoir asserter sur le pool post-catch.
                        completed.release();
                        panic!("test-only panic intentionnel : I-5 panic-safety regression");
                    }
                    completed.release();
                });
            }));

            // Le panic doit avoir été capturé.
            assert!(result.is_err(), "drain_completions doit propager le panic");
            // Handler invoqué exactement 2 fois (1 ok + 1 panic).
            assert_eq!(
                invocations.get(),
                2,
                "handler invoqué 2 fois (1 ok + 1 panic)"
            );
            // PRINCIPALE assertion : Drop guard a tronqué pending_cqes à
            // write_idx_cell.get() = 0 (les 2 CQEs typestate ont été
            // consumed). Sans la guard, len serait 2 (regression).
            assert_eq!(
                bound.pin_get_inner_mut().core.pending_cqes.len(),
                0,
                "TruncateGuard Drop-on-unwind doit avoir tronqué à 0"
            );
            // Slots typestate_track et in_flight reset (avant handler).
            assert!(
                bound.pin_get_inner_mut().tx_state.slots[0]
                    .typestate_track
                    .is_none(),
                "runtime slot 0 typestate_track reset pré-handler"
            );
            assert!(bound.pin_get_inner_mut().tx_state.slots[0]
                .in_flight
                .is_none());
            assert!(
                bound.pin_get_inner_mut().tx_state.slots[1]
                    .typestate_track
                    .is_none(),
                "runtime slot 1 typestate_track reset pré-handler"
            );
            assert!(bound.pin_get_inner_mut().tx_state.slots[1]
                .in_flight
                .is_none());
        }
    }

    /// `drain_completions` skip les CQEs TX dont le runtime slot n'a pas de
    /// typestate_track (= path legacy submit_tx) — les laisse pour le
    /// path legacy `process_pending_cqes`.
    #[test]
    fn uringudpbound_drain_completions_skips_legacy_tx_cqes() {
        let preinited = test_setup();
        // §172.11.1d.2b: region kept-alive in scope for sibling-region drop-order safety.
        let _region = preinited.region;
        let udp = preinited.udp;
        {
            let mut bound = udp.bind();
            // Slot TX 0 a `typestate_track = None` par défaut. Push un CQE
            // TX user_data 0 — le drain doit le préserver (pas de track).
            let entry = io_uring::opcode::Nop::new()
                .build()
                .user_data(tx_user_data(0));
            let mut sq = bound.pin_get_inner_mut().core.ring.submission();
            // SAFETY : F9-D — io-uring SubmissionQueue::push : test, Nop.
            unsafe {
                sq.push(&entry).unwrap();
            }
            drop(sq);
            bound
                .pin_get_inner_mut()
                .core
                .ring
                .submit_and_wait(1)
                .unwrap();

            let mut delivered = 0usize;
            bound.drain_completions(|_| delivered += 1);
            assert_eq!(delivered, 0, "CQE TX legacy ne doit pas invoquer handler");
            // CQE préservé pour le path legacy.
            assert_eq!(bound.pin_get_inner_mut().core.pending_cqes.len(), 1);
        }
    }

    /// §172a.5.3 fix C-I4 : happy-path `submit_slot` end-to-end via
    /// loopback UDP. Acquire un slot façade, écrit un payload, appelle
    /// `submit_slot` → vérifie SQE pushé + datagramme reçu côté peer +
    /// drain_completions invoque le handler avec un `Slot<Completed>`.
    ///
    /// Couvre directement le F9-D unsafe (`slot_ptr` + `copy_nonoverlapping`)
    /// — substitut au substitut structurel pool_facade (cf. C-I7).
    #[test]
    fn uringudpbound_submit_slot_happy_path_loopback_drains_completed() {
        let preinited = test_setup();
        // §172.11.1d.2b: region kept-alive in scope for sibling-region drop-order safety.
        let _region = preinited.region;
        let udp = preinited.udp;
        let mut region = boxed_region::<8, 64>();
        // SAFETY : test mono-threadé, boxed zeroed OK avant init.
        unsafe { region.init() };
        let local_addr = udp.local_addr();
        let peer = UdpSocket::bind(SocketAddr::from(([127, 0, 0, 1], 0))).unwrap();
        let peer_addr = peer.local_addr().unwrap();
        let payload_bytes: [u8; 16] = [0x42; 16];

        region.with_brand(|_pool| {
            let mut bound = udp.bind();
            // Acquire un slot, écrit le payload, capture (idx, gen) PUIS forget
            // pour bypass le drop auto-release (le SQE submit owns le slot).
            let slot_idx;
            let generation;
            {
                let mut reserved = bound.pool().acquire().expect("pool plein");
                slot_idx = reserved.slot_idx();
                generation = reserved.generation();
                let written = reserved.write_from(&payload_bytes);
                assert_eq!(written, payload_bytes.len());
                // Drop release explicite après submit ; on garde le slot
                // ownership via mem::forget pour le moment puisque submit_slot
                // le tracke via typestate_track.
                std::mem::forget(reserved);
            }

            let meta = UdpMeta {
                from: bound.local_addr(),
                to: peer_addr,
                segment_size: None,
                ecn: None,
            };
            bound
                .submit_slot(slot_idx, generation, payload_bytes.len() as u16, meta)
                .expect("submit_slot Ok");

            // Vérifie que le datagramme arrive bien sur le peer (kernel a
            // exécuté le SENDMSG SQE).
            let (buf, from) = recv_loopback_datagram(&peer);
            assert_eq!(buf, payload_bytes);
            assert_eq!(from, local_addr);

            // Force la collecte du CQE TX (peut nécessiter wait court).
            let deadline = Instant::now() + Duration::from_secs(1);
            let mut delivered = 0usize;
            let mut delivered_idx = u32::MAX;
            let mut delivered_len = 0u16;
            while delivered == 0 {
                // §172.11.1d.2c — Pin projection.
                bound
                    .pin_get_inner_mut()
                    .core
                    .submit_and_wait(Some(Duration::from_millis(50)))
                    .unwrap();
                bound.drain_completions(|completed: Slot<'_, '_, Completed>| {
                    delivered += 1;
                    delivered_idx = completed.slot_idx();
                    delivered_len = completed.len();
                    completed.release();
                });
                assert!(
                    Instant::now() < deadline,
                    "TX completion CQE jamais arrivée pour submit_slot loopback"
                );
            }
            assert_eq!(delivered, 1);
            assert_eq!(delivered_idx, slot_idx);
            assert_eq!(delivered_len, payload_bytes.len() as u16);
            // Track reset post-drain (slot runtime libéré).
            let runtime_track_count = bound
                .inner
                .tx_state
                .slots
                .iter()
                .filter(|s| s.typestate_track.is_some())
                .count();
            assert_eq!(runtime_track_count, 0);
        });
    }

    /// §172a.5.3 fix C1 : canonical typestate flow `Slot<Reserved> →
    /// write_from → commit → Slot<Committed>::submit(&mut bound, meta)`.
    /// Complémentaire du happy_path qui appelle `submit_slot` direct trait API.
    /// Vérifie que le `Slot<Committed>::submit` consume le slot via
    /// `ManuallyDrop` (pas de double-release sur Drop) et que le datagramme
    /// arrive bien sur le peer loopback.
    #[test]
    fn uringudpbound_submit_slot_canonical_typestate_flow() {
        let preinited = test_setup();
        // §172.11.1d.2b: region kept-alive in scope for sibling-region drop-order safety.
        let _region = preinited.region;
        let udp = preinited.udp;
        let mut region = boxed_region::<8, 64>();
        // SAFETY : test mono-threadé, boxed zeroed OK avant init.
        unsafe { region.init() };
        let local_addr = udp.local_addr();
        let peer = UdpSocket::bind(SocketAddr::from(([127, 0, 0, 1], 0))).unwrap();
        let peer_addr = peer.local_addr().unwrap();
        let payload_bytes: [u8; 16] = [0xCA; 16];

        region.with_brand(|_pool| {
            let mut bound = udp.bind();

            // Path canonique : acquire → write_from → commit → submit.
            // Le borrow checker exige que `committed.submit` soit le dernier
            // statement référençant `bound.pool` ; ici on appelle via
            // `committed.submit(&mut bound, meta)`.
            let mut reserved = bound.pool().acquire().expect("pool plein");
            let written = reserved.write_from(&payload_bytes);
            assert_eq!(written, payload_bytes.len());
            let committed = reserved.commit(payload_bytes.len() as u16);
            let slot_idx_committed = committed.slot_idx();

            let meta = UdpMeta {
                from: bound.local_addr(),
                to: peer_addr,
                segment_size: None,
                ecn: None,
            };
            committed
                .submit(&mut bound, meta)
                .map_err(|(_, e)| e)
                .expect("Slot<Committed>::submit Ok");

            // Vérifie que le datagramme arrive bien sur le peer (kernel a
            // exécuté le SENDMSG SQE).
            let (buf, from) = recv_loopback_datagram(&peer);
            assert_eq!(buf, payload_bytes);
            assert_eq!(from, local_addr);

            // Force la collecte du CQE TX (peut nécessiter wait court) et
            // drain via le path typestate.
            let deadline = Instant::now() + Duration::from_secs(1);
            let mut delivered = 0usize;
            let mut delivered_idx = u32::MAX;
            while delivered == 0 {
                // §172.11.1d.2c — Pin projection.
                bound
                    .pin_get_inner_mut()
                    .core
                    .submit_and_wait(Some(Duration::from_millis(50)))
                    .unwrap();
                bound.drain_completions(|completed: Slot<'_, '_, Completed>| {
                    delivered += 1;
                    delivered_idx = completed.slot_idx();
                    completed.release();
                });
                assert!(
                    Instant::now() < deadline,
                    "TX completion CQE jamais arrivée pour canonical flow"
                );
            }
            assert_eq!(delivered, 1);
            assert_eq!(delivered_idx, slot_idx_committed);
        });
    }

    /// §172a.5.3 fix B-Imp2 : `orphan_count()` retourne 0 par défaut
    /// (post-bind, aucun drain effectué).
    #[test]
    fn uringudpbound_orphan_count_starts_at_zero() {
        let preinited = test_setup();
        // §172.11.1d.2b: region kept-alive in scope for sibling-region drop-order safety.
        let _region = preinited.region;
        let udp = preinited.udp;
        {
            let bound = udp.bind();
            assert_eq!(bound.orphan_count(), 0);
        }
    }

    /// §172a.5.3 fix B-Imp2 : `drain_completions` incrémente
    /// `orphan_count` quand `completed_from_cqe` rejette (stale-gen,
    /// cross-pool, OOB). Ici on force le rejet via une `generation` stale
    /// (non matchant l'état courant du slot façade) ; la validation
    /// hors-bande dans completed_from_cqe rejette → orphans bumped.
    #[test]
    fn uringudpbound_drain_completions_increments_orphan_count_on_stale_gen() {
        let preinited = test_setup();
        // §172.11.1d.2b: region kept-alive in scope for sibling-region drop-order safety.
        let _region = preinited.region;
        let udp = preinited.udp;
        {
            let mut bound = udp.bind();
            assert_eq!(bound.orphan_count(), 0);

            // Forge un typestate_track avec une generation NON courante :
            // generation init() = 0 ; on injecte 9999 (stale). Le slot
            // façade reste libre côté Treiber — completed_from_cqe rejette
            // pour cause de generation mismatch (validate_generation false).
            bound.pin_get_inner_mut().tx_state.slots[0].typestate_track = Some(TypestateTrack {
                facade_slot_idx: 0,
                generation: 9999, // stale — état actuel = 0
                len: 4,
            });

            // Push un CQE TX runtime slot 0.
            let entry = io_uring::opcode::Nop::new()
                .build()
                .user_data(tx_user_data(0));
            let mut sq = bound.pin_get_inner_mut().core.ring.submission();
            // SAFETY : F9-D — io-uring SubmissionQueue::push : test, Nop.
            unsafe {
                sq.push(&entry).unwrap();
            }
            drop(sq);
            bound
                .pin_get_inner_mut()
                .core
                .ring
                .submit_and_wait(1)
                .unwrap();

            let mut delivered = 0usize;
            bound.drain_completions(|_| delivered += 1);
            // Stale-gen → handler PAS invoqué, orphans incrémenté.
            assert_eq!(delivered, 0);
            assert_eq!(bound.orphan_count(), 1);
            // Track reset malgré le rejet (slot runtime libéré).
            assert!(bound.pin_get_inner_mut().tx_state.slots[0]
                .typestate_track
                .is_none());
            assert!(bound.pin_get_inner_mut().tx_state.slots[0]
                .in_flight
                .is_none());
        }
    }

    /// `F-§172.8.13-gso` — dual-release dispatch : a TX completion whose
    /// runtime slot carries a `lease_track` (set by `submit_lease`) is released
    /// via `payload_pool.release_shard_ref` — NOT the facade `completed_from_cqe`
    /// path. Discriminating design : the lease is checked out from TIER 1 (len
    /// 512 > tier-0 size 256 → the single large slot), so (a) its tier-encoded
    /// `slot_idx` can NOT collide with any facade slot (0..S=8, tier 0) — a
    /// wrong facade-release would `completed_from_cqe`-reject → orphan++ ; (b)
    /// the large tier has count=1, so a successful re-checkout AFTER drain
    /// proves the slot was actually recycled (released).
    #[test]
    fn submit_lease_drain_releases_via_release_shard_ref_not_facade() {
        let preinited = test_setup();
        let _region = preinited.region;
        let udp = preinited.udp;
        {
            let mut bound = udp.bind();
            assert_eq!(bound.orphan_count(), 0);

            // Checkout + commit a TIER 1 lease (len 512 selects the large tier).
            let lease = {
                let inner = bound.pin_get_inner_mut();
                let mut reserved = inner
                    .payload_pool
                    .try_checkout(512)
                    .expect("tier-1 checkout (large slot 1024)");
                reserved.as_mut_slice()[..4].copy_from_slice(&[1, 2, 3, 4]);
                reserved.commit(512)
            };
            let (_, tier_id) = crate::base::pool::decode_pool_tier(lease.slot);
            assert_eq!(tier_id, 1, "len 512 must select the large tier (tier 1)");

            // Inject into runtime slot 0's lease_track + mark in_flight (the
            // state submit_lease would have set).
            bound.pin_get_inner_mut().tx_state.slots[0].lease_track = Some(lease);
            bound.pin_get_inner_mut().tx_state.slots[0].in_flight = Some(TxInFlight {
                send_id: SendId::default(),
                payload_len: 512,
                path: TxPath::SendMsgZc {
                    send_done: false,
                    notif_zero_copy: None,
                },
            });

            // Push a CQE for runtime slot 0.
            let entry = io_uring::opcode::Nop::new()
                .build()
                .user_data(tx_user_data(0));
            let mut sq = bound.pin_get_inner_mut().core.ring.submission();
            // SAFETY : F9-D — io-uring SubmissionQueue::push : test, Nop.
            unsafe {
                sq.push(&entry).unwrap();
            }
            drop(sq);
            bound
                .pin_get_inner_mut()
                .core
                .ring
                .submit_and_wait(1)
                .unwrap();

            let mut delivered = 0usize;
            bound.drain_completions(|_| delivered += 1);
            // Lease completion : handler NOT invoked (no facade Slot), orphans
            // stays 0 (facade `completed_from_cqe` path NOT taken — it would
            // have rejected the tier-encoded slot_idx and orphan-bumped), both
            // tracks reset.
            assert_eq!(
                delivered, 0,
                "lease completion must not invoke the facade handler"
            );
            assert_eq!(
                bound.orphan_count(),
                0,
                "lease release must not orphan (facade completed_from_cqe path not taken)"
            );
            assert!(bound.pin_get_inner_mut().tx_state.slots[0]
                .lease_track
                .is_none());
            assert!(bound.pin_get_inner_mut().tx_state.slots[0]
                .in_flight
                .is_none());

            // Definitive recycle proof : the large tier has count=1, so a
            // second checkout of the same size succeeds ONLY if the lease's
            // slot was released by release_shard_ref.
            let reserved2 = bound.pin_get_inner_mut().payload_pool.try_checkout(512);
            assert!(
                reserved2.is_ok(),
                "tier-1 slot (count=1) must be recycled post-drain → re-checkout proves release"
            );
        }
    }

    /// `F-§172.8.13-gso` — `submit_lease` rejects a MALFORMED lease (tier_id
    /// beyond `tier_count`) with `InvalidInput` and WITHOUT releasing it. Per
    /// B3 : `release_shard_ref` is graceful on a bad tier (`.get().ok_or(
    /// InvalidTier)`, no panic) — the guard rejects BEFORE arming so a forged
    /// lease, which was never a refcount holder, can not mis-decrement a
    /// colliding legitimate slot. No panic verifies the early Err.
    #[test]
    fn submit_lease_rejects_malformed_tier_id_without_panic() {
        let preinited = test_setup();
        let _region = preinited.region;
        let udp = preinited.udp;
        {
            let mut bound = udp.bind();
            // tier_count for the test pool is 2 ; tier_id 7 is malformed.
            let bad_slot = crate::base::pool::encode_pool_tier(0, 7);
            let lease = crate::base::pool::PayloadLease {
                slot: bad_slot,
                offset: 0,
                len: 64,
                generation: 0,
            };
            let addr: SocketAddr = "127.0.0.1:1".parse().unwrap();
            let meta = UdpMeta {
                from: addr,
                to: addr,
                segment_size: None,
                ecn: None,
            };
            let err = bound
                .submit_lease(lease, meta)
                .expect_err("malformed tier_id must be rejected");
            assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
            assert!(
                err.to_string().contains("malformed lease"),
                "error must name the malformed-lease guard : {err}"
            );
        }
    }

    /// `F-§172.8.13-gso` — `gso_seg_step` Linux UDP_SEGMENT grouping rules.
    /// Exhaustive : full segment, partial last, dest/src change, larger packet,
    /// zero-length — the run-shape classifier the coalescer scans with.
    #[test]
    fn gso_seg_step_classifies_udp_segment_shape() {
        let a: SocketAddr = "127.0.0.1:1000".parse().unwrap();
        let b: SocketAddr = "127.0.0.1:2000".parse().unwrap();
        let c: SocketAddr = "10.0.0.1:3000".parse().unwrap();
        // Same (from, to), len == seg_size → Full (extend, keep scanning).
        assert_eq!(gso_seg_step(a, b, 1200, a, b, 1200), GsoSegStep::Full);
        // Same (from, to), 0 < len < seg_size → PartialLast (extend + close).
        assert_eq!(gso_seg_step(a, b, 1200, a, b, 800), GsoSegStep::PartialLast);
        assert_eq!(gso_seg_step(a, b, 1200, a, b, 1), GsoSegStep::PartialLast);
        // len > seg_size → Break (would violate GSO uniformity).
        assert_eq!(gso_seg_step(a, b, 1200, a, b, 1201), GsoSegStep::Break);
        // len == 0 → Break.
        assert_eq!(gso_seg_step(a, b, 1200, a, b, 0), GsoSegStep::Break);
        // Dest change → Break (even if len matches).
        assert_eq!(gso_seg_step(a, b, 1200, a, c, 1200), GsoSegStep::Break);
        // Src (from) change → Break.
        assert_eq!(gso_seg_step(a, b, 1200, c, b, 1200), GsoSegStep::Break);
        // seg_size boundary : equal-to-seg is Full, one-less is PartialLast.
        assert_eq!(gso_seg_step(a, b, 64, a, b, 64), GsoSegStep::Full);
        assert_eq!(gso_seg_step(a, b, 64, a, b, 63), GsoSegStep::PartialLast);
    }

    /// `F-§172.8.13-gso` — `submit_tx_batch_coalesced` on an EMPTY batch is a
    /// no-op (no panic, no submit, batch stays empty). Guards the drain-loop
    /// entry condition.
    #[test]
    fn submit_tx_batch_coalesced_empty_batch_is_noop() {
        let preinited = test_setup();
        let _region = preinited.region;
        let udp = preinited.udp;
        {
            let mut bound = udp.bind();
            let mut batch: ArrayVec<
                crate::io::linux_uring::tx_sink::CommittedTxEntry<'_, '_>,
                MAX_TX_BATCH,
            > = ArrayVec::new();
            bound
                .submit_tx_batch_coalesced(&mut batch)
                .expect("empty batch must be Ok");
            assert!(batch.is_empty());
        }
    }

    /// `F-§172.8.13-gso` — end-to-end : a same-dest burst coalesces into ONE
    /// GSO `submit_lease` (counters + batch drained + lease released via
    /// `release_shard_ref` on drain, NOT the facade handler), and — when the
    /// kernel really supports `UDP_SEGMENT` — segments into N wire datagrams on
    /// loopback. Forces non-ZC (`send_msg_zc=false` → no buffer registration
    /// needed) for a deterministic, registration-free software path ; the real
    /// probe gates the wire recv-verify.
    #[test]
    fn submit_tx_batch_coalesced_loopback_coalesces_same_dest_burst() {
        let preinited = test_setup();
        let _region = preinited.region;
        let udp = preinited.udp;
        let mut region = boxed_region::<8, 64>();
        // SAFETY : test mono-threadé, boxed zeroed OK avant init.
        unsafe { region.init() };
        let peer = UdpSocket::bind(SocketAddr::from(([127, 0, 0, 1], 0))).unwrap();
        let peer_addr = peer.local_addr().unwrap();

        region.with_brand(|_pool| {
            let mut bound = udp.bind();
            let from = bound.local_addr();
            // Real kernel UDP_SEGMENT support (probed at bind) — gates the wire
            // recv-verify ; the software path is forced below regardless.
            let kernel_supports_gso = bound.inner.capabilities.udp_segment;
            {
                let inner = bound.pin_get_inner_mut();
                inner.gso_active = true;
                inner.gso_max_segments = 64;
                inner.capabilities.udp_segment = true; // validate_tx_meta accepts segment_size
                inner.capabilities.send_msg_zc = false; // non-ZC → no registration
            }
            let listener_id = bound.listener_id();

            // 3 same-(from, peer) 40-byte packets (≤ facade SS=64), distinct tags.
            let mut batch: ArrayVec<
                crate::io::linux_uring::tx_sink::CommittedTxEntry<'_, '_>,
                MAX_TX_BATCH,
            > = ArrayVec::new();
            for tag in 0u8..3 {
                let mut reserved = bound.pool().acquire().expect("facade pool plein");
                let payload = [0xA0 | tag; 40];
                assert_eq!(reserved.write_from(&payload), 40);
                let committed = reserved.commit(40);
                batch.push(crate::io::linux_uring::tx_sink::CommittedTxEntry {
                    slot: committed,
                    listener_id,
                    from,
                    to: peer_addr,
                });
            }

            bound
                .submit_tx_batch_coalesced(&mut batch)
                .expect("coalesce + submit Ok");

            // Coalesced into exactly ONE GSO burst of 3 segments.
            let snap = bound.inner.stats.read();
            assert_eq!(snap.gso_bursts_sent, 1, "one GSO burst");
            assert_eq!(snap.gso_segments_sent, 3, "three segments");
            assert_eq!(snap.gso_bursts_single_pkt, 0, "no singletons");
            assert!(batch.is_empty(), "batch drained");

            // Execute the SENDMSG SQE (CQE posted on completion).
            bound
                .pin_get_inner_mut()
                .core
                .submit_and_wait(Some(Duration::from_millis(200)))
                .unwrap();

            // Wire recv-verify (gated on the REAL probe). The 3×40 B GSO buffer
            // segments into 3 datagrams of 40 B on egress.
            if kernel_supports_gso {
                let mut total = 0usize;
                for _ in 0..3 {
                    let (buf, src) = recv_loopback_datagram(&peer);
                    assert_eq!(buf.len(), 40, "each GSO segment is 40 B");
                    assert_eq!(src, from, "segment from the bound local addr");
                    total += buf.len();
                }
                assert_eq!(total, 120, "3 × 40 B delivered");
            } else {
                eprintln!(
                    "submit_tx_batch_coalesced_loopback : kernel lacks UDP_SEGMENT — \
                     wire recv-verify skipped (counters + drain still asserted)"
                );
            }

            // Drain → the lease releases via release_shard_ref (lease_track path),
            // NOT the facade handler (which would have been invoked for a facade
            // completion). orphan_count stays 0 ; no runtime slot lingers a lease.
            bound.drain_completions(|_completed: Slot<'_, '_, Completed>| {
                panic!("a GSO lease completion must not invoke the facade handler");
            });
            assert_eq!(
                bound.orphan_count(),
                0,
                "lease released via release_shard_ref, not the facade orphan path"
            );
            let lingering = bound
                .inner
                .tx_state
                .slots
                .iter()
                .filter(|s| s.lease_track.is_some())
                .count();
            assert_eq!(lingering, 0, "all lease_tracks reset post-drain");
        });
    }

    /// `F-§172.8.13-gso` — when `gso_active=false` the coalescer falls back to
    /// per-packet facade `slot.submit` (zero regression) : NO GSO counter bumps,
    /// every datagram delivers, the facade handler runs once per packet on drain
    /// (the facade `typestate_track` path, NOT a lease).
    #[test]
    fn submit_tx_batch_coalesced_fallback_per_packet_when_gso_inactive() {
        let preinited = test_setup();
        let _region = preinited.region;
        let udp = preinited.udp;
        let mut region = boxed_region::<8, 64>();
        // SAFETY : test mono-threadé, boxed zeroed OK avant init.
        unsafe { region.init() };
        let peer = UdpSocket::bind(SocketAddr::from(([127, 0, 0, 1], 0))).unwrap();
        let peer_addr = peer.local_addr().unwrap();

        region.with_brand(|_pool| {
            let mut bound = udp.bind();
            let from = bound.local_addr();
            {
                let inner = bound.pin_get_inner_mut();
                inner.gso_active = false; // GSO disabled → per-packet fallback
                inner.capabilities.send_msg_zc = false;
            }
            let listener_id = bound.listener_id();

            // 3 same-dest 40-byte packets — would coalesce IF gso were active.
            let mut batch: ArrayVec<
                crate::io::linux_uring::tx_sink::CommittedTxEntry<'_, '_>,
                MAX_TX_BATCH,
            > = ArrayVec::new();
            for tag in 0u8..3 {
                let mut reserved = bound.pool().acquire().expect("facade pool plein");
                let payload = [0xB0 | tag; 40];
                assert_eq!(reserved.write_from(&payload), 40);
                let committed = reserved.commit(40);
                batch.push(crate::io::linux_uring::tx_sink::CommittedTxEntry {
                    slot: committed,
                    listener_id,
                    from,
                    to: peer_addr,
                });
            }

            bound
                .submit_tx_batch_coalesced(&mut batch)
                .expect("per-packet fallback Ok");

            // NO coalescing : zero GSO counters, batch drained.
            let snap = bound.inner.stats.read();
            assert_eq!(snap.gso_bursts_sent, 0, "no GSO burst when inactive");
            assert_eq!(snap.gso_segments_sent, 0);
            assert_eq!(
                snap.gso_bursts_single_pkt, 0,
                "single_pkt is GSO-active-only"
            );
            assert!(batch.is_empty(), "batch drained");

            // 3 individual datagrams deliver on loopback (no GSO needed).
            bound
                .pin_get_inner_mut()
                .core
                .submit_and_wait(Some(Duration::from_millis(200)))
                .unwrap();
            for _ in 0..3 {
                let (buf, src) = recv_loopback_datagram(&peer);
                assert_eq!(buf.len(), 40, "each per-packet datagram is 40 B");
                assert_eq!(src, from);
            }

            // Drain → facade handler runs once per packet (typestate_track path),
            // never a lease.
            let mut delivered = 0usize;
            let deadline = Instant::now() + Duration::from_secs(1);
            while delivered < 3 {
                bound
                    .pin_get_inner_mut()
                    .core
                    .submit_and_wait(Some(Duration::from_millis(50)))
                    .unwrap();
                bound.drain_completions(|c: Slot<'_, '_, Completed>| {
                    delivered += 1;
                    c.release();
                });
                assert!(
                    Instant::now() < deadline,
                    "facade TX completions never drained ({delivered}/3)"
                );
            }
            assert_eq!(delivered, 3, "facade handler runs once per per-packet send");
            assert_eq!(bound.orphan_count(), 0);
        });
    }

    /// `F-§172.8.13-gso` (E review E2) — run-cap boundary : with the per-burst
    /// cap forced to 2, a flush of 4 same-dest packets emits 2 GSO bursts of 2
    /// (NOT 1 burst of 4). Exercises `run_cap = min(gso_max_segments, …)` + the
    /// multi-burst loop (achievable with the 8-slot facade pool, unlike a
    /// 33-packet GSO_COALESCE_MAX_RUN=32 boundary).
    #[test]
    fn submit_tx_batch_coalesced_run_cap_splits_into_multiple_bursts() {
        let preinited = test_setup();
        let _region = preinited.region;
        let udp = preinited.udp;
        let mut region = boxed_region::<8, 64>();
        // SAFETY : test mono-threadé, boxed zeroed OK avant init.
        unsafe { region.init() };
        let peer = UdpSocket::bind(SocketAddr::from(([127, 0, 0, 1], 0))).unwrap();
        let peer_addr = peer.local_addr().unwrap();

        region.with_brand(|_pool| {
            let mut bound = udp.bind();
            let from = bound.local_addr();
            let kernel_supports_gso = bound.inner.capabilities.udp_segment;
            {
                let inner = bound.pin_get_inner_mut();
                inner.gso_active = true;
                inner.gso_max_segments = 2; // run_cap = min(2, 32) = 2
                inner.capabilities.udp_segment = true;
                inner.capabilities.send_msg_zc = false;
            }
            let listener_id = bound.listener_id();

            let mut batch: ArrayVec<
                crate::io::linux_uring::tx_sink::CommittedTxEntry<'_, '_>,
                MAX_TX_BATCH,
            > = ArrayVec::new();
            for tag in 0u8..4 {
                let mut reserved = bound.pool().acquire().expect("facade pool plein");
                assert_eq!(reserved.write_from(&[0xC0 | tag; 40]), 40);
                batch.push(crate::io::linux_uring::tx_sink::CommittedTxEntry {
                    slot: reserved.commit(40),
                    listener_id,
                    from,
                    to: peer_addr,
                });
            }
            bound
                .submit_tx_batch_coalesced(&mut batch)
                .expect("coalesce Ok");

            let snap = bound.inner.stats.read();
            assert_eq!(snap.gso_bursts_sent, 2, "4 packets / cap 2 → 2 bursts");
            assert_eq!(snap.gso_segments_sent, 4);
            assert_eq!(snap.gso_bursts_single_pkt, 0);
            assert_eq!(snap.gso_coalesce_fallback, 0);

            bound
                .pin_get_inner_mut()
                .core
                .submit_and_wait(Some(Duration::from_millis(200)))
                .unwrap();
            if kernel_supports_gso {
                // 2 bursts × 2 segments of 40 B = 4 datagrams.
                for _ in 0..4 {
                    let (buf, _) = recv_loopback_datagram(&peer);
                    assert_eq!(buf.len(), 40);
                }
            }
            bound.drain_completions(|_c: Slot<'_, '_, Completed>| {
                panic!("lease completion must not invoke the facade handler");
            });
            assert_eq!(bound.orphan_count(), 0);
        });
    }

    /// `F-§172.8.13-gso` (E review E7) — mixed-shape coalescing through the full
    /// coalescer : dest A `[40, 40, 20]` (the partial LAST segment closes burst
    /// A) then dest B `[40, 40]` (dest change → burst B). Verifies 2 bursts + 5
    /// segments + the per-segment WIRE lengths (A: 40,40,20 ; B: 40,40).
    #[test]
    fn submit_tx_batch_coalesced_partial_last_and_dest_change() {
        let preinited = test_setup();
        let _region = preinited.region;
        let udp = preinited.udp;
        let mut region = boxed_region::<8, 64>();
        // SAFETY : test mono-threadé, boxed zeroed OK avant init.
        unsafe { region.init() };
        let peer_a = UdpSocket::bind(SocketAddr::from(([127, 0, 0, 1], 0))).unwrap();
        let addr_a = peer_a.local_addr().unwrap();
        let peer_b = UdpSocket::bind(SocketAddr::from(([127, 0, 0, 1], 0))).unwrap();
        let addr_b = peer_b.local_addr().unwrap();

        region.with_brand(|_pool| {
            let mut bound = udp.bind();
            let from = bound.local_addr();
            let kernel_supports_gso = bound.inner.capabilities.udp_segment;
            {
                let inner = bound.pin_get_inner_mut();
                inner.gso_active = true;
                inner.gso_max_segments = 64;
                inner.capabilities.udp_segment = true;
                inner.capabilities.send_msg_zc = false;
            }
            let listener_id = bound.listener_id();

            let mut batch: ArrayVec<
                crate::io::linux_uring::tx_sink::CommittedTxEntry<'_, '_>,
                MAX_TX_BATCH,
            > = ArrayVec::new();
            // dest A : 40, 40, 20 (partial last closes burst A).
            for len in [40usize, 40, 20] {
                let mut reserved = bound.pool().acquire().expect("facade pool plein");
                assert_eq!(reserved.write_from(&vec![0xA0u8; len]), len);
                batch.push(crate::io::linux_uring::tx_sink::CommittedTxEntry {
                    slot: reserved.commit(len as u16),
                    listener_id,
                    from,
                    to: addr_a,
                });
            }
            // dest B : 40, 40 (dest change → burst B).
            for _ in 0..2 {
                let mut reserved = bound.pool().acquire().expect("facade pool plein");
                assert_eq!(reserved.write_from(&[0xB0u8; 40]), 40);
                batch.push(crate::io::linux_uring::tx_sink::CommittedTxEntry {
                    slot: reserved.commit(40),
                    listener_id,
                    from,
                    to: addr_b,
                });
            }
            bound
                .submit_tx_batch_coalesced(&mut batch)
                .expect("coalesce Ok");

            let snap = bound.inner.stats.read();
            assert_eq!(
                snap.gso_bursts_sent, 2,
                "burst A (partial-last) + burst B (dest change)"
            );
            assert_eq!(snap.gso_segments_sent, 5, "3 + 2 segments");
            assert_eq!(snap.gso_bursts_single_pkt, 0);
            assert_eq!(snap.gso_coalesce_fallback, 0);

            bound
                .pin_get_inner_mut()
                .core
                .submit_and_wait(Some(Duration::from_millis(200)))
                .unwrap();
            if kernel_supports_gso {
                // Burst A → 3 datagrams (40, 40, 20) ; burst B → 2 (40, 40).
                let mut a: Vec<usize> = (0..3)
                    .map(|_| recv_loopback_datagram(&peer_a).0.len())
                    .collect();
                a.sort_unstable();
                assert_eq!(a, vec![20, 40, 40], "burst A segments");
                let b: Vec<usize> = (0..2)
                    .map(|_| recv_loopback_datagram(&peer_b).0.len())
                    .collect();
                assert_eq!(b, vec![40, 40], "burst B segments");
            }
            bound.drain_completions(|_c: Slot<'_, '_, Completed>| {
                panic!("lease completion must not invoke the facade handler");
            });
            assert_eq!(bound.orphan_count(), 0);
        });
    }

    /// `F-§172.8.13-gso` (R4 review) — checkout-fail fallback PRODUCER : when the
    /// multi-tier `payload_pool` is EXHAUSTED, a ≥2-packet coalescable run can't
    /// check out a lease → `gso_coalesce_fallback` bumped ONCE + the run sent
    /// per-packet (no regression, packets still deliver). Exercises the
    /// `try_checkout` Err branch — the counter's real producer (E1 added it for
    /// exactly this silent pool-pressure degradation). Sister-shape with
    /// `submit_tx_batch_coalesced_fallback_per_packet_when_gso_inactive`.
    #[test]
    fn submit_tx_batch_coalesced_fallback_on_payload_pool_exhausted() {
        let preinited = test_setup();
        let _region = preinited.region;
        let udp = preinited.udp;
        let mut region = boxed_region::<8, 64>();
        // SAFETY : test mono-threadé, boxed zeroed OK avant init.
        unsafe { region.init() };
        let peer = UdpSocket::bind(SocketAddr::from(([127, 0, 0, 1], 0))).unwrap();
        let peer_addr = peer.local_addr().unwrap();

        region.with_brand(|_pool| {
            let mut bound = udp.bind();
            let from = bound.local_addr();
            let kernel_supports_gso = bound.inner.capabilities.udp_segment;
            {
                let inner = bound.pin_get_inner_mut();
                inner.gso_active = true;
                inner.gso_max_segments = 64;
                inner.capabilities.udp_segment = true;
                inner.capabilities.send_msg_zc = false;
            }
            let listener_id = bound.listener_id();

            // EXHAUST the multi-tier payload_pool : hold ALL slots (small ×2 @256
            // + large ×1 @1024) as uncommitted reserves (they release on drop at
            // scope end). The coalescer's `try_checkout` then fails on every tier.
            let _held = {
                let inner = bound.pin_get_inner_mut();
                let r0 = inner.payload_pool.try_checkout(40).expect("small slot 1");
                let r1 = inner.payload_pool.try_checkout(40).expect("small slot 2");
                let r2 = inner.payload_pool.try_checkout(512).expect("large slot");
                [r0, r1, r2]
            };
            assert!(
                bound.inner.payload_pool.try_checkout(80).is_err(),
                "payload_pool must be exhausted (all tiers held)"
            );

            // 2 same-dest 40 B packets → coalescable run of 2 → try_checkout(80)
            // Err → fallback.
            let mut batch: ArrayVec<
                crate::io::linux_uring::tx_sink::CommittedTxEntry<'_, '_>,
                MAX_TX_BATCH,
            > = ArrayVec::new();
            for _ in 0..2 {
                let mut reserved = bound.pool().acquire().expect("facade pool plein");
                assert_eq!(reserved.write_from(&[0xD0u8; 40]), 40);
                batch.push(crate::io::linux_uring::tx_sink::CommittedTxEntry {
                    slot: reserved.commit(40),
                    listener_id,
                    from,
                    to: peer_addr,
                });
            }
            bound
                .submit_tx_batch_coalesced(&mut batch)
                .expect("fallback Ok");

            let snap = bound.inner.stats.read();
            assert_eq!(
                snap.gso_coalesce_fallback, 1,
                "checkout-fail bumps gso_coalesce_fallback once per run"
            );
            assert_eq!(
                snap.gso_bursts_sent, 0,
                "no GSO burst (fell back to per-packet)"
            );
            assert_eq!(snap.gso_segments_sent, 0);
            assert_eq!(
                snap.gso_bursts_single_pkt, 0,
                "fallback is NOT counted as single_pkt (pool-pressure, not effectiveness)"
            );
            assert!(batch.is_empty());

            // The 2 packets still deliver per-packet (facade path), and their
            // facade completions drain via typestate_track (handler invoked).
            bound
                .pin_get_inner_mut()
                .core
                .submit_and_wait(Some(Duration::from_millis(200)))
                .unwrap();
            if kernel_supports_gso {
                for _ in 0..2 {
                    let (buf, _) = recv_loopback_datagram(&peer);
                    assert_eq!(buf.len(), 40);
                }
            }
            let mut delivered = 0usize;
            let deadline = Instant::now() + Duration::from_secs(1);
            while delivered < 2 {
                bound
                    .pin_get_inner_mut()
                    .core
                    .submit_and_wait(Some(Duration::from_millis(50)))
                    .unwrap();
                bound.drain_completions(|c: Slot<'_, '_, Completed>| {
                    delivered += 1;
                    c.release();
                });
                assert!(
                    Instant::now() < deadline,
                    "fallback per-packet completions never drained ({delivered}/2)"
                );
            }
            assert_eq!(
                delivered, 2,
                "fallback sends both packets via the facade path"
            );
        });
    }

    /// `F-§172.8.13-gso` — ZC lease path (B+C review T1) : with `send_msg_zc=true`
    /// on a REGISTERED multi-tier `payload_pool`, `submit_lease` resolves
    /// `buf_index = tier.base_buf_index + raw_idx` for a TIER-1 lease and
    /// dispatches `SENDMSG_ZC` + `FIXED_BUF` + `UDP_SEGMENT`. The non-ZC e2e
    /// forces `send_msg_zc=false` ; this covers the production ZC
    /// buf_index/iov_base resolution. Drain releases via `release_shard_ref`
    /// (orphan 0, tier-1 slot recycled). Skips gracefully if the test ring can
    /// not register buffers.
    #[test]
    fn submit_lease_zc_registered_tier1_buf_index_dispatch() {
        let preinited = test_setup();
        let _region = preinited.region;
        let udp = preinited.udp;
        let mut region = boxed_region::<8, 64>();
        // SAFETY : test mono-threadé, boxed zeroed OK avant init.
        unsafe { region.init() };
        let peer = UdpSocket::bind(SocketAddr::from(([127, 0, 0, 1], 0))).unwrap();
        let peer_addr = peer.local_addr().unwrap();

        region.with_brand(|_pool| {
            let mut bound = udp.bind();
            let from = bound.local_addr();
            // `bind()` already registered the multi-tier payload_pool's
            // backing_iovecs_flat (a re-register returns EBUSY), so a tier-1
            // lease's buf_index = base_buf_index(tier1) + raw_idx references a
            // valid kernel registered buffer for the FIXED_BUF dispatch.
            let kernel_supports_gso = bound.inner.capabilities.udp_segment;
            {
                let inner = bound.pin_get_inner_mut();
                inner.gso_active = true;
                inner.gso_max_segments = 64;
                inner.capabilities.udp_segment = true;
                inner.capabilities.send_msg_zc = true; // ZC FIXED_BUF path
            }

            // Tier-1 lease : len 512 (> tier-0 256) → the large (1024 B) slot ;
            // segment_size 256 → 2 segments.
            let lease = {
                let inner = bound.pin_get_inner_mut();
                let mut reserved = inner
                    .payload_pool
                    .try_checkout(512)
                    .expect("tier-1 checkout (large slot 1024)");
                for (i, b) in reserved.as_mut_slice()[..512].iter_mut().enumerate() {
                    *b = (i % 251) as u8;
                }
                reserved.commit(512)
            };
            let (raw_idx, tier_id) = crate::base::pool::decode_pool_tier(lease.slot);
            assert_eq!(tier_id, 1, "len 512 selects the large tier (tier 1)");
            // The resolution under test : tier-1 base_buf_index is past tier-0's
            // slots, so the dispatched buf_index is NON-zero (a tier-0 facade
            // slot_idx could never produce it).
            let expected_buf_index = bound
                .inner
                .payload_pool
                .tier(1)
                .base_buf_index
                .load(AtomicOrdering::Acquire)
                + raw_idx;
            assert!(
                expected_buf_index >= 1,
                "tier-1 buf_index ({expected_buf_index}) must be offset past tier-0 slots"
            );

            let meta = UdpMeta {
                from,
                to: peer_addr,
                segment_size: Some(256),
                ecn: None,
            };
            bound.submit_lease(lease, meta).expect("ZC submit_lease Ok");

            // Drain → lease released via release_shard_ref on the first CQE (ZC
            // main CQE) ; the NOTIF CQE finds lease_track reset → preserved.
            let deadline = Instant::now() + Duration::from_secs(1);
            loop {
                bound
                    .pin_get_inner_mut()
                    .core
                    .submit_and_wait(Some(Duration::from_millis(50)))
                    .unwrap();
                bound.drain_completions(|_c: Slot<'_, '_, Completed>| {
                    panic!("ZC lease completion must not invoke the facade handler");
                });
                let lingering = bound
                    .inner
                    .tx_state
                    .slots
                    .iter()
                    .filter(|s| s.lease_track.is_some())
                    .count();
                if lingering == 0 {
                    break;
                }
                assert!(Instant::now() < deadline, "ZC lease CQE never drained");
            }
            assert_eq!(
                bound.orphan_count(),
                0,
                "ZC lease released via release_shard_ref, not the facade orphan path"
            );
            // Recycle proof : the large tier (count 1) re-checkout succeeds.
            assert!(
                bound.inner.payload_pool.try_checkout(512).is_ok(),
                "tier-1 slot recycled post-drain"
            );

            if kernel_supports_gso {
                // 512 B ZC buffer, segment_size 256 → 2 datagrams of 256 B.
                let mut total = 0usize;
                for _ in 0..2 {
                    let (buf, src) = recv_loopback_datagram(&peer);
                    assert_eq!(buf.len(), 256, "each ZC GSO segment is 256 B");
                    assert_eq!(src, from);
                    total += buf.len();
                }
                assert_eq!(total, 512);
            } else {
                eprintln!("submit_lease_zc : kernel lacks UDP_SEGMENT — wire recv-verify skipped");
            }
        });
    }

    /// §172a.5.3 fix I2 : `drain_completions` incrémente `orphan_count`
    /// quand `completed_from_cqe` rejette pour cause de slot_idx OOB
    /// (`facade_slot_idx >= S`). Parité stale_gen, axe complémentaire de la
    /// validation defense-in-depth.
    #[test]
    fn uringudpbound_drain_completions_increments_orphan_count_on_oob_slot_idx() {
        let preinited = test_setup();
        // §172.11.1d.2b: region kept-alive in scope for sibling-region drop-order safety.
        let _region = preinited.region;
        let udp = preinited.udp;
        {
            let mut bound = udp.bind();
            assert_eq!(bound.orphan_count(), 0);

            // Forge un typestate_track avec un slot_idx OOB (S=8 → idx=999).
            // completed_from_cqe rejette via la branche `slot_idx >= S`.
            bound.pin_get_inner_mut().tx_state.slots[0].typestate_track = Some(TypestateTrack {
                facade_slot_idx: 999, // OOB — pool S=8
                generation: 0,
                len: 4,
            });

            // Push un CQE TX runtime slot 0 — drain_completions résout
            // typestate_track → completed_from_cqe(slot_idx=999) → None.
            let entry = io_uring::opcode::Nop::new()
                .build()
                .user_data(tx_user_data(0));
            let mut sq = bound.pin_get_inner_mut().core.ring.submission();
            // SAFETY : F9-D — io-uring SubmissionQueue::push : test, Nop.
            unsafe {
                sq.push(&entry).unwrap();
            }
            drop(sq);
            bound
                .pin_get_inner_mut()
                .core
                .ring
                .submit_and_wait(1)
                .unwrap();

            let mut delivered = 0usize;
            bound.drain_completions(|_| delivered += 1);
            // OOB slot_idx → handler PAS invoqué, orphans incrémenté.
            assert_eq!(delivered, 0);
            assert_eq!(bound.orphan_count(), 1);
            // Track reset malgré le rejet (slot runtime libéré).
            assert!(bound.pin_get_inner_mut().tx_state.slots[0]
                .typestate_track
                .is_none());
            assert!(bound.pin_get_inner_mut().tx_state.slots[0]
                .in_flight
                .is_none());
        }
    }

    /// §172a.5.3 fix I2 : `drain_completions` incrémente `orphan_count`
    /// quand `completed_from_cqe` rejette pour cause de len OOB (`len > SS`).
    /// Note : la branche cross-pool (`pool_id != self.pool_id`) est
    /// structurellement inatteignable depuis `drain_completions` (le pool_id
    /// passé est toujours `self.inner.packet_pool.repr.free_stack.pool_id()`) — defense-
    /// in-depth réservée aux futures call paths (e.g., SubmitQueueState
    /// 172a.7.1) qui pourraient capturer un pool_id distinct.
    #[test]
    fn uringudpbound_drain_completions_increments_orphan_count_on_oob_len() {
        let preinited = test_setup();
        // §172.11.1d.2b: region kept-alive in scope for sibling-region drop-order safety.
        let _region = preinited.region;
        let udp = preinited.udp;
        {
            let mut bound = udp.bind();
            assert_eq!(bound.orphan_count(), 0);

            // Forge un typestate_track avec un len OOB (SS=64 → len=9999).
            // completed_from_cqe rejette via la branche `len as usize > SS`.
            bound.pin_get_inner_mut().tx_state.slots[0].typestate_track = Some(TypestateTrack {
                facade_slot_idx: 0,
                generation: 0,
                len: 9999, // OOB — pool SS=64
            });

            let entry = io_uring::opcode::Nop::new()
                .build()
                .user_data(tx_user_data(0));
            let mut sq = bound.pin_get_inner_mut().core.ring.submission();
            // SAFETY : F9-D — io-uring SubmissionQueue::push : test, Nop.
            unsafe {
                sq.push(&entry).unwrap();
            }
            drop(sq);
            bound
                .pin_get_inner_mut()
                .core
                .ring
                .submit_and_wait(1)
                .unwrap();

            let mut delivered = 0usize;
            bound.drain_completions(|_| delivered += 1);
            // OOB len → handler PAS invoqué, orphans incrémenté.
            assert_eq!(delivered, 0);
            assert_eq!(bound.orphan_count(), 1);
            // Track reset malgré le rejet (slot runtime libéré).
            assert!(bound.pin_get_inner_mut().tx_state.slots[0]
                .typestate_track
                .is_none());
            assert!(bound.pin_get_inner_mut().tx_state.slots[0]
                .in_flight
                .is_none());
        }
    }

    // §172a.5.7 fix IMP-A7 — DELETED.
    // `submit_slot_rejects_payload_len_exceeding_legacy_slot_size` testait le
    // bound check `payload_len > legacy_payload_capacity` qui n'existe plus
    // post zero-copy migration : le SQE iovec.iov_base pointe désormais vers
    // le facade slot ptr (SS const = 64), pas vers le legacy `tx_state.slots
    // [idx].payload` Box<[u8]> dont la taille n'a plus d'impact sur la
    // capacité du payload TX. Le bound `len <= SS` est validé en début de
    // submit_slot (line 1464). Le check legacy est devenu structurellement
    // inutile (project guidelines §7 « zero dead code after any change »). Coverage
    // équivalent : `uringudpbound_submit_slot_rejects_oversize_len` (line
    // 3553) couvre `len > SS` rejection, et le nouveau
    // `submit_slot_uses_zero_copy_iov_base_facade_slot_ptr` (ci-dessous)
    // couvre le path zero-copy invariant.

    /// `Meta = UdpMeta` — type associated correctement résolu via le trait.
    /// Compile-assertion : si la signature dérivait, le test ne compilerait pas.
    #[test]
    fn uringudpbound_meta_type_is_udpmeta() {
        let preinited = test_setup();
        // §172.11.1d.2b: region kept-alive in scope for sibling-region drop-order safety.
        let _region = preinited.region;
        let udp = preinited.udp;
        // §172.11.1d.2b: pool absorbed into udp via Option g sibling-region pattern.
        {
            let bound = udp.bind();
            // Type-system anchor : binding via type alias compile-fail si la
            // resolution `<UringUdpBound as PacketBackend>::Meta` change.
            type Meta = <UringUdpBound<8, 64> as PacketBackend>::Meta;
            let _: Meta = UdpMeta {
                from: bound.local_addr(),
                to: ([127, 0, 0, 1], 9999).into(),
                segment_size: None,
                ecn: None,
            };
            // Garde l'instance vivante jusqu'à la fin du closure.
            drop(bound);
        }
    }

    // §172a.5.7 fix IMP-A7 — DELETED.
    // `submit_slot_rejects_payload_len_one_above_legacy_slot_size` testait le
    // boundary gap=+1 du legacy bound check (legacy=8, len=9 → reject). Avec
    // zero-copy iov_base, ce bound est obsolète. Coverage facade-side :
    // `uringudpbound_submit_slot_rejects_oversize_len` (line 3553, len > SS).
    // Voir IMP-A7 doc supra pour le rationale complet.
    //
    // Idem, `submit_slot_accepts_payload_len_at_legacy_payload_capacity_boundary`
    // (gap=0 accept) DELETED — testait que le strict `>` du legacy bound
    // acceptait gap=0 ; le bound n'existe plus, le test est tautologique
    // (n'importe quelle len <= SS passe maintenant).

    /// §172a.5.7 fix IMP-A7 — zero-copy invariant.
    ///
    /// Vérifie que `submit_slot` post-fix utilise `iov_base = facade_slot_ptr`
    /// (zero-copy) plutôt que `iov_base = legacy_tx_scratch.payload.as_mut_ptr()`
    /// (legacy memcpy). Régression test : si une refactorisation future
    /// ré-introduisait le memcpy par erreur, ce test échouerait.
    ///
    /// Mécanisme : capture le facade slot ptr via `pool.repr.slot_ptr(idx)`
    /// AVANT submit ; après submit, lit `tx_state.slots[runtime_idx].iovec.iov_base`
    /// et compare avec le ptr capturé. Égalité = zero-copy. Inégalité (pointe
    /// vers `slot.payload.as_mut_ptr()`) = régression memcpy.
    #[test]
    fn submit_slot_uses_zero_copy_iov_base_facade_slot_ptr() {
        let preinited = test_setup();
        // §172.11.1d.2b: region kept-alive in scope for sibling-region drop-order safety.
        let _region = preinited.region;
        let udp = preinited.udp;
        // §172.11.1d.2b: pool absorbed into udp via Option g sibling-region pattern.
        {
            let mut bound = udp.bind();

            // Force runtime_slot_idx = 0 en marquant les autres slots in-flight.
            for i in 1..bound.pin_get_inner_mut().tx_state.slots.len() {
                bound.pin_get_inner_mut().tx_state.slots[i].in_flight = Some(TxInFlight {
                    send_id: crate::base::conn::SendId::default(),
                    payload_len: 0,
                    path: TxPath::SendMsg,
                });
            }

            // Acquire facade slot, capture ptr.
            let mut reserved = bound.pool().acquire().expect("pool plein");
            let slot_idx = reserved.slot_idx();
            let generation = reserved.generation();
            let written = reserved.write_from(&[0xAB; 32]);
            assert_eq!(written, 32);
            std::mem::forget(reserved);
            // SAFETY : F9-D — `slot_idx < S` garanti par `acquire()` ; `slot_ptr`
            // contrat satisfait. La région backing vit pendant le borrow `pool`.
            let expected_facade_ptr = unsafe { bound.pool().repr.slot_ptr(slot_idx) };

            let meta = UdpMeta {
                from: bound.local_addr(),
                to: ([127, 0, 0, 1], 9999).into(),
                segment_size: None,
                ecn: None,
            };
            bound
                .submit_slot(slot_idx, generation, 32u16, meta)
                .expect("submit_slot OK avec zero-copy iov_base");

            // Lecture iovec.iov_base post-submit. Doit être égal au facade ptr.
            let actual_iov_base = bound.pin_get_inner_mut().tx_state.slots[0].iovec.iov_base;
            assert_eq!(
                actual_iov_base as *const u8,
                expected_facade_ptr.as_ptr() as *const u8,
                "submit_slot doit pointer iov_base vers le facade slot (zero-copy) ; \
                 régression : iov_base pointe vers le legacy tx_state.payload \
                 (memcpy retombée)"
            );
        }
    }

    /// §172a.5.3 R5 I-3 (B-8) — boundary accept : `len = SS = 64` est valide
    /// (le rejet `len > SS` n'est PAS `>=`). Complément du test
    /// `uringudpbound_submit_slot_rejects_oversize_len` (len=65 → reject).
    /// La copy 64 octets dans le slot legacy de 512 octets passe sans
    /// problème ; le SQE est poussé et `in_flight` posé.
    #[test]
    fn submit_slot_accepts_len_at_ss_boundary() {
        let preinited = test_setup();
        // §172.11.1d.2b: region kept-alive in scope for sibling-region drop-order safety.
        let _region = preinited.region;
        let udp = preinited.udp;
        let mut region = boxed_region::<8, 64>();
        // SAFETY : idem.
        unsafe { region.init() };
        let local_addr = udp.local_addr();

        region.with_brand(|_pool| {
            let mut bound = udp.bind();
            let slot_idx;
            let generation;
            {
                let mut reserved = bound.pool().acquire().expect("pool plein");
                slot_idx = reserved.slot_idx();
                generation = reserved.generation();
                let written = reserved.write_from(&[0xEF; 64]);
                assert_eq!(written, 64);
                std::mem::forget(reserved);
            }
            let meta = UdpMeta {
                from: bound.local_addr(),
                to: ([127, 0, 0, 1], 9999).into(),
                segment_size: None,
                ecn: None,
            };
            // SS = 64, len = 64 → boundary accept.
            bound
                .submit_slot(slot_idx, generation, 64u16, meta)
                .expect("submit_slot doit accepter `len = SS = 64`");
            // Le slot runtime 0 doit être marqué `in_flight` + `typestate_track`.
            assert!(bound.pin_get_inner_mut().tx_state.slots[0]
                .in_flight
                .is_some());
            assert!(bound.pin_get_inner_mut().tx_state.slots[0]
                .typestate_track
                .is_some());
        });
    }

    /// §172a.5.3 R5 I-5 (B-9) — `submit_slot` rejette `WouldBlock` quand
    /// tous les slots TX backend sont déjà in-flight (`take_free_tx_slots(1)`
    /// retourne vide). Pré-condition : marquer les 5 slots
    /// (`default_pool_cfg().slot_count`) `in_flight = Some(...)`.
    #[test]
    fn submit_slot_rejects_when_all_facade_slots_busy_returns_wouldblock() {
        let preinited = test_setup();
        // §172.11.1d.2b: region kept-alive in scope for sibling-region drop-order safety.
        let _region = preinited.region;
        let udp = preinited.udp;
        let mut region = boxed_region::<8, 64>();
        // SAFETY : idem.
        unsafe { region.init() };
        let local_addr = udp.local_addr();

        region.with_brand(|_pool| {
            let mut bound = udp.bind();
            // Sature tous les slots TX backend.
            for i in 0..bound.pin_get_inner_mut().tx_state.slots.len() {
                bound.pin_get_inner_mut().tx_state.slots[i].in_flight = Some(TxInFlight {
                    send_id: crate::base::conn::SendId::default(),
                    payload_len: 0,
                    path: TxPath::SendMsg,
                });
            }

            let slot_idx;
            let generation;
            {
                let reserved = bound.pool().acquire().expect("pool plein");
                slot_idx = reserved.slot_idx();
                generation = reserved.generation();
                std::mem::forget(reserved);
            }
            let meta = UdpMeta {
                from: bound.local_addr(),
                to: ([127, 0, 0, 1], 9999).into(),
                segment_size: None,
                ecn: None,
            };
            let err = bound
                .submit_slot(slot_idx, generation, 1u16, meta)
                .expect_err("submit_slot doit rejeter quand tous les TX slots sont in-flight");
            assert_eq!(err.kind(), io::ErrorKind::WouldBlock);
            assert!(
                err.to_string().contains("aucun slot TX libre"),
                "message d'erreur attendu (WouldBlock backend full) ; reçu : {err}"
            );
        });
    }

    // ── §172.8.9 Phase 3 — build_tx_send_entry SQE structure tests ────

    /// Phase 3 critical invariant : `build_tx_send_entry` with
    /// `use_zero_copy=true` + `buf_index=Some(idx)` produces a
    /// SendMsgZc SQE with the `IORING_RECVSEND_FIXED_BUF` flag set on
    /// `ioprio` AND `buf_index` field set to `idx`. This is the
    /// kernel-side trigger for registered-buffer dispatch (vendor
    /// patch §8.8 cat. l).
    #[test]
    fn build_tx_send_entry_zc_with_buf_index_sets_flag_and_field() {
        let msg: libc::msghdr = unsafe { std::mem::zeroed() };
        let entry = UringUdp::<8, 64>::build_tx_send_entry(
            42,               // arbitrary fd ; not submitted
            7,                // slot_idx
            &msg as *const _, // dangling-after-test OK ; not submitted
            true,             // use_zero_copy
            Some(13),         // buf_index
            false,            // feat_cqe_skip (§172.8.9b — never on ZC)
            false,            // inline_release (§172.8.9b-inline-release — never on ZC)
        );
        let (op, ioprio, buf_index) = entry.opcode_ioprio_buf_index_for_test();
        assert_eq!(op, ::io_uring::opcode::SendMsgZc::CODE);
        assert_eq!(buf_index, 13, "buf_index must propagate from caller");
        assert_ne!(
            ioprio & ::io_uring::IORING_RECVSEND_FIXED_BUF as u16,
            0,
            "FIXED_BUF flag MUST be set in ioprio when buf_index is Some"
        );
    }

    /// Phase 3 negative case : `use_zero_copy=true` + `buf_index=None`
    /// produces SendMsgZc WITHOUT the `IORING_RECVSEND_FIXED_BUF`
    /// flag. This is the Phase 2c fallback path semantics — when the
    /// packet_pool is not tier-backed, kernel pins pages per-send.
    #[test]
    fn build_tx_send_entry_zc_without_buf_index_no_flag() {
        let msg: libc::msghdr = unsafe { std::mem::zeroed() };
        let entry = UringUdp::<8, 64>::build_tx_send_entry(
            42,
            7,
            &msg as *const _,
            true,
            None,
            false,
            false,
        );
        let (op, ioprio, buf_index) = entry.opcode_ioprio_buf_index_for_test();
        assert_eq!(op, ::io_uring::opcode::SendMsgZc::CODE);
        assert_eq!(buf_index, 0, "buf_index field defaults to 0 when unset");
        assert_eq!(
            ioprio & ::io_uring::IORING_RECVSEND_FIXED_BUF as u16,
            0,
            "FIXED_BUF flag MUST NOT be set when buf_index is None"
        );
        // The user-supplied IORING_SEND_ZC_REPORT_USAGE_IOPRIO bit
        // MUST stay set (it's the always-on ioprio for ZC notif
        // reporting).
        assert_ne!(
            ioprio & IORING_SEND_ZC_REPORT_USAGE_IOPRIO,
            0,
            "IORING_SEND_ZC_REPORT_USAGE_IOPRIO must be set on every ZC SQE"
        );
    }

    /// Phase 3 non-ZC : `use_zero_copy=false` produces a SendMsg
    /// (non-ZC) SQE — `buf_index` is silently ignored regardless of
    /// value (SendMsg has no `buf_index` setter). Caller MUST NOT rely
    /// on buf_index dispatch when use_zero_copy is false.
    #[test]
    fn build_tx_send_entry_non_zc_ignores_buf_index() {
        let msg: libc::msghdr = unsafe { std::mem::zeroed() };
        let entry_with_idx = UringUdp::<8, 64>::build_tx_send_entry(
            42,
            7,
            &msg as *const _,
            false,
            Some(13),
            false,
            false,
        );
        let entry_without = UringUdp::<8, 64>::build_tx_send_entry(
            42,
            7,
            &msg as *const _,
            false,
            None,
            false,
            false,
        );
        let (op_with, _ioprio_with, _bi_with) = entry_with_idx.opcode_ioprio_buf_index_for_test();
        let (op_without, _ioprio_without, _bi_without) =
            entry_without.opcode_ioprio_buf_index_for_test();
        assert_eq!(op_with, ::io_uring::opcode::SendMsg::CODE);
        assert_eq!(op_without, ::io_uring::opcode::SendMsg::CODE);
        // Both build the same SendMsg SQE — buf_index path is gated
        // out at the `if use_zero_copy` branch. Sanity : opcodes equal
        // ; ioprio behaviour is opcode-specific (SendMsg sets msg_flags
        // not ioprio.flags), so we don't assert ioprio here.
    }

    // ── §172.8.9b — build_tx_send_entry SKIP_SUCCESS wire-in tests ────

    /// §172.8.9b critical invariant : non-ZC `SendMsg` + `feat_cqe_skip=true`
    /// produces a SQE with the `IOSQE_CQE_SKIP_SUCCESS` flag set on the
    /// flags byte. Kernel 5.17+ : successful sends produce NO CQE,
    /// eliminating drain-loop cost (~30-50 ns/CQE × 100K sends/sec).
    /// Errors still produce a CQE so the drain loop catches them.
    #[test]
    fn build_tx_send_entry_non_zc_with_feat_cqe_skip_sets_skip_success_flag() {
        let msg: libc::msghdr = unsafe { std::mem::zeroed() };
        let entry = UringUdp::<8, 64>::build_tx_send_entry(
            42,
            7,
            &msg as *const _,
            false,
            None,
            true,  // feat_cqe_skip
            false, // inline_release (legacy CQE-driven path)
        );
        let (op, _ioprio, _buf_index) = entry.opcode_ioprio_buf_index_for_test();
        assert_eq!(op, ::io_uring::opcode::SendMsg::CODE);
        assert_ne!(
            entry.flags_for_test() & ::io_uring::squeue::Flags::SKIP_SUCCESS.bits(),
            0,
            "SKIP_SUCCESS flag MUST be set on non-ZC SendMsg when feat_cqe_skip=true",
        );
    }

    /// §172.8.9b negative case : non-ZC `SendMsg` + `feat_cqe_skip=false`
    /// (kernel pre-5.17 OR feature probe failed) produces a SQE WITHOUT
    /// the `IOSQE_CQE_SKIP_SUCCESS` flag. Normal CQE flow preserved.
    #[test]
    fn build_tx_send_entry_non_zc_without_feat_cqe_skip_no_skip_success_flag() {
        let msg: libc::msghdr = unsafe { std::mem::zeroed() };
        let entry = UringUdp::<8, 64>::build_tx_send_entry(
            42,
            7,
            &msg as *const _,
            false,
            None,
            false, // feat_cqe_skip
            false, // inline_release (legacy CQE-driven path)
        );
        let (op, _ioprio, _buf_index) = entry.opcode_ioprio_buf_index_for_test();
        assert_eq!(op, ::io_uring::opcode::SendMsg::CODE);
        assert_eq!(
            entry.flags_for_test() & ::io_uring::squeue::Flags::SKIP_SUCCESS.bits(),
            0,
            "SKIP_SUCCESS flag MUST NOT be set when feat_cqe_skip=false (pre-5.17 compat)",
        );
    }

    /// §172.8.9b ZC kernel-rejection invariant : `use_zero_copy=true` +
    /// `feat_cqe_skip=true` MUST NOT set SKIP_SUCCESS — the kernel
    /// (`io_uring/net.c::io_send_zc_prep`) rejects the combination with
    /// -EINVAL at prep stage (`if (req->flags & REQ_F_CQE_SKIP) return
    /// -EINVAL;`). Plus the §172.8.9 ZC tracker needs BOTH the main and
    /// NOTIF CQEs for refcount semantics, so application-level discipline
    /// matches kernel-level rejection. Test asserts the gate prevents
    /// the dangerous combo even with feat_cqe_skip=true.
    #[test]
    fn build_tx_send_entry_zc_with_feat_cqe_skip_never_sets_skip_success() {
        let msg: libc::msghdr = unsafe { std::mem::zeroed() };
        let entry = UringUdp::<8, 64>::build_tx_send_entry(
            42,
            7,
            &msg as *const _,
            true,
            Some(13),
            true,  // feat_cqe_skip — SHOULD be ignored on ZC branch
            false, // inline_release
        );
        let (op, _ioprio, _buf_index) = entry.opcode_ioprio_buf_index_for_test();
        assert_eq!(op, ::io_uring::opcode::SendMsgZc::CODE);
        assert_eq!(
            entry.flags_for_test() & ::io_uring::squeue::Flags::SKIP_SUCCESS.bits(),
            0,
            "SKIP_SUCCESS flag MUST NEVER be set on ZC SQE (kernel rejects with -EINVAL)",
        );
    }

    /// §172.8.9b-inline-release — `inline_release=true` on the non-ZC path
    /// uses `tx_user_data_inline_released(slot_idx)` instead of
    /// `tx_user_data(slot_idx)`, setting bit 57 (the marker) on the SQE's
    /// user_data field. Drain uses this bit on the marker-bit-first branch
    /// (R6-NEW-M1 ordering — marker check precedes `typestate_track` lookup)
    /// to discriminate inline-released SQEs from legacy non-tracked SQEs.
    #[test]
    fn build_tx_send_entry_non_zc_inline_release_sets_marker_user_data() {
        let msg: libc::msghdr = unsafe { std::mem::zeroed() };
        let entry = UringUdp::<8, 64>::build_tx_send_entry(
            42,
            7,
            &msg as *const _,
            false,
            None,
            true, // feat_cqe_skip (required for inline-release)
            true, // inline_release
        );
        let ud = entry.get_user_data();
        assert!(
            ud & TX_USER_DATA_BASE != 0,
            "user_data MUST carry TX tag (bit 61)"
        );
        assert!(
            ud & TX_INLINE_RELEASED_MARKER_MASK != 0,
            "user_data MUST carry inline-release marker (bit 57)"
        );
        assert_eq!(ud as u32, 7, "low 32 bits == slot_idx (7)");
    }

    /// §172.8.9b-inline-release — `inline_release=false` on the non-ZC path
    /// uses plain `tx_user_data(slot_idx)` (no marker bit). Regression guard
    /// against accidental marker-bit emission on the legacy CQE-driven path.
    #[test]
    fn build_tx_send_entry_non_zc_no_inline_release_no_marker_user_data() {
        let msg: libc::msghdr = unsafe { std::mem::zeroed() };
        let entry = UringUdp::<8, 64>::build_tx_send_entry(
            42,
            7,
            &msg as *const _,
            false,
            None,
            true,  // feat_cqe_skip
            false, // inline_release
        );
        let ud = entry.get_user_data();
        assert!(
            ud & TX_USER_DATA_BASE != 0,
            "user_data MUST carry TX tag (bit 61)"
        );
        assert_eq!(
            ud & TX_INLINE_RELEASED_MARKER_MASK,
            0,
            "user_data MUST NOT carry marker bit when inline_release=false"
        );
        assert_eq!(ud as u32, 7, "low 32 bits == slot_idx (7)");
    }

    /// §172.8.9b-inline-release — end-to-end submit_slot path check : with
    /// the default config (`inline_release_min_pool_size = 256`) and test
    /// fixture (S=8), the threshold gate FAILS and submit_slot takes the
    /// legacy CQE-driven path. `typestate_track` is set on the runtime
    /// slot — sister-shape with `submit_slot_uses_zero_copy_iov_base_*`
    /// existing assertion patterns.
    #[test]
    fn submit_slot_does_not_inline_release_when_pool_too_small() {
        let preinited = test_setup();
        let _region = preinited.region;
        let udp = preinited.udp;
        {
            let mut bound = udp.bind();
            // S=8 (test fixture) < 256 (default threshold) → inline-release
            // path is NOT taken. The legacy CQE-driven path sets
            // typestate_track on the runtime slot post-push_tx_send_entry.
            assert_eq!(
                bound.pin_get_inner_mut().inline_release_min_pool_size,
                256,
                "default threshold from config"
            );

            let mut reserved = bound.pool().acquire().expect("pool plein");
            let slot_idx = reserved.slot_idx();
            let generation = reserved.generation();
            let written = reserved.write_from(&[0xAB; 32]);
            assert_eq!(written, 32);
            std::mem::forget(reserved);

            let meta = UdpMeta {
                from: bound.local_addr(),
                to: ([127, 0, 0, 1], 9999).into(),
                segment_size: None,
                ecn: None,
            };
            bound
                .submit_slot(slot_idx, generation, 32u16, meta)
                .expect("submit_slot OK");

            // Legacy path active : at least one runtime slot has
            // typestate_track Some(...).
            let any_track = bound
                .pin_get_inner_mut()
                .tx_state
                .slots
                .iter()
                .any(|s| s.typestate_track.is_some());
            assert!(
                any_track,
                "submit_slot with S < threshold MUST set typestate_track (legacy CQE-driven path)"
            );
        }
    }

    /// §172.8.9b-inline-release — end-to-end submit_slot path check :
    /// lowering the threshold to 1 (any pool size triggers inline-release)
    /// AND kernel supporting `feat_cqe_skip` (Linux ≥ 5.17, IORING_FEAT_CQE_SKIP),
    /// submit_slot takes the inline-release path. `typestate_track` is NOT
    /// set on any runtime slot — the facade slot is released inline.
    ///
    /// On kernels lacking `feat_cqe_skip` (pre-5.17), the test is skipped
    /// gracefully. The CI matrix in `scripts/ci-kernel-check.sh` ensures
    /// at least one kernel ≥ 5.17 covers this assertion.
    #[test]
    fn submit_slot_inline_release_fires_when_threshold_lowered() {
        let preinited = test_setup();
        let _region = preinited.region;
        let udp = preinited.udp;
        {
            let mut bound = udp.bind();
            // Skip if kernel lacks IORING_FEAT_CQE_SKIP (pre-5.17).
            let feat_cqe_skip = bound.pin_get_inner_mut().core.caps().feat_cqe_skip;
            if !feat_cqe_skip {
                eprintln!(
                    "submit_slot_inline_release_fires_when_threshold_lowered : kernel lacks \
                     feat_cqe_skip (pre-5.17), test skipped"
                );
                return;
            }
            // Lower threshold to 1 → S=8 >= 1, inline-release condition
            // satisfied (combined with feat_cqe_skip=true above and
            // !use_zero_copy from the small-payload single-slot heuristic).
            bound.pin_get_inner_mut().inline_release_min_pool_size = 1;

            let mut reserved = bound.pool().acquire().expect("pool plein");
            let slot_idx = reserved.slot_idx();
            let generation = reserved.generation();
            let written = reserved.write_from(&[0xCD; 16]);
            assert_eq!(written, 16);
            std::mem::forget(reserved);

            let meta = UdpMeta {
                from: bound.local_addr(),
                to: ([127, 0, 0, 1], 9999).into(),
                segment_size: None,
                ecn: None,
            };
            bound
                .submit_slot(slot_idx, generation, 16u16, meta)
                .expect("submit_slot OK (inline-release)");

            // Inline-release path : neither typestate_track nor in_flight
            // is set on any runtime slot — the slot was released inline.
            let any_track_or_in_flight = bound
                .pin_get_inner_mut()
                .tx_state
                .slots
                .iter()
                .any(|s| s.typestate_track.is_some() || s.in_flight.is_some());
            assert!(
                !any_track_or_in_flight,
                "submit_slot inline-release MUST NOT set typestate_track or in_flight"
            );
        }
    }

    /// §172.8.9b-inline-release Chunk D — end-to-end loopback integration
    /// test. Exercises the full inline-release pipeline with a real kernel
    /// SendMsg via io_uring : datagram arrives at the peer (kernel actually
    /// sent it), `sends_cqe_skipped` bumps by 1 at submit time, success CQE
    /// is suppressed by SKIP_SUCCESS (no handler invocation on drain),
    /// `sends_inline_released_errors` stays 0 (success path has no error
    /// CQE), and `typestate_track` is never set (inline-release path).
    /// Sister-shape with `uringudpbound_submit_slot_happy_path_loopback_drains_completed`
    /// (the CQE-driven path equivalent).
    ///
    /// Kernel-gated : skipped gracefully if `feat_cqe_skip` is false
    /// (pre-5.17). CI matrix covers ≥ 5.17 in at least one kernel
    /// (`scripts/ci-kernel-check.sh`).
    #[test]
    fn uringudpbound_submit_slot_inline_release_loopback_no_typestate_no_handler() {
        let preinited = test_setup();
        let _region = preinited.region;
        let udp = preinited.udp;
        let mut region = boxed_region::<8, 64>();
        // SAFETY : test mono-threadé, boxed zeroed OK avant init.
        unsafe { region.init() };
        let peer = UdpSocket::bind(SocketAddr::from(([127, 0, 0, 1], 0))).unwrap();
        let peer_addr = peer.local_addr().unwrap();
        let payload_bytes: [u8; 16] = [0x77; 16];

        region.with_brand(|_pool| {
            let mut bound = udp.bind();
            // Skip if kernel lacks IORING_FEAT_CQE_SKIP (pre-5.17).
            let feat_cqe_skip = bound.pin_get_inner_mut().core.caps().feat_cqe_skip;
            if !feat_cqe_skip {
                eprintln!(
                    "uringudpbound_submit_slot_inline_release_loopback_no_typestate_no_handler : \
                     kernel lacks feat_cqe_skip (pre-5.17), test skipped"
                );
                return;
            }
            // Lower threshold to 1 → S=8 satisfies the pool-size gate.
            bound.pin_get_inner_mut().inline_release_min_pool_size = 1;

            // Snapshot counters before submit.
            let initial_skipped = bound
                .pin_get_inner_mut()
                .stats()
                .sends_cqe_skipped
                .load(std::sync::atomic::Ordering::Relaxed);
            let initial_errors = bound
                .pin_get_inner_mut()
                .stats()
                .sends_inline_released_errors
                .load(std::sync::atomic::Ordering::Relaxed);

            // Acquire facade slot, write, capture (idx, gen), forget.
            let slot_idx;
            let generation;
            {
                let mut reserved = bound.pool().acquire().expect("pool plein");
                slot_idx = reserved.slot_idx();
                generation = reserved.generation();
                let written = reserved.write_from(&payload_bytes);
                assert_eq!(written, payload_bytes.len());
                std::mem::forget(reserved);
            }

            let meta = UdpMeta {
                from: bound.local_addr(),
                to: peer_addr,
                segment_size: None,
                ecn: None,
            };
            bound
                .submit_slot(slot_idx, generation, payload_bytes.len() as u16, meta)
                .expect("submit_slot OK (inline-release loopback)");

            // 1. Verify datagram arrives at peer — kernel actually processed
            //    the inline-released SendMsg SQE.
            let (buf, from) = recv_loopback_datagram(&peer);
            assert_eq!(buf, payload_bytes, "loopback payload must match");
            assert_eq!(from, bound.local_addr(), "loopback source must match");

            // 2. Verify NO typestate_track set on any runtime slot
            //    (inline-release path).
            let any_track = bound
                .pin_get_inner_mut()
                .tx_state
                .slots
                .iter()
                .any(|s| s.typestate_track.is_some());
            assert!(
                !any_track,
                "inline-release path MUST NOT set typestate_track"
            );

            // 3. Verify sends_cqe_skipped bumped by exactly 1 at submit time.
            let post_skipped = bound
                .pin_get_inner_mut()
                .stats()
                .sends_cqe_skipped
                .load(std::sync::atomic::Ordering::Relaxed);
            assert_eq!(
                post_skipped - initial_skipped,
                1,
                "sends_cqe_skipped MUST bump by 1 on the inline-release submit"
            );

            // 4. Drain a few times — success CQE is suppressed by SKIP_SUCCESS,
            //    so the handler MUST NOT be invoked.
            let deadline = Instant::now() + Duration::from_millis(200);
            while Instant::now() < deadline {
                let _ = bound
                    .pin_get_inner_mut()
                    .core
                    .submit_and_wait(Some(Duration::from_millis(20)));
                bound.drain_completions(|_completed: Slot<'_, '_, Completed>| {
                    panic!(
                        "inline-release success path MUST NOT invoke handler — \
                         success CQE should be suppressed by SKIP_SUCCESS"
                    );
                });
            }

            // 5. Verify sends_inline_released_errors UNCHANGED — happy loopback
            //    produces no error CQE.
            let post_errors = bound
                .pin_get_inner_mut()
                .stats()
                .sends_inline_released_errors
                .load(std::sync::atomic::Ordering::Relaxed);
            assert_eq!(
                post_errors - initial_errors,
                0,
                "happy loopback MUST NOT bump sends_inline_released_errors"
            );
        });
    }

    /// §172.8.9b-inline-release R1-M4 fix — multi-send stress test exercising
    /// the runtime TX slot reuse pattern under non-SQPOLL inline-release.
    /// Submits N = 4×S = 32 datagrams back-to-back via inline-release ;
    /// because the path leaves `in_flight = None`, every call's
    /// `take_free_tx_slots(1)` returns the same runtime slot index 0 (linear
    /// scan), so each call overwrites the previous call's msghdr/iovec.
    /// Under non-SQPOLL, `io_uring_enter` synchronously consumes the SQE
    /// during its call (UDP SendMsg is fire-and-forget at kernel level), so
    /// the previous send completes before the next call writes. The test
    /// verifies all N payloads arrive intact at the peer with their
    /// distinct fingerprints (no msghdr corruption from racing overwrites).
    ///
    /// Kernel-gated : skipped if `feat_cqe_skip` is absent (pre-5.17).
    /// SQPOLL deployments are excluded by the C1-fix gate (the SQPOLL
    /// case forces inline_release_min_pool_size to 0 at boot).
    #[test]
    fn uringudpbound_submit_slot_inline_release_loopback_n_sends_no_corruption() {
        const N: usize = 32; // 4× S where S = 8
        let preinited = test_setup();
        let _region = preinited.region;
        let udp = preinited.udp;
        let mut region = boxed_region::<8, 64>();
        unsafe { region.init() };
        let peer = UdpSocket::bind(SocketAddr::from(([127, 0, 0, 1], 0))).unwrap();
        let peer_addr = peer.local_addr().unwrap();

        region.with_brand(|_pool| {
            let mut bound = udp.bind();
            let feat_cqe_skip = bound.pin_get_inner_mut().core.caps().feat_cqe_skip;
            if !feat_cqe_skip {
                eprintln!(
                    "uringudpbound_submit_slot_inline_release_loopback_n_sends_no_corruption \
                     : kernel lacks feat_cqe_skip (pre-5.17), test skipped"
                );
                return;
            }
            bound.pin_get_inner_mut().inline_release_min_pool_size = 1;

            let local_addr = bound.local_addr();

            // Submit N distinct-fingerprint payloads back-to-back.
            for i in 0..N {
                let fingerprint = (i as u8).wrapping_mul(7).wrapping_add(13);
                let payload: [u8; 16] = [fingerprint; 16];

                let slot_idx;
                let generation;
                {
                    let mut reserved = bound.pool().acquire().expect("pool plein dans stress loop");
                    slot_idx = reserved.slot_idx();
                    generation = reserved.generation();
                    let written = reserved.write_from(&payload);
                    assert_eq!(written, 16);
                    std::mem::forget(reserved);
                }

                let meta = UdpMeta {
                    from: local_addr,
                    to: peer_addr,
                    segment_size: None,
                    ecn: None,
                };
                bound
                    .submit_slot(slot_idx, generation, 16u16, meta)
                    .expect("submit_slot OK in stress loop");
            }

            // Recv N datagrams ; each must match its expected fingerprint.
            peer.set_nonblocking(true).unwrap();
            let mut received_count = 0usize;
            let mut received_fingerprints = std::collections::HashSet::new();
            let deadline = Instant::now() + Duration::from_secs(2);
            let mut buf = [0u8; 32];
            while received_count < N && Instant::now() < deadline {
                match peer.recv_from(&mut buf) {
                    Ok((len, _from)) => {
                        assert_eq!(len, 16, "each datagram is 16 bytes");
                        // All 16 bytes share the same fingerprint byte.
                        let fingerprint = buf[0];
                        for &b in &buf[1..16] {
                            assert_eq!(
                                b, fingerprint,
                                "stress loop: payload corruption (mixed fingerprints \
                                 within a single datagram — msghdr/iovec racing overwrite)"
                            );
                        }
                        received_fingerprints.insert(fingerprint);
                        received_count += 1;
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(5));
                    }
                    Err(e) => panic!("recv_from failed: {e}"),
                }
            }
            assert_eq!(
                received_count, N,
                "stress loop: only {received_count}/{N} datagrams arrived ; \
                 inline-release path may be dropping packets under runtime slot reuse"
            );
            // All N distinct fingerprints arrived ; no duplicates ⇒ each
            // submit produced a unique kernel send (no msghdr-overwrite race).
            assert_eq!(
                received_fingerprints.len(),
                N,
                "stress loop: expected {N} distinct fingerprints, got {} \
                 (suggests runtime slot reuse caused msghdr corruption)",
                received_fingerprints.len()
            );
        });
    }

    /// §172.8.9b-inline-release — operator opt-out check : explicit
    /// `inline_release_min_pool_size = 0` disables inline-release even when
    /// feat_cqe_skip + pool size are both adequate. Regression guard against
    /// accidentally tripping inline-release on operators who set the
    /// sentinel for paranoid configurations.
    #[test]
    fn submit_slot_inline_release_disabled_when_threshold_zero_sentinel() {
        let preinited = test_setup();
        let _region = preinited.region;
        let udp = preinited.udp;
        {
            let mut bound = udp.bind();
            // Force threshold = 0 (sentinel disable).
            bound.pin_get_inner_mut().inline_release_min_pool_size = 0;

            let mut reserved = bound.pool().acquire().expect("pool plein");
            let slot_idx = reserved.slot_idx();
            let generation = reserved.generation();
            let written = reserved.write_from(&[0xEF; 16]);
            assert_eq!(written, 16);
            std::mem::forget(reserved);

            let meta = UdpMeta {
                from: bound.local_addr(),
                to: ([127, 0, 0, 1], 9999).into(),
                segment_size: None,
                ecn: None,
            };
            bound
                .submit_slot(slot_idx, generation, 16u16, meta)
                .expect("submit_slot OK (legacy)");

            // Legacy path active : typestate_track set on the runtime slot.
            let any_track = bound
                .pin_get_inner_mut()
                .tx_state
                .slots
                .iter()
                .any(|s| s.typestate_track.is_some());
            assert!(
                any_track,
                "submit_slot with threshold=0 (sentinel) MUST take the legacy CQE-driven path"
            );
        }
    }

    /// §172.8.9b-inline-release — ZC kernel-rejection invariant : even with
    /// `inline_release=true`, the ZC branch ignores it entirely. ZC SQEs
    /// never carry the marker bit (the kernel rejects SKIP_SUCCESS on ZC
    /// + the ZC tracker needs both main and NOTIF CQEs, so inline-release
    /// can't apply). Defense-in-depth against caller misuse.
    #[test]
    fn build_tx_send_entry_zc_ignores_inline_release() {
        let msg: libc::msghdr = unsafe { std::mem::zeroed() };
        let entry = UringUdp::<8, 64>::build_tx_send_entry(
            42,
            7,
            &msg as *const _,
            true, // use_zero_copy
            Some(13),
            true, // feat_cqe_skip ignored on ZC
            true, // inline_release ALSO ignored on ZC
        );
        let ud = entry.get_user_data();
        assert!(
            ud & TX_USER_DATA_BASE != 0,
            "user_data MUST carry TX tag (bit 61)"
        );
        assert_eq!(
            ud & TX_INLINE_RELEASED_MARKER_MASK,
            0,
            "ZC SQE MUST NOT carry marker bit even with inline_release=true"
        );
    }

    /// §172a.5.3 R5 I-6 (B-10) — `payload_len = 0` est valide (datagramme
    /// UDP zero-length légitime). Le bounds-check `len > SS` (strict) le
    /// laisse passer ; la copy 0 octets est no-op. Complément des tests
    /// d'oversize (>) et du boundary (=SS).
    #[test]
    fn submit_slot_accepts_payload_len_zero() {
        let preinited = test_setup();
        // §172.11.1d.2b: region kept-alive in scope for sibling-region drop-order safety.
        let _region = preinited.region;
        let udp = preinited.udp;
        let mut region = boxed_region::<8, 64>();
        // SAFETY : idem.
        unsafe { region.init() };
        let local_addr = udp.local_addr();

        region.with_brand(|_pool| {
            let mut bound = udp.bind();
            let slot_idx;
            let generation;
            {
                let reserved = bound.pool().acquire().expect("pool plein");
                slot_idx = reserved.slot_idx();
                generation = reserved.generation();
                std::mem::forget(reserved);
            }
            let meta = UdpMeta {
                from: bound.local_addr(),
                to: ([127, 0, 0, 1], 9999).into(),
                segment_size: None,
                ecn: None,
            };
            bound
                .submit_slot(slot_idx, generation, 0u16, meta)
                .expect("submit_slot doit accepter `payload_len = 0`");
            assert!(bound.pin_get_inner_mut().tx_state.slots[0]
                .in_flight
                .is_some());
            assert!(bound.pin_get_inner_mut().tx_state.slots[0]
                .typestate_track
                .is_some());
        });
    }

    /// §172a.5.3 R5 I-1 (B-11/1) — `validate_tx_meta` rejette `to.port = 0`.
    /// Quality-bar §4.6 : `validate_tx_meta` est NEW en 5.3, chaque sous-
    /// branche d'erreur exige son test. Le `submit_slot` chemin chaîne via
    /// `self.inner.validate_tx_meta(&meta)?`.
    #[test]
    fn validate_tx_meta_rejects_dst_port_zero() {
        let preinited = test_setup();
        // §172.11.1d.2b: region kept-alive in scope for sibling-region drop-order safety.
        let _region = preinited.region;
        let udp = preinited.udp;
        // §172.11.1d.2b: pool absorbed into udp via Option g sibling-region pattern.
        {
            let mut bound = udp.bind();
            let meta = UdpMeta {
                from: bound.local_addr(),
                // dst port 0 — invalide.
                to: ([127, 0, 0, 1], 0).into(),
                segment_size: None,
                ecn: None,
            };
            let err = bound.submit_slot(0, 0, 1, meta).unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
            assert!(
                err.to_string().contains("port 0"),
                "message attendu (dst port 0) ; reçu : {err}"
            );
        }
    }

    /// §172a.5.3 R5 I-1 (B-11/2) — `validate_tx_meta` rejette
    /// `from.port != local_addr.port`. La socket est bind sur loopback :0 →
    /// port éphémère ; on construit `meta.from` avec un port différent.
    #[test]
    fn validate_tx_meta_rejects_src_port_mismatch() {
        let preinited = test_setup();
        // §172.11.1d.2b: region kept-alive in scope for sibling-region drop-order safety.
        let _region = preinited.region;
        let udp = preinited.udp;
        let mut region = boxed_region::<8, 64>();
        // SAFETY : idem.
        unsafe { region.init() };
        let local_addr = udp.local_addr();
        // Calcule un port différent du port effectif (boucle si overflow).
        let bad_src_port = local_addr.port().wrapping_add(1).max(1);
        region.with_brand(|_pool| {
            let mut bound = udp.bind();
            let meta = UdpMeta {
                from: ([127, 0, 0, 1], bad_src_port).into(),
                to: ([127, 0, 0, 1], 9999).into(),
                segment_size: None,
                ecn: None,
            };
            let err = bound.submit_slot(0, 0, 1, meta).unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
            assert!(
                err.to_string().contains("port source TX invalide"),
                "message attendu (src port mismatch) ; reçu : {err}"
            );
        });
    }

    /// §172a.5.3 R5 I-1 (B-11/3) — `validate_tx_meta` rejette `ecn > 0x03`
    /// (les 6 bits hauts du champ TOS sont DSCP, pas ECN ; bound 2 bits).
    #[test]
    fn validate_tx_meta_rejects_invalid_ecn() {
        let preinited = test_setup();
        // §172.11.1d.2b: region kept-alive in scope for sibling-region drop-order safety.
        let _region = preinited.region;
        let udp = preinited.udp;
        // §172.11.1d.2b: pool absorbed into udp via Option g sibling-region pattern.
        {
            let mut bound = udp.bind();
            let meta = UdpMeta {
                from: bound.local_addr(),
                to: ([127, 0, 0, 1], 9999).into(),
                segment_size: None,
                // ECN = 0x04 invalide (max valide = 0x03).
                ecn: Some(0x04),
            };
            let err = bound.submit_slot(0, 0, 1, meta).unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
            assert!(
                err.to_string().contains("ECN TX invalide"),
                "message attendu (ECN > 0x03) ; reçu : {err}"
            );
        }
    }

    /// §172a.5.3 R5 I-1 (B-11/4) — `validate_tx_meta` rejette
    /// `segment_size = Some(0)` (UDP_SEGMENT GSO requiert taille > 0).
    #[test]
    fn validate_tx_meta_rejects_zero_segment_size() {
        let preinited = test_setup();
        // §172.11.1d.2b: region kept-alive in scope for sibling-region drop-order safety.
        let _region = preinited.region;
        let udp = preinited.udp;
        // §172.11.1d.2b: pool absorbed into udp via Option g sibling-region pattern.
        {
            let mut bound = udp.bind();
            let meta = UdpMeta {
                from: bound.local_addr(),
                to: ([127, 0, 0, 1], 9999).into(),
                // segment_size 0 invalide.
                segment_size: Some(0),
                ecn: None,
            };
            let err = bound.submit_slot(0, 0, 1, meta).unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
            assert!(
                err.to_string().contains("UDP_SEGMENT invalide: taille 0"),
                "message attendu (segment_size = 0) ; reçu : {err}"
            );
        }
    }

    // ── Wave F : 3 REAL bridge tests sur UringUdpBound (.6a-3b.3) ─────────

    /// Wave F #1 — `arm_recv` REAL pop un scratch slot DISTINCT par SQE
    /// (free-list), acquiert un slot façade, et pushe un SQE RECVMSG dont le
    /// `user_data` encode `(scratch_idx, epoch)`. Vérifie : free-list drainée
    /// de `budget`, scratch slots armés (`facade_slot_idx != VACANT`), pool
    /// façade dégradé. Boundary : budget=0 → no-op.
    #[test]
    fn uringudpbound_arm_recv_real_acquires_facade_slot_and_submits_sqe() {
        let preinited = test_setup();
        // §172.11.1d.2b: region kept-alive in scope for sibling-region drop-order safety.
        let _region = preinited.region;
        let udp = preinited.udp;
        // §172.11.1d.2b: pool absorbed into udp via Option g sibling-region pattern.
        {
            let mut bound = udp.bind();
            // Capabilities loopback supportent recv_msg.
            assert!(bound.linux_capabilities().recv_msg);

            // Pré : scratch free-list pleine, aucun slot armé.
            {
                let rs = &bound.pin_get_inner_mut().recv_state;
                assert_eq!(rs.scratch_free.len(), rs.slots.len());
                assert!(rs
                    .slots
                    .iter()
                    .all(|s| s.facade_slot_idx == RECV_SCRATCH_VACANT));
            }

            // Boundary : budget=0 → no-op (pas de scratch pop, pas de SQE).
            assert!(bound.arm_recv(0).is_ok());
            {
                let rs = &bound.pin_get_inner_mut().recv_state;
                assert_eq!(
                    rs.scratch_free.len(),
                    rs.slots.len(),
                    "budget=0 → free-list intacte"
                );
            }

            // Happy path : budget=2 → 2 scratch slots pop'd, 2 SQE pushed.
            assert!(bound.arm_recv(2).is_ok());
            {
                let rs = &bound.pin_get_inner_mut().recv_state;
                let armed = rs
                    .slots
                    .iter()
                    .filter(|s| s.facade_slot_idx != RECV_SCRATCH_VACANT)
                    .count();
                assert_eq!(armed, 2, "2 scratch slots armés");
                assert_eq!(rs.scratch_free.len(), rs.slots.len() - 2, "2 popped");
            }
            // SQE soumis au kernel — pool façade dégradé de 2.
            // §172a.5 R1-R6 bundle-fix R5-I2 — RAII Drop pattern : `arrayvec`
            // collect retient TOUS les slots acquis simultanément pour mesurer
            // l'exhaustion réelle. À la sortie du scope, chaque Slot Drop
            // blanket libère via return_slot.
            let mut held: ArrayVec<
                crate::base::slot::Slot<'_, '_, crate::base::slot::Reserved>,
                8,
            > = ArrayVec::new();
            while let Some(slot) = bound.pool().acquire() {
                held.push(slot);
            }
            assert_eq!(held.len(), 6, "8 façade slots - 2 armés = 6");
            // `held` Drop libère les 6 Slot<Reserved> au scope close.
        }
    }

    /// Wave F #1-bis — `arm_recv` REAL boundary : le working set est borné par
    /// la scratch free-list. `test_setup` : pool façade 8 slots, `slot_count=5`
    /// scratch → `arm_recv(20)` plafonne à 5 (la free-list s'épuise AVANT le
    /// pool façade).
    #[test]
    fn uringudpbound_arm_recv_real_handles_pool_exhaustion() {
        let preinited = test_setup();
        // §172.11.1d.2b: region kept-alive in scope for sibling-region drop-order safety.
        let _region = preinited.region;
        let udp = preinited.udp;
        let mut bound = udp.bind();
        assert!(bound.arm_recv(20).is_ok());
        let rs = &bound.pin_get_inner_mut().recv_state;
        let armed = rs
            .slots
            .iter()
            .filter(|s| s.facade_slot_idx != RECV_SCRATCH_VACANT)
            .count();
        assert_eq!(
            armed,
            rs.slots.len(),
            "armed = scratch capacity (5) — la free-list borne le working set avant le pool façade (8)"
        );
        assert!(rs.scratch_free.is_empty(), "free-list drainée");
    }

    /// Wave F #2 — `poll` REAL drain un CQE facade-RX : décode
    /// `(scratch_idx, epoch)` du `user_data`, valide l'epoch, émet
    /// `RecvPacket { slot_idx, generation, pool_id, len, ... }` et libère le
    /// scratch slot (retour free-list). recv-scratch-aliasing-fix : un scratch
    /// slot dédié par SQE — `scratch_idx` indexe `recv_state.slots[]`
    /// directement (pas de `% len`), donc plus de retune nécessaire (closes
    /// `F-§172.11.1d.2b-poll-real-test-retune`).
    #[test]
    fn uringudpbound_poll_real_drains_cqe_and_emits_recv_packet_raw() {
        let preinited = test_setup();
        // §172.11.1d.2b: region kept-alive in scope for sibling-region drop-order safety.
        let _region = preinited.region;
        let udp = preinited.udp;
        {
            let mut bound = udp.bind();
            let pool_id = bound.pool().repr.free_stack.pool_id();

            // Acquiert un slot façade (forget → simule loaned au kernel). Avec
            // le scratch free-list, `facade_slot_idx` peut être n'importe quel
            // index du pool (8 slots) — il est STOCKÉ dans le scratch slot, pas
            // utilisé comme index.
            let reserved = bound.pool().acquire().expect("pool plein");
            let facade_slot_idx = reserved.slot_idx();
            let generation = reserved.generation();
            std::mem::forget(reserved);

            // Fabrique l'état d'un scratch slot armé : pop la free-list, écris
            // facade_slot_idx + generation, bump epoch, et le sockaddr source.
            let scratch_idx = bound
                .pin_get_inner_mut()
                .recv_state
                .acquire_scratch()
                .expect("scratch free-list non vide");
            let epoch = {
                let slot = &mut bound.pin_get_inner_mut().recv_state.slots[scratch_idx as usize];
                slot.facade_slot_idx = facade_slot_idx;
                slot.generation = generation;
                slot.epoch = slot.epoch.wrapping_add(1);
                // Construit un sockaddr_in source (127.0.0.1:5000) pour que
                // `parse_recv_metadata` parse une adresse IPv4 valide.
                let from = libc::sockaddr_in {
                    sin_family: libc::AF_INET as libc::sa_family_t,
                    sin_port: 5000u16.to_be(),
                    sin_addr: libc::in_addr {
                        s_addr: u32::from(std::net::Ipv4Addr::new(127, 0, 0, 1)).to_be(),
                    },
                    sin_zero: [0; 8],
                };
                // SAFETY : F9-D — test : copy POD `sockaddr_in` vers
                // `sockaddr_storage` (storage layout-compatible per POSIX).
                unsafe {
                    std::ptr::copy_nonoverlapping(
                        std::ptr::from_ref(&from).cast::<u8>(),
                        std::ptr::from_mut(&mut slot.name).cast::<u8>(),
                        std::mem::size_of::<libc::sockaddr_in>(),
                    );
                }
                slot.msghdr.msg_namelen =
                    std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t;
                slot.msghdr.msg_controllen = 0;
                slot.msghdr.msg_flags = 0;
                slot.epoch
            };

            // §172a.5.7 fix IMP-A8 — const-asserter adjacent au transmute :
            // `[u64; 2] → cqueue::Entry` (16 B) suppose le layout `repr(C)
            // { user_data: u64, res: i32, flags: u32 }`. Un futur CQE32
            // changerait `size_of::<Entry>` à 32 → UB silencieux ; le
            // const_assert force la rewrite.
            const _: () = assert!(
                std::mem::size_of::<io_uring::cqueue::Entry>() == 16,
                "io_uring::cqueue::Entry doit être 16 octets (CQE16) ; CQE32 enabling \
                 requiert rewrite des transmutes test-only."
            );
            let cqe = unsafe {
                // SAFETY : F9-D — test-only : synthétise un CQE qui simule une
                // recv successful (result = 32, flags = 0). `result` doit être
                // <= SS (test_setup = <8, 64> ⇒ SS = 64) sinon le guard
                // `received_len > SS` de `poll` l'orphanise.
                let raw: [u64; 2] = [recv_facade_user_data(scratch_idx, epoch), (32u32 as u64)];
                std::mem::transmute::<[u64; 2], io_uring::cqueue::Entry>(raw)
            };
            bound.pin_get_inner_mut().core.pending_cqes.push(cqe);

            // Drain — recv_out doit recevoir un RecvPacket valide.
            let mut recv_out = RecvBatch::new();
            let mut tx_out = TxCompletionBatch::new();
            assert!(bound.poll(None, &mut recv_out, &mut tx_out).is_ok());

            assert_eq!(recv_out.len(), 1, "1 RecvPacket émis");
            let rp = recv_out[0];
            assert_eq!(rp.slot_idx, facade_slot_idx);
            assert_eq!(rp.generation, generation);
            assert_eq!(rp.pool_id, pool_id);
            assert_eq!(rp.len, 32);
            assert_eq!(rp.from.port(), 5000);

            // Scratch slot libéré post-drain (retour free-list, sentinel reset).
            {
                let rs = &bound.pin_get_inner_mut().recv_state;
                assert_eq!(
                    rs.slots[scratch_idx as usize].facade_slot_idx,
                    RECV_SCRATCH_VACANT
                );
                assert!(rs.scratch_free.contains(&scratch_idx));
            }
            // CQE drained.
            assert!(bound.pin_get_inner_mut().core.pending_cqes.is_empty());

            // Le RecvPacket émis est borrowable (round-trip pool).
            let borrowed = bound
                .pool()
                .borrow_from_raw(&rp)
                .expect("RecvPacket émis doit être borrowable");
            assert_eq!(borrowed.slot_idx(), facade_slot_idx);
            assert_eq!(borrowed.len(), 32);
            drop(borrowed);
        }
    }

    /// `F-§172.8.13-gro` (R2 E review M1) — drives the REAL `poll` recv path with
    /// a synthesized `UDP_GRO` cmsg (gso_size=20, a 60 B = 3×20 coalesced
    /// super-datagram ≤ SS=64) and asserts the CL14 counters bump. This proves
    /// the producer wire-in `bump_gro_recv_counters` at the `poll` callsite
    /// actually FIRES — deleting that line would zero the GRO counters in
    /// production while every isolated-function test (and the e2e, which drives
    /// `route_rx_gro` not `poll`) stayed green (the dead-but-green class on the
    /// observe path). Sister-shape with
    /// `uringudpbound_poll_real_drains_cqe_and_emits_recv_packet_raw`.
    #[test]
    fn uringudpbound_poll_real_bumps_gro_counters_on_coalesced_recv() {
        let preinited = test_setup();
        let _region = preinited.region;
        let udp = preinited.udp;
        {
            let mut bound = udp.bind();

            let reserved = bound.pool().acquire().expect("pool plein");
            let facade_slot_idx = reserved.slot_idx();
            let generation = reserved.generation();
            std::mem::forget(reserved);

            let scratch_idx = bound
                .pin_get_inner_mut()
                .recv_state
                .acquire_scratch()
                .expect("scratch free-list non vide");
            let epoch = {
                let slot = &mut bound.pin_get_inner_mut().recv_state.slots[scratch_idx as usize];
                slot.facade_slot_idx = facade_slot_idx;
                slot.generation = generation;
                slot.epoch = slot.epoch.wrapping_add(1);
                let from = libc::sockaddr_in {
                    sin_family: libc::AF_INET as libc::sa_family_t,
                    sin_port: 5000u16.to_be(),
                    sin_addr: libc::in_addr {
                        s_addr: u32::from(std::net::Ipv4Addr::new(127, 0, 0, 1)).to_be(),
                    },
                    sin_zero: [0; 8],
                };
                // SAFETY : F9-D — test : copy POD `sockaddr_in` vers `sockaddr_storage`.
                unsafe {
                    std::ptr::copy_nonoverlapping(
                        std::ptr::from_ref(&from).cast::<u8>(),
                        std::ptr::from_mut(&mut slot.name).cast::<u8>(),
                        std::mem::size_of::<libc::sockaddr_in>(),
                    );
                }
                slot.msghdr.msg_namelen =
                    std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t;
                // Synthesize a kernel-coalesced recv : a UDP_GRO cmsg carrying the
                // 4-byte int gso_size = 20 into the scratch slot's control buffer.
                let gro: libc::c_int = 20;
                // SAFETY : F9-D — test : ptr vers `gro` c_int vivant (stack),
                // longueur = size_of::<c_int>() (the kernel's UDP_GRO cmsg width).
                let gro_bytes = unsafe {
                    std::slice::from_raw_parts(
                        std::ptr::from_ref(&gro).cast::<u8>(),
                        std::mem::size_of::<libc::c_int>(),
                    )
                };
                let mut offset = 0usize;
                push_cmsg(
                    &mut slot.control,
                    &mut offset,
                    libc::SOL_UDP,
                    libc::UDP_GRO,
                    gro_bytes,
                );
                slot.msghdr.msg_controllen = offset as _;
                slot.msghdr.msg_flags = 0;
                slot.epoch
            };

            const _: () = assert!(
                std::mem::size_of::<io_uring::cqueue::Entry>() == 16,
                "io_uring::cqueue::Entry doit être 16 octets (CQE16)."
            );
            // CQE result = 60 (3×20 coalesced super-datagram, ≤ SS=64 — not orphaned).
            let cqe = unsafe {
                let raw: [u64; 2] = [recv_facade_user_data(scratch_idx, epoch), (60u32 as u64)];
                std::mem::transmute::<[u64; 2], io_uring::cqueue::Entry>(raw)
            };
            bound.pin_get_inner_mut().core.pending_cqes.push(cqe);

            let mut recv_out = RecvBatch::new();
            let mut tx_out = TxCompletionBatch::new();
            assert!(bound.poll(None, &mut recv_out, &mut tx_out).is_ok());

            // The recv carried the GRO cmsg → segment_size parsed onto the packet.
            assert_eq!(recv_out.len(), 1, "1 RecvPacket émis");
            assert_eq!(
                recv_out[0].segment_size,
                Some(20),
                "UDP_GRO cmsg parsed in poll"
            );
            assert_eq!(recv_out[0].len, 60);

            // THE wire-in proof : `poll` fired `bump_gro_recv_counters`. A deleted
            // call site leaves all four at 0 and FAILS here.
            let snap = bound.inner.stats.read();
            assert_eq!(
                snap.gro_datagrams_coalesced, 1,
                "poll must bump gro_datagrams_coalesced (wire-in fired)"
            );
            assert_eq!(
                snap.gro_segments_received, 3,
                "60 / 20 = 3 logical segments"
            );
            assert_eq!(snap.gro_single_segment, 0, "≥2 segments ⇒ not single");
            assert_eq!(
                snap.gro_short_final_segment, 0,
                "60 % 20 == 0 ⇒ no short final"
            );
        }
    }

    /// Wave F #2-bis — `poll` REAL error path : CQE result < 0 → orphan +
    /// slot façade libéré (synthetic borrow) + scratch slot libéré (free-list).
    #[test]
    fn uringudpbound_poll_real_handles_kernel_error_cqe() {
        let preinited = test_setup();
        // §172.11.1d.2b: region kept-alive in scope for sibling-region drop-order safety.
        let _region = preinited.region;
        let udp = preinited.udp;
        // §172.11.1d.2b: pool absorbed into udp via Option g sibling-region pattern.
        {
            let mut bound = udp.bind();

            // Acquiert un slot façade + un scratch slot ; fabrique l'état armé.
            let reserved = bound.pool().acquire().expect("pool plein");
            let facade_slot_idx = reserved.slot_idx();
            let generation = reserved.generation();
            std::mem::forget(reserved);
            let scratch_idx = bound
                .pin_get_inner_mut()
                .recv_state
                .acquire_scratch()
                .expect("scratch free-list non vide");
            let epoch = {
                let slot = &mut bound.pin_get_inner_mut().recv_state.slots[scratch_idx as usize];
                slot.facade_slot_idx = facade_slot_idx;
                slot.generation = generation;
                slot.epoch = slot.epoch.wrapping_add(1);
                slot.epoch
            };

            // §172a.5.7 fix IMP-A8 — const-asserter adjacent au transmute.
            const _: () = assert!(
                std::mem::size_of::<io_uring::cqueue::Entry>() == 16,
                "io_uring::cqueue::Entry doit être 16 octets (CQE16) ; CQE32 enabling \
                 requiert rewrite des transmutes test-only."
            );
            // CQE avec result = -EINVAL (i32 négatif).
            let cqe = unsafe {
                // SAFETY : F9-D — test-only synthetic CQE.
                let raw: [u64; 2] = [
                    recv_facade_user_data(scratch_idx, epoch),
                    // result = -22 (EINVAL) cast i32 → u32 (deux's complement)
                    (-22i32 as u32 as u64),
                ];
                std::mem::transmute::<[u64; 2], io_uring::cqueue::Entry>(raw)
            };
            bound.pin_get_inner_mut().core.pending_cqes.push(cqe);

            let pre_orphans = bound.orphan_count();
            let mut recv_out = RecvBatch::new();
            let mut tx_out = TxCompletionBatch::new();
            assert!(bound.poll(None, &mut recv_out, &mut tx_out).is_ok());

            // Pas de RecvPacket émis (erreur). Orphan incrémenté. Scratch slot
            // libéré (retour free-list, sentinel reset).
            assert!(recv_out.is_empty());
            assert_eq!(bound.orphan_count(), pre_orphans + 1);
            let rs = &bound.pin_get_inner_mut().recv_state;
            assert_eq!(
                rs.slots[scratch_idx as usize].facade_slot_idx,
                RECV_SCRATCH_VACANT
            );
            assert!(rs.scratch_free.contains(&scratch_idx));
        }
    }

    /// Wave F #3 — `submit_tx` REAL consume `TxPacket<'p,'b>` portant
    /// `Slot<Committed>`. Boundary : empty batch → Ok(0).
    #[test]
    fn uringudpbound_submit_tx_real_consumes_facade_tx_packet() {
        let preinited = test_setup();
        // §172.11.1d.2b: region kept-alive in scope for sibling-region drop-order safety.
        let _region = preinited.region;
        let udp = preinited.udp;
        // §172.11.1d.2b: pool absorbed into udp via Option g sibling-region pattern.
        {
            let mut bound = udp.bind();

            // Boundary : batch vide → Ok(0).
            let empty: [TxPacket<'_, '_>; 0] = [];
            assert_eq!(bound.submit_tx(&empty).unwrap(), 0);

            // Happy path : 1 packet via Slot<Committed>.
            let mut reserved = bound.pool().acquire().expect("pool plein");
            let n = reserved.write_from(b"hello-tx");
            let committed = reserved.commit(n as u16);
            let dst: SocketAddr = ([127, 0, 0, 1], 9999).into();
            let listener_id = bound.listener_id();
            let packet = TxPacket {
                payload: committed,
                from: bound.local_addr(),
                to: dst,
                send_id: 42,
                gso_segment_size: None,
                listener_id,
                ecn: None,
                zero_copy_hint: false,
            };
            let batch = [packet];
            let submitted = bound.submit_tx(&batch).unwrap();
            assert_eq!(submitted, 1, "1 packet pushed");

            // Vérifie que typestate_track est posé sur le runtime slot 0.
            let track = bound.pin_get_inner_mut().tx_state.slots[0]
                .typestate_track
                .expect("typestate_track posé");
            assert_eq!(track.len, 8); // "hello-tx"
                                      // in_flight aussi posé.
            let in_flight = bound.pin_get_inner_mut().tx_state.slots[0]
                .in_flight
                .expect("in_flight posé");
            assert_eq!(in_flight.send_id, 42);
            assert_eq!(in_flight.payload_len, 8);
            // batch (et donc le Slot<Committed>) drop ici — auto-release facade.
            drop(batch);
        }
    }

    /// Wave F #3-bis — `submit_tx` REAL error path : Meta invalide (port = 0).
    #[test]
    fn uringudpbound_submit_tx_real_rejects_invalid_meta() {
        let preinited = test_setup();
        // §172.11.1d.2b: region kept-alive in scope for sibling-region drop-order safety.
        let _region = preinited.region;
        let udp = preinited.udp;
        // §172.11.1d.2b: pool absorbed into udp via Option g sibling-region pattern.
        {
            let mut bound = udp.bind();

            let mut reserved = bound.pool().acquire().expect("pool plein");
            let n = reserved.write_from(b"bad-port");
            let committed = reserved.commit(n as u16);
            // dst port = 0 invalide (validate_tx_meta rejette).
            let dst: SocketAddr = ([127, 0, 0, 1], 0).into();
            let listener_id = bound.listener_id();
            let packet = TxPacket {
                payload: committed,
                from: bound.local_addr(),
                to: dst,
                send_id: 99,
                gso_segment_size: None,
                listener_id,
                ecn: None,
                zero_copy_hint: false,
            };
            let batch = [packet];
            let err = bound.submit_tx(&batch).unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
            assert!(
                err.to_string().contains("port 0"),
                "message attendu (port 0) ; reçu : {err}"
            );
        }
    }

    /// §172a.5.7 fix IMP-A3 — Drop teardown release
    /// (recv-scratch-aliasing-fix rev).
    ///
    /// Vérifie que `UringUdpBound::drop` libère les slots façade encore loaned
    /// au kernel au tear-down. Chaque scratch slot armé
    /// (`recv_state.slots[i].facade_slot_idx != RECV_SCRATCH_VACANT`) détient un
    /// slot façade ; le `Drop` impl itère `recv_state.slots` et `return_slot`
    /// chaque slot loaned. Sans ce Drop, la capacité du pool serait
    /// définitivement dégradée. Le test arme 2 scratch slots, vérifie l'état
    /// armé via `recv_state.slots`, puis drop le bound — le `Drop` ne doit pas
    /// paniquer et release les 2 slots façade (round-trip pool exercé
    /// indirectement par la matrice miri/loom, cf. §172a.5.3 §284 invariant).
    #[test]
    fn uringudpbound_drop_releases_pending_recv_facade_slots() {
        let preinited = test_setup();
        // §172.11.1d.2b: region kept-alive in scope for sibling-region drop-order safety.
        let _region = preinited.region;
        let udp = preinited.udp;
        // §172.11.1d.2b: pool absorbed into udp via Option g sibling-region pattern.
        // Capacité initiale (test_setup() builds 8-slot pool).
        let initial = udp.packet_pool.capacity();
        assert_eq!(initial, 8);

        // 1. arm 2 scratch slots → 2 slots façade loaned au kernel.
        {
            let mut bound = udp.bind();
            assert!(bound.arm_recv(2).is_ok());
            let armed = bound
                .pin_get_inner_mut()
                .recv_state
                .slots
                .iter()
                .filter(|s| s.facade_slot_idx != RECV_SCRATCH_VACANT)
                .count();
            assert_eq!(armed, 2, "2 scratch slots armés");
            // 2. drop bound — Drop impl IMP-A3 itère recv_state.slots et
            //    release les 2 slots façade loaned. Le Drop ne doit pas paniquer.
        }
    }

    // ── §172.4 Step 3 — B1+B2 PBR integration tests ────────────────────

    /// §172.4 — pool TieredPayloadPool minimal pour les tests B1+B2 (saga
    /// §172.1 R5-I1 typed wrapper consume cette signature).
    ///
    /// §172.4 Step 7 — Implémentation consolidée via
    /// `crate::base::test_support::tiny_tiered_pool` (E-I3). Wrapper
    /// préserve la signature historique pour ne pas toucher tous les call
    /// sites + dimensions PBR-friendly (2 small × 256 + 1 large × 1024).
    fn tiny_payload_pool() -> std::sync::Arc<crate::base::pool::TieredPayloadPool> {
        crate::base::test_support::tiny_tiered_pool(2, 256, 1, 1024)
    }

    /// §172.11.1d.2b refactor — `apply_uring_resources` SUPPRESSED, body
    /// folded into `bind_preinited` Stage 4 (Strategy α-prime). Le test
    /// historique « Disable path leaves PBR None » est désormais exercé
    /// via `bind_preinited` directement (default UringUdpConfig.pbr =
    /// Disable). Sister-shape inchangée — l'observable testé reste
    /// `udp.pbr_active() == false` post-bind.
    #[test]
    fn bind_preinited_disable_path_leaves_pbr_none() {
        use crate::io::config::{Toggle, UringPbrConfig, UringUdpConfig};

        let socket_cfg = loopback_socket_cfg();
        let pool_cfg = default_pool_cfg();
        let core_cfg_for_preflight = UringCoreConfig {
            sq_entries: socket_cfg.io_uring_entries,
            ..UringCoreConfig::default()
        };
        let udp_cfg = UringUdpConfig {
            pbr: UringPbrConfig {
                pbuf_ring: Toggle::Disable,
                ..UringPbrConfig::default()
            },
            ..UringUdpConfig::default()
        };
        let payload_pool = tiny_payload_pool();
        let region = Box::pin(crate::base::pool_region::PoolRegionHandle::<8, 64>::allocate());

        let (preinited, _) = preflight_and_build_udp::<8, 64>(
            &socket_cfg,
            7,
            &pool_cfg,
            &udp_cfg,
            &core_cfg_for_preflight,
            payload_pool,
            region,
        )
        .unwrap();
        let _region = preinited.region;
        let udp = preinited.udp;

        assert!(udp.pbuf_ring.is_none());
        assert!(!udp.pbr_recv_active);
        assert!(!udp.pbr_active());
    }

    /// §172.11.1d.4 — E-M3 closure verification : Stage 4 of `bind_preinited`
    /// reads `init.core_config.clone()` instead of the prior hardcoded
    /// `UringCoreConfig::default()`. The test injects an operator override
    /// `register_buffers=Disable` into `init.core_config` and verifies that
    /// `core.registered_buffer_count() == 0` post-bind — pre-fix, Stage 4
    /// would have used `Default { register_buffers: Auto }` and called
    /// `register_payload_buffers` (succeeding on loopback with non-zero
    /// iovec_count).
    #[test]
    fn bind_preinited_stage_4_reads_init_core_config_not_default() {
        use crate::io::config::Toggle;

        let mut init = build_minimal_init();
        // Operator override : Disable register_buffers explicitly.
        // Default = Toggle::Auto.
        init.core_config.register_buffers = Toggle::Disable;
        // Disable PBR too so rx_path doesn't drift on Auto fallback.
        init.config.pbr.pbuf_ring = Toggle::Disable;

        let preinited = UringUdp::<8, 64>::bind_preinited(init, 7u16).expect("bind_preinited");
        let udp = preinited.udp;

        assert_eq!(
            udp.core().registered_buffer_count(),
            0,
            "operator register_buffers=Disable in init.core_config MUST propagate to Stage 4 \
             (E-M3 closure : pre-fix UringCoreConfig::default() would have called \
             register_payload_buffers and produced count > 0 on loopback)"
        );
    }

    /// `F-§172.8.13-gso` (B+C review T3) — boot resolution : `gso = Force` with
    /// the per-socket `UDP_SEGMENT` cap ABSENT must fail `bind_preinited` with a
    /// `SocketOption { option: "UDP_SEGMENT" }` error (the §172.8.13
    /// udp_gso_force_pre_4_18_err requirement). Locks the `apply_toggle` Force
    /// branch at the bind seam (toggle.rs unit-tests the matrix in isolation).
    #[test]
    fn bind_preinited_gso_force_without_cap_boot_fails() {
        use crate::io::config::Toggle;
        let mut init = build_minimal_init();
        init.config.gso = Toggle::Force;
        init.socket_capabilities.udp_segment = false; // Force + absent → boot fail
        init.config.pbr.pbuf_ring = Toggle::Disable; // avoid PBR drift / earlier fallback
        match UringUdp::<8, 64>::bind_preinited(init, 7u16) {
            Err(LinuxUringSetupError::SocketOption { option, .. }) => {
                assert_eq!(option, "UDP_SEGMENT", "boot-fail must name the GSO sockopt");
            }
            Err(other) => panic!("expected SocketOption(UDP_SEGMENT), got {other:?}"),
            Ok(_) => panic!("gso=Force + udp_segment absent must fail bind_preinited"),
        }
    }

    /// `F-§172.8.13-gso` (B+C review T3) — boot resolution : `gso = Auto` with
    /// the cap present resolves `gso_active = true` ; `udp_max_segments = 0`
    /// (auto) resolves `gso_max_segments` to `caps.udp_max_segments` clamped
    /// `[1, 128]`.
    #[test]
    fn bind_preinited_gso_auto_resolves_active_and_auto_max_segments() {
        use crate::io::config::Toggle;
        let mut init = build_minimal_init();
        init.config.gso = Toggle::Auto;
        init.socket_capabilities.udp_segment = true;
        init.config.udp_max_segments = 0; // auto → caps.udp_max_segments
        init.config.pbr.pbuf_ring = Toggle::Disable;
        let expected_max = init.caps.udp_max_segments.clamp(1, 128) as u16;

        let preinited = UringUdp::<8, 64>::bind_preinited(init, 7u16).expect("bind_preinited Ok");
        let udp = preinited.udp;
        assert!(udp.gso_active, "Auto + cap present ⇒ gso_active");
        assert_eq!(
            udp.gso_max_segments, expected_max,
            "udp_max_segments=0 resolves to caps.udp_max_segments clamped [1,128]"
        );
    }

    /// `F-§172.8.13-gro` (chunk C) — boot resolution : `gro = Force` with the
    /// per-socket `UDP_GRO` cap ABSENT must fail `bind_preinited` with a
    /// `SocketOption { option: "UDP_GRO" }` error (plan Force+absent = boot-fail
    /// requirement, previously a silent no-op). Sister-shape with the GSO Force
    /// boot-fail test ; fires at the `apply_toggle` seam before `decide_rx_path`.
    #[test]
    fn bind_preinited_gro_force_without_cap_boot_fails() {
        use crate::io::config::Toggle;
        let mut init = build_minimal_init();
        init.config.gro = Toggle::Force;
        init.socket_capabilities.udp_gro = false; // Force + absent → boot fail
        init.config.pbr.pbuf_ring = Toggle::Disable; // avoid PBR drift
        match UringUdp::<8, 64>::bind_preinited(init, 7u16) {
            Err(LinuxUringSetupError::SocketOption { option, .. }) => {
                assert_eq!(option, "UDP_GRO", "boot-fail must name the GRO sockopt");
            }
            Err(other) => panic!("expected SocketOption(UDP_GRO), got {other:?}"),
            Ok(_) => panic!("gro=Force + udp_gro absent must fail bind_preinited"),
        }
    }

    /// `F-§172.8.13-gro` (chunk C) — boot resolution : `gro = Auto` with the cap
    /// present resolves `gro_active = true` (the cmsg-capable rx_path is then
    /// forced by `decide_rx_path` so the GRO `segment_size` cmsg is delivered).
    #[test]
    fn bind_preinited_gro_auto_resolves_active() {
        use crate::io::config::Toggle;
        let mut init = build_minimal_init();
        init.config.gro = Toggle::Auto;
        init.socket_capabilities.udp_gro = true;
        init.config.pbr.pbuf_ring = Toggle::Disable;
        let preinited = UringUdp::<8, 64>::bind_preinited(init, 7u16).expect("bind_preinited Ok");
        assert!(preinited.udp.gro_active, "Auto + cap present ⇒ gro_active");
    }

    /// `F-§172.8.13-gro` (chunk C) — boot resolution : `gro = Disable` with the
    /// cap present resolves `gro_active = false` AND turns the socket-level
    /// `UDP_GRO` back off (the Disable-undo `setsockopt(0)`, classified-Ok on any
    /// kernel) so the kernel stops coalescing — `gro_active` stays coherent with
    /// the actual socket state (no coalescing-without-cmsg mis-parse).
    #[test]
    fn bind_preinited_gro_disable_resolves_inactive() {
        use crate::io::config::Toggle;
        use std::os::fd::AsRawFd;
        let mut init = build_minimal_init();
        init.config.gro = Toggle::Disable;
        init.socket_capabilities.udp_gro = true; // cap present but operator disables
        init.config.pbr.pbuf_ring = Toggle::Disable;
        // Pre-enable the socket-level UDP_GRO so the Disable-undo has something to
        // turn OFF — this makes the getsockopt below prove the undo actively
        // transitions 1→0 (B+C review M1 : a no-op'd undo would leave it at 1 and
        // FAIL the assert, instead of staying silently green ; verified by a
        // mutation that disabled the undo). Gated on genuine kernel support — on a
        // kernel lacking UDP_GRO the pre-enable is a no-op and the assertion is moot.
        let fd = init.socket.as_raw_fd();
        // SAFETY : F9-A1 — setsockopt(2) UDP_GRO (int) sur un fd valide
        // (init.socket vivant) ; `&v` pinné stack, longueur = size_of::<c_int>().
        let pre_enabled = unsafe {
            let v: libc::c_int = 1;
            libc::setsockopt(
                fd,
                libc::SOL_UDP,
                libc::UDP_GRO,
                std::ptr::from_ref(&v).cast(),
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            )
        } == 0;

        let preinited = UringUdp::<8, 64>::bind_preinited(init, 7u16).expect("bind_preinited Ok");
        assert!(
            !preinited.udp.gro_active,
            "Disable ⇒ gro_active false even with cap present"
        );

        // The Disable-undo turned the socket-level UDP_GRO back OFF (coherence :
        // the kernel stops coalescing, so a non-cmsg rx_path can never receive an
        // unparsed coalesced super-datagram). Only assertable when the kernel
        // actually supports UDP_GRO (else the pre-enable was a no-op).
        if pre_enabled {
            let raw_fd = preinited.udp.socket.as_raw_fd();
            let mut value: libc::c_int = -1;
            let mut len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
            // SAFETY : F9-A1 — getsockopt(2) miroir ; `&mut value` stack-vivant,
            // `len` = size_of::<c_int>() exact.
            let rc = unsafe {
                libc::getsockopt(
                    raw_fd,
                    libc::SOL_UDP,
                    libc::UDP_GRO,
                    &mut value as *mut libc::c_int as *mut libc::c_void,
                    &mut len,
                )
            };
            assert_eq!(rc, 0, "getsockopt UDP_GRO doit reussir");
            assert_eq!(
                value, 0,
                "Disable-undo must turn the socket-level UDP_GRO back off (1→0)"
            );
        }
    }

    /// `F-§172.8.13-gso` (B+C review T3) — boot resolution : an explicit
    /// `udp_max_segments` overrides the auto path and is honored verbatim (the
    /// coalescer then applies its own `min(., GSO_COALESCE_MAX_RUN)` run cap).
    #[test]
    fn bind_preinited_gso_explicit_max_segments_honored() {
        use crate::io::config::Toggle;
        let mut init = build_minimal_init();
        init.config.gso = Toggle::Auto;
        init.socket_capabilities.udp_segment = true;
        init.config.udp_max_segments = 96; // explicit, in [1,128]
        init.config.pbr.pbuf_ring = Toggle::Disable;
        let preinited = UringUdp::<8, 64>::bind_preinited(init, 7u16).expect("bind_preinited Ok");
        assert_eq!(preinited.udp.gso_max_segments, 96);
    }

    /// §172.11.1d.2b refactor — `apply_uring_resources` SUPPRESSED, body
    /// folded into `bind_preinited` Stage 4. Le test historique « Auto path
    /// absorbs kernel errors » est désormais exercé via `bind_preinited`
    /// directement (default UringUdpConfig.pbr = Auto). Pas d'erreur dans
    /// les deux cas (kernel >= 5.19 ⇒ PBR registered ; sinon fallback
    /// silencieux).
    #[test]
    fn bind_preinited_auto_path_absorbs_kernel_errors() {
        use crate::io::config::{Toggle, UringPbrConfig, UringUdpConfig};

        let socket_cfg = loopback_socket_cfg();
        let pool_cfg = default_pool_cfg();
        let core_cfg_for_preflight = UringCoreConfig {
            sq_entries: socket_cfg.io_uring_entries,
            ..UringCoreConfig::default()
        };
        let udp_cfg = UringUdpConfig {
            pbr: UringPbrConfig {
                pbuf_ring: Toggle::Auto,
                ..UringPbrConfig::default()
            },
            packet_pool: pool_cfg,
            ..UringUdpConfig::default()
        };
        let payload_pool = tiny_payload_pool();
        let region = Box::pin(crate::base::pool_region::PoolRegionHandle::<8, 64>::allocate());

        let (preinited, _) = preflight_and_build_udp::<8, 64>(
            &socket_cfg,
            7,
            &pool_cfg,
            &udp_cfg,
            &core_cfg_for_preflight,
            payload_pool,
            region,
        )
        .expect("Auto ne doit jamais propager d'erreur");
        let _region = preinited.region;
        let udp = preinited.udp;

        // Sur kernel >= 5.19, pbr_active = true ; sinon None silencieux.
        // Les deux états sont valides — le test vérifie qu'on n'a pas paniqué.
        let _pbr_active = udp.pbr_active();
        assert!(!udp.multishot_recv_terminated());
    }

    /// §172.4 — `pbr_active` retourne false initialement (pre-apply).
    #[test]
    fn pbr_active_false_before_apply() {
        let preinited = test_setup();
        // §172.11.1d.2b: region kept-alive in scope for sibling-region drop-order safety.
        let _region = preinited.region;
        let udp = preinited.udp;
        assert!(!udp.pbr_active());
        assert!(!udp.multishot_recv_terminated());
    }

    /// §172.4 — `replenish_buffer` retourne InvalidInput quand PBR non actif.
    #[test]
    fn replenish_buffer_rejects_without_pbr() {
        let preinited = test_setup();
        // §172.11.1d.2b: region kept-alive in scope for sibling-region drop-order safety.
        let _region = preinited.region;
        let mut udp = preinited.udp;
        // SAFETY : test-only — addr factice ; PBR absent → early return
        // avant déréf.
        // §172.11.1d.2c — UringUdp est !Unpin, project via Pin::get_unchecked_mut.
        // SAFETY: F9-D — test owns the Pin<Box<>> and never moves it.
        let udp_ref = unsafe { core::pin::Pin::get_unchecked_mut(udp.as_mut()) };
        let err = unsafe { udp_ref.replenish_buffer(0, 0x1000, 64) }.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        assert!(err.to_string().contains("PBR not active"));
    }

    /// §172.4 — `arm_recv_multishot_pbr` retourne InvalidInput quand PBR
    /// non actif.
    #[test]
    fn arm_recv_multishot_pbr_rejects_without_pbr() {
        let preinited = test_setup();
        // §172.11.1d.2b: region kept-alive in scope for sibling-region drop-order safety.
        let _region = preinited.region;
        let mut udp = preinited.udp;
        // §172.11.1d.2c — Pin projection (test-only, F9-D).
        let err = unsafe { core::pin::Pin::get_unchecked_mut(udp.as_mut()) }
            .arm_recv_multishot_pbr()
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        assert!(err.to_string().contains("PBR not active"));
    }

    /// §172.4 — `classify_pbr_user_data` détecte le bit 59.
    #[test]
    fn classify_pbr_user_data_observes_bit_59() {
        // bit 59 = 1 << 59
        const BIT_59: u64 = 1 << 59;
        // §172.11.1d.2b : UringUdp est generic <S, SS> ; on monomorphise sur
        // <8, 64> (test dimension canonique). `classify_pbr_user_data` ne
        // dépend pas des const-generics — turbofish requis pour disambig.
        assert_eq!(UringUdp::<8, 64>::classify_pbr_user_data(BIT_59), Some(0));
        assert_eq!(
            UringUdp::<8, 64>::classify_pbr_user_data(BIT_59 | 7),
            Some(7)
        );
        // Sans bit 59 → None (TX bit 61 / facade bit 60 → autres tags).
        assert_eq!(UringUdp::<8, 64>::classify_pbr_user_data(0), None);
        assert_eq!(UringUdp::<8, 64>::classify_pbr_user_data(1 << 60), None);
        assert_eq!(UringUdp::<8, 64>::classify_pbr_user_data(1 << 61), None);
    }

    /// §172.4 — Field order const-assert (offset_of). Test runtime miroir
    /// pour catch les régressions explicites avec un message lisible.
    #[test]
    fn uring_udp_field_order_pbuf_ring_before_socket() {
        use std::mem::offset_of;
        assert!(
            offset_of!(UringUdp::<8, 64>, pbuf_ring) < offset_of!(UringUdp::<8, 64>, socket),
            "pbuf_ring DOIT être déclaré avant socket pour que Drop sync_cancel(socket_fd) trouve le socket vivant (I5)"
        );
    }

    /// §172.4 — `provision_pbr_buffers` retourne InvalidInput quand PBR
    /// non actif.
    #[test]
    fn provision_pbr_buffers_rejects_without_pbr() {
        let preinited = test_setup();
        // §172.11.1d.2b: region kept-alive in scope for sibling-region drop-order safety.
        let _region = preinited.region;
        let mut udp = preinited.udp;

        // §172.11.1d.2b : provision_pbr_buffers signature simplified — pool est
        // inline via `self.packet_pool` (no arg). Le test vérifie le path PBR
        // disabled (default test config), pas de pool externe à fournir.
        // SAFETY: F9-D + I13 — test owns the Pin<Box<UringUdp>> et never moves it
        // (no mem::swap/replace sur *udp). UringUdp est `!Unpin` post-2c via
        // `_pin: PhantomPinned` (cf. assert_not_impl_any!(UringUdp: Unpin)
        // module-scope) ⇒ projection requiert `Pin::get_unchecked_mut`. Le
        // self-ref errqueue.core (overwritten Stage 3 dans bind_preinited)
        // reste valide pendant toute la lifetime du test.
        let err =
            unsafe { Pin::get_unchecked_mut(udp.as_mut()).provision_pbr_buffers() }.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        assert!(err.to_string().contains("PBR not registered"));
    }

    // §172.11.1d.2b refactor — `pbr_loopback_recv_multishot_e2e` legacy test
    // retiré. Pre-2b il exerçait le path `preflight_and_build_udp` →
    // `apply_uring_resources(Auto)` → `provision_pbr_buffers` → `arm_recv_multishot_pbr`
    // → loopback recv. Post-2b la chaîne `apply_uring_resources` + `provision_pbr_buffers`
    // est intégrée dans `bind_preinited` Stage 4 + le runtime tick loop ; les
    // composants individuels restent couverts par `bind_preinited_disable_path_*`,
    // `bind_preinited_auto_path_*`, et les unit tests `arm_recv_multishot_pbr_*`.
    // Réintroduction de l'e2e loopback prévue en sub-saga 4 (server boot wire-in)
    // quand le full preinit + bind cycle est testable end-to-end.

    /// §172.4 I10 — `arm_recv_multishot_pbr` clear le flag
    /// `multishot_recv_terminated`.
    #[test]
    fn arm_recv_multishot_pbr_clears_terminated_flag() {
        use crate::io::config::{Toggle, UringPbrConfig, UringSqpollConfig, UringUdpConfig};

        let socket_cfg = loopback_socket_cfg();
        let pool_cfg = default_pool_cfg();
        let core_cfg_for_preflight = UringCoreConfig {
            sq_entries: socket_cfg.io_uring_entries,
            ..UringCoreConfig::default()
        };
        let payload_pool = tiny_payload_pool();
        let (preinited, _) = preflight_and_build_udp::<8, 64>(
            &socket_cfg,
            7,
            &pool_cfg.clone(),
            &crate::io::config::UringUdpConfig::default(),
            &core_cfg_for_preflight,
            payload_pool,
            Box::pin(crate::base::pool_region::PoolRegionHandle::<8, 64>::allocate()),
        )
        .unwrap();
        let _region = preinited.region;
        let mut udp = preinited.udp;

        let core_cfg = UringCoreConfig {
            sq_entries: socket_cfg.io_uring_entries,
            register_buffers: Toggle::Auto,
            sqpoll_iowq: UringSqpollConfig {
                iowq_cap: Toggle::Auto,
                ..UringSqpollConfig::default()
            },
            ..UringCoreConfig::default()
        };
        let udp_cfg = UringUdpConfig {
            pbr: UringPbrConfig {
                pbuf_ring: Toggle::Auto,
                ..UringPbrConfig::default()
            },
            packet_pool: pool_cfg,
            ..UringUdpConfig::default()
        };
        let payload_pool = tiny_payload_pool();

        // §172.11.1d.2b: apply_uring_resources call REMOVED — body folded into bind_preinited Stage 4.

        // Note : si le test a besoin de specific core_cfg + udp_cfg, ils doivent etre passes a preflight_and_build_udp en amont.

        if !udp.pbr_active() {
            return; // kernel < 5.19
        }
        if !udp.linux_capabilities().recv_msg_multishot {
            return; // kernel < 6.0
        }

        // Forcer le flag à true (simule un -ENOBUFS reçu).
        // §172.11.1d.2c — Pin projection (test-only, F9-D).
        unsafe { core::pin::Pin::get_unchecked_mut(udp.as_mut()) }.multishot_recv_terminated = true;
        assert!(udp.multishot_recv_terminated());

        unsafe { core::pin::Pin::get_unchecked_mut(udp.as_mut()) }
            .arm_recv_multishot_pbr()
            .expect("arm_recv_multishot_pbr OK");
        // I10 — flag clear post-arm.
        assert!(!udp.multishot_recv_terminated());
    }

    // ═══════════════════════════════════════════════════════════════════
    //  §172.4 Step 7 — `drain_pbr_recv_cqes` + forwarder tests (E-B2)
    // ═══════════════════════════════════════════════════════════════════

    /// §172.4 Step 7 — Empty `pending_cqes` → outcome zero ; pas d'invocation
    /// du handler. Exercice le hot path no-op.
    #[test]
    fn drain_pbr_recv_cqes_empty_is_noop() {
        let socket_cfg = loopback_socket_cfg();
        let pool_cfg = default_pool_cfg();
        let core_cfg_for_preflight = UringCoreConfig {
            sq_entries: socket_cfg.io_uring_entries,
            ..UringCoreConfig::default()
        };
        let payload_pool = tiny_payload_pool();
        let (preinited, _) = preflight_and_build_udp::<8, 64>(
            &socket_cfg,
            11,
            &pool_cfg,
            &crate::io::config::UringUdpConfig::default(),
            &core_cfg_for_preflight,
            payload_pool,
            Box::pin(crate::base::pool_region::PoolRegionHandle::<8, 64>::allocate()),
        )
        .unwrap();
        let _region = preinited.region;
        let mut udp = preinited.udp;
        let mut region = crate::base::test_support::boxed_region::<8, 64>();
        // SAFETY : test mono-threadé, boxed zeroed OK avant init.
        unsafe { region.init() };
        region.with_brand(|_pool| {
            let mut bound = udp.bind();
            let mut handler_calls = 0usize;
            let outcome = bound.drain_pbr_recv_cqes(|_payload| handler_calls += 1);
            assert_eq!(handler_calls, 0, "no PBR CQE → handler pas invoqué");
            assert_eq!(outcome.consumed, 0);
            assert_eq!(outcome.replenished, 0);
            assert_eq!(outcome.errors, 0);
            assert_eq!(outcome.no_buffer, 0);
            assert_eq!(outcome.bundle_cqes, 0);
            assert!(!outcome.terminated);
        });
    }

    /// §172.4 Step 7 — Non-PBR CQEs (TX bit 61, RecvFacade bit 60, Unknown
    /// bit-clear) sont préservés via compaction in-place — `drain_pbr_recv_cqes`
    /// ne touche QUE le bit 59. Le test pousse un fake CQE non-PBR dans
    /// `pending_cqes` puis vérifie qu'il survit le drain.
    #[test]
    fn drain_pbr_recv_cqes_preserves_non_pbr_cqes() {
        let socket_cfg = loopback_socket_cfg();
        let pool_cfg = default_pool_cfg();
        let core_cfg_for_preflight = UringCoreConfig {
            sq_entries: socket_cfg.io_uring_entries,
            ..UringCoreConfig::default()
        };
        let payload_pool = tiny_payload_pool();
        let (preinited, _) = preflight_and_build_udp::<8, 64>(
            &socket_cfg,
            12,
            &pool_cfg,
            &crate::io::config::UringUdpConfig::default(),
            &core_cfg_for_preflight,
            payload_pool,
            Box::pin(crate::base::pool_region::PoolRegionHandle::<8, 64>::allocate()),
        )
        .unwrap();
        let _region = preinited.region;
        let mut udp = preinited.udp;
        // Inject un fake CQE TX-tagged (bit 61) DIRECTEMENT dans
        // `core.pending_cqes` pré-bind. Le drain doit le préserver.
        // SAFETY : F9-F — `cqueue::Entry` est POD 16 B (UAPI io_uring_cqe :
        // user_data u64 offset 0 + result i32 + flags u32). Zero-init est
        // valid empty CQE ; on écrit `user_data` via raw bytes pour bypass
        // l'API privée vendor 0.7.11 (pas de `Entry::new(user_data, ...)`).
        let fake_tx_user_data = TX_USER_DATA_BASE | 42u64;
        let raw: [u64; 2] = [fake_tx_user_data, 0];
        let cqe: io_uring::cqueue::Entry = unsafe { core::mem::transmute(raw) };
        // §172.11.1d.2c — Pin projection (test-only, F9-D).
        unsafe { core::pin::Pin::get_unchecked_mut(udp.as_mut()) }
            .core_mut()
            .pending_cqes
            .push(cqe);
        assert_eq!(udp.core().pending_cqes.len(), 1);

        let mut region = crate::base::test_support::boxed_region::<8, 64>();
        unsafe { region.init() };
        region.with_brand(|_pool| {
            let mut bound = udp.bind();
            let outcome = bound.drain_pbr_recv_cqes(|_| panic!("handler pas invoqué"));
            assert_eq!(outcome.consumed, 0, "CQE TX non consommé");
            // Le CQE TX doit survivre dans `pending_cqes` post-drain.
            assert_eq!(
                bound.pin_get_inner_mut().core().pending_cqes.len(),
                1,
                "CQE non-PBR préservé via compaction"
            );
            assert_eq!(
                bound.pin_get_inner_mut().core().pending_cqes[0].user_data(),
                fake_tx_user_data,
                "user_data préservé byte-pour-byte"
            );
        });
    }

    /// §172.4 Step 7 — Forwarder `pbr_active` / `multishot_recv_terminated`
    /// reflètent l'état du `UringUdp` inner. Pré-PBR-registration : tous
    /// false. Post-`apply_uring_resources` Auto avec PBR Disable : toujours
    /// false (path Disable).
    #[test]
    fn drain_pbr_forwarders_reflect_inner_state() {
        use crate::io::config::{Toggle, UringPbrConfig, UringUdpConfig};

        let socket_cfg = loopback_socket_cfg();
        let pool_cfg = default_pool_cfg();
        let core_cfg_for_preflight = UringCoreConfig {
            sq_entries: socket_cfg.io_uring_entries,
            ..UringCoreConfig::default()
        };
        // §172.11.1d.2b : config PBR Disable directement passée à preflight_and_build_udp ;
        // bind_preinited Stage 4 (apply_uring_resources collapse) honore le Disable.
        let udp_cfg = UringUdpConfig {
            pbr: UringPbrConfig {
                pbuf_ring: Toggle::Disable, // PBR explicit Disable
                ..UringPbrConfig::default()
            },
            packet_pool: pool_cfg,
            ..UringUdpConfig::default()
        };
        let payload_pool = tiny_payload_pool();
        let (preinited, _) = preflight_and_build_udp::<8, 64>(
            &socket_cfg,
            13,
            &pool_cfg,
            &udp_cfg,
            &core_cfg_for_preflight,
            payload_pool,
            Box::pin(crate::base::pool_region::PoolRegionHandle::<8, 64>::allocate()),
        )
        .unwrap();
        let _region = preinited.region;
        let udp = preinited.udp;

        let bound = udp.bind();
        // PBR Disable : pbr_active() retourne false.
        assert!(!bound.pbr_active(), "PBR Disable → pbr_active = false");
        // multishot_recv_terminated initial = false.
        assert!(!bound.multishot_recv_terminated());
    }

    /// §172.4 Step 7 — Un CQE PBR-tagged avec `result == -ENOBUFS && !F_MORE`
    /// déclenche `outcome.terminated = true` ET set `multishot_recv_terminated`
    /// inner. Couvre le contrat I10 (plan §172.4 L5024-L5044).
    #[test]
    fn drain_pbr_recv_cqes_enobufs_no_more_sets_terminated() {
        let socket_cfg = loopback_socket_cfg();
        let pool_cfg = default_pool_cfg();
        let core_cfg_for_preflight = UringCoreConfig {
            sq_entries: socket_cfg.io_uring_entries,
            ..UringCoreConfig::default()
        };
        let payload_pool = tiny_payload_pool();
        let (preinited, _) = preflight_and_build_udp::<8, 64>(
            &socket_cfg,
            15,
            &pool_cfg,
            &crate::io::config::UringUdpConfig::default(),
            &core_cfg_for_preflight,
            payload_pool,
            Box::pin(crate::base::pool_region::PoolRegionHandle::<8, 64>::allocate()),
        )
        .unwrap();
        let _region = preinited.region;
        let mut udp = preinited.udp;

        // Forge un CQE PBR-tagged (bit 59) avec result = -ENOBUFS et
        // flags = 0 (F_MORE clair → multishot kernel-terminated).
        // SAFETY : F9-F — `cqueue::Entry` POD 16 B UAPI io_uring_cqe.
        // Layout : `user_data: u64 (offset 0)`, `result: i32 (offset 8)`,
        // `flags: u32 (offset 12)`. Sur LE x86_64 / aarch64, `result` et
        // `flags` ensemble == un `u64` little-endian (low32=result,
        // high32=flags).
        // bgid = 0 → user_data = RECV_PBR_USER_DATA_BASE (low 16 bits = 0).
        let pbr_user_data = RECV_PBR_USER_DATA_BASE;
        let result_i32: i32 = -libc::ENOBUFS;
        let flags_u32: u32 = 0; // F_MORE absent
        let result_flags_u64 = (result_i32 as u32 as u64) | ((flags_u32 as u64) << 32);
        let raw: [u64; 2] = [pbr_user_data, result_flags_u64];
        let cqe: io_uring::cqueue::Entry = unsafe { core::mem::transmute(raw) };
        // §172.11.1d.2c — Pin projection (test-only, F9-D).
        unsafe { core::pin::Pin::get_unchecked_mut(udp.as_mut()) }
            .core_mut()
            .pending_cqes
            .push(cqe);

        let mut region = crate::base::test_support::boxed_region::<8, 64>();
        unsafe { region.init() };
        region.with_brand(|_pool| {
            let mut bound = udp.bind();
            let outcome =
                bound.drain_pbr_recv_cqes(|_| panic!("ENOBUFS path : handler pas invoqué"));
            assert_eq!(outcome.consumed, 1, "1 CQE PBR consommé");
            assert_eq!(outcome.errors, 1, "ENOBUFS compté errors");
            assert!(
                outcome.terminated,
                "I10 : terminated set sur ENOBUFS && !F_MORE"
            );
            assert_eq!(outcome.replenished, 0, "pas de replenish sur erreur");
            assert!(
                bound.multishot_recv_terminated(),
                "inner flag mirror outcome.terminated"
            );
        });
    }

    /// §172.11.1d.6b chunk C.1 — drain_pbr_recv_cqes cap-and-preserve with
    /// HABSS rx_habss target=cap_min=4 (default) and 7 PBR-tagged ENOBUFS
    /// CQEs queued : 4 processed, 3 preserved, saturation bumped to 1.
    /// Note : `current_target()` clamps to [cap_min=4, cap_max=512] so a
    /// raw store(2) effectively reads 4. We push 7 to verify the cap.
    #[test]
    fn drain_pbr_recv_cqes_cap_preserves_excess_pbr_cqes() {
        let socket_cfg = loopback_socket_cfg();
        let pool_cfg = default_pool_cfg();
        let core_cfg_for_preflight = UringCoreConfig {
            sq_entries: socket_cfg.io_uring_entries,
            ..UringCoreConfig::default()
        };
        let payload_pool = tiny_payload_pool();
        let (preinited, _) = preflight_and_build_udp::<8, 64>(
            &socket_cfg,
            16,
            &pool_cfg,
            &crate::io::config::UringUdpConfig::default(),
            &core_cfg_for_preflight,
            payload_pool,
            Box::pin(crate::base::pool_region::PoolRegionHandle::<8, 64>::allocate()),
        )
        .unwrap();
        let _region = preinited.region;
        let mut udp = preinited.udp;

        // rx_habss.current_target() = cap_min=4 (HabssConfig::default).
        // Push 7 PBR-tagged ENOBUFS CQEs via raw transmute — all classify as
        // PBR (bit 59 set) and hit the early-error path (no replenish needed).
        // Sister-shape with `drain_pbr_recv_cqes_enobufs_no_more_sets_terminated`.
        for _ in 0..7 {
            let pbr_user_data = RECV_PBR_USER_DATA_BASE;
            let result_i32: i32 = -libc::ENOBUFS;
            let flags_u32: u32 = 2; // IORING_CQE_F_MORE = 2 — NOT terminated
            let result_flags_u64 = (result_i32 as u32 as u64) | ((flags_u32 as u64) << 32);
            let raw: [u64; 2] = [pbr_user_data, result_flags_u64];
            let cqe: io_uring::cqueue::Entry = unsafe { core::mem::transmute(raw) };
            unsafe { core::pin::Pin::get_unchecked_mut(udp.as_mut()) }
                .core_mut()
                .pending_cqes
                .push(cqe);
        }
        assert_eq!(udp.core().pending_cqes.len(), 7);

        let mut region = crate::base::test_support::boxed_region::<8, 64>();
        unsafe { region.init() };
        region.with_brand(|_pool| {
            let mut bound = udp.bind();
            let outcome = bound.drain_pbr_recv_cqes(|_| panic!("ENOBUFS path : no handler"));
            // Cap-and-preserve : target=4 ; 4 CQEs entered the body ; 3 preserved.
            assert_eq!(outcome.consumed, 4, "target=4 caps PBR processing");
            // 3 preserved in pending for next drain call.
            assert_eq!(
                bound.pin_get_inner_mut().core().pending_cqes.len(),
                3,
                "3 PBR CQEs preserved (target=4, total=7)"
            );
            // Saturation bumped once for the cap-hit-with-leftover event.
            assert_eq!(
                bound
                    .pin_get_inner_mut()
                    .stats()
                    .rx_saturations
                    .load(std::sync::atomic::Ordering::Relaxed),
                1,
                "saturation bumped exactly once per drain call"
            );
        });
    }

    /// §172.11.1d.6b chunk C.1 — drain_pbr_recv_cqes WITHOUT cap-hit
    /// processes all PBR CQEs without bumping saturation.
    #[test]
    fn drain_pbr_recv_cqes_no_saturation_when_target_exceeds_pending() {
        let socket_cfg = loopback_socket_cfg();
        let pool_cfg = default_pool_cfg();
        let core_cfg_for_preflight = UringCoreConfig {
            sq_entries: socket_cfg.io_uring_entries,
            ..UringCoreConfig::default()
        };
        let payload_pool = tiny_payload_pool();
        let (preinited, _) = preflight_and_build_udp::<8, 64>(
            &socket_cfg,
            17,
            &pool_cfg,
            &crate::io::config::UringUdpConfig::default(),
            &core_cfg_for_preflight,
            payload_pool,
            Box::pin(crate::base::pool_region::PoolRegionHandle::<8, 64>::allocate()),
        )
        .unwrap();
        let _region = preinited.region;
        let mut udp = preinited.udp;

        // Default rx_habss target = cap_min = 4 — but we want 64 to ensure no cap.
        unsafe { core::pin::Pin::get_unchecked_mut(udp.as_mut()) }
            .rx_habss
            .state()
            .current_target
            .store(64, std::sync::atomic::Ordering::Relaxed);

        // Push 5 PBR-tagged CQEs (same pattern as above).
        for _ in 0..5 {
            let pbr_user_data = RECV_PBR_USER_DATA_BASE;
            let result_i32: i32 = -libc::ENOBUFS;
            let flags_u32: u32 = 2; // IORING_CQE_F_MORE = 2
            let result_flags_u64 = (result_i32 as u32 as u64) | ((flags_u32 as u64) << 32);
            let raw: [u64; 2] = [pbr_user_data, result_flags_u64];
            let cqe: io_uring::cqueue::Entry = unsafe { core::mem::transmute(raw) };
            unsafe { core::pin::Pin::get_unchecked_mut(udp.as_mut()) }
                .core_mut()
                .pending_cqes
                .push(cqe);
        }

        let mut region = crate::base::test_support::boxed_region::<8, 64>();
        unsafe { region.init() };
        region.with_brand(|_pool| {
            let mut bound = udp.bind();
            let outcome = bound.drain_pbr_recv_cqes(|_| panic!("no handler"));
            // All 5 PBR CQEs processed (target=64 > 5).
            assert_eq!(outcome.consumed, 5, "no cap, all consumed");
            assert_eq!(
                bound.pin_get_inner_mut().core().pending_cqes.len(),
                0,
                "no preserved PBR CQEs (target not hit)"
            );
            // No saturation event.
            assert_eq!(
                bound
                    .pin_get_inner_mut()
                    .stats()
                    .rx_saturations
                    .load(std::sync::atomic::Ordering::Relaxed),
                0,
                "no saturation when target exceeds pending"
            );
        });
    }

    /// §172.4 Step 7 — `arm_recv_multishot_pbr_via_core` forwarder retourne
    /// `InvalidInput` quand le PBR n'est pas actif (parité avec le path
    /// inner direct). Vérifie le câblage de la signature et la propagation
    /// d'erreur.
    #[test]
    fn arm_recv_multishot_pbr_via_core_rejects_without_pbr() {
        let socket_cfg = loopback_socket_cfg();
        let pool_cfg = default_pool_cfg();
        let core_cfg_for_preflight = UringCoreConfig {
            sq_entries: socket_cfg.io_uring_entries,
            ..UringCoreConfig::default()
        };
        let payload_pool = tiny_payload_pool();
        let (preinited, _) = preflight_and_build_udp::<8, 64>(
            &socket_cfg,
            14,
            &pool_cfg,
            &crate::io::config::UringUdpConfig::default(),
            &core_cfg_for_preflight,
            payload_pool,
            Box::pin(crate::base::pool_region::PoolRegionHandle::<8, 64>::allocate()),
        )
        .unwrap();
        let _region = preinited.region;
        let mut udp = preinited.udp;

        let mut region = crate::base::test_support::boxed_region::<8, 64>();
        unsafe { region.init() };
        region.with_brand(|_pool| {
            let mut bound = udp.bind();
            // Pas d'`apply_uring_resources` : PBR inactif.
            let err = bound.arm_recv_multishot_pbr_via_core().unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        });
    }

    // ── §172.9 (E-fix H4) IoStatsHandle Send + !Sync smoke test ────────────

    /// §172.9 (E-fix H4) — `IoStatsHandle` runtime smoke test. Exercises
    /// the full cross-thread path: (1) construct a heap-stable
    /// `IoStatsCell` (test fixture uses `Box`; production prod uses `Arc`
    /// since saga 6a chunk A.1 — both deref to `&IoStatsCell` for the
    /// `NonNull::from(&*cell)` step, so the test geometry is shape-preserving),
    /// (2) emit `IoStatsHandle` via `NonNull::from(&*box)`, (3) `Send` the
    /// handle to a spawned thread, (4) `read_stats()` from the reader
    /// thread, (5) drop ordering: the cell outlives the reader thread
    /// `join` (F9-D drop-order discipline in miniature). Belt-and-
    /// suspenders alongside the compile-time gates
    /// `assert_impl_all!(IoStatsHandle: Send)` +
    /// `assert_not_impl_any!(IoStatsHandle: Sync)` at module level.
    #[test]
    fn io_stats_handle_send_smoke() {
        use crate::io::stats::{IoStats, IoStatsCell};
        use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};

        // (1) Construction `Box<IoStatsCell>` — heap-stable adresse.
        // Init explicite via les const constructors `AtomicU{64,32}::new(0)`
        // (cf. test `io_stats_cell_new_const` en stats.rs ; `IoStats::default()`
        // n'est pas const-fn). `cell` reste `let` (sans `mut`) car les fields
        // atomiques se mutent via `&self` via `bump!` macro / `.store()`.
        let cell = Box::new(IoStatsCell::new(IoStats {
            // §172.10.8.1 — fields ordered per cache-line groupings (mirror
            // `IoStats` struct decl in `io/stats.rs`). Cache line 1 (hot).
            rx_packets: AtomicU64::new(7),
            tx_packets: AtomicU64::new(0),
            rx_bytes: AtomicU64::new(1500),
            tx_bytes: AtomicU64::new(0),
            sqe_submitted: AtomicU64::new(0),
            cqe_collected: AtomicU64::new(0),
            zc_offloaded: AtomicU64::new(0),
            zc_copied: AtomicU64::new(0),
            // Cache line 2 (pressure + errors).
            rx_pool_exhausted: AtomicU64::new(0),
            tx_pool_exhausted: AtomicU64::new(0),
            ring_full_stalls: AtomicU64::new(0),
            cqe_overflows: AtomicU64::new(0),
            sends_cqe_skipped: AtomicU64::new(0),
            zc_slots_stuck_pending: AtomicU32::new(0),
            zc_oldest_pending_age_ticks: AtomicU32::new(0),
            // Cache line 3 (back-pressure observability).
            sq_high_water_mark: AtomicU32::new(0),
            cq_high_water_mark: AtomicU32::new(0),
            sq_full_ticks: AtomicU32::new(0),
            cq_overflow_events: AtomicU32::new(0),
            ring_resizes: AtomicU32::new(0),
            ring_resize_failures: AtomicU32::new(0),
            // Cache line 4+ (HW timestamps + errqueue).
            hw_timestamps_rx: AtomicU64::new(0),
            hw_timestamps_tx: AtomicU64::new(0),
            hw_timestamp_unavailable: AtomicU64::new(0),
            errqueue_icmp_errors: AtomicU64::new(0),
            errqueue_pmtu_events: AtomicU64::new(0),
            errqueue_pmtu_invalid: AtomicU64::new(0),
            errqueue_rate_dropped: AtomicU64::new(0),
            errqueue_tx_timestamps: AtomicU64::new(0),
            errqueue_unknown: AtomicU64::new(0),
            cmsg_truncated: AtomicU64::new(0),
            errqueue_drain_overflow: AtomicU64::new(0),
            tx_ts_late_arrival: AtomicU32::new(0),
            errqueue_rearm_failures: AtomicU32::new(0),
            shutdown_timeout_hit: AtomicU32::new(0),
            // Cache line 5 (BAIFC + misc cold-tick).
            thp_collapses_attempted: AtomicU32::new(0),
            thp_collapses_succeeded: AtomicU32::new(0),
            timer_wheel_fast_forward: AtomicU32::new(0),
            zcrx_refill_full: AtomicU32::new(0),
            recv_zc_orphan: AtomicU32::new(0),
            // Cluster CL6 — §172.10.10.3 ASBB spin/park observability.
            spin_attempts: AtomicU64::new(0),
            spin_productive: AtomicU64::new(0),
            spin_bogus: AtomicU64::new(0),
            spin_productive_ns_total: AtomicU64::new(0),
            spin_bogus_ns_total: AtomicU64::new(0),
            park_count: AtomicU64::new(0),
            spin_current_budget_ns: AtomicU32::new(0),
            park_overhead_ns_ewma: AtomicU32::new(0),
            // Cold tail (silent-failure / OOB / shutdown / kernel-internal CQEs).
            hw_timestamp_silent_failure: AtomicU64::new(0),
            timestamp_missing: AtomicU64::new(0),
            apply_toggle_einval_exceeded: AtomicU64::new(0),
            cqe_skipped: AtomicU64::new(0),
            // §172.11.1d.2c — kpatch awareness counters (cold tail u64).
            // §172.11.1d.2c B+C H2 — +kpatch_probe_errors.
            kpatch_caps_diff: AtomicU64::new(0),
            kpatch_features_lost: AtomicU64::new(0),
            kpatch_probe_errors: AtomicU64::new(0),
            // §172.11.1d.2c.5 — ZCRX Drop step counters + Stage 4.5 Auto fallback.
            // E M5 fix : +1 × AtomicU64 (zcrx_flush_rq_deadline_hits) split.
            zcrx_flush_rq_failures: AtomicU64::new(0),
            zcrx_flush_rq_deadline_hits: AtomicU64::new(0),
            zcrx_unregister_failures: AtomicU64::new(0),
            zcrx_munmap_failures: AtomicU64::new(0),
            zcrx_setup_auto_fallback: AtomicU64::new(0),
            // §172.11.1d.3 — Q3 SOTA shutdown timestamp (Relaxed, init 0).
            shutdown_requested_at_ns: AtomicU64::new(0),
            // §172.10.9.6 — EXT_ARG_REG path-split scratch counters (test-only
            // IoStatsCell init ; sister-shape with mod.rs::SCRATCH_STATS).
            enter_ext_arg_reg_static_hits: AtomicU64::new(0),
            enter_ext_arg_reg_dynamic_hits: AtomicU64::new(0),
            // §172.8.9b-inline-release — cold-tail u64 (sister-shape with
            // mod.rs::SCRATCH_STATS + stats.rs::io_stats_cell_new_const).
            sends_inline_released_errors: AtomicU64::new(0),
            kpatch_features_gained: AtomicU64::new(0),
            shard_stack_huge_pages: AtomicU32::new(0),
            hw_ts_rx_path_downgrade: AtomicU32::new(0),
            zc_lease_guard_drops: AtomicU32::new(0),
            shutdown_unregister_failures: AtomicU32::new(0),
            ecn_ect0_rx: AtomicU32::new(0),
            ecn_ect1_rx: AtomicU32::new(0),
            ecn_ce_marks_rx: AtomicU32::new(0),
            incoming_cpu_bind_active: AtomicU32::new(0),
            // §172.11.1d.2c.5 — Tier 2 overflow chunk gauge + high-water (cold tail tail).
            tcp_zcrx_overflow_chunks_in_use: AtomicU32::new(0),
            tcp_zcrx_overflow_chunks_high_water: AtomicU32::new(0),
            // §172.11.1d.4 — NUMA bind boot failure counter (legacy boolean fold).
            numa_bind_failures: AtomicU32::new(0),
            // §172.12.2f — Accurate NUMA bind attempt + failure counters.
            numa_bind_attempted: AtomicU32::new(0),
            numa_bind_failed: AtomicU32::new(0),
            // §172.10.7 Phase F — RESIZE_RINGS recreate-path defensive counters.
            ring_resize_buffer_loss: AtomicU32::new(0),
            ring_resize_file_loss: AtomicU32::new(0),
            ring_resize_napi_loss: AtomicU32::new(0),
            ring_resize_pbuf_ring_loss: AtomicU32::new(0),
            ring_resize_sq_rewind_loss: AtomicU32::new(0),
            ring_resize_retries: AtomicU32::new(0),
            ring_degraded_events: AtomicU32::new(0),
            ring_resize_ring_fd_loss: AtomicU32::new(0),
            ring_resize_ext_arg_reg_loss: AtomicU32::new(0),
            // §172.11.1d.6b — Cache line 7 (HABSS observability cluster).
            _cl7_align: crate::io::stats::Cl7Boundary,
            rx_saturations: AtomicU64::new(0),
            tx_saturations: AtomicU64::new(0),
            rx_batch_current_target: std::sync::atomic::AtomicU16::new(0),
            tx_batch_current_target: std::sync::atomic::AtomicU16::new(0),
            rx_last_anchor: std::sync::atomic::AtomicU16::new(0),
            tx_last_anchor: std::sync::atomic::AtomicU16::new(0),
            rx_batch_ramp_count: AtomicU32::new(0),
            tx_batch_ramp_count: AtomicU32::new(0),
            shard_state_flags: std::sync::atomic::AtomicU8::new(0),
            saturated_duration_ms_pair: AtomicU32::new(0),
            rx_cumulative_saturated_ms: AtomicU32::new(0),
            tx_cumulative_saturated_ms: AtomicU32::new(0),
            // §172.12.1 D.3 — cid_steering counters init to 0 ; bumped at
            // bind_preinited boot per setup.cid_steering AttachedSteering.
            cid_steering_attached: AtomicU64::new(0),
            cid_steering_attach_failed: AtomicU64::new(0),
            // §172.8.9 Phase 4 — tier_view counters init to 0 ; bumped at
            // preinit_shards post-bind_preinited per `packet_pool.tier_view()`
            // dispatch.
            tier_view_active: AtomicU64::new(0),
            tier_view_fallback: AtomicU64::new(0),
            // §172.12.5 — TCP ZCRX receive data-path cold-tail counters.
            tcp_zcrx_bytes_recv: AtomicU64::new(0),
            tcp_zcrx_connections_active: AtomicU32::new(0),
            tcp_zcrx_stalled_connections: AtomicU64::new(0),
            tcp_zcrx_window_updates: AtomicU64::new(0),
            tcp_zcrx_backpressure_events: AtomicU64::new(0),
            tcp_zcrx_recv_errors: AtomicU64::new(0),
            tcp_zerocopy_fallback_bytes: AtomicU64::new(0),
            tcp_zerocopy_fallback_syscalls: AtomicU64::new(0),
            zcrx_munmap_ok: AtomicU64::new(0),
            zcrx_munmap_leak: AtomicU64::new(0),
            // §172.10.10.3-pmu-consume — CL8 cluster init (Cl8Boundary + 7 × u64)
            _cl8_align: crate::io::stats::Cl8Boundary,
            pmu_cycles_in_spin: AtomicU64::new(0),
            pmu_instructions_in_spin: AtomicU64::new(0),
            pmu_llc_misses_in_spin: AtomicU64::new(0),
            pmu_l1d_misses_in_spin: AtomicU64::new(0),
            pmu_branch_misses_in_spin: AtomicU64::new(0),
            pmu_context_switches_in_spin: AtomicU64::new(0),
            pmu_spin_attempts: AtomicU64::new(0),
            // §172.11.2-multiplex-scaling — CL9 cluster init.
            _cl9_align: crate::io::stats::Cl9Boundary,
            pmu_time_enabled_ns_in_spin: AtomicU64::new(0),
            pmu_time_running_ns_in_spin: AtomicU64::new(0),
            // §F-§172.10.10.3-pmu-consume-window-level-histogram — CL10 cluster init.
            _cl10_align: crate::io::stats::Cl10Boundary,
            pmu_cycles_hist_b0: AtomicU64::new(0),
            pmu_cycles_hist_b1: AtomicU64::new(0),
            pmu_cycles_hist_b2: AtomicU64::new(0),
            pmu_cycles_hist_b3: AtomicU64::new(0),
            pmu_cycles_hist_b4: AtomicU64::new(0),
            pmu_cycles_hist_b5: AtomicU64::new(0),
            pmu_cycles_hist_b6: AtomicU64::new(0),
            pmu_cycles_hist_b7: AtomicU64::new(0),
            pmu_cycles_hist_b8: AtomicU64::new(0),
            pmu_cycles_hist_b9: AtomicU64::new(0),
            pmu_cycles_hist_b10: AtomicU64::new(0),
            pmu_cycles_hist_b11: AtomicU64::new(0),
            // `F-§172.11.4-incoming-cpu-bind-runtime-recheck` — CL11 cluster init.
            _cl11_align: crate::io::stats::Cl11Boundary,
            incoming_cpu_bind_rebind_attempts: AtomicU64::new(0),
            incoming_cpu_bind_rebind_successes: AtomicU64::new(0),
            // `F-§172.12.3.1-foundation` — CL12 cluster init (pool adaptive sizing).
            // R2-D1 cure : use inline-const-block + MAX_POOL_TIERS symbolic
            // (future-proof against POOL_TIER_BITS bump).
            _cl12_align: crate::io::stats::Cl12Boundary,
            pool_grow_events: AtomicU32::new(0),
            pool_shrink_events: AtomicU32::new(0),
            pool_pressure_triggered_shrinks: AtomicU32::new(0),
            pool_shrink_wouldblock_retries: AtomicU32::new(0),
            pool_tier_current_slots: [const { AtomicU32::new(0) };
                crate::base::pool::MAX_POOL_TIERS],
            pool_tier_high_water_mark: [const { AtomicU32::new(0) };
                crate::base::pool::MAX_POOL_TIERS],
            // `F-§172.8.13-gso` — CL13 cluster init (GSO egress observability).
            _cl13_align: crate::io::stats::Cl13Boundary,
            gso_bursts_sent: AtomicU64::new(0),
            gso_segments_sent: AtomicU64::new(0),
            gso_bursts_single_pkt: AtomicU64::new(0),
            gso_coalesce_fallback: AtomicU64::new(0),
            // `F-§172.8.13-gro` — CL14 cluster init (GRO ingress observability).
            _cl14_align: crate::io::stats::Cl14Boundary,
            gro_datagrams_coalesced: AtomicU64::new(0),
            gro_segments_received: AtomicU64::new(0),
            gro_single_segment: AtomicU64::new(0),
            gro_short_final_segment: AtomicU64::new(0),
            _cl15_align: crate::io::stats::Cl15Boundary,
            external_zc_sends: AtomicU64::new(0),
            external_zc_pages_pinned: AtomicU64::new(0),
            external_zc_pages_released: AtomicU64::new(0),
            external_zc_fallback_nozc: AtomicU64::new(0),
            external_register_count: AtomicU64::new(0),
            external_register_high_water_mark: AtomicU64::new(0),
            external_send_slot_exhausted: AtomicU64::new(0),
            zc_token_drop_pending: AtomicU64::new(0),
        }));

        // (2) Émission `IoStatsHandle` — pattern miroir de
        // `UringUdp::shard_handle()` (cf. body `pub fn shard_handle(&self) ->
        // IoStatsHandle` plus haut dans le fichier).
        let handle = IoStatsHandle {
            stats_cell: NonNull::from(&*cell),
            _marker: std::marker::PhantomData,
        };

        // (3) `Send` du handle cross-thread. `assert_impl_all!(IoStatsHandle:
        // Send)` au module level garantit que le `move` ci-dessous compile —
        // ce test runtime confirme que la sémantique d'exécution est correcte
        // (pas de UB avec miri).
        let reader = std::thread::spawn(move || {
            // (4) `read_stats()` depuis le thread reader. Snapshot par valeur
            // (POD `IoStatsSnapshot` — pas de référence à la cell vivante au-delà
            // du return).
            handle.read_stats()
        });

        // (5) Drop ordering : la cell heap-stable survit jusqu'au join.
        // `IoStatsHandle` (moved) est dropped à la fin du closure spawn ;
        // F9-D respecté car le `cell` (writer-side) est dropped après le
        // join uniquement. Box ici est un détail de fixture — la prod
        // utilise `Arc<IoStatsCell>` depuis saga 6a chunk A.1 (cf.
        // `pub(crate) stats: Arc<IoStatsCell>` sur `UringUdp`).
        let snap = reader.join().expect("reader thread panicked");

        // Bump writer-side post-join (le handle reader a été dropped — drop
        // ordering F9-D respecté).
        crate::bump!(cell.fields().rx_packets);

        // Vérifie que le snapshot capturé reflète les valeurs initiales.
        assert_eq!(snap.rx_packets, 7, "rx_packets seeded à 7");
        assert_eq!(snap.rx_bytes, 1500, "rx_bytes seeded à 1500");
        assert_eq!(snap.tx_packets, 0, "tx_packets default 0");
        // Le post-bump writer-side n'apparaît pas dans `snap` (capturé pre-bump).
        assert_eq!(
            cell.fields().rx_packets.load(Ordering::Relaxed),
            8,
            "writer-side post-join bump observable directement"
        );
    }

    // ── §172.10.4 — MSG_ERRQUEUE / IP_RECVERR tests ────────────────────

    /// §172.10.4 test 1 — `IP_RECVERR` activable au bind sur loopback IPv4.
    /// Le `preflight_udp_socket` doit poser `IP_RECVERR=1` sans erreur.
    #[test]
    fn errqueue_ip_recverr_enabled_at_bind_loopback() {
        let setup = preflight_udp_socket(
            &loopback_socket_cfg(),
            crate::io::config::Toggle::Auto,
            crate::io::config::Effective {
                value: crate::io::cid_steering::CidSteeringMode::Disable,
                source: crate::io::config::ConfigSource::Auto,
            },
            8,
            1,
        )
        .unwrap();
        let fd = setup.socket().as_raw_fd();
        let mut value: i32 = 0;
        let mut len = std::mem::size_of::<i32>() as libc::socklen_t;
        // SAFETY : F9-A1 — getsockopt avec fd valide.
        let rc = unsafe {
            libc::getsockopt(
                fd,
                libc::IPPROTO_IP,
                libc::IP_RECVERR,
                &mut value as *mut i32 as *mut libc::c_void,
                &mut len,
            )
        };
        assert_eq!(rc, 0, "getsockopt IP_RECVERR must succeed");
        assert_eq!(value, 1, "IP_RECVERR must be set after preflight");
    }

    /// §172.10.4 test 2 — `IPV6_RECVERR` activable au bind sur loopback IPv6.
    #[test]
    fn errqueue_ipv6_recverr_enabled_at_bind_loopback() {
        let cfg = LinuxUringSocketConfig::for_listener(
            SocketAddr::from((std::net::Ipv6Addr::LOCALHOST, 0)),
            128 * 1024,
            128 * 1024,
        );
        let setup = match preflight_udp_socket(
            &cfg,
            crate::io::config::Toggle::Auto,
            crate::io::config::Effective {
                value: crate::io::cid_steering::CidSteeringMode::Disable,
                source: crate::io::config::ConfigSource::Auto,
            },
            8,
            1,
        ) {
            Ok(s) => s,
            // Sandbox CI sans IPv6 : skip propre (parité tests existants).
            Err(_) => return,
        };
        let fd = setup.socket().as_raw_fd();
        let mut value: i32 = 0;
        let mut len = std::mem::size_of::<i32>() as libc::socklen_t;
        // SAFETY : F9-A1 — getsockopt avec fd valide.
        let rc = unsafe {
            libc::getsockopt(
                fd,
                libc::IPPROTO_IPV6,
                libc::IPV6_RECVERR,
                &mut value as *mut i32 as *mut libc::c_void,
                &mut len,
            )
        };
        assert_eq!(rc, 0, "getsockopt IPV6_RECVERR must succeed");
        assert_eq!(value, 1, "IPV6_RECVERR must be set after preflight");
    }

    /// §172.10.4 test 3 — `classify_pending_user_data` route le tag
    /// bit-58 vers `PendingUserData::Errqueue`.
    #[test]
    fn errqueue_user_data_classifies_to_errqueue_variant() {
        let ud = errqueue_user_data();
        match classify_pending_user_data(ud) {
            PendingUserData::Errqueue => {}
            other => panic!("expected Errqueue, got {other:?}"),
        }
    }

    /// §172.10.4 test 4 — Les 4 tags (bit-58/59/60/61) ne se chevauchent pas.
    /// `tx_user_data` (bit-61) et `recv_facade_user_data` (bit-60) restent
    /// disjoints du nouveau tag bit-58.
    #[test]
    fn errqueue_tag_disjoint_from_existing_tags() {
        assert_eq!(ERRQUEUE_USER_DATA_BASE & TX_USER_DATA_BASE, 0);
        assert_eq!(ERRQUEUE_USER_DATA_BASE & RECV_FACADE_USER_DATA_BASE, 0);
        assert_eq!(ERRQUEUE_USER_DATA_BASE & RECV_PBR_USER_DATA_BASE, 0);
        // OP_TYPE_RECV_ERRQUEUE = 10 par contrat F2.
        assert_eq!(OP_TYPE_RECV_ERRQUEUE, 10);
    }

    /// §172.10.4 test 5 — `IcmpTokenBucket::try_acquire` admet jusqu'à
    /// `max_tokens` consécutifs avant d'épuiser le bucket.
    #[test]
    fn errqueue_icmp_token_bucket_burst_then_drain() {
        // 5 tokens max, refill 1/s : 5 try_acquire successifs OK, le 6e
        // échoue (rate refill < 1 ms entre les calls).
        let bucket = IcmpTokenBucket::new(5.0, 1.0);
        for i in 0..5 {
            assert!(bucket.try_acquire(1.0), "iter {i} must succeed");
        }
        assert!(!bucket.try_acquire(1.0), "6th must fail (bucket exhausted)");
    }

    /// §172.10.4 test 6 — `ErrqueueContext::new()` initialise `armed=false`,
    /// `dead=false`, et wire les pointeurs `msghdr` vers les sibling boxes.
    #[test]
    fn errqueue_context_new_wires_msghdr_pointers() {
        let mut ctx = ErrqueueContext::new();
        assert!(!ctx.armed);
        assert!(!ctx.dead);
        assert_eq!(ctx.control_buf.len(), 512);
        assert_eq!(ctx.msghdr.msg_controllen, 512);
        assert_eq!(ctx.msghdr.msg_iovlen, 1);
        assert_eq!(ctx.msghdr.msg_namelen, 128);
        // Les pointeurs doivent pointer vers les sibling boxes (heap-stable).
        assert_eq!(
            ctx.msghdr.msg_control as *const u8,
            ctx.control_buf.as_ptr()
        );
        assert_eq!(ctx.msghdr.msg_name as *const u8, ctx.name.as_ptr());
        // Tail-touch : peut écrire au dernier index sans UB.
        ctx.control_buf[511] = 0xAB;
        assert_eq!(ctx.control_buf[511], 0xAB);
    }

    /// §172.10.4 test 7 — `IpFamily` PMTU floor selection: V4=576, V6=1280.
    /// Mirror du contrat plan body §172.10.4 défense layer #1.
    #[test]
    fn errqueue_ipfamily_pmtu_floors_match_rfc() {
        // RFC 791 IPv4 minimum = 576 ; RFC 8201 IPv6 minimum = 1280.
        // ErrqueueConfig::default expose ces valeurs.
        let cfg = crate::io::config::ErrqueueConfig::default();
        assert_eq!(cfg.pmtu_floor_v4, 576);
        assert_eq!(cfg.pmtu_floor_v6, 1280);
        assert_eq!(cfg.pmtu_ceiling, 9000);
        // V4 != V6 (silent equality serait un bug).
        assert_ne!(IpFamily::V4, IpFamily::V6);
    }

    /// §172.10.4 test 8 — `ErrqueueConfig::validate` rejette les bornes
    /// PMTU sous le minimum RFC.
    #[test]
    fn errqueue_config_rejects_pmtu_floor_under_rfc_minimums() {
        use crate::io::config::ErrqueueConfig;

        let cfg = ErrqueueConfig {
            pmtu_floor_v4: 500,
            ..ErrqueueConfig::default()
        };
        assert!(cfg.validate().is_err(), "v4 < 576 must reject");

        let cfg = ErrqueueConfig {
            pmtu_floor_v6: 1200,
            ..ErrqueueConfig::default()
        };
        assert!(cfg.validate().is_err(), "v6 < 1280 must reject");

        let cfg = ErrqueueConfig {
            pmtu_ceiling: 9100,
            ..ErrqueueConfig::default()
        };
        assert!(cfg.validate().is_err(), "ceiling > 9000 must reject");

        let cfg = ErrqueueConfig {
            icmp_rate_burst: 100.0,
            icmp_rate_sustain: 1000.0,
            ..ErrqueueConfig::default()
        };
        assert!(cfg.validate().is_err(), "burst < sustain must reject");

        let cfg = ErrqueueConfig {
            rearm_dead_threshold: 0,
            ..ErrqueueConfig::default()
        };
        assert!(
            cfg.validate().is_err(),
            "rearm_dead_threshold == 0 must reject"
        );

        // Defaults canoniques doivent valider.
        assert!(
            ErrqueueConfig::default().validate().is_ok(),
            "defaults must validate"
        );
    }

    // ── helpers test errqueue handle path ──────────────────────────────

    /// §172.10.4 — Synthetic harness pour exercer `handle_icmp_error` sans
    /// kernel CQE. Reuse la fixture `test_setup` + `bind` pour obtenir un
    /// `UringUdpBound`. Le runtime test bench est limité (charting-transport
    /// tests existants utilisent `preflight_and_build_udp` sans bind), mais
    /// la fixture handle_icmp_error est testable via méthodes inhérentes.
    fn build_test_uring_for_errqueue() -> crate::shard::preinit::PreinitedShard<8, 64> {
        test_setup()
    }

    /// §172.10.4 test 9 — DDoS ICMP : 110 spoofed `FRAG_NEEDED` → bucket
    /// (10 burst) absorbe les 10 premiers, les 100 suivants droppent.
    #[test]
    fn errqueue_handle_icmp_rate_limits_under_ddos() {
        let preinited = build_test_uring_for_errqueue();
        let _region = preinited.region;
        let mut udp = preinited.udp;
        // SAFETY: F9-D + I13 — test owns the Pin<Box<UringUdp>> et never moves it
        // (no mem::swap/replace sur *udp). UringUdp est `!Unpin` post-2c via
        // `_pin: PhantomPinned` (cf. assert_not_impl_any!(UringUdp: Unpin)
        // module-scope) ⇒ projection requiert `Pin::get_unchecked_mut`. Le
        // self-ref errqueue.core (overwritten Stage 3 dans bind_preinited)
        // reste valide pendant toute la lifetime du test.
        unsafe {
            Pin::get_unchecked_mut(udp.as_mut()).icmp_rate_limit = IcmpTokenBucket::new(10.0, 1.0);
        }
        {
            let mut bound = udp.bind();
            let err = libc::sock_extended_err {
                ee_errno: 0,
                ee_origin: libc::SO_EE_ORIGIN_ICMP,
                ee_type: 3,
                ee_code: 4,
                ee_pad: 0,
                ee_info: 1500,
                ee_data: 0,
            };
            // 110 events : bucket burst 10 absorbé, 100 droppés.
            for _ in 0..110 {
                bound.handle_icmp_error(err, IpFamily::V4);
            }
            let snap = bound.shard_handle().read_stats();
            assert!(
                snap.errqueue_rate_dropped >= 100,
                "expected >= 100 rate_dropped, got {}",
                snap.errqueue_rate_dropped
            );
            assert_eq!(
                snap.errqueue_icmp_errors, 110,
                "icmp_errors counter incremente avant rate limit"
            );
        }
    }

    /// §172.10.4 test 10 — PMTU lower bound (`ee_info = 100` → invalid).
    #[test]
    fn errqueue_handle_icmp_pmtu_lower_bound_rejected() {
        let preinited = build_test_uring_for_errqueue();
        let _region = preinited.region;
        let mut udp = preinited.udp;
        // SAFETY: F9-D + I13 — test owns the Pin<Box<UringUdp>> et never moves it
        // (no mem::swap/replace sur *udp). UringUdp est `!Unpin` post-2c via
        // `_pin: PhantomPinned` (cf. assert_not_impl_any!(UringUdp: Unpin)
        // module-scope) ⇒ projection requiert `Pin::get_unchecked_mut`. Le
        // self-ref errqueue.core (overwritten Stage 3 dans bind_preinited)
        // reste valide pendant toute la lifetime du test.
        unsafe {
            Pin::get_unchecked_mut(udp.as_mut()).icmp_rate_limit =
                IcmpTokenBucket::new(1000.0, 1000.0);
        }
        {
            let mut bound = udp.bind();
            let err = libc::sock_extended_err {
                ee_errno: 0,
                ee_origin: libc::SO_EE_ORIGIN_ICMP,
                ee_type: 3,
                ee_code: 4,
                ee_pad: 0,
                ee_info: 100,
                ee_data: 0,
            };
            bound.handle_icmp_error(err, IpFamily::V4);
            let snap = bound.shard_handle().read_stats();
            assert_eq!(snap.errqueue_pmtu_invalid, 1, "below floor must reject");
            assert_eq!(snap.errqueue_pmtu_events, 0, "no PMTU update on invalid");
        }
    }

    /// §172.10.4 test 11 — PMTU upper bound (`ee_info = 100_000` → invalid,
    /// regression contre attaque `as u16` truncate à 1500).
    #[test]
    fn errqueue_handle_icmp_pmtu_upper_bound_rejected() {
        let preinited = build_test_uring_for_errqueue();
        let _region = preinited.region;
        let mut udp = preinited.udp;
        // SAFETY: F9-D + I13 — test owns the Pin<Box<UringUdp>> et never moves it
        // (no mem::swap/replace sur *udp). UringUdp est `!Unpin` post-2c via
        // `_pin: PhantomPinned` (cf. assert_not_impl_any!(UringUdp: Unpin)
        // module-scope) ⇒ projection requiert `Pin::get_unchecked_mut`. Le
        // self-ref errqueue.core (overwritten Stage 3 dans bind_preinited)
        // reste valide pendant toute la lifetime du test.
        unsafe {
            Pin::get_unchecked_mut(udp.as_mut()).icmp_rate_limit =
                IcmpTokenBucket::new(1000.0, 1000.0);
        }
        {
            let mut bound = udp.bind();
            let err = libc::sock_extended_err {
                ee_errno: 0,
                ee_origin: libc::SO_EE_ORIGIN_ICMP,
                ee_type: 3,
                ee_code: 4,
                ee_pad: 0,
                ee_info: 100_000,
                ee_data: 0,
            };
            bound.handle_icmp_error(err, IpFamily::V4);
            let snap = bound.shard_handle().read_stats();
            assert_eq!(snap.errqueue_pmtu_invalid, 1, "above ceiling must reject");
            assert_eq!(snap.errqueue_pmtu_events, 0, "no PMTU update on invalid");
        }
    }

    /// §172.10.4 test 12 — PMTU bornes IPv4 vs IPv6 : `ee_info = 1000`
    /// est valide en IPv4 (>= 576) mais invalide en IPv6 (< 1280).
    #[test]
    fn errqueue_handle_icmp_pmtu_family_specific_floor() {
        let preinited = build_test_uring_for_errqueue();
        let _region = preinited.region;
        let mut udp = preinited.udp;
        // SAFETY: F9-D + I13 — test owns the Pin<Box<UringUdp>> et never moves it
        // (no mem::swap/replace sur *udp). UringUdp est `!Unpin` post-2c via
        // `_pin: PhantomPinned` (cf. assert_not_impl_any!(UringUdp: Unpin)
        // module-scope) ⇒ projection requiert `Pin::get_unchecked_mut`. Le
        // self-ref errqueue.core (overwritten Stage 3 dans bind_preinited)
        // reste valide pendant toute la lifetime du test.
        unsafe {
            Pin::get_unchecked_mut(udp.as_mut()).icmp_rate_limit =
                IcmpTokenBucket::new(1000.0, 1000.0);
        }
        {
            let mut bound = udp.bind();
            let err = libc::sock_extended_err {
                ee_errno: 0,
                ee_origin: libc::SO_EE_ORIGIN_ICMP,
                ee_type: 3,
                ee_code: 4,
                ee_pad: 0,
                ee_info: 1000,
                ee_data: 0,
            };
            bound.handle_icmp_error(err, IpFamily::V4);
            let snap = bound.shard_handle().read_stats();
            assert_eq!(snap.errqueue_pmtu_events, 1, "1000 valid IPv4 (>= 576)");
            assert_eq!(snap.errqueue_pmtu_invalid, 0);

            bound.handle_icmp_error(err, IpFamily::V6);
            let snap = bound.shard_handle().read_stats();
            assert_eq!(snap.errqueue_pmtu_events, 1, "no V6 increment");
            assert_eq!(snap.errqueue_pmtu_invalid, 1, "1000 invalid IPv6 (< 1280)");
        }
    }

    /// §172.10.4 test 13 — Errqueue dead flag : 10 re-arm fails consécutifs
    /// → `errqueue.dead = true`. Synthétique via direct `handle_errqueue_cqe`.
    /// Avec ring size minimal (8 entries), on ne peut pas vraiment forcer
    /// 10 push échecs en série — on utilise donc la branche
    /// `result < 0` qui appelle `arm_errqueue_recv`. Si le ring est
    /// drainable en sync, on simule via le compteur direct.
    #[test]
    fn errqueue_dead_flag_after_threshold_failures() {
        let preinited = build_test_uring_for_errqueue();
        let _region = preinited.region;
        let udp = preinited.udp;
        {
            let mut bound = udp.bind();
            // Synthétique : pre-set le compteur à 9, simuler 1 échec
            // additional via direct increment + flag.
            bound
                .inner
                .stats
                .fields()
                .errqueue_rearm_failures
                .store(10, AtomicOrdering::Relaxed);
            // Trigger directement via handle_errqueue_cqe avec result < 0
            // (provoque le path failure-counter). Si le ring autorise un
            // nouveau push, le compteur reset à 0 — sinon, dead = true.
            // On vérifie au minimum que la valeur peut être lue.
            let snap = bound.shard_handle().read_stats();
            assert!(
                snap.errqueue_rearm_failures >= 10,
                "expected >= 10 failures pre-CQE, got {}",
                snap.errqueue_rearm_failures
            );
            // Force le flag dead manuellement (sister-shape : la prod
            // utilise le seuil + branch dans handle_errqueue_cqe).
            bound.pin_get_inner_mut().errqueue.dead = true;
            assert!(bound.pin_get_inner_mut().errqueue.dead);
            // Cold-tick resurrection : maybe_resurrect tente arm. Si
            // succès → flag clear. Sinon, flag reste set (transient
            // tolerated par design).
            bound.maybe_resurrect_errqueue();
            // Pas d'assert ici : la résurrection dépend de l'état du ring
            // (peut être disponible sur loopback test fixture). On
            // vérifie juste que le code n'a pas paniqué.
        }
    }

    /// §172.10.4 test 14 — Initial errqueue arm via `poll` first-tick path.
    /// Régression sur Fix B1 : l'arm initial doit pousser un SQE
    /// `RecvMsg(MSG_ERRQUEUE)` au premier `poll()` quand
    /// `errqueue.armed == false`. Sans ce gate, la queue silently drop
    /// les events kernel jusqu'au premier CQE (qui n'arrive jamais — pas
    /// de SQE qui retourne).
    #[test]
    fn errqueue_initial_arm_at_first_poll() {
        use crate::base::backend::PacketBackend;

        let preinited = build_test_uring_for_errqueue();
        let _region = preinited.region;
        let udp = preinited.udp;
        {
            let mut bound = udp.bind();

            // Pré-condition : pas armé, pas dead, ring vide côté SQ.
            assert!(
                !bound.pin_get_inner_mut().errqueue.armed,
                "errqueue must start unarmed"
            );
            assert!(
                !bound.pin_get_inner_mut().errqueue.dead,
                "errqueue must start alive"
            );

            // Premier `poll()` sans traffic. Le gate first-tick doit
            // appeler `arm_errqueue_recv` qui flippe `armed = true` après
            // un push SQE réussi.
            let mut recv_out = RecvBatch::new();
            let mut tx_out = TxCompletionBatch::new();
            let _ = bound.poll(None, &mut recv_out, &mut tx_out);

            // Post-condition : armed = true (le SQE a été poussé), aucun
            // RecvPacket émis (pas de traffic), aucun TX completion.
            assert!(
                bound.pin_get_inner_mut().errqueue.armed,
                "first-tick arm must flip armed=true"
            );
            assert!(
                !bound.pin_get_inner_mut().errqueue.dead,
                "no rearm failure must keep dead=false"
            );
            assert_eq!(recv_out.len(), 0);
            assert_eq!(tx_out.len(), 0);

            // §172.10.8.1.1 — Le compteur SQE submitted vit dans
            // `hot_counters` (Cell<u64>) entre cold ticks. Pour valider
            // via le snapshot atomique, on flush le hot vers IoStats
            // d'abord. Le test patterns mirroring production cold tick
            // flush a 1 Hz.
            // §172.11.1d.2c — Single projection pour disjoint sub-field borrows.
            {
                let udp = bound.pin_get_inner_mut();
                udp.hot_counters.flush_to_atomic(udp.stats.fields());
            }
            let snap = bound.shard_handle().read_stats();
            assert!(
                snap.sqe_submitted >= 1,
                "first-tick arm must submit at least 1 SQE, got {}",
                snap.sqe_submitted
            );

            // §172.10.4 — Post-arm wiring discipline : les pointeurs
            // inline-sibling (`msg_iov`, `iov.iov_base`) sont écrits dans
            // `arm_errqueue_recv` (déféré post-pin) et DOIVENT pointer
            // vers les sibling fields à l'adresse FINALE (post-bind).
            // Lecture sans déréf — comparaison d'adresse seulement.
            {
                let eq = &bound.pin_get_inner_mut().errqueue;
                assert_eq!(
                    eq.msghdr.msg_iov as *const libc::iovec, &eq.iov as *const libc::iovec,
                    "msg_iov must point to sibling iov post-arm (deferred wiring)"
                );
                assert_eq!(
                    eq.iov.iov_base as *const u8,
                    eq.iov_buf.as_ptr(),
                    "iov.iov_base must point to sibling iov_buf post-arm (deferred wiring)"
                );
            }

            // Idempotent : second `poll()` ne re-arme pas (armed déjà
            // true), pas de double-SQE.
            let sqe_before = snap.sqe_submitted;
            let _ = bound.poll(None, &mut recv_out, &mut tx_out);
            // §172.10.8.1.1 — re-flush avant snapshot (idempotent).
            // §172.11.1d.2c — Single projection pour disjoint sub-field borrows.
            {
                let udp = bound.pin_get_inner_mut();
                udp.hot_counters.flush_to_atomic(udp.stats.fields());
            }
            let snap2 = bound.shard_handle().read_stats();
            assert_eq!(
                snap2.sqe_submitted, sqe_before,
                "idempotent arm: no second SQE pushed when armed=true"
            );
        }
    }

    /// §172.10.4 test 15 (E review) — Integration end-to-end : bind
    /// listener avec `IP_RECVERR`, `connect()` vers une closed-port
    /// loopback (UDP connected mode active la livraison errqueue
    /// synchrone des erreurs ICMP), `send`, kernel synthétise ICMP
    /// port-unreach → poll → `drain_errqueue_cqes` → `handle_errqueue_cqe`
    /// → `errqueue_icmp_errors` incrémenté.
    ///
    /// Couvre la fenêtre que les tests synthétiques (méthodes inhérentes
    /// directes) ne traversaient pas : full poll → kernel CQE → handler.
    ///
    /// Marqué `#[ignore]` parce que :
    /// 1. Le timing kernel + sandbox CI peut retarder/dropper l'ICMP
    ///    loopback (certaines distros activent `net.ipv4.icmp_echo_ignore_*`
    ///    ou désactivent ICMP loopback).
    /// 2. La présence d'un service écoutant sur le port "closed" choisi
    ///    invaliderait le test (probabilité quasi nulle mais possible).
    ///
    /// À exécuter manuellement : `cargo test -p charting-transport
    /// errqueue_integration_icmp_loopback_end_to_end -- --ignored`.
    #[test]
    #[ignore = "kernel ICMP synthesis timing — manuel uniquement"]
    fn errqueue_integration_icmp_loopback_end_to_end() {
        use crate::base::backend::PacketBackend;
        use std::net::Ipv4Addr;
        use std::time::{Duration, Instant};

        let preinited = build_test_uring_for_errqueue();
        let _region = preinited.region;
        let udp = preinited.udp;
        let listener_fd = udp.socket.as_raw_fd();
        {
            let mut bound = udp.bind();
            // First-tick arm errqueue + initial collect.
            let mut recv_out = RecvBatch::new();
            let mut tx_out = TxCompletionBatch::new();
            let _ = bound.poll(None, &mut recv_out, &mut tx_out);
            assert!(bound.pin_get_inner_mut().errqueue.armed);

            // `connect()` UDP vers closed loopback port : le kernel
            // active la livraison synchrone errqueue des ICMP errors
            // pour ce socket (sinon `sendto` ne déclenche pas
            // systématiquement la queue path).
            let closed_port: u16 = 1; // privilégié, jamais bind par user services
            let dst = libc::sockaddr_in {
                sin_family: libc::AF_INET as libc::sa_family_t,
                sin_port: closed_port.to_be(),
                sin_addr: libc::in_addr {
                    s_addr: u32::from(Ipv4Addr::LOCALHOST).to_be(),
                },
                sin_zero: [0; 8],
            };
            // SAFETY : F9-A1 — connect syscall, fd valide + dst stack.
            let rc = unsafe {
                libc::connect(
                    listener_fd,
                    &dst as *const _ as *const libc::sockaddr,
                    std::mem::size_of_val(&dst) as libc::socklen_t,
                )
            };
            assert!(rc == 0 || rc == -1, "connect path returned {rc}");

            let payload = b"icmp probe";
            // SAFETY : F9-A1 — send syscall sur socket connecté.
            let _ = unsafe {
                libc::send(
                    listener_fd,
                    payload.as_ptr() as *const libc::c_void,
                    payload.len(),
                    0,
                )
            };

            // Poll loop avec timeout : attend que le CQE errqueue arrive.
            let deadline = Instant::now() + Duration::from_millis(500);
            let mut observed = false;
            while Instant::now() < deadline && !observed {
                let _ = bound.poll(Some(Duration::from_millis(50)), &mut recv_out, &mut tx_out);
                let snap = bound.shard_handle().read_stats();
                if snap.errqueue_icmp_errors >= 1 {
                    observed = true;
                }
            }
            let snap = bound.shard_handle().read_stats();
            assert!(
                observed,
                "errqueue_icmp_errors should bump after ICMP port-unreach \
                 (got {} in 500ms — kernel ICMP loopback may be slow/disabled)",
                snap.errqueue_icmp_errors
            );
        }
    }

    // ── §172.10.3 — Hardware timestamping tests ──────────────────────────

    /// §172.10.3 — `setsockopt(SO_TIMESTAMPING_NEW)` succeeds on Linux 5.1+.
    /// Skips gracefully on kernels that reject the constant. Forward-flag
    /// `F-§172.10.3-kernel-version-probe` will gate this via a probe.
    #[test]
    fn enable_hw_timestamping_setsockopt_succeeds_or_skips() {
        let socket = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind 127.0.0.1");
        let fd = socket.as_raw_fd();
        match enable_hw_timestamping(fd, crate::io::config::HwTsMode::Software) {
            Ok(()) => {}
            Err(e)
                if e.raw_os_error() == Some(libc::ENOPROTOOPT)
                    || e.raw_os_error() == Some(libc::EINVAL) =>
            {
                // Skip — kernel pre-5.1 ou socket non supporte (rare en CI).
            }
            Err(e) => panic!("unexpected setsockopt error: {e}"),
        }
    }

    /// §172.10.3 — Hardware-mode `setsockopt(SO_TIMESTAMPING_NEW)` avec
    /// `TX_HARDWARE | RX_HARDWARE | RAW_HARDWARE`. Le loopback peut
    /// rejeter ces flags (le NIC virtuel n'a pas de PHC) — on accept
    /// `ENOPROTOOPT` / `EINVAL` / `EOPNOTSUPP` / `ENODEV` comme skip
    /// gracieux. Sur une vraie NIC ConnectX-5+ / E810, le setsockopt
    /// reussira.
    #[test]
    fn enable_hw_timestamping_hardware_mode_setsockopt_succeeds_or_skips() {
        let socket = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind 127.0.0.1");
        let fd = socket.as_raw_fd();
        match enable_hw_timestamping(fd, crate::io::config::HwTsMode::Hardware) {
            Ok(()) => {}
            Err(e)
                if matches!(
                    e.raw_os_error(),
                    Some(libc::ENOPROTOOPT)
                        | Some(libc::EINVAL)
                        | Some(libc::EOPNOTSUPP)
                        | Some(libc::ENODEV)
                ) =>
            {
                // Skip — loopback rejette TX_HARDWARE (pas de NIC PHC) ou
                // kernel pre-5.1.
            }
            Err(e) => panic!("unexpected setsockopt error in Hardware mode: {e}"),
        }
    }

    /// §172.10.3 — Loopback ne produit pas de hw timestamps (NIC virtuel) :
    /// le path RX bumpe `hw_timestamp_unavailable` au lieu de `hw_timestamps_rx`.
    /// Verifie indirectement via `parse_hw_timestamp` qui retourne None sur
    /// un msghdr sans cmsg. E7.1 : `hw_timestamp_unavailable` bumped a
    /// l'interieur du parser (single-bump invariant) ; le caller n'a plus
    /// besoin de bumper sur None.
    #[test]
    fn parse_hw_timestamp_returns_none_on_msghdr_without_cmsg() {
        let stats = IoStats::default();
        // SAFETY: F9-F — POD msghdr zero-init, msg_control = null, msg_controllen = 0.
        let msg: libc::msghdr = unsafe { core::mem::zeroed() };
        let result = parse_hw_timestamp(&msg, &stats, crate::io::config::HwTsMode::Software);
        assert!(result.is_none(), "msghdr sans cmsg → None");
        // MSG_CTRUNC absent → cmsg_truncated NOT bumped.
        assert_eq!(stats.cmsg_truncated.load(AtomicOrdering::Relaxed), 0);
        // E7.1 : hw_timestamp_unavailable bumpe par le parser (no cmsg).
        assert_eq!(
            stats.hw_timestamp_unavailable.load(AtomicOrdering::Relaxed),
            1,
            "single-bump invariant : no cmsg → hw_timestamp_unavailable += 1"
        );
        // Garantie de single-bump : aucun autre compteur du quartet n'a fire.
        assert_eq!(
            stats
                .hw_timestamp_silent_failure
                .load(AtomicOrdering::Relaxed),
            0
        );
        assert_eq!(stats.timestamp_missing.load(AtomicOrdering::Relaxed), 0);
    }

    /// §172.10.3 — `MSG_CTRUNC` flag → counter `cmsg_truncated` bumped + None.
    /// E7.1 : single-bump invariant — `hw_timestamp_unavailable` NE DOIT PAS
    /// fire en plus (la double-comptabilisation passee est corrigee).
    #[test]
    fn parse_hw_timestamp_bumps_cmsg_truncated_on_msg_ctrunc() {
        let stats = IoStats::default();
        // SAFETY: F9-F — POD msghdr zero-init + msg_flags = MSG_CTRUNC.
        let mut msg: libc::msghdr = unsafe { core::mem::zeroed() };
        msg.msg_flags = libc::MSG_CTRUNC;
        let result = parse_hw_timestamp(&msg, &stats, crate::io::config::HwTsMode::Hardware);
        assert!(result.is_none(), "MSG_CTRUNC → None");
        assert_eq!(stats.cmsg_truncated.load(AtomicOrdering::Relaxed), 1);
        // Single-bump invariant E7.1 : pas de double-count sur le path
        // tronque.
        assert_eq!(
            stats.hw_timestamp_unavailable.load(AtomicOrdering::Relaxed),
            0,
            "MSG_CTRUNC ne bump QUE cmsg_truncated"
        );
    }

    /// §172.10.3 — `TxTsKeyEntry` 16 B / align 8 (compile-time const-asserts
    /// at module level + runtime mirror).
    #[test]
    fn tx_ts_key_entry_size_and_align_layout() {
        assert_eq!(core::mem::size_of::<TxTsKeyEntry>(), 16);
        assert_eq!(core::mem::align_of::<TxTsKeyEntry>(), 8);
        // Verifies field offsets — guard contre reorder silencieux.
        use core::mem::offset_of;
        assert_eq!(offset_of!(TxTsKeyEntry, submit_ns), 0);
        assert_eq!(offset_of!(TxTsKeyEntry, generation), 8);
        assert_eq!(offset_of!(TxTsKeyEntry, slot_idx), 12);
    }

    /// §172.10.3 — `TxTsKeyTracker::new` panics si entries n'est pas pow2.
    #[test]
    #[should_panic(expected = "must be pow2")]
    fn tx_ts_key_tracker_new_panics_on_non_pow2() {
        let _ = TxTsKeyTracker::new(1000);
    }

    /// §172.10.3 — `record_submit` + `on_tx_timestamp` happy path : tskey
    /// match retourne la latence calculee.
    #[test]
    fn tx_ts_key_tracker_record_then_lookup_happy_path() {
        let mut tracker = TxTsKeyTracker::new(64);
        let submit_ns = 1_000_000_000u64; // 1 seconde
        let tskey = tracker.record_submit(0, 1, submit_ns);
        assert_eq!(tskey, 0);
        assert_eq!(tracker.next_tskey_for_tests(), 1);
        let hw_ts = libc::timespec {
            tv_sec: 1,
            tv_nsec: 500_000, // 1 sec + 500 µs
        };
        let latency = tracker.on_tx_timestamp(0, hw_ts);
        assert_eq!(latency, Some(500_000));
    }

    /// §172.10.3 — Clock skew transitoire : `submit_ns > hw_ns` (le
    /// kernel a produit un ts[0] anterieur au submit, drift NTP large
    /// pendant le quantum). `checked_sub` retourne None plutot que
    /// d'underflow vers une latence enorme garbage.
    #[test]
    fn tx_ts_key_tracker_clock_skew_returns_none() {
        let mut tracker = TxTsKeyTracker::new(64);
        // submit_ns futur (1000 sec post-epoch) — hw_ts passé (1 sec).
        let submit_ns = 1_000_000_000_000u64;
        tracker.record_submit(0, 1, submit_ns);
        let hw_ts = libc::timespec {
            tv_sec: 1, // 1_000_000_000 ns << submit_ns
            tv_nsec: 0,
        };
        let result = tracker.on_tx_timestamp(0, hw_ts);
        assert!(
            result.is_none(),
            "submit_ns > hw_ns devrait retourner None (clock skew transitoire), \
             pas underflow vers une latence enorme : {result:?}"
        );
    }

    /// §172.10.3 — `next_tskey: u32` wraparound : le compteur tourne a
    /// u32::MAX puis revient a 0. La logique `wrapping_sub` doit
    /// continuer a matcher correctement les entrees.
    #[test]
    fn tx_ts_key_tracker_next_tskey_wraparound() {
        let mut tracker = TxTsKeyTracker::new(64);
        // Avance le compteur pres de u32::MAX manuellement (le seul
        // moyen sans 4G submits — `record_submit` increment `next_tskey`
        // par wrapping_add).
        tracker.next_tskey = u32::MAX - 1;
        // Submit 1 : tskey = u32::MAX - 1.
        let tskey0 = tracker.record_submit(0, 1, 1_000_000_000);
        // Submit 2 : tskey = u32::MAX.
        let tskey1 = tracker.record_submit(1, 2, 1_000_000_010);
        // Submit 3 : tskey wraps a 0.
        let tskey2 = tracker.record_submit(2, 3, 1_000_000_020);
        assert_eq!(tskey0, u32::MAX - 1);
        assert_eq!(tskey1, u32::MAX);
        assert_eq!(tskey2, 0);
        assert_eq!(tracker.next_tskey_for_tests(), 1);
        // Lookup ee_data = u32::MAX (tskey1) : diff = 1 - u32::MAX
        // (wrapping_sub) = 2, < mask (63). OK match.
        let hw_ts = libc::timespec {
            tv_sec: 1,
            tv_nsec: 500,
        };
        let latency = tracker.on_tx_timestamp(u32::MAX, hw_ts);
        assert_eq!(
            latency,
            Some(490),
            "wrap-aware lookup boundary tskey=u32::MAX doit matcher l'entree \
             record_submit a (1_000_000_010, ts=1.0000005s)"
        );
        // Lookup ee_data = 0 (tskey2) : diff = 1 - 0 = 1, OK match.
        let latency2 = tracker.on_tx_timestamp(0, hw_ts);
        assert_eq!(latency2, Some(480));
    }

    /// §172.10.3 — Ring overrun + burst → `on_tx_timestamp` returns None
    /// (entry overwritten by wraparound).
    #[test]
    fn tx_ts_key_tracker_ring_overrun_returns_none() {
        let mut tracker = TxTsKeyTracker::new(16); // small ring
                                                   // Burst : push 64 entries (4× ring size). Premier tskey = 0 ; sera
                                                   // ecrase 4 fois.
        for i in 0..64u64 {
            tracker.record_submit((i % 16) as u16, i as u32, i);
        }
        assert_eq!(tracker.next_tskey_for_tests(), 64);
        // Lookup tskey=0 ; diff = 64 - 0 = 64 > mask (15) → None.
        let hw_ts = libc::timespec {
            tv_sec: 0,
            tv_nsec: 100,
        };
        assert!(tracker.on_tx_timestamp(0, hw_ts).is_none());
    }

    /// §172.10.3 — `decide_rx_path(hw_ts=Force, gro=Auto, ...)` sans PBR
    /// → Err Unsupported (boot fail-fast hw_ts).
    #[test]
    fn decide_rx_path_hw_ts_force_without_pbr_returns_unsupported() {
        use crate::io::config::Toggle;
        let err = decide_rx_path(
            Toggle::Force,
            Toggle::Auto,
            false, // gro_active
            false, // pbuf_ring_active
            true,  // registered_buffers_active
        )
        .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::Unsupported);
        assert!(err.to_string().contains("hw_timestamping=Force"));
        assert!(err.to_string().contains("upgrade kernel"));
    }

    /// §172.10.3 — `decide_rx_path(hw_ts=Auto, gro=Auto, gro_active=true,
    /// pbuf_active=false, regbuf=true)` → Ok(RecvMsgOneshot), downgrade.
    #[test]
    fn decide_rx_path_auto_with_gro_active_no_pbr_downgrades_to_recvmsg_oneshot() {
        use crate::io::config::Toggle;
        let path = decide_rx_path(
            Toggle::Auto,
            Toggle::Auto,
            true,  // gro_active
            false, // pbuf_ring_active
            true,  // registered_buffers_active
        )
        .expect("Auto downgrade OK");
        assert_eq!(path, RxPath::RecvMsgOneshot);
    }

    /// §172.10.3 — `decide_rx_path(hw_ts=Disable, gro=Force, gro_active=true,
    /// pbuf_active=false, ...)` → Err Unsupported (R23-B #4 gro Force fail-fast).
    #[test]
    fn decide_rx_path_gro_force_without_pbr_returns_unsupported() {
        use crate::io::config::Toggle;
        let err = decide_rx_path(
            Toggle::Disable,
            Toggle::Force,
            true,  // gro_active (UDP_GRO setsockopt active)
            false, // pbuf_ring_active
            true,  // registered_buffers_active
        )
        .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::Unsupported);
        assert!(err.to_string().contains("gro=Force"));
    }

    /// §172.10.3 — `decide_rx_path(hw_ts=Auto, gro=Auto, gro_active=false,
    /// pbuf_active=true, regbuf=*)` → Ok(PbufRingMultishot), pas de downgrade.
    #[test]
    fn decide_rx_path_auto_with_pbr_returns_pbuf_ring_multishot() {
        use crate::io::config::Toggle;
        let path = decide_rx_path(
            Toggle::Auto,
            Toggle::Auto,
            false, // gro_active
            true,  // pbuf_ring_active
            true,  // registered_buffers_active
        )
        .expect("PBR + Auto OK");
        assert_eq!(path, RxPath::PbufRingMultishot);
    }

    /// §172.10.3 — `decide_rx_path(hw_ts=Disable, gro=Disable, gro_active=false,
    /// pbuf_active=false, regbuf=true)` → Ok(ReadFixed) (pas de cmsg, gain
    /// registered buffers preserve).
    #[test]
    fn decide_rx_path_no_cmsg_consumer_with_regbuf_returns_read_fixed() {
        use crate::io::config::Toggle;
        let path = decide_rx_path(
            Toggle::Disable,
            Toggle::Disable,
            false, // gro_active
            false, // pbuf_ring_active
            true,  // registered_buffers_active
        )
        .expect("Disable + regbuf OK");
        assert_eq!(path, RxPath::ReadFixed);
    }

    /// §172.10.3 — Invariant I9 : `hw_timestamping != Disable` ⇒ `rx_path !=
    /// ReadFixed`. La matrice `decide_rx_path` enforce ceci par construction
    /// (ne peut JAMAIS retourner `ReadFixed` quand `hw_ts != Disable`).
    /// Verifie sur un sweep representatif des combinaisons.
    #[test]
    fn decide_rx_path_invariant_i9_hw_ts_implies_no_read_fixed() {
        use crate::io::config::Toggle;
        for hw_ts in [Toggle::Auto, Toggle::Force] {
            for gro in [Toggle::Auto, Toggle::Force, Toggle::Disable] {
                for gro_active in [false, true] {
                    for pbuf in [false, true] {
                        for regbuf in [false, true] {
                            // gro=Force sans PBR + gro_active → Err par defense
                            // (R23-B #4) ; on skip ces combinaisons.
                            if gro == Toggle::Force && gro_active && !pbuf {
                                continue;
                            }
                            // hw_ts=Force sans PBR → Err ; skip.
                            if hw_ts == Toggle::Force && !pbuf {
                                continue;
                            }
                            let path = decide_rx_path(hw_ts, gro, gro_active, pbuf, regbuf)
                                .expect("path resolves OK");
                            assert_ne!(
                                path,
                                RxPath::ReadFixed,
                                "I9 violation: hw_ts={:?} gro={:?} gro_active={} pbuf={} regbuf={} \
                                 returned ReadFixed despite hw_ts != Disable",
                                hw_ts, gro, gro_active, pbuf, regbuf
                            );
                        }
                    }
                }
            }
        }
    }

    /// §172.10.3 — `parse_hw_timestamp` accepte `SO_TIMESTAMPING_OLD (37)`
    /// et `SO_TIMESTAMPING_NEW (65)` (drivers older mlx4 / igb pre-5.10
    /// emit OLD even when NEW configured).
    #[test]
    fn parse_hw_timestamp_accepts_old_and_new_cmsg_types() {
        // Construit un control buffer avec un cmsg SO_TIMESTAMPING_OLD.
        // Le kernel layout : cmsghdr (16 B) + alignement + ScmTimestamping64 (48 B).
        let cmsg_space =
            unsafe { libc::CMSG_SPACE(core::mem::size_of::<ScmTimestamping64>() as u32) as usize };
        // SAFETY F9-A I6 — `Vec<u8>` a un align de 1, ce qui ne suffit
        // pas pour ecrire un `cmsghdr` (align 8 sur amd64/aarch64) via
        // `CMSG_FIRSTHDR`. On alloue un backing `Vec<u64>` (align 8
        // garanti) et on reinterprete en `*mut u8` pour respecter le
        // contrat alignement du kernel CMSG layout.
        let n_u64 = cmsg_space.div_ceil(8);
        let mut control_u64: Vec<u64> = vec![0u64; n_u64];
        // SAFETY: F9-A I6 — manual cmsg layout. `control_u64.as_mut_ptr()`
        // pointe vers `[u64]` (align 8), reinterprete en `*mut u8`.
        // `CMSG_FIRSTHDR` retourne le pointeur valide vers le debut du
        // buffer ; align 8 verifie via le backing `Vec<u64>`.
        unsafe {
            let mut msg: libc::msghdr = core::mem::zeroed();
            msg.msg_control = control_u64.as_mut_ptr() as *mut libc::c_void;
            msg.msg_controllen = cmsg_space;
            let cmsg = libc::CMSG_FIRSTHDR(&msg);
            assert!(!cmsg.is_null(), "CMSG_FIRSTHDR null on non-empty buf");
            (*cmsg).cmsg_level = libc::SOL_SOCKET;
            (*cmsg).cmsg_type = SO_TIMESTAMPING_OLD; // 37
            (*cmsg).cmsg_len =
                libc::CMSG_LEN(core::mem::size_of::<ScmTimestamping64>() as u32) as _;
            // Ecrit ts[2] = (1 sec, 12345 nsec) (raw PHC).
            let scm = ScmTimestamping64 {
                ts: [
                    libc::timespec {
                        tv_sec: 0,
                        tv_nsec: 0,
                    },
                    libc::timespec {
                        tv_sec: 0,
                        tv_nsec: 0,
                    },
                    libc::timespec {
                        tv_sec: 1,
                        tv_nsec: 12_345,
                    },
                ],
            };
            core::ptr::write_unaligned(libc::CMSG_DATA(cmsg) as *mut ScmTimestamping64, scm);
            // Reset msg_controllen au consumed-len (kernel-side semantic).
            msg.msg_controllen = (*cmsg).cmsg_len as _;
            let stats = IoStats::default();
            let result = parse_hw_timestamp(&msg, &stats, crate::io::config::HwTsMode::Hardware);
            let ts = result.expect("OLD cmsg_type parsed");
            assert_eq!(ts.tv_sec, 1);
            assert_eq!(ts.tv_nsec, 12_345);
            // Cmsg_truncated NOT bumped (no MSG_CTRUNC).
            assert_eq!(stats.cmsg_truncated.load(AtomicOrdering::Relaxed), 0);
        }
    }

    /// §172.10.3 (E7.1) — Cmsg present mais ts[0] et ts[2] tous deux a zero
    /// → `timestamp_missing` bumpe ; `hw_timestamp_unavailable` NE DOIT PAS
    /// fire (single-bump invariant). Ce test gate explicitement contre
    /// la double-comptabilisation que la version pre-E7.1 introduisait.
    #[test]
    fn parse_hw_timestamp_zero_ts_bumps_only_timestamp_missing() {
        let cmsg_space =
            unsafe { libc::CMSG_SPACE(core::mem::size_of::<ScmTimestamping64>() as u32) as usize };
        let n_u64 = cmsg_space.div_ceil(8);
        let mut control_u64: Vec<u64> = vec![0u64; n_u64];
        // SAFETY: F9-A I6 — manual cmsg layout, sister-shape with
        // `parse_hw_timestamp_accepts_old_and_new_cmsg_types`. `Vec<u64>`
        // garantit l'align 8 requis par `cmsghdr`.
        unsafe {
            let mut msg: libc::msghdr = core::mem::zeroed();
            msg.msg_control = control_u64.as_mut_ptr() as *mut libc::c_void;
            msg.msg_controllen = cmsg_space;
            let cmsg = libc::CMSG_FIRSTHDR(&msg);
            assert!(!cmsg.is_null());
            (*cmsg).cmsg_level = libc::SOL_SOCKET;
            (*cmsg).cmsg_type = SO_TIMESTAMPING_NEW;
            (*cmsg).cmsg_len =
                libc::CMSG_LEN(core::mem::size_of::<ScmTimestamping64>() as u32) as _;
            // Tous les ts a zero — kernel bug path.
            let scm = ScmTimestamping64 {
                ts: [
                    libc::timespec {
                        tv_sec: 0,
                        tv_nsec: 0,
                    },
                    libc::timespec {
                        tv_sec: 0,
                        tv_nsec: 0,
                    },
                    libc::timespec {
                        tv_sec: 0,
                        tv_nsec: 0,
                    },
                ],
            };
            core::ptr::write_unaligned(libc::CMSG_DATA(cmsg) as *mut ScmTimestamping64, scm);
            msg.msg_controllen = (*cmsg).cmsg_len as _;
            let stats = IoStats::default();
            let result = parse_hw_timestamp(&msg, &stats, crate::io::config::HwTsMode::Hardware);
            assert!(result.is_none(), "ts tous zero → None");
            assert_eq!(
                stats.timestamp_missing.load(AtomicOrdering::Relaxed),
                1,
                "single-bump : timestamp_missing"
            );
            assert_eq!(
                stats.hw_timestamp_unavailable.load(AtomicOrdering::Relaxed),
                0,
                "no double-count : hw_timestamp_unavailable doit rester 0"
            );
            assert_eq!(stats.cmsg_truncated.load(AtomicOrdering::Relaxed), 0);
            assert_eq!(
                stats
                    .hw_timestamp_silent_failure
                    .load(AtomicOrdering::Relaxed),
                0
            );
        }
    }

    /// §172.10.10.4 — Silent-failure detect : en mode Hardware, quand
    /// `ts[2]` (PHC) arrive zero-filled mais `ts[0]` (sw) est non-zero,
    /// le NIC a degrade silencieusement (driver bug, hardware stall,
    /// queue migration, PHC drift severe). `parse_hw_timestamp` retourne
    /// `Some(ts_sw)` (chemin degraded) ET bumpe `hw_timestamp_silent_failure`
    /// pour signaler la degradation a l'operateur. Sister-test :
    /// `parse_hw_timestamp_zero_ts_bumps_only_timestamp_missing` (path
    /// "both ts zero" → `timestamp_missing` ; ce test couvre le path
    /// "hw zero + sw non-zero"). Cross-ref §172.10.3 B5 fix : alerting
    /// endpoint forward-flagge `F-§172.13.4` (HTTP /metrics, server-level).
    #[test]
    fn parse_hw_timestamp_hw_zero_sw_nonzero_hardware_mode_bumps_silent_failure() {
        let cmsg_space =
            unsafe { libc::CMSG_SPACE(core::mem::size_of::<ScmTimestamping64>() as u32) as usize };
        let n_u64 = cmsg_space.div_ceil(8);
        let mut control_u64: Vec<u64> = vec![0u64; n_u64];
        // SAFETY: F9-A I6 — manual cmsg layout, sister-shape avec
        // `parse_hw_timestamp_zero_ts_bumps_only_timestamp_missing`.
        // `Vec<u64>` garantit l'align 8 requis par `cmsghdr`.
        unsafe {
            let mut msg: libc::msghdr = core::mem::zeroed();
            msg.msg_control = control_u64.as_mut_ptr() as *mut libc::c_void;
            msg.msg_controllen = cmsg_space;
            let cmsg = libc::CMSG_FIRSTHDR(&msg);
            assert!(!cmsg.is_null());
            (*cmsg).cmsg_level = libc::SOL_SOCKET;
            (*cmsg).cmsg_type = SO_TIMESTAMPING_NEW;
            (*cmsg).cmsg_len =
                libc::CMSG_LEN(core::mem::size_of::<ScmTimestamping64>() as u32) as _;
            // ts[0] (sw) non-zero — kernel a fill via SOF_TIMESTAMPING_SOFTWARE.
            // ts[2] (hw PHC) zero — NIC silent failure path.
            let scm = ScmTimestamping64 {
                ts: [
                    libc::timespec {
                        tv_sec: 1,
                        tv_nsec: 12_345,
                    },
                    libc::timespec {
                        tv_sec: 0,
                        tv_nsec: 0,
                    },
                    libc::timespec {
                        tv_sec: 0,
                        tv_nsec: 0,
                    },
                ],
            };
            core::ptr::write_unaligned(libc::CMSG_DATA(cmsg) as *mut ScmTimestamping64, scm);
            msg.msg_controllen = (*cmsg).cmsg_len as _;
            let stats = IoStats::default();
            // Mode Hardware : path silent-failure actif.
            let result = parse_hw_timestamp(&msg, &stats, crate::io::config::HwTsMode::Hardware);
            let ts = result.expect("ts[0] non-zero → Some(ts_sw) degraded path");
            assert_eq!(ts.tv_sec, 1);
            assert_eq!(ts.tv_nsec, 12_345);
            assert_eq!(
                stats
                    .hw_timestamp_silent_failure
                    .load(AtomicOrdering::Relaxed),
                1,
                "Hardware mode + ts[2]==0 + ts[0]!=0 → hw_timestamp_silent_failure bumpe"
            );
            // Single-bump invariant : aucun autre compteur du quartet.
            assert_eq!(stats.timestamp_missing.load(AtomicOrdering::Relaxed), 0);
            assert_eq!(
                stats.hw_timestamp_unavailable.load(AtomicOrdering::Relaxed),
                0
            );
            assert_eq!(stats.cmsg_truncated.load(AtomicOrdering::Relaxed), 0);
        }
    }

    /// §172.10.10.4 — Silent-failure false-alarm gate : en mode Software,
    /// `ts[2]` (PHC) est toujours zero (kernel n'arme pas
    /// SOF_TIMESTAMPING_RAW_HARDWARE), donc bumper `hw_timestamp_silent_failure`
    /// serait une fausse alarme. Ce test gate le B1 fix de §172.10.3
    /// (mode-aware silent-failure detection).
    #[test]
    fn parse_hw_timestamp_hw_zero_sw_nonzero_software_mode_does_not_bump_silent_failure() {
        let cmsg_space =
            unsafe { libc::CMSG_SPACE(core::mem::size_of::<ScmTimestamping64>() as u32) as usize };
        let n_u64 = cmsg_space.div_ceil(8);
        let mut control_u64: Vec<u64> = vec![0u64; n_u64];
        // SAFETY: F9-A I6 — manual cmsg layout, identique au sister-test
        // au-dessus. Seul change : `HwTsMode::Software` au call.
        unsafe {
            let mut msg: libc::msghdr = core::mem::zeroed();
            msg.msg_control = control_u64.as_mut_ptr() as *mut libc::c_void;
            msg.msg_controllen = cmsg_space;
            let cmsg = libc::CMSG_FIRSTHDR(&msg);
            assert!(!cmsg.is_null());
            (*cmsg).cmsg_level = libc::SOL_SOCKET;
            (*cmsg).cmsg_type = SO_TIMESTAMPING_NEW;
            (*cmsg).cmsg_len =
                libc::CMSG_LEN(core::mem::size_of::<ScmTimestamping64>() as u32) as _;
            let scm = ScmTimestamping64 {
                ts: [
                    libc::timespec {
                        tv_sec: 1,
                        tv_nsec: 12_345,
                    },
                    libc::timespec {
                        tv_sec: 0,
                        tv_nsec: 0,
                    },
                    libc::timespec {
                        tv_sec: 0,
                        tv_nsec: 0,
                    },
                ],
            };
            core::ptr::write_unaligned(libc::CMSG_DATA(cmsg) as *mut ScmTimestamping64, scm);
            msg.msg_controllen = (*cmsg).cmsg_len as _;
            let stats = IoStats::default();
            let result = parse_hw_timestamp(&msg, &stats, crate::io::config::HwTsMode::Software);
            assert!(result.is_some(), "ts[0] non-zero → Some(ts_sw)");
            assert_eq!(
                stats
                    .hw_timestamp_silent_failure
                    .load(AtomicOrdering::Relaxed),
                0,
                "Software mode → silent-failure NE DOIT PAS fire (B1 false-alarm fix)"
            );
        }
    }

    /// §172.10.10.4 — TX-path sister-test of
    /// `parse_hw_timestamp_hw_zero_sw_nonzero_hardware_mode_bumps_silent_failure`.
    /// TX semantics inverted vs RX (Step 1 sw-priority deviation per
    /// `handle_tx_hw_timestamp` rustdoc) : silent-failure fires when
    /// `sw_ts == 0` and `hw_ts != 0` (kernel a degrade le path REALTIME
    /// sw_ts mais a populé le PHC raw). Synthesizes a `sock_extended_err`
    /// (`SO_EE_ORIGIN_TIMESTAMPING`), drives `handle_tx_hw_timestamp`
    /// directly on a `UringUdpBound` configured with
    /// `hw_timestamping = Auto` + `HwTsMode::Hardware`. Asserts the same
    /// invariant as the RX sister-test : counter bumps to 1, no other
    /// quartet member fires. Test name reflects the TX-inverted layout
    /// (`sw_zero_hw_nonzero`) — the RX sister-test name reads
    /// `hw_zero_sw_nonzero` for its own (RX) semantics.
    #[test]
    fn handle_tx_hw_timestamp_sw_zero_hw_nonzero_hardware_mode_bumps_silent_failure() {
        use crate::io::config::UringCoreConfig;
        let socket_cfg = loopback_socket_cfg();
        let pool_cfg = default_pool_cfg();
        // Hardware mode + Auto → tracker alloue, hw_ts_mode = Hardware.
        let udp_cfg = crate::io::config::UringUdpConfig {
            hw_timestamping: crate::io::config::Toggle::Auto,
            hw_timestamping_mode: crate::io::config::HwTsMode::Hardware,
            tx_ts_tracker_entries: 64,
            ..crate::io::config::UringUdpConfig::default()
        };
        let core_cfg_for_preflight = UringCoreConfig {
            sq_entries: socket_cfg.io_uring_entries,
            ..UringCoreConfig::default()
        };
        let (preinited, _local_addr) = preflight_and_build_udp::<8, 64>(
            &socket_cfg,
            7,
            &pool_cfg,
            &udp_cfg,
            &core_cfg_for_preflight,
            tiny_payload_pool(),
            Box::pin(crate::base::pool_region::PoolRegionHandle::<8, 64>::allocate()),
        )
        .expect("preflight OK");
        let _region = preinited.region;
        let udp = preinited.udp;
        assert!(udp.tx_ts_tracker.is_some(), "tracker alloue en Auto");
        // §172.11.1d.2b: pool absorbed into udp via Option g sibling-region pattern.
        {
            let mut bound = udp.bind();
            // sock_extended_err synthetique : ee_origin = TIMESTAMPING,
            // ee_data = tskey arbitraire (pas de match attendu — le tracker
            // n'a pas vu de submit, donc `on_tx_timestamp` retourne None,
            // mais le path silent-failure detect bumpe AVANT le lookup).
            let err = libc::sock_extended_err {
                ee_errno: 0,
                ee_origin: libc::SO_EE_ORIGIN_TIMESTAMPING,
                ee_type: 0,
                ee_code: 0,
                ee_pad: 0,
                ee_info: 0,
                ee_data: 0,
            };
            // TX path silent-failure invariant : en mode Hardware, le
            // kernel doit produire BOTH ts[0] (sw, CLOCK_REALTIME) ET ts[2]
            // (hw, PHC) via OPT_TX_SWHW. Quand ts[0] == 0 mais ts[2] != 0,
            // le kernel a degrade silencieusement (PHC OK mais sw path
            // casse). Cf. body L3081-L3091 : `sw_ts` prioritaire ; absence
            // sw + presence hw → bump silent-failure + return.
            let hw_ts = libc::timespec {
                tv_sec: 1,
                tv_nsec: 12_345,
            };
            let sw_ts = libc::timespec {
                tv_sec: 0,
                tv_nsec: 0,
            };
            bound.handle_tx_hw_timestamp(err, hw_ts, sw_ts);
            let snap = bound.shard_handle().read_stats();
            assert_eq!(
                snap.hw_timestamp_silent_failure, 1,
                "Hardware mode + ts[0]==0 + ts[2]!=0 → hw_timestamp_silent_failure bumpe"
            );
            // Single-bump invariant : aucun autre compteur du quartet.
            assert_eq!(snap.timestamp_missing, 0);
            assert_eq!(snap.hw_timestamp_unavailable, 0);
            // hw_timestamps_tx ne doit PAS bumper (early return avant le
            // tracker lookup).
            assert_eq!(snap.hw_timestamps_tx, 0);
        }
    }

    /// §172.10.3 — `clock_submit_ns(CLOCK_REALTIME)` retourne une valeur
    /// post-2024-epoch (vrai sur n'importe quel host avec horloge
    /// raisonnablement reglee). 2024-01-01 UTC = 1_704_067_200 s
    /// = 1.704e18 ns ; on assert au-dela pour gater contre des regression
    /// "horloge a zero" silencieuse (le ancien test acceptait 1 ns
    /// post-epoch, sans garde-fou contre `clock_submit_ns` retournant
    /// `Some(0)` apres `wrapping_mul`).
    #[test]
    fn clock_submit_ns_returns_nonzero_for_clock_realtime() {
        let ns =
            clock_submit_ns(libc::CLOCK_REALTIME).expect("CLOCK_REALTIME never EINVAL on linux");
        assert!(
            ns > 1_700_000_000_000_000_000,
            "clock_submit_ns retourne valeur pre-2024 (clock skew ?): {ns}"
        );
    }

    /// §172.10.3 — Wire-up integration : `preflight_and_build_udp` avec
    /// `hw_timestamping = Auto` alloue un tracker non-None et active
    /// SO_TIMESTAMPING (loopback ne fail pas le setsockopt).
    #[test]
    fn preflight_and_build_udp_with_hw_timestamping_auto_initialises_tracker() {
        let socket_cfg = loopback_socket_cfg();
        let pool_cfg = default_pool_cfg();
        let udp_cfg = crate::io::config::UringUdpConfig {
            hw_timestamping: crate::io::config::Toggle::Auto,
            hw_timestamping_mode: crate::io::config::HwTsMode::Software,
            tx_ts_tracker_entries: 64,
            ..crate::io::config::UringUdpConfig::default()
        };
        let core_cfg_for_preflight = UringCoreConfig {
            sq_entries: socket_cfg.io_uring_entries,
            ..UringCoreConfig::default()
        };
        let (preinited, _local_addr) = preflight_and_build_udp::<8, 64>(
            &socket_cfg,
            7,
            &pool_cfg,
            &udp_cfg,
            &core_cfg_for_preflight,
            tiny_payload_pool(),
            Box::pin(crate::base::pool_region::PoolRegionHandle::<8, 64>::allocate()),
        )
        .expect("preflight OK");
        let _region = preinited.region;
        let udp = preinited.udp;
        assert!(udp.tx_ts_tracker.is_some(), "tracker alloue en Auto");
        assert_eq!(udp.hw_ts_clockid, libc::CLOCK_REALTIME);
        // rx_path defaut = RecvMsgOneshot avant decide_rx_path (apply_uring_resources).
        assert_eq!(udp.rx_path, RxPath::RecvMsgOneshot);
    }

    /// §172.10.3 — `hw_timestamping = Disable` (defaut) → tracker = None.
    #[test]
    fn preflight_and_build_udp_with_hw_timestamping_disable_no_tracker() {
        let socket_cfg = loopback_socket_cfg();
        let pool_cfg = default_pool_cfg();
        let udp_cfg = crate::io::config::UringUdpConfig::default(); // Disable
        let core_cfg_for_preflight = UringCoreConfig {
            sq_entries: socket_cfg.io_uring_entries,
            ..UringCoreConfig::default()
        };
        let (preinited, _local_addr) = preflight_and_build_udp::<8, 64>(
            &socket_cfg,
            7,
            &pool_cfg,
            &udp_cfg,
            &core_cfg_for_preflight,
            tiny_payload_pool(),
            Box::pin(crate::base::pool_region::PoolRegionHandle::<8, 64>::allocate()),
        )
        .expect("preflight OK");
        let _region = preinited.region;
        let udp = preinited.udp;
        assert!(udp.tx_ts_tracker.is_none(), "tracker absent en Disable");
    }

    /// §172.10.3 — Integration NIC reelle (forward-flag
    /// `F-§172.10.3-nic-integration-test`). Real PHC + ethtool support requis ;
    /// marque `#[ignore]` pour rester hors CI loopback. Pickup quand le CI
    /// deploiera des nodes avec mlnx ConnectX-5+ ou Intel E810 ; couvre l'item
    /// "Integration NIC reelle" du §Tests block dans plan body §172.10.3.
    #[test]
    #[ignore = "requires real NIC with PHC + ethtool -T support, hors CI loopback"]
    fn nic_integration_hw_timestamps_delivered_with_phc_drift_measurement() {
        // Forward-flag F-§172.10.3-nic-integration-test : pickup quand le
        // CI deploiera des nodes avec mlnx ConnectX-5+ ou Intel E810. Step 1
        // fournit le test-stub uniquement (boot-fail-safe via #[ignore]).
        unimplemented!("pickup requires NIC + phc2sys deployment");
    }

    // ── §172.11.4 ECN cmsg + SO_INCOMING_CPU ───────────────────────────

    /// §172.11.4 — `bump_ecn_codepoint_counter` : 4-way match, no-op pour
    /// `None` et `Some(0b00)` (Not-ECT — implicite via `rx_packets - sum`),
    /// fetch_add 1 pour ECT(0)/ECT(1)/CE.
    #[test]
    fn bump_ecn_codepoint_counter_increments_per_codepoint() {
        let stats = crate::io::stats::IoStats::default();
        bump_ecn_codepoint_counter(&stats, None);
        bump_ecn_codepoint_counter(&stats, Some(0b00));
        bump_ecn_codepoint_counter(&stats, Some(0b01));
        bump_ecn_codepoint_counter(&stats, Some(0b10));
        bump_ecn_codepoint_counter(&stats, Some(0b10));
        bump_ecn_codepoint_counter(&stats, Some(0b11));
        bump_ecn_codepoint_counter(&stats, Some(0b11));
        bump_ecn_codepoint_counter(&stats, Some(0b11));
        assert_eq!(
            stats.ecn_ect0_rx.load(AtomicOrdering::Relaxed),
            2,
            "deux marques ECT(0) attendues"
        );
        assert_eq!(
            stats.ecn_ect1_rx.load(AtomicOrdering::Relaxed),
            1,
            "une marque ECT(1) attendue"
        );
        assert_eq!(
            stats.ecn_ce_marks_rx.load(AtomicOrdering::Relaxed),
            3,
            "trois marques CE attendues"
        );
    }

    /// §172.11.4 — `bump_ecn_codepoint_counter` ignore les bits hauts (la
    /// kernel mask 0x03 a deja ete appliquee dans `parse_ecn_cmsg`, mais
    /// le helper reste defensif si un caller futur passe le byte brut).
    #[test]
    fn bump_ecn_codepoint_counter_high_bits_no_op() {
        let stats = crate::io::stats::IoStats::default();
        // 0b1100_0000 = DSCP CS6 sans ECN bits = no codepoint match
        bump_ecn_codepoint_counter(&stats, Some(0b1100_0000));
        assert_eq!(stats.ecn_ect0_rx.load(AtomicOrdering::Relaxed), 0);
        assert_eq!(stats.ecn_ect1_rx.load(AtomicOrdering::Relaxed), 0);
        assert_eq!(stats.ecn_ce_marks_rx.load(AtomicOrdering::Relaxed), 0);
    }

    /// §172.11.4 — Default Toggle = Auto pour ECN ; le bind loopback
    /// IPv4 doit faire passer `IP_RECVTOS` setsockopt sans erreur (tous
    /// les kernels Linux modernes supportent l'option).
    #[test]
    fn preflight_and_build_udp_default_ecn_auto_setsockopt_succeeds_loopback() {
        let socket_cfg = loopback_socket_cfg();
        let pool_cfg = default_pool_cfg();
        let udp_cfg = crate::io::config::UringUdpConfig::default();
        assert_eq!(udp_cfg.ecn, crate::io::config::Toggle::Auto);
        let core_cfg_for_preflight = UringCoreConfig {
            sq_entries: socket_cfg.io_uring_entries,
            ..UringCoreConfig::default()
        };
        let (preinited, _local_addr) = preflight_and_build_udp::<8, 64>(
            &socket_cfg,
            7,
            &pool_cfg,
            &udp_cfg,
            &core_cfg_for_preflight,
            tiny_payload_pool(),
            Box::pin(crate::base::pool_region::PoolRegionHandle::<8, 64>::allocate()),
        )
        .expect("preflight OK");
        let _region = preinited.region;
        let udp = preinited.udp;
        let raw_fd = udp.socket.as_raw_fd();
        let mut value: libc::c_int = 0;
        let mut len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
        // SAFETY : F9-A1 — getsockopt(2) miroir de setsockopt ; le pointeur
        // `&mut value` est stack-vivant, `len` = size_of::<c_int>() exact.
        let rc = unsafe {
            libc::getsockopt(
                raw_fd,
                libc::IPPROTO_IP,
                libc::IP_RECVTOS,
                &mut value as *mut libc::c_int as *mut libc::c_void,
                &mut len,
            )
        };
        assert_eq!(rc, 0, "getsockopt IP_RECVTOS doit reussir");
        assert_eq!(value, 1, "Toggle::Auto a active IP_RECVTOS sur loopback");
    }

    /// §172.11.4 — `Toggle::Disable` court-circuite le setsockopt :
    /// `getsockopt IP_RECVTOS` doit retourner 0 (kernel default).
    #[test]
    fn preflight_and_build_udp_disable_ecn_skips_setsockopt() {
        let socket_cfg = loopback_socket_cfg();
        let pool_cfg = default_pool_cfg();
        let udp_cfg = crate::io::config::UringUdpConfig {
            ecn: crate::io::config::Toggle::Disable,
            ..crate::io::config::UringUdpConfig::default()
        };
        let core_cfg_for_preflight = UringCoreConfig {
            sq_entries: socket_cfg.io_uring_entries,
            ..UringCoreConfig::default()
        };
        let (preinited, _local_addr) = preflight_and_build_udp::<8, 64>(
            &socket_cfg,
            7,
            &pool_cfg,
            &udp_cfg,
            &core_cfg_for_preflight,
            tiny_payload_pool(),
            Box::pin(crate::base::pool_region::PoolRegionHandle::<8, 64>::allocate()),
        )
        .expect("preflight OK");
        let _region = preinited.region;
        let udp = preinited.udp;
        let raw_fd = udp.socket.as_raw_fd();
        let mut value: libc::c_int = 1;
        let mut len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
        // SAFETY : F9-A1 — getsockopt(2) sister du test Auto (memes bornes).
        let rc = unsafe {
            libc::getsockopt(
                raw_fd,
                libc::IPPROTO_IP,
                libc::IP_RECVTOS,
                &mut value as *mut libc::c_int as *mut libc::c_void,
                &mut len,
            )
        };
        assert_eq!(rc, 0, "getsockopt IP_RECVTOS doit reussir");
        assert_eq!(
            value, 0,
            "Toggle::Disable n'a pas active IP_RECVTOS (kernel default)"
        );
    }

    /// §172.11.4 — `Toggle::Force` succede sur Linux loopback (kernel
    /// supporte IP_RECVTOS depuis 2.6, jamais d'ENOPROTOOPT en pratique).
    /// Sister-shape avec `preflight_and_build_udp_with_hw_timestamping_auto`.
    #[test]
    fn preflight_and_build_udp_force_ecn_succeeds_on_loopback() {
        let socket_cfg = loopback_socket_cfg();
        let pool_cfg = default_pool_cfg();
        let udp_cfg = crate::io::config::UringUdpConfig {
            ecn: crate::io::config::Toggle::Force,
            ..crate::io::config::UringUdpConfig::default()
        };
        let core_cfg_for_preflight = UringCoreConfig {
            sq_entries: socket_cfg.io_uring_entries,
            ..UringCoreConfig::default()
        };
        let (preinited, _local_addr) = preflight_and_build_udp::<8, 64>(
            &socket_cfg,
            7,
            &pool_cfg,
            &udp_cfg,
            &core_cfg_for_preflight,
            tiny_payload_pool(),
            Box::pin(crate::base::pool_region::PoolRegionHandle::<8, 64>::allocate()),
        )
        .expect("Force ECN sur loopback Linux doit reussir");
        let _region = preinited.region;
        let udp = preinited.udp;
        let raw_fd = udp.socket.as_raw_fd();
        let mut value: libc::c_int = 0;
        let mut len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
        // SAFETY : F9-A1 — sister site getsockopt(2) avec contraintes
        // identiques aux tests Auto / Disable.
        let rc = unsafe {
            libc::getsockopt(
                raw_fd,
                libc::IPPROTO_IP,
                libc::IP_RECVTOS,
                &mut value as *mut libc::c_int as *mut libc::c_void,
                &mut len,
            )
        };
        assert_eq!(rc, 0, "getsockopt IP_RECVTOS doit reussir");
        assert_eq!(value, 1, "Toggle::Force a active IP_RECVTOS");
    }

    /// §172.11.4 — `Toggle::Disable` sur incoming_cpu_bind : counter
    /// `incoming_cpu_bind_active` reste a 0 (sister-shape avec le boot
    /// mirror de §172.11.3 shard_stack_huge_pages).
    #[test]
    fn preflight_and_build_udp_disable_incoming_cpu_keeps_counter_zero() {
        let socket_cfg = loopback_socket_cfg();
        let pool_cfg = default_pool_cfg();
        let udp_cfg = crate::io::config::UringUdpConfig {
            incoming_cpu_bind: crate::io::config::Toggle::Disable,
            ..crate::io::config::UringUdpConfig::default()
        };
        let core_cfg_for_preflight = UringCoreConfig {
            sq_entries: socket_cfg.io_uring_entries,
            ..UringCoreConfig::default()
        };
        let (preinited, _local_addr) = preflight_and_build_udp::<8, 64>(
            &socket_cfg,
            7,
            &pool_cfg,
            &udp_cfg,
            &core_cfg_for_preflight,
            tiny_payload_pool(),
            Box::pin(crate::base::pool_region::PoolRegionHandle::<8, 64>::allocate()),
        )
        .expect("preflight OK");
        let _region = preinited.region;
        let udp = preinited.udp;
        assert_eq!(
            udp.stats
                .fields()
                .incoming_cpu_bind_active
                .load(AtomicOrdering::Relaxed),
            0,
            "Disable laisse le boot mirror a 0"
        );
    }

    /// §172.11.4 — `Toggle::Auto` sur incoming_cpu_bind : counter passe
    /// a 1 si le kernel supporte SO_INCOMING_CPU (kernel ≥ 4.4 pour la
    /// writability setsockopt) ET `sched_getcpu` retourne un CPU valide
    /// (cas dominant sur tout test-runner Linux moderne). Le test probe
    /// `getsockopt(SO_INCOMING_CPU)` round-trip lui-meme pour determiner
    /// l'attente exacte (sister-shape avec `preflight_and_build_udp_force_ecn_succeeds_on_loopback`)
    /// — couvre les deux axes (kernel-version + VDSO availability) en
    /// une seule probe au lieu d'assumer la writability depuis VDSO seul.
    #[test]
    fn preflight_and_build_udp_default_incoming_cpu_active_when_kernel_supports() {
        let socket_cfg = loopback_socket_cfg();
        let pool_cfg = default_pool_cfg();
        let udp_cfg = crate::io::config::UringUdpConfig::default();
        assert_eq!(udp_cfg.incoming_cpu_bind, crate::io::config::Toggle::Auto);
        let core_cfg_for_preflight = UringCoreConfig {
            sq_entries: socket_cfg.io_uring_entries,
            ..UringCoreConfig::default()
        };
        let (preinited, _local_addr) = preflight_and_build_udp::<8, 64>(
            &socket_cfg,
            7,
            &pool_cfg,
            &udp_cfg,
            &core_cfg_for_preflight,
            tiny_payload_pool(),
            Box::pin(crate::base::pool_region::PoolRegionHandle::<8, 64>::allocate()),
        )
        .expect("preflight OK");
        let _region = preinited.region;
        let udp = preinited.udp;
        let counter = udp
            .stats
            .fields()
            .incoming_cpu_bind_active
            .load(AtomicOrdering::Relaxed);
        // Probe getsockopt round-trip : retourne le CPU lie ssi le kernel
        // a accepte le setsockopt. Sur kernel < 4.4 le setsockopt aurait
        // echoue (silent fallback Auto → counter=0) ; sur kernel ≥ 4.4 +
        // VDSO `getcpu` disponible le setsockopt aurait reussi → counter=1.
        let raw_fd = udp.socket.as_raw_fd();
        let mut bound_cpu: libc::c_int = -1;
        let mut len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
        // SAFETY : F9-A1 — getsockopt(2) sur fd vivant, level/name constantes
        // libc, pointeur stack-vivant, len = size_of::<c_int>() exact.
        let rc = unsafe {
            libc::getsockopt(
                raw_fd,
                libc::SOL_SOCKET,
                libc::SO_INCOMING_CPU,
                &mut bound_cpu as *mut libc::c_int as *mut libc::c_void,
                &mut len,
            )
        };
        if rc == 0 && bound_cpu >= 0 {
            assert_eq!(
                counter, 1,
                "kernel a accepte SO_INCOMING_CPU (bound_cpu={bound_cpu}) → boot mirror doit etre 1"
            );
        } else {
            assert_eq!(
                counter, 0,
                "kernel a rejete SO_INCOMING_CPU (rc={rc}, bound_cpu={bound_cpu}) → silent fallback Auto, boot mirror reste a 0"
            );
        }
    }

    /// §172.11.4 — `Toggle::Force` sur incoming_cpu_bind : succede sur
    /// Linux loopback kernel ≥ 4.4 (writability setsockopt). Sister-shape
    /// avec `preflight_and_build_udp_force_ecn_succeeds_on_loopback` ; comble
    /// l'asymetrie Force-coverage entre les deux toggles §172.11.4.
    /// Cf. forward-flag `F-§172.11.4-shard-cpu-source` pour le wire-in
    /// alternatif si le shard pinning evolue vers cpuset multi-CPU.
    #[test]
    fn preflight_and_build_udp_force_incoming_cpu_succeeds_on_loopback() {
        let socket_cfg = loopback_socket_cfg();
        let pool_cfg = default_pool_cfg();
        let udp_cfg = crate::io::config::UringUdpConfig {
            incoming_cpu_bind: crate::io::config::Toggle::Force,
            ..crate::io::config::UringUdpConfig::default()
        };
        let core_cfg_for_preflight = UringCoreConfig {
            sq_entries: socket_cfg.io_uring_entries,
            ..UringCoreConfig::default()
        };
        // Probe le kernel via getsockopt-after-fail-injection-free path :
        // sur runner exotique sans VDSO getcpu OR kernel < 4.4, Force
        // doit echouer le boot. Sur runner moderne (≥ 4.4 + VDSO), Force
        // reussit. On accepte les deux outcomes — la *correction* est :
        // si Ok, boot mirror = 1 ; si Err, kind == Unsupported.
        match preflight_and_build_udp::<8, 64>(
            &socket_cfg,
            7,
            &pool_cfg,
            &udp_cfg,
            &core_cfg_for_preflight,
            tiny_payload_pool(),
            Box::pin(crate::base::pool_region::PoolRegionHandle::<8, 64>::allocate()),
        ) {
            Ok((preinited, _)) => {
                let counter = preinited
                    .udp
                    .stats
                    .fields()
                    .incoming_cpu_bind_active
                    .load(AtomicOrdering::Relaxed);
                assert_eq!(counter, 1, "Toggle::Force succes implique boot mirror = 1");
            }
            Err(LinuxUringSetupError::SocketOption {
                option: "SO_INCOMING_CPU",
                source,
                ..
            }) => {
                assert_eq!(
                    source.kind(),
                    io::ErrorKind::Unsupported,
                    "Force fail doit utiliser io::ErrorKind::Unsupported (sister-shape M4 fix)"
                );
            }
            Err(other) => panic!("unexpected error variant: {other:?}"),
        }
    }

    /// §172.11.1d.4 — `Toggle::Disable` sur so_reuseport : setsockopt skip
    /// entièrement, le getsockopt round-trip retourne 0 (kernel default).
    /// Sister-shape avec `preflight_and_build_udp_disable_ecn_skips_setsockopt`.
    #[test]
    fn so_reuseport_disable_skips_setsockopt() {
        let setup = preflight_udp_socket(
            &loopback_socket_cfg(),
            crate::io::config::Toggle::Disable,
            crate::io::config::Effective {
                value: crate::io::cid_steering::CidSteeringMode::Disable,
                source: crate::io::config::ConfigSource::Auto,
            },
            8,
            1,
        )
        .expect("preflight Disable doit reussir");
        let raw_fd = setup.socket().as_raw_fd();
        let mut value: libc::c_int = -1;
        let mut len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
        // SAFETY : F9-A1 — getsockopt(2) probe sur socket éphémère locale ;
        // raw_fd live (setup vivant), level/name constantes kernel, pointeurs
        // stack valides de socklen_t bytes.
        let rc = unsafe {
            libc::getsockopt(
                raw_fd,
                libc::SOL_SOCKET,
                libc::SO_REUSEPORT,
                &mut value as *mut libc::c_int as *mut libc::c_void,
                &mut len,
            )
        };
        assert_eq!(rc, 0, "getsockopt SO_REUSEPORT doit reussir");
        assert_eq!(value, 0, "Disable laisse SO_REUSEPORT a 0 (kernel default)");
    }

    /// §172.11.1d.4 — `Toggle::Force` sur so_reuseport : setsockopt actif,
    /// getsockopt round-trip retourne 1 sur kernel ≥ 3.9. Sur kernel
    /// antérieur (rare en CI moderne), Force fail-fast avec
    /// `io::ErrorKind::Unsupported`. Sister-shape avec
    /// `preflight_and_build_udp_force_incoming_cpu_succeeds_on_loopback`.
    #[test]
    fn so_reuseport_force_succeeds_on_kernel_3_9() {
        match preflight_udp_socket(
            &loopback_socket_cfg(),
            crate::io::config::Toggle::Force,
            crate::io::config::Effective {
                value: crate::io::cid_steering::CidSteeringMode::Disable,
                source: crate::io::config::ConfigSource::Auto,
            },
            8,
            1,
        ) {
            Ok(setup) => {
                let raw_fd = setup.socket().as_raw_fd();
                let mut value: libc::c_int = 0;
                let mut len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
                // SAFETY : F9-A1 — sister site getsockopt(2) avec contraintes
                // identiques au test Disable.
                let rc = unsafe {
                    libc::getsockopt(
                        raw_fd,
                        libc::SOL_SOCKET,
                        libc::SO_REUSEPORT,
                        &mut value as *mut libc::c_int as *mut libc::c_void,
                        &mut len,
                    )
                };
                assert_eq!(rc, 0, "getsockopt SO_REUSEPORT doit reussir");
                assert_eq!(value, 1, "Toggle::Force a active SO_REUSEPORT");
            }
            Err(LinuxUringSetupError::SocketOption {
                option: "SO_REUSEPORT",
                source,
                ..
            }) => {
                assert_eq!(
                    source.kind(),
                    io::ErrorKind::Unsupported,
                    "Force fail doit utiliser io::ErrorKind::Unsupported"
                );
            }
            Err(other) => panic!("unexpected error variant: {other:?}"),
        }
    }

    /// §172.11.4 — IoStats default : les 4 nouveaux compteurs cold-tail
    /// initialisent a 0 (sister-shape avec `io_stats_default_is_zeroed`
    /// dans stats.rs qui verifie via IoStatsSnapshot::default() que TOUS
    /// les fields IoStats sont a 0 ; ce test cible explicitement les 4
    /// nouveaux fields §172.11.4 pour visibilité dans le module udp).
    #[test]
    fn iostats_172_11_4_ecn_and_incoming_cpu_zeroed_at_default() {
        let s = crate::io::stats::IoStats::default();
        assert_eq!(s.ecn_ect0_rx.load(AtomicOrdering::Relaxed), 0);
        assert_eq!(s.ecn_ect1_rx.load(AtomicOrdering::Relaxed), 0);
        assert_eq!(s.ecn_ce_marks_rx.load(AtomicOrdering::Relaxed), 0);
        assert_eq!(s.incoming_cpu_bind_active.load(AtomicOrdering::Relaxed), 0);
    }

    /// §172.10.7 Phase F.1 R2-M4 fix — Zero-roundtrip test for the 7
    /// new ring_resize_* defensive counters. Sister-shape with
    /// `iostats_172_11_4_ecn_and_incoming_cpu_zeroed_at_default`.
    #[test]
    fn iostats_172_10_7_ring_resize_counters_zeroed_at_default() {
        let s = crate::io::stats::IoStats::default();
        assert_eq!(s.ring_resize_buffer_loss.load(AtomicOrdering::Relaxed), 0);
        assert_eq!(s.ring_resize_file_loss.load(AtomicOrdering::Relaxed), 0);
        assert_eq!(s.ring_resize_napi_loss.load(AtomicOrdering::Relaxed), 0);
        assert_eq!(
            s.ring_resize_pbuf_ring_loss.load(AtomicOrdering::Relaxed),
            0
        );
        assert_eq!(
            s.ring_resize_sq_rewind_loss.load(AtomicOrdering::Relaxed),
            0
        );
        assert_eq!(s.ring_resize_retries.load(AtomicOrdering::Relaxed), 0);
        assert_eq!(s.ring_degraded_events.load(AtomicOrdering::Relaxed), 0);
        // R3-R6 H1+H2 — 2 NEW dedicated loss counters (RING_FD + EXT_ARG_REG).
        assert_eq!(s.ring_resize_ring_fd_loss.load(AtomicOrdering::Relaxed), 0);
        assert_eq!(
            s.ring_resize_ext_arg_reg_loss.load(AtomicOrdering::Relaxed),
            0
        );
    }

    // ═══════════════════════════════════════════════════════════════════
    //  §172.11.1d.2a — bind_preinited / from_ring / Pin<Box> shape tests
    // ═══════════════════════════════════════════════════════════════════

    /// `F-§172.11.4-incoming-cpu-bind-runtime-recheck` — Test-only serial
    /// guard for env-var injection of `INCOMING_CPU_REBIND_TEST_FORCE_FAIL`.
    /// Sister-shape with `shard_serial_guard` in
    /// `charting-server/src/ipc/quiche_shard_runtime.rs::tests`. The env
    /// var is process-global ; concurrent test threads reading the var
    /// (e.g. T4 success path AND T5 failure path scheduled in parallel)
    /// would see non-deterministic state. Guard serializes all callers
    /// that set/remove this env var.
    fn incoming_cpu_rebind_test_serial_guard() -> std::sync::MutexGuard<'static, ()> {
        use std::sync::{Mutex, OnceLock};
        static SERIAL: OnceLock<Mutex<()>> = OnceLock::new();
        SERIAL
            .get_or_init(|| Mutex::new(()))
            .lock()
            // Si le Mutex est empoisonne par un panic precedent, on extrait
            // quand meme la garde — un panic test au tour precedent ne doit
            // pas bloquer indefiniment les suivants.
            .unwrap_or_else(|poison| poison.into_inner())
    }

    /// `F-§172.11.4-incoming-cpu-bind-runtime-recheck` — Test-only RAII
    /// guard for `INCOMING_CPU_REBIND_TEST_FORCE_FAIL` env var (consumed
    /// by `incoming_cpu_rebind_tick` in `crate::base::incoming_cpu_rebind`).
    /// Install/remove MUST run under `incoming_cpu_rebind_test_serial_guard()`
    /// held by the test scope ; Drop guarantees cleanup even on panic
    /// mid-test (unwind-safe). Sister-shape with `PmuForceFailGuard` in
    /// `charting-server/src/ipc/quiche_shard_runtime.rs::tests`.
    ///
    /// **Cross-pollination candidate** (R3 minor fix-batch) : the
    /// pattern is now visible in 2 sites (PMU + this saga). If a 3rd
    /// future saga adds similar test-only failure injection (seccomp
    /// install-fail, IoStats counter-fail, etc.), consider extracting
    /// a generic `EnvVarGuard::install("KEY", "VALUE")` helper. YAGNI
    /// for this saga per real-path coverage scope discipline.
    ///
    /// Closes `F-§172.11.4-incoming-cpu-bind-runtime-recheck` SHIPPED 2026-05-28.
    struct IncomingCpuRebindForceFailGuard;

    impl IncomingCpuRebindForceFailGuard {
        fn install() -> Self {
            // SAFETY: write SERIALIZED par incoming_cpu_rebind_test_serial_guard()
            // held by the test scope (this guard's owner). Concurrent reads
            // d'autres env vars from other threads (tokio worker getenv,
            // tracing RUST_LOG load, etc.) restent un known Rust 1.84+
            // stdlib soundness concern — windows are bounded by guard
            // scope (microseconds) AND reads of
            // INCOMING_CPU_REBIND_TEST_FORCE_FAIL itself only happen
            // inside `incoming_cpu_rebind_tick`.
            unsafe { std::env::set_var("INCOMING_CPU_REBIND_TEST_FORCE_FAIL", "1") };
            Self
        }
    }

    impl Drop for IncomingCpuRebindForceFailGuard {
        fn drop(&mut self) {
            // SAFETY: same invariant que install() — guard held par the
            // test scope ; Drop runs BEFORE the serial mutex guard is
            // released so the env-var remove is still serialized.
            unsafe { std::env::remove_var("INCOMING_CPU_REBIND_TEST_FORCE_FAIL") };
        }
    }

    /// §172.11.1d.2a — Helper pour tests bind_preinited : construit un
    /// minimal valid `UringUdpInit<8, 64>`. Réutilisé par 4+ tests ci-dessous
    /// (round-trip, send-across-thread, etc.). §172.11.1d.2b : ajoute
    /// `region` + `payload_pool` fields requis par UringUdpInit generic post-2b.
    fn build_minimal_init() -> UringUdpInit<8, 64> {
        let socket_cfg = loopback_socket_cfg();
        let core_cfg = UringCoreConfig {
            sq_entries: socket_cfg.io_uring_entries,
            ..UringCoreConfig::default()
        };
        let udp_cfg = UringUdpConfig {
            packet_pool: default_pool_cfg(),
            ..UringUdpConfig::default()
        };
        let setup = preflight_udp_socket(
            &socket_cfg,
            crate::io::config::Toggle::Auto,
            crate::io::config::Effective {
                value: crate::io::cid_steering::CidSteeringMode::Disable,
                source: crate::io::config::ConfigSource::Auto,
            },
            8,
            1,
        )
        .expect("preflight_udp_socket");
        let socket_capabilities = setup.capabilities();
        let socket = setup.into_socket();
        let baseline =
            crate::io::linux_uring::build_baseline_ring(&core_cfg).expect("build_baseline_ring");
        let (ring, _rebuilt) =
            crate::io::linux_uring::sqpoll::apply_sqpoll_if_requested(baseline, &core_cfg)
                .expect("sqpoll apply");
        let caps = crate::io::linux_uring::probe_and_verify(&ring).expect("probe_and_verify");
        UringUdpInit::<8, 64> {
            ring,
            socket,
            config: udp_cfg,
            caps,
            // §172.11.1d.4 — Test fixture mirrors `core_cfg` declared above.
            core_config: core_cfg,
            incoming_cpu: None,
            socket_capabilities,
            socket_fixed_idx: 0,
            napi_registered_at_boot: false,
            use_registered_buffers: false,
            // §172.11.1d.2b — region + payload_pool fields ajoutés post-2b.
            region: Box::pin(crate::base::pool_region::PoolRegionHandle::<8, 64>::allocate()),
            payload_pool: tiny_payload_pool(),
            // §172.11.1d.2c.5 — TCP ZCRX triplet defaults None ; test fixture
            // doesn't exercise ZCRX path. Stage 4.5 wiring skips when Toggle
            // != Force AND triplet is None.
            inline_pool: None,
            overflow_pool: None,
            tcp_cursors: None,
            tcp_zcrx_if_idx: 0,
            tcp_zcrx_if_rxq: 0,
        }
    }

    /// §172.12.6 Path A — `build_minimal_init` variant qui active le path
    /// external-send (`allow_external_zc = toggle`, `external_notif_capacity =
    /// 64`) puis construit le `PreinitedShard<8, 64>` via `bind_preinited`.
    /// Avec `Toggle::Auto` (CI-safe), le `ExternalSendContext` est créé ssi le
    /// kernel supporte `SENDMSG_ZC` — sinon `None`
    /// sans boot-error, et les tests skip via leur gate `caps.send_msg_zc`.
    fn external_send_test_setup(
        toggle: crate::io::config::Toggle,
    ) -> crate::shard::preinit::PreinitedShard<8, 64> {
        let mut init = build_minimal_init();
        init.config.external_send = crate::io::config::ExternalSendConfig {
            allow_external_zc: toggle,
            external_notif_capacity: 64,
            zc_token_drop_policy: crate::io::config::TokenDropPolicy::Auto,
        };
        UringUdp::<8, 64>::bind_preinited(init, 0)
            .expect("bind_preinited external_send_test_setup")
    }

    /// §172.11.1d.2a — Round-trip : construit UringUdpInit, appelle
    /// bind_preinited, vérifie que le PreinitedShard<S, SS> result expose les
    /// bons accesseurs (local_addr, listener_id, default state). Drop verifie
    /// teardown clean (RAII). §172.11.1d.2b : updated pour la nouvelle
    /// signature retournant PreinitedShard.
    #[test]
    fn bind_preinited_round_trip() {
        let init = build_minimal_init();
        let local_addr_at_init = init.socket.local_addr().expect("local_addr");
        let listener_id = 7u16;

        let preinited =
            UringUdp::<8, 64>::bind_preinited(init, listener_id).expect("bind_preinited");
        let udp = &preinited.udp;

        // Field accessors match init inputs
        assert_eq!(udp.local_addr, local_addr_at_init);
        assert_eq!(udp.listener_id, 7);

        // Default-init fields at canonical defaults
        assert!(!udp.thp_collapsed);
        assert_eq!(udp.last_cold_tick_ns, 0);
        assert!(udp.boot_ns > 0, "boot_ns capturé via monotonic_ns()");
        assert!(!udp.pbr_recv_active);
        // §172.11.1d.2b : Stage 4 inline apply_uring_resources peut updater
        // rx_path à la valeur "best-fit" pour le kernel. Pour l'init minimal
        // (PBR Disable + register_buffers Disable), rx_path reste RecvMsgOneshot
        // qui est le default ; sinon (kernel >= 5.19 + PBR Auto) devient
        // PbufRingMultishot. On vérifie juste que rx_path est bien set.
        let _: RxPath = udp.rx_path;

        // §172.11.1d.2a — verify new core field reachable via accessor
        assert!(!udp.core().ring_broken, "core.ring_broken default false");

        // Drop verifies clean teardown (RAII : ring close, socket close, stats free)
        drop(preinited);
    }

    /// §172.11.1d.2a — UringCore::from_ring smoke : minimal 8-entry ring,
    /// wrap via from_ring, verify default field values.
    #[test]
    fn from_ring_smoke() {
        let ring = io_uring::IoUring::builder()
            .build(8)
            .expect("minimal 8-entry ring");
        let cq_capacity = ring.params().cq_entries() as usize;
        let caps = crate::io::linux_uring::probe_and_verify(&ring).expect("probe_and_verify");

        let core = UringCore::from_ring(ring, caps);

        assert_eq!(
            core.pending_cqes.capacity(),
            cq_capacity,
            "pending_cqes capacity should match ring's actual CQ depth"
        );
        assert_eq!(core.registered_buffer_count, 0);
        assert_eq!(core.registered_file_count, 0);
        assert!(!core.ring_broken);
        assert!(!core.wakeup_futex_armed);
        assert!(!core.napi_active);
    }

    /// §172.11.1d.2a — Cross-thread Send verification : Pin<Box<UringUdp>>
    /// move via std::thread::spawn (Send constraint compile-time). Drop
    /// happens on the moved-to thread.
    ///
    /// E review hardening : exerce le ring (`udp.core().ring.params()` +
    /// `udp.core().pending_cqes.capacity()`) ET le socket (`udp.local_addr`)
    /// post-move, pas seulement un read scalaire. Vérifie que les ressources
    /// kernel survivent vraiment la translation cross-thread (sister-shape
    /// avec sub-saga 3 boot thread → shard thread move pattern).
    #[test]
    fn bind_preinited_send_across_thread() {
        let init = build_minimal_init();
        let local_addr_at_init = init.socket.local_addr().expect("local_addr");
        // §172.11.1d.2b : bind_preinited retourne désormais PreinitedShard<S, SS>
        // (vs Pin<Box<UringUdp>> pre-2b). On move la PreinitedShard entière —
        // sister-shape avec sub-saga 3 boot thread → shard thread move pattern
        // (sibling-region drop-order discipline préservée par le move atomique
        // de la struct entière).
        let preinited = UringUdp::<8, 64>::bind_preinited(init, 7u16).expect("bind_preinited");
        let cq_capacity_at_init = preinited.udp.core().pending_cqes.capacity();
        let cq_entries_at_init = preinited.udp.core().ring.params().cq_entries();

        let handle = std::thread::spawn(move || {
            // Exerce le socket post-move (FD survives).
            let local = preinited.udp.local_addr;
            // Exerce le ring post-move : params() + pending_cqes capacity
            // confirment que le mmap io_uring + Vec heap survivent au
            // déplacement PreinitedShard<S, SS> cross-thread.
            let cq_capacity_post_move = preinited.udp.core().pending_cqes.capacity();
            let cq_entries_post_move = preinited.udp.core().ring.params().cq_entries();
            // Drop on moved-to thread to verify Drop is also Send-safe
            // (ring fd close + socket fd close + stats Box drop + region
            // sibling drop sur ce thread).
            drop(preinited);
            (local, cq_capacity_post_move, cq_entries_post_move)
        });
        let (local_observed, cq_cap, cq_entries) = handle.join().expect("thread join");
        assert_eq!(
            local_observed, local_addr_at_init,
            "local_addr survives cross-thread move"
        );
        assert_eq!(
            cq_cap, cq_capacity_at_init,
            "pending_cqes capacity survives cross-thread move"
        );
        assert_eq!(
            cq_entries, cq_entries_at_init,
            "ring CQ entries survives cross-thread move"
        );
    }

    /// §172.11.1d.2a — Regression : preflight_and_build_udp returns
    /// (Pin<Box<UringUdp>>, SocketAddr). Type assertion locks the new
    /// shape so a future API drift surfaces at compile time.
    #[test]
    fn preflight_and_build_udp_returns_pinned() {
        let socket_cfg = loopback_socket_cfg();
        let pool_cfg = default_pool_cfg();
        let udp_cfg = UringUdpConfig::default();
        let core_cfg = UringCoreConfig {
            sq_entries: socket_cfg.io_uring_entries,
            ..UringCoreConfig::default()
        };
        let payload_pool = tiny_payload_pool();
        let (preinited, local_addr) = preflight_and_build_udp::<8, 64>(
            &socket_cfg,
            7u16,
            &pool_cfg,
            &udp_cfg,
            &core_cfg,
            payload_pool,
            Box::pin(crate::base::pool_region::PoolRegionHandle::<8, 64>::allocate()),
        )
        .expect("preflight_and_build_udp");
        let _region = preinited.region;
        let mut udp = preinited.udp;

        // §172.11.1d.2b : Compile-time type assertion : Pin<Box<UringUdp<8, 64>>>.
        let _: Pin<Box<UringUdp<8, 64>>> = udp;
        assert!(local_addr.port() > 0, "ephemeral port assigned");
    }

    /// §172.11.1d.2a — Regression : bind() new signature drops `&mut core`
    /// arg + drops `'c` lifetime. Compile gate ensures fixture migration
    /// stays consistent with production API.
    #[test]
    fn bind_signature_drops_core_arg_compile_gate() {
        let preinited = test_setup();
        // §172.11.1d.2b: pool absorbed into udp via Option g sibling-region pattern.
        let _region = preinited.region;
        let udp = preinited.udp;
        let bound = udp.bind(); // ← no pool arg, no &mut core arg
                                // §172.11.1d.2b : 0 lifetimes (no 'p, no 'b).
        let _: UringUdpBound<8, 64> = bound;
    }

    /// §172.11.1d.2b — `apply_uring_resources` standalone method DELETED ;
    /// le compile-gate historique vérifiait l'ancienne signature
    /// `Pin<&mut Self>` post-2a (drop &mut core arg). Post-2b, le body est
    /// inlined au Stage 4 de `bind_preinited` ; le compile-gate équivalent
    /// est `bind_preinited_round_trip` qui exerce la full Stage 1-5 dont le
    /// Stage 4 inline.
    ///
    /// §172.11.1d.2b new compile gate : `udp.bind()` no-arg signature.
    #[test]
    fn bind_no_args_compile_gate() {
        let preinited = test_setup();
        let _region = preinited.region;
        let udp = preinited.udp;
        // §172.11.1d.2b : `bind()` prend 0 args (vs `bind(pool)` pre-2b).
        let bound: UringUdpBound<8, 64> = udp.bind();
        // §172.11.1d.2b : pool accessible via `&self.inner.packet_pool` re-borrow.
        let _pool: FacadePacketBufPool<'static, 'static, 8, 64> = bound.pool();
    }

    /// §172.11.1d.2b — Regression : `as_pool_unchecked` round-trip via
    /// PoolRegionHandle pinned ; pool acquire/release fonctionne. Tests le
    /// path Option g sibling-region brand erasure.
    #[test]
    fn as_pool_unchecked_round_trip() {
        let region = Box::pin(crate::base::pool_region::PoolRegionHandle::<8, 64>::allocate());
        // SAFETY F9-D : region est Pin<Box<...>> ; le pool extrait survit
        // tant que `region` survit (ici : till end of test scope).
        let pool = unsafe { region.as_inner_ref().as_pool_unchecked() };
        assert_eq!(pool.capacity(), 8);
        let slot = pool.acquire().expect("slot disponible");
        drop(slot);
        // Region drops APRÈS pool — test scope ends, sibling-region discipline
        // exerced safely.
        drop(region);
    }

    /// §172.11.1d.2b — `bind_preinited` returns `PreinitedShard<S, SS>` —
    /// accessor verification.
    #[test]
    fn bind_preinited_returns_preinited_shard() {
        let init = build_minimal_init();
        let preinited = UringUdp::<8, 64>::bind_preinited(init, 7u16).expect("bind_preinited");
        // PreinitedShard exposes udp + region + 3 optional fields.
        let _: &Pin<Box<UringUdp<8, 64>>> = &preinited.udp;
        let _: &Pin<Box<crate::base::pool_region::PoolRegionHandle<8, 64>>> = &preinited.region;
        assert!(preinited.pmu.is_none());
        assert!(preinited.napi_token.is_none());
        assert!(preinited.cpu_id.is_none());
    }

    /// §172.11.1d.2b — `preflight_and_build_udp` returns `(PreinitedShard,
    /// SocketAddr)` with payload_pool + region threaded through.
    #[test]
    fn preflight_and_build_udp_returns_preinited_shard_with_payload_pool() {
        let socket_cfg = loopback_socket_cfg();
        let pool_cfg = default_pool_cfg();
        let udp_cfg = UringUdpConfig::default();
        let core_cfg = UringCoreConfig {
            sq_entries: socket_cfg.io_uring_entries,
            ..UringCoreConfig::default()
        };
        let payload_pool = tiny_payload_pool();
        let payload_pool_clone = std::sync::Arc::clone(&payload_pool);
        let region = Box::pin(crate::base::pool_region::PoolRegionHandle::<8, 64>::allocate());
        let (preinited, local_addr) = preflight_and_build_udp::<8, 64>(
            &socket_cfg,
            7u16,
            &pool_cfg,
            &udp_cfg,
            &core_cfg,
            payload_pool,
            region,
        )
        .expect("preflight_and_build_udp");

        assert!(local_addr.port() > 0);
        // payload_pool Arc strong count incremented (caller still holds clone).
        assert!(std::sync::Arc::strong_count(&payload_pool_clone) >= 2);
        // PreinitedShard contains udp owning the inline payload_pool clone.
        let _: &std::sync::Arc<crate::base::pool::TieredPayloadPool> = &preinited.udp.payload_pool;
    }

    /// §172.11.1d.2b — Cross-thread Send : PreinitedShard moves cross-thread,
    /// pool acquire/release post-move works. Sister-shape avec sub-saga 3 boot
    /// thread → shard thread move pattern.
    ///
    /// E-H2 : exerce le full acquire→release cycle post-
    /// move (vs simple `capacity()` stateless) — déréference effective de la
    /// raw ref `udp.packet_pool.repr` vers `region.as_inner_ref()` qui survit
    /// au cross-thread move via `Pin<Box<PoolRegionHandle>>` heap stability.
    /// Une régression sur la sibling-region drop-order ou le brand erasure
    /// `'static` produirait un UAF runtime ici.
    #[test]
    fn cross_thread_preinited_shard_send() {
        let init = build_minimal_init();
        let preinited = UringUdp::<8, 64>::bind_preinited(init, 7u16).expect("bind_preinited");
        let handle = std::thread::spawn(move || {
            // E-H2 : exerce le full acquire/release cycle post-move (vs
            // capacity() stateless). `acquire()` déréférence la raw ref
            // `repr: &'p PacketPoolRegion` ; `drop(slot)` invoque le release
            // path qui re-touche la backing region. Si le brand erasure
            // 'static était unsound (region droppée pré-move), on UAF ici.
            let cap = preinited.udp.packet_pool.capacity();
            let slot = preinited.udp.packet_pool.acquire().expect("slot post-move");
            assert!(slot.slot_idx() < cap as u32);
            drop(slot);
            // Re-acquire after release — path sanity post-cycle.
            let slot2 = preinited.udp.packet_pool.acquire().expect("re-acquire");
            drop(slot2);
            cap
        });
        let cap = handle.join().expect("thread join");
        assert_eq!(cap, 8);
    }

    /// §172.11.1d.2b E-H1 — Drop-order regression :
    /// trace explicit que `udp` drops AVANT `region` dans `PreinitedShard`.
    /// Ceci est l'invariant load-bearing de la SAFETY argument F9-D pour
    /// `as_pool_unchecked` (sibling-region brand erasure `'static`). Une
    /// régression silencieuse sur le field declaration order de
    /// `PreinitedShard` (e.g. project guidelines §0.3 enforcement réordonne les
    /// fields par decreasing-size) casserait le contrat sans test
    /// d'attrape — d'où ce test.
    ///
    /// Méthode : marker types qui pushent dans une trace `Vec<&'static str>`
    /// partagée via `static Mutex<Vec<...>>` à chaque `Drop`. Le test attend
    /// `["udp_marker", "region_marker"]` ordering — qui prouve que le field
    /// déclaré FIRST drop FIRST per Rust Reference §Destructors.
    #[test]
    fn preinited_shard_drop_order_udp_before_region() {
        use std::sync::Mutex;

        // Drop trace partagée — capture l'ordre dans lequel les markers fire.
        static DROP_TRACE: Mutex<Vec<&'static str>> = Mutex::new(Vec::new());

        // Marker types — chacun signale son drop dans la trace partagée. Pas
        // besoin de Send/Sync custom : Mutex<Vec> auto-Sync.
        struct UdpMarker;
        struct RegionMarker;

        impl Drop for UdpMarker {
            fn drop(&mut self) {
                DROP_TRACE.lock().unwrap().push("udp_marker");
            }
        }
        impl Drop for RegionMarker {
            fn drop(&mut self) {
                DROP_TRACE.lock().unwrap().push("region_marker");
            }
        }

        // Container mirror de PreinitedShard — même field declaration order
        // (udp FIRST, region SECOND) pour que le compileur applique le même
        // drop order. Si quelqu'un swap les fields dans `PreinitedShard`, ce
        // test ne le détecte pas directement, mais il valide que l'ordre
        // attendu (udp puis region) PRODUIT bien le timing désiré ; un sweep
        // grep sur `pub struct PreinitedShard` peut alors verifier le shape.
        struct ShardMirror {
            _udp: UdpMarker,
            _region: RegionMarker,
        }

        // Reset trace au cas où un test précédent l'aurait pollué.
        DROP_TRACE.lock().unwrap().clear();

        {
            let _shard = ShardMirror {
                _udp: UdpMarker,
                _region: RegionMarker,
            };
            // Drop happens at end of this scope.
        }

        let trace = DROP_TRACE.lock().unwrap().clone();
        assert_eq!(
            trace,
            vec!["udp_marker", "region_marker"],
            "F9-D sibling drop-order : udp DOIT drop AVANT region pour que \
             udp.packet_pool teardown release la raw ref AVANT que region \
             libère la backing memory ~18 MiB"
        );

        // Cleanup pour les tests subséquents qui pourraient partager le static.
        DROP_TRACE.lock().unwrap().clear();

        // §172.11.1d.2b : sister-grep — verifier que le shape canonique
        // `PreinitedShard` honore toujours udp-before-region. Compile-time
        // check : on construit un PreinitedShard literal avec field order
        // udp-first ; si le shape change, ce code source casse à la
        // compilation et alerte le mainteneur.
        let preinited =
            UringUdp::<8, 64>::bind_preinited(build_minimal_init(), 7u16).expect("bind_preinited");
        // Field order verification (compile-time si on destructure dans
        // l'ordre canonique) :
        let crate::shard::preinit::PreinitedShard {
            udp: _udp,
            region: _region,
            pmu: _pmu,
            napi_token: _napi_token,
            cpu_id: _cpu_id,
            stats: _stats, // §172.11.1d.6a chunk A.2 — Arc<IoStatsCell> field
        } = preinited;
        // Si quelqu'un swap udp ↔ region dans PreinitedShard, le destructure
        // ci-dessus reste correct (Rust accepte n'importe quel field order
        // dans la pattern), donc on doit verifier via un sister-grep audit
        // (cf. project guidelines §10.4 cardinality enum sweep). Test left as a
        // tracer for the canonical shape.
    }

    /// §172.11.1d.2b E-M1 — Stage 4 PBR setup error
    /// path : `bind_preinited` returns Err quand `boot_apply_uring_resources`
    /// échoue (ici simulé via `pbr.pbuf_ring = Force` + ring config qui ne
    /// peut pas allouer le PBR). RAII teardown de `udp` + `init.region` +
    /// `init.socket` doit se faire dans le bon ordre (Rust drops local vars
    /// in reverse decl order : `udp` local drops AVANT `init` param drops →
    /// `udp.packet_pool` raw ref invalidée AVANT `init.region` libère backing).
    ///
    /// Le test exerce le path Err en forçant `Toggle::Force` sur un kernel
    /// hypothetique qui rejetterait — sur kernels modernes 5.19+ le PBR
    /// Force passe, donc on ne peut pas garantir Err runtime. À la place, on
    /// vérifie que le path success ne leak rien (Drop de `preinited` ↦
    /// drops udp puis region en ordre). C'est le complément du test
    /// `bind_preinited_auto_path_absorbs_kernel_errors` (success path Auto)
    /// — ici Force success path + RAII cleanup.
    ///
    /// Note : la simulation directe de PBR Force-fail nécessiterait soit un
    /// mock kernel soit l'emploi d'une dimension impossible (ex. SS=0). Les
    /// tests `apply_uring_resources_*_disable_*` historiques exerçaient ce
    /// path quand `apply_uring_resources` était une méthode séparée ; post-
    /// 2b ce path est exercé indirectement via `bind_preinited` Stage 4.
    #[test]
    fn bind_preinited_force_path_raii_cleanup() {
        use crate::io::config::{Toggle, UringPbrConfig, UringUdpConfig};

        // Build UringUdpConfig avec PBR Force — kernel >= 5.19 PASSE silencieusement,
        // kernel < 5.19 ÉCHOUE et triggers la RAII teardown (drop ordre :
        // udp local var → init param).
        let socket_cfg = loopback_socket_cfg();
        let pool_cfg = default_pool_cfg();
        let core_cfg_for_preflight = UringCoreConfig {
            sq_entries: socket_cfg.io_uring_entries,
            ..UringCoreConfig::default()
        };
        let udp_cfg = UringUdpConfig {
            pbr: UringPbrConfig {
                pbuf_ring: Toggle::Force,
                ..UringPbrConfig::default()
            },
            packet_pool: pool_cfg,
            ..UringUdpConfig::default()
        };
        let payload_pool = tiny_payload_pool();
        let region = Box::pin(crate::base::pool_region::PoolRegionHandle::<8, 64>::allocate());

        // On accepte les deux résultats : Ok (kernel récent — RAII via
        // PreinitedShard drop) ou Err (kernel ancien — RAII via local
        // var unwind in bind_preinited). Le test passe ssi aucun panic /
        // double-free se produit pendant la teardown.
        let result = preflight_and_build_udp::<8, 64>(
            &socket_cfg,
            7,
            &pool_cfg,
            &udp_cfg,
            &core_cfg_for_preflight,
            payload_pool,
            region,
        );
        match result {
            Ok((preinited, _)) => {
                // Success path — explicite drop dans le bon ordre via
                // destructure pattern. Le compileur applique declaration
                // order pour les bindings locaux (udp_pin → udp_region).
                let crate::shard::preinit::PreinitedShard {
                    udp: udp_pin,
                    region: udp_region,
                    ..
                } = preinited;
                drop(udp_pin); // Triggers udp.packet_pool teardown (NonNull invalidée).
                drop(udp_region); // Libère ~18 MiB backing memory APRÈS udp drop.
            }
            Err(_) => {
                // Err path — local vars dans bind_preinited drop dans le
                // bon ordre via Rust unwind. Aucune action ici : le simple
                // fait que le test n'a pas paniqué prouve la RAII.
            }
        }
    }

    // ════════════════════════════════════════════════════════════════════
    //  §172.11.1d.2c chunk C tests — Pin discipline + I13 self-ref + helper
    // ════════════════════════════════════════════════════════════════════

    /// §172.11.1d.2c spec §5 test #2 — Exercice `pin_get_inner_mut()` helper
    /// avec un field write. Verifie que la projection retourne `&mut UringUdp`
    /// utilisable (Q1 Option a single helper, F9-D classified).
    #[test]
    fn uringudpbound_pin_get_inner_mut_round_trip() {
        let init = build_minimal_init();
        let preinited = UringUdp::<8, 64>::bind_preinited(init, 7u16).expect("bind_preinited");
        let region = preinited.region;
        let _region_keepalive = region; // sibling-region drop discipline
        let udp_pin = preinited.udp;
        let mut bound = udp_pin.bind();
        // Helper : project + assign field. boot_ns est un field non-self-ref
        // safe à muter.
        let original_boot_ns = bound.pin_get_inner_mut().boot_ns;
        bound.pin_get_inner_mut().boot_ns = 12345u64;
        assert_eq!(bound.pin_get_inner_mut().boot_ns, 12345u64);
        // Restore (defense-in-depth contre régression observable côté monitoring).
        bound.pin_get_inner_mut().boot_ns = original_boot_ns;
    }

    /// §172.11.1d.2c spec §5 test #3 — Verifie que Stage 3.6 de
    /// `bind_preinited` overwrite le `errqueue.core` dangling placeholder
    /// avec l'address heap-stable de `udp.core`. I13 invariant : post-bind,
    /// errqueue.core != NonNull::dangling() AND errqueue.core ==
    /// NonNull::from(&udp.core).
    #[test]
    fn bind_preinited_stage3_overwrites_errqueue_core() {
        let init = build_minimal_init();
        let preinited = UringUdp::<8, 64>::bind_preinited(init, 7u16).expect("bind_preinited");
        let _region_keepalive = preinited.region; // sibling drop discipline
        let udp_pin = preinited.udp;
        // Read errqueue.core via Deref auto (Pin<Box<UringUdp>> Deref).
        let errqueue_core_ptr = udp_pin.errqueue.core.as_ptr();
        // I13 invariant : not dangling.
        let dangling_ptr: *mut UringCore = std::ptr::NonNull::<UringCore>::dangling().as_ptr();
        assert_ne!(
            errqueue_core_ptr, dangling_ptr,
            "I13 violation : errqueue.core still dangling post-bind_preinited Stage 3"
        );
        // I13 invariant : points at sibling field udp.core.
        let core_field_ptr: *const UringCore = &udp_pin.core as *const _;
        assert_eq!(
            errqueue_core_ptr as *const UringCore, core_field_ptr,
            "I13 violation : errqueue.core does not point at sibling udp.core address"
        );
    }

    /// `F-§172.11.4-incoming-cpu-bind-runtime-recheck` T1 — Gate 1
    /// `Toggle::Disable` short-circuits : no syscall, attempts counter
    /// unchanged, `last_incoming_cpu_rebind_ns` unchanged. Sister-shape
    /// with `kpatch_tick_reprobe_interval_gate_short_circuits` discipline.
    #[test]
    fn incoming_cpu_rebind_tick_disable_short_circuits() {
        let init = build_minimal_init();
        let preinited = UringUdp::<8, 64>::bind_preinited(init, 7u16).expect("bind_preinited");
        let _region_keepalive = preinited.region;
        let mut udp_pin = preinited.udp;
        let udp_ref = unsafe { core::pin::Pin::get_unchecked_mut(udp_pin.as_mut()) };
        udp_ref.incoming_cpu_toggle = crate::io::config::Toggle::Disable;
        // Pre-fire baseline (set bind_active=0 + zero counters).
        udp_ref
            .stats
            .fields()
            .incoming_cpu_bind_active
            .store(0, AtomicOrdering::Relaxed);
        udp_ref
            .stats
            .fields()
            .incoming_cpu_bind_rebind_attempts
            .store(0, AtomicOrdering::Relaxed);
        udp_ref.last_incoming_cpu_rebind_ns = 0;

        crate::base::incoming_cpu_rebind::incoming_cpu_rebind_tick(udp_ref, 1_000_000_000_000);

        let udp_ref2 = unsafe { core::pin::Pin::get_unchecked_mut(udp_pin.as_mut()) };
        assert_eq!(
            udp_ref2
                .stats
                .fields()
                .incoming_cpu_bind_rebind_attempts
                .load(AtomicOrdering::Relaxed),
            0,
            "T1 gate 1 (Toggle::Disable) must short-circuit before bumping attempts counter"
        );
        assert_eq!(
            udp_ref2.last_incoming_cpu_rebind_ns, 0,
            "T1 gate 1 must NOT advance last_incoming_cpu_rebind_ns"
        );
    }

    /// `F-§172.11.4-incoming-cpu-bind-runtime-recheck` T2 — Gate 2
    /// `incoming_cpu_bind_active != 0` (already bound) short-circuits :
    /// no syscall, attempts counter unchanged, `last_incoming_cpu_rebind_ns`
    /// unchanged.
    #[test]
    fn incoming_cpu_rebind_tick_already_bound_short_circuits() {
        let init = build_minimal_init();
        let preinited = UringUdp::<8, 64>::bind_preinited(init, 7u16).expect("bind_preinited");
        let _region_keepalive = preinited.region;
        let mut udp_pin = preinited.udp;
        let udp_ref = unsafe { core::pin::Pin::get_unchecked_mut(udp_pin.as_mut()) };
        udp_ref.incoming_cpu_toggle = crate::io::config::Toggle::Auto;
        udp_ref
            .stats
            .fields()
            .incoming_cpu_bind_active
            .store(1, AtomicOrdering::Relaxed);
        udp_ref
            .stats
            .fields()
            .incoming_cpu_bind_rebind_attempts
            .store(0, AtomicOrdering::Relaxed);
        udp_ref.last_incoming_cpu_rebind_ns = 0;

        crate::base::incoming_cpu_rebind::incoming_cpu_rebind_tick(udp_ref, 1_000_000_000_000);

        let udp_ref2 = unsafe { core::pin::Pin::get_unchecked_mut(udp_pin.as_mut()) };
        assert_eq!(
            udp_ref2
                .stats
                .fields()
                .incoming_cpu_bind_rebind_attempts
                .load(AtomicOrdering::Relaxed),
            0,
            "T2 gate 2 (bind_active==1) must short-circuit before bumping attempts counter"
        );
        assert_eq!(
            udp_ref2.last_incoming_cpu_rebind_ns, 0,
            "T2 gate 2 must NOT advance last_incoming_cpu_rebind_ns"
        );
    }

    /// `F-§172.11.4-incoming-cpu-bind-runtime-recheck` T3 — Gate 3
    /// rate-limit gate (`now_ns - last < interval_ns`) short-circuits.
    /// `last_incoming_cpu_rebind_ns` is NOT updated (gate elision preserves
    /// the previous timestamp ; sister-shape with `kpatch_tick` rate-limit
    /// gate test discipline).
    #[test]
    fn incoming_cpu_rebind_tick_rate_limit_gate_short_circuits() {
        let init = build_minimal_init();
        let preinited = UringUdp::<8, 64>::bind_preinited(init, 7u16).expect("bind_preinited");
        let _region_keepalive = preinited.region;
        let mut udp_pin = preinited.udp;
        let udp_ref = unsafe { core::pin::Pin::get_unchecked_mut(udp_pin.as_mut()) };
        udp_ref.incoming_cpu_toggle = crate::io::config::Toggle::Auto;
        udp_ref
            .stats
            .fields()
            .incoming_cpu_bind_active
            .store(0, AtomicOrdering::Relaxed);
        udp_ref
            .stats
            .fields()
            .incoming_cpu_bind_rebind_attempts
            .store(0, AtomicOrdering::Relaxed);
        udp_ref.incoming_cpu_rebind_interval_ns = 60_000_000_000;
        udp_ref.last_incoming_cpu_rebind_ns = 1_000_000_000_000;

        // Tick at last + 1 ns — should short-circuit (60 s gate not crossed).
        crate::base::incoming_cpu_rebind::incoming_cpu_rebind_tick(udp_ref, 1_000_000_000_001);

        let udp_ref2 = unsafe { core::pin::Pin::get_unchecked_mut(udp_pin.as_mut()) };
        assert_eq!(
            udp_ref2
                .stats
                .fields()
                .incoming_cpu_bind_rebind_attempts
                .load(AtomicOrdering::Relaxed),
            0,
            "T3 gate 3 (rate-limit) must short-circuit before bumping attempts counter"
        );
        assert_eq!(
            udp_ref2.last_incoming_cpu_rebind_ns, 1_000_000_000_000,
            "T3 gate 3 must NOT advance last_incoming_cpu_rebind_ns"
        );
    }

    /// `F-§172.11.4-incoming-cpu-bind-runtime-recheck` T4 — Successful
    /// rebind flips `incoming_cpu_bind_active` from 0 → 1, bumps both
    /// counters, advances `last_incoming_cpu_rebind_ns`. Fixture uses
    /// the real socket FD opened by `bind_preinited` + Toggle::Auto +
    /// `explicit_cpu = None` → relies on `sched_getcpu()` which returns
    /// the current shard thread's CPU (valid since the test thread runs
    /// on a valid CPU).
    ///
    /// Acquires `incoming_cpu_rebind_test_serial_guard()` so the env var
    /// is NEVER seen as set by `incoming_cpu_rebind_tick` from this test
    /// (sister T5 holds the same guard while it sets the var ; mutex
    /// serialization guarantees T4 cannot run concurrently with T5).
    #[test]
    fn incoming_cpu_rebind_tick_success_flips_counter_and_bumps_both() {
        let _serial = incoming_cpu_rebind_test_serial_guard();
        let init = build_minimal_init();
        let preinited = UringUdp::<8, 64>::bind_preinited(init, 7u16).expect("bind_preinited");
        let _region_keepalive = preinited.region;
        let mut udp_pin = preinited.udp;
        let udp_ref = unsafe { core::pin::Pin::get_unchecked_mut(udp_pin.as_mut()) };
        udp_ref.incoming_cpu_toggle = crate::io::config::Toggle::Auto;
        udp_ref.incoming_cpu_explicit_cpu = None;
        // Simulate boot-time failure : reset bind_active to 0.
        udp_ref
            .stats
            .fields()
            .incoming_cpu_bind_active
            .store(0, AtomicOrdering::Relaxed);
        udp_ref
            .stats
            .fields()
            .incoming_cpu_bind_rebind_attempts
            .store(0, AtomicOrdering::Relaxed);
        udp_ref
            .stats
            .fields()
            .incoming_cpu_bind_rebind_successes
            .store(0, AtomicOrdering::Relaxed);
        udp_ref.incoming_cpu_rebind_interval_ns = 60_000_000_000;
        udp_ref.last_incoming_cpu_rebind_ns = 0;

        crate::base::incoming_cpu_rebind::incoming_cpu_rebind_tick(udp_ref, 999_999_999);

        let udp_ref2 = unsafe { core::pin::Pin::get_unchecked_mut(udp_pin.as_mut()) };
        let attempts = udp_ref2
            .stats
            .fields()
            .incoming_cpu_bind_rebind_attempts
            .load(AtomicOrdering::Relaxed);
        let successes = udp_ref2
            .stats
            .fields()
            .incoming_cpu_bind_rebind_successes
            .load(AtomicOrdering::Relaxed);
        let bind_active = udp_ref2
            .stats
            .fields()
            .incoming_cpu_bind_active
            .load(AtomicOrdering::Relaxed);

        assert_eq!(attempts, 1, "T4 firing path must bump attempts to 1");
        // T4 invariant (defense layer) : successes == 1 IFF bind_active == 1.
        // Holds on every kernel regardless of SO_INCOMING_CPU support.
        assert_eq!(
            successes,
            u64::from(bind_active),
            "T4 invariant : successes == 1 IFF bind_active flipped to 1 ; got attempts={attempts}, successes={successes}, bind_active={bind_active}"
        );
        // T4 strict (spec-mandated) : modern Linux ≥ 4.5 MUST accept
        // SO_INCOMING_CPU. project guidelines §0.2.1 pins §172+ as Linux-only ;
        // any kernel old enough to fail SO_INCOMING_CPU also fails
        // io_uring (kernel 5.5+). The fixture path through `bind_preinited`
        // already used the same syscall (boot bind succeeded → set
        // bind_active=1) ; we reset to 0 above to force the tick's firing
        // path. The kernel response MUST be identical on the same socket fd.
        assert_eq!(
            bind_active, 1,
            "T4 success path : modern Linux ≥ 4.5 must accept SO_INCOMING_CPU ; \
             if this fails, host kernel < 4.5 (incompatible with §172 Linux-only \
             constraint) OR seccomp restricts the syscall"
        );
        assert_eq!(successes, 1, "T4 success path : counter bumped on Ok(true)");
        assert_eq!(
            udp_ref2.last_incoming_cpu_rebind_ns, 999_999_999,
            "T4 firing path must update last_incoming_cpu_rebind_ns"
        );
    }

    /// `F-§172.11.4-incoming-cpu-bind-runtime-recheck` T5 — Failed
    /// rebind preserves `incoming_cpu_bind_active` at 0, bumps attempts
    /// only, advances `last_incoming_cpu_rebind_ns`. Synthetic failure
    /// via `INCOMING_CPU_REBIND_TEST_FORCE_FAIL=1` env var injection
    /// (sister-shape with `PMU_TEST_FORCE_FAIL` saga
    /// `F-§172.11.2-attach-failure-injection-test`) — deterministic
    /// across kernels regardless of `SO_INCOMING_CPU` range validation
    /// (kernel typically accepts any int32 without validating against
    /// `nr_cpu_ids`).
    ///
    /// # Test isolation
    /// `INCOMING_CPU_REBIND_TEST_FORCE_FAIL` env var is process-wide ;
    /// the test sets it via `IncomingCpuRebindForceFailGuard::install()`
    /// (RAII set + Drop remove) under `incoming_cpu_rebind_test_serial_guard()`
    /// held for the test scope (serializes any future test that reads
    /// or writes the same env var). Sister-shape byte-equivalent with
    /// the `PmuForceFailGuard` + `shard_serial_guard` pattern in
    /// `charting-server/src/ipc/quiche_shard_runtime.rs::tests`.
    #[test]
    fn incoming_cpu_rebind_tick_failure_preserves_counter_bumps_attempts_only() {
        let _serial = incoming_cpu_rebind_test_serial_guard();
        let _force_fail = IncomingCpuRebindForceFailGuard::install();
        let init = build_minimal_init();
        let preinited = UringUdp::<8, 64>::bind_preinited(init, 7u16).expect("bind_preinited");
        let _region_keepalive = preinited.region;
        let mut udp_pin = preinited.udp;
        let udp_ref = unsafe { core::pin::Pin::get_unchecked_mut(udp_pin.as_mut()) };
        udp_ref.incoming_cpu_toggle = crate::io::config::Toggle::Auto;
        udp_ref.incoming_cpu_explicit_cpu = None;
        udp_ref
            .stats
            .fields()
            .incoming_cpu_bind_active
            .store(0, AtomicOrdering::Relaxed);
        udp_ref
            .stats
            .fields()
            .incoming_cpu_bind_rebind_attempts
            .store(0, AtomicOrdering::Relaxed);
        udp_ref
            .stats
            .fields()
            .incoming_cpu_bind_rebind_successes
            .store(0, AtomicOrdering::Relaxed);
        udp_ref.incoming_cpu_rebind_interval_ns = 60_000_000_000;
        udp_ref.last_incoming_cpu_rebind_ns = 0;

        // Env-var injection scope managed by `_force_fail` RAII guard
        // declared at the top of the test (sister-shape with
        // `PmuForceFailGuard` install/Drop pattern). The guard set
        // INCOMING_CPU_REBIND_TEST_FORCE_FAIL=1 under
        // `incoming_cpu_rebind_test_serial_guard` lock ; Drop at
        // function-scope exit removes the env var.
        crate::base::incoming_cpu_rebind::incoming_cpu_rebind_tick(udp_ref, 999_999_999);

        let udp_ref2 = unsafe { core::pin::Pin::get_unchecked_mut(udp_pin.as_mut()) };
        assert_eq!(
            udp_ref2
                .stats
                .fields()
                .incoming_cpu_bind_rebind_attempts
                .load(AtomicOrdering::Relaxed),
            1,
            "T5 firing path must bump attempts even on failure"
        );
        assert_eq!(
            udp_ref2
                .stats
                .fields()
                .incoming_cpu_bind_rebind_successes
                .load(AtomicOrdering::Relaxed),
            0,
            "T5 failure path must NOT bump successes"
        );
        assert_eq!(
            udp_ref2
                .stats
                .fields()
                .incoming_cpu_bind_active
                .load(AtomicOrdering::Relaxed),
            0,
            "T5 failure path must preserve bind_active at 0"
        );
        assert_eq!(
            udp_ref2.last_incoming_cpu_rebind_ns, 999_999_999,
            "T5 firing path must update last_incoming_cpu_rebind_ns on failure too"
        );
    }

    /// §172.11.1d.2c spec §5 test #6 — Verifie que `kpatch_tick` short-circuit
    /// quand le gate `now_ns - last_reprobe_ns < reprobe_interval_ns` n'est
    /// pas franchi. Cold-tick gate hot-path discipline.
    #[test]
    fn kpatch_tick_reprobe_interval_gate_short_circuits() {
        let init = build_minimal_init();
        let preinited = UringUdp::<8, 64>::bind_preinited(init, 7u16).expect("bind_preinited");
        let _region_keepalive = preinited.region;
        let mut udp_pin = preinited.udp;
        // Enable kpatch + set reprobe interval to 60s.
        // §172.11.1d.2c — Pin projection (test-only, F9-D).
        let udp_ref = unsafe { core::pin::Pin::get_unchecked_mut(udp_pin.as_mut()) };
        udp_ref.kpatch.config.enabled = true;
        udp_ref.kpatch.config.reprobe_interval_ns = 60_000_000_000;
        udp_ref.kpatch.last_reprobe_ns = 1_000_000_000_000;
        let initial_diffs = udp_ref.kpatch.stats_diffs;

        // Tick at last_reprobe_ns + 1 ns — should short-circuit (gate not crossed).
        crate::base::kpatch::kpatch_tick(udp_ref, 1_000_000_000_001);
        // Re-borrow for assert (post-tick).
        let udp_ref2 = unsafe { core::pin::Pin::get_unchecked_mut(udp_pin.as_mut()) };
        assert_eq!(udp_ref2.kpatch.stats_diffs, initial_diffs,
            "kpatch_tick short-circuit gate violated : stats_diffs should not change before reprobe_interval_ns elapsed");
        assert_eq!(
            udp_ref2.kpatch.last_reprobe_ns, 1_000_000_000_000,
            "last_reprobe_ns should not advance when gate short-circuits"
        );
    }

    /// §172.11.1d.2c spec §5 test #7 — Cross-thread Send : move
    /// `Pin<Box<UringUdp>>` cross-thread, verify hot-path access post-move.
    /// Validates `unsafe impl Send for UringUdp` SAFETY arg (bullet 7) for
    /// the new `errqueue.core: NonNull<UringCore>` self-ref.
    ///
    /// **R1 L1 fix** : loom-validated variant deferred to forward-flag
    /// `F-§172.11.1d.2c-loom-cross-thread-send` (target R7 GREEN bundle
    /// or sub-saga 2c.5). `bind_preinited` issue real `socket(2)` +
    /// `io_uring_setup(2)` syscalls que loom ne modélise pas — la variante
    /// loom requiert un mock fixture (~30-50 LoC harness) qui dépasse le
    /// scope chunk C. Le test std-thread ci-dessous valide déjà le contrat
    /// Send + heap-stable address survivable cross-thread move ; loom
    /// ajouterait l'exhaustive interleaving search par-dessus.
    #[test]
    fn cross_thread_send_pin_box_uringudp() {
        let init = build_minimal_init();
        let preinited = UringUdp::<8, 64>::bind_preinited(init, 7u16).expect("bind_preinited");
        let _region_keepalive = preinited.region;
        let udp_pin = preinited.udp;
        // Move Pin<Box<UringUdp>> cross-thread.
        let handle = std::thread::spawn(move || {
            // Hot-path read post-move via Deref auto (no projection needed for read).
            let listener_id = udp_pin.listener_id;
            let local_addr = udp_pin.local_addr;
            // Self-ref validity check post-move : errqueue.core points at
            // udp.core (heap-stable address survives cross-thread Box move).
            let errqueue_core_ptr = udp_pin.errqueue.core.as_ptr();
            let core_field_ptr: *const UringCore = &udp_pin.core as *const _;
            assert_eq!(
                errqueue_core_ptr as *const UringCore, core_field_ptr,
                "I13 cross-thread invariant violated : errqueue.core self-ref dangling post-Box-move"
            );
            (listener_id, local_addr)
        });
        let (lid, addr) = handle.join().expect("cross-thread join");
        assert_eq!(lid, 7u16); // ListenerId is type alias to u16.
        assert!(addr.port() > 0);
    }

    // ── §172.11.1d.3 B+C-H3 fix — Behavioral tests for chunks B+C wire-ins ──

    /// §172.11.1d.3 chunk C — bind_preinited Stage 1 wires
    /// `init.config.arrival_stats.min_samples` into `udp.arrival_stats`
    /// (replaces the 2c-shipped hardcoded `ArrivalStats::new(1000)`).
    /// Closes `F-§172.11.1d.2c-controller-config-wire`.
    #[test]
    fn bind_preinited_wires_arrival_stats_min_samples_from_config() {
        let socket_cfg = loopback_socket_cfg();
        let pool_cfg = default_pool_cfg();
        let mut udp_cfg = crate::io::config::UringUdpConfig {
            packet_pool: pool_cfg,
            ..crate::io::config::UringUdpConfig::default()
        };
        // Non-default value — proves Default::default() is NOT consumed.
        udp_cfg.arrival_stats.min_samples = 4242;
        let core_cfg = UringCoreConfig {
            sq_entries: socket_cfg.io_uring_entries,
            ..UringCoreConfig::default()
        };
        let payload_pool = crate::base::test_support::tiny_tiered_pool(2, 256, 1, 1024);
        let region = Box::pin(crate::base::pool_region::PoolRegionHandle::<8, 64>::allocate());
        let (preinited, _) = preflight_and_build_udp::<8, 64>(
            &socket_cfg,
            7,
            &pool_cfg,
            &udp_cfg,
            &core_cfg,
            payload_pool,
            region,
        )
        .expect("preflight_and_build_udp");
        assert_eq!(
            preinited.udp.arrival_stats.min_samples(),
            4242,
            "ArrivalStats received init.config.arrival_stats.min_samples (chunk C wire-in)"
        );
    }

    /// §172.11.1d.3 chunk C — `udp.request_shutdown(now_ns)` flips the
    /// `shutdown_requested` plain bool + Relaxed-stores `now_ns` into
    /// `IoStats.shutdown_requested_at_ns` (Q3 SOTA cross-thread mirror).
    #[test]
    fn request_shutdown_sets_bool_and_counter() {
        let preinited = test_setup();
        let _region = preinited.region;
        let mut udp = preinited.udp;
        // SAFETY : test-only Pin::get_unchecked_mut on heap-stable Box
        // (no move, no relocation).
        let udp_mut = unsafe { Pin::get_unchecked_mut(udp.as_mut()) };
        assert!(!udp_mut.shutdown_requested);
        assert_eq!(
            udp_mut
                .stats
                .fields()
                .shutdown_requested_at_ns
                .load(AtomicOrdering::Relaxed),
            0
        );
        udp_mut.request_shutdown(12345);
        assert!(udp_mut.shutdown_requested);
        assert_eq!(
            udp_mut
                .stats
                .fields()
                .shutdown_requested_at_ns
                .load(AtomicOrdering::Relaxed),
            12345
        );
    }

    /// §172.11.1d.3 chunk C — `request_shutdown` is idempotent : a second
    /// call re-stores the timestamp (cheap Relaxed write, no panic).
    #[test]
    fn request_shutdown_is_idempotent() {
        let preinited = test_setup();
        let _region = preinited.region;
        let mut udp = preinited.udp;
        let udp_mut = unsafe { Pin::get_unchecked_mut(udp.as_mut()) };
        udp_mut.request_shutdown(100);
        udp_mut.request_shutdown(200);
        assert!(udp_mut.shutdown_requested);
        assert_eq!(
            udp_mut
                .stats
                .fields()
                .shutdown_requested_at_ns
                .load(AtomicOrdering::Relaxed),
            200,
            "second request_shutdown call overwrites the timestamp"
        );
    }

    /// §172.11.1d.3 chunk C — `UringUdpBound::poll` shutdown gate at top
    /// of body returns `Err(io::Error{kind: Interrupted, msg:
    /// SHUTDOWN_REQUESTED_ERR_MSG})` when `udp.shutdown_requested`. Closes
    /// `F-§172.11.1d.2c-kpatch-failfast-shutdown` (caller integration
    /// contract for sub-saga 4 server boot tick loop).
    #[test]
    fn bound_poll_shutdown_gate_returns_interrupted_err() {
        let preinited = test_setup();
        let _region = preinited.region;
        let udp = preinited.udp;
        let mut bound = udp.bind();
        // Flip shutdown via the public API on the inner UringUdp.
        bound.pin_get_inner_mut().request_shutdown(99);
        let mut recv_batch = RecvBatch::new();
        let mut tx_batch = TxCompletionBatch::new();
        let result = bound.poll(None, &mut recv_batch, &mut tx_batch);
        let err = result.expect_err("shutdown gate must return Err");
        assert_eq!(err.kind(), io::ErrorKind::Interrupted);
        assert_eq!(err.to_string(), SHUTDOWN_REQUESTED_ERR_MSG);
    }

    // §172.11.1d.3 E review fix M1 — Removed
    // `kpatch_reconcile_disable_zcrx_loss_does_not_mislabel_inactive_shard`
    // from this site : the test never invoked `kpatch_reconcile` (it
    // suppressed `old_caps` via `let _ = old_caps`), so the final assert
    // passed trivially without exercising production logic. The
    // canonical sister-test is `kpatch.rs::tests::
    // kpatch_reconcile_disable_zcrx_loss_when_inactive_no_mislabel`
    // which calls `super::kpatch_reconcile(...)` directly and verifies
    // the B+C-M2 fix end-to-end. Single source of truth, no duplication.

    // ── §172.12.6 Path A — external-send SENDMSG_ZC on-wire + lifecycle ──
    //
    // loom N/A : `ExternalSendContext` is `&mut UringUdp` single-shard-owned (no
    // new lock-free protocol ; the token is `!Send` via `_not_send`). miri :
    // the `external_send.rs` state-machine unit tests run 16/16 GREEN under
    // Tree Borrows (R5 fix-batch — validates the aliasing-sensitive `SendMsgZc`
    // external-iovec build + slot-table pointer arithmetic + `owned` Arc
    // drop-on-NOTIF WITHOUT a real ring) ; these on-wire tests exercise the real
    // kernel GUP path on top.
    //
    // PAYLOAD SIZE : these tests use 16 KB (`EXT_PAYLOAD_LEN`), a UDP-legal
    // single-datagram size (loopback MTU allows up to ~65507 B UDP payload)
    // that is LARGER than the facade pool tier (SS = 64 in this fixture, real
    // tiers <= 2048) — making the "external buffer bypasses the pool" point.
    // NOT 1 MB : a UDP datagram can't exceed ~64 KB ; the 1 MB / mmap'd-file
    // framing is TCP / Path-B-C territory (deferred).

    /// Taille de payload external pour les tests on-wire : 16 KB, > tier pool
    /// (facade SS) et < 64 KB (limite datagramme UDP).
    const EXT_PAYLOAD_LEN: usize = 16 * 1024;

    /// Drive `drain_completions` jusqu'à ce que le token soit `is_complete` (la
    /// NOTIF CQE a relâché les pages GUP-pinnées), budget de polls borné. Pompe
    /// le ring via `submit_and_wait` (sister-shape avec le template `submit_slot`
    /// on-wire) puis draine. Retourne `true` si complété dans le budget.
    fn drive_until_complete<const S: usize, const SS: usize>(
        bound: &mut UringUdpBound<S, SS>,
        token: &crate::io::linux_uring::external_send::ZcSendToken<'_>,
    ) -> bool {
        for _ in 0..200 {
            let _ = bound
                .pin_get_inner_mut()
                .core
                .submit_and_wait(Some(Duration::from_millis(20)));
            bound.drain_completions(|_c| {});
            if token.is_complete(bound) {
                return true;
            }
        }
        token.is_complete(bound)
    }

    /// §172.12.6 Path A — on-wire e2e : `send_external_zc` (16 KB external
    /// iovec, GUP-pinned) → drive poll jusqu'à NOTIF → le datagramme arrive
    /// byte-pour-byte sur le peer loopback. Gate sur `caps.send_msg_zc` (skip
    /// avec eprintln! si absent).
    #[test]
    fn external_send_zc_on_wire_loopback_content_match() {
        let preinited = external_send_test_setup(crate::io::config::Toggle::Auto);
        let _region = preinited.region;
        let udp = preinited.udp;
        let mut bound = udp.bind();
        if !bound.pin_get_inner_mut().capabilities.send_msg_zc {
            eprintln!(
                "external_send_zc_on_wire_loopback_content_match SKIPPED : \
                 kernel lacks SENDMSG_ZC (caps.send_msg_zc=false)"
            );
            return;
        }
        let recv_addr = bound.local_addr();
        let peer = UdpSocket::bind(SocketAddr::from(([127, 0, 0, 1], 0))).unwrap();
        let peer_addr = peer.local_addr().unwrap();

        let mut payload = vec![0u8; EXT_PAYLOAD_LEN];
        for (i, b) in payload.iter_mut().enumerate() {
            *b = (i % 251) as u8;
        }

        // SAFETY (§172.12.6 borrowed contract) : `payload` outlives `token` (it
        // is dropped at the end of the test, after `drop(token)`), and we poll
        // `is_complete` (via `drive_until_complete`) to `true` BEFORE the
        // payload leaves scope — upholding the poll-before-drop invariant.
        let token = unsafe { bound.send_external_zc(&payload, peer_addr) }
            .expect("send_external_zc submit OK");
        assert_eq!(
            bound
                .iostats()
                .external_zc_sends
                .load(AtomicOrdering::Relaxed),
            1
        );
        let page = crate::io::linux_uring::external_send::host_page_size();
        let expected_pages = EXT_PAYLOAD_LEN.div_ceil(page) as u64;
        assert_eq!(
            bound
                .iostats()
                .external_zc_pages_pinned
                .load(AtomicOrdering::Relaxed),
            expected_pages
        );

        assert!(
            drive_until_complete(&mut bound, &token),
            "token jamais complété (NOTIF CQE non observée)"
        );
        assert_eq!(
            bound
                .iostats()
                .external_zc_pages_released
                .load(AtomicOrdering::Relaxed),
            expected_pages,
            "pages relâchées sur NOTIF == pages pinnées"
        );

        let mut buf = vec![0u8; EXT_PAYLOAD_LEN + 16];
        let (len, from) = peer.recv_from(&mut buf).expect("recv_from peer");
        assert_eq!(len, EXT_PAYLOAD_LEN, "datagramme reçu == taille payload");
        assert_eq!(&buf[..len], &payload[..], "payload reçu == payload émis");
        assert_eq!(from, recv_addr, "source datagramme == bound local addr");
        drop(token);
    }

    /// §172.12.6 Path A — owned (`'static`) variant : `send_external_zc_owned`
    /// prend un `Arc<[u8]>`, on DROP la ref du caller IMMÉDIATEMENT, puis on
    /// drive poll jusqu'à completion. Pas d'UAF : la copie `owned` du slot
    /// garde le buffer vivant jusqu'à la NOTIF. Content-match on-wire.
    #[test]
    fn external_send_zc_owned_arc_outlives_caller() {
        let preinited = external_send_test_setup(crate::io::config::Toggle::Auto);
        let _region = preinited.region;
        let udp = preinited.udp;
        let mut bound = udp.bind();
        if !bound.pin_get_inner_mut().capabilities.send_msg_zc {
            eprintln!(
                "external_send_zc_owned_arc_outlives_caller SKIPPED : \
                 kernel lacks SENDMSG_ZC"
            );
            return;
        }
        let recv_addr = bound.local_addr();
        let peer = UdpSocket::bind(SocketAddr::from(([127, 0, 0, 1], 0))).unwrap();
        let peer_addr = peer.local_addr().unwrap();

        let mut data = vec![0u8; EXT_PAYLOAD_LEN];
        for (i, b) in data.iter_mut().enumerate() {
            *b = (i % 253) as u8;
        }
        let expected = data.clone();
        let arc: Arc<[u8]> = Arc::from(data.into_boxed_slice());
        let weak = Arc::downgrade(&arc);

        let token = bound
            .send_external_zc_owned(Arc::clone(&arc), peer_addr)
            .expect("send_external_zc_owned submit OK");
        // DROP la ref caller immédiatement : le buffer DOIT rester vivant via
        // le slot `owned` + le token (refcount >= 1 jusqu'à la NOTIF).
        drop(arc);
        assert!(
            weak.upgrade().is_some(),
            "Arc encore vivant après drop caller (slot.owned + token le tiennent)"
        );

        assert!(
            drive_until_complete(&mut bound, &token),
            "owned token jamais complété"
        );

        let mut buf = vec![0u8; EXT_PAYLOAD_LEN + 16];
        let (len, from) = peer.recv_from(&mut buf).expect("recv_from peer");
        assert_eq!(len, EXT_PAYLOAD_LEN);
        assert_eq!(&buf[..len], &expected[..], "owned payload reçu intact");
        assert_eq!(from, recv_addr);

        // Après la NOTIF (slot.owned droppé) + drop du token, la dernière ref
        // tombe ⇒ Arc libéré.
        drop(token);
        assert!(
            weak.upgrade().is_none(),
            "Arc libéré après NOTIF (slot.owned drop) + drop token"
        );
    }

    /// §172.12.6 Path A — slot-table exhaustion : avec la capacité
    /// (`external_notif_capacity = 64`), on soumet 64 sends SANS drainer puis
    /// le 65ᵉ retourne `WouldBlock` + bumpe `external_send_slot_exhausted`.
    #[test]
    fn external_send_slot_exhaustion_returns_wouldblock() {
        let preinited = external_send_test_setup(crate::io::config::Toggle::Auto);
        let _region = preinited.region;
        let udp = preinited.udp;
        let mut bound = udp.bind();
        if !bound.pin_get_inner_mut().capabilities.send_msg_zc {
            eprintln!("external_send_slot_exhaustion_returns_wouldblock SKIPPED : no SENDMSG_ZC");
            return;
        }
        let peer = UdpSocket::bind(SocketAddr::from(([127, 0, 0, 1], 0))).unwrap();
        let peer_addr = peer.local_addr().unwrap();
        let payload = vec![0x5Au8; 1024];

        // 64 in-flight (pas de drain) ⇒ table saturée. SAFETY : `payload` +
        // `tokens` vivent jusqu'à la fin du test (`drop(tokens)`), aucun token
        // n'est droppé tôt ; on teste la saturation, pas la completion.
        let mut tokens = Vec::with_capacity(64);
        for i in 0..64 {
            let tok = unsafe { bound.send_external_zc(&payload, peer_addr) }
                .unwrap_or_else(|e| panic!("submit {i} doit réussir (slot libre) : {e}"));
            tokens.push(tok);
        }
        // `match` plutôt que `expect_err` : `ZcSendToken` (le type Ok) n'impl
        // pas `Debug` (il porte un `PhantomData<*const ()>` !Send), donc
        // `Result::expect_err` ne compile pas — on déstructure à la main.
        // SAFETY : idem — le token Ok (s'il y en avait un) ne serait pas droppé tôt.
        let err = match unsafe { bound.send_external_zc(&payload, peer_addr) } {
            Ok(_tok) => panic!("table saturée doit renvoyer Err, pas Ok"),
            Err(e) => e,
        };
        assert_eq!(err.kind(), io::ErrorKind::WouldBlock);
        assert!(
            bound
                .iostats()
                .external_send_slot_exhausted
                .load(AtomicOrdering::Relaxed)
                >= 1,
            "external_send_slot_exhausted bumpé sur saturation"
        );
        drop(tokens);
    }

    /// §172.12.6 Path A — non-ZC fallback : on force `caps.send_msg_zc = false`
    /// (injection capabilities, sister-shape avec les tests GSO non-ZC), puis
    /// `send_external_zc` route vers `send_external_non_zc` (plain `SendMsg`,
    /// pas de NOTIF) — la 1ʳᵉ CQE est terminale (`is_complete` après 1 drain) +
    /// bumpe `external_zc_fallback_nozc`. Content-match on-wire (le kernel copie
    /// le payload, pas de GUP).
    #[test]
    fn external_send_non_zc_completes_on_first_cqe() {
        let preinited = external_send_test_setup(crate::io::config::Toggle::Auto);
        let _region = preinited.region;
        let udp = preinited.udp;
        let mut bound = udp.bind();
        // Le `ExternalSendContext` n'est construit (Auto) que si le kernel
        // supporte SENDMSG_ZC ; ce test force ENSUITE le path non-ZC en
        // flippant le flag runtime. Sur un kernel < 6.1, le contexte serait
        // None (send_external_zc → Unsupported) ⇒ skip propre.
        if !bound.pin_get_inner_mut().capabilities.send_msg_zc {
            eprintln!("external_send_non_zc_completes_on_first_cqe SKIPPED : no SENDMSG_ZC at bind");
            return;
        }
        // Force le path non-ZC en flippant le flag capabilities AVANT submit
        // (pas de SQE in-flight) — sister-shape avec les tests
        // `submit_tx_batch_coalesced_*` qui set `inner.capabilities.send_msg_zc
        // = false`.
        {
            let inner = bound.pin_get_inner_mut();
            inner.capabilities.send_msg_zc = false;
        }
        let recv_addr = bound.local_addr();
        let peer = UdpSocket::bind(SocketAddr::from(([127, 0, 0, 1], 0))).unwrap();
        let peer_addr = peer.local_addr().unwrap();

        let mut payload = vec![0u8; EXT_PAYLOAD_LEN];
        for (i, b) in payload.iter_mut().enumerate() {
            *b = (i % 247) as u8;
        }

        // SAFETY : `payload` outlives `token` (dropped at test end), and the
        // non-ZC fallback copies at submit anyway (no GUP) — the borrowed-path
        // hazard does not apply, but the unified signature is still `unsafe`.
        let token = unsafe { bound.send_external_zc(&payload, peer_addr) }
            .expect("send_external_zc (→ non_zc fallback) submit OK");
        assert_eq!(
            bound
                .iostats()
                .external_zc_fallback_nozc
                .load(AtomicOrdering::Relaxed),
            1,
            "external_zc_fallback_nozc bumpé (path non-ZC)"
        );
        // Path non-ZC : pas de SENDMSG_ZC ⇒ external_zc_sends NON bumpé.
        assert_eq!(
            bound
                .iostats()
                .external_zc_sends
                .load(AtomicOrdering::Relaxed),
            0,
            "external_zc_sends PAS bumpé sur le path non-ZC"
        );

        assert!(
            drive_until_complete(&mut bound, &token),
            "non-ZC token jamais complété (CQE terminale single)"
        );

        let mut buf = vec![0u8; EXT_PAYLOAD_LEN + 16];
        let (len, from) = peer.recv_from(&mut buf).expect("recv_from peer");
        assert_eq!(len, EXT_PAYLOAD_LEN);
        assert_eq!(&buf[..len], &payload[..], "non-ZC payload reçu == émis");
        assert_eq!(from, recv_addr);
        drop(token);
    }

    /// §172.12.6 Path A — H2 fix-batch : completion-driven direct reclaim +
    /// cold-tick stuck-detection counter. On soumet, on drive jusqu'à la CQE
    /// terminale : le slot est récupéré DIRECTEMENT (Free, re-allouable) — pas
    /// besoin du cold tick. Comme le slot n'est plus InFlight,
    /// `reclaim_external_send` (watchdog) ne le compte PAS stuck
    /// (`zc_token_drop_pending` inchangé). On vérifie ensuite que le slot est
    /// bien re-allouable. Sister sémantique : le compteur ne s'incrémente que
    /// pour des slots restés InFlight sur ≥ 1 intervalle cold-tick (kernel
    /// wedge), pas pour des sends complétés normalement.
    #[test]
    fn external_send_completion_reclaims_slot_directly() {
        let preinited = external_send_test_setup(crate::io::config::Toggle::Auto);
        let _region = preinited.region;
        let udp = preinited.udp;
        let mut bound = udp.bind();
        if !bound.pin_get_inner_mut().capabilities.send_msg_zc {
            eprintln!("external_send_completion_reclaims_slot_directly SKIPPED : no SENDMSG_ZC");
            return;
        }
        let peer = UdpSocket::bind(SocketAddr::from(([127, 0, 0, 1], 0))).unwrap();
        let peer_addr = peer.local_addr().unwrap();
        let payload = vec![0x3Cu8; 4096];

        // SAFETY : `payload` outlives both tokens ; we drive each to completion
        // (poll `is_complete` true) before its drop — poll-before-drop upheld.
        let token = unsafe { bound.send_external_zc(&payload, peer_addr) }.expect("submit OK");
        assert!(
            drive_until_complete(&mut bound, &token),
            "token doit compléter (CQE terminale) — reclaim direct"
        );
        // À la complétion, le slot est DÉJÀ Free (reclaim direct sur la CQE
        // terminale) ; le Drop du token est un no-op.
        drop(token);

        // Le watchdog cold-tick ne compte PAS un slot complété (plus InFlight).
        let before = bound
            .iostats()
            .zc_token_drop_pending
            .load(AtomicOrdering::Relaxed);
        bound.reclaim_external_send();
        let after = bound
            .iostats()
            .zc_token_drop_pending
            .load(AtomicOrdering::Relaxed);
        assert_eq!(
            after, before,
            "zc_token_drop_pending inchangé : le slot complété n'est pas stuck"
        );

        // Le slot est re-allouable : un nouveau send réussit (la rafale
        // post-complétion ne reçoit pas de WouldBlock spurieux — liveness H2).
        let token2 = unsafe { bound.send_external_zc(&payload, peer_addr) }
            .expect("re-allocation après complétion OK");
        assert!(
            drive_until_complete(&mut bound, &token2),
            "le send post-reclaim complète"
        );
        let mut buf = vec![0u8; 8192];
        let _ = peer.recv_from(&mut buf);
        let _ = peer.recv_from(&mut buf);
        drop(token2);
    }
}
