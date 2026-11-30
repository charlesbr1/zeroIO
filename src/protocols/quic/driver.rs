//! Adaptateurs buffer `quiche` et helpers pour les paquets RX/TX.
//!
//! Pool thread-local de Vec<u8> recyclés pour le zero-copy,
//! QuicheBuf (BufSplit), QuicheBufFactory (BufFactory),
//! et helpers de résolution de paquets.

use std::cell::RefCell;
use std::fmt;
use std::sync::Arc;
use std::time::Instant;

use quiche::{BufFactory, BufSplit, SendInfo};

use crate::io::types::TxPacket;

/// Prefix headroom reserved for QUIC flow identifiers and context bytes.
pub const QUICHE_PREFIX_CAPACITY: usize = 9;

// ── Pool thread-local de Vec<u8> recyclés ─────────────────────────

/// Taille max du pool (nombre de Vec conservés). Au-delà, le Vec est désalloué.
const ZC_POOL_MAX: usize = 32;

thread_local! {
    /// Pool de Vec<u8> recyclés pour les QuicheBuf zero-copy.
    /// Mono-thread (shard) donc pas de contention. Les Vec retournent au pool
    /// quand le dernier Arc<RecyclableBuf> est droppé par quiche (après ACK).
    static ZC_POOL: RefCell<Vec<Vec<u8>>> = const { RefCell::new(Vec::new()) };
}

/// Wrapper autour de Vec<u8> qui retourne le Vec au pool thread-local quand droppé.
/// L'Arc<RecyclableBuf> dans QuicheBuf est cloné par quiche (BufSplit::split_at).
/// Quand le DERNIER Arc est droppé, Drop s'exécute et le Vec est recyclé.
pub struct RecyclableBuf {
    data: Vec<u8>,
}

impl Drop for RecyclableBuf {
    fn drop(&mut self) {
        let mut v = std::mem::take(&mut self.data);
        v.clear();
        ZC_POOL.with(|pool| {
            let mut pool = pool.borrow_mut();
            if pool.len() < ZC_POOL_MAX {
                pool.push(v);
            }
            // Au-delà de ZC_POOL_MAX, le Vec est droppé normalement (désalloué).
        });
    }
}

impl fmt::Debug for RecyclableBuf {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RecyclableBuf")
            .field("len", &self.data.len())
            .field("cap", &self.data.capacity())
            .finish()
    }
}

/// Acquiert un Vec<u8> depuis le pool thread-local, ou en alloue un nouveau.
/// Le Vec retourné est vide (len=0) avec au moins `capacity` octets de capacité.
pub fn acquire_zc_buf(capacity: usize) -> Vec<u8> {
    ZC_POOL.with(|pool| {
        let mut pool = pool.borrow_mut();
        if let Some(mut v) = pool.pop() {
            // v est déjà clear() (fait dans RecyclableBuf::drop)
            v.reserve(capacity.saturating_sub(v.capacity()));
            v
        } else {
            Vec::with_capacity(capacity)
        }
    })
}

// ── QuicheBuf ─────────────────────────────────────────────────────

/// Minimal buffer factory used by the `quiche` connection drivers.
#[derive(Default, Clone, Debug)]
pub struct QuicheBufFactory;

impl QuicheBufFactory {
    /// Builds one splittable `quiche` buffer from a borrowed byte slice.
    pub fn from_slice(buf: &[u8]) -> QuicheBuf {
        QuicheBuf::from_slice(buf)
    }
}

/// Cloneable byte buffer used with `quiche::{stream_send_zc, send_body_zc}`.
///
/// Le Vec backing est recyclé via un pool thread-local : quand le dernier Arc
/// est droppé par quiche (après ACK), le Vec retourne au pool au lieu d'être
/// désalloué. Les appels suivants réutilisent le Vec (0 alloc après warmup).
/// L'Arc control block (~16B) est la seule allocation par appel.
#[derive(Clone, Debug)]
pub struct QuicheBuf {
    inner: Arc<RecyclableBuf>,
    start: usize,
    end: usize,
}

impl QuicheBuf {
    /// Copies `buf` into one shared backing allocation with reserved prefix headroom.
    pub fn from_slice(buf: &[u8]) -> Self {
        let mut data = acquire_zc_buf(QUICHE_PREFIX_CAPACITY + buf.len());
        data.resize(QUICHE_PREFIX_CAPACITY, 0);
        data.extend_from_slice(buf);

        Self {
            inner: Arc::new(RecyclableBuf { data }),
            start: QUICHE_PREFIX_CAPACITY,
            end: QUICHE_PREFIX_CAPACITY + buf.len(),
        }
    }

    /// Wraps a pre-built Vec into a QuicheBuf. Le Vec doit déjà contenir le
    /// headroom (`start` octets de padding) suivi des données applicatives.
    pub fn new_raw(data: Vec<u8>, start: usize) -> Self {
        let end = data.len();
        Self {
            inner: Arc::new(RecyclableBuf { data }),
            start,
            end,
        }
    }

    /// Returns the current visible payload length.
    pub fn len(&self) -> usize {
        self.end - self.start
    }

    /// Returns `true` when the visible payload is empty.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

impl AsRef<[u8]> for QuicheBuf {
    fn as_ref(&self) -> &[u8] {
        &self.inner.data[self.start..self.end]
    }
}

impl BufSplit for QuicheBuf {
    fn split_at(&mut self, at: usize) -> Self {
        assert!(self.start + at <= self.end);

        let split = Self {
            inner: Arc::clone(&self.inner),
            start: self.start + at,
            end: self.end,
        };

        self.end = self.start + at;
        split
    }

    fn try_add_prefix(&mut self, prefix: &[u8]) -> bool {
        if prefix.is_empty() {
            return true;
        }
        if self.start < prefix.len() {
            return false;
        }

        if let Some(unique) = Arc::get_mut(&mut self.inner) {
            let prefix_start = self.start - prefix.len();
            unique.data[prefix_start..self.start].copy_from_slice(prefix);
            self.start = prefix_start;
            return true;
        }

        false
    }
}

impl BufFactory for QuicheBufFactory {
    type Buf = QuicheBuf;
    type DgramBuf = Vec<u8>;

    fn buf_from_slice(buf: &[u8]) -> Self::Buf {
        QuicheBuf::from_slice(buf)
    }

    fn dgram_buf_from_slice(buf: &[u8]) -> Vec<u8> {
        buf.into()
    }
}

/// Converts one backend TX packet plus pacing instant into `quiche` send metadata.
#[inline]
pub fn send_info<'p, 'b>(packet: &TxPacket<'p, 'b>, at: Instant) -> SendInfo {
    SendInfo {
        from: packet.from,
        to: packet.to,
        at,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quiche_buf_split_preserves_visible_ranges() {
        let mut left = QuicheBuf::from_slice(b"hello world");
        let right = left.split_at(5);

        assert_eq!(left.as_ref(), b"hello");
        assert_eq!(right.as_ref(), b" world");
    }

    #[test]
    fn zc_pool_recycles_vec_on_drop() {
        ZC_POOL.with(|pool| pool.borrow_mut().clear());

        let v = acquire_zc_buf(128);
        assert!(v.capacity() >= 128);
        let qbuf = QuicheBuf::new_raw(v, 0);
        drop(qbuf);

        let pool_size = ZC_POOL.with(|pool| pool.borrow().len());
        assert_eq!(pool_size, 1, "le Vec doit être recyclé dans le pool");

        let v2 = acquire_zc_buf(64);
        assert!(v2.capacity() >= 128, "le Vec recyclé garde sa capacité");
        assert!(v2.is_empty(), "le Vec recyclé est clear()");

        let pool_after = ZC_POOL.with(|pool| pool.borrow().len());
        assert_eq!(pool_after, 0, "le pool est vidé après acquisition");
    }

    #[test]
    fn zc_pool_respects_max_size() {
        ZC_POOL.with(|pool| pool.borrow_mut().clear());

        let mut bufs: Vec<QuicheBuf> = (0..ZC_POOL_MAX + 5)
            .map(|_| QuicheBuf::new_raw(Vec::with_capacity(16), 0))
            .collect();
        bufs.clear();

        let pool_size = ZC_POOL.with(|pool| pool.borrow().len());
        assert_eq!(
            pool_size, ZC_POOL_MAX,
            "le pool ne doit pas dépasser ZC_POOL_MAX"
        );

        ZC_POOL.with(|pool| pool.borrow_mut().clear());
    }

    #[test]
    fn zc_pool_shared_arc_delays_recycle() {
        ZC_POOL.with(|pool| pool.borrow_mut().clear());

        let v = acquire_zc_buf(64);
        let qbuf = QuicheBuf::new_raw(v, 0);
        let clone = qbuf.clone();

        drop(qbuf);
        let pool_size = ZC_POOL.with(|pool| pool.borrow().len());
        assert_eq!(pool_size, 0, "Vec pas recyclé tant que l'Arc clone existe");

        drop(clone);
        let pool_size = ZC_POOL.with(|pool| pool.borrow().len());
        assert_eq!(pool_size, 1, "Vec recyclé quand le dernier Arc est droppé");

        ZC_POOL.with(|pool| pool.borrow_mut().clear());
    }

    #[test]
    fn quiche_buf_try_add_prefix_requires_unique_buffer() {
        let mut unique = QuicheBuf::from_slice(b"body");
        assert!(unique.try_add_prefix(b"H"));
        assert_eq!(unique.as_ref(), b"Hbody");

        let mut shared = unique.clone();
        assert!(!shared.try_add_prefix(b"X"));
        assert_eq!(shared.as_ref(), b"Hbody");
    }

    // .6a-3c — `resolved_recv_packet_*` + `recv_into_quiche_*` retirés :
    // les API `ResolvedRecvPacket` / `recv_into_quiche` / `recv_info` /
    // `QuicheRecvError` consommaient le legacy `RecvPacketLegacy` +
    // `PacketBufPool` / `PacketBufMutGuard`, supprimés par le strip légacy.
    // Le path production utilise `pool.borrow_from_raw(&recv_packet)` →
    // `Slot<Borrowed>` directement (cf. `quiche_shard_runtime.rs` route_rx_gro).
    //
    // .6a-3b.2 Wave 2 — `send_info_maps_backend_addresses_and_pacing_instant`
    // retiré : `TxPacket<'p,'b>.payload` est `Slot<'p,'b,Committed>` typestate
    // (non fabricable hors typestate chain). Couverture restaurée par test
    // d'intégration brandé post-Wave-3 (`tests/typestate_quic_send.rs`).
}
