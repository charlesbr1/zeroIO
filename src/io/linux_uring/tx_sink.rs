//! `TxSink` concret pour Linux io_uring — zero copie via façade `PacketBufPool`.
//!
//! `conn.send()` écrit directement dans les pool slots typestate `Slot<Reserved>`
//! → zéro copie. Brand-generic via `TxBuf<'p,'b>` hook (§13.25) — Rust infère
//! `'p, 'b, S, SS` au call site sans turbofish.
//!
//! Lifetime/brand model :
//! - `'a` : borrow exclusif des state mutables (`payloads`, `batch`).
//! - `'p` : borrow du `PacketBufPool` façade (lifetime de `PacketPoolRegion`).
//! - `'b` : brand ghost-cell invariante (HRTB scope du `with_brand`).
//!
//! Coexistence migration §172a.5.6a-3b : la conversion `Slot<Reserved>` → SQE
//! `sendmsg/sendmsg_zc` n'a pas encore lieu côté `submit_slot` PacketBackend ;
//! le sink commit `Slot<Committed>` localement, qui est ensuite consommé par
//! le caller via `Slot<Committed>::submit(&mut backend, meta)` à `flush_tx`
//! time. La queue intermédiaire `payloads` retient les commits du tick courant.

use std::net::SocketAddr;

use arrayvec::ArrayVec;

use crate::base::conn::ListenerId;
use crate::base::pool_facade::PacketBufPool;
use crate::base::slot::{Committed, Slot};
use crate::io::types::MAX_TX_BATCH;
use crate::shard::protocol::{TxBuf, TxSink};

/// Entrée commit-staging — porte le `Slot<Committed>` typestate + métadonnées
/// réseau pour conversion ultérieure SQE backend.
///
/// Le slot reste valide pendant le tick (tant que le `Box<[CommittedTxEntry]>`
/// vit) ; la consommation finale se fait via `Slot<Committed>::submit` au flush.
pub struct CommittedTxEntry<'p, 'b> {
    /// Slot facade post-commit : carries `(slot_idx, generation, len, ptr, pool_id)`.
    pub slot: Slot<'p, 'b, Committed>,
    /// Listener UDP source (cohérence multi-listener).
    pub listener_id: ListenerId,
    /// Adresse source UDP locale attendue.
    pub from: SocketAddr,
    /// Adresse destination UDP distante.
    pub to: SocketAddr,
}

/// Sink TX concret pour Linux io_uring. Brand-generic facade-typed.
///
/// `payloads: &'a mut ArrayVec<CommittedTxEntry<'p,'b>, N>` : commits du tick
/// courant en attente de soumission backend. Le caller (run_tick consumer)
/// drain `payloads` après `flush_tx` et invoque `Slot<Committed>::submit`
/// pour chaque entry.
///
/// Générique sur `N` (capacité du batch) pour permettre les tests avec
/// des capacités réduites. En production : `N = MAX_TX_BATCH`.
pub struct UringTxSink<'a, 'p, 'b, const S: usize, const SS: usize, const N: usize = MAX_TX_BATCH> {
    pool: &'p PacketBufPool<'p, 'b, S, SS>,
    listener_id: ListenerId,
    payloads: &'a mut ArrayVec<CommittedTxEntry<'p, 'b>, N>,
}

impl<'a, 'p, 'b, const S: usize, const SS: usize, const N: usize>
    UringTxSink<'a, 'p, 'b, S, SS, N>
{
    /// Construit un sink TX lié au pool de paquets façade et au batch de sortie.
    #[inline]
    pub fn new(
        pool: &'p PacketBufPool<'p, 'b, S, SS>,
        listener_id: ListenerId,
        payloads: &'a mut ArrayVec<CommittedTxEntry<'p, 'b>, N>,
    ) -> Self {
        Self {
            pool,
            listener_id,
            payloads,
        }
    }

    /// Listener UDP rattaché à ce sink.
    #[inline]
    pub fn listener_id(&self) -> ListenerId {
        self.listener_id
    }
}

impl<'a, 'p, 'b, const S: usize, const SS: usize, const N: usize> TxSink<'p, 'b, S, SS>
    for UringTxSink<'a, 'p, 'b, S, SS, N>
{
    #[inline]
    fn acquire(&mut self) -> Option<TxBuf<'p, 'b>> {
        // Façade `PacketBufPool::acquire` retourne directement `Slot<Reserved>`
        // = `TxBuf<'p,'b>` via alias §13.25.
        self.pool.acquire()
    }

    #[inline]
    fn commit(&mut self, buf: TxBuf<'p, 'b>, len: usize, from: SocketAddr, to: SocketAddr) {
        debug_assert!(
            len <= u16::MAX as usize,
            "TxSink::commit: len {len} > u16::MAX"
        );
        let committed = buf.commit(len as u16);
        if !self.payloads.is_full() {
            self.payloads.push(CommittedTxEntry {
                slot: committed,
                listener_id: self.listener_id,
                from,
                to,
            });
        }
        // Batch saturé : `committed` Drop auto-release facade — pas de fuite.
    }

    #[inline]
    fn abort(&mut self, buf: TxBuf<'p, 'b>) {
        // Drop facade auto-release : transition Reserved → free pool via
        // `pool_state.return_slot(slot_idx, generation)`.
        buf.abort();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::base::pool_region::PoolRegionHandle;

    #[test]
    fn acquire_returns_valid_txbuf() {
        let handle = PoolRegionHandle::<4, 2048>::allocate();
        let _: () = handle.with_brand(|pool| {
            let mut payloads: ArrayVec<CommittedTxEntry<'_, '_>, MAX_TX_BATCH> = ArrayVec::new();
            let mut sink = UringTxSink::new(pool, 0, &mut payloads);

            let buf = sink.acquire().expect("pool non vide");
            assert_eq!(buf.capacity(), 2048);
            sink.abort(buf);
        });
    }

    #[test]
    fn commit_produces_entry() {
        let handle = PoolRegionHandle::<4, 2048>::allocate();
        let _: () = handle.with_brand(|pool| {
            let mut payloads: ArrayVec<CommittedTxEntry<'_, '_>, MAX_TX_BATCH> = ArrayVec::new();
            let mut sink = UringTxSink::new(pool, 7, &mut payloads);

            let mut buf = sink.acquire().unwrap();
            let n = buf.write_from(b"hello");
            let from: SocketAddr = "127.0.0.1:4433".parse().unwrap();
            let to: SocketAddr = "192.168.1.1:9000".parse().unwrap();
            sink.commit(buf, n, from, to);

            assert_eq!(payloads.len(), 1);
            assert_eq!(payloads[0].listener_id, 7);
            assert_eq!(payloads[0].from, from);
            assert_eq!(payloads[0].to, to);
            assert_eq!(payloads[0].slot.len(), 5);
        });
    }

    #[test]
    fn abort_returns_slot_to_pool() {
        let handle = PoolRegionHandle::<1, 64>::allocate();
        let _: () = handle.with_brand(|pool| {
            let mut payloads: ArrayVec<CommittedTxEntry<'_, '_>, MAX_TX_BATCH> = ArrayVec::new();
            let mut sink = UringTxSink::new(pool, 0, &mut payloads);

            // Acquérir le seul slot
            let buf = sink.acquire().unwrap();
            // Abort — le slot redevient disponible
            sink.abort(buf);

            // Re-acquérir le même slot — doit réussir
            let buf2 = sink.acquire().expect("slot recyclé après abort");
            sink.abort(buf2);
            assert!(payloads.is_empty());
        });
    }

    #[test]
    fn pool_exhaustion_returns_none() {
        let handle = PoolRegionHandle::<1, 64>::allocate();
        let _: () = handle.with_brand(|pool| {
            let mut payloads: ArrayVec<CommittedTxEntry<'_, '_>, MAX_TX_BATCH> = ArrayVec::new();
            let mut sink = UringTxSink::new(pool, 0, &mut payloads);

            let buf = sink.acquire().unwrap();
            // Pool épuisé — acquire retourne None
            assert!(sink.acquire().is_none());
            sink.abort(buf);
        });
    }

    #[test]
    fn multiple_commits_fill_batch() {
        let handle = PoolRegionHandle::<8, 64>::allocate();
        let _: () = handle.with_brand(|pool| {
            let mut payloads: ArrayVec<CommittedTxEntry<'_, '_>, MAX_TX_BATCH> = ArrayVec::new();
            let mut sink = UringTxSink::new(pool, 0, &mut payloads);

            let from: SocketAddr = "127.0.0.1:4433".parse().unwrap();
            let to: SocketAddr = "10.0.0.1:5000".parse().unwrap();
            for _ in 0..4 {
                let mut buf = sink.acquire().unwrap();
                let n = buf.write_from(&[0xFF]);
                sink.commit(buf, n, from, to);
            }
            assert_eq!(payloads.len(), 4);
        });
    }

    #[test]
    fn commit_on_full_batch_drops_slot() {
        // Batch capacité 2 — le 3e commit voit `payloads.is_full()` → slot Drop facade.
        let handle = PoolRegionHandle::<8, 64>::allocate();
        let _: () = handle.with_brand(|pool| {
            let mut payloads: ArrayVec<CommittedTxEntry<'_, '_>, 2> = ArrayVec::new();
            let from: SocketAddr = "127.0.0.1:4433".parse().unwrap();
            let to: SocketAddr = "10.0.0.1:5000".parse().unwrap();

            // Remplir le batch (2 slots) — scope distinct pour drop sink → libère &mut payloads.
            {
                let mut sink = UringTxSink::new(pool, 0, &mut payloads);
                for _ in 0..2 {
                    let mut buf = sink.acquire().unwrap();
                    let n = buf.write_from(&[0xAA]);
                    sink.commit(buf, n, from, to);
                }
            }
            assert_eq!(payloads.len(), 2);

            // 3e commit : batch plein → slot Drop facade (auto-release pool).
            {
                let mut sink = UringTxSink::new(pool, 0, &mut payloads);
                let mut buf = sink.acquire().unwrap();
                let n = buf.write_from(&[0xBB]);
                sink.commit(buf, n, from, to);
            }
            assert_eq!(
                payloads.len(),
                2,
                "le 3e commit n'a pas inséré (batch plein)"
            );

            // Vérifier la sanité pool — drop payloads pour libérer les 2 commits.
            drop(payloads);
            // Re-acquire jusqu'à exhaustion : le pool 8-slot doit retourner 8.
            let mut count = 0;
            let mut held: Vec<Slot<'_, '_, crate::base::slot::Reserved>> = Vec::new();
            while let Some(s) = pool.acquire() {
                held.push(s);
                count += 1;
            }
            assert_eq!(count, 8, "tous les slots libérés post-Drop payloads");
            drop(held);
        });
    }
}
