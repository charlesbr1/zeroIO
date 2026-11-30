// Compatibilité ascendante : types déplacés vers `base/io_types` depuis P-a.1.2.
// Les définitions canoniques sont dans `crate::base::io_types`.
pub use crate::base::io_types::{
    RecvBatch, RecvPacket, TxBatch, TxCompletion, TxCompletionBatch, TxPacket, MAX_RX_BATCH,
    MAX_TX_BATCH, MAX_TX_COMPLETIONS_PER_POLL,
};

#[cfg(test)]
mod tests {
    use super::*;

    // .6a-3c : `RecvPacket` (canonique) est `Copy` `'static`, construction
    // mécanique sans pool brandé. Les tests d'intégration vivent dans
    // `tests/miri_pool_facade.rs` et exercent la chaîne complète façade →
    // borrow_from_raw via `PoolRegionHandle::with_brand`.

    #[test]
    fn tx_completion_construction() {
        let c = TxCompletion {
            send_id: 99,
            zero_copy: true,
        };
        assert_eq!(c.send_id, 99);
        assert!(c.zero_copy);

        let c2 = TxCompletion {
            send_id: 100,
            zero_copy: false,
        };
        assert!(!c2.zero_copy);
    }

    #[test]
    fn batch_type_aliases_have_correct_capacity() {
        let recv: RecvBatch = RecvBatch::new();
        assert_eq!(recv.capacity(), MAX_RX_BATCH);

        let tx_comp: TxCompletionBatch = TxCompletionBatch::new();
        assert_eq!(tx_comp.capacity(), MAX_TX_COMPLETIONS_PER_POLL);

        let tx: TxBatch<'static, 'static> = TxBatch::new();
        assert_eq!(tx.capacity(), MAX_TX_BATCH);
    }

    #[test]
    fn recv_packet_size_within_budget() {
        // .6a-3c : `RecvPacket` promu canonique `RecvPacket` ; layout 96 B
        // figé (cf. assert const dans `base/io_types.rs`).
        assert!(std::mem::size_of::<RecvPacket>() == 96);
    }

    #[test]
    fn tx_packet_size_within_budget() {
        // .6a-3b.2 Wave 2 : 104 → 120 B (Slot<Committed> 32 B vs PacketBufLease 16 B).
        assert!(std::mem::size_of::<TxPacket<'static, 'static>>() == 120);
    }

    #[test]
    fn tx_completion_size_within_budget() {
        assert!(std::mem::size_of::<TxCompletion>() == 16);
    }
}
