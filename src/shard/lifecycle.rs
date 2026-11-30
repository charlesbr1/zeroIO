use crate::base::conn::ConnId;

use super::ShardResources;

/// Marks a connection dirty unless it is already.
/// Returns `true` when the connection was effectively added to the dirty
/// queue. Returns `false` when the connection was already marked (dedup
/// hit) OR when the dirty queue is full and the push was rejected.
///
/// Uses the `dirty_mark` bitmap for O(1) dedup and the `dirty_queue` ring
/// for the FIFO processing order.
///
/// §172.8 C-B3 — IMPORTANT : the bitmap is set ONLY after a successful
/// `push`. If the queue is full, the bitmap stays unmarked so the next
/// `mark_dirty(conn_id)` call has a chance to retry once the queue
/// drains. The previous implementation marked the bitmap unconditionally
/// before pushing — when the push failed, the dedup gate then permanently
/// blocked the connection (silent starvation).
///
/// §172.8 Step 7 fix E-I10 — This is the canonical primitive for
/// future protocol handlers. Currently invoked only by tests in this
/// module + the shadow free-function `protocols/quic/state.rs::mark_dirty`
/// (`charting-transport/src/protocols/quic/state.rs:556`) used by
/// `protocols/quic/critical.rs`. When future protocols (HTTP/3 follow-up,
/// WebTransport tunnels) need a dirty-queue primitive, they should
/// consume this function rather than re-shadowing the body.
#[inline]
pub fn mark_dirty<'p, 'b, const S: usize, const SS: usize>(
    res: &mut ShardResources<'p, 'b, S, SS>,
    conn_id: ConnId,
) -> bool {
    let idx = conn_id.0 as usize;
    // Déjà marqué → pas de double insertion
    if let Some(true) = res.dirty_mark().is_marked(idx) {
        return false;
    }
    // §172.8 C-B3 — push d'abord, puis mark. Si la queue est pleine, on
    // n'a PAS marqué le bitmap → le prochain mark_dirty refera l'essai
    // une fois la queue drainée. L'inversion précédente (mark puis push
    // best-effort) provoquait une starvation silencieuse : bit set mais
    // entry absente → drain handler ne re-traite jamais la conn.
    if !res.dirty().push(conn_id) {
        return false;
    }
    let _ = res.dirty_mark().mark(idx);
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::base::pool_region::PoolRegionHandle;
    use crate::shard::DEFAULT_EVENTS_PER_TICK;

    #[test]
    fn mark_dirty_adds_to_queue() {
        let handle = PoolRegionHandle::<1, 1>::allocate();
        let _: () = handle.with_brand(|pool| {
            let mut res = ShardResources::new(16, DEFAULT_EVENTS_PER_TICK, pool);
            assert!(mark_dirty(&mut res, ConnId(3)));
            assert_eq!(res.dirty().pop(), Some(ConnId(3)));
        });
    }

    #[test]
    fn mark_dirty_dedup_same_conn() {
        let handle = PoolRegionHandle::<1, 1>::allocate();
        let _: () = handle.with_brand(|pool| {
            let mut res = ShardResources::new(16, DEFAULT_EVENTS_PER_TICK, pool);
            assert!(mark_dirty(&mut res, ConnId(5)));
            assert!(!mark_dirty(&mut res, ConnId(5))); // dédup
                                                       // Un seul élément dans la queue
            assert_eq!(res.dirty().pop(), Some(ConnId(5)));
            assert!(res.dirty().is_empty());
        });
    }

    #[test]
    fn mark_dirty_different_conns() {
        let handle = PoolRegionHandle::<1, 1>::allocate();
        let _: () = handle.with_brand(|pool| {
            let mut res = ShardResources::new(16, DEFAULT_EVENTS_PER_TICK, pool);
            assert!(mark_dirty(&mut res, ConnId(1)));
            assert!(mark_dirty(&mut res, ConnId(2)));
            assert!(mark_dirty(&mut res, ConnId(3)));
            assert_eq!(res.dirty().len(), 3);
        });
    }
}
