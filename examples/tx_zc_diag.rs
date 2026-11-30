//! Diagnostic TX SENDMSG_ZC — émule le path façade typestate.
//!
//! .6a-3c — réactivé sur le path façade post-strip legacy. Le diag exerce
//! la chaîne TX complète :
//!   `pool.acquire() -> Slot<Reserved>` → `commit(len)` → `submit(&mut backend, meta)`
//! → `backend.drain_completions(|slot: Slot<Completed>| ...)` qui récupère
//! la complétion via le handler HRTB.
//!
//! ## Path différentiel vs `bench_udp_tx`
//!
//! - `bench_udp_tx` mesure le hot-path criterion (zero-alloc, --release).
//! - `tx_zc_diag` est un binary humanly-readable qui imprime la trace
//!   `[TX] acquire slot=N gen=M len=L → submit → drain handler called`
//!   pour debug interactif. Pas de loopback réel — la propriété `zero_copy`
//!   du `TxCompletion` réel n'est observable qu'avec un backend
//!   `UringUdpBound` (Linux io_uring + SENDMSG_ZC), à activer Task 7.
//!
//! ## Mirror-free direct import
//!
//! `MockBackend` consommé via
//! `feature test-mock` sur `cargo build --example`. Pas de duplication
//! miroir — tout drift de `submit_slot` / `drain_completions` se propage.

use zero_io::base::mock_backend::MockBackend;
use zero_io::base::{PacketBackend, PacketPoolRegion};

// NOTE: heap alloc — example setup, région 2 MiB align > stack.
fn boxed_region<const S: usize, const SS: usize>() -> Box<PacketPoolRegion<S, SS>> {
    use core::alloc::Layout;
    let layout = Layout::new::<PacketPoolRegion<S, SS>>();
    // SAFETY : F9-F — POD zéroé valide.
    unsafe {
        let raw = std::alloc::alloc_zeroed(layout) as *mut PacketPoolRegion<S, SS>;
        assert!(!raw.is_null(), "alloc_zeroed retourne null");
        Box::from_raw(raw)
    }
}

fn main() {
    // Région façade typique : 16 slots × 64 B (sufficient pour exercer le path).
    let mut region = boxed_region::<16, 64>();
    // SAFETY : F9-D — example setup mono-threadé ; init() publie offsets.
    unsafe { region.init() };

    region.with_brand(|pool| {
        let mut backend = MockBackend::new(pool);
        println!("[tx_zc_diag] facade TX path — 4 round-trips");
        println!(
            "[tx_zc_diag] pool capacity = {} (post-acquire reserve)",
            pool.capacity()
        );

        for i in 0..4 {
            let slot = pool
                .acquire()
                .unwrap_or_else(|| panic!("pool exhausted at iter {i}"));
            let slot_idx = slot.slot_idx();
            let pool_id = slot.pool_id();
            let committed = slot.commit(32);
            println!(
                "[tx_zc_diag] iter={i} acquire slot_idx={slot_idx} pool_id={pool_id} -> commit(32)"
            );
            if committed.submit(&mut backend, ()).is_err() {
                panic!("submit ok pending pas plein");
            }
            println!(
                "[tx_zc_diag] iter={i} submit ok -> pending={}",
                backend.pending_len()
            );
        }

        // Drain — handler appelle pour chaque Slot<Completed>.
        println!("[tx_zc_diag] drain_completions (drain pending)");
        backend.drain_completions(|slot| {
            println!(
                "[tx_zc_diag] handler invoked: slot_idx={} pool_id={}",
                slot.slot_idx(),
                slot.pool_id()
            );
            drop(slot);
        });

        println!(
            "[tx_zc_diag] post-drain pending={} (expect 0)",
            backend.pending_len()
        );
    });
}
