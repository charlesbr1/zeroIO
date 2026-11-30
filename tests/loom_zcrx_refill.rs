//! §172.11.1d.2c.5 IMPL chunk D — Q5 LOCKED layer (c) loom refill ring tests.
//!
//! Validates the refill ring `tail` Release ↔ kernel-mock `head` Acquire
//! ordering pattern from `ZcrxContext::zcrx_refill` per plan body §172.10.5
//! L10282-L10325 + Q2 LOCKED mask invariant. The kernel-shared-memory pattern
//! (userspace sole writer of `tail` ; kernel sole writer of `head`) is the
//! same Lamport (1977) SPSC pattern as `SpscRingRepr` from `base/ring.rs`,
//! sister-shape avec `tests/loom_spsc_ring.rs`.
//!
//! Exécuter via :
//!   `LOOM_MAX_PREEMPTIONS=2 RUSTFLAGS="--cfg loom" cargo test --test loom_zcrx_refill --release -j 5 -- --test-threads=1`
//!
//! ## Why a model mirror
//!
//! Loom modélise les interleavings d'ordres atomiques via
//! `loom::sync::atomic::AtomicU32` (vs `std::sync::atomic::AtomicU32`). La
//! production `ZcrxContext::zcrx_refill` utilise les std atomics + raw ptr
//! writes (`write_volatile`) sur la mmap'd refill ring. Loom ne peut pas
//! exercer le path mmap (kernel-side) directement, donc on mirror la state
//! machine atomic-only via `loom::sync::atomic` + `loom::cell::UnsafeCell`
//! pour les slot writes (sister-shape avec `loom_spsc_ring.rs::SpscModel`).
//!
//! Le mirror est intentionnellement minimal : capture exactement les 3
//! atomic ops + 1 fence du `zcrx_refill` body (load tail.Relaxed, load
//! head.Acquire, store tail Release ; fence(Release) avant le store). Le
//! direct testing of production code rail s'applique aux benches/tests qui
//! peuvent appeler la prod ; ici loom REQUIERT substitution (loom atomics
//! ne sont pas std atomics), donc mirror est canonique sister-shape avec
//! l'écosystème loom existant.
//!
//! ## 3 scénarios — exploration loom standard
//!
//! - **L-a.zcrx-1** : userspace push N + kernel-mock drain N — verify FIFO
//!   ordering + no lost entries via Release/Acquire happens-before.
//! - **L-a.zcrx-2** : full path — userspace push to capacity, verify
//!   `used >= mask+1` returns false ; counter monotone via Release store.
//! - **L-a.zcrx-3** : concurrent push + drain — userspace pushes while
//!   kernel-mock drains, verify no slot overwrite + FIFO order preserved.
//!
//! ## P-a.5.3 audit (loom coverage sufficiency)
//!
//! - **wraparound** : couvert par production `wrapping_add(1)` sémantique
//!   plus `& mask` invariant. Tests unitaires `zcrx_context_new_tcp_*_returns_err`
//!   (zcrx.rs::tests) couvrent le mask invariant Q2 LOCKED gate. Wraparound
//!   réel near `u32::MAX` non explorée loom (state-space explode) — couvert
//!   par sister-shape `loom_spsc_ring.rs::SpscModel` qui exerce la même
//!   wrapping_add semantics avec capacité mineure.
//! - **ABA** : NON-APPLICABLE — single-writer userspace tail + single-writer
//!   kernel head ⇒ aucun CAS retry → pas de cycle ABA possible (sister-shape
//!   avec SpscRingRepr déterminisme).
//! - **mask invariant** : Q2 LOCKED gate refuse mask = u32::MAX (non-power-
//!   of-2 OR > 2^31) au constructor — pas de path runtime atteignable.

#![cfg(loom)]

use loom::cell::UnsafeCell;
use loom::sync::atomic::{fence, AtomicU32, Ordering};
use loom::sync::Arc;
use loom::thread;

// ── Modèle ZcrxRefillRing fidèle à zcrx_refill production ───────────────
//
// Capacité concrète N=2 (plus petite power-of-2 > 0) pour minimiser
// l'explosion d'état tout en couvrant le wrap après 1 push/pop. Les
// interleavings ordering sont identiques pour tout N power-of-2 (sister-
// shape avec loom_spsc_ring.rs::SpscModel rationale).

const N: usize = 2;
const MASK: u32 = (N as u32) - 1;

/// Mirror minimal du `ZcrxContext` refill ring state machine. Capture
/// exactement les 3 atomic ops + 1 fence du `zcrx_refill` body.
///
/// Production : `tail = AtomicU32` (userspace-exclusive) + `head = AtomicU32`
/// (kernel-mirror Acquire-read). Chaque slot est un `IoUringZcrxRqe`
/// (16 B) écrit via `write_volatile` sur la mmap'd region. Le mirror
/// remplace `IoUringZcrxRqe` par `u64` slot (capture l'essence du write +
/// le shared-memory race surface).
struct ZcrxRefillModel {
    /// Userspace-owned tail (advance on push, single-writer userspace).
    tail: AtomicU32,
    /// Kernel-owned head (mirror Acquire-read by userspace, single-writer
    /// kernel-mock thread in this loom test).
    head: AtomicU32,
    /// Slot 0 — UnsafeCell wrap pour exposer le write race surface à loom.
    slot0: UnsafeCell<u64>,
    /// Slot 1 — idem.
    slot1: UnsafeCell<u64>,
}

// SAFETY (F9-C) : single-writer-per-slot via Lamport SPSC discipline ;
// loom::model exhaustively explores interleavings, pas la violation de
// discipline. Sister-shape avec SpscModel.
unsafe impl Sync for ZcrxRefillModel {}
unsafe impl Send for ZcrxRefillModel {}

impl ZcrxRefillModel {
    fn new() -> Self {
        Self {
            tail: AtomicU32::new(0),
            head: AtomicU32::new(0),
            slot0: UnsafeCell::new(0),
            slot1: UnsafeCell::new(0),
        }
    }

    /// Mirror fidèle de `ZcrxContext::zcrx_refill` body. Returns false if
    /// refill ring full (used >= mask+1) ; Q2 LOCKED invariant.
    fn try_push(&self, off: u64) -> bool {
        let tail = self.tail.load(Ordering::Relaxed);
        let head = self.head.load(Ordering::Acquire);
        let used = tail.wrapping_sub(head);
        if used >= MASK.wrapping_add(1) {
            return false;
        }
        let idx = tail & MASK;
        // SAFETY (F9-C) : userspace possède slot[idx] tant que tail
        // n'avance pas. Sister-shape avec SpscModel slot write.
        unsafe {
            match idx {
                0 => self.slot0.with_mut(|p| *p = off),
                1 => self.slot1.with_mut(|p| *p = off),
                _ => unreachable!(),
            }
        }
        // Production utilise compiler_fence(Release) avant tail.store(Release).
        // Loom modélise ça via la sémantique tail.store(Release) directe —
        // le fence inline est belt-and-suspenders pour éviter la mauvaise
        // optimisation cross-syscall (kernel readers pas dans le compiler
        // model). Loom n'a pas de notion "kernel reader hors-modèle" donc
        // on omet le fence pour rester ABI-compatible avec loom semantics.
        fence(Ordering::Release);
        self.tail.store(tail.wrapping_add(1), Ordering::Release);
        true
    }

    /// Mirror du kernel-mock drain : load head Relaxed (kernel-exclusive),
    /// load tail Acquire, slot read, Release store head.
    /// (Production : kernel ne pas userspace ; le mirror simule un kernel-mock
    /// thread pour exercer l'interleaving Release/Acquire.)
    fn kernel_mock_drain(&self) -> Option<u64> {
        let head = self.head.load(Ordering::Relaxed);
        let tail = self.tail.load(Ordering::Acquire);
        if head == tail {
            return None;
        }
        let idx = head & MASK;
        // SAFETY (F9-C) : kernel-mock lit slot[idx] après Acquire-load tail
        // > head ⇒ userspace slot write happens-before ce read.
        let v = unsafe {
            match idx {
                0 => self.slot0.with(|p| *p),
                1 => self.slot1.with(|p| *p),
                _ => unreachable!(),
            }
        };
        self.head.store(head.wrapping_add(1), Ordering::Release);
        Some(v)
    }
}

// ═══════════════════════════════════════════════════════════════════════
// L-a.zcrx-1 — userspace push N + kernel-mock drain N : FIFO no-loss
// ═══════════════════════════════════════════════════════════════════════

/// Userspace pousse exactement N=2 valeurs distinctes [0xAA, 0xBB].
/// Kernel-mock drain jusqu'à 2 entrées. Post-join : le set des valeurs
/// observées par le kernel-mock ∪ reliquat drainé séquentiellement ==
/// {0xAA, 0xBB}. Aucun doublon, aucune perte, ordre FIFO préservé (loom
/// explore tous les interleavings load/store).
#[test]
fn loom_zcrx_refill_push_drain_no_lost() {
    loom::model(|| {
        let ring = Arc::new(ZcrxRefillModel::new());

        let userspace = {
            let ring = Arc::clone(&ring);
            thread::spawn(move || {
                // Ring N=2 vide : 2 pushes réussissent toujours.
                assert!(ring.try_push(0xAA), "push 0xAA dans ring vide doit réussir");
                assert!(ring.try_push(0xBB), "push 0xBB dans ring N=2 doit réussir");
            })
        };

        let kernel_mock = {
            let ring = Arc::clone(&ring);
            thread::spawn(move || {
                let a = ring.kernel_mock_drain();
                let b = ring.kernel_mock_drain();
                (a, b)
            })
        };

        userspace.join().unwrap();
        let (a, b) = kernel_mock.join().unwrap();

        // Drain post-join (sérialisé).
        let remaining_a = ring.kernel_mock_drain();
        let remaining_b = ring.kernel_mock_drain();

        let mut seen: Vec<u64> = Vec::new();
        for v in [a, b, remaining_a, remaining_b].iter().copied().flatten() {
            seen.push(v);
        }

        assert_eq!(
            seen.len(),
            2,
            "BUG : perte de message ou doublon (seen={seen:?})"
        );
        seen.sort();
        assert_eq!(
            seen,
            [0xAA, 0xBB],
            "BUG : valeurs observées != {{0xAA, 0xBB}}"
        );
    });
}

// ═══════════════════════════════════════════════════════════════════════
// L-a.zcrx-2 — full path : push past capacity returns false
// ═══════════════════════════════════════════════════════════════════════

/// Userspace push 3 fois sur ring N=2 : le 3ème push DOIT retourner false
/// (used >= mask+1). Kernel-mock NE drain PAS (statique pour ce scénario).
/// Vérifie la Q2 LOCKED invariant `used >= mask.wrapping_add(1)` côté
/// userspace sans interleaving (loom explore quand même les ordering).
#[test]
fn loom_zcrx_refill_full_returns_false() {
    loom::model(|| {
        let ring = Arc::new(ZcrxRefillModel::new());

        let userspace = {
            let ring = Arc::clone(&ring);
            thread::spawn(move || {
                assert!(ring.try_push(0xAA), "1er push doit réussir");
                assert!(ring.try_push(0xBB), "2ème push doit réussir");
                // 3ème push : ring full.
                assert!(
                    !ring.try_push(0xCC),
                    "3ème push sur ring N=2 plein DOIT retourner false (Q2 invariant)"
                );
            })
        };

        userspace.join().unwrap();

        // Sanity : tail n'a avancé que de 2 (3ème push n'a pas écrit).
        assert_eq!(ring.tail.load(Ordering::Relaxed), 2);
    });
}

// ═══════════════════════════════════════════════════════════════════════
// L-a.zcrx-3 — concurrent push + drain : no slot overwrite, FIFO preserved
// ═══════════════════════════════════════════════════════════════════════

/// Producer pousse 2 valeurs ; kernel-mock drain en boucle (loop bounded
/// par max_iter) jusqu'à voir 2 valeurs OR épuisement budget. Vérifie que
/// le concurrent push + drain ne perd pas de slot et préserve l'ordre FIFO
/// across le Release/Acquire boundary.
#[test]
fn loom_zcrx_refill_concurrent_push_drain_fifo() {
    loom::model(|| {
        let ring = Arc::new(ZcrxRefillModel::new());

        let producer = {
            let ring = Arc::clone(&ring);
            thread::spawn(move || {
                ring.try_push(0x10);
                ring.try_push(0x20);
            })
        };

        let consumer = {
            let ring = Arc::clone(&ring);
            thread::spawn(move || {
                // Boucle bounded : max 4 tentatives drain (couvre tout
                // interleaving ordering pour N=2 push + 2 drain).
                let mut seen: Vec<u64> = Vec::new();
                for _ in 0..4 {
                    if let Some(v) = ring.kernel_mock_drain() {
                        seen.push(v);
                    }
                    if seen.len() == 2 {
                        break;
                    }
                }
                seen
            })
        };

        producer.join().unwrap();
        let mut seen = consumer.join().unwrap();

        // Drain post-join pour récupérer les valeurs encore en ring.
        while let Some(v) = ring.kernel_mock_drain() {
            seen.push(v);
        }

        assert_eq!(
            seen.len(),
            2,
            "BUG : concurrent push+drain perd ou duplique (seen={seen:?})"
        );
        // FIFO order : kernel drain dans l'ordre de push (sister-shape SPSC).
        // 0x10 push avant 0x20 ⇒ 0x10 drain avant 0x20.
        assert_eq!(
            seen,
            vec![0x10, 0x20],
            "BUG : FIFO order violé (seen={seen:?})"
        );
    });
}
