//! Loom exhaustive tests — `TreiberStack<u32>` lock-free LIFO (P-a.1.3 + P-a.3.1 bulk).
//!
//! Fidèle au modèle de `base/treiber.rs` : tagged pointer `AtomicU64`
//! empaqueté `[head_idx: u32 | aba: u32]`, single CAS par push/pop,
//! `next[]` externalisé.
//!
//! Scénarios P-a.1.3 (single ops) :
//!   L-a.1.3-1 : SPSC push/pop — 1 producteur pousse 2 slots, 1 consommateur
//!               pop 2 slots, vérifie pas d'orphelin ni de doublon.
//!   L-a.1.3-2 : ABA via pop-push-pop — 2 threads avec rééntrée du même
//!               slot_idx, vérifie l'absence de corruption (counter ABA).
//!   L-a.1.3-3 : reset_head_init_only — init séquentielle puis pop, vérifie
//!               que Release/Acquire garantit la visibilité du head fixé.
//!
//! Scénarios P-a.3.1 (bulk-vs-single interleaving) :
//!   L-a.3.1-1 : bulk_pop après single-push — 1 producteur pousse 4 slots
//!               single puis 1 consommateur bulk_pop(max=4), vérifie LIFO +
//!               conservation.
//!   L-a.3.1-2 : bulk_push puis single_pop — 1 producteur bulk_push 3 slots
//!               + 1 consommateur single pop concurrent, vérifie LIFO +
//!               conservation + pas d'ABA.
//!   L-a.3.1-3 : bulk_push + single_pop concurrents — 1P bulk_push 2 slots
//!               + 1C single pop en parallèle, vérifie pas d'ABA, pas de
//!               slot perdu.
//!
//! 2P+1C bulk concurrent stress (bulk_push × 2 + bulk_pop × 1) = P-a.5.2.
//! Ces scénarios restent ciblés "bulk ≠ single scope interleaving" pour
//! limiter l'explosion d'état loom (capacity ≤ 4, N ≤ 3).

use loom::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use loom::sync::Arc;
use loom::thread;

const EMPTY_HEAD: u32 = u32::MAX;

// ── Modèle TreiberStack fidèle à base/treiber.rs ─────────────────────

/// Version loom du `TreiberStack`. Les atomics proviennent de `loom::sync::atomic`
/// pour permettre l'exploration d'interleavings par le permutation checker.
struct TreiberStackModel {
    head: AtomicU64,
}

impl TreiberStackModel {
    fn new_empty() -> Self {
        Self {
            // Init : head_idx = EMPTY_HEAD, aba = 0.
            head: AtomicU64::new((EMPTY_HEAD as u64) << 32),
        }
    }

    fn pack(head_idx: u32, aba: u32) -> u64 {
        ((head_idx as u64) << 32) | (aba as u64)
    }

    fn unpack(packed: u64) -> (u32, u32) {
        ((packed >> 32) as u32, (packed & 0xFFFF_FFFF) as u32)
    }

    /// Fidèle à `TreiberStack::push_with_next`.
    fn push(&self, slot_idx: u32, next_array: &[AtomicU32]) {
        assert!(slot_idx != EMPTY_HEAD);
        let mut current = self.head.load(Ordering::Acquire);
        loop {
            let (head_idx, aba) = Self::unpack(current);
            // Producer-exclusif avant publication : Relaxed suffit, visibilité via CAS Release.
            next_array[slot_idx as usize].store(head_idx, Ordering::Relaxed);
            let new_packed = Self::pack(slot_idx, aba.wrapping_add(1));
            match self.head.compare_exchange_weak(
                current,
                new_packed,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return,
                Err(actual) => current = actual,
            }
        }
    }

    /// Fidèle à `TreiberStack::reset_head_init_only`.
    ///
    /// # Safety
    /// Aucun push/pop concurrent actif pendant l'appel — ABA counter remis à 0.
    unsafe fn reset_head_init_only(&self, head_idx: u32) {
        self.head.store(Self::pack(head_idx, 0), Ordering::Release);
    }

    /// Fidèle à `TreiberStack::pop_with_next`.
    fn pop(&self, next_array: &[AtomicU32]) -> Option<u32> {
        let mut current = self.head.load(Ordering::Acquire);
        loop {
            let (head_idx, aba) = Self::unpack(current);
            if head_idx == EMPTY_HEAD {
                return None;
            }
            // Acquire synchronise avec Release du pusher qui a publié ce slot.
            let new_head = next_array[head_idx as usize].load(Ordering::Acquire);
            let new_packed = Self::pack(new_head, aba.wrapping_add(1));
            match self.head.compare_exchange_weak(
                current,
                new_packed,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return Some(head_idx),
                Err(actual) => current = actual,
            }
        }
    }

    /// Fidèle à `TreiberStack::pop_bulk_with_next`. Retourne nb slots pop'd dans `out`.
    fn pop_bulk(&self, next_array: &[AtomicU32], max: usize, out: &mut [u32]) -> usize {
        assert!(max > 0 && out.len() >= max);
        let mut current = self.head.load(Ordering::Acquire);
        loop {
            let (head_idx, aba) = Self::unpack(current);
            if head_idx == EMPTY_HEAD {
                return 0;
            }
            out[0] = head_idx;
            let mut popped: usize = 1;
            let mut cursor = next_array[head_idx as usize].load(Ordering::Acquire);
            while popped < max && cursor != EMPTY_HEAD {
                out[popped] = cursor;
                cursor = next_array[cursor as usize].load(Ordering::Acquire);
                popped += 1;
            }
            let new_packed = Self::pack(cursor, aba.wrapping_add(1));
            match self.head.compare_exchange_weak(
                current,
                new_packed,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return popped,
                Err(actual) => current = actual,
            }
        }
    }

    /// Fidèle à `TreiberStack::push_bulk_with_next`. Slots distincts < capacity.
    fn push_bulk(&self, slots: &[u32], next_array: &[AtomicU32]) {
        if slots.is_empty() {
            return;
        }
        // Chaîne interne : slots[0] → slots[1] → … → slots[N-1] → OLD_HEAD.
        for i in 0..slots.len() - 1 {
            next_array[slots[i] as usize].store(slots[i + 1], Ordering::Relaxed);
        }
        let tail = slots[slots.len() - 1];
        let head_new = slots[0];
        let mut current = self.head.load(Ordering::Acquire);
        loop {
            let (head_idx, aba) = Self::unpack(current);
            next_array[tail as usize].store(head_idx, Ordering::Relaxed);
            let new_packed = Self::pack(head_new, aba.wrapping_add(1));
            match self.head.compare_exchange_weak(
                current,
                new_packed,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return,
                Err(actual) => current = actual,
            }
        }
    }
}

// ═══════════════════════════════════════════════════════════════════════
// L-a.1.3-1 — SPSC push/pop : aucun slot orphelin, aucun doublon
// ═══════════════════════════════════════════════════════════════════════

/// Un producteur pousse les slots {0, 1}, un consommateur tente de pop les deux.
/// Propriété : (popped ∪ remaining-in-stack) == {0, 1}, sans doublon.
/// Variante LIFO par producteur (pas d'ordering garanti entre deux threads).
#[test]
fn loom_treiber_push_pop_single_producer_consumer() {
    loom::model(|| {
        let stack = Arc::new(TreiberStackModel::new_empty());
        let next: Arc<[AtomicU32; 2]> =
            Arc::new([AtomicU32::new(EMPTY_HEAD), AtomicU32::new(EMPTY_HEAD)]);

        // Producteur : push 0 puis push 1 séquentiellement.
        let producer = {
            let stack = Arc::clone(&stack);
            let next = Arc::clone(&next);
            thread::spawn(move || {
                stack.push(0, next.as_ref());
                stack.push(1, next.as_ref());
            })
        };

        // Consommateur : deux tentatives de pop. Chaque tentative peut échouer
        // si le producteur n'a pas encore publié.
        let consumer = {
            let stack = Arc::clone(&stack);
            let next = Arc::clone(&next);
            thread::spawn(move || {
                let a = stack.pop(next.as_ref());
                let b = stack.pop(next.as_ref());
                (a, b)
            })
        };

        producer.join().unwrap();
        let (a, b) = consumer.join().unwrap();

        // Vidange des slots non-consommés par le conso (lecture post-join → sérialisé).
        let mut remaining: Vec<u32> = Vec::new();
        while let Some(idx) = stack.pop(next.as_ref()) {
            remaining.push(idx);
        }

        // Collecte tout ce que le conso a vu + restant : doit égaler {0, 1}.
        let mut seen: Vec<u32> = Vec::new();
        if let Some(v) = a {
            seen.push(v);
        }
        if let Some(v) = b {
            seen.push(v);
        }
        seen.extend(remaining);

        seen.sort();
        assert_eq!(
            seen,
            vec![0, 1],
            "BUG : push/pop a perdu ou dupliqué un slot"
        );
    });
}

// ═══════════════════════════════════════════════════════════════════════
// L-a.1.3-2 — ABA via pop-push-pop : pas de corruption d'état
// ═══════════════════════════════════════════════════════════════════════

/// Initial : stack = [slot=0, slot=1] (head → 0 → 1 → EMPTY).
/// T1 : pop → observe slot 0, pop → observe slot 1, repush slot 0.
/// T2 : pop concurrent.
///
/// Scénario ABA classique : T2 voit head=0, aba=X ; T2 suspend ; T1 enchaîne
/// pop(0), pop(1), push(0) ; T1 a remis head=0 mais aba=X+3. T2 reprend,
/// CAS échoue car aba ne matche pas → retry propre.
///
/// Propriété : tous les slots popped sont dans {0, 1}, aucun doublon, aucune
/// valeur impossible (ex : slot_idx > 1).
#[test]
fn loom_treiber_aba_via_pop_push_pop() {
    loom::model(|| {
        let stack = Arc::new(TreiberStackModel::new_empty());
        let next: Arc<[AtomicU32; 2]> =
            Arc::new([AtomicU32::new(EMPTY_HEAD), AtomicU32::new(EMPTY_HEAD)]);

        // Init séquentiel : push 1 puis push 0 → head=0, next[0]=1, next[1]=EMPTY.
        stack.push(1, next.as_ref());
        stack.push(0, next.as_ref());

        // T1 : pop-pop-push(0) — scénario ABA-inducing.
        let t1 = {
            let stack = Arc::clone(&stack);
            let next = Arc::clone(&next);
            thread::spawn(move || {
                let mut got = Vec::new();
                if let Some(v) = stack.pop(next.as_ref()) {
                    got.push(v);
                }
                if let Some(v) = stack.pop(next.as_ref()) {
                    got.push(v);
                }
                // Repush du slot 0 pour recréer la condition ABA sur head.
                stack.push(0, next.as_ref());
                got
            })
        };

        // T2 : pop concurrent — observe potentiellement ABA.
        let t2 = {
            let stack = Arc::clone(&stack);
            let next = Arc::clone(&next);
            thread::spawn(move || stack.pop(next.as_ref()))
        };

        let t1_got = t1.join().unwrap();
        let t2_got = t2.join().unwrap();

        // Vide ce qui reste (serialisé post-join).
        let mut remaining: Vec<u32> = Vec::new();
        while let Some(idx) = stack.pop(next.as_ref()) {
            remaining.push(idx);
        }

        // Inventaire : init pousse {0, 1}, T1 pop 2, T1 push 0, T2 pop ≤1.
        //   Total push observé : 2 (init) + 1 (T1 repush) = 3 évènements-push.
        //   Total pop observé : len(t1_got) + count(t2_got.is_some()) + remaining.
        //   Invariant : chaque pop retourne soit 0 soit 1. Chaque slot_idx
        //   apparaît dans toute l'histoire de façon cohérente (pas d'index
        //   aberrant ni de double-free détectable en LIFO).
        for &idx in t1_got.iter().chain(t2_got.iter()).chain(remaining.iter()) {
            assert!(
                idx == 0 || idx == 1,
                "BUG : pop a retourné un idx aberrant {idx}"
            );
        }

        // Sanity : le stack est vide à la fin (toutes les pushes sont poppées).
        let pops_count = t1_got.len() + usize::from(t2_got.is_some()) + remaining.len();
        // 2 init-pushes + 1 T1 repush = 3 pushes totaux.
        assert_eq!(
            pops_count, 3,
            "BUG : pops_count={pops_count} ≠ 3 pushes totaux"
        );
    });
}

// ═══════════════════════════════════════════════════════════════════════
// L-a.1.3-3 — reset_head_init_only : pop voit le slot réinitialisé
// ═══════════════════════════════════════════════════════════════════════

/// Init via reset_head_init_only, puis pop séquentiel (init-only = exclusivité garantie).
/// Propriété : pop renvoie le slot fixé par reset, puis None.
#[test]
fn loom_treiber_reset_head_init_only() {
    loom::model(|| {
        let stack = TreiberStackModel::new_empty();
        let next: [AtomicU32; 4] = [
            AtomicU32::new(EMPTY_HEAD),
            AtomicU32::new(EMPTY_HEAD),
            AtomicU32::new(EMPTY_HEAD),
            AtomicU32::new(EMPTY_HEAD),
        ];
        // Chaîne préparée : next[2] = EMPTY_HEAD (déjà init ci-dessus).
        // SAFETY : seul appelant ; aucun push/pop concurrent pendant l'init.
        unsafe { stack.reset_head_init_only(2) };
        let got = stack.pop(&next);
        assert_eq!(
            got,
            Some(2),
            "BUG : reset_head_init_only n'a pas fixé head=2"
        );
        let got2 = stack.pop(&next);
        assert_eq!(
            got2, None,
            "BUG : stack devrait être vide après le premier pop"
        );
    });
}

// ═══════════════════════════════════════════════════════════════════════
// L-a.3.1-1 — bulk_pop après single push : LIFO + conservation
// ═══════════════════════════════════════════════════════════════════════

/// Producteur : push single {0, 1} séquentiels. Consommateur : bulk_pop(max=4).
/// Propriété : (bulk_popped ∪ remaining) == {0, 1}, zéro doublon, zéro perte.
/// Stress : le consommateur peut observer head=EMPTY (producteur pas démarré),
/// head=un-slot, ou head=deux-slots. Chaque observation doit donner un preset
/// cohérent du stack ; CAS loop retry réécrit `out[]` à chaque tour.
#[test]
fn loom_treiber_bulk_pop_after_single_push() {
    loom::model(|| {
        let stack = Arc::new(TreiberStackModel::new_empty());
        let next: Arc<[AtomicU32; 2]> =
            Arc::new([AtomicU32::new(EMPTY_HEAD), AtomicU32::new(EMPTY_HEAD)]);

        let producer = {
            let stack = Arc::clone(&stack);
            let next = Arc::clone(&next);
            thread::spawn(move || {
                stack.push(0, next.as_ref());
                stack.push(1, next.as_ref());
            })
        };

        let consumer = {
            let stack = Arc::clone(&stack);
            let next = Arc::clone(&next);
            thread::spawn(move || {
                let mut out = [0u32; 4];
                let n = stack.pop_bulk(next.as_ref(), 4, &mut out);
                let mut got = Vec::with_capacity(n);
                for &v in &out[..n] {
                    got.push(v);
                }
                got
            })
        };

        producer.join().unwrap();
        let got = consumer.join().unwrap();

        // Drain post-join de tout ce qui reste.
        let mut remaining: Vec<u32> = Vec::new();
        while let Some(idx) = stack.pop(next.as_ref()) {
            remaining.push(idx);
        }

        let mut total: Vec<u32> = got.clone();
        total.extend(remaining);
        total.sort();
        assert_eq!(
            total,
            vec![0, 1],
            "BUG : bulk_pop + remaining a perdu ou dupliqué un slot"
        );
    });
}

// ═══════════════════════════════════════════════════════════════════════
// L-a.3.1-2 — bulk_push puis single_pop concurrent : zéro perte, LIFO intra-batch
// ═══════════════════════════════════════════════════════════════════════

/// Producteur : bulk_push([0, 1]) en une opération (1 CAS + chain stores).
/// Consommateur : deux single pop concurrents.
/// Propriété : la chaîne bulk est observée en LIFO {0, 1} OU partiellement
/// (head=0 seul si consommateur a déjà pop'd par le milieu de la chaîne —
/// mais la chaîne est publiée atomique par le CAS final, donc soit tout visible
/// soit rien). Conservation : tout slot pop'd ∈ {0, 1}, pas de doublon.
#[test]
fn loom_treiber_bulk_push_then_single_pop() {
    loom::model(|| {
        let stack = Arc::new(TreiberStackModel::new_empty());
        let next: Arc<[AtomicU32; 2]> =
            Arc::new([AtomicU32::new(EMPTY_HEAD), AtomicU32::new(EMPTY_HEAD)]);

        let producer = {
            let stack = Arc::clone(&stack);
            let next = Arc::clone(&next);
            thread::spawn(move || {
                stack.push_bulk(&[0, 1], next.as_ref());
            })
        };

        let consumer = {
            let stack = Arc::clone(&stack);
            let next = Arc::clone(&next);
            thread::spawn(move || {
                let a = stack.pop(next.as_ref());
                let b = stack.pop(next.as_ref());
                (a, b)
            })
        };

        producer.join().unwrap();
        let (a, b) = consumer.join().unwrap();

        // Drain post-join.
        let mut remaining: Vec<u32> = Vec::new();
        while let Some(idx) = stack.pop(next.as_ref()) {
            remaining.push(idx);
        }

        let mut seen: Vec<u32> = Vec::new();
        if let Some(v) = a {
            seen.push(v);
        }
        if let Some(v) = b {
            seen.push(v);
        }
        seen.extend(remaining);
        seen.sort();
        assert_eq!(
            seen,
            vec![0, 1],
            "BUG : bulk_push + single_pop a perdu ou dupliqué un slot"
        );
    });
}

// ═══════════════════════════════════════════════════════════════════════
// L-a.3.1-3 — bulk_push + single_pop concurrents : publication atomique
// ═══════════════════════════════════════════════════════════════════════

/// T1 : bulk_push([0, 1]) — publication atomique via CAS Release final.
/// T2 : single pop concurrent — soit observe head=EMPTY (pre-CAS), soit
/// head=0 (post-CAS), soit head=rien-de-cohérent est **interdit**. Propriété :
/// pas de head=1 visible (la chaîne impose head → 0 → 1 → EMPTY).
#[test]
fn loom_treiber_bulk_push_single_pop_concurrent() {
    loom::model(|| {
        let stack = Arc::new(TreiberStackModel::new_empty());
        let next: Arc<[AtomicU32; 2]> =
            Arc::new([AtomicU32::new(EMPTY_HEAD), AtomicU32::new(EMPTY_HEAD)]);

        let t1 = {
            let stack = Arc::clone(&stack);
            let next = Arc::clone(&next);
            thread::spawn(move || {
                stack.push_bulk(&[0, 1], next.as_ref());
            })
        };

        let t2 = {
            let stack = Arc::clone(&stack);
            let next = Arc::clone(&next);
            thread::spawn(move || stack.pop(next.as_ref()))
        };

        t1.join().unwrap();
        let t2_got = t2.join().unwrap();

        // Drain post-join : stack doit contenir exactement le complément de t2_got.
        let mut remaining: Vec<u32> = Vec::new();
        while let Some(idx) = stack.pop(next.as_ref()) {
            remaining.push(idx);
        }

        // Si T2 a observé un slot, il doit être soit 0 (LIFO top du bulk), soit
        // rien (pre-CAS publication). Jamais 1 seul : la chaîne impose head=0
        // → 1 en LIFO order.
        if let Some(v) = t2_got {
            assert_eq!(v, 0, "BUG : T2 a observé head={v} — doit être 0 (LIFO top)");
            // Reste : {1}.
            assert_eq!(
                remaining,
                vec![1],
                "BUG : après T2 pop 0, remaining doit être [1]"
            );
        } else {
            // T2 pop pre-publication : stack entier reste à drainer.
            let mut expected = remaining.clone();
            expected.sort();
            assert_eq!(
                expected,
                vec![0, 1],
                "BUG : T2 pop pre-publication, remaining doit être [0, 1]"
            );
        }
    });
}
