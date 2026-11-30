//! Loom exhaustive — `Slot<SharedRead>` cross-thread Drop convergence (§172a.5.2 §9 NEW).
//!
//! Couvre la propriété centrale du Design C bulk fanout : N siblings émis par
//! `share_into::<N>` peuvent Drop concurremment depuis N threads distincts ; le
//! `decrement_reader` CAS-loop doit converger à exactement UN last-drop (rc==1
//! → 0 atomique), qui appelle `return_slot` libérant le slot via Treiber. Aucun
//! double-free (return_slot called > 1×) ; aucun missed-free (return_slot
//! never called).
//!
//! ## Pourquoi un harness séparé
//!
//! `loom_pool_freestack.rs` couvre déjà 8 scénarios `PoolFreeStack` MPSC
//! (§172a.5.1 packed u64) mais aucun n'exerce les helpers `init_active_readers`
//! et `decrement_reader` concurremment (la suite actuelle s'arrête à
//! `return_slot` direct). Le pattern §172a.5.2 (init bulk avec N decrement
//! concurrent et final return_slot conditionnel) est nouveau et mérite un
//! harness dédié.
//!
//! ## Modèle
//!
//! `PoolModel<N>` réplique le packed `slot_state[]` u64 de production
//! (`(gen << 32) | rc`) avec atomics `loom::sync::atomic::AtomicU64`. Les ops
//! exposées sont :
//! - `init_active_readers(idx, gen, count)` : CAS `(gen, 0) → (gen, count)` AcqRel.
//! - `decrement_reader(idx, gen) -> bool` : CAS-loop weak `(gen, r) → (gen, r-1)` AcqRel.
//! - `return_slot(idx, gen)` : CAS `(gen, 0) → (gen+1, 0)` AcqRel.
//!
//! Identique à la production `base/pool_freestack.rs` côté sémantique atomique
//! (Tree Borrows-safe, weak-CAS retry, AcqRel Release publie le drop pour les
//! autres siblings concurrents Acquire-load le state avant CAS).
//!
//! ## Scénarios
//!
//! - **L-a.5.2-1 N=2** : 2 threads drop concurrents. State-space minimal
//!   (~10^3 interleavings). Couvre l'overlap CAS-decrement vs Acquire-load.
//! - **L-a.5.2-2 N=3** : 3 threads drop concurrents. State-space modéré
//!   (~10^4-10^5 interleavings). Couvre l'overlap 2-decrement-puis-1-load
//!   et le pivot last-drop reversal.
//! - **L-a.5.5 GRO N=4 via channels** : §172a.5.5 — share_into::<4> +
//!   distribution cross-thread via `loom::sync::mpsc::channel` (deux
//!   canaux indépendants, un par consumer) + drop ordre exploré
//!   exhaustivement. Modélise le scénario STEP174.8
//!   `UdpHandler::handle_gro_recv` où les 4 siblings d'un datagramme
//!   GRO sont routés vers des handlers distincts via channels (relay
//!   shard, stream pubsub, etc.). 3-thread harness (producer + 2
//!   consumers indépendants) où chaque thread effectue 1 ou 2
//!   `decrement_reader` pour les 4 siblings (producer-side : 2 drops
//!   séquencés post-all-sends ; consumer 1 + consumer 2 : 1 drop
//!   chacun via `recv` Acquire HB chain). Exerce :
//!   1. La barrière mpsc `send` Release ↔ `recv` Acquire (HB chain
//!      cross-thread conjoint avec le packed (gen, rc) AcqRel CAS).
//!   2. Le pattern production GRO-handler : producer émet TOUS les
//!      sibling markers en bloc puis cleanup local (vs alternance
//!      send/decrement qui sérialisait artificiellement les drops
//!      producer-side, dégradant le state-space exploré à
//!      ~N=2-équivalent — §172a.5.5 fix I-1+I-2).
//!   3. Le last-drop CAS-pivot exact-once réparti sur 3 threads
//!      (producer + 2 consumers) avec 4 décréments distincts.
//!
//! N=4 fork-join (4 threads strictement indépendants, 1 sibling
//! chacun) envisagé mais state-space loom blow-up hors budget.
//! 1 channel partagé via `loom::sync::Mutex<Receiver>` également
//! testé mais state-space dégrade hors budget (Mutex lock/unlock
//! ajoutent des interleavings cumulatifs avec recv ; >15min sans
//! converger). Variante retenue : 2 channels mpsc séparés (1:1
//! producer → consumer) → décréments cross-thread effectifs sans
//! Mutex overhead. Couvre les patterns CAS-vs-load et HB-channel
//! orthogonaux aux harness N=2/N=3 fork-join existants (qui
//! exercent uniquement thread.spawn/join Acquire).
//!
//! Iteration count mesuré post-restructure : **4,179,729** (vs 133
//! pré-fix dégradé serialized N=2-équivalent ; vs 162 N=2 baseline ;
//! comparable au N=3 fork-join 4,341,618). Runtime ≈90 s -j (nproc-1)
//! sur VM aarch64 10 GB, dans budget loom in-tree (cf. §172a.5.1
//! `loom_pool_freestack` 8 scénarios ≈10 min total).
//!
//! ## Invariants vérifiés post-join
//!
//! 1. `decrement_reader` returns `true` exactement UNE fois sur tous les threads
//!    (`last_drop_count == 1`).
//! 2. Generation post-join == generation_initial + 1 (exactement +1, pas +2 ⇒
//!    pas de double-free).
//! 3. Refcount post-join == 0 (pool vide, slot libérable).
//! 4. Slot index disponible pour `try_acquire` post-libération.

#![cfg(loom)]

use loom::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use loom::sync::{mpsc, Arc};
use loom::thread;

// FR : §172a.5.2 fix C#2 — import depuis prod via re-export
// `#[doc(hidden)] pub` (mod.rs:60-64). Pattern identique à §172a.5.1 fix
// C#3 (déduplication miroirs loom/miri). `pack_state`/`unpack_state` sont des
// `const fn` purs sur (u32, u32) → u64 — sémantique identique côté loom et
// production, donc un seul source-of-truth audité au build.
use zero_io::base::{pack_state, unpack_state};

const EMPTY_HEAD: u32 = u32::MAX;

/// Modèle réplique `PoolFreeStack` packed u64 + Treiber pour SharedRead drop.
/// Atomics importés de `loom` pour exploration exhaustive.
struct PoolModel<const N: usize> {
    head: AtomicU64,
    slot_state: [AtomicU64; N],
    next: [AtomicU32; N],
}

impl<const N: usize> PoolModel<N> {
    fn new() -> Self {
        let next = core::array::from_fn(|i| {
            if i == 0 {
                AtomicU32::new(EMPTY_HEAD)
            } else {
                AtomicU32::new((i - 1) as u32)
            }
        });
        let head = if N == 0 {
            AtomicU64::new((EMPTY_HEAD as u64) << 32)
        } else {
            AtomicU64::new((N as u64 - 1) << 32)
        };
        Self {
            head,
            slot_state: core::array::from_fn(|_| AtomicU64::new(0)),
            next,
        }
    }

    fn pack_head(head_idx: u32, aba: u32) -> u64 {
        ((head_idx as u64) << 32) | (aba as u64)
    }

    fn unpack_head(packed: u64) -> (u32, u32) {
        ((packed >> 32) as u32, (packed & 0xFFFF_FFFF) as u32)
    }

    /// Drain initial pour mettre le pool en état "tous slots acquis".
    fn try_acquire(&self) -> Option<u32> {
        let mut current = self.head.load(Ordering::Acquire);
        loop {
            let (head_idx, aba) = Self::unpack_head(current);
            if head_idx == EMPTY_HEAD {
                return None;
            }
            let new_head = self.next[head_idx as usize].load(Ordering::Acquire);
            let new_packed = Self::pack_head(new_head, aba.wrapping_add(1));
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

    fn current_generation(&self, slot_idx: u32) -> u32 {
        let packed = self.slot_state[slot_idx as usize].load(Ordering::Acquire);
        let (gen, _rc) = unpack_state(packed);
        gen
    }

    fn current_refcount(&self, slot_idx: u32) -> u32 {
        let packed = self.slot_state[slot_idx as usize].load(Ordering::Acquire);
        let (_gen, rc) = unpack_state(packed);
        rc
    }

    /// `init_active_readers` (§172a.5.1 helpers, §172a.5.2 caller `share_into`).
    /// CAS strong AcqRel `(gen, 0) → (gen, count)`. Pas de loop : init unique
    /// pre-fanout (Slot<Borrowed> single-owner garantit absence de concurrence).
    fn init_active_readers(&self, slot_idx: u32, generation: u32, count: u32) {
        let expected = pack_state(generation, 0);
        let new_packed = pack_state(generation, count);
        let _ = self.slot_state[slot_idx as usize].compare_exchange(
            expected,
            new_packed,
            Ordering::AcqRel,
            Ordering::Acquire,
        );
    }

    /// `decrement_reader` (§172a.5.2 Drop dispatch). CAS-loop weak
    /// `(gen, r) → (gen, r-1)` AcqRel. Returns `true` si rc post-decrement == 0
    /// (last-drop = caller doit `return_slot`). ABA gen mismatch → silent no-op.
    ///
    /// §172a.5.2 fix I4 — aligné panic on `rc == 0` avec la prod
    /// `pool_freestack.rs::decrement_reader` (caller-contract violation =
    /// programming bug, jamais silent no-op). tests du code de production
    /// C2 : loom mirror doit refléter prod semantics, pas diverger. Les scénarios
    /// N=2 / N=3 ne touchent jamais rc==0 par construction (init `(gen, N)`
    /// avant les N drops, retry CAS sur transitions monotones), donc l'alignement
    /// n'introduit aucun faux positif loom.
    fn decrement_reader(&self, slot_idx: u32, generation: u32) -> bool {
        loop {
            let observed = self.slot_state[slot_idx as usize].load(Ordering::Acquire);
            let (obs_gen, obs_rc) = unpack_state(observed);
            // ABA stale path : gen drift → silent no-op (slot recyclé légitimement).
            if obs_gen != generation {
                return false;
            }
            // §172a.5.2 fix I4 — caller-contract violation = panic (parité
            // prod `assert!(obs_rc > 0)`). Si jamais ce panic se déclenche, c'est
            // un bug du modèle ou un scénario nouveau qui devrait être audité.
            assert!(
                obs_rc > 0,
                "PoolModel::decrement_reader : rc=0 invariant violated (slot_idx={slot_idx}, gen={generation})"
            );
            let new_packed = pack_state(obs_gen, obs_rc - 1);
            match self.slot_state[slot_idx as usize].compare_exchange_weak(
                observed,
                new_packed,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return obs_rc == 1,
                Err(_) => continue, // retry on spurious-failure or concurrent decrement
            }
        }
    }

    /// `return_slot` packed CAS `(gen, 0) → (gen+1, 0)` AcqRel + push Treiber.
    fn return_slot(&self, slot_idx: u32, generation: u32) {
        let Some(next_gen) = generation.checked_add(1) else {
            return;
        };
        let expected = pack_state(generation, 0);
        let new_packed = pack_state(next_gen, 0);
        let _ = self.slot_state[slot_idx as usize].compare_exchange(
            expected,
            new_packed,
            Ordering::AcqRel,
            Ordering::Acquire,
        );
        let mut current = self.head.load(Ordering::Acquire);
        loop {
            let (head_idx, aba) = Self::unpack_head(current);
            self.next[slot_idx as usize].store(head_idx, Ordering::Relaxed);
            let new_head_packed = Self::pack_head(slot_idx, aba.wrapping_add(1));
            match self.head.compare_exchange_weak(
                current,
                new_head_packed,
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
// L-a.5.2-1 — N=2 concurrent SharedRead Drop : exactly-one last-drop
// ═══════════════════════════════════════════════════════════════════════

/// 2 siblings drop concurrents : exactement UN thread voit `decrement_reader == true`
/// (last-drop), exactement UN appel à `return_slot` (gen +1, exactement).
#[test]
fn shared_read_concurrent_drop_last_frees_once_n2() {
    loom::model(|| {
        let pool = Arc::new(PoolModel::<2>::new());
        // Drain initial pour "acquérir" slot 0 logiquement.
        let slot_idx = pool.try_acquire().expect("acquire slot");
        let _other = pool.try_acquire(); // Vide entièrement le pool.
        let gen_before = pool.current_generation(slot_idx);
        // Init bulk : émet 2 siblings (rc = 2).
        pool.init_active_readers(slot_idx, gen_before, 2);
        assert_eq!(pool.current_refcount(slot_idx), 2);

        // 2 threads drop concurrent — chacun appelle decrement_reader, le
        // last-drop appelle return_slot. Loom explore tous les interleavings.
        let counter_last_drop = Arc::new(AtomicU32::new(0));

        let t0 = {
            let pool = Arc::clone(&pool);
            let counter = Arc::clone(&counter_last_drop);
            thread::spawn(move || {
                if pool.decrement_reader(slot_idx, gen_before) {
                    counter.fetch_add(1, Ordering::Relaxed);
                    pool.return_slot(slot_idx, gen_before);
                }
            })
        };
        let t1 = {
            let pool = Arc::clone(&pool);
            let counter = Arc::clone(&counter_last_drop);
            thread::spawn(move || {
                if pool.decrement_reader(slot_idx, gen_before) {
                    counter.fetch_add(1, Ordering::Relaxed);
                    pool.return_slot(slot_idx, gen_before);
                }
            })
        };

        t0.join().unwrap();
        t1.join().unwrap();

        // Invariant 1 : exactement UN last-drop observé.
        assert_eq!(
            counter_last_drop.load(Ordering::Relaxed),
            1,
            "BUG : last-drop count != 1 (double-free ou missed-free)"
        );
        // Invariant 2 : generation +1 exact (no double-bump).
        assert_eq!(
            pool.current_generation(slot_idx),
            gen_before.wrapping_add(1),
            "BUG : generation post-drop != gen_before + 1"
        );
        // Invariant 3 : refcount == 0 post-libération.
        assert_eq!(
            pool.current_refcount(slot_idx),
            0,
            "BUG : refcount résiduel post-drop"
        );
        // Invariant 4 : slot re-acquerable (Treiber LIFO push réussi).
        assert_eq!(
            pool.try_acquire(),
            Some(slot_idx),
            "BUG : slot non re-pushed sur Treiber post-last-drop"
        );
    });
}

// ═══════════════════════════════════════════════════════════════════════
// L-a.5.2-2 — N=3 concurrent SharedRead Drop : exactly-one last-drop
// ═══════════════════════════════════════════════════════════════════════

/// 3 siblings drop concurrents — couvre l'interleaving 2-decrement-puis-1-load
/// (rc 3→2→1, dernier observe rc=1 et CAS atomique vers 0). Aucune state intermédiaire
/// ne doit déclencher return_slot prématurément.
#[test]
fn shared_read_concurrent_drop_last_frees_once_n3() {
    loom::model(|| {
        let pool = Arc::new(PoolModel::<2>::new());
        let slot_idx = pool.try_acquire().expect("acquire slot");
        let _other = pool.try_acquire();
        let gen_before = pool.current_generation(slot_idx);
        pool.init_active_readers(slot_idx, gen_before, 3);
        assert_eq!(pool.current_refcount(slot_idx), 3);

        let counter_last_drop = Arc::new(AtomicU32::new(0));

        let t0 = {
            let pool = Arc::clone(&pool);
            let counter = Arc::clone(&counter_last_drop);
            thread::spawn(move || {
                if pool.decrement_reader(slot_idx, gen_before) {
                    counter.fetch_add(1, Ordering::Relaxed);
                    pool.return_slot(slot_idx, gen_before);
                }
            })
        };
        let t1 = {
            let pool = Arc::clone(&pool);
            let counter = Arc::clone(&counter_last_drop);
            thread::spawn(move || {
                if pool.decrement_reader(slot_idx, gen_before) {
                    counter.fetch_add(1, Ordering::Relaxed);
                    pool.return_slot(slot_idx, gen_before);
                }
            })
        };
        let t2 = {
            let pool = Arc::clone(&pool);
            let counter = Arc::clone(&counter_last_drop);
            thread::spawn(move || {
                if pool.decrement_reader(slot_idx, gen_before) {
                    counter.fetch_add(1, Ordering::Relaxed);
                    pool.return_slot(slot_idx, gen_before);
                }
            })
        };

        t0.join().unwrap();
        t1.join().unwrap();
        t2.join().unwrap();

        assert_eq!(
            counter_last_drop.load(Ordering::Relaxed),
            1,
            "BUG : N=3 last-drop count != 1"
        );
        assert_eq!(
            pool.current_generation(slot_idx),
            gen_before.wrapping_add(1),
            "BUG : N=3 generation post-drop != gen_before + 1"
        );
        assert_eq!(pool.current_refcount(slot_idx), 0, "BUG : N=3 rc résiduel");
        assert_eq!(
            pool.try_acquire(),
            Some(slot_idx),
            "BUG : N=3 slot non re-pushed Treiber"
        );
    });
}

// ═══════════════════════════════════════════════════════════════════════
// L-a.5.5 — GRO N=4 share_into + cross-thread distribute via mpsc channel
// ═══════════════════════════════════════════════════════════════════════
//
// §172a.5.5 — STEP174.8 forward-validation : modélise le scénario où
// `UdpHandler::handle_gro_recv` (deferred) émet 4 siblings via
// `share_into::<4>` puis distribue les siblings cross-thread via channel
// (relay shard distribution, stream pubsub fanout). Le harness exerce
// la composition (channel release/acquire HB chain) ↔ (packed CAS
// AcqRel decrement_reader) — orthogonal aux harness N=2/N=3 fork-join
// qui synchronisent uniquement via thread.spawn/join.
//
// §172a.5.5 fix I-1+I-2 — restructuré pour éviter la dégradation
// state-space N=2-équivalent : (a) 2 consumer threads indépendants
// (1 sibling chacun) au lieu de 1 consumer recv 2 → ajoute 1 thread
// décrémenteur cross-thread ; (b) producer envoie TOUS les sibling
// markers en bloc PUIS effectue les 2 cleanup décréments locaux —
// parité production GRO-handler (handle_gro_recv distribue les N
// siblings AVANT toute cleanup côté handler). Sans (a)+(b) le state
// exploré était 133 itérations (vs N=2 baseline 162) — sequenced
// dégradé. Post-fix : 4 décréments répartis sur 3 threads (producer
// 2 + consumer1 1 + consumer2 1), couverture cross-thread effective
// N=4-équivalent.

/// L-a.5.5 GRO N=4 via channels — share_into::<4> + cross-thread distribute.
///
/// 1. Producer drain pool (acquérir slot logiquement).
/// 2. init_active_readers(slot, gen, 4) — bulk init refcount = 4.
/// 3. Spawn 2 consumer threads (1 sibling chacun, 1 channel chacun).
/// 4. Producer : envoie 2 sibling markers en BLOC (1 par channel ; parité
///    production GRO-handler distribute-then-cleanup), PUIS drop les 2
///    siblings locaux restants (decrement_reader×2 séquencés sur producer).
/// 5. Consumer 1 recv 1 sibling via tx1/rx1 + decrement_reader.
///    Consumer 2 recv 1 sibling via tx2/rx2 + decrement_reader.
/// 6. Join consumers.
/// 7. Invariants : last_drop_count == 1, gen post == gen_before + 1
///    EXACTEMENT, rc == 0, slot re-acquerable.
///
/// Les 2 channels release/acquire HB chains garantissent que les
/// modifications pre-send producer (init_active_readers, etc.) sont
/// visibles aux consumers post-recv ; les `decrement_reader` (4 totaux :
/// 2 producer + 2 consumers) interleavent librement par loom. Combiné
/// au packed CAS AcqRel sur `slot_state[idx]`, le last-drop est
/// exactement-once quel que soit l'ordre d'observation décrement-vs-
/// recv-drop exploré.
///
/// §172a.5.5 fix I-1+I-2 — pre-fix : 1 consumer recv 2 siblings
/// alternant send/decrement producer dégradait l'exploration à 133
/// itérations (sub-N=2 baseline 162, sequenced producer-side). Post-fix :
/// 2 consumers indépendants + 2 channels séparés + producer
/// all-sends-then-all-decrements → 4 décréments répartis sur 3 threads,
/// exploration cross-thread effective mesurée à 4,179,729 itérations
/// (comparable N=3 fork-join 4,341,618). Variante 1 channel + Mutex<rx>
/// partagé envisagée mais state-space hors budget loom.
#[test]
fn gro_split_then_shared_drop_sequence_n4_via_channel() {
    loom::model(|| {
        // Pool minimal : 2 slots → suffisant pour acquire + drain afin
        // que `try_acquire` post-libération vérifie l'invariant Treiber.
        let pool = Arc::new(PoolModel::<2>::new());
        let slot_idx = pool.try_acquire().expect("acquire slot GRO");
        let _other = pool.try_acquire().expect("drain second slot"); // Vide le pool restant (parité N=2 L268).
        let gen_before = pool.current_generation(slot_idx);
        // Init bulk : 4 siblings (parité GRO N=4 segments). Pas besoin
        // d'instancier 4 valeurs `Slot<SharedRead>` réels (loom modélise
        // uniquement le state atomique pool-side, pas les sibling structs).
        pool.init_active_readers(slot_idx, gen_before, 4);
        assert_eq!(pool.current_refcount(slot_idx), 4);

        // FR : 2 channels mpsc séparés (un par consumer). I-1 fix : 2
        // consumers indépendants au lieu de 1 consumer recv 2 → 4 décréments
        // distribués sur 3 threads, exploration cross-thread effective. 2
        // canaux distincts évitent un `loom::sync::Mutex` partagé sur un
        // unique receiver (state-space blow-up : tentatives Mutex>O(10^6)
        // hors budget loom). Chaque consumer reçoit exactement 1 sibling
        // via SON channel — Release-Acquire HB chain locale par paire.
        let (tx1, rx1) = mpsc::channel::<u32>();
        let (tx2, rx2) = mpsc::channel::<u32>();
        let counter_last_drop = Arc::new(AtomicU32::new(0));

        // Consumer 1 — recv 1 marqueur via tx1/rx1, decrement_reader.
        let consumer1 = {
            let pool = Arc::clone(&pool);
            let counter = Arc::clone(&counter_last_drop);
            thread::spawn(move || {
                // FR : recv Acquire → publie l'init_active_readers + sibling
                // marker du producer ; HB chain mpsc canonique.
                let idx = rx1.recv().expect("recv sibling consumer 1");
                if pool.decrement_reader(idx, gen_before) {
                    counter.fetch_add(1, Ordering::Relaxed);
                    pool.return_slot(idx, gen_before);
                }
            })
        };
        // Consumer 2 — recv 1 marqueur via tx2/rx2, decrement_reader.
        let consumer2 = {
            let pool = Arc::clone(&pool);
            let counter = Arc::clone(&counter_last_drop);
            thread::spawn(move || {
                let idx = rx2.recv().expect("recv sibling consumer 2");
                if pool.decrement_reader(idx, gen_before) {
                    counter.fetch_add(1, Ordering::Relaxed);
                    pool.return_slot(idx, gen_before);
                }
            })
        };

        // Producer — I-2 fix : émet TOUS les sibling markers en BLOC, PUIS
        // effectue les 2 cleanup décréments locaux (parité production
        // GRO-handler `handle_gro_recv` qui distribue les N siblings AVANT
        // toute cleanup locale). Pre-fix alternance send/decrement
        // sérialisait artificiellement le producer-side, dégradant le
        // state-space exploré.
        tx1.send(slot_idx).expect("send sibling consumer 1");
        tx2.send(slot_idx).expect("send sibling consumer 2");
        // Producer-side cleanup : 2 décréments séquencés (les 2 siblings
        // restants côté producer ; chacun peut être le last-drop selon
        // l'interleaving consumer choisi par loom).
        if pool.decrement_reader(slot_idx, gen_before) {
            counter_last_drop.fetch_add(1, Ordering::Relaxed);
            pool.return_slot(slot_idx, gen_before);
        }
        if pool.decrement_reader(slot_idx, gen_before) {
            counter_last_drop.fetch_add(1, Ordering::Relaxed);
            pool.return_slot(slot_idx, gen_before);
        }
        consumer1.join().unwrap();
        consumer2.join().unwrap();

        // Invariant 1 : exactement UN last-drop sur les 4 siblings.
        assert_eq!(
            counter_last_drop.load(Ordering::Relaxed),
            1,
            "BUG GRO N=4 : last-drop count != 1 (double-free ou missed-free)"
        );
        // Invariant 2 : generation +1 EXACTEMENT (no double-bump).
        assert_eq!(
            pool.current_generation(slot_idx),
            gen_before.wrapping_add(1),
            "BUG GRO N=4 : generation post-drop != gen_before + 1"
        );
        // Invariant 3 : refcount == 0 post-libération.
        assert_eq!(
            pool.current_refcount(slot_idx),
            0,
            "BUG GRO N=4 : refcount résiduel post-drop"
        );
        // Invariant 4 : slot re-acquerable (Treiber LIFO push réussi).
        assert_eq!(
            pool.try_acquire(),
            Some(slot_idx),
            "BUG GRO N=4 : slot non re-pushed Treiber post-last-drop"
        );
    });
}
