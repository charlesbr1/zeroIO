//! `MockBackend` — backend test-mock in-crate (P-a.5.1).
//!
//! ## Scope & gating
//!
//! Gated `#[cfg(any(test, feature = "test-mock"))]`. Accessible depuis :
//! - les tests unitaires in-crate (`#[cfg(test)]` implicite).
//!
//! Placement `base/mock_backend.rs` (divergence plan L125 `tests/common/mock_backend.rs`)
//! **obligatoire** : l'accès à `PacketBufPool::completed_from_cqe` (signature lock
//! P-a.3.4 : `(pool_id, slot_idx, expected_gen, len)`) et `PacketPoolRegion::slot_ptr`
//! est `pub(crate)`. Un fichier sous `tests/common/` est un crate externe qui ne
//! verrait pas ces APIs.
//!
//! Visibilité `#[doc(hidden)] pub` (promue par §13.5 D-fix 2026-04-24) : le type
//! référence `PacketBufPool` (`#[doc(hidden)] pub`) dans sa signature ; le signal
//! social `#[doc(hidden)]` marque l'API comme non stable — consommation interne
//! tests/benches uniquement, jamais exportée via rustdoc public. La promotion
//! depuis `pub(crate)` a éliminé tous les miroirs structurels dans les benches
//! (les benches utilisent le code de
//! production directement). Les benches consomment `MockBackend`
//! directement via `[[bench]] ... required-features = ["test-mock"]` dans
//! `Cargo.toml` : `criterion` compile en profile `bench`, pas `test`, donc la
//! feature Cargo `test-mock` remplace le gate `#[cfg(test)]`. Résultat : un seul
//! chemin de code exercé par tests unitaires in-crate + benches criterion + tests
//! miri/loom (cf. §13.11 cleanup-item pending pour `tests/miri_*.rs` + `tests/loom_*.rs`).
//!
//! ## Cycle d'usage canonique (documente le contrat)
//!
//! ```ignore
//! region.with_brand(|pool| {
//!     let mut backend = MockBackend::new(pool);
//!     let mut slot = pool.acquire().expect("pool plein");
//!     let n = slot.write_from(b"payload");
//!     slot.commit(n as u16)
//!         .submit(&mut backend, ())
//!         .expect("backend vide → Ok, ownership kernel");
//!     backend.simulate_dma_write(0xAA);
//!     backend.drain_completions(|completed| {
//!         assert_eq!(completed.as_slice()[0], 0xAA);
//!         completed.release(); // Drop auto-release bump generation.
//!     });
//! });
//! ```
//!
//! Transitions typestate successives (P-a.2.2/2.3/2.4) :
//! `Reserved → Committed → submit(Ok) → simulate_dma_write → drain_completions →
//! Completed → Drop auto-release (bump gen + push Treiber)`.
//!
//! ## UAF guard
//!
//! `drain_completions` délègue à `PacketBufPool::completed_from_cqe` qui vérifie
//! (i) `pool_id` match (defense-in-depth cross-pool, 172a.1.7b) et (ii) la
//! generation capturée dans `pending` n'a pas été bumpée entre-temps. Stale gen
//! ou cross-pool → `Slot<Completed>` NON construit, `orphans += 1`. Aucun
//! `Slot<Borrowed>` / `Slot<Completed>` alias ne peut donc être fabriqué sur un
//! slot relâché — UAF ZCRX impossible par construction.
//!
//! ## Modèle concurrence
//!
//! `MockBackend` est strictement **single-thread** : toutes les méthodes hot-path
//! (`submit_slot`, `drain_completions`, `simulate_dma_write`, `prefill_pending`) prennent `&mut self`.
//! Pas d'impl `Sync` — partage cross-thread sous `Arc<Mutex<>>` est incompatible avec le design.
//! Les scénarios Miri M-a.5.1-1..5 exercent le modèle single-thread via Tree Borrows.
//!
//! ## Scope déféré (P-a.5.2/5.3/7.x)
//!
//! - `LoomTestBackend` multi-thread : P-a.5.2 (pool tests 2P+1C).
//! - Criterion ring benches SPSC/MPSC : P-a.5.3.
//! - Migration `MockBackend` pub + `impl PacketBackend for UringUdp` : P-a.7.1/7.2.
//! - Batch drain investigation (ShardResponse T: Copy migration) : P-a.5.2.

use std::io;
use std::time::Duration;

use arrayvec::ArrayVec;

use super::backend::{BackendCapabilities, PacketBackend};
use super::io_types::{RecvBatch, TxCompletionBatch, TxPacket};
use super::pool_facade::PacketBufPool;
use super::slot::{Completed, Slot};

/// Capacité maximale de la file pending du `MockBackend`.
///
/// 64 = taille canonique du bench 3 (plan L2460 `drain_completions batch 64`).
/// Stack-résident — taille exacte 772 B (4 B len + 64 × 12 B data avec padding align-4).
///
/// `pub(crate)` : accédée par les unit tests in-crate.
// NOTE: visibilité élargie pour benches (mirror-free depuis §13.5 D-fix) —
// signal `#[doc(hidden)]` = non API stable, consommation tests/benches only.
#[doc(hidden)]
pub const MOCK_BACKEND_PENDING_CAP: usize = 64;

/// Backend de test `#[cfg(any(test, feature = "test-mock"))]`.
///
/// ## Pending queue
///
/// `ArrayVec<[(u32 slot_idx, u32 gen, u16 len); 64]>` — couvre aussi bien les
/// scénarios mono-slot (tests Miri, bench 1-2) que la drain batch 64 (bench 3)
/// sans multiplier les types. `submit_slot` retourne `WouldBlock` quand l'ArrayVec
/// est pleine (simule backend saturé) ; `drain_completions` vide intégralement
/// la file et appelle le handler par slot, incrémentant `orphans` sur stale gen.
///
/// ## Lifetimes
///
/// - `'p` : borrow de `PacketPoolRegion` (via `PacketBufPool`). Le backend vit
///   strictement dans la même portée HRTB que le pool — pas de cross-thread.
/// - `'b` : brand ghost-cell du pool. Même brand de bout en bout.
///
/// ## Champs
///
/// - `pub pool` : exposé pour que les tests/benches puissent alterner
///   `pool.acquire()` et `backend.submit_slot()` en cours de scénario.
/// - `pending` : file interne (non-pub) — la seule voie d'observation est
///   `drain_completions`.
/// - `pub orphans` : compteur stale-gen (défense-en-profondeur observable post-drain).
///
/// ## `#[must_use]`
///
/// L'instancier sans l'utiliser ne sert à rien — le pool est déjà observable,
/// le champ `orphans` commence à 0. Warning utile pour pinpoint misuse en test.
///
/// ## Ordre des champs (§4.2)
///
/// Non `#[repr(C)]` — Rust réordonne librement. L'ordre source suit §4.2
/// pour la lisibilité (décroissant exact) : `pending` (772 B stack = 4 B len +
/// 64 × 12 B data avec padding align-4), `pool` + `orphans` (8 B chacun).
/// Le compilateur optimise sans contrainte.
// NOTE: visibilité élargie pour benches (mirror-free depuis §13.5 D-fix) —
// signal `#[doc(hidden)]` = non API stable, consommation tests/benches only.
#[doc(hidden)]
#[must_use = "MockBackend nécessite submit_slot+drain_completions pour exercer son contrat"]
pub struct MockBackend<'p, 'b, const S: usize, const SS: usize> {
    /// File pending : `(slot_idx, generation, len)` par submit Ok (772 B stack = 4 B len + 64 × 12 B data).
    pending: ArrayVec<(u32, u32, u16), MOCK_BACKEND_PENDING_CAP>,
    /// Pool HRTB-branded contre lequel le backend opère.
    pub pool: &'p PacketBufPool<'p, 'b, S, SS>,
    /// Compteur stale-gen — `drain_completions` bump si `completed_from_cqe` rejette.
    pub orphans: u64,
}

impl<'p, 'b, const S: usize, const SS: usize> MockBackend<'p, 'b, S, SS> {
    /// Construit un backend vide lié au pool. Capacité pending = `MOCK_BACKEND_PENDING_CAP` (64).
    #[inline]
    #[must_use = "MockBackend::new retourne un handle ; l'ignorer ne déclenchera aucun submit/drain"]
    pub fn new(pool: &'p PacketBufPool<'p, 'b, S, SS>) -> Self {
        Self {
            pending: ArrayVec::new(),
            pool,
            orphans: 0,
        }
    }

    /// Nombre d'ops actuellement en attente dans la file pending.
    #[inline]
    pub fn pending_len(&self) -> usize {
        self.pending.len()
    }

    /// Simule une écriture kernel DMA sur le premier octet du premier slot pending.
    ///
    /// Exerce la surface hot-path `PacketPoolRegion::slot_ptr` (pub(crate), P-a.3.3)
    /// de la même manière qu'un backend réel (post-submit, pre-completion). Les
    /// tests Miri M-a.5.1-1 utilisent ensuite `as_slice()[0]` sur le `Slot<Completed>`
    /// pour vérifier que l'octet `byte` est visible côté user — preuve par
    /// observation que la chaîne typestate propage bien le payload kernel.
    ///
    /// Le paramètre `byte: u8` est explicitement paramétré (B 2.5) — les tests
    /// utilisent des valeurs distinctes (`0xAA`, `0xAB`, `0xFF`…) pour distinguer
    /// les cycles de setup. Permet de vérifier que le bon octet est propagé
    /// sans hardcoder une valeur unique qui masquerait une régression.
    ///
    /// Noop si `pending` est vide (aucun slot à servir) — évite un panic en bench
    /// setup quand le harness peut appeler `simulate_dma_write` avant `submit_slot`.
    #[inline]
    pub fn simulate_dma_write(&mut self, byte: u8) {
        let Some(&(slot_idx, _gen, _len)) = self.pending.first() else {
            return;
        };
        // SAFETY : F9-D — `slot_idx < S` garanti par la chaîne d'invariants :
        // (i) `pending` ne contient que les tuples pushés par `submit_slot` ;
        // (ii) `submit_slot` reçoit `slot_idx` depuis `Slot<Committed>::submit`
        // qui consume un `Slot<Committed>` minté par `from_reserved_unchecked` /
        // `commit` depuis `PacketBufPool::acquire`, dont le pop Treiber borne
        // `slot_idx < S` (invariant `PoolFreeStack::try_acquire`).
        // `slot_ptr` est pub(crate) et exige exactement cette borne — accès
        // unique (`&mut self`) + typestate InFlight sémantique (kernel owns)
        // → pas d'aliasing user-side concurrent.
        unsafe {
            let ptr = self.pool.repr.slot_ptr(slot_idx);
            ptr.as_ptr().write(byte);
        }
    }

    /// Helper bench 3 : pré-remplit la file pending avec `count` entrées `(idx, gen, 1)`.
    ///
    /// `count` doit être ≤ `MOCK_BACKEND_PENDING_CAP`. Échoue via panic si la file
    /// n'a pas la place — test-only, pas de retour `Result`.
    ///
    /// Différent de `submit_slot` : ne nécessite pas de `Slot<Committed>` (évite
    /// l'acquire+commit boilerplate sur un bench qui mesure uniquement le drain).
    /// Les entrées sont forgées avec `gen = pool.generation(idx)` courante — donc
    /// valides au moment du drain si aucun cycle intervient entre prefill et drain.
    ///
    /// `assert!` unconditional (debug + release) : §4.1 "Deferred = real error,
    /// never silent no-op" — un overflow silencieux fausserait les mesures bench
    /// sans diagnostic. Code test-only, overhead irrelevant. L'`expect()` sur
    /// `try_push` formalise le contrat : si la pré-check passe, le push réussit
    /// forcément (unreachable en pratique).
    ///
    /// ## Per-entry invariants (R7-2 hardening)
    ///
    /// Release-path `drain_completions_bulk` délègue à `current_generation(slot_idx)`
    /// qui `debug_assert!(slot_idx < capacity)` — en release, un tuple forgé
    /// `slot_idx >= S` devient UB (`slot_state_ref` OOB via `.add(slot_idx)`
    /// sur `AtomicU64` array §172a.5.1). Idem `len > SS` casserait l'invariant
    /// `Slot<Committed>::len <= cap` si un backend consommait cette valeur.
    /// Les deux `assert!` ci-dessous verrouillent le contrat test-only au call
    /// site, avant qu'un overflow silencieux contamine les scénarios bench/miri.
    #[inline]
    pub fn prefill_pending(&mut self, entries: &[(u32, u32, u16)]) {
        assert!(
            entries.len() <= MOCK_BACKEND_PENDING_CAP - self.pending.len(),
            "prefill_pending : count > capacité restante ({})",
            MOCK_BACKEND_PENDING_CAP - self.pending.len()
        );
        let capacity = self.pool.capacity();
        for &(slot_idx, _gen, len) in entries {
            // Bound slot_idx pour fermer le latent UB `current_generation`
            // OOB (R7-2 promoted R5). `assert!` unconditional — test-only code,
            // coût zéro en bench (capacity hoist hors loop, len compare 1 cyc).
            assert!(
                slot_idx < capacity,
                "prefill_pending : slot_idx {} >= capacity {}",
                slot_idx,
                capacity
            );
            assert!(
                (len as usize) <= SS,
                "prefill_pending : len {} > slot size {}",
                len,
                SS
            );
            // Saga 18 — capacity check above guarantees `try_push`
            // succeeds. Discard the Result rather than `.expect()` to
            // avoid the panic-class callsite ; downstream test failure
            // would be the consequence if the invariant ever broke
            // (visible in test output as missing slot enqueue).
            let _ = self.pending.try_push((slot_idx, _gen, len));
        }
    }
}

impl<'p, 'b, const S: usize, const SS: usize> PacketBackend for MockBackend<'p, 'b, S, SS> {
    /// Pas de métadonnées — `()` couvre UDP/TCP/XDP pour le test.
    type Meta = ();

    #[inline]
    fn capabilities(&self) -> &BackendCapabilities {
        // Statique sans payload — empty() couvre tous les flags false, suffisant
        // pour exercer les call sites tick-loop qui s'appuient sur `capabilities`
        // sans en lire le contenu (pas de branching conditionnel côté production).
        const CAPS: BackendCapabilities = BackendCapabilities::empty();
        &CAPS
    }

    #[inline]
    fn arm_recv(&mut self, _budget: usize) -> io::Result<()> {
        Ok(())
    }

    #[inline]
    fn poll(
        &mut self,
        _timeout: Option<Duration>,
        _recv_out: &mut RecvBatch,
        _tx_out: &mut TxCompletionBatch,
    ) -> io::Result<()> {
        // MockBackend n'exerce pas le tick-loop — les tests hot-path utilisent
        // directement `submit_slot` / `drain_completions`.
        Ok(())
    }

    #[inline]
    fn submit_tx<'pp, 'bb>(&mut self, _batch: &[TxPacket<'pp, 'bb>]) -> io::Result<usize> {
        // R5-IMP1 — doc drift fix : MockBackend ignore le batch silencieusement.
        // Trait sig §172a.5.6a-1 : pool param supprimé (cf. §13.18 framing inversion).
        // MockBackend détient déjà `self.pool` (façade) en interne ; le batch path
        // n'est pas exercé par les scénarios mock (les tests utilisent `submit_slot`
        // typestate). `Ok(0)` documente honnêtement « batch ignoré, 0 packet
        // soumis » — pas « batch vide par contrat » : le caller passe une slice
        // potentiellement non-vide que le mock drop sans I/O.
        // .6a-3b.2 Wave 2 : HRTB `<'pp,'bb>` accepte n'importe quel scope.
        Ok(0)
    }

    #[inline]
    fn arm_wakeup(&mut self) -> io::Result<()> {
        Ok(())
    }

    /// Stocke `(slot_idx, generation, len)` dans la file pending.
    /// Retourne `WouldBlock` si la file est pleine — simule un backend saturé.
    #[inline]
    fn submit_slot(
        &mut self,
        slot_idx: u32,
        generation: u32,
        len: u16,
        _meta: Self::Meta,
    ) -> io::Result<()> {
        // `try_push` = push si place, Err(overflow) sinon. `io::ErrorKind::WouldBlock`
        // mime le comportement d'un backend kernel full (SQE ring saturé) — le
        // caller `Slot<Committed>::submit` reçoit `Err((self, WouldBlock))` et
        // garde l'ownership user, comportement canonique par contrat P-a.2.3-B.
        self.pending
            .try_push((slot_idx, generation, len))
            .map_err(|_| io::Error::from(io::ErrorKind::WouldBlock))
    }

    /// Drain toutes les entrées pending, reconstruit un `Slot<Completed>` par entrée
    /// via `completed_from_cqe`, et appelle le handler ou bump `orphans` sur stale gen.
    /// **Pending vide → no-op silencieux** (aucun handler call, `orphans` inchangé).
    #[inline]
    fn drain_completions<F>(&mut self, mut handler: F)
    where
        F: for<'pp, 'bb> FnMut(Slot<'pp, 'bb, Completed>),
    {
        // Drain en FIFO : pop depuis le début pour que le test puisse observer
        // l'ordre de submit. `ArrayVec::drain(..)` borrow `self.pending` de façon
        // exclusive — on collecte d'abord les entrées dans une petite stack-local
        // pour libérer le borrow avant l'appel au handler (évite le réemprunt).
        let drained: ArrayVec<(u32, u32, u16), MOCK_BACKEND_PENDING_CAP> =
            self.pending.drain(..).collect();
        let pool_id = self.pool.repr.free_stack.pool_id();
        for (slot_idx, generation, len) in drained {
            // `completed_from_cqe` est `pub(crate)` — signature lock P-a.3.4
            // `(pool_id, slot_idx, expected_gen, len)`. Cross-pool et stale-gen
            // filtrés à la source.
            match self
                .pool
                .completed_from_cqe(pool_id, slot_idx, generation, len)
            {
                Some(slot) => handler(slot),
                None => self.orphans = self.orphans.saturating_add(1),
            }
        }
    }
}

impl<'p, 'b, const S: usize, const SS: usize> MockBackend<'p, 'b, S, SS> {
    /// Drain batch-consumer path : release N slots via 1 `bulk_release` amorti.
    ///
    /// ## Raison d'être (investigation L2488 empirique P-a.5.2)
    ///
    /// Le contrat `PacketBackend::drain_completions<F>` (P-a.2.3 lock) construit
    /// un `Slot<Completed>` par entrée pending, remettant la release au Drop du
    /// slot côté handler — chaque slot paie **N × (fetch_add Release + CAS Treiber
    /// push)** = 2 atomic ops per-slot minimum en Drop + 1 Acquire load gen
    /// pendant la reconstruction, soit un floor structurel ≈ 10 cyc/slot
    /// (bench 3 `drain_completions_64`).
    ///
    /// Ce chemin batch-consumer contourne la reconstruction `Slot<Completed>` :
    /// 1 Acquire load gen per-slot (validation stale), accumulation des slot_idx
    /// valides dans un scratch stack, puis 1 appel `bulk_release(&valid)` qui
    /// effectue **N fetch_add Release + 1 CAS Treiber amorti**. Économie =
    /// (N-1) CAS Treiber + suppression de la construction `Slot<Completed>`
    /// (champs `ptr`/`cap`/`len`/`pool_id`/`pool_state`) qui partirait au drop
    /// de toute façon.
    ///
    /// ## Trade-off vs trait `drain_completions<F>`
    ///
    /// Perte hooking handler — impossible de remplacer `drain_completions<F>` par
    /// ce path en production tant que les consumers lisent le payload slot (ex:
    /// `as_slice()` sur `Slot<Completed>`). Usage bench-only à ce stade, la
    /// promotion production exigerait soit (a) extension du trait `PacketBackend`
    /// avec une default method `drain_completions_batch` conditionnée à
    /// `!handler_reads_payload`, soit (b) migration des call sites pour
    /// distinguer release-only vs payload-reading paths — décision déférée
    /// post-mesure empirique P-a.7.x (UringUdp impl concrète).
    ///
    /// ## Cross-pool guard
    ///
    /// Pas de check `pool_id` : les entrées pending ont été pushées via
    /// `submit_slot` qui n'accepte qu'un `(slot_idx, gen, len)` cohérent avec
    /// `self.pool` par construction (acquire+commit lié au pool branded). Pour
    /// symétrie avec `completed_from_cqe` cross-pool defense-in-depth, ce chemin
    /// bench-only n'a pas à répéter le check puisque le call graph pending-submit
    /// garantit l'invariant.
    ///
    /// Retourne le count de slots effectivement released. Les stale-gen bump
    /// `self.orphans` sans être released (gen bumpée hors-bande = slot déjà
    /// back dans Treiber via cycle parasite).
    #[inline]
    #[must_use = "drain_completions_bulk retourne le count de slots relâchés — \
                  ignorer indique confusion avec orphans"]
    pub fn drain_completions_bulk(&mut self) -> usize {
        // Drain pending dans un scratch stack — libère le borrow avant le
        // bulk_release call.
        let drained: ArrayVec<(u32, u32, u16), MOCK_BACKEND_PENDING_CAP> =
            self.pending.drain(..).collect();
        // Scratch stack pour accumuler les slot_idx + generations validés — 64 × 4 B chacun.
        // §172a.5.1 packed CAS exige (slots, generations) aligné 1:1.
        let mut valid_indices: [u32; MOCK_BACKEND_PENDING_CAP] = [0; MOCK_BACKEND_PENDING_CAP];
        let mut valid_gens: [u32; MOCK_BACKEND_PENDING_CAP] = [0; MOCK_BACKEND_PENDING_CAP];
        let mut valid_count: usize = 0;
        for (slot_idx, expected_gen, _len) in drained {
            // Acquire gen load — HB avec le Release de tout `return_slot` parasite.
            let current = self.pool.repr.free_stack.current_generation(slot_idx);
            if current == expected_gen {
                valid_indices[valid_count] = slot_idx;
                valid_gens[valid_count] = expected_gen;
                valid_count += 1;
            } else {
                self.orphans = self.orphans.saturating_add(1);
            }
        }
        if valid_count > 0 {
            // SAFETY : F9-D — chaîne d'invariants :
            // (i) `valid_indices[..valid_count]` contient des `slot_idx` issus
            //     de `self.pending` qui ont tous passé soit `submit_slot` via
            //     `Slot<Committed>::submit` minté à partir d'un `acquire` sur
            //     `self.pool` → `slot_idx < S` garanti par le pop Treiber
            //     (`PoolFreeStack::try_acquire` bound), soit `prefill_pending`
            //     qui assert `slot_idx < capacity` + `len <= SS` unconditional
            //     (release path inclus, R7-2 promoted R5) ;
            // (ii) tous distincts : `submit_slot` pushed une fois par `Slot<Committed>`,
            //      et chaque acquire donne un slot unique (Treiber stack pop) ;
            // (iii) aucun déjà dans la chaîne `next[]` : les submits entre
            //       acquire et drain n'ont jamais appelé `return_slot` — l'ownership
            //       kernel (InFlight sémantique) empêche le double-release côté user ;
            // (iv) cross-pool : branded par construction, `self.pool` unique ;
            // (v) §172a.5.1 — `valid_gens` aligné 1:1 (capture pre-validate ci-dessus).
            // Le contrat `PoolFreeStack::bulk_release` (pub(crate) unsafe) exige
            // exactement ces 5 invariants → tenus. Result discarded : cette fonction
            // est test-only/bench-only ; un GenerationExhausted ici signalerait un test
            // sortant largement de la fenêtre saine (≈ 63 jours @ 200K pps).
            let _ = unsafe {
                self.pool
                    .repr
                    .free_stack
                    .bulk_release(&valid_indices[..valid_count], &valid_gens[..valid_count])
            };
        }
        valid_count
    }
}

// ── Anchors fn-pointer pour maintenir l'API live sans `#[allow(dead_code)]`.
// Pattern identique à `treiber.rs` / `ring.rs` / `pool_facade.rs`.
//
// Instance concrète `'static, 'static, 4, 32` — arité suffisante pour détecter
// toute dérive de signature.

type MockStatic = MockBackend<'static, 'static, 4, 32>;

const _: fn(&'static PacketBufPool<'static, 'static, 4, 32>) -> MockStatic = MockStatic::new;
const _: fn(&MockStatic) -> usize = MockStatic::pending_len;
const _: fn(&mut MockStatic, u8) = MockStatic::simulate_dma_write;
const _: fn(&mut MockStatic, &[(u32, u32, u16)]) = MockStatic::prefill_pending;
const _: fn(&mut MockStatic) -> usize = MockStatic::drain_completions_bulk;

// `drain_completions` absent des anchors : F générique, fn-pointer non instanciable.
// Exercé par chaque unit test + miri M-a.5.1-1/5 → pas besoin d'anchor.

// Compile-assert Send — défense-en-profondeur contre régression future des champs ou trait bound.
// Parité avec pool_facade.rs:1048-1053 (PacketBufPool Send+Sync compile-assert).
const _: fn() = || {
    fn assert_send<T: Send>() {}
    assert_send::<MockStatic>();
};

// ── Tests unitaires ──────────────────────────────────────────────────────

/// ## SAFETY annotations dans ce module de tests
///
/// Famille unique sans tag F9 explicite : **F9-F primaire** (POD zéroé
/// valide : `AtomicU32`/`AtomicU64` construits à 0,
/// `UnsafeCell<MaybeUninit<T>>` uninit-friendly par construction), avec
/// **F9-D secondaire** (pointer arithmetic interne borné, `slot_idx < S`
/// garanti par la chaîne d'invariants `pop_with_next` → `slot_ptr`).
///
/// Phrasings observés :
///   * `// SAFETY : test mono-threadé, boxed zeroed OK avant init.`
///   * `// SAFETY : idem.` (rétro-ref à la SAFETY précédente)
///
/// Catch-all : toute variante courte / « boxed init OK » / « init mono-
/// threadés » ≡ F9-F primaire si la phrase réfère à `init` / `boxed zeroed`
/// / `mono-threadé`.
///
/// Exceptions inline (tag F9 explicite) :
/// - `boxed_region` (alloc_zeroed) : **F9-F** explicite.
/// - `simulate_dma_write` via `pool.repr.slot_ptr` (test
///   `simulate_dma_write_only_touches_first_when_multiple_pending`) :
///   **F9-D** inline (ptr-arith `slot_idx` issu de `try_acquire`).
///
/// Pattern miroir de `pool_facade.rs` L473-512 — évite la saturation
/// boilerplate sur chaque site test.
#[cfg(test)]
mod tests {
    use super::*;

    // §172a.5.3 fix C-I3 : `boxed_region` factorisé dans `base::test_support`
    // (mirror-free across udp.rs / pool_facade.rs / pool_region.rs / mock_backend.rs).
    use crate::base::test_support::boxed_region;

    #[test]
    fn new_returns_empty_backend() {
        let mut region = boxed_region::<4, 32>();
        // SAFETY : test mono-threadé, boxed zeroed OK avant init.
        unsafe { region.init() };
        region.with_brand(|pool| {
            let backend = MockBackend::new(pool);
            assert_eq!(backend.pending_len(), 0);
            assert_eq!(backend.orphans, 0);
        });
    }

    #[test]
    fn submit_slot_ok_then_drain_delivers_completed() {
        let mut region = boxed_region::<4, 32>();
        // SAFETY : idem.
        unsafe { region.init() };
        region.with_brand(|pool| {
            let mut backend = MockBackend::new(pool);
            let mut slot = pool.acquire().expect("pool plein");
            slot.write_from(&[0x5A; 8]);
            let committed = slot.commit(8);
            // `Slot<Committed>` n'impl pas `Debug` → pas de `.expect()`, pattern match.
            match committed.submit(&mut backend, ()) {
                Ok(()) => {}
                Err(_) => panic!("file vide → Ok attendu"),
            }
            assert_eq!(backend.pending_len(), 1);
            let mut delivered = 0usize;
            backend.drain_completions(|completed| {
                assert_eq!(completed.len(), 8);
                assert!(completed.slot_idx() < 4);
                delivered += 1;
                completed.release();
            });
            assert_eq!(delivered, 1);
            assert_eq!(backend.pending_len(), 0);
            assert_eq!(backend.orphans, 0);
        });
    }

    #[test]
    fn submit_slot_err_when_pending_full() {
        // Pool capacité > MOCK_BACKEND_PENDING_CAP pour saturer la file pending
        // sans épuiser le pool d'abord.
        let mut region = boxed_region::<80, 16>();
        // SAFETY : idem.
        unsafe { region.init() };
        region.with_brand(|pool| {
            let mut backend = MockBackend::new(pool);
            // Remplit la file pending (64 entrées).
            for _ in 0..MOCK_BACKEND_PENDING_CAP {
                let mut s = pool.acquire().expect("pool plein");
                s.write_from(&[0; 1]);
                match s.commit(1).submit(&mut backend, ()) {
                    Ok(()) => {}
                    Err(_) => panic!("slot < cap pending"),
                }
            }
            assert_eq!(backend.pending_len(), MOCK_BACKEND_PENDING_CAP);
            // Next submit doit échouer avec WouldBlock.
            let mut s_over = pool.acquire().expect("slot #65");
            s_over.write_from(&[0; 1]);
            let committed = s_over.commit(1);
            let (slot_back, e) = match committed.submit(&mut backend, ()) {
                Ok(()) => panic!("file pleine → Err attendu"),
                Err(ret) => ret,
            };
            assert_eq!(e.kind(), io::ErrorKind::WouldBlock);
            // Drop de `slot_back` → auto-release (bump gen + re-push Treiber).
            drop(slot_back);
            // Drain toutes les entrées pour le cleanup de test (sinon slots kernel-leaked).
            backend.drain_completions(|slot| {
                slot.release();
            });
        });
    }

    #[test]
    fn drain_empty_is_noop() {
        let mut region = boxed_region::<2, 16>();
        // SAFETY : idem.
        unsafe { region.init() };
        region.with_brand(|pool| {
            let mut backend = MockBackend::new(pool);
            let mut called = false;
            backend.drain_completions(|slot| {
                called = true;
                slot.release();
            });
            assert!(!called);
            assert_eq!(backend.orphans, 0);
        });
    }

    #[test]
    fn drain_with_stale_gen_bumps_orphans() {
        // Pool 2 slots, on acquire+submit, puis bump manuel de la generation
        // (via return_slot direct sur free_stack) pour simuler une race où le
        // slot est libéré entre submit et drain.
        let mut region = boxed_region::<2, 16>();
        // SAFETY : idem.
        unsafe { region.init() };
        let pool_id = region.free_stack.pool_id();
        region.with_brand(|pool| {
            let mut backend = MockBackend::new(pool);
            let mut slot = pool.acquire().expect("acquire");
            slot.write_from(&[0; 4]);
            let slot_idx = slot.slot_idx();
            let gen_at_submit = region.free_stack.current_generation(slot_idx);
            match slot.commit(4).submit(&mut backend, ()) {
                Ok(()) => {}
                Err(_) => panic!("Ok attendu"),
            }
            // Force gen bump hors bande — simule un cycle acquire/release parasite.
            region
                .free_stack
                .return_slot(slot_idx, gen_at_submit)
                .expect("Ok pre-wraparound");
            // Drain : la gen capturée dans pending est maintenant stale → None.
            backend.drain_completions(|slot| {
                slot.release();
            });
            assert_eq!(backend.orphans, 1, "stale gen doit bumper orphans");
            // Sanity : pool_id inchangé (check d'asymétrie cross-pool orthogonal).
            assert_eq!(pool.repr.free_stack.pool_id(), pool_id);
        });
    }

    #[test]
    fn simulate_dma_write_updates_first_pending_slot() {
        let mut region = boxed_region::<4, 32>();
        // SAFETY : idem.
        unsafe { region.init() };
        region.with_brand(|pool| {
            let mut backend = MockBackend::new(pool);
            let mut slot = pool.acquire().expect("acquire");
            slot.write_from(&[0; 1]);
            match slot.commit(1).submit(&mut backend, ()) {
                Ok(()) => {}
                Err(_) => panic!("Ok attendu"),
            }
            backend.simulate_dma_write(0xAB);
            backend.drain_completions(|completed| {
                assert_eq!(completed.as_slice()[0], 0xAB);
                completed.release();
            });
        });
    }

    #[test]
    fn simulate_dma_write_noop_when_pending_empty() {
        // Aucune panique attendue — observation directe du guard `pending.first()`.
        let mut region = boxed_region::<2, 16>();
        // SAFETY : idem.
        unsafe { region.init() };
        region.with_brand(|pool| {
            let mut backend = MockBackend::new(pool);
            backend.simulate_dma_write(0xFF);
            assert_eq!(backend.pending_len(), 0);
        });
    }

    #[test]
    fn simulate_dma_write_only_touches_first_when_multiple_pending() {
        // R5 cold improvement — vérifie que le write cible strictement le 1er slot
        // pending (pas les suivants). Régression possible si future refactor
        // propageait le write à tous les slots via itération par erreur.
        let mut region = boxed_region::<4, 16>();
        // SAFETY : idem.
        unsafe { region.init() };
        region.with_brand(|pool| {
            let mut backend = MockBackend::new(pool);
            // Simule 2 slots dans pending avec des gen/idx distincts.
            let idx0 = pool.repr.free_stack.try_acquire().expect("s0");
            let gen0 = pool.repr.free_stack.current_generation(idx0);
            let idx1 = pool.repr.free_stack.try_acquire().expect("s1");
            let gen1 = pool.repr.free_stack.current_generation(idx1);
            backend.pending.push((idx0, gen0, 4));
            backend.pending.push((idx1, gen1, 4));
            // Écrit le byte 0xFE — doit toucher idx0 uniquement, pas idx1.
            backend.simulate_dma_write(0xFE);
            // SAFETY : F9-D — idx0/idx1 valides issus de try_acquire,
            // `slot_ptr` exige `< S` : garanti par le pop Treiber.
            unsafe {
                assert_eq!(
                    pool.repr.slot_ptr(idx0).as_ptr().read(),
                    0xFE,
                    "slot 0 écrit"
                );
                assert_eq!(
                    pool.repr.slot_ptr(idx1).as_ptr().read(),
                    0x00,
                    "slot 1 intact"
                );
            }
            backend.pending.clear();
            // `return_slot` est safe fn — pas de SAFETY, cleanup direct
            // pour éviter Drop côté Slot (pas construit ici).
            pool.repr
                .free_stack
                .return_slot(idx0, gen0)
                .expect("Ok pre-wraparound");
            pool.repr
                .free_stack
                .return_slot(idx1, gen1)
                .expect("Ok pre-wraparound");
        });
    }

    #[test]
    #[should_panic(expected = "prefill_pending")]
    fn prefill_pending_panics_on_overflow() {
        // Regression boundary : `prefill_pending` avec count > capacité restante doit
        // panic en debug ET en release. `assert!` unconditional — §4.1 "Deferred = real
        // error, never silent no-op". On utilise un tableau de 65 entrées sur file vide
        // (capacité = 64). `#[should_panic(expected = "prefill_pending")]` match le
        // message de l'`assert!` promu (plus `debug_assert!`).
        let mut region = boxed_region::<2, 16>();
        // SAFETY : idem.
        unsafe { region.init() };
        region.with_brand(|pool| {
            let mut backend = MockBackend::new(pool);
            // 65 entrées > MOCK_BACKEND_PENDING_CAP (64) → assert fires (debug + release).
            let entries: Vec<(u32, u32, u16)> = (0..65).map(|i| (i as u32, 0u32, 1u16)).collect();
            backend.prefill_pending(&entries);
        });
    }

    #[test]
    #[should_panic(expected = "slot_idx")]
    fn prefill_pending_panics_on_oob_slot_idx() {
        // Regression boundary R7-2 : `slot_idx >= capacity` doit panic (debug + release)
        // pour fermer le latent UB `current_generation` OOB via `.add(slot_idx)` sur
        // `slot_state[]` (§172a.5.1) lors du drain. Pool capacity=2, on forge slot_idx=5.
        let mut region = boxed_region::<2, 16>();
        // SAFETY : idem.
        unsafe { region.init() };
        region.with_brand(|pool| {
            let mut backend = MockBackend::new(pool);
            backend.prefill_pending(&[(5, 0, 1)]);
        });
    }

    #[test]
    #[should_panic(expected = "slot size")]
    fn prefill_pending_panics_on_oob_len() {
        // Regression boundary R7-2 : `len > SS` doit panic pour préserver
        // l'invariant `Slot<Committed>::len <= cap` côté drain consumer.
        // SS=16, on forge len=100.
        let mut region = boxed_region::<2, 16>();
        // SAFETY : idem.
        unsafe { region.init() };
        region.with_brand(|pool| {
            let mut backend = MockBackend::new(pool);
            backend.prefill_pending(&[(0, 0, 100)]);
        });
    }

    #[test]
    fn drain_completions_bulk_happy_path_releases_all() {
        // Happy path : N=8 submits → drain_completions_bulk release les 8 via
        // 1 CAS amorti. Orphans inchangé, pool récupère la capacité.
        let mut region = boxed_region::<16, 32>();
        // SAFETY : idem.
        unsafe { region.init() };
        region.with_brand(|pool| {
            let mut backend = MockBackend::new(pool);
            for _ in 0..8 {
                let mut s = pool.acquire().expect("acquire");
                s.write_from(&[0; 4]);
                match s.commit(4).submit(&mut backend, ()) {
                    Ok(()) => {}
                    Err(_) => panic!("Ok attendu"),
                }
            }
            assert_eq!(backend.pending_len(), 8);
            let released = backend.drain_completions_bulk();
            assert_eq!(released, 8, "8 slots released via bulk path");
            assert_eq!(backend.pending_len(), 0);
            assert_eq!(backend.orphans, 0, "pas d'orphans en happy path");
            // Sanity : le pool doit accepter un nouvel acquire (slots restitués).
            let _s = pool.acquire().expect("pool restauré post-bulk-release");
        });
    }

    #[test]
    fn drain_completions_bulk_stale_gen_bumps_orphans() {
        // Stale-gen : submit + return_slot hors bande (bump gen) → drain_completions_bulk
        // détecte le mismatch Acquire load, bump orphans, retourne 0 valid.
        let mut region = boxed_region::<2, 16>();
        // SAFETY : idem.
        unsafe { region.init() };
        region.with_brand(|pool| {
            let mut backend = MockBackend::new(pool);
            let mut slot = pool.acquire().expect("acquire");
            slot.write_from(&[0; 4]);
            let slot_idx = slot.slot_idx();
            let gen_at_submit = region.free_stack.current_generation(slot_idx);
            match slot.commit(4).submit(&mut backend, ()) {
                Ok(()) => {}
                Err(_) => panic!("Ok attendu"),
            }
            // Force gen bump hors bande.
            region
                .free_stack
                .return_slot(slot_idx, gen_at_submit)
                .expect("Ok pre-wraparound");
            let released = backend.drain_completions_bulk();
            assert_eq!(released, 0, "stale gen → 0 valid");
            assert_eq!(backend.orphans, 1, "stale gen bump orphans");
            assert_eq!(backend.pending_len(), 0, "pending drained même si 0 valid");
        });
    }

    #[test]
    fn drain_completions_bulk_empty_returns_zero() {
        // Empty pending → drain_completions_bulk retourne 0 sans appel bulk_release.
        let mut region = boxed_region::<2, 16>();
        // SAFETY : idem.
        unsafe { region.init() };
        region.with_brand(|pool| {
            let mut backend = MockBackend::new(pool);
            let released = backend.drain_completions_bulk();
            assert_eq!(released, 0, "empty pending → 0 released");
            assert_eq!(backend.orphans, 0);
        });
    }

    #[test]
    fn prefill_pending_populates_queue() {
        // Vérifie que `prefill_pending` met bien `count` entrées dans la file
        // pending — contrat minimal. Le comportement de drain sur entrées
        // forgées (gen match vs orphan) est couvert par `drain_with_stale_gen_*`
        // et par le bench 3. Ici on contrôle uniquement le populate + la
        // longueur observable.
        let mut region = boxed_region::<4, 16>();
        // SAFETY : idem.
        unsafe { region.init() };
        region.with_brand(|pool| {
            let mut backend = MockBackend::new(pool);
            // Forge 3 entrées avec stale gen (u32::MAX sera toujours stale
            // puisque les gens réelles démarrent à 0).
            let entries = [(0u32, u32::MAX, 1u16), (1, u32::MAX, 1), (2, u32::MAX, 1)];
            backend.prefill_pending(&entries);
            assert_eq!(backend.pending_len(), 3, "prefill populate 3 entrées");
            // Drain : toutes entrées → orphans (stale gen), aucune delivered.
            let mut delivered = 0usize;
            backend.drain_completions(|slot| {
                delivered += 1;
                slot.release();
            });
            assert_eq!(delivered, 0, "stale gen → aucune delivery");
            assert_eq!(backend.orphans, 3, "3 orphans remontés");
        });
    }
}
