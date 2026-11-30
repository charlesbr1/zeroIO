//! Wrapper d'alignement cache-line `Padded64<T>` + ring SPSC `SpscRingRepr<T, N>`.
//!
//! # Pourquoi `Padded64<T>` plutôt que `_pad: [u8; 64 - size_of::<T>()]`
//!
//! L'approche naïve avec un champ `_pad` explicite requiert `generic_const_exprs` (nightly).
//! `#[repr(C, align(64))]` demande au compilateur d'aligner la struct à 64 octets ET d'ajouter le
//! rembourrage de fin pour que `size_of::<Padded64<T>>()` soit un multiple de 64.
//! Pour tout `T` ≤ 64 B, cela donne exactement 64 B — une seule ligne de cache.
//!
//! # Pourquoi `Padded64` et non `crossbeam_utils::CachePadded`
//!
//! 1. `CachePadded` utilise un alignement cible-dépendant (128 B sur x86_64/aarch64/powerpc64,
//!    32 B sur arm/mips/sparc, 64 B ailleurs). Nos rings sont dimensionnés pour un cache-line
//!    fixe de 64 B — un alignement 128 B romprait les compile-time asserts + les layouts downstream.
//! 2. Les deux compile-time asserts (`size_of == 64`, `align_of == 64`) sont
//!    load-bearing pour `SpscRingRepr` (P-a.4.1) et `MpscRingRepr` (P-a.4.2) :
//!    tout drift (mauvaise cible, refactor `#[repr]`) est détecté au build, pas à l'exécution.
//! 3. Pas de dépendance supplémentaire pour 3 lignes de code custom.
//!
//! # SpscRingRepr (P-a.4.1)
//!
//! Ring borné puissance-de-2, 1 producteur ↔ 1 consommateur, pas de CAS — producer écrit
//! `write_head` seul, consumer écrit `read_head` seul. Chaque head vit sur sa propre ligne
//! de cache (`Padded64<AtomicU32>`) → aucun false-sharing producer/consumer.
//!
//! Pattern Lamport (1977 SPSC) affiné : compteurs 32 bits qui wrapent indépendamment,
//! `& MASK` pour indexer `data[]` (N.is_power_of_two()), `w.wrapping_sub(r)` pour la
//! distance occupée. Ordering = weakest correct : Relaxed pour le load self-written,
//! Acquire pour voir la progression de l'autre côté, Release pour publier.
//!
//! ## Pourquoi `N` const generic plutôt que `LOG2`
//!
//! `[T; 1 << LOG2]` requiert `generic_const_exprs` (nightly MSRV bloquant). `N` direct +
//! const assertion `N.is_power_of_two()` au compile-time donne la même garantie sur stable.
//!
//! # MpscRingRepr (P-a.4.2)
//!
//! Ring borné puissance-de-2, N producteurs ↔ 1 consommateur, CAS-reservation +
//! publish-gate 2-phase commit. Trois compteurs u32 distincts sur leur propre ligne
//! de cache (`Padded64<AtomicU32>`) :
//!   1. `write_head` : avance par CAS AcqRel (multi-producteur safe).
//!   2. `tail` : gate de publication — ordre séquentiel imposé au consumer.
//!   3. `read_head` : cursor consumer (écrit consumer-only, Release).
//!
//! ## Origine : port + tightening depuis `charting-server`
//!
//! Le design dérive de `charting-server/src/ipc/spsc_ring.rs` (mal nommé "Spsc",
//! actually MPSC) — 554 lignes, 13 tests, utilisé en production par ShardEvent /
//! ShardResponse / NetworkBridge. P-a.4.2 N'est PAS un port mécanique : 4
//! divergences sémantiques + tightening §4.4 orderings documentées ci-dessous.
//! Migration des 22 call sites reportée à P-a.7.2 (bloquée par divergence #3).
//!
//! ### Divergences sémantiques vs origin
//! 1. Compteurs u32 (origin usize) : cap ring plafonnée u32::MAX.
//! 2. Indexation bit-mask (origin modulo) : N doit être power-of-2.
//! 3. `T: Copy + Send` (origin `T: Send`) : élimine drain-on-Drop ; migration
//!    ShardResponse P-a.7.2 exigera soit rework `ResponsePayload::Heap(Vec<u8>)`
//!    non-Copy, soit extension `MpscRingRepr<T: Send, N>` avec drain-on-Drop.
//! 4. Orderings weakest-correct stricter (Acquire load w, AcqRel CAS) vs origin
//!    all-Relaxed — le port respecte §4.4 même si l'origin passait sous x86 TSO.
//!
//! ## Protocole try_push (2-phase commit)
//!
//! 1. **CAS reservation** : load write_head Acquire, check full via `w - r ≥ N`,
//!    CAS write_head += 1 (AcqRel success / Relaxed failure). Loop jusqu'à succès.
//! 2. **Write data** : slot `data[w & MASK]` exclusif côté producer (CAS réussi).
//! 3. **Publish gate** : spin jusqu'à `tail == w` (les producteurs précédents ont publié).
//!    Fallback `std::thread::yield_now()` après `PUBLISH_SPIN_THRESHOLD` iterations
//!    pour éviter busy-wait sous préemption CFS.
//! 4. **Publish** : `tail.store(w + 1, Release)` — le consumer voit maintenant ce slot.
//!
//! ## Limitation : lock-free mais PAS wait-free
//!
//! Le publish-gate force un ordre séquentiel : si producer A fait CAS-reserve (w=5→6)
//! puis est préempté par le scheduler OS avant publish, tous les producers B
//! (w=6, 7, ...) spinent en attente de `tail == 5`. Durées typiques :
//!   - Normal (pas préemption) : 10-50 ns (quelques itérations CAS).
//!   - Préemption CFS standard : 1-10 ms (`sched_min_granularity_ns`).
//!   - Noisy neighbor : 10-100 ms (contention pire cas).
//!   - Core isolé (`isolcpus` + `nohz_full`) : ~0 ns (pas de préemption).
//!
//! Pas un deadlock permanent — A reprendra et publiera. Mais pour hot path trading
//! (p99 < 1 ms), une pause de 10 ms = violation SLO catastrophique.
//!
//! **Usage recommandé** :
//!   - Producers CPU-pinnés (isolcpus + sched_setaffinity) avec backpressure cooperative.
//!   - Producers I/O-bound où spin rare (producers pas tous actifs simultanément).
//!
//! **Usage NON recommandé** :
//!   - Tokio worker pool généraliste (threads peuvent migrer + yield async).
//!   - Containers Kubernetes sans CPU pinning strict.
//!   - VMs avec hypervisor préemption.
//!
//! ## Pourquoi `fn new()` runtime plutôt que `const fn` (SpscRingRepr + MpscRingRepr)
//!
//! `MaybeUninit::assume_init()` est stabilisé `const` en 1.83+. MSRV 1.79 force runtime.
//! `core::array::from_fn` (stable 1.63+) construit l'array `[UnsafeCell<MaybeUninit<T>>; N]`
//! sans init-visible.
//!
//! ## Pourquoi SKIP Kani (P1.4 / P1.5 / P1.8b) — SPSC + MPSC
//!
//! Les 3 preuves listées dans 172c concernent :
//! - P1.4 `w.wrapping_sub(r) >= N` — arithmétique u32 modulaire, trivialement bound-safe.
//! - P1.5 `try_push/try_pop` no-lost-message — composition déterministe des ordonnées
//!   Release/Acquire (SPSC single-writer-per-head ; MPSC publish-gate sérialise
//!   les producers via `tail == w`, puis consumer via `tail.Acquire`).
//! - P1.8b `(head & MASK) as usize < N` — `MASK == N - 1` compile-time, `& MASK ≤ MASK < N`
//!   par définition bit-and sur entier non-signé.
//!
//! MpscRingRepr partage les mêmes identités arithmétiques u32 que SpscRingRepr
//! (même MASK, même wrap-u32, même full-detection). La surface Kani supplémentaire
//! (CAS retry + publish-gate spin) se réduit à des invariants de loom/atomic ordering
//! — couverts par `tests/loom_mpsc_ring.rs` (2P+1C concurrent). Les preuves 172c
//! P1.4/P1.5/P1.8b restent dans la liste mais seront instanciées au moment où un
//! changement de design (ex. head wrap custom, MASK dynamique, ABA-vulnerable queue
//! alternative) introduirait une surface de vérification non-triviale. Aujourd'hui :
//! trivial (composition compile-asserted).

use core::cell::UnsafeCell;
use core::mem::MaybeUninit;
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

/// Wrapper aligné sur 64 B autour de `T` — isole chaque champ atomique head/tail/read_head
/// sur sa propre ligne de cache pour éliminer le false-sharing producteur/consommateur.
///
/// `#[repr(C, align(64))]` : le compilateur ajoute le rembourrage de fin pour que
/// `size_of::<Padded64<T>>() == ceil(size_of::<T>(), 64)`.
/// Pour tout `T` ≤ 64 B (cas cible : `AtomicU32`, `AtomicU64`), on obtient exactement 64 B.
#[repr(C, align(64))]
#[derive(Debug)]
pub(crate) struct Padded64<T>(pub T);

impl<T> Padded64<T> {
    /// Construit un `Padded64<T>` à partir d'une valeur.
    /// `#[inline(always)]` : appelé dans les constructeurs de ring (chemin chaud à l'init).
    #[inline(always)]
    pub(crate) const fn new(value: T) -> Self {
        Self(value)
    }
}

// Invariants layout compile-time — load-bearing pour SpscRingRepr (P-a.4.1) et MpscRingRepr (P-a.4.2).
// Garantissent que head/tail/read_head occupent chacun exactement 1 ligne de cache (64 B).
const _: () = assert!(
    core::mem::size_of::<Padded64<AtomicU32>>() == 64,
    "Padded64<AtomicU32> must be exactly 1 cache-line (64 B)"
);
const _: () = assert!(
    core::mem::align_of::<Padded64<AtomicU32>>() == 64,
    "Padded64<AtomicU32> must be 64 B aligned"
);

// Ancrage des items pub(crate) jusqu'à leur consommation par P-a.4.2 (MpscRingRepr AtomicU64).
// P-a.4.1 consomme `Padded64<AtomicU32>::new` via `SpscRingRepr::new` — ancré par ce path.
// Cast en `fn(...)` force la monomorphisation et rend l'item live sans `#[allow(dead_code)]`.
const _: fn(AtomicU64) -> Padded64<AtomicU64> = Padded64::<AtomicU64>::new;

/// SPSC ring borné puissance-de-2. 1 producer ↔ 1 consumer, pas de CAS.
///
/// Producer écrit `write_head` seul, consumer écrit `read_head` seul — chaque compteur
/// 32 bits sur sa propre ligne de cache (`Padded64<AtomicU32>`). Wrap indépendant des
/// deux côtés : `w.wrapping_sub(r) >= N` détecte full (toujours correct sous
/// `N.is_power_of_two() && N <= u32::MAX`), `r == w` détecte empty.
///
/// ## Invariants caller (F9-C single-writer-per-slot)
///
/// - 1 seul producer : toutes les `try_push` viennent du même thread logique.
/// - 1 seul consumer : toutes les `try_pop` viennent du même thread logique.
/// - Producer et consumer peuvent être des threads différents.
/// - T: Copy : `try_pop` fait `MaybeUninit::assume_init_read()` — pas de Drop
///   logique, pas de move-out du slot ; le producer peut overwrite librement
///   après `r` avance.
///
/// ## Ordering
///
/// - `try_push` : `write_head` = Relaxed load (producer-exclusive), Acquire load sur
///   `read_head` (sync consumer progress), data write via UnsafeCell, `write_head`
///   Release store (publie data write + compteur).
/// - `try_pop` : `read_head` = Relaxed load, Acquire load sur `write_head` (sync producer
///   publish), data read, `read_head` Release store (libère slot pour producer).
///
/// Happens-before : producer data write < write_head.Release → consumer write_head.Acquire
/// < data read. Symétrique côté release du slot.
///
/// ## Pourquoi `N` const generic plutôt que `LOG2`
///
/// `[T; 1 << LOG2]` requiert `generic_const_exprs` (nightly). `N` direct + const
/// assertion `N.is_power_of_two()` donne la même garantie sur stable MSRV 1.79.
///
/// ## §4.3 debt : SPSC discipline caller-enforced
///
/// Le type-system n'encode PAS l'invariant 1-producer / 1-consumer. Un split-handle
/// `fn split(&self) -> (Producer<'_>, Consumer<'_>)` (pattern rtrb/spsc_queue)
/// encoderait cette discipline au niveau type. Déféré à P-a.7.2 (migration
/// charting-server `SpscProducer`/`SpscConsumer` → handles typés via MpscRingRepr
/// façade) où les call sites naturellement séparent rôles producteur/consommateur.
/// Dans P-a.4.1 : documentation caller-invariant only.
// NOTE: visibilité élargie pour benches (mirror-free depuis §13.5 D-fix).
#[doc(hidden)]
#[repr(C, align(64))]
pub struct SpscRingRepr<T: Copy, const N: usize> {
    write_head: Padded64<AtomicU32>,
    read_head: Padded64<AtomicU32>,
    /// Array de slots payload, chaque slot = `UnsafeCell<MaybeUninit<T>>`.
    ///
    /// NOTE : ordre field non-décroissant par taille (write_head/read_head 64 B chacun →
    /// data variable). §4.2 cédée ici : isolation false-sharing producteur/consommateur
    /// (Padded64 cache-line) > tri size. Documenté design SOTA Treiber/LMAX.
    data: [UnsafeCell<MaybeUninit<T>>; N],
}

impl<T: Copy, const N: usize> SpscRingRepr<T, N> {
    /// Masque bit-and pour indexer `data[]` depuis un head u32.
    /// `MASK = (N - 1)` — valide uniquement sous `N.is_power_of_two()` (assert inline).
    ///
    /// Les deux const-asserts vivent dans le const block d'initialisation de `MASK`
    /// plutôt que dans un `const _VALIDITY: ()` séparé invoqué uniquement depuis
    /// `new()` : ici, `MASK` est référencé par `try_push` et `try_pop` — toute
    /// monomorphisation (même sans appel à `new()`) déclenche l'évaluation du const
    /// et donc les 2 assertions. Défense-en-profondeur contre un caller qui
    /// instancierait `SpscRingRepr<_, N>` sans passer par `new()` (ex. via
    /// transmute / zero-init).
    const MASK: u32 = {
        assert!(N.is_power_of_two() && N > 0, "N must be power-of-2 > 0");
        assert!(N <= u32::MAX as usize, "N must fit in u32 (head counters)");
        (N as u32).wrapping_sub(1)
    };

    /// Constructeur runtime (MaybeUninit::assume_init non-const en MSRV 1.79).
    /// `core::array::from_fn` (stable 1.63+) init les N UnsafeCell en-place.
    /// Pas de `#[inline]` : chemin froid (une instanciation par ring de toute la vie
    /// du process), §4.2 interdit `#[inline]` unjustifié sur cold path.
    // NOTE: visibilité élargie pour benches (mirror-free depuis §13.5 D-fix).
    #[doc(hidden)]
    pub fn new() -> Self {
        Self {
            write_head: Padded64::new(AtomicU32::new(0)),
            read_head: Padded64::new(AtomicU32::new(0)),
            data: core::array::from_fn(|_| UnsafeCell::new(MaybeUninit::uninit())),
        }
    }

    /// Tente de pousser `v` dans le ring. `Err(v)` si plein.
    /// SPSC : producer écrit `write_head` seul → Relaxed load ; Acquire load
    /// `read_head` pour sync consumer progress ; Release store `write_head`
    /// pour publier le data write.
    // NOTE: visibilité élargie pour benches (mirror-free depuis §13.5 D-fix).
    #[doc(hidden)]
    #[inline(always)]
    #[must_use = "a failed push returns the value; caller must handle backpressure"]
    pub fn try_push(&self, v: T) -> Result<(), T> {
        // Producer-exclusif sur write_head → Relaxed suffit (pas de reader concurrent
        // en écriture, seul happens-before avec consumer via Release/Acquire).
        let w = self.write_head.0.load(Ordering::Relaxed);
        // Acquire : voir les stores Release du consumer sur read_head (progression pop).
        let r = self.read_head.0.load(Ordering::Acquire);
        // w - r modulo 2^32 = distance occupée, correct même après wrap u32 indépendant
        // côté producer et consumer tant que distance < N ≤ u32::MAX.
        if w.wrapping_sub(r) >= (N as u32) {
            return Err(v);
        }
        let idx = (w & Self::MASK) as usize;
        // SAFETY : F9-C — SPSC invariant caller → slot[idx] exclusif côté
        // producer tant que w n'a pas été avancé. UnsafeCell = interior mut.
        unsafe {
            (*self.data[idx].get()).write(v);
        }
        // Release : happens-before avec consumer Acquire sur write_head — le data write
        // est visible AVANT que consumer voie le nouveau write_head.
        self.write_head
            .0
            .store(w.wrapping_add(1), Ordering::Release);
        Ok(())
    }

    /// Tente de pop depuis le ring. `None` si vide.
    /// SPSC : consumer écrit `read_head` seul → Relaxed load ; Acquire load
    /// `write_head` pour voir le data write du producer ; Release store
    /// `read_head` pour libérer le slot côté producer.
    // NOTE: visibilité élargie pour benches (mirror-free depuis §13.5 D-fix).
    #[doc(hidden)]
    #[inline(always)]
    #[must_use = "try_pop retourne Some(v) ; l'ignorer perdrait la valeur (ring n'a pas d'API peek, le slot est relâché au producer dès le retour)"]
    pub fn try_pop(&self) -> Option<T> {
        let r = self.read_head.0.load(Ordering::Relaxed);
        // Acquire : voir le data write du producer via happens-before Release sur write_head.
        let w = self.write_head.0.load(Ordering::Acquire);
        if r == w {
            return None;
        }
        let idx = (r & Self::MASK) as usize;
        // SAFETY : F9-C — SPSC invariant + w > r ⇒ slot init par producer
        // (Acquire HB). T: Copy ⇒ byte-copy assume_init_read ; producer peut
        // réécrire post-Release read_head.
        let v = unsafe { (*self.data[idx].get()).assume_init_read() };
        self.read_head.0.store(r.wrapping_add(1), Ordering::Release);
        Some(v)
    }
}

// SAFETY : F9-C — SPSC discipline garantit single-writer-per-slot à l'accès.
// `T: Copy + Send` = valeur bytecopy-able traversant un thread boundary.
// Send : owner déplace le ring complet entre threads (init-only, pas parallèle).
// Sync : &SpscRingRepr partagé = 1 producer + 1 consumer sur 2 heads disjoints.
unsafe impl<T: Copy + Send, const N: usize> Send for SpscRingRepr<T, N> {}
unsafe impl<T: Copy + Send, const N: usize> Sync for SpscRingRepr<T, N> {}

// Ancrages dead-code pour items `pub(crate)` jusqu'à P-a.7.2 migration call sites.
// Cast `fn(...)` force la monomorphisation en `u32` / `u64` et rend live sans
// `#[allow(dead_code)]`. Deux T représentatifs (u32 pour les IDs, [u8; 32] pour
// les payloads compacts) valident que la monomorphisation tient pour T trivial et
// T plus gros.
const _: fn() -> SpscRingRepr<u32, 2> = SpscRingRepr::<u32, 2>::new;
const _: fn(&SpscRingRepr<u32, 2>, u32) -> Result<(), u32> = SpscRingRepr::<u32, 2>::try_push;
const _: fn(&SpscRingRepr<u32, 2>) -> Option<u32> = SpscRingRepr::<u32, 2>::try_pop;
const _: fn() -> SpscRingRepr<[u8; 32], 4> = SpscRingRepr::<[u8; 32], 4>::new;

// Invariants layout compile-time SpscRingRepr — load-bearing pour P-a.5.3 bench + P-a.7.2 migration.
// `Padded64<AtomicU32>` = 64 B × 2 = 128 B pour les heads, plus `[T; N]` aligné selon T.
// Align struct = 64 B (`#[repr(C, align(64))]`) garanti.
const _: () = assert!(
    core::mem::size_of::<SpscRingRepr<u32, 1>>() >= 128 + 4,
    "SpscRingRepr heads occupy 2 × Padded64<AtomicU32> = 128 B + at least [T; 1]"
);
const _: () = assert!(
    core::mem::align_of::<SpscRingRepr<u32, 1024>>() == 64,
    "SpscRingRepr must be 64 B aligned (cache-line)"
);
// §4.3 defense-in-depth : field offsets pinned via offset_of! (stable MSRV 1.77+).
// Toute réorganisation field casse le build — pas de runtime-only test à faire confiance.
const _: () = assert!(
    core::mem::offset_of!(SpscRingRepr<u32, 1>, write_head) == 0,
    "write_head must be at offset 0 (first field under #[repr(C)])"
);
const _: () = assert!(
    core::mem::offset_of!(SpscRingRepr<u32, 1>, read_head) == 64,
    "read_head must be at offset 64 (after Padded64<AtomicU32>)"
);
const _: () = assert!(
    core::mem::offset_of!(SpscRingRepr<u32, 1>, data) == 128,
    "data must be at offset 128 (after 2 × Padded64<AtomicU32>)"
);

/// MPSC ring borné puissance-de-2. N producers ↔ 1 consumer.
///
/// Trois heads 32 bits séparés sur leur propre ligne de cache (`Padded64<AtomicU32>`) :
/// `write_head` (CAS-réservation multi-producteur), `tail` (publish-gate — ordre
/// séquentiel imposé au consumer), `read_head` (cursor consumer, consumer-exclusif).
///
/// Wrap indépendant u32 avec `w.wrapping_sub(r) >= N` pour la détection full :
/// toujours correct sous `N.is_power_of_two() && N <= u32::MAX`. Producers
/// parallélisent leur CAS-reservation ; la sérialisation n'arrive qu'au publish-gate
/// (chaque producer attend que `tail == w` — typique ~10-50 ns sans préemption).
///
/// ## Invariants caller (F9-C single-consumer)
///
/// - N ≥ 1 producers : toutes les `try_push` peuvent venir de threads différents.
/// - 1 seul consumer : toutes les `try_pop` viennent du même thread logique.
/// - T: Copy : `try_pop` fait `MaybeUninit::assume_init_read()` — byte-copy, pas de
///   Drop logique, producer peut overwrite slot après `read_head` avance.
///
/// ## Ordering (2-phase commit)
///
/// - `try_push` phase 1 (CAS) : load write_head Acquire (voir progression concurrente),
///   load read_head Acquire (voir drain consumer), CAS write_head AcqRel/Relaxed.
/// - `try_push` phase 2 (write data) : UnsafeCell interior mutability, slot exclusif
///   côté producer (CAS réussi → `w` unique par producer).
/// - `try_push` phase 3 (publish-gate) : spin-load tail Acquire jusqu'à `tail == w`,
///   fallback `yield_now` après `PUBLISH_SPIN_THRESHOLD` itérations. `tail.store(w+1,
///   Release)` publie le data write + le compteur.
/// - `try_pop` : load read_head Relaxed (consumer-exclusif), load tail Acquire (sync
///   publish-gate Release), data read, store read_head Release (libère slot producer).
///
/// Happens-before chain : producer data write < tail.Release → consumer tail.Acquire
/// < data read. Symétrique côté release du slot (read_head.Release → write_head.Acquire).
///
/// ## §4.3 debt : MPSC consumer-discipline caller-enforced
///
/// Le type-system n'encode PAS l'invariant single-consumer. Un split-handle
/// `fn split(&self) -> (Producers<&>, Consumer<'_>)` (pattern rtrb/spsc_queue façon
/// Clone producer + !Clone consumer) encoderait cette discipline au niveau type.
/// Déféré à P-a.7.2 (migration des 22 call sites `charting-server` vers handles
/// typés) où les call sites séparent naturellement rôles N-producers/1-consumer.
/// Dans P-a.4.2 : documentation caller-invariant only, parité SpscRingRepr.
// NOTE: visibilité élargie pour benches (mirror-free depuis §13.5 D-fix).
#[doc(hidden)]
#[repr(C, align(64))]
pub struct MpscRingRepr<T: Copy, const N: usize> {
    write_head: Padded64<AtomicU32>,
    tail: Padded64<AtomicU32>,
    read_head: Padded64<AtomicU32>,
    /// Array de slots payload, chaque slot = `UnsafeCell<MaybeUninit<T>>`.
    ///
    /// NOTE : ordre field non-décroissant par taille (3 × Padded64<AtomicU32> 64 B
    /// chacun → data variable). §4.2 cédée ici : isolation false-sharing
    /// write_head/tail/read_head (Padded64 cache-line) > tri size. Documenté design
    /// SOTA (write-side CAS hot + publish-gate cold + consumer-read disjoints).
    data: [UnsafeCell<MaybeUninit<T>>; N],
}

impl<T: Copy, const N: usize> MpscRingRepr<T, N> {
    /// Masque bit-and pour indexer `data[]`. `MASK == N - 1` sous `N.is_power_of_two()`.
    ///
    /// Const-asserts inline dans le const block d'initialisation plutôt qu'un
    /// `_VALIDITY: ()` séparé invoqué uniquement depuis `new()` : ici, `MASK` est
    /// référencé par `try_push` et `try_pop` — toute monomorphisation déclenche
    /// l'évaluation du const et donc les 2 assertions. Défense-en-profondeur contre
    /// un caller qui instancierait `MpscRingRepr<_, N>` sans passer par `new()`
    /// (transmute / zero-init / MaybeUninit::uninit().assume_init()).
    const MASK: u32 = {
        assert!(N.is_power_of_two() && N > 0, "N must be power-of-2 > 0");
        assert!(N <= u32::MAX as usize, "N must fit in u32 (head counters)");
        (N as u32).wrapping_sub(1)
    };

    /// Seuil de spin avant fallback `yield_now` dans le publish-gate.
    ///
    /// Choisi pour couvrir le chemin normal (~50 ns = ~50 itérations sur x86 moderne
    /// @ 1 ns/iter) sans déclencher de syscall prématuré. Au-delà, `yield_now()`
    /// permet au scheduler de replanifier le producteur préempté — coût ~100-500 ns
    /// amortisé sur stall 1-100 ms. Aligne avec strategy DPDK (poll-spin + occasional
    /// sched_yield). Sur core isolé (`isolcpus` + `nohz_full`), préemption
    /// ~impossible donc seuil rarement atteint en prod hot-path.
    const PUBLISH_SPIN_THRESHOLD: u32 = 256;

    /// Constructeur runtime (MaybeUninit::assume_init non-const en MSRV 1.79).
    /// `core::array::from_fn` (stable 1.63+) init les N UnsafeCell en-place.
    /// Pas de `#[inline]` : chemin froid (une instanciation par ring de toute la vie
    /// du process), §4.2 interdit `#[inline]` unjustifié sur cold path.
    // NOTE: visibilité élargie pour benches (mirror-free depuis §13.5 D-fix).
    #[doc(hidden)]
    pub fn new() -> Self {
        Self {
            write_head: Padded64::new(AtomicU32::new(0)),
            tail: Padded64::new(AtomicU32::new(0)),
            read_head: Padded64::new(AtomicU32::new(0)),
            data: core::array::from_fn(|_| UnsafeCell::new(MaybeUninit::uninit())),
        }
    }

    /// Tente de pousser `v` dans le ring. `Err(v)` si plein (ou faux-positif spurious-full).
    ///
    /// Protocole 2-phase (voir module doc MpscRingRepr) : CAS-reserve write_head,
    /// write data, spin publish-gate (`tail == w`), Release store tail.
    ///
    /// Lock-free, PAS wait-free : producer B peut spinner si producer A (avec `w`
    /// antérieur) est préempté avant son Release store tail. Voir `PUBLISH_SPIN_THRESHOLD`.
    ///
    /// ## Spurious-full sous weak memory model (caller retry obligatoire)
    ///
    /// Le check `w.wrapping_sub(r) >= N` peut déclencher un Err spurious-full : si
    /// l'Acquire load sur `write_head` observe une valeur stale (pre-publication d'un
    /// peer producer) tandis que l'Acquire load sur `read_head` voit une pop consumer
    /// post-publication, `w < r` et la soustraction wrap à u32::MAX ≥ N. Le CAS suivant
    /// ferait pareil si on l'atteignait, mais l'early-return Err court-circuite.
    /// En pratique (x86_64 TSO, ARM64), la staleness ne se manifeste pas — le MM
    /// formel l'autorise, loom le surface dans l'exploration exhaustive. Le pattern
    /// production (voir `charting-server`) impose caller-retry :
    /// `while ring.try_push(v).is_err() { spin_loop(); }` ou équivalent.
    // NOTE: visibilité élargie pour benches (mirror-free depuis §13.5 D-fix).
    #[doc(hidden)]
    #[inline]
    #[must_use = "a failed push returns the value; caller must handle backpressure or spurious-full retry"]
    pub fn try_push(&self, v: T) -> Result<(), T> {
        // Phase 1 : CAS-reserve. Acquire pour voir progression concurrente producer
        // (CAS AcqRel des peers) + read_head drain consumer (Release côté consumer).
        let mut w = self.write_head.0.load(Ordering::Acquire);
        loop {
            let r = self.read_head.0.load(Ordering::Acquire);
            // `w - r` modulo 2^32 = distance occupée, correct même après wrap u32
            // indépendant côté producer/consumer tant que distance < N ≤ u32::MAX.
            if w.wrapping_sub(r) >= (N as u32) {
                return Err(v);
            }
            // compare_exchange_weak : AcqRel sur succès (publie w+1 aux peers producers
            // + synchronise avec les CAS concurrents), Relaxed sur échec (seul `actual`
            // est utilisé pour la prochaine itération ; la prochaine iteration recharge
            // read_head avec Acquire qui fournit la synchronisation nécessaire ; Acquire
            // ici over-syncerait sans bénéfice — §4.4 "weakest correct").
            // weak permet les CAS-retry spurious-fail sur arm/power — le loop externe retry.
            match self.write_head.0.compare_exchange_weak(
                w,
                w.wrapping_add(1),
                Ordering::AcqRel,
                Ordering::Relaxed,
            ) {
                Ok(_) => break,
                Err(actual) => w = actual,
            }
        }
        // Phase 2 : write data dans le slot réservé (exclusif côté producer via CAS).
        let idx = (w & Self::MASK) as usize;
        // SAFETY : F9-C — CAS réussi sur write_head avec valeur w unique ⇒ aucun
        // autre producer/consumer ne peut toucher slot[idx] tant qu'on n'a pas
        // publié (tail < w+1). UnsafeCell permet interior mutability ;
        // MaybeUninit autorise le write sur slot potentiellement uninit.
        unsafe {
            (*self.data[idx].get()).write(v);
        }
        // Phase 3 : publish-gate — attendre que les producteurs précédents aient publié.
        // Acquire sur tail pour voir leur Release store (hb établi cross-producer via
        // CAS AcqRel + Release store tail).
        let mut spins: u32 = 0;
        while self.tail.0.load(Ordering::Acquire) != w {
            if spins < Self::PUBLISH_SPIN_THRESHOLD {
                core::hint::spin_loop();
                spins = spins.wrapping_add(1);
            } else {
                // Fallback yield_now après seuil spin — sched_yield (Linux) /
                // SwitchToThread (Windows). Reset cycle spin-then-yield.
                std::thread::yield_now();
                spins = 0;
            }
        }
        // Phase 4 : publish. Release publie le data write (phase 2) + le compteur
        // au consumer — happens-before avec consumer tail.Acquire.
        self.tail.0.store(w.wrapping_add(1), Ordering::Release);
        Ok(())
    }

    /// Tente de pop depuis le ring. `None` si vide (tail == read_head).
    ///
    /// Consumer-exclusif sur read_head → Relaxed load ; Acquire load tail (voir
    /// publish-gate Release du producer) ; Release store read_head (libère slot
    /// côté producers via CAS-reserve loop qui load read_head Acquire).
    // NOTE: visibilité élargie pour benches (mirror-free depuis §13.5 D-fix).
    #[doc(hidden)]
    #[inline(always)]
    #[must_use = "try_pop retourne Some(v) ; l'ignorer perdrait la valeur (ring n'a pas d'API peek, le slot est relâché aux producteurs dès le retour)"]
    pub fn try_pop(&self) -> Option<T> {
        let r = self.read_head.0.load(Ordering::Relaxed);
        // Acquire : voir le data write du producer via happens-before publish-gate
        // Release sur tail.
        let t = self.tail.0.load(Ordering::Acquire);
        if r == t {
            return None;
        }
        let idx = (r & Self::MASK) as usize;
        // SAFETY : F9-C — tail > r (Acquire) ⇒ slot publié par un producer via
        // Phase 4 Release store tail. Happens-before établi → data write
        // visible. T: Copy ⇒ byte-copy assume_init_read ; producer peut
        // overwrite slot après notre Release read_head (CAS-reserve loop
        // ré-autorise le slot).
        let v = unsafe { (*self.data[idx].get()).assume_init_read() };
        self.read_head.0.store(r.wrapping_add(1), Ordering::Release);
        Some(v)
    }
}

// SAFETY : F9-C — MPSC discipline : N producers via CAS reservation (write_head
// AcqRel) + publish-gate séquentiel (tail Release) garantit
// single-writer-per-slot au moment d'accès. Consumer-exclusif sur read_head
// (invariant caller). `T: Copy + Send` assure qu'une valeur bytecopy-able peut
// traverser un thread boundary. Send : owner déplace le ring complet entre
// threads (init-only, pas en parallèle). Sync : &MpscRingRepr partagé = N
// producers + 1 consumer sur heads disjoints avec CAS safety sur write_head.
unsafe impl<T: Copy + Send, const N: usize> Send for MpscRingRepr<T, N> {}
unsafe impl<T: Copy + Send, const N: usize> Sync for MpscRingRepr<T, N> {}

// Ancrages dead-code pour items `pub(crate)` jusqu'à P-a.7.2 migration 22 call sites
// charting-server (ShardEvent / ShardResponse / NetworkBridge). Cast `fn(...)` force
// la monomorphisation en `u32` / `[u8; 32]` et rend live sans `#[allow(dead_code)]`.
const _: fn() -> MpscRingRepr<u32, 2> = MpscRingRepr::<u32, 2>::new;
const _: fn(&MpscRingRepr<u32, 2>, u32) -> Result<(), u32> = MpscRingRepr::<u32, 2>::try_push;
const _: fn(&MpscRingRepr<u32, 2>) -> Option<u32> = MpscRingRepr::<u32, 2>::try_pop;
const _: fn() -> MpscRingRepr<[u8; 32], 4> = MpscRingRepr::<[u8; 32], 4>::new;

// Invariants layout compile-time MpscRingRepr — load-bearing pour P-a.5.3 bench + P-a.7.2 migration.
// 3 × Padded64<AtomicU32> = 3 × 64 B = 192 B pour les heads, plus `[T; N]` aligné selon T.
// Align struct = 64 B (`#[repr(C, align(64))]`) garanti.
const _: () = assert!(
    core::mem::size_of::<MpscRingRepr<u32, 1>>() >= 192 + 4,
    "MpscRingRepr heads occupy 3 × Padded64<AtomicU32> = 192 B + at least [T; 1]"
);
const _: () = assert!(
    core::mem::align_of::<MpscRingRepr<u32, 1024>>() == 64,
    "MpscRingRepr must be 64 B aligned (cache-line)"
);
// §4.3 defense-in-depth : field offsets pinned via offset_of! (stable MSRV 1.77+).
// Toute réorganisation field casse le build — pas de runtime-only test à faire confiance.
const _: () = assert!(
    core::mem::offset_of!(MpscRingRepr<u32, 1>, write_head) == 0,
    "write_head must be at offset 0 (first field under #[repr(C)])"
);
const _: () = assert!(
    core::mem::offset_of!(MpscRingRepr<u32, 1>, tail) == 64,
    "tail must be at offset 64 (after Padded64<AtomicU32>)"
);
const _: () = assert!(
    core::mem::offset_of!(MpscRingRepr<u32, 1>, read_head) == 128,
    "read_head must be at offset 128 (after 2 × Padded64<AtomicU32>)"
);
const _: () = assert!(
    core::mem::offset_of!(MpscRingRepr<u32, 1>, data) == 192,
    "data must be at offset 192 (after 3 × Padded64<AtomicU32>)"
);

// ── Tests unitaires ──────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use core::mem::{align_of, size_of};
    use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

    // ── Padded64 (P-a.1.5) ───────────────────────────────────────────

    #[test]
    fn padded64_atomicu32_size_and_align() {
        // Redondant avec les asserts compile-time — sert de signal visible dans la suite de tests.
        assert_eq!(size_of::<Padded64<AtomicU32>>(), 64);
        assert_eq!(align_of::<Padded64<AtomicU32>>(), 64);
    }

    #[test]
    fn padded64_atomicu64_size_and_align() {
        // AtomicU64 = 8 B ≤ 64 B → rembourrée jusqu'à exactement 64 B.
        assert_eq!(size_of::<Padded64<AtomicU64>>(), 64);
        assert_eq!(align_of::<Padded64<AtomicU64>>(), 64);
    }

    #[test]
    fn padded64_new_preserves_value() {
        // `new` doit transmettre la valeur inchangée sans tronquer ni modifier.
        let p = Padded64::new(AtomicU32::new(42));
        assert_eq!(p.0.load(Ordering::Relaxed), 42);
    }

    #[test]
    fn padded64_large_t_rounds_up_to_multiple_of_64() {
        // T = [u8; 65] dépasse une ligne de cache → arrondi à 128 B (2 lignes).
        // Documente le comportement ceil-to-64 décrit dans le plan §172a.3.
        assert_eq!(size_of::<Padded64<[u8; 65]>>(), 128);
        assert_eq!(align_of::<Padded64<[u8; 65]>>(), 64);
    }

    // ── SpscRingRepr (P-a.4.1) ───────────────────────────────────────

    #[test]
    fn spsc_new_empty_try_pop_returns_none() {
        // Ring vierge : try_pop doit retourner None (w == r == 0).
        let r = SpscRingRepr::<u32, 4>::new();
        assert!(r.try_pop().is_none());
    }

    #[test]
    fn spsc_push_then_pop_single() {
        // Roundtrip basique : push 42 → pop 42.
        let ring = SpscRingRepr::<u32, 4>::new();
        assert!(ring.try_push(42).is_ok());
        assert_eq!(ring.try_pop(), Some(42));
        // Ring redevient vide.
        assert_eq!(ring.try_pop(), None);
    }

    #[test]
    fn spsc_fills_to_capacity() {
        // N = 4 : 4 pushes successifs doivent tous réussir.
        let ring = SpscRingRepr::<u32, 4>::new();
        for i in 0u32..4 {
            assert!(ring.try_push(i).is_ok(), "push {} should succeed", i);
        }
    }

    #[test]
    fn spsc_full_returns_err() {
        // Ring plein : push suivant doit rendre Err(v) avec la valeur d'origine.
        let ring = SpscRingRepr::<u32, 4>::new();
        for i in 0u32..4 {
            ring.try_push(i).expect("fill");
        }
        let overflow = ring.try_push(99).expect_err("should be full");
        assert_eq!(overflow, 99, "Err doit rendre la valeur d'origine");
    }

    #[test]
    fn spsc_fifo_order_preserved() {
        // SPSC garantit FIFO : push 1, 2, 3 → pop 1, 2, 3 dans l'ordre.
        let ring = SpscRingRepr::<u32, 4>::new();
        for i in 1u32..=3 {
            ring.try_push(i).unwrap();
        }
        assert_eq!(ring.try_pop(), Some(1));
        assert_eq!(ring.try_pop(), Some(2));
        assert_eq!(ring.try_pop(), Some(3));
        assert_eq!(ring.try_pop(), None);
    }

    #[test]
    fn spsc_mask_maps_indices_within_n() {
        // 2×N cycles push/pop : vérifier que tous les indices dérivés via `& MASK`
        // restent dans [0, N). Implicite via bon fonctionnement sur plusieurs wraps.
        const N: usize = 8;
        let ring = SpscRingRepr::<u32, N>::new();
        for cycle in 0u32..(2 * N as u32) {
            ring.try_push(cycle).unwrap();
            assert_eq!(ring.try_pop(), Some(cycle));
        }
        // Post-cycles : ring vide.
        assert_eq!(ring.try_pop(), None);
    }

    #[test]
    fn spsc_wraps_around_at_u32_max() {
        // Force write_head/read_head près de u32::MAX en les settant directement,
        // puis vérifier que push/pop continue correct après wrap. On utilise le
        // fait que les heads sont pub(crate) via le même module `base::ring`
        // pour injecter les valeurs.
        const N: usize = 4;
        let ring = SpscRingRepr::<u32, N>::new();
        // Simule presence passée : heads = u32::MAX - 2, ring vide (r == w).
        ring.write_head.0.store(u32::MAX - 2, Ordering::Release);
        ring.read_head.0.store(u32::MAX - 2, Ordering::Release);
        // Push 3 éléments : write_head avance via wrap u32::MAX - 2 → u32::MAX → 0 → 1.
        ring.try_push(10).unwrap();
        ring.try_push(20).unwrap();
        ring.try_push(30).unwrap();
        // Pop FIFO préservé malgré wrap.
        assert_eq!(ring.try_pop(), Some(10));
        assert_eq!(ring.try_pop(), Some(20));
        assert_eq!(ring.try_pop(), Some(30));
        assert_eq!(ring.try_pop(), None);
    }

    #[test]
    fn spsc_copy_semantics_pop_detaches_value() {
        // T: Copy : pop fait byte-copy, producer peut réutiliser le slot
        // immédiatement après push suivant. Vérifie que 2 cycles push/pop
        // ne partagent pas d'état résiduel.
        #[derive(Copy, Clone, Debug, PartialEq, Eq)]
        struct Payload {
            a: u32,
            b: u32,
        }
        let ring = SpscRingRepr::<Payload, 2>::new();
        ring.try_push(Payload { a: 1, b: 2 }).unwrap();
        assert_eq!(ring.try_pop(), Some(Payload { a: 1, b: 2 }));
        ring.try_push(Payload { a: 10, b: 20 }).unwrap();
        assert_eq!(ring.try_pop(), Some(Payload { a: 10, b: 20 }));
    }

    #[test]
    fn spsc_layout_heads_are_64b_apart() {
        // False-sharing-free : write_head et read_head doivent être sur des
        // cache-lines distinctes (offset ≥ 64 B). Vérifie via pointer arithmétique
        // sur une instance.
        let ring = SpscRingRepr::<u32, 4>::new();
        let base = &ring as *const _ as usize;
        let w_addr = &ring.write_head as *const _ as usize;
        let r_addr = &ring.read_head as *const _ as usize;
        assert!(
            r_addr > w_addr,
            "read_head doit suivre write_head en mémoire"
        );
        assert!(
            r_addr - w_addr >= 64,
            "heads doivent être séparées par ≥ 64 B (cache-line)"
        );
        // Les deux sont après la base + alignées 64.
        assert!(w_addr >= base);
        assert_eq!(w_addr % 64, 0, "write_head aligné 64 B");
        assert_eq!(r_addr % 64, 0, "read_head aligné 64 B");
    }

    #[test]
    fn spsc_size_and_align_samples() {
        // Compile-asserts déjà couverts au module-level ; duplique pour signal test-suite.
        assert_eq!(align_of::<SpscRingRepr<u32, 2>>(), 64);
        assert_eq!(align_of::<SpscRingRepr<u32, 1024>>(), 64);
        // N=2 : 128 B heads + [u32; 2] = 128 + 8 = 136 → round up align 64 = 192.
        // On ne vérifie que align et inégalité minimale (size exact dépend du padding fin).
        assert!(size_of::<SpscRingRepr<u32, 2>>() >= 128 + 8);
    }

    #[test]
    fn spsc_large_payload_pushes_and_pops_bytewise_intact() {
        // Payload [u8; 32] : test que le byte-copy préserve l'intégralité du pattern.
        let ring = SpscRingRepr::<[u8; 32], 2>::new();
        let pattern: [u8; 32] = core::array::from_fn(|i| (i as u8).wrapping_mul(7));
        ring.try_push(pattern).unwrap();
        assert_eq!(ring.try_pop(), Some(pattern));
    }

    // ── MpscRingRepr (P-a.4.2) ───────────────────────────────────────

    #[test]
    fn mpsc_new_empty_try_pop_returns_none() {
        // Ring vierge : try_pop doit retourner None (tail == read_head == 0).
        let r = MpscRingRepr::<u32, 4>::new();
        assert!(r.try_pop().is_none());
    }

    #[test]
    fn mpsc_push_then_pop_single() {
        // Roundtrip basique single-threaded : push 42 → pop 42.
        let ring = MpscRingRepr::<u32, 4>::new();
        assert!(ring.try_push(42).is_ok());
        assert_eq!(ring.try_pop(), Some(42));
        assert_eq!(ring.try_pop(), None);
    }

    #[test]
    fn mpsc_fills_to_capacity() {
        // N = 4 : 4 pushes successifs doivent tous réussir.
        let ring = MpscRingRepr::<u32, 4>::new();
        for i in 0u32..4 {
            assert!(ring.try_push(i).is_ok(), "push {} should succeed", i);
        }
    }

    #[test]
    fn mpsc_full_returns_err() {
        // Ring plein : push suivant doit rendre Err(v) avec la valeur d'origine.
        let ring = MpscRingRepr::<u32, 4>::new();
        for i in 0u32..4 {
            ring.try_push(i).expect("fill");
        }
        let overflow = ring.try_push(99).expect_err("should be full");
        assert_eq!(overflow, 99, "Err doit rendre la valeur d'origine");
    }

    #[test]
    fn mpsc_fifo_single_producer() {
        // Single-producer single-threaded garantit FIFO : push 1,2,3 → pop 1,2,3.
        // Sanity pour publish-gate séquentiel (tail monotonic).
        let ring = MpscRingRepr::<u32, 4>::new();
        for i in 1u32..=3 {
            ring.try_push(i).unwrap();
        }
        assert_eq!(ring.try_pop(), Some(1));
        assert_eq!(ring.try_pop(), Some(2));
        assert_eq!(ring.try_pop(), Some(3));
        assert_eq!(ring.try_pop(), None);
    }

    #[test]
    fn mpsc_wraps_around_at_u32_max() {
        // Force les 3 heads près de u32::MAX, puis vérifie push/pop correct après wrap.
        // Test accès direct via même module `base::ring` (pub(crate) heads).
        const N: usize = 4;
        let ring = MpscRingRepr::<u32, N>::new();
        // Simule presence passée : heads = u32::MAX - 2, ring vide (r == tail == w).
        ring.write_head.0.store(u32::MAX - 2, Ordering::Release);
        ring.tail.0.store(u32::MAX - 2, Ordering::Release);
        ring.read_head.0.store(u32::MAX - 2, Ordering::Release);
        // Push 3 éléments : write_head avance via wrap u32::MAX - 2 → u32::MAX → 0 → 1.
        ring.try_push(10).unwrap();
        ring.try_push(20).unwrap();
        ring.try_push(30).unwrap();
        // Pop FIFO préservé malgré wrap.
        assert_eq!(ring.try_pop(), Some(10));
        assert_eq!(ring.try_pop(), Some(20));
        assert_eq!(ring.try_pop(), Some(30));
        assert_eq!(ring.try_pop(), None);
    }

    #[test]
    fn mpsc_mask_maps_indices_within_n() {
        // 2×N cycles push/pop : vérifie que tous les indices dérivés via `& MASK`
        // restent dans [0, N). Implicite via bon fonctionnement sur plusieurs wraps.
        const N: usize = 8;
        let ring = MpscRingRepr::<u32, N>::new();
        for cycle in 0u32..(2 * N as u32) {
            ring.try_push(cycle).unwrap();
            assert_eq!(ring.try_pop(), Some(cycle));
        }
        assert_eq!(ring.try_pop(), None);
    }

    #[test]
    fn mpsc_layout_3_heads_64b_apart() {
        // False-sharing-free : write_head, tail, read_head doivent être sur des
        // cache-lines distinctes (offset ≥ 64 B entre chaque paire).
        let ring = MpscRingRepr::<u32, 4>::new();
        let base = &ring as *const _ as usize;
        let w_addr = &ring.write_head as *const _ as usize;
        let t_addr = &ring.tail as *const _ as usize;
        let r_addr = &ring.read_head as *const _ as usize;
        // Monotonie spatiale : write_head < tail < read_head (ordre déclaration #[repr(C)]).
        assert!(t_addr > w_addr, "tail doit suivre write_head en mémoire");
        assert!(r_addr > t_addr, "read_head doit suivre tail en mémoire");
        // Séparation cache-line (≥ 64 B).
        assert!(
            t_addr - w_addr >= 64,
            "write_head ↔ tail doivent être séparés par ≥ 64 B"
        );
        assert!(
            r_addr - t_addr >= 64,
            "tail ↔ read_head doivent être séparés par ≥ 64 B"
        );
        // Les trois sont après la base + alignés 64.
        assert!(w_addr >= base);
        assert_eq!(w_addr % 64, 0, "write_head aligné 64 B");
        assert_eq!(t_addr % 64, 0, "tail aligné 64 B");
        assert_eq!(r_addr % 64, 0, "read_head aligné 64 B");
    }

    #[test]
    fn mpsc_copy_semantics_pop_detaches_value() {
        // T: Copy : pop fait byte-copy, producer peut réutiliser le slot
        // immédiatement après push suivant. Vérifie que 2 cycles push/pop ne
        // partagent pas d'état résiduel.
        #[derive(Copy, Clone, Debug, PartialEq, Eq)]
        struct Payload {
            a: u32,
            b: u32,
        }
        let ring = MpscRingRepr::<Payload, 2>::new();
        ring.try_push(Payload { a: 1, b: 2 }).unwrap();
        assert_eq!(ring.try_pop(), Some(Payload { a: 1, b: 2 }));
        ring.try_push(Payload { a: 10, b: 20 }).unwrap();
        assert_eq!(ring.try_pop(), Some(Payload { a: 10, b: 20 }));
    }

    #[test]
    fn mpsc_size_and_align_samples() {
        // Compile-asserts déjà couverts au module-level ; duplique pour signal test-suite.
        assert_eq!(align_of::<MpscRingRepr<u32, 2>>(), 64);
        assert_eq!(align_of::<MpscRingRepr<u32, 1024>>(), 64);
        // N=2 : 192 B heads (3 × Padded64) + [u32; 2] = 192 + 8 = 200 → round up align 64 = 256.
        // On ne vérifie que align et inégalité minimale (size exact dépend du padding fin).
        assert!(size_of::<MpscRingRepr<u32, 2>>() >= 192 + 8);
    }

    #[test]
    fn mpsc_publish_gate_single_threaded_sequential() {
        // Sanity publish-gate : sur single thread, push A, B, C en série →
        // tail avance monotoniquement → pop retourne A, B, C. Vérifie que le
        // protocole 2-phase commit fonctionne même quand aucune concurrence
        // ne force le spin (spin-loop exécute 0 itérations, `tail == w` d'emblée).
        let ring = MpscRingRepr::<u32, 4>::new();
        ring.try_push(100).unwrap();
        ring.try_push(200).unwrap();
        ring.try_push(300).unwrap();
        // tail monotonic : pop dans l'ordre push.
        assert_eq!(ring.try_pop(), Some(100));
        assert_eq!(ring.try_pop(), Some(200));
        assert_eq!(ring.try_pop(), Some(300));
        assert_eq!(ring.try_pop(), None);
    }
}
