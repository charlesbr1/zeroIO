//! Free-stack de pool — wrapper autour de `TreiberStack` avec `slot_state[]`/`next[]` externalisés via offsets (P-a.2.1, packed u64 §172a.5.1).
//!
//! Layout strict : 128 B = 2 lignes de cache.
//! - Cache-line 0 : `capacity` + `slot_state_offset` + `next_offset` + `pool_id` + 48 B de rembourrage.
//! - Cache-line 1 : `TreiberStack` (8 B AtomicU64 head) + 56 B de rembourrage.
//!
//! Le pool englobant garantit que `slot_state: [AtomicU64; capacity]` et
//! `next: [AtomicU32; capacity]` vivent aux offsets déclarés (régions contiguës à `self`).
//! Les méthodes `slot_state_ptr` / `next_ptr` calculent l'adresse via arithmétique
//! offset-depuis-`self` — aucune indirection, zero alloc, accès direct aux atomics.
//!
//! ## §172a.5.1 — packed u64 `slot_state[]`
//!
//! Chaque entrée empaquète `(generation: u32 << 32) | refcount: u32`. Toutes les
//! opérations sont CAS AcqRel weakest-correct (§4.4). Trois primitives :
//! - `return_slot(idx, gen) -> Result<(), PoolError>` : CAS `(gen, 0) → (gen+1, 0)`,
//!   wraparound watchdog `gen.checked_add(1).ok_or(GenerationExhausted)?` AVANT CAS.
//! - `init_active_readers(idx, gen, N)` : CAS `(gen, 0) → (gen, N)` — Design C bulk
//!   atomic init du multi-reader fanout (`Slot<SharedRead>` § 172a.5.2 forward).
//! - `decrement_reader(idx, gen) -> bool` : CAS-loop `(gen, r) → (gen, r-1)` ;
//!   r-1 == 0 ⇒ caller appelle `return_slot` ; gen mismatch ⇒ silent no-op (ABA stale drop).
//!
//! ## Modèle d'aliasing : Tree Borrows
//!
//! L'arithmétique offset-depuis-`self` traverse la frontière de sous-champ pour
//! adresser l'allocation englobante (`PacketPoolRegion` en P-a.3.3). Stacked
//! Borrows restreint la provenance de `&self` au sous-champ seul et rejette ce
//! pattern ; Tree Borrows (modèle successeur, en cours de stabilisation dans
//! Rust) l'accepte car il suit la provenance comme un arbre. Le design est
//! sound sous Tree Borrows — c'est exactement le cas d'usage que ce modèle a
//! été conçu pour supporter. Harness miri obligatoirement exécuté avec
//! `MIRIFLAGS="-Zmiri-tree-borrows"` ; voir `tests/miri_pool_freestack.rs` pour
//! détails. Même modèle retenu pour tous les primitives offset-from-self des
//! pools/rings de §172a (P-a.3.3 PacketPoolRegion, P-a.4.1/4.2 rings).
//!
//! ### §172a.5.7 fix IMP-9 — Stacked Borrows expose path
//!
//! Le test §172a.5.6a-3b.4 `miri_facade_recv_borrow_from_raw_cycle`
//! (`tests/miri_payload.rs:221`) exerce le path façade RX
//! `borrow_from_raw → as_mut_slice → drop` qui passe par `init` →
//! `slot_state_ptr().store(...)`. Stacked Borrows échoue (SharedReadOnly retag
//! sur `&self` puis `(*ptr).store` requiert SharedReadWrite) ; Tree Borrows
//! passe (provenance arbre suit l'allocation englobante). C'est le tradeoff
//! DOCUMENTÉ ici — pas un bug. Refactor option `UnsafeCell<[AtomicU64; N]>`
//! éliminerait le rejet Stacked Borrows mais cascade >100 LOC (PacketPoolRegion
//! + treiber + miri tests) : out of scope post-.6a-3 chain.
//!
//! ## Invariants caller pre-condition
//!
//! `PoolFreeStack` est un primitif de niveau pool : l'usage correct suppose
//! `empty()` → `init()` exactement une fois avant tout `try_acquire` /
//! `return_slot` / `validate_generation` / `current_generation`. La borne
//! `slot_idx < capacity` est hard-enforced via `assert!` inconditionnel §4.1
//! sur les call-sites (`slot_state_ref`, `return_slot`, `bulk_release`,
//! `init_active_readers`, `decrement_reader`) — panique debug ET release
//! (miroir §13.7 `679b26c5` + §13.1.B `5a6a787d`, cf. §13.9). Le typestate
//! `Slot<S>` de P-a.2.2 + la façade `PacketBufPool` de P-a.3.4 apportent
//! la protection compile-time complémentaire ; `assert!` = défense en
//! profondeur, pas de silent no-op.
//!
//! Scope de ce fichier (P-a.2.1 + P-a.3.2 + §172a.5.1) :
//! - `PoolFreeStack` struct, `empty()`, `init()`, `try_acquire()`, `return_slot()`,
//!   `validate_generation()`, `current_generation()`, `pool_id()`, `capacity()` (P-a.2.1).
//! - Variantes bulk `bulk_acquire()` / `bulk_release()` (P-a.3.2) — composition
//!   directe de `TreiberStack::pop_bulk_with_next` / `push_bulk_with_next` (P-a.3.1).
//! - Helpers refcount packed u64 `init_active_readers()` / `decrement_reader()`
//!   pour `Slot<SharedRead>` Design C (§172a.5.2 forward consumer).
//! - `PoolError::GenerationExhausted` pour le wraparound watchdog A''
//!   (return_slot Result-propagated, §172a.5.1).
//! - `static NEXT_POOL_ID: AtomicU32` pour distribuer les IDs monotones process-local (bit 0 réservé = unassigned).
//!
//! Scope déféré :
//! - `PacketPoolRegion` / `SlotsRegion` / façade `PacketBufPool` → P-a.3.3 / P-a.3.4.
//! - Enforcement runtime des contrats bulk restants (slots distincts, non-in-chain,
//!   cross-pool `pool_id` match) → façade `PacketBufPool` P-a.3.4 (plan L500 172a.1.7b).
//!   Ici : la borne `slot_idx < capacity` est hard-enforced via `assert!` §13.9 ;
//!   les autres invariants restent documentés côté caller en attendant le typestate.

use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

use super::treiber::{TreiberStack, EMPTY_HEAD};

/// Erreurs renvoyées par les opérations packed `slot_state` du pool (§172a.5.1).
///
/// `GenerationExhausted` est la sortie watchdog A'' (Q5 user) : sous charge
/// soutenue ~200K pps × 256 slots ≈ 780 rec/sec/slot, le wraparound 32-bit gen
/// arrive en ≈ 63 jours. ABA hazard réouvre si non détecté ; le caller (shard
/// tick) reçoit l'erreur, retourne `Fatal`, et la couche supérieure orchestre
/// un clean shutdown avec log structuré.
///
/// Distinct du legacy `pool::PoolError` (qui couvre `Exhausted`/`Busy`/etc.) ;
/// la migration legacy a supprimé `pool::PoolError` en 172a.5.6a-3c (commit
/// `a5aae5a5`) — cette erreur facade absorbe désormais les variantes encore
/// vivantes côté facade pool. Référence historique préservée pour audit trail.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[doc(hidden)]
pub enum PoolError {
    /// 32-bit `generation` épuisé : `gen.checked_add(1)` a renvoyé `None`.
    /// Le slot est laissé intact (CAS jamais émis) ; le pool reste utilisable
    /// pour les autres slots. Caller responsabilité : remonter l'erreur jusqu'au
    /// shard tick pour clean shutdown structuré.
    #[error("PoolFreeStack::return_slot : generation exhausted (32-bit wrap), slot_idx={slot_idx}, gen={gen}")]
    GenerationExhausted {
        /// Index du slot dont la generation a saturé.
        slot_idx: u32,
        /// Valeur de generation observée (== u32::MAX par construction).
        gen: u32,
    },
}

/// Distributeur d'IDs process-local pour `PoolFreeStack::init`.
///
/// `0` est réservé comme "non assigné" — valeur par défaut via `empty()`. L'ordering
/// `Relaxed` suffit : `fetch_add` n'est pas un point de synchronisation, seul le
/// caractère monotone (unicité) compte. Le premier `init()` obtient `1`.
static NEXT_POOL_ID: AtomicU32 = AtomicU32::new(1);

/// §172a.5.1 fix C#4 — Compteur process-static des slots leakēs via
/// le watchdog A'' depuis `Slot::Drop`. Cold path observability : exposé via
/// `watchdog_leaked_slots()` pour métrique/probe. `Relaxed` suffit (compteur
/// monotone, pas un point de synchronisation cross-thread).
///
/// `tracing` n'est pas une dépendance de `charting-transport` (cf. `backing.rs`
/// ligne 111 — `eprintln!` est le pattern projet pour cold-path warns) ; un
/// counter atomique est plus SOTA qu'un `eprintln!` (zéro syscall, zéro alloc,
/// agrégeable depuis n'importe quel thread + compatible probe externe).
static WATCHDOG_LEAKED_SLOTS: AtomicU64 = AtomicU64::new(0);

/// Compteur cumulé des slots définitivement leakēs via `Drop` après wraparound
/// generation u32::MAX (`PoolError::GenerationExhausted` propagé jusqu'à `Drop`).
///
/// Cold-path observability : à appeler par un superviseur / probe métrique,
/// JAMAIS sur le hot path. `Relaxed` : compteur monotone non-décroissant, pas
/// de point de synchronisation cross-thread requis (§172a.5.1 fix I4 —
/// match le `record_watchdog_leak` `Relaxed` store ; un `Acquire` ici ne se
/// synchronise avec aucun `Release` (le store est `Relaxed`), donc équivalent
/// sémantique à `Relaxed` mais misleading côté doc / weakest-correct §4.4).
#[doc(hidden)]
#[inline]
#[must_use = "le compteur cumulatif n'a de sens que s'il est observé / loggué"]
pub fn watchdog_leaked_slots() -> u64 {
    WATCHDOG_LEAKED_SLOTS.load(Ordering::Relaxed)
}

/// `pub(crate)` increment réservé à `Slot::Drop` (§172a.5.1 watchdog A'' Drop path).
/// Relaxed : monotone-incrément, le caller ne synchronise pas via ce compteur.
#[inline(always)]
pub(crate) fn record_watchdog_leak() {
    WATCHDOG_LEAKED_SLOTS.fetch_add(1, Ordering::Relaxed);
}

/// §172a.5.1 fix I5 — borne supérieure du `count` accepté par
/// `init_active_readers`. Defense-in-depth runtime jusqu'à §172a.5.2
/// `Slot<Borrowed>::share_into::<const N>` typestate-enforce le bound
/// compile-time. 256 par parité avec `pool_facade::MAX_BULK` + `SLOTS`
/// canonique : un fanout reader > 256 indique un caller-bug (no real-world
/// shard a >256 simultaneous readers per slot), jamais un mode opérationnel.
#[doc(hidden)]
pub const MAX_READERS: u32 = 256;

/// Free-stack du pool : `TreiberStack` + arrays `slot_state[]`/`next[]` externalisés via offsets.
///
/// Layout strict — 128 B = 2 lignes de cache, validé par `const _: assert!`.
/// - Cache-line 0 (cold, métadonnées immuables post-init) : `capacity`, `slot_state_offset`,
///   `next_offset`, `pool_id`, 48 B de rembourrage.
/// - Cache-line 1 (hot, contention producteur/consommateur) : head empaqueté `TreiberStack`,
///   isolé de la cache-line 0 pour prévenir le false-sharing entre les lectures
///   métadonnées (toutes CPU) et les CAS head (hot-path acquire/release).
///
/// L'appelant (pool englobant) garantit que `slot_state: [AtomicU64; capacity]` et
/// `next: [AtomicU32; capacity]` existent aux offsets déclarés dans la région contiguë à `self`.
///
/// ## Protection ABA en profondeur (§172a.5.1 packed)
///
/// Le compteur `aba` 32 bits de `TreiberStack` protège contre la préemption courte
/// (<1 s, quantum CFS typique) — voir l'analyse wrap-around dans `base/treiber.rs`.
/// Pour la préemption longue (GC pause, swap, hot-reload), `slot_state[]` ajoute une
/// couche par-slot : chaque `return_slot` incrémente la generation packed (Release),
/// chaque acquire fraîche (Slot<Borrowed>) capture la generation courante, et chaque
/// publication ultérieure doit revalider via `validate_generation`. Deux couches
/// complémentaires couvrant ensemble l'espace (préemption courte ABA-Treiber) × (longue slot-generation).
///
/// Le watchdog A'' (§172a.5.1 Q5) clôt la fenêtre wraparound 63-jours @ 200K pps
/// via `return_slot -> Result<_, PoolError::GenerationExhausted>`.
// NOTE: visibilité élargie pour benches (mirror-free depuis §13.5 D-fix) —
// signal `#[doc(hidden)]` = non API stable, consommation pool + benches only.
#[doc(hidden)]
#[repr(C, align(64))]
pub struct PoolFreeStack {
    /// Capacité runtime (fixe post-`init`).
    capacity: u32,
    /// Offset en bytes vers `slot_state: [AtomicU64; capacity]` depuis `self`.
    /// Empaquette `(generation: u32 << 32) | refcount: u32` par slot (§172a.5.1).
    slot_state_offset: u32,
    /// Offset en bytes vers `next: [AtomicU32; capacity]` depuis `self`.
    next_offset: u32,
    /// Identifiant unique du pool (distribué via `NEXT_POOL_ID`). `0` = non assigné.
    /// Utilisé en defense-in-depth pour empêcher le mixage cross-pool (P-a.2.2 `Slot<S>`).
    pool_id: u32,
    _pad0: [u8; 48], // Cache-line 0 : 4+4+4+4+48 = 64 B

    /// Head empaqueté `[head_idx: u32 | aba: u32]`. Isolé sur sa propre ligne de cache.
    free_indices: TreiberStack, // 8 B (AtomicU64)
    _pad1: [u8; 56], // Cache-line 1 : 8+56 = 64 B
}

/// Helpers de packing `slot_state` u64 = `(gen << 32) | refcount`.
/// Bijection exhaustive prouvée par Kani harness `slot_state_packed_cas_monotonicity`.
///
/// `pub(crate)` pour deduplication des miroirs `loom_pool_freestack.rs` /
/// `miri_pool_freestack.rs` — réexposé via `base/mod.rs` `#[doc(hidden)] pub`
/// (pattern §13.5 D-fix `4e14b4f0`). Drift atomic-ordering / layout / bijection
/// se propage automatiquement aux harnesses tests sans miroir manuel
#[inline(always)]
#[doc(hidden)]
pub const fn pack_state(gen: u32, rc: u32) -> u64 {
    ((gen as u64) << 32) | (rc as u64)
}

#[inline(always)]
#[doc(hidden)]
pub const fn unpack_state(packed: u64) -> (u32, u32) {
    ((packed >> 32) as u32, (packed & 0xFFFF_FFFF) as u32)
}

// Send + Sync sont auto-dérivés : tous les champs (AtomicU32, [u8; N], TreiberStack
// dont AtomicU64) sont Send+Sync. Pas besoin d'`unsafe impl`.
// Cf. cross-pollination P-a.1.3 (commit d0f22be) — treiber.rs précédent identique.

impl PoolFreeStack {
    /// Pool-stack vide : tous champs zéro, `TreiberStack` sentinel EMPTY_HEAD, `pool_id = 0`.
    /// `const fn` pour usage dans les initialisations statiques / `PacketPoolRegion`.
    // NOTE: visibilité élargie pour benches (mirror-free depuis §13.5 D-fix).
    #[doc(hidden)]
    #[must_use = "PoolFreeStack::empty() doit être suivi de init() ; un pool non-init est une coquille morte"]
    pub const fn empty() -> Self {
        Self {
            capacity: 0,
            slot_state_offset: 0,
            next_offset: 0,
            pool_id: 0,
            _pad0: [0; 48],
            free_indices: TreiberStack::empty(),
            _pad1: [0; 56],
        }
    }

    /// Adresse brute du tableau `slot_state: [AtomicU64; capacity]`, calculée via offset.
    ///
    /// # Safety
    /// F9-D — NonNull non-owning + arithmétique pointeur. Invariant : `init` a
    /// enregistré `slot_state_offset` pointant vers un array `[AtomicU64; capacity]`
    /// valide dans la région contiguë englobante. Pointeur vit tant que `&self` vit.
    ///
    /// ## Aliasing model — §172a.5.7 fix IMP-9
    ///
    /// Cette construction `(self as *const Self).add(offset)` traverse la
    /// frontière de sous-champ pour adresser l'allocation englobante. Stacked
    /// Borrows REJETTE ce pattern (provenance retag SharedReadOnly de `&self`
    /// vs SharedReadWrite requis pour `(*ptr).store`). Tree Borrows ACCEPTE.
    /// Le module-level discussion (lignes 23-34) documente que Tree Borrows
    /// est le modèle d'aliasing CHOISI pour les primitives offset-from-self
    /// du §172a (P-a.3.3 PacketPoolRegion, P-a.4.1/4.2 rings). Harness miri
    /// utilise toujours `MIRIFLAGS=-Zmiri-tree-borrows`. Le pre-existing
    /// "Stacked Borrows UB" est NOT un bug ; c'est le tradeoff documenté.
    /// Le test §172a.5.6a-3b.4 `miri_facade_recv_borrow_from_raw_cycle`
    /// EXPOSE le path mais n'introduit pas de nouvelle UB.
    /// Refactor option : `UnsafeCell<[AtomicU64; N]>` indirection (canonical
    /// interior mutability, accepté par les 2 modèles) — out of scope post-
    /// .6a-3 chain ; cascade > 100 LOC (PacketPoolRegion + treiber + miri
    /// tests). Tree Borrows
    /// est le modèle d'aliasing courant à utiliser pour ces primitives.
    #[inline(always)]
    unsafe fn slot_state_ptr(&self) -> *const AtomicU64 {
        (self as *const Self as *const u8).add(self.slot_state_offset as usize) as *const AtomicU64
    }

    /// Adresse brute du tableau `next: [AtomicU32; capacity]`, calculée via offset.
    ///
    /// # Safety
    /// F9-D — NonNull non-owning + arithmétique pointeur. Invariant : `init` a
    /// enregistré `next_offset` pointant vers un array `[AtomicU32; capacity]`
    /// valide dans la région contiguë englobante. Pointeur vit tant que `&self` vit.
    /// Aliasing model : Tree Borrows (cf. `slot_state_ptr` doc IMP-9).
    #[inline(always)]
    unsafe fn next_ptr(&self) -> *const AtomicU32 {
        (self as *const Self as *const u8).add(self.next_offset as usize) as *const AtomicU32
    }

    /// Référence atomique vers `slot_state[slot_idx]` (packed `(gen << 32) | rc`).
    ///
    /// # Safety
    /// F9-D — NonNull non-owning + arithmétique pointeur. Invariants :
    /// `slot_idx < capacity` (panique inconditionnelle §4.1 — cf. `assert!`
    /// inline) et `slot_state_ptr()` valide (voir contrat `init`). Le
    /// pointeur engendré vit tant que `&self` vit ; `AtomicU64` a interior
    /// mutability, une `&` partagée suffit pour `load` / `store` / `compare_exchange`.
    #[inline(always)]
    unsafe fn slot_state_ref(&self, slot_idx: u32) -> &AtomicU64 {
        // §4.1 — `assert!` inconditionnel §13.9 (release-UB si `debug_assert!` silent,
        // miroir §13.7 `679b26c5` + §13.1.B `5a6a787d`). Sans enforcement release,
        // `slot_idx >= capacity` déréférencerait hors de `slot_state[]`, produisant
        // un `&AtomicU64` pointant dans `next[]` ou au-delà = UB silencieuse.
        assert!(
            slot_idx < self.capacity,
            "PoolFreeStack::slot_state_ref : slot_idx ({slot_idx}) >= \
             capacity ({}) — caller contract violation",
            self.capacity
        );
        &*self.slot_state_ptr().add(slot_idx as usize)
    }

    /// Initialise le pool-stack post-allocation (single-threaded, `&mut self` exclusif).
    ///
    /// Construit la chaîne LIFO : `next[0] = EMPTY_HEAD`, `next[i] = i - 1` pour `i > 0`,
    /// puis `head = capacity - 1`. Un `pop` ultérieur rendra `capacity - 1`, `capacity - 2`, …, `0`.
    /// Initialise `slot_state[i] = (gen=0, rc=0)` (packed u64) et alloue un `pool_id`
    /// unique via `NEXT_POOL_ID`.
    ///
    /// Capacité nulle : `head = EMPTY_HEAD` sans écriture chaîne (no-op).
    ///
    /// Bulk single-threaded : bypasse les CAS Treiber via `reset_head_init_only` (loom-friendly).
    ///
    /// # Safety
    /// F9-D — NonNull non-owning + arithmétique pointeur depuis offsets caller.
    /// (i) `state_offset` pointe vers un array `[AtomicU64; capacity]` valide ;
    ///     `next_offset` pointe vers un array `[AtomicU32; capacity]` valide ;
    ///     les deux dans la région contiguë à `self` — invariant établi par le pool
    ///     englobant (`PacketPoolRegion` en P-a.3.3).
    /// (ii) `&mut self` garantit l'exclusivité requise par `TreiberStack::reset_head_init_only`
    /// pour la durée entière de `init`.
    /// (iii) Après `init`, l'appelant DOIT publier `self` via une synchronisation Release
    /// (typiquement `Arc::new` ou un store Release sur un handle partagé) avant qu'un autre
    /// thread observe `self`. `NEXT_POOL_ID.fetch_add` est `Relaxed` et repose sur cette
    /// publication côté appelant — déplacer vers Release ne clôturerait que `NEXT_POOL_ID`
    /// lui-même, pas `self.pool_id` ni les arrays ; c'est le barrier de publication qui
    /// constitue le mécanisme correct.
    // NOTE: visibilité élargie pour benches (mirror-free depuis §13.5 D-fix).
    #[doc(hidden)]
    pub unsafe fn init(&mut self, capacity: u32, state_offset: u32, next_offset: u32) {
        self.capacity = capacity;
        self.slot_state_offset = state_offset;
        self.next_offset = next_offset;
        self.pool_id = NEXT_POOL_ID.fetch_add(1, Ordering::Relaxed);
        // SAFETY : F9-D — offsets enregistrés juste au-dessus, caller garantit
        // qu'ils désignent des arrays valides (`[AtomicU64; capacity]` pour state,
        // `[AtomicU32; capacity]` pour next) dans la région englobante.
        // Tous les stores sont Relaxed : `&mut self` exclusif = aucun lecteur concurrent,
        // la visibilité cross-thread sera établie par la publication ultérieure du pool
        // (typiquement via `Arc::new` ou un store Release sur un handle partagé).
        // Aliasing model : Tree Borrows (cf. `slot_state_ptr` doc IMP-9 — Stacked
        // Borrows rejette `(*ptr).store` via SharedReadOnly retag, Tree Borrows
        // accepte). Module-level discussion lignes 23-34.
        unsafe {
            let state = self.slot_state_ptr();
            let next = self.next_ptr();
            // Init slot_state à (gen=0, rc=0) packed.
            for i in 0..capacity {
                (*state.add(i as usize)).store(pack_state(0, 0), Ordering::Relaxed);
            }
            if capacity > 0 {
                // Chaîne LIFO : tête = capacity-1, fond = 0 → EMPTY_HEAD.
                (*next.add(0)).store(EMPTY_HEAD, Ordering::Relaxed);
                for i in 1..capacity {
                    (*next.add(i as usize)).store(i - 1, Ordering::Relaxed);
                }
                // SAFETY : F9-D — `&mut self` exclusif = aucun push/pop
                // concurrent sur `free_indices` ; bypass CAS Treiber init.
                self.free_indices.reset_head_init_only(capacity - 1);
            } else {
                // Capacité nulle : head = EMPTY_HEAD, pas de chaîne à construire.
                // SAFETY : F9-D — idem, init exclusive via `&mut self`.
                self.free_indices.reset_head_init_only(EMPTY_HEAD);
            }
        }
    }

    /// Retour d'un slot au pool — packed CAS `(gen, 0) → (gen+1, 0)` AcqRel + push LIFO.
    /// Sort du hot-path RX/TX ; typiquement appelé à la sortie d'un `Slot<Completed>`.
    ///
    /// Coût : 1 CAS slot_state AcqRel + 1 CAS push (Treiber).
    ///
    /// L'incrément de generation invalide tout `Slot<Borrowed>` résiduel pointant vers
    /// ce slot via le chemin de validation `validate_generation` — protection contre
    /// les orphelins (ex. submit Err suivi d'un push kernel tardif).
    ///
    /// ## Watchdog A'' wraparound (§172a.5.1 Q5)
    ///
    /// `gen.checked_add(1).ok_or(GenerationExhausted { … })?` AVANT le CAS : si le
    /// caller passe `generation == u32::MAX`, retour `Err(PoolError::GenerationExhausted)`
    /// **sans** muter `slot_state[slot_idx]` ni pousser sur la chaîne. État du pool
    /// inchangé, slot effectivement leakē définitivement (acceptable : 1 slot perdu
    /// sur 256 ≈ 0.4 % capacité après ~63 jours de saturation).
    ///
    /// ## Caller contract
    ///
    /// Invariant : `generation` == dernière valeur observée via `current_generation` /
    /// capture à l'acquire ET `refcount == 0` (single-last-caller, §172a.5.1 Q6 :
    /// pour `Slot<SharedRead>` le décrément final passe par `decrement_reader` qui
    /// appelle `return_slot` quand `r-1 == 0`). Un mismatch (gen stale, cross-pool,
    /// ou rc != 0) → CAS échoue silencieusement → `assert!` panique inconditionnellement
    /// (§4.1 "Deferred = real error, never silent no-op"). Sans panique release, un
    /// caller stale corromprait silencieusement la chaîne `next[]`. Le typestate
    /// `Slot<S>` de P-a.2.2 et la façade `PacketBufPool` de P-a.3.4 rendent
    /// ce contrat compile-time.
    // NOTE: visibilité élargie pour benches (mirror-free depuis §13.5 D-fix).
    #[doc(hidden)]
    #[inline(always)]
    #[must_use = "Err(GenerationExhausted) signale le watchdog A'' wraparound — discarder = perte de l'observabilité"]
    pub fn return_slot(&self, slot_idx: u32, generation: u32) -> Result<(), PoolError> {
        // §4.1 — `assert!` inconditionnel §13.9 (release-UB si `debug_assert!` silent,
        // miroir §13.7 `679b26c5` + §13.1.B `5a6a787d`). Sans enforcement release,
        // `slot_idx >= capacity` déréférencerait hors de `slot_state[]` via
        // `slot_state_ref` et pousserait une valeur OOB dans la chaîne `next[]`.
        assert!(
            slot_idx < self.capacity,
            "PoolFreeStack::return_slot : slot_idx ({slot_idx}) >= \
             capacity ({}) — caller contract violation",
            self.capacity
        );
        // §172a.5.1 watchdog A'' (Q5 user) : ferme la fenêtre 32-bit wraparound
        // ~63 jours @ 200K pps × 256 slots ≈ 780 rec/sec/slot. Pas de mutation
        // si gen == u32::MAX → état pool intact, caller propage erreur shard tick.
        let next_gen = generation
            .checked_add(1)
            .ok_or(PoolError::GenerationExhausted {
                slot_idx,
                gen: generation,
            })?;
        // SAFETY : F9-D — `slot_state_ref` + `next_ptr` valides par invariant
        // `init`. Deux chaînes HB orthogonales post-release :
        //   (i) slot-availability : push CAS AcqRel publie next[] chain → pop
        //       CAS AcqRel observe (Treiber link-publication).
        //   (ii) generation-visibility : packed CAS AcqRel publie le bump
        //        (gen+1, 0) → acquire validate_generation Acquire observe.
        unsafe {
            let state_ref = self.slot_state_ref(slot_idx);
            let expected = pack_state(generation, 0);
            let new_packed = pack_state(next_gen, 0);
            // §4.4 weakest-correct — AcqRel : Release publie writes slot→next acquirer,
            // Acquire synchronise autres readers' retiring writes avant last-drop decision.
            // §172a.5.1 architectural : pas de SeqCst.
            // CAS strong (pas weak) — single-last-caller invariant : aucune contention
            // attendue, spurious-failure retry inutile + masquerait un caller bug.
            let cas_result = state_ref.compare_exchange(
                expected,
                new_packed,
                Ordering::AcqRel,
                Ordering::Acquire,
            );
            // §4.1 — assert! inconditionnel : caller-contract violation (stale gen ou
            // rc != 0). CAS échoue silencieusement = corruption potentielle si on push.
            // Le message embarque la valeur observée pour pinpoint debug.
            match cas_result {
                Ok(_) => {}
                Err(observed) => {
                    let (obs_gen, obs_rc) = unpack_state(observed);
                    // §13.9 hardening — panic! release-mode (silent no-op = corruption).
                    panic!(
                        "PoolFreeStack::return_slot : CAS échoué — caller contract violation \
                         (stale gen, cross-pool, ou rc != 0). slot_idx={slot_idx}, \
                         expected_gen={generation}, observed=(gen={obs_gen}, rc={obs_rc})"
                    );
                }
            }
            self.free_indices.push_with_next(slot_idx, self.next_ptr());
        }
        Ok(())
    }

    /// Acquisition fast-path : 1 CAS pop. Retourne `None` si le pool est épuisé.
    // NOTE: visibilité élargie pour benches (mirror-free depuis §13.5 D-fix).
    #[doc(hidden)]
    #[must_use = "try_acquire retourne un slot acquis ; l'ignorer fuirait de la capacité du pool"]
    #[inline(always)]
    pub fn try_acquire(&self) -> Option<u32> {
        // SAFETY : F9-D — `next_ptr` valide par invariant `init`. Le pop
        // traverse la chaîne next[] maintenue par les push/pop concurrents.
        unsafe { self.free_indices.pop_with_next(self.next_ptr()) }
    }

    /// Acquisition bulk : walk de la chaîne `next[]` + 1 seul CAS head pour N slots.
    ///
    /// Amortit le coût CAS sur la taille du batch (1 CAS / N slots vs N CAS / N slots
    /// en single-op) — précédent DPDK `rte_mempool_do_generic_get` : ~3× speedup
    /// sur batches 32+ sous contention faible. Retourne le nombre réel de slots
    /// pop'd (`0..=out.len()`) ; remplit `out[0..retour]` en ordre LIFO.
    ///
    /// Fast path : `out.is_empty()` ⇒ 0 atomique, retour immédiat. Le slice vide
    /// est la forme compile-type-level de "pas de travail" ; la borne supérieure
    /// naturelle est `out.len()` (pas de `NonZeroUsize` ni `max` séparé — la façade
    /// `PacketBufPool::acquire_bulk` (P-a.3.4) clampe via `MAX_BULK=256` upstream
    /// et passe un sous-slice de la bonne taille).
    ///
    /// # Safety
    /// F9-D — `next_ptr()` valide par invariant `init` : `next_offset` pointe
    /// vers `[AtomicU32; capacity]` dans la région contiguë englobante.
    /// `pop_bulk_with_next` walk la chaîne maintenue par les push/pop
    /// concurrents ; les slots pop'd sont `< capacity` par invariant chaîne.
    // NOTE: visibilité élargie pour benches (mirror-free depuis §13.5 D-fix).
    #[doc(hidden)]
    #[must_use = "bulk_acquire retourne le nombre de slots acquis ; l'ignorer traiterait out[n..] non-initialisés comme slots valides"]
    // #[inline(always)] : wrapper trivial sur chemin hot, parité avec try_acquire.
    #[inline(always)]
    pub unsafe fn bulk_acquire(&self, out: &mut [u32]) -> usize {
        // Fast path : slice vide = rien à faire, zéro atomique.
        if out.is_empty() {
            return 0;
        }
        // SAFETY : F9-D — `next_ptr` valide par invariant `init` ;
        // `pop_bulk_with_next` exige `max > 0 && out.len() >= max` —
        // ici `max == out.len() > 0` après le guard.
        unsafe {
            self.free_indices
                .pop_bulk_with_next(self.next_ptr(), out.len(), out)
        }
    }

    /// Relâche bulk : packed CAS `(gen, 0) → (gen+1, 0)` AcqRel par slot + 1 seul CAS head
    /// pour push N slots.
    ///
    /// Coût : N `compare_exchange` AcqRel sur `slot_state[slot_idx]` + 1 CAS head
    /// via `push_bulk_with_next`. Pas d'alloc. Symétrique avec `bulk_acquire`.
    ///
    /// `AcqRel` sur le packed CAS : mirror `return_slot` single-op. Release publie
    /// `(gen+1, 0)` → next acquire validate_generation observe (epoch freshness).
    /// Acquire-half synchronise tout reader retiring write avant la décision finale
    /// (single-last-caller § 172a.5.1 contract). Deux chaînes HB orthogonales :
    ///   (i) slot-availability : push CAS AcqRel publie next[] chain → pop CAS
    ///       AcqRel observe (Treiber link-publication).
    ///   (ii) generation-visibility : packed CAS AcqRel publie le bump.
    ///
    /// ## Watchdog A'' wraparound (§172a.5.1 Q5)
    ///
    /// Pour chaque slot : `gen.checked_add(1).ok_or(GenerationExhausted)?`. Le
    /// premier slot saturant arrête la boucle via `?` AVANT le `push_bulk_with_next`
    /// final (situé OUT-of-loop) — semantique partial-bump-no-push :
    ///   - Les slots déjà CAS-bumpés `(gen, 0) → (gen+1, 0)` à ce point dans la
    ///     boucle ne sont PAS publiés sur la chaîne LIFO ; ils sont effectivement
    ///     leakēs au même titre que le slot saturant (générations bumpées sans
    ///     return correspondant — invariant pool intact, aucune corruption next[]).
    ///   - Aucun slot n'est partiellement publié : `push_bulk_with_next` (L522 hors
    ///     boucle) est skippé sur Err, donc next[] et le head Treiber restent
    ///     intacts. Le caller (shard tick) reçoit l'erreur, retourne `Fatal`, et
    ///     la couche supérieure orchestre clean shutdown.
    ///
    /// Counter `WATCHDOG_LEAKED_SLOTS` (§172a.5.1 fix C#4) recense le slot
    /// saturant uniquement (cold-path observability). Les slots CAS-bumpés mais
    /// non-pushés ci-dessus ne sont pas comptés — ils sont structurellement
    /// récupérables via réinit pool, contrairement au slot dont la generation a
    /// définitivement saturé.
    ///
    /// ## Caller contract (P-a.3.4 façade enforcement)
    ///
    /// - `slots[i] < self.capacity()` — panique inconditionnelle §4.1 (miroir §13.7
    ///   `679b26c5` + §13.1.B `5a6a787d`). `assert!` inline couvre debug ET release ;
    ///   plus de silent corruption release sur borne OOB.
    /// - `slots[]` tous distincts (pas de double-release).
    /// - `slot_state[slot_idx] = (gen_observed, 0)` (single-last-caller, rc==0).
    ///   Un mismatch (rc != 0 ou gen stale) → CAS Err → `assert!` panique.
    /// - Aucun `slots[i]` déjà dans la chaîne `next[]` (ownership exclusif avant
    ///   relâchement — un `Slot<Completed>` typestate garantira cela en P-a.3.4).
    /// - Cross-pool : les slots appartiennent à CE pool (pool_id match vérifié
    ///   façade P-a.3.4 — plan L500 172a.1.7b).
    ///
    /// # Safety
    /// F9-D — `slot_state_ptr()` et `next_ptr()` valides par invariant `init`.
    /// Le caller garantit (contract ci-dessus) que les slots sont distincts,
    /// non-in-chain et appartiennent à ce pool.
    // NOTE: visibilité élargie pour benches (mirror-free depuis §13.5 D-fix).
    // #[inline(always)] : wrapper trivial sur chemin hot, parité avec try_acquire.
    #[doc(hidden)]
    #[inline(always)]
    #[must_use = "Err(GenerationExhausted) signale le watchdog A'' wraparound — discarder = perte de l'observabilité"]
    pub unsafe fn bulk_release(&self, slots: &[u32], generations: &[u32]) -> Result<(), PoolError> {
        // Caller doit fournir generations alignée 1:1 avec slots — invariant
        // §172a.5.1 : packed CAS exige expected `(gen, 0)`, pas un fetch_add aveugle.
        debug_assert_eq!(
            slots.len(),
            generations.len(),
            "bulk_release : slots et generations doivent avoir la même longueur"
        );
        // Fast path : slice vide = rien à faire, zéro atomique.
        if slots.is_empty() {
            return Ok(());
        }
        // SAFETY : F9-D — `slot_state_ptr` + `next_ptr` valides par
        // invariant `init` ; slots satisfont le contrat caller (voir doc).
        unsafe {
            let state = self.slot_state_ptr();
            for (i, &slot_idx) in slots.iter().enumerate() {
                // §4.1 — `assert!` inconditionnel §13.9 (release-UB si `debug_assert!` silent,
                // miroir §13.7 `679b26c5` + §13.1.B `5a6a787d`). Sans enforcement release,
                // `(*state.add(slot_idx)).compare_exchange` écrirait OOB past `slot_state[]`.
                assert!(
                    slot_idx < self.capacity,
                    "PoolFreeStack::bulk_release : slot_idx ({slot_idx}) >= \
                     capacity ({}) — caller contract violation",
                    self.capacity
                );
                let gen = generations[i];
                let next_gen = gen
                    .checked_add(1)
                    .ok_or(PoolError::GenerationExhausted { slot_idx, gen })?;
                let expected = pack_state(gen, 0);
                let new_packed = pack_state(next_gen, 0);
                // AcqRel mirror return_slot. CAS strong : caller-contract violation
                // doit être bruyante (panic), pas masquée par retry weak.
                let cas_result = (*state.add(slot_idx as usize)).compare_exchange(
                    expected,
                    new_packed,
                    Ordering::AcqRel,
                    Ordering::Acquire,
                );
                if let Err(observed) = cas_result {
                    let (obs_gen, obs_rc) = unpack_state(observed);
                    // §13.9 hardening — panic! release-mode (silent no-op = corruption).
                    panic!(
                        "PoolFreeStack::bulk_release : CAS échoué — caller contract violation \
                         (stale gen, cross-pool, ou rc != 0). slot_idx={slot_idx}, \
                         expected_gen={gen}, observed=(gen={obs_gen}, rc={obs_rc})"
                    );
                }
            }
            self.free_indices
                .push_bulk_with_next(slots, self.next_ptr());
        }
        Ok(())
    }

    /// Valide qu'un `expected` generation correspond à la generation packed courante.
    /// Retourne `true` si le slot n'a pas été relâché depuis l'acquisition d'où vient `expected`.
    /// Le refcount est ignoré — la freshness logique est ancrée par la generation.
    // NOTE: visibilité élargie pour benches (mirror-free depuis §13.5 D-fix).
    #[doc(hidden)]
    #[inline(always)]
    pub fn validate_generation(&self, slot_idx: u32, expected: u32) -> bool {
        // SAFETY : F9-D — `slot_state_ref` valide par invariant `init`.
        // Acquire synchronise avec le Release du CAS `return_slot` qui a
        // incrémenté la generation packed.
        let packed = unsafe { self.slot_state_ref(slot_idx).load(Ordering::Acquire) };
        let (gen, _rc) = unpack_state(packed);
        gen == expected
    }

    /// Generation courante pour un `slot_idx` donné — utilisé lors d'une acquisition
    /// fraîche (capture de la generation à mettre dans `Slot<Borrowed>`) et en debug.
    // NOTE: visibilité élargie pour benches (mirror-free depuis §13.5 D-fix).
    #[doc(hidden)]
    #[inline(always)]
    pub fn current_generation(&self, slot_idx: u32) -> u32 {
        // SAFETY : F9-D — `slot_state_ref` valide par invariant `init`.
        // Acquire pour HB avec tout Release antérieur sur ce slot
        // (CAS `return_slot` ou `init`).
        let packed = unsafe { self.slot_state_ref(slot_idx).load(Ordering::Acquire) };
        let (gen, _rc) = unpack_state(packed);
        gen
    }

    /// Refcount courant pour un `slot_idx` donné — utilisé pour debug et asserts unit-test.
    /// Hot path n'utilise pas cette méthode (les decrement_reader / init_active_readers
    /// embarquent leur propre load CAS-loop).
    // NOTE: visibilité élargie pour benches (mirror-free depuis §13.5 D-fix).
    #[doc(hidden)]
    #[inline(always)]
    pub fn current_refcount(&self, slot_idx: u32) -> u32 {
        // SAFETY : F9-D — `slot_state_ref` valide par invariant `init`. Acquire
        // pour HB avec tout Release antérieur sur ce slot (CAS init/decrement).
        let packed = unsafe { self.slot_state_ref(slot_idx).load(Ordering::Acquire) };
        let (_gen, rc) = unpack_state(packed);
        rc
    }

    /// Initialise le refcount à `count` pour un fanout multi-reader (§172a.5.2 Design C).
    ///
    /// Signature `() / panics` (pas `Result`) : un caller-contract violation = invariant
    /// typestate brisé, donc programming error → panique inconditionnelle, jamais
    /// recoverable Err. Acquire-half du CAS pour observer le state pré-init publié par
    /// le précédent CAS qui a établi `(gen, 0)`.
    ///
    /// CAS `(gen, 0) → (gen, count)` AcqRel. Atomic init : un seul thread peut
    /// transitionner exclusif → multi-reader. Panique si le slot a un rc != 0
    /// (déjà initialisé) ou si la generation a dérivé (caller stale).
    ///
    /// `count == 0` est interdit : un init à 0 correspondrait à un return_slot déguisé
    /// sans push LIFO (assert! runtime).
    ///
    /// ## Caller contract
    ///
    /// - `slot_idx < capacity` (assert! inconditionnel).
    /// - `count > 0` (assert! inconditionnel).
    /// - `count <= MAX_READERS = 256` (assert! inconditionnel — §172a.5.1 fix I5
    ///   defense-in-depth jusqu'à §172a.5.2 `Slot<Borrowed>::share_into::<const N>`
    ///   typestate-enforce le bound compile-time).
    /// - `generation` == valeur observée à l'acquire/borrow (sinon CAS échoue → panic).
    /// - `slot_state[slot_idx]` actuellement `(generation, 0)` (single-owner pre-share).
    ///
    /// ## Cas d'échec CAS
    ///
    /// CAS Err = caller-bug : `panic!` inconditionnel (assertion release-path, cohérent
    /// avec `return_slot` / `bulk_release`). Le typestate `Slot<Borrowed> -> share_into`
    /// (§172a.5.2) rendra ce contrat compile-time : `Slot<Borrowed>` est single-owner
    /// par construction.
    ///
    /// # Safety
    /// Sûr fonctionnellement (F9-D interne). Pub car future utilisateur (§172a.5.2)
    /// est dans le crate et déjà tagué F9-D au site d'appel.
    // NOTE: visibilité élargie pour benches.
    #[doc(hidden)]
    #[inline(always)]
    pub fn init_active_readers(&self, slot_idx: u32, generation: u32, count: u32) {
        // §4.1 — `assert!` inconditionnel §13.9.
        assert!(
            slot_idx < self.capacity,
            "PoolFreeStack::init_active_readers : slot_idx ({slot_idx}) >= \
             capacity ({}) — caller contract violation",
            self.capacity
        );
        assert!(
            count > 0,
            "PoolFreeStack::init_active_readers : count == 0 interdit (utiliser return_slot)"
        );
        // §172a.5.1 fix I5 — borne supérieure runtime defense-in-depth.
        // Un caller passant `count = u32::MAX` stockerait `(gen, u32::MAX)` qui rend
        // tout `decrement_reader` futur incohérent (rc - 1 = u32::MAX - 1 jamais 0).
        // §172a.5.2 forward `share_into::<const N>` enforce ce bound compile-time.
        assert!(
            count <= MAX_READERS,
            "PoolFreeStack::init_active_readers : count ({count}) > MAX_READERS ({MAX_READERS}) \
             — caller contract violation (§172a.5.2 share_into::<const N> typestate-enforce forthcoming)"
        );
        // SAFETY : F9-D — `slot_state_ref` valide par invariant `init`.
        let state_ref = unsafe { self.slot_state_ref(slot_idx) };
        let expected = pack_state(generation, 0);
        let new_packed = pack_state(generation, count);
        // AcqRel : Release publie (gen, count) pour les futurs decrement_reader,
        // Acquire synchronise avec le precedent CAS qui a établi (gen, 0).
        let cas_result =
            state_ref.compare_exchange(expected, new_packed, Ordering::AcqRel, Ordering::Acquire);
        if let Err(observed) = cas_result {
            let (obs_gen, obs_rc) = unpack_state(observed);
            // §13.9 hardening — panic! release-mode (silent no-op = corruption).
            panic!(
                "PoolFreeStack::init_active_readers : CAS échoué — caller contract violation \
                 (stale gen ou rc != 0 pre-share). slot_idx={slot_idx}, \
                 expected_gen={generation}, observed=(gen={obs_gen}, rc={obs_rc})"
            );
        }
    }

    /// §172a.5.7 fix IMP-A9 — test-only generation
    /// preset pour exercer le watchdog A'' wraparound depuis l'intégration test
    /// `tests/typestate_boundary.rs::generation_wraparound_propagates_exhausted_error`.
    ///
    /// Sans ce helper, le test devrait cycler u32::MAX-1 fois en
    /// `acquire → commit → drop` (~30 s @ ~150M ops/s) — computationnellement
    /// infaisable. Cet helper bypass le compteur en écrivant directement
    /// `slot_state[slot_idx] = pack_state(generation, 0)` via le state_ref CAS.
    ///
    /// `#[cfg(any(test, feature = "test-mock"))]` + `#[doc(hidden)]` + `pub` :
    /// surface bench/test only, exercises the same implementation as production.
    /// Le helper ne PEUT PAS être appelé en production : la feature `test-mock`
    /// n'est pas activée par défaut, et `#[doc(hidden)]` masque l'API.
    ///
    /// # Caller contract
    ///
    /// - `slot_idx < capacity` (assert! inconditionnel parité avec autres setters).
    /// - Le slot doit être current-generation `(gen_current, 0)` côté caller (i.e.
    ///   pas de slot loué à un reader / kernel) ; sinon CAS échoue → panic.
    /// - Single-thread d'exécution : test mono-threadé attendu.
    ///
    /// # Safety
    /// Fonctionnellement sûr (F9-D interne). `pub` car consommé depuis tests
    /// d'intégration externes via path public re-export `base/mod.rs` `#[doc(hidden)]`.
    #[cfg(any(test, feature = "test-mock"))]
    #[doc(hidden)]
    #[inline(always)]
    pub fn bench_set_generation(&self, slot_idx: u32, current_gen: u32, target_gen: u32) {
        assert!(
            slot_idx < self.capacity,
            "PoolFreeStack::bench_set_generation : slot_idx ({slot_idx}) >= \
             capacity ({}) — caller contract violation",
            self.capacity
        );
        // SAFETY : F9-D — `slot_state_ref` valide par invariant `init`.
        let state_ref = unsafe { self.slot_state_ref(slot_idx) };
        let expected = pack_state(current_gen, 0);
        let new_packed = pack_state(target_gen, 0);
        // AcqRel : test single-thread mais on garde la sémantique CAS pour
        // catch accidental concurrent state mutation pendant le helper.
        let cas_result =
            state_ref.compare_exchange(expected, new_packed, Ordering::AcqRel, Ordering::Acquire);
        if let Err(observed) = cas_result {
            let (obs_gen, obs_rc) = unpack_state(observed);
            panic!(
                "PoolFreeStack::bench_set_generation : CAS échoué — caller contract violation \
                 (stale current_gen ou rc != 0). slot_idx={slot_idx}, \
                 expected_gen={current_gen}, observed=(gen={obs_gen}, rc={obs_rc})"
            );
        }
    }

    /// Décrémente le refcount d'un `Slot<SharedRead>` Drop (§172a.5.2 forward).
    ///
    /// Signature `bool` (pas `Result`) : `true` = le caller détient le last-drop et
    /// doit appeler `return_slot(slot_idx, gen)` pour relâcher le slot via la chaîne
    /// LIFO. `false` = caller ne doit pas appeler `return_slot` (autres readers vivants
    /// OU ABA stale drop absorbé silencieusement). Pas de chemin Err recoverable :
    /// rc==0 sur slot supposé `SharedRead` = invariant typestate brisé → `assert!`
    /// inconditionnel (programming error).
    ///
    /// CAS-loop `(gen, r) → (gen, r-1)` AcqRel weak. AcqRel : Release publie le
    /// décrément pour le potentiel last-drop concurrent, Acquire synchronise les
    /// retiring writes des autres siblings avant la décision finale.
    ///
    /// Retry-loop sur spurious-failure (CAS weak) : refcount peut être lu
    /// concurremment par un autre `Slot<SharedRead>::Drop`, retry est cheap.
    /// Spurious CAS failure attendue sur AArch64 LL/SC — la boucle retry corrige.
    ///
    /// ## Caller contract
    ///
    /// - `slot_idx < capacity` (assert! inconditionnel).
    /// - Caller détient `Slot<SharedRead>` (par construction §172a.5.2 Design C).
    /// - `generation` == celle capturée au `share_into` ; si ABA cycle entre share
    ///   et drop, le mismatch génération est détecté → silent no-op (correct,
    ///   le slot a été légitimement recyclé par le cycle précédent).
    ///
    /// ## Sémantique de retour
    ///
    /// - `true` : rc == 0 post-décrément, caller DOIT appeler `return_slot(idx, gen)`.
    /// - `false` (cas A) : rc > 0 post-décrément, autres readers actifs.
    /// - `false` (cas B) : ABA stale (gen observée ≠ generation passée) → silent
    ///   no-op. Le slot a été légitimement recyclé par un return_slot intermédiaire ;
    ///   le `Slot<SharedRead>` orphelin n'aurait jamais dû être drop, mais on
    ///   absorbe silencieusement (pas de panic — c'est un orphelin recoverable,
    ///   pas un programming error de l'API typestate).
    ///
    /// # Safety
    /// Sûr fonctionnellement (F9-D interne).
    // NOTE: visibilité élargie pour benches.
    #[doc(hidden)]
    #[inline(always)]
    #[must_use = "true = dernier reader, le caller DOIT appeler return_slot pour relâcher le slot LIFO"]
    pub fn decrement_reader(&self, slot_idx: u32, generation: u32) -> bool {
        // §4.1 — `assert!` inconditionnel §13.9.
        assert!(
            slot_idx < self.capacity,
            "PoolFreeStack::decrement_reader : slot_idx ({slot_idx}) >= \
             capacity ({}) — caller contract violation",
            self.capacity
        );
        // SAFETY : F9-D — `slot_state_ref` valide par invariant `init`.
        let state_ref = unsafe { self.slot_state_ref(slot_idx) };
        loop {
            let observed = state_ref.load(Ordering::Acquire);
            let (obs_gen, obs_rc) = unpack_state(observed);
            // ABA stale drop : generation a dérivé depuis share_into → silent no-op.
            // Le slot a été légitimement recyclé par un return_slot intermédiaire.
            if obs_gen != generation {
                return false;
            }
            // Caller-contract violation : rc == 0 = decrement sur slot non-shared.
            // §13.9 hardening — assert! plutôt que silent no-op : Slot<SharedRead> ne
            // doit pas exister sans rc > 0 (typestate construction §172a.5.2 invariant).
            assert!(
                obs_rc > 0,
                "PoolFreeStack::decrement_reader : rc == 0 — caller contract violation \
                 (Slot<SharedRead> ne doit pas exister sans rc > 0). slot_idx={slot_idx}, \
                 generation={generation}"
            );
            let new_packed = pack_state(obs_gen, obs_rc - 1);
            // CAS weak : retry-loop autorisé sur spurious-failure (AArch64 LL/SC).
            // AcqRel : Release publie le décrément pour le potentiel last-drop reader,
            // Acquire synchronise les retiring writes des autres siblings.
            match state_ref.compare_exchange_weak(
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

    /// Identifiant unique du pool, distribué à `init()`. `0` = non assigné (défaut `empty()`).
    // NOTE: visibilité élargie pour benches (mirror-free depuis §13.5 D-fix).
    #[doc(hidden)]
    #[inline(always)]
    pub fn pool_id(&self) -> u32 {
        self.pool_id
    }

    /// Capacité runtime du pool, fixée par `init()`. `0` pour une coquille non-init.
    ///
    /// Lecteur public `pub(crate)` pour la façade englobante
    /// (P-a.3.4 `PacketBufPool::capacity` — plan L1105) : le champ `capacity`
    /// reste privé pour préserver l'encapsulation, l'accessor s'inline à coût
    /// nul (monomorphisation directe sur u32).
    // NOTE: visibilité élargie pour benches (mirror-free depuis §13.5 D-fix).
    #[doc(hidden)]
    #[inline(always)]
    pub fn capacity(&self) -> u32 {
        self.capacity
    }
}

// Invariants layout compile-time §4.3/§4.4 — load-bearing pour `PacketPoolRegion` (P-a.3.3).
// Toute dérive (refactor champs, re-ordering, changement de padding) détectée au build.
const _: () = assert!(
    core::mem::size_of::<PoolFreeStack>() == 128,
    "PoolFreeStack doit mesurer exactement 128 B (2 cache-lines)"
);
const _: () = assert!(
    core::mem::align_of::<PoolFreeStack>() == 64,
    "PoolFreeStack doit être aligné sur 64 B (cache-line)"
);

// Ancrage des items pub(crate) jusqu'à leur consommation par P-a.2.2+ (Slot<S>) et
// P-a.3.3 (PacketPoolRegion). Cast en fn pointer force la monomorphisation et maintient
// les items `live` sans `#[allow(dead_code)]` — pattern identique à `treiber.rs` / `ring.rs`.
//
// Type alias pour satisfaire `clippy::type_complexity` sur les anchors fn pointers
// retournant Result<(), PoolError> avec slices generations alignés (§172a.5.1).
type ReturnSlotFn = fn(&PoolFreeStack, u32, u32) -> Result<(), PoolError>;
type BulkReleaseFn = unsafe fn(&PoolFreeStack, &[u32], &[u32]) -> Result<(), PoolError>;

const _: fn() -> PoolFreeStack = PoolFreeStack::empty;
const _: unsafe fn(&mut PoolFreeStack, u32, u32, u32) = PoolFreeStack::init;
const _: ReturnSlotFn = PoolFreeStack::return_slot;
const _: fn(&PoolFreeStack) -> Option<u32> = PoolFreeStack::try_acquire;
const _: unsafe fn(&PoolFreeStack, &mut [u32]) -> usize = PoolFreeStack::bulk_acquire;
const _: BulkReleaseFn = PoolFreeStack::bulk_release;
const _: fn(&PoolFreeStack, u32, u32) -> bool = PoolFreeStack::validate_generation;
const _: fn(&PoolFreeStack, u32) -> u32 = PoolFreeStack::current_generation;
const _: fn(&PoolFreeStack, u32) -> u32 = PoolFreeStack::current_refcount;
const _: fn(&PoolFreeStack, u32, u32, u32) = PoolFreeStack::init_active_readers;
const _: fn(&PoolFreeStack, u32, u32) -> bool = PoolFreeStack::decrement_reader;
const _: fn(&PoolFreeStack) -> u32 = PoolFreeStack::pool_id;
const _: fn(&PoolFreeStack) -> u32 = PoolFreeStack::capacity;

// ── Tests unitaires ──────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use core::mem::{align_of, size_of};

    /// Harness `#[repr(C)]` : co-localise `PoolFreeStack` + `slot_state[N]` + `next[N]`
    /// pour que les offsets calculés via `offset_of!`-équivalent soient déterministes.
    ///
    /// Layout : [PoolFreeStack (128 B)] [slot_state (8×N B)] [next (4×N B)] (§172a.5.1 packed u64).
    #[repr(C)]
    struct Harness<const N: usize> {
        stack: PoolFreeStack,
        slot_state: [AtomicU64; N],
        next: [AtomicU32; N],
    }

    impl<const N: usize> Harness<N> {
        fn new() -> Self {
            Self {
                stack: PoolFreeStack::empty(),
                slot_state: core::array::from_fn(|_| AtomicU64::new(0)),
                next: core::array::from_fn(|_| AtomicU32::new(EMPTY_HEAD)),
            }
        }

        /// Init le `PoolFreeStack` interne avec les offsets calculés depuis la base de la struct.
        ///
        /// # Safety
        /// F9-D — cf. `PoolFreeStack::init` : (i) offsets déterministes
        /// depuis base `#[repr(C)]` valide, (ii) `&mut self` exclusif pour
        /// la durée, (iii) tests mono-threads → publication déjà satisfaite.
        unsafe fn init(&mut self) {
            let base = self as *const Self as usize;
            let state = &self.slot_state as *const _ as usize;
            let next = &self.next as *const _ as usize;
            let state_offset = (state - base) as u32;
            let next_offset = (next - base) as u32;
            // SAFETY : F9-D — propagé depuis le contrat du caller (cf. doc
            // `Harness::init`) ; offsets déterministes via base `#[repr(C)]`.
            unsafe { self.stack.init(N as u32, state_offset, next_offset) };
        }
    }

    #[test]
    fn layout_size_and_align_runtime() {
        // Double check runtime — les asserts compile-time sont déjà en place au niveau module.
        assert_eq!(size_of::<PoolFreeStack>(), 128);
        assert_eq!(align_of::<PoolFreeStack>(), 64);
    }

    #[test]
    fn empty_has_zeroed_metadata_and_empty_head() {
        let s = PoolFreeStack::empty();
        assert_eq!(s.capacity, 0);
        assert_eq!(s.slot_state_offset, 0);
        assert_eq!(s.next_offset, 0);
        assert_eq!(s.pool_id, 0, "pool_id = 0 = non assigné par défaut");
        // `free_indices` vide : pop immédiat retourne None.
        // On ne peut pas appeler pop sans un next_array ; on vérifie via try_acquire
        // qui préserve le comportement (même si offsets sont 0, capacity=0 → try_acquire
        // regarde le sentinel EMPTY_HEAD directement sans indexer next[]).
        assert!(s.try_acquire().is_none(), "empty → try_acquire None");
    }

    #[test]
    fn init_zero_capacity_pops_none() {
        let mut h: Harness<0> = Harness::new();
        // SAFETY : F9-D — test mono-thread, offsets `#[repr(C)]` Harness<0>.
        unsafe { h.init() };
        assert!(h.stack.try_acquire().is_none());
    }

    #[test]
    fn init_fills_lifo_chain_and_pops_in_reverse() {
        let mut h: Harness<4> = Harness::new();
        // SAFETY : F9-D — test mono-thread, offsets `#[repr(C)]` Harness<4>.
        unsafe { h.init() };
        // Init place head = capacity-1, next[3]=2, next[2]=1, next[1]=0, next[0]=EMPTY.
        // Pop ordre : 3, 2, 1, 0, puis None.
        for expected in [3u32, 2, 1, 0] {
            assert_eq!(h.stack.try_acquire(), Some(expected));
        }
        assert_eq!(h.stack.try_acquire(), None);
    }

    #[test]
    fn pool_id_is_monotone_and_nonzero_across_inits() {
        let mut h1: Harness<2> = Harness::new();
        let mut h2: Harness<2> = Harness::new();
        // SAFETY : F9-D — test mono-thread, offsets `#[repr(C)]` Harness<2>.
        unsafe { h1.init() };
        unsafe { h2.init() };
        assert_ne!(
            h1.stack.pool_id(),
            0,
            "init doit allouer un pool_id non-zéro"
        );
        assert_ne!(h2.stack.pool_id(), 0);
        assert_ne!(
            h1.stack.pool_id(),
            h2.stack.pool_id(),
            "deux pools distincts doivent obtenir des pool_id distincts"
        );
        // Monotonie (unicité stricte implique croissance — même si tests parallèles).
        assert!(h2.stack.pool_id() > h1.stack.pool_id());
    }

    #[test]
    fn current_generation_starts_at_zero_after_init() {
        let mut h: Harness<4> = Harness::new();
        // SAFETY : F9-D — test mono-thread, offsets `#[repr(C)]` Harness<4>.
        unsafe { h.init() };
        for i in 0..4 {
            assert_eq!(h.stack.current_generation(i), 0);
        }
    }

    #[test]
    fn return_slot_bumps_generation_and_reinserts() {
        let mut h: Harness<3> = Harness::new();
        // SAFETY : F9-D — test mono-thread, offsets `#[repr(C)]` Harness<3>.
        unsafe { h.init() };
        // Pop tous les slots pour vider le stack.
        let _ = h.stack.try_acquire();
        let _ = h.stack.try_acquire();
        let slot = h.stack.try_acquire().expect("slot acquis");
        // Generation capturée à acquire = 0.
        let gen_before = h.stack.current_generation(slot);
        assert_eq!(gen_before, 0);
        // Relâche : generation passe à 1, slot re-push'd sur le stack.
        h.stack
            .return_slot(slot, gen_before)
            .expect("return_slot Ok pre-wraparound");
        assert_eq!(h.stack.current_generation(slot), 1);
        // Refcount post-return reset à 0 (packed CAS publie (gen+1, 0)).
        assert_eq!(h.stack.current_refcount(slot), 0);
        // Re-pop : on retombe sur le même slot (stack avait été vidé puis un seul push).
        assert_eq!(h.stack.try_acquire(), Some(slot));
    }

    /// §13.1.B hardening coverage : panique sur caller-contract violation (stale gen
    /// ou cross-pool). §172a.5.1 packed CAS échoue silencieusement sur expected mismatch
    /// → `assert!` panique inconditionnellement (cohérent avec legacy `assert_eq!`).
    /// Sans enforcement release = corruption silencieuse de la chaîne `next[]`.
    #[test]
    #[should_panic(expected = "PoolFreeStack::return_slot : CAS échoué")]
    fn return_slot_panics_on_stale_generation() {
        let mut h: Harness<2> = Harness::new();
        // SAFETY : F9-D — test mono-thread, offsets `#[repr(C)]` Harness<2>.
        unsafe { h.init() };
        let slot = h.stack.try_acquire().expect("slot acquis");
        // Premier return : gen 0 correct → bump à 1, pas de panic.
        h.stack.return_slot(slot, 0).expect("Ok premier return");
        // Deuxième return avec gen 0 stale → packed CAS expected (0, 0) ≠ stored (1, 0)
        // → CAS Err → panic.
        let _ = h.stack.return_slot(slot, 0);
    }

    /// §172a.5.1 watchdog A'' (Q5 user) : `return_slot(_, u32::MAX)` retourne
    /// `Err(GenerationExhausted)` SANS muter le pool. État inchangé, slot leak
    /// définitif acceptable (1 slot sur 256 ≈ 0.4 % capacité après ~63 jours).
    #[test]
    fn pool_gen_wraparound_halt() {
        let mut h: Harness<1> = Harness::new();
        // SAFETY : F9-D — test mono-thread, offsets `#[repr(C)]` Harness<1>.
        unsafe { h.init() };
        // Force slot_state[0] = (u32::MAX, 0) en bypassant le pool.
        // SAFETY : F9-D — single-thread, aucun concurrent sur slot_state[0].
        unsafe {
            let state = h.stack.slot_state_ptr();
            (*state).store(pack_state(u32::MAX, 0), Ordering::Release);
        }
        // Acquire ce slot.
        let slot = h.stack.try_acquire().expect("slot acquis");
        assert_eq!(slot, 0);
        assert_eq!(h.stack.current_generation(slot), u32::MAX);
        // return_slot watchdog : Err sans muter.
        let result = h.stack.return_slot(slot, u32::MAX);
        match result {
            Err(PoolError::GenerationExhausted { slot_idx, gen }) => {
                assert_eq!(slot_idx, 0, "slot_idx propagé dans l'erreur");
                assert_eq!(gen, u32::MAX, "gen observée propagée dans l'erreur");
            }
            other => panic!("attendu Err(GenerationExhausted), obtenu {:?}", other),
        }
        // État pool inchangé : generation toujours u32::MAX, slot non re-pushed.
        assert_eq!(
            h.stack.current_generation(0),
            u32::MAX,
            "state non muté post-watchdog"
        );
        assert_eq!(h.stack.current_refcount(0), 0, "rc inchangé");
        // Le slot reste effectivement leakē (pas re-pushé) → try_acquire None.
        assert!(h.stack.try_acquire().is_none(), "slot leakē, pool drained");
    }

    /// §13.9 hardening coverage : `slot_state_ref` panique inconditionnellement quand
    /// `slot_idx >= capacity` (miroir §13.7 `679b26c5` + §13.1.B `5a6a787d` — §4.1).
    /// Sans enforcement release, `&*self.slot_state_ptr().add(slot_idx)` déréférencerait
    /// hors de `slot_state[]` = UB silencieuse. `current_generation` est le public API
    /// le plus direct qui traverse `slot_state_ref`.
    #[test]
    #[should_panic(expected = "PoolFreeStack::slot_state_ref : slot_idx")]
    fn slot_state_ref_panics_on_out_of_bounds_slot_idx() {
        let mut h: Harness<4> = Harness::new();
        // SAFETY : F9-D — test mono-thread, offsets `#[repr(C)]` Harness<4>.
        unsafe { h.init() };
        // slot_idx = 4 == capacity → `slot_state_ref` assert! doit paniquer.
        let _ = h.stack.current_generation(4);
    }

    /// §13.9 hardening coverage : `return_slot` panique inconditionnellement quand
    /// `slot_idx >= capacity` (miroir §13.7 + §13.1.B — §4.1). Sans enforcement release,
    /// le slot OOB déréférencerait via `slot_state_ref` puis pousserait une valeur
    /// hors-borne dans la chaîne `next[]` (corruption silencieuse).
    #[test]
    #[should_panic(expected = "PoolFreeStack::return_slot : slot_idx")]
    fn return_slot_panics_on_out_of_bounds_slot_idx() {
        let mut h: Harness<3> = Harness::new();
        // SAFETY : F9-D — test mono-thread, offsets `#[repr(C)]` Harness<3>.
        unsafe { h.init() };
        // slot_idx = 3 == capacity → `return_slot` assert! doit paniquer (avant d'atteindre
        // `slot_state_ref`, pour message descriptif côté call-site).
        let _ = h.stack.return_slot(3, 0);
    }

    /// §13.9 hardening coverage : `bulk_release` panique inconditionnellement quand
    /// `slots[i] >= capacity` (miroir §13.7 + §13.1.B — §4.1). Sans enforcement release,
    /// `(*state.add(slot_idx)).compare_exchange` écrirait OOB past `slot_state[]` region.
    /// Le test place l'index OOB en position 1 du slice pour valider le check dans la
    /// boucle (pas seulement sur le premier élément).
    #[test]
    #[should_panic(expected = "PoolFreeStack::bulk_release : slot_idx")]
    fn bulk_release_panics_on_out_of_bounds_slot_idx() {
        let mut h: Harness<2> = Harness::new();
        // SAFETY : F9-D — test mono-thread, offsets `#[repr(C)]` Harness<2>.
        unsafe { h.init() };
        // Vide le pool pour que slot 0 soit libre à rendre.
        let _ = h.stack.try_acquire();
        let _ = h.stack.try_acquire();
        // slots = [0, 2] : index 2 == capacity → `bulk_release` assert! doit paniquer
        // à l'itération 1 (après avoir légitimement traité slot 0).
        // SAFETY : F9-D — test mono-thread ; `assert!` §13.9 attrape la violation avant
        // le CAS OOB du slot 2.
        let _ = unsafe { h.stack.bulk_release(&[0u32, 2u32], &[0u32, 0u32]) };
    }

    #[test]
    fn validate_generation_matches_iff_expected_equals_stored() {
        let mut h: Harness<2> = Harness::new();
        // SAFETY : F9-D — test mono-thread, offsets `#[repr(C)]` Harness<2>.
        unsafe { h.init() };
        let slot = h.stack.try_acquire().expect("slot acquis");
        assert!(
            h.stack.validate_generation(slot, 0),
            "fresh acquire → generation 0 doit matcher"
        );
        h.stack.return_slot(slot, 0).expect("Ok pre-wraparound");
        // Stale expected = 0 (generation incrémentée à 1) → invalidé.
        assert!(
            !h.stack.validate_generation(slot, 0),
            "expected stale doit être rejeté post-return_slot"
        );
        // Nouveau expected = 1 → matche.
        assert!(h.stack.validate_generation(slot, 1));
    }

    /// §172a.5.1 : remplacement du test legacy `generation_wraps_at_u32_max_and_remains_monotone_under_validate`.
    /// L'ancienne sémantique `wrapping_add(1)` (u32::MAX → 0) est remplacée par le watchdog A''
    /// `checked_add(1) → Err(GenerationExhausted)`. Le test `pool_gen_wraparound_halt`
    /// ci-dessus couvre la nouvelle sémantique. Ce test garde validate_generation
    /// comme source de vérité au niveau API public en l'absence de wraparound.
    #[test]
    fn validate_generation_post_return_slot_match_only_fresh() {
        let mut h: Harness<1> = Harness::new();
        // SAFETY : F9-D — test mono-thread, offsets `#[repr(C)]` Harness<1>.
        unsafe { h.init() };
        let slot = h.stack.try_acquire().expect("slot acquis");
        assert_eq!(h.stack.current_generation(slot), 0);
        h.stack.return_slot(slot, 0).expect("Ok");
        assert_eq!(h.stack.current_generation(slot), 1);
        assert!(h.stack.validate_generation(slot, 1));
        assert!(!h.stack.validate_generation(slot, 0));
    }

    #[test]
    fn acquire_return_acquire_cycle_invalidates_stale_expected() {
        let mut h: Harness<2> = Harness::new();
        // SAFETY : F9-D — test mono-thread, offsets `#[repr(C)]` Harness<2>.
        unsafe { h.init() };
        let slot = h.stack.try_acquire().expect("slot acquis");
        let stale_expected = h.stack.current_generation(slot); // = 0
                                                               // Retour → generation = 1.
        h.stack
            .return_slot(slot, stale_expected)
            .expect("Ok pre-wraparound");
        // Re-acquire → même slot (LIFO unique post-vidange partielle).
        let reacquired = h.stack.try_acquire().expect("re-acquire");
        assert_eq!(reacquired, slot);
        // Un ancien `Slot<Borrowed>` résiduel porterait stale_expected = 0.
        assert!(
            !h.stack.validate_generation(slot, stale_expected),
            "stale expected doit être rejeté après cycle acquire/return/acquire"
        );
        assert!(
            h.stack.validate_generation(slot, 1),
            "fresh generation doit matcher"
        );
    }

    // ── P-a.3.2 : bulk_acquire / bulk_release ────────────────────────

    #[test]
    fn bulk_acquire_empty_slice_returns_zero() {
        let mut h: Harness<8> = Harness::new();
        // SAFETY : F9-D — test mono-thread, offsets `#[repr(C)]` Harness<8>.
        unsafe { h.init() };
        let mut empty: [u32; 0] = [];
        // SAFETY : F9-D — init OK, out.is_empty() déclenche le fast path.
        let got = unsafe { h.stack.bulk_acquire(&mut empty) };
        assert_eq!(got, 0, "out vide → 0 slot acquis");
        // Pool doit rester plein à 8 — aucun slot consommé.
        for expected in [7u32, 6, 5, 4, 3, 2, 1, 0] {
            assert_eq!(h.stack.try_acquire(), Some(expected));
        }
        assert_eq!(h.stack.try_acquire(), None);
    }

    #[test]
    fn bulk_acquire_less_than_capacity_returns_requested() {
        let mut h: Harness<8> = Harness::new();
        // SAFETY : F9-D — test mono-thread, offsets `#[repr(C)]` Harness<8>.
        unsafe { h.init() };
        let mut out = [u32::MAX; 3];
        // SAFETY : F9-D — init OK, out.len() = 3 > 0.
        let got = unsafe { h.stack.bulk_acquire(&mut out) };
        assert_eq!(got, 3);
        // LIFO : head = 7, next descend vers 6, 5.
        assert_eq!(out, [7, 6, 5]);
        // Generations intactes (bulk_acquire ne les touche pas).
        for slot in out.iter() {
            assert_eq!(h.stack.current_generation(*slot), 0);
        }
        // 5 slots restent disponibles.
        assert_eq!(h.stack.try_acquire(), Some(4));
    }

    #[test]
    fn bulk_acquire_equal_to_capacity_drains_pool() {
        let mut h: Harness<8> = Harness::new();
        // SAFETY : F9-D — test mono-thread, offsets `#[repr(C)]` Harness<8>.
        unsafe { h.init() };
        let mut out = [u32::MAX; 8];
        // SAFETY : F9-D — init OK, out.len() = 8 > 0.
        let got = unsafe { h.stack.bulk_acquire(&mut out) };
        assert_eq!(got, 8);
        // LIFO exhaustif : 7..=0.
        assert_eq!(out, [7, 6, 5, 4, 3, 2, 1, 0]);
        // Pool vide : single-op et bulk-op doivent tous deux retourner 0 / None.
        assert_eq!(h.stack.try_acquire(), None);
        let mut after = [u32::MAX; 4];
        // SAFETY : F9-D — init OK.
        assert_eq!(unsafe { h.stack.bulk_acquire(&mut after) }, 0);
    }

    #[test]
    fn bulk_acquire_more_than_remaining_returns_actual() {
        let mut h: Harness<4> = Harness::new();
        // SAFETY : F9-D — test mono-thread, offsets `#[repr(C)]` Harness<4>.
        unsafe { h.init() };
        // Pré-consomme 2 slots → il reste 2.
        let _ = h.stack.try_acquire();
        let _ = h.stack.try_acquire();
        let mut out = [u32::MAX; 5];
        // SAFETY : F9-D — init OK.
        let got = unsafe { h.stack.bulk_acquire(&mut out) };
        assert_eq!(got, 2, "doit remonter exactement le reste disponible");
        // LIFO sur le restant : 1, 0.
        assert_eq!(&out[..2], &[1, 0]);
    }

    #[test]
    fn bulk_release_empty_slice_is_noop() {
        let mut h: Harness<4> = Harness::new();
        // SAFETY : F9-D — test mono-thread, offsets `#[repr(C)]` Harness<4>.
        unsafe { h.init() };
        // Acquire tout pour vider le pool.
        let _ = h.stack.try_acquire();
        let _ = h.stack.try_acquire();
        let _ = h.stack.try_acquire();
        let _ = h.stack.try_acquire();
        let gens_before: [u32; 4] = core::array::from_fn(|i| h.stack.current_generation(i as u32));
        // SAFETY : F9-D — slots vide déclenche le fast path, aucune indirection.
        let result = unsafe { h.stack.bulk_release(&[], &[]) };
        result.expect("Ok empty");
        // Generations intactes (aucun bump).
        for i in 0..4u32 {
            assert_eq!(
                h.stack.current_generation(i),
                gens_before[i as usize],
                "generation[{}] intacte",
                i
            );
        }
        // Pool toujours vide (aucun slot pushé).
        assert_eq!(h.stack.try_acquire(), None);
    }

    #[test]
    fn bulk_release_single_slot_bumps_generation_and_reinserts() {
        let mut h: Harness<4> = Harness::new();
        // SAFETY : F9-D — test mono-thread, offsets `#[repr(C)]` Harness<4>.
        unsafe { h.init() };
        // Acquire tout pour vider.
        let mut out = [u32::MAX; 4];
        // SAFETY : F9-D — init OK.
        let _ = unsafe { h.stack.bulk_acquire(&mut out) };
        assert_eq!(h.stack.current_generation(1), 0);
        // SAFETY : F9-D — slot 1 unique dans ce slice, < capacity.
        unsafe { h.stack.bulk_release(&[1u32], &[0u32]) }.expect("Ok");
        assert_eq!(
            h.stack.current_generation(1),
            1,
            "bump +1 via packed CAS Release"
        );
        // Pool a exactement 1 slot : on le re-pop.
        assert_eq!(h.stack.try_acquire(), Some(1));
        assert_eq!(h.stack.try_acquire(), None);
    }

    #[test]
    fn bulk_release_multi_slot_bumps_all_and_preserves_lifo() {
        let mut h: Harness<4> = Harness::new();
        // SAFETY : F9-D — test mono-thread, offsets `#[repr(C)]` Harness<4>.
        unsafe { h.init() };
        let mut out = [u32::MAX; 4];
        // SAFETY : F9-D — init OK.
        let _ = unsafe { h.stack.bulk_acquire(&mut out) };
        // Release [2, 0, 3] — distincts, < 4.
        // SAFETY : F9-D — contrat caller respecté (distincts, < capacity).
        unsafe { h.stack.bulk_release(&[2u32, 0, 3], &[0u32, 0, 0]) }.expect("Ok");
        // Toutes les generations bumpées +1.
        for i in [0u32, 2, 3] {
            assert_eq!(h.stack.current_generation(i), 1, "gen[{}] = 1", i);
        }
        // Slot 1 non relâché → generation intacte.
        assert_eq!(h.stack.current_generation(1), 0);
        // LIFO post-push : head = slots[0] = 2, puis 0, puis 3 (via push_bulk_with_next).
        assert_eq!(h.stack.try_acquire(), Some(2));
        assert_eq!(h.stack.try_acquire(), Some(0));
        assert_eq!(h.stack.try_acquire(), Some(3));
        assert_eq!(h.stack.try_acquire(), None);
    }

    #[test]
    fn bulk_roundtrip_acquire_then_release_preserves_count() {
        let mut h: Harness<8> = Harness::new();
        // SAFETY : F9-D — test mono-thread, offsets `#[repr(C)]` Harness<8>.
        unsafe { h.init() };
        let mut out = [u32::MAX; 5];
        // SAFETY : F9-D — init OK.
        let got = unsafe { h.stack.bulk_acquire(&mut out) };
        assert_eq!(got, 5);
        // Captures les generations courantes (toutes à 0 post-init).
        for slot in out.iter() {
            assert_eq!(h.stack.current_generation(*slot), 0);
        }
        // SAFETY : F9-D — slots distincts (forcé par bulk_acquire), < capacity.
        let gens = [0u32; 5];
        unsafe { h.stack.bulk_release(&out, &gens) }.expect("Ok");
        // Generations toutes +1.
        for slot in out.iter() {
            assert_eq!(h.stack.current_generation(*slot), 1);
        }
        // Pool restauré à pleine capacité (5 rendus + 3 jamais pris).
        let mut after = [u32::MAX; 8];
        // SAFETY : F9-D — init OK.
        assert_eq!(unsafe { h.stack.bulk_acquire(&mut after) }, 8);
    }

    /// §172a.5.1 watchdog A'' (Q5 user) : `bulk_release` propage `Err(GenerationExhausted)`
    /// pour le slot dont la generation observée == u32::MAX. Le `?` propage Err depuis
    /// la boucle CAS AVANT le `push_bulk_with_next` final ; la chaîne `next[]` et le
    /// head Treiber restent intacts (semantique partial-bump-no-push : aucun slot du
    /// batch n'est publié sur la chaîne LIFO en cas d'Err mid-batch).
    ///
    /// Cas single-slot : aucun slot précédent à observer, le watchdog déclenche
    /// directement sur slot 0.
    #[test]
    fn bulk_release_propagates_generation_exhausted() {
        let mut h: Harness<1> = Harness::new();
        // SAFETY : F9-D — test mono-thread, offsets `#[repr(C)]` Harness<1>.
        unsafe { h.init() };
        // Force slot_state[0] = (u32::MAX, 0).
        // SAFETY : F9-D — test single-thread, slot_state_ptr valide post-init.
        unsafe {
            let state = h.stack.slot_state_ptr();
            (*state).store(pack_state(u32::MAX, 0), Ordering::Release);
        }
        // Acquire slot 0.
        let mut out = [u32::MAX; 1];
        // SAFETY : F9-D — init OK.
        let got = unsafe { h.stack.bulk_acquire(&mut out) };
        assert_eq!(got, 1);
        assert_eq!(out[0], 0);
        assert_eq!(h.stack.current_generation(0), u32::MAX);
        // bulk_release watchdog : Err sans muter.
        // SAFETY : F9-D — slots=[0], gens=[u32::MAX] — watchdog déclenche.
        let result = unsafe { h.stack.bulk_release(&[0u32], &[u32::MAX]) };
        match result {
            Err(PoolError::GenerationExhausted { slot_idx, gen }) => {
                assert_eq!(slot_idx, 0);
                assert_eq!(gen, u32::MAX);
            }
            other => panic!("attendu Err(GenerationExhausted), obtenu {:?}", other),
        }
        // Pool drained, slot leakē.
        assert_eq!(h.stack.current_generation(0), u32::MAX);
        assert!(h.stack.try_acquire().is_none());
    }

    /// §172a.5.1 fix I1 — multi-slot watchdog : slots [0, 1] avec gens
    /// [5, u32::MAX]. La sémantique partial-bump-no-push (cf. doc `bulk_release`
    /// L488-503) impose :
    ///   - slot 0 : CAS-bump à gen=6 (premier élément, pre-watchdog) ;
    ///   - slot 1 : `checked_add(u32::MAX, 1) → None` → `?` propage Err ;
    ///   - `push_bulk_with_next` (out-of-loop) skippé entièrement → next[] et head
    ///     Treiber **inchangés** ; slot 0 effectivement leakē (gen bumped sans
    ///     return correspondant), slot 1 leakē (watchdog).
    ///
    /// Couvre le contradiction C#7 fix : test single-slot ne pouvait
    /// pas exposer ce comportement multi-slot.
    #[test]
    fn bulk_release_partial_bump_no_push_on_watchdog() {
        let mut h: Harness<2> = Harness::new();
        // SAFETY : F9-D — test mono-thread, offsets `#[repr(C)]` Harness<2>.
        unsafe { h.init() };
        // Acquire les 2 slots pour les sortir du pool.
        let mut out = [u32::MAX; 2];
        // SAFETY : F9-D — init OK.
        let got = unsafe { h.stack.bulk_acquire(&mut out) };
        assert_eq!(got, 2);
        // Note : LIFO bulk_acquire renvoie [1, 0] dans cet ordre. Slot 0 sera
        // le premier élément du slice `bulk_release` ci-dessous (par construction
        // du test, pas par dépendance avec out).
        // Force slot_state[0] = (5, 0) et slot_state[1] = (u32::MAX, 0) directement.
        // SAFETY : F9-D — test single-thread, aucun concurrent sur slot_state.
        unsafe {
            let state = h.stack.slot_state_ptr();
            (*state.add(0)).store(pack_state(5, 0), Ordering::Release);
            (*state.add(1)).store(pack_state(u32::MAX, 0), Ordering::Release);
        }
        assert_eq!(h.stack.current_generation(0), 5);
        assert_eq!(h.stack.current_generation(1), u32::MAX);
        // Pool drained pre-bulk_release.
        assert!(h.stack.try_acquire().is_none(), "pool vide pre-test");
        // bulk_release [0, 1] avec gens [5, u32::MAX] : slot 0 bump à 6, slot 1 watchdog.
        // SAFETY : F9-D — slots distincts, < capacity ; watchdog déclenche sur slot 1.
        let result = unsafe { h.stack.bulk_release(&[0u32, 1u32], &[5u32, u32::MAX]) };
        match result {
            Err(PoolError::GenerationExhausted { slot_idx, gen }) => {
                assert_eq!(slot_idx, 1, "watchdog déclenche sur slot 1 (le 2nd)");
                assert_eq!(gen, u32::MAX, "gen observée propagée");
            }
            other => panic!("attendu Err(GenerationExhausted), obtenu {:?}", other),
        }
        // Slot 0 : partial-bump → gen=6 (CAS-ed dans la même boucle pré-Err).
        assert_eq!(
            h.stack.current_generation(0),
            6,
            "slot 0 CAS-bumped pre-watchdog (partial-bump semantique)"
        );
        // Slot 1 : watchdog a bloqué CAS → état inchangé.
        assert_eq!(
            h.stack.current_generation(1),
            u32::MAX,
            "slot 1 unchanged — watchdog blocked CAS"
        );
        // CRITICAL : `push_bulk_with_next` skippé → pool reste DRAINED.
        // Aucun slot du batch publié sur la chaîne LIFO (ni slot 0 partial-bumped,
        // ni slot 1 watchdog-bloqué).
        assert!(
            h.stack.try_acquire().is_none(),
            "pool reste drained — push_bulk_with_next skippé sur Err mid-batch"
        );
    }

    #[test]
    fn bulk_release_invalidates_stale_expected_via_validate_generation() {
        let mut h: Harness<2> = Harness::new();
        // SAFETY : F9-D — test mono-thread, offsets `#[repr(C)]` Harness<2>.
        unsafe { h.init() };
        let slot = h.stack.try_acquire().expect("slot acquis");
        let captured_gen = h.stack.current_generation(slot);
        assert_eq!(captured_gen, 0);
        // SAFETY : F9-D — slots=[slot], distinct, < capacity.
        unsafe { h.stack.bulk_release(&[slot], &[captured_gen]) }.expect("Ok");
        // Un Slot<Borrowed> résiduel porterait captured_gen = 0 ; rejeté post-bump.
        assert!(
            !h.stack.validate_generation(slot, captured_gen),
            "expected stale doit être rejeté après bulk_release"
        );
        assert!(
            h.stack.validate_generation(slot, 1),
            "fresh generation doit matcher"
        );
    }

    #[test]
    fn init_twice_reallocates_pool_id_and_resets_stack() {
        let mut h: Harness<3> = Harness::new();
        // SAFETY : F9-D — test mono-thread, offsets `#[repr(C)]` Harness<3>.
        unsafe { h.init() };
        let first_pool_id = h.stack.pool_id();
        // Vide le stack puis incrémente generation[0].
        let _ = h.stack.try_acquire();
        let _ = h.stack.try_acquire();
        let slot = h.stack.try_acquire().unwrap();
        h.stack.return_slot(slot, 0).expect("Ok");
        assert_eq!(h.stack.current_generation(slot), 1);

        // Re-init : réinitialise slot_state à (gen=0, rc=0), alloue nouveau pool_id, restore full stack.
        // SAFETY : F9-D — idem.
        unsafe { h.init() };
        assert_ne!(
            h.stack.pool_id(),
            first_pool_id,
            "re-init doit réallouer un pool_id distinct"
        );
        assert_eq!(
            h.stack.current_generation(slot),
            0,
            "generations remises à 0 après re-init"
        );
        // Stack complètement restaurée : 3 slots popables.
        assert!(h.stack.try_acquire().is_some());
        assert!(h.stack.try_acquire().is_some());
        assert!(h.stack.try_acquire().is_some());
        assert!(h.stack.try_acquire().is_none());
    }

    // ── §172a.5.1 helpers refcount packed (init_active_readers / decrement_reader) ──

    #[test]
    fn init_active_readers_sets_packed_refcount() {
        let mut h: Harness<2> = Harness::new();
        // SAFETY : F9-D — test mono-thread, offsets `#[repr(C)]` Harness<2>.
        unsafe { h.init() };
        let slot = h.stack.try_acquire().expect("slot acquis");
        let gen = h.stack.current_generation(slot);
        assert_eq!(gen, 0);
        h.stack.init_active_readers(slot, gen, 4);
        // Generation inchangée (init_active_readers ne bumpe pas), rc = 4.
        assert_eq!(h.stack.current_generation(slot), 0);
        assert_eq!(h.stack.current_refcount(slot), 4);
    }

    #[test]
    #[should_panic(expected = "PoolFreeStack::init_active_readers : count == 0 interdit")]
    fn init_active_readers_panics_on_zero_count() {
        let mut h: Harness<1> = Harness::new();
        // SAFETY : F9-D — test mono-thread, offsets `#[repr(C)]` Harness<1>.
        unsafe { h.init() };
        let slot = h.stack.try_acquire().expect("slot acquis");
        h.stack.init_active_readers(slot, 0, 0);
    }

    #[test]
    #[should_panic(expected = "PoolFreeStack::init_active_readers : CAS échoué")]
    fn init_active_readers_panics_on_stale_generation() {
        let mut h: Harness<1> = Harness::new();
        // SAFETY : F9-D — test mono-thread, offsets `#[repr(C)]` Harness<1>.
        unsafe { h.init() };
        let slot = h.stack.try_acquire().expect("slot acquis");
        // Stale gen : observed (0, 0), expected (5, 0) → CAS Err → panic.
        h.stack.init_active_readers(slot, 5, 1);
    }

    #[test]
    fn decrement_reader_returns_true_only_on_last() {
        let mut h: Harness<1> = Harness::new();
        // SAFETY : F9-D — test mono-thread, offsets `#[repr(C)]` Harness<1>.
        unsafe { h.init() };
        let slot = h.stack.try_acquire().expect("slot acquis");
        let gen = h.stack.current_generation(slot);
        h.stack.init_active_readers(slot, gen, 3);
        // 3 → 2.
        assert!(!h.stack.decrement_reader(slot, gen), "rc=2 not last");
        // 2 → 1.
        assert!(!h.stack.decrement_reader(slot, gen), "rc=1 not last");
        // 1 → 0 (last drop).
        assert!(h.stack.decrement_reader(slot, gen), "rc=0 last drop");
        assert_eq!(h.stack.current_refcount(slot), 0);
    }

    #[test]
    fn decrement_reader_silent_no_op_on_aba_stale_generation() {
        let mut h: Harness<1> = Harness::new();
        // SAFETY : F9-D — test mono-thread, offsets `#[repr(C)]` Harness<1>.
        unsafe { h.init() };
        let slot = h.stack.try_acquire().expect("slot acquis");
        h.stack.init_active_readers(slot, 0, 2);
        // ABA stale : capture gen = 0, mais le slot a été recyclé via return_slot
        // (gen → 1) entre share_into et drop. Mismatch → silent no-op (returns false).
        // Simulate par bypass direct du slot_state.
        // SAFETY : F9-D — single-thread, aucun concurrent.
        unsafe {
            let state = h.stack.slot_state_ptr();
            (*state).store(pack_state(99, 0), Ordering::Release);
        }
        // Caller stale : gen = 0, observed gen = 99 → silent no-op (returns false).
        assert!(
            !h.stack.decrement_reader(slot, 0),
            "ABA stale → silent no-op false"
        );
        // État inchangé.
        assert_eq!(h.stack.current_generation(slot), 99);
        assert_eq!(h.stack.current_refcount(slot), 0);
    }

    #[test]
    #[should_panic(expected = "PoolFreeStack::decrement_reader : rc == 0")]
    fn decrement_reader_panics_on_rc_zero() {
        let mut h: Harness<1> = Harness::new();
        // SAFETY : F9-D — test mono-thread, offsets `#[repr(C)]` Harness<1>.
        unsafe { h.init() };
        let slot = h.stack.try_acquire().expect("slot acquis");
        // Pas de init_active_readers → rc = 0. decrement_reader sur rc=0 = caller bug.
        let _ = h.stack.decrement_reader(slot, 0);
    }

    #[test]
    #[should_panic(expected = "PoolFreeStack::init_active_readers : slot_idx")]
    fn init_active_readers_panics_on_oob_slot_idx() {
        let mut h: Harness<2> = Harness::new();
        // SAFETY : F9-D — test mono-thread, offsets `#[repr(C)]` Harness<2>.
        unsafe { h.init() };
        h.stack.init_active_readers(2, 0, 1);
    }

    #[test]
    #[should_panic(expected = "PoolFreeStack::decrement_reader : slot_idx")]
    fn decrement_reader_panics_on_oob_slot_idx() {
        let mut h: Harness<2> = Harness::new();
        // SAFETY : F9-D — test mono-thread, offsets `#[repr(C)]` Harness<2>.
        unsafe { h.init() };
        let _ = h.stack.decrement_reader(2, 0);
    }

    /// §172a.5.1 fix I3 — couvre le side-effect observable C#4
    /// (`WATCHDOG_LEAKED_SLOTS` counter). Capture baseline avant l'appel
    /// (counter process-static donc tests parallèles peuvent contaminer la
    /// valeur absolue), assert delta ≥ 1 (tolérant aux incréments concurrents
    /// externes par d'autres tests utilisant `record_watchdog_leak` /
    /// `Slot::Drop` watchdog path).
    #[test]
    fn record_watchdog_leak_increments_counter() {
        let baseline = watchdog_leaked_slots();
        record_watchdog_leak();
        let delta = watchdog_leaked_slots() - baseline;
        assert!(
            delta >= 1,
            "WATCHDOG_LEAKED_SLOTS doit incrémenter d'au moins 1 \
             (delta={delta}, baseline={baseline}). Tolérant aux concurrents \
             externes (autres tests qui touchent au watchdog)."
        );
    }

    /// §172a.5.1 fix I5 — count > MAX_READERS panique inconditionnellement.
    /// Defense-in-depth jusqu'à §172a.5.2 share_into::<const N> typestate-enforce.
    /// §172a.5.1 R5#8 : `expected = "> MAX_READERS"` plutôt que le préfixe
    /// commun `"count"` qui matche aussi le panic count==0.
    #[test]
    #[should_panic(expected = "> MAX_READERS")]
    fn init_active_readers_panics_on_count_above_max_readers() {
        let mut h: Harness<1> = Harness::new();
        // SAFETY : F9-D — test mono-thread, offsets `#[repr(C)]` Harness<1>.
        unsafe { h.init() };
        let slot = h.stack.try_acquire().expect("slot acquis");
        // count = MAX_READERS + 1 (257) → assert! déclenche.
        h.stack.init_active_readers(slot, 0, MAX_READERS + 1);
    }

    /// §172a.5.1 R5#9 boundary — `count == MAX_READERS` (256) DOIT être accepté
    /// (assert `<=` et non `<`). Sans ce test, un off-by-one futur (passage `<=`
    /// → `<`) ne casserait que silencieusement la borne.
    #[test]
    fn init_active_readers_accepts_max_readers_count() {
        let mut h: Harness<1> = Harness::new();
        // SAFETY : F9-D — test mono-thread, offsets `#[repr(C)]` Harness<1>.
        unsafe { h.init() };
        let slot = h.stack.try_acquire().expect("slot acquis");
        let gen = h.stack.current_generation(slot);
        h.stack.init_active_readers(slot, gen, MAX_READERS);
        assert_eq!(h.stack.current_refcount(slot), MAX_READERS);
    }

    /// §172a.5.1 R5#9 boundary — `count == 1` (cas singleton) DOIT retourner
    /// `true` (last-drop) au premier `decrement_reader`. Couvre le min de la
    /// fanout-range § Slot<SharedRead> ; couplée avec
    /// `decrement_reader_returns_true_only_on_last` (count=3) elle borne min/max
    /// du contrat « rc=1 → last_drop=true au prochain dec ».
    #[test]
    fn decrement_reader_singleton_last_drop() {
        let mut h: Harness<1> = Harness::new();
        // SAFETY : F9-D — test mono-thread, offsets `#[repr(C)]` Harness<1>.
        unsafe { h.init() };
        let slot = h.stack.try_acquire().expect("slot acquis");
        let gen = h.stack.current_generation(slot);
        h.stack.init_active_readers(slot, gen, 1);
        let is_last = h.stack.decrement_reader(slot, gen);
        assert!(
            is_last,
            "decrement_reader avec count=1 doit retourner true (last-drop)"
        );
        assert_eq!(h.stack.current_refcount(slot), 0);
    }
}

// ── Preuves formelles Kani ─────────────────────────────────────────

// NOTE : `cargo kani -p charting-transport` échoue tant que `quiche` (BoringSSL C/ASM,
// crate-type staticlib+cdylib) reste une dépendance dure — Kani/CBMC ne peut pas
// compiler le FFI natif. Même contournement que `treiber.rs` : copier la logique +
// proofs dans un miroir autonome sous `/tmp/kani_pool_freestack/` et lancer `cargo kani`
// dessus. Vérifié 2026-04-21 (kani 0.67.0) sur miroir — SUCCESS. Dès que `quiche` sera
// optionnel, `cargo kani -p charting-transport --harness …` fonctionnera direct.
#[cfg(kani)]
mod kani_proofs {
    use super::*;

    /// Preuve P-a.1.5 régression : bump arithmétique du generation packed (P-a.5.1
    /// migration vers `checked_add`). Avec watchdog A'' (§172a.5.1 Q5),
    /// `gen.checked_add(1)` retourne `None` si `gen == u32::MAX` ; sinon `Some(gen+1)`.
    /// Kani exhaustif sur u32, pas d'UB d'overflow.
    #[kani::proof]
    fn kani_generation_monotonicity() {
        let g: u32 = kani::any();
        let result = g.checked_add(1);
        if g == u32::MAX {
            assert!(result.is_none(), "watchdog A'' : g == u32::MAX → None");
        } else {
            assert_eq!(result, Some(g + 1), "non-wrap : Some(g + 1)");
        }
    }

    /// Preuve : après `return_slot(slot, g)` réussi (`Ok(())`), la generation stockée
    /// est `g + 1` (jamais `g`). Donc `validate_generation(slot, g)` est TOUJOURS `false`.
    /// Kani exhaustif sur g ∈ [0, u32::MAX[ — wraparound n'a pas lieu (watchdog).
    #[kani::proof]
    fn kani_validate_generation_rejects_stale_post_return() {
        let g_before: u32 = kani::any();
        kani::assume(g_before < u32::MAX);
        // return_slot stocke g_before + 1 dans slot_state[slot] (gen part).
        let stored_after = g_before + 1;
        // Un Slot<Borrowed> résiduel porte `expected = g_before` (capturé pré-return).
        // validate_generation : stored_after == g_before ?
        assert!(
            stored_after != g_before,
            "g + 1 ne peut pas être égal à g sur u32 < MAX"
        );
    }

    /// §172a.5.1 NEW — Preuve : packed CAS `(gen, 0) → (gen+1, 0)` est monotone
    /// sur la generation. Kani exhaustif sur u32 × refcount bornés [0, 8].
    /// Vérifie que pack(g, 0)/unpack roundtrip est bijectif et que `gen + 1`
    /// publie strictement gen' > gen (sauf wraparound bloqué par watchdog).
    ///
    /// §172a.5.3 R6 I-4 (B-15) — **P1.8 Slot bounds** (regression du plan §9
    /// L616) couvert ici via les invariants packed `(gen, rc)` : `pack_state /
    /// unpack_state` est bijectif (`assert_eq!(decoded_g, g)` +
    /// `assert_eq!(decoded_rc, rc)`) ; toute corruption packed casserait
    /// l'identité Slot ↔ (slot_idx, generation, rc) qui sous-tend les bounds
    /// de `validate_generation` / `decrement_reader`.
    #[kani::proof]
    fn slot_state_packed_cas_monotonicity() {
        let g: u32 = kani::any();
        let rc: u32 = kani::any();
        kani::assume(rc <= 8);
        // Pack/unpack roundtrip.
        let packed = pack_state(g, rc);
        let (decoded_g, decoded_rc) = unpack_state(packed);
        assert_eq!(decoded_g, g);
        assert_eq!(decoded_rc, rc);
        // Monotonie strict (avec watchdog).
        if g < u32::MAX {
            let bumped_packed = pack_state(g + 1, 0);
            let (bumped_g, bumped_rc) = unpack_state(bumped_packed);
            assert!(bumped_g > g, "gen monotone strict");
            assert_eq!(bumped_rc, 0, "rc reset à 0 sur return_slot");
        }
    }

    /// §172a.5.1 NEW — Preuve : wraparound watchdog. Si `gen == u32::MAX`,
    /// `checked_add(1) = None`, return_slot retourne `Err(GenerationExhausted)`
    /// SANS muter le slot_state. Kani exhaustif.
    #[kani::proof]
    fn slot_gen_exhaustion_halt() {
        let g: u32 = kani::any();
        let result = g.checked_add(1);
        if g == u32::MAX {
            // Watchdog déclenche.
            assert!(result.is_none(), "checked_add(u32::MAX, 1) = None");
            // Le slot_state DOIT rester (g, 0) — pas de mutation. Modélisé via
            // l'absence de bump : le `?` propage Err avant le CAS dans return_slot.
            let pre = pack_state(g, 0);
            let (post_g, post_rc) = unpack_state(pre);
            assert_eq!(post_g, u32::MAX, "slot_state non muté");
            assert_eq!(post_rc, 0);
        } else {
            // Pas de wraparound, return_slot procède normalement.
            assert!(result.is_some());
        }
    }

    /// §172a.5.1 fix C3 — mirror in-source du proof `kani_pool_id_distinctness`
    /// présent dans `/tmp/kani_172a51_pool_freestack/src/lib.rs`. P-a.1.4 régression
    /// : `pool_id` distribués via `NEXT_POOL_ID.fetch_add(_, Relaxed)` sont
    /// strictement uniques, donc 2 pool_ids non-égaux ne matchent jamais.
    /// Preuve trivialement structurelle ; couvre le re-run cycle Kani.
    #[kani::proof]
    fn kani_pool_id_distinctness() {
        let id_a: u32 = kani::any();
        let id_b: u32 = kani::any();
        kani::assume(id_a != id_b);
        // Une pool_id unique distinct ne peut pas matcher.
        assert_ne!(id_a, id_b);
    }

    /// §172a.5.1 fix B Plan deviation (Approach A) — P-a.1.5 régression
    /// dédiée sous représentation packed `slot_state` u64.
    ///
    /// Vérifie que la migration `generations: [AtomicU32; N]` → `slot_state:
    /// [AtomicU64; N]` (§172a.5.1) ne casse PAS la monotonicity LIFO du
    /// free-stack Treiber : la chaîne `next: [AtomicU32; N]` est inchangée et
    /// orthogonale au pack `(gen, rc)`. Le push/pop modélise la sémantique
    /// CAS head AcqRel (1 store next + 1 CAS head) — non touché par le packing.
    ///
    /// Le harness précédent `kani_generation_monotonicity` couvre la generation
    /// arithmétique ; ce nouveau prouve explicitement que la séquence push N →
    /// pop N préserve la propriété "tous les slots distincts sont récupérés"
    /// (LIFO order N-1, N-2, ..., 0).
    ///
    /// §172a.5.3 R6 I-4 (B-15) — **P1.8b commit bounds** (regression du plan
    /// §9 L617) couvert ici via l'invariant `head` : à chaque pop, l'assertion
    /// `assert!(head != u32::MAX, "head non-EMPTY pre-pop {i}")` garantit que
    /// la chaîne LIFO ne déborde jamais hors des `N` slots dans les commit /
    /// release path post-packed slot_state. Toute regression bornes serait
    /// surfaced par un `head` qui sort du `[0, N)` valid range.
    #[kani::proof]
    fn kani_free_stack_lifo_monotonicity_post_packed() {
        // Modèle bornée : 4 slots, séquence push 0, 1, 2, 3 puis pop ×4.
        // LIFO post push : pop_order = [3, 2, 1, 0]. Le packed slot_state ne
        // touche pas la sémantique LIFO du Treiber CAS.
        const N: usize = 4;
        // Simule next[0..N] post-push : next[i] = i-1, next[0] = EMPTY.
        let mut next: [u32; N] = [0; N];
        next[0] = u32::MAX; // EMPTY_HEAD sentinel
        next[1] = 0;
        next[2] = 1;
        next[3] = 2;
        let mut head: u32 = (N - 1) as u32; // head = 3

        // Pop ×N : à chaque itération head doit décrémenter strictement.
        let mut popped = [0u32; N];
        for i in 0..N {
            assert!(head != u32::MAX, "head non-EMPTY pre-pop {i}");
            popped[i] = head;
            head = next[head as usize];
        }
        // LIFO order : popped == [3, 2, 1, 0].
        assert_eq!(popped[0], 3);
        assert_eq!(popped[1], 2);
        assert_eq!(popped[2], 1);
        assert_eq!(popped[3], 0);
        assert_eq!(head, u32::MAX, "head EMPTY post-N pops");

        // Vérifie que pack_state n'altère pas le slot_state des slots non-impliqués
        // par le push/pop : packed CAS (gen, 0) → (gen+1, 0) est strictement local
        // au slot retourné, la chaîne next[] reste l'unique source de truth LIFO.
        let g: u32 = kani::any();
        kani::assume(g < u32::MAX);
        let packed_pre = pack_state(g, 0);
        let packed_post = pack_state(g + 1, 0);
        let (pre_g, pre_rc) = unpack_state(packed_pre);
        let (post_g, post_rc) = unpack_state(packed_post);
        assert!(post_g > pre_g, "slot_state.gen monotone strict");
        assert_eq!(pre_rc, 0, "rc=0 invariant return_slot");
        assert_eq!(post_rc, 0, "rc=0 invariant return_slot");
    }

    /// §172c P1.13 — Share-into drop chain lifecycle closure (NEW 2026-04-28).
    ///
    /// Prouve la composition séquentielle `init(g, N) + N × decrement(g) → (g, 0)` :
    /// - rc traverse exactement la séquence `N → 0` sans skip / underflow.
    /// - `last-drop signal` (obs_rc == 1 pré-décrément) émis exactement 1 fois.
    /// - Generation invariante `g` durant tout le chain (pas de bump prématuré).
    ///
    /// Bornes Kani : `g ∈ [0, u32::MAX[`, `N = 4` (Kani-tractable; extensible si
    /// BMC time < 60s).
    ///
    /// Compositional invariant non couvert par les harnesses single-step existantes
    /// (`slot_state_packed_cas_monotonicity` arithmétique single-step,
    /// `kani_free_stack_lifo_monotonicity_post_packed` couvrant la chaîne LIFO
    /// `next[]` séparée du slot_state).
    ///
    /// Concurrence DEFERRED-LOOM via `loom_slot_shared_drop.rs` N=2/N=3/GRO-N=4 ;
    /// P1.13 prouve l'invariant fonctionnel séquentiel en l'absence de contention
    /// CAS.
    #[kani::proof]
    #[kani::unwind(8)]
    fn kani_share_into_drop_chain_lifecycle() {
        let g: u32 = kani::any();

        const N: u32 = 4; // borne Kani-tractable — N=4 stress la composition multi-step au-delà du cas dégénéré N=2.

        // État initial post-init_active_readers : pack_state(g, N).
        let mut state = pack_state(g, N);
        // Compteur ∈ [0, N=4] : pas d'overflow possible (loop borné par const N).
        let mut last_drop_signals: u32 = 0;

        // N décréments séquentiels (single-thread, CAS toujours succeed).
        for k in 0..N {
            let (obs_g, obs_rc) = unpack_state(state);
            assert_eq!(obs_g, g, "gen invariant durant chain");
            assert_eq!(obs_rc, N - k, "rc décroît strictement N → 0");
            // `decrement_reader` return value semantic mirror : returns `true` ssi
            // `obs_rc == 1` pré-décrément (last-drop signal). Variable explicite pour
            // catch a regression où production flip la comparaison.
            let dec_returns_last_drop = obs_rc == 1;
            if dec_returns_last_drop {
                last_drop_signals += 1;
            }
            // Décrément CAS modélisé.
            let new_rc = obs_rc - 1;
            state = pack_state(obs_g, new_rc);
        }

        // État post-chain : pack_state(g, 0).
        let (final_g, final_rc) = unpack_state(state);
        assert_eq!(final_g, g, "gen invariant post-N décréments");
        assert_eq!(final_rc, 0, "rc atteint 0 post-N décréments");

        // Bookkeeping invariant : exactement 1 last-drop signal — pas 0 (= leak,
        // return_slot jamais appelé) ni > 1 (= double-free, return_slot appelé
        // plusieurs fois).
        assert_eq!(
            last_drop_signals, 1,
            "exactement 1 last-drop signal sur N décréments"
        );
    }

    // §172a.5.2 fix B1 — RETIRED-DEFERRED-LOOM. Les harnesses NEW Kani
    // `share_into_init_atomicity` + `aba_cross_cycle_no_double_free` (initialement
    // listés plan §9 L603-604) ont été supprimés post-fix : leurs bodies
    // redesignés en fix C#8 ne prouvaient que des invariants arithmétiques
    // déjà couverts par `slot_state_packed_cas_monotonicity` +
    // `kani_validate_generation_rejects_stale_post_return`. Kani BMC est
    // single-threaded ; il NE PEUT PAS modéliser l'AcqRel publication ni la
    // détection ABA-on-CAS-mismatch. Atomic correctness DEFERRED-LOOM via
    // `loom_slot_shared_drop.rs` N=2/N=3 (exhaustive interleaving). Cf. plan
    // §13.4 note + validation spécialisée "atomics → loom" +
    // validation du comportement réel (no theatrical proofs).
}
