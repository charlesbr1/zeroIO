//! Pool region : `PacketPoolRegion` (layout composite) + `SlotsRegion` (array slot hugepage-aligné) (P-a.3.3).
//!
//! Assemble le free-stack de P-a.2.1 avec les arrays `slot_state[]` (packed u64
//! `(gen << 32) | rc` §172a.5.1), `next[]` et la zone slots concrète. Layout strict
//! `#[repr(C)]` — offsets déterministes via ordre de déclaration +
//! `#[repr(C, align(2097152))]` sur `SlotsRegion` pour forcer l'alignement hugepage
//! 2 MiB sans `generic_const_exprs` (MSRV 1.79 stable).
//!
//! ## Layout (§172a.5.1)
//!
//! ```text
//! offset 0              : free_stack (128 B)
//! offset 128            : slot_state  [AtomicU64; SLOTS]       (8·S B, packed gen<<32|rc)
//! offset 128 + 8S       : next        [AtomicU32; SLOTS]       (4·S B)
//! offset 128 + 12S      : slots_region (align 2 MiB → padding compiler-inserted)
//! ```
//!
//! L'alignement hugepage de `SlotsRegion` est obtenu via wrapper `#[repr(C, align(2097152))]`.
//! Le compiler insère le padding nécessaire entre `next` et `slots_region` pour satisfaire
//! l'alignement requis — aucune expression `pad_to_2mb(size_of::<...>())` nécessaire.
//!
//! ## Modèle d'aliasing : Tree Borrows
//!
//! `slot_ptr(i)` calcule `self.slots_region.slots.as_ptr() as *mut u8 + i * SS`,
//! traversant la frontière de sous-champ → allocation englobante. Stacked Borrows
//! rejette ce pattern ; Tree Borrows (modèle successeur) accepte car il suit la
//! provenance comme un arbre. Même modèle canonique qu'`PoolFreeStack` P-a.2.1.
//! Harness miri obligatoirement exécuté avec `MIRIFLAGS="-Zmiri-tree-borrows"`.
//!
//! ## Scope P-a.3.3 / P-a.3.4
//!
//! - `PacketPoolRegion<const SLOTS, const SLOT_SIZE>` struct + layout compile-asserts (P-a.3.3).
//! - `SlotsRegion<const SLOTS, const SLOT_SIZE>` wrapper hugepage-aligned (P-a.3.3).
//! - `zeroed() -> MaybeUninit<Self>` (const, P-a.3.3).
//! - `slot_ptr(&self, idx) -> NonNull<u8>` (pub(crate) unsafe, `#[inline(always)]`, P-a.3.3).
//! - `init(&mut self)` (pub(crate) unsafe, P-a.3.3).
//! - `with_brand<R, F>(&self, f)` HRTB brand entrypoint (P-a.3.4).
//! - `as_static_pool(&'static self) -> PacketBufPool<'static, 'static, …>` unsafe (P-a.3.4).
//!
//! ## Scope déféré
//!
//! - Criterion bench + loom 2P+1C bulk → P-a.5.2.
//! - Migration call sites `FixedFreeList` / `PacketBufSlot` → P-a.7.1/7.2.
//! - `MockBackend` + miri UAF → P-a.5.1.
//! - Kani : SKIP — composition de P-a.1.3 (pack/unpack) + P-a.2.1 (generation
//!   monotonicity) ; offset arithmetic trivial (soustraction stricte
//!   `gens_addr - self_base` pour SLOTS raisonnables, garde `< u32::MAX` en debug).

use core::cell::UnsafeCell;
use core::mem::MaybeUninit;
use core::ptr::NonNull;
use core::sync::atomic::{AtomicU32, AtomicU64};
use std::sync::Arc;

use super::pool::{PacketBufPoolConfig, TieredPayloadPool};
use super::pool_facade::PacketBufPool;
use super::pool_freestack::PoolFreeStack;
use crate::io::config::Toggle;

/// §172.8.9 Phase 2b — Optional tier-view metadata carried by a
/// [`PoolRegionHandle`].
///
/// When a [`PoolRegionHandle`] is constructed via
/// [`PoolRegionHandle::allocate_with_tier`] (vs the legacy
/// [`PoolRegionHandle::allocate`] / [`allocate_with`]), the handle
/// carries a [`TierView`] that points at one tier of a
/// [`TieredPayloadPool`]. The [`PacketBufPool`] facade exposes the
/// tier-view via [`PacketBufPool::tier_view`] and the tier-aware
/// [`PacketBufPool::slot_data_ptr`] resolver — both consumed by the
/// §172.8.9 Phase 3 wire-in that calls
/// [`opcode::SendMsgZc::buf_index`](::io_uring::opcode::SendMsgZc::buf_index)
/// for kernel-side `IORING_RECVSEND_FIXED_BUF` dispatch.
///
/// # Architecture choice
///
/// `TierView` lives in [`PoolRegionHandle`] (the wrapper) — NOT inside
/// [`PacketPoolRegion`] — because the latter has a compile-time size
/// invariant (`PacketPoolRegion canonical = 18 MiB exact`, asserted at
/// the bottom of this module). Adding any field to
/// [`PacketPoolRegion`] breaks the assertion ; the [`PoolRegionHandle`]
/// wrapper is the natural location for opt-in tier metadata.
///
/// [`PacketBufPool::tier_view`]: PacketBufPool::tier_view
/// [`PacketBufPool::slot_data_ptr`]: PacketBufPool::slot_data_ptr
/// [`PoolRegionHandle::allocate`]: PoolRegionHandle::allocate
/// [`allocate_with`]: PoolRegionHandle::allocate_with
/// [`PoolRegionHandle::allocate_with_tier`]: PoolRegionHandle::allocate_with_tier
#[doc(hidden)]
pub struct TierView {
    /// Cached pointer to the first byte of tier slot 0 data, pre-resolved
    /// via [`PayloadPool::slot_data_ptr_unchecked(0)`] at construction
    /// (§172.8.9 Phase 2a). Hot path [`PacketBufPool::slot_data_ptr`]
    /// becomes branchless `data_base + slot_idx * SS`.
    ///
    /// §172.8.9 Phase 5 R1 fix (F2-H1) : fields ordered per project guidelines
    /// §0.3 "decreasing size" — `NonNull<u8>` (8 B, align 8) →
    /// `Arc<...>` (8 B, align 8) → `u32` (4 B, align 4) → `u8` (1 B,
    /// align 1). Eliminates the prior 3 B padding between `tier_id`
    /// and `tier_prefix`.
    ///
    /// [`PayloadPool::slot_data_ptr_unchecked(0)`]: crate::base::pool::PayloadPool::slot_data_ptr_unchecked
    pub(crate) data_base: NonNull<u8>,
    /// RAII : keeps the [`TieredPayloadPool`] alive so `data_base` stays
    /// valid for the [`PoolRegionHandle`]'s lifetime. Cloned from the
    /// caller's `Arc` at [`PoolRegionHandle::allocate_with_tier`] time.
    ///
    /// §172.12.3.3 : ALSO read on the hot path — `submit_slot` resolves the
    /// runtime `buf_index` base via `keepalive.tier(tier_id).base_buf_index`
    /// (the same `Arc<TieredPayloadPool>` the `PoolAdaptiveController` resizes,
    /// so the load observes its writes). No longer RAII-only, so the prior
    /// `#[allow(dead_code)]` is dropped. Removing the field would still risk
    /// use-after-free (it keeps the tier backing — `data_base` AND the
    /// `base_buf_index` atomic — alive).
    pub(crate) keepalive: Arc<TieredPayloadPool>,
    /// BOOT-SNAPSHOT of `tier_prefix_sum[tier_id]` (cumulative initial slot
    /// count of tiers `[0..tier_id)`), cached at
    /// [`PoolRegionHandle::allocate_with_tier`] time.
    ///
    /// §172.12.3.3 : the production hot path (`submit_slot`) no longer reads
    /// this — it reads the RUNTIME `tier(tier_id).base_buf_index` (Acquire) so
    /// a non-last-tier grow/shrink that shifts offsets stays correct (the
    /// immutable boot snapshot would go stale). `tier_prefix` is retained as
    /// the boot snapshot : it equals `base_buf_index` at boot and is asserted
    /// by the `allocate_with_tier_*` unit tests (the boot-prefix invariant).
    /// Hence `#[allow(dead_code)]` — read by tests only post-migration.
    #[allow(dead_code)]
    pub(crate) tier_prefix: u32,
    /// Tier index inside [`TieredPayloadPool`] (0 = first tier).
    ///
    /// §172.12.3.3 : now read on the production hot path — `submit_slot`
    /// resolves the runtime `buf_index` base via
    /// `keepalive.tier(tier_id).base_buf_index`. (Pre-migration the hot path
    /// read the cached `tier_prefix` and `tier_id` was diagnostic-only with
    /// `#[allow(dead_code)]` ; that attribute is dropped now the field is
    /// production-live.)
    pub(crate) tier_id: u8,
}

// SAFETY : F9-D — `TierView` is shareable across threads when
// `TieredPayloadPool: Send + Sync` (compile-asserted at
// `pool.rs::TieredPayloadPool` const block). The raw `NonNull<u8>`
// points into the tier's contiguous `storage` backing which is itself
// `Send + Sync` (`unsafe impl Sync for PayloadSlot` at `pool.rs:355`).
// The cached pointer is set once at construction (Single-writer F9-C)
// and never mutated ; concurrent shared reads of all fields are
// race-free by construction.
unsafe impl Send for TierView {}
// SAFETY : sister-shape with `Send` above. No interior mutability ; all
// fields are immutable after construction.
unsafe impl Sync for TierView {}

// §172.8.9 Phase 5 R2 fix (F-AF5-L1) : lock the canonical 24 B size at
// compile-time. The fields are ordered per project guidelines §0.3 (NonNull<u8>
// 8 B → Arc<...> 8 B → u32 4 B → u8 1 B) which `#[repr(Rust)]` packs
// into 24 B with 3 B trailing padding to satisfy 8-byte alignment.
// Sister-shape with the existing IoStats / IoStatsCell compile-time
// size asserts. Any future field addition / reorder must update this
// gate explicitly — captures the per-handle TierView memory cost
// (1 per tier-backed `PoolRegionHandle`, 1 per `PacketBufPool` shared
// via &'p ref).
const _: () = assert!(std::mem::size_of::<TierView>() == 24);

/// Pool region composite : `free_stack` + `slot_state[]` (packed) + `next[]` + `slots_region` aligné 2 MiB.
///
/// Layout strict `#[repr(C)]`. Consommé par la façade `PacketBufPool` (P-a.3.4).
/// Tous les fields sont `pub(crate)` pour que la façade y accède sans getter ;
/// l'exposition externe est strictement via la façade.
// NOTE: visibilité élargie pour benches (mirror-free depuis §13.5 D-fix) —
// signal `#[doc(hidden)]` = non API stable, consommation façade + benches only.
#[doc(hidden)]
#[repr(C)]
pub struct PacketPoolRegion<const SLOTS: usize, const SLOT_SIZE: usize> {
    /// Free-stack + métadonnées (128 B, 2 cache-lines).
    pub free_stack: PoolFreeStack,
    /// Slot state packed `(gen: u32 << 32) | refcount: u32` par slot — cross-validé
    /// contre `Slot<Borrowed>` via la generation et `Slot<SharedRead>` via le refcount
    /// (§172a.5.1 packed u64 + §172a.5.2 forward).
    pub slot_state: [AtomicU64; SLOTS],
    /// Chaîne LIFO externalisée consommée par `TreiberStack::push_with_next` / `pop_with_next`.
    pub next: [AtomicU32; SLOTS],
    /// Array slots hugepage-aligné (2 MiB).
    pub slots_region: SlotsRegion<SLOTS, SLOT_SIZE>,
}

/// Wrapper hugepage-aligné pour l'array `[[UnsafeCell<MaybeUninit<u8>>; SLOT_SIZE]; SLOTS]`.
///
/// `#[repr(C, align(2097152))]` force l'alignement 2 MiB. Le compiler insère le padding
/// nécessaire dans `PacketPoolRegion` entre `next` et `slots_region` pour satisfaire
/// cet alignement. MSRV 1.79 stable — pas de `generic_const_exprs`.
///
/// `UnsafeCell` : interior mutability nécessaire pour que la façade (P-a.3.4) écrive
/// le payload via `&self` + raw pointer sans violer les règles d'aliasing Rust.
/// `MaybeUninit<u8>` : slots peuvent contenir des octets non-initialisés (payload
/// partiel, kernel-filled buffer, etc.).
// NOTE: visibilité élargie pour benches (mirror-free depuis §13.5 D-fix).
#[doc(hidden)]
#[repr(C, align(2097152))]
pub struct SlotsRegion<const SLOTS: usize, const SLOT_SIZE: usize> {
    /// Array contigu de slots. Accès par offset via `slot_ptr(idx)`.
    pub slots: [[UnsafeCell<MaybeUninit<u8>>; SLOT_SIZE]; SLOTS],
}

/// SAFETY : `UnsafeCell<MaybeUninit<u8>>` bloque le `Sync` auto-dérivé, mais
/// l'interior mutability est ici partagée de façon sûre cross-thread sous le
/// protocole suivant :
///
/// 1. Le typestate `Slot<'p, 'b, S>` (P-a.2.2/2.4) matérialise l'ownership
///    exclusif d'un slot à travers toutes ses transitions (Reserved → Committed
///    → InFlight → Completed → Borrowed). À chaque instant, un slot donné a
///    EXACTEMENT un propriétaire thread ; les écritures via `slot_ptr` passent
///    toujours par une réf `&mut` dans le typestate.
/// 2. `PoolFreeStack::acquire` + `return_slot` (P-a.2.1) sérialisent acquire/release
///    via CAS Treiber + generation Release → impossible que deux threads
///    obtiennent le même `slot_idx` simultanément.
/// 3. La façade `PacketBufPool` (P-a.3.4) incarnera ces invariants via HRTB
///    `'brand` + `pool_id` runtime check défense-en-profondeur.
///
/// F9-C — `UnsafeCell` single-writer par invariant caller-enforced.
///
/// Précédents codebase : `pool.rs` ligne 182 / 802 / 1094 / 1768 / 2138 (5 sites
/// `unsafe impl Sync` sur slots UnsafeCell<Box<[u8]>> pour la même raison).
unsafe impl<const S: usize, const SS: usize> Sync for SlotsRegion<S, SS> {}

impl<const S: usize, const SS: usize> PacketPoolRegion<S, SS> {
    /// Région zéroée non-initialisée ; `init()` requis avant tout `acquire`.
    ///
    /// `const fn` + `MaybeUninit::zeroed()` : construction sans coût runtime.
    /// Typiquement consommé par `ShardBacking::allocate` (P-a.1.4) qui produit
    /// une région zéroée puis délègue à `init()` post-backing.
    // NOTE: visibilité élargie pour benches (mirror-free depuis §13.5 D-fix).
    #[doc(hidden)]
    #[must_use = "PacketPoolRegion::zeroed() retourne une région non-initialisée ; init() est requis avant tout acquire"]
    pub const fn zeroed() -> MaybeUninit<Self> {
        MaybeUninit::zeroed()
    }

    /// Accès direct au slot `slot_idx` — zéro indirection.
    ///
    /// # Safety
    /// F9-D — NonNull non-owning + arithmétique pointeur. Caller garantit
    /// `slot_idx < S` (vérifié en debug via `debug_assert!`). Le pointeur vit
    /// tant que `&self` vit.
    // NOTE: visibilité élargie pour benches (mirror-free depuis §13.5 D-fix).
    #[doc(hidden)]
    #[inline(always)]
    pub unsafe fn slot_ptr(&self, slot_idx: u32) -> NonNull<u8> {
        debug_assert!((slot_idx as usize) < S, "slot_idx hors capacité SLOTS");
        // SAFETY : F9-D — `slots_region.slots` est
        // `[[UnsafeCell<MaybeUninit<u8>>; SS]; S]` contigu et aligné 2 MiB ;
        // `slot_idx < S` ⇒ offset `slot_idx * SS` en bounds.
        let base = self.slots_region.slots.as_ptr() as *const u8 as *mut u8;
        unsafe { NonNull::new_unchecked(base.add((slot_idx as usize) * SS)) }
    }

    /// Init post-backing : calcule les offsets `slot_state` / `next` depuis `self` et délègue
    /// à `PoolFreeStack::init` (§172a.5.1 packed u64 layout).
    ///
    /// # Safety
    /// F9-D — délégation ptr-arithmetic + `unsafe fn PoolFreeStack::init`.
    /// Caller garantit :
    /// (i) `self` doit être alloué et zéroé (typiquement via `ShardBacking::allocate`
    /// P-a.1.4, ou `std::alloc::alloc_zeroed(Layout::new::<Self>())` + `Box::from_raw`
    /// en test — MSRV 1.79 stable, évite `Box::new_zeroed` stabilisé seulement en 1.82).
    /// (ii) `&mut self` exclusif durant l'appel — propagé à `PoolFreeStack::init`
    /// qui requiert l'exclusivité pour `reset_head_init_only`.
    /// (iii) Après `init`, le caller DOIT publier `self` via une synchronisation
    /// Release (typiquement `Arc::new` ou un store Release sur un handle partagé)
    /// avant toute observation multi-thread — `PoolFreeStack::init` utilise
    /// `Relaxed` pour les stores d'init en s'appuyant sur cette publication.
    ///
    /// Parité P-a.2.1 : `PoolFreeStack::init` est `unsafe fn` pour les mêmes
    /// invariants ; cette méthode les propage en les composant avec l'invariant
    /// de layout `#[repr(C)]` (offsets déterministes).
    // NOTE: visibilité élargie pour benches (mirror-free depuis §13.5 D-fix).
    #[doc(hidden)]
    pub unsafe fn init(&mut self) {
        // Offsets calculés depuis les adresses réelles des fields (repr(C) ordre stable).
        let self_base = self as *const Self as *const u8 as usize;
        let state_addr = self.slot_state.as_ptr() as *const u8 as usize;
        let next_addr = self.next.as_ptr() as *const u8 as usize;
        let state_offset_usize = state_addr - self_base;
        let next_offset_usize = next_addr - self_base;
        // Garde en debug : pour `SLOTS * SLOT_SIZE < 4 GiB` (budget typique pool transport),
        // les offsets tiennent en u32 ; un pool > 4 GiB exigerait d'élargir les offsets côté
        // PoolFreeStack. Cast release saturant = corruption silencieuse, d'où debug-assert.
        debug_assert!(
            state_offset_usize < u32::MAX as usize && next_offset_usize < u32::MAX as usize,
            "offsets > u32::MAX — agrandir PoolFreeStack offset type ou réduire SLOTS/SLOT_SIZE"
        );
        let state_offset = state_offset_usize as u32;
        let next_offset = next_offset_usize as u32;
        // SAFETY : F9-D — délégation unsafe fn ptr-arithmetic.
        // `state_offset` pointe vers `[AtomicU64; S]` (packed gen<<32 | rc), `next_offset`
        // vers `[AtomicU32; S]` dans `self` (repr(C) ordre stable). `&mut self` propage
        // l'exclusivité requise par `PoolFreeStack::init` (iii publication post-init).
        unsafe {
            self.free_stack.init(S as u32, state_offset, next_offset);
        }
    }

    /// Brand HRTB entrypoint — chaque `with_brand` produit un `'brand` invariant frais (P-a.3.4).
    ///
    /// Deux appels distincts à `with_brand` sur le même (ou différents) `PacketPoolRegion`
    /// produisent deux brands *incompatibles* : tout `Slot` ou `PacketBufPool` borrowé
    /// d'un brand ne peut pas s'échapper ni être mixé avec un autre — compile-error via
    /// HRTB. Cf. `tests/trybuild/brand_mismatch.rs` pour la preuve trybuild.
    ///
    /// ## Cross-thread
    ///
    /// Le brand ne peut pas échapper au closure `FnOnce` → tokio non-scoped
    /// nécessite `as_static_pool` (runtime `pool_id` check uniquement). Voir
    /// Design note plan §172a.2 L1296-1385 pour la discussion hybride complète.
    ///
    /// ## Absence d'anchor const
    ///
    /// `with_brand` est paramétrique sur `R, F: for<'brand> FnOnce(...) -> R` — le pattern
    /// anchor `const _: fn() -> ...` requiert une closure unique de même arité exacte, pas
    /// exprimable sur une API générique. La méthode est consommée par les tests unitaires
    /// de `pool_facade` et par la façade elle-même à chaque site d'instanciation — vie
    /// garantie sans `#[allow(dead_code)]`.
    #[inline]
    pub fn with_brand<R, F>(&self, f: F) -> R
    where
        F: for<'brand> FnOnce(&PacketBufPool<'_, 'brand, S, SS>) -> R,
    {
        let pool = PacketBufPool::from_region(self);
        f(&pool)
    }

    /// Entrypoint `'static` pour les runtimes non-scoped (tokio, rayon pool) — unsafe (P-a.3.4).
    ///
    /// HRTB `with_brand` produit un `'brand` fresh captif du `FnOnce` ; impossible à sortir
    /// d'un `tokio::spawn(async move { ... })` qui exige `Future: 'static`. Cet entrypoint
    /// dégrade le brand à `'static` (donc non-invariant cross-pool) et repose sur le
    /// `pool_id` runtime check pour la défense-en-profondeur (plan 172a.1.7b L1349-1385).
    ///
    /// # Safety
    /// F9-D — Caller garantit :
    /// - (i) `self` vit aussi longtemps que tout `Slot` / `PacketBufPool` dérivé — typiquement
    ///   `&'static` via `Box::leak` ou `OnceCell::get_or_init`. L'`&'static self` dans la
    ///   signature enforce ceci côté type-system.
    /// - (ii) **Single-pool invariant runtime** : le caller ne mélange PAS les slots entre
    ///   plusieurs `as_static_pool` instances (sans quoi le `pool_id` runtime check serait
    ///   la seule protection — OK en debug via `from_*_checked`, silent corruption possible
    ///   en release si un backend bypass complètement les constructeurs validés).
    ///
    /// Pattern typique :
    /// ```ignore
    /// static REGION: OnceLock<PacketPoolRegion<N, SS>> = OnceLock::new();
    /// let region = REGION.get_or_init(|| { let mut r = PacketPoolRegion::zeroed(); unsafe { (&mut r as *mut _).init() }; r });
    /// // SAFETY : single-pool, REGION vit pendant toute la durée du process.
    /// let pool = unsafe { region.as_static_pool() };
    /// ```
    #[inline]
    pub unsafe fn as_static_pool(&'static self) -> PacketBufPool<'static, 'static, S, SS> {
        // Pas d'invariant vérifiable à l'appel — la sûreté est portée par le caller
        // (voir Safety). Le constructeur interne `from_region` est `pub(crate)` donc
        // cette méthode est la seule voie pour instancier un `PacketBufPool<'static, 'static, …>`.
        PacketBufPool::from_region(self)
    }

    /// §172.11.1d.2b — Sibling-region escape hatch : promote `&self` to
    /// `PacketBufPool<'static, 'static, S, SS>` WITHOUT requiring `&'static`.
    ///
    /// Distinct from [`as_static_pool`](Self::as_static_pool) which requires the
    /// callee to literally hold `&'static self` (typically via `Box::leak` or
    /// `OnceLock::get_or_init`). This variant TRUSTS the caller to enforce the
    /// outlives relationship via STRUCTURAL drop discipline rather than via the
    /// type system. Concretely : the canonical caller is
    /// [`UringUdp::bind_preinited`](crate::io::linux_uring::udp::UringUdp::bind_preinited)
    /// which embeds the resulting `'static`-branded pool into a sibling field of
    /// [`PreinitedShard`](crate::shard::preinit::PreinitedShard), where the
    /// `udp` field is DECLARED BEFORE the `region` field — Rust's drop order
    /// (declaration order, Rust Reference §Destructors) guarantees `udp` (which
    /// holds the pool reference) drops before `region` (the backing memory). The
    /// `'static` lifetime is therefore a structural lie that the F9-D drop-order
    /// discipline makes sound.
    ///
    /// # Hot-path cost (claimed pre-bench)
    ///
    /// N/A — boot-time only. Single per-shard call from `bind_preinited` Stage 3.
    ///
    /// # Cold-path cost
    ///
    /// Zero-cost : a `mem::transmute` of two ZST `PhantomData` lifetimes around
    /// a single pointer. Compiles to no machine code post-inlining (LLVM elides
    /// the transmute as a no-op layout cast).
    ///
    /// # Threading model
    ///
    /// Constructible on any thread that owns `&self`. The resulting pool inherits
    /// `Send + Sync` from `PacketBufPool<'static, 'static, S, SS>` composition.
    /// The `'static` brand erases compile-time cross-pool defense ; runtime
    /// cross-pool defense via `pool_id` check inside the pool methods remains
    /// active (sister-shape with `as_static_pool`).
    ///
    /// # Forward-flags
    ///
    /// - `F-§172.11.1d-pool-region-sibling-discipline` (target sub-saga 3) —
    ///   when `preinit_shards` body lands and constructs N `PreinitedShard`,
    ///   each shard's region/udp pair must respect the sibling drop order.
    ///   Compile-time enforcement via field-order const-asserts on
    ///   `PreinitedShard` is a follow-up.
    ///
    /// # Generalist transport applicability
    ///
    /// Dual-mode (project guidelines §1.1) — any transport consumer (HTTP proxy, message
    /// broker, trading daemon, CDN edge) embedding a region into an owned
    /// container with a stable sibling field can call `as_pool_unchecked` to
    /// obtain a `'static`-branded pool without leaking the region. The pattern
    /// is generic transport infrastructure, not server-specific.
    ///
    /// # Scope deviations
    ///
    /// None — single sibling-region escape hatch with one unsafe block.
    /// Complementary to `as_static_pool` (literal `&'static`) and `with_brand`
    /// (HRTB scoped) ; together they form the 3-tier brand vocabulary.
    ///
    /// # Safety
    ///
    /// F9-D — Caller MUST guarantee :
    /// - (i) `self` outlives the returned pool. Typically enforced by embedding
    ///   `self` (or a `Pin<Box<...>>` wrapper such as
    ///   [`PoolRegionHandle`](PoolRegionHandle)) in a struct DECLARED AFTER the
    ///   field that holds the returned pool. See `PreinitedShard` docs for the
    ///   canonical pattern (`udp: Pin<Box<UringUdp<S, SS>>>` declared BEFORE
    ///   `region: Pin<Box<PoolRegionHandle<S, SS>>>`).
    /// - (ii) **Single-pool invariant runtime** — same as `as_static_pool`. The
    ///   caller MUST NOT mix slots between two distinct `as_pool_unchecked`
    ///   instances, otherwise the runtime `pool_id` check is the only defense
    ///   (silent corruption possible in release if a backend bypasses the
    ///   `from_*_checked` validators).
    ///
    /// Pattern typique :
    /// ```ignore
    /// let region = Box::pin(PoolRegionHandle::<S, SS>::allocate());
    /// // SAFETY : udp field declared BEFORE region — Rust drop order garantit
    /// // udp dropped first, region's pool reference released before region's
    /// // backing memory is freed.
    /// let pool = unsafe { region.as_inner_ref().as_pool_unchecked() };
    /// let udp = bind_preinited_with_pool(pool); // udp owns the 'static pool
    /// PreinitedShard { udp, region } // declaration order = drop order
    /// ```
    #[inline]
    pub unsafe fn as_pool_unchecked(&self) -> PacketBufPool<'static, 'static, S, SS> {
        // SAFETY : F9-D — délégation pure transmute des PhantomData<InvariantLifetime<'_>>
        // (ZST) vers PhantomData<InvariantLifetime<'static>> (ZST). Le pointeur
        // backing reste identique ; seuls les marqueurs de lifetime à compile-time
        // changent. La sûreté repose intégralement sur la sibling-region drop-order
        // discipline du caller (cf. # Safety section).
        unsafe {
            std::mem::transmute::<
                PacketBufPool<'_, '_, S, SS>,
                PacketBufPool<'static, 'static, S, SS>,
            >(PacketBufPool::from_region(self))
        }
    }
}

// Invariants layout compile-time §4.3 — load-bearing pour le backing mmap hugepage (P-a.1.4).
// Toute dérive (refactor champs, re-ordering, changement de padding) détectée au build.
const _: () = assert!(
    core::mem::align_of::<SlotsRegion<1, 1>>() == 2 * 1024 * 1024,
    "SlotsRegion doit être aligné sur 2 MiB (hugepage)"
);
const _: () = assert!(
    core::mem::align_of::<PacketPoolRegion<1, 1>>() == 2 * 1024 * 1024,
    "PacketPoolRegion hérite l'alignement 2 MiB via SlotsRegion"
);

// §172a.5.1 §4 L161-170 — Compile-time offset assertions sur le layout packed u64.
// Garantissent que `slot_state` immédiatement après `free_stack` (128 B) et `next[]`
// immédiatement après `slot_state` (8·S B). Toute dérive (re-ordering, padding) détectée
// au build. SLOTS=256, SLOT_SIZE=2048 = config canonique production (§5/172a.5).
const _: () = assert!(
    core::mem::offset_of!(PacketPoolRegion::<256, 2048>, slot_state)
        == core::mem::offset_of!(PacketPoolRegion::<256, 2048>, free_stack)
            + core::mem::size_of::<PoolFreeStack>(),
    "slot_state doit suivre free_stack contigu (offset = 128)"
);
const _: () = assert!(
    core::mem::offset_of!(PacketPoolRegion::<256, 2048>, next)
        == core::mem::offset_of!(PacketPoolRegion::<256, 2048>, slot_state)
            + core::mem::size_of::<[AtomicU64; 256]>(),
    "next[] doit suivre slot_state[] contigu (offset = 128 + 8·S)"
);
// Sanity check sur AtomicU64 (load-bearing pour le packed gen<<32|rc).
const _: () = assert!(
    core::mem::size_of::<AtomicU64>() == 8,
    "AtomicU64 doit mesurer 8 B pour le packed slot_state u64"
);

// Ancrage des items pub(crate) jusqu'à leur consommation par la façade P-a.3.4.
// Cast en fn pointer force la monomorphisation et maintient les items `live` sans
// `#[allow(dead_code)]` — pattern identique à `treiber.rs` / `pool_freestack.rs`.
const _: fn() -> MaybeUninit<PacketPoolRegion<1, 1>> = PacketPoolRegion::<1, 1>::zeroed;
const _: unsafe fn(&PacketPoolRegion<1, 1>, u32) -> NonNull<u8> =
    PacketPoolRegion::<1, 1>::slot_ptr;
const _: unsafe fn(&mut PacketPoolRegion<1, 1>) = PacketPoolRegion::<1, 1>::init;
const _: unsafe fn(&'static PacketPoolRegion<1, 1>) -> PacketBufPool<'static, 'static, 1, 1> =
    PacketPoolRegion::<1, 1>::as_static_pool;
// §172.11.1d.2b — anchor pour `as_pool_unchecked` (sibling-region escape hatch).
// Force la monomorphisation sans `#[allow(dead_code)]` ; sister-shape avec l'anchor
// `as_static_pool` ci-dessus. Toute dérive de signature détectée au build.
const _: unsafe fn(&PacketPoolRegion<1, 1>) -> PacketBufPool<'static, 'static, 1, 1> =
    PacketPoolRegion::<1, 1>::as_pool_unchecked;

// `with_brand` est HRTB-paramétrique (`F: for<'brand> FnOnce(…) -> R`). Anchor
// via une fonction concrète qui retourne `u32` via un closure HRTB — force la
// monomorphisation sans contourner l'HRTB. Toute dérive de signature est ainsi
// détectée au build. Cf. slot.rs `FromCheckedFn` même pattern.
fn anchor_with_brand(r: &PacketPoolRegion<1, 1>) -> u32 {
    r.with_brand(|pool| pool.capacity())
}
const _: fn(&PacketPoolRegion<1, 1>) -> u32 = anchor_with_brand;

// Confirme que Sync est effectivement impl — compile-asserte la disponibilité.
// Si un refactor futur casse l'auto-dérivation (ex. ajout d'un field !Sync) ou
// l'`unsafe impl Sync` ci-dessus, le build échoue ici immédiatement.
const _: fn() = || {
    fn assert_sync<T: Sync>() {}
    assert_sync::<SlotsRegion<1, 1>>();
    assert_sync::<PacketPoolRegion<1, 1>>(); // auto-dérivé via SlotsRegion: Sync
};

// ── §172a.5.4 — PoolRegionHandle owned newtype + with_brand forwarder ─────

/// Handle owné `pub` cross-crate sur un `PacketPoolRegion<S, SS>` initialisé.
///
/// **Invariant** : `region` pointe vers une `PacketPoolRegion<S, SS>` allouée via
/// `Box` (heap, alignement 2 MiB hérité), zéroée puis `init()`-ed avant retour
/// de `allocate()`. Le caller cross-crate ne peut **jamais** observer un état
/// pré-init — la seule voie de construction est `allocate()` qui combine
/// alloc + zero + init dans un appel unique.
///
/// ## Pourquoi un newtype ?
///
/// La façade `PacketBufPool<'p, 'b, S, SS>` reste `pub(crate)` à
/// `charting-transport` (plan §2.3 DR-3 E.2) : l'invariant brand ghost-cell
/// ne peut pas survivre à un constructeur public. Pour permettre aux crates
/// downstream (`charting-server`) de bootstrapper un pool branded sans
/// promouvoir la façade, ce newtype expose un entrypoint `with_brand`
/// **forwarder** vers `PacketPoolRegion::with_brand` — la closure HRTB scope
/// le brand `'b` et empêche son évasion par construction.
///
/// ## NUMA first-touch
///
/// `allocate()` doit être appelé sur le thread qui consommera le pool ;
/// l'allocation initiale + `init()` + premiers `acquire()` poseront les pages
/// sur le nœud NUMA local via la politique first-touch Linux (project guidelines §1.5).
///
/// ## Lifetime
///
/// Le `Box` interne est owned ; la région survit aussi longtemps que le handle.
/// `with_brand(|pool| ...)` borrow `&self` → la closure ne peut pas étendre
/// `'p` ni `'b` au-delà du scope (HRTB invariant `for<'brand> FnOnce(...)`).
///
/// ## Layout cost
///
/// `size_of::<PacketPoolRegion<8192, 2048>>` = **18 MiB exact** (18 874 368 B).
/// Breakdown : 16 MiB slots payload (8192 × 2048 B), 64 KiB `slot_state`
/// (`[AtomicU64; 8192]`), 32 KiB `next` (`[AtomicU32; 8192]`), 128 B `free_stack`,
/// puis ~1.9 MiB de padding pour l'alignement hugepage 2 MiB de `slots_region`.
/// Allocation unique au boot par shard ; coût cohabitation avec le legacy
/// `PacketBufPool` jusqu'à 5.6a/b. Const-asserté ci-dessous (recherche `18 * 1024 * 1024`).
#[must_use = "PoolRegionHandle owne ~18 MiB (canonique 8192×2048 + headers + padding) ; ignorer le résultat de allocate() leak la région"]
pub struct PoolRegionHandle<const S: usize, const SS: usize> {
    /// Région allouée + initialisée. §172.5 — Deux backends :
    /// - `Boxed(Box<PacketPoolRegion<S,SS>>)` : path historique, alloc via
    ///   global allocator (miMalloc). Huge pages via env var
    ///   `MIMALLOC_LARGE_OS_PAGES=1` ou `CHARTING_MIMALLOC_HUGE_PAGES=1`.
    /// - `MmapBacked { ptr, mapped_len }` (Linux only) : alloc directe via
    ///   `alloc_pool_backing` (`mmap(MAP_HUGETLB | MAP_HUGE_*MB)`) pour
    ///   forcer huge pages deterministe par-pool. Drop appelle `munmap`.
    ///
    /// Heap pour respecter l'alignement 2 MiB (impossible sur la stack ;
    /// canonique 18 MiB = stack overflow garanti meme avec `RUST_MIN_STACK=32M`
    /// typique). Le mmap path heritage l'alignement de `MAP_HUGETLB`.
    // NOTE: heap alloc — bootstrap one-shot, pas hot path.
    region: RegionBacking<S, SS>,
    /// §172.8.9 Phase 2b — Optional tier-view metadata. [`Some`] when
    /// the handle was constructed via
    /// [`allocate_with_tier`](Self::allocate_with_tier) (registered iovec
    /// region backing) ; [`None`] for legacy [`allocate`](Self::allocate)
    /// / [`allocate_with`](Self::allocate_with) (own slots_region).
    ///
    /// Consumed by [`with_brand`](Self::with_brand) which threads
    /// `tier_view.as_ref()` into the produced [`PacketBufPool`]
    /// constructor. The `PacketBufPool` facade then exposes the tier
    /// metadata via [`tier_view`](PacketBufPool::tier_view) and the
    /// tier-aware [`slot_data_ptr`](PacketBufPool::slot_data_ptr) resolver.
    tier_view: Option<TierView>,
}

/// Backend storage interne pour `PoolRegionHandle`.
enum RegionBacking<const S: usize, const SS: usize> {
    /// Path historique : alloc_zeroed via global allocator. Drop via
    /// Box::drop (deferred to global dealloc).
    Boxed(Box<PacketPoolRegion<S, SS>>),
    /// §172.5 — Path `mmap(MAP_HUGETLB)` direct, bypass global allocator.
    /// `mapped_len` = taille rounded-up multiple huge_page_size (peut etre
    /// plus grande que `size_of::<PacketPoolRegion>()` si rounding requis).
    /// Drop via `libc::munmap` paire avec `libc::mmap`.
    #[cfg(target_os = "linux")]
    Mmap {
        /// Pointeur vers le mapping (aligne huge_page_size par construction).
        ptr: core::ptr::NonNull<PacketPoolRegion<S, SS>>,
        /// Taille mmap rounded up multiple huge_page_size.
        mapped_len: usize,
    },
}

#[cfg(target_os = "linux")]
impl<const S: usize, const SS: usize> Drop for RegionBacking<S, SS> {
    fn drop(&mut self) {
        if let RegionBacking::Mmap { ptr, mapped_len } = self {
            // Drop in_place avant munmap : libere les ressources internes
            // (atomic, free stack — POD, drop = no-op mais formellement
            // requis pour la generalite future).
            // SAFETY : F9-E — Mmap variant unique-owns ptr+mapped_len.
            // drop_in_place sur PacketPoolRegion : POD-ish, no-op cost
            // sauf futur refactor qui ajouterait des fields heap (alors
            // ce drop_in_place les couvre).
            unsafe {
                core::ptr::drop_in_place(ptr.as_ptr());
                libc::munmap(ptr.as_ptr() as *mut libc::c_void, *mapped_len);
            }
        }
        // Boxed variant : Box::drop appele automatiquement par RAII.
    }
}

// SAFETY : F9-E — RegionBacking owns the mapping exclusively. `RegionBacking`
// est Send via la sum-type (Box<T> Send via T: Send ; NonNull<T> + usize Send
// trivialement). Sync : meme argument que PacketPoolRegion (auto-derive via
// SlotsRegion: Sync L116 + atomics). `unsafe impl` necessaire car NonNull
// est `!Send` par defaut.
#[cfg(target_os = "linux")]
unsafe impl<const S: usize, const SS: usize> Send for RegionBacking<S, SS> {}
#[cfg(target_os = "linux")]
unsafe impl<const S: usize, const SS: usize> Sync for RegionBacking<S, SS> {}

impl<const S: usize, const SS: usize> PoolRegionHandle<S, SS> {
    /// Alloue + zéroe + init une `PacketPoolRegion<S, SS>` sur le heap.
    ///
    /// Combine les trois étapes en un appel atomique ; le caller ne peut pas
    /// observer un état partiellement initialisé. Doit être appelé sur le thread
    /// qui consommera le pool (NUMA first-touch).
    ///
    /// Allocation pattern (`alloc_zeroed` + `handle_alloc_error` + `Box::from_raw`)
    /// parité `test_support::boxed_region` (§13.5/§13.7 R-log), avec `init()`
    /// consolidé en plus — `boxed_region` produit un `Box<…>` zéroé non-init,
    /// `allocate` retourne un handle prêt à `with_brand`. Pas de `Result<>` :
    /// voir Failure ci-dessous.
    ///
    /// ## Failure
    ///
    /// `handle_alloc_error(layout)` — abort process si l'allocation OOM.
    /// Le shard ne peut pas démarrer sans son pool ; la panique structurée
    /// (abort) est la seule réponse cohérente.
    #[must_use = "allocate retourne un PoolRegionHandle owné ; le perdre leak ~18 MiB (canonique 8192×2048 + headers + padding)"]
    pub fn allocate() -> Self {
        // §172.5 — Path historique : alloc_zeroed via global allocator
        // (miMalloc). Huge pages via env var (CHARTING_MIMALLOC_HUGE_PAGES=1
        // ou MIMALLOC_LARGE_OS_PAGES=1). Pour forcer huge pages
        // deterministe par-pool, utiliser `allocate_with(&PacketBufPoolConfig)`
        // (R1-I-9 signature).
        Self::allocate_boxed()
    }

    /// §172.5 — `allocate` avec controle explicite de la matrice
    /// `huge_pages × mlock_pool` issue de `PacketBufPoolConfig`.
    /// `huge_pages = Force` ou `Auto + dispo kernel` → `mmap(MAP_HUGETLB)`
    /// direct (bypass global allocator) ; sinon path Boxed historique.
    /// `mlock_pool` applique post-alloc selon la matrice plan §172.5
    /// "mlock selectif : pools, stack, FixedSlab" matrix table.
    ///
    /// §172.5 R1-I-9 fix — Signature consume `&PacketBufPoolConfig` directement
    /// (vs `(huge_pages: Toggle, mlock_pool: Toggle)` historique). La config
    /// matrix est definie une seule fois dans `PacketBufPoolConfig::validate`
    /// puis re-checked au call ; aligne sur `PayloadPool::new` precedent
    /// (`pool.rs:420+`). Evite le drift entre signature et matrix runtime.
    ///
    /// ## Failure
    ///
    /// Saga 33 — Retourne `io::Error::other` (au lieu de `panic!` historique)
    /// quand :
    /// - `config.validate()` echoue (matrice `mlock_pool=Force +
    ///   huge_pages=Force` rejected) ;
    /// - `huge_pages = Force` mais kernel sans support (mmap fail) ;
    /// - `mlock_pool = Force` + `huge_pages = Auto` chanced HugePage
    ///   (apply_mlock invariant) ;
    /// - `mlock_pool = Force` + lock_memory echoue (apply_mlock invariant).
    ///
    /// Pour `huge_pages = Auto`, fallback silencieux Boxed.
    ///
    /// ## NUMA first-touch
    ///
    /// Idem `allocate()` — appeler sur le thread qui consommera le pool.
    #[cfg(target_os = "linux")]
    #[must_use = "allocate_with retourne un Result<PoolRegionHandle> ; le perdre leak ~18 MiB ou ignore une erreur de validation matrix"]
    pub fn allocate_with(config: &PacketBufPoolConfig) -> std::io::Result<Self> {
        // §172.5 R1-I-9 — single source of truth pour la matrice : delegue
        // a `PacketBufPoolConfig::validate`. Echec = config bug operateur,
        // surface explicit. Saga 33 : retour Err (sister-shape avec
        // PayloadPool::new conserve panic ; pool_region passe au pattern
        // Result pour cascade clean dans shard init).
        config.validate().map_err(|e| {
            std::io::Error::other(format!(
                "PoolRegionHandle::allocate_with: PacketBufPoolConfig::validate \
                 failed (mlock_pool×huge_pages matrix): {e}"
            ))
        })?;
        let huge_pages = config.huge_pages;
        let mlock_pool = config.mlock_pool;
        // §172.10.1 — `prefer_gigantic_pages` Toggle dispatche sur la
        // chaine best-fit (1 GiB → 2 MiB → ...). Disable skip ; Auto/Force
        // active. Validation `huge_pages × prefer_gigantic` faite supra.
        let prefer_gigantic = !matches!(config.prefer_gigantic_pages, Toggle::Disable);
        let layout = core::alloc::Layout::new::<PacketPoolRegion<S, SS>>();
        // Tentative mmap path quand huge_pages != Disable.
        let handle = if matches!(huge_pages, Toggle::Auto | Toggle::Force) {
            match Self::try_allocate_mmap(huge_pages, prefer_gigantic, layout) {
                Some(handle) => handle,
                None => {
                    if matches!(huge_pages, Toggle::Force) {
                        return Err(std::io::Error::other(
                            "PoolRegionHandle::allocate_with: huge_pages=Force but \
                             mmap(MAP_HUGETLB) failed (vm.nr_hugepages=0 or kernel \
                             without huge pages support). Set Toggle::Auto for silent fallback.",
                        ));
                    }
                    // Auto + huge pages indisponibles → fallback Boxed.
                    Self::allocate_boxed()
                }
            }
        } else {
            Self::allocate_boxed()
        };
        Self::apply_mlock(&handle.region, mlock_pool, layout.size())?;
        Ok(handle)
    }

    /// Cross-OS shim : sur non-Linux, `allocate_with` se replie sur
    /// `allocate` (mmap path indisponible, mlock_pool no-op log advisory).
    /// Validate-time matrix toujours appliquee : un config bug echoue meme
    /// sur macOS/Windows (cohérent vs Linux).
    #[cfg(not(target_os = "linux"))]
    #[must_use = "allocate_with retourne un Result<PoolRegionHandle> ; le perdre leak ~18 MiB ou ignore une erreur de validation matrix"]
    pub fn allocate_with(config: &PacketBufPoolConfig) -> std::io::Result<Self> {
        config.validate().map_err(|e| {
            std::io::Error::other(format!(
                "PoolRegionHandle::allocate_with: PacketBufPoolConfig::validate \
                 failed (mlock_pool×huge_pages matrix): {e}"
            ))
        })?;
        Ok(Self::allocate_boxed())
    }

    /// §172.8.9 Phase 2b — Allocate a [`PoolRegionHandle`] with a
    /// [`TierView`] attached, redirecting [`PacketBufPool::slot_data_ptr`]
    /// to a tier of [`TieredPayloadPool`]. Required for kernel-side
    /// `IORING_RECVSEND_FIXED_BUF` dispatch via
    /// [`opcode::SendMsgZc::buf_index`](::io_uring::opcode::SendMsgZc::buf_index)
    /// in the §172.8.9 Phase 3 wire-in.
    ///
    /// Allocation pattern: delegates to [`allocate_with`](Self::allocate_with)
    /// for OS-specific region allocation (Linux mmap(MAP_HUGETLB) or
    /// Boxed via global allocator ; cross-OS fallback Boxed). The
    /// `slots_region` of the allocated [`PacketPoolRegion`] is unused
    /// at runtime (16 MiB of waste for canonical 8192×2048 — the cost
    /// of preserving the 18 MiB const_assert on
    /// [`PacketPoolRegion`] vs surgical struct surgery). Phase 2c+ may
    /// optimize this with an alternate region variant that omits
    /// `slots_region`.
    ///
    /// # Caller invariants (boot-enforced)
    ///
    /// - `tier_id < tiered_pool.tier_count()` — returns
    ///   `io::Error::InvalidInput` on violation.
    /// - `tiered_pool.tier(tier_id).config().slot_count == S` — returns
    ///   `io::Error::InvalidInput` on dimension mismatch.
    /// - `tiered_pool.tier(tier_id).config().slot_size == SS` — same.
    /// - `tier.slot_count > 0` (non-degenerate tier).
    ///
    /// # Performance
    ///
    /// Hot-path [`PacketBufPool::slot_data_ptr`] becomes branchless via
    /// the pre-resolved `TierView::data_base` cache : no `Arc` deref +
    /// no tier dispatch per call. `tier_prefix` is the boot-snapshot baseline
    /// (§172.12.3.3 migrated the hot-path `buf_index` to read the *runtime*
    /// `keepalive.tier(tier_id).base_buf_index` so a post-resize offset shift
    /// is honoured ; `tier_prefix` stays the immutable boot value).
    ///
    /// [`PacketBufPool::slot_data_ptr`]: PacketBufPool::slot_data_ptr
    #[must_use = "allocate_with_tier returns a Result<PoolRegionHandle> ; le perdre leak ~18 MiB ou ignore une erreur de validation"]
    pub fn allocate_with_tier(
        config: &PacketBufPoolConfig,
        tiered_pool: Arc<TieredPayloadPool>,
        tier_id: u8,
    ) -> std::io::Result<Self> {
        // (1) tier_id bounds : reject forged / out-of-range tier
        // identifiers before reaching `tier()` which would panic.
        let tier_count = tiered_pool.tier_count();
        if tier_id >= tier_count {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!(
                    "PoolRegionHandle::allocate_with_tier: tier_id {tier_id} \
                     >= tier_count {tier_count}"
                ),
            ));
        }
        let tier = tiered_pool.tier(tier_id);
        let tier_cfg = tier.config();
        // (2) Dimension match : the tier's runtime slot_count/slot_size
        // MUST equal the const-generic S/SS of the handle. Without this
        // invariant, `slot_ptr(slot_idx)` could read past the tier's
        // backing region.
        if tier_cfg.slot_count != S {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!(
                    "PoolRegionHandle::allocate_with_tier: tier.slot_count {} != const S {}",
                    tier_cfg.slot_count, S
                ),
            ));
        }
        if tier_cfg.slot_size != SS {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!(
                    "PoolRegionHandle::allocate_with_tier: tier.slot_size {} != const SS {}",
                    tier_cfg.slot_size, SS
                ),
            ));
        }
        // (3) Degenerate guard : tier with slot_count == 0 has `storage ==
        // None` ; calling slot_data_ptr_unchecked(0) on it is UB
        // (debug_assert violation in debug, OOB read in release).
        if tier_cfg.slot_count == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "PoolRegionHandle::allocate_with_tier: degenerate tier \
                 (slot_count == 0) cannot back a tier view",
            ));
        }
        // (4) Pre-resolve tier_prefix from the cumulative prefix-sum
        // array (§172.12.2c-rev A7-H1 ; cached on `MultiTierPool`).
        let tier_prefix = tiered_pool.tier_prefix_sum()[tier_id as usize];
        // §172.8.9 Phase 5 R1 fix (F5-H1 + F5-M1) + R2 fix (F-AF6-L2) :
        // defense-in-depth `buf_index` u16 overflow guard. The §172.12.3.3
        // `submit_slot` hot path computes `buf_index = base_buf_index +
        // slot_idx` and narrows to u16 via `as u16` cast ; at boot
        // `base_buf_index == tier_prefix`, so this boot-time gate (using
        // `tier_prefix`) correctly bounds the runtime base. In release
        // builds, an out-of-range sum would silently truncate,
        // propagating a wrong buf_index to the kernel which then
        // EFAULTs (or worse, hits the wrong registered buffer).
        // Boot-time gate : `tier_prefix + tier.slot_count <=
        // u16::MAX + 1` (i.e. every slot in this tier has a buf_index
        // ≤ u16::MAX). Tighter than the kernel
        // `IORING_MAX_REG_BUFFERS = 16384` cap, which is also enforced
        // at `register_buffers` time downstream.
        //
        // R2 fix F-AF6-L2 : explicit `u32::try_from(slot_count)` cast
        // (vs prior `as u32` truncation) — defense-in-depth ; while
        // dim-match step (2) above already gates `slot_count == S` for
        // the const-generic S (≤ u32::MAX trivially for canonical
        // 8192 slots), a future refactor that relaxes the dim-match
        // gate would silently truncate without this explicit handling.
        let slot_count_u32 = u32::try_from(tier_cfg.slot_count).map_err(|_| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!(
                    "PoolRegionHandle::allocate_with_tier: tier.slot_count {} \
                     exceeds u32::MAX — buf_index arithmetic would overflow",
                    tier_cfg.slot_count
                ),
            )
        })?;
        let last_slot_buf_index = tier_prefix.saturating_add(slot_count_u32);
        if last_slot_buf_index > (u16::MAX as u32) + 1 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!(
                    "PoolRegionHandle::allocate_with_tier: tier_prefix {tier_prefix} + \
                     slot_count {slot_count_u32} = {last_slot_buf_index} > u16::MAX + 1 \
                     (65536). Reduce tier slot_count or tier index so the highest \
                     buf_index fits in u16 (kernel IORING_MAX_REG_BUFFERS = 16384, \
                     well under u16 max)."
                ),
            ));
        }
        // (5) Pre-resolve `data_base` to the tier's slot-0 data pointer.
        // SAFETY : (a) `tier_id < tier_count` checked at step (1) ;
        // (b) `tier.slot_count > 0` checked at step (3), so
        // `raw_slot_idx = 0 < slot_count` ; (c) the tier's `storage` is
        // `Some` because slot_count > 0 (degenerate guard above) — the
        // `slot_data_ptr_unchecked` invariant holds.
        let data_base = unsafe { tier.slot_data_ptr_unchecked(0) };
        // (6) Allocate the region via the OS-specific path
        // ([`allocate_with`] handles Linux mmap(MAP_HUGETLB) + Boxed
        // fallback ; non-Linux falls back to Boxed). `tier_view` is
        // initialized to `None` by both allocate_boxed and
        // try_allocate_mmap ; we replace it after.
        let mut handle = Self::allocate_with(config)?;
        handle.tier_view = Some(TierView {
            data_base,
            keepalive: tiered_pool,
            tier_id,
            tier_prefix,
        });
        Ok(handle)
    }

    /// Path historique : alloc_zeroed via global allocator. Reutilise par
    /// `allocate` et le fallback Auto de `allocate_with`.
    fn allocate_boxed() -> Self {
        // NOTE: heap alloc — bootstrap shard thread, pas hot path.
        let layout = core::alloc::Layout::new::<PacketPoolRegion<S, SS>>();
        // SAFETY : F9-F — POD zéroé valide. `PacketPoolRegion` est composé de
        // `PoolFreeStack` (zéroé = pré-init capacity=0/offsets=0), `[AtomicU64; S]`
        // / `[AtomicU32; S]` (zero = état initial valide), `SlotsRegion` qui hôte
        // `[[UnsafeCell<MaybeUninit<u8>>; SS]; S]` (uninit-friendly par
        // construction). `alloc_zeroed` retourne `null` en cas d'OOM →
        // `handle_alloc_error` (panique structurée + abort si configurée),
        // miroir `test_support::boxed_region` (§13.5/§13.7 R-log fix I6).
        let mut region = unsafe {
            let raw = std::alloc::alloc_zeroed(layout) as *mut PacketPoolRegion<S, SS>;
            if raw.is_null() {
                std::alloc::handle_alloc_error(layout);
            }
            Box::from_raw(raw)
        };
        // SAFETY : F9-D — délégation `PacketPoolRegion::init` ; `Box::from_raw`
        // assure (i) self alloué + zéroé, (ii) `&mut *region` exclusif (Box owne
        // unique). Visibilité post-init :
        //   * Same-thread case : program order suffit, aucun fence requis —
        //     les stores Relaxed faits par `init()` sont visibles à tout
        //     load subséquent sur le MÊME thread (garanti par le Rust memory
        //     model — program order single-thread sur toutes les ISA cibles ;
        //     trivial sur TSO x86 / AArch64-RCpc qui n'autorisent même pas le
        //     store-store reorder pour ce pattern).
        //   * Cross-thread case : caller doit fournir le happens-before via
        //     un mécanisme de sync explicite — `std::sync::mpsc` (channel
        //     send/recv = release/acquire), `JoinHandle::join()` (thread
        //     termination = release ↔ join = acquire), ou `Arc::new()`
        //     suivi d'un clone Send (Arc count fetch_add Acquire). Aucune
        //     publication implicite ici — `init()` ne pose pas de fence.
        unsafe { region.init() };
        Self {
            region: RegionBacking::Boxed(region),
            // §172.8.9 Phase 2b — Legacy path : no tier-backed iovec
            // dispatch. Set explicitly to `None` (defense vs Rust's
            // unspecified niche layout for nested Option<T>, even though
            // `Option<TierView>` is on the *handle* — not in the
            // zero-init'd `PacketPoolRegion` — so this assignment is via
            // normal struct init and the prior value of the field is
            // not observable).
            tier_view: None,
        }
    }

    /// §172.5 — Tente d'allouer via `mmap(MAP_HUGETLB | MAP_HUGE_*MB)`
    /// direct. Renvoie `None` si l'env n'a pas de huge pages disponibles
    /// OU si l'alignement runtime ne correspond pas au requis 2 MiB
    /// (cas atypique — toutes plateformes Linux x86_64/aarch64 retournent
    /// du mapping >= huge_page_size aligned).
    ///
    /// **Important** : seul le path HugePage est accepte ici. Si
    /// `alloc_pool_backing` retombe en DemandPaged (4 KiB-aligned), on
    /// rejette cleanly via le Drop natif du PoolBacking (munmap fait par
    /// la struct quand elle sort du scope), et le caller bascule sur
    /// le path Boxed (alloc_zeroed via global allocator, qui respecte
    /// l'alignement Layout 2 MiB).
    #[cfg(target_os = "linux")]
    fn try_allocate_mmap(
        huge_pages: Toggle,
        prefer_gigantic: bool,
        layout: core::alloc::Layout,
    ) -> Option<Self> {
        use crate::io::linux_uring::huge_pages::{
            alloc_pool_backing_with_prefer_gigantic, detect_huge_page_sizes, PoolBacking,
        };
        // §172.5 Step 7 I-E7 fix — probe huge page disponibilite avant
        // d'invoquer alloc_pool_backing pour eviter le coding chain
        // "mmap(MAP_HUGETLB) fail → mmap(MAP_ANONYMOUS) → munmap → alloc_zeroed"
        // (~36 ms wasted cold path / shard boot). Si Auto + pas de huge
        // pages, on skip cleanly et le caller branche directement Boxed.
        // Pour Force on laisse passer (alloc_pool_backing emit Err → caller
        // panic per contrat).
        if matches!(huge_pages, Toggle::Auto) {
            let huge_sizes = detect_huge_page_sizes();
            if huge_sizes.first().copied().unwrap_or(0) == 0 {
                // Pas de huge pages dispo : Auto fallback Boxed sans tenter mmap.
                return None;
            }
        }
        // §172.10.1 — `alloc_pool_backing_with_prefer_gigantic` dispatche
        // sur la chaine best-fit (1 GiB → 2 MiB → ...) si prefer_gigantic.
        // Pour Disable on n'arrive pas ici (caller a deja branche).
        // En cas de fallback DemandPaged interne (kernel sans huge pages),
        // le PoolBacking::DemandPaged sera Drop-munmap-ed proprement par RAII
        // a la fin du match (alignement ne correspond pas a notre requis 2 MiB).
        let backing =
            alloc_pool_backing_with_prefer_gigantic(layout.size(), huge_pages, prefer_gigantic)
                .ok()?;
        let (ptr, mapped_len, accept) = match &backing {
            PoolBacking::HugePage {
                ptr, mapped_len, ..
            } => {
                let aligned = (*ptr as usize).is_multiple_of(layout.align());
                (*ptr, *mapped_len, aligned)
            }
            PoolBacking::DemandPaged { .. } => {
                // mmap demand-paged = 4 KiB-aligned, NE correspond PAS a
                // notre requis 2 MiB. Reject cleanly : le Drop de `backing`
                // fait le munmap. Caller fallback Boxed.
                return None;
            }
        };
        if !accept {
            // Alignment HugePage mismatch (impossible en pratique mais
            // defense). Drop natif fait munmap.
            return None;
        }
        // §172.5 Step 7 B-E4 fix — Order : init() BEFORE mem::forget(backing).
        // `init()` invokes `PoolFreeStack::init` qui a `debug_assert!(offset
        // <= u32::MAX)` ; un panic post-`mem::forget` leak le mapping
        // (PoolBacking::Drop ne se rejoue pas). En appelant `init()` AVANT,
        // un panic deroule la stack, le `backing` reste owne et son
        // PoolBacking::Drop libere proprement le mapping via munmap.
        // Pattern F9-E "Drop pair" — Drop guarantee preserved on every
        // panic path (project guidelines §0.2 + F9 taxonomy).
        let pool_region = ptr as *mut PacketPoolRegion<S, SS>;
        // SAFETY : F9-D — &mut deref valide post-mmap zero-init,
        // exclusif (mapping prive), avant publication. Si panic ici,
        // `backing` Drop libere le mapping (no leak).
        unsafe { (*pool_region).init() };
        // Init reussi ; transfert ownership : mem::forget sur le `backing`
        // pour empecher son Drop, puis re-construction NonNull pointer
        // dans RegionBacking::Mmap (qui aura sa propre Drop munmap).
        core::mem::forget(backing);
        // SAFETY : F9-D — pool_region pointe vers un mapping
        // mmap(MAP_HUGETLB) zero-init (kernel garanti) ; alignement
        // 2 MiB confirme par check supra ; layout size respecte
        // par mapped_len >= layout.size().
        let region_nonnull = unsafe { core::ptr::NonNull::new_unchecked(pool_region) };
        Some(Self {
            region: RegionBacking::Mmap {
                ptr: region_nonnull,
                mapped_len,
            },
            // §172.8.9 Phase 2b — Legacy mmap(MAP_HUGETLB) path : no
            // tier-backed iovec dispatch. Sister-shape with
            // `allocate_boxed` Self init.
            tier_view: None,
        })
    }

    /// §172.5 — Applique `mlock_pool` selon la matrice plan §172.5 "mlock
    /// selectif : pools, stack, FixedSlab" matrix table sur le RegionBacking
    /// deja alloue.
    ///
    /// §172.5 (2026-05-15) R1-E-M-2 fix — refactored to a thin adapter
    /// delegating to the shared `apply_region_mlock` helper in
    /// `io::linux_uring::huge_pages`. The matrix logic (Disable / Auto+huge
    /// / Auto+!huge / Force+huge / Force+!huge + `len == 0` no-op guard)
    /// is single-sourced there ; this function only extracts the
    /// `(ptr, is_huge)` from the `RegionBacking` discriminant and
    /// delegates. Behaviour identical to the pre-refactor implementation.
    ///
    /// Error-message wording shift (sister-shape with `apply_payload_mlock`
    /// adapter pool.rs:548-553) :
    /// - Pre-refactor : "PoolRegionHandle: mlock_pool=Force + huge_pages=Auto ..."
    /// - Post-refactor : "apply_region_mlock: toggle=Force + is_huge=true ..."
    ///   Semantics + io::ErrorKind + actionable guidance unchanged ; the
    ///   prefix is the generic helper name. Operators chasing error
    ///   messages by grep now hit `apply_region_mlock` consistently across
    ///   PayloadPool + PoolRegionHandle + FixedSlab callsites.
    #[cfg(target_os = "linux")]
    fn apply_mlock(
        region: &RegionBacking<S, SS>,
        mlock_pool: Toggle,
        size: usize,
    ) -> std::io::Result<()> {
        let (ptr, is_huge) = match region {
            RegionBacking::Boxed(b) => (b.as_ref() as *const _ as *mut u8, false),
            RegionBacking::Mmap { ptr, .. } => (ptr.as_ptr() as *mut u8, true),
        };
        // SAFETY : F9-A — ptr+size proviennent de la region alloue dans
        // RegionBacking, vivant pour la vie du handle (et a fortiori de
        // cet appel synchrone).
        unsafe {
            crate::io::linux_uring::huge_pages::apply_region_mlock(ptr, size, is_huge, mlock_pool)
        }
    }

    /// §172.11.1d.2b — Accès `&PacketPoolRegion<S, SS>` interne du handle.
    ///
    /// Cross-crate accessor consommé par
    /// [`UringUdp::bind_preinited`](crate::io::linux_uring::udp::UringUdp::bind_preinited)
    /// pour câbler `region.as_inner_ref().as_pool_unchecked()` dans le field
    /// `packet_pool` du `UringUdp` retourné. La signature `&self -> &PacketPoolRegion`
    /// préserve l'ownership cross-crate (le handle reste live, seule l'`address`
    /// du backing est exposée).
    ///
    /// # Hot-path cost
    ///
    /// N/A — boot-time only. LLVM élimine l'indirection post-inlining.
    ///
    /// # Cold-path cost
    ///
    /// Zero-cost : single match arm (`Boxed` vs `Mmap`) + `Box::as_ref` /
    /// `NonNull::as_ref` deref. ~1-2 instructions inline.
    ///
    /// # Threading model
    ///
    /// Constructible sur n'importe quel thread qui possède `&self`.
    /// `&PacketPoolRegion: Send + Sync` (auto-dérivé via `SlotsRegion: Sync`
    /// + `unsafe impl Sync` L116).
    ///
    /// # Forward-flags
    ///
    /// - `F-§172.11.1d-pool-region-sibling-discipline` (target sub-saga 3) —
    ///   l'accessor est consommé par le pattern sibling-region où le caller
    ///   garantit que la region survit au pool extrait via `as_pool_unchecked`.
    ///
    /// # Generalist transport applicability
    ///
    /// Dual-mode (project guidelines §1.1) — accessor générique consommable par tout
    /// transport consumer (HTTP proxy, message broker, trading daemon) qui veut
    /// extraire un pool branded depuis un handle owned sans transférer
    /// l'ownership.
    ///
    /// # Scope deviations
    ///
    /// Aucune. Sister-shape avec [`with_brand`](Self::with_brand) (entrypoint
    /// brand-scoped HRTB) ; cet accessor est l'entrypoint brand-erased
    /// `'static` consommable via `as_pool_unchecked`.
    #[inline]
    #[must_use = "as_inner_ref retourne &PacketPoolRegion ; l'ignorer ne libère rien (handle reste owned) mais perd l'accès au backing"]
    pub fn as_inner_ref(&self) -> &PacketPoolRegion<S, SS> {
        match &self.region {
            RegionBacking::Boxed(b) => b.as_ref(),
            #[cfg(target_os = "linux")]
            RegionBacking::Mmap { ptr, .. } => {
                // SAFETY : F9-D — RegionBacking::Mmap unique-owns ptr ;
                // PacketPoolRegion::init() called pre-publish in
                // try_allocate_mmap. Lifetime borrowed via &self garantit
                // que le mapping survit au returned reference.
                unsafe { ptr.as_ref() }
            }
        }
    }

    /// §172.8.9 Phase 2c — Tier-aware sibling-region escape hatch.
    ///
    /// Sister-shape with [`PacketPoolRegion::as_pool_unchecked`] but
    /// PROPAGATES the handle's [`TierView`] into the resulting
    /// [`PacketBufPool`] facade. Required by the §172.8.9 wire-in : the
    /// inner `PacketPoolRegion::as_pool_unchecked` constructs the
    /// facade via `from_region` which defaults `tier_view: None`,
    /// silently dropping any tier-backing metadata from the handle. By
    /// going through the handle's method (this one), the `tier_view`
    /// reference is correctly threaded into the facade via
    /// [`from_region_with_kind_and_tier`](PacketBufPool::from_region_with_kind_and_tier).
    ///
    /// Additionally discriminates `is_demand_paged` based on the
    /// [`RegionBacking`] variant (`Boxed` → `true`, `Mmap` → `false`),
    /// matching the [`with_brand`](Self::with_brand) hot-path semantics
    /// rather than the legacy `as_pool_unchecked` default of `true`.
    ///
    /// Production consumer : [`UringUdp::bind_preinited`](crate::io::linux_uring::udp::UringUdp::bind_preinited)
    /// Stage 3 — migrated from `init.region.as_inner_ref().as_pool_unchecked()`
    /// in Phase 2c to `init.region.as_pool_unchecked_with_tier()` so
    /// the produced `udp.packet_pool` carries the tier-view when the
    /// region was built via `allocate_with_tier`.
    ///
    /// # Safety
    ///
    /// F9-D — sister contract with [`PacketPoolRegion::as_pool_unchecked`]
    /// (caller must enforce the sibling-region drop discipline so the
    /// returned `'static`-branded pool doesn't outlive `self`).
    /// Additionally, when the handle carries a [`TierView`], the
    /// caller MUST ensure the `Arc<TieredPayloadPool>` keepalive in
    /// `tier_view` keeps the tier storage alive at least as long as
    /// the returned facade ; the keepalive is held by `self` so the
    /// sibling-region drop discipline already covers it.
    #[inline]
    pub unsafe fn as_pool_unchecked_with_tier(&self) -> PacketBufPool<'static, 'static, S, SS> {
        let region: &PacketPoolRegion<S, SS> = self.as_inner_ref();
        let is_demand_paged = matches!(&self.region, RegionBacking::Boxed(_));
        let tier_view = self.tier_view.as_ref();
        // SAFETY : F9-D — `PacketBufPool::from_region_with_kind_and_tier`
        // borrows `region` + `tier_view` for `'p` ; the transmute below
        // erases `'p` to `'static` based on the caller's sibling-region
        // drop discipline. The `Arc` keepalive in `tier_view` is held
        // by `self` (PoolRegionHandle.tier_view : Option<TierView>) so
        // the tier storage outlives the facade for as long as `self`
        // lives — same discipline as the region itself.
        unsafe {
            std::mem::transmute::<
                PacketBufPool<'_, '_, S, SS>,
                PacketBufPool<'static, 'static, S, SS>,
            >(PacketBufPool::from_region_with_kind_and_tier(
                region,
                is_demand_paged,
                tier_view,
            ))
        }
    }

    /// Forwarder vers `PacketPoolRegion::with_brand` — entrypoint cross-crate.
    ///
    /// **Pas de ré-implémentation** : délégation pure pour exposer la closure
    /// brand-scoped sans promouvoir `PacketBufPool` à `pub`. La closure
    /// HRTB `for<'brand> FnOnce(&PacketBufPool<'_, 'brand, S, SS>) -> R`
    /// garantit que `'brand` ne peut pas s'évader, et que deux appels
    /// successifs produisent deux brands incompatibles (cf. tests trybuild).
    ///
    /// ## Pourquoi `pool: &PacketBufPool<...>` (référence vs valeur) ?
    ///
    /// `PacketBufPool` n'est pas `Clone` ; `from_region` retourne par valeur ;
    /// la signature `&PacketBufPool` reflète exactement celle de
    /// `PacketPoolRegion::with_brand` upstream. Le caller manipule le pool
    /// via méthodes `pub` (`acquire`, `borrow_from_raw`, `release_bulk`,
    /// `capacity`) qui ne nécessitent pas de pouvoir nommer le type.
    ///
    /// ## Inline + must_use rationale
    ///
    /// `#[inline]` : cold-path forwarder vers `PacketPoolRegion::with_brand`,
    /// LLVM élimine la trampoline sans bloat. `#[must_use]` defense-in-depth :
    /// les call sites actuels (R = () ou capture explicite) consomment R, mais
    /// un futur caller passant `|pool| -> Result<_,_>` ignorerait le retour
    /// silencieusement (cf. fix I-4).
    #[inline]
    #[must_use = "with_brand returns R from the closure ; ignoring it discards the closure result"]
    pub fn with_brand<R, F>(&self, f: F) -> R
    where
        F: for<'brand> FnOnce(&PacketBufPool<'_, 'brand, S, SS>) -> R,
    {
        // §172.8.9 Phase 2b — pre-resolve region pointer + demand-paged
        // flag from RegionBacking variant ; tier_view propagated via
        // `self.tier_view.as_ref()` regardless of backing kind.
        let (region, is_demand_paged): (&PacketPoolRegion<S, SS>, bool) = match &self.region {
            // §172.10.5 / §172.7.5 — Boxed = global allocator path
            // (mimalloc-backed) ⇒ 4 KB demand-paged pages. Gate 4 of
            // `maybe_collapse_thp` lets the syscall through.
            RegionBacking::Boxed(b) => (b.as_ref(), true),
            #[cfg(target_os = "linux")]
            RegionBacking::Mmap { ptr, .. } => {
                // SAFETY : F9-D — RegionBacking::Mmap unique-owns ptr ;
                // PacketPoolRegion::init() called pre-publish dans
                // try_allocate_mmap. Lifetime borrowed via &self
                // (with_brand prend &self) garantit que la region survit
                // au scope de la closure.
                // §172.10.5 / §172.7.5 — Mmap = mmap(MAP_HUGETLB) 2 MB
                // hugepage path ⇒ already kernel-promoted, MADV_COLLAPSE
                // would be a no-op. Pass `is_demand_paged = false` so
                // Gate 4 of `maybe_collapse_thp` skips the syscall.
                (unsafe { ptr.as_ref() }, false)
            }
        };
        let pool = PacketBufPool::from_region_with_kind_and_tier(
            region,
            is_demand_paged,
            self.tier_view.as_ref(),
        );
        f(&pool)
    }
}

// `PoolRegionHandle::with_brand` HRTB-paramétrique — anchor via fonction
// concrète qui retourne `u32` via une closure HRTB (pattern parité `anchor_with_brand`
// L304-307). Toute dérive de signature détectée au build.
fn anchor_handle_with_brand(h: &PoolRegionHandle<1, 1>) -> u32 {
    h.with_brand(|pool| pool.capacity())
}
const _: fn(&PoolRegionHandle<1, 1>) -> u32 = anchor_handle_with_brand;
const _: fn() -> PoolRegionHandle<1, 1> = PoolRegionHandle::<1, 1>::allocate;
// §172.11.1d.2b — anchor pour `PoolRegionHandle::as_inner_ref` (cross-crate
// accessor consommé par UringUdp::bind_preinited Stage 3 pour câbler
// region.as_inner_ref().as_pool_unchecked() dans le packet_pool field).
const _: fn(&PoolRegionHandle<1, 1>) -> &PacketPoolRegion<1, 1> =
    PoolRegionHandle::<1, 1>::as_inner_ref;

// §172.5 — PoolRegionHandle now wraps `RegionBacking<S, SS>` (sum-type
// Box | Mmap). On expose deux paths d'allocation : Boxed (global allocator,
// historique) et Mmap (mmap MAP_HUGETLB, §172.5 huge_pages=Force). Le size
// del'enum est >= size_of::<Box<…>>() (discriminant + plus large variant
// `Mmap { NonNull + usize }` sur Linux). Pas d'assert strict : le handle
// reste un single-field newtype, donc size_of(handle) == size_of(enum).

// `PoolRegionHandle: Send` auto-dérivé via `Box<T>: Send` requires `T: Send` ;
// `PacketPoolRegion: Send` auto-dérivé via `SlotsRegion: Send` (composé de
// `[[UnsafeCell<MaybeUninit<u8>>; SS]; S]` — `UnsafeCell<MaybeUninit<u8>>: Send`
// auto-dérivé). Le handle est créé sur le shard thread post-pin (NUMA
// first-touch) puis éventuellement passé à un autre thread — auto-dérive Send
// suffit, pas de `unsafe impl`. Régression captée ici si refactor casse
// l'auto-dérive.
//
// `assert_sync` est intentionnel défense-in-depth (per fix C-I7) :
// l'usage 5.4 prototype est strictement single-thread post-`with_brand`
// (le brand `'b` HRTB ne peut pas s'évader, donc `&PacketBufPool` ne
// franchit jamais un thread). Mais un futur scénario plausible — partage
// du handle via `Arc<PoolRegionHandle>` pour bootstrapper N façades depuis
// un superviseur dédié — exigerait `Sync`. L'asserter ici garantit que
// l'invariant survit à tout refactor qui ajouterait un field !Sync (ex.
// `Cell<usize>` rt-counter) sans casser le test plus tard.
const _: fn() = || {
    fn assert_send<T: Send>() {}
    fn assert_sync<T: Sync>() {}
    assert_send::<PoolRegionHandle<1, 1>>();
    // `Box<T>: Sync` requires `T: Sync` ; `PacketPoolRegion: Sync` est
    // auto-dérivé via `SlotsRegion: Sync` (`unsafe impl` L116 — seul field !Sync) +
    // `[AtomicU64; S]` / `[AtomicU32; S]` / `PoolFreeStack` auto-Sync ; asserté L315.
    // Parité Send.
    assert_sync::<PoolRegionHandle<1, 1>>();
};

// Taille canonique production — capture le drift de field-reorder, padding,
// ou ajout de field qui invaliderait les annotations doc/`#[must_use]` qui
// citent "~18 MiB". Re-vérifie aussi le breakdown : 16 MiB slots payload +
// 64 KiB slot_state + 32 KiB next + 128 B free_stack + ~1.9 MiB padding align 2 MiB.
// (172a.5.4 R2 I-3 — defense-in-depth contre les futurs refactors.)
const _: () = assert!(
    core::mem::size_of::<
        PacketPoolRegion<
            { crate::base::shard_layout::PACKET_POOL_SLOTS },
            { crate::base::shard_layout::PACKET_SLOT_SIZE },
        >,
    >() == 18 * 1024 * 1024,
    "PacketPoolRegion canonique = 18 MiB exact (16 MiB slots + 64 KiB state + 32 KiB next + 128 B head + ~1.9 MiB pad)"
);

// ── Tests unitaires ──────────────────────────────────────────────────

/// ## SAFETY annotations dans ce module de tests
///
/// Famille unique sans tag F9 explicite : **F9-F primaire** (POD zéroé
/// valide : `AtomicU32`/`AtomicU64` construits à 0,
/// `UnsafeCell<MaybeUninit<u8>>` uninit-friendly par construction), avec
/// **F9-D secondaire** (délégation à `PoolFreeStack::init` / `slot_ptr`
/// ptr-arith interne, `slot_idx < S` garanti par la chaîne d'invariants
/// post-`init` + `< S` bound caller).
///
/// Phrasings observés :
///   * `// SAFETY : single-threaded test, boxed_region a fourni un …`
///   * `// SAFETY : single-threaded, boxed init OK.`
///   * `// SAFETY : single-threaded.`
///   * `// SAFETY : S=0 ; init délègue à PoolFreeStack::init(0, _, _) …`
///   * `// SAFETY : test vérifie que debug_assert panic en OOB …` (F9-D L313)
///   * `// SAFETY : idem test init_allows_try_acquire.` / `// SAFETY :
///     idem.` (rétro-ref à la SAFETY précédente)
///
/// Catch-all : toute variante `single-threaded` / `boxed init OK` /
/// `idem` ≡ F9-F primaire pour `region.init()` delegations (stores Relaxed
/// faits par `PoolFreeStack::init` visibles via program order single-thread,
/// même thread allocateur + initialiseur + utilisateur — pas de fence
/// implicite, cf P-a.2.1 + §13.9 I-3).
///
/// Exceptions inline (tag F9 explicite) :
/// - `boxed_region` (alloc_zeroed) : **F9-F** explicite.
/// - `slot_ptr_in_bounds_for_first_and_last` / `slot_ptr_increments_*` /
///   `slot_ptr_writes_through_unsafe_cell` : **F9-D** inline (ptr-arith
///   `slot_idx` validé `< S`).
/// - `slot_ptr_debug_assert_fires_on_oob` : **F9-D** inline (ptr-arith
///   call-site `slot_ptr(4)` OOB ; test vérifie debug_assert panic —
///   phrasing "test vérifie que debug_assert panic en OOB" observé
///   ci-dessus ne reroute PAS vers catch-all F9-F).
///
/// Pattern miroir de `pool_facade.rs` L473-512 / `mock_backend.rs`
/// L455-479 — évite la saturation boilerplate sur chaque site test
/// (§4.1 "WHY not WHAT"). Cf. user
#[cfg(test)]
mod tests {
    use super::*;
    use core::mem::align_of;
    use core::sync::atomic::Ordering;

    // §172a.5.3 fix C-I3 : `boxed_region` factorisé dans `base::test_support`
    // (mirror-free across udp.rs / pool_facade.rs / pool_region.rs / mock_backend.rs).
    use crate::base::test_support::boxed_region;

    #[test]
    fn layout_align_2mb_various_sizes() {
        // Doit être aligné 2 MiB quelle que soit la taille des arrays.
        assert_eq!(align_of::<SlotsRegion<1, 1>>(), 2 * 1024 * 1024);
        assert_eq!(align_of::<SlotsRegion<8, 64>>(), 2 * 1024 * 1024);
        assert_eq!(align_of::<SlotsRegion<16, 128>>(), 2 * 1024 * 1024);
        assert_eq!(align_of::<PacketPoolRegion<1, 1>>(), 2 * 1024 * 1024);
        assert_eq!(align_of::<PacketPoolRegion<8, 64>>(), 2 * 1024 * 1024);
    }

    #[test]
    fn layout_size_covers_slots_bytes() {
        // `SlotsRegion<S, SS>` doit couvrir au moins `S * SS` bytes (plus padding align).
        let size = core::mem::size_of::<SlotsRegion<4, 32>>();
        assert!(
            size >= 4 * 32,
            "SlotsRegion<4, 32> doit couvrir ≥ 128 B, obtenu {}",
            size
        );
        // Dû à l'alignement 2 MiB, la taille effective est au moins 2 MiB.
        assert!(size >= 2 * 1024 * 1024);
    }

    #[test]
    fn zeroed_is_maybe_uninit_const() {
        // Constructible en const context — compile-time guard.
        const _Z: MaybeUninit<PacketPoolRegion<2, 8>> = PacketPoolRegion::<2, 8>::zeroed();
    }

    #[test]
    fn init_allows_try_acquire() {
        let mut region = boxed_region::<8, 64>();
        // SAFETY : single-threaded test, boxed_region a fourni un `MaybeUninit::zeroed`
        // assume_init'd → état zéroé valide ; `&mut *region` exclusif pour la durée.
        unsafe { region.init() };
        // Après init, le pool contient 8 slots popables.
        for expected in (0..8u32).rev() {
            assert_eq!(region.free_stack.try_acquire(), Some(expected));
        }
        assert_eq!(region.free_stack.try_acquire(), None);
    }

    #[test]
    fn init_computes_offsets_matching_layout() {
        let mut region = boxed_region::<4, 16>();
        // SAFETY : idem test init_allows_try_acquire.
        unsafe { region.init() };
        // Capacité post-init reflétée par try_acquire / le compteur interne.
        assert_eq!(region.free_stack.capacity(), 4);
        // slot_state[] init à packed (gen=0, rc=0) — §172a.5.1.
        for i in 0..4u32 {
            assert_eq!(region.free_stack.current_generation(i), 0);
        }
    }

    #[test]
    fn slot_ptr_in_bounds_for_first_and_last() {
        let region = boxed_region::<8, 64>();
        // SAFETY : F9-D — slot_idx in [0, 8) ; pointeur valide sans
        // déréférencement écriture.
        let p0 = unsafe { region.slot_ptr(0) };
        // SAFETY : idem.
        let p7 = unsafe { region.slot_ptr(7) };
        let base = region.slots_region.slots.as_ptr() as *const u8 as usize;
        assert_eq!(p0.as_ptr() as usize, base, "slot_ptr(0) = base");
        assert_eq!(
            p7.as_ptr() as usize,
            base + 7 * 64,
            "slot_ptr(7) = base + 7*SS"
        );
    }

    #[test]
    fn slot_ptr_increments_by_slot_size() {
        let region = boxed_region::<4, 32>();
        // SAFETY : F9-D — indices in [0, 4).
        unsafe {
            let p0 = region.slot_ptr(0).as_ptr() as usize;
            let p1 = region.slot_ptr(1).as_ptr() as usize;
            let p2 = region.slot_ptr(2).as_ptr() as usize;
            assert_eq!(p1 - p0, 32, "slot_ptr(1) - slot_ptr(0) == SLOT_SIZE");
            assert_eq!(p2 - p1, 32, "slot_ptr(2) - slot_ptr(1) == SLOT_SIZE");
        }
    }

    #[test]
    #[cfg(debug_assertions)]
    #[should_panic(expected = "slot_idx hors capacité SLOTS")]
    fn slot_ptr_debug_assert_fires_on_oob() {
        let region = boxed_region::<4, 16>();
        // SAFETY : test vérifie que debug_assert panic en OOB ; release passerait
        // silencieusement (non exécuté en debug-test run).
        let _ = unsafe { region.slot_ptr(4) };
    }

    #[test]
    fn init_twice_reinits_pool() {
        let mut region = boxed_region::<3, 8>();
        // SAFETY : single-threaded, boxed init OK.
        unsafe { region.init() };
        let pool_id_first = region.free_stack.pool_id();
        // Consomme quelques slots + bump generation.
        let slot = region.free_stack.try_acquire().unwrap();
        region
            .free_stack
            .return_slot(slot, 0)
            .expect("Ok pre-wraparound");
        assert_eq!(region.free_stack.current_generation(slot), 1);
        // Re-init : nouveau pool_id, generations reset, pool restauré plein.
        // SAFETY : idem.
        unsafe { region.init() };
        assert_ne!(region.free_stack.pool_id(), pool_id_first);
        assert_eq!(region.free_stack.current_generation(slot), 0);
        // 3 slots popables.
        assert!(region.free_stack.try_acquire().is_some());
        assert!(region.free_stack.try_acquire().is_some());
        assert!(region.free_stack.try_acquire().is_some());
        assert!(region.free_stack.try_acquire().is_none());
    }

    #[test]
    fn init_zero_slots_is_empty_pool() {
        let mut region = boxed_region::<0, 1>();
        // SAFETY : S=0 ; init délègue à PoolFreeStack::init(0, _, _) qui stocke
        // EMPTY_HEAD sans toucher les arrays (no-op boucle).
        unsafe { region.init() };
        assert_eq!(region.free_stack.capacity(), 0);
        assert!(region.free_stack.try_acquire().is_none());
    }

    #[test]
    fn slot_ptr_writes_through_unsafe_cell() {
        let region = boxed_region::<4, 16>();
        // SAFETY : F9-D — slot_idx = 1 < 4 ; UnsafeCell autorise l'interior
        // mutability via *mut u8 dérivé du slot_ptr.
        unsafe {
            let p = region.slot_ptr(1).as_ptr();
            // Écrit 16 octets reconnaissables dans le slot 1.
            for i in 0..16 {
                p.add(i).write(0xAB);
            }
            // Relit et vérifie.
            for i in 0..16 {
                assert_eq!(p.add(i).read(), 0xAB);
            }
            // Slot 0 reste à 0 (non écrit).
            let p0 = region.slot_ptr(0).as_ptr();
            for i in 0..16 {
                assert_eq!(p0.add(i).read(), 0);
            }
        }
    }

    #[test]
    fn init_then_acquire_return_cycle_bumps_generation() {
        let mut region = boxed_region::<2, 8>();
        // SAFETY : single-threaded, boxed init OK.
        unsafe { region.init() };
        let slot = region.free_stack.try_acquire().expect("slot acquis");
        let gen_before = region.free_stack.current_generation(slot);
        assert_eq!(gen_before, 0);
        region
            .free_stack
            .return_slot(slot, gen_before)
            .expect("Ok pre-wraparound");
        assert_eq!(region.free_stack.current_generation(slot), 1);
        // Cycle complet valide — validate_generation sur gen_before rejetée.
        assert!(!region.free_stack.validate_generation(slot, gen_before));
        assert!(region.free_stack.validate_generation(slot, 1));
    }

    #[test]
    fn slot_state_and_next_are_contiguous_post_init() {
        let region = boxed_region::<8, 16>();
        // Offsets observés depuis les fields (§172a.5.1 packed u64).
        let self_base = &*region as *const PacketPoolRegion<8, 16> as *const u8 as usize;
        let state_addr = region.slot_state.as_ptr() as *const u8 as usize;
        let next_addr = region.next.as_ptr() as *const u8 as usize;
        // `next` suit `slot_state` exactement (contigus, AtomicU64 = 8 B chacun).
        assert_eq!(
            next_addr - state_addr,
            8 * 8,
            "next suit slot_state de 8*8 = 64 B"
        );
        // Les deux arrays sont dans la région self.
        let size = core::mem::size_of::<PacketPoolRegion<8, 16>>();
        assert!(state_addr >= self_base);
        assert!(next_addr + 8 * 4 <= self_base + size);
    }

    #[test]
    fn slots_region_base_aligned_2mb_post_init() {
        let region = boxed_region::<4, 16>();
        let slots_addr = region.slots_region.slots.as_ptr() as usize;
        // L'alignement 2 MiB de SlotsRegion propage à son premier field.
        assert_eq!(
            slots_addr % (2 * 1024 * 1024),
            0,
            "slots_region base aligné 2 MiB"
        );
    }

    // ── §172a.5.4 — PoolRegionHandle tests ─────────────────────────────

    #[test]
    fn handle_allocate_yields_initialized_pool_minimal() {
        // Cas borderline S=1 SS=1 — sanity check que `allocate` produit une
        // région init avec un slot acquérable via la façade.
        let handle = PoolRegionHandle::<1, 1>::allocate();
        let observed = handle.with_brand(|pool| {
            assert_eq!(pool.capacity(), 1, "capacity = S");
            let slot = pool.acquire().expect("acquire single slot");
            let idx = slot.slot_idx();
            drop(slot);
            // Drop auto-release re-push sur Treiber.
            // Re-acquire le même slot post-Drop confirme cycle complet.
            let slot2 = pool.acquire().expect("re-acquire post-drop");
            assert_eq!(slot2.slot_idx(), idx, "même slot LIFO");
            slot2.slot_idx()
        });
        assert_eq!(observed, 0, "S=1 → seul idx 0 disponible");
    }

    #[test]
    fn handle_allocate_zero_slots_yields_empty_pool() {
        // §172a.5.4 R5 I-1 — boundary parity avec init_zero_slots_is_empty_pool L660 inner.
        // Production never uses S=0 (`PACKET_POOL_SLOTS=8192`) mais le contrat
        // de `PoolRegionHandle::allocate()` doit dégrader proprement (capacity=0,
        // acquire=None) sans panic ni UB.
        let handle = PoolRegionHandle::<0, 1>::allocate();
        let _: () = handle.with_brand(|pool| {
            assert_eq!(pool.capacity(), 0, "S=0 ⇒ capacity=0");
            assert!(
                pool.acquire().is_none(),
                "S=0 pool ne doit pas céder de slot"
            );
        });
    }

    #[test]
    fn handle_allocate_yields_initialized_pool_realistic() {
        // Cas réaliste pré-production S=8 SS=64 — vérifie capacity + acquire bulk.
        let handle = PoolRegionHandle::<8, 64>::allocate();
        // `let _: () =` consomme explicitement le retour `R = ()` du closure
        // (per fix I-4 #[must_use] sur with_brand).
        let _: () = handle.with_brand(|pool| {
            assert_eq!(pool.capacity(), 8);
            // Drain complet : 8 slots acquérables, 9ᵉ retourne None.
            // Stack-first (project guidelines §0.2) : bound exact 8 → ArrayVec, pas Vec heap.
            let mut slots: arrayvec::ArrayVec<_, 8> = arrayvec::ArrayVec::new();
            for _ in 0..8 {
                slots.push(pool.acquire().expect("acquire"));
            }
            assert!(pool.acquire().is_none(), "pool épuisé");
            // Cycle drain → drop → re-acquire valide que les Slot Drop
            // re-pushent bien sur le Treiber (pas de leak silencieux).
            drop(slots);
            assert!(pool.acquire().is_some(), "post-drop re-acquire OK");
        });
    }

    #[test]
    fn handle_with_brand_brand_does_not_escape() {
        // Sanity test runtime — chaque appel à with_brand produit un brand
        // frais incompatible avec l'autre. La VRAIE preuve HRTB (deux brands
        // ne peuvent pas être unifiés) vit dans `tests/trybuild/brand_handle_mismatch.rs`
        // (compile-fail) ; ici on vérifie seulement la cohérence runtime
        // (mêmes capacity, deux closures isolées). Note : un `with_brand`
        // stub retournant le même `&PacketBufPool` passerait — c'est la
        // vraie limite de ce sanity test, comblée par trybuild.
        let handle = PoolRegionHandle::<2, 16>::allocate();
        // Premier with_brand : brand 'b1.
        let cap1 = handle.with_brand(|pool| pool.capacity());
        // Deuxième with_brand : brand 'b2 — incompatible avec 'b1 ;
        // compile-fail testée via trybuild/brand_handle_mismatch.rs.
        let cap2 = handle.with_brand(|pool| pool.capacity());
        assert_eq!(cap1, cap2, "même région → même capacity");
    }

    #[test]
    fn handle_drop_releases_box() {
        // Sanity check minimal — la vraie validation Drop arrive via miri
        // leak-check (cf. §13.9 C-2 + fix C-I10) qui catche un Box leaké :
        //   MIRIFLAGS="-Zmiri-leak-check" cargo +nightly miri test \
        //     --lib base::pool_region::tests::handle_drop_releases_box
        // Ici on observe seulement que Drop ne panic pas.
        let handle = PoolRegionHandle::<4, 32>::allocate();
        // `let _: () =` consomme explicitement le retour `R = ()` du closure
        // (per fix I-4 #[must_use] sur with_brand).
        let _: () = handle.with_brand(|pool| {
            // Acquire un slot et le tient — Drop interne du handle nettoie.
            let _slot = pool.acquire().expect("acquire");
            // Slot Drop d'abord (scope), puis handle Drop à la fin de la fn.
        });
        drop(handle);
        // Si on arrive ici sans panic, le Drop est propre.
    }

    #[test]
    fn init_release_ordering_published_visible() {
        // Test mono-threadé : post-init, les stores Relaxed faits par PoolFreeStack::init
        // doivent être lus correctement via Acquire dans current_generation. Pas de test
        // d'ordering cross-thread ici (loom couvre cela sur PoolFreeStack) ; on vérifie
        // juste la sémantique post-init single-thread.
        let mut region = boxed_region::<4, 16>();
        // SAFETY : single-threaded.
        unsafe { region.init() };
        // Lit `next[0]` directement : doit être EMPTY_HEAD post-init LIFO chain.
        // EMPTY_HEAD exposé ailleurs mais ici sanity direct via l'array.
        let next_0 = region.next[0].load(Ordering::Acquire);
        assert_eq!(next_0, u32::MAX, "next[0] = EMPTY_HEAD post-init");
        // next[i] = i - 1 pour i > 0.
        for i in 1..4u32 {
            let v = region.next[i as usize].load(Ordering::Acquire);
            assert_eq!(v, i - 1, "next[{}] = {}", i, i - 1);
        }
    }

    /// §172.5 R2-I-10 fix — happy path : `allocate_with(&PacketBufPoolConfig)`
    /// avec `Auto × Auto` retourne un handle fonctionnel (chemin Auto +
    /// fallback Boxed quand huge pages absents, ou HugePage si dispo).
    /// Capture le contrat post-R1-I-9 signature change (pre-R1 : prenait
    /// 2 Toggles separes ; depuis R1 : `&PacketBufPoolConfig` source unique).
    /// Saga 33 update : signature retourne `io::Result<Self>` (panic →
    /// Err migration), `.expect()` test-side OK.
    #[test]
    fn allocate_with_auto_auto_yields_functional_handle() {
        let config = PacketBufPoolConfig {
            slot_count: 4,
            slot_size: 32,
            huge_pages: Toggle::Auto,
            mlock_pool: Toggle::Auto,
            ..PacketBufPoolConfig::default()
        };
        let handle = PoolRegionHandle::<4, 32>::allocate_with(&config)
            .expect("Auto+Auto allocate_with should succeed");
        // Sanity : capacity coherente + acquire/release cycle OK (le handle
        // est utilisable independamment du backing path Boxed/HugePage).
        let _: () = handle.with_brand(|pool| {
            assert_eq!(pool.capacity(), 4);
            let s0 = pool.acquire().expect("acquire 1");
            let s1 = pool.acquire().expect("acquire 2");
            drop(s0);
            drop(s1);
            assert!(pool.acquire().is_some(), "post-drop re-acquire OK");
        });
    }

    /// §172.5 R2-I-10 + saga 33 — error path : `allocate_with` retourne `Err`
    /// quand la matrice `Force × Force` est detectee par
    /// `PacketBufPoolConfig::validate` (mlock no-op sur pages
    /// kernel-pinnees). Capture la propagation validate-time vers
    /// `allocate_with` (Err structuree, pas un silent no-op). Pre-saga 33
    /// le test attendait un panic via `#[should_panic]` ; saga 33 migre
    /// au pattern Result pour cascade clean dans shard init.
    #[test]
    fn allocate_with_force_force_returns_err_via_validate() {
        let config = PacketBufPoolConfig {
            slot_count: 4,
            slot_size: 32,
            huge_pages: Toggle::Force,
            mlock_pool: Toggle::Force,
            ..PacketBufPoolConfig::default()
        };
        // `.err().expect(...)` plutôt que `.expect_err(...)` car
        // PoolRegionHandle ne dérive pas Debug (cf. l'array `slot_state[]`
        // sized par const generic `S`, Debug auto-derive bloqué).
        let err = PoolRegionHandle::<4, 32>::allocate_with(&config)
            .err()
            .expect("Force+Force should fail via validate");
        let msg = err.to_string();
        assert!(
            msg.contains("PacketBufPoolConfig::validate"),
            "error message should reference validate failure : {msg}"
        );
    }

    // ── §172.8.9 Phase 2b — allocate_with_tier + tier_view tests ───────

    /// Helper : construct a `TieredPayloadPool` Arc with small=4×64 +
    /// large=2×1024 tiers. Matches the `from_pools_accepts_two_tier_and_builds_lut`
    /// fixture in `pool_multi_tier.rs` tests.
    fn tier_test_pool() -> Arc<crate::base::pool::TieredPayloadPool> {
        use crate::base::pool::{PayloadPoolConfig, TieredPayloadPool};
        use crate::io::linux_uring::capabilities::KernelCapabilities;
        let caps = KernelCapabilities::default();
        Arc::new(
            TieredPayloadPool::new(
                PayloadPoolConfig {
                    slot_count: 4,
                    slot_size: 64,
                    ..Default::default()
                },
                PayloadPoolConfig {
                    slot_count: 2,
                    slot_size: 1024,
                    ..Default::default()
                },
                &caps,
            )
            .unwrap(),
        )
    }

    #[test]
    fn allocate_with_tier_small_tier_happy_path() {
        // Build a 2-tier pool ; allocate a handle backed by tier 0
        // (small, 4×64). Verify the handle holds a TierView with tier_id=0
        // and the cached prefix matches `tier_prefix_sum()[0] == 0`.
        let tiered = tier_test_pool();
        let cfg = PacketBufPoolConfig {
            slot_count: 4,
            slot_size: 64,
            ..PacketBufPoolConfig::default()
        };
        let handle = PoolRegionHandle::<4, 64>::allocate_with_tier(&cfg, tiered.clone(), 0)
            .expect("tier 0 happy path");
        // Internal tier_view should be Some with the correct tier_id /
        // tier_prefix. Access via `with_brand` → facade.tier_view().
        let _: () = handle.with_brand(|pool| {
            let view = pool.tier_view().expect("tier_view propagated");
            assert_eq!(view.tier_id, 0);
            assert_eq!(view.tier_prefix, 0, "tier 0 prefix is always 0");
        });
    }

    #[test]
    fn allocate_with_tier_large_tier_happy_path_prefix_nonzero() {
        // Tier 1 (large, 2×1024) has tier_prefix = small tier's slot_count = 4.
        let tiered = tier_test_pool();
        let cfg = PacketBufPoolConfig {
            slot_count: 2,
            slot_size: 1024,
            ..PacketBufPoolConfig::default()
        };
        let handle = PoolRegionHandle::<2, 1024>::allocate_with_tier(&cfg, tiered.clone(), 1)
            .expect("tier 1 happy path");
        let _: () = handle.with_brand(|pool| {
            let view = pool.tier_view().expect("tier_view propagated");
            assert_eq!(view.tier_id, 1);
            assert_eq!(view.tier_prefix, 4, "tier 1 prefix = small.slot_count");
        });
    }

    /// §172.12.3.3 (E-review H2) — the hot-path `submit_slot` `buf_index`
    /// migration reads `v.keepalive.tier(v.tier_id).base_buf_index.load(Acquire)`
    /// (NOT the boot snapshot `v.tier_prefix`). After a NON-LAST tier grow that
    /// shifts the flat kernel-buffer offsets, this asserts the exact expression
    /// the hot path uses yields the shifted runtime base while `tier_prefix`
    /// stays the (now-stale) boot value.
    #[cfg(all(target_os = "linux", feature = "pool-adaptive"))]
    #[test]
    fn tier_view_keepalive_base_buf_index_reflects_runtime_resize() {
        use crate::base::pool::{PayloadPoolConfig, TieredPayloadPool};
        use crate::io::config::{Toggle, UringCoreConfig};
        use crate::io::linux_uring::capabilities::KernelCapabilities;
        use crate::io::linux_uring::{UringCore, MIN_IO_URING_ENTRIES};
        use crate::io::stats::IoStats;
        use std::sync::atomic::Ordering;

        // Strategy A 2-tier pool : tier 0 (4 → 16) NON-last, tier 1 (2 → 8) last.
        let pool = Arc::new(
            TieredPayloadPool::new(
                PayloadPoolConfig {
                    slot_count: 4,
                    slot_size: 64,
                    slot_count_max: 16,
                    huge_pages: Toggle::Disable,
                    mlock_pool: Toggle::Disable,
                    ..Default::default()
                },
                PayloadPoolConfig {
                    slot_count: 2,
                    slot_size: 1024,
                    slot_count_max: 8,
                    huge_pages: Toggle::Disable,
                    mlock_pool: Toggle::Disable,
                    ..Default::default()
                },
                &KernelCapabilities::default(),
            )
            .expect("Strategy A pool"),
        );
        let cfg = PacketBufPoolConfig {
            slot_count: 2,
            slot_size: 1024,
            ..PacketBufPoolConfig::default()
        };
        let handle = PoolRegionHandle::<2, 1024>::allocate_with_tier(&cfg, pool.clone(), 1)
            .expect("tier 1 handle");
        let mut core = UringCore::new(&UringCoreConfig {
            sq_entries: MIN_IO_URING_ENTRIES,
            ..UringCoreConfig::default()
        })
        .expect("test core");
        let stats = IoStats::default();

        // Boot : tier 1's runtime base == tier 0's boot count (4) == tier_prefix.
        assert_eq!(pool.tier(1).base_buf_index.load(Ordering::Acquire), 4);
        // Grow tier 0 (NON-last) 4 → 6 ⇒ tier 1's flat offset shifts.
        pool.grow_tier(0, 6, &mut core, &stats)
            .expect("grow tier 0");

        let _: () = handle.with_brand(|p| {
            let v = p.tier_view().expect("tier_view");
            let base = v
                .keepalive
                .tier(v.tier_id)
                .base_buf_index
                .load(Ordering::Acquire);
            assert_eq!(
                base, 6,
                "submit_slot reads the SHIFTED runtime base (= new tier 0 count)"
            );
            assert_eq!(v.tier_prefix, 4, "boot snapshot stays 4 (now stale)");
            assert_ne!(
                base, v.tier_prefix,
                "runtime base_buf_index (6) diverges from the boot tier_prefix (4)"
            );
        });
    }

    #[test]
    fn allocate_with_tier_rejects_slot_count_mismatch() {
        let tiered = tier_test_pool();
        let cfg = PacketBufPoolConfig {
            slot_count: 8, // tier 0 has 4, NOT 8.
            slot_size: 64,
            ..PacketBufPoolConfig::default()
        };
        let err = PoolRegionHandle::<8, 64>::allocate_with_tier(&cfg, tiered.clone(), 0)
            .err()
            .expect("slot_count mismatch must reject");
        let msg = err.to_string();
        assert!(
            msg.contains("slot_count"),
            "error should reference slot_count mismatch : {msg}"
        );
    }

    #[test]
    fn allocate_with_tier_rejects_slot_size_mismatch() {
        let tiered = tier_test_pool();
        let cfg = PacketBufPoolConfig {
            slot_count: 4,
            slot_size: 128, // tier 0 has 64, NOT 128.
            ..PacketBufPoolConfig::default()
        };
        let err = PoolRegionHandle::<4, 128>::allocate_with_tier(&cfg, tiered.clone(), 0)
            .err()
            .expect("slot_size mismatch must reject");
        let msg = err.to_string();
        assert!(
            msg.contains("slot_size"),
            "error should reference slot_size mismatch : {msg}"
        );
    }

    #[test]
    fn allocate_with_tier_rejects_tier_id_out_of_range() {
        let tiered = tier_test_pool();
        let cfg = PacketBufPoolConfig {
            slot_count: 4,
            slot_size: 64,
            ..PacketBufPoolConfig::default()
        };
        // tier_id=7 is forged ; 2-tier pool has tier_count=2.
        let err = PoolRegionHandle::<4, 64>::allocate_with_tier(&cfg, tiered.clone(), 7)
            .err()
            .expect("tier_id out of range must reject");
        let msg = err.to_string();
        assert!(
            msg.contains("tier_id"),
            "error should reference tier_id violation : {msg}"
        );
    }

    #[test]
    fn allocate_with_tier_legacy_handle_has_no_tier_view() {
        // Sanity : the legacy `allocate_with` produces a handle whose
        // facade has `tier_view() == None`. Regression guard against
        // accidental tier_view leakage through the legacy path.
        let cfg = PacketBufPoolConfig {
            slot_count: 4,
            slot_size: 64,
            ..PacketBufPoolConfig::default()
        };
        let handle = PoolRegionHandle::<4, 64>::allocate_with(&cfg).expect("legacy alloc");
        let _: () = handle.with_brand(|pool| {
            assert!(
                pool.tier_view().is_none(),
                "legacy handle MUST have tier_view = None"
            );
        });
    }

    #[test]
    fn slot_data_ptr_tier_backed_returns_in_tier_region() {
        // Ground-truth invariant : when tier_view is Some,
        // `slot_data_ptr(slot_idx)` returns a pointer INSIDE the tier's
        // contiguous storage region, NOT into PacketPoolRegion's
        // own `slots_region`. The two regions are DIFFERENT memory
        // areas — `slot_data_ptr` MUST honor the tier_view dispatch.
        let tiered = tier_test_pool();
        let cfg = PacketBufPoolConfig {
            slot_count: 4,
            slot_size: 64,
            ..PacketBufPoolConfig::default()
        };
        let handle = PoolRegionHandle::<4, 64>::allocate_with_tier(&cfg, tiered.clone(), 0)
            .expect("tier 0 happy path");
        let _: () = handle.with_brand(|pool| {
            // SAFETY : caller invariant slot_idx < 4 ; tier_view present.
            let p0_tier = unsafe { pool.slot_data_ptr(0) };
            let p1_tier = unsafe { pool.slot_data_ptr(1) };
            // Adjacency : slot 1 is `slot_size = 64` bytes past slot 0.
            assert_eq!(
                (p1_tier.as_ptr() as usize) - (p0_tier.as_ptr() as usize),
                64,
                "consecutive slots are SS=64 bytes apart"
            );
            // The tier-aware pointer DIFFERS from the legacy `repr.slot_ptr`
            // (which points into PacketPoolRegion's slots_region, a
            // SEPARATE memory region).
            let p0_legacy = unsafe { pool.repr.slot_ptr(0) };
            assert_ne!(
                p0_tier.as_ptr() as usize, p0_legacy.as_ptr() as usize,
                "tier-backed slot_data_ptr MUST differ from legacy repr.slot_ptr (registered region invariant)"
            );
        });
    }

    #[test]
    fn slot_data_ptr_legacy_falls_back_to_repr_slot_ptr() {
        // Sanity : legacy path (no tier_view) yields the same pointer
        // as direct `repr.slot_ptr(idx)` access. Phase 2b preserves the
        // pre-§172.8.9 semantics for all legacy callers.
        let cfg = PacketBufPoolConfig {
            slot_count: 4,
            slot_size: 64,
            ..PacketBufPoolConfig::default()
        };
        let handle = PoolRegionHandle::<4, 64>::allocate_with(&cfg).expect("legacy alloc");
        let _: () = handle.with_brand(|pool| {
            for idx in 0..4 {
                // SAFETY : slot_idx < 4 ; tier_view None ; legacy path.
                let via_method = unsafe { pool.slot_data_ptr(idx) };
                let via_repr = unsafe { pool.repr.slot_ptr(idx) };
                assert_eq!(
                    via_method.as_ptr() as usize,
                    via_repr.as_ptr() as usize,
                    "legacy slot_data_ptr({idx}) MUST equal repr.slot_ptr({idx})"
                );
            }
        });
    }

    // ── §172.8.9 Phase 2c — as_pool_unchecked_with_tier propagation ────

    #[test]
    fn as_pool_unchecked_with_tier_propagates_tier_view_when_present() {
        // Phase 2c critical invariant : the tier-aware sibling-region
        // escape hatch MUST propagate the handle's `tier_view` into the
        // resulting facade. Without this, the legacy
        // `region.as_inner_ref().as_pool_unchecked()` path would drop
        // tier_view silently and Phase 3 wire-in would never dispatch
        // via buf_index.
        let tiered = tier_test_pool();
        let cfg = PacketBufPoolConfig {
            slot_count: 4,
            slot_size: 64,
            ..PacketBufPoolConfig::default()
        };
        let handle = PoolRegionHandle::<4, 64>::allocate_with_tier(&cfg, tiered.clone(), 0)
            .expect("tier 0 happy path");
        // SAFETY : sibling-region drop discipline — handle outlives `pool` in
        // this test scope (pool drops at end of block, handle drops after).
        let pool = unsafe { handle.as_pool_unchecked_with_tier() };
        let view = pool.tier_view().expect("tier_view MUST propagate");
        assert_eq!(view.tier_id, 0);
        assert_eq!(view.tier_prefix, 0);
        // slot_data_ptr returns tier ptr, NOT slots_region ptr.
        // SAFETY : slot_idx < 4.
        let ptr_tier = unsafe { pool.slot_data_ptr(0) };
        let ptr_legacy = unsafe { pool.repr.slot_ptr(0) };
        assert_ne!(
            ptr_tier.as_ptr() as usize,
            ptr_legacy.as_ptr() as usize,
            "tier-aware slot_data_ptr MUST differ from legacy repr.slot_ptr"
        );
        // §172.8.9 Phase 5 R1 fix (F5-M2) : positive ptr-range
        // assertion. For `slot_idx = 0`, `slot_data_ptr` MUST equal
        // exactly `tier_view.data_base` (zero offset). A regression
        // that returned a garbage non-null pointer would pass the !=
        // check above but fail this == check.
        assert_eq!(
            ptr_tier.as_ptr() as usize,
            view.data_base.as_ptr() as usize,
            "slot_data_ptr(0) MUST equal tier_view.data_base"
        );
        // §172.8.9 Phase 5 R1 fix (F4-H1) : `pool` is `Copy` ; the
        // `drop(pool)` no-op fires the `dropping_copy_types` clippy
        // lint AND the "drop discipline" SAFETY comment was misleading
        // (Copy types can't enforce drop ordering). The sibling-region
        // drop discipline is preserved by the `handle` lifetime alone :
        // `handle` outlives this scope's end (no early drop), so any
        // `'static` brand-erased pool tied to it via
        // `as_pool_unchecked_with_tier` stays sound.
        let _ = pool;
        let _ = handle;
    }

    #[test]
    fn as_pool_unchecked_with_tier_yields_none_for_legacy_handle() {
        // Sanity : legacy handle (no tier_view) yields a facade with
        // tier_view = None. The tier-aware path is a strict superset of
        // the legacy `as_pool_unchecked` semantics for non-tier-backed
        // handles.
        let cfg = PacketBufPoolConfig {
            slot_count: 4,
            slot_size: 64,
            ..PacketBufPoolConfig::default()
        };
        let handle = PoolRegionHandle::<4, 64>::allocate_with(&cfg).expect("legacy alloc");
        // SAFETY : sibling-region drop discipline.
        let pool = unsafe { handle.as_pool_unchecked_with_tier() };
        assert!(
            pool.tier_view().is_none(),
            "legacy handle MUST yield facade with tier_view = None"
        );
        // §172.8.9 Phase 5 R1 fix (F4-H1) : `pool` is `Copy` ; the
        // `drop(pool)` no-op fires the `dropping_copy_types` clippy
        // lint AND the "drop discipline" SAFETY comment was misleading
        // (Copy types can't enforce drop ordering). The sibling-region
        // drop discipline is preserved by the `handle` lifetime alone :
        // `handle` outlives this scope's end (no early drop), so any
        // `'static` brand-erased pool tied to it via
        // `as_pool_unchecked_with_tier` stays sound.
        let _ = pool;
        let _ = handle;
    }
}
