//! Façade `PacketBufPool` — interface user-facing sur `PacketPoolRegion` (P-a.3.4).
//!
//! Brand lifetime via ghost-cell pattern (`InvariantLifetime<'brand>` de P-a.1.1).
//! Deux `with_brand` calls produisent deux brands distincts ; un `Slot` d'un pool
//! ne peut être passé à un autre pool — refus à la compilation (voir
//! `tests/trybuild/brand_mismatch.rs`).
//!
//! Brand hybride (plan §172a.2 Design note, L1344-1385) :
//! - Intra-thread : HRTB brand compile-time invariant.
//! - Cross-thread (tokio) : `as_static_pool()` unsafe entrypoint + `pool_id: u32`
//!   runtime check défense-en-profondeur (plan 172a.1.7b).
//!
//! ## Coexistence legacy (P-a.3.4)
//!
//! Le nom `PacketBufPool` existe déjà en version legacy (non-générique) dans
//! `base::pool::PacketBufPool` — consommé par 27+ call sites (`UdpHandler`,
//! `UringUdp`, `impl PacketBackend for *`, etc.). La nouvelle façade vit sous
//! `pub(crate) mod pool_facade` sans re-export au crate root : aucune ambiguïté,
//! aucune rupture des call sites legacy. La migration groupée P-a.7.1/7.2
//! (items checklist 172a.2.15/2.16) supprimera le legacy et renommera la
//! façade au chemin canonique.
//!
//! ## Scope P-a.3.4 (ce fichier)
//!
//! - `PacketBufPool<'p, 'brand, S, SS>` struct + brand `PhantomData`.
//! - `acquire()` single + `acquire_bulk()` MAX_BULK=256 + `release_bulk()`
//!   (consume via `mem::forget` pour bypass Drop blanket auto-release).
//! - `borrow_from_raw(&RecvPacket)` avec bounds check release-mode + gen check.
//! - `completed_from_cqe()` pub(crate) avec bounds check release-mode + gen check.
//! - `prefetch_slot()` cross-arch helper (x86_64 `_mm_prefetch T0`, aarch64 inline
//!   asm `prfm pldl1strm`, autres archs no-op). MSRV 1.79 stable.
//! - `capacity()` accessor inline.
//! - `PacketPoolRegion::with_brand` HRTB + `as_static_pool` unsafe (extension
//!   impl block dans `pool_region.rs`, même pattern que P-a.3.3).
//!
//! ## Scope déféré
//!
//! - Bench criterion prefetch + bulk 3× DPDK → P-a.5.2.
//! - `MockBackend` complet + UAF miri → P-a.5.1.
//!
//! ## Migration legacy `RecvPacketLegacy` (P-a.5.6a-3c)
//!
//! Strippée intégralement en P-a.5.6a-3c (commit `a5aae5a5`). Le legacy
//! `RecvPacketLegacy` (lease-based, `pool_id=0` sentinel) + ses ~27 call
//! sites ont disparu. Le path canonique est `RecvPacket` `Copy` `'static`
//! retourné par les backends + `pool.borrow_from_raw(&packet) ->
//! Slot<'p, 'b, Borrowed>` côté handler.

use core::marker::PhantomData;
use core::mem::{self, MaybeUninit};
use core::ptr::NonNull;

use super::io_types::RecvPacket;
use super::pool_region::{PacketPoolRegion, TierView};
use super::slot::{Borrowed, Completed, InvariantLifetime, Reserved, Slot};

/// Borne supérieure du scratch stack pour `acquire_bulk` / `release_bulk` (256 u32 = 1 KiB).
///
/// Exposé au module pour que `acquire_bulk` / `release_bulk` partagent la même
/// constante — toute modification change les deux paths en lockstep.
const MAX_BULK: usize = 256;

/// Façade user-facing. Brand invariant via `InvariantLifetime<'brand>`.
///
/// ## Lifetimes
///
/// - `'p` : borrow du `PacketPoolRegion` englobant. Le `repr` reste valide pendant
///   au moins `'p` ; tout `Slot` dérivé porte `'p` hérité, empêchant tout accès
///   après libération de la région.
/// - `'brand` : lifetime ghost-cell *invariante* distribuée par `with_brand`.
///   Deux appels `with_brand` distincts produisent deux brands incompatibles ;
///   un `Slot` d'une instance ne peut être mixé avec une autre — refus à la
///   compilation via HRTB. Cross-thread → `as_static_pool()` + `pool_id` runtime.
///
/// ## Visibilité
///
/// `pub` à l'intérieur du module `pool_facade`. Pas de re-export au crate root
/// tant que le legacy `base::pool::PacketBufPool` vit — migration P-a.7.1/7.2.
/// §172.11.1d.2b — `Clone + Copy` derived to support the Option g sibling-region
/// pattern where `UringUdpBound::pool()` accessor returns a fresh `PacketBufPool`
/// VALUE (not a reference borrowed from `self`) to avoid borrow-checker conflicts
/// with subsequent `&mut self` calls on `UringUdpBound`. The inner `repr: &'p
/// PacketPoolRegion` is `Copy` (raw reference), `is_demand_paged: bool` is `Copy`,
/// `_brand: PhantomData` is `Copy` — all fields trivially Copy. The brand
/// invariant is preserved because the Copy returns a value with the same
/// `'brand` lifetime parameter ; HRTB scoping is unchanged. Cross-pool defense
/// runtime via `pool_id` check inside the methods remains active.
#[must_use = "PacketBufPool est un handle sur un pool ; l'ignorer empêche tout acquire/release"]
#[derive(Clone, Copy)]
pub struct PacketBufPool<'p, 'brand, const SLOTS: usize, const SLOT_SIZE: usize> {
    /// Backing pool — champs `pub(crate)` exposés via `PacketPoolRegion`.
    pub(crate) repr: &'p PacketPoolRegion<SLOTS, SLOT_SIZE>,
    /// §172.10.5 / §172.7.5 — Backing kind for the slots region :
    /// `true` = `mmap(MAP_ANONYMOUS)` 4 KB demand-paged (eligible for
    /// `madvise(MADV_COLLAPSE)` post-warmup huge-page promotion) ;
    /// `false` = `mmap(MAP_HUGETLB)` 2 MB hugepage (collapse no-op,
    /// already promoted kernel-side). Plain `bool` (1 B) — set once at
    /// `PoolRegionHandle::with_brand` construction, never mutated.
    /// Consumed by `UringUdpBound::maybe_collapse_thp` Gate 4 to skip
    /// the syscall on hugepage backing (avoid misleading observability
    /// noise on `thp_collapses_attempted`). Default `true` from the
    /// canonical `from_region` constructor (sister-shape mirror of
    /// `PoolBacking::DemandPaged`-as-default semantics — `boxed_region`
    /// test fixture + global allocator path both fall here).
    pub(crate) is_demand_paged: bool,
    /// §172.8.9 Phase 2b — Optional tier-view reference. [`Some`] when
    /// the parent [`PoolRegionHandle`](crate::base::pool_region::PoolRegionHandle)
    /// was constructed via [`PoolRegionHandle::allocate_with_tier`](crate::base::pool_region::PoolRegionHandle::allocate_with_tier)
    /// ; [`None`] for legacy paths. Borrowed via `&'p` from the
    /// [`PoolRegionHandle.tier_view`] field — the handle outlives the
    /// facade by construction (HRTB or explicit `'p` borrow).
    ///
    /// Consumed by [`tier_view`](Self::tier_view) accessor +
    /// [`slot_data_ptr`](Self::slot_data_ptr) tier-aware resolver, used
    /// by the §172.8.9 Phase 3 wire-in to compute
    /// `buf_index = base_buf_index + slot_idx` (§172.12.3.3 runtime SSoT ; was
    /// the boot `tier_prefix` pre-migration) and dispatch
    /// [`opcode::SendMsgZc::buf_index`](::io_uring::opcode::SendMsgZc::buf_index)
    /// to the kernel-registered iovec at that tier+slot location.
    ///
    /// `Option<&'p TierView>` preserves the `Clone + Copy` derive
    /// (references are `Copy` ; the `Arc` keepalive lives in the parent
    /// [`PoolRegionHandle`], not duplicated per facade).
    pub(crate) tier_view: Option<&'p TierView>,
    /// Brand ghost-cell invariant (ZST).
    _brand: PhantomData<InvariantLifetime<'brand>>,
}

// Construction pub(crate) — seul `PacketPoolRegion::with_brand` / `as_static_pool`
// peut instancier un `PacketBufPool`. Empêche l'évasion du brand ghost-cell.
impl<'p, 'b, const S: usize, const SS: usize> PacketBufPool<'p, 'b, S, SS> {
    /// Constructeur interne — appelé uniquement par `PacketPoolRegion::with_brand` et
    /// `as_static_pool`. `pub(crate)` pour empêcher la construction externe qui
    /// casserait l'invariant ghost-cell.
    ///
    /// Default `is_demand_paged: true` — couvre le path Boxed (global allocator,
    /// `mmap(MAP_ANONYMOUS)` 4 KB demand-paged) ET les tests qui passent par
    /// `boxed_region`. Le path HugePage (`PoolRegionHandle::with_brand` →
    /// `RegionBacking::Mmap`) substitue via `from_region_with_kind(repr, false)`.
    #[inline(always)]
    pub(crate) fn from_region(repr: &'p PacketPoolRegion<S, SS>) -> Self {
        Self::from_region_with_kind(repr, true)
    }

    /// §172.10.5 / §172.7.5 — Internal constructor with explicit backing kind.
    /// Consumed by `PoolRegionHandle::with_brand` to pass the
    /// `RegionBacking::Boxed` (true = demand-paged) vs `RegionBacking::Mmap`
    /// (false = hugepage) discriminant directly into the facade. Preserves the
    /// `pub(crate)` ghost-cell invariant (no external construction).
    ///
    /// §172.8.9 Phase 2b — Defaults `tier_view: None` (legacy backing
    /// onto `repr.slots_region`). For the tier-view variant use
    /// [`from_region_with_kind_and_tier`](Self::from_region_with_kind_and_tier).
    #[inline(always)]
    pub(crate) fn from_region_with_kind(
        repr: &'p PacketPoolRegion<S, SS>,
        is_demand_paged: bool,
    ) -> Self {
        Self {
            repr,
            is_demand_paged,
            tier_view: None,
            _brand: PhantomData,
        }
    }

    /// §172.8.9 Phase 2b — Internal constructor that attaches an
    /// optional [`TierView`] reference to the facade. Consumed by
    /// [`PoolRegionHandle::with_brand`](crate::base::pool_region::PoolRegionHandle::with_brand)
    /// when the parent handle was built via
    /// [`PoolRegionHandle::allocate_with_tier`](crate::base::pool_region::PoolRegionHandle::allocate_with_tier).
    ///
    /// `tier_view: None` here is equivalent to the
    /// [`from_region_with_kind`](Self::from_region_with_kind) ctor —
    /// both produce a legacy facade with `slot_data_ptr` falling back
    /// to `repr.slot_ptr`. `tier_view: Some(...)` activates the
    /// tier-aware [`slot_data_ptr`](Self::slot_data_ptr) resolver
    /// pointing into the registered iovec region.
    #[inline(always)]
    pub(crate) fn from_region_with_kind_and_tier(
        repr: &'p PacketPoolRegion<S, SS>,
        is_demand_paged: bool,
        tier_view: Option<&'p TierView>,
    ) -> Self {
        Self {
            repr,
            is_demand_paged,
            tier_view,
            _brand: PhantomData,
        }
    }

    /// §172.10.5 / §172.7.5 — Returns `true` if the slots backing region was
    /// allocated as 4 KB demand-paged pages (`mmap(MAP_ANONYMOUS)` or global
    /// allocator path). Returns `false` for `mmap(MAP_HUGETLB)` 2 MB hugepage
    /// backing (already kernel-promoted ; `madvise(MADV_COLLAPSE)` no-op).
    ///
    /// Cold-path accessor consumed by `UringUdpBound::maybe_collapse_thp`
    /// Gate 4 : skip the THP collapse syscall on hugepage backing to avoid
    /// misleading observability noise on `thp_collapses_attempted`.
    ///
    /// # Generalist transport applicability
    ///
    /// Any consumer iterating pool backings to apply Linux memory primitives
    /// (`madvise`, `mbind`, `mlock2`) needs to discriminate hugepage vs.
    /// demand-paged regions — the syscall semantics diverge (e.g. `MADV_COLLAPSE`
    /// is meaningful only on the latter). Generic accessor reusable for HTTP
    /// proxy / message broker / CDN pool tooling.
    #[inline(always)]
    #[must_use]
    pub fn is_demand_paged_slots(&self) -> bool {
        self.is_demand_paged
    }

    /// §172.8.9 Phase 2b — Optional tier-view reference attached to this
    /// facade. [`Some(&TierView)`] when the parent
    /// [`PoolRegionHandle`](crate::base::pool_region::PoolRegionHandle)
    /// was built via
    /// [`PoolRegionHandle::allocate_with_tier`](crate::base::pool_region::PoolRegionHandle::allocate_with_tier)
    /// (registered iovec backing) ; [`None`] for legacy paths
    /// (own `slots_region`).
    ///
    /// Used by the §172.8.9 Phase 3 wire-in to compute
    /// `buf_index = base_buf_index + slot_idx` (§172.12.3.3 runtime SSoT ; was
    /// `tier_view.tier_prefix` pre-migration) and pass it to
    /// [`opcode::SendMsgZc::buf_index`](::io_uring::opcode::SendMsgZc::buf_index)
    /// for kernel-side `IORING_RECVSEND_FIXED_BUF` dispatch.
    #[inline(always)]
    #[must_use]
    pub fn tier_view(&self) -> Option<&TierView> {
        self.tier_view
    }

    /// §172.8.9 Phase 2b — Tier-aware data pointer accessor.
    ///
    /// When [`tier_view`](Self::tier_view) is [`Some`], returns
    /// `tier_view.data_base + slot_idx * SS` — a pointer into the
    /// registered iovec region (enables
    /// [`opcode::SendMsgZc::buf_index`](::io_uring::opcode::SendMsgZc::buf_index)
    /// dispatch in Phase 3 wire-in). When [`None`], falls back to
    /// `repr.slot_ptr(slot_idx)` — legacy `slots_region` pointer,
    /// kernel-unregistered (the existing TX path semantics pre-§172.8.9).
    ///
    /// Branch is predictable per-pool : `tier_view` is set once at
    /// construction (via `PoolRegionHandle::allocate_with_tier`) and
    /// never mutated ; the branch predictor stabilizes after the first
    /// call.
    ///
    /// # Hot-path cost
    ///
    /// - With tier-view : ~2 cycles (one load of `data_base` from the
    ///   borrowed `&TierView`, one `add` for the offset).
    /// - Legacy fallback : ~3 cycles (same as
    ///   [`PacketPoolRegion::slot_ptr`]).
    ///
    /// # Safety
    ///
    /// F9-D — Caller invariant `slot_idx < SLOTS` (debug-asserted ;
    /// release relies on caller upstream). For the tier-view path, the
    /// tier dimensions were validated at
    /// [`allocate_with_tier`](crate::base::pool_region::PoolRegionHandle::allocate_with_tier)
    /// time (`tier.slot_count == SLOTS` + `tier.slot_size == SLOT_SIZE`)
    /// so `slot_idx * SS` stays in-bounds of the tier's contiguous
    /// `storage`. For the legacy path, identical invariant as
    /// [`PacketPoolRegion::slot_ptr`].
    #[inline(always)]
    #[doc(hidden)]
    pub unsafe fn slot_data_ptr(&self, slot_idx: u32) -> NonNull<u8> {
        debug_assert!(
            (slot_idx as usize) < S,
            "PacketBufPool::slot_data_ptr : slot_idx {slot_idx} >= S {S}"
        );
        match self.tier_view {
            Some(view) => {
                // SAFETY : `view.data_base` points to tier slot 0 ; tier
                // capacity was validated >= S at allocate_with_tier
                // time (§172.8.9 Phase 2b ctor) so
                // `view.data_base + slot_idx * SS` stays in-bounds
                // of the tier's contiguous storage. The `Arc<...>`
                // keepalive in `view.keepalive` (held by parent
                // `PoolRegionHandle`) ensures the storage outlives the
                // returned pointer.
                let base = view.data_base.as_ptr();
                unsafe { NonNull::new_unchecked(base.add((slot_idx as usize) * SS)) }
            }
            None => {
                // SAFETY : legacy fallback identical to
                // `PacketPoolRegion::slot_ptr` — caller invariant
                // `slot_idx < S` debug-asserted above.
                unsafe { self.repr.slot_ptr(slot_idx) }
            }
        }
    }

    /// Acquiert un slot libre. `None` si le pool est épuisé.
    ///
    /// ## Prefetch hot-path (plan L1054-1058)
    ///
    /// Emit un L1 prefetch sur la data region du slot AVANT de retourner au caller.
    /// Cache la première ligne du slot dans L1 (E state x86, S state aarch64) ;
    /// l'application écrira le payload ~10-50 cycles plus tard, masquant le cache
    /// miss. Gain typique ~5-10 cycles amortis par acquire (précédent DPDK
    /// `rte_mempool_get` + `prefetch0`).
    #[inline]
    #[must_use = "acquire retourne un Slot<Reserved> ; l'ignorer fuit la capacité du pool"]
    pub fn acquire(&self) -> Option<Slot<'p, 'b, Reserved>> {
        let slot_idx = self.repr.free_stack.try_acquire()?;
        // Capture la generation courante — validée à la publication via pool_state.
        let generation = self.repr.free_stack.current_generation(slot_idx);
        // SAFETY : F9-D — `slot_idx < S` par invariant `try_acquire` (pop
        // Treiber renvoie un index valide de la chaîne `next[]` construite
        // par `init`, bornée à `capacity == S`).
        let ptr = unsafe { self.repr.slot_ptr(slot_idx) };
        // SAFETY : F9-A3 — `_mm_prefetch` / `prfm pldl1strm` advisory hardware :
        // aucun fault, aucun effet mémoire, aucun ordering. `ptr` résolu supra.
        unsafe { prefetch_slot(ptr.as_ptr()) };
        // SAFETY : F9-D — le Slot détient la provenance via `ptr` et
        // `pool_state` ; le typestate + HRTB `'b` encodent les invariants
        // de sûreté §struct doc slot.rs.
        Some(unsafe {
            mk_slot_reserved(
                ptr,
                SS as u16,
                slot_idx,
                generation,
                self.repr.free_stack.pool_id(),
                NonNull::from(&self.repr.free_stack),
            )
        })
    }

    /// Bulk acquire : pop jusqu'à `max` slots en 1 CAS amorti (plan L1074-1089).
    ///
    /// Écrit les `Slot<Reserved>` dans `out`, retourne le nombre réellement alloué.
    /// Caller type : `[MaybeUninit<Slot<…>>; N]` stack-alloué, `ArrayVec`, etc.
    ///
    /// ## Clamp `MAX_BULK = 256`
    ///
    /// Le scratch stack `[u32; 256]` borne le batch à 256 slots. `max > MAX_BULK`
    /// debug-asserte pour pinpoint misuse ; release clampe silencieusement. Les
    /// callers voulant > 256 doivent boucler :
    /// ```text
    /// while got < target {
    ///     got += pool.acquire_bulk(&mut out[got..], target - got);
    /// }
    /// ```
    ///
    /// ## Fast path vide
    ///
    /// `max == 0` ou `out.is_empty()` → retour immédiat (0 atomique), parité avec
    /// `PoolFreeStack::bulk_acquire` P-a.3.2.
    #[inline]
    #[must_use = "acquire_bulk retourne le nombre de slots acquis ; ignorer traiterait out[n..] non-initialisés comme valides"]
    pub fn acquire_bulk(
        &self,
        out: &mut [MaybeUninit<Slot<'p, 'b, Reserved>>],
        max: usize,
    ) -> usize {
        debug_assert!(
            max <= MAX_BULK,
            "acquire_bulk : max={max} > MAX_BULK={MAX_BULK} — caller doit boucler pour batches > 256"
        );
        let cap = max.min(MAX_BULK).min(out.len());
        if cap == 0 {
            return 0;
        }
        // Scratch stack u32 — 1 KiB worst case, amplement sous le budget shard thread.
        let mut idx_buf: [u32; MAX_BULK] = [0; MAX_BULK];
        // SAFETY : F9-D — `idx_buf[..cap]` bornée < MAX_BULK ; `cap > 0`
        // garanti supra. `PoolFreeStack::bulk_acquire` pub(crate) unsafe
        // exige offsets init'd — satisfait par `PacketPoolRegion::init`
        // upstream (invariant caller du `with_brand` / `as_static_pool`).
        let popped = unsafe { self.repr.free_stack.bulk_acquire(&mut idx_buf[..cap]) };
        let pool_state = NonNull::from(&self.repr.free_stack);
        let pool_id = self.repr.free_stack.pool_id();
        for i in 0..popped {
            let slot_idx = idx_buf[i];
            let generation = self.repr.free_stack.current_generation(slot_idx);
            // SAFETY : F9-D — `slot_idx < S` par invariant chaîne `next[]`
            // (même preuve que dans `acquire` single : le pop Treiber ne
            // sort que des indices valides).
            let ptr = unsafe { self.repr.slot_ptr(slot_idx) };
            // SAFETY : F9-A3 — prefetch hardware advisory (cf. `acquire`).
            unsafe { prefetch_slot(ptr.as_ptr()) };
            // SAFETY : F9-D — mêmes invariants que `acquire` — Slot détient
            // provenance via `ptr`, `pool_state` lié à la région `'p`.
            out[i].write(unsafe {
                mk_slot_reserved(ptr, SS as u16, slot_idx, generation, pool_id, pool_state)
            });
        }
        popped
    }

    /// Bulk release : push N `Slot<Reserved>` en 1 CAS amorti (plan L1116-1125).
    ///
    /// ## Sémantique spécifique : `mem::forget` bypass Drop
    ///
    /// `Slot<Reserved>` a un `Drop` auto-release (blanket `impl<S: SlotState>
    /// Drop` via const `IS_KERNEL_OWNED`, P-a.2.4) — laisser chaque Slot Drop
    /// via l'itération provoquerait N CAS au lieu d'un seul. On consomme donc
    /// chaque Slot via `mem::forget` pour désactiver le Drop per-slot, puis
    /// `PoolFreeStack::bulk_release` fait le push en un seul CAS.
    ///
    /// **Distinction vs `TieredPayloadPool::release_bulk`** : ce dernier prend
    /// des `PayloadLease` (Copy, Drop-less) donc n'a pas besoin de `mem::forget`.
    /// Ne pas copy-paste les deux implémentations sans lire cette docstring.
    ///
    /// ## Split > 256
    ///
    /// L'itérateur peut fournir > 256 slots : on flushe par chunks de 256
    /// (rarissime en pratique — callers typiques `ArrayVec<_, 256>`).
    ///
    /// ## Panic safety
    ///
    /// Si l'itérateur panique mid-loop, les slots déjà `mem::forget`-ed sont
    /// permanentement leakés (ni Drop ni bulk_release). Le pool perd de la
    /// capacité correspondante — non-UB mais définitif. Utiliser des itérateurs
    /// infaillibles (`ArrayVec` / `Vec` / slice iterator) pour éviter ce risque.
    #[inline]
    pub fn release_bulk<I>(&self, slots: I)
    where
        I: IntoIterator<Item = Slot<'p, 'b, Reserved>>,
    {
        let mut idx_buf: [u32; MAX_BULK] = [0; MAX_BULK];
        // §172a.5.1 packed CAS : `bulk_release` exige `(slots, generations)` aligné 1:1
        // pour CAS `(gen, 0) → (gen+1, 0)`. La capture vit côté caller (Slot<Reserved>
        // a une `generation` privée ; accessor `pub(crate) generation()` la révèle).
        let mut gen_buf: [u32; MAX_BULK] = [0; MAX_BULK];
        let mut n: usize = 0;
        for slot in slots {
            if n >= MAX_BULK {
                // Flush batch intermédiaire pour > 256 slots. Safe — Treiber accepte push_bulk répétés.
                // SAFETY : F9-D — `idx_buf[..n]` rempli avec `slot_idx < S`
                // (invariant Slot<Reserved> construit via `acquire` /
                // `acquire_bulk`). `bulk_release` exige offsets init'd,
                // satisfait par la région englobante.
                // §172a.5.1 fix I6 — `release_bulk` est **fire-and-forget**
                // côté API publique : sur watchdog boundary saturation, l'erreur
                // est interceptée localement et le slot saturant + les slots déjà
                // CAS-bumpés du même batch sont leakēs (cf. doc `bulk_release`
                // L488-503 partial-bump-no-push semantique). Le batch suivant
                // (n=0 reset ci-dessous) repart frais — l'erreur ne remonte PAS.
                // §172a.5.1 R5#7 — observabilité batch-level via increment du
                // compteur process-static `WATCHDOG_LEAKED_SLOTS` (1 increment par
                // Err = parité avec la sémantique `Slot::Drop` watchdog A''). Sans
                // ça, le doc-comment promettait une observabilité que le code ne
                // tenait pas (silent bypass). Re-routé via `record_watchdog_leak()`
                // jusqu'à ce que §172a.5.4 introduise un shard-tick API
                // Result-propagating qui surface l'erreur au runtime caller.
                if unsafe {
                    self.repr
                        .free_stack
                        .bulk_release(&idx_buf[..n], &gen_buf[..n])
                }
                .is_err()
                {
                    super::pool_freestack::record_watchdog_leak();
                }
                n = 0;
            }
            idx_buf[n] = slot.slot_idx();
            gen_buf[n] = slot.generation();
            // `mem::forget` bypass Drop auto-release per-slot — le bulk_release ci-dessous
            // fait le push + generation CAS bump en un seul CAS.
            mem::forget(slot);
            n += 1;
        }
        if n > 0 {
            // SAFETY : F9-D — idem, slot_idx < S par invariant Slot<Reserved>.
            // §172a.5.1 fix I6 — fire-and-forget API publique (cf. doc
            // boundary flush ci-dessus).
            // §172a.5.1 R5#7 — increment `WATCHDOG_LEAKED_SLOTS` sur Err
            // (1 par batch saturant) pour parité observabilité avec
            // `Slot::Drop` watchdog A''. Le silent-bypass précédent (`let _ =`)
            // contredisait la promesse doc-comment.
            if unsafe {
                self.repr
                    .free_stack
                    .bulk_release(&idx_buf[..n], &gen_buf[..n])
            }
            .is_err()
            {
                super::pool_freestack::record_watchdog_leak();
            }
        }
    }

    /// Reconstruit `Slot<Borrowed>` depuis un descripteur `RecvPacket` (plan L1148-1161).
    ///
    /// ## Bounds check release-mode
    ///
    /// Accepte un `RecvPacket` externe potentiellement corrompu (kernel bug,
    /// CQE décodé faux). Retourne `None` si :
    /// - `rp.pool_id != self.pool_id` (cross-pool defense-in-depth, 172a.1.7b) ;
    /// - `rp.slot_idx >= S` (OOB) ;
    /// - `rp.len > SS` (payload déborderait le slot) ;
    /// - generation stale (slot relâché depuis la reception — orphan).
    ///
    /// Ce n'est pas un `debug_assert` : la corruption peut survenir en release.
    #[inline]
    #[must_use = "borrow_from_raw retourne None sur descripteur invalide — le caller doit gérer l'orphan"]
    pub fn borrow_from_raw(&self, rp: &RecvPacket) -> Option<Slot<'p, 'b, Borrowed>> {
        // R2-IMP3 — sentinel pool_id=0 reject : RecvPacket zeroed (uninit/struct
        // default) ne doit jamais matcher un pool en service ; le `pool_id` post-init
        // est ≥ 1 (NEXT_POOL_ID.fetch_add depuis 0). Defense-in-depth complémentaire
        // au check `!= self.repr.free_stack.pool_id()` ci-dessous.
        if rp.pool_id == 0 {
            return None;
        }
        // Cross-pool defense-in-depth : rejette un rp d'un autre pool (plan §172a.1.7b).
        // Early-return pour minimiser le coût sur le chemin d'erreur le plus fréquent
        // (wrong-pool > bounds OOB > len oversize) ; le check pool_id est O(1) sans
        // indirection mémoire (lecture `self.repr.free_stack.pool_id()` immutable post-init).
        if rp.pool_id != self.repr.free_stack.pool_id() {
            return None;
        }
        if (rp.slot_idx as usize) >= S {
            return None;
        }
        if rp.len as usize > SS {
            return None;
        }
        // SAFETY : F9-D — bounds `(slot_idx as usize) < S` vérifiées supra ;
        // `slot_ptr` exige exactement cela. Le pointeur vit tant que
        // `&self.repr` vit (= `'p`).
        let ptr = unsafe { self.repr.slot_ptr(rp.slot_idx) };
        // Délégation à `Slot::from_raw_checked` qui fait la validation de generation
        // (AcqRel sur `slot_state[slot_idx]` packed §172a.5.1) et capture `pool_id` en single source of truth.
        Slot::from_raw_checked(
            NonNull::from(&self.repr.free_stack),
            rp.slot_idx,
            rp.generation,
            ptr,
            SS as u16,
            rp.len,
        )
    }

    /// Reconstruit `Slot<Completed>` depuis un CQE backend (plan L1163-1179).
    ///
    /// `pub(crate)` — appelé uniquement par `impl PacketBackend for *` in-crate
    /// (`UringUdp::drain_completions` en P-a.7.1, etc.). Les user-side backends
    /// doivent passer par `PacketBackend::drain_completions` qui encapsule cet
    /// appel.
    ///
    /// ## Bounds check release-mode
    ///
    /// Même rationale que `borrow_from_raw` : kernel/firmware bug, interference.
    /// Retourne `None` si :
    /// - `pool_id != self.pool_id` (cross-pool defense-in-depth, 172a.1.7b) ;
    /// - OOB slot_idx ou len ;
    /// - generation stale.
    ///
    /// Le backend fournit le `pool_id` capturé au moment de la soumission du SQE
    /// (cf. `SubmitQueueState` P-a.7.1) — check symétrique à `borrow_from_raw`.
    #[inline]
    #[must_use = "completed_from_cqe retourne None sur CQE invalide — stats.orphans à incrémenter"]
    pub(crate) fn completed_from_cqe(
        &self,
        pool_id: u32,
        slot_idx: u32,
        expected_gen: u32,
        len: u16,
    ) -> Option<Slot<'p, 'b, Completed>> {
        // R2-IMP3 — sentinel pool_id=0 reject : CQE user_data zeroed (firmware/kernel
        // bug, interference) ne doit jamais matcher un pool en service. Defense-in-depth
        // complémentaire au check cross-pool ci-dessous.
        if pool_id == 0 {
            return None;
        }
        // Cross-pool defense-in-depth : même rationale que borrow_from_raw.
        if pool_id != self.repr.free_stack.pool_id() {
            return None;
        }
        if (slot_idx as usize) >= S {
            return None;
        }
        if len as usize > SS {
            return None;
        }
        // SAFETY : F9-D — `slot_idx < S` vérifié supra (même bound que
        // `slot_ptr`).
        let ptr = unsafe { self.repr.slot_ptr(slot_idx) };
        Slot::from_completion_checked(
            NonNull::from(&self.repr.free_stack),
            slot_idx,
            expected_gen,
            ptr,
            SS as u16,
            len,
        )
    }

    /// §172a.5.7 fix IMP-A9 — test-only generation
    /// preset bridge vers `PoolFreeStack::bench_set_generation` pour exercer
    /// le watchdog A'' wraparound depuis `tests/typestate_boundary.rs`.
    /// Gate identique au backing helper : `#[cfg(any(test, feature = "test-mock"))]`
    /// + `#[doc(hidden)]` + `pub`. Production-side : feature `test-mock` non
    /// activée par défaut, `#[doc(hidden)]` masque la surface API.
    #[cfg(any(test, feature = "test-mock"))]
    #[doc(hidden)]
    #[inline(always)]
    pub fn bench_set_generation(&self, slot_idx: u32, current_gen: u32, target_gen: u32) {
        self.repr
            .free_stack
            .bench_set_generation(slot_idx, current_gen, target_gen);
    }

    /// Capacité totale du pool (nombre de slots). Accessor inline zero-coût.
    #[inline(always)]
    #[must_use]
    pub fn capacity(&self) -> u32 {
        self.repr.free_stack.capacity()
    }

    /// §172.10.2 / §172.10.5 — Backing region (pointer + length) of the
    /// slots payload area. Cold-path accessor consumed by NUMA bind
    /// (`bind_region_to_numa_node`) and THP collapse (`try_collapse_thp`)
    /// post-bind cold-tick wire-ins (saga `F-§172.10.2-shard-numa-wire`,
    /// `F-§172.10.5-thp-collapse-wire`, plan §172.7.5).
    ///
    /// The returned region covers `[[UnsafeCell<MaybeUninit<u8>>; SS]; S]`
    /// = `S * SS` bytes, hugepage-aligned (2 MiB) by construction. The
    /// header fields (`free_stack`, `slot_state`, `next`) are NOT included
    /// — they live earlier in the `PacketPoolRegion` layout and are
    /// touched by every `acquire`/`release` (already on whichever NUMA
    /// node faulted them first, no benefit from `mbind` on the small
    /// header). The slots payload IS the long-lived large region that
    /// THP/NUMA optimisations target.
    ///
    /// `*mut u8` shape mirror of `huge_pages.rs::bind_region_to_numa_node`
    /// + `try_collapse_thp` signatures (sister-shape mirror — caller
    ///   passes the tuple directly without unpacking via `PoolBacking`,
    ///   keeps the call site free of cross-module enum imports).
    ///
    /// # Stability
    ///
    /// Pointer + length stable for the entire lifetime of the underlying
    /// `PacketPoolRegion` (heap allocated once at boot, never reallocated).
    /// Safe to pass to syscalls that retain the address (`mbind`,
    /// `madvise`).
    ///
    /// # Generalist transport applicability
    ///
    /// `(ptr, len)` is the canonical Linux memory-syscall shape — `mbind`,
    /// `madvise`, `mlock2`, `mprotect` all consume it. Any pool exposing a
    /// long-lived contiguous region (HTTP edge proxy connection ring, message
    /// broker page cache, CDN cache shard, trading order-router slab) reuses
    /// the same accessor pattern to feed those primitives.
    #[inline]
    #[must_use]
    pub fn slots_region_raw_parts(&self) -> (*mut u8, usize) {
        // Pointer obtenu via la même arithmétique que `slot_ptr(0)` mais
        // sans `unsafe` (on passe par `as_ptr()` cast `*const _ as *mut _`).
        let base = self.repr.slots_region.slots.as_ptr() as *const u8 as *mut u8;
        let len = S * SS;
        (base, len)
    }
}

/// Construit un `Slot<Reserved>` depuis ses composants bruts.
///
/// # Safety
/// F9-D — Caller garantit :
/// - `ptr` pointe dans la région backing du pool (invariant `slot_ptr(slot_idx < S)`) ;
/// - `pool_state` pointe vers un `PoolFreeStack` vivant pendant `'p` ;
/// - `generation` == `pool_state.as_ref().current_generation(slot_idx)` au moment de la
///   construction ;
/// - `pool_id` == `pool_state.as_ref().pool_id()`.
///
/// Wrapping helper — centralise la construction des champs privés du `Slot`, seul
/// le module `base::slot` y a accès direct. Ici on appelle via la visibilité
/// `pub(crate)` de `Slot`... sauf qu'elle n'existe pas : les champs sont privés au
/// module `slot`. Conséquence : on passe par les constructeurs existants.
#[inline(always)]
unsafe fn mk_slot_reserved<'p, 'b>(
    ptr: NonNull<u8>,
    cap: u16,
    slot_idx: u32,
    generation: u32,
    pool_id: u32,
    pool_state: NonNull<super::pool_freestack::PoolFreeStack>,
) -> Slot<'p, 'b, Reserved> {
    // SAFETY : F9-D — propagée depuis l'appel. `from_reserved_unchecked`
    // (P-a.3.4 helper) établit simplement les champs ; aucune validation de
    // generation (caller doit capturer `generation` fraîche avant l'appel).
    unsafe {
        Slot::<Reserved>::from_reserved_unchecked(
            ptr, cap, slot_idx, generation, pool_id, pool_state,
        )
    }
}

/// Helper cross-arch L1 prefetch — stable MSRV 1.79 (plan L1195-1233).
///
/// ## `x86_64`
///
/// `_mm_prefetch(T0)` stable depuis Rust 1.27. Préfetche L1+L2+L3 ; pas de
/// write-intent explicite stable, mais la première écriture upgrade la cache
/// line E → M sans miss.
///
/// ## `aarch64`
///
/// Inline asm `prfm pldl1strm` stable depuis Rust 1.59. `core::arch::aarch64::__prefetch`
/// est encore `#[unstable(feature = "stdarch_aarch64_prefetch")]` en Rust 1.83 — d'où
/// l'asm direct. `pldl1strm` = Prefetch Memory, Load, L1 cache, streaming one-shot ;
/// NZCV flags non modifiés (pure hint).
///
/// ## Autres archs / miri
///
/// No-op (`let _ = p`). Aucun fallback dégradé — juste zéro prefetch. Sous `miri`,
/// l'inline asm n'est pas supporté (voir <https://github.com/rust-lang/miri/issues/3193>)
/// donc on dégrade à no-op : sans impact sur les invariants Tree Borrows testés, vu
/// que le prefetch est advisory sans load/store visible.
///
/// # Safety
/// F9-A3 — Hardware advisory prefetch : aucun load/store effectif, aucune data
/// race, aucun memory ordering. Intel SDM §4.10.3 et ARM ARM §D8.14 spécifient
/// que les prefetch NE générent PAS de fault ni d'exception, même sur adresse
/// non-mappée. Safe sur n'importe quelle adresse — noop invisible si non-mappé.
// NOTE: visibilité élargie pour benches (mirror-free depuis §13.5 D-fix).
#[doc(hidden)]
#[inline(always)]
pub unsafe fn prefetch_slot(p: *const u8) {
    #[cfg(all(target_arch = "x86_64", not(miri)))]
    {
        // SAFETY : F9-A3 — hardware advisory prefetch, aucun effet sémantique.
        unsafe {
            core::arch::x86_64::_mm_prefetch(p as *const i8, core::arch::x86_64::_MM_HINT_T0);
        }
    }
    #[cfg(all(target_arch = "aarch64", not(miri)))]
    {
        // SAFETY : F9-A3 — hardware advisory `prfm pldl1strm`, jamais fault,
        // NZCV préservés. Options : `nostack` (pas push/pop), `readonly`
        // (pas d'écriture mémoire), `preserves_flags` (NZCV non modifiés).
        // `pure` interdit sans output — `readonly` couvre "no side effects".
        unsafe {
            core::arch::asm!(
                "prfm pldl1strm, [{x}]",
                x = in(reg) p,
                options(nostack, readonly, preserves_flags),
            );
        }
    }
    #[cfg(any(miri, not(any(target_arch = "x86_64", target_arch = "aarch64"))))]
    {
        let _ = p;
    }
}

// ── Compile-time anchors — force monomorphisation sans #[allow(dead_code)] ──
//
// Même pattern que `treiber.rs` / `pool_freestack.rs` / `pool_region.rs`.
//
// Les méthodes de `PacketBufPool` portent les lifetimes `'p, 'b` via l'impl block
// → construire un `fn item` résolu à `'static` est trivialement type-checkable,
// `for<…> fn` HRTB ne matche pas (lifetimes déjà bound à la monomorphisation).
// On utilise donc des fn-pointers sur instanciation `'static` — détecte les
// dérives d'arité / nature générique (nombre de const params, signature),
// pas les dérives de variance (couvertes par les tests unitaires et les
// compile-fail trybuild côté brand).

// Alias type pour satisfaire `clippy::type_complexity` sur les anchors fn pointers.
// Instance concrète `'static, 'static, 4, 32` — arité suffisante pour détecter
// toute dérive de signature (nombre de const params / types d'arguments).
type PbpStatic = PacketBufPool<'static, 'static, 4, 32>;
type ReservedStatic = Slot<'static, 'static, Reserved>;
type BorrowedStatic = Slot<'static, 'static, Borrowed>;
type CompletedStatic = Slot<'static, 'static, Completed>;

const _: fn(&PbpStatic) -> Option<ReservedStatic> = PbpStatic::acquire;
const _: fn(&PbpStatic, &mut [MaybeUninit<ReservedStatic>], usize) -> usize =
    PbpStatic::acquire_bulk;
const _: fn(&PbpStatic, &RecvPacket) -> Option<BorrowedStatic> = PbpStatic::borrow_from_raw;
const _: fn(&PbpStatic, u32, u32, u32, u16) -> Option<CompletedStatic> =
    PbpStatic::completed_from_cqe;
const _: fn(&PbpStatic) -> u32 = PbpStatic::capacity;
const _: unsafe fn(*const u8) = prefetch_slot;

// `release_bulk` : anchor via concrete IntoIterator pour ancrer la monomorphisation.
// Utilise un iterator empty concret (zero alloc).
const _: fn(&PbpStatic, core::iter::Empty<ReservedStatic>) =
    PbpStatic::release_bulk::<core::iter::Empty<ReservedStatic>>;

// ── Tests unitaires ──────────────────────────────────────────────────────

/// ## SAFETY annotations dans ce module de tests
///
/// Deux familles distinctes de sites sans tag F9 explicite :
///
/// - Famille **F9-F primaire** (POD zéroé valide : `AtomicU32`/`AtomicU64`
///   construits à 0, `UnsafeCell<MaybeUninit<T>>` uninit-friendly par
///   construction). Phrasings observés :
///     * `// SAFETY : init mono-threadé, boxed zeroed OK.`
///     * `// SAFETY : init mono-threadés, boxed zeroed OK.` (plurielle)
///     * `// SAFETY : init mono-threadés.` (variante courte)
///     * `// SAFETY : test mono-threadé.`
///     * `// SAFETY : idem.` (rétro-ref à la SAFETY précédente)
///
/// - Famille **F9-D primaire** (MaybeUninit bounded init-read : `acquire_bulk`
///   renvoie `n` et initialise strictement `out[..n]` via `MaybeUninit::write` ;
///   `assume_init_read` lit cette région initialisée bornée). Phrasings :
///     * `// SAFETY : out[..n] initialisés.`
///     * `// SAFETY : out[0..n] initialisé par acquire_bulk.`
///     * `// SAFETY : out[..n] initialisés par acquire_bulk.`
///     * `// SAFETY : `acquire_bulk` a écrit out[..n]. Prend l'ownership.`
///     * `// SAFETY : idem.` (rétro-ref à la SAFETY précédente, même famille)
///
/// Catch-all : toute variante pluriel / « par acquire_bulk » / « a écrit
/// out[..n] » ≡ F9-D primaire si la phrase réfère à `out[..n]`, F9-F
/// primaire si elle réfère à `init` / `boxed zeroed` / `mono-threadé`.
///
/// Commun aux deux familles : **F9-D secondaire** (pointer arithmetic
/// interne borné, `slot_idx < S` garanti par la chaîne d'invariants
/// `acquire_bulk` → `slot_ptr`).
///
/// Exceptions inline (tag F9 explicite) :
/// - `boxed_region` (alloc_zeroed) : **F9-F** explicite.
/// - `prefetch_slot_does_not_crash_on_arbitrary_address` : **F9-A3**
///   (hardware advisory prefetch).
/// - `as_static_pool*` (Box::leak + Box::from_raw) : **F9-D** (single-pool
///   invariant, ptr-arith manual drop).
///
/// Pattern miroir de `mock_backend.rs` L455-472 — évite la saturation
/// boilerplate sur chaque site test.
#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};

    // §172a.5.3 fix C-I3 : `boxed_region` factorisé dans `base::test_support`
    // (mirror-free across udp.rs / pool_facade.rs / pool_region.rs / mock_backend.rs).
    use crate::base::test_support::boxed_region;

    fn addr() -> SocketAddr {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)), 1234)
    }

    // ── acquire single ──────────────────────────────────────────────────

    #[test]
    fn acquire_returns_fresh_slot() {
        let mut region = boxed_region::<4, 32>();
        // SAFETY : init mono-threadé, boxed zeroed OK.
        unsafe { region.init() };
        region.with_brand(|pool| {
            let slot = pool.acquire().expect("pool plein → acquire doit réussir");
            assert_eq!(slot.capacity(), 32, "capacité brute = SS");
            assert!(slot.slot_idx() < 4);
            assert_eq!(slot.pool_id(), region.free_stack.pool_id());
            // Drop auto-release à la fin du scope — pool repasse plein.
        });
    }

    #[test]
    fn acquire_exhausted_returns_none() {
        let mut region = boxed_region::<3, 16>();
        // SAFETY : idem.
        unsafe { region.init() };
        region.with_brand(|pool| {
            let s1 = pool.acquire().expect("slot 1");
            let s2 = pool.acquire().expect("slot 2");
            let s3 = pool.acquire().expect("slot 3");
            assert!(pool.acquire().is_none(), "pool épuisé → None");
            // Forget pour conserver les slots au-delà du check — évite re-push prématuré.
            mem::forget(s1);
            mem::forget(s2);
            mem::forget(s3);
        });
    }

    #[test]
    fn capacity_returns_pool_capacity() {
        let mut region = boxed_region::<8, 16>();
        // SAFETY : idem.
        unsafe { region.init() };
        region.with_brand(|pool| {
            assert_eq!(pool.capacity(), 8);
        });
    }

    // ── acquire_bulk ────────────────────────────────────────────────────

    #[test]
    fn acquire_bulk_less_than_max_returns_requested() {
        let mut region = boxed_region::<8, 32>();
        // SAFETY : idem.
        unsafe { region.init() };
        region.with_brand(|pool| {
            let mut out: [MaybeUninit<Slot<'_, '_, Reserved>>; 3] =
                [const { MaybeUninit::uninit() }; 3];
            let n = pool.acquire_bulk(&mut out, 3);
            assert_eq!(n, 3, "pool plein → 3 slots acquis");
            // Prend ownership des 3 Slots pour Drop explicite (auto-release).
            for slot in out.iter_mut().take(n) {
                // SAFETY : `acquire_bulk` a écrit out[..n]. Prend l'ownership.
                let s = unsafe { slot.assume_init_read() };
                assert!(s.slot_idx() < 8);
                drop(s);
            }
        });
    }

    #[test]
    fn acquire_bulk_clamps_to_out_len() {
        let mut region = boxed_region::<8, 32>();
        // SAFETY : idem.
        unsafe { region.init() };
        region.with_brand(|pool| {
            let mut out: [MaybeUninit<Slot<'_, '_, Reserved>>; 2] =
                [const { MaybeUninit::uninit() }; 2];
            // max=5 > out.len()=2 → clamp à 2 (pas debug_panic, c'est le path normal).
            let n = pool.acquire_bulk(&mut out, 5);
            assert_eq!(n, 2, "clamp par out.len()");
            for slot in out.iter_mut().take(n) {
                // SAFETY : out[..n] initialisés.
                let _ = unsafe { slot.assume_init_read() };
            }
        });
    }

    #[test]
    fn acquire_bulk_zero_max_returns_zero() {
        let mut region = boxed_region::<4, 16>();
        // SAFETY : idem.
        unsafe { region.init() };
        region.with_brand(|pool| {
            let mut out: [MaybeUninit<Slot<'_, '_, Reserved>>; 4] =
                [const { MaybeUninit::uninit() }; 4];
            let n = pool.acquire_bulk(&mut out, 0);
            assert_eq!(n, 0);
        });
    }

    #[test]
    fn acquire_bulk_more_than_available_returns_actual() {
        // Pool a 3 slots, on demande 8 — doit retourner 3 (ce qui est disponible).
        let mut region = boxed_region::<3, 16>();
        // SAFETY : test mono-threadé.
        unsafe { region.init() };
        region.with_brand(|pool| {
            let mut out: [MaybeUninit<Slot<'_, '_, Reserved>>; 8] =
                [const { MaybeUninit::uninit() }; 8];
            let n = pool.acquire_bulk(&mut out, 8); // ask 8, pool has 3
            assert_eq!(n, 3, "partial fill — retourne ce qui est disponible");
            for slot in out.iter_mut().take(n) {
                // SAFETY : out[0..n] initialisé par acquire_bulk.
                let _ = unsafe { slot.assume_init_read() };
            }
        });
    }

    #[test]
    #[cfg(debug_assertions)]
    #[should_panic(expected = "acquire_bulk : max=")]
    fn acquire_bulk_debug_asserts_max_over_256() {
        let mut region = boxed_region::<4, 16>();
        // SAFETY : idem.
        unsafe { region.init() };
        region.with_brand(|pool| {
            let mut out: [MaybeUninit<Slot<'_, '_, Reserved>>; 4] =
                [const { MaybeUninit::uninit() }; 4];
            let _ = pool.acquire_bulk(&mut out, 512);
        });
    }

    // ── release_bulk ────────────────────────────────────────────────────

    #[test]
    fn release_bulk_returns_slots_to_pool() {
        let mut region = boxed_region::<8, 32>();
        // SAFETY : idem.
        unsafe { region.init() };
        region.with_brand(|pool| {
            let mut out: [MaybeUninit<Slot<'_, '_, Reserved>>; 4] =
                [const { MaybeUninit::uninit() }; 4];
            let n = pool.acquire_bulk(&mut out, 4);
            assert_eq!(n, 4);
            // Extrait les Slots → Vec pour release_bulk.
            let mut slots: Vec<Slot<'_, '_, Reserved>> = Vec::with_capacity(n);
            // NOTE: heap alloc — test only, construction d'IntoIterator typé.
            for slot in out.iter_mut().take(n) {
                // SAFETY : out[..n] initialisés par acquire_bulk.
                slots.push(unsafe { slot.assume_init_read() });
            }
            pool.release_bulk(slots);
            // Pool restauré plein : 8 slots disponibles.
            let mut after: [MaybeUninit<Slot<'_, '_, Reserved>>; 8] =
                [const { MaybeUninit::uninit() }; 8];
            let n2 = pool.acquire_bulk(&mut after, 8);
            assert_eq!(n2, 8, "pool restauré à pleine capacité");
            for slot in after.iter_mut().take(n2) {
                // SAFETY : idem.
                let _ = unsafe { slot.assume_init_read() };
            }
        });
    }

    #[test]
    fn release_bulk_bumps_generations() {
        let mut region = boxed_region::<4, 16>();
        // SAFETY : idem.
        unsafe { region.init() };
        // Prend un snapshot des generations avant.
        for i in 0..4u32 {
            assert_eq!(region.free_stack.current_generation(i), 0);
        }
        region.with_brand(|pool| {
            let mut out: [MaybeUninit<Slot<'_, '_, Reserved>>; 4] =
                [const { MaybeUninit::uninit() }; 4];
            let n = pool.acquire_bulk(&mut out, 4);
            assert_eq!(n, 4);
            let mut slots: Vec<Slot<'_, '_, Reserved>> = Vec::with_capacity(n);
            // NOTE: heap alloc — test only.
            for slot in out.iter_mut().take(n) {
                // SAFETY : out[..n] initialisés.
                slots.push(unsafe { slot.assume_init_read() });
            }
            pool.release_bulk(slots);
        });
        // Post-release : toutes les generations bumpées +1.
        for i in 0..4u32 {
            assert_eq!(
                region.free_stack.current_generation(i),
                1,
                "gen[{}] bumpée post release_bulk",
                i
            );
        }
    }

    #[test]
    fn release_bulk_empty_iterator_is_noop() {
        let mut region = boxed_region::<4, 16>();
        // SAFETY : idem.
        unsafe { region.init() };
        region.with_brand(|pool| {
            pool.release_bulk(core::iter::empty::<Slot<'_, '_, Reserved>>());
            // Generations intactes.
            for i in 0..4u32 {
                assert_eq!(region.free_stack.current_generation(i), 0);
            }
        });
    }

    #[test]
    fn release_bulk_flushes_multi_batch_beyond_max_bulk() {
        // MAX_BULK = 256 ; on alloue 300 slots pour franchir le seuil de flush intermédiaire.
        let mut region = boxed_region::<300, 1>();
        // SAFETY : test mono-threadé.
        unsafe { region.init() };
        region.with_brand(|pool| {
            // Acquire all 300 slots.
            let mut slots: Vec<Slot<'_, '_, Reserved>> = Vec::with_capacity(300);
            // NOTE: heap alloc — test only, ArrayVec<300> dépasserait le budget stack (> 4 KiB).
            for _ in 0..300 {
                slots.push(pool.acquire().expect("pool non-exhausted"));
            }
            assert!(pool.acquire().is_none(), "pool drainé post-300");
            // Release via bulk — traverse le chemin multi-flush (300 > 256 déclenche flush intermédiaire).
            pool.release_bulk(slots);
            // Re-acquire 300 post-release_bulk — generations bumpées, tous les slots retournés.
            let mut slots2: Vec<Slot<'_, '_, Reserved>> = Vec::with_capacity(300);
            // NOTE: heap alloc — test only.
            for _ in 0..300 {
                slots2.push(
                    pool.acquire()
                        .expect("pool re-rempli post release_bulk multi-flush"),
                );
            }
            assert!(pool.acquire().is_none());
            drop(slots2);
        });
    }

    /// §172a.5.1 fix C#5 — 2-cycle release_bulk regression : couvre le cas
    /// où `Slot<Reserved>::generation()` capture une valeur > 0 (slots reacquis
    /// post-cycle 1). Les tests existants `release_bulk_returns_slots_to_pool` /
    /// `release_bulk_bumps_generations` utilisent uniquement gen==0 (premier
    /// cycle) ; un bug dans le packed CAS de cycle-2 (`expected = pack_state(>0, 0)`)
    /// passerait silencieusement sous ces tests.
    #[test]
    fn release_bulk_handles_post_first_cycle_generations() {
        let mut region = boxed_region::<2, 16>();
        // SAFETY : test mono-threadé.
        unsafe { region.init() };
        // Cycle 1 : tous les slots gen==0.
        for i in 0..2u32 {
            assert_eq!(region.free_stack.current_generation(i), 0);
        }
        region.with_brand(|pool| {
            // Cycle 1 : acquire + release.
            let s0 = pool.acquire().expect("acquire cycle 1.0");
            let s1 = pool.acquire().expect("acquire cycle 1.1");
            // §172a.5.1 R4 — `[s0, s1]` stack-only via Rust 2021 array IntoIterator
            // (cf. release_bulk<I: IntoIterator>) ; pas d'alloc heap.
            pool.release_bulk([s0, s1]);
        });
        // Post-cycle 1 : les deux gen bumpées à 1 — pré-condition pour le cycle 2.
        for i in 0..2u32 {
            assert_eq!(
                region.free_stack.current_generation(i),
                1,
                "gen[{i}] cycle-1 release"
            );
        }
        region.with_brand(|pool| {
            // Cycle 2 : re-acquire ; les Slot<Reserved> embarquent gen==1 capturée.
            let s0 = pool.acquire().expect("acquire cycle 2.0");
            let s1 = pool.acquire().expect("acquire cycle 2.1");
            assert_eq!(s0.generation(), 1, "Slot.gen post-cycle 1");
            assert_eq!(s1.generation(), 1, "Slot.gen post-cycle 1");
            // release_bulk doit utiliser gen=1 dans `pack_state(1, 0)` comme expected.
            // Si le packed CAS regression-bug forge expected=(0, 0) au lieu de (1, 0),
            // le CAS échoue et un panic assert! release-path ferait sauter le test.
            // §172a.5.1 R4 — `[s0, s1]` stack-only (cf. release_bulk<I: IntoIterator>).
            pool.release_bulk([s0, s1]);
        });
        // Post-cycle 2 : gen bumpées à 2.
        for i in 0..2u32 {
            assert_eq!(
                region.free_stack.current_generation(i),
                2,
                "gen[{i}] cycle-2 release"
            );
        }
    }

    // ── borrow_from_raw ─────────────────────────────────────────────────

    fn raw_packet(pool_id: u32, slot_idx: u32, generation: u32, len: u16) -> RecvPacket {
        RecvPacket {
            from: addr(),
            to: addr(),
            pool_id,
            slot_idx,
            generation,
            local_if_index: None,
            len,
            segment_size: None,
            listener_id: 0,
            ecn: None,
        }
    }

    #[test]
    fn borrow_from_raw_happy_path_returns_slot() {
        let mut region = boxed_region::<4, 32>();
        // SAFETY : idem.
        unsafe { region.init() };
        let pid = region.free_stack.pool_id();
        region.with_brand(|pool| {
            // Capture la generation fresh pre-acquire.
            let gen = region.free_stack.current_generation(2);
            let rp = raw_packet(pid, 2, gen, 16);
            let borrowed = pool.borrow_from_raw(&rp).expect("descripteur valide");
            assert_eq!(borrowed.len(), 16);
            assert_eq!(borrowed.slot_idx(), 2);
            // Drop auto-release — slot 2 restauré.
        });
    }

    #[test]
    fn borrow_from_raw_oob_slot_idx_returns_none() {
        let mut region = boxed_region::<4, 16>();
        // SAFETY : idem.
        unsafe { region.init() };
        let pid = region.free_stack.pool_id();
        region.with_brand(|pool| {
            let rp = raw_packet(pid, 4, 0, 8); // slot_idx >= S
            assert!(pool.borrow_from_raw(&rp).is_none());
            let rp2 = raw_packet(pid, u32::MAX, 0, 8);
            assert!(pool.borrow_from_raw(&rp2).is_none());
        });
    }

    #[test]
    fn borrow_from_raw_len_oversize_returns_none() {
        let mut region = boxed_region::<4, 16>();
        // SAFETY : idem.
        unsafe { region.init() };
        let pid = region.free_stack.pool_id();
        region.with_brand(|pool| {
            let rp = raw_packet(pid, 0, 0, 17); // len > SS
            assert!(pool.borrow_from_raw(&rp).is_none());
        });
    }

    #[test]
    fn borrow_from_raw_stale_gen_returns_none() {
        let mut region = boxed_region::<2, 16>();
        // SAFETY : idem.
        unsafe { region.init() };
        let pid = region.free_stack.pool_id();
        // Capture la generation fresh pre-bump — valeur immuable depuis l'extérieur du
        // closure (assigning-inside a HRTB closure demanderait FnMut + mut ref, overkill).
        let captured_gen = region.free_stack.current_generation(0);
        region.with_brand(|pool| {
            // Force un acquire/release pour bumper slot_state[0].gen → 1 (§172a.5.1).
            let s = pool.acquire().expect("acquire");
            assert_eq!(s.slot_idx(), 1, "LIFO pop tête = capacity-1 = 1");
            let s2 = pool.acquire().expect("acquire 2");
            assert_eq!(s2.slot_idx(), 0);
            drop(s2); // Drop auto-release bump slot_state[0].gen → 1.
            drop(s);
        });
        assert_eq!(region.free_stack.current_generation(0), 1);
        region.with_brand(|pool| {
            // Utilise la generation stale (captured pre-bump).
            let rp = raw_packet(pid, 0, captured_gen, 4);
            assert!(
                pool.borrow_from_raw(&rp).is_none(),
                "stale gen doit être rejetée"
            );
        });
    }

    // ── completed_from_cqe (pub(crate) — test interne) ──────────────────

    #[test]
    fn completed_from_cqe_happy_path() {
        let mut region = boxed_region::<4, 32>();
        // SAFETY : idem.
        unsafe { region.init() };
        let pid = region.free_stack.pool_id();
        region.with_brand(|pool| {
            let gen = region.free_stack.current_generation(1);
            let slot = pool
                .completed_from_cqe(pid, 1, gen, 20)
                .expect("CQE valide → Some");
            assert_eq!(slot.slot_idx(), 1);
            assert_eq!(slot.len(), 20);
        });
    }

    #[test]
    fn completed_from_cqe_oob_returns_none() {
        let mut region = boxed_region::<4, 16>();
        // SAFETY : idem.
        unsafe { region.init() };
        let pid = region.free_stack.pool_id();
        region.with_brand(|pool| {
            assert!(pool.completed_from_cqe(pid, 4, 0, 8).is_none());
            assert!(pool.completed_from_cqe(pid, u32::MAX, 0, 8).is_none());
        });
    }

    #[test]
    fn completed_from_cqe_len_oversize_returns_none() {
        let mut region = boxed_region::<4, 16>();
        // SAFETY : idem.
        unsafe { region.init() };
        let pid = region.free_stack.pool_id();
        region.with_brand(|pool| {
            assert!(pool.completed_from_cqe(pid, 0, 0, 17).is_none());
        });
    }

    #[test]
    fn completed_from_cqe_stale_gen_returns_none() {
        let mut region = boxed_region::<2, 16>();
        // SAFETY : idem.
        unsafe { region.init() };
        let pid = region.free_stack.pool_id();
        region.with_brand(|pool| {
            let s = pool.acquire().expect("acquire");
            let idx = s.slot_idx();
            drop(s); // bump generation → 1.
            assert_eq!(region.free_stack.current_generation(idx), 1);
            // Stale gen = 0.
            assert!(pool.completed_from_cqe(pid, idx, 0, 4).is_none());
            // Fresh gen = 1 — mem::forget pour bypass le Drop synthétique qui,
            // hors chemin acquire/submit/CQE normal, re-pousse un slot déjà en chaîne
            // (slot re-push sur init chain = corruption Treiber). R7 Y1 hardening.
            let completed = pool
                .completed_from_cqe(pid, idx, 1, 4)
                .expect("fresh gen accepted");
            core::mem::forget(completed);
        });
    }

    #[test]
    fn completed_from_cqe_wrong_pool_id_returns_none() {
        // Defense-in-depth cross-pool (172a.1.7b) : CQE avec pool_id étranger rejeté.
        let mut region = boxed_region::<4, 32>();
        // SAFETY : idem.
        unsafe { region.init() };
        let pid = region.free_stack.pool_id();
        let foreign_pid = pid.wrapping_add(1);
        region.with_brand(|pool| {
            let gen = region.free_stack.current_generation(0);
            // Même (slot_idx, gen, len) valides mais pool_id étranger → None.
            assert!(
                pool.completed_from_cqe(foreign_pid, 0, gen, 8).is_none(),
                "CQE cross-pool rejeté par check pool_id"
            );
            // Sanity : avec le bon pool_id, le CQE passe. mem::forget pour
            // bypass le Drop synthétique (slot jamais acquire → re-push = corruption).
            let completed = pool
                .completed_from_cqe(pid, 0, gen, 8)
                .expect("native pool_id accepted");
            core::mem::forget(completed);
        });
    }

    // ── with_brand + as_static_pool ─────────────────────────────────────

    #[test]
    fn with_brand_scoped_access_returns_value() {
        let mut region = boxed_region::<4, 16>();
        // SAFETY : idem.
        unsafe { region.init() };
        let cap = region.with_brand(|pool| pool.capacity());
        assert_eq!(cap, 4);
    }

    #[test]
    fn as_static_pool_roundtrip() {
        let mut region = boxed_region::<4, 32>();
        // SAFETY : idem.
        unsafe { region.init() };
        // Leak la région pour obtenir un `&'static` — déconstruction via
        // `Box::from_raw` à la fin du test pour éviter la fuite permanente.
        let leaked: &'static PacketPoolRegion<4, 32> = Box::leak(region);
        // SAFETY : F9-D — single-pool invariant : le test n'a qu'une région
        // `as_static_pool`. Vit jusqu'à `Box::from_raw` ci-dessous (borrow
        // `'static` OK tant que le Box n'est pas reclaim).
        let pool = unsafe { leaked.as_static_pool() };
        assert_eq!(pool.capacity(), 4);
        let slot = pool.acquire().expect("acquire via as_static_pool");
        assert!(slot.slot_idx() < 4);
        drop(slot);
        // Reprend ownership pour libérer la région.
        // SAFETY : F9-D — `leaked` est le Box leaké au-dessus, aucun autre
        // &'static actif ne l'utilise (le slot a été drop).
        let _reclaim: Box<PacketPoolRegion<4, 32>> =
            unsafe { Box::from_raw(leaked as *const _ as *mut _) };
    }

    // ── pool_id defense-in-depth cross-pool (item 172a.2.14d) ───────────

    /// Deux pools distincts A et B ont des `pool_id` distincts (compteur monotone
    /// `NEXT_POOL_ID`). Un `RecvPacket` fabriqué avec le `pool_id` de A, même
    /// avec `(slot_idx, generation, len)` qui seraient valides pour B, est rejeté
    /// par le check `pool_id` en tête de `borrow_from_raw` — **avant** toute
    /// opération mémoire ou validation de generation.
    ///
    /// Scénario : pool_id(A) != pool_id(B) par construction, descripteur avec
    /// `pool_id = pool_id(A)` injecté dans `B.borrow_from_raw` → `None`.
    ///
    /// Cf. plan §172a.1.7b + §172a.2 Design note L1349-1385 — Option B hybride :
    /// HRTB compile-time (intra-scope) + `pool_id` runtime (cross-thread/pool).
    #[test]
    fn pool_id_cross_pool_rejected_via_pool_id_check() {
        let mut region_a = boxed_region::<2, 16>();
        let mut region_b = boxed_region::<2, 16>();
        // SAFETY : init mono-threadés, boxed zeroed OK.
        unsafe {
            region_a.init();
            region_b.init();
        }
        let pid_a = region_a.free_stack.pool_id();
        let pid_b = region_b.free_stack.pool_id();
        // pool_id distincts — monotone process-local.
        assert_ne!(
            pid_a, pid_b,
            "deux pools initialisés → deux pool_id distincts"
        );
        // Descripteur valide pour A (même gen=0 que B à ce stade) mais marqué pool_id=A.
        // B.borrow_from_raw doit rejeter via le check pool_id en tête de fonction —
        // quel que soit l'état de gen/slot_idx/len.
        region_b.with_brand(|pool_b| {
            let rp_from_a = raw_packet(pid_a, 0, 0, 8);
            assert!(
                pool_b.borrow_from_raw(&rp_from_a).is_none(),
                "descripteur cross-pool rejeté par check pool_id (172a.1.7b)"
            );
            // Sanity : un descripteur marqué pool_id=B avec mêmes (slot_idx, gen, len) passe.
            // mem::forget pour bypass le Drop synthétique (slot 0 jamais acquire → re-push
            // sur init chain = corruption Treiber). R7 Y1 hardening.
            let rp_native = raw_packet(pid_b, 0, 0, 8);
            let borrowed = pool_b
                .borrow_from_raw(&rp_native)
                .expect("native pool_id accepted");
            core::mem::forget(borrowed);
        });
    }

    /// Variante `as_static_pool` du test cross-pool : deux régions leakées en
    /// `&'static`, accédées via le chemin unsafe `as_static_pool` (tokio/worker
    /// pattern) — même défense-en-profondeur, même `pool_id` runtime check.
    /// Complète la version `with_brand` ci-dessus qui couvre le chemin HRTB.
    #[test]
    fn as_static_pool_cross_pool_defended_by_pool_id() {
        let mut region_a = boxed_region::<2, 16>();
        let mut region_b = boxed_region::<2, 16>();
        // SAFETY : init mono-threadés.
        unsafe {
            region_a.init();
            region_b.init();
        }
        // Leak pour obtenir `&'static` — réclamé en fin de test.
        let leaked_a: &'static PacketPoolRegion<2, 16> = Box::leak(region_a);
        let leaked_b: &'static PacketPoolRegion<2, 16> = Box::leak(region_b);
        let pid_a = leaked_a.free_stack.pool_id();
        let pid_b = leaked_b.free_stack.pool_id();
        assert_ne!(pid_a, pid_b);
        // SAFETY : F9-D — single-pool invariant par région : deux régions
        // distinctes OK (chacune son propre `as_static_pool`).
        let pool_a = unsafe { leaked_a.as_static_pool() };
        let pool_b = unsafe { leaked_b.as_static_pool() };
        // Descripteur fabriqué depuis A (pid_a), injecté dans B → None.
        let rp_from_a = RecvPacket {
            from: addr(),
            to: addr(),
            pool_id: pid_a,
            slot_idx: 0,
            generation: 0,
            local_if_index: None,
            len: 8,
            segment_size: None,
            listener_id: 0,
            ecn: None,
        };
        assert!(
            pool_b.borrow_from_raw(&rp_from_a).is_none(),
            "as_static_pool : descripteur cross-pool rejeté via pool_id"
        );
        // Sanity inverse : A accepte son propre descripteur. mem::forget pour
        // bypass le Drop synthétique (slot 0 jamais acquire = corruption init chain).
        // R7 Y1 hardening.
        let borrowed_a = pool_a
            .borrow_from_raw(&rp_from_a)
            .expect("native pool_id accepted");
        core::mem::forget(borrowed_a);
        // Reclaim des deux régions leakées pour éviter la fuite permanente.
        // SAFETY : F9-D — les Slot<Borrowed> synthétiques ci-dessus ont été
        // mem::forget'd → aucun &'static actif, aucun drop en attente.
        let _reclaim_a: Box<PacketPoolRegion<2, 16>> =
            unsafe { Box::from_raw(leaked_a as *const _ as *mut _) };
        // SAFETY : F9-D — idem pour leaked_b (seconde région jumelle).
        let _reclaim_b: Box<PacketPoolRegion<2, 16>> =
            unsafe { Box::from_raw(leaked_b as *const _ as *mut _) };
    }

    // ── prefetch_slot ───────────────────────────────────────────────────

    // R3 hardening (7-review) : compile-assert Send + Sync sur PacketBufPool.
    // Auto-dérivation actuelle OK ; ce garde-fou casse le build si un field
    // `!Send`/`!Sync` est introduit (régression silencieuse `as_static_pool`).
    const _: fn() = || {
        fn assert_send<T: Send>() {}
        fn assert_sync<T: Sync>() {}
        assert_send::<super::PacketBufPool<'static, 'static, 1, 1>>();
        assert_sync::<super::PacketBufPool<'static, 'static, 1, 1>>();
    };

    #[test]
    fn prefetch_slot_does_not_crash_on_arbitrary_address() {
        // Adresses valides (pointe vers un buffer local) + adresses arbitraires
        // (mappées ou non). Prefetch est advisory — aucun fault attendu.
        let buf = [0u8; 64];
        // SAFETY : F9-A3 — prefetch safe même sur adresse non-mappée (doc).
        unsafe {
            prefetch_slot(buf.as_ptr());
            prefetch_slot(buf.as_ptr().add(32));
            // Adresse probablement non-mappée — advisory, aucun effet.
            prefetch_slot(0xDEAD_BEEF_usize as *const u8);
        }
    }

    // ── §172.10.5 / §172.7.5 — is_demand_paged discriminant ─────────────

    /// §172.10.5 / §172.7.5 — Default `from_region` constructor sets
    /// `is_demand_paged = true` (Boxed / global allocator path = 4 KB
    /// demand-paged pages, eligible for `madvise(MADV_COLLAPSE)`). Sister
    /// to the THP collapse Gate 4 contract.
    #[test]
    fn from_region_default_marks_slots_demand_paged() {
        let mut region = boxed_region::<2, 16>();
        // SAFETY : test mono-threadé, boxed zeroed OK avant init.
        unsafe { region.init() };
        region.with_brand(|pool| {
            assert!(
                pool.is_demand_paged_slots(),
                "Boxed/from_region path must be tagged demand-paged"
            );
        });
    }

    /// §172.10.5 / §172.7.5 — `from_region_with_kind(_, false)` (HugePage
    /// backing path via `PoolRegionHandle::with_brand` → `RegionBacking::Mmap`)
    /// sets `is_demand_paged = false` so Gate 4 of `maybe_collapse_thp`
    /// skips the syscall (collapse is no-op on already-promoted hugepage
    /// kernel mappings).
    #[test]
    fn from_region_with_kind_hugepage_is_not_demand_paged() {
        let mut region = boxed_region::<2, 16>();
        // SAFETY : idem.
        unsafe { region.init() };
        // Construction directe via le constructeur `from_region_with_kind`
        // (pub(crate) — accessible via `use super::*`). On simule ici la
        // discipline de `PoolRegionHandle::with_brand` Mmap variant : pass
        // `is_demand_paged = false`.
        let pool = PacketBufPool::<'_, '_, 2, 16>::from_region_with_kind(&region, false);
        assert!(
            !pool.is_demand_paged_slots(),
            "from_region_with_kind(_, false) must mark slots as hugepage-backed"
        );
    }
}
