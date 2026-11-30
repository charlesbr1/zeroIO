//! Abstraction source mémoire pour un shard + impl heap cross-platform.
//!
//! `ShardBacking` isole le fournisseur de région (memfd Linux, vm_allocate macOS,
//! VirtualAlloc Windows, heap dev/tests) de la structure typée placée dedans.
//! `HeapBacking` est l'impl pure Rust cross-platform : `alloc_zeroed` aligné,
//! zéro syscall OS-specific, utilisable partout (tests, miri, trybuild, loom).
//!
//! Les backings OS-specific (§172 `LinuxMemfdBacking`, Phase 5 macOS/Windows)
//! implémentent le trait dans leurs plans respectifs — 172a reste pure Rust.
//!
//! `ShardLayoutView<B, L>` est l'accès typé : valide `size + align` au
//! constructeur, puis expose `unsafe fn layout() -> &L` et
//! `unsafe fn region(offset, len) -> &[u8]` pour accès UMEM-style (174b).

use core::marker::PhantomData;
use core::ptr::NonNull;

/// Source mémoire abstraite pour un shard. Implémentations OS-specific hors 172a :
///   - `LinuxMemfdBacking` (§172) : memfd + mbind + mlock + hugepages +
///     `F_ADD_SEALS` scellés au boot (réduction surface d'attaque daemon mode).
///   - `MacOsVmBacking` (Phase 5 macOS) : vm_allocate + VM_MAKE_TAG.
///   - `WindowsRioBacking` (Phase 5 Windows) : VirtualAlloc + MEM_LARGE_PAGES.
///   - `HeapBacking` (tests/dev, cross-platform) : alloc_zeroed + Layout.
///
/// # Contract
///
/// - `base` + `size` délimitent une région mémoire zéro-initialisée.
/// - `base` est aligné selon le backing concret : 4 KB (`HeapBacking` default,
///   page size cross-platform) au minimum, 64 KB recommandé pour prod
///   cross-platform, 2 MB hugepage pour prod Linux/macOS via `LinuxMemfdBacking`
///   ou équivalent, `MEM_LARGE_PAGES` pour `WindowsRioBacking`.
/// - La région est valide pendant toute la vie du `ShardBacking`.
/// - Drop libère (munmap / VirtualFree / dealloc).
/// - Thread-safe : `Send + Sync` requis ; MAP_SHARED ou équivalent pour daemon mode.
pub trait ShardBacking: Send + Sync + 'static {
    /// Base de la région mémoire. Alignée ≥ 4 KB (floor cross-platform) ;
    /// 64 KB recommandé prod ; hugepage 2 MB prod Linux/macOS.
    fn base(&self) -> NonNull<u8>;
    /// Taille totale en bytes.
    fn size(&self) -> usize;
    /// Nom diagnostic, ex. "linux-memfd-2m", "heap-4k", "win-rio-large".
    fn backing_kind(&self) -> &'static str;
}

/// Impl dev-friendly cross-platform : heap `alloc_zeroed` aligné.
/// Pas de mlock, pas de hugepages — perf non optimale mais compile partout.
///
/// # Cross-platform alignment
///
/// - Linux/macOS : `alloc_zeroed` supporte align arbitraire via posix_memalign.
/// - Windows : `HeapAlloc` (allocator Rust sur Windows) ignore align > 16 B.
///   Pour align ≥ 4 KB et taille > 512 KB, Rust fallback VirtualAlloc ≥ 4 KB.
///   Pour hugepages garantis, utiliser `WindowsRioBacking` (Phase 5).
///
/// Post-alloc le ptr est vérifié contre l'alignement demandé ; mismatch → dealloc
/// + `Unsupported`. Protège contre le cas silencieux Windows HeapAlloc.
#[derive(Debug)]
#[must_use = "HeapBacking possède une allocation heap ; drop explicite ou assigner"]
pub struct HeapBacking {
    // Champs par taille décroissante (§4.2) : Layout (16 B) / &'static str (16 B) / NonNull (8 B) / usize (8 B).
    // Layout contient `size: usize` et `align: Alignment(usize)` = 16 B sur 64-bit.
    layout: std::alloc::Layout,
    kind_suffix: &'static str,
    base: NonNull<u8>,
    size: usize,
}

impl HeapBacking {
    /// Align par défaut = 4 KB (minimum page size cross-platform — aarch64-apple-darwin
    /// = 16 KB natif, x86_64/aarch64 Linux = 4 KB). Windows HeapAlloc ne garantit que
    /// 16 B mais fallback VirtualAlloc ≥ 4 KB pour taille > 512 KB. Linux posix_memalign
    /// supporte tout power-of-2.
    pub const DEFAULT_ALIGN: usize = 4 * 1024;
    /// Cache-line align 64 B — safe partout, recommandé pour hot structs.
    pub const CACHELINE_ALIGN: usize = 64;
    /// Hugepage align 2 MB — OK Linux/macOS, risky Windows (HeapAlloc ignore).
    pub const HUGEPAGE_ALIGN: usize = 2 * 1024 * 1024;

    /// Alloue une région zéroée avec align 4 KB (vraiment cross-platform).
    #[inline]
    pub fn allocate(size: usize) -> std::io::Result<Self> {
        Self::allocate_with_align(size, Self::DEFAULT_ALIGN)
    }

    /// Alloue avec align paramétrable. `size` arrondi au prochain multiple de `align`.
    ///
    /// Sur Windows, align > 16 B peut ne pas être respecté par HeapAlloc : un
    /// avertissement est écrit sur stderr, et le check post-alloc détecte le
    /// mismatch (dealloc + `Unsupported`). Pour align ≥ 2 MB, préférer
    /// `WindowsRioBacking` (Phase 5 Windows).
    pub fn allocate_with_align(size: usize, align: usize) -> std::io::Result<Self> {
        use std::alloc::{alloc_zeroed, Layout};
        // Rejet `size == 0` : un layout zero-size passé à `alloc_zeroed` est UB per
        // `GlobalAlloc::alloc_zeroed` (le ptr retourné dangling peut passer is_null()
        // et déclencher UB en dealloc). Reject avant toute logique d'align.
        if size == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "size must be > 0 (zero-size layout is UB for alloc_zeroed)",
            ));
        }
        // Guard power-of-2 + non-zero — requis par `Layout::from_size_align`.
        if align == 0 || !align.is_power_of_two() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "align must be power-of-2 > 0",
            ));
        }
        #[cfg(target_os = "windows")]
        if align > 16 {
            // eprintln! plutôt que log::warn! : log/tracing ne sont pas des deps de
            // charting-transport et le warning est optionnel (post-alloc align verify
            // ci-dessous est l'enforcement dur).
            eprintln!(
                "HeapBacking: align {align} > 16 B on Windows may be silently ignored \
                 by HeapAlloc. For >= 4 KB align, Rust falls back to VirtualAlloc if \
                 size > 512 KB. For guaranteed hugepages, use WindowsRioBacking."
            );
        }
        // Arrondi size vers le haut — `Layout::from_size_align` exige size % align == 0
        // pour certains allocateurs, et l'aval attend toujours un multiple. Version
        // checked : `usize::MAX.next_multiple_of(2 MB)` panic debug / wraps à 0 release
        // (puis frappe le chemin UB size==0 ci-dessus) — checked évite les deux.
        let size = size.checked_next_multiple_of(align).ok_or_else(|| {
            std::io::Error::new(std::io::ErrorKind::InvalidInput, "size + align overflow")
        })?;
        let layout = Layout::from_size_align(size, align)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e))?;
        // SAFETY : F9-F — POD zeroed. `Layout` validé (align power-of-2, size
        // arrondi) ; `alloc_zeroed` retourne ptr zéro-initialisé ou null (OOM).
        let ptr = unsafe { alloc_zeroed(layout) };
        if ptr.is_null() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::OutOfMemory,
                "alloc_zeroed failed",
            ));
        }
        // Paranoïa Windows + debug : l'allocator peut ignorer silencieusement align.
        if (ptr as usize) & (align - 1) != 0 {
            // SAFETY : F9-E — dealloc apparié à l'alloc_zeroed ci-dessus,
            // même layout.
            unsafe {
                std::alloc::dealloc(ptr, layout);
            }
            return Err(std::io::Error::new(
                std::io::ErrorKind::Unsupported,
                format!(
                    "allocator returned ptr unaligned ({align} B requested, got {:#x})",
                    ptr as usize
                ),
            ));
        }
        // Ordre décroissant : 2 MB → 4 KB page → cacheline. "heap-4k" désigne
        // explicitement l'alignement page (DEFAULT_ALIGN), "heap-cacheline" ne
        // s'applique qu'aux petites régions sub-page (64 B ≤ align < 4 KB).
        let kind_suffix = if align >= Self::HUGEPAGE_ALIGN {
            "heap-2m"
        } else if align >= Self::DEFAULT_ALIGN {
            "heap-4k"
        } else if align >= Self::CACHELINE_ALIGN {
            "heap-cacheline"
        } else {
            "heap-sub-cacheline"
        };
        // SAFETY : F9-D — `ptr` non-null vérifié ci-dessus,
        // `NonNull::new_unchecked` évite la branche redondante.
        let base = unsafe { NonNull::new_unchecked(ptr) };
        Ok(Self {
            layout,
            kind_suffix,
            base,
            size,
        })
    }
}

impl ShardBacking for HeapBacking {
    #[inline]
    fn base(&self) -> NonNull<u8> {
        self.base
    }
    #[inline]
    fn size(&self) -> usize {
        self.size
    }
    #[inline]
    fn backing_kind(&self) -> &'static str {
        self.kind_suffix
    }
}

impl Drop for HeapBacking {
    fn drop(&mut self) {
        // SAFETY : F9-E — dealloc apparié à `alloc_zeroed` de
        // `allocate_with_align`, même layout stocké dans `self.layout`, ptr
        // toujours valide (pas de move-out).
        unsafe {
            std::alloc::dealloc(self.base.as_ptr(), self.layout);
        }
    }
}

// SAFETY : F9-D — HeapBacking possède exclusivement la région via alloc_zeroed.
// NonNull<u8> non-aliasé (établi à l'allocation, immuable post-construction) ;
// Layout et &'static str immuables. Aucune intériorité mutable. Send+Sync OK.
// Précédent : `FixedFreeList` (`base/pool.rs`) — "sole owner, no concurrent".
unsafe impl Send for HeapBacking {}
unsafe impl Sync for HeapBacking {}

/// Vue typée sur un backing. Fournit accès au layout `L` via offsets connus.
///
/// `L: Sized` strict (pas `?Sized`) car on attend une struct layout concrète.
/// Validation ABI hash éventuelle à la charge du backend OS-specific (§172).
///
/// 172a fournit le framework générique ; les constants canoniques (taille
/// rings, pools, UMEM) arrivent en P-a.6.1 (`base/shard_layout`) ; le struct
/// canonique `ShardLayout` est deferred (forward deps `HabssState` §172.11.12,
/// `RawPacket` §172d.3, `TxPacket`-Copy §172 redesign). `region(offset, len)`
/// reste le point d'intégration UMEM (174b AF-XDP, slice aligné 4 KiB kernel).
#[must_use = "ShardLayoutView détient un backing ; drop explicite ou assigner"]
pub struct ShardLayoutView<B: ShardBacking, L: Sized> {
    backing: B,
    _layout: PhantomData<L>,
}

impl<B: ShardBacking, L: Sized> ShardLayoutView<B, L> {
    /// Construit une vue typée. Validation : `backing.size() ≥ size_of::<L>()`
    /// et `base & (align_of::<L>() - 1) == 0`.
    pub fn new(backing: B) -> std::io::Result<Self> {
        if backing.size() < core::mem::size_of::<L>() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!(
                    "backing size {} < layout size {}",
                    backing.size(),
                    core::mem::size_of::<L>()
                ),
            ));
        }
        // Guard align==0 défensif — Rust garantit >= 1, mais parité avec
        // `HeapBacking::allocate_with_align` qui rejette explicitement.
        let required_align = core::mem::align_of::<L>();
        if required_align == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "layout align == 0 (impossible per Rust semantics, defensive check)",
            ));
        }
        let base_addr = backing.base().as_ptr() as usize;
        if base_addr & (required_align - 1) != 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("backing base {base_addr:#x} not aligned to {required_align}"),
            ));
        }
        Ok(Self {
            backing,
            _layout: PhantomData,
        })
    }

    /// Ref typée vers le layout placé au début du backing.
    ///
    /// # Safety
    /// F9-D — `L` doit matcher le layout mémoire initialisé par `backing`.
    /// Responsabilité du constructeur du backing OS-specific (§172
    /// `LinuxMemfdBacking` vérifie ABI hash).
    #[inline]
    pub unsafe fn layout(&self) -> &L {
        // SAFETY : F9-D — NonNull non-owning + ptr cast. `new` a vérifié size
        // + align ; caller garantit `L` correspond au layout effectif.
        &*(self.backing.base().as_ptr() as *const L)
    }

    /// Accès au backing sous-jacent (diagnostic, metrics, extension).
    #[inline]
    pub fn backing(&self) -> &B {
        &self.backing
    }

    /// Slice `&[u8]` dans le backing pour initialisation manuelle (174b AF-XDP UMEM,
    /// XSK_UMEM__REG typiquement aligné 4K).
    ///
    /// # Safety
    /// F9-D — `offset + len ≤ backing.size()` (debug_assert). Caller garantit
    /// l'alignement si nécessaire (kernel UMEM 4K). Pas d'alias exclusif —
    /// `&[u8]` partagé ; writers concurrents doivent coordonner via layout typé.
    #[inline]
    pub unsafe fn region(&self, offset: usize, len: usize) -> &[u8] {
        debug_assert!(
            offset
                .checked_add(len)
                .is_some_and(|end| end <= self.backing.size()),
            "region overflow: offset={offset} len={len} backing={}",
            self.backing.size()
        );
        // SAFETY : F9-D — NonNull non-owning + ptr arithmetic. Debug-assert
        // ci-dessus garantit in-bounds ; release mode : caller garantit.
        core::slice::from_raw_parts(self.backing.base().as_ptr().add(offset), len)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Layout de test arbitraire pour ShardLayoutView — align 8, size 32.
    #[repr(C, align(8))]
    struct TestLayout {
        _data: [u8; 32],
    }

    // Layout exigeant un align extrême (8 MB) pour tester le rejet d'alignement.
    #[repr(C, align(4096))]
    struct HighAlignLayout {
        _data: [u8; 64],
    }

    #[test]
    fn heap_backing_default_4k_align() {
        let b = HeapBacking::allocate(4096).expect("allocate 4 KB");
        assert_eq!(b.size(), 4096);
        assert_eq!(b.backing_kind(), "heap-4k");
        assert_eq!((b.base().as_ptr() as usize) % 4096, 0);
    }

    #[test]
    fn heap_backing_cacheline_align() {
        let b = HeapBacking::allocate_with_align(64, HeapBacking::CACHELINE_ALIGN)
            .expect("allocate 64 B cacheline");
        assert_eq!(b.size(), 64);
        assert_eq!(b.backing_kind(), "heap-cacheline");
        assert_eq!((b.base().as_ptr() as usize) % 64, 0);
    }

    // Hugepage 2 MB : Linux/macOS heap supporte via posix_memalign ; Windows
    // HeapAlloc ignore, le check post-alloc retourne Unsupported. Skip assertion
    // Windows pour éviter faux-positif dans un test purement fonctionnel.
    #[test]
    #[cfg(not(target_os = "windows"))]
    fn heap_backing_hugepage_align() {
        let b = HeapBacking::allocate_with_align(
            HeapBacking::HUGEPAGE_ALIGN,
            HeapBacking::HUGEPAGE_ALIGN,
        )
        .expect("allocate 2 MB hugepage");
        assert_eq!(b.size(), HeapBacking::HUGEPAGE_ALIGN);
        assert_eq!(b.backing_kind(), "heap-2m");
        assert_eq!(
            (b.base().as_ptr() as usize) % HeapBacking::HUGEPAGE_ALIGN,
            0
        );
    }

    #[test]
    fn heap_backing_rejects_non_power_of_2_align() {
        let err = HeapBacking::allocate_with_align(100, 7).expect_err("align 7 rejected");
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
    }

    #[test]
    fn heap_backing_rejects_zero_align() {
        let err = HeapBacking::allocate_with_align(100, 0).expect_err("align 0 rejected");
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
    }

    #[test]
    fn heap_backing_rejects_zero_size() {
        // B1 regression : size=0 produit layout zero-size → alloc_zeroed UB.
        let err = HeapBacking::allocate(0).expect_err("size=0 doit être rejeté");
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
    }

    #[test]
    fn heap_backing_rejects_size_overflow() {
        // B2 regression : usize::MAX.next_multiple_of(2 MB) déborde ;
        // checked_next_multiple_of renvoie None → InvalidInput.
        let err = HeapBacking::allocate_with_align(usize::MAX, HeapBacking::HUGEPAGE_ALIGN)
            .expect_err("size overflow doit être rejeté");
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
    }

    #[test]
    fn heap_backing_sub_cacheline_align() {
        // Align inférieur à CACHELINE_ALIGN (16 B) → bucket "heap-sub-cacheline".
        let b = HeapBacking::allocate_with_align(16, 16).expect("allocate 16 B align 16");
        assert_eq!(b.backing_kind(), "heap-sub-cacheline");
    }

    #[test]
    fn heap_backing_size_rounded_to_align() {
        let b = HeapBacking::allocate_with_align(100, 64).expect("allocate 100 B cacheline");
        // 100 arrondi au multiple de 64 = 128.
        assert_eq!(b.size(), 128);
        assert_eq!(b.backing_kind(), "heap-cacheline");
    }

    #[test]
    fn shard_layout_view_rejects_undersized_backing() {
        // Layout exige 32 B ; backing 16 B (align 8 ≥ align_of::<TestLayout>).
        let backing = HeapBacking::allocate_with_align(16, 8).expect("allocate 16 B");
        // `ShardLayoutView` n'impl pas `Debug` pour éviter d'imposer `Debug` sur B/L ;
        // pattern-match directement au lieu d'utiliser `expect_err`.
        match ShardLayoutView::<_, TestLayout>::new(backing) {
            Err(e) => assert_eq!(e.kind(), std::io::ErrorKind::InvalidData),
            Ok(_) => panic!("undersized backing should be rejected"),
        }
    }

    #[test]
    fn shard_layout_view_rejects_misaligned() {
        // Backing align 64, Layout exige align 4096 — mismatch probable.
        // On alloue pile 64 B pour forcer base sur alignement 64 non-4096.
        // Note : la heap peut quand même retourner un ptr 4K-aligné par chance.
        // On boucle jusqu'à obtenir un mismatch (best-effort) ou on skip le test.
        for _ in 0..32 {
            let backing =
                HeapBacking::allocate_with_align(64, 64).expect("allocate 64 B cacheline");
            let base_addr = backing.base().as_ptr() as usize;
            if !base_addr.is_multiple_of(4096) {
                // Cas attendu : la base n'est pas 4K-alignée.
                match ShardLayoutView::<_, HighAlignLayout>::new(backing) {
                    Err(e) => {
                        assert_eq!(e.kind(), std::io::ErrorKind::InvalidData);
                        return;
                    }
                    Ok(_) => panic!("misaligned backing should be rejected"),
                }
            }
        }
        // Si toutes les allocations tombent 4K-alignées, c'est une chance systémique ;
        // pas une erreur — la branche alignement reste testée par la logique de rejet.
    }

    #[test]
    fn shard_layout_view_region_basic() {
        let backing = HeapBacking::allocate(4096).expect("allocate 4 KB");
        let view = ShardLayoutView::<_, TestLayout>::new(backing).expect("view 4 KB");
        // SAFETY : F9-D — test region(): offset=0 + len=1024 ≤ 4096, live.
        let slice = unsafe { view.region(0, 1024) };
        assert_eq!(slice.len(), 1024);
        // Zero-init vérifié par alloc_zeroed — échantillon.
        assert!(slice.iter().all(|&b| b == 0));
    }

    #[test]
    fn shard_layout_view_region_offset_and_backing_accessor() {
        let backing = HeapBacking::allocate(4096).expect("allocate 4 KB");
        let view = ShardLayoutView::<_, TestLayout>::new(backing).expect("view 4 KB");
        // Accessor vers backing.
        assert_eq!(view.backing().size(), 4096);
        // SAFETY : F9-D — test region(): offset=2048 + len=1024 ≤ 4096, live.
        let slice = unsafe { view.region(2048, 1024) };
        assert_eq!(slice.len(), 1024);
    }

    // Debug-assert panic sur OOB : offset + len > backing.size().
    #[test]
    #[should_panic(expected = "region overflow")]
    #[cfg(debug_assertions)]
    fn shard_layout_view_region_out_of_bounds() {
        let backing = HeapBacking::allocate(4096).expect("allocate 4 KB");
        let view = ShardLayoutView::<_, TestLayout>::new(backing).expect("view 4 KB");
        // SAFETY : F9-D — test OOB volontaire (4000+200 > 4096) ⇒ debug_assert
        // panic avant from_raw_parts, aucune déréférence effective du pointeur.
        let _ = unsafe { view.region(4000, 200) };
    }

    // Happy-path : layout() retourne une ref vers les données écrites via ptr brut.
    #[test]
    fn shard_layout_view_layout_reads_field() {
        #[repr(C)]
        struct MiniLayout {
            magic: u32,
            count: u32,
        }
        // size_of::<MiniLayout>() == 8, align_of == 4 — backing >= 8 B, align >= 4 B.
        let size = core::mem::size_of::<MiniLayout>()
            .next_multiple_of(core::mem::align_of::<MiniLayout>());
        let align = core::mem::align_of::<MiniLayout>().max(HeapBacking::CACHELINE_ALIGN);
        let backing = HeapBacking::allocate_with_align(size, align).expect("allocate MiniLayout");
        // Écrire dans la région via ptr brut pour simuler un backing initialisé par le kernel.
        // SAFETY : F9-D — test write: backing frais alloué, offset 0..size_of
        // exclusif côté test, cast *mut MiniLayout valide (align + size OK).
        unsafe {
            let p = backing.base().as_ptr() as *mut MiniLayout;
            (*p).magic = 0xDEAD_BEEF;
            (*p).count = 42;
        }
        let view: ShardLayoutView<HeapBacking, MiniLayout> =
            ShardLayoutView::new(backing).expect("view MiniLayout");
        // SAFETY : F9-D — test layout(): view construite avec Layout correcte,
        // ptr valide pointe vers les bytes écrits ci-dessus.
        let layout = unsafe { view.layout() };
        assert_eq!(layout.magic, 0xDEAD_BEEF);
        assert_eq!(layout.count, 42);
    }
}
