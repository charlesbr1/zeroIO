//! `ShardLayout` canonique — constants ABI-load-bearing (P-a.6.1).
//!
//! Ce module publie les huit constants qui figent les dimensions mémoire du
//! layout shard partagé cross-plan : `RING_CAPACITY`, tailles de pools packet
//! et payload, et dimensions UMEM pour AF-XDP (174b). Les constants sont
//! **ABI-load-bearing** — un changement de valeur casse le handshake abi_hash
//! 172d.4 (daemon ↔ client) et compte comme release major per plan §172a.
//!
//! ## Scope P-a.6.1 (landed)
//!
//! - Huit `pub const` autonomes (aucune forward dep).
//! - `RING_CAPACITY` dérivé puissance-de-2 de `RING_LOG2_CAPACITY` (consommé par
//!   `SpscRingRepr<_, N>` / `MpscRingRepr<_, N>` quand le struct canonique
//!   atterrira).
//! - Sanity compile-asserts : puissance-de-2 pour `RING_CAPACITY`,
//!   `PACKET_POOL_SLOTS`, `PAYLOAD_POOL_SLOTS`, `UMEM_FRAME_COUNT` ; multiples
//!   de 64 pour `PACKET_SLOT_SIZE`, `PAYLOAD_SLOT_SIZE`, `UMEM_FRAME_SIZE`.
//!
//! ## Scope déféré : `ShardLayout` struct concret
//!
//! Le struct canonique `ShardLayout` (plan `PLAN-STEP172a-FOUNDATIONS-SOTA.md`
//! L2240-2282) **n'est pas livré dans P-a.6.1** parce que trois de ses champs
//! dépendent de modules 172/172d non encore présents :
//!
//! | Champ                               | Type            | Module forward-dep |
//! |-------------------------------------|-----------------|--------------------|
//! | `habss_rx_state` / `habss_tx_state` | `HabssState`    | §172.11.12         |
//! | `rx_ring` slot                      | `RawPacket`     | §172d.3            |
//! | `tx_ring` slot                      | `TxPacket`-Copy | §172 redesign      |
//!
//! `TxCompletion` (listé dans le plan §172a.3 type dependencies table) **existe déjà** —
//! `crate::base::io_types::TxCompletion` est `pub`, `Copy`, 16 B, utilisable
//! sans attente.
//!
//! Cependant, le plan (§172a.3 ShardLayout V3 spec) énonce explicitement
//! « constants freeze = release major » : landing un **partial** `ShardLayout`
//! (header + wakeup + pools + `completion_ring` + `umem_region` sans HABSS/RX/TX)
//! entraînerait un premier
//! `abi_hash` publiable, puis un second différent lorsque les 3 fields arrivent
//! — **double breaking change** alors qu'aucun consommateur n'est encore bound.
//!
//! La règle §4.1 du quality bar interdit les placeholders / `todo!()` / types
//! stub. Le choix P-a.6.1 est **skip-with-rationale** plutôt que scaffold
//! partiel divergent du canonique. Le struct `ShardLayout` atterrira en une
//! seule livraison finale lorsque les trois forward deps landent
//! (target P-step hors 172a, probablement 172.12.x après 172d.3 +
//! 172.11.12 + 172 TxPacket-Copy redesign).
//!
//! ## Consommateurs immédiats des constants
//!
//! - `base::ring` (futur param `SpscRingRepr<_, RING_CAPACITY>`).
//! - `base::pool_region` (futur param `PacketPoolRegion<PACKET_POOL_SLOTS,
//!   PACKET_SLOT_SIZE>`).
//! - 174b AF-XDP (UMEM size = `UMEM_FRAME_COUNT * UMEM_FRAME_SIZE`).
//! - 172d.4 daemon handshake (abi_hash input quand ShardLayout landera).
//!
//! ## MSRV + stack-first
//!
//! Aucun `once_cell` / `lazy_static` / `static` heap : tout est `pub const`
//! évalué au compile-time. Accès zéro-alloc partout.
//! MSRV effective ≥ 1.87 : `is_multiple_of` const (stable 1.87) introduit P-a.6.1.
//! MSRV cible 1.79 aspirational — formalisation `rust-version` field planifiée §13.

// ── Constants ABI-load-bearing (§172a.3 ShardLayout V3 spec) ─────────

/// `log2` de la capacité des rings SPSC/MPSC shard. Freeze = release major.
///
/// Valeur 12 (4096 slots) : amortit burst packet RX typique NIC queue 10 Gbps /
/// 100 Gbps. Estimation BDP 100 Gbps × 50 µs RTT / 1500 B ≈ 4000 paquets → 4096
/// slots (puissance-de-2 suivante). Freeze = release major (§172a.3 constants freeze).
pub const RING_LOG2_CAPACITY: u32 = 12;

/// Capacité des rings SPSC/MPSC shard — 4096 slots.
///
/// Puissance-de-2 dérivée de `RING_LOG2_CAPACITY` (requis par `SpscRingRepr` /
/// `MpscRingRepr` pour l'indexation bit-mask `& (N-1)`).
pub const RING_CAPACITY: usize = 1 << RING_LOG2_CAPACITY;

/// Nombre de slots dans le pool packets RX — 8192 buffers.
/// Double la capacité ring (4096) pour absorber un burst complet en vol simultané
/// : un slot en lecture app + un slot en transit kernel = 2× ring capacity.
pub const PACKET_POOL_SLOTS: usize = 8192;

/// Taille d'un slot packet en octets — 2048 B (MTU Ethernet + metadata).
pub const PACKET_SLOT_SIZE: usize = 2048;

/// Nombre de slots dans le pool payloads TX — 8192 buffers.
/// Double la capacité ring (4096) : un slot en écriture app + un slot en vol
/// kernel = 2× ring capacity (§172a.3 constants canoniques — fige 8192).
pub const PAYLOAD_POOL_SLOTS: usize = 8192;

/// Taille d'un slot payload en octets — 4096 B (page-size alignée, stream frame).
pub const PAYLOAD_SLOT_SIZE: usize = 4096;

/// Nombre de frames UMEM AF-XDP — 4096 frames.
///
/// Consommé par 174b `XSK_UMEM__REG` ; taille UMEM totale =
/// `UMEM_FRAME_COUNT * UMEM_FRAME_SIZE` = 8 MiB.
pub const UMEM_FRAME_COUNT: usize = 4096;

/// Taille d'une frame UMEM AF-XDP en octets — 2048 B (MTU + headers).
pub const UMEM_FRAME_SIZE: usize = 2048;

// ── Sanity compile-asserts ──────────────────────────────────────────

// Puissance-de-2 pour les constants indexées par bit-mask.
const _: () = assert!(
    RING_CAPACITY.is_power_of_two(),
    "RING_CAPACITY must be power-of-2 (bit-mask indexing in SpscRingRepr / MpscRingRepr)"
);
const _: () = assert!(
    RING_CAPACITY == 1 << RING_LOG2_CAPACITY,
    "RING_CAPACITY must equal 1 << RING_LOG2_CAPACITY"
);
const _: () = assert!(
    RING_CAPACITY <= u32::MAX as usize,
    "RING_CAPACITY must fit u32 (ring head counters)"
);
const _: () = assert!(
    PACKET_POOL_SLOTS.is_power_of_two(),
    "PACKET_POOL_SLOTS must be power-of-2"
);
const _: () = assert!(
    PAYLOAD_POOL_SLOTS.is_power_of_two(),
    "PAYLOAD_POOL_SLOTS must be power-of-2"
);
const _: () = assert!(
    UMEM_FRAME_COUNT.is_power_of_two(),
    "UMEM_FRAME_COUNT must be power-of-2"
);

// Multiples de 64 B (cache-line) pour les tailles de slot / frame.
// `.is_multiple_of(64)` — stable depuis 1.87 (blog.rust-lang.org/2025/05/15) ;
// le toolchain projet est ≥ 1.87. MSRV effective ≥ 1.87 ; Cargo.toml ne pose
// pas `rust-version` — l'impl assume le toolchain installé (1.94+).
const _: () = assert!(
    PACKET_SLOT_SIZE.is_multiple_of(64),
    "PACKET_SLOT_SIZE must be multiple of cache-line (64 B)"
);
const _: () = assert!(
    PAYLOAD_SLOT_SIZE.is_multiple_of(64),
    "PAYLOAD_SLOT_SIZE must be multiple of cache-line (64 B)"
);
const _: () = assert!(
    UMEM_FRAME_SIZE.is_multiple_of(64),
    "UMEM_FRAME_SIZE must be multiple of cache-line (64 B)"
);

// PAYLOAD_SLOT_SIZE = 4 KiB correspond à la page size cross-platform floor
// (cf. HeapBacking::DEFAULT_ALIGN). Sanity pour les backings mmap-based.
const _: () = assert!(
    PAYLOAD_SLOT_SIZE == 4096,
    "PAYLOAD_SLOT_SIZE must match page-size floor (HeapBacking::DEFAULT_ALIGN)"
);

// UMEM frame size power-of-2 : requis par 174b AF-XDP kernel (XSK_UMEM__REG).
// Le kernel impose que la frame size soit une puissance de 2 (§174b AF-XDP architecture).
const _: () = assert!(
    UMEM_FRAME_SIZE.is_power_of_two(),
    "UMEM_FRAME_SIZE must be power-of-2 (AF-XDP XSK_UMEM__REG kernel requirement)"
);
// Pool packet slot = UMEM frame : les deux doivent coïncider pour AF-XDP zero-copy RX.
// Un slot `PacketBufPool` mappe 1-pour-1 sur une frame UMEM (174b mmap zero-copy).
const _: () = assert!(
    PACKET_SLOT_SIZE == UMEM_FRAME_SIZE,
    "PACKET_SLOT_SIZE must equal UMEM_FRAME_SIZE (AF-XDP UMEM frame = pool slot)"
);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn constants_have_expected_values() {
        // Mirror compile-asserts en runtime pour signal visible dans la suite de tests.
        assert_eq!(RING_LOG2_CAPACITY, 12);
        assert_eq!(RING_CAPACITY, 4096);
        assert_eq!(PACKET_POOL_SLOTS, 8192);
        assert_eq!(PACKET_SLOT_SIZE, 2048);
        assert_eq!(PAYLOAD_POOL_SLOTS, 8192);
        assert_eq!(PAYLOAD_SLOT_SIZE, 4096);
        assert_eq!(UMEM_FRAME_COUNT, 4096);
        assert_eq!(UMEM_FRAME_SIZE, 2048);
    }

    #[test]
    fn ring_capacity_power_of_two() {
        assert!(RING_CAPACITY.is_power_of_two());
        assert_eq!(RING_CAPACITY, 1usize << RING_LOG2_CAPACITY);
        // Miroir du compile-assert RING_CAPACITY <= u32::MAX : les compteurs de tête ring sont u32.
        assert!(
            RING_CAPACITY <= u32::MAX as usize,
            "RING_CAPACITY fits u32 head counters"
        );
    }

    #[test]
    fn pool_slot_counts_power_of_two() {
        assert!(PACKET_POOL_SLOTS.is_power_of_two());
        assert!(PAYLOAD_POOL_SLOTS.is_power_of_two());
        assert!(UMEM_FRAME_COUNT.is_power_of_two());
    }

    #[test]
    fn slot_and_frame_sizes_cache_line_aligned() {
        // Miroir runtime des compile-asserts cache-line (section Sanity compile-asserts).
        // `assert!(X.is_multiple_of(N))` est un method-call, pas un littéral booléen,
        // donc clippy `assertions_on_constants` ne fire pas (vérifié empiriquement).
        assert!(PACKET_SLOT_SIZE.is_multiple_of(64));
        assert!(PAYLOAD_SLOT_SIZE.is_multiple_of(64));
        assert!(UMEM_FRAME_SIZE.is_multiple_of(64));
    }

    #[test]
    fn umem_total_size_8_mib() {
        // §172a.3 ShardLayout V3 spec : UMEM typique 8 MiB.
        let umem_total = UMEM_FRAME_COUNT * UMEM_FRAME_SIZE;
        assert_eq!(umem_total, 8 * 1024 * 1024);
    }

    #[test]
    fn packet_pool_total_size_16_mib() {
        // Miroir composite : PACKET_POOL_SLOTS × PACKET_SLOT_SIZE = 16 MiB fixe.
        // Assure que le budget mémoire pool packet reste stable (ABI-load-bearing).
        assert_eq!(PACKET_POOL_SLOTS * PACKET_SLOT_SIZE, 16 * 1024 * 1024);
    }

    #[test]
    fn payload_pool_total_size_32_mib() {
        // Miroir composite : PAYLOAD_POOL_SLOTS × PAYLOAD_SLOT_SIZE = 32 MiB fixe.
        // Assure que le budget mémoire pool payload reste stable (ABI-load-bearing).
        assert_eq!(PAYLOAD_POOL_SLOTS * PAYLOAD_SLOT_SIZE, 32 * 1024 * 1024);
    }
}
