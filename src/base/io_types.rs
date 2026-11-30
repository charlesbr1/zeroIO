//! Types transport orientés backend : `RecvPacket`, `TxPacket`, `TxCompletion`,
//! `RecvBatch`, `TxCompletionBatch`, `TxBatch` et constantes de capacité.
//!
//! Déplacé depuis `io/types.rs` pour permettre à `base/backend.rs` (qui accueille
//! `PacketBackend`) de les référencer sans créer de cycle `base → io → base`.
//!
//! ## `RecvPacket` (post-promotion .6a-3c)
//!
//! Descripteur RX raw `Copy` — promu nom canonique en .6a-3c suite au strip
//! du legacy `RecvPacketLegacy` (lease-based, `pool_id=0` sentinel) supprimé
//! intégralement. Le pool façade (`base/pool_facade.rs`) reconstruit un
//! `Slot<'p, 'b, Borrowed>` via `pool.borrow_from_raw(&rp)` au moment du
//! traitement (bounds + gen check release-mode).

use std::net::SocketAddr;

use arrayvec::ArrayVec;

use super::conn::{ListenerId, SendId};
use super::slot::{Committed, Slot};

/// Nombre max de paquets reçus surfacés par un seul poll backend.
pub const MAX_RX_BATCH: usize = 256;
/// Nombre max de completions TX surfacées par un seul poll backend.
pub const MAX_TX_COMPLETIONS_PER_POLL: usize = 256;
/// Nombre max de paquets acceptés par une soumission TX backend.
pub const MAX_TX_BATCH: usize = 512;

/// Un paquet UDP sortant pour le backend transport.
///
/// .6a-3b.2 Wave 2 : `payload: PacketBufLease` → `Slot<'p, 'b, Committed>`
/// (typestate post-commit). Les lifetimes `'p` (pool) et `'b` (brand HRTB)
/// remontent depuis `Slot` ; `Clone`/`PartialEq`/`Eq`/`Debug` sont retirées
/// (Slot est non-Clone single-owner et n'implémente pas Debug). Layout passe
/// 104 → 120 B (Slot 32 vs PacketBufLease 16).
#[must_use = "TxPacket porte un Slot<Committed> single-owner ; drop=release immédiat"]
pub struct TxPacket<'p, 'b> {
    /// Slot pool committed décrivant les octets à transmettre (P-a.5.6a-3b.2).
    pub payload: Slot<'p, 'b, Committed>,
    /// Adresse source locale attendue.
    pub from: SocketAddr,
    /// Adresse destination distante.
    pub to: SocketAddr,
    /// Identifiant opaque fourni par l'appelant.
    pub send_id: SendId,
    /// Taille du segment UDP GSO pour batching multi-segments.
    pub gso_segment_size: Option<u16>,
    /// Listener/socket utilisé pour l'envoi.
    pub listener_id: ListenerId,
    /// Bits ECN à positionner à l'envoi.
    pub ecn: Option<u8>,
    /// Marque le paquet comme éligible à la politique zero-copy du backend.
    ///
    /// Le backend peut le router via le chemin send normal si le paquet est trop
    /// petit, ne fait pas partie d'un burst, ou si le zero-copy n'est pas disponible.
    pub zero_copy_hint: bool,
}

/// Completion d'un envoi UDP précédemment soumis.
///
/// `zero_copy` est `true` uniquement si le backend confirme un envoi réellement
/// zero-copy. `false` pour les chemins send normaux et les tentatives zero-copy
/// retombées en copie.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TxCompletion {
    /// Identifiant opaque copié depuis le paquet soumis.
    pub send_id: SendId,
    /// Si le backend a confirmé un vrai zero-copy pour cet envoi.
    pub zero_copy: bool,
}

/// Batch borné de paquets reçus retournés par un poll backend.
///
/// .6a-3c : `RecvPacket` (canonique post-strip) est `Copy` `'static` — le
/// batch ne porte pas de lease lifetime. Le handler reconstruit un
/// `Slot<'p, 'b, Borrowed>` via `pool.borrow_from_raw(&rp)` au moment du
/// traitement.
pub type RecvBatch = ArrayVec<RecvPacket, MAX_RX_BATCH>;
/// Batch borné de completions TX retournées par un poll backend.
pub type TxCompletionBatch = ArrayVec<TxCompletion, MAX_TX_COMPLETIONS_PER_POLL>;
/// Batch borné de paquets UDP sortants soumis à un backend.
///
/// .6a-3b.2 Wave 2 : `TxPacket<'p, 'b>` brand-generic — le batch hérite des
/// lifetimes du `Slot<Committed>` via le payload field.
pub type TxBatch<'p, 'b> = ArrayVec<TxPacket<'p, 'b>, MAX_TX_BATCH>;

// .6a-3b.2 Wave 2 : layout 120 B (Slot 32 + 2×SocketAddr 64 + send_id 8 +
// gso 4 + listener 2 + ecn 2 + bool 1 + pad 7). Champs ordonnés décroissant
// par taille (§4.2). Cache-line discipline : 2 cache-lines (64+64) sur align 8.
const _: () = assert!(std::mem::size_of::<TxPacket<'static, 'static>>() == 120);
const _: () = assert!(std::mem::size_of::<TxCompletion>() == 16);
// Budget pile shard thread (§4.3) : ArrayVec<T, N> inclut [T; N] + len usize.
const _: () = assert!(std::mem::size_of::<RecvBatch>() == 24580);
const _: () = assert!(std::mem::size_of::<TxBatch<'static, 'static>>() == 61448);
const _: () = assert!(std::mem::size_of::<TxCompletionBatch>() == 4104);

// §172a.5.7 fix IMP-A1 — compile-time enforcement
// DIRECT sur le type de production `TxPacket<'p,'b>`. Le mirror trybuild
// `tests/compile_fail/tx_packet_no_clone.rs` testait une struct miroir : un
// futur `derive(Clone)` réintroduit par erreur sur le VRAI `TxPacket` aurait
// passé le mirror tout en cassant l'invariant single-owner Slot<Committed>.
// `assert_not_impl_any!` impose à la compilation l'absence de `Clone` sur le
// type production. Quality bar §4.3 « Compile-time over runtime, no mirror ».
//
// §172a.5 R1-R6 bundle-fix R3-B1 (2026-04-27) — `#[cfg(test)]` retiré.
// `assert_not_impl_any!` est un static_assertion zéro-runtime ; le gating
// `cfg(test)` masquait la régression en build release. Module-level garantit
// que `cargo build --release` catche immédiatement toute réintroduction
// accidentelle de `derive(Clone)` ou `unsafe impl Clone` sur le type production.
static_assertions::assert_not_impl_any!(TxPacket<'static, 'static>: Clone);

// ── P-a.3.4 — RecvPacket (canonique post-.6a-3c) ─────────────────────────
//
// Descripteur RX raw `Copy` : zero lifetime, pas de drop. Permet
// `RecvBatch = ArrayVec<RecvPacket, 256>` `'static` sans invasion lifetime —
// le handler reconstruit un `Slot<Borrowed>` via
// `PacketBufPool::borrow_from_raw(&rp)` quand il en a besoin (bounds + gen
// check release-mode, cf. `base/pool_facade.rs`).
//
// .6a-3c : strip cohabitation lease. Le legacy `RecvPacketLegacy` +
// `RecvBatch = ArrayVec<RecvPacketLegacy, …>` ont disparu. `RecvPacket`
// promu nom canonique `RecvPacket` ; tous les call sites mis à jour
// mécaniquement.
//
// Ordre des champs : décroissant par taille pour minimiser le padding.
// `ListenerId` est `pub type ListenerId = u16` (cf. `base/conn.rs:4`).
// `SocketAddr` = 32 B (enum V4/V6, align 4) — non 16-28 B.

/// Descripteur RX raw : `slot_idx` + `generation` + `pool_id` + offsets + adresses (P-a.3.4).
///
/// `Copy` pour éviter la lifetime hell — insertion dans `ArrayVec<RecvPacket, N>`
/// sans contrainte borrow. Le handler reconstruit un `Slot<'p, 'b, Borrowed>` via
/// `PacketBufPool::borrow_from_raw(&rp)` au moment du traitement, ce qui re-entre
/// dans le régime lifetime/brand.
///
/// ## ⚠ SINGLE-OWNER REQUIRED (invariant caller, non enforce-able par le type-system)
///
/// Chaque descripteur DOIT être consommé au plus une fois (convention single-owner
/// analogue au legacy lease pré-strip). `borrow_from_raw` ne consulte PAS le
/// Treiber stack et ne peut pas détecter une duplication — dupliquer un
/// `RecvPacket` produirait deux `Slot<Borrowed>` aliasés dont les Drop
/// concurrents corrompraient la chaîne Treiber (double generation bump + double
/// push pas atomique entre eux). Le caller (typiquement la RX loop backend) DOIT
/// router chaque rp vers exactement un handler via channel/ArrayVec par
/// convention. `Copy` est permis pour faciliter le transit par valeur dans les
/// structures de contrôle, pas pour cloner la propriété sémantique.
///
/// ## `pool_id` : defense-in-depth cross-pool (172a.1.7b)
///
/// Le backend RX renseigne `pool_id = pool.repr.free_stack.pool_id()` au moment
/// où il produit un `RecvPacket` à partir d'un slot borrowed. La façade
/// `PacketBufPool::borrow_from_raw` rejette alors tout descripteur dont le
/// `pool_id` ne matche pas le sien — empêche cross-pool injection (pool A → B
/// même S/SS où une generation coïncidente produirait un Slot<Borrowed> valide-
/// mais-sémantiquement-faux). Défense-en-profondeur ; la couche compile-time
/// (HRTB brand) reste la première ligne de défense intra-scope.
///
/// `pool_id = 0` est réservé ("non assigné") — valeur par défaut des
/// fixtures/tests qui construisent un `RecvPacket` sans source pool ; la
/// façade la rejettera systématiquement (aucun pool init ne produit `0`,
/// `NEXT_POOL_ID` démarre à `1`).
///
/// ## Layout
///
/// Champs ordonnés décroissant par taille (32 → 32 → 8 → 4·4 → 2·3) :
/// `SocketAddr` = 32 B (enum V4/V6, align 4), `Option<u32>` = 8 B, `u32` = 4 B,
/// `Option<u16>` = 4 B, `u16` = 2 B, `Option<u8>` = 2 B. Layout figé —
/// `size_of` exact compile-asserted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RecvPacket {
    /// Adresse source distante.
    pub from: SocketAddr,
    /// Adresse destination locale observée par le backend.
    pub to: SocketAddr,
    /// Index interface locale d'ingress si disponible.
    pub local_if_index: Option<u32>,
    /// ID du pool backing le slot (défense-en-profondeur cross-pool — 172a.1.7b).
    pub pool_id: u32,
    /// Index slot dans `PacketPoolRegion.slots[]` (P-a.3.3).
    pub slot_idx: u32,
    /// Generation capturée à la reception — validée par `borrow_from_raw`.
    pub generation: u32,
    /// Taille segment GRO si le datagramme a été coalescé.
    pub segment_size: Option<u16>,
    /// Longueur valide du payload.
    pub len: u16,
    /// Listener qui a reçu le datagramme (`ListenerId = u16`).
    pub listener_id: ListenerId,
    /// Bits ECN si disponibles.
    pub ecn: Option<u8>,
}

// Layout figé — gate §4.2 + §4.4. Ordre champs décroissant par taille (§4.2) :
// from(32) + to(32) + local_if_index(8) + pool_id(4) + slot_idx(4) + generation(4) +
// segment_size(4) + len(2) + listener_id(2) + ecn(2) + pad(2) = 96 B.
// 2 cache-lines (64+32) — OK dans RecvBatch[256] ≈ 24 KiB.
const _: () = assert!(
    std::mem::size_of::<RecvPacket>() == 96,
    "RecvPacket layout figé — tout refactor de champs doit mettre à jour cet assert"
);
// Compile-assert Copy : derive `Copy` ci-dessus. Anchor via fn pointer pour que le
// bound soit exercé à la compilation.
const _: fn(RecvPacket) -> RecvPacket = |rp| rp;

/// `F-§172.8.13-gro` — taille de chunk pour la dé-segmentation d'un
/// super-datagramme UDP_GRO. `Some(seg)` avec `0 < seg < total_len` → `seg`
/// (coalescence réelle, ≥ 2 segments logiques). Sinon → `total_len.max(1)`
/// (1 chunk = datagramme entier ; passthrough du hot-path inchangé ; le
/// `.max(1)` borne le cas dégénéré `total_len == 0` que `chunks_mut(0)`
/// paniquerait).
///
/// Source de vérité unique partagée entre `route_rx_gro` (split côté
/// consommateur) et le bump compteur dans `UringUdpBound::poll` (comptage côté
/// observation) : tous deux dérivent N du même `seg`, donc le compte poll
/// `total_len.div_ceil(seg)` == le compte split `chunks_mut(seg).count()` par
/// construction.
#[inline]
pub(crate) fn gro_chunk_len(total_len: usize, segment_size: Option<u16>) -> usize {
    match segment_size {
        Some(seg) if seg > 0 && (seg as usize) < total_len => seg as usize,
        _ => total_len.max(1),
    }
}

#[cfg(test)]
mod gro_chunk_len_tests {
    use super::gro_chunk_len;

    #[test]
    fn coalesced_multi_segment_returns_segment_size() {
        // 3×40 super-datagramme → chunk = 40, N = ceil(120/40) = 3.
        assert_eq!(gro_chunk_len(120, Some(40)), 40);
        assert_eq!(120usize.div_ceil(gro_chunk_len(120, Some(40))), 3);
    }

    #[test]
    fn short_final_segment_still_uses_segment_size() {
        // 100 = 40 + 40 + 20 → chunk = 40, N = ceil(100/40) = 3 (dernier court).
        assert_eq!(gro_chunk_len(100, Some(40)), 40);
        assert_eq!(100usize.div_ceil(40), 3);
    }

    #[test]
    fn segment_size_equal_or_greater_than_total_is_passthrough() {
        // seg == len → 1 datagramme (pas de coalescence réelle).
        assert_eq!(gro_chunk_len(40, Some(40)), 40);
        // seg > len → idem.
        assert_eq!(gro_chunk_len(40, Some(64)), 40);
    }

    #[test]
    fn none_segment_size_is_passthrough() {
        assert_eq!(gro_chunk_len(120, None), 120);
    }

    #[test]
    fn zero_segment_size_is_passthrough() {
        // seg == 0 ne peut pas diviser → datagramme entier.
        assert_eq!(gro_chunk_len(120, Some(0)), 120);
    }

    #[test]
    fn zero_total_len_clamps_to_one() {
        // `chunks_mut(0)` paniquerait — le `.max(1)` borne le cas dégénéré.
        assert_eq!(gro_chunk_len(0, None), 1);
        assert_eq!(gro_chunk_len(0, Some(40)), 1);
    }

    #[test]
    fn segment_size_u16_max_boundary() {
        // R5 LOW-1 — the largest valid `gso_size` (u16::MAX) still coalesces when
        // it is strictly less than the aggregate length, and passes through when
        // it equals it. Locks the u16 segment-size handling at the boundary.
        assert_eq!(gro_chunk_len(70_000, Some(u16::MAX)), 65_535);
        assert_eq!(gro_chunk_len(65_535, Some(u16::MAX)), 65_535); // seg == len → passthrough
    }
}

// ── P-a.5.3 — UdpMeta ────────────────────────────────────────────────────
//
// Méta `PacketBackend::Meta` pour les backends UDP (Linux io_uring, futur AF-XDP,
// futurs macOS kqueue / Windows RIO). Porte les champs nécessaires à
// `submit_slot` (envoi) sans transporter le payload — l'ownership du Slot est
// déjà capturé par `Slot<Committed>::submit(&mut backend, meta)`.
//
// `Clone` retenu (pas `Copy`) : la struct `UdpMeta` mesure ~80 B (`size_of`
// asserté ci-dessous) — au-delà du seuil 32 B `#[derive(Copy)]` recommandé
// par project guidelines §0.3 « `#[derive(Copy)]` on types ≤ 32 B ». Les hot paths
// consomment la `Meta` par valeur via `submit_slot(_, _, _, meta)`, donc le
// monomorphisme + l'inlining gèrent le passage by-move sans `Copy` ;
// `Clone` n'est invoqué que par les tests qui bâtissent un meta puis le
// passent à plusieurs cycles. Pas de `Copy` cosmétique : ferait basculer
// par registre des SocketAddr (32 B chacun) sans bénéfice runtime.

/// Méta UDP pour `PacketBackend::Meta` — adresses `from`/`to`, taille de
/// segment GSO si splitting demandé, et bits ECN à positionner à l'envoi.
///
/// ## Layout
///
/// `from`/`to` = `SocketAddr` (32 B chacun, align 4) ; `segment_size`/`ecn`
/// = `Option<{u16,u8}>` (4 B / 2 B). Ordre décroissant par taille (§4.2).
/// Total ≤ 80 B compile-asserted ci-dessous — garde la `submit_slot` (qui
/// consomme la Meta par valeur) sous le budget pile shard thread.
#[derive(Debug, Clone, PartialEq, Eq)]
#[must_use = "UdpMeta est consommée par `submit_slot` ; l'ignorer empêche tout envoi"]
pub struct UdpMeta {
    /// Adresse source locale attendue (cohérence avec le bind socket backend).
    pub from: SocketAddr,
    /// Adresse destination distante.
    pub to: SocketAddr,
    /// Taille de segment UDP GSO pour batching multi-segments (None = sans GSO).
    pub segment_size: Option<u16>,
    /// Bits ECN à positionner à l'envoi (0–3 ; None = pas d'override applicatif).
    pub ecn: Option<u8>,
}

// Layout figé — gate §0.2 + §4.4. Drop `Copy` per orchestrator brief : `Clone`
// suffit, `Copy` ferait passer Meta par registre pour mauvaise raison (chemin
// hot consomme par valeur, le compilateur monomorphise).
const _: () = assert!(
    std::mem::size_of::<UdpMeta>() <= 80,
    "UdpMeta layout figé ≤ 80 B — tout refactor de champs doit revoir cet assert"
);
