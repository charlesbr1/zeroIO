//! Trait `PacketBackend` et structure `BackendCapabilities`.
//!
//! Déplacé depuis `io/traits.rs` pour briser le cycle `base → io → base` qui
//! apparaîtra lorsque `Slot<'p, 'b, Committed>::submit<B: PacketBackend>` sera
//! introduit dans P-a.2.3 : le trait doit être visible depuis `base` sans
//! provoquer une dépendance circulaire.
//! `io/traits.rs` conserve un ré-export pour la compatibilité ascendante des
//! sites d'appel existants (`use crate::io::traits::PacketBackend`).

use std::io;
use std::time::Duration;

use super::io_types::{RecvBatch, TxCompletionBatch, TxPacket};
use super::slot::{Completed, Slot};

/// Snapshot de capacités annoncées par une instance de backend transport.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BackendCapabilities {
    /// Le backend peut transmettre des segments UDP GSO.
    pub tx_segmentation: bool,
    /// Le backend peut surfacer des métadonnées GRO (coalescence RX).
    pub rx_coalescing: bool,
    /// Le backend peut batched les soumissions TX efficacement.
    pub batch_send: bool,
    /// Le backend peut batched les completions RX efficacement.
    pub batch_recv: bool,
    /// Le backend peut tenter un envoi UDP zero-copy.
    pub zero_copy_tx: bool,
    /// Le backend peut armer un chemin de réception multishot.
    pub multishot_recv: bool,
}

// Layout fixé : 6 bool aligne 1, sans padding. §4.4 pattern "size_of == N".
const _: () = assert!(std::mem::size_of::<BackendCapabilities>() == 6);

impl BackendCapabilities {
    /// Retourne un snapshot de capacités avec toutes les fonctionnalités désactivées.
    pub const fn empty() -> Self {
        Self {
            tx_segmentation: false,
            rx_coalescing: false,
            batch_send: false,
            batch_recv: false,
            zero_copy_tx: false,
            multishot_recv: false,
        }
    }
}

/// Backend orienté datagramme (sockets UDP).
///
/// Send-only (single-owner, déplaçable entre threads).
/// Toutes les méthodes sont `&mut self` — pas d'accès concurrent.
///
/// ## Contrat double-niveau
///
/// 1. **Tick-loop** (`capabilities`, `arm_recv`, `poll`, `submit_tx`, `flush_deferred_tx`,
///    `arm_wakeup`) : hooks appelés par le shard tick loop chaque cycle. `submit_tx(batch)`
///    reste l'API publique batch ; payload porté par `Slot<'p, 'b, Committed>` post
///    .6a-3b.2 Wave 2 (single-owner brand-scoped, layout 32 B).
///
/// 2. **Slot** (`type Meta`, `submit_slot`, `drain_completions`) : ajouté en P-a.2.3-B.
///    Utilisé par `Slot<Committed>::submit(backend, meta)` (base/slot.rs P-a.2.3-C)
///    pour transfert ownership compile-safe au kernel. `drain_completions<F>` produit
///    `Slot<Completed>` via `Slot::from_completion_checked(...)` avec validation generation.
pub trait PacketBackend: Send {
    // ── Niveau slot (nouveau P-a.2.3-B, typestate-safe) ─────────────────

    /// Meta par op — UDP `{from, to, segment_size, ecn}`, TCP `{conn_id}`, XDP `()`.
    /// Monomorphisé par impl — zéro dispatch runtime, zéro alloc hot path.
    ///
    /// Bound `Send` (pas `'static`) : permet aux backends de porter des refs
    /// borrow-scoped (slice de cmsg, view sur registered buffer). `'static`
    /// trop restrictif pour les usages réels.
    type Meta: Send;

    // ── Niveau tick-loop (inchangé) ───────────────────────────────────────

    /// Retourne le snapshot de capacités du backend.
    fn capabilities(&self) -> &BackendCapabilities;

    /// Arme la réception pour le budget de paquets demandé.
    fn arm_recv(&mut self, budget: usize) -> io::Result<()>;

    /// Poll le backend une fois, écrivant paquets et completions TX dans les batches de sortie.
    fn poll(
        &mut self,
        timeout: Option<Duration>,
        recv_out: &mut RecvBatch,
        tx_out: &mut TxCompletionBatch,
    ) -> io::Result<()>;

    /// Soumet un batch TX.
    ///
    /// L'implémenteur accède au pool slot-source via son état interne (`&mut self`)
    /// — `UringUdpBound` borrow le pool façade au bind, `MockBackend` détient
    /// `&'p PacketBufPool<'p,'b,S,SS>`. La signature trait n'expose pas de pool
    /// param : la migration §172a.5.6a-1 (cf. PLAN-STEP172a.5 §13.18 framing
    /// inversion) supprime le couplage legacy `&PacketBufPool` qui mélangeait
    /// l'ancien pool TX scratch et la façade brandée. Les backends concrets
    /// peuvent copier les payloads dans un stockage interne ou conserver une
    /// dépendance sur les slots soumis jusqu'à completion ; l'appelant doit
    /// suivre le contrat d'ownership documenté par l'implémentation.
    ///
    /// .6a-3b.2 Wave 2 : `TxPacket<'p, 'b>` brand-generic — HRTB universal pour
    /// préserver la flexibilité backend-side (le trait method peut accepter
    /// n'importe quel scope). Implémentations spécifiques (UringUdpBound) lient
    /// les lifetimes à leurs propres params via re-shadowing du HRTB.
    fn submit_tx<'p, 'b>(&mut self, batch: &[TxPacket<'p, 'b>]) -> io::Result<usize>;

    /// Flush les opérations TX différées. No-op par défaut.
    ///
    /// Nécessaire sur Windows RIO : `RIO_MSG_DEFER` accumule les envois dans le tick,
    /// `flush_deferred_tx` appelle `RIO_MSG_COMMIT` pour flusher le batch vers la NIC.
    ///
    /// Sur Linux (io_uring) et macOS (sendmsg_x) : no-op — le batching est géré
    /// par le ring ou par le syscall batch directement.
    fn flush_deferred_tx(&mut self) -> io::Result<()> {
        Ok(()) // défaut no-op, surchargé par RioUdp
    }

    /// Enregistre le wakeup dans le poller.
    ///
    /// Linux : `IORING_OP_FUTEX_WAIT` armé dans le même ring.
    /// macOS (futur) : `EVFILT_USER` dans le même kqueue.
    /// Windows (futur) : pas besoin (`PostQueuedCompletionStatus` est fire-and-forget).
    fn arm_wakeup(&mut self) -> io::Result<()>;

    // ── Niveau slot (suite P-a.2.3-B) ────────────────────────────────────

    /// Submit un slot committed. Contrat strict (cf. Backend Implementer Guide).
    ///   - Ok(()) : backend a push SQE/TX ring. Ownership **kernel**.
    ///     Caller (`Slot::submit`) fait `let _ = ManuallyDrop::new(self);` pour empêcher
    ///     le Drop auto-release futur (P-a.2.4) de toucher au slot — sémantiquement
    ///     équivalent à `mem::forget` mais compatible avec `clippy::forget_non_drop`.
    ///   - Err(e) : backend N'A PAS push. Ownership **user** intact.
    ///     Caller récupère le Slot pour retry (en reconstruisant un `meta`) ou Drop auto-release.
    ///
    /// Appelé par `Slot<Committed>::submit(backend, meta)` (base/slot.rs P-a.2.3-C).
    /// Peut être appelé en boucle depuis `submit_tx(batch)` pour les backends
    /// dont le batch-submit est en fait une boucle SQE (io_uring).
    ///
    /// **Règle d'or implémenteur** : soit `submit_slot` réussit entièrement (Ok,
    /// ownership kernel), soit il échoue entièrement (Err, ownership user intact).
    /// Pas de partial push sinon UAF kernel — voir `PLAN-STEP172a-FOUNDATIONS-SOTA.md`
    /// "Backend Implementer Guide" pour le pattern correct (tracking token).
    fn submit_slot(
        &mut self,
        slot_idx: u32,
        generation: u32,
        len: u16,
        meta: Self::Meta,
    ) -> io::Result<()>;

    /// Drain completions typestate. Handler reçoit `Slot<'p, 'b, Completed>` un par un.
    ///
    /// Appelé APRÈS `poll()` pour les complétions qui veulent la safety typestate.
    /// Le backend accède à son pool via state privé, appelle
    /// `Slot::from_completion_checked(pool_state, idx, gen, ptr, cap, len)` qui valide
    /// la generation et fabrique le `Slot<Completed>`. Orphans (generation stale)
    /// incrémentent `stats.orphans` sans produire de Slot.
    ///
    /// HRTB sur F : permet au handler d'accepter Slot avec n'importe quel
    /// (`'p`, `'b`) que le backend fournit au moment du drain.
    fn drain_completions<F>(&mut self, handler: F)
    where
        F: for<'p, 'b> FnMut(Slot<'p, 'b, Completed>);
}
