//! §172.12.6 Path A — Envoi zero-copy `SENDMSG_ZC` sur une iovec EXTERNE
//! (mémoire user GUP-pinned), pour les payloads qui dépassent le plus grand
//! tier du pool (`TieredPayloadPool`) ou qui proviennent d'une source
//! mmap'd que l'on ne veut pas recopier.
//!
//! **Reachability (E-review aspect-4).** Ce module est `pub(crate)` :
//! `ZcSendToken` + les méthodes `send_external_zc*` sur `UringUdpBound` (lui
//! re-exporté au crate root) sont aujourd'hui consommables au sein de
//! `charting-transport` uniquement (sister-shape avec `submit_lease`, aussi
//! `pub(crate)`). Le design est PUB-READY pour le cas généraliste — HTTP file
//! server, CDN edge, proxy bulk forward, storage gateway, broker, WAL
//! replication (cf. transport-agnostic design) — mais le `pub use`
//! externe est différé jusqu'au premier consommateur réel (aucun caller
//! charting-view aujourd'hui : la voie remote passe par quiche qui copie son
//! input, la voie locale par un ring shm). Ne PAS prétendre une atteignabilité
//! cross-crate qui n'existe pas encore.
//!
//! # Threading model
//!
//! Single-shard : tout le lifecycle (alloc / submit / drain de la CQE /
//! reclaim) est sérialisé par `&mut UringUdp` sur le thread shard propriétaire.
//! `ZcSendToken` est `!Send` (`_not_send: PhantomData<*const ()>`) — un poll
//! `is_complete` doit se faire sur ce thread. Aucun nouveau protocole
//! lock-free ; les seuls atomiques sont les compteurs `IoStats` (Relaxed,
//! single-writer). → loom N/A.
//!
//! # Cold-path cost
//!
//! Le chemin DÉSACTIVÉ (défaut prod, `external_send = None`) ne paie que :
//! 1 test de bit `ext_active` par CQE dans `drain_completions` (prédit
//! non-pris), et 1 chargement d'`Option` discriminant par tick cold dans
//! `reclaim_external_send` (early-out immédiat). Aucune alloc sur le hot path :
//! la table de slots est pré-allouée une fois au boot (`new`).
//!
//! # Forward-flags
//!
//! - `F-§172.12.6-path-c-dynamic-register` : Path C (register_buffers_update
//!   dynamique) — bloqué par la collision re-register de §172.12.3, exige un
//!   replay des handles vivants (saga dédiée).
//! - `F-§172.12.6-paths-b-d` : Path B (SPLICE/pipe) + Path D (O_DIRECT).
//! - `F-§172.12.6-external-zc-throughput-bench` : bench débit ZC-vs-copie sur
//!   vraie NIC (livrable ops §172.11).
//!
//! Contrairement à `submit_lease` (§172.8.13) — qui envoie un slot du pool
//! REGISTERED et libère la refcount POOL dès la PREMIÈRE CQE (le backing
//! reste mappé, donc sûr) — Path A épingle la mémoire USER via GUP
//! (`get_user_pages`). La source DOIT donc rester valide jusqu'à la CQE
//! **NOTIF** (`F_MORE = 0`), pas la CQE principale. C'est le point de
//! correction SOTA load-bearing de ce module.
//!
//! Le suivi de completion est POSITIONNEL : une `ExternalSendContext`
//! détient une table de slots in-flight à adresse stable (`Box<[…]>`),
//! exactement comme les `tx_state` slots détiennent leur scratch
//! `iovec`/`msghdr`/`name`. Chaque slot porte une `generation` (anti-ABA)
//! pour rejeter les polls de tokens périmés. Single-shard : tout le
//! lifecycle est sérialisé par `&mut UringUdp` (jamais partagé cross-thread).

use std::io;
use std::marker::PhantomData;
use std::net::SocketAddr;
use std::os::fd::AsRawFd;
use std::sync::Arc;

use io_uring::{opcode, types};

use crate::io::linux_uring::udp::{external_send_user_data, socket_addr_to_storage, UringUdpBound};

/// §172.12.6 Path A — Token RAII représentant un `SENDMSG_ZC` external
/// en cours sur de la mémoire user GUP-pinned.
///
/// # Lifetime binding (`'a`) — NOT a full safety guarantee for the borrowed path
///
/// The `'a` lifetime captures the borrow of the `&'a [u8]` payload passed
/// to [`UringUdpBound::send_external_zc`]. It prevents the source from being
/// dropped *while the token is alive* — but it does **NOT** make the borrowed
/// path memory-safe by construction : `'a` ends the moment the token is
/// dropped, so `drop(token); /* free or mutate payload */` compiles while the
/// kernel may STILL be DMAing out of the GUP-pinned pages (the terminal NOTIF
/// CQE has not landed yet) → data corruption / info-leak via page reuse. That
/// is why [`UringUdpBound::send_external_zc`] is an **`unsafe fn`** with a
/// poll-before-drop contract (see its `# Safety` section). The owned variant
/// below is the safe-by-construction one.
///
/// # `_owned` — the `'static` SAFE fire-and-forget variant
///
/// For cross-thread / fire-and-forget patterns — and for memory safety without
/// a poll-before-drop dance — [`UringUdpBound::send_external_zc_owned`] takes an
/// `Arc<[u8]>` and returns a `ZcSendToken<'static>` that OWNS a clone of the
/// `Arc` in `_owned`. The per-slot `owned` copy (see [`ExternalSendSlot`]) keeps
/// the buffer alive past an early token drop and is the one released on the
/// terminal CQE, so this path stays sound even if the token is dropped before
/// completion. This is the SAFE API ; the borrowed `send_external_zc` is the
/// `unsafe` one.
///
/// # `_not_send` — shard-local invariant
///
/// `PhantomData<*const ()>` makes the token `!Send`. The completion
/// slot-table lives behind `&mut UringUdp` (single-shard owner), so a token
/// poll MUST happen on the owning shard thread ; the marker prevents the
/// `Arc<[u8]>` in `_owned` from auto-deriving `Send` and letting a token
/// escape to another thread.
#[must_use = "ZcSendToken must be polled via is_complete before the source memory leaves scope — \
              the kernel may still GUP-pin the payload until the NOTIF CQE"]
pub struct ZcSendToken<'a> {
    /// Index positionnel du slot in-flight dans `ExternalSendContext.slots`.
    seq: u32,
    /// Generation du slot au moment du submit (anti-ABA : un poll dont la
    /// generation ne matche plus vise un slot recyclé ⇒ traité « complete »).
    generation: u32,
    /// Borrow du payload source — empêche le Drop avant le token (compile-time).
    _phantom: PhantomData<&'a [u8]>,
    /// Variant `'static` : `Some(arc)` quand le token vient de
    /// `send_external_zc_owned` (transfère l'ownership de l'`Arc`). `None`
    /// pour le path borrowed `send_external_zc` (la lifetime `'a` lie la
    /// source). La copie load-bearing vit dans `ExternalSendSlot.owned` et
    /// est droppée sur la NOTIF CQE ; ce champ garantit juste que la
    /// dernière ref ne meurt pas si le caller drop son `Arc` immédiatement.
    _owned: Option<Arc<[u8]>>,
    /// `!Send` enforce le caractère shard-local (cf. doc struct).
    _not_send: PhantomData<*const ()>,
}

impl<'a> ZcSendToken<'a> {
    /// Construit le token borrowed (path `send_external_zc`).
    #[inline]
    pub(crate) fn borrowed(seq: u32, generation: u32) -> Self {
        Self {
            seq,
            generation,
            _phantom: PhantomData,
            _owned: None,
            _not_send: PhantomData,
        }
    }

    /// Numéro de séquence (index de slot) associé au token. Exposé pour les
    /// patterns de poll / observability — il n'identifie un slot de façon
    /// non-ambiguë qu'en paire avec sa `generation` (cf.
    /// [`UringUdpBound::external_send_slot_released`]).
    #[inline]
    #[must_use]
    pub fn notif_seq(&self) -> u32 {
        self.seq
    }

    /// Generation du slot capturée au submit (anti-ABA).
    #[inline]
    #[must_use]
    pub fn generation(&self) -> u32 {
        self.generation
    }

    /// §172.12.6 Path A — Poll completion without blocking. `true` once the
    /// kernel has released the GUP-pinned pages (the terminal CQE, `F_MORE = 0`)
    /// — the caller may then let the source memory leave scope / mutate it.
    /// `false` while the send is still in-flight ; retry after the next `poll`
    /// drain. Strictly monotone : once `true`, it stays `true` (the terminal
    /// CQE bumps the slot generation, which is what this poll observes).
    ///
    /// Takes `&UringUdpBound` (shared) : the query is a pure generation-mismatch
    /// read (`slot_released`). The slot is already reclaimed to the free-list by
    /// the terminal CQE in `on_notif_cqe` (H2 direct reclaim) — this poll never
    /// mutates anything, which keeps it a pure `&self` query (no `&mut` poll).
    // Consumer (tests) wire-in lands in chunk T.
    #[allow(dead_code)]
    pub fn is_complete<const S: usize, const SS: usize>(&self, udp: &UringUdpBound<S, SS>) -> bool {
        udp.external_send_slot_released(self.seq, self.generation)
    }
}

impl ZcSendToken<'static> {
    /// Construit le token owned (`'static`, path `send_external_zc_owned`) :
    /// stocke EFFECTIVEMENT l'`Arc` dans `_owned` pour que le buffer reste
    /// vivant tant que le token existe (le drop immédiat de l'argument
    /// serait un UAF kernel-side si c'était la dernière ref).
    #[inline]
    pub(crate) fn owned(seq: u32, generation: u32, arc: Arc<[u8]>) -> Self {
        Self {
            seq,
            generation,
            _phantom: PhantomData,
            _owned: Some(arc),
            _not_send: PhantomData,
        }
    }
}

impl Drop for ZcSendToken<'_> {
    fn drop(&mut self) {
        // Le Drop reste minimal et NE garantit AUCUNE safety pour le path
        // borrowed (cf. `# Safety` sur `send_external_zc` — le Drop du token
        // termine le borrow `'a`, il n'attend pas la CQE). Côté path owned
        // (`_owned`), l'`Arc` détenu garde le buffer vivant jusqu'à la CQE
        // terminale (le slot porte un clone séparé), donc ce path-là est sûr
        // même si le token est droppé tôt.
        //
        // Un token owned droppé sans poll `is_complete == true` ne corrompt
        // rien : le slot reste `InFlight` jusqu'à sa CQE terminale, qui le
        // récupère (`on_notif_cqe`, reclaim direct). Si la CQE n'arrive jamais
        // (kernel wedge / consumer non-drainant), le watchdog cold-tick
        // (`reclaim_external_send`) le COMPTE comme stuck dans
        // `zc_token_drop_pending` selon `TokenDropPolicy` (il ne le récupère
        // PAS — ce serait un UAF de mémoire GUP-pinnée).
        //
        // Note : le Drop ne PEUT PAS observer la completion (pas d'accès à
        // l'`ExternalSendContext` ici — pas de back-pointer, c'est volontaire
        // pour garder le token léger et `!Send`). Le contrat caller est
        // documenté sur `is_complete` + `# Safety`.
    }
}

/// État positionnel d'un slot d'envoi external.
///
/// H2 fix-batch : plus de variant `Released`. La CQE terminale (NOTIF /
/// non-ZC) récupère le slot DIRECTEMENT vers `Free` (+ bump generation) dans
/// `on_notif_cqe`, sans étape intermédiaire. La complétion se poll PUREMENT
/// par mismatch de generation (`slot_released`), donc seuls 2 états suffisent.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub(crate) enum ExternalSlotState {
    /// Libre — présent dans la free-list, réutilisable par `alloc`.
    Free,
    /// Soumis au kernel, en attente de la CQE terminale (NOTIF `F_MORE = 0`,
    /// erreur ZC, ou unique CQE non-ZC). La CQE terminale repasse le slot
    /// `Free` + bump generation (reclaim direct).
    InFlight,
}

/// Slot in-flight à adresse stable. L'`iovec`/`msghdr`/`name` sont le
/// scratch épinglé du SQE (sister-shape avec `TxSlotState`) ; ils DOIVENT
/// rester immobiles tant que le kernel lit le SQE, d'où le `Box<[…]>`
/// englobant dans [`ExternalSendContext`].
pub(crate) struct ExternalSendSlot {
    /// État courant (Free / InFlight).
    state: ExternalSlotState,
    /// Generation anti-ABA, bumpée à chaque `alloc` ET à chaque reclaim (CQE
    /// terminale, `free_slot`). Le poll `slot_released` est monotone : une fois
    /// la generation bumpée par la CQE terminale, un token portant l'ancienne
    /// generation lit `true` à jamais (pas de flip true→false).
    generation: u32,
    /// `true` une fois la CQE principale (`F_MORE` set) observée. Diagnostic
    /// uniquement (la libération est pilotée par la CQE terminale) ; permet
    /// aussi de distinguer le path non-ZC (jamais de `F_MORE` ⇒ la 1ère CQE
    /// est terminale).
    send_done: bool,
    /// H2 fix-batch — détection de slot « stuck » (cold-tick). `detect_stuck_in_flight`
    /// set ce flag au 1er balayage où le slot est encore `InFlight` ; au 2ᵉ
    /// balayage consécutif sans complétion, le slot est compté stuck (≥ 1 full
    /// cold-tick interval ≈ 1 s sans CQE terminale — kernel wedge / consumer
    /// non-drainant). Reset à chaque `alloc` / reclaim.
    prev_seen_in_flight: bool,
    /// Scratch iovec du SQE (`iov_base` = source user, `iov_len` = payload).
    iov: libc::iovec,
    /// Scratch msghdr du SQE (pointe vers `iov` + `name`).
    msghdr: libc::msghdr,
    /// Scratch sockaddr destination (rempli par `socket_addr_to_storage`).
    name: libc::sockaddr_storage,
    /// `true` ssi ce send a GUP-pinné la source via `SENDMSG_ZC` (chemins
    /// `send_external_zc` / `_owned`). `false` pour le fallback non-ZC (plain
    /// `SendMsg`, le kernel COPIE la source dans le skb — aucune page pinnée).
    ///
    /// E-review M-2 fix : `on_notif_cqe` ne compte `external_zc_pages_released`
    /// QUE pour les slots `gup_pinned` — sinon un send non-ZC (qui ne bumpe
    /// jamais `external_zc_pages_pinned`) ferait croître `_released` seul,
    /// cassant l'invariant de jauge appairée (`pinned ≈ released`) promis par
    /// la rustdoc des deux compteurs. Réécrit par `prepare`.
    gup_pinned: bool,
    /// `Some(arc)` pour le path owned (`send_external_zc_owned`) — droppé sur
    /// la CQE terminale (kernel a fini de pinner). `None` pour le path borrowed.
    owned: Option<Arc<[u8]>>,
}

impl ExternalSendSlot {
    /// SAFETY : F9-F — `sockaddr_storage` / `iovec` / `msghdr` sont des POD
    /// valides zeroed ; tous les champs porteurs de pointeurs sont réécrits
    /// par `prepare` avant toute soumission de SQE.
    fn new() -> Self {
        Self {
            state: ExternalSlotState::Free,
            generation: 0,
            send_done: false,
            prev_seen_in_flight: false,
            gup_pinned: false,
            // SAFETY : F9-F — iovec POD zeroed, réécrit par `prepare`.
            iov: unsafe { std::mem::zeroed() },
            // SAFETY : F9-F — msghdr POD zeroed, réécrit par `prepare`.
            msghdr: unsafe { std::mem::zeroed() },
            // SAFETY : F9-F — sockaddr_storage POD zeroed, réécrit par `prepare`.
            name: unsafe { std::mem::zeroed() },
            owned: None,
        }
    }
}

/// Table de slots d'envoi external + free-list LIFO. Single-shard,
/// `&mut UringUdp`-owned (sister-shape avec `zcrx`). Pré-allouée une fois
/// au boot (`new`) — zéro alloc sur le hot path drain.
pub(crate) struct ExternalSendContext {
    /// Slots à adresse stable (le SQE pointe dans `slots[seq].{iov,msghdr,name}`).
    slots: Box<[ExternalSendSlot]>,
    /// Free-list LIFO des indices de slots libres.
    free: Vec<u32>,
    /// Capacité (= `external_notif_capacity`, power-of-2 ≥ 64 validé config).
    capacity: u32,
    /// B2 fix-batch — host page size cachée UNE fois à la construction
    /// (`host_page_size()`, invariant du process). `on_notif_cqe` la lit via
    /// `self.page_size` pour le compteur `external_zc_pages_released`, ce qui
    /// retire l'appel `host_page_size()` du chemin drain (gated-off prod path :
    /// le drain ne paie plus rien quand `external_send` est `None`).
    page_size: usize,
}

// SAFETY (§172a.5.3 sister-shape) : `ExternalSendContext` détient des
// `libc::iovec`/`msghdr` (pointeurs bruts) via `ExternalSendSlot`, ce qui
// la rendrait `!Send` automatiquement. Le `iov_base` d'un slot pointe soit
// vers la mémoire du CALLER (chemin borrowed `send_external_zc`, `unsafe`),
// soit vers le buffer de l'`Arc` `owned` du slot (chemin owned). Dans les
// deux cas le `Send` est SAIN parce que :
//   1. la `ExternalSendContext` est MOVE vers le thread shard au boot
//      (`spawn`), AVANT tout send — il n'y a donc aucun slot in-flight (aucun
//      pointeur caller vivant) au moment du move ;
//   2. après le boot elle est single-shard-owned via `&mut UringUdp` — tout le
//      lifecycle (alloc / submit / drain de la CQE) se sérialise sur ce seul
//      thread, donc les pointeurs bruts ne traversent jamais une frontière de
//      thread pendant qu'un send est in-flight.
// Elle vit comme champ `UringUdp.external_send: Option<ExternalSendContext>` ;
// `UringUdp` a déjà un `unsafe impl Send` blanket (udp.rs) qui couvre ce champ.
// On rend l'`impl Send` explicite ici (défense en profondeur + lisibilité).
unsafe impl Send for ExternalSendContext {}

impl ExternalSendContext {
    /// Construit la table à `capacity` slots (déjà validée power-of-2 ≥ 64
    /// par `ExternalSendConfig::validate`). La free-list est remplie en
    /// ordre décroissant pour que les premiers `alloc` rendent 0, 1, 2…
    /// (LIFO pop ⇒ ordre croissant en pratique, cache-friendly au boot).
    pub(crate) fn new(capacity: u32) -> Self {
        let cap = capacity as usize;
        let mut slots = Vec::with_capacity(cap);
        slots.resize_with(cap, ExternalSendSlot::new);
        let mut free = Vec::with_capacity(cap);
        free.extend((0..capacity).rev());
        Self {
            slots: slots.into_boxed_slice(),
            free,
            capacity,
            // B2 fix-batch — résolu UNE fois au boot (invariant process).
            page_size: host_page_size(),
        }
    }

    /// Capacité totale de la table (nombre de slots). `#[cfg(test)]` only —
    /// sister-shape avec `free_len` / `slot_state` (le hot path n'a pas besoin
    /// de lire la capacité ; `alloc` retourne `None` directement à saturation).
    #[cfg(test)]
    #[inline]
    pub(crate) fn capacity(&self) -> u32 {
        self.capacity
    }

    /// Alloue un slot libre : pop la free-list, bump la generation, passe le
    /// slot en `InFlight`. Retourne le `seq` (= index) ou `None` si la table
    /// est saturée (tous les slots `InFlight`, aucune CQE terminale encore
    /// drainée — post-H2 il n'y a que `Free`/`InFlight`).
    #[inline]
    pub(crate) fn alloc(&mut self) -> Option<u32> {
        let seq = self.free.pop()?;
        let slot = &mut self.slots[seq as usize];
        slot.generation = slot.generation.wrapping_add(1);
        slot.state = ExternalSlotState::InFlight;
        slot.send_done = false;
        slot.prev_seen_in_flight = false;
        Some(seq)
    }

    /// Remet un slot dans la free-list (état `Free`, drop de l'`owned`).
    /// Chemin submit-Err : le SQE n'a jamais atteint le kernel, donc aucune
    /// CQE terminale n'arrivera ⇒ on récupère le slot immédiatement. Bump la
    /// generation (cohérence avec `alloc`/`on_notif_cqe` : tout reclaim avance
    /// la generation, donc un poll du token avorté lit `true`). Idempotent
    /// vis-à-vis du double-free via le garde d'état : un slot déjà `Free` n'est
    /// pas re-poussé (évite les doublons dans la free-list).
    #[inline]
    pub(crate) fn free_slot(&mut self, seq: u32) {
        let Some(slot) = self.slots.get_mut(seq as usize) else {
            return;
        };
        if matches!(slot.state, ExternalSlotState::Free) {
            return;
        }
        slot.state = ExternalSlotState::Free;
        slot.generation = slot.generation.wrapping_add(1);
        slot.send_done = false;
        slot.prev_seen_in_flight = false;
        slot.owned = None;
        self.free.push(seq);
    }

    /// Remplit le scratch (`iov`/`msghdr`) du slot `seq` pour un envoi
    /// couvrant `[iov_base, iov_base+iov_len)` vers la destination déjà
    /// écrite dans `slots[seq].name` (via [`Self::fill_name`]). Stocke
    /// éventuellement l'`Arc` owned. Retourne un pointeur stable vers le
    /// `msghdr` (valide tant que le slot reste alloué — adresse stable Box).
    ///
    /// # Safety
    ///
    /// Caller MUST keep `[iov_base, iov_base+iov_len)` valide jusqu'à la
    /// NOTIF CQE (garanti par la lifetime `'a` du token côté `send_external_zc`
    /// ou par l'`Arc` côté owned).
    ///
    /// `gup_pinned` (E-review M-2) : `true` quand l'envoi GUP-pin la source
    /// (`SENDMSG_ZC`), `false` pour le fallback non-ZC (copie). Détermine si la
    /// CQE terminale comptera `external_zc_pages_released` (jauge appairée avec
    /// `external_zc_pages_pinned`, bumpé uniquement sur les chemins ZC).
    #[inline]
    pub(crate) fn prepare(
        &mut self,
        seq: u32,
        iov_base: *mut libc::c_void,
        iov_len: usize,
        name_len: libc::socklen_t,
        owned: Option<Arc<[u8]>>,
        gup_pinned: bool,
    ) -> *const libc::msghdr {
        let slot = &mut self.slots[seq as usize];
        slot.owned = owned;
        slot.gup_pinned = gup_pinned;
        slot.iov = libc::iovec { iov_base, iov_len };
        slot.msghdr = libc::msghdr {
            msg_name: (&mut slot.name as *mut libc::sockaddr_storage).cast(),
            msg_namelen: name_len,
            msg_iov: std::ptr::from_mut(&mut slot.iov),
            msg_iovlen: 1,
            msg_control: std::ptr::null_mut(),
            msg_controllen: 0,
            msg_flags: 0,
        };
        std::ptr::from_ref(&slot.msghdr)
    }

    /// Remplit `dst` dans le scratch `name` du slot `seq` via le helper
    /// fourni, et retourne `name_len`. Découplé de `prepare` parce que le
    /// helper `socket_addr_to_storage` vit dans `udp.rs` (le caller le passe
    /// par closure pour éviter une dépendance circulaire de module).
    #[inline]
    pub(crate) fn fill_name(
        &mut self,
        seq: u32,
        fill: impl FnOnce(&mut libc::sockaddr_storage) -> libc::socklen_t,
    ) -> libc::socklen_t {
        let slot = &mut self.slots[seq as usize];
        fill(&mut slot.name)
    }

    /// Generation courante du slot `seq` (pour construire le token après
    /// `alloc` + `prepare`).
    #[inline]
    pub(crate) fn slot_generation(&self, seq: u32) -> u32 {
        self.slots.get(seq as usize).map_or(0, |s| s.generation)
    }

    /// B2 fix-batch — host page size cachée au boot (cf. champ `page_size`).
    /// Lue par les send methods pour le compteur `external_zc_pages_pinned`
    /// sans rappeler `host_page_size()` (évite le syscall `sysconf` par send).
    #[inline]
    pub(crate) fn page_size(&self) -> usize {
        self.page_size
    }

    /// H2 fix-batch — Poll PUR (read-only) par MISMATCH de generation.
    /// `true` ssi la generation du slot `seq` ne matche plus `generation` :
    /// la CQE terminale (`on_notif_cqe`) bump la generation au moment du
    /// reclaim, donc tant que le slot est `InFlight` à la generation d'origine
    /// le poll renvoie `false`, et une fois la CQE terminale arrivée (gen
    /// bumpée) il renvoie `true` À JAMAIS — strictement monotone (aucun flip
    /// true→false possible, contrairement à l'ancien test sur l'état
    /// `Released` que le reclaim cold-tick remettait `Free`). Un slot recyclé
    /// (`alloc` à une generation supérieure) lit aussi `true` pour l'ancien
    /// token : correct, car le recyclage exige que la CQE terminale d'origine
    /// soit déjà passée (le slot a transité par `Free` avant d'être re-alloué).
    /// `None` (OOB) ⇒ `true` (défensif).
    #[inline]
    pub(crate) fn slot_released(&self, seq: u32, generation: u32) -> bool {
        match self.slots.get(seq as usize) {
            Some(slot) => slot.generation != generation,
            None => true,
        }
    }

    /// CQE principale (`F_MORE` set) : marque `send_done` (diagnostic only).
    /// Ne libère rien (la libération mémoire est pilotée par la CQE terminale
    /// NOTIF). M4 fix-batch — vérifie `generation == gen` : une CQE périmée /
    /// dupliquée visant un slot recyclé (generation avancée) est ignorée, donc
    /// elle ne peut pas toucher le send en cours sur le slot réutilisé.
    #[inline]
    pub(crate) fn on_main_cqe(&mut self, seq: u32, gen: u32) {
        if let Some(slot) = self.slots.get_mut(seq as usize) {
            if slot.generation == gen && matches!(slot.state, ExternalSlotState::InFlight) {
                slot.send_done = true;
            }
        }
    }

    /// CQE TERMINALE (`F_MORE` clear) : kernel a fini de pinner les pages.
    /// H2 fix-batch — RECLAIM DIRECT : passe le slot `Free`, bump la generation
    /// (anti-ABA + monotonie du poll), drop l'`owned` (libère l'`Arc`),
    /// re-pousse l'index dans la free-list, et retourne le nombre de pages
    /// relâchées (`iov_len / page_size`, arrondi au supérieur) pour le compteur
    /// `external_zc_pages_released`. Pas d'étape `Released` intermédiaire : le
    /// slot est immédiatement ré-allouable, donc une rafale > capacité dans la
    /// même seconde ne reçoit plus de `WouldBlock` spurieux une fois la CQE
    /// drainée (liveness).
    ///
    /// Couvre les 3 formes de CQE terminale (toutes ont `F_MORE` clear) : la
    /// NOTIF ZC normale, la CQE d'erreur ZC single-shot, et l'unique CQE du
    /// path non-ZC (plain `SendMsg`, jamais de `F_MORE`).
    ///
    /// M4 fix-batch — gardé par `generation == gen` : une CQE périmée /
    /// dupliquée visant un slot déjà recyclé (generation avancée) est un no-op
    /// (retourne 0), donc elle ne peut PAS libérer de la mémoire GUP-pinnée
    /// d'un send ultérieur (pas d'UAF).
    #[inline]
    pub(crate) fn on_notif_cqe(&mut self, seq: u32, gen: u32) -> u64 {
        // Borrow split (B2) : lire `self.page_size` AVANT de muter
        // `self.slots`/`self.free` (deux emprunts disjoints de `self`).
        let page_size = self.page_size;
        // `if let` (vs `let...else { return 0 }`) : the guarded body returns the
        // page count, the OOB / stale-gen / already-Free defense falls through
        // to the trailing `0` — clippy-clean.
        if let Some(slot) = self.slots.get_mut(seq as usize) {
            // M4 : generation match + slot encore InFlight (anti double-reclaim
            // + anti-stale-CQE). Une CQE dupliquée (2ᵉ passage) lit gen bumpée
            // ⇒ no-op.
            if slot.generation == gen && matches!(slot.state, ExternalSlotState::InFlight) {
                // E-review M-2 : ne compter les pages relâchées QUE pour un send
                // GUP-pinné (ZC). Le fallback non-ZC (copie kernel) ne pin rien
                // et ne bumpe jamais `external_zc_pages_pinned` ⇒ retourner 0 ici
                // garde la jauge appairée `pinned ≈ released` honnête.
                let pages = if slot.gup_pinned && page_size != 0 {
                    slot.iov.iov_len.div_ceil(page_size) as u64
                } else {
                    0
                };
                slot.owned = None;
                slot.gup_pinned = false;
                slot.state = ExternalSlotState::Free;
                slot.generation = slot.generation.wrapping_add(1);
                slot.send_done = false;
                slot.prev_seen_in_flight = false;
                self.free.push(seq);
                return pages;
            }
        }
        0
    }

    /// H2 fix-batch — Balayage cold-tick de DÉTECTION (ne récupère RIEN).
    ///
    /// Un slot `InFlight` dont la CQE terminale n'est pas encore arrivée tient
    /// de la mémoire GUP-pinnée côté kernel : le reclaim forcé libérerait cette
    /// mémoire (drop `owned`, re-alloc) pendant que le NIC DMA encore ⇒ UAF.
    /// Donc ce balayage NE FAIT QUE COMPTER les slots restés `InFlight` sur
    /// au moins un intervalle cold-tick complet (≈ 1 s) — un signal de
    /// « send jamais complété / kernel wedge / consumer non-drainant ».
    ///
    /// Mécanique : à chaque passage, un slot `InFlight` vu pour la 1ʳᵉ fois
    /// set `prev_seen_in_flight` ; vu une 2ᵉ fois consécutive (toujours
    /// `InFlight`), il est compté stuck. La CQE terminale (`on_notif_cqe`)
    /// repasse le slot `Free` et reset le flag, donc un send qui complète
    /// normalement entre 2 balayages n'est jamais compté.
    ///
    /// Early-out : si `free.len() == capacity`, aucun slot n'est in-flight ⇒
    /// retour immédiat (0).
    #[inline]
    pub(crate) fn detect_stuck_in_flight(&mut self) -> u64 {
        if self.free.len() as u32 == self.capacity {
            return 0;
        }
        let mut stuck = 0u64;
        for seq in 0..self.capacity {
            let slot = &mut self.slots[seq as usize];
            if matches!(slot.state, ExternalSlotState::InFlight) {
                if slot.prev_seen_in_flight {
                    stuck += 1;
                } else {
                    slot.prev_seen_in_flight = true;
                }
            } else {
                slot.prev_seen_in_flight = false;
            }
        }
        stuck
    }

    /// Nombre de slots actuellement libres (test/observability).
    #[cfg(test)]
    pub(crate) fn free_len(&self) -> usize {
        self.free.len()
    }

    /// État du slot `seq` (test only).
    #[cfg(test)]
    pub(crate) fn slot_state(&self, seq: u32) -> Option<ExternalSlotState> {
        self.slots.get(seq as usize).map(|s| s.state)
    }
}

/// §172.12.6 Path A — host page size for the GUP page-pin accounting counters
/// (`external_zc_pages_pinned` / `_released`). Mirrors the in-repo idiom in
/// `TcpZcrxConfig::validate` : `sysconf(_SC_PAGESIZE)` with a 4096 fallback.
/// Feeds OBSERVABILITY only (not correctness), so a pessimistic fallback is
/// harmless. `pub(crate)` so the `drain_completions` external-send NOTIF branch
/// (in `udp.rs`) reads it once-per-drain for `external_zc_pages_released`.
#[inline]
pub(crate) fn host_page_size() -> usize {
    #[cfg(unix)]
    {
        // SAFETY (F9-A1) : sysconf(2) is POSIX.1 thread-safe with no side
        // effects ; returns -1 on Err, treated as the canonical 4096 fallback.
        let v = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
        if v > 0 {
            v as usize
        } else {
            4096
        }
    }
    #[cfg(not(unix))]
    {
        4096
    }
}

impl<const S: usize, const SS: usize> UringUdpBound<S, SS> {
    /// §172.12.6 Path A — Send `payload` to `dst` via `SENDMSG_ZC` with an
    /// EXTERNAL iovec (no `buf_index` — the kernel GUP-pins the user pages and
    /// the NIC DMAs directly out of `payload`). Returns a [`ZcSendToken<'a>`].
    /// On a kernel without `SENDMSG_ZC` (`!caps.send_msg_zc`, kernel < 6.1)
    /// this routes to [`Self::send_external_non_zc`] (a plain `SendMsg` copy,
    /// no GUP — the kernel copies at submit, so the borrowed-path hazard below
    /// does NOT apply on the fallback ; the unified signature keeps it `unsafe`
    /// for API uniformity).
    ///
    /// # Safety
    ///
    /// On the ZC path the kernel GUP-pins `payload` until the terminal NOTIF
    /// CQE (`F_MORE = 0`). The caller MUST NOT drop the returned token NOR let
    /// `payload` be freed or mutated until [`ZcSendToken::is_complete`] (which
    /// calls [`Self::external_send_slot_released`]) returns `true`. The `'a`
    /// lifetime only forbids dropping the source *while the token lives* — it
    /// does NOT prevent `drop(token); free(payload);` BEFORE the NOTIF, which
    /// would let the kernel read freed/reused memory (data corruption /
    /// info-leak). For a SAFE fire-and-forget API use
    /// [`Self::send_external_zc_owned`] (the slot holds an `Arc<[u8]>` clone
    /// that outlives an early token drop).
    ///
    /// # Errors
    /// - `Unsupported` if the external-send path is disabled (`external_send`
    ///   is `None` — operator did not opt in, or the kernel lacked the
    ///   capability under `Auto`).
    /// - `WouldBlock` if the in-flight slot-table is exhausted (all
    ///   `external_notif_capacity` slots in-flight) — bumps
    ///   `external_send_slot_exhausted`.
    /// - Propagates any `io_uring` submit error (the slot is reclaimed first —
    ///   no leak).
    // Consumer (tests) wire-in lands in chunk T.
    #[allow(dead_code)]
    pub unsafe fn send_external_zc<'a>(
        &mut self,
        payload: &'a [u8],
        dst: SocketAddr,
    ) -> io::Result<ZcSendToken<'a>> {
        // SAFETY F9-D : Pin projection — no move-out of `*self.inner`.
        let udp = self.pin_get_inner_mut();
        // Fallback non-ZC quand le kernel ne supporte pas SENDMSG_ZC.
        if !udp.capabilities.send_msg_zc {
            return self.send_external_non_zc(payload, dst);
        }
        // Arc clone du stats handle pour bumper les compteurs sans re-borrow
        // conflict avec `&mut udp.external_send` / `&mut udp.core` (sister-shape
        // `submit_lease` LeaseReleaseGuard Arc clone — ~5 ns).
        let stats = std::sync::Arc::clone(&udp.stats);
        let payload_len = payload.len();
        let payload_ptr = payload.as_ptr() as *mut libc::c_void;

        // H1 fix-batch — SINGLE `as_mut()` scope spanning alloc + fill_name +
        // prepare + slot_generation + page_size, returning
        // `(seq, msghdr_ptr, generation, page_size)`. Le `*const msghdr` reste
        // valide après la fermeture du scope `&mut` : il pointe dans le
        // `Box<[slot]>` à adresse stable, pas dans l'emprunt. Élimine le
        // `.expect()` prod du re-borrow (project guidelines §0.1).
        //
        // INVARIANT (E-review aspect-7a) — il n'y a AUCUN `?` fallible entre le
        // `alloc()` ci-dessous et le `match submit_res` final : le seul reclaim
        // du slot est manuel (`free_slot` dans la branche `Err`), sans filet
        // RAII à la `submit_lease::LeaseReleaseGuard`. Un `?` inséré ici par une
        // édition future fuirait le slot silencieusement. Si une étape faillible
        // doit s'intercaler, adopter un `SlotReclaimGuard` (sister `submit_lease`)
        // AVANT de l'ajouter.
        let (seq, msghdr_ptr, generation, page_size) = {
            let ctx = udp.external_send.as_mut().ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::Unsupported,
                    "external send disabled (external_send.allow_external_zc != Force/Auto \
                     or kernel lacks SENDMSG_ZC)",
                )
            })?;
            let seq = match ctx.alloc() {
                Some(seq) => seq,
                None => {
                    crate::bump!(stats.fields().external_send_slot_exhausted);
                    return Err(io::Error::new(
                        io::ErrorKind::WouldBlock,
                        "external send slot table exhausted (all in-flight)",
                    ));
                }
            };
            let name_len = ctx.fill_name(seq, |storage| socket_addr_to_storage(dst, storage));
            // gup_pinned = true : SENDMSG_ZC pin la source (chemin GUP).
            let msghdr_ptr = ctx.prepare(seq, payload_ptr, payload_len, name_len, None, true);
            (seq, msghdr_ptr, ctx.slot_generation(seq), ctx.page_size())
        };

        // Build le SQE SENDMSG_ZC SANS buf_index (chemin GUP) + submit (hors scope `&mut ctx`).
        let socket_fd = udp.socket.as_raw_fd();
        let entry = opcode::SendMsgZc::new(types::Fd(socket_fd), msghdr_ptr)
            .build()
            .user_data(external_send_user_data(seq, generation));
        // SAFETY F9-A : `msghdr_ptr` pointe vers `ctx.slots[seq].msghdr` à
        // adresse stable (Box) ; le slot reste InFlight (donc le scratch
        // immuable) jusqu'à la CQE terminale. `payload` reste valide via le
        // contrat `# Safety` (poll-before-drop). Le kernel GUP-pin les pages.
        let submit_res = udp
            .core
            .push_sqe(entry, stats.fields(), &udp.hot_counters)
            .and_then(|()| udp.core.submit().map(|_| ()));

        match submit_res {
            Ok(()) => {
                let s = stats.fields();
                crate::bump!(s.external_zc_sends);
                let pages = if page_size == 0 {
                    0
                } else {
                    payload_len.div_ceil(page_size) as u64
                };
                crate::bump!(s.external_zc_pages_pinned, pages);
                Ok(ZcSendToken::borrowed(seq, generation))
            }
            Err(e) => {
                // Le SQE n'a pas atteint le kernel ⇒ récupère le slot (pas de
                // leak, sister-shape avec la branche Err de `submit_lease`).
                if let Some(ctx) = udp.external_send.as_mut() {
                    ctx.free_slot(seq);
                }
                Err(e)
            }
        }
    }

    /// §172.12.6 Path A — Owned (`'static`) SAFE variant of
    /// [`Self::send_external_zc`] for cross-thread / fire-and-forget patterns.
    /// Takes an `Arc<[u8]>` (no stack borrow) and returns a
    /// `ZcSendToken<'static>` ; the per-slot `owned` clone keeps the buffer
    /// alive until the terminal CQE drops it, so this path is **safe by
    /// construction** — unlike the borrowed [`Self::send_external_zc`], an early
    /// token drop cannot free the buffer out from under the kernel (the slot's
    /// `Arc` clone outlives the token). The returned token ALSO holds an `Arc`
    /// clone, so the caller may drop theirs immediately.
    ///
    /// This is why this method is a safe `fn` while the borrowed sibling is an
    /// `unsafe fn` : ownership transfer replaces the poll-before-drop contract.
    ///
    /// # Errors
    /// Same as [`Self::send_external_zc`].
    // Consumer (tests) wire-in lands in chunk T.
    #[allow(dead_code)]
    pub fn send_external_zc_owned(
        &mut self,
        payload: Arc<[u8]>,
        dst: SocketAddr,
    ) -> io::Result<ZcSendToken<'static>> {
        let udp = self.pin_get_inner_mut();
        if !udp.capabilities.send_msg_zc {
            return self.send_external_non_zc_owned(payload, dst);
        }
        let stats = std::sync::Arc::clone(&udp.stats);
        let payload_len = payload.len();
        let payload_ptr = payload.as_ptr() as *mut libc::c_void;

        // H1 fix-batch — SINGLE `as_mut()` scope (cf. `send_external_zc`).
        let (seq, msghdr_ptr, generation, page_size) = {
            let ctx = udp.external_send.as_mut().ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::Unsupported,
                    "external send disabled (external_send.allow_external_zc != Force/Auto \
                     or kernel lacks SENDMSG_ZC)",
                )
            })?;
            let seq = match ctx.alloc() {
                Some(seq) => seq,
                None => {
                    crate::bump!(stats.fields().external_send_slot_exhausted);
                    return Err(io::Error::new(
                        io::ErrorKind::WouldBlock,
                        "external send slot table exhausted (all in-flight)",
                    ));
                }
            };
            let name_len = ctx.fill_name(seq, |storage| socket_addr_to_storage(dst, storage));
            // Stocke l'Arc dans le slot (libéré sur la CQE terminale).
            // gup_pinned = true : SENDMSG_ZC pin la source (chemin GUP).
            let msghdr_ptr = ctx.prepare(
                seq,
                payload_ptr,
                payload_len,
                name_len,
                Some(Arc::clone(&payload)),
                true,
            );
            (seq, msghdr_ptr, ctx.slot_generation(seq), ctx.page_size())
        };

        let socket_fd = udp.socket.as_raw_fd();
        let entry = opcode::SendMsgZc::new(types::Fd(socket_fd), msghdr_ptr)
            .build()
            .user_data(external_send_user_data(seq, generation));
        // SAFETY F9-A : comme `send_external_zc`, mais `payload` (Arc) reste
        // vivant via le clone détenu par le slot (`owned`) ET par le token.
        let submit_res = udp
            .core
            .push_sqe(entry, stats.fields(), &udp.hot_counters)
            .and_then(|()| udp.core.submit().map(|_| ()));

        match submit_res {
            Ok(()) => {
                let s = stats.fields();
                crate::bump!(s.external_zc_sends);
                let pages = if page_size == 0 {
                    0
                } else {
                    payload_len.div_ceil(page_size) as u64
                };
                crate::bump!(s.external_zc_pages_pinned, pages);
                Ok(ZcSendToken::owned(seq, generation, payload))
            }
            Err(e) => {
                if let Some(ctx) = udp.external_send.as_mut() {
                    // `free_slot` drop le `owned` du slot ; le token n'a pas été
                    // construit ⇒ l'Arc `payload` (encore détenu par le caller)
                    // n'est pas leaké.
                    ctx.free_slot(seq);
                }
                Err(e)
            }
        }
    }

    /// §172.12.6 Path A — non-ZC fallback (`!caps.send_msg_zc`, kernel < 6.1) :
    /// plain `SendMsg` (the kernel copies `payload` into the socket buffer at
    /// submit time, NO GUP). There is no NOTIF CQE ; the single completion CQE
    /// is terminal, so `is_complete` is `true` after the next drain. Bumps
    /// `external_zc_fallback_nozc`.
    ///
    /// **Safe** (`fn`, not `unsafe fn`) : because the kernel copies the payload
    /// during the `SendMsg` submit, the source need NOT outlive the submit —
    /// the borrowed-path poll-before-drop hazard of [`Self::send_external_zc`]
    /// does not exist here. Called from the `unsafe` `send_external_zc` ZC path
    /// as the no-caps fallback (safe-from-unsafe is fine). Still allocates a
    /// slot + token so the API surface is uniform (the caller polls
    /// `is_complete` exactly as on the ZC path).
    // Consumer (tests) wire-in lands in chunk T.
    #[allow(dead_code)]
    fn send_external_non_zc<'a>(
        &mut self,
        payload: &'a [u8],
        dst: SocketAddr,
    ) -> io::Result<ZcSendToken<'a>> {
        let seq = self.external_send_non_zc_submit(
            payload.as_ptr() as *mut libc::c_void,
            payload.len(),
            dst,
            None,
        )?;
        let generation = self
            .inner
            .external_send
            .as_ref()
            .map_or(0, |c| c.slot_generation(seq));
        Ok(ZcSendToken::borrowed(seq, generation))
    }

    /// §172.12.6 Path A — owned non-ZC fallback. Same as
    /// [`Self::send_external_non_zc`] but stores the `Arc` in the slot (for API
    /// uniformity with `send_external_zc_owned`).
    // Consumer (tests) wire-in lands in chunk T.
    #[allow(dead_code)]
    fn send_external_non_zc_owned(
        &mut self,
        payload: Arc<[u8]>,
        dst: SocketAddr,
    ) -> io::Result<ZcSendToken<'static>> {
        let ptr = payload.as_ptr() as *mut libc::c_void;
        let len = payload.len();
        let seq = self.external_send_non_zc_submit(ptr, len, dst, Some(Arc::clone(&payload)))?;
        let generation = self
            .inner
            .external_send
            .as_ref()
            .map_or(0, |c| c.slot_generation(seq));
        Ok(ZcSendToken::owned(seq, generation, payload))
    }

    /// Shared body for the two non-ZC fallback entry points : alloc a slot,
    /// fill the scratch, build a plain `SendMsg` SQE, submit. Returns the
    /// allocated `seq` on success (the caller builds the token). Reclaims the
    /// slot on submit error (no leak). Bumps `external_zc_fallback_nozc`.
    fn external_send_non_zc_submit(
        &mut self,
        payload_ptr: *mut libc::c_void,
        payload_len: usize,
        dst: SocketAddr,
        owned: Option<Arc<[u8]>>,
    ) -> io::Result<u32> {
        let udp = self.pin_get_inner_mut();
        let stats = std::sync::Arc::clone(&udp.stats);

        // H1 fix-batch — SINGLE `as_mut()` scope (alloc + fill_name + prepare +
        // slot_generation) returning `(seq, msghdr_ptr, generation)`. Le
        // `*const msghdr` reste valide hors scope (adresse stable `Box`).
        // Élimine le `.expect()` prod du re-borrow (project guidelines §0.1).
        let (seq, msghdr_ptr, generation) = {
            let ctx = udp.external_send.as_mut().ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::Unsupported,
                    "external send disabled (external_send.allow_external_zc != Force/Auto)",
                )
            })?;
            let seq = match ctx.alloc() {
                Some(seq) => seq,
                None => {
                    crate::bump!(stats.fields().external_send_slot_exhausted);
                    return Err(io::Error::new(
                        io::ErrorKind::WouldBlock,
                        "external send slot table exhausted (all in-flight)",
                    ));
                }
            };
            let name_len = ctx.fill_name(seq, |storage| socket_addr_to_storage(dst, storage));
            // gup_pinned = false : le fallback non-ZC COPIE la source (aucune
            // page pinnée) ⇒ la CQE terminale ne comptera pas `_pages_released`.
            let msghdr_ptr = ctx.prepare(seq, payload_ptr, payload_len, name_len, owned, false);
            (seq, msghdr_ptr, ctx.slot_generation(seq))
        };

        let socket_fd = udp.socket.as_raw_fd();
        // Plain SendMsg (non-ZC) — pas de NOTIF, la 1ère CQE est terminale.
        let entry = opcode::SendMsg::new(types::Fd(socket_fd), msghdr_ptr)
            .build()
            .user_data(external_send_user_data(seq, generation));
        // SAFETY F9-A : msghdr scratch à adresse stable (Box) ; le kernel
        // copie le payload (pas de GUP), donc la source n'a besoin de rester
        // valide que pour la durée du SQE build + submit. Le slot reste
        // InFlight jusqu'à la CQE (terminale) — drainée par drain_completions.
        let submit_res = udp
            .core
            .push_sqe(entry, stats.fields(), &udp.hot_counters)
            .and_then(|()| udp.core.submit().map(|_| ()));

        match submit_res {
            Ok(()) => {
                crate::bump!(stats.fields().external_zc_fallback_nozc);
                Ok(seq)
            }
            Err(e) => {
                if let Some(ctx) = udp.external_send.as_mut() {
                    ctx.free_slot(seq);
                }
                Err(e)
            }
        }
    }

    /// §172.12.6 Path A — Pure poll (read-only, H2 fix-batch) : `true` ssi the
    /// external-send slot `seq`'s `generation` no longer matches `generation`
    /// (the terminal CQE bumped it on reclaim) — strictly monotone, never flips
    /// back to `false`. `false` while the slot is still in-flight at that
    /// generation. Returns `true` (defensively "complete") when the external-send
    /// path is disabled or the slot was recycled to a higher generation — the
    /// caller may then release its source. This is the implementation behind
    /// [`ZcSendToken::is_complete`].
    // Consumer (tests) wire-in lands in chunk T.
    #[allow(dead_code)]
    pub fn external_send_slot_released(&self, seq: u32, generation: u32) -> bool {
        // `is_none_or` : disabled path (None) ⇒ defensively "complete" (the
        // caller may release its source) ; Some ⇒ delegate to the pure
        // `slot_released` read.
        self.inner
            .external_send
            .as_ref()
            .is_none_or(|c| c.slot_released(seq, generation))
    }

    /// §172.12.6 Path A — Cold-tick stuck-detection sweep (driven by
    /// `cold_tick_1hz`). H2 fix-batch — NE récupère AUCUN slot (un slot
    /// `InFlight` tient de la mémoire GUP-pinnée ; le reclaim forcé serait un
    /// UAF). Compte les slots restés `InFlight` sur ≥ 1 intervalle cold-tick
    /// complet (≈ 1 s) via [`ExternalSendContext::detect_stuck_in_flight`] —
    /// un signal de kernel-wedge / consumer non-drainant / send jamais complété.
    /// Le compte est accumulé dans `zc_token_drop_pending` (le nom du compteur
    /// est conservé pour la stabilité du cluster Cl15 ; sa SÉMANTIQUE est
    /// désormais « sends bloqués in-flight », pas « tokens droppés »), avec la
    /// cadence `eprintln!` gatée par `ExternalSendConfig.zc_token_drop_policy`.
    /// La récupération réelle d'un slot se fait sur sa CQE terminale
    /// (`on_notif_cqe`), pas ici.
    ///
    /// Cheap on the common path : early-return when `external_send` is `None`
    /// (1 `Option` discriminant load) ; l'`detect_stuck_in_flight` interne
    /// early-out aussi quand aucun slot n'est in-flight.
    pub(crate) fn reclaim_external_send(&mut self) {
        // Early-out cheap (disabled shards : 1 Option load).
        if self.inner.external_send.is_none() {
            return;
        }
        let udp = self.pin_get_inner_mut();
        let policy = udp.external_send_drop_policy;
        let stuck = match udp.external_send.as_mut() {
            Some(ctx) => ctx.detect_stuck_in_flight(),
            None => 0,
        };
        if stuck == 0 {
            return;
        }
        crate::bump!(udp.stats.fields().zc_token_drop_pending, stuck);
        // Diagnostics selon la policy (runtime-agnostic : eprintln!, jamais log).
        use crate::io::config::TokenDropPolicy;
        let warn = match policy {
            TokenDropPolicy::Ignore => false,
            // Auto + Warn : warn (debug + release).
            TokenDropPolicy::Warn | TokenDropPolicy::Auto => true,
            // Panic : debug-only hard-fail (tests) ; en release, warn.
            TokenDropPolicy::Panic => {
                #[cfg(debug_assertions)]
                panic!(
                    "§172.12.6 external-send drop policy = Panic : {stuck} external-send \
                     slot(s) stuck InFlight across ≥ 1 cold-tick interval (terminal CQE \
                     never arrived — kernel wedge / non-draining consumer)"
                );
                #[cfg(not(debug_assertions))]
                true
            }
        };
        if warn {
            eprintln!(
                "io_uring: §172.12.6 external-send watchdog — {stuck} send(s) stuck InFlight \
                 across ≥ 1 cold-tick interval (terminal CQE never arrived ; \
                 kernel wedge / non-draining consumer signal)."
            );
        }
    }
}

#[cfg(test)]
mod tests {
    //! §172.12.6 validation-matrix (vit avec les tests) :
    //! - **loom : N/A** — `ExternalSendContext` est `&mut UringUdp`
    //!   single-shard-owned (aucun nouveau protocole lock-free ; le
    //!   `ZcSendToken` est `!Send` via `_not_send`). Pas d'entrelacement
    //!   cross-thread à explorer.
    //! - **miri : 16/16 GREEN** sous Tree Borrows. Les 16 tests state-machine
    //!   ci-dessous passent via
    //!   `MIRIFLAGS="-Zmiri-tree-borrows" cargo +nightly miri test -p
    //!   charting-transport --lib io::linux_uring::external_send::tests::`
    //!   (~38 s, nightly 1.97.0 `14196dbfa` 2026-04-12 — R5 fix-batch). Valide
    //!   les points aliasing-sensibles SANS vrai ring : les projections
    //!   raw-pointer `prepare` (`&mut slot.iov`/`&mut slot.msghdr` →
    //!   `*const msghdr` tenu hors scope `&mut`), la lecture `on_notif_cqe`
    //!   (`slot.iov.iov_len` + drop de l'`owned` Arc), l'arithmétique pointeur
    //!   slot-table. Le chemin kernel GUP réel est, lui, exercé par les tests
    //!   on-wire (`udp.rs::external_send_*`).
    use super::*;

    #[test]
    fn context_new_fills_free_list_power_of_two() {
        let ctx = ExternalSendContext::new(64);
        assert_eq!(ctx.capacity(), 64);
        assert_eq!(ctx.free_len(), 64);
        // `page_size` cachée au boot ≥ 1 (host page size, fallback 4096).
        assert!(ctx.page_size() >= 1);
        // Tous les slots démarrent Free.
        for seq in 0..64 {
            assert_eq!(ctx.slot_state(seq), Some(ExternalSlotState::Free));
        }
    }

    /// M3 fix-batch — `ExternalSendConfig::validate` enforces an UPPER bound on
    /// `external_notif_capacity` (≤ 65536) so an operator value like 2^31 cannot
    /// allocate ~400 GB at boot. Lives here (vs config.rs) alongside the rest of
    /// the external-send unit coverage ; validates via the fully-qualified path.
    #[test]
    fn external_send_config_rejects_oversized_capacity() {
        use crate::io::config::{ExternalSendConfig, Toggle, TokenDropPolicy};
        // power-of-2, in-range ⇒ OK (when enabled).
        let ok = ExternalSendConfig {
            allow_external_zc: Toggle::Auto,
            external_notif_capacity: 65_536,
            zc_token_drop_policy: TokenDropPolicy::Auto,
        };
        assert!(ok.validate().is_ok(), "65536 is the upper bound (inclusive)");
        // power-of-2 but ABOVE the cap ⇒ rejected.
        let too_big = ExternalSendConfig {
            allow_external_zc: Toggle::Auto,
            external_notif_capacity: 131_072,
            zc_token_drop_policy: TokenDropPolicy::Auto,
        };
        let err = too_big.validate().expect_err("131072 must be rejected (> 65536 cap)");
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
        // Disable short-circuits regardless of the (placeholder) capacity.
        let disabled = ExternalSendConfig {
            allow_external_zc: Toggle::Disable,
            external_notif_capacity: 131_072,
            zc_token_drop_policy: TokenDropPolicy::Auto,
        };
        assert!(disabled.validate().is_ok(), "Disable short-circuits the cap gate");
    }

    #[test]
    fn alloc_bumps_generation_and_sets_in_flight() {
        let mut ctx = ExternalSendContext::new(64);
        let seq = ctx.alloc().expect("free slot available");
        assert_eq!(ctx.slot_state(seq), Some(ExternalSlotState::InFlight));
        // Generation passe de 0 à 1 au premier alloc.
        assert_eq!(ctx.slot_generation(seq), 1);
        assert_eq!(ctx.free_len(), 63);
    }

    #[test]
    fn alloc_exhaustion_returns_none() {
        let mut ctx = ExternalSendContext::new(64);
        for _ in 0..64 {
            assert!(ctx.alloc().is_some());
        }
        assert!(ctx.alloc().is_none(), "table saturée ⇒ None");
        assert_eq!(ctx.free_len(), 0);
    }

    #[test]
    fn free_slot_returns_to_free_list_and_is_idempotent() {
        let mut ctx = ExternalSendContext::new(64);
        let seq = ctx.alloc().unwrap();
        assert_eq!(ctx.free_len(), 63);
        ctx.free_slot(seq);
        assert_eq!(ctx.slot_state(seq), Some(ExternalSlotState::Free));
        assert_eq!(ctx.free_len(), 64);
        // Double free : no-op (pas de doublon dans la free-list).
        ctx.free_slot(seq);
        assert_eq!(ctx.free_len(), 64);
    }

    #[test]
    fn notif_cqe_reclaims_directly_to_free_and_counts_pages() {
        let mut ctx = ExternalSendContext::new(64);
        let page = ctx.page_size();
        let seq = ctx.alloc().unwrap();
        let gen = ctx.slot_generation(seq);
        // Payload de 3 pages (2 pages + 1 B ⇒ ⌈(2·page+1)/page⌉ = 3).
        // gup_pinned = true (ZC) ⇒ la CQE terminale compte les pages.
        ctx.prepare(seq, std::ptr::null_mut(), 2 * page + 1, 16, None, true);
        ctx.on_main_cqe(seq, gen);
        let free_before = ctx.free_len();
        let pages = ctx.on_notif_cqe(seq, gen);
        assert_eq!(pages, 3, "2·page+1 B ⇒ 3 pages");
        // H2 direct reclaim : slot Free immédiatement + generation bumpée + de
        // retour dans la free-list (pas d'étape Released, pas de cold tick).
        assert_eq!(ctx.slot_state(seq), Some(ExternalSlotState::Free));
        assert_eq!(
            ctx.slot_generation(seq),
            gen.wrapping_add(1),
            "terminal CQE bumps the generation"
        );
        assert_eq!(ctx.free_len(), free_before + 1, "slot back in the free-list");
        // is_complete : le poll au gen d'origine lit true (gen a avancé).
        assert!(ctx.slot_released(seq, gen));
    }

    #[test]
    fn notif_cqe_double_does_not_double_count() {
        let mut ctx = ExternalSendContext::new(64);
        let page = ctx.page_size();
        let seq = ctx.alloc().unwrap();
        let gen = ctx.slot_generation(seq);
        ctx.prepare(seq, std::ptr::null_mut(), page, 16, None, true);
        assert_eq!(ctx.on_notif_cqe(seq, gen), 1);
        // 2ᵉ appel au MÊME gen : le slot est Free + gen bumpée ⇒ no-op (0),
        // pas de double-count ni de double-push dans la free-list.
        let free_after_first = ctx.free_len();
        assert_eq!(ctx.on_notif_cqe(seq, gen), 0);
        assert_eq!(ctx.free_len(), free_after_first, "no double free-list push");
    }

    #[test]
    fn slot_released_is_pure_generation_mismatch() {
        let mut ctx = ExternalSendContext::new(64);
        let seq = ctx.alloc().unwrap();
        let generation = ctx.slot_generation(seq);
        // In-Flight à la generation courante ⇒ pas released.
        assert!(!ctx.slot_released(seq, generation));
        // Terminal CQE bump la generation ⇒ le poll au gen d'origine lit true.
        ctx.on_notif_cqe(seq, generation);
        assert!(ctx.slot_released(seq, generation));
        // N'importe quelle generation différente ⇒ true (mismatch pur).
        assert!(ctx.slot_released(seq, generation.wrapping_sub(1)));
    }

    #[test]
    fn slot_released_monotone_after_terminal_cqe() {
        // H2 monotonie : une fois la CQE terminale passée (gen bumpée), le poll
        // au gen d'origine reste true À JAMAIS — y compris après un re-alloc du
        // même slot (qui bump encore la generation).
        let mut ctx = ExternalSendContext::new(64);
        let seq = ctx.alloc().unwrap();
        let stale_gen = ctx.slot_generation(seq);
        ctx.on_notif_cqe(seq, stale_gen);
        // Reclaim direct ⇒ slot Free + gen bumpée ⇒ poll au stale_gen = true.
        assert!(ctx.slot_released(seq, stale_gen));
        // Re-alloc le même slot (LIFO pop le rend immédiatement) : la
        // generation avance encore ⇒ toujours true pour le token d'origine.
        let mut reused = ctx.alloc().unwrap();
        while reused != seq {
            reused = ctx.alloc().unwrap();
        }
        assert_ne!(
            ctx.slot_generation(seq),
            stale_gen,
            "recycle advances the generation further"
        );
        assert!(
            ctx.slot_released(seq, stale_gen),
            "stale generation ⇒ poll stays true (monotone, anti-ABA)"
        );
    }

    #[test]
    fn detect_stuck_in_flight_counts_slots_in_flight_across_two_sweeps() {
        let mut ctx = ExternalSendContext::new(64);
        // Aucun slot in-flight ⇒ early-out, 0.
        assert_eq!(ctx.detect_stuck_in_flight(), 0);
        let a = ctx.alloc().unwrap();
        let gen_a = ctx.slot_generation(a);
        // 1er balayage : a est InFlight pour la 1ʳᵉ fois ⇒ marqué, pas compté.
        assert_eq!(ctx.detect_stuck_in_flight(), 0);
        // 2ᵉ balayage sans complétion : a toujours InFlight ⇒ compté stuck.
        assert_eq!(ctx.detect_stuck_in_flight(), 1);
        // Complète a via sa CQE terminale ⇒ Free.
        ctx.on_notif_cqe(a, gen_a);
        assert_eq!(ctx.slot_state(a), Some(ExternalSlotState::Free));
        // Prochain balayage : plus aucun slot in-flight ⇒ 0 (early-out).
        assert_eq!(ctx.detect_stuck_in_flight(), 0);
    }

    #[test]
    fn on_notif_cqe_with_stale_generation_is_noop() {
        // M4 : une CQE terminale au gen périmé ne touche pas un send ultérieur
        // sur le même slot recyclé (pas de libération de mémoire GUP-pinnée).
        let mut ctx = ExternalSendContext::new(64);
        let page = ctx.page_size();
        let seq = ctx.alloc().unwrap();
        let gen_g = ctx.slot_generation(seq); // = G
        // Reclaim le slot (CQE terminale au bon gen) ⇒ gen passe à G+1.
        ctx.on_notif_cqe(seq, gen_g);
        // Re-alloc le même slot ⇒ gen passe à G+2, nouveau send in-flight.
        let mut reused = ctx.alloc().unwrap();
        while reused != seq {
            reused = ctx.alloc().unwrap();
        }
        ctx.prepare(seq, std::ptr::null_mut(), page, 16, None, true);
        let gen_g2 = ctx.slot_generation(seq);
        assert_eq!(gen_g2, gen_g.wrapping_add(2), "two reclaims/allocs ⇒ G+2");
        let free_before = ctx.free_len();
        // Une CQE terminale STALE au gen G d'origine ⇒ no-op (0), le send G+2
        // reste InFlight, le slot n'est PAS re-poussé dans la free-list.
        assert_eq!(ctx.on_notif_cqe(seq, gen_g), 0, "stale-gen terminal CQE is a no-op");
        assert_eq!(ctx.slot_state(seq), Some(ExternalSlotState::InFlight));
        assert_eq!(ctx.slot_generation(seq), gen_g2, "gen unaffected by stale CQE");
        assert_eq!(ctx.free_len(), free_before, "slot not freed by stale CQE");
        // La VRAIE CQE terminale (gen G+2) récupère le slot.
        assert_eq!(ctx.on_notif_cqe(seq, gen_g2), 1);
        assert_eq!(ctx.slot_state(seq), Some(ExternalSlotState::Free));
    }

    #[test]
    fn token_owned_holds_arc_alive() {
        let arc: Arc<[u8]> = Arc::from(vec![1u8, 2, 3].into_boxed_slice());
        let weak = Arc::downgrade(&arc);
        let token = ZcSendToken::owned(0, 1, arc);
        // L'Arc reste vivant tant que le token vit (refcount ≥ 1 via _owned).
        assert!(weak.upgrade().is_some());
        assert_eq!(token.notif_seq(), 0);
        assert_eq!(token.generation(), 1);
        drop(token);
        // Après drop du token, la dernière ref tombe ⇒ Arc libéré.
        assert!(weak.upgrade().is_none());
    }

    #[test]
    fn token_borrowed_fields() {
        let token = ZcSendToken::borrowed(7, 3);
        assert_eq!(token.notif_seq(), 7);
        assert_eq!(token.generation(), 3);
    }

    /// §172.12.6 Path A — terminal-vs-main CQE ordering (state-machine pin) : la
    /// CQE principale (`F_MORE` set ⇒ `on_main_cqe`) ne libère PAS le slot
    /// (`send_done` true mais slot toujours InFlight ⇒ `is_complete` false) ;
    /// seule la CQE terminale (`F_MORE` clear ⇒ `on_notif_cqe`) récupère le slot
    /// (reclaim direct → Free + gen bump ⇒ `is_complete` true) + relâche les
    /// pages. Exercé directement sur le state-machine `ExternalSendContext` car
    /// l'ordre des CQE d'un vrai ring n'est pas assez déterministe pour pinner
    /// ces 2 transitions séparément (l'intégration « après send réel +
    /// full-drain ⇒ complété » est couverte par
    /// `udp.rs::external_send_zc_on_wire_loopback_content_match`).
    #[test]
    fn external_send_releases_on_terminal_not_main() {
        let mut ctx = ExternalSendContext::new(64);
        let page = ctx.page_size();
        let seq = ctx.alloc().unwrap();
        let generation = ctx.slot_generation(seq);
        // 2 pages de payload (page+1 B ⇒ ⌈(page+1)/page⌉ = 2).
        // gup_pinned = true (ZC) ⇒ la CQE terminale compte les pages.
        ctx.prepare(seq, std::ptr::null_mut(), page + 1, 16, None, true);

        // 1) Main CQE (F_MORE set) : send_done, slot TOUJOURS InFlight.
        ctx.on_main_cqe(seq, generation);
        assert_eq!(
            ctx.slot_state(seq),
            Some(ExternalSlotState::InFlight),
            "main CQE ne récupère PAS le slot (toujours InFlight)"
        );
        assert!(
            !ctx.slot_released(seq, generation),
            "is_complete false après la seule main CQE (kernel pin encore)"
        );

        // 2) Terminal CQE (F_MORE clear) : reclaim direct + page-release accounting.
        let pages = ctx.on_notif_cqe(seq, generation);
        assert_eq!(pages, 2, "page+1 B ⇒ 2 pages relâchées sur la CQE terminale");
        assert_eq!(
            ctx.slot_state(seq),
            Some(ExternalSlotState::Free),
            "CQE terminale récupère le slot directement (Free)"
        );
        assert!(
            ctx.slot_released(seq, generation),
            "is_complete true seulement après la CQE terminale"
        );
    }

    /// §172.12.6 Path A — le path non-ZC (plain `SendMsg`, jamais de `F_MORE`)
    /// route sa 1ʳᵉ et unique CQE terminale via `on_notif_cqe` : In-Flight →
    /// Free directement (reclaim), `send_done` resté false. Sister du
    /// state-machine au test on-wire
    /// `udp.rs::external_send_non_zc_completes_on_first_cqe`.
    ///
    /// E-review M-2 — `gup_pinned = false` (le non-ZC copie, ne pin rien) ⇒ la
    /// CQE terminale renvoie 0 page : le compteur `external_zc_pages_released`
    /// n'est PAS bumpé, gardant la jauge appairée honnête (le non-ZC ne bumpe
    /// pas non plus `external_zc_pages_pinned`).
    #[test]
    fn external_send_non_zc_single_cqe_is_terminal_counts_zero_pages() {
        let mut ctx = ExternalSendContext::new(64);
        let page = ctx.page_size();
        let seq = ctx.alloc().unwrap();
        let generation = ctx.slot_generation(seq);
        // gup_pinned = false : le fallback non-ZC COPIE la source.
        ctx.prepare(seq, std::ptr::null_mut(), page, 16, None, false);
        // Pas de main CQE (le non-ZC n'émet jamais de F_MORE) — directement la
        // CQE terminale routée comme une NOTIF.
        let pages = ctx.on_notif_cqe(seq, generation);
        assert_eq!(
            pages, 0,
            "M-2 : non-ZC ne pin rien ⇒ 0 page relâchée (jauge appairée honnête)"
        );
        assert!(
            ctx.slot_released(seq, generation),
            "non-ZC : la 1ʳᵉ CQE est terminale ⇒ reclaim direct"
        );
        assert_eq!(ctx.slot_state(seq), Some(ExternalSlotState::Free));
    }

    /// E-review M-2 — sister du test ci-dessus côté ZC : un slot `gup_pinned`
    /// (chemin `SENDMSG_ZC`) compte bien ses pages sur la CQE terminale, alors
    /// que le slot non-ZC en compte 0. Pin la distinction explicitement pour
    /// qu'une régression future (un `prepare(..., true)` accidentel sur le
    /// chemin non-ZC) casse ce test.
    #[test]
    fn on_notif_cqe_counts_pages_only_when_gup_pinned() {
        let mut ctx = ExternalSendContext::new(64);
        let page = ctx.page_size();
        // Slot ZC : 1 page comptée.
        let zc = ctx.alloc().unwrap();
        let zc_gen = ctx.slot_generation(zc);
        ctx.prepare(zc, std::ptr::null_mut(), page, 16, None, true);
        assert_eq!(ctx.on_notif_cqe(zc, zc_gen), 1, "ZC ⇒ 1 page");
        // Slot non-ZC (même taille) : 0 page comptée.
        let nz = ctx.alloc().unwrap();
        let nz_gen = ctx.slot_generation(nz);
        ctx.prepare(nz, std::ptr::null_mut(), page, 16, None, false);
        assert_eq!(ctx.on_notif_cqe(nz, nz_gen), 0, "non-ZC ⇒ 0 page");
    }
}
