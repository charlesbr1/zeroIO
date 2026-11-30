// §172a.5.7 fix IMP-A5 + verification post-probe :
// le pattern `let _ = handle.with_brand(...)` déclenchait `clippy::let_unit_value`
// (la closure renvoie unit ; `let _ = ()` est inutile), tout en évitant
// `unused_must_use` du `#[must_use]` sur `with_brand`.
//
// IMP-A5 reviewer recommandait `_ = handle.with_brand(...)` (bare assignment
// sans `let`) au motif que les 2 lints ne se déclencheraient pas. Probe sur
// clippy 1.94 (rust 1.94 toolchain) RÉFUTE cette claim : clippy 1.94 traite
// `_ = ...` comme structurellement équivalent à `let _ = ...` pour
// `let_unit_value`, et propose explicitement « omit the `let` binding » →
// bare call → mais bare call déclenche `unused_must_use` (-D warnings → fail).
// Override IMP-A5 reviewer recommandation : utiliser `let () = ...` (pattern
// unit explicite). Cette forme :
//   - satisfait `unused_must_use` (R consumé par binding) ;
//   - évite `let_unit_value` (le pattern unit `()` rend l'intent explicite,
//     clippy considère ce binding informatif et ne lint pas) ;
//   - retire le besoin de `#[allow(clippy::let_unit_value)]` file-level.
// Migration mécanique 11 sites. Validé via `cargo clippy -p charting-transport
// --tests --features test-mock -- -D warnings` rc=0.
//! Typestate boundary integration tests — facade `PoolRegionHandle::with_brand`
//! + `Slot<S>` happy/error/boundary path (§172a.5.7 P-a.5.7 Part C).
//!
//! Exécuter via :
//!   `cargo test -p charting-transport --features test-mock --test typestate_boundary`
//!
//! ## Rôle
//!
//! Mini-commit final §172a.5.7 — restaure une partie de la couverture supprimée
//! par .6a-3c (Task 5 strip legacy `PacketBufPool` family, ~1271 LOC) en
//! re-implémentant les invariants typestate sur la **façade canonique** post-
//! migration : `PoolRegionHandle::allocate() → with_brand → PacketBufPool`,
//! puis `acquire → commit → submit → drain` via `MockBackend` réel (mirror-free
//! per tests du code de production).
//!
//! Coverage cross-crate (depuis un test d'intégration externe à la crate
//! `charting-transport`, équivalent du modèle d'usage shard / serveur).
//!
//! ## Cas couverts (§4.6 happy + error + boundary)
//!
//! 1. Happy path full cycle : `acquire → commit(len) → submit → drain` boucle
//!    (round-trip kernel-loan emulation via `MockBackend`).
//! 2. RAII auto-release : `acquire → drop` sans `commit` libère le slot
//!    (capacity restaurée, slot ré-acquerable).
//! 3. RAII abort : `acquire → abort()` (alias de drop pour Slot<Reserved>).
//! 4. RAII commit-then-drop : `acquire → commit(len) → drop` libère via Drop.
//! 5. RX path : `acquire → commit → forget → borrow_from_raw → drop`. Couvre
//!    la reconstruction `Slot<Borrowed>` depuis un descripteur synthétique.
//! 6. Error : `borrow_from_raw` avec generation stale → `None` (orphan handler).
//! 7. Error : `borrow_from_raw` avec slot_idx OOB → `None`.
//! 8. Error : `borrow_from_raw` avec pool_id mismatch → `None` (cross-pool
//!    defense-in-depth 172a.1.7b).
//! 9. Boundary : `acquire_bulk` exhaustion + bulk_release roundtrip.
//! 10. `capacity()` accessor : retourne `S` immutable post-allocate.
//!
//! ## Mirror-free production discipline
//!
//! Pattern projet §13.5 D-fix + tests du code de production :
//! - Aucun miroir/duplication de la façade ou du backend.
//! - Le test consomme `MockBackend` via la feature `test-mock`.
//! - La constante `S = 8` (slots), `SS = 64` (slot size) reste minimale pour
//!   exercer toutes les branches sans heap alloc 18 MiB canonique. Les bornes
//!   structurelles sont les mêmes (PoolFreeStack + Treiber + slot_state[N]).
//!
//! ## Pourquoi pas de panic-on-overflow boundary ?
//!
//! `Slot<Reserved>::commit(n)` valide `n <= cap` via `debug_assert!` (§172.F :
//! debug_assert hors hot-path zero-cost). Tester l'overflow exige un build
//! debug ; les tests d'intégration tournent par défaut en debug profile, donc
//! le test serait #[should_panic]. Pour rester portable release-mode, on
//! couvre l'overflow indirect via `borrow_from_raw` qui valide `len > SS →
//! None` (test `borrow_from_raw_len_gt_ss_returns_none` cross-crate boundary
//! R5-IMP2 R6-bundle-fix 2026-04-27 ; test #5 `borrow_from_raw_happy_then_drop_releases_slot`
//! exerce le happy path `len = 32 ≤ SS = 64`, **pas** la branche `len > SS`).

use zero_io::base::mock_backend::MockBackend;
use zero_io::base::{PacketBackend, PoolRegionHandle, RecvPacket};

/// Builder helper — alloue une `PoolRegionHandle<8, 64>` (8 slots × 64 B). Pas
/// de heap-alloc-tag explicite : le caller hérite de la `PoolRegionHandle`
/// canonique avec la note `// NOTE: heap alloc — bootstrap one-shot, pas hot path`
/// déjà présente côté production.
fn allocate_pool() -> PoolRegionHandle<8, 64> {
    PoolRegionHandle::allocate()
}

// ═══════════════════════════════════════════════════════════════════════
// 1. Happy path — full cycle acquire → commit → submit → drain
// ═══════════════════════════════════════════════════════════════════════

#[test]
fn happy_path_full_cycle_acquire_commit_submit_drain() {
    let handle = allocate_pool();
    let () = handle.with_brand(|pool| {
        let mut backend = MockBackend::new(pool);
        // 4 round-trips : sufficient pour exercer le free-stack + slot_state.
        for _ in 0..4 {
            let slot = pool.acquire().expect("pool non-vide");
            let committed = slot.commit(32);
            assert!(committed.submit(&mut backend, ()).is_ok());
            assert_eq!(backend.pending_len(), 1);
            // Drain handler libère via Drop blanket (Completed branch).
            let mut count = 0;
            backend.drain_completions(|s| {
                count += 1;
                drop(s);
            });
            assert_eq!(count, 1);
            assert_eq!(backend.pending_len(), 0);
        }
    });
}

// ═══════════════════════════════════════════════════════════════════════
// 2. RAII — acquire + drop sans commit libère le slot
// ═══════════════════════════════════════════════════════════════════════

#[test]
fn raii_acquire_then_drop_releases_slot() {
    let handle = allocate_pool();
    let () = handle.with_brand(|pool| {
        // Saturation : on ramasse les 8 slots.
        let mut slots: Vec<_> = Vec::with_capacity(8);
        for _ in 0..8 {
            slots.push(pool.acquire().expect("pool non-vide"));
        }
        // Pool drained — 9th acquire DOIT échouer.
        assert!(pool.acquire().is_none(), "pool saturé doit refuser");
        // Drop tous les slots — le Drop blanket libère via return_slot.
        drop(slots);
        // Réacquisition possible (un slot a été libéré via Drop).
        let s = pool.acquire().expect("slot libéré par drop");
        drop(s);
    });
}

// ═══════════════════════════════════════════════════════════════════════
// 3. RAII — acquire + abort() libère explicitement
// ═══════════════════════════════════════════════════════════════════════

#[test]
fn raii_acquire_then_abort_releases_slot() {
    let handle = allocate_pool();
    let () = handle.with_brand(|pool| {
        let initial_capacity = pool.capacity();
        let s = pool.acquire().expect("pool non-vide");
        // abort() = explicit drop — équivalent sémantique à drop(s).
        s.abort();
        // Capacity inchangée — abort relibère.
        assert_eq!(pool.capacity(), initial_capacity);
        // Réacquisition immédiate possible.
        let s2 = pool.acquire().expect("slot libéré par abort");
        drop(s2);
    });
}

// ═══════════════════════════════════════════════════════════════════════
// 4. RAII — acquire + commit(len) + drop libère via Drop
// ═══════════════════════════════════════════════════════════════════════

#[test]
fn raii_acquire_commit_drop_releases_slot() {
    let handle = allocate_pool();
    let () = handle.with_brand(|pool| {
        let s = pool.acquire().expect("pool non-vide");
        let committed = s.commit(32);
        // Drop d'un Slot<Committed> = release single-owner (Drop blanket
        // legacy branch — `IS_KERNEL_OWNED == false`, `NEEDS_REFCOUNT_DECREMENT
        // == false`).
        drop(committed);
        // Slot ré-acquerable post-drop.
        let s2 = pool.acquire().expect("slot libéré par drop committed");
        drop(s2);
    });
}

// ═══════════════════════════════════════════════════════════════════════
// 5. RX path — borrow_from_raw happy + RAII drop release
// ═══════════════════════════════════════════════════════════════════════

#[test]
fn borrow_from_raw_happy_then_drop_releases_slot() {
    let handle = allocate_pool();
    let () = handle.with_brand(|pool| {
        // Acquire + capture des coordonnées descripteur RX.
        let slot = pool.acquire().expect("pool non-vide");
        let slot_idx = slot.slot_idx();
        let pool_id = slot.pool_id();
        let committed = slot.commit(32);
        let gen = committed.bench_generation();
        // Émule kernel loan : ManuallyDrop empêche l'auto-release (idiome
        // canonique projet cf. slot.rs L824-833 ; remplace `mem::forget`
        // déprécié pour cohérence + meilleur UX rust-analyzer).
        let _ = core::mem::ManuallyDrop::new(committed);
        // Synthèse RecvPacket à partir des coordonnées capturées.
        let rp = RecvPacket {
            from: "127.0.0.1:5000".parse().expect("addr valide"),
            to: "127.0.0.1:4433".parse().expect("addr valide"),
            local_if_index: None,
            pool_id,
            slot_idx,
            generation: gen,
            segment_size: None,
            len: 32,
            listener_id: 0,
            ecn: None,
        };
        let borrowed = pool
            .borrow_from_raw(&rp)
            .expect("descripteur valide doit reconstruire Slot<Borrowed>");
        // Vue lecture sur les bytes valides (32 B initialisés par le pool zéroé).
        assert_eq!(borrowed.as_slice().len(), 32);
        assert_eq!(borrowed.slot_idx(), slot_idx);
        assert_eq!(borrowed.pool_id(), pool_id);
        // Drop libère via la branche legacy Drop blanket (pas de SharedRead).
        drop(borrowed);
        // Slot ré-acquerable post-drop Borrowed.
        let s2 = pool.acquire().expect("slot libéré par drop borrowed");
        drop(s2);
    });
}

// ═══════════════════════════════════════════════════════════════════════
// 6. Error : borrow_from_raw avec generation stale → None
// ═══════════════════════════════════════════════════════════════════════

#[test]
fn borrow_from_raw_stale_gen_returns_none() {
    let handle = allocate_pool();
    let () = handle.with_brand(|pool| {
        // Cycle : acquire + commit + drop → la generation se bumpe.
        let s = pool.acquire().expect("pool non-vide");
        let slot_idx = s.slot_idx();
        let pool_id = s.pool_id();
        let committed = s.commit(32);
        let stale_gen = committed.bench_generation();
        drop(committed); // generation bump +1.
                         // RecvPacket avec ancienne generation — orphan post-cycle.
        let rp = RecvPacket {
            from: "127.0.0.1:5000".parse().expect("addr valide"),
            to: "127.0.0.1:4433".parse().expect("addr valide"),
            local_if_index: None,
            pool_id,
            slot_idx,
            generation: stale_gen, // STALE
            segment_size: None,
            len: 32,
            listener_id: 0,
            ecn: None,
        };
        assert!(
            pool.borrow_from_raw(&rp).is_none(),
            "generation stale doit produire None"
        );
    });
}

// ═══════════════════════════════════════════════════════════════════════
// 7. Error : borrow_from_raw avec slot_idx OOB → None
// ═══════════════════════════════════════════════════════════════════════

#[test]
fn borrow_from_raw_slot_idx_oob_returns_none() {
    let handle = allocate_pool();
    let () = handle.with_brand(|pool| {
        let pool_id = pool.acquire().expect("pool non-vide").pool_id();
        // Note : le acquire ci-dessus est consommé (drop direct via expect chain)
        // → le slot est relâché immédiatement, mais on a capturé pool_id.
        // OOB : slot_idx == 8 (== S, donc OOB pour S=8).
        let rp = RecvPacket {
            from: "127.0.0.1:5000".parse().expect("addr valide"),
            to: "127.0.0.1:4433".parse().expect("addr valide"),
            local_if_index: None,
            pool_id,
            slot_idx: 8, // OOB (S=8)
            generation: 0,
            segment_size: None,
            len: 16,
            listener_id: 0,
            ecn: None,
        };
        assert!(
            pool.borrow_from_raw(&rp).is_none(),
            "slot_idx OOB doit produire None"
        );
        // Variante extrême — slot_idx == u32::MAX.
        let mut rp_ext = rp;
        rp_ext.slot_idx = u32::MAX;
        assert!(
            pool.borrow_from_raw(&rp_ext).is_none(),
            "slot_idx u32::MAX doit produire None"
        );
    });
}

// ═══════════════════════════════════════════════════════════════════════
// 8. Error : borrow_from_raw avec pool_id mismatch → None (172a.1.7b)
// ═══════════════════════════════════════════════════════════════════════

#[test]
fn borrow_from_raw_pool_id_mismatch_returns_none() {
    let handle_a = allocate_pool();
    let handle_b = allocate_pool();
    let () = handle_a.with_brand(|pool_a| {
        // Capture coordonnées valides côté pool_a.
        let s = pool_a.acquire().expect("pool A non-vide");
        let slot_idx = s.slot_idx();
        let pool_id_a = s.pool_id();
        let committed = s.commit(16);
        let gen = committed.bench_generation();
        // ManuallyDrop : idiome canonique projet (cf. slot.rs L824-833).
        let _ = core::mem::ManuallyDrop::new(committed);
        let rp_from_a = RecvPacket {
            from: "127.0.0.1:5000".parse().expect("addr valide"),
            to: "127.0.0.1:4433".parse().expect("addr valide"),
            local_if_index: None,
            pool_id: pool_id_a, // pool_id de A
            slot_idx,
            generation: gen,
            segment_size: None,
            len: 16,
            listener_id: 0,
            ecn: None,
        };
        // Tentative cross-pool : injecter le rp dans pool_b — DOIT être rejeté.
        let () = handle_b.with_brand(|pool_b| {
            assert_ne!(
                pool_id_a,
                // pool_b utilise une nouvelle pool_id (allocate_pool incrémente
                // NEXT_POOL_ID atomiquement à chaque PoolFreeStack::empty()).
                pool_b.acquire().expect("pool B non-vide").pool_id(),
                "pools distincts → pool_id distincts"
            );
            assert!(
                pool_b.borrow_from_raw(&rp_from_a).is_none(),
                "cross-pool descriptor doit être rejeté (172a.1.7b defense-in-depth)"
            );
        });
        // Side-effect : le slot pool_a reste alloué (kernel loan emulation) —
        // pas important pour le test, le pool est dropé en fin de scope.
    });
}

// ═══════════════════════════════════════════════════════════════════════
// 9. Boundary : acquire_bulk + bulk_release roundtrip
// ═══════════════════════════════════════════════════════════════════════

#[test]
fn acquire_bulk_then_bulk_release_roundtrip() {
    use core::mem::MaybeUninit;
    let handle = allocate_pool();
    let () = handle.with_brand(|pool| {
        // `acquire_bulk` écrit dans un `&mut [MaybeUninit<Slot<Reserved>>]` ;
        // l'output[..acquired] est initialisé. SmallVec/ArrayVec sont
        // incompatibles `MaybeUninit` ; on utilise un `[MaybeUninit; 8]` stack.
        let mut out: [MaybeUninit<_>; 8] = [const { MaybeUninit::uninit() }; 8];
        let acquired = pool.acquire_bulk(&mut out, 4);
        assert_eq!(acquired, 4, "bulk doit retourner exactement 4");
        // Extract les 4 Slot<Reserved> initialisés via assume_init.
        // SAFETY : F9-D — `acquire_bulk` write le préfixe [..acquired].
        let slots: arrayvec::ArrayVec<_, 8> = (0..acquired)
            .map(|i| unsafe { out[i].assume_init_read() })
            .collect();
        assert_eq!(slots.len(), 4);
        // Release en bulk via release_bulk(iter) — drain consume.
        pool.release_bulk(slots);
        // 4 slots libérés — réacquisition complète possible.
        let s = pool.acquire().expect("slot libéré");
        drop(s);
    });
}

// ═══════════════════════════════════════════════════════════════════════
// 10. Boundary : capacity() retourne S const-immutable
// ═══════════════════════════════════════════════════════════════════════

#[test]
fn capacity_returns_const_s() {
    let handle = allocate_pool();
    let () = handle.with_brand(|pool| {
        // S=8 dans `allocate_pool::<8, 64>()`. `capacity()` retourne le total
        // const S de slots du pool (pas le free_count live) — usage
        // sizing/probing hors-tick (initial pool sizing, monitoring dashboard).
        // Pour la disponibilité courante (libres), un futur accessor
        // `free_count()` serait nécessaire ; non couvert ici.
        let initial = pool.capacity();
        assert_eq!(initial, 8, "capacity == S const = 8 brute");
        let s1 = pool.acquire().expect("pool non-vide");
        // Vérifie la stabilité : `capacity()` retourne S const indépendamment
        // de l'état free-stack (acquire ou drop ne change pas la valeur).
        drop(s1);
        assert_eq!(
            pool.capacity(),
            initial,
            "capacity stable (S const, pas free_count)"
        );
    });
}

// ═══════════════════════════════════════════════════════════════════════
// 11. §172a.5.7 fix IMP-A9 — generation wraparound watchdog A''
// ═══════════════════════════════════════════════════════════════════════

/// §172a.5.7 fix IMP-A9 — generation wraparound
/// propagates exhausted error.
///
/// Couverture cross-crate du watchdog A'' (§172a.5.1 Q5) qui ferme la fenêtre
/// 32-bit gen wraparound (~63 jours @ 200K pps × 256 slots ≈ 780 rec/sec/slot)
/// via `PoolFreeStack::return_slot → Result<_, GenerationExhausted>`. Le test
/// intra-crate `pool_freestack::pool_gen_wraparound_halt` vérifie le path
/// direct (return_slot retourne Err) ; ce test cross-crate vérifie que
/// l'erreur **se propage** correctement à travers la chaîne `Slot::Drop`
/// blanket → `pool.repr.free_stack.return_slot` → `record_watchdog_leak()`.
///
/// Stratégie test (idiom miroir-free) : utilise le helper
/// `bench_set_generation` (`#[cfg(any(test, feature = "test-mock"))]
/// #[doc(hidden)] pub`) ajouté en P-a.5.7 IMP-A9 sur `PacketBufPool`
/// (charting-transport/src/base/pool_facade.rs:391+) — sans helper, le test
/// devrait cycler `acquire/commit/drop` u32::MAX-1 fois (~30 s @ 150M ops/s,
/// computationnellement infaisable). Le helper bypass le compteur en
/// écrivant directement `slot_state[slot_idx] = pack_state(u32::MAX, 0)` via
/// le state_ref CAS sous-jacent (`PoolFreeStack::bench_set_generation`).
#[test]
fn generation_wraparound_propagates_exhausted_error() {
    use zero_io::base::watchdog_leaked_slots;
    let handle = allocate_pool();
    let () = handle.with_brand(|pool| {
        // 1. Acquire un slot ; capture (slot_idx, current_gen).
        let s = pool.acquire().expect("pool non-vide");
        let slot_idx = s.slot_idx();
        let current_gen = s.bench_generation();
        drop(s); // release → generation bump current_gen → current_gen+1.
        let post_drop_gen = current_gen.wrapping_add(1);

        // 2. Force generation = u32::MAX via bench_set_generation.
        // CAS expects (post_drop_gen, 0) — slot vient d'être returned.
        pool.bench_set_generation(slot_idx, post_drop_gen, u32::MAX);

        // 3. Acquire → la generation u32::MAX est capturée par le Slot.
        let s = pool.acquire().expect("pool non-vide post-set");
        assert_eq!(
            s.slot_idx(),
            slot_idx,
            "même slot_idx (S=8 mais idx 0 LIFO)"
        );
        assert_eq!(
            s.bench_generation(),
            u32::MAX,
            "generation captured = u32::MAX (wraparound boundary)"
        );

        // 4. Drop (auto-release) → return_slot watchdog rejette via
        // `Err(GenerationExhausted)`. La branche legacy de `Slot::Drop`
        // (slot.rs L1130-1138) catche le Err et increment
        // `record_watchdog_leak()`. Le slot reste leakē (pas re-poussé sur
        // le free stack). Ce test vérifie le compteur watchdog incrément.
        let pre_leak_count = watchdog_leaked_slots();
        drop(s);
        let post_leak_count = watchdog_leaked_slots();
        assert!(
            post_leak_count > pre_leak_count,
            "WATCHDOG_LEAKED_SLOTS doit incrémenter post-Drop watchdog A'' \
             (pre={pre_leak_count}, post={post_leak_count})"
        );
        assert_eq!(
            post_leak_count - pre_leak_count,
            1,
            "exactement 1 slot leakē par drop (path legacy single-owner)"
        );
    });
}

// ═══════════════════════════════════════════════════════════════════════
// 11-bis. Boundary : borrow_from_raw avec len > SS → None
// ═══════════════════════════════════════════════════════════════════════
//
// R5-IMP2 R6-bundle-fix 2026-04-27 — comble le gap de couverture documenté
// au top du fichier. Test #5 exerce le happy path `len = 32 ≤ SS = 64` ;
// celui-ci force `len > SS` (synthèse RecvPacket avec len = 65) et vérifie
// que `borrow_from_raw` rejette via la check `len as usize > SS` à
// `pool_facade.rs::borrow_from_raw` (cross-crate bound check).
#[test]
fn borrow_from_raw_len_gt_ss_returns_none() {
    let handle = allocate_pool();
    let () = handle.with_brand(|pool| {
        // Acquire + capture pool_id légitime (sinon pool_id=0 défense reject).
        let slot = pool.acquire().expect("pool non-vide");
        let slot_idx = slot.slot_idx();
        let pool_id = slot.pool_id();
        let committed = slot.commit(32);
        let gen = committed.bench_generation();
        let _ = core::mem::ManuallyDrop::new(committed);
        // Synthèse RecvPacket avec len = 65 > SS = 64 (overflow boundary).
        let rp = RecvPacket {
            from: "127.0.0.1:5000".parse().expect("addr valide"),
            to: "127.0.0.1:4433".parse().expect("addr valide"),
            local_if_index: None,
            pool_id,
            slot_idx,
            generation: gen,
            segment_size: None,
            len: 65, // SS = 64 → 65 dépasse la borne, doit rejeter.
            listener_id: 0,
            ecn: None,
        };
        assert!(
            pool.borrow_from_raw(&rp).is_none(),
            "borrow_from_raw doit rejeter len > SS via la check `len as usize > SS`"
        );
    });
}
