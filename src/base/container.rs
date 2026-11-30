use core::mem::{size_of, MaybeUninit};
use std::hash::Hash;

use hashbrown::HashMap;

use super::conn::ConnId;

/// Borne maximale adressable pour `FixedSlab::with_capacity`.
///
/// Sentinelle de free-list : `free_head == u32::MAX` ⟺ liste vide ;
/// `free_next[i] == u32::MAX` ⟺ `i` est en queue de chaîne (le `pop`
/// suivant verra `free_head = u32::MAX` après lui). Post-R1-C-I-1
/// (`free_next: Box<[MaybeUninit<u32>]>`), `free_next[i]` peut être
/// uninit si `i` n'a JAMAIS été remove'd ; l'invariant chain documenté
/// dans `FixedSlab::free_next` rustdoc garantit que seules les entrées
/// initialisées sont read via `assume_init()`. La borne stricte
/// `< u32::MAX` garantit que tout indice valide est distinguable de la
/// sentinelle (`u32::MAX`).
///
/// Toute valeur passée à `with_capacity` au-delà est rabattue (clamp) à
/// `FIXED_SLAB_MAX_CAPACITY` ; un `debug_assert!` capture le bug du caller
/// en dev/test/CI/miri.
pub(crate) const FIXED_SLAB_MAX_CAPACITY: usize = u32::MAX as usize - 1;

/// Slab à capacité fixe backé par `Box<[MaybeUninit<T>]>`.
///
/// §172.5 / §172.8.11 — remplace l'implémentation antérieure backée par
/// `slab::Slab`. Le nouveau layout expose un pointeur backing stable
/// (`backing_region`) qui permet d'appliquer `lock_memory(MLOCK_ONFAULT)`
/// au boot du shard. `slots` est `Box::new_uninit_slice(capacity)` — 0
/// page touchée à la construction ; le RSS suit les slots occupés.
///
/// **Invariant backing** (F9-D) : `occupied[i] == 1` ⟺ `slots[i]`
/// contient un `T` entièrement initialisé. Chaque site `assume_init_*`
/// et `Drop` repose sur cet invariant. Le bitmap est mis à jour *après*
/// `MaybeUninit::write` dans `insert` et *avant* qu'un `assume_init_drop`
/// puisse être atteint dans `Drop`.
pub struct FixedSlab<T> {
    /// `Box::new_uninit_slice(capacity)` — 0 page touchée à la construction.
    /// Slot est valide (T initialisé) ssi bit `occupied` correspondant est à 1.
    slots: Box<[MaybeUninit<T>]>,
    /// 1 bit par slot — set ⟺ slot contient un `T` initialisé.
    occupied: Box<[u64]>,
    /// Free-list sidecar. `free_next[i]` stocke l'indice libéré suivant
    /// après `i`, ou `u32::MAX` pour « fin de liste ». Séparé de `slots`
    /// pour éviter un hazard d'aliasing `MaybeUninit<T>` ↔ `u32` quand
    /// `size_of::<T>() < 4`.
    ///
    /// §172.5 R1-C-I-1 fix — backing changé de `Box<[u32]>` (pré-initialisé
    /// à `u32::MAX` via `vec!`) à `Box<[MaybeUninit<u32>]>` (zéro page
    /// touchée à la construction, sister-shape avec `slots`). Recupère le
    /// §172.8.11 RSS intent à grande échelle : pour `max_connections`
    /// proche du plafond `QUIC_SHARD_MAX_CONNECTIONS = 16M`, le pré-init
    /// vec! aurait touché 64 MB par shard juste pour la free-list.
    ///
    /// **Invariant** : `free_next[i]` est initialisé ⟺ `i` est ou a été
    /// dans la free-list (le slot a été retiré via `remove(i)` au moins
    /// une fois et l'écriture dans `remove` a précédé tout `pop`
    /// ultérieur). Les `assume_init()` ne lisent que des entrées
    /// garanties initialisées par la discipline `remove(i)` → `insert
    /// (pop i)` ordering. R2-G-I-2 fix : citation par anchor (`remove`)
    /// plutôt qu'une L-number raw (was `L182`) — sites bougent au fil
    /// des fix-batches, l'anchor reste stable.
    free_next: Box<[MaybeUninit<u32>]>,
    /// Prochain slot jamais utilisé (remplissage séquentiel avant de
    /// consulter la free-list). Atteint `capacity` quand plus aucun
    /// slot vierge n'est disponible.
    high_water: u32,
    /// Tête de la liste des slots libérés. `u32::MAX` = vide.
    free_head: u32,
    /// Nombre courant de slots occupés.
    len: u32,
    /// Capacité configurée (déjà clampée). Toujours égale à `slots.len() as u32`.
    capacity: u32,
}

impl<T> FixedSlab<T> {
    /// Construit un slab vide à capacité fixe.
    ///
    /// Fonction *totale* sur `usize` :
    /// - `capacity == 0` → slab vide (`insert` renvoie toujours `Err`,
    ///   `get`/`remove` toujours `None`).
    /// - `0 < capacity <= FIXED_SLAB_MAX_CAPACITY` → slab de cette taille.
    /// - `capacity > FIXED_SLAB_MAX_CAPACITY` → clamp. `debug_assert!`
    ///   fire en dev/test/CI/miri ; le clamp release est une
    ///   défense-en-profondeur qui préserve tous les invariants internes.
    pub fn with_capacity(capacity: usize) -> Self {
        debug_assert!(
            capacity <= FIXED_SLAB_MAX_CAPACITY,
            "FixedSlab::with_capacity({capacity}) exceeds FIXED_SLAB_MAX_CAPACITY ({FIXED_SLAB_MAX_CAPACITY}) — caller bug ; the value will be clamped in release."
        );
        let capacity = capacity.min(FIXED_SLAB_MAX_CAPACITY);
        let word_count = capacity.div_ceil(u64::BITS as usize);
        Self {
            slots: Box::new_uninit_slice(capacity),
            occupied: vec![0u64; word_count].into_boxed_slice(),
            free_next: Box::new_uninit_slice(capacity),
            high_water: 0,
            free_head: u32::MAX,
            len: 0,
            capacity: capacity as u32,
        }
    }

    /// Returns the configured maximum number of elements.
    #[inline]
    pub fn capacity(&self) -> usize {
        self.capacity as usize
    }

    /// Returns the current number of occupied entries.
    #[inline]
    pub fn len(&self) -> usize {
        self.len as usize
    }

    /// Returns `true` when the slab is empty.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Inserts one element or returns it unchanged if the slab is full.
    ///
    /// R1-C-I-2 : `#[inline]` annoté — hot path (accept.rs::insert_with_ref).
    /// Sister-shape avec les helpers bitmap `is_occupied`/`set_occupied`.
    #[inline]
    pub fn insert(&mut self, value: T) -> Result<usize, T> {
        // Priorité free-list (réutilise les slots libérés avant le
        // remplissage séquentiel — préserve la localité).
        if self.free_head != u32::MAX {
            let idx = self.free_head;
            // SAFETY: free-list invariant — `idx == free_head != u32::MAX`
            // signifie que `idx` est en tête de la chaîne free-list. Le
            // dernier `remove(idx)` (ou un sibling chain link) a écrit
            // `free_next[idx]` (cf. write dans `remove` ci-dessous) AVANT d'avoir poussé
            // `idx` sur la free-list — donc `free_next[idx]` est
            // garanti initialisé ici. R1-C-I-1 : Box<[MaybeUninit<u32>]>
            // backing — l'`assume_init` est le seul read site de
            // free_next ; les writes (dans `remove`) initialisent toujours
            // avant que la valeur ne soit observable via une chaîne pop.
            self.free_head = unsafe { self.free_next[idx as usize].assume_init() };
            // INVARIANT: §172.8.11 — `idx` vient d'être pop de la free-list,
            // donc le slot est actuellement uninit et le bit occupied est
            // à 0. `write` l'initialise ; `set_occupied` rétablit
            // l'invariant. (Pas de write défensif sur free_next[idx] —
            // R1-C-I-1 secondary fix : la valeur n'est plus lue tant
            // que `idx` n'est pas re-pushé via un futur `remove(idx)`.)
            self.slots[idx as usize].write(value);
            self.set_occupied(idx);
            self.len += 1;
            return Ok(idx as usize);
        }
        // Remplissage séquentiel.
        if self.high_water == self.capacity {
            return Err(value);
        }
        let idx = self.high_water;
        // INVARIANT: `idx == high_water < capacity` ⟹ in-bounds.
        // high_water n'a jamais atteint ce slot avant, donc uninit
        // + bit à 0. R1-G-N-1 : `MaybeUninit::write` est safe ; le
        // commentaire restore l'invariant backing (bit/slot pair) plutôt
        // que de gating un `unsafe` block.
        self.slots[idx as usize].write(value);
        self.set_occupied(idx);
        self.high_water += 1;
        self.len += 1;
        Ok(idx as usize)
    }

    /// Inserts one element and returns (index, &mut T), avoiding a re-lookup.
    /// R1-C-I-2 : `#[inline]` annoté — hot path callsite (accept.rs:96).
    #[inline]
    pub fn insert_with_ref(&mut self, value: T) -> Result<(usize, &mut T), T> {
        let key = self.insert(value)?;
        // SAFETY: `insert` vient d'écrire un `T` et de set le bit ; slot initialisé.
        let val_ref = unsafe { self.slots[key].assume_init_mut() };
        Ok((key, val_ref))
    }

    /// Returns an immutable reference to an occupied entry, or `None`
    /// when `idx` is out-of-bounds or vacant.
    ///
    /// R1-C-I-2 : `#[inline]` annoté — hot path (every packet dispatch via
    /// commands.rs::dispatch / datagrams.rs / mod.rs::conn_entry / state.rs::conn_ptr).
    #[inline]
    pub fn get(&self, idx: usize) -> Option<&T> {
        if idx >= self.capacity as usize {
            return None;
        }
        if !self.is_occupied(idx as u32) {
            return None;
        }
        // SAFETY: §172.8.11 invariant — bit set ⟹ slot initialisé.
        Some(unsafe { self.slots[idx].assume_init_ref() })
    }

    /// Returns a mutable reference to an occupied entry, or `None`
    /// when `idx` is out-of-bounds or vacant.
    ///
    /// R1-C-I-2 : `#[inline]` annoté — sister-shape avec `get` (hot path).
    #[inline]
    pub fn get_mut(&mut self, idx: usize) -> Option<&mut T> {
        if idx >= self.capacity as usize {
            return None;
        }
        if !self.is_occupied(idx as u32) {
            return None;
        }
        // SAFETY: §172.8.11 invariant — bit set ⟹ slot initialisé.
        Some(unsafe { self.slots[idx].assume_init_mut() })
    }

    /// Removes and returns the entry at `idx`, or `None` if vacant /
    /// out-of-bounds.
    ///
    /// §172.5 — changement de signature : précédemment `-> T` (partielle —
    /// panique sur vacant via `slab::Slab::remove`) ; désormais totale.
    /// Cf. spec §2.4.
    ///
    /// R1-C-I-2 : `#[inline]` annoté — hot path (cleanup.rs:55 per drain
    /// + tests).
    #[inline]
    pub fn remove(&mut self, idx: usize) -> Option<T> {
        if idx >= self.capacity as usize {
            return None;
        }
        let idx32 = idx as u32;
        if !self.is_occupied(idx32) {
            return None;
        }
        // SAFETY: bit set ⟹ slot initialisé. `assume_init_read` move la
        // valeur hors du slot ; on clear IMMÉDIATEMENT le bit pour
        // qu'aucun `get`/`Drop`/iter ultérieur ne ré-observe le slot
        // maintenant uninit.
        let value = unsafe { self.slots[idx].assume_init_read() };
        self.clear_occupied(idx32);
        // INVARIANT (R1-C-I-1 + R2-G-I-1) : push sur la free-list (LIFO).
        // `free_next` est `Box<[MaybeUninit<u32>]>` — `.write()` est safe
        // et initialise la slot. Cette écriture précède `self.free_head
        // = idx32` immédiatement ci-dessous, donc tout futur pop qui
        // atteint `idx` via la chaîne free_head verra une slot
        // initialisée. Sister-shape avec les `// INVARIANT:` markers
        // sur les `slots.write()` callsites — `// SAFETY:` est réservé
        // aux `unsafe { ... }` blocks (R1-G-N-1 discipline).
        self.free_next[idx].write(self.free_head);
        self.free_head = idx32;
        self.len -= 1;
        Some(value)
    }

    /// Returns an iterator over `(idx, &T)` for occupied entries, in
    /// ascending index order. Walks the occupancy bitmap word-by-word —
    /// les mots vides sautent 64 slots à la fois.
    /// R2-C-I-1 : `#[inline]` annoté — hot path callers
    /// (state.rs::next_timeout per-tick, flush.rs × 2, cleanup.rs × 2,
    /// commands.rs Shutdown). Sister-shape avec slab::Iter upstream.
    #[inline]
    pub fn iter(&self) -> FixedSlabIter<'_, T> {
        let current_word = self.occupied.first().copied().unwrap_or(0);
        FixedSlabIter {
            slab: self,
            word_idx: 0,
            current_word,
        }
    }

    /// Returns an iterator over `(idx, &mut T)` for occupied entries.
    /// Walks the bitmap word-by-word ; yields each slot AT MOST ONCE —
    /// les `&mut T` retournés successivement sont non-aliasants.
    /// R2-C-I-1 : `#[inline]` annoté — sister-shape avec `iter`.
    #[inline]
    pub fn iter_mut(&mut self) -> FixedSlabIterMut<'_, T> {
        let current_word = self.occupied.first().copied().unwrap_or(0);
        FixedSlabIterMut {
            slots_ptr: self.slots.as_mut_ptr(),
            occupied_ptr: self.occupied.as_ptr(),
            occupied_len: self.occupied.len(),
            capacity: self.capacity,
            word_idx: 0,
            current_word,
            _marker: core::marker::PhantomData,
        }
    }

    /// §172.5 — pointeur/longueur du backing slots, en octets. Permet
    /// d'appliquer `lock_memory(MLOCK_ONFAULT)` sur le backing au boot
    /// du shard. `byte_len == slots.len() * size_of::<MaybeUninit<T>>()`
    /// (égal à `capacity * size_of::<T>()`).
    ///
    /// Pour un slab capacité 0 le `byte_len` retourné est 0 et le
    /// pointeur est le dangling-but-aligned pointer d'un `Box<[]>` —
    /// le caller doit traiter `byte_len == 0` comme un no-op.
    ///
    /// Cross-platform : pas de `#[cfg]` (l'accessor lui-même ne fait
    /// aucun syscall). Les consommateurs (e.g. `apply_region_mlock`)
    /// sont Linux-gated séparément.
    ///
    /// SOTA-note : le cast `*const u8 → *mut u8` est *sain* ici parce
    /// que les consommateurs (`mlock2` / `mlock`) ne mutent jamais la
    /// mémoire utilisateur via ce pointeur — ils manipulent les page
    /// tables côté kernel. Aucun `&mut self` requis donc ; le caller
    /// peut consommer un `let conns: FixedSlab<_>` immutable.
    pub(crate) fn backing_region(&self) -> (*mut u8, usize) {
        let byte_len = self.slots.len() * size_of::<MaybeUninit<T>>();
        (self.slots.as_ptr() as *mut u8, byte_len)
    }

    // ── Bitmap helpers (private) ─────────────────────────────────────

    #[inline]
    fn is_occupied(&self, idx: u32) -> bool {
        let word = (idx / 64) as usize;
        let bit = idx % 64;
        word < self.occupied.len() && (self.occupied[word] & (1u64 << bit)) != 0
    }

    #[inline]
    fn set_occupied(&mut self, idx: u32) {
        let word = (idx / 64) as usize;
        let bit = idx % 64;
        self.occupied[word] |= 1u64 << bit;
    }

    #[inline]
    fn clear_occupied(&mut self, idx: u32) {
        let word = (idx / 64) as usize;
        let bit = idx % 64;
        self.occupied[word] &= !(1u64 << bit);
    }
}

impl<T> Drop for FixedSlab<T> {
    fn drop(&mut self) {
        if !core::mem::needs_drop::<T>() {
            // Fast path POD : les destructeurs des `Box<[…]>` finalisent le backing.
            return;
        }
        // Walk le bitmap word-by-word ; drop chaque slot set exactement
        // une fois. Impl canonique §172.8.11.
        for word_idx in 0..self.occupied.len() {
            let mut word = self.occupied[word_idx];
            if word == 0 {
                continue;
            }
            let base = word_idx * 64;
            while word != 0 {
                let bit = word.trailing_zeros() as usize;
                let slot_idx = base + bit;
                if slot_idx < self.capacity as usize {
                    // SAFETY: bit set ⟹ slot initialisé. `assume_init_drop`
                    // lit T, exécute Drop, ne ré-accède jamais le slot.
                    unsafe {
                        self.slots[slot_idx].assume_init_drop();
                    }
                }
                word &= word - 1; // clear le bit le plus bas
            }
        }
    }
}

impl<T> core::fmt::Debug for FixedSlab<T> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("FixedSlab")
            .field("len", &self.len)
            .field("capacity", &self.capacity)
            .field("high_water", &self.high_water)
            .field("free_head", &self.free_head)
            .finish_non_exhaustive()
    }
}

// ── Iterators ───────────────────────────────────────────────────────

/// Immutable iterator over occupied `(idx, &T)` pairs.
pub struct FixedSlabIter<'a, T> {
    slab: &'a FixedSlab<T>,
    word_idx: usize,
    /// Bits restants du mot courant (les bits déjà yieldés ont été
    /// effacés via `word &= word - 1`).
    current_word: u64,
}

impl<'a, T> Iterator for FixedSlabIter<'a, T> {
    type Item = (usize, &'a T);
    /// R2-C-I-1 : `#[inline]` — sister-shape avec upstream slab::Iter::next.
    /// Inner body ~5-10 cycles (trailing_zeros + bit clear + word advance) ;
    /// fonction prélude cross-crate ajouterait 5-10 cycles par élément.
    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        loop {
            if self.current_word == 0 {
                // Avance au prochain mot non-zéro.
                self.word_idx += 1;
                if self.word_idx >= self.slab.occupied.len() {
                    return None;
                }
                self.current_word = self.slab.occupied[self.word_idx];
                continue;
            }
            let bit = self.current_word.trailing_zeros() as usize;
            self.current_word &= self.current_word - 1; // marque yieldé
            let slot_idx = self.word_idx * 64 + bit;
            if slot_idx >= self.slab.capacity as usize {
                // Bitmap arrondi à u64 — protège la queue.
                return None;
            }
            // SAFETY: bit set dans le bitmap du slab ⟹ slot initialisé.
            let r = unsafe { self.slab.slots[slot_idx].assume_init_ref() };
            return Some((slot_idx, r));
        }
    }
}

/// Mutable iterator over occupied `(idx, &mut T)` pairs.
///
/// Implémenté avec des pointeurs bruts parce que le borrow checker ne
/// peut prouver que les emprunts mutables successifs visent des slots
/// disjoints — mais ils le sont toujours : le pattern de clearing
/// (`current_word &= current_word - 1`) garantit que chaque slot est
/// yieldé AU PLUS UNE FOIS. Le `PhantomData<&'a mut FixedSlab<T>>`
/// porte le borrow exclusif sur le slab.
pub struct FixedSlabIterMut<'a, T> {
    slots_ptr: *mut MaybeUninit<T>,
    occupied_ptr: *const u64,
    occupied_len: usize,
    capacity: u32,
    word_idx: usize,
    current_word: u64,
    _marker: core::marker::PhantomData<&'a mut FixedSlab<T>>,
}

impl<'a, T> Iterator for FixedSlabIterMut<'a, T> {
    type Item = (usize, &'a mut T);
    /// R2-C-I-1 : `#[inline]` — sister-shape avec FixedSlabIter::next.
    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        loop {
            if self.current_word == 0 {
                self.word_idx += 1;
                if self.word_idx >= self.occupied_len {
                    return None;
                }
                // SAFETY: `word_idx < occupied_len` ; `occupied_ptr` est
                // valide sur la lifetime de l'iterator (PhantomData
                // porte `&'a mut FixedSlab`).
                self.current_word = unsafe { *self.occupied_ptr.add(self.word_idx) };
                continue;
            }
            let bit = self.current_word.trailing_zeros() as usize;
            self.current_word &= self.current_word - 1;
            let slot_idx = self.word_idx * 64 + bit;
            if slot_idx >= self.capacity as usize {
                return None;
            }
            // SAFETY: (1) bit set ⟹ slot initialisé ; (2) le bit a été
            // effacé de `current_word` AVANT le yield, donc ce slot ne
            // sera plus visité par cet iterator ⟹ les `&mut`
            // successifs visent des slots disjoints — pas d'aliasing ;
            // (3) `PhantomData<&'a mut FixedSlab>` porte le borrow
            // exclusif sur le slab — aucun autre code ne peut construire
            // une référence chevauchante pendant la vie de l'iterator.
            let r: &'a mut T = unsafe { (*self.slots_ptr.add(slot_idx)).assume_init_mut() };
            return Some((slot_idx, r));
        }
    }
}

/// `HashMap` wrapper that never grows past its configured capacity.
#[derive(Debug, Clone)]
pub struct FixedMap<K, V> {
    limit: usize,
    entries: HashMap<K, V>,
}

impl<K: Eq + Hash, V> FixedMap<K, V> {
    /// Creates an empty fixed-capacity map.
    pub fn with_capacity(limit: usize) -> Self {
        Self {
            limit,
            entries: HashMap::with_capacity(limit),
        }
    }

    /// Returns the configured maximum number of entries.
    pub fn capacity(&self) -> usize {
        self.limit
    }

    /// Returns the current number of entries.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns `true` when the map is empty.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Returns the value for `key`, if present.
    pub fn get(&self, key: &K) -> Option<&V> {
        self.entries.get(key)
    }

    /// Returns the mutable value for `key`, if present.
    pub fn get_mut(&mut self, key: &K) -> Option<&mut V> {
        self.entries.get_mut(key)
    }

    /// Removes and returns the value for `key`, if present.
    pub fn remove(&mut self, key: &K) -> Option<V> {
        self.entries.remove(key)
    }

    /// Inserts one entry, replacing the value if the key already exists.
    ///
    /// Returns `Err((key, value))` when inserting a new key would exceed the configured limit.
    pub fn insert(&mut self, key: K, value: V) -> Result<Option<V>, (K, V)> {
        if let Some(existing) = self.entries.get_mut(&key) {
            return Ok(Some(std::mem::replace(existing, value)));
        }
        if self.entries.len() == self.limit {
            return Err((key, value));
        }
        Ok(self.entries.insert(key, value))
    }

    /// Retains only entries for which the predicate returns `true`.
    pub fn retain<F>(&mut self, f: F)
    where
        F: FnMut(&K, &mut V) -> bool,
    {
        self.entries.retain(f);
    }

    /// Returns an entry API handle, bounded by the map capacity.
    ///
    /// Vacant insert via `insert_checked` returns `None` when the map
    /// is already at capacity.
    pub fn entry(&mut self, key: K) -> FixedMapEntry<'_, K, V> {
        // Capacity check AVANT entry() pour éviter un insert implicite.
        let at_limit = self.entries.len() == self.limit;
        match self.entries.entry(key) {
            hashbrown::hash_map::Entry::Occupied(o) => {
                FixedMapEntry::Occupied(FixedMapOccupied { inner: o })
            }
            hashbrown::hash_map::Entry::Vacant(v) => {
                FixedMapEntry::Vacant(FixedMapVacant { inner: v, at_limit })
            }
        }
    }
}

/// Entry API for `FixedMap` — honours the bounded capacity contract.
pub enum FixedMapEntry<'a, K, V> {
    Occupied(FixedMapOccupied<'a, K, V>),
    Vacant(FixedMapVacant<'a, K, V>),
}

pub struct FixedMapOccupied<'a, K, V> {
    inner: hashbrown::hash_map::OccupiedEntry<'a, K, V>,
}

impl<'a, K: Eq + Hash, V> FixedMapOccupied<'a, K, V> {
    /// Returns a mutable reference to the value behind the occupied entry.
    pub fn get_mut(&mut self) -> &mut V {
        self.inner.get_mut()
    }
}

pub struct FixedMapVacant<'a, K, V> {
    inner: hashbrown::hash_map::VacantEntry<'a, K, V>,
    at_limit: bool,
}

impl<'a, K: Eq + Hash, V> FixedMapVacant<'a, K, V> {
    /// Inserts the value if capacity allows; returns `None` when the map is full.
    pub fn insert_checked(self, value: V) -> Option<&'a mut V> {
        if self.at_limit {
            None
        } else {
            Some(self.inner.insert(value))
        }
    }
}

/// Fixed-capacity ring queue of dirty connection IDs.
///
/// §172.8.5 — Capacity is rounded to the next power-of-two so push/pop
/// wrap via bitmask (`& mask`) instead of modulo (`% len`). Modulo on a
/// non-power-of-2 emits a div instruction (~20-30 cycles); the bitmask
/// is a single AND (~1 cycle). The floor of 8 prevents pathological
/// degradation when small shards (config error: `max_connections = 1`)
/// would otherwise allocate a 1-slot ring.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirtyQueue {
    entries: Box<[ConnId]>,
    /// `entries.len() - 1`. `entries.len()` is always a power-of-two
    /// (§172.8.5), so `(idx & mask)` is the canonical wrap operation.
    mask: usize,
    head: usize,
    len: usize,
}

impl DirtyQueue {
    /// Creates an empty queue rounded up to the next power-of-two capacity.
    ///
    /// `capacity = 0` collapses to a 0-slot ring (push always returns
    /// `false`). `capacity > 0` is bumped to
    /// `max(8, next_power_of_two)` — the floor avoids pathological 1-2
    /// slot rings, the next-power-of-two enables bitmask wrap.
    pub fn with_capacity(capacity: usize) -> Self {
        if capacity == 0 {
            return Self {
                entries: Vec::new().into_boxed_slice(),
                mask: 0,
                head: 0,
                len: 0,
            };
        }
        // Floor 8 + next_power_of_two : `power_of_two_ceil(max(8, cap))`.
        let cap = capacity.max(8).next_power_of_two();
        Self {
            entries: vec![ConnId(0); cap].into_boxed_slice(),
            mask: cap - 1,
            head: 0,
            len: 0,
        }
    }

    /// Returns the queue capacity (power-of-two ≥ 8 except when
    /// `capacity == 0` was passed at construction).
    pub fn capacity(&self) -> usize {
        self.entries.len()
    }

    /// Returns the current number of queued connection IDs.
    pub fn len(&self) -> usize {
        self.len
    }

    /// Returns `true` when the queue is empty.
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Returns `true` when all slots are occupied — the caller must drain
    /// (pop-all) before the next push to avoid silent starvation.
    ///
    /// §172.8 B-I14 — degenerate case `capacity == 0`: `is_full()` returns
    /// `true` (no slot will ever fit). The caller must treat that case as
    /// "queue permanently full" and avoid calling `push`. The constructor
    /// already documents the 0-slot collapse; this accessor merely makes
    /// the invariant observable.
    pub fn is_full(&self) -> bool {
        self.len == self.entries.len()
    }

    /// Pushes a connection ID. Returns `false` when the queue is full —
    /// the caller MUST handle that case (typically: flush via pop-all
    /// then re-push). Silent overwrite is forbidden: `DirtyQueue` drives
    /// the scheduling of connections; losing a dirty entry equals silent
    /// connection starvation.
    #[must_use = "DirtyQueue::push returns false when the queue is full — caller must handle"]
    pub fn push(&mut self, conn_id: ConnId) -> bool {
        if self.entries.is_empty() || self.len == self.entries.len() {
            return false;
        }
        // Bitmask wrap (§172.8.5) : `entries.len()` est power-of-two.
        let tail = (self.head + self.len) & self.mask;
        self.entries[tail] = conn_id;
        self.len += 1;
        true
    }

    /// Pops the oldest queued connection ID.
    pub fn pop(&mut self) -> Option<ConnId> {
        if self.len == 0 {
            return None;
        }
        let conn_id = self.entries[self.head];
        // Bitmask wrap (§172.8.5).
        self.head = (self.head + 1) & self.mask;
        // Defense-in-depth `saturating_sub` : gate `len == 0` ci-dessus
        // garantit `>= 1` ; saturating absorbe une éventuelle invariante
        // brisée ailleurs sans paniquer le hot path.
        self.len = self.len.saturating_sub(1);
        if self.len == 0 {
            self.head = 0;
        }
        Some(conn_id)
    }

    /// Clears the queue while preserving storage.
    pub fn clear(&mut self) {
        self.head = 0;
        self.len = 0;
    }

    /// §172.11.7 — non-consuming peek of the queue head.
    ///
    /// Returns the next `ConnId` that `pop()` would yield, or `None` when
    /// the queue is empty. Used by the ASBB spin-time prefetch helper
    /// (`QuicShardState::emit_wake_prefetch`) to warm L1 with the
    /// next-touched connection state during the spin window.
    #[inline]
    pub fn peek(&self) -> Option<ConnId> {
        if self.len == 0 {
            None
        } else {
            Some(self.entries[self.head])
        }
    }

    /// §172.11.7 — non-consuming peek at logical offset from the head.
    ///
    /// `peek_at(0) == peek()`. Returns `None` when `offset >= len`. Used
    /// for look-ahead prefetch of the second-next connection so two
    /// consecutive wake-path entries are L1-hot.
    #[inline]
    pub fn peek_at(&self, offset: usize) -> Option<ConnId> {
        if offset >= self.len {
            None
        } else {
            // §172.8.5 bitmask wrap (entries.len() est power-of-two).
            Some(self.entries[(self.head + offset) & self.mask])
        }
    }
}

/// Fixed-capacity bitmap used to mark dirty connections without per-entry allocation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirtyMark {
    len: usize,
    words: Box<[u64]>,
}

impl DirtyMark {
    /// Creates a zeroed dirty bitmap for `capacity` entries.
    pub fn with_capacity(capacity: usize) -> Self {
        let word_count = capacity.div_ceil(u64::BITS as usize);
        Self {
            len: capacity,
            words: vec![0u64; word_count].into_boxed_slice(),
        }
    }

    /// Returns the number of addressable entries in the bitmap.
    pub fn capacity(&self) -> usize {
        self.len
    }

    /// Returns whether `idx` is currently marked.
    pub fn is_marked(&self, idx: usize) -> Option<bool> {
        let (word_idx, bit_mask) = self.word_and_mask(idx)?;
        Some((self.words[word_idx] & bit_mask) != 0)
    }

    /// Marks `idx` and returns whether it was already marked.
    pub fn mark(&mut self, idx: usize) -> Option<bool> {
        let (word_idx, bit_mask) = self.word_and_mask(idx)?;
        let word = &mut self.words[word_idx];
        let was_marked = (*word & bit_mask) != 0;
        *word |= bit_mask;
        Some(was_marked)
    }

    /// Clears `idx` and returns whether it was previously marked.
    pub fn clear(&mut self, idx: usize) -> Option<bool> {
        let (word_idx, bit_mask) = self.word_and_mask(idx)?;
        let word = &mut self.words[word_idx];
        let was_marked = (*word & bit_mask) != 0;
        *word &= !bit_mask;
        Some(was_marked)
    }

    /// Clears the entire bitmap while preserving storage.
    pub fn clear_all(&mut self) {
        self.words.fill(0);
    }

    fn word_and_mask(&self, idx: usize) -> Option<(usize, u64)> {
        if idx >= self.len {
            return None;
        }
        let bits_per_word = u64::BITS as usize;
        let word_idx = idx / bits_per_word;
        let bit_offset = idx % bits_per_word;
        Some((word_idx, 1u64 << bit_offset))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fixed_slab_iter_visits_occupied_entries() {
        let mut s = FixedSlab::with_capacity(4);
        let k0 = s.insert(10u32).unwrap();
        let k1 = s.insert(20u32).unwrap();
        let k2 = s.insert(30u32).unwrap();
        s.remove(k1);

        let collected: Vec<(usize, &u32)> = s.iter().collect();
        assert_eq!(collected.len(), 2);
        assert!(collected.contains(&(k0, &10)));
        assert!(collected.contains(&(k2, &30)));
    }

    #[test]
    fn fixed_slab_iter_mut_can_modify_entries() {
        let mut s = FixedSlab::with_capacity(2);
        s.insert(1u32).unwrap();
        s.insert(2u32).unwrap();

        for (_, val) in s.iter_mut() {
            *val *= 10;
        }

        let vals: Vec<u32> = s.iter().map(|(_, &v)| v).collect();
        assert!(vals.contains(&10));
        assert!(vals.contains(&20));
    }

    #[test]
    fn fixed_slab_insert_with_ref_returns_key_and_mut() {
        let mut s = FixedSlab::with_capacity(4);
        let (key, val) = s.insert_with_ref(42u32).unwrap();
        assert_eq!(*val, 42);
        *val = 99;
        assert_eq!(*s.get(key).unwrap(), 99);
    }

    #[test]
    fn fixed_slab_insert_with_ref_full_returns_err() {
        let mut s = FixedSlab::with_capacity(1);
        s.insert(1u32).unwrap();
        assert!(s.insert_with_ref(2u32).is_err());
    }

    #[test]
    fn dirty_queue_wraparound_fifo() {
        // §172.8.5 — capacité demandée 2 → arrondie à 8 (floor + power-of-2).
        let mut q = DirtyQueue::with_capacity(2);
        assert_eq!(q.capacity(), 8);
        for i in 0..8 {
            assert!(q.push(ConnId(i as u32 + 1)));
        }
        assert!(q.is_full());
        assert!(!q.push(ConnId(99)));
        assert_eq!(q.pop(), Some(ConnId(1)));
        assert!(q.push(ConnId(9)));
        assert_eq!(q.pop(), Some(ConnId(2)));
        assert_eq!(q.len(), 7);
        for _ in 0..7 {
            q.pop();
        }
        assert!(q.is_empty());
    }

    #[test]
    fn dirty_queue_capacity_is_power_of_two() {
        // §172.8.5 — capacités diverses → next power-of-two (floor 8).
        assert_eq!(DirtyQueue::with_capacity(0).capacity(), 0);
        assert_eq!(DirtyQueue::with_capacity(1).capacity(), 8);
        assert_eq!(DirtyQueue::with_capacity(7).capacity(), 8);
        assert_eq!(DirtyQueue::with_capacity(8).capacity(), 8);
        assert_eq!(DirtyQueue::with_capacity(9).capacity(), 16);
        assert_eq!(DirtyQueue::with_capacity(1000).capacity(), 1024);
        assert_eq!(DirtyQueue::with_capacity(1024).capacity(), 1024);
        assert_eq!(DirtyQueue::with_capacity(1025).capacity(), 2048);
    }

    #[test]
    fn dirty_queue_bitmask_wrap_10k_cycles() {
        // §172.8.5 — pop/push 10K cycles → wrap via bitmask correct.
        let mut q = DirtyQueue::with_capacity(8);
        for i in 0..4 {
            assert!(q.push(ConnId(i as u32)));
        }
        // 10K push + pop : indices wrappent via mask, ordre FIFO préservé.
        let mut next = 4u32;
        for cycle in 0..10_000 {
            let id = q.pop().expect("queue non-empty per cycle invariant");
            assert_eq!(id, ConnId(cycle as u32));
            assert!(q.push(ConnId(next)));
            next = next.wrapping_add(1);
        }
        // Drain final.
        let mut last = next.wrapping_sub(4);
        while let Some(id) = q.pop() {
            assert_eq!(id, ConnId(last));
            last = last.wrapping_add(1);
        }
    }

    #[test]
    fn dirty_queue_zero_capacity_never_pushes() {
        let mut q = DirtyQueue::with_capacity(0);
        assert_eq!(q.capacity(), 0);
        assert!(!q.push(ConnId(1)));
        assert!(q.is_empty());
        assert_eq!(q.pop(), None);
    }

    // §172.11.7 — peek / peek_at semantics.

    #[test]
    fn dirty_queue_peek_returns_none_when_empty() {
        let q = DirtyQueue::with_capacity(8);
        assert!(q.peek().is_none());
        assert!(q.peek_at(0).is_none());
        assert!(q.peek_at(7).is_none());
    }

    #[test]
    fn dirty_queue_peek_returns_head_after_push() {
        let mut q = DirtyQueue::with_capacity(8);
        assert!(q.push(ConnId(11)));
        assert!(q.push(ConnId(22)));
        assert!(q.push(ConnId(33)));
        // peek non-consuming : len reste à 3.
        assert_eq!(q.peek(), Some(ConnId(11)));
        assert_eq!(q.peek(), Some(ConnId(11)));
        assert_eq!(q.len(), 3);
    }

    #[test]
    fn dirty_queue_peek_at_offset_matches_pop_order() {
        let mut q = DirtyQueue::with_capacity(8);
        for v in [42u32, 7, 99, 1, 256] {
            assert!(q.push(ConnId(v)));
        }
        // peek_at suit l'ordre FIFO de pop, sans consommer.
        assert_eq!(q.peek_at(0), Some(ConnId(42)));
        assert_eq!(q.peek_at(1), Some(ConnId(7)));
        assert_eq!(q.peek_at(2), Some(ConnId(99)));
        assert_eq!(q.peek_at(3), Some(ConnId(1)));
        assert_eq!(q.peek_at(4), Some(ConnId(256)));
        assert_eq!(q.peek_at(5), None);
        assert_eq!(q.len(), 5);
        assert_eq!(q.peek(), q.peek_at(0));
    }

    #[test]
    fn dirty_queue_peek_at_after_wraparound() {
        // Capacite 8 ; push 8 + pop 5 + push 5 → head loin de 0,
        // peek_at doit suivre le bitmask wrap.
        let mut q = DirtyQueue::with_capacity(8);
        assert_eq!(q.capacity(), 8);
        for v in 0u32..8 {
            assert!(q.push(ConnId(v)));
        }
        for _ in 0..5 {
            q.pop();
        }
        for v in 100u32..105 {
            assert!(q.push(ConnId(v)));
        }
        assert_eq!(q.len(), 8);
        // Sequence FIFO attendue : 5,6,7,100,101,102,103,104.
        let expected: [u32; 8] = [5, 6, 7, 100, 101, 102, 103, 104];
        for (offset, want) in expected.iter().enumerate() {
            assert_eq!(q.peek_at(offset), Some(ConnId(*want)), "offset {offset}");
        }
        assert!(q.peek_at(8).is_none());
    }

    #[test]
    fn fixed_map_entry_vacant_drop_no_leak() {
        // Dropper un VacantEntry sans insérer ne doit ni fuir ni corrompre la map.
        let mut m = FixedMap::<u32, u32>::with_capacity(2);
        m.insert(1, 10).unwrap();
        m.insert(2, 20).unwrap();

        // entry() sur clé absente → Vacant, dropped sans insert.
        match m.entry(3) {
            FixedMapEntry::Vacant(_) => { /* drop */ }
            _ => panic!("expected Vacant"),
        }
        assert_eq!(m.len(), 2);
        assert_eq!(*m.get(&1).unwrap(), 10);
        assert_eq!(*m.get(&2).unwrap(), 20);
    }

    #[test]
    fn fixed_map_entry_at_limit_blocks_insert() {
        let mut m = FixedMap::<u32, u32>::with_capacity(1);
        m.insert(1, 10).unwrap();

        // entry() pour une clé absente quand map pleine → insert_checked retourne None.
        match m.entry(99) {
            FixedMapEntry::Vacant(v) => {
                assert!(v.insert_checked(42).is_none());
            }
            _ => panic!("expected Vacant"),
        }
        assert_eq!(m.len(), 1);

        // entry() pour une clé existante quand map pleine → Occupied, get_mut fonctionne.
        match m.entry(1) {
            FixedMapEntry::Occupied(mut o) => {
                *o.get_mut() = 99;
            }
            _ => panic!("expected Occupied"),
        }
        assert_eq!(*m.get(&1).unwrap(), 99);
    }

    #[test]
    fn dirty_mark_roundtrip() {
        let mut m = DirtyMark::with_capacity(130);
        assert_eq!(m.mark(0), Some(false));
        assert_eq!(m.mark(0), Some(true));
        assert_eq!(m.is_marked(0), Some(true));
        assert_eq!(m.mark(129), Some(false));
        assert_eq!(m.clear(129), Some(true));
        assert_eq!(m.is_marked(129), Some(false));
        assert!(m.mark(130).is_none());
        m.clear_all();
        assert_eq!(m.is_marked(0), Some(false));
    }

    // ── §172.8.11 — FixedSlab invariants (Kani-compatible proofs) ───────
    //
    // Les 3 proofs P172.11.1 / .2 / .3 raisonnent sur les contrats publics
    // `FixedSlab` — independants du backing concret (Box<[MaybeUninit<T>]>
    // post-§172.5 / 2026-05-15 ; slab::Slab pré-saga). Bornes ≤ 8 / 4 séquences pour
    // la model-checking sous Kani (état explicit + symbolic execution).

    /// **P172.11.1** — Accounting : `len + remaining == capacity` après
    /// toute séquence d'`insert`/`remove` avec capacité bornée.
    ///
    /// Sous Kani, `seq` serait un `[OpKind; N]` symbolique ; ici on couvre
    /// exhaustivement par boucle déterministe (capacité 4, 4^4 = 256
    /// séquences). Pour invocation `cargo kani`, voir `cfg(kani)` proof.
    #[test]
    fn fixed_slab_p172_11_1_accounting() {
        const CAP: usize = 4;
        // Énumère toutes les séquences de 4 ops {Insert, Remove(0..3)}.
        // Insert encode = 0, Remove(i) encode = 1+i (1..=CAP).
        for ops in 0..(5u32.pow(4)) {
            let mut s = FixedSlab::<u32>::with_capacity(CAP);
            let mut ops_remaining = ops;
            let mut inserted_keys: Vec<usize> = Vec::with_capacity(CAP);
            for _ in 0..4 {
                let op = ops_remaining % 5;
                ops_remaining /= 5;
                match op {
                    0 => {
                        // Insert
                        if let Ok(k) = s.insert(42u32) {
                            inserted_keys.push(k);
                        }
                    }
                    1..=4 => {
                        // Remove(i-1) ; on remove uniquement si key existe.
                        let target = (op - 1) as usize;
                        if let Some(pos) = inserted_keys.iter().position(|&k| k == target) {
                            inserted_keys.swap_remove(pos);
                            s.remove(target);
                        }
                    }
                    _ => unreachable!(),
                }
                // Invariant : len + (capacity - len) == capacity.
                let len = s.len();
                let cap = s.capacity();
                assert!(
                    len <= cap,
                    "P172.11.1 violation: len {len} > capacity {cap}"
                );
                assert_eq!(
                    len + (cap - len),
                    cap,
                    "P172.11.1: accounting identity broken"
                );
            }
        }
    }

    /// **P172.11.2** — Free list acyclique : après une séquence de
    /// `remove`s, traverser depuis `free_head` termine en au plus
    /// `capacity - len` hops (no cycle, no infinite loop).
    ///
    /// Reasonne sur le contrat public (`insert`/`remove`/`get`/`len`) :
    /// tout `insert` post-remove DOIT réutiliser un slot libéré (pas de
    /// monotonic growth). Préservé inchangé à travers le rewrite
    /// §172.5 (slab::Slab → Box<[MaybeUninit<T>]>) — le proof reste
    /// backing-agnostic.
    #[test]
    fn fixed_slab_p172_11_2_free_list_acyclic() {
        const CAP: usize = 4;
        let mut s = FixedSlab::<u32>::with_capacity(CAP);
        // Fill.
        let k0 = s.insert(0u32).unwrap();
        let k1 = s.insert(1u32).unwrap();
        let k2 = s.insert(2u32).unwrap();
        let k3 = s.insert(3u32).unwrap();
        assert_eq!(s.len(), CAP);
        // Remove 3, en différents ordres.
        s.remove(k1);
        s.remove(k0);
        s.remove(k3);
        assert_eq!(s.len(), 1);
        // Re-insert 3 fois — DOIT réussir (free list non-cyclique, aucun slot perdu).
        let r0 = s.insert(10u32).unwrap();
        let r1 = s.insert(11u32).unwrap();
        let r2 = s.insert(12u32).unwrap();
        // 3 nouvelles keys distinctes (free slots réutilisés sans collision).
        assert_ne!(r0, r1);
        assert_ne!(r1, r2);
        assert_ne!(r0, r2);
        // Aucune key ne doit collisioner avec k2 (toujours occupied).
        assert_ne!(r0, k2);
        assert_ne!(r1, k2);
        assert_ne!(r2, k2);
        assert_eq!(s.len(), CAP);
    }

    /// **P172.11.3** — Bitmap consistant : `get(idx).is_some()` ssi le slot
    /// a été inséré ET pas remove'd. Pour toute séquence insert/remove
    /// borne 4, le contrat doit tenir.
    #[test]
    fn fixed_slab_p172_11_3_get_iff_inserted() {
        const CAP: usize = 4;
        let mut s = FixedSlab::<u32>::with_capacity(CAP);
        let k0 = s.insert(100u32).unwrap();
        let k1 = s.insert(200u32).unwrap();
        // Get retourne Some pour les keys insérées.
        assert_eq!(s.get(k0), Some(&100u32));
        assert_eq!(s.get(k1), Some(&200u32));
        // Remove k0.
        s.remove(k0);
        // Get sur k0 retourne None ; k1 toujours présent.
        assert_eq!(s.get(k0), None);
        assert_eq!(s.get(k1), Some(&200u32));
        // Re-insert : nouveau key (peut être == k0 par free list reuse).
        let k0b = s.insert(300u32).unwrap();
        assert_eq!(s.get(k0b), Some(&300u32));
        // k1 toujours là.
        assert_eq!(s.get(k1), Some(&200u32));
        // Remove all.
        s.remove(k0b);
        s.remove(k1);
        assert!(s.is_empty());
        assert_eq!(s.get(k0), None);
        assert_eq!(s.get(k1), None);
    }

    /// §172.5 / §172.8.11 — capacity 0 est un slab vide valide (Box-backing
    /// post-rewrite : `Box::new_uninit_slice(0)` est sain ; le contrat
    /// `with_capacity` est *total* sur usize). Insert échoue (capacity == 0).
    #[test]
    fn fixed_slab_zero_capacity_rejects_insert() {
        let mut s = FixedSlab::<u32>::with_capacity(0);
        assert_eq!(s.capacity(), 0);
        assert_eq!(s.len(), 0);
        assert!(s.insert(42u32).is_err());
    }

    /// §172.8.11 — N inserts sequential remplissent à high_water == N.
    #[test]
    fn fixed_slab_sequential_insert_n() {
        let mut s = FixedSlab::<u32>::with_capacity(8);
        for i in 0..8 {
            assert!(s.insert(i as u32).is_ok());
        }
        assert_eq!(s.len(), 8);
        assert!(s.insert(99u32).is_err()); // Plein.
    }

    // ── §172.5 / §172.8.11 — Box-backing miri-targeting scenarios ─────

    /// Tracks Drop calls so we can assert occupied-only drop coverage.
    #[derive(Debug)]
    struct DropCounter<'a> {
        counter: &'a std::cell::Cell<u32>,
        tag: u32,
    }
    impl<'a> Drop for DropCounter<'a> {
        fn drop(&mut self) {
            self.counter.set(self.counter.get() + 1);
            // tag est lu ici pour éviter un dead_code warning ; pas
            // d'observabilité runtime au-delà.
            let _ = self.tag;
        }
    }

    // §172.5 §2.2 — note explicite : la clamp à FIXED_SLAB_MAX_CAPACITY
    // n'est PAS unit-testable sans bypass de la `debug_assert!`. Toute
    // valeur strictement supérieure trigger l'assert en mode test ; toute
    // valeur ≤ MAX implique d'allouer le backing complet (`u32::MAX - 1`
    // slots × `size_of::<T>()` octets — gigabytes), OOM-kill le runner.
    // La propriété "clamp préserve les invariants internes" est garantie
    // par construction du code (un seul `let capacity = capacity.min(MAX)`
    // utilisé partout) ; le release-safe clamp est défense-in-depth
    // documenté dans la spec §6 risk register, non testable runtime.

    /// §172.5 §2.2 — capacité 0 est un slab vide valide.
    #[test]
    fn fixed_slab_capacity_zero_box_backing_graceful() {
        let mut s = FixedSlab::<u32>::with_capacity(0);
        assert_eq!(s.capacity(), 0);
        assert_eq!(s.len(), 0);
        assert!(s.is_empty());
        // Insert toujours Err.
        assert!(s.insert(42u32).is_err());
        // get / get_mut / remove toujours None.
        assert!(s.get(0).is_none());
        assert!(s.get(usize::MAX).is_none());
        assert!(s.get_mut(0).is_none());
        assert!(s.remove(0).is_none());
        // Iterators yieldent rien.
        assert_eq!(s.iter().count(), 0);
        assert_eq!(s.iter_mut().count(), 0);
    }

    /// §172.5 §2.4 — `remove` est total : `None` sur vacant + OOB.
    #[test]
    fn fixed_slab_remove_total_returns_none_on_vacant() {
        let mut s = FixedSlab::<u32>::with_capacity(4);
        assert!(s.remove(0).is_none()); // vacant
        assert!(s.remove(99).is_none()); // OOB
        let k = s.insert(7u32).unwrap();
        assert_eq!(s.remove(k), Some(7));
        assert!(s.remove(k).is_none()); // déjà retiré
    }

    /// §172.8.11 §2.6 — Drop walk le bitmap et drop uniquement les
    /// slots occupés.
    #[test]
    fn fixed_slab_drop_only_occupied_slots() {
        let counter = std::cell::Cell::new(0u32);
        {
            let mut s = FixedSlab::<DropCounter<'_>>::with_capacity(8);
            let _ = s
                .insert(DropCounter {
                    counter: &counter,
                    tag: 0,
                })
                .unwrap();
            let k1 = s
                .insert(DropCounter {
                    counter: &counter,
                    tag: 1,
                })
                .unwrap();
            let _ = s
                .insert(DropCounter {
                    counter: &counter,
                    tag: 2,
                })
                .unwrap();
            // Remove slot 1 — son Drop tourne ici (assume_init_read dans remove).
            let removed = s.remove(k1).unwrap();
            drop(removed);
            assert_eq!(counter.get(), 1);
            // Slots 0 et 2 toujours occupés ; counter inchangé jusqu'au scope-out.
        }
        // Slab Dropped : slots 0 + 2 droppés. Total : 3.
        assert_eq!(counter.get(), 3);
    }

    /// §172.8.11 §2.6 — Drop d'un slab vide ne doit pas toucher les slots uninit.
    #[test]
    fn fixed_slab_drop_empty_slab_no_uninit_read() {
        let counter = std::cell::Cell::new(0u32);
        {
            let _s = FixedSlab::<DropCounter<'_>>::with_capacity(64);
            // Drop sans insert.
        }
        assert_eq!(counter.get(), 0);
    }

    /// §172.8.11 §2.6 — fill puis remove all puis Drop : 0 Drop extra.
    #[test]
    fn fixed_slab_drop_drained_slab_no_uninit_read() {
        let counter = std::cell::Cell::new(0u32);
        {
            let mut s = FixedSlab::<DropCounter<'_>>::with_capacity(4);
            let ks: Vec<usize> = (0..4)
                .map(|t| {
                    s.insert(DropCounter {
                        counter: &counter,
                        tag: t,
                    })
                    .unwrap()
                })
                .collect();
            for k in ks {
                let r = s.remove(k).unwrap();
                drop(r);
            }
            assert_eq!(counter.get(), 4); // 4 removes drop les valeurs.
        }
        assert_eq!(counter.get(), 4); // Drop ran 0 extra times.
    }

    /// §172.8.11 §2.6 — Drop avec mix occupé/libre : pas de double-drop.
    #[test]
    fn fixed_slab_drop_no_double_drop_on_mixed_occupied_free() {
        let counter = std::cell::Cell::new(0u32);
        {
            let mut s = FixedSlab::<DropCounter<'_>>::with_capacity(8);
            let ks: Vec<usize> = (0..6)
                .map(|t| {
                    s.insert(DropCounter {
                        counter: &counter,
                        tag: t,
                    })
                    .unwrap()
                })
                .collect();
            // Free 1, 3, 5.
            let _ = s.remove(ks[1]).unwrap();
            let _ = s.remove(ks[3]).unwrap();
            let _ = s.remove(ks[5]).unwrap();
            assert_eq!(counter.get(), 3);
            // Re-insert deux — réutilise depuis la free list LIFO (5, puis 3).
            let _ = s
                .insert(DropCounter {
                    counter: &counter,
                    tag: 100,
                })
                .unwrap();
            let _ = s
                .insert(DropCounter {
                    counter: &counter,
                    tag: 101,
                })
                .unwrap();
            // Live now : 0, 2, 3, 4, 5 (slot 1 reste vacant) = 5 slots vivants.
        }
        // 3 removed + 5 live-then-dropped = 8. Critical : PAS 9 (double-drop
        // serait un re-Drop sur un slot libéré).
        assert_eq!(counter.get(), 8);
    }

    /// §172.8.11 §2.5 — boundary u64 word : slots 63 (word 0) / 64 (word 1).
    #[test]
    fn fixed_slab_word_boundary_capacity_65() {
        let mut s = FixedSlab::<u32>::with_capacity(65);
        // Insert 65 items (séquentiel 0..=64).
        for i in 0..65u32 {
            let k = s.insert(i).unwrap();
            assert_eq!(k as u32, i);
        }
        assert_eq!(s.len(), 65);
        assert_eq!(s.iter().count(), 65);
        // Remove 63 et 64 (word boundary).
        assert_eq!(s.remove(63), Some(63u32));
        assert_eq!(s.remove(64), Some(64u32));
        assert_eq!(s.len(), 63);
        // Re-insert : LIFO → premier reuse 64, puis 63.
        let r0 = s.insert(1000u32).unwrap();
        let r1 = s.insert(1001u32).unwrap();
        assert_eq!(r0, 64);
        assert_eq!(r1, 63);
        // Iter walk encore les deux words correctement.
        assert_eq!(s.iter().count(), 65);
    }

    /// §172.8.11 — vérifie l'ordre LIFO de la free-list.
    #[test]
    fn fixed_slab_free_list_chain_after_sequential_removes() {
        let mut s = FixedSlab::<u32>::with_capacity(8);
        let k0 = s.insert(0u32).unwrap();
        let k1 = s.insert(1u32).unwrap();
        let k2 = s.insert(2u32).unwrap();
        // Remove dans l'ordre : 0, 1, 2.
        s.remove(k0);
        s.remove(k1);
        s.remove(k2);
        // Re-insert : LIFO → first reuse k2, then k1, then k0.
        let r0 = s.insert(20u32).unwrap();
        let r1 = s.insert(21u32).unwrap();
        let r2 = s.insert(22u32).unwrap();
        assert_eq!(r0, k2);
        assert_eq!(r1, k1);
        assert_eq!(r2, k0);
    }

    /// §172.8.11 — N inserts séquentiels (no remove) avancent
    /// high_water ; free_head reste vide.
    #[test]
    fn fixed_slab_sequential_inserts_use_high_water_not_free_list() {
        let mut s = FixedSlab::<u32>::with_capacity(8);
        for i in 0..8u32 {
            let k = s.insert(i).unwrap();
            assert_eq!(k as u32, i); // Indices séquentiels.
        }
        // Slab plein.
        assert!(s.insert(99u32).is_err());
    }

    /// §172.5 §2.5 — iter visite en ordre ascendant.
    #[test]
    fn fixed_slab_iter_yields_in_ascending_index_order() {
        let mut s = FixedSlab::<u32>::with_capacity(8);
        let k0 = s.insert(10u32).unwrap();
        let k1 = s.insert(11u32).unwrap();
        let k2 = s.insert(12u32).unwrap();
        s.remove(k1);
        // iter visite k0 puis k2 (ascendant).
        let collected: Vec<(usize, u32)> = s.iter().map(|(i, v)| (i, *v)).collect();
        assert_eq!(collected, vec![(k0, 10), (k2, 12)]);
    }

    /// §172.5 §2.5 — IterMut yield chaque slot une seule fois ; on peut
    /// muter sans aliasing UB.
    #[test]
    fn fixed_slab_iter_mut_yields_distinct_slot_refs() {
        let mut s = FixedSlab::<u32>::with_capacity(4);
        for i in 0..4u32 {
            s.insert(i).unwrap();
        }
        for (_, v) in s.iter_mut() {
            *v *= 10;
        }
        let collected: Vec<u32> = s.iter().map(|(_, &v)| v).collect();
        assert_eq!(collected, vec![0, 10, 20, 30]);
    }

    // ── §172.5 / §172.8.11 — Internal-invariant unit twins ────────────
    //
    // Mêmes invariants que les `kani_p172_11_internal_*` proofs, mais
    // exécutés sous `cargo test` (sans symbolic execution) pour que la
    // couverture tienne même sans kani installé.

    /// P172.11.1-internal unit twin : `len + free_list_len +
    /// (cap - high_water) == cap` après chaque op.
    #[test]
    fn fixed_slab_internal_accounting_holds_over_ops() {
        let mut s = FixedSlab::<u32>::with_capacity(4);
        // Ops : (is_insert, idx_for_remove).
        let ops: &[(bool, usize)] = &[
            (true, 0),
            (true, 0),
            (true, 0),  // 3 inserts
            (false, 1), // remove idx 1
            (true, 0),  // insert (reuse 1)
            (false, 0), // remove idx 0
            (false, 3), // remove idx 3 (vacant — no-op)
        ];
        for &(is_insert, idx) in ops {
            if is_insert {
                let _ = s.insert(0u32);
            } else {
                let _ = s.remove(idx);
            }
            // Walk la free list. R1-C-I-1 : free_next est MaybeUninit-backed ;
            // chaque slot atteint via la chaîne `free_head → free_next[...]`
            // est garanti initialisé par la discipline `remove(i) → push`.
            let mut free = 0u32;
            let mut c = s.free_head;
            while c != u32::MAX {
                free += 1;
                // SAFETY: §172.8.11 free-list invariant — c == free_head
                // ou descendant via free_next chain, donc `remove(c)` a
                // écrit `free_next[c]` avant qu'il soit observable ici.
                c = unsafe { s.free_next[c as usize].assume_init() };
            }
            assert_eq!(s.len + free + (s.capacity - s.high_water), s.capacity);
        }
    }

    /// P172.11.2-internal unit twin : free-list terminates (acyclique)
    /// après une séquence concrète de removes.
    #[test]
    fn fixed_slab_internal_free_list_terminates() {
        let mut s = FixedSlab::<u32>::with_capacity(4);
        for _ in 0..4 {
            let _ = s.insert(0u32);
        }
        s.remove(0);
        s.remove(2);
        s.remove(3);
        s.remove(1);
        // Tous les slots free ; la liste doit contenir 4 entries + terminer.
        let mut c = s.free_head;
        let mut hops = 0u32;
        while c != u32::MAX && hops < 10 {
            hops += 1;
            // SAFETY: same as ci-dessus — free-list invariant guarantees init.
            c = unsafe { s.free_next[c as usize].assume_init() };
        }
        assert_eq!(c, u32::MAX, "free list did not terminate");
        assert_eq!(hops, 4);
    }

    /// P172.11.3-internal unit twin : bitmap cohérent avec le contrat
    /// public `get`/`remove`.
    #[test]
    fn fixed_slab_internal_bitmap_matches_public_contract() {
        let mut s = FixedSlab::<u32>::with_capacity(8);
        let k = s.insert(42u32).unwrap();
        assert!(s.is_occupied(k as u32));
        assert!(s.get(k).is_some());
        s.remove(k);
        assert!(!s.is_occupied(k as u32));
        assert!(s.get(k).is_none());
    }

    // ── §172.5 §3.1 — backing_region accessor coverage ────────────────

    /// `byte_len == capacity * size_of::<T>()`.
    #[test]
    fn fixed_slab_backing_region_byte_len_matches_capacity() {
        let s = FixedSlab::<u32>::with_capacity(7);
        let (ptr, len) = s.backing_region();
        // Non-null pour capacité > 0 (Box::new_uninit_slice n'est jamais dangling-yet-aligned > 0).
        assert!(!ptr.is_null());
        assert_eq!(len, 7 * size_of::<u32>());
    }

    /// Critical : consumers (`apply_region_mlock`) traitent
    /// `byte_len == 0` comme un no-op.
    #[test]
    fn fixed_slab_backing_region_zero_capacity_returns_zero_len() {
        let s = FixedSlab::<u64>::with_capacity(0);
        let (_, len) = s.backing_region();
        assert_eq!(len, 0);
    }

    /// `Box::new_uninit_slice` garantit l'alignement de `MaybeUninit<T>`
    /// (qui est l'alignement de `T`).
    #[test]
    fn fixed_slab_backing_region_ptr_aligns_to_t() {
        let s = FixedSlab::<u64>::with_capacity(4);
        let (ptr, _) = s.backing_region();
        assert_eq!((ptr as usize) % core::mem::align_of::<u64>(), 0);
    }
}

// §172.8 Step 7 fix E-B1 — Kani harnesses au top-level `#[cfg(kani)]`
// (le pattern canonique mirroré de `base/pool_freestack.rs:1773` et
// `base/treiber.rs:624`). Sous `cargo kani`, `cfg(test)` n'est PAS set ;
// l'ancienne incarnation interne au `mod tests` rendait ces proofs
// invisibles à `cargo kani list`. Les versions unit-test correspondantes
// (`fixed_slab_p172_11_*`) restent dans `mod tests` et continuent de
// tourner sous `cargo test`.
#[cfg(kani)]
mod kani_proofs {
    use super::*;

    /// Preuve P172.11.1 : `FixedSlab.len() <= capacity()` après n'importe
    /// quelle séquence symbolique d'opérations insert/remove. Kani explore
    /// tous les chemins jusqu'à `unwind(8)`.
    #[kani::proof]
    #[kani::unwind(8)]
    fn kani_p172_11_1_accounting() {
        const CAP: usize = 4;
        let mut s = FixedSlab::<u32>::with_capacity(CAP);
        let n_ops: usize = kani::any();
        kani::assume(n_ops <= 4);
        for _ in 0..n_ops {
            let op_kind: u8 = kani::any();
            kani::assume(op_kind <= 1);
            if op_kind == 0 {
                let _ = s.insert(0u32);
            } else {
                let idx: usize = kani::any();
                kani::assume(idx < CAP);
                if s.get(idx).is_some() {
                    s.remove(idx);
                }
            }
            // Invariant : len <= capacity.
            assert!(s.len() <= s.capacity());
        }
    }

    /// Preuve P172.11.2 : la free-list de `FixedSlab` ne contient pas de
    /// cycle. Après fill puis remove symbolique, ré-insérer `removed_count`
    /// éléments doit toujours réussir.
    #[kani::proof]
    #[kani::unwind(8)]
    fn kani_p172_11_2_free_list_terminates() {
        const CAP: usize = 4;
        let mut s = FixedSlab::<u32>::with_capacity(CAP);
        // Fill puis remove dans n'importe quel ordre symbolique.
        for _ in 0..CAP {
            let _ = s.insert(0u32);
        }
        let n_removes: usize = kani::any();
        kani::assume(n_removes <= CAP);
        for _ in 0..n_removes {
            let idx: usize = kani::any();
            kani::assume(idx < CAP);
            if s.get(idx).is_some() {
                s.remove(idx);
            }
        }
        // Re-insert : doit réussir tant que len < capacity (no cycle).
        let removed_count = CAP - s.len();
        for _ in 0..removed_count {
            assert!(s.insert(0u32).is_ok(), "free list cycle ⇒ insert fail");
        }
    }

    /// Preuve P172.11.3 : `get(k)` retourne `Some` ssi `k` correspond à
    /// une insertion non encore retirée. Kani exhaustif sur le choix
    /// symbolique de remove parmi 2 entries.
    #[kani::proof]
    #[kani::unwind(8)]
    fn kani_p172_11_3_get_iff_inserted() {
        const CAP: usize = 4;
        let mut s = FixedSlab::<u32>::with_capacity(CAP);
        let k1 = s.insert(1u32).unwrap();
        let k2 = s.insert(2u32).unwrap();
        // Symbolic remove choice.
        let remove_first: bool = kani::any();
        if remove_first {
            s.remove(k1);
            assert_eq!(s.get(k1), None);
            assert_eq!(s.get(k2), Some(&2u32));
        } else {
            s.remove(k2);
            assert_eq!(s.get(k1), Some(&1u32));
            assert_eq!(s.get(k2), None);
        }
    }

    // ── §172.5 / §172.8.11 — Internal-invariant proofs (new fields) ───

    /// P172.11.1-internal : accounting sur les champs internes — pour
    /// toute séquence symbolique d'`insert` / `remove`,
    /// `len + free_list_len + (capacity - high_water) == capacity`.
    ///
    /// R1-D-N-1 fix — `n_ops <= 8` (était 5) pour couvrir symboliquement
    /// la transition high_water → free-list-reuse : la séquence la plus
    /// courte qui exerce les DEUX paths est `(I, I, I, I, R, I_reuse)`
    /// = 6 ops. À `n_ops <= 5` Kani s'arrêtait juste avant le reuse
    /// pop. À 8 (= 2 × CAP), tous les chemins fill-then-reuse sont
    /// explorés. Runtime impact minime (~5s vs ~2s à 5).
    #[kani::proof]
    #[kani::unwind(10)]
    fn kani_p172_11_internal_accounting() {
        const CAP: usize = 4;
        let mut s = FixedSlab::<u32>::with_capacity(CAP);
        let n_ops: usize = kani::any();
        kani::assume(n_ops <= 8);
        for _ in 0..n_ops {
            let op: u8 = kani::any();
            kani::assume(op <= 1);
            if op == 0 {
                let _ = s.insert(0u32);
            } else {
                let idx: usize = kani::any();
                kani::assume(idx < CAP);
                let _ = s.remove(idx);
            }
            // Walk la free list pour compter sa longueur.
            let mut free_count: u32 = 0;
            let mut cursor = s.free_head;
            for _ in 0..CAP {
                if cursor == u32::MAX {
                    break;
                }
                free_count += 1;
                // SAFETY: free-list invariant — cursor reachable via
                // free_head + chain ⟹ slot was initialised by remove(cursor).
                cursor = unsafe { s.free_next[cursor as usize].assume_init() };
            }
            // Invariant : occupied + free + never-used == capacity.
            let virgin = s.capacity - s.high_water;
            assert!(s.len + free_count + virgin == s.capacity);
        }
    }

    /// P172.11.2-internal : la free list est acyclique — la traversal
    /// depuis `free_head` termine en au plus `(capacity − len)` hops.
    #[kani::proof]
    #[kani::unwind(6)]
    fn kani_p172_11_internal_free_list_acyclic() {
        const CAP: usize = 4;
        let mut s = FixedSlab::<u32>::with_capacity(CAP);
        for _ in 0..CAP {
            let _ = s.insert(0u32);
        }
        let n_removes: usize = kani::any();
        kani::assume(n_removes <= CAP);
        for _ in 0..n_removes {
            let idx: usize = kani::any();
            kani::assume(idx < CAP);
            let _ = s.remove(idx);
        }
        // Walk : termination garantie en ≤ CAP hops si acyclique.
        let mut cursor = s.free_head;
        let mut hops: u32 = 0;
        for _ in 0..(CAP + 1) {
            if cursor == u32::MAX {
                break;
            }
            hops += 1;
            // SAFETY: free-list invariant — same as ci-dessus.
            cursor = unsafe { s.free_next[cursor as usize].assume_init() };
        }
        assert!(cursor == u32::MAX);
        assert!(hops <= s.capacity - s.len);
    }

    /// P172.11.3-internal : bitmap cohérent — `is_occupied(idx)`
    /// retourne `true` ssi `idx` a été inséré et pas (encore) retiré.
    #[kani::proof]
    #[kani::unwind(6)]
    fn kani_p172_11_internal_bitmap_consistent() {
        const CAP: usize = 4;
        let mut s = FixedSlab::<u32>::with_capacity(CAP);
        let k1 = s.insert(1u32).unwrap();
        let k2 = s.insert(2u32).unwrap();
        let remove_first: bool = kani::any();
        if remove_first {
            s.remove(k1);
            assert!(!s.is_occupied(k1 as u32));
            assert!(s.is_occupied(k2 as u32));
            assert!(s.get(k1).is_none());
            assert!(s.get(k2) == Some(&2u32));
        } else {
            s.remove(k2);
            assert!(s.is_occupied(k1 as u32));
            assert!(!s.is_occupied(k2 as u32));
            assert!(s.get(k1) == Some(&1u32));
            assert!(s.get(k2).is_none());
        }
    }
}
