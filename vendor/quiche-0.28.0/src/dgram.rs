// Copyright (C) 2020, Cloudflare, Inc.
// All rights reserved.
//
// Redistribution and use in source and binary forms, with or without
// modification, are permitted provided that the following conditions are
// met:
//
//     * Redistributions of source code must retain the above copyright notice,
//       this list of conditions and the following disclaimer.
//
//     * Redistributions in binary form must reproduce the above copyright
//       notice, this list of conditions and the following disclaimer in the
//       documentation and/or other materials provided with the distribution.
//
// THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS
// IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO,
// THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR
// PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR
// CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL,
// EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO,
// PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR
// PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF
// LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING
// NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS
// SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.

use crate::BufFactory;
use crate::Error;
use crate::Result;

use std::collections::VecDeque;

/// Queue inline O(1) pour les pointeurs borrowed. Pas d'ArrayVec::remove(0)
/// (qui serait O(n) avec memmove). Push = append, Pop = avance read_idx.
/// Overflow lazy : si les 64 entries inline sont pleines, un Vec heap stocke
/// les pointeurs supplementaires (1 alloc la premiere fois, puis 0 — le Vec
/// garde sa capacite via clear). Les donnees sont toujours empruntees (0 copy).
pub(crate) struct BorrowedQueue {
    entries: [(*const u8, usize); 64],  // 1024B, offset 0
    overflow: Vec<(*const u8, usize)>,  // 24B, offset 1024 (8-align OK)
    overflow_idx: usize,                // 8B, offset 1048
    len: u8,                            // 1B, offset 1056
    read_idx: u8,                       // 1B, offset 1057
    // 6B padding → total 1064B (inchange, mais 0 padding interne)
}

impl BorrowedQueue {
    pub(crate) fn new() -> Self {
        Self {
            entries: [(std::ptr::null(), 0); 64],
            len: 0,
            read_idx: 0,
            overflow: Vec::new(),
            overflow_idx: 0,
        }
    }

    /// Push O(1). Inline si < 64, overflow sinon (amortized O(1), 0 alloc
    /// apres 1er overflow).
    pub(crate) fn push(&mut self, ptr: *const u8, len: usize) {
        if (self.len as usize) < 64 {
            self.entries[self.len as usize] = (ptr, len);
            self.len += 1;
        } else {
            if self.overflow.is_empty() {
                self.overflow.reserve(64);
            }
            self.overflow.push((ptr, len));
        }
    }

    /// Pop O(1). Drain inline d'abord, puis overflow.
    pub(crate) fn pop(&mut self) -> Option<(*const u8, usize)> {
        if self.read_idx < self.len {
            let entry = self.entries[self.read_idx as usize];
            self.read_idx += 1;
            return Some(entry);
        }
        if self.overflow_idx < self.overflow.len() {
            let entry = self.overflow[self.overflow_idx];
            self.overflow_idx += 1;
            return Some(entry);
        }
        None
    }

    #[allow(dead_code)] // utilise par DatagramQueue::borrowed_pending (tests)
    pub(crate) fn pending(&self) -> usize {
        (self.len - self.read_idx) as usize +
            self.overflow.len() - self.overflow_idx
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.read_idx >= self.len && self.overflow_idx >= self.overflow.len()
    }

    pub(crate) fn clear(&mut self) {
        self.len = 0;
        self.read_idx = 0;
        self.overflow.clear();
        self.overflow_idx = 0;
    }

    /// Peek le prochain element sans le retirer. O(1).
    pub(crate) fn peek_front(&self) -> Option<(*const u8, usize)> {
        if self.read_idx < self.len {
            return Some(self.entries[self.read_idx as usize]);
        }
        if self.overflow_idx < self.overflow.len() {
            return Some(self.overflow[self.overflow_idx]);
        }
        None
    }
}

/// Keeps track of DATAGRAM frames.
pub struct DatagramQueue<F: BufFactory> {
    queue: Option<VecDeque<F::DgramBuf>>,
    /// Pointeurs empruntes vers des payloads externes. Valides jusqu'apres
    /// conn.send() (send) ou jusqu'apres process_dirty (recv).
    /// BorrowedQueue inline (64 entries × 16B = 1KB, O(1) push/pop via
    /// read_idx).
    borrowed: BorrowedQueue,
    queue_max_len: usize,
    queue_bytes_size: usize,
    /// Bytes dans la borrowed queue. Manipule par push_borrowed/pop_borrowed/
    /// clear_borrowed seulement. Champ separe car purge() recalcule
    /// queue_bytes_size et ne doit PAS ecraser borrowed_bytes.
    borrowed_bytes: usize,
}

impl<F: BufFactory> Default for DatagramQueue<F> {
    fn default() -> Self {
        Self {
            queue: None,
            borrowed: BorrowedQueue::new(),
            queue_max_len: 0,
            queue_bytes_size: 0,
            borrowed_bytes: 0,
        }
    }
}

// SAFETY: DatagramQueue contient *const u8 (dans BorrowedQueue) → Rust refuse
// auto-impl Send. Mais DatagramQueue n'est PAS thread-safe et n'a PAS besoin
// de l'etre :
//
// Le type est utilise UNIQUEMENT comme champ de quiche::Connection.
// Connection est possedee par un seul thread (le shard thread dans notre archi).
// Toutes les methodes prennent &mut self — impossible d'avoir deux &mut
// simultanement, donc impossible d'avoir un acces concurrent.
//
// Le probleme : Tokio exige Send sur les futures. Connection est deplacee
// (moved) entre les shard tasks via spawn. Pour que Connection soit Send,
// tous ses champs doivent etre Send. DatagramQueue contient *const u8
// (pas Send par defaut car les raw pointers n'implementent pas Send).
//
// L'impl est correcte car :
// 1. Les pointeurs borrowed sont valides uniquement dans le tick courant
//    du thread qui les a crees (meme thread qui appelle send/recv).
// 2. Connection n'est jamais partagee (&self concurrent) — toujours &mut self.
// 3. Le deplacement (move) de Connection entre threads est safe : les pointeurs
//    borrowed sont clears avant tout move (clear_borrowed en fin de tick).
//
// Sync est necessaire car quiche::Connection etait Sync avant le patch,
// et les tests quiche existants le verifient. Les methodes &self sur
// BorrowedQueue (peek_front, is_empty, pending) ne dereferencent pas les
// pointeurs — elles retournent les tuples (ptr, len) ou lisent les index.
// Toute mutation passe par &mut self. Donc &DatagramQueue concurrent est safe.
unsafe impl<F: BufFactory + Send> Send for DatagramQueue<F> {}
// SAFETY: &self methods on BorrowedQueue only read indices and pointer values
// (not the pointed-to data). All mutation goes through &mut self.
unsafe impl<F: BufFactory + Sync> Sync for DatagramQueue<F> {}

impl<F: BufFactory> DatagramQueue<F> {
    pub fn new(queue_max_len: usize) -> Self {
        DatagramQueue {
            queue: None,
            borrowed: BorrowedQueue::new(),
            queue_max_len,
            queue_bytes_size: 0,
            borrowed_bytes: 0,
        }
    }

    // ── Borrowed API ─────────────────────────────────────────────────

    /// Push un datagramme borrowed (0 alloc inline, overflow lazy si > 64).
    ///
    /// # Safety
    /// `data` doit pointer vers `len` octets valides. La memoire doit rester
    /// accessible jusqu'a la completion du prochain `conn.send()` (send) ou
    /// `process_dirty` (recv).
    pub unsafe fn push_borrowed(&mut self, data: *const u8, len: usize) {
        self.borrowed.push(data, len);
        self.borrowed_bytes += len;
    }

    /// Peek le prochain borrowed sans le retirer. O(1).
    pub fn peek_borrowed_front(&self) -> Option<(*const u8, usize)> {
        self.borrowed.peek_front()
    }

    /// Pop un datagramme borrowed (O(1), avance read_idx).
    pub fn pop_borrowed(&mut self) -> Option<(*const u8, usize)> {
        let entry = self.borrowed.pop()?;
        self.borrowed_bytes = self.borrowed_bytes.saturating_sub(entry.1);
        Some(entry)
    }

    /// Vider les borrowed restants. Appele par le caller apres tous les
    /// conn.send() (send) ou apres process_dirty (recv).
    pub fn clear_borrowed(&mut self) {
        self.borrowed_bytes = 0;
        self.borrowed.clear();
    }

    /// Nombre de borrowed en attente.
    #[allow(dead_code)] // utilise par les tests (assertions borrowed count)
    pub fn borrowed_pending(&self) -> usize {
        self.borrowed.pending()
    }

    // ── Owned API (100% inchangee) ──────────────────────────────────

    pub fn push(&mut self, data: F::DgramBuf) -> Result<()> {
        if self.is_full() {
            return Err(Error::Done);
        }

        self.queue_bytes_size += data.as_ref().len();
        self.queue
            .get_or_insert_with(Default::default)
            .push_back(data);

        Ok(())
    }

    pub fn peek_front_len(&self) -> Option<usize> {
        self.queue
            .as_ref()
            .and_then(|q| q.front().map(|d| d.as_ref().len()))
    }

    pub fn peek_front_bytes(&self, buf: &mut [u8], len: usize) -> Result<usize> {
        match self.queue.as_ref().and_then(|q| q.front()) {
            Some(d) => {
                let len = std::cmp::min(len, d.as_ref().len());
                if buf.len() < len {
                    return Err(Error::BufferTooShort);
                }

                buf[..len].copy_from_slice(&d.as_ref()[..len]);
                Ok(len)
            },

            None => Err(Error::Done),
        }
    }

    pub fn pop(&mut self) -> Option<F::DgramBuf> {
        if let Some(d) = self.queue.as_mut().and_then(|q| q.pop_front()) {
            self.queue_bytes_size =
                self.queue_bytes_size.saturating_sub(d.as_ref().len());
            return Some(d);
        }

        None
    }

    /// has_pending — INCHANGE (owned seulement, meme semantique que upstream).
    #[allow(dead_code)] // API publique upstream, plus utilise internement (remplace par has_dgrams_to_send)
    pub fn has_pending(&self) -> bool {
        !self.queue.as_ref().map(|q| q.is_empty()).unwrap_or(true)
    }

    pub fn purge<FN: Fn(&[u8]) -> bool>(&mut self, f: FN) {
        if let Some(q) = self.queue.as_mut() {
            q.retain(|d| !f(d.as_ref()));
            self.queue_bytes_size =
                q.iter().fold(0, |total, d| total + d.as_ref().len());
        }
    }

    /// is_full — INCHANGE (owned seulement).
    pub fn is_full(&self) -> bool {
        self.len() == self.queue_max_len
    }

    /// is_empty — INCHANGE (owned seulement).
    #[allow(dead_code)] // API publique upstream, plus utilise internement (remplace par has_dgrams_to_send)
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// len — INCHANGE (owned seulement).
    pub fn len(&self) -> usize {
        self.queue.as_ref().map(|q| q.len()).unwrap_or(0)
    }

    // ── Unified queries ─────────────────────────────────────────────

    /// NOUVEAU : inclut borrowed + owned. Utilise dans send_single et
    /// write_pkt_type pour decider si des DATAGRAM frames sont a ecrire.
    pub fn has_dgrams_to_send(&self) -> bool {
        !self.borrowed.is_empty() ||
            !self.queue.as_ref().map(|q| q.is_empty()).unwrap_or(true)
    }

    /// byte_size — inclut borrowed + owned pour cwnd accounting.
    pub fn byte_size(&self) -> usize {
        self.queue_bytes_size + self.borrowed_bytes
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // ── Tests unitaires BorrowedQueue ────────────────────────────────

    #[test]
    fn borrowed_push_pop_roundtrip() {
        let bufs: Vec<Vec<u8>> = (0..8u8)
            .map(|i| vec![i; (i as usize + 1) * 10])
            .collect();
        let mut bq = BorrowedQueue::new();
        for b in &bufs {
            bq.push(b.as_ptr(), b.len());
        }
        assert_eq!(bq.pending(), 8);
        for (i, b) in bufs.iter().enumerate() {
            let (ptr, len) = bq.pop().unwrap();
            let slice = unsafe { std::slice::from_raw_parts(ptr, len) };
            assert_eq!(slice, b.as_slice(), "mismatch at index {i}");
        }
        assert!(bq.pop().is_none());
        assert!(bq.is_empty());
    }

    #[test]
    fn borrowed_push_overflow_to_vec() {
        let bufs: Vec<Vec<u8>> = (0..80u8).map(|i| vec![i; 16]).collect();
        let mut bq = BorrowedQueue::new();
        for b in &bufs {
            bq.push(b.as_ptr(), b.len());
        }
        assert_eq!(bq.pending(), 80);
        assert!(!bq.overflow.is_empty());
        assert!(bq.overflow.capacity() >= 16);
        for (i, b) in bufs.iter().enumerate() {
            let (ptr, len) = bq.pop().unwrap();
            let slice = unsafe { std::slice::from_raw_parts(ptr, len) };
            assert_eq!(slice, b.as_slice(), "mismatch at index {i}");
        }
        assert!(bq.is_empty());
    }

    #[test]
    fn borrowed_pop_empty_returns_none() {
        let mut bq = BorrowedQueue::new();
        assert!(bq.pop().is_none());
        assert!(bq.peek_front().is_none());
    }

    // ── Tests unitaires DatagramQueue ────────────────────────────────

    // Type factice pour les tests unitaires.
    #[derive(Clone, Default, Debug)]
    struct TestBuf;
    impl BufFactory for TestBuf {
        type Buf = std::sync::Arc<[u8]>;
        type DgramBuf = Vec<u8>;
        fn buf_from_slice(s: &[u8]) -> Self::Buf { s.into() }
        fn dgram_buf_from_slice(s: &[u8]) -> Vec<u8> { s.to_vec() }
    }

    #[test]
    fn borrowed_has_pending_unchanged_owned_only() {
        let mut dq = DatagramQueue::<TestBuf>::new(16);
        let buf = vec![42u8; 100];
        unsafe { dq.push_borrowed(buf.as_ptr(), buf.len()); }
        // has_pending ne voit que owned — borrowed non vide ne change rien
        assert!(!dq.has_pending());
    }

    #[test]
    fn borrowed_byte_size_includes_borrowed() {
        let mut dq = DatagramQueue::<TestBuf>::new(16);
        let buf = vec![0u8; 200];
        unsafe { dq.push_borrowed(buf.as_ptr(), buf.len()); }
        assert_eq!(dq.byte_size(), 200);
        dq.push(vec![0u8; 100]).unwrap();
        assert_eq!(dq.byte_size(), 300);
    }

    #[test]
    fn borrowed_clear_resets_all() {
        let mut dq = DatagramQueue::<TestBuf>::new(16);
        let buf = vec![0u8; 200];
        unsafe { dq.push_borrowed(buf.as_ptr(), buf.len()); }
        assert_eq!(dq.byte_size(), 200);
        dq.clear_borrowed();
        assert_eq!(dq.byte_size(), 0);
        assert!(dq.peek_borrowed_front().is_none());
    }

    #[test]
    fn borrowed_priority_over_owned() {
        let mut dq = DatagramQueue::<TestBuf>::new(16);
        dq.push(vec![1u8; 50]).unwrap();
        let bbuf = vec![2u8; 60];
        unsafe { dq.push_borrowed(bbuf.as_ptr(), bbuf.len()); }

        // Pop borrowed retourne le borrowed d'abord
        let (ptr, len) = dq.pop_borrowed().unwrap();
        let slice = unsafe { std::slice::from_raw_parts(ptr, len) };
        assert_eq!(slice[0], 2);
        assert!(dq.pop_borrowed().is_none());

        // Puis owned
        let owned = dq.pop().unwrap();
        assert_eq!(owned[0], 1);
    }

    #[test]
    fn borrowed_fallback_to_owned_after_clear() {
        let mut dq = DatagramQueue::<TestBuf>::new(16);
        dq.push(vec![10u8; 50]).unwrap();
        let bbuf = vec![20u8; 60];
        unsafe { dq.push_borrowed(bbuf.as_ptr(), bbuf.len()); }
        dq.clear_borrowed();
        // Owned toujours accessible
        let owned = dq.pop().unwrap();
        assert_eq!(owned[0], 10);
    }

    #[test]
    fn owned_api_unchanged() {
        let mut dq = DatagramQueue::<TestBuf>::new(4);
        dq.push(vec![1u8; 10]).unwrap();
        dq.push(vec![2u8; 20]).unwrap();
        dq.push(vec![3u8; 30]).unwrap();
        assert_eq!(dq.len(), 3);
        assert_eq!(dq.peek_front_len(), Some(10));
        let mut buf = [0u8; 64];
        let n = dq.peek_front_bytes(&mut buf, 10).unwrap();
        assert_eq!(n, 10);
        assert_eq!(buf[0], 1);
        let d = dq.pop().unwrap();
        assert_eq!(d.len(), 10);
        assert_eq!(d[0], 1);
        assert_eq!(dq.len(), 2);
    }

    #[test]
    fn is_empty_unchanged_owned_only() {
        let mut dq = DatagramQueue::<TestBuf>::new(16);
        let buf = vec![0u8; 50];
        unsafe { dq.push_borrowed(buf.as_ptr(), buf.len()); }
        // is_empty = owned seulement → true meme si borrowed non vide
        assert!(dq.is_empty());
    }

    #[test]
    fn has_dgrams_to_send_includes_borrowed() {
        let mut dq = DatagramQueue::<TestBuf>::new(16);
        assert!(!dq.has_dgrams_to_send());
        let buf = vec![0u8; 50];
        unsafe { dq.push_borrowed(buf.as_ptr(), buf.len()); }
        // has_dgrams_to_send voit les borrowed
        assert!(dq.has_dgrams_to_send());
        assert!(dq.is_empty()); // owned seulement
    }

    #[test]
    fn len_unchanged_owned_only() {
        let mut dq = DatagramQueue::<TestBuf>::new(16);
        let buf = vec![0u8; 50];
        unsafe { dq.push_borrowed(buf.as_ptr(), buf.len()); }
        unsafe { dq.push_borrowed(buf.as_ptr(), buf.len()); }
        unsafe { dq.push_borrowed(buf.as_ptr(), buf.len()); }
        dq.push(vec![0u8; 10]).unwrap();
        dq.push(vec![0u8; 10]).unwrap();
        // len = owned seulement
        assert_eq!(dq.len(), 2);
    }

    #[test]
    fn byte_size_includes_both() {
        let mut dq = DatagramQueue::<TestBuf>::new(16);
        let buf = vec![0u8; 100];
        unsafe { dq.push_borrowed(buf.as_ptr(), buf.len()); }
        dq.push(vec![0u8; 200]).unwrap();
        assert_eq!(dq.byte_size(), 300);
    }

    #[test]
    fn is_full_unaffected_by_borrowed() {
        let mut dq = DatagramQueue::<TestBuf>::new(4);
        dq.push(vec![0u8; 10]).unwrap();
        dq.push(vec![0u8; 10]).unwrap();
        dq.push(vec![0u8; 10]).unwrap();
        // 3 owned, max 4 — not full
        assert!(!dq.is_full());
        // Push 64 borrowed — ne change pas is_full
        let buf = vec![0u8; 50];
        for _ in 0..64 {
            unsafe { dq.push_borrowed(buf.as_ptr(), buf.len()); }
        }
        assert!(!dq.is_full());
        // Peut encore push un owned
        dq.push(vec![0u8; 10]).unwrap();
        assert!(dq.is_full());
    }

    #[test]
    fn purge_preserves_borrowed_bytes() {
        let mut dq = DatagramQueue::<TestBuf>::new(16);
        dq.push(vec![1u8; 100]).unwrap();
        dq.push(vec![2u8; 100]).unwrap();
        dq.push(vec![3u8; 100]).unwrap();
        let buf = vec![0u8; 200];
        unsafe { dq.push_borrowed(buf.as_ptr(), buf.len()); }

        // Purge les owned dont le premier byte == 2
        dq.purge(|d| d[0] == 2);
        // queue_bytes_size recalcule (200 restants), borrowed_bytes intact (200)
        assert_eq!(dq.byte_size(), 400);
        assert_eq!(dq.len(), 2); // 2 owned restants
    }
}
