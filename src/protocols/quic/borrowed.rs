//! Wrappers safe pour les API quiche borrowed (zero-copy datagrams).
//!
//! Localise les `unsafe` dans des types RAII avec invariants documentés.
//! Le code applicatif (`datagrams.rs`) n'a plus d'`unsafe` direct pour le recv.
//!
//! Le send borrowed reste `unsafe` au call site — voir la doc de [`send_borrowed`].

use super::driver::QuicheBufFactory;

/// Alias pour le type Connection concret utilisé dans le shard.
type Conn = quiche::Connection<QuicheBufFactory>;

/// Scope RAII pour le drain des datagrammes borrowed recv.
///
/// Crée avec `&mut Connection`. Chaque appel à [`recv_next`](Self::recv_next)
/// pop un datagramme depuis la borrowed queue (zero-copy, pointeur dans le packet
/// buffer). Le [`Drop`] appelle `dgram_clear_recv_borrowed()` automatiquement,
/// ce qui invalide tous les pointeurs précédemment retournés.
///
/// Le borrow checker garantit qu'un seul datagramme est accessible à la fois :
/// `recv_next(&mut self)` retourne un `&[u8]` lié à `&self`, donc l'appelant
/// ne peut pas appeler `recv_next` de nouveau tant que le slice précédent existe.
pub(crate) struct BorrowedRecvScope<'a> {
    conn: &'a mut Conn,
}

impl<'a> BorrowedRecvScope<'a> {
    /// Crée un scope de drain borrowed recv. Le Drop appellera
    /// `dgram_clear_recv_borrowed()`.
    #[inline]
    pub fn new(conn: &'a mut Conn) -> Self {
        Self { conn }
    }

    /// Pop le prochain datagramme borrowed. Retourne un slice valide tant que
    /// le scope est vivant et que `recv_next` n'est pas rappelé.
    ///
    /// Retourne `Err(quiche::Error::Done)` quand la borrowed queue est vide.
    #[inline]
    pub fn recv_next(&mut self) -> Result<&[u8], quiche::Error> {
        // SAFETY : F9-D — FFI quiche patchée (vendor §8.2) : retourne (ptr, len)
        // non-owning pointant dans les packet buffers caller (rx_guards) ; Drop
        // clear_recv_borrowed invalide la queue avant libération des rx_guards.
        let (ptr, len) = unsafe { self.conn.dgram_recv_borrowed()? };
        // SAFETY : F9-D — NonNull non-owning. (ptr, len) pointe dans l'arena
        // quiche (rx_guards) ; slice lié à &self via lifetime élision → droppé
        // avant le prochain recv_next ; Drop du scope invalide ensuite la queue.
        Ok(unsafe { std::slice::from_raw_parts(ptr, len) })
    }
}

impl Drop for BorrowedRecvScope<'_> {
    #[inline]
    fn drop(&mut self) {
        // Idempotent — safe même si la queue est déjà vide ou partiellement drainée.
        self.conn.dgram_clear_recv_borrowed();
    }
}

/// Envoie un datagramme borrowed (broadcast). Wrapper autour de
/// `dgram_send_borrowed` qui prend un `&[u8]` au lieu de `(*const u8, usize)`.
///
/// # Safety
///
/// Le caller garantit que `data` pointe vers de la mémoire qui reste valide
/// jusqu'après **tous** les `conn.send()` suivants et l'appel final à
/// `dgram_clear_send_borrowed()`.
///
/// Ce contrat ne peut pas être encodé dans le type system de Rust car la
/// durée de vie couvre plusieurs phases du tick loop (A2→C3→C4) avec des
/// emprunts mutables intermédiaires non-liés. Voir la doc de
/// `consume_broadcast_datagram` pour le protocole complet :
/// - A2 : `send_borrowed()` — arena pointers enregistrés dans quiche
/// - C3 : `flush_quic_tx` — `conn.send()` copie les borrowed dans les packets
/// - C4 : `dgram_clear_send_borrowed()` — invalide la borrowed queue
/// - C5 : `arena.clear()` — libère les buffers source (safe après C4)
#[inline]
pub unsafe fn send_borrowed(conn: &mut Conn, data: &[u8]) -> Result<(), quiche::Error> {
    // SAFETY : F9-D — FFI quiche patchée (vendor §8.2) : (ptr, len) pointe dans
    // le buffer caller (non-owning) ; contrat A2→C3→C4 lifecycle propagé sur le
    // caller via rustdoc L63-77 + `unsafe` de la fonction englobante.
    unsafe { conn.dgram_send_borrowed(data.as_ptr(), data.len()) }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// BorrowedRecvScope = 1 pointeur (8 bytes). Zéro overhead par rapport à &mut.
    /// Les tests comportementaux (recv_next → process → drop → clear) sont couverts
    /// par les E2E shard loopback (615 transport tests). Miri N/A (BoringSSL FFI).
    #[test]
    fn borrowed_recv_scope_is_single_pointer() {
        assert_eq!(
            std::mem::size_of::<BorrowedRecvScope<'_>>(),
            std::mem::size_of::<&mut Conn>(),
        );
    }
}
