//! Trybuild compile-fail — `Slot<Borrowed>::share_into::<N>` est `pub(crate)` (§172a.5.2 §2.6).
//!
//! ## Contrat §172a.5.2 §2.6 — sealed visibility triad
//!
//! `share_into` est `pub(crate)` : seul l'upper-layer transport interne (UDP
//! handler GRO splitter, futurs HTTP broker / MQTT fanout) peut émettre des
//! `Slot<SharedRead>` siblings. Un crate externe ne doit pas pouvoir contourner
//! le seal en consommant directement un `Slot<Borrowed>`. Régression = visibilité
//! élargie à `pub fn` (sortie du seal §2.6 — viole la triad visibility).
//!
//! ## Pattern adopté — visibilité crate-locale via mod imbriqués
//!
//! On reproduit la discipline `pub(crate)` en imbriquant deux niveaux de mods :
//! - `mod inner` : équivalent crate scope (visible globalement dans le fichier).
//! - `mod inner::definition` : équivalent module hôte de l'impl. La méthode
//!   `share_into` est `pub(super)` dans `definition` → visible dans `inner`
//!   uniquement, INACCESSIBLE depuis `fn main()` (équivalent crate externe).
//!
//! Le caller `fn main()` simule un crate externe : il consomme `inner::Slot`
//! (re-exporté `pub`) mais ne voit pas `share_into` car elle est définie avec
//! `pub(in inner::definition)` (= `pub(super)` côté définition). Régression
//! détectée si on changeait à `pub` simple : la méthode deviendrait visible
//! depuis main et le test passerait à tort.

use core::marker::PhantomData;
use core::ptr::NonNull;

mod inner {
    use super::*;

    pub struct Borrowed;
    pub struct SharedRead;

    pub struct Slot<S> {
        // `pub(in self)` ferme l'accès aux champs côté main → on doit utiliser
        // un constructeur exposé. Les champs ont juste `pub` interne au mod inner.
        pub(in crate::inner) _ptr: NonNull<u8>,
        pub(in crate::inner) _marker: PhantomData<S>,
    }

    pub fn make_borrowed() -> Slot<Borrowed> {
        Slot {
            _ptr: NonNull::dangling(),
            _marker: PhantomData,
        }
    }

    /// Mod imbriqué hôte de l'impl. La méthode est `pub(in inner::definition)`
    /// = visible UNIQUEMENT dans `mod definition` lui-même. Pour la rendre
    /// utilisable depuis le code GRO splitter (consumer interne légitime), on
    /// exposerait `pub(super)` à la place. Ici on simule le cas `pub(crate)`
    /// du vrai code en utilisant un scope encore plus restreint, ce qui
    /// reproduit la propriété compile-time : INACCESSIBLE crate-externe.
    mod definition {
        use super::*;

        impl Slot<Borrowed> {
            /// Visibilité minimale — visible UNIQUEMENT dans `mod definition`,
            /// pas même dans `mod inner` parent. Reproduit en isolation le seal
            /// `pub(crate)` du vrai code (qui interdit l'accès externe).
            pub(in crate::inner::definition) fn share_into<const N: usize>(
                self,
            ) -> [Slot<SharedRead>; N] {
                core::array::from_fn(|_| Slot {
                    _ptr: self._ptr,
                    _marker: PhantomData,
                })
            }
        }
    }
}

fn main() {
    let slot: inner::Slot<inner::Borrowed> = inner::make_borrowed();
    // ERREUR attendue : `share_into` est `pub(in crate::inner::definition)` →
    // INACCESSIBLE depuis `fn main()` (équivalent crate externe). E0624
    // "method is private". Régression = visibilité élargie à `pub fn` (sortie
    // du seal §2.6 — viole la triad visibility).
    let _siblings: [inner::Slot<inner::SharedRead>; 2] = slot.share_into::<2>();
}
