// Re-exports vers base/ pour la compatibilité ascendante des sites d'appel existants.
// Les définitions canoniques sont dans `base/backend.rs` depuis P-a.1.2.
pub use crate::base::backend::{BackendCapabilities, PacketBackend};

/// Backend orienté stream (sockets TCP).
///
/// Déclaration anticipée pour le backend TCP introduit à l'étape 176 —
/// le trait expose dès maintenant `capabilities()` afin que le code shard
/// puisse compiler avec `Option<&mut dyn StreamBackend>` sans feature-gate
/// dans le tick loop.
pub trait StreamBackend: Send {
    /// Retourne le snapshot de capacités du backend.
    fn capabilities(&self) -> &BackendCapabilities;
}
