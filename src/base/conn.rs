use serde::{Deserialize, Serialize};

/// Logical listener identifier assigned by the transport topology.
pub type ListenerId = u16;
/// Logical network-shard identifier assigned by the transport topology.
pub type ShardId = u16;
/// Opaque caller-provided identifier echoed back in TX completions.
pub type SendId = u64;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[repr(transparent)]
/// Stable transport connection identifier shared across network/app surfaces.
pub struct ConnId(pub u32);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
/// Reason surfaced when one transport connection closes.
pub enum CloseReason {
    /// The peer closed the connection.
    RemoteShutdown,
    /// The transport stack encountered an internal or protocol error.
    TransportError,
    /// The local application requested closure.
    ApplicationRequest,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
/// Raw QUIC connection state tracked by the application layer.
pub struct RawQuicState {
    /// Whether the critical reliable stream is currently open.
    pub critical_stream_open: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
/// WebTransport session state tracked by the application layer.
pub struct WebTransportSessionState {
    /// Whether the WebTransport session handshake completed.
    pub session_established: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
/// Application-facing transport flavor for one connection entry.
pub enum AppConn {
    /// Native raw QUIC transport state.
    RawQuic(RawQuicState),
    /// WebTransport-over-QUIC session state.
    WebTransport(WebTransportSessionState),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
/// Snapshot of one live application connection.
pub struct ConnEntry {
    /// Optional authenticated or app-assigned client identifier.
    pub client_id: Option<u32>,
    /// Transport/application state for the connection.
    pub app: AppConn,
}

/// Maximum length in bytes for a QUIC connection ID stored in `QuicConnKey`.
pub const MAX_CONN_ID_LEN: usize = 20;

/// Stable key used to index connections by listener and connection ID bytes.
///
/// Field order : decreasing size (project guidelines §0.3) — `cid` (20 B) > `listener_id` (2 B) >
/// `cid_len` (1 B). `#[repr(Rust)]` (default) lets the compiler add 1 B trailing pad
/// to align to 2 ; total stable 24 B.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct QuicConnKey {
    /// Fixed-size storage for the connection ID bytes.
    pub cid: [u8; MAX_CONN_ID_LEN],
    /// Listener that owns the connection ID.
    pub listener_id: ListenerId,
    /// Number of meaningful bytes in `cid`.
    pub cid_len: u8,
}

impl QuicConnKey {
    /// Builds a bounded connection key, rejecting CIDs larger than the fixed storage.
    pub fn new(listener_id: ListenerId, cid: &[u8]) -> Option<Self> {
        if cid.len() > MAX_CONN_ID_LEN {
            return None;
        }

        let mut bytes = [0u8; MAX_CONN_ID_LEN];
        bytes[..cid.len()].copy_from_slice(cid);
        Some(Self {
            listener_id,
            cid_len: cid.len() as u8,
            cid: bytes,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn conn_key_rejects_overlong_cid() {
        assert!(QuicConnKey::new(0, &[0u8; MAX_CONN_ID_LEN]).is_some());
        assert!(QuicConnKey::new(0, &[0u8; MAX_CONN_ID_LEN + 1]).is_none());
    }
}
