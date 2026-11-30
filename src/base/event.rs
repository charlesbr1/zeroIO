use serde::{Deserialize, Serialize};

use super::conn::{AppConn, CloseReason, ConnId};
use super::pool::{PayloadLease, RecipientsLease};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
/// Delivery class used when enqueuing reliable transport messages.
pub enum ReliableClass {
    /// Small, latency-sensitive reliable frame that should be sent promptly.
    CriticalPush,
    /// Larger one-shot reliable payload that can use the bulk path.
    BulkOneShot,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
/// Command sent from the app/control plane toward the network layer.
pub enum NetworkCmd {
    /// Broadcast one unreliable datagram payload to many recipients.
    BroadcastDatagram {
        /// Recipients lease identifying the destination set.
        recipients: RecipientsLease,
        /// Application-level message discriminator.
        msg_type: u8,
        /// Shared payload lease to send.
        payload: PayloadLease,
    },
    /// Broadcast one reliable payload to many recipients.
    BroadcastReliable {
        /// Recipients lease identifying the destination set.
        recipients: RecipientsLease,
        /// Reliable-delivery class for the payload.
        class: ReliableClass,
        /// Application-level message discriminator.
        msg_type: u8,
        /// Shared payload lease to send.
        payload: PayloadLease,
    },
    /// Close one connection with the provided application-facing reason.
    Close {
        /// Connection identifier to close.
        conn_id: ConnId,
        /// Application or transport error code.
        code: u64,
        /// Reason surfaced to the app layer.
        reason: CloseReason,
    },
    /// Stop the network layer.
    Shutdown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
/// Event sent from the network layer toward the application/control plane.
pub enum AppEvent {
    /// One transport connection became available.
    Connected {
        /// Connection identifier assigned by the transport layer.
        conn_id: ConnId,
        /// Optional authenticated or app-assigned client identifier.
        client_id: Option<u32>,
        /// UserId extrait du handshake applicatif (10 octets). 0 = pas encore assigné.
        user_id: u32,
        /// Transport/application state for the connection.
        app: AppConn,
    },
    /// One transport connection closed.
    Disconnected {
        /// Connection identifier assigned by the transport layer.
        conn_id: ConnId,
        /// Application-facing close reason.
        reason: CloseReason,
    },
    /// One reliable request frame arrived from the transport layer.
    RequestFrame {
        /// Connection identifier assigned by the transport layer.
        conn_id: ConnId,
        /// QUIC stream ID pour le routage des réponses via `write_stream_frame()`.
        stream_id: u64,
        /// Application-level message discriminator.
        msg_type: u8,
        /// Shared payload lease referencing the received frame body.
        payload: PayloadLease,
    },
    /// One datagram frame arrived from the transport layer.
    DatagramFrame {
        /// Connection identifier assigned by the transport layer.
        conn_id: ConnId,
        /// Application-level message discriminator.
        msg_type: u8,
        /// Shared payload lease referencing the received datagram body.
        payload: PayloadLease,
    },
    /// Session WT transport prête (H3 CONNECT 200 accepté), handshake applicatif pas encore fait.
    /// Émis avant `Connected`. Séquence WT : SessionReady → (app handshake) → Connected.
    /// `write_datagram` n'est autorisé qu'après `Connected` (phase WtSessionReady).
    SessionReady {
        /// Connection identifier assigned by the transport layer.
        conn_id: ConnId,
    },
}
