//! Structured networking and TLS errors for `meshdrop-transport`.

use std::net::SocketAddr;
use std::time::Duration;

use meshdrop_core::{CoreError, DeviceId, ProtocolVersion, TransferId};
use meshdrop_protocol::ProtocolError;
use meshdrop_storage::StorageError;
use thiserror::Error;

/// Errors produced by QUIC endpoint setup, TLS authentication, or control-stream exchange.
#[derive(Debug, Error)]
pub enum TransportError {
    /// Underlying I/O error (e.g., certificate file read/write or UDP socket failure).
    #[error("transport I/O error: {0}")]
    Io(#[from] std::io::Error),

    /// Core domain validation, capability negotiation, or state-machine error.
    #[error("core domain error: {0}")]
    Core(#[from] CoreError),

    /// Protocol framing or message validation failure.
    #[error("protocol error: {0}")]
    Protocol(#[from] ProtocolError),

    /// Storage validation, containment, quota, or commit failure.
    #[error("storage error: {0}")]
    Storage(#[from] StorageError),

    /// Certificate generation failure.
    #[error("certificate generation failed: {0}")]
    CertGeneration(String),

    /// PEM parsing or certificate/key loading failure.
    #[error("invalid certificate or key material: {0}")]
    InvalidCredentials(String),

    /// TLS configuration error.
    #[error("TLS configuration error: {0}")]
    TlsConfig(String),

    /// Quinn connection configuration error.
    #[error("QUIC configuration error: {0}")]
    QuicConfig(String),

    /// Failed to initiate a QUIC connection.
    #[error("failed to start QUIC connection to {addr}: {reason}")]
    ConnectStart {
        /// Target socket address.
        addr: SocketAddr,
        /// Underlying Quinn connect error message.
        reason: String,
    },

    /// QUIC connection attempt timed out.
    #[error("connection to {addr} timed out after {timeout:?}")]
    ConnectTimeout {
        /// Target socket address.
        addr: SocketAddr,
        /// Configured timeout duration.
        timeout: Duration,
    },

    /// Application-level deadline expired while waiting for peer handshake or message.
    #[error("session timed out during {stage} after {timeout:?}")]
    SessionTimeout {
        /// Protocol stage where the deadline expired.
        stage: &'static str,
        /// Configured deadline duration.
        timeout: Duration,
    },

    /// Transfer offer approval exceeded the configured approval timeout.
    #[error("transfer offer approval timed out after {timeout:?}")]
    ApprovalTimeout {
        /// Configured approval deadline.
        timeout: Duration,
    },

    /// Session was cancelled due to receiver shutdown or cancellation signal.
    #[error("session cancelled")]
    Cancelled,

    /// Admission control rejected a connection because global or per-peer limits were reached.
    #[error("connection rejected by admission control: {0}")]
    AdmissionRejected(String),

    /// QUIC connection failed or closed unexpectedly (including TLS alert rejections).
    #[error("QUIC connection error: {0}")]
    Connection(#[from] quinn::ConnectionError),

    /// QUIC stream write failure.
    #[error("QUIC stream write error: {0}")]
    StreamWrite(#[from] quinn::WriteError),

    /// QUIC stream stopped/closed failure.
    #[error("QUIC stream closed unexpectedly: {0}")]
    StreamClosed(#[from] quinn::ClosedStream),

    /// Peer is not admitted by the server's live [`crate::PeerPolicy`] (unknown or revoked).
    #[error("peer not admitted: {0}")]
    PeerNotTrusted(String),

    /// mDNS / DNS-SD discovery could not start or failed.
    #[error("discovery error: {0}")]
    Discovery(String),

    /// Pairing exchange failed (expired/used invite, bad proof, rejection, or I/O).
    #[error("pairing failed: {0}")]
    Pairing(String),

    /// Authenticated peer certificate chain was missing after TLS handshake.
    #[error("peer did not present a verifiable TLS certificate")]
    PeerIdentityMissing,

    /// Peer's protocol-level `DeviceId` did not match its authenticated TLS certificate fingerprint.
    #[error("peer identity mismatch: TLS cert {tls_id}, protocol payload {claimed_id}")]
    IdentityMismatch {
        /// Fingerprint derived from the TLS certificate.
        tls_id: DeviceId,
        /// Device ID claimed inside `ClientHello` or `TransferOffer`.
        claimed_id: DeviceId,
    },

    /// Remote peer rejected the protocol handshake or capability negotiation.
    #[error("handshake rejected by peer (version {remote_version}): {reason}")]
    HandshakeRejected {
        /// Version reported by the peer.
        remote_version: ProtocolVersion,
        /// Rejection detail.
        reason: String,
    },

    /// Peer returned an inconsistent or tampered capability negotiation result.
    #[error("capability negotiation mismatch: {0}")]
    CapabilityNegotiationMismatch(String),

    /// Protocol version incompatibility detected locally.
    #[error("incompatible protocol version: local {local}, remote {remote}")]
    VersionMismatch {
        /// Local version.
        local: ProtocolVersion,
        /// Remote version.
        remote: ProtocolVersion,
    },

    /// Peer sent an unexpected protocol message during control exchange.
    #[error("unexpected control message: expected {expected}, got {actual}")]
    UnexpectedControlMessage {
        /// Expected message kind.
        expected: &'static str,
        /// Received message kind.
        actual: &'static str,
    },

    /// Peer sent an explicit `ProtocolError` frame.
    #[error("peer reported protocol error ({code}): {message}")]
    RemoteProtocolError {
        /// Error code label.
        code: String,
        /// Diagnostic text.
        message: String,
    },

    /// Offered `TransferAccept`/`TransferReject` did not match the active `TransferId`.
    #[error("transfer ID mismatch in peer response")]
    TransferIdMismatch,

    /// Transfer paused cleanly (or interrupted after durable checkpoint) and eligible for resume.
    #[error("transfer {transfer_id} paused cleanly: {reason}")]
    TransferPaused {
        /// Transfer identifier eligible for resume.
        transfer_id: TransferId,
        /// Human-readable pause reason.
        reason: String,
    },

    /// Remote peer failed to report `TransferComplete` or reported structured transfer failure.
    #[error("transfer failed ({code}, retryable={retryable}): {message}")]
    TransferFailed {
        /// Protocol error classification.
        code: String,
        /// Whether resume is possible after resolving transient issues.
        retryable: bool,
        /// Diagnostic detail.
        message: String,
    },

    /// Local sender source file was modified, truncated, or removed before/during transfer.
    #[error("sender source file changed or unreadable: {0}")]
    SourceFileChanged(String),

    /// QUIC stream read failure during data-plane transfer.
    #[error("QUIC stream read error: {0}")]
    StreamRead(#[from] quinn::ReadError),
}
