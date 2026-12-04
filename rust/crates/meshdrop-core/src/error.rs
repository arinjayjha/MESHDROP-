//! Error types for `meshdrop-core`.

use thiserror::Error;

use crate::DeviceId;

/// Errors produced by core domain validation, capability negotiation, and state transitions.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum CoreError {
    /// Hex string contained invalid characters or unexpected length.
    #[error("invalid hex identifier: {0}")]
    InvalidHex(String),

    /// Operating-system CSPRNG failed to generate random bytes.
    #[error("operating system CSPRNG failed: {0}")]
    RngFailed(String),

    /// Pairing invite URI or payload failed validation.
    #[error("invalid pairing invite: {0}")]
    InvalidPairingInvite(String),

    /// Device display name or metadata string failed validation.
    #[error("invalid device metadata: {0}")]
    InvalidDeviceInfo(String),

    /// Offered file name or relative path failed safety validation.
    #[error("unsafe or invalid file path: {0}")]
    InvalidFileMetadata(String),

    /// Transfer offer failed canonical validation (e.g. empty files, size mismatch, overflow).
    #[error("invalid transfer offer: {0}")]
    InvalidOffer(String),

    /// Capability advertisement contained invalid bounds or duplicate/empty entries.
    #[error("invalid capability advertisement: {0}")]
    InvalidCapabilities(String),

    /// Peers have no mutually compatible protocol version.
    #[error("no compatible protocol version found")]
    NoCompatibleVersion,

    /// One peer required a mandatory capability that the other peer does not support.
    #[error("unsupported mandatory capability: {0}")]
    UnsupportedMandatoryCapability(String),

    /// Peers have disjoint chunk size ranges or hash algorithms.
    #[error("incompatible transfer configuration: {0}")]
    IncompatibleTransferConfig(String),

    /// Transfer state transition is not permitted from the current state.
    #[error("invalid transfer state transition from {from} to {to}")]
    InvalidStateTransition {
        /// Current state label.
        from: &'static str,
        /// Attempted target state label.
        to: &'static str,
    },

    /// Operation attempted from the wrong transfer role (Sender vs Receiver).
    #[error("invalid role {role} for operation '{operation}'")]
    InvalidRole {
        /// Current transfer role.
        role: &'static str,
        /// Attempted operation.
        operation: &'static str,
    },

    /// Peer or offer identity did not match the transfer aggregate's bound identity.
    #[error("identity binding mismatch for peer {actual} (expected {expected})")]
    IdentityBindingMismatch {
        /// Expected bound peer DeviceId.
        expected: DeviceId,
        /// Presented peer DeviceId.
        actual: DeviceId,
    },

    /// Transfer session or canonical offer digest did not match the bound aggregate.
    #[error("transfer identity or offer digest mismatch: {0}")]
    TransferBindingMismatch(String),

    /// Chunk index, offset, size, or alignment violated file geometry invariants.
    #[error("invalid chunk geometry: {0}")]
    ChunkGeometry(String),

    /// Verified-chunk bitmap exceeded limits, mismatched chunk count, or had invalid padding.
    #[error("invalid verified-chunk bitmap: {0}")]
    InvalidBitmap(String),
}
