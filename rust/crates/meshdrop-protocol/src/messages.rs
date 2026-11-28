//! MeshDrop control protocol message definitions and validation rules.

use std::collections::HashSet;

use meshdrop_core::{
    canonical_offer_digest, portable_collision_key, DeviceId, DeviceInfo, FileMetadata,
    NegotiatedCapabilities, PeerCapabilities, ProtocolVersion, TransferId,
};
use serde::{Deserialize, Serialize};

use crate::ProtocolError;

/// Maximum number of files permitted in a single [`TransferOffer`].
pub const MAX_FILES_PER_OFFER: usize = 1_024;

/// Maximum UTF-8 byte length for optional reason/note strings.
pub const MAX_NOTE_LEN: usize = 512;

/// Top-level envelope for all MeshDrop control-stream messages.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ControlMessage {
    /// Initial greeting sent by the initiating peer (sender).
    ClientHello(ClientHello),
    /// Greeting response sent by the listening peer (receiver).
    ServerHello(ServerHello),
    /// Proposal to transfer one or more files.
    TransferOffer(TransferOffer),
    /// Acceptance of a previously received [`TransferOffer`].
    TransferAccept(TransferAccept),
    /// Rejection of a previously received [`TransferOffer`].
    TransferReject(TransferReject),
    /// Keepalive / round-trip latency probe.
    Ping(Ping),
    /// Response to [`Ping`], echoing its nonce.
    Pong(Pong),
    /// Structured protocol-level error notification sent to the peer.
    Error(ProtocolErrorMessage),
}

impl ControlMessage {
    /// Returns a static variant name for logging and error diagnostics.
    #[must_use]
    pub const fn kind(&self) -> &'static str {
        match self {
            Self::ClientHello(_) => "ClientHello",
            Self::ServerHello(_) => "ServerHello",
            Self::TransferOffer(_) => "TransferOffer",
            Self::TransferAccept(_) => "TransferAccept",
            Self::TransferReject(_) => "TransferReject",
            Self::Ping(_) => "Ping",
            Self::Pong(_) => "Pong",
            Self::Error(_) => "ProtocolError",
        }
    }

    /// Validates all semantic invariants of the decoded message.
    ///
    /// # Errors
    /// Returns [`ProtocolError`] if any field violates size, format, or consistency bounds.
    pub fn validate(&self) -> Result<(), ProtocolError> {
        match self {
            Self::ClientHello(msg) => msg.validate(),
            Self::ServerHello(msg) => msg.validate(),
            Self::TransferOffer(msg) => msg.validate(),
            Self::TransferAccept(_) | Self::Ping(_) | Self::Pong(_) => Ok(()),
            Self::TransferReject(msg) => msg.validate(),
            Self::Error(msg) => msg.validate(),
        }
    }
}

/// Initiating handshake message sent by the connecting peer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClientHello {
    /// Primary protocol version advertised by the initiator.
    pub version: ProtocolVersion,
    /// Initiator's identity and platform metadata.
    pub device: DeviceInfo,
    /// Explicit capability advertisement for version, features, hash, and transfer bounds.
    pub capabilities: PeerCapabilities,
}

impl ClientHello {
    /// Validates device metadata and capability bounds.
    ///
    /// # Errors
    /// Returns [`ProtocolError`] on invalid device metadata or invalid capabilities.
    pub fn validate(&self) -> Result<(), ProtocolError> {
        self.device.validate()?;
        self.capabilities.validate()?;
        if !self.capabilities.supported_versions.contains(&self.version) {
            return Err(ProtocolError::InvalidMessage(
                "ClientHello.version must be listed in capabilities.supported_versions".to_string(),
            ));
        }
        Ok(())
    }
}

/// Handshake response sent by the listening peer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServerHello {
    /// Whether the receiver accepted the protocol handshake and capability negotiation.
    pub accepted: bool,
    /// Protocol version selected/supported by the receiver.
    pub version: ProtocolVersion,
    /// Receiver's identity and platform metadata.
    pub device: DeviceInfo,
    /// Receiver's advertised capability set.
    pub capabilities: PeerCapabilities,
    /// Deterministic capability intersection result (required when `accepted == true`).
    pub negotiated: Option<NegotiatedCapabilities>,
    /// Optional diagnostic reason if `accepted == false`.
    pub rejection_reason: Option<String>,
}

impl ServerHello {
    /// Validates device metadata, capabilities, and acceptance invariants.
    ///
    /// # Errors
    /// Returns [`ProtocolError`] if validation fails.
    pub fn validate(&self) -> Result<(), ProtocolError> {
        self.device.validate()?;
        self.capabilities.validate()?;
        validate_optional_text("rejection_reason", self.rejection_reason.as_deref())?;
        if self.accepted {
            if self.rejection_reason.is_some() {
                return Err(ProtocolError::InvalidMessage(
                    "accepted ServerHello must not carry rejection_reason".to_string(),
                ));
            }
            if self.negotiated.is_none() {
                return Err(ProtocolError::InvalidMessage(
                    "accepted ServerHello must carry negotiated capabilities".to_string(),
                ));
            }
        } else if self.negotiated.is_some() {
            return Err(ProtocolError::InvalidMessage(
                "rejected ServerHello must not carry negotiated capabilities".to_string(),
            ));
        }
        Ok(())
    }
}

/// Offer proposing one or more files for transfer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransferOffer {
    /// Unique identifier for this transfer session (CSPRNG 128-bit token).
    pub transfer_id: TransferId,
    /// Sender device identifier (must match authenticated TLS peer).
    pub sender_device_id: DeviceId,
    /// Metadata for each offered file.
    pub files: Vec<FileMetadata>,
    /// Declared aggregate byte count across all `files`.
    pub total_size_bytes: u64,
    /// Optional user-provided note or label (excluded from canonical offer digest).
    pub note: Option<String>,
}

impl TransferOffer {
    /// Validates file list non-emptiness, path safety, collision uniqueness, and total-byte consistency.
    ///
    /// # Errors
    /// Returns [`ProtocolError`] if `files` is empty, oversized, contains unsafe or colliding
    /// paths, overflows `u64`, or disagrees with `total_size_bytes`.
    pub fn validate(&self) -> Result<(), ProtocolError> {
        if self.files.is_empty() {
            return Err(ProtocolError::InvalidMessage(
                "TransferOffer must contain at least one file".to_string(),
            ));
        }
        if self.files.len() > MAX_FILES_PER_OFFER {
            return Err(ProtocolError::InvalidMessage(format!(
                "TransferOffer file count {} exceeds maximum {MAX_FILES_PER_OFFER}",
                self.files.len()
            )));
        }

        let mut computed_total: u64 = 0;
        let mut seen_paths = HashSet::with_capacity(self.files.len());
        for file in &self.files {
            file.validate()?;
            let key = portable_collision_key(&file.relative_path);
            if !seen_paths.insert(key) {
                return Err(ProtocolError::InvalidMessage(format!(
                    "TransferOffer contains duplicate or case/Unicode-colliding path '{}'",
                    file.relative_path
                )));
            }
            computed_total = computed_total.checked_add(file.size_bytes).ok_or_else(|| {
                ProtocolError::InvalidMessage("total file size overflows u64".to_string())
            })?;
        }

        if computed_total != self.total_size_bytes {
            return Err(ProtocolError::InvalidMessage(format!(
                "declared total_size_bytes ({}) does not match sum of file sizes ({computed_total})",
                self.total_size_bytes
            )));
        }

        validate_optional_text("note", self.note.as_deref())?;
        Ok(())
    }

    /// Computes the deterministic `MDCO-v1` BLAKE3 offer digest for `protocol_version`.
    ///
    /// # Errors
    /// Returns [`ProtocolError`] if offer validation fails.
    pub fn canonical_digest(
        &self,
        protocol_version: ProtocolVersion,
    ) -> Result<[u8; 32], ProtocolError> {
        Ok(canonical_offer_digest(
            protocol_version,
            self.sender_device_id,
            &self.files,
            self.total_size_bytes,
        )?)
    }
}

/// Acceptance response for a [`TransferOffer`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransferAccept {
    /// Identifier of the accepted transfer session.
    pub transfer_id: TransferId,
}

/// Rejection response for a [`TransferOffer`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransferReject {
    /// Identifier of the rejected transfer session.
    pub transfer_id: TransferId,
    /// Optional human-readable reason for rejection.
    pub reason: Option<String>,
}

impl TransferReject {
    /// Validates optional rejection reason text.
    ///
    /// # Errors
    /// Returns [`ProtocolError`] if `reason` exceeds limits or contains control characters.
    pub fn validate(&self) -> Result<(), ProtocolError> {
        validate_optional_text("reason", self.reason.as_deref())
    }
}

/// Control-channel keepalive / latency probe.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Ping {
    /// Caller-chosen nonce echoed in [`Pong`].
    pub nonce: u64,
    /// Sender monotonic or Unix timestamp in milliseconds for diagnostics.
    pub timestamp_ms: u64,
}

/// Response to [`Ping`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Pong {
    /// Echoed nonce from the corresponding [`Ping`].
    pub nonce: u64,
    /// Echoed or responder timestamp in milliseconds.
    pub timestamp_ms: u64,
}

/// Machine-readable protocol error codes exchanged over the wire.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ProtocolErrorCode {
    /// Protocol major version is incompatible.
    VersionMismatch,
    /// Peer required an unsupported mandatory capability.
    UnsupportedCapability,
    /// Peers have incompatible chunk or transfer limits.
    IncompatibleConfig,
    /// Message arrived out of order for the current session state.
    UnexpectedMessage,
    /// File or device metadata failed validation.
    InvalidMetadata,
    /// Wire frame exceeded maximum permitted size.
    FrameTooLarge,
    /// Wire payload could not be decoded cleanly.
    MalformedMessage,
    /// Peer identity on protocol layer did not match TLS certificate identity.
    IdentityMismatch,
    /// Receiver concurrency or rate limits were exceeded.
    ResourceExhausted,
    /// Peer exceeded a protocol handshake or control-message deadline.
    SessionTimeout,
    /// Unspecified internal error.
    InternalError,
}

/// Structured wire error message sent to a peer before closing a stream/session.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProtocolErrorMessage {
    /// Standardized error classification.
    pub code: ProtocolErrorCode,
    /// Diagnostic explanation safe for logging/display.
    pub message: String,
}

impl ProtocolErrorMessage {
    /// Validates error message length and absence of control characters.
    ///
    /// # Errors
    /// Returns [`ProtocolError`] if `message` is empty, oversized, or contains control characters.
    pub fn validate(&self) -> Result<(), ProtocolError> {
        if self.message.is_empty() || self.message.len() > MAX_NOTE_LEN {
            return Err(ProtocolError::InvalidMessage(
                "ProtocolErrorMessage.message must be 1..=512 bytes".to_string(),
            ));
        }
        if self.message.chars().any(char::is_control) {
            return Err(ProtocolError::InvalidMessage(
                "ProtocolErrorMessage.message contains control characters".to_string(),
            ));
        }
        Ok(())
    }
}

fn validate_optional_text(field: &str, value: Option<&str>) -> Result<(), ProtocolError> {
    if let Some(text) = value {
        if text.len() > MAX_NOTE_LEN {
            return Err(ProtocolError::InvalidMessage(format!(
                "{field} exceeds maximum length of {MAX_NOTE_LEN} bytes"
            )));
        }
        if text.chars().any(char::is_control) {
            return Err(ProtocolError::InvalidMessage(format!(
                "{field} contains disallowed control characters"
            )));
        }
    }
    Ok(())
}
