//! MeshDrop control protocol message definitions and validation rules.

use std::collections::HashSet;

use meshdrop_core::{
    canonical_file_entries, canonical_offer_digest, validate_chunk_size, ChunkBitmap, DeviceId,
    DeviceInfo, FileId, FileMetadata, FileResumeState, FileResumeStatus, NegotiatedCapabilities,
    PeerCapabilities, ProtocolVersion, TransferId, DEFAULT_CHUNK_SIZE_BYTES,
    DEFAULT_MAX_FILE_SIZE_BYTES, DEFAULT_MAX_TOTAL_TRANSFER_BYTES, MAX_MANIFEST_SIZE_BYTES,
    MAX_SUPPORTED_CHUNK_SIZE_BYTES, MIN_SUPPORTED_CHUNK_SIZE_BYTES,
};
use serde::{Deserialize, Serialize};

use crate::ProtocolError;

/// Maximum number of files permitted in a single [`TransferOffer`].
pub const MAX_FILES_PER_OFFER: usize = 1_024;

/// Maximum UTF-8 byte length for optional reason/note strings.
pub const MAX_NOTE_LEN: usize = 512;

const fn default_chunk_size() -> u32 {
    DEFAULT_CHUNK_SIZE_BYTES
}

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
    /// Request to resume a previously interrupted transfer bound to `(transfer_id, canonical_offer_digest)`.
    TransferResumeRequest(TransferResumeRequest),
    /// Receiver response detailing whether resume is possible and verified-chunk bitmaps per file.
    TransferResumeResponse(TransferResumeResponse),
    /// Receiver checkpoint progress notification reporting durably verified bytes/chunks.
    TransferProgress(TransferProgress),
    /// Clean pause notification stopping data streams while preserving staging state.
    TransferPause(TransferPause),
    /// Permanent transfer cancellation notification triggering staging cleanup.
    TransferCancel(TransferCancel),
    /// Terminal completion notification emitted only after whole-file verification and atomic finalization.
    TransferComplete(TransferComplete),
    /// Structured transfer-level failure notification distinguishing retryable vs fatal failures.
    TransferFailure(TransferFailure),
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
            Self::TransferResumeRequest(_) => "TransferResumeRequest",
            Self::TransferResumeResponse(_) => "TransferResumeResponse",
            Self::TransferProgress(_) => "TransferProgress",
            Self::TransferPause(_) => "TransferPause",
            Self::TransferCancel(_) => "TransferCancel",
            Self::TransferComplete(_) => "TransferComplete",
            Self::TransferFailure(_) => "TransferFailure",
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
            Self::TransferAccept(msg) => msg.validate(),
            Self::TransferReject(msg) => msg.validate(),
            Self::TransferResumeRequest(msg) => msg.validate(),
            Self::TransferResumeResponse(msg) => msg.validate(),
            Self::TransferProgress(msg) => msg.validate(),
            Self::TransferPause(msg) => msg.validate(),
            Self::TransferCancel(msg) => msg.validate(),
            Self::TransferComplete(msg) => msg.validate(),
            Self::TransferFailure(msg) => msg.validate(),
            Self::Ping(_) | Self::Pong(_) => Ok(()),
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
    /// Optional sender-requested chunk size (excluded from `MDCO-v1` offer digest).
    #[serde(default)]
    pub preferred_chunk_size_bytes: Option<u32>,
}

impl TransferOffer {
    /// Validates file list non-emptiness, path safety, collision uniqueness, chunk preference,
    /// and total-byte consistency.
    ///
    /// # Errors
    /// Returns [`ProtocolError`] if `files` is empty, oversized, contains unsafe or colliding
    /// paths, overflows `u64`, disagrees with `total_size_bytes`, or specifies an invalid chunk size.
    pub fn validate(&self) -> Result<(), ProtocolError> {
        let _entries =
            canonical_file_entries(&self.files, self.total_size_bytes).map_err(|e| match e {
                meshdrop_core::CoreError::InvalidFileMetadata(_) => ProtocolError::Core(e),
                other => ProtocolError::InvalidMessage(other.to_string()),
            })?;
        if let Some(chunk_size) = self.preferred_chunk_size_bytes {
            validate_chunk_size(chunk_size)?;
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
    /// Exact negotiated chunk size locked for this transfer's data streams.
    #[serde(default = "default_chunk_size")]
    pub chunk_size_bytes: u32,
}

impl TransferAccept {
    /// Validates `chunk_size_bytes` against protocol chunk bounds and alignment.
    ///
    /// # Errors
    /// Returns [`ProtocolError::Core`] if `chunk_size_bytes` is invalid.
    pub fn validate(&self) -> Result<(), ProtocolError> {
        validate_chunk_size(self.chunk_size_bytes)?;
        Ok(())
    }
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

/// Request from sender to resume an interrupted or paused transfer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransferResumeRequest {
    /// Original transfer identifier assigned in `TransferOffer`.
    pub transfer_id: TransferId,
    /// Authenticated sender device ID (must match TLS certificate).
    pub sender_device_id: DeviceId,
    /// Deterministic `MDCO-v1` BLAKE3 digest of the original offer.
    pub canonical_offer_digest: [u8; 32],
    /// Protocol version used when `canonical_offer_digest` was computed.
    pub protocol_version: ProtocolVersion,
}

impl TransferResumeRequest {
    /// Validates semantic invariants on a resume request before storage lookup.
    ///
    /// # Errors
    /// Returns [`ProtocolError::InvalidMessage`] if `protocol_version` is incompatible with
    /// Phase 2 resume semantics or identifiers are degenerate zero placeholders.
    pub fn validate(&self) -> Result<(), ProtocolError> {
        if !self
            .protocol_version
            .is_compatible_with(ProtocolVersion::CURRENT)
            || self.protocol_version < ProtocolVersion::V1_1
        {
            return Err(ProtocolError::InvalidMessage(format!(
                "TransferResumeRequest protocol_version {} does not support Phase 2 resume",
                self.protocol_version
            )));
        }
        if self.transfer_id.as_bytes().iter().all(|&b| b == 0) {
            return Err(ProtocolError::InvalidMessage(
                "TransferResumeRequest transfer_id must be non-zero".to_string(),
            ));
        }
        if self.sender_device_id.as_bytes().iter().all(|&b| b == 0) {
            return Err(ProtocolError::InvalidMessage(
                "TransferResumeRequest sender_device_id must be non-zero".to_string(),
            ));
        }
        if self.canonical_offer_digest.iter().all(|&b| b == 0) {
            return Err(ProtocolError::InvalidMessage(
                "TransferResumeRequest canonical_offer_digest must be non-zero".to_string(),
            ));
        }
        Ok(())
    }
}

/// Receiver response to [`TransferResumeRequest`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransferResumeResponse {
    /// Transfer identifier echoed from request.
    pub transfer_id: TransferId,
    /// Canonical offer digest bound to this transfer.
    pub canonical_offer_digest: [u8; 32],
    /// Whether the receiver validated staging state and agrees to resume.
    pub resumable: bool,
    /// Locked chunk size from the manifest (`Some` when `resumable == true`).
    pub chunk_size_bytes: Option<u32>,
    /// Verified chunk state for every canonical file (`non-empty` when `resumable == true`).
    pub files: Vec<FileResumeState>,
    /// Optional human-readable diagnostic reason when `resumable == false`.
    pub reason: Option<String>,
}

impl TransferResumeResponse {
    /// Validates resume response consistency, file count, duplicate IDs, and bitmaps.
    ///
    /// # Errors
    /// Returns [`ProtocolError`] if invariants fail or bitmaps are invalid/oversized.
    pub fn validate(&self) -> Result<(), ProtocolError> {
        validate_optional_text("reason", self.reason.as_deref())?;
        if self.resumable {
            if self.reason.is_some() {
                return Err(ProtocolError::InvalidMessage(
                    "resumable TransferResumeResponse must not carry rejection reason".to_string(),
                ));
            }
            let chunk_size = self.chunk_size_bytes.ok_or_else(|| {
                ProtocolError::InvalidMessage(
                    "resumable TransferResumeResponse must specify chunk_size_bytes".to_string(),
                )
            })?;
            validate_chunk_size(chunk_size)?;
            if self.files.is_empty() || self.files.len() > MAX_FILES_PER_OFFER {
                return Err(ProtocolError::InvalidMessage(format!(
                    "resumable TransferResumeResponse files length {} outside 1..={MAX_FILES_PER_OFFER}",
                    self.files.len()
                )));
            }
            let mut seen_ids = HashSet::with_capacity(self.files.len());
            let mut total_bitmap_bytes: usize = 0;
            let mut total_verified_bytes: u64 = 0;
            let file_count = self.files.len();
            for file in &self.files {
                if (file.file_id.as_u32() as usize) >= file_count {
                    return Err(ProtocolError::InvalidMessage(format!(
                        "TransferResumeResponse file_id {} out of range for {file_count} files",
                        file.file_id
                    )));
                }
                if !seen_ids.insert(file.file_id) {
                    return Err(ProtocolError::InvalidMessage(format!(
                        "duplicate file_id {} in TransferResumeResponse",
                        file.file_id
                    )));
                }
                total_bitmap_bytes = total_bitmap_bytes
                    .checked_add(file.verified_bitmap.len())
                    .ok_or_else(|| {
                        ProtocolError::InvalidMessage("bitmap length sum overflows".to_string())
                    })?;
                if total_bitmap_bytes > MAX_MANIFEST_SIZE_BYTES {
                    return Err(ProtocolError::InvalidMessage(format!(
                        "aggregate resume bitmap size {total_bitmap_bytes} exceeds maximum {MAX_MANIFEST_SIZE_BYTES}"
                    )));
                }
                let bm = ChunkBitmap::from_bytes(file.chunk_count, file.verified_bitmap.clone())?;
                let verified_count = bm.verified_count();
                let max_bytes_for_chunks = verified_count.saturating_mul(u64::from(chunk_size));
                if file.verified_bytes > DEFAULT_MAX_FILE_SIZE_BYTES
                    || file.verified_bytes > max_bytes_for_chunks
                {
                    return Err(ProtocolError::InvalidMessage(format!(
                        "TransferResumeResponse file {} verified_bytes {} exceeds bounds (max {max_bytes_for_chunks})",
                        file.file_id, file.verified_bytes
                    )));
                }
                if (verified_count == 0 && file.verified_bytes != 0)
                    || (verified_count > 0 && file.verified_bytes == 0)
                {
                    return Err(ProtocolError::InvalidMessage(format!(
                        "TransferResumeResponse file {} verified_bytes ({}) disagrees with verified chunk count ({verified_count})",
                        file.file_id, file.verified_bytes
                    )));
                }
                match file.status {
                    FileResumeStatus::Pending => {
                        if verified_count != 0 || file.verified_bytes != 0 {
                            return Err(ProtocolError::InvalidMessage(format!(
                                "Pending file {} must have 0 verified chunks/bytes",
                                file.file_id
                            )));
                        }
                    }
                    FileResumeStatus::Partial => {
                        if verified_count == 0 || file.verified_bytes == 0 {
                            return Err(ProtocolError::InvalidMessage(format!(
                                "Partial file {} must have >0 verified chunks/bytes",
                                file.file_id
                            )));
                        }
                    }
                    FileResumeStatus::Completed => {
                        if verified_count != file.chunk_count {
                            return Err(ProtocolError::InvalidMessage(format!(
                                "Completed file {} has {verified_count}/{} chunks verified",
                                file.file_id, file.chunk_count
                            )));
                        }
                    }
                }
                total_verified_bytes = total_verified_bytes
                    .checked_add(file.verified_bytes)
                    .ok_or_else(|| {
                        ProtocolError::InvalidMessage(
                            "TransferResumeResponse verified byte sum overflows".to_string(),
                        )
                    })?;
                if total_verified_bytes > DEFAULT_MAX_TOTAL_TRANSFER_BYTES {
                    return Err(ProtocolError::InvalidMessage(format!(
                        "TransferResumeResponse total_verified_bytes {total_verified_bytes} exceeds limit"
                    )));
                }
            }
        } else {
            if self.chunk_size_bytes.is_some() || !self.files.is_empty() {
                return Err(ProtocolError::InvalidMessage(
                    "non-resumable TransferResumeResponse must omit chunk_size_bytes and files"
                        .to_string(),
                ));
            }
        }
        Ok(())
    }
}

/// Durable progress checkpoint reported by the receiver on the control stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransferProgress {
    /// Active transfer session identifier.
    pub transfer_id: TransferId,
    /// Canonical file index this checkpoint covers.
    pub file_id: FileId,
    /// Number of durably verified chunks persisted for `file_id`.
    pub verified_chunks: u64,
    /// Number of durably verified bytes persisted for `file_id`.
    pub verified_bytes: u64,
    /// Aggregate durably verified bytes across all files in this transfer.
    pub total_transfer_verified_bytes: u64,
}

impl TransferProgress {
    /// Validates semantic progress bounds and file/chunk/byte consistency.
    ///
    /// # Errors
    /// Returns [`ProtocolError::InvalidMessage`] if `file_id` exceeds offer file caps,
    /// bytes exceed limits or contradict `verified_chunks`, or per-file exceeds transfer total.
    pub fn validate(&self) -> Result<(), ProtocolError> {
        if (self.file_id.as_u32() as usize) >= MAX_FILES_PER_OFFER {
            return Err(ProtocolError::InvalidMessage(format!(
                "TransferProgress file_id {} exceeds MAX_FILES_PER_OFFER ({MAX_FILES_PER_OFFER})",
                self.file_id
            )));
        }
        if self.verified_bytes > DEFAULT_MAX_FILE_SIZE_BYTES {
            return Err(ProtocolError::InvalidMessage(format!(
                "TransferProgress verified_bytes {} exceeds maximum file size",
                self.verified_bytes
            )));
        }
        if self.total_transfer_verified_bytes > DEFAULT_MAX_TOTAL_TRANSFER_BYTES {
            return Err(ProtocolError::InvalidMessage(format!(
                "TransferProgress total_transfer_verified_bytes {} exceeds maximum transfer size",
                self.total_transfer_verified_bytes
            )));
        }
        if self.verified_bytes > self.total_transfer_verified_bytes {
            return Err(ProtocolError::InvalidMessage(format!(
                "TransferProgress file verified_bytes ({}) exceeds total_transfer_verified_bytes ({})",
                self.verified_bytes, self.total_transfer_verified_bytes
            )));
        }
        if (self.verified_chunks > 0 && self.verified_bytes == 0)
            || (self.verified_chunks == 0 && self.verified_bytes > 0)
        {
            return Err(ProtocolError::InvalidMessage(format!(
                "TransferProgress chunk/byte zero mismatch: chunks={}, bytes={}",
                self.verified_chunks, self.verified_bytes
            )));
        }
        let max_chunks =
            DEFAULT_MAX_FILE_SIZE_BYTES.div_ceil(u64::from(MIN_SUPPORTED_CHUNK_SIZE_BYTES));
        if self.verified_chunks > max_chunks {
            return Err(ProtocolError::InvalidMessage(format!(
                "TransferProgress verified_chunks {} exceeds maximum {max_chunks}",
                self.verified_chunks
            )));
        }
        let max_possible_bytes = self
            .verified_chunks
            .saturating_mul(u64::from(MAX_SUPPORTED_CHUNK_SIZE_BYTES));
        if self.verified_bytes > max_possible_bytes {
            return Err(ProtocolError::InvalidMessage(format!(
                "TransferProgress verified_bytes ({}) exceeds upper bound {max_possible_bytes} for {} chunks",
                self.verified_bytes, self.verified_chunks
            )));
        }
        if self.verified_chunks > 1 {
            let min_full_chunks_bytes = (self.verified_chunks - 1)
                .saturating_mul(u64::from(MIN_SUPPORTED_CHUNK_SIZE_BYTES));
            if self.verified_bytes <= min_full_chunks_bytes {
                return Err(ProtocolError::InvalidMessage(format!(
                    "TransferProgress verified_bytes ({}) too small for {} chunks",
                    self.verified_bytes, self.verified_chunks
                )));
            }
        }
        Ok(())
    }
}

/// Notification requesting clean pause while preserving durable partial staging state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransferPause {
    /// Active transfer session identifier.
    pub transfer_id: TransferId,
    /// Optional reason describing why the transfer was paused.
    pub reason: Option<String>,
}

impl TransferPause {
    /// Validates optional pause reason text.
    ///
    /// # Errors
    /// Returns [`ProtocolError`] if `reason` exceeds bounds or contains control characters.
    pub fn validate(&self) -> Result<(), ProtocolError> {
        validate_optional_text("reason", self.reason.as_deref())
    }
}

/// Notification cancelling the transfer permanently and deleting partial staging state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransferCancel {
    /// Active transfer session identifier.
    pub transfer_id: TransferId,
    /// Optional reason describing cancellation.
    pub reason: Option<String>,
}

impl TransferCancel {
    /// Validates optional cancel reason text.
    ///
    /// # Errors
    /// Returns [`ProtocolError`] if `reason` exceeds bounds or contains control characters.
    pub fn validate(&self) -> Result<(), ProtocolError> {
        validate_optional_text("reason", self.reason.as_deref())
    }
}

/// Terminal completion confirmation sent only after whole-file verification & atomic finalization.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransferComplete {
    /// Completed transfer identifier.
    pub transfer_id: TransferId,
    /// Number of finalized and verified files.
    pub verified_files: u32,
    /// Aggregate verified byte count committed to destination storage.
    pub total_bytes_verified: u64,
}

impl TransferComplete {
    /// Validates file counts against protocol bounds.
    ///
    /// # Errors
    /// Returns [`ProtocolError::InvalidMessage`] if `verified_files` is `0` or exceeds `MAX_FILES_PER_OFFER`.
    pub fn validate(&self) -> Result<(), ProtocolError> {
        if self.verified_files == 0 || (self.verified_files as usize) > MAX_FILES_PER_OFFER {
            return Err(ProtocolError::InvalidMessage(format!(
                "TransferComplete.verified_files {} outside 1..={MAX_FILES_PER_OFFER}",
                self.verified_files
            )));
        }
        Ok(())
    }
}

/// Structured transfer-level failure reported over the control stream.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransferFailure {
    /// Failing transfer session identifier.
    pub transfer_id: TransferId,
    /// Specific canonical file identifier if failure isolated to one file.
    pub file_id: Option<FileId>,
    /// Machine-readable protocol error classification.
    pub code: ProtocolErrorCode,
    /// Whether the sender may reconnect and attempt resume (`true` for transient errors).
    pub retryable: bool,
    /// Diagnostic explanation safe for logging/UI display.
    pub message: String,
}

impl TransferFailure {
    /// Validates diagnostic text length and safe character set.
    ///
    /// # Errors
    /// Returns [`ProtocolError`] if `message` is empty, oversized, or contains control characters.
    pub fn validate(&self) -> Result<(), ProtocolError> {
        validate_required_text("TransferFailure.message", &self.message)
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
    /// Chunk or whole-file cryptographic digest failed verification.
    DigestMismatch,
    /// Data stream header or chunk index/offset/length violated agreed geometry.
    ChunkGeometryError,
    /// Resume request rejected due to missing, expired, corrupt, or mismatched manifest.
    ResumeRejected,
    /// Storage backend failed (e.g., disk full, filesystem containment, or write failure).
    StorageError,
    /// Transfer cancelled cleanly by either peer.
    TransferCancelled,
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
        validate_required_text("ProtocolErrorMessage.message", &self.message)
    }
}

fn validate_required_text(field: &str, text: &str) -> Result<(), ProtocolError> {
    if text.is_empty() || text.len() > MAX_NOTE_LEN {
        return Err(ProtocolError::InvalidMessage(format!(
            "{field} must be 1..={MAX_NOTE_LEN} bytes"
        )));
    }
    if text.chars().any(char::is_control) {
        return Err(ProtocolError::InvalidMessage(format!(
            "{field} contains control characters"
        )));
    }
    Ok(())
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
