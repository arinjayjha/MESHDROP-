//! Structured error types for `meshdrop-storage`.

use meshdrop_core::{CoreError, FileId, TransferId};
use thiserror::Error;

/// Errors produced by storage validation, path containment, manifest durability,
/// disk-space/quota enforcement, integrity verification, and atomic finalization.
#[derive(Debug, Error)]
pub enum StorageError {
    /// Core domain validation or bitmap geometry error.
    #[error("core validation error: {0}")]
    Core(#[from] CoreError),

    /// Trust store is corrupt, ambiguous, or full.
    #[error("trust store error: {0}")]
    TrustStore(String),

    /// Operating-system filesystem I/O error.
    #[error("filesystem I/O error: {0}")]
    Io(#[from] std::io::Error),

    /// Unsafe path, symlink, NTFS reparse point / junction, ADS, or containment violation.
    #[error("unsafe path or containment violation: {0}")]
    UnsafePath(String),

    /// Available disk space is below the required transfer size plus safety headroom.
    #[error("insufficient disk space: available {available_bytes} bytes, required {required_bytes} bytes")]
    InsufficientDiskSpace {
        /// Estimated free bytes available to the user on destination volume.
        available_bytes: u64,
        /// Minimum required bytes (remaining transfer size + safety headroom).
        required_bytes: u64,
    },

    /// Configured per-peer or aggregate staging byte quota would be exceeded.
    #[error("{kind} staging quota exceeded: used {used_bytes} + requested {requested_bytes} > limit {limit_bytes}")]
    StagingQuotaExceeded {
        /// Quota scope (`"per-peer"` or `"aggregate"`).
        kind: &'static str,
        /// Existing bytes reserved by incomplete transfers.
        used_bytes: u64,
        /// Additional bytes requested by incoming offer.
        requested_bytes: u64,
        /// Configured quota ceiling.
        limit_bytes: u64,
    },

    /// Manifest is corrupted, tampered, expired, or fails internal consistency checks.
    #[error("corrupt or invalid transfer manifest: {0}")]
    ManifestCorrupt(String),

    /// Manifest exceeded maximum allowed size in bytes prior to/after serialization.
    #[error("manifest size {actual} bytes exceeds maximum {max} bytes")]
    ManifestTooLarge {
        /// Actual byte length.
        actual: usize,
        /// Configured limit.
        max: usize,
    },

    /// Transfer staging directory is exclusively locked by another active session/process.
    #[error("transfer {0} staging state is currently locked")]
    TransferLocked(TransferId),

    /// Resume request parameters or source state disagreed with durable manifest.
    #[error("resume validation failed: {0}")]
    ResumeMismatch(String),

    /// Chunk payload failed BLAKE3 integrity verification against header.
    #[error("chunk {chunk_index} of file {file_id} failed BLAKE3 verification")]
    ChunkVerificationFailed {
        /// Canonical file identifier.
        file_id: FileId,
        /// Zero-based chunk index.
        chunk_index: u64,
    },

    /// Recomputed whole-file BLAKE3 digest did not match `TransferOffer` metadata.
    #[error("whole-file BLAKE3 mismatch for file {file_id} ('{filename}')")]
    WholeFileDigestMismatch {
        /// Canonical file identifier.
        file_id: FileId,
        /// Sanitized destination filename.
        filename: String,
    },

    /// Finalization attempted before all chunks of a file were verified.
    #[error("file {file_id} is incomplete ({verified_chunks}/{expected_chunks} chunks verified)")]
    IncompleteFile {
        /// Canonical file identifier.
        file_id: FileId,
        /// Count of verified chunks.
        verified_chunks: u64,
        /// Expected total chunk count.
        expected_chunks: u64,
    },

    /// Offer metadata violated storage preconditions (e.g., missing whole-file digest).
    #[error("offer does not meet Phase 2 storage requirements: {0}")]
    OfferValidation(String),

    /// Duplicate chunk written for an already verified chunk index.
    #[error("chunk {chunk_index} of file {file_id} is already verified")]
    DuplicateChunk {
        /// Canonical file identifier.
        file_id: FileId,
        /// Duplicate chunk index.
        chunk_index: u64,
    },

    /// Atomic finalization or collision resolution failed.
    #[error("atomic finalization failed: {0}")]
    CommitFailed(String),

    /// Deterministic test fault injected before persistence boundary completed.
    #[error("injected storage fault at {0}")]
    InjectedFault(&'static str),
}
