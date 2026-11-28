//! Structured error types for `meshdrop-protocol`.

use meshdrop_core::{CoreError, FileId, ProtocolVersion};
use thiserror::Error;

/// Errors returned during protocol encoding, decoding, framing, or validation.
#[derive(Debug, Error)]
pub enum ProtocolError {
    /// Underlying core domain validation error.
    #[error(transparent)]
    Core(#[from] CoreError),

    /// Underlying I/O error while reading or writing a framed message.
    #[error("stream I/O error: {0}")]
    Io(#[from] std::io::Error),

    /// Frame length prefix was zero.
    #[error("received empty protocol frame (length 0)")]
    EmptyFrame,

    /// Frame length prefix exceeded the permitted maximum.
    #[error("frame size {actual} bytes exceeds maximum {max} bytes")]
    FrameTooLarge {
        /// Declared payload size from the 4-byte frame header.
        actual: u32,
        /// Configured ceiling in bytes.
        max: u32,
    },

    /// Stream ended cleanly before a complete frame header or payload was read.
    #[error("unexpected end of stream while reading protocol frame")]
    UnexpectedEof,

    /// CBOR encoding failed.
    #[error("protocol serialization failed: {0}")]
    Encode(String),

    /// CBOR decoding failed on untrusted network bytes.
    #[error("malformed protocol payload: {0}")]
    Decode(String),

    /// Decoded message violated semantic or security bounds.
    #[error("invalid protocol message: {0}")]
    InvalidMessage(String),

    /// Remote peer advertised an incompatible protocol version.
    #[error("protocol version mismatch: local {local}, remote {remote}")]
    VersionMismatch {
        /// Local supported protocol version.
        local: ProtocolVersion,
        /// Remote peer's protocol version.
        remote: ProtocolVersion,
    },

    /// Peer sent a message type that is invalid in the current handshake/session state.
    #[error("unexpected protocol message: expected {expected}, got {actual}")]
    UnexpectedMessage {
        /// Expected message kind.
        expected: &'static str,
        /// Received message kind.
        actual: &'static str,
    },

    /// Unidirectional data stream ended prematurely or missed its stream-end trailer.
    #[error("truncated data stream: {0}")]
    TruncatedStream(String),

    /// Data stream header or stream-level identifier did not match the accepted transfer.
    #[error("invalid data stream header: {0}")]
    InvalidStreamHeader(String),

    /// Data-plane chunk frame failed magic, framing, or trailing-byte checks.
    #[error("malformed chunk frame: {0}")]
    MalformedChunkFrame(String),

    /// Chunk index was out of order or unexpected for the stream.
    #[error("unexpected chunk {chunk_index}: {reason}")]
    UnexpectedChunk {
        /// Offending chunk index.
        chunk_index: u64,
        /// Diagnostic reason.
        reason: String,
    },

    /// Peer re-transmitted a chunk index that was already verified.
    #[error("duplicate chunk index {0}")]
    DuplicateChunk(u64),

    /// Chunk payload did not match the declared BLAKE3 digest in its frame header.
    #[error("chunk digest mismatch for file {file_id} chunk {chunk_index}")]
    ChunkDigestMismatch {
        /// Canonical file identifier.
        file_id: FileId,
        /// Zero-based chunk index.
        chunk_index: u64,
    },

    /// Declared chunk payload size exceeded negotiated limits before buffer allocation.
    #[error("chunk size {actual} bytes exceeds maximum {max} bytes")]
    ChunkTooLarge {
        /// Declared chunk payload size.
        actual: u32,
        /// Maximum permitted chunk size.
        max: u32,
    },
}
