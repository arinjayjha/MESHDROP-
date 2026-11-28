//! Structured error types for `meshdrop-protocol`.

use meshdrop_core::{CoreError, ProtocolVersion};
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
}
