//! Core domain types, capability negotiation, transfer state machine, and
//! canonical offer hashing for MeshDrop.

pub mod capabilities;
pub mod error;
pub mod state;
pub mod types;

pub use capabilities::{
    negotiate_capabilities, HashAlgorithm, NegotiatedCapabilities, PeerCapabilities,
    ProtocolFeature, DEFAULT_CHUNK_SIZE_BYTES, DEFAULT_MAX_FILES_PER_TRANSFER,
    DEFAULT_MAX_FILE_SIZE_BYTES, DEFAULT_MAX_TOTAL_TRANSFER_BYTES, MAX_SUPPORTED_CHUNK_SIZE_BYTES,
    MIN_SUPPORTED_CHUNK_SIZE_BYTES,
};
pub use error::CoreError;
pub use state::{Transfer, TransferRole, TransferState};
pub use types::{
    canonical_offer_bytes, canonical_offer_digest, encode_hex, portable_collision_key,
    validate_relative_path, DeviceId, DeviceInfo, FileMetadata, ProtocolVersion, TransferId,
    CANONICAL_OFFER_DOMAIN_V1, MAX_FILES_PER_OFFER,
};
