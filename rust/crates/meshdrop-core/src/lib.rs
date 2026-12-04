//! Core domain types, capability negotiation, transfer state machine, and
//! canonical offer hashing for MeshDrop.

pub mod capabilities;
pub mod chunk;
pub mod error;
pub mod pairing;
pub mod state;
pub mod trust;
pub mod types;

pub use capabilities::{
    negotiate_capabilities, HashAlgorithm, NegotiatedCapabilities, PeerCapabilities,
    ProtocolFeature, DEFAULT_CHUNK_SIZE_BYTES, DEFAULT_MAX_FILES_PER_TRANSFER,
    DEFAULT_MAX_FILE_SIZE_BYTES, DEFAULT_MAX_TOTAL_TRANSFER_BYTES, MAX_SUPPORTED_CHUNK_SIZE_BYTES,
    MIN_SUPPORTED_CHUNK_SIZE_BYTES,
};
pub use chunk::{
    validate_chunk_size, ChunkBitmap, ChunkGeometry, FileId, FileResumeState, FileResumeStatus,
    MissingChunkIter, ProgressMetrics, TransferResourceLimits, CHUNK_SIZE_ALIGNMENT_BYTES,
    DEFAULT_MAX_AGGREGATE_STAGING_BYTES, DEFAULT_MAX_PER_PEER_STAGING_BYTES, MAX_ACTIVE_TRANSFERS,
    MAX_BUFFERED_CHUNK_MEMORY, MAX_CHUNK_BITMAP_BYTES, MAX_CONCURRENT_DATA_STREAMS,
    MAX_MANIFEST_SIZE_BYTES,
};
pub use error::CoreError;
pub use pairing::{
    pairing_proof, verify_pairing_proof, PairingInvite, PairingRole, PairingSecret,
    DEFAULT_PAIRING_TTL_MS, MAX_PAIRING_ADDRESS_HINTS, MAX_PAIRING_NAME_BYTES, MAX_PAIRING_TTL_MS,
    PAIRING_EXPORTER_LABEL, PAIRING_INVITE_VERSION, PAIRING_URI_PREFIX,
};
pub use state::{Transfer, TransferRole, TransferState};
pub use trust::{TrustResolver, TrustStatus};
pub use types::{
    canonical_file_entries, canonical_offer_bytes, canonical_offer_digest, encode_hex,
    portable_collision_key, serde_bytes_compact, validate_flat_filename, validate_relative_path,
    CanonicalFileEntry, DeviceId, DeviceInfo, FileMetadata, ProtocolVersion, TransferId,
    CANONICAL_OFFER_DOMAIN_V1, DEVICE_ID_SPKI_CONTEXT, MAX_FILENAME_SEGMENT_BYTES,
    MAX_FILES_PER_OFFER, MAX_RELATIVE_PATH_LEN,
};
