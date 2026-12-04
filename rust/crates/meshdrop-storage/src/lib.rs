//! Chunked file I/O, handle-relative filesystem safety, durable manifests,
//! atomic finalization, and BLAKE3 integrity verification for MeshDrop.

pub mod chunk_index;
pub mod engine;
pub mod error;
pub mod fs_safety;
pub mod manifest;
pub mod sender_state;
pub mod trust_store;

pub use chunk_index::{
    expected_chunk_index_size_bytes, CHUNK_INDEX_HEADER_LEN, CHUNK_INDEX_RECORD_LEN,
};
pub use engine::{
    CleanupReport, DurableProgressSnapshot, FaultPoint, FinalizedFileInfo, PendingQuotaGuard,
    ResumeInspection, StagingUsage, StorageConfig, StorageManager, TransferStorageSession,
    DEFAULT_DISK_HEADROOM_BYTES, DEFAULT_DURABILITY_CHECKPOINT_CHUNKS,
};
pub use error::StorageError;
pub use fs_safety::{collision_candidate_name, VerifiedDestination, STAGING_DIR_NAME};
pub use manifest::{
    CommitState, FileCommitStatus, FileManifestEntry, TransferManifest, DEFAULT_STAGING_TTL_MS,
    MANIFEST_FILENAME, MANIFEST_LOCK_FILENAME, MANIFEST_SCHEMA_VERSION, MANIFEST_TMP_FILENAME,
};
pub use sender_state::{
    hash_source_file_streaming, now_unix_ms, prepare_sender_files, verify_sender_sources_unchanged,
    PreparedSourceFile, SenderStateStore, SenderTransferRecord, SENDER_STATE_VERSION,
};
pub use trust_store::{
    PeerTrustState, StateDir, TrustStore, TrustedPeer, MAX_PEER_ADDRESS_HINTS,
    MAX_PEER_LABEL_BYTES, MAX_TRUSTED_PEERS, TRUST_STORE_FILENAME, TRUST_STORE_SCHEMA_VERSION,
};
