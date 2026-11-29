//! Durable, BLAKE3-authenticated transfer manifest schema and serialization.

use std::fmt;

use meshdrop_core::{
    canonical_file_entries, canonical_offer_digest, validate_chunk_size, validate_flat_filename,
    ChunkBitmap, ChunkGeometry, DeviceId, FileId, FileMetadata, ProtocolVersion, TransferId,
    DEFAULT_MAX_FILE_SIZE_BYTES, DEFAULT_MAX_TOTAL_TRANSFER_BYTES, MAX_FILES_PER_OFFER,
    MAX_MANIFEST_SIZE_BYTES,
};
use serde::{Deserialize, Serialize};

use crate::StorageError;

/// Current durable manifest format version (`v1`).
pub const MANIFEST_SCHEMA_VERSION: u32 = 1;

/// Filename of the active durable transfer manifest inside staging dir.
pub const MANIFEST_FILENAME: &str = "manifest.cbor";

/// Temporary staging filename used during atomic manifest replacement.
pub const MANIFEST_TMP_FILENAME: &str = "manifest.cbor.tmp";

/// Exclusive advisory lock filename guarding concurrent access to a transfer dir.
pub const MANIFEST_LOCK_FILENAME: &str = "manifest.lock";

/// Default staging retention TTL before stale partial transfers expire (`7` days).
pub const DEFAULT_STAGING_TTL_MS: u64 = 7 * 24 * 60 * 60 * 1_000;

/// Overall durable transfer commit lifecycle recorded in [`TransferManifest`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum CommitState {
    /// Transfer actively receiving chunks.
    Active,
    /// Transfer cleanly paused or interrupted and eligible for verified resume.
    Paused,
    /// All chunks present; verifying whole-file BLAKE3 hashes.
    Verifying,
    /// Atomic non-overwriting file finalization in progress (crash-recoverable).
    Committing,
    /// All files verified and finalized into destination directory.
    Committed,
    /// Cancelled permanently; directory eligible for cleanup.
    Cancelled,
    /// Terminated with a fatal integrity/protocol error.
    FailedFatal {
        /// Diagnostic failure description.
        reason: String,
    },
}

impl CommitState {
    /// Returns `true` when the transfer can safely inspect/recover staged or committing state.
    #[must_use]
    pub const fn is_resumable(&self) -> bool {
        matches!(
            self,
            Self::Active | Self::Paused | Self::Verifying | Self::Committing
        )
    }
}

impl fmt::Display for CommitState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

/// Per-file commit status tracked inside [`FileManifestEntry`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum FileCommitStatus {
    /// Zero chunks committed yet.
    Pending,
    /// Partial chunks committed in staging.
    Partial,
    /// All chunks committed; awaiting/performing whole-file hash and finalization.
    Verifying,
    /// Verified and moved atomically to destination under `finalized_filename`.
    Finalized,
}

/// Durable per-file state tracked inside [`TransferManifest`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileManifestEntry {
    /// Canonical 0-based file identifier.
    pub file_id: FileId,
    /// Sanitized flat Unicode NFC-normalized destination filename requested by sender.
    pub sanitized_filename: String,
    /// Optional MIME hint preserved for `MDCO-v1` canonical digest self-verification.
    pub mime_type: Option<String>,
    /// Internal staging filename decoupled from untrusted sender names (`file_NNNN.part.meshdrop.tmp`).
    pub staging_filename: String,
    /// Positional chunk hash index sidecar filename (`file_NNNN.chunks.idx`).
    pub chunk_index_filename: String,
    /// Actual or committed-intent non-colliding filename inside destination directory.
    pub finalized_filename: Option<String>,
    /// Exact declared length of the file in bytes.
    pub size_bytes: u64,
    /// Required whole-file BLAKE3 digest from the accepted `TransferOffer`.
    pub expected_whole_blake3: [u8; 32],
    /// Expected total chunk count (`0` when `size_bytes == 0`).
    pub chunk_count: u64,
    /// LSB-first verified-chunk bitmap (`chunk_count.div_ceil(8)` bytes).
    #[serde(
        serialize_with = "meshdrop_core::serde_bytes_compact::serialize_vec",
        deserialize_with = "meshdrop_core::serde_bytes_compact::deserialize_vec"
    )]
    pub verified_bitmap: Vec<u8>,
    /// Current durable file commit status.
    pub status: FileCommitStatus,
}

impl FileManifestEntry {
    /// Deterministic staging temp filename bound solely to `file_id`, never untrusted paths.
    #[must_use]
    pub fn expected_staging_filename(file_id: FileId) -> String {
        format!("file_{:04}.part.meshdrop.tmp", file_id.as_u32())
    }

    /// Deterministic chunk hash index sidecar filename bound solely to `file_id`.
    #[must_use]
    pub fn expected_chunk_index_filename(file_id: FileId) -> String {
        format!("file_{:04}.chunks.idx", file_id.as_u32())
    }

    /// Reconstructs and validates [`ChunkGeometry`] for `chunk_size_bytes`.
    ///
    /// # Errors
    /// Returns [`StorageError::Core`] if geometry or bitmap bounds fail.
    pub fn geometry(&self, chunk_size_bytes: u32) -> Result<ChunkGeometry, StorageError> {
        Ok(ChunkGeometry::new(self.size_bytes, chunk_size_bytes)?)
    }

    /// Reconstructs and strictly validates the verified-chunk [`ChunkBitmap`].
    ///
    /// # Errors
    /// Returns [`StorageError::Core`] if bitmap length or padding bits are invalid.
    pub fn bitmap(&self) -> Result<ChunkBitmap, StorageError> {
        Ok(ChunkBitmap::from_bytes(
            self.chunk_count,
            self.verified_bitmap.clone(),
        )?)
    }
}

/// Complete durable transfer manifest persisted per transfer inside staging storage.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransferManifest {
    /// Manifest schema version ([`MANIFEST_SCHEMA_VERSION`]).
    pub manifest_version: u32,
    /// Accepted transfer identifier.
    pub transfer_id: TransferId,
    /// Authenticated TLS peer certificate [`DeviceId`].
    pub authenticated_peer_id: DeviceId,
    /// Negotiated protocol version.
    pub protocol_version: ProtocolVersion,
    /// Canonical `MDCO-v1` offer digest binding resume strictly to the original offer.
    pub canonical_offer_digest: [u8; 32],
    /// Locked chunk size in bytes.
    pub chunk_size_bytes: u32,
    /// Total aggregate bytes across all files.
    pub total_size_bytes: u64,
    /// Overall commit state.
    pub commit_state: CommitState,
    /// Unix timestamp in milliseconds when manifest was created.
    pub created_at_unix_ms: u64,
    /// Unix timestamp in milliseconds of most recent durable update.
    pub last_updated_unix_ms: u64,
    /// Unix timestamp in milliseconds when incomplete staging expires.
    pub expires_at_unix_ms: u64,
    /// Canonically sorted per-file manifest entries (`FileId(0..n)`).
    pub files: Vec<FileManifestEntry>,
}

/// Integrity-protected on-disk CBOR envelope stored in `manifest.cbor`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct ManifestEnvelope {
    schema_version: u32,
    #[serde(
        serialize_with = "meshdrop_core::serde_bytes_compact::serialize_vec",
        deserialize_with = "meshdrop_core::serde_bytes_compact::deserialize_vec"
    )]
    payload_bytes: Vec<u8>,
    payload_blake3: [u8; 32],
}

impl TransferManifest {
    /// Builds a fresh manifest from validated offer files.
    ///
    /// Enforces Phase 2 preconditions: flat filenames only and mandatory whole-file
    /// BLAKE3 digest on every file.
    ///
    /// # Errors
    /// Returns [`StorageError`] if offer validation, chunk geometry, or flat-filename checks fail.
    pub fn from_offer(
        transfer_id: TransferId,
        authenticated_peer_id: DeviceId,
        protocol_version: ProtocolVersion,
        files: &[FileMetadata],
        total_size_bytes: u64,
        chunk_size_bytes: u32,
        now_unix_ms: u64,
    ) -> Result<Self, StorageError> {
        validate_chunk_size(chunk_size_bytes)?;
        let entries = canonical_file_entries(files, total_size_bytes)?;
        let offer_digest = canonical_offer_digest(
            protocol_version,
            authenticated_peer_id,
            files,
            total_size_bytes,
        )?;

        let mut manifest_files = Vec::with_capacity(entries.len());
        for entry in entries {
            validate_flat_filename(&entry.metadata.relative_path)?;
            let whole_hash = entry.metadata.blake3_hash.ok_or_else(|| {
                StorageError::OfferValidation(format!(
                    "file '{}' missing required Phase 2 whole-file BLAKE3 digest",
                    entry.metadata.relative_path
                ))
            })?;
            let geom = ChunkGeometry::new(entry.metadata.size_bytes, chunk_size_bytes)?;
            let bitmap = ChunkBitmap::new_empty(geom.chunk_count())?;
            manifest_files.push(FileManifestEntry {
                file_id: entry.file_id,
                sanitized_filename: entry.metadata.relative_path,
                mime_type: entry.metadata.mime_type,
                staging_filename: FileManifestEntry::expected_staging_filename(entry.file_id),
                chunk_index_filename: FileManifestEntry::expected_chunk_index_filename(
                    entry.file_id,
                ),
                finalized_filename: None,
                size_bytes: entry.metadata.size_bytes,
                expected_whole_blake3: whole_hash,
                chunk_count: geom.chunk_count(),
                verified_bitmap: bitmap.into_bytes(),
                status: FileCommitStatus::Pending,
            });
        }

        let manifest = Self {
            manifest_version: MANIFEST_SCHEMA_VERSION,
            transfer_id,
            authenticated_peer_id,
            protocol_version,
            canonical_offer_digest: offer_digest,
            chunk_size_bytes,
            total_size_bytes,
            commit_state: CommitState::Active,
            created_at_unix_ms: now_unix_ms,
            last_updated_unix_ms: now_unix_ms,
            expires_at_unix_ms: now_unix_ms.saturating_add(DEFAULT_STAGING_TTL_MS),
            files: manifest_files,
        };
        manifest.validate(MAX_MANIFEST_SIZE_BYTES)?;
        Ok(manifest)
    }

    /// Strictly validates every invariant of an untrusted or reloaded manifest.
    ///
    /// Verifies schema version, chunk size, canonical file ordering/collisions,
    /// staging filename invariants, byte-sum consistency, bitmap-to-hash 1:1
    /// correspondence, and self-consistent `MDCO-v1` canonical offer digest.
    ///
    /// # Errors
    /// Returns [`StorageError::ManifestCorrupt`] or [`StorageError::ManifestTooLarge`].
    pub fn validate(&self, max_manifest_size_bytes: usize) -> Result<(), StorageError> {
        if self.manifest_version != MANIFEST_SCHEMA_VERSION {
            return Err(StorageError::ManifestCorrupt(format!(
                "unsupported manifest_version {}",
                self.manifest_version
            )));
        }
        validate_chunk_size(self.chunk_size_bytes)
            .map_err(|e| StorageError::ManifestCorrupt(e.to_string()))?;

        if self.files.is_empty() || self.files.len() > MAX_FILES_PER_OFFER {
            return Err(StorageError::ManifestCorrupt(format!(
                "manifest file count {} outside 1..={MAX_FILES_PER_OFFER}",
                self.files.len()
            )));
        }

        let mut offer_metas = Vec::with_capacity(self.files.len());
        let mut computed_total: u64 = 0;

        for (expected_idx, entry) in self.files.iter().enumerate() {
            if entry.file_id.as_u32() as usize != expected_idx {
                return Err(StorageError::ManifestCorrupt(format!(
                    "manifest file_id mismatch at position {expected_idx}: got {}",
                    entry.file_id
                )));
            }
            validate_flat_filename(&entry.sanitized_filename)
                .map_err(|e| StorageError::ManifestCorrupt(e.to_string()))?;
            if let Some(final_name) = &entry.finalized_filename {
                validate_flat_filename(final_name)
                    .map_err(|e| StorageError::ManifestCorrupt(e.to_string()))?;
            }
            let expected_tmp = FileManifestEntry::expected_staging_filename(entry.file_id);
            if entry.staging_filename != expected_tmp {
                return Err(StorageError::ManifestCorrupt(format!(
                    "unexpected staging_filename '{}' (expected '{expected_tmp}')",
                    entry.staging_filename
                )));
            }
            let expected_idx = FileManifestEntry::expected_chunk_index_filename(entry.file_id);
            if entry.chunk_index_filename != expected_idx {
                return Err(StorageError::ManifestCorrupt(format!(
                    "unexpected chunk_index_filename '{}' (expected '{expected_idx}')",
                    entry.chunk_index_filename
                )));
            }
            if entry.size_bytes > DEFAULT_MAX_FILE_SIZE_BYTES {
                return Err(StorageError::ManifestCorrupt(format!(
                    "file '{}' size {} exceeds MAX_FILE_SIZE_BYTES ({DEFAULT_MAX_FILE_SIZE_BYTES})",
                    entry.sanitized_filename, entry.size_bytes
                )));
            }

            let geom = entry
                .geometry(self.chunk_size_bytes)
                .map_err(|e| StorageError::ManifestCorrupt(e.to_string()))?;
            if entry.chunk_count != geom.chunk_count() {
                return Err(StorageError::ManifestCorrupt(format!(
                    "chunk_count {} disagrees with geometry {} for file {}",
                    entry.chunk_count,
                    geom.chunk_count(),
                    entry.file_id
                )));
            }

            let _bitmap = entry
                .bitmap()
                .map_err(|e| StorageError::ManifestCorrupt(e.to_string()))?;

            computed_total = computed_total
                .checked_add(entry.size_bytes)
                .ok_or_else(|| StorageError::ManifestCorrupt("total size overflows u64".into()))?;
            if computed_total > DEFAULT_MAX_TOTAL_TRANSFER_BYTES {
                return Err(StorageError::ManifestCorrupt(format!(
                    "aggregate manifest size {computed_total} exceeds MAX_TOTAL_TRANSFER_BYTES ({DEFAULT_MAX_TOTAL_TRANSFER_BYTES})"
                )));
            }
            offer_metas.push(FileMetadata {
                relative_path: entry.sanitized_filename.clone(),
                size_bytes: entry.size_bytes,
                blake3_hash: Some(entry.expected_whole_blake3),
                mime_type: entry.mime_type.clone(),
            });
        }

        if computed_total != self.total_size_bytes {
            return Err(StorageError::ManifestCorrupt(format!(
                "manifest total_size_bytes ({}) != file sum ({computed_total})",
                self.total_size_bytes
            )));
        }

        let canonical = canonical_file_entries(&offer_metas, self.total_size_bytes)
            .map_err(|e| StorageError::ManifestCorrupt(e.to_string()))?;
        for (pos, entry) in canonical.iter().enumerate() {
            if entry.metadata.relative_path != self.files[pos].sanitized_filename {
                return Err(StorageError::ManifestCorrupt(
                    "manifest files are not in canonical NFC sorted order".to_string(),
                ));
            }
        }
        let recomputed_digest = canonical_offer_digest(
            self.protocol_version,
            self.authenticated_peer_id,
            &offer_metas,
            self.total_size_bytes,
        )
        .map_err(|e| StorageError::ManifestCorrupt(e.to_string()))?;
        if recomputed_digest != self.canonical_offer_digest {
            return Err(StorageError::ManifestCorrupt(
                "manifest canonical_offer_digest disagrees with file entries".to_string(),
            ));
        }

        let _ = max_manifest_size_bytes;
        Ok(())
    }

    /// Encodes this manifest into an integrity-protected CBOR envelope, enforcing `max_manifest_size_bytes`.
    ///
    /// # Errors
    /// Returns [`StorageError::ManifestTooLarge`] or [`StorageError::ManifestCorrupt`].
    pub fn encode_envelope(&self, max_manifest_size_bytes: usize) -> Result<Vec<u8>, StorageError> {
        self.validate(max_manifest_size_bytes)?;

        let mut payload_bytes = Vec::new();
        ciborium::into_writer(self, &mut payload_bytes)
            .map_err(|e| StorageError::ManifestCorrupt(format!("CBOR encode error: {e}")))?;

        let payload_blake3 = *blake3::hash(&payload_bytes).as_bytes();
        let envelope = ManifestEnvelope {
            schema_version: MANIFEST_SCHEMA_VERSION,
            payload_bytes,
            payload_blake3,
        };

        let mut out = Vec::new();
        ciborium::into_writer(&envelope, &mut out)
            .map_err(|e| StorageError::ManifestCorrupt(format!("envelope encode error: {e}")))?;

        if out.len() > max_manifest_size_bytes {
            return Err(StorageError::ManifestTooLarge {
                actual: out.len(),
                max: max_manifest_size_bytes,
            });
        }
        Ok(out)
    }

    /// Decodes and cryptographically verifies an on-disk CBOR manifest envelope.
    ///
    /// # Errors
    /// Returns [`StorageError::ManifestTooLarge`] or [`StorageError::ManifestCorrupt`].
    pub fn decode_envelope(
        bytes: &[u8],
        max_manifest_size_bytes: usize,
    ) -> Result<Self, StorageError> {
        if bytes.is_empty() {
            return Err(StorageError::ManifestCorrupt("empty manifest file".into()));
        }
        if bytes.len() > max_manifest_size_bytes {
            return Err(StorageError::ManifestTooLarge {
                actual: bytes.len(),
                max: max_manifest_size_bytes,
            });
        }

        let envelope: ManifestEnvelope = ciborium::from_reader(bytes)
            .map_err(|e| StorageError::ManifestCorrupt(format!("corrupt CBOR envelope: {e}")))?;
        if envelope.schema_version != MANIFEST_SCHEMA_VERSION {
            return Err(StorageError::ManifestCorrupt(format!(
                "unsupported envelope schema_version {}",
                envelope.schema_version
            )));
        }
        if envelope.payload_bytes.len() > max_manifest_size_bytes {
            return Err(StorageError::ManifestTooLarge {
                actual: envelope.payload_bytes.len(),
                max: max_manifest_size_bytes,
            });
        }

        let actual_hash = *blake3::hash(&envelope.payload_bytes).as_bytes();
        if actual_hash != envelope.payload_blake3 {
            return Err(StorageError::ManifestCorrupt(
                "manifest payload BLAKE3 verification failed".to_string(),
            ));
        }

        let manifest: Self = ciborium::from_reader(envelope.payload_bytes.as_slice())
            .map_err(|e| StorageError::ManifestCorrupt(format!("corrupt CBOR payload: {e}")))?;
        manifest.validate(max_manifest_size_bytes)?;
        Ok(manifest)
    }
}
