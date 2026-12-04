//! Durable sender-side transfer manifests and source-file integrity snapshots
//! enabling process-restart resume verification in `meshdrop-transport` and `meshdrop-cli`.

use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use cap_std::fs::Dir;
use meshdrop_core::{
    canonical_file_entries, canonical_offer_digest, validate_chunk_size, validate_flat_filename,
    DeviceId, FileId, FileMetadata, ProtocolVersion, TransferId, MAX_MANIFEST_SIZE_BYTES,
};
use serde::{Deserialize, Serialize};

use crate::fs_safety::{
    atomic_write_and_replace, open_or_create_verified_root_dir, verify_child_not_reparse_or_symlink,
};
use crate::StorageError;

/// Fixed 64 KiB read buffer so whole-file BLAKE3 computation uses O(1) memory.
const HASH_READ_BUFFER_BYTES: usize = 64 * 1024;

/// Current schema version for serialized sender transfer records.
pub const SENDER_STATE_VERSION: u32 = 1;

/// Prepared local source file with validated flat transfer filename and streaming BLAKE3 digest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PreparedSourceFile {
    /// Canonical 0-based file identifier assigned during offer preparation.
    pub file_id: FileId,
    /// Local source filesystem path read during streaming and re-verified on resume.
    pub source_path: PathBuf,
    /// Validated wire [`FileMetadata`] (flat NFC filename, size, whole-file BLAKE3).
    pub metadata: FileMetadata,
    /// Last modification timestamp captured when initial hash completed (Unix nanoseconds if available).
    pub snapshot_mtime_unix_ns: Option<u128>,
}

/// Durable sender transfer record persisted on disk for restart-safe resume.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SenderTransferRecord {
    /// Record format version ([`SENDER_STATE_VERSION`]).
    pub schema_version: u32,
    /// Transfer session identifier.
    pub transfer_id: TransferId,
    /// Authenticated local sender [`DeviceId`].
    pub sender_device_id: DeviceId,
    /// Expected pinned receiver [`DeviceId`].
    pub receiver_device_id: DeviceId,
    /// Negotiated protocol version under which `canonical_offer_digest` was computed.
    pub protocol_version: ProtocolVersion,
    /// Canonical `MDCO-v1` BLAKE3 offer digest.
    pub canonical_offer_digest: [u8; 32],
    /// Accepted chunk size in bytes locked for this transfer.
    pub chunk_size_bytes: u32,
    /// Aggregate byte count across all files.
    pub total_size_bytes: u64,
    /// Timestamp when saved (Unix milliseconds).
    pub saved_at_unix_ms: u64,
    /// Canonical ordered source files.
    pub files: Vec<PreparedSourceFile>,
}

#[derive(Debug, Serialize, Deserialize)]
struct SenderRecordEnvelope {
    schema_version: u32,
    #[serde(
        serialize_with = "meshdrop_core::serde_bytes_compact::serialize_vec",
        deserialize_with = "meshdrop_core::serde_bytes_compact::deserialize_vec"
    )]
    payload_bytes: Vec<u8>,
    payload_blake3: [u8; 32],
}

/// Inspects `path`, streams it with a fixed 64 KiB buffer to compute `(size_bytes, blake3_hash, mtime)`,
/// and verifies the file did not mutate while hashing.
///
/// # Errors
/// Returns [`StorageError`] if opening/reading fails, `path` is not a regular file,
/// or the file size/mtime changed concurrently during hashing.
pub fn hash_source_file_streaming(
    path: &Path,
) -> Result<(u64, [u8; 32], Option<u128>), StorageError> {
    let mut file = File::open(path)?;
    let initial_meta = file.metadata()?;
    if !initial_meta.is_file() {
        return Err(StorageError::OfferValidation(format!(
            "'{}' is not a regular file",
            path.display()
        )));
    }
    let initial_len = initial_meta.len();
    let initial_modified = initial_meta.modified().ok();

    let mut hasher = blake3::Hasher::new();
    let mut buf = vec![0u8; HASH_READ_BUFFER_BYTES];
    let mut bytes_read: u64 = 0;

    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        bytes_read = bytes_read.checked_add(n as u64).ok_or_else(|| {
            StorageError::OfferValidation("source file size overflows u64".into())
        })?;
        hasher.update(&buf[..n]);
    }

    let final_meta = file.metadata()?;
    if bytes_read != initial_len
        || final_meta.len() != bytes_read
        || final_meta.modified().ok() != initial_modified
    {
        return Err(StorageError::OfferValidation(format!(
            "source file '{}' was modified while computing BLAKE3 digest",
            path.display()
        )));
    }

    let mtime_ns =
        initial_modified.and_then(|t| t.duration_since(UNIX_EPOCH).ok().map(|d| d.as_nanos()));

    Ok((bytes_read, *hasher.finalize().as_bytes(), mtime_ns))
}

/// Validates and hashes a list of local file paths into canonically ordered [`PreparedSourceFile`]s
/// suitable for a Phase 2 multi-file `TransferOffer`.
///
/// Enforces Phase 2 flat filename policy, case/Unicode collision checks, and `O(1)` streaming BLAKE3.
///
/// # Errors
/// Returns [`StorageError`] if the list is empty, exceeds offer limits, contains invalid/colliding
/// filenames, or source files cannot be hashed safely.
pub fn prepare_sender_files(
    paths: &[PathBuf],
) -> Result<(Vec<PreparedSourceFile>, u64), StorageError> {
    if paths.is_empty() {
        return Err(StorageError::OfferValidation(
            "at least one input file is required".into(),
        ));
    }

    let mut raw_metas = Vec::with_capacity(paths.len());
    let mut mtimes = Vec::with_capacity(paths.len());
    let mut total_size: u64 = 0;

    for path in paths {
        let (size_bytes, hash, mtime_ns) = hash_source_file_streaming(path)?;
        let file_name = path
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or_else(|| {
                StorageError::OfferValidation(format!(
                    "non-UTF-8 or missing filename in '{}'",
                    path.display()
                ))
            })?
            .to_string();
        validate_flat_filename(&file_name)?;
        total_size = total_size.checked_add(size_bytes).ok_or_else(|| {
            StorageError::OfferValidation("total transfer size overflows u64".into())
        })?;
        raw_metas.push(FileMetadata {
            relative_path: file_name,
            size_bytes,
            blake3_hash: Some(hash),
            mime_type: None,
        });
        mtimes.push(mtime_ns);
    }

    let canonical = canonical_file_entries(&raw_metas, total_size)?;
    let mut out = Vec::with_capacity(canonical.len());
    for entry in canonical {
        out.push(PreparedSourceFile {
            file_id: entry.file_id,
            source_path: paths[entry.original_index].clone(),
            metadata: entry.metadata,
            snapshot_mtime_unix_ns: mtimes[entry.original_index],
        });
    }

    Ok((out, total_size))
}

/// Verifies that every source file in `files` still exists on disk and matches its originally
/// offered size and whole-file BLAKE3 digest before resuming, refreshing `snapshot_mtime_unix_ns`
/// for live concurrent-edit detection during resumed streaming.
///
/// # Errors
/// Returns [`StorageError::ResumeMismatch`] if any source file is missing or modified.
pub fn verify_sender_sources_unchanged(
    files: &mut [PreparedSourceFile],
) -> Result<(), StorageError> {
    for file in files {
        let expected_hash = file.metadata.blake3_hash.ok_or_else(|| {
            StorageError::ResumeMismatch(format!(
                "saved sender record for '{}' lacks whole-file digest",
                file.metadata.relative_path
            ))
        })?;
        let (actual_len, actual_hash, current_mtime_ns) =
            hash_source_file_streaming(&file.source_path).map_err(|e| {
                StorageError::ResumeMismatch(format!(
                    "source file '{}' unreadable before resume: {e}",
                    file.source_path.display()
                ))
            })?;
        if actual_len != file.metadata.size_bytes || actual_hash != expected_hash {
            return Err(StorageError::ResumeMismatch(format!(
                "source file '{}' changed since original offer (expected {} bytes, got {} bytes)",
                file.source_path.display(),
                file.metadata.size_bytes,
                actual_len
            )));
        }
        file.snapshot_mtime_unix_ns = current_mtime_ns;
    }
    Ok(())
}

/// Durable handle-pinned store for sender-side resume state records.
#[derive(Debug, Clone)]
pub struct SenderStateStore {
    state_dir: Arc<Dir>,
}

impl SenderStateStore {
    /// Opens or creates `state_dir` without following symlinks or NTFS reparse points/junctions
    /// and retains a pinned capability directory handle across all subsequent operations.
    ///
    /// # Errors
    /// Returns [`StorageError`] if `state_dir` is a symlink/reparse point or uncreatable.
    pub fn open_or_create(state_dir: impl Into<PathBuf>) -> Result<Self, StorageError> {
        let path = state_dir.into();
        let dir = open_or_create_verified_root_dir(&path)?;
        Ok(Self {
            state_dir: Arc::new(dir),
        })
    }

    /// Saves `record` atomically as `<transfer_id>.sender.cbor` with a BLAKE3 integrity envelope.
    ///
    /// # Errors
    /// Returns [`StorageError`] on serialization, validation, or I/O error.
    pub fn save(&self, record: &SenderTransferRecord) -> Result<(), StorageError> {
        validate_sender_record(record)?;
        let dir = &*self.state_dir;

        let mut payload_bytes = Vec::new();
        ciborium::into_writer(record, &mut payload_bytes)
            .map_err(|e| StorageError::ManifestCorrupt(format!("sender record encode: {e}")))?;
        let payload_blake3 = *blake3::hash(&payload_bytes).as_bytes();
        let env = SenderRecordEnvelope {
            schema_version: SENDER_STATE_VERSION,
            payload_bytes,
            payload_blake3,
        };
        let mut encoded = Vec::new();
        ciborium::into_writer(&env, &mut encoded)
            .map_err(|e| StorageError::ManifestCorrupt(format!("sender envelope encode: {e}")))?;
        if encoded.len() > MAX_MANIFEST_SIZE_BYTES {
            return Err(StorageError::ManifestTooLarge {
                actual: encoded.len(),
                max: MAX_MANIFEST_SIZE_BYTES,
            });
        }

        let name = record_filename(record.transfer_id);
        let tmp = format!("{name}.tmp");
        atomic_write_and_replace(dir, &tmp, &name, &encoded)
    }

    /// Loads and cryptographically validates `<transfer_id>.sender.cbor`.
    ///
    /// # Errors
    /// Returns [`StorageError::ResumeMismatch`] or [`StorageError::ManifestCorrupt`] if missing or tampered.
    pub fn load(&self, transfer_id: TransferId) -> Result<SenderTransferRecord, StorageError> {
        let dir = &*self.state_dir;
        let name = record_filename(transfer_id);
        if !dir.exists(&name) {
            return Err(StorageError::ResumeMismatch(format!(
                "no saved sender transfer record for {transfer_id}"
            )));
        }
        verify_child_not_reparse_or_symlink(dir, &name)?;
        let mut file = dir.open(&name)?.into_std();
        let len = file.metadata()?.len();
        if len == 0 || len > MAX_MANIFEST_SIZE_BYTES as u64 {
            return Err(StorageError::ManifestCorrupt(
                "sender transfer record size out of bounds".into(),
            ));
        }
        let mut bytes = Vec::with_capacity(len as usize);
        file.read_to_end(&mut bytes)?;

        let env: SenderRecordEnvelope = ciborium::from_reader(bytes.as_slice())
            .map_err(|e| StorageError::ManifestCorrupt(format!("corrupt sender envelope: {e}")))?;
        if env.schema_version != SENDER_STATE_VERSION {
            return Err(StorageError::ManifestCorrupt(format!(
                "unsupported sender record version {}",
                env.schema_version
            )));
        }
        if *blake3::hash(&env.payload_bytes).as_bytes() != env.payload_blake3 {
            return Err(StorageError::ManifestCorrupt(
                "sender record BLAKE3 verification failed".into(),
            ));
        }
        let record: SenderTransferRecord = ciborium::from_reader(env.payload_bytes.as_slice())
            .map_err(|e| StorageError::ManifestCorrupt(format!("corrupt sender payload: {e}")))?;
        if record.transfer_id != transfer_id {
            return Err(StorageError::ManifestCorrupt(
                "sender record transfer_id mismatch".into(),
            ));
        }
        validate_sender_record(&record)?;
        Ok(record)
    }

    /// Lists every valid saved sender record (newest first). Corrupt or foreign files are skipped
    /// so one damaged record never hides the others.
    ///
    /// # Errors
    /// Returns [`StorageError::Io`] if the state directory cannot be enumerated.
    pub fn list(&self) -> Result<Vec<SenderTransferRecord>, StorageError> {
        let mut records = Vec::new();
        for entry in self.state_dir.entries()? {
            let Ok(name) = entry?.file_name().into_string() else {
                continue;
            };
            let Some(hex) = name.strip_suffix(".sender.cbor") else {
                continue;
            };
            let Ok(transfer_id) = TransferId::from_hex(hex) else {
                continue;
            };
            if let Ok(record) = self.load(transfer_id) {
                records.push(record);
            }
        }
        records.sort_by_key(|r| std::cmp::Reverse(r.saved_at_unix_ms));
        Ok(records)
    }

    /// Removes the saved sender record cleanly upon terminal completion or cancellation.
    ///
    /// # Errors
    /// Returns [`StorageError::Io`] on removal failure (ignores missing file).
    pub fn remove(&self, transfer_id: TransferId) -> Result<(), StorageError> {
        let dir = &*self.state_dir;
        let name = record_filename(transfer_id);
        if dir.exists(&name) {
            verify_child_not_reparse_or_symlink(dir, &name)?;
            dir.remove_file(&name)?;
        }
        Ok(())
    }
}

fn validate_sender_record(record: &SenderTransferRecord) -> Result<(), StorageError> {
    if record.schema_version != SENDER_STATE_VERSION {
        return Err(StorageError::ManifestCorrupt(format!(
            "unsupported sender record version {}",
            record.schema_version
        )));
    }
    validate_chunk_size(record.chunk_size_bytes)?;
    let metas: Vec<FileMetadata> = record.files.iter().map(|f| f.metadata.clone()).collect();
    let digest = canonical_offer_digest(
        record.protocol_version,
        record.sender_device_id,
        &metas,
        record.total_size_bytes,
    )?;
    if digest != record.canonical_offer_digest {
        return Err(StorageError::ManifestCorrupt(
            "sender record canonical_offer_digest mismatch".into(),
        ));
    }
    Ok(())
}

fn record_filename(transfer_id: TransferId) -> String {
    format!("{}.sender.cbor", transfer_id.to_hex())
}

/// Returns current Unix epoch time in milliseconds.
#[must_use]
pub fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}
