//! Durable transfer storage orchestration: staging allocation, batched durability
//! checkpoints, staged chunk revalidation on resume, whole-file verification,
//! atomic finalization, and stale staging cleanup.

use std::collections::{HashMap, HashSet};
use std::fs::File;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use cap_std::fs::Dir;
use meshdrop_core::{
    validate_flat_filename, ChunkBitmap, ChunkGeometry, DeviceId, FileId, FileMetadata,
    FileResumeState, FileResumeStatus, ProtocolVersion, TransferId, TransferResourceLimits,
};
use tracing::{debug, warn};

use crate::chunk_index::{expected_chunk_index_size_bytes, ChunkHashIndexFile};
use crate::fs_safety::{
    atomic_write_and_replace, finalize_non_colliding, find_first_available_candidate,
    open_staging_data_file, try_acquire_dir_lock, verify_child_not_reparse_or_symlink,
    VerifiedDestination,
};
use crate::manifest::{
    CommitState, FileCommitStatus, TransferManifest, DEFAULT_STAGING_TTL_MS, MANIFEST_FILENAME,
    MANIFEST_LOCK_FILENAME, MANIFEST_TMP_FILENAME,
};
use crate::StorageError;

/// Fixed 64 KiB buffer used when streaming staged files for whole-file verification
/// and resume chunk revalidation so memory stays O(1) relative to file size.
const VERIFY_STREAM_BUFFER_BYTES: usize = 64 * 1024;

/// Default batch size (chunks written between `sync_all()` + manifest checkpoints).
pub const DEFAULT_DURABILITY_CHECKPOINT_CHUNKS: usize = 16;

/// Default minimum disk headroom preserved beyond transfer size (16 MiB).
pub const DEFAULT_DISK_HEADROOM_BYTES: u64 = 16 * 1024 * 1024;

/// Deterministic crash/interruption points used to verify durability and recovery invariants.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FaultPoint {
    /// Fail after chunk verification, before writing chunk bytes to staging file.
    BeforeChunkWrite,
    /// Fail after writing chunk bytes to staging file, before `sync_all()`.
    BeforeFileSync,
    /// Fail after `sync_all()`, before writing `manifest.cbor.tmp`.
    BeforeManifestWrite,
    /// Fail after writing `manifest.cbor.tmp`, before atomic replacement of `manifest.cbor`.
    DuringManifestReplace,
    /// Fail after persisting `CommitState::Verifying` before transitioning to `Committing`.
    AfterEnteringVerifying,
    /// Fail after persisting `CommitState::Committing` before finalizing files.
    AfterEnteringCommitting,
    /// Fail before whole-file BLAKE3 verification on staging file.
    BeforeWholeFileVerify,
    /// Fail after whole-file verification, before atomic destination commit.
    BeforeFileFinalize,
    /// Fail after destination commit, before updating manifest to `Finalized`.
    AfterFileFinalizeBeforeManifestUpdate,
    /// Fail after all files `Finalized` before persisting `CommitState::Committed`.
    BeforeFinalCommitUpdate,
}

/// Configuration for [`StorageManager`].
#[derive(Debug, Clone)]
pub struct StorageConfig {
    /// Receiver-selected destination root directory.
    pub dest_root: PathBuf,
    /// Resource limits enforced on staging quota, manifest size, and concurrency.
    pub limits: TransferResourceLimits,
    /// Number of verified chunks batched before forcing `sync_all()` + manifest persistence.
    pub durability_checkpoint_chunks: usize,
    /// Minimum free bytes preserved above transfer remaining size.
    pub disk_space_headroom_bytes: u64,
    /// Retention TTL for paused/incomplete manifests in milliseconds.
    pub staging_ttl_ms: u64,
}

impl StorageConfig {
    /// Creates a production-default [`StorageConfig`] rooted at `dest_root`.
    #[must_use]
    pub fn new(dest_root: impl Into<PathBuf>) -> Self {
        Self {
            dest_root: dest_root.into(),
            limits: TransferResourceLimits::default(),
            durability_checkpoint_chunks: DEFAULT_DURABILITY_CHECKPOINT_CHUNKS,
            disk_space_headroom_bytes: DEFAULT_DISK_HEADROOM_BYTES,
            staging_ttl_ms: DEFAULT_STAGING_TTL_MS,
        }
    }
}

/// Result returned when cleaning up expired or committed staging directories.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct CleanupReport {
    /// Directories removed due to completion, cancellation, or expiration.
    pub removed_dirs: usize,
    /// Directories left untouched because they remain active/resumable or locked.
    pub retained_dirs: usize,
    /// Directories removed because their manifest was unreadable/corrupt and unlocked.
    pub quarantined_corrupt_dirs: usize,
}

/// Current staging footprint measured across `.meshdrop-staging`.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct StagingUsage {
    /// Total staged bytes reserved across all incomplete transfers.
    pub aggregate_reserved_bytes: u64,
    /// Total staged bytes reserved for a specific authenticated peer.
    pub peer_reserved_bytes: u64,
}

/// Durable progress snapshot returned after a checkpoint commits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DurableProgressSnapshot {
    /// Canonical file ID most recently updated (or `FileId(0)` for summary snapshots).
    pub file_id: FileId,
    /// Durably verified chunks for `file_id`.
    pub file_verified_chunks: u64,
    /// Durably verified bytes for `file_id`.
    pub file_verified_bytes: u64,
    /// Aggregate durably verified chunks across all files in this transfer.
    pub total_verified_chunks: u64,
    /// Aggregate durably verified bytes across all files in this transfer.
    pub total_verified_bytes: u64,
}

/// Metadata returned when a single file finishes whole-file BLAKE3 check and atomic finalization.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FinalizedFileInfo {
    /// Canonical file identifier.
    pub file_id: FileId,
    /// Actual non-colliding filename committed inside destination directory.
    pub finalized_filename: String,
    /// Full filesystem path inside destination directory.
    pub final_path: PathBuf,
    /// Exact verified byte length.
    pub size_bytes: u64,
    /// Verified whole-file BLAKE3 digest.
    pub blake3_hash: [u8; 32],
}

/// Outcome of probing `.meshdrop-staging/<transfer_id>/` for a [`TransferResumeRequest`].
pub enum ResumeInspection {
    /// Durable state validated and re-verified; ready to send missing chunks only.
    Ready(Box<TransferStorageSession>),
    /// Cannot resume (missing, expired, fatal state, mismatched peer/digest, or corrupt manifest).
    Rejected {
        /// Human-readable reason returned in `TransferResumeResponse`.
        reason: String,
        /// Whether existing partial state was quarantined/corrupt.
        was_corrupt: bool,
    },
}

struct PendingChunk {
    file_id: FileId,
    chunk_index: u64,
    chunk_blake3: [u8; 32],
}

#[derive(Default)]
struct QuotaCoordinator {
    pending: HashMap<TransferId, (DeviceId, u64)>,
}

/// RAII staging quota reservation held between offer preflight/approval and
/// durable manifest creation inside `.meshdrop-staging`.
pub struct PendingQuotaGuard {
    transfer_id: TransferId,
    quota: Arc<Mutex<QuotaCoordinator>>,
    armed: bool,
}

impl Drop for PendingQuotaGuard {
    fn drop(&mut self) {
        if self.armed {
            let mut guard = self
                .quota
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.pending.remove(&self.transfer_id);
        }
    }
}

/// Owns destination containment, staging quota enforcement, disk-space validation,
/// and per-transfer session creation/resume recovery.
pub struct StorageManager {
    config: StorageConfig,
    quota: Arc<Mutex<QuotaCoordinator>>,
}

impl StorageManager {
    /// Validates and initializes the receiver destination root and `.meshdrop-staging/`.
    ///
    /// # Errors
    /// Returns [`StorageError`] if `dest_root` or `.meshdrop-staging` is unsafe or uncreatable.
    pub fn open(config: StorageConfig) -> Result<Self, StorageError> {
        let _verified = VerifiedDestination::open_or_create(&config.dest_root)?;
        Ok(Self {
            config,
            quota: Arc::new(Mutex::new(QuotaCoordinator::default())),
        })
    }

    /// Returns a reference to this manager's configuration.
    #[must_use]
    pub const fn config(&self) -> &StorageConfig {
        &self.config
    }

    /// Queries estimated available space in bytes on the destination volume.
    ///
    /// # Errors
    /// Returns [`StorageError::Io`] or [`StorageError::UnsafePath`].
    pub fn available_disk_space(&self) -> Result<u64, StorageError> {
        let dest = VerifiedDestination::open_or_create(&self.config.dest_root)?;
        dest.available_space_bytes()
    }

    /// Sweeps `.meshdrop-staging/` removing `Committed`, `Cancelled`, expired, and unlocked corrupt entries.
    ///
    /// # Errors
    /// Returns [`StorageError`] if scanning staging root fails.
    pub fn cleanup_stale_transfers(&self) -> Result<CleanupReport, StorageError> {
        let dest = VerifiedDestination::open_or_create(&self.config.dest_root)?;
        let now_ms = current_unix_ms();
        let mut report = CleanupReport::default();

        for entry_res in dest.staging_root().entries()? {
            let entry = entry_res?;
            let name_os = entry.file_name();
            let Some(name) = name_os.to_str() else {
                continue;
            };
            let Ok(tid) = TransferId::from_hex(name) else {
                continue;
            };
            let Ok(Some(tdir)) = dest.open_existing_transfer_dir(tid) else {
                continue;
            };
            let Ok(lock) = try_acquire_dir_lock(&tdir, MANIFEST_LOCK_FILENAME, tid) else {
                report.retained_dirs += 1;
                continue;
            };

            let manifest_res =
                load_manifest_bounded(&tdir, self.config.limits.max_manifest_size_bytes);
            let remove = match manifest_res {
                Ok(manifest) => {
                    matches!(
                        manifest.commit_state,
                        CommitState::Committed | CommitState::Cancelled
                    ) || now_ms > manifest.expires_at_unix_ms
                }
                Err(_) => {
                    report.quarantined_corrupt_dirs += 1;
                    true
                }
            };

            drop(lock);
            drop(tdir);
            if remove {
                if dest.remove_transfer_dir(tid).is_ok() {
                    report.removed_dirs += 1;
                } else {
                    report.retained_dirs += 1;
                }
            } else {
                report.retained_dirs += 1;
            }
        }

        Ok(report)
    }

    /// Computes staging quota usage across incomplete transfers in `.meshdrop-staging/`
    /// plus active in-memory pending reservations.
    ///
    /// # Errors
    /// Returns [`StorageError`] if destination verification fails.
    pub fn staging_usage(&self, peer_id: Option<DeviceId>) -> Result<StagingUsage, StorageError> {
        let dest = VerifiedDestination::open_or_create(&self.config.dest_root)?;
        let quota_guard = self
            .quota
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        self.staging_usage_unlocked(&dest, &quota_guard, peer_id, None)
    }

    fn staging_usage_unlocked(
        &self,
        dest: &VerifiedDestination,
        quota: &QuotaCoordinator,
        peer_id: Option<DeviceId>,
        exclude_transfer_id: Option<TransferId>,
    ) -> Result<StagingUsage, StorageError> {
        let mut usage = StagingUsage::default();
        let now_ms = current_unix_ms();

        for entry_res in dest.staging_root().entries()? {
            let entry = entry_res?;
            let name_os = entry.file_name();
            let Some(name) = name_os.to_str() else {
                continue;
            };
            let Ok(tid) = TransferId::from_hex(name) else {
                continue;
            };
            if Some(tid) == exclude_transfer_id {
                continue;
            }
            let Ok(Some(tdir)) = dest.open_existing_transfer_dir(tid) else {
                continue;
            };
            if let Ok(manifest) =
                load_manifest_bounded(&tdir, self.config.limits.max_manifest_size_bytes)
            {
                if !matches!(
                    manifest.commit_state,
                    CommitState::Committed | CommitState::Cancelled
                ) && now_ms <= manifest.expires_at_unix_ms
                {
                    usage.aggregate_reserved_bytes = usage
                        .aggregate_reserved_bytes
                        .saturating_add(manifest.total_size_bytes);
                    if Some(manifest.authenticated_peer_id) == peer_id {
                        usage.peer_reserved_bytes = usage
                            .peer_reserved_bytes
                            .saturating_add(manifest.total_size_bytes);
                    }
                }
            }
        }

        for (tid, (res_peer, res_bytes)) in &quota.pending {
            if Some(*tid) == exclude_transfer_id {
                continue;
            }
            usage.aggregate_reserved_bytes =
                usage.aggregate_reserved_bytes.saturating_add(*res_bytes);
            if Some(*res_peer) == peer_id {
                usage.peer_reserved_bytes = usage.peer_reserved_bytes.saturating_add(*res_bytes);
            }
        }

        Ok(usage)
    }

    /// Performs early quota, flat-filename, digest, manifest-size, and disk-space validation
    /// for an incoming Phase 2 `TransferOffer` BEFORE prompting the user for approval.
    ///
    /// Prefer [`StorageManager::preflight_and_reserve_offer`] when holding a pending offer across
    /// interactive approval so concurrent incoming offers cannot double-spend available quota.
    ///
    /// # Errors
    /// Returns [`StorageError`] if offer fails validation, quotas, manifest bounds, or disk space limits.
    pub fn preflight_check_offer(
        &self,
        authenticated_peer_id: DeviceId,
        files: &[FileMetadata],
        total_size_bytes: u64,
        chunk_size_bytes: u32,
    ) -> Result<(), StorageError> {
        let tid = TransferId::new_random()?;
        let _guard = self.preflight_and_reserve_offer(
            tid,
            authenticated_peer_id,
            files,
            total_size_bytes,
            chunk_size_bytes,
        )?;
        Ok(())
    }

    /// Validates filenames, digests, exact manifest encoding size, quotas, and available disk space
    /// atomically under the staging quota lock and reserves pending capacity until converted to a
    /// live session via [`StorageManager::create_transfer_session_with_reservation`] or dropped.
    ///
    /// # Errors
    /// Returns [`StorageError`] on validation, manifest size, quota, or disk-space failure.
    pub fn preflight_and_reserve_offer(
        &self,
        transfer_id: TransferId,
        authenticated_peer_id: DeviceId,
        files: &[FileMetadata],
        total_size_bytes: u64,
        chunk_size_bytes: u32,
    ) -> Result<PendingQuotaGuard, StorageError> {
        let now_ms = current_unix_ms();
        let manifest = TransferManifest::from_offer(
            transfer_id,
            authenticated_peer_id,
            ProtocolVersion::V1_1,
            files,
            total_size_bytes,
            chunk_size_bytes,
            now_ms,
        )?;
        let _encoded = manifest.encode_envelope(self.config.limits.max_manifest_size_bytes)?;
        let sidecar_bytes: u64 = manifest
            .files
            .iter()
            .map(|f| expected_chunk_index_size_bytes(f.chunk_count))
            .sum();

        let dest = VerifiedDestination::open_or_create(&self.config.dest_root)?;
        let mut quota_guard = self
            .quota
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let usage =
            self.staging_usage_unlocked(&dest, &quota_guard, Some(authenticated_peer_id), None)?;
        self.check_quotas_and_disk(&dest, &usage, total_size_bytes, sidecar_bytes)?;

        quota_guard
            .pending
            .insert(transfer_id, (authenticated_peer_id, total_size_bytes));
        Ok(PendingQuotaGuard {
            transfer_id,
            quota: Arc::clone(&self.quota),
            armed: true,
        })
    }

    fn check_quotas_and_disk(
        &self,
        dest: &VerifiedDestination,
        usage: &StagingUsage,
        total_size_bytes: u64,
        sidecar_bytes: u64,
    ) -> Result<(), StorageError> {
        let new_peer = usage
            .peer_reserved_bytes
            .checked_add(total_size_bytes)
            .ok_or(StorageError::StagingQuotaExceeded {
                kind: "per-peer",
                used_bytes: usage.peer_reserved_bytes,
                requested_bytes: total_size_bytes,
                limit_bytes: self.config.limits.max_per_peer_staging_bytes,
            })?;
        if new_peer > self.config.limits.max_per_peer_staging_bytes {
            return Err(StorageError::StagingQuotaExceeded {
                kind: "per-peer",
                used_bytes: usage.peer_reserved_bytes,
                requested_bytes: total_size_bytes,
                limit_bytes: self.config.limits.max_per_peer_staging_bytes,
            });
        }
        let new_agg = usage
            .aggregate_reserved_bytes
            .checked_add(total_size_bytes)
            .ok_or(StorageError::StagingQuotaExceeded {
                kind: "aggregate",
                used_bytes: usage.aggregate_reserved_bytes,
                requested_bytes: total_size_bytes,
                limit_bytes: self.config.limits.max_aggregate_staging_bytes,
            })?;
        if new_agg > self.config.limits.max_aggregate_staging_bytes {
            return Err(StorageError::StagingQuotaExceeded {
                kind: "aggregate",
                used_bytes: usage.aggregate_reserved_bytes,
                requested_bytes: total_size_bytes,
                limit_bytes: self.config.limits.max_aggregate_staging_bytes,
            });
        }

        let available = dest.available_space_bytes()?;
        let required = total_size_bytes
            .saturating_add(sidecar_bytes)
            .saturating_add(self.config.limits.max_manifest_size_bytes as u64)
            .saturating_add(self.config.disk_space_headroom_bytes);
        if available < required {
            return Err(StorageError::InsufficientDiskSpace {
                available_bytes: available,
                required_bytes: required,
            });
        }
        Ok(())
    }

    /// Validates disk space, staging quotas, flat filenames, whole-file hashes, and manifest limits,
    /// then creates and persists a fresh [`TransferStorageSession`].
    ///
    /// # Errors
    /// Returns [`StorageError`] on validation, quota, disk space, lock, or I/O failure.
    pub fn create_transfer_session(
        &self,
        transfer_id: TransferId,
        authenticated_peer_id: DeviceId,
        protocol_version: ProtocolVersion,
        files: &[FileMetadata],
        total_size_bytes: u64,
        chunk_size_bytes: u32,
    ) -> Result<TransferStorageSession, StorageError> {
        self.create_transfer_session_with_reservation(
            transfer_id,
            authenticated_peer_id,
            protocol_version,
            files,
            total_size_bytes,
            chunk_size_bytes,
            None,
        )
    }

    /// Atomically converts an optional [`PendingQuotaGuard`] (or performs a fresh serialized check)
    /// into a locked, persisted [`TransferStorageSession`] without any quota TOCTOU gap.
    ///
    /// # Errors
    /// Returns [`StorageError`] on validation, quota, disk space, lock, or I/O failure.
    #[allow(clippy::too_many_arguments)]
    pub fn create_transfer_session_with_reservation(
        &self,
        transfer_id: TransferId,
        authenticated_peer_id: DeviceId,
        protocol_version: ProtocolVersion,
        files: &[FileMetadata],
        total_size_bytes: u64,
        chunk_size_bytes: u32,
        mut reservation: Option<PendingQuotaGuard>,
    ) -> Result<TransferStorageSession, StorageError> {
        for file in files {
            validate_flat_filename(&file.relative_path)?;
        }

        let now_ms = current_unix_ms();
        let mut manifest = TransferManifest::from_offer(
            transfer_id,
            authenticated_peer_id,
            protocol_version,
            files,
            total_size_bytes,
            chunk_size_bytes,
            now_ms,
        )?;
        manifest.expires_at_unix_ms = now_ms.saturating_add(self.config.staging_ttl_ms);

        let encoded = manifest.encode_envelope(self.config.limits.max_manifest_size_bytes)?;
        let sidecar_bytes: u64 = manifest
            .files
            .iter()
            .map(|f| expected_chunk_index_size_bytes(f.chunk_count))
            .sum();

        let dest = VerifiedDestination::open_or_create(&self.config.dest_root)?;
        let mut quota_guard = self
            .quota
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let usage = self.staging_usage_unlocked(
            &dest,
            &quota_guard,
            Some(authenticated_peer_id),
            Some(transfer_id),
        )?;
        self.check_quotas_and_disk(&dest, &usage, total_size_bytes, sidecar_bytes)?;

        let transfer_dir = dest.open_or_create_transfer_dir(transfer_id)?;
        let lock_file = try_acquire_dir_lock(&transfer_dir, MANIFEST_LOCK_FILENAME, transfer_id)?;

        // If an idempotent matching manifest already exists from this exact peer & digest,
        // reload and revalidate instead of clobbering progress.
        if transfer_dir.exists(MANIFEST_FILENAME) {
            if let Ok(existing) =
                load_manifest_bounded(&transfer_dir, self.config.limits.max_manifest_size_bytes)
            {
                if existing.authenticated_peer_id == authenticated_peer_id
                    && existing.canonical_offer_digest == manifest.canonical_offer_digest
                    && existing.chunk_size_bytes == chunk_size_bytes
                    && existing.commit_state.is_resumable()
                {
                    if let Some(ref mut g) = reservation {
                        quota_guard.pending.remove(&g.transfer_id);
                        g.armed = false;
                    }
                    drop(quota_guard);
                    let mut session = TransferStorageSession::from_loaded(
                        self.config.clone(),
                        dest,
                        transfer_dir,
                        lock_file,
                        existing,
                    )?;
                    session.revalidate_staged_data()?;
                    return Ok(session);
                }
            }
        }

        atomic_write_and_replace(
            &transfer_dir,
            MANIFEST_TMP_FILENAME,
            MANIFEST_FILENAME,
            &encoded,
        )?;
        if let Some(ref mut g) = reservation {
            quota_guard.pending.remove(&g.transfer_id);
            g.armed = false;
        }
        drop(quota_guard);

        TransferStorageSession::from_loaded(
            self.config.clone(),
            dest,
            transfer_dir,
            lock_file,
            manifest,
        )
    }

    /// Inspects existing staging state for `(transfer_id, peer_id, canonical_offer_digest)`,
    /// strictly verifying manifest integrity, identity binding, and staged chunk hashes on disk.
    ///
    /// Corrupt or expired manifests fail safely and are quarantined/removed so corrupted state
    /// can never be resumed blindly.
    ///
    /// # Errors
    /// Returns [`StorageError::TransferLocked`] if another active task holds the lock, or
    /// [`StorageError::Io`] on destination errors.
    pub fn open_for_resume(
        &self,
        transfer_id: TransferId,
        authenticated_peer_id: DeviceId,
        canonical_offer_digest: [u8; 32],
        protocol_version: ProtocolVersion,
    ) -> Result<ResumeInspection, StorageError> {
        let dest = VerifiedDestination::open_or_create(&self.config.dest_root)?;
        let Some(transfer_dir) = dest.open_existing_transfer_dir(transfer_id)? else {
            return Ok(ResumeInspection::Rejected {
                reason: "transfer staging state not found".to_string(),
                was_corrupt: false,
            });
        };

        let lock_file = try_acquire_dir_lock(&transfer_dir, MANIFEST_LOCK_FILENAME, transfer_id)?;
        let manifest = match load_manifest_bounded(
            &transfer_dir,
            self.config.limits.max_manifest_size_bytes,
        ) {
            Ok(m) => m,
            Err(err) => {
                warn!(transfer_id = %transfer_id, error = %err, "Quarantining corrupt staging manifest");
                drop(lock_file);
                drop(transfer_dir);
                let _ = dest.remove_transfer_dir(transfer_id);
                return Ok(ResumeInspection::Rejected {
                    reason: format!("manifest corrupt or unreadable: {err}"),
                    was_corrupt: true,
                });
            }
        };

        if manifest.authenticated_peer_id != authenticated_peer_id {
            return Ok(ResumeInspection::Rejected {
                reason: "authenticated peer DeviceId does not match manifest".to_string(),
                was_corrupt: false,
            });
        }
        if manifest.canonical_offer_digest != canonical_offer_digest {
            return Ok(ResumeInspection::Rejected {
                reason: "canonical offer digest does not match manifest".to_string(),
                was_corrupt: false,
            });
        }
        if manifest.protocol_version != protocol_version {
            return Ok(ResumeInspection::Rejected {
                reason: "protocol version does not match manifest".to_string(),
                was_corrupt: false,
            });
        }

        let now_ms = current_unix_ms();
        if now_ms > manifest.expires_at_unix_ms {
            drop(lock_file);
            drop(transfer_dir);
            let _ = dest.remove_transfer_dir(transfer_id);
            return Ok(ResumeInspection::Rejected {
                reason: "staged transfer manifest expired".to_string(),
                was_corrupt: false,
            });
        }

        if !manifest.commit_state.is_resumable() {
            return Ok(ResumeInspection::Rejected {
                reason: format!(
                    "transfer state {:?} is not resumable",
                    manifest.commit_state
                ),
                was_corrupt: false,
            });
        }

        let mut session = TransferStorageSession::from_loaded(
            self.config.clone(),
            dest,
            transfer_dir,
            lock_file,
            manifest,
        )?;
        if let Err(err) = session.revalidate_staged_data() {
            if matches!(err, StorageError::ManifestCorrupt(_)) {
                warn!(
                    transfer_id = %transfer_id,
                    error = %err,
                    "Quarantining staging directory with corrupt or missing chunk index sidecar"
                );
                drop(session);
                if let Ok(clean_dest) = VerifiedDestination::open_or_create(&self.config.dest_root)
                {
                    let _ = clean_dest.remove_transfer_dir(transfer_id);
                }
                return Ok(ResumeInspection::Rejected {
                    reason: format!("staged metadata or sidecar corrupt: {err}"),
                    was_corrupt: true,
                });
            }
            return Err(err);
        }

        // Check remaining disk space required for missing bytes
        let remaining_bytes = session
            .manifest
            .total_size_bytes
            .saturating_sub(session.total_verified_bytes()?);
        let available = session.dest.available_space_bytes()?;
        let required = remaining_bytes.saturating_add(self.config.disk_space_headroom_bytes);
        if available < required {
            return Err(StorageError::InsufficientDiskSpace {
                available_bytes: available,
                required_bytes: required,
            });
        }

        session.manifest.commit_state = CommitState::Active;
        session.persist_manifest()?;
        Ok(ResumeInspection::Ready(Box::new(session)))
    }
}

/// Active per-transfer durable storage handle holding an exclusive advisory lock on
/// `manifest.lock` and owning staged partial files + batched durability checkpoints.
pub struct TransferStorageSession {
    config: StorageConfig,
    dest: VerifiedDestination,
    transfer_dir: Option<Dir>,
    lock_file: Option<File>,
    manifest: TransferManifest,
    bitmaps: Vec<ChunkBitmap>,
    geometries: Vec<ChunkGeometry>,
    open_staging_files: HashMap<FileId, File>,
    open_chunk_indices: HashMap<FileId, ChunkHashIndexFile>,
    pending_chunks: Vec<PendingChunk>,
    dirty_files: HashSet<FileId>,
    fault_point: Option<FaultPoint>,
    fault_file_id: Option<FileId>,
}

impl TransferStorageSession {
    fn from_loaded(
        config: StorageConfig,
        dest: VerifiedDestination,
        transfer_dir: Dir,
        lock_file: File,
        manifest: TransferManifest,
    ) -> Result<Self, StorageError> {
        let mut bitmaps = Vec::with_capacity(manifest.files.len());
        let mut geometries = Vec::with_capacity(manifest.files.len());
        for entry in &manifest.files {
            geometries.push(entry.geometry(manifest.chunk_size_bytes)?);
            bitmaps.push(entry.bitmap()?);
        }
        Ok(Self {
            config,
            dest,
            transfer_dir: Some(transfer_dir),
            lock_file: Some(lock_file),
            manifest,
            bitmaps,
            geometries,
            open_staging_files: HashMap::new(),
            open_chunk_indices: HashMap::new(),
            pending_chunks: Vec::new(),
            dirty_files: HashSet::new(),
            fault_point: None,
            fault_file_id: None,
        })
    }

    fn dir(&self) -> Result<&Dir, StorageError> {
        self.transfer_dir
            .as_ref()
            .ok_or_else(|| StorageError::CommitFailed("transfer staging handle closed".into()))
    }

    /// Arms a deterministic fault-injection boundary across all files for crash-recovery testing.
    pub fn set_fault_point(&mut self, fault: Option<FaultPoint>) {
        self.fault_point = fault;
        self.fault_file_id = None;
    }

    /// Arms a deterministic fault-injection boundary scoped to a specific canonical `FileId`
    /// (or all files when `file_id` is `None`).
    pub fn set_fault_point_for_file(&mut self, fault: Option<FaultPoint>, file_id: Option<FileId>) {
        self.fault_point = fault;
        self.fault_file_id = file_id;
    }

    /// Returns an immutable view of the underlying [`TransferManifest`].
    #[must_use]
    pub const fn manifest(&self) -> &TransferManifest {
        &self.manifest
    }

    /// Returns the [`ChunkGeometry`] for `file_id`.
    ///
    /// # Errors
    /// Returns [`StorageError::OfferValidation`] if `file_id` is out of range.
    pub fn file_geometry(&self, file_id: FileId) -> Result<ChunkGeometry, StorageError> {
        self.geometries
            .get(file_id.as_u32() as usize)
            .copied()
            .ok_or_else(|| StorageError::OfferValidation(format!("unknown file_id {file_id}")))
    }

    /// Returns the durable verified [`ChunkBitmap`] for `file_id`.
    ///
    /// # Errors
    /// Returns [`StorageError::OfferValidation`] if `file_id` is out of range.
    pub fn file_bitmap(&self, file_id: FileId) -> Result<&ChunkBitmap, StorageError> {
        self.bitmaps
            .get(file_id.as_u32() as usize)
            .ok_or_else(|| StorageError::OfferValidation(format!("unknown file_id {file_id}")))
    }

    /// Builds protocol [`FileResumeState`] entries reflecting durably verified bitmaps.
    ///
    /// # Errors
    /// Returns [`StorageError`] if verified byte computation fails.
    pub fn resume_states(&self) -> Result<Vec<FileResumeState>, StorageError> {
        let mut out = Vec::with_capacity(self.manifest.files.len());
        for (idx, entry) in self.manifest.files.iter().enumerate() {
            let bm = &self.bitmaps[idx];
            let geom = &self.geometries[idx];
            let verified_bytes = if entry.status == FileCommitStatus::Finalized {
                entry.size_bytes
            } else {
                bm.verified_bytes(geom)?
            };
            let status = match entry.status {
                FileCommitStatus::Finalized => FileResumeStatus::Completed,
                FileCommitStatus::Partial | FileCommitStatus::Verifying
                    if bm.verified_count() > 0 =>
                {
                    FileResumeStatus::Partial
                }
                _ => FileResumeStatus::Pending,
            };
            out.push(FileResumeState {
                file_id: entry.file_id,
                chunk_count: entry.chunk_count,
                verified_bitmap: bm.as_bytes().to_vec(),
                verified_bytes,
                status,
            });
        }
        Ok(out)
    }

    /// Total durably verified bytes across all files in this transfer.
    ///
    /// # Errors
    /// Returns [`StorageError`] on arithmetic or geometry failure.
    pub fn total_verified_bytes(&self) -> Result<u64, StorageError> {
        let mut total: u64 = 0;
        for (idx, entry) in self.manifest.files.iter().enumerate() {
            let file_bytes = if entry.status == FileCommitStatus::Finalized {
                entry.size_bytes
            } else {
                self.bitmaps[idx].verified_bytes(&self.geometries[idx])?
            };
            total = total.saturating_add(file_bytes);
        }
        Ok(total)
    }

    /// Validates, hashes, and writes a single chunk into its staging file at `offset_bytes`.
    ///
    /// Chunks are NOT recorded as durably verified inside `manifest.cbor` until a durability
    /// checkpoint executes (`durability_checkpoint_chunks` threshold or explicit [`commit_checkpoint`]).
    ///
    /// # Errors
    /// Returns [`StorageError`] on geometry mismatch, duplicate chunk, BLAKE3 mismatch, I/O error,
    /// or injected test fault.
    pub fn write_verified_chunk(
        &mut self,
        file_id: FileId,
        chunk_index: u64,
        offset_bytes: u64,
        chunk_blake3: [u8; 32],
        payload: &[u8],
    ) -> Result<Option<DurableProgressSnapshot>, StorageError> {
        let idx = file_id.as_u32() as usize;
        let entry =
            self.manifest.files.get(idx).ok_or_else(|| {
                StorageError::OfferValidation(format!("unknown file_id {file_id}"))
            })?;
        if entry.status == FileCommitStatus::Finalized {
            return Err(StorageError::DuplicateChunk {
                file_id,
                chunk_index,
            });
        }
        if self.bitmaps[idx].get(chunk_index)?
            || self
                .pending_chunks
                .iter()
                .any(|p| p.file_id == file_id && p.chunk_index == chunk_index)
        {
            return Err(StorageError::DuplicateChunk {
                file_id,
                chunk_index,
            });
        }

        let payload_len = u32::try_from(payload.len())
            .map_err(|_| StorageError::OfferValidation("chunk payload exceeds u32".into()))?;
        self.geometries[idx].validate_chunk(chunk_index, offset_bytes, payload_len)?;

        let actual_hash = *blake3::hash(payload).as_bytes();
        if actual_hash != chunk_blake3 {
            return Err(StorageError::ChunkVerificationFailed {
                file_id,
                chunk_index,
            });
        }

        self.check_fault(
            FaultPoint::BeforeChunkWrite,
            "BeforeChunkWrite",
            Some(file_id),
        )?;

        let staging_name = entry.staging_filename.clone();
        if !self.open_staging_files.contains_key(&file_id) {
            let file = open_staging_data_file(self.dir()?, &staging_name, true)?;
            self.open_staging_files.insert(file_id, file);
        }
        if let Some(file) = self.open_staging_files.get_mut(&file_id) {
            file.seek(SeekFrom::Start(offset_bytes))?;
            file.write_all(payload)?;
        }

        self.pending_chunks.push(PendingChunk {
            file_id,
            chunk_index,
            chunk_blake3,
        });
        self.dirty_files.insert(file_id);

        let threshold = self.config.durability_checkpoint_chunks.max(1);
        if self.pending_chunks.len() >= threshold {
            let snap = self.commit_checkpoint(file_id)?;
            Ok(Some(snap))
        } else {
            Ok(None)
        }
    }

    /// Synchronizes all dirty staging files and chunk hash sidecars, commits pending verified
    /// chunks into manifest bitmaps, and atomically replaces `manifest.cbor`.
    ///
    /// # Errors
    /// Returns [`StorageError`] on `sync_all`, sidecar write, manifest persistence, or injected fault.
    pub fn commit_checkpoint(
        &mut self,
        report_file_id: FileId,
    ) -> Result<DurableProgressSnapshot, StorageError> {
        if !self.pending_chunks.is_empty() {
            self.check_fault(FaultPoint::BeforeFileSync, "BeforeFileSync", None)?;

            let dirty: Vec<FileId> = self.dirty_files.drain().collect();
            for &fid in &dirty {
                if let Some(file) = self.open_staging_files.get_mut(&fid) {
                    file.sync_all()?;
                }
            }

            let tid = self.manifest.transfer_id;
            let offer_digest = self.manifest.canonical_offer_digest;
            for chunk in &self.pending_chunks {
                let cidx_num = chunk.file_id.as_u32() as usize;
                let idx_filename = self.manifest.files[cidx_num].chunk_index_filename.clone();
                let expected_chunks = self.manifest.files[cidx_num].chunk_count;
                if !self.open_chunk_indices.contains_key(&chunk.file_id) {
                    let opened = ChunkHashIndexFile::open_or_create(
                        self.dir()?,
                        &idx_filename,
                        expected_chunks,
                    )?;
                    self.open_chunk_indices.insert(chunk.file_id, opened);
                }
                if let Some(idx_file) = self.open_chunk_indices.get_mut(&chunk.file_id) {
                    idx_file.write_entry(
                        tid,
                        &offer_digest,
                        chunk.file_id,
                        chunk.chunk_index,
                        &chunk.chunk_blake3,
                    )?;
                }
            }
            for &fid in &dirty {
                if let Some(idx_file) = self.open_chunk_indices.get(&fid) {
                    idx_file.sync_all()?;
                }
            }

            self.check_fault(FaultPoint::BeforeManifestWrite, "BeforeManifestWrite", None)?;

            let mut touched = HashMap::<usize, (ChunkBitmap, FileCommitStatus)>::new();
            for chunk in &self.pending_chunks {
                let idx = chunk.file_id.as_u32() as usize;
                touched.entry(idx).or_insert_with(|| {
                    (self.bitmaps[idx].clone(), self.manifest.files[idx].status)
                });
                let _ = self.bitmaps[idx].mark_verified(chunk.chunk_index)?;
                let entry = &mut self.manifest.files[idx];
                entry.verified_bitmap = self.bitmaps[idx].as_bytes().to_vec();
                if entry.status == FileCommitStatus::Pending {
                    entry.status = FileCommitStatus::Partial;
                }
            }

            let prev_updated = self.manifest.last_updated_unix_ms;
            self.manifest.last_updated_unix_ms = current_unix_ms();
            if let Err(err) = self.persist_manifest() {
                for (idx, (prev_bm, prev_status)) in touched {
                    self.manifest.files[idx].verified_bitmap = prev_bm.as_bytes().to_vec();
                    self.manifest.files[idx].status = prev_status;
                    self.bitmaps[idx] = prev_bm;
                }
                self.manifest.last_updated_unix_ms = prev_updated;
                return Err(err);
            }
            self.pending_chunks.clear();
        }

        let r_idx = report_file_id.as_u32() as usize;
        let (file_verified_chunks, file_verified_bytes) = if r_idx < self.manifest.files.len() {
            let bm = &self.bitmaps[r_idx];
            let geom = &self.geometries[r_idx];
            let bytes = if self.manifest.files[r_idx].status == FileCommitStatus::Finalized {
                self.manifest.files[r_idx].size_bytes
            } else {
                bm.verified_bytes(geom)?
            };
            (bm.verified_count(), bytes)
        } else {
            (0, 0)
        };
        let total_verified_chunks: u64 = self.bitmaps.iter().map(ChunkBitmap::verified_count).sum();
        let total_verified_bytes = self.total_verified_bytes()?;

        Ok(DurableProgressSnapshot {
            file_id: report_file_id,
            file_verified_chunks,
            file_verified_bytes,
            total_verified_chunks,
            total_verified_bytes,
        })
    }

    /// Discards any uncommitted in-memory batch (staging file bytes remain unindexed until overwritten on resume).
    pub fn discard_uncommitted(&mut self) {
        self.pending_chunks.clear();
        self.dirty_files.clear();
    }

    /// Verifies all chunks of `file_id` are complete, recomputes the whole-file BLAKE3 digest in `O(1)`
    /// memory against `TransferOffer`, syncs and closes staging handles, and atomically publishes it
    /// to a non-colliding path inside `dest_root`.
    ///
    /// # Errors
    /// Returns [`StorageError`] on incomplete chunks, whole-file hash mismatch, unsafe path,
    /// finalization failure, or injected fault.
    pub fn verify_and_finalize_file(
        &mut self,
        file_id: FileId,
    ) -> Result<FinalizedFileInfo, StorageError> {
        let idx = file_id.as_u32() as usize;
        if idx >= self.manifest.files.len() {
            return Err(StorageError::OfferValidation(format!(
                "unknown file_id {file_id}"
            )));
        }

        let _ = self.commit_checkpoint(file_id)?;

        let expected_size = self.manifest.files[idx].size_bytes;
        let expected_digest = self.manifest.files[idx].expected_whole_blake3;

        if self.manifest.files[idx].status == FileCommitStatus::Finalized {
            let existing_name = self.manifest.files[idx]
                .finalized_filename
                .clone()
                .ok_or_else(|| {
                    StorageError::CommitFailed(format!(
                        "finalized file {file_id} missing destination filename in manifest"
                    ))
                })?;
            verify_destination_file(
                self.dest.dest_dir(),
                &existing_name,
                expected_size,
                expected_digest,
                file_id,
            )?;
            return Ok(FinalizedFileInfo {
                file_id,
                finalized_filename: existing_name.clone(),
                final_path: self.dest.root_path().join(&existing_name),
                size_bytes: expected_size,
                blake3_hash: expected_digest,
            });
        }

        let expected_chunks = self.geometries[idx].chunk_count();
        let verified_chunks = self.bitmaps[idx].verified_count();
        if !self.bitmaps[idx].is_complete() {
            return Err(StorageError::IncompleteFile {
                file_id,
                verified_chunks,
                expected_chunks,
            });
        }

        self.check_fault(
            FaultPoint::BeforeWholeFileVerify,
            "BeforeWholeFileVerify",
            Some(file_id),
        )?;

        let staging_name = self.manifest.files[idx].staging_filename.clone();
        let desired_name = self.manifest.files[idx].sanitized_filename.clone();

        // Open staging file if 0-byte or not currently open, sync, then compute O(1) RAM whole-file BLAKE3.
        let mut file = match self.open_staging_files.remove(&file_id) {
            Some(f) => f,
            None => open_staging_data_file(self.dir()?, &staging_name, true)?,
        };
        file.sync_all()?;

        let actual_len = file.metadata()?.len();
        if actual_len != expected_size {
            return Err(StorageError::WholeFileDigestMismatch {
                file_id,
                filename: desired_name,
            });
        }

        file.seek(SeekFrom::Start(0))?;
        let mut hasher = blake3::Hasher::new();
        let mut buf = vec![0u8; VERIFY_STREAM_BUFFER_BYTES];
        let mut bytes_read: u64 = 0;
        loop {
            let n = file.read(&mut buf)?;
            if n == 0 {
                break;
            }
            bytes_read = bytes_read.saturating_add(n as u64);
            hasher.update(&buf[..n]);
        }
        drop(file);
        self.open_chunk_indices.remove(&file_id);

        if bytes_read != expected_size || *hasher.finalize().as_bytes() != expected_digest {
            return Err(StorageError::WholeFileDigestMismatch {
                file_id,
                filename: desired_name,
            });
        }

        self.check_fault(
            FaultPoint::BeforeFileFinalize,
            "BeforeFileFinalize",
            Some(file_id),
        )?;

        // Persist pre-commit intent before moving/linking staging file so recovery after a crash
        // between filesystem finalization and Finalized manifest persistence recognizes the file
        // without duplicating it as `<name> (1)`.
        let intended_candidate =
            find_first_available_candidate(self.dest.dest_dir(), &desired_name)?;
        self.manifest.files[idx].status = FileCommitStatus::Verifying;
        self.manifest.files[idx].finalized_filename = Some(intended_candidate);
        self.persist_manifest()?;

        let transfer_dir = self.dir()?;
        let finalized_name = finalize_non_colliding(
            transfer_dir,
            &staging_name,
            self.dest.dest_dir(),
            &desired_name,
        )?;

        self.check_fault(
            FaultPoint::AfterFileFinalizeBeforeManifestUpdate,
            "AfterFileFinalizeBeforeManifestUpdate",
            Some(file_id),
        )?;

        self.manifest.files[idx].status = FileCommitStatus::Finalized;
        self.manifest.files[idx].finalized_filename = Some(finalized_name.clone());
        self.manifest.last_updated_unix_ms = current_unix_ms();
        self.persist_manifest()?;

        Ok(FinalizedFileInfo {
            file_id,
            final_path: self.dest.root_path().join(&finalized_name),
            finalized_filename: finalized_name,
            size_bytes: expected_size,
            blake3_hash: expected_digest,
        })
    }

    /// Finalizes any remaining unfinalized files, marks the transfer `Committed`, releases locks,
    /// and cleans up the per-transfer staging directory.
    ///
    /// # Errors
    /// Returns [`StorageError`] if any file is incomplete, fails whole-file digest, or fails finalization.
    pub fn finalize_transfer(mut self) -> Result<Vec<FinalizedFileInfo>, StorageError> {
        self.commit_checkpoint(FileId::new(0))?;
        if self.manifest.commit_state != CommitState::Committing {
            self.manifest.commit_state = CommitState::Verifying;
            self.persist_manifest()?;
            self.check_fault(
                FaultPoint::AfterEnteringVerifying,
                "AfterEnteringVerifying",
                None,
            )?;

            self.manifest.commit_state = CommitState::Committing;
            self.persist_manifest()?;
            self.check_fault(
                FaultPoint::AfterEnteringCommitting,
                "AfterEnteringCommitting",
                None,
            )?;
        }

        let file_ids: Vec<FileId> = self.manifest.files.iter().map(|f| f.file_id).collect();
        let mut finalized = Vec::with_capacity(file_ids.len());
        for fid in file_ids {
            finalized.push(self.verify_and_finalize_file(fid)?);
        }

        self.check_fault(
            FaultPoint::BeforeFinalCommitUpdate,
            "BeforeFinalCommitUpdate",
            None,
        )?;

        self.manifest.commit_state = CommitState::Committed;
        self.manifest.last_updated_unix_ms = current_unix_ms();
        self.persist_manifest()?;

        let tid = self.manifest.transfer_id;
        self.open_staging_files.clear();
        self.open_chunk_indices.clear();
        self.lock_file = None;
        // Drop Windows directory handle (opened without FILE_SHARE_DELETE) before deleting dir.
        self.transfer_dir = None;
        if let Err(err) = self.dest.remove_transfer_dir(tid) {
            warn!(transfer_id = %tid, error = %err, "Deferred staging cleanup will retry on startup");
        }

        Ok(finalized)
    }

    /// Flushes durable checkpoints, discards uncommitted tail chunks, marks transfer `Paused`,
    /// and persists manifest + staging data for subsequent resume.
    ///
    /// # Errors
    /// Returns [`StorageError`] on `sync_all` or manifest persistence failure.
    pub fn pause_and_persist(mut self) -> Result<TransferManifest, StorageError> {
        let _ = self.commit_checkpoint(FileId::new(0))?;
        self.manifest.commit_state = CommitState::Paused;
        self.manifest.last_updated_unix_ms = current_unix_ms();
        self.persist_manifest()?;
        self.open_staging_files.clear();
        self.open_chunk_indices.clear();
        self.lock_file = None;
        self.transfer_dir = None;
        Ok(self.manifest.clone())
    }

    /// Permanently cancels or aborts the transfer, discarding open handles and removing
    /// all staged partial files and manifest data.
    ///
    /// # Errors
    /// Returns [`StorageError`] on staging directory cleanup error.
    pub fn cancel_and_cleanup(mut self) -> Result<(), StorageError> {
        self.discard_uncommitted();
        let tid = self.manifest.transfer_id;
        self.open_staging_files.clear();
        self.open_chunk_indices.clear();
        self.lock_file = None;
        self.transfer_dir = None;
        self.dest.remove_transfer_dir(tid)?;
        Ok(())
    }

    /// Re-verifies every chunk claimed in `verified_bitmap` against actual bytes in staging
    /// files + positional `file_NNNN.chunks.idx` sidecars, and promotes/verifies any file
    /// finalized right before a crash without duplicating destination files.
    fn revalidate_staged_data(&mut self) -> Result<(), StorageError> {
        let max_chunk_len = self.manifest.chunk_size_bytes as usize;
        let mut reusable_buf = vec![0u8; max_chunk_len];
        let mut changed = false;
        let tid = self.manifest.transfer_id;
        let offer_digest = self.manifest.canonical_offer_digest;

        for idx in 0..self.manifest.files.len() {
            let file_id = self.manifest.files[idx].file_id;
            let expected_size = self.manifest.files[idx].size_bytes;
            let expected_digest = self.manifest.files[idx].expected_whole_blake3;
            let chunk_count = self.manifest.files[idx].chunk_count;
            let status = self.manifest.files[idx].status;
            let staging_name = self.manifest.files[idx].staging_filename.clone();
            let idx_name = self.manifest.files[idx].chunk_index_filename.clone();
            let recorded_final = self.manifest.files[idx].finalized_filename.clone();

            if status == FileCommitStatus::Finalized {
                let valid = recorded_final.as_deref().is_some_and(|name| {
                    verify_destination_file(
                        self.dest.dest_dir(),
                        name,
                        expected_size,
                        expected_digest,
                        file_id,
                    )
                    .is_ok()
                });
                if valid {
                    self.bitmaps[idx] = ChunkBitmap::new_full(chunk_count)?;
                    if self.manifest.files[idx].verified_bitmap != self.bitmaps[idx].as_bytes() {
                        self.manifest.files[idx].verified_bitmap =
                            self.bitmaps[idx].as_bytes().to_vec();
                        changed = true;
                    }
                    continue;
                }
                self.bitmaps[idx] = ChunkBitmap::new_empty(chunk_count)?;
                changed = true;
                let entry_mut = &mut self.manifest.files[idx];
                entry_mut.finalized_filename = None;
                entry_mut.verified_bitmap = self.bitmaps[idx].as_bytes().to_vec();
                entry_mut.status = FileCommitStatus::Pending;
                continue;
            }

            let staging_exists = self.dir()?.exists(&staging_name);
            if status == FileCommitStatus::Verifying {
                if let Some(candidate) = recorded_final.as_deref() {
                    if verify_destination_file(
                        self.dest.dest_dir(),
                        candidate,
                        expected_size,
                        expected_digest,
                        file_id,
                    )
                    .is_ok()
                    {
                        if staging_exists {
                            verify_child_not_reparse_or_symlink(self.dir()?, &staging_name)?;
                            let _ = self.dir()?.remove_file(&staging_name);
                        }
                        self.bitmaps[idx] = ChunkBitmap::new_full(chunk_count)?;
                        let entry_mut = &mut self.manifest.files[idx];
                        entry_mut.verified_bitmap = self.bitmaps[idx].as_bytes().to_vec();
                        entry_mut.status = FileCommitStatus::Finalized;
                        changed = true;
                        continue;
                    }
                }
                // Candidate did not commit cleanly; clear stale intent and inspect staging below.
                if recorded_final.is_some() {
                    self.manifest.files[idx].finalized_filename = None;
                    changed = true;
                }
            }

            if expected_size == 0 {
                // Empty 0-byte files have 0 chunks and no staging payload needed before finalize.
                continue;
            }

            if !staging_exists {
                if self.bitmaps[idx].verified_count() > 0 {
                    self.bitmaps[idx] = ChunkBitmap::new_empty(chunk_count)?;
                    let entry_mut = &mut self.manifest.files[idx];
                    entry_mut.verified_bitmap = self.bitmaps[idx].as_bytes().to_vec();
                    entry_mut.status = FileCommitStatus::Pending;
                    changed = true;
                }
                continue;
            }

            if self.bitmaps[idx].verified_count() == 0 {
                continue;
            }

            verify_child_not_reparse_or_symlink(self.dir()?, &staging_name)?;
            let mut file = open_staging_data_file(self.dir()?, &staging_name, false)?;
            let file_len = file.metadata()?.len();
            let geom = self.geometries[idx];

            let mut idx_file =
                ChunkHashIndexFile::open_existing_verified(self.dir()?, &idx_name, chunk_count)?;

            let mut to_clear = Vec::new();
            for chunk_idx in 0..geom.chunk_count() {
                if !self.bitmaps[idx].get(chunk_idx)? {
                    continue;
                }
                let expected_hash =
                    idx_file.read_verified_hash(tid, &offer_digest, file_id, chunk_idx)?;
                let offset = geom.chunk_offset(chunk_idx)?;
                let expected_len = geom.expected_chunk_len(chunk_idx)?;
                let end = offset.saturating_add(u64::from(expected_len));
                if end > file_len {
                    to_clear.push(chunk_idx);
                    continue;
                }
                let slice = &mut reusable_buf[..expected_len as usize];
                file.seek(SeekFrom::Start(offset))?;
                if file.read_exact(slice).is_err()
                    || *blake3::hash(slice).as_bytes() != expected_hash
                {
                    to_clear.push(chunk_idx);
                }
            }

            if !to_clear.is_empty() {
                for bad_idx in to_clear {
                    self.bitmaps[idx].clear(bad_idx)?;
                    idx_file.clear_entry(bad_idx)?;
                }
                idx_file.sync_all()?;
                let bm_bytes = self.bitmaps[idx].as_bytes().to_vec();
                let verified_count = self.bitmaps[idx].verified_count();
                let entry_mut = &mut self.manifest.files[idx];
                entry_mut.verified_bitmap = bm_bytes;
                entry_mut.status = if verified_count == 0 {
                    FileCommitStatus::Pending
                } else {
                    FileCommitStatus::Partial
                };
                changed = true;
            } else {
                debug!(file_id = %file_id, verified = self.bitmaps[idx].verified_count(), "Revalidated staged chunks cleanly");
            }
        }

        if changed {
            self.manifest.last_updated_unix_ms = current_unix_ms();
            self.persist_manifest()?;
        }

        Ok(())
    }

    fn persist_manifest(&self) -> Result<(), StorageError> {
        let encoded = self
            .manifest
            .encode_envelope(self.config.limits.max_manifest_size_bytes)?;
        let transfer_dir = self.dir()?;

        if self.fault_point == Some(FaultPoint::DuringManifestReplace) {
            // Simulate crash AFTER writing & syncing manifest.cbor.tmp BEFORE atomic swap!
            let mut opts = cap_std::fs::OpenOptions::new();
            opts.write(true).create(true).truncate(true);
            let mut tmp = transfer_dir
                .open_with(MANIFEST_TMP_FILENAME, &opts)?
                .into_std();
            tmp.write_all(&encoded)?;
            tmp.sync_all()?;
            return Err(StorageError::InjectedFault("DuringManifestReplace"));
        }

        atomic_write_and_replace(
            transfer_dir,
            MANIFEST_TMP_FILENAME,
            MANIFEST_FILENAME,
            &encoded,
        )
    }

    fn check_fault(
        &self,
        target: FaultPoint,
        label: &'static str,
        file_id: Option<FileId>,
    ) -> Result<(), StorageError> {
        if self.fault_point == Some(target)
            && (self.fault_file_id.is_none() || self.fault_file_id == file_id)
        {
            Err(StorageError::InjectedFault(label))
        } else {
            Ok(())
        }
    }
}

fn verify_destination_file(
    dest_dir: &Dir,
    filename: &str,
    expected_size: u64,
    expected_digest: [u8; 32],
    file_id: FileId,
) -> Result<(), StorageError> {
    if !dest_dir.exists(filename) {
        return Err(StorageError::WholeFileDigestMismatch {
            file_id,
            filename: filename.to_string(),
        });
    }
    verify_child_not_reparse_or_symlink(dest_dir, filename)?;
    let mut file = dest_dir.open(filename)?.into_std();
    let actual_len = file.metadata()?.len();
    if actual_len != expected_size {
        return Err(StorageError::WholeFileDigestMismatch {
            file_id,
            filename: filename.to_string(),
        });
    }
    let mut hasher = blake3::Hasher::new();
    let mut buf = vec![0u8; VERIFY_STREAM_BUFFER_BYTES];
    let mut bytes_read: u64 = 0;
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        bytes_read = bytes_read.saturating_add(n as u64);
        hasher.update(&buf[..n]);
    }
    if bytes_read != expected_size || *hasher.finalize().as_bytes() != expected_digest {
        return Err(StorageError::WholeFileDigestMismatch {
            file_id,
            filename: filename.to_string(),
        });
    }
    Ok(())
}

fn load_manifest_bounded(dir: &Dir, max_bytes: usize) -> Result<TransferManifest, StorageError> {
    if !dir.exists(MANIFEST_FILENAME) {
        return Err(StorageError::ManifestCorrupt(
            "manifest.cbor missing".into(),
        ));
    }
    verify_child_not_reparse_or_symlink(dir, MANIFEST_FILENAME)?;
    let mut file = dir.open(MANIFEST_FILENAME)?.into_std();
    let len = file.metadata()?.len();
    if len == 0 {
        return Err(StorageError::ManifestCorrupt(
            "manifest.cbor is empty".into(),
        ));
    }
    if len > max_bytes as u64 {
        return Err(StorageError::ManifestTooLarge {
            actual: usize::try_from(len).unwrap_or(usize::MAX),
            max: max_bytes,
        });
    }
    let mut bytes = Vec::with_capacity(len as usize);
    file.read_to_end(&mut bytes)?;
    TransferManifest::decode_envelope(&bytes, max_bytes)
}

fn current_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}
