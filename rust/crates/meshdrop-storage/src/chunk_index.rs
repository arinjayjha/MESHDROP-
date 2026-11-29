//! Positional, fixed-record `O(1)`-memory chunk hash index sidecar (`file_NNNN.chunks.idx`).
//!
//! Storing per-chunk BLAKE3 digests in a separate fixed-record binary sidecar decouples
//! `manifest.cbor` (`<= 2 MiB`) from total chunk count, allowing transfers up to
//! 64 GiB per file / 256 GiB total while maintaining crash-safe durability and
//! tamper detection without large in-memory hash maps.

use std::fs::File;
use std::io::{Read, Seek, SeekFrom, Write};

use cap_std::fs::Dir;
use meshdrop_core::{FileId, TransferId};

use crate::fs_safety::{open_staging_data_file, verify_child_not_reparse_or_symlink};
use crate::StorageError;

/// Magic identifying a MeshDrop chunk hash index sidecar (`"MDCI"`).
pub const CHUNK_INDEX_MAGIC: &[u8; 4] = b"MDCI";

/// Current sidecar format version (`v1`).
pub const CHUNK_INDEX_VERSION: u32 = 1;

/// Fixed 16-byte sidecar file header: `magic(4) | version(4) | chunk_count(8)`.
pub const CHUNK_INDEX_HEADER_LEN: usize = 16;

/// Fixed 49-byte sidecar record: `tag(1) | chunk_blake3(32) | binding_mac(16)`.
pub const CHUNK_INDEX_RECORD_LEN: usize = 49;

const CHUNK_INDEX_DOMAIN: &[u8; 17] = b"MESHDROP-CIDX-V1\0";
const RECORD_TAG_EMPTY: u8 = 0x00;
const RECORD_TAG_VALID: u8 = 0x01;

/// Computes expected maximum sidecar disk byte footprint for `chunk_count` chunks.
#[must_use]
pub const fn expected_chunk_index_size_bytes(chunk_count: u64) -> u64 {
    (CHUNK_INDEX_HEADER_LEN as u64)
        .saturating_add(chunk_count.saturating_mul(CHUNK_INDEX_RECORD_LEN as u64))
}

/// Computes the 16-byte keyed domain-separated binding tag tying each chunk hash entry
/// strictly to `(canonical_offer_digest, transfer_id, file_id, chunk_index, chunk_blake3)`.
#[must_use]
pub fn compute_entry_mac(
    transfer_id: TransferId,
    offer_digest: &[u8; 32],
    file_id: FileId,
    chunk_index: u64,
    chunk_blake3: &[u8; 32],
) -> [u8; 16] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(CHUNK_INDEX_DOMAIN);
    hasher.update(offer_digest);
    hasher.update(transfer_id.as_bytes());
    hasher.update(&file_id.as_u32().to_be_bytes());
    hasher.update(&chunk_index.to_be_bytes());
    hasher.update(chunk_blake3);
    let digest = hasher.finalize();
    let mut mac = [0u8; 16];
    mac.copy_from_slice(&digest.as_bytes()[..16]);
    mac
}

/// Open handle to a per-file chunk hash index sidecar (`file_NNNN.chunks.idx`).
pub(crate) struct ChunkHashIndexFile {
    file: File,
    chunk_count: u64,
}

impl ChunkHashIndexFile {
    /// Opens an existing chunk hash sidecar or initializes a fresh header when empty.
    pub fn open_or_create(
        dir: &Dir,
        filename: &str,
        expected_chunk_count: u64,
    ) -> Result<Self, StorageError> {
        let mut file = open_staging_data_file(dir, filename, true)?;
        let len = file.metadata()?.len();
        if len == 0 {
            let mut header = [0u8; CHUNK_INDEX_HEADER_LEN];
            header[0..4].copy_from_slice(CHUNK_INDEX_MAGIC);
            header[4..8].copy_from_slice(&CHUNK_INDEX_VERSION.to_be_bytes());
            header[8..16].copy_from_slice(&expected_chunk_count.to_be_bytes());
            file.seek(SeekFrom::Start(0))?;
            file.write_all(&header)?;
            file.sync_all()?;
        } else {
            verify_header(&mut file, filename, expected_chunk_count)?;
        }
        Ok(Self {
            file,
            chunk_count: expected_chunk_count,
        })
    }

    /// Opens an existing chunk hash sidecar for resume verification; rejects missing or invalid files.
    pub fn open_existing_verified(
        dir: &Dir,
        filename: &str,
        expected_chunk_count: u64,
    ) -> Result<Self, StorageError> {
        if !dir.exists(filename) {
            return Err(StorageError::ManifestCorrupt(format!(
                "missing chunk hash index sidecar '{filename}'"
            )));
        }
        verify_child_not_reparse_or_symlink(dir, filename)?;
        let mut file = open_staging_data_file(dir, filename, false)?;
        verify_header(&mut file, filename, expected_chunk_count)?;
        Ok(Self {
            file,
            chunk_count: expected_chunk_count,
        })
    }

    /// Writes a single authenticated chunk digest record without synchronizing yet.
    pub fn write_entry(
        &mut self,
        transfer_id: TransferId,
        offer_digest: &[u8; 32],
        file_id: FileId,
        chunk_index: u64,
        chunk_blake3: &[u8; 32],
    ) -> Result<(), StorageError> {
        let offset = record_offset(chunk_index, self.chunk_count)?;
        let mac = compute_entry_mac(
            transfer_id,
            offer_digest,
            file_id,
            chunk_index,
            chunk_blake3,
        );
        let mut rec = [0u8; CHUNK_INDEX_RECORD_LEN];
        rec[0] = RECORD_TAG_VALID;
        rec[1..33].copy_from_slice(chunk_blake3);
        rec[33..49].copy_from_slice(&mac);
        self.file.seek(SeekFrom::Start(offset))?;
        self.file.write_all(&rec)?;
        Ok(())
    }

    /// Clears a single chunk digest record (e.g., if staging chunk bytes later failed verification).
    pub fn clear_entry(&mut self, chunk_index: u64) -> Result<(), StorageError> {
        let offset = record_offset(chunk_index, self.chunk_count)?;
        let len = self.file.metadata()?.len();
        if offset + (CHUNK_INDEX_RECORD_LEN as u64) <= len {
            let zeros = [RECORD_TAG_EMPTY; CHUNK_INDEX_RECORD_LEN];
            self.file.seek(SeekFrom::Start(offset))?;
            self.file.write_all(&zeros)?;
        }
        Ok(())
    }

    /// Reads and cryptographically verifies a claimed chunk digest record in `O(1)` memory.
    pub fn read_verified_hash(
        &mut self,
        transfer_id: TransferId,
        offer_digest: &[u8; 32],
        file_id: FileId,
        chunk_index: u64,
    ) -> Result<[u8; 32], StorageError> {
        let offset = record_offset(chunk_index, self.chunk_count)?;
        let len = self.file.metadata()?.len();
        if offset.saturating_add(CHUNK_INDEX_RECORD_LEN as u64) > len {
            return Err(StorageError::ManifestCorrupt(format!(
                "chunk hash index truncated for file {file_id} chunk {chunk_index}"
            )));
        }
        let mut rec = [0u8; CHUNK_INDEX_RECORD_LEN];
        self.file.seek(SeekFrom::Start(offset))?;
        self.file.read_exact(&mut rec)?;
        if rec[0] != RECORD_TAG_VALID {
            return Err(StorageError::ManifestCorrupt(format!(
                "chunk hash index missing committed entry for file {file_id} chunk {chunk_index} (tag={:#x})",
                rec[0]
            )));
        }
        let mut hash = [0u8; 32];
        hash.copy_from_slice(&rec[1..33]);
        let expected_mac =
            compute_entry_mac(transfer_id, offer_digest, file_id, chunk_index, &hash);
        if rec[33..49] != expected_mac {
            return Err(StorageError::ManifestCorrupt(format!(
                "chunk hash index MAC mismatch for file {file_id} chunk {chunk_index}"
            )));
        }
        Ok(hash)
    }

    /// Flushes all modified chunk hash index records to durable storage.
    pub fn sync_all(&self) -> Result<(), StorageError> {
        self.file.sync_all()?;
        Ok(())
    }
}

fn verify_header(
    file: &mut File,
    filename: &str,
    expected_chunk_count: u64,
) -> Result<(), StorageError> {
    let len = file.metadata()?.len();
    if len < CHUNK_INDEX_HEADER_LEN as u64 {
        return Err(StorageError::ManifestCorrupt(format!(
            "chunk hash index '{filename}' truncated ({len} bytes)"
        )));
    }
    let mut header = [0u8; CHUNK_INDEX_HEADER_LEN];
    file.seek(SeekFrom::Start(0))?;
    file.read_exact(&mut header)?;
    if &header[0..4] != CHUNK_INDEX_MAGIC {
        return Err(StorageError::ManifestCorrupt(format!(
            "chunk hash index '{filename}' has invalid magic"
        )));
    }
    let version = u32::from_be_bytes([header[4], header[5], header[6], header[7]]);
    if version != CHUNK_INDEX_VERSION {
        return Err(StorageError::ManifestCorrupt(format!(
            "chunk hash index '{filename}' has unsupported version {version}"
        )));
    }
    let count = u64::from_be_bytes([
        header[8], header[9], header[10], header[11], header[12], header[13], header[14],
        header[15],
    ]);
    if count != expected_chunk_count {
        return Err(StorageError::ManifestCorrupt(format!(
            "chunk hash index '{filename}' chunk_count {count} != expected {expected_chunk_count}"
        )));
    }
    Ok(())
}

fn record_offset(chunk_index: u64, chunk_count: u64) -> Result<u64, StorageError> {
    if chunk_index >= chunk_count {
        return Err(StorageError::ManifestCorrupt(format!(
            "chunk index {chunk_index} out of bounds (chunk_count={chunk_count})"
        )));
    }
    chunk_index
        .checked_mul(CHUNK_INDEX_RECORD_LEN as u64)
        .and_then(|off| off.checked_add(CHUNK_INDEX_HEADER_LEN as u64))
        .ok_or_else(|| StorageError::ManifestCorrupt("chunk index offset overflow".into()))
}
