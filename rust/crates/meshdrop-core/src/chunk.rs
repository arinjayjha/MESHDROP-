//! Chunk geometry, bounded resume bitmaps, progress math, and Phase 2 resource limits.

use std::fmt;
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::{
    CoreError, DEFAULT_CHUNK_SIZE_BYTES, MAX_SUPPORTED_CHUNK_SIZE_BYTES,
    MIN_SUPPORTED_CHUNK_SIZE_BYTES,
};

/// Required byte alignment for negotiated chunk sizes (4 KiB OS page alignment).
pub const CHUNK_SIZE_ALIGNMENT_BYTES: u32 = 4096;

/// Maximum concurrent active transfers tracked by a receiver.
pub const MAX_ACTIVE_TRANSFERS: usize = 4;

/// Maximum concurrent unidirectional file streams opened per active transfer.
pub const MAX_CONCURRENT_DATA_STREAMS: usize = 4;

/// Maximum serialized manifest file size in bytes (2 MiB).
pub const MAX_MANIFEST_SIZE_BYTES: usize = 2 * 1024 * 1024;

/// Maximum serialized per-file verified-chunk bitmap size in bytes (1 MiB).
pub const MAX_CHUNK_BITMAP_BYTES: usize = 1024 * 1024;

/// Maximum aggregate buffered chunk memory across active streams (32 MiB).
pub const MAX_BUFFERED_CHUNK_MEMORY: usize = 32 * 1024 * 1024;

/// Default maximum total staged bytes allowed from any single peer (16 GiB).
pub const DEFAULT_MAX_PER_PEER_STAGING_BYTES: u64 = 16 * 1024 * 1024 * 1024;

/// Default maximum aggregate staged bytes across all incomplete transfers (64 GiB).
pub const DEFAULT_MAX_AGGREGATE_STAGING_BYTES: u64 = 64 * 1024 * 1024 * 1024;

/// Canonical zero-based file identifier within a transfer offer (sorted by NFC relative path).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct FileId(pub u32);

impl FileId {
    /// Creates a new [`FileId`] from a canonical 0-based index.
    #[must_use]
    pub const fn new(index: u32) -> Self {
        Self(index)
    }

    /// Returns the raw `u32` canonical index.
    #[must_use]
    pub const fn as_u32(self) -> u32 {
        self.0
    }
}

impl From<u32> for FileId {
    fn from(value: u32) -> Self {
        Self(value)
    }
}

impl fmt::Display for FileId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "#{}", self.0)
    }
}

/// Validates a chunk size against MeshDrop bounds (`64 KiB..=4 MiB`, 4 KiB aligned).
///
/// # Errors
/// Returns [`CoreError::ChunkGeometry`] if out of bounds or unaligned.
pub fn validate_chunk_size(chunk_size_bytes: u32) -> Result<u32, CoreError> {
    if !(MIN_SUPPORTED_CHUNK_SIZE_BYTES..=MAX_SUPPORTED_CHUNK_SIZE_BYTES)
        .contains(&chunk_size_bytes)
    {
        return Err(CoreError::ChunkGeometry(format!(
            "chunk_size_bytes {chunk_size_bytes} outside [{MIN_SUPPORTED_CHUNK_SIZE_BYTES}..={MAX_SUPPORTED_CHUNK_SIZE_BYTES}]"
        )));
    }
    if chunk_size_bytes % CHUNK_SIZE_ALIGNMENT_BYTES != 0 {
        return Err(CoreError::ChunkGeometry(format!(
            "chunk_size_bytes {chunk_size_bytes} must be a multiple of {CHUNK_SIZE_ALIGNMENT_BYTES}"
        )));
    }
    Ok(chunk_size_bytes)
}

/// Immutable chunk layout for a single file of known byte length and chunk size.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChunkGeometry {
    file_size_bytes: u64,
    chunk_size_bytes: u32,
    chunk_count: u64,
}

impl ChunkGeometry {
    /// Computes and validates chunk geometry for `(file_size_bytes, chunk_size_bytes)`.
    ///
    /// Rejects configurations whose verified-chunk bitmap would exceed [`MAX_CHUNK_BITMAP_BYTES`].
    ///
    /// # Errors
    /// Returns [`CoreError::ChunkGeometry`] or [`CoreError::InvalidBitmap`].
    pub fn new(file_size_bytes: u64, chunk_size_bytes: u32) -> Result<Self, CoreError> {
        validate_chunk_size(chunk_size_bytes)?;
        let chunk_count = if file_size_bytes == 0 {
            0
        } else {
            file_size_bytes.div_ceil(u64::from(chunk_size_bytes))
        };
        let bitmap_bytes = chunk_count.div_ceil(8);
        if bitmap_bytes > MAX_CHUNK_BITMAP_BYTES as u64 {
            return Err(CoreError::InvalidBitmap(format!(
                "bitmap size {bitmap_bytes} bytes exceeds maximum {MAX_CHUNK_BITMAP_BYTES} bytes for file_size={file_size_bytes}, chunk_size={chunk_size_bytes}"
            )));
        }
        Ok(Self {
            file_size_bytes,
            chunk_size_bytes,
            chunk_count,
        })
    }

    /// Returns total file size in bytes.
    #[must_use]
    pub const fn file_size_bytes(&self) -> u64 {
        self.file_size_bytes
    }

    /// Returns negotiated chunk size in bytes.
    #[must_use]
    pub const fn chunk_size_bytes(&self) -> u32 {
        self.chunk_size_bytes
    }

    /// Returns total number of chunks (`0` for a 0-byte empty file).
    #[must_use]
    pub const fn chunk_count(&self) -> u64 {
        self.chunk_count
    }

    /// Returns the exact encoded bitmap byte length needed to track `chunk_count` chunks.
    #[must_use]
    pub const fn bitmap_byte_len(&self) -> usize {
        self.chunk_count.div_ceil(8) as usize
    }

    /// Returns the exact starting byte offset of `chunk_index`.
    ///
    /// # Errors
    /// Returns [`CoreError::ChunkGeometry`] if `chunk_index >= chunk_count` or offset overflows.
    pub fn chunk_offset(&self, chunk_index: u64) -> Result<u64, CoreError> {
        if chunk_index >= self.chunk_count {
            return Err(CoreError::ChunkGeometry(format!(
                "chunk_index {chunk_index} out of bounds (chunk_count={})",
                self.chunk_count
            )));
        }
        chunk_index
            .checked_mul(u64::from(self.chunk_size_bytes))
            .ok_or_else(|| CoreError::ChunkGeometry("chunk offset overflows u64".to_string()))
    }

    /// Returns the expected payload length in bytes for `chunk_index`.
    ///
    /// # Errors
    /// Returns [`CoreError::ChunkGeometry`] if `chunk_index >= chunk_count`.
    pub fn expected_chunk_len(&self, chunk_index: u64) -> Result<u32, CoreError> {
        let offset = self.chunk_offset(chunk_index)?;
        let remaining = self.file_size_bytes.saturating_sub(offset);
        let len = remaining.min(u64::from(self.chunk_size_bytes));
        u32::try_from(len).map_err(|_| {
            CoreError::ChunkGeometry("chunk length unexpectedly exceeds u32".to_string())
        })
    }

    /// Validates `chunk_index`, `offset_bytes`, and `payload_len` against this file's geometry.
    ///
    /// # Errors
    /// Returns [`CoreError::ChunkGeometry`] on boundary, offset, or length mismatch.
    pub fn validate_chunk(
        &self,
        chunk_index: u64,
        offset_bytes: u64,
        payload_len: u32,
    ) -> Result<(), CoreError> {
        let expected_offset = self.chunk_offset(chunk_index)?;
        if offset_bytes != expected_offset {
            return Err(CoreError::ChunkGeometry(format!(
                "chunk {chunk_index} offset mismatch: expected {expected_offset}, got {offset_bytes}"
            )));
        }
        let expected_len = self.expected_chunk_len(chunk_index)?;
        if payload_len == 0 || payload_len != expected_len {
            return Err(CoreError::ChunkGeometry(format!(
                "chunk {chunk_index} length mismatch: expected {expected_len}, got {payload_len}"
            )));
        }
        Ok(())
    }
}

/// Bounded LSB-first bitset tracking durably verified chunks for one file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChunkBitmap {
    chunk_count: u64,
    bytes: Vec<u8>,
}

impl ChunkBitmap {
    /// Creates an empty (all-zero) bitmap covering `chunk_count` chunks.
    ///
    /// # Errors
    /// Returns [`CoreError::InvalidBitmap`] if the required byte length exceeds [`MAX_CHUNK_BITMAP_BYTES`].
    pub fn new_empty(chunk_count: u64) -> Result<Self, CoreError> {
        let byte_len = checked_bitmap_byte_len(chunk_count)?;
        Ok(Self {
            chunk_count,
            bytes: vec![0u8; byte_len],
        })
    }

    /// Creates a fully verified (all-ones for valid chunk indices) bitmap.
    ///
    /// # Errors
    /// Returns [`CoreError::InvalidBitmap`] if oversized.
    pub fn new_full(chunk_count: u64) -> Result<Self, CoreError> {
        let mut bitmap = Self::new_empty(chunk_count)?;
        let full_bytes = (chunk_count / 8) as usize;
        for b in &mut bitmap.bytes[..full_bytes] {
            *b = 0xff;
        }
        let rem = (chunk_count % 8) as u8;
        if rem > 0 {
            if let Some(last) = bitmap.bytes.last_mut() {
                *last = (1u8 << rem) - 1;
            }
        }
        Ok(bitmap)
    }

    /// Reconstructs and strictly validates a bitmap from untrusted wire/manifest bytes.
    ///
    /// Enforces exact length matches `chunk_count.div_ceil(8)`, rejects oversized bitmaps,
    /// and rejects non-zero padding bits beyond `chunk_count`.
    ///
    /// # Errors
    /// Returns [`CoreError::InvalidBitmap`] on length mismatch, excess size, or dirty padding bits.
    pub fn from_bytes(chunk_count: u64, bytes: Vec<u8>) -> Result<Self, CoreError> {
        let expected_len = checked_bitmap_byte_len(chunk_count)?;
        if bytes.len() != expected_len {
            return Err(CoreError::InvalidBitmap(format!(
                "bitmap length mismatch for chunk_count={chunk_count}: expected {expected_len}, got {}",
                bytes.len()
            )));
        }
        let rem = (chunk_count % 8) as u8;
        if rem > 0 {
            if let Some(&last) = bytes.last() {
                let valid_mask = (1u8 << rem) - 1;
                if (last & !valid_mask) != 0 {
                    return Err(CoreError::InvalidBitmap(
                        "bitmap contains non-zero unused trailing padding bits".to_string(),
                    ));
                }
            }
        }
        Ok(Self { chunk_count, bytes })
    }

    /// Returns total chunk capacity of this bitmap.
    #[must_use]
    pub const fn chunk_count(&self) -> u64 {
        self.chunk_count
    }

    /// Returns raw LSB-first bitmap bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Consumes self and returns raw bitmap bytes.
    #[must_use]
    pub fn into_bytes(self) -> Vec<u8> {
        self.bytes
    }

    /// Returns whether `chunk_index` is marked verified.
    ///
    /// # Errors
    /// Returns [`CoreError::ChunkGeometry`] if `chunk_index >= chunk_count`.
    pub fn get(&self, chunk_index: u64) -> Result<bool, CoreError> {
        let (byte_idx, bit_mask) = self.bit_location(chunk_index)?;
        Ok((self.bytes[byte_idx] & bit_mask) != 0)
    }

    /// Marks `chunk_index` verified, returning `Ok(true)` if newly set or `Ok(false)` if already set.
    ///
    /// # Errors
    /// Returns [`CoreError::ChunkGeometry`] if `chunk_index >= chunk_count`.
    pub fn mark_verified(&mut self, chunk_index: u64) -> Result<bool, CoreError> {
        let (byte_idx, bit_mask) = self.bit_location(chunk_index)?;
        let already = (self.bytes[byte_idx] & bit_mask) != 0;
        self.bytes[byte_idx] |= bit_mask;
        Ok(!already)
    }

    /// Clears a single chunk bit (e.g., during startup staging revalidation).
    ///
    /// # Errors
    /// Returns [`CoreError::ChunkGeometry`] if `chunk_index >= chunk_count`.
    pub fn clear(&mut self, chunk_index: u64) -> Result<(), CoreError> {
        let (byte_idx, bit_mask) = self.bit_location(chunk_index)?;
        self.bytes[byte_idx] &= !bit_mask;
        Ok(())
    }

    /// Counts verified chunks in `O(bitmap_bytes)`.
    #[must_use]
    pub fn verified_count(&self) -> u64 {
        self.bytes.iter().map(|b| u64::from(b.count_ones())).sum()
    }

    /// Computes exact verified byte count according to `geom`.
    ///
    /// # Errors
    /// Returns [`CoreError::InvalidBitmap`] if `geom.chunk_count() != self.chunk_count`.
    pub fn verified_bytes(&self, geom: &ChunkGeometry) -> Result<u64, CoreError> {
        if geom.chunk_count() != self.chunk_count {
            return Err(CoreError::InvalidBitmap(format!(
                "bitmap chunk_count ({}) != geometry chunk_count ({})",
                self.chunk_count,
                geom.chunk_count()
            )));
        }
        if self.chunk_count == 0 {
            return Ok(0);
        }
        let verified = self.verified_count();
        let last_idx = self.chunk_count - 1;
        let last_verified = self.get(last_idx).unwrap_or(false);
        let full_chunks = if last_verified {
            verified.saturating_sub(1)
        } else {
            verified
        };
        let mut total = full_chunks
            .checked_mul(u64::from(geom.chunk_size_bytes()))
            .ok_or_else(|| CoreError::ChunkGeometry("verified bytes overflow u64".to_string()))?;
        if last_verified {
            let last_len = u64::from(geom.expected_chunk_len(last_idx)?);
            total = total.checked_add(last_len).ok_or_else(|| {
                CoreError::ChunkGeometry("verified bytes overflow u64".to_string())
            })?;
        }
        Ok(total)
    }

    /// Returns `true` when all chunks (`0..chunk_count`) are verified.
    #[must_use]
    pub fn is_complete(&self) -> bool {
        self.verified_count() == self.chunk_count
    }

    /// Iterates missing chunk indices in strictly increasing order with `O(1)` extra memory.
    #[must_use]
    pub fn iter_missing(&self) -> MissingChunkIter<'_> {
        MissingChunkIter {
            bitmap: self,
            next_index: 0,
        }
    }

    fn bit_location(&self, chunk_index: u64) -> Result<(usize, u8), CoreError> {
        if chunk_index >= self.chunk_count {
            return Err(CoreError::ChunkGeometry(format!(
                "chunk_index {chunk_index} out of bounds (chunk_count={})",
                self.chunk_count
            )));
        }
        let byte_idx = (chunk_index / 8) as usize;
        let bit_mask = 1u8 << (chunk_index % 8);
        Ok((byte_idx, bit_mask))
    }
}

/// Zero-allocation iterator over missing chunk indices in strictly increasing order.
pub struct MissingChunkIter<'a> {
    bitmap: &'a ChunkBitmap,
    next_index: u64,
}

impl Iterator for MissingChunkIter<'_> {
    type Item = u64;

    fn next(&mut self) -> Option<Self::Item> {
        while self.next_index < self.bitmap.chunk_count {
            let byte_idx = (self.next_index / 8) as usize;
            let bit_off = (self.next_index % 8) as u8;
            let byte = self.bitmap.bytes[byte_idx];
            if bit_off == 0 && byte == 0xff {
                self.next_index = self.next_index.saturating_add(8);
                continue;
            }
            let idx = self.next_index;
            self.next_index += 1;
            if (byte & (1u8 << bit_off)) == 0 {
                return Some(idx);
            }
        }
        None
    }
}

fn checked_bitmap_byte_len(chunk_count: u64) -> Result<usize, CoreError> {
    let byte_len_u64 = chunk_count.div_ceil(8);
    if byte_len_u64 > MAX_CHUNK_BITMAP_BYTES as u64 {
        return Err(CoreError::InvalidBitmap(format!(
            "bitmap size {byte_len_u64} bytes exceeds maximum {MAX_CHUNK_BITMAP_BYTES} bytes"
        )));
    }
    usize::try_from(byte_len_u64)
        .map_err(|_| CoreError::InvalidBitmap("bitmap size overflows usize".to_string()))
}

/// Per-file resume status reported by receiver manifests and resume responses.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum FileResumeStatus {
    /// File has no durably verified chunks yet.
    Pending,
    /// File has partially staged and verified chunks in staging.
    Partial,
    /// File passed chunk & whole-file verification and finalization.
    Completed,
}

/// Per-file verified chunk bitmap and progress reported during resume negotiation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileResumeState {
    /// Canonical 0-based file identifier.
    pub file_id: FileId,
    /// Expected total chunk count for this file.
    pub chunk_count: u64,
    /// LSB-first verified chunk bitmap (`chunk_count.div_ceil(8)` bytes).
    #[serde(
        serialize_with = "crate::serde_bytes_compact::serialize_vec",
        deserialize_with = "crate::serde_bytes_compact::deserialize_vec"
    )]
    pub verified_bitmap: Vec<u8>,
    /// Total durably verified bytes currently persisted for this file.
    pub verified_bytes: u64,
    /// Current durable completion status for this file.
    pub status: FileResumeStatus,
}

/// Resource policy limits enforced by Phase 2 transfer & storage engines.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TransferResourceLimits {
    /// Maximum concurrent active transfers on a receiver.
    pub max_active_transfers: usize,
    /// Maximum concurrent unidirectional file streams per transfer.
    pub max_concurrent_data_streams: usize,
    /// Maximum aggregate buffered chunk memory across active streams.
    pub max_buffered_chunk_memory: usize,
    /// Maximum manifest file size on disk/wire.
    pub max_manifest_size_bytes: usize,
    /// Maximum staged bytes allowed from any single authenticated peer.
    pub max_per_peer_staging_bytes: u64,
    /// Maximum aggregate staged bytes across all peers in staging root.
    pub max_aggregate_staging_bytes: u64,
    /// Default preferred chunk size when caller leaves chunk size unset.
    pub default_chunk_size_bytes: u32,
}

impl Default for TransferResourceLimits {
    fn default() -> Self {
        Self {
            max_active_transfers: MAX_ACTIVE_TRANSFERS,
            max_concurrent_data_streams: MAX_CONCURRENT_DATA_STREAMS,
            max_buffered_chunk_memory: MAX_BUFFERED_CHUNK_MEMORY,
            max_manifest_size_bytes: MAX_MANIFEST_SIZE_BYTES,
            max_per_peer_staging_bytes: DEFAULT_MAX_PER_PEER_STAGING_BYTES,
            max_aggregate_staging_bytes: DEFAULT_MAX_AGGREGATE_STAGING_BYTES,
            default_chunk_size_bytes: DEFAULT_CHUNK_SIZE_BYTES,
        }
    }
}

/// Measured transfer progress metrics without synthetic/fake interpolation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProgressMetrics {
    /// Durably verified bytes received/sent so far.
    pub verified_bytes: u64,
    /// Total expected bytes in file or transfer.
    pub total_bytes: u64,
    /// Durably verified chunks so far.
    pub verified_chunks: u64,
    /// Total expected chunks in file or transfer.
    pub total_chunks: u64,
    /// Elapsed active transfer duration.
    pub elapsed: Duration,
}

impl ProgressMetrics {
    /// Completion ratio in `[0.0, 1.0]` when `total_bytes > 0`, or `None` for 0-byte transfers.
    #[must_use]
    pub fn fraction(&self) -> Option<f64> {
        if self.total_bytes == 0 {
            return None;
        }
        Some((self.verified_bytes.min(self.total_bytes) as f64) / (self.total_bytes as f64))
    }

    /// Measured throughput in bytes/second when meaningful (`verified_bytes > 0` and `elapsed >= 1ms`).
    #[must_use]
    pub fn throughput_bytes_per_sec(&self) -> Option<f64> {
        let secs = self.elapsed.as_secs_f64();
        if self.verified_bytes == 0 || secs < 0.001 {
            return None;
        }
        Some((self.verified_bytes as f64) / secs)
    }

    /// Estimated remaining duration when throughput is measurable (`None` instead of guessing).
    #[must_use]
    pub fn eta(&self) -> Option<Duration> {
        let remaining = self.total_bytes.checked_sub(self.verified_bytes)?;
        if remaining == 0 {
            return Some(Duration::ZERO);
        }
        let bps = self.throughput_bytes_per_sec()?;
        if bps <= 0.0 || !bps.is_finite() {
            return None;
        }
        Some(Duration::from_secs_f64((remaining as f64) / bps))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chunk_size_bounds_and_alignment() {
        assert!(validate_chunk_size(64 * 1024).is_ok());
        assert!(validate_chunk_size(256 * 1024).is_ok());
        assert!(validate_chunk_size(1024 * 1024).is_ok());
        assert!(validate_chunk_size(4 * 1024 * 1024).is_ok());

        assert!(validate_chunk_size(32 * 1024).is_err());
        assert!(validate_chunk_size(8 * 1024 * 1024).is_err());
        assert!(validate_chunk_size(64 * 1024 + 1).is_err());
    }

    #[test]
    fn chunk_geometry_offsets_and_tail_validation() {
        let empty = ChunkGeometry::new(0, 64 * 1024).expect("empty geometry valid");
        assert_eq!(empty.chunk_count(), 0);
        assert_eq!(empty.bitmap_byte_len(), 0);
        assert!(empty.chunk_offset(0).is_err());

        // 2.5 chunks at 64 KiB = 160 KiB
        let size = 64 * 1024 * 2 + 32 * 1024;
        let geom = ChunkGeometry::new(size, 64 * 1024).expect("valid geometry");
        assert_eq!(geom.chunk_count(), 3);
        assert_eq!(geom.bitmap_byte_len(), 1);
        assert_eq!(geom.chunk_offset(0).expect("idx 0"), 0);
        assert_eq!(geom.chunk_offset(1).expect("idx 1"), 65_536);
        assert_eq!(geom.chunk_offset(2).expect("idx 2"), 131_072);
        assert_eq!(geom.expected_chunk_len(0).expect("len 0"), 65_536);
        assert_eq!(geom.expected_chunk_len(2).expect("len 2"), 32_768);

        assert!(geom.validate_chunk(0, 0, 65_536).is_ok());
        assert!(geom.validate_chunk(2, 131_072, 32_768).is_ok());
        // Bad offset
        assert!(geom.validate_chunk(1, 0, 65_536).is_err());
        // Bad tail length
        assert!(geom.validate_chunk(2, 131_072, 65_536).is_err());
        // Out-of-bounds index
        assert!(geom.validate_chunk(3, 163_840, 10).is_err());
        // Zero-length chunk rejected
        assert!(geom.validate_chunk(2, 131_072, 0).is_err());
    }

    #[test]
    fn bitmap_size_limit_rejects_oversized_files_before_allocating() {
        // At 64 KiB chunks, 1 MiB bitmap covers 8,388,608 * 64 KiB = 512 GiB.
        // 512 GiB + 1 byte requires 8,388,609 bits -> 1,048,577 bytes > 1 MiB -> rejected.
        let too_large = 8_388_608u64 * 65_536 + 1;
        assert!(matches!(
            ChunkGeometry::new(too_large, 65_536),
            Err(CoreError::InvalidBitmap(_))
        ));
    }

    #[test]
    fn bitmap_operations_padding_check_and_missing_iter() {
        let size = 64 * 1024 * 9 + 1_000; // 10 chunks -> 2 bytes, top 6 bits of byte[1] must stay 0
        let geom = ChunkGeometry::new(size, 64 * 1024).expect("geom");
        let mut bm = ChunkBitmap::new_empty(geom.chunk_count()).expect("bm");
        assert_eq!(bm.as_bytes().len(), 2);
        assert_eq!(bm.verified_count(), 0);
        assert_eq!(bm.verified_bytes(&geom).expect("bytes"), 0);

        // Mark chunks 0, 3, and last chunk 9
        assert!(bm.mark_verified(0).expect("set 0"));
        assert!(!bm.mark_verified(0).expect("duplicate 0 returns false"));
        assert!(bm.mark_verified(3).expect("set 3"));
        assert!(bm.mark_verified(9).expect("set 9"));

        assert_eq!(bm.verified_count(), 3);
        assert_eq!(
            bm.verified_bytes(&geom).expect("verified bytes"),
            2 * 65_536 + 1_000
        );
        assert!(!bm.is_complete());

        let missing: Vec<u64> = bm.iter_missing().collect();
        assert_eq!(missing, vec![1, 2, 4, 5, 6, 7, 8]);

        // Roundtrip clean bytes
        let decoded = ChunkBitmap::from_bytes(10, bm.as_bytes().to_vec()).expect("clean bytes");
        assert_eq!(decoded, bm);

        // Reject dirty unused padding bits (bit 2 of byte[1] corresponds to non-existent chunk 10)
        assert!(matches!(
            ChunkBitmap::from_bytes(10, vec![0x00, 0x04]),
            Err(CoreError::InvalidBitmap(_))
        ));
        // Reject wrong length
        assert!(matches!(
            ChunkBitmap::from_bytes(10, vec![0x00]),
            Err(CoreError::InvalidBitmap(_))
        ));

        let full = ChunkBitmap::new_full(10).expect("full");
        assert!(full.is_complete());
        assert_eq!(full.verified_bytes(&geom).expect("full bytes"), size);
        assert_eq!(full.iter_missing().count(), 0);
    }

    #[test]
    fn progress_metrics_never_fake_values() {
        let zero_rate = ProgressMetrics {
            verified_bytes: 0,
            total_bytes: 1_000,
            verified_chunks: 0,
            total_chunks: 1,
            elapsed: Duration::from_secs(2),
        };
        assert_eq!(zero_rate.fraction(), Some(0.0));
        assert_eq!(zero_rate.throughput_bytes_per_sec(), None);
        assert_eq!(zero_rate.eta(), None);

        let empty_file = ProgressMetrics {
            verified_bytes: 0,
            total_bytes: 0,
            verified_chunks: 0,
            total_chunks: 0,
            elapsed: Duration::from_secs(1),
        };
        assert_eq!(empty_file.fraction(), None);
        assert_eq!(empty_file.eta(), Some(Duration::ZERO));

        let active = ProgressMetrics {
            verified_bytes: 500_000,
            total_bytes: 1_000_000,
            verified_chunks: 1,
            total_chunks: 2,
            elapsed: Duration::from_secs(1),
        };
        assert_eq!(active.fraction(), Some(0.5));
        assert_eq!(active.throughput_bytes_per_sec(), Some(500_000.0));
        assert_eq!(active.eta(), Some(Duration::from_secs(1)));
    }
}
