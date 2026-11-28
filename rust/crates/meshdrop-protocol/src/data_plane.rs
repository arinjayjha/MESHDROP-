//! Binary data-plane framing for MeshDrop unidirectional QUIC file streams.
//!
//! Layout overview (all multi-byte integers are big-endian / network byte order):
//! - `FileStreamHeader` (`64` bytes): `b"MDF1"` | `transfer_id(16)` | `offer_digest(32)` | `file_id(4)` | `chunk_size(4)` | `flags(4)`
//! - `ChunkFrameHeader` (`76` bytes): `b"MDC1"` | `transfer_id(16)` | `file_id(4)` | `chunk_index(8)` | `offset_bytes(8)` | `payload_len(4)` | `chunk_blake3(32)`
//!   followed immediately by `payload_len` raw payload bytes.
//! - `StreamTrailer`    (`32` bytes): `b"MDE1"` | `transfer_id(16)` | `file_id(4)` | `chunks_sent(8)`

use meshdrop_core::{validate_chunk_size, ChunkGeometry, FileId, TransferId};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::ProtocolError;

/// Fixed 4-byte magic identifying a MeshDrop file data stream header (`v1`).
pub const FILE_STREAM_MAGIC: &[u8; 4] = b"MDF1";

/// Fixed 4-byte magic introducing an individual chunk frame.
pub const CHUNK_FRAME_MAGIC: &[u8; 4] = b"MDC1";

/// Fixed 4-byte magic terminating a complete unidirectional file stream.
pub const STREAM_END_MAGIC: &[u8; 4] = b"MDE1";

/// Byte length of [`FileStreamHeader`].
pub const FILE_STREAM_HEADER_LEN: usize = 64;

/// Byte length of [`ChunkFrameHeader`] before raw chunk payload bytes.
pub const CHUNK_HEADER_LEN: usize = 76;

/// Byte length of [`StreamTrailer`].
pub const STREAM_TRAILER_LEN: usize = 32;

/// Stream header written once at the beginning of each unidirectional QUIC file stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FileStreamHeader {
    /// Accepted transfer identifier.
    pub transfer_id: TransferId,
    /// Canonical `MDCO-v1` offer digest binding this stream to the accepted offer.
    pub canonical_offer_digest: [u8; 32],
    /// Canonical 0-based file identifier within the accepted transfer.
    pub file_id: FileId,
    /// Negotiated chunk size in bytes for this transfer.
    pub chunk_size_bytes: u32,
    /// Reserved flags (must be `0` in `MDF1`).
    pub flags: u32,
}

impl FileStreamHeader {
    /// Serializes this stream header into an exact 64-byte network-byte-order array.
    ///
    /// # Errors
    /// Returns [`ProtocolError`] if `chunk_size_bytes` violates bounds or `flags != 0`.
    pub fn encode(&self) -> Result<[u8; FILE_STREAM_HEADER_LEN], ProtocolError> {
        validate_chunk_size(self.chunk_size_bytes)?;
        if self.flags != 0 {
            return Err(ProtocolError::InvalidStreamHeader(format!(
                "unsupported non-zero FileStreamHeader flags: {:#x}",
                self.flags
            )));
        }
        let mut buf = [0u8; FILE_STREAM_HEADER_LEN];
        buf[0..4].copy_from_slice(FILE_STREAM_MAGIC);
        buf[4..20].copy_from_slice(self.transfer_id.as_bytes());
        buf[20..52].copy_from_slice(&self.canonical_offer_digest);
        buf[52..56].copy_from_slice(&self.file_id.as_u32().to_be_bytes());
        buf[56..60].copy_from_slice(&self.chunk_size_bytes.to_be_bytes());
        buf[60..64].copy_from_slice(&self.flags.to_be_bytes());
        Ok(buf)
    }

    /// Parses and validates a 64-byte [`FileStreamHeader`].
    ///
    /// # Errors
    /// Returns [`ProtocolError::InvalidStreamHeader`] on magic, flag, or chunk-size violations.
    pub fn decode(bytes: &[u8; FILE_STREAM_HEADER_LEN]) -> Result<Self, ProtocolError> {
        if &bytes[0..4] != FILE_STREAM_MAGIC {
            return Err(ProtocolError::InvalidStreamHeader(format!(
                "unexpected file stream magic {:?}",
                &bytes[0..4]
            )));
        }
        let mut tid = [0u8; 16];
        tid.copy_from_slice(&bytes[4..20]);
        let mut offer_digest = [0u8; 32];
        offer_digest.copy_from_slice(&bytes[20..52]);
        let file_id = FileId::new(u32::from_be_bytes([
            bytes[52], bytes[53], bytes[54], bytes[55],
        ]));
        let chunk_size_bytes = u32::from_be_bytes([bytes[56], bytes[57], bytes[58], bytes[59]]);
        let flags = u32::from_be_bytes([bytes[60], bytes[61], bytes[62], bytes[63]]);

        if flags != 0 {
            return Err(ProtocolError::InvalidStreamHeader(format!(
                "unsupported FileStreamHeader flags {flags:#x}"
            )));
        }
        validate_chunk_size(chunk_size_bytes).map_err(|e| {
            ProtocolError::InvalidStreamHeader(format!("invalid chunk_size_bytes in header: {e}"))
        })?;

        Ok(Self {
            transfer_id: TransferId::from_bytes(tid),
            canonical_offer_digest: offer_digest,
            file_id,
            chunk_size_bytes,
            flags,
        })
    }

    /// Writes this [`FileStreamHeader`] to an async writer.
    ///
    /// # Errors
    /// Returns [`ProtocolError`] on encoding or stream write failure.
    pub async fn write_to<W: AsyncWrite + Unpin>(
        &self,
        writer: &mut W,
    ) -> Result<(), ProtocolError> {
        let encoded = self.encode()?;
        writer.write_all(&encoded).await?;
        Ok(())
    }

    /// Reads and validates a 64-byte [`FileStreamHeader`] from an async reader.
    ///
    /// # Errors
    /// Returns [`ProtocolError::TruncatedStream`] on premature EOF or
    /// [`ProtocolError::InvalidStreamHeader`] on validation errors.
    pub async fn read_from<R: AsyncRead + Unpin>(reader: &mut R) -> Result<Self, ProtocolError> {
        let mut buf = [0u8; FILE_STREAM_HEADER_LEN];
        read_exact_or_truncated(reader, &mut buf, "reading FileStreamHeader").await?;
        Self::decode(&buf)
    }
}

/// Fixed metadata header preceding every raw chunk payload on a unidirectional file stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChunkFrameHeader {
    /// Accepted transfer identifier (must match [`FileStreamHeader`]).
    pub transfer_id: TransferId,
    /// Canonical file identifier (must match [`FileStreamHeader`]).
    pub file_id: FileId,
    /// Zero-based sequential chunk index (`0..chunk_count`).
    pub chunk_index: u64,
    /// Expected starting byte offset (`chunk_index * chunk_size_bytes`).
    pub offset_bytes: u64,
    /// Declared payload length in bytes (`1..=chunk_size_bytes`).
    pub payload_len: u32,
    /// BLAKE3-256 digest of the `payload_len` bytes following this header.
    pub chunk_blake3: [u8; 32],
}

impl ChunkFrameHeader {
    /// Encodes this chunk frame header into a fixed 76-byte array.
    #[must_use]
    pub fn encode(&self) -> [u8; CHUNK_HEADER_LEN] {
        let mut buf = [0u8; CHUNK_HEADER_LEN];
        buf[0..4].copy_from_slice(CHUNK_FRAME_MAGIC);
        buf[4..20].copy_from_slice(self.transfer_id.as_bytes());
        buf[20..24].copy_from_slice(&self.file_id.as_u32().to_be_bytes());
        buf[24..32].copy_from_slice(&self.chunk_index.to_be_bytes());
        buf[32..40].copy_from_slice(&self.offset_bytes.to_be_bytes());
        buf[40..44].copy_from_slice(&self.payload_len.to_be_bytes());
        buf[44..76].copy_from_slice(&self.chunk_blake3);
        buf
    }

    fn decode_body(body: &[u8; CHUNK_HEADER_LEN - 4]) -> Self {
        let mut tid = [0u8; 16];
        tid.copy_from_slice(&body[0..16]);
        let file_id = FileId::new(u32::from_be_bytes([body[16], body[17], body[18], body[19]]));
        let chunk_index = u64::from_be_bytes([
            body[20], body[21], body[22], body[23], body[24], body[25], body[26], body[27],
        ]);
        let offset_bytes = u64::from_be_bytes([
            body[28], body[29], body[30], body[31], body[32], body[33], body[34], body[35],
        ]);
        let payload_len = u32::from_be_bytes([body[36], body[37], body[38], body[39]]);
        let mut chunk_blake3 = [0u8; 32];
        chunk_blake3.copy_from_slice(&body[40..72]);

        Self {
            transfer_id: TransferId::from_bytes(tid),
            file_id,
            chunk_index,
            offset_bytes,
            payload_len,
            chunk_blake3,
        }
    }
}

/// Explicit end-of-stream marker verifying that all chunks written on a stream arrived intact.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StreamTrailer {
    /// Accepted transfer identifier.
    pub transfer_id: TransferId,
    /// Canonical file identifier.
    pub file_id: FileId,
    /// Number of chunks written on this unidirectional stream prior to trailer.
    pub chunks_sent: u64,
}

impl StreamTrailer {
    /// Encodes this trailer into a fixed 32-byte array.
    #[must_use]
    pub fn encode(&self) -> [u8; STREAM_TRAILER_LEN] {
        let mut buf = [0u8; STREAM_TRAILER_LEN];
        buf[0..4].copy_from_slice(STREAM_END_MAGIC);
        buf[4..20].copy_from_slice(self.transfer_id.as_bytes());
        buf[20..24].copy_from_slice(&self.file_id.as_u32().to_be_bytes());
        buf[24..32].copy_from_slice(&self.chunks_sent.to_be_bytes());
        buf
    }

    fn decode_body(body: &[u8; STREAM_TRAILER_LEN - 4]) -> Self {
        let mut tid = [0u8; 16];
        tid.copy_from_slice(&body[0..16]);
        let file_id = FileId::new(u32::from_be_bytes([body[16], body[17], body[18], body[19]]));
        let chunks_sent = u64::from_be_bytes([
            body[20], body[21], body[22], body[23], body[24], body[25], body[26], body[27],
        ]);
        Self {
            transfer_id: TransferId::from_bytes(tid),
            file_id,
            chunks_sent,
        }
    }

    /// Writes this [`StreamTrailer`] to an async writer.
    ///
    /// # Errors
    /// Returns [`ProtocolError::Io`] on write failure.
    pub async fn write_to<W: AsyncWrite + Unpin>(
        &self,
        writer: &mut W,
    ) -> Result<(), ProtocolError> {
        writer.write_all(&self.encode()).await?;
        Ok(())
    }
}

/// Item yielded by [`read_stream_frame_into`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StreamFrameItem {
    /// Verified chunk header whose payload bytes are now stored in the caller's reusable buffer.
    Chunk(ChunkFrameHeader),
    /// Validated stream-end marker indicating no additional chunk frames follow.
    End(StreamTrailer),
}

/// Writes a single chunk header followed immediately by its raw payload bytes.
///
/// # Errors
/// Returns [`ProtocolError::MalformedChunkFrame`] if `payload.len() != header.payload_len`
/// or [`ProtocolError::Io`] on write error.
pub async fn write_chunk_frame<W: AsyncWrite + Unpin>(
    writer: &mut W,
    header: &ChunkFrameHeader,
    payload: &[u8],
) -> Result<(), ProtocolError> {
    if payload.len() != header.payload_len as usize {
        return Err(ProtocolError::MalformedChunkFrame(format!(
            "chunk payload length {} disagrees with header payload_len {}",
            payload.len(),
            header.payload_len
        )));
    }
    let encoded_hdr = header.encode();
    writer.write_all(&encoded_hdr).await?;
    writer.write_all(payload).await?;
    Ok(())
}

/// Reads and strictly validates the next [`StreamFrameItem`] into `payload_buf`.
///
/// Validation enforced **before** allocating/resizing `payload_buf`:
/// - Frame magic check (`MDC1` vs `MDE1`)
/// - TransferId and FileId binding against the open stream's [`FileStreamHeader`]
/// - Strictly increasing `chunk_index` relative to `last_chunk_index`
/// - `payload_len <= geom.chunk_size_bytes()` and exact [`ChunkGeometry`] index/offset/len check
/// - After reading `payload_len` bytes, verifies `BLAKE3(payload) == header.chunk_blake3`
/// - For `MDE1`, confirms clean EOF with zero trailing garbage bytes
///
/// # Errors
/// Returns structured [`ProtocolError`] variants on truncation, framing errors, geometry errors,
/// duplicate/out-of-order chunks, oversized declarations, or BLAKE3 mismatches.
pub async fn read_stream_frame_into<R: AsyncRead + Unpin>(
    reader: &mut R,
    expected_transfer_id: TransferId,
    expected_file_id: FileId,
    geom: &ChunkGeometry,
    last_chunk_index: Option<u64>,
    payload_buf: &mut Vec<u8>,
) -> Result<StreamFrameItem, ProtocolError> {
    let mut magic = [0u8; 4];
    read_exact_or_truncated(reader, &mut magic, "reading stream frame magic").await?;

    if &magic == STREAM_END_MAGIC {
        let mut body = [0u8; STREAM_TRAILER_LEN - 4];
        read_exact_or_truncated(reader, &mut body, "reading StreamTrailer").await?;
        let trailer = StreamTrailer::decode_body(&body);
        if trailer.transfer_id != expected_transfer_id {
            return Err(ProtocolError::InvalidStreamHeader(format!(
                "trailer transfer_id {} != expected {expected_transfer_id}",
                trailer.transfer_id
            )));
        }
        if trailer.file_id != expected_file_id {
            return Err(ProtocolError::InvalidStreamHeader(format!(
                "trailer file_id {} != expected {expected_file_id}",
                trailer.file_id
            )));
        }
        let mut extra = [0u8; 1];
        match reader.read(&mut extra).await {
            Ok(0) => {}
            Ok(_) => {
                return Err(ProtocolError::MalformedChunkFrame(
                    "unexpected trailing bytes after StreamTrailer".to_string(),
                ));
            }
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => {}
            Err(e) => return Err(ProtocolError::Io(e)),
        }
        return Ok(StreamFrameItem::End(trailer));
    }

    if &magic != CHUNK_FRAME_MAGIC {
        return Err(ProtocolError::MalformedChunkFrame(format!(
            "unexpected chunk frame magic {magic:?}"
        )));
    }

    let mut body = [0u8; CHUNK_HEADER_LEN - 4];
    read_exact_or_truncated(reader, &mut body, "reading ChunkFrameHeader").await?;
    let header = ChunkFrameHeader::decode_body(&body);

    if header.transfer_id != expected_transfer_id {
        return Err(ProtocolError::InvalidStreamHeader(format!(
            "chunk transfer_id {} != expected {expected_transfer_id}",
            header.transfer_id
        )));
    }
    if header.file_id != expected_file_id {
        return Err(ProtocolError::InvalidStreamHeader(format!(
            "chunk file_id {} != expected {expected_file_id}",
            header.file_id
        )));
    }

    if let Some(prev) = last_chunk_index {
        if header.chunk_index == prev {
            return Err(ProtocolError::DuplicateChunk(header.chunk_index));
        }
        if header.chunk_index < prev {
            return Err(ProtocolError::UnexpectedChunk {
                chunk_index: header.chunk_index,
                reason: format!("chunk index went backwards after {prev}"),
            });
        }
    }

    if header.payload_len > geom.chunk_size_bytes() {
        return Err(ProtocolError::ChunkTooLarge {
            actual: header.payload_len,
            max: geom.chunk_size_bytes(),
        });
    }

    geom.validate_chunk(header.chunk_index, header.offset_bytes, header.payload_len)
        .map_err(|e| ProtocolError::UnexpectedChunk {
            chunk_index: header.chunk_index,
            reason: e.to_string(),
        })?;

    payload_buf.resize(header.payload_len as usize, 0);
    read_exact_or_truncated(reader, payload_buf, "reading chunk payload").await?;

    let actual_digest = *blake3::hash(payload_buf).as_bytes();
    if actual_digest != header.chunk_blake3 {
        return Err(ProtocolError::ChunkDigestMismatch {
            file_id: header.file_id,
            chunk_index: header.chunk_index,
        });
    }

    Ok(StreamFrameItem::Chunk(header))
}

async fn read_exact_or_truncated<R: AsyncRead + Unpin>(
    reader: &mut R,
    buf: &mut [u8],
    context: &'static str,
) -> Result<(), ProtocolError> {
    match reader.read_exact(buf).await {
        Ok(_) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => Err(
            ProtocolError::TruncatedStream(format!("unexpected EOF while {context}")),
        ),
        Err(e) => Err(ProtocolError::Io(e)),
    }
}
