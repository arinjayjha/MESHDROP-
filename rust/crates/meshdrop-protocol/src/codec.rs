//! Bounded length-prefixed CBOR framing over async streams.

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::{ControlMessage, ProtocolError};

/// Default maximum control-frame payload size (2 MiB, aligned with `MAX_MANIFEST_SIZE_BYTES`).
pub const DEFAULT_MAX_FRAME_SIZE: u32 = 2 * 1024 * 1024;

/// Length-prefixed CBOR codec enforcing strict frame size limits before allocation.
#[derive(Debug, Clone, Copy)]
pub struct FrameCodec {
    max_frame_size: u32,
}

impl Default for FrameCodec {
    fn default() -> Self {
        Self::new(DEFAULT_MAX_FRAME_SIZE)
    }
}

impl FrameCodec {
    /// Creates a codec enforcing `max_frame_size` bytes per frame payload.
    #[must_use]
    pub const fn new(max_frame_size: u32) -> Self {
        Self { max_frame_size }
    }

    /// Returns the configured maximum frame payload size in bytes.
    #[must_use]
    pub const fn max_frame_size(&self) -> u32 {
        self.max_frame_size
    }

    /// Validates and encodes a [`ControlMessage`] into a length-prefixed frame buffer.
    ///
    /// # Errors
    /// Returns [`ProtocolError`] if validation fails, serialization fails, or the
    /// encoded payload exceeds `max_frame_size`.
    pub fn encode(&self, msg: &ControlMessage) -> Result<Vec<u8>, ProtocolError> {
        msg.validate()?;

        let mut payload = Vec::new();
        ciborium::into_writer(msg, &mut payload)
            .map_err(|e| ProtocolError::Encode(e.to_string()))?;

        let len_u32 = u32::try_from(payload.len()).map_err(|_| ProtocolError::FrameTooLarge {
            actual: u32::MAX,
            max: self.max_frame_size,
        })?;

        if len_u32 == 0 {
            return Err(ProtocolError::EmptyFrame);
        }
        if len_u32 > self.max_frame_size {
            return Err(ProtocolError::FrameTooLarge {
                actual: len_u32,
                max: self.max_frame_size,
            });
        }

        let mut frame = Vec::with_capacity(4 + payload.len());
        frame.extend_from_slice(&len_u32.to_be_bytes());
        frame.extend_from_slice(&payload);
        Ok(frame)
    }

    /// Decodes a single payload slice (without the 4-byte length prefix) and validates it.
    ///
    /// # Errors
    /// Returns [`ProtocolError`] if the payload is empty, oversized, malformed CBOR,
    /// or fails message validation.
    pub fn decode_payload(&self, payload: &[u8]) -> Result<ControlMessage, ProtocolError> {
        let len_u32 = u32::try_from(payload.len()).map_err(|_| ProtocolError::FrameTooLarge {
            actual: u32::MAX,
            max: self.max_frame_size,
        })?;
        if len_u32 == 0 {
            return Err(ProtocolError::EmptyFrame);
        }
        if len_u32 > self.max_frame_size {
            return Err(ProtocolError::FrameTooLarge {
                actual: len_u32,
                max: self.max_frame_size,
            });
        }

        let msg: ControlMessage =
            ciborium::from_reader(payload).map_err(|e| ProtocolError::Decode(e.to_string()))?;
        msg.validate()?;
        Ok(msg)
    }

    /// Encodes and writes a framed [`ControlMessage`] to an async writer, then flushes.
    ///
    /// # Errors
    /// Returns [`ProtocolError`] on validation, serialization, or I/O failure.
    pub async fn write_message<W>(
        &self,
        writer: &mut W,
        msg: &ControlMessage,
    ) -> Result<(), ProtocolError>
    where
        W: AsyncWrite + Unpin,
    {
        let frame = self.encode(msg)?;
        writer.write_all(&frame).await?;
        writer.flush().await?;
        Ok(())
    }

    /// Reads, bounds-checks, decodes, and validates a single [`ControlMessage`] from
    /// an async reader.
    ///
    /// # Errors
    /// Returns [`ProtocolError`] on EOF, oversized frame header, malformed CBOR, or
    /// validation failure.
    pub async fn read_message<R>(&self, reader: &mut R) -> Result<ControlMessage, ProtocolError>
    where
        R: AsyncRead + Unpin,
    {
        let mut header = [0u8; 4];
        match reader.read_exact(&mut header).await {
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => {
                return Err(ProtocolError::UnexpectedEof);
            }
            Err(e) => return Err(ProtocolError::Io(e)),
        }

        let payload_len = u32::from_be_bytes(header);
        if payload_len == 0 {
            return Err(ProtocolError::EmptyFrame);
        }
        if payload_len > self.max_frame_size {
            return Err(ProtocolError::FrameTooLarge {
                actual: payload_len,
                max: self.max_frame_size,
            });
        }

        let mut payload = vec![0u8; payload_len as usize];
        match reader.read_exact(&mut payload).await {
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => {
                return Err(ProtocolError::UnexpectedEof);
            }
            Err(e) => return Err(ProtocolError::Io(e)),
        }

        self.decode_payload(&payload)
    }
}
