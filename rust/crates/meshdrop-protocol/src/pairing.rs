//! Pairing-channel messages exchanged over the dedicated `meshdrop-pair/1` ALPN (`ADR-0008` §2.4).
//!
//! Pairing runs on its own ALPN so a pairing connection can never carry transfer traffic, and
//! transfer connections never accept pairing messages. Frames are a 4-byte big-endian length
//! followed by a CBOR-encoded [`PairingMessage`], bounded by [`MAX_PAIRING_FRAME_BYTES`].

use meshdrop_core::DeviceInfo;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::{ProtocolError, MAX_NOTE_LEN};

/// Maximum encoded pairing frame size.
pub const MAX_PAIRING_FRAME_BYTES: u32 = 16 * 1024;

/// Pairing message envelope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum PairingMessage {
    /// Joiner → host: identity metadata and proof of invite-secret possession.
    Request(PairRequest),
    /// Host → joiner: decision, host metadata, and host proof.
    Response(PairResponse),
}

/// Joiner pairing request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PairRequest {
    /// Pairing invite version the joiner parsed.
    pub invite_version: u8,
    /// Joiner metadata (its `device_id` must equal the TLS-authenticated SPKI identity).
    pub device: DeviceInfo,
    /// `pairing_proof(secret, Joiner, host, joiner, channel_binding)`.
    pub proof: [u8; 32],
    /// UDP port where the joiner accepts transfers (recorded by the host as an address hint).
    #[serde(default)]
    pub transfer_port: Option<u16>,
}

/// Host pairing response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PairResponse {
    /// Whether the host accepted and persisted the pairing.
    pub accepted: bool,
    /// Host metadata (present when accepted).
    pub device: Option<DeviceInfo>,
    /// `pairing_proof(secret, Host, host, joiner, channel_binding)` (present when accepted).
    pub proof: Option<[u8; 32]>,
    /// Human-readable rejection reason.
    pub reason: Option<String>,
    /// UDP port where the host accepts transfers (recorded by the joiner as an address hint).
    #[serde(default)]
    pub transfer_port: Option<u16>,
}

impl PairingMessage {
    /// Validates field bounds.
    ///
    /// # Errors
    /// Returns [`ProtocolError::InvalidMessage`] for invalid metadata or inconsistent fields.
    pub fn validate(&self) -> Result<(), ProtocolError> {
        match self {
            Self::Request(req) => req.device.validate().map_err(ProtocolError::from),
            Self::Response(resp) => {
                if let Some(device) = &resp.device {
                    device.validate()?;
                }
                if resp.accepted && (resp.device.is_none() || resp.proof.is_none()) {
                    return Err(ProtocolError::InvalidMessage(
                        "accepted PairResponse requires device and proof".to_string(),
                    ));
                }
                if resp.reason.as_ref().is_some_and(|r| r.len() > MAX_NOTE_LEN) {
                    return Err(ProtocolError::InvalidMessage(
                        "PairResponse reason too long".to_string(),
                    ));
                }
                Ok(())
            }
        }
    }
}

/// Encodes and writes one length-prefixed pairing frame.
///
/// # Errors
/// Returns [`ProtocolError`] on encode failure, oversize, or I/O error.
pub async fn write_pairing_message<W: AsyncWrite + Unpin>(
    writer: &mut W,
    msg: &PairingMessage,
) -> Result<(), ProtocolError> {
    msg.validate()?;
    let mut payload = Vec::new();
    ciborium::into_writer(msg, &mut payload).map_err(|e| ProtocolError::Encode(e.to_string()))?;
    let len = u32::try_from(payload.len()).unwrap_or(u32::MAX);
    if len > MAX_PAIRING_FRAME_BYTES {
        return Err(ProtocolError::FrameTooLarge {
            actual: len,
            max: MAX_PAIRING_FRAME_BYTES,
        });
    }
    writer.write_all(&len.to_be_bytes()).await?;
    writer.write_all(&payload).await?;
    writer.flush().await?;
    Ok(())
}

/// Reads, decodes, and validates one length-prefixed pairing frame.
///
/// # Errors
/// Returns [`ProtocolError`] on oversize, truncation, malformed CBOR, or invalid fields.
pub async fn read_pairing_message<R: AsyncRead + Unpin>(
    reader: &mut R,
) -> Result<PairingMessage, ProtocolError> {
    let mut len_buf = [0u8; 4];
    reader.read_exact(&mut len_buf).await.map_err(map_eof)?;
    let len = u32::from_be_bytes(len_buf);
    if len == 0 {
        return Err(ProtocolError::EmptyFrame);
    }
    if len > MAX_PAIRING_FRAME_BYTES {
        return Err(ProtocolError::FrameTooLarge {
            actual: len,
            max: MAX_PAIRING_FRAME_BYTES,
        });
    }
    let mut payload = vec![0u8; len as usize];
    reader.read_exact(&mut payload).await.map_err(map_eof)?;
    let msg: PairingMessage = ciborium::from_reader(payload.as_slice())
        .map_err(|e| ProtocolError::Decode(e.to_string()))?;
    msg.validate()?;
    Ok(msg)
}

fn map_eof(err: std::io::Error) -> ProtocolError {
    if err.kind() == std::io::ErrorKind::UnexpectedEof {
        ProtocolError::UnexpectedEof
    } else {
        ProtocolError::Io(err)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use meshdrop_core::DeviceId;

    fn device() -> DeviceInfo {
        DeviceInfo {
            device_id: DeviceId::from_bytes([3u8; 32]),
            name: "Pixel".to_string(),
            platform: "android".to_string(),
            app_version: "0.1.0".to_string(),
        }
    }

    #[tokio::test]
    async fn pairing_frames_roundtrip() {
        let msgs = [
            PairingMessage::Request(PairRequest {
                invite_version: 1,
                device: device(),
                proof: [9u8; 32],
                transfer_port: Some(4242),
            }),
            PairingMessage::Response(PairResponse {
                accepted: true,
                device: Some(device()),
                proof: Some([8u8; 32]),
                reason: None,
                transfer_port: None,
            }),
        ];
        for msg in msgs {
            let mut buf = Vec::new();
            write_pairing_message(&mut buf, &msg)
                .await
                .unwrap_or_else(|e| panic!("write: {e}"));
            let decoded = read_pairing_message(&mut buf.as_slice())
                .await
                .unwrap_or_else(|e| panic!("read: {e}"));
            assert_eq!(decoded, msg);
        }
    }

    #[tokio::test]
    async fn rejects_oversized_and_inconsistent_frames() {
        let mut oversized = (MAX_PAIRING_FRAME_BYTES + 1).to_be_bytes().to_vec();
        oversized.extend_from_slice(&[0u8; 8]);
        assert!(read_pairing_message(&mut oversized.as_slice())
            .await
            .is_err());

        let bad = PairingMessage::Response(PairResponse {
            accepted: true,
            device: None,
            proof: None,
            reason: None,
            transfer_port: None,
        });
        let mut buf = Vec::new();
        assert!(write_pairing_message(&mut buf, &bad).await.is_err());
    }
}
