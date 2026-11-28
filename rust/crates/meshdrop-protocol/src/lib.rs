//! Wire protocol message definitions, framing, and serialization for MeshDrop.
//!
//! All network inputs are treated as untrusted and validated strictly on decode.

pub mod codec;
pub mod error;
pub mod messages;

pub use codec::{FrameCodec, DEFAULT_MAX_FRAME_SIZE};
pub use error::ProtocolError;
pub use meshdrop_core::{
    negotiate_capabilities, CoreError, DeviceId, DeviceInfo, FileMetadata, HashAlgorithm,
    NegotiatedCapabilities, PeerCapabilities, ProtocolFeature, ProtocolVersion, TransferId,
};
pub use messages::{
    ClientHello, ControlMessage, Ping, Pong, ProtocolErrorCode, ProtocolErrorMessage, ServerHello,
    TransferAccept, TransferOffer, TransferReject, MAX_FILES_PER_OFFER, MAX_NOTE_LEN,
};

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    fn sample_device(seed: u8, name: &str) -> DeviceInfo {
        DeviceInfo {
            device_id: DeviceId::from_bytes([seed; 32]),
            name: name.to_string(),
            platform: "windows".to_string(),
            app_version: "0.1.0".to_string(),
        }
    }

    fn sample_offer() -> TransferOffer {
        TransferOffer {
            transfer_id: TransferId::from_bytes([7u8; 16]),
            sender_device_id: DeviceId::from_bytes([1u8; 32]),
            files: vec![
                FileMetadata {
                    relative_path: "docs/notes.txt".to_string(),
                    size_bytes: 512,
                    blake3_hash: Some([9u8; 32]),
                    mime_type: Some("text/plain".to_string()),
                },
                FileMetadata {
                    relative_path: "archive.tar".to_string(),
                    size_bytes: 1024,
                    blake3_hash: None,
                    mime_type: None,
                },
            ],
            total_size_bytes: 1536,
            note: Some("Phase 1.6 test offer".to_string()),
        }
    }

    #[tokio::test]
    async fn roundtrip_all_control_messages() {
        let codec = FrameCodec::default();
        let caps = PeerCapabilities::phase1_default();
        let negotiated = negotiate_capabilities(&caps, &caps).expect("negotiate default");

        let messages = vec![
            ControlMessage::ClientHello(ClientHello {
                version: ProtocolVersion::CURRENT,
                device: sample_device(1, "Sender PC"),
                capabilities: caps.clone(),
            }),
            ControlMessage::ServerHello(ServerHello {
                accepted: true,
                version: ProtocolVersion::CURRENT,
                device: sample_device(2, "Receiver PC"),
                capabilities: caps,
                negotiated: Some(negotiated),
                rejection_reason: None,
            }),
            ControlMessage::TransferOffer(sample_offer()),
            ControlMessage::TransferAccept(TransferAccept {
                transfer_id: TransferId::from_bytes([7u8; 16]),
            }),
            ControlMessage::TransferReject(TransferReject {
                transfer_id: TransferId::from_bytes([7u8; 16]),
                reason: Some("Declined by user".to_string()),
            }),
            ControlMessage::Ping(Ping {
                nonce: 42,
                timestamp_ms: 1_700_000_000,
            }),
            ControlMessage::Pong(Pong {
                nonce: 42,
                timestamp_ms: 1_700_000_005,
            }),
            ControlMessage::Error(ProtocolErrorMessage {
                code: ProtocolErrorCode::VersionMismatch,
                message: "major version 2 unsupported".to_string(),
            }),
        ];

        for msg in messages {
            let encoded = codec.encode(&msg).expect("encode valid message");
            let mut cursor = Cursor::new(encoded);
            let decoded = codec
                .read_message(&mut cursor)
                .await
                .expect("decode valid frame");
            assert_eq!(decoded, msg);
        }
    }

    #[tokio::test]
    async fn rejects_oversized_frame_before_allocating() {
        let codec = FrameCodec::new(256);
        let declared_len: u32 = u32::MAX;
        let mut fake_wire = Vec::new();
        fake_wire.extend_from_slice(&declared_len.to_be_bytes());
        fake_wire.extend_from_slice(&[0u8; 8]);

        let mut cursor = Cursor::new(fake_wire);
        let err = codec
            .read_message(&mut cursor)
            .await
            .expect_err("oversized header must fail");
        assert!(matches!(
            err,
            ProtocolError::FrameTooLarge {
                actual: u32::MAX,
                max: 256
            }
        ));
    }

    #[tokio::test]
    async fn rejects_empty_frame() {
        let codec = FrameCodec::default();
        let mut cursor = Cursor::new(0u32.to_be_bytes());
        let err = codec
            .read_message(&mut cursor)
            .await
            .expect_err("empty frame must fail");
        assert!(matches!(err, ProtocolError::EmptyFrame));
    }

    #[tokio::test]
    async fn rejects_malformed_cbor_payload() {
        let codec = FrameCodec::default();
        let garbage = [0xffu8, 0xfe, 0x00, 0x19, 0xaa];
        let mut wire = Vec::new();
        wire.extend_from_slice(&(garbage.len() as u32).to_be_bytes());
        wire.extend_from_slice(&garbage);

        let mut cursor = Cursor::new(wire);
        let err = codec
            .read_message(&mut cursor)
            .await
            .expect_err("malformed CBOR must fail");
        assert!(matches!(err, ProtocolError::Decode(_)));
    }

    #[tokio::test]
    async fn rejects_truncated_frame() {
        let codec = FrameCodec::default();
        let mut wire = Vec::new();
        wire.extend_from_slice(&100u32.to_be_bytes());
        wire.extend_from_slice(&[1, 2, 3]);

        let mut cursor = Cursor::new(wire);
        let err = codec
            .read_message(&mut cursor)
            .await
            .expect_err("truncated payload must fail");
        assert!(matches!(err, ProtocolError::UnexpectedEof));
    }

    #[test]
    fn rejects_invalid_offer_metadata_and_total_mismatch() {
        let mut bad_total = sample_offer();
        bad_total.total_size_bytes = 999_999;
        assert!(matches!(
            bad_total.validate(),
            Err(ProtocolError::InvalidMessage(_))
        ));

        let mut traversal = sample_offer();
        traversal.files[0].relative_path = "../../etc/passwd".to_string();
        assert!(matches!(
            traversal.validate(),
            Err(ProtocolError::Core(CoreError::InvalidFileMetadata(_)))
        ));

        let mut empty = sample_offer();
        empty.files.clear();
        empty.total_size_bytes = 0;
        assert!(matches!(
            empty.validate(),
            Err(ProtocolError::InvalidMessage(_))
        ));

        let mut case_collision = sample_offer();
        case_collision.files[1].relative_path = "DOCS/NOTES.TXT".to_string();
        assert!(matches!(
            case_collision.validate(),
            Err(ProtocolError::InvalidMessage(_))
        ));

        let mut unicode_collision = sample_offer();
        unicode_collision.files[0].relative_path = "caf\u{00e9}.txt".to_string();
        unicode_collision.files[1].relative_path = "cafe\u{0301}.txt".to_string();
        assert!(matches!(
            unicode_collision.validate(),
            Err(ProtocolError::InvalidMessage(_))
        ));
    }

    #[test]
    fn server_hello_validation_enforces_negotiated_capabilities_consistency() {
        let caps = PeerCapabilities::phase1_default();
        let missing_neg = ServerHello {
            accepted: true,
            version: ProtocolVersion::CURRENT,
            device: sample_device(2, "Recv"),
            capabilities: caps.clone(),
            negotiated: None,
            rejection_reason: None,
        };
        assert!(matches!(
            missing_neg.validate(),
            Err(ProtocolError::InvalidMessage(_))
        ));
    }
}
