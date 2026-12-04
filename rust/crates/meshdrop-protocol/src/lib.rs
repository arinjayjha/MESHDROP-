//! Wire protocol message definitions, framing, and serialization for MeshDrop.
//!
//! All network inputs are treated as untrusted and validated strictly on decode.

pub mod codec;
pub mod data_plane;
pub mod error;
pub mod messages;
pub mod pairing;

pub use codec::{FrameCodec, DEFAULT_MAX_FRAME_SIZE};
pub use data_plane::{
    read_stream_frame_into, write_chunk_frame, ChunkFrameHeader, FileStreamHeader, StreamFrameItem,
    StreamTrailer, CHUNK_FRAME_MAGIC, CHUNK_HEADER_LEN, FILE_STREAM_HEADER_LEN, FILE_STREAM_MAGIC,
    STREAM_END_MAGIC, STREAM_TRAILER_LEN,
};
pub use error::ProtocolError;
pub use meshdrop_core::{
    negotiate_capabilities, ChunkBitmap, ChunkGeometry, CoreError, DeviceId, DeviceInfo, FileId,
    FileMetadata, FileResumeState, FileResumeStatus, HashAlgorithm, NegotiatedCapabilities,
    PeerCapabilities, ProtocolFeature, ProtocolVersion, TransferId,
};
pub use messages::{
    ClientHello, ControlMessage, Ping, Pong, ProtocolErrorCode, ProtocolErrorMessage, ServerHello,
    TransferAccept, TransferCancel, TransferComplete, TransferFailure, TransferOffer,
    TransferPause, TransferProgress, TransferReject, TransferResumeRequest, TransferResumeResponse,
    MAX_FILES_PER_OFFER, MAX_NOTE_LEN,
};
pub use pairing::{
    read_pairing_message, write_pairing_message, PairRequest, PairResponse, PairingMessage,
    MAX_PAIRING_FRAME_BYTES,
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
            preferred_chunk_size_bytes: Some(256 * 1024),
        }
    }

    #[tokio::test]
    async fn roundtrip_all_control_messages() {
        let codec = FrameCodec::default();
        let caps = PeerCapabilities::phase2_default();
        let negotiated = negotiate_capabilities(&caps, &caps).expect("negotiate default");
        let tid = TransferId::from_bytes([7u8; 16]);
        let digest = [0x42u8; 32];

        let mut bitmap = ChunkBitmap::new_empty(3).expect("bm");
        bitmap.mark_verified(0).expect("mark 0");
        bitmap.mark_verified(2).expect("mark 2");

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
                transfer_id: tid,
                chunk_size_bytes: 256 * 1024,
            }),
            ControlMessage::TransferReject(TransferReject {
                transfer_id: tid,
                reason: Some("Declined by user".to_string()),
            }),
            ControlMessage::TransferResumeRequest(TransferResumeRequest {
                transfer_id: tid,
                sender_device_id: DeviceId::from_bytes([1u8; 32]),
                canonical_offer_digest: digest,
                protocol_version: ProtocolVersion::V1_1,
            }),
            ControlMessage::TransferResumeResponse(TransferResumeResponse {
                transfer_id: tid,
                canonical_offer_digest: digest,
                resumable: true,
                chunk_size_bytes: Some(256 * 1024),
                files: vec![FileResumeState {
                    file_id: FileId::new(0),
                    chunk_count: 3,
                    verified_bitmap: bitmap.into_bytes(),
                    verified_bytes: 256 * 1024 + 1024,
                    status: FileResumeStatus::Partial,
                }],
                reason: None,
            }),
            ControlMessage::TransferProgress(TransferProgress {
                transfer_id: tid,
                file_id: FileId::new(0),
                verified_chunks: 2,
                verified_bytes: 257_024,
                total_transfer_verified_bytes: 257_024,
            }),
            ControlMessage::TransferPause(TransferPause {
                transfer_id: tid,
                reason: Some("Paused by sender".to_string()),
            }),
            ControlMessage::TransferCancel(TransferCancel {
                transfer_id: tid,
                reason: Some("Cancelled by user".to_string()),
            }),
            ControlMessage::TransferComplete(TransferComplete {
                transfer_id: tid,
                verified_files: 2,
                total_bytes_verified: 1536,
            }),
            ControlMessage::TransferFailure(TransferFailure {
                transfer_id: tid,
                file_id: Some(FileId::new(1)),
                code: ProtocolErrorCode::DigestMismatch,
                retryable: false,
                message: "whole-file BLAKE3 mismatch".to_string(),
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

    #[test]
    fn resume_response_validation_rejects_malformed_bitmaps_and_invariants() {
        let tid = TransferId::from_bytes([7u8; 16]);
        let bad_non_resumable = TransferResumeResponse {
            transfer_id: tid,
            canonical_offer_digest: [0x11; 32],
            resumable: false,
            chunk_size_bytes: Some(65_536),
            files: vec![],
            reason: Some("not found".to_string()),
        };
        assert!(bad_non_resumable.validate().is_err());

        let dirty_bitmap = TransferResumeResponse {
            transfer_id: tid,
            canonical_offer_digest: [0x11; 32],
            resumable: true,
            chunk_size_bytes: Some(65_536),
            files: vec![FileResumeState {
                file_id: FileId::new(0),
                chunk_count: 1,
                verified_bitmap: vec![0x02], // bit 1 is unused padding!
                verified_bytes: 0,
                status: FileResumeStatus::Pending,
            }],
            reason: None,
        };
        assert!(matches!(
            dirty_bitmap.validate(),
            Err(ProtocolError::Core(CoreError::InvalidBitmap(_)))
        ));

        // Out-of-range file_id and status vs verified_bytes mismatch rejected
        let bad_file_id_resp = TransferResumeResponse {
            transfer_id: tid,
            canonical_offer_digest: [0x11; 32],
            resumable: true,
            chunk_size_bytes: Some(65_536),
            files: vec![FileResumeState {
                file_id: FileId::new(9),
                chunk_count: 1,
                verified_bitmap: vec![0x00],
                verified_bytes: 0,
                status: FileResumeStatus::Pending,
            }],
            reason: None,
        };
        assert!(matches!(
            bad_file_id_resp.validate(),
            Err(ProtocolError::InvalidMessage(_))
        ));

        let bad_status_resp = TransferResumeResponse {
            transfer_id: tid,
            canonical_offer_digest: [0x11; 32],
            resumable: true,
            chunk_size_bytes: Some(65_536),
            files: vec![FileResumeState {
                file_id: FileId::new(0),
                chunk_count: 1,
                verified_bitmap: vec![0x01],
                verified_bytes: 65_536,
                status: FileResumeStatus::Pending,
            }],
            reason: None,
        };
        assert!(matches!(
            bad_status_resp.validate(),
            Err(ProtocolError::InvalidMessage(_))
        ));
    }

    #[test]
    fn progress_and_resume_request_validation_rejects_malformed_fields() {
        let tid = TransferId::from_bytes([7u8; 16]);
        let sender = DeviceId::from_bytes([1u8; 32]);

        // Bad TransferResumeRequest: v1.0, zero transfer_id, zero digest
        assert!(TransferResumeRequest {
            transfer_id: tid,
            sender_device_id: sender,
            canonical_offer_digest: [0x42; 32],
            protocol_version: ProtocolVersion::V1_0,
        }
        .validate()
        .is_err());
        assert!(TransferResumeRequest {
            transfer_id: TransferId::from_bytes([0u8; 16]),
            sender_device_id: sender,
            canonical_offer_digest: [0x42; 32],
            protocol_version: ProtocolVersion::V1_1,
        }
        .validate()
        .is_err());
        assert!(TransferResumeRequest {
            transfer_id: tid,
            sender_device_id: sender,
            canonical_offer_digest: [0u8; 32],
            protocol_version: ProtocolVersion::V1_1,
        }
        .validate()
        .is_err());

        // Bad TransferProgress cases
        let invalid_cases = [
            // file_id out of bounds
            TransferProgress {
                transfer_id: tid,
                file_id: FileId::new(MAX_FILES_PER_OFFER as u32),
                verified_chunks: 1,
                verified_bytes: 65_536,
                total_transfer_verified_bytes: 65_536,
            },
            // per-file bytes > transfer total
            TransferProgress {
                transfer_id: tid,
                file_id: FileId::new(0),
                verified_chunks: 1,
                verified_bytes: 65_536,
                total_transfer_verified_bytes: 32_768,
            },
            // zero chunks with non-zero bytes
            TransferProgress {
                transfer_id: tid,
                file_id: FileId::new(0),
                verified_chunks: 0,
                verified_bytes: 100,
                total_transfer_verified_bytes: 100,
            },
            // non-zero chunks with zero bytes
            TransferProgress {
                transfer_id: tid,
                file_id: FileId::new(0),
                verified_chunks: 1,
                verified_bytes: 0,
                total_transfer_verified_bytes: 0,
            },
            // bytes too small for 3 chunks (first 2 must be >= 64 KiB each = 131_072)
            TransferProgress {
                transfer_id: tid,
                file_id: FileId::new(0),
                verified_chunks: 3,
                verified_bytes: 100_000,
                total_transfer_verified_bytes: 100_000,
            },
            // bytes too large for 1 chunk (> 4 MiB)
            TransferProgress {
                transfer_id: tid,
                file_id: FileId::new(0),
                verified_chunks: 1,
                verified_bytes: 5 * 1024 * 1024,
                total_transfer_verified_bytes: 5 * 1024 * 1024,
            },
        ];
        for bad in invalid_cases {
            assert!(
                ControlMessage::TransferProgress(bad).validate().is_err(),
                "expected invalid TransferProgress {bad:?} to fail validation"
            );
        }
    }

    #[tokio::test]
    async fn data_plane_stream_validates_headers_gaps_and_rejects_faults() {
        let tid = TransferId::from_bytes([0x55; 16]);
        let digest = [0xaa; 32];
        let file_id = FileId::new(0);
        let chunk_size = 64 * 1024;
        // 2 chunks + 100-byte tail chunk -> 3 chunks total
        let file_size = u64::from(chunk_size) * 2 + 100;
        let geom = ChunkGeometry::new(file_size, chunk_size).expect("geom");

        let chunk0 = vec![0x11u8; chunk_size as usize];
        let chunk2 = vec![0x33u8; 100]; // chunk 1 skipped (already verified during resume!)

        let hdr = FileStreamHeader {
            transfer_id: tid,
            canonical_offer_digest: digest,
            file_id,
            chunk_size_bytes: chunk_size,
            flags: 0,
        };
        let mut wire = Vec::new();
        hdr.write_to(&mut wire).await.expect("write hdr");

        let c0_hdr = ChunkFrameHeader {
            transfer_id: tid,
            file_id,
            chunk_index: 0,
            offset_bytes: 0,
            payload_len: chunk0.len() as u32,
            chunk_blake3: *blake3::hash(&chunk0).as_bytes(),
        };
        write_chunk_frame(&mut wire, &c0_hdr, &chunk0)
            .await
            .expect("write c0");

        let c2_hdr = ChunkFrameHeader {
            transfer_id: tid,
            file_id,
            chunk_index: 2,
            offset_bytes: u64::from(chunk_size) * 2,
            payload_len: chunk2.len() as u32,
            chunk_blake3: *blake3::hash(&chunk2).as_bytes(),
        };
        write_chunk_frame(&mut wire, &c2_hdr, &chunk2)
            .await
            .expect("write c2");

        let trailer = StreamTrailer {
            transfer_id: tid,
            file_id,
            chunks_sent: 2,
        };
        trailer.write_to(&mut wire).await.expect("write trailer");

        // Happy-path read with gap (chunk 0 -> chunk 2 -> End)
        let mut cursor = Cursor::new(&wire);
        let parsed_hdr = FileStreamHeader::read_from(&mut cursor)
            .await
            .expect("read hdr");
        assert_eq!(parsed_hdr, hdr);

        let mut buf = Vec::new();
        let mut last = None;
        let item0 = read_stream_frame_into(&mut cursor, tid, file_id, &geom, last, &mut buf)
            .await
            .expect("read c0");
        assert_eq!(item0, StreamFrameItem::Chunk(c0_hdr));
        assert_eq!(buf, chunk0);
        last = Some(0);

        let item2 = read_stream_frame_into(&mut cursor, tid, file_id, &geom, last, &mut buf)
            .await
            .expect("read c2");
        assert_eq!(item2, StreamFrameItem::Chunk(c2_hdr));
        assert_eq!(buf, chunk2);
        last = Some(2);

        let end = read_stream_frame_into(&mut cursor, tid, file_id, &geom, last, &mut buf)
            .await
            .expect("read end");
        assert_eq!(
            end,
            StreamFrameItem::End(StreamTrailer {
                transfer_id: tid,
                file_id,
                chunks_sent: 2
            })
        );

        // Fault 1: truncated stream before trailer
        let truncated = &wire[..wire.len() - 10];
        let mut c_trunc = Cursor::new(truncated);
        let _ = FileStreamHeader::read_from(&mut c_trunc)
            .await
            .expect("hdr");
        let _ = read_stream_frame_into(&mut c_trunc, tid, file_id, &geom, None, &mut buf)
            .await
            .expect("c0");
        let _ = read_stream_frame_into(&mut c_trunc, tid, file_id, &geom, Some(0), &mut buf)
            .await
            .expect("c2");
        assert!(matches!(
            read_stream_frame_into(&mut c_trunc, tid, file_id, &geom, Some(2), &mut buf).await,
            Err(ProtocolError::TruncatedStream(_))
        ));

        // Fault 2: corrupt chunk digest
        let mut corrupt = wire.clone();
        let corrupt_byte_idx = FILE_STREAM_HEADER_LEN + CHUNK_HEADER_LEN + 5;
        corrupt[corrupt_byte_idx] ^= 0xff;
        let mut c_bad = Cursor::new(&corrupt);
        let _ = FileStreamHeader::read_from(&mut c_bad).await.expect("hdr");
        assert!(matches!(
            read_stream_frame_into(&mut c_bad, tid, file_id, &geom, None, &mut buf).await,
            Err(ProtocolError::ChunkDigestMismatch { chunk_index: 0, .. })
        ));

        // Fault 3: oversized chunk payload rejected before allocating
        let mut bad_stream = Vec::new();
        hdr.write_to(&mut bad_stream).await.expect("hdr");
        let huge_hdr = ChunkFrameHeader {
            transfer_id: tid,
            file_id,
            chunk_index: 0,
            offset_bytes: 0,
            payload_len: u32::MAX,
            chunk_blake3: [0u8; 32],
        };
        bad_stream.extend_from_slice(&huge_hdr.encode());
        let mut c_huge = Cursor::new(&bad_stream);
        let _ = FileStreamHeader::read_from(&mut c_huge).await.expect("hdr");
        assert!(matches!(
            read_stream_frame_into(&mut c_huge, tid, file_id, &geom, None, &mut buf).await,
            Err(ProtocolError::ChunkTooLarge {
                actual: u32::MAX,
                ..
            })
        ));

        // Fault 4: wrong transfer ID or file ID or duplicate chunk
        let mut dup_stream = Vec::new();
        hdr.write_to(&mut dup_stream).await.expect("hdr");
        write_chunk_frame(&mut dup_stream, &c0_hdr, &chunk0)
            .await
            .expect("c0");
        write_chunk_frame(&mut dup_stream, &c0_hdr, &chunk0)
            .await
            .expect("dup c0");
        let mut c_dup = Cursor::new(&dup_stream);
        let _ = FileStreamHeader::read_from(&mut c_dup).await.expect("hdr");
        let _ = read_stream_frame_into(&mut c_dup, tid, file_id, &geom, None, &mut buf)
            .await
            .expect("first c0");
        assert!(matches!(
            read_stream_frame_into(&mut c_dup, tid, file_id, &geom, Some(0), &mut buf).await,
            Err(ProtocolError::DuplicateChunk(0))
        ));

        // Fault 5: invalid stream magic
        let mut bad_hdr = [0u8; FILE_STREAM_HEADER_LEN];
        bad_hdr[..4].copy_from_slice(b"NOPE");
        assert!(matches!(
            FileStreamHeader::decode(&bad_hdr),
            Err(ProtocolError::InvalidStreamHeader(_))
        ));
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
            version: ProtocolVersion::V1_0,
            device: sample_device(2, "Recv"),
            capabilities: caps,
            negotiated: None,
            rejection_reason: None,
        };
        assert!(matches!(
            missing_neg.validate(),
            Err(ProtocolError::InvalidMessage(_))
        ));
    }
}
