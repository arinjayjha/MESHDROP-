//! Comprehensive unit, security, Windows NTFS junction/reparse, collision,
//! quota, manifest integrity, and fault-injection recovery tests for `meshdrop-storage`.

use std::fs;
use std::path::{Path, PathBuf};

use meshdrop_core::{
    canonical_offer_digest, DeviceId, FileId, FileMetadata, ProtocolVersion, TransferId,
    TransferResourceLimits,
};
use meshdrop_storage::{
    collision_candidate_name, FaultPoint, ResumeInspection, StorageConfig, StorageError,
    StorageManager, TransferManifest, STAGING_DIR_NAME,
};

struct TempTestDir {
    path: PathBuf,
}

impl TempTestDir {
    fn new(prefix: &str) -> Self {
        let tid = TransferId::new_random()
            .map(|id| id.to_hex())
            .unwrap_or_else(|_| "0000".to_string());
        let path = std::env::temp_dir().join(format!("meshdrop-st-{prefix}-{tid}"));
        let _ = fs::remove_dir_all(&path);
        if fs::create_dir_all(&path).is_err() {
            return Self { path };
        }
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempTestDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn deterministic_data(len: usize, seed: u8) -> Vec<u8> {
    (0..len)
        .map(|i| seed.wrapping_add((i % 251) as u8))
        .collect()
}

fn make_file_meta(name: &str, bytes: &[u8]) -> FileMetadata {
    FileMetadata {
        relative_path: name.to_string(),
        size_bytes: bytes.len() as u64,
        blake3_hash: Some(*blake3::hash(bytes).as_bytes()),
        mime_type: Some("application/octet-stream".to_string()),
    }
}

#[test]
fn manifest_serialization_validation_and_tamper_detection() {
    let tid = TransferId::from_bytes([0x12; 16]);
    let peer = DeviceId::from_bytes([0x34; 32]);
    let data_a = deterministic_data(70_000, 1);
    let data_b = deterministic_data(10_000, 2);
    let files = vec![
        make_file_meta("b.bin", &data_b),
        make_file_meta("a.bin", &data_a),
    ];
    let total = (data_a.len() + data_b.len()) as u64;

    let manifest = TransferManifest::from_offer(
        tid,
        peer,
        ProtocolVersion::V1_1,
        &files,
        total,
        64 * 1024,
        1_700_000_000_000,
    )
    .expect("create manifest");

    // Canonically sorted order: a.bin is FileId(0), b.bin is FileId(1).
    assert_eq!(manifest.files[0].file_id, FileId::new(0));
    assert_eq!(manifest.files[0].sanitized_filename, "a.bin");
    assert_eq!(
        manifest.files[0].staging_filename,
        "file_0000.part.meshdrop.tmp"
    );
    assert_eq!(manifest.files[0].chunk_count, 2);
    assert_eq!(manifest.files[1].file_id, FileId::new(1));
    assert_eq!(manifest.files[1].sanitized_filename, "b.bin");

    let encoded = manifest.encode_envelope(2 * 1024 * 1024).expect("encode");
    let decoded = TransferManifest::decode_envelope(&encoded, 2 * 1024 * 1024).expect("decode");
    assert_eq!(manifest, decoded);

    // Oversized manifest rejected before/after decode
    assert!(matches!(
        TransferManifest::decode_envelope(&encoded, 16),
        Err(StorageError::ManifestTooLarge { .. })
    ));

    // Single-bit tamper inside envelope rejected by payload_blake3 check
    let mut tampered = encoded.clone();
    let mid = tampered.len() / 2;
    tampered[mid] ^= 0x01;
    assert!(matches!(
        TransferManifest::decode_envelope(&tampered, 2 * 1024 * 1024),
        Err(StorageError::ManifestCorrupt(_))
    ));

    // Compact byte-string encoding keeps 16,384 chunks (1 GiB @ 64 KiB) well inside 2 MiB!
    let huge_geom_count = 16_384u64;
    let mut compact_manifest = TransferManifest::from_offer(
        tid,
        peer,
        ProtocolVersion::V1_1,
        &[FileMetadata {
            relative_path: "one_gib.bin".to_string(),
            size_bytes: huge_geom_count * 64 * 1024,
            blake3_hash: Some([0x77; 32]),
            mime_type: None,
        }],
        huge_geom_count * 64 * 1024,
        64 * 1024,
        1_700_000_000_000,
    )
    .expect("1 GiB manifest");
    let full_bm = meshdrop_core::ChunkBitmap::new_full(huge_geom_count).expect("bm");
    compact_manifest.files[0].verified_bitmap = full_bm.into_bytes();
    for i in 0..huge_geom_count {
        compact_manifest.files[0]
            .verified_chunk_hashes
            .insert(i, [0x11; 32]);
    }
    let big_encoded = compact_manifest
        .encode_envelope(2 * 1024 * 1024)
        .expect("16,384-chunk manifest fits cleanly in 2 MiB limit");
    assert!(big_encoded.len() < 750_000);
}

#[test]
fn storage_rejects_flat_violations_missing_hash_and_duplicate_chunks() {
    let root = TempTestDir::new("rejects");
    let mut cfg = StorageConfig::new(root.path());
    cfg.disk_space_headroom_bytes = 0;
    let mgr = StorageManager::open(cfg).expect("open mgr");
    let peer = DeviceId::from_bytes([1u8; 32]);

    // Reject nested directory path in Phase 2 flat mode
    let nested = FileMetadata {
        relative_path: "sub/file.txt".to_string(),
        size_bytes: 5,
        blake3_hash: Some(*blake3::hash(b"hello").as_bytes()),
        mime_type: None,
    };
    assert!(matches!(
        mgr.create_transfer_session(
            TransferId::new_random().expect("tid"),
            peer,
            ProtocolVersion::V1_1,
            &[nested],
            5,
            64 * 1024
        ),
        Err(StorageError::Core(_))
    ));

    // Reject missing whole-file BLAKE3 digest
    let no_hash = FileMetadata {
        relative_path: "file.txt".to_string(),
        size_bytes: 5,
        blake3_hash: None,
        mime_type: None,
    };
    assert!(matches!(
        mgr.create_transfer_session(
            TransferId::new_random().expect("tid"),
            peer,
            ProtocolVersion::V1_1,
            &[no_hash],
            5,
            64 * 1024
        ),
        Err(StorageError::OfferValidation(_))
    ));

    // Write valid chunk 0 twice -> DuplicateChunk
    let data = deterministic_data(70_000, 9);
    let meta = make_file_meta("dup.bin", &data);
    let mut session = mgr
        .create_transfer_session(
            TransferId::new_random().expect("tid"),
            peer,
            ProtocolVersion::V1_1,
            &[meta],
            data.len() as u64,
            64 * 1024,
        )
        .expect("create session");

    let c0 = &data[..64 * 1024];
    let c0_hash = *blake3::hash(c0).as_bytes();
    assert!(session
        .write_verified_chunk(FileId::new(0), 0, 0, c0_hash, c0)
        .expect("write c0")
        .is_none());

    assert!(matches!(
        session.write_verified_chunk(FileId::new(0), 0, 0, c0_hash, c0),
        Err(StorageError::DuplicateChunk { .. })
    ));

    // Reject corrupt chunk payload
    let c1 = &data[64 * 1024..];
    let wrong_hash = [0x99u8; 32];
    assert!(matches!(
        session.write_verified_chunk(FileId::new(0), 1, 64 * 1024, wrong_hash, c1),
        Err(StorageError::ChunkVerificationFailed { .. })
    ));
}

#[test]
fn non_colliding_atomic_finalization_never_overwrites_and_handles_empty_file() {
    let root = TempTestDir::new("collisions");
    let mut cfg = StorageConfig::new(root.path());
    cfg.disk_space_headroom_bytes = 0;
    let mgr = StorageManager::open(cfg).expect("open");
    let peer = DeviceId::from_bytes([2u8; 32]);

    // Pre-existing user file MUST NOT be overwritten!
    let existing_path = root.path().join("report.txt");
    fs::write(&existing_path, b"ORIGINAL USER DATA").expect("write existing");

    let payload = b"NEW INCOMING DATA";
    let empty_payload = b"";
    let files = vec![
        make_file_meta("report.txt", payload),
        make_file_meta("empty.bin", empty_payload),
    ];
    let mut session = mgr
        .create_transfer_session(
            TransferId::new_random().expect("tid"),
            peer,
            ProtocolVersion::V1_1,
            &files,
            payload.len() as u64,
            64 * 1024,
        )
        .expect("session");

    // Canonically: FileId(0) = "empty.bin", FileId(1) = "report.txt"
    let r_hash = *blake3::hash(payload).as_bytes();
    session
        .write_verified_chunk(FileId::new(1), 0, 0, r_hash, payload)
        .expect("write report");

    let finalized = session.finalize_transfer().expect("finalize transfer");
    assert_eq!(finalized.len(), 2);
    assert_eq!(finalized[0].finalized_filename, "empty.bin");
    assert_eq!(fs::read(&finalized[0].final_path).expect("read empty"), b"");
    assert_eq!(finalized[1].finalized_filename, "report (1).txt");
    assert_eq!(
        fs::read(&finalized[1].final_path).expect("read finalized"),
        payload
    );
    // Original file completely intact!
    assert_eq!(
        fs::read(&existing_path).expect("read original"),
        b"ORIGINAL USER DATA"
    );

    assert_eq!(collision_candidate_name("a.txt", 0), "a.txt");
    assert_eq!(collision_candidate_name("a.txt", 2), "a (2).txt");
    assert_eq!(collision_candidate_name(".env", 1), ".env (1)");
}

#[test]
fn whole_file_hash_mismatch_prevents_atomic_finalization() {
    let root = TempTestDir::new("badwhole");
    let mut cfg = StorageConfig::new(root.path());
    cfg.disk_space_headroom_bytes = 0;
    let mgr = StorageManager::open(cfg).expect("open");
    let peer = DeviceId::from_bytes([3u8; 32]);

    let data = deterministic_data(2048, 7);
    let mut meta = make_file_meta("badwhole.bin", &data);
    meta.blake3_hash = Some([0xef; 32]); // forged whole-file hash vs chunk hash!

    let tid = TransferId::new_random().expect("tid");
    let mut session = mgr
        .create_transfer_session(
            tid,
            peer,
            ProtocolVersion::V1_1,
            &[meta],
            data.len() as u64,
            64 * 1024,
        )
        .expect("session");

    let chunk_hash = *blake3::hash(&data).as_bytes();
    session
        .write_verified_chunk(FileId::new(0), 0, 0, chunk_hash, &data)
        .expect("chunk hash valid");

    let err = session
        .verify_and_finalize_file(FileId::new(0))
        .expect_err("whole file hash mismatch must prevent finalization");
    assert!(matches!(err, StorageError::WholeFileDigestMismatch { .. }));
    assert!(
        !root.path().join("badwhole.bin").exists(),
        "corrupted file must NEVER appear at destination"
    );
}

#[test]
fn staging_quota_and_disk_space_limits_are_enforced() {
    let root = TempTestDir::new("quotas");
    let mut cfg = StorageConfig::new(root.path());
    cfg.limits = TransferResourceLimits {
        max_per_peer_staging_bytes: 10_000,
        max_aggregate_staging_bytes: 15_000,
        ..TransferResourceLimits::default()
    };
    cfg.disk_space_headroom_bytes = 0;
    let mgr = StorageManager::open(cfg.clone()).expect("open");

    let peer_a = DeviceId::from_bytes([0xaa; 32]);
    let peer_b = DeviceId::from_bytes([0xbb; 32]);

    // Hold active paused transfer for 8,000 bytes from peer_a
    let data_8k = deterministic_data(8_000, 1);
    let s1 = mgr
        .create_transfer_session(
            TransferId::new_random().expect("t1"),
            peer_a,
            ProtocolVersion::V1_1,
            &[make_file_meta("one.bin", &data_8k)],
            8_000,
            64 * 1024,
        )
        .expect("s1 within quota");
    let _ = s1.pause_and_persist().expect("pause s1");

    // Second 3,000 byte transfer from peer_a exceeds per-peer 10,000 limit
    let data_3k = deterministic_data(3_000, 2);
    assert!(matches!(
        mgr.create_transfer_session(
            TransferId::new_random().expect("t2"),
            peer_a,
            ProtocolVersion::V1_1,
            &[make_file_meta("two.bin", &data_3k)],
            3_000,
            64 * 1024,
        ),
        Err(StorageError::StagingQuotaExceeded {
            kind: "per-peer",
            ..
        })
    ));

    // 8,000 from peer_b passes per-peer (8k <= 10k) but exceeds aggregate (8k + 8k = 16k > 15k)
    assert!(matches!(
        mgr.create_transfer_session(
            TransferId::new_random().expect("t3"),
            peer_b,
            ProtocolVersion::V1_1,
            &[make_file_meta("three.bin", &data_8k)],
            8_000,
            64 * 1024,
        ),
        Err(StorageError::StagingQuotaExceeded {
            kind: "aggregate",
            ..
        })
    ));

    // Impossibly high disk space requirement fails cleanly
    let mut tight_cfg = StorageConfig::new(root.path());
    tight_cfg.disk_space_headroom_bytes = u64::MAX / 2;
    let tight_mgr = StorageManager::open(tight_cfg).expect("open tight");
    assert!(matches!(
        tight_mgr.create_transfer_session(
            TransferId::new_random().expect("t4"),
            peer_b,
            ProtocolVersion::V1_1,
            &[make_file_meta("four.bin", &data_3k)],
            3_000,
            64 * 1024,
        ),
        Err(StorageError::InsufficientDiskSpace { .. })
    ));
}

#[test]
fn exclusive_lock_and_resume_revalidation_detects_tampering_and_corrupt_manifest() {
    let root = TempTestDir::new("resume_reval");
    let mut cfg = StorageConfig::new(root.path());
    cfg.disk_space_headroom_bytes = 0;
    cfg.durability_checkpoint_chunks = 2;
    let mgr = StorageManager::open(cfg).expect("open");

    let peer = DeviceId::from_bytes([0x55; 32]);
    let wrong_peer = DeviceId::from_bytes([0x66; 32]);
    let data = deterministic_data(3 * 64 * 1024 + 512, 4);
    let meta = make_file_meta("resume.bin", &data);
    let tid = TransferId::new_random().expect("tid");
    let offer_digest = canonical_offer_digest(
        ProtocolVersion::V1_1,
        peer,
        std::slice::from_ref(&meta),
        data.len() as u64,
    )
    .expect("digest");

    let mut session = mgr
        .create_transfer_session(
            tid,
            peer,
            ProtocolVersion::V1_1,
            &[meta],
            data.len() as u64,
            64 * 1024,
        )
        .expect("create");

    // Lock prevents concurrent open_for_resume on same TransferId
    assert!(matches!(
        mgr.open_for_resume(tid, peer, offer_digest, ProtocolVersion::V1_1),
        Err(StorageError::TransferLocked(_))
    ));

    // Write chunks 0 and 1 (triggers checkpoint because batch = 2), plus chunk 2 uncommitted
    for idx in 0..3u64 {
        let off = idx * 64 * 1024;
        let slice = &data[off as usize..(off as usize + 64 * 1024)];
        let h = *blake3::hash(slice).as_bytes();
        let _ = session
            .write_verified_chunk(FileId::new(0), idx, off, h, slice)
            .expect("write");
    }
    let _ = session.pause_and_persist().expect("pause");

    // Wrong peer or wrong offer digest cannot resume
    assert!(matches!(
        mgr.open_for_resume(tid, wrong_peer, offer_digest, ProtocolVersion::V1_1)
            .expect("inspect"),
        ResumeInspection::Rejected { .. }
    ));
    assert!(matches!(
        mgr.open_for_resume(tid, peer, [0x00; 32], ProtocolVersion::V1_1)
            .expect("inspect"),
        ResumeInspection::Rejected { .. }
    ));

    // Corrupt byte 10 of chunk 0 inside staging file! Resume revalidation MUST catch this
    // and clear chunk 0 while preserving intact chunks 1 and 2!
    let staged_file = root
        .path()
        .join(STAGING_DIR_NAME)
        .join(tid.to_hex())
        .join("file_0000.part.meshdrop.tmp");
    {
        let mut bytes = fs::read(&staged_file).expect("read staged");
        bytes[10] ^= 0xff;
        fs::write(&staged_file, bytes).expect("corrupt chunk 0 on disk");
    }

    let resumed = mgr
        .open_for_resume(tid, peer, offer_digest, ProtocolVersion::V1_1)
        .expect("open resume");
    let mut session2 = match resumed {
        ResumeInspection::Ready(s) => *s,
        ResumeInspection::Rejected { reason, .. } => panic!("unexpected reject: {reason}"),
    };
    let bm = session2.file_bitmap(FileId::new(0)).expect("bm");
    assert!(!bm.get(0).expect("g0"), "corrupted chunk 0 must be cleared");
    assert!(bm.get(1).expect("g1"), "intact chunk 1 preserved");
    assert!(bm.get(2).expect("g2"), "intact chunk 2 preserved");

    // Re-send chunk 0 and tail chunk 3 to complete cleanly!
    let c0 = &data[0..64 * 1024];
    session2
        .write_verified_chunk(FileId::new(0), 0, 0, *blake3::hash(c0).as_bytes(), c0)
        .expect("re-write c0");
    let c3_off = 3 * 64 * 1024;
    let c3 = &data[c3_off..];
    session2
        .write_verified_chunk(
            FileId::new(0),
            3,
            c3_off as u64,
            *blake3::hash(c3).as_bytes(),
            c3,
        )
        .expect("write c3");

    let finalized = session2.finalize_transfer().expect("finalize");
    assert_eq!(
        fs::read(&finalized[0].final_path).expect("final read"),
        data
    );
    assert!(
        !root
            .path()
            .join(STAGING_DIR_NAME)
            .join(tid.to_hex())
            .exists(),
        "staging dir must be cleaned up on completion"
    );

    // Also test corrupt manifest quarantine
    let tid_corrupt = TransferId::new_random().expect("tid2");
    let data2 = deterministic_data(4096, 8);
    let m2 = make_file_meta("corrupt_manifest.bin", &data2);
    let d2 = canonical_offer_digest(
        ProtocolVersion::V1_1,
        peer,
        std::slice::from_ref(&m2),
        data2.len() as u64,
    )
    .expect("d2");
    let s_corrupt = mgr
        .create_transfer_session(
            tid_corrupt,
            peer,
            ProtocolVersion::V1_1,
            &[m2],
            data2.len() as u64,
            64 * 1024,
        )
        .expect("s_corrupt");
    let _ = s_corrupt.pause_and_persist().expect("pause");
    let manifest_path = root
        .path()
        .join(STAGING_DIR_NAME)
        .join(tid_corrupt.to_hex())
        .join("manifest.cbor");
    fs::write(&manifest_path, b"NOT-VALID-CBOR").expect("corrupt manifest");

    let inspect = mgr
        .open_for_resume(tid_corrupt, peer, d2, ProtocolVersion::V1_1)
        .expect("inspect corrupt");
    assert!(matches!(
        inspect,
        ResumeInspection::Rejected {
            was_corrupt: true,
            ..
        }
    ));
    assert!(
        !manifest_path.parent().expect("parent").exists(),
        "corrupt staging dir must be quarantined/removed cleanly"
    );
}

#[test]
fn fault_injection_at_all_seven_persistence_boundaries_recovers_safely() {
    let points = [
        FaultPoint::BeforeChunkWrite,
        FaultPoint::BeforeFileSync,
        FaultPoint::BeforeManifestWrite,
        FaultPoint::DuringManifestReplace,
        FaultPoint::BeforeWholeFileVerify,
        FaultPoint::BeforeFileFinalize,
        FaultPoint::AfterFileFinalizeBeforeManifestUpdate,
    ];

    for (case_idx, fault) in points.into_iter().enumerate() {
        let root = TempTestDir::new(&format!("fault_{case_idx}"));
        let mut cfg = StorageConfig::new(root.path());
        cfg.disk_space_headroom_bytes = 0;
        cfg.durability_checkpoint_chunks = 1;
        let mgr = StorageManager::open(cfg).expect("open");

        let peer = DeviceId::from_bytes([0x77; 32]);
        let data = deterministic_data(64 * 1024 + 1234, (case_idx + 1) as u8);
        let meta = make_file_meta("fault_file.bin", &data);
        let tid = TransferId::new_random().expect("tid");
        let digest = canonical_offer_digest(
            ProtocolVersion::V1_1,
            peer,
            std::slice::from_ref(&meta),
            data.len() as u64,
        )
        .expect("digest");

        let mut session = mgr
            .create_transfer_session(
                tid,
                peer,
                ProtocolVersion::V1_1,
                &[meta],
                data.len() as u64,
                64 * 1024,
            )
            .expect("create");

        let c0 = &data[..64 * 1024];
        let c1 = &data[64 * 1024..];

        match fault {
            FaultPoint::BeforeChunkWrite
            | FaultPoint::BeforeFileSync
            | FaultPoint::BeforeManifestWrite
            | FaultPoint::DuringManifestReplace => {
                // Inject fault on chunk 1 after chunk 0 succeeds
                session
                    .write_verified_chunk(FileId::new(0), 0, 0, *blake3::hash(c0).as_bytes(), c0)
                    .expect("chunk 0 succeeds");
                session.set_fault_point(Some(fault));
                let err = session
                    .write_verified_chunk(
                        FileId::new(0),
                        1,
                        64 * 1024,
                        *blake3::hash(c1).as_bytes(),
                        c1,
                    )
                    .expect_err("fault injected");
                assert!(matches!(err, StorageError::InjectedFault(_)));
                drop(session);

                // Resume MUST see chunk 1 as missing and NEVER mark transfer completed!
                assert!(!root.path().join("fault_file.bin").exists());
                let ResumeInspection::Ready(mut resumed) = mgr
                    .open_for_resume(tid, peer, digest, ProtocolVersion::V1_1)
                    .expect("resume")
                else {
                    panic!("expected resumable session for {fault:?}");
                };
                assert!(resumed
                    .file_bitmap(FileId::new(0))
                    .expect("bm")
                    .get(0)
                    .expect("c0"));
                assert!(!resumed
                    .file_bitmap(FileId::new(0))
                    .expect("bm")
                    .get(1)
                    .expect("c1"));
                resumed
                    .write_verified_chunk(
                        FileId::new(0),
                        1,
                        64 * 1024,
                        *blake3::hash(c1).as_bytes(),
                        c1,
                    )
                    .expect("finish chunk 1");
                let finalized = resumed.finalize_transfer().expect("complete");
                assert_eq!(fs::read(&finalized[0].final_path).expect("read"), data);
            }
            FaultPoint::BeforeWholeFileVerify
            | FaultPoint::BeforeFileFinalize
            | FaultPoint::AfterFileFinalizeBeforeManifestUpdate => {
                session
                    .write_verified_chunk(FileId::new(0), 0, 0, *blake3::hash(c0).as_bytes(), c0)
                    .expect("chunk 0");
                session
                    .write_verified_chunk(
                        FileId::new(0),
                        1,
                        64 * 1024,
                        *blake3::hash(c1).as_bytes(),
                        c1,
                    )
                    .expect("chunk 1");
                session.set_fault_point(Some(fault));
                let err = session
                    .verify_and_finalize_file(FileId::new(0))
                    .expect_err("finalize fault injected");
                assert!(matches!(err, StorageError::InjectedFault(_)));
                drop(session);

                let ResumeInspection::Ready(mut resumed) = mgr
                    .open_for_resume(tid, peer, digest, ProtocolVersion::V1_1)
                    .expect("resume")
                else {
                    panic!("expected resumable session for {fault:?}");
                };
                // Fill missing chunks cleanly via bitmap (AfterFileFinalizeBeforeManifestUpdate resets missing staging file safely)
                let missing: Vec<u64> = resumed
                    .file_bitmap(FileId::new(0))
                    .expect("bm")
                    .iter_missing()
                    .collect();
                for m in missing {
                    let off = (m as usize) * 64 * 1024;
                    let end = (off + 64 * 1024).min(data.len());
                    let slice = &data[off..end];
                    resumed
                        .write_verified_chunk(
                            FileId::new(0),
                            m,
                            off as u64,
                            *blake3::hash(slice).as_bytes(),
                            slice,
                        )
                        .expect("rewrite missing");
                }
                let finalized = resumed.finalize_transfer().expect("complete");
                assert_eq!(fs::read(&finalized[0].final_path).expect("read"), data);
            }
        }
    }
}

#[test]
fn cleanup_removes_expired_and_committed_staging_directories() {
    let root = TempTestDir::new("cleanup");
    let mut cfg = StorageConfig::new(root.path());
    cfg.disk_space_headroom_bytes = 0;
    cfg.staging_ttl_ms = 0; // Expire immediately after creation!
    let mgr = StorageManager::open(cfg).expect("open");

    let peer = DeviceId::from_bytes([0x88; 32]);
    let data = b"expired partial transfer";
    let tid = TransferId::new_random().expect("tid");
    let session = mgr
        .create_transfer_session(
            tid,
            peer,
            ProtocolVersion::V1_1,
            &[make_file_meta("expired.txt", data)],
            data.len() as u64,
            64 * 1024,
        )
        .expect("session");
    let _ = session.pause_and_persist().expect("pause");
    std::thread::sleep(std::time::Duration::from_millis(5));

    let report = mgr.cleanup_stale_transfers().expect("cleanup");
    assert_eq!(report.removed_dirs, 1);
    assert!(!root
        .path()
        .join(STAGING_DIR_NAME)
        .join(tid.to_hex())
        .exists());
}

#[cfg(windows)]
#[test]
fn windows_ntfs_junctions_in_dest_root_or_staging_are_rejected() {
    let root = TempTestDir::new("win_junction");
    let target = root.path().join("outside_target");
    fs::create_dir_all(&target).expect("create target");

    // 1. Reject NTFS junction as destination root itself
    let junction_dest = root.path().join("junction_dest");
    let status = std::process::Command::new("cmd")
        .args(["/C", "mklink", "/J"])
        .arg(&junction_dest)
        .arg(&target)
        .output()
        .expect("create NTFS junction");
    assert!(
        status.status.success(),
        "mklink /J failed: {}",
        String::from_utf8_lossy(&status.stderr)
    );

    let err = match StorageManager::open(StorageConfig::new(&junction_dest)) {
        Ok(_) => panic!("junction destination root MUST be rejected"),
        Err(e) => e,
    };
    assert!(
        matches!(err, StorageError::UnsafePath(_)),
        "expected UnsafePath for junction dest_root, got {err:?}"
    );

    // 2. Reject pre-planted NTFS junction at <dest_root>/.meshdrop-staging
    let real_dest = root.path().join("real_dest");
    fs::create_dir_all(&real_dest).expect("real_dest");
    let staging_junction = real_dest.join(STAGING_DIR_NAME);
    let status2 = std::process::Command::new("cmd")
        .args(["/C", "mklink", "/J"])
        .arg(&staging_junction)
        .arg(&target)
        .output()
        .expect("create staging junction");
    assert!(status2.status.success());

    let err2 = match StorageManager::open(StorageConfig::new(&real_dest)) {
        Ok(_) => panic!("junction .meshdrop-staging MUST be rejected"),
        Err(e) => e,
    };
    assert!(
        matches!(err2, StorageError::UnsafePath(_)),
        "expected UnsafePath for staging junction, got {err2:?}"
    );
}
