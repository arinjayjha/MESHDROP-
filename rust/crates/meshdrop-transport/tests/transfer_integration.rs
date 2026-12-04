//! Comprehensive Phase 2 peer-to-peer QUIC transfer integration tests covering:
//! small/empty/multi-file/large transfers, concurrency bounds, progress accuracy,
//! adverse wire faults, rejections, cancellation, pause/disconnect + resume,
//! corrupt manifests, changed source files, destination collisions, and disk exhaustion.

use rustls::pki_types::pem::PemObject;
use std::fs;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use meshdrop_core::{DeviceId, DeviceInfo, FileId, FileMetadata, TransferId, TransferState};
use meshdrop_protocol::{
    write_chunk_frame, ChunkFrameHeader, ClientHello, ControlMessage, FileStreamHeader, FrameCodec,
    PeerCapabilities, ProtocolVersion, StreamTrailer, TransferOffer,
};
use meshdrop_storage::{StorageConfig, StorageManager, STAGING_DIR_NAME};
use meshdrop_transport::{
    generate_self_signed_pem, MeshDropClient, MeshDropServer, SenderTransferStatus, SessionLimits,
    ShutdownSignal, TransferControlHandle, TransferExecutionConfig, TransportError,
};
use tokio::sync::mpsc;

struct TempTestDir {
    path: PathBuf,
}

impl TempTestDir {
    fn new(prefix: &str) -> Self {
        let tid = TransferId::new_random()
            .map(|id| id.to_hex())
            .unwrap_or_else(|_| "0000".to_string());
        let path = std::env::temp_dir().join(format!("meshdrop-tx-{prefix}-{tid}"));
        let _ = fs::remove_dir_all(&path);
        let _ = fs::create_dir_all(&path);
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

fn loopback() -> SocketAddr {
    SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)
}

fn make_device(device_id: DeviceId, name: &str) -> DeviceInfo {
    DeviceInfo {
        device_id,
        name: name.to_string(),
        platform: std::env::consts::OS.to_string(),
        app_version: "0.1.0".to_string(),
    }
}

fn deterministic_data(len: usize, seed: u8) -> Vec<u8> {
    (0..len)
        .map(|i| seed.wrapping_add(((i * 31) ^ (i >> 5)) as u8))
        .collect()
}

fn test_storage(dest: &Path) -> Arc<StorageManager> {
    let mut cfg = StorageConfig::new(dest);
    cfg.disk_space_headroom_bytes = 0;
    cfg.durability_checkpoint_chunks = 4;
    #[allow(clippy::expect_used)]
    Arc::new(StorageManager::open(cfg).expect("open storage"))
}

#[tokio::test]
async fn transfer_small_empty_multifile_and_large_over_quic() {
    let (_, _, recv_id) = generate_self_signed_pem("receiver").expect("recv cert");
    let (_, _, send_id) = generate_self_signed_pem("sender").expect("send cert");

    let src_dir = TempTestDir::new("src_multi");
    let dst_dir = TempTestDir::new("dst_multi");
    let state_dir = TempTestDir::new("state_multi");

    // Mix of empty file, small files, and a large 12 MiB file across 6 files (> max_streams=4!)
    let mut expected = Vec::new();
    let specs: Vec<(&str, usize, u8)> = vec![
        ("empty.txt", 0, 0),
        ("alpha.txt", 1234, 11),
        ("beta.bin", 64 * 1024 + 17, 22),
        ("gamma.bin", 256 * 1024, 33),
        ("delta.bin", 512 * 1024 + 999, 44),
        ("big_video.bin", 12 * 1024 * 1024 + 555, 55),
    ];
    let mut paths = Vec::new();
    for (name, len, seed) in specs {
        let p = src_dir.path().join(name);
        let bytes = deterministic_data(len, seed);
        fs::write(&p, &bytes).expect("write src");
        expected.push((name.to_string(), bytes));
        paths.push(p);
    }

    let server = MeshDropServer::bind_phase2(
        loopback(),
        &recv_id,
        make_device(recv_id.device_id, "Receiver"),
        Some(send_id.device_id),
        SessionLimits::default(),
    )
    .expect("bind p2 server");
    let addr = server.local_addr().expect("addr");
    let storage = test_storage(dst_dir.path());
    let shutdown = ShutdownSignal::new();

    let (rx_prog_tx, mut rx_prog_rx) = mpsc::channel(64);
    let server_task = tokio::spawn({
        let s_clone = shutdown.clone();
        let st = Arc::clone(&storage);
        async move {
            let summary = server
                .serve_transfers(
                    s_clone,
                    Some(1),
                    st,
                    |_, _, _| async { Ok(()) },
                    Some(rx_prog_tx),
                )
                .await;
            summary
        }
    });

    let client = MeshDropClient::bind_phase2(
        loopback(),
        send_id.clone_bundle(),
        make_device(send_id.device_id, "Sender"),
    )
    .expect("bind p2 client");
    let conn = client
        .connect(addr, recv_id.device_id, Duration::from_secs(5))
        .await
        .expect("connect");

    let (tx_prog_tx, mut tx_prog_rx) = mpsc::channel(64);
    let cfg = TransferExecutionConfig {
        chunk_size_bytes: 256 * 1024,
        max_concurrent_streams: 4,
        sender_state_dir: Some(state_dir.path().to_path_buf()),
        ..TransferExecutionConfig::default()
    };

    let outcome = conn
        .send_files(
            paths,
            Some("Multi-file bundle".to_string()),
            cfg,
            None,
            Some(tx_prog_tx),
        )
        .await
        .expect("send multi-file completes");

    assert!(matches!(outcome.status, SenderTransferStatus::Completed(_)));
    assert_eq!(outcome.transfer.state(), &TransferState::Completed);

    let mut sender_events = 0;
    while tx_prog_rx.try_recv().is_ok() {
        sender_events += 1;
    }
    let mut recv_events = 0;
    while rx_prog_rx.try_recv().is_ok() {
        recv_events += 1;
    }
    assert!(sender_events > 0 && recv_events > 0);

    // Sender resume state cleaned up cleanly upon TransferComplete
    assert!(fs::read_dir(state_dir.path())
        .expect("read state dir")
        .next()
        .is_none());

    conn.close(b"done");
    client.shutdown().await;
    let summary = server_task.await.expect("server join");
    assert_eq!(summary.completed_sessions, 1);

    // Verify every file matches byte-for-byte and staging is cleaned up
    for (name, bytes) in expected {
        let actual = fs::read(dst_dir.path().join(&name)).expect("read dest file");
        assert_eq!(actual.len(), bytes.len(), "length mismatch for {name}");
        assert_eq!(actual, bytes, "content mismatch for {name}");
    }
    assert!(fs::read_dir(dst_dir.path().join(STAGING_DIR_NAME))
        .expect("read staging root")
        .next()
        .is_none());
}

#[tokio::test]
async fn receiver_rejection_and_destination_collision_protection() {
    let (_, _, recv_id) = generate_self_signed_pem("receiver").expect("recv cert");
    let (_, _, send_id) = generate_self_signed_pem("sender").expect("send cert");

    let src_dir = TempTestDir::new("src_rej_col");
    let dst_dir = TempTestDir::new("dst_rej_col");
    let data = deterministic_data(8192, 77);
    let src_path = src_dir.path().join("photo.png");
    fs::write(&src_path, &data).expect("write src");

    // Pre-existing file with same name in receiver directory MUST NOT be overwritten
    fs::write(dst_dir.path().join("photo.png"), b"EXISTING IMPORTANT FILE").expect("existing");

    let server = MeshDropServer::bind_phase2(
        loopback(),
        &recv_id,
        make_device(recv_id.device_id, "Receiver"),
        None,
        SessionLimits::default(),
    )
    .expect("bind");
    let addr = server.local_addr().expect("addr");
    let storage = test_storage(dst_dir.path());
    let shutdown = ShutdownSignal::new();

    // Session 1: Decline offer; Session 2: Accept offer & resolve collision cleanly
    let server_task = tokio::spawn({
        let s = shutdown.clone();
        let st = Arc::clone(&storage);
        async move {
            let s1 = server.accept_managed().await.expect("a1").expect("p1");
            let o1 = s1
                .handle_transfer(
                    &st,
                    s.subscribe(),
                    |_, _| async { Err(Some("No space".into())) },
                    None,
                )
                .await
                .expect("reject cleanly");
            assert_eq!(
                o1.transfer.state(),
                &TransferState::Rejected {
                    reason: Some("No space".into())
                }
            );
            drop(s1);

            let s2 = server.accept_managed().await.expect("a2").expect("p2");
            let o2 = s2
                .handle_transfer(&st, s.subscribe(), |_, _| async { Ok(()) }, None)
                .await
                .expect("accept & finalize");
            assert_eq!(o2.transfer.state(), &TransferState::Completed);
            assert_eq!(o2.finalized_files[0].finalized_filename, "photo (1).png");
            drop(s2);
            server.shutdown().await;
        }
    });

    let client = MeshDropClient::bind_phase2(
        loopback(),
        send_id.clone_bundle(),
        make_device(send_id.device_id, "Sender"),
    )
    .expect("client");

    let c1 = client
        .connect(addr, recv_id.device_id, Duration::from_secs(5))
        .await
        .expect("c1");
    let r1 = c1
        .send_files(
            vec![src_path.clone()],
            None,
            TransferExecutionConfig::default(),
            None,
            None,
        )
        .await
        .expect("send 1 rejected");
    assert!(matches!(r1.status, SenderTransferStatus::Rejected(_)));
    c1.close(b"done");

    let c2 = client
        .connect(addr, recv_id.device_id, Duration::from_secs(5))
        .await
        .expect("c2");
    let r2 = c2
        .send_files(
            vec![src_path],
            None,
            TransferExecutionConfig::default(),
            None,
            None,
        )
        .await
        .expect("send 2 complete");
    assert!(matches!(r2.status, SenderTransferStatus::Completed(_)));
    c2.close(b"done");

    client.shutdown().await;
    server_task.await.expect("server join");

    assert_eq!(
        fs::read(dst_dir.path().join("photo.png")).expect("orig"),
        b"EXISTING IMPORTANT FILE"
    );
    assert_eq!(
        fs::read(dst_dir.path().join("photo (1).png")).expect("new copy"),
        data
    );
}

#[tokio::test]
async fn sender_cancellation_and_disk_space_exhaustion() {
    let (_, _, recv_id) = generate_self_signed_pem("receiver").expect("recv cert");
    let (_, _, send_id) = generate_self_signed_pem("sender").expect("send cert");

    // 1. Disk space exhaustion rejected before approval
    let src_dir = TempTestDir::new("src_disk");
    let dst_dir = TempTestDir::new("dst_disk");
    let payload = deterministic_data(256 * 1024, 9);
    let src_path = src_dir.path().join("big.bin");
    fs::write(&src_path, &payload).expect("write");

    let mut tight_cfg = StorageConfig::new(dst_dir.path());
    tight_cfg.disk_space_headroom_bytes = u64::MAX / 2;
    let tight_storage = Arc::new(StorageManager::open(tight_cfg).expect("open tight"));

    let server = MeshDropServer::bind_phase2(
        loopback(),
        &recv_id,
        make_device(recv_id.device_id, "Receiver"),
        None,
        SessionLimits::default(),
    )
    .expect("bind");
    let addr = server.local_addr().expect("addr");
    let shutdown = ShutdownSignal::new();

    let server_task = tokio::spawn({
        let s = shutdown.clone();
        let st = Arc::clone(&tight_storage);
        async move {
            let session = server.accept_managed().await.expect("acc").expect("peer");
            let res = session
                .handle_transfer(
                    &st,
                    s.subscribe(),
                    |_, _| async { panic!("approve must NOT run when disk space preflight fails") },
                    None,
                )
                .await;
            drop(session);
            server.shutdown().await;
            res
        }
    });

    let client = MeshDropClient::bind_phase2(
        loopback(),
        send_id.clone_bundle(),
        make_device(send_id.device_id, "Sender"),
    )
    .expect("client");
    let conn = client
        .connect(addr, recv_id.device_id, Duration::from_secs(5))
        .await
        .expect("conn");
    let send_res = conn
        .send_files(
            vec![src_path.clone()],
            None,
            TransferExecutionConfig::default(),
            None,
            None,
        )
        .await;
    assert!(matches!(
        send_res,
        Err(TransportError::TransferFailed { .. })
    ));
    conn.close(b"done");
    client.shutdown().await;
    assert!(server_task.await.expect("join").is_err());

    // 2. Sender mid-transfer cancellation cleans up staging
    let dst2 = TempTestDir::new("dst_cancel");
    let big_payload = deterministic_data(16 * 1024 * 1024, 3);
    let big_src = src_dir.path().join("cancel_me.bin");
    fs::write(&big_src, &big_payload).expect("write big");

    let storage2 = test_storage(dst2.path());
    let server2 = MeshDropServer::bind_phase2(
        loopback(),
        &recv_id,
        make_device(recv_id.device_id, "Receiver"),
        None,
        SessionLimits::default(),
    )
    .expect("bind2");
    let addr2 = server2.local_addr().expect("addr2");
    let server_task2 = tokio::spawn({
        let s = shutdown.clone();
        let st = Arc::clone(&storage2);
        async move {
            let sess = server2.accept_managed().await.expect("a2").expect("p2");
            let res = sess
                .handle_transfer(&st, s.subscribe(), |_, _| async { Ok(()) }, None)
                .await;
            drop(sess);
            server2.shutdown().await;
            res
        }
    });

    let client2 = MeshDropClient::bind_phase2(
        loopback(),
        send_id.clone_bundle(),
        make_device(send_id.device_id, "Sender"),
    )
    .expect("c2");
    let conn2 = client2
        .connect(addr2, recv_id.device_id, Duration::from_secs(5))
        .await
        .expect("conn2");
    let (ctrl_handle, ctrl_rx) = TransferControlHandle::channel();
    let (prog_tx, mut prog_rx) = mpsc::channel(32);

    let send_task = tokio::spawn(async move {
        let cfg = TransferExecutionConfig {
            chunk_size_bytes: 64 * 1024,
            ..TransferExecutionConfig::default()
        };
        conn2
            .send_files(vec![big_src], None, cfg, Some(ctrl_rx), Some(prog_tx))
            .await
    });

    // Wait for at least one durable progress checkpoint, then cancel cleanly!
    let _ = prog_rx.recv().await;
    ctrl_handle.cancel(Some("User pressed cancel".into())).await;

    let cancel_outcome = send_task
        .await
        .expect("send task")
        .expect("cancelled cleanly");
    assert!(matches!(
        cancel_outcome.status,
        SenderTransferStatus::Cancelled { .. }
    ));
    assert!(matches!(
        server_task2.await.expect("s2 join"),
        Err(TransportError::Cancelled)
    ));
    assert!(!dst2.path().join("cancel_me.bin").exists());
    client2.shutdown().await;
}

#[tokio::test]
async fn pause_interrupt_resume_and_resume_failure_cases_over_quic() {
    let (_, _, recv_id) = generate_self_signed_pem("receiver").expect("recv cert");
    let (_, _, send_id) = generate_self_signed_pem("sender").expect("send cert");

    let src_dir = TempTestDir::new("src_resume");
    let dst_dir = TempTestDir::new("dst_resume");
    let state_dir = TempTestDir::new("state_resume");

    let payload = deterministic_data(8 * 1024 * 1024 + 777, 19);
    let src_path = src_dir.path().join("movie.mp4");
    fs::write(&src_path, &payload).expect("write movie");

    let storage = test_storage(dst_dir.path());
    let server = MeshDropServer::bind_phase2(
        loopback(),
        &recv_id,
        make_device(recv_id.device_id, "Receiver"),
        Some(send_id.device_id),
        SessionLimits::default(),
    )
    .expect("bind");
    let addr = server.local_addr().expect("addr");
    let shutdown = ShutdownSignal::new();

    // Wait for `None` fixed limit; cancel cleanly once Part 3 completes.
    let server_task = tokio::spawn({
        let s = shutdown.clone();
        let st = Arc::clone(&storage);
        async move {
            server
                .serve_transfers(s, None, st, |_, _, _| async { Ok(()) }, None)
                .await
        }
    });

    let client = MeshDropClient::bind_phase2(
        loopback(),
        send_id.clone_bundle(),
        make_device(send_id.device_id, "Sender"),
    )
    .expect("client");

    let exec_cfg = TransferExecutionConfig {
        chunk_size_bytes: 64 * 1024,
        max_concurrent_streams: 2,
        sender_state_dir: Some(state_dir.path().to_path_buf()),
        ..TransferExecutionConfig::default()
    };

    // Part 1: Start transfer, wait for first durable progress event, then PAUSE cleanly!
    let conn1 = client
        .connect(addr, recv_id.device_id, Duration::from_secs(5))
        .await
        .expect("conn1");
    let (ctrl_handle, ctrl_rx) = TransferControlHandle::channel();
    let (prog_tx, mut prog_rx) = mpsc::channel(32);

    let cfg1 = exec_cfg.clone();
    let src_c = src_path.clone();
    let part1_task = tokio::spawn(async move {
        let out = conn1
            .send_files(vec![src_c], None, cfg1, Some(ctrl_rx), Some(prog_tx))
            .await;
        conn1.close(b"paused");
        out
    });

    let first_prog = prog_rx.recv().await.expect("first durable checkpoint");
    assert!(first_prog.file_verified_bytes > 0);
    ctrl_handle.pause(Some("Wi-Fi switch".into())).await;

    let paused_out = part1_task
        .await
        .expect("part1 join")
        .expect("paused cleanly");
    let tid = paused_out.transfer_id;
    assert!(matches!(
        paused_out.status,
        SenderTransferStatus::Paused { .. }
    ));
    assert!(!dst_dir.path().join("movie.mp4").exists());

    // Part 2: Negative check — if source file is temporarily modified, resume MUST reject locally!
    let backup = payload.clone();
    {
        let mut tampered = payload.clone();
        tampered[42] ^= 0xff;
        fs::write(&src_path, &tampered).expect("tamper source");
    }
    let conn_bad = client
        .connect(addr, recv_id.device_id, Duration::from_secs(5))
        .await
        .expect("conn_bad");
    let bad_resume = conn_bad
        .resume_transfer(tid, exec_cfg.clone(), None, None)
        .await;
    assert!(bad_resume.is_err(), "modified source file MUST fail resume");
    conn_bad.close(b"abort bad");
    fs::write(&src_path, &backup).expect("restore source");

    // Part 3: Resume cleanly with intact source file -> completes missing chunks only!
    let conn2 = client
        .connect(addr, recv_id.device_id, Duration::from_secs(5))
        .await
        .expect("conn2");
    let out = conn2
        .resume_transfer(tid, exec_cfg.clone(), None, None)
        .await
        .expect("resume completes transfer");
    assert!(matches!(out.status, SenderTransferStatus::Completed(_)));
    conn2.close(b"done");

    client.shutdown().await;
    shutdown.cancel();
    let summary = server_task.await.expect("server join");
    assert_eq!(summary.completed_sessions, 1);

    assert_eq!(
        fs::read(dst_dir.path().join("movie.mp4")).expect("read movie"),
        payload
    );

    // Part 4: Receiver shutdown interruption mid-transfer -> restart -> resume completes!
    let dst_r = TempTestDir::new("dst_rx_restart");
    let state_r = TempTestDir::new("state_rx_restart");
    let st_r = test_storage(dst_r.path());
    let rx_src = src_dir.path().join("rx_restart.bin");
    let rx_data = deterministic_data(8 * 1024 * 1024, 31);
    fs::write(&rx_src, &rx_data).expect("write rx_data");

    // Receiver #1 shuts down after receiving initial progress
    let server_r1 = MeshDropServer::bind_phase2(
        loopback(),
        &recv_id,
        make_device(recv_id.device_id, "Receiver1"),
        None,
        SessionLimits::default(),
    )
    .expect("bind r1");
    let addr_r1 = server_r1.local_addr().expect("addr r1");
    let shutdown_r1 = ShutdownSignal::new();
    let (rx_prog_tx, mut rx_prog_rx) = mpsc::channel(16);
    let task_r1 = tokio::spawn({
        let s = shutdown_r1.clone();
        let st = Arc::clone(&st_r);
        async move {
            server_r1
                .serve_transfers(s, Some(1), st, |_, _, _| async { Ok(()) }, Some(rx_prog_tx))
                .await
        }
    });

    let cl_r = MeshDropClient::bind_phase2(
        loopback(),
        send_id.clone_bundle(),
        make_device(send_id.device_id, "SenderR"),
    )
    .expect("cl_r");
    let c_r1 = cl_r
        .connect(addr_r1, recv_id.device_id, Duration::from_secs(5))
        .await
        .expect("cr1");
    let r_cfg = TransferExecutionConfig {
        chunk_size_bytes: 64 * 1024,
        sender_state_dir: Some(state_r.path().to_path_buf()),
        ..TransferExecutionConfig::default()
    };
    let send_r1 = tokio::spawn({
        let cfg = r_cfg.clone();
        let src = rx_src.clone();
        async move { c_r1.send_files(vec![src], None, cfg, None, None).await }
    });

    // Wait for receiver to commit durable checkpoint, then simulate receiver process shutdown
    let _ = rx_prog_rx.recv().await;
    shutdown_r1.cancel();
    let _ = task_r1.await.expect("r1 exits cleanly");
    let send_r1_res = send_r1
        .await
        .expect("send r1")
        .expect("sender paused on receiver shutdown");
    let rx_tid = send_r1_res.transfer_id;
    assert!(matches!(
        send_r1_res.status,
        SenderTransferStatus::Paused { .. }
    ));

    // Fresh restarted server using same destination dir resumes cleanly, then rejects duplicate resume!
    let server_r2 = MeshDropServer::bind_phase2(
        loopback(),
        &recv_id,
        make_device(recv_id.device_id, "Receiver2"),
        None,
        SessionLimits::default(),
    )
    .expect("bind r2");
    let addr_r2 = server_r2.local_addr().expect("addr r2");
    let shutdown_r2 = ShutdownSignal::new();
    let task_r2 = tokio::spawn({
        let s = shutdown_r2.clone();
        let st = test_storage(dst_r.path());
        async move {
            server_r2
                .serve_transfers(s, Some(2), st, |_, _, _| async { Ok(()) }, None)
                .await
        }
    });

    let c_r2 = cl_r
        .connect(addr_r2, recv_id.device_id, Duration::from_secs(5))
        .await
        .expect("cr2");
    let out_r2 = c_r2
        .resume_transfer(rx_tid, r_cfg.clone(), None, None)
        .await
        .expect("resumed after receiver restart");
    assert!(matches!(out_r2.status, SenderTransferStatus::Completed(_)));
    c_r2.close(b"done");

    // Duplicate resume attempt after transfer finalized & staging removed MUST be rejected safely
    let c_dup = cl_r
        .connect(addr_r2, recv_id.device_id, Duration::from_secs(5))
        .await
        .expect("cdup");
    let dup_res = c_dup.resume_transfer(rx_tid, r_cfg, None, None).await;
    assert!(dup_res.is_err());
    c_dup.close(b"done");
    cl_r.shutdown().await;
    let _ = task_r2.await.expect("r2 done");
    assert_eq!(
        fs::read(dst_r.path().join("rx_restart.bin")).expect("read"),
        rx_data
    );

    // Also verify corrupt manifest fails resume cleanly
    let dst_corrupt = TempTestDir::new("dst_corrupt_resume");
    let st_corrupt = test_storage(dst_corrupt.path());
    let state_corrupt = TempTestDir::new("state_corrupt_resume");
    let corrupt_src = src_dir.path().join("corrupt_src.bin");
    let corrupt_data = deterministic_data(8 * 1024 * 1024, 5);
    fs::write(&corrupt_src, &corrupt_data).expect("write corrupt_src");

    let s_corrupt = MeshDropServer::bind_phase2(
        loopback(),
        &recv_id,
        make_device(recv_id.device_id, "Receiver"),
        None,
        SessionLimits::default(),
    )
    .expect("bind corrupt");
    let addr_c = s_corrupt.local_addr().expect("addr_c");
    let shutdown_c = ShutdownSignal::new();
    let srv_c = tokio::spawn({
        let s = shutdown_c.clone();
        let st = Arc::clone(&st_corrupt);
        async move {
            let sess1 = s_corrupt.accept_managed().await.expect("a1").expect("p1");
            let _ = sess1
                .handle_transfer(&st, s.subscribe(), |_, _| async { Ok(()) }, None)
                .await;
            drop(sess1);
            let sess2 = s_corrupt.accept_managed().await.expect("a2").expect("p2");
            let res2 = sess2
                .handle_transfer(&st, s.subscribe(), |_, _| async { Ok(()) }, None)
                .await;
            drop(sess2);
            s_corrupt.shutdown().await;
            res2
        }
    });

    let cl_c = MeshDropClient::bind_phase2(
        loopback(),
        send_id.clone_bundle(),
        make_device(send_id.device_id, "Sender"),
    )
    .expect("cl_c");
    let c_p1 = cl_c
        .connect(addr_c, recv_id.device_id, Duration::from_secs(5))
        .await
        .expect("c_p1");
    let (h_c, rx_c) = TransferControlHandle::channel();
    let (ptx_c, mut prx_c) = mpsc::channel(32);
    let c_cfg = TransferExecutionConfig {
        chunk_size_bytes: 64 * 1024,
        sender_state_dir: Some(state_corrupt.path().to_path_buf()),
        ..TransferExecutionConfig::default()
    };
    let t_p1 = tokio::spawn({
        let cfg = c_cfg.clone();
        async move {
            let r = c_p1
                .send_files(vec![corrupt_src], None, cfg, Some(rx_c), Some(ptx_c))
                .await;
            c_p1.close(b"pause");
            r
        }
    });
    while let Some(prog) = prx_c.recv().await {
        if prog.file_verified_bytes > 0 {
            break;
        }
    }
    h_c.pause(None).await;
    let p_out = t_p1.await.expect("t_p1").expect("paused");
    assert!(matches!(p_out.status, SenderTransferStatus::Paused { .. }));
    // Corrupt manifest.cbor on receiver!
    let mf_path = dst_corrupt
        .path()
        .join(STAGING_DIR_NAME)
        .join(p_out.transfer_id.to_hex())
        .join("manifest.cbor");
    fs::write(&mf_path, b"CORRUPTED").expect("corrupt manifest");

    let c_p2 = cl_c
        .connect(addr_c, recv_id.device_id, Duration::from_secs(5))
        .await
        .expect("c_p2");
    let res_corrupt = c_p2
        .resume_transfer(p_out.transfer_id, c_cfg, None, None)
        .await;
    assert!(matches!(
        res_corrupt,
        Err(TransportError::TransferFailed { .. })
    ));
    c_p2.close(b"done");
    cl_c.shutdown().await;
    assert!(srv_c.await.expect("srv_c").is_err());
    assert!(!mf_path.exists(), "corrupt manifest dir quarantined");
}

#[tokio::test]
async fn adversarial_data_plane_faults_are_rejected_without_corrupting_destination() {
    let (_, _, recv_id) = generate_self_signed_pem("receiver").expect("recv cert");
    let (_, _, send_id) = generate_self_signed_pem("sender").expect("send cert");
    let src_dir = TempTestDir::new("src_adv");
    let dst_dir = TempTestDir::new("dst_adv");

    let file_bytes = deterministic_data(70 * 1024, 3);
    let whole_hash = *blake3::hash(&file_bytes).as_bytes();
    let chunk_size = 64 * 1024u32;

    enum FaultCase {
        BadChunkHash,
        BadWholeFileHash,
        TruncatedStream,
        DuplicateChunk,
        UnexpectedChunkIndex,
        InvalidStreamHeader,
    }

    for case in [
        FaultCase::BadChunkHash,
        FaultCase::BadWholeFileHash,
        FaultCase::TruncatedStream,
        FaultCase::DuplicateChunk,
        FaultCase::UnexpectedChunkIndex,
        FaultCase::InvalidStreamHeader,
    ] {
        let storage = test_storage(dst_dir.path());
        let server = MeshDropServer::bind_phase2(
            loopback(),
            &recv_id,
            make_device(recv_id.device_id, "Receiver"),
            None,
            SessionLimits::default(),
        )
        .expect("bind");
        let addr = server.local_addr().expect("addr");
        let shutdown = ShutdownSignal::new();

        let server_task = tokio::spawn({
            let s = shutdown.clone();
            let st = Arc::clone(&storage);
            async move {
                let sess = server.accept_managed().await.expect("acc").expect("peer");
                let res = sess
                    .handle_transfer(&st, s.subscribe(), |_, _| async { Ok(()) }, None)
                    .await;
                drop(sess);
                server.shutdown().await;
                res
            }
        });

        let client = MeshDropClient::bind_phase2(
            loopback(),
            send_id.clone_bundle(),
            make_device(send_id.device_id, "Adversary"),
        )
        .expect("client");
        let conn = client
            .connect(addr, recv_id.device_id, Duration::from_secs(5))
            .await
            .expect("conn");
        let (mut ctrl_send, mut ctrl_recv) = conn.open_bi().await.expect("bi");
        let codec = FrameCodec::default();
        let caps = PeerCapabilities::phase2_default();

        codec
            .write_message(
                &mut ctrl_send,
                &ControlMessage::ClientHello(ClientHello {
                    version: ProtocolVersion::V1_1,
                    device: make_device(send_id.device_id, "Adversary"),
                    capabilities: caps,
                }),
            )
            .await
            .expect("hello");
        let _sh = codec.read_message(&mut ctrl_recv).await.expect("sh");

        let tid = TransferId::new_random().expect("tid");
        let declared_whole_hash = match case {
            FaultCase::BadWholeFileHash => [0xde; 32],
            _ => whole_hash,
        };
        let offer = TransferOffer {
            transfer_id: tid,
            sender_device_id: send_id.device_id,
            files: vec![FileMetadata {
                relative_path: "target.bin".to_string(),
                size_bytes: file_bytes.len() as u64,
                blake3_hash: Some(declared_whole_hash),
                mime_type: None,
            }],
            total_size_bytes: file_bytes.len() as u64,
            note: None,
            preferred_chunk_size_bytes: Some(chunk_size),
        };
        let digest = offer
            .canonical_digest(ProtocolVersion::V1_1)
            .expect("digest");
        codec
            .write_message(&mut ctrl_send, &ControlMessage::TransferOffer(offer))
            .await
            .expect("offer");
        assert!(matches!(
            codec.read_message(&mut ctrl_recv).await.expect("acc"),
            ControlMessage::TransferAccept(_)
        ));

        let mut uni = conn.open_uni().await.expect("open_uni");
        let _ = src_dir.path();

        let bad_tid = match case {
            FaultCase::InvalidStreamHeader => TransferId::from_bytes([0x99; 16]),
            _ => tid,
        };
        let hdr = FileStreamHeader {
            transfer_id: bad_tid,
            canonical_offer_digest: digest,
            file_id: FileId::new(0),
            chunk_size_bytes: chunk_size,
            flags: 0,
        };
        let _ = hdr.write_to(&mut uni).await;

        let c0 = &file_bytes[..chunk_size as usize];
        let c1 = &file_bytes[chunk_size as usize..];
        let mut c0_hash = *blake3::hash(c0).as_bytes();
        if matches!(case, FaultCase::BadChunkHash) {
            c0_hash[0] ^= 0xff;
        }
        let h0 = ChunkFrameHeader {
            transfer_id: tid,
            file_id: FileId::new(0),
            chunk_index: 0,
            offset_bytes: 0,
            payload_len: c0.len() as u32,
            chunk_blake3: c0_hash,
        };
        let _ = write_chunk_frame(&mut uni, &h0, c0).await;

        match case {
            FaultCase::DuplicateChunk => {
                let _ = write_chunk_frame(&mut uni, &h0, c0).await;
            }
            FaultCase::UnexpectedChunkIndex => {
                let h_oob = ChunkFrameHeader {
                    transfer_id: tid,
                    file_id: FileId::new(0),
                    chunk_index: 99,
                    offset_bytes: 99 * u64::from(chunk_size),
                    payload_len: c1.len() as u32,
                    chunk_blake3: *blake3::hash(c1).as_bytes(),
                };
                let _ = write_chunk_frame(&mut uni, &h_oob, c1).await;
            }
            FaultCase::TruncatedStream => {
                // Close stream cleanly BEFORE sending chunk 1 and MDE1 trailer!
                let _ = uni.finish();
            }
            FaultCase::BadWholeFileHash => {
                let h1 = ChunkFrameHeader {
                    transfer_id: tid,
                    file_id: FileId::new(0),
                    chunk_index: 1,
                    offset_bytes: u64::from(chunk_size),
                    payload_len: c1.len() as u32,
                    chunk_blake3: *blake3::hash(c1).as_bytes(),
                };
                let _ = write_chunk_frame(&mut uni, &h1, c1).await;
                let _ = StreamTrailer {
                    transfer_id: tid,
                    file_id: FileId::new(0),
                    chunks_sent: 2,
                }
                .write_to(&mut uni)
                .await;
                let _ = uni.finish();
            }
            FaultCase::BadChunkHash | FaultCase::InvalidStreamHeader => {
                let _ = uni.finish();
            }
        }

        // Receiver MUST report TransferFailure (never TransferComplete!) and NEVER finalize target.bin!
        let reply =
            tokio::time::timeout(Duration::from_secs(5), codec.read_message(&mut ctrl_recv))
                .await
                .expect("recv reply")
                .expect("decode reply");
        assert!(
            matches!(reply, ControlMessage::TransferFailure(_)),
            "expected TransferFailure, got {reply:?}"
        );
        assert!(!dst_dir.path().join("target.bin").exists());

        conn.close(b"done");
        client.shutdown().await;
        assert!(server_task.await.expect("server").is_err());
    }
}

#[tokio::test]
async fn cancellation_protocol_matrix_and_repeated_soak() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::sync::Notify;

    let (_, _, recv_id) = generate_self_signed_pem("receiver-cancel").expect("recv cert");
    let (_, _, send_id) = generate_self_signed_pem("sender-cancel").expect("send cert");
    let src_dir = TempTestDir::new("src_cancel_matrix");

    let payload_4m = deterministic_data(4 * 1024 * 1024, 101);
    let p_soak = src_dir.path().join("soak.bin");
    fs::write(&p_soak, &payload_4m).expect("write soak");

    // 1. Repeated active-streaming cancellation soak (10 iterations): zero Paused drift or staging leak.
    for iter in 0..10usize {
        let dst = TempTestDir::new(&format!("dst_cancel_soak_{iter}"));
        let st = test_storage(dst.path());
        let server = MeshDropServer::bind_phase2(
            loopback(),
            &recv_id,
            make_device(recv_id.device_id, "Receiver"),
            Some(send_id.device_id),
            SessionLimits::default(),
        )
        .expect("bind");
        let addr = server.local_addr().expect("addr");
        let shutdown = ShutdownSignal::new();

        let srv_task = tokio::spawn({
            let s = shutdown.clone();
            let st = Arc::clone(&st);
            async move {
                let sess = server.accept_managed().await.expect("acc").expect("peer");
                let res = sess
                    .handle_transfer(&st, s.subscribe(), |_, _| async { Ok(()) }, None)
                    .await;
                drop(sess);
                server.shutdown().await;
                res
            }
        });

        let client = MeshDropClient::bind_phase2(
            loopback(),
            send_id.clone_bundle(),
            make_device(send_id.device_id, "Sender"),
        )
        .expect("client");
        let conn = client
            .connect(addr, recv_id.device_id, Duration::from_secs(5))
            .await
            .expect("conn");
        let (ctrl, ctrl_rx) = TransferControlHandle::channel();
        let (ptx, mut prx) = mpsc::channel(32);
        let p = p_soak.clone();

        let send_task = tokio::spawn(async move {
            let cfg = TransferExecutionConfig {
                chunk_size_bytes: 64 * 1024,
                max_concurrent_streams: 2,
                ..TransferExecutionConfig::default()
            };
            let out = conn
                .send_files(vec![p], None, cfg, Some(ctrl_rx), Some(ptx))
                .await;
            conn.close(b"done");
            out
        });

        let _ = prx.recv().await;
        // Repeated cancel calls MUST remain idempotent and never panic
        ctrl.cancel(Some(format!("soak cancel #{iter}"))).await;
        ctrl.cancel(Some("duplicate cancel".into())).await;

        let s_out = send_task.await.expect("join").expect("sender outcome");
        assert!(
            matches!(s_out.status, SenderTransferStatus::Cancelled { .. }),
            "iter {iter}: expected sender Cancelled, got {:?}",
            s_out.status
        );
        let r_out = srv_task.await.expect("srv join");
        assert!(
            matches!(r_out, Err(TransportError::Cancelled)),
            "iter {iter}: expected receiver Err(Cancelled), got {r_out:?}"
        );
        assert!(!dst.path().join("soak.bin").exists());
        assert!(fs::read_dir(dst.path().join(STAGING_DIR_NAME))
            .expect("staging")
            .next()
            .is_none());
        client.shutdown().await;
    }

    // 2. Immediate cancel right after receiver approval (even before chunk checkpoints arrive)
    {
        let dst = TempTestDir::new("dst_cancel_immediate");
        let st = test_storage(dst.path());
        let approved_notify = Arc::new(Notify::new());
        let approved_notify_rx = Arc::clone(&approved_notify);

        let server = MeshDropServer::bind_phase2(
            loopback(),
            &recv_id,
            make_device(recv_id.device_id, "Receiver"),
            Some(send_id.device_id),
            SessionLimits::default(),
        )
        .expect("bind");
        let addr = server.local_addr().expect("addr");
        let shutdown = ShutdownSignal::new();

        let srv_task = tokio::spawn({
            let s = shutdown.clone();
            let st = Arc::clone(&st);
            async move {
                let sess = server.accept_managed().await.expect("acc").expect("peer");
                let res = sess
                    .handle_transfer(
                        &st,
                        s.subscribe(),
                        move |_, _| {
                            let n = Arc::clone(&approved_notify_rx);
                            async move {
                                n.notify_one();
                                Ok(())
                            }
                        },
                        None,
                    )
                    .await;
                drop(sess);
                server.shutdown().await;
                res
            }
        });

        let client = MeshDropClient::bind_phase2(
            loopback(),
            send_id.clone_bundle(),
            make_device(send_id.device_id, "Sender"),
        )
        .expect("client");
        let conn = client
            .connect(addr, recv_id.device_id, Duration::from_secs(5))
            .await
            .expect("conn");
        let (ctrl, ctrl_rx) = TransferControlHandle::channel();
        let p = p_soak.clone();

        let send_task = tokio::spawn(async move {
            let cfg = TransferExecutionConfig {
                chunk_size_bytes: 64 * 1024,
                max_concurrent_streams: 1,
                ..TransferExecutionConfig::default()
            };
            let out = conn
                .send_files(vec![p], None, cfg, Some(ctrl_rx), None)
                .await;
            conn.close(b"done");
            out
        });

        approved_notify.notified().await;
        ctrl.cancel(Some("immediate cancel".into())).await;

        let s_out = send_task.await.expect("join").expect("outcome");
        assert!(matches!(
            s_out.status,
            SenderTransferStatus::Cancelled { .. }
        ));
        assert!(matches!(
            srv_task.await.expect("srv"),
            Err(TransportError::Cancelled)
        ));
        client.shutdown().await;
    }

    // 3. Cancellation across 4 active parallel file streams
    {
        let dst = TempTestDir::new("dst_cancel_4streams");
        let st = test_storage(dst.path());
        let mut multi_paths = Vec::new();
        for idx in 0..4usize {
            let p = src_dir.path().join(format!("stream_{idx}.bin"));
            fs::write(&p, deterministic_data(3 * 1024 * 1024, idx as u8 + 10)).expect("write");
            multi_paths.push(p);
        }

        let server = MeshDropServer::bind_phase2(
            loopback(),
            &recv_id,
            make_device(recv_id.device_id, "Receiver"),
            None,
            SessionLimits::default(),
        )
        .expect("bind");
        let addr = server.local_addr().expect("addr");
        let shutdown = ShutdownSignal::new();

        let srv_task = tokio::spawn({
            let s = shutdown.clone();
            let st = Arc::clone(&st);
            async move {
                let sess = server.accept_managed().await.expect("acc").expect("peer");
                let res = sess
                    .handle_transfer(&st, s.subscribe(), |_, _| async { Ok(()) }, None)
                    .await;
                drop(sess);
                server.shutdown().await;
                res
            }
        });

        let client = MeshDropClient::bind_phase2(
            loopback(),
            send_id.clone_bundle(),
            make_device(send_id.device_id, "Sender"),
        )
        .expect("client");
        let conn = client
            .connect(addr, recv_id.device_id, Duration::from_secs(5))
            .await
            .expect("conn");
        let (ctrl, ctrl_rx) = TransferControlHandle::channel();
        let (ptx, mut prx) = mpsc::channel(32);

        let send_task = tokio::spawn(async move {
            let cfg = TransferExecutionConfig {
                chunk_size_bytes: 64 * 1024,
                max_concurrent_streams: 4,
                ..TransferExecutionConfig::default()
            };
            let out = conn
                .send_files(multi_paths, None, cfg, Some(ctrl_rx), Some(ptx))
                .await;
            conn.close(b"done");
            out
        });

        let _ = prx.recv().await;
        ctrl.cancel(Some("cancel 4 parallel streams".into())).await;

        let s_out = send_task.await.expect("join").expect("outcome");
        assert!(matches!(
            s_out.status,
            SenderTransferStatus::Cancelled { .. }
        ));
        assert!(matches!(
            srv_task.await.expect("srv"),
            Err(TransportError::Cancelled)
        ));
        for idx in 0..4usize {
            assert!(!dst.path().join(format!("stream_{idx}.bin")).exists());
        }
        assert!(fs::read_dir(dst.path().join(STAGING_DIR_NAME))
            .expect("staging")
            .next()
            .is_none());
        client.shutdown().await;
    }

    // 4. Receiver-initiated cancellation via `handle_transfer_with_control`
    {
        let dst = TempTestDir::new("dst_cancel_by_rx");
        let st = test_storage(dst.path());
        let server = MeshDropServer::bind_phase2(
            loopback(),
            &recv_id,
            make_device(recv_id.device_id, "Receiver"),
            None,
            SessionLimits::default(),
        )
        .expect("bind");
        let addr = server.local_addr().expect("addr");
        let shutdown = ShutdownSignal::new();

        let (rx_ctrl, rx_ctrl_rx) = TransferControlHandle::channel();
        let (rx_ptx, mut rx_prx) = mpsc::channel(32);

        let srv_task = tokio::spawn({
            let s = shutdown.clone();
            let st = Arc::clone(&st);
            async move {
                let sess = server.accept_managed().await.expect("acc").expect("peer");
                let res = sess
                    .handle_transfer_with_control(
                        &st,
                        s.subscribe(),
                        |_, _| async { Ok(()) },
                        Some(rx_ctrl_rx),
                        Some(rx_ptx),
                    )
                    .await;
                drop(sess);
                server.shutdown().await;
                res
            }
        });

        let client = MeshDropClient::bind_phase2(
            loopback(),
            send_id.clone_bundle(),
            make_device(send_id.device_id, "Sender"),
        )
        .expect("client");
        let conn = client
            .connect(addr, recv_id.device_id, Duration::from_secs(5))
            .await
            .expect("conn");
        let p = p_soak.clone();
        let send_task = tokio::spawn(async move {
            let cfg = TransferExecutionConfig {
                chunk_size_bytes: 64 * 1024,
                ..TransferExecutionConfig::default()
            };
            let out = conn.send_files(vec![p], None, cfg, None, None).await;
            conn.close(b"done");
            out
        });

        let _ = rx_prx.recv().await;
        rx_ctrl.cancel(Some("Receiver cancelled".into())).await;

        assert!(matches!(
            srv_task.await.expect("srv"),
            Err(TransportError::Cancelled)
        ));
        let s_out = send_task.await.expect("join").expect("outcome");
        assert!(matches!(
            s_out.status,
            SenderTransferStatus::Cancelled { .. }
        ));
        assert!(!dst.path().join("soak.bin").exists());
        client.shutdown().await;
    }

    // 5. Cancellation racing with chunk completion / receiver finalization: mutual terminal agreement!
    let p_race = src_dir.path().join("race.bin");
    fs::write(&p_race, deterministic_data(256 * 1024, 55)).expect("write race");
    let completed_races = Arc::new(AtomicUsize::new(0));
    let cancelled_races = Arc::new(AtomicUsize::new(0));
    for _ in 0..6usize {
        let dst = TempTestDir::new("dst_cancel_race");
        let st = test_storage(dst.path());
        let server = MeshDropServer::bind_phase2(
            loopback(),
            &recv_id,
            make_device(recv_id.device_id, "Receiver"),
            None,
            SessionLimits::default(),
        )
        .expect("bind");
        let addr = server.local_addr().expect("addr");
        let shutdown = ShutdownSignal::new();

        let srv_task = tokio::spawn({
            let s = shutdown.clone();
            let st = Arc::clone(&st);
            async move {
                let sess = server.accept_managed().await.expect("acc").expect("peer");
                let res = sess
                    .handle_transfer(&st, s.subscribe(), |_, _| async { Ok(()) }, None)
                    .await;
                drop(sess);
                server.shutdown().await;
                res
            }
        });

        let client = MeshDropClient::bind_phase2(
            loopback(),
            send_id.clone_bundle(),
            make_device(send_id.device_id, "Sender"),
        )
        .expect("client");
        let conn = client
            .connect(addr, recv_id.device_id, Duration::from_secs(5))
            .await
            .expect("conn");
        let (ctrl, ctrl_rx) = TransferControlHandle::channel();
        let (ptx, mut prx) = mpsc::channel(32);
        let p = p_race.clone();
        let send_task = tokio::spawn(async move {
            let cfg = TransferExecutionConfig {
                chunk_size_bytes: 64 * 1024,
                ..TransferExecutionConfig::default()
            };
            let out = conn
                .send_files(vec![p], None, cfg, Some(ctrl_rx), Some(ptx))
                .await;
            conn.close(b"done");
            out
        });

        if prx.recv().await.is_some() {
            ctrl.cancel(Some("race cancel".into())).await;
        }
        let s_out = send_task.await.expect("join").expect("outcome");
        let r_out = srv_task.await.expect("srv");

        match (&s_out.status, &r_out) {
            (SenderTransferStatus::Completed(_), Ok(rx_done)) => {
                assert_eq!(rx_done.transfer.state(), &TransferState::Completed);
                assert!(dst.path().join("race.bin").exists());
                completed_races.fetch_add(1, Ordering::Relaxed);
            }
            (SenderTransferStatus::Cancelled { .. }, Err(TransportError::Cancelled)) => {
                assert!(!dst.path().join("race.bin").exists());
                cancelled_races.fetch_add(1, Ordering::Relaxed);
            }
            other => panic!("split-brain terminal mismatch between sender and receiver: {other:?}"),
        }
        client.shutdown().await;
    }
    assert!(completed_races.load(Ordering::Relaxed) + cancelled_races.load(Ordering::Relaxed) == 6);

    // 6. Peer disconnection during cancellation settles within bounded ack timeout without hanging
    {
        let dst = TempTestDir::new("dst_cancel_disconnect");
        let st = test_storage(dst.path());
        let server = MeshDropServer::bind_phase2(
            loopback(),
            &recv_id,
            make_device(recv_id.device_id, "Receiver"),
            None,
            SessionLimits::default(),
        )
        .expect("bind");
        let addr = server.local_addr().expect("addr");
        let shutdown = ShutdownSignal::new();
        let (rx_ptx, mut rx_prx) = mpsc::channel(32);

        let srv_task = tokio::spawn({
            let s = shutdown.clone();
            let st = Arc::clone(&st);
            async move {
                let sess = server.accept_managed().await.expect("acc").expect("peer");
                let res = sess
                    .handle_transfer(&st, s.subscribe(), |_, _| async { Ok(()) }, Some(rx_ptx))
                    .await;
                drop(sess);
                server.shutdown().await;
                res
            }
        });

        let client = MeshDropClient::bind_phase2(
            loopback(),
            send_id.clone_bundle(),
            make_device(send_id.device_id, "Sender"),
        )
        .expect("client");
        let conn = client
            .connect(addr, recv_id.device_id, Duration::from_secs(5))
            .await
            .expect("conn");
        let (ctrl, ctrl_rx) = TransferControlHandle::channel();
        let p = p_soak.clone();
        let send_task = tokio::spawn(async move {
            let cfg = TransferExecutionConfig {
                chunk_size_bytes: 64 * 1024,
                ..TransferExecutionConfig::default()
            };
            conn.send_files(vec![p], None, cfg, Some(ctrl_rx), None)
                .await
        });

        let _ = rx_prx.recv().await;
        shutdown.cancel();
        ctrl.cancel(Some("disconnect while cancelling".into()))
            .await;
        let s_res = tokio::time::timeout(Duration::from_secs(6), send_task)
            .await
            .expect("sender must finish cleanly within timeout without hanging")
            .expect("join");
        assert!(matches!(
            s_res,
            Ok(meshdrop_transport::SenderTransferOutcome {
                status: SenderTransferStatus::Cancelled { .. }
                    | SenderTransferStatus::Paused { .. },
                ..
            }) | Err(_)
        ));
        let _ = tokio::time::timeout(Duration::from_secs(6), srv_task)
            .await
            .expect("server exits cleanly");
        client.shutdown().await;
    }
}

#[tokio::test]
async fn ping_and_pong_do_not_bypass_transfer_inactivity_timeout_while_real_progress_survives() {
    let (_, _, recv_id) = generate_self_signed_pem("receiver-timeout").expect("recv cert");
    let (_, _, send_id) = generate_self_signed_pem("sender-timeout").expect("send cert");

    let chunk_size = 64 * 1024u32;
    let payload = deterministic_data(256 * 1024, 202);
    let whole_hash = *blake3::hash(&payload).as_bytes();

    // Case A: Repeated `Ping` messages without payload chunks MUST NOT extend transfer_inactivity_timeout
    {
        let dst = TempTestDir::new("dst_ping_timeout");
        let st = test_storage(dst.path());
        let limits = SessionLimits {
            transfer_inactivity_timeout: Duration::from_millis(650),
            ..SessionLimits::default()
        };
        let server = MeshDropServer::bind_phase2(
            loopback(),
            &recv_id,
            make_device(recv_id.device_id, "Receiver"),
            None,
            limits,
        )
        .expect("bind");
        let addr = server.local_addr().expect("addr");
        let shutdown = ShutdownSignal::new();

        let srv_task = tokio::spawn({
            let s = shutdown.clone();
            let st = Arc::clone(&st);
            async move {
                let sess = server.accept_managed().await.expect("acc").expect("peer");
                let res = sess
                    .handle_transfer(&st, s.subscribe(), |_, _| async { Ok(()) }, None)
                    .await;
                drop(sess);
                server.shutdown().await;
                res
            }
        });

        let client = MeshDropClient::bind_phase2(
            loopback(),
            send_id.clone_bundle(),
            make_device(send_id.device_id, "Sender"),
        )
        .expect("client");
        let conn = client
            .connect(addr, recv_id.device_id, Duration::from_secs(5))
            .await
            .expect("conn");
        let (mut ctrl_send, mut ctrl_recv) = conn.open_bi().await.expect("bi");
        let codec = FrameCodec::default();
        codec
            .write_message(
                &mut ctrl_send,
                &ControlMessage::ClientHello(ClientHello {
                    version: ProtocolVersion::V1_1,
                    device: make_device(send_id.device_id, "Sender"),
                    capabilities: PeerCapabilities::phase2_default(),
                }),
            )
            .await
            .expect("hello");
        let _ = codec.read_message(&mut ctrl_recv).await.expect("sh");

        let tid = TransferId::new_random().expect("tid");
        let offer = TransferOffer {
            transfer_id: tid,
            sender_device_id: send_id.device_id,
            files: vec![FileMetadata {
                relative_path: "stalled.bin".to_string(),
                size_bytes: payload.len() as u64,
                blake3_hash: Some(whole_hash),
                mime_type: None,
            }],
            total_size_bytes: payload.len() as u64,
            note: None,
            preferred_chunk_size_bytes: Some(chunk_size),
        };
        let digest = offer.canonical_digest(ProtocolVersion::V1_1).expect("dig");
        codec
            .write_message(&mut ctrl_send, &ControlMessage::TransferOffer(offer))
            .await
            .expect("offer");
        assert!(matches!(
            codec.read_message(&mut ctrl_recv).await.expect("acc"),
            ControlMessage::TransferAccept(_)
        ));

        let mut uni = conn.open_uni().await.expect("uni");
        FileStreamHeader {
            transfer_id: tid,
            canonical_offer_digest: digest,
            file_id: FileId::new(0),
            chunk_size_bytes: chunk_size,
            flags: 0,
        }
        .write_to(&mut uni)
        .await
        .expect("hdr");
        let c0 = &payload[..chunk_size as usize];
        write_chunk_frame(
            &mut uni,
            &ChunkFrameHeader {
                transfer_id: tid,
                file_id: FileId::new(0),
                chunk_index: 0,
                offset_bytes: 0,
                payload_len: c0.len() as u32,
                chunk_blake3: *blake3::hash(c0).as_bytes(),
            },
            c0,
        )
        .await
        .expect("write c0");

        // Keep flooding Ping every 100ms for up to 2.5s; receiver MUST time out at ~650ms!
        for seq in 1..=25u64 {
            if codec
                .write_message(
                    &mut ctrl_send,
                    &ControlMessage::Ping(meshdrop_protocol::Ping {
                        nonce: Default::default(),
                        timestamp_ms: seq,
                    }),
                )
                .await
                .is_err()
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }

        let srv_err = tokio::time::timeout(Duration::from_secs(4), srv_task)
            .await
            .expect("receiver MUST time out despite Ping traffic")
            .expect("join");
        assert!(
            matches!(
                srv_err,
                Err(TransportError::SessionTimeout {
                    stage: "TransferData",
                    ..
                })
            ),
            "expected SessionTimeout on ping-only stall, got {srv_err:?}"
        );
        // Verified partial chunk MUST be preserved safely in staging for future resume!
        let resumed = st
            .open_for_resume(tid, send_id.device_id, digest, ProtocolVersion::V1_1)
            .expect("open resume");
        assert!(matches!(
            resumed,
            meshdrop_storage::ResumeInspection::Ready(_)
        ));

        conn.close(b"done");
        client.shutdown().await;
    }

    // Case B: Unsolicited `Pong` floods also MUST NOT extend transfer_inactivity_timeout
    {
        let dst = TempTestDir::new("dst_pong_timeout");
        let st = test_storage(dst.path());
        let limits = SessionLimits {
            transfer_inactivity_timeout: Duration::from_millis(600),
            ..SessionLimits::default()
        };
        let server = MeshDropServer::bind_phase2(
            loopback(),
            &recv_id,
            make_device(recv_id.device_id, "Receiver"),
            None,
            limits,
        )
        .expect("bind");
        let addr = server.local_addr().expect("addr");
        let shutdown = ShutdownSignal::new();

        let srv_task = tokio::spawn({
            let s = shutdown.clone();
            let st = Arc::clone(&st);
            async move {
                let sess = server.accept_managed().await.expect("acc").expect("peer");
                let res = sess
                    .handle_transfer(&st, s.subscribe(), |_, _| async { Ok(()) }, None)
                    .await;
                drop(sess);
                server.shutdown().await;
                res
            }
        });

        let client = MeshDropClient::bind_phase2(
            loopback(),
            send_id.clone_bundle(),
            make_device(send_id.device_id, "Sender"),
        )
        .expect("client");
        let conn = client
            .connect(addr, recv_id.device_id, Duration::from_secs(5))
            .await
            .expect("conn");
        let (mut ctrl_send, mut ctrl_recv) = conn.open_bi().await.expect("bi");
        let codec = FrameCodec::default();
        codec
            .write_message(
                &mut ctrl_send,
                &ControlMessage::ClientHello(ClientHello {
                    version: ProtocolVersion::V1_1,
                    device: make_device(send_id.device_id, "Sender"),
                    capabilities: PeerCapabilities::phase2_default(),
                }),
            )
            .await
            .expect("hello");
        let _ = codec.read_message(&mut ctrl_recv).await.expect("sh");

        let tid = TransferId::new_random().expect("tid");
        let offer = TransferOffer {
            transfer_id: tid,
            sender_device_id: send_id.device_id,
            files: vec![FileMetadata {
                relative_path: "pong_stall.bin".to_string(),
                size_bytes: payload.len() as u64,
                blake3_hash: Some(whole_hash),
                mime_type: None,
            }],
            total_size_bytes: payload.len() as u64,
            note: None,
            preferred_chunk_size_bytes: Some(chunk_size),
        };
        codec
            .write_message(&mut ctrl_send, &ControlMessage::TransferOffer(offer))
            .await
            .expect("offer");
        assert!(matches!(
            codec.read_message(&mut ctrl_recv).await.expect("acc"),
            ControlMessage::TransferAccept(_)
        ));

        for seq in 1..=25u64 {
            if codec
                .write_message(
                    &mut ctrl_send,
                    &ControlMessage::Pong(meshdrop_protocol::Pong {
                        nonce: Default::default(),
                        timestamp_ms: seq,
                    }),
                )
                .await
                .is_err()
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        let srv_err = tokio::time::timeout(Duration::from_secs(4), srv_task)
            .await
            .expect("receiver MUST time out despite Pong flood")
            .expect("join");
        assert!(
            matches!(
                srv_err,
                Err(TransportError::SessionTimeout {
                    stage: "TransferData",
                    ..
                })
            ),
            "expected SessionTimeout on pong-only stall, got {srv_err:?}"
        );
        conn.close(b"done");
        client.shutdown().await;
    }

    // Case C: Legitimate slow chunk stream (total time > inactivity timeout, inter-chunk < timeout) completes!
    {
        let dst = TempTestDir::new("dst_slow_legit");
        let st = test_storage(dst.path());
        let limits = SessionLimits {
            transfer_inactivity_timeout: Duration::from_millis(650),
            ..SessionLimits::default()
        };
        let server = MeshDropServer::bind_phase2(
            loopback(),
            &recv_id,
            make_device(recv_id.device_id, "Receiver"),
            None,
            limits,
        )
        .expect("bind");
        let addr = server.local_addr().expect("addr");
        let shutdown = ShutdownSignal::new();

        let srv_task = tokio::spawn({
            let s = shutdown.clone();
            let st = Arc::clone(&st);
            async move {
                let sess = server.accept_managed().await.expect("acc").expect("peer");
                let res = sess
                    .handle_transfer(&st, s.subscribe(), |_, _| async { Ok(()) }, None)
                    .await;
                drop(sess);
                server.shutdown().await;
                res
            }
        });

        let client = MeshDropClient::bind_phase2(
            loopback(),
            send_id.clone_bundle(),
            make_device(send_id.device_id, "Sender"),
        )
        .expect("client");
        let conn = client
            .connect(addr, recv_id.device_id, Duration::from_secs(5))
            .await
            .expect("conn");
        let (mut ctrl_send, mut ctrl_recv) = conn.open_bi().await.expect("bi");
        let codec = FrameCodec::default();
        codec
            .write_message(
                &mut ctrl_send,
                &ControlMessage::ClientHello(ClientHello {
                    version: ProtocolVersion::V1_1,
                    device: make_device(send_id.device_id, "Sender"),
                    capabilities: PeerCapabilities::phase2_default(),
                }),
            )
            .await
            .expect("hello");
        let _ = codec.read_message(&mut ctrl_recv).await.expect("sh");

        let tid = TransferId::new_random().expect("tid");
        let offer = TransferOffer {
            transfer_id: tid,
            sender_device_id: send_id.device_id,
            files: vec![FileMetadata {
                relative_path: "slow_ok.bin".to_string(),
                size_bytes: payload.len() as u64,
                blake3_hash: Some(whole_hash),
                mime_type: None,
            }],
            total_size_bytes: payload.len() as u64,
            note: None,
            preferred_chunk_size_bytes: Some(chunk_size),
        };
        let digest = offer.canonical_digest(ProtocolVersion::V1_1).expect("dig");
        codec
            .write_message(&mut ctrl_send, &ControlMessage::TransferOffer(offer))
            .await
            .expect("offer");
        assert!(matches!(
            codec.read_message(&mut ctrl_recv).await.expect("acc"),
            ControlMessage::TransferAccept(_)
        ));

        let mut uni = conn.open_uni().await.expect("uni");
        FileStreamHeader {
            transfer_id: tid,
            canonical_offer_digest: digest,
            file_id: FileId::new(0),
            chunk_size_bytes: chunk_size,
            flags: 0,
        }
        .write_to(&mut uni)
        .await
        .expect("hdr");

        // 4 chunks x 250ms = 1000ms > 650ms timeout, yet each chunk advances last_payload_progress!
        for idx in 0..4u64 {
            tokio::time::sleep(Duration::from_millis(250)).await;
            let start = (idx as usize) * (chunk_size as usize);
            let slice = &payload[start..start + chunk_size as usize];
            write_chunk_frame(
                &mut uni,
                &ChunkFrameHeader {
                    transfer_id: tid,
                    file_id: FileId::new(0),
                    chunk_index: idx,
                    offset_bytes: idx * u64::from(chunk_size),
                    payload_len: slice.len() as u32,
                    chunk_blake3: *blake3::hash(slice).as_bytes(),
                },
                slice,
            )
            .await
            .expect("write chunk");
        }
        StreamTrailer {
            transfer_id: tid,
            file_id: FileId::new(0),
            chunks_sent: 4,
        }
        .write_to(&mut uni)
        .await
        .expect("trailer");
        uni.finish().expect("finish");

        // Drain any TransferProgress messages until TransferComplete
        loop {
            let msg =
                tokio::time::timeout(Duration::from_secs(5), codec.read_message(&mut ctrl_recv))
                    .await
                    .expect("read")
                    .expect("decode");
            if matches!(msg, ControlMessage::TransferComplete(_)) {
                break;
            }
        }
        let outcome = srv_task
            .await
            .expect("srv join")
            .expect("slow transfer completed");
        assert_eq!(outcome.transfer.state(), &TransferState::Completed);
        assert_eq!(
            fs::read(dst.path().join("slow_ok.bin")).expect("read"),
            payload
        );
        conn.close(b"done");
        client.shutdown().await;
    }
}

#[tokio::test]
async fn pending_approvals_are_isolated_from_active_transfers_and_cleanly_released() {
    use tokio::sync::Notify;

    let (_, _, recv_id) = generate_self_signed_pem("receiver-adm").expect("recv cert");
    let (_, _, send_id) = generate_self_signed_pem("sender-adm").expect("send cert");
    let src_dir = TempTestDir::new("src_adm");
    let dst_dir = TempTestDir::new("dst_adm");
    let p_small = src_dir.path().join("fast.bin");
    let fast_bytes = deterministic_data(128 * 1024, 33);
    fs::write(&p_small, &fast_bytes).expect("write");

    // 2 pending slots max (isolated from 1 active transfer slot!)
    let limits = SessionLimits {
        max_pending_approvals: 2,
        max_active_transfers: 1,
        max_concurrent_sessions: 8,
        max_sessions_per_peer: 8,
        ..SessionLimits::default()
    };
    let server = Arc::new(
        MeshDropServer::bind_phase2(
            loopback(),
            &recv_id,
            make_device(recv_id.device_id, "Receiver"),
            Some(send_id.device_id),
            limits,
        )
        .expect("bind"),
    );
    let addr = server.local_addr().expect("addr");
    let storage = test_storage(dst_dir.path());
    let shutdown = ShutdownSignal::new();

    let entered_p1 = Arc::new(Notify::new());
    let release_p1 = Arc::new(Notify::new());
    let entered_p2 = Arc::new(Notify::new());
    let release_p2 = Arc::new(Notify::new());

    // Handle 4 sessions: S1 & S2 stay stuck in pending approve(), S3 fails pending admission, S4 auto-accepts and completes WHILE S2 stays pending!
    let accept_task = tokio::spawn({
        let server = Arc::clone(&server);
        let s = shutdown.clone();
        let st = Arc::clone(&storage);
        let ep1 = Arc::clone(&entered_p1);
        let rp1 = Arc::clone(&release_p1);
        let ep2 = Arc::clone(&entered_p2);
        let rp2 = Arc::clone(&release_p2);
        async move {
            let s1 = server.accept_managed().await.expect("a1").expect("p1");
            let h1 = tokio::spawn({
                let st = Arc::clone(&st);
                let sub = s.subscribe();
                async move {
                    let r = s1
                        .handle_transfer(
                            &st,
                            sub,
                            move |_, _| async move {
                                ep1.notify_one();
                                rp1.notified().await;
                                Err(Some("Declined p1".into()))
                            },
                            None,
                        )
                        .await;
                    drop(s1);
                    r
                }
            });

            let s2 = server.accept_managed().await.expect("a2").expect("p2");
            let h2 = tokio::spawn({
                let st = Arc::clone(&st);
                let sub = s.subscribe();
                async move {
                    let r = s2
                        .handle_transfer(
                            &st,
                            sub,
                            move |_, _| async move {
                                ep2.notify_one();
                                rp2.notified().await;
                                Err(Some("Declined p2".into()))
                            },
                            None,
                        )
                        .await;
                    drop(s2);
                    r
                }
            });

            // 3rd offer arrives while p1 & p2 occupy both pending_approval slots
            let s3 = server.accept_managed().await.expect("a3").expect("p3");
            let h3 = tokio::spawn({
                let st = Arc::clone(&st);
                let sub = s.subscribe();
                async move {
                    let r = s3
                        .handle_transfer(&st, sub, |_, _| async { Ok(()) }, None)
                        .await;
                    drop(s3);
                    r
                }
            });

            // Wait until s3 rejected and releases, then accept fast session s4 after p1 released?
            //Wait: keep BOTH p1 & p2 pending while running s4? If max_pending_approvals == 2, s4 also needs 1 pending slot!
            // Instead re-bind? Even better: test max_pending_approvals = 2 rejection on s3, release ONLY p1 (leaving p2 STILL in pending!), then s4 enters pending (1) -> immediately approves -> acquires the sole _transfer_permit (active=1) -> COMPLETES while p2 is STILL stuck in pending approve()!
            let r3 = h3.await.expect("h3");

            let s4 = server.accept_managed().await.expect("a4").expect("p4");
            let r4 = s4
                .handle_transfer(&st, s.subscribe(), |_, _| async { Ok(()) }, None)
                .await;
            drop(s4);

            let r1 = h1.await.expect("h1");
            let r2 = h2.await.expect("h2");
            server.shutdown().await;
            (r1, r2, r3, r4)
        }
    });

    let client = MeshDropClient::bind_phase2(
        loopback(),
        send_id.clone_bundle(),
        make_device(send_id.device_id, "Sender"),
    )
    .expect("client");

    let c1 = client
        .connect(addr, recv_id.device_id, Duration::from_secs(5))
        .await
        .expect("c1");
    let t1 = tokio::spawn({
        let p = p_small.clone();
        async move {
            let r = c1
                .send_files(
                    vec![p],
                    None,
                    TransferExecutionConfig::default(),
                    None,
                    None,
                )
                .await;
            c1.close(b"d1");
            r
        }
    });
    entered_p1.notified().await;

    let c2 = client
        .connect(addr, recv_id.device_id, Duration::from_secs(5))
        .await
        .expect("c2");
    let t2 = tokio::spawn({
        let p = p_small.clone();
        async move {
            let r = c2
                .send_files(
                    vec![p],
                    None,
                    TransferExecutionConfig::default(),
                    None,
                    None,
                )
                .await;
            c2.close(b"d2");
            r
        }
    });
    entered_p2.notified().await;

    // Both pending permits held; ZERO active_transfers permits held!
    assert_eq!(server.admission().pending_approvals(), 2);
    assert_eq!(server.admission().active_transfers(), 0);

    // 3rd simultaneous pending offer MUST be rejected due to max_pending_approvals=2!
    let c3 = client
        .connect(addr, recv_id.device_id, Duration::from_secs(5))
        .await
        .expect("c3");
    let r3_client = c3
        .send_files(
            vec![p_small.clone()],
            None,
            TransferExecutionConfig::default(),
            None,
            None,
        )
        .await;
    assert!(r3_client.is_err());
    c3.close(b"d3");

    // Release ONLY #1 so #2 stays stuck in pending approval, freeing 1 pending slot for #4!
    release_p1.notify_one();
    let _ = t1.await.expect("t1");
    assert_eq!(server.admission().pending_approvals(), 1);
    assert_eq!(server.admission().active_transfers(), 0);

    // #4 MUST complete cleanly even while #2 stays pending in approve()!
    let c4 = client
        .connect(addr, recv_id.device_id, Duration::from_secs(5))
        .await
        .expect("c4");
    let r4_client = c4
        .send_files(
            vec![p_small],
            None,
            TransferExecutionConfig::default(),
            None,
            None,
        )
        .await
        .expect("c4 succeeds");
    assert!(matches!(
        r4_client.status,
        SenderTransferStatus::Completed(_)
    ));
    c4.close(b"d4");

    // Release #2 and verify all permits returned to 0
    release_p2.notify_one();
    let _ = t2.await.expect("t2");

    let (r1_srv, r2_srv, r3_srv, r4_srv) = accept_task.await.expect("accept join");
    assert!(r1_srv.is_ok());
    assert!(r2_srv.is_ok());
    assert!(matches!(r3_srv, Err(TransportError::AdmissionRejected(_))));
    assert!(r4_srv.is_ok());
    assert_eq!(server.admission().pending_approvals(), 0);
    assert_eq!(server.admission().active_transfers(), 0);
    assert_eq!(
        fs::read(dst_dir.path().join("fast.bin")).expect("read"),
        fast_bytes
    );

    client.shutdown().await;
}

#[tokio::test]
async fn global_chunk_buffer_budget_enforces_hard_cap_and_zero_leaks() {
    use meshdrop_transport::ChunkBufferBudget;

    let (_, _, recv_id) = generate_self_signed_pem("receiver-budget").expect("recv cert");
    let (_, _, send_id) = generate_self_signed_pem("sender-budget").expect("send cert");
    let src_dir = TempTestDir::new("src_budget");
    let dst_dir = TempTestDir::new("dst_budget");

    // Tight 3 MiB global cap shared across 4 concurrent 4 MiB x 1 MiB-chunk x 2-stream transfers!
    let server_budget = Arc::new(ChunkBufferBudget::new(3 * 1024 * 1024));
    let client_budget = Arc::new(ChunkBufferBudget::new(3 * 1024 * 1024));

    let mut files = Vec::new();
    for i in 0..4usize {
        let p = src_dir.path().join(format!("b_{i}.bin"));
        fs::write(&p, deterministic_data(4 * 1024 * 1024, i as u8 + 50)).expect("write");
        files.push(p);
    }

    let limits = SessionLimits {
        max_active_transfers: 4,
        max_concurrent_sessions: 8,
        max_sessions_per_peer: 8,
        max_buffered_chunk_memory: 3 * 1024 * 1024,
        ..SessionLimits::default()
    };
    let server = MeshDropServer::bind_with_limits_and_budget(
        loopback(),
        &recv_id,
        make_device(recv_id.device_id, "Receiver"),
        Some(send_id.device_id),
        limits,
        ProtocolVersion::V1_1,
        PeerCapabilities::phase2_default(),
        Arc::clone(&server_budget),
    )
    .expect("bind");
    let addr = server.local_addr().expect("addr");
    let storage = test_storage(dst_dir.path());
    let shutdown = ShutdownSignal::new();

    let srv_task = tokio::spawn({
        let s = shutdown.clone();
        let st = Arc::clone(&storage);
        async move {
            let mut handles = Vec::new();
            for _ in 0..4 {
                let sess = server.accept_managed().await.expect("acc").expect("peer");
                let st_c = Arc::clone(&st);
                let sub = s.subscribe();
                handles.push(tokio::spawn(async move {
                    let r = sess
                        .handle_transfer(&st_c, sub, |_, _| async { Ok(()) }, None)
                        .await;
                    drop(sess);
                    r
                }));
            }
            for h in handles {
                h.await.expect("join").expect("transfer succeeds");
            }
            server.shutdown().await;
        }
    });

    let client = MeshDropClient::bind_phase2_with_budget(
        loopback(),
        send_id.clone_bundle(),
        make_device(send_id.device_id, "Sender"),
        Arc::clone(&client_budget),
    )
    .expect("client");

    let mut client_tasks = Vec::new();
    for (i, src) in files.iter().enumerate() {
        let conn = client
            .connect(addr, recv_id.device_id, Duration::from_secs(10))
            .await
            .expect("conn");
        let p = src.clone();
        let bud = Arc::clone(&client_budget);
        client_tasks.push(tokio::spawn(async move {
            let cfg = TransferExecutionConfig {
                chunk_size_bytes: 1024 * 1024,
                max_concurrent_streams: 2,
                limits,
                sender_state_dir: None,
                buffer_budget: Some(bud),
            };
            let out = conn
                .send_files(vec![p], Some(format!("job {i}")), cfg, None, None)
                .await
                .expect("send");
            assert!(matches!(out.status, SenderTransferStatus::Completed(_)));
            conn.close(b"done");
        }));
    }

    for ct in client_tasks {
        ct.await.expect("client join");
    }
    srv_task.await.expect("srv join");

    assert!(server_budget.peak_used_bytes() > 0);
    assert!(server_budget.peak_used_bytes() <= server_budget.capacity_bytes());
    assert!(client_budget.peak_used_bytes() > 0);
    assert!(client_budget.peak_used_bytes() <= client_budget.capacity_bytes());
    assert_eq!(server_budget.used_bytes(), 0);
    assert_eq!(client_budget.used_bytes(), 0);

    for (i, src) in files.iter().enumerate() {
        assert_eq!(
            fs::read(dst_dir.path().join(format!("b_{i}.bin"))).expect("read"),
            fs::read(src).expect("src")
        );
    }

    // Also verify single chunk exceeding total budget capacity is rejected cleanly with 0 leaked bytes
    let tiny_budget = Arc::new(ChunkBufferBudget::new(256 * 1024));
    let cancel = ShutdownSignal::new();
    let err = tiny_budget.acquire(512 * 1024, &cancel).await.unwrap_err();
    assert!(matches!(err, TransportError::AdmissionRejected(_)));
    assert_eq!(tiny_budget.used_bytes(), 0);

    client.shutdown().await;
}

#[tokio::test]
async fn concurrent_offers_respect_staging_quota_without_toctou_overcommit() {
    use tokio::sync::Notify;

    let (_, _, recv_id) = generate_self_signed_pem("receiver-quota").expect("recv cert");
    let (_, _, send_id) = generate_self_signed_pem("sender-quota").expect("send cert");
    let src_dir = TempTestDir::new("src_quota_race");
    let dst_dir = TempTestDir::new("dst_quota_race");
    let p_4m = src_dir.path().join("q4m.bin");
    let d_4m = deterministic_data(4 * 1024 * 1024, 71);
    fs::write(&p_4m, &d_4m).expect("write");

    let mut st_cfg = StorageConfig::new(dst_dir.path());
    st_cfg.disk_space_headroom_bytes = 0;
    st_cfg.limits.max_per_peer_staging_bytes = 5 * 1024 * 1024;
    st_cfg.limits.max_aggregate_staging_bytes = 5 * 1024 * 1024;
    let storage = Arc::new(StorageManager::open(st_cfg).expect("storage"));

    let limits = SessionLimits {
        max_sessions_per_peer: 8,
        max_concurrent_sessions: 8,
        ..SessionLimits::default()
    };
    let server = MeshDropServer::bind_phase2(
        loopback(),
        &recv_id,
        make_device(recv_id.device_id, "Receiver"),
        Some(send_id.device_id),
        limits,
    )
    .expect("bind");
    let addr = server.local_addr().expect("addr");
    let shutdown = ShutdownSignal::new();

    let entered_approve_1 = Arc::new(Notify::new());
    let release_approve_1 = Arc::new(Notify::new());

    let srv_task = tokio::spawn({
        let s = shutdown.clone();
        let st = Arc::clone(&storage);
        let ea1 = Arc::clone(&entered_approve_1);
        let ra1 = Arc::clone(&release_approve_1);
        async move {
            // Session 1 reserves 4 MiB in preflight BEFORE approve(), then holds PendingQuotaGuard while paused inside approve()
            let s1 = server.accept_managed().await.expect("a1").expect("p1");
            let h1 = tokio::spawn({
                let st = Arc::clone(&st);
                let sub = s.subscribe();
                async move {
                    let r = s1
                        .handle_transfer(
                            &st,
                            sub,
                            move |_, _| async move {
                                ea1.notify_one();
                                ra1.notified().await;
                                Err(Some("Declined 1".into()))
                            },
                            None,
                        )
                        .await;
                    drop(s1);
                    r
                }
            });

            // Session 2 arrives concurrently: MUST fail preflight StagingQuotaExceeded BEFORE approve() runs!
            let s2 = server.accept_managed().await.expect("a2").expect("p2");
            let r2 = s2
                .handle_transfer(
                    &st,
                    s.subscribe(),
                    |_, _| async { panic!("approve must NOT run when concurrent PendingQuotaGuard exhausts quota!") },
                    None,
                )
                .await;
            drop(s2);

            let r1 = h1.await.expect("h1");

            // Session 3 after Session 1 guard drops MUST pass and complete!
            let s3 = server.accept_managed().await.expect("a3").expect("p3");
            let r3 = s3
                .handle_transfer(&st, s.subscribe(), |_, _| async { Ok(()) }, None)
                .await;
            drop(s3);
            server.shutdown().await;
            (r1, r2, r3)
        }
    });

    let client = MeshDropClient::bind_phase2(
        loopback(),
        send_id.clone_bundle(),
        make_device(send_id.device_id, "Sender"),
    )
    .expect("client");

    let c1 = client
        .connect(addr, recv_id.device_id, Duration::from_secs(5))
        .await
        .expect("c1");
    let t1 = tokio::spawn({
        let p = p_4m.clone();
        async move {
            let r = c1
                .send_files(
                    vec![p],
                    None,
                    TransferExecutionConfig::default(),
                    None,
                    None,
                )
                .await;
            c1.close(b"d1");
            r
        }
    });
    entered_approve_1.notified().await;

    let c2 = client
        .connect(addr, recv_id.device_id, Duration::from_secs(5))
        .await
        .expect("c2");
    let r2_client = c2
        .send_files(
            vec![p_4m.clone()],
            None,
            TransferExecutionConfig::default(),
            None,
            None,
        )
        .await;
    assert!(matches!(
        r2_client,
        Err(TransportError::TransferFailed { .. })
    ));
    c2.close(b"d2");

    // Decline Session 1 so reservation drops cleanly
    release_approve_1.notify_one();
    assert!(matches!(
        t1.await.expect("t1").expect("o1").status,
        SenderTransferStatus::Rejected(_)
    ));

    // Session 3 MUST now succeed!
    let c3 = client
        .connect(addr, recv_id.device_id, Duration::from_secs(5))
        .await
        .expect("c3");
    let r3_client = c3
        .send_files(
            vec![p_4m],
            None,
            TransferExecutionConfig::default(),
            None,
            None,
        )
        .await
        .expect("c3 succeeds");
    assert!(matches!(
        r3_client.status,
        SenderTransferStatus::Completed(_)
    ));
    c3.close(b"d3");

    let (r1_srv, r2_srv, r3_srv) = srv_task.await.expect("srv");
    assert!(r1_srv.is_ok());
    assert!(r2_srv.is_err());
    assert!(r3_srv.is_ok());
    assert_eq!(
        fs::read(dst_dir.path().join("q4m.bin")).expect("read"),
        d_4m
    );
    client.shutdown().await;
}

#[tokio::test]
async fn malformed_control_messages_and_progress_accounting_with_empty_files() {
    let (_, _, recv_id) = generate_self_signed_pem("receiver-prog").expect("recv cert");
    let (_, _, send_id) = generate_self_signed_pem("sender-prog").expect("send cert");

    // 1. Malformed TransferResumeRequest over QUIC is rejected cleanly without panicking
    {
        let dst = TempTestDir::new("dst_bad_resume_req");
        let st = test_storage(dst.path());
        let server = MeshDropServer::bind_phase2(
            loopback(),
            &recv_id,
            make_device(recv_id.device_id, "Receiver"),
            None,
            SessionLimits::default(),
        )
        .expect("bind");
        let addr = server.local_addr().expect("addr");
        let shutdown = ShutdownSignal::new();

        let srv_task = tokio::spawn({
            let s = shutdown.clone();
            let st = Arc::clone(&st);
            async move {
                let sess = server.accept_managed().await.expect("acc").expect("peer");
                let res = sess
                    .handle_transfer(&st, s.subscribe(), |_, _| async { Ok(()) }, None)
                    .await;
                drop(sess);
                server.shutdown().await;
                res
            }
        });

        let client = MeshDropClient::bind_phase2(
            loopback(),
            send_id.clone_bundle(),
            make_device(send_id.device_id, "Sender"),
        )
        .expect("client");
        let conn = client
            .connect(addr, recv_id.device_id, Duration::from_secs(5))
            .await
            .expect("conn");
        let (mut ctrl_send, mut ctrl_recv) = conn.open_bi().await.expect("bi");
        let codec = FrameCodec::default();
        codec
            .write_message(
                &mut ctrl_send,
                &ControlMessage::ClientHello(ClientHello {
                    version: ProtocolVersion::V1_1,
                    device: make_device(send_id.device_id, "Sender"),
                    capabilities: PeerCapabilities::phase2_default(),
                }),
            )
            .await
            .expect("hello");
        let _ = codec.read_message(&mut ctrl_recv).await.expect("sh");

        // protocol_version == 0.0 violates TransferResumeRequest::validate()
        let bad_resume =
            ControlMessage::TransferResumeRequest(meshdrop_protocol::TransferResumeRequest {
                transfer_id: TransferId::new_random().expect("tid"),
                canonical_offer_digest: [0xaa; 32],
                sender_device_id: send_id.device_id,
                protocol_version: ProtocolVersion::new(0, 0),
            });
        // FrameCodec validates on write, so encode raw CBOR bytes to simulate a malformed wire peer.
        let mut raw_cbor = Vec::new();
        ciborium::into_writer(&bad_resume, &mut raw_cbor).expect("cbor");
        let len_prefix = (raw_cbor.len() as u32).to_be_bytes();
        tokio::io::AsyncWriteExt::write_all(&mut ctrl_send, &len_prefix)
            .await
            .expect("write len");
        tokio::io::AsyncWriteExt::write_all(&mut ctrl_send, &raw_cbor)
            .await
            .expect("write payload");
        let _ = ctrl_send.finish();

        assert!(srv_task.await.expect("srv").is_err());
        conn.close(b"done");
        client.shutdown().await;
    }

    // 1b. Early sender control failure (malformed TransferProgress from receiver) cancels tasks cleanly & leaks 0 budget bytes
    {
        use meshdrop_transport::{ChunkBufferBudget, MESHDROP_ALPN};

        let src_dir = TempTestDir::new("src_bad_prog");
        let p_big = src_dir.path().join("early_fail.bin");
        fs::write(&p_big, deterministic_data(4 * 1024 * 1024, 99)).expect("write");

        let (rogue_cert_pem, rogue_key_pem, rogue_id) =
            generate_self_signed_pem("rogue-rx").expect("rogue cert");
        let certs: Vec<_> =
            rustls::pki_types::CertificateDer::pem_slice_iter(rogue_cert_pem.as_bytes())
                .collect::<Result<_, _>>()
                .expect("certs");
        let key = rustls::pki_types::PrivateKeyDer::from_pem_slice(rogue_key_pem.as_bytes())
            .expect("key");
        let mut tls_cfg = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("tls13")
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .expect("cert");
        tls_cfg.alpn_protocols = vec![MESHDROP_ALPN.to_vec()];
        let quic_srv_cfg = quinn::ServerConfig::with_crypto(Arc::new(
            quinn::crypto::rustls::QuicServerConfig::try_from(tls_cfg).expect("quic srv"),
        ));
        let rx_ep = quinn::Endpoint::server(quic_srv_cfg, loopback()).expect("srv ep");
        let addr = rx_ep.local_addr().expect("addr");

        let rogue_task = tokio::spawn(async move {
            let incoming = rx_ep.accept().await.expect("incoming");
            let conn = incoming.await.expect("conn");
            let (mut ctrl_send, mut ctrl_recv) = conn.accept_bi().await.expect("bi");
            let codec = FrameCodec::default();
            let _hello = codec.read_message(&mut ctrl_recv).await.expect("hello");
            codec
                .write_message(
                    &mut ctrl_send,
                    &ControlMessage::ServerHello(meshdrop_protocol::ServerHello {
                        accepted: true,
                        version: ProtocolVersion::V1_1,
                        device: make_device(rogue_id.device_id, "RogueRx"),
                        capabilities: PeerCapabilities::phase2_default(),
                        negotiated: Some(
                            meshdrop_core::negotiate_capabilities(
                                &PeerCapabilities::phase2_default(),
                                &PeerCapabilities::phase2_default(),
                            )
                            .expect("neg"),
                        ),
                        rejection_reason: None,
                    }),
                )
                .await
                .expect("sh");
            let offer_msg = codec.read_message(&mut ctrl_recv).await.expect("offer");
            let tid = match offer_msg {
                ControlMessage::TransferOffer(o) => o.transfer_id,
                other => panic!("expected TransferOffer, got {other:?}"),
            };
            codec
                .write_message(
                    &mut ctrl_send,
                    &ControlMessage::TransferAccept(meshdrop_protocol::TransferAccept {
                        transfer_id: tid,
                        chunk_size_bytes: 64 * 1024,
                    }),
                )
                .await
                .expect("accept");

            // Send invalid TransferProgress: verified_bytes (999_999) > total_transfer_verified_bytes (0)!
            let bad_prog = ControlMessage::TransferProgress(meshdrop_protocol::TransferProgress {
                transfer_id: tid,
                file_id: FileId::new(0),
                verified_chunks: 1,
                verified_bytes: 999_999,
                total_transfer_verified_bytes: 0,
            });
            let mut raw = Vec::new();
            ciborium::into_writer(&bad_prog, &mut raw).expect("cbor");
            tokio::io::AsyncWriteExt::write_all(&mut ctrl_send, &(raw.len() as u32).to_be_bytes())
                .await
                .expect("len");
            tokio::io::AsyncWriteExt::write_all(&mut ctrl_send, &raw)
                .await
                .expect("payload");
            let _ = ctrl_send.finish();
            tokio::time::sleep(Duration::from_millis(100)).await;
            conn.close(0u32.into(), b"done");
            rx_ep.wait_idle().await;
        });

        let bud = Arc::new(ChunkBufferBudget::new(2 * 1024 * 1024));
        let client = MeshDropClient::bind_phase2_with_budget(
            loopback(),
            send_id.clone_bundle(),
            make_device(send_id.device_id, "Sender"),
            Arc::clone(&bud),
        )
        .expect("client");
        let conn = client
            .connect(addr, rogue_id.device_id, Duration::from_secs(5))
            .await
            .expect("conn");
        let cfg = TransferExecutionConfig {
            chunk_size_bytes: 64 * 1024,
            max_concurrent_streams: 2,
            buffer_budget: Some(Arc::clone(&bud)),
            ..TransferExecutionConfig::default()
        };
        let res = tokio::time::timeout(
            Duration::from_secs(6),
            conn.send_files(vec![p_big], None, cfg, None, None),
        )
        .await
        .expect("sender must abort cleanly without hanging");
        assert!(res.is_err());
        assert_eq!(bud.used_bytes(), 0);
        conn.close(b"done");
        rogue_task.await.expect("rogue task");
        client.shutdown().await;
    }

    // 2. Transfer-cumulative monotonic `verified_chunks` & 0-byte empty file `completed_files` accounting
    {
        let src_dir = TempTestDir::new("src_prog");
        let dst_dir = TempTestDir::new("dst_prog");
        let st = test_storage(dst_dir.path());

        let f_e1 = src_dir.path().join("a_empty.txt");
        let f_d1 = src_dir.path().join("b_first.bin");
        let f_e2 = src_dir.path().join("c_empty.txt");
        let f_d2 = src_dir.path().join("d_second.bin");
        let b1 = deterministic_data(256 * 1024, 1);
        let b2 = deterministic_data(256 * 1024, 2);
        fs::write(&f_e1, b"").expect("e1");
        fs::write(&f_d1, &b1).expect("d1");
        fs::write(&f_e2, b"").expect("e2");
        fs::write(&f_d2, &b2).expect("d2");

        let server = MeshDropServer::bind_phase2(
            loopback(),
            &recv_id,
            make_device(recv_id.device_id, "Receiver"),
            Some(send_id.device_id),
            SessionLimits::default(),
        )
        .expect("bind");
        let addr = server.local_addr().expect("addr");
        let shutdown = ShutdownSignal::new();
        let (rx_ptx, mut rx_prx) = mpsc::channel(64);
        let (tx_ptx, mut tx_prx) = mpsc::channel(64);

        let srv_task = tokio::spawn({
            let s = shutdown.clone();
            let st = Arc::clone(&st);
            async move {
                let sess = server.accept_managed().await.expect("acc").expect("peer");
                let res = sess
                    .handle_transfer(&st, s.subscribe(), |_, _| async { Ok(()) }, Some(rx_ptx))
                    .await;
                drop(sess);
                server.shutdown().await;
                res
            }
        });

        let client = MeshDropClient::bind_phase2(
            loopback(),
            send_id.clone_bundle(),
            make_device(send_id.device_id, "Sender"),
        )
        .expect("client");
        let conn = client
            .connect(addr, recv_id.device_id, Duration::from_secs(5))
            .await
            .expect("conn");
        let cfg = TransferExecutionConfig {
            chunk_size_bytes: 64 * 1024,
            max_concurrent_streams: 2,
            ..TransferExecutionConfig::default()
        };
        let outcome = conn
            .send_files(vec![f_e1, f_d1, f_e2, f_d2], None, cfg, None, Some(tx_ptx))
            .await
            .expect("send");
        assert!(matches!(outcome.status, SenderTransferStatus::Completed(_)));
        assert_eq!(outcome.progress.total_chunks, 8);
        assert_eq!(outcome.progress.verified_chunks, 8);

        let rx_done = srv_task.await.expect("srv").expect("rx done");
        assert_eq!(rx_done.finalized_files.len(), 4);

        // Verify both sender & receiver events never decrease verified_chunks AND count all 4 files (including both 0-byte files!)
        let mut last_tx_chunks = 0u64;
        let mut max_tx_completed_files = 0u32;
        while let Ok(ev) = tx_prx.try_recv() {
            assert!(
                ev.overall.verified_chunks >= last_tx_chunks,
                "sender verified_chunks dipped from {} to {}",
                last_tx_chunks,
                ev.overall.verified_chunks
            );
            assert!(ev.overall.verified_chunks <= ev.overall.total_chunks);
            last_tx_chunks = ev.overall.verified_chunks;
            max_tx_completed_files = max_tx_completed_files.max(ev.completed_files);
        }
        assert_eq!(last_tx_chunks, 8);
        assert_eq!(max_tx_completed_files, 4);

        let mut last_rx_chunks = 0u64;
        let mut max_rx_completed_files = 0u32;
        while let Ok(ev) = rx_prx.try_recv() {
            assert!(
                ev.overall.verified_chunks >= last_rx_chunks,
                "receiver verified_chunks dipped from {} to {}",
                last_rx_chunks,
                ev.overall.verified_chunks
            );
            assert!(ev.overall.verified_chunks <= ev.overall.total_chunks);
            last_rx_chunks = ev.overall.verified_chunks;
            max_rx_completed_files = max_rx_completed_files.max(ev.completed_files);
        }
        assert_eq!(last_rx_chunks, 8);
        assert_eq!(max_rx_completed_files, 4);

        conn.close(b"done");
        client.shutdown().await;
    }
}
