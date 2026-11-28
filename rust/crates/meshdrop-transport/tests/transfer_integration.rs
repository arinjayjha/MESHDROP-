//! Comprehensive Phase 2 peer-to-peer QUIC transfer integration tests covering:
//! small/empty/multi-file/large transfers, concurrency bounds, progress accuracy,
//! adverse wire faults, rejections, cancellation, pause/disconnect + resume,
//! corrupt manifests, changed source files, destination collisions, and disk exhaustion.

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
