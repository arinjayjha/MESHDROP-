//! Reproducible Phase 2 loopback performance benchmark over QUIC + TLS 1.3 + `meshdrop-storage`.
//!
//! Run in release mode only for meaningful throughput and overhead figures:
//!   cargo run --release -p meshdrop-transport --example phase2_benchmark -- all
//!   cargo run --release -p meshdrop-transport --example phase2_benchmark -- single <mb> <chunk_kib> <streams>

use std::env;
use std::error::Error;
use std::fs::{self, File};
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use meshdrop_core::{DeviceId, DeviceInfo, TransferId};
use meshdrop_storage::{StorageConfig, StorageManager};
use meshdrop_transport::{
    generate_self_signed_pem, MeshDropClient, MeshDropServer, SenderTransferStatus, SessionLimits,
    ShutdownSignal, TransferControlHandle, TransferExecutionConfig,
};
use tokio::sync::mpsc;

const MIB: usize = 1024 * 1024;
const KIB: u32 = 1024;
const BENCH_SAMPLES: usize = 10;

struct TempBenchDir {
    path: PathBuf,
}

impl TempBenchDir {
    fn new(tag: &str) -> Result<Self, Box<dyn Error>> {
        let tid = TransferId::new_random()?;
        let path = env::temp_dir().join(format!("meshdrop-p2-bench-{tag}-{}", tid.to_hex()));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path)?;
        Ok(Self { path })
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempBenchDir {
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
        platform: env::consts::OS.to_string(),
        app_version: env!("CARGO_PKG_VERSION").to_string(),
    }
}

fn write_pattern_file(path: &Path, total_bytes: usize) -> Result<(), Box<dyn Error>> {
    let mut pattern = vec![0u8; MIB];
    for (idx, b) in pattern.iter_mut().enumerate() {
        *b = ((idx * 31) ^ (idx >> 5) ^ 0x5a) as u8;
    }
    let mut f = File::create(path)?;
    let mut remaining = total_bytes;
    while remaining > 0 {
        let n = remaining.min(pattern.len());
        f.write_all(&pattern[..n])?;
        remaining -= n;
    }
    f.sync_all()?;
    Ok(())
}

fn percentile(sorted: &[f64], p: f64) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    let idx = ((sorted.len() - 1) as f64 * p).round() as usize;
    sorted[idx.min(sorted.len() - 1)]
}

fn summarize_metric(label: &str, bytes_per_run: usize, durations_ms: &mut [f64]) {
    durations_ms.sort_by(f64::total_cmp);
    let median_ms = percentile(durations_ms, 0.50);
    let p95_ms = percentile(durations_ms, 0.95);
    let min_ms = durations_ms.first().copied().unwrap_or(0.0);
    let max_ms = durations_ms.last().copied().unwrap_or(0.0);
    let mb = bytes_per_run as f64 / (1024.0 * 1024.0);
    let median_mbps = if median_ms > 0.0 {
        mb / (median_ms / 1000.0)
    } else {
        0.0
    };
    let best_mbps = if min_ms > 0.0 {
        mb / (min_ms / 1000.0)
    } else {
        0.0
    };
    println!(
        "{label:<36} n={:<2} median={median_ms:8.2} ms ({median_mbps:7.2} MB/s)  p95={p95_ms:8.2} ms  min={min_ms:8.2} ms ({best_mbps:7.2} MB/s)  max={max_ms:8.2} ms",
        durations_ms.len()
    );
}

fn bench_blake3_and_disk(base_dir: &Path, size_mb: usize) -> Result<(), Box<dyn Error>> {
    let bytes = size_mb * MIB;
    let src = base_dir.join(format!("micro_{size_mb}mb.bin"));
    let write_start = Instant::now();
    write_pattern_file(&src, bytes)?;
    let write_ms = write_start.elapsed().as_secs_f64() * 1000.0;

    let read_start = Instant::now();
    let mut f = File::open(&src)?;
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
    }
    let read_ms = read_start.elapsed().as_secs_f64() * 1000.0;

    let hash_start = Instant::now();
    let (_, _, _) = meshdrop_storage::hash_source_file_streaming(&src)?;
    let hash_ms = hash_start.elapsed().as_secs_f64() * 1000.0;

    let _ = fs::remove_file(&src);
    let mb = size_mb as f64;
    println!(
        "micro({size_mb:4} MB): write+sync={write_ms:7.2} ms ({:6.1} MB/s) | seq_read={read_ms:7.2} ms ({:6.1} MB/s) | blake3_stream={hash_ms:7.2} ms ({:6.1} MB/s)",
        mb / (write_ms / 1000.0),
        mb / (read_ms / 1000.0),
        mb / (hash_ms / 1000.0),
    );
    Ok(())
}

async fn run_single_transfer(
    paths: &[PathBuf],
    chunk_size_bytes: u32,
    max_streams: usize,
) -> Result<Duration, Box<dyn Error>> {
    let (_, _, recv_id) = generate_self_signed_pem("bench-rx")?;
    let (_, _, send_id) = generate_self_signed_pem("bench-tx")?;

    let dst_dir = TempBenchDir::new("rx")?;
    let state_dir = TempBenchDir::new("state")?;
    let mut st_cfg = StorageConfig::new(dst_dir.path());
    st_cfg.disk_space_headroom_bytes = 0;
    let storage = Arc::new(StorageManager::open(st_cfg)?);

    let server = MeshDropServer::bind_phase2(
        loopback(),
        &recv_id,
        make_device(recv_id.device_id, "BenchRx"),
        Some(send_id.device_id),
        SessionLimits::default(),
    )?;
    let addr = server.local_addr()?;
    let shutdown = ShutdownSignal::new();

    let srv_task = tokio::spawn({
        let s = shutdown.clone();
        let st = Arc::clone(&storage);
        async move {
            server
                .serve_transfers(s, Some(1), st, |_, _, _| async { Ok(()) }, None)
                .await
        }
    });

    let client = MeshDropClient::bind_phase2(
        loopback(),
        send_id.clone_bundle(),
        make_device(send_id.device_id, "BenchTx"),
    )?;
    let conn = client
        .connect(addr, recv_id.device_id, Duration::from_secs(10))
        .await?;
    let cfg = TransferExecutionConfig {
        chunk_size_bytes,
        max_concurrent_streams: max_streams,
        limits: SessionLimits::default(),
        sender_state_dir: Some(state_dir.path().to_path_buf()),
        buffer_budget: None,
    };

    let started = Instant::now();
    let outcome = conn
        .send_files(paths.to_vec(), None, cfg, None, None)
        .await?;
    let elapsed = started.elapsed();

    if !matches!(outcome.status, SenderTransferStatus::Completed(_)) {
        return Err("transfer did not settle cleanly".into());
    }

    conn.close(b"done");
    client.shutdown().await;
    let _ = srv_task.await?;
    Ok(elapsed)
}

async fn bench_resume_once(src_path: &Path) -> Result<(f64, Duration, u64), Box<dyn Error>> {
    let (_, _, recv_id) = generate_self_signed_pem("bench-rx-res")?;
    let (_, _, send_id) = generate_self_signed_pem("bench-tx-res")?;
    let dst_dir = TempBenchDir::new("rx-resume")?;
    let state_dir = TempBenchDir::new("state-resume")?;

    let mut st_cfg = StorageConfig::new(dst_dir.path());
    st_cfg.disk_space_headroom_bytes = 0;
    let storage = Arc::new(StorageManager::open(st_cfg)?);

    let server = MeshDropServer::bind_phase2(
        loopback(),
        &recv_id,
        make_device(recv_id.device_id, "BenchRxRes"),
        Some(send_id.device_id),
        SessionLimits::default(),
    )?;
    let addr = server.local_addr()?;
    let shutdown = ShutdownSignal::new();

    let srv_task = tokio::spawn({
        let s = shutdown.clone();
        let st = Arc::clone(&storage);
        async move {
            server
                .serve_transfers(s, Some(2), st, |_, _, _| async { Ok(()) }, None)
                .await
        }
    });

    let client = MeshDropClient::bind_phase2(
        loopback(),
        send_id.clone_bundle(),
        make_device(send_id.device_id, "BenchTxRes"),
    )?;
    let cfg = TransferExecutionConfig {
        chunk_size_bytes: 256 * KIB,
        max_concurrent_streams: 4,
        limits: SessionLimits::default(),
        sender_state_dir: Some(state_dir.path().to_path_buf()),
        buffer_budget: None,
    };

    let conn1 = client
        .connect(addr, recv_id.device_id, Duration::from_secs(10))
        .await?;
    let (ctrl, rx) = TransferControlHandle::channel();
    let (ptx, mut prx) = mpsc::channel(32);

    let t1 = tokio::spawn({
        let c = cfg.clone();
        let p = src_path.to_path_buf();
        async move {
            let out = conn1
                .send_files(vec![p], None, c, Some(rx), Some(ptx))
                .await;
            conn1.close(b"paused");
            out
        }
    });

    while let Some(ev) = prx.recv().await {
        if ev.overall.verified_bytes >= 20 * MIB as u64 {
            break;
        }
    }
    let pause_start = Instant::now();
    ctrl.pause(None).await;
    let p_out = t1.await??;
    let pause_ms = pause_start.elapsed().as_secs_f64() * 1000.0;

    let res_start = Instant::now();
    let conn2 = client
        .connect(addr, recv_id.device_id, Duration::from_secs(10))
        .await?;
    let r_out = conn2
        .resume_transfer(p_out.transfer_id, cfg, None, None)
        .await?;
    let res_elapsed = res_start.elapsed();
    let acked = match p_out.status {
        SenderTransferStatus::Paused {
            acknowledged_bytes, ..
        } => acknowledged_bytes,
        _ => 0,
    };
    let rem_bytes = r_out.progress.total_bytes.saturating_sub(acked);
    conn2.close(b"done");
    client.shutdown().await;
    let _ = srv_task.await?;
    Ok((pause_ms, res_elapsed, rem_bytes))
}

async fn bench_resume_latency(src_path: &Path, iters: usize) -> Result<(), Box<dyn Error>> {
    let mut pause_samples = Vec::with_capacity(iters);
    let mut resume_samples_ms = Vec::with_capacity(iters);
    let mut throughputs = Vec::with_capacity(iters);

    for _ in 0..iters {
        let (pause_ms, res_elapsed, rem_bytes) = bench_resume_once(src_path).await?;
        let res_ms = res_elapsed.as_secs_f64() * 1000.0;
        let mbps = (rem_bytes as f64 / (1024.0 * 1024.0)) / res_elapsed.as_secs_f64();
        pause_samples.push(pause_ms);
        resume_samples_ms.push(res_ms);
        throughputs.push(mbps);
    }

    pause_samples.sort_by(f64::total_cmp);
    resume_samples_ms.sort_by(f64::total_cmp);
    throughputs.sort_by(f64::total_cmp);
    println!(
        "resume(100 MB @ 256 KiB) n={iters}: pause_flush median={:.2} ms p95={:.2} ms | resume_total median={:.2} ms p95={:.2} ms | median_rem_throughput={:.2} MB/s",
        percentile(&pause_samples, 0.50),
        percentile(&pause_samples, 0.95),
        percentile(&resume_samples_ms, 0.50),
        percentile(&resume_samples_ms, 0.95),
        percentile(&throughputs, 0.50),
    );
    Ok(())
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    let args: Vec<String> = env::args().collect();
    let mode = args.get(1).map_or("all", String::as_str);
    let src_dir = TempBenchDir::new("sources")?;

    if mode == "single" {
        let size_mb: usize = args.get(2).and_then(|s| s.parse().ok()).unwrap_or(100);
        let chunk_kib: u32 = args.get(3).and_then(|s| s.parse().ok()).unwrap_or(256);
        let streams: usize = args.get(4).and_then(|s| s.parse().ok()).unwrap_or(4);
        let p = src_dir.path().join(format!("single_{size_mb}mb.bin"));
        write_pattern_file(&p, size_mb * MIB)?;
        let elapsed = run_single_transfer(&[p], chunk_kib * KIB, streams).await?;
        let ms = elapsed.as_secs_f64() * 1000.0;
        let mbps = (size_mb as f64) / elapsed.as_secs_f64();
        println!("SINGLE {size_mb} MB | chunk={chunk_kib} KiB | streams={streams} | time={ms:.2} ms | throughput={mbps:.2} MB/s");
        return Ok(());
    }

    if mode == "all" || mode == "micro" {
        println!("=== Phase 2 Isolated Microbenchmarks (Storage + BLAKE3) ===");
        for &mb in &[10usize, 100usize, 1024usize] {
            bench_blake3_and_disk(src_dir.path(), mb)?;
        }
    }

    if mode == "all" || mode == "matrix" {
        println!("\n=== Phase 2 QUIC + Storage Transfer Matrix (Loopback, n={BENCH_SAMPLES}) ===");
        let small_chunks = &[64u32, 256u32, 1024u32, 4096u32];
        let large_chunks = &[256u32, 1024u32];
        let specs: &[(usize, &[u32])] = &[
            (10, small_chunks),
            (100, small_chunks),
            (1024, large_chunks),
        ];

        for &(size_mb, chunks) in specs {
            let p = src_dir.path().join(format!("payload_{size_mb}mb.bin"));
            write_pattern_file(&p, size_mb * MIB)?;
            for &chunk_kib in chunks {
                if size_mb >= 100 {
                    let _ =
                        run_single_transfer(std::slice::from_ref(&p), chunk_kib * KIB, 4).await?;
                }
                let mut times = Vec::with_capacity(BENCH_SAMPLES);
                for _ in 0..BENCH_SAMPLES {
                    let d =
                        run_single_transfer(std::slice::from_ref(&p), chunk_kib * KIB, 4).await?;
                    times.push(d.as_secs_f64() * 1000.0);
                }
                summarize_metric(
                    &format!("{size_mb:4} MB @ {chunk_kib:4} KiB chunk"),
                    size_mb * MIB,
                    &mut times,
                );
            }
            let _ = fs::remove_file(&p);
        }
    }

    if mode == "all" || mode == "concurrent" {
        println!("\n=== Concurrent Multi-File Stream Scaling (8 x 16 MB = 128 MB @ 256 KiB, n={BENCH_SAMPLES}) ===");
        let mut multi_paths = Vec::with_capacity(8);
        for idx in 0..8 {
            let p = src_dir.path().join(format!("bundle_{idx}.bin"));
            write_pattern_file(&p, 16 * MIB)?;
            multi_paths.push(p);
        }
        for streams in [1usize, 2usize, 4usize] {
            let _ = run_single_transfer(&multi_paths, 256 * KIB, streams).await?;
            let mut times = Vec::with_capacity(BENCH_SAMPLES);
            for _ in 0..BENCH_SAMPLES {
                let d = run_single_transfer(&multi_paths, 256 * KIB, streams).await?;
                times.push(d.as_secs_f64() * 1000.0);
            }
            summarize_metric(
                &format!("128 MB (8 files) streams={streams}"),
                128 * MIB,
                &mut times,
            );
        }
        for p in multi_paths {
            let _ = fs::remove_file(p);
        }
    }

    if mode == "all" || mode == "resume" {
        println!("\n=== Interruption & Resume Recovery Latency (n={BENCH_SAMPLES}) ===");
        let p100 = src_dir.path().join("resume_100mb.bin");
        write_pattern_file(&p100, 100 * MIB)?;
        bench_resume_latency(&p100, BENCH_SAMPLES).await?;
    }

    Ok(())
}
