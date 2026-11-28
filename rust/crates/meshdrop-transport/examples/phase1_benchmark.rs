//! Reproducible Phase 1 networking baseline benchmark over loopback QUIC + TLS 1.3.

use std::error::Error;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::Duration;

use meshdrop_core::{DeviceId, DeviceInfo, FileMetadata, TransferId};
use meshdrop_protocol::TransferOffer;
use meshdrop_transport::{
    generate_self_signed_pem, MeshDropClient, MeshDropServer, ShutdownSignal,
};

const ITERATIONS: usize = 25;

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

fn percentile(sorted: &[f64], p: f64) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    let idx = ((sorted.len() - 1) as f64 * p).round() as usize;
    sorted[idx.min(sorted.len() - 1)]
}

fn summarize(label: &str, samples_ms: &mut [f64]) {
    samples_ms.sort_by(f64::total_cmp);
    let sum: f64 = samples_ms.iter().sum();
    let mean = sum / samples_ms.len() as f64;
    let min = samples_ms.first().copied().unwrap_or(0.0);
    let median = percentile(samples_ms, 0.50);
    let p95 = percentile(samples_ms, 0.95);
    let max = samples_ms.last().copied().unwrap_or(0.0);
    println!(
        "{label:<28} n={:<3} min={min:6.3} ms  median={median:6.3} ms  mean={mean:6.3} ms  p95={p95:6.3} ms  max={max:6.3} ms",
        samples_ms.len()
    );
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    let (_, _, receiver_id) = generate_self_signed_pem("bench-receiver")?;
    let (_, _, sender_id) = generate_self_signed_pem("bench-sender")?;

    let server = MeshDropServer::bind(
        loopback(),
        &receiver_id,
        make_device(receiver_id.device_id, "BenchReceiver"),
        Some(sender_id.device_id),
    )?;
    let server_addr = server.local_addr()?;

    let shutdown = ShutdownSignal::new();
    let server_handle = tokio::spawn(async move {
        for _ in 0..ITERATIONS {
            let Some(session) = server.accept_managed().await? else {
                break;
            };
            session
                .handle_offer(shutdown.subscribe(), |_p, _o| async { Ok(()) })
                .await?;
        }
        server.shutdown().await;
        Ok::<(), meshdrop_transport::TransportError>(())
    });

    let client = MeshDropClient::bind(
        loopback(),
        sender_id.clone_bundle(),
        make_device(sender_id.device_id, "BenchSender"),
    )?;

    let mut connect_ms = Vec::with_capacity(ITERATIONS);
    let mut handshake_ms = Vec::with_capacity(ITERATIONS);
    let mut ping_rtt_ms = Vec::with_capacity(ITERATIONS);

    for i in 0..ITERATIONS {
        let conn = client
            .connect(server_addr, receiver_id.device_id, Duration::from_secs(5))
            .await?;
        let offer = TransferOffer {
            transfer_id: TransferId::from_bytes([i as u8; 16]),
            sender_device_id: sender_id.device_id,
            files: vec![FileMetadata {
                relative_path: "bench.bin".to_string(),
                size_bytes: 1_048_576,
                blake3_hash: None,
                mime_type: None,
            }],
            total_size_bytes: 1_048_576,
            note: None,
            preferred_chunk_size_bytes: None,
        };
        let outcome = conn.run_sender_offer(offer, true).await?;
        connect_ms.push(outcome.metrics.quic_tls_connect.as_secs_f64() * 1000.0);
        handshake_ms.push(outcome.metrics.protocol_handshake.as_secs_f64() * 1000.0);
        if let Some(rtt) = outcome.metrics.control_ping_rtt {
            ping_rtt_ms.push(rtt.as_secs_f64() * 1000.0);
        }
        conn.close(b"bench iter done");
    }

    client.shutdown().await;
    server_handle.await??;

    println!("Phase 1 Loopback Baseline (127.0.0.1, release build, TLS 1.3 mTLS):");
    summarize("QUIC + TLS 1.3 Connect", &mut connect_ms);
    summarize("ClientHello/ServerHello", &mut handshake_ms);
    summarize("Control Ping/Pong RTT", &mut ping_rtt_ms);
    Ok(())
}
