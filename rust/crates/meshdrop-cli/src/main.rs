//! MeshDrop CLI — Phase 1.6 hardened sender, receiver, and dev keygen.

mod approval;

use std::fs::File;
use std::io::{self, Read, Write};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

use clap::{Parser, Subcommand};
use meshdrop_core::{
    validate_relative_path, DeviceId, DeviceInfo, FileMetadata, ProtocolVersion, TransferId,
};
use meshdrop_protocol::TransferOffer;
use meshdrop_transport::{
    generate_self_signed_pem, load_pem_files, write_pem_files, MeshDropClient, MeshDropServer,
    OfferDecision, SessionLimits, ShutdownSignal,
};
use tracing::info;
use tracing_subscriber::EnvFilter;

use crate::approval::ApprovalBroker;

/// Fixed 64 KiB buffer used for streaming file hashing so memory stays O(1).
const STREAM_HASH_BUFFER_BYTES: usize = 64 * 1024;

#[derive(Debug, Parser)]
#[command(
    name = "meshdrop-cli",
    version,
    about = "MeshDrop peer-to-peer QUIC/TLS networking CLI (Phase 1.6)"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Generate a self-signed development X.509 certificate and private key (PEM)
    /// and display its DeviceId fingerprint.
    Keygen {
        /// Output path for the PEM certificate file.
        #[arg(long)]
        cert: PathBuf,
        /// Output path for the PEM private key file.
        #[arg(long)]
        key: PathBuf,
        /// Common name embedded in the development certificate.
        #[arg(long, default_value = "MeshDrop Device")]
        name: String,
    },

    /// Start a MeshDrop QUIC receiver listening for incoming peer connections.
    Receive {
        /// Local UDP address and port to bind (e.g. 0.0.0.0:4242, or 127.0.0.1:0).
        #[arg(long, default_value = "0.0.0.0:4242")]
        bind: SocketAddr,
        /// Path to the receiver's PEM certificate.
        #[arg(long)]
        cert: PathBuf,
        /// Path to the receiver's PEM private key.
        #[arg(long)]
        key: PathBuf,
        /// Display name advertised in ServerHello.
        #[arg(long, default_value = "MeshDrop Receiver")]
        name: String,
        /// Optional expected sender certificate fingerprint (64-hex BLAKE3 DeviceId).
        /// Required when --auto-accept is enabled.
        #[arg(long)]
        allowed_peer_fingerprint: Option<String>,
        /// Automatically accept incoming transfer offers without prompting stdin.
        /// Requires --allowed-peer-fingerprint to prevent unauthenticated auto-acceptance.
        #[arg(long, conflicts_with = "auto_reject")]
        auto_accept: bool,
        /// Automatically reject incoming transfer offers without prompting stdin.
        #[arg(long, conflicts_with = "auto_accept")]
        auto_reject: bool,
        /// Optional rejection reason used with --auto-reject.
        #[arg(long)]
        reject_reason: Option<String>,
        /// Handle one incoming session and exit cleanly (useful for automated tests).
        #[arg(long)]
        once: bool,
    },

    /// Connect to a MeshDrop receiver over QUIC, verify its fingerprint, and send a transfer offer.
    Send {
        /// Receiver UDP address and port (e.g. 192.168.1.100:4242).
        #[arg(long)]
        connect: SocketAddr,
        /// Path to the sender's PEM certificate.
        #[arg(long)]
        cert: PathBuf,
        /// Path to the sender's PEM private key.
        #[arg(long)]
        key: PathBuf,
        /// Expected receiver certificate fingerprint (64-hex BLAKE3 DeviceId).
        #[arg(long)]
        peer_fingerprint: String,
        /// Display name advertised in ClientHello.
        #[arg(long, default_value = "MeshDrop Sender")]
        name: String,
        /// Optional local file whose metadata (name, size, streaming BLAKE3) is placed into the offer.
        /// Note: Phase 1.6 exchanges metadata offers only; file payload streaming begins in Phase 2.
        #[arg(long)]
        file: Option<PathBuf>,
        /// Offered file name when --file is not specified.
        #[arg(long, default_value = "sample-transfer.txt")]
        offer_name: String,
        /// Offered byte size when --file is not specified.
        #[arg(long, default_value_t = 1_048_576)]
        offer_size: u64,
        /// Optional note attached to TransferOffer.
        #[arg(long)]
        note: Option<String>,
        /// Connection timeout in seconds.
        #[arg(long, default_value_t = 10)]
        timeout_secs: u64,
        /// Send a Ping/Pong probe on the control stream after offer resolution.
        #[arg(long)]
        ping: bool,
    },
}

#[tokio::main]
async fn main() -> ExitCode {
    init_tracing();

    let cli = Cli::parse();
    match run(cli).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("Error: {err}");
            ExitCode::FAILURE
        }
    }
}

fn init_tracing() {
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    let _ = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_target(false)
        .try_init();
}

async fn run(cli: Cli) -> Result<(), String> {
    match cli.command {
        Commands::Keygen { cert, key, name } => run_keygen(&cert, &key, &name),
        Commands::Receive {
            bind,
            cert,
            key,
            name,
            allowed_peer_fingerprint,
            auto_accept,
            auto_reject,
            reject_reason,
            once,
        } => {
            run_receive(ReceiveArgs {
                bind,
                cert,
                key,
                name,
                allowed_peer_fingerprint,
                auto_accept,
                auto_reject,
                reject_reason,
                once,
            })
            .await
        }
        Commands::Send {
            connect,
            cert,
            key,
            peer_fingerprint,
            name,
            file,
            offer_name,
            offer_size,
            note,
            timeout_secs,
            ping,
        } => {
            run_send(SendArgs {
                connect,
                cert,
                key,
                peer_fingerprint,
                name,
                file,
                offer_name,
                offer_size,
                note,
                timeout_secs,
                ping,
            })
            .await
        }
    }
}

fn run_keygen(cert_path: &Path, key_path: &Path, name: &str) -> Result<(), String> {
    let (cert_pem, key_pem, bundle) =
        generate_self_signed_pem(name).map_err(|e| format!("keygen failed: {e}"))?;
    write_pem_files(cert_path, key_path, &cert_pem, &key_pem)
        .map_err(|e| format!("failed to write PEM files: {e}"))?;

    println!("Generated MeshDrop development certificate:");
    println!("  Certificate : {}", cert_path.display());
    println!("  Private Key : {}", key_path.display());
    println!("  Fingerprint : {}", bundle.device_id);
    Ok(())
}

/// Validates receiver approval policy before opening network sockets.
///
/// Unattended `--auto-accept` requires an explicitly pinned `--allowed-peer-fingerprint`
/// so arbitrary LAN devices cannot silently push offers.
fn validate_receive_policy(
    auto_accept: bool,
    allowed_peer_fingerprint: Option<&str>,
) -> Result<Option<DeviceId>, String> {
    let parsed_pin = allowed_peer_fingerprint
        .map(DeviceId::from_hex)
        .transpose()
        .map_err(|e| format!("invalid --allowed-peer-fingerprint: {e}"))?;

    if auto_accept && parsed_pin.is_none() {
        return Err(
            "refusing unsafe configuration: --auto-accept requires --allowed-peer-fingerprint"
                .to_string(),
        );
    }

    Ok(parsed_pin)
}

struct ReceiveArgs {
    bind: SocketAddr,
    cert: PathBuf,
    key: PathBuf,
    name: String,
    allowed_peer_fingerprint: Option<String>,
    auto_accept: bool,
    auto_reject: bool,
    reject_reason: Option<String>,
    once: bool,
}

async fn run_receive(args: ReceiveArgs) -> Result<(), String> {
    let allowed_peer =
        validate_receive_policy(args.auto_accept, args.allowed_peer_fingerprint.as_deref())?;

    let bundle = load_pem_files(&args.cert, &args.key)
        .map_err(|e| format!("failed to load receiver credentials: {e}"))?;
    let local_device = make_device_info(bundle.device_id, &args.name)?;

    let limits = SessionLimits::default();
    let server =
        MeshDropServer::bind_with_limits(args.bind, &bundle, local_device, allowed_peer, limits)
            .map_err(|e| format!("failed to start QUIC receiver: {e}"))?;
    let actual_addr = server
        .local_addr()
        .map_err(|e| format!("failed to query bound address: {e}"))?;

    println!("MeshDrop Receiver listening:");
    println!("  Address     : {actual_addr}");
    println!("  Fingerprint : {}", bundle.device_id);
    println!("  Protocol    : v{}", ProtocolVersion::CURRENT);
    println!(
        "  Limits      : max_sessions={}, per_peer={}, handshake_timeout={}s, approval_timeout={}s",
        limits.max_concurrent_sessions,
        limits.max_sessions_per_peer,
        limits.client_hello_timeout.as_secs(),
        limits.approval_timeout.as_secs()
    );
    if let Some(pin) = allowed_peer {
        println!("  Pinned Peer : {pin}");
    }
    println!("Waiting for incoming QUIC connections (Ctrl+C to stop)...");
    let _ = io::stdout().flush();

    let approval_broker = (!args.auto_accept && !args.auto_reject).then(ApprovalBroker::stdio);

    let shutdown = ShutdownSignal::new();
    let signal_shutdown = shutdown.clone();
    let signal_broker = approval_broker.clone();
    let signal_task = tokio::spawn(async move {
        if let Err(e) = tokio::signal::ctrl_c().await {
            info!(error = %e, "Signal handler error");
        }
        println!("\nShutting down receiver...");
        if let Some(broker) = signal_broker {
            broker.shutdown();
        }
        signal_shutdown.cancel();
    });

    let auto_accept = args.auto_accept;
    let auto_reject = args.auto_reject;
    let reject_reason = args.reject_reason;
    let max_sessions = if args.once { Some(1) } else { None };
    let broker_for_serve = approval_broker.clone();

    let summary = server
        .serve(
            shutdown,
            max_sessions,
            move |peer_tls_id, peer_info, offer| {
                let broker = broker_for_serve.clone();
                let reject_reason = reject_reason.clone();
                async move {
                    if auto_accept {
                        if allowed_peer != Some(peer_tls_id) {
                            return Err(Some(
                                "Auto-accept rejected: peer is not the pinned fingerprint"
                                    .to_string(),
                            ));
                        }
                        println!(
                            "\nIncoming session from pinned peer {peer_tls_id}:\n{}",
                            format_offer_summary(&peer_info, &offer)
                        );
                        println!("  Decision    : AUTO-ACCEPT");
                        println!("Session completed: accepted=true");
                        Ok(())
                    } else if auto_reject {
                        println!(
                            "\nIncoming session from peer {peer_tls_id}:\n{}",
                            format_offer_summary(&peer_info, &offer)
                        );
                        println!("  Decision    : AUTO-REJECT");
                        println!("Session completed: accepted=false");
                        Err(reject_reason
                            .or_else(|| Some("Rejected by receiver policy".to_string())))
                    } else if let Some(broker) = broker {
                        let summary = format!(
                            "Incoming session from peer {peer_tls_id}:\n{}",
                            format_offer_summary(&peer_info, &offer)
                        );
                        let res = broker.request_approval(summary).await;
                        println!("Session completed: accepted={}", res.is_ok());
                        res
                    } else {
                        Err(Some("Approval handler unavailable".to_string()))
                    }
                }
            },
        )
        .await;

    if let Some(broker) = approval_broker {
        broker.shutdown();
    }
    signal_task.abort();

    if args.once && summary.completed_sessions == 0 {
        return Err("receiver session failed or was rejected".to_string());
    }

    Ok(())
}

struct SendArgs {
    connect: SocketAddr,
    cert: PathBuf,
    key: PathBuf,
    peer_fingerprint: String,
    name: String,
    file: Option<PathBuf>,
    offer_name: String,
    offer_size: u64,
    note: Option<String>,
    timeout_secs: u64,
    ping: bool,
}

async fn run_send(args: SendArgs) -> Result<(), String> {
    let bundle = load_pem_files(&args.cert, &args.key)
        .map_err(|e| format!("failed to load sender credentials: {e}"))?;
    let expected_peer = DeviceId::from_hex(&args.peer_fingerprint)
        .map_err(|e| format!("invalid --peer-fingerprint: {e}"))?;
    let local_device = make_device_info(bundle.device_id, &args.name)?;

    let file_meta =
        build_offer_file_metadata(args.file.as_ref(), &args.offer_name, args.offer_size)?;
    let total_size_bytes = file_meta.size_bytes;
    let transfer_id =
        TransferId::new_random().map_err(|e| format!("failed to generate TransferId: {e}"))?;
    let offer = TransferOffer {
        transfer_id,
        sender_device_id: bundle.device_id,
        files: vec![file_meta],
        total_size_bytes,
        note: args.note,
    };

    let bind_addr: SocketAddr = if args.connect.is_ipv6() {
        "[::]:0".parse().map_err(|e| format!("addr parse: {e}"))?
    } else {
        "0.0.0.0:0"
            .parse()
            .map_err(|e| format!("addr parse: {e}"))?
    };

    let client = MeshDropClient::bind(bind_addr, bundle.clone_bundle(), local_device)
        .map_err(|e| format!("failed to bind QUIC sender endpoint: {e}"))?;

    println!(
        "Connecting to {} (expected fingerprint {})...",
        args.connect,
        expected_peer.short_hex()
    );
    let timeout = Duration::from_secs(args.timeout_secs.max(1));
    let conn = client
        .connect(args.connect, expected_peer, timeout)
        .await
        .map_err(|e| format!("connection failed: {e}"))?;

    let outcome = conn
        .run_sender_offer(offer.clone(), args.ping)
        .await
        .map_err(|e| format!("protocol exchange failed: {e}"))?;

    println!("Connected & authenticated:");
    println!("  Peer Name   : {}", outcome.peer_device.name);
    println!("  Peer ID     : {}", outcome.peer_device.device_id);
    println!("  Platform    : {}", outcome.peer_device.platform);
    println!("  Negotiated  : v{}", outcome.negotiated.version);
    println!("  Transfer ID : {}", offer.transfer_id);
    match &outcome.decision {
        OfferDecision::Accepted(_) => println!("  Offer Result: ACCEPTED"),
        OfferDecision::Rejected(r) => println!(
            "  Offer Result: REJECTED ({})",
            r.reason.as_deref().unwrap_or("no reason given")
        ),
    }
    println!(
        "  Timings     : QUIC/TLS={:.2} ms, Handshake={:.2} ms{}",
        outcome.metrics.quic_tls_connect.as_secs_f64() * 1000.0,
        outcome.metrics.protocol_handshake.as_secs_f64() * 1000.0,
        outcome
            .metrics
            .control_ping_rtt
            .map(|d| format!(", Ping RTT={:.2} ms", d.as_secs_f64() * 1000.0))
            .unwrap_or_default()
    );

    conn.close(b"sender complete");
    client.shutdown().await;
    Ok(())
}

fn make_device_info(device_id: DeviceId, name: &str) -> Result<DeviceInfo, String> {
    let info = DeviceInfo {
        device_id,
        name: name.to_string(),
        platform: std::env::consts::OS.to_string(),
        app_version: env!("CARGO_PKG_VERSION").to_string(),
    };
    info.validate()
        .map_err(|e| format!("invalid --name '{name}': {e}"))?;
    Ok(info)
}

/// Computes `(size_bytes, blake3_digest)` incrementally using a fixed 64 KiB buffer
/// and detects size or mtime changes that occur while hashing.
fn hash_file_streaming(path: &Path) -> Result<(u64, [u8; 32]), String> {
    let mut file =
        File::open(path).map_err(|e| format!("failed to open '{}': {e}", path.display()))?;
    let initial_meta = file
        .metadata()
        .map_err(|e| format!("failed to stat '{}': {e}", path.display()))?;
    if !initial_meta.is_file() {
        return Err(format!("'{}' is not a regular file", path.display()));
    }

    let initial_len = initial_meta.len();
    let initial_modified = initial_meta.modified().ok();

    let mut hasher = blake3::Hasher::new();
    let mut buf = vec![0u8; STREAM_HASH_BUFFER_BYTES];
    let mut bytes_read: u64 = 0;

    loop {
        let n = file
            .read(&mut buf)
            .map_err(|e| format!("failed reading '{}': {e}", path.display()))?;
        if n == 0 {
            break;
        }
        bytes_read = bytes_read
            .checked_add(n as u64)
            .ok_or_else(|| "file size overflow during hashing".to_string())?;
        hasher.update(&buf[..n]);
    }

    let final_meta = file
        .metadata()
        .map_err(|e| format!("failed to re-stat '{}': {e}", path.display()))?;
    if bytes_read != initial_len
        || final_meta.len() != bytes_read
        || final_meta.modified().ok() != initial_modified
    {
        return Err(format!(
            "file '{}' changed while computing metadata hash; retry when file is idle",
            path.display()
        ));
    }

    Ok((bytes_read, *hasher.finalize().as_bytes()))
}

fn build_offer_file_metadata(
    file_path: Option<&PathBuf>,
    fallback_name: &str,
    fallback_size: u64,
) -> Result<FileMetadata, String> {
    if let Some(path) = file_path {
        let (size_bytes, hash) = hash_file_streaming(path)?;
        let file_name = path
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or_else(|| format!("invalid UTF-8 filename in '{}'", path.display()))?
            .to_string();
        validate_relative_path(&file_name)
            .map_err(|e| format!("unsafe filename '{file_name}': {e}"))?;
        Ok(FileMetadata {
            relative_path: file_name,
            size_bytes,
            blake3_hash: Some(hash),
            mime_type: None,
        })
    } else {
        let meta = FileMetadata {
            relative_path: fallback_name.to_string(),
            size_bytes: fallback_size,
            blake3_hash: None,
            mime_type: Some("application/octet-stream".to_string()),
        };
        meta.validate()
            .map_err(|e| format!("invalid --offer-name '{fallback_name}': {e}"))?;
        Ok(meta)
    }
}

fn format_offer_summary(peer: &DeviceInfo, offer: &TransferOffer) -> String {
    let mut lines = Vec::new();
    lines.push(format!(
        "  Peer Name   : {} ({}, v{})",
        peer.name, peer.platform, peer.app_version
    ));
    lines.push(format!("  Transfer ID : {}", offer.transfer_id));
    lines.push(format!(
        "  Files ({})  : total {} bytes",
        offer.files.len(),
        offer.total_size_bytes
    ));
    for file in &offer.files {
        lines.push(format!(
            "    - {} ({} bytes)",
            file.relative_path, file.size_bytes
        ));
    }
    if let Some(note) = &offer.note {
        lines.push(format!("  Note        : {note}"));
    }
    lines.join("\n")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn auto_accept_policy_requires_pinned_peer_fingerprint() {
        assert!(validate_receive_policy(true, None).is_err());
        assert!(validate_receive_policy(true, Some("not-hex")).is_err());

        let valid_fp = DeviceId::from_bytes([0x12; 32]).to_hex();
        let parsed = validate_receive_policy(true, Some(&valid_fp))
            .expect("pinned auto-accept is permitted");
        assert_eq!(parsed, Some(DeviceId::from_bytes([0x12; 32])));

        assert_eq!(validate_receive_policy(false, None).expect("ok"), None);
    }

    #[test]
    fn streaming_hash_matches_blake3_for_small_and_multi_megabyte_files() {
        let dir = std::env::temp_dir().join(format!("meshdrop-stream-hash-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create temp dir");

        let empty_path = dir.join("empty.bin");
        std::fs::write(&empty_path, b"").expect("write empty");
        let (len, hash) = hash_file_streaming(&empty_path).expect("hash empty");
        assert_eq!(len, 0);
        assert_eq!(hash, *blake3::hash(b"").as_bytes());

        let small_path = dir.join("small.txt");
        let small_data = b"MeshDrop streaming metadata hash check";
        std::fs::write(&small_path, small_data).expect("write small");
        let (len, hash) = hash_file_streaming(&small_path).expect("hash small");
        assert_eq!(len, small_data.len() as u64);
        assert_eq!(hash, *blake3::hash(small_data).as_bytes());

        let large_path = dir.join("large.bin");
        let large_data: Vec<u8> = (0..(2 * 1024 * 1024 + 512 * 1024))
            .map(|i| (i % 251) as u8)
            .collect();
        std::fs::write(&large_path, &large_data).expect("write large");
        let (len, hash) = hash_file_streaming(&large_path).expect("hash large");
        assert_eq!(len, large_data.len() as u64);
        assert_eq!(hash, *blake3::hash(&large_data).as_bytes());

        assert!(hash_file_streaming(&dir).is_err());

        let _ = std::fs::remove_dir_all(&dir);
    }
}
