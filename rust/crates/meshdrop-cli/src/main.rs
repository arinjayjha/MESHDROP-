//! MeshDrop CLI — peer-to-peer file transfer with persistent identity, QR pairing, and trust management.

mod approval;
mod profile;

use std::fs::File;
use std::future::Future;
use std::io::{self, Read, Write};
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::time::{Duration, Instant};

use clap::{Parser, Subcommand};
use meshdrop_core::{
    validate_chunk_size, validate_relative_path, DeviceId, DeviceInfo, FileMetadata,
    ProgressMetrics, ProtocolVersion, TransferId, DEFAULT_CHUNK_SIZE_BYTES,
    MAX_CONCURRENT_DATA_STREAMS,
};
use meshdrop_protocol::TransferOffer;
use meshdrop_storage::{StorageConfig, StorageManager, DEFAULT_DISK_HEADROOM_BYTES};
use meshdrop_transport::{
    generate_self_signed_pem, write_pem_files, MeshDropClient, MeshDropServer, OfferDecision,
    PeerPolicy, SenderTransferOutcome, SenderTransferStatus, SessionLimits, ShutdownSignal,
    TransferControlHandle, TransferExecutionConfig, TransferProgressEvent,
};
use tokio::sync::mpsc;
use tracing::info;
use tracing_subscriber::EnvFilter;

use crate::approval::ApprovalBroker;
use crate::profile::{
    receive_policy, resolve_target, Credentials, PairHostArgs, PairJoinArgs, TrustCommand,
};

/// Fixed 64 KiB buffer used for streaming file hashing so memory stays O(1).
const STREAM_HASH_BUFFER_BYTES: usize = 64 * 1024;

#[derive(Debug, Parser)]
#[command(
    name = "meshdrop-cli",
    version,
    about = "MeshDrop peer-to-peer QUIC/TLS file transfer CLI"
)]
struct Cli {
    /// Profile directory holding the persistent device key and trust store
    /// (default: $MESHDROP_HOME, %APPDATA%/MeshDrop, or ~/.config/meshdrop).
    #[arg(long, global = true)]
    home: Option<PathBuf>,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum PairAction {
    /// Show a QR code / invite link and wait for another device to join.
    Host {
        /// Local UDP address for the pairing endpoint.
        #[arg(long, default_value = "0.0.0.0:0")]
        bind: SocketAddr,
        /// Display name shared with the other device.
        #[arg(long, default_value = "MeshDrop Device")]
        name: String,
        /// Invite lifetime in seconds (10..=600).
        #[arg(long, default_value_t = 120)]
        ttl_secs: u64,
        /// IP address(es) to advertise in the invite (default: primary LAN address).
        #[arg(long)]
        advertise: Vec<IpAddr>,
        /// Do not draw the QR code (print only the invite link).
        #[arg(long)]
        no_qr: bool,
        /// Port where this device runs `receive` (shared so the peer can send without --connect).
        #[arg(long, default_value_t = 4242)]
        receive_port: u16,
    },
    /// Join a device that is showing a pairing QR code / invite link.
    Join {
        /// The `meshdrop://pair?...` invite link.
        invite: String,
        /// Override the address hints embedded in the invite.
        #[arg(long)]
        connect: Option<SocketAddr>,
        /// Display name shared with the other device.
        #[arg(long, default_value = "MeshDrop Device")]
        name: String,
        /// Connection timeout in seconds per address.
        #[arg(long, default_value_t = 10)]
        timeout_secs: u64,
        /// Port where this device runs `receive` (shared so the peer can send without --connect).
        #[arg(long, default_value_t = 4242)]
        receive_port: u16,
    },
}

#[derive(Debug, Subcommand)]
enum TrustAction {
    /// List paired devices.
    List,
    /// Revoke a paired device (label, full id, or unique id prefix).
    Revoke { peer: String },
    /// Delete a paired device record.
    Remove { peer: String },
    /// Rename a paired device.
    Rename { peer: String, label: String },
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Show this device's persistent identity (created on first use).
    Identity {
        /// Display name used when the identity is first created.
        #[arg(long, default_value = "MeshDrop Device")]
        name: String,
    },

    /// Pair with another device using a QR code or invite link.
    Pair {
        #[command(subcommand)]
        action: PairAction,
    },

    /// Manage paired (trusted) devices.
    Trust {
        #[command(subcommand)]
        action: TrustAction,
    },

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

    /// Start a MeshDrop QUIC receiver listening for incoming peer file transfers.
    Receive {
        /// Local UDP address and port to bind (e.g. 0.0.0.0:4242, or 127.0.0.1:0).
        #[arg(long, default_value = "0.0.0.0:4242")]
        bind: SocketAddr,
        /// Path to the receiver's PEM certificate (omit to use the persistent profile identity).
        #[arg(long, requires = "key")]
        cert: Option<PathBuf>,
        /// Path to the receiver's PEM private key.
        #[arg(long, requires = "cert")]
        key: Option<PathBuf>,
        /// With the profile identity, also accept never-paired devices (interactive approval only).
        #[arg(long)]
        allow_untrusted: bool,
        /// Display name advertised in ServerHello.
        #[arg(long, default_value = "MeshDrop Receiver")]
        name: String,
        /// Safe destination directory where received files are committed cleanly (never symlinks/junctions).
        #[arg(long, default_value = "received")]
        destination: PathBuf,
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
        /// Default preferred chunk size in bytes when offers leave chunk size unspecified.
        #[arg(long, default_value_t = DEFAULT_CHUNK_SIZE_BYTES)]
        chunk_size: u32,
        /// Maximum concurrent QUIC data streams accepted per active transfer (1..=4).
        #[arg(long, default_value_t = MAX_CONCURRENT_DATA_STREAMS)]
        max_concurrent_streams: usize,
        /// Minimum free disk headroom in bytes required beyond staged files.
        #[arg(long, default_value_t = DEFAULT_DISK_HEADROOM_BYTES)]
        headroom_bytes: u64,
        /// Run legacy Phase 1.6 metadata-only offer/ping server instead of Phase 2 file storage.
        #[arg(long)]
        metadata_only: bool,
    },

    /// Connect to a MeshDrop receiver over QUIC, verify its fingerprint, and transfer files.
    Send {
        /// Receiver UDP address and port (optional with --to when the address is remembered).
        #[arg(long)]
        connect: Option<SocketAddr>,
        /// Path to the sender's PEM certificate (omit to use the persistent profile identity).
        #[arg(long, requires = "key")]
        cert: Option<PathBuf>,
        /// Path to the sender's PEM private key.
        #[arg(long, requires = "cert")]
        key: Option<PathBuf>,
        /// Paired receiver to send to (label, DeviceId, or unique id prefix).
        #[arg(long)]
        to: Option<String>,
        /// Expected receiver DeviceId (64-hex SPKI identity).
        #[arg(long)]
        peer_fingerprint: Option<String>,
        /// Display name advertised in ClientHello.
        #[arg(long, default_value = "MeshDrop Sender")]
        name: String,
        /// Local file path to transfer (repeat --file to send multiple files in one bundle).
        #[arg(long = "file", value_name = "PATH")]
        files: Vec<PathBuf>,
        /// Chunk size in bytes (64 KiB..=4 MiB, 4 KiB aligned).
        #[arg(long, default_value_t = DEFAULT_CHUNK_SIZE_BYTES)]
        chunk_size: u32,
        /// Maximum concurrent QUIC unidirectional file streams opened (1..=4).
        #[arg(long, default_value_t = MAX_CONCURRENT_DATA_STREAMS)]
        max_concurrent_streams: usize,
        /// Directory where sender-side durable resume records (<transfer_id>.sender.cbor) are stored.
        #[arg(long, default_value = ".meshdrop-sender")]
        state_dir: PathBuf,
        /// Offered file name when no --file is specified (metadata-only ping mode).
        #[arg(long, default_value = "sample-transfer.txt")]
        offer_name: String,
        /// Offered byte size when no --file is specified (metadata-only ping mode).
        #[arg(long, default_value_t = 1_048_576)]
        offer_size: u64,
        /// Optional note attached to TransferOffer.
        #[arg(long)]
        note: Option<String>,
        /// Connection/handshake timeout in seconds.
        #[arg(long, default_value_t = 10)]
        timeout_secs: u64,
        /// Send a Ping/Pong probe in metadata-only offer mode (when --file is omitted).
        #[arg(long)]
        ping: bool,
    },

    /// Resume a paused or interrupted Phase 2 transfer from sender durable state.
    Resume {
        /// Receiver UDP address and port (defaults to the paired receiver's remembered address).
        #[arg(long)]
        connect: Option<SocketAddr>,
        /// Path to the sender's PEM certificate (omit to use the persistent profile identity).
        #[arg(long, requires = "key")]
        cert: Option<PathBuf>,
        /// Path to the sender's PEM private key.
        #[arg(long, requires = "cert")]
        key: Option<PathBuf>,
        /// TransferId (32-char hex) printed when the transfer started or paused.
        #[arg(long)]
        transfer_id: String,
        /// Optional expected receiver fingerprint (verified against saved sender record if omitted/supplied).
        #[arg(long)]
        peer_fingerprint: Option<String>,
        /// Display name advertised in ClientHello.
        #[arg(long, default_value = "MeshDrop Sender")]
        name: String,
        /// Directory containing <transfer_id>.sender.cbor records.
        #[arg(long, default_value = ".meshdrop-sender")]
        state_dir: PathBuf,
        /// Maximum concurrent QUIC unidirectional file streams opened on resume (1..=4).
        #[arg(long, default_value_t = MAX_CONCURRENT_DATA_STREAMS)]
        max_concurrent_streams: usize,
        /// Connection/handshake timeout in seconds.
        #[arg(long, default_value_t = 10)]
        timeout_secs: u64,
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
    let home = cli.home;
    match cli.command {
        Commands::Identity { name } => profile::run_identity(home.as_deref(), &name),
        Commands::Pair { action } => match action {
            PairAction::Host {
                bind,
                name,
                ttl_secs,
                advertise,
                no_qr,
                receive_port,
            } => {
                profile::run_pair_host(
                    home.as_deref(),
                    PairHostArgs {
                        bind,
                        name,
                        ttl_secs,
                        advertise,
                        no_qr,
                        receive_port,
                    },
                )
                .await
            }
            PairAction::Join {
                invite,
                connect,
                name,
                timeout_secs,
                receive_port,
            } => {
                profile::run_pair_join(
                    home.as_deref(),
                    PairJoinArgs {
                        invite,
                        connect,
                        name,
                        timeout_secs,
                        receive_port,
                    },
                )
                .await
            }
        },
        Commands::Trust { action } => profile::run_trust(
            home.as_deref(),
            match action {
                TrustAction::List => TrustCommand::List,
                TrustAction::Revoke { peer } => TrustCommand::Revoke(peer),
                TrustAction::Remove { peer } => TrustCommand::Remove(peer),
                TrustAction::Rename { peer, label } => TrustCommand::Rename(peer, label),
            },
        ),
        Commands::Keygen { cert, key, name } => run_keygen(&cert, &key, &name),
        Commands::Receive {
            bind,
            cert,
            key,
            allow_untrusted,
            name,
            destination,
            allowed_peer_fingerprint,
            auto_accept,
            auto_reject,
            reject_reason,
            once,
            chunk_size,
            max_concurrent_streams,
            headroom_bytes,
            metadata_only,
        } => {
            run_receive(ReceiveArgs {
                home,
                bind,
                cert,
                key,
                allow_untrusted,
                name,
                destination,
                allowed_peer_fingerprint,
                auto_accept,
                auto_reject,
                reject_reason,
                once,
                chunk_size,
                max_concurrent_streams,
                headroom_bytes,
                metadata_only,
            })
            .await
        }
        Commands::Send {
            connect,
            cert,
            key,
            to,
            peer_fingerprint,
            name,
            files,
            chunk_size,
            max_concurrent_streams,
            state_dir,
            offer_name,
            offer_size,
            note,
            timeout_secs,
            ping,
        } => {
            if files.is_empty() {
                run_send_metadata_only(SendMetadataArgs {
                    home,
                    connect,
                    cert,
                    key,
                    to,
                    peer_fingerprint,
                    name,
                    offer_name,
                    offer_size,
                    note,
                    timeout_secs,
                    ping,
                })
                .await
            } else {
                run_send_files(SendFilesArgs {
                    home,
                    connect,
                    cert,
                    key,
                    to,
                    peer_fingerprint,
                    name,
                    files,
                    chunk_size,
                    max_concurrent_streams,
                    state_dir,
                    note,
                    timeout_secs,
                })
                .await
            }
        }
        Commands::Resume {
            connect,
            cert,
            key,
            transfer_id,
            peer_fingerprint,
            name,
            state_dir,
            max_concurrent_streams,
            timeout_secs,
        } => {
            run_resume(ResumeArgs {
                home,
                connect,
                cert,
                key,
                transfer_id,
                peer_fingerprint,
                name,
                state_dir,
                max_concurrent_streams,
                timeout_secs,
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
fn validate_receive_policy(auto_accept: bool, policy: &PeerPolicy) -> Result<(), String> {
    if auto_accept && matches!(policy, PeerPolicy::AnyAuthenticated) {
        return Err(
            "refusing unsafe configuration: --auto-accept requires --allowed-peer-fingerprint \
             or the paired-devices-only profile mode"
                .to_string(),
        );
    }
    Ok(())
}

fn print_policy(policy: &PeerPolicy) {
    match policy {
        PeerPolicy::Pinned(pin) => println!("  Pinned Peer : {pin}"),
        PeerPolicy::Trusted(_) => println!("  Accepting   : paired devices only (trust store)"),
        PeerPolicy::AnyAuthenticated => {
            println!("  Accepting   : any authenticated device (interactive approval)");
        }
    }
}

struct ReceiveArgs {
    home: Option<PathBuf>,
    bind: SocketAddr,
    cert: Option<PathBuf>,
    key: Option<PathBuf>,
    allow_untrusted: bool,
    name: String,
    destination: PathBuf,
    allowed_peer_fingerprint: Option<String>,
    auto_accept: bool,
    auto_reject: bool,
    reject_reason: Option<String>,
    once: bool,
    chunk_size: u32,
    max_concurrent_streams: usize,
    headroom_bytes: u64,
    metadata_only: bool,
}

async fn run_receive(args: ReceiveArgs) -> Result<(), String> {
    validate_chunk_size(args.chunk_size)
        .map_err(|e| format!("invalid --chunk-size {}: {e}", args.chunk_size))?;
    let creds = Credentials::load(
        args.cert.as_deref(),
        args.key.as_deref(),
        args.home.as_deref(),
        &args.name,
    )?;
    let pinned = args
        .allowed_peer_fingerprint
        .as_deref()
        .map(DeviceId::from_hex)
        .transpose()
        .map_err(|e| format!("invalid --allowed-peer-fingerprint: {e}"))?;
    let allowed_peer = receive_policy(&creds, pinned, args.allow_untrusted);
    validate_receive_policy(args.auto_accept, &allowed_peer)?;
    let _trust_reloader = creds.profile().map(profile::Profile::spawn_trust_reloader);
    let bundle = creds.bundle().clone_bundle();
    let local_device = make_device_info(bundle.device_id, &args.name)?;

    let limits = SessionLimits::default();
    if args.metadata_only {
        return run_receive_metadata_only(args, allowed_peer, bundle, local_device, limits).await;
    }

    let mut storage_cfg = StorageConfig::new(&args.destination);
    storage_cfg.disk_space_headroom_bytes = args.headroom_bytes;
    storage_cfg.limits.default_chunk_size_bytes = args.chunk_size;
    storage_cfg.limits.max_concurrent_data_streams = args
        .max_concurrent_streams
        .clamp(1, MAX_CONCURRENT_DATA_STREAMS);
    let storage = Arc::new(
        StorageManager::open(storage_cfg)
            .map_err(|e| format!("failed to initialize receiver destination: {e}"))?,
    );
    let cleanup = storage
        .cleanup_stale_transfers()
        .map_err(|e| format!("startup staging cleanup failed: {e}"))?;

    let server = MeshDropServer::bind_phase2(
        args.bind,
        &bundle,
        local_device,
        allowed_peer.clone(),
        limits,
    )
    .map_err(|e| format!("failed to start QUIC receiver: {e}"))?;
    let actual_addr = server
        .local_addr()
        .map_err(|e| format!("failed to query bound address: {e}"))?;

    println!("MeshDrop Receiver listening:");
    println!("  Address     : {actual_addr}");
    println!("  Fingerprint : {}", bundle.device_id);
    println!("  Protocol    : v{}", ProtocolVersion::CURRENT);
    println!("  Destination : {}", args.destination.display());
    println!(
        "  Limits      : max_sessions={}, per_peer={}, max_streams={}, chunk_default={} B, handshake_timeout={}s, approval_timeout={}s",
        limits.max_concurrent_sessions,
        limits.max_sessions_per_peer,
        args.max_concurrent_streams.clamp(1, MAX_CONCURRENT_DATA_STREAMS),
        args.chunk_size,
        limits.client_hello_timeout.as_secs(),
        limits.approval_timeout.as_secs()
    );
    if cleanup.removed_dirs > 0 || cleanup.retained_dirs > 0 || cleanup.quarantined_corrupt_dirs > 0
    {
        println!(
            "  Staging     : removed={} expired, retained={} resumable, quarantined={} corrupt",
            cleanup.removed_dirs, cleanup.retained_dirs, cleanup.quarantined_corrupt_dirs
        );
    }
    print_policy(&allowed_peer);
    println!("Waiting for incoming QUIC transfers (Ctrl+C to pause/stop cleanly)...");
    let _ = io::stdout().flush();

    let approval_broker = (!args.auto_accept && !args.auto_reject).then(ApprovalBroker::stdio);
    let shutdown = ShutdownSignal::new();
    let signal_shutdown = shutdown.clone();
    let signal_broker = approval_broker.clone();
    let signal_task = tokio::spawn(async move {
        if let Err(e) = tokio::signal::ctrl_c().await {
            info!(error = %e, "Signal handler error");
        }
        println!("\nShutting down receiver (preserving any resumable checkpoints)...");
        if let Some(broker) = signal_broker {
            broker.shutdown();
        }
        signal_shutdown.cancel();
    });

    let (prog_tx, prog_rx) = mpsc::channel::<TransferProgressEvent>(64);
    let prog_task = tokio::spawn(print_progress_loop("Recv", prog_rx));

    let auto_accept = args.auto_accept;
    let auto_reject = args.auto_reject;
    let reject_reason = args.reject_reason;
    let max_sessions = if args.once { Some(1) } else { None };
    let broker_for_serve = approval_broker.clone();

    let summary = server
        .serve_transfers(
            shutdown,
            max_sessions,
            storage,
            move |peer_tls_id, peer_info, offer| {
                let broker = broker_for_serve.clone();
                let reject_reason = reject_reason.clone();
                let allowed_peer = allowed_peer.clone();
                async move {
                    resolve_offer_approval(
                        &allowed_peer,
                        auto_accept,
                        auto_reject,
                        reject_reason,
                        broker,
                        peer_tls_id,
                        peer_info,
                        offer,
                    )
                    .await
                }
            },
            Some(prog_tx),
        )
        .await;

    if let Some(broker) = approval_broker {
        broker.shutdown();
    }
    signal_task.abort();
    let _ = prog_task.await;

    if args.once && summary.completed_sessions == 0 {
        return Err("receiver session failed or was rejected".to_string());
    }

    println!(
        "Receiver stopped: completed_sessions={}, rejected_or_failed_sessions={}",
        summary.completed_sessions, summary.rejected_or_failed_sessions
    );
    Ok(())
}

async fn run_receive_metadata_only(
    args: ReceiveArgs,
    allowed_peer: PeerPolicy,
    bundle: meshdrop_transport::CertificateBundle,
    local_device: DeviceInfo,
    limits: SessionLimits,
) -> Result<(), String> {
    let server = MeshDropServer::bind_with_limits(
        args.bind,
        &bundle,
        local_device,
        allowed_peer.clone(),
        limits,
    )
    .map_err(|e| format!("failed to start QUIC receiver: {e}"))?;
    let actual_addr = server
        .local_addr()
        .map_err(|e| format!("failed to query bound address: {e}"))?;

    println!("MeshDrop Receiver listening:");
    println!("  Address     : {actual_addr}");
    println!("  Fingerprint : {}", bundle.device_id);
    println!("  Protocol    : v{} (metadata-only)", ProtocolVersion::V1_0);
    println!(
        "  Limits      : max_sessions={}, per_peer={}, handshake_timeout={}s, approval_timeout={}s",
        limits.max_concurrent_sessions,
        limits.max_sessions_per_peer,
        limits.client_hello_timeout.as_secs(),
        limits.approval_timeout.as_secs()
    );
    print_policy(&allowed_peer);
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
                let allowed_peer = allowed_peer.clone();
                async move {
                    resolve_offer_approval(
                        &allowed_peer,
                        auto_accept,
                        auto_reject,
                        reject_reason,
                        broker,
                        peer_tls_id,
                        peer_info,
                        offer,
                    )
                    .await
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

#[allow(clippy::too_many_arguments)]
async fn resolve_offer_approval(
    allowed_peer: &PeerPolicy,
    auto_accept: bool,
    auto_reject: bool,
    reject_reason: Option<String>,
    broker: Option<ApprovalBroker>,
    peer_tls_id: DeviceId,
    peer_info: DeviceInfo,
    offer: TransferOffer,
) -> Result<(), Option<String>> {
    if auto_accept {
        if matches!(allowed_peer, PeerPolicy::AnyAuthenticated)
            || allowed_peer.admits(&peer_tls_id).is_err()
        {
            return Err(Some(
                "Auto-accept rejected: peer is not pinned or trusted".to_string(),
            ));
        }
        println!(
            "\nIncoming session from authorized peer {peer_tls_id}:\n{}",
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
        Err(reject_reason.or_else(|| Some("Rejected by receiver policy".to_string())))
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

struct SendMetadataArgs {
    home: Option<PathBuf>,
    connect: Option<SocketAddr>,
    cert: Option<PathBuf>,
    key: Option<PathBuf>,
    to: Option<String>,
    peer_fingerprint: Option<String>,
    name: String,
    offer_name: String,
    offer_size: u64,
    note: Option<String>,
    timeout_secs: u64,
    ping: bool,
}

async fn run_send_metadata_only(args: SendMetadataArgs) -> Result<(), String> {
    let creds = Credentials::load(
        args.cert.as_deref(),
        args.key.as_deref(),
        args.home.as_deref(),
        &args.name,
    )?;
    let (expected_peer, connect) = resolve_target(
        &creds,
        args.to.as_deref(),
        args.peer_fingerprint.as_deref(),
        args.connect,
    )?;
    let bundle = creds.bundle().clone_bundle();
    let local_device = make_device_info(bundle.device_id, &args.name)?;

    let file_meta = build_offer_file_metadata(None, &args.offer_name, args.offer_size)?;
    let total_size_bytes = file_meta.size_bytes;
    let transfer_id =
        TransferId::new_random().map_err(|e| format!("failed to generate TransferId: {e}"))?;
    let offer = TransferOffer {
        transfer_id,
        sender_device_id: bundle.device_id,
        files: vec![file_meta],
        total_size_bytes,
        note: args.note,
        preferred_chunk_size_bytes: None,
    };

    let bind_addr = ephemeral_bind_for(connect)?;
    let client = MeshDropClient::bind(bind_addr, bundle.clone_bundle(), local_device)
        .map_err(|e| format!("failed to bind QUIC sender endpoint: {e}"))?;

    println!(
        "Connecting to {} (expected fingerprint {})...",
        connect,
        expected_peer.short_hex()
    );
    let timeout = Duration::from_secs(args.timeout_secs.max(1));
    let conn = client
        .connect(connect, expected_peer, timeout)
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

struct SendFilesArgs {
    home: Option<PathBuf>,
    connect: Option<SocketAddr>,
    cert: Option<PathBuf>,
    key: Option<PathBuf>,
    to: Option<String>,
    peer_fingerprint: Option<String>,
    name: String,
    files: Vec<PathBuf>,
    chunk_size: u32,
    max_concurrent_streams: usize,
    state_dir: PathBuf,
    note: Option<String>,
    timeout_secs: u64,
}

async fn run_send_files(args: SendFilesArgs) -> Result<(), String> {
    validate_chunk_size(args.chunk_size)
        .map_err(|e| format!("invalid --chunk-size {}: {e}", args.chunk_size))?;
    let creds = Credentials::load(
        args.cert.as_deref(),
        args.key.as_deref(),
        args.home.as_deref(),
        &args.name,
    )?;
    let (expected_peer, connect) = resolve_target(
        &creds,
        args.to.as_deref(),
        args.peer_fingerprint.as_deref(),
        args.connect,
    )?;
    let bundle = creds.bundle().clone_bundle();
    let local_device = make_device_info(bundle.device_id, &args.name)?;

    let cfg = TransferExecutionConfig {
        chunk_size_bytes: args.chunk_size,
        max_concurrent_streams: args
            .max_concurrent_streams
            .clamp(1, MAX_CONCURRENT_DATA_STREAMS),
        limits: SessionLimits::default(),
        sender_state_dir: Some(args.state_dir.clone()),
        buffer_budget: None,
    };

    let files = args.files;
    let note = args.note;
    execute_sender_cli_session(
        connect,
        expected_peer,
        bundle,
        local_device,
        args.timeout_secs,
        args.state_dir,
        |conn, ctrl_rx, prog_tx| async move {
            conn.send_files(files, note, cfg, Some(ctrl_rx), Some(prog_tx))
                .await
        },
    )
    .await
}

struct ResumeArgs {
    home: Option<PathBuf>,
    connect: Option<SocketAddr>,
    cert: Option<PathBuf>,
    key: Option<PathBuf>,
    transfer_id: String,
    peer_fingerprint: Option<String>,
    name: String,
    state_dir: PathBuf,
    max_concurrent_streams: usize,
    timeout_secs: u64,
}

async fn run_resume(args: ResumeArgs) -> Result<(), String> {
    let transfer_id = TransferId::from_hex(&args.transfer_id)
        .map_err(|e| format!("invalid --transfer-id: {e}"))?;
    let store = meshdrop_storage::SenderStateStore::open_or_create(&args.state_dir)
        .map_err(|e| format!("failed to open sender state store: {e}"))?;
    let record = store
        .load(transfer_id)
        .map_err(|e| format!("failed to load resume record for {transfer_id}: {e}"))?;

    let expected_peer = if let Some(fp) = args.peer_fingerprint.as_deref() {
        let parsed =
            DeviceId::from_hex(fp).map_err(|e| format!("invalid --peer-fingerprint: {e}"))?;
        if parsed != record.receiver_device_id {
            return Err(format!(
                "--peer-fingerprint {parsed} disagrees with saved receiver {}",
                record.receiver_device_id
            ));
        }
        parsed
    } else {
        record.receiver_device_id
    };

    let creds = Credentials::load(
        args.cert.as_deref(),
        args.key.as_deref(),
        args.home.as_deref(),
        &args.name,
    )?;
    let (_, connect) = resolve_target(
        &creds,
        creds
            .profile()
            .and_then(|p| p.trust().get(&expected_peer))
            .map(|_| expected_peer.to_hex())
            .as_deref(),
        Some(&expected_peer.to_hex()),
        args.connect,
    )?;
    let bundle = creds.bundle().clone_bundle();
    if bundle.device_id != record.sender_device_id {
        return Err(format!(
            "sender certificate {} does not match recorded sender {}",
            bundle.device_id, record.sender_device_id
        ));
    }
    let local_device = make_device_info(bundle.device_id, &args.name)?;

    let cfg = TransferExecutionConfig {
        chunk_size_bytes: record.chunk_size_bytes,
        max_concurrent_streams: args
            .max_concurrent_streams
            .clamp(1, MAX_CONCURRENT_DATA_STREAMS),
        limits: SessionLimits::default(),
        sender_state_dir: Some(args.state_dir.clone()),
        buffer_budget: None,
    };

    execute_sender_cli_session(
        connect,
        expected_peer,
        bundle,
        local_device,
        args.timeout_secs,
        args.state_dir,
        |conn, ctrl_rx, prog_tx| async move {
            conn.resume_transfer(transfer_id, cfg, Some(ctrl_rx), Some(prog_tx))
                .await
        },
    )
    .await
}

async fn execute_sender_cli_session<F, Fut>(
    connect: SocketAddr,
    expected_peer: DeviceId,
    bundle: meshdrop_transport::CertificateBundle,
    local_device: DeviceInfo,
    timeout_secs: u64,
    state_dir: PathBuf,
    run_op: F,
) -> Result<(), String>
where
    F: FnOnce(
        Arc<meshdrop_transport::PeerConnection>,
        mpsc::Receiver<meshdrop_transport::LocalControlCommand>,
        mpsc::Sender<TransferProgressEvent>,
    ) -> Fut,
    Fut: Future<Output = Result<SenderTransferOutcome, meshdrop_transport::TransportError>>,
{
    let bind_addr = ephemeral_bind_for(connect)?;
    let client = MeshDropClient::bind_phase2(bind_addr, bundle, local_device)
        .map_err(|e| format!("failed to bind QUIC sender endpoint: {e}"))?;

    println!(
        "Connecting to {} (expected fingerprint {})...",
        connect,
        expected_peer.short_hex()
    );
    let timeout = Duration::from_secs(timeout_secs.max(1));
    let conn = Arc::new(
        client
            .connect(connect, expected_peer, timeout)
            .await
            .map_err(|e| format!("connection failed: {e}"))?,
    );

    let (ctrl_handle, ctrl_rx) = TransferControlHandle::channel();
    let (prog_tx, prog_rx) = mpsc::channel::<TransferProgressEvent>(64);

    let signal_task = tokio::spawn(async move {
        if tokio::signal::ctrl_c().await.is_ok() {
            println!("\nCtrl+C received: requesting clean transfer pause...");
            ctrl_handle
                .pause(Some("Interrupted by sender Ctrl+C".to_string()))
                .await;
        }
    });
    let prog_task = tokio::spawn(print_progress_loop("Send", prog_rx));

    let res = run_op(Arc::clone(&conn), ctrl_rx, prog_tx).await;
    signal_task.abort();
    let _ = prog_task.await;

    let result = match res {
        Ok(outcome) => report_sender_outcome(&outcome, &state_dir),
        Err(err) => Err(format!("file transfer failed: {err}")),
    };

    conn.close(b"sender complete");
    client.shutdown().await;
    result
}

fn report_sender_outcome(outcome: &SenderTransferOutcome, state_dir: &Path) -> Result<(), String> {
    println!("Connected & authenticated:");
    println!("  Peer Name   : {}", outcome.peer_device.name);
    println!("  Peer ID     : {}", outcome.peer_device.device_id);
    println!("  Platform    : {}", outcome.peer_device.platform);
    println!("  Negotiated  : v{}", outcome.negotiated.version);
    println!("  Transfer ID : {}", outcome.transfer_id);
    println!("  Chunk Size  : {} bytes", outcome.chunk_size_bytes);
    match &outcome.status {
        SenderTransferStatus::Completed(c) => {
            let rate = format_throughput(&outcome.progress);
            println!("  Status      : COMPLETED");
            println!(
                "  Verified    : {} file(s), {} bytes in {:.3} s ({rate})",
                c.verified_files,
                c.total_bytes_verified,
                outcome.duration.as_secs_f64()
            );
            for file in &outcome.files {
                let hash_hex = file
                    .metadata
                    .blake3_hash
                    .map(hex_32)
                    .unwrap_or_else(|| "none".to_string());
                println!(
                    "    - {} ({} bytes, blake3={hash_hex})",
                    file.metadata.relative_path, file.metadata.size_bytes
                );
            }
            Ok(())
        }
        SenderTransferStatus::Rejected(r) => {
            let reason = r.reason.as_deref().unwrap_or("no reason given");
            println!("  Status      : REJECTED ({reason})");
            Err(format!("transfer rejected by receiver: {reason}"))
        }
        SenderTransferStatus::Paused {
            reason,
            acknowledged_bytes,
        } => {
            println!(
                "  Status      : PAUSED ({})",
                reason.as_deref().unwrap_or("checkpoint saved")
            );
            println!("  Acked Bytes : {acknowledged_bytes}");
            println!(
                "  Resume Hint : meshdrop-cli resume --transfer-id {} --state-dir {}",
                outcome.transfer_id,
                state_dir.display()
            );
            Ok(())
        }
        SenderTransferStatus::Cancelled { reason } => {
            let msg = reason.as_deref().unwrap_or("cancelled");
            println!("  Status      : CANCELLED ({msg})");
            Err(format!("transfer cancelled: {msg}"))
        }
    }
}

async fn print_progress_loop(role: &'static str, mut rx: mpsc::Receiver<TransferProgressEvent>) {
    let mut last_print = Instant::now()
        .checked_sub(Duration::from_secs(1))
        .unwrap_or_else(Instant::now);
    let mut printed_transfer_id = false;
    while let Some(ev) = rx.recv().await {
        if !printed_transfer_id {
            println!("  Transfer ID : {}", ev.transfer_id);
            printed_transfer_id = true;
        }
        let file_done = ev.file_verified_bytes >= ev.file_size_bytes;
        if file_done || last_print.elapsed() >= Duration::from_millis(150) {
            let pct = ev
                .overall
                .fraction()
                .map_or(100.0, |f| (f * 100.0).clamp(0.0, 100.0));
            let rate = format_throughput(&ev.overall);
            let eta = ev
                .overall
                .eta()
                .map_or_else(|| "N/A".to_string(), |d| format!("{:.1}s", d.as_secs_f64()));
            println!(
                "  [{role}] {}/{} files | {} | {pct:.1}% ({}/{} B) | {rate} | ETA {eta}",
                ev.completed_files,
                ev.total_files,
                ev.filename,
                ev.overall.verified_bytes,
                ev.overall.total_bytes
            );
            let _ = io::stdout().flush();
            last_print = Instant::now();
        }
    }
}

fn format_throughput(metrics: &ProgressMetrics) -> String {
    metrics.throughput_bytes_per_sec().map_or_else(
        || "N/A".to_string(),
        |bps| format!("{:.2} MB/s", bps / (1024.0 * 1024.0)),
    )
}

fn hex_32(bytes: [u8; 32]) -> String {
    let mut out = String::with_capacity(64);
    for b in bytes {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

fn ephemeral_bind_for(connect: SocketAddr) -> Result<SocketAddr, String> {
    if connect.is_ipv6() {
        "[::]:0".parse().map_err(|e| format!("addr parse: {e}"))
    } else {
        "0.0.0.0:0".parse().map_err(|e| format!("addr parse: {e}"))
    }
}

pub(crate) fn make_device_info(device_id: DeviceId, name: &str) -> Result<DeviceInfo, String> {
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
    fn auto_accept_policy_requires_pinned_or_trusted_peers() {
        assert!(validate_receive_policy(true, &PeerPolicy::AnyAuthenticated).is_err());
        assert!(validate_receive_policy(false, &PeerPolicy::AnyAuthenticated).is_ok());

        let pinned = PeerPolicy::Pinned(DeviceId::from_bytes([0x12; 32]));
        assert!(validate_receive_policy(true, &pinned).is_ok());

        let store: Arc<dyn meshdrop_core::TrustResolver> =
            Arc::new(meshdrop_storage::TrustStore::in_memory());
        assert!(validate_receive_policy(true, &PeerPolicy::Trusted(store)).is_ok());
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
