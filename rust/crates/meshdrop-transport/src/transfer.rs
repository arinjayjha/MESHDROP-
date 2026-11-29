//! Production Phase 2 file-transfer engine: multi-file chunked QUIC streaming,
//! bounded concurrency and backpressure, progress reporting, pause/resume recovery,
//! and whole-file BLAKE3 verification integrated with `meshdrop-storage`.

use std::collections::{HashMap, HashSet};
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use meshdrop_core::{
    canonical_file_entries, canonical_offer_digest, negotiate_capabilities, validate_chunk_size,
    validate_flat_filename, ChunkBitmap, ChunkGeometry, CoreError, DeviceId, DeviceInfo, FileId,
    FileResumeState, FileResumeStatus, NegotiatedCapabilities, PeerCapabilities, ProgressMetrics,
    ProtocolFeature, ProtocolVersion, Transfer, TransferId, TransferRole, DEFAULT_CHUNK_SIZE_BYTES,
    MAX_BUFFERED_CHUNK_MEMORY, MAX_CONCURRENT_DATA_STREAMS,
};
use meshdrop_protocol::{
    read_stream_frame_into, write_chunk_frame, ChunkFrameHeader, ClientHello, ControlMessage,
    FileStreamHeader, FrameCodec, Pong, ProtocolError, ProtocolErrorCode, ProtocolErrorMessage,
    ServerHello, StreamFrameItem, StreamTrailer, TransferAccept, TransferCancel, TransferComplete,
    TransferFailure, TransferOffer, TransferPause, TransferProgress, TransferReject,
    TransferResumeRequest, TransferResumeResponse,
};
use meshdrop_storage::{
    hash_source_file_streaming, now_unix_ms, prepare_sender_files, verify_sender_sources_unchanged,
    DurableProgressSnapshot, FinalizedFileInfo, PendingQuotaGuard, PreparedSourceFile,
    ResumeInspection, SenderStateStore, SenderTransferRecord, StorageError, StorageManager,
    TransferStorageSession,
};
use tokio::sync::{mpsc, oneshot, watch, OwnedSemaphorePermit, Semaphore};
use tokio::task::JoinSet;
use tracing::info;

use crate::session::{
    AdmissionController, BudgetedChunkBuf, ChunkBufferBudget, SessionLimits, ShutdownSignal,
};
use crate::TransportError;

/// Distinct QUIC `RESET_STREAM` application code used only for explicit transfer cancellation
/// after control-plane cancellation has been issued.
const QUIC_RESET_CANCELLED: u32 = 0x4D44_4358;

/// Distinct QUIC `RESET_STREAM` application code used only for explicit pause shutdown.
const QUIC_RESET_PAUSED: u32 = 0x4D44_505A;

/// Bounded wait for peer acknowledgment of `TransferCancel` / `TransferPause` before resetting streams.
const CONTROL_ACK_TIMEOUT: Duration = Duration::from_secs(2);

/// Configuration governing sender-side Phase 2 file streaming, concurrency, and resume persistence.
#[derive(Debug, Clone)]
pub struct TransferExecutionConfig {
    /// Preferred chunk size in bytes (`64 KiB ..= 4 MiB`, 4 KiB aligned).
    pub chunk_size_bytes: u32,
    /// Maximum concurrent unidirectional QUIC data streams opened per transfer (`1..=4`).
    pub max_concurrent_streams: usize,
    /// Transfer timeout/inactivity limits.
    pub limits: SessionLimits,
    /// Optional directory where sender-side resume state (`<transfer_id>.sender.cbor`) is stored.
    pub sender_state_dir: Option<std::path::PathBuf>,
    /// Optional shared global chunk-buffer budget; defaults to endpoint or 32 MiB budget when `None`.
    pub buffer_budget: Option<Arc<ChunkBufferBudget>>,
}

impl Default for TransferExecutionConfig {
    fn default() -> Self {
        Self {
            chunk_size_bytes: DEFAULT_CHUNK_SIZE_BYTES,
            max_concurrent_streams: MAX_CONCURRENT_DATA_STREAMS,
            limits: SessionLimits::default(),
            sender_state_dir: None,
            buffer_budget: None,
        }
    }
}

/// Asynchronous control handle permitting local callers (CLI Ctrl+C, UI buttons, tests)
/// to pause cleanly or cancel an active transfer.
#[derive(Debug, Clone)]
pub struct TransferControlHandle {
    tx: mpsc::Sender<LocalControlCommand>,
}

impl TransferControlHandle {
    /// Creates a `(TransferControlHandle, Receiver)` pair.
    #[must_use]
    pub fn channel() -> (Self, mpsc::Receiver<LocalControlCommand>) {
        let (tx, rx) = mpsc::channel(8);
        (Self { tx }, rx)
    }

    /// Requests a clean pause preserving durable checkpoints and partial staging files.
    pub async fn pause(&self, reason: Option<String>) {
        let _ = self.tx.send(LocalControlCommand::Pause(reason)).await;
    }

    /// Requests permanent cancellation deleting partial staging state.
    pub async fn cancel(&self, reason: Option<String>) {
        let _ = self.tx.send(LocalControlCommand::Cancel(reason)).await;
    }
}

/// Command emitted by [`TransferControlHandle`].
#[derive(Debug, Clone)]
pub enum LocalControlCommand {
    /// Request clean pause while preserving resumable state.
    Pause(Option<String>),
    /// Request permanent cancellation.
    Cancel(Option<String>),
}

/// Live progress update emitted during file transmission or reception.
#[derive(Debug, Clone)]
pub struct TransferProgressEvent {
    /// Active transfer session ID.
    pub transfer_id: TransferId,
    /// Canonical file ID reported in this update.
    pub file_id: FileId,
    /// Sanitized flat filename for display.
    pub filename: String,
    /// Total files in this transfer bundle.
    pub total_files: u32,
    /// Files finalized so far (when known on receiver/end-of-file checkpoints).
    pub completed_files: u32,
    /// Durably verified bytes for `file_id`.
    pub file_verified_bytes: u64,
    /// Declared size of `file_id`.
    pub file_size_bytes: u64,
    /// Aggregate verified metrics across the entire transfer.
    pub overall: ProgressMetrics,
}

/// Final outcome variant returned to the sender once the Phase 2 transfer session settles.
#[derive(Debug, Clone)]
pub enum SenderTransferStatus {
    /// Receiver verified all chunks & whole-file BLAKE3 hashes and atomically finalized all files.
    Completed(TransferComplete),
    /// Receiver declined the transfer offer before streaming began.
    Rejected(TransferReject),
    /// Transfer paused cleanly (locally or by peer) with staging state preserved for resume.
    Paused {
        /// Optional pause explanation.
        reason: Option<String>,
        /// Last durably acknowledged bytes reported by receiver.
        acknowledged_bytes: u64,
    },
    /// Transfer was permanently cancelled before completion.
    Cancelled {
        /// Optional cancellation reason.
        reason: Option<String>,
    },
}

/// Complete outcome returned by sender Phase 2 operations (`send_files` / `resume_transfer`).
#[derive(Debug, Clone)]
pub struct SenderTransferOutcome {
    /// Transfer identifier for this session (also used for `resume`).
    pub transfer_id: TransferId,
    /// Authenticated remote receiver metadata.
    pub peer_device: DeviceInfo,
    /// Mutually agreed protocol capabilities.
    pub negotiated: NegotiatedCapabilities,
    /// Deterministic `MDCO-v1` offer digest binding resume operations.
    pub canonical_offer_digest: [u8; 32],
    /// Accepted chunk size in bytes for data streams.
    pub chunk_size_bytes: u32,
    /// Canonically ordered source files covered by the offer.
    pub files: Vec<PreparedSourceFile>,
    /// Final `Transfer` domain state machine aggregate.
    pub transfer: Transfer,
    /// Settlement result (`Completed`, `Rejected`, `Paused`, or `Cancelled`).
    pub status: SenderTransferStatus,
    /// Total elapsed wall-clock transfer duration.
    pub duration: Duration,
    /// Final throughput / progress snapshot.
    pub progress: ProgressMetrics,
}

/// Outcome returned by receiver Phase 2 session handling.
#[derive(Debug, Clone)]
pub struct ReceiverTransferOutcome {
    /// Verified peer certificate fingerprint.
    pub peer_tls_id: DeviceId,
    /// Authenticated sender device metadata.
    pub peer_device: DeviceInfo,
    /// Negotiated protocol capabilities.
    pub negotiated: NegotiatedCapabilities,
    /// Transfer identifier.
    pub transfer_id: TransferId,
    /// Deterministic `MDCO-v1` offer digest.
    pub canonical_offer_digest: [u8; 32],
    /// Chunk size locked for this transfer.
    pub chunk_size_bytes: u32,
    /// Finalized files written cleanly to destination (`non-empty` iff `Completed`).
    pub finalized_files: Vec<FinalizedFileInfo>,
    /// Resulting `Transfer` state machine aggregate.
    pub transfer: Transfer,
    /// Whether this session resumed an interrupted transfer rather than starting fresh.
    pub resumed: bool,
    /// Total elapsed duration for this session.
    pub duration: Duration,
}

/// Shared control-handshake helper used by both Phase 1 and Phase 2 sender flows.
///
/// # Errors
/// Returns [`TransportError`] if TLS identity disagrees with `ServerHello`, handshake rejects,
/// or deterministic capability intersection disagrees with `ServerHello.negotiated`.
pub(crate) async fn client_control_handshake(
    codec: &FrameCodec,
    local_device: &DeviceInfo,
    local_capabilities: &PeerCapabilities,
    peer_device_id: DeviceId,
    timeout: Duration,
    send: &mut quinn::SendStream,
    recv: &mut quinn::RecvStream,
) -> Result<(DeviceInfo, NegotiatedCapabilities, Duration), TransportError> {
    let hs_started = Instant::now();
    let advertised_version = local_capabilities
        .supported_versions
        .iter()
        .copied()
        .max()
        .unwrap_or(ProtocolVersion::CURRENT);

    let client_hello = ControlMessage::ClientHello(ClientHello {
        version: advertised_version,
        device: local_device.clone(),
        capabilities: local_capabilities.clone(),
    });
    codec.write_message(send, &client_hello).await?;

    let server_hello_msg = tokio::time::timeout(timeout, codec.read_message(recv))
        .await
        .map_err(|_| TransportError::SessionTimeout {
            stage: "ServerHello",
            timeout,
        })??;

    let server_hello = match server_hello_msg {
        ControlMessage::ServerHello(sh) => sh,
        ControlMessage::Error(err) => {
            return Err(TransportError::RemoteProtocolError {
                code: format!("{:?}", err.code),
                message: err.message,
            });
        }
        other => {
            return Err(TransportError::UnexpectedControlMessage {
                expected: "ServerHello",
                actual: other.kind(),
            });
        }
    };

    if server_hello.device.device_id != peer_device_id {
        return Err(TransportError::IdentityMismatch {
            tls_id: peer_device_id,
            claimed_id: server_hello.device.device_id,
        });
    }

    if !server_hello.accepted {
        return Err(TransportError::HandshakeRejected {
            remote_version: server_hello.version,
            reason: server_hello
                .rejection_reason
                .unwrap_or_else(|| "rejected by receiver".to_string()),
        });
    }

    let expected_negotiated =
        negotiate_capabilities(local_capabilities, &server_hello.capabilities)?;
    let Some(server_negotiated) = server_hello.negotiated.clone() else {
        return Err(TransportError::CapabilityNegotiationMismatch(
            "accepted ServerHello omitted negotiated capabilities".to_string(),
        ));
    };
    if server_negotiated != expected_negotiated {
        return Err(TransportError::CapabilityNegotiationMismatch(
            "ServerHello negotiated parameters disagree with deterministic intersection"
                .to_string(),
        ));
    }

    Ok((
        server_hello.device,
        expected_negotiated,
        hs_started.elapsed(),
    ))
}

/// Peer and endpoint parameters needed for receiver control handshake.
pub(crate) struct ServerHandshakeCtx<'a> {
    pub codec: &'a FrameCodec,
    pub local_device: &'a DeviceInfo,
    pub local_capabilities: &'a PeerCapabilities,
    pub local_version: ProtocolVersion,
    pub peer_device_id: DeviceId,
    pub limits: SessionLimits,
}

/// Shared control-handshake helper used by both Phase 1 and Phase 2 receiver flows.
///
/// # Errors
/// Returns [`TransportError`] on deadline expiry, shutdown, identity mismatch, version mismatch,
/// or incompatible capabilities.
pub(crate) async fn server_control_handshake(
    ctx: &ServerHandshakeCtx<'_>,
    shutdown_rx: &mut watch::Receiver<bool>,
    send: &mut quinn::SendStream,
    recv: &mut quinn::RecvStream,
) -> Result<(DeviceInfo, NegotiatedCapabilities, Duration), TransportError> {
    let codec = ctx.codec;
    let local_device = ctx.local_device;
    let local_capabilities = ctx.local_capabilities;
    let local_version = ctx.local_version;
    let peer_device_id = ctx.peer_device_id;
    let limits = ctx.limits;
    let hs_started = Instant::now();
    let hello_frame = read_with_deadline_and_cancel(
        limits.client_hello_timeout,
        "ClientHello",
        shutdown_rx,
        codec.read_message(recv),
    )
    .await;

    let client_hello = match hello_frame {
        Ok(Ok(ControlMessage::ClientHello(ch))) => ch,
        Ok(Ok(other)) => {
            let err_msg = ControlMessage::Error(ProtocolErrorMessage {
                code: ProtocolErrorCode::UnexpectedMessage,
                message: format!("expected ClientHello, got {}", other.kind()),
            });
            send_terminal_control_message(codec, send, &err_msg).await;
            return Err(TransportError::UnexpectedControlMessage {
                expected: "ClientHello",
                actual: other.kind(),
            });
        }
        Ok(Err(e)) => {
            let err_msg = ControlMessage::Error(ProtocolErrorMessage {
                code: ProtocolErrorCode::MalformedMessage,
                message: e.to_string(),
            });
            send_terminal_control_message(codec, send, &err_msg).await;
            return Err(TransportError::Protocol(e));
        }
        Err(timeout_or_cancel) => {
            let err_msg = ControlMessage::Error(ProtocolErrorMessage {
                code: ProtocolErrorCode::SessionTimeout,
                message: timeout_or_cancel.to_string(),
            });
            send_terminal_control_message(codec, send, &err_msg).await;
            return Err(timeout_or_cancel);
        }
    };

    if client_hello.device.device_id != peer_device_id {
        let err_msg = ControlMessage::Error(ProtocolErrorMessage {
            code: ProtocolErrorCode::IdentityMismatch,
            message: "ClientHello device_id does not match TLS certificate".to_string(),
        });
        send_terminal_control_message(codec, send, &err_msg).await;
        return Err(TransportError::IdentityMismatch {
            tls_id: peer_device_id,
            claimed_id: client_hello.device.device_id,
        });
    }

    if !local_version.is_compatible_with(client_hello.version) {
        let reason = format!(
            "unsupported protocol version {}; expected major {}",
            client_hello.version, local_version.major
        );
        let reject_hello = ControlMessage::ServerHello(ServerHello {
            accepted: false,
            version: local_version,
            device: local_device.clone(),
            capabilities: local_capabilities.clone(),
            negotiated: None,
            rejection_reason: Some(reason),
        });
        send_terminal_control_message(codec, send, &reject_hello).await;
        return Err(TransportError::VersionMismatch {
            local: local_version,
            remote: client_hello.version,
        });
    }

    let negotiated = match negotiate_capabilities(&client_hello.capabilities, local_capabilities) {
        Ok(n) => n,
        Err(core_err) => {
            let reject_hello = ControlMessage::ServerHello(ServerHello {
                accepted: false,
                version: local_version,
                device: local_device.clone(),
                capabilities: local_capabilities.clone(),
                negotiated: None,
                rejection_reason: Some(core_err.to_string()),
            });
            send_terminal_control_message(codec, send, &reject_hello).await;
            return Err(TransportError::Core(core_err));
        }
    };

    let server_hello = ControlMessage::ServerHello(ServerHello {
        accepted: true,
        version: negotiated.version,
        device: local_device.clone(),
        capabilities: local_capabilities.clone(),
        negotiated: Some(negotiated.clone()),
        rejection_reason: None,
    });
    codec.write_message(send, &server_hello).await?;

    Ok((client_hello.device, negotiated, hs_started.elapsed()))
}

pub(crate) async fn read_with_deadline_and_cancel<T, Fut>(
    timeout: Duration,
    stage: &'static str,
    shutdown_rx: &mut watch::Receiver<bool>,
    fut: Fut,
) -> Result<T, TransportError>
where
    Fut: std::future::Future<Output = T>,
{
    if *shutdown_rx.borrow() {
        return Err(TransportError::Cancelled);
    }

    tokio::select! {
        changed = shutdown_rx.changed() => {
            let _ = changed;
            Err(TransportError::Cancelled)
        }
        res = tokio::time::timeout(timeout, fut) => {
            res.map_err(|_| TransportError::SessionTimeout { stage, timeout })
        }
    }
}

pub(crate) async fn send_terminal_control_message(
    codec: &FrameCodec,
    send: &mut quinn::SendStream,
    msg: &ControlMessage,
) {
    if codec.write_message(send, msg).await.is_ok() {
        let _ = send.finish();
        let _ = tokio::time::timeout(Duration::from_millis(250), send.stopped()).await;
    }
}

async fn send_terminal_and_drain(
    codec: &FrameCodec,
    send: &mut quinn::SendStream,
    recv: &mut quinn::RecvStream,
    msg: &ControlMessage,
) {
    if codec.write_message(send, msg).await.is_ok() {
        let _ = send.finish();
        let _ = tokio::time::timeout(Duration::from_millis(250), send.stopped()).await;
        // Wait briefly for peer to read the terminal frame and close its control write half
        // so dropping/closing the QUIC connection does not race ahead of ctrl_recv drainage.
        let mut eof_buf = [0u8; 64];
        let _ = tokio::time::timeout(Duration::from_millis(250), async {
            for _ in 0..8 {
                match recv.read(&mut eof_buf).await {
                    Ok(Some(_)) => {}
                    Ok(None) | Err(_) => break,
                }
            }
        })
        .await;
    }
}

/// Executes a full Phase 2 multi-file transfer as Sender over an authenticated `connection`.
///
/// # Errors
/// Returns [`TransportError`] on file validation error, connection/control error, source file
/// mutation, or failure before `TransferComplete`.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn execute_sender_transfer(
    connection: &quinn::Connection,
    codec: &FrameCodec,
    local_device: &DeviceInfo,
    local_capabilities: &PeerCapabilities,
    peer_device_id: DeviceId,
    file_paths: Vec<std::path::PathBuf>,
    note: Option<String>,
    config: TransferExecutionConfig,
    control_rx: Option<mpsc::Receiver<LocalControlCommand>>,
    progress_tx: Option<mpsc::Sender<TransferProgressEvent>>,
) -> Result<SenderTransferOutcome, TransportError> {
    validate_chunk_size(config.chunk_size_bytes)?;

    let paths_clone = file_paths.clone();
    let (prepared_files, total_size_bytes) =
        tokio::task::spawn_blocking(move || prepare_sender_files(&paths_clone))
            .await
            .map_err(|e| TransportError::Storage(StorageError::OfferValidation(e.to_string())))??;

    let transfer_id = TransferId::new_random()?;
    let metas: Vec<_> = prepared_files.iter().map(|f| f.metadata.clone()).collect();
    let offer = TransferOffer {
        transfer_id,
        sender_device_id: local_device.device_id,
        files: metas.clone(),
        total_size_bytes,
        note,
        preferred_chunk_size_bytes: Some(config.chunk_size_bytes),
    };
    offer.validate()?;

    let (mut ctrl_send, mut ctrl_recv) = connection.open_bi().await?;
    let (peer_device, negotiated, _) = client_control_handshake(
        codec,
        local_device,
        local_capabilities,
        peer_device_id,
        config.limits.client_hello_timeout,
        &mut ctrl_send,
        &mut ctrl_recv,
    )
    .await?;

    if !negotiated
        .agreed_features
        .contains(&ProtocolFeature::ChunkedTransferV1)
    {
        return Err(TransportError::Core(
            CoreError::UnsupportedMandatoryCapability(
                ProtocolFeature::ChunkedTransferV1.to_string(),
            ),
        ));
    }

    if offer.files.len() > negotiated.max_files_per_transfer as usize
        || offer.total_size_bytes > negotiated.max_total_transfer_bytes
        || offer
            .files
            .iter()
            .any(|f| f.size_bytes > negotiated.max_file_size_bytes)
    {
        return Err(TransportError::Core(CoreError::InvalidOffer(
            "offer exceeds negotiated peer transfer limits".to_string(),
        )));
    }

    let offer_digest = offer.canonical_digest(negotiated.version)?;
    let mut transfer = Transfer::new(
        transfer_id,
        TransferRole::Sender,
        peer_device_id,
        negotiated.version,
        offer_digest,
    );
    transfer.mark_offered()?;

    codec
        .write_message(&mut ctrl_send, &ControlMessage::TransferOffer(offer))
        .await?;

    let response_timeout = config
        .limits
        .approval_timeout
        .max(config.limits.control_message_timeout);
    let response = tokio::time::timeout(response_timeout, codec.read_message(&mut ctrl_recv))
        .await
        .map_err(|_| TransportError::SessionTimeout {
            stage: "TransferDecision",
            timeout: response_timeout,
        })??;

    let started = Instant::now();
    let chunk_size_bytes = match response {
        ControlMessage::TransferAccept(accept) => {
            if accept.transfer_id != transfer_id {
                return Err(TransportError::TransferIdMismatch);
            }
            accept.validate()?;
            if accept.chunk_size_bytes < negotiated.min_chunk_size_bytes
                || accept.chunk_size_bytes > negotiated.max_chunk_size_bytes
            {
                return Err(TransportError::CapabilityNegotiationMismatch(format!(
                    "TransferAccept chunk_size_bytes {} outside [{}..={}]",
                    accept.chunk_size_bytes,
                    negotiated.min_chunk_size_bytes,
                    negotiated.max_chunk_size_bytes
                )));
            }
            transfer.accept()?;
            accept.chunk_size_bytes
        }
        ControlMessage::TransferReject(reject) => {
            if reject.transfer_id != transfer_id {
                return Err(TransportError::TransferIdMismatch);
            }
            transfer.reject(reject.reason.clone())?;
            let _ = ctrl_send.finish();
            return Ok(SenderTransferOutcome {
                transfer_id,
                peer_device,
                negotiated,
                canonical_offer_digest: offer_digest,
                chunk_size_bytes: config.chunk_size_bytes,
                files: prepared_files,
                transfer,
                status: SenderTransferStatus::Rejected(reject),
                duration: started.elapsed(),
                progress: ProgressMetrics {
                    verified_bytes: 0,
                    total_bytes: total_size_bytes,
                    verified_chunks: 0,
                    total_chunks: 0,
                    elapsed: started.elapsed(),
                },
            });
        }
        ControlMessage::Error(err) => {
            let _ = transfer.fail(err.message.clone(), false);
            return Err(TransportError::RemoteProtocolError {
                code: format!("{:?}", err.code),
                message: err.message,
            });
        }
        ControlMessage::TransferFailure(f) => {
            let _ = transfer.fail(f.message.clone(), f.retryable);
            return Err(TransportError::TransferFailed {
                code: format!("{:?}", f.code),
                retryable: f.retryable,
                message: f.message,
            });
        }
        other => {
            return Err(TransportError::UnexpectedControlMessage {
                expected: "TransferAccept or TransferReject",
                actual: other.kind(),
            });
        }
    };

    transfer.start_transfer()?;

    // Save durable sender record BEFORE opening data streams so crash recovery works cleanly.
    if let Some(state_dir) = &config.sender_state_dir {
        let store = SenderStateStore::open_or_create(state_dir)?;
        let record = SenderTransferRecord {
            schema_version: meshdrop_storage::SENDER_STATE_VERSION,
            transfer_id,
            sender_device_id: local_device.device_id,
            receiver_device_id: peer_device_id,
            protocol_version: negotiated.version,
            canonical_offer_digest: offer_digest,
            chunk_size_bytes,
            total_size_bytes,
            saved_at_unix_ms: now_unix_ms(),
            files: prepared_files.clone(),
        };
        store.save(&record)?;
    }

    let mut resume_bitmaps = Vec::with_capacity(prepared_files.len());
    for file in &prepared_files {
        let geom = ChunkGeometry::new(file.metadata.size_bytes, chunk_size_bytes)?;
        resume_bitmaps.push((
            file.clone(),
            ChunkBitmap::new_empty(geom.chunk_count())?,
            FileResumeStatus::Pending,
        ));
    }

    run_sender_data_phase(
        connection,
        codec,
        ctrl_send,
        ctrl_recv,
        peer_device,
        negotiated,
        transfer,
        offer_digest,
        chunk_size_bytes,
        total_size_bytes,
        resume_bitmaps,
        config,
        control_rx,
        progress_tx,
        started,
    )
    .await
}

/// Resumes a previously interrupted or paused transfer using persisted [`SenderTransferRecord`]
/// and verified receiver bitmaps.
///
/// # Errors
/// Returns [`TransportError`] if local source files changed since the original offer,
/// receiver rejects resume, or streaming fails before `TransferComplete`.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn execute_sender_resume(
    connection: &quinn::Connection,
    codec: &FrameCodec,
    local_device: &DeviceInfo,
    local_capabilities: &PeerCapabilities,
    peer_device_id: DeviceId,
    transfer_id: TransferId,
    config: TransferExecutionConfig,
    control_rx: Option<mpsc::Receiver<LocalControlCommand>>,
    progress_tx: Option<mpsc::Sender<TransferProgressEvent>>,
) -> Result<SenderTransferOutcome, TransportError> {
    let state_dir = config.sender_state_dir.clone().ok_or_else(|| {
        TransportError::Storage(StorageError::ResumeMismatch(
            "sender_state_dir must be configured to resume transfer".into(),
        ))
    })?;

    let record = tokio::task::spawn_blocking(move || {
        let store = SenderStateStore::open_or_create(state_dir)?;
        let mut record = store.load(transfer_id)?;
        verify_sender_sources_unchanged(&mut record.files)?;
        Ok::<SenderTransferRecord, StorageError>(record)
    })
    .await
    .map_err(|e| TransportError::Storage(StorageError::ResumeMismatch(e.to_string())))??;

    if record.receiver_device_id != peer_device_id {
        return Err(TransportError::IdentityMismatch {
            tls_id: peer_device_id,
            claimed_id: record.receiver_device_id,
        });
    }
    if record.sender_device_id != local_device.device_id {
        return Err(TransportError::IdentityMismatch {
            tls_id: local_device.device_id,
            claimed_id: record.sender_device_id,
        });
    }

    let (mut ctrl_send, mut ctrl_recv) = connection.open_bi().await?;
    let (peer_device, negotiated, _) = client_control_handshake(
        codec,
        local_device,
        local_capabilities,
        peer_device_id,
        config.limits.client_hello_timeout,
        &mut ctrl_send,
        &mut ctrl_recv,
    )
    .await?;

    if !negotiated
        .agreed_features
        .contains(&ProtocolFeature::ChunkedTransferV1)
        || !negotiated
            .agreed_features
            .contains(&ProtocolFeature::ResumeBitmapV1)
    {
        return Err(TransportError::Core(
            CoreError::UnsupportedMandatoryCapability(ProtocolFeature::ResumeBitmapV1.to_string()),
        ));
    }

    let started = Instant::now();
    let resume_req = ControlMessage::TransferResumeRequest(TransferResumeRequest {
        transfer_id,
        sender_device_id: local_device.device_id,
        canonical_offer_digest: record.canonical_offer_digest,
        protocol_version: record.protocol_version,
    });
    codec.write_message(&mut ctrl_send, &resume_req).await?;

    let resp_msg = tokio::time::timeout(
        config.limits.control_message_timeout,
        codec.read_message(&mut ctrl_recv),
    )
    .await
    .map_err(|_| TransportError::SessionTimeout {
        stage: "TransferResumeResponse",
        timeout: config.limits.control_message_timeout,
    })??;

    let resp = match resp_msg {
        ControlMessage::TransferResumeResponse(r) => r,
        ControlMessage::Error(e) => {
            return Err(TransportError::RemoteProtocolError {
                code: format!("{:?}", e.code),
                message: e.message,
            });
        }
        other => {
            return Err(TransportError::UnexpectedControlMessage {
                expected: "TransferResumeResponse",
                actual: other.kind(),
            });
        }
    };

    if resp.transfer_id != transfer_id {
        return Err(TransportError::TransferIdMismatch);
    }
    if resp.canonical_offer_digest != record.canonical_offer_digest {
        return Err(TransportError::Core(CoreError::TransferBindingMismatch(
            "TransferResumeResponse canonical_offer_digest mismatch".into(),
        )));
    }
    if !resp.resumable {
        return Err(TransportError::TransferFailed {
            code: "ResumeRejected".to_string(),
            retryable: false,
            message: resp
                .reason
                .unwrap_or_else(|| "receiver rejected resume".to_string()),
        });
    }
    let Some(chunk_size_bytes) = resp.chunk_size_bytes else {
        return Err(TransportError::Protocol(ProtocolError::InvalidMessage(
            "resumable response missing chunk_size_bytes".into(),
        )));
    };
    if chunk_size_bytes != record.chunk_size_bytes {
        return Err(TransportError::CapabilityNegotiationMismatch(format!(
            "receiver resume chunk_size_bytes {chunk_size_bytes} != recorded {}",
            record.chunk_size_bytes
        )));
    }
    if resp.files.len() != record.files.len() {
        return Err(TransportError::Protocol(ProtocolError::InvalidMessage(
            "TransferResumeResponse file count disagrees with saved sender record".into(),
        )));
    }

    let state_by_id: HashMap<FileId, FileResumeState> =
        resp.files.into_iter().map(|s| (s.file_id, s)).collect();
    let mut resume_bitmaps = Vec::with_capacity(record.files.len());
    for file in &record.files {
        let Some(state) = state_by_id.get(&file.file_id) else {
            return Err(TransportError::Protocol(ProtocolError::InvalidMessage(
                format!("TransferResumeResponse missing file_id {}", file.file_id),
            )));
        };
        let geom = ChunkGeometry::new(file.metadata.size_bytes, chunk_size_bytes)?;
        if state.chunk_count != geom.chunk_count() {
            return Err(TransportError::Protocol(ProtocolError::InvalidMessage(
                format!(
                    "resume chunk_count {} != expected {}",
                    state.chunk_count,
                    geom.chunk_count()
                ),
            )));
        }
        let bitmap = ChunkBitmap::from_bytes(geom.chunk_count(), state.verified_bitmap.clone())?;
        resume_bitmaps.push((file.clone(), bitmap, state.status));
    }

    let mut transfer = Transfer::new(
        transfer_id,
        TransferRole::Sender,
        peer_device_id,
        record.protocol_version,
        record.canonical_offer_digest,
    );
    transfer.mark_offered()?;
    transfer.accept()?;
    transfer.start_transfer()?;
    transfer.pause()?;
    transfer.resume()?;

    run_sender_data_phase(
        connection,
        codec,
        ctrl_send,
        ctrl_recv,
        peer_device,
        negotiated,
        transfer,
        record.canonical_offer_digest,
        chunk_size_bytes,
        record.total_size_bytes,
        resume_bitmaps,
        config,
        control_rx,
        progress_tx,
        started,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn run_sender_data_phase(
    connection: &quinn::Connection,
    codec: &FrameCodec,
    mut ctrl_send: quinn::SendStream,
    mut ctrl_recv: quinn::RecvStream,
    peer_device: DeviceInfo,
    negotiated: NegotiatedCapabilities,
    mut transfer: Transfer,
    offer_digest: [u8; 32],
    chunk_size_bytes: u32,
    total_size_bytes: u64,
    files_with_bitmaps: Vec<(PreparedSourceFile, ChunkBitmap, FileResumeStatus)>,
    config: TransferExecutionConfig,
    mut local_cmd_rx: Option<mpsc::Receiver<LocalControlCommand>>,
    progress_tx: Option<mpsc::Sender<TransferProgressEvent>>,
    started: Instant,
) -> Result<SenderTransferOutcome, TransportError> {
    let transfer_id = transfer.transfer_id();
    let total_files = files_with_bitmaps.len() as u32;
    let max_streams = config
        .max_concurrent_streams
        .clamp(1, MAX_CONCURRENT_DATA_STREAMS);
    let stream_sem = Arc::new(Semaphore::new(max_streams));
    let buffer_budget = config
        .buffer_budget
        .clone()
        .unwrap_or_else(|| Arc::new(ChunkBufferBudget::new(MAX_BUFFERED_CHUNK_MEMORY)));

    // Two-stage cancellation separates halting disk reads (`stop_reading`) from QUIC RESET_STREAM
    // (`reset_streams`) so TransferCancel/TransferPause frames reach the receiver before data-stream reset.
    let stop_reading = ShutdownSignal::new();
    let reset_streams = ShutdownSignal::new();
    let reset_code = Arc::new(AtomicU32::new(0));

    let total_chunks: u64 = files_with_bitmaps
        .iter()
        .map(|(_, bm, _)| bm.chunk_count())
        .sum();
    let mut initial_ack_bytes: u64 = 0;
    let mut initial_ack_chunks: u64 = 0;
    let mut initial_completed_files: u32 = 0;
    let mut file_lookup = HashMap::with_capacity(files_with_bitmaps.len());
    let mut per_file_chunks: HashMap<FileId, u64> =
        HashMap::with_capacity(files_with_bitmaps.len());

    for (file, bm, status) in &files_with_bitmaps {
        file_lookup.insert(
            file.file_id,
            (
                file.metadata.relative_path.clone(),
                file.metadata.size_bytes,
            ),
        );
        let file_chunks = if *status == FileResumeStatus::Completed {
            initial_completed_files += 1;
            initial_ack_bytes = initial_ack_bytes.saturating_add(file.metadata.size_bytes);
            bm.chunk_count()
        } else {
            let geom = ChunkGeometry::new(file.metadata.size_bytes, chunk_size_bytes)?;
            initial_ack_bytes = initial_ack_bytes.saturating_add(bm.verified_bytes(&geom)?);
            bm.verified_count()
        };
        initial_ack_chunks = initial_ack_chunks.saturating_add(file_chunks);
        per_file_chunks.insert(file.file_id, file_chunks);
    }

    let connection_clone = connection.clone();
    let files_for_send = files_with_bitmaps.clone();
    let (send_activity_tx, mut send_activity_rx) = mpsc::channel::<()>(64);
    let (stream_done_tx, mut stream_done_rx) = oneshot::channel::<Result<(), TransportError>>();

    let mut stream_task = Some(tokio::spawn({
        let stop_c = stop_reading.clone();
        let reset_c = reset_streams.clone();
        let code_c = Arc::clone(&reset_code);
        let budget_c = Arc::clone(&buffer_budget);
        async move {
            let res = stream_all_missing_files(
                connection_clone,
                transfer_id,
                offer_digest,
                chunk_size_bytes,
                files_for_send,
                stream_sem,
                budget_c,
                stop_c,
                reset_c,
                code_c,
                send_activity_tx,
            )
            .await;
            let _ = stream_done_tx.send(res);
        }
    }));

    let mut last_ack_bytes = initial_ack_bytes;
    let mut last_ack_chunks = initial_ack_chunks;
    let mut completed_files = initial_completed_files;
    let mut finished_file_ids: HashSet<FileId> = files_with_bitmaps
        .iter()
        .filter(|(_, _, st)| *st == FileResumeStatus::Completed)
        .map(|(f, _, _)| f.file_id)
        .collect();
    let mut data_streams_finished = false;
    let mut data_stream_err: Option<TransportError> = None;
    let idle_timeout = config
        .limits
        .transfer_inactivity_timeout
        .max(config.limits.control_message_timeout);
    let mut last_sender_progress = Instant::now();

    let status_res: Result<SenderTransferStatus, TransportError> = async {
        loop {
            let progress_deadline = tokio::time::sleep_until(tokio::time::Instant::from_std(
                last_sender_progress + idle_timeout,
            ));

            tokio::select! {
                cmd_opt = async {
                    match &mut local_cmd_rx {
                        Some(rx) => rx.recv().await,
                        None => std::future::pending().await,
                    }
                }, if local_cmd_rx.is_some() => {
                    match cmd_opt {
                        Some(LocalControlCommand::Pause(reason)) => {
                            return ordered_sender_local_stop(
                                false,
                                reason,
                                codec,
                                &mut ctrl_send,
                                &mut ctrl_recv,
                                &mut transfer,
                                transfer_id,
                                total_files,
                                total_size_bytes,
                                &config.sender_state_dir,
                                &stop_reading,
                                &reset_streams,
                                &reset_code,
                                &mut stream_task,
                                &mut last_ack_bytes,
                                &mut last_ack_chunks,
                                total_chunks,
                            )
                            .await;
                        }
                        Some(LocalControlCommand::Cancel(reason)) => {
                            return ordered_sender_local_stop(
                                true,
                                reason,
                                codec,
                                &mut ctrl_send,
                                &mut ctrl_recv,
                                &mut transfer,
                                transfer_id,
                                total_files,
                                total_size_bytes,
                                &config.sender_state_dir,
                                &stop_reading,
                                &reset_streams,
                                &reset_code,
                                &mut stream_task,
                                &mut last_ack_bytes,
                                &mut last_ack_chunks,
                                total_chunks,
                            )
                            .await;
                        }
                        None => {
                            local_cmd_rx = None;
                        }
                    }
                }
                done_res = &mut stream_done_rx, if !data_streams_finished => {
                    data_streams_finished = true;
                    last_sender_progress = Instant::now();
                    if let Ok(Err(err)) = done_res {
                        if matches!(err, TransportError::SourceFileChanged(_)) {
                            let _ = transfer.fail(err.to_string(), false);
                            cleanup_sender_record(&config.sender_state_dir, transfer_id);
                            let fail_msg = ControlMessage::TransferFailure(TransferFailure {
                                transfer_id,
                                file_id: None,
                                code: ProtocolErrorCode::InvalidMetadata,
                                retryable: false,
                                message: truncate_diagnostic(&err.to_string()),
                            });
                            send_terminal_control_message(codec, &mut ctrl_send, &fail_msg).await;
                            return Err(err);
                        }
                        data_stream_err = Some(err);
                    }
                }
                Some(()) = send_activity_rx.recv() => {
                    last_sender_progress = Instant::now();
                }
                () = progress_deadline => {
                    return Err(TransportError::SessionTimeout {
                        stage: "TransferCompletion",
                        timeout: idle_timeout,
                    });
                }
                msg_res = codec.read_message(&mut ctrl_recv) => {
                    let msg = match msg_res {
                        Ok(m) => m,
                        Err(ProtocolError::UnexpectedEof) => {
                            if let Some(err) = data_stream_err.take() {
                                return Err(err);
                            }
                            return Err(TransportError::Protocol(ProtocolError::TruncatedStream(
                                "control stream closed before TransferComplete".into()
                            )));
                        }
                        Err(e) => {
                            if let Some(err) = data_stream_err.take() {
                                return Err(err);
                            }
                            return Err(TransportError::Protocol(e));
                        }
                    };

                    match msg {
                        ControlMessage::TransferProgress(p) => {
                            if p.transfer_id != transfer_id {
                                continue;
                            }
                            last_sender_progress = Instant::now();
                            last_ack_bytes = last_ack_bytes.max(p.total_transfer_verified_bytes);
                            let updated_file_chunks = per_file_chunks
                                .get(&p.file_id)
                                .copied()
                                .unwrap_or(0)
                                .max(p.verified_chunks);
                            per_file_chunks.insert(p.file_id, updated_file_chunks);
                            last_ack_chunks = per_file_chunks.values().sum();
                            if let Some((fname, fsize)) = file_lookup.get(&p.file_id) {
                                // Empty 0-byte files emit TransferProgress only after FinalizeFile succeeds.
                                if (*fsize == 0 || p.verified_bytes >= *fsize)
                                    && finished_file_ids.insert(p.file_id)
                                {
                                    completed_files = completed_files.saturating_add(1);
                                }
                                if let Some(ptx) = &progress_tx {
                                    let _ = ptx.try_send(TransferProgressEvent {
                                        transfer_id,
                                        file_id: p.file_id,
                                        filename: fname.clone(),
                                        total_files,
                                        completed_files,
                                        file_verified_bytes: p.verified_bytes,
                                        file_size_bytes: *fsize,
                                        overall: ProgressMetrics {
                                            verified_bytes: last_ack_bytes,
                                            total_bytes: total_size_bytes,
                                            verified_chunks: last_ack_chunks,
                                            total_chunks,
                                            elapsed: started.elapsed(),
                                        },
                                    });
                                }
                            }
                        }
                        ControlMessage::TransferComplete(c) => {
                            if c.transfer_id != transfer_id {
                                return Err(TransportError::TransferIdMismatch);
                            }
                            if c.verified_files != total_files || c.total_bytes_verified != total_size_bytes {
                                return Err(TransportError::Protocol(ProtocolError::InvalidMessage(
                                    format!(
                                        "TransferComplete counts ({} files, {} bytes) disagree with offer ({total_files} files, {total_size_bytes} bytes)",
                                        c.verified_files, c.total_bytes_verified
                                    )
                                )));
                            }
                            transfer.begin_verification()?;
                            transfer.complete()?;
                            last_ack_bytes = c.total_bytes_verified;
                            last_ack_chunks = total_chunks;
                            if let Some(ptx) = &progress_tx {
                                let last_fid = FileId::new(total_files.saturating_sub(1));
                                let (fname, fsize) = file_lookup
                                    .get(&last_fid)
                                    .cloned()
                                    .unwrap_or_else(|| (String::new(), 0));
                                let _ = ptx.try_send(TransferProgressEvent {
                                    transfer_id,
                                    file_id: last_fid,
                                    filename: fname,
                                    total_files,
                                    completed_files: total_files,
                                    file_verified_bytes: fsize,
                                    file_size_bytes: fsize,
                                    overall: ProgressMetrics {
                                        verified_bytes: total_size_bytes,
                                        total_bytes: total_size_bytes,
                                        verified_chunks: total_chunks,
                                        total_chunks,
                                        elapsed: started.elapsed(),
                                    },
                                });
                            }
                            let _ = ctrl_send.finish();
                            cleanup_sender_record(&config.sender_state_dir, transfer_id);
                            return Ok(SenderTransferStatus::Completed(c));
                        }
                        ControlMessage::TransferPause(p) => {
                            if p.transfer_id != transfer_id {
                                return Err(TransportError::TransferIdMismatch);
                            }
                            reset_code.store(QUIC_RESET_PAUSED, Ordering::Release);
                            transfer.pause()?;
                            let ack = ControlMessage::TransferPause(TransferPause {
                                transfer_id,
                                reason: p.reason.clone(),
                            });
                            let _ = codec.write_message(&mut ctrl_send, &ack).await;
                            let _ = ctrl_send.finish();
                            return Ok(SenderTransferStatus::Paused {
                                reason: p.reason,
                                acknowledged_bytes: last_ack_bytes,
                            });
                        }
                        ControlMessage::TransferCancel(c) => {
                            if c.transfer_id != transfer_id {
                                return Err(TransportError::TransferIdMismatch);
                            }
                            reset_code.store(QUIC_RESET_CANCELLED, Ordering::Release);
                            transfer.cancel(c.reason.clone())?;
                            let ack = ControlMessage::TransferCancel(TransferCancel {
                                transfer_id,
                                reason: c.reason.clone(),
                            });
                            let _ = codec.write_message(&mut ctrl_send, &ack).await;
                            let _ = ctrl_send.finish();
                            cleanup_sender_record(&config.sender_state_dir, transfer_id);
                            return Ok(SenderTransferStatus::Cancelled { reason: c.reason });
                        }
                        ControlMessage::TransferFailure(f) => {
                            if f.transfer_id != transfer_id {
                                return Err(TransportError::TransferIdMismatch);
                            }
                            let _ = transfer.fail(f.message.clone(), f.retryable);
                            if !f.retryable {
                                cleanup_sender_record(&config.sender_state_dir, transfer_id);
                            }
                            return Err(TransportError::TransferFailed {
                                code: format!("{:?}", f.code),
                                retryable: f.retryable,
                                message: f.message,
                            });
                        }
                        ControlMessage::Error(e) => {
                            let _ = transfer.fail(e.message.clone(), false);
                            return Err(TransportError::RemoteProtocolError {
                                code: format!("{:?}", e.code),
                                message: e.message,
                            });
                        }
                        ControlMessage::Ping(ping) => {
                            let _ = codec.write_message(&mut ctrl_send, &ControlMessage::Pong(Pong {
                                nonce: ping.nonce,
                                timestamp_ms: ping.timestamp_ms,
                            })).await;
                        }
                        ControlMessage::Pong(_) => {}
                        other => {
                            return Err(TransportError::UnexpectedControlMessage {
                                expected: "TransferProgress or TransferComplete",
                                actual: other.kind(),
                            });
                        }
                    }
                }
            }
        }
    }
    .await;

    stop_and_drain_sender_streams(&stop_reading, &reset_streams, &mut stream_task).await;

    let status = status_res?;
    let elapsed = started.elapsed();
    let files_only: Vec<PreparedSourceFile> =
        files_with_bitmaps.into_iter().map(|(f, _, _)| f).collect();
    Ok(SenderTransferOutcome {
        transfer_id,
        peer_device,
        negotiated,
        canonical_offer_digest: offer_digest,
        chunk_size_bytes,
        files: files_only,
        transfer,
        status,
        duration: elapsed,
        progress: ProgressMetrics {
            verified_bytes: last_ack_bytes,
            total_bytes: total_size_bytes,
            verified_chunks: last_ack_chunks,
            total_chunks,
            elapsed,
        },
    })
}

async fn stop_and_drain_sender_streams(
    stop_reading: &ShutdownSignal,
    reset_streams: &ShutdownSignal,
    stream_task: &mut Option<tokio::task::JoinHandle<()>>,
) {
    stop_reading.cancel();
    reset_streams.cancel();
    if let Some(mut handle) = stream_task.take() {
        if tokio::time::timeout(Duration::from_secs(2), &mut handle)
            .await
            .is_err()
        {
            handle.abort();
            let _ = handle.await;
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn ordered_sender_local_stop(
    is_cancel: bool,
    reason: Option<String>,
    codec: &FrameCodec,
    ctrl_send: &mut quinn::SendStream,
    ctrl_recv: &mut quinn::RecvStream,
    transfer: &mut Transfer,
    transfer_id: TransferId,
    total_files: u32,
    total_size_bytes: u64,
    sender_state_dir: &Option<std::path::PathBuf>,
    stop_reading: &ShutdownSignal,
    reset_streams: &ShutdownSignal,
    reset_code: &Arc<AtomicU32>,
    stream_task: &mut Option<tokio::task::JoinHandle<()>>,
    last_ack_bytes: &mut u64,
    last_ack_chunks: &mut u64,
    total_chunks: u64,
) -> Result<SenderTransferStatus, TransportError> {
    stop_reading.cancel();
    reset_code.store(
        if is_cancel {
            QUIC_RESET_CANCELLED
        } else {
            QUIC_RESET_PAUSED
        },
        Ordering::Release,
    );

    let msg = if is_cancel {
        ControlMessage::TransferCancel(TransferCancel {
            transfer_id,
            reason: reason.clone(),
        })
    } else {
        ControlMessage::TransferPause(TransferPause {
            transfer_id,
            reason: reason.clone(),
        })
    };
    let wrote_ok = codec.write_message(ctrl_send, &msg).await.is_ok();
    let _ = ctrl_send.finish();

    if wrote_ok {
        let deadline = tokio::time::Instant::now() + CONTROL_ACK_TIMEOUT;
        loop {
            let now = tokio::time::Instant::now();
            if now >= deadline {
                break;
            }
            let remaining = deadline - now;
            match tokio::time::timeout(remaining, codec.read_message(ctrl_recv)).await {
                Ok(Ok(ControlMessage::TransferProgress(p))) => {
                    if p.transfer_id == transfer_id {
                        *last_ack_bytes = (*last_ack_bytes).max(p.total_transfer_verified_bytes);
                    }
                }
                Ok(Ok(ControlMessage::Ping(_))) | Ok(Ok(ControlMessage::Pong(_))) => {}
                Ok(Ok(ControlMessage::TransferComplete(c))) => {
                    if c.transfer_id == transfer_id
                        && c.verified_files == total_files
                        && c.total_bytes_verified == total_size_bytes
                    {
                        stop_and_drain_sender_streams(stop_reading, reset_streams, stream_task)
                            .await;
                        transfer.begin_verification()?;
                        transfer.complete()?;
                        *last_ack_bytes = c.total_bytes_verified;
                        *last_ack_chunks = total_chunks;
                        cleanup_sender_record(sender_state_dir, transfer_id);
                        return Ok(SenderTransferStatus::Completed(c));
                    }
                    break;
                }
                Ok(Ok(ControlMessage::TransferCancel(c))) if c.transfer_id == transfer_id => {
                    stop_and_drain_sender_streams(stop_reading, reset_streams, stream_task).await;
                    transfer.cancel(c.reason.clone())?;
                    cleanup_sender_record(sender_state_dir, transfer_id);
                    return Ok(SenderTransferStatus::Cancelled { reason: c.reason });
                }
                Ok(Ok(ControlMessage::TransferPause(p))) if p.transfer_id == transfer_id => {
                    if is_cancel {
                        continue;
                    }
                    stop_and_drain_sender_streams(stop_reading, reset_streams, stream_task).await;
                    transfer.pause()?;
                    return Ok(SenderTransferStatus::Paused {
                        reason: p.reason.or(reason),
                        acknowledged_bytes: *last_ack_bytes,
                    });
                }
                Ok(Ok(_)) | Ok(Err(_)) | Err(_) => break,
            }
        }
    }

    stop_and_drain_sender_streams(stop_reading, reset_streams, stream_task).await;
    if is_cancel {
        transfer.cancel(reason.clone())?;
        cleanup_sender_record(sender_state_dir, transfer_id);
        Ok(SenderTransferStatus::Cancelled { reason })
    } else {
        transfer.pause()?;
        Ok(SenderTransferStatus::Paused {
            reason,
            acknowledged_bytes: *last_ack_bytes,
        })
    }
}

#[allow(clippy::too_many_arguments)]
async fn stream_all_missing_files(
    connection: quinn::Connection,
    transfer_id: TransferId,
    offer_digest: [u8; 32],
    chunk_size_bytes: u32,
    files: Vec<(PreparedSourceFile, ChunkBitmap, FileResumeStatus)>,
    stream_sem: Arc<Semaphore>,
    buffer_budget: Arc<ChunkBufferBudget>,
    stop_reading: ShutdownSignal,
    reset_streams: ShutdownSignal,
    reset_code: Arc<AtomicU32>,
    send_activity_tx: mpsc::Sender<()>,
) -> Result<(), TransportError> {
    let mut join_set: JoinSet<Result<(), TransportError>> = JoinSet::new();

    for (file, bitmap, status) in files {
        if status == FileResumeStatus::Completed || stop_reading.is_cancelled() {
            continue;
        }
        let permit = tokio::select! {
            res = stream_sem.clone().acquire_owned() => {
                res.map_err(|_| TransportError::Cancelled)?
            }
            () = wait_cancelled(&stop_reading) => {
                break;
            }
            () = wait_cancelled(&reset_streams) => {
                break;
            }
        };

        while let Some(joined) = join_set.try_join_next() {
            match joined {
                Ok(Ok(())) => {}
                Ok(Err(e)) => {
                    stop_reading.cancel();
                    reset_streams.cancel();
                    join_set.abort_all();
                    return Err(e);
                }
                Err(_) => {
                    stop_reading.cancel();
                    reset_streams.cancel();
                    join_set.abort_all();
                    return Err(TransportError::Cancelled);
                }
            }
        }

        let conn = connection.clone();
        let budget_c = Arc::clone(&buffer_budget);
        let stop_c = stop_reading.clone();
        let reset_c = reset_streams.clone();
        let code_c = Arc::clone(&reset_code);
        let act_c = send_activity_tx.clone();
        join_set.spawn(async move {
            let _permit = permit;
            stream_single_file(
                conn,
                transfer_id,
                offer_digest,
                chunk_size_bytes,
                file,
                bitmap,
                budget_c,
                stop_c,
                reset_c,
                code_c,
                act_c,
            )
            .await
        });
    }

    while let Some(joined) = join_set.join_next().await {
        match joined {
            Ok(Ok(())) => {}
            Ok(Err(e)) => {
                stop_reading.cancel();
                reset_streams.cancel();
                join_set.abort_all();
                return Err(e);
            }
            Err(_) => {
                stop_reading.cancel();
                reset_streams.cancel();
                join_set.abort_all();
                return Err(TransportError::Cancelled);
            }
        }
    }

    Ok(())
}

/// Streams missing chunks of one file over a single QUIC unidirectional stream using
/// global [`ChunkBufferBudget`]-accounted recycled chunk buffers.
#[allow(clippy::too_many_arguments)]
async fn stream_single_file(
    connection: quinn::Connection,
    transfer_id: TransferId,
    offer_digest: [u8; 32],
    chunk_size_bytes: u32,
    file: PreparedSourceFile,
    bitmap: ChunkBitmap,
    buffer_budget: Arc<ChunkBufferBudget>,
    stop_reading: ShutdownSignal,
    reset_streams: ShutdownSignal,
    reset_code: Arc<AtomicU32>,
    send_activity_tx: mpsc::Sender<()>,
) -> Result<(), TransportError> {
    let file_id = file.file_id;
    let geom = ChunkGeometry::new(file.metadata.size_bytes, chunk_size_bytes)?;

    let mut send = connection.open_uni().await?;
    let header = FileStreamHeader {
        transfer_id,
        canonical_offer_digest: offer_digest,
        file_id,
        chunk_size_bytes,
        flags: 0,
    };
    header.write_to(&mut send).await?;

    if file.metadata.size_bytes == 0 {
        let trailer = StreamTrailer {
            transfer_id,
            file_id,
            chunks_sent: 0,
        };
        trailer.write_to(&mut send).await?;
        let _ = send_activity_tx.try_send(());
        send.finish()?;
        let _ = send.stopped().await;
        return Ok(());
    }

    let buf_cap = (chunk_size_bytes as usize).min(file.metadata.size_bytes as usize);
    let lease1 = tokio::select! {
        res = buffer_budget.acquire(buf_cap, &reset_streams) => res?,
        () = wait_cancelled(&stop_reading) => {
            wait_cancelled(&reset_streams).await;
            let _ = send.reset(reset_code.load(Ordering::Acquire).into());
            return Err(TransportError::Cancelled);
        }
    };
    let opt_lease2 = buffer_budget.try_acquire(buf_cap);
    let cap_count = if opt_lease2.is_some() { 2 } else { 1 };

    let (empty_tx, empty_rx) = mpsc::channel::<BudgetedChunkBuf>(cap_count);
    let (full_tx, mut full_rx) = mpsc::channel::<(ChunkFrameHeader, BudgetedChunkBuf)>(cap_count);
    let _ = empty_tx.try_send(BudgetedChunkBuf::new(buf_cap, lease1));
    if let Some(lease2) = opt_lease2 {
        let _ = empty_tx.try_send(BudgetedChunkBuf::new(buf_cap, lease2));
    }

    let expected_size = file.metadata.size_bytes;
    let expected_mtime = file.snapshot_mtime_unix_ns;
    let source_path = file.source_path.clone();
    let reader_stop = stop_reading.clone();
    let reader_reset = reset_streams.clone();

    let reader_handle = tokio::task::spawn_blocking(move || {
        read_missing_chunks_blocking(
            &source_path,
            transfer_id,
            file_id,
            geom,
            bitmap,
            expected_size,
            expected_mtime,
            empty_rx,
            full_tx,
            reader_stop,
            reader_reset,
        )
    });

    let mut chunks_sent: u64 = 0;
    let mut aborted_before_eof = false;
    loop {
        tokio::select! {
            () = wait_cancelled(&reset_streams) => {
                drop(full_rx);
                drop(empty_tx);
                let _ = reader_handle.await;
                let _ = send.reset(reset_code.load(Ordering::Acquire).into());
                return Err(TransportError::Cancelled);
            }
            item = full_rx.recv() => {
                match item {
                    Some((chunk_hdr, buf)) => {
                        if stop_reading.is_cancelled() {
                            aborted_before_eof = true;
                            break;
                        }
                        write_chunk_frame(&mut send, &chunk_hdr, &buf.data).await?;
                        let _ = send_activity_tx.try_send(());
                        chunks_sent += 1;
                        let _ = empty_tx.send(buf).await;
                    }
                    None => break,
                }
            }
        }
    }

    drop(full_rx);
    drop(empty_tx);

    let reader_res = reader_handle
        .await
        .map_err(|e| TransportError::SourceFileChanged(format!("disk reader failed: {e}")))?;

    if aborted_before_eof || stop_reading.is_cancelled() {
        wait_cancelled(&reset_streams).await;
        let _ = send.reset(reset_code.load(Ordering::Acquire).into());
        return Err(TransportError::Cancelled);
    }

    reader_res?;

    let trailer = StreamTrailer {
        transfer_id,
        file_id,
        chunks_sent,
    };
    trailer.write_to(&mut send).await?;
    send.finish()?;
    let _ = send.stopped().await;

    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn read_missing_chunks_blocking(
    source_path: &std::path::Path,
    transfer_id: TransferId,
    file_id: FileId,
    geom: ChunkGeometry,
    bitmap: ChunkBitmap,
    expected_size: u64,
    expected_mtime: Option<u128>,
    mut empty_rx: mpsc::Receiver<BudgetedChunkBuf>,
    full_tx: mpsc::Sender<(ChunkFrameHeader, BudgetedChunkBuf)>,
    stop_reading: ShutdownSignal,
    reset_streams: ShutdownSignal,
) -> Result<(), TransportError> {
    let mut file = File::open(source_path).map_err(|e| {
        TransportError::SourceFileChanged(format!("{}: {e}", source_path.display()))
    })?;
    let meta = file.metadata().map_err(|e| {
        TransportError::SourceFileChanged(format!("{}: {e}", source_path.display()))
    })?;
    let actual_mtime = meta.modified().ok().and_then(|t| {
        t.duration_since(std::time::UNIX_EPOCH)
            .ok()
            .map(|d| d.as_nanos())
    });
    if meta.len() != expected_size || (expected_mtime.is_some() && actual_mtime != expected_mtime) {
        return Err(TransportError::SourceFileChanged(format!(
            "'{}' size or timestamp changed before streaming",
            source_path.display()
        )));
    }

    for chunk_index in bitmap.iter_missing() {
        if stop_reading.is_cancelled() || reset_streams.is_cancelled() {
            return Err(TransportError::Cancelled);
        }
        let Some(mut buf) = empty_rx.blocking_recv() else {
            return Err(TransportError::Cancelled);
        };
        if stop_reading.is_cancelled() || reset_streams.is_cancelled() {
            return Err(TransportError::Cancelled);
        }
        let offset_bytes = geom.chunk_offset(chunk_index)?;
        let expected_len = geom.expected_chunk_len(chunk_index)?;
        buf.data.resize(expected_len as usize, 0);

        file.seek(SeekFrom::Start(offset_bytes))?;
        file.read_exact(&mut buf.data).map_err(|e| {
            TransportError::SourceFileChanged(format!(
                "failed reading '{}' chunk {chunk_index}: {e}",
                source_path.display()
            ))
        })?;

        let chunk_blake3 = *blake3::hash(&buf.data).as_bytes();
        let hdr = ChunkFrameHeader {
            transfer_id,
            file_id,
            chunk_index,
            offset_bytes,
            payload_len: expected_len,
            chunk_blake3,
        };
        if full_tx.blocking_send((hdr, buf)).is_err() {
            return Err(TransportError::Cancelled);
        }
    }

    let end_meta = file.metadata()?;
    let end_mtime = end_meta.modified().ok().and_then(|t| {
        t.duration_since(std::time::UNIX_EPOCH)
            .ok()
            .map(|d| d.as_nanos())
    });
    if end_meta.len() != expected_size || (expected_mtime.is_some() && end_mtime != expected_mtime)
    {
        return Err(TransportError::SourceFileChanged(format!(
            "'{}' changed during transmission",
            source_path.display()
        )));
    }

    Ok(())
}

// ---------------------------------------------------------------------------
// RECEIVER IMPLEMENTATION (Milestones 2D, 2E, 2F)
// ---------------------------------------------------------------------------

enum StorageActorCmd {
    WriteChunk {
        file_id: FileId,
        chunk_index: u64,
        offset_bytes: u64,
        chunk_blake3: [u8; 32],
        payload: BudgetedChunkBuf,
        recycle_tx: mpsc::Sender<BudgetedChunkBuf>,
        reply: oneshot::Sender<Result<(), StorageError>>,
    },
    FinishFile {
        file_id: FileId,
        reply: oneshot::Sender<Result<DurableProgressSnapshot, StorageError>>,
    },
    FinalizeTransfer {
        reply: oneshot::Sender<Result<Vec<FinalizedFileInfo>, StorageError>>,
    },
    PauseAndPersist {
        reply: oneshot::Sender<Result<(), StorageError>>,
    },
    CancelAndCleanup {
        reply: oneshot::Sender<Result<(), StorageError>>,
    },
}

struct FileDispatchState {
    geometry: ChunkGeometry,
    initial_bitmap: ChunkBitmap,
    size_bytes: u64,
    filename: String,
    status: FileSlotState,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FileSlotState {
    Pending,
    InFlight,
    Completed,
}

/// Executes the Phase 2 receiver control + multi-stream file reception session on an
/// admission-guarded connection (`ManagedPeerSession`).
#[allow(clippy::too_many_arguments)]
pub(crate) async fn handle_receiver_transfer<F, Fut>(
    connection: &quinn::Connection,
    codec: &FrameCodec,
    admission: &AdmissionController,
    local_device: &DeviceInfo,
    local_capabilities: &PeerCapabilities,
    local_version: ProtocolVersion,
    peer_device_id: DeviceId,
    limits: SessionLimits,
    storage_mgr: &Arc<StorageManager>,
    mut shutdown_rx: watch::Receiver<bool>,
    approve: F,
    mut local_cmd_rx: Option<mpsc::Receiver<LocalControlCommand>>,
    progress_tx: Option<mpsc::Sender<TransferProgressEvent>>,
) -> Result<ReceiverTransferOutcome, TransportError>
where
    F: FnOnce(DeviceInfo, TransferOffer) -> Fut,
    Fut: std::future::Future<Output = Result<(), Option<String>>>,
{
    let (mut ctrl_send, mut ctrl_recv) = read_with_deadline_and_cancel(
        limits.client_hello_timeout,
        "AcceptControlStream",
        &mut shutdown_rx,
        connection.accept_bi(),
    )
    .await?
    .map_err(TransportError::Connection)?;

    let ctx = ServerHandshakeCtx {
        codec,
        local_device,
        local_capabilities,
        local_version,
        peer_device_id,
        limits,
    };
    let (peer_device, negotiated, _) =
        server_control_handshake(&ctx, &mut shutdown_rx, &mut ctrl_send, &mut ctrl_recv).await?;

    if !negotiated
        .agreed_features
        .contains(&ProtocolFeature::ChunkedTransferV1)
    {
        let err_msg = ControlMessage::Error(ProtocolErrorMessage {
            code: ProtocolErrorCode::UnsupportedCapability,
            message: "ChunkedTransferV1 must be negotiated for Phase 2 transfers".to_string(),
        });
        send_terminal_control_message(codec, &mut ctrl_send, &err_msg).await;
        return Err(TransportError::Core(
            CoreError::UnsupportedMandatoryCapability(
                ProtocolFeature::ChunkedTransferV1.to_string(),
            ),
        ));
    }

    let first_msg = match read_with_deadline_and_cancel(
        limits.control_message_timeout,
        "TransferOfferOrResume",
        &mut shutdown_rx,
        codec.read_message(&mut ctrl_recv),
    )
    .await
    {
        Ok(Ok(m)) => m,
        Ok(Err(e)) => {
            let err_msg = ControlMessage::Error(ProtocolErrorMessage {
                code: ProtocolErrorCode::InvalidMetadata,
                message: e.to_string(),
            });
            send_terminal_control_message(codec, &mut ctrl_send, &err_msg).await;
            return Err(TransportError::Protocol(e));
        }
        Err(timeout_or_cancel) => {
            let err_msg = ControlMessage::Error(ProtocolErrorMessage {
                code: ProtocolErrorCode::SessionTimeout,
                message: timeout_or_cancel.to_string(),
            });
            send_terminal_control_message(codec, &mut ctrl_send, &err_msg).await;
            return Err(timeout_or_cancel);
        }
    };

    let started = Instant::now();
    let (
        mut transfer,
        storage_session,
        offer_digest,
        chunk_size_bytes,
        resumed,
        _transfer_permit,
        completed_on_resume,
    ) = match first_msg {
        ControlMessage::TransferOffer(offer) => {
            if offer.sender_device_id != peer_device_id {
                let err_msg = ControlMessage::Error(ProtocolErrorMessage {
                    code: ProtocolErrorCode::IdentityMismatch,
                    message: "TransferOffer sender_device_id mismatches TLS cert".to_string(),
                });
                send_terminal_control_message(codec, &mut ctrl_send, &err_msg).await;
                return Err(TransportError::IdentityMismatch {
                    tls_id: peer_device_id,
                    claimed_id: offer.sender_device_id,
                });
            }
            if offer.files.len() > negotiated.max_files_per_transfer as usize
                || offer.total_size_bytes > negotiated.max_total_transfer_bytes
                || offer
                    .files
                    .iter()
                    .any(|f| f.size_bytes > negotiated.max_file_size_bytes)
            {
                let err_msg = ControlMessage::Error(ProtocolErrorMessage {
                    code: ProtocolErrorCode::InvalidMetadata,
                    message: "TransferOffer exceeds negotiated limits".to_string(),
                });
                send_terminal_control_message(codec, &mut ctrl_send, &err_msg).await;
                return Err(TransportError::Core(CoreError::InvalidOffer(
                    "offer exceeds negotiated limits".to_string(),
                )));
            }

            for f in &offer.files {
                if let Err(e) = validate_flat_filename(&f.relative_path) {
                    let err_msg = ControlMessage::Error(ProtocolErrorMessage {
                        code: ProtocolErrorCode::InvalidMetadata,
                        message: e.to_string(),
                    });
                    send_terminal_control_message(codec, &mut ctrl_send, &err_msg).await;
                    return Err(TransportError::Core(e));
                }
                if f.blake3_hash.is_none() {
                    let err_msg = ControlMessage::Error(ProtocolErrorMessage {
                        code: ProtocolErrorCode::InvalidMetadata,
                        message: "Phase 2 transfer requires whole-file BLAKE3 hashes".to_string(),
                    });
                    send_terminal_control_message(codec, &mut ctrl_send, &err_msg).await;
                    return Err(TransportError::Storage(StorageError::OfferValidation(
                        "missing whole-file BLAKE3 digest in Phase 2 offer".into(),
                    )));
                }
            }

            let accepted_chunk_size = offer
                .preferred_chunk_size_bytes
                .unwrap_or(storage_mgr.config().limits.default_chunk_size_bytes)
                .clamp(
                    negotiated.min_chunk_size_bytes,
                    negotiated.max_chunk_size_bytes,
                );
            validate_chunk_size(accepted_chunk_size)?;

            // Acquire pending approval permit separately so unapproved offers NEVER consume
            // active transfer capacity while waiting on interactive prompts.
            let pending_approval_permit: OwnedSemaphorePermit =
                match admission.try_acquire_pending_approval() {
                    Ok(p) => p,
                    Err(err) => {
                        let err_msg = ControlMessage::Error(ProtocolErrorMessage {
                            code: ProtocolErrorCode::ResourceExhausted,
                            message: err.to_string(),
                        });
                        send_terminal_control_message(codec, &mut ctrl_send, &err_msg).await;
                        return Err(err);
                    }
                };

            // Atomically reserve pending staging quota BEFORE approval so concurrent offers
            // cannot double-spend staging quotas; dropped automatically on reject/timeout.
            let mgr_pre = Arc::clone(storage_mgr);
            let tid_pre = offer.transfer_id;
            let files_pre = offer.files.clone();
            let total_pre = offer.total_size_bytes;
            let preflight_res = tokio::task::spawn_blocking(move || {
                mgr_pre.preflight_and_reserve_offer(
                    tid_pre,
                    peer_device_id,
                    &files_pre,
                    total_pre,
                    accepted_chunk_size,
                )
            })
            .await
            .map_err(|e| TransportError::Storage(StorageError::OfferValidation(e.to_string())))?;
            let quota_guard: PendingQuotaGuard = match preflight_res {
                Ok(g) => g,
                Err(storage_err) => {
                    let code = match &storage_err {
                        StorageError::StagingQuotaExceeded { .. } => {
                            ProtocolErrorCode::ResourceExhausted
                        }
                        _ => ProtocolErrorCode::StorageError,
                    };
                    let fail_msg = ControlMessage::TransferFailure(TransferFailure {
                        transfer_id: offer.transfer_id,
                        file_id: None,
                        code,
                        retryable: false,
                        message: truncate_diagnostic(&storage_err.to_string()),
                    });
                    send_terminal_control_message(codec, &mut ctrl_send, &fail_msg).await;
                    return Err(TransportError::Storage(storage_err));
                }
            };

            let offer_digest = offer.canonical_digest(negotiated.version)?;
            let mut transfer = Transfer::new(
                offer.transfer_id,
                TransferRole::Receiver,
                peer_device_id,
                negotiated.version,
                offer_digest,
            );
            transfer.mark_awaiting_approval()?;

            let approval_res = tokio::select! {
                _ = shutdown_rx.changed() => {
                    let _ = transfer.cancel(Some("Receiver shutting down".to_string()));
                    let reject = ControlMessage::TransferReject(TransferReject {
                        transfer_id: offer.transfer_id,
                        reason: Some("Receiver shutting down".to_string()),
                    });
                    send_terminal_control_message(codec, &mut ctrl_send, &reject).await;
                    return Err(TransportError::Cancelled);
                }
                res = tokio::time::timeout(limits.approval_timeout, approve(peer_device.clone(), offer.clone())) => {
                    match res {
                        Ok(d) => d,
                        Err(_) => {
                            let _ = transfer.fail("Approval timed out", false);
                            let reject = ControlMessage::TransferReject(TransferReject {
                                transfer_id: offer.transfer_id,
                                reason: Some(format!("Approval timed out after {:?}", limits.approval_timeout)),
                            });
                            send_terminal_control_message(codec, &mut ctrl_send, &reject).await;
                            return Err(TransportError::ApprovalTimeout {
                                timeout: limits.approval_timeout,
                            });
                        }
                    }
                }
            };

            if let Err(reason) = approval_res {
                drop(quota_guard);
                drop(pending_approval_permit);
                transfer.reject(reason.clone())?;
                let reject = ControlMessage::TransferReject(TransferReject {
                    transfer_id: offer.transfer_id,
                    reason,
                });
                send_terminal_control_message(codec, &mut ctrl_send, &reject).await;
                return Ok(ReceiverTransferOutcome {
                    peer_tls_id: peer_device_id,
                    peer_device,
                    negotiated,
                    transfer_id: offer.transfer_id,
                    canonical_offer_digest: offer_digest,
                    chunk_size_bytes: accepted_chunk_size,
                    finalized_files: Vec::new(),
                    transfer,
                    resumed: false,
                    duration: started.elapsed(),
                });
            }

            // Acquire active transfer capacity ONLY AFTER approval succeeds!
            let transfer_permit: OwnedSemaphorePermit = match admission.try_acquire_transfer() {
                Ok(p) => p,
                Err(err) => {
                    drop(quota_guard);
                    drop(pending_approval_permit);
                    let _ = transfer.fail(err.to_string(), true);
                    let fail_msg = ControlMessage::TransferFailure(TransferFailure {
                        transfer_id: offer.transfer_id,
                        file_id: None,
                        code: ProtocolErrorCode::ResourceExhausted,
                        retryable: true,
                        message: truncate_diagnostic(&err.to_string()),
                    });
                    send_terminal_control_message(codec, &mut ctrl_send, &fail_msg).await;
                    return Err(err);
                }
            };

            let mgr = Arc::clone(storage_mgr);
            let files_clone = offer.files.clone();
            let total_size = offer.total_size_bytes;
            let tid = offer.transfer_id;
            let ver = negotiated.version;
            let storage_res = tokio::task::spawn_blocking(move || {
                mgr.create_transfer_session_with_reservation(
                    tid,
                    peer_device_id,
                    ver,
                    &files_clone,
                    total_size,
                    accepted_chunk_size,
                    Some(quota_guard),
                )
            })
            .await
            .map_err(|e| TransportError::Storage(StorageError::CommitFailed(e.to_string())))?;

            let storage_session = match storage_res {
                Ok(s) => s,
                Err(storage_err) => {
                    drop(pending_approval_permit);
                    drop(transfer_permit);
                    let _ = transfer.fail(storage_err.to_string(), false);
                    let fail_msg = ControlMessage::TransferFailure(TransferFailure {
                        transfer_id: offer.transfer_id,
                        file_id: None,
                        code: ProtocolErrorCode::StorageError,
                        retryable: false,
                        message: truncate_diagnostic(&storage_err.to_string()),
                    });
                    send_terminal_control_message(codec, &mut ctrl_send, &fail_msg).await;
                    return Err(TransportError::Storage(storage_err));
                }
            };

            transfer.accept()?;
            codec
                .write_message(
                    &mut ctrl_send,
                    &ControlMessage::TransferAccept(TransferAccept {
                        transfer_id: offer.transfer_id,
                        chunk_size_bytes: accepted_chunk_size,
                    }),
                )
                .await?;
            transfer.start_transfer()?;
            drop(pending_approval_permit);

            (
                transfer,
                storage_session,
                offer_digest,
                accepted_chunk_size,
                false,
                transfer_permit,
                HashSet::new(),
            )
        }
        ControlMessage::TransferResumeRequest(req) => {
            if !negotiated
                .agreed_features
                .contains(&ProtocolFeature::ResumeBitmapV1)
            {
                let err_msg = ControlMessage::Error(ProtocolErrorMessage {
                    code: ProtocolErrorCode::UnsupportedCapability,
                    message: "ResumeBitmapV1 not negotiated".to_string(),
                });
                send_terminal_control_message(codec, &mut ctrl_send, &err_msg).await;
                return Err(TransportError::Core(
                    CoreError::UnsupportedMandatoryCapability(
                        ProtocolFeature::ResumeBitmapV1.to_string(),
                    ),
                ));
            }
            if req.sender_device_id != peer_device_id {
                let err_msg = ControlMessage::Error(ProtocolErrorMessage {
                    code: ProtocolErrorCode::IdentityMismatch,
                    message: "TransferResumeRequest sender_device_id mismatches TLS cert"
                        .to_string(),
                });
                send_terminal_control_message(codec, &mut ctrl_send, &err_msg).await;
                return Err(TransportError::IdentityMismatch {
                    tls_id: peer_device_id,
                    claimed_id: req.sender_device_id,
                });
            }

            let transfer_permit: OwnedSemaphorePermit = match admission.try_acquire_transfer() {
                Ok(p) => p,
                Err(err) => {
                    let err_msg = ControlMessage::Error(ProtocolErrorMessage {
                        code: ProtocolErrorCode::ResourceExhausted,
                        message: err.to_string(),
                    });
                    send_terminal_control_message(codec, &mut ctrl_send, &err_msg).await;
                    return Err(err);
                }
            };

            let mgr = Arc::clone(storage_mgr);
            let tid = req.transfer_id;
            let digest = req.canonical_offer_digest;
            let pver = req.protocol_version;
            let mut inspect_res = Err(StorageError::TransferLocked(tid));
            for attempt in 0..10 {
                let mgr_c = Arc::clone(&mgr);
                inspect_res = tokio::task::spawn_blocking(move || {
                    mgr_c.open_for_resume(tid, peer_device_id, digest, pver)
                })
                .await
                .map_err(|e| {
                    TransportError::Storage(StorageError::ResumeMismatch(e.to_string()))
                })?;
                if !matches!(inspect_res, Err(StorageError::TransferLocked(_))) || attempt == 9 {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }

            let storage_session = match inspect_res {
                Ok(ResumeInspection::Ready(s)) => *s,
                Ok(ResumeInspection::Rejected { reason, .. }) => {
                    drop(transfer_permit);
                    let reject_resp =
                        ControlMessage::TransferResumeResponse(TransferResumeResponse {
                            transfer_id: req.transfer_id,
                            canonical_offer_digest: req.canonical_offer_digest,
                            resumable: false,
                            chunk_size_bytes: None,
                            files: Vec::new(),
                            reason: Some(truncate_diagnostic(&reason)),
                        });
                    send_terminal_control_message(codec, &mut ctrl_send, &reject_resp).await;
                    return Err(TransportError::TransferFailed {
                        code: "ResumeRejected".to_string(),
                        retryable: false,
                        message: reason,
                    });
                }
                Err(storage_err) => {
                    drop(transfer_permit);
                    let err_msg = ControlMessage::Error(ProtocolErrorMessage {
                        code: ProtocolErrorCode::StorageError,
                        message: truncate_diagnostic(&storage_err.to_string()),
                    });
                    send_terminal_control_message(codec, &mut ctrl_send, &err_msg).await;
                    return Err(TransportError::Storage(storage_err));
                }
            };

            let chunk_size = storage_session.manifest().chunk_size_bytes;
            let resume_states = storage_session.resume_states()?;
            let completed_on_resume: HashSet<FileId> = resume_states
                .iter()
                .filter(|r| r.status == FileResumeStatus::Completed)
                .map(|r| r.file_id)
                .collect();
            let mut transfer = Transfer::new(
                req.transfer_id,
                TransferRole::Receiver,
                peer_device_id,
                req.protocol_version,
                req.canonical_offer_digest,
            );
            transfer.mark_awaiting_approval()?;
            transfer.accept()?;
            transfer.start_transfer()?;
            transfer.pause()?;
            transfer.resume()?;

            let ok_resp = ControlMessage::TransferResumeResponse(TransferResumeResponse {
                transfer_id: req.transfer_id,
                canonical_offer_digest: req.canonical_offer_digest,
                resumable: true,
                chunk_size_bytes: Some(chunk_size),
                files: resume_states,
                reason: None,
            });
            codec.write_message(&mut ctrl_send, &ok_resp).await?;

            (
                transfer,
                storage_session,
                req.canonical_offer_digest,
                chunk_size,
                true,
                transfer_permit,
                completed_on_resume,
            )
        }
        other => {
            let err_msg = ControlMessage::Error(ProtocolErrorMessage {
                code: ProtocolErrorCode::UnexpectedMessage,
                message: format!(
                    "expected TransferOffer or TransferResumeRequest, got {}",
                    other.kind()
                ),
            });
            send_terminal_control_message(codec, &mut ctrl_send, &err_msg).await;
            return Err(TransportError::UnexpectedControlMessage {
                expected: "TransferOffer or TransferResumeRequest",
                actual: other.kind(),
            });
        }
    };

    let transfer_id = transfer.transfer_id();
    let total_files = storage_session.manifest().files.len() as u32;
    let total_size_bytes = storage_session.manifest().total_size_bytes;

    let mut dispatch_map = HashMap::with_capacity(storage_session.manifest().files.len());
    let mut total_chunks: u64 = 0;
    let mut incomplete_files: usize = 0;

    for entry in &storage_session.manifest().files {
        let geom = storage_session.file_geometry(entry.file_id)?;
        let bm = storage_session.file_bitmap(entry.file_id)?.clone();
        total_chunks = total_chunks.saturating_add(geom.chunk_count());
        let is_done = entry.status == meshdrop_storage::FileCommitStatus::Finalized
            || completed_on_resume.contains(&entry.file_id);
        if !is_done {
            incomplete_files += 1;
        }
        dispatch_map.insert(
            entry.file_id,
            FileDispatchState {
                geometry: geom,
                initial_bitmap: bm,
                size_bytes: entry.size_bytes,
                filename: entry.sanitized_filename.clone(),
                status: if is_done {
                    FileSlotState::Completed
                } else {
                    FileSlotState::Pending
                },
            },
        );
    }

    let dispatch = Arc::new(Mutex::new(dispatch_map));
    let max_streams = storage_mgr
        .config()
        .limits
        .max_concurrent_data_streams
        .clamp(1, MAX_CONCURRENT_DATA_STREAMS);
    let buffer_budget = Arc::clone(admission.buffer_budget());
    let actor_queue_cap =
        (buffer_budget.capacity_bytes() / (chunk_size_bytes as usize).max(1)).clamp(2, 16);

    let (actor_tx, mut actor_rx) = mpsc::channel::<StorageActorCmd>(actor_queue_cap);
    let (durable_progress_tx, mut durable_progress_rx) =
        mpsc::channel::<DurableProgressSnapshot>(32);
    let (payload_activity_tx, mut payload_activity_rx) = mpsc::channel::<()>(64);

    let actor_handle = tokio::task::spawn_blocking({
        let act_tx = payload_activity_tx.clone();
        move || run_storage_actor(storage_session, &mut actor_rx, durable_progress_tx, act_tx)
    });

    let stream_sem = Arc::new(Semaphore::new(max_streams));
    let worker_cancel = ShutdownSignal::new();
    let mut workers: JoinSet<Result<(FileId, DurableProgressSnapshot), TransportError>> =
        JoinSet::new();
    let mut completed_count = total_files.saturating_sub(incomplete_files as u32);
    // Payload-progress clock: NEVER reset by Ping/Pong control keepalives!
    let mut last_payload_progress = Instant::now();

    let terminal_result: Result<(), TransportError> = async {
        while completed_count < total_files {
            let inactivity_deadline =
                tokio::time::sleep_until(tokio::time::Instant::from_std(
                    last_payload_progress + limits.transfer_inactivity_timeout,
                ));

            tokio::select! {
                cmd_opt = async {
                    match &mut local_cmd_rx {
                        Some(rx) => rx.recv().await,
                        None => std::future::pending().await,
                    }
                }, if local_cmd_rx.is_some() => {
                    match cmd_opt {
                        Some(LocalControlCommand::Cancel(reason)) => {
                            return execute_receiver_cancel(
                                &worker_cancel,
                                &mut workers,
                                &actor_tx,
                                &mut transfer,
                                transfer_id,
                                reason,
                                codec,
                                &mut ctrl_send,
                                &mut ctrl_recv,
                            ).await;
                        }
                        Some(LocalControlCommand::Pause(reason)) => {
                            worker_cancel.cancel();
                            workers.abort_all();
                            while workers.join_next().await.is_some() {}
                            let _ = send_pause_storage(&actor_tx).await;
                            let _ = transfer.pause();
                            let pause = ControlMessage::TransferPause(TransferPause {
                                transfer_id,
                                reason: reason.clone(),
                            });
                            send_terminal_and_drain(codec, &mut ctrl_send, &mut ctrl_recv, &pause).await;
                            return Err(TransportError::TransferPaused {
                                transfer_id,
                                reason: reason.unwrap_or_else(|| "paused by receiver".to_string()),
                            });
                        }
                        None => {
                            local_cmd_rx = None;
                        }
                    }
                }
                changed = shutdown_rx.changed() => {
                    let _ = changed;
                    worker_cancel.cancel();
                    workers.abort_all();
                    while workers.join_next().await.is_some() {}
                    let _ = send_pause_storage(&actor_tx).await;
                    let _ = transfer.pause();
                    let pause = ControlMessage::TransferPause(TransferPause {
                        transfer_id,
                        reason: Some("Receiver interrupted / shutting down".to_string()),
                    });
                    send_terminal_and_drain(codec, &mut ctrl_send, &mut ctrl_recv, &pause).await;
                    return Err(TransportError::TransferPaused {
                        transfer_id,
                        reason: "receiver shutting down cleanly".to_string(),
                    });
                }
                () = inactivity_deadline => {
                    worker_cancel.cancel();
                    workers.abort_all();
                    while workers.join_next().await.is_some() {}
                    let _ = send_pause_storage(&actor_tx).await;
                    let _ = transfer.fail("transfer payload inactivity timeout", true);
                    let fail = ControlMessage::TransferFailure(TransferFailure {
                        transfer_id,
                        file_id: None,
                        code: ProtocolErrorCode::SessionTimeout,
                        retryable: true,
                        message: "transfer inactivity deadline expired without payload progress".to_string(),
                    });
                    send_terminal_control_message(codec, &mut ctrl_send, &fail).await;
                    return Err(TransportError::SessionTimeout {
                        stage: "TransferData",
                        timeout: limits.transfer_inactivity_timeout,
                    });
                }
                Some(()) = payload_activity_rx.recv() => {
                    last_payload_progress = Instant::now();
                }
                Some(snap) = durable_progress_rx.recv() => {
                    last_payload_progress = Instant::now();
                    emit_receiver_progress_snapshot(
                        codec,
                        &mut ctrl_send,
                        &progress_tx,
                        &dispatch,
                        transfer_id,
                        total_files,
                        completed_count,
                        total_size_bytes,
                        total_chunks,
                        started,
                        snap,
                        true,
                    )
                    .await;
                }
                ctrl_msg = codec.read_message(&mut ctrl_recv) => {
                    match ctrl_msg {
                        Ok(ControlMessage::TransferPause(p)) => {
                            worker_cancel.cancel();
                            workers.abort_all();
                            while workers.join_next().await.is_some() {}
                            let _ = send_pause_storage(&actor_tx).await;
                            let _ = transfer.pause();
                            let ack_pause = ControlMessage::TransferPause(TransferPause {
                                transfer_id,
                                reason: p.reason.clone(),
                            });
                            send_terminal_and_drain(codec, &mut ctrl_send, &mut ctrl_recv, &ack_pause).await;
                            return Err(TransportError::TransferPaused {
                                transfer_id,
                                reason: p.reason.unwrap_or_else(|| "paused by sender".to_string()),
                            });
                        }
                        Ok(ControlMessage::TransferCancel(c)) => {
                            return execute_receiver_cancel(
                                &worker_cancel,
                                &mut workers,
                                &actor_tx,
                                &mut transfer,
                                transfer_id,
                                c.reason,
                                codec,
                                &mut ctrl_send,
                                &mut ctrl_recv,
                            )
                            .await;
                        }
                        Ok(ControlMessage::Ping(ping)) => {
                            // Control liveness response ONLY — NEVER resets `last_payload_progress`!
                            codec.write_message(&mut ctrl_send, &ControlMessage::Pong(Pong {
                                nonce: ping.nonce,
                                timestamp_ms: ping.timestamp_ms,
                            })).await?;
                        }
                        Ok(ControlMessage::Pong(_)) => {
                            // Keepalive echo does not count as payload progress.
                        }
                        Ok(other) => {
                            worker_cancel.cancel();
                            workers.abort_all();
                            while workers.join_next().await.is_some() {}
                            let _ = send_pause_storage(&actor_tx).await;
                            return Err(TransportError::UnexpectedControlMessage {
                                expected: "TransferPause, TransferCancel, or Ping",
                                actual: other.kind(),
                            });
                        }
                        Err(ProtocolError::UnexpectedEof) | Err(ProtocolError::Io(_)) => {
                            worker_cancel.cancel();
                            workers.abort_all();
                            while workers.join_next().await.is_some() {}
                            let _ = send_pause_storage(&actor_tx).await;
                            let _ = transfer.fail("connection dropped before completion", true);
                            return Err(TransportError::TransferPaused {
                                transfer_id,
                                reason: "peer disconnected before completion; partial progress preserved".to_string(),
                            });
                        }
                        Err(e) => {
                            worker_cancel.cancel();
                            workers.abort_all();
                            while workers.join_next().await.is_some() {}
                            let _ = send_cancel_storage(&actor_tx).await;
                            let _ = transfer.fail(e.to_string(), false);
                            return Err(TransportError::Protocol(e));
                        }
                    }
                }
                Some(joined) = workers.join_next(), if !workers.is_empty() => {
                    match joined {
                        Ok(Ok((fid, snap))) => {
                            last_payload_progress = Instant::now();
                            // Flush earlier chunk checkpoints before advancing completed_count so
                            // progress snapshots preserve strict monotonic verified counts.
                            while let Ok(prev_snap) = durable_progress_rx.try_recv() {
                                emit_receiver_progress_snapshot(
                                    codec,
                                    &mut ctrl_send,
                                    &progress_tx,
                                    &dispatch,
                                    transfer_id,
                                    total_files,
                                    completed_count,
                                    total_size_bytes,
                                    total_chunks,
                                    started,
                                    prev_snap,
                                    true,
                                )
                                .await;
                            }
                            completed_count = completed_count.saturating_add(1);
                            // Withhold final-file wire `TransferProgress` until `FinalizeTransfer`
                            // verifies whole-file BLAKE3 digests (prevents premature 100% progress before TransferFailure).
                            emit_receiver_progress_snapshot(
                                codec,
                                &mut ctrl_send,
                                &progress_tx,
                                &dispatch,
                                transfer_id,
                                total_files,
                                completed_count,
                                total_size_bytes,
                                total_chunks,
                                started,
                                snap,
                                completed_count < total_files,
                            )
                            .await;
                            info!(transfer_id = %transfer_id, file_id = %fid, completed = completed_count, total = total_files, "Verified staged file stream");
                        }
                        Ok(Err(err)) => {
                            // Distinguish peer explicit QUIC cancel reset or buffered TransferCancel before pausing!
                            let is_cancel_reset = matches!(
                                &err,
                                TransportError::StreamRead(quinn::ReadError::Reset(code))
                                    if *code == quinn::VarInt::from_u32(QUIC_RESET_CANCELLED)
                            );
                            if is_cancel_reset {
                                return execute_receiver_cancel(
                                    &worker_cancel,
                                    &mut workers,
                                    &actor_tx,
                                    &mut transfer,
                                    transfer_id,
                                    Some("Transfer cancelled by peer".to_string()),
                                    codec,
                                    &mut ctrl_send,
                                    &mut ctrl_recv,
                                )
                                .await;
                            }
                            if let Some(cancel_reason) = probe_pending_transfer_cancel(codec, &mut ctrl_recv).await {
                                return execute_receiver_cancel(
                                    &worker_cancel,
                                    &mut workers,
                                    &actor_tx,
                                    &mut transfer,
                                    transfer_id,
                                    cancel_reason,
                                    codec,
                                    &mut ctrl_send,
                                    &mut ctrl_recv,
                                )
                                .await;
                            }
                            worker_cancel.cancel();
                            workers.abort_all();
                            while workers.join_next().await.is_some() {}
                            let retryable = is_retryable_transfer_error(&err);
                            let code = error_to_protocol_code(&err);
                            if retryable {
                                let _ = send_pause_storage(&actor_tx).await;
                                let _ = transfer.fail(err.to_string(), true);
                            } else {
                                let _ = send_cancel_storage(&actor_tx).await;
                                let _ = transfer.fail(err.to_string(), false);
                            }
                            let fail = ControlMessage::TransferFailure(TransferFailure {
                                transfer_id,
                                file_id: None,
                                code,
                                retryable,
                                message: truncate_diagnostic(&err.to_string()),
                            });
                            send_terminal_control_message(codec, &mut ctrl_send, &fail).await;
                            return Err(err);
                        }
                        Err(_) => {
                            worker_cancel.cancel();
                            workers.abort_all();
                            while workers.join_next().await.is_some() {}
                            let _ = send_pause_storage(&actor_tx).await;
                            return Err(TransportError::Cancelled);
                        }
                    }
                }
                uni_res = connection.accept_uni(), if workers.len() < max_streams => {
                    let recv_stream = match uni_res {
                        Ok(s) => s,
                        Err(conn_err) => {
                            if let Some(cancel_reason) = probe_pending_transfer_cancel(codec, &mut ctrl_recv).await {
                                return execute_receiver_cancel(
                                    &worker_cancel,
                                    &mut workers,
                                    &actor_tx,
                                    &mut transfer,
                                    transfer_id,
                                    cancel_reason,
                                    codec,
                                    &mut ctrl_send,
                                    &mut ctrl_recv,
                                )
                                .await;
                            }
                            worker_cancel.cancel();
                            workers.abort_all();
                            while workers.join_next().await.is_some() {}
                            let _ = send_pause_storage(&actor_tx).await;
                            let _ = transfer.fail(conn_err.to_string(), true);
                            return Err(TransportError::Connection(conn_err));
                        }
                    };
                    let permit = stream_sem
                        .clone()
                        .acquire_owned()
                        .await
                        .map_err(|_| TransportError::Cancelled)?;
                    let dispatch_c = Arc::clone(&dispatch);
                    let actor_c = actor_tx.clone();
                    let budget_c = Arc::clone(&buffer_budget);
                    let cancel_c = worker_cancel.clone();
                    let act_c = payload_activity_tx.clone();
                    workers.spawn(async move {
                        let _permit = permit;
                        receive_single_file_stream(
                            recv_stream,
                            transfer_id,
                            offer_digest,
                            chunk_size_bytes,
                            limits.control_message_timeout,
                            dispatch_c,
                            actor_c,
                            budget_c,
                            cancel_c,
                            act_c,
                        )
                        .await
                    });
                }
            }
        }
        Ok(())
    }
    .await;

    if let Err(err) = terminal_result {
        drop(actor_tx);
        let _ = actor_handle.await;
        return Err(err);
    }

    // Drain any remaining durable progress updates locally without emitting wire TransferProgress
    // before FinalizeTransfer verifies whole-file BLAKE3 hashes.
    while let Ok(snap) = durable_progress_rx.try_recv() {
        emit_receiver_progress_snapshot(
            codec,
            &mut ctrl_send,
            &progress_tx,
            &dispatch,
            transfer_id,
            total_files,
            completed_count,
            total_size_bytes,
            total_chunks,
            started,
            snap,
            false,
        )
        .await;
    }

    let (fin_tx, fin_rx) = oneshot::channel();
    if actor_tx
        .send(StorageActorCmd::FinalizeTransfer { reply: fin_tx })
        .await
        .is_err()
    {
        drop(actor_tx);
        let _ = actor_handle.await;
        return Err(TransportError::Storage(StorageError::CommitFailed(
            "storage actor terminated unexpectedly before finalization".into(),
        )));
    }
    let all_finalized = match fin_rx.await {
        Ok(Ok(files)) => files,
        Ok(Err(storage_err)) => {
            let err = TransportError::Storage(storage_err);
            let retryable = is_retryable_transfer_error(&err);
            let _ = transfer.fail(err.to_string(), retryable);
            let fail = ControlMessage::TransferFailure(TransferFailure {
                transfer_id,
                file_id: None,
                code: error_to_protocol_code(&err),
                retryable,
                message: truncate_diagnostic(&err.to_string()),
            });
            send_terminal_control_message(codec, &mut ctrl_send, &fail).await;
            drop(actor_tx);
            let _ = actor_handle.await;
            return Err(err);
        }
        Err(_) => {
            drop(actor_tx);
            let _ = actor_handle.await;
            return Err(TransportError::Storage(StorageError::CommitFailed(
                "actor dropped".into(),
            )));
        }
    };

    drop(actor_tx);
    let _ = actor_handle.await;

    transfer.begin_verification()?;
    transfer.complete()?;

    let complete_msg = ControlMessage::TransferComplete(TransferComplete {
        transfer_id,
        verified_files: all_finalized.len() as u32,
        total_bytes_verified: total_size_bytes,
    });
    send_terminal_and_drain(codec, &mut ctrl_send, &mut ctrl_recv, &complete_msg).await;

    Ok(ReceiverTransferOutcome {
        peer_tls_id: peer_device_id,
        peer_device,
        negotiated,
        transfer_id,
        canonical_offer_digest: offer_digest,
        chunk_size_bytes,
        finalized_files: all_finalized,
        transfer,
        resumed,
        duration: started.elapsed(),
    })
}

#[allow(clippy::too_many_arguments)]
async fn execute_receiver_cancel(
    worker_cancel: &ShutdownSignal,
    workers: &mut JoinSet<Result<(FileId, DurableProgressSnapshot), TransportError>>,
    actor_tx: &mpsc::Sender<StorageActorCmd>,
    transfer: &mut Transfer,
    transfer_id: TransferId,
    reason: Option<String>,
    codec: &FrameCodec,
    ctrl_send: &mut quinn::SendStream,
    ctrl_recv: &mut quinn::RecvStream,
) -> Result<(), TransportError> {
    worker_cancel.cancel();
    workers.abort_all();
    while workers.join_next().await.is_some() {}
    let _ = send_cancel_storage(actor_tx).await;
    let _ = transfer.cancel(reason.clone());
    let ack_cancel = ControlMessage::TransferCancel(TransferCancel {
        transfer_id,
        reason,
    });
    send_terminal_and_drain(codec, ctrl_send, ctrl_recv, &ack_cancel).await;
    Err(TransportError::Cancelled)
}

async fn probe_pending_transfer_cancel(
    codec: &FrameCodec,
    ctrl_recv: &mut quinn::RecvStream,
) -> Option<Option<String>> {
    match tokio::time::timeout(Duration::from_millis(25), codec.read_message(ctrl_recv)).await {
        Ok(Ok(ControlMessage::TransferCancel(c))) => Some(c.reason),
        _ => None,
    }
}

#[allow(clippy::too_many_arguments)]
async fn emit_receiver_progress_snapshot(
    codec: &FrameCodec,
    ctrl_send: &mut quinn::SendStream,
    progress_tx: &Option<mpsc::Sender<TransferProgressEvent>>,
    dispatch: &Arc<Mutex<HashMap<FileId, FileDispatchState>>>,
    transfer_id: TransferId,
    total_files: u32,
    completed_count: u32,
    total_size_bytes: u64,
    total_chunks: u64,
    started: Instant,
    snap: DurableProgressSnapshot,
    send_wire: bool,
) {
    if send_wire {
        let _ = codec
            .write_message(
                ctrl_send,
                &ControlMessage::TransferProgress(TransferProgress {
                    transfer_id,
                    file_id: snap.file_id,
                    verified_chunks: snap.file_verified_chunks,
                    verified_bytes: snap.file_verified_bytes,
                    total_transfer_verified_bytes: snap.total_verified_bytes,
                }),
            )
            .await;
    }
    if let Some(ptx) = progress_tx {
        let (fname, fsize) = {
            let guard = dispatch
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.get(&snap.file_id).map_or_else(
                || (String::new(), 0),
                |d| (d.filename.clone(), d.size_bytes),
            )
        };
        let _ = ptx.try_send(TransferProgressEvent {
            transfer_id,
            file_id: snap.file_id,
            filename: fname,
            total_files,
            completed_files: completed_count,
            file_verified_bytes: snap.file_verified_bytes,
            file_size_bytes: fsize,
            overall: ProgressMetrics {
                verified_bytes: snap.total_verified_bytes,
                total_bytes: total_size_bytes,
                verified_chunks: snap.total_verified_chunks,
                total_chunks,
                elapsed: started.elapsed(),
            },
        });
    }
}

#[allow(clippy::too_many_arguments)]
async fn receive_single_file_stream(
    mut recv: quinn::RecvStream,
    expected_transfer_id: TransferId,
    expected_offer_digest: [u8; 32],
    expected_chunk_size: u32,
    header_timeout: Duration,
    dispatch: Arc<Mutex<HashMap<FileId, FileDispatchState>>>,
    actor_tx: mpsc::Sender<StorageActorCmd>,
    buffer_budget: Arc<ChunkBufferBudget>,
    cancel: ShutdownSignal,
    payload_activity_tx: mpsc::Sender<()>,
) -> Result<(FileId, DurableProgressSnapshot), TransportError> {
    let hdr = tokio::time::timeout(header_timeout, FileStreamHeader::read_from(&mut recv))
        .await
        .map_err(|_| TransportError::SessionTimeout {
            stage: "FileStreamHeader",
            timeout: header_timeout,
        })??;

    if hdr.transfer_id != expected_transfer_id {
        let _ = recv.stop(0u32.into());
        return Err(TransportError::Protocol(
            ProtocolError::InvalidStreamHeader(format!(
                "stream transfer_id {} != active {expected_transfer_id}",
                hdr.transfer_id
            )),
        ));
    }
    if hdr.canonical_offer_digest != expected_offer_digest {
        let _ = recv.stop(0u32.into());
        return Err(TransportError::Protocol(
            ProtocolError::InvalidStreamHeader(
                "stream canonical_offer_digest mismatches accepted offer".to_string(),
            ),
        ));
    }
    if hdr.chunk_size_bytes != expected_chunk_size {
        let _ = recv.stop(0u32.into());
        return Err(TransportError::Protocol(
            ProtocolError::InvalidStreamHeader(format!(
                "stream chunk_size_bytes {} != negotiated {expected_chunk_size}",
                hdr.chunk_size_bytes
            )),
        ));
    }

    let file_id = hdr.file_id;
    let (geom, initial_bitmap) = {
        let mut guard = dispatch
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let Some(slot) = guard.get_mut(&file_id) else {
            let _ = recv.stop(0u32.into());
            return Err(TransportError::Protocol(
                ProtocolError::InvalidStreamHeader(format!("unknown file_id {file_id}")),
            ));
        };
        if slot.status != FileSlotState::Pending {
            let _ = recv.stop(0u32.into());
            return Err(TransportError::Protocol(
                ProtocolError::InvalidStreamHeader(format!(
                    "duplicate or already-completed stream for file_id {file_id}"
                )),
            ));
        }
        slot.status = FileSlotState::InFlight;
        (slot.geometry, slot.initial_bitmap.clone())
    };

    struct SlotGuard {
        file_id: FileId,
        dispatch: Arc<Mutex<HashMap<FileId, FileDispatchState>>>,
        completed: bool,
    }
    impl Drop for SlotGuard {
        fn drop(&mut self) {
            if !self.completed {
                let mut guard = self
                    .dispatch
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if let Some(slot) = guard.get_mut(&self.file_id) {
                    if slot.status == FileSlotState::InFlight {
                        slot.status = FileSlotState::Pending;
                    }
                }
            }
        }
    }
    let mut slot_guard = SlotGuard {
        file_id,
        dispatch: Arc::clone(&dispatch),
        completed: false,
    };

    if geom.chunk_count() == 0 {
        let mut empty_scratch = Vec::new();
        let item = tokio::select! {
            () = wait_cancelled(&cancel) => {
                let _ = recv.stop(0u32.into());
                return Err(TransportError::Cancelled);
            }
            res = read_stream_frame_into(
                &mut recv,
                expected_transfer_id,
                file_id,
                &geom,
                None,
                &mut empty_scratch,
            ) => res?,
        };
        match item {
            StreamFrameItem::End(trailer) if trailer.chunks_sent == 0 => {
                let _ = payload_activity_tx.try_send(());
            }
            StreamFrameItem::End(trailer) => {
                return Err(TransportError::Protocol(ProtocolError::TruncatedStream(
                    format!(
                        "empty file trailer chunks_sent={} != 0",
                        trailer.chunks_sent
                    ),
                )));
            }
            StreamFrameItem::Chunk(ch) => {
                return Err(TransportError::Protocol(ProtocolError::UnexpectedChunk {
                    chunk_index: ch.chunk_index,
                    reason: "received unexpected chunk for 0-byte empty file".to_string(),
                }));
            }
        }
    } else {
        let alloc_cap = (expected_chunk_size as usize).min(geom.file_size_bytes().max(1) as usize);
        let lease1 = match buffer_budget.acquire(alloc_cap, &cancel).await {
            Ok(l) => l,
            Err(e) => {
                let _ = recv.stop(0u32.into());
                return Err(e);
            }
        };
        let opt_lease2 = buffer_budget.try_acquire(alloc_cap);
        let cap_count = if opt_lease2.is_some() { 2 } else { 1 };

        let (recycle_tx, mut recycle_rx) = mpsc::channel::<BudgetedChunkBuf>(cap_count);
        let _ = recycle_tx.try_send(BudgetedChunkBuf::new(alloc_cap, lease1));
        if let Some(lease2) = opt_lease2 {
            let _ = recycle_tx.try_send(BudgetedChunkBuf::new(alloc_cap, lease2));
        }

        let mut last_chunk_index: Option<u64> = None;
        let mut received_chunks: u64 = 0;
        let mut inflight_replies: Vec<oneshot::Receiver<Result<(), StorageError>>> = Vec::new();

        loop {
            if cancel.is_cancelled() {
                let _ = recv.stop(0u32.into());
                return Err(TransportError::Cancelled);
            }

            let Some(mut buf) = (tokio::select! {
                () = wait_cancelled(&cancel) => None,
                b = recycle_rx.recv() => b,
            }) else {
                let _ = recv.stop(0u32.into());
                return Err(TransportError::Cancelled);
            };

            let item = tokio::select! {
                () = wait_cancelled(&cancel) => {
                    let _ = recv.stop(0u32.into());
                    return Err(TransportError::Cancelled);
                }
                res = read_stream_frame_into(
                    &mut recv,
                    expected_transfer_id,
                    file_id,
                    &geom,
                    last_chunk_index,
                    &mut buf.data,
                ) => res?,
            };

            match item {
                StreamFrameItem::Chunk(ch) => {
                    if initial_bitmap.get(ch.chunk_index)? {
                        let _ = recv.stop(0u32.into());
                        return Err(TransportError::Protocol(ProtocolError::DuplicateChunk(
                            ch.chunk_index,
                        )));
                    }
                    let _ = payload_activity_tx.try_send(());
                    last_chunk_index = Some(ch.chunk_index);
                    received_chunks += 1;

                    let mut i = 0;
                    while i < inflight_replies.len() {
                        match inflight_replies[i].try_recv() {
                            Ok(Ok(())) => {
                                inflight_replies.remove(i);
                            }
                            Ok(Err(err)) => {
                                let _ = recv.stop(0u32.into());
                                return Err(TransportError::Storage(err));
                            }
                            Err(oneshot::error::TryRecvError::Empty) => i += 1,
                            Err(oneshot::error::TryRecvError::Closed) => {
                                return Err(TransportError::Cancelled);
                            }
                        }
                    }

                    let (reply_tx, reply_rx) = oneshot::channel();
                    inflight_replies.push(reply_rx);
                    if actor_tx
                        .send(StorageActorCmd::WriteChunk {
                            file_id,
                            chunk_index: ch.chunk_index,
                            offset_bytes: ch.offset_bytes,
                            chunk_blake3: ch.chunk_blake3,
                            payload: buf,
                            recycle_tx: recycle_tx.clone(),
                            reply: reply_tx,
                        })
                        .await
                        .is_err()
                    {
                        return Err(TransportError::Cancelled);
                    }
                }
                StreamFrameItem::End(trailer) => {
                    drop(buf);
                    if trailer.chunks_sent != received_chunks {
                        return Err(TransportError::Protocol(ProtocolError::TruncatedStream(
                            format!(
                                "StreamTrailer chunks_sent ({}) != received ({received_chunks})",
                                trailer.chunks_sent
                            ),
                        )));
                    }
                    let _ = payload_activity_tx.try_send(());
                    break;
                }
            }
        }

        drop(recycle_tx);
        drop(recycle_rx);

        for reply_rx in inflight_replies {
            match reply_rx.await {
                Ok(Ok(())) => {}
                Ok(Err(err)) => return Err(TransportError::Storage(err)),
                Err(_) => return Err(TransportError::Cancelled),
            }
        }
    }

    let (fin_tx, fin_rx) = oneshot::channel();
    if actor_tx
        .send(StorageActorCmd::FinishFile {
            file_id,
            reply: fin_tx,
        })
        .await
        .is_err()
    {
        return Err(TransportError::Cancelled);
    }
    let final_snap = fin_rx.await.map_err(|_| TransportError::Cancelled)??;

    slot_guard.completed = true;
    {
        let mut guard = dispatch
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(slot) = guard.get_mut(&file_id) {
            slot.status = FileSlotState::Completed;
        }
    }

    Ok((file_id, final_snap))
}

fn run_storage_actor(
    mut session: TransferStorageSession,
    cmd_rx: &mut mpsc::Receiver<StorageActorCmd>,
    progress_tx: mpsc::Sender<DurableProgressSnapshot>,
    payload_activity_tx: mpsc::Sender<()>,
) {
    while let Some(cmd) = cmd_rx.blocking_recv() {
        match cmd {
            StorageActorCmd::WriteChunk {
                file_id,
                chunk_index,
                offset_bytes,
                chunk_blake3,
                payload,
                recycle_tx,
                reply,
            } => {
                let res = session.write_verified_chunk(
                    file_id,
                    chunk_index,
                    offset_bytes,
                    chunk_blake3,
                    &payload.data,
                );
                let _ = recycle_tx.try_send(payload);
                match res {
                    Ok(Some(snap)) => {
                        let _ = payload_activity_tx.try_send(());
                        let _ = progress_tx.try_send(snap);
                        let _ = reply.send(Ok(()));
                    }
                    Ok(None) => {
                        let _ = payload_activity_tx.try_send(());
                        let _ = reply.send(Ok(()));
                    }
                    Err(e) => {
                        let _ = reply.send(Err(e));
                    }
                }
            }
            StorageActorCmd::FinishFile { file_id, reply } => {
                let _ = payload_activity_tx.try_send(());
                let res = session.commit_checkpoint(file_id);
                if res.is_ok() {
                    let _ = payload_activity_tx.try_send(());
                }
                let _ = reply.send(res);
            }
            StorageActorCmd::FinalizeTransfer { reply } => {
                let res = session.finalize_transfer();
                let _ = reply.send(res);
                return;
            }
            StorageActorCmd::PauseAndPersist { reply } => {
                let res = session.pause_and_persist().map(|_| ());
                let _ = reply.send(res);
                return;
            }
            StorageActorCmd::CancelAndCleanup { reply } => {
                let res = session.cancel_and_cleanup();
                let _ = reply.send(res);
                return;
            }
        }
    }

    let _ = session.pause_and_persist();
}

async fn send_pause_storage(
    actor_tx: &mpsc::Sender<StorageActorCmd>,
) -> Result<(), TransportError> {
    let (tx, rx) = oneshot::channel();
    if actor_tx
        .send(StorageActorCmd::PauseAndPersist { reply: tx })
        .await
        .is_ok()
    {
        let _ = rx.await;
    }
    Ok(())
}

async fn send_cancel_storage(
    actor_tx: &mpsc::Sender<StorageActorCmd>,
) -> Result<(), TransportError> {
    let (tx, rx) = oneshot::channel();
    if actor_tx
        .send(StorageActorCmd::CancelAndCleanup { reply: tx })
        .await
        .is_ok()
    {
        let _ = rx.await;
    }
    Ok(())
}

fn cleanup_sender_record(state_dir: &Option<std::path::PathBuf>, transfer_id: TransferId) {
    if let Some(dir) = state_dir {
        if let Ok(store) = SenderStateStore::open_or_create(dir) {
            let _ = store.remove(transfer_id);
        }
    }
}

async fn wait_cancelled(signal: &ShutdownSignal) {
    let mut rx = signal.subscribe();
    if *rx.borrow() {
        return;
    }
    while rx.changed().await.is_ok() {
        if *rx.borrow() {
            return;
        }
    }
}

const fn is_retryable_transfer_error(err: &TransportError) -> bool {
    matches!(
        err,
        TransportError::Connection(_)
            | TransportError::StreamRead(_)
            | TransportError::SessionTimeout { .. }
            | TransportError::Cancelled
            | TransportError::Protocol(ProtocolError::TruncatedStream(_) | ProtocolError::Io(_))
    )
}

const fn error_to_protocol_code(err: &TransportError) -> ProtocolErrorCode {
    match err {
        TransportError::Protocol(ProtocolError::ChunkDigestMismatch { .. })
        | TransportError::Storage(
            StorageError::ChunkVerificationFailed { .. }
            | StorageError::WholeFileDigestMismatch { .. },
        ) => ProtocolErrorCode::DigestMismatch,
        TransportError::Protocol(
            ProtocolError::InvalidStreamHeader(_)
            | ProtocolError::MalformedChunkFrame(_)
            | ProtocolError::UnexpectedChunk { .. }
            | ProtocolError::DuplicateChunk(_)
            | ProtocolError::ChunkTooLarge { .. }
            | ProtocolError::TruncatedStream(_),
        )
        | TransportError::Storage(StorageError::IncompleteFile { .. }) => {
            ProtocolErrorCode::ChunkGeometryError
        }
        TransportError::Storage(_) => ProtocolErrorCode::StorageError,
        TransportError::SessionTimeout { .. } => ProtocolErrorCode::SessionTimeout,
        TransportError::Cancelled => ProtocolErrorCode::TransferCancelled,
        _ => ProtocolErrorCode::InternalError,
    }
}

fn truncate_diagnostic(msg: &str) -> String {
    let cleaned: String = msg.chars().filter(|c| !c.is_control()).collect();
    if cleaned.len() <= meshdrop_protocol::MAX_NOTE_LEN {
        cleaned
    } else {
        let mut end = meshdrop_protocol::MAX_NOTE_LEN;
        while !cleaned.is_char_boundary(end) {
            end -= 1;
        }
        cleaned[..end].to_string()
    }
}

/// Pure helper computing canonical file count and `MDCO-v1` digest (reused in tests/diagnostics).
#[allow(dead_code)]
pub(crate) fn compute_canonical_plan(
    version: ProtocolVersion,
    sender_id: DeviceId,
    files: &[meshdrop_core::FileMetadata],
    total_size_bytes: u64,
) -> Result<(usize, [u8; 32]), CoreError> {
    let entries = canonical_file_entries(files, total_size_bytes)?;
    let digest = canonical_offer_digest(version, sender_id, files, total_size_bytes)?;
    Ok((entries.len(), digest))
}

#[allow(dead_code)]
fn _keep_hash_helper_reachable() {
    let _ = hash_source_file_streaming;
}
