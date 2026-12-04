//! Quinn QUIC server/client endpoints with enforced bounded session orchestration,
//! explicit capability negotiation, and core Transfer state tracking.

use std::future::Future;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use meshdrop_core::{
    CoreError, DeviceId, DeviceInfo, NegotiatedCapabilities, PeerCapabilities, ProtocolVersion,
    Transfer, TransferId, TransferRole, DEFAULT_CHUNK_SIZE_BYTES,
};
use meshdrop_protocol::{
    ControlMessage, FrameCodec, Ping, Pong, ProtocolError, ProtocolErrorCode, ProtocolErrorMessage,
    TransferAccept, TransferOffer, TransferReject,
};
use meshdrop_storage::StorageManager;
use rustls::pki_types::CertificateDer;
use tokio::sync::{mpsc, watch};
use tokio::task::JoinSet;
use tracing::{debug, info, warn};

use crate::session::{
    AdmissionController, ChunkBufferBudget, SessionGuard, SessionLimits, ShutdownSignal,
};
use crate::tls::{build_client_config, build_server_config, PeerPolicy};
use crate::transfer::{
    client_control_handshake, execute_sender_resume, execute_sender_transfer,
    handle_receiver_transfer, read_with_deadline_and_cancel, send_terminal_control_message,
    server_control_handshake, LocalControlCommand, ReceiverTransferOutcome, SenderTransferOutcome,
    ServerHandshakeCtx, TransferExecutionConfig, TransferProgressEvent,
};
use crate::{CertificateBundle, TransportError};

/// Synthetic SNI passed to Quinn's `connect()`. Authentication relies strictly on
/// X.509 certificate fingerprint pinning rather than DNS hostnames.
const SYNTHETIC_SERVER_NAME: &str = "meshdrop.local";

/// Result of a sender's Phase 1/1.6 protocol handshake and transfer offer exchange.
#[derive(Debug, Clone)]
pub enum OfferDecision {
    /// Receiver accepted the transfer offer.
    Accepted(TransferAccept),
    /// Receiver rejected the transfer offer.
    Rejected(TransferReject),
}

/// Measured timing breakdown for a sender control session.
#[derive(Debug, Clone, Copy)]
pub struct ConnectionMetrics {
    /// Total time spent establishing the QUIC + TLS 1.3 connection.
    pub quic_tls_connect: Duration,
    /// Time spent exchanging `ClientHello` and `ServerHello`.
    pub protocol_handshake: Duration,
    /// Control-stream `Ping` -> `Pong` round-trip latency (if probed).
    pub control_ping_rtt: Option<Duration>,
}

/// Outcome returned to a sender after completing the control exchange.
#[derive(Debug, Clone)]
pub struct SenderSessionOutcome {
    /// Authenticated receiver metadata from `ServerHello`.
    pub peer_device: DeviceInfo,
    /// Mutually negotiated capabilities agreed upon during handshake.
    pub negotiated: NegotiatedCapabilities,
    /// Receiver's decision on the `TransferOffer`.
    pub decision: OfferDecision,
    /// Resulting `Transfer` aggregate (in `Accepted` or `Rejected` state).
    pub transfer: Transfer,
    /// Measured connection and protocol timings.
    pub metrics: ConnectionMetrics,
}

/// Outcome returned to a receiver after handling one incoming control session.
#[derive(Debug, Clone)]
pub struct ReceiverSessionOutcome {
    /// Verified peer TLS fingerprint.
    pub peer_tls_id: DeviceId,
    /// Sender metadata from `ClientHello`.
    pub peer_device: DeviceInfo,
    /// Mutually negotiated capabilities agreed upon during handshake.
    pub negotiated: NegotiatedCapabilities,
    /// Validated `TransferOffer` received from the sender.
    pub offer: TransferOffer,
    /// Resulting `Transfer` aggregate (in `Accepted` or `Rejected` state).
    pub transfer: Transfer,
    /// Decision sent back (`true` = accepted, `false` = rejected).
    pub accepted: bool,
    /// Time spent completing `ClientHello` / `ServerHello`.
    pub protocol_handshake: Duration,
}

/// Summary statistics returned when [`MeshDropServer::serve`] exits.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct ServerSummary {
    /// Sessions that completed cleanly (accepted or rejected an offer).
    pub completed_sessions: usize,
    /// Sessions rejected by admission control or failed due to timeout/protocol error.
    pub rejected_or_failed_sessions: usize,
}

/// Listening QUIC receiver endpoint that enforces bounded concurrency, per-peer limits,
/// capability negotiation, and stage deadlines across all public entry points.
pub struct MeshDropServer {
    endpoint: quinn::Endpoint,
    local_device: DeviceInfo,
    local_capabilities: PeerCapabilities,
    local_version: ProtocolVersion,
    codec: FrameCodec,
    admission: AdmissionController,
    peer_policy: PeerPolicy,
}

impl MeshDropServer {
    /// Binds a QUIC server endpoint on `bind_addr` with default [`SessionLimits`]
    /// and Phase 1 default capabilities.
    ///
    /// # Errors
    /// Returns [`TransportError`] if TLS setup, capability validation, or UDP bind fails.
    pub fn bind(
        bind_addr: SocketAddr,
        identity: &CertificateBundle,
        local_device: DeviceInfo,
        peer_policy: impl Into<PeerPolicy>,
    ) -> Result<Self, TransportError> {
        Self::bind_with_config(
            bind_addr,
            identity,
            local_device,
            peer_policy,
            SessionLimits::default(),
            ProtocolVersion::CURRENT,
            PeerCapabilities::phase1_default(),
        )
    }

    /// Binds a QUIC server endpoint on `bind_addr` with explicit [`SessionLimits`].
    ///
    /// # Errors
    /// Returns [`TransportError`] if TLS setup or UDP socket binding fails.
    pub fn bind_with_limits(
        bind_addr: SocketAddr,
        identity: &CertificateBundle,
        local_device: DeviceInfo,
        peer_policy: impl Into<PeerPolicy>,
        limits: SessionLimits,
    ) -> Result<Self, TransportError> {
        Self::bind_with_config(
            bind_addr,
            identity,
            local_device,
            peer_policy,
            limits,
            ProtocolVersion::CURRENT,
            PeerCapabilities::phase1_default(),
        )
    }

    /// Binds a Phase 2 QUIC server endpoint with `PeerCapabilities::phase2_default()`.
    ///
    /// # Errors
    /// Returns [`TransportError`] if TLS setup, capability validation, or UDP bind fails.
    pub fn bind_phase2(
        bind_addr: SocketAddr,
        identity: &CertificateBundle,
        local_device: DeviceInfo,
        peer_policy: impl Into<PeerPolicy>,
        limits: SessionLimits,
    ) -> Result<Self, TransportError> {
        Self::bind_with_config(
            bind_addr,
            identity,
            local_device,
            peer_policy,
            limits,
            ProtocolVersion::CURRENT,
            PeerCapabilities::phase2_default(),
        )
    }

    /// Binds a QUIC server endpoint with explicit [`SessionLimits`], [`ProtocolVersion`],
    /// [`PeerCapabilities`], and a shared [`ChunkBufferBudget`].
    ///
    /// # Errors
    /// Returns [`TransportError`] if TLS setup, capabilities, or UDP bind fails.
    #[allow(clippy::too_many_arguments)]
    pub fn bind_with_limits_and_budget(
        bind_addr: SocketAddr,
        identity: &CertificateBundle,
        local_device: DeviceInfo,
        peer_policy: impl Into<PeerPolicy>,
        limits: SessionLimits,
        local_version: ProtocolVersion,
        local_capabilities: PeerCapabilities,
        buffer_budget: Arc<ChunkBufferBudget>,
    ) -> Result<Self, TransportError> {
        local_capabilities.validate()?;
        let peer_policy: PeerPolicy = peer_policy.into();
        let server_config = build_server_config(identity, peer_policy.clone())?;
        let endpoint = quinn::Endpoint::server(server_config, bind_addr)?;
        info!(
            addr = %endpoint.local_addr()?,
            device_id = %identity.device_id.short_hex(),
            max_concurrent = limits.max_concurrent_sessions,
            max_per_peer = limits.max_sessions_per_peer,
            "QUIC receiver endpoint listening"
        );
        Ok(Self {
            endpoint,
            local_device,
            local_capabilities,
            local_version,
            codec: FrameCodec::default(),
            admission: AdmissionController::with_buffer_budget(limits, buffer_budget),
            peer_policy,
        })
    }

    /// Binds a QUIC server endpoint with explicit [`SessionLimits`], [`ProtocolVersion`],
    /// and [`PeerCapabilities`].
    ///
    /// # Errors
    /// Returns [`TransportError`] if TLS setup, capabilities, or UDP bind fails.
    pub fn bind_with_config(
        bind_addr: SocketAddr,
        identity: &CertificateBundle,
        local_device: DeviceInfo,
        peer_policy: impl Into<PeerPolicy>,
        limits: SessionLimits,
        local_version: ProtocolVersion,
        local_capabilities: PeerCapabilities,
    ) -> Result<Self, TransportError> {
        let budget = Arc::new(ChunkBufferBudget::new(limits.max_buffered_chunk_memory));
        Self::bind_with_limits_and_budget(
            bind_addr,
            identity,
            local_device,
            peer_policy,
            limits,
            local_version,
            local_capabilities,
            budget,
        )
    }

    /// Returns the local socket address the endpoint is bound to.
    ///
    /// # Errors
    /// Returns [`TransportError::Io`] if querying the socket address fails.
    pub fn local_addr(&self) -> Result<SocketAddr, TransportError> {
        Ok(self.endpoint.local_addr()?)
    }

    /// Returns this server's local [`DeviceInfo`].
    #[must_use]
    pub fn local_device(&self) -> &DeviceInfo {
        &self.local_device
    }

    /// Returns the configured [`SessionLimits`].
    #[must_use]
    pub const fn limits(&self) -> SessionLimits {
        self.admission.limits()
    }

    /// Returns the server's [`AdmissionController`] for diagnostics/testing.
    #[must_use]
    pub const fn admission(&self) -> &AdmissionController {
        &self.admission
    }

    /// Accepts a single incoming peer connection **under full admission control**:
    /// enforces `max_pending_handshakes`, `tls_handshake_timeout`, `max_concurrent_sessions`,
    /// and `max_sessions_per_peer`, returning an RAII-guarded [`ManagedPeerSession`].
    ///
    /// Returns `Ok(None)` if the endpoint has closed.
    ///
    /// # Errors
    /// Returns [`TransportError`] if handshake times out, TLS fails, or admission rejects the peer.
    pub async fn accept_managed(&self) -> Result<Option<ManagedPeerSession>, TransportError> {
        let Some(incoming) = self.endpoint.accept().await else {
            return Ok(None);
        };
        let hs_permit = match self.admission.try_acquire_handshake() {
            Ok(permit) => permit,
            Err(err) => {
                incoming.refuse();
                return Err(err);
            }
        };

        let limits = self.admission.limits();
        let started = Instant::now();
        let connection = tokio::time::timeout(limits.tls_handshake_timeout, incoming)
            .await
            .map_err(|_| TransportError::SessionTimeout {
                stage: "TlsHandshake",
                timeout: limits.tls_handshake_timeout,
            })??;
        drop(hs_permit);
        let elapsed = started.elapsed();

        let peer_device_id = extract_peer_device_id(&connection)?;
        let guard = match self.admission.try_acquire_session(peer_device_id) {
            Ok(guard) => guard,
            Err(err) => {
                connection.close(0u32.into(), b"admission limit exceeded");
                return Err(err);
            }
        };

        info!(
            remote = %connection.remote_address(),
            peer_id = %peer_device_id.short_hex(),
            handshake_ms = elapsed.as_secs_f64() * 1000.0,
            "Accepted admission-guarded QUIC connection"
        );

        Ok(Some(ManagedPeerSession {
            inner: PeerConnection {
                connection,
                peer_device_id,
                local_device: self.local_device.clone(),
                local_capabilities: self.local_capabilities.clone(),
                codec: self.codec,
                connect_duration: elapsed,
                buffer_budget: Arc::clone(self.admission.buffer_budget()),
            },
            admission: self.admission.clone(),
            local_version: self.local_version,
            limits,
            peer_policy: self.peer_policy.clone(),
            _guard: guard,
        }))
    }

    /// Runs the bounded Phase 2 file-transfer server accept loop, dispatching incoming
    /// offers and resume requests into [`ManagedPeerSession::handle_transfer`].
    pub async fn serve_transfers<F, Fut>(
        &self,
        shutdown: ShutdownSignal,
        max_sessions: Option<usize>,
        storage: Arc<StorageManager>,
        approve: F,
        progress_tx: Option<mpsc::Sender<TransferProgressEvent>>,
    ) -> ServerSummary
    where
        F: Fn(DeviceId, DeviceInfo, TransferOffer) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<(), Option<String>>> + Send + 'static,
    {
        let approve = Arc::new(approve);
        let limits = self.admission.limits();
        let mut tasks: JoinSet<Result<ReceiverTransferOutcome, TransportError>> = JoinSet::new();
        let mut summary = ServerSummary::default();
        let mut handled_count: usize = 0;
        let mut shutdown_rx = shutdown.subscribe();

        loop {
            if let Some(limit) = max_sessions {
                if handled_count >= limit {
                    break;
                }
            }

            tokio::select! {
                changed = shutdown_rx.changed() => {
                    if changed.is_ok() && *shutdown_rx.borrow() {
                        debug!("Shutdown signal received by MeshDropServer::serve_transfers");
                        break;
                    }
                }
                Some(joined) = tasks.join_next(), if !tasks.is_empty() => {
                    match joined {
                        Ok(Ok(_)) => summary.completed_sessions += 1,
                        Ok(Err(err)) => {
                            warn!(error = %err, "Phase 2 transfer session ended with error");
                            summary.rejected_or_failed_sessions += 1;
                        }
                        Err(join_err) => {
                            warn!(error = %join_err, "Phase 2 transfer session panicked or cancelled");
                            summary.rejected_or_failed_sessions += 1;
                        }
                    }
                }
                incoming_opt = self.endpoint.accept() => {
                    let Some(incoming) = incoming_opt else {
                        break;
                    };
                    let Ok(hs_permit) = self.admission.try_acquire_handshake() else {
                        incoming.refuse();
                        summary.rejected_or_failed_sessions += 1;
                        continue;
                    };

                    handled_count += 1;
                    let admission = self.admission.clone();
                    let peer_policy = self.peer_policy.clone();
                    let local_device = self.local_device.clone();
                    let local_capabilities = self.local_capabilities.clone();
                    let local_version = self.local_version;
                    let codec = self.codec;
                    let storage_c = Arc::clone(&storage);
                    let approve_c = Arc::clone(&approve);
                    let session_shutdown = shutdown.subscribe();
                    let progress_c = progress_tx.clone();

                    tasks.spawn(async move {
                        let started = Instant::now();
                        let connection = tokio::time::timeout(limits.tls_handshake_timeout, incoming)
                            .await
                            .map_err(|_| TransportError::SessionTimeout {
                                stage: "TlsHandshake",
                                timeout: limits.tls_handshake_timeout,
                            })??;
                        let connect_duration = started.elapsed();
                        drop(hs_permit);

                        let peer_device_id = extract_peer_device_id(&connection)?;
                        let guard = match admission.try_acquire_session(peer_device_id) {
                            Ok(guard) => guard,
                            Err(err) => {
                                connection.close(0u32.into(), b"admission limit exceeded");
                                return Err(err);
                            }
                        };

                        let session = ManagedPeerSession {
                            inner: PeerConnection {
                                connection,
                                peer_device_id,
                                local_device,
                                local_capabilities,
                                codec,
                                connect_duration,
                                buffer_budget: Arc::clone(admission.buffer_budget()),
                            },
                            admission,
                            local_version,
                            limits,
                            peer_policy,
                            _guard: guard,
                        };

                        let res = session
                            .handle_transfer(
                                &storage_c,
                                session_shutdown,
                                move |peer_info, offer| approve_c(peer_device_id, peer_info, offer),
                                progress_c,
                            )
                            .await;
                        session.close(b"transfer session complete");
                        res
                    });
                }
            }
        }

        Self::drain_sessions(
            tasks,
            shutdown,
            &mut shutdown_rx,
            limits.shutdown_grace_period,
            &mut summary,
        )
        .await;

        self.shutdown().await;
        summary
    }

    /// Runs the recommended bounded concurrent accept loop using Tokio [`JoinSet`] and
    /// [`AdmissionController`] until `shutdown` is triggered or `max_sessions`
    /// connections have been admitted.
    pub async fn serve<F, Fut>(
        &self,
        shutdown: ShutdownSignal,
        max_sessions: Option<usize>,
        approve: F,
    ) -> ServerSummary
    where
        F: Fn(DeviceId, DeviceInfo, TransferOffer) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<(), Option<String>>> + Send + 'static,
    {
        let approve = Arc::new(approve);
        let limits = self.admission.limits();
        let mut tasks: JoinSet<Result<ReceiverSessionOutcome, TransportError>> = JoinSet::new();
        let mut summary = ServerSummary::default();
        let mut handled_count: usize = 0;
        let mut shutdown_rx = shutdown.subscribe();

        loop {
            if let Some(limit) = max_sessions {
                if handled_count >= limit {
                    break;
                }
            }

            tokio::select! {
                changed = shutdown_rx.changed() => {
                    if changed.is_ok() && *shutdown_rx.borrow() {
                        debug!("Shutdown signal received by MeshDropServer::serve");
                        break;
                    }
                }
                Some(joined) = tasks.join_next(), if !tasks.is_empty() => {
                    match joined {
                        Ok(Ok(_outcome)) => summary.completed_sessions += 1,
                        Ok(Err(err)) => {
                            warn!(error = %err, "Session ended with error");
                            summary.rejected_or_failed_sessions += 1;
                        }
                        Err(join_err) => {
                            warn!(error = %join_err, "Session task panicked or cancelled");
                            summary.rejected_or_failed_sessions += 1;
                        }
                    }
                }
                incoming_opt = self.endpoint.accept() => {
                    let Some(incoming) = incoming_opt else {
                        break;
                    };

                    let Ok(hs_permit) = self.admission.try_acquire_handshake() else {
                        warn!("Refusing incoming QUIC connection: pending handshake limit reached");
                        incoming.refuse();
                        summary.rejected_or_failed_sessions += 1;
                        continue;
                    };

                    handled_count += 1;
                    let admission = self.admission.clone();
                    let peer_policy = self.peer_policy.clone();
                    let local_device = self.local_device.clone();
                    let local_capabilities = self.local_capabilities.clone();
                    let local_version = self.local_version;
                    let codec = self.codec;
                    let approve = Arc::clone(&approve);
                    let session_shutdown = shutdown.subscribe();

                    tasks.spawn(async move {
                        let started = Instant::now();
                        let connection = tokio::time::timeout(limits.tls_handshake_timeout, incoming)
                            .await
                            .map_err(|_| TransportError::SessionTimeout {
                                stage: "TlsHandshake",
                                timeout: limits.tls_handshake_timeout,
                            })??;
                        let connect_duration = started.elapsed();
                        drop(hs_permit);

                        let peer_device_id = extract_peer_device_id(&connection)?;
                        let guard = match admission.try_acquire_session(peer_device_id) {
                            Ok(guard) => guard,
                            Err(err) => {
                                warn!(peer = %peer_device_id.short_hex(), error = %err, "Admission control rejected session");
                                connection.close(0u32.into(), b"admission limit exceeded");
                                return Err(err);
                            }
                        };

                        let session = ManagedPeerSession {
                            inner: PeerConnection {
                                connection,
                                peer_device_id,
                                local_device,
                                local_capabilities,
                                codec,
                                connect_duration,
                                buffer_budget: Arc::clone(admission.buffer_budget()),
                            },
                            admission,
                            local_version,
                            limits,
                            peer_policy,
                            _guard: guard,
                        };

                        let res = session
                            .handle_offer(session_shutdown, move |peer_info, offer| {
                                approve(peer_device_id, peer_info, offer)
                            })
                            .await;
                        session.close(b"session complete");
                        res
                    });
                }
            }
        }

        Self::drain_sessions(
            tasks,
            shutdown,
            &mut shutdown_rx,
            limits.shutdown_grace_period,
            &mut summary,
        )
        .await;

        self.shutdown().await;
        summary
    }

    async fn drain_sessions<T: 'static>(
        mut tasks: JoinSet<Result<T, TransportError>>,
        shutdown: ShutdownSignal,
        shutdown_rx: &mut watch::Receiver<bool>,
        grace_period: Duration,
        summary: &mut ServerSummary,
    ) {
        // When stopping only because max_sessions was reached, allow admitted transfers
        // to complete cleanly unless shutdown is later triggered.
        if !shutdown.is_cancelled() {
            while !tasks.is_empty() {
                tokio::select! {
                    changed = shutdown_rx.changed() => {
                        if changed.is_ok() && *shutdown_rx.borrow() {
                            break;
                        }
                    }
                    Some(joined) = tasks.join_next() => {
                        match joined {
                            Ok(Ok(_)) => summary.completed_sessions += 1,
                            Ok(Err(_)) | Err(_) => summary.rejected_or_failed_sessions += 1,
                        }
                    }
                }
            }
        }

        if tasks.is_empty() {
            return;
        }

        let drain = tokio::time::timeout(grace_period, async {
            while let Some(joined) = tasks.join_next().await {
                match joined {
                    Ok(Ok(_)) => summary.completed_sessions += 1,
                    Ok(Err(_)) | Err(_) => summary.rejected_or_failed_sessions += 1,
                }
            }
        })
        .await;
        if drain.is_err() {
            tasks.abort_all();
        }
    }

    /// Initiates graceful endpoint shutdown and waits for active connections to close.
    pub async fn shutdown(&self) {
        self.endpoint.close(0u32.into(), b"server shutdown");
        self.endpoint.wait_idle().await;
    }
}

/// Admission-guarded server session holding an RAII [`SessionGuard`] permit and enforcing
/// [`SessionLimits`] deadlines on every control-stream operation.
pub struct ManagedPeerSession {
    inner: PeerConnection,
    admission: AdmissionController,
    local_version: ProtocolVersion,
    limits: SessionLimits,
    peer_policy: PeerPolicy,
    _guard: SessionGuard,
}

impl ManagedPeerSession {
    /// Re-evaluates the server [`PeerPolicy`] against live trust state, so a peer revoked after
    /// its TLS handshake (or between transfers) cannot start a new offer or resume.
    ///
    /// # Errors
    /// Returns [`TransportError::PeerNotTrusted`] and closes the connection when refused.
    pub fn ensure_peer_admitted(&self) -> Result<(), TransportError> {
        if let Err(rejection) = self.peer_policy.admits(&self.inner.peer_device_id) {
            self.inner.close(b"peer not trusted");
            return Err(TransportError::PeerNotTrusted(rejection.to_string()));
        }
        Ok(())
    }

    /// Returns the authenticated peer's certificate [`DeviceId`].
    #[must_use]
    pub const fn peer_device_id(&self) -> DeviceId {
        self.inner.peer_device_id()
    }

    /// Returns the peer's remote UDP socket address.
    #[must_use]
    pub fn remote_address(&self) -> SocketAddr {
        self.inner.remote_address()
    }

    /// Returns the measured QUIC + TLS handshake duration.
    #[must_use]
    pub const fn connect_duration(&self) -> Duration {
        self.inner.connect_duration()
    }

    /// Executes the Phase 1/1.6 receiver control exchange enforcing stage deadlines,
    /// capability intersection, `Transfer` state machine transitions, and cancellation.
    ///
    /// # Errors
    /// Returns [`TransportError`] if deadlines expire, cancellation triggers, identity
    /// or capability negotiation fails, or stream I/O errors occur.
    pub async fn handle_offer<F, Fut>(
        &self,
        shutdown_rx: watch::Receiver<bool>,
        approve: F,
    ) -> Result<ReceiverSessionOutcome, TransportError>
    where
        F: FnOnce(DeviceInfo, TransferOffer) -> Fut,
        Fut: Future<Output = Result<(), Option<String>>>,
    {
        self.ensure_peer_admitted()?;
        let policy = self.peer_policy.clone();
        let peer = self.inner.peer_device_id;
        let gated = move |info, offer| {
            let fut = approve(info, offer);
            async move {
                fut.await?;
                // Re-check after (possibly long) interactive approval: revocation wins.
                policy.admits(&peer).map_err(|r| Some(r.to_string()))
            }
        };
        self.inner
            .handle_receiver_offer_internal(self.local_version, self.limits, shutdown_rx, gated)
            .await
    }

    /// Executes a full Phase 2 multi-file transfer or resume reception backed by `storage`.
    ///
    /// # Errors
    /// Returns [`TransportError`] on timeout, storage/quota/digest rejection, pause, cancellation,
    /// or connection drop.
    pub async fn handle_transfer<F, Fut>(
        &self,
        storage: &Arc<StorageManager>,
        shutdown_rx: watch::Receiver<bool>,
        approve: F,
        progress_tx: Option<mpsc::Sender<TransferProgressEvent>>,
    ) -> Result<ReceiverTransferOutcome, TransportError>
    where
        F: FnOnce(DeviceInfo, TransferOffer) -> Fut,
        Fut: Future<Output = Result<(), Option<String>>>,
    {
        self.handle_transfer_with_control(storage, shutdown_rx, approve, None, progress_tx)
            .await
    }

    /// Executes a full Phase 2 multi-file transfer or resume reception backed by `storage`,
    /// accepting an optional local [`TransferControlHandle`] receiver for pause/cancel control.
    ///
    /// # Errors
    /// Returns [`TransportError`] on timeout, storage/quota/digest rejection, pause, cancellation,
    /// or connection drop.
    pub async fn handle_transfer_with_control<F, Fut>(
        &self,
        storage: &Arc<StorageManager>,
        shutdown_rx: watch::Receiver<bool>,
        approve: F,
        control_rx: Option<mpsc::Receiver<LocalControlCommand>>,
        progress_tx: Option<mpsc::Sender<TransferProgressEvent>>,
    ) -> Result<ReceiverTransferOutcome, TransportError>
    where
        F: FnOnce(DeviceInfo, TransferOffer) -> Fut,
        Fut: Future<Output = Result<(), Option<String>>>,
    {
        // Covers both new offers and resume requests on this connection.
        self.ensure_peer_admitted()?;
        let policy = self.peer_policy.clone();
        let peer = self.inner.peer_device_id;
        let gated = move |info, offer| {
            let fut = approve(info, offer);
            async move {
                fut.await?;
                policy.admits(&peer).map_err(|r| Some(r.to_string()))
            }
        };
        handle_receiver_transfer(
            &self.inner.connection,
            &self.inner.codec,
            &self.admission,
            &self.inner.local_device,
            &self.inner.local_capabilities,
            self.local_version,
            self.inner.peer_device_id,
            self.limits,
            storage,
            shutdown_rx,
            gated,
            control_rx,
            progress_tx,
        )
        .await
    }

    /// Gracefully closes this session's QUIC connection.
    pub fn close(&self, reason: &[u8]) {
        self.inner.close(reason);
    }
}

/// Initiating QUIC sender endpoint.
pub struct MeshDropClient {
    endpoint: quinn::Endpoint,
    identity: CertificateBundle,
    local_device: DeviceInfo,
    local_capabilities: PeerCapabilities,
    codec: FrameCodec,
    buffer_budget: Arc<ChunkBufferBudget>,
}

impl MeshDropClient {
    /// Creates a QUIC client endpoint bound to `bind_addr` (typically `0.0.0.0:0`).
    ///
    /// # Errors
    /// Returns [`TransportError::Io`] if binding the UDP socket fails.
    pub fn bind(
        bind_addr: SocketAddr,
        identity: CertificateBundle,
        local_device: DeviceInfo,
    ) -> Result<Self, TransportError> {
        Self::bind_with_capabilities(
            bind_addr,
            identity,
            local_device,
            PeerCapabilities::phase1_default(),
        )
    }

    /// Creates a Phase 2 QUIC client endpoint with `PeerCapabilities::phase2_default()`.
    ///
    /// # Errors
    /// Returns [`TransportError`] if capabilities are invalid or UDP bind fails.
    pub fn bind_phase2(
        bind_addr: SocketAddr,
        identity: CertificateBundle,
        local_device: DeviceInfo,
    ) -> Result<Self, TransportError> {
        Self::bind_with_capabilities(
            bind_addr,
            identity,
            local_device,
            PeerCapabilities::phase2_default(),
        )
    }

    /// Creates a Phase 2 QUIC client endpoint sharing an explicit [`ChunkBufferBudget`].
    ///
    /// # Errors
    /// Returns [`TransportError`] if capabilities are invalid or UDP bind fails.
    pub fn bind_phase2_with_budget(
        bind_addr: SocketAddr,
        identity: CertificateBundle,
        local_device: DeviceInfo,
        buffer_budget: Arc<ChunkBufferBudget>,
    ) -> Result<Self, TransportError> {
        let local_capabilities = PeerCapabilities::phase2_default();
        local_capabilities.validate()?;
        let endpoint = quinn::Endpoint::client(bind_addr)?;
        debug!(
            addr = %endpoint.local_addr()?,
            device_id = %identity.device_id.short_hex(),
            "QUIC sender endpoint bound"
        );
        Ok(Self {
            endpoint,
            identity,
            local_device,
            local_capabilities,
            codec: FrameCodec::default(),
            buffer_budget,
        })
    }

    /// Creates a QUIC client endpoint with explicit [`PeerCapabilities`].
    ///
    /// # Errors
    /// Returns [`TransportError`] if capabilities are invalid or UDP bind fails.
    pub fn bind_with_capabilities(
        bind_addr: SocketAddr,
        identity: CertificateBundle,
        local_device: DeviceInfo,
        local_capabilities: PeerCapabilities,
    ) -> Result<Self, TransportError> {
        local_capabilities.validate()?;
        let endpoint = quinn::Endpoint::client(bind_addr)?;
        debug!(
            addr = %endpoint.local_addr()?,
            device_id = %identity.device_id.short_hex(),
            "QUIC sender endpoint bound"
        );
        Ok(Self {
            endpoint,
            identity,
            local_device,
            local_capabilities,
            codec: FrameCodec::default(),
            buffer_budget: Arc::new(ChunkBufferBudget::new(
                meshdrop_core::MAX_BUFFERED_CHUNK_MEMORY,
            )),
        })
    }

    /// Returns the shared [`ChunkBufferBudget`] backing chunk allocations on this client.
    #[must_use]
    pub const fn buffer_budget(&self) -> &Arc<ChunkBufferBudget> {
        &self.buffer_budget
    }

    /// Connects to `remote_addr`, enforcing TLS 1.3 and pinning the server certificate
    /// to `expected_peer_fingerprint`.
    ///
    /// # Errors
    /// Returns [`TransportError`] on timeout, invalid/mismatched server certificate,
    /// or QUIC connection failure.
    pub async fn connect(
        &self,
        remote_addr: SocketAddr,
        expected_peer_fingerprint: DeviceId,
        timeout: Duration,
    ) -> Result<PeerConnection, TransportError> {
        let client_config = build_client_config(&self.identity, expected_peer_fingerprint)?;
        let started = Instant::now();

        let connecting = self
            .endpoint
            .connect_with(client_config, remote_addr, SYNTHETIC_SERVER_NAME)
            .map_err(|e| TransportError::ConnectStart {
                addr: remote_addr,
                reason: e.to_string(),
            })?;

        let connection = tokio::time::timeout(timeout, connecting)
            .await
            .map_err(|_| TransportError::ConnectTimeout {
                addr: remote_addr,
                timeout,
            })??;

        let connect_duration = started.elapsed();
        let peer_device_id = extract_peer_device_id(&connection)?;
        if peer_device_id != expected_peer_fingerprint {
            return Err(TransportError::IdentityMismatch {
                tls_id: peer_device_id,
                claimed_id: expected_peer_fingerprint,
            });
        }

        info!(
            remote = %remote_addr,
            peer_id = %peer_device_id.short_hex(),
            connect_ms = connect_duration.as_secs_f64() * 1000.0,
            "Established pinned QUIC + TLS 1.3 connection"
        );

        Ok(PeerConnection {
            connection,
            peer_device_id,
            local_device: self.local_device.clone(),
            local_capabilities: self.local_capabilities.clone(),
            codec: self.codec,
            connect_duration,
            buffer_budget: Arc::clone(&self.buffer_budget),
        })
    }

    /// Closes the client endpoint and waits for in-flight packets to drain.
    pub async fn shutdown(&self) {
        self.endpoint.close(0u32.into(), b"client shutdown");
        self.endpoint.wait_idle().await;
    }
}

/// Authenticated QUIC client connection wrapper.
pub struct PeerConnection {
    connection: quinn::Connection,
    peer_device_id: DeviceId,
    local_device: DeviceInfo,
    local_capabilities: PeerCapabilities,
    codec: FrameCodec,
    connect_duration: Duration,
    buffer_budget: Arc<ChunkBufferBudget>,
}

impl PeerConnection {
    /// Returns the authenticated peer's certificate [`DeviceId`].
    #[must_use]
    pub const fn peer_device_id(&self) -> DeviceId {
        self.peer_device_id
    }

    /// Returns the peer's remote UDP socket address.
    #[must_use]
    pub fn remote_address(&self) -> SocketAddr {
        self.connection.remote_address()
    }

    /// Returns the measured QUIC + TLS handshake duration.
    #[must_use]
    pub const fn connect_duration(&self) -> Duration {
        self.connect_duration
    }

    /// Opens a raw bidirectional QUIC stream on an outgoing client connection.
    ///
    /// Note: Exposed for client-side protocol/security testing and Phase 2 data streams;
    /// server-side admission is always enforced by [`MeshDropServer`].
    ///
    /// # Errors
    /// Returns [`TransportError::Connection`] if the connection is closed or errored.
    pub async fn open_bi(&self) -> Result<(quinn::SendStream, quinn::RecvStream), TransportError> {
        Ok(self.connection.open_bi().await?)
    }

    /// Opens a raw unidirectional QUIC stream on an outgoing client connection.
    ///
    /// # Errors
    /// Returns [`TransportError::Connection`] if the connection is closed or errored.
    pub async fn open_uni(&self) -> Result<quinn::SendStream, TransportError> {
        Ok(self.connection.open_uni().await?)
    }

    /// Sends one or more local files over QUIC using Phase 2 chunked streaming, per-chunk and
    /// whole-file BLAKE3 verification, bounded concurrency/memory, and pause/cancel control.
    ///
    /// # Errors
    /// Returns [`TransportError`] on file validation error, connection/protocol failure, source
    /// file change, or failure to receive `TransferComplete`.
    pub async fn send_files(
        &self,
        file_paths: Vec<std::path::PathBuf>,
        note: Option<String>,
        config: TransferExecutionConfig,
        control_rx: Option<mpsc::Receiver<LocalControlCommand>>,
        progress_tx: Option<mpsc::Sender<TransferProgressEvent>>,
    ) -> Result<SenderTransferOutcome, TransportError> {
        let mut eff_cfg = config;
        if eff_cfg.buffer_budget.is_none() {
            eff_cfg.buffer_budget = Some(Arc::clone(&self.buffer_budget));
        }
        execute_sender_transfer(
            &self.connection,
            &self.codec,
            &self.local_device,
            &self.local_capabilities,
            self.peer_device_id,
            file_paths,
            note,
            eff_cfg,
            control_rx,
            progress_tx,
        )
        .await
    }

    /// Resumes an interrupted or paused transfer identified by `transfer_id` using the
    /// persisted sender state record in `config.sender_state_dir`.
    ///
    /// # Errors
    /// Returns [`TransportError`] if local source files changed, receiver rejects resume,
    /// or streaming fails before `TransferComplete`.
    pub async fn resume_transfer(
        &self,
        transfer_id: TransferId,
        config: TransferExecutionConfig,
        control_rx: Option<mpsc::Receiver<LocalControlCommand>>,
        progress_tx: Option<mpsc::Sender<TransferProgressEvent>>,
    ) -> Result<SenderTransferOutcome, TransportError> {
        let mut eff_cfg = config;
        if eff_cfg.buffer_budget.is_none() {
            eff_cfg.buffer_budget = Some(Arc::clone(&self.buffer_budget));
        }
        execute_sender_resume(
            &self.connection,
            &self.codec,
            &self.local_device,
            &self.local_capabilities,
            self.peer_device_id,
            transfer_id,
            eff_cfg,
            control_rx,
            progress_tx,
        )
        .await
    }

    /// Executes the sender control flow with default [`SessionLimits`].
    ///
    /// # Errors
    /// Returns [`TransportError`] if handshake, capability negotiation, or stream I/O fails.
    pub async fn run_sender_offer(
        &self,
        offer: TransferOffer,
        measure_ping: bool,
    ) -> Result<SenderSessionOutcome, TransportError> {
        self.run_sender_offer_with_limits(offer, measure_ping, SessionLimits::default())
            .await
    }

    /// Executes the sender control flow enforcing explicit [`SessionLimits`],
    /// capability negotiation verification, and the core [`Transfer`] state machine.
    ///
    /// # Errors
    /// Returns [`TransportError`] on deadline expiry, capability rejection, or I/O error.
    pub async fn run_sender_offer_with_limits(
        &self,
        offer: TransferOffer,
        measure_ping: bool,
        limits: SessionLimits,
    ) -> Result<SenderSessionOutcome, TransportError> {
        let (mut send, mut recv) = self.open_bi().await?;
        let (peer_device, expected_negotiated, protocol_handshake) = client_control_handshake(
            &self.codec,
            &self.local_device,
            &self.local_capabilities,
            self.peer_device_id,
            limits.client_hello_timeout,
            &mut send,
            &mut recv,
        )
        .await?;

        let offer_digest = offer.canonical_digest(expected_negotiated.version)?;

        if offer.files.len() > expected_negotiated.max_files_per_transfer as usize
            || offer.total_size_bytes > expected_negotiated.max_total_transfer_bytes
        {
            return Err(TransportError::Core(CoreError::InvalidOffer(
                "offer exceeds negotiated peer transfer limits".to_string(),
            )));
        }

        let mut transfer = Transfer::new(
            offer.transfer_id,
            TransferRole::Sender,
            self.peer_device_id,
            expected_negotiated.version,
            offer_digest,
        );
        transfer.mark_offered()?;

        let expected_transfer_id = offer.transfer_id;
        self.codec
            .write_message(&mut send, &ControlMessage::TransferOffer(offer))
            .await?;

        let response_timeout = limits.approval_timeout.max(limits.control_message_timeout);
        let response = tokio::time::timeout(response_timeout, self.codec.read_message(&mut recv))
            .await
            .map_err(|_| TransportError::SessionTimeout {
                stage: "TransferDecision",
                timeout: response_timeout,
            })??;

        let decision = match response {
            ControlMessage::TransferAccept(accept) => {
                if accept.transfer_id != expected_transfer_id {
                    return Err(TransportError::TransferIdMismatch);
                }
                accept.validate()?;
                if accept.chunk_size_bytes < expected_negotiated.min_chunk_size_bytes
                    || accept.chunk_size_bytes > expected_negotiated.max_chunk_size_bytes
                {
                    return Err(TransportError::CapabilityNegotiationMismatch(format!(
                        "TransferAccept chunk_size_bytes {} outside negotiated range [{}..={}]",
                        accept.chunk_size_bytes,
                        expected_negotiated.min_chunk_size_bytes,
                        expected_negotiated.max_chunk_size_bytes
                    )));
                }
                transfer.accept()?;
                OfferDecision::Accepted(accept)
            }
            ControlMessage::TransferReject(reject) => {
                if reject.transfer_id != expected_transfer_id {
                    return Err(TransportError::TransferIdMismatch);
                }
                transfer.reject(reject.reason.clone())?;
                OfferDecision::Rejected(reject)
            }
            ControlMessage::Error(err) => {
                let _ = transfer.fail(err.message.clone(), false);
                return Err(TransportError::RemoteProtocolError {
                    code: format!("{:?}", err.code),
                    message: err.message,
                });
            }
            other => {
                let _ = transfer.fail(format!("unexpected {}", other.kind()), false);
                return Err(TransportError::UnexpectedControlMessage {
                    expected: "TransferAccept or TransferReject",
                    actual: other.kind(),
                });
            }
        };

        let control_ping_rtt = if measure_ping {
            let ping_started = Instant::now();
            self.codec
                .write_message(
                    &mut send,
                    &ControlMessage::Ping(Ping {
                        nonce: 1,
                        timestamp_ms: 0,
                    }),
                )
                .await?;
            let pong_msg = tokio::time::timeout(
                limits.control_message_timeout,
                self.codec.read_message(&mut recv),
            )
            .await
            .map_err(|_| TransportError::SessionTimeout {
                stage: "Pong",
                timeout: limits.control_message_timeout,
            })??;
            match pong_msg {
                ControlMessage::Pong(pong) if pong.nonce == 1 => Some(ping_started.elapsed()),
                ControlMessage::Pong(_) => None,
                other => {
                    return Err(TransportError::UnexpectedControlMessage {
                        expected: "Pong",
                        actual: other.kind(),
                    });
                }
            }
        } else {
            None
        };

        send.finish()?;

        Ok(SenderSessionOutcome {
            peer_device,
            negotiated: expected_negotiated,
            decision,
            transfer,
            metrics: ConnectionMetrics {
                quic_tls_connect: self.connect_duration,
                protocol_handshake,
                control_ping_rtt,
            },
        })
    }

    async fn handle_receiver_offer_internal<F, Fut>(
        &self,
        local_version: ProtocolVersion,
        limits: SessionLimits,
        mut shutdown_rx: watch::Receiver<bool>,
        approve: F,
    ) -> Result<ReceiverSessionOutcome, TransportError>
    where
        F: FnOnce(DeviceInfo, TransferOffer) -> Fut,
        Fut: Future<Output = Result<(), Option<String>>>,
    {
        let (mut send, mut recv) = read_with_deadline_and_cancel(
            limits.client_hello_timeout,
            "AcceptControlStream",
            &mut shutdown_rx,
            self.connection.accept_bi(),
        )
        .await?
        .map_err(TransportError::Connection)?;

        let hs_ctx = ServerHandshakeCtx {
            codec: &self.codec,
            local_device: &self.local_device,
            local_capabilities: &self.local_capabilities,
            local_version,
            peer_device_id: self.peer_device_id,
            limits,
        };
        let (peer_device, negotiated, protocol_handshake) =
            server_control_handshake(&hs_ctx, &mut shutdown_rx, &mut send, &mut recv).await?;

        let offer_frame = read_with_deadline_and_cancel(
            limits.control_message_timeout,
            "TransferOffer",
            &mut shutdown_rx,
            self.codec.read_message(&mut recv),
        )
        .await;

        let offer = match offer_frame {
            Ok(Ok(ControlMessage::TransferOffer(offer))) => offer,
            Ok(Ok(other)) => {
                let err_msg = ControlMessage::Error(ProtocolErrorMessage {
                    code: ProtocolErrorCode::UnexpectedMessage,
                    message: format!("expected TransferOffer, got {}", other.kind()),
                });
                send_terminal_control_message(&self.codec, &mut send, &err_msg).await;
                return Err(TransportError::UnexpectedControlMessage {
                    expected: "TransferOffer",
                    actual: other.kind(),
                });
            }
            Ok(Err(e)) => {
                let err_msg = ControlMessage::Error(ProtocolErrorMessage {
                    code: ProtocolErrorCode::InvalidMetadata,
                    message: e.to_string(),
                });
                send_terminal_control_message(&self.codec, &mut send, &err_msg).await;
                return Err(TransportError::Protocol(e));
            }
            Err(timeout_or_cancel) => {
                let err_msg = ControlMessage::Error(ProtocolErrorMessage {
                    code: ProtocolErrorCode::SessionTimeout,
                    message: timeout_or_cancel.to_string(),
                });
                send_terminal_control_message(&self.codec, &mut send, &err_msg).await;
                return Err(timeout_or_cancel);
            }
        };

        if offer.sender_device_id != self.peer_device_id {
            let err_msg = ControlMessage::Error(ProtocolErrorMessage {
                code: ProtocolErrorCode::IdentityMismatch,
                message: "TransferOffer sender_device_id does not match TLS certificate"
                    .to_string(),
            });
            send_terminal_control_message(&self.codec, &mut send, &err_msg).await;
            return Err(TransportError::IdentityMismatch {
                tls_id: self.peer_device_id,
                claimed_id: offer.sender_device_id,
            });
        }

        if offer.files.len() > negotiated.max_files_per_transfer as usize
            || offer.total_size_bytes > negotiated.max_total_transfer_bytes
        {
            let err_msg = ControlMessage::Error(ProtocolErrorMessage {
                code: ProtocolErrorCode::InvalidMetadata,
                message: "TransferOffer exceeds negotiated transfer resource limits".to_string(),
            });
            send_terminal_control_message(&self.codec, &mut send, &err_msg).await;
            return Err(TransportError::Core(CoreError::InvalidOffer(
                "offer exceeds negotiated limits".to_string(),
            )));
        }

        let offer_digest = offer.canonical_digest(negotiated.version)?;
        let mut transfer = Transfer::new(
            offer.transfer_id,
            TransferRole::Receiver,
            self.peer_device_id,
            negotiated.version,
            offer_digest,
        );
        transfer.verify_binding(self.peer_device_id, offer.transfer_id, offer_digest)?;
        transfer.mark_awaiting_approval()?;

        let approval_result = tokio::select! {
            changed = shutdown_rx.changed() => {
                let _ = changed;
                let _ = transfer.cancel(Some("Receiver shutting down".to_string()));
                let reject = ControlMessage::TransferReject(TransferReject {
                    transfer_id: offer.transfer_id,
                    reason: Some("Receiver shutting down".to_string()),
                });
                send_terminal_control_message(&self.codec, &mut send, &reject).await;
                return Err(TransportError::Cancelled);
            }
            res = tokio::time::timeout(
                limits.approval_timeout,
                approve(peer_device.clone(), offer.clone()),
            ) => {
                match res {
                    Ok(decision) => decision,
                    Err(_) => {
                        let _ = transfer.fail("Approval timed out", false);
                        let reject = ControlMessage::TransferReject(TransferReject {
                            transfer_id: offer.transfer_id,
                            reason: Some(format!(
                                "Approval timed out after {:?}",
                                limits.approval_timeout
                            )),
                        });
                        send_terminal_control_message(&self.codec, &mut send, &reject).await;
                        return Err(TransportError::ApprovalTimeout {
                            timeout: limits.approval_timeout,
                        });
                    }
                }
            }
        };

        let accepted = match approval_result {
            Ok(()) => {
                transfer.accept()?;
                let accepted_chunk_size = offer
                    .preferred_chunk_size_bytes
                    .unwrap_or(DEFAULT_CHUNK_SIZE_BYTES)
                    .clamp(
                        negotiated.min_chunk_size_bytes,
                        negotiated.max_chunk_size_bytes,
                    );
                let msg = ControlMessage::TransferAccept(TransferAccept {
                    transfer_id: offer.transfer_id,
                    chunk_size_bytes: accepted_chunk_size,
                });
                self.codec.write_message(&mut send, &msg).await?;
                true
            }
            Err(reason) => {
                transfer.reject(reason.clone())?;
                let msg = ControlMessage::TransferReject(TransferReject {
                    transfer_id: offer.transfer_id,
                    reason,
                });
                self.codec.write_message(&mut send, &msg).await?;
                false
            }
        };

        loop {
            match read_with_deadline_and_cancel(
                limits.control_message_timeout,
                "PostDecisionControl",
                &mut shutdown_rx,
                self.codec.read_message(&mut recv),
            )
            .await
            {
                Ok(Ok(ControlMessage::Ping(ping))) => {
                    let pong = ControlMessage::Pong(Pong {
                        nonce: ping.nonce,
                        timestamp_ms: ping.timestamp_ms,
                    });
                    self.codec.write_message(&mut send, &pong).await?;
                }
                Ok(Ok(other)) => {
                    warn!(
                        kind = other.kind(),
                        "Ignoring trailing message after offer decision"
                    );
                    break;
                }
                Ok(Err(ProtocolError::UnexpectedEof)) => break,
                Ok(Err(e)) => {
                    debug!(error = %e, "Control stream closed after decision");
                    break;
                }
                Err(TransportError::SessionTimeout { .. }) => {
                    debug!("Idle control stream closed after deadline");
                    break;
                }
                Err(e) => {
                    debug!(error = %e, "Control stream cancelled");
                    break;
                }
            }
        }

        let _ = send.finish();

        Ok(ReceiverSessionOutcome {
            peer_tls_id: self.peer_device_id,
            peer_device,
            negotiated,
            offer,
            transfer,
            accepted,
            protocol_handshake,
        })
    }

    /// Gracefully closes this QUIC connection.
    pub fn close(&self, reason: &[u8]) {
        self.connection.close(0u32.into(), reason);
    }
}

pub(crate) fn extract_peer_device_id(
    connection: &quinn::Connection,
) -> Result<DeviceId, TransportError> {
    let identity = connection
        .peer_identity()
        .ok_or(TransportError::PeerIdentityMissing)?;
    let certs = identity
        .downcast::<Vec<CertificateDer<'static>>>()
        .map_err(|_| TransportError::PeerIdentityMissing)?;
    let leaf = certs.first().ok_or(TransportError::PeerIdentityMissing)?;
    crate::cert::device_id_from_certificate(leaf)
}
