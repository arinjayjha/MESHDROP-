//! `MeshDropNode`: the single engine object the Android app holds.
//!
//! The node owns a private multi-threaded Tokio runtime. Exported `async` methods spawn onto it
//! and await the `JoinHandle`, so they can be driven by Kotlin coroutines without any Tokio
//! context on the foreign side. Background tasks never hold the node itself (only `Arc<Shared>`),
//! so dropping the node from Kotlin always shuts the runtime down from a non-runtime thread.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError, RwLock};
use std::time::{Duration, Instant};

use meshdrop_core::{
    DeviceId, DeviceInfo, PairingInvite, TransferId, TransferState, TrustResolver,
    DEFAULT_CHUNK_SIZE_BYTES, MAX_BUFFERED_CHUNK_MEMORY, MAX_CONCURRENT_DATA_STREAMS,
};
use meshdrop_protocol::TransferOffer;
use meshdrop_storage::{
    now_unix_ms, SenderStateStore, StateDir, StorageConfig, StorageManager, TrustStore,
};
use meshdrop_transport::{
    default_address_hints, join_pairing, load_or_create_identity, CertificateBundle,
    ChunkBufferBudget, Discovery, DiscoveryEvent, ManagedPeerSession, MeshDropClient,
    MeshDropServer, PairingHost, PeerPolicy, ReceiverTransferOutcome, SenderTransferOutcome,
    SenderTransferStatus, SessionLimits, ShutdownSignal, TransferControlHandle,
    TransferExecutionConfig, TransferProgressEvent, TransportError,
};
use tokio::runtime::{Handle, Runtime};
use tokio::sync::{mpsc, oneshot, watch};
use tokio::task::JoinSet;
use tracing::{info, warn};

use crate::types::{
    IncomingOffer, InviteInfo, MeshDropError, NearbyDevice, NodeConfig, NodeEventListener,
    PeerInfo, ReceiverStatus, ResumableTransfer, TransferDirection, TransferFile, TransferOutcome,
    TransferProgress, TransferResult,
};

type FfiResult<T> = Result<T, MeshDropError>;
type ApprovalReply = Result<(), Option<String>>;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const RECEIVER_DRAIN_GRACE: Duration = Duration::from_secs(5);

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

fn invalid(message: impl Into<String>) -> MeshDropError {
    MeshDropError::InvalidInput {
        detail: message.into(),
    }
}

fn parse_device_id(hex: &str) -> FfiResult<DeviceId> {
    DeviceId::from_hex(hex).map_err(|e| invalid(format!("invalid device id: {e}")))
}

fn parse_addr(addr: &str) -> FfiResult<SocketAddr> {
    addr.trim()
        .parse()
        .map_err(|_| invalid(format!("invalid address '{addr}' (expected ip:port)")))
}

fn join_error(e: tokio::task::JoinError) -> MeshDropError {
    MeshDropError::Network {
        detail: format!("engine task failed: {e}"),
    }
}

/// State shared with background tasks.
struct Shared {
    identity: CertificateBundle,
    device: RwLock<DeviceInfo>,
    trust: Arc<TrustStore>,
    listener: Arc<dyn NodeEventListener>,
    sender_state_dir: PathBuf,
    budget: Arc<ChunkBufferBudget>,
    pending_offers: Mutex<HashMap<u64, oneshot::Sender<ApprovalReply>>>,
    jobs: Mutex<HashMap<String, TransferControlHandle>>,
    nearby: Mutex<HashMap<DeviceId, Vec<SocketAddr>>>,
    next_id: AtomicU64,
}

impl Shared {
    fn next_id(&self) -> u64 {
        self.next_id.fetch_add(1, Ordering::Relaxed)
    }

    fn device(&self) -> DeviceInfo {
        self.device
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    fn peer_label(&self, id: &DeviceId) -> Option<String> {
        self.trust.get(id).map(|p| p.label)
    }
}

struct ReceiverHandle {
    stop: watch::Sender<bool>,
    port: u16,
    destination: String,
}

/// Removes a pending offer and notifies the UI when the approval future ends for any reason
/// (answered, timed out by the transport, or connection dropped).
struct PendingOfferGuard {
    shared: Arc<Shared>,
    request_id: u64,
}

impl Drop for PendingOfferGuard {
    fn drop(&mut self) {
        lock(&self.shared.pending_offers).remove(&self.request_id);
        self.shared.listener.on_offer_closed(self.request_id);
    }
}

/// Handle for an in-progress pairing invite (the "show QR code" screen).
#[derive(uniffi::Object)]
pub struct PairingSession {
    invite_uri: String,
    expires_at_ms: u64,
    host: Mutex<Option<PairingHost>>,
    cancel: Mutex<Option<oneshot::Sender<()>>>,
    cancel_rx: Mutex<Option<oneshot::Receiver<()>>>,
    handle: Handle,
}

#[uniffi::export]
impl PairingSession {
    /// The `meshdrop://pair?...` link to render as a QR code.
    #[must_use]
    pub fn invite_uri(&self) -> String {
        self.invite_uri.clone()
    }

    /// Invite expiry (Unix ms).
    #[must_use]
    pub const fn expires_at_ms(&self) -> u64 {
        self.expires_at_ms
    }

    /// Waits until a device joins (returns it, already trusted), the invite expires, or
    /// `cancel()` is called. Can be awaited once.
    ///
    /// # Errors
    /// Returns [`MeshDropError::Pairing`] on expiry, cancellation, or repeated bad proofs.
    pub async fn wait(&self) -> FfiResult<PeerInfo> {
        let host = lock(&self.host)
            .take()
            .ok_or_else(|| MeshDropError::Pairing {
                detail: "pairing session already awaited".into(),
            })?;
        let cancel_rx = lock(&self.cancel_rx).take();
        let task = self.handle.spawn(async move {
            let run = host.run();
            match cancel_rx {
                Some(rx) => tokio::select! {
                    res = run => res.map(Some),
                    _ = rx => Ok(None),
                },
                None => run.await.map(Some),
            }
        });
        match task.await.map_err(join_error)? {
            Ok(Some(peer)) => Ok(PeerInfo {
                device_id: peer.device.device_id.to_hex(),
                short_id: peer.device.device_id.short_hex(),
                label: peer.device.name,
                trusted: true,
                paired_at_ms: now_unix_ms(),
                revoked_at_ms: None,
                address_hints: Vec::new(),
            }),
            Ok(None) => Err(MeshDropError::Pairing {
                detail: "pairing cancelled".into(),
            }),
            Err(e) => Err(e.into()),
        }
    }

    /// Cancels the invite (closing the pairing endpoint).
    pub fn cancel(&self) {
        if let Some(tx) = lock(&self.cancel).take() {
            let _ = tx.send(());
        }
        // Dropping an un-awaited host closes its endpoint.
        let host = lock(&self.host).take();
        if let Some(host) = host {
            let _guard = self.handle.enter();
            drop(host);
        }
    }
}

/// The MeshDrop engine instance.
#[derive(uniffi::Object)]
pub struct MeshDropNode {
    runtime: Mutex<Option<Runtime>>,
    handle: Handle,
    shared: Arc<Shared>,
    receive_port: u16,
    receiver: Mutex<Option<ReceiverHandle>>,
    discovery: Mutex<Option<Discovery>>,
}

impl Drop for MeshDropNode {
    fn drop(&mut self) {
        if let Some(receiver) = lock(&self.receiver).take() {
            let _ = receiver.stop.send(true);
        }
        if let Some(discovery) = lock(&self.discovery).take() {
            discovery.stop();
        }
        if let Some(rt) = lock(&self.runtime).take() {
            rt.shutdown_background();
        }
    }
}

#[uniffi::export]
impl MeshDropNode {
    /// Opens (or creates) the device profile in `config.home_dir` and starts the engine.
    ///
    /// # Errors
    /// Returns [`MeshDropError`] if the profile cannot be opened or the runtime cannot start.
    #[uniffi::constructor]
    pub fn new(config: NodeConfig, listener: Arc<dyn NodeEventListener>) -> FfiResult<Arc<Self>> {
        let home = PathBuf::from(&config.home_dir);
        let state = StateDir::open_or_create(&home)?;
        let identity = load_or_create_identity(&state, &config.device_name)?.bundle;
        let trust = Arc::new(TrustStore::open(&home)?);
        let device = DeviceInfo {
            device_id: identity.device_id,
            name: config.device_name.clone(),
            platform: config.platform.clone(),
            app_version: config.app_version.clone(),
        };
        device.validate()?;
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(4)
            .thread_name("meshdrop-engine")
            .enable_all()
            .build()
            .map_err(|e| MeshDropError::Storage {
                detail: format!("failed to start engine runtime: {e}"),
            })?;
        let handle = runtime.handle().clone();
        info!(device = %identity.device_id.short_hex(), "MeshDrop node started");
        Ok(Arc::new(Self {
            runtime: Mutex::new(Some(runtime)),
            handle,
            shared: Arc::new(Shared {
                identity,
                device: RwLock::new(device),
                trust,
                listener,
                sender_state_dir: home.join("outgoing"),
                budget: Arc::new(ChunkBufferBudget::new(MAX_BUFFERED_CHUNK_MEMORY)),
                pending_offers: Mutex::new(HashMap::new()),
                jobs: Mutex::new(HashMap::new()),
                nearby: Mutex::new(HashMap::new()),
                next_id: AtomicU64::new(1),
            }),
            receive_port: config.receive_port,
            receiver: Mutex::new(None),
            discovery: Mutex::new(None),
        }))
    }

    // ----- identity -------------------------------------------------------------------------

    /// This device's 64-hex SPKI identity.
    #[must_use]
    pub fn device_id(&self) -> String {
        self.shared.identity.device_id.to_hex()
    }

    /// Short (16-hex) identity for display.
    #[must_use]
    pub fn short_device_id(&self) -> String {
        self.shared.identity.device_id.short_hex()
    }

    /// Current display name.
    #[must_use]
    pub fn device_name(&self) -> String {
        self.shared.device().name
    }

    /// Changes the display name used for new connections and pairings.
    ///
    /// # Errors
    /// Returns [`MeshDropError::InvalidInput`] for empty, oversized, or control-character names.
    pub fn set_device_name(&self, name: String) -> FfiResult<()> {
        let mut device = self.shared.device();
        device.name = name;
        device.validate()?;
        *self
            .shared
            .device
            .write()
            .unwrap_or_else(PoisonError::into_inner) = device;
        Ok(())
    }

    // ----- trusted devices -------------------------------------------------------------------

    /// All paired devices (trusted and revoked).
    #[must_use]
    pub fn list_peers(&self) -> Vec<PeerInfo> {
        self.shared
            .trust
            .list()
            .into_iter()
            .map(PeerInfo::from)
            .collect()
    }

    /// Renames a paired device.
    ///
    /// # Errors
    /// Returns [`MeshDropError`] for unknown ids or persistence failures.
    pub fn rename_peer(&self, device_id: String, label: String) -> FfiResult<()> {
        let id = parse_device_id(&device_id)?;
        if !self.shared.trust.rename(&id, &label)? {
            return Err(MeshDropError::NotFound { detail: device_id });
        }
        Ok(())
    }

    /// Revokes a paired device: new connections are refused and open ones cannot start transfers.
    ///
    /// # Errors
    /// Returns [`MeshDropError`] for unknown ids or persistence failures.
    pub fn revoke_peer(&self, device_id: String) -> FfiResult<()> {
        let id = parse_device_id(&device_id)?;
        if !self.shared.trust.revoke(&id)? {
            return Err(MeshDropError::NotFound { detail: device_id });
        }
        Ok(())
    }

    /// Deletes a paired device record.
    ///
    /// # Errors
    /// Returns [`MeshDropError`] for unknown ids or persistence failures.
    pub fn remove_peer(&self, device_id: String) -> FfiResult<()> {
        let id = parse_device_id(&device_id)?;
        if !self.shared.trust.remove(&id)? {
            return Err(MeshDropError::NotFound { detail: device_id });
        }
        Ok(())
    }

    // ----- pairing ---------------------------------------------------------------------------

    /// Creates a single-use pairing invite valid for `ttl_secs` (10..=600). `advertise_ips`
    /// (e.g. the Wi-Fi address) become address hints; empty = auto-detect.
    ///
    /// # Errors
    /// Returns [`MeshDropError`] if the pairing endpoint cannot be started.
    pub fn start_pairing(
        &self,
        ttl_secs: u32,
        advertise_ips: Vec<String>,
    ) -> FfiResult<Arc<PairingSession>> {
        let mut hints = Vec::new();
        for ip in &advertise_ips {
            hints.push(
                ip.trim()
                    .parse::<IpAddr>()
                    .map_err(|_| invalid(format!("invalid IP '{ip}'")))?,
            );
        }
        let bind = SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0));
        if hints.is_empty() {
            hints = default_address_hints(bind);
        }
        let _guard = self.handle.enter();
        let host = PairingHost::bind(
            bind,
            &self.shared.identity,
            self.shared.device(),
            Arc::clone(&self.shared.trust),
            &hints,
            Duration::from_secs(u64::from(ttl_secs.clamp(10, 600))),
            Some(self.advertised_receive_port()),
        )?;
        let (tx, rx) = oneshot::channel();
        Ok(Arc::new(PairingSession {
            invite_uri: host.invite().to_uri(),
            expires_at_ms: host.invite().expires_at_unix_ms,
            host: Mutex::new(Some(host)),
            cancel: Mutex::new(Some(tx)),
            cancel_rx: Mutex::new(Some(rx)),
            handle: self.handle.clone(),
        }))
    }

    /// Parses a scanned invite for a confirmation prompt.
    ///
    /// # Errors
    /// Returns [`MeshDropError::InvalidInput`] for malformed or expired invites.
    pub fn parse_invite(&self, invite_uri: String) -> FfiResult<InviteInfo> {
        let invite = PairingInvite::from_uri(&invite_uri)?;
        if invite.is_expired(now_unix_ms()) {
            return Err(invalid("this pairing code has expired"));
        }
        Ok(InviteInfo {
            host_device_id: invite.host_device_id.to_hex(),
            host_short_id: invite.host_device_id.short_hex(),
            host_name: invite.host_name.clone(),
            expires_at_ms: invite.expires_at_unix_ms,
            address_hints: invite
                .address_hints
                .iter()
                .map(ToString::to_string)
                .collect(),
            already_paired: self
                .shared
                .trust
                .trust_status(&invite.host_device_id)
                .is_trusted(),
        })
    }

    /// Joins a device showing a pairing QR code. On success both devices trust each other.
    ///
    /// # Errors
    /// Returns [`MeshDropError::Pairing`] if the invite is invalid/expired or proofs fail.
    pub async fn join_pairing(&self, invite_uri: String) -> FfiResult<PeerInfo> {
        let invite = PairingInvite::from_uri(&invite_uri)?;
        let shared = Arc::clone(&self.shared);
        let port = self.advertised_receive_port();
        let task = self.handle.spawn(async move {
            join_pairing(
                &shared.identity,
                shared.device(),
                &invite,
                &shared.trust,
                None,
                CONNECT_TIMEOUT,
                Some(port),
            )
            .await
            .map(|peer| (peer, shared))
        });
        let (peer, shared) = task.await.map_err(join_error)??;
        Ok(shared.trust.get(&peer.device.device_id).map_or_else(
            || PeerInfo {
                device_id: peer.device.device_id.to_hex(),
                short_id: peer.device.device_id.short_hex(),
                label: peer.device.name.clone(),
                trusted: true,
                paired_at_ms: now_unix_ms(),
                revoked_at_ms: None,
                address_hints: Vec::new(),
            },
            PeerInfo::from,
        ))
    }

    // ----- receiving -------------------------------------------------------------------------

    /// Starts accepting transfers from **paired devices only** into `destination_dir`.
    /// Paired devices are auto-accepted when `auto_accept` is set; otherwise every offer is
    /// surfaced via `on_incoming_offer`. Returns the bound port.
    ///
    /// # Errors
    /// Returns [`MeshDropError::AlreadyRunning`], or storage/network errors.
    pub fn start_receiver(&self, destination_dir: String, auto_accept: bool) -> FfiResult<u16> {
        let mut slot = lock(&self.receiver);
        if slot.is_some() {
            return Err(MeshDropError::AlreadyRunning);
        }
        let storage = Arc::new(StorageManager::open(StorageConfig::new(&destination_dir))?);
        let cleanup = storage.cleanup_stale_transfers()?;
        info!(?cleanup, "Receiver staging cleanup");
        let resolver: Arc<dyn TrustResolver> = self.shared.trust.clone();
        let _guard = self.handle.enter();
        let server = MeshDropServer::bind_with_limits_and_budget(
            SocketAddr::from((Ipv4Addr::UNSPECIFIED, self.receive_port)),
            &self.shared.identity,
            self.shared.device(),
            PeerPolicy::Trusted(resolver),
            SessionLimits::default(),
            meshdrop_core::ProtocolVersion::CURRENT,
            meshdrop_core::PeerCapabilities::phase2_default(),
            Arc::clone(&self.shared.budget),
        )?;
        let port = server.local_addr()?.port();
        let (stop_tx, stop_rx) = watch::channel(false);
        self.handle.spawn(receiver_loop(
            Arc::clone(&self.shared),
            server,
            storage,
            auto_accept,
            stop_rx,
        ));
        *slot = Some(ReceiverHandle {
            stop: stop_tx,
            port,
            destination: destination_dir,
        });
        Ok(port)
    }

    /// Stops the receiver; in-flight transfers are paused with resumable checkpoints.
    ///
    /// # Errors
    /// Returns [`MeshDropError::NotRunning`] if no receiver is active.
    pub fn stop_receiver(&self) -> FfiResult<()> {
        let receiver = lock(&self.receiver)
            .take()
            .ok_or(MeshDropError::NotRunning)?;
        let _ = receiver.stop.send(true);
        Ok(())
    }

    /// Current receiver state.
    #[must_use]
    pub fn receiver_status(&self) -> ReceiverStatus {
        lock(&self.receiver).as_ref().map_or(
            ReceiverStatus {
                running: false,
                port: None,
                destination: None,
            },
            |r| ReceiverStatus {
                running: !r.stop.is_closed(),
                port: Some(r.port),
                destination: Some(r.destination.clone()),
            },
        )
    }

    /// Answers an `on_incoming_offer` prompt.
    ///
    /// # Errors
    /// Returns [`MeshDropError::NotFound`] if the request already closed.
    pub fn respond_to_offer(
        &self,
        request_id: u64,
        accept: bool,
        reason: Option<String>,
    ) -> FfiResult<()> {
        let tx = lock(&self.shared.pending_offers)
            .remove(&request_id)
            .ok_or_else(|| MeshDropError::NotFound {
                detail: format!("offer request {request_id}"),
            })?;
        let reply = if accept {
            Ok(())
        } else {
            Err(reason.or_else(|| Some("Declined by receiver".into())))
        };
        let _ = tx.send(reply);
        Ok(())
    }

    // ----- sending ---------------------------------------------------------------------------

    /// Sends files to a paired device. `address` overrides discovery / remembered addresses.
    /// Returns a job id; progress and the result arrive via the listener.
    ///
    /// # Errors
    /// Returns [`MeshDropError`] if the peer is not paired, has no known address, or a path is
    /// not a readable file.
    pub fn send_files(
        &self,
        peer_device_id: String,
        address: Option<String>,
        paths: Vec<String>,
        note: Option<String>,
    ) -> FfiResult<String> {
        if paths.is_empty() {
            return Err(invalid("no files selected"));
        }
        let files: Vec<PathBuf> = paths.iter().map(PathBuf::from).collect();
        for f in &files {
            if !f.is_file() {
                return Err(invalid(format!("not a readable file: {}", f.display())));
            }
        }
        let peer = parse_device_id(&peer_device_id)?;
        let addr = self.resolve_address(&peer, address.as_deref())?;
        Ok(self.spawn_outgoing(peer, addr, OutgoingOp::Send { files, note }))
    }

    /// Resumes a paused / interrupted outgoing transfer. Returns a job id.
    ///
    /// # Errors
    /// Returns [`MeshDropError`] if the record is missing or the peer has no known address.
    pub fn resume_transfer(
        &self,
        transfer_id: String,
        address: Option<String>,
    ) -> FfiResult<String> {
        let tid = TransferId::from_hex(&transfer_id)
            .map_err(|e| invalid(format!("invalid transfer id: {e}")))?;
        let record = SenderStateStore::open_or_create(&self.shared.sender_state_dir)?.load(tid)?;
        let addr = self.resolve_address(&record.receiver_device_id, address.as_deref())?;
        Ok(self.spawn_outgoing(record.receiver_device_id, addr, OutgoingOp::Resume(tid)))
    }

    /// Outgoing transfers that can be resumed (survives app restarts).
    ///
    /// # Errors
    /// Returns [`MeshDropError::Storage`] if the resume directory is unreadable.
    pub fn list_resumable_transfers(&self) -> FfiResult<Vec<ResumableTransfer>> {
        let store = SenderStateStore::open_or_create(&self.shared.sender_state_dir)?;
        Ok(store
            .list()?
            .into_iter()
            .map(|r| ResumableTransfer {
                transfer_id: r.transfer_id.to_hex(),
                peer_device_id: r.receiver_device_id.to_hex(),
                peer_label: self.shared.peer_label(&r.receiver_device_id),
                total_bytes: r.total_size_bytes,
                saved_at_ms: r.saved_at_unix_ms,
                files: r
                    .files
                    .into_iter()
                    .map(|f| TransferFile {
                        name: f.metadata.relative_path,
                        size_bytes: f.metadata.size_bytes,
                        path: Some(f.source_path.to_string_lossy().into_owned()),
                        blake3_hex: f
                            .metadata
                            .blake3_hash
                            .map(|h| meshdrop_core::encode_hex(&h)),
                    })
                    .collect(),
            })
            .collect())
    }

    /// Forgets a resumable outgoing transfer.
    ///
    /// # Errors
    /// Returns [`MeshDropError`] for invalid ids or storage failures.
    pub fn discard_resumable_transfer(&self, transfer_id: String) -> FfiResult<()> {
        let tid = TransferId::from_hex(&transfer_id)
            .map_err(|e| invalid(format!("invalid transfer id: {e}")))?;
        SenderStateStore::open_or_create(&self.shared.sender_state_dir)?.remove(tid)?;
        Ok(())
    }

    /// Pauses an active transfer (incoming or outgoing), keeping resumable state.
    ///
    /// # Errors
    /// Returns [`MeshDropError::NotFound`] for unknown or finished jobs.
    pub fn pause_transfer(&self, job_id: String) -> FfiResult<()> {
        self.control(&job_id, true)
    }

    /// Cancels an active transfer permanently (partial data is deleted).
    ///
    /// # Errors
    /// Returns [`MeshDropError::NotFound`] for unknown or finished jobs.
    pub fn cancel_transfer(&self, job_id: String) -> FfiResult<()> {
        self.control(&job_id, false)
    }

    // ----- discovery -------------------------------------------------------------------------

    /// Starts LAN discovery. When `advertise` is set, this device is announced at its receiver
    /// port so paired devices can find it. Results arrive via `on_device_found/lost`.
    ///
    /// # Errors
    /// Returns [`MeshDropError::AlreadyRunning`] or a network error if mDNS cannot start.
    pub fn start_discovery(&self, advertise: bool) -> FfiResult<()> {
        let mut slot = lock(&self.discovery);
        if slot.is_some() {
            return Err(MeshDropError::AlreadyRunning);
        }
        let shared = Arc::clone(&self.shared);
        let port = advertise.then(|| self.advertised_receive_port());
        let discovery = Discovery::start(&self.shared.device(), port, move |event| {
            on_discovery_event(&shared, event);
        })?;
        *slot = Some(discovery);
        Ok(())
    }

    /// Stops LAN discovery.
    pub fn stop_discovery(&self) {
        if let Some(d) = lock(&self.discovery).take() {
            d.stop();
        }
        lock(&self.shared.nearby).clear();
    }
}

impl MeshDropNode {
    fn advertised_receive_port(&self) -> u16 {
        lock(&self.receiver)
            .as_ref()
            .map_or(self.receive_port, |r| r.port)
    }

    fn resolve_address(&self, peer: &DeviceId, explicit: Option<&str>) -> FfiResult<SocketAddr> {
        let record = self
            .shared
            .trust
            .get(peer)
            .ok_or_else(|| MeshDropError::NotTrusted {
                detail: "this device is not paired".into(),
            })?;
        if !self.shared.trust.trust_status(peer).is_trusted() {
            return Err(MeshDropError::NotTrusted {
                detail: format!("'{}' was revoked; pair again", record.label),
            });
        }
        if let Some(addr) = explicit {
            return parse_addr(addr);
        }
        if let Some(addr) = lock(&self.shared.nearby)
            .get(peer)
            .and_then(|a| a.first().copied())
        {
            return Ok(addr);
        }
        record
            .address_hints
            .iter()
            .find_map(|a| a.parse().ok())
            .ok_or_else(|| MeshDropError::Network {
                detail: format!(
                    "'{}' is not nearby; make sure it is receiving on the same network",
                    record.label
                ),
            })
    }

    fn control(&self, job_id: &str, pause: bool) -> FfiResult<()> {
        let handle = lock(&self.shared.jobs)
            .get(job_id)
            .cloned()
            .ok_or_else(|| MeshDropError::NotFound {
                detail: job_id.to_string(),
            })?;
        self.handle.spawn(async move {
            if pause {
                handle.pause(Some("Paused by user".into())).await;
            } else {
                handle.cancel(Some("Cancelled by user".into())).await;
            }
        });
        Ok(())
    }

    fn spawn_outgoing(&self, peer: DeviceId, addr: SocketAddr, op: OutgoingOp) -> String {
        let job_id = format!("out-{}", self.shared.next_id());
        let (ctrl, ctrl_rx) = TransferControlHandle::channel();
        lock(&self.shared.jobs).insert(job_id.clone(), ctrl);
        let shared = Arc::clone(&self.shared);
        let job = job_id.clone();
        self.handle.spawn(async move {
            let started = Instant::now();
            let res = run_outgoing(&shared, &job, peer, addr, op, ctrl_rx).await;
            lock(&shared.jobs).remove(&job);
            let result = outgoing_result(&shared, job, peer, res, started.elapsed());
            shared.listener.on_transfer_finished(result);
        });
        job_id
    }
}

enum OutgoingOp {
    Send {
        files: Vec<PathBuf>,
        note: Option<String>,
    },
    Resume(TransferId),
}

fn on_discovery_event(shared: &Arc<Shared>, event: DiscoveryEvent) {
    match event {
        DiscoveryEvent::Found(peer) => {
            lock(&shared.nearby).insert(peer.device_id, peer.addresses.clone());
            let paired = shared.trust.trust_status(&peer.device_id).is_trusted();
            if paired {
                let hints: Vec<String> = peer.addresses.iter().map(ToString::to_string).collect();
                if let Err(e) = shared.trust.record_address_hints(&peer.device_id, &hints) {
                    warn!(error = %e, "Failed to remember discovered address");
                }
            }
            shared.listener.on_device_found(NearbyDevice {
                device_id: peer.device_id.to_hex(),
                short_id: peer.device_id.short_hex(),
                name: peer.name,
                addresses: peer.addresses.iter().map(ToString::to_string).collect(),
                paired,
            });
        }
        DiscoveryEvent::Lost(id) => {
            lock(&shared.nearby).remove(&id);
            shared.listener.on_device_lost(id.to_hex());
        }
    }
}

fn spawn_progress_forwarder(
    shared: &Arc<Shared>,
    job_id: String,
    direction: TransferDirection,
    peer: DeviceId,
) -> (
    mpsc::Sender<TransferProgressEvent>,
    tokio::task::JoinHandle<()>,
) {
    let (tx, mut rx) = mpsc::channel::<TransferProgressEvent>(64);
    let shared = Arc::clone(shared);
    let task = tokio::spawn(async move {
        let mut last = Instant::now()
            .checked_sub(Duration::from_secs(1))
            .unwrap_or_else(Instant::now);
        while let Some(ev) = rx.recv().await {
            let done = ev.overall.verified_bytes >= ev.overall.total_bytes;
            // Throttle UI updates to ~10/s, but always deliver the final update.
            if !done && last.elapsed() < Duration::from_millis(100) {
                continue;
            }
            last = Instant::now();
            shared.listener.on_transfer_progress(TransferProgress {
                job_id: job_id.clone(),
                transfer_id: ev.transfer_id.to_hex(),
                direction,
                peer_device_id: peer.to_hex(),
                current_file: ev.filename,
                completed_files: ev.completed_files,
                total_files: ev.total_files,
                transferred_bytes: ev.overall.verified_bytes,
                total_bytes: ev.overall.total_bytes,
                bytes_per_sec: ev.overall.throughput_bytes_per_sec(),
                eta_secs: ev.overall.eta().map(|d| d.as_secs_f64()),
            });
        }
    });
    (tx, task)
}

async fn run_outgoing(
    shared: &Arc<Shared>,
    job_id: &str,
    peer: DeviceId,
    addr: SocketAddr,
    op: OutgoingOp,
    ctrl_rx: mpsc::Receiver<meshdrop_transport::LocalControlCommand>,
) -> Result<SenderTransferOutcome, TransportError> {
    let bind = if addr.is_ipv6() {
        SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0))
    } else {
        SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0))
    };
    let client = MeshDropClient::bind_phase2_with_budget(
        bind,
        shared.identity.clone_bundle(),
        shared.device(),
        Arc::clone(&shared.budget),
    )?;
    let conn = client.connect(addr, peer, CONNECT_TIMEOUT).await?;
    let (ptx, forwarder) = spawn_progress_forwarder(
        shared,
        job_id.to_string(),
        TransferDirection::Outgoing,
        peer,
    );
    let cfg = TransferExecutionConfig {
        chunk_size_bytes: DEFAULT_CHUNK_SIZE_BYTES * 4,
        max_concurrent_streams: MAX_CONCURRENT_DATA_STREAMS,
        limits: SessionLimits::default(),
        sender_state_dir: Some(shared.sender_state_dir.clone()),
        buffer_budget: Some(Arc::clone(&shared.budget)),
    };
    let res = match op {
        OutgoingOp::Send { files, note } => {
            conn.send_files(files, note, cfg, Some(ctrl_rx), Some(ptx))
                .await
        }
        OutgoingOp::Resume(tid) => {
            conn.resume_transfer(tid, cfg, Some(ctrl_rx), Some(ptx))
                .await
        }
    };
    let _ = forwarder.await;
    conn.close(b"transfer finished");
    client.shutdown().await;
    if res.is_ok() {
        // A successful contact refreshes the remembered address.
        let _ = shared
            .trust
            .record_address_hints(&peer, &[addr.to_string()]);
    }
    res
}

fn outgoing_result(
    shared: &Shared,
    job_id: String,
    peer: DeviceId,
    res: Result<SenderTransferOutcome, TransportError>,
    elapsed: Duration,
) -> TransferResult {
    let mut result = TransferResult {
        job_id,
        transfer_id: None,
        direction: TransferDirection::Outgoing,
        peer_device_id: peer.to_hex(),
        peer_name: shared.peer_label(&peer),
        outcome: TransferOutcome::Failed,
        message: None,
        files: Vec::new(),
        total_bytes: 0,
        duration_ms: u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX),
        resumable: false,
    };
    match res {
        Ok(out) => {
            result.transfer_id = Some(out.transfer_id.to_hex());
            result.peer_name = Some(out.peer_device.name.clone());
            result.total_bytes = out.files.iter().map(|f| f.metadata.size_bytes).sum();
            result.files = out
                .files
                .iter()
                .map(|f| TransferFile {
                    name: f.metadata.relative_path.clone(),
                    size_bytes: f.metadata.size_bytes,
                    path: Some(f.source_path.to_string_lossy().into_owned()),
                    blake3_hex: f
                        .metadata
                        .blake3_hash
                        .map(|h| meshdrop_core::encode_hex(&h)),
                })
                .collect();
            match out.status {
                SenderTransferStatus::Completed(_) => result.outcome = TransferOutcome::Completed,
                SenderTransferStatus::Rejected(r) => {
                    result.outcome = TransferOutcome::Rejected;
                    result.message = r.reason;
                }
                SenderTransferStatus::Paused { reason, .. } => {
                    result.outcome = TransferOutcome::Paused;
                    result.message = reason;
                    result.resumable = true;
                }
                SenderTransferStatus::Cancelled { reason } => {
                    result.outcome = TransferOutcome::Cancelled;
                    result.message = reason;
                }
            }
        }
        Err(TransportError::TransferPaused {
            transfer_id,
            reason,
        }) => {
            result.transfer_id = Some(transfer_id.to_hex());
            result.outcome = TransferOutcome::Paused;
            result.message = Some(reason);
            result.resumable = true;
        }
        Err(TransportError::Cancelled) => result.outcome = TransferOutcome::Cancelled,
        Err(e) => result.message = Some(e.to_string()),
    }
    result
}

async fn receiver_loop(
    shared: Arc<Shared>,
    server: MeshDropServer,
    storage: Arc<StorageManager>,
    auto_accept: bool,
    mut stop_rx: watch::Receiver<bool>,
) {
    let shutdown = ShutdownSignal::new();
    let mut tasks = JoinSet::new();
    let mut error = None;
    loop {
        tokio::select! {
            changed = stop_rx.changed() => {
                if changed.is_err() || *stop_rx.borrow() {
                    break;
                }
            }
            accepted = server.accept_managed() => match accepted {
                Ok(Some(session)) => {
                    tasks.spawn(handle_incoming(
                        Arc::clone(&shared),
                        session,
                        Arc::clone(&storage),
                        auto_accept,
                        shutdown.subscribe(),
                    ));
                }
                Ok(None) => {
                    error = Some("receiver endpoint closed".to_string());
                    break;
                }
                // Refused handshakes (unpaired/revoked devices, floods) are expected noise.
                Err(e) => tracing::debug!(error = %e, "Incoming connection refused"),
            },
            Some(_) = tasks.join_next(), if !tasks.is_empty() => {}
        }
    }
    // Pause in-flight transfers with resumable checkpoints, then wait briefly for them.
    shutdown.cancel();
    let _ = tokio::time::timeout(RECEIVER_DRAIN_GRACE, async {
        while tasks.join_next().await.is_some() {}
    })
    .await;
    tasks.abort_all();
    server.shutdown().await;
    shared.listener.on_receiver_stopped(error);
}

async fn handle_incoming(
    shared: Arc<Shared>,
    session: ManagedPeerSession,
    storage: Arc<StorageManager>,
    auto_accept: bool,
    shutdown_rx: watch::Receiver<bool>,
) {
    let started = Instant::now();
    let peer = session.peer_device_id();
    let job_id = format!("in-{}", shared.next_id());
    let (ctrl, ctrl_rx) = TransferControlHandle::channel();
    lock(&shared.jobs).insert(job_id.clone(), ctrl);
    let (ptx, forwarder) =
        spawn_progress_forwarder(&shared, job_id.clone(), TransferDirection::Incoming, peer);

    let approve = {
        let shared = Arc::clone(&shared);
        let job_id = job_id.clone();
        move |info: DeviceInfo, offer: TransferOffer| async move {
            let paired = shared.trust.trust_status(&peer).is_trusted();
            if paired && auto_accept {
                return Ok(());
            }
            let request_id = shared.next_id();
            let (tx, rx) = oneshot::channel();
            lock(&shared.pending_offers).insert(request_id, tx);
            let _guard = PendingOfferGuard {
                shared: Arc::clone(&shared),
                request_id,
            };
            shared.listener.on_incoming_offer(IncomingOffer {
                request_id,
                job_id,
                transfer_id: offer.transfer_id.to_hex(),
                peer_device_id: peer.to_hex(),
                peer_name: info.name,
                peer_paired: paired,
                total_bytes: offer.total_size_bytes,
                note: offer.note.clone(),
                files: offer
                    .files
                    .iter()
                    .map(|f| TransferFile {
                        name: f.relative_path.clone(),
                        size_bytes: f.size_bytes,
                        path: None,
                        blake3_hex: f.blake3_hash.map(|h| meshdrop_core::encode_hex(&h)),
                    })
                    .collect(),
            });
            rx.await
                .unwrap_or_else(|_| Err(Some("approval abandoned".into())))
        }
    };

    let res = session
        .handle_transfer_with_control(&storage, shutdown_rx, approve, Some(ctrl_rx), Some(ptx))
        .await;
    session.close(b"transfer session complete");
    let _ = forwarder.await;
    lock(&shared.jobs).remove(&job_id);
    let result = incoming_result(&shared, job_id, peer, res, started.elapsed());
    shared.listener.on_transfer_finished(result);
}

fn incoming_result(
    shared: &Shared,
    job_id: String,
    peer: DeviceId,
    res: Result<ReceiverTransferOutcome, TransportError>,
    elapsed: Duration,
) -> TransferResult {
    let mut result = TransferResult {
        job_id,
        transfer_id: None,
        direction: TransferDirection::Incoming,
        peer_device_id: peer.to_hex(),
        peer_name: shared.peer_label(&peer),
        outcome: TransferOutcome::Failed,
        message: None,
        files: Vec::new(),
        total_bytes: 0,
        duration_ms: u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX),
        resumable: false,
    };
    match res {
        Ok(out) => {
            result.transfer_id = Some(out.transfer_id.to_hex());
            result.peer_name = Some(out.peer_device.name.clone());
            result.files = out
                .finalized_files
                .iter()
                .map(|f| TransferFile {
                    name: f.finalized_filename.clone(),
                    size_bytes: f.size_bytes,
                    path: Some(f.final_path.to_string_lossy().into_owned()),
                    blake3_hex: Some(meshdrop_core::encode_hex(&f.blake3_hash)),
                })
                .collect();
            result.total_bytes = result.files.iter().map(|f| f.size_bytes).sum();
            result.outcome = match out.transfer.state() {
                TransferState::Completed => TransferOutcome::Completed,
                TransferState::Rejected { .. } => TransferOutcome::Rejected,
                TransferState::Cancelled { .. } => TransferOutcome::Cancelled,
                TransferState::Paused => {
                    result.resumable = true;
                    TransferOutcome::Paused
                }
                _ => TransferOutcome::Failed,
            };
        }
        Err(TransportError::TransferPaused {
            transfer_id,
            reason,
        }) => {
            result.transfer_id = Some(transfer_id.to_hex());
            result.outcome = TransferOutcome::Paused;
            result.message = Some(reason);
            result.resumable = true;
        }
        Err(TransportError::Cancelled) => result.outcome = TransferOutcome::Cancelled,
        Err(e) => result.message = Some(e.to_string()),
    }
    result
}
