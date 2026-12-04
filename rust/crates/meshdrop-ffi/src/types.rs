//! FFI-safe records, enums, errors, and the foreign event-listener interface.

use meshdrop_core::CoreError;
use meshdrop_storage::{StorageError, TrustedPeer};
use meshdrop_transport::TransportError;

/// Errors surfaced to Kotlin as `MeshDropException` subclasses.
#[derive(Debug, thiserror::Error, uniffi::Error)]
pub enum MeshDropError {
    /// Caller supplied an invalid argument (id, path, address, invite...).
    #[error("invalid input: {detail}")]
    InvalidInput { detail: String },
    /// Local storage / profile failure.
    #[error("storage error: {detail}")]
    Storage { detail: String },
    /// Network / QUIC / TLS failure.
    #[error("network error: {detail}")]
    Network { detail: String },
    /// Peer is not paired or was revoked.
    #[error("peer not trusted: {detail}")]
    NotTrusted { detail: String },
    /// Pairing failed (expired invite, bad proof, rejection).
    #[error("pairing failed: {detail}")]
    Pairing { detail: String },
    /// The receiver or discovery service is already running.
    #[error("already running")]
    AlreadyRunning,
    /// The receiver or discovery service is not running.
    #[error("not running")]
    NotRunning,
    /// Unknown job, offer request, or transfer id.
    #[error("not found: {detail}")]
    NotFound { detail: String },
}

impl From<TransportError> for MeshDropError {
    fn from(err: TransportError) -> Self {
        let detail = err.to_string();
        match err {
            TransportError::PeerNotTrusted(_) => Self::NotTrusted { detail },
            TransportError::Pairing(_) => Self::Pairing { detail },
            TransportError::Storage(_) | TransportError::Io(_) => Self::Storage { detail },
            TransportError::Core(_) | TransportError::InvalidCredentials(_) => {
                Self::InvalidInput { detail }
            }
            _ => Self::Network { detail },
        }
    }
}

impl From<StorageError> for MeshDropError {
    fn from(err: StorageError) -> Self {
        Self::Storage {
            detail: err.to_string(),
        }
    }
}

impl From<CoreError> for MeshDropError {
    fn from(err: CoreError) -> Self {
        Self::InvalidInput {
            detail: err.to_string(),
        }
    }
}

/// Node construction parameters.
#[derive(Debug, Clone, uniffi::Record)]
pub struct NodeConfig {
    /// Private app directory for the device key, trust store, and sender resume state.
    pub home_dir: String,
    /// Display name shown to other devices.
    pub device_name: String,
    /// Platform label (e.g. `android`).
    pub platform: String,
    /// App version label.
    pub app_version: String,
    /// UDP port the receiver binds (`0` = OS-assigned).
    pub receive_port: u16,
}

/// A paired device.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct PeerInfo {
    pub device_id: String,
    pub short_id: String,
    pub label: String,
    pub trusted: bool,
    pub paired_at_ms: u64,
    pub revoked_at_ms: Option<u64>,
    pub address_hints: Vec<String>,
}

impl From<TrustedPeer> for PeerInfo {
    fn from(p: TrustedPeer) -> Self {
        Self {
            device_id: p.device_id.to_hex(),
            short_id: p.device_id.short_hex(),
            label: p.label,
            trusted: p.state == meshdrop_storage::PeerTrustState::Trusted,
            paired_at_ms: p.paired_at_unix_ms,
            revoked_at_ms: p.revoked_at_unix_ms,
            address_hints: p.address_hints,
        }
    }
}

/// Parsed pairing invite shown for confirmation before joining.
#[derive(Debug, Clone, uniffi::Record)]
pub struct InviteInfo {
    pub host_device_id: String,
    pub host_short_id: String,
    pub host_name: String,
    pub expires_at_ms: u64,
    pub address_hints: Vec<String>,
    pub already_paired: bool,
}

/// A device found by LAN discovery (unverified until connecting with TLS pinning).
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct NearbyDevice {
    pub device_id: String,
    pub short_id: String,
    pub name: String,
    pub addresses: Vec<String>,
    pub paired: bool,
}

/// Transfer direction.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum TransferDirection {
    Incoming,
    Outgoing,
}

/// File entry in an offer or result.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct TransferFile {
    pub name: String,
    pub size_bytes: u64,
    /// Local path (finalized destination for incoming, source for outgoing).
    pub path: Option<String>,
    pub blake3_hex: Option<String>,
}

/// Incoming offer awaiting a decision via `MeshDropNode::respond_to_offer`.
#[derive(Debug, Clone, uniffi::Record)]
pub struct IncomingOffer {
    pub request_id: u64,
    pub job_id: String,
    pub transfer_id: String,
    pub peer_device_id: String,
    pub peer_name: String,
    pub peer_paired: bool,
    pub files: Vec<TransferFile>,
    pub total_bytes: u64,
    pub note: Option<String>,
}

/// Live transfer progress.
#[derive(Debug, Clone, uniffi::Record)]
pub struct TransferProgress {
    pub job_id: String,
    pub transfer_id: String,
    pub direction: TransferDirection,
    pub peer_device_id: String,
    pub current_file: String,
    pub completed_files: u32,
    pub total_files: u32,
    pub transferred_bytes: u64,
    pub total_bytes: u64,
    pub bytes_per_sec: Option<f64>,
    pub eta_secs: Option<f64>,
}

/// Final transfer outcome category.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum TransferOutcome {
    Completed,
    Rejected,
    Paused,
    Cancelled,
    Failed,
}

/// Final transfer result.
#[derive(Debug, Clone, uniffi::Record)]
pub struct TransferResult {
    pub job_id: String,
    pub transfer_id: Option<String>,
    pub direction: TransferDirection,
    pub peer_device_id: String,
    pub peer_name: Option<String>,
    pub outcome: TransferOutcome,
    pub message: Option<String>,
    pub files: Vec<TransferFile>,
    pub total_bytes: u64,
    pub duration_ms: u64,
    /// `true` when the transfer can continue with `resume_transfer`.
    pub resumable: bool,
}

/// Outgoing transfer saved for resume after pause, disconnect, or app restart.
#[derive(Debug, Clone, uniffi::Record)]
pub struct ResumableTransfer {
    pub transfer_id: String,
    pub peer_device_id: String,
    pub peer_label: Option<String>,
    pub files: Vec<TransferFile>,
    pub total_bytes: u64,
    pub saved_at_ms: u64,
}

/// Receiver state.
#[derive(Debug, Clone, uniffi::Record)]
pub struct ReceiverStatus {
    pub running: bool,
    pub port: Option<u16>,
    pub destination: Option<String>,
}

/// Callbacks from the engine. Invoked on engine worker threads: implementations must return
/// quickly and hand work to the UI thread themselves.
#[uniffi::export(with_foreign)]
pub trait NodeEventListener: Send + Sync {
    /// A peer offered files; answer with `MeshDropNode::respond_to_offer`.
    fn on_incoming_offer(&self, offer: IncomingOffer);
    /// The offer `request_id` was answered, timed out, or abandoned (dismiss any prompt).
    fn on_offer_closed(&self, request_id: u64);
    /// Progress for an active transfer.
    fn on_transfer_progress(&self, progress: TransferProgress);
    /// A transfer finished (any outcome).
    fn on_transfer_finished(&self, result: TransferResult);
    /// The receiver stopped (`error` set if it stopped unexpectedly).
    fn on_receiver_stopped(&self, error: Option<String>);
    /// A device was discovered (or its addresses changed).
    fn on_device_found(&self, device: NearbyDevice);
    /// A previously discovered device disappeared.
    fn on_device_lost(&self, device_id: String);
}
