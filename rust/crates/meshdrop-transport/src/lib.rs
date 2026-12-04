//! QUIC/TLS transport layer and peer connection management for MeshDrop.
//!
//! Built on Quinn and `rustls` with mandatory TLS 1.3 mutual authentication,
//! bounded admission control, and cryptographic certificate fingerprint verification.

pub mod cert;
pub mod discovery;
pub mod error;
pub mod identity;
pub mod pairing;
pub mod session;
pub mod tls;
pub mod transfer;
pub mod transport;

pub use cert::{
    device_id_from_certificate, generate_self_signed_pem, load_pem_bytes, load_pem_files,
    write_pem_files, CertificateBundle,
};
pub use discovery::{
    DiscoveredPeer, Discovery, DiscoveryEvent, DISCOVERY_TXT_VERSION, MESHDROP_SERVICE_TYPE,
};
pub use error::TransportError;
pub use identity::{
    issue_certificate, load_or_create_identity, LoadedIdentity, IDENTITY_KEY_FILENAME,
};
pub use pairing::{
    default_address_hints, join_pairing, primary_lan_ip, PairedPeer, PairingHost,
    MAX_PAIRING_FAILURES, PAIRING_EXCHANGE_TIMEOUT,
};
pub use session::{
    AdmissionController, BufferLease, ChunkBufferBudget, SessionGuard, SessionLimits,
    ShutdownSignal, DEFAULT_MAX_PENDING_APPROVALS,
};
pub use tls::{
    build_client_config, build_pairing_client_config, build_pairing_server_config,
    build_server_config, PeerPolicy, PeerRejection, MESHDROP_ALPN, MESHDROP_PAIRING_ALPN,
};
pub use transfer::{
    LocalControlCommand, ReceiverTransferOutcome, SenderTransferOutcome, SenderTransferStatus,
    TransferControlHandle, TransferExecutionConfig, TransferProgressEvent,
};
pub use transport::{
    ConnectionMetrics, ManagedPeerSession, MeshDropClient, MeshDropServer, OfferDecision,
    PeerConnection, ReceiverSessionOutcome, SenderSessionOutcome, ServerSummary,
};
