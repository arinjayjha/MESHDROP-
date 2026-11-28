//! QUIC/TLS transport layer and peer connection management for MeshDrop.
//!
//! Built on Quinn and `rustls` with mandatory TLS 1.3 mutual authentication,
//! bounded admission control, and cryptographic certificate fingerprint verification.

pub mod cert;
pub mod error;
pub mod session;
pub mod tls;
pub mod transport;

pub use cert::{
    generate_self_signed_pem, load_pem_bytes, load_pem_files, write_pem_files, CertificateBundle,
};
pub use error::TransportError;
pub use session::{AdmissionController, SessionGuard, SessionLimits, ShutdownSignal};
pub use tls::{build_client_config, build_server_config, MESHDROP_ALPN};
pub use transport::{
    ConnectionMetrics, ManagedPeerSession, MeshDropClient, MeshDropServer, OfferDecision,
    PeerConnection, ReceiverSessionOutcome, SenderSessionOutcome, ServerSummary,
};
