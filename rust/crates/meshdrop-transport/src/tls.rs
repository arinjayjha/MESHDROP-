//! TLS 1.3 mutual authentication and certificate fingerprint pinning for QUIC.

use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use meshdrop_core::{DeviceId, TrustResolver, TrustStatus};
use quinn::crypto::rustls::{QuicClientConfig, QuicServerConfig};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{verify_tls13_signature, CryptoProvider};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::{
    CertificateError, DigitallySignedStruct, DistinguishedName, Error as TlsError, OtherError,
    PeerIncompatible, SignatureScheme,
};

use crate::{device_id_from_certificate, CertificateBundle, TransportError};

/// Application-Layer Protocol Negotiation (ALPN) token for MeshDrop transfer connections.
///
/// `meshdrop/2` marks the Phase 3 SPKI identity scheme (`ADR-0008`): peers still using the
/// Phase 1–2.1 full-certificate `DeviceId` (`meshdrop/1`) fail ALPN negotiation explicitly
/// instead of failing later with confusing fingerprint mismatches.
pub const MESHDROP_ALPN: &[u8] = b"meshdrop/2";

/// ALPN token for dedicated pairing connections, which never carry transfer traffic.
pub const MESHDROP_PAIRING_ALPN: &[u8] = b"meshdrop-pair/1";

/// Policy deciding which authenticated client certificates a server accepts.
#[derive(Debug, Clone)]
pub enum PeerPolicy {
    /// Accept any client proving possession of a well-formed certificate's key; authorization
    /// is deferred to the per-offer approval callback (interactive receivers).
    AnyAuthenticated,
    /// Accept only this exact SPKI identity.
    Pinned(DeviceId),
    /// Accept only peers the resolver reports as [`TrustStatus::Trusted`], re-evaluated live on
    /// every handshake and before every transfer (pair/revoke without restarting).
    Trusted(Arc<dyn TrustResolver>),
}

impl PeerPolicy {
    /// Checks `peer` against this policy using live trust state.
    ///
    /// # Errors
    /// Returns [`PeerRejection`] when the policy refuses the peer.
    pub fn admits(&self, peer: &DeviceId) -> Result<(), PeerRejection> {
        match self {
            Self::AnyAuthenticated => Ok(()),
            Self::Pinned(expected) if expected == peer => Ok(()),
            Self::Pinned(expected) => Err(PeerRejection::NotPinned {
                expected: *expected,
                actual: *peer,
            }),
            Self::Trusted(resolver) => match resolver.trust_status(peer) {
                TrustStatus::Trusted => Ok(()),
                status => Err(PeerRejection::NotTrusted {
                    peer: *peer,
                    status,
                }),
            },
        }
    }

    /// Returns the trust resolver if this policy is [`PeerPolicy::Trusted`].
    #[must_use]
    pub fn resolver(&self) -> Option<&Arc<dyn TrustResolver>> {
        match self {
            Self::Trusted(resolver) => Some(resolver),
            _ => None,
        }
    }
}

impl From<Option<DeviceId>> for PeerPolicy {
    fn from(pin: Option<DeviceId>) -> Self {
        pin.map_or(Self::AnyAuthenticated, Self::Pinned)
    }
}

impl From<DeviceId> for PeerPolicy {
    fn from(pin: DeviceId) -> Self {
        Self::Pinned(pin)
    }
}

impl From<Arc<dyn TrustResolver>> for PeerPolicy {
    fn from(resolver: Arc<dyn TrustResolver>) -> Self {
        Self::Trusted(resolver)
    }
}

/// Reason a peer was refused by a [`PeerPolicy`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PeerRejection {
    /// Peer identity differs from the pinned identity.
    NotPinned {
        /// Pinned identity.
        expected: DeviceId,
        /// Presented identity.
        actual: DeviceId,
    },
    /// Peer is unknown or revoked in the trust store.
    NotTrusted {
        /// Presented identity.
        peer: DeviceId,
        /// Current trust status.
        status: TrustStatus,
    },
}

impl fmt::Display for PeerRejection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotPinned { expected, actual } => write!(
                f,
                "peer certificate fingerprint mismatch: expected {expected}, got {actual}"
            ),
            Self::NotTrusted { peer, status } => {
                write!(f, "peer {peer} is not trusted (status: {status})")
            }
        }
    }
}

impl std::error::Error for PeerRejection {}

fn identity_of(end_entity: &CertificateDer<'_>) -> Result<DeviceId, TlsError> {
    if end_entity.is_empty() {
        return Err(TlsError::InvalidCertificate(CertificateError::BadEncoding));
    }
    device_id_from_certificate(end_entity)
        .map_err(|_| TlsError::InvalidCertificate(CertificateError::BadEncoding))
}

fn rejection_error(rejection: PeerRejection) -> TlsError {
    match rejection {
        PeerRejection::NotPinned { expected, actual } => {
            TlsError::InvalidCertificate(CertificateError::Other(OtherError(Arc::new(
                FingerprintMismatchError { expected, actual },
            ))))
        }
        other @ PeerRejection::NotTrusted { .. } => {
            TlsError::InvalidCertificate(CertificateError::Other(OtherError(Arc::new(other))))
        }
    }
}

/// Default QUIC idle timeout applied to Phase 1 connections.
pub const DEFAULT_IDLE_TIMEOUT: Duration = Duration::from_secs(30);

/// Default QUIC keepalive interval.
pub const DEFAULT_KEEP_ALIVE_INTERVAL: Duration = Duration::from_secs(5);

#[derive(Debug)]
struct FingerprintMismatchError {
    expected: DeviceId,
    actual: DeviceId,
}

impl fmt::Display for FingerprintMismatchError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "peer certificate fingerprint mismatch: expected {}, got {}",
            self.expected, self.actual
        )
    }
}

impl std::error::Error for FingerprintMismatchError {}

/// Verifies that the QUIC server presents a leaf certificate matching `expected_fingerprint`
/// and proves possession of the corresponding private key via TLS 1.3 handshake signature.
#[derive(Debug)]
struct PinnedServerCertVerifier {
    expected_fingerprint: DeviceId,
    provider: Arc<CryptoProvider>,
}

impl PinnedServerCertVerifier {
    fn new(expected_fingerprint: DeviceId, provider: Arc<CryptoProvider>) -> Self {
        Self {
            expected_fingerprint,
            provider,
        }
    }
}

impl ServerCertVerifier for PinnedServerCertVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, TlsError> {
        let actual = identity_of(end_entity)?;
        if actual != self.expected_fingerprint {
            return Err(TlsError::InvalidCertificate(CertificateError::Other(
                OtherError(Arc::new(FingerprintMismatchError {
                    expected: self.expected_fingerprint,
                    actual,
                })),
            )));
        }

        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        Err(TlsError::PeerIncompatible(
            PeerIncompatible::Tls12NotOffered,
        ))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// Verifies client certificates during TLS 1.3 mutual authentication according to a
/// [`PeerPolicy`]. Every accepted certificate must parse as X.509 and prove key possession via
/// the TLS 1.3 handshake signature; the policy then decides on the SPKI-derived identity.
#[derive(Debug)]
struct MeshDropClientCertVerifier {
    policy: PeerPolicy,
    provider: Arc<CryptoProvider>,
}

impl MeshDropClientCertVerifier {
    fn new(policy: PeerPolicy, provider: Arc<CryptoProvider>) -> Self {
        Self { policy, provider }
    }
}

impl ClientCertVerifier for MeshDropClientCertVerifier {
    fn offer_client_auth(&self) -> bool {
        true
    }

    fn client_auth_mandatory(&self) -> bool {
        true
    }

    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &[]
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _now: UnixTime,
    ) -> Result<ClientCertVerified, TlsError> {
        let actual = identity_of(end_entity)?;
        self.policy.admits(&actual).map_err(rejection_error)?;
        Ok(ClientCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        Err(TlsError::PeerIncompatible(
            PeerIncompatible::Tls12NotOffered,
        ))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// Builds a Quinn [`quinn::ServerConfig`] enforcing TLS 1.3, `meshdrop/2` ALPN,
/// and mandatory client certificate authentication.
///
/// # Errors
/// Returns [`TransportError::TlsConfig`] or [`TransportError::QuicConfig`] if
/// the certificate/key pair or QUIC settings are invalid.
pub fn build_server_config(
    identity: &CertificateBundle,
    policy: impl Into<PeerPolicy>,
) -> Result<quinn::ServerConfig, TransportError> {
    build_server_config_with_alpn(identity, policy.into(), MESHDROP_ALPN)
}

/// Builds a Quinn server config for a dedicated pairing endpoint (`meshdrop-pair/1` ALPN).
///
/// Any client proving possession of its certificate key may connect; pairing authorization is
/// enforced afterwards by the invite-secret proof.
///
/// # Errors
/// Returns [`TransportError`] if the credentials or QUIC settings are invalid.
pub fn build_pairing_server_config(
    identity: &CertificateBundle,
) -> Result<quinn::ServerConfig, TransportError> {
    build_server_config_with_alpn(
        identity,
        PeerPolicy::AnyAuthenticated,
        MESHDROP_PAIRING_ALPN,
    )
}

fn build_server_config_with_alpn(
    identity: &CertificateBundle,
    policy: PeerPolicy,
    alpn: &[u8],
) -> Result<quinn::ServerConfig, TransportError> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let client_verifier = Arc::new(MeshDropClientCertVerifier::new(
        policy,
        Arc::clone(&provider),
    ));

    let mut tls_config = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| TransportError::TlsConfig(e.to_string()))?
        .with_client_cert_verifier(client_verifier)
        .with_single_cert(
            identity.cert_chain.clone(),
            identity.private_key.clone_key(),
        )
        .map_err(|e| TransportError::TlsConfig(e.to_string()))?;

    tls_config.alpn_protocols = vec![alpn.to_vec()];

    let quic_crypto = QuicServerConfig::try_from(tls_config)
        .map_err(|e| TransportError::QuicConfig(e.to_string()))?;
    let mut server_config = quinn::ServerConfig::with_crypto(Arc::new(quic_crypto));
    server_config.transport_config(default_transport_config()?);

    Ok(server_config)
}

/// Builds a Quinn [`quinn::ClientConfig`] enforcing TLS 1.3, `meshdrop/2` ALPN,
/// server certificate fingerprint pinning, and client certificate presentation.
///
/// # Errors
/// Returns [`TransportError::TlsConfig`] or [`TransportError::QuicConfig`] if
/// the client credentials or QUIC settings are invalid.
pub fn build_client_config(
    identity: &CertificateBundle,
    expected_server_fingerprint: DeviceId,
) -> Result<quinn::ClientConfig, TransportError> {
    build_client_config_with_alpn(identity, expected_server_fingerprint, MESHDROP_ALPN)
}

/// Builds a Quinn client config for joining a pairing host pinned to the invite's identity.
///
/// # Errors
/// Returns [`TransportError`] if the credentials or QUIC settings are invalid.
pub fn build_pairing_client_config(
    identity: &CertificateBundle,
    expected_host: DeviceId,
) -> Result<quinn::ClientConfig, TransportError> {
    build_client_config_with_alpn(identity, expected_host, MESHDROP_PAIRING_ALPN)
}

fn build_client_config_with_alpn(
    identity: &CertificateBundle,
    expected_server_fingerprint: DeviceId,
    alpn: &[u8],
) -> Result<quinn::ClientConfig, TransportError> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let server_verifier = Arc::new(PinnedServerCertVerifier::new(
        expected_server_fingerprint,
        Arc::clone(&provider),
    ));

    let mut tls_config = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| TransportError::TlsConfig(e.to_string()))?
        .dangerous()
        .with_custom_certificate_verifier(server_verifier)
        .with_client_auth_cert(
            identity.cert_chain.clone(),
            identity.private_key.clone_key(),
        )
        .map_err(|e| TransportError::TlsConfig(e.to_string()))?;

    tls_config.alpn_protocols = vec![alpn.to_vec()];

    let quic_crypto = QuicClientConfig::try_from(tls_config)
        .map_err(|e| TransportError::QuicConfig(e.to_string()))?;
    let mut client_config = quinn::ClientConfig::new(Arc::new(quic_crypto));
    client_config.transport_config(default_transport_config()?);

    Ok(client_config)
}

fn default_transport_config() -> Result<Arc<quinn::TransportConfig>, TransportError> {
    let mut transport = quinn::TransportConfig::default();
    let idle = quinn::IdleTimeout::try_from(DEFAULT_IDLE_TIMEOUT)
        .map_err(|e| TransportError::QuicConfig(e.to_string()))?;
    transport.max_idle_timeout(Some(idle));
    transport.keep_alive_interval(Some(DEFAULT_KEEP_ALIVE_INTERVAL));
    // Align QUIC stream and connection receive/send windows with MAX_BUFFERED_CHUNK_MEMORY (32 MiB)
    // and MAX_SUPPORTED_CHUNK_SIZE_BYTES (4 MiB) so Quinn transport buffers remain tightly bounded.
    let stream_rx = quinn::VarInt::from_u32(4 * 1024 * 1024);
    let conn_rx = quinn::VarInt::from_u32(16 * 1024 * 1024);
    transport.stream_receive_window(stream_rx);
    transport.receive_window(conn_rx);
    transport.send_window(16 * 1024 * 1024);
    transport.max_concurrent_uni_streams(quinn::VarInt::from_u32(8));
    transport.max_concurrent_bidi_streams(quinn::VarInt::from_u32(4));
    Ok(Arc::new(transport))
}
