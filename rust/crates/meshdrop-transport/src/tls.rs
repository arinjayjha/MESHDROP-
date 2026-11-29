//! TLS 1.3 mutual authentication and certificate fingerprint pinning for QUIC.

use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use meshdrop_core::DeviceId;
use quinn::crypto::rustls::{QuicClientConfig, QuicServerConfig};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{verify_tls13_signature, CryptoProvider};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::{
    CertificateError, DigitallySignedStruct, DistinguishedName, Error as TlsError, OtherError,
    PeerIncompatible, SignatureScheme,
};

use crate::{CertificateBundle, TransportError};

/// Application-Layer Protocol Negotiation (ALPN) token for MeshDrop v1.
pub const MESHDROP_ALPN: &[u8] = b"meshdrop/1";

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
        if end_entity.is_empty() {
            return Err(TlsError::InvalidCertificate(CertificateError::BadEncoding));
        }

        let actual = DeviceId::from_certificate_der(end_entity.as_ref());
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

/// Verifies client certificates during TLS 1.3 mutual authentication.
///
/// When `expected_fingerprint` is `Some`, only that pinned client certificate is accepted.
/// When `None` (default Phase 1 receiver mode), any well-formed client certificate whose TLS 1.3
/// handshake signature verifies cryptographically is accepted at the transport layer so that
/// the receiver can display the authenticated sender `DeviceId` and decide on approval.
#[derive(Debug)]
struct MeshDropClientCertVerifier {
    expected_fingerprint: Option<DeviceId>,
    provider: Arc<CryptoProvider>,
}

impl MeshDropClientCertVerifier {
    fn new(expected_fingerprint: Option<DeviceId>, provider: Arc<CryptoProvider>) -> Self {
        Self {
            expected_fingerprint,
            provider,
        }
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
        if end_entity.is_empty() {
            return Err(TlsError::InvalidCertificate(CertificateError::BadEncoding));
        }

        if let Some(expected) = self.expected_fingerprint {
            let actual = DeviceId::from_certificate_der(end_entity.as_ref());
            if actual != expected {
                return Err(TlsError::InvalidCertificate(CertificateError::Other(
                    OtherError(Arc::new(FingerprintMismatchError { expected, actual })),
                )));
            }
        }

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

/// Builds a Quinn [`quinn::ServerConfig`] enforcing TLS 1.3, `meshdrop/1` ALPN,
/// and mandatory client certificate authentication.
///
/// # Errors
/// Returns [`TransportError::TlsConfig`] or [`TransportError::QuicConfig`] if
/// the certificate/key pair or QUIC settings are invalid.
pub fn build_server_config(
    identity: &CertificateBundle,
    allowed_peer_fingerprint: Option<DeviceId>,
) -> Result<quinn::ServerConfig, TransportError> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let client_verifier = Arc::new(MeshDropClientCertVerifier::new(
        allowed_peer_fingerprint,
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

    tls_config.alpn_protocols = vec![MESHDROP_ALPN.to_vec()];

    let quic_crypto = QuicServerConfig::try_from(tls_config)
        .map_err(|e| TransportError::QuicConfig(e.to_string()))?;
    let mut server_config = quinn::ServerConfig::with_crypto(Arc::new(quic_crypto));
    server_config.transport_config(default_transport_config()?);

    Ok(server_config)
}

/// Builds a Quinn [`quinn::ClientConfig`] enforcing TLS 1.3, `meshdrop/1` ALPN,
/// server certificate fingerprint pinning, and client certificate presentation.
///
/// # Errors
/// Returns [`TransportError::TlsConfig`] or [`TransportError::QuicConfig`] if
/// the client credentials or QUIC settings are invalid.
pub fn build_client_config(
    identity: &CertificateBundle,
    expected_server_fingerprint: DeviceId,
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

    tls_config.alpn_protocols = vec![MESHDROP_ALPN.to_vec()];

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
