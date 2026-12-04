//! Local development X.509 certificate generation and PEM loading.
//!
//! Since Phase 3 every [`DeviceId`] is derived from the leaf certificate's
//! `SubjectPublicKeyInfo` ([`device_id_from_certificate`]), so re-issuing a certificate for the
//! same keypair never changes a device's identity. Persistent identities live in
//! [`crate::identity`].

use std::fs;
use std::path::Path;

use meshdrop_core::DeviceId;
use rustls::pki_types::pem::{self, PemObject};
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::ParsedCertificate;

use crate::TransportError;

/// Loaded TLS identity (leaf certificate chain, private key, and derived [`DeviceId`]).
#[derive(Debug)]
pub struct CertificateBundle {
    /// DER-encoded certificate chain (leaf certificate at index 0).
    pub cert_chain: Vec<CertificateDer<'static>>,
    /// DER-encoded private key matching the leaf certificate.
    pub private_key: PrivateKeyDer<'static>,
    /// SPKI-anchored identity of the leaf certificate's public key.
    pub device_id: DeviceId,
}

impl CertificateBundle {
    /// Clones the certificate bundle explicitly (cloning `PrivateKeyDer` via `clone_key`).
    #[must_use]
    pub fn clone_bundle(&self) -> Self {
        Self {
            cert_chain: self.cert_chain.clone(),
            private_key: self.private_key.clone_key(),
            device_id: self.device_id,
        }
    }
}

/// Parses an X.509 end-entity certificate and derives its SPKI-anchored [`DeviceId`].
///
/// # Errors
/// Returns [`TransportError::InvalidCredentials`] if the certificate is not valid X.509 DER.
pub fn device_id_from_certificate(cert: &CertificateDer<'_>) -> Result<DeviceId, TransportError> {
    let parsed = ParsedCertificate::try_from(cert)
        .map_err(|e| TransportError::InvalidCredentials(format!("invalid certificate: {e}")))?;
    let spki = parsed.subject_public_key_info();
    Ok(DeviceId::from_spki_der(spki.as_ref()))
}

/// Generates a self-signed development X.509 certificate + PKCS#8 private key in PEM format
/// and returns `(cert_pem, key_pem, CertificateBundle)`.
///
/// # Errors
/// Returns [`TransportError::CertGeneration`] or [`TransportError::InvalidCredentials`] if
/// certificate generation fails.
pub fn generate_self_signed_pem(
    common_name: &str,
) -> Result<(String, String, CertificateBundle), TransportError> {
    let san = vec![common_name.to_string(), "localhost".to_string()];
    let certified = rcgen::generate_simple_self_signed(san)
        .map_err(|e| TransportError::CertGeneration(e.to_string()))?;

    let cert_pem = certified.cert.pem();
    let key_pem = certified.key_pair.serialize_pem();
    let cert_der = certified.cert.der().clone();
    let key_der = PrivateKeyDer::try_from(certified.key_pair.serialize_der())
        .map_err(|e| TransportError::InvalidCredentials(e.to_string()))?;

    let device_id = device_id_from_certificate(&cert_der)?;
    let bundle = CertificateBundle {
        cert_chain: vec![cert_der],
        private_key: key_der,
        device_id,
    };

    Ok((cert_pem, key_pem, bundle))
}

/// Writes PEM-encoded certificate and private key files to disk.
///
/// On Unix platforms, sets `0600` permissions on the private key file.
///
/// # Errors
/// Returns [`TransportError::Io`] on filesystem write failure.
pub fn write_pem_files(
    cert_path: &Path,
    key_path: &Path,
    cert_pem: &str,
    key_pem: &str,
) -> Result<(), TransportError> {
    if let Some(parent) = cert_path.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(parent)?;
    }
    if let Some(parent) = key_path.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(parent)?;
    }

    fs::write(cert_path, cert_pem)?;
    fs::write(key_path, key_pem)?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(key_path, fs::Permissions::from_mode(0o600))?;
    }

    Ok(())
}

/// Loads a PEM certificate chain and private key from disk into a [`CertificateBundle`].
///
/// # Errors
/// Returns [`TransportError::Io`] or [`TransportError::InvalidCredentials`] if files are
/// missing, unreadable, contain no certificates, or contain no private key.
pub fn load_pem_files(
    cert_path: &Path,
    key_path: &Path,
) -> Result<CertificateBundle, TransportError> {
    let cert_bytes = fs::read(cert_path)?;
    let key_bytes = fs::read(key_path)?;
    load_pem_bytes(&cert_bytes, &key_bytes)
}

/// Parses PEM-encoded certificate and private key byte slices into a [`CertificateBundle`].
///
/// # Errors
/// Returns [`TransportError::InvalidCredentials`] if no certificate or private key is found.
pub fn load_pem_bytes(
    cert_pem: &[u8],
    key_pem: &[u8],
) -> Result<CertificateBundle, TransportError> {
    let cert_chain: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(cert_pem)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| {
            TransportError::InvalidCredentials(format!("failed to parse PEM certs: {e}"))
        })?;

    let leaf = cert_chain.first().ok_or_else(|| {
        TransportError::InvalidCredentials("no certificates found in PEM".to_string())
    })?;
    let device_id = device_id_from_certificate(leaf)?;

    let private_key = PrivateKeyDer::from_pem_slice(key_pem).map_err(|e| match e {
        pem::Error::NoItemsFound => {
            TransportError::InvalidCredentials("no private key found in PEM".to_string())
        }
        e => TransportError::InvalidCredentials(format!("failed to parse PEM key: {e}")),
    })?;

    Ok(CertificateBundle {
        cert_chain,
        private_key,
        device_id,
    })
}
