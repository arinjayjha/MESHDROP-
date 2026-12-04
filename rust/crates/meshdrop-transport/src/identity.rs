//! Persistent device identity (`ADR-0008` §2.2).
//!
//! The long-lived secret is the ECDSA P-256 keypair stored as PKCS#8 PEM in the device state
//! directory (owner-only `0600` on Unix; per-user profile ACLs on Windows; symlink / junction
//! roots are refused). The X.509 certificate presented in TLS is a disposable wrapper re-issued
//! from that key on every load, which is safe because [`DeviceId`](meshdrop_core::DeviceId) is
//! derived from the `SubjectPublicKeyInfo`, not from the certificate bytes.

use meshdrop_storage::StateDir;
use rcgen::{CertificateParams, DnType, KeyPair};
use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};

use crate::{device_id_from_certificate, CertificateBundle, TransportError};

/// File name of the persisted device private key inside the identity state directory.
pub const IDENTITY_KEY_FILENAME: &str = "device-key.pem";

const MAX_KEY_FILE_BYTES: u64 = 16 * 1024;

/// Result of [`load_or_create_identity`].
#[derive(Debug)]
pub struct LoadedIdentity {
    /// TLS credentials wrapping the persistent key in a freshly issued certificate.
    pub bundle: CertificateBundle,
    /// `true` if a new keypair was generated during this call.
    pub created: bool,
}

/// Loads the device keypair from `state_dir` (generating and persisting one on first use) and
/// issues a fresh self-signed certificate for it.
///
/// # Errors
/// Returns [`TransportError`] if the key file is unreadable/corrupt or cannot be persisted.
pub fn load_or_create_identity(
    state_dir: &StateDir,
    display_name: &str,
) -> Result<LoadedIdentity, TransportError> {
    let (key_pair, created) =
        match state_dir.read_file(IDENTITY_KEY_FILENAME, MAX_KEY_FILE_BYTES)? {
            Some(bytes) => {
                let pem = String::from_utf8(bytes).map_err(|_| {
                    TransportError::InvalidCredentials("device key file is not UTF-8 PEM".into())
                })?;
                let key_pair = KeyPair::from_pem(&pem).map_err(|e| {
                    TransportError::InvalidCredentials(format!("corrupt device key: {e}"))
                })?;
                (key_pair, false)
            }
            None => {
                let key_pair = KeyPair::generate()
                    .map_err(|e| TransportError::CertGeneration(e.to_string()))?;
                state_dir.write_file_atomic(
                    IDENTITY_KEY_FILENAME,
                    key_pair.serialize_pem().as_bytes(),
                    true,
                )?;
                (key_pair, true)
            }
        };
    let bundle = issue_certificate(&key_pair, display_name)?;
    Ok(LoadedIdentity { bundle, created })
}

/// Issues a self-signed TLS certificate for `key_pair`. The resulting `DeviceId` depends only on
/// the public key, so repeated issuance yields the same identity.
///
/// # Errors
/// Returns [`TransportError::CertGeneration`] if certificate signing fails.
pub fn issue_certificate(
    key_pair: &KeyPair,
    display_name: &str,
) -> Result<CertificateBundle, TransportError> {
    let mut params = CertificateParams::new(vec!["meshdrop.local".to_string()])
        .map_err(|e| TransportError::CertGeneration(e.to_string()))?;
    let cn: String = display_name
        .chars()
        .filter(|c| !c.is_control())
        .take(64)
        .collect();
    params.distinguished_name.push(
        DnType::CommonName,
        if cn.is_empty() { "MeshDrop".into() } else { cn },
    );
    let cert = params
        .self_signed(key_pair)
        .map_err(|e| TransportError::CertGeneration(e.to_string()))?;
    let cert_der = cert.der().clone();
    let device_id = device_id_from_certificate(&cert_der)?;
    Ok(CertificateBundle {
        cert_chain: vec![cert_der],
        private_key: PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_pair.serialize_der())),
        device_id,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identity_is_stable_across_reloads_and_certificate_reissue() {
        let unique = meshdrop_core::TransferId::new_random().unwrap_or_else(|e| panic!("{e}"));
        let path = std::env::temp_dir().join(format!("meshdrop-identity-{unique}"));
        let dir = StateDir::open_or_create(&path).unwrap_or_else(|e| panic!("dir: {e}"));

        let first = load_or_create_identity(&dir, "Laptop").unwrap_or_else(|e| panic!("{e}"));
        assert!(first.created);
        let second = load_or_create_identity(&dir, "Renamed").unwrap_or_else(|e| panic!("{e}"));
        assert!(!second.created);
        assert_eq!(first.bundle.device_id, second.bundle.device_id);
        // Different certificate bytes, same SPKI identity.
        assert_ne!(first.bundle.cert_chain[0], second.bundle.cert_chain[0]);

        let other = KeyPair::generate().unwrap_or_else(|e| panic!("{e}"));
        let other_bundle = issue_certificate(&other, "Laptop").unwrap_or_else(|e| panic!("{e}"));
        assert_ne!(other_bundle.device_id, first.bundle.device_id);
        let _ = std::fs::remove_dir_all(&path);
    }
}
