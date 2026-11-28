//! Explicit capability advertisement and intersection for MeshDrop peers.

use std::collections::BTreeSet;
use std::fmt;

use serde::{Deserialize, Serialize};

use crate::{CoreError, ProtocolVersion};

/// Minimum allowed chunk size in bytes (64 KiB).
pub const MIN_SUPPORTED_CHUNK_SIZE_BYTES: u32 = 64 * 1024;

/// Maximum allowed chunk size in bytes (4 MiB).
pub const MAX_SUPPORTED_CHUNK_SIZE_BYTES: u32 = 4 * 1024 * 1024;

/// Default provisional chunk size used during capability negotiation before Phase 2 benchmarks.
pub const DEFAULT_CHUNK_SIZE_BYTES: u32 = 256 * 1024;

/// Default ceiling on files per transfer offer.
pub const DEFAULT_MAX_FILES_PER_TRANSFER: u32 = 1_024;

/// Default provisional ceiling on a single file (64 GiB).
pub const DEFAULT_MAX_FILE_SIZE_BYTES: u64 = 64 * 1024 * 1024 * 1024;

/// Default provisional ceiling on aggregate transfer size (256 GiB).
pub const DEFAULT_MAX_TOTAL_TRANSFER_BYTES: u64 = 256 * 1024 * 1024 * 1024;

/// Maximum number of entries allowed in capability vectors.
pub const MAX_CAPABILITY_ITEMS: usize = 16;

/// Concrete MeshDrop protocol features negotiated during handshake.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum ProtocolFeature {
    /// Phase 1 / 1.5 authenticated QUIC + CBOR control handshake & transfer offers.
    ControlHandshakeV1,
    /// Phase 2 unidirectional per-file chunked payload streaming.
    ChunkedTransferV1,
    /// Phase 2 verified-chunk bitmap resume negotiation.
    ResumeBitmapV1,
}

impl fmt::Display for ProtocolFeature {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ControlHandshakeV1 => f.write_str("ControlHandshakeV1"),
            Self::ChunkedTransferV1 => f.write_str("ChunkedTransferV1"),
            Self::ResumeBitmapV1 => f.write_str("ResumeBitmapV1"),
        }
    }
}

/// Cryptographic digest algorithms supported for chunk and whole-file integrity.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum HashAlgorithm {
    /// BLAKE3-256 (standard across all MeshDrop crates).
    Blake3,
}

impl fmt::Display for HashAlgorithm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Blake3 => f.write_str("Blake3"),
        }
    }
}

/// Explicit capability set advertised by a peer in `ClientHello` or `ServerHello`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerCapabilities {
    /// Protocol versions supported by this peer (within the same major version).
    pub supported_versions: Vec<ProtocolVersion>,
    /// Features required by this peer; connection fails if the remote peer lacks any of these.
    pub required_features: Vec<ProtocolFeature>,
    /// Optional features supported by this peer; enabled if both peers support them.
    pub optional_features: Vec<ProtocolFeature>,
    /// Integrity hash algorithms supported by this peer.
    pub hash_algorithms: Vec<HashAlgorithm>,
    /// Minimum chunk size (bytes) supported by this peer.
    pub min_chunk_size_bytes: u32,
    /// Maximum chunk size (bytes) supported by this peer.
    pub max_chunk_size_bytes: u32,
    /// Maximum number of files accepted in a single transfer.
    pub max_files_per_transfer: u32,
    /// Maximum size of any single file in bytes.
    pub max_file_size_bytes: u64,
    /// Maximum aggregate size of a single transfer in bytes.
    pub max_total_transfer_bytes: u64,
}

impl PeerCapabilities {
    /// Default capabilities for Phase 1 / 1.5 / 1.6 control-only peers.
    #[must_use]
    pub fn phase1_default() -> Self {
        Self {
            supported_versions: vec![ProtocolVersion::V1_0],
            required_features: vec![ProtocolFeature::ControlHandshakeV1],
            optional_features: vec![],
            hash_algorithms: vec![HashAlgorithm::Blake3],
            min_chunk_size_bytes: MIN_SUPPORTED_CHUNK_SIZE_BYTES,
            max_chunk_size_bytes: MAX_SUPPORTED_CHUNK_SIZE_BYTES,
            max_files_per_transfer: DEFAULT_MAX_FILES_PER_TRANSFER,
            max_file_size_bytes: DEFAULT_MAX_FILE_SIZE_BYTES,
            max_total_transfer_bytes: DEFAULT_MAX_TOTAL_TRANSFER_BYTES,
        }
    }

    /// Default capabilities for Phase 2 peers supporting chunked streaming and bitmap resume,
    /// while remaining backward-compatible with Phase 1 control-only peers.
    #[must_use]
    pub fn phase2_default() -> Self {
        Self {
            supported_versions: vec![ProtocolVersion::V1_0, ProtocolVersion::V1_1],
            required_features: vec![ProtocolFeature::ControlHandshakeV1],
            optional_features: vec![
                ProtocolFeature::ChunkedTransferV1,
                ProtocolFeature::ResumeBitmapV1,
            ],
            hash_algorithms: vec![HashAlgorithm::Blake3],
            min_chunk_size_bytes: MIN_SUPPORTED_CHUNK_SIZE_BYTES,
            max_chunk_size_bytes: MAX_SUPPORTED_CHUNK_SIZE_BYTES,
            max_files_per_transfer: DEFAULT_MAX_FILES_PER_TRANSFER,
            max_file_size_bytes: DEFAULT_MAX_FILE_SIZE_BYTES,
            max_total_transfer_bytes: DEFAULT_MAX_TOTAL_TRANSFER_BYTES,
        }
    }

    /// Validates internal invariants and bounds on untrusted peer capabilities.
    ///
    /// # Errors
    /// Returns [`CoreError::InvalidCapabilities`] if any list is oversized/empty,
    /// contains duplicates, or specifies inverted/out-of-bounds resource limits.
    pub fn validate(&self) -> Result<(), CoreError> {
        if self.supported_versions.is_empty()
            || self.supported_versions.len() > MAX_CAPABILITY_ITEMS
        {
            return Err(CoreError::InvalidCapabilities(
                "supported_versions must contain 1..=16 entries".to_string(),
            ));
        }
        if self.required_features.len() > MAX_CAPABILITY_ITEMS
            || self.optional_features.len() > MAX_CAPABILITY_ITEMS
        {
            return Err(CoreError::InvalidCapabilities(
                "feature lists exceed maximum length".to_string(),
            ));
        }
        if self.hash_algorithms.is_empty() || self.hash_algorithms.len() > MAX_CAPABILITY_ITEMS {
            return Err(CoreError::InvalidCapabilities(
                "hash_algorithms must contain 1..=16 entries".to_string(),
            ));
        }
        if has_duplicates(&self.required_features) || has_duplicates(&self.optional_features) {
            return Err(CoreError::InvalidCapabilities(
                "feature lists must not contain duplicates".to_string(),
            ));
        }
        if has_duplicates(&self.hash_algorithms) {
            return Err(CoreError::InvalidCapabilities(
                "hash_algorithms must not contain duplicates".to_string(),
            ));
        }
        if self.min_chunk_size_bytes < MIN_SUPPORTED_CHUNK_SIZE_BYTES
            || self.max_chunk_size_bytes > MAX_SUPPORTED_CHUNK_SIZE_BYTES
            || self.min_chunk_size_bytes > self.max_chunk_size_bytes
        {
            return Err(CoreError::InvalidCapabilities(format!(
                "invalid chunk size range [{}..={}]",
                self.min_chunk_size_bytes, self.max_chunk_size_bytes
            )));
        }
        if self.max_files_per_transfer == 0
            || self.max_file_size_bytes == 0
            || self.max_total_transfer_bytes < self.max_file_size_bytes
        {
            return Err(CoreError::InvalidCapabilities(
                "transfer limits must be positive and max_total >= max_file".to_string(),
            ));
        }
        Ok(())
    }

    fn all_supported_features(&self) -> BTreeSet<ProtocolFeature> {
        self.required_features
            .iter()
            .chain(self.optional_features.iter())
            .copied()
            .collect()
    }
}

/// Deterministic, mutually agreed configuration produced by capability negotiation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NegotiatedCapabilities {
    /// Highest mutually supported [`ProtocolVersion`].
    pub version: ProtocolVersion,
    /// Intersected feature set enabled for the session (sorted canonically).
    pub agreed_features: Vec<ProtocolFeature>,
    /// Selected integrity hash algorithm.
    pub hash_algorithm: HashAlgorithm,
    /// Minimum chunk size acceptable to both peers.
    pub min_chunk_size_bytes: u32,
    /// Maximum chunk size acceptable to both peers.
    pub max_chunk_size_bytes: u32,
    /// Effective maximum files per transfer (`min(client, server)`).
    pub max_files_per_transfer: u32,
    /// Effective maximum single file size (`min(client, server)`).
    pub max_file_size_bytes: u64,
    /// Effective maximum aggregate transfer size (`min(client, server)`).
    pub max_total_transfer_bytes: u64,
}

/// Computes the deterministic capability intersection between `client` and `server`.
///
/// Both peers run this identical pure function so any mismatch in negotiated
/// parameters is detected immediately.
///
/// # Errors
/// Returns [`CoreError`] if either capability set is invalid, no compatible protocol
/// version exists, a mandatory feature is unsupported, no hash algorithm overlaps,
/// or chunk size ranges are disjoint.
pub fn negotiate_capabilities(
    client: &PeerCapabilities,
    server: &PeerCapabilities,
) -> Result<NegotiatedCapabilities, CoreError> {
    client.validate()?;
    server.validate()?;

    let version = client
        .supported_versions
        .iter()
        .filter(|cv| server.supported_versions.iter().any(|sv| cv == &sv))
        .copied()
        .max()
        .ok_or(CoreError::NoCompatibleVersion)?;

    let client_all = client.all_supported_features();
    let server_all = server.all_supported_features();

    for req in &client.required_features {
        if !server_all.contains(req) {
            return Err(CoreError::UnsupportedMandatoryCapability(req.to_string()));
        }
    }
    for req in &server.required_features {
        if !client_all.contains(req) {
            return Err(CoreError::UnsupportedMandatoryCapability(req.to_string()));
        }
    }

    let agreed_features: Vec<ProtocolFeature> =
        client_all.intersection(&server_all).copied().collect();

    let hash_algorithm = client
        .hash_algorithms
        .iter()
        .find(|alg| server.hash_algorithms.contains(alg))
        .copied()
        .ok_or_else(|| {
            CoreError::IncompatibleTransferConfig("no overlapping hash algorithm".to_string())
        })?;

    let min_chunk = client.min_chunk_size_bytes.max(server.min_chunk_size_bytes);
    let max_chunk = client.max_chunk_size_bytes.min(server.max_chunk_size_bytes);
    if min_chunk > max_chunk {
        return Err(CoreError::IncompatibleTransferConfig(format!(
            "disjoint chunk size ranges: client [{}..={}], server [{}..={}]",
            client.min_chunk_size_bytes,
            client.max_chunk_size_bytes,
            server.min_chunk_size_bytes,
            server.max_chunk_size_bytes
        )));
    }

    Ok(NegotiatedCapabilities {
        version,
        agreed_features,
        hash_algorithm,
        min_chunk_size_bytes: min_chunk,
        max_chunk_size_bytes: max_chunk,
        max_files_per_transfer: client
            .max_files_per_transfer
            .min(server.max_files_per_transfer),
        max_file_size_bytes: client.max_file_size_bytes.min(server.max_file_size_bytes),
        max_total_transfer_bytes: client
            .max_total_transfer_bytes
            .min(server.max_total_transfer_bytes),
    })
}

fn has_duplicates<T: Eq + std::hash::Hash>(items: &[T]) -> bool {
    let mut seen = std::collections::HashSet::with_capacity(items.len());
    items.iter().any(|item| !seen.insert(item))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matching_capabilities_negotiate_cleanly() {
        let client = PeerCapabilities::phase1_default();
        let server = PeerCapabilities::phase1_default();
        let negotiated = negotiate_capabilities(&client, &server).expect("negotiate succeeds");
        assert_eq!(negotiated.version, ProtocolVersion::V1_0);
        assert_eq!(
            negotiated.agreed_features,
            vec![ProtocolFeature::ControlHandshakeV1]
        );
        assert_eq!(negotiated.hash_algorithm, HashAlgorithm::Blake3);

        let p2_client = PeerCapabilities::phase2_default();
        let p2_server = PeerCapabilities::phase2_default();
        let p2_neg = negotiate_capabilities(&p2_client, &p2_server).expect("phase 2 negotiates");
        assert_eq!(p2_neg.version, ProtocolVersion::V1_1);
        assert_eq!(
            p2_neg.agreed_features,
            vec![
                ProtocolFeature::ControlHandshakeV1,
                ProtocolFeature::ChunkedTransferV1,
                ProtocolFeature::ResumeBitmapV1,
            ]
        );

        let fallback = negotiate_capabilities(&p2_client, &server).expect("p2->p1 fallback ok");
        assert_eq!(fallback.version, ProtocolVersion::V1_0);
        assert_eq!(
            fallback.agreed_features,
            vec![ProtocolFeature::ControlHandshakeV1]
        );
    }

    #[test]
    fn partial_optional_overlap_falls_back_gracefully() {
        let mut client = PeerCapabilities::phase1_default();
        client.optional_features = vec![
            ProtocolFeature::ChunkedTransferV1,
            ProtocolFeature::ResumeBitmapV1,
        ];
        client.max_total_transfer_bytes = 10 * 1024 * 1024;
        client.max_file_size_bytes = 5 * 1024 * 1024;

        let mut server = PeerCapabilities::phase1_default();
        server.optional_features = vec![ProtocolFeature::ChunkedTransferV1];

        let negotiated = negotiate_capabilities(&client, &server).expect("partial overlap ok");
        assert_eq!(
            negotiated.agreed_features,
            vec![
                ProtocolFeature::ControlHandshakeV1,
                ProtocolFeature::ChunkedTransferV1,
            ]
        );
        assert_eq!(negotiated.max_total_transfer_bytes, 10 * 1024 * 1024);
    }

    #[test]
    fn unsupported_mandatory_capability_is_rejected() {
        let mut client = PeerCapabilities::phase1_default();
        client
            .required_features
            .push(ProtocolFeature::ChunkedTransferV1);
        let server = PeerCapabilities::phase1_default();

        let err = negotiate_capabilities(&client, &server).expect_err("must reject");
        assert!(matches!(err, CoreError::UnsupportedMandatoryCapability(_)));
    }

    #[test]
    fn disjoint_chunk_ranges_are_rejected() {
        let mut client = PeerCapabilities::phase1_default();
        client.min_chunk_size_bytes = 1024 * 1024;
        client.max_chunk_size_bytes = 2 * 1024 * 1024;

        let mut server = PeerCapabilities::phase1_default();
        server.min_chunk_size_bytes = 64 * 1024;
        server.max_chunk_size_bytes = 256 * 1024;

        let err = negotiate_capabilities(&client, &server).expect_err("disjoint chunk range");
        assert!(matches!(err, CoreError::IncompatibleTransferConfig(_)));
    }

    #[test]
    fn invalid_capabilities_and_no_matching_version_are_rejected() {
        let mut bad = PeerCapabilities::phase1_default();
        bad.supported_versions.clear();
        assert!(matches!(
            bad.validate(),
            Err(CoreError::InvalidCapabilities(_))
        ));

        let mut dup = PeerCapabilities::phase1_default();
        dup.optional_features = vec![
            ProtocolFeature::ChunkedTransferV1,
            ProtocolFeature::ChunkedTransferV1,
        ];
        assert!(matches!(
            dup.validate(),
            Err(CoreError::InvalidCapabilities(_))
        ));

        let mut v2 = PeerCapabilities::phase1_default();
        v2.supported_versions = vec![ProtocolVersion::new(2, 0)];
        let v1 = PeerCapabilities::phase1_default();
        assert!(matches!(
            negotiate_capabilities(&v2, &v1),
            Err(CoreError::NoCompatibleVersion)
        ));
    }
}
