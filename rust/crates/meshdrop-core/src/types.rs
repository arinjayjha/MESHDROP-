//! Strongly-typed domain models and deterministic canonical offer hashing
//! shared across MeshDrop crates.

use std::collections::HashSet;
use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};
use unicode_normalization::UnicodeNormalization;

use crate::{CoreError, FileId};

/// Maximum UTF-8 byte length allowed for device display names.
pub const MAX_DEVICE_NAME_LEN: usize = 128;

/// Maximum UTF-8 byte length allowed for platform/version labels.
pub const MAX_LABEL_LEN: usize = 64;

/// Maximum UTF-8 byte length allowed for an offered relative file path.
pub const MAX_RELATIVE_PATH_LEN: usize = 512;

/// Maximum UTF-8 byte length allowed for any single path segment / filename (`NAME_MAX` / NTFS safety).
pub const MAX_FILENAME_SEGMENT_BYTES: usize = 255;

/// Maximum files allowed in a single offer.
pub const MAX_FILES_PER_OFFER: usize = 1_024;

/// Domain-separation prefix for MeshDrop Canonical Offer Preimage v1 (`MDCO-v1`).
pub const CANONICAL_OFFER_DOMAIN_V1: &[u8; 18] = b"MESHDROP-OFFER-V1\0";

/// BLAKE3 key-derivation context for Phase 3 SPKI-anchored device identities (`ADR-0008`).
///
/// The domain separation guarantees an SPKI-derived [`DeviceId`] can never collide with a
/// legacy Phase 1–2.1 full-certificate hash, so the two schemes are never silently interchangeable.
pub const DEVICE_ID_SPKI_CONTEXT: &str = "MeshDrop 2026-11 device-id SubjectPublicKeyInfo v2";

/// Cryptographic 32-byte device identifier.
///
/// Since Phase 3 (`ADR-0008`) the canonical derivation is
/// `BLAKE3-derive_key(DEVICE_ID_SPKI_CONTEXT, SubjectPublicKeyInfo DER)`, which binds the identity
/// to the device keypair rather than to a particular X.509 wrapper certificate, so certificates
/// may be re-issued (validity, SAN, serial) without changing the device's identity.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct DeviceId([u8; 32]);

impl DeviceId {
    /// Derives the canonical Phase 3 [`DeviceId`] from a DER-encoded `SubjectPublicKeyInfo`.
    #[must_use]
    pub fn from_spki_der(spki_der: &[u8]) -> Self {
        Self(blake3::derive_key(DEVICE_ID_SPKI_CONTEXT, spki_der))
    }

    /// Legacy Phase 1–2.1 derivation hashing the full DER certificate with BLAKE3.
    ///
    /// Retained only for diagnostics and migration tooling; runtime identity verification uses
    /// [`DeviceId::from_spki_der`] exclusively.
    #[must_use]
    pub fn from_certificate_der(der: &[u8]) -> Self {
        let hash = blake3::hash(der);
        Self(*hash.as_bytes())
    }

    /// Constructs a [`DeviceId`] from raw 32-byte digest bytes.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Returns the raw 32-byte identifier.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Formats the full 64-character lowercase hexadecimal representation.
    #[must_use]
    pub fn to_hex(&self) -> String {
        encode_hex(&self.0)
    }

    /// Formats a shortened 16-character prefix for human-readable logs and UIs.
    #[must_use]
    pub fn short_hex(&self) -> String {
        encode_hex(&self.0[..8])
    }

    /// Parses a 64-character hex string (with optional `:` separators).
    ///
    /// # Errors
    /// Returns [`CoreError::InvalidHex`] if the string has non-hex characters or
    /// does not decode to 32 bytes.
    pub fn from_hex(input: &str) -> Result<Self, CoreError> {
        let bytes = decode_hex_fixed::<32>(input)?;
        Ok(Self(bytes))
    }
}

impl fmt::Debug for DeviceId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "DeviceId({}..)", self.short_hex())
    }
}

impl fmt::Display for DeviceId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_hex())
    }
}

impl FromStr for DeviceId {
    type Err = CoreError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::from_hex(s)
    }
}

/// Cryptographically random 128-bit identifier for a file transfer session.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct TransferId([u8; 16]);

impl TransferId {
    /// Generates a fresh 128-bit [`TransferId`] using the operating system's
    /// cryptographically secure random number generator (`getrandom`).
    ///
    /// Note: A `TransferId` provides collision resistance only; authorization and
    /// resume trust must always be bound to the authenticated peer [`DeviceId`]
    /// and canonical offer digest.
    ///
    /// # Errors
    /// Returns [`CoreError::RngFailed`] if the OS CSPRNG fails.
    pub fn new_random() -> Result<Self, CoreError> {
        let mut bytes = [0u8; 16];
        getrandom::fill(&mut bytes).map_err(|e| CoreError::RngFailed(e.to_string()))?;
        Ok(Self(bytes))
    }

    /// Creates a [`TransferId`] from 16 raw bytes.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 16]) -> Self {
        Self(bytes)
    }

    /// Returns the underlying 16 bytes.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 16] {
        &self.0
    }

    /// Formats as a 32-character lowercase hexadecimal string.
    #[must_use]
    pub fn to_hex(&self) -> String {
        encode_hex(&self.0)
    }

    /// Parses a 32-character hex string (with optional `-` or `:` separators).
    ///
    /// # Errors
    /// Returns [`CoreError::InvalidHex`] if parsing fails.
    pub fn from_hex(input: &str) -> Result<Self, CoreError> {
        let bytes = decode_hex_fixed::<16>(input)?;
        Ok(Self(bytes))
    }
}

impl fmt::Debug for TransferId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "TransferId({})", self.to_hex())
    }
}

impl fmt::Display for TransferId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_hex())
    }
}

impl FromStr for TransferId {
    type Err = CoreError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::from_hex(s)
    }
}

/// Wire protocol version negotiated during `ClientHello` / `ServerHello`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct ProtocolVersion {
    /// Breaking protocol revision. Peers must share the same major version.
    pub major: u16,
    /// Backward-compatible feature revision within the same major version.
    pub minor: u16,
}

impl ProtocolVersion {
    /// Phase 1 / 1.6 baseline control protocol version (`1.0`).
    pub const V1_0: Self = Self { major: 1, minor: 0 };

    /// Phase 2 data-plane file-transfer protocol version (`1.1`).
    pub const V1_1: Self = Self { major: 1, minor: 1 };

    /// Current MeshDrop protocol version implemented by this build.
    pub const CURRENT: Self = Self::V1_1;

    /// Creates a new [`ProtocolVersion`].
    #[must_use]
    pub const fn new(major: u16, minor: u16) -> Self {
        Self { major, minor }
    }

    /// Returns `true` when `self` and `other` share the same major version.
    #[must_use]
    pub const fn is_compatible_with(&self, other: Self) -> bool {
        self.major == other.major
    }
}

impl fmt::Display for ProtocolVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}", self.major, self.minor)
    }
}

/// Descriptive metadata about a MeshDrop peer exchanged during handshake.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceInfo {
    /// Cryptographic device identifier bound to the peer's TLS certificate.
    pub device_id: DeviceId,
    /// User-friendly device display name.
    pub name: String,
    /// Operating system / platform label (e.g., `"windows"`, `"linux"`, `"android"`).
    pub platform: String,
    /// Application or CLI version string.
    pub app_version: String,
}

impl DeviceInfo {
    /// Validates all string fields for length and control characters.
    ///
    /// # Errors
    /// Returns [`CoreError::InvalidDeviceInfo`] if any field is empty, oversized,
    /// or contains ASCII/Unicode control characters.
    pub fn validate(&self) -> Result<(), CoreError> {
        validate_display_string("device name", &self.name, MAX_DEVICE_NAME_LEN)?;
        validate_display_string("platform", &self.platform, MAX_LABEL_LEN)?;
        validate_display_string("app_version", &self.app_version, MAX_LABEL_LEN)?;
        Ok(())
    }
}

/// Metadata describing a single file within a transfer offer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileMetadata {
    /// Safe relative path within the transfer bundle (forward slashes only).
    pub relative_path: String,
    /// Declared file length in bytes.
    pub size_bytes: u64,
    /// Optional whole-file BLAKE3 digest (may be `None` during Phase 1 metadata-only offers).
    pub blake3_hash: Option<[u8; 32]>,
    /// Optional MIME content type hint.
    pub mime_type: Option<String>,
}

impl FileMetadata {
    /// Validates that `relative_path` complies with MeshDrop's portable filename policy.
    ///
    /// # Errors
    /// Returns [`CoreError::InvalidFileMetadata`] if the path is unsafe on Windows,
    /// POSIX, or Android filesystems.
    pub fn validate(&self) -> Result<(), CoreError> {
        validate_relative_path(&self.relative_path)?;
        if let Some(mime) = &self.mime_type {
            validate_display_string("mime_type", mime, MAX_LABEL_LEN)?;
        }
        Ok(())
    }
}

/// Canonical file entry produced by sorting and normalizing a validated offer file list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CanonicalFileEntry {
    /// Deterministic 0-based file identifier in canonical sorted order.
    pub file_id: FileId,
    /// Original index inside the peer's `TransferOffer.files` slice.
    pub original_index: usize,
    /// File metadata with Unicode NFC-normalized `relative_path` and optional `mime_type`.
    pub metadata: FileMetadata,
}

/// Validates offered file metadata, detects path/case/Unicode collisions, and returns
/// canonically sorted [`CanonicalFileEntry`] values assigned sequential [`FileId`]s.
///
/// Sorting order matches `MDCO-v1`: ascending UTF-8 byte order of NFC-normalized `relative_path`.
///
/// # Errors
/// Returns [`CoreError::InvalidOffer`] or [`CoreError::InvalidFileMetadata`] on invalid or
/// colliding file metadata, file count limit overflow, or total byte-sum mismatch.
pub fn canonical_file_entries(
    files: &[FileMetadata],
    declared_total_size_bytes: u64,
) -> Result<Vec<CanonicalFileEntry>, CoreError> {
    if files.is_empty() {
        return Err(CoreError::InvalidOffer(
            "offer must contain at least one file".to_string(),
        ));
    }
    if files.len() > MAX_FILES_PER_OFFER {
        return Err(CoreError::InvalidOffer(format!(
            "offer file count {} exceeds maximum {MAX_FILES_PER_OFFER}",
            files.len()
        )));
    }

    let mut computed_total: u64 = 0;
    let mut seen_collisions = HashSet::with_capacity(files.len());
    let mut normalized_files = Vec::with_capacity(files.len());

    for (original_index, file) in files.iter().enumerate() {
        file.validate()?;
        let collision_key = portable_collision_key(&file.relative_path);
        if !seen_collisions.insert(collision_key) {
            return Err(CoreError::InvalidOffer(format!(
                "duplicate or case/Unicode-colliding path '{}'",
                file.relative_path
            )));
        }
        computed_total = computed_total
            .checked_add(file.size_bytes)
            .ok_or_else(|| CoreError::InvalidOffer("total_size_bytes overflows u64".to_string()))?;

        let nfc_path: String = file.relative_path.nfc().collect();
        let nfc_mime: Option<String> = file.mime_type.as_deref().map(|m| m.nfc().collect());
        normalized_files.push((
            original_index,
            FileMetadata {
                relative_path: nfc_path,
                size_bytes: file.size_bytes,
                blake3_hash: file.blake3_hash,
                mime_type: nfc_mime,
            },
        ));
    }

    if computed_total != declared_total_size_bytes {
        return Err(CoreError::InvalidOffer(format!(
            "declared total_size_bytes ({declared_total_size_bytes}) != sum of file sizes ({computed_total})"
        )));
    }

    normalized_files.sort_by(|a, b| {
        a.1.relative_path
            .as_bytes()
            .cmp(b.1.relative_path.as_bytes())
    });

    let mut entries = Vec::with_capacity(normalized_files.len());
    for (idx, (original_index, metadata)) in normalized_files.into_iter().enumerate() {
        let file_id_u32 = u32::try_from(idx)
            .map_err(|_| CoreError::InvalidOffer("file count exceeds u32".to_string()))?;
        entries.push(CanonicalFileEntry {
            file_id: FileId::new(file_id_u32),
            original_index,
            metadata,
        });
    }

    Ok(entries)
}

/// Produces the deterministic `MDCO-v1` canonical byte representation for a transfer offer
/// so identical logical offers serialize identically across Rust, Kotlin, and Swift.
///
/// Encoding contract (`MDCO-v1`):
/// 1. Domain tag: `"MESHDROP-OFFER-V1\0"` (18 bytes)
/// 2. `protocol_version`: `major (u16 BE)` + `minor (u16 BE)`
/// 3. `sender_device_id`: 32 raw bytes
/// 4. `total_size_bytes`: `u64 BE`
/// 5. `file_count`: `u32 BE`
/// 6. `files`: sorted ascending by UTF-8 bytes of Unicode NFC-normalized `relative_path`:
///    - `nfc(relative_path)`: `u32 BE len` + UTF-8 bytes
///    - `size_bytes`: `u64 BE`
///    - `blake3_hash`: `0x00` if `None`, or `0x01` + 32 bytes if `Some`
///    - `mime_type`: `0x00` if `None`, or `0x01` + `u32 BE len` + NFC UTF-8 bytes if `Some`
///
/// Explicitly excluded: `transfer_id` (transient session ID), user `note`, and peer IP/display names.
///
/// # Errors
/// Returns [`CoreError::InvalidOffer`] or [`CoreError::InvalidFileMetadata`] if the offer
/// violates path safety, file count bounds, collision uniqueness, or byte-sum invariants.
pub fn canonical_offer_bytes(
    protocol_version: ProtocolVersion,
    sender_device_id: DeviceId,
    files: &[FileMetadata],
    total_size_bytes: u64,
) -> Result<Vec<u8>, CoreError> {
    let entries = canonical_file_entries(files, total_size_bytes)?;

    let mut out = Vec::with_capacity(128 + entries.len() * 64);
    out.extend_from_slice(CANONICAL_OFFER_DOMAIN_V1);
    out.extend_from_slice(&protocol_version.major.to_be_bytes());
    out.extend_from_slice(&protocol_version.minor.to_be_bytes());
    out.extend_from_slice(sender_device_id.as_bytes());
    out.extend_from_slice(&total_size_bytes.to_be_bytes());

    let file_count = u32::try_from(entries.len())
        .map_err(|_| CoreError::InvalidOffer("file count exceeds u32".to_string()))?;
    out.extend_from_slice(&file_count.to_be_bytes());

    for entry in entries {
        write_len_prefixed_utf8(&mut out, &entry.metadata.relative_path)?;
        out.extend_from_slice(&entry.metadata.size_bytes.to_be_bytes());
        match entry.metadata.blake3_hash {
            Some(digest) => {
                out.push(0x01);
                out.extend_from_slice(&digest);
            }
            None => out.push(0x00),
        }
        match entry.metadata.mime_type {
            Some(mime) => {
                out.push(0x01);
                write_len_prefixed_utf8(&mut out, &mime)?;
            }
            None => out.push(0x00),
        }
    }

    Ok(out)
}

/// Compact Serde helpers encoding byte slices (`Vec<u8>`) and 32-byte digests
/// as true CBOR/binary byte strings instead of integer arrays.
pub mod serde_bytes_compact {
    use serde::{de, Deserializer, Serializer};

    /// Serializes a byte slice as raw bytes (`serialize_bytes`).
    ///
    /// # Errors
    /// Propagates serializer errors.
    pub fn serialize_vec<S: Serializer>(bytes: &[u8], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_bytes(bytes)
    }

    /// Deserializes a byte vector from raw bytes (or sequence fallback for flexibility).
    ///
    /// # Errors
    /// Propagates deserializer errors.
    pub fn deserialize_vec<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
        struct Visitor;
        impl<'de> de::Visitor<'de> for Visitor {
            type Value = Vec<u8>;

            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a byte string")
            }

            fn visit_bytes<E: de::Error>(self, v: &[u8]) -> Result<Self::Value, E> {
                Ok(v.to_vec())
            }

            fn visit_byte_buf<E: de::Error>(self, v: Vec<u8>) -> Result<Self::Value, E> {
                Ok(v)
            }

            fn visit_seq<A: de::SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                let mut out = Vec::with_capacity(seq.size_hint().unwrap_or(0).min(1024));
                while let Some(b) = seq.next_element::<u8>()? {
                    out.push(b);
                }
                Ok(out)
            }
        }
        d.deserialize_bytes(Visitor)
    }

    /// Serializes a `[u8; 32]` digest map (`BTreeMap<u64, [u8; 32]>`) compactly.
    ///
    /// # Errors
    /// Propagates serializer errors.
    pub fn serialize_hash_map<S: Serializer>(
        map: &std::collections::BTreeMap<u64, [u8; 32]>,
        s: S,
    ) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeMap;
        let mut ser_map = s.serialize_map(Some(map.len()))?;
        for (k, v) in map {
            ser_map.serialize_entry(k, &ByteArray32(*v))?;
        }
        ser_map.end()
    }

    /// Deserializes a `BTreeMap<u64, [u8; 32]>` encoded with compact byte-string values.
    ///
    /// # Errors
    /// Propagates deserializer errors.
    pub fn deserialize_hash_map<'de, D: Deserializer<'de>>(
        d: D,
    ) -> Result<std::collections::BTreeMap<u64, [u8; 32]>, D::Error> {
        struct MapVisitor;
        impl<'de> de::Visitor<'de> for MapVisitor {
            type Value = std::collections::BTreeMap<u64, [u8; 32]>;

            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a map of chunk_index -> 32-byte digest")
            }

            fn visit_map<M: de::MapAccess<'de>>(
                self,
                mut access: M,
            ) -> Result<Self::Value, M::Error> {
                let mut out = std::collections::BTreeMap::new();
                while let Some((k, v)) = access.next_entry::<u64, ByteArray32>()? {
                    out.insert(k, v.0);
                }
                Ok(out)
            }
        }
        d.deserialize_map(MapVisitor)
    }

    struct ByteArray32([u8; 32]);

    impl serde::Serialize for ByteArray32 {
        fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
            s.serialize_bytes(&self.0)
        }
    }

    impl<'de> serde::Deserialize<'de> for ByteArray32 {
        fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
            struct V;
            impl<'de> de::Visitor<'de> for V {
                type Value = ByteArray32;
                fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                    f.write_str("32 raw digest bytes")
                }
                fn visit_bytes<E: de::Error>(self, v: &[u8]) -> Result<Self::Value, E> {
                    let arr: [u8; 32] = v
                        .try_into()
                        .map_err(|_| de::Error::invalid_length(v.len(), &"32-byte digest"))?;
                    Ok(ByteArray32(arr))
                }
            }
            d.deserialize_bytes(V)
        }
    }
}

/// Computes the 32-byte BLAKE3 digest over [`canonical_offer_bytes`].
///
/// # Errors
/// Propagates validation errors from [`canonical_offer_bytes`].
pub fn canonical_offer_digest(
    protocol_version: ProtocolVersion,
    sender_device_id: DeviceId,
    files: &[FileMetadata],
    total_size_bytes: u64,
) -> Result<[u8; 32], CoreError> {
    let bytes = canonical_offer_bytes(protocol_version, sender_device_id, files, total_size_bytes)?;
    Ok(*blake3::hash(&bytes).as_bytes())
}

fn write_len_prefixed_utf8(buf: &mut Vec<u8>, s: &str) -> Result<(), CoreError> {
    let len = u32::try_from(s.len())
        .map_err(|_| CoreError::InvalidOffer("string exceeds u32 length".to_string()))?;
    buf.extend_from_slice(&len.to_be_bytes());
    buf.extend_from_slice(s.as_bytes());
    Ok(())
}

fn validate_display_string(field: &str, value: &str, max_len: usize) -> Result<(), CoreError> {
    if value.trim().is_empty() {
        return Err(CoreError::InvalidDeviceInfo(format!(
            "{field} must not be empty"
        )));
    }
    if value.len() > max_len {
        return Err(CoreError::InvalidDeviceInfo(format!(
            "{field} exceeds maximum length of {max_len} bytes"
        )));
    }
    if value.chars().any(|c| c.is_control() || is_bidi_override(c)) {
        return Err(CoreError::InvalidDeviceInfo(format!(
            "{field} contains disallowed control or bidi characters"
        )));
    }
    Ok(())
}

/// Returns a canonical NFC-normalized, case-folded path key for detecting
/// case-insensitive and Unicode normalization collisions across filesystems
/// (Windows NTFS, macOS APFS, Android FAT/exFAT).
#[must_use]
pub fn portable_collision_key(path: &str) -> String {
    path.nfc().collect::<String>().to_lowercase()
}

/// Validates a flat file name (single segment only, no `'/'` directory nesting)
/// for Phase 2 flat destination storage policy.
///
/// # Errors
/// Returns [`CoreError::InvalidFileMetadata`] if the name contains subdirectories or
/// violates portable/Windows safety checks.
pub fn validate_flat_filename(name: &str) -> Result<(), CoreError> {
    if name.contains('/') {
        return Err(CoreError::InvalidFileMetadata(format!(
            "nested subdirectories are not supported in Phase 2 flat storage ('{name}')"
        )));
    }
    validate_relative_path(name)
}

/// Validates a relative file path from an untrusted peer against MeshDrop's
/// portable filename safety policy.
///
/// # Errors
/// Returns [`CoreError::InvalidFileMetadata`] if any check fails.
pub fn validate_relative_path(path: &str) -> Result<(), CoreError> {
    if path.is_empty() {
        return Err(CoreError::InvalidFileMetadata(
            "relative_path must not be empty".to_string(),
        ));
    }
    if path.len() > MAX_RELATIVE_PATH_LEN {
        return Err(CoreError::InvalidFileMetadata(format!(
            "relative_path exceeds {MAX_RELATIVE_PATH_LEN} bytes"
        )));
    }
    if path.contains('\0') || path.chars().any(|c| c.is_control() || is_bidi_override(c)) {
        return Err(CoreError::InvalidFileMetadata(
            "relative_path contains null, control, or bidi-override characters".to_string(),
        ));
    }
    if path.contains('\\') {
        return Err(CoreError::InvalidFileMetadata(
            "relative_path must use '/' separators, not '\\'".to_string(),
        ));
    }
    if path.starts_with('/') {
        return Err(CoreError::InvalidFileMetadata(
            "relative_path must not be absolute or UNC-prefixed".to_string(),
        ));
    }

    for segment in path.split('/') {
        validate_segment(segment)?;
    }

    Ok(())
}

fn validate_segment(segment: &str) -> Result<(), CoreError> {
    if segment.is_empty() || segment == "." || segment == ".." {
        return Err(CoreError::InvalidFileMetadata(format!(
            "relative_path contains invalid segment '{segment}'"
        )));
    }
    if segment.len() > MAX_FILENAME_SEGMENT_BYTES {
        return Err(CoreError::InvalidFileMetadata(format!(
            "relative_path segment exceeds maximum length of {MAX_FILENAME_SEGMENT_BYTES} bytes"
        )));
    }
    if segment.starts_with(' ') || segment.ends_with(' ') || segment.ends_with('.') {
        return Err(CoreError::InvalidFileMetadata(format!(
            "relative_path segment '{segment}' has leading space or trailing dot/space"
        )));
    }
    if segment
        .chars()
        .any(|c| matches!(c, '<' | '>' | ':' | '"' | '|' | '?' | '*'))
    {
        return Err(CoreError::InvalidFileMetadata(format!(
            "relative_path segment '{segment}' contains illegal filename or ADS character"
        )));
    }

    let stem = segment.split('.').next().unwrap_or(segment);
    let trimmed_stem = stem.trim_end_matches([' ', '.']);
    if is_windows_reserved_name(trimmed_stem) || is_windows_reserved_name(segment) {
        return Err(CoreError::InvalidFileMetadata(format!(
            "relative_path contains reserved Windows device name '{segment}'"
        )));
    }
    Ok(())
}

const fn is_bidi_override(c: char) -> bool {
    matches!(
        c,
        '\u{200E}' | '\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}' | '\u{FEFF}'
    )
}

fn is_windows_reserved_name(stem: &str) -> bool {
    let upper = stem.to_ascii_uppercase();
    matches!(
        upper.as_str(),
        "CON"
            | "PRN"
            | "AUX"
            | "NUL"
            | "CONIN$"
            | "CONOUT$"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
    )
}

/// Encodes a byte slice as lowercase hexadecimal.
#[must_use]
pub fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

pub(crate) fn decode_hex_fixed<const N: usize>(input: &str) -> Result<[u8; N], CoreError> {
    let cleaned: String = input
        .chars()
        .filter(|&c| c != ':' && c != '-' && !c.is_ascii_whitespace())
        .collect();

    if cleaned.len() != N * 2 {
        return Err(CoreError::InvalidHex(format!(
            "expected {} hex characters, got {}",
            N * 2,
            cleaned.len()
        )));
    }

    let mut out = [0u8; N];
    let bytes = cleaned.as_bytes();
    for (i, slot) in out.iter_mut().enumerate() {
        let hi = hex_nibble(bytes[i * 2])?;
        let lo = hex_nibble(bytes[i * 2 + 1])?;
        *slot = (hi << 4) | lo;
    }
    Ok(out)
}

fn hex_nibble(b: u8) -> Result<u8, CoreError> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(CoreError::InvalidHex(format!("invalid hex byte 0x{b:02x}"))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn device_id_hex_roundtrip_and_colon_parsing() {
        let id = DeviceId::from_certificate_der(b"test-cert-der");
        let hex = id.to_hex();
        assert_eq!(hex.len(), 64);
        assert_eq!(DeviceId::from_hex(&hex), Ok(id));

        let colon_formatted: String = hex
            .as_bytes()
            .chunks(2)
            .map(|c| std::str::from_utf8(c).unwrap_or(""))
            .collect::<Vec<_>>()
            .join(":");
        assert_eq!(DeviceId::from_hex(&colon_formatted), Ok(id));
    }

    #[test]
    fn spki_device_id_is_domain_separated_from_legacy_hash() {
        let spki = b"example-spki-der";
        let spki_id = DeviceId::from_spki_der(spki);
        assert_eq!(spki_id, DeviceId::from_spki_der(spki));
        assert_ne!(spki_id, DeviceId::from_certificate_der(spki));
        assert_ne!(spki_id, DeviceId::from_spki_der(b"other-spki-der"));
    }

    #[test]
    fn device_id_rejects_invalid_hex() {
        assert!(DeviceId::from_hex("abcd").is_err());
        assert!(DeviceId::from_hex(&"z".repeat(64)).is_err());
    }

    #[test]
    fn transfer_id_random_generation_and_hex_roundtrip() {
        let mut seen = HashSet::new();
        for _ in 0..64 {
            let id = TransferId::new_random().expect("OS CSPRNG succeeds");
            assert_eq!(id.to_hex().len(), 32);
            assert_eq!(TransferId::from_hex(&id.to_hex()), Ok(id));
            assert!(seen.insert(id), "duplicate random TransferId generated");
        }
        assert!(TransferId::from_hex("deadbeef").is_err());
    }

    #[test]
    fn path_validation_rejects_windows_and_portable_hazards() {
        let valid = FileMetadata {
            relative_path: "photos/2026/vacation.jpg".to_string(),
            size_bytes: 1024,
            blake3_hash: None,
            mime_type: Some("image/jpeg".to_string()),
        };
        assert!(valid.validate().is_ok());

        for bad in [
            "",
            "/etc/passwd",
            "//server/share/file.txt",
            "\\\\server\\share\\file.txt",
            "../secret.txt",
            "a/../../b.txt",
            "a/./b.txt",
            "a//b.txt",
            "folder\\file.txt",
            "C:\\Windows\\system32\\cmd.exe",
            "C:secret.txt",
            "notes.txt:Zone.Identifier",
            "subdir/report.pdf:$DATA",
            "bad<name>.txt",
            "pipe|name.txt",
            "wild*card?.txt",
            "quote\"name.txt",
            "subdir/CON.txt",
            "subdir/CON .txt",
            "conin$.txt",
            "nul",
            "bad\0name.txt",
            "ctrl\u{0085}name.txt",
            "spoof\u{202E}gpj.exe",
            " leading_space.txt",
            "trailing_space ",
            "trailing_dot.",
        ] {
            assert!(
                validate_relative_path(bad).is_err(),
                "expected '{bad}' to be rejected"
            );
        }

        let max_valid = "a".repeat(MAX_FILENAME_SEGMENT_BYTES);
        assert!(validate_flat_filename(&max_valid).is_ok());
        let too_long = "a".repeat(MAX_FILENAME_SEGMENT_BYTES + 1);
        assert!(validate_flat_filename(&too_long).is_err());
        assert!(validate_relative_path(&format!("dir/{max_valid}")).is_ok());
        assert!(validate_relative_path(&format!("dir/{too_long}")).is_err());
    }

    #[test]
    fn portable_collision_key_detects_case_and_unicode_collisions() {
        assert_eq!(
            portable_collision_key("Docs/Report.PDF"),
            portable_collision_key("docs/report.pdf")
        );
        assert_eq!(
            portable_collision_key("caf\u{00e9}.txt"),
            portable_collision_key("cafe\u{0301}.txt")
        );
    }

    #[test]
    fn canonical_offer_digest_is_deterministic_across_file_order_and_unicode_forms() {
        let sender = DeviceId::from_bytes([0x11; 32]);
        let ver = ProtocolVersion::new(1, 0);

        let file_a = FileMetadata {
            relative_path: "a/alpha.txt".to_string(),
            size_bytes: 100,
            blake3_hash: Some([0xaa; 32]),
            mime_type: Some("text/plain".to_string()),
        };
        let file_b_nfc = FileMetadata {
            relative_path: "b/caf\u{00e9}.bin".to_string(),
            size_bytes: 200,
            blake3_hash: None,
            mime_type: None,
        };
        let file_b_nfd = FileMetadata {
            relative_path: "b/cafe\u{0301}.bin".to_string(),
            size_bytes: 200,
            blake3_hash: None,
            mime_type: None,
        };

        let bytes_ab = canonical_offer_bytes(ver, sender, &[file_a.clone(), file_b_nfc], 300)
            .expect("canonicalize ab");
        let bytes_ba_nfd = canonical_offer_bytes(ver, sender, &[file_b_nfd, file_a], 300)
            .expect("canonicalize ba nfd");

        assert_eq!(bytes_ab, bytes_ba_nfd);
        assert_eq!(blake3::hash(&bytes_ab), blake3::hash(&bytes_ba_nfd));
    }

    #[test]
    fn canonical_offer_golden_vector() {
        let sender = DeviceId::from_bytes([0x11; 32]);
        let ver = ProtocolVersion::new(1, 0);
        let file = FileMetadata {
            relative_path: "hello.txt".to_string(),
            size_bytes: 5,
            blake3_hash: Some([0x22; 32]),
            mime_type: Some("text/plain".to_string()),
        };

        let bytes = canonical_offer_bytes(ver, sender, &[file], 5).expect("golden canonical bytes");
        let digest = canonical_offer_digest(
            ver,
            sender,
            &[FileMetadata {
                relative_path: "hello.txt".to_string(),
                size_bytes: 5,
                blake3_hash: Some([0x22; 32]),
                mime_type: Some("text/plain".to_string()),
            }],
            5,
        )
        .expect("golden digest");

        // Exact expected byte layout for MDCO-v1 golden vector:
        let mut expected = Vec::new();
        expected.extend_from_slice(b"MESHDROP-OFFER-V1\0");
        expected.extend_from_slice(&1u16.to_be_bytes());
        expected.extend_from_slice(&0u16.to_be_bytes());
        expected.extend_from_slice(&[0x11u8; 32]);
        expected.extend_from_slice(&5u64.to_be_bytes());
        expected.extend_from_slice(&1u32.to_be_bytes());
        expected.extend_from_slice(&9u32.to_be_bytes());
        expected.extend_from_slice(b"hello.txt");
        expected.extend_from_slice(&5u64.to_be_bytes());
        expected.push(0x01);
        expected.extend_from_slice(&[0x22u8; 32]);
        expected.push(0x01);
        expected.extend_from_slice(&10u32.to_be_bytes());
        expected.extend_from_slice(b"text/plain");

        assert_eq!(bytes, expected);
        assert_eq!(bytes.len(), 135);
        assert_eq!(
            encode_hex(&digest),
            "a2b6867571c3e0d812d34b33f964c832b8ff24e6399d1851caaa25d0d2742a3a"
        );
    }

    #[test]
    fn device_info_validation() {
        let info = DeviceInfo {
            device_id: DeviceId::from_bytes([1u8; 32]),
            name: "Pixel 9".to_string(),
            platform: "android".to_string(),
            app_version: "0.1.0".to_string(),
        };
        assert!(info.validate().is_ok());

        let bad = DeviceInfo {
            name: "bad\nname".to_string(),
            ..info
        };
        assert!(bad.validate().is_err());
    }

    #[test]
    fn canonical_file_entries_and_flat_filename_policy() {
        let files = vec![
            FileMetadata {
                relative_path: "b.bin".to_string(),
                size_bytes: 20,
                blake3_hash: None,
                mime_type: None,
            },
            FileMetadata {
                relative_path: "a.bin".to_string(),
                size_bytes: 10,
                blake3_hash: None,
                mime_type: None,
            },
        ];
        let entries = canonical_file_entries(&files, 30).expect("canonical entries");
        assert_eq!(entries[0].file_id, FileId::new(0));
        assert_eq!(entries[0].metadata.relative_path, "a.bin");
        assert_eq!(entries[0].original_index, 1);
        assert_eq!(entries[1].file_id, FileId::new(1));
        assert_eq!(entries[1].metadata.relative_path, "b.bin");
        assert_eq!(entries[1].original_index, 0);

        assert!(validate_flat_filename("report.pdf").is_ok());
        assert!(validate_flat_filename("nested/report.pdf").is_err());
    }
}
