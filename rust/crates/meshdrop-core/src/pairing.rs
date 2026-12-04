//! Out-of-band QR / manual-code pairing invites and channel-bound pairing proofs (`ADR-0008` §2.4).
//!
//! A pairing host displays a [`PairingInvite`] (normally as a QR code). The invite carries the
//! host's SPKI [`DeviceId`], a single-use 256-bit [`PairingSecret`], an expiry, and optional
//! network address *hints*. The joiner connects with TLS pinned to the invite's `DeviceId`, then
//! both sides prove knowledge of the secret with [`pairing_proof`], which additionally binds
//! both identities and a TLS exporter value so a proof can never be replayed on another channel.
//!
//! Network addresses inside the invite are untrusted hints: trust derives only from the TLS
//! key match plus the secret proof.

use std::fmt;
use std::net::SocketAddr;

use crate::{encode_hex, CoreError, DeviceId};

/// Pairing invite format version understood by this build.
pub const PAIRING_INVITE_VERSION: u8 = 1;

/// URI scheme + path prefix for pairing invites.
pub const PAIRING_URI_PREFIX: &str = "meshdrop://pair?";

/// Default lifetime of a pairing invite (≤ 120 s per `ADR-0008`).
pub const DEFAULT_PAIRING_TTL_MS: u64 = 120_000;

/// Upper bound on any invite lifetime accepted from a URI.
pub const MAX_PAIRING_TTL_MS: u64 = 10 * 60 * 1000;

/// Maximum number of address hints carried in an invite.
pub const MAX_PAIRING_ADDRESS_HINTS: usize = 4;

/// Maximum UTF-8 byte length of the display name carried in an invite.
pub const MAX_PAIRING_NAME_BYTES: usize = 64;

/// Maximum accepted invite URI length (keeps QR codes scannable and bounds parsing work).
pub const MAX_PAIRING_URI_LEN: usize = 1024;

/// TLS keying-material exporter label binding pairing proofs to the authenticated QUIC channel.
pub const PAIRING_EXPORTER_LABEL: &[u8] = b"EXPORTER-meshdrop-pairing-v1";

const PAIRING_PROOF_DOMAIN: &[u8; 17] = b"MESHDROP-PAIR-V1\0";

/// Single-use 256-bit pairing secret. Its `Debug` output is redacted.
#[derive(Clone, PartialEq, Eq)]
pub struct PairingSecret([u8; 32]);

impl PairingSecret {
    /// Generates a fresh secret from the operating system CSPRNG.
    ///
    /// # Errors
    /// Returns [`CoreError::RngFailed`] if the OS CSPRNG is unavailable.
    pub fn generate() -> Result<Self, CoreError> {
        let mut bytes = [0u8; 32];
        getrandom::fill(&mut bytes).map_err(|e| CoreError::RngFailed(e.to_string()))?;
        Ok(Self(bytes))
    }

    /// Wraps raw secret bytes.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Returns the raw secret bytes.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl fmt::Debug for PairingSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PairingSecret(<redacted>)")
    }
}

/// Which side of the pairing exchange produced a proof.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PairingRole {
    /// Device that displayed the invite and accepts the pairing connection.
    Host,
    /// Device that scanned the invite and initiated the pairing connection.
    Joiner,
}

impl PairingRole {
    const fn tag(self) -> u8 {
        match self {
            Self::Host => 0x48,
            Self::Joiner => 0x4A,
        }
    }
}

/// Computes the keyed BLAKE3 pairing proof for `role`.
///
/// `proof = BLAKE3-keyed(secret, "MESHDROP-PAIR-V1\0" || role || host_id || joiner_id || channel_binding)`
#[must_use]
pub fn pairing_proof(
    secret: &PairingSecret,
    role: PairingRole,
    host_id: &DeviceId,
    joiner_id: &DeviceId,
    channel_binding: &[u8; 32],
) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new_keyed(secret.as_bytes());
    hasher.update(PAIRING_PROOF_DOMAIN);
    hasher.update(&[role.tag()]);
    hasher.update(host_id.as_bytes());
    hasher.update(joiner_id.as_bytes());
    hasher.update(channel_binding);
    *hasher.finalize().as_bytes()
}

/// Verifies a received pairing proof in constant time.
#[must_use]
pub fn verify_pairing_proof(
    secret: &PairingSecret,
    role: PairingRole,
    host_id: &DeviceId,
    joiner_id: &DeviceId,
    channel_binding: &[u8; 32],
    received: &[u8; 32],
) -> bool {
    let expected = pairing_proof(secret, role, host_id, joiner_id, channel_binding);
    // `blake3::Hash` equality is constant-time.
    blake3::Hash::from_bytes(expected) == blake3::Hash::from_bytes(*received)
}

/// Out-of-band pairing invite encoded as a `meshdrop://pair?...` URI / QR payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PairingInvite {
    /// Invite format version ([`PAIRING_INVITE_VERSION`]).
    pub version: u8,
    /// Host SPKI-derived [`DeviceId`] the joiner must pin during TLS.
    pub host_device_id: DeviceId,
    /// Single-use pairing secret.
    pub secret: PairingSecret,
    /// Absolute expiry (Unix milliseconds).
    pub expires_at_unix_ms: u64,
    /// Host display name (informational only).
    pub host_name: String,
    /// Untrusted network address hints where the host is listening.
    pub address_hints: Vec<SocketAddr>,
}

impl PairingInvite {
    /// Creates a new invite with a fresh secret valid for `ttl_ms` starting at `now_unix_ms`.
    ///
    /// # Errors
    /// Returns [`CoreError`] if the CSPRNG fails or inputs violate invite bounds.
    pub fn new(
        host_device_id: DeviceId,
        host_name: &str,
        address_hints: Vec<SocketAddr>,
        now_unix_ms: u64,
        ttl_ms: u64,
    ) -> Result<Self, CoreError> {
        let invite = Self {
            version: PAIRING_INVITE_VERSION,
            host_device_id,
            secret: PairingSecret::generate()?,
            expires_at_unix_ms: now_unix_ms.saturating_add(ttl_ms.min(MAX_PAIRING_TTL_MS)),
            host_name: truncate_utf8(host_name, MAX_PAIRING_NAME_BYTES),
            address_hints: address_hints
                .into_iter()
                .take(MAX_PAIRING_ADDRESS_HINTS)
                .collect(),
        };
        invite.validate()?;
        Ok(invite)
    }

    /// Returns `true` once `now_unix_ms` has reached the invite expiry.
    #[must_use]
    pub const fn is_expired(&self, now_unix_ms: u64) -> bool {
        now_unix_ms >= self.expires_at_unix_ms
    }

    /// Validates structural invite bounds.
    ///
    /// # Errors
    /// Returns [`CoreError::InvalidPairingInvite`] when any bound is violated.
    pub fn validate(&self) -> Result<(), CoreError> {
        if self.version != PAIRING_INVITE_VERSION {
            return Err(CoreError::InvalidPairingInvite(format!(
                "unsupported invite version {}",
                self.version
            )));
        }
        if self.host_name.len() > MAX_PAIRING_NAME_BYTES
            || self.host_name.chars().any(char::is_control)
        {
            return Err(CoreError::InvalidPairingInvite(
                "host name too long or contains control characters".to_string(),
            ));
        }
        if self.address_hints.len() > MAX_PAIRING_ADDRESS_HINTS {
            return Err(CoreError::InvalidPairingInvite(
                "too many address hints".to_string(),
            ));
        }
        Ok(())
    }

    /// Encodes the invite as a `meshdrop://pair?...` URI suitable for a QR code.
    #[must_use]
    pub fn to_uri(&self) -> String {
        let mut uri = String::from(PAIRING_URI_PREFIX);
        uri.push_str(&format!(
            "v={}&id={}&s={}&exp={}",
            self.version,
            self.host_device_id.to_hex(),
            encode_hex(self.secret.as_bytes()),
            self.expires_at_unix_ms
        ));
        if !self.host_name.is_empty() {
            uri.push_str("&n=");
            uri.push_str(&percent_encode(&self.host_name));
        }
        for addr in &self.address_hints {
            uri.push_str("&a=");
            uri.push_str(&percent_encode(&addr.to_string()));
        }
        uri
    }

    /// Parses and validates a `meshdrop://pair?...` URI.
    ///
    /// # Errors
    /// Returns [`CoreError::InvalidPairingInvite`] for malformed, oversized, duplicated, or
    /// unsupported fields.
    pub fn from_uri(uri: &str) -> Result<Self, CoreError> {
        let invalid = |m: &str| CoreError::InvalidPairingInvite(m.to_string());
        let uri = uri.trim();
        if uri.len() > MAX_PAIRING_URI_LEN {
            return Err(invalid("invite URI too long"));
        }
        let query = uri
            .strip_prefix(PAIRING_URI_PREFIX)
            .ok_or_else(|| invalid("invite must start with meshdrop://pair?"))?;

        let mut version = None;
        let mut host_device_id = None;
        let mut secret = None;
        let mut expires = None;
        let mut host_name = None;
        let mut address_hints = Vec::new();

        for pair in query.split('&').filter(|p| !p.is_empty()) {
            let (key, raw_value) = pair
                .split_once('=')
                .ok_or_else(|| invalid("invite parameter missing '='"))?;
            let value = percent_decode(raw_value)?;
            match key {
                "v" => set_once(
                    &mut version,
                    value
                        .parse::<u8>()
                        .map_err(|_| invalid("invalid invite version"))?,
                )?,
                "id" => set_once(&mut host_device_id, DeviceId::from_hex(&value)?)?,
                "s" => set_once(
                    &mut secret,
                    PairingSecret::from_bytes(crate::types::decode_hex_fixed::<32>(&value)?),
                )?,
                "exp" => set_once(
                    &mut expires,
                    value
                        .parse::<u64>()
                        .map_err(|_| invalid("invalid invite expiry"))?,
                )?,
                "n" => set_once(&mut host_name, value)?,
                "a" => {
                    if address_hints.len() >= MAX_PAIRING_ADDRESS_HINTS {
                        return Err(invalid("too many address hints"));
                    }
                    address_hints.push(
                        value
                            .parse::<SocketAddr>()
                            .map_err(|_| invalid("invalid address hint"))?,
                    );
                }
                // Unknown keys are ignored for forward compatibility.
                _ => {}
            }
        }

        let invite = Self {
            version: version.ok_or_else(|| invalid("missing invite version"))?,
            host_device_id: host_device_id.ok_or_else(|| invalid("missing host id"))?,
            secret: secret.ok_or_else(|| invalid("missing pairing secret"))?,
            expires_at_unix_ms: expires.ok_or_else(|| invalid("missing invite expiry"))?,
            host_name: host_name.unwrap_or_default(),
            address_hints,
        };
        invite.validate()?;
        Ok(invite)
    }
}

fn set_once<T>(slot: &mut Option<T>, value: T) -> Result<(), CoreError> {
    if slot.is_some() {
        return Err(CoreError::InvalidPairingInvite(
            "duplicate invite parameter".to_string(),
        ));
    }
    *slot = Some(value);
    Ok(())
}

fn truncate_utf8(input: &str, max_bytes: usize) -> String {
    let cleaned: String = input.chars().filter(|c| !c.is_control()).collect();
    if cleaned.len() <= max_bytes {
        return cleaned;
    }
    let mut end = max_bytes;
    while !cleaned.is_char_boundary(end) {
        end -= 1;
    }
    cleaned[..end].to_string()
}

fn percent_encode(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for byte in input.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~' | b':') {
            out.push(char::from(byte));
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

fn percent_decode(input: &str) -> Result<String, CoreError> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'%' => {
                let hex = input.get(i + 1..i + 3).ok_or_else(|| {
                    CoreError::InvalidPairingInvite("truncated percent escape".to_string())
                })?;
                let value = u8::from_str_radix(hex, 16).map_err(|_| {
                    CoreError::InvalidPairingInvite("invalid percent escape".to_string())
                })?;
                out.push(value);
                i += 3;
            }
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            other => {
                out.push(other);
                i += 1;
            }
        }
    }
    String::from_utf8(out)
        .map_err(|_| CoreError::InvalidPairingInvite("invite field is not UTF-8".to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_invite() -> PairingInvite {
        PairingInvite::new(
            DeviceId::from_bytes([7u8; 32]),
            "Arin's Laptop & Co",
            vec![
                "192.168.1.20:4243"
                    .parse()
                    .unwrap_or_else(|_| unreachable!()),
                "[fe80::1]:4243".parse().unwrap_or_else(|_| unreachable!()),
            ],
            1_000,
            DEFAULT_PAIRING_TTL_MS,
        )
        .unwrap_or_else(|e| panic!("invite: {e}"))
    }

    #[test]
    fn invite_uri_roundtrip() {
        let invite = sample_invite();
        let uri = invite.to_uri();
        assert!(uri.starts_with(PAIRING_URI_PREFIX));
        let parsed = PairingInvite::from_uri(&uri).unwrap_or_else(|e| panic!("parse: {e}"));
        assert_eq!(parsed, invite);
        assert_eq!(parsed.expires_at_unix_ms, 1_000 + DEFAULT_PAIRING_TTL_MS);
        assert!(!parsed.is_expired(1_000));
        assert!(parsed.is_expired(1_000 + DEFAULT_PAIRING_TTL_MS));
    }

    #[test]
    fn invite_rejects_malformed_uris() {
        let good = sample_invite().to_uri();
        assert!(PairingInvite::from_uri("https://example.com").is_err());
        assert!(PairingInvite::from_uri(&good.replace("v=1", "v=9")).is_err());
        assert!(PairingInvite::from_uri(&format!("{good}&v=1")).is_err());
        assert!(PairingInvite::from_uri(&good.replace("&exp=", "&exp=x")).is_err());
        assert!(PairingInvite::from_uri(&"x".repeat(MAX_PAIRING_URI_LEN + 1)).is_err());
        assert!(PairingInvite::from_uri("meshdrop://pair?v=1&id=00").is_err());
    }

    #[test]
    fn debug_output_redacts_secret() {
        let invite = sample_invite();
        let debug = format!("{invite:?}");
        assert!(debug.contains("redacted"));
        assert!(!debug.contains(&encode_hex(invite.secret.as_bytes())));
    }

    #[test]
    fn proofs_bind_role_identities_and_channel() {
        let secret = PairingSecret::from_bytes([1u8; 32]);
        let host = DeviceId::from_bytes([2u8; 32]);
        let joiner = DeviceId::from_bytes([3u8; 32]);
        let channel = [4u8; 32];
        let proof = pairing_proof(&secret, PairingRole::Joiner, &host, &joiner, &channel);

        assert!(verify_pairing_proof(
            &secret,
            PairingRole::Joiner,
            &host,
            &joiner,
            &channel,
            &proof
        ));
        assert!(!verify_pairing_proof(
            &secret,
            PairingRole::Host,
            &host,
            &joiner,
            &channel,
            &proof
        ));
        assert!(!verify_pairing_proof(
            &secret,
            PairingRole::Joiner,
            &joiner,
            &host,
            &channel,
            &proof
        ));
        assert!(!verify_pairing_proof(
            &secret,
            PairingRole::Joiner,
            &host,
            &joiner,
            &[5u8; 32],
            &proof
        ));
        assert!(!verify_pairing_proof(
            &PairingSecret::from_bytes([9u8; 32]),
            PairingRole::Joiner,
            &host,
            &joiner,
            &channel,
            &proof
        ));
    }
}
