//! Platform-agnostic peer trust resolution contract (`ADR-0008` §2.3).
//!
//! TLS certificate verifiers and session handlers consult a [`TrustResolver`] on every
//! handshake and before every new transfer, so pairing and revocation take effect immediately
//! without rebinding endpoints. Implementations must answer strictly from memory: the resolver
//! is invoked inside `rustls` handshake callbacks and must never block on disk or network I/O.

use std::fmt;

use crate::DeviceId;

/// Trust decision for an authenticated peer [`DeviceId`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TrustStatus {
    /// The peer completed pairing and has not been revoked.
    Trusted,
    /// The peer was paired previously and explicitly revoked by the local user.
    Revoked,
    /// The peer has never been paired with this device.
    Unknown,
}

impl TrustStatus {
    /// Returns `true` only for [`TrustStatus::Trusted`].
    #[must_use]
    pub const fn is_trusted(self) -> bool {
        matches!(self, Self::Trusted)
    }
}

impl fmt::Display for TrustStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Trusted => "trusted",
            Self::Revoked => "revoked",
            Self::Unknown => "unknown",
        })
    }
}

/// In-memory, non-blocking trust lookup consulted during TLS handshakes and before transfers.
pub trait TrustResolver: Send + Sync + fmt::Debug {
    /// Returns the current [`TrustStatus`] for `device_id` without performing blocking I/O.
    fn trust_status(&self, device_id: &DeviceId) -> TrustStatus;
}
