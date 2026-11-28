//! Bounded session admission control, application deadlines, and cancellation helpers.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use meshdrop_core::{DeviceId, MAX_ACTIVE_TRANSFERS};
use tokio::sync::{watch, OwnedSemaphorePermit, Semaphore};

use crate::TransportError;

/// Configurable operational bounds protecting the receiver from slow-loris peers,
/// abandoned handshakes, stalled transfers, and connection floods.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SessionLimits {
    /// Maximum duration allowed for an incoming QUIC + TLS 1.3 handshake.
    pub tls_handshake_timeout: Duration,
    /// Maximum duration allowed to open the control stream and receive `ClientHello`.
    pub client_hello_timeout: Duration,
    /// Maximum duration allowed to wait for any subsequent control message (`TransferOffer`, `Ping`).
    pub control_message_timeout: Duration,
    /// Maximum duration allowed for user/policy approval of a `TransferOffer`.
    pub approval_timeout: Duration,
    /// Maximum inactivity period without valid data/control progress during an active transfer.
    pub transfer_inactivity_timeout: Duration,
    /// Maximum concurrent active authenticated sessions globally.
    pub max_concurrent_sessions: usize,
    /// Maximum concurrent active transfers holding storage/disk engines globally.
    pub max_active_transfers: usize,
    /// Maximum concurrent active sessions allowed from any single peer [`DeviceId`].
    pub max_sessions_per_peer: usize,
    /// Maximum concurrent in-flight QUIC/TLS handshakes before `incoming.refuse()`.
    pub max_pending_handshakes: usize,
    /// Maximum grace period when draining active sessions during server shutdown.
    pub shutdown_grace_period: Duration,
}

impl Default for SessionLimits {
    fn default() -> Self {
        Self {
            tls_handshake_timeout: Duration::from_secs(5),
            client_hello_timeout: Duration::from_secs(5),
            control_message_timeout: Duration::from_secs(10),
            approval_timeout: Duration::from_secs(60),
            transfer_inactivity_timeout: Duration::from_secs(30),
            max_concurrent_sessions: 16,
            max_active_transfers: MAX_ACTIVE_TRANSFERS,
            max_sessions_per_peer: 2,
            max_pending_handshakes: 32,
            shutdown_grace_period: Duration::from_secs(2),
        }
    }
}

/// Cooperative cancellation handle broadcast to active receiver sessions.
#[derive(Debug, Clone)]
pub struct ShutdownSignal {
    tx: Arc<watch::Sender<bool>>,
    rx: watch::Receiver<bool>,
}

impl Default for ShutdownSignal {
    fn default() -> Self {
        Self::new()
    }
}

impl ShutdownSignal {
    /// Creates a new un-triggered [`ShutdownSignal`].
    #[must_use]
    pub fn new() -> Self {
        let (tx, rx) = watch::channel(false);
        Self {
            tx: Arc::new(tx),
            rx,
        }
    }

    /// Triggers cancellation for all subscribers.
    pub fn cancel(&self) {
        let _ = self.tx.send(true);
    }

    /// Returns a cloned receiver that resolves when [`ShutdownSignal::cancel`] is called.
    #[must_use]
    pub fn subscribe(&self) -> watch::Receiver<bool> {
        self.rx.clone()
    }

    /// Returns `true` if cancellation has already been triggered.
    #[must_use]
    pub fn is_cancelled(&self) -> bool {
        *self.rx.borrow()
    }
}

/// Enforces global and per-peer bounded concurrency using Tokio semaphores and
/// RAII permits so abandoned/failed sessions always release capacity.
#[derive(Debug, Clone)]
pub struct AdmissionController {
    limits: SessionLimits,
    handshake_semaphore: Arc<Semaphore>,
    session_semaphore: Arc<Semaphore>,
    transfer_semaphore: Arc<Semaphore>,
    per_peer_active: Arc<Mutex<HashMap<DeviceId, usize>>>,
}

impl AdmissionController {
    /// Creates a new [`AdmissionController`] enforcing `limits`.
    #[must_use]
    pub fn new(limits: SessionLimits) -> Self {
        Self {
            limits,
            handshake_semaphore: Arc::new(Semaphore::new(limits.max_pending_handshakes.max(1))),
            session_semaphore: Arc::new(Semaphore::new(limits.max_concurrent_sessions.max(1))),
            transfer_semaphore: Arc::new(Semaphore::new(limits.max_active_transfers.max(1))),
            per_peer_active: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    /// Returns the configured [`SessionLimits`].
    #[must_use]
    pub const fn limits(&self) -> SessionLimits {
        self.limits
    }

    /// Attempts to acquire an in-flight handshake slot without blocking.
    ///
    /// # Errors
    /// Returns [`TransportError::AdmissionRejected`] if pending handshakes are saturated.
    pub fn try_acquire_handshake(&self) -> Result<OwnedSemaphorePermit, TransportError> {
        self.handshake_semaphore
            .clone()
            .try_acquire_owned()
            .map_err(|_| {
                TransportError::AdmissionRejected(format!(
                    "pending TLS handshake limit ({}) reached",
                    self.limits.max_pending_handshakes
                ))
            })
    }

    /// Attempts to acquire both global and per-peer active session slots for `peer_id`.
    ///
    /// # Errors
    /// Returns [`TransportError::AdmissionRejected`] if global or per-peer capacity is full.
    pub fn try_acquire_session(&self, peer_id: DeviceId) -> Result<SessionGuard, TransportError> {
        let global_permit = self
            .session_semaphore
            .clone()
            .try_acquire_owned()
            .map_err(|_| {
                TransportError::AdmissionRejected(format!(
                    "global concurrent session limit ({}) reached",
                    self.limits.max_concurrent_sessions
                ))
            })?;

        let mut map = self
            .per_peer_active
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let count = map.get(&peer_id).copied().unwrap_or(0);
        if count >= self.limits.max_sessions_per_peer.max(1) {
            return Err(TransportError::AdmissionRejected(format!(
                "per-peer concurrent session limit ({}) reached for {}",
                self.limits.max_sessions_per_peer,
                peer_id.short_hex()
            )));
        }
        map.insert(peer_id, count + 1);

        Ok(SessionGuard {
            peer_id,
            per_peer_active: Arc::clone(&self.per_peer_active),
            _global_permit: global_permit,
        })
    }

    /// Attempts to acquire an active transfer storage/data-plane permit without blocking.
    ///
    /// # Errors
    /// Returns [`TransportError::AdmissionRejected`] if `max_active_transfers` is full.
    pub fn try_acquire_transfer(&self) -> Result<OwnedSemaphorePermit, TransportError> {
        self.transfer_semaphore
            .clone()
            .try_acquire_owned()
            .map_err(|_| {
                TransportError::AdmissionRejected(format!(
                    "maximum active transfers ({}) reached",
                    self.limits.max_active_transfers
                ))
            })
    }

    /// Returns the number of currently active sessions (for diagnostics/tests).
    #[must_use]
    pub fn active_sessions(&self) -> usize {
        self.limits
            .max_concurrent_sessions
            .max(1)
            .saturating_sub(self.session_semaphore.available_permits())
    }

    /// Returns active sessions held by `peer_id` (for diagnostics/tests).
    #[must_use]
    pub fn active_sessions_for_peer(&self, peer_id: DeviceId) -> usize {
        self.per_peer_active
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(&peer_id)
            .copied()
            .unwrap_or(0)
    }
}

/// RAII guard that releases both the per-peer counter and global semaphore permit on drop.
#[derive(Debug)]
pub struct SessionGuard {
    peer_id: DeviceId,
    per_peer_active: Arc<Mutex<HashMap<DeviceId, usize>>>,
    _global_permit: OwnedSemaphorePermit,
}

impl Drop for SessionGuard {
    fn drop(&mut self) {
        let mut map = self
            .per_peer_active
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(count) = map.get_mut(&self.peer_id) {
            if *count <= 1 {
                map.remove(&self.peer_id);
            } else {
                *count -= 1;
            }
        }
    }
}
