//! Bounded session admission control, application deadlines, and cancellation helpers.

use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use meshdrop_core::{
    DeviceId, CHUNK_SIZE_ALIGNMENT_BYTES, MAX_ACTIVE_TRANSFERS, MAX_BUFFERED_CHUNK_MEMORY,
};
use tokio::sync::{watch, OwnedSemaphorePermit, Semaphore};

use crate::TransportError;

/// Default maximum pending interactive/policy approval offers buffered concurrently.
pub const DEFAULT_MAX_PENDING_APPROVALS: usize = 8;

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
    /// Maximum inactivity period without valid payload chunk progress during an active transfer.
    pub transfer_inactivity_timeout: Duration,
    /// Maximum concurrent active authenticated sessions globally.
    pub max_concurrent_sessions: usize,
    /// Maximum concurrent pending approval requests waiting on user/policy decision.
    pub max_pending_approvals: usize,
    /// Maximum concurrent active transfers holding storage/disk engines globally.
    pub max_active_transfers: usize,
    /// Maximum aggregate chunk-buffer memory (bytes) shared across concurrent transfers.
    pub max_buffered_chunk_memory: usize,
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
            max_pending_approvals: DEFAULT_MAX_PENDING_APPROVALS,
            max_active_transfers: MAX_ACTIVE_TRANSFERS,
            max_buffered_chunk_memory: MAX_BUFFERED_CHUNK_MEMORY,
            max_sessions_per_peer: 2,
            max_pending_handshakes: 32,
            shutdown_grace_period: Duration::from_secs(2),
        }
    }
}

/// Shared global byte-budget manager accounting for chunk buffers across concurrent
/// sender/receiver transfers and storage actor queues using RAII permits (`4 KiB` quantum).
#[derive(Debug)]
pub struct ChunkBufferBudget {
    capacity_bytes: usize,
    total_units: u32,
    sem: Arc<Semaphore>,
    used_bytes: Arc<AtomicUsize>,
    peak_used_bytes: Arc<AtomicUsize>,
}

impl ChunkBufferBudget {
    /// Creates a new global chunk buffer budget capped at `capacity_bytes` (minimum 4 KiB).
    #[must_use]
    pub fn new(capacity_bytes: usize) -> Self {
        let quantum = (CHUNK_SIZE_ALIGNMENT_BYTES as usize).max(1);
        let units_usize = (capacity_bytes / quantum).max(1);
        let total_units = u32::try_from(units_usize).unwrap_or(u32::MAX);
        let aligned_capacity = (total_units as usize).saturating_mul(quantum);
        Self {
            capacity_bytes: aligned_capacity,
            total_units,
            sem: Arc::new(Semaphore::new(total_units as usize)),
            used_bytes: Arc::new(AtomicUsize::new(0)),
            peak_used_bytes: Arc::new(AtomicUsize::new(0)),
        }
    }

    /// Configured global buffer byte budget.
    #[must_use]
    pub const fn capacity_bytes(&self) -> usize {
        self.capacity_bytes
    }

    /// Current bytes reserved across active chunk buffers and queued storage writes.
    #[must_use]
    pub fn used_bytes(&self) -> usize {
        self.used_bytes.load(Ordering::Acquire)
    }

    /// High-watermark peak bytes reserved concurrently in this budget.
    #[must_use]
    pub fn peak_used_bytes(&self) -> usize {
        self.peak_used_bytes.load(Ordering::Acquire)
    }

    /// Approximate available bytes remaining in this budget.
    #[must_use]
    pub fn available_bytes(&self) -> usize {
        self.sem
            .available_permits()
            .saturating_mul(CHUNK_SIZE_ALIGNMENT_BYTES as usize)
    }

    fn units_for_bytes(&self, bytes: usize) -> Result<(u32, usize), TransportError> {
        if bytes == 0 {
            return Ok((0, 0));
        }
        let quantum = CHUNK_SIZE_ALIGNMENT_BYTES as usize;
        let units_usize = bytes.div_ceil(quantum).max(1);
        let units = u32::try_from(units_usize).map_err(|_| {
            TransportError::AdmissionRejected("buffer reservation size overflows u32".into())
        })?;
        if units > self.total_units {
            return Err(TransportError::AdmissionRejected(format!(
                "buffer allocation {} bytes exceeds global chunk buffer budget {} bytes",
                bytes, self.capacity_bytes
            )));
        }
        Ok((units, (units as usize).saturating_mul(quantum)))
    }

    fn record_acquire(&self, aligned_bytes: usize) -> BufferLease {
        let new_used = self
            .used_bytes
            .fetch_add(aligned_bytes, Ordering::AcqRel)
            .saturating_add(aligned_bytes);
        let mut cur_peak = self.peak_used_bytes.load(Ordering::Acquire);
        while new_used > cur_peak {
            match self.peak_used_bytes.compare_exchange_weak(
                cur_peak,
                new_used,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => break,
                Err(actual) => cur_peak = actual,
            }
        }
        BufferLease {
            _permit: None,
            aligned_bytes,
            used_bytes: Arc::clone(&self.used_bytes),
        }
    }

    /// Attempts to reserve `bytes` immediately without blocking (e.g., for optional 2nd ping-pong buffer).
    #[must_use]
    pub fn try_acquire(&self, bytes: usize) -> Option<BufferLease> {
        let Ok((units, aligned_bytes)) = self.units_for_bytes(bytes) else {
            return None;
        };
        if units == 0 {
            return Some(BufferLease {
                _permit: None,
                aligned_bytes: 0,
                used_bytes: Arc::clone(&self.used_bytes),
            });
        }
        let permit = self.sem.clone().try_acquire_many_owned(units).ok()?;
        let mut lease = self.record_acquire(aligned_bytes);
        lease._permit = Some(permit);
        Some(lease)
    }

    /// Asynchronously waits until `bytes` fits in the global buffer budget, cancelling cleanly if `cancel` fires.
    ///
    /// # Errors
    /// Returns [`TransportError::Cancelled`] on cancel or [`TransportError::AdmissionRejected`] if
    /// `bytes` exceeds the total configured budget capacity.
    pub async fn acquire(
        &self,
        bytes: usize,
        cancel: &ShutdownSignal,
    ) -> Result<BufferLease, TransportError> {
        let (units, aligned_bytes) = self.units_for_bytes(bytes)?;
        if units == 0 {
            return Ok(BufferLease {
                _permit: None,
                aligned_bytes: 0,
                used_bytes: Arc::clone(&self.used_bytes),
            });
        }
        let mut rx = cancel.subscribe();
        if *rx.borrow() {
            return Err(TransportError::Cancelled);
        }
        let permit = tokio::select! {
            _ = async {
                while rx.changed().await.is_ok() {
                    if *rx.borrow() {
                        break;
                    }
                }
            } => return Err(TransportError::Cancelled),
            res = self.sem.clone().acquire_many_owned(units) => {
                res.map_err(|_| TransportError::Cancelled)?
            }
        };
        let mut lease = self.record_acquire(aligned_bytes);
        lease._permit = Some(permit);
        Ok(lease)
    }
}

/// RAII lease accounting reserved bytes inside [`ChunkBufferBudget`]; releases automatically on drop.
#[derive(Debug)]
pub struct BufferLease {
    _permit: Option<OwnedSemaphorePermit>,
    aligned_bytes: usize,
    used_bytes: Arc<AtomicUsize>,
}

impl Drop for BufferLease {
    fn drop(&mut self) {
        if self.aligned_bytes > 0 {
            self.used_bytes
                .fetch_sub(self.aligned_bytes, Ordering::AcqRel);
        }
    }
}

/// Chunk byte vector paired with an RAII [`BufferLease`] so live worker buffers and
/// storage actor queue slots remain accounted for across async/blocking channels.
#[derive(Debug)]
pub(crate) struct BudgetedChunkBuf {
    pub data: Vec<u8>,
    _lease: BufferLease,
}

impl BudgetedChunkBuf {
    pub fn new(capacity: usize, lease: BufferLease) -> Self {
        Self {
            data: vec![0u8; capacity],
            _lease: lease,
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
    pending_approval_semaphore: Arc<Semaphore>,
    transfer_semaphore: Arc<Semaphore>,
    buffer_budget: Arc<ChunkBufferBudget>,
    per_peer_active: Arc<Mutex<HashMap<DeviceId, usize>>>,
}

impl AdmissionController {
    /// Creates a new [`AdmissionController`] enforcing `limits` with its own [`ChunkBufferBudget`].
    #[must_use]
    pub fn new(limits: SessionLimits) -> Self {
        Self::with_buffer_budget(
            limits,
            Arc::new(ChunkBufferBudget::new(limits.max_buffered_chunk_memory)),
        )
    }

    /// Creates a new [`AdmissionController`] enforcing `limits` and sharing `buffer_budget`.
    #[must_use]
    pub fn with_buffer_budget(
        limits: SessionLimits,
        buffer_budget: Arc<ChunkBufferBudget>,
    ) -> Self {
        Self {
            limits,
            handshake_semaphore: Arc::new(Semaphore::new(limits.max_pending_handshakes.max(1))),
            session_semaphore: Arc::new(Semaphore::new(limits.max_concurrent_sessions.max(1))),
            pending_approval_semaphore: Arc::new(Semaphore::new(
                limits.max_pending_approvals.max(1),
            )),
            transfer_semaphore: Arc::new(Semaphore::new(limits.max_active_transfers.max(1))),
            buffer_budget,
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

    /// Attempts to acquire a pending approval slot separately from active transfer slots.
    ///
    /// # Errors
    /// Returns [`TransportError::AdmissionRejected`] if pending approvals are saturated.
    pub fn try_acquire_pending_approval(&self) -> Result<OwnedSemaphorePermit, TransportError> {
        self.pending_approval_semaphore
            .clone()
            .try_acquire_owned()
            .map_err(|_| {
                TransportError::AdmissionRejected(format!(
                    "pending approval queue limit ({}) reached",
                    self.limits.max_pending_approvals
                ))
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

    /// Returns the shared global [`ChunkBufferBudget`].
    #[must_use]
    pub const fn buffer_budget(&self) -> &Arc<ChunkBufferBudget> {
        &self.buffer_budget
    }

    /// Returns the number of currently active transfers (for diagnostics/tests).
    #[must_use]
    pub fn active_transfers(&self) -> usize {
        self.limits
            .max_active_transfers
            .max(1)
            .saturating_sub(self.transfer_semaphore.available_permits())
    }

    /// Returns the number of currently pending approval offers (for diagnostics/tests).
    #[must_use]
    pub fn pending_approvals(&self) -> usize {
        self.limits
            .max_pending_approvals
            .max(1)
            .saturating_sub(self.pending_approval_semaphore.available_permits())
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
