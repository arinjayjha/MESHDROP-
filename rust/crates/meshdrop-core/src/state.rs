//! Core Transfer aggregate and deterministic lifecycle state machine.
//!
//! Pure domain logic independent of Tokio, Quinn, storage, or UI layers.

use serde::{Deserialize, Serialize};

use crate::{CoreError, DeviceId, ProtocolVersion, TransferId};

/// Side of a peer-to-peer transfer session.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum TransferRole {
    /// Initiator offering and transmitting files.
    Sender,
    /// Responder approving and receiving files.
    Receiver,
}

impl TransferRole {
    /// Static human-readable role name.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Sender => "Sender",
            Self::Receiver => "Receiver",
        }
    }
}

/// Lifecycle state of a MeshDrop transfer session.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum TransferState {
    /// Aggregate constructed locally before offer exchange begins.
    Pending,
    /// Sender has transmitted `TransferOffer` and awaits peer response.
    Offered,
    /// Receiver has validated `TransferOffer` and awaits approval.
    AwaitingApproval,
    /// Offer has been accepted; ready for data transfer (or completion in Phase 1).
    Accepted,
    /// Data chunks are actively moving across QUIC data streams (Phase 2+).
    Transferring,
    /// Transfer is paused or interrupted and eligible for resume (Phase 2+).
    Paused,
    /// Whole-file BLAKE3 verification and atomic commit in progress (Phase 2+).
    Verifying,
    /// Transfer verified and committed atomically (terminal).
    Completed,
    /// Offer declined by receiver (terminal).
    Rejected {
        /// Optional human-readable decline reason.
        reason: Option<String>,
    },
    /// Transfer cancelled by either peer (terminal).
    Cancelled {
        /// Optional cancellation reason.
        reason: Option<String>,
    },
    /// Transfer terminated due to an error; recoverable errors may transition back
    /// to `Transferring` upon verified resume negotiation.
    Failed {
        /// Diagnostic failure description.
        reason: String,
        /// Whether this failure permits resume (`true` for transient network drops).
        recoverable: bool,
    },
}

impl TransferState {
    /// Returns a static label identifying the current state variant.
    #[must_use]
    pub const fn label(&self) -> &'static str {
        match self {
            Self::Pending => "Pending",
            Self::Offered => "Offered",
            Self::AwaitingApproval => "AwaitingApproval",
            Self::Accepted => "Accepted",
            Self::Transferring => "Transferring",
            Self::Paused => "Paused",
            Self::Verifying => "Verifying",
            Self::Completed => "Completed",
            Self::Rejected { .. } => "Rejected",
            Self::Cancelled { .. } => "Cancelled",
            Self::Failed { .. } => "Failed",
        }
    }

    /// Returns `true` when no further state transitions are permitted.
    #[must_use]
    pub const fn is_terminal(&self) -> bool {
        matches!(
            self,
            Self::Completed
                | Self::Rejected { .. }
                | Self::Cancelled { .. }
                | Self::Failed {
                    recoverable: false,
                    ..
                }
        )
    }

    /// Returns `true` when the transfer can resume from its current state.
    #[must_use]
    pub const fn is_resumable(&self) -> bool {
        matches!(
            self,
            Self::Paused
                | Self::Failed {
                    recoverable: true,
                    ..
                }
        )
    }
}

/// Domain aggregate enforcing legal state transitions and identity binding for a
/// single MeshDrop transfer session.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Transfer {
    transfer_id: TransferId,
    role: TransferRole,
    peer_device_id: DeviceId,
    protocol_version: ProtocolVersion,
    offer_digest: [u8; 32],
    state: TransferState,
}

impl Transfer {
    /// Creates a new [`Transfer`] aggregate in [`TransferState::Pending`] bound to
    /// `(transfer_id, role, peer_device_id, protocol_version, offer_digest)`.
    #[must_use]
    pub const fn new(
        transfer_id: TransferId,
        role: TransferRole,
        peer_device_id: DeviceId,
        protocol_version: ProtocolVersion,
        offer_digest: [u8; 32],
    ) -> Self {
        Self {
            transfer_id,
            role,
            peer_device_id,
            protocol_version,
            offer_digest,
            state: TransferState::Pending,
        }
    }

    /// Returns the bound [`TransferId`].
    #[must_use]
    pub const fn transfer_id(&self) -> TransferId {
        self.transfer_id
    }

    /// Returns the local [`TransferRole`].
    #[must_use]
    pub const fn role(&self) -> TransferRole {
        self.role
    }

    /// Returns the authenticated remote peer [`DeviceId`].
    #[must_use]
    pub const fn peer_device_id(&self) -> DeviceId {
        self.peer_device_id
    }

    /// Returns the negotiated [`ProtocolVersion`].
    #[must_use]
    pub const fn protocol_version(&self) -> ProtocolVersion {
        self.protocol_version
    }

    /// Returns the canonical BLAKE3 offer digest bound to this transfer.
    #[must_use]
    pub const fn offer_digest(&self) -> [u8; 32] {
        self.offer_digest
    }

    /// Returns the current [`TransferState`].
    #[must_use]
    pub const fn state(&self) -> &TransferState {
        &self.state
    }

    /// Verifies that an incoming peer event matches this aggregate's bound peer
    /// identity, transfer ID, and canonical offer digest.
    ///
    /// # Errors
    /// Returns [`CoreError::IdentityBindingMismatch`] or [`CoreError::TransferBindingMismatch`]
    /// if any bound identifier differs.
    pub fn verify_binding(
        &self,
        peer_device_id: DeviceId,
        transfer_id: TransferId,
        offer_digest: [u8; 32],
    ) -> Result<(), CoreError> {
        if peer_device_id != self.peer_device_id {
            return Err(CoreError::IdentityBindingMismatch {
                expected: self.peer_device_id,
                actual: peer_device_id,
            });
        }
        if transfer_id != self.transfer_id {
            return Err(CoreError::TransferBindingMismatch(format!(
                "expected transfer_id {}, got {transfer_id}",
                self.transfer_id
            )));
        }
        if offer_digest != self.offer_digest {
            return Err(CoreError::TransferBindingMismatch(
                "canonical offer digest does not match bound transfer".to_string(),
            ));
        }
        Ok(())
    }

    /// Transitions a sender transfer from `Pending` to `Offered`.
    ///
    /// # Errors
    /// Returns [`CoreError::InvalidRole`] or [`CoreError::InvalidStateTransition`].
    pub fn mark_offered(&mut self) -> Result<(), CoreError> {
        if self.role != TransferRole::Sender {
            return Err(CoreError::InvalidRole {
                role: self.role.label(),
                operation: "mark_offered",
            });
        }
        self.require_state(matches!(self.state, TransferState::Pending), "Offered")?;
        self.state = TransferState::Offered;
        Ok(())
    }

    /// Transitions a receiver transfer from `Pending` to `AwaitingApproval`.
    ///
    /// # Errors
    /// Returns [`CoreError::InvalidRole`] or [`CoreError::InvalidStateTransition`].
    pub fn mark_awaiting_approval(&mut self) -> Result<(), CoreError> {
        if self.role != TransferRole::Receiver {
            return Err(CoreError::InvalidRole {
                role: self.role.label(),
                operation: "mark_awaiting_approval",
            });
        }
        self.require_state(
            matches!(self.state, TransferState::Pending),
            "AwaitingApproval",
        )?;
        self.state = TransferState::AwaitingApproval;
        Ok(())
    }

    /// Transitions `Offered` / `AwaitingApproval` to `Accepted`.
    ///
    /// # Errors
    /// Returns [`CoreError::InvalidStateTransition`] if not awaiting decision.
    pub fn accept(&mut self) -> Result<(), CoreError> {
        self.require_state(self.is_awaiting_decision(), "Accepted")?;
        self.state = TransferState::Accepted;
        Ok(())
    }

    /// Transitions `Offered` / `AwaitingApproval` to terminal `Rejected`.
    ///
    /// # Errors
    /// Returns [`CoreError::InvalidStateTransition`] if not awaiting decision.
    pub fn reject(&mut self, reason: Option<String>) -> Result<(), CoreError> {
        self.require_state(self.is_awaiting_decision(), "Rejected")?;
        self.state = TransferState::Rejected { reason };
        Ok(())
    }

    fn is_awaiting_decision(&self) -> bool {
        matches!(
            (self.role, &self.state),
            (TransferRole::Sender, TransferState::Offered)
                | (TransferRole::Receiver, TransferState::AwaitingApproval)
        )
    }

    /// Transitions `Accepted` to `Transferring`.
    ///
    /// # Errors
    /// Returns [`CoreError::InvalidStateTransition`] if not in `Accepted`.
    pub fn start_transfer(&mut self) -> Result<(), CoreError> {
        self.require_state(
            matches!(self.state, TransferState::Accepted),
            "Transferring",
        )?;
        self.state = TransferState::Transferring;
        Ok(())
    }

    /// Transitions `Transferring` to `Paused`.
    ///
    /// # Errors
    /// Returns [`CoreError::InvalidStateTransition`] if not in `Transferring`.
    pub fn pause(&mut self) -> Result<(), CoreError> {
        self.require_state(matches!(self.state, TransferState::Transferring), "Paused")?;
        self.state = TransferState::Paused;
        Ok(())
    }

    /// Transitions `Paused` or `Failed { recoverable: true }` back to `Transferring`.
    ///
    /// # Errors
    /// Returns [`CoreError::InvalidStateTransition`] if the current state is not resumable.
    pub fn resume(&mut self) -> Result<(), CoreError> {
        self.require_state(self.state.is_resumable(), "Transferring")?;
        self.state = TransferState::Transferring;
        Ok(())
    }

    /// Transitions `Transferring` to `Verifying`.
    ///
    /// # Errors
    /// Returns [`CoreError::InvalidStateTransition`] if not in `Transferring`.
    pub fn begin_verification(&mut self) -> Result<(), CoreError> {
        self.require_state(
            matches!(self.state, TransferState::Transferring),
            "Verifying",
        )?;
        self.state = TransferState::Verifying;
        Ok(())
    }

    /// Transitions `Verifying` to terminal `Completed`.
    ///
    /// # Errors
    /// Returns [`CoreError::InvalidStateTransition`] if not in `Verifying`.
    pub fn complete(&mut self) -> Result<(), CoreError> {
        self.require_state(matches!(self.state, TransferState::Verifying), "Completed")?;
        self.state = TransferState::Completed;
        Ok(())
    }

    /// Cancels any non-terminal transfer (including recoverable failures and paused transfers).
    ///
    /// # Errors
    /// Returns [`CoreError::InvalidStateTransition`] if the transfer is already terminal.
    pub fn cancel(&mut self, reason: Option<String>) -> Result<(), CoreError> {
        self.require_state(!self.state.is_terminal(), "Cancelled")?;
        self.state = TransferState::Cancelled { reason };
        Ok(())
    }

    /// Transitions any non-terminal transfer to `Failed { reason, recoverable }`.
    ///
    /// # Errors
    /// Returns [`CoreError::InvalidStateTransition`] if already in a terminal state.
    pub fn fail(&mut self, reason: impl Into<String>, recoverable: bool) -> Result<(), CoreError> {
        self.require_state(!self.state.is_terminal(), "Failed")?;
        self.state = TransferState::Failed {
            reason: reason.into(),
            recoverable,
        };
        Ok(())
    }

    fn require_state(&self, condition: bool, target: &'static str) -> Result<(), CoreError> {
        if !condition {
            return Err(CoreError::InvalidStateTransition {
                from: self.state.label(),
                to: target,
            });
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_transfer(role: TransferRole) -> Transfer {
        Transfer::new(
            TransferId::from_bytes([1u8; 16]),
            role,
            DeviceId::from_bytes([2u8; 32]),
            ProtocolVersion::CURRENT,
            [3u8; 32],
        )
    }

    #[test]
    fn happy_path_sender_and_receiver_lifecycles() {
        let mut sender = sample_transfer(TransferRole::Sender);
        sender.mark_offered().expect("offered");
        sender.accept().expect("accepted");
        sender.start_transfer().expect("transferring");
        sender.pause().expect("paused");
        sender.resume().expect("resumed");
        sender.begin_verification().expect("verifying");
        sender.complete().expect("completed");
        assert!(sender.state().is_terminal());

        let mut receiver = sample_transfer(TransferRole::Receiver);
        receiver
            .mark_awaiting_approval()
            .expect("awaiting approval");
        receiver.accept().expect("accepted");
        receiver.start_transfer().expect("transferring");
        receiver.begin_verification().expect("verifying");
        receiver.complete().expect("completed");
        assert!(receiver.state().is_terminal());
    }

    #[test]
    fn rejection_and_terminal_immutability() {
        let mut receiver = sample_transfer(TransferRole::Receiver);
        receiver.mark_awaiting_approval().expect("awaiting");
        receiver
            .reject(Some("User declined".to_string()))
            .expect("rejected");
        assert!(receiver.state().is_terminal());

        assert!(matches!(
            receiver.accept(),
            Err(CoreError::InvalidStateTransition {
                from: "Rejected",
                to: "Accepted"
            })
        ));
        assert!(matches!(
            receiver.cancel(None),
            Err(CoreError::InvalidStateTransition {
                from: "Rejected",
                to: "Cancelled"
            })
        ));
        assert!(matches!(
            receiver.fail("boom", true),
            Err(CoreError::InvalidStateTransition {
                from: "Rejected",
                to: "Failed"
            })
        ));
    }

    #[test]
    fn recoverable_failure_allows_resume_or_cancel_but_fatal_does_not() {
        let mut t = sample_transfer(TransferRole::Sender);
        t.mark_offered().expect("offered");
        t.accept().expect("accepted");
        t.start_transfer().expect("transferring");
        t.fail("Wi-Fi disconnected", true)
            .expect("recoverable failure");
        assert!(!t.state().is_terminal());
        assert!(t.state().is_resumable());

        t.resume().expect("resumes after recoverable failure");
        assert_eq!(t.state(), &TransferState::Transferring);

        t.fail("BLAKE3 hash mismatch", false)
            .expect("fatal failure");
        assert!(t.state().is_terminal());
        assert!(!t.state().is_resumable());
        assert!(matches!(
            t.resume(),
            Err(CoreError::InvalidStateTransition { .. })
        ));
    }

    #[test]
    fn illegal_role_and_skipped_stage_transitions_fail() {
        let mut sender = sample_transfer(TransferRole::Sender);
        assert!(matches!(
            sender.mark_awaiting_approval(),
            Err(CoreError::InvalidRole { .. })
        ));
        assert!(matches!(
            sender.complete(),
            Err(CoreError::InvalidStateTransition {
                from: "Pending",
                to: "Completed"
            })
        ));
        assert!(matches!(
            sender.start_transfer(),
            Err(CoreError::InvalidStateTransition {
                from: "Pending",
                to: "Transferring"
            })
        ));
    }

    #[test]
    fn cancellation_works_from_active_states_and_prevents_restart() {
        let mut t = sample_transfer(TransferRole::Receiver);
        t.mark_awaiting_approval().expect("awaiting");
        t.cancel(Some("Shutdown".to_string())).expect("cancelled");
        assert!(t.state().is_terminal());
        assert!(matches!(
            t.start_transfer(),
            Err(CoreError::InvalidStateTransition { .. })
        ));
    }

    #[test]
    fn identity_and_offer_binding_checks() {
        let t = sample_transfer(TransferRole::Receiver);
        assert!(t
            .verify_binding(
                DeviceId::from_bytes([2u8; 32]),
                TransferId::from_bytes([1u8; 16]),
                [3u8; 32],
            )
            .is_ok());

        assert!(matches!(
            t.verify_binding(
                DeviceId::from_bytes([9u8; 32]),
                TransferId::from_bytes([1u8; 16]),
                [3u8; 32],
            ),
            Err(CoreError::IdentityBindingMismatch { .. })
        ));
        assert!(matches!(
            t.verify_binding(
                DeviceId::from_bytes([2u8; 32]),
                TransferId::from_bytes([9u8; 16]),
                [3u8; 32],
            ),
            Err(CoreError::TransferBindingMismatch(_))
        ));
        assert!(matches!(
            t.verify_binding(
                DeviceId::from_bytes([2u8; 32]),
                TransferId::from_bytes([1u8; 16]),
                [9u8; 32],
            ),
            Err(CoreError::TransferBindingMismatch(_))
        ));
    }
}
