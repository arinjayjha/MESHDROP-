//! UniFFI bindings exposing the MeshDrop Rust engine to Kotlin/Android (and future clients).
//!
//! The API is intentionally small and coarse-grained: one [`MeshDropNode`] per app process,
//! synchronous configuration calls, `async` long-running operations (Kotlin `suspend`), and a
//! foreign [`NodeEventListener`] for offers, progress, results, and discovery events.

uniffi::setup_scaffolding!();

mod node;
mod types;

pub use node::{MeshDropNode, PairingSession};
pub use types::{
    IncomingOffer, InviteInfo, MeshDropError, NearbyDevice, NodeConfig, NodeEventListener,
    PeerInfo, ReceiverStatus, ResumableTransfer, TransferDirection, TransferFile, TransferOutcome,
    TransferProgress, TransferResult,
};
