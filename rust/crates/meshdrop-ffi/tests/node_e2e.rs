//! End-to-end tests of the FFI `MeshDropNode` API exactly as the Android app drives it.
#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::path::PathBuf;
use std::sync::{mpsc, Arc, Mutex};
use std::time::Duration;

use meshdrop_ffi::{
    IncomingOffer, MeshDropError, MeshDropNode, NearbyDevice, NodeConfig, NodeEventListener,
    TransferDirection, TransferOutcome, TransferProgress, TransferResult,
};

#[derive(Debug)]
#[allow(dead_code)] // payloads are kept for assertion diagnostics
enum Event {
    Offer(IncomingOffer),
    OfferClosed(u64),
    Progress(TransferProgress),
    Finished(TransferResult),
    ReceiverStopped(Option<String>),
    Found(NearbyDevice),
    Lost(String),
}

struct Recorder(Mutex<mpsc::Sender<Event>>);

impl Recorder {
    fn new() -> (Arc<Self>, mpsc::Receiver<Event>) {
        let (tx, rx) = mpsc::channel();
        (Arc::new(Self(Mutex::new(tx))), rx)
    }
    fn emit(&self, ev: Event) {
        let _ = self.0.lock().unwrap().send(ev);
    }
}

impl NodeEventListener for Recorder {
    fn on_incoming_offer(&self, offer: IncomingOffer) {
        self.emit(Event::Offer(offer));
    }
    fn on_offer_closed(&self, request_id: u64) {
        self.emit(Event::OfferClosed(request_id));
    }
    fn on_transfer_progress(&self, progress: TransferProgress) {
        self.emit(Event::Progress(progress));
    }
    fn on_transfer_finished(&self, result: TransferResult) {
        self.emit(Event::Finished(result));
    }
    fn on_receiver_stopped(&self, error: Option<String>) {
        self.emit(Event::ReceiverStopped(error));
    }
    fn on_device_found(&self, device: NearbyDevice) {
        self.emit(Event::Found(device));
    }
    fn on_device_lost(&self, device_id: String) {
        self.emit(Event::Lost(device_id));
    }
}

struct TempDir(PathBuf);
impl TempDir {
    fn new(tag: &str) -> Self {
        let p = std::env::temp_dir().join(format!(
            "meshdrop-ffi-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos())
        ));
        std::fs::create_dir_all(&p).unwrap();
        Self(p)
    }
}
impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn node(home: &std::path::Path, name: &str) -> (Arc<MeshDropNode>, mpsc::Receiver<Event>) {
    let (listener, rx) = Recorder::new();
    let node = MeshDropNode::new(
        NodeConfig {
            home_dir: home.to_string_lossy().into_owned(),
            device_name: name.to_string(),
            platform: "test".to_string(),
            app_version: "0.1.0".to_string(),
            receive_port: 0,
        },
        listener,
    )
    .expect("create node");
    (node, rx)
}

fn wait_for<T>(rx: &mpsc::Receiver<Event>, mut pick: impl FnMut(Event) -> Option<T>) -> T {
    let deadline = std::time::Instant::now() + Duration::from_secs(30);
    while std::time::Instant::now() < deadline {
        if let Ok(ev) = rx.recv_timeout(Duration::from_millis(200)) {
            if let Some(v) = pick(ev) {
                return v;
            }
        }
    }
    panic!("timed out waiting for event");
}

#[test]
fn pair_receive_approve_send_and_revoke_through_ffi_api() {
    let tmp = TempDir::new("e2e");
    let (alice, alice_rx) = node(&tmp.0.join("alice"), "Alice Phone");
    let (bob, bob_rx) = node(&tmp.0.join("bob"), "Bob Laptop");
    let rt = tokio::runtime::Runtime::new().unwrap();

    // Identity persists across node restarts.
    let alice_id = alice.device_id();
    assert_eq!(alice_id.len(), 64);

    // 1. Alice receives (manual approval) and shows a pairing QR; Bob joins.
    let dest = tmp.0.join("alice-downloads");
    let port = alice
        .start_receiver(dest.to_string_lossy().into_owned(), false)
        .expect("start receiver");
    assert!(matches!(
        alice.start_receiver(dest.to_string_lossy().into_owned(), false),
        Err(MeshDropError::AlreadyRunning)
    ));
    let session = alice
        .start_pairing(60, vec!["127.0.0.1".into()])
        .expect("start pairing");
    let info = bob
        .parse_invite(session.invite_uri())
        .expect("parse invite");
    assert_eq!(info.host_name, "Alice Phone");
    assert!(!info.already_paired);

    let (paired_on_alice, paired_on_bob) =
        rt.block_on(async { tokio::join!(session.wait(), bob.join_pairing(session.invite_uri())) });
    assert_eq!(paired_on_alice.expect("alice pairs").label, "Bob Laptop");
    let alice_peer = paired_on_bob.expect("bob pairs");
    assert_eq!(alice_peer.device_id, alice_id);
    // Bob learned Alice's real receiver port from pairing.
    assert_eq!(alice_peer.address_hints, vec![format!("127.0.0.1:{port}")]);
    assert_eq!(alice.list_peers().len(), 1);

    // 2. Bob sends using only the remembered address; Alice approves via the listener.
    let src = tmp.0.join("report.bin");
    let payload: Vec<u8> = (0..700_000u32).map(|i| (i % 251) as u8).collect();
    std::fs::write(&src, &payload).unwrap();
    let job = bob
        .send_files(
            alice_id.clone(),
            None,
            vec![src.to_string_lossy().into_owned()],
            Some("quarterly".into()),
        )
        .expect("send");
    assert!(job.starts_with("out-"));

    let offer = wait_for(&alice_rx, |ev| match ev {
        Event::Offer(o) => Some(o),
        _ => None,
    });
    assert!(offer.peer_paired);
    assert_eq!(offer.files[0].name, "report.bin");
    assert_eq!(offer.note.as_deref(), Some("quarterly"));
    alice
        .respond_to_offer(offer.request_id, true, None)
        .expect("accept");

    let alice_result = wait_for(&alice_rx, |ev| match ev {
        Event::Finished(r) => Some(r),
        _ => None,
    });
    assert_eq!(
        alice_result.outcome,
        TransferOutcome::Completed,
        "{alice_result:?}"
    );
    assert_eq!(alice_result.direction, TransferDirection::Incoming);
    let saved = alice_result.files[0].path.clone().expect("final path");
    assert_eq!(std::fs::read(saved).unwrap(), payload);

    let mut saw_progress = false;
    let bob_result = wait_for(&bob_rx, |ev| match ev {
        Event::Progress(_) => {
            saw_progress = true;
            None
        }
        Event::Finished(r) => Some(r),
        _ => None,
    });
    assert!(saw_progress, "sender reported progress");
    assert_eq!(
        bob_result.outcome,
        TransferOutcome::Completed,
        "{bob_result:?}"
    );
    assert!(bob.list_resumable_transfers().unwrap().is_empty());

    // 3. Declined offers surface as Rejected on the sender.
    bob.send_files(
        alice_id.clone(),
        None,
        vec![src.to_string_lossy().into_owned()],
        None,
    )
    .expect("send again");
    let offer = wait_for(&alice_rx, |ev| match ev {
        Event::Offer(o) => Some(o),
        _ => None,
    });
    alice
        .respond_to_offer(offer.request_id, false, Some("not now".into()))
        .unwrap();
    let rejected = wait_for(&bob_rx, |ev| match ev {
        Event::Finished(r) => Some(r),
        _ => None,
    });
    assert_eq!(rejected.outcome, TransferOutcome::Rejected);
    assert_eq!(rejected.message.as_deref(), Some("not now"));

    // 4. After Alice revokes Bob, Bob's transfers fail; Bob cannot send to unknown devices.
    alice.revoke_peer(bob.device_id()).expect("revoke");
    bob.send_files(
        alice_id,
        None,
        vec![src.to_string_lossy().into_owned()],
        None,
    )
    .expect("send attempt");
    let refused = wait_for(&bob_rx, |ev| match ev {
        Event::Finished(r) => Some(r),
        _ => None,
    });
    assert_eq!(refused.outcome, TransferOutcome::Failed);
    assert!(matches!(
        bob.send_files(
            "ab".repeat(32),
            None,
            vec![src.to_string_lossy().into_owned()],
            None
        ),
        Err(MeshDropError::NotTrusted { .. })
    ));

    alice.stop_receiver().expect("stop");
    wait_for(&alice_rx, |ev| match ev {
        Event::ReceiverStopped(err) => Some(err),
        _ => None,
    });
    drop(rt);
}

#[test]
fn identity_survives_restart_and_invalid_input_is_rejected() {
    let tmp = TempDir::new("identity");
    let home = tmp.0.join("node");
    let first = node(&home, "Pixel").0.device_id();
    let (again, _rx) = node(&home, "Pixel");
    assert_eq!(again.device_id(), first);
    assert!(again.set_device_name(String::new()).is_err());
    again.set_device_name("Pixel 9".into()).unwrap();
    assert_eq!(again.device_name(), "Pixel 9");
    assert!(again.parse_invite("https://example.com".into()).is_err());
    assert!(matches!(
        again.respond_to_offer(99, true, None),
        Err(MeshDropError::NotFound { .. })
    ));
    assert!(matches!(
        again.stop_receiver(),
        Err(MeshDropError::NotRunning)
    ));
}
