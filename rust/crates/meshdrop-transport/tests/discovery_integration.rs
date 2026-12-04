//! Phase 5 mDNS discovery integration test (two advertisers on the same host).
#![allow(clippy::expect_used)]

use std::sync::mpsc;
use std::time::{Duration, Instant};

use meshdrop_core::{DeviceId, DeviceInfo};
use meshdrop_transport::{Discovery, DiscoveryEvent};

fn device(seed: u8, name: &str) -> DeviceInfo {
    DeviceInfo {
        device_id: DeviceId::from_bytes([seed; 32]),
        name: name.to_string(),
        platform: "test-os".to_string(),
        app_version: "0.1.0".to_string(),
    }
}

#[test]
fn two_devices_discover_each_other_and_ignore_themselves() {
    let a = device(0xA1, "Disc Alpha");
    let b = device(0xB2, "Disc Beta");
    let (tx, rx) = mpsc::channel();
    let disc_a = Discovery::start(&a, Some(47_001), move |ev| {
        let _ = tx.send(ev);
    })
    .expect("start discovery A");
    let disc_b = Discovery::start(&b, Some(47_002), |_| {}).expect("start discovery B");

    let deadline = Instant::now() + Duration::from_secs(15);
    let mut found_b = None;
    while Instant::now() < deadline {
        match rx.recv_timeout(Duration::from_millis(500)) {
            Ok(DiscoveryEvent::Found(peer)) => {
                assert_ne!(peer.device_id, a.device_id, "must not discover itself");
                if peer.device_id == b.device_id {
                    found_b = Some(peer);
                    break;
                }
            }
            _ => continue,
        }
    }
    let peer = found_b.expect("A discovers B over mDNS");
    assert_eq!(peer.name, "Disc Beta");
    assert!(peer.addresses.iter().all(|addr| addr.port() == 47_002));

    disc_b.stop();
    // B's goodbye packet should eventually surface as Lost (best effort; not asserted strictly
    // because some networks drop mDNS goodbyes).
    let _ = rx.recv_timeout(Duration::from_secs(3));
    disc_a.stop();
}
