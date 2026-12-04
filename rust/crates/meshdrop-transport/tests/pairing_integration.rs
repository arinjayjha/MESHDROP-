//! Phase 3 pairing, dynamic trust-store enforcement, and revocation integration tests.
#![allow(clippy::expect_used)]

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use meshdrop_core::{DeviceInfo, PairingInvite, PairingSecret, TrustResolver, TrustStatus};
use meshdrop_protocol::TransferOffer;
use meshdrop_storage::TrustStore;
use meshdrop_transport::{
    generate_self_signed_pem, join_pairing, CertificateBundle, MeshDropClient, MeshDropServer,
    PairingHost, PeerPolicy, ShutdownSignal, TransportError,
};

fn loopback() -> SocketAddr {
    SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)
}

fn device(bundle: &CertificateBundle, name: &str) -> DeviceInfo {
    DeviceInfo {
        device_id: bundle.device_id,
        name: name.to_string(),
        platform: "test-os".to_string(),
        app_version: "0.1.0".to_string(),
    }
}

fn identity(name: &str) -> CertificateBundle {
    generate_self_signed_pem(name).expect("identity").2
}

fn bind_host(bundle: &CertificateBundle, trust: &Arc<TrustStore>, ttl: Duration) -> PairingHost {
    PairingHost::bind(
        loopback(),
        bundle,
        device(bundle, "Host Laptop"),
        Arc::clone(trust),
        &[IpAddr::V4(Ipv4Addr::LOCALHOST)],
        ttl,
        Some(4242),
    )
    .expect("bind pairing host")
}

async fn pair(
    host: &CertificateBundle,
    host_trust: &Arc<TrustStore>,
    joiner: &CertificateBundle,
    joiner_trust: &Arc<TrustStore>,
) {
    let pairing = bind_host(host, host_trust, Duration::from_secs(30));
    let invite = PairingInvite::from_uri(&pairing.invite().to_uri()).expect("parse invite");
    let host_task = tokio::spawn(pairing.run());
    let joined = join_pairing(
        joiner,
        device(joiner, "Joiner Phone"),
        &invite,
        joiner_trust,
        None,
        Duration::from_secs(5),
        Some(5353),
    )
    .await
    .expect("joiner pairs");
    let hosted = host_task.await.expect("host task").expect("host pairs");
    assert_eq!(joined.device.device_id, host.device_id);
    assert_eq!(hosted.device.device_id, joiner.device_id);
}

#[tokio::test]
async fn qr_pairing_establishes_mutual_trust() {
    let host = identity("host");
    let joiner = identity("joiner");
    let host_trust = Arc::new(TrustStore::in_memory());
    let joiner_trust = Arc::new(TrustStore::in_memory());

    pair(&host, &host_trust, &joiner, &joiner_trust).await;

    assert_eq!(
        host_trust.trust_status(&joiner.device_id),
        TrustStatus::Trusted
    );
    assert_eq!(
        joiner_trust.trust_status(&host.device_id),
        TrustStatus::Trusted
    );
    let host_record = joiner_trust.get(&host.device_id).expect("host record");
    assert_eq!(host_record.label, "Host Laptop");
    assert_eq!(
        host_record.address_hints,
        vec!["127.0.0.1:4242".to_string()]
    );
    let joiner_record = host_trust.get(&joiner.device_id).expect("joiner record");
    assert_eq!(
        joiner_record.address_hints,
        vec!["127.0.0.1:5353".to_string()]
    );
}

#[tokio::test]
async fn wrong_secret_is_rejected_and_burns_invite_after_three_attempts() {
    let host = identity("host");
    let attacker = identity("attacker");
    let host_trust = Arc::new(TrustStore::in_memory());
    let attacker_trust = TrustStore::in_memory();

    let pairing = bind_host(&host, &host_trust, Duration::from_secs(30));
    let mut forged = pairing.invite().clone();
    forged.secret = PairingSecret::from_bytes([0x42; 32]);
    let host_task = tokio::spawn(pairing.run());

    for _ in 0..3 {
        let err = join_pairing(
            &attacker,
            device(&attacker, "Attacker"),
            &forged,
            &attacker_trust,
            None,
            Duration::from_secs(5),
            None,
        )
        .await
        .expect_err("forged secret must fail");
        assert!(matches!(err, TransportError::Pairing(_)), "{err}");
    }

    let host_result = host_task.await.expect("host task");
    assert!(matches!(host_result, Err(TransportError::Pairing(_))));
    assert_eq!(
        host_trust.trust_status(&attacker.device_id),
        TrustStatus::Unknown
    );
    assert_eq!(
        attacker_trust.trust_status(&host.device_id),
        TrustStatus::Unknown
    );
}

#[tokio::test]
async fn joiner_refuses_impostor_host_and_expired_invites() {
    let real_host = identity("real-host");
    let impostor = identity("impostor");
    let joiner = identity("joiner");
    let trust = Arc::new(TrustStore::in_memory());

    // Impostor listens at the advertised address but cannot present the pinned key.
    let impostor_host = bind_host(&impostor, &trust, Duration::from_secs(5));
    let mut invite = impostor_host.invite().clone();
    invite.host_device_id = real_host.device_id;
    let impostor_task = tokio::spawn(impostor_host.run());
    let joiner_trust = TrustStore::in_memory();
    let err = join_pairing(
        &joiner,
        device(&joiner, "Joiner"),
        &invite,
        &joiner_trust,
        None,
        Duration::from_secs(3),
        None,
    )
    .await
    .expect_err("TLS pin must reject impostor");
    assert!(matches!(err, TransportError::Pairing(_)), "{err}");
    assert!(joiner_trust.list().is_empty());
    impostor_task.abort();

    let mut expired = invite.clone();
    expired.expires_at_unix_ms = 1;
    let err = join_pairing(
        &joiner,
        device(&joiner, "Joiner"),
        &expired,
        &joiner_trust,
        None,
        Duration::from_secs(1),
        None,
    )
    .await
    .expect_err("expired invite");
    assert!(err.to_string().contains("expired"));
}

#[tokio::test]
async fn trusted_policy_admits_paired_peers_and_hot_revokes() {
    let receiver = identity("receiver");
    let sender = identity("sender");
    let stranger = identity("stranger");
    let receiver_trust = Arc::new(TrustStore::in_memory());
    let sender_trust = Arc::new(TrustStore::in_memory());
    pair(&receiver, &receiver_trust, &sender, &sender_trust).await;

    let resolver: Arc<dyn TrustResolver> = receiver_trust.clone();
    let server = Arc::new(
        MeshDropServer::bind(
            loopback(),
            &receiver,
            device(&receiver, "Receiver"),
            PeerPolicy::Trusted(resolver),
        )
        .expect("bind server"),
    );
    let addr = server.local_addr().expect("addr");

    // 1. Paired sender is admitted at the TLS layer and by the session gate.
    let accept_server = Arc::clone(&server);
    let accept_task = tokio::spawn(async move { accept_server.accept_managed().await });
    let client = MeshDropClient::bind(loopback(), sender.clone_bundle(), device(&sender, "Sender"))
        .expect("client");
    let conn = client
        .connect(addr, receiver.device_id, Duration::from_secs(5))
        .await
        .expect("trusted sender connects");
    let session = accept_task
        .await
        .expect("join")
        .expect("accept")
        .expect("session");
    session
        .ensure_peer_admitted()
        .expect("admitted while trusted");

    // 2. Revoking mid-connection blocks any new offer/resume on the open connection.
    receiver_trust.revoke(&sender.device_id).expect("revoke");
    let shutdown = ShutdownSignal::new();
    let err = session
        .handle_offer(shutdown.subscribe(), |_, _: TransferOffer| async { Ok(()) })
        .await
        .expect_err("revoked peer must be refused");
    assert!(matches!(err, TransportError::PeerNotTrusted(_)), "{err}");
    conn.close(b"done");

    // 3. New handshakes from the revoked sender fail without restarting the server.
    let accept_server = Arc::clone(&server);
    let accept_task = tokio::spawn(async move {
        tokio::time::timeout(Duration::from_secs(3), accept_server.accept_managed()).await
    });
    let revoked = client
        .connect(addr, receiver.device_id, Duration::from_secs(3))
        .await;
    let accepted = accept_task.await.expect("join");
    assert!(
        revoked.is_err() || !matches!(accepted, Ok(Ok(Some(_)))),
        "revoked sender must not obtain a session"
    );

    // 4. Never-paired devices are refused too.
    let stranger_client = MeshDropClient::bind(
        loopback(),
        stranger.clone_bundle(),
        device(&stranger, "Stranger"),
    )
    .expect("client");
    let accept_server = Arc::clone(&server);
    let accept_task = tokio::spawn(async move {
        tokio::time::timeout(Duration::from_secs(3), accept_server.accept_managed()).await
    });
    let stranger_conn = stranger_client
        .connect(addr, receiver.device_id, Duration::from_secs(3))
        .await;
    let accepted = accept_task.await.expect("join");
    assert!(stranger_conn.is_err() || !matches!(accepted, Ok(Ok(Some(_)))));

    // 5. Re-pairing restores trust live.
    pair(&receiver, &receiver_trust, &sender, &sender_trust).await;
    assert_eq!(
        receiver_trust.trust_status(&sender.device_id),
        TrustStatus::Trusted
    );
    client.shutdown().await;
    stranger_client.shutdown().await;
}
