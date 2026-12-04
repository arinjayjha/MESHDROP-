//! Integration, capability negotiation, admission control, and security tests for `meshdrop-transport`.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::Duration;

use meshdrop_core::{
    CoreError, DeviceId, DeviceInfo, FileMetadata, PeerCapabilities, ProtocolFeature,
    ProtocolVersion, TransferId, TransferState,
};
use meshdrop_protocol::{
    ClientHello, ControlMessage, FrameCodec, Ping, ServerHello, TransferOffer,
};
use meshdrop_transport::{
    generate_self_signed_pem, load_pem_bytes, MeshDropClient, MeshDropServer, OfferDecision,
    SessionLimits, ShutdownSignal, TransportError, MESHDROP_ALPN,
};

fn loopback() -> SocketAddr {
    SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)
}

fn make_device(device_id: DeviceId, name: &str) -> DeviceInfo {
    DeviceInfo {
        device_id,
        name: name.to_string(),
        platform: "test-os".to_string(),
        app_version: "0.1.0".to_string(),
    }
}

fn sample_offer(sender_id: DeviceId) -> TransferOffer {
    TransferOffer {
        transfer_id: TransferId::from_bytes([0xab; 16]),
        sender_device_id: sender_id,
        files: vec![
            FileMetadata {
                relative_path: "reports/q1.pdf".to_string(),
                size_bytes: 4096,
                blake3_hash: Some([0x11; 32]),
                mime_type: Some("application/pdf".to_string()),
            },
            FileMetadata {
                relative_path: "photo.png".to_string(),
                size_bytes: 2048,
                blake3_hash: None,
                mime_type: Some("image/png".to_string()),
            },
        ],
        total_size_bytes: 6144,
        note: Some("Integration test bundle".to_string()),
        preferred_chunk_size_bytes: None,
    }
}

#[test]
fn self_signed_pem_roundtrip_preserves_device_id() {
    let (cert_pem, key_pem, generated) =
        generate_self_signed_pem("meshdrop-test").expect("generate cert");
    let loaded = load_pem_bytes(cert_pem.as_bytes(), key_pem.as_bytes()).expect("reload pem");
    assert_eq!(generated.device_id, loaded.device_id);
}

#[tokio::test]
async fn quic_mtls_handshake_offer_accept_and_ping_succeeds() {
    let (_, _, receiver_id) = generate_self_signed_pem("receiver").expect("receiver cert");
    let (_, _, sender_id) = generate_self_signed_pem("sender").expect("sender cert");

    let receiver_info = make_device(receiver_id.device_id, "Receiver Host");
    let sender_info = make_device(sender_id.device_id, "Sender Host");

    let server = MeshDropServer::bind(
        loopback(),
        &receiver_id,
        receiver_info.clone(),
        Some(sender_id.device_id),
    )
    .expect("bind server");
    let server_addr = server.local_addr().expect("server local_addr");
    let shutdown = ShutdownSignal::new();
    let shutdown_rx = shutdown.subscribe();

    let server_task = tokio::spawn(async move {
        let session = server
            .accept_managed()
            .await
            .expect("accept ok")
            .expect("incoming peer");
        let outcome = session
            .handle_offer(shutdown_rx, |_peer, _offer| async { Ok(()) })
            .await
            .expect("receiver handles offer");
        drop(session);
        server.shutdown().await;
        outcome
    });

    let client = MeshDropClient::bind(loopback(), sender_id.clone_bundle(), sender_info.clone())
        .expect("bind client");
    let conn = client
        .connect(server_addr, receiver_id.device_id, Duration::from_secs(5))
        .await
        .expect("client connects with pinned fingerprint");

    let offer = sample_offer(sender_id.device_id);
    let sender_outcome = conn
        .run_sender_offer(offer.clone(), true)
        .await
        .expect("sender completes offer exchange");
    conn.close(b"done");
    client.shutdown().await;

    let receiver_outcome = server_task.await.expect("server task finishes");

    assert_eq!(sender_outcome.peer_device, receiver_info);
    assert!(matches!(
        sender_outcome.decision,
        OfferDecision::Accepted(_)
    ));
    assert_eq!(sender_outcome.transfer.state(), &TransferState::Accepted);
    assert!(sender_outcome.metrics.control_ping_rtt.is_some());
    assert_eq!(sender_outcome.negotiated, receiver_outcome.negotiated);

    assert_eq!(receiver_outcome.peer_tls_id, sender_id.device_id);
    assert_eq!(receiver_outcome.peer_device, sender_info);
    assert_eq!(receiver_outcome.offer, offer);
    assert_eq!(receiver_outcome.transfer.state(), &TransferState::Accepted);
    assert!(receiver_outcome.accepted);
}

#[tokio::test]
async fn quic_transfer_reject_flow_succeeds() {
    let (_, _, receiver_id) = generate_self_signed_pem("receiver").expect("receiver cert");
    let (_, _, sender_id) = generate_self_signed_pem("sender").expect("sender cert");

    let server = MeshDropServer::bind(
        loopback(),
        &receiver_id,
        make_device(receiver_id.device_id, "Receiver"),
        None,
    )
    .expect("bind server");
    let server_addr = server.local_addr().expect("local_addr");
    let shutdown = ShutdownSignal::new();
    let shutdown_rx = shutdown.subscribe();

    let server_task = tokio::spawn(async move {
        let session = server
            .accept_managed()
            .await
            .expect("accept")
            .expect("peer");
        let outcome = session
            .handle_offer(shutdown_rx, |_peer, _offer| async {
                Err(Some("Disk policy declined".to_string()))
            })
            .await
            .expect("receiver sends reject");
        drop(session);
        server.shutdown().await;
        outcome
    });

    let client = MeshDropClient::bind(
        loopback(),
        sender_id.clone_bundle(),
        make_device(sender_id.device_id, "Sender"),
    )
    .expect("bind client");
    let conn = client
        .connect(server_addr, receiver_id.device_id, Duration::from_secs(5))
        .await
        .expect("connect");
    let outcome = conn
        .run_sender_offer(sample_offer(sender_id.device_id), false)
        .await
        .expect("receive reject");
    conn.close(b"done");
    client.shutdown().await;

    let receiver_outcome = server_task.await.expect("server task");
    assert!(!receiver_outcome.accepted);
    assert!(receiver_outcome.transfer.state().is_terminal());
    match outcome.decision {
        OfferDecision::Rejected(reject) => {
            assert_eq!(reject.reason.as_deref(), Some("Disk policy declined"));
        }
        OfferDecision::Accepted(_) => panic!("expected rejection"),
    }
}

#[tokio::test]
async fn capability_negotiation_over_quic_handles_overlap_and_rejects_incompatibilities() {
    let (_, _, receiver_id) = generate_self_signed_pem("receiver").expect("receiver cert");
    let (_, _, sender_id) = generate_self_signed_pem("sender").expect("sender cert");

    // 1. Partial optional overlap succeeds with intersected capabilities.
    let mut recv_caps = PeerCapabilities::phase1_default();
    recv_caps.optional_features = vec![ProtocolFeature::ChunkedTransferV1];
    recv_caps.max_chunk_size_bytes = 512 * 1024;

    let mut send_caps = PeerCapabilities::phase1_default();
    send_caps.optional_features = vec![
        ProtocolFeature::ChunkedTransferV1,
        ProtocolFeature::ResumeBitmapV1,
    ];
    send_caps.min_chunk_size_bytes = 128 * 1024;

    let server = MeshDropServer::bind_with_config(
        loopback(),
        &receiver_id,
        make_device(receiver_id.device_id, "Receiver"),
        None,
        SessionLimits::default(),
        ProtocolVersion::CURRENT,
        recv_caps.clone(),
    )
    .expect("bind");
    let server_addr = server.local_addr().expect("addr");
    let shutdown = ShutdownSignal::new();

    let server_task = tokio::spawn({
        let rx = shutdown.subscribe();
        async move {
            let session = server
                .accept_managed()
                .await
                .expect("accept")
                .expect("peer");
            let outcome = session
                .handle_offer(rx, |_p, _o| async { Ok(()) })
                .await
                .expect("offer ok");
            drop(session);
            server.shutdown().await;
            outcome
        }
    });

    let client = MeshDropClient::bind_with_capabilities(
        loopback(),
        sender_id.clone_bundle(),
        make_device(sender_id.device_id, "Sender"),
        send_caps,
    )
    .expect("bind client");
    let conn = client
        .connect(server_addr, receiver_id.device_id, Duration::from_secs(5))
        .await
        .expect("connect");
    let outcome = conn
        .run_sender_offer(sample_offer(sender_id.device_id), false)
        .await
        .expect("negotiated");
    assert_eq!(outcome.negotiated.min_chunk_size_bytes, 128 * 1024);
    assert_eq!(outcome.negotiated.max_chunk_size_bytes, 512 * 1024);
    assert_eq!(
        outcome.negotiated.agreed_features,
        vec![
            ProtocolFeature::ControlHandshakeV1,
            ProtocolFeature::ChunkedTransferV1
        ]
    );
    conn.close(b"done");
    client.shutdown().await;
    let _ = server_task.await.expect("server done");

    // 2. Unsupported mandatory capability is rejected cleanly over QUIC.
    let mut strict_send_caps = PeerCapabilities::phase1_default();
    strict_send_caps
        .required_features
        .push(ProtocolFeature::ResumeBitmapV1);

    let server2 = MeshDropServer::bind_with_config(
        loopback(),
        &receiver_id,
        make_device(receiver_id.device_id, "Receiver"),
        None,
        SessionLimits::default(),
        ProtocolVersion::CURRENT,
        recv_caps,
    )
    .expect("bind 2");
    let addr2 = server2.local_addr().expect("addr2");
    let rx2 = shutdown.subscribe();
    let task2 = tokio::spawn(async move {
        let session = server2
            .accept_managed()
            .await
            .expect("accept")
            .expect("peer");
        let res = session.handle_offer(rx2, |_p, _o| async { Ok(()) }).await;
        drop(session);
        server2.shutdown().await;
        res
    });

    let client2 = MeshDropClient::bind_with_capabilities(
        loopback(),
        sender_id.clone_bundle(),
        make_device(sender_id.device_id, "StrictSender"),
        strict_send_caps,
    )
    .expect("bind client2");
    let conn2 = client2
        .connect(addr2, receiver_id.device_id, Duration::from_secs(5))
        .await
        .expect("connect2");
    let res2 = conn2
        .run_sender_offer(sample_offer(sender_id.device_id), false)
        .await;
    assert!(matches!(
        res2,
        Err(TransportError::HandshakeRejected { .. })
    ));
    client2.shutdown().await;
    let server2_res = task2.await.expect("task2");
    assert!(matches!(
        server2_res,
        Err(TransportError::Core(
            CoreError::UnsupportedMandatoryCapability(_)
        ))
    ));
}

#[tokio::test]
async fn client_rejects_wrong_server_fingerprint() {
    let (_, _, receiver_id) = generate_self_signed_pem("receiver").expect("receiver cert");
    let (_, _, wrong_id) = generate_self_signed_pem("wrong").expect("wrong cert");
    let (_, _, sender_id) = generate_self_signed_pem("sender").expect("sender cert");

    let server = MeshDropServer::bind(
        loopback(),
        &receiver_id,
        make_device(receiver_id.device_id, "Receiver"),
        None,
    )
    .expect("bind server");
    let server_addr = server.local_addr().expect("local_addr");

    let server_task = tokio::spawn(async move {
        let _ = server.accept_managed().await;
        server.shutdown().await;
    });

    let client = MeshDropClient::bind(
        loopback(),
        sender_id.clone_bundle(),
        make_device(sender_id.device_id, "Sender"),
    )
    .expect("bind client");

    let err = match client
        .connect(server_addr, wrong_id.device_id, Duration::from_secs(5))
        .await
    {
        Ok(_) => panic!("mismatched server fingerprint must be rejected"),
        Err(e) => e,
    };
    assert!(matches!(err, TransportError::Connection(_)));

    client.shutdown().await;
    let _ = server_task.await;
}

#[tokio::test]
async fn server_rejects_unpinned_client_certificate() {
    let (_, _, receiver_id) = generate_self_signed_pem("receiver").expect("receiver cert");
    let (_, _, allowed_sender) = generate_self_signed_pem("allowed").expect("allowed cert");
    let (_, _, rogue_sender) = generate_self_signed_pem("rogue").expect("rogue cert");

    let server = MeshDropServer::bind(
        loopback(),
        &receiver_id,
        make_device(receiver_id.device_id, "Receiver"),
        Some(allowed_sender.device_id),
    )
    .expect("bind server");
    let server_addr = server.local_addr().expect("local_addr");

    let server_task = tokio::spawn(async move {
        let res = server.accept_managed().await;
        server.shutdown().await;
        res
    });

    let rogue_client = MeshDropClient::bind(
        loopback(),
        rogue_sender.clone_bundle(),
        make_device(rogue_sender.device_id, "Rogue"),
    )
    .expect("bind rogue client");

    let client_res = rogue_client
        .connect(server_addr, receiver_id.device_id, Duration::from_secs(5))
        .await;
    if let Ok(conn) = client_res {
        let stream_res = conn
            .run_sender_offer(sample_offer(rogue_sender.device_id), false)
            .await;
        assert!(stream_res.is_err());
    }

    rogue_client.shutdown().await;
    let server_res = server_task.await.expect("server task");
    assert!(
        server_res.is_err(),
        "server must reject unpinned client cert"
    );
}

#[tokio::test]
async fn server_rejects_client_without_client_certificate() {
    let (_, _, receiver_id) = generate_self_signed_pem("receiver").expect("receiver cert");
    let server = MeshDropServer::bind(
        loopback(),
        &receiver_id,
        make_device(receiver_id.device_id, "Receiver"),
        None,
    )
    .expect("bind server");
    let server_addr = server.local_addr().expect("local_addr");

    let server_task = tokio::spawn(async move {
        let res = server.accept_managed().await;
        server.shutdown().await;
        res
    });

    #[derive(Debug)]
    struct TrustOne(DeviceId);
    impl rustls::client::danger::ServerCertVerifier for TrustOne {
        fn verify_server_cert(
            &self,
            end_entity: &rustls::pki_types::CertificateDer<'_>,
            _: &[rustls::pki_types::CertificateDer<'_>],
            _: &rustls::pki_types::ServerName<'_>,
            _: &[u8],
            _: rustls::pki_types::UnixTime,
        ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
            if meshdrop_transport::device_id_from_certificate(end_entity).ok() == Some(self.0) {
                Ok(rustls::client::danger::ServerCertVerified::assertion())
            } else {
                Err(rustls::Error::InvalidCertificate(
                    rustls::CertificateError::BadEncoding,
                ))
            }
        }
        fn verify_tls12_signature(
            &self,
            _: &[u8],
            _: &rustls::pki_types::CertificateDer<'_>,
            _: &rustls::DigitallySignedStruct,
        ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
            Err(rustls::Error::PeerIncompatible(
                rustls::PeerIncompatible::Tls12NotOffered,
            ))
        }
        fn verify_tls13_signature(
            &self,
            message: &[u8],
            cert: &rustls::pki_types::CertificateDer<'_>,
            dss: &rustls::DigitallySignedStruct,
        ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
            rustls::crypto::verify_tls13_signature(
                message,
                cert,
                dss,
                &rustls::crypto::ring::default_provider().signature_verification_algorithms,
            )
        }
        fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
            rustls::crypto::ring::default_provider()
                .signature_verification_algorithms
                .supported_schemes()
        }
    }

    let mut tls_cfg = rustls::ClientConfig::builder_with_provider(std::sync::Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])
    .expect("tls13")
    .dangerous()
    .with_custom_certificate_verifier(std::sync::Arc::new(TrustOne(receiver_id.device_id)))
    .with_no_client_auth();
    tls_cfg.alpn_protocols = vec![MESHDROP_ALPN.to_vec()];

    let quic_cfg = quinn::crypto::rustls::QuicClientConfig::try_from(tls_cfg).expect("quic cfg");
    let client_ep = quinn::Endpoint::client(loopback()).expect("ep");
    let connecting = client_ep
        .connect_with(
            quinn::ClientConfig::new(std::sync::Arc::new(quic_cfg)),
            server_addr,
            "meshdrop.local",
        )
        .expect("connect_with");

    if let Ok(conn) = connecting.await {
        let closed = conn.closed().await;
        assert!(format!("{closed}").contains("alert") || !format!("{closed}").is_empty());
    }
    client_ep.wait_idle().await;

    let server_res = server_task.await.expect("server task");
    assert!(
        server_res.is_err(),
        "server must reject missing client cert"
    );
}

#[tokio::test]
async fn protocol_version_mismatch_is_rejected() {
    let (_, _, receiver_id) = generate_self_signed_pem("receiver").expect("receiver cert");
    let (_, _, sender_id) = generate_self_signed_pem("sender").expect("sender cert");

    let mut v2_caps = PeerCapabilities::phase1_default();
    v2_caps.supported_versions = vec![ProtocolVersion::new(2, 0)];

    let server = MeshDropServer::bind_with_config(
        loopback(),
        &receiver_id,
        make_device(receiver_id.device_id, "Receiver v2"),
        None,
        SessionLimits::default(),
        ProtocolVersion::new(2, 0),
        v2_caps,
    )
    .expect("bind server");
    let server_addr = server.local_addr().expect("local_addr");
    let shutdown = ShutdownSignal::new();
    let rx = shutdown.subscribe();

    let server_task = tokio::spawn(async move {
        let session = server
            .accept_managed()
            .await
            .expect("accept")
            .expect("peer");
        let res = session.handle_offer(rx, |_p, _o| async { Ok(()) }).await;
        drop(session);
        server.shutdown().await;
        res
    });

    let client = MeshDropClient::bind(
        loopback(),
        sender_id.clone_bundle(),
        make_device(sender_id.device_id, "Sender v1"),
    )
    .expect("bind client");
    let conn = client
        .connect(server_addr, receiver_id.device_id, Duration::from_secs(5))
        .await
        .expect("connect");

    let sender_res = conn
        .run_sender_offer(sample_offer(sender_id.device_id), false)
        .await;
    assert!(matches!(
        sender_res,
        Err(TransportError::HandshakeRejected { .. })
    ));

    client.shutdown().await;
    let server_res = server_task.await.expect("server task");
    assert!(matches!(
        server_res,
        Err(TransportError::VersionMismatch { .. })
    ));
}

#[tokio::test]
async fn spoofed_device_id_in_client_hello_is_rejected() {
    let (_, _, receiver_id) = generate_self_signed_pem("receiver").expect("receiver cert");
    let (_, _, sender_id) = generate_self_signed_pem("sender").expect("sender cert");

    let server = MeshDropServer::bind(
        loopback(),
        &receiver_id,
        make_device(receiver_id.device_id, "Receiver"),
        None,
    )
    .expect("bind server");
    let server_addr = server.local_addr().expect("local_addr");
    let shutdown = ShutdownSignal::new();
    let rx = shutdown.subscribe();

    let server_task = tokio::spawn(async move {
        let session = server
            .accept_managed()
            .await
            .expect("accept")
            .expect("peer");
        let res = session.handle_offer(rx, |_p, _o| async { Ok(()) }).await;
        drop(session);
        server.shutdown().await;
        res
    });

    let spoofed_id = DeviceId::from_bytes([0xde; 32]);
    let client = MeshDropClient::bind(
        loopback(),
        sender_id.clone_bundle(),
        make_device(spoofed_id, "Spoofer"),
    )
    .expect("bind client");
    let conn = client
        .connect(server_addr, receiver_id.device_id, Duration::from_secs(5))
        .await
        .expect("connect");

    let sender_res = conn.run_sender_offer(sample_offer(spoofed_id), false).await;
    assert!(matches!(
        sender_res,
        Err(TransportError::RemoteProtocolError { .. })
    ));

    client.shutdown().await;
    let server_res = server_task.await.expect("server task");
    assert!(matches!(
        server_res,
        Err(TransportError::IdentityMismatch { .. })
    ));
}

#[tokio::test]
async fn malformed_and_oversized_frames_over_quic_do_not_panic() {
    let (_, _, receiver_id) = generate_self_signed_pem("receiver").expect("receiver cert");
    let (_, _, sender_id) = generate_self_signed_pem("sender").expect("sender cert");

    let server = MeshDropServer::bind(
        loopback(),
        &receiver_id,
        make_device(receiver_id.device_id, "Receiver"),
        None,
    )
    .expect("bind server");
    let server_addr = server.local_addr().expect("local_addr");
    let shutdown = ShutdownSignal::new();
    let rx = shutdown.subscribe();

    let server_task = tokio::spawn(async move {
        let session = server
            .accept_managed()
            .await
            .expect("accept")
            .expect("peer");
        let res = session.handle_offer(rx, |_p, _o| async { Ok(()) }).await;
        drop(session);
        server.shutdown().await;
        res
    });

    let client = MeshDropClient::bind(
        loopback(),
        sender_id.clone_bundle(),
        make_device(sender_id.device_id, "Fuzz Client"),
    )
    .expect("bind client");
    let conn = client
        .connect(server_addr, receiver_id.device_id, Duration::from_secs(5))
        .await
        .expect("connect");

    let (mut send, mut recv) = conn.open_bi().await.expect("open_bi");
    send.write_all(&(100 * 1024 * 1024u32).to_be_bytes())
        .await
        .expect("write oversized header");
    send.finish().expect("finish");

    let codec = FrameCodec::default();
    let response = codec
        .read_message(&mut recv)
        .await
        .expect("read error response");
    assert!(matches!(response, ControlMessage::Error(_)));

    client.shutdown().await;
    let server_res = server_task.await.expect("server task");
    assert!(matches!(server_res, Err(TransportError::Protocol(_))));
}

#[tokio::test]
async fn unexpected_message_order_is_rejected() {
    let (_, _, receiver_id) = generate_self_signed_pem("receiver").expect("receiver cert");
    let (_, _, sender_id) = generate_self_signed_pem("sender").expect("sender cert");

    let server = MeshDropServer::bind(
        loopback(),
        &receiver_id,
        make_device(receiver_id.device_id, "Receiver"),
        None,
    )
    .expect("bind server");
    let server_addr = server.local_addr().expect("local_addr");
    let shutdown = ShutdownSignal::new();
    let rx = shutdown.subscribe();

    let server_task = tokio::spawn(async move {
        let session = server
            .accept_managed()
            .await
            .expect("accept")
            .expect("peer");
        let res = session.handle_offer(rx, |_p, _o| async { Ok(()) }).await;
        drop(session);
        server.shutdown().await;
        res
    });

    let client = MeshDropClient::bind(
        loopback(),
        sender_id.clone_bundle(),
        make_device(sender_id.device_id, "OutOfOrder"),
    )
    .expect("bind client");
    let conn = client
        .connect(server_addr, receiver_id.device_id, Duration::from_secs(5))
        .await
        .expect("connect");

    let (mut send, mut recv) = conn.open_bi().await.expect("open_bi");
    let codec = FrameCodec::default();
    codec
        .write_message(
            &mut send,
            &ControlMessage::Ping(Ping {
                nonce: 9,
                timestamp_ms: 0,
            }),
        )
        .await
        .expect("write ping");
    let response = codec.read_message(&mut recv).await.expect("read error");
    assert!(matches!(response, ControlMessage::Error(_)));

    client.shutdown().await;
    let server_res = server_task.await.expect("server task");
    assert!(matches!(
        server_res,
        Err(TransportError::UnexpectedControlMessage { .. })
    ));
}

#[tokio::test]
async fn connection_to_unreachable_port_times_out_cleanly() {
    let (_, _, sender_id) = generate_self_signed_pem("sender").expect("sender cert");
    let (_, _, dummy_server) = generate_self_signed_pem("dummy").expect("dummy cert");

    // Keep this UDP socket bound without reading/responding so no parallel test can reuse the
    // ephemeral port and Windows does not emit ICMP Port Unreachable (WSAECONNRESET).
    let silent_sock = std::net::UdpSocket::bind(loopback()).expect("ephemeral udp");
    let unused_addr = silent_sock.local_addr().expect("local_addr");

    let client = MeshDropClient::bind(
        loopback(),
        sender_id.clone_bundle(),
        make_device(sender_id.device_id, "Sender"),
    )
    .expect("bind client");

    let res = client
        .connect(
            unused_addr,
            dummy_server.device_id,
            Duration::from_millis(250),
        )
        .await;
    drop(silent_sock);
    let err = match res {
        Ok(_) => panic!("unexpectedly connected to silent UDP socket"),
        Err(e) => e,
    };
    assert!(
        matches!(err, TransportError::ConnectTimeout { .. }),
        "expected ConnectTimeout, got {err:?}"
    );
    client.shutdown().await;
}

#[tokio::test]
async fn direct_control_hello_types_compile_and_verify() {
    let caps = PeerCapabilities::phase1_default();
    let hello = ClientHello {
        version: ProtocolVersion::V1_0,
        device: make_device(DeviceId::from_bytes([1u8; 32]), "A"),
        capabilities: caps.clone(),
    };
    let server_hello = ServerHello {
        accepted: true,
        version: ProtocolVersion::V1_0,
        device: make_device(DeviceId::from_bytes([2u8; 32]), "B"),
        capabilities: caps,
        negotiated: None,
        rejection_reason: None,
    };
    assert_eq!(hello.version, server_hello.version);
}

#[tokio::test]
async fn safe_accept_managed_enforces_admission_bounds_and_releases_on_drop() {
    let (_, _, receiver_id) = generate_self_signed_pem("receiver").expect("receiver cert");
    let (_, _, sender_id) = generate_self_signed_pem("sender").expect("sender cert");

    let limits = SessionLimits {
        max_concurrent_sessions: 2,
        max_sessions_per_peer: 1,
        ..SessionLimits::default()
    };
    let server = MeshDropServer::bind_with_limits(
        loopback(),
        &receiver_id,
        make_device(receiver_id.device_id, "Receiver"),
        None,
        limits,
    )
    .expect("bind");
    let addr = server.local_addr().expect("addr");

    let client = MeshDropClient::bind(
        loopback(),
        sender_id.clone_bundle(),
        make_device(sender_id.device_id, "Sender"),
    )
    .expect("bind client");

    let (conn1_res, session1_res) = tokio::join!(
        client.connect(addr, receiver_id.device_id, Duration::from_secs(3)),
        server.accept_managed()
    );
    let conn1 = conn1_res.expect("connect 1");
    let session1 = session1_res.expect("accept 1").expect("session 1");
    assert_eq!(server.admission().active_sessions(), 1);

    // Second connection from same peer must be rejected by accept_managed!
    let (_conn2_res, res2) = tokio::join!(
        client.connect(addr, receiver_id.device_id, Duration::from_secs(3)),
        server.accept_managed()
    );
    assert!(matches!(res2, Err(TransportError::AdmissionRejected(_))));

    drop(session1);
    assert_eq!(server.admission().active_sessions(), 0);
    drop(conn1);
    client.shutdown().await;
    server.shutdown().await;
}

#[tokio::test]
async fn idle_authenticated_connection_times_out_at_client_hello_and_server_recovers() {
    let (_, _, receiver_id) = generate_self_signed_pem("receiver").expect("receiver cert");
    let (_, _, idle_sender_id) = generate_self_signed_pem("idle-sender").expect("idle cert");
    let (_, _, valid_sender_id) = generate_self_signed_pem("valid-sender").expect("valid cert");

    let limits = SessionLimits {
        client_hello_timeout: Duration::from_millis(200),
        control_message_timeout: Duration::from_millis(200),
        approval_timeout: Duration::from_millis(300),
        max_concurrent_sessions: 4,
        max_sessions_per_peer: 1,
        ..SessionLimits::default()
    };

    let server = std::sync::Arc::new(
        MeshDropServer::bind_with_limits(
            loopback(),
            &receiver_id,
            make_device(receiver_id.device_id, "Receiver"),
            None,
            limits,
        )
        .expect("bind server"),
    );
    let server_addr = server.local_addr().expect("local_addr");
    let shutdown = ShutdownSignal::new();

    let server_clone = std::sync::Arc::clone(&server);
    let shutdown_clone = shutdown.clone();
    let server_task = tokio::spawn(async move {
        server_clone
            .serve(
                shutdown_clone,
                Some(2),
                |_peer_id, _peer_info, _offer| async { Ok(()) },
            )
            .await
    });

    let idle_client = MeshDropClient::bind(
        loopback(),
        idle_sender_id.clone_bundle(),
        make_device(idle_sender_id.device_id, "IdlePeer"),
    )
    .expect("bind idle");
    let idle_conn = idle_client
        .connect(server_addr, receiver_id.device_id, Duration::from_secs(3))
        .await
        .expect("idle connects");

    tokio::time::sleep(Duration::from_millis(350)).await;
    drop(idle_conn);
    idle_client.shutdown().await;

    let valid_client = MeshDropClient::bind(
        loopback(),
        valid_sender_id.clone_bundle(),
        make_device(valid_sender_id.device_id, "ValidPeer"),
    )
    .expect("bind valid");
    let valid_conn = valid_client
        .connect(server_addr, receiver_id.device_id, Duration::from_secs(3))
        .await
        .expect("valid connects");
    let outcome = valid_conn
        .run_sender_offer(sample_offer(valid_sender_id.device_id), true)
        .await
        .expect("valid offer succeeds");
    assert!(matches!(outcome.decision, OfferDecision::Accepted(_)));
    valid_conn.close(b"done");
    valid_client.shutdown().await;

    let summary = server_task.await.expect("serve finishes");
    assert_eq!(summary.completed_sessions, 1);
    assert_eq!(summary.rejected_or_failed_sessions, 1);
    assert_eq!(server.admission().active_sessions(), 0);
}

#[tokio::test]
async fn incomplete_handshake_and_slow_frame_delivery_time_out() {
    let (_, _, receiver_id) = generate_self_signed_pem("receiver").expect("receiver cert");
    let (_, _, sender_id) = generate_self_signed_pem("sender").expect("sender cert");

    let limits = SessionLimits {
        client_hello_timeout: Duration::from_millis(200),
        control_message_timeout: Duration::from_millis(200),
        ..SessionLimits::default()
    };

    let server = MeshDropServer::bind_with_limits(
        loopback(),
        &receiver_id,
        make_device(receiver_id.device_id, "Receiver"),
        None,
        limits,
    )
    .expect("bind");
    let server_addr = server.local_addr().expect("local_addr");
    let shutdown = ShutdownSignal::new();
    let rx = shutdown.subscribe();

    let server_task = tokio::spawn(async move {
        let session = server
            .accept_managed()
            .await
            .expect("accept")
            .expect("peer");
        let res = session.handle_offer(rx, |_p, _o| async { Ok(()) }).await;
        drop(session);
        server.shutdown().await;
        res
    });

    let client = MeshDropClient::bind(
        loopback(),
        sender_id.clone_bundle(),
        make_device(sender_id.device_id, "SlowSender"),
    )
    .expect("bind client");
    let conn = client
        .connect(server_addr, receiver_id.device_id, Duration::from_secs(3))
        .await
        .expect("connect");

    let (mut send, mut recv) = conn.open_bi().await.expect("open_bi");
    let codec = FrameCodec::default();
    codec
        .write_message(
            &mut send,
            &ControlMessage::ClientHello(ClientHello {
                version: ProtocolVersion::V1_0,
                device: make_device(sender_id.device_id, "SlowSender"),
                capabilities: PeerCapabilities::phase1_default(),
            }),
        )
        .await
        .expect("write ClientHello");

    let _sh = codec
        .read_message(&mut recv)
        .await
        .expect("read ServerHello");

    send.write_all(&[0x00, 0x01]).await.expect("partial header");
    let err_msg = codec
        .read_message(&mut recv)
        .await
        .expect("read timeout error");
    assert!(matches!(err_msg, ControlMessage::Error(_)));

    conn.close(b"done");
    client.shutdown().await;

    let server_res = server_task.await.expect("server task");
    assert!(matches!(
        server_res,
        Err(TransportError::SessionTimeout {
            stage: "TransferOffer",
            ..
        })
    ));
}

#[tokio::test]
async fn approval_timeout_sends_rejection_and_frees_session() {
    let (_, _, receiver_id) = generate_self_signed_pem("receiver").expect("receiver cert");
    let (_, _, sender_id) = generate_self_signed_pem("sender").expect("sender cert");

    let limits = SessionLimits {
        approval_timeout: Duration::from_millis(150),
        ..SessionLimits::default()
    };

    let server = MeshDropServer::bind_with_limits(
        loopback(),
        &receiver_id,
        make_device(receiver_id.device_id, "Receiver"),
        None,
        limits,
    )
    .expect("bind");
    let server_addr = server.local_addr().expect("local_addr");
    let shutdown = ShutdownSignal::new();
    let rx = shutdown.subscribe();

    let server_task = tokio::spawn(async move {
        let session = server
            .accept_managed()
            .await
            .expect("accept")
            .expect("peer");
        let res = session
            .handle_offer(rx, |_p, _o| async {
                tokio::time::sleep(Duration::from_secs(2)).await;
                Ok(())
            })
            .await;
        drop(session);
        server.shutdown().await;
        res
    });

    let client = MeshDropClient::bind(
        loopback(),
        sender_id.clone_bundle(),
        make_device(sender_id.device_id, "Sender"),
    )
    .expect("bind client");
    let conn = client
        .connect(server_addr, receiver_id.device_id, Duration::from_secs(3))
        .await
        .expect("connect");
    let outcome = conn
        .run_sender_offer_with_limits(sample_offer(sender_id.device_id), false, limits)
        .await
        .expect("sender receives timeout rejection");
    assert!(matches!(outcome.decision, OfferDecision::Rejected(_)));

    conn.close(b"done");
    client.shutdown().await;

    let server_res = server_task.await.expect("server task");
    assert!(matches!(
        server_res,
        Err(TransportError::ApprovalTimeout { .. })
    ));
}

#[tokio::test]
async fn admission_controller_enforces_global_and_per_peer_bounds_under_flood() {
    let (_, _, receiver_id) = generate_self_signed_pem("receiver").expect("receiver cert");
    let (_, _, peer_a) = generate_self_signed_pem("peer-a").expect("peer a cert");
    let (_, _, peer_b) = generate_self_signed_pem("peer-b").expect("peer b cert");

    let limits = SessionLimits {
        max_concurrent_sessions: 2,
        max_sessions_per_peer: 1,
        approval_timeout: Duration::from_secs(5),
        shutdown_grace_period: Duration::from_millis(500),
        ..SessionLimits::default()
    };

    let server = std::sync::Arc::new(
        MeshDropServer::bind_with_limits(
            loopback(),
            &receiver_id,
            make_device(receiver_id.device_id, "Receiver"),
            None,
            limits,
        )
        .expect("bind"),
    );
    let server_addr = server.local_addr().expect("local_addr");
    let shutdown = ShutdownSignal::new();

    let (entered_tx, mut entered_rx) = tokio::sync::mpsc::channel::<()>(8);
    let release_signal = ShutdownSignal::new();

    let server_clone = std::sync::Arc::clone(&server);
    let shutdown_clone = shutdown.clone();
    let release_clone = release_signal.clone();
    let server_task = tokio::spawn(async move {
        server_clone
            .serve(shutdown_clone, None, move |_peer_id, _info, _offer| {
                let entered_tx = entered_tx.clone();
                let mut rx = release_clone.subscribe();
                async move {
                    let _ = entered_tx.send(()).await;
                    while !*rx.borrow() {
                        if rx.changed().await.is_err() {
                            break;
                        }
                    }
                    Ok(())
                }
            })
            .await
    });

    let client_a1 = MeshDropClient::bind(
        loopback(),
        peer_a.clone_bundle(),
        make_device(peer_a.device_id, "PeerA1"),
    )
    .expect("bind a1");
    let conn_a1 = client_a1
        .connect(server_addr, receiver_id.device_id, Duration::from_secs(3))
        .await
        .expect("a1 connect");
    let offer_a1 = sample_offer(peer_a.device_id);
    let task_a1 = tokio::spawn(async move { conn_a1.run_sender_offer(offer_a1, false).await });
    entered_rx.recv().await.expect("a1 entered approval");

    let client_a2 = MeshDropClient::bind(
        loopback(),
        peer_a.clone_bundle(),
        make_device(peer_a.device_id, "PeerA2"),
    )
    .expect("bind a2");
    let a2_res = match client_a2
        .connect(server_addr, receiver_id.device_id, Duration::from_secs(2))
        .await
    {
        Ok(conn) => {
            conn.run_sender_offer(sample_offer(peer_a.device_id), false)
                .await
        }
        Err(e) => Err(e),
    };
    assert!(
        a2_res.is_err(),
        "second concurrent session from peer_a must be rejected"
    );

    let client_b = MeshDropClient::bind(
        loopback(),
        peer_b.clone_bundle(),
        make_device(peer_b.device_id, "PeerB"),
    )
    .expect("bind b");
    let conn_b = client_b
        .connect(server_addr, receiver_id.device_id, Duration::from_secs(3))
        .await
        .expect("b connect");
    let offer_b = sample_offer(peer_b.device_id);
    let task_b = tokio::spawn(async move { conn_b.run_sender_offer(offer_b, false).await });
    entered_rx.recv().await.expect("b entered approval");

    assert_eq!(server.admission().active_sessions(), 2);
    assert_eq!(
        server
            .admission()
            .active_sessions_for_peer(peer_a.device_id),
        1
    );
    assert_eq!(
        server
            .admission()
            .active_sessions_for_peer(peer_b.device_id),
        1
    );

    release_signal.cancel();
    assert!(matches!(
        task_a1.await.expect("a1 join").expect("a1 ok").decision,
        OfferDecision::Accepted(_)
    ));
    assert!(matches!(
        task_b.await.expect("b join").expect("b ok").decision,
        OfferDecision::Accepted(_)
    ));

    shutdown.cancel();
    let summary = server_task.await.expect("serve finishes");
    assert_eq!(summary.completed_sessions, 2);
    assert!(summary.rejected_or_failed_sessions >= 1);
    assert_eq!(server.admission().active_sessions(), 0);

    client_a1.shutdown().await;
    client_a2.shutdown().await;
    client_b.shutdown().await;
}

#[tokio::test]
async fn cancellation_terminates_active_waiting_session_cleanly() {
    let (_, _, receiver_id) = generate_self_signed_pem("receiver").expect("receiver cert");
    let (_, _, sender_id) = generate_self_signed_pem("sender").expect("sender cert");

    let limits = SessionLimits {
        approval_timeout: Duration::from_secs(30),
        shutdown_grace_period: Duration::from_millis(500),
        ..SessionLimits::default()
    };

    let server = std::sync::Arc::new(
        MeshDropServer::bind_with_limits(
            loopback(),
            &receiver_id,
            make_device(receiver_id.device_id, "Receiver"),
            None,
            limits,
        )
        .expect("bind"),
    );
    let server_addr = server.local_addr().expect("local_addr");
    let shutdown = ShutdownSignal::new();

    let (entered_tx, mut entered_rx) = tokio::sync::mpsc::channel::<()>(1);
    let server_clone = std::sync::Arc::clone(&server);
    let shutdown_clone = shutdown.clone();
    let server_task = tokio::spawn(async move {
        server_clone
            .serve(shutdown_clone, None, move |_id, _info, _offer| {
                let entered_tx = entered_tx.clone();
                async move {
                    let _ = entered_tx.send(()).await;
                    tokio::time::sleep(Duration::from_secs(30)).await;
                    Ok(())
                }
            })
            .await
    });

    let client = MeshDropClient::bind(
        loopback(),
        sender_id.clone_bundle(),
        make_device(sender_id.device_id, "Sender"),
    )
    .expect("bind client");
    let conn = client
        .connect(server_addr, receiver_id.device_id, Duration::from_secs(3))
        .await
        .expect("connect");
    let offer = sample_offer(sender_id.device_id);
    let sender_task = tokio::spawn(async move { conn.run_sender_offer(offer, false).await });

    entered_rx
        .recv()
        .await
        .expect("session reached approval stage");
    shutdown.cancel();

    let summary = server_task.await.expect("serve exits promptly on cancel");
    assert_eq!(summary.rejected_or_failed_sessions, 1);
    assert_eq!(server.admission().active_sessions(), 0);

    let sender_res = sender_task.await.expect("sender task finishes");
    assert!(
        sender_res.is_err()
            || matches!(sender_res, Ok(ref out) if matches!(out.decision, OfferDecision::Rejected(_)))
    );
    client.shutdown().await;
}
