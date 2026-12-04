//! QR / manual-code device pairing over a dedicated `meshdrop-pair/1` QUIC endpoint (`ADR-0008` §2.4).
//!
//! Flow:
//! 1. The host binds a [`PairingHost`], which mints a single-use [`PairingInvite`] (displayed as a
//!    QR code or copyable URI) carrying its SPKI identity, a 256-bit secret, expiry, and address hints.
//! 2. The joiner calls [`join_pairing`]: TLS pins the host's identity from the invite, then the
//!    joiner proves knowledge of the secret with a proof bound to both identities and a TLS
//!    exporter value (so it cannot be relayed to another channel).
//! 3. The host verifies the proof in constant time, burns the invite, persists the joiner in its
//!    [`TrustStore`], and answers with its own proof; the joiner verifies it and persists the host.
//!
//! Each side only trusts the other after verifying a proof over the authenticated channel.
//! Address hints are never trusted.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::sync::Arc;
use std::time::Duration;

use meshdrop_core::{
    pairing_proof, verify_pairing_proof, DeviceId, DeviceInfo, PairingInvite, PairingRole,
    PAIRING_EXPORTER_LABEL, PAIRING_INVITE_VERSION,
};
use meshdrop_protocol::{
    read_pairing_message, write_pairing_message, PairRequest, PairResponse, PairingMessage,
};
use meshdrop_storage::{now_unix_ms, TrustStore};
use tracing::{info, warn};

use crate::tls::{build_pairing_client_config, build_pairing_server_config};
use crate::transport::extract_peer_device_id;
use crate::{CertificateBundle, TransportError};

/// Per-attempt deadline for the request/response exchange once a connection is accepted.
pub const PAIRING_EXCHANGE_TIMEOUT: Duration = Duration::from_secs(10);

/// Failed proof attempts tolerated before an invite is burned.
pub const MAX_PAIRING_FAILURES: u32 = 3;

const SERVER_NAME: &str = "meshdrop.local";

/// Outcome of a successful pairing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PairedPeer {
    /// Authenticated metadata of the newly trusted peer.
    pub device: DeviceInfo,
    /// Remote address the pairing connection used.
    pub remote_address: SocketAddr,
}

/// Listening side of a pairing exchange holding one single-use invite.
pub struct PairingHost {
    endpoint: quinn::Endpoint,
    local_device: DeviceInfo,
    transfer_port: Option<u16>,
    invite: PairingInvite,
    trust: Arc<TrustStore>,
}

impl PairingHost {
    /// Binds a pairing endpoint and mints an invite valid for `ttl`.
    ///
    /// `hint_ips` are combined with the bound port to form the invite's address hints; when
    /// empty, the bound address is used if it is not a wildcard.
    ///
    /// # Errors
    /// Returns [`TransportError`] if TLS setup, UDP bind, or invite generation fails.
    pub fn bind(
        bind_addr: SocketAddr,
        identity: &CertificateBundle,
        local_device: DeviceInfo,
        trust: Arc<TrustStore>,
        hint_ips: &[IpAddr],
        ttl: Duration,
        transfer_port: Option<u16>,
    ) -> Result<Self, TransportError> {
        let server_config = build_pairing_server_config(identity)?;
        let endpoint = quinn::Endpoint::server(server_config, bind_addr)?;
        let local = endpoint.local_addr()?;
        let mut hints: Vec<SocketAddr> = hint_ips
            .iter()
            .map(|ip| SocketAddr::new(*ip, local.port()))
            .collect();
        if hints.is_empty() && !local.ip().is_unspecified() {
            hints.push(local);
        }
        let invite = PairingInvite::new(
            identity.device_id,
            &local_device.name,
            hints,
            now_unix_ms(),
            u64::try_from(ttl.as_millis()).unwrap_or(u64::MAX),
        )?;
        info!(addr = %local, "Pairing endpoint listening");
        Ok(Self {
            endpoint,
            local_device,
            transfer_port,
            invite,
            trust,
        })
    }

    /// Returns the invite to display as a QR code / URI.
    #[must_use]
    pub const fn invite(&self) -> &PairingInvite {
        &self.invite
    }

    /// Returns the bound pairing address.
    ///
    /// # Errors
    /// Returns [`TransportError::Io`] if the socket address cannot be queried.
    pub fn local_addr(&self) -> Result<SocketAddr, TransportError> {
        Ok(self.endpoint.local_addr()?)
    }

    /// Waits for one successful pairing until the invite expires, then closes the endpoint.
    ///
    /// # Errors
    /// Returns [`TransportError::Pairing`] if the invite expires or is burned by repeated bad proofs.
    pub async fn run(self) -> Result<PairedPeer, TransportError> {
        let result = self.accept_loop().await;
        self.endpoint.close(0u32.into(), b"pairing finished");
        self.endpoint.wait_idle().await;
        result
    }

    async fn accept_loop(&self) -> Result<PairedPeer, TransportError> {
        let mut failures = 0u32;
        loop {
            let now = now_unix_ms();
            if self.invite.is_expired(now) {
                return Err(TransportError::Pairing("pairing invite expired".into()));
            }
            let remaining = Duration::from_millis(self.invite.expires_at_unix_ms - now);
            let Ok(incoming) = tokio::time::timeout(remaining, self.endpoint.accept()).await else {
                return Err(TransportError::Pairing("pairing invite expired".into()));
            };
            let Some(incoming) = incoming else {
                return Err(TransportError::Pairing("pairing endpoint closed".into()));
            };
            let attempt =
                tokio::time::timeout(PAIRING_EXCHANGE_TIMEOUT, self.handle_attempt(incoming)).await;
            match attempt {
                Ok(Ok(peer)) => return Ok(peer),
                Ok(Err(AttemptError::Rejected(reason))) => {
                    failures += 1;
                    warn!(%reason, failures, "Pairing attempt rejected");
                    if failures >= MAX_PAIRING_FAILURES {
                        return Err(TransportError::Pairing(format!(
                            "invite burned after {failures} failed attempts"
                        )));
                    }
                }
                Ok(Err(AttemptError::Transport(err))) => {
                    warn!(error = %err, "Pairing connection failed");
                }
                Err(_) => warn!("Pairing attempt timed out"),
            }
        }
    }

    async fn handle_attempt(&self, incoming: quinn::Incoming) -> Result<PairedPeer, AttemptError> {
        let connection = incoming.await.map_err(TransportError::from)?;
        let remote = connection.remote_address();
        let joiner_id = extract_peer_device_id(&connection)?;
        let (mut send, mut recv) = connection.accept_bi().await.map_err(TransportError::from)?;
        let channel = channel_binding(&connection)?;

        let request = match read_pairing_message(&mut recv)
            .await
            .map_err(TransportError::from)?
        {
            PairingMessage::Request(req) => req,
            PairingMessage::Response(_) => {
                return Err(reject(&mut send, &connection, "expected PairRequest").await)
            }
        };
        let host_id = self.invite.host_device_id;
        let valid = request.invite_version == PAIRING_INVITE_VERSION
            && request.device.device_id == joiner_id
            && joiner_id != host_id
            && verify_pairing_proof(
                &self.invite.secret,
                PairingRole::Joiner,
                &host_id,
                &joiner_id,
                &channel,
                &request.proof,
            );
        if !valid {
            return Err(reject(&mut send, &connection, "invalid pairing proof").await);
        }

        // The pairing connection's source port is ephemeral; only the advertised transfer
        // port is a useful future address hint.
        let hints: Vec<String> = request
            .transfer_port
            .map(|port| SocketAddr::new(remote.ip(), port).to_string())
            .into_iter()
            .collect();
        self.trust
            .trust_peer(joiner_id, &request.device.name, &hints)
            .map_err(TransportError::from)?;
        let response = PairingMessage::Response(PairResponse {
            accepted: true,
            device: Some(self.local_device.clone()),
            proof: Some(pairing_proof(
                &self.invite.secret,
                PairingRole::Host,
                &host_id,
                &joiner_id,
                &channel,
            )),
            reason: None,
            transfer_port: self.transfer_port,
        });
        write_pairing_message(&mut send, &response)
            .await
            .map_err(TransportError::from)?;
        let _ = send.finish();
        // Give the joiner a moment to read the response before the endpoint closes.
        let _ = tokio::time::timeout(Duration::from_secs(3), connection.closed()).await;
        info!(peer = %joiner_id.short_hex(), name = %request.device.name, "Paired new device");
        Ok(PairedPeer {
            device: request.device,
            remote_address: remote,
        })
    }
}

enum AttemptError {
    Rejected(String),
    Transport(TransportError),
}

impl From<TransportError> for AttemptError {
    fn from(err: TransportError) -> Self {
        Self::Transport(err)
    }
}

async fn reject(
    send: &mut quinn::SendStream,
    connection: &quinn::Connection,
    reason: &str,
) -> AttemptError {
    let msg = PairingMessage::Response(PairResponse {
        accepted: false,
        device: None,
        proof: None,
        reason: Some(reason.to_string()),
        transfer_port: None,
    });
    let _ = write_pairing_message(send, &msg).await;
    let _ = send.finish();
    let _ = tokio::time::timeout(Duration::from_secs(1), connection.closed()).await;
    AttemptError::Rejected(reason.to_string())
}

fn channel_binding(connection: &quinn::Connection) -> Result<[u8; 32], TransportError> {
    let mut out = [0u8; 32];
    connection
        .export_keying_material(&mut out, PAIRING_EXPORTER_LABEL, b"")
        .map_err(|_| TransportError::Pairing("TLS exporter unavailable".into()))?;
    Ok(out)
}

/// Joins a pairing host described by `invite`, trying each address hint in order (or
/// `override_addr` when supplied), and persists the verified host in `trust`.
///
/// # Errors
/// Returns [`TransportError::Pairing`] if the invite is expired, every address fails, the host
/// rejects the proof, or the host's proof is invalid.
pub async fn join_pairing(
    identity: &CertificateBundle,
    local_device: DeviceInfo,
    invite: &PairingInvite,
    trust: &TrustStore,
    override_addr: Option<SocketAddr>,
    timeout: Duration,
    transfer_port: Option<u16>,
) -> Result<PairedPeer, TransportError> {
    if invite.is_expired(now_unix_ms()) {
        return Err(TransportError::Pairing("pairing invite expired".into()));
    }
    if invite.host_device_id == identity.device_id {
        return Err(TransportError::Pairing(
            "cannot pair a device with itself".into(),
        ));
    }
    let addrs: Vec<SocketAddr> =
        override_addr.map_or_else(|| invite.address_hints.clone(), |a| vec![a]);
    if addrs.is_empty() {
        return Err(TransportError::Pairing(
            "invite has no address hints; supply the host address explicitly".into(),
        ));
    }
    let mut last_err = None;
    for addr in addrs {
        match tokio::time::timeout(
            timeout,
            join_at(identity, &local_device, invite, trust, addr, transfer_port),
        )
        .await
        {
            Ok(Ok(peer)) => return Ok(peer),
            Ok(Err(err @ TransportError::Pairing(_))) => return Err(err),
            Ok(Err(err)) => last_err = Some(err.to_string()),
            Err(_) => last_err = Some(format!("timed out connecting to {addr}")),
        }
    }
    Err(TransportError::Pairing(format!(
        "could not reach pairing host: {}",
        last_err.unwrap_or_default()
    )))
}

async fn join_at(
    identity: &CertificateBundle,
    local_device: &DeviceInfo,
    invite: &PairingInvite,
    trust: &TrustStore,
    addr: SocketAddr,
    transfer_port: Option<u16>,
) -> Result<PairedPeer, TransportError> {
    let bind: SocketAddr = if addr.is_ipv6() {
        (Ipv6Addr::UNSPECIFIED, 0).into()
    } else {
        (Ipv4Addr::UNSPECIFIED, 0).into()
    };
    let endpoint = quinn::Endpoint::client(bind)?;
    let config = build_pairing_client_config(identity, invite.host_device_id)?;
    let connecting = endpoint
        .connect_with(config, addr, SERVER_NAME)
        .map_err(|e| TransportError::ConnectStart {
            addr,
            reason: e.to_string(),
        })?;
    let connection = connecting.await?;
    let result = exchange_as_joiner(
        &connection,
        identity.device_id,
        local_device,
        invite,
        transfer_port,
    )
    .await;
    connection.close(0u32.into(), b"pairing complete");
    endpoint.wait_idle().await;
    let (host_device, host_transfer_port) = result?;
    let hints: Vec<String> = host_transfer_port
        .map(|port| SocketAddr::new(addr.ip(), port).to_string())
        .into_iter()
        .collect();
    trust.trust_peer(invite.host_device_id, &host_device.name, &hints)?;
    info!(peer = %invite.host_device_id.short_hex(), name = %host_device.name, "Paired with host");
    Ok(PairedPeer {
        device: host_device,
        remote_address: addr,
    })
}

async fn exchange_as_joiner(
    connection: &quinn::Connection,
    joiner_id: DeviceId,
    local_device: &DeviceInfo,
    invite: &PairingInvite,
    transfer_port: Option<u16>,
) -> Result<(DeviceInfo, Option<u16>), TransportError> {
    let host_id = invite.host_device_id;
    let tls_host = extract_peer_device_id(connection)?;
    if tls_host != host_id {
        return Err(TransportError::IdentityMismatch {
            tls_id: tls_host,
            claimed_id: host_id,
        });
    }
    let channel = channel_binding(connection)?;
    let (mut send, mut recv) = connection.open_bi().await?;
    let request = PairingMessage::Request(PairRequest {
        invite_version: invite.version,
        device: local_device.clone(),
        proof: pairing_proof(
            &invite.secret,
            PairingRole::Joiner,
            &host_id,
            &joiner_id,
            &channel,
        ),
        transfer_port,
    });
    write_pairing_message(&mut send, &request).await?;
    let response = match read_pairing_message(&mut recv).await? {
        PairingMessage::Response(resp) => resp,
        PairingMessage::Request(_) => {
            return Err(TransportError::Pairing(
                "host sent unexpected PairRequest".into(),
            ))
        }
    };
    if !response.accepted {
        return Err(TransportError::Pairing(format!(
            "host rejected pairing: {}",
            response.reason.unwrap_or_else(|| "no reason given".into())
        )));
    }
    let (Some(device), Some(proof)) = (response.device, response.proof) else {
        return Err(TransportError::Pairing("incomplete host response".into()));
    };
    if device.device_id != host_id
        || !verify_pairing_proof(
            &invite.secret,
            PairingRole::Host,
            &host_id,
            &joiner_id,
            &channel,
            &proof,
        )
    {
        return Err(TransportError::Pairing(
            "host pairing proof is invalid".into(),
        ));
    }
    Ok((device, response.transfer_port))
}

/// Address hints for a pairing invite: the bind IP when specific, otherwise the primary LAN IPv4
/// address (found via a routing lookup on an unconnected UDP socket; no packets are sent),
/// falling back to loopback.
#[must_use]
pub fn default_address_hints(bind: SocketAddr) -> Vec<IpAddr> {
    if !bind.ip().is_unspecified() {
        return vec![bind.ip()];
    }
    primary_lan_ip().map_or_else(|| vec![IpAddr::V4(Ipv4Addr::LOCALHOST)], |ip| vec![ip])
}

/// Returns this host's primary non-loopback IPv4 address, if any.
#[must_use]
pub fn primary_lan_ip() -> Option<IpAddr> {
    UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0))
        .and_then(|s| s.connect((Ipv4Addr::new(192, 0, 2, 1), 9)).map(|()| s))
        .and_then(|s| s.local_addr())
        .ok()
        .map(|a| a.ip())
        .filter(|ip| !ip.is_unspecified() && !ip.is_loopback())
}
