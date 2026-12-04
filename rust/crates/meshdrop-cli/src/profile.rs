//! Persistent device profile (identity key + trust store), pairing, and trust management commands.

use std::io::{self, Write};
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use meshdrop_core::{DeviceId, PairingInvite, TrustResolver, TrustStatus};
use meshdrop_storage::{PeerTrustState, StateDir, TrustStore, TrustedPeer};
use meshdrop_transport::{
    default_address_hints, join_pairing, load_or_create_identity, load_pem_files,
    CertificateBundle, PairingHost, PeerPolicy,
};
use tracing::warn;

use crate::make_device_info;

/// Environment variable overriding the default profile directory.
pub const HOME_ENV: &str = "MESHDROP_HOME";

/// Device profile rooted at a state directory holding `device-key.pem` and `trust.cbor`.
pub struct Profile {
    state: StateDir,
    trust: Arc<TrustStore>,
}

impl Profile {
    /// Opens (creating if needed) the profile at `home` or the platform default.
    pub fn open(home: Option<&Path>) -> Result<Self, String> {
        let path = home.map_or_else(default_home, Path::to_path_buf);
        let state = StateDir::open_or_create(&path)
            .map_err(|e| format!("failed to open profile directory {}: {e}", path.display()))?;
        let trust = TrustStore::open(&path)
            .map_err(|e| format!("failed to open trust store in {}: {e}", path.display()))?;
        Ok(Self {
            state,
            trust: Arc::new(trust),
        })
    }

    pub fn path(&self) -> &Path {
        self.state.path()
    }

    pub fn trust(&self) -> &Arc<TrustStore> {
        &self.trust
    }

    /// Loads the persistent identity, generating it on first use.
    pub fn identity(&self, name: &str) -> Result<CertificateBundle, String> {
        let loaded = load_or_create_identity(&self.state, name)
            .map_err(|e| format!("failed to load device identity: {e}"))?;
        if loaded.created {
            println!(
                "Created new device identity in {} (DeviceId {})",
                self.path().display(),
                loaded.bundle.device_id
            );
        }
        Ok(loaded.bundle)
    }

    /// Spawns a background task that picks up pairing/revocation done by other processes.
    pub fn spawn_trust_reloader(&self) -> tokio::task::JoinHandle<()> {
        let trust = Arc::clone(&self.trust);
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(Duration::from_secs(1));
            loop {
                tick.tick().await;
                if let Err(e) = trust.reload_if_changed() {
                    warn!(error = %e, "Trust store reload failed; keeping previous snapshot");
                }
            }
        })
    }

    /// Resolves a `--to` query to a trusted peer.
    pub fn trusted_peer(&self, query: &str) -> Result<TrustedPeer, String> {
        let peer = self
            .trust
            .find(query)
            .map_err(|e| e.to_string())?
            .ok_or_else(|| format!("no paired device matches '{query}' (see `trust list`)"))?;
        if peer.state != PeerTrustState::Trusted {
            return Err(format!(
                "device '{}' has been revoked; pair again first",
                peer.label
            ));
        }
        Ok(peer)
    }
}

/// Default profile directory: `$MESHDROP_HOME`, else `%APPDATA%\MeshDrop` on Windows or
/// `$XDG_CONFIG_HOME/meshdrop` / `~/.config/meshdrop` elsewhere.
pub fn default_home() -> PathBuf {
    if let Some(home) = std::env::var_os(HOME_ENV).filter(|v| !v.is_empty()) {
        return PathBuf::from(home);
    }
    #[cfg(windows)]
    if let Some(appdata) = std::env::var_os("APPDATA") {
        return PathBuf::from(appdata).join("MeshDrop");
    }
    if let Some(xdg) = std::env::var_os("XDG_CONFIG_HOME").filter(|v| !v.is_empty()) {
        return PathBuf::from(xdg).join("meshdrop");
    }
    std::env::var_os("HOME").map_or_else(
        || PathBuf::from(".meshdrop"),
        |h| PathBuf::from(h).join(".config").join("meshdrop"),
    )
}

/// Credentials chosen for a command: legacy PEM files or the persistent profile identity.
pub enum Credentials {
    Pem(CertificateBundle),
    Profile(CertificateBundle, Profile),
}

impl Credentials {
    pub fn load(
        cert: Option<&Path>,
        key: Option<&Path>,
        home: Option<&Path>,
        name: &str,
    ) -> Result<Self, String> {
        match (cert, key) {
            (Some(cert), Some(key)) => load_pem_files(cert, key)
                .map(Self::Pem)
                .map_err(|e| format!("failed to load PEM credentials: {e}")),
            (None, None) => {
                let profile = Profile::open(home)?;
                let bundle = profile.identity(name)?;
                Ok(Self::Profile(bundle, profile))
            }
            _ => Err("--cert and --key must be supplied together".to_string()),
        }
    }

    pub const fn bundle(&self) -> &CertificateBundle {
        match self {
            Self::Pem(b) | Self::Profile(b, _) => b,
        }
    }

    pub const fn profile(&self) -> Option<&Profile> {
        match self {
            Self::Pem(_) => None,
            Self::Profile(_, p) => Some(p),
        }
    }
}

/// Resolves the receiver identity and address for `send`/`resume`.
///
/// Priority: `--to` (trusted peer label / id, with remembered address) → `--peer-fingerprint`.
pub fn resolve_target(
    creds: &Credentials,
    to: Option<&str>,
    fingerprint: Option<&str>,
    connect: Option<SocketAddr>,
) -> Result<(DeviceId, SocketAddr), String> {
    let pinned = fingerprint
        .map(DeviceId::from_hex)
        .transpose()
        .map_err(|e| format!("invalid --peer-fingerprint: {e}"))?;
    let (peer, hint) = match to {
        Some(query) => {
            let profile = creds
                .profile()
                .ok_or("--to requires the persistent profile identity (omit --cert/--key)")?;
            let record = profile.trusted_peer(query)?;
            if pinned.is_some_and(|p| p != record.device_id) {
                return Err("--peer-fingerprint disagrees with --to".to_string());
            }
            let hint = record
                .address_hints
                .iter()
                .find_map(|a| a.parse::<SocketAddr>().ok());
            (record.device_id, hint)
        }
        None => (
            pinned.ok_or("specify --to <paired device> or --peer-fingerprint <id>")?,
            None,
        ),
    };
    let addr = connect
        .or(hint)
        .ok_or("no known address for this device; pass --connect <ip:port>")?;
    Ok((peer, addr))
}

/// Server admission policy for `receive`.
pub fn receive_policy(
    creds: &Credentials,
    pinned: Option<DeviceId>,
    allow_untrusted: bool,
) -> PeerPolicy {
    match (creds.profile(), pinned, allow_untrusted) {
        (_, Some(pin), _) => PeerPolicy::Pinned(pin),
        (Some(profile), None, false) => {
            let resolver: Arc<dyn TrustResolver> = profile.trust().clone();
            PeerPolicy::Trusted(resolver)
        }
        _ => PeerPolicy::AnyAuthenticated,
    }
}

pub fn run_identity(home: Option<&Path>, name: &str) -> Result<(), String> {
    let profile = Profile::open(home)?;
    let bundle = profile.identity(name)?;
    println!("MeshDrop device identity:");
    println!("  Profile     : {}", profile.path().display());
    println!("  DeviceId    : {}", bundle.device_id);
    println!("  Short ID    : {}", bundle.device_id.short_hex());
    println!("  Paired      : {} device(s)", profile.trust().list().len());
    Ok(())
}

pub struct PairHostArgs {
    pub bind: SocketAddr,
    pub name: String,
    pub ttl_secs: u64,
    pub advertise: Vec<IpAddr>,
    pub no_qr: bool,
    pub receive_port: u16,
}

pub async fn run_pair_host(home: Option<&Path>, args: PairHostArgs) -> Result<(), String> {
    let profile = Profile::open(home)?;
    let bundle = profile.identity(&args.name)?;
    let device = make_device_info(bundle.device_id, &args.name)?;
    let hints = if args.advertise.is_empty() {
        default_address_hints(args.bind)
    } else {
        args.advertise
    };
    let ttl = Duration::from_secs(args.ttl_secs.clamp(10, 600));
    let host = PairingHost::bind(
        args.bind,
        &bundle,
        device,
        Arc::clone(profile.trust()),
        &hints,
        ttl,
        Some(args.receive_port),
    )
    .map_err(|e| format!("failed to start pairing endpoint: {e}"))?;
    let uri = host.invite().to_uri();
    let addr = host
        .local_addr()
        .map_err(|e| format!("failed to query pairing address: {e}"))?;

    println!("MeshDrop pairing ready ({}s):", ttl.as_secs());
    println!(
        "  This device : {} ({})",
        args.name,
        bundle.device_id.short_hex()
    );
    println!("  Listening   : {addr}");
    if !args.no_qr {
        match render_qr(&uri) {
            Ok(qr) => println!("\n{qr}"),
            Err(e) => warn!(error = %e, "QR rendering failed"),
        }
    }
    println!("Scan the QR code on the other device, or run there:");
    println!("  meshdrop-cli pair join \"{uri}\"");
    println!("PAIRING_URI {uri}");
    let _ = io::stdout().flush();

    let peer = host.run().await.map_err(|e| e.to_string())?;
    println!(
        "Paired with '{}' ({}) from {}",
        peer.device.name, peer.device.device_id, peer.remote_address
    );
    Ok(())
}

pub struct PairJoinArgs {
    pub invite: String,
    pub connect: Option<SocketAddr>,
    pub name: String,
    pub timeout_secs: u64,
    pub receive_port: u16,
}

pub async fn run_pair_join(home: Option<&Path>, args: PairJoinArgs) -> Result<(), String> {
    let invite = PairingInvite::from_uri(&args.invite).map_err(|e| e.to_string())?;
    let profile = Profile::open(home)?;
    let bundle = profile.identity(&args.name)?;
    let device = make_device_info(bundle.device_id, &args.name)?;
    println!(
        "Pairing with '{}' ({})...",
        invite.host_name,
        invite.host_device_id.short_hex()
    );
    let peer = join_pairing(
        &bundle,
        device,
        &invite,
        profile.trust(),
        args.connect,
        Duration::from_secs(args.timeout_secs.max(1)),
        Some(args.receive_port),
    )
    .await
    .map_err(|e| e.to_string())?;
    println!(
        "Paired with '{}' ({}) at {}",
        peer.device.name, peer.device.device_id, peer.remote_address
    );
    println!(
        "Send files with: meshdrop-cli send --to \"{}\" --file <PATH>",
        peer.device.name
    );
    Ok(())
}

pub enum TrustCommand {
    List,
    Revoke(String),
    Remove(String),
    Rename(String, String),
}

pub fn run_trust(home: Option<&Path>, cmd: TrustCommand) -> Result<(), String> {
    let profile = Profile::open(home)?;
    let trust = profile.trust();
    let find = |q: &str| -> Result<TrustedPeer, String> {
        trust
            .find(q)
            .map_err(|e| e.to_string())?
            .ok_or_else(|| format!("no paired device matches '{q}'"))
    };
    match cmd {
        TrustCommand::List => {
            let peers = trust.list();
            if peers.is_empty() {
                println!("No paired devices. Use `pair host` / `pair join` to pair one.");
            }
            for p in peers {
                println!(
                    "{:<8} {:<24} {}  {}",
                    match trust.trust_status(&p.device_id) {
                        TrustStatus::Trusted => "TRUSTED",
                        TrustStatus::Revoked => "REVOKED",
                        TrustStatus::Unknown => "UNKNOWN",
                    },
                    p.label,
                    p.device_id,
                    p.address_hints.join(",")
                );
            }
        }
        TrustCommand::Revoke(q) => {
            let p = find(&q)?;
            trust.revoke(&p.device_id).map_err(|e| e.to_string())?;
            println!("Revoked '{}' ({})", p.label, p.device_id);
        }
        TrustCommand::Remove(q) => {
            let p = find(&q)?;
            trust.remove(&p.device_id).map_err(|e| e.to_string())?;
            println!("Removed '{}' ({})", p.label, p.device_id);
        }
        TrustCommand::Rename(q, label) => {
            let p = find(&q)?;
            trust
                .rename(&p.device_id, &label)
                .map_err(|e| e.to_string())?;
            println!("Renamed '{}' to '{label}'", p.label);
        }
    }
    Ok(())
}

fn render_qr(data: &str) -> Result<String, String> {
    let code = qrcode::QrCode::new(data.as_bytes()).map_err(|e| e.to_string())?;
    Ok(code
        .render::<qrcode::render::unicode::Dense1x2>()
        .quiet_zone(true)
        .build())
}
