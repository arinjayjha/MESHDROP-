//! Zero-configuration LAN discovery over mDNS / DNS-SD (Phase 5).
//!
//! Each device optionally advertises `_meshdrop._udp.local.` with TXT records
//! `id=<64-hex SPKI DeviceId>`, `name=<display name>`, `v=2`, pointing at its transfer receiver
//! port, and browses for other devices.
//!
//! Discovery results are **untrusted hints**: an attacker on the LAN can advertise any `id`.
//! Trust still comes exclusively from pairing plus the TLS SPKI pin when connecting, so a spoofed
//! advertisement can at worst cause a failed connection, never a transfer to the wrong device.
//! Android apps must hold a `WifiManager.MulticastLock` while discovery runs.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::Duration;

use mdns_sd::{ServiceDaemon, ServiceEvent, ServiceInfo};
use meshdrop_core::{DeviceId, DeviceInfo};
use tracing::{debug, warn};

use crate::TransportError;

/// DNS-SD service type advertised and browsed by MeshDrop devices.
pub const MESHDROP_SERVICE_TYPE: &str = "_meshdrop._udp.local.";

/// TXT protocol marker matching the `meshdrop/2` transfer ALPN.
pub const DISCOVERY_TXT_VERSION: &str = "2";

const MAX_TXT_NAME_BYTES: usize = 63;

/// A device seen on the local network.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiscoveredPeer {
    /// Advertised (unverified) SPKI identity.
    pub device_id: DeviceId,
    /// Advertised display name.
    pub name: String,
    /// Resolved `ip:port` transfer addresses.
    pub addresses: Vec<SocketAddr>,
}

/// Discovery notifications.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DiscoveryEvent {
    /// A peer was resolved (or its addresses changed).
    Found(DiscoveredPeer),
    /// A previously found peer stopped advertising.
    Lost(DeviceId),
}

/// Running mDNS advertiser + browser. Stops on [`Discovery::stop`] or drop.
pub struct Discovery {
    daemon: ServiceDaemon,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl Discovery {
    /// Starts browsing for peers and, when `advertise_port` is set, advertises `local` at that
    /// transfer port. `on_event` runs on a dedicated discovery thread and must not block.
    ///
    /// # Errors
    /// Returns [`TransportError::Discovery`] if the mDNS daemon cannot start.
    pub fn start(
        local: &DeviceInfo,
        advertise_port: Option<u16>,
        on_event: impl Fn(DiscoveryEvent) + Send + 'static,
    ) -> Result<Self, TransportError> {
        let err = |e: mdns_sd::Error| TransportError::Discovery(e.to_string());
        let daemon = ServiceDaemon::new().map_err(err)?;
        if let Some(port) = advertise_port {
            let name = txt_safe_name(&local.name);
            let short = local.device_id.short_hex();
            let instance = format!("{name} {short}");
            let host = format!("meshdrop-{short}.local.");
            let id_hex = local.device_id.to_hex();
            let props = [
                ("id", id_hex.as_str()),
                ("name", name.as_str()),
                ("v", DISCOVERY_TXT_VERSION),
            ];
            let info = ServiceInfo::new(
                MESHDROP_SERVICE_TYPE,
                &instance,
                &host,
                (),
                port,
                &props[..],
            )
            .map_err(err)?
            .enable_addr_auto();
            daemon.register(info).map_err(err)?;
        }
        let events = daemon.browse(MESHDROP_SERVICE_TYPE).map_err(err)?;
        let stop = Arc::new(AtomicBool::new(false));
        let thread_stop = Arc::clone(&stop);
        let own_id = local.device_id;
        let thread = std::thread::Builder::new()
            .name("meshdrop-discovery".into())
            .spawn(move || {
                let mut by_fullname: HashMap<String, DeviceId> = HashMap::new();
                while !thread_stop.load(Ordering::Relaxed) {
                    let Ok(event) = events.recv_timeout(Duration::from_millis(250)) else {
                        if events.is_disconnected() {
                            break;
                        }
                        continue;
                    };
                    match event {
                        ServiceEvent::ServiceResolved(info) => {
                            let Some(peer) = parse_resolved(&info) else {
                                debug!(
                                    name = info.get_fullname(),
                                    "Ignoring malformed advertisement"
                                );
                                continue;
                            };
                            if peer.device_id == own_id {
                                continue;
                            }
                            by_fullname.insert(info.get_fullname().to_string(), peer.device_id);
                            on_event(DiscoveryEvent::Found(peer));
                        }
                        ServiceEvent::ServiceRemoved(_, fullname) => {
                            if let Some(id) = by_fullname.remove(&fullname) {
                                if !by_fullname.values().any(|other| *other == id) {
                                    on_event(DiscoveryEvent::Lost(id));
                                }
                            }
                        }
                        _ => {}
                    }
                }
            })
            .map_err(TransportError::Io)?;
        Ok(Self {
            daemon,
            stop,
            thread: Some(thread),
        })
    }

    /// Stops advertising and browsing and waits for the discovery thread to exit.
    pub fn stop(mut self) {
        self.shutdown();
    }

    fn shutdown(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Err(e) = self.daemon.shutdown() {
            warn!(error = %e, "mDNS daemon shutdown failed");
        }
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

impl Drop for Discovery {
    fn drop(&mut self) {
        if self.thread.is_some() {
            self.shutdown();
        }
    }
}

fn parse_resolved(info: &mdns_sd::ResolvedService) -> Option<DiscoveredPeer> {
    if info.get_property_val_str("v") != Some(DISCOVERY_TXT_VERSION) {
        return None;
    }
    let device_id = DeviceId::from_hex(info.get_property_val_str("id")?).ok()?;
    let name = txt_safe_name(info.get_property_val_str("name").unwrap_or_default());
    let port = info.get_port();
    let mut addresses: Vec<SocketAddr> = info
        .get_addresses()
        .iter()
        .map(|ip| SocketAddr::new(ip.to_ip_addr(), port))
        .filter(|addr| !addr.ip().is_unspecified())
        .collect();
    // Prefer IPv4 (most LANs) and keep a stable order.
    addresses.sort_by_key(|a| (a.is_ipv6(), *a));
    addresses.truncate(8);
    if addresses.is_empty() || port == 0 {
        return None;
    }
    Some(DiscoveredPeer {
        device_id,
        name,
        addresses,
    })
}

fn txt_safe_name(input: &str) -> String {
    let cleaned: String = input
        .chars()
        .filter(|c| !c.is_control() && *c != '=')
        .collect();
    let mut end = cleaned.len().min(MAX_TXT_NAME_BYTES);
    while !cleaned.is_char_boundary(end) {
        end -= 1;
    }
    let trimmed = cleaned[..end].trim();
    if trimmed.is_empty() {
        "MeshDrop".to_string()
    } else {
        trimmed.to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn txt_names_are_sanitized_and_bounded() {
        assert_eq!(txt_safe_name("Pixel=8\u{7}"), "Pixel8");
        assert_eq!(txt_safe_name("   "), "MeshDrop");
        assert!(txt_safe_name(&"é".repeat(100)).len() <= MAX_TXT_NAME_BYTES);
    }
}
