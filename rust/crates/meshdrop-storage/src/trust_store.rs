//! Durable, hot-reloadable trusted-peer store (`ADR-0008` §2.3) and private state directories.
//!
//! [`TrustStore`] keeps an immutable in-memory snapshot (`Arc<BTreeMap>`) that TLS verifiers read
//! without blocking, while mutations are serialized, merged with the on-disk state, written with
//! the same write-temp → fsync → atomic-replace discipline as staging manifests, and published by
//! swapping the snapshot. [`TrustStore::reload_if_changed`] lets long-running receivers observe
//! pairing/revocation performed by another process without restarting.

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError, RwLock};

use cap_std::fs::{Dir, OpenOptions};
use meshdrop_core::{DeviceId, TrustResolver, TrustStatus};
use serde::{Deserialize, Serialize};

use crate::fs_safety::{
    atomic_write_and_replace, open_or_create_verified_root_dir, verify_child_not_reparse_or_symlink,
};
use crate::sender_state::now_unix_ms;
use crate::StorageError;

/// File name of the persisted trust database inside its state directory.
pub const TRUST_STORE_FILENAME: &str = "trust.cbor";

/// Current trust database schema version.
pub const TRUST_STORE_SCHEMA_VERSION: u32 = 1;

/// Maximum number of peer records held in a trust store.
pub const MAX_TRUSTED_PEERS: usize = 1_024;

/// Maximum UTF-8 byte length of a peer label.
pub const MAX_PEER_LABEL_BYTES: usize = 64;

/// Maximum remembered address hints per peer.
pub const MAX_PEER_ADDRESS_HINTS: usize = 4;

const MAX_TRUST_FILE_BYTES: u64 = 4 * 1024 * 1024;

/// Persisted trust state for a peer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum PeerTrustState {
    /// Paired and currently trusted.
    Trusted,
    /// Explicitly revoked; handshakes from this peer are rejected until re-paired.
    Revoked,
}

/// A paired peer record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrustedPeer {
    /// SPKI-anchored peer identity.
    pub device_id: DeviceId,
    /// Human-readable label (defaults to the peer's advertised display name).
    pub label: String,
    /// Current trust state.
    pub state: PeerTrustState,
    /// When pairing (or the latest re-pairing) completed, Unix milliseconds.
    pub paired_at_unix_ms: u64,
    /// When the peer was revoked, Unix milliseconds.
    pub revoked_at_unix_ms: Option<u64>,
    /// Last known `ip:port` hints (untrusted; used only as connection hints).
    pub address_hints: Vec<String>,
}

impl TrustedPeer {
    /// Returns the core [`TrustStatus`] for this record.
    #[must_use]
    pub const fn status(&self) -> TrustStatus {
        match self.state {
            PeerTrustState::Trusted => TrustStatus::Trusted,
            PeerTrustState::Revoked => TrustStatus::Revoked,
        }
    }
}

#[derive(Debug, Serialize, Deserialize)]
struct TrustFilePayload {
    schema_version: u32,
    peers: Vec<TrustedPeer>,
}

#[derive(Debug, Serialize, Deserialize)]
struct TrustFileEnvelope {
    schema_version: u32,
    #[serde(
        serialize_with = "meshdrop_core::serde_bytes_compact::serialize_vec",
        deserialize_with = "meshdrop_core::serde_bytes_compact::deserialize_vec"
    )]
    payload_bytes: Vec<u8>,
    payload_blake3: [u8; 32],
}

type PeerMap = BTreeMap<DeviceId, TrustedPeer>;
type Snapshot = Arc<PeerMap>;

/// Durable trusted-peer database with lock-free-read snapshots.
#[derive(Debug)]
pub struct TrustStore {
    dir: Option<StateDir>,
    snapshot: RwLock<Snapshot>,
    /// Serializes mutations and remembers the digest of the last file contents observed.
    write_state: Mutex<Option<[u8; 32]>>,
}

impl TrustStore {
    /// Opens (or creates) a persistent trust store in `state_dir`.
    ///
    /// # Errors
    /// Returns [`StorageError`] if the directory is unsafe or the database is corrupt.
    pub fn open(state_dir: impl Into<PathBuf>) -> Result<Self, StorageError> {
        let dir = StateDir::open_or_create(state_dir)?;
        let (peers, digest) = read_trust_file(&dir)?;
        Ok(Self {
            dir: Some(dir),
            snapshot: RwLock::new(Arc::new(peers)),
            write_state: Mutex::new(digest),
        })
    }

    /// Creates a non-persistent store (tests, ephemeral CLI sessions).
    #[must_use]
    pub fn in_memory() -> Self {
        Self {
            dir: None,
            snapshot: RwLock::new(Arc::new(BTreeMap::new())),
            write_state: Mutex::new(None),
        }
    }

    fn current(&self) -> Snapshot {
        Arc::clone(&self.snapshot.read().unwrap_or_else(PoisonError::into_inner))
    }

    /// Returns all peer records ordered by `DeviceId`.
    #[must_use]
    pub fn list(&self) -> Vec<TrustedPeer> {
        self.current().values().cloned().collect()
    }

    /// Returns the record for `device_id`, if any.
    #[must_use]
    pub fn get(&self, device_id: &DeviceId) -> Option<TrustedPeer> {
        self.current().get(device_id).cloned()
    }

    /// Resolves a user query: an exact (case-insensitive) label, a full 64-hex id, or a unique hex
    /// prefix of at least 8 characters.
    ///
    /// # Errors
    /// Returns [`StorageError::TrustStore`] if the query is ambiguous.
    pub fn find(&self, query: &str) -> Result<Option<TrustedPeer>, StorageError> {
        let snapshot = self.current();
        let query = query.trim();
        if let Ok(id) = DeviceId::from_hex(query) {
            return Ok(snapshot.get(&id).cloned());
        }
        let by_label: Vec<_> = snapshot
            .values()
            .filter(|p| p.label.eq_ignore_ascii_case(query))
            .collect();
        match by_label.len() {
            1 => return Ok(Some(by_label[0].clone())),
            n if n > 1 => {
                return Err(StorageError::TrustStore(format!(
                    "label '{query}' matches {n} peers; use the device id instead"
                )))
            }
            _ => {}
        }
        let prefix = query.to_ascii_lowercase().replace(':', "");
        if prefix.len() < 8 || !prefix.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Ok(None);
        }
        let matches: Vec<_> = snapshot
            .values()
            .filter(|p| p.device_id.to_hex().starts_with(&prefix))
            .collect();
        match matches.len() {
            0 => Ok(None),
            1 => Ok(Some(matches[0].clone())),
            n => Err(StorageError::TrustStore(format!(
                "id prefix '{prefix}' matches {n} peers; use more characters"
            ))),
        }
    }

    /// Adds or re-trusts a peer after a successful pairing.
    ///
    /// # Errors
    /// Returns [`StorageError`] on invalid label, capacity exhaustion, or persistence failure.
    pub fn trust_peer(
        &self,
        device_id: DeviceId,
        label: &str,
        address_hints: &[String],
    ) -> Result<TrustedPeer, StorageError> {
        let label = sanitize_label(label, &device_id);
        let hints = sanitize_hints(address_hints);
        self.mutate(|peers| {
            if !peers.contains_key(&device_id) && peers.len() >= MAX_TRUSTED_PEERS {
                return Err(StorageError::TrustStore(format!(
                    "trust store is full ({MAX_TRUSTED_PEERS} peers)"
                )));
            }
            let record = TrustedPeer {
                device_id,
                label: label.clone(),
                state: PeerTrustState::Trusted,
                paired_at_unix_ms: now_unix_ms(),
                revoked_at_unix_ms: None,
                address_hints: hints.clone(),
            };
            peers.insert(device_id, record.clone());
            Ok(record)
        })
    }

    /// Marks a peer as revoked. Returns `false` if the peer is unknown.
    ///
    /// # Errors
    /// Returns [`StorageError`] on persistence failure.
    pub fn revoke(&self, device_id: &DeviceId) -> Result<bool, StorageError> {
        self.mutate(|peers| {
            Ok(peers.get_mut(device_id).is_some_and(|peer| {
                peer.state = PeerTrustState::Revoked;
                peer.revoked_at_unix_ms = Some(now_unix_ms());
                true
            }))
        })
    }

    /// Deletes a peer record entirely. Returns `false` if the peer is unknown.
    ///
    /// # Errors
    /// Returns [`StorageError`] on persistence failure.
    pub fn remove(&self, device_id: &DeviceId) -> Result<bool, StorageError> {
        self.mutate(|peers| Ok(peers.remove(device_id).is_some()))
    }

    /// Renames a peer. Returns `false` if the peer is unknown.
    ///
    /// # Errors
    /// Returns [`StorageError`] on persistence failure.
    pub fn rename(&self, device_id: &DeviceId, label: &str) -> Result<bool, StorageError> {
        let label = sanitize_label(label, device_id);
        self.mutate(|peers| {
            Ok(peers.get_mut(device_id).is_some_and(|peer| {
                peer.label = label.clone();
                true
            }))
        })
    }

    /// Records the latest address hints observed for a trusted peer (no-op for unknown peers).
    ///
    /// # Errors
    /// Returns [`StorageError`] on persistence failure.
    pub fn record_address_hints(
        &self,
        device_id: &DeviceId,
        address_hints: &[String],
    ) -> Result<(), StorageError> {
        let hints = sanitize_hints(address_hints);
        if self
            .get(device_id)
            .is_none_or(|peer| peer.address_hints == hints)
        {
            return Ok(());
        }
        self.mutate(|peers| {
            if let Some(peer) = peers.get_mut(device_id) {
                peer.address_hints = hints.clone();
            }
            Ok(())
        })
    }

    /// Re-reads the on-disk database if another process changed it. Returns `true` if the
    /// in-memory snapshot was replaced.
    ///
    /// # Errors
    /// Returns [`StorageError`] if the on-disk database is corrupt (the previous snapshot is kept).
    pub fn reload_if_changed(&self) -> Result<bool, StorageError> {
        let Some(dir) = &self.dir else {
            return Ok(false);
        };
        let mut last_digest = self
            .write_state
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let (peers, digest) = read_trust_file(dir)?;
        if digest == *last_digest {
            return Ok(false);
        }
        *last_digest = digest;
        *self
            .snapshot
            .write()
            .unwrap_or_else(PoisonError::into_inner) = Arc::new(peers);
        Ok(true)
    }

    fn mutate<T>(
        &self,
        apply: impl FnOnce(&mut BTreeMap<DeviceId, TrustedPeer>) -> Result<T, StorageError>,
    ) -> Result<T, StorageError> {
        let mut last_digest = self
            .write_state
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        // Merge with the latest on-disk state so concurrent processes never lose updates.
        let mut peers = match &self.dir {
            Some(dir) => read_trust_file(dir)?.0,
            None => (*self.current()).clone(),
        };
        let result = apply(&mut peers)?;
        if let Some(dir) = &self.dir {
            *last_digest = Some(write_trust_file(dir, &peers)?);
        }
        *self
            .snapshot
            .write()
            .unwrap_or_else(PoisonError::into_inner) = Arc::new(peers);
        Ok(result)
    }
}

impl TrustResolver for TrustStore {
    fn trust_status(&self, device_id: &DeviceId) -> TrustStatus {
        self.current()
            .get(device_id)
            .map_or(TrustStatus::Unknown, TrustedPeer::status)
    }
}

fn sanitize_label(label: &str, device_id: &DeviceId) -> String {
    let cleaned: String = label.trim().chars().filter(|c| !c.is_control()).collect();
    if cleaned.is_empty() {
        return format!("device-{}", device_id.short_hex());
    }
    let mut end = cleaned.len().min(MAX_PEER_LABEL_BYTES);
    while !cleaned.is_char_boundary(end) {
        end -= 1;
    }
    cleaned[..end].to_string()
}

fn sanitize_hints(hints: &[String]) -> Vec<String> {
    hints
        .iter()
        .filter(|h| h.len() <= 64 && h.parse::<std::net::SocketAddr>().is_ok())
        .take(MAX_PEER_ADDRESS_HINTS)
        .cloned()
        .collect()
}

fn read_trust_file(dir: &StateDir) -> Result<(PeerMap, Option<[u8; 32]>), StorageError> {
    let Some(bytes) = dir.read_file(TRUST_STORE_FILENAME, MAX_TRUST_FILE_BYTES)? else {
        return Ok((BTreeMap::new(), None));
    };
    let digest = *blake3::hash(&bytes).as_bytes();
    let corrupt = |m: String| StorageError::TrustStore(format!("corrupt trust store: {m}"));
    let env: TrustFileEnvelope =
        ciborium::from_reader(bytes.as_slice()).map_err(|e| corrupt(e.to_string()))?;
    if env.schema_version != TRUST_STORE_SCHEMA_VERSION {
        return Err(corrupt(format!(
            "unsupported schema version {}",
            env.schema_version
        )));
    }
    if *blake3::hash(&env.payload_bytes).as_bytes() != env.payload_blake3 {
        return Err(corrupt("BLAKE3 integrity check failed".to_string()));
    }
    let payload: TrustFilePayload =
        ciborium::from_reader(env.payload_bytes.as_slice()).map_err(|e| corrupt(e.to_string()))?;
    if payload.peers.len() > MAX_TRUSTED_PEERS {
        return Err(corrupt("too many peer records".to_string()));
    }
    let mut peers = BTreeMap::new();
    for peer in payload.peers {
        if peers.insert(peer.device_id, peer).is_some() {
            return Err(corrupt("duplicate peer record".to_string()));
        }
    }
    Ok((peers, Some(digest)))
}

fn write_trust_file(
    dir: &StateDir,
    peers: &BTreeMap<DeviceId, TrustedPeer>,
) -> Result<[u8; 32], StorageError> {
    let payload = TrustFilePayload {
        schema_version: TRUST_STORE_SCHEMA_VERSION,
        peers: peers.values().cloned().collect(),
    };
    let mut payload_bytes = Vec::new();
    ciborium::into_writer(&payload, &mut payload_bytes)
        .map_err(|e| StorageError::TrustStore(format!("encode: {e}")))?;
    let env = TrustFileEnvelope {
        schema_version: TRUST_STORE_SCHEMA_VERSION,
        payload_blake3: *blake3::hash(&payload_bytes).as_bytes(),
        payload_bytes,
    };
    let mut encoded = Vec::new();
    ciborium::into_writer(&env, &mut encoded)
        .map_err(|e| StorageError::TrustStore(format!("encode: {e}")))?;
    dir.write_file_atomic(TRUST_STORE_FILENAME, &encoded, false)?;
    Ok(*blake3::hash(&encoded).as_bytes())
}

/// Handle-pinned application state directory that refuses symlinked / junctioned roots and
/// children, used for the trust store and persistent device identity keys.
#[derive(Debug, Clone)]
pub struct StateDir {
    path: PathBuf,
    dir: Arc<Dir>,
}

impl StateDir {
    /// Opens or creates `path` without following symlinks or NTFS reparse points.
    ///
    /// # Errors
    /// Returns [`StorageError`] if the path is unsafe or cannot be created.
    pub fn open_or_create(path: impl Into<PathBuf>) -> Result<Self, StorageError> {
        let path = path.into();
        let dir = open_or_create_verified_root_dir(&path)?;
        Ok(Self {
            path,
            dir: Arc::new(dir),
        })
    }

    /// Returns the directory path this handle was opened from.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Reads `name` if it exists, enforcing a `max_bytes` size bound.
    ///
    /// # Errors
    /// Returns [`StorageError`] if the child is a link/reparse point, oversized, or unreadable.
    pub fn read_file(&self, name: &str, max_bytes: u64) -> Result<Option<Vec<u8>>, StorageError> {
        if !self.dir.exists(name) {
            return Ok(None);
        }
        verify_child_not_reparse_or_symlink(&self.dir, name)?;
        let mut file = self.dir.open(name)?.into_std();
        let len = file.metadata()?.len();
        if len > max_bytes {
            return Err(StorageError::UnsafePath(format!(
                "state file '{name}' exceeds {max_bytes} bytes"
            )));
        }
        let mut bytes = Vec::with_capacity(usize::try_from(len).unwrap_or(0));
        Read::by_ref(&mut file)
            .take(max_bytes)
            .read_to_end(&mut bytes)?;
        Ok(Some(bytes))
    }

    /// Atomically writes `bytes` to `name`. When `private` is set, the file is created with
    /// owner-only permissions (`0600`) on Unix; on Windows the per-user profile ACLs apply.
    ///
    /// # Errors
    /// Returns [`StorageError`] on I/O failure or if `name` is a link/reparse point.
    pub fn write_file_atomic(
        &self,
        name: &str,
        bytes: &[u8],
        private: bool,
    ) -> Result<(), StorageError> {
        let tmp = format!("{name}.tmp");
        if !private {
            return atomic_write_and_replace(&self.dir, &tmp, name, bytes);
        }
        let mut opts = OpenOptions::new();
        opts.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use cap_std::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        if self.dir.exists(&tmp) {
            verify_child_not_reparse_or_symlink(&self.dir, &tmp)?;
            self.dir.remove_file(&tmp)?;
        }
        let mut file = self.dir.open_with(&tmp, &opts)?.into_std();
        file.write_all(bytes)?;
        file.sync_all()?;
        drop(file);
        if self.dir.exists(name) {
            verify_child_not_reparse_or_symlink(&self.dir, name)?;
        }
        self.dir.rename(&tmp, &self.dir, name)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(tag: &str) -> PathBuf {
        let unique = meshdrop_core::TransferId::new_random().unwrap_or_else(|e| panic!("rng: {e}"));
        std::env::temp_dir().join(format!("meshdrop-trust-{tag}-{unique}"))
    }

    #[test]
    fn trust_lifecycle_persists_across_reopen() {
        let path = temp_dir("lifecycle");
        let id = DeviceId::from_bytes([1u8; 32]);
        {
            let store = TrustStore::open(&path).unwrap_or_else(|e| panic!("open: {e}"));
            assert_eq!(store.trust_status(&id), TrustStatus::Unknown);
            store
                .trust_peer(id, "Phone", &["192.168.1.5:4242".to_string()])
                .unwrap_or_else(|e| panic!("trust: {e}"));
            assert_eq!(store.trust_status(&id), TrustStatus::Trusted);
        }
        let store = TrustStore::open(&path).unwrap_or_else(|e| panic!("reopen: {e}"));
        let peer = store.get(&id).unwrap_or_else(|| panic!("missing peer"));
        assert_eq!(peer.label, "Phone");
        assert_eq!(peer.address_hints, vec!["192.168.1.5:4242".to_string()]);
        assert!(store.revoke(&id).unwrap_or(false));
        assert_eq!(store.trust_status(&id), TrustStatus::Revoked);
        assert!(store.remove(&id).unwrap_or(false));
        assert_eq!(store.trust_status(&id), TrustStatus::Unknown);
        let _ = std::fs::remove_dir_all(&path);
    }

    #[test]
    fn cross_process_changes_hot_reload() {
        let path = temp_dir("reload");
        let a = TrustStore::open(&path).unwrap_or_else(|e| panic!("open a: {e}"));
        let b = TrustStore::open(&path).unwrap_or_else(|e| panic!("open b: {e}"));
        let id = DeviceId::from_bytes([2u8; 32]);
        a.trust_peer(id, "Laptop", &[])
            .unwrap_or_else(|e| panic!("trust: {e}"));
        assert_eq!(b.trust_status(&id), TrustStatus::Unknown);
        assert!(b.reload_if_changed().unwrap_or(false));
        assert_eq!(b.trust_status(&id), TrustStatus::Trusted);
        assert!(!b.reload_if_changed().unwrap_or(true));

        // A mutation through `b` merges with `a`'s on-disk write rather than overwriting it.
        let other = DeviceId::from_bytes([3u8; 32]);
        b.trust_peer(other, "Tablet", &[])
            .unwrap_or_else(|e| panic!("trust other: {e}"));
        assert!(a.reload_if_changed().unwrap_or(false));
        assert_eq!(a.list().len(), 2);
        let _ = std::fs::remove_dir_all(&path);
    }

    #[test]
    fn tampered_store_fails_closed() {
        let path = temp_dir("tamper");
        let store = TrustStore::open(&path).unwrap_or_else(|e| panic!("open: {e}"));
        store
            .trust_peer(DeviceId::from_bytes([4u8; 32]), "Peer", &[])
            .unwrap_or_else(|e| panic!("trust: {e}"));
        let file = path.join(TRUST_STORE_FILENAME);
        let mut bytes = std::fs::read(&file).unwrap_or_default();
        let last = bytes.len() - 1;
        bytes[last] ^= 0xFF;
        std::fs::write(&file, bytes).unwrap_or_else(|e| panic!("write: {e}"));
        assert!(TrustStore::open(&path).is_err());
        assert!(store.reload_if_changed().is_err());
        // The previous in-memory snapshot is preserved.
        assert_eq!(store.list().len(), 1);
        let _ = std::fs::remove_dir_all(&path);
    }

    #[test]
    fn find_resolves_labels_and_prefixes() {
        let store = TrustStore::in_memory();
        let a = DeviceId::from_bytes([0xAB; 32]);
        let b = DeviceId::from_bytes([0xCD; 32]);
        store
            .trust_peer(a, "Pixel", &["not-an-address".to_string()])
            .unwrap_or_else(|e| panic!("trust a: {e}"));
        store
            .trust_peer(b, "  ", &[])
            .unwrap_or_else(|e| panic!("trust b: {e}"));
        let found = |q: &str| store.find(q).ok().flatten().map(|p| p.device_id);
        assert_eq!(found("pixel"), Some(a));
        assert_eq!(found(&a.to_hex()), Some(a));
        assert_eq!(found("cdcdcdcd"), Some(b));
        assert_eq!(found("cdcd"), None);
        assert!(store.get(&a).is_some_and(|p| p.address_hints.is_empty()));
        assert!(store
            .get(&b)
            .is_some_and(|p| p.label.starts_with("device-")));
    }
}
