# ADR-0008: Phase 3 Persistent SPKI Identity and Dynamic Trust Store Architecture

- **Status:** Proposed (Architecture Design for Phase 3; **not** implemented in Phase 2.1)
- **Date:** 2026-11-29
- **Deciders:** MeshDrop Architecture & Security Engineering
- **Supersedes / Extends:** [ADR-0003](./ADR-0003-mtls-fingerprint-verification.md), [ADR-0004](./ADR-0004-session-hardening-and-transfer-id.md)

## 1. Context

Across Phases 1, 1.5, 1.6, 2, and 2.1, MeshDrop uses peer-pinned mutual TLS 1.3 (`rustls` + `quinn`) with self-signed leaf certificates and static verification configuration:

1. `DeviceId` is derived via `DeviceId::from_certificate_der(cert_der)` from the X.509 leaf certificate DER encoding.
2. CLI binaries generate ephemeral or explicit PEM keypairs via `keygen` and require explicit `--peer-fingerprint` / `--allowed-peer-fingerprint` pins at process startup.
3. Server and client verifiers bind a static `Option<DeviceId>` pin at endpoint bind time rather than querying a mutable, persisted trust database.

This model intentionally avoided premature identity/pairing persistence during Phases 1–2.1 so transport framing, resume state machines, storage durability, and memory backpressure could stabilize first. However, **Phase 3 (Device Identity, QR Pairing, Dynamic Trust Store, Discovery)** cannot operate cleanly on ephemeral full-certificate hashes and static endpoint pins because:

- **Certificate Rotation Breaks Identity:** Rotating a short-lived self-signed X.509 certificate (validity window refresh, SAN update, or hostname rename) changes the full certificate DER hash even when the underlying asymmetric private/public keypair did not change.
- **Mobile Keystore Reality:** Android Keystore hardware-backed keys (TEE / StrongBox) protect long-lived asymmetric private keys, whereas ephemeral X.509 wrapper certificates around those keys may be re-issued on OS update, app reinstall of wrapper metadata, or expiry renewal.
- **Interactive Pairing & Revocation:** QR / nearby pairing adds or revokes trusted devices at runtime without restarting QUIC listeners or rebuilding `Endpoint` state.

## 2. Decision

### 2.1 SPKI-Anchored `DeviceId` Derivation (Phase 3 Transition)

For Phase 3 persistent identities, canonical `DeviceId` derivation transitions from hashing full end-entity certificate DER bytes to hashing the RFC 5280 ASN.1 `SubjectPublicKeyInfo` (SPKI) DER bytes of the leaf public key:

```text
DeviceId = SHA-256(X509_EndEntity_Cert.tbs_certificate.subject_public_key_info_der)
```

Key architectural properties:

1. **Keypair-Bound, Metadata-Invariant:** Certificate serial numbers, `notBefore`/`notAfter` validity intervals, Subject/SAN fields, and X.509 extensions may rotate cleanly without altering `DeviceId` so long as the same asymmetric keypair signs the new certificate.
2. **Strict TLS Leaf Verification Still Enforced:** Switching `DeviceId` to `SHA-256(SPKI)` does **not** weaken certificate verification:
   - Custom `rustls` server/client certificate verifiers must still parse valid X.509 DER certificates, reject malformed encodings or unsupported curves/algorithms, enforce active TLS 1.3 signature verification (`verify_tls13_signature`), and match the extracted SPKI digest against expected peer trust entries.
3. **Explicit Transition Compatibility Rule (No Silent Dual-Meaning):**
   - Phase 1–2.1 `DeviceId::from_certificate_der` remains the active derivation throughout Phase 2.1 (`V1_0` / `V1_1`).
   - Phase 3 must explicitly distinguish SPKI-derived identities (either via coordinated Phase 3 cutover requiring explicit re-pairing or a distinct protocol capability/identity version marker). Implementations must **never** accept both full-cert hash and SPKI hash interchangeably for the same unversioned string without explicit migration context.

### 2.2 Persistent Keypair Storage Boundaries

Phase 3 device identity private keys will reside behind a platform-agnostic `IdentityProvider` / `KeySigner` abstraction:

- **Desktop / CLI:** Encrypted or keystore-protected PKCS#8 identity bundle loaded with restrictive OS permissions (`0600` on POSIX, owner-only ACLs on Windows), passing through ancestor symlink/NTFS-junction validation matching `meshdrop-storage::fs_safety`.
- **Android (Phase 4+ integration boundary):** Hardware-backed ECDSA P-256 signing key inside Android Keystore (preferring StrongBox when supported by device hardware), exposed to Rust via signing callback / `rustls::sign::SigningKey` adapter without ever exporting raw private key material into unencrypted heap buffers.
- **Ephemeral CLI Mode Preserved:** An explicit `--ephemeral` mode remains available for single-shot scripts, automated tests, and disposable transfers.

### 2.3 Dynamic `TrustStore` and `TrustedPeerVerifier`

Static `Option<DeviceId>` pinning in `meshdrop-transport::tls` will be superseded in Phase 3 by a dynamic trust lookup interface consulted live per TLS handshake:

```text
rustls Server/Client Verifier  --->  Arc<dyn TrustResolver>  --->  Persisted TrustStore
                                                                    ├── Trusted { device_id, spki_sha256, label, paired_at_ms }
                                                                    ├── Blocked / Revoked { revoked_at_ms }
                                                                    └── Ephemeral Pairing Session (short-lived QR token / SAS)
```

Required operational semantics:

1. **Zero-Restart Hot Reload:** Newly paired devices become trusted immediately for incoming QUIC/TLS connections, and revoked/unpaired devices are rejected on the very next handshake without rebinding `MeshDropServer` or `MeshDropClient`.
2. **Mid-Transfer Enforcement:** Before accepting any new `TransferOffer` or `TransferResumeRequest` on an already-open QUIC connection, the control handler re-queries `TrustResolver` so a peer revoked between connections or between multi-transfer sessions on a long-lived connection cannot initiate transfers.
3. **Atomic Store Durability:** Trust records persist atomically using the same write-temp -> fsync -> atomic-replace -> parent-sync discipline and tamper detection already proven in `meshdrop-storage`, rejecting symlink/reparse directories.
4. **Handshake Time-Bounded Lookup:** `TrustResolver::is_trusted(device_id, handshake_ctx)` executes strictly in-memory via snapshot/lock-free `Arc` or fast read lock (updated asynchronously upon disk mutations) so TLS handshake callbacks never block Quinn/Tokio worker threads on disk I/O.

### 2.4 QR Pairing Security Invariants (Design Target)

When Phase 3 introduces QR / manual-code bootstrapping:

1. **Out-of-Band Integrity:** QR payloads must carry `(protocol_version, device_id_spki, one_time_pairing_secret, expiry_unix_ms, optional_endpoint_hints)`.
2. **Untrusted Network Hints:** IP addresses/ports embedded in a QR code are discovery hints only; trust comes solely from verifying TLS 1.3 leaf public key -> `SHA-256(SPKI) == device_id_spki` **and** authenticating ownership of `one_time_pairing_secret` over the authenticated TLS channel.
3. **Anti-Replay & Short TTL:** Pairing tokens must carry constant-time MAC/comparison checks, single-use invalidation upon acceptance, and bounded TTL (default ≤ 120 seconds) before cleanup.

### 2.5 Impact on Existing Phase 2 / 2.1 Storage State (`manifest.cbor`, `.chunks.idx`, `SenderTransferRecord`)

Transitioning from Phase 2.1 (`from_certificate_der`) to Phase 3 (`from_spki_der`) affects persisted transfer state keyed by peer `DeviceId`:

1. **`manifest.cbor` & `.chunks.idx` Binding:**
   - Staging manifests bind `peer_device_id: DeviceId` and `chunks.idx` per-entry authentication MACs bind `(transfer_id, canonical_offer_digest, file_id, chunk_index, blake3)`.
   - Therefore, any in-flight paused staging transfer created under Phase 2.1 `from_certificate_der` `DeviceId` will **fail peer verification (`IdentityMismatch` / `ResumeMismatch`)** if resumed after upgrading an endpoint from a full-cert `DeviceId` to an SPKI `DeviceId`.
2. **Sender Resume State (`<tid>.sender.cbor`):**
   - `SenderTransferRecord` binds `receiver_device_id: DeviceId`. Changing the receiver's `DeviceId` scheme without completing paused transfers first invalidates cached resume records (`--peer-fingerprint` / PIN mismatch).
3. **Required Phase 3 Rollout Hygiene:**
   - Document clearly in Phase 3 release notes that paused ephemeral Phase 2/2.1 staging transfers should complete, be cancelled cleanly, or expire via `cleanup_stale_transfers()` before migrating devices to Phase 3 persistent SPKI identities.
   - Because `chunks.idx` MACs and `manifest.cbor` checksums fail closed on mismatched identity, silent cross-identity resume or corruption cannot occur.

## 3. Alternatives Considered

1. **Keep Full-Certificate DER Hash Permanently (`from_certificate_der`):**
   - *Rejected:* Forces either permanent unexpiring X.509 certificates (bad cryptographic hygiene, breaks when wrapper metadata updates) or mandatory manual re-pairing on every certificate renewal.
2. **Embed Static Trust Lists at Server Bind Time Without Dynamic Resolver:**
   - *Rejected:* Requires tearing down QUIC listeners on every QR pair or unpair event, dropping unrelated active transfers.
3. **Derive `DeviceId` Purely From Self-Reported Device Name or MAC Address:**
   - *Rejected:* Spoofable and collides; cryptographic SPKI binding is mandatory.

## 4. Implementation Boundaries (Phase 2.1 Verification)

This ADR records the frozen **design decision** only. **Zero Phase 3 features** (QR code encoding, mDNS/NSD discovery, `TrustStore` runtime persistence, or SPKI migration code) are implemented in Phase 2.1. Current runtime behavior continues using Phase 2.1 mTLS certificate fingerprints until Phase 3 is explicitly approved.
