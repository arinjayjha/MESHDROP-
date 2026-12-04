# MeshDrop Security Architecture

**Status:** Phases 3–7 Implemented (SPKI Identity, Pairing, Trust Store, Android App & Discovery)  
**Last Updated:** 2026-12-04

---

## 1. Security Principles

1. **Zero Custom Cryptography:** All encryption, authentication, randomness, and hashing use `rustls` (TLS 1.3 via `ring`), `getrandom` (OS CSPRNG), `rcgen`, and `blake3`.
2. **Untrusted Network by Default:** Every QUIC packet, frame header, CBOR payload, capability advertisement, and relative path is treated as untrusted and validated strictly.
3. **Safe-by-Default Orchestration:** `MeshDropServer` enforces `AdmissionController` and `SessionLimits` across **all** public server APIs (`serve()` and `accept_managed()`); raw unguarded server acceptors are crate-private.
4. **Explicit Consent & Safe Auto-Accept:** Unattended `--auto-accept` in `meshdrop-cli receive` is strictly rejected unless the peer is pinned (`--allowed-peer-fingerprint`) or the receiver runs in paired-devices-only profile mode. Interactive approvals run through a single-reader `ApprovalBroker` with monotonic `request_id` tagging so stale input can never affect another session.

---

## 2. Implemented Controls (Phase 1–1.6)

- **Transport (TLS 1.3 mTLS, ALPN `meshdrop/1`):** `PinnedServerCertVerifier` and `MeshDropClientCertVerifier` disable TLS 1.2, require client certificates, and verify TLS 1.3 `CertificateVerify` signatures + BLAKE3 certificate fingerprints.
- **Identity & Capability Binding:**
  - `ClientHello.device.device_id` and `TransferOffer.sender_device_id` must match the authenticated TLS peer `DeviceId`.
  - Both peers independently compute `negotiate_capabilities()` and `canonical_offer_digest` (`MDCO-v1`); `Transfer::verify_binding()` binds state transitions to `(peer_device_id, transfer_id, offer_digest)`.
- **Session & DoS Hardening:** Bounded `JoinSet`, isolated Tokio `Semaphore` tiers (`max_concurrent_sessions = 16`, `max_sessions_per_peer = 2`, `max_pending_handshakes = 32` with `incoming.refuse()`, `max_pending_approvals = 8` acquired before interactive/policy `approve()`, and `max_active_transfers = 4` acquired strictly after approval), stage deadlines (`5s` TLS, `5s` `ClientHello`, `10s` control frame, `60s` approval), payload-only transfer inactivity clock (`30s`, immune to `Ping`/`Pong`), and bounded CLI approval queue (`16`).
- **CSPRNG `TransferId`:** 128-bit `getrandom::fill`; never treated as proof of authorization on its own.
- **Protocol Path Policy:** Rejects traversal (`..`), Windows ADS (`:`), `< > : " | ? *`, UNC paths, drive letters, padded reserved device names (`CON .txt`), C0/C1 controls, bidi-override spoofing chars, and NFC/case collisions.

---

## 3. Implemented Phase 2 Storage & Data-Plane Controls

- **Handle-Relative, No-Follow Storage Containment (`meshdrop-storage`):**
  - Uses `cap-std` (`openat2` `RESOLVE_NO_SYMLINKS | RESOLVE_BENEATH` / `openat` `O_NOFOLLOW` on POSIX; handle-relative traversal on Windows) plus explicit `FILE_FLAG_OPEN_REPARSE_POINT` handle verification (`FILE_ATTRIBUTE_REPARSE_POINT == 0`) on Windows NTFS so neither `dest_root` nor `.meshdrop-staging` nor destination targets can be redirected via symlinks or junctions while keeping `#![forbid(unsafe_code)]` workspace-wide.
- **Tamper-Evident Manifests, Positional `.chunks.idx` Sidecars, Atomic Quotas & Source Verification:** `manifest.cbor` (`schema_version: 2`) verifies `payload_blake3` and `MDCO-v1` `canonical_offer_digest`, locks transfers via `fs4::FileExt::try_lock`, delegates per-chunk digests to `MDCI v1` positional `.chunks.idx` files (`49`-byte entries keyed by `(transfer_id, canonical_offer_digest, file_id, chunk_index, blake3)` MAC), prevents TOCTOU quota double-spend via atomic `QuotaCoordinator` + `PendingQuotaGuard`, and re-hashes every claimed chunk against `.chunks.idx` on resume before trusting partial state. On sender resume, `SenderStateStore` pins `state_dir` via handle-relative reparse validation (`Arc<Dir>`) and `verify_sender_sources_unchanged` streams source files cleanly (64 KiB buffer) before sending missing chunks.
- **Pre-Allocation Stream & Global Memory Bounds (`meshdrop-protocol` / `meshdrop-transport`):** Validates `FileStreamHeader` (`MDF1`), `ChunkFrameHeader` (`MDC1`), `StreamTrailer` (`MDE1`), `ChunkGeometry`, `payload_len <= chunk_size`, all `ControlMessage` types (`TransferResumeRequest`, `TransferProgress`, `TransferResumeResponse`), monotonic chunks, whole-file BLAKE3 before transactional `finalize_transfer()` commit, payload-only inactivity deadlines (`30s`), bounded QUIC flow-control windows (`4 MiB` stream / `16 MiB` connection), and global RAII `ChunkBufferBudget` (`32 MiB`) across concurrent transfers and actor queues.

## 3a. Implemented Phase 3 Identity & Pairing Controls ([ADR-0008](decisions/ADR-0008-phase3-identity-spki-and-dynamic-trust-store.md))

- **SPKI identity:** `DeviceId` is a domain-separated BLAKE3 derivation over the leaf `SubjectPublicKeyInfo`, parsed with a full X.509 parser; certificates can be re-issued without identity change. ALPN `meshdrop/2` prevents silent mixing with legacy certificate-hash ids.
- **Persistent key:** `device-key.pem` (ECDSA P-256 PKCS#8) lives in a `StateDir` that refuses symlinked/junctioned roots and children; written atomically with `0600` on Unix.
- **Dynamic trust:** `PeerPolicy::Trusted` consults the in-memory `TrustStore` snapshot on every TLS handshake (no I/O inside handshake callbacks) and again before each offer/resume and after interactive approval, so revocation takes effect immediately on new handshakes and on already-open connections. The trust file is BLAKE3-enveloped and fails closed when tampered (the last good snapshot is kept in memory).
- **Pairing:** separate ALPN (`meshdrop-pair/1`) so pairing connections can never carry transfers; 256-bit single-use secrets with 120 s default TTL; proofs bind role, both identities, and a TLS exporter value (no relay/reflection); constant-time comparison; invite burned after 3 bad proofs; the joiner pins the host key from the QR code, so address hints cannot redirect trust.

## 3b. Implemented Phase 4–6 Android, FFI & Discovery Controls ([ADR-0009](decisions/ADR-0009-android-app-ffi-and-platform-integration.md))

- **FFI boundary:** every value crossing UniFFI is re-validated in Rust (device ids, invite URIs, IPs, addresses, names, paths). Errors become typed `MeshDropException`s and are never panics. Callbacks only report; all authorization decisions stay in the engine. `meshdrop-ffi` has no hand-written `unsafe`.
- **Paired-only receiving:** the Android receiver always runs `PeerPolicy::Trusted`, so unknown devices fail the TLS handshake before any offer is parsed. Every offer needs a decision. Auto-accept is opt-in, limited to paired peers and still subject to the low-storage check.
- **Key confinement:** the device key and trust store live in app-private `filesDir`, which the Android sandbox isolates and file-based encryption protects at rest. `allowBackup=false` plus `data_extraction_rules.xml` exclude every domain from cloud backup and device-to-device transfer, so the identity can't be cloned.
- **Storage hygiene:** picked documents are copied into private staging under sanitized, collision-free names, and only those copies are sent. Received files reach shared storage only through MediaStore `Downloads/MeshDrop` (`IS_PENDING` until fully written). The app requests no broad storage permission.
- **Discovery is untrusted:** mDNS results are hints only, and TLS pins identity on every connection. Advertising can be disabled (*Visible on the network*). Nothing is advertised unless receiving is switched on.
- **Notification actions:** `PendingIntent`s are `FLAG_IMMUTABLE`. The offer receiver is not exported, and an action resolves only to an offer still pending in the engine.

---

## 4. Known Security Limitations

- **Key at-rest protection:** `0600` is enforced on Unix, and Windows relies on per-user profile (`%APPDATA%`) ACLs. On Android the key is protected by the app sandbox and file-based encryption, *not* by a hardware-backed Android Keystore key: rustls needs the raw key bytes. Wrapping the key file with a Keystore AES key is future hardening (Phase 9).
- **mDNS metadata exposure:** while receiving with advertising on, the device name and id are visible to anyone on the LAN.
- **No on-device instrumented security tests yet:** Android sandbox, backup exclusion and MediaStore behaviour are covered by configuration and review. The Room DAO instrumented tests exist but need a device or emulator to run.
- **Pairing endpoint is sequential:** a LAN attacker can occupy the single pairing slot for up to 10 s per attempt (availability only; it cannot pair without the secret).
- **Per-IP Unauthenticated Floods:** `AdmissionController` bounds pending TLS handshakes globally (`32`), without per-source-IP UDP rate-limiting yet.
- **Linux/Android Symlink Paths at Runtime:** Compile-time and architectural guarantees (`cap-std` + `openat`/`O_NOFOLLOW`) are in place. Windows NTFS junctions are tested empirically, and the Linux path is exercised by the Ubuntu CI job. On Android, the engine only writes inside app-private directories that other apps cannot plant links in.

---

## 5. Security Test Matrix (Phase 7)

| Property | Automated evidence |
|---|---|
| Unknown device refused at TLS | `pairing_integration::trusted_policy_admits_paired_peers_and_hot_revokes`, `node_e2e` step 4 |
| Revocation applies to open connections | `trusted_policy_admits_paired_peers_and_hot_revokes`, `cli_qr_pairing_trusted_send_and_revocation`, `node_e2e` |
| Pairing secret brute force / replay / impostor host / expiry | `wrong_secret_is_rejected_and_burns_invite_after_three_attempts`, `joiner_refuses_impostor_host_and_expired_invites` |
| Proof binding (role, ids, channel, secret) | `meshdrop-core::pairing` unit tests |
| Trust store tamper fails closed | `tampered_store_fails_closed` |
| Path traversal / reserved names / junction escape | `meshdrop-core` path tests, `storage_tests` (incl. NTFS junctions) |
| Chunk / stream corruption, OOM bombs | `transfer_integration` adversarial wire faults, protocol framing tests |
| DoS: floods, slow-loris, pending-approval starvation, memory budget | `quic_integration` flood/admission tests, Phase 2.1 stabilization matrix |
| Android file-name sanitization and low-storage policy | `:data` `StorageRulesTest` (JVM) |
| Dependency advisories | `cargo audit --deny warnings` (CI `rust.yml`) |
