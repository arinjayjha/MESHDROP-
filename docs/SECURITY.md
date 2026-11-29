# MeshDrop Security Architecture

**Status:** Phase 2.1 Stabilized (Hardened Transport, Data Plane, Storage Engine & Resource Isolation Implemented)  
**Last Updated:** 2026-11-29

---

## 1. Security Principles

1. **Zero Custom Cryptography:** All encryption, authentication, randomness, and hashing use `rustls` (TLS 1.3 via `ring`), `getrandom` (OS CSPRNG), `rcgen`, and `blake3`.
2. **Untrusted Network by Default:** Every QUIC packet, frame header, CBOR payload, capability advertisement, and relative path is treated as untrusted and validated strictly.
3. **Safe-by-Default Orchestration:** `MeshDropServer` enforces `AdmissionController` and `SessionLimits` across **all** public server APIs (`serve()` and `accept_managed()`); raw unguarded server acceptors are crate-private.
4. **Explicit Consent & Safe Auto-Accept:** Unattended `--auto-accept` in `meshdrop-cli receive` is strictly rejected unless `--allowed-peer-fingerprint` is pinned. Interactive approvals run through a single-reader `ApprovalBroker` with monotonic `request_id` tagging so stale input can never affect another session.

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
- **Phase 3 Identity (Architecture Frozen — [ADR-0008](decisions/ADR-0008-phase3-identity-spki-and-dynamic-trust-store.md)):** SPKI-anchored `DeviceId` migration specification, hardware-backed Android Keystore target boundary, QR pairing with ephemeral nonces, and hot-reloadable dynamic `TrustStore` (planned for Phase 3; not implemented in Phase 2.1).

---

## 4. Known Security Limitations (Post-Phase 2)

- **Windows Key File ACLs:** `0600` is enforced on Unix; Windows relies on user-directory inherited ACLs.
- **Per-IP Unauthenticated Floods:** `AdmissionController` bounds pending TLS handshakes globally (`32`), without per-source-IP UDP rate-limiting yet.
- **Linux/Android Symlink Paths at Runtime:** Compile-time and architectural guarantees (`cap-std` + `openat`/`O_NOFOLLOW`) are ready, with Windows NTFS junctions empirically tested here; physical Android/Linux storage tests run during Phases 4–7.
