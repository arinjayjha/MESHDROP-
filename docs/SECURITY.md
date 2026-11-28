# MeshDrop Security Architecture

**Status:** Phase 1.6 (Hardening Complete; Ready for Phase 2)  
**Last Updated:** 2026-11-27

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
- **Session & DoS Hardening:** Bounded `JoinSet`, Tokio `Semaphore` (global `16`, per-peer `2`, pending handshakes `32` with `incoming.refuse()`), stage deadlines (`5s` TLS, `5s` `ClientHello`, `10s` control frame, `60s` approval), and bounded approval queue (`16`).
- **CSPRNG `TransferId`:** 128-bit `getrandom::fill`; never treated as proof of authorization on its own.
- **Protocol Path Policy:** Rejects traversal (`..`), Windows ADS (`:`), `< > : " | ? *`, UNC paths, drive letters, padded reserved device names (`CON .txt`), C0/C1 controls, bidi-override spoofing chars, and NFC/case collisions.

---

## 3. Designed Controls (Phase 2 — Not Yet Implemented)

- **Handle-Relative, No-Follow Storage Containment:** `openat` + `O_NOFOLLOW` on POSIX (`openat2` `RESOLVE_NO_SYMLINKS | RESOLVE_BENEATH` where available) and Win32 `CreateFileW` (`FILE_FLAG_OPEN_REPARSE_POINT`) + `FILE_ATTRIBUTE_REPARSE_POINT` checks on Windows NTFS to eliminate `canonicalize()`-then-write TOCTOU races ([`docs/SYSTEM_DESIGN.md`](SYSTEM_DESIGN.md)).
- **Phase 3 Identity (Planned):** Hardware-backed Android Keystore protection, QR pairing with ephemeral nonces, and revocable trust store.

---

## 4. Known Security Limitations (Phase 1.6)

- **Windows Key File ACLs:** `0600` is enforced on Unix; Windows relies on user-directory inherited ACLs.
- **Per-IP Unauthenticated Floods:** `AdmissionController` bounds pending TLS handshakes globally (`32`), without per-source-IP UDP rate-limiting yet.
- **OS-Level Symlink / Junction Enforcement:** Pending Phase 2 `meshdrop-storage` implementation.
