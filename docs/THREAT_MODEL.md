# MeshDrop Threat Model

**Status:** Phases 3–7 Implemented  
**Last Updated:** 2026-12-04

---

## 1. Trust Boundaries

1. **Boundary 1 (Network — Implemented):** All UDP/QUIC frames (control CBOR and binary `MDF1`/`MDC1`/`MDE1` data streams) are untrusted until TLS 1.3 mTLS, `SessionLimits` deadlines, pre-allocation frame bounds, capability negotiation, chunk/whole-file BLAKE3, and `Transfer` binding checks succeed.
2. **Boundary 2 (Interactive Approval — Implemented):** Stale user input after approval timeouts cannot leak threads or approve/reject subsequent sessions (`ApprovalBroker` `request_id` tagging).
3. **Boundary 3 (Filesystem — Implemented in Phase 2):** Protocol validation (`meshdrop-core`) + handle-relative `cap-std` containment, Windows `FILE_FLAG_OPEN_REPARSE_POINT` NTFS junction rejection, `fs4` `manifest.lock`, and non-overwriting atomic commits (`meshdrop-storage`).
4. **Boundary 4 (FFI — Implemented in Phase 4):** Kotlin/Rust boundary (`meshdrop-ffi`). Rust re-validates every argument, and Kotlin never makes trust decisions.
5. **Boundary 5 (Android OS — Implemented in Phases 4–6):** Other apps, shared storage, notifications, backups and the LAN multicast domain (mDNS). See SECURITY.md §3b.

---

## 2. Threat Scenarios & Mitigations (STRIDE)

| Threat | Category | Mitigation & Status |
| :--- | :--- | :--- |
| **Detached blocking stdin leaks / stale approval cross-talk** | DoS / EoP | **Implemented & Tested (1.6):** Single-reader `ApprovalBroker` with monotonic `request_id` discarding expired input and RAII `PendingApprovalGuard`. |
| **Bypassing server session limits via low-level API** | DoS | **Implemented & Tested (1.6):** Raw server acceptors made private; `MeshDropServer::serve()`, `serve_transfers()`, and `accept_managed()` enforce `AdmissionController` + `SessionLimits`. |
| **Cross-language offer digest mismatch / resume confusion** | Tampering | **Implemented & Tested (1.6–2):** `MDCO-v1` deterministic binary preimage + BLAKE3 digest with golden vector (`135` bytes), bound into `manifest.cbor` and `SenderStateStore`. |
| **Capability downgrade / incompatible feature confusion** | Spoofing / Tampering | **Implemented & Tested (1.6–2):** Explicit `PeerCapabilities` negotiation (`1.0` & `1.1`) verified by both peers. |
| **Illegal transfer state transitions** | Tampering | **Implemented & Tested (1.6–2):** Pure `Transfer` state machine enforcing legal transitions and `(DeviceId, TransferId, offer_digest)` binding. |
| **Slow-loris / flood / predictable TransferId / unsafe auto-accept / ADS paths** | DoS / Spoofing / Tampering | **Implemented & Tested (1.5–2):** `AdmissionController`, `SessionLimits`, `getrandom` `TransferId`, pinned `--auto-accept`, and portable path checks. |
| **TOCTOU symlink/junction escape between check and write** | Tampering / EoP | **Implemented & Tested (Phase 2–2.1):** Handle-relative `cap-std::fs::Dir` operations + ancestor dangling-symlink/reparse walk + `FILE_FLAG_OPEN_REPARSE_POINT` check on Windows (tested on both `StorageManager` and `SenderStateStore` with NTFS `mklink /J` junctions). |
| **Corrupted chunks, truncated streams, bitmap OOM bombs, or silent overwrite** | Tampering / DoS / Integrity | **Implemented & Tested (Phase 2–2.1):** Pre-allocation frame/bitmap caps (`1 MiB` bitmap / `2 MiB` manifest), MAC-authenticated `.chunks.idx` sidecar (`49 B`/chunk), per-chunk + whole-file BLAKE3 verification, malformed control validation (`TransferResumeRequest`, `TransferProgress`), atomic non-overwriting `hard_link`/`create_new` commit (`<= 255` UTF-8 byte candidates), and ordered cancel handshake (`QUIC_RESET_CANCELLED`). |
| **Unpaired / revoked device connects or keeps transferring on an open connection** | Spoofing / EoP | **Implemented & Tested (Phase 3):** `PeerPolicy::Trusted` rejects at TLS handshake; `ensure_peer_admitted()` re-checks before every offer/resume and after approval (`trusted_policy_admits_paired_peers_and_hot_revokes`, `cli_qr_pairing_trusted_send_and_revocation`). |
| **Pairing MITM, invite replay, proof relay, or brute force** | Spoofing / Tampering | **Implemented & Tested (Phase 3):** Joiner pins host SPKI from the QR code; proofs bind both identities + TLS exporter; single-use 256-bit secret, 120 s TTL, burned after 3 failures (`wrong_secret_is_rejected_and_burns_invite_after_three_attempts`, `joiner_refuses_impostor_host_and_expired_invites`). |
| **Trust database tampering or corruption** | Tampering | **Implemented & Tested (Phase 3):** BLAKE3 envelope + atomic replace; tampered stores fail closed, keeping the last valid in-memory snapshot (`tampered_store_fails_closed`). |
| **Slow-loris `Ping`/`Pong` keepalive stalls, unapproved-offer slot starvation, global RAM blowup, or TOCTOU quota race** | DoS / Availability | **Implemented & Tested (Phase 2.1):** Payload-only `transfer_inactivity_timeout` (`Ping`/`Pong` never extend), isolated `max_pending_approvals` (`8`) vs `max_active_transfers` (`4`), shared global `ChunkBufferBudget` (`32 MiB` RAII leases) + bounded `quinn` windows (`4 MiB`/`16 MiB`), atomic `QuotaCoordinator` + `PendingQuotaGuard`, and crash-resumable multi-file `finalize_transfer()` with pre-commit intent (`CommitState::Verifying`/`Committing`). |
| **Spoofed mDNS advert redirects a transfer** | Spoofing | **Mitigated (Phase 5):** discovery only supplies address hints. TLS pins the paired SPKI identity on every connection, so the worst case is a failed attempt. |
| **LAN observer learns device name / id from mDNS** | Information disclosure | **Accepted with control (Phase 5):** nothing is advertised unless receiving is on, and *Visible on the network* disables advertising. |
| **Identity cloned via backup / device transfer** | Spoofing | **Mitigated (Phase 4):** `allowBackup=false` and data-extraction rules exclude every domain. |
| **Malicious file names from the picker or the peer** | Tampering | **Mitigated (Phases 2/4):** sender-side sanitization in `FileStager`; receiver-side protocol path policy and handle-relative storage; publishing only through MediaStore. |
| **Disk exhaustion by large offers** | DoS | **Mitigated (Phase 6):** offers that exceed free space (plus a 256 MiB reserve) are declined automatically with a reason, even when auto-accept is on. The engine's staging quotas still apply. |
| **Notification action spoofing by other apps** | EoP | **Mitigated (Phase 5):** immutable `PendingIntent`s and a non-exported receiver. Actions only resolve offers still pending in the engine. |
