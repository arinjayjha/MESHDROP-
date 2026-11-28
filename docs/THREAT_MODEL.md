# MeshDrop Threat Model

**Status:** Phase 1.6  
**Last Updated:** 2026-11-27

---

## 1. Trust Boundaries

1. **Boundary 1 (Network — Implemented):** All UDP/QUIC frames are untrusted until TLS 1.3 mTLS, `SessionLimits` deadlines, `FrameCodec` bounds, CBOR decoding, capability negotiation, and `Transfer` binding checks succeed.
2. **Boundary 2 (Interactive Approval — Implemented):** Stale user input after approval timeouts cannot leak threads or approve/reject subsequent sessions (`ApprovalBroker` `request_id` tagging).
3. **Boundary 3 (Filesystem — Designed for Phase 2):** Protocol validation (`meshdrop-core`) + handle-relative `O_NOFOLLOW` / `FILE_FLAG_OPEN_REPARSE_POINT` containment (`meshdrop-storage`).
4. **Boundary 4 (FFI — Planned for Phase 4):** Kotlin/Rust boundary (`meshdrop-ffi`).

---

## 2. Threat Scenarios & Mitigations (STRIDE)

| Threat | Category | Mitigation & Status |
| :--- | :--- | :--- |
| **Detached blocking stdin leaks / stale approval cross-talk** | DoS / EoP | **Implemented & Tested (1.6):** Single-reader `ApprovalBroker` with monotonic `request_id` discarding expired input and RAII `PendingApprovalGuard`. |
| **Bypassing server session limits via low-level API** | DoS | **Implemented & Tested (1.6):** Raw server acceptors made private; `MeshDropServer::serve()` and `accept_managed()` both enforce `AdmissionController` + `SessionLimits`. |
| **Cross-language offer digest mismatch / resume confusion** | Tampering | **Implemented & Tested (1.6):** `MDCO-v1` deterministic binary preimage + BLAKE3 digest with golden vector (`135` bytes). |
| **Capability downgrade / incompatible feature confusion** | Spoofing / Tampering | **Implemented & Tested (1.6):** Explicit `PeerCapabilities` in both `ClientHello` & `ServerHello` with dual-side `negotiate_capabilities()` verification. |
| **Illegal transfer state transitions** | Tampering | **Implemented & Tested (1.6):** Pure `Transfer` state machine enforcing legal role/state transitions and `(DeviceId, TransferId, offer_digest)` binding. |
| **Slow-loris / flood / predictable TransferId / unsafe auto-accept / ADS paths** | DoS / Spoofing / Tampering | **Implemented & Tested (1.5):** `AdmissionController`, `SessionLimits`, `getrandom` `TransferId`, pinned `--auto-accept`, and portable path checks. |
| **TOCTOU symlink/junction escape between check and write** | Tampering / EoP | **Designed (Phase 2 — Not Yet Implemented):** Handle-relative `openat(O_NOFOLLOW)` / Win32 `FILE_FLAG_OPEN_REPARSE_POINT` containment. |
| **Windows Defender lock / partial manifest corruption** | Availability / Integrity | **Designed (Phase 2 — Not Yet Implemented):** `payload_blake3`-verified `manifest.cbor` + `ReplaceFileW`/`MoveFileExW` sharing-violation retries. |
