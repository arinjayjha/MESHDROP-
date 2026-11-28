# MeshDrop Threat Model

**Status:** Phase 2 Complete  
**Last Updated:** 2026-11-28

---

## 1. Trust Boundaries

1. **Boundary 1 (Network — Implemented):** All UDP/QUIC frames (control CBOR and binary `MDF1`/`MDC1`/`MDE1` data streams) are untrusted until TLS 1.3 mTLS, `SessionLimits` deadlines, pre-allocation frame bounds, capability negotiation, chunk/whole-file BLAKE3, and `Transfer` binding checks succeed.
2. **Boundary 2 (Interactive Approval — Implemented):** Stale user input after approval timeouts cannot leak threads or approve/reject subsequent sessions (`ApprovalBroker` `request_id` tagging).
3. **Boundary 3 (Filesystem — Implemented in Phase 2):** Protocol validation (`meshdrop-core`) + handle-relative `cap-std` containment, Windows `FILE_FLAG_OPEN_REPARSE_POINT` NTFS junction rejection, `fs4` `manifest.lock`, and non-overwriting atomic commits (`meshdrop-storage`).
4. **Boundary 4 (FFI — Planned for Phase 4):** Kotlin/Rust boundary (`meshdrop-ffi`).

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
| **TOCTOU symlink/junction escape between check and write** | Tampering / EoP | **Implemented & Tested (Phase 2):** Handle-relative `cap-std::fs::Dir` operations + `FILE_FLAG_OPEN_REPARSE_POINT` check on Windows (tested with NTFS `mklink /J` junctions). |
| **Corrupted chunks, truncated streams, bitmap OOM bombs, or silent overwrite** | Tampering / DoS / Integrity | **Implemented & Tested (Phase 2):** Pre-allocation frame/bitmap caps (`1 MiB` bitmap / `2 MiB` manifest), per-chunk + whole-file BLAKE3 verification, adversarial wire fault tests, and atomic non-overwriting `hard_link`/`create_new` commit. |
| **Windows Defender lock / partial manifest corruption / disk exhaustion** | Availability / Integrity | **Implemented & Tested (Phase 2):** `payload_blake3`-verified `manifest.cbor` + Windows sharing-violation retries, staging quotas, preflight free-space checks (`fs4`), and 7-point `FaultPoint` crash recovery tests. |
