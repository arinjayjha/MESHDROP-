# ADR-0006: Deterministic Offer Digest (MDCO-v1), Capability Model, Safe Orchestration, and Storage Safety

**Date:** 2026-11-27  
**Status:** Accepted  
**Phase:** Phase 1.6

---

## Context

Phase 1.6 resolved six remaining P0 prerequisites before Phase 2 file-transfer implementation:
1. Interactive approval cancellation leaked blocking `spawn_blocking` tasks on timeouts.
2. Low-level `MeshDropServer::accept()` allowed callers to bypass `AdmissionController`.
3. "Canonical CBOR" did not specify cross-language byte-for-byte digest determinism across Rust, Kotlin, and Swift.
4. `ServerHello` lacked explicit capability advertisement and intersection.
5. `TransferState` lacked enforced legal transitions and aggregate identity binding.
6. `canonicalize()`-then-write storage plans needed handle-relative TOCTOU protection and explicit Windows NTFS replacement mechanics.

## Decisions

1. **Single-Reader `ApprovalBroker` (`meshdrop-cli`):** One dedicated process-wide input thread paired with a bounded queue (`16`) and monotonic `request_id` tags ensures expired/cancelled prompts never leak threads or apply stale input to subsequent transfers.
2. **Managed-Only Server Public API (`meshdrop-transport`):** Removed public raw server `accept` / `handle_receiver_offer` methods; all public server entry points (`MeshDropServer::serve`, `MeshDropServer::accept_managed` -> `ManagedPeerSession`) enforce `AdmissionController` permits and `SessionLimits`.
3. **Deterministic Binary Offer Preimage `MDCO-v1` (`meshdrop-core`):** Chosen over generic CBOR canonicalization because fixed big-endian integers, explicit `0x00`/`0x01` presence tags, Unicode NFC normalization, sorted file arrays, and domain separation (`"MESHDROP-OFFER-V1\0"`) are trivial to replicate identically across Rust, Kotlin, and Swift.
4. **Explicit Capability Intersection (`meshdrop-core` / `meshdrop-protocol`):** `ClientHello` and `ServerHello` carry typed `PeerCapabilities` and `NegotiatedCapabilities`, verified independently by both peers.
5. **Core `Transfer` State Machine (`meshdrop-core`):** Pure aggregate enforcing legal transitions, role constraints, terminal states, recoverable failures, and `(DeviceId, TransferId, offer_digest)` binding.
6. **Handle-Relative / No-Follow Storage Contract (`SYSTEM_DESIGN.md`):** Phase 2 `meshdrop-storage` will use `openat`/`O_NOFOLLOW` on POSIX and `FILE_FLAG_OPEN_REPARSE_POINT` + `MoveFileExW`/`ReplaceFileW` retries on Windows NTFS.

## Consequences

- Cross-language interoperability has a concrete golden byte vector (`135` bytes, BLAKE3 `a2b6867571c3e0d812d34b33f964c832b8ff24e6399d1851caaa25d0d2742a3a`).
- No downstream caller of `MeshDropServer` can accidentally bypass session admission or timeout protections.
- Phase 2 can proceed directly into `meshdrop-storage` and unidirectional data-stream implementation against frozen interfaces.
