# Changelog

All notable changes to MeshDrop will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added / Hardened (Phase 1.6 — 2026-11-27)
- `meshdrop-cli`: Replaced per-offer `spawn_blocking` stdin reads with process-wide single-reader `ApprovalBroker` (`approval.rs`) keyed by monotonic `request_id` with bounded queue (`16`), stale-input discard, and RAII cleanup; eliminated UDP port-probe race in `cli_e2e.rs` via `127.0.0.1:0` stdout port discovery.
- `meshdrop-transport`: Removed unguarded public server accept/handle methods so all public server orchestration (`MeshDropServer::serve`, `accept_managed` -> `ManagedPeerSession`) enforces `AdmissionController` and `SessionLimits`; integrated explicit capability negotiation verification and `Transfer` state transitions.
- `meshdrop-core` & `meshdrop-protocol`: Implemented `MDCO-v1` deterministic cross-language offer preimage & BLAKE3 digest with golden vector; implemented `PeerCapabilities`, `NegotiatedCapabilities`, `negotiate_capabilities()`, `ClientHello`/`ServerHello` capability fields, and pure `Transfer` aggregate state machine (`meshdrop-core::state`).
- Documentation: Finalized handle-relative `O_NOFOLLOW` / `FILE_FLAG_OPEN_REPARSE_POINT` TOCTOU prevention, Windows NTFS `ReplaceFileW`/`MoveFileExW` replacement strategy, aggregate resource limit contracts, `ADR-0006`, and updated all docs (`53/53` tests passing).

### Added / Hardened (Phase 1.5 — 2026-11-27)
- Session deadlines, bounded `AdmissionController`, CSPRNG `TransferId`, portable/Windows filename & collision validation, pinned `--auto-accept` enforcement, 64 KiB streaming metadata hashing, and Phase 2 protocol/storage blueprints.

### Added (Phase 1 — 2026-11-27)
- `meshdrop-core`, `meshdrop-protocol`, `meshdrop-transport`, `meshdrop-cli` Phase 1 networking foundation and `phase1_benchmark` baseline (`docs/PERFORMANCE.md`).

### Added (Phase 0 — 2026-11-27)
- Initial monorepo structure, Cargo workspace, license, and baseline documentation.
