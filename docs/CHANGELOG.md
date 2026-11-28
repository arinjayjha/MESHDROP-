# Changelog

All notable changes to MeshDrop will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added / Implemented (Phase 2 — 2026-11-28)
- `meshdrop-core`: Added `ProtocolVersion::V1_1`, `PeerCapabilities::phase2_default()`, `FileId`, `ChunkGeometry`, `ChunkBitmap` (`O(1)` missing-chunk iteration, padding validation, `1 MiB` bound), `FileResumeState`, `FileResumeStatus`, `TransferResourceLimits`, `ProgressMetrics`, `validate_flat_filename()`, `canonical_file_entries()`, and `serde_bytes_compact`.
- `meshdrop-protocol`: Added Phase 2 resume/progress/pause/cancel/complete/failure control messages (`DEFAULT_MAX_FRAME_SIZE = 2 MiB`) and binary unidirectional data-plane framing (`MDF1` 64-byte `FileStreamHeader`, `MDC1` 76-byte `ChunkFrameHeader`, `MDE1` 32-byte `StreamTrailer`) with pre-allocation bounds checking.
- `meshdrop-storage`: Implemented `#![forbid(unsafe_code)]` handle-relative storage engine (`cap-std` + `fs4`), Windows `FILE_FLAG_OPEN_REPARSE_POINT` NTFS junction defense, batched `sync_all()` + BLAKE3-verified `manifest.cbor` checkpoints, 7-point `FaultPoint` recovery tests, non-overwriting atomic finalization (`file (1).ext`), stale transfer cleanup, and `SenderStateStore` restart verification.
- `meshdrop-transport`: Implemented bounded double-buffered multi-stream file sender & `spawn_blocking` storage actor receiver (`MeshDropServer::bind_phase2`, `serve_transfers`, `ManagedPeerSession::handle_transfer`, `MeshDropClient::bind_phase2`, `PeerConnection::{send_files, resume_transfer}`), `TransferControlHandle` pause/cancel, graceful `send_terminal_and_drain`, `drain_sessions`, and adversarial/fault integration tests.
- `meshdrop-cli`: Added `receive --destination`, repeatable `send --file ... --chunk-size --state-dir`, `resume --transfer-id`, throttled live throughput/ETA display, Ctrl+C clean pause preservation, backward-compatible `--metadata-only` smoke path, and 5 multi-process OS E2E tests (including live mid-transfer `kill()` + resume recovery).
- Benchmarks & Docs: Executed release-mode benchmarks (`phase2_benchmark` + dual-process CLI RAM/CPU profiling across `10 MB`..`1 GiB`, `64 KiB`..`4 MiB` chunks), authored `ADR-0007`, and updated `docs/` (`78/78` workspace tests passing).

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
