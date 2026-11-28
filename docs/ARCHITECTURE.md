# MeshDrop System Architecture

**Status:** Phase 2 Complete (File-Transfer Engine, Zero-Unsafe Storage, Pause/Resume & CLI Verified)  
**Last Updated:** 2026-11-28

---

## 1. Architectural Philosophy

MeshDrop is designed as a **local-first, peer-to-peer system** with a strict separation between:
1. **Core Systems & Networking Engine (Rust):** Owns QUIC/TLS transport, wire protocol parsing, capability negotiation, transfer state machine, bounded session admission, chunked storage, and integrity verification.
2. **Platform UI & OS Integration (Kotlin / Android, Desktop CLI):** Owns user interaction, permissions, CameraX QR scanning, Android NSD discovery, Room persistence, and lifecycle/foreground service management.

---

## 2. Monorepo Structure

```text
MeshDrop/
├── android/          # Native Kotlin/Compose Android app (Phase 4+ planned)
├── rust/             # Shared Rust engine (Cargo workspace)
│   ├── crates/
│   │   ├── meshdrop-core       # Domain types, Transfer state machine, capabilities, ChunkBitmap, MDCO-v1 (Implemented)
│   │   ├── meshdrop-protocol   # CBOR control (v1.1), MDF1/MDC1/MDE1 binary data-plane framing (Implemented)
│   │   ├── meshdrop-transport  # Quinn QUIC + TLS 1.3 mTLS, bounded orchestration, Phase 2 transfer engine (Implemented)
│   │   ├── meshdrop-storage    # Zero-unsafe cap-std/fs4 containment, staging manifests, SenderStateStore (Implemented)
│   │   ├── meshdrop-ffi        # UniFFI bindings for Kotlin/Android (Phase 4 Planned / Stub)
│   │   └── meshdrop-cli        # CLI keygen/receive/send/resume, ApprovalBroker, live progress/Ctrl+C pause (Implemented)
│   ├── Cargo.toml
│   ├── clippy.toml
│   └── rust-toolchain.toml
├── docs/             # Architecture, protocol, security, storage design, ADRs, logs
├── infrastructure/
├── scripts/
└── .github/workflows/
```

---

## 3. Rust Crate Responsibilities & Implementation Status

1. **`meshdrop-core` (Implemented & Tested — Phase 1–2):**
   - `DeviceId` (BLAKE3-256 of DER cert), `TransferId` (128-bit OS CSPRNG via `getrandom`), `ProtocolVersion` (`1.0`, `1.1`), `DeviceInfo`, `FileMetadata`.
   - `PeerCapabilities` (`phase1_default()`, `phase2_default()`), `NegotiatedCapabilities`, `negotiate_capabilities()`.
   - `Transfer` state-machine aggregate (`TransferRole`, `TransferState`, legal transitions, recoverable failures, identity binding).
   - `FileId`, `ChunkGeometry`, `ChunkBitmap` (`O(1)` missing-chunk iteration, padding validation, `1 MiB` bound), `FileResumeState`, `TransferResourceLimits`, `ProgressMetrics`, `serde_bytes_compact`.
   - `canonical_offer_bytes` / `canonical_offer_digest` (`MDCO-v1`), `validate_relative_path()`, `validate_flat_filename()`, `portable_collision_key()`.
2. **`meshdrop-protocol` (Implemented & Tested — Phase 1–2):**
   - `ControlMessage` enum (`ClientHello`, `ServerHello`, `TransferOffer`, `TransferAccept`, `TransferReject`, `TransferResumeRequest`, `TransferResumeResponse`, `TransferProgress`, `TransferPause`, `TransferCancel`, `TransferComplete`, `TransferFailure`, `Ping`, `Pong`, `Error`) and `FrameCodec` (`2 MiB` pre-allocation cap).
   - Binary data-plane framing (`meshdrop_protocol::data_plane`): `FileStreamHeader` (`MDF1`), `ChunkFrameHeader` (`MDC1`), `StreamTrailer` (`MDE1`), `write_chunk_frame()`, `read_stream_frame_into()`.
3. **`meshdrop-transport` (Implemented & Tested — Phase 1–2):**
   - Safe-by-default server orchestration (`MeshDropServer::bind`, `bind_phase2`, `serve`, `serve_transfers`, `accept_managed` -> `ManagedPeerSession`); unguarded raw server acceptors are crate-private.
   - Enforces `SessionLimits` (`transfer_inactivity_timeout`, `max_active_transfers`), `AdmissionController`, `ShutdownSignal`, TLS 1.3 mTLS fingerprint pinning, capability intersection, double-buffered stream pipelines, `spawn_blocking` storage actor orchestration, and `TransferControlHandle` pause/cancel.
4. **`meshdrop-storage` (Implemented & Tested — Phase 2):**
   - Handle-relative / no-follow destination containment (`cap-std` + Windows `FILE_FLAG_OPEN_REPARSE_POINT` NTFS junction checks, zero `unsafe` code).
   - Exclusive `fs4` directory locks (`manifest.lock`), BLAKE3-verified `manifest.cbor` durability checkpoints, `FaultPoint` recovery boundaries, non-overwriting atomic commits (`report (1).ext`), stale transfer cleanup, and `SenderStateStore` (`<transfer_id>.sender.cbor` + full 64 KiB streaming source verification on resume).
5. **`meshdrop-cli` (Implemented & Tested — Phase 1–2):**
   - `keygen`, `receive` (`--destination`, `--chunk-size`, `--max-concurrent-streams`, `--headroom-bytes`, `--metadata-only`), multi-file `send` (`--file ... --chunk-size --state-dir`), and `resume` (`--transfer-id --state-dir`).
   - Single-reader `ApprovalBroker`, pinned `--auto-accept` policy, throttled progress/throughput/ETA output, Ctrl+C clean pause/checkpoint preservation, and multi-process E2E tests.
6. **`meshdrop-ffi` (Planned — Not Yet Implemented; Phase 4):**
   - Reserved for UniFFI Kotlin/Android bindings.
