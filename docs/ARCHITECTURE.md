# MeshDrop System Architecture

**Status:** Phases 0–8 Complete (Engine, Pairing, Android App, Discovery, Reliability, CI/CD)  
**Last Updated:** 2026-12-04

---

## 1. Architectural Philosophy

MeshDrop is designed as a **local-first, peer-to-peer system** with a strict separation between:
1. **Core Systems & Networking Engine (Rust):** Owns QUIC/TLS transport, wire protocol parsing, capability negotiation, transfer state machine, bounded session admission, chunked storage, and integrity verification.
2. **Platform UI & OS Integration (Kotlin / Android, Desktop CLI):** Owns user interaction, permissions, CameraX QR scanning, Room persistence, MediaStore publishing, and lifecycle/foreground service management. LAN discovery (mDNS) runs in the Rust engine; Android only provides the Wi-Fi multicast lock.

---

## 2. Monorepo Structure

```text
MeshDrop/
├── android/          # Native Kotlin/Compose Android app (Phases 4–6)
│   ├── core/         #   UniFFI bindings + libmeshdrop_ffi.so (built by Gradle via cargo-ndk) + MeshDropEngine facade
│   ├── data/         #   Room history, DataStore settings, staging/publishing, TransferCoordinator, DiscoveryManager
│   ├── features/     #   Compose screens + ViewModels (11 screens)
│   └── app/          #   Application, MainActivity, foreground MeshDropService, notifications
├── rust/             # Shared Rust engine (Cargo workspace)
│   ├── crates/
│   │   ├── meshdrop-core       # Domain types, Transfer state machine, capabilities, ChunkBitmap, MDCO-v1 (Implemented)
│   │   ├── meshdrop-protocol   # CBOR control (v1.1), MDF1/MDC1/MDE1 binary data-plane framing (Implemented)
│   │   ├── meshdrop-transport  # Quinn QUIC + TLS 1.3 mTLS, bounded orchestration, Phase 2 transfer engine (Implemented)
│   │   ├── meshdrop-storage    # Zero-unsafe cap-std/fs4 containment, staging manifests, SenderStateStore (Implemented)
│   │   ├── meshdrop-ffi        # UniFFI MeshDropNode API for Kotlin/Android (Implemented)
│   │   ├── uniffi-bindgen      # Kotlin binding generator (build tool)
│   │   └── meshdrop-cli        # CLI keygen/receive/send/resume, ApprovalBroker, live progress/Ctrl+C pause (Implemented)
│   ├── Cargo.toml
│   ├── clippy.toml
│   └── rust-toolchain.toml
├── docs/             # Architecture, protocol, security, storage design, ADRs, logs
├── infrastructure/
├── scripts/          # verify.sh / verify.ps1 / build-android.sh
└── .github/workflows/ # rust.yml, android.yml, release.yml
```

---

## 3. Rust Crate Responsibilities & Implementation Status

1. **`meshdrop-core` (Implemented & Tested — Phase 1–2.1):**
   - `DeviceId` (SHA-256 of leaf DER cert; SPKI migration specified in `ADR-0008` for Phase 3), `TransferId` (128-bit OS CSPRNG via `getrandom`), `ProtocolVersion` (`1.0`, `1.1`), `DeviceInfo`, `FileMetadata`.
   - `PeerCapabilities` (`phase1_default()`, `phase2_default()`), `NegotiatedCapabilities`, `negotiate_capabilities()`.
   - `Transfer` state-machine aggregate (`TransferRole`, `TransferState`, legal transitions, recoverable failures, identity binding).
   - `FileId`, `ChunkGeometry`, `ChunkBitmap` (`O(1)` missing-chunk iteration, padding validation, `1 MiB` bound), `FileResumeState`, `TransferResourceLimits`, `ProgressMetrics`, `serde_bytes_compact`.
   - `canonical_offer_bytes` / `canonical_offer_digest` (`MDCO-v1`), `validate_relative_path()`, `validate_flat_filename()` (`MAX_FILENAME_SEGMENT_BYTES = 255`), `portable_collision_key()`.
2. **`meshdrop-protocol` (Implemented & Tested — Phase 1–2.1):**
   - `ControlMessage` enum (`ClientHello`, `ServerHello`, `TransferOffer`, `TransferAccept`, `TransferReject`, `TransferResumeRequest`, `TransferResumeResponse`, `TransferProgress`, `TransferPause`, `TransferCancel`, `TransferComplete`, `TransferFailure`, `Ping`, `Pong`, `Error`) with full `.validate()` enforcement on all inbound/outbound messages and `FrameCodec` (`2 MiB` pre-allocation cap).
   - Binary data-plane framing (`meshdrop_protocol::data_plane`): `FileStreamHeader` (`MDF1`), `ChunkFrameHeader` (`MDC1`), `StreamTrailer` (`MDE1`), `write_chunk_frame()`, `read_stream_frame_into()`.
3. **`meshdrop-transport` (Implemented & Tested — Phase 1–2.1):**
   - Safe-by-default server orchestration (`MeshDropServer::bind`, `bind_phase2`, `bind_with_limits_and_budget`, `serve`, `serve_transfers`, `accept_managed` -> `ManagedPeerSession::handle_transfer_with_control`); unguarded raw server acceptors are crate-private.
   - Enforces `SessionLimits` (`max_pending_approvals = 8` isolated from `max_active_transfers = 4`, payload-only `transfer_inactivity_timeout = 30s`), `ChunkBufferBudget` (`32 MiB` shared global byte cap across active streams & queues), bounded QUIC transport windows (`4 MiB` stream / `16 MiB` connection), `AdmissionController`, `ShutdownSignal`, TLS 1.3 mTLS fingerprint pinning, capability intersection, two-stage ordered cancellation (`QUIC_RESET_CANCELLED` / `QUIC_RESET_PAUSED`), transactional `FinalizeTransfer` storage actor orchestration, and `TransferControlHandle` pause/cancel.
4. **`meshdrop-storage` (Implemented & Tested — Phase 2–2.1):**
   - Handle-relative / no-follow destination containment (`cap-std` + Windows `FILE_FLAG_OPEN_REPARSE_POINT` NTFS junction & dangling ancestor checks, zero `unsafe` code).
   - Exclusive `fs4` directory locks (`manifest.lock`), compact `manifest.cbor` + positional `O(1)`-memory MAC-authenticated `MDCI v1` sidecar (`file_NNNN.chunks.idx`) scaling cleanly to `64 GiB` files / `256 GiB` transfers, `QuotaCoordinator` + `PendingQuotaGuard` preventing concurrent TOCTOU quota double-spend, transactional `finalize_transfer()` (`CommitState::Verifying` -> `Committing` + pre-commit `finalized_filename` intent), `FaultPoint` recovery boundaries, non-overwriting atomic commits (`report (1).ext` clamped <= `255` UTF-8 bytes), stale transfer cleanup, and handle-pinned `SenderStateStore` (`<transfer_id>.sender.cbor` + full 64 KiB streaming source verification on resume).
5. **`meshdrop-cli` (Implemented & Tested — Phase 1–2):**
   - `keygen`, `receive` (`--destination`, `--chunk-size`, `--max-concurrent-streams`, `--headroom-bytes`, `--metadata-only`), multi-file `send` (`--file ... --chunk-size --state-dir`), and `resume` (`--transfer-id --state-dir`).
   - Single-reader `ApprovalBroker`, pinned `--auto-accept` policy, throttled progress/throughput/ETA output, Ctrl+C clean pause/checkpoint preservation, and multi-process E2E tests.
6. **`meshdrop-ffi` (Implemented & Tested — Phases 4–5):**
   - `MeshDropNode`: profile and identity, trust management, QR pairing (`PairingSession`), paired-only receiver with offer decisions, background send/resume/pause/cancel jobs, resumable-transfer listing, and mDNS discovery. Events are delivered through the foreign `NodeEventListener`. See [`API_REFERENCE.md`](API_REFERENCE.md).
   - `tests/node_e2e.rs` drives two nodes exactly as the Android app does (pair → approve → send → decline → revoke).
7. **`meshdrop-transport::discovery` (Phase 5):** mDNS/DNS-SD browse and advertise (`_meshdrop._udp.local.`) with untrusted results ([`PROTOCOL.md` Part IV](PROTOCOL.md)).

---

## 4. Android Application (Phases 4–6, [ADR-0009](decisions/ADR-0009-android-app-ffi-and-platform-integration.md))

```mermaid
flowchart LR
  subgraph app[":app"]
    A[MeshDropApplication] --> G
    S[MeshDropService<br/>foreground dataSync] --> G
    N[Notifications +<br/>OfferActionReceiver] --> G
    M[MainActivity] --> F
  end
  subgraph features[":features"]
    F[Compose screens<br/>+ ViewModels]
  end
  subgraph data[":data"]
    G[AppGraph] --> C[TransferCoordinator]
    G --> D[DiscoveryManager]
    C --> H[(Room history)]
    C --> P[FileStager / FilePublisher]
    G --> ST[(DataStore settings)]
  end
  subgraph core[":core"]
    E[MeshDropEngine<br/>StateFlows] --> B[UniFFI bindings]
  end
  F --> G
  C --> E
  D --> E
  B -- JNA --> R[[libmeshdrop_ffi.so<br/>Rust engine + Tokio]]
```

### Pairing sequence

```mermaid
sequenceDiagram
  participant H as Host (shows QR)
  participant J as Joiner (scans QR)
  H->>H: start_pairing(): 256-bit secret, 120 s TTL
  H-->>J: QR meshdrop://pair?id=…&s=…&a=ip:port
  J->>H: QUIC + TLS 1.3 (ALPN meshdrop-pair/1), pin host SPKI = id
  J->>H: PairRequest{device, proof(secret, 0x4A, ids, TLS exporter), transfer_port}
  H->>H: verify proof (constant time), burn invite, trust joiner
  H->>J: PairResponse{accepted, device, proof(0x48 …), transfer_port}
  J->>J: verify proof, trust host @ ip:transfer_port
```

### Transfer and background flow

```mermaid
sequenceDiagram
  participant U as Sender UI
  participant SC as Sender TransferCoordinator
  participant RE as Receiver engine (service)
  participant RC as Receiver TransferCoordinator
  U->>SC: send(peer, content:// URIs)
  SC->>SC: stage copies (free-space check) + history IN_PROGRESS
  SC->>RE: QUIC mTLS (meshdrop/2), PeerPolicy::Trusted → TransferOffer
  RE->>RC: onIncomingOffer
  alt low storage
    RC->>RE: decline("Receiver is low on storage")
  else auto-accept paired / user taps Accept (notification or UI)
    RC->>RE: accept
  end
  SC->>RE: chunk streams (≤ 4 QUIC uni streams)
  RE->>RE: per-chunk + whole-file BLAKE3, atomic commit
  RE->>RC: onTransferFinished(COMPLETED)
  RC->>RC: MediaStore → Downloads/MeshDrop, history COMPLETED
```
