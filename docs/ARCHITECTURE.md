# MeshDrop System Architecture

**Status:** Phase 1.6 Complete (Architecture Freeze — Ready for Phase 2 Approval)  
**Last Updated:** 2026-11-27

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
│   │   ├── meshdrop-core       # Domain types, Transfer state machine, capabilities, MDCO-v1 offer digest (Implemented)
│   │   ├── meshdrop-protocol   # CBOR messages, capability handshake, bounded framing (Implemented)
│   │   ├── meshdrop-transport  # Quinn QUIC + TLS 1.3 mTLS, safe MeshDropServer orchestration (Implemented)
│   │   ├── meshdrop-storage    # Chunked I/O, handle-relative safety & manifest (Phase 2 Designed / Not Yet Implemented)
│   │   ├── meshdrop-ffi        # UniFFI bindings for Kotlin/Android (Phase 4 Planned / Stub)
│   │   └── meshdrop-cli        # CLI keygen/receive/send, single-reader ApprovalBroker, streaming hash (Implemented)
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

1. **`meshdrop-core` (Implemented & Tested — Phase 1–1.6):**
   - `DeviceId` (BLAKE3-256 of DER cert), `TransferId` (128-bit OS CSPRNG via `getrandom`), `ProtocolVersion`, `DeviceInfo`, `FileMetadata`.
   - `PeerCapabilities`, `NegotiatedCapabilities`, `negotiate_capabilities()`.
   - `Transfer` state-machine aggregate (`TransferRole`, `TransferState`, legal transitions, recoverable failures, identity binding).
   - `canonical_offer_bytes` / `canonical_offer_digest` (`MDCO-v1`), `validate_relative_path()`, `portable_collision_key()`.
2. **`meshdrop-protocol` (Implemented & Tested — Phase 1–1.6):**
   - `ControlMessage` enum (`ClientHello`, `ServerHello` with `capabilities` + `negotiated`, `TransferOffer`, `TransferAccept`, `TransferReject`, `Ping`, `Pong`, `Error`) and `FrameCodec` (1 MiB pre-allocation cap).
3. **`meshdrop-transport` (Implemented & Tested — Phase 1–1.6):**
   - Safe-by-default server orchestration (`MeshDropServer::serve` and `MeshDropServer::accept_managed` -> RAII `ManagedPeerSession`); unguarded raw server acceptors are crate-private.
   - Enforces `SessionLimits`, `AdmissionController`, `ShutdownSignal`, TLS 1.3 mTLS fingerprint pinning, capability intersection verification, and `Transfer` state tracking.
4. **`meshdrop-cli` (Implemented & Tested — Phase 1–1.6):**
   - `keygen`, `receive`, and `send` subcommands.
   - Single-reader `ApprovalBroker` (zero leaked `spawn_blocking` tasks), pinned `--auto-accept` policy, and 64 KiB buffered streaming BLAKE3 metadata hashing.
5. **`meshdrop-storage` (Designed — Not Yet Implemented; Phase 2):**
   - Handle-relative / no-follow path containment, `manifest.cbor` durability, and Windows NTFS replacement contract defined in [`docs/SYSTEM_DESIGN.md`](SYSTEM_DESIGN.md).
6. **`meshdrop-ffi` (Planned — Not Yet Implemented; Phase 4):**
   - Reserved for UniFFI Kotlin/Android bindings.
