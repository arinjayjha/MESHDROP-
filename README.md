# MeshDrop

**Fast. Private. Direct.**

MeshDrop is an open-source, peer-to-peer file-sharing application that transfers files directly between nearby devices over the local network without uploading them to a central cloud service.

> **Project Status:** Phase 1.6 Complete (Architecture Freeze — Ready for Phase 2 Approval) — Hardened QUIC + TLS 1.3 mTLS transport with safe-by-default bounded orchestration, single-reader cancellation-safe CLI approval, explicit capability negotiation, `MDCO-v1` deterministic offer digests, pure `Transfer` state machine, and finalized Phase 2 storage/protocol contracts. File payload streaming begins upon approval of Phase 2.

---

## Problem Statement

Most convenient cross-device file-sharing tools either route data through remote cloud servers (introducing privacy exposure, upload/download bottlenecks, and internet dependency) or rely on fragile, platform-locked protocols. MeshDrop solves this by combining:

- **Direct Local Transfers:** Devices communicate directly over the local network using QUIC + TLS 1.3.
- **No Central Server:** Zero cloud storage or relay servers required for local transfers.
- **Cross-Platform Core:** A shared Rust engine powers both desktop CLI tools and native mobile clients via UniFFI.

## Features

### Implemented (Phase 1)
- Encrypted QUIC transport (`quinn`) with mandatory TLS 1.3 mutual authentication (`rustls`)
- Out-of-band certificate fingerprint pinning (`DeviceId` = BLAKE3-256 of X.509 DER)
- Bounded length-prefixed CBOR wire protocol (`ClientHello`, `ServerHello`, `TransferOffer`, `TransferAccept`, `TransferReject`, `Ping`, `Pong`, `Error`)
- Strict path-traversal and metadata validation
- Independent `meshdrop-cli` (`keygen`, `receive`, `send`) verified across two OS processes

### Planned (Phases 2–9)
- Chunked multi-file and large-file transfers with per-chunk and whole-file BLAKE3 verification (Phase 2)
- Pause, resume, `.meshdrop.tmp` staging, and atomic commits (Phase 2)
- QR-code pairing, persistent trusted devices, and revocation (Phase 3)
- Native Kotlin / Jetpack Compose Android app via UniFFI (Phase 4)
- Automatic nearby device discovery via mDNS / Android NSD (Phase 5)

## Technology Stack

### Rust Core Engine
- **Language:** Rust (stable toolchain, 2021 edition, `#![forbid(unsafe_code)]`)
- **Async Runtime:** Tokio
- **Transport:** Quinn (QUIC) + `rustls` (TLS 1.3, `ring` provider)
- **Integrity:** BLAKE3
- **Serialization:** Serde + CBOR (`ciborium`) with 4-byte length-prefixed framing
- **CLI:** `clap` + `tracing-subscriber`
- **FFI (Phase 4):** UniFFI (Kotlin–Rust interoperability)

### Android Application (Phase 4+)
- **Language & UI:** Kotlin, Jetpack Compose
- **Architecture:** MVVM with Clean Architecture layers (`app`, `core`, `features`, `data`)
- **Platform APIs:** CameraX, Android NSD, Room, WorkManager, Coroutines & Flow

## Architecture Overview

```text
MeshDrop/
├── android/          # Native Kotlin/Compose Android app (Phase 4+)
├── rust/             # Shared Rust engine (Cargo workspace)
│   └── crates/
│       ├── meshdrop-core       # Domain types, validation, errors (Phase 1)
│       ├── meshdrop-protocol   # CBOR control messages & bounded framing (Phase 1)
│       ├── meshdrop-transport  # Quinn QUIC + rustls TLS 1.3 mTLS (Phase 1)
│       ├── meshdrop-storage    # Chunked file I/O & BLAKE3 (Phase 2 stub)
│       ├── meshdrop-ffi        # UniFFI bindings (Phase 4 stub)
│       └── meshdrop-cli        # Standalone CLI keygen/receive/send (Phase 1)
├── docs/             # Architecture, protocol, security, threat model, ADRs, logs
├── infrastructure/   # CI/CD helpers (future)
└── scripts/          # Build and verification scripts
```

## Development Setup & Verification

### Prerequisites
- **Git** 2.x+
- **Rust** stable toolchain (`1.85+`) via [rustup](https://rustup.rs/) (`rustc`, `cargo`, `rustfmt`, `clippy`)
- **Android Studio / Android SDK + NDK** (required starting in Phase 4)

### Build, Lint, and Test
```powershell
cd rust
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo test --workspace
```

### Quick CLI Demo (Two Terminals on One Machine or Two LAN PCs)
```powershell
cd rust
cargo build --release -p meshdrop-cli

# 1. Generate development certificates & print fingerprints
.\target\release\meshdrop-cli.exe keygen --cert receiver.crt --key receiver.key --name "Receiver"
.\target\release\meshdrop-cli.exe keygen --cert sender.crt --key sender.key --name "Sender"

# 2. Terminal 1 — Start receiver
.\target\release\meshdrop-cli.exe receive --bind 0.0.0.0:4242 --cert receiver.crt --key receiver.key

# 3. Terminal 2 — Connect sender (using Receiver's printed fingerprint)
.\target\release\meshdrop-cli.exe send --connect 127.0.0.1:4242 --cert sender.crt --key sender.key --peer-fingerprint <RECEIVER_FINGERPRINT> --ping
```

## Documentation

- [Documentation Index](docs/README.md)
- [Architecture](docs/ARCHITECTURE.md)
- [System Design](docs/SYSTEM_DESIGN.md)
- [Wire Protocol](docs/PROTOCOL.md)
- [Security Architecture](docs/SECURITY.md)
- [Threat Model](docs/THREAT_MODEL.md)
- [Testing Guide](docs/TESTING.md)
- [Performance Baseline](docs/PERFORMANCE.md)
- [Roadmap](docs/ROADMAP.md)
- [Development Log](docs/DEVELOPMENT_LOG.md)

## License

Licensed under the [MIT License](LICENSE).
