# MeshDrop

**Fast. Private. Direct.**

MeshDrop is an open-source, peer-to-peer file-sharing application that transfers files directly between nearby devices over the local network without uploading them to a central cloud service.

> **Project Status:** Phase 2 Complete (Production File-Transfer Engine Ready for Phase 3 Approval) — Peer-to-peer chunked multi-file transfers over QUIC + TLS 1.3 mTLS (`Protocol v1.1`) with per-chunk and whole-file BLAKE3 verification, `#![forbid(unsafe_code)]` handle-relative storage safety (`cap-std` + `fs4`), batched durability checkpoints, non-overwriting atomic commits, cross-process pause/resume (`meshdrop-cli`), and release-mode empirical performance tuning (`<= 16 MB` peak RAM on 1 GB transfers). Phase 3 (QR Pairing & Trust Store) begins upon explicit approval.

---

## Problem Statement

Most convenient cross-device file-sharing tools either route data through remote cloud servers (introducing privacy exposure, upload/download bottlenecks, and internet dependency) or rely on fragile, platform-locked protocols. MeshDrop solves this by combining:

- **Direct Local Transfers:** Devices communicate directly over the local network using QUIC + TLS 1.3.
- **No Central Server:** Zero cloud storage or relay servers required for local transfers.
- **Cross-Platform Core:** A shared Rust engine powers both desktop CLI tools and native mobile clients via UniFFI.

## Features

### Implemented (Phase 1–2)
- Encrypted QUIC transport (`quinn`) with mandatory TLS 1.3 mutual authentication (`rustls`, ALPN `meshdrop/1`) and X.509 BLAKE3 fingerprint pinning
- Deterministic `MDCO-v1` offer digests, `Transfer` state machine, and explicit capability negotiation (`Protocol v1.0` control + `v1.1` data plane)
- Chunked unidirectional QUIC file streams (`MDF1`/`MDC1`/`MDE1`), bounded concurrency (up to `4` parallel file streams), and `O(1)` double-buffered chunk pipelines
- Handle-relative, symlink/junction-safe `meshdrop-storage` engine (`cap-std` + `fs4`), batched `sync_all()` + BLAKE3-verified `manifest.cbor` durability, and non-overwriting atomic commits (`file (1).ext`)
- Full pause, abrupt-disconnect, and process-restart resume using receiver verified-chunk bitmaps and `SenderStateStore` (`<transfer_id>.sender.cbor`)
- Standalone `meshdrop-cli` (`keygen`, `receive`, `send --file ...`, `resume --transfer-id ...`) with live progress/throughput/ETA reporting and Ctrl+C clean pause

### Planned (Phases 3–9)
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
│       ├── meshdrop-core       # Domain types, Transfer state machine, chunks/bitmaps, MDCO-v1 (Phase 1–2)
│       ├── meshdrop-protocol   # CBOR control (v1.1) & binary data-plane MDF1/MDC1/MDE1 (Phase 1–2)
│       ├── meshdrop-transport  # Quinn QUIC + rustls TLS 1.3 mTLS & Phase 2 transfer engine (Phase 1–2)
│       ├── meshdrop-storage    # Zero-unsafe cap-std/fs4 staging, manifests, BLAKE3 commit (Phase 2)
│       ├── meshdrop-ffi        # UniFFI bindings (Phase 4 stub)
│       └── meshdrop-cli        # Standalone CLI keygen/receive/send/resume (Phase 1–2)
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

# 2. Terminal 1 — Start receiver storing accepted transfers into .\received
.\target\release\meshdrop-cli.exe receive --bind 0.0.0.0:4242 --cert receiver.crt --key receiver.key --destination .\received

# 3. Terminal 2 — Send one or more files (using Receiver's printed fingerprint)
.\target\release\meshdrop-cli.exe send --connect 127.0.0.1:4242 --cert sender.crt --key sender.key --peer-fingerprint <RECEIVER_FINGERPRINT> --file .\movie.mp4 --file .\notes.txt

# 4. If paused (Ctrl+C) or interrupted mid-transfer, resume from missing chunks cleanly
.\target\release\meshdrop-cli.exe resume --connect 127.0.0.1:4242 --cert sender.crt --key sender.key --transfer-id <TRANSFER_ID_HEX>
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
