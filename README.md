# MeshDrop

**Fast. Private. Direct.**

MeshDrop is an open-source, peer-to-peer file-sharing application that transfers files directly between nearby devices over the local network without uploading them to a central cloud service.

> **Project Status:** Phases 0–8 complete. That covers the hardened Rust transfer engine, SPKI device identity, QR pairing and the live trust store; the native Android app (Kotlin/Compose over UniFFI) with mDNS discovery, a background receive service and notifications; Room history with crash/restart recovery; and CI/CD with `cargo audit` and release builds. Phase 9 (more platforms, Wi-Fi Direct, relay) is future work. Measurements that need physical phones (Wi-Fi throughput, battery) are listed as open items in [PERFORMANCE.md](docs/PERFORMANCE.md).

---

## Problem Statement

Most convenient cross-device file-sharing tools either route data through remote cloud servers (privacy exposure, upload/download bottlenecks, internet dependency) or rely on fragile, platform-locked protocols. MeshDrop combines:

- **Direct Local Transfers:** devices talk directly over the LAN using QUIC + TLS 1.3.
- **No Central Server:** no cloud storage or relay servers for local transfers.
- **Cross-Platform Core:** one Rust engine powers the desktop CLI and the native Android app via UniFFI.

## Features

### Engine & CLI (Phases 1–3)
- Encrypted QUIC transport (`quinn`, bounded `4 MiB` stream / `16 MiB` connection windows) with mandatory TLS 1.3 mutual authentication (`rustls`, ALPN `meshdrop/2`).
- Deterministic `MDCO-v1` offer digests, a `Transfer` state machine, strict control-message validation and explicit capability negotiation.
- Chunked QUIC file streams (`MDF1`/`MDC1`/`MDE1`), up to 4 parallel file streams, a global `32 MiB` chunk-buffer budget and ordered cancellation.
- Handle-relative, symlink/junction-safe storage (`cap-std` + `fs4`), `64 GiB`/`256 GiB` transfer support, per-chunk + whole-file BLAKE3 and non-overwriting atomic commits.
- Pause, disconnect, crash and process-restart resume.
- Persistent public-key (SPKI) device identity, QR/link pairing with channel-bound one-time secrets, and a trust store whose revocations take effect immediately (`ADR-0008`).
- `meshdrop-cli`: `identity`, `pair host|join`, `trust`, `receive`, `send --to <device>`, `resume`.

### Android App (Phases 4–6)
- Pair by showing or scanning a QR code (CameraX + ZXing; pasting the link also works) and check the fingerprint on both screens.
- Find paired devices automatically over mDNS. Discovery results are only hints; identity is always verified by TLS.
- Send from the in-app picker or Android's share sheet, with a note. Pause, resume (also after an app restart) and cancel.
- Receive in a foreground service with notifications that carry Accept/Decline actions. Optional auto-accept for paired devices.
- Received files are saved to `Downloads/MeshDrop` via MediaStore, with no storage permission.
- Transfer history in Room. Transfers cut off by a crash show as *Interrupted*. Offers are declined automatically when storage is low.
- Manage devices: rename, revoke, forget.

### Production Readiness (Phases 7–8)
- GitHub Actions: fmt/clippy, tests on Linux, Windows and macOS, `cargo audit`, Android build + unit tests + lint, and tagged releases (CLI binaries + APK + checksums).
- A Phase 7 performance and security report, architecture diagrams, an API reference, the database schema and a deployment guide.

## Technology Stack

| Layer | Technology |
|---|---|
| Engine | Rust (stable, `forbid(unsafe_code)` except the UniFFI glue crate), Tokio, Quinn (QUIC), rustls (TLS 1.3, `ring`), BLAKE3, Serde + CBOR, `mdns-sd` |
| FFI | UniFFI 0.33 (Kotlin bindings generated at build time, JNA) |
| Android | Kotlin 2.1, Jetpack Compose (Material 3), ViewModel + StateFlow, Navigation, Room, DataStore, CameraX, ZXing; min SDK 29, target SDK 35 |
| Build/CI | Cargo, cargo-ndk, Gradle 8.11 (AGP 8.7), GitHub Actions |

## Architecture Overview

```text
MeshDrop/
├── android/                # Native Android app
│   ├── core/               #   libmeshdrop_ffi.so + generated bindings + MeshDropEngine (Flows)
│   ├── data/               #   Room history, settings, staging/publishing, coordinator, discovery
│   ├── features/           #   Compose screens + ViewModels
│   └── app/                #   Application, Activity, foreground service, notifications
├── rust/crates/
│   ├── meshdrop-core       # Domain types, state machine, chunks, MDCO-v1, SPKI ids, pairing invites
│   ├── meshdrop-protocol   # CBOR control, data-plane framing, pairing messages
│   ├── meshdrop-transport  # QUIC + mTLS, transfer engine, pairing endpoints, mDNS discovery
│   ├── meshdrop-storage    # Staging, manifests, atomic commit, trust store, sender resume state
│   ├── meshdrop-ffi        # UniFFI MeshDropNode API used by Android
│   ├── meshdrop-cli        # Desktop CLI
│   └── uniffi-bindgen      # Binding generator (build tool)
├── docs/                   # Architecture, protocol, security, schema, API, ADRs, logs
├── scripts/                # verify.sh / verify.ps1 / build-android.sh
└── .github/workflows/      # rust.yml, android.yml, release.yml
```

See [ARCHITECTURE.md](docs/ARCHITECTURE.md) for component and sequence diagrams.

## Development Setup & Verification

### Prerequisites
- Rust stable via [rustup](https://rustup.rs/) (`rustfmt`, `clippy`)
- For Android: JDK 17+, the Android SDK (platform 35) with NDK `28.2.13676358`, `cargo install cargo-ndk`, and
  `rustup target add aarch64-linux-android armv7-linux-androideabi x86_64-linux-android`

### Build, Lint, and Test
```bash
scripts/verify.sh          # everything (Windows: powershell -File scripts/verify.ps1)
scripts/verify.sh --rust-only

# or step by step
cd rust
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo test --workspace --all-targets
cargo audit --deny warnings

cd ../android
./gradlew assembleDebug testDebugUnitTest lintDebug   # builds the Rust .so for 3 ABIs automatically
```
The debug APK is written to `android/app/build/outputs/apk/debug/app-debug.apk`. Signing and releases are covered in [DEPLOYMENT.md](docs/DEPLOYMENT.md).

### Try It on Two Phones
1. Install the APK on both phones and join the same Wi-Fi network.
2. On phone A, tap **Show QR**. On phone B, tap **Scan**, scan the code, check the fingerprint and tap **Pair**.
3. On phone A, turn on **Receive files**. On phone B, tap **Send**, pick files, choose phone A and send.
4. Phone A gets a notification with **Accept** / **Decline**. Accepted files land in `Downloads/MeshDrop`.

### Quick CLI Demo (Two Terminals or Two LAN PCs)
```powershell
cd rust
cargo build --release -p meshdrop-cli
$cli = ".\target\release\meshdrop-cli.exe"

# 1. Device A (receiver): show a pairing QR code / link (valid 120 s)
& $cli pair host --name "Laptop"

# 2. Device B (sender): join using the printed meshdrop://pair?... link (or scan the QR)
& $cli pair join "meshdrop://pair?v=1&id=..." --name "Desktop"

# 3. Device A: receive from paired devices only (unknown/revoked devices are refused at TLS)
& $cli receive --name "Laptop" --destination .\received

# 4. Device B: send to the paired device by name
& $cli send --to "Laptop" --connect <A_IP>:4242 --file .\movie.mp4 --file .\notes.txt

# 5. Resume after Ctrl+C / interruption, manage trust
& $cli resume --transfer-id <TRANSFER_ID_HEX> --connect <A_IP>:4242
& $cli trust list
& $cli trust revoke "Desktop"
```
Profiles (device key + `trust.cbor`) live in `%APPDATA%\MeshDrop` (or `~/.config/meshdrop`); override with `--home <DIR>` or `MESHDROP_HOME`. The CLI and the Android app use the same protocol and can pair with each other.

## Documentation

- [Documentation Index](docs/README.md): architecture, system design, protocol, security, threat model
- [API Reference](docs/API_REFERENCE.md) · [Database Schema](docs/DATABASE_SCHEMA.md) · [Deployment](docs/DEPLOYMENT.md)
- [Testing](docs/TESTING.md) · [Performance](docs/PERFORMANCE.md) · [Roadmap](docs/ROADMAP.md) · [Changelog](docs/CHANGELOG.md) · [Development Log](docs/DEVELOPMENT_LOG.md)

## License

Licensed under the [MIT License](LICENSE).
