# MeshDrop Development Log

---

## Session 1 — 2026-11-27 (Phase 0: Project Planning and Architecture)

### Features / Deliverables Implemented
- Inspected local Windows development environment.
- Initialized Git repository on `main` branch.
- Created monorepo directory structure (`android/`, `rust/crates/*`, `docs/decisions/`, `infrastructure/`, `scripts/`, `.github/workflows/`).
- Configured Cargo workspace (`rust/Cargo.toml`) with `unsafe_code = "forbid"`, Clippy lints, and shared workspace dependencies (`tokio`, `quinn`, `rustls`, `blake3`, `serde`, `thiserror`, `tracing`).
- Created minimal crate stubs for `meshdrop-core`, `meshdrop-protocol`, `meshdrop-transport`, `meshdrop-storage`, `meshdrop-ffi`, and `meshdrop-cli`.
- Authored foundational documentation: `README.md`, `docs/README.md`, `docs/ARCHITECTURE.md`, `docs/SYSTEM_DESIGN.md`, `docs/SECURITY.md`, `docs/THREAT_MODEL.md`, `docs/ROADMAP.md`, `docs/CHANGELOG.md`, and `docs/decisions/ADR-0001-project-architecture.md`.

### Files Created
- `.gitignore`, `LICENSE`, `README.md`
- `rust/rust-toolchain.toml`, `rust/Cargo.toml`
- `rust/crates/meshdrop-core/{Cargo.toml,src/lib.rs}`
- `rust/crates/meshdrop-protocol/{Cargo.toml,src/lib.rs}`
- `rust/crates/meshdrop-transport/{Cargo.toml,src/lib.rs}`
- `rust/crates/meshdrop-storage/{Cargo.toml,src/lib.rs}`
- `rust/crates/meshdrop-ffi/{Cargo.toml,src/lib.rs}`
- `rust/crates/meshdrop-cli/{Cargo.toml,src/main.rs}`
- `docs/README.md`, `docs/ARCHITECTURE.md`, `docs/SYSTEM_DESIGN.md`, `docs/SECURITY.md`, `docs/THREAT_MODEL.md`, `docs/ROADMAP.md`, `docs/CHANGELOG.md`, `docs/DEVELOPMENT_LOG.md`, `docs/decisions/ADR-0001-project-architecture.md`
- `.gitkeep` placeholders in `android/{app,core,features,data}`, `infrastructure`, `scripts`, `.github/workflows`

### Technical Decisions
- Adopted a monorepo with a 6-crate Rust workspace + UniFFI boundary for Android (documented in `ADR-0001`).
- Selected QUIC (`quinn`) + TLS 1.3 (`rustls`) for transport and BLAKE3 for chunk/file integrity.
- Enforced `#![forbid(unsafe_code)]` at the Cargo workspace level.

### Problems Encountered / Environment Findings
- **Rust toolchain not installed:** `rustc`, `cargo`, and `rustup` are not present in `PATH` or `%USERPROFILE%\.cargo\bin`. Cargo compilation/linting cannot run until Rust is installed.
- **Android environment partial:** Java `22.0.1` and Android SDK (`C:\Users\arinj\AppData\Local\Android\Sdk`) are present, but `ANDROID_HOME` is not set, `adb` is not on `PATH`, and Android NDK is not installed yet (needed in Phase 4+).

### Tests Performed & Results
- Verified `git init -b main` and directory/file structure creation.
- `cargo check` / `cargo test` / `cargo clippy` **not run** because Rust is not installed yet.

### Remaining Tasks / Next Development Objective
- **User Action Needed:** Install the Rust stable toolchain (`rustup`) before starting Phase 1.
- **Next Objective (Phase 1, upon approval):** Implement `meshdrop-protocol` initial framing/messages, `meshdrop-transport` QUIC/TLS 1.3 endpoints, and basic `meshdrop-cli` sender/receiver connection with unit and integration tests.

---

## Session 2 — 2026-11-27 (Phase 1: Rust Networking Foundation)

### 1. Date
2026-11-27

### 2. Phase
Phase 1 — Rust Networking Foundation

### 3. Features Implemented
- **`meshdrop-core`:** Implemented `DeviceId` (BLAKE3-256 certificate digest + hex/colon parsing), `TransferId`, `ProtocolVersion`, `DeviceInfo`, `FileMetadata` (path traversal & Windows reserved-name validation), `TransferState`, and `CoreError`.
- **`meshdrop-protocol`:** Implemented `ControlMessage` (`ClientHello`, `ServerHello`, `TransferOffer`, `TransferAccept`, `TransferReject`, `Ping`, `Pong`, `ProtocolErrorMessage`), `ProtocolErrorCode`, `ProtocolError`, and bounded 4-byte length-prefixed CBOR `FrameCodec` (1 MiB max frame checked prior to allocation).
- **`meshdrop-transport`:** Implemented `MeshDropServer` and `MeshDropClient` using Quinn QUIC + `rustls` TLS 1.3 (`ring` provider, `meshdrop/1` ALPN), custom `PinnedServerCertVerifier` and `MeshDropClientCertVerifier` enforcing TLS 1.3 signature verification and certificate fingerprint pinning, `rcgen` / `rustls-pemfile` cert utilities, bidirectional control-stream offer/handshake flow with TLS-to-payload `DeviceId` binding checks, and `phase1_benchmark` example.
- **`meshdrop-cli`:** Implemented `keygen`, `receive`, and `send` subcommands with interactive approval prompting, `--auto-accept`/`--auto-reject`, `--allowed-peer-fingerprint`, `--peer-fingerprint`, `--file` metadata inspection, and `--ping` RTT reporting.
- **Verification & Baseline:** Added unit tests (`meshdrop-core`, `meshdrop-protocol`), 12 QUIC/security integration tests (`quic_integration.rs`), 1 two-process CLI E2E test (`cli_e2e.rs`), and measured Phase 1 loopback baseline (`docs/PERFORMANCE.md`).

### 4. Files Created or Modified
- Created:
  - `rust/clippy.toml`
  - `rust/crates/meshdrop-core/src/{error.rs,types.rs}`
  - `rust/crates/meshdrop-protocol/src/{codec.rs,error.rs,messages.rs}`
  - `rust/crates/meshdrop-transport/src/{cert.rs,error.rs,tls.rs,transport.rs}`
  - `rust/crates/meshdrop-transport/tests/quic_integration.rs`
  - `rust/crates/meshdrop-transport/examples/phase1_benchmark.rs`
  - `rust/crates/meshdrop-cli/tests/cli_e2e.rs`
  - `docs/PROTOCOL.md`, `docs/TESTING.md`, `docs/PERFORMANCE.md`
  - `docs/decisions/ADR-0002-wire-protocol-cbor-framing.md`
  - `docs/decisions/ADR-0003-mtls-fingerprint-verification.md`
- Modified:
  - `rust/Cargo.toml`, `rust/crates/meshdrop-core/{Cargo.toml,src/lib.rs}`
  - `rust/crates/meshdrop-protocol/{Cargo.toml,src/lib.rs}`
  - `rust/crates/meshdrop-transport/{Cargo.toml,src/lib.rs}`
  - `rust/crates/meshdrop-storage/Cargo.toml`, `rust/crates/meshdrop-ffi/Cargo.toml`
  - `rust/crates/meshdrop-cli/{Cargo.toml,src/main.rs}`
  - `README.md`, `docs/README.md`, `docs/ARCHITECTURE.md`, `docs/SECURITY.md`, `docs/THREAT_MODEL.md`, `docs/ROADMAP.md`, `docs/CHANGELOG.md`, `docs/DEVELOPMENT_LOG.md`

### 5. Technical Decisions
- Selected **CBOR (`ciborium`) + 4-byte BE length-prefixed framing** over JSON and Protobuf (`ADR-0002`).
- Implemented **TLS 1.3 mTLS with custom fingerprint verifiers + mandatory `verify_tls13_signature`** and TLS-to-payload `DeviceId` binding checks (`ADR-0003`).
- Added `rust/clippy.toml` (`allow-expect-in-tests = true`, `allow-unwrap-in-tests = true`) so production code strictly forbids `.unwrap()` / `.expect()` under `-D warnings` while keeping test assertions ergonomic.
- Removed unused stub dependencies from `meshdrop-storage` and `meshdrop-ffi` until Phases 2 and 4 so Cargo emits zero unused-dependency warnings.

### 6. Problems Encountered & Fixed
- **QUIC terminal frame truncation on rapid shutdown:** In initial integration tests, closing the server endpoint immediately after writing a `ProtocolError` or rejected `ServerHello` caused the peer to see `ApplicationClosed` before the stream frame arrived. Resolved by introducing `send_terminal_control_message()` (`send.finish()` + bounded `send.stopped()` wait) so diagnostic frames flush reliably before connection teardown.
- **Cargo `unused_workspace_package_fields` & `clippy::ptr_arg`:** Inherited `rust-version`/`repository` across all crates and changed `&PathBuf` to `&Path` in `run_keygen`.

### 7. Tests Performed
- `cargo fmt --all -- --check`
- `cargo clippy --workspace --all-targets --all-features -- -D warnings`
- `cargo test --workspace`
- `cargo run --release -p meshdrop-transport --example phase1_benchmark`

### 8. Test Results
- `cargo fmt --all -- --check`: **PASS**
- `cargo clippy --workspace --all-targets --all-features -- -D warnings`: **PASS (0 warnings)**
- `cargo test --workspace`: **PASS — 23/23 tests** (`meshdrop-core`: 4, `meshdrop-protocol`: 6, `meshdrop-transport`: 12, `meshdrop-cli`: 1 two-process E2E test)
- `phase1_benchmark` (`n=25` loopback release): QUIC+TLS connect median `2.299 ms`, `ClientHello`/`ServerHello` median `0.754 ms`, `Ping`/`Pong` RTT median `0.234 ms`.

### 9. Remaining Tasks
- Manual two-computer LAN Wi-Fi smoke test (procedure documented in `docs/TESTING.md`).
- Actual file chunking, BLAKE3 streaming, `.meshdrop.tmp` staging, and resume engine (deferred to Phase 2).

### 10. Next Objective
- **Phase 2 — File Transfer Engine** (awaiting explicit user approval before starting).

---

## Session 3 — 2026-11-27 (Phase 1.5: Engineering Hardening & Phase 2 Design)

### 1. Date
2026-11-27

### 2. Phase
Phase 1.5 — Engineering Hardening & Phase 2 Design

### 3. Features Implemented & Hardened
- **Session & Connection Hardening (`meshdrop-transport`):** Implemented `SessionLimits`, `AdmissionController` (global + per-peer Tokio `Semaphore` permits and RAII `SessionGuard`), `ShutdownSignal`, stage-by-stage timeouts (`tls_handshake`, `client_hello`, `control_message`, `approval`), and bounded `JoinSet` session loop in `MeshDropServer::serve`.
- **CSPRNG `TransferId` (`meshdrop-core`):** Replaced timestamp+PID generation with `TransferId::new_random()` using `getrandom::fill` (128-bit OS CSPRNG).
- **Windows & Portable Filesystem Safety (`meshdrop-core`, `meshdrop-protocol`):** Added protection against Windows Alternate Data Streams (`:`), illegal characters (`< > : " | ? *`), UNC paths, space/dot-padded reserved device names (`CON .txt`), Unicode bidi-override characters, and case-insensitive / Unicode NFC path collisions (`portable_collision_key`).
- **Safe Auto-Accept (`meshdrop-cli`):** Enforced `--allowed-peer-fingerprint` requirement whenever `--auto-accept` is enabled via `validate_receive_policy` and offer-time re-verification.
- **Streaming File Metadata Hashing (`meshdrop-cli`):** Replaced `fs::read` with fixed 64 KiB buffered `hash_file_streaming()` plus size/mtime concurrent-modification detection.
- **Phase 2 Design Blueprints:** Specified Phase 2 control/data-plane protocol (`docs/PROTOCOL.md`) and storage/resume/atomic-commit contract (`docs/SYSTEM_DESIGN.md`), plus `ADR-0004` and `ADR-0005`.

### 4. Files Created or Modified
- Created:
  - `rust/crates/meshdrop-transport/src/session.rs`
  - `docs/decisions/ADR-0004-session-hardening-and-transfer-id.md`
  - `docs/decisions/ADR-0005-phase2-stream-and-storage-contract.md`
- Modified:
  - `rust/Cargo.toml` (added `getrandom = "0.4"`, `unicode-normalization = "0.1"`)
  - `rust/crates/meshdrop-core/{Cargo.toml,src/error.rs,src/types.rs,src/lib.rs}`
  - `rust/crates/meshdrop-protocol/src/{messages.rs,lib.rs}`
  - `rust/crates/meshdrop-transport/src/{error.rs,transport.rs,lib.rs}`
  - `rust/crates/meshdrop-transport/tests/quic_integration.rs`
  - `rust/crates/meshdrop-cli/src/main.rs`
  - `rust/crates/meshdrop-cli/tests/cli_e2e.rs`
  - `docs/{PROTOCOL.md,SYSTEM_DESIGN.md,ARCHITECTURE.md,SECURITY.md,THREAT_MODEL.md,TESTING.md,ROADMAP.md,CHANGELOG.md,DEVELOPMENT_LOG.md,README.md}`
  - `README.md`

### 5. Technical Decisions
- Selected `getrandom = "0.4"` (already in `Cargo.lock`) for OS CSPRNG `TransferId` generation (`ADR-0004`).
- Used Tokio `Semaphore` + `watch` + `JoinSet` with RAII `SessionGuard` to bound active sessions without extra dependencies (`ADR-0004`).
- Selected 1 bidirectional control stream + up to 4 unidirectional per-file data streams (`ADR-0005`) and defined 3-layer path security + same-volume staging + Windows sharing-violation retry contract.

### 6. Problems Encountered & Fixed
- Caught and fixed `"trailing_space .txt"` vs `"trailing_space "` test case distinction and closed the `"CON .txt"` stem whitespace-padding Windows reserved-name bypass in `validate_segment`.
- Added double-`?` unwrapping on `accept_bi()` timeout wrapper in `handle_receiver_offer_with_limits`.

### 7. Tests Performed
- `cargo fmt --all -- --check`
- `cargo clippy --workspace --all-targets --all-features -- -D warnings`
- `cargo test --workspace --all-targets`

### 8. Test Results
- `cargo fmt --all -- --check`: **PASS**
- `cargo clippy --workspace --all-targets --all-features -- -D warnings`: **PASS (0 warnings)**
- `cargo test --workspace --all-targets`: **PASS — 33/33 tests** (`meshdrop-core`: 6, `meshdrop-protocol`: 6, `meshdrop-transport`: 17, `meshdrop-cli`: 2 unit + 2 E2E).

### 9. Remaining Tasks
- Implement `meshdrop-storage`, Phase 2 data streams, resume negotiation, and chunk-size benchmarks in Phase 2.

### 10. Next Objective
- **Phase 2 — File Transfer Engine** (awaiting explicit user approval).

---

## Session 4 — 2026-11-27 (Phase 1.6: Final Engineering Hardening & Architecture Freeze)

### 1. Date
2026-11-27

### 2. Phase
Phase 1.6 — Final Engineering Hardening & Architecture Freeze

### 3. Features Implemented & Hardened
- **Cancellation-Safe CLI Interactive Approval (`meshdrop-cli/src/approval.rs`):** Replaced per-offer `spawn_blocking` `stdin` reads with a single process-wide `ApprovalBroker` thread, bounded request queue (`16`), monotonic `request_id` tagging, RAII `PendingApprovalGuard`, and stale-input discard after timeouts/cancellations.
- **Safe-by-Default Transport Orchestration (`meshdrop-transport`):** Removed public raw server `accept` / `handle_receiver_offer` entry points; all public server APIs (`MeshDropServer::serve`, `MeshDropServer::accept_managed` returning RAII `ManagedPeerSession`) enforce `AdmissionController` and `SessionLimits`.
- **Deterministic Offer Digest `MDCO-v1` (`meshdrop-core`):** Implemented `canonical_offer_bytes()` and `canonical_offer_digest()` using fixed-width big-endian integers, Unicode NFC normalization, sorted file arrays, explicit `0x00`/`0x01` presence tags, and domain tag `"MESHDROP-OFFER-V1\0"` with exact 135-byte golden vector verified by unit tests.
- **Explicit Capability Negotiation (`meshdrop-core`, `meshdrop-protocol`, `meshdrop-transport`):** Added `PeerCapabilities`, `NegotiatedCapabilities`, `negotiate_capabilities()`, and `ClientHello`/`ServerHello` capability intersection with dual-side verification.
- **Core `Transfer` State Machine (`meshdrop-core/src/state.rs`):** Implemented `Transfer` aggregate with legal/illegal transitions, role checks, terminal states, recoverable failure resume transitions, cancellation, and identity/offer binding checks.
- **CLI E2E Port Race Fix (`meshdrop-cli/tests/cli_e2e.rs`):** Replaced UDP probe-and-drop with `127.0.0.1:0` OS port assignment parsed directly from receiver stdout.
- **Storage Safety, Windows Replacement & Resource Limits Design:** Finalized TOCTOU-free handle-relative (`O_NOFOLLOW` / `FILE_FLAG_OPEN_REPARSE_POINT`) traversal, `manifest.cbor` durability, Win32 `ReplaceFileW`/`MoveFileExW` sharing-violation retries, and provisional Phase 2 aggregate resource limit table in `docs/SYSTEM_DESIGN.md` and `ADR-0006`.

### 4. Files Created or Modified
- Created:
  - `rust/crates/meshdrop-core/src/{capabilities.rs,state.rs}`
  - `rust/crates/meshdrop-cli/src/approval.rs`
  - `docs/decisions/ADR-0006-canonical-offer-capabilities-and-storage-safety.md`
- Modified:
  - `rust/crates/meshdrop-core/src/{error.rs,types.rs,lib.rs}`
  - `rust/crates/meshdrop-protocol/src/{messages.rs,lib.rs}`
  - `rust/crates/meshdrop-transport/src/{error.rs,transport.rs,lib.rs}`
  - `rust/crates/meshdrop-transport/examples/phase1_benchmark.rs`
  - `rust/crates/meshdrop-transport/tests/quic_integration.rs`
  - `rust/crates/meshdrop-cli/src/main.rs`
  - `rust/crates/meshdrop-cli/tests/cli_e2e.rs`
  - `README.md`, `docs/{README.md,ARCHITECTURE.md,SYSTEM_DESIGN.md,PROTOCOL.md,SECURITY.md,THREAT_MODEL.md,TESTING.md,ROADMAP.md,CHANGELOG.md,DEVELOPMENT_LOG.md}`

### 5. Technical Decisions
- Documented in `ADR-0006`: single-reader `ApprovalBroker`, managed-only server public API, `MDCO-v1` deterministic binary preimage over generic CBOR canonicalization, explicit `PeerCapabilities` intersection, pure `Transfer` aggregate, and handle-relative/no-reparse-point storage blueprint.

### 6. Problems Encountered & Fixed
- Fixed `safe_accept_managed_enforces_admission_bounds_and_releases_on_drop` sequential deadlock by driving `client.connect` and `server.accept_managed` concurrently via `tokio::join!`.
- Extracted `Transfer::is_awaiting_decision()` helper to satisfy `clippy::match_like_matches_macro` cleanly without code duplication.

### 7. Tests Performed
- `cargo fmt --all -- --check`
- `cargo clippy --workspace --all-targets --all-features -- -D warnings`
- `cargo test --workspace --all-targets`

### 8. Test Results
- `cargo fmt --all -- --check`: **PASS**
- `cargo clippy --workspace --all-targets --all-features -- -D warnings`: **PASS (0 warnings)**
- `cargo test --workspace --all-targets`: **PASS — 53/53 tests** (`meshdrop-core`: 19, `meshdrop-protocol`: 7, `meshdrop-transport`: 19, `meshdrop-cli`: 6 unit + 2 E2E).

### 9. Remaining Tasks
- Implement `meshdrop-storage`, Phase 2 unidirectional file data streams, resume negotiation, and chunk-size benchmarks upon Phase 2 approval.

### 10. Next Objective
- **Phase 2 — File Transfer Engine** (awaiting explicit user approval).
