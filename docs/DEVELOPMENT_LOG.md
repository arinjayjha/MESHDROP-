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
- **Phase 2 — File Transfer Engine** (completed in Session 5).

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
- **Phase 2 — File Transfer Engine** (completed in Session 5 below).

---

## Session 5 — 2026-11-28 (Phase 2: Production-Grade File Transfer Engine)

### 1. Date
2026-11-28

### 2. Phase
Phase 2 — Production-Grade File Transfer Engine

### 3. Features Implemented
- **Milestone 2A (`meshdrop-core`, `meshdrop-protocol`):** Added `ProtocolVersion::V1_1`, `PeerCapabilities::phase2_default()`, `FileId`, `ChunkGeometry`, `ChunkBitmap`, `FileResumeStatus`, `FileResumeState`, `TransferResourceLimits`, `ProgressMetrics`, `validate_flat_filename()`, `serde_bytes_compact`, Phase 2 control messages (`TransferResumeRequest`/`Response`, `TransferProgress`, `TransferPause`, `TransferCancel`, `TransferComplete`, `TransferFailure`), `MAX_FRAME_SIZE = 2 MiB`, and binary data-plane stream framing (`MDF1`/`MDC1`/`MDE1`).
- **Milestone 2B (`meshdrop-storage`):** Implemented `VerifiedDestination` (`cap-std` + Windows `FILE_FLAG_OPEN_REPARSE_POINT` NTFS junction checks), `fs4` exclusive locking (`manifest.lock`), BLAKE3-verified `manifest.cbor` durability checkpoints (`DEFAULT_DURABILITY_CHECKPOINT_CHUNKS = 16`), 7-point `FaultPoint` crash testing, non-overwriting atomic commits (`hard_link` + `create_new` fallback + Windows sharing-violation retries), stale directory cleanup, and `SenderStateStore` restart verification.
- **Milestones 2C–2F (`meshdrop-transport`):** Implemented `MeshDropServer::bind_phase2`, `serve_transfers`, `ManagedPeerSession::handle_transfer`, `MeshDropClient::bind_phase2`, `PeerConnection::{send_files, resume_transfer}`, `TransferControlHandle` pause/cancel, bounded double-buffered `O(1)` streaming sender pipeline, single-owner `spawn_blocking` storage actor receiver, graceful `send_terminal_and_drain`, `drain_sessions`, and adversarial wire fault tests.
- **Milestone 2G (`meshdrop-cli`):** Added `receive --destination --chunk-size --max-concurrent-streams --headroom-bytes --metadata-only`, multi-file `send --file ... --chunk-size --state-dir`, `resume --transfer-id`, live progress/throughput/ETA reporting, Ctrl+C clean pause/checkpoint preservation, and multi-process E2E tests including live `kill()` + resume recovery across OS processes.
- **Release Benchmarks (`phase2_benchmark` & dual-process CLI profiling):** Benchmarked `10 MB`, `100 MB`, and `1024 MB` across `64 KiB`, `256 KiB`, `1 MiB`, and `4 MiB` chunks, multi-stream scaling (`1/2/4`), resume recovery latency, and per-process peak working-set RAM/CPU (`docs/PERFORMANCE.md`).

### 4. Files Created or Modified
- Created:
  - `rust/crates/meshdrop-core/src/chunk.rs`
  - `rust/crates/meshdrop-protocol/src/data_plane.rs`
  - `rust/crates/meshdrop-storage/src/{fs_safety.rs,manifest.rs,engine.rs,sender_state.rs}`
  - `rust/crates/meshdrop-storage/tests/storage_tests.rs`
  - `rust/crates/meshdrop-transport/src/transfer.rs`
  - `rust/crates/meshdrop-transport/tests/transfer_integration.rs`
  - `rust/crates/meshdrop-transport/examples/phase2_benchmark.rs`
  - `docs/decisions/ADR-0007-phase2-transfer-engine-storage-and-concurrency.md`
- Modified:
  - `rust/Cargo.toml` (added `cap-std = "4.0"`, `fs4 = "1.1"`)
  - `rust/crates/meshdrop-core/src/{lib.rs,error.rs,types.rs,capabilities.rs}`
  - `rust/crates/meshdrop-protocol/{src/{lib.rs,error.rs,codec.rs,messages.rs}}`
  - `rust/crates/meshdrop-storage/{Cargo.toml,src/{lib.rs,error.rs}}`
  - `rust/crates/meshdrop-transport/{Cargo.toml,src/{lib.rs,error.rs,session.rs,transport.rs}}`
  - `rust/crates/meshdrop-cli/{Cargo.toml,src/main.rs,tests/cli_e2e.rs}`
  - `README.md`, `docs/{README.md,ARCHITECTURE.md,SYSTEM_DESIGN.md,PROTOCOL.md,SECURITY.md,THREAT_MODEL.md,TESTING.md,PERFORMANCE.md,ROADMAP.md,CHANGELOG.md,DEVELOPMENT_LOG.md}`

### 5. Technical Decisions
- Documented in `ADR-0007`: binary `MDF1`/`MDC1`/`MDE1` data plane, zero-`unsafe` `cap-std` + `fs4` + `FILE_FLAG_OPEN_REPARSE_POINT` storage containment, non-overwriting `hard_link`/`create_new` commit, single-owner `spawn_blocking` storage actor + double-buffered pipeline, and empirical justification of `256 KiB` default chunk size.

### 6. Problems Encountered & Fixed
- Preserved `#![forbid(unsafe_code)]` cleanly across Windows NTFS junction defense and exclusive directory locking via `cap-std` + `fs4` + safe `OpenOptionsExt`.
- Avoided CBOR integer-array serialization bloat on 16,384 chunk hashes via `serde_bytes_compact`.
- Fixed Windows handle teardown order so `open_staging_files`, `lock_file`, and `transfer_dir` handles drop strictly prior to removing staging directories.
- Resolved `max_sessions` early `shutdown_grace_period` abort in `serve`/`serve_transfers` via `drain_sessions`, added `send_terminal_and_drain` to avoid QUIC `ApplicationClosed` race on `TransferComplete`/`TransferPause`, handled late `LocalControlCommand::Pause` vs `TransferComplete` races, and fixed a reused cancelled `ShutdownSignal` in the corrupt-manifest resume test.

### 7. Tests Performed
- `cargo fmt --all -- --check`
- `cargo clippy --workspace --all-targets --all-features -- -D warnings`
- `cargo test --workspace --all-targets`
- Release benchmarks: `phase2_benchmark --release` (`micro`, `matrix`, `concurrent`, `resume`) and dual-process `meshdrop-cli --release` RSS/CPU runs.

### 8. Test Results
- `cargo fmt --all -- --check`: **PASS**
- `cargo clippy --workspace --all-targets --all-features -- -D warnings`: **PASS (0 warnings)**
- `cargo test --workspace --all-targets`: **PASS — 78/78 tests** (`meshdrop-core`: 25, `meshdrop-protocol`: 9, `meshdrop-storage`: 9, `meshdrop-transport`: 19 QUIC + 5 transfer, `meshdrop-cli`: 6 unit + 5 E2E).
- Release loopback benchmarks (`i5-1235U`, NVMe SSD): `100 MB @ 256 KiB` median `74.51 MB/s`; `1024 MB` median `74.17 MB/s` (`256 KiB`), `100.97 MB/s` (`1024 KiB`), `126.04 MB/s` (`4096 KiB`); CLI-to-CLI `1024 MB` wall `7.36 s` (`139.14 MB/s`, `154.18 MB/s` in-transfer @ `1 MiB`) using `11.67–15.88 MB` peak RAM per process.

### 9. Remaining Tasks
- Physical two-device Android/desktop Wi-Fi benchmarks and runtime Linux/Android `openat` tests (Phases 4–7).

### 10. Next Objective
- **Phase 3 — Secure Device Pairing** (awaiting explicit user approval before starting).

---

## Session 6 — 2026-11-29 (Phase 2.1: Production Stabilization & Reliability Hardening)

### 1. Date
2026-11-29

### 2. Phase
Phase 2.1 — Production Stabilization & Reliability Hardening

### 3. Issues Resolved
- **P0 — Sender Cancellation vs. QUIC Stream Reset Race (`meshdrop-transport/src/transfer.rs`):** Separated local read halt (`stop_reading`) from QUIC stream reset (`reset_streams`) with dedicated `QUIC_RESET_CANCELLED` (`0x4D44_4358`) / `QUIC_RESET_PAUSED` (`0x4D44_505A`) codes, ordered control-before-reset flushing with bounded `CONTROL_ACK_TIMEOUT` (`2s`), receiver cancellation-probe precedence over generic `Paused` fallback, and deferred atomic destination file promotion to `FinalizeTransfer` so cancelled single- or multi-file transfers never leave finalized destination files stranded.
- **P0 — Multi-File Crash Recovery During `finalize_transfer()` (`meshdrop-storage/src/{manifest.rs, engine.rs}`):** Made `CommitState::Verifying` and `CommitState::Committing` resumable in `open_for_resume()`, persisted pre-commit `finalized_filename` intent in `manifest.cbor` (`schema_version = 2`), and verified destination presence/digest before skipping `Finalized` entries to eliminate duplicate `file (1).ext` artifacts after multi-file crashes.
- **P0 — `Ping`/`Pong` Bypassing `transfer_inactivity_timeout` (`transfer.rs`):** Decoupled `last_payload_progress` / `last_sender_progress` from `Ping`/`Pong` control traffic so only validated chunk frames and durable storage/ack progress advance inactivity timers while `Ping`/`Pong` echoes remain live.
- **P0 — `_transfer_permit` Acquired Before Approval (`transfer.rs`, `session.rs`):** Added isolated `max_pending_approvals = 8` (`try_acquire_pending_approval()`) acquired ahead of `approve()` and deferred `_transfer_permit` acquisition until after approval acceptance so stalled pending approvals never starve approved active transfers.
- **P1 — Global Chunk-Buffer Budget & QUIC Flow-Control Bounds (`session.rs`, `tls.rs`, `transport.rs`, `transfer.rs`):** Implemented shared RAII `ChunkBufferBudget` / `BufferLease` / `BudgetedChunkBuf` (`MAX_BUFFERED_CHUNK_MEMORY = 32 MiB`, `4 KiB` quantum) spanning sender buffers, receiver buffers, and storage queues, plus explicit `quinn::TransportConfig` windows (`4 MiB` stream, `16 MiB` receive/send windows, `8` uni / `4` bidi streams).
- **P1 — Manifest Capacity Scalability (`chunk_index.rs`, `manifest.rs`, `engine.rs`):** Replaced inline per-chunk hash maps in `manifest.cbor` with `MDCI v1` positional fixed-record `.chunks.idx` sidecars (`16 B` header + `49 B` MAC-authenticated entries per chunk), raising manifest capacity to full `64 GiB` file / `256 GiB` transfer limits in `O(1)` memory.
- **P1 — Staging Quota TOCTOU Race (`engine.rs`):** Added `QuotaCoordinator` + `PendingQuotaGuard` reserving worst-case byte budgets before `approve()`.
- **P1 — Control Validation & Background Task Cleanup (`messages.rs`, `transfer.rs`):** Implemented `.validate()` for `TransferResumeRequest` and `TransferProgress` and ensured background stream tasks are explicitly stopped/joined on early errors.
- **P2 — Progress Accounting & Filesystem Polish (`core`, `storage`, `transport`):** Fixed transfer-cumulative monotonic `verified_chunks` and `0`-byte file completion counts across sender & receiver `TransferProgressEvent`s (including final `TransferComplete` local progress emission), enforced `MAX_FILENAME_SEGMENT_BYTES = 255` and UTF-8-safe collision candidate clamping, added dangling-symlink ancestor checks, pinned `SenderStateStore` root directory handles via `Arc<Dir>`, and verified missing `.part` / corrupt `.chunks.idx` quarantine behavior.
- **Phase 3 Identity ADR & Test/Benchmark Reliability:** Authored `ADR-0008` (SPKI `DeviceId`, keystore boundaries, dynamic `TrustStore`, storage migration impact), fixed Windows UDP ephemeral-port/ICMP race in `quic_integration::connection_to_unreachable_port_times_out_cleanly`, updated `phase2_benchmark.rs` (`n = 10` per metric), ran release benchmarks, and completed 10 consecutive full-workspace test runs.

### 4. Files Created or Modified
- Created:
  - `rust/crates/meshdrop-storage/src/chunk_index.rs`
  - `docs/decisions/ADR-0008-phase3-identity-spki-and-dynamic-trust-store.md`
- Modified:
  - `rust/Cargo.lock` (`meshdrop-transport` dev-dependency edge on existing workspace `ciborium`)
  - `rust/crates/meshdrop-core/src/{lib.rs, types.rs}`
  - `rust/crates/meshdrop-protocol/src/{lib.rs, messages.rs}`
  - `rust/crates/meshdrop-storage/{src/{lib.rs, manifest.rs, fs_safety.rs, sender_state.rs, engine.rs}, tests/storage_tests.rs}`
  - `rust/crates/meshdrop-transport/{Cargo.toml, src/{lib.rs, tls.rs, session.rs, transport.rs, transfer.rs}, tests/{quic_integration.rs, transfer_integration.rs}, examples/phase2_benchmark.rs}`
  - `rust/crates/meshdrop-cli/src/main.rs`
  - `README.md`, `docs/{README.md, ARCHITECTURE.md, SYSTEM_DESIGN.md, PROTOCOL.md, SECURITY.md, THREAT_MODEL.md, TESTING.md, PERFORMANCE.md, ROADMAP.md, CHANGELOG.md, DEVELOPMENT_LOG.md}`, `docs/decisions/ADR-0007-phase2-transfer-engine-storage-and-concurrency.md`

### 5. Verification Results (Post-Final-Code-Edit)
- `cargo fmt --all -- --check`: **PASS**
- `cargo clippy --workspace --all-targets --all-features -- -D warnings`: **PASS (0 warnings)**
- `cargo build --workspace --release`: **PASS** (`37.85s`)
- `cargo test --workspace --all-targets` (**10 consecutive runs**, `CARGO_INCREMENTAL=0`): **10/10 PASS — `90/90` passed per run (`900/900` total), `0` failed, `0` ignored** (Run 1: `53.72s`; Runs 2–10: `41.43s–46.05s`)
- Release benchmarks (`cargo run --release -p meshdrop-transport --example phase2_benchmark -- all`, `n = 10`): `100 MB @ 256 KiB` median `78.23 MB/s` (`p95 1409.99 ms`), `1024 MB @ 256 KiB` median `78.53 MB/s` (`p95 13759.54 ms`), `1024 MB @ 1024 KiB` median `81.92 MB/s` (`p95 12881.93 ms`), `resume(100 MB @ 256 KiB)` `pause_flush` median `16.77 ms` (`p95 23.50 ms`), `resume_total` median `1140.14 ms` (`p95 1278.20 ms`, `70.51 MB/s` remaining).

### 6. Next Objective
- **Phase 3 — Secure Device Pairing** (awaiting explicit user approval before starting; design frozen in `ADR-0008`).

---

## Session 7 — 2026-12-04 (Phase 3: Secure Device Pairing)

### 1. Phase
Phase 3 — SPKI identity, QR pairing, dynamic trust store (`ADR-0008` implemented).

### 2. Delivered
- SPKI-anchored `DeviceId` (domain-separated BLAKE3 `derive_key`) parsed via `rustls::server::ParsedCertificate`; ALPN cutover to `meshdrop/2`.
- Persistent device key in a junction/symlink-refusing `StateDir`; certificates re-issued per load with stable identity.
- `TrustStore` with BLAKE3-enveloped atomic persistence, cross-process merge and hot reload; implements `TrustResolver`.
- `PeerPolicy` (`AnyAuthenticated` / `Pinned` / `Trusted`) evaluated per handshake, before each offer/resume, and after approval.
- Pairing over dedicated ALPN `meshdrop-pair/1` with channel-bound proofs (TLS exporter), single-use 120 s invites, 3-strike burn.
- CLI: `identity`, `pair host|join` (terminal QR via `qrcode`), `trust list|revoke|remove|rename`, paired-only `receive`, `send --to`.

### 3. Decisions
- BLAKE3 instead of SHA-256 for SPKI ids (single hash primitive; domain separation guarantees no confusion with legacy ids).
- Clean cutover with re-pairing (no dual-format ids) signalled by the ALPN bump.
- Persist only the private key; certificates are disposable wrappers.

### 4. Verification
- `cargo fmt --all -- --check`: PASS
- `cargo clippy --workspace --all-targets --all-features -- -D warnings`: PASS
- `cargo test --workspace --all-targets`: **PASS — 107/107**

### 5. Next Objective
- Phase 4 — UniFFI bindings (`meshdrop-ffi`) and the native Android app.


---

## Session 8 — 2026-12-04 (Phases 4–8: Android App, Discovery, Reliability, Performance/Security, Production Readiness)

### 1. Phase
Phases 4–8 (`ADR-0009`).

### 2. Delivered
- `meshdrop-ffi`: UniFFI 0.33 `MeshDropNode` + `PairingSession` + `NodeEventListener`, typed `MeshDropError`, engine-owned Tokio runtime, background send/resume/pause/cancel jobs, paired-only receiver with explicit offer decisions, discovery. New build-tool crate `uniffi-bindgen`.
- `meshdrop-transport::discovery` (mDNS/DNS-SD) and the backward-compatible `transfer_port` pairing extension. `SenderStateStore::list()`.
- Android app: Gradle builds the Rust library (cargo-ndk, 3 ABIs) and generates bindings. Modules:
  - `:core`: `MeshDropEngine` with Flows.
  - `:data`: Room history, DataStore, `FileStager`, `FilePublisher`, `TransferCoordinator`, `DiscoveryManager`.
  - `:features`: 11 Compose screens.
  - `:app`: foreground service, notifications with actions, share-sheet intake.
- Reliability: `INTERRUPTED` recovery, staging sweep, resumable sends listed after restart, low-storage auto-decline, superseded-row cleanup on resume.
- Phase 7: `ffi_benchmark` (release, loopback) and the binary/APK size report. Security test matrix and threat-model rows for FFI, Android and discovery.
- Phase 8:
  - CI workflows for Rust (three-OS tests, audit) and Android (APK, tests, lint), plus a tagged release workflow.
  - Scripts, a release profile (thin LTO), and the API reference, database schema, deployment guide, diagrams and README.

### 3. Issues Found & Fixed
- A UniFFI error field named `message` collides with `Throwable.message` in Kotlin and stops the generated code compiling. Renamed to `detail`.
- Pairing recorded the peer's ephemeral pairing port. `transfer_port` now carries the real receive port, and Android uses the fixed port 47820 so invites and adverts stay valid.
- `[::]` binds are not dual-stack on Windows. The receiver binds `0.0.0.0`.
- Engine job ids restart per process, so Room rows are keyed `<session>-<job>`.
- A service off/on race could stop a freshly started receiver. A new instance now waits for the previous teardown.
- `cargo audit` warnings:
  - Replaced the unmaintained `rustls-pemfile` with `rustls-pki-types` `PemObject`.
  - Updated the yanked `pin-project-lite`.
  - Documented an ignore for `basic-toml`, which is reached only through the build-time binding generator and is verified absent from the shipped `.so`.
- Lint: `NewApi` on UniFFI's runtime-guarded `java.lang.ref.Cleaner` probe is suppressed for generated sources only. The service notification update now goes through the permission-checked helper.
- The root README CLI demo had mangled `\t`/`\r`/`\n` escape sequences from an earlier scripted edit. Rewritten.

### 4. Verification
- `cargo fmt --all -- --check`: PASS · `cargo clippy … -D warnings`: PASS · `cargo test --workspace --all-targets`: **PASS — 111/111** · `cargo audit --deny warnings`: PASS
- `./gradlew assembleDebug assembleRelease testDebugUnitTest lintDebug :data:assembleDebugAndroidTest`: **BUILD SUCCESSFUL**. JVM tests 8/8; lint 0 errors; R8 release APK 21.9 MiB (3 ABIs, unsigned).
- Not executed (needs hardware): instrumented tests, the manual two-phone plan, and Wi-Fi/battery profiling.

### 5. Next Objective
- Run the device test plan and Phase 7 hardware measurements; then Phase 9 (other platforms, Keystore-wrapped key, Wi-Fi Direct).
