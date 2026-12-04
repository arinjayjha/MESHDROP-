# MeshDrop Development Roadmap

**Status:** Phases 0–8 Completed (on-device measurements pending hardware) — Phase 9 Future  
**Last Updated:** 2026-12-04

---

## Phase Overview

| Phase | Name | Primary Deliverable | Status |
| :--- | :--- | :--- | :--- |
| **Phase 0** | Project Planning & Architecture | Monorepo, Cargo workspace, architecture & security docs | **Completed** |
| **Phase 1** | Rust Networking Foundation | QUIC/TLS 1.3 mTLS connection, CBOR control protocol & CLI | **Completed** |
| **Phase 1.5** | Engineering Hardening & Phase 2 Design | Session deadlines/admission, CSPRNG IDs, path safety, safe auto-accept, streaming hash | **Completed** |
| **Phase 1.6** | Final Hardening & Architecture Freeze | Single-reader `ApprovalBroker`, safe-only server API, `MDCO-v1` golden digest, capability negotiation, `Transfer` state machine, handle-relative & Windows durability contracts | **Completed** |
| **Phase 2** | File Transfer Engine | Chunked multi-file QUIC streaming (`MDF1`/`MDC1`/`MDE1`), zero-`unsafe` `meshdrop-storage` (`cap-std`/`fs4`), BLAKE3 verification, pause/resume, `meshdrop-cli` & release benchmarks | **Completed** |
| **Phase 2.1** | Production Stabilization & Hardening | Ordered cancel handshake, transactional `finalize_transfer()`, `.chunks.idx` `O(1)` sidecar (`64 GiB`/`256 GiB`), `ChunkBufferBudget`, quota TOCTOU guard, `max_pending_approvals` isolation, payload inactivity clock, `ADR-0008`, 10x soak (`90/90`) | **Completed** |
| **Phase 3** | Secure Device Pairing | Device identity (`ADR-0008`), QR pairing, fingerprint pinning, dynamic trust store | **Completed** |
| **Phase 4** | Native Android Application | Kotlin/Compose app, MVVM, UniFFI integration | **Completed** |
| **Phase 5** | Device Discovery & Background | mDNS discovery, Foreground Service, notifications | **Completed** |
| **Phase 6** | Android–Rust Reliability | Room sync, crash/restart recovery, low-storage handling, device tests | **Completed** (device run pending) |
| **Phase 7** | Performance & Security Engineering | Measured throughput/CPU/memory/battery report & security tests | **Completed** (loopback + static; Wi-Fi/battery pending hardware) |
| **Phase 8** | Production Readiness | CI/CD, `cargo audit`, release builds, diagrams, full README | **Completed** |
| **Phase 9** | Future Platform Expansion | Windows/macOS/iOS clients, Wi-Fi Direct, optional relay | Future |

---

## Phase 2 Completion Gate

- [x] `ProtocolVersion::V1_1` (`ClientHello`/`ServerHello` downgrade compatible) + Phase 2 control messages + binary `MDF1`/`MDC1`/`MDE1` data plane (`meshdrop-core`, `meshdrop-protocol`).
- [x] Zero-`unsafe` handle-relative `meshdrop-storage` (`cap-std` + `fs4` + Win32 `FILE_FLAG_OPEN_REPARSE_POINT`), batched checkpoints, non-overwriting atomic commits (`report (1).ext`), stale cleanup, and `SenderStateStore`.
- [x] 7-point deterministic fault injection (`FaultPoint`) + Windows `mklink /J` junction tests (`9/9` storage tests).
- [x] Double-buffered `O(1)` streaming sender/receiver transfer engine (`MAX_CONCURRENT_DATA_STREAMS = 4`, `MAX_BUFFERED_CHUNK_MEMORY = 32 MiB`), live progress, Ctrl+C/shutdown pause preservation, and adversarial wire fault tests (`24/24` transport tests).
- [x] Upgraded `meshdrop-cli` (`receive --destination`, multi-file `send --file`, `resume --transfer-id`) with 5 two-process CLI E2E tests including live `kill()` + resume (`11/11` CLI tests).
- [x] Release-mode benchmarks (`phase2_benchmark` + dual-process `meshdrop-cli` RSS/CPU measurement across 10 MB, 100 MB, 1024 MB and 64 KiB..4 MiB chunks) documented in `docs/PERFORMANCE.md` + `ADR-0007`.
- [x] `cargo fmt --all -- --check`, strict `cargo clippy --workspace --all-targets --all-features -- -D warnings`, and `cargo test --workspace --all-targets` (`78/78` passing at Phase 2 baseline).

---

## Phase 2.1 Stabilization Gate (`2026-11-29`)

- [x] Ordered two-stage cancellation (`stop_reading` -> `TransferCancel` -> `CONTROL_ACK_TIMEOUT` -> `QUIC_RESET_CANCELLED`) + deferred transactional `FinalizeTransfer` preventing stranded files on cancel.
- [x] Transactional multi-file crash recovery (`CommitState::Verifying`/`Committing` resumable, pre-commit `finalized_filename` intent, destination validation before skipping `Finalized` entries).
- [x] Payload-only `transfer_inactivity_timeout` (immune to `Ping`/`Pong` keepalives), isolated `max_pending_approvals` (`8`) vs `max_active_transfers` (`4`) acquired strictly after approval.
- [x] Shared global `ChunkBufferBudget` (`32 MiB`) across transfers & queues + bounded `quinn` windows (`4 MiB`/`16 MiB`), atomic `QuotaCoordinator` + `PendingQuotaGuard`, positional `.chunks.idx` (`MDCI v1`) enabling full `64 GiB`/`256 GiB` transfers.
- [x] Full `TransferResumeRequest` & `TransferProgress` `.validate()` enforcement, task-join cleanup on early sender errors, transfer-cumulative monotonic progress accounting (including `0`-byte files), `255`-byte segment/collision clamping, dangling-symlink ancestor checks, handle-pinned `SenderStateStore`, and `ADR-0008` Phase 3 Identity Architecture frozen.
- [x] `cargo fmt --all -- --check`, strict `clippy`, `--release` build, `n = 10` release benchmarks (`phase2_benchmark -- all`), and **10 consecutive runs** of `cargo test --workspace --all-targets` (**`90/90` passing per run, `900/900` total, `0` failures, `0` ignored**).

---

## Phase 3 Completion Gate (`2026-12-04`)

- [x] SPKI-anchored `DeviceId` (`DeviceId::from_spki_der`, domain-separated BLAKE3) with full X.509 parsing; ALPN cutover `meshdrop/1` → `meshdrop/2`.
- [x] Persistent device key (`load_or_create_identity`, `StateDir`, certificate re-issued per load without identity change).
- [x] Durable hot-reloadable `TrustStore` (`trust.cbor`) implementing `TrustResolver`; trust/revoke/remove/rename; cross-process merge + `reload_if_changed()`.
- [x] `PeerPolicy::{AnyAuthenticated, Pinned, Trusted}` enforced per TLS handshake, before every offer/resume, and after approval.
- [x] QR / link pairing over `meshdrop-pair/1` (`PairingHost`, `join_pairing`) with channel-bound constant-time proofs, single-use 120 s invites, 3-strike burn.
- [x] CLI: `identity`, `pair host|join` (terminal QR), `trust list|revoke|remove|rename`, `receive` paired-only mode, `send --to <label>`, profile-aware `resume`.
- [x] `cargo fmt --check`, strict `clippy -D warnings`, and `cargo test --workspace --all-targets` (**`107/107` passing**).

## Phases 4–6 Completion Gate (`2026-12-04`, [ADR-0009](decisions/ADR-0009-android-app-ffi-and-platform-integration.md))

- [x] `meshdrop-ffi` UniFFI 0.33 `MeshDropNode` API + `NodeEventListener`. Kotlin bindings are generated from the built library by Gradle, and cargo-ndk builds arm64-v8a, armeabi-v7a and x86_64.
- [x] Android project (`:core`/`:data`/`:features`/`:app`). It has 11 Compose screens, QR show/scan pairing, send via the picker or share sheet, transfers with pause/resume/cancel, history and settings.
- [x] mDNS discovery (`_meshdrop._udp.local.`) with a browse/advertise arbiter and a Wi-Fi multicast lock. The `transfer_port` pairing extension records real receiver addresses.
- [x] `dataSync` foreground receive service. Notifications with Accept/Decline actions, ongoing progress and results. Android 15 `onTimeout` handled.
- [x] Room history v1 (exported schema), DataStore settings, crash/restart recovery (`INTERRUPTED`, staging sweep, resumable sends), low-storage auto-decline, MediaStore publishing.
- [x] `node_e2e` FFI end-to-end tests, JVM unit tests and instrumented DAO tests (compiled).
- [ ] Execute the instrumented tests and the manual two-phone plan (`TESTING.md`) on physical devices.

## Phases 7–8 Completion Gate (`2026-12-04`)

- [x] Phase 7 FFI-path release benchmark (`ffi_benchmark`), binary/APK size report and security test matrix (`PERFORMANCE.md` §7, `SECURITY.md` §5).
- [ ] Wi-Fi 5/6 phone-to-phone throughput, CPU, battery and thermal profiling (needs hardware; method in `PERFORMANCE.md` §7.4).
- [x] CI (`rust.yml`, `android.yml`), tagged releases (`release.yml`), `cargo audit --deny warnings` clean, release profile and R8 release APK, verify/build scripts.
- [x] Docs: API reference, database schema, deployment guide, architecture diagrams, README.
- [x] Gate: fmt ✔, clippy `-D warnings` ✔, `cargo test --workspace --all-targets` **111/111** ✔, Android build + 8/8 JVM tests + lint ✔.

## Phase 9 (Future)

Windows/macOS/iOS clients on the same `meshdrop-ffi`; Keystore-wrapped device key on Android; Wi-Fi Direct / hotspot fallback for networks without client-to-client connectivity; an optional relay for different networks; per-source UDP rate-limiting.
