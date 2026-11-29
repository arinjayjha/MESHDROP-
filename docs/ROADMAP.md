# MeshDrop Development Roadmap

**Status:** Phase 2.1 Stabilized (Production Stabilization Verified — Ready for Phase 3 Approval)  
**Last Updated:** 2026-11-29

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
| **Phase 3** | Secure Device Pairing | Device identity (`ADR-0008`), QR pairing, fingerprint pinning, dynamic trust store | Next |
| **Phase 4** | Native Android Application | Kotlin/Compose app (11 screens), MVVM, UniFFI integration | Planned |
| **Phase 5** | Device Discovery & Background | mDNS / Android NSD, Foreground Service, notifications | Planned |
| **Phase 6** | Android–Rust Reliability | Room sync, crash/restart recovery, low-storage handling, device tests | Planned |
| **Phase 7** | Performance & Security Engineering | Measured throughput/CPU/memory/battery report & security tests | Planned |
| **Phase 8** | Production Readiness | CI/CD, `cargo audit`, release builds, diagrams, full README | Planned |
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
