# MeshDrop Development Roadmap

**Status:** Phase 1.6 Complete (Architecture Frozen — Ready for Phase 2 Approval)  
**Last Updated:** 2026-11-27

---

## Phase Overview

| Phase | Name | Primary Deliverable | Status |
| :--- | :--- | :--- | :--- |
| **Phase 0** | Project Planning & Architecture | Monorepo, Cargo workspace, architecture & security docs | **Completed** |
| **Phase 1** | Rust Networking Foundation | QUIC/TLS 1.3 mTLS connection, CBOR control protocol & CLI | **Completed** |
| **Phase 1.5** | Engineering Hardening & Phase 2 Design | Session deadlines/admission, CSPRNG IDs, path safety, safe auto-accept, streaming hash | **Completed** |
| **Phase 1.6** | Final Hardening & Architecture Freeze | Single-reader `ApprovalBroker`, safe-only server API, `MDCO-v1` golden digest, capability negotiation, `Transfer` state machine, handle-relative & Windows durability contracts | **Completed** |
| **Phase 2** | File Transfer Engine | Chunked multi-file transfer, BLAKE3 verification, pause/resume | Next |
| **Phase 3** | Secure Device Pairing | Device identity, QR pairing, fingerprint pinning, trust store | Planned |
| **Phase 4** | Native Android Application | Kotlin/Compose app (11 screens), MVVM, UniFFI integration | Planned |
| **Phase 5** | Device Discovery & Background | mDNS / Android NSD, Foreground Service, notifications | Planned |
| **Phase 6** | Android–Rust Reliability | Room sync, crash/restart recovery, low-storage handling, device tests | Planned |
| **Phase 7** | Performance & Security Engineering | Measured throughput/CPU/memory/battery report & security tests | Planned |
| **Phase 8** | Production Readiness | CI/CD, `cargo audit`, release builds, diagrams, full README | Planned |
| **Phase 9** | Future Platform Expansion | Windows/macOS/iOS clients, Wi-Fi Direct, optional relay | Future |

---

## Phase 1.6 Completion Gate

- [x] Interactive approval no longer leaks blocking tasks (`ApprovalBroker` single reader + `PendingApprovalGuard`).
- [x] Safe server orchestration cannot be accidentally bypassed (`MeshDropServer::serve` & `accept_managed` -> `ManagedPeerSession`).
- [x] Deterministic cross-language offer digest specified and tested (`MDCO-v1` + golden vector `a2b6867571c3e0d812d34b33f964c832b8ff24e6399d1851caaa25d0d2742a3a`).
- [x] Explicit capability negotiation implemented and tested (`PeerCapabilities`, `NegotiatedCapabilities`, `negotiate_capabilities`).
- [x] Core `Transfer` state machine implemented and tested (`meshdrop-core::state`).
- [x] Filesystem safety & TOCTOU prevention design finalized (`SYSTEM_DESIGN.md`).
- [x] Windows manifest replacement & finalization strategy documented (`SYSTEM_DESIGN.md`).
- [x] Aggregate resource limits specified (`SYSTEM_DESIGN.md`).
- [x] CLI E2E UDP port-probe race eliminated (`127.0.0.1:0` stdout address discovery).
- [x] Existing Phase 1 tests, `cargo fmt`, strict `cargo clippy`, and `cargo test --workspace --all-targets` pass (53/53 tests).
- [x] Documentation and development log updated.
