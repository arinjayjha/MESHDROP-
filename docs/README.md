# MeshDrop Documentation Index

Welcome to the MeshDrop engineering documentation. All documentation is maintained alongside code changes.

## Core Documents

| Document | Purpose | Status |
| :--- | :--- | :--- |
| [ARCHITECTURE.md](ARCHITECTURE.md) | System architecture, crates, Android modules & diagrams | Phase 8 |
| [SYSTEM_DESIGN.md](SYSTEM_DESIGN.md) | Safe orchestration, `Transfer` state machine, storage engine & bounded chunk-buffer pipeline | Phase 2.1 |
| [PROTOCOL.md](PROTOCOL.md) | Capabilities, `MDCO-v1`, data plane, pairing (`meshdrop-pair/1`) & mDNS discovery | Phase 5 |
| [SECURITY.md](SECURITY.md) | Security controls (transport, storage, identity, Android/FFI) & Phase 7 test matrix | Phase 7 |
| [THREAT_MODEL.md](THREAT_MODEL.md) | Trust boundaries & STRIDE mitigations incl. FFI, Android & discovery | Phase 7 |
| [API_REFERENCE.md](API_REFERENCE.md) | UniFFI `MeshDropNode` / Kotlin `MeshDropEngine` API | Phase 4 |
| [DATABASE_SCHEMA.md](DATABASE_SCHEMA.md) | Engine state files, Room history schema & recovery rules, DataStore keys | Phase 6 |
| [DEPLOYMENT.md](DEPLOYMENT.md) | Toolchain, local builds, signing, CI and release process | Phase 8 |
| [TESTING.md](TESTING.md) | Rust, FFI and Android test suites & manual device test plan | Phase 8 |
| [PERFORMANCE.md](PERFORMANCE.md) | Measured loopback benchmarks incl. Phase 7 FFI path & binary sizes | Phase 7 |
| [ROADMAP.md](ROADMAP.md) | Phased delivery plan (Phases 0–9) & completion gates | Phase 8 |
| [DEVELOPMENT_LOG.md](DEVELOPMENT_LOG.md) | Chronological session-by-session engineering log | Active |
| [CHANGELOG.md](CHANGELOG.md) | Versioned release and milestone changelog | Active |

## Architecture Decision Records (ADRs)

- [ADR-0001: Project Architecture & Monorepo Structure](decisions/ADR-0001-project-architecture.md)
- [ADR-0002: Wire Serialization Format (CBOR) and Length-Prefixed Framing](decisions/ADR-0002-wire-protocol-cbor-framing.md)
- [ADR-0003: TLS 1.3 Mutual Authentication and Certificate Fingerprint Pinning](decisions/ADR-0003-mtls-fingerprint-verification.md)
- [ADR-0004: Session Hardening, Bounded Admission Control, and CSPRNG TransferId](decisions/ADR-0004-session-hardening-and-transfer-id.md)
- [ADR-0005: Phase 2 Stream Multiplexing and Crash-Consistent Storage Contract](decisions/ADR-0005-phase2-stream-and-storage-contract.md)
- [ADR-0006: Deterministic Offer Digest (MDCO-v1), Capability Model, Safe Orchestration, and Storage Safety](decisions/ADR-0006-canonical-offer-capabilities-and-storage-safety.md)
- [ADR-0007: Phase 2 File-Transfer Engine, Handle-Relative Zero-Unsafe Storage, and Concurrency Architecture](decisions/ADR-0007-phase2-transfer-engine-storage-and-concurrency.md)
- [ADR-0008: Phase 3 Persistent SPKI Identity and Dynamic Trust Store Architecture](decisions/ADR-0008-phase3-identity-spki-and-dynamic-trust-store.md) *(Implemented)*
- [ADR-0009: Android App, UniFFI Boundary, and Platform Integration](decisions/ADR-0009-android-app-ffi-and-platform-integration.md) *(Implemented)*
