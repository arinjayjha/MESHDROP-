# MeshDrop Documentation Index

Welcome to the MeshDrop engineering documentation. All documentation is maintained alongside code changes.

## Core Documents

| Document | Purpose | Status |
| :--- | :--- | :--- |
| [ARCHITECTURE.md](ARCHITECTURE.md) | System architecture, crate status, and Phase 2.1 hardened components | Phase 2.1 |
| [SYSTEM_DESIGN.md](SYSTEM_DESIGN.md) | Safe orchestration, `Transfer` state machine, storage engine & bounded chunk-buffer pipeline | Phase 2.1 |
| [PROTOCOL.md](PROTOCOL.md) | Capability model, `MDCO-v1` offer digest & `v1.1` `MDF1`/`MDC1`/`MDE1` data plane + cancel handshake | Phase 2.1 (`v1.1`) |
| [SECURITY.md](SECURITY.md) | TLS 1.3 mTLS, safe defaults, handle-relative storage, `.chunks.idx` MACs & quota hardening | Phase 2.1 |
| [THREAT_MODEL.md](THREAT_MODEL.md) | Trust boundaries, STRIDE mitigations & Phase 2.1 storage/wire/DoS defenses | Phase 2.1 |
| [TESTING.md](TESTING.md) | Automated unit/integration/E2E suite (`90` tests, 10x soak verified) & two-PC guide | Phase 2.1 |
| [PERFORMANCE.md](PERFORMANCE.md) | Measured Phase 1 & Phase 2.1 release-mode throughput & `n=10` P95 latency benchmarks | Phase 2.1 |
| [ROADMAP.md](ROADMAP.md) | Phased delivery plan (Phases 0–9) & Phase 2.1 stabilization gate | Phase 2.1 |
| [DEVELOPMENT_LOG.md](DEVELOPMENT_LOG.md) | Chronological session-by-session engineering log | Active |
| [CHANGELOG.md](CHANGELOG.md) | Versioned release and milestone changelog | Active |

## Planned Documents (Upcoming Phases)

- `DATABASE_SCHEMA.md` — Room / SQLite schema for transfer history and trusted peers (Phase 4)
- `API_REFERENCE.md` — UniFFI & Rust public API reference (Phase 4/6)
- `DEPLOYMENT.md` — Release build, signing, and distribution guide (Phase 8)

## Architecture Decision Records (ADRs)

- [ADR-0001: Project Architecture & Monorepo Structure](decisions/ADR-0001-project-architecture.md)
- [ADR-0002: Wire Serialization Format (CBOR) and Length-Prefixed Framing](decisions/ADR-0002-wire-protocol-cbor-framing.md)
- [ADR-0003: TLS 1.3 Mutual Authentication and Certificate Fingerprint Pinning](decisions/ADR-0003-mtls-fingerprint-verification.md)
- [ADR-0004: Session Hardening, Bounded Admission Control, and CSPRNG TransferId](decisions/ADR-0004-session-hardening-and-transfer-id.md)
- [ADR-0005: Phase 2 Stream Multiplexing and Crash-Consistent Storage Contract](decisions/ADR-0005-phase2-stream-and-storage-contract.md)
- [ADR-0006: Deterministic Offer Digest (MDCO-v1), Capability Model, Safe Orchestration, and Storage Safety](decisions/ADR-0006-canonical-offer-capabilities-and-storage-safety.md)
- [ADR-0007: Phase 2 File-Transfer Engine, Handle-Relative Zero-Unsafe Storage, and Concurrency Architecture](decisions/ADR-0007-phase2-transfer-engine-storage-and-concurrency.md)
- [ADR-0008: Phase 3 Persistent SPKI Identity and Dynamic Trust Store Architecture](decisions/ADR-0008-phase3-identity-spki-and-dynamic-trust-store.md) *(Proposed for Phase 3)*
