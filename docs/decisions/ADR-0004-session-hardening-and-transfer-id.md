# ADR-0004: Session Hardening, Bounded Admission Control, and CSPRNG TransferId

**Date:** 2026-11-27  
**Status:** Accepted  
**Phase:** Phase 1.5

---

## Context

Phase 1's `meshdrop-cli receive` accepted connections sequentially with no handshake/control/approval deadlines and derived `TransferId` from `SystemTime::now()` + `process::id()`. A single stalled peer could occupy the receiver indefinitely, and predictable `TransferId`s risk collisions across fast concurrent invocations.

## Problem

1. How should the receiver bound concurrent sessions, enforce stage-by-stage timeouts, and support clean shutdown without spawning unbounded Tokio tasks?
2. How should 128-bit `TransferId` values be generated safely across platforms?

## Decisions

1. **Bounded Admission & Deadlines (`meshdrop-transport::session`):**
   - Enforce `SessionLimits` (`tls_handshake_timeout = 5s`, `client_hello_timeout = 5s`, `control_message_timeout = 10s`, `approval_timeout = 60s`, `max_concurrent_sessions = 16`, `max_sessions_per_peer = 2`, `max_pending_handshakes = 32`, `shutdown_grace_period = 2s`).
   - Use Tokio `Semaphore` + per-`DeviceId` active counters wrapped in RAII `SessionGuard` so dropped/timed-out/cancelled tasks always release permits.
   - Drive active sessions inside a bounded `tokio::task::JoinSet` via `MeshDropServer::serve` with cooperative cancellation (`ShutdownSignal` backed by `tokio::sync::watch`).
2. **CSPRNG `TransferId` (`meshdrop-core::TransferId::new_random`):**
   - Use `getrandom::fill(&mut [u8; 16])` (already in the dependency graph via `quinn`/`ring`), backed by the OS CSPRNG (`BCryptGenRandom` on Windows, `getrandom(2)` on Linux/Android).
   - Document explicitly that `TransferId` provides collision resistance only and never authorizes access or resume without matching authenticated `DeviceId` + `canonical_offer_digest`.

## Consequences

- Slow-loris peers, stalled handshakes, and abandoned connections are reclaimed deterministically within configured deadlines.
- `meshdrop-core` gains `getrandom = "0.4"` (zero new transitive crates added to `Cargo.lock`).
