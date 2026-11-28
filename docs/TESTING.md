# MeshDrop Testing Guide

**Status:** Phase 1.6 (53 Automated Tests Passing)  
**Last Updated:** 2026-11-27

---

## 1. Automated Test Suite

Run from `rust/`:

```powershell
cd rust
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo test --workspace --all-targets
```

### Observed Test Breakdown (53 Passed, 0 Failed)
1. **`meshdrop-core` (19 unit tests):**
   - `DeviceId` hex/colon parsing & rejection (2 tests)
   - `TransferId::new_random()` CSPRNG uniqueness & hex roundtrip (1 test)
   - Portable/Windows path safety & `portable_collision_key` (2 tests)
   - `DeviceInfo` validation (1 test)
   - `MDCO-v1` deterministic offer digest (file-order & NFC/NFD invariance + exact 135-byte golden vector `a2b6867571c3e0d812d34b33f964c832b8ff24e6399d1851caaa25d0d2742a3a`) (2 tests)
   - Explicit capability negotiation: matching, partial overlap, unsupported mandatory capability, disjoint chunk ranges, invalid/empty/v-mismatch (5 tests)
   - Core `Transfer` state machine: sender/receiver happy paths, rejection/terminal immutability, recoverable vs fatal failures, illegal role/skipped transitions, cancellation, and peer/offer identity binding (6 tests)
2. **`meshdrop-protocol` (7 unit tests):**
   - Full CBOR `ControlMessage` roundtrips (incl. `PeerCapabilities` & `NegotiatedCapabilities`)
   - `ServerHello` negotiated capability invariant checks
   - Oversized header pre-allocation rejection, empty frame, malformed CBOR, truncated frame, and offer metadata/collision/total-sum validation
3. **`meshdrop-transport` (19 integration & security tests in `quic_integration.rs`):**
   - Phase 1 regression: mTLS handshake, accept, reject, wrong server fingerprint, unpinned client cert, missing client cert, version mismatch, spoofed `DeviceId`, oversized frames, unexpected message order, connect timeout, self-signed PEM roundtrip
   - Phase 1.5 hardening: idle peer timeout + recovery, slow partial-header timeout, approval timeout rejection, global/per-peer flood admission, `ShutdownSignal` cancellation
   - Phase 1.6 additions: `capability_negotiation_over_quic_handles_overlap_and_rejects_incompatibilities`, `safe_accept_managed_enforces_admission_bounds_and_releases_on_drop`
4. **`meshdrop-cli` (8 tests: 6 unit + 2 E2E):**
   - Approval coordinator (`approval::tests`, 4 tests): normal approval/rejection/sequential offers, timed-out approval discarding stale input so subsequent offers remain unaffected, 5 consecutive timeouts + simultaneous queue recovery, cancellation & shutdown cleanup
   - Policy & hashing (`tests`, 2 tests): pinned `--auto-accept` enforcement and 0B / small / 2.5 MiB streaming BLAKE3 hashing
   - Multi-process E2E (`tests/cli_e2e.rs`, 2 tests): `two_independent_cli_processes_communicate_over_quic` (binds `127.0.0.1:0` directly and parses actual bound `Address` from stdout — zero port-probe race!) and `receiver_refuses_unpinned_auto_accept_at_cli_startup`.

---

## 2. OS-Specific Behaviors Not Tested on Windows Host
- Unix `0600` private-key file permissions (`#[cfg(unix)]` in `cert.rs`)
- Linux/Android `getrandom(2)` syscall path (Windows executes Windows CNG/PRNG)
- POSIX `openat(O_NOFOLLOW)` and directory `fsync` (designed for Phase 2, not yet implemented)

---

## 3. Manual Two-Computer Wi-Fi Verification
See [`README.md`](../README.md#quick-cli-demo-two-terminals-or-two-lan-pcs) for step-by-step `keygen`, `receive`, and `send` commands.
