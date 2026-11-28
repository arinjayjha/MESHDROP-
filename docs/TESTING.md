# MeshDrop Testing Guide

**Status:** Phase 2 Complete (78 Automated Tests Passing)  
**Last Updated:** 2026-11-28

---

## 1. Automated Test Suite

Run from `rust/`:

```powershell
cd rust
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo test --workspace --all-targets
```

### Observed Test Breakdown (78 Passed, 0 Failed)
1. **`meshdrop-core` (25 unit tests):**
   - `DeviceId` hex/colon parsing & rejection (`2`), `TransferId::new_random()` & hex roundtrip (`1`), `DeviceInfo` validation (`1`)
   - Path/filename safety: portable & Windows hazards, `portable_collision_key`, `canonical_file_entries` & flat-filename enforcement (`3`)
   - `MDCO-v1` deterministic offer digest + exact 135-byte golden vector (`2`)
   - Explicit capability negotiation & `PeerCapabilities::phase2_default()` downgrade fallback (`5`)
   - Core `Transfer` state machine lifecycle, transitions, failures, and identity binding (`6`)
   - Phase 2 chunk engine (`chunk.rs`, `5`): chunk size bounds/alignment, geometry offsets & tail, `ChunkBitmap` operations/padding/missing iterator, bitmap size limit rejection, and `ProgressMetrics` non-synthetic calculations
2. **`meshdrop-protocol` (9 unit tests):**
   - All Phase 1 & Phase 2 CBOR `ControlMessage` variants (`TransferResumeRequest`, `TransferResumeResponse`, `TransferProgress`, `TransferPause`, `TransferCancel`, `TransferComplete`, `TransferFailure`), `ServerHello` capabilities, bitmap/resume response invariant checks, and offer/framing rejections (`7`)
   - Binary data-plane stream framing (`MDF1` / `MDC1` / `MDE1`) validation, sparse gap ordering, and header/trailer/payload fault rejection (`2`)
3. **`meshdrop-storage` (9 integration & Windows tests in `tests/storage_tests.rs`):**
   - Manifest envelope serialization, BLAKE3 tamper detection, exclusive `fs4` lock + resume revalidation & corrupt manifest quarantine (`2`)
   - Flat filename / missing hash / duplicate chunk rejections (`1`)
   - Whole-file BLAKE3 mismatch blocking finalization, non-colliding `name (N).ext` atomic commit & empty file handling, staging quota & free-space limits (`3`)
   - Expired & committed staging directory cleanup (`1`)
   - **7-point deterministic fault injection (`FaultPoint`):** BeforeChunkWrite, BeforeFileSync, BeforeManifestWrite, DuringManifestReplace, BeforeWholeFileVerify, BeforeFileFinalize, AfterFileFinalizeBeforeManifestUpdate (`1`)
   - **Windows NTFS junction containment (`windows_ntfs_junctions_in_dest_root_or_staging_are_rejected`):** Verifies `mklink /J` junctions inside `dest_root` and `.meshdrop-staging` are blocked safely (`1`)
4. **`meshdrop-transport` (24 integration tests across `quic_integration.rs` + `transfer_integration.rs`):**
   - `quic_integration.rs` (`19`): Phase 1–1.6 mTLS handshake, fingerprint pinning, deadlines, flood admission limits, capability negotiation, cancellation, `safe_accept_managed` bounds
   - `transfer_integration.rs` (`5`): small/empty/multi-file/12 MiB concurrency (`> max_concurrent_streams`), receiver rejection & destination collision protection, sender cancellation cleanup & disk space exhaustion, pause + source modification rejection + receiver shutdown/restart resume + corrupt manifest quarantine, and 6 adversarial wire fault cases (`BadChunkHash`, `BadWholeFileHash`, `TruncatedStream`, `DuplicateChunk`, `UnexpectedChunkIndex`, `InvalidStreamHeader`)
5. **`meshdrop-cli` (11 tests: 6 unit + 5 multi-process E2E):**
   - Unit (`6`): `ApprovalBroker` cancellation, timeout isolation & recovery, pinned `--auto-accept`, and 0B/small/2.5 MiB streaming BLAKE3
   - Multi-process E2E (`tests/cli_e2e.rs`, `5`): Phase 1 metadata-only smoke (`two_independent_cli_processes_communicate_over_quic`), `receiver_refuses_unpinned_auto_accept_at_cli_startup`, `cli_transfers_files_and_handles_collisions_across_processes` (multi-file + empty + `alpha (1).txt` rename), `cli_rejection_exits_nonzero_and_leaves_no_destination_file`, and `cli_interrupted_transfer_resumes_across_independent_processes` (real 32 MiB process `kill()` + receiver restart + `meshdrop-cli resume`)

---

## 2. OS-Specific Behaviors Not Executed on Windows Host
- Unix `0600` private-key file permissions (`#[cfg(unix)]` in `meshdrop-transport::cert`)
- Linux/Android `getrandom(2)` & `openat2`/`O_NOFOLLOW` + parent directory `fsync` paths (exercised on POSIX/Android targets in later phases)

---

## 3. Manual Two-Computer Wi-Fi Verification
See [`README.md`](../README.md#quick-cli-demo-two-terminals-on-one-machine-or-two-lan-pcs) for step-by-step `keygen`, `receive`, `send --file`, and `resume` commands.
