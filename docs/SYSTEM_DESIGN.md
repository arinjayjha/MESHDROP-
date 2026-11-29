# MeshDrop System Design

**Status:** Phase 2.1 Stabilized (`meshdrop-core`, `meshdrop-protocol`, `meshdrop-storage`, `meshdrop-transport`, and `meshdrop-cli` Hardened & Verified)  
**Last Updated:** 2026-11-29

---

## 1. Safe Transport Orchestration & Session Bounds (Implemented — Phase 1.5–2.1)

- `MeshDropServer` exposes only admission-enforced entry points: `serve()`, `serve_transfers()`, and `accept_managed()` (returns RAII-guarded `ManagedPeerSession` holding `SessionGuard`). Raw unguarded server `accept` primitives are strictly internal (`pub(crate)`).
- **Implemented `SessionLimits`:**
  - `tls_handshake_timeout = 5s`
  - `client_hello_timeout = 5s`
  - `control_message_timeout = 10s`
  - `approval_timeout = 60s`
  - `transfer_inactivity_timeout = 30s` (advanced strictly by validated chunk/storage payload progress; immune to `Ping`/`Pong`)
  - `max_concurrent_sessions = 16`
  - `max_pending_approvals = 8` (isolated pending approval semaphore acquired prior to `approve()`)
  - `max_active_transfers = 4` (acquired strictly after approval/resume validation)
  - `max_buffered_chunk_memory = 32 MiB` (global `ChunkBufferBudget` default cap)
  - `max_sessions_per_peer = 2`
  - `max_pending_handshakes = 32` (excess calls `incoming.refuse()`)
  - `shutdown_grace_period = 2s`
- **CLI Interactive Approval (`ApprovalBroker`):** Uses one process-wide dedicated stdin reader thread and a bounded FIFO queue (`MAX_PENDING_APPROVAL_QUEUE = 16`) keyed by monotonic `request_id`. Timed-out/cancelled futures clean up via `PendingApprovalGuard` and discard stale input rather than leaking `spawn_blocking` threads or misapplying answers.

---

## 2. Core Transfer State Machine (Implemented & Tested — `meshdrop-core::state`)

Pure domain aggregate `Transfer` (independent of Tokio, Quinn, storage, or Android) binds `(transfer_id, role, peer_device_id, protocol_version, canonical_offer_digest)` and enforces deterministic transitions:

```text
                ┌───────────────┐
                │    Pending    │
                └───────┬───────┘
          (Sender)      │      (Receiver)
        ┌───────────────┴───────────────┐
        ▼                               ▼
  ┌──────────┐                  ┌──────────────────┐
  │ Offered  │                  │ AwaitingApproval │
  └────┬─────┘                  └────────┬─────────┘
       └────────────────┬────────────────┘
            ┌───────────┴───────────┐
            ▼                       ▼
     ┌────────────┐          ┌────────────┐
     │  Rejected  │ (term.)  │  Accepted  │
     └────────────┘          └──────┬─────┘
                                    ▼
                             ┌──────────────┐
                             │ Transferring │◄────────┐
                             └──┬────────┬──┘         │
                                │        │            │ resume()
             ┌──────────────────┘        ▼            │
             │                       ┌────────┐       │
             │                       │ Paused ├───────┤
             ▼                       └────────┘       │
     ┌───────────────┐                                │
     │   Verifying   │         ┌──────────────────────┴───┐
     └───────┬───────┘         │ Failed (recoverable=true)│
             ▼                 └──────────────────────────┘
     ┌───────────────┐
     │   Completed   │ (terminal)   [Cancelled / Failed(recoverable=false) are terminal]
     └───────────────┘
```

- **Terminal states:** `Completed`, `Rejected`, `Cancelled`, `Failed { recoverable: false }`.
- **Resumable states:** `Paused`, `Failed { recoverable: true }`.
- **Identity binding:** `Transfer::verify_binding(peer_device_id, transfer_id, offer_digest)` rejects cross-peer or cross-offer state mutations.

---

## 3. Aggregate Resource Limit Contracts (Validated by Phase 2 Benchmarks)

Reject transfers **before** allocating chunk buffers or reserving staging disk space whenever any limit is exceeded:

| Limit | Default | Status | Rationale |
| :--- | :---: | :--- | :--- |
| `max_concurrent_sessions` | `16` | **Implemented (1.5)** | Bounds active QUIC sessions globally |
| `max_sessions_per_peer` | `2` | **Implemented (1.5)** | Prevents single-peer starvation |
| `max_pending_handshakes` | `32` | **Implemented (1.5)** | Bounds unauthenticated TLS handshake state |
| `approval_timeout` / `client_hello_timeout` | `60s` / `5s` | **Implemented (1.5)** | Prevents stalled prompts & slow-loris peers |
| `max_pending_approvals` | `8` | **Implemented (2.1)** | Isolates pending UI/policy approvals from active transfer slots |
| `transfer_inactivity_timeout` | `30s` | **Implemented (2.1)** | Driven strictly by validated payload chunk progress (immune to `Ping`/`Pong`) |
| `MAX_FILES_PER_OFFER` | `1,024` | **Implemented (1.5)** | Bounds offer validation & manifest complexity |
| `MAX_FILENAME_SEGMENT_BYTES` | `255` bytes | **Implemented (2.1)** | Enforced on segments & collision candidates (`report (N).ext`) |
| `MAX_CONTROL_FRAME_SIZE` | `2 MiB` | **Implemented (2A)** | Aligned with `MAX_MANIFEST_SIZE_BYTES`; checked before allocation |
| `MAX_ACTIVE_TRANSFERS` | `4` | **Implemented (2.1)** | Acquired strictly after approval/resume validation (`AdmissionController`) |
| `MAX_CONCURRENT_DATA_STREAMS` | `4` per transfer | **Implemented (2C–2F)** | Multiplexes files without flash thrashing |
| QUIC Flow-Control Windows | `4 MiB` stream / `16 MiB` conn | **Implemented (2.1)** | Bounds `quinn` per-stream/connection buffering & `8` uni / `4` bidi streams |
| `MAX_FILE_SIZE_BYTES` | `64 GiB` | **Implemented (2A / 2.1)** | Supported end-to-end via positional `.chunks.idx` sidecar (`49 B`/chunk) |
| `MAX_TOTAL_TRANSFER_BYTES` | `256 GiB` | **Implemented (2A / 2.1)** | Bounds aggregate offer size; negotiated via capabilities |
| `MAX_MANIFEST_SIZE_BYTES` | `2 MiB` | **Implemented (2B / 2.1)** | Compact CBOR manifest only (metadata + bitmaps, <= 2 MiB even at 64 GiB/256 GiB) |
| `MAX_CHUNK_BITMAP_BYTES` | `1 MiB` | **Implemented (2A)** | Covers > 2 TiB at 256 KiB chunks; rejects tiny-chunk bitmap bombs |
| `MAX_BUFFERED_CHUNK_MEMORY` | `32 MiB` | **Implemented (2.1)** | Enforced globally via RAII `ChunkBufferBudget` / `BufferLease` (`4 KiB` quantum) across transfers & storage queues |
| `MAX_PER_PEER_STAGING_BYTES` | `16 GiB` | **Implemented (2.1)** | Atomic in-memory `PendingQuotaGuard` + on-disk accounting (`QuotaCoordinator`) |
| `MAX_AGGREGATE_STAGING_BYTES` | `64 GiB` | **Implemented (2.1)** | Atomic reservation before approval prevents concurrent TOCTOU overcommit |

*(Validated in release-mode Phase 2.1 benchmarks in [`PERFORMANCE.md`](PERFORMANCE.md); global chunk buffer heap is strictly capped by `ChunkBufferBudget` at `<= 32 MiB` regardless of concurrent transfer count.)*

---

## 5. Phase 2 Concurrent Transfer Pipeline & Shutdown Coordination (`meshdrop-transport`)

- **Sender Double-Buffered Stream Pipeline:** Each active unidirectional file stream (`max_concurrent_streams <= 4`) acquires RAII `BufferLease`s from `ChunkBufferBudget` (`BudgetedChunkBuf`), running one `spawn_blocking` reader + per-chunk BLAKE3 hasher recycling up to two chunk buffers per stream while checking file size/`mtime` mid-stream to abort altered sources cleanly. On early control errors or timeouts, background tasks are cancelled and awaited cleanly to prevent orphaned leases.
- **Ordered Control-Before-Reset Cancellation:** `TransferCancel` / `TransferPause` uses two-stage shutdown (`stop_reading` halts disk reads while keeping streams open until `ctrl_send` flushes and awaits bounded peer terminal ack `2s` before firing `reset_streams` with explicit `QUIC_RESET_CANCELLED` = `0x4D44_4358` or `QUIC_RESET_PAUSED` = `0x4D44_505A`).
- **Sender Restart State (`SenderStateStore`):** Pinning `state_dir` via `open_or_create_verified_root_dir` (`Arc<Dir>` + reparse checks), `<state_dir>/<transfer_id>.sender.cbor` persists `(transfer_id, sender_device_id, receiver_device_id, protocol_version, canonical_offer_digest, chunk_size_bytes, files)` before opening data streams. On `resume_transfer()`, `verify_sender_sources_unchanged` streams every file (64 KiB buffer) to verify exact size + whole-file BLAKE3 before requesting missing chunk bitmaps.
- **Receiver Storage Actor & Transactional Finalization:** `handle_receiver_transfer_with_control` drives QUIC `accept_uni` workers gated by `ChunkBufferBudget` into a single-owner `spawn_blocking` `TransferStorageSession` actor (`FinishFile` commits final chunk checkpoints without moving files prematurely; `FinalizeTransfer` verifies whole-file BLAKE3 digests and commits all staged files atomically before sending `TransferComplete`).
- **Graceful Terminal Draining:** `send_terminal_and_drain` writes terminal `TransferComplete` / `TransferPause` / `TransferCancel` frames, flushes `ctrl_send.finish()`, and awaits brief peer control-stream EOF before releasing session handles, while `MeshDropServer::drain_sessions` allows `max_sessions`-bounded runs (`--once`) to complete long transfers cleanly unless `ShutdownSignal` fires.

---

## 4. Phase 2 Filesystem Safety & Durability Engine (`meshdrop-storage` — Implemented)

### 4.1 Handle-Relative, No-Follow Containment (Zero `unsafe` Code)
Checking `canonicalize(parent)` and later calling `File::create(path)` creates a **time-of-check/time-of-use (TOCTOU)** race. `meshdrop-storage` eliminates path-based TOCTOU via `cap-std::fs::Dir` handle-relative operations while preserving `#![forbid(unsafe_code)]`:

- **POSIX (Linux / Android / macOS):**
  - `VerifiedDestination::open_or_create` (and `SenderStateStore::open_or_create`) checks ancestor paths (including dangling final symlink targets), opens `root` once as an anchored directory FD, and inspects `dir_metadata()` to reject symlinks/non-directories.
  - Child directory/file operations run relative to the `cap_std::fs::Dir` handle (`openat2` + `RESOLVE_NO_SYMLINKS | RESOLVE_BENEATH` on Linux 5.6+, `openat` + `O_NOFOLLOW` fallback elsewhere).
- **Windows (NTFS):**
  - `open_verified_root_dir` walks ancestor components verifying `symlink_metadata()` / reparse attributes (catching dangling junctions), opens `root` via `OpenOptionsExt` with `FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT` (without `FILE_SHARE_DELETE`), verifies `FILE_ATTRIBUTE_REPARSE_POINT == 0` directly on the open OS handle, and converts that handle via `cap_std::fs::Dir::from_std_file`.
  - Every child path inside `dest_root` and `.meshdrop-staging` checks `symlink_metadata()` + `FILE_ATTRIBUTE_REPARSE_POINT == 0` and uses `cap-std`'s handle-relative traversal, rejecting Windows reserved names, ADS (`:`), symlinks, and NTFS directory junctions (verified via `mklink /J` tests).
- **Flat-Filename Policy & Decoupled Staging:**
  - Initial Phase 2 / 2.1 storage enforces flat filenames (`validate_flat_filename`, rejecting nested `/` and names > `255` UTF-8 bytes; directory-tree support is deferred to future functionality).
  - Staging files sit at `<dest_root>/.meshdrop-staging/<transfer_id.to_hex()>/file_<id:04>.part.meshdrop.tmp` with companion chunk index sidecar `file_<id:04>.chunks.idx` — never constructed from untrusted peer paths and guaranteed on the **same volume** as destinations.

### 4.2 Manifest Durability, Positional Chunk Index & Crash Recovery (`manifest.cbor` + `.chunks.idx`)
- **Compact Manifest Envelope (`manifest.cbor`):** `ManifestEnvelope { schema_version: 2, payload_bytes, payload_blake3 }`, storing transfer metadata, `CommitState` (`Active | Paused | Verifying | Committing | Committed`), per-file `status` + pre-commit `finalized_filename` intent + `verified_bitmap` + `chunk_index_filename`, capped at `2 MiB` before allocation. Moving per-chunk hashes out of `manifest.cbor` resolves the prior `~12.18 GiB` CBOR serialization bottleneck so full `64 GiB` files and `256 GiB` transfers serialize well under `2 MiB`.
- **Positional `O(1)`-Memory Chunk Hash Index (`file_NNNN.chunks.idx`):** `MDCI v1` fixed-record sidecar (`16`-byte header + fixed `49`-byte entries: `[tag(1) | blake3(32) | binding_mac16(16)]`) written at positional offset via `pwrite` without rewriting prior chunk entries; binding MAC ties each digest to `(transfer_id, canonical_offer_digest, file_id, chunk_index, blake3)`.
- **Transactional Multi-File Finalization (`finalize_transfer()`):** Records pre-commit `finalized_filename` intent in `CommitState::Verifying` and `CommitState::Committing`, verifies destination existence/digest before skipping `Finalized` entries on crash recovery (`CommitState::Verifying` and `CommitState::Committing` remain resumable in `open_for_resume()`), preventing duplicate `report (1).ext` creation across multi-file crashes.
- **Exclusive Locking & Startup Sweep:** Each transfer staging folder is guarded by an exclusive `fs4::FileExt::try_lock` advisory lock on `manifest.lock`. `StorageManager::cleanup_stale_transfers()` sweeps committed, cancelled, corrupt, and expired (`7`-day TTL) unlocked directories.
- **Resume Revalidation:** `StorageManager::open_for_resume` verifies `.part.meshdrop.tmp` existence and validates every chunk claimed in `verified_bitmap` against `file_NNNN.chunks.idx` MACs + on-disk data using a single reusable buffer; missing `.part` files or corrupt `.chunks.idx` sidecars quarantine safely (`ResumeInspection::Rejected { was_corrupt: true }` / reset safely).

### 4.3 Non-Overwriting Atomic Finalization (Windows vs. POSIX)
- **Manifest replacement:** `cap_std::fs::Dir::rename` inside staging with bounded exponential backoff retries (`[25, 50, 100, 150, 175]` ms) on Windows `ERROR_SHARING_VIOLATION` (`32`) and `ERROR_ACCESS_DENIED` (`5`) caused by Windows Defender / Search Indexer; on Unix, parent directory FD is synchronized (`fsync`) after rename.
- **Finalizing completed user files:** Staging file handles are `sync_all()`ed and closed (preventing Windows open-handle sharing violations) before publishing to `dest_root`. `finalize_non_colliding()` links the verified file via `hard_link(tmp, dest_dir, candidate)` (`report.pdf` -> `report (1).pdf`), which fails atomically with `AlreadyExists` on both POSIX and Windows NTFS so existing user files are **never** overwritten (with an atomic `create_new(true)` + rename fallback on filesystems lacking hard-link support such as FAT32/exFAT). On Windows, open `manifest.lock` and staging `Dir` handles (opened without `FILE_SHARE_DELETE`) are explicitly dropped before removing `.meshdrop-staging/<transfer_id>/`.
