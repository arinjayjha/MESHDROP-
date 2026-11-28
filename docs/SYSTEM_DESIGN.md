# MeshDrop System Design

**Status:** Phase 2 Complete (`meshdrop-core`, `meshdrop-protocol`, `meshdrop-storage`, `meshdrop-transport`, and `meshdrop-cli` Implemented & Verified)  
**Last Updated:** 2026-11-28

---

## 1. Safe Transport Orchestration & Session Bounds (Implemented — Phase 1.5/1.6)

- `MeshDropServer` exposes only admission-enforced entry points: `serve()` (bounded `JoinSet` + `ShutdownSignal`) and `accept_managed()` (returns RAII-guarded `ManagedPeerSession` holding `SessionGuard`). Raw unguarded server `accept` primitives are strictly internal (`pub(crate)`).
- **Implemented `SessionLimits`:**
  - `tls_handshake_timeout = 5s`
  - `client_hello_timeout = 5s`
  - `control_message_timeout = 10s`
  - `approval_timeout = 60s`
  - `max_concurrent_sessions = 16`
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
| `MAX_FILES_PER_OFFER` | `1,024` | **Implemented (1.5)** | Bounds offer validation & manifest complexity |
| `MAX_CONTROL_FRAME_SIZE` | `2 MiB` | **Implemented (2A)** | Aligned with `MAX_MANIFEST_SIZE_BYTES`; checked before allocation |
| `MAX_ACTIVE_TRANSFERS` | `4` | **Implemented (2B/2F)** | Bounds concurrent storage & disk engines |
| `MAX_CONCURRENT_DATA_STREAMS` | `4` per transfer | **Implemented (2C–2F)** | Multiplexes files without flash thrashing |
| `MAX_FILE_SIZE_BYTES` | `64 GiB` | **Implemented (2A)** | Enforced via capability negotiation & geometry |
| `MAX_TOTAL_TRANSFER_BYTES` | `256 GiB` | **Implemented (2A)** | Bounds aggregate offer size; negotiated via capabilities |
| `MAX_MANIFEST_SIZE_BYTES` | `2 MiB` | **Implemented (2B)** | Caps compact CBOR manifest + per-chunk hashes loaded into RAM |
| `MAX_CHUNK_BITMAP_BYTES` | `1 MiB` | **Implemented (2A)** | Covers > 2 TiB at 256 KiB chunks; rejects tiny-chunk bitmap bombs |
| `MAX_BUFFERED_CHUNK_MEMORY` | `32 MiB` | **Implemented (2F)** | Bounded via byte semaphore across streams + storage queue |
| `MAX_PER_PEER_STAGING_BYTES` | `16 GiB` | **Implemented (2B)** | Prevents one peer exhausting partial staging quota |
| `MAX_AGGREGATE_STAGING_BYTES` | `64 GiB` | **Implemented (2B)** | Caps total incomplete `.meshdrop-staging` footprint |

*(Validated in release-mode Phase 2 benchmarks in [`PERFORMANCE.md`](PERFORMANCE.md); two independent CLI processes transfer `1 GiB` using `<= 16 MiB` peak working-set RAM per process.)*

---

## 5. Phase 2 Concurrent Transfer Pipeline & Shutdown Coordination (`meshdrop-transport`)

- **Sender Double-Buffered Stream Pipeline:** Each active unidirectional file stream (`max_concurrent_streams <= 4`) runs one `spawn_blocking` reader + per-chunk BLAKE3 hasher recycling two chunk-sized buffers via bounded `mpsc` channels (`cap = 2`) with the async QUIC writer, keeping memory `O(1)` relative to file size while overlapping disk reads/hashing with QUIC I/O and checking file size/`mtime` mid-stream to abort altered sources cleanly.
- **Sender Restart State (`SenderStateStore`):** `<state_dir>/<transfer_id>.sender.cbor` persists `(transfer_id, sender_device_id, receiver_device_id, protocol_version, canonical_offer_digest, chunk_size_bytes, files)` before opening data streams. On `resume_transfer()`, `verify_sender_sources_unchanged` streams every file (64 KiB buffer) to verify exact size + whole-file BLAKE3 before requesting missing chunk bitmaps.
- **Receiver Storage Actor:** `handle_receiver_transfer` drives QUIC `accept_uni` workers gated by `MAX_BUFFERED_CHUNK_MEMORY` (`32 MiB` queue depth clamped `2..=16` chunks) into a single-owner `spawn_blocking` `TransferStorageSession` actor, flushing `TransferProgress` control updates strictly after durability checkpoints commit.
- **Graceful Terminal Draining:** `send_terminal_and_drain` writes terminal `TransferComplete` / `TransferPause` frames, flushes `ctrl_send.finish()`, and awaits brief peer control-stream EOF before releasing session handles, while `MeshDropServer::drain_sessions` allows `max_sessions`-bounded runs (`--once`) to complete long transfers without tripping the short `shutdown_grace_period` (`2s`) unless `ShutdownSignal` fires.

---

## 4. Phase 2 Filesystem Safety & Durability Engine (`meshdrop-storage` — Implemented)

### 4.1 Handle-Relative, No-Follow Containment (Zero `unsafe` Code)
Checking `canonicalize(parent)` and later calling `File::create(path)` creates a **time-of-check/time-of-use (TOCTOU)** race. `meshdrop-storage` eliminates path-based TOCTOU via `cap-std::fs::Dir` handle-relative operations while preserving `#![forbid(unsafe_code)]`:

- **POSIX (Linux / Android / macOS):**
  - `VerifiedDestination::open_or_create` opens `dest_root` once as an anchored directory FD and inspects `dir_metadata()` to reject symlinks/non-directories.
  - Child directory/file operations run relative to the `cap_std::fs::Dir` handle (`openat2` + `RESOLVE_NO_SYMLINKS | RESOLVE_BENEATH` on Linux 5.6+, `openat` + `O_NOFOLLOW` fallback elsewhere).
- **Windows (NTFS):**
  - `open_verified_root_dir` opens `dest_root` via `OpenOptionsExt` with `FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT` (without `FILE_SHARE_DELETE`), verifies `FILE_ATTRIBUTE_REPARSE_POINT == 0` directly on the open OS handle, and converts that handle via `cap_std::fs::Dir::from_std_file`.
  - Every child path inside `dest_root` and `.meshdrop-staging` checks `symlink_metadata()` + `FILE_ATTRIBUTE_REPARSE_POINT == 0` and uses `cap-std`'s handle-relative traversal, rejecting Windows reserved names, ADS (`:`), symlinks, and NTFS directory junctions (verified via `mklink /J` tests).
- **Flat-Filename Policy & Decoupled Staging:**
  - Initial Phase 2 storage enforces flat filenames (`validate_flat_filename`, rejecting nested `/`; directory-tree support is deferred to future functionality).
  - Staging files sit at `<dest_root>/.meshdrop-staging/<transfer_id.to_hex()>/file_<id:04>.part.meshdrop.tmp` — never constructed from untrusted peer paths and guaranteed on the **same volume** as destinations.

### 4.2 Manifest Durability, Resume Revalidation & Concurrency (`manifest.cbor`)
- **Format & Envelope:** Compact CBOR byte-string `ManifestEnvelope { schema_version: 1, payload_bytes, payload_blake3 }`, capped at `2 MiB` before allocation and verified via both `payload_blake3` and self-consistent `MDCO-v1` `canonical_offer_digest`.
- **Per-Chunk Hashes & Batched Checkpoints:** Verified chunks write at exact offsets to `.part.meshdrop.tmp` and remain uncommitted until a durability checkpoint runs `file.sync_all()`, merges verified bits + per-chunk BLAKE3 hashes into `manifest`, writes `manifest.cbor.tmp` + `sync_all()`, and atomically replaces `manifest.cbor`. Crashes leave uncommitted chunks unindexed so recovery re-requests them cleanly.
- **Exclusive Locking & Startup Sweep:** Each transfer staging folder is guarded by an exclusive `fs4::FileExt::try_lock` advisory lock on `manifest.lock`. `StorageManager::cleanup_stale_transfers()` sweeps committed, cancelled, corrupt, and expired (`7`-day TTL) unlocked directories.
- **Resume Revalidation:** `StorageManager::open_for_resume` re-reads and re-hashes every chunk claimed in `verified_bitmap` using a single reusable buffer against `verified_chunk_hashes`; any missing or corrupted chunk is cleared before emitting `TransferResumeResponse`. Corrupt manifests are quarantined/removed safely (`ResumeInspection::Rejected { was_corrupt: true }`).

### 4.3 Non-Overwriting Atomic Finalization (Windows vs. POSIX)
- **Manifest replacement:** `cap_std::fs::Dir::rename` inside staging with bounded exponential backoff retries (`[25, 50, 100, 150, 175]` ms) on Windows `ERROR_SHARING_VIOLATION` (`32`) and `ERROR_ACCESS_DENIED` (`5`) caused by Windows Defender / Search Indexer; on Unix, parent directory FD is synchronized (`fsync`) after rename.
- **Finalizing completed user files:** Staging file handles are `sync_all()`ed and closed (preventing Windows open-handle sharing violations) before publishing to `dest_root`. `finalize_non_colliding()` links the verified file via `hard_link(tmp, dest_dir, candidate)` (`report.pdf` -> `report (1).pdf`), which fails atomically with `AlreadyExists` on both POSIX and Windows NTFS so existing user files are **never** overwritten (with an atomic `create_new(true)` + rename fallback on filesystems lacking hard-link support such as FAT32/exFAT). On Windows, open `manifest.lock` and staging `Dir` handles (opened without `FILE_SHARE_DELETE`) are explicitly dropped before removing `.meshdrop-staging/<transfer_id>/`.
