# MeshDrop System Design

**Status:** Phase 1.6 (State Machine & Safe Server Orchestration Implemented; Filesystem Safety & Resource Contracts Finalized for Phase 2)  
**Last Updated:** 2026-11-27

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

## 3. Aggregate Resource Limit Contracts (Policy Finalized; Phase 2 Limits Provisional)

Reject transfers **before** allocating chunk buffers or reserving staging disk space whenever any limit is exceeded:

| Limit | Default | Status | Rationale |
| :--- | :---: | :--- | :--- |
| `max_concurrent_sessions` | `16` | **Implemented (1.5)** | Bounds active QUIC sessions globally |
| `max_sessions_per_peer` | `2` | **Implemented (1.5)** | Prevents single-peer starvation |
| `max_pending_handshakes` | `32` | **Implemented (1.5)** | Bounds unauthenticated TLS handshake state |
| `approval_timeout` / `client_hello_timeout` | `60s` / `5s` | **Implemented (1.5)** | Prevents stalled prompts & slow-loris peers |
| `MAX_FILES_PER_OFFER` | `1,024` | **Implemented (1.5)** | Bounds offer validation & manifest complexity |
| `MAX_CONTROL_FRAME_SIZE` | `1 MiB` | **Implemented (1.5)** | Checked before buffer allocation |
| `MAX_ACTIVE_TRANSFERS` | `4` | **Provisional (Phase 2)** | Bounds concurrent disk/storage engines |
| `MAX_CONCURRENT_DATA_STREAMS` | `4` per transfer | **Provisional (Phase 2)** | Multiplexes files without flash thrashing |
| `MAX_FILE_SIZE_BYTES` | `64 GiB` | **Provisional (Phase 2)** | Prevents 64-bit bitmap/storage abuse; negotiated via capabilities |
| `MAX_TOTAL_TRANSFER_BYTES` | `256 GiB` | **Provisional (Phase 2)** | Bounds aggregate offer size; negotiated via capabilities |
| `MAX_MANIFEST_SIZE_BYTES` | `2 MiB` | **Provisional (Phase 2)** | Caps CBOR manifest + chunk bitmaps loaded into RAM |
| `MAX_CHUNK_BITMAP_BYTES` | `1 MiB` | **Provisional (Phase 2)** | Covers > 2 TiB at 256 KiB chunks; rejects tiny-chunk bitmap bombs |
| `MAX_BUFFERED_CHUNK_MEMORY` | `32 MiB` | **Provisional (Phase 2)** | `4 streams * 4 queued chunks * up to 2 MiB` |
| `MAX_PER_PEER_STAGING_BYTES` | `16 GiB` | **Provisional (Phase 2)** | Prevents one peer exhausting partial staging quota |
| `MAX_AGGREGATE_STAGING_BYTES` | `64 GiB` | **Provisional (Phase 2)** | Caps total incomplete `.meshdrop-staging` footprint |

*(Values marked **Provisional** will be validated and tuned via Phase 2 benchmarks before locking production defaults.)*

---

## 4. Phase 2 Filesystem Safety & Durability Architecture (Designed — Not Yet Implemented)

### 4.1 Why `canonicalize()`-then-Write Is Insufficient (TOCTOU Prevention)
Checking `canonicalize(parent)` and later calling `File::create(path)` creates a **time-of-check/time-of-use (TOCTOU)** race: a local process could swap an intermediate directory with a symlink or NTFS junction between the two syscalls. Phase 2 eliminates this via **handle-relative, no-follow directory traversal**:

- **POSIX (Linux / Android / macOS):**
  - Open `dest_root` once as an anchored directory FD (`O_RDONLY | O_DIRECTORY | O_CLOEXEC`).
  - Walk each validated relative path segment using **`openat`** with **`O_NOFOLLOW | O_DIRECTORY`** (using `openat2` + `RESOLVE_NO_SYMLINKS | RESOLVE_BENEATH` on Linux 5.6+ where available, with `openat` + `O_NOFOLLOW` segment fallback for older Android kernels).
  - Open target/temp files relative to the parent FD with `O_NOFOLLOW | O_CREAT | O_EXCL` (for new files) so no symlink can ever be traversed or overwritten.
- **Windows (NTFS):**
  - Open root and intermediate directories using Win32 `CreateFileW` with **`FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT`** (never follows NTFS symlinks or directory junctions!).
  - Inspect `GetFileInformationByHandleEx(FileAttributeTagInfo)` to assert `FILE_ATTRIBUTE_REPARSE_POINT` is **unset** on every traversed component and staging folder.
  - Perform file/directory creation relative to the verified parent handle (or verify reparse attributes on open handles without re-resolving string paths).
- **Safe Staging Directory:**
  - Created at `<dest_root>/.meshdrop-staging/<transfer_id>/` using the same handle-relative / no-reparse-point guard, guaranteeing staging sits on the **same volume** as final destinations (required for atomic rename) and cannot be redirected via a pre-planted junction.

### 4.2 Manifest Durability, Corruption & Concurrency (`manifest.cbor`)
- **Format & Version:** CBOR envelope `{ schema_version: 1, payload: TransferManifest, payload_blake3: [u8; 32] }`, capped at `2 MiB`.
- **Temp Naming & Atomic Update:** Write to `manifest.cbor.tmp` -> `sync_all()` -> atomically replace `manifest.cbor` -> (POSIX: `fsync` parent dir FD).
- **Partial-Write & Corruption Recovery:** On load, verify `payload_blake3 == blake3(payload_bytes)`. If `manifest.cbor` is missing or corrupt while `manifest.cbor.bak` / `manifest.cbor.tmp` exists, fail safe: never resume blindly from unverified state; quarantine corrupt state and either re-verify chunks or restart cleanly.
- **Duplicate & Concurrent Update Handling:** Serialize writes per transfer via a single storage actor + advisory lockfile (`manifest.lock`) inside `<staging>/<transfer_id>/` so concurrent processes cannot corrupt bitmaps.
- **Stale Manifest Cleanup:** Startup sweep deletes `Committed` leftovers and expired (`now > expires_at_unix_ms`, default 7 days) staging directories.

### 4.3 Windows Atomic Replacement & Finalization Strategy
`std::fs::rename` does **not** match POSIX atomic overwrite/lock semantics on Windows NTFS:
1. **Replacing an Existing Manifest (`manifest.cbor.tmp -> manifest.cbor`):**
   - If `manifest.cbor` already exists, use Win32 **`ReplaceFileW`** (or **`MoveFileExW` with `MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH`**), falling back cleanly on `ERROR_FILE_NOT_FOUND` for first-time creation.
   - Wrap replacement in bounded exponential backoff retries (e.g., 5 retries up to 500 ms) for transient `ERROR_SHARING_VIOLATION` (`32`) / `ERROR_ACCESS_DENIED` (`5`) caused by Windows Defender or Search Indexer read handles.
2. **Finalizing Completed User Files (Never Overwrite Existing Files):**
   - Resolve non-colliding filename (`report.pdf` -> `report (1).pdf`) via `OpenOptions::new().write(true).create_new(true)` reservation **inside** the handle-verified destination directory, or `SetFileInformationByHandle(FileRenameInfoEx)` with `ReplaceIfExists = false` + sharing-violation retries.
   - Record `CommitState::Committing` in `manifest.cbor` before moving `.meshdrop.tmp` and `CommitState::Committed` after finalization; if a crash occurs mid-finalization, startup recovery checks destination existence/BLAKE3 hash and completes or cleans up safely.
