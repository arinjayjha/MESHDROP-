# ADR-0007: Phase 2 File-Transfer Engine, Handle-Relative Zero-Unsafe Storage, and Concurrency Architecture

**Date:** 2026-11-28  
**Status:** Accepted  
**Phase:** Phase 2

---

## Context

Phase 1.6 froze the control protocol (`MDCO-v1`), capability negotiation, and `Transfer` state machine while leaving the actual data-plane engine, `meshdrop-storage`, resume recovery, and empirical chunk tuning for Phase 2. Phase 2 needed to support multi-file bundles, empty files, multi-gigabyte files with bounded `O(1)` memory, interrupt/restart resume, TOCTOU-free filesystem containment under `#![forbid(unsafe_code)]`, and non-overwriting atomic commits across Windows and POSIX.

## Decisions

1. **Binary Data-Plane Framing Over Unidirectional QUIC Streams (`meshdrop-protocol::data_plane`):**
   - Instead of encoding every 64 KiB–4 MiB chunk payload as CBOR byte arrays, unidirectional per-file data streams (`open_uni`, capped at `4` concurrent streams per transfer) use fixed big-endian headers (`MDF1` 64-byte `FileStreamHeader`, `MDC1` 76-byte `ChunkFrameHeader` + raw payload, `MDE1` 32-byte `StreamTrailer`).
   - Rationale: Zero serialization copy overhead on bulk payloads and strict pre-allocation validation of `transfer_id`, `canonical_offer_digest`, `file_id`, monotonic `chunk_index`, byte offsets, and per-chunk BLAKE3 digests before allocating chunk buffers.

2. **Zero-`unsafe` Handle-Relative Storage Containment (`meshdrop-storage` with `cap-std` + `fs4`):**
   - Maintained `#![forbid(unsafe_code)]` workspace-wide by using `cap-std = "4.0"` directory handles and `fs4 = "1.1"` advisory file locking (`manifest.lock`).
   - On Windows NTFS, `VerifiedDestination::open_or_create` uses `OpenOptionsExt` (`FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT` without `FILE_SHARE_DELETE`), checks `FILE_ATTRIBUTE_REPARSE_POINT == 0` directly on the open OS handle to reject NTFS junctions and symlinks (verified via `mklink /J` tests), and clears/drops all `open_staging_files`, `lock_file`, and `transfer_dir` handles before removing a staging directory.

3. **Non-Overwriting Atomic Finalization (`hard_link` + fallback `create_new` Rename) & Defense Against Defender Locks:**
   - Verified `.part.meshdrop.tmp` staging files are `sync_all()`ed, closed, and committed via `hard_link(tmp, dest_dir, candidate)` (`name.ext` -> `name (1).ext`), failing atomically with `AlreadyExists` instead of clobbering existing files. Filesystems returning `Unsupported` (e.g., FAT32/exFAT) fall back cleanly to `OpenOptions::create_new(true)` reservation + `rename`, with bounded retry backoff on Windows `ERROR_SHARING_VIOLATION` (`32`) and `ERROR_ACCESS_DENIED` (`5`).

4. **Single-Owner `spawn_blocking` Storage Actor + Double-Buffered Pipeline (`meshdrop-transport`):**
   - File staging writes, batched checkpoints (`DEFAULT_DURABILITY_CHECKPOINT_CHUNKS = 16`), whole-file streaming BLAKE3 verification, and finalization run on a dedicated `spawn_blocking` actor fed by a bounded queue (`MAX_BUFFERED_CHUNK_MEMORY = 32 MiB`), paired with two recycled chunk buffers per stream (`O(1)` memory) and a `tokio::sync::Semaphore` gating aggregate stream concurrency.
   - Sender restart durability uses `SenderStateStore` (`<transfer_id>.sender.cbor` with `payload_blake3` integrity envelope) and full 64 KiB streaming BLAKE3 verification (`verify_sender_sources_unchanged`) prior to resume, refusing modified sources and refreshing `snapshot_mtime_unix_ns`.
   - Receiver terminal control frames use `send_terminal_and_drain` (waiting briefly for peer `ctrl_send.finish()` EOF) and `serve_transfers` drains `max_sessions` transfers without imposing `shutdown_grace_period` unless `ShutdownSignal` fires.

5. **Empirical Chunk-Size Default Selection (`DEFAULT_CHUNK_SIZE_BYTES = 256 KiB`):**
   - Release loopback + NVMe benchmarks (`docs/PERFORMANCE.md`) compared `64 KiB`, `256 KiB`, `1 MiB`, and `4 MiB` across `10 MB`, `100 MB`, and `1024 MB` files.
   - `256 KiB` achieved the highest median throughput at `10 MB` (`48.42 MB/s`) and `100 MB` (`74.51 MB/s`), kept two independent `meshdrop-cli --release` OS processes under `13 MB` peak RAM (`12.02 MB` sender, `12.97 MB` receiver) even on a `1024 MB` file, and bounds worst-case crash/disconnect rollback to `4 MiB` (`16 x 256 KiB`). Desktop multi-GB NVMe transfers can override cleanly via `--chunk-size 1048576` (`154.18 MB/s`) or `4194304` (`126.04 MB/s` median across 3 runs).

## Consequences

- Cross-platform filesystem containment, pause/resume, and bounded memory hold cleanly under `#![forbid(unsafe_code)]`.
- Phase 2 requires flat filenames (`validate_flat_filename`) and `FileMetadata.blake3_hash = Some(...)`; directory-tree transfers remain explicitly deferred beyond Phase 2.
- All Phase 3 pairing, trust-store, and Android UniFFI work will build directly on `MeshDropServer::bind_phase2` / `serve_transfers`, `MeshDropClient::bind_phase2`, `StorageManager`, and `SenderStateStore`.
