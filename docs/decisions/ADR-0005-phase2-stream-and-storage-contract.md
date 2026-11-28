# ADR-0005: Phase 2 Stream Multiplexing and Crash-Consistent Storage Contract

**Date:** 2026-11-27  
**Status:** Accepted (Design Only — Implemented in Phase 2)  
**Phase:** Phase 1.5

---

## Context

Before implementing Phase 2 large-file and multi-file transfers, MeshDrop must finalize how QUIC streams map to files/chunks and how `meshdrop-storage` guarantees crash consistency, resume safety, and Windows/Android filesystem containment.

## Decisions

1. **Stream Mapping:** One bidirectional QUIC control stream for lifecycle/negotiation + one unidirectional QUIC data stream (`open_uni`) per file (bounded to 4 concurrent file streams), carrying raw binary chunk headers and payloads. Rejects one-stream-per-chunk to avoid Quinn stream-table overhead on 10,000+ chunk files.
2. **Backpressure:** Bounded Tokio `mpsc` channels between disk I/O, BLAKE3 hashing, and Quinn stream writes, relying on QUIC stream/connection flow control instead of per-chunk application-level Stop-and-Wait ACKs.
3. **Storage & Resume Contract:**
   - Staging lives on the same volume as destination (`<dest_root>/.meshdrop-staging/<transfer_id>/`) so final rename is atomic and avoids cross-volume copies.
   - Resume requires authenticated peer `DeviceId == manifest.authenticated_peer_id` AND `canonical_offer_digest` match; sender aborts resume if source `(size, mtime, whole_file_blake3)` changed.
   - Three-layer path security: protocol validation (`meshdrop-core`), symlink/junction rejection (`symlink_metadata`), and `canonicalize()` containment check (`meshdrop-storage`).
   - Windows atomic rename includes bounded retry on transient `ERROR_SHARING_VIOLATION` locks (e.g., Windows Defender).

## Consequences

- Phase 2 implementation in `meshdrop-storage`, `meshdrop-protocol`, and `meshdrop-transport` has a concrete, auditable contract before any file-transfer code is written.
