# MeshDrop Wire Protocol Specification

**Current Implemented Version:** `1.1` (Phase 2 Control + Data Plane; backward-compatible with `1.0` Control Plane)  
**ALPN Identifiers:** `meshdrop/2` (transfers, SPKI identity) · `meshdrop-pair/1` (pairing only)  
**Last Updated:** 2026-12-04

---

## Implementation Status Legend

- **Implemented & Tested (`1.0` Control Plane — Phase 1–1.6):** CBOR `FrameCodec`, `ClientHello` / `ServerHello` with `PeerCapabilities` & `NegotiatedCapabilities`, `TransferOffer` / `TransferAccept` / `TransferReject`, `Ping` / `Pong`, `ProtocolErrorMessage`, `MDCO-v1` deterministic offer digest with golden vector, bounded deadlines, and identity binding.
- **Implemented & Tested (`1.1` Phase 2 Data-Plane & Resume Protocol — Milestone 2A):**
  - Extended `ControlMessage` variants (`TransferResumeRequest`, `TransferResumeResponse`, `TransferProgress`, `TransferPause`, `TransferCancel`, `TransferComplete`, `TransferFailure`), `TransferOffer.preferred_chunk_size_bytes`, and `TransferAccept.chunk_size_bytes`.
  - Binary unidirectional file stream framing (`MDF1` 64-byte `FileStreamHeader`, `MDC1` 76-byte `ChunkFrameHeader` + payload, `MDE1` 32-byte `StreamTrailer`) with pre-allocation geometry bounds and BLAKE3 verification (`meshdrop-protocol::data_plane`).

---

## PART I — Transport & Control Protocol (`FrameCodec` + CBOR)

### 1. Transport & Framing
- **Transport:** QUIC over UDP (`quinn`), encrypted with mandatory **TLS 1.3** (`rustls` + `ring`, ALPN `meshdrop/2`, TLS 1.2 disabled). Peer identity is `DeviceId = BLAKE3-derive_key("MeshDrop 2026-11 device-id SubjectPublicKeyInfo v2", SPKI_DER)` of the leaf certificate (Phase 3, `ADR-0008`); the ALPN bump from `meshdrop/1` marks this identity cutover.
- **Control Stream Framing:** 4-byte big-endian `u32` payload length (`1 ..= 2,097,152` bytes / `2 MiB`, aligned with `MAX_MANIFEST_SIZE_BYTES`) checked **before** buffer allocation, followed by CBOR-encoded `ControlMessage`.

### 2. Capability Negotiation Model (`meshdrop-core::capabilities`)

Both `ClientHello` and `ServerHello` carry `capabilities: PeerCapabilities`, and an accepted `ServerHello` carries `negotiated: Some(NegotiatedCapabilities)`.

#### `PeerCapabilities` Fields
| Field | Type | Bounds / Policy |
| :--- | :--- | :--- |
| `supported_versions` | `Vec<ProtocolVersion>` | `1..=16` entries (`1.0`, `1.1`); `ClientHello.version` must be present |
| `required_features` | `Vec<ProtocolFeature>` | `0..=16`, no duplicates; connection fails if peer lacks any |
| `optional_features` | `Vec<ProtocolFeature>` | `0..=16`, no duplicates; enabled if both peers support |
| `hash_algorithms` | `Vec<HashAlgorithm>` | `1..=16`, no duplicates (`HashAlgorithm::Blake3`) |
| `min_chunk_size_bytes` | `u32` | `>= 65,536` (64 KiB), 4 KiB aligned |
| `max_chunk_size_bytes` | `u32` | `<= 4,194,304` (4 MiB), `>= min_chunk_size_bytes`, 4 KiB aligned |
| `max_files_per_transfer` | `u32` | `>= 1` (default `1,024`) |
| `max_file_size_bytes` | `u64` | `>= 1` (default `64 GiB`) |
| `max_total_transfer_bytes` | `u64` | `>= max_file_size_bytes` (default `256 GiB`) |

#### `ProtocolFeature` Variants
- `ControlHandshakeV1`: Authenticated QUIC + CBOR control handshake & transfer offers (`Phase 1+`)
- `ChunkedTransferV1`: Unidirectional per-file `MDF1`/`MDC1`/`MDE1` chunked payload streaming (`Phase 2`)
- `ResumeBitmapV1`: Durable LSB-first verified-chunk bitmap resume negotiation (`Phase 2`)

Phase 2 peers advertise `PeerCapabilities::phase2_default()` (`supported_versions = [1.0, 1.1]`, `required = [ControlHandshakeV1]`, `optional = [ChunkedTransferV1, ResumeBitmapV1]`), enabling automatic downgrade to `1.0` when interoperating with Phase 1-only peers.

---

### 3. Deterministic Cross-Language Offer Digest (`MDCO-v1`)

1. **Logical Offer (`TransferOffer`):** Wire CBOR message carrying transient `transfer_id`, `sender_device_id`, `files`, `total_size_bytes`, optional `note`, and optional `preferred_chunk_size_bytes`.
2. **Canonical File Indexing (`FileId(u32)`):** Both peers call `meshdrop_core::canonical_file_entries()` which sorts `files` ascending by raw UTF-8 bytes of Unicode NFC-normalized `relative_path` and assigns `FileId(0), FileId(1), ...`.
3. **Canonical Serialized Bytes (`canonical_offer_bytes`):**
   - Domain tag: 18 ASCII bytes `"MESHDROP-OFFER-V1\0"`
   - `protocol_version`: `major: u16 BE` + `minor: u16 BE`
   - `sender_device_id`: 32 raw bytes
   - `total_size_bytes`: `u64 BE`
   - `file_count`: `u32 BE`
   - Per canonically sorted file:
     - `nfc(relative_path)`: `u32 BE byte_len` + UTF-8 bytes
     - `size_bytes`: `u64 BE`
     - `blake3_hash` (optional): `0x00` if `None`; `0x01` + 32 bytes if present
     - `mime_type` (optional): `0x00` if `None`; `0x01` + `u32 BE byte_len` + `nfc(mime_type)` UTF-8 bytes if present
4. **Excluded from `MDCO-v1` digest:** `transfer_id`, `note`, `preferred_chunk_size_bytes`, peer IP addresses, display names, timestamps.
5. **Golden Test Vector (`canonical_offer_golden_vector`):**
   - Inputs: `v1.0`, `sender=[0x11; 32]`, `hello.txt` (`5` bytes, hash `[0x22; 32]`, `"text/plain"`) -> **`135` bytes**, BLAKE3 `a2b6867571c3e0d812d34b33f964c832b8ff24e6399d1851caaa25d0d2742a3a`.

---

### 4. Implemented Control Messages & Error Codes
- **`ControlMessage` variants:** `ClientHello`, `ServerHello`, `TransferOffer`, `TransferAccept`, `TransferReject`, `TransferResumeRequest`, `TransferResumeResponse`, `TransferProgress`, `TransferPause`, `TransferCancel`, `TransferComplete`, `TransferFailure`, `Ping`, `Pong`, `Error` (`ProtocolErrorMessage`). Every control message validates invariants on both encoding and decoding (`ControlMessage::validate()`, including `TransferResumeRequest::validate()`, `TransferProgress::validate()`, and `TransferResumeResponse::validate()`).
- **`ProtocolErrorCode` variants:** `VersionMismatch`, `UnsupportedCapability`, `IncompatibleConfig`, `UnexpectedMessage`, `InvalidMetadata`, `FrameTooLarge`, `MalformedMessage`, `IdentityMismatch`, `ResourceExhausted`, `SessionTimeout`, `DigestMismatch`, `ChunkGeometryError`, `ResumeRejected`, `StorageError`, `TransferCancelled`, `InternalError`.

---

## PART II — Phase 2 Data-Plane & Resume Protocol (`meshdrop-protocol::data_plane`)

### 5. QUIC Stream Architecture
- **1 Bidirectional Control Stream (`open_bi`):** Handshake, `TransferOffer`/`TransferAccept` (locking exact `chunk_size_bytes`) or `TransferResumeRequest`/`TransferResumeResponse`, periodic `TransferProgress` durability checkpoints, `TransferPause`, `TransferCancel`, `TransferComplete`, and `TransferFailure`.
  - **Ordered Cancellation & Pause Handshake (`Phase 2.1`):** Before resetting unidirectional streams (`QUIC_RESET_CANCELLED = 0x4D44_4358` or `QUIC_RESET_PAUSED = 0x4D44_505A`), the cancelling peer stops local disk reads (`stop_reading`), writes `TransferCancel`/`TransferPause`, calls `finish()`, and waits up to `CONTROL_ACK_TIMEOUT` (`2s`) for peer terminal acknowledgement (`TransferCancel`/`TransferPause` or `TransferComplete`), ensuring deterministic mutual state agreement without `Paused` drift.
  - **Liveness vs. Inactivity Clock:** Control `Ping`/`Pong` frames continue to be echoed for link liveness but do **not** extend `transfer_inactivity_timeout` (`30s` default); only validated data-plane chunks and durable storage checkpoints advance the inactivity clock.
- **Up to 4 Concurrent Unidirectional Data Streams per Transfer (`open_uni`):** One unidirectional stream per incomplete file (`FileId`) avoiding inter-file head-of-line blocking while bounded (`max_concurrent_uni_streams = 8`, `stream_receive_window = 4 MiB`, `receive_window = 16 MiB`, `send_window = 16 MiB`) to prevent flash/disk thrashing and QUIC buffer exhaustion.

### 6. Exact Binary Data-Plane Layout (Big-Endian / Network Byte Order)

1. **`FileStreamHeader` (`FILE_STREAM_HEADER_LEN = 64` bytes, written once at stream start):**
   | Offset | Size | Field | Validation |
   | :--- | :---: | :--- | :--- |
   | `0` | 4 | `magic` | Exact ASCII `b"MDF1"` |
   | `4` | 16 | `transfer_id` | Must match active transfer |
   | `20` | 32 | `canonical_offer_digest` | Must match accepted offer digest |
   | `52` | 4 | `file_id` | `u32 BE` valid canonical `FileId` in offer |
   | `56` | 4 | `chunk_size_bytes` | `u32 BE` equal to manifest / `TransferAccept.chunk_size_bytes` |
   | `60` | 4 | `flags` | `u32 BE`, must be `0` in `MDF1` |

2. **`ChunkFrameHeader` (`CHUNK_HEADER_LEN = 76` bytes + `payload_len` raw payload bytes):**
   | Offset | Size | Field | Validation (Before Allocation) |
   | :--- | :---: | :--- | :--- |
   | `0` | 4 | `frame_magic` | Exact ASCII `b"MDC1"` |
   | `4` | 16 | `transfer_id` | Must match stream's `transfer_id` |
   | `20` | 4 | `file_id` | `u32 BE` matching stream's `file_id` |
   | `24` | 8 | `chunk_index` | `u64 BE`, strictly increasing `0..chunk_count`, unverified |
   | `32` | 8 | `offset_bytes` | `u64 BE`, exact `chunk_index * chunk_size_bytes` |
   | `40` | 4 | `payload_len` | `u32 BE`, `1 <= payload_len <= chunk_size_bytes` and equal to `expected_chunk_len(chunk_index)` |
   | `44` | 32 | `chunk_blake3` | Must equal `BLAKE3(payload)` after reading exact `payload_len` bytes |

3. **`StreamTrailer` (`STREAM_TRAILER_LEN = 32` bytes, written before `send.finish()`):**
   | Offset | Size | Field | Validation |
   | :--- | :---: | :--- | :--- |
   | `0` | 4 | `frame_magic` | Exact ASCII `b"MDE1"` |
   | `4` | 16 | `transfer_id` | Must match stream's `transfer_id` |
   | `20` | 4 | `file_id` | `u32 BE` matching stream's `file_id` |
   | `24` | 8 | `chunks_sent` | `u64 BE` verified equal to received chunk count on this stream |
   - Followed immediately by clean QUIC EOF (any trailing bytes or premature EOF without `MDE1` is rejected as `MalformedChunkFrame` or `TruncatedStream`).

### 7. Ordering, Gaps & Resume Contract
- Chunks within a file stream **must arrive in strictly increasing `chunk_index` order** (`prev < next`). Out-of-order backwards indices and already-verified indices (either within the current stream or persisted from an earlier session's bitmap) are rejected as `UnexpectedChunk` / `DuplicateChunk`.
- Gaps are permitted where intermediate chunks were already verified and reported set in `TransferResumeResponse.files[i].verified_bitmap` (LSB-first bitset capped at `1 MiB` per file / `2 MiB` aggregate per resume response, unused trailing bits required to be `0`).
- Resume binding requires authenticated TLS `DeviceId`, `transfer_id`, AND `canonical_offer_digest` (`MDCO-v1`) match; mismatched digests or missing/corrupt receiver manifests cause `TransferResumeResponse { resumable: false, .. }`.
- Phase 2 / 2.1 data transfers require `FileMetadata.blake3_hash = Some(...)` on every offered file and valid filenames (`MAX_FILENAME_SEGMENT_BYTES = 255`); `TransferComplete` is emitted **only** after all files pass whole-file BLAKE3 verification, `sync_all()`, and transactional multi-file `finalize_transfer()` commit.
- Note that multi-byte chunk/transfer totals in `TransferProgressEvent` track transfer-cumulative monotonically non-decreasing `verified_chunks` and `verified_bytes`, plus `completed_files` increments including `0`-byte empty files.

---

## PART III — Phase 3 Pairing Protocol (`meshdrop-pair/1`)

### 8. Invite Format
`meshdrop://pair?v=1&id=<64-hex host DeviceId>&s=<64-hex 256-bit secret>&exp=<unix ms>&n=<percent-encoded name>&a=<ip:port>` (`a` repeated up to 4 times). URIs are capped at 1024 bytes; duplicated parameters, unknown versions, invalid addresses, and over-long names are rejected; unknown keys are ignored. Address hints are untrusted.

### 9. Exchange
1. Joiner opens QUIC/TLS 1.3 with ALPN `meshdrop-pair/1`, pinning the server SPKI identity to `id`. The host accepts any client that proves key possession.
2. Both sides derive `cb = TLS-Exporter("EXPORTER-meshdrop-pairing-v1", "", 32)`.
3. Joiner → host on the first bidi stream: `PairingMessage::Request { invite_version, device: DeviceInfo, proof }`, where `proof = BLAKE3-keyed(secret, "MESHDROP-PAIR-V1\0" || 0x4A || host_id || joiner_id || cb)` and `device.device_id` must equal the joiner's TLS identity.
4. Host verifies in constant time, burns the invite, persists the joiner as `Trusted`, and replies `PairingMessage::Response { accepted: true, device, proof }` with role byte `0x48`; the joiner verifies and persists the host. Failures reply `accepted: false` with a reason; 3 failures burn the invite.
5. Frames: 4-byte big-endian length (`1 ..= 16 KiB`) + CBOR `PairingMessage`. Per-attempt deadline 10 s; invite TTL default 120 s.
6. **Receive-port exchange (Phase 4, backward compatible):** `Request` and `Response` carry an optional `transfer_port: u16` (`#[serde(default)]`; older peers omit it). Each side records the peer as `<observed remote IP>:<transfer_port>`, the peer's *receiver* address, instead of the ephemeral pairing socket. A missing port records no address hint.

---

## PART IV — Phase 5 LAN Discovery (mDNS / DNS-SD)

### 10. Service Record
- Service type `_meshdrop._udp.local.`; instance name = `<display name> <short id>`, host `meshdrop-<short id>.local.`; port = the receiver's QUIC port (default `47820` on Android).
- TXT: `id=<64-hex DeviceId>`, `name=<display name>` (control characters and `=` removed, ≤ 63 bytes), `v=2` (matches ALPN `meshdrop/2`). Records with a missing or malformed `id`, an unknown `v`, or our own id are ignored.
- Implementation: `meshdrop-transport::discovery` (`mdns-sd`, no default features), started via `MeshDropNode::start_discovery(advertise)`. Browsing without advertising is supported; the Android app holds a Wi-Fi `MulticastLock` while discovery runs.

### 11. Trust Semantics
Discovery results are **unauthenticated hints**. A `Found` event only supplies candidate addresses. Every connection still pins the peer's SPKI identity in TLS, so a spoofed advert can cause at most a failed connection attempt, never a transfer to the wrong device. Addresses seen for *paired* peers replace the trust store's `address_hints` (sanitized, ≤ 4). The advert exposes the device name and id to the local network (see `THREAT_MODEL.md`), and *Visible on the network* turns advertising off.
