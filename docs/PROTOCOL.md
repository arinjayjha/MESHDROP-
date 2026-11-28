# MeshDrop Wire Protocol Specification

**Current Implemented Version:** `1.0` (Phase 1 / 1.5 / 1.6 Control Plane)  
**Target Phase 2 Extension:** `1.1` (Designed Below — **Not Yet Implemented**)  
**ALPN Identifier:** `meshdrop/1`  
**Last Updated:** 2026-11-27

---

## Implementation Status Legend

- **Implemented & Tested (Phase 1–1.6):** Transport, CBOR `FrameCodec`, `ClientHello` / `ServerHello` with `PeerCapabilities` & `NegotiatedCapabilities`, `TransferOffer` / `TransferAccept` / `TransferReject`, `Ping` / `Pong`, `ProtocolErrorMessage`, `MDCO-v1` deterministic offer digest with golden vector, bounded deadlines, and identity binding.
- **Designed (Phase 2 — Not Yet Implemented):** `TransferResumeRequest`, `TransferResumeResponse`, `TransferProgress`, `TransferCancel`, `TransferComplete`, `TransferFailure`, and unidirectional file data streams.

---

## PART I — Implemented Control Protocol (Phase 1–1.6)

### 1. Transport & Framing
- **Transport:** QUIC over UDP (`quinn`), encrypted with mandatory **TLS 1.3** (`rustls` + `ring`, ALPN `meshdrop/1`, TLS 1.2 disabled).
- **Control Stream Framing:** 4-byte big-endian `u32` payload length (`1 ..= 1,048,576` bytes) checked **before** buffer allocation, followed by CBOR-encoded `ControlMessage`.

### 2. Capability Negotiation Model (Implemented & Tested)

Both `ClientHello` and `ServerHello` carry `capabilities: PeerCapabilities`, and an accepted `ServerHello` carries `negotiated: Some(NegotiatedCapabilities)`.

#### `PeerCapabilities` Fields
| Field | Type | Bounds / Policy |
| :--- | :--- | :--- |
| `supported_versions` | `Vec<ProtocolVersion>` | `1..=16` entries; `ClientHello.version` must be present |
| `required_features` | `Vec<ProtocolFeature>` | `0..=16`, no duplicates; connection fails if peer lacks any |
| `optional_features` | `Vec<ProtocolFeature>` | `0..=16`, no duplicates; enabled if both peers support |
| `hash_algorithms` | `Vec<HashAlgorithm>` | `1..=16`, no duplicates (currently `HashAlgorithm::Blake3`) |
| `min_chunk_size_bytes` | `u32` | `>= 65,536` (64 KiB) |
| `max_chunk_size_bytes` | `u32` | `<= 4,194,304` (4 MiB), `>= min_chunk_size_bytes` |
| `max_files_per_transfer` | `u32` | `>= 1` (default `1,024`) |
| `max_file_size_bytes` | `u64` | `>= 1` (provisional default `64 GiB`) |
| `max_total_transfer_bytes` | `u64` | `>= max_file_size_bytes` (provisional default `256 GiB`) |

#### `ProtocolFeature` Variants
- `ControlHandshakeV1` (Phase 1–1.6 control exchange)
- `ChunkedTransferV1` (Phase 2 data-plane streaming — negotiated in capability model, streaming not yet implemented)
- `ResumeBitmapV1` (Phase 2 resume negotiation — negotiated in capability model, resume not yet implemented)

#### Deterministic Intersection (`negotiate_capabilities(client, server)`)
1. **Version:** Highest mutually present `ProtocolVersion` (fails with `NoCompatibleVersion` / `VersionMismatch` if none).
2. **Mandatory Features:** Every item in `client.required_features` must be in `server.required_features ∪ server.optional_features` and vice versa (fails with `UnsupportedMandatoryCapability`).
3. **Optional Features:** Sorted intersection (`BTreeSet`) of `client_all ∩ server_all`.
4. **Hash Algorithm:** First algorithm in `client.hash_algorithms` present in `server.hash_algorithms` (fails with `IncompatibleTransferConfig` if disjoint).
5. **Chunk Range:** `[max(c.min, s.min), min(c.max, s.max)]` (fails with `IncompatibleTransferConfig` if `min > max`).
6. **Transfer Ceilings:** Element-wise `min(client_limit, server_limit)`.
7. **Dual Verification:** Both receiver and sender execute `negotiate_capabilities()` independently; sender rejects `ServerHello` with `CapabilityNegotiationMismatch` if `server_hello.negotiated` disagrees.

---

### 3. Deterministic Cross-Language Offer Digest (`MDCO-v1` — Implemented & Tested)

Generic CBOR libraries across Rust (`ciborium`), Kotlin (`kotlinx-serialization-cbor`), and Swift do not guarantee identical map ordering, integer width compaction, or Unicode normalization. MeshDrop therefore separates:
1. **Logical Offer (`TransferOffer`):** Wire CBOR message carrying transient `transfer_id`, `sender_device_id`, `files`, `total_size_bytes`, and optional `note`.
2. **Canonical Serialized Bytes (`canonical_offer_bytes`):** Explicit big-endian, length-prefixed, domain-separated binary preimage (`MDCO-v1`).
3. **Cryptographic Offer Digest (`canonical_offer_digest`):** `BLAKE3(canonical_offer_bytes) -> [u8; 32]`.

#### Exact `MDCO-v1` Binary Layout (Cross-Language Contract)
1. **Domain tag:** 18 ASCII bytes `"MESHDROP-OFFER-V1\0"` (`4d45534844524f502d4f464645522d563100`).
2. **Protocol version (included):** `major: u16 BE` (2 bytes) + `minor: u16 BE` (2 bytes).
3. **`sender_device_id` (included):** 32 raw bytes.
4. **`total_size_bytes` (included):** `u64 BE` (8 bytes).
5. **`file_count`:** `u32 BE` (4 bytes).
6. **`files` array ordering:** Sorted ascending by raw UTF-8 byte order of **Unicode NFC-normalized** `relative_path`.
7. **Per-file fields (fixed positional order — no maps):**
   - `nfc(relative_path)`: `u32 BE byte_len` + UTF-8 bytes.
   - `size_bytes`: `u64 BE` (8 bytes).
   - `blake3_hash` (optional): `0x00` (1 byte) if `None`/`null`; `0x01` + 32 bytes if present.
   - `mime_type` (optional): `0x00` (1 byte) if `None`/`null`; `0x01` + `u32 BE byte_len` + `nfc(mime_type)` UTF-8 bytes if present.
8. **Explicitly excluded from digest:** `transfer_id` (transient session token), `note` (human UI comment), peer IP addresses, display names, and timestamps.
9. **Null vs. omitted semantics:** Both omitted and null optional fields serialize identically as `0x00`.

#### Golden Test Vector (Verified by `meshdrop_core::types::tests::canonical_offer_golden_vector`)
- Inputs:
  - `protocol_version`: `1.0` (`0001 0000`)
  - `sender_device_id`: `[0x11; 32]`
  - `files`: `[{ relative_path: "hello.txt", size_bytes: 5, blake3_hash: Some([0x22; 32]), mime_type: Some("text/plain") }]`
  - `total_size_bytes`: `5`
- Canonical byte length: **`135` bytes**
- Hex canonical bytes:
  `4d45534844524f502d4f464645522d5631000001000011111111111111111111111111111111111111111111111111111111111111110000000000000005000000010000000968656c6c6f2e7478740000000000000005012222222222222222222222222222222222222222222222222222222222222222010000000a746578742f706c61696e`
- Expected BLAKE3-256 `canonical_offer_digest`:
  `a2b6867571c3e0d812d34b33f964c832b8ff24e6399d1851caaa25d0d2742a3a`

---

### 4. Implemented Control Messages & Error Codes
- Implemented messages: `ClientHello`, `ServerHello`, `TransferOffer`, `TransferAccept`, `TransferReject`, `Ping`, `Pong`, `Error` (`ProtocolErrorMessage`).
- Implemented `ProtocolErrorCode`: `VersionMismatch`, `UnsupportedCapability`, `IncompatibleConfig`, `UnexpectedMessage`, `InvalidMetadata`, `FrameTooLarge`, `MalformedMessage`, `IdentityMismatch`, `ResourceExhausted`, `SessionTimeout`, `InternalError`.

---

## PART II — Phase 2 File-Transfer Protocol Design (Designed — Not Yet Implemented)

### 5. Stream Architecture
- **1 Bidirectional Control Stream (`open_bi`):** Negotiation, resume bitmaps, periodic `TransferProgress` checkpoints, `TransferCancel`, `TransferComplete`, and `TransferFailure`.
- **1 Unidirectional Data Stream per File (`open_uni`, up to 4 concurrent files):** Carries `FileStreamHeader` (`magic="MDF1"`, `transfer_id`, `file_index` over canonical sorted `files`, `chunk_size_bytes`) followed by raw `ChunkFrame`s (`chunk_index: u64`, `offset_bytes: u64`, `payload_len: u32`, `chunk_blake3: [u8; 32]`, `payload`).
- **Why not 1 QUIC stream per chunk?** Avoids 40,000+ QUIC stream allocations for multi-GB files and preserves sequential disk I/O locality while using per-file streams to prevent inter-file head-of-line blocking.

### 6. Planned Phase 2 Control Messages (Not Yet Implemented)
- `TransferResumeRequest` (`transfer_id`, `canonical_offer_digest`)
- `TransferResumeResponse` (`transfer_id`, `resumable`, per-file `{ file_index, chunk_size_bytes, verified_bitmap, state }`)
- `TransferProgress` (`transfer_id`, `file_index`, `verified_bytes`, `verified_chunks`)
- `TransferCancel` (`transfer_id`, `reason`)
- `TransferComplete` (`transfer_id` — sent only after whole-file BLAKE3, `sync_all()`, and atomic finalization)
- `TransferFailure` (`transfer_id`, `file_index?`, `code`, `retryable`, `message`)

### 7. Idempotency & Duplicate Handling
- Transfers are keyed by `(authenticated_peer_device_id, transfer_id, canonical_offer_digest)`.
- Duplicate `TransferOffer` from the same authenticated peer with matching digest returns the idempotent state instead of duplicating files; a mismatched digest with the same `transfer_id` is rejected.
