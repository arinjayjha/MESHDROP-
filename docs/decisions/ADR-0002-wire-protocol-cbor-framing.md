# ADR-0002: Wire Serialization Format (CBOR) and Length-Prefixed Framing

**Date:** 2026-11-27  
**Status:** Accepted  
**Phase:** Phase 1

---

## Context

`meshdrop-protocol` requires a wire serialization format and framing scheme for control messages exchanged over QUIC bidirectional streams, and later for Android (`Kotlin`) and desktop/iOS interoperability.

## Problem

Select a serialization format that balances:
- Memory safety and strict bounds enforcement on untrusted network bytes.
- Binary efficiency for 32-byte BLAKE3 hashes and 16-byte IDs.
- Cross-language interoperability (Rust, Kotlin, Swift).
- Forward compatibility and developer ergonomics on Windows without extra external codegen tools.

## Options Considered

1. **JSON (`serde_json`)**
   - *Pros:* Human-readable, ubiquitous, easy forward compatibility.
   - *Cons:* Verbose text encoding; 32-byte hashes require hex/base64 expansion; higher parsing CPU overhead.
2. **Protocol Buffers (`prost`)**
   - *Pros:* Compact binary, schema-driven, strong backward/forward compatibility.
   - *Cons:* Requires external `protoc` compiler toolchain during builds; awkward representation of Rust sum types (`enum` requires nested `oneof` wrappers); extra codegen maintenance.
3. **CBOR (RFC 8949 via `ciborium`) + 4-byte Big-Endian Length Prefix (Chosen)**
   - *Pros:* Standard binary RFC; native byte arrays (`[u8; 32]`) without base64 expansion; works directly with `serde` in pure Rust with zero external build tools; supported in Kotlin (`kotlinx-serialization-cbor`) and Swift; self-describing structure aids forward compatibility and debugging.
   - *Cons:* Slightly larger on the wire than raw `bincode`/`postcard` (negligible for control messages).

## Decision

Use **4-byte big-endian length-prefixed frames** (capped at 1 MiB for control messages) carrying **CBOR-encoded** `ControlMessage` payloads via `ciborium`.

## Advantages

- `FrameCodec` checks `0 < length <= max_frame_size` **before** allocating any payload buffer, neutralizing memory-exhaustion attacks from spoofed length headers.
- Pure Rust build with zero `protoc` dependency.
- Clean migration path for future versions via explicit `ProtocolVersion` negotiation in `ClientHello` / `ServerHello`.

## Disadvantages

- Wire schema must be kept synchronized in `docs/PROTOCOL.md` manually (rather than generated from `.proto` files).

## Consequences

- All Phase 1+ control messages live in `meshdrop-protocol` and implement `ControlMessage::validate()`.
- Data-plane chunk streaming in Phase 2 will either use compact binary chunk headers or CBOR headers paired with raw payload slices to avoid double-copying large buffers.
