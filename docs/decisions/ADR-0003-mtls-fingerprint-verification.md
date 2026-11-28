# ADR-0003: TLS 1.3 Mutual Authentication and Certificate Fingerprint Pinning

**Date:** 2026-11-27  
**Status:** Accepted  
**Phase:** Phase 1

---

## Context

MeshDrop peers communicate directly on local networks without domain names or WebPKI Certificate Authorities. Both peers must authenticate each other cryptographically over QUIC (`quinn` + `rustls`).

## Problem

1. Standard `rustls` WebPKI verifiers reject self-signed local peer certificates.
2. Disabling certificate verification (`danger_accept_invalid_certs` / accept-all stubs) exposes transfers to active MITM attacks.
3. In Phase 1 CLI mode, the sender pins the receiver's fingerprint via `--peer-fingerprint`, while the receiver may either pin `--allowed-peer-fingerprint` or interactively inspect an authenticated peer before approving a `TransferOffer`.

## Options Considered

1. **Pre-shared symmetric key / custom handshake encryption inside plaintext TCP/UDP**
   - *Rejected:* Violates "never invent cryptography" and loses QUIC's built-in TLS 1.3 transport protection.
2. **Private MeshDrop Root CA**
   - *Rejected:* Adds central CA key distribution complexity inappropriate for serverless P2P devices.
3. **TLS 1.3 mTLS with Custom Fingerprint Verifiers + Mandatory Signature Verification (Chosen)**
   - Both endpoints require TLS 1.3 (`TLS13` only) and `meshdrop/1` ALPN.
   - `PinnedServerCertVerifier` checks `DeviceId::from_certificate_der(end_entity) == expected_fingerprint` AND delegates `verify_tls13_signature` to `rustls::crypto::verify_tls13_signature`.
   - `MeshDropClientCertVerifier` enforces `client_auth_mandatory() == true`, optionally enforces a pinned client fingerprint, and always verifies the TLS 1.3 client `CertificateVerify` signature.
   - Application control messages (`ClientHello`, `TransferOffer`) must carry a `DeviceId` equal to the verified TLS peer certificate fingerprint (`IdentityMismatch` check).

## Decision

Implement custom `rustls::client::danger::ServerCertVerifier` and `rustls::server::danger::ClientCertVerifier` in `meshdrop-transport::tls` using `ring` signature verification algorithms, combined with TLS-to-protocol `DeviceId` binding checks.

## Advantages

- Zero trust in external CAs; works completely offline.
- Cryptographic proof of private-key possession on both ends (cannot spoof a `DeviceId` by copying a public cert).
- Clean separation between Phase 1 dev PEM certificates (`--cert` / `--key`) and Phase 3 persistent device identity / QR pairing / trust-store policies.

## Disadvantages

- Uses `rustls`'s `.dangerous().with_custom_certificate_verifier(...)` API surface, requiring careful code review to ensure signature verification is never bypassed.

## Consequences

- `PinnedServerCertVerifier` and `MeshDropClientCertVerifier` are isolated in `meshdrop-transport/src/tls.rs`.
- Phase 3 will plug its QR-code pairing and persistent trust store into this same fingerprint verification layer.
