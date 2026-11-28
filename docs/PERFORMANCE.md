# MeshDrop Performance Report

**Status:** Phase 1 Baseline Measured  
**Last Updated:** 2026-11-27

---

## 1. Phase 1 Networking Baseline (Measured)

### Environment & Methodology
- **Command:** `cargo run --release -p meshdrop-transport --example phase1_benchmark`
- **Build Profile:** `--release` (`rustc 1.100.0`, `x86_64-pc-windows-msvc`)
- **Network Path:** Windows loopback (`127.0.0.1`) over UDP/QUIC (`quinn 0.11.12`, `rustls 0.23.46` TLS 1.3 mTLS, ALPN `meshdrop/1`)
- **Sample Count:** `n = 25` consecutive fresh QUIC connections (each performing full TLS 1.3 mutual authentication, `ClientHello`/`ServerHello`, `TransferOffer`/`TransferAccept`, and `Ping`/`Pong`)

### Measured Results

| Metric | Samples (`n`) | Min (ms) | Median (ms) | Mean (ms) | P95 (ms) | Max (ms) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| **QUIC + TLS 1.3 Connect** | 25 | 1.763 | 2.299 | 2.411 | 3.150 | 4.918 |
| **ClientHello / ServerHello** | 25 | 0.611 | 0.754 | 0.756 | 1.006 | 1.046 |
| **Control Ping / Pong RTT** | 25 | 0.157 | 0.234 | 0.239 | 0.302 | 0.399 |

### Interpretation
- Fresh QUIC + TLS 1.3 mutual-authentication handshakes complete in ~2.3 ms median on loopback, demonstrating low cryptographic and framing overhead.
- Once connected, a framed CBOR control-stream round trip (`Ping` -> `Pong`) takes ~0.23 ms median.

---

## 2. Theoretical Expectations vs. Measured Scope

- **Measured in Phase 1:** Loopback connection setup, TLS 1.3 mTLS handshake, and CBOR control-frame latency only.
- **Not Yet Measured (Deferred to Phase 2 & Phase 7):**
  - Real two-device Wi-Fi LAN latency (expected ~2–15 ms RTT depending on Wi-Fi congestion and router power-save modes).
  - Bulk file-transfer throughput, chunk-size sensitivity (64 KiB vs. 256 KiB vs. 1 MiB vs. 4 MiB), CPU, memory, and Android battery utilization.
