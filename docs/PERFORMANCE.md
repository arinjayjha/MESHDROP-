# MeshDrop Performance Report

**Status:** Phase 1 & Phase 2 Release-Mode Loopback Benchmarks Measured  
**Last Updated:** 2026-11-28

---

## 1. Benchmark Host & Methodology

- **Toolchain / Profile:** `rustc 1.100.0` (`x86_64-pc-windows-msvc`), `--release` optimized builds
- **Hardware:** 12th Gen Intel Core i5-1235U (10 cores / 12 logical processors), 15.69 GiB RAM, `PC SN740 NVMe WD 512GB SSD` (`D:` partition used for temporary benchmark payloads & staging to preserve `C:` headroom; all temp artifacts removed after runs)
- **OS:** Microsoft Windows 11 Home Single Language (Build 26300)
- **Network Path:** Windows local loopback UDP (`127.0.0.1`) via `quinn 0.11.12` QUIC + `rustls 0.23.46` TLS 1.3 mTLS (`meshdrop/1`). **Loopback figures do not include real Wi-Fi PHY/RF contention, NAT, or router latency.**

---

## 2. Phase 1 Networking Baseline (Measured)

- **Command:** `cargo run --release -p meshdrop-transport --example phase1_benchmark` (`n = 25` fresh mTLS connections)

| Metric | Samples (`n`) | Min (ms) | Median (ms) | Mean (ms) | P95 (ms) | Max (ms) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| **QUIC + TLS 1.3 Connect** | 25 | 1.763 | 2.299 | 2.411 | 3.150 | 4.918 |
| **ClientHello / ServerHello** | 25 | 0.611 | 0.754 | 0.756 | 1.006 | 1.046 |
| **Control Ping / Pong RTT** | 25 | 0.157 | 0.234 | 0.239 | 0.302 | 0.399 |

---

## 3. Phase 2 Storage & BLAKE3 Microbenchmarks (Measured)

- **Command:** `target\release\examples\phase2_benchmark.exe micro`

| Payload | Sequential Write + `sync_all()` | Sequential Read (64 KiB buf) | Streaming BLAKE3 (64 KiB buf) |
| :---: | :---: | :---: | :---: |
| **10 MB** | 14.16 ms (**706.1 MB/s**) | 24.27 ms (**412.0 MB/s**) | 12.47 ms (**802.1 MB/s**) |
| **100 MB** | 130.15 ms (**768.4 MB/s**) | 66.85 ms (**1495.9 MB/s**) | 118.61 ms (**843.1 MB/s**) |
| **1024 MB (1 GiB)** | 878.20 ms (**1166.0 MB/s**) | 452.86 ms (**2261.2 MB/s**) | 1208.36 ms (**847.4 MB/s**) |

*Note:* Sequential read speeds above `~1.5 GB/s` reflect OS page cache hits right after file creation; BLAKE3 streaming throughput remains ~`802–847 MB/s` single-threaded, comfortably exceeding mobile/desktop Wi-Fi link rates.

---

## 4. Phase 2 Chunk-Size × Payload-Size Matrix (Loopback QUIC + TLS 1.3 + Storage)

Each transfer includes sender disk read, per-chunk BLAKE3 framing (`MDC1`), QUIC encryption, receiver staging write, batched `sync_all()` + `manifest.cbor` durability checkpoints (every `16` chunks), full-file streaming BLAKE3 verification, and atomic non-overwriting finalization (`n = 5` for 10 MB; warmup + `n = 3` for 100 MB and 1024 MB):

| Payload | Chunk Size | Samples (`n`) | Median Duration | Median Throughput | P95 Duration | Best Run (`min`) |
| :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **10 MB** | 64 KiB | 5 | 206.97 ms | **48.32 MB/s** | 293.25 ms | 183.23 ms (54.58 MB/s) |
| **10 MB** | **256 KiB** | 5 | **206.53 ms** | **48.42 MB/s** | 253.74 ms | 165.77 ms (60.33 MB/s) |
| **10 MB** | 1024 KiB | 5 | 228.16 ms | 43.83 MB/s | 236.93 ms | 199.55 ms (50.11 MB/s) |
| **10 MB** | 4096 KiB | 5 | 218.29 ms | 45.81 MB/s | 251.34 ms | 172.11 ms (58.10 MB/s) |
| **100 MB** | 64 KiB | 3 | 1434.09 ms | 69.73 MB/s | 1504.21 ms | 1371.00 ms (72.94 MB/s) |
| **100 MB** | **256 KiB** | 3 | **1342.17 ms** | **74.51 MB/s** | 1426.25 ms | 1185.12 ms (84.38 MB/s) |
| **100 MB** | 1024 KiB | 3 | 1410.85 ms | 70.88 MB/s | 1478.66 ms | 1307.56 ms (76.48 MB/s) |
| **100 MB** | 4096 KiB | 3 | 1357.26 ms | 73.68 MB/s | 1665.64 ms | 1348.63 ms (74.15 MB/s) |
| **1024 MB** | 64 KiB | 3 | 14140.81 ms | 72.41 MB/s | 16347.09 ms | 13700.18 ms (74.74 MB/s) |
| **1024 MB** | 256 KiB | 3 | 13805.48 ms | 74.17 MB/s | 14032.17 ms | 13641.29 ms (75.07 MB/s) |
| **1024 MB** | 1024 KiB | 3 | 10141.29 ms | 100.97 MB/s | 17611.02 ms | 7238.06 ms (141.47 MB/s) |
| **1024 MB** | **4096 KiB** | 3 | **8124.49 ms** | **126.04 MB/s** | 8144.86 ms | 7237.73 ms (141.48 MB/s) |

### Concurrent Multi-File Scaling (`8 × 16 MB = 128 MB`, `256 KiB` chunks, `n = 3`)
| Max Concurrent Streams | Median Duration | Median Throughput | P95 Duration | Best Run (`min`) |
| :---: | :---: | :---: | :---: | :---: |
| **1 stream** | 988.18 ms | 129.53 MB/s | 1022.49 ms | 965.89 ms (132.52 MB/s) |
| **2 streams** | **970.93 ms** | **131.83 MB/s** | 1030.27 ms | 917.20 ms (139.55 MB/s) |
| **4 streams** | 1023.45 ms | 125.07 MB/s | 1080.94 ms | 930.04 ms (137.63 MB/s) |

### Pause & Resume Recovery Latency (`100 MB` file @ `256 KiB` chunks)
- Triggered `TransferControlHandle::pause` after `20.0 MB` durably acknowledged:
  - **Pause flush + checkpoint + lock release (`pause_flush`):** **6.34 ms**
  - **Full reconnect + resume (`resume_total`, remaining `80.0 MB` + whole-file verification + atomic rename):** **615.98 ms** (**129.87 MB/s** effective on remaining bytes)

---

## 5. Independent Two-Process CLI Peak Memory & CPU (`meshdrop-cli --release`)

Measured by spawning separate `meshdrop-cli.exe receive` and `meshdrop-cli.exe send` OS processes and polling `.PeakWorkingSet64`, `.TotalProcessorTime`, and full wall duration (including initial source BLAKE3 pass and final verification):

| Scenario | End-to-End CLI Wall Time | In-Transfer Verified Rate | Sender Peak RAM | Receiver Peak RAM | CPU Time Measured |
| :---: | :---: | :---: | :---: | :---: | :--- |
| **100 MB @ 256 KiB** | 1.63 s (**61.23 MB/s**) | 1.327 s (**75.38 MB/s**) | **11.67 MB** | **11.78 MB** | Sender `1.86 s`, Receiver `1.97 s` |
| **1024 MB @ 256 KiB** | 10.81 s (**94.69 MB/s**) | 9.335 s (**109.70 MB/s**) | **12.02 MB** | **12.97 MB** | Sender `14.84 s` *(Rx CPU not recorded)* |
| **1024 MB @ 1024 KiB** | 7.36 s (**139.14 MB/s**) | 6.641 s (**154.18 MB/s**) | **15.88 MB** | **14.17 MB** | Sender `9.72 s` *(Rx CPU not recorded)* |

---

## 6. Empirical Engineering Conclusions & Chosen Defaults

1. **`O(1)` Bounded Memory Confirmed:** Raising payload size 10× from `100 MB` to `1024 MB` @ `256 KiB` increased Sender Peak Working Set RAM by only `0.35 MB` (`11.67 MB -> 12.02 MB`) and Receiver RAM by only `1.19 MB` (`11.78 MB -> 12.97 MB`).
2. **Default Chunk Size = `256 KiB` (`DEFAULT_CHUNK_SIZE_BYTES = 262,144`):** Fastest across `10 MB` (`48.42 MB/s`) and `100 MB` (`74.51 MB/s`), keeps process RAM under `13 MB`, and bounds worst-case crash recovery rollback (`16 × 256 KiB = 4 MiB`).
3. **Why Larger Chunks Excel on Multi-GB NVMe Runs:** At fixed `durability_checkpoint_chunks = 16`, `64 KiB` executes `1,024` `FlushFileBuffers` (`sync_all`) + `manifest.cbor` rewrites per GiB vs `256` at `256 KiB`, `64` at `1024 KiB`, and `16` at `4096 KiB`. Reducing durability `sync_all` frequency raised `1 GiB` loopback throughput from `74.17 MB/s` (`256 KiB`) to `100.97 MB/s` median (`1024 KiB`, up to `154.18 MB/s` CLI-to-CLI) and `126.04 MB/s` (`4096 KiB`), motivating `--chunk-size` CLI configurability.
4. **Still Deferred to Phase 7:** Two-device Android-to-PC Wi-Fi 5/6 RF throughput, Android battery/thermal profiling, and congestion behavior over lossy wireless links.
