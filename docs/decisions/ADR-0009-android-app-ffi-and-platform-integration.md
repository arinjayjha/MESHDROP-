# ADR-0009: Android App, UniFFI Boundary, and Platform Integration

**Date:** 2026-12-04  
**Status:** Accepted & Implemented  
**Phase:** Phases 4–6

---

## Context

Phase 3 finished the engine's identity, pairing and trust model. Phases 4–6 deliver the native
Android client: Kotlin/Compose UI, discovery, background receiving, durable history and
recovery. The open questions were where the boundary between Rust and Kotlin sits, how Kotlin
drives an async engine safely, and how Android storage rules fit an engine that works on paths.

## Decisions

1. **UniFFI proc-macro bindings, engine-owned runtime.** `meshdrop-ffi` exposes one object,
   `MeshDropNode`, plus records, enums and a foreign callback trait (`NodeEventListener`). The
   node owns a multi-threaded Tokio runtime. Async exports spawn onto it and await the
   `JoinHandle`, so Kotlin's coroutine executor never polls engine futures. Bindings are
   generated from the built library (`--library`), so they can't drift from the code.
   `meshdrop-ffi` is the only crate exempt from `forbid(unsafe_code)`; it contains no
   hand-written `unsafe`.
2. **Coarse, event-driven API.** Transfers start with one call and report through callbacks:
   progress throttled to at least 100 ms per job, then one `TransferResult`. Kotlin folds callbacks into
   `StateFlow`s in `MeshDropEngine`, and callbacks never block.
3. **Fixed receive port (47820).** Pairing invites and mDNS adverts carry the receive port, so it
   must stay the same across receiver restarts. The pairing protocol gained an optional
   `transfer_port` (CBOR `#[serde(default)]`, backward compatible) so each side records the
   peer's *receiver* address instead of the ephemeral pairing socket.
4. **Decisions stay in Kotlin.** The receiver always runs with `auto_accept = false`. Auto-accept
   and low-storage declines live in `TransferCoordinator`, so one place applies the free-space
   policy (`StorageGuard`: required bytes + 256 MiB reserve; the largest file counts twice while
   publishing).
5. **Android storage model.**
   * Outgoing: SAF documents are copied into `filesDir/outgoing-staging/<uuid>/`. The engine
     needs stable paths, and resume must outlive URI grants. Batches are released when a job
     ends unresumable and swept at startup unless a resumable transfer still references them.
   * Incoming: the engine writes into app-specific storage. On success `FilePublisher` moves files
     into `Downloads/MeshDrop` through MediaStore (`IS_PENDING` protocol), so no storage
     permission is needed.
6. **Modules.** `:core` (bindings + `.so` + facade), `:data` (Room, DataStore, staging,
   coordinator, discovery), `:features` (Compose screens + ViewModels), `:app` (Application,
   Activity, foreground service, notifications). Dependencies point one way only:
   app → features → data → core.
7. **Background receiving** uses a `dataSync` foreground service that the user switches on. It
   starts the receiver, advertises over mDNS (holding a Wi-Fi `MulticastLock`) and posts offer
   notifications with Accept/Decline actions. It is not sticky: restarting a foreground service
   from the background is restricted on Android 12+. Android 15's `onTimeout` stops it cleanly.
8. **Discovery arbitration.** Screens that only browse and the service that also advertises
   share one mDNS instance through `DiscoveryManager`, which reference-counts browsers and
   restarts the engine's discovery when the advertise flag changes.
9. **History is advisory, the engine is authoritative.** Room records what the user saw.
   Resumability comes from the engine's sender state. Rows still `IN_PROGRESS` from an earlier
   process become `INTERRUPTED` at startup.
10. **Identity never leaves the device.** `allowBackup=false` plus data-extraction rules that
   exclude every domain from cloud backup and device-to-device transfer.
11. **Deviation from ADR-0008 (Keystore-backed signing deferred).** ADR-0008 planned a hardware-backed
   Android Keystore key exposed to rustls through a signing callback. Phases 4–6 instead use the same
   `device-key.pem` in app-private `filesDir` as on desktop, protected by the app sandbox and
   file-based encryption. Reasons: the `rustls::sign::SigningKey` adapter would put a blocking JNI
   round-trip into every TLS handshake, and the identity derivation (SPKI) is unchanged either way.
   Because identity is SPKI-bound, a later move to a Keystore key is a planned **re-pairing**
   migration (new SPKI = new `DeviceId`), not a silent change. Tracked as Phase 9 work in
   `ROADMAP.md` and listed in `SECURITY.md` §4.

## Consequences

* Sending needs free space for a staging copy. The size is checked before copying, with a clear
  error if it doesn't fit.
* Engine job ids are per process, so Room keys rows by `<session>-<job>`.
* Instrumented tests (Room DAO) and end-to-end Wi-Fi tests need a device or emulator. The JVM
  unit tests and the Rust FFI end-to-end tests run in CI.
