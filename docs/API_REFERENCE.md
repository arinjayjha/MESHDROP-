# MeshDrop Engine API Reference (UniFFI / Kotlin)

**Status:** Phase 4 (meshdrop-ffi 0.1, UniFFI 0.33)  
**Last Updated:** 2026-12-04

The Rust engine is exposed to Kotlin through `rust/crates/meshdrop-ffi` (UniFFI proc-macros).
Kotlin bindings are generated at build time into package `dev.meshdrop.engine` from the compiled
library's metadata (`./gradlew :core:generateUniffiBindings`). The Android app uses them only
through the `dev.meshdrop.core.MeshDropEngine` facade, which adds coroutines and `StateFlow`s.

Conventions: Rust `snake_case` becomes Kotlin `camelCase`. `u64` → `ULong`, `u32` → `UInt`,
`u16` → `UShort`, and `Option<T>` → `T?`. Async Rust functions become `suspend` functions.
Errors are thrown as `MeshDropException`.

---

## `MeshDropNode`

`MeshDropNode(config: NodeConfig, listener: NodeEventListener)` opens or creates the profile in
`config.homeDir` and starts the engine's own Tokio runtime (4 workers). Calls marked *blocking*
do I/O and must run off the main thread. The facade uses `Dispatchers.IO`.

| Method | Returns | Notes |
|---|---|---|
| `deviceId()` / `shortDeviceId()` | `String` | 64-hex / short form |
| `deviceName()` / `setDeviceName(name)` | | Name used for new connections; validated (≤ 64 chars, no control chars) |
| `listPeers()` | `List<PeerInfo>` | Trusted and revoked |
| `renamePeer(id, label)` / `revokePeer(id)` / `removePeer(id)` | | *blocking*; revocation applies to live connections immediately |
| `startPairing(ttlSecs, advertiseIps)` | `PairingSession` | TTL clamped to 10..600 s; empty `advertiseIps` = auto-detect LAN IP |
| `parseInvite(uri)` | `InviteInfo` | Validate and show before joining |
| `suspend joinPairing(uri)` | `PeerInfo` | Pairs with the host and records the host's receive port |
| `startReceiver(destinationDir, autoAccept)` | `UShort` port | *blocking*; paired peers only. With `autoAccept=false` every offer goes to `onIncomingOffer`. |
| `stopReceiver()` / `receiverStatus()` | | |
| `respondToOffer(requestId, accept, reason?)` | | `NotFound` once the offer has closed |
| `sendFiles(peerId, address?, paths, note?)` | job id | Starts in the background. `address = null` uses mDNS or the remembered hints. |
| `resumeTransfer(transferId, address?)` | job id | |
| `listResumableTransfers()` / `discardResumableTransfer(id)` | | Survives app restarts |
| `pauseTransfer(jobId)` / `cancelTransfer(jobId)` | | Pause keeps resume state; cancel discards it |
| `startDiscovery(advertise)` / `stopDiscovery()` | | mDNS `_meshdrop._udp.local.`; results are hints only |

### `PairingSession`
`inviteUri()`, `expiresAtMs()`, `suspend wait(): PeerInfo` (completes when a joiner pairs), `cancel()`.

### `NodeEventListener` (implemented in Kotlin)
Called on engine threads, so implementations must not block.

| Callback | When |
|---|---|
| `onIncomingOffer(IncomingOffer)` | A paired peer offers files |
| `onOfferClosed(requestId)` | Offer answered, timed out or abandoned |
| `onTransferProgress(TransferProgress)` | Throttled per job: at least 100 ms apart, about 200 ms in practice (Phase 7 benchmark) |
| `onTransferFinished(TransferResult)` | Any outcome: `COMPLETED`, `REJECTED`, `PAUSED`, `CANCELLED`, `FAILED` (+ `resumable`) |
| `onReceiverStopped(error?)` | Receiver stopped; `error` set if it stopped unexpectedly |
| `onDeviceFound(NearbyDevice)` / `onDeviceLost(deviceId)` | mDNS |

### Errors: `MeshDropException`
`InvalidInput(detail)`, `Storage(detail)`, `Network(detail)`, `NotTrusted(detail)`,
`Pairing(detail)`, `AlreadyRunning`, `NotRunning`, `NotFound(detail)`.
`dev.meshdrop.core.userMessage()` formats them for display.

> The payload field is named `detail`, not `message`: a UniFFI error field named `message`
> collides with `Throwable.message` in Kotlin and the generated code won't compile.

---

## Kotlin facade (`:core` → `dev.meshdrop.core.MeshDropEngine`)

| Flow | Type | Content |
|---|---|---|
| `offers` | `StateFlow<List<IncomingOffer>>` | Pending decisions, oldest first |
| `progress` | `StateFlow<Map<String, TransferProgress>>` | Active jobs |
| `results` | `SharedFlow<TransferResult>` | Hot; collected from `Application.onCreate` |
| `nearby` | `StateFlow<Map<String, NearbyDevice>>` | |
| `receiver` | `StateFlow<ReceiverState>` | running / port / error |
| `peers`, `deviceName` | `StateFlow` | |

Application services built on it (`:data`): `TransferCoordinator` (history, staging, publishing,
auto-accept, low-storage declines), `DiscoveryManager` (mDNS arbitration + Wi-Fi multicast lock),
`HistoryRepository`, `SettingsRepository`, `FileStager`, `FilePublisher`.

---

## CLI (`meshdrop-cli`)

`identity`, `pair host|join`, `trust list|revoke|remove|rename`, `receive`, `send`, `resume`.
`meshdrop-cli --help` describes each command. The CLI and the Android app speak the same protocol and can pair with each other.
