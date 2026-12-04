# MeshDrop Persistent State & Database Schema

**Status:** Phase 6 (Android Room history v1, Rust state files)  
**Last Updated:** 2026-12-04

MeshDrop keeps two kinds of state. The Rust engine owns everything security-relevant (keys,
trust, resumable transfers) in small integrity-checked files. The Android app owns only
user-facing history and preferences. The app never writes engine files directly.

---

## 1. Rust engine state (`<home>/`, Android: `filesDir/meshdrop/`)

| File | Owner | Format | Purpose |
|---|---|---|---|
| `device-key.pem` | `meshdrop-transport::identity` | PKCS#8 PEM, `0600` on Unix | Device private key. `DeviceId = BLAKE3-derive_key(SPKI)` (ADR-0008). The certificate is re-issued from it on every start and is never stored. |
| `trust.cbor` | `meshdrop-storage::TrustStore` | CBOR envelope + BLAKE3 digest | Paired devices. A tampered or corrupt file fails closed: no peer is trusted. |
| `outgoing/<transfer_id>.sender.cbor` | `meshdrop-storage::SenderStateStore` | CBOR | Resume state for unfinished sends (file list, sizes, chunk geometry). Listed through `list_resumable_transfers()`. |
| `<destination>/.meshdrop-staging/<transfer_id>/` | `meshdrop-storage` | `manifest.cbor` + `file_NNNN.chunks.idx` + `.part` | Receiver staging and resume. Committed atomically into the destination. |

### `trust.cbor` record (`TrustedPeer`)

| Field | Type | Notes |
|---|---|---|
| `device_id` | 32 bytes | SPKI-anchored identity; primary key |
| `label` | string ≤ 64 | Local nickname (defaults to the peer's advertised name) |
| `state` | `Trusted` \| `Revoked` | Revoked peers are kept for audit and refused at the TLS layer |
| `paired_at_unix_ms` | u64 | Latest (re-)pairing |
| `revoked_at_unix_ms` | u64? | |
| `address_hints` | `[ip:port]` ≤ 4 | Untrusted connection hints from pairing or mDNS. Identity is always verified by TLS. |

Writers merge with the on-disk copy before an atomic replace, so the CLI and app processes can
share a profile. Readers hot-reload on change (`reload_if_changed`).

---

## 2. Android Room database `meshdrop-history.db` (version 1)

Exported schema: [`android/data/schemas/dev.meshdrop.data.HistoryDatabase/1.json`](../android/data/schemas/dev.meshdrop.data.HistoryDatabase/1.json).

### Table `transfers`

| Column | Type | Null | Notes |
|---|---|---|---|
| `id` | TEXT PK | no | `<app session start ms>-<engine job id>`. Engine job ids (`in-N`, `out-N`) restart with every process. |
| `job_id` | TEXT | no | Engine job id within that session |
| `transfer_id` | TEXT | yes | Protocol transfer id (hex) when known |
| `direction` | TEXT | no | `INCOMING` \| `OUTGOING` |
| `peer_device_id` | TEXT | no | 64-hex device id |
| `peer_name` | TEXT | yes | Name/label at transfer time |
| `status` | TEXT | no | `IN_PROGRESS`, `COMPLETED`, `REJECTED`, `PAUSED`, `CANCELLED`, `FAILED`, `INTERRUPTED` |
| `message` | TEXT | yes | Decline reason or error |
| `file_names` | TEXT | no | Newline-joined file names |
| `file_count` | INTEGER | no | |
| `total_bytes` | INTEGER | no | |
| `transferred_bytes` | INTEGER | no | Updated at most once per second while running |
| `started_at_ms` | INTEGER | no | |
| `finished_at_ms` | INTEGER | yes | |
| `saved_uris` | TEXT | yes | Newline-joined `content://` URIs in `Downloads/MeshDrop` (or private paths if publishing is off) |

Indices: `started_at_ms`, `peer_device_id`, `transfer_id`.

### Lifecycle and recovery rules

1. Sending inserts an `IN_PROGRESS` row when the engine accepts the job. Accepting an offer does the same for incoming transfers.
2. `onTransferFinished` upserts the final status. Completed incoming files are first published to MediaStore and their URIs stored.
3. **Crash/restart recovery:** at startup, rows still `IN_PROGRESS` from another session become `INTERRUPTED` (`markInterrupted`). Unfinished sends stay resumable through the engine's sender state. Resuming creates a new row and deletes the superseded `PAUSED`/`FAILED` row for the same `transfer_id`.
4. Retention: finished rows older than 180 days are pruned at startup. *Clear history* deletes all finished rows.

### Migrations

Schema version 1 is the first shipped version. Future changes must add a Room `Migration` and keep the exported JSON in version control. `fallbackToDestructiveMigration` is deliberately not used.

---

## 3. Android preferences (DataStore `settings.preferences_pb`)

| Key | Type | Default |
|---|---|---|
| `device_name` | string | `Build.MANUFACTURER + Build.MODEL` |
| `onboarded` | bool | false |
| `auto_accept_paired` | bool | false |
| `discoverable` | bool | true |
| `save_to_downloads` | bool | true |

Backups and device-to-device transfer are disabled for the whole app (`allowBackup=false` plus
`data_extraction_rules.xml`), so the device key and trust store can't be cloned onto another device.
