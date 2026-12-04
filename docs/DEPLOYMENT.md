# Building, Releasing & Deploying MeshDrop

**Last Updated:** 2026-12-04

## 1. Toolchain

| Tool | Version | Notes |
|---|---|---|
| Rust | stable (MSRV in `rust/Cargo.toml`) | `rustup target add aarch64-linux-android armv7-linux-androideabi x86_64-linux-android` |
| cargo-ndk | 4.x | `cargo install cargo-ndk` |
| JDK | 17+ | CI uses Temurin 17 |
| Android SDK | platform 35, build-tools 35.0.0 | |
| Android NDK | 28.2.13676358 | Pinned in `android/core/build.gradle.kts` |
| Gradle | 8.11.1 (wrapper) | AGP 8.7.3, Kotlin 2.1.0 |

## 2. Local builds

```bash
scripts/verify.sh                        # fmt, clippy, tests, cargo audit, Android build + unit tests + lint
scripts/build-android.sh debug           # APK for arm64-v8a, armeabi-v7a, x86_64
scripts/build-android.sh debug arm64-v8a # faster single-ABI build
cd rust && cargo build --release -p meshdrop-cli
```

On Windows use `powershell -File scripts/verify.ps1`. Create `android/local.properties` with
`sdk.dir=...` or set `ANDROID_HOME`.

The `:core` Gradle module runs two tasks before `preBuild`:
1. `cargoBuildAndroid`: `cargo ndk -t <abis> -P 29 build --release -p meshdrop-ffi` → `core/build/rustJniLibs/<abi>/libmeshdrop_ffi.so`.
2. `generateUniffiBindings`: `cargo run -p uniffi-bindgen -- generate --library <arm64 .so> --language kotlin` → `core/build/generated/source/uniffi`.

Gradle properties: `-Pmeshdrop.abis=arm64-v8a,x86_64` selects ABIs, and the app's `abiFilters` follow it.
`-Pmeshdrop.skipRust=true` reuses existing libraries and bindings.

## 3. Release

* The Rust `release` profile uses thin LTO, `codegen-units = 1` and `strip = "debuginfo"`. The symbol table stays because UniFFI reads its metadata from exported symbols.
* Android `release` uses R8 minify + resource shrinking. JNA and binding classes are kept by `core/consumer-rules.pro`.
* **Signing:** set `MESHDROP_KEYSTORE`, `MESHDROP_KEYSTORE_PASSWORD`, `MESHDROP_KEY_ALIAS` and `MESHDROP_KEY_PASSWORD`. Without them the release APK is unsigned. In CI these come from the repository secrets (`MESHDROP_KEYSTORE_B64` holds the base64 keystore).
* Pushing a `v*` tag runs `.github/workflows/release.yml`. It builds CLI binaries (Linux x86_64, Windows x86_64, macOS arm64) and the release APK, writes `SHA256SUMS.txt` and publishes a GitHub release.

## 4. CI

| Workflow | Runs |
|---|---|
| `rust.yml` | fmt + clippy `-D warnings`; tests on Linux, Windows and macOS; release build; `cargo audit --deny warnings` |
| `android.yml` | NDK + Rust targets → `assembleDebug testDebugUnitTest lintDebug`; uploads the APK and reports |
| `release.yml` | On tags: CLI binaries + release APK + checksums → GitHub release |

## 5. Runtime requirements (Android)

* Android 10+ (API 29). Both devices must be on the same LAN and able to reach each other over UDP (QUIC, default port 47820) and mDNS (UDP 5353). Client-isolated guest Wi-Fi blocks both.
* Permissions: network and Wi-Fi state, multicast (mDNS), foreground service (`dataSync`), notifications (API 33+, optional) and camera (QR scanning; a pasted link also works).
* Receiving runs in a foreground service while it is switched on. On Android 15 the system limits `dataSync` services to about 6 h a day. MeshDrop then stops receiving and the user can turn it on again.
