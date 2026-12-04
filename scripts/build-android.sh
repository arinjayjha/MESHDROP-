#!/usr/bin/env bash
# Builds the Android APK. Usage: scripts/build-android.sh [debug|release] [abi,abi,...]
# Requires: Android SDK + NDK 28.2.13676358, `cargo install cargo-ndk`, and
#   rustup target add aarch64-linux-android armv7-linux-androideabi x86_64-linux-android
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
variant="${1:-debug}"
abis="${2:-arm64-v8a,armeabi-v7a,x86_64}"
task="assemble${variant^}"
cd "$root/android"
./gradlew "$task" "-Pmeshdrop.abis=$abis"
find app/build/outputs/apk -name '*.apk' -print
