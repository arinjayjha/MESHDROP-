#!/usr/bin/env bash
# Full local quality gate: Rust fmt/clippy/tests (+ cargo audit if installed), then the Android
# build, JVM unit tests and lint (skipped with --rust-only or when no Android SDK is configured).
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"

echo "==> Rust"
cd "$root/rust"
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo test --workspace --all-targets
if cargo audit --version >/dev/null 2>&1; then cargo audit --deny warnings; else echo "(cargo-audit not installed; skipping)"; fi

if [[ "${1:-}" == "--rust-only" ]]; then exit 0; fi
if [[ ! -f "$root/android/local.properties" && -z "${ANDROID_HOME:-}" ]]; then
  echo "(no Android SDK configured; skipping Android)"; exit 0
fi

echo "==> Android"
cd "$root/android"
./gradlew assembleDebug testDebugUnitTest lintDebug
echo "All checks passed."
