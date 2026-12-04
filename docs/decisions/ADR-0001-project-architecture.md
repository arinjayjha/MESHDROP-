# ADR-0001: Project Architecture, Monorepo Structure, and Core Stack

**Date:** 2026-11-27  
**Status:** Accepted  
**Phase:** Phase 0

---

## Context

MeshDrop is a peer-to-peer local file-sharing application targeting Android-to-Android and Android-to-desktop transfers initially, with future expansion to Windows, macOS, and iOS. The system requires high-throughput networking, strong transport security, reliable chunked file I/O, and a native Android UI.

## Problem

1. How should the repository be organized so the networking/transfer engine and Android UI evolve together without protocol drift?
2. Which transport protocol and FFI boundary best support reliable, encrypted, cross-platform peer-to-peer transfers?

## Options Considered

1. **Pure Kotlin/Java on Android + Separate Desktop Implementation**
   - *Pros:* No FFI boundary on Android.
   - *Cons:* Duplicates protocol, chunking, hashing, and QUIC/TLS logic across platforms; high risk of subtle incompatibilities and security bugs.
2. **Polyrepo (Separate Rust and Android Repositories)**
   - *Pros:* Independent CI/CD pipelines.
   - *Cons:* Harder to keep protocol and UniFFI bindings synchronized; slows down cross-layer debugging.
3. **Monorepo with Shared Rust Core + UniFFI + Native Kotlin/Compose UI (Chosen)**
   - *Pros:* Single source of truth for protocol, QUIC/TLS, chunking, and BLAKE3 verification; identical wire behavior across CLI and Android; clean path to desktop/iOS via `meshdrop-ffi`.
   - *Cons:* Requires Android NDK + `cargo-ndk` build tooling and careful FFI boundary design to avoid JNI overhead.

## Decision

We adopt a **monorepo** (`android/`, `rust/`, `docs/`, `infrastructure/`, `scripts/`, `.github/`) with a **6-crate Rust Cargo workspace** (`meshdrop-core`, `meshdrop-protocol`, `meshdrop-transport`, `meshdrop-storage`, `meshdrop-ffi`, `meshdrop-cli`) powered by **Tokio**, **Quinn (QUIC)**, **`rustls` (TLS 1.3)**, and **BLAKE3**, exposed to native **Kotlin/Jetpack Compose** via **UniFFI**.

## Advantages

- Memory safety (`#![forbid(unsafe_code)]` at workspace level) for all untrusted network parsing and file I/O.
- QUIC provides built-in TLS 1.3, stream multiplexing (eliminating head-of-line blocking between control and data), and connection migration resilience.
- CLI (`meshdrop-cli`) enables rapid protocol and transfer testing before Android UI integration.

## Disadvantages

- Slightly higher build complexity on Windows/Android when cross-compiling Rust to Android ABIs (`aarch64-linux-android`, `armv7-linux-androideabi`, `x86_64-linux-android`).
- Requires maintaining clean async/callback boundaries across UniFFI.

## Consequences

- All protocol, networking, and file-transfer logic will live exclusively in `rust/crates/`.
- Android (`android/`) will remain a thin, reactive MVVM UI + OS-integration layer (CameraX, NSD, Room, WorkManager, Foreground Service). *(As built in Phases 4–6: mDNS moved into the Rust engine and WorkManager was not needed; see ADR-0009.)*
- Rust toolchain (`rustup` stable) and Android NDK must be installed in the development environment before Phase 1 and Phase 4 respectively.
