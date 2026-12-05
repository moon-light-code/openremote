# OpenRemote Development Guide

## Prerequisites

- **Rust** (`stable` toolchain + `rustfmt` + `clippy`)
- **Windows builds (64-bit):**
  - MSVC Build Tools (`Desktop development with C++`) + Windows 10/11 SDK (or MinGW-w64 fallback for core tests)
  - Node.js LTS (for Tauri v2 desktop frontend)
  - Edge WebView2 Runtime (preinstalled on Windows 11; bundled/verified on Windows 10)
  - NSIS / WiX Toolset (for `.exe` / `.msi` installer generation)
- **Android builds (Android 10 / API 29+):**
  - JDK 17
  - Android SDK (API 29–35) & Android NDK
  - `cargo-ndk` + Rust targets (`aarch64-linux-android`, `armv7-linux-androideabi`, `x86_64-linux-android`)
- **Self-Hosted Infrastructure Testing:**
  - Docker + Docker Compose

## Build & Test Commands

*(Updated incrementally as each milestone lands.)*

```bash
# Run shared core tests
cargo test --workspace

# Check formatting & lints
cargo fmt --check
cargo clippy --workspace --all-targets -- -D warnings
```
