# OpenRemote Development Guide

This guide covers building, linting, testing, and releasing OpenRemote across the shared Rust core, Windows desktop app, Android app, and self-hosted infrastructure.

---

## Prerequisites

- **Shared Rust Core (`ubuntu` / `windows` / `macos`):**
  - Rust `stable` toolchain with `rustfmt` and `clippy` components
- **Windows App (`x86_64-pc-windows-msvc`):**
  - Visual Studio Build Tools 2022 (`Desktop development with C++`) + Windows 10/11 SDK
  - Node.js 20 LTS + `npm`
  - NSIS and/or WiX Toolset (installed automatically by Tauri CLI during bundling if absent)
  - Microsoft Edge WebView2 Runtime (built into Windows 11; bootstrapped on Windows 10)
- **Android App (Android 10 / `API 29` minimum, `compileSdk 35`):**
  - JDK 17 (Temurin recommended)
  - Android SDK (`platform-tools`, `platforms;android-35`, `build-tools;35.0.0`)
  - Android NDK (`27.2.12479018` recommended)
  - Rust targets: `aarch64-linux-android`, `armv7-linux-androideabi`, `x86_64-linux-android`
  - `cargo-ndk` (`cargo install cargo-ndk --locked`)
- **Self-Hosted Infrastructure:**
  - Docker + Docker Compose v2

---

## 1. Shared Rust Core & End-to-End Integration Tests

Run from the repository root:

```bash
# Format verification
cargo fmt --all -- --check

# Strict lints across workspace + tests/integration
cargo clippy --workspace --all-targets -- -D warnings

# Run all unit tests + cross-crate E2E & negative security integration tests
cargo test --workspace
```

---

## 2. Windows Desktop Application (`apps/windows/`)

```powershell
# Build React/TypeScript frontend
cd apps\windows\ui
npm install
npm run build

# Format, lint, and run Windows crate unit tests
cargo fmt --manifest-path ..\src-tauri\Cargo.toml -- --check
cargo clippy --manifest-path ..\src-tauri\Cargo.toml --all-targets -- -D warnings
cargo test --manifest-path ..\src-tauri\Cargo.toml

# Build Tauri release binary + NSIS (.exe) & MSI (.msi) installers
cd ..
npx --prefix ui tauri build --bundles nsis,msi
```

Generated installers land under `apps/windows/src-tauri/target/release/bundle/{nsis,msi}/`.

---

## 3. Android Application (`bindings/uniffi/` + `apps/android/`)

### Step A: Check & Test the UniFFI Bridge
```bash
cargo fmt --manifest-path bindings/uniffi/Cargo.toml -- --check
cargo clippy --manifest-path bindings/uniffi/Cargo.toml --all-targets -- -D warnings
cargo test --manifest-path bindings/uniffi/Cargo.toml
```

### Step B: Cross-Compile `libopenremote_core.so` & Generate Kotlin Bindings
Requires `ANDROID_NDK_HOME` (or `ANDROID_NDK_ROOT`) and `cargo-ndk`:
```bash
chmod +x scripts/build-android-rust.sh
./scripts/build-android-rust.sh
```
This builds `--platform 29` native shared libraries into `apps/android/app/src/main/jniLibs/{arm64-v8a,armeabi-v7a,x86_64}/libopenremote_core.so` and regenerates Kotlin bindings in `apps/android/app/src/main/java/`.

### Step C: Unit Tests, Debug APK, Release APK & Release AAB
```bash
cd apps/android
./gradlew testDebugUnitTest assembleDebug assembleRelease bundleRelease
```

### Android Release Signing Configuration
Never commit `.keystore`, `.jks`, or `keystore.properties` files to Git (`.gitignore` excludes them).

**For local release signing:** create `apps/android/keystore.properties`:
```properties
storeFile=release.keystore
storePassword=<your-keystore-password>
keyAlias=<your-key-alias>
keyPassword=<your-key-password>
```
Place `release.keystore` in `apps/android/release.keystore`. Without `keystore.properties`, `release` builds fall back to the Gradle debug signing key for verification/testing only.

**For GitHub Actions automated releases ([`.github/workflows/android-release.yml`](../../.github/workflows/android-release.yml)):** configure repository secrets:
- `ANDROID_KEYSTORE_BASE64`: `base64 -w0 release.keystore`
- `ANDROID_KEYSTORE_PASSWORD`
- `ANDROID_KEY_ALIAS`
- `ANDROID_KEY_PASSWORD`

---

## 4. Automated CI & Release Workflows

- **Continuous Integration ([`core-ci.yml`](../../.github/workflows/core-ci.yml)):** Runs on every push/PR to `main` across `ubuntu-latest` and `windows-latest` (`core/*`, `infrastructure/*`, `tests/integration`, `apps/windows`, `bindings/uniffi`).
- **Windows Release ([`windows-release.yml`](../../.github/workflows/windows-release.yml)):** Dispatched manually or triggered on `v*` git tags; builds & uploads `openremote-windows-x64` containing NSIS `.exe`, WiX `.msi`, and `SHA256SUMS.txt`.
- **Android Release ([`android-release.yml`](../../.github/workflows/android-release.yml)):** Dispatched manually or triggered on `v*` git tags; builds UniFFI `.so` libraries, executes `testDebugUnitTest`, and uploads `openremote-android-artifacts` containing Debug APK, Release APK, and Release AAB.

---

## 5. Self-Hosted Infrastructure Containers

See [HOW TO RUN YOUR OWN OPENREMOTE INFRASTRUCTURE](../deployment/HOW_TO_RUN_YOUR_OWN_OPENREMOTE_INFRASTRUCTURE.md) for Docker Compose profiles, Caddy TLS configuration, `coturn` hardening, and client endpoint configuration.
