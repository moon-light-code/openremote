# OpenRemote

**Public, worldwide, peer-to-peer, self-hostable remote desktop platform for Windows and Android.**

OpenRemote connects Windows 10/11 (`x64`) desktops and Android 10+ (`API 29+`) devices with **direct peer-to-peer networking first**, **end-to-end cryptographic identity and encryption**, and **zero dependence on any mandatory developer-controlled server**. Anyone can use zero-config LAN discovery out of the box or deploy their own Discovery, Signaling, Bootstrap, and `coturn` relay infrastructure.

---

## Key Features

### Cross-Platform Networking & P2P Transport
- **Direct P2P First:** Prioritizes LAN direct connections (`mDNS`) and direct WAN traversal (`ICE` / `STUN` / UDP hole punching / `WebRTC`, IPv4 & IPv6) before ever considering a relay.
- **No Mandatory Central Server:** Applications ship with no hardcoded developer-operated discovery, signaling, or relay servers. Users and communities configure their own endpoints in **Settings**.
- **Distributed & Self-Hostable Discovery:** Local network discovery via `mDNS` (`_openremote._udp.local`), `libp2p` Kademlia/Identify/Rendezvous bootstrap support, and self-hosted HTTP/TLS discovery nodes with expiring signed records and rate limiting.
- **Explicit, Transparent Relay Fallback:** Optional user-configured `coturn` TURN fallback triggers only after direct ICE connectivity times out *and* only when **Allow Relay Fallback** is explicitly enabled. The UI always shows whether a session is `Direct LAN`, `Direct P2P`, or `Relayed (<relay label>)` alongside live RTT, packet loss, and bitrate telemetry.

### Windows 10/11 (`x64`) Application ([`apps/windows/`](apps/windows/))
- Built with **Tauri v2** (React/TypeScript frontend + native Rust backend).
- **Screen Capture:** DXGI Desktop Duplication with GDI fallback and multi-monitor enumeration/selection.
- **Encoding & Audio:** Media Foundation H.264 hardware/software MFT encoding with pure-Rust lossless XOR-delta LZ4 fallback, plus optional WASAPI loopback audio streaming (`IMA-ADPCM`).
- **Remote Input & Clipboard:** Permission-gated Win32 `SendInput` (mouse move/clicks/scroll and keyboard events) and clipboard synchronization.
- **Unattended & Background Hosting:** Disabled by default; optional password configuration using `Argon2id` verification and Windows **DPAPI** key sealing (`WindowsDpapiKeyStore`), plus Windows background service helpers.
- **Installers:** Automated NSIS (`.exe`, with Windows Apps & Features uninstaller registration) and WiX (`.msi`) release bundles with `SHA256SUMS.txt`.

### Android 10+ (`API 29+`) Application ([`apps/android/`](apps/android/))
- Built with **Kotlin**, **Jetpack Compose**, and shared Rust networking via **UniFFI** (`bindings/uniffi/` → `libopenremote_core.so` for `arm64-v8a`, `armeabi-v7a`, `x86_64`).
- **Screen Sharing:** Explicit OS `MediaProjection` consent dialog paired with a persistent foreground service (`foregroundServiceType="mediaProjection"`) and notification (`ScreenShareService`).
- **Remote Input (Explicit Opt-In):** `OpenRemoteAccessibilityService` (off by default until enabled by the user in Android Accessibility settings) dispatches tap, swipe/drag gestures, and global actions (`Back`, `Home`, `Recents`, `Notifications`) only when `remote_input` permission is active.
- **Secure Key Storage:** Private `Ed25519` device identity seed wrapped with hardware-backed `AndroidKeyStore` AES-GCM (`AndroidKeyStoreSealer`).
- **Build Artifacts:** Debug APK, Release APK, and Release Android App Bundle (`.aab`).

### Session Controls, Media, Clipboard & File Transfer
- **Remote Session Controls:** Live remote video viewer, resolution/FPS quality presets (`Low Bandwidth`, `Balanced`, `High Quality`), full-screen mode (desktop), monitor selector (Windows hosts), audio mute/unmute, and host **Emergency Disconnect**.
- **Granular Live Permissions:** Host approves or rejects incoming requests (`View Screen`, `Remote Input`, `File Transfer`, `Clipboard Sync`, `Audio Stream`) and can toggle or revoke any permission mid-session.
- **Chunked File & Folder Transfer ([`core/file_transfer/`](core/file_transfer/)):** Send/receive files and nested folders over the E2EE WebRTC channel with pause, resume, cancellation, strict path-traversal confinement inside the user's configured download directory, and mandatory **BLAKE3** integrity verification before file finalization.
- **Clipboard Sync:** Explicitly permission-gated text synchronization subject to OS boundaries (Android restricts background clipboard reads on Android 10+, so manual/foreground sync triggers are provided).

---

## Architecture

```mermaid
flowchart TB
    subgraph Clients["Client Applications"]
        WIN["Windows App (Tauri v2 + Native Rust)<br/>DXGI/GDI Capture | MF H.264/LZ4 | WASAPI | SendInput | DPAPI"]
        AND["Android App (Kotlin + Jetpack Compose)<br/>MediaProjection FGS | AccessibilityService | AndroidKeyStore"]
    end

    subgraph Core["Shared Rust Core (core/*)"]
        ID["identity (Ed25519 / DeviceId / Rotation / Revocation)"]
        SEC["security (DTLS Binding / X25519 / ChaCha20-Poly1305 / Argon2id)"]
        PROTO["protocol (postcard WireEnvelope / Permissions)"]
        NET["networking (Direct-First WebRTC ICE/STUN/TURN / Diagnostics)"]
        DISC["discovery (mDNS / libp2p / Self-Hosted HTTP) + signaling"]
        MEDIA["media (NV12 / Delta LZ4 / IMA-ADPCM / Adaptive Quality)"]
        FT["file_transfer (Chunked Pause/Resume / Path Confinement / BLAKE3)"]
    end

    subgraph Infra["Optional Self-Hosted Infrastructure (infrastructure/*)"]
        DS["discovery-server (:21115 / HTTPS)"]
        SS["signaling-server (:21117 / WSS + /v1/turn-credentials)"]
        BS["bootstrap-node (:21116 libp2p)"]
        TURN["coturn (:3478 STUN/TURN + TLS)"]
    end

    WIN --> Core
    AND -->|"UniFFI (libopenremote_core.so)"| Core
    Core <-->|"LAN mDNS (_openremote._udp.local)"| Core
    Core -->|"HTTPS (Ed25519 Signed Auth)"| DS
    Core <-->|"WSS (Ed25519 Challenge Auth)"| SS
    Core <-->|"libp2p Kademlia / Rendezvous"| BS
    Core <-->|"Direct P2P (ICE / STUN / DTLS-SRTP)"| Core
    Core -.->|"Opt-In Fallback Only"| TURN
```

Detailed references:
- [Architecture Overview](docs/architecture/OVERVIEW.md)
- [Networking Design](docs/networking/DESIGN.md)
- [Security Threat Model](docs/security/THREAT_MODEL.md)

---

## Repository Structure

```text
openremote/
├── apps/
│   ├── windows/           # Tauri v2 desktop app (ui/ + src-tauri/)
│   └── android/           # Kotlin + Jetpack Compose Android 10+ app
├── bindings/
│   └── uniffi/            # UniFFI FFI crate exposing core/* to Kotlin/Android
├── core/
│   ├── identity/          # Ed25519 keys, DeviceId, numeric alias, revocation, keystore
│   ├── protocol/          # Deterministic versioned wire messages (postcard) & permissions
│   ├── security/          # DTLS binding, X25519 ECDH, ChaCha20-Poly1305, Argon2id, replay guard
│   ├── discovery/         # mDNS, libp2p DHT/Rendezvous, self-hosted HTTP client, peer registry
│   ├── signaling/         # WebSocket signaling client & ephemeral TURN credential client
│   ├── media/             # BGRA->NV12, RgbaDeltaCodec, IMA-ADPCM, adaptive quality controller
│   ├── networking/        # Direct-first WebRTC ICE/STUN/TURN transport & diagnostics
│   └── file_transfer/     # Chunked file/folder engine, pause/resume/cancel, BLAKE3 verification
├── infrastructure/
│   ├── discovery-server/  # Rust Axum discovery service (optional PostgreSQL/JSON persistence)
│   ├── signaling-server/  # Rust Axum WS signaling & HMAC TURN token endpoint
│   ├── bootstrap-node/    # Rust libp2p Kademlia + Identify + Rendezvous bootstrap daemon
│   ├── coturn/            # Hardened coturn config template & entrypoint
│   └── docker/            # Modular Docker Compose stack, Caddyfile TLS & .env.example
├── tests/
│   └── integration/       # Cross-crate E2E & negative security integration tests
├── scripts/
│   └── build-android-rust.sh
└── docs/
```

---

## Security Model

1. **Cryptographic Identity:** Every device generates an `Ed25519` keypair deriving a stable `DeviceId`. The 9-digit numeric ID (`XXX-XXX-XXX`) is strictly a discovery convenience alias and never grants trust or authorization. Key rotation (`SignedKeyRotation`) and revocation (`RevocationList`) are cryptographically signed.
2. **DTLS-Bound E2EE Handshake:** Both peers sign their WebRTC DTLS SHA-256 certificate fingerprint and ephemeral `X25519` public key using `Ed25519`. HKDF derives bidirectional `ChaCha20-Poly1305` AEAD session keys and a Short Authentication String (SAS) verification code.
3. **Replay & Brute-Force Protection:** Every sealed envelope enforces a strictly validated monotonic sequence number via a sliding `ReplayWindow`. Failed auth attempts face rate limiting; session passwords use `Argon2id` hashes (`PasswordManager` / `TemporaryPasswordStore`).
4. **Least Privilege & Safe Defaults:** Unattended access is disabled by default, relay fallback is disabled by default, and neither discovery/signaling nodes nor TURN relays ever receive plaintext passwords or decrypted screen/input/file payloads.

See [Security Threat Model](docs/security/THREAT_MODEL.md) for full details.

---

## Self-Hosted Discovery, Signaling, STUN & TURN Infrastructure

You do not need any developer server to run OpenRemote. Follow the complete operator guide:
- **[HOW TO RUN YOUR OWN OPENREMOTE INFRASTRUCTURE](docs/deployment/HOW_TO_RUN_YOUR_OWN_OPENREMOTE_INFRASTRUCTURE.md)**

Operators can launch all services or only selected profiles (`discovery`, `signaling`, `bootstrap`, `coturn`, `tls`) via Docker Compose in [`infrastructure/docker/`](infrastructure/docker/docker-compose.yml):

```bash
cd infrastructure/docker
cp .env.example .env
# Edit .env with strong random secrets and your DNS domains
docker compose --profile all up -d --build
```

Then configure each client in **Settings → Network & Infrastructure** with your Discovery HTTPS URL, Signaling WSS URL, optional Bootstrap multiaddr, STUN URLs, and optional TURN fallback credentials. **Important:** OpenRemote never routes traffic through a TURN server unless **Allow Relay Fallback** is toggled ON *and* you have configured your own relay.

---

## Build & Installation Instructions

See [Development Guide](docs/development/DEVELOPMENT.md) for prerequisite versions, release signing setup, and CI commands.

### Workspace & Integration Tests (Linux / Windows)
```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

### Windows Release & Installers (`x64`)
Automated via [`.github/workflows/windows-release.yml`](.github/workflows/windows-release.yml) or locally on Windows 10/11 (`MSVC` Build Tools + Node.js 20 + NSIS/WiX):
```powershell
cd apps\windows\ui
npm install
npm run build
cd ..
npx --prefix ui tauri build --bundles nsis,msi
```
- **Install:** Run the generated NSIS `.exe` or `.msi` installer from `apps/windows/src-tauri/target/release/bundle/`.
- **Uninstall:** Use **Windows Settings → Apps → Installed apps → OpenRemote → Uninstall**.

### Android Release (`APK` & `AAB`, Android 10 / `API 29+`)
Automated via [`.github/workflows/android-release.yml`](.github/workflows/android-release.yml) or locally on Linux/macOS with Android SDK/NDK + `cargo-ndk`:
```bash
chmod +x scripts/build-android-rust.sh
./scripts/build-android-rust.sh
cd apps/android
./gradlew testDebugUnitTest assembleDebug assembleRelease bundleRelease
```
- **Signing:** Do not commit keystores. Create `apps/android/keystore.properties` (or configure GitHub Actions Secrets `ANDROID_KEYSTORE_BASE64`, `ANDROID_KEYSTORE_PASSWORD`, `ANDROID_KEY_ALIAS`, `ANDROID_KEY_PASSWORD`) per [Development Guide](docs/development/DEVELOPMENT.md). Never commit `.keystore` files or credentials.

---

## Permissions & Platform Limitations

### Windows
- **Screen Capture & UAC Prompts:** Standard per-user sessions capture user desktop windows cleanly. Interacting with elevated Windows UAC/Sign-in (`Winlogon`) prompts requires running the Windows helper with appropriate OS service/system privileges, which Windows protects via UIPI.
- **Unattended Access:** Disabled by default. Enabling unattended access stores only an `Argon2id` password verifier and respects host permission bounds.

### Android
- **Screen Sharing Consent:** Android requires explicit user confirmation through the OS `MediaProjection` system prompt on every screen-share start, accompanied by a visible foreground service notification. Protected windows marked `FLAG_SECURE` (e.g., banking apps or password managers) render black per Android OS enforcement.
- **Remote Input Consent:** Input injection is **impossible without explicit user activation** of OpenRemote inside **Android Settings → Accessibility**. Even when enabled, OpenRemote blocks remote input whenever the session's `remote_input` toggle is off.
- **Clipboard Sync:** On Android 10+, OS security blocks silent background clipboard reads when the app lacks input focus. Foreground/explicit clipboard actions work cleanly within OS limits.

---

## Verification & Testing Status

### Automated CI Verification ([`.github/workflows/core-ci.yml`](.github/workflows/core-ci.yml))
- **Rust Workspace (`ubuntu-latest` & `windows-latest`):** `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, and `cargo test --workspace` covering unit tests across all `core/*` and `infrastructure/*` crates plus [`tests/integration/tests/e2e_platform.rs`](tests/integration/tests/e2e_platform.rs) (live `discovery-server` HTTP register/lookup, live `signaling-server` WebSocket auth + TURN credential issuance, loopback WebRTC DTLS-bound handshake + ChaCha20-Poly1305 session cipher, video/audio codecs, input/clipboard/permission updates, BLAKE3 chunked file transfer, quality diagnostics, and negative security tests for wrong/expired passwords, replay rejection, key revocation, `SessionGuard` emergency stop, and `RelayNotPermitted` enforcement).
- **Windows App Check & Release:** TypeScript/Vite frontend build, `apps/windows/src-tauri` `cargo fmt`/`clippy`/`cargo test`, plus NSIS `.exe` + MSI `.msi` bundle builds.
- **Android App & UniFFI Check & Release:** `bindings/uniffi` `cargo fmt`/`clippy`/`cargo test`, `cargo-ndk` cross-compilation (`arm64-v8a`, `armeabi-v7a`, `x86_64`), Kotlin/Gradle `testDebugUnitTest`, Debug APK, Release APK, and Release AAB builds.

### Tests Requiring Physical Hardware / External Networks
CI runners do not provide physical touchscreens, live multi-ISP symmetric NATs, or Android Accessibility UI loops. Before production deployment, verify manually on real hardware:
- Windows Host ↔ Android Viewer (live touch-to-mouse control, Media Foundation H.264 stream decode, file transfer to Downloads).
- Android Host ↔ Windows Viewer (`MediaProjection` consent + foreground notification + `AccessibilityService` tap/swipe/Back/Home/Recents).
- Android ↔ Android and Windows ↔ Windows over **different networks** (e.g., home router NAT ↔ cellular LTE/5G) testing STUN direct hole punching and opt-in `coturn` TURN relay fallback.
- Physical network-switch resilience (Wi-Fi → cellular handoff triggering automatic reconnect and host permission persistence).

---

## Troubleshooting

| Symptom | Likely Cause & Resolution |
| :--- | :--- |
| **Connection stalls in Connecting** | Both peers are behind symmetric/restrictive NATs without STUN/TURN fallback. Configure a STUN server or deploy your own `coturn` instance and enable **Allow Relay Fallback** in **Settings**. |
| **`Relay fallback is disabled` error** | Intentional safety behavior when direct ICE fails and relay fallback is disabled or no TURN server is configured. Add your relay in **Settings** and enable fallback. |
| **Remote Android touch/keys do nothing** | Verify both **Allow Remote Control** is enabled in the OpenRemote session panel *and* **OpenRemote Input Control** is enabled in **Android Settings → Accessibility**. |
| **Android shared screen appears black** | Either screen capture consent was cancelled or the visible foreground app sets `FLAG_SECURE`. |
| **Discovery `401` / Signaling auth failure** | Verify device clock skew is within ±60 seconds and check `OPENREMOTE_COMMUNITY_TOKEN` matches your server's `.env`. |

---

## Contributing & License

- Read [CONTRIBUTING.md](CONTRIBUTING.md) before opening pull requests.
- Licensed under the [Apache License 2.0](LICENSE).
