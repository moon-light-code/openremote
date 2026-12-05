# Contributing to OpenRemote

Thank you for contributing to **OpenRemote**, a public, P2P-first, self-hostable remote desktop platform for Windows and Android.

## Principles

1. **No Mandatory Central Server:** Never hardcode developer-owned infrastructure, credentials, or fallback relays. Every discovery, signaling, STUN, and TURN endpoint must remain user-configurable.
2. **Security by Default:**
   - Never log or transmit plaintext passwords, private keys, or access tokens.
   - Numeric connection IDs are convenience lookup identifiers only—cryptographic peer identity (`Ed25519` public key) is mandatory for trust.
   - Unattended access must remain disabled by default.
   - No hidden remote capture or automatic permission escalation.
3. **Honest Platform Boundaries:** Respect Windows and Android OS security boundaries (`MediaProjection` consent dialogs, foreground service notifications, explicit `AccessibilityService` opt-in, `FLAG_SECURE`, Android clipboard restrictions).
4. **Cross-Platform Separation:** Keep networking, cryptography, protocol serialization, and transfer logic in shared `core/*` Rust crates so Windows and Android share one audited implementation.

## Repository Structure

- `core/` — Shared Rust crates (`identity`, `protocol`, `security`, `discovery`, `signaling`, `networking`, `file_transfer`, `media`)
- `bindings/uniffi/` — UniFFI bridge exposing `core` to Kotlin/Android
- `apps/windows/` — Windows 10/11 desktop app (Tauri v2 + native DXGI/WGC/MediaFoundation/WASAPI/`SendInput`)
- `apps/android/` — Android 10+ app (Kotlin + Jetpack Compose + `MediaProjection` + `AccessibilityService`)
- `infrastructure/` — Self-hostable discovery server, signaling server, libp2p bootstrap node, coturn config, Docker Compose
- `tests/` — Integration, security, NAT/relay simulation, and integrity test suites
- `docs/` — Architecture, networking, security model, and operator deployment guides

## Development Workflow

1. Run Rust unit and integration tests:
   ```bash
   cargo test --workspace
   ```
2. Format and lint Rust code:
   ```bash
   cargo fmt --check
   cargo clippy --workspace --all-targets -- -D warnings
   ```
3. Never commit private signing keys, `.keystore` files, `.env` secrets, or test credentials.
4. Include unit/integration tests for any protocol, security, or networking change and clearly state what hardware/network testing was performed.
