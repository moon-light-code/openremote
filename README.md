# OpenRemote

**Public, peer-to-peer, self-hostable remote desktop platform for Windows and Android.**

OpenRemote enables secure, worldwide remote desktop connections with direct peer-to-peer connectivity as the top priority, end-to-end cryptographic peer authentication, and zero dependence on any mandatory developer-operated server.

> **Status:** Active milestone-based development (Milestone 1: Architecture & Repository Baseline).

## Core Principles

- **Direct P2P First:** Prioritizes LAN (`mDNS`) and direct WAN (`ICE` / `STUN` / UDP hole punching / `WebRTC`) before ever falling back to a relay.
- **No Mandatory Central Server:** Users and communities can run their own Discovery, Signaling, Bootstrap, and `coturn` relay infrastructure—or use zero-config LAN discovery.
- **End-to-End Security:** Long-term `Ed25519` device identities, DTLS-fingerprint signature verification, `Argon2id` password verification, replay protection, explicit host consent, and default-disabled unattended access.
- **Honest OS Compliance:** Respects Windows and Android platform security boundaries (`MediaProjection` consent, persistent foreground notifications, explicit `AccessibilityService` opt-in).

## Repository Layout

- [`core/`](core/) — Shared Rust crates (`identity`, `protocol`, `security`, `discovery`, `signaling`, `networking`, `file_transfer`, `media`)
- [`bindings/uniffi/`](bindings/uniffi/) — UniFFI Kotlin/Android bindings to the Rust core
- [`apps/windows/`](apps/windows/) — Windows 10/11 desktop app (Tauri v2 + native capture/input/audio)
- [`apps/android/`](apps/android/) — Android 10+ app (Kotlin + Jetpack Compose + `MediaProjection` + `AccessibilityService`)
- [`infrastructure/`](infrastructure/) — Self-hostable Discovery, Signaling, Bootstrap, `coturn`, and Docker Compose files
- [`docs/`](docs/) — Architecture, networking, threat model, and self-hosting documentation
- [`tests/`](tests/) — Automated unit, integration, security, and network simulation tests

## Documentation

- [Architecture Overview](docs/architecture/OVERVIEW.md)
- [Networking Design](docs/networking/DESIGN.md)
- [Security Threat Model](docs/security/THREAT_MODEL.md)
- [Development Guide](docs/development/DEVELOPMENT.md)
- [Contributing](CONTRIBUTING.md)
- [License](LICENSE)
