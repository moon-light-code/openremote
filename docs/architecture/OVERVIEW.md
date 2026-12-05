# OpenRemote Architecture Overview

OpenRemote is a peer-to-peer remote desktop platform designed for **Windows 10/11 (x64)** and **Android 10+ (API 29+)** with zero dependence on any developer-owned central server.

## High-Level System Diagram

```
+-------------------------------------------------------------------------+
|                            Client Applications                          |
|                                                                         |
|  +---------------------------------+  +------------------------------+  |
|  |       Windows App (Tauri v2)    |  |   Android App (Compose)      |  |
|  | - DXGI / WGC Screen Capture     |  | - MediaProjection + Codec    |  |
|  | - Media Foundation / OpenH264   |  | - AccessibilityService Input |  |
|  | - WASAPI Loopback + SendInput   |  | - AudioPlaybackCapture       |  |
|  | - Windows DPAPI Key Sealing     |  | - AndroidKeyStore Sealing    |  |
|  +----------------+----------------+  +--------------+---------------+  |
|                   |                                  | UniFFI FFI       |
|                   v                                  v                  |
|  +-------------------------------------------------------------------+  |
|  |                        Shared Rust Core                           |  |
|  |  identity | protocol | security | discovery | signaling           |  |
|  |  networking (WebRTC/ICE/STUN/TURN) | file_transfer | media        |  |
|  +-------------------------------------------------------------------+  |
+--------------------+--------------------+--------------------+----------+
                     |                    |                    |
        LAN mDNS     |     TLS WS/HTTP    |     ICE/STUN       | Optional TURN
                     v                    v                    v
+-------------------------------------------------------------------------+
|                  Optional Self-Hostable Infrastructure                  |
|  - discovery-server (Signed expiring records, rate limits)              |
|  - signaling-server (Authenticated WebSocket SDP/ICE exchange)          |
|  - bootstrap-node   (libp2p Kademlia + Identify + Rendezvous)           |
|  - coturn           (Ephemeral HMAC TURN relay when direct P2P fails)   |
+-------------------------------------------------------------------------+
```

## Module Responsibilities

| Crate / App | Responsibility |
| :--- | :--- |
| `core/identity` | Ed25519 identity keypair lifecycle, stable `DeviceId`, numeric lookup alias derivation, rotation/revocation lists, OS keystore abstraction |
| `core/protocol` | Deterministic versioned wire schemas (`postcard`) for authentication, screen/audio frames, input events, clipboard, file chunks, and diagnostics |
| `core/security` | DTLS fingerprint signature binding, X25519 ephemeral ECDH, Argon2id password verification, random tokens, sliding-window replay guard, rate limiter |
| `core/discovery` | mDNS local network discovery, `libp2p` Kademlia/Rendezvous client, self-hosted HTTP/TLS discovery client, TTL session pruning, peer registry |
| `core/signaling` | TLS WebSocket signaling client for peer registration and SDP/ICE exchange with Ed25519 signature verification |
| `core/networking` | Direct-first WebRTC ICE/STUN transport, network interface change monitor, auto-reconnect, RTT/loss telemetry, opt-in TURN relay fallback |
| `core/file_transfer` | Chunked file & folder streaming with pause/resume bitmaps, cancellation, path sanitization, and BLAKE3 integrity verification |
| `core/media` | Frame packetization, adaptive resolution/bitrate/FPS controller, codec negotiation metadata |
| `bindings/uniffi` | Safe FFI bridge compiling `core/*` into `libopenremote_core.so` and Kotlin bindings for Android |
| `apps/windows` | Windows 10/11 desktop app (Tauri v2 UI + native capture/input/audio + optional unattended Windows Service) |
| `apps/android` | Kotlin + Jetpack Compose app (`minSdk 29`), Foreground Service for `MediaProjection`, explicit `AccessibilityService` |
| `infrastructure/*` | Independently deployable services (`discovery-server`, `signaling-server`, `bootstrap-node`, `coturn`, Docker Compose) |
