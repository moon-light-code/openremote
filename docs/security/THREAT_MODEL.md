# OpenRemote Security Model & Threat Mitigations

## Trust Root

- Every device owns an **Ed25519 long-term identity keypair**.
- `DeviceId` is derived deterministically from the SHA-256 / multihash of the Ed25519 public key.
- The 9-digit numeric connection ID is **only** a convenience lookup hint. It is never used for authentication or authorization.

## Mitigations Against Common Attack Vectors

| Threat | Mitigation |
| :--- | :--- |
| **Compromised Signaling Server (MITM)** | Both peers sign their WebRTC DTLS certificate fingerprint + handshake nonce with their Ed25519 private key. A signaling server altering SDP fingerprints fails verification immediately. |
| **Rogue / Untrusted TURN Relay** | Relay is disabled or requires explicit user configuration; OpenRemote never silently relays traffic to an unknown server. All media/data remain inside DTLS-SRTP / DTLS-SCTP end-to-end encryption. |
| **Password Interception on Discovery/Signaling** | Passwords and pairing tokens are never sent to discovery or signaling servers. Verification occurs over the mutually authenticated E2EE channel using Argon2id hashes and ephemeral challenges. |
| **Brute-Force Connection Attempts** | Per-peer exponential backoff, failed-attempt lockouts, rate-limited discovery/signaling endpoints, and temporary session passwords that auto-rotate/expire. |
| **Replay Attacks** | Every authenticated control/auth envelope carries a random session nonce and monotonic sequence number validated against a sliding replay window. |
| **Key Theft on Device** | Private keys are sealed via Windows DPAPI / Credential Manager on Windows and AndroidKeyStore hardware-backed wrapping keys on Android. |
| **Unwanted / Silent Remote Control** | Unattended access is disabled by default. Host always displays an active connection banner/notification, granular permission toggles (View Only, Control, File, Clipboard, Audio), mid-session revocation, and an emergency Disconnect control. |
| **Directory Traversal in File Transfer** | Filenames and relative folder paths are strictly sanitized and confined inside the user-configured download directory; every file is verified with BLAKE3 before final commit. |
