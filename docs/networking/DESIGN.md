# OpenRemote Networking Design

## Connectivity Priority Order

OpenRemote always prioritizes direct peer-to-peer connectivity and only uses a relay when direct traversal fails **and** the user has explicitly configured/enabled a relay:

1. **LAN Direct (mDNS + Host Candidates):** Local IPv4/IPv6 direct UDP/TCP ICE candidates discovered via mDNS (`_openremote._udp.local`) or local interfaces.
2. **WAN Direct P2P (STUN + UDP Hole Punching):** Server-reflexive candidates discovered via configurable STUN endpoints, traversed via ICE connectivity checks and symmetric/cone UDP hole punching.
3. **libp2p Assisted Discovery / Rendezvous:** Optional distributed peer lookup using configurable bootstrap peers and Rendezvous protocols.
4. **Explicit Relay Fallback (TURN):** User-configured `coturn` relay (`turn:` / `turns:`) used **only** when direct ICE pairs fail and relay fallback is permitted in settings.

## No Hardcoded Central Infrastructure

- Applications ship with **empty / user-editable infrastructure profiles** plus zero-infrastructure LAN mDNS enabled out of the box.
- Operators can run Discovery, Signaling, Bootstrap, and TURN on separate hosts or a single Docker Compose stack.
- Traffic visibility: OpenRemote permanently displays whether the active transport is **Direct P2P** or **Relayed (`<relay host>`)**, along with live RTT, packet loss, jitter, and bitrate.

## Signaling Flow

1. Host and Viewer each authenticate to their configured Signaling / Discovery endpoints using short-lived **Ed25519-signed registration tokens** (never passwords).
2. Viewer resolves the target `DeviceId` (or numeric alias -> candidate `DeviceId` verified against peer public key).
3. Viewer sends an ICE/SDP Offer containing its **DTLS certificate fingerprint** signed by Viewer's `Ed25519` private key.
4. Host responds with an ICE/SDP Answer containing Host's **DTLS certificate fingerprint** signed by Host's `Ed25519` private key.
5. Both peers exchange ICE candidates (`host`, `srflx`, and optionally `relay` if enabled).
6. Once DTLS-SRTP + SCTP DataChannel connects, mutual cryptographic authentication and permission negotiation run inside the encrypted DataChannel.
