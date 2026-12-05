# HOW TO RUN YOUR OWN OPENREMOTE INFRASTRUCTURE

OpenRemote does **not** rely on any developer-owned central server. Any individual, team, or community can independently operate any subset of OpenRemote infrastructure—on one VPS via Docker Compose or split across separate machines.

---

## 1. Architecture of Modular Services

| Service | Purpose | Default Port | Sees Plaintext Passwords / Screen Traffic? |
| :--- | :--- | :--- | :--- |
| `discovery-server` | Signed, expiring peer presence lookup (`DeviceId` & numeric alias) | `21115` (HTTP behind TLS `443`) | **No** |
| `signaling-server` | Authenticated WebSocket SDP / ICE exchange & optional ephemeral TURN auth | `21117` (WS behind TLS `443`) | **No** |
| `bootstrap-node` | `libp2p` Kademlia DHT + Identify + Rendezvous bootstrap peer | `21116` (TCP) | **No** |
| `coturn` (Optional) | STUN reflexive address discovery & encrypted TURN relay fallback | `3478` UDP/TCP, `5349` TLS + `49152-49352` UDP | **No** (traffic remains DTLS-SRTP/DTLS-SCTP E2EE) |
| `postgres` (Optional) | Optional persistent store for `discovery-server` | `5432` (internal only) | **No** |

---

## 2. Prerequisites

- A Linux host (Ubuntu/Debian recommended) with Docker and Docker Compose v2 (`docker compose version`).
- Two DNS A/AAAA records if using TLS reverse proxy:
  - `discovery.example.org` → your server IP
  - `signal.example.org` → your server IP
  - Optional: `turn.example.org` → your server IP (for `coturn`)
- Firewall ports opened:
  - `80/tcp`, `443/tcp` (Caddy TLS for Discovery & Signaling)
  - `21116/tcp` (if running `bootstrap-node`)
  - `3478/udp`, `3478/tcp`, `5349/tcp`, and `49152-49352/udp` (if running `coturn`)

---

## 3. Quick Start with Docker Compose

1. Clone the repository on your server and move into `infrastructure/docker`:
   ```bash
   git clone https://github.com/moon-light-code/openremote.git
   cd openremote/infrastructure/docker
   cp .env.example .env
   ```

2. Generate strong random secrets in `.env` (never reuse defaults):
   ```bash
   openssl rand -hex 32   # Use for TURN_SHARED_SECRET
   openssl rand -hex 32   # Optional: OPENREMOTE_COMMUNITY_TOKEN for private communities
   openssl rand -hex 24   # Optional: BOOTSTRAP_KEY_PASSPHRASE
   ```
   Edit `.env` with your domains (`DISCOVERY_DOMAIN`, `SIGNALING_DOMAIN`, `TURN_REALM`, `TURN_EXTERNAL_IP`) and generated secrets.

3. Start only the services you want:
   - **Discovery + Signaling + TLS (P2P with external STUN):**
     ```bash
     docker compose --profile discovery --profile signaling --profile tls up -d --build
     ```
   - **Full Stack (Discovery + Signaling + Bootstrap + coturn + TLS):**
     ```bash
     docker compose --profile all up -d --build
     ```
   - **Bootstrap Node Only (Distributed P2P community helper):**
     ```bash
     docker compose --profile bootstrap up -d --build
     docker compose logs bootstrap | grep "Bootstrap listening on"
     ```

4. Verify service health:
   ```bash
   curl -fsS https://discovery.example.org/healthz
   curl -fsS https://signal.example.org/healthz
   ```

---

## 4. Running Services Independently (Multi-Host)

Each Rust binary (`openremote-discovery-server`, `openremote-signaling-server`, `openremote-bootstrap-node`) has zero compile-time coupling to the others:

- **Discovery-only server:** Set `OPENREMOTE_DISCOVERY_BIND`, optional `OPENREMOTE_COMMUNITY_TOKEN`, and optional `OPENREMOTE_DISCOVERY_STATE_FILE` or `OPENREMOTE_DATABASE_URL`.
- **Signaling-only server:** Set `OPENREMOTE_SIGNALING_BIND`, optional `OPENREMOTE_COMMUNITY_TOKEN`. Only set `OPENREMOTE_TURN_URLS` and `OPENREMOTE_TURN_SECRET` if you want this signaling node to issue short-lived HMAC-SHA1 credentials for a `coturn` relay.
- **Standalone `coturn`:** Uses [`infrastructure/coturn/turnserver.conf.template`](../../infrastructure/coturn/turnserver.conf.template) with `use-auth-secret` and strict `denied-peer-ip` SSRF blocks against loopback (`127.0.0.0/8`, `::1`), link-local (`169.254.0.0/16`, `fe80::/10`), and RFC1918 private LAN ranges (`10/8`, `172.16/12`, `192.168/16`).

---

## 5. Connecting OpenRemote Clients to Your Infrastructure

In OpenRemote **Settings → Network & Infrastructure**:
- **Discovery URL:** `https://discovery.example.org`
- **Signaling URL:** `wss://signal.example.org/v1/ws`
- **Bootstrap Peers (Optional):** `/dns4/bootstrap.example.org/tcp/21116/p2p/<PeerId>`
- **STUN Servers:** `stun:turn.example.org:3478`
- **TURN Relay (Optional fallback):** `turn:turn.example.org:3478` (or fetched dynamically from `https://signal.example.org/v1/turn-credentials`)
- **Community Token (if private):** Enter your `OPENREMOTE_COMMUNITY_TOKEN`

---

## 6. Security & Maintenance Checklist

- Keep `443/tcp` behind TLS (`Caddyfile` or Nginx/Traefik) so Discovery and Signaling always use `https://` and `wss://`.
- Rotate `TURN_SHARED_SECRET` and `OPENREMOTE_COMMUNITY_TOKEN` periodically (active signaling/TURN tokens expire automatically based on TTL).
- Never disable `denied-peer-ip` rules in `turnserver.conf.template` on public relays.
- Monitor logs (`docker compose logs -f`) and verify disk usage if enabling PostgreSQL or JSON state snapshots.
