import { useState } from "react";
import type { AppSettings, DashboardSnapshot } from "../types";

interface Props {
  snapshot: DashboardSnapshot;
  busy: boolean;
  onSave: (settings: AppSettings, newUnattendedPw: string | null) => void;
}

export function SettingsView({ snapshot, busy, onSave }: Props) {
  const [form, setForm] = useState<AppSettings>(snapshot.settings);
  const [discoveryUrlInput, setDiscoveryUrlInput] = useState(
    snapshot.settings.discovery_servers[0]?.base_url ?? ""
  );
  const [stunInput, setStunInput] = useState(snapshot.settings.stun_servers.join(", "));
  const [turnUrlInput, setTurnUrlInput] = useState(
    snapshot.settings.turn_servers[0]?.urls.join(", ") ?? ""
  );
  const [turnUserInput, setTurnUserInput] = useState(
    snapshot.settings.turn_servers[0]?.username ?? ""
  );
  const [turnCredInput, setTurnCredInput] = useState(
    snapshot.settings.turn_servers[0]?.credential ?? ""
  );
  const [bootstrapInput, setBootstrapInput] = useState(
    snapshot.settings.bootstrap_peers.join(", ")
  );
  const [unattendedPw, setUnattendedPw] = useState("");
  const [savedNotice, setSavedNotice] = useState(false);

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    const stunList = stunInput
      .split(",")
      .map((s) => s.trim())
      .filter(Boolean);
    const bootstrapList = bootstrapInput
      .split(",")
      .map((s) => s.trim())
      .filter(Boolean);
    const turnUrls = turnUrlInput
      .split(",")
      .map((s) => s.trim())
      .filter(Boolean);

    const updated: AppSettings = {
      ...form,
      bootstrap_peers: bootstrapList,
      stun_servers: stunList,
      discovery_servers: discoveryUrlInput.trim()
        ? [
            {
              name: "Custom Discovery Server",
              base_url: discoveryUrlInput.trim(),
              community_access_token: null,
            },
          ]
        : [],
      turn_servers:
        turnUrls.length > 0
          ? [
              {
                label: "User-Configured TURN",
                urls: turnUrls,
                username: turnUserInput.trim(),
                credential: turnCredInput,
              },
            ]
          : [],
    };
    onSave(updated, unattendedPw.trim() ? unattendedPw : null);
    setUnattendedPw("");
    setSavedNotice(true);
    setTimeout(() => setSavedNotice(false), 2500);
  };

  return (
    <form className="stack-layout" onSubmit={handleSubmit}>
      <section className="card">
        <span className="eyebrow">General & Appearance</span>
        <h2>Device & Interface</h2>
        <div className="form-grid">
          <div className="field">
            <label htmlFor="dev-name">Device Name</label>
            <input
              id="dev-name"
              type="text"
              value={form.device_name}
              onChange={(e) => setForm({ ...form, device_name: e.target.value })}
            />
          </div>
          <div className="field">
            <label htmlFor="theme-sel">Theme</label>
            <select
              id="theme-sel"
              value={form.theme}
              onChange={(e) => setForm({ ...form, theme: e.target.value })}
            >
              <option value="dark">Dark Graphite</option>
              <option value="light">Clean Daylight</option>
            </select>
          </div>
          <div className="field">
            <label htmlFor="dl-dir">File Transfer Download Folder</label>
            <input
              id="dl-dir"
              type="text"
              value={form.download_dir}
              onChange={(e) => setForm({ ...form, download_dir: e.target.value })}
            />
          </div>
          <label className="check-item">
            <input
              type="checkbox"
              checked={form.run_in_background}
              onChange={(e) => setForm({ ...form, run_in_background: e.target.checked })}
            />
            Keep hosting in Windows system tray when window closes
          </label>
        </div>
      </section>

      <section className="card">
        <span className="eyebrow">Self-Hostable Infrastructure</span>
        <h2>Discovery, Signaling, STUN & TURN Relay</h2>
        <p className="muted-text">
          OpenRemote never routes traffic through a mandatory developer server. Configure your own self-hosted or community endpoints below.
        </p>
        <div className="form-grid">
          <label className="check-item">
            <input
              type="checkbox"
              checked={form.enable_mdns}
              onChange={(e) => setForm({ ...form, enable_mdns: e.target.checked })}
            />
            Enable local LAN discovery (mDNS)
          </label>
          <label className="check-item">
            <input
              type="checkbox"
              checked={form.enable_dht}
              onChange={(e) => setForm({ ...form, enable_dht: e.target.checked })}
            />
            Enable distributed discovery (libp2p Kademlia DHT)
          </label>

          <div className="field span-2">
            <label htmlFor="sig-url">Self-Hosted Signaling WebSocket URL (wss://...)</label>
            <input
              id="sig-url"
              type="url"
              placeholder="wss://remote.yourdomain.org/ws"
              value={form.signaling_url}
              onChange={(e) => setForm({ ...form, signaling_url: e.target.value })}
            />
          </div>

          <div className="field span-2">
            <label htmlFor="disc-url">Self-Hosted Discovery HTTP URL (https://...)</label>
            <input
              id="disc-url"
              type="url"
              placeholder="https://discovery.yourdomain.org"
              value={discoveryUrlInput}
              onChange={(e) => setDiscoveryUrlInput(e.target.value)}
            />
          </div>

          <div className="field span-2">
            <label htmlFor="boot-peers">libp2p Bootstrap Node Multiaddrs (comma-separated)</label>
            <input
              id="boot-peers"
              type="text"
              placeholder="/ip4/.../tcp/4001/p2p/12D3KooW..."
              value={bootstrapInput}
              onChange={(e) => setBootstrapInput(e.target.value)}
            />
          </div>

          <div className="field span-2">
            <label htmlFor="stun-urls">STUN Server URLs (comma-separated)</label>
            <input
              id="stun-urls"
              type="text"
              placeholder="stun:stun.yourdomain.org:3478"
              value={stunInput}
              onChange={(e) => setStunInput(e.target.value)}
            />
          </div>

          <div className="field span-2">
            <label className="check-item">
              <input
                type="checkbox"
                checked={form.allow_relay_fallback}
                onChange={(e) => setForm({ ...form, allow_relay_fallback: e.target.checked })}
              />
              Allow fallback to my configured TURN relay ONLY if direct P2P fails (traffic remains E2E encrypted)
            </label>
          </div>

          <div className="field span-2">
            <label htmlFor="turn-urls">User-Configured TURN Relay URLs</label>
            <input
              id="turn-urls"
              type="text"
              placeholder="turn:turn.yourdomain.org:3478?transport=udp"
              value={turnUrlInput}
              onChange={(e) => setTurnUrlInput(e.target.value)}
            />
          </div>
          <div className="field">
            <label htmlFor="turn-user">TURN Username (optional)</label>
            <input
              id="turn-user"
              type="text"
              value={turnUserInput}
              onChange={(e) => setTurnUserInput(e.target.value)}
            />
          </div>
          <div className="field">
            <label htmlFor="turn-cred">TURN Credential (optional)</label>
            <input
              id="turn-cred"
              type="password"
              value={turnCredInput}
              onChange={(e) => setTurnCredInput(e.target.value)}
            />
          </div>
        </div>
      </section>

      <section className="card">
        <span className="eyebrow">Security & Unattended Hosting</span>
        <h2>Unattended Access & Media Defaults</h2>
        <div className="form-grid">
          <label className="check-item span-2">
            <input
              type="checkbox"
              checked={form.unattended_access_enabled}
              onChange={(e) =>
                setForm({ ...form, unattended_access_enabled: e.target.checked })
              }
            />
            Enable unattended host mode (disabled by default; hashed via Argon2id)
          </label>
          <div className="field span-2">
            <label htmlFor="unatt-pw">
              Set / Change Unattended Password (minimum 10 characters; stored only as Argon2id hash)
            </label>
            <input
              id="unatt-pw"
              type="password"
              placeholder={
                form.unattended_password_hash
                  ? "Password already hashed (enter new value to rotate)"
                  : "Enter strong unattended password"
              }
              value={unattendedPw}
              onChange={(e) => setUnattendedPw(e.target.value)}
            />
          </div>
          <div className="field span-2">
            <label>Optional Elevated Windows Service Registration Command (Run as Administrator)</label>
            <code className="canonical-box small-text">{snapshot.service_install_command}</code>
          </div>
          <div className="field">
            <label htmlFor="def-q">Default Video Quality</label>
            <select
              id="def-q"
              value={form.default_quality}
              onChange={(e) => setForm({ ...form, default_quality: e.target.value })}
            >
              <option value="Auto">Auto Adaptive</option>
              <option value="High1080p60">High (1080p 60fps)</option>
              <option value="Balanced720p30">Balanced (720p 30fps)</option>
              <option value="LowBandwidth540p20">Low Bandwidth (540p 20fps)</option>
            </select>
          </div>
          <div className="field">
            <label htmlFor="aud-q">System Audio Streaming</label>
            <select
              id="aud-q"
              value={form.audio_quality}
              onChange={(e) =>
                setForm({
                  ...form,
                  audio_quality: e.target.value,
                  audio_enabled: e.target.value !== "Off",
                })
              }
            >
              <option value="BalancedAdpcm">Balanced 48kHz IMA-ADPCM</option>
              <option value="HighPcm">Uncompressed PCM S16LE</option>
              <option value="Off">Disabled</option>
            </select>
          </div>
        </div>
      </section>

      <div className="save-bar">
        {savedNotice && <span className="badge badge-ok">Settings Saved</span>}
        <button type="submit" className="btn-primary" disabled={busy}>
          Save Settings
        </button>
      </div>
    </form>
  );
}
