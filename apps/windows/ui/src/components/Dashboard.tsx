import { useState } from "react";
import type { DashboardSnapshot, SessionPermissions } from "../types";

interface Props {
  snapshot: DashboardSnapshot;
  busy: boolean;
  onStartHosting: () => void;
  onStopHosting: () => void;
  onGenerateTempPw: () => void;
  onRotateIdentity: () => void;
  onConnect: (targetId: string, password: string, permissions: SessionPermissions) => void;
}

export function Dashboard({
  snapshot,
  busy,
  onStartHosting,
  onStopHosting,
  onGenerateTempPw,
  onRotateIdentity,
  onConnect,
}: Props) {
  const [targetId, setTargetId] = useState("");
  const [password, setPassword] = useState("");
  const [copiedId, setCopiedId] = useState(false);
  const [copiedPw, setCopiedPw] = useState(false);
  const [showCanonical, setShowCanonical] = useState(false);
  const [reqPerms, setReqPerms] = useState<SessionPermissions>({
    view_screen: true,
    mouse: true,
    keyboard: true,
    clipboard: false,
    file_transfer: false,
    audio: true,
  });

  const copyText = async (value: string, markFn: (b: boolean) => void) => {
    try {
      await navigator.clipboard.writeText(value);
      markFn(true);
      setTimeout(() => markFn(false), 1800);
    } catch {
      // Clipboard API blocked cleanly ignored
    }
  };

  const togglePerm = (k: keyof SessionPermissions) => {
    setReqPerms((p) => ({ ...p, [k]: !p[k] }));
  };

  const submitConnect = (e: React.FormEvent) => {
    e.preventDefault();
    if (!targetId.trim()) return;
    onConnect(targetId.trim(), password, reqPerms);
  };

  return (
    <div className="dashboard-grid">
      {/* Left: My Device & Hosting */}
      <section className="card hero-card">
        <div className="card-top">
          <div>
            <span className="eyebrow">This Windows Device</span>
            <h2 className="device-title">{snapshot.settings.device_name}</h2>
          </div>
          <span className={`badge ${snapshot.hosting_active ? "badge-ok" : "badge-muted"}`}>
            {snapshot.hosting_active ? "Hosting Online" : "Standby"}
          </span>
        </div>

        <div className="id-box">
          <div className="id-main">
            <label>My Connection ID</label>
            <div className="id-row">
              <span className="numeric-id">{snapshot.identity.numeric_formatted}</span>
              <button
                type="button"
                className="btn-secondary"
                onClick={() => copyText(snapshot.identity.numeric_formatted.replace(/\s+/g, ""), setCopiedId)}
              >
                {copiedId ? "Copied" : "Copy ID"}
              </button>
            </div>
          </div>

          <div className="identity-meta">
            <span title="Cryptographic Ed25519 fingerprint">
              Fingerprint: <code className="mono">{snapshot.identity.short_fingerprint}</code>
            </span>
            <span>Sealed via {snapshot.identity.keystore_backend}</span>
            <button type="button" className="btn-link" onClick={() => setShowCanonical((s) => !s)}>
              {showCanonical ? "Hide Device ID" : "Show Canonical ID"}
            </button>
            <button type="button" className="btn-link" onClick={onRotateIdentity} disabled={busy}>
              Rotate Keys
            </button>
          </div>
          {showCanonical && (
            <div className="canonical-box">
              <code className="mono">{snapshot.identity.device_id}</code>
              <button
                type="button"
                className="btn-xs btn-ghost"
                onClick={() => copyText(snapshot.identity.device_id, setCopiedId)}
              >
                Copy
              </button>
            </div>
          )}
        </div>

        <div className="pw-panel">
          <div>
            <label>Temporary Session Password (30m expiry)</label>
            <div className="pw-row">
              <code className="pw-code">
                {snapshot.temporary_password ?? "Click Start Hosting or Generate"}
              </code>
              {snapshot.temporary_password && (
                <button
                  type="button"
                  className="btn-ghost btn-xs"
                  onClick={() => copyText(snapshot.temporary_password ?? "", setCopiedPw)}
                >
                  {copiedPw ? "Copied" : "Copy"}
                </button>
              )}
              <button type="button" className="btn-secondary btn-xs" onClick={onGenerateTempPw} disabled={busy}>
                Regenerate
              </button>
            </div>
          </div>

          <div className="host-actions">
            {snapshot.hosting_active ? (
              <button type="button" className="btn-danger" onClick={onStopHosting} disabled={busy}>
                Stop Hosting
              </button>
            ) : (
              <button type="button" className="btn-primary" onClick={onStartHosting} disabled={busy}>
                Start Hosting
              </button>
            )}
          </div>
        </div>

        <div className="security-strip">
          <span>
            Unattended access: <strong>{snapshot.settings.unattended_access_enabled ? "Enabled" : "Disabled (Default)"}</strong>
          </span>
          <span>
            Relay fallback: <strong>{snapshot.settings.allow_relay_fallback ? "Configured" : "Direct P2P Only"}</strong>
          </span>
          <span>
            Displays detected: <strong>{snapshot.monitors.length}</strong>
          </span>
          {snapshot.local_lan_port && (
            <span>
              LAN Port: <strong>{snapshot.local_lan_port}</strong>
            </span>
          )}
        </div>
      </section>

      {/* Right: Connect to Remote Device */}
      <section className="card connect-card">
        <span className="eyebrow">Connect to Partner</span>
        <h2>Start Encrypted P2P Session</h2>
        <form onSubmit={submitConnect} className="connect-form">
          <div className="field">
            <label htmlFor="partner-id">Partner Connection ID or Canonical Device ID</label>
            <input
              id="partner-id"
              type="text"
              placeholder="e.g. 482 910 315 or or_..."
              value={targetId}
              onChange={(e) => setTargetId(e.target.value)}
            />
          </div>

          <div className="field">
            <label htmlFor="partner-pw">Temporary or Pairing Password</label>
            <input
              id="partner-pw"
              type="password"
              placeholder="Enter partner password"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
            />
          </div>

          <div className="field">
            <label>Requested Permissions</label>
            <div className="perm-toggles">
              <label className="check-item">
                <input type="checkbox" checked={reqPerms.view_screen} onChange={() => togglePerm("view_screen")} />
                Screen
              </label>
              <label className="check-item">
                <input type="checkbox" checked={reqPerms.mouse} onChange={() => togglePerm("mouse")} />
                Mouse
              </label>
              <label className="check-item">
                <input type="checkbox" checked={reqPerms.keyboard} onChange={() => togglePerm("keyboard")} />
                Keyboard
              </label>
              <label className="check-item">
                <input type="checkbox" checked={reqPerms.audio} onChange={() => togglePerm("audio")} />
                Audio
              </label>
              <label className="check-item">
                <input type="checkbox" checked={reqPerms.clipboard} onChange={() => togglePerm("clipboard")} />
                Clipboard
              </label>
              <label className="check-item">
                <input type="checkbox" checked={reqPerms.file_transfer} onChange={() => togglePerm("file_transfer")} />
                Files
              </label>
            </div>
          </div>

          <button type="submit" className="btn-primary btn-full" disabled={busy || !targetId.trim()}>
            Connect Direct P2P
          </button>
        </form>
      </section>

      {/* Bottom Left: Nearby LAN Devices */}
      <section className="card">
        <div className="card-top">
          <div>
            <span className="eyebrow">Zero-Config Local Discovery</span>
            <h3>Nearby LAN Devices ({snapshot.nearby_peers.length})</h3>
          </div>
          <span className="badge badge-muted">
            {snapshot.settings.enable_mdns ? "mDNS Active" : "mDNS Off"}
          </span>
        </div>

        {snapshot.nearby_peers.length === 0 ? (
          <p className="empty-state">
            No OpenRemote hosts discovered on your local subnet yet. Start hosting on another Windows or Android device on the same Wi-Fi/LAN.
          </p>
        ) : (
          <div className="peer-list">
            {snapshot.nearby_peers.map((peer) => (
              <div key={peer.device_id} className="peer-row">
                <div>
                  <div className="peer-name">
                    <span className="dot-online" />
                    <strong>{peer.display_name}</strong>
                    <span className="platform-chip">{peer.platform}</span>
                  </div>
                  <div className="mono small-text">
                    {peer.numeric_formatted} · {peer.addrs[0] ?? "mDNS resolved"}
                  </div>
                </div>
                <button
                  type="button"
                  className="btn-secondary btn-xs"
                  onClick={() => setTargetId(peer.device_id)}
                >
                  Select
                </button>
              </div>
            ))}
          </div>
        )}
      </section>

      {/* Bottom Right: Recent Sessions */}
      <section className="card">
        <div className="card-top">
          <div>
            <span className="eyebrow">Audit Log</span>
            <h3>Recent Sessions</h3>
          </div>
        </div>
        {snapshot.recent_sessions.length === 0 ? (
          <p className="empty-state">No previous sessions recorded on this device.</p>
        ) : (
          <div className="peer-list">
            {snapshot.recent_sessions.slice(0, 5).map((rec) => (
              <div key={rec.session_id} className="peer-row">
                <div>
                  <strong>{rec.peer_name}</strong>
                  <div className="small-text">
                    {rec.direction} · {rec.transport_summary}
                  </div>
                </div>
                <button
                  type="button"
                  className="btn-secondary btn-xs"
                  onClick={() => setTargetId(rec.peer_device_id)}
                >
                  Reconnect
                </button>
              </div>
            ))}
          </div>
        )}
      </section>
    </div>
  );
}
