import { useState } from "react";
import type { DashboardSnapshot } from "../types";

interface Props {
  snapshot: DashboardSnapshot;
  onBlockDevice: (deviceId: string, reason: string) => void;
  onUnblockDevice: (deviceId: string) => void;
  onRemoveTrusted: (deviceId: string) => void;
}

export function DevicesView({
  snapshot,
  onBlockDevice,
  onUnblockDevice,
  onRemoveTrusted,
}: Props) {
  const [blockId, setBlockId] = useState("");
  const [blockReason, setBlockReason] = useState("Manual block");

  return (
    <div className="stack-layout">
      <section className="card">
        <span className="eyebrow">Cryptographically Verified Peers</span>
        <h2>Trusted Devices ({snapshot.trusted_devices.length})</h2>
        {snapshot.trusted_devices.length === 0 ? (
          <p className="empty-state">No trusted devices saved yet.</p>
        ) : (
          <div className="peer-list">
            {snapshot.trusted_devices.map((t) => (
              <div key={t.device_id} className="peer-row">
                <div>
                  <strong>{t.nickname}</strong>{" "}
                  <span className="platform-chip">{t.platform}</span>
                  <div className="mono small-text">
                    {t.numeric_formatted} · {t.device_id}
                  </div>
                </div>
                <div className="row-actions">
                  <button
                    type="button"
                    className="btn-secondary btn-xs"
                    onClick={() => onRemoveTrusted(t.device_id)}
                  >
                    Remove Trust
                  </button>
                  <button
                    type="button"
                    className="btn-danger btn-xs"
                    onClick={() => onBlockDevice(t.device_id, "Removed and blocked by user")}
                  >
                    Block
                  </button>
                </div>
              </div>
            ))}
          </div>
        )}
      </section>

      <section className="card">
        <span className="eyebrow">Access Denylist</span>
        <h2>Blocked Devices ({snapshot.blocked_devices.length})</h2>
        <form
          className="inline-form"
          onSubmit={(e) => {
            e.preventDefault();
            if (!blockId.trim()) return;
            onBlockDevice(blockId.trim(), blockReason.trim() || "Blocked");
            setBlockId("");
          }}
        >
          <input
            type="text"
            placeholder="Canonical Device ID (or_...)"
            value={blockId}
            onChange={(e) => setBlockId(e.target.value)}
          />
          <input
            type="text"
            placeholder="Reason"
            value={blockReason}
            onChange={(e) => setBlockReason(e.target.value)}
          />
          <button type="submit" className="btn-danger btn-xs">
            Block Device
          </button>
        </form>

        {snapshot.blocked_devices.length === 0 ? (
          <p className="empty-state">No blocked devices.</p>
        ) : (
          <div className="peer-list">
            {snapshot.blocked_devices.map((b) => (
              <div key={b.device_id} className="peer-row">
                <div>
                  <div className="mono small-text">{b.device_id}</div>
                  <div className="small-text">Reason: {b.reason}</div>
                </div>
                <button
                  type="button"
                  className="btn-secondary btn-xs"
                  onClick={() => onUnblockDevice(b.device_id)}
                >
                  Unblock
                </button>
              </div>
            ))}
          </div>
        )}
      </section>

      <section className="card">
        <span className="eyebrow">Complete Session Ledger</span>
        <h2>Connection History ({snapshot.recent_sessions.length})</h2>
        {snapshot.recent_sessions.length === 0 ? (
          <p className="empty-state">No session history recorded yet.</p>
        ) : (
          <div className="peer-list">
            {snapshot.recent_sessions.map((h) => (
              <div key={h.session_id} className="peer-row">
                <div>
                  <strong>{h.peer_name}</strong> ({h.direction})
                  <div className="mono small-text">{h.peer_device_id}</div>
                  <div className="small-text">Route: {h.transport_summary}</div>
                </div>
                <span className={`badge ${h.succeeded ? "badge-ok" : "badge-warn"}`}>
                  {h.succeeded ? "Completed" : "Interrupted"}
                </span>
              </div>
            ))}
          </div>
        )}
      </section>
    </div>
  );
}
