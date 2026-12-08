import { useState } from "react";
import type { PendingIncomingView, SessionPermissions } from "../types";

interface Props {
  incoming: PendingIncomingView;
  onRespond: (requestId: string, accept: boolean, perms: SessionPermissions) => void;
}

export function IncomingModal({ incoming, onRespond }: Props) {
  const [perms, setPerms] = useState<SessionPermissions>(incoming.requested_permissions);

  const toggle = (key: keyof SessionPermissions) => {
    setPerms((prev) => ({ ...prev, [key]: !prev[key] }));
  };

  return (
    <div className="modal-backdrop" role="dialog" aria-modal="true" aria-labelledby="inc-title">
      <div className="modal-card">
        <div className="modal-header">
          <div>
            <span className="badge badge-warn">Incoming Connection Request</span>
            <h2 id="inc-title">{incoming.peer_name}</h2>
          </div>
          <div className="sas-pill" title="Compare this 6-digit verification code with the remote partner">
            <span>Safety Code</span>
            <strong>{incoming.sas_code}</strong>
          </div>
        </div>

        <div className="info-grid">
          <div>
            <label>Numeric ID</label>
            <div className="mono">{incoming.peer_numeric}</div>
          </div>
          <div>
            <label>Transport Route</label>
            <div>{incoming.route_hint}</div>
          </div>
          <div className="span-2">
            <label>Authenticated Canonical Device ID</label>
            <div className="mono small-text">{incoming.peer_device_id}</div>
          </div>
        </div>

        <div className="perm-section">
          <div className="perm-header">
            <span>Granted Permissions</span>
            <button
              type="button"
              className="btn-ghost btn-xs"
              onClick={() =>
                setPerms({
                  view_screen: true,
                  mouse: false,
                  keyboard: false,
                  clipboard: false,
                  file_transfer: false,
                  audio: false,
                })
              }
            >
              View-Only Preset
            </button>
          </div>
          <div className="perm-toggles">
            <label className="check-item">
              <input type="checkbox" checked={perms.view_screen} onChange={() => toggle("view_screen")} />
              Screen View
            </label>
            <label className="check-item">
              <input type="checkbox" checked={perms.mouse} onChange={() => toggle("mouse")} />
              Mouse Control
            </label>
            <label className="check-item">
              <input type="checkbox" checked={perms.keyboard} onChange={() => toggle("keyboard")} />
              Keyboard Input
            </label>
            <label className="check-item">
              <input type="checkbox" checked={perms.clipboard} onChange={() => toggle("clipboard")} />
              Clipboard Sync
            </label>
            <label className="check-item">
              <input type="checkbox" checked={perms.file_transfer} onChange={() => toggle("file_transfer")} />
              File Transfer
            </label>
            <label className="check-item">
              <input type="checkbox" checked={perms.audio} onChange={() => toggle("audio")} />
              Audio Stream
            </label>
          </div>
        </div>

        <div className="modal-actions">
          <button
            type="button"
            className="btn-danger"
            onClick={() => onRespond(incoming.request_id, false, perms)}
          >
            Reject
          </button>
          <button
            type="button"
            className="btn-primary"
            onClick={() => onRespond(incoming.request_id, true, perms)}
          >
            Accept Session
          </button>
        </div>
      </div>
    </div>
  );
}
