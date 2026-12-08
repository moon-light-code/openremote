import { useEffect, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";
import { Dashboard } from "./components/Dashboard";
import { DevicesView } from "./components/DevicesView";
import { IncomingModal } from "./components/IncomingModal";
import { OpenRemoteLogo } from "./components/OpenRemoteLogo";
import { SessionView } from "./components/SessionView";
import { SettingsView } from "./components/SettingsView";
import type {
  AppSettings,
  DashboardSnapshot,
  PendingIncomingView,
  SessionPermissions,
} from "./types";

type TabId = "dashboard" | "session" | "devices" | "settings";

export function App() {
  const [snapshot, setSnapshot] = useState<DashboardSnapshot | null>(null);
  const [tab, setTab] = useState<TabId>("dashboard");
  const [busy, setBusy] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  const runCmd = async (fn: () => Promise<DashboardSnapshot>) => {
    setBusy(true);
    setErrorMsg(null);
    try {
      const next = await fn();
      setSnapshot(next);
      if (next.active_session && tab !== "session") {
        setTab("session");
      } else if (!next.active_session && tab === "session") {
        setTab("dashboard");
      }
    } catch (err) {
      setErrorMsg(String(err));
    } finally {
      setBusy(false);
    }
  };

  useEffect(() => {
    void invoke<DashboardSnapshot>("get_dashboard_snapshot")
      .then((snap) => setSnapshot(snap))
      .catch((e) => setErrorMsg(String(e)));

    const unlistenState = listen<DashboardSnapshot>("openremote://state", (ev) => {
      setSnapshot(ev.payload);
      if (ev.payload.active_session) {
        setTab("session");
      }
    });

    const unlistenInc = listen<PendingIncomingView>("openremote://incoming", (ev) => {
      setSnapshot((prev) => (prev ? { ...prev, pending_incoming: ev.payload } : prev));
    });

    return () => {
      void unlistenState.then((u) => u());
      void unlistenInc.then((u) => u());
    };
  }, []);

  useEffect(() => {
    if (snapshot) {
      document.documentElement.dataset.theme = snapshot.settings.theme === "light" ? "light" : "dark";
    }
  }, [snapshot?.settings.theme]);

  if (!snapshot) {
    return (
      <div className="boot-screen">
        <OpenRemoteLogo size={48} />
        <p>Initializing OpenRemote hardware-sealed identity...</p>
        {errorMsg && <div className="alert-error">{errorMsg}</div>}
      </div>
    );
  }

  const toggleTheme = () => {
    const nextTheme = snapshot.settings.theme === "light" ? "dark" : "light";
    const nextSettings: AppSettings = { ...snapshot.settings, theme: nextTheme };
    void runCmd(() =>
      invoke("save_settings", {
        settings: nextSettings,
        newUnattendedPassword: null,
      })
    );
  };

  return (
    <div className="app-shell">
      <header className="top-nav">
        <div className="brand">
          <OpenRemoteLogo size={34} />
          <div>
            <div className="brand-title">OpenRemote</div>
            <div className="brand-sub">P2P Remote Desktop</div>
          </div>
        </div>

        <nav className="nav-tabs" aria-label="Main Navigation">
          <button
            type="button"
            className={`nav-tab ${tab === "dashboard" ? "active" : ""}`}
            onClick={() => setTab("dashboard")}
          >
            Dashboard
          </button>
          {snapshot.active_session && (
            <button
              type="button"
              className={`nav-tab ${tab === "session" ? "active" : ""}`}
              onClick={() => setTab("session")}
            >
              Active Session
            </button>
          )}
          <button
            type="button"
            className={`nav-tab ${tab === "devices" ? "active" : ""}`}
            onClick={() => setTab("devices")}
          >
            Devices & History
          </button>
          <button
            type="button"
            className={`nav-tab ${tab === "settings" ? "active" : ""}`}
            onClick={() => setTab("settings")}
          >
            Settings
          </button>
        </nav>

        <div className="nav-right">
          <span className="id-chip mono">{snapshot.identity.numeric_formatted}</span>
          <button type="button" className="btn-secondary btn-xs" onClick={toggleTheme}>
            {snapshot.settings.theme === "light" ? "Dark Mode" : "Light Mode"}
          </button>
        </div>
      </header>

      {(errorMsg || snapshot.last_error) && (
        <div className="alert-error" role="alert">
          <span>{errorMsg ?? snapshot.last_error}</span>
          <button type="button" className="btn-ghost btn-xs" onClick={() => setErrorMsg(null)}>
            Dismiss
          </button>
        </div>
      )}

      <main className="main-area">
        {tab === "dashboard" && (
          <Dashboard
            snapshot={snapshot}
            busy={busy}
            onStartHosting={() => void runCmd(() => invoke("start_hosting"))}
            onStopHosting={() => void runCmd(() => invoke("stop_hosting"))}
            onGenerateTempPw={() => void runCmd(() => invoke("generate_temp_password"))}
            onRotateIdentity={() => void runCmd(() => invoke("rotate_identity"))}
            onConnect={(targetId, password, permissions) =>
              void runCmd(() =>
                invoke("connect_peer", {
                  request: { target_id: targetId, password, permissions },
                })
              )
            }
          />
        )}

        {tab === "session" && snapshot.active_session && (
          <SessionView
            session={snapshot.active_session}
            downloadDir={snapshot.settings.download_dir}
            onEmergencyDisconnect={() => void runCmd(() => invoke("emergency_disconnect"))}
            onUpdatePermissions={(permissions: SessionPermissions) =>
              void runCmd(() => invoke("update_permissions", { permissions }))
            }
            onSelectMonitor={(monitorId) =>
              void runCmd(() => invoke("select_monitor", { monitorId }))
            }
            onSetQuality={(preset) =>
              void runCmd(() => invoke("set_quality_preset", { preset }))
            }
            onToggleMute={(muted) =>
              void runCmd(() => invoke("set_audio_muted", { muted }))
            }
            onSyncClipboard={() => {
              void invoke("sync_local_clipboard").catch((e) => setErrorMsg(String(e)));
            }}
            onSendInput={(event) => {
              void invoke("send_input_event", { event }).catch(() => {});
            }}
            onTrustPeer={() =>
              void runCmd(() =>
                invoke("trust_active_peer", {
                  nickname: snapshot.active_session?.peer_name ?? "Trusted Peer",
                })
              )
            }
            onSendFilePath={(sourcePath) =>
              void runCmd(() =>
                invoke("send_file_path", {
                  sourcePath,
                  relativePath: null,
                })
              )
            }
            onSendFolderPath={(folderPath) =>
              void runCmd(() => invoke("send_folder_path", { folderPath }))
            }
            onSendStagedFile={(relativePath, bytesB64) =>
              void runCmd(() => invoke("send_staged_file", { relativePath, bytesB64 }))
            }
            onPauseTransfer={(transferId) =>
              void runCmd(() => invoke("pause_file_transfer", { transferId }))
            }
            onResumeTransfer={(transferId) =>
              void runCmd(() => invoke("resume_file_transfer", { transferId }))
            }
            onCancelTransfer={(transferId) =>
              void runCmd(() => invoke("cancel_file_transfer", { transferId }))
            }
          />
        )}

        {tab === "devices" && (
          <DevicesView
            snapshot={snapshot}
            onBlockDevice={(deviceId, reason) =>
              void runCmd(() => invoke("block_device", { deviceId, reason }))
            }
            onUnblockDevice={(deviceId) =>
              void runCmd(() => invoke("unblock_device", { deviceId }))
            }
            onRemoveTrusted={(deviceId) =>
              void runCmd(() => invoke("remove_trusted_device", { deviceId }))
            }
          />
        )}

        {tab === "settings" && (
          <SettingsView
            snapshot={snapshot}
            busy={busy}
            onSave={(settings, newUnattendedPassword) =>
              void runCmd(() =>
                invoke("save_settings", {
                  settings,
                  newUnattendedPassword,
                })
              )
            }
          />
        )}
      </main>

      {snapshot.pending_incoming && (
        <IncomingModal
          incoming={snapshot.pending_incoming}
          onRespond={(requestId, accept, permissions) =>
            void runCmd(() =>
              invoke("respond_incoming", {
                requestId,
                accept,
                permissions,
              })
            )
          }
        />
      )}
    </div>
  );
}
export default App;
