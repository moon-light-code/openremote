import { useEffect, useRef, useState } from "react";
import { listen } from "@tauri-apps/api/event";
import type {
  ActiveSessionView,
  AudioFrameEvent,
  SessionPermissions,
  VideoFrameEvent,
} from "../types";

interface Props {
  session: ActiveSessionView;
  downloadDir: string;
  onEmergencyDisconnect: () => void;
  onUpdatePermissions: (perms: SessionPermissions) => void;
  onSelectMonitor: (monitorId: number) => void;
  onSetQuality: (preset: string) => void;
  onToggleMute: (muted: boolean) => void;
  onSyncClipboard: () => void;
  onSendInput: (event: unknown) => void;
  onTrustPeer: () => void;
  onSendFilePath: (sourcePath: string) => void;
  onSendFolderPath: (folderPath: string) => void;
  onSendStagedFile: (relativePath: string, bytesB64: string) => void;
  onPauseTransfer: (transferId: number) => void;
  onResumeTransfer: (transferId: number) => void;
  onCancelTransfer: (transferId: number) => void;
}

function uint8ToB64(bytes: Uint8Array): string {
  const chunk = 0x8000;
  let binary = "";
  for (let i = 0; i < bytes.length; i += chunk) {
    binary += String.fromCharCode(...bytes.subarray(i, i + chunk));
  }
  return btoa(binary);
}

function formatBytes(n: number): string {
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  if (n < 1024 * 1024 * 1024) return `${(n / (1024 * 1024)).toFixed(1)} MB`;
  return `${(n / (1024 * 1024 * 1024)).toFixed(2)} GB`;
}

function b64ToUint8(b64: string): Uint8Array {
  const bin = atob(b64);
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) {
    bytes[i] = bin.charCodeAt(i);
  }
  return bytes;
}

function mapMouseButton(btn: number): "Left" | "Middle" | "Right" | null {
  if (btn === 0) return "Left";
  if (btn === 1) return "Middle";
  if (btn === 2) return "Right";
  return null;
}

function mapDomKeyToVk(e: React.KeyboardEvent): number {
  const key = e.key;
  if (key.length === 1) {
    const code = key.toUpperCase().charCodeAt(0);
    if ((code >= 65 && code <= 90) || (code >= 48 && code <= 57)) {
      return code;
    }
    if (key === " ") return 0x20;
  }
  switch (key) {
    case "Backspace":
      return 0x08;
    case "Tab":
      return 0x09;
    case "Enter":
      return 0x0d;
    case "Shift":
      return 0x10;
    case "Control":
      return 0x11;
    case "Alt":
      return 0x12;
    case "Escape":
      return 0x1b;
    case "ArrowLeft":
      return 0x25;
    case "ArrowUp":
      return 0x26;
    case "ArrowRight":
      return 0x27;
    case "ArrowDown":
      return 0x28;
    case "Delete":
      return 0x2e;
    default:
      return 0;
  }
}

export function SessionView({
  session,
  downloadDir,
  onEmergencyDisconnect,
  onUpdatePermissions,
  onSelectMonitor,
  onSetQuality,
  onToggleMute,
  onSyncClipboard,
  onSendInput,
  onTrustPeer,
  onSendFilePath,
  onSendFolderPath,
  onSendStagedFile,
  onPauseTransfer,
  onResumeTransfer,
  onCancelTransfer,
}: Props) {
  const stageRef = useRef<HTMLDivElement>(null);
  const canvasRef = useRef<HTMLCanvasElement>(null);
  const filePickerRef = useRef<HTMLInputElement>(null);
  const folderPickerRef = useRef<HTMLInputElement>(null);
  const decoderRef = useRef<VideoDecoder | null>(null);
  const audioCtxRef = useRef<AudioContext | null>(null);
  const nextPlayTimeRef = useRef<number>(0);

  const [isFullscreen, setIsFullscreen] = useState(false);
  const [showFiles, setShowFiles] = useState(false);
  const [diskPathInput, setDiskPathInput] = useState("");
  const [resolutionLabel, setResolutionLabel] = useState("Waiting for video stream");
  const [fpsEstimate, setFpsEstimate] = useState(0);

  useEffect(() => {
    if (session.role !== "viewer") return;

    let frameCount = 0;
    let lastTick = performance.now();
    const fpsTimer = window.setInterval(() => {
      const now = performance.now();
      const dt = (now - lastTick) / 1000;
      if (dt > 0) {
        setFpsEstimate(Math.round(frameCount / dt));
      }
      frameCount = 0;
      lastTick = now;
    }, 1000);

    let active = true;
    let unlistenVideo: (() => void) | null = null;
    let unlistenAudio: (() => void) | null = null;

    const ensureH264Decoder = () => {
      if (typeof VideoDecoder === "undefined") return null;
      if (!decoderRef.current || decoderRef.current.state === "closed") {
        const dec = new VideoDecoder({
          output: (vframe: VideoFrame) => {
            const canvas = canvasRef.current;
            if (canvas) {
              if (canvas.width !== vframe.displayWidth || canvas.height !== vframe.displayHeight) {
                canvas.width = vframe.displayWidth;
                canvas.height = vframe.displayHeight;
                setResolutionLabel(`${vframe.displayWidth}x${vframe.displayHeight}`);
              }
              const ctx = canvas.getContext("2d");
              ctx?.drawImage(vframe, 0, 0);
            }
            vframe.close();
          },
          error: () => {
            decoderRef.current = null;
          },
        });
        dec.configure({
          codec: "avc1.42E01E",
          optimizeForLatency: true,
        });
        decoderRef.current = dec;
      }
      return decoderRef.current;
    };

    listen<VideoFrameEvent>("openremote://video-frame", (ev) => {
      if (!active) return;
      const frame = ev.payload;
      frameCount += 1;
      const raw = b64ToUint8(frame.payload_b64);

      if (frame.codec === "h264") {
        try {
          const dec = ensureH264Decoder();
          if (dec && typeof EncodedVideoChunk !== "undefined") {
            dec.decode(
              new EncodedVideoChunk({
                type: frame.keyframe ? "key" : "delta",
                timestamp: frame.timestamp_us,
                data: raw,
              })
            );
            setResolutionLabel(`${frame.width}x${frame.height} H.264`);
          }
        } catch {
          // Await next IDR keyframe if decoder resets
        }
      } else if (frame.codec === "rgba") {
        const canvas = canvasRef.current;
        if (!canvas) return;
        if (canvas.width !== frame.width || canvas.height !== frame.height) {
          canvas.width = frame.width;
          canvas.height = frame.height;
        }
        setResolutionLabel(`${frame.width}x${frame.height} LZ4`);
        const ctx = canvas.getContext("2d");
        if (ctx && raw.length === frame.width * frame.height * 4) {
          const img = ctx.createImageData(frame.width, frame.height);
          img.data.set(raw);
          ctx.putImageData(img, 0, 0);
        }
      }
    }).then((u) => {
      unlistenVideo = u;
    });

    listen<AudioFrameEvent>("openremote://audio-frame", (ev) => {
      if (!active || session.audio_muted) return;
      const a = ev.payload;
      if (!audioCtxRef.current) {
        audioCtxRef.current = new AudioContext({ sampleRate: a.sample_rate });
        nextPlayTimeRef.current = audioCtxRef.current.currentTime;
      }
      const ctx = audioCtxRef.current;
      if (ctx.state === "suspended") {
        void ctx.resume();
      }
      const bytes = b64ToUint8(a.pcm_i16_b64);
      const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
      const totalSamples = Math.floor(bytes.byteLength / 2);
      const ch = Math.max(1, Math.min(2, a.channels));
      const frames = Math.floor(totalSamples / ch);
      if (frames === 0) return;

      const audioBuf = ctx.createBuffer(ch, frames, a.sample_rate);
      for (let c = 0; c < ch; c++) {
        const channelData = audioBuf.getChannelData(c);
        for (let f = 0; f < frames; f++) {
          const s = view.getInt16((f * ch + c) * 2, true);
          channelData[f] = s / 32768.0;
        }
      }
      const src = ctx.createBufferSource();
      src.buffer = audioBuf;
      src.connect(ctx.destination);
      const startAt = Math.max(ctx.currentTime + 0.02, nextPlayTimeRef.current);
      src.start(startAt);
      nextPlayTimeRef.current = startAt + audioBuf.duration;
    }).then((u) => {
      unlistenAudio = u;
    });

    return () => {
      active = false;
      window.clearInterval(fpsTimer);
      unlistenVideo?.();
      unlistenAudio?.();
      try {
        decoderRef.current?.close();
      } catch {
        // Ignore close errors
      }
      decoderRef.current = null;
      void audioCtxRef.current?.close();
      audioCtxRef.current = null;
    };
  }, [session.role, session.audio_muted]);

  useEffect(() => {
    const onGlobalKey = (e: KeyboardEvent) => {
      if (e.ctrlKey && e.altKey && e.shiftKey && e.key === "Escape") {
        e.preventDefault();
        onEmergencyDisconnect();
      }
    };
    window.addEventListener("keydown", onGlobalKey);
    return () => window.removeEventListener("keydown", onGlobalKey);
  }, [onEmergencyDisconnect]);

  const toggleFullscreen = async () => {
    if (!document.fullscreenElement && stageRef.current) {
      await stageRef.current.requestFullscreen();
      setIsFullscreen(true);
    } else if (document.fullscreenElement) {
      await document.exitFullscreen();
      setIsFullscreen(false);
    }
  };

  const handleMouseMove = (e: React.MouseEvent<HTMLCanvasElement>) => {
    if (!session.permissions.remote_input || !canvasRef.current) return;
    const rect = canvasRef.current.getBoundingClientRect();
    if (rect.width <= 0 || rect.height <= 0) return;
    const x_norm = Math.max(0, Math.min(1, (e.clientX - rect.left) / rect.width));
    const y_norm = Math.max(0, Math.min(1, (e.clientY - rect.top) / rect.height));
    onSendInput({
      MouseMove: {
        x_norm,
        y_norm,
        monitor_id: session.selected_monitor_id,
      },
    });
  };

  const handleMouseBtn = (e: React.MouseEvent<HTMLCanvasElement>, pressed: boolean) => {
    if (!session.permissions.remote_input) return;
    const button = mapMouseButton(e.button);
    if (!button) return;
    onSendInput({ MouseButton: { button, pressed } });
  };

  const handleWheel = (e: React.WheelEvent<HTMLCanvasElement>) => {
    if (!session.permissions.remote_input) return;
    onSendInput({
      MouseScroll: {
        delta_x: -Math.sign(e.deltaX),
        delta_y: -Math.sign(e.deltaY),
      },
    });
  };

  const handleKey = (e: React.KeyboardEvent<HTMLCanvasElement>, pressed: boolean) => {
    if (!session.permissions.remote_input) return;
    e.preventDefault();
    const vk = mapDomKeyToVk(e);
    if (vk > 0) {
      onSendInput({
        Key: {
          key_code: vk,
          scan_code: 0,
          pressed,
          modifiers: {
            shift: e.shiftKey,
            ctrl: e.ctrlKey,
            alt: e.altKey,
            meta: e.metaKey,
          },
        },
      });
    } else if (pressed && e.key.length === 1 && !e.ctrlKey && !e.altKey) {
      onSendInput({ TextInput: { utf8_text: e.key } });
    }
  };

  const toggleHostPerm = (key: keyof SessionPermissions) => {
    onUpdatePermissions({
      ...session.permissions,
      [key]: !session.permissions[key],
    });
  };

  const handlePickedFiles = async (files: FileList | null) => {
    if (!files || files.length === 0) return;
    for (const file of Array.from(files)) {
      const rel = file.webkitRelativePath && file.webkitRelativePath.length > 0
        ? file.webkitRelativePath
        : file.name;
      const buf = new Uint8Array(await file.arrayBuffer());
      onSendStagedFile(rel, uint8ToB64(buf));
    }
    setShowFiles(true);
  };

  return (
    <div ref={stageRef} className="session-container">
      <div className="session-hud">
        <div className="hud-left">
          <span className={`badge ${session.relayed ? "badge-warn" : "badge-ok"}`}>
            {session.transport_label}
          </span>
          <strong className="hud-peer">{session.peer_name}</strong>
          <span className="hud-meta">
            SAS: <code className="mono">{session.sas_code}</code>
          </span>
          <span className="hud-meta">RTT: {session.rtt_ms} ms</span>
          <span className="hud-meta">
            Loss: {(session.packet_loss_ppm / 10000).toFixed(2)}% · {session.bitrate_kbps} kbps
          </span>
          {session.role === "viewer" && (
            <span className="hud-meta">
              {resolutionLabel} · {fpsEstimate} fps
            </span>
          )}
        </div>

        <div className="hud-controls">
          {session.monitors.length > 0 && (
            <select
              aria-label="Select monitor"
              value={session.selected_monitor_id}
              onChange={(e) => onSelectMonitor(Number(e.target.value))}
            >
              {session.monitors.map((m) => (
                <option key={m.id} value={m.id}>
                  Display {m.id + 1} ({m.width}x{m.height})
                </option>
              ))}
            </select>
          )}

          <select
            aria-label="Stream quality preset"
            value={session.quality_preset}
            onChange={(e) => onSetQuality(e.target.value)}
          >
            <option value="Auto">Quality: Auto</option>
            <option value="High1080p60">1080p @ 60fps</option>
            <option value="Balanced720p30">720p @ 30fps</option>
            <option value="LowBandwidth540p20">540p @ 20fps</option>
          </select>

          <button
            type="button"
            className="btn-secondary btn-xs"
            onClick={() => onToggleMute(!session.audio_muted)}
          >
            {session.audio_muted ? "Unmute Audio" : "Mute Audio"}
          </button>

          <button
            type="button"
            className="btn-secondary btn-xs"
            disabled={!session.permissions.clipboard_sync}
            onClick={onSyncClipboard}
          >
            Push Clipboard
          </button>

          <button type="button" className="btn-secondary btn-xs" onClick={onTrustPeer}>
            Trust Device
          </button>

          <button
            type="button"
            className="btn-secondary btn-xs"
            onClick={() => setShowFiles((v) => !v)}
          >
            Files ({session.transfers.length})
          </button>

          {session.role === "viewer" && (
            <button type="button" className="btn-secondary btn-xs" onClick={toggleFullscreen}>
              {isFullscreen ? "Exit Fullscreen" : "Fullscreen"}
            </button>
          )}

          <button type="button" className="btn-danger btn-xs" onClick={onEmergencyDisconnect}>
            Emergency Disconnect
          </button>
        </div>
      </div>

      {session.relayed && (
        <div className="relay-banner" role="status">
          <strong>Relayed Fallback Active:</strong> Direct P2P could not traverse NAT, so encrypted
          traffic is flowing via your user-configured relay (<code>{session.transport_label}</code>).
        </div>
      )}

      {showFiles && (
        <section className="card transfer-drawer" aria-label="Encrypted File Transfer">
          <div className="transfer-header">
            <div>
              <strong>P2P Encrypted File Transfer (BLAKE3 Verified)</strong>
              <div className="muted-text">
                Downloads directory: <code className="mono">{downloadDir}</code>
              </div>
            </div>
            <div className="transfer-actions">
              <input
                ref={filePickerRef}
                type="file"
                multiple
                style={{ display: "none" }}
                onChange={(e) => {
                  void handlePickedFiles(e.target.files);
                  e.target.value = "";
                }}
              />
              <input
                ref={folderPickerRef}
                type="file"
                style={{ display: "none" }}
                {...({ webkitdirectory: "" } as React.InputHTMLAttributes<HTMLInputElement>)}
                onChange={(e) => {
                  void handlePickedFiles(e.target.files);
                  e.target.value = "";
                }}
              />
              <button
                type="button"
                className="btn-primary btn-xs"
                disabled={!session.permissions.file_transfer}
                onClick={() => filePickerRef.current?.click()}
              >
                Browse Files
              </button>
              <button
                type="button"
                className="btn-secondary btn-xs"
                disabled={!session.permissions.file_transfer}
                onClick={() => folderPickerRef.current?.click()}
              >
                Browse Folder
              </button>
            </div>
          </div>

          <div className="transfer-path-row">
            <input
              type="text"
              placeholder="Or enter local file / folder path for zero-copy streaming..."
              value={diskPathInput}
              disabled={!session.permissions.file_transfer}
              onChange={(e) => setDiskPathInput(e.target.value)}
            />
            <button
              type="button"
              className="btn-secondary btn-xs"
              disabled={!session.permissions.file_transfer || diskPathInput.trim().length === 0}
              onClick={() => {
                onSendFilePath(diskPathInput.trim());
                setDiskPathInput("");
              }}
            >
              Send File
            </button>
            <button
              type="button"
              className="btn-secondary btn-xs"
              disabled={!session.permissions.file_transfer || diskPathInput.trim().length === 0}
              onClick={() => {
                onSendFolderPath(diskPathInput.trim());
                setDiskPathInput("");
              }}
            >
              Send Folder
            </button>
          </div>

          {!session.permissions.file_transfer && (
            <p className="muted-text">
              File transfer is currently disabled by session permissions.
            </p>
          )}

          {session.transfers.length === 0 ? (
            <p className="muted-text">No active or recent transfers in this session.</p>
          ) : (
            <div className="transfer-list">
              {session.transfers.map((t) => {
                const pct = t.total_bytes > 0
                  ? Math.min(100, Math.round((t.bytes_transferred * 100) / t.total_bytes))
                  : t.state === "Completed"
                    ? 100
                    : 0;
                return (
                  <div key={t.transfer_id} className="transfer-item">
                    <div className="transfer-item-main">
                      <div>
                        <span className="badge badge-ok">{t.direction}</span>{" "}
                        <code className="mono">{t.relative_path}</code>
                      </div>
                      <div className="muted-text">
                        {formatBytes(t.bytes_transferred)} / {formatBytes(t.total_bytes)} ({pct}%) ·{" "}
                        {t.state}
                        {t.verified ? " · BLAKE3 Verified" : ""}
                      </div>
                      <progress max={100} value={pct} className="transfer-progress" />
                    </div>
                    <div className="transfer-item-btns">
                      {t.state === "Active" && (
                        <button
                          type="button"
                          className="btn-secondary btn-xs"
                          onClick={() => onPauseTransfer(t.transfer_id)}
                        >
                          Pause
                        </button>
                      )}
                      {t.state === "Paused" && (
                        <button
                          type="button"
                          className="btn-primary btn-xs"
                          onClick={() => onResumeTransfer(t.transfer_id)}
                        >
                          Resume
                        </button>
                      )}
                      {(t.state === "Active" || t.state === "Paused" || t.state === "PendingOffer") && (
                        <button
                          type="button"
                          className="btn-danger btn-xs"
                          onClick={() => onCancelTransfer(t.transfer_id)}
                        >
                          Cancel
                        </button>
                      )}
                    </div>
                  </div>
                );
              })}
            </div>
          )}
        </section>
      )}

      {session.role === "host" ? (
        <div className="host-active-banner card">
          <span className="badge badge-warn">Active Host Session — Screen Sharing Live</span>
          <h2>{session.peer_name} is connected to this computer</h2>
          <p className="muted-text">
            Authenticated ID: <code className="mono">{session.peer_device_id}</code> · Video Encoder:{" "}
            <strong>{session.encoder_label}</strong>
          </p>

          <div className="perm-section">
            <label>Live Mid-Session Permission Controls (revoking takes effect immediately)</label>
            <div className="perm-toggles">
              <label className="check-item">
                <input
                  type="checkbox"
                  checked={session.permissions.remote_input}
                  onChange={() => toggleHostPerm("remote_input")}
                />
                Mouse & Keyboard Control
              </label>
              <label className="check-item">
                <input
                  type="checkbox"
                  checked={session.permissions.clipboard_sync}
                  onChange={() => toggleHostPerm("clipboard_sync")}
                />
                Clipboard Access
              </label>
              <label className="check-item">
                <input
                  type="checkbox"
                  checked={session.permissions.file_transfer}
                  onChange={() => toggleHostPerm("file_transfer")}
                />
                File Transfer
              </label>
              <label className="check-item">
                <input
                  type="checkbox"
                  checked={session.permissions.audio_stream}
                  onChange={() => toggleHostPerm("audio_stream")}
                />
                System Audio
              </label>
            </div>
          </div>

          <button type="button" className="btn-danger" onClick={onEmergencyDisconnect}>
            Emergency Disconnect Now (Ctrl+Alt+Shift+Esc)
          </button>
        </div>
      ) : (
        <div className="canvas-stage">
          <canvas
            ref={canvasRef}
            tabIndex={0}
            className="remote-canvas"
            onContextMenu={(e) => e.preventDefault()}
            onMouseMove={handleMouseMove}
            onMouseDown={(e) => {
              e.currentTarget.focus();
              handleMouseBtn(e, true);
            }}
            onMouseUp={(e) => handleMouseBtn(e, false)}
            onWheel={handleWheel}
            onKeyDown={(e) => handleKey(e, true)}
            onKeyUp={(e) => handleKey(e, false)}
          />
        </div>
      )}
    </div>
  );
}
