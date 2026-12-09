use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use futures::{SinkExt, StreamExt};
use openremote_discovery::mdns::DiscoveredLanPeer;
use openremote_discovery::{
    DeviceManagementStore, MdnsDiscoveryService, PeerAnnouncement, RecentSessionEntry,
    SelfHostedDiscoveryClient, SessionDirection, TrustedDevice, DEFAULT_RECORD_TTL_MS,
};
use openremote_file_transfer::{
    collect_folder_entries, resolve_confined_path, FileTransferManager, TransferProgress,
};
use openremote_identity::{
    DeviceId, IdentityKeypair, NumericConnectionId, PublicIdentity, RevocationList,
    RevocationReason,
};
use openremote_media::{
    AdaptiveQualityController, ImaAdpcmDecoder, QualityPreset, RgbaDeltaCodec, VideoStreamConfig,
};
use openremote_networking::{
    build_rtc_configuration, configured_relay_label, negotiate_stage_policy, ConnectivityStage,
    NetworkConfig, NetworkInterfaceMonitor, PeerSessionTransport,
};
use openremote_protocol::{
    AuthCredential, AuthMethod, AuthResult, ClipboardMessage, CodecKind, DiagnosticsMessage,
    FileTransferMessage, HandshakeMessage, InputEvent, MediaControl, MediaFrame, SessionControl,
    SessionPermissions, SignalingPayload, TransportKind, WireEnvelope, WireMessage,
};
use openremote_security::{
    respond_to_client_hello, AuthRateLimiter, HandshakeContext, PasswordManager, RateLimitConfig,
    SessionCipher, SessionGuard, TemporaryPasswordStore,
};
use openremote_signaling::{SignalingClient, SignalingEvent, SignalingProfile};
use serde::{Deserialize, Serialize};
use tauri::{AppHandle, Emitter};
use tokio::net::TcpListener;
use tokio::sync::{mpsc, Mutex, RwLock};
use tokio_tungstenite::tungstenite::protocol::Message as WsMessage;
use tokio_tungstenite::{accept_async, connect_async};
use webrtc::ice_transport::ice_candidate::RTCIceCandidateInit;
use webrtc::peer_connection::sdp::session_description::RTCSessionDescription;

use crate::audio::{encode_audio_packet, AudioQualityMode};
use crate::clipboard::{read_clipboard_text, write_clipboard_text};
use crate::encoder::WindowsVideoEncoder;
use crate::input::inject_input_event;
use crate::monitors::{enumerate_monitors, MonitorDescriptor};
use crate::service::{
    app_data_dir, load_device_store, load_or_create_identity, load_settings, local_platform,
    save_device_store, save_settings, set_unattended_password, windows_service_install_command,
    AppSettings,
};

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DeviceIdentityView {
    pub device_id: String,
    pub short_fingerprint: String,
    pub numeric_id: u32,
    pub numeric_formatted: String,
    pub epoch: u32,
    pub keystore_backend: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct NearbyPeerView {
    pub device_id: String,
    pub numeric_formatted: String,
    pub display_name: String,
    pub platform: String,
    pub addrs: Vec<String>,
    pub signaling_url: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TrustedDeviceView {
    pub device_id: String,
    pub numeric_formatted: String,
    pub nickname: String,
    pub platform: String,
    pub sas_verified: bool,
    pub allow_unattended: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BlockedDeviceView {
    pub device_id: String,
    pub reason: String,
    pub blocked_at_ms: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RecentSessionView {
    pub session_id: String,
    pub peer_device_id: String,
    pub peer_name: String,
    pub direction: String,
    pub transport_summary: String,
    pub started_at_ms: u64,
    pub ended_at_ms: u64,
    pub succeeded: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PendingIncomingView {
    pub request_id: String,
    pub peer_device_id: String,
    pub peer_numeric: String,
    pub peer_name: String,
    pub route_hint: String,
    pub sas_code: String,
    pub requested_permissions: SessionPermissions,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ActiveSessionView {
    pub session_id: String,
    pub role: String,
    pub peer_device_id: String,
    pub peer_name: String,
    pub sas_code: String,
    pub state: String,
    pub transport_label: String,
    pub relayed: bool,
    pub rtt_ms: u32,
    pub packet_loss_ppm: u32,
    pub bitrate_kbps: u32,
    pub permissions: SessionPermissions,
    pub monitors: Vec<MonitorDescriptor>,
    pub selected_monitor_id: u32,
    pub quality_preset: String,
    pub audio_muted: bool,
    pub encoder_label: String,
    pub transfers: Vec<TransferProgress>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DashboardSnapshot {
    pub identity: DeviceIdentityView,
    pub hosting_active: bool,
    pub local_lan_port: Option<u16>,
    pub temporary_password: Option<String>,
    pub temporary_password_expires_ms: Option<u64>,
    pub nearby_peers: Vec<NearbyPeerView>,
    pub trusted_devices: Vec<TrustedDeviceView>,
    pub blocked_devices: Vec<BlockedDeviceView>,
    pub recent_sessions: Vec<RecentSessionView>,
    pub monitors: Vec<MonitorDescriptor>,
    pub pending_incoming: Option<PendingIncomingView>,
    pub active_session: Option<ActiveSessionView>,
    pub settings: AppSettings,
    pub service_install_command: String,
    pub last_error: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ConnectRequest {
    pub target_id: String,
    pub password: String,
    pub permissions: SessionPermissions,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct VideoFrameEvent {
    pub codec: String,
    pub monitor_id: u32,
    pub width: u32,
    pub height: u32,
    pub keyframe: bool,
    pub timestamp_us: u64,
    pub payload_b64: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AudioFrameEvent {
    pub sample_rate: u32,
    pub channels: u8,
    pub pcm_i16_b64: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct LanWireMessage {
    from_device_id: DeviceId,
    payload: SignalingPayload,
}

enum SignalSender {
    Lan(mpsc::UnboundedSender<SignalingPayload>),
    Remote {
        target: DeviceId,
        client: Arc<SignalingClient>,
    },
}

impl SignalSender {
    fn send(&self, payload: SignalingPayload) -> Result<(), String> {
        match self {
            Self::Lan(tx) => tx
                .send(payload)
                .map_err(|_| "LAN signaling channel closed".into()),
            Self::Remote { target, client } => client
                .send_payload(*target, payload)
                .map_err(|e| format!("Signaling send error: {e}")),
        }
    }
}

struct PendingIncomingOffer {
    request_id: String,
    peer_identity: PublicIdentity,
    peer_name: String,
    route_hint: String,
    sas_code: String,
    requested_permissions: SessionPermissions,
    transport: Arc<PeerSessionTransport>,
    answer_sdp: String,
    server_hello: HandshakeMessage,
    session_keys: openremote_security::SessionKeys,
    signal: Arc<SignalSender>,
    inbound_rx: Option<mpsc::UnboundedReceiver<WireEnvelope>>,
    candidates_rx: Option<mpsc::UnboundedReceiver<RTCIceCandidateInit>>,
}

struct OutgoingPendingSetup {
    peer_device_id: DeviceId,
    handshake_ctx: HandshakeContext,
    requested_permissions: SessionPermissions,
    password: String,
    transport: Arc<PeerSessionTransport>,
    signal: Arc<SignalSender>,
    inbound_rx: Option<mpsc::UnboundedReceiver<WireEnvelope>>,
    candidates_rx: Option<mpsc::UnboundedReceiver<RTCIceCandidateInit>>,
}

struct ActiveSessionController {
    session_id: String,
    role: String,
    peer_device_id: DeviceId,
    peer_name: String,
    sas_code: String,
    state: String,
    transport_label: String,
    relayed: bool,
    rtt_ms: u32,
    packet_loss_ppm: u32,
    bitrate_kbps: u32,
    started_at_ms: u64,
    guard: SessionGuard,
    transport: Arc<PeerSessionTransport>,
    signal: Arc<SignalSender>,
    monitors: Vec<MonitorDescriptor>,
    selected_monitor_id: Arc<std::sync::atomic::AtomicU32>,
    quality_preset: String,
    audio_muted: Arc<AtomicBool>,
    stop_flag: Arc<AtomicBool>,
    seq_counter: Arc<AtomicU64>,
    encoder_label: String,
    file_manager: Arc<Mutex<FileTransferManager>>,
    transfers_cache: Arc<std::sync::Mutex<Vec<TransferProgress>>>,
}

impl ActiveSessionController {
    fn next_seq(&self) -> u64 {
        self.seq_counter.fetch_add(1, Ordering::Relaxed)
    }
}

struct RuntimeInner {
    app_handle: Option<AppHandle>,
    identity: IdentityKeypair,
    keystore_backend: String,
    revocations: RevocationList,
    settings: AppSettings,
    device_store: DeviceManagementStore,
    temp_password: TemporaryPasswordStore,
    temp_password_plaintext: Option<String>,
    temp_password_expires_ms: Option<u64>,
    nearby_peers: HashMap<DeviceId, DiscoveredLanPeer>,
    rate_limiter: AuthRateLimiter,
    hosting_active: bool,
    local_lan_port: Option<u16>,
    mdns_service: Option<MdnsDiscoveryService>,
    mdns_fullname: Option<String>,
    signaling_client: Option<Arc<SignalingClient>>,
    pending_incoming: Option<PendingIncomingOffer>,
    pending_outgoing: Option<OutgoingPendingSetup>,
    active_session: Option<ActiveSessionController>,
    last_offer_from: Option<(DeviceId, u64)>,
    last_error: Option<String>,
}

pub struct AppRuntime {
    inner: Arc<RwLock<RuntimeInner>>,
    connect_lock: Mutex<()>,
}

impl AppRuntime {
    pub fn initialize(app_handle: Option<AppHandle>) -> Result<Arc<Self>, String> {
        let data_dir = app_data_dir();
        let (identity, keystore_backend) = load_or_create_identity(&data_dir)?;
        let settings = load_settings(&data_dir);
        let device_store = load_device_store(&data_dir);

        let runtime = Arc::new(Self {
            inner: Arc::new(RwLock::new(RuntimeInner {
                app_handle,
                identity,
                keystore_backend,
                revocations: RevocationList::new(),
                settings,
                device_store,
                temp_password: TemporaryPasswordStore::new(),
                temp_password_plaintext: None,
                temp_password_expires_ms: None,
                nearby_peers: HashMap::new(),
                rate_limiter: AuthRateLimiter::new(RateLimitConfig::default()),
                hosting_active: false,
                local_lan_port: None,
                mdns_service: None,
                mdns_fullname: None,
                signaling_client: None,
                pending_incoming: None,
                pending_outgoing: None,
                active_session: None,
                last_offer_from: None,
                last_error: None,
            })),
            connect_lock: Mutex::new(()),
        });

        Ok(runtime)
    }

    pub async fn start_background_tasks(self: &Arc<Self>) {
        // Start local LAN P2P listener + mDNS discovery browser immediately
        self.spawn_lan_listener().await;
        self.spawn_mdns_browser();

        let auto_host = {
            let guard = self.inner.read().await;
            guard.settings.unattended_access_enabled
        };
        if auto_host {
            let _ = self.start_hosting().await;
        }
    }

    pub async fn snapshot(&self) -> DashboardSnapshot {
        let g = self.inner.read().await;
        build_snapshot(&g)
    }

    pub async fn generate_temporary_password(&self) -> Result<DashboardSnapshot, String> {
        let mut g = self.inner.write().await;
        let now = now_ms();
        let issued = g
            .temp_password
            .issue(30 * 60 * 1000, now)
            .map_err(|e| format!("Failed generating temporary password: {e}"))?;
        g.temp_password_plaintext = Some(issued.plaintext_once.to_string());
        g.temp_password_expires_ms = Some(issued.expires_at_ms);
        let snap = build_snapshot(&g);
        emit_snapshot(&g, &snap);
        Ok(snap)
    }

    pub async fn rotate_identity(&self) -> Result<DashboardSnapshot, String> {
        let mut g = self.inner.write().await;
        let now = now_ms();
        let (next_kp, _rot) = g
            .identity
            .rotate(now)
            .map_err(|e| format!("rotate identity failed: {e}"))?;
        let rev_rec = g.identity.create_revocation(RevocationReason::Rotated, now);
        let _ = g.revocations.verify_and_insert(rev_rec);
        g.identity = next_kp;

        #[cfg(windows)]
        {
            use openremote_identity::{save_sealed_envelope, KeyStore, WindowsDpapiKeyStore};
            let dpapi = WindowsDpapiKeyStore::new();
            let env = dpapi
                .seal_seed(&g.identity.seed_bytes())
                .map_err(|e| format!("DPAPI seal failed: {e}"))?;
            save_sealed_envelope(&app_data_dir().join("identity.sealed.json"), &env)
                .map_err(|e| format!("save rotated identity failed: {e}"))?;
        }
        let snap = build_snapshot(&g);
        emit_snapshot(&g, &snap);
        Ok(snap)
    }

    pub async fn start_hosting(self: &Arc<Self>) -> Result<DashboardSnapshot, String> {
        let now = now_ms();
        {
            let mut g = self.inner.write().await;
            if g.temp_password_plaintext.is_none() {
                let issued = g
                    .temp_password
                    .issue(30 * 60 * 1000, now)
                    .map_err(|e| format!("Failed generating password: {e}"))?;
                g.temp_password_plaintext = Some(issued.plaintext_once.to_string());
                g.temp_password_expires_ms = Some(issued.expires_at_ms);
            }
            g.hosting_active = true;
            g.last_error = None;
        }

        // Advertise via mDNS and register with user-configured discovery/signaling servers
        self.refresh_discovery_registration().await;
        self.ensure_remote_signaling_connected().await;

        let rt = Arc::clone(self);
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(Duration::from_secs(45)).await;
                let still_hosting = rt.inner.read().await.hosting_active;
                if !still_hosting {
                    break;
                }
                rt.refresh_discovery_registration().await;
            }
        });

        let g = self.inner.read().await;
        let snap = build_snapshot(&g);
        emit_snapshot(&g, &snap);
        Ok(snap)
    }

    pub async fn stop_hosting(&self) -> Result<DashboardSnapshot, String> {
        let mut g = self.inner.write().await;
        g.hosting_active = false;
        g.temp_password.invalidate();
        g.temp_password_plaintext = None;
        g.temp_password_expires_ms = None;
        let fullname = g.mdns_fullname.take();
        if let (Some(svc), Some(full)) = (g.mdns_service.as_ref(), fullname) {
            let _ = svc.unadvertise(&full);
        }
        let snap = build_snapshot(&g);
        emit_snapshot(&g, &snap);
        Ok(snap)
    }

    pub async fn save_app_settings(
        self: &Arc<Self>,
        mut new_settings: AppSettings,
        new_unattended_password: Option<String>,
    ) -> Result<DashboardSnapshot, String> {
        let mut g = self.inner.write().await;
        new_settings.unattended_password_hash = g.settings.unattended_password_hash.clone();
        if let Some(pw) = new_unattended_password
            .as_deref()
            .filter(|s| !s.trim().is_empty())
        {
            let unattended = new_settings.unattended_access_enabled;
            set_unattended_password(&mut new_settings, unattended, Some(pw))?;
        } else if new_settings.unattended_access_enabled {
            set_unattended_password(&mut new_settings, true, None)?;
        }
        save_settings(&app_data_dir(), &new_settings)?;
        g.settings = new_settings;
        let was_hosting = g.hosting_active;
        let snap = build_snapshot(&g);
        emit_snapshot(&g, &snap);
        drop(g);

        if was_hosting {
            self.refresh_discovery_registration().await;
            self.ensure_remote_signaling_connected().await;
        }
        Ok(self.snapshot().await)
    }

    pub async fn connect_to_peer(
        self: &Arc<Self>,
        req: ConnectRequest,
    ) -> Result<DashboardSnapshot, String> {
        let _lock = self.connect_lock.lock().await;
        let (target_device_id, lan_addrs, remote_sig_url) =
            self.resolve_peer(&req.target_id).await?;

        let (net_cfg, identity, own_signaling_profile) = {
            let g = self.inner.read().await;
            if g.device_store.is_blocked(&target_device_id) {
                return Err("Target device is in your Blocked Devices list".into());
            }
            let net_cfg = build_network_config(&g.settings);
            let sig_url = remote_sig_url.or_else(|| {
                if g.settings.signaling_url.trim().is_empty() {
                    None
                } else {
                    Some(g.settings.signaling_url.clone())
                }
            });
            let sig_prof = sig_url.map(|ws_url| SignalingProfile {
                name: "Peer Signaling".into(),
                ws_url,
                community_access_token: None,
            });
            (net_cfg, clone_identity(&g.identity), sig_prof)
        };

        let signal_sender = if let Some(addr) = lan_addrs.first() {
            self.connect_lan_peer_ws(target_device_id, addr).await?
        } else if let Some(prof) = own_signaling_profile {
            self.ensure_remote_signaling_with_profile(&prof).await?;
            let client = self
                .inner
                .read()
                .await
                .signaling_client
                .clone()
                .ok_or_else(|| "Signaling client unavailable".to_string())?;
            Arc::new(SignalSender::Remote {
                target: target_device_id,
                client,
            })
        } else {
            return Err(
                "Peer not found on LAN and no signaling server is configured in Settings".into(),
            );
        };

        let transport = self
            .send_outgoing_offer(
                target_device_id,
                req.permissions,
                req.password.clone(),
                Arc::clone(&signal_sender),
                &net_cfg,
                clone_identity(&identity),
                ConnectivityStage::DirectFirst,
            )
            .await?;

        let rt_fb = Arc::clone(self);
        let direct_t = Arc::clone(&transport);
        let sig_fb = Arc::clone(&signal_sender);
        let fb_password = req.password.clone();
        let fb_perms = req.permissions;
        tokio::spawn(async move {
            let timeout = Duration::from_millis(net_cfg.direct_attempt_timeout_ms.max(2_000));
            if direct_t.wait_ready_with_timeout(timeout).await.is_ok() {
                return;
            }
            let still_waiting = {
                let g = rt_fb.inner.read().await;
                let pend_same = g
                    .pending_outgoing
                    .as_ref()
                    .is_some_and(|p| Arc::ptr_eq(&p.transport, &direct_t));
                let sess_same = g.active_session.as_ref().is_some_and(|s| {
                    Arc::ptr_eq(&s.transport, &direct_t) && s.state != "Connected"
                });
                pend_same || sess_same
            };
            if !still_waiting {
                return;
            }

            let _ = direct_t.close().await;
            match negotiate_stage_policy(&net_cfg, true) {
                Ok(stage) => {
                    {
                        let mut g = rt_fb.inner.write().await;
                        g.pending_outgoing = None;
                        g.active_session = None;
                        g.last_error = Some(
                            "Direct P2P timed out; retrying via your configured TURN relay..."
                                .into(),
                        );
                        emit_snapshot(&g, &build_snapshot(&g));
                    }
                    if let Ok(relay_t) = rt_fb
                        .send_outgoing_offer(
                            target_device_id,
                            fb_perms,
                            fb_password,
                            Arc::clone(&sig_fb),
                            &net_cfg,
                            identity,
                            stage,
                        )
                        .await
                    {
                        let _ = relay_t.wait_ready_with_timeout(timeout).await;
                    }
                }
                Err(_) => {
                    let _ = sig_fb.send(SignalingPayload::Hangup {
                        reason: "Direct P2P timed out and relay fallback is disabled".into(),
                    });
                    let mut g = rt_fb.inner.write().await;
                    g.pending_outgoing = None;
                    g.active_session = None;
                    g.last_error = Some(
                        "Direct P2P timed out; relay fallback is disabled in Settings.".into(),
                    );
                    emit_snapshot(&g, &build_snapshot(&g));
                }
            }
        });

        let snap = self.snapshot().await;
        Ok(snap)
    }

    #[allow(clippy::too_many_arguments)]
    async fn send_outgoing_offer(
        &self,
        target_device_id: DeviceId,
        permissions: SessionPermissions,
        password: String,
        signal_sender: Arc<SignalSender>,
        net_cfg: &NetworkConfig,
        identity: IdentityKeypair,
        stage: ConnectivityStage,
    ) -> Result<Arc<PeerSessionTransport>, String> {
        let rtc_cfg = build_rtc_configuration(net_cfg, stage)
            .map_err(|e| format!("RTC config error: {e}"))?;
        let mut transport = PeerSessionTransport::new(rtc_cfg, true)
            .await
            .map_err(|e| format!("WebRTC setup failed: {e}"))?;
        let (offer, dtls_fp) = transport
            .create_offer_sdp()
            .await
            .map_err(|e| format!("SDP offer error: {e}"))?;
        let inbound_rx = transport.take_inbound_rx();
        let candidates_rx = transport.take_local_candidates_rx();
        let transport = Arc::new(transport);

        let now = now_ms();
        let (handshake_ctx, client_hello) = HandshakeContext::initiate(
            &identity,
            Some(target_device_id),
            dtls_fp,
            permissions,
            now,
        );
        let hello_bytes =
            postcard::to_allocvec(&client_hello).map_err(|e| format!("encode hello: {e}"))?;

        {
            let mut g = self.inner.write().await;
            g.pending_outgoing = Some(OutgoingPendingSetup {
                peer_device_id: target_device_id,
                handshake_ctx,
                requested_permissions: permissions,
                password,
                transport: Arc::clone(&transport),
                signal: Arc::clone(&signal_sender),
                inbound_rx: Some(inbound_rx),
                candidates_rx: Some(candidates_rx),
            });
            g.last_error = None;
        }

        signal_sender.send(SignalingPayload::SdpOffer {
            sdp: offer.sdp,
            hello_bytes,
        })?;

        Ok(transport)
    }

    pub async fn respond_incoming_connection(
        self: &Arc<Self>,
        request_id: String,
        accept: bool,
        granted_permissions: SessionPermissions,
    ) -> Result<DashboardSnapshot, String> {
        let mut pending = {
            let mut g = self.inner.write().await;
            let Some(p) = g.pending_incoming.take() else {
                return Err("No pending incoming connection".into());
            };
            if p.request_id != request_id {
                g.pending_incoming = Some(p);
                return Err("Request ID mismatch".into());
            }
            p
        };

        if !accept {
            let _ = pending.signal.send(SignalingPayload::Hangup {
                reason: "Host rejected incoming request".into(),
            });
            let _ = pending.transport.close().await;
            let snap = self.snapshot().await;
            let g = self.inner.read().await;
            emit_snapshot(&g, &snap);
            return Ok(snap);
        }

        let hello_bytes = postcard::to_allocvec(&pending.server_hello)
            .map_err(|e| format!("encode server hello: {e}"))?;
        let answer_sdp = pending.answer_sdp;

        pending
            .transport
            .install_session_cipher(SessionCipher::new_responder(&pending.session_keys))
            .await;

        let now = now_ms();
        let monitors = enumerate_monitors();
        let selected_monitor_id = monitors.first().map(|m| m.id).unwrap_or(0);
        let session_id = format!("sess-{now}");

        let guard = SessionGuard::new(
            pending.peer_identity.device_id,
            true,
            granted_permissions,
            now.saturating_add(4 * 3_600_000),
        );

        let inbound_rx = pending
            .inbound_rx
            .take()
            .ok_or_else(|| "missing inbound rx".to_string())?;
        let candidates_rx = pending
            .candidates_rx
            .take()
            .ok_or_else(|| "missing candidate rx".to_string())?;

        let stop_flag = Arc::new(AtomicBool::new(false));
        let mon_atomic = Arc::new(std::sync::atomic::AtomicU32::new(selected_monitor_id));
        let audio_muted = Arc::new(AtomicBool::new(false));
        let seq_counter = Arc::new(AtomicU64::new(1));

        let (app_handle, settings_clone) = {
            let mut g = self.inner.write().await;
            let ctrl = ActiveSessionController {
                session_id: session_id.clone(),
                role: "host".into(),
                peer_device_id: pending.peer_identity.device_id,
                peer_name: pending.peer_name.clone(),
                sas_code: pending.sas_code.clone(),
                state: "Connecting P2P".into(),
                transport_label: pending.route_hint.clone(),
                relayed: false,
                rtt_ms: 0,
                packet_loss_ppm: 0,
                bitrate_kbps: 0,
                started_at_ms: now,
                guard,
                transport: Arc::clone(&pending.transport),
                signal: Arc::clone(&pending.signal),
                monitors: monitors.clone(),
                selected_monitor_id: Arc::clone(&mon_atomic),
                quality_preset: g.settings.default_quality.clone(),
                audio_muted: Arc::clone(&audio_muted),
                stop_flag: Arc::clone(&stop_flag),
                seq_counter: Arc::clone(&seq_counter),
                encoder_label: "Media Foundation H.264 / LZ4".into(),
                file_manager: Arc::new(Mutex::new(FileTransferManager::new(PathBuf::from(
                    &g.settings.download_dir,
                )))),
                transfers_cache: Arc::new(std::sync::Mutex::new(Vec::new())),
            };
            g.active_session = Some(ctrl);
            (g.app_handle.clone(), g.settings.clone())
        };

        pending.signal.send(SignalingPayload::SdpAnswer {
            sdp: answer_sdp,
            hello_bytes,
        })?;

        self.spawn_ice_candidate_forwarder(
            candidates_rx,
            Arc::clone(&pending.signal),
            Arc::clone(&stop_flag),
        );
        self.spawn_host_session_loops(
            pending.transport,
            inbound_rx,
            stop_flag,
            mon_atomic,
            audio_muted,
            seq_counter,
            settings_clone,
            app_handle,
        );

        let g = self.inner.read().await;
        let snap = build_snapshot(&g);
        emit_snapshot(&g, &snap);
        Ok(snap)
    }

    pub async fn emergency_disconnect(&self) -> Result<DashboardSnapshot, String> {
        let session = {
            let mut g = self.inner.write().await;
            g.pending_outgoing = None;
            g.active_session.take()
        };
        if let Some(mut sess) = session {
            sess.guard.emergency_disconnect();
            sess.stop_flag.store(true, Ordering::Relaxed);
            let _ = sess
                .transport
                .send_encrypted(&WireEnvelope::new(
                    sess.next_seq(),
                    WireMessage::Control(SessionControl::Terminate {
                        reason: "Emergency disconnect triggered".into(),
                        emergency: true,
                    }),
                ))
                .await;
            let _ = sess.signal.send(SignalingPayload::Hangup {
                reason: "Emergency disconnect".into(),
            });
            let _ = sess.transport.close().await;

            let mut g = self.inner.write().await;
            let ended_at = now_ms();
            g.device_store.record_session(RecentSessionEntry {
                session_id: sess.session_id,
                peer_device_id: sess.peer_device_id,
                peer_name: sess.peer_name,
                direction: if sess.role == "host" {
                    SessionDirection::Incoming
                } else {
                    SessionDirection::Outgoing
                },
                transport_summary: sess.transport_label,
                started_at_ms: sess.started_at_ms,
                ended_at_ms: ended_at,
                succeeded: true,
            });
            let _ = save_device_store(&app_data_dir(), &g.device_store);
        }
        let _ = std::fs::remove_dir_all(app_data_dir().join("staging"));
        let g = self.inner.read().await;
        let snap = build_snapshot(&g);
        emit_snapshot(&g, &snap);
        Ok(snap)
    }

    pub async fn update_session_permissions(
        &self,
        permissions: SessionPermissions,
    ) -> Result<DashboardSnapshot, String> {
        let env_and_transport = {
            let mut g = self.inner.write().await;
            if let Some(sess) = g.active_session.as_mut() {
                sess.guard.update_permissions(permissions);
                let seq = sess.next_seq();
                Some((
                    Arc::clone(&sess.transport),
                    WireEnvelope::new(
                        seq,
                        WireMessage::Control(SessionControl::PermissionUpdate(permissions)),
                    ),
                ))
            } else {
                None
            }
        };
        if let Some((transport, env)) = env_and_transport {
            let _ = transport.send_encrypted(&env).await;
        }
        let g = self.inner.read().await;
        let snap = build_snapshot(&g);
        emit_snapshot(&g, &snap);
        Ok(snap)
    }

    pub async fn select_monitor(&self, monitor_id: u32) -> Result<DashboardSnapshot, String> {
        let mut g = self.inner.write().await;
        if let Some(sess) = g.active_session.as_mut() {
            if sess.role == "host" {
                sess.selected_monitor_id
                    .store(monitor_id, Ordering::Relaxed);
            } else {
                let seq = sess.next_seq();
                let transport = Arc::clone(&sess.transport);
                tokio::spawn(async move {
                    let _ = transport
                        .send_encrypted(&WireEnvelope::new(
                            seq,
                            WireMessage::MediaControl(MediaControl::SelectMonitor { monitor_id }),
                        ))
                        .await;
                });
            }
        }
        let snap = build_snapshot(&g);
        emit_snapshot(&g, &snap);
        Ok(snap)
    }

    pub async fn set_quality_preset(&self, preset: String) -> Result<DashboardSnapshot, String> {
        let parsed = match preset.as_str() {
            "High1080p60" => QualityPreset::High1080p60,
            "Balanced720p30" => QualityPreset::Balanced720p30,
            "LowBandwidth540p20" => QualityPreset::LowBandwidth540p20,
            _ => QualityPreset::Auto,
        };
        let mut g = self.inner.write().await;
        if let Some(sess) = g.active_session.as_mut() {
            sess.quality_preset = preset;
            let cfg = VideoStreamConfig::from_preset(
                parsed,
                sess.selected_monitor_id.load(Ordering::Relaxed),
            );
            let seq = sess.next_seq();
            let transport = Arc::clone(&sess.transport);
            tokio::spawn(async move {
                let _ = transport
                    .send_encrypted(&WireEnvelope::new(
                        seq,
                        WireMessage::MediaControl(MediaControl::SetStreamConfig {
                            max_width: cfg.max_width,
                            max_height: cfg.max_height,
                            target_fps: cfg.target_fps,
                            bitrate_kbps: cfg.bitrate_kbps,
                        }),
                    ))
                    .await;
            });
        }
        let snap = build_snapshot(&g);
        Ok(snap)
    }

    pub async fn set_audio_muted(&self, muted: bool) -> Result<DashboardSnapshot, String> {
        let mut g = self.inner.write().await;
        if let Some(sess) = g.active_session.as_mut() {
            sess.audio_muted.store(muted, Ordering::Relaxed);
            let seq = sess.next_seq();
            let transport = Arc::clone(&sess.transport);
            tokio::spawn(async move {
                let _ = transport
                    .send_encrypted(&WireEnvelope::new(
                        seq,
                        WireMessage::MediaControl(MediaControl::SetAudioMuted(muted)),
                    ))
                    .await;
            });
        }
        Ok(build_snapshot(&g))
    }

    pub async fn send_viewer_input(&self, event: InputEvent) -> Result<(), String> {
        let (transport, seq) = {
            let g = self.inner.read().await;
            let sess = g
                .active_session
                .as_ref()
                .ok_or_else(|| "No active remote session".to_string())?;
            if sess.role != "viewer" {
                return Err("Only viewer sends input events".into());
            }
            (Arc::clone(&sess.transport), sess.next_seq())
        };
        transport
            .send_encrypted(&WireEnvelope::new(seq, WireMessage::Input(event)))
            .await
            .map_err(|e| format!("send input failed: {e}"))
    }

    pub async fn send_clipboard_text(&self, text: String) -> Result<(), String> {
        let (transport, seq, allowed) = {
            let g = self.inner.read().await;
            let sess = g
                .active_session
                .as_ref()
                .ok_or_else(|| "No active remote session".to_string())?;
            (
                Arc::clone(&sess.transport),
                sess.next_seq(),
                sess.guard.permissions.clipboard_sync,
            )
        };
        if !allowed {
            return Err("Clipboard sharing permission is not granted in this session".into());
        }
        transport
            .send_encrypted(&WireEnvelope::new(
                seq,
                WireMessage::Clipboard(ClipboardMessage::TextUtf8 {
                    text,
                    timestamp_ms: now_ms(),
                }),
            ))
            .await
            .map_err(|e| format!("clipboard send failed: {e}"))
    }

    pub async fn sync_local_clipboard(&self) -> Result<Option<String>, String> {
        let perms = {
            let g = self.inner.read().await;
            g.active_session
                .as_ref()
                .map(|s| s.guard.permissions)
                .unwrap_or_else(SessionPermissions::full_control)
        };
        let text = read_clipboard_text(&perms)?;
        if let Some(t) = text.clone() {
            if self.inner.read().await.active_session.is_some() {
                self.send_clipboard_text(t).await?;
            }
        }
        Ok(text)
    }

    pub async fn send_file_path(
        &self,
        source_path: String,
        relative_path: Option<String>,
    ) -> Result<DashboardSnapshot, String> {
        let src = PathBuf::from(source_path.trim());
        let rel = relative_path.unwrap_or_else(|| {
            src.file_name()
                .map(|n| n.to_string_lossy().to_string())
                .unwrap_or_else(|| "file.bin".into())
        });
        self.send_file_internal(&src, rel).await?;
        let g = self.inner.read().await;
        let snap = build_snapshot(&g);
        emit_snapshot(&g, &snap);
        Ok(snap)
    }

    pub async fn send_folder_path(&self, folder_path: String) -> Result<DashboardSnapshot, String> {
        let entries = collect_folder_entries(Path::new(folder_path.trim()))
            .map_err(|e| format!("Collect folder failed: {e}"))?;
        for entry in entries {
            self.send_file_internal(&entry.absolute_path, entry.relative_posix_path)
                .await?;
        }
        let g = self.inner.read().await;
        let snap = build_snapshot(&g);
        emit_snapshot(&g, &snap);
        Ok(snap)
    }

    pub async fn send_staged_file(
        &self,
        relative_path: String,
        bytes_b64: String,
    ) -> Result<DashboardSnapshot, String> {
        let bytes = B64
            .decode(bytes_b64.as_bytes())
            .map_err(|e| format!("Invalid staged file base64: {e}"))?;
        let staging_dir = app_data_dir().join("staging").join(now_ms().to_string());
        let staged_path = resolve_confined_path(&staging_dir, &relative_path)
            .map_err(|e| format!("Invalid staged filename: {e}"))?;
        if let Some(parent) = staged_path.parent() {
            std::fs::create_dir_all(parent).map_err(|e| format!("Create staging dir: {e}"))?;
        }
        std::fs::write(&staged_path, &bytes).map_err(|e| format!("Write staged file: {e}"))?;
        self.send_file_internal(&staged_path, relative_path).await?;
        let g = self.inner.read().await;
        let snap = build_snapshot(&g);
        emit_snapshot(&g, &snap);
        Ok(snap)
    }

    async fn send_file_internal(
        &self,
        abs_path: &Path,
        relative_path: String,
    ) -> Result<(), String> {
        let (transport, seq, perms, fm, tcache) = self.active_transfer_handles().await?;
        let offer = {
            let mut lock = fm.lock().await;
            let (_, msg) = lock
                .prepare_send(abs_path, relative_path, &perms)
                .map_err(|e| format!("Prepare file offer failed: {e}"))?;
            if let Ok(mut c) = tcache.lock() {
                *c = lock.progress_list();
            }
            msg
        };
        transport
            .send_encrypted(&WireEnvelope::new(seq, WireMessage::FileTransfer(offer)))
            .await
            .map_err(|e| format!("Send file offer failed: {e}"))
    }

    pub async fn pause_file_transfer(&self, transfer_id: u64) -> Result<DashboardSnapshot, String> {
        let (transport, seq, _perms, fm, tcache) = self.active_transfer_handles().await?;
        let msg = {
            let mut lock = fm.lock().await;
            let msg = lock
                .pause_local(transfer_id)
                .map_err(|e| format!("Pause transfer failed: {e}"))?;
            if let Ok(mut c) = tcache.lock() {
                *c = lock.progress_list();
            }
            msg
        };
        let _ = transport
            .send_encrypted(&WireEnvelope::new(seq, WireMessage::FileTransfer(msg)))
            .await;
        let g = self.inner.read().await;
        let snap = build_snapshot(&g);
        emit_snapshot(&g, &snap);
        Ok(snap)
    }

    pub async fn resume_file_transfer(
        self: &Arc<Self>,
        transfer_id: u64,
    ) -> Result<DashboardSnapshot, String> {
        let (transport, seq_counter, perms, fm, tcache) = {
            let g = self.inner.read().await;
            let sess = g
                .active_session
                .as_ref()
                .ok_or_else(|| "No active remote session".to_string())?;
            (
                Arc::clone(&sess.transport),
                Arc::clone(&sess.seq_counter),
                sess.guard.permissions,
                Arc::clone(&sess.file_manager),
                Arc::clone(&sess.transfers_cache),
            )
        };
        if !perms.file_transfer {
            return Err("File transfer permission is disabled in this session".into());
        }
        let (msg, is_active_outbound) = {
            let mut lock = fm.lock().await;
            let msg = lock
                .resume_local(transfer_id)
                .map_err(|e| format!("Resume transfer failed: {e}"))?;
            let active_out = lock.active_outbound_ids().contains(&transfer_id);
            if let Ok(mut c) = tcache.lock() {
                *c = lock.progress_list();
            }
            (msg, active_out)
        };
        let _ = transport
            .send_encrypted(&WireEnvelope::new(
                seq_counter.fetch_add(1, Ordering::Relaxed),
                WireMessage::FileTransfer(msg),
            ))
            .await;
        if is_active_outbound {
            self.spawn_outbound_transfer_pump(
                Arc::clone(&transport),
                Arc::clone(&seq_counter),
                transfer_id,
            );
        }
        let g = self.inner.read().await;
        let snap = build_snapshot(&g);
        emit_snapshot(&g, &snap);
        Ok(snap)
    }

    pub async fn cancel_file_transfer(
        &self,
        transfer_id: u64,
    ) -> Result<DashboardSnapshot, String> {
        let (transport, seq, _perms, fm, tcache) = self.active_transfer_handles().await?;
        let msg = {
            let mut lock = fm.lock().await;
            let msg = lock
                .cancel_local(transfer_id, "Cancelled by user".into())
                .map_err(|e| format!("Cancel transfer failed: {e}"))?;
            if let Ok(mut c) = tcache.lock() {
                *c = lock.progress_list();
            }
            msg
        };
        let _ = transport
            .send_encrypted(&WireEnvelope::new(seq, WireMessage::FileTransfer(msg)))
            .await;
        let g = self.inner.read().await;
        let snap = build_snapshot(&g);
        emit_snapshot(&g, &snap);
        Ok(snap)
    }

    #[allow(clippy::type_complexity)]
    async fn active_transfer_handles(
        &self,
    ) -> Result<
        (
            Arc<PeerSessionTransport>,
            u64,
            SessionPermissions,
            Arc<Mutex<FileTransferManager>>,
            Arc<std::sync::Mutex<Vec<TransferProgress>>>,
        ),
        String,
    > {
        let g = self.inner.read().await;
        let sess = g
            .active_session
            .as_ref()
            .ok_or_else(|| "No active remote session".to_string())?;
        Ok((
            Arc::clone(&sess.transport),
            sess.next_seq(),
            sess.guard.permissions,
            Arc::clone(&sess.file_manager),
            Arc::clone(&sess.transfers_cache),
        ))
    }

    fn spawn_outbound_transfer_pump(
        self: &Arc<Self>,
        transport: Arc<PeerSessionTransport>,
        seq_counter: Arc<AtomicU64>,
        transfer_id: u64,
    ) {
        let rt = Arc::clone(self);
        tokio::spawn(async move {
            let mut chunks_sent = 0usize;
            loop {
                let (perms, fm, tcache) = {
                    let g = rt.inner.read().await;
                    let Some(sess) = g.active_session.as_ref() else {
                        break;
                    };
                    (
                        sess.guard.permissions,
                        Arc::clone(&sess.file_manager),
                        Arc::clone(&sess.transfers_cache),
                    )
                };
                let next_chunk = {
                    let mut lock = fm.lock().await;
                    let res = lock.next_outbound_chunk(transfer_id, &perms);
                    if let Ok(mut c) = tcache.lock() {
                        *c = lock.progress_list();
                    }
                    res
                };
                match next_chunk {
                    Ok(Some(chunk)) => {
                        let seq = seq_counter.fetch_add(1, Ordering::Relaxed);
                        let env = WireEnvelope::new(seq, WireMessage::FileTransfer(chunk));
                        if transport.send_encrypted(&env).await.is_err() {
                            break;
                        }
                        chunks_sent += 1;
                        if chunks_sent.is_multiple_of(8) {
                            let g = rt.inner.read().await;
                            emit_snapshot(&g, &build_snapshot(&g));
                        }
                        tokio::task::yield_now().await;
                    }
                    _ => break,
                }
            }
            let g = rt.inner.read().await;
            emit_snapshot(&g, &build_snapshot(&g));
        });
    }

    async fn handle_wire_file_transfer(
        self: &Arc<Self>,
        transport: &Arc<PeerSessionTransport>,
        seq_counter: &Arc<AtomicU64>,
        ft: FileTransferMessage,
    ) {
        let (perms, fm, tcache) = {
            let g = self.inner.read().await;
            let Some(sess) = g.active_session.as_ref() else {
                return;
            };
            (
                sess.guard.permissions,
                Arc::clone(&sess.file_manager),
                Arc::clone(&sess.transfers_cache),
            )
        };
        let resume_id = match &ft {
            FileTransferMessage::Accept { transfer_id, .. }
            | FileTransferMessage::Resume { transfer_id, .. } => Some(*transfer_id),
            _ => None,
        };
        let (reply, should_pump) = {
            let mut lock = fm.lock().await;
            let reply = lock.handle_message(ft, &perms);
            let pump = resume_id
                .filter(|id| lock.active_outbound_ids().contains(id))
                .is_some();
            if let Ok(mut c) = tcache.lock() {
                *c = lock.progress_list();
            }
            (reply, pump)
        };
        match reply {
            Ok(Some(resp)) => {
                let _ = transport
                    .send_encrypted(&WireEnvelope::new(
                        seq_counter.fetch_add(1, Ordering::Relaxed),
                        WireMessage::FileTransfer(resp),
                    ))
                    .await;
            }
            Ok(None) => {}
            Err(e) => {
                let mut g = self.inner.write().await;
                g.last_error = Some(format!("File transfer error: {e}"));
                emit_snapshot(&g, &build_snapshot(&g));
                return;
            }
        }
        if let Some(tid) = resume_id.filter(|_| should_pump) {
            self.spawn_outbound_transfer_pump(Arc::clone(transport), Arc::clone(seq_counter), tid);
        }
        let g = self.inner.read().await;
        emit_snapshot(&g, &build_snapshot(&g));
    }

    pub async fn block_device(
        &self,
        device_id_str: String,
        reason: String,
    ) -> Result<DashboardSnapshot, String> {
        let dev = DeviceId::from_canonical_string(&device_id_str)
            .map_err(|e| format!("Invalid DeviceId: {e}"))?;
        let mut g = self.inner.write().await;
        g.device_store.block_device(dev, reason, now_ms());
        save_device_store(&app_data_dir(), &g.device_store)?;
        let snap = build_snapshot(&g);
        emit_snapshot(&g, &snap);
        Ok(snap)
    }

    pub async fn unblock_device(&self, device_id_str: String) -> Result<DashboardSnapshot, String> {
        let dev = DeviceId::from_canonical_string(&device_id_str)
            .map_err(|e| format!("Invalid DeviceId: {e}"))?;
        let mut g = self.inner.write().await;
        g.device_store.unblock_device(&dev);
        save_device_store(&app_data_dir(), &g.device_store)?;
        let snap = build_snapshot(&g);
        emit_snapshot(&g, &snap);
        Ok(snap)
    }

    pub async fn remove_trusted_device(
        &self,
        device_id_str: String,
    ) -> Result<DashboardSnapshot, String> {
        let dev = DeviceId::from_canonical_string(&device_id_str)
            .map_err(|e| format!("Invalid DeviceId: {e}"))?;
        let mut g = self.inner.write().await;
        g.device_store.remove_trusted(&dev);
        save_device_store(&app_data_dir(), &g.device_store)?;
        let snap = build_snapshot(&g);
        emit_snapshot(&g, &snap);
        Ok(snap)
    }

    pub async fn trust_active_peer(&self, nickname: String) -> Result<DashboardSnapshot, String> {
        let mut g = self.inner.write().await;
        let active = g
            .active_session
            .as_ref()
            .map(|s| (s.peer_device_id, s.peer_name.clone()));
        if let Some((dev_id, peer_name)) = active {
            if let Some(peer) = g.nearby_peers.get(&dev_id).cloned() {
                let pub_id =
                    PublicIdentity::new(peer.announcement.public_key, peer.announcement.epoch)
                        .map_err(|e| format!("Invalid identity: {e}"))?;
                let _ = g.device_store.trust_device(TrustedDevice {
                    identity: pub_id,
                    nickname: if nickname.trim().is_empty() {
                        peer_name
                    } else {
                        nickname
                    },
                    platform: peer.announcement.platform,
                    sas_verified: true,
                    allow_unattended: false,
                    added_at_ms: now_ms(),
                });
                save_device_store(&app_data_dir(), &g.device_store)?;
            }
        }
        Ok(build_snapshot(&g))
    }

    async fn spawn_lan_listener(self: &Arc<Self>) {
        let listener = match TcpListener::bind("0.0.0.0:21119").await {
            Ok(l) => l,
            Err(_) => match TcpListener::bind("0.0.0.0:0").await {
                Ok(l) => l,
                Err(_) => return,
            },
        };
        let port = listener.local_addr().ok().map(|a| a.port());
        self.inner.write().await.local_lan_port = port;

        let rt = Arc::clone(self);
        tokio::spawn(async move {
            loop {
                let Ok((stream, _addr)) = listener.accept().await else {
                    continue;
                };
                let rt_conn = Arc::clone(&rt);
                tokio::spawn(async move {
                    let Ok(ws) = accept_async(stream).await else {
                        return;
                    };
                    let (mut ws_tx, mut ws_rx) = ws.split();
                    let (out_tx, mut out_rx) = mpsc::unbounded_channel::<SignalingPayload>();
                    let own_id = rt_conn.inner.read().await.identity.device_id();

                    tokio::spawn(async move {
                        while let Some(payload) = out_rx.recv().await {
                            let msg = LanWireMessage {
                                from_device_id: own_id,
                                payload,
                            };
                            if let Ok(json) = serde_json::to_string(&msg) {
                                if ws_tx.send(WsMessage::Text(json.into())).await.is_err() {
                                    break;
                                }
                            }
                        }
                    });

                    while let Some(Ok(frame)) = ws_rx.next().await {
                        if let WsMessage::Text(txt) = frame {
                            if let Ok(parsed) = serde_json::from_str::<LanWireMessage>(txt.as_str())
                            {
                                let sender = Arc::new(SignalSender::Lan(out_tx.clone()));
                                rt_conn
                                    .handle_signaling_payload(
                                        parsed.from_device_id,
                                        parsed.payload,
                                        sender,
                                    )
                                    .await;
                            }
                        }
                    }
                });
            }
        });
    }

    async fn connect_lan_peer_ws(
        self: &Arc<Self>,
        peer_id: DeviceId,
        addr: &str,
    ) -> Result<Arc<SignalSender>, String> {
        let url = format!("ws://{addr}");
        let (ws, _) = connect_async(&url)
            .await
            .map_err(|e| format!("Direct LAN signaling connect to {url} failed: {e}"))?;
        let (mut ws_tx, mut ws_rx) = ws.split();
        let (out_tx, mut out_rx) = mpsc::unbounded_channel::<SignalingPayload>();
        let own_id = self.inner.read().await.identity.device_id();

        tokio::spawn(async move {
            while let Some(payload) = out_rx.recv().await {
                let msg = LanWireMessage {
                    from_device_id: own_id,
                    payload,
                };
                if let Ok(json) = serde_json::to_string(&msg) {
                    if ws_tx.send(WsMessage::Text(json.into())).await.is_err() {
                        break;
                    }
                }
            }
        });

        let rt = Arc::clone(self);
        let sender = Arc::new(SignalSender::Lan(out_tx.clone()));
        let sender_loop = Arc::clone(&sender);
        tokio::spawn(async move {
            while let Some(Ok(frame)) = ws_rx.next().await {
                if let WsMessage::Text(txt) = frame {
                    if let Ok(parsed) = serde_json::from_str::<LanWireMessage>(txt.as_str()) {
                        rt.handle_signaling_payload(
                            parsed.from_device_id,
                            parsed.payload,
                            Arc::clone(&sender_loop),
                        )
                        .await;
                    }
                }
            }
        });

        let _ = peer_id;
        Ok(sender)
    }

    fn spawn_mdns_browser(self: &Arc<Self>) {
        let Ok(svc) = MdnsDiscoveryService::new() else {
            return;
        };
        let Ok(rx) = svc.browse() else {
            return;
        };
        let rt = Arc::clone(self);
        tokio::spawn(async move {
            {
                let mut g = rt.inner.write().await;
                if g.mdns_service.is_none() {
                    g.mdns_service = Some(svc);
                }
            }
            loop {
                tokio::time::sleep(Duration::from_millis(600)).await;
                let mut g = rt.inner.write().await;
                if !g.settings.enable_mdns {
                    continue;
                }
                let now = now_ms();
                let own_id = g.identity.device_id();
                let mut updated = false;
                while let Some(peer) = MdnsDiscoveryService::poll_resolved(&rx, &g.revocations, now)
                {
                    if peer.announcement.device_id != own_id {
                        g.nearby_peers.insert(peer.announcement.device_id, peer);
                        updated = true;
                    }
                }
                g.nearby_peers
                    .retain(|_, p| !p.announcement.is_expired(now));
                if updated {
                    let snap = build_snapshot(&g);
                    emit_snapshot(&g, &snap);
                }
            }
        });
    }

    async fn refresh_discovery_registration(&self) {
        let now = now_ms();
        let (ann, profiles, port, enable_mdns) = {
            let g = self.inner.read().await;
            if !g.hosting_active {
                return;
            }
            let port = g.local_lan_port.unwrap_or(21119);
            let direct_addrs = local_ipv4_addrs(port);
            let sig_url = if g.settings.signaling_url.trim().is_empty() {
                None
            } else {
                Some(g.settings.signaling_url.clone())
            };
            let Ok(ann) = PeerAnnouncement::create_signed(
                &g.identity,
                &g.settings.device_name,
                local_platform(),
                direct_addrs,
                sig_url,
                None,
                now,
                DEFAULT_RECORD_TTL_MS,
            ) else {
                return;
            };
            (
                ann,
                g.settings.discovery_servers.clone(),
                port,
                g.settings.enable_mdns,
            )
        };

        if enable_mdns {
            let mut g = self.inner.write().await;
            if let Some(svc) = g.mdns_service.as_ref() {
                if let Ok(fullname) = svc.advertise(&ann, port) {
                    g.mdns_fullname = Some(fullname);
                }
            }
        }

        let identity = clone_identity(&self.inner.read().await.identity);
        for profile in profiles {
            if let Ok(client) = SelfHostedDiscoveryClient::new(&profile) {
                let _ = client.register(&identity, ann.clone(), now).await;
            }
        }
    }

    async fn ensure_remote_signaling_connected(self: &Arc<Self>) {
        let profile = {
            let g = self.inner.read().await;
            if g.settings.signaling_url.trim().is_empty() {
                return;
            }
            SignalingProfile {
                name: "Primary".into(),
                ws_url: g.settings.signaling_url.clone(),
                community_access_token: None,
            }
        };
        let _ = self.ensure_remote_signaling_with_profile(&profile).await;
    }

    async fn ensure_remote_signaling_with_profile(
        self: &Arc<Self>,
        profile: &SignalingProfile,
    ) -> Result<(), String> {
        let identity = {
            let g = self.inner.read().await;
            if g.signaling_client.is_some() {
                return Ok(());
            }
            clone_identity(&g.identity)
        };
        let mut client = SignalingClient::connect(profile, &identity)
            .await
            .map_err(|e| format!("Signaling connect failed: {e}"))?;
        let mut events_rx = client.take_events_rx();
        let client_arc = Arc::new(client);
        self.inner.write().await.signaling_client = Some(Arc::clone(&client_arc));

        let rt = Arc::clone(self);
        tokio::spawn(async move {
            while let Some(ev) = events_rx.recv().await {
                match ev {
                    SignalingEvent::Deliver {
                        from_device_id,
                        payload,
                    } => {
                        let sender = Arc::new(SignalSender::Remote {
                            target: from_device_id,
                            client: Arc::clone(&client_arc),
                        });
                        rt.handle_signaling_payload(from_device_id, payload, sender)
                            .await;
                    }
                    SignalingEvent::Disconnected => {
                        rt.inner.write().await.signaling_client = None;
                        break;
                    }
                    SignalingEvent::ServerError { .. } | SignalingEvent::Pong { .. } => {}
                }
            }
        });

        Ok(())
    }

    async fn resolve_peer(
        &self,
        target_raw: &str,
    ) -> Result<(DeviceId, Vec<String>, Option<String>), String> {
        let trimmed = target_raw.trim();
        let (nearby, servers, identity, revocations) = {
            let g = self.inner.read().await;
            (
                g.nearby_peers.values().cloned().collect::<Vec<_>>(),
                g.settings.discovery_servers.clone(),
                clone_identity(&g.identity),
                RevocationList::new(),
            )
        };

        if let Ok(dev_id) = DeviceId::from_canonical_string(trimmed) {
            if let Some(p) = nearby.iter().find(|p| p.announcement.device_id == dev_id) {
                let addrs = p
                    .resolved_addrs
                    .iter()
                    .map(|a| a.to_string())
                    .chain(p.announcement.direct_addrs.clone())
                    .collect();
                return Ok((dev_id, addrs, p.announcement.signaling_url.clone()));
            }
            for prof in &servers {
                if let Ok(client) = SelfHostedDiscoveryClient::new(prof) {
                    if let Ok(Some(ann)) = client
                        .lookup_device(&identity, &dev_id, &revocations, now_ms())
                        .await
                    {
                        return Ok((ann.device_id, ann.direct_addrs, ann.signaling_url));
                    }
                }
            }
            return Ok((dev_id, Vec::new(), None));
        }

        if let Ok(nid) = NumericConnectionId::parse(trimmed) {
            if let Some(p) = nearby.iter().find(|p| p.announcement.numeric_id == nid) {
                let addrs = p
                    .resolved_addrs
                    .iter()
                    .map(|a| a.to_string())
                    .chain(p.announcement.direct_addrs.clone())
                    .collect();
                return Ok((
                    p.announcement.device_id,
                    addrs,
                    p.announcement.signaling_url.clone(),
                ));
            }
            for prof in &servers {
                if let Ok(client) = SelfHostedDiscoveryClient::new(prof) {
                    if let Ok(list) = client
                        .lookup_numeric(&identity, nid, &revocations, now_ms())
                        .await
                    {
                        if let Some(ann) = list.into_iter().next() {
                            return Ok((ann.device_id, ann.direct_addrs, ann.signaling_url));
                        }
                    }
                }
            }
            return Err(
                "Numeric ID not found on LAN or discovery servers; enter canonical or_ DeviceId."
                    .into(),
            );
        }

        Err("Enter a valid 9-digit Connection ID or canonical Device ID (or_...)".into())
    }

    async fn handle_signaling_payload(
        self: &Arc<Self>,
        from_device_id: DeviceId,
        payload: SignalingPayload,
        signal: Arc<SignalSender>,
    ) {
        match payload {
            SignalingPayload::SdpOffer { sdp, hello_bytes } => {
                self.on_incoming_offer(from_device_id, sdp, hello_bytes, signal)
                    .await;
            }
            SignalingPayload::SdpAnswer { sdp, hello_bytes } => {
                self.on_incoming_answer(from_device_id, sdp, hello_bytes)
                    .await;
            }
            SignalingPayload::IceCandidate {
                candidate,
                sdp_mid,
                sdp_mline_index,
            } => {
                let init = RTCIceCandidateInit {
                    candidate,
                    sdp_mid,
                    sdp_mline_index,
                    username_fragment: None,
                };
                let g = self.inner.read().await;
                if let Some(p) = g
                    .pending_incoming
                    .as_ref()
                    .filter(|p| p.peer_identity.device_id == from_device_id)
                {
                    let _ = p.transport.add_ice_candidate(init).await;
                } else if let Some(p) = g
                    .pending_outgoing
                    .as_ref()
                    .filter(|p| p.peer_device_id == from_device_id)
                {
                    let _ = p.transport.add_ice_candidate(init).await;
                } else if let Some(s) = g
                    .active_session
                    .as_ref()
                    .filter(|s| s.peer_device_id == from_device_id)
                {
                    let _ = s.transport.add_ice_candidate(init).await;
                }
            }
            SignalingPayload::Hangup { reason } => {
                let mut g = self.inner.write().await;
                if g.active_session
                    .as_ref()
                    .is_some_and(|s| s.peer_device_id == from_device_id)
                {
                    if let Some(s) = g.active_session.take() {
                        s.stop_flag.store(true, Ordering::Relaxed);
                        let _ = s.transport.close().await;
                    }
                    g.last_error = Some(format!("Session closed by peer: {reason}"));
                } else if g
                    .pending_outgoing
                    .as_ref()
                    .is_some_and(|p| p.peer_device_id == from_device_id)
                {
                    g.pending_outgoing = None;
                    g.last_error = Some(format!("Connection rejected: {reason}"));
                }
                let snap = build_snapshot(&g);
                emit_snapshot(&g, &snap);
            }
        }
    }

    async fn on_incoming_offer(
        self: &Arc<Self>,
        from_device_id: DeviceId,
        sdp: String,
        hello_bytes: Vec<u8>,
        signal: Arc<SignalSender>,
    ) {
        let now = now_ms();
        let (identity, net_cfg, revocations, peer_name) = {
            let mut g = self.inner.write().await;
            if !g.hosting_active || g.device_store.is_blocked(&from_device_id) {
                let _ = signal.send(SignalingPayload::Hangup {
                    reason: "Host unavailable or blocked".into(),
                });
                return;
            }
            if g.rate_limiter
                .check_allowed(&from_device_id.to_canonical_string(), now)
                .is_err()
            {
                let _ = signal.send(SignalingPayload::Hangup {
                    reason: "Rate limit exceeded".into(),
                });
                return;
            }
            let name = g
                .nearby_peers
                .get(&from_device_id)
                .map(|p| p.announcement.display_name.clone())
                .or_else(|| {
                    g.device_store
                        .get_trusted(&from_device_id)
                        .map(|t| t.nickname.clone())
                })
                .unwrap_or_else(|| from_device_id.short_fingerprint());
            let mut g = self.inner.write().await;
            let is_retry = matches!(
                g.last_offer_from,
                Some((prev, ts)) if prev == from_device_id && now.saturating_sub(ts) < 45_000
            );
            g.last_offer_from = Some((from_device_id, now));
            (
                clone_identity(&g.identity),
                build_network_config(&g.settings),
                g.revocations.clone(),
                name,
                is_retry,
            )
        };

        let Ok(client_hello) = postcard::from_bytes::<HandshakeMessage>(&hello_bytes) else {
            return;
        };
        let stage = negotiate_stage_policy(&net_cfg, is_retry)
            .unwrap_or(ConnectivityStage::DirectFirst);
        let Ok(rtc_cfg) = build_rtc_configuration(&net_cfg, stage) else {
            return;
        };
        let Ok(mut transport) = PeerSessionTransport::new(rtc_cfg, false).await else {
            return;
        };
        let Ok(offer_desc) = RTCSessionDescription::offer(sdp) else {
            return;
        };
        let Ok((answer_desc, own_fp, _remote_fp)) =
            transport.accept_offer_and_create_answer(offer_desc).await
        else {
            return;
        };

        let Ok(accepted) = respond_to_client_hello(
            &identity,
            &client_hello,
            own_fp,
            vec![
                AuthMethod::TemporaryPassword,
                AuthMethod::UnattendedPassword,
            ],
            &revocations,
            now,
        ) else {
            return;
        };

        if accepted.peer_identity.device_id != from_device_id {
            return;
        }
        let inbound_rx = transport.take_inbound_rx();
        let candidates_rx = transport.take_local_candidates_rx();

        let route_hint = match &*signal {
            SignalSender::Lan(_) => "Direct LAN (mDNS)".to_string(),
            SignalSender::Remote { .. } => "Direct P2P via Signaling".to_string(),
        };

        let pending = PendingIncomingOffer {
            request_id: format!("req-{now}"),
            peer_identity: accepted.peer_identity,
            peer_name,
            route_hint,
            sas_code: accepted.session_keys.sas_code.clone(),
            requested_permissions: accepted.requested_permissions,
            transport: Arc::new(transport),
            answer_sdp: answer_desc.sdp,
            server_hello: accepted.server_hello,
            session_keys: accepted.session_keys,
            signal,
            inbound_rx: Some(inbound_rx),
            candidates_rx: Some(candidates_rx),
        };

        let mut g = self.inner.write().await;
        g.pending_incoming = Some(pending);
        let snap = build_snapshot(&g);
        if let Some(app) = &g.app_handle {
            if let Some(inc) = &snap.pending_incoming {
                let _ = app.emit("openremote://incoming", inc);
            }
            let _ = app.emit("openremote://state", &snap);
        }
    }

    async fn on_incoming_answer(
        self: &Arc<Self>,
        from_device_id: DeviceId,
        sdp: String,
        hello_bytes: Vec<u8>,
    ) {
        let mut pending = {
            let mut g = self.inner.write().await;
            let Some(p) = g.pending_outgoing.take() else {
                return;
            };
            if p.peer_device_id != from_device_id {
                g.pending_outgoing = Some(p);
                return;
            }
            p
        };

        let Ok(server_hello) = postcard::from_bytes::<HandshakeMessage>(&hello_bytes) else {
            return;
        };
        let Ok(answer_desc) = RTCSessionDescription::answer(sdp) else {
            return;
        };
        if pending
            .transport
            .set_remote_answer(answer_desc)
            .await
            .is_err()
        {
            return;
        }

        let (own_id, revocations, peer_name) = {
            let g = self.inner.read().await;
            let name = g
                .nearby_peers
                .get(&from_device_id)
                .map(|p| p.announcement.display_name.clone())
                .unwrap_or_else(|| from_device_id.short_fingerprint());
            (g.identity.device_id(), g.revocations.clone(), name)
        };

        let Ok(completed) = pending.handshake_ctx.complete_with_server_hello(
            &server_hello,
            &revocations,
            &own_id,
            now_ms(),
        ) else {
            self.inner.write().await.last_error =
                Some("DTLS/Ed25519 peer identity verification failed".into());
            return;
        };

        pending
            .transport
            .install_session_cipher(SessionCipher::new_initiator(&completed.session_keys))
            .await;

        let stop_flag = Arc::new(AtomicBool::new(false));
        let seq_counter = Arc::new(AtomicU64::new(1));
        let audio_muted = Arc::new(AtomicBool::new(false));
        let inbound_rx = pending.inbound_rx.take().unwrap();
        let candidates_rx = pending.candidates_rx.take().unwrap();

        let (app_handle, settings_preset) = {
            let mut g = self.inner.write().await;
            let preset = g.settings.default_quality.clone();
            g.active_session = Some(ActiveSessionController {
                session_id: format!("sess-{}", now_ms()),
                role: "viewer".into(),
                peer_device_id: from_device_id,
                peer_name,
                sas_code: completed.session_keys.sas_code.clone(),
                state: "Connecting P2P".into(),
                transport_label: "Negotiating Direct ICE".into(),
                relayed: false,
                rtt_ms: 0,
                packet_loss_ppm: 0,
                bitrate_kbps: 0,
                started_at_ms: now_ms(),
                guard: SessionGuard::new(
                    from_device_id,
                    true,
                    pending.requested_permissions,
                    now_ms().saturating_add(4 * 3_600_000),
                ),
                transport: Arc::clone(&pending.transport),
                signal: Arc::clone(&pending.signal),
                monitors: Vec::new(),
                selected_monitor_id: Arc::new(std::sync::atomic::AtomicU32::new(0)),
                quality_preset: preset.clone(),
                audio_muted: Arc::clone(&audio_muted),
                stop_flag: Arc::clone(&stop_flag),
                seq_counter: Arc::clone(&seq_counter),
                encoder_label: "WebCodecs H.264 / LZ4".into(),
                file_manager: Arc::new(Mutex::new(FileTransferManager::new(PathBuf::from(
                    &g.settings.download_dir,
                )))),
                transfers_cache: Arc::new(std::sync::Mutex::new(Vec::new())),
            });
            (g.app_handle.clone(), preset)
        };

        self.spawn_ice_candidate_forwarder(candidates_rx, pending.signal, Arc::clone(&stop_flag));
        self.spawn_viewer_session_loop(
            pending.transport,
            inbound_rx,
            pending.password,
            stop_flag,
            seq_counter,
            settings_preset,
            app_handle,
        );

        let g = self.inner.read().await;
        let snap = build_snapshot(&g);
        emit_snapshot(&g, &snap);
    }

    fn spawn_ice_candidate_forwarder(
        &self,
        mut candidates_rx: mpsc::UnboundedReceiver<RTCIceCandidateInit>,
        signal: Arc<SignalSender>,
        stop_flag: Arc<AtomicBool>,
    ) {
        tokio::spawn(async move {
            while !stop_flag.load(Ordering::Relaxed) {
                let Some(cand) = candidates_rx.recv().await else {
                    break;
                };
                let _ = signal.send(SignalingPayload::IceCandidate {
                    candidate: cand.candidate,
                    sdp_mid: cand.sdp_mid,
                    sdp_mline_index: cand.sdp_mline_index,
                });
            }
        });
    }

    #[allow(clippy::too_many_arguments)]
    fn spawn_host_session_loops(
        self: &Arc<Self>,
        transport: Arc<PeerSessionTransport>,
        mut inbound_rx: mpsc::UnboundedReceiver<WireEnvelope>,
        stop_flag: Arc<AtomicBool>,
        monitor_id_atomic: Arc<std::sync::atomic::AtomicU32>,
        audio_muted: Arc<AtomicBool>,
        seq_counter: Arc<AtomicU64>,
        settings: AppSettings,
        app_handle: Option<AppHandle>,
    ) {
        let rt = Arc::clone(self);
        let t_rx = Arc::clone(&transport);
        let stop_rx = Arc::clone(&stop_flag);
        let mon_ctrl = Arc::clone(&monitor_id_atomic);
        let seq_rx = Arc::clone(&seq_counter);
        let audio_mute_rx = Arc::clone(&audio_muted);
        let rt_media = Arc::clone(self);

        let quality_ctrl = Arc::new(std::sync::Mutex::new(AdaptiveQualityController::new(
            VideoStreamConfig::from_preset(
                QualityPreset::Balanced720p30,
                monitor_id_atomic.load(Ordering::Relaxed),
            ),
            400,
            8_000,
        )));
        let q_ctrl_rx = Arc::clone(&quality_ctrl);

        tokio::spawn(async move {
            wait_dc_open(&t_rx).await;
            {
                let mut g = rt.inner.write().await;
                let relay_label = configured_relay_label(&build_network_config(&g.settings));
                if let Some((kind, _, _)) = t_rx.selected_transport_route(&relay_label).await {
                    let (label, relayed) = format_transport_kind(&kind);
                    if let Some(sess) = g.active_session.as_mut() {
                        sess.state = "Connected".into();
                        sess.transport_label = label;
                        sess.relayed = relayed;
                    }
                } else if let Some(sess) = g.active_session.as_mut() {
                    sess.state = "Connected".into();
                }
            }
            rt.spawn_diagnostics_monitor(
                Arc::clone(&t_rx),
                Arc::clone(&seq_rx),
                Arc::clone(&stop_rx),
                false,
            );
            let _ = t_rx
                .send_encrypted(&WireEnvelope::new(
                    seq_rx.fetch_add(1, Ordering::Relaxed),
                    WireMessage::Handshake(HandshakeMessage::AuthResult(AuthResult {
                        accepted: true,
                        granted_permissions: rt
                            .inner
                            .read()
                            .await
                            .active_session
                            .as_ref()
                            .map(|s| s.guard.permissions)
                            .unwrap_or_else(SessionPermissions::view_only),
                        session_expires_at_ms: now_ms() + 3_600_000,
                        reason: "Host approved session".into(),
                    })),
                ))
                .await;

            // Launch OS capture thread once data channel is open
            let (frame_tx, mut frame_rx) = mpsc::channel::<MediaFrame>(2);
            let stop_cap = Arc::clone(&stop_rx);
            let mon_cap = Arc::clone(&mon_ctrl);
            let q_cap = Arc::clone(&q_ctrl_rx);
            std::thread::spawn(move || {
                let monitors = enumerate_monitors();
                let initial_id = mon_cap.load(Ordering::Relaxed);
                let mut current_id = initial_id;
                let init_mon = monitors
                    .iter()
                    .find(|m| m.id == initial_id)
                    .cloned()
                    .unwrap_or_else(|| monitors[0].clone());
                let mut capturer = crate::capture::WindowsScreenCapturer::new(init_mon.clone());
                let mut encoder = WindowsVideoEncoder::new(
                    init_mon.width as u32,
                    init_mon.height as u32,
                    30,
                    2_500,
                );
                let start_ts = std::time::Instant::now();
                let mut frame_idx = 0u64;

                while !stop_cap.load(Ordering::Relaxed) {
                    let desired_id = mon_cap.load(Ordering::Relaxed);
                    if desired_id != current_id {
                        let list = enumerate_monitors();
                        if let Some(m) = list.into_iter().find(|m| m.id == desired_id) {
                            capturer.select_monitor(m);
                            current_id = desired_id;
                        }
                    }

                    let target_fps = q_cap.lock().map(|q| q.current().target_fps).unwrap_or(30);
                    let interval = Duration::from_millis((1000 / target_fps.max(5) as u64).max(16));
                    let loop_start = std::time::Instant::now();

                    if let Ok(Some(mut cap)) = capturer.capture_next(Duration::from_millis(25)) {
                        if frame_idx == 0 {
                            tracing::info!(
                                capture = cap.backend_name,
                                encoder = encoder.codec_label(),
                                "Windows desktop stream started"
                            );
                        }
                        let force_kf = frame_idx.is_multiple_of(60);
                        let (codec, w, h, kf, data) = encoder.encode_bgra_frame(
                            cap.width,
                            cap.height,
                            &mut cap.bgra,
                            force_kf,
                        );
                        if !data.is_empty() {
                            let msg = MediaFrame::Video {
                                codec,
                                monitor_id: current_id,
                                width: w,
                                height: h,
                                keyframe: kf,
                                timestamp_us: start_ts.elapsed().as_micros() as u64,
                                data,
                            };
                            let _ = frame_tx.try_send(msg);
                            frame_idx += 1;
                        }
                    }

                    let elapsed = loop_start.elapsed();
                    if elapsed < interval {
                        std::thread::sleep(interval - elapsed);
                    }
                }
            });

            // Launch WASAPI loopback audio capture thread when enabled
            if settings.audio_enabled && settings.audio_quality != "Off" {
                let (audio_tx, mut audio_rx) = mpsc::channel::<MediaFrame>(8);
                let stop_aud = Arc::clone(&stop_rx);
                let mute_aud = Arc::clone(&audio_mute_rx);
                let q_mode = AudioQualityMode::from_setting(&settings.audio_quality);
                std::thread::spawn(move || {
                    #[cfg(windows)]
                    if let Ok(wasapi) = crate::audio::WasapiLoopbackCapturer::try_new() {
                        let start_ts = std::time::Instant::now();
                        while !stop_aud.load(Ordering::Relaxed) {
                            if mute_aud.load(Ordering::Relaxed) {
                                std::thread::sleep(Duration::from_millis(50));
                                continue;
                            }
                            if let Ok(Some(pcm)) = wasapi.poll_pcm_i16() {
                                if let Some((codec, data)) =
                                    encode_audio_packet(q_mode, wasapi.channels, &pcm)
                                {
                                    let _ = audio_tx.try_send(MediaFrame::Audio {
                                        codec,
                                        sample_rate: wasapi.sample_rate,
                                        channels: wasapi.channels,
                                        timestamp_us: start_ts.elapsed().as_micros() as u64,
                                        data,
                                    });
                                }
                            }
                            std::thread::sleep(Duration::from_millis(20));
                        }
                    }
                });

                let t_aud = Arc::clone(&t_rx);
                let seq_aud = Arc::clone(&seq_rx);
                let rt_aud = Arc::clone(&rt_media);
                let stop_aud_tx = Arc::clone(&stop_rx);
                tokio::spawn(async move {
                    while !stop_aud_tx.load(Ordering::Relaxed) {
                        let Some(frame) = audio_rx.recv().await else {
                            break;
                        };
                        let allowed = rt_aud
                            .inner
                            .read()
                            .await
                            .active_session
                            .as_ref()
                            .is_some_and(|s| s.guard.permissions.audio_stream);
                        if allowed {
                            let _ = t_aud
                                .send_encrypted(&WireEnvelope::new(
                                    seq_aud.fetch_add(1, Ordering::Relaxed),
                                    WireMessage::MediaFrame(frame),
                                ))
                                .await;
                        }
                    }
                });
            }

            let t_vid = Arc::clone(&t_rx);
            let seq_vid = Arc::clone(&seq_rx);
            let stop_vid = Arc::clone(&stop_rx);
            tokio::spawn(async move {
                while !stop_vid.load(Ordering::Relaxed) {
                    let Some(frame) = frame_rx.recv().await else {
                        break;
                    };
                    let _ = t_vid
                        .send_encrypted(&WireEnvelope::new(
                            seq_vid.fetch_add(1, Ordering::Relaxed),
                            WireMessage::MediaFrame(frame),
                        ))
                        .await;
                }
            });

            {
                let g = rt.inner.read().await;
                emit_snapshot(&g, &build_snapshot(&g));
            }

            while !stop_rx.load(Ordering::Relaxed) {
                let Some(env) = inbound_rx.recv().await else {
                    break;
                };
                match env.payload {
                    WireMessage::Input(ev) => {
                        let perms = rt
                            .inner
                            .read()
                            .await
                            .active_session
                            .as_ref()
                            .map(|s| s.guard.permissions)
                            .unwrap_or_else(SessionPermissions::view_only);
                        let _ = inject_input_event(&ev, &perms);
                    }
                    WireMessage::Clipboard(ClipboardMessage::TextUtf8 { text, .. }) => {
                        let perms = rt
                            .inner
                            .read()
                            .await
                            .active_session
                            .as_ref()
                            .map(|s| s.guard.permissions)
                            .unwrap_or_else(SessionPermissions::view_only);
                        let _ = write_clipboard_text(&text, &perms);
                    }
                    WireMessage::FileTransfer(ft) => {
                        rt.handle_wire_file_transfer(&t_rx, &seq_rx, ft).await;
                    }
                    WireMessage::MediaControl(MediaControl::SelectMonitor { monitor_id }) => {
                        mon_ctrl.store(monitor_id, Ordering::Relaxed);
                    }
                    WireMessage::MediaControl(MediaControl::SetAudioMuted(muted)) => {
                        audio_mute_rx.store(muted, Ordering::Relaxed);
                    }
                    WireMessage::MediaControl(MediaControl::SetStreamConfig {
                        bitrate_kbps,
                        ..
                    }) => {
                        if let Ok(mut q) = q_ctrl_rx.lock() {
                            let _ = q.update_network_metrics(
                                50,
                                if bitrate_kbps < 1200 { 35_000 } else { 0 },
                            );
                        }
                    }
                    WireMessage::Diagnostics(DiagnosticsMessage::Ping { seq, sent_at_ms }) => {
                        let _ = t_rx
                            .send_encrypted(&WireEnvelope::new(
                                seq_rx.fetch_add(1, Ordering::Relaxed),
                                WireMessage::Diagnostics(DiagnosticsMessage::Pong {
                                    seq,
                                    echoed_sent_at_ms: sent_at_ms,
                                }),
                            ))
                            .await;
                    }
                    WireMessage::Handshake(HandshakeMessage::AuthResponse {
                        method,
                        credential,
                    }) => {
                        let valid = match (method, credential) {
                            (
                                AuthMethod::TemporaryPassword,
                                AuthCredential::Password { secret },
                            ) => {
                                let g = rt.inner.read().await;
                                g.temp_password.verify(&secret, now_ms()).unwrap_or(false)
                            }
                            (
                                AuthMethod::UnattendedPassword,
                                AuthCredential::Password { secret },
                            ) => {
                                let g = rt.inner.read().await;
                                g.settings
                                    .unattended_password_hash
                                    .as_deref()
                                    .and_then(|h| PasswordManager::verify_password(&secret, h).ok())
                                    .unwrap_or(false)
                            }
                            _ => false,
                        };
                        if !valid {
                            let peer_key = rt
                                .inner
                                .read()
                                .await
                                .active_session
                                .as_ref()
                                .map(|s| s.peer_device_id.to_canonical_string())
                                .unwrap_or_default();
                            rt.inner
                                .write()
                                .await
                                .rate_limiter
                                .record_failure(&peer_key, now_ms());
                            let _ = rt.emergency_disconnect().await;
                            break;
                        }
                    }
                    WireMessage::Control(SessionControl::Terminate { .. }) => {
                        let _ = rt.emergency_disconnect().await;
                        break;
                    }
                    _ => {}
                }
            }
            let _ = app_handle;
        });
    }

    #[allow(clippy::too_many_arguments)]
    fn spawn_viewer_session_loop(
        self: &Arc<Self>,
        transport: Arc<PeerSessionTransport>,
        mut inbound_rx: mpsc::UnboundedReceiver<WireEnvelope>,
        password: String,
        stop_flag: Arc<AtomicBool>,
        seq_counter: Arc<AtomicU64>,
        _preset: String,
        app_handle: Option<AppHandle>,
    ) {
        let rt = Arc::clone(self);
        tokio::spawn(async move {
            wait_dc_open(&transport).await;
            {
                let mut g = rt.inner.write().await;
                let relay_label = configured_relay_label(&build_network_config(&g.settings));
                if let Some((kind, _, _)) = transport.selected_transport_route(&relay_label).await {
                    let (label, relayed) = format_transport_kind(&kind);
                    if let Some(sess) = g.active_session.as_mut() {
                        sess.state = "Connected".into();
                        sess.transport_label = label;
                        sess.relayed = relayed;
                    }
                } else if let Some(sess) = g.active_session.as_mut() {
                    sess.state = "Connected".into();
                }
            }

            if !password.is_empty() {
                let _ = transport
                    .send_encrypted(&WireEnvelope::new(
                        seq_counter.fetch_add(1, Ordering::Relaxed),
                        WireMessage::Handshake(HandshakeMessage::AuthResponse {
                            method: AuthMethod::TemporaryPassword,
                            credential: AuthCredential::Password { secret: password },
                        }),
                    ))
                    .await;
            }

            rt.spawn_diagnostics_monitor(
                Arc::clone(&transport),
                Arc::clone(&seq_counter),
                Arc::clone(&stop_flag),
                true,
            );

            {
                let g = rt.inner.read().await;
                emit_snapshot(&g, &build_snapshot(&g));
            }

            let mut delta_decoder = RgbaDeltaCodec::new();
            while !stop_flag.load(Ordering::Relaxed) {
                let Some(env) = inbound_rx.recv().await else {
                    break;
                };
                match env.payload {
                    WireMessage::MediaFrame(MediaFrame::Video {
                        codec,
                        monitor_id,
                        width,
                        height,
                        keyframe,
                        timestamp_us,
                        data,
                    }) => {
                        let (codec_str, payload_b64) = match codec {
                            CodecKind::H264 => ("h264".to_string(), B64.encode(&data)),
                            CodecKind::RgbaLz4Tiles => {
                                if let Some(rgba) = delta_decoder.decode_frame(width, height, &data)
                                {
                                    ("rgba".to_string(), B64.encode(&rgba))
                                } else {
                                    continue;
                                }
                            }
                            _ => continue,
                        };
                        if let Some(app) = &app_handle {
                            let _ = app.emit(
                                "openremote://video-frame",
                                VideoFrameEvent {
                                    codec: codec_str,
                                    monitor_id,
                                    width,
                                    height,
                                    keyframe,
                                    timestamp_us,
                                    payload_b64,
                                },
                            );
                        }
                    }
                    WireMessage::MediaFrame(MediaFrame::Audio {
                        codec,
                        sample_rate,
                        channels,
                        data,
                        ..
                    }) => {
                        let pcm_bytes = match codec {
                            CodecKind::ImaAdpcm => {
                                let Some((_ch, samples)) = ImaAdpcmDecoder::decode_packet(&data)
                                else {
                                    continue;
                                };
                                let mut out = Vec::with_capacity(samples.len() * 2);
                                for s in samples {
                                    out.extend_from_slice(&s.to_le_bytes());
                                }
                                out
                            }
                            CodecKind::PcmS16Le => data,
                            _ => continue,
                        };
                        if let Some(app) = &app_handle {
                            let _ = app.emit(
                                "openremote://audio-frame",
                                AudioFrameEvent {
                                    sample_rate,
                                    channels,
                                    pcm_i16_b64: B64.encode(&pcm_bytes),
                                },
                            );
                        }
                    }
                    WireMessage::Control(SessionControl::PermissionUpdate(perms)) => {
                        let mut g = rt.inner.write().await;
                        if let Some(sess) = g.active_session.as_mut() {
                            sess.guard.update_permissions(perms);
                        }
                        emit_snapshot(&g, &build_snapshot(&g));
                    }
                    WireMessage::Handshake(HandshakeMessage::AuthResult(res)) => {
                        let mut g = rt.inner.write().await;
                        if let Some(sess) = g.active_session.as_mut() {
                            sess.guard.update_permissions(res.granted_permissions);
                        }
                        emit_snapshot(&g, &build_snapshot(&g));
                    }
                    WireMessage::Diagnostics(DiagnosticsMessage::Pong {
                        echoed_sent_at_ms,
                        ..
                    }) => {
                        let rtt = now_ms().saturating_sub(echoed_sent_at_ms) as u32;
                        let mut g = rt.inner.write().await;
                        if let Some(sess) = g.active_session.as_mut() {
                            sess.rtt_ms = rtt;
                        }
                        emit_snapshot(&g, &build_snapshot(&g));
                    }
                    WireMessage::Clipboard(ClipboardMessage::TextUtf8 { text, .. }) => {
                        let perms = rt
                            .inner
                            .read()
                            .await
                            .active_session
                            .as_ref()
                            .map(|s| s.guard.permissions)
                            .unwrap_or_else(SessionPermissions::view_only);
                        let _ = write_clipboard_text(&text, &perms);
                    }
                    WireMessage::FileTransfer(ft) => {
                        rt.handle_wire_file_transfer(&transport, &seq_counter, ft)
                            .await;
                    }
                    WireMessage::Control(SessionControl::Terminate { .. }) => {
                        let _ = rt.emergency_disconnect().await;
                        break;
                    }
                    _ => {}
                }
            }
        });
    }

    fn spawn_diagnostics_monitor(
        self: &Arc<Self>,
        transport: Arc<PeerSessionTransport>,
        seq_counter: Arc<AtomicU64>,
        stop_flag: Arc<AtomicBool>,
        send_pings: bool,
    ) {
        let rt = Arc::clone(self);
        tokio::spawn(async move {
            let mut iface_mon = NetworkInterfaceMonitor::new();
            let _ = iface_mon.poll_changed();
            let mut pseq = 1u64;
            while !stop_flag.load(Ordering::Relaxed) {
                tokio::time::sleep(Duration::from_secs(2)).await;
                if stop_flag.load(Ordering::Relaxed) {
                    break;
                }
                if send_pings {
                    let ping = WireEnvelope::new(
                        seq_counter.fetch_add(1, Ordering::Relaxed),
                        WireMessage::Diagnostics(DiagnosticsMessage::Ping {
                            seq: pseq,
                            sent_at_ms: now_ms(),
                        }),
                    );
                    let _ = transport.send_encrypted(&ping).await;
                    pseq += 1;
                }
                let net_changed = iface_mon.poll_changed().is_some();
                let (relay_label, cur_rtt, fallback_bps) = {
                    let g = rt.inner.read().await;
                    let rlabel = configured_relay_label(&build_network_config(&g.settings));
                    let (rtt, bps) = g
                        .active_session
                        .as_ref()
                        .map(|s| (s.rtt_ms, s.bitrate_kbps))
                        .unwrap_or((0, 0));
                    (rlabel, Some(rtt).filter(|v| *v > 0), bps)
                };
                let metrics = transport
                    .collect_diagnostics(&relay_label, cur_rtt, fallback_bps)
                    .await;
                let (label, relayed) = format_transport_kind(&metrics.route);
                let mut g = rt.inner.write().await;
                if let Some(sess) = g.active_session.as_mut() {
                    sess.transport_label = label;
                    sess.relayed = relayed;
                    if metrics.rtt_ms > 0 {
                        sess.rtt_ms = metrics.rtt_ms;
                    }
                    sess.packet_loss_ppm = metrics.packet_loss_ppm;
                    sess.bitrate_kbps = metrics.bitrate_kbps;
                }
                if net_changed {
                    g.last_error = Some(
                        "Local network interface change detected during session."
                            .into(),
                    );
                }
                emit_snapshot(&g, &build_snapshot(&g));
            }
        });
    }
}

fn build_network_config(settings: &AppSettings) -> NetworkConfig {
    NetworkConfig {
        stun_servers: settings.stun_servers.clone(),
        turn_servers: settings.turn_servers.clone(),
        allow_relay_fallback: settings.allow_relay_fallback,
        prefer_ipv6: true,
        direct_attempt_timeout_ms: 8_000,
    }
}

fn format_transport_kind(kind: &TransportKind) -> (String, bool) {
    match kind {
        TransportKind::DirectLan => ("Direct LAN (Local P2P)".into(), false),
        TransportKind::DirectP2p => ("Direct P2P (STUN/UDP)".into(), false),
        TransportKind::Relayed { relay_label } => (format!("Relayed via {relay_label}"), true),
    }
}

fn build_snapshot(g: &RuntimeInner) -> DashboardSnapshot {
    let exe_str = std::env::current_exe()
        .map(|p| p.to_string_lossy().to_string())
        .unwrap_or_else(|_| "openremote-windows.exe".into());

    DashboardSnapshot {
        identity: DeviceIdentityView {
            device_id: g.identity.device_id().to_canonical_string(),
            short_fingerprint: g.identity.device_id().short_fingerprint(),
            numeric_id: g.identity.numeric_id().as_u32(),
            numeric_formatted: g.identity.numeric_id().formatted(),
            epoch: g.identity.epoch(),
            keystore_backend: g.keystore_backend.clone(),
        },
        hosting_active: g.hosting_active,
        local_lan_port: g.local_lan_port,
        temporary_password: g.temp_password_plaintext.clone(),
        temporary_password_expires_ms: g.temp_password_expires_ms,
        nearby_peers: g
            .nearby_peers
            .values()
            .map(|p| NearbyPeerView {
                device_id: p.announcement.device_id.to_canonical_string(),
                numeric_formatted: p.announcement.numeric_id.formatted(),
                display_name: p.announcement.display_name.clone(),
                platform: p.announcement.platform.as_str().to_string(),
                addrs: p.announcement.direct_addrs.clone(),
                signaling_url: p.announcement.signaling_url.clone(),
            })
            .collect(),
        trusted_devices: g
            .device_store
            .trusted_devices()
            .into_iter()
            .map(|t| TrustedDeviceView {
                device_id: t.identity.device_id.to_canonical_string(),
                numeric_formatted: t.identity.numeric_id().formatted(),
                nickname: t.nickname.clone(),
                platform: t.platform.as_str().to_string(),
                sas_verified: t.sas_verified,
                allow_unattended: t.allow_unattended,
            })
            .collect(),
        blocked_devices: g
            .device_store
            .blocked_devices()
            .into_iter()
            .map(|b| BlockedDeviceView {
                device_id: b.device_id.to_canonical_string(),
                reason: b.reason.clone(),
                blocked_at_ms: b.blocked_at_ms,
            })
            .collect(),
        recent_sessions: g
            .device_store
            .recent_sessions(25)
            .iter()
            .map(|r| RecentSessionView {
                session_id: r.session_id.clone(),
                peer_device_id: r.peer_device_id.to_canonical_string(),
                peer_name: r.peer_name.clone(),
                direction: match r.direction {
                    SessionDirection::Outgoing => "Outgoing".into(),
                    SessionDirection::Incoming => "Incoming".into(),
                },
                transport_summary: r.transport_summary.clone(),
                started_at_ms: r.started_at_ms,
                ended_at_ms: r.ended_at_ms,
                succeeded: r.succeeded,
            })
            .collect(),
        monitors: enumerate_monitors(),
        pending_incoming: g.pending_incoming.as_ref().map(|p| PendingIncomingView {
            request_id: p.request_id.clone(),
            peer_device_id: p.peer_identity.device_id.to_canonical_string(),
            peer_numeric: p.peer_identity.numeric_id().formatted(),
            peer_name: p.peer_name.clone(),
            route_hint: p.route_hint.clone(),
            sas_code: p.sas_code.clone(),
            requested_permissions: p.requested_permissions,
        }),
        active_session: g.active_session.as_ref().map(|s| ActiveSessionView {
            session_id: s.session_id.clone(),
            role: s.role.clone(),
            peer_device_id: s.peer_device_id.to_canonical_string(),
            peer_name: s.peer_name.clone(),
            sas_code: s.sas_code.clone(),
            state: s.state.clone(),
            transport_label: s.transport_label.clone(),
            relayed: s.relayed,
            rtt_ms: s.rtt_ms,
            packet_loss_ppm: s.packet_loss_ppm,
            bitrate_kbps: s.bitrate_kbps,
            permissions: s.guard.permissions,
            monitors: s.monitors.clone(),
            selected_monitor_id: s.selected_monitor_id.load(Ordering::Relaxed),
            quality_preset: s.quality_preset.clone(),
            audio_muted: s.audio_muted.load(Ordering::Relaxed),
            encoder_label: s.encoder_label.clone(),
            transfers: s
                .transfers_cache
                .lock()
                .map(|v| v.clone())
                .unwrap_or_default(),
        }),
        settings: g.settings.clone(),
        service_install_command: windows_service_install_command(&exe_str),
        last_error: g.last_error.clone(),
    }
}

fn emit_snapshot(g: &RuntimeInner, snap: &DashboardSnapshot) {
    if let Some(app) = &g.app_handle {
        let _ = app.emit("openremote://state", snap);
    }
}

fn local_ipv4_addrs(port: u16) -> Vec<String> {
    let mut out = Vec::new();
    if let Ok(sock) = std::net::UdpSocket::bind("0.0.0.0:0") {
        if sock.connect("192.0.2.1:80").is_ok() {
            if let Ok(addr) = sock.local_addr() {
                out.push(format!("{}:{port}", addr.ip()));
            }
        }
    }
    if out.is_empty() {
        out.push(format!("127.0.0.1:{port}"));
    }
    out
}

async fn wait_dc_open(transport: &PeerSessionTransport) {
    let mut rx = transport.dc_open_watcher();
    while !*rx.borrow() {
        if rx.changed().await.is_err() {
            break;
        }
    }
}

fn clone_identity(id: &IdentityKeypair) -> IdentityKeypair {
    IdentityKeypair::from_seed(*id.seed_bytes(), id.epoch())
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}
