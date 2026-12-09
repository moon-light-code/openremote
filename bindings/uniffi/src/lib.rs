use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use futures::{SinkExt, StreamExt};
use openremote_discovery::mdns::DiscoveredLanPeer;
use openremote_discovery::{
    DeviceManagementStore, MdnsDiscoveryService, PeerAnnouncement, PlatformKind,
    SelfHostedDiscoveryClient, DEFAULT_RECORD_TTL_MS,
};
use openremote_file_transfer::{FileTransferManager, TransferProgress};
use openremote_identity::{
    load_sealed_envelope, save_sealed_envelope, DeviceId, ExternalHardwareSealer,
    ExternalSealerKeyStore, IdentityError, IdentityKeypair, KeyStore, NumericConnectionId,
    PublicIdentity, RevocationList, RevocationReason, SealingBackend,
};
use openremote_media::{ImaAdpcmDecoder, ImaAdpcmEncoder, RgbaDeltaCodec};
use openremote_networking::{
    build_rtc_configuration, configured_relay_label, negotiate_stage_policy, ConnectivityStage,
    NetworkConfig, NetworkInterfaceMonitor, PeerSessionTransport, TurnServerConfig,
};
use openremote_protocol::{
    AuthCredential, AuthMethod, AuthResult, ClipboardMessage, CodecKind, DiagnosticsMessage,
    FileTransferMessage, HandshakeMessage, InputEvent, MediaFrame, SessionControl,
    SessionPermissions, SignalingPayload, TransportKind, WireEnvelope, WireMessage,
};
use openremote_security::{
    respond_to_client_hello, AuthRateLimiter, HandshakeContext, PasswordManager, RateLimitConfig,
    SessionCipher, SessionGuard, TemporaryPasswordStore,
};
use openremote_signaling::{SignalingClient, SignalingEvent, SignalingProfile};
use serde::{Deserialize, Serialize};
use tokio::net::TcpListener;
use tokio::sync::{mpsc, RwLock};
use tokio_tungstenite::tungstenite::protocol::Message as WsMessage;
use tokio_tungstenite::{accept_async, connect_async};
use webrtc::ice_transport::ice_candidate::RTCIceCandidateInit;
use webrtc::peer_connection::sdp::session_description::RTCSessionDescription;

uniffi::setup_scaffolding!();

#[derive(Debug, thiserror::Error, uniffi::Error)]
pub enum FfiError {
    #[error("{msg}")]
    Message { msg: String },
}

impl FfiError {
    fn msg(s: impl Into<String>) -> Self {
        Self::Message { msg: s.into() }
    }
}

#[derive(Clone, Debug, uniffi::Record)]
pub struct FfiSealedSeed {
    pub ciphertext: Vec<u8>,
    pub nonce: Vec<u8>,
}

#[derive(Clone, Debug, uniffi::Record)]
pub struct FfiIdentitySummary {
    pub device_id: String,
    pub short_fingerprint: String,
    pub numeric_id: u32,
    pub numeric_formatted: String,
    pub epoch: u32,
}

#[uniffi::export(with_foreign)]
pub trait AndroidKeySealer: Send + Sync {
    fn wrap_seed(&self, plaintext: Vec<u8>) -> Result<FfiSealedSeed, FfiError>;
    fn unwrap_seed(&self, ciphertext: Vec<u8>, nonce: Vec<u8>) -> Result<Vec<u8>, FfiError>;
}

#[uniffi::export(with_foreign)]
pub trait AndroidNodeCallbacks: Send + Sync {
    fn on_state_changed(&self, state_json: String);
    fn on_incoming_request(&self, request_json: String);
    fn on_video_frame(
        &self,
        codec: String,
        width: u32,
        height: u32,
        keyframe: bool,
        timestamp_us: u64,
        data: Vec<u8>,
    );
    fn on_audio_frame(&self, sample_rate: u32, channels: u8, pcm_i16_le: Vec<u8>);
    fn on_input_event(&self, input_json: String);
    fn on_clipboard_text(&self, text: String);
}

struct SealerAdapter(Arc<dyn AndroidKeySealer>);

impl ExternalHardwareSealer for SealerAdapter {
    fn wrap(&self, plaintext: &[u8]) -> Result<(Vec<u8>, [u8; 12]), IdentityError> {
        let sealed = self
            .0
            .wrap_seed(plaintext.to_vec())
            .map_err(|e| IdentityError::SealingFailed(e.to_string()))?;
        if sealed.nonce.len() != 12 {
            return Err(IdentityError::SealingFailed(
                "AndroidKeyStore GCM nonce must be 12 bytes".into(),
            ));
        }
        let mut nonce = [0u8; 12];
        nonce.copy_from_slice(&sealed.nonce);
        Ok((sealed.ciphertext, nonce))
    }

    fn unwrap(&self, ciphertext: &[u8], nonce: &[u8; 12]) -> Result<Vec<u8>, IdentityError> {
        self.0
            .unwrap_seed(ciphertext.to_vec(), nonce.to_vec())
            .map_err(|e| IdentityError::UnsealingFailed(e.to_string()))
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AndroidAppSettings {
    pub device_name: String,
    pub enable_mdns: bool,
    pub discovery_url: String,
    pub signaling_url: String,
    pub stun_servers: Vec<String>,
    pub turn_servers: Vec<TurnServerConfig>,
    pub allow_relay_fallback: bool,
    pub unattended_access_enabled: bool,
    pub unattended_password_hash: Option<String>,
    pub audio_enabled: bool,
    #[serde(default)]
    pub download_dir: String,
}

impl Default for AndroidAppSettings {
    fn default() -> Self {
        Self {
            device_name: "Android Device".into(),
            enable_mdns: true,
            discovery_url: String::new(),
            signaling_url: String::new(),
            stun_servers: Vec::new(),
            turn_servers: Vec::new(),
            allow_relay_fallback: false,
            unattended_access_enabled: false,
            unattended_password_hash: None,
            audio_enabled: true,
            download_dir: String::new(),
        }
    }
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
            Self::Lan(tx) => tx.send(payload).map_err(|_| "LAN channel closed".into()),
            Self::Remote { target, client } => client
                .send_payload(*target, payload)
                .map_err(|e| format!("Signaling send: {e}")),
        }
    }
}

struct PendingIncoming {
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

struct OutgoingPending {
    peer_device_id: DeviceId,
    handshake_ctx: HandshakeContext,
    requested_permissions: SessionPermissions,
    password: String,
    transport: Arc<PeerSessionTransport>,
    signal: Arc<SignalSender>,
    inbound_rx: Option<mpsc::UnboundedReceiver<WireEnvelope>>,
    candidates_rx: Option<mpsc::UnboundedReceiver<RTCIceCandidateInit>>,
}

struct ActiveSession {
    role: String,
    peer_device_id: DeviceId,
    peer_name: String,
    sas_code: String,
    transport_label: String,
    relayed: bool,
    rtt_ms: u32,
    packet_loss_ppm: u32,
    bitrate_kbps: u32,
    guard: SessionGuard,
    transport: Arc<PeerSessionTransport>,
    signal: Arc<SignalSender>,
    stop_flag: Arc<AtomicBool>,
    seq_counter: Arc<AtomicU64>,
    file_manager: Arc<tokio::sync::Mutex<FileTransferManager>>,
    transfers_cache: Arc<std::sync::Mutex<Vec<TransferProgress>>>,
}

struct NodeInner {
    data_dir: PathBuf,
    identity: IdentityKeypair,
    sealer: Arc<dyn AndroidKeySealer>,
    callbacks: Arc<dyn AndroidNodeCallbacks>,
    revocations: RevocationList,
    settings: AndroidAppSettings,
    device_store: DeviceManagementStore,
    temp_password: TemporaryPasswordStore,
    temp_password_plaintext: Option<String>,
    nearby_peers: HashMap<DeviceId, DiscoveredLanPeer>,
    rate_limiter: AuthRateLimiter,
    hosting_active: bool,
    local_lan_port: Option<u16>,
    mdns_service: Option<MdnsDiscoveryService>,
    mdns_fullname: Option<String>,
    signaling_client: Option<Arc<SignalingClient>>,
    pending_incoming: Option<PendingIncoming>,
    pending_outgoing: Option<OutgoingPending>,
    active_session: Option<ActiveSession>,
    last_offer_from: Option<(DeviceId, u64)>,
    last_error: Option<String>,
}

#[derive(Serialize)]
struct AndroidSnapshotDto {
    device_id: String,
    short_fingerprint: String,
    numeric_id: u32,
    numeric_formatted: String,
    epoch: u32,
    hosting_active: bool,
    temporary_password: Option<String>,
    nearby_peers: Vec<NearbyDto>,
    pending_incoming: Option<IncomingDto>,
    active_session: Option<SessionDto>,
    settings: AndroidAppSettings,
    last_error: Option<String>,
}

#[derive(Serialize)]
struct NearbyDto {
    device_id: String,
    numeric_formatted: String,
    display_name: String,
    platform: String,
    addr: String,
}

#[derive(Serialize)]
struct IncomingDto {
    request_id: String,
    peer_device_id: String,
    peer_numeric: String,
    peer_name: String,
    route_hint: String,
    sas_code: String,
    requested_permissions: SessionPermissions,
}

#[derive(Serialize)]
struct SessionDto {
    role: String,
    peer_device_id: String,
    peer_name: String,
    sas_code: String,
    transport_label: String,
    relayed: bool,
    rtt_ms: u32,
    packet_loss_ppm: u32,
    bitrate_kbps: u32,
    permissions: SessionPermissions,
    transfers: Vec<TransferProgress>,
}

#[derive(uniffi::Object)]
pub struct OpenRemoteAndroidNode {
    runtime: tokio::runtime::Runtime,
    inner: Arc<RwLock<NodeInner>>,
    frame_seq: Arc<AtomicU64>,
    connect_lock: Mutex<()>,
}

#[uniffi::export]
impl OpenRemoteAndroidNode {
    #[uniffi::constructor]
    pub fn new(
        data_dir: String,
        sealer: Arc<dyn AndroidKeySealer>,
        callbacks: Arc<dyn AndroidNodeCallbacks>,
    ) -> Result<Arc<Self>, FfiError> {
        let dir = PathBuf::from(&data_dir);
        std::fs::create_dir_all(&dir).map_err(|e| FfiError::msg(e.to_string()))?;

        let ks = ExternalSealerKeyStore::new(SealerAdapter(Arc::clone(&sealer)));
        let id_path = dir.join("identity.sealed.json");
        let identity = if id_path.exists() {
            let env = load_sealed_envelope(&id_path).map_err(|e| FfiError::msg(e.to_string()))?;
            if env.backend != SealingBackend::ExternalHardwareWrapped {
                return Err(FfiError::msg("unexpected keystore backend on Android"));
            }
            let seed = ks
                .unseal_seed(&env)
                .map_err(|e| FfiError::msg(e.to_string()))?;
            IdentityKeypair::from_seed(*seed, 0)
        } else {
            let kp = IdentityKeypair::generate();
            let env = ks
                .seal_seed(&kp.seed_bytes())
                .map_err(|e| FfiError::msg(e.to_string()))?;
            save_sealed_envelope(&id_path, &env).map_err(|e| FfiError::msg(e.to_string()))?;
            kp
        };

        let settings = std::fs::read_to_string(dir.join("settings.json"))
            .ok()
            .and_then(|s| serde_json::from_str::<AndroidAppSettings>(&s).ok())
            .unwrap_or_default();
        let device_store =
            DeviceManagementStore::load_from_file(&dir.join("devices.json")).unwrap_or_default();

        let runtime = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .map_err(|e| FfiError::msg(e.to_string()))?;

        let node = Arc::new(Self {
            runtime,
            inner: Arc::new(RwLock::new(NodeInner {
                data_dir: dir,
                identity,
                sealer,
                callbacks,
                revocations: RevocationList::new(),
                settings,
                device_store,
                temp_password: TemporaryPasswordStore::new(),
                temp_password_plaintext: None,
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
            frame_seq: Arc::new(AtomicU64::new(1)),
            connect_lock: Mutex::new(()),
        });

        let inner_bg = Arc::clone(&node.inner);
        node.runtime.spawn(async move {
            Self::start_lan_listener(Arc::clone(&inner_bg)).await;
            Self::start_mdns_browser(inner_bg);
        });

        Ok(node)
    }

    pub fn identity_summary(&self) -> FfiIdentitySummary {
        self.runtime.block_on(async {
            let g = self.inner.read().await;
            FfiIdentitySummary {
                device_id: g.identity.device_id().to_canonical_string(),
                short_fingerprint: g.identity.device_id().short_fingerprint(),
                numeric_id: g.identity.numeric_id().as_u32(),
                numeric_formatted: g.identity.numeric_id().formatted(),
                epoch: g.identity.epoch(),
            }
        })
    }

    pub fn snapshot_json(&self) -> String {
        self.runtime.block_on(async {
            let g = self.inner.read().await;
            snapshot_json_inner(&g)
        })
    }

    pub fn generate_temp_password(&self) -> Result<String, FfiError> {
        self.runtime.block_on(async {
            let mut g = self.inner.write().await;
            let issued = g
                .temp_password
                .issue(30 * 60 * 1000, now_ms())
                .map_err(|e| FfiError::msg(e.to_string()))?;
            let pw = issued.plaintext_once.to_string();
            g.temp_password_plaintext = Some(pw.clone());
            emit_state(&g);
            Ok(pw)
        })
    }

    pub fn rotate_identity(&self) -> Result<FfiIdentitySummary, FfiError> {
        self.runtime.block_on(async {
            let mut g = self.inner.write().await;
            let (next_kp, _rot) = g
                .identity
                .rotate(now_ms())
                .map_err(|e| FfiError::msg(e.to_string()))?;
            let rev = g
                .identity
                .create_revocation(RevocationReason::Rotated, now_ms());
            let _ = g.revocations.verify_and_insert(rev);
            g.identity = next_kp;

            let ks = ExternalSealerKeyStore::new(SealerAdapter(Arc::clone(&g.sealer)));
            let env = ks
                .seal_seed(&g.identity.seed_bytes())
                .map_err(|e| FfiError::msg(e.to_string()))?;
            save_sealed_envelope(&g.data_dir.join("identity.sealed.json"), &env)
                .map_err(|e| FfiError::msg(e.to_string()))?;
            emit_state(&g);
            Ok(FfiIdentitySummary {
                device_id: g.identity.device_id().to_canonical_string(),
                short_fingerprint: g.identity.device_id().short_fingerprint(),
                numeric_id: g.identity.numeric_id().as_u32(),
                numeric_formatted: g.identity.numeric_id().formatted(),
                epoch: g.identity.epoch(),
            })
        })
    }

    pub fn start_hosting(&self) -> Result<(), FfiError> {
        self.runtime.block_on(async {
            let now = now_ms();
            let (ann, disc_url, sig_url, id_clone) = {
                let mut g = self.inner.write().await;
                if g.temp_password_plaintext.is_none() {
                    let issued = g
                        .temp_password
                        .issue(30 * 60 * 1000, now)
                        .map_err(|e| FfiError::msg(e.to_string()))?;
                    g.temp_password_plaintext = Some(issued.plaintext_once.to_string());
                }
                g.hosting_active = true;
                let port = g.local_lan_port.unwrap_or(21119);
                let ann = PeerAnnouncement::create_signed(
                    &g.identity,
                    &g.settings.device_name,
                    PlatformKind::Android,
                    local_ipv4_addrs(port),
                    if g.settings.signaling_url.trim().is_empty() {
                        None
                    } else {
                        Some(g.settings.signaling_url.clone())
                    },
                    None,
                    now,
                    DEFAULT_RECORD_TTL_MS,
                )
                .map_err(|e| FfiError::msg(e.to_string()))?;
                if g.settings.enable_mdns {
                    if let Some(svc) = g.mdns_service.as_ref() {
                        if let Ok(full) = svc.advertise(&ann, port) {
                            g.mdns_fullname = Some(full);
                        }
                    }
                }
                emit_state(&g);
                (
                    ann,
                    g.settings.discovery_url.clone(),
                    g.settings.signaling_url.clone(),
                    clone_identity(&g.identity),
                )
            };

            if !disc_url.trim().is_empty() {
                if let Ok(client) =
                    SelfHostedDiscoveryClient::new(&openremote_discovery::DiscoveryServerProfile {
                        name: "Android Discovery".into(),
                        base_url: disc_url,
                        community_access_token: None,
                    })
                {
                    let _ = client.register(&id_clone, ann, now).await;
                }
            }
            if !sig_url.trim().is_empty() {
                let _ = Self::ensure_signaling_connected(Arc::clone(&self.inner), &sig_url).await;
            }
            Ok(())
        })
    }

    pub fn stop_hosting(&self) {
        self.runtime.block_on(async {
            let mut g = self.inner.write().await;
            g.hosting_active = false;
            g.temp_password.invalidate();
            g.temp_password_plaintext = None;
            let full_opt = g.mdns_fullname.take();
            if let (Some(svc), Some(full)) = (g.mdns_service.as_ref(), full_opt) {
                let _ = svc.unadvertise(&full);
            }
            emit_state(&g);
        });
    }

    pub fn save_settings_json(
        &self,
        settings_json: String,
        new_unattended_password: Option<String>,
    ) -> Result<(), FfiError> {
        let mut parsed: AndroidAppSettings =
            serde_json::from_str(&settings_json).map_err(|e| FfiError::msg(e.to_string()))?;
        self.runtime.block_on(async {
            let mut g = self.inner.write().await;
            parsed.unattended_password_hash = g.settings.unattended_password_hash.clone();
            if let Some(pw) = new_unattended_password
                .as_deref()
                .filter(|s| !s.trim().is_empty())
            {
                if pw.len() < 10 {
                    return Err(FfiError::msg(
                        "Unattended password must be >= 10 characters",
                    ));
                }
                let hashed =
                    PasswordManager::hash_password(pw).map_err(|e| FfiError::msg(e.to_string()))?;
                parsed.unattended_password_hash = Some(hashed);
            }
            if parsed.unattended_access_enabled && parsed.unattended_password_hash.is_none() {
                return Err(FfiError::msg(
                    "Set an unattended password before enabling unattended access",
                ));
            }
            let raw =
                serde_json::to_string_pretty(&parsed).map_err(|e| FfiError::msg(e.to_string()))?;
            std::fs::write(g.data_dir.join("settings.json"), raw)
                .map_err(|e| FfiError::msg(e.to_string()))?;
            g.settings = parsed;
            emit_state(&g);
            Ok(())
        })
    }

    pub fn connect_to_peer(
        &self,
        target_id: String,
        password: String,
        permissions_json: String,
    ) -> Result<(), FfiError> {
        let _guard = self
            .connect_lock
            .lock()
            .map_err(|_| FfiError::msg("lock error"))?;
        let permissions: SessionPermissions =
            serde_json::from_str(&permissions_json).map_err(|e| FfiError::msg(e.to_string()))?;

        self.runtime.block_on(async {
            let (dev_id, lan_addrs, sig_url, identity, net_cfg) = {
                let g = self.inner.read().await;
                let trimmed = target_id.trim();
                let mut found = None;
                if let Ok(d) = DeviceId::from_canonical_string(trimmed) {
                    if let Some(p) = g.nearby_peers.get(&d) {
                        let addrs = p
                            .resolved_addrs
                            .iter()
                            .map(|a| a.to_string())
                            .chain(p.announcement.direct_addrs.clone())
                            .collect();
                        found = Some((d, addrs, p.announcement.signaling_url.clone()));
                    } else {
                        found = Some((d, Vec::new(), None));
                    }
                } else if let Ok(nid) = NumericConnectionId::parse(trimmed) {
                    if let Some(p) = g
                        .nearby_peers
                        .values()
                        .find(|p| p.announcement.numeric_id == nid)
                    {
                        let addrs = p
                            .resolved_addrs
                            .iter()
                            .map(|a| a.to_string())
                            .chain(p.announcement.direct_addrs.clone())
                            .collect();
                        found = Some((
                            p.announcement.device_id,
                            addrs,
                            p.announcement.signaling_url.clone(),
                        ));
                    }
                }
                let Some((d, addrs, peer_sig)) = found else {
                    return Err(FfiError::msg(
                        "Peer ID not found on LAN; enter full or_ DeviceId for signaling",
                    ));
                };
                if g.device_store.is_blocked(&d) {
                    return Err(FfiError::msg("Target device is blocked"));
                }
                let effective_sig = peer_sig.unwrap_or_else(|| g.settings.signaling_url.clone());
                let net_cfg = build_net_cfg(&g.settings);
                (
                    d,
                    addrs,
                    effective_sig,
                    clone_identity(&g.identity),
                    net_cfg,
                )
            };

            let signal = if let Some(addr) = lan_addrs.first() {
                Self::connect_lan_ws(Arc::clone(&self.inner), addr)
                    .await
                    .map_err(FfiError::msg)?
            } else if !sig_url.trim().is_empty() {
                Self::ensure_signaling_connected(Arc::clone(&self.inner), &sig_url)
                    .await
                    .map_err(FfiError::msg)?;
                let client = self
                    .inner
                    .read()
                    .await
                    .signaling_client
                    .clone()
                    .ok_or_else(|| FfiError::msg("Signaling unavailable"))?;
                Arc::new(SignalSender::Remote {
                    target: dev_id,
                    client,
                })
            } else {
                return Err(FfiError::msg("No LAN route or Signaling URL configured"));
            };

            let transport = Self::send_android_offer(
                Arc::clone(&self.inner),
                dev_id,
                permissions,
                password.clone(),
                Arc::clone(&signal),
                &net_cfg,
                clone_identity(&identity),
                ConnectivityStage::DirectFirst,
            )
            .await?;

            let inner_fb = Arc::clone(&self.inner);
            let direct_t = Arc::clone(&transport);
            let sig_fb = Arc::clone(&signal);
            tokio::spawn(async move {
                let timeout = Duration::from_millis(net_cfg.direct_attempt_timeout_ms.max(2_000));
                if direct_t.wait_ready_with_timeout(timeout).await.is_ok() {
                    return;
                }
                let still_waiting = {
                    let g = inner_fb.read().await;
                    let pend_same = g
                        .pending_outgoing
                        .as_ref()
                        .is_some_and(|p| Arc::ptr_eq(&p.transport, &direct_t));
                    let sess_same = g
                        .active_session
                        .as_ref()
                        .is_some_and(|s| Arc::ptr_eq(&s.transport, &direct_t) && s.rtt_ms == 0);
                    pend_same || sess_same
                };
                if !still_waiting {
                    return;
                }
                let _ = direct_t.close().await;
                match negotiate_stage_policy(&net_cfg, true) {
                    Ok(stage) => {
                        {
                            let mut g = inner_fb.write().await;
                            g.pending_outgoing = None;
                            g.active_session = None;
                            g.last_error = Some(
                                "Direct P2P timed out; retrying via your configured TURN relay..."
                                    .into(),
                            );
                            emit_state(&g);
                        }
                        if let Ok(relay_t) = Self::send_android_offer(
                            Arc::clone(&inner_fb),
                            dev_id,
                            permissions,
                            password,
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
                        let mut g = inner_fb.write().await;
                        g.pending_outgoing = None;
                        g.active_session = None;
                        g.last_error = Some(
                            "Direct P2P timed out; enable relay fallback in Settings.".into(),
                        );
                        emit_state(&g);
                    }
                }
            });
            Ok(())
        })
    }

    pub fn respond_incoming(
        &self,
        request_id: String,
        accept: bool,
        permissions_json: String,
    ) -> Result<(), FfiError> {
        let granted: SessionPermissions =
            serde_json::from_str(&permissions_json).map_err(|e| FfiError::msg(e.to_string()))?;

        self.runtime.block_on(async {
            let pending = {
                let mut g = self.inner.write().await;
                let Some(p) = g.pending_incoming.take() else {
                    return Err(FfiError::msg("No pending incoming request"));
                };
                if p.request_id != request_id {
                    g.pending_incoming = Some(p);
                    return Err(FfiError::msg("Request ID mismatch"));
                }
                p
            };

            if !accept {
                let _ = pending.signal.send(SignalingPayload::Hangup {
                    reason: "Android host rejected request".into(),
                });
                let _ = pending.transport.close().await;
                let g = self.inner.read().await;
                emit_state(&g);
                return Ok(());
            }

            let hello_bytes = postcard::to_allocvec(&pending.server_hello)
                .map_err(|e| FfiError::msg(e.to_string()))?;
            pending
                .transport
                .install_session_cipher(SessionCipher::new_responder(&pending.session_keys))
                .await;

            let stop_flag = Arc::new(AtomicBool::new(false));
            let seq_counter = Arc::new(AtomicU64::new(1));
            let now = now_ms();
            let guard = SessionGuard::new(
                pending.peer_identity.device_id,
                true,
                granted,
                now.saturating_add(4 * 3_600_000),
            );

            {
                let mut g = self.inner.write().await;
                g.active_session = Some(ActiveSession {
                    role: "host".into(),
                    peer_device_id: pending.peer_identity.device_id,
                    peer_name: pending.peer_name.clone(),
                    sas_code: pending.sas_code.clone(),
                    transport_label: pending.route_hint.clone(),
                    relayed: false,
                    rtt_ms: 0,
                    packet_loss_ppm: 0,
                    bitrate_kbps: 0,
                    guard,
                    transport: Arc::clone(&pending.transport),
                    signal: Arc::clone(&pending.signal),
                    stop_flag: Arc::clone(&stop_flag),
                    seq_counter: Arc::clone(&seq_counter),
                    file_manager: Arc::new(tokio::sync::Mutex::new(FileTransferManager::new(
                        effective_download_dir(&g),
                    ))),
                    transfers_cache: Arc::new(std::sync::Mutex::new(Vec::new())),
                });
                emit_state(&g);
            }

            pending
                .signal
                .send(SignalingPayload::SdpAnswer {
                    sdp: pending.answer_sdp,
                    hello_bytes,
                })
                .map_err(FfiError::msg)?;

            Self::spawn_candidate_forwarder(
                pending.candidates_rx.unwrap(),
                pending.signal,
                Arc::clone(&stop_flag),
            );
            Self::spawn_session_loop(
                Arc::clone(&self.inner),
                pending.transport,
                pending.inbound_rx.unwrap(),
                String::new(),
                stop_flag,
                seq_counter,
            );
            Ok(())
        })
    }

    pub fn send_h264_frame(
        &self,
        width: u32,
        height: u32,
        keyframe: bool,
        timestamp_us: u64,
        annex_b: Vec<u8>,
    ) -> Result<(), FfiError> {
        self.runtime.block_on(async {
            let (transport, seq) = {
                let g = self.inner.read().await;
                let sess = g
                    .active_session
                    .as_ref()
                    .ok_or_else(|| FfiError::msg("No active session"))?;
                if !sess.guard.permissions.view_screen {
                    return Err(FfiError::msg("Screen sharing permission denied"));
                }
                (
                    Arc::clone(&sess.transport),
                    self.frame_seq.fetch_add(1, Ordering::Relaxed),
                )
            };
            transport
                .send_encrypted(&WireEnvelope::new(
                    seq,
                    WireMessage::MediaFrame(MediaFrame::Video {
                        codec: CodecKind::H264,
                        monitor_id: 0,
                        width,
                        height,
                        keyframe,
                        timestamp_us,
                        data: annex_b,
                    }),
                ))
                .await
                .map_err(|e| FfiError::msg(e.to_string()))
        })
    }

    pub fn send_pcm_audio(
        &self,
        sample_rate: u32,
        channels: u8,
        timestamp_us: u64,
        pcm_i16_le: Vec<u8>,
    ) -> Result<(), FfiError> {
        if pcm_i16_le.len() < 4 {
            return Ok(());
        }
        let samples: Vec<i16> = pcm_i16_le
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| i16::from_le_bytes([c[0], c[1]]))
            .collect();
        if samples.iter().all(|&s| s.abs() < 4) {
            return Ok(());
        }
        let compressed = ImaAdpcmEncoder::encode_packet(channels, &samples);
        if compressed.is_empty() {
            return Ok(());
        }
        self.runtime.block_on(async {
            let (transport, seq, allowed) = {
                let g = self.inner.read().await;
                let Some(sess) = g.active_session.as_ref() else {
                    return Ok(());
                };
                (
                    Arc::clone(&sess.transport),
                    self.frame_seq.fetch_add(1, Ordering::Relaxed),
                    sess.guard.permissions.audio_stream,
                )
            };
            if !allowed {
                return Ok(());
            }
            transport
                .send_encrypted(&WireEnvelope::new(
                    seq,
                    WireMessage::MediaFrame(MediaFrame::Audio {
                        codec: CodecKind::ImaAdpcm,
                        sample_rate,
                        channels,
                        timestamp_us,
                        data: compressed,
                    }),
                ))
                .await
                .map_err(|e| FfiError::msg(e.to_string()))
        })
    }

    pub fn send_input_json(&self, input_json: String) -> Result<(), FfiError> {
        let ev: InputEvent =
            serde_json::from_str(&input_json).map_err(|e| FfiError::msg(e.to_string()))?;
        self.runtime.block_on(async {
            let (transport, seq) = {
                let g = self.inner.read().await;
                let sess = g
                    .active_session
                    .as_ref()
                    .ok_or_else(|| FfiError::msg("No active session"))?;
                (
                    Arc::clone(&sess.transport),
                    sess.seq_counter.fetch_add(1, Ordering::Relaxed),
                )
            };
            transport
                .send_encrypted(&WireEnvelope::new(seq, WireMessage::Input(ev)))
                .await
                .map_err(|e| FfiError::msg(e.to_string()))
        })
    }

    pub fn send_clipboard(&self, text: String) -> Result<(), FfiError> {
        self.runtime.block_on(async {
            let (transport, seq) = {
                let g = self.inner.read().await;
                let sess = g
                    .active_session
                    .as_ref()
                    .ok_or_else(|| FfiError::msg("No active session"))?;
                if !sess.guard.permissions.clipboard_sync {
                    return Err(FfiError::msg("Clipboard permission disabled"));
                }
                (
                    Arc::clone(&sess.transport),
                    sess.seq_counter.fetch_add(1, Ordering::Relaxed),
                )
            };
            transport
                .send_encrypted(&WireEnvelope::new(
                    seq,
                    WireMessage::Clipboard(ClipboardMessage::TextUtf8 {
                        text,
                        timestamp_ms: now_ms(),
                    }),
                ))
                .await
                .map_err(|e| FfiError::msg(e.to_string()))
        })
    }

    pub fn update_permissions(&self, permissions_json: String) -> Result<(), FfiError> {
        let perms: SessionPermissions =
            serde_json::from_str(&permissions_json).map_err(|e| FfiError::msg(e.to_string()))?;
        self.runtime.block_on(async {
            let mut g = self.inner.write().await;
            if let Some(sess) = g.active_session.as_mut() {
                sess.guard.update_permissions(perms);
                let _ = sess
                    .transport
                    .send_encrypted(&WireEnvelope::new(
                        sess.seq_counter.fetch_add(1, Ordering::Relaxed),
                        WireMessage::Control(SessionControl::PermissionUpdate(perms)),
                    ))
                    .await;
            }
            emit_state(&g);
            Ok(())
        })
    }

    pub fn send_file(&self, local_path: String, relative_name: String) -> Result<u64, FfiError> {
        self.runtime.block_on(async {
            let (transport, seq, perms, fm, tcache) = {
                let g = self.inner.read().await;
                let sess = g
                    .active_session
                    .as_ref()
                    .ok_or_else(|| FfiError::msg("No active session"))?;
                (
                    Arc::clone(&sess.transport),
                    sess.seq_counter.fetch_add(1, Ordering::Relaxed),
                    sess.guard.permissions,
                    Arc::clone(&sess.file_manager),
                    Arc::clone(&sess.transfers_cache),
                )
            };
            let (id, offer) = {
                let mut lock = fm.lock().await;
                let pair = lock
                    .prepare_send(PathBuf::from(&local_path).as_path(), relative_name, &perms)
                    .map_err(|e| FfiError::msg(e.to_string()))?;
                if let Ok(mut c) = tcache.lock() {
                    *c = lock.progress_list();
                }
                pair
            };
            transport
                .send_encrypted(&WireEnvelope::new(seq, WireMessage::FileTransfer(offer)))
                .await
                .map_err(|e| FfiError::msg(e.to_string()))?;
            let g = self.inner.read().await;
            emit_state(&g);
            Ok(id)
        })
    }

    pub fn pause_transfer(&self, transfer_id: u64) -> Result<(), FfiError> {
        self.runtime.block_on(async {
            let (transport, seq, fm, tcache) = {
                let g = self.inner.read().await;
                let sess = g
                    .active_session
                    .as_ref()
                    .ok_or_else(|| FfiError::msg("No active session"))?;
                (
                    Arc::clone(&sess.transport),
                    sess.seq_counter.fetch_add(1, Ordering::Relaxed),
                    Arc::clone(&sess.file_manager),
                    Arc::clone(&sess.transfers_cache),
                )
            };
            let msg = {
                let mut lock = fm.lock().await;
                let m = lock
                    .pause_local(transfer_id)
                    .map_err(|e| FfiError::msg(e.to_string()))?;
                if let Ok(mut c) = tcache.lock() {
                    *c = lock.progress_list();
                }
                m
            };
            let _ = transport
                .send_encrypted(&WireEnvelope::new(seq, WireMessage::FileTransfer(msg)))
                .await;
            let g = self.inner.read().await;
            emit_state(&g);
            Ok(())
        })
    }

    pub fn resume_transfer(&self, transfer_id: u64) -> Result<(), FfiError> {
        self.runtime.block_on(async {
            let (transport, seq_counter, perms, fm, tcache) = {
                let g = self.inner.read().await;
                let sess = g
                    .active_session
                    .as_ref()
                    .ok_or_else(|| FfiError::msg("No active session"))?;
                (
                    Arc::clone(&sess.transport),
                    Arc::clone(&sess.seq_counter),
                    sess.guard.permissions,
                    Arc::clone(&sess.file_manager),
                    Arc::clone(&sess.transfers_cache),
                )
            };
            if !perms.file_transfer {
                return Err(FfiError::msg("File transfer permission disabled"));
            }
            let (msg, is_active_outbound) = {
                let mut lock = fm.lock().await;
                let m = lock
                    .resume_local(transfer_id)
                    .map_err(|e| FfiError::msg(e.to_string()))?;
                let active_out = lock.active_outbound_ids().contains(&transfer_id);
                if let Ok(mut c) = tcache.lock() {
                    *c = lock.progress_list();
                }
                (m, active_out)
            };
            let _ = transport
                .send_encrypted(&WireEnvelope::new(
                    seq_counter.fetch_add(1, Ordering::Relaxed),
                    WireMessage::FileTransfer(msg),
                ))
                .await;
            if is_active_outbound {
                Self::spawn_outbound_transfer_pump(
                    Arc::clone(&self.inner),
                    Arc::clone(&transport),
                    Arc::clone(&seq_counter),
                    transfer_id,
                );
            }
            let g = self.inner.read().await;
            emit_state(&g);
            Ok(())
        })
    }

    pub fn cancel_transfer(&self, transfer_id: u64) -> Result<(), FfiError> {
        self.runtime.block_on(async {
            let (transport, seq, fm, tcache) = {
                let g = self.inner.read().await;
                let sess = g
                    .active_session
                    .as_ref()
                    .ok_or_else(|| FfiError::msg("No active session"))?;
                (
                    Arc::clone(&sess.transport),
                    sess.seq_counter.fetch_add(1, Ordering::Relaxed),
                    Arc::clone(&sess.file_manager),
                    Arc::clone(&sess.transfers_cache),
                )
            };
            let msg = {
                let mut lock = fm.lock().await;
                let m = lock
                    .cancel_local(transfer_id, "Cancelled by Android user".into())
                    .map_err(|e| FfiError::msg(e.to_string()))?;
                if let Ok(mut c) = tcache.lock() {
                    *c = lock.progress_list();
                }
                m
            };
            let _ = transport
                .send_encrypted(&WireEnvelope::new(seq, WireMessage::FileTransfer(msg)))
                .await;
            let g = self.inner.read().await;
            emit_state(&g);
            Ok(())
        })
    }

    pub fn emergency_disconnect(&self) {
        self.runtime.block_on(async {
            Self::disconnect_inner(Arc::clone(&self.inner)).await;
        });
    }
}

impl OpenRemoteAndroidNode {
    async fn disconnect_inner(inner: Arc<RwLock<NodeInner>>) {
        let sess = {
            let mut g = inner.write().await;
            g.pending_outgoing = None;
            g.active_session.take()
        };
        if let Some(mut s) = sess {
            s.guard.emergency_disconnect();
            s.stop_flag.store(true, Ordering::Relaxed);
            let _ = s
                .transport
                .send_encrypted(&WireEnvelope::new(
                    s.seq_counter.fetch_add(1, Ordering::Relaxed),
                    WireMessage::Control(SessionControl::Terminate {
                        reason: "Emergency disconnect".into(),
                        emergency: true,
                    }),
                ))
                .await;
            let _ = s.signal.send(SignalingPayload::Hangup {
                reason: "Emergency disconnect".into(),
            });
            let _ = s.transport.close().await;
        }
        let g = inner.read().await;
        emit_state(&g);
    }

    async fn start_lan_listener(inner: Arc<RwLock<NodeInner>>) {
        let listener = match TcpListener::bind("0.0.0.0:21119").await {
            Ok(l) => l,
            Err(_) => match TcpListener::bind("0.0.0.0:0").await {
                Ok(l) => l,
                Err(_) => return,
            },
        };
        inner.write().await.local_lan_port = listener.local_addr().ok().map(|a| a.port());

        loop {
            let Ok((stream, _)) = listener.accept().await else {
                continue;
            };
            let inner_c = Arc::clone(&inner);
            tokio::spawn(async move {
                let Ok(ws) = accept_async(stream).await else {
                    return;
                };
                let (mut ws_tx, mut ws_rx) = ws.split();
                let (out_tx, mut out_rx) = mpsc::unbounded_channel::<SignalingPayload>();
                let own_id = inner_c.read().await.identity.device_id();
                tokio::spawn(async move {
                    while let Some(payload) = out_rx.recv().await {
                        if let Ok(json) = serde_json::to_string(&LanWireMessage {
                            from_device_id: own_id,
                            payload,
                        }) {
                            if ws_tx.send(WsMessage::Text(json.into())).await.is_err() {
                                break;
                            }
                        }
                    }
                });
                while let Some(Ok(frame)) = ws_rx.next().await {
                    if let WsMessage::Text(txt) = frame {
                        if let Ok(parsed) = serde_json::from_str::<LanWireMessage>(txt.as_str()) {
                            let sender = Arc::new(SignalSender::Lan(out_tx.clone()));
                            Self::handle_signal(
                                Arc::clone(&inner_c),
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
    }

    async fn connect_lan_ws(
        inner: Arc<RwLock<NodeInner>>,
        addr: &str,
    ) -> Result<Arc<SignalSender>, String> {
        let url = format!("ws://{addr}");
        let (ws, _) = connect_async(&url)
            .await
            .map_err(|e| format!("Direct LAN connect failed: {e}"))?;
        let (mut ws_tx, mut ws_rx) = ws.split();
        let (out_tx, mut out_rx) = mpsc::unbounded_channel::<SignalingPayload>();
        let own_id = inner.read().await.identity.device_id();
        tokio::spawn(async move {
            while let Some(payload) = out_rx.recv().await {
                if let Ok(json) = serde_json::to_string(&LanWireMessage {
                    from_device_id: own_id,
                    payload,
                }) {
                    if ws_tx.send(WsMessage::Text(json.into())).await.is_err() {
                        break;
                    }
                }
            }
        });
        let sender = Arc::new(SignalSender::Lan(out_tx));
        let sender_c = Arc::clone(&sender);
        tokio::spawn(async move {
            while let Some(Ok(frame)) = ws_rx.next().await {
                if let WsMessage::Text(txt) = frame {
                    if let Ok(parsed) = serde_json::from_str::<LanWireMessage>(txt.as_str()) {
                        Self::handle_signal(
                            Arc::clone(&inner),
                            parsed.from_device_id,
                            parsed.payload,
                            Arc::clone(&sender_c),
                        )
                        .await;
                    }
                }
            }
        });
        Ok(sender)
    }

    async fn ensure_signaling_connected(
        inner: Arc<RwLock<NodeInner>>,
        ws_url: &str,
    ) -> Result<(), String> {
        let identity = {
            let g = inner.read().await;
            if g.signaling_client.is_some() {
                return Ok(());
            }
            clone_identity(&g.identity)
        };
        let mut client = SignalingClient::connect(
            &SignalingProfile {
                name: "Android".into(),
                ws_url: ws_url.to_string(),
                community_access_token: None,
            },
            &identity,
        )
        .await
        .map_err(|e| format!("Signaling failed: {e}"))?;
        let mut rx = client.take_events_rx();
        let arc_c = Arc::new(client);
        inner.write().await.signaling_client = Some(Arc::clone(&arc_c));
        tokio::spawn(async move {
            while let Some(ev) = rx.recv().await {
                match ev {
                    SignalingEvent::Deliver {
                        from_device_id,
                        payload,
                    } => {
                        let sender = Arc::new(SignalSender::Remote {
                            target: from_device_id,
                            client: Arc::clone(&arc_c),
                        });
                        Self::handle_signal(Arc::clone(&inner), from_device_id, payload, sender)
                            .await;
                    }
                    SignalingEvent::Disconnected => {
                        inner.write().await.signaling_client = None;
                        break;
                    }
                    _ => {}
                }
            }
        });
        Ok(())
    }

    fn start_mdns_browser(inner: Arc<RwLock<NodeInner>>) {
        let Ok(svc) = MdnsDiscoveryService::new() else {
            return;
        };
        let Ok(rx) = svc.browse() else {
            return;
        };
        tokio::spawn(async move {
            inner.write().await.mdns_service = Some(svc);
            loop {
                tokio::time::sleep(Duration::from_millis(800)).await;
                let mut g = inner.write().await;
                if !g.settings.enable_mdns {
                    continue;
                }
                let now = now_ms();
                let own_id = g.identity.device_id();
                let mut changed = false;
                while let Some(peer) = MdnsDiscoveryService::poll_resolved(&rx, &g.revocations, now)
                {
                    if peer.announcement.device_id != own_id {
                        g.nearby_peers.insert(peer.announcement.device_id, peer);
                        changed = true;
                    }
                }
                g.nearby_peers
                    .retain(|_, p| !p.announcement.is_expired(now));
                if changed {
                    emit_state(&g);
                }
            }
        });
    }

    async fn handle_signal(
        inner: Arc<RwLock<NodeInner>>,
        from: DeviceId,
        payload: SignalingPayload,
        signal: Arc<SignalSender>,
    ) {
        match payload {
            SignalingPayload::SdpOffer { sdp, hello_bytes } => {
                let now = now_ms();
                let (identity, net_cfg, revocations, peer_name) = {
                    let mut g = inner.write().await;
                    if !g.hosting_active || g.device_store.is_blocked(&from) {
                        let _ = signal.send(SignalingPayload::Hangup {
                            reason: "Host unavailable".into(),
                        });
                        return;
                    }
                    if g.rate_limiter
                        .check_allowed(&from.to_canonical_string(), now)
                        .is_err()
                    {
                        return;
                    }
                    let name = g
                        .nearby_peers
                        .get(&from)
                        .map(|p| p.announcement.display_name.clone())
                        .unwrap_or_else(|| from.short_fingerprint());
                    let mut g = inner.write().await;
                    let is_retry = matches!(
                        g.last_offer_from,
                        Some((prev, ts)) if prev == from && now.saturating_sub(ts) < 45_000
                    );
                    g.last_offer_from = Some((from, now));
                    (
                        clone_identity(&g.identity),
                        build_net_cfg(&g.settings),
                        g.revocations.clone(),
                        name,
                        is_retry,
                    )
                };
                let Ok(hello) = postcard::from_bytes::<HandshakeMessage>(&hello_bytes) else {
                    return;
                };
                let stage = negotiate_stage_policy(&net_cfg, is_retry)
                    .unwrap_or(ConnectivityStage::DirectFirst);
                let Ok(rtc) = build_rtc_configuration(&net_cfg, stage) else {
                    return;
                };
                let Ok(mut transport) = PeerSessionTransport::new(rtc, false).await else {
                    return;
                };
                let Ok(offer_desc) = RTCSessionDescription::offer(sdp) else {
                    return;
                };
                let Ok((answer_desc, own_fp, _)) =
                    transport.accept_offer_and_create_answer(offer_desc).await
                else {
                    return;
                };
                let Ok(accepted) = respond_to_client_hello(
                    &identity,
                    &hello,
                    own_fp,
                    vec![AuthMethod::TemporaryPassword],
                    &revocations,
                    now,
                ) else {
                    return;
                };
                let inbound_rx = transport.take_inbound_rx();
                let candidates_rx = transport.take_local_candidates_rx();
                let route_hint = match &*signal {
                    SignalSender::Lan(_) => "Direct LAN (mDNS)".to_string(),
                    SignalSender::Remote { .. } => "Direct P2P via Signaling".to_string(),
                };
                let mut g = inner.write().await;
                let inc_dto = IncomingDto {
                    request_id: format!("req-{now}"),
                    peer_device_id: accepted.peer_identity.device_id.to_canonical_string(),
                    peer_numeric: accepted.peer_identity.numeric_id().formatted(),
                    peer_name: peer_name.clone(),
                    route_hint: route_hint.clone(),
                    sas_code: accepted.session_keys.sas_code.clone(),
                    requested_permissions: accepted.requested_permissions,
                };
                g.pending_incoming = Some(PendingIncoming {
                    request_id: inc_dto.request_id.clone(),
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
                });
                if let Ok(json) = serde_json::to_string(&inc_dto) {
                    g.callbacks.on_incoming_request(json);
                }
                emit_state(&g);
            }
            SignalingPayload::SdpAnswer { sdp, hello_bytes } => {
                let pending = {
                    let mut g = inner.write().await;
                    let Some(p) = g.pending_outgoing.take() else {
                        return;
                    };
                    if p.peer_device_id != from {
                        g.pending_outgoing = Some(p);
                        return;
                    }
                    p
                };
                let Ok(srv_hello) = postcard::from_bytes::<HandshakeMessage>(&hello_bytes) else {
                    return;
                };
                let Ok(ans) = RTCSessionDescription::answer(sdp) else {
                    return;
                };
                if pending.transport.set_remote_answer(ans).await.is_err() {
                    return;
                }
                let (own_id, revocations, peer_name) = {
                    let g = inner.read().await;
                    let name = g
                        .nearby_peers
                        .get(&from)
                        .map(|p| p.announcement.display_name.clone())
                        .unwrap_or_else(|| from.short_fingerprint());
                    (g.identity.device_id(), g.revocations.clone(), name)
                };
                let Ok(completed) = pending.handshake_ctx.complete_with_server_hello(
                    &srv_hello,
                    &revocations,
                    &own_id,
                    now_ms(),
                ) else {
                    return;
                };
                pending
                    .transport
                    .install_session_cipher(SessionCipher::new_initiator(&completed.session_keys))
                    .await;

                let stop_flag = Arc::new(AtomicBool::new(false));
                let seq_counter = Arc::new(AtomicU64::new(1));
                {
                    let mut g = inner.write().await;
                    g.active_session = Some(ActiveSession {
                        role: "viewer".into(),
                        peer_device_id: from,
                        peer_name,
                        sas_code: completed.session_keys.sas_code,
                        transport_label: "Negotiating Direct P2P".into(),
                        relayed: false,
                        rtt_ms: 0,
                        packet_loss_ppm: 0,
                        bitrate_kbps: 0,
                        guard: SessionGuard::new(
                            from,
                            true,
                            pending.requested_permissions,
                            now_ms() + 4 * 3_600_000,
                        ),
                        transport: Arc::clone(&pending.transport),
                        signal: Arc::clone(&pending.signal),
                        stop_flag: Arc::clone(&stop_flag),
                        seq_counter: Arc::clone(&seq_counter),
                        file_manager: Arc::new(tokio::sync::Mutex::new(FileTransferManager::new(
                            effective_download_dir(&g),
                        ))),
                        transfers_cache: Arc::new(std::sync::Mutex::new(Vec::new())),
                    });
                    emit_state(&g);
                }
                Self::spawn_candidate_forwarder(
                    pending.candidates_rx.unwrap(),
                    pending.signal,
                    Arc::clone(&stop_flag),
                );
                Self::spawn_session_loop(
                    Arc::clone(&inner),
                    pending.transport,
                    pending.inbound_rx.unwrap(),
                    pending.password,
                    stop_flag,
                    seq_counter,
                );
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
                let g = inner.read().await;
                if let Some(p) = g
                    .pending_incoming
                    .as_ref()
                    .filter(|p| p.peer_identity.device_id == from)
                {
                    let _ = p.transport.add_ice_candidate(init).await;
                } else if let Some(p) = g
                    .pending_outgoing
                    .as_ref()
                    .filter(|p| p.peer_device_id == from)
                {
                    let _ = p.transport.add_ice_candidate(init).await;
                } else if let Some(s) = g
                    .active_session
                    .as_ref()
                    .filter(|s| s.peer_device_id == from)
                {
                    let _ = s.transport.add_ice_candidate(init).await;
                }
            }
            SignalingPayload::Hangup { reason } => {
                inner.write().await.last_error = Some(reason);
                Self::disconnect_inner(inner).await;
            }
        }
    }

    fn spawn_candidate_forwarder(
        mut rx: mpsc::UnboundedReceiver<RTCIceCandidateInit>,
        signal: Arc<SignalSender>,
        stop: Arc<AtomicBool>,
    ) {
        tokio::spawn(async move {
            while !stop.load(Ordering::Relaxed) {
                let Some(c) = rx.recv().await else {
                    break;
                };
                let _ = signal.send(SignalingPayload::IceCandidate {
                    candidate: c.candidate,
                    sdp_mid: c.sdp_mid,
                    sdp_mline_index: c.sdp_mline_index,
                });
            }
        });
    }

    fn spawn_session_loop(
        inner: Arc<RwLock<NodeInner>>,
        transport: Arc<PeerSessionTransport>,
        mut inbound_rx: mpsc::UnboundedReceiver<WireEnvelope>,
        password: String,
        stop_flag: Arc<AtomicBool>,
        seq_counter: Arc<AtomicU64>,
    ) {
        tokio::spawn(async move {
            wait_dc_open(&transport).await;
            {
                let mut g = inner.write().await;
                let perms = g
                    .active_session
                    .as_ref()
                    .map(|s| s.guard.permissions)
                    .unwrap_or_else(SessionPermissions::view_only);
                let is_host = g.active_session.as_ref().is_some_and(|s| s.role == "host");
                let relay_label = configured_relay_label(&build_net_cfg(&g.settings));
                if let Some((kind, _, _)) = transport.selected_transport_route(&relay_label).await {
                    let (label, relayed) = match kind {
                        TransportKind::DirectLan => ("Direct LAN".into(), false),
                        TransportKind::DirectP2p => ("Direct P2P".into(), false),
                        TransportKind::Relayed { relay_label } => {
                            (format!("Relayed via {relay_label}"), true)
                        }
                    };
                    if let Some(sess) = g.active_session.as_mut() {
                        sess.transport_label = label;
                        sess.relayed = relayed;
                    }
                }
                emit_state(&g);
                drop(g);
                if is_host {
                    let _ = transport
                        .send_encrypted(&WireEnvelope::new(
                            seq_counter.fetch_add(1, Ordering::Relaxed),
                            WireMessage::Handshake(HandshakeMessage::AuthResult(AuthResult {
                                accepted: true,
                                granted_permissions: perms,
                                session_expires_at_ms: now_ms() + 3_600_000,
                                reason: "Host approved".into(),
                            })),
                        ))
                        .await;
                } else if !password.is_empty() {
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
                Self::spawn_diagnostics_monitor(
                    Arc::clone(&inner),
                    Arc::clone(&transport),
                    Arc::clone(&seq_counter),
                    Arc::clone(&stop_flag),
                    !is_host,
                );
            }

            let mut delta_decoder = RgbaDeltaCodec::new();
            while !stop_flag.load(Ordering::Relaxed) {
                let Some(env) = inbound_rx.recv().await else {
                    break;
                };
                match env.payload {
                    WireMessage::MediaFrame(MediaFrame::Video {
                        codec,
                        width,
                        height,
                        keyframe,
                        timestamp_us,
                        data,
                        ..
                    }) => {
                        let cb = Arc::clone(&inner.read().await.callbacks);
                        match codec {
                            CodecKind::H264 => {
                                cb.on_video_frame(
                                    "h264".into(),
                                    width,
                                    height,
                                    keyframe,
                                    timestamp_us,
                                    data,
                                );
                            }
                            CodecKind::RgbaLz4Tiles => {
                                if let Some(rgba) = delta_decoder.decode_frame(width, height, &data)
                                {
                                    cb.on_video_frame(
                                        "rgba".into(),
                                        width,
                                        height,
                                        keyframe,
                                        timestamp_us,
                                        rgba,
                                    );
                                }
                            }
                            _ => {}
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
                                let Some((_c, samples)) = ImaAdpcmDecoder::decode_packet(&data)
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
                        inner.read().await.callbacks.on_audio_frame(
                            sample_rate,
                            channels,
                            pcm_bytes,
                        );
                    }
                    WireMessage::Input(ev) => {
                        let (perms, cb) = {
                            let g = inner.read().await;
                            let p = g
                                .active_session
                                .as_ref()
                                .map(|s| s.guard.permissions)
                                .unwrap_or_else(SessionPermissions::view_only);
                            (p, Arc::clone(&g.callbacks))
                        };
                        let allowed = match &ev {
                            InputEvent::MouseMove { .. }
                            | InputEvent::MouseButton { .. }
                            | InputEvent::MouseScroll { .. }
                            | InputEvent::Touch { .. }
                            | InputEvent::GlobalAction(_)
                            | InputEvent::Key { .. }
                            | InputEvent::TextInput { .. } => perms.remote_input,
                        };
                        if allowed {
                            if let Ok(json) = serde_json::to_string(&ev) {
                                cb.on_input_event(json);
                            }
                        }
                    }
                    WireMessage::Clipboard(ClipboardMessage::TextUtf8 { text, .. }) => {
                        let g = inner.read().await;
                        if g.active_session
                            .as_ref()
                            .is_some_and(|s| s.guard.permissions.clipboard_sync)
                        {
                            g.callbacks.on_clipboard_text(text);
                        }
                    }
                    WireMessage::FileTransfer(ft) => {
                        Self::handle_wire_file_transfer(&inner, &transport, &seq_counter, ft).await;
                    }
                    WireMessage::Diagnostics(DiagnosticsMessage::Ping { seq, sent_at_ms }) => {
                        let _ = transport
                            .send_encrypted(&WireEnvelope::new(
                                seq_counter.fetch_add(1, Ordering::Relaxed),
                                WireMessage::Diagnostics(DiagnosticsMessage::Pong {
                                    seq,
                                    echoed_sent_at_ms: sent_at_ms,
                                }),
                            ))
                            .await;
                    }
                    WireMessage::Diagnostics(DiagnosticsMessage::Pong {
                        echoed_sent_at_ms,
                        ..
                    }) => {
                        let mut g = inner.write().await;
                        if let Some(sess) = g.active_session.as_mut() {
                            sess.rtt_ms = now_ms().saturating_sub(echoed_sent_at_ms) as u32;
                        }
                        emit_state(&g);
                    }
                    WireMessage::Control(SessionControl::PermissionUpdate(perms)) => {
                        let mut g = inner.write().await;
                        if let Some(sess) = g.active_session.as_mut() {
                            sess.guard.update_permissions(perms);
                        }
                        emit_state(&g);
                    }
                    WireMessage::Handshake(HandshakeMessage::AuthResponse {
                        method,
                        credential,
                    }) => {
                        let ok = match (method, credential) {
                            (
                                AuthMethod::TemporaryPassword,
                                AuthCredential::Password { secret },
                            ) => inner
                                .read()
                                .await
                                .temp_password
                                .verify(&secret, now_ms())
                                .unwrap_or(false),
                            (
                                AuthMethod::UnattendedPassword,
                                AuthCredential::Password { secret },
                            ) => inner
                                .read()
                                .await
                                .settings
                                .unattended_password_hash
                                .as_deref()
                                .and_then(|h| PasswordManager::verify_password(&secret, h).ok())
                                .unwrap_or(false),
                            _ => false,
                        };
                        if !ok {
                            Self::disconnect_inner(Arc::clone(&inner)).await;
                            break;
                        }
                    }
                    WireMessage::Control(SessionControl::Terminate { .. }) => {
                        Self::disconnect_inner(Arc::clone(&inner)).await;
                        break;
                    }
                    _ => {}
                }
            }
        });
    }

    fn spawn_outbound_transfer_pump(
        inner: Arc<RwLock<NodeInner>>,
        transport: Arc<PeerSessionTransport>,
        seq_counter: Arc<AtomicU64>,
        transfer_id: u64,
    ) {
        tokio::spawn(async move {
            let mut sent = 0usize;
            loop {
                let (perms, fm, tcache) = {
                    let g = inner.read().await;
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
                        sent += 1;
                        if sent.is_multiple_of(8) {
                            emit_state(&*inner.read().await);
                        }
                        tokio::task::yield_now().await;
                    }
                    _ => break,
                }
            }
            emit_state(&*inner.read().await);
        });
    }

    async fn handle_wire_file_transfer(
        inner: &Arc<RwLock<NodeInner>>,
        transport: &Arc<PeerSessionTransport>,
        seq_counter: &Arc<AtomicU64>,
        ft: FileTransferMessage,
    ) {
        let (perms, fm, tcache) = {
            let g = inner.read().await;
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
                let mut g = inner.write().await;
                g.last_error = Some(format!("File transfer error: {e}"));
                emit_state(&g);
                return;
            }
        }
        if let Some(tid) = resume_id.filter(|_| should_pump) {
            Self::spawn_outbound_transfer_pump(
                Arc::clone(inner),
                Arc::clone(transport),
                Arc::clone(seq_counter),
                tid,
            );
        }
        emit_state(&*inner.read().await);
    }

    #[allow(clippy::too_many_arguments)]
    async fn send_android_offer(
        inner: Arc<RwLock<NodeInner>>,
        dev_id: DeviceId,
        permissions: SessionPermissions,
        password: String,
        signal: Arc<SignalSender>,
        net_cfg: &NetworkConfig,
        identity: IdentityKeypair,
        stage: ConnectivityStage,
    ) -> Result<Arc<PeerSessionTransport>, FfiError> {
        let rtc =
            build_rtc_configuration(net_cfg, stage).map_err(|e| FfiError::msg(e.to_string()))?;
        let mut transport = PeerSessionTransport::new(rtc, true)
            .await
            .map_err(|e| FfiError::msg(e.to_string()))?;
        let (offer, dtls_fp) = transport
            .create_offer_sdp()
            .await
            .map_err(|e| FfiError::msg(e.to_string()))?;
        let inbound_rx = transport.take_inbound_rx();
        let candidates_rx = transport.take_local_candidates_rx();
        let transport = Arc::new(transport);

        let (handshake_ctx, hello) =
            HandshakeContext::initiate(&identity, Some(dev_id), dtls_fp, permissions, now_ms());
        let hello_bytes =
            postcard::to_allocvec(&hello).map_err(|e| FfiError::msg(e.to_string()))?;

        inner.write().await.pending_outgoing = Some(OutgoingPending {
            peer_device_id: dev_id,
            handshake_ctx,
            requested_permissions: permissions,
            password,
            transport: Arc::clone(&transport),
            signal: Arc::clone(&signal),
            inbound_rx: Some(inbound_rx),
            candidates_rx: Some(candidates_rx),
        });

        signal
            .send(SignalingPayload::SdpOffer {
                sdp: offer.sdp,
                hello_bytes,
            })
            .map_err(FfiError::msg)?;
        Ok(transport)
    }

    fn spawn_diagnostics_monitor(
        inner: Arc<RwLock<NodeInner>>,
        transport: Arc<PeerSessionTransport>,
        seq_counter: Arc<AtomicU64>,
        stop_flag: Arc<AtomicBool>,
        send_pings: bool,
    ) {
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
                    let env = WireEnvelope::new(
                        seq_counter.fetch_add(1, Ordering::Relaxed),
                        WireMessage::Diagnostics(DiagnosticsMessage::Ping {
                            seq: pseq,
                            sent_at_ms: now_ms(),
                        }),
                    );
                    let _ = transport.send_encrypted(&env).await;
                    pseq += 1;
                }
                let net_changed = iface_mon.poll_changed().is_some();
                let (relay_label, cur_rtt, cur_bps) = {
                    let g = inner.read().await;
                    let rlabel = configured_relay_label(&build_net_cfg(&g.settings));
                    let (rtt, bps) = g
                        .active_session
                        .as_ref()
                        .map(|s| (s.rtt_ms, s.bitrate_kbps))
                        .unwrap_or((0, 0));
                    (rlabel, Some(rtt).filter(|v| *v > 0), bps)
                };
                let metrics = transport
                    .collect_diagnostics(&relay_label, cur_rtt, cur_bps)
                    .await;
                let (label, relayed) = match metrics.route {
                    TransportKind::DirectLan => ("Direct LAN".into(), false),
                    TransportKind::DirectP2p => ("Direct P2P".into(), false),
                    TransportKind::Relayed { relay_label } => {
                        (format!("Relayed via {relay_label}"), true)
                    }
                };
                let mut g = inner.write().await;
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
                    g.last_error =
                        Some("Local network interface change detected during session.".into());
                }
                emit_state(&g);
            }
        });
    }
}

fn build_net_cfg(s: &AndroidAppSettings) -> NetworkConfig {
    NetworkConfig {
        stun_servers: s.stun_servers.clone(),
        turn_servers: s.turn_servers.clone(),
        allow_relay_fallback: s.allow_relay_fallback,
        prefer_ipv6: true,
        direct_attempt_timeout_ms: 8_000,
    }
}

async fn wait_dc_open(transport: &PeerSessionTransport) {
    let mut rx = transport.dc_open_watcher();
    while !*rx.borrow() {
        if rx.changed().await.is_err() {
            break;
        }
    }
}

fn effective_download_dir(g: &NodeInner) -> PathBuf {
    let trimmed = g.settings.download_dir.trim();
    if trimmed.is_empty() {
        g.data_dir.join("downloads")
    } else {
        PathBuf::from(trimmed)
    }
}

fn clone_identity(id: &IdentityKeypair) -> IdentityKeypair {
    IdentityKeypair::from_seed(*id.seed_bytes(), id.epoch())
}

fn snapshot_json_inner(g: &NodeInner) -> String {
    let dto = AndroidSnapshotDto {
        device_id: g.identity.device_id().to_canonical_string(),
        short_fingerprint: g.identity.device_id().short_fingerprint(),
        numeric_id: g.identity.numeric_id().as_u32(),
        numeric_formatted: g.identity.numeric_id().formatted(),
        epoch: g.identity.epoch(),
        hosting_active: g.hosting_active,
        temporary_password: g.temp_password_plaintext.clone(),
        nearby_peers: g
            .nearby_peers
            .values()
            .map(|p| NearbyDto {
                device_id: p.announcement.device_id.to_canonical_string(),
                numeric_formatted: p.announcement.numeric_id.formatted(),
                display_name: p.announcement.display_name.clone(),
                platform: p.announcement.platform.as_str().to_string(),
                addr: p
                    .announcement
                    .direct_addrs
                    .first()
                    .cloned()
                    .unwrap_or_default(),
            })
            .collect(),
        pending_incoming: g.pending_incoming.as_ref().map(|p| IncomingDto {
            request_id: p.request_id.clone(),
            peer_device_id: p.peer_identity.device_id.to_canonical_string(),
            peer_numeric: p.peer_identity.numeric_id().formatted(),
            peer_name: p.peer_name.clone(),
            route_hint: p.route_hint.clone(),
            sas_code: p.sas_code.clone(),
            requested_permissions: p.requested_permissions,
        }),
        active_session: g.active_session.as_ref().map(|s| SessionDto {
            role: s.role.clone(),
            peer_device_id: s.peer_device_id.to_canonical_string(),
            peer_name: s.peer_name.clone(),
            sas_code: s.sas_code.clone(),
            transport_label: s.transport_label.clone(),
            relayed: s.relayed,
            rtt_ms: s.rtt_ms,
            packet_loss_ppm: s.packet_loss_ppm,
            bitrate_kbps: s.bitrate_kbps,
            permissions: s.guard.permissions,
            transfers: s
                .transfers_cache
                .lock()
                .map(|v| v.clone())
                .unwrap_or_default(),
        }),
        settings: g.settings.clone(),
        last_error: g.last_error.clone(),
    };
    serde_json::to_string(&dto).unwrap_or_else(|_| "{}".into())
}

fn emit_state(g: &NodeInner) {
    g.callbacks.on_state_changed(snapshot_json_inner(g));
}

fn local_ipv4_addrs(port: u16) -> Vec<String> {
    if let Ok(sock) = std::net::UdpSocket::bind("0.0.0.0:0") {
        if sock.connect("192.0.2.1:80").is_ok() {
            if let Ok(addr) = sock.local_addr() {
                return vec![format!("{}:{port}", addr.ip())];
            }
        }
    }
    vec![format!("127.0.0.1:{port}")]
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

#[cfg(test)]
mod tests {
    use super::*;

    struct MockSealer;
    impl AndroidKeySealer for MockSealer {
        fn wrap_seed(&self, plaintext: Vec<u8>) -> Result<FfiSealedSeed, FfiError> {
            Ok(FfiSealedSeed {
                ciphertext: plaintext.into_iter().map(|b| b ^ 0x5A).collect(),
                nonce: vec![7u8; 12],
            })
        }

        fn unwrap_seed(&self, ciphertext: Vec<u8>, _nonce: Vec<u8>) -> Result<Vec<u8>, FfiError> {
            Ok(ciphertext.into_iter().map(|b| b ^ 0x5A).collect())
        }
    }

    #[test]
    fn android_defaults_keep_unattended_and_relay_disabled() {
        let s = AndroidAppSettings::default();
        assert!(!s.unattended_access_enabled);
        assert!(!s.allow_relay_fallback);
        assert!(s.stun_servers.is_empty());
        assert!(s.turn_servers.is_empty());
    }

    #[test]
    fn hardware_sealer_adapter_roundtrips_ed25519_seed() {
        let ks = ExternalSealerKeyStore::new(SealerAdapter(Arc::new(MockSealer)));
        let kp = IdentityKeypair::generate();
        let env = ks.seal_seed(&kp.seed_bytes()).unwrap();
        assert_eq!(env.backend, SealingBackend::ExternalHardwareWrapped);
        let unsealed = ks.unseal_seed(&env).unwrap();
        assert_eq!(unsealed.as_ref(), kp.seed_bytes().as_ref());
    }
}
