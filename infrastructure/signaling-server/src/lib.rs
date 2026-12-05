use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{ConnectInfo, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::IntoResponse;
use axum::routing::get;
use axum::{Json, Router};
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use futures::{SinkExt, StreamExt};
use hmac::{Hmac, Mac};
use openremote_identity::{DeviceId, IdentityKeypair, PublicIdentity, RevocationList};
use openremote_protocol::{verify_signaling_auth, SignalingClientMsg, SignalingServerMsg};
use openremote_security::{AuthRateLimiter, RateLimitConfig};
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use sha1::Sha1;
use subtle::ConstantTimeEq;
use tokio::sync::{mpsc, RwLock};

type HmacSha1 = Hmac<Sha1>;

const MAX_AUTH_SKEW_MS: u64 = 60_000;
const AUTH_TIMEOUT_SECS: u64 = 10;

#[derive(Clone, Debug)]
pub struct SignalingServerConfig {
    pub bind_addr: SocketAddr,
    pub community_access_token: Option<String>,
    pub turn_urls: Vec<String>,
    pub turn_shared_secret: Option<String>,
    pub turn_credential_ttl_secs: u64,
    pub rate_limit: RateLimitConfig,
    pub max_ws_message_bytes: usize,
}

impl Default for SignalingServerConfig {
    fn default() -> Self {
        Self {
            bind_addr: SocketAddr::from(([0, 0, 0, 0], 21117)),
            community_access_token: None,
            turn_urls: Vec::new(),
            turn_shared_secret: None,
            turn_credential_ttl_secs: 3_600,
            rate_limit: RateLimitConfig::default(),
            max_ws_message_bytes: 64 * 1024,
        }
    }
}

struct ActivePeer {
    conn_id: u64,
    tx: mpsc::UnboundedSender<SignalingServerMsg>,
}

pub struct SignalingAppState {
    config: SignalingServerConfig,
    peers: RwLock<HashMap<DeviceId, ActivePeer>>,
    revocations: RwLock<RevocationList>,
    rate_limiter: RwLock<AuthRateLimiter>,
    next_conn_id: AtomicU64,
    started_at_ms: u64,
}

#[derive(Serialize)]
struct HealthResponse {
    status: &'static str,
    connected_peers: usize,
    uptime_secs: u64,
}

#[derive(Serialize)]
struct ErrorBody {
    error: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TurnCredentialsResponse {
    pub urls: Vec<String>,
    pub username: String,
    pub password: String,
    pub ttl_secs: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TurnAuthHeader {
    pub device_id: DeviceId,
    pub public_key: [u8; 32],
    pub epoch: u32,
    pub nonce: [u8; 16],
    pub timestamp_ms: u64,
    pub signature: openremote_identity::keys::Signature64,
}

impl TurnAuthHeader {
    pub fn sign(identity: &IdentityKeypair, now_ms: u64) -> Self {
        let mut nonce = [0u8; 16];
        OsRng.fill_bytes(&mut nonce);
        let msg = turn_auth_transcript(&identity.device_id(), &nonce, now_ms);
        let signature = identity.sign(&msg);
        Self {
            device_id: identity.device_id(),
            public_key: identity.public_key(),
            epoch: identity.epoch(),
            nonce,
            timestamp_ms: now_ms,
            signature,
        }
    }

    pub fn verify(
        &self,
        revocations: &RevocationList,
        now_ms: u64,
    ) -> Result<PublicIdentity, String> {
        if revocations.is_revoked(&self.device_id) {
            return Err("revoked device".into());
        }
        if now_ms.abs_diff(self.timestamp_ms) > MAX_AUTH_SKEW_MS {
            return Err("expired auth timestamp".into());
        }
        let pub_id = PublicIdentity::new(self.public_key, self.epoch).map_err(|e| e.to_string())?;
        if pub_id.device_id != self.device_id {
            return Err("device id mismatch".into());
        }
        let msg = turn_auth_transcript(&self.device_id, &self.nonce, self.timestamp_ms);
        pub_id
            .verify(&msg, self.signature)
            .map_err(|e| e.to_string())?;
        Ok(pub_id)
    }
}

fn turn_auth_transcript(device_id: &DeviceId, nonce: &[u8; 16], timestamp_ms: u64) -> Vec<u8> {
    let mut buf = Vec::with_capacity(80);
    buf.extend_from_slice(b"openremote-turn-creds-v1");
    buf.extend_from_slice(device_id.as_bytes());
    buf.extend_from_slice(nonce);
    buf.extend_from_slice(&timestamp_ms.to_le_bytes());
    buf
}

/// Generates time-limited coturn `use-auth-secret` REST API credentials.
pub fn issue_turn_credentials(
    shared_secret: &str,
    device_id: &DeviceId,
    urls: Vec<String>,
    now_secs: u64,
    ttl_secs: u64,
) -> Result<TurnCredentialsResponse, String> {
    let expiry = now_secs.saturating_add(ttl_secs);
    let username = format!("{expiry}:{}", device_id.to_canonical_string());
    let mut mac = HmacSha1::new_from_slice(shared_secret.as_bytes()).map_err(|e| e.to_string())?;
    mac.update(username.as_bytes());
    let password = STANDARD.encode(mac.finalize().into_bytes());
    Ok(TurnCredentialsResponse {
        urls,
        username,
        password,
        ttl_secs,
    })
}

pub fn build_state(config: SignalingServerConfig) -> Arc<SignalingAppState> {
    Arc::new(SignalingAppState {
        rate_limiter: RwLock::new(AuthRateLimiter::new(config.rate_limit.clone())),
        config,
        peers: RwLock::new(HashMap::new()),
        revocations: RwLock::new(RevocationList::new()),
        next_conn_id: AtomicU64::new(1),
        started_at_ms: now_ms(),
    })
}

pub fn router(state: Arc<SignalingAppState>) -> Router {
    Router::new()
        .route("/healthz", get(healthz))
        .route("/v1/ws", get(ws_handler))
        .route("/v1/turn-credentials", get(turn_credentials_handler))
        .with_state(state)
}

async fn healthz(State(state): State<Arc<SignalingAppState>>) -> Json<HealthResponse> {
    let connected_peers = state.peers.read().await.len();
    let uptime_secs = now_ms().saturating_sub(state.started_at_ms) / 1_000;
    Json(HealthResponse {
        status: "ok",
        connected_peers,
        uptime_secs,
    })
}

async fn turn_credentials_handler(
    State(state): State<Arc<SignalingAppState>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Result<Json<TurnCredentialsResponse>, (StatusCode, Json<ErrorBody>)> {
    if !check_bearer(&state, &headers) {
        return Err(err_resp(StatusCode::UNAUTHORIZED, "invalid bearer token"));
    }
    let now = now_ms();
    let source_key = addr.ip().to_string();
    {
        let mut limiter = state.rate_limiter.write().await;
        limiter
            .check_allowed(&source_key, now)
            .map_err(|e| err_resp(StatusCode::TOO_MANY_REQUESTS, e.to_string()))?;
    }

    let raw = headers
        .get("x-openremote-auth")
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| err_resp(StatusCode::UNAUTHORIZED, "missing x-openremote-auth"))?;
    let auth: TurnAuthHeader =
        serde_json::from_str(raw).map_err(|e| err_resp(StatusCode::BAD_REQUEST, e.to_string()))?;
    let rev = state.revocations.read().await;
    if let Err(err) = auth.verify(&rev, now) {
        state
            .rate_limiter
            .write()
            .await
            .record_failure(&source_key, now);
        return Err(err_resp(StatusCode::UNAUTHORIZED, err));
    }
    state.rate_limiter.write().await.record_success(&source_key);

    let Some(secret) = &state.config.turn_shared_secret else {
        return Err(err_resp(
            StatusCode::NOT_FOUND,
            "TURN relay not configured on this signaling node",
        ));
    };
    if state.config.turn_urls.is_empty() {
        return Err(err_resp(
            StatusCode::NOT_FOUND,
            "TURN URLs not configured on this signaling node",
        ));
    }

    let creds = issue_turn_credentials(
        secret,
        &auth.device_id,
        state.config.turn_urls.clone(),
        now / 1_000,
        state.config.turn_credential_ttl_secs,
    )
    .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, e))?;

    Ok(Json(creds))
}

async fn ws_handler(
    State(state): State<Arc<SignalingAppState>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    ws: WebSocketUpgrade,
) -> impl IntoResponse {
    if !check_bearer(&state, &headers) {
        return (StatusCode::UNAUTHORIZED, "unauthorized").into_response();
    }
    let now = now_ms();
    let source_key = addr.ip().to_string();
    {
        let mut limiter = state.rate_limiter.write().await;
        if limiter.check_allowed(&source_key, now).is_err() {
            return (StatusCode::TOO_MANY_REQUESTS, "rate limited").into_response();
        }
    }
    ws.on_upgrade(move |socket| handle_socket(socket, state, source_key))
        .into_response()
}

async fn handle_socket(socket: WebSocket, state: Arc<SignalingAppState>, source_key: String) {
    let (mut ws_tx, mut ws_rx) = socket.split();
    let mut challenge_nonce = [0u8; 32];
    OsRng.fill_bytes(&mut challenge_nonce);

    let challenge = SignalingServerMsg::Challenge {
        nonce: challenge_nonce,
        server_time_ms: now_ms(),
    };
    let Ok(challenge_json) = serde_json::to_string(&challenge) else {
        return;
    };
    if ws_tx
        .send(Message::Text(challenge_json.into()))
        .await
        .is_err()
    {
        return;
    }

    let auth_frame = tokio::time::timeout(Duration::from_secs(AUTH_TIMEOUT_SECS), ws_rx.next())
        .await
        .ok()
        .flatten();
    let Some(Ok(Message::Text(auth_text))) = auth_frame else {
        state
            .rate_limiter
            .write()
            .await
            .record_failure(&source_key, now_ms());
        return;
    };
    if auth_text.len() > state.config.max_ws_message_bytes {
        return;
    }

    let Ok(client_msg) = serde_json::from_str::<SignalingClientMsg>(auth_text.as_str()) else {
        let _ = send_ws_msg(
            &mut ws_tx,
            &SignalingServerMsg::Error {
                code: "invalid_json".into(),
                message: "invalid auth payload".into(),
            },
        )
        .await;
        return;
    };

    let authed_device = {
        let rev = state.revocations.read().await;
        match verify_signaling_auth(
            &client_msg,
            &challenge_nonce,
            &rev,
            now_ms(),
            MAX_AUTH_SKEW_MS,
        ) {
            Ok(pub_id) => pub_id.device_id,
            Err(err) => {
                state
                    .rate_limiter
                    .write()
                    .await
                    .record_failure(&source_key, now_ms());
                let _ = send_ws_msg(
                    &mut ws_tx,
                    &SignalingServerMsg::Error {
                        code: "auth_failed".into(),
                        message: err.to_string(),
                    },
                )
                .await;
                return;
            }
        }
    };
    state.rate_limiter.write().await.record_success(&source_key);

    let conn_id = state.next_conn_id.fetch_add(1, Ordering::Relaxed);
    let (tx, mut rx) = mpsc::unbounded_channel::<SignalingServerMsg>();
    state.peers.write().await.insert(
        authed_device,
        ActivePeer {
            conn_id,
            tx: tx.clone(),
        },
    );

    if send_ws_msg(
        &mut ws_tx,
        &SignalingServerMsg::Authenticated {
            device_id: authed_device,
        },
    )
    .await
    .is_err()
    {
        cleanup_peer(&state, &authed_device, conn_id).await;
        return;
    }

    let writer = tokio::spawn(async move {
        while let Some(msg) = rx.recv().await {
            if send_ws_msg(&mut ws_tx, &msg).await.is_err() {
                break;
            }
        }
    });

    while let Some(Ok(frame)) = ws_rx.next().await {
        match frame {
            Message::Text(text) => {
                if text.len() > state.config.max_ws_message_bytes {
                    let _ = tx.send(SignalingServerMsg::Error {
                        code: "payload_too_large".into(),
                        message: "message exceeds limit".into(),
                    });
                    continue;
                }
                let Ok(parsed) = serde_json::from_str::<SignalingClientMsg>(text.as_str()) else {
                    let _ = tx.send(SignalingServerMsg::Error {
                        code: "invalid_json".into(),
                        message: "malformed signaling message".into(),
                    });
                    continue;
                };
                match parsed {
                    SignalingClientMsg::Ping { ts_ms } => {
                        let _ = tx.send(SignalingServerMsg::Pong { ts_ms });
                    }
                    SignalingClientMsg::Forward {
                        to_device_id,
                        payload,
                    } => {
                        let target_tx = state
                            .peers
                            .read()
                            .await
                            .get(&to_device_id)
                            .map(|p| p.tx.clone());
                        if let Some(peer_tx) = target_tx {
                            let _ = peer_tx.send(SignalingServerMsg::Deliver {
                                from_device_id: authed_device,
                                payload,
                            });
                        } else {
                            let _ = tx.send(SignalingServerMsg::Error {
                                code: "peer_offline".into(),
                                message: format!("peer {to_device_id} is not connected"),
                            });
                        }
                    }
                    SignalingClientMsg::Authenticate { .. } => {
                        let _ = tx.send(SignalingServerMsg::Error {
                            code: "already_authenticated".into(),
                            message: "session already authenticated".into(),
                        });
                    }
                }
            }
            Message::Close(_) => break,
            _ => {}
        }
    }

    writer.abort();
    cleanup_peer(&state, &authed_device, conn_id).await;
}

async fn cleanup_peer(state: &SignalingAppState, device_id: &DeviceId, conn_id: u64) {
    let mut peers = state.peers.write().await;
    if let Some(existing) = peers.get(device_id) {
        if existing.conn_id == conn_id {
            peers.remove(device_id);
        }
    }
}

async fn send_ws_msg(
    ws_tx: &mut futures::stream::SplitSink<WebSocket, Message>,
    msg: &SignalingServerMsg,
) -> Result<(), ()> {
    let json = serde_json::to_string(msg).map_err(|_| ())?;
    ws_tx.send(Message::Text(json.into())).await.map_err(|_| ())
}

fn check_bearer(state: &SignalingAppState, headers: &HeaderMap) -> bool {
    let Some(expected) = &state.config.community_access_token else {
        return true;
    };
    let Some(auth) = headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.strip_prefix("Bearer "))
    else {
        return false;
    };
    bool::from(auth.as_bytes().ct_eq(expected.as_bytes()))
}

fn err_resp(status: StatusCode, msg: impl Into<String>) -> (StatusCode, Json<ErrorBody>) {
    (status, Json(ErrorBody { error: msg.into() }))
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
    use openremote_protocol::{sign_signaling_challenge, SignalingPayload};
    use tokio_tungstenite::{connect_async, tungstenite::protocol::Message as WsMsg};

    async fn connect_and_auth(
        ws_url: &str,
        id: &IdentityKeypair,
    ) -> (
        futures::stream::SplitSink<
            tokio_tungstenite::WebSocketStream<
                tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>,
            >,
            WsMsg,
        >,
        futures::stream::SplitStream<
            tokio_tungstenite::WebSocketStream<
                tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>,
            >,
        >,
    ) {
        let (ws_stream, _) = connect_async(ws_url).await.unwrap();
        let (mut tx, mut rx) = ws_stream.split();
        let WsMsg::Text(first) = rx.next().await.unwrap().unwrap() else {
            panic!("expected challenge");
        };
        let SignalingServerMsg::Challenge { nonce, .. } = serde_json::from_str(&first).unwrap()
        else {
            panic!("expected challenge variant");
        };
        let auth = sign_signaling_challenge(id, nonce, now_ms());
        tx.send(WsMsg::Text(serde_json::to_string(&auth).unwrap().into()))
            .await
            .unwrap();
        let WsMsg::Text(second) = rx.next().await.unwrap().unwrap() else {
            panic!("expected authenticated");
        };
        assert!(matches!(
            serde_json::from_str(&second).unwrap(),
            SignalingServerMsg::Authenticated { .. }
        ));
        (tx, rx)
    }

    #[tokio::test]
    async fn peers_authenticate_and_forward_sdp_offer() {
        let cfg = SignalingServerConfig {
            bind_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
            ..Default::default()
        };
        let state = build_state(cfg);
        let app = router(state).into_make_service_with_connect_info::<SocketAddr>();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });

        let ws_url = format!("ws://{addr}/v1/ws");
        let peer_a = IdentityKeypair::generate();
        let peer_b = IdentityKeypair::generate();

        let (mut tx_a, _rx_a) = connect_and_auth(&ws_url, &peer_a).await;
        let (_tx_b, mut rx_b) = connect_and_auth(&ws_url, &peer_b).await;

        let forward = SignalingClientMsg::Forward {
            to_device_id: peer_b.device_id(),
            payload: SignalingPayload::SdpOffer {
                sdp: "v=0\r\no=- 1 1 IN IP4 127.0.0.1\r\n".into(),
                hello_bytes: vec![1, 2, 3],
            },
        };
        tx_a.send(WsMsg::Text(serde_json::to_string(&forward).unwrap().into()))
            .await
            .unwrap();

        let WsMsg::Text(delivered) = rx_b.next().await.unwrap().unwrap() else {
            panic!("expected delivered frame");
        };
        let parsed: SignalingServerMsg = serde_json::from_str(&delivered).unwrap();
        match parsed {
            SignalingServerMsg::Deliver {
                from_device_id,
                payload,
            } => {
                assert_eq!(from_device_id, peer_a.device_id());
                assert!(matches!(payload, SignalingPayload::SdpOffer { .. }));
            }
            other => panic!("unexpected message: {other:?}"),
        }
    }

    #[test]
    fn ephemeral_turn_credentials_match_hmac_sha1_format() {
        let dev = IdentityKeypair::generate().device_id();
        let creds = issue_turn_credentials(
            "super-secret",
            &dev,
            vec!["turn:relay.example.org:3478".into()],
            1_750_000_000,
            600,
        )
        .unwrap();
        assert!(creds.username.starts_with("1750000600:or_"));
        assert!(!creds.password.is_empty());
        assert_eq!(creds.ttl_secs, 600);
    }
}
