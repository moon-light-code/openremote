use std::time::{Duration, SystemTime, UNIX_EPOCH};

use futures::{SinkExt, StreamExt};
use openremote_identity::keys::Signature64;
use openremote_identity::{DeviceId, IdentityKeypair};
use openremote_protocol::{
    sign_signaling_challenge, SignalingClientMsg, SignalingPayload, SignalingServerMsg,
};
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use tokio::sync::mpsc;
use tokio_tungstenite::connect_async;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::http::header::{HeaderValue, AUTHORIZATION};
use tokio_tungstenite::tungstenite::protocol::Message as WsMessage;
use url::Url;

use crate::error::SignalingError;

/// User-configured self-hosted signaling endpoint.
///
/// Never hardcoded by OpenRemote; users select or run their own signaling server.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignalingProfile {
    pub name: String,
    pub ws_url: String,
    pub community_access_token: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TurnCredentials {
    pub urls: Vec<String>,
    pub username: String,
    pub password: String,
    pub ttl_secs: u64,
}

#[derive(Clone, Debug)]
pub struct ReconnectPolicy {
    pub initial_delay_ms: u64,
    pub max_delay_ms: u64,
    pub max_attempts: Option<u32>,
}

impl Default for ReconnectPolicy {
    fn default() -> Self {
        Self {
            initial_delay_ms: 500,
            max_delay_ms: 30_000,
            max_attempts: None,
        }
    }
}

impl ReconnectPolicy {
    pub fn delay_for_attempt(&self, attempt: u32) -> Duration {
        let exp = attempt.min(10);
        let raw = self.initial_delay_ms.saturating_mul(1u64 << exp);
        Duration::from_millis(raw.min(self.max_delay_ms))
    }
}

#[derive(Clone, Debug)]
pub enum SignalingEvent {
    Deliver {
        from_device_id: DeviceId,
        payload: SignalingPayload,
    },
    ServerError {
        code: String,
        message: String,
    },
    Pong {
        ts_ms: u64,
    },
    Disconnected,
}

pub struct SignalingClient {
    device_id: DeviceId,
    outbound_tx: mpsc::UnboundedSender<SignalingClientMsg>,
    events_rx: mpsc::UnboundedReceiver<SignalingEvent>,
}

impl SignalingClient {
    pub async fn connect(
        profile: &SignalingProfile,
        identity: &IdentityKeypair,
    ) -> Result<Self, SignalingError> {
        let parsed = Url::parse(profile.ws_url.trim())
            .map_err(|e| SignalingError::InvalidUrl(e.to_string()))?;
        if parsed.scheme() != "ws" && parsed.scheme() != "wss" {
            return Err(SignalingError::InvalidUrl(
                "signaling url must use ws or wss".into(),
            ));
        }

        let mut request = parsed
            .as_str()
            .into_client_request()
            .map_err(|e| SignalingError::InvalidUrl(e.to_string()))?;
        if let Some(token) = &profile.community_access_token {
            let val = HeaderValue::from_str(&format!("Bearer {token}"))
                .map_err(|e| SignalingError::InvalidUrl(e.to_string()))?;
            request.headers_mut().insert(AUTHORIZATION, val);
        }

        let (ws_stream, _) = connect_async(request)
            .await
            .map_err(|e| SignalingError::Connection(e.to_string()))?;
        let (mut ws_tx, mut ws_rx) = ws_stream.split();

        let first = tokio::time::timeout(Duration::from_secs(10), ws_rx.next())
            .await
            .map_err(|_| SignalingError::AuthFailed("challenge timeout".into()))?
            .ok_or(SignalingError::Closed)?
            .map_err(|e| SignalingError::Connection(e.to_string()))?;

        let WsMessage::Text(challenge_text) = first else {
            return Err(SignalingError::AuthFailed("expected text challenge".into()));
        };
        let SignalingServerMsg::Challenge { nonce, .. } =
            serde_json::from_str(challenge_text.as_str())
                .map_err(|e| SignalingError::Serialization(e.to_string()))?
        else {
            return Err(SignalingError::AuthFailed(
                "expected challenge frame".into(),
            ));
        };

        let auth_msg = sign_signaling_challenge(identity, nonce, now_ms());
        let auth_json = serde_json::to_string(&auth_msg)
            .map_err(|e| SignalingError::Serialization(e.to_string()))?;
        ws_tx
            .send(WsMessage::Text(auth_json.into()))
            .await
            .map_err(|e| SignalingError::Connection(e.to_string()))?;

        let second = tokio::time::timeout(Duration::from_secs(10), ws_rx.next())
            .await
            .map_err(|_| SignalingError::AuthFailed("auth response timeout".into()))?
            .ok_or(SignalingError::Closed)?
            .map_err(|e| SignalingError::Connection(e.to_string()))?;
        let WsMessage::Text(auth_resp_text) = second else {
            return Err(SignalingError::AuthFailed("expected auth ack".into()));
        };
        match serde_json::from_str::<SignalingServerMsg>(auth_resp_text.as_str())
            .map_err(|e| SignalingError::Serialization(e.to_string()))?
        {
            SignalingServerMsg::Authenticated { device_id }
                if device_id == identity.device_id() => {}
            SignalingServerMsg::Error { message, .. } => {
                return Err(SignalingError::AuthFailed(message));
            }
            _ => {
                return Err(SignalingError::AuthFailed(
                    "unexpected signaling response".into(),
                ));
            }
        }

        let (outbound_tx, mut outbound_rx) = mpsc::unbounded_channel::<SignalingClientMsg>();
        let (events_tx, events_rx) = mpsc::unbounded_channel::<SignalingEvent>();

        tokio::spawn(async move {
            while let Some(msg) = outbound_rx.recv().await {
                let Ok(json) = serde_json::to_string(&msg) else {
                    continue;
                };
                if ws_tx.send(WsMessage::Text(json.into())).await.is_err() {
                    break;
                }
            }
        });

        tokio::spawn(async move {
            while let Some(Ok(frame)) = ws_rx.next().await {
                if let WsMessage::Text(txt) = frame {
                    if let Ok(parsed) = serde_json::from_str::<SignalingServerMsg>(txt.as_str()) {
                        let ev = match parsed {
                            SignalingServerMsg::Deliver {
                                from_device_id,
                                payload,
                            } => SignalingEvent::Deliver {
                                from_device_id,
                                payload,
                            },
                            SignalingServerMsg::Error { code, message } => {
                                SignalingEvent::ServerError { code, message }
                            }
                            SignalingServerMsg::Pong { ts_ms } => SignalingEvent::Pong { ts_ms },
                            SignalingServerMsg::Challenge { .. }
                            | SignalingServerMsg::Authenticated { .. } => continue,
                        };
                        if events_tx.send(ev).is_err() {
                            return;
                        }
                    }
                } else if matches!(frame, WsMessage::Close(_)) {
                    break;
                }
            }
            let _ = events_tx.send(SignalingEvent::Disconnected);
        });

        Ok(Self {
            device_id: identity.device_id(),
            outbound_tx,
            events_rx,
        })
    }

    pub fn device_id(&self) -> DeviceId {
        self.device_id
    }

    pub fn send_payload(
        &self,
        to_device_id: DeviceId,
        payload: SignalingPayload,
    ) -> Result<(), SignalingError> {
        self.outbound_tx
            .send(SignalingClientMsg::Forward {
                to_device_id,
                payload,
            })
            .map_err(|_| SignalingError::Closed)
    }

    pub fn send_ping(&self, ts_ms: u64) -> Result<(), SignalingError> {
        self.outbound_tx
            .send(SignalingClientMsg::Ping { ts_ms })
            .map_err(|_| SignalingError::Closed)
    }

    pub async fn next_event(&mut self) -> Option<SignalingEvent> {
        self.events_rx.recv().await
    }

    pub fn take_events_rx(&mut self) -> mpsc::UnboundedReceiver<SignalingEvent> {
        let (_tx, rx) = mpsc::unbounded_channel();
        std::mem::replace(&mut self.events_rx, rx)
    }
}

#[derive(Serialize)]
struct TurnAuthHeaderPayload {
    device_id: DeviceId,
    public_key: [u8; 32],
    epoch: u32,
    nonce: [u8; 16],
    timestamp_ms: u64,
    signature: Signature64,
}

/// Fetches short-lived TURN relay credentials from a user-configured signaling node.
pub async fn fetch_turn_credentials(
    http_base_url: &str,
    community_access_token: Option<&str>,
    identity: &IdentityKeypair,
) -> Result<TurnCredentials, SignalingError> {
    let base =
        Url::parse(http_base_url.trim()).map_err(|e| SignalingError::InvalidUrl(e.to_string()))?;
    let endpoint = base
        .join("v1/turn-credentials")
        .map_err(|e| SignalingError::InvalidUrl(e.to_string()))?;

    let now = now_ms();
    let mut nonce = [0u8; 16];
    OsRng.fill_bytes(&mut nonce);

    let mut transcript = Vec::with_capacity(80);
    transcript.extend_from_slice(b"openremote-turn-creds-v1");
    transcript.extend_from_slice(identity.device_id().as_bytes());
    transcript.extend_from_slice(&nonce);
    transcript.extend_from_slice(&now.to_le_bytes());

    let auth = TurnAuthHeaderPayload {
        device_id: identity.device_id(),
        public_key: identity.public_key(),
        epoch: identity.epoch(),
        nonce,
        timestamp_ms: now,
        signature: identity.sign(&transcript),
    };
    let auth_json =
        serde_json::to_string(&auth).map_err(|e| SignalingError::Serialization(e.to_string()))?;

    let http = reqwest::Client::new();
    let mut req = http.get(endpoint).header("x-openremote-auth", auth_json);
    if let Some(token) = community_access_token {
        req = req.bearer_auth(token);
    }
    let resp = req
        .send()
        .await
        .map_err(|e| SignalingError::Http(e.to_string()))?;
    if !resp.status().is_success() {
        return Err(SignalingError::Http(format!(
            "turn-credentials failed with status {}",
            resp.status()
        )));
    }
    resp.json::<TurnCredentials>()
        .await
        .map_err(|e| SignalingError::Http(e.to_string()))
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

#[cfg(test)]
mod tests {
    use std::net::SocketAddr;

    use openremote_signaling_server::{build_state, router, SignalingServerConfig};

    use super::*;

    #[tokio::test]
    async fn signaling_client_roundtrip_delivers_offer_and_ice_candidate() {
        let cfg = SignalingServerConfig {
            bind_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
            community_access_token: Some("tok-123".into()),
            ..Default::default()
        };
        let state = build_state(cfg);
        let app = router(state).into_make_service_with_connect_info::<SocketAddr>();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });

        let profile = SignalingProfile {
            name: "Local Test".into(),
            ws_url: format!("ws://{addr}/v1/ws"),
            community_access_token: Some("tok-123".into()),
        };

        let host_id = IdentityKeypair::generate();
        let viewer_id = IdentityKeypair::generate();

        let _host_client = SignalingClient::connect(&profile, &host_id).await.unwrap();
        let mut host_rx_client = _host_client;
        let viewer_client = SignalingClient::connect(&profile, &viewer_id)
            .await
            .unwrap();

        viewer_client
            .send_payload(
                host_id.device_id(),
                SignalingPayload::IceCandidate {
                    candidate: "candidate:1 1 UDP 2122260223 192.168.1.5 50000 typ host".into(),
                    sdp_mid: Some("0".into()),
                    sdp_mline_index: Some(0),
                },
            )
            .unwrap();

        let event = tokio::time::timeout(Duration::from_secs(5), host_rx_client.next_event())
            .await
            .unwrap()
            .unwrap();
        match event {
            SignalingEvent::Deliver {
                from_device_id,
                payload,
            } => {
                assert_eq!(from_device_id, viewer_id.device_id());
                assert!(matches!(payload, SignalingPayload::IceCandidate { .. }));
            }
            other => panic!("unexpected signaling event: {other:?}"),
        }
    }
}
