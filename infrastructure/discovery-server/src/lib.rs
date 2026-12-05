use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use axum::extract::{ConnectInfo, Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::routing::{get, post};
use axum::{Json, Router};
use openremote_discovery::http_client::{LookupResponse, RegisterPeerRequest};
use openremote_discovery::registry::OnlinePeerStore;
use openremote_discovery::{DiscoveryAction, DiscoveryAuthProof, PeerAnnouncement};
use openremote_identity::{DeviceId, NumericConnectionId, RevocationList};
use openremote_security::{AuthRateLimiter, RateLimitConfig};
use serde::Serialize;
use subtle::ConstantTimeEq;
use tokio::sync::RwLock;

const MAX_AUTH_SKEW_MS: u64 = 60_000;

#[derive(Clone, Debug)]
pub struct DiscoveryServerConfig {
    pub bind_addr: SocketAddr,
    pub community_access_token: Option<String>,
    pub state_file: Option<PathBuf>,
    pub database_url: Option<String>,
    pub rate_limit: RateLimitConfig,
    pub cleanup_interval: Duration,
}

impl Default for DiscoveryServerConfig {
    fn default() -> Self {
        Self {
            bind_addr: SocketAddr::from(([0, 0, 0, 0], 21115)),
            community_access_token: None,
            state_file: None,
            database_url: None,
            rate_limit: RateLimitConfig::default(),
            cleanup_interval: Duration::from_secs(15),
        }
    }
}

pub struct DiscoveryAppState {
    config: DiscoveryServerConfig,
    peers: RwLock<OnlinePeerStore>,
    revocations: RwLock<RevocationList>,
    query_limiter: RwLock<AuthRateLimiter>,
    pg_client: Option<tokio_postgres::Client>,
    started_at_ms: u64,
}

#[derive(Serialize)]
struct HealthResponse {
    status: &'static str,
    active_peers: usize,
    uptime_secs: u64,
}

#[derive(Serialize)]
struct ErrorBody {
    error: String,
}

pub async fn build_state(
    config: DiscoveryServerConfig,
) -> Result<Arc<DiscoveryAppState>, Box<dyn std::error::Error + Send + Sync>> {
    let pg_client = if let Some(url) = &config.database_url {
        let (client, connection) = tokio_postgres::connect(url, tokio_postgres::NoTls).await?;
        tokio::spawn(async move {
            if let Err(err) = connection.await {
                tracing::error!("postgres connection error: {err}");
            }
        });
        client
            .batch_execute(
                "CREATE TABLE IF NOT EXISTS peer_announcements (
                    device_id TEXT PRIMARY KEY,
                    numeric_id BIGINT NOT NULL,
                    expires_at_ms BIGINT NOT NULL,
                    payload_json TEXT NOT NULL
                );",
            )
            .await?;
        Some(client)
    } else {
        None
    };

    let mut store = OnlinePeerStore::new(config.rate_limit.clone());
    let revocations = RevocationList::new();
    let now = now_ms();
    if let Some(path) = &config.state_file {
        if let Ok(raw) = std::fs::read(path) {
            if let Ok(saved) = serde_json::from_slice::<Vec<PeerAnnouncement>>(&raw) {
                let empty_blocked = std::collections::HashSet::new();
                for ann in saved {
                    let _ =
                        store.upsert_verified("snapshot", ann, &revocations, &empty_blocked, now);
                }
            }
        }
    }

    Ok(Arc::new(DiscoveryAppState {
        query_limiter: RwLock::new(AuthRateLimiter::new(config.rate_limit.clone())),
        config,
        peers: RwLock::new(store),
        revocations: RwLock::new(revocations),
        pg_client,
        started_at_ms: now,
    }))
}

pub fn router(state: Arc<DiscoveryAppState>) -> Router {
    Router::new()
        .route("/healthz", get(healthz))
        .route("/v1/peers/register", post(register_peer))
        .route("/v1/peers/unregister", post(unregister_peer))
        .route("/v1/peers/device/{device_id}", get(lookup_device))
        .route("/v1/peers/numeric/{numeric_id}", get(lookup_numeric))
        .with_state(state)
}

pub fn spawn_cleanup_task(state: Arc<DiscoveryAppState>) {
    let interval = state.config.cleanup_interval;
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(interval);
        loop {
            ticker.tick().await;
            let now = now_ms();
            let removed = state.peers.write().await.prune_expired(now);
            if removed > 0 {
                tracing::debug!("pruned {removed} expired discovery records");
                persist_snapshot(&state, now).await;
            }
            if let Some(pg) = &state.pg_client {
                let _ = pg
                    .execute(
                        "DELETE FROM peer_announcements WHERE expires_at_ms <= $1",
                        &[&(now as i64)],
                    )
                    .await;
            }
        }
    });
}

async fn healthz(State(state): State<Arc<DiscoveryAppState>>) -> Json<HealthResponse> {
    let now = now_ms();
    let active_peers = state.peers.read().await.online_peers(now).len();
    let uptime_secs = now.saturating_sub(state.started_at_ms) / 1_000;
    Json(HealthResponse {
        status: "ok",
        active_peers,
        uptime_secs,
    })
}

async fn register_peer(
    State(state): State<Arc<DiscoveryAppState>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(req): Json<RegisterPeerRequest>,
) -> Result<StatusCode, (StatusCode, Json<ErrorBody>)> {
    check_bearer(&state, &headers)?;
    let now = now_ms();
    let source_key = addr.ip().to_string();

    {
        let mut limiter = state.query_limiter.write().await;
        limiter
            .check_allowed(&source_key, now)
            .map_err(|e| err_resp(StatusCode::TOO_MANY_REQUESTS, e.to_string()))?;
    }

    let rev = state.revocations.read().await;
    if let Err(err) = req
        .auth
        .verify(DiscoveryAction::Register, &rev, now, MAX_AUTH_SKEW_MS)
    {
        state
            .query_limiter
            .write()
            .await
            .record_failure(&source_key, now);
        return Err(err_resp(StatusCode::UNAUTHORIZED, err.to_string()));
    }
    if req.auth.device_id != req.announcement.device_id {
        state
            .query_limiter
            .write()
            .await
            .record_failure(&source_key, now);
        return Err(err_resp(
            StatusCode::FORBIDDEN,
            "auth device_id does not match announcement device_id",
        ));
    }

    let blocked = std::collections::HashSet::new();
    let ann_clone = req.announcement.clone();
    {
        let mut peers = state.peers.write().await;
        if let Err(err) = peers.upsert_verified(&source_key, req.announcement, &rev, &blocked, now)
        {
            state
                .query_limiter
                .write()
                .await
                .record_failure(&source_key, now);
            return Err(err_resp(StatusCode::BAD_REQUEST, err.to_string()));
        }
    }
    drop(rev);
    state
        .query_limiter
        .write()
        .await
        .record_success(&source_key);

    persist_snapshot(&state, now).await;
    if let Some(pg) = &state.pg_client {
        if let Ok(json_str) = serde_json::to_string(&ann_clone) {
            let _ = pg
                .execute(
                    "INSERT INTO peer_announcements \
                     (device_id, numeric_id, expires_at_ms, payload_json) \
                     VALUES ($1, $2, $3, $4) \
                     ON CONFLICT (device_id) DO UPDATE SET \
                     numeric_id = EXCLUDED.numeric_id, \
                     expires_at_ms = EXCLUDED.expires_at_ms, \
                     payload_json = EXCLUDED.payload_json",
                    &[
                        &ann_clone.device_id.to_canonical_string(),
                        &(ann_clone.numeric_id.as_u32() as i64),
                        &(ann_clone.expires_at_ms as i64),
                        &json_str,
                    ],
                )
                .await;
        }
    }

    Ok(StatusCode::OK)
}

async fn unregister_peer(
    State(state): State<Arc<DiscoveryAppState>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(auth): Json<DiscoveryAuthProof>,
) -> Result<StatusCode, (StatusCode, Json<ErrorBody>)> {
    check_bearer(&state, &headers)?;
    let now = now_ms();
    let source_key = addr.ip().to_string();
    let rev = state.revocations.read().await;
    if let Err(err) = auth.verify(DiscoveryAction::Unregister, &rev, now, MAX_AUTH_SKEW_MS) {
        state
            .query_limiter
            .write()
            .await
            .record_failure(&source_key, now);
        return Err(err_resp(StatusCode::UNAUTHORIZED, err.to_string()));
    }
    drop(rev);
    state.peers.write().await.remove(&auth.device_id);
    persist_snapshot(&state, now).await;
    if let Some(pg) = &state.pg_client {
        let _ = pg
            .execute(
                "DELETE FROM peer_announcements WHERE device_id = $1",
                &[&auth.device_id.to_canonical_string()],
            )
            .await;
    }
    Ok(StatusCode::OK)
}

async fn lookup_device(
    State(state): State<Arc<DiscoveryAppState>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    Path(device_id_str): Path<String>,
    headers: HeaderMap,
) -> Result<Json<LookupResponse>, (StatusCode, Json<ErrorBody>)> {
    check_bearer(&state, &headers)?;
    let now = now_ms();
    let source_key = addr.ip().to_string();
    verify_header_auth(
        &state,
        &headers,
        DiscoveryAction::LookupDevice,
        &source_key,
        now,
    )
    .await?;

    let target = DeviceId::from_canonical_string(&device_id_str)
        .map_err(|e| err_resp(StatusCode::BAD_REQUEST, e.to_string()))?;

    let peers = state.peers.read().await;
    let Some(ann) = peers.lookup_device(&target, now).cloned() else {
        return Err(err_resp(StatusCode::NOT_FOUND, "peer offline or unknown"));
    };
    Ok(Json(LookupResponse { peers: vec![ann] }))
}

async fn lookup_numeric(
    State(state): State<Arc<DiscoveryAppState>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    Path(numeric_str): Path<String>,
    headers: HeaderMap,
) -> Result<Json<LookupResponse>, (StatusCode, Json<ErrorBody>)> {
    check_bearer(&state, &headers)?;
    let now = now_ms();
    let source_key = addr.ip().to_string();
    verify_header_auth(
        &state,
        &headers,
        DiscoveryAction::LookupNumeric,
        &source_key,
        now,
    )
    .await?;

    let nid = NumericConnectionId::parse(&numeric_str)
        .map_err(|e| err_resp(StatusCode::BAD_REQUEST, e.to_string()))?;
    let peers = state.peers.read().await;
    let found: Vec<PeerAnnouncement> = peers
        .lookup_numeric(nid, now)
        .into_iter()
        .cloned()
        .collect();
    if found.is_empty() {
        return Err(err_resp(StatusCode::NOT_FOUND, "peer offline or unknown"));
    }
    Ok(Json(LookupResponse { peers: found }))
}

async fn verify_header_auth(
    state: &DiscoveryAppState,
    headers: &HeaderMap,
    action: DiscoveryAction,
    source_key: &str,
    now: u64,
) -> Result<(), (StatusCode, Json<ErrorBody>)> {
    {
        let mut limiter = state.query_limiter.write().await;
        limiter
            .check_allowed(source_key, now)
            .map_err(|e| err_resp(StatusCode::TOO_MANY_REQUESTS, e.to_string()))?;
    }
    let raw = headers
        .get("x-openremote-auth")
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| err_resp(StatusCode::UNAUTHORIZED, "missing x-openremote-auth header"))?;
    let proof: DiscoveryAuthProof =
        serde_json::from_str(raw).map_err(|e| err_resp(StatusCode::BAD_REQUEST, e.to_string()))?;
    let rev = state.revocations.read().await;
    if let Err(err) = proof.verify(action, &rev, now, MAX_AUTH_SKEW_MS) {
        state
            .query_limiter
            .write()
            .await
            .record_failure(source_key, now);
        return Err(err_resp(StatusCode::UNAUTHORIZED, err.to_string()));
    }
    state.query_limiter.write().await.record_success(source_key);
    Ok(())
}

fn check_bearer(
    state: &DiscoveryAppState,
    headers: &HeaderMap,
) -> Result<(), (StatusCode, Json<ErrorBody>)> {
    let Some(expected) = &state.config.community_access_token else {
        return Ok(());
    };
    let auth = headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.strip_prefix("Bearer "))
        .ok_or_else(|| err_resp(StatusCode::UNAUTHORIZED, "missing bearer token"))?;
    if !bool::from(auth.as_bytes().ct_eq(expected.as_bytes())) {
        return Err(err_resp(StatusCode::UNAUTHORIZED, "invalid bearer token"));
    }
    Ok(())
}

async fn persist_snapshot(state: &DiscoveryAppState, now: u64) {
    let Some(path) = &state.config.state_file else {
        return;
    };
    let active: Vec<PeerAnnouncement> = state
        .peers
        .read()
        .await
        .online_peers(now)
        .into_iter()
        .cloned()
        .collect();
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    if let Ok(bytes) = serde_json::to_vec(&active) {
        let _ = std::fs::write(path, bytes);
    }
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
    use openremote_discovery::{DiscoveryServerProfile, PlatformKind, SelfHostedDiscoveryClient};
    use openremote_identity::IdentityKeypair;

    #[tokio::test]
    async fn discovery_server_register_lookup_and_auth_enforcement() {
        let cfg = DiscoveryServerConfig {
            bind_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
            community_access_token: Some("community-secret".into()),
            ..Default::default()
        };
        let state = build_state(cfg).await.unwrap();
        let app = router(state).into_make_service_with_connect_info::<SocketAddr>();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });

        let host = IdentityKeypair::generate();
        let viewer = IdentityKeypair::generate();
        let now = now_ms();

        let bad_client = SelfHostedDiscoveryClient::new(&DiscoveryServerProfile {
            name: "BadAuth".into(),
            base_url: format!("http://{addr}"),
            community_access_token: Some("wrong-token".into()),
        })
        .unwrap();

        let ann = PeerAnnouncement::create_signed(
            &host,
            "Host-PC",
            PlatformKind::Windows,
            vec!["127.0.0.1:21118".into()],
            Some("ws://127.0.0.1:21117/v1/ws".into()),
            None,
            now,
            60_000,
        )
        .unwrap();

        assert!(bad_client.register(&host, ann.clone(), now).await.is_err());

        let client = SelfHostedDiscoveryClient::new(&DiscoveryServerProfile {
            name: "Local".into(),
            base_url: format!("http://{addr}"),
            community_access_token: Some("community-secret".into()),
        })
        .unwrap();

        client.register(&host, ann.clone(), now).await.unwrap();

        let rev = RevocationList::new();
        let found = client
            .lookup_device(&viewer, &host.device_id(), &rev, now)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(found, ann);

        let by_num = client
            .lookup_numeric(&viewer, host.numeric_id(), &rev, now)
            .await
            .unwrap();
        assert_eq!(by_num.len(), 1);
        assert_eq!(by_num[0].device_id, host.device_id());
    }
}
