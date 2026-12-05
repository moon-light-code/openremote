use std::net::SocketAddr;

use openremote_signaling_server::{build_state, router, SignalingServerConfig};
use tracing_subscriber::EnvFilter;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::from_default_env().add_directive("info".parse()?))
        .init();

    let bind_addr: SocketAddr = std::env::var("OPENREMOTE_SIGNALING_BIND")
        .unwrap_or_else(|_| "0.0.0.0:21117".into())
        .parse()?;
    let community_access_token = std::env::var("OPENREMOTE_COMMUNITY_TOKEN")
        .ok()
        .filter(|s| !s.is_empty());
    let turn_shared_secret = std::env::var("OPENREMOTE_TURN_SECRET")
        .ok()
        .filter(|s| !s.is_empty());
    let turn_urls: Vec<String> = std::env::var("OPENREMOTE_TURN_URLS")
        .unwrap_or_default()
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect();

    let cfg = SignalingServerConfig {
        bind_addr,
        community_access_token,
        turn_urls,
        turn_shared_secret,
        ..Default::default()
    };

    let state = build_state(cfg);
    let listener = tokio::net::TcpListener::bind(bind_addr).await?;
    tracing::info!("OpenRemote signaling-server listening on {bind_addr}");
    axum::serve(
        listener,
        router(state).into_make_service_with_connect_info::<SocketAddr>(),
    )
    .await?;
    Ok(())
}
