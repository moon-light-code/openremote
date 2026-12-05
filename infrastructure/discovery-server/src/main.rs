use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;

use openremote_discovery_server::{build_state, router, spawn_cleanup_task, DiscoveryServerConfig};
use tracing_subscriber::EnvFilter;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::from_default_env().add_directive("info".parse()?))
        .init();

    let bind_addr: SocketAddr = std::env::var("OPENREMOTE_DISCOVERY_BIND")
        .unwrap_or_else(|_| "0.0.0.0:21115".into())
        .parse()?;
    let community_access_token = std::env::var("OPENREMOTE_COMMUNITY_TOKEN")
        .ok()
        .filter(|s| !s.is_empty());
    let state_file = std::env::var("OPENREMOTE_DISCOVERY_STATE_FILE")
        .ok()
        .filter(|s| !s.is_empty())
        .map(PathBuf::from);
    let database_url = std::env::var("OPENREMOTE_DATABASE_URL")
        .ok()
        .filter(|s| !s.is_empty());

    let cfg = DiscoveryServerConfig {
        bind_addr,
        community_access_token,
        state_file,
        database_url,
        cleanup_interval: Duration::from_secs(15),
        ..Default::default()
    };

    let state = build_state(cfg).await?;
    spawn_cleanup_task(state.clone());

    let listener = tokio::net::TcpListener::bind(bind_addr).await?;
    tracing::info!("OpenRemote discovery-server listening on {bind_addr}");
    axum::serve(
        listener,
        router(state).into_make_service_with_connect_info::<SocketAddr>(),
    )
    .await?;
    Ok(())
}
