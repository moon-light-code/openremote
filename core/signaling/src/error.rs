use thiserror::Error;

#[derive(Debug, Error)]
pub enum SignalingError {
    #[error("invalid signaling url: {0}")]
    InvalidUrl(String),

    #[error("websocket connection failed: {0}")]
    Connection(String),

    #[error("signaling authentication failed: {0}")]
    AuthFailed(String),

    #[error("http turn credentials request failed: {0}")]
    Http(String),

    #[error("serialization error: {0}")]
    Serialization(String),

    #[error("signaling channel closed")]
    Closed,
}
