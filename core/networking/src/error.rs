use thiserror::Error;

#[derive(Debug, Error)]
pub enum NetworkError {
    #[error("security error: {0}")]
    Security(#[from] openremote_security::SecurityError),

    #[error("protocol error: {0}")]
    Protocol(#[from] openremote_protocol::ProtocolError),

    #[error("webrtc error: {0}")]
    WebRtc(String),

    #[error("sdp missing valid sha-256 dtls fingerprint")]
    MissingDtlsFingerprint,

    #[error("relay fallback is disabled or no user-configured relay exists")]
    RelayNotPermitted,

    #[error("session cipher not installed")]
    CipherNotInstalled,

    #[error("data channel not open")]
    ChannelNotOpen,

    #[error("invalid encrypted frame")]
    InvalidFrame,
}
