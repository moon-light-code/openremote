use thiserror::Error;

#[derive(Debug, Error)]
pub enum DiscoveryError {
    #[error("identity error: {0}")]
    Identity(#[from] openremote_identity::IdentityError),

    #[error("security error: {0}")]
    Security(#[from] openremote_security::SecurityError),

    #[error("peer announcement is expired")]
    ExpiredRecord,

    #[error("peer announcement has invalid lifetime bounds")]
    InvalidLifetime,

    #[error("peer device is blocked")]
    PeerBlocked,

    #[error("numeric id does not match cryptographic device id")]
    NumericIdMismatch,

    #[error("invalid discovery configuration: {0}")]
    InvalidConfig(String),

    #[error("mDNS error: {0}")]
    Mdns(String),

    #[error("libp2p DHT error: {0}")]
    Dht(String),

    #[error("HTTP discovery error: {0}")]
    Http(String),

    #[error("serialization error: {0}")]
    Serialization(String),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}
