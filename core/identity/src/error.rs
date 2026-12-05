use thiserror::Error;

/// Errors raised during identity creation, verification, rotation, revocation, or sealing.
#[derive(Debug, Error)]
pub enum IdentityError {
    #[error("invalid canonical device id format")]
    InvalidDeviceId,

    #[error("invalid numeric connection id")]
    InvalidNumericId,

    #[error("invalid public key bytes")]
    InvalidPublicKey,

    #[error("invalid signature")]
    InvalidSignature,

    #[error("invalid key rotation proof: {0}")]
    InvalidRotation(&'static str),

    #[error("device identity is revoked")]
    RevokedIdentity,

    #[error("key sealing failed: {0}")]
    SealingFailed(String),

    #[error("key unsealing failed: {0}")]
    UnsealingFailed(String),

    #[error("serialization error: {0}")]
    Serialization(String),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}
