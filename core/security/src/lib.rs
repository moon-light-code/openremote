//! End-to-end authentication, DTLS fingerprint binding, Argon2id password
//! hashing, random access tokens, replay protection, and rate limiting.

pub mod auth;
pub mod password;
pub mod rate_limit;
pub mod replay;

use thiserror::Error;

pub use auth::{
    AcceptedHandshake, CompletedHandshake, DtlsBindingRole, HandshakeContext,
    MAX_HANDSHAKE_SKEW_MS, SessionCipher, SessionGuard, SessionKeys, respond_to_client_hello,
};
pub use password::{
    AccessTokenRecord, IssuedAccessToken, PasswordManager, TemporaryPasswordIssue,
    TemporaryPasswordStore,
};
pub use rate_limit::{AuthRateLimiter, RateLimitConfig};
pub use replay::ReplayWindow;

#[derive(Debug, Error)]
pub enum SecurityError {
    #[error("identity error: {0}")]
    Identity(#[from] openremote_identity::IdentityError),

    #[error("peer identity is revoked")]
    PeerRevoked,

    #[error("handshake timestamp outside allowed skew window")]
    TimestampSkewExceeded,

    #[error("unexpected peer device id")]
    PeerMismatch,

    #[error("rate limit active; retry after {retry_after_ms} ms")]
    RateLimited { retry_after_ms: u64 },

    #[error("password hashing failed: {0}")]
    PasswordHash(String),

    #[error("replay or out-of-window sequence number: {0}")]
    ReplayRejected(u64),

    #[error("cipher encryption or authentication failed")]
    CipherFailed,

    #[error("session is expired or terminated")]
    SessionInactive,
}
