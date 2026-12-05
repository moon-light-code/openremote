//! Authenticated WebSocket signaling client with automatic reconnect backoff
//! and optional self-hosted ephemeral TURN credential retrieval.

pub mod client;
pub mod error;

pub use client::{
    fetch_turn_credentials, ReconnectPolicy, SignalingClient, SignalingEvent, SignalingProfile,
    TurnCredentials,
};
pub use error::SignalingError;
