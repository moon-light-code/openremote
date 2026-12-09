//! Direct-first WebRTC P2P transport engine, ICE/STUN/TURN policy,
//! DTLS fingerprint binding, network interface monitoring, and quality telemetry.

pub mod config;
pub mod error;
pub mod monitor;
pub mod sdp;
pub mod transport;

pub use config::{
    build_rtc_configuration, configured_relay_label, negotiate_stage_policy, ConnectivityStage,
    NetworkConfig, TurnServerConfig,
};
pub use error::NetworkError;
pub use monitor::{ConnectionQualityMetrics, NetworkInterfaceMonitor, NetworkSnapshot};
pub use sdp::{
    classify_candidate_pair, classify_candidate_pair_debug, extract_sdp_dtls_fingerprint,
};
pub use transport::PeerSessionTransport;
