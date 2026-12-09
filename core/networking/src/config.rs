use serde::{Deserialize, Serialize};
use webrtc::ice_transport::ice_server::RTCIceServer;
use webrtc::peer_connection::configuration::RTCConfiguration;
use webrtc::peer_connection::policy::ice_transport_policy::RTCIceTransportPolicy;

use crate::error::NetworkError;

/// User-configured TURN relay specification.
///
/// OpenRemote never hardcodes a developer-operated relay and never routes
/// traffic through an unconfigured relay.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct TurnServerConfig {
    pub label: String,
    pub urls: Vec<String>,
    pub username: String,
    pub credential: String,
}

#[derive(Copy, Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub enum ConnectivityStage {
    DirectFirst,
    ConfiguredRelayFallback,
    ForcedRelayDiagnostic,
}

#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct NetworkConfig {
    pub stun_servers: Vec<String>,
    pub turn_servers: Vec<TurnServerConfig>,
    pub allow_relay_fallback: bool,
    pub prefer_ipv6: bool,
    pub direct_attempt_timeout_ms: u64,
}

impl Default for NetworkConfig {
    fn default() -> Self {
        Self {
            stun_servers: Vec::new(),
            turn_servers: Vec::new(),
            allow_relay_fallback: false,
            prefer_ipv6: true,
            direct_attempt_timeout_ms: 8_000,
        }
    }
}

/// Builds a WebRTC ICE configuration that enforces direct-first connectivity
/// and only includes user-configured TURN servers during explicit fallback.
pub fn build_rtc_configuration(
    config: &NetworkConfig,
    stage: ConnectivityStage,
) -> Result<RTCConfiguration, NetworkError> {
    let mut ice_servers = Vec::new();
    if !config.stun_servers.is_empty() {
        ice_servers.push(RTCIceServer {
            urls: config.stun_servers.clone(),
            ..Default::default()
        });
    }

    let policy = match stage {
        ConnectivityStage::DirectFirst => RTCIceTransportPolicy::All,
        ConnectivityStage::ConfiguredRelayFallback | ConnectivityStage::ForcedRelayDiagnostic => {
            if !config.allow_relay_fallback || config.turn_servers.is_empty() {
                return Err(NetworkError::RelayNotPermitted);
            }
            for turn in &config.turn_servers {
                ice_servers.push(RTCIceServer {
                    urls: turn.urls.clone(),
                    username: turn.username.clone(),
                    credential: turn.credential.clone(),
                });
            }
            if stage == ConnectivityStage::ForcedRelayDiagnostic {
                RTCIceTransportPolicy::Relay
            } else {
                RTCIceTransportPolicy::All
            }
        }
    };

    Ok(RTCConfiguration {
        ice_servers,
        ice_transport_policy: policy,
        ..Default::default()
    })
}

/// Evaluates whether fallback to a user-configured TURN relay is permitted.
/// Never falls back unless `allow_relay_fallback` is explicitly enabled and at
/// least one user-configured TURN server exists.
pub fn negotiate_stage_policy(
    config: &NetworkConfig,
    direct_timed_out: bool,
) -> Result<ConnectivityStage, NetworkError> {
    if !direct_timed_out {
        return Ok(ConnectivityStage::DirectFirst);
    }
    if !config.allow_relay_fallback || config.turn_servers.is_empty() {
        return Err(NetworkError::RelayNotPermitted);
    }
    Ok(ConnectivityStage::ConfiguredRelayFallback)
}

/// Returns a display label for the user's configured TURN relay (or a generic label).
pub fn configured_relay_label(config: &NetworkConfig) -> String {
    config
        .turn_servers
        .first()
        .map(|t| t.label.trim().to_string())
        .filter(|l| !l.is_empty())
        .unwrap_or_else(|| "User-configured TURN relay".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn direct_first_excludes_turn_servers_and_disabled_relay_is_rejected() {
        let mut cfg = NetworkConfig {
            stun_servers: vec!["stun:stun.example.org:3478".into()],
            turn_servers: vec![TurnServerConfig {
                label: "Community Relay".into(),
                urls: vec!["turn:relay.example.org:3478".into()],
                username: "u".into(),
                credential: "p".into(),
            }],
            allow_relay_fallback: false,
            ..Default::default()
        };

        let direct = build_rtc_configuration(&cfg, ConnectivityStage::DirectFirst).unwrap();
        assert_eq!(direct.ice_servers.len(), 1);
        assert_eq!(direct.ice_transport_policy, RTCIceTransportPolicy::All);

        assert!(matches!(
            build_rtc_configuration(&cfg, ConnectivityStage::ConfiguredRelayFallback),
            Err(NetworkError::RelayNotPermitted)
        ));

        cfg.allow_relay_fallback = true;
        let relay =
            build_rtc_configuration(&cfg, ConnectivityStage::ConfiguredRelayFallback).unwrap();
        assert_eq!(relay.ice_servers.len(), 2);

        let forced =
            build_rtc_configuration(&cfg, ConnectivityStage::ForcedRelayDiagnostic).unwrap();
        assert_eq!(forced.ice_transport_policy, RTCIceTransportPolicy::Relay);
        assert_eq!(configured_relay_label(&cfg), "Community Relay");
    }

    #[test]
    fn fallback_policy_enforces_user_consent() {
        let mut cfg = NetworkConfig {
            turn_servers: vec![TurnServerConfig {
                label: "Operator TURN".into(),
                urls: vec!["turn:turn.example.org:3478".into()],
                username: "u".into(),
                credential: "p".into(),
            }],
            allow_relay_fallback: false,
            ..Default::default()
        };
        assert_eq!(
            negotiate_stage_policy(&cfg, false).unwrap(),
            ConnectivityStage::DirectFirst
        );
        assert!(matches!(
            negotiate_stage_policy(&cfg, true),
            Err(NetworkError::RelayNotPermitted)
        ));
        cfg.allow_relay_fallback = true;
        assert_eq!(
            negotiate_stage_policy(&cfg, true).unwrap(),
            ConnectivityStage::ConfiguredRelayFallback
        );
    }
}
