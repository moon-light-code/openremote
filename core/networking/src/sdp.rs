use openremote_protocol::TransportKind;
use webrtc::ice_transport::ice_candidate_type::RTCIceCandidateType;

use crate::error::NetworkError;

/// Extracts the 32-byte SHA-256 DTLS certificate fingerprint from an SDP offer or answer.
pub fn extract_sdp_dtls_fingerprint(sdp: &str) -> Result<[u8; 32], NetworkError> {
    for raw_line in sdp.lines() {
        let line = raw_line.trim();
        if let Some(rest) = line.strip_prefix("a=fingerprint:") {
            let mut parts = rest.split_whitespace();
            let alg = parts.next().unwrap_or("");
            let digest_str = parts.next().unwrap_or("");
            if alg.eq_ignore_ascii_case("sha-256") {
                let hex_clean: String = digest_str.chars().filter(|c| *c != ':').collect();
                let bytes =
                    hex::decode(hex_clean).map_err(|_| NetworkError::MissingDtlsFingerprint)?;
                if bytes.len() == 32 {
                    let mut out = [0u8; 32];
                    out.copy_from_slice(&bytes);
                    return Ok(out);
                }
            }
        }
    }
    Err(NetworkError::MissingDtlsFingerprint)
}

/// Classifies the active ICE transport route so the UI always clearly informs
/// users whether traffic is Direct LAN, Direct P2P, or Relayed.
pub fn classify_candidate_pair(
    local_type: RTCIceCandidateType,
    remote_type: RTCIceCandidateType,
    relay_label: &str,
) -> TransportKind {
    if local_type == RTCIceCandidateType::Relay || remote_type == RTCIceCandidateType::Relay {
        let label = if relay_label.trim().is_empty() {
            "User-configured TURN relay".to_string()
        } else {
            relay_label.to_string()
        };
        TransportKind::Relayed { relay_label: label }
    } else if local_type == RTCIceCandidateType::Host && remote_type == RTCIceCandidateType::Host {
        TransportKind::DirectLan
    } else {
        TransportKind::DirectP2p
    }
}

/// Classifies the selected `RTCIceCandidatePair` from its debug/display representation.
pub fn classify_candidate_pair_debug(pair_debug: &str, relay_label: &str) -> TransportKind {
    if pair_debug.contains("typ: Relay") {
        let label = if relay_label.trim().is_empty() {
            "User-configured TURN relay".to_string()
        } else {
            relay_label.to_string()
        };
        TransportKind::Relayed { relay_label: label }
    } else if pair_debug.contains("typ: Srflx") || pair_debug.contains("typ: Prflx") {
        TransportKind::DirectP2p
    } else if pair_debug.contains("typ: Host") {
        TransportKind::DirectLan
    } else {
        TransportKind::DirectP2p
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_sha256_dtls_fingerprint_from_sdp() {
        let fp_hex = "AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99:\
                      AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99";
        let sdp = format!("v=0\r\no=- 1 1 IN IP4 127.0.0.1\r\na=fingerprint:sha-256 {fp_hex}\r\n");
        let fp = extract_sdp_dtls_fingerprint(&sdp).unwrap();
        assert_eq!(fp[0], 0xAA);
        assert_eq!(fp[6], 0x00);
        assert_eq!(fp[31], 0x99);
    }

    #[test]
    fn classifies_direct_lan_direct_p2p_and_relayed_routes() {
        assert_eq!(
            classify_candidate_pair(RTCIceCandidateType::Host, RTCIceCandidateType::Host, ""),
            TransportKind::DirectLan
        );
        assert_eq!(
            classify_candidate_pair(RTCIceCandidateType::Srflx, RTCIceCandidateType::Host, ""),
            TransportKind::DirectP2p
        );
        assert_eq!(
            classify_candidate_pair(
                RTCIceCandidateType::Relay,
                RTCIceCandidateType::Srflx,
                "turn.example.org"
            ),
            TransportKind::Relayed {
                relay_label: "turn.example.org".into()
            }
        );
    }
}
