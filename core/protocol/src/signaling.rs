use openremote_identity::keys::Signature64;
use openremote_identity::{DeviceId, IdentityKeypair, PublicIdentity, RevocationList};
use serde::{Deserialize, Serialize};

use crate::messages::ProtocolError;

const SIGNALING_AUTH_DOMAIN: &[u8] = b"openremote-signaling-auth-v1";

#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub enum SignalingPayload {
    SdpOffer {
        sdp: String,
        hello_bytes: Vec<u8>,
    },
    SdpAnswer {
        sdp: String,
        hello_bytes: Vec<u8>,
    },
    IceCandidate {
        candidate: String,
        sdp_mid: Option<String>,
        sdp_mline_index: Option<u16>,
    },
    Hangup {
        reason: String,
    },
}

#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum SignalingClientMsg {
    Authenticate {
        device_id: DeviceId,
        public_key: [u8; 32],
        epoch: u32,
        challenge_nonce: [u8; 32],
        timestamp_ms: u64,
        signature: Signature64,
    },
    Forward {
        to_device_id: DeviceId,
        payload: SignalingPayload,
    },
    Ping {
        ts_ms: u64,
    },
}

#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum SignalingServerMsg {
    Challenge {
        nonce: [u8; 32],
        server_time_ms: u64,
    },
    Authenticated {
        device_id: DeviceId,
    },
    Deliver {
        from_device_id: DeviceId,
        payload: SignalingPayload,
    },
    Pong {
        ts_ms: u64,
    },
    Error {
        code: String,
        message: String,
    },
}

pub fn sign_signaling_challenge(
    identity: &IdentityKeypair,
    challenge_nonce: [u8; 32],
    timestamp_ms: u64,
) -> SignalingClientMsg {
    let transcript =
        signaling_auth_transcript(&identity.device_id(), &challenge_nonce, timestamp_ms);
    let signature = identity.sign(&transcript);
    SignalingClientMsg::Authenticate {
        device_id: identity.device_id(),
        public_key: identity.public_key(),
        epoch: identity.epoch(),
        challenge_nonce,
        timestamp_ms,
        signature,
    }
}

pub fn verify_signaling_auth(
    msg: &SignalingClientMsg,
    expected_nonce: &[u8; 32],
    revocations: &RevocationList,
    now_ms: u64,
    max_skew_ms: u64,
) -> Result<PublicIdentity, ProtocolError> {
    let SignalingClientMsg::Authenticate {
        device_id,
        public_key,
        epoch,
        challenge_nonce,
        timestamp_ms,
        signature,
    } = msg
    else {
        return Err(ProtocolError::Codec("expected authenticate message".into()));
    };

    if challenge_nonce != expected_nonce {
        return Err(ProtocolError::Codec("challenge nonce mismatch".into()));
    }
    if revocations.is_revoked(device_id) {
        return Err(ProtocolError::Codec("device identity revoked".into()));
    }
    if now_ms.abs_diff(*timestamp_ms) > max_skew_ms {
        return Err(ProtocolError::Codec("auth timestamp skew exceeded".into()));
    }
    let pub_id = PublicIdentity::new(*public_key, *epoch)
        .map_err(|e| ProtocolError::Codec(e.to_string()))?;
    if &pub_id.device_id != device_id {
        return Err(ProtocolError::Codec("device id mismatch".into()));
    }
    let transcript = signaling_auth_transcript(device_id, challenge_nonce, *timestamp_ms);
    pub_id
        .verify(&transcript, *signature)
        .map_err(|e| ProtocolError::Codec(e.to_string()))?;
    Ok(pub_id)
}

fn signaling_auth_transcript(
    device_id: &DeviceId,
    challenge_nonce: &[u8; 32],
    timestamp_ms: u64,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(104);
    out.extend_from_slice(SIGNALING_AUTH_DOMAIN);
    out.extend_from_slice(device_id.as_bytes());
    out.extend_from_slice(challenge_nonce);
    out.extend_from_slice(&timestamp_ms.to_le_bytes());
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signaling_challenge_sign_and_verify() {
        let kp = IdentityKeypair::generate();
        let rev = RevocationList::new();
        let nonce = [0x5A; 32];
        let now = 1_750_000_000_000;
        let msg = sign_signaling_challenge(&kp, nonce, now);
        assert!(verify_signaling_auth(&msg, &nonce, &rev, now + 100, 30_000).is_ok());
        assert!(verify_signaling_auth(&msg, &[0x11; 32], &rev, now + 100, 30_000).is_err());
    }
}
