use openremote_identity::keys::Signature64;
use openremote_identity::{
    DeviceId, IdentityKeypair, NumericConnectionId, PublicIdentity, RevocationList,
};
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};

use crate::error::DiscoveryError;

pub const DEFAULT_RECORD_TTL_MS: u64 = 90_000;
pub const MAX_RECORD_TTL_MS: u64 = 600_000;
pub const MAX_DISPLAY_NAME_LEN: usize = 64;

const ANNOUNCEMENT_DOMAIN: &[u8] = b"openremote-peer-announcement-v1";
const DISCOVERY_AUTH_DOMAIN: &[u8] = b"openremote-discovery-auth-v1";

#[derive(Copy, Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub enum PlatformKind {
    Windows,
    Android,
    Linux,
    MacOs,
    Other,
}

impl PlatformKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Windows => "windows",
            Self::Android => "android",
            Self::Linux => "linux",
            Self::MacOs => "macos",
            Self::Other => "other",
        }
    }

    pub fn from_label(label: &str) -> Self {
        match label.to_ascii_lowercase().as_str() {
            "windows" => Self::Windows,
            "android" => Self::Android,
            "linux" => Self::Linux,
            "macos" => Self::MacOs,
            _ => Self::Other,
        }
    }
}

/// Signed, expiring peer presence announcement safe to distribute across mDNS,
/// libp2p DHT, or self-hosted discovery nodes.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct PeerAnnouncement {
    pub device_id: DeviceId,
    pub public_key: [u8; 32],
    pub epoch: u32,
    pub numeric_id: NumericConnectionId,
    pub display_name: String,
    pub platform: PlatformKind,
    pub direct_addrs: Vec<String>,
    pub signaling_url: Option<String>,
    pub libp2p_peer_id: Option<String>,
    pub issued_at_ms: u64,
    pub expires_at_ms: u64,
    pub signature: Signature64,
}

impl PeerAnnouncement {
    #[allow(clippy::too_many_arguments)]
    pub fn create_signed(
        identity: &IdentityKeypair,
        display_name: &str,
        platform: PlatformKind,
        direct_addrs: Vec<String>,
        signaling_url: Option<String>,
        libp2p_peer_id: Option<String>,
        now_ms: u64,
        ttl_ms: u64,
    ) -> Result<Self, DiscoveryError> {
        let clamped_ttl = ttl_ms.clamp(5_000, MAX_RECORD_TTL_MS);
        let sanitized_name = sanitize_display_name(display_name);
        let expires_at_ms = now_ms.saturating_add(clamped_ttl);
        let device_id = identity.device_id();
        let public_key = identity.public_key();
        let epoch = identity.epoch();
        let numeric_id = identity.numeric_id();

        let transcript = announcement_transcript(
            &device_id,
            &public_key,
            epoch,
            numeric_id,
            &sanitized_name,
            platform,
            &direct_addrs,
            signaling_url.as_deref(),
            libp2p_peer_id.as_deref(),
            now_ms,
            expires_at_ms,
        );
        let signature = identity.sign(&transcript);

        Ok(Self {
            device_id,
            public_key,
            epoch,
            numeric_id,
            display_name: sanitized_name,
            platform,
            direct_addrs,
            signaling_url,
            libp2p_peer_id,
            issued_at_ms: now_ms,
            expires_at_ms,
            signature,
        })
    }

    pub fn verify(
        &self,
        revocations: &RevocationList,
        now_ms: u64,
    ) -> Result<PublicIdentity, DiscoveryError> {
        if revocations.is_revoked(&self.device_id) {
            return Err(openremote_identity::IdentityError::RevokedIdentity.into());
        }
        if self.expires_at_ms <= self.issued_at_ms {
            return Err(DiscoveryError::InvalidLifetime);
        }
        if self.expires_at_ms - self.issued_at_ms > MAX_RECORD_TTL_MS {
            return Err(DiscoveryError::InvalidLifetime);
        }
        if now_ms >= self.expires_at_ms {
            return Err(DiscoveryError::ExpiredRecord);
        }

        let public_id = PublicIdentity::new(self.public_key, self.epoch)?;
        if public_id.device_id != self.device_id {
            return Err(openremote_identity::IdentityError::InvalidPublicKey.into());
        }
        if public_id.numeric_id() != self.numeric_id {
            return Err(DiscoveryError::NumericIdMismatch);
        }

        let sanitized = sanitize_display_name(&self.display_name);
        let transcript = announcement_transcript(
            &self.device_id,
            &self.public_key,
            self.epoch,
            self.numeric_id,
            &sanitized,
            self.platform,
            &self.direct_addrs,
            self.signaling_url.as_deref(),
            self.libp2p_peer_id.as_deref(),
            self.issued_at_ms,
            self.expires_at_ms,
        );
        public_id.verify(&transcript, self.signature)?;
        Ok(public_id)
    }

    pub fn is_expired(&self, now_ms: u64) -> bool {
        now_ms >= self.expires_at_ms
    }
}

#[derive(Copy, Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub enum DiscoveryAction {
    Register,
    LookupDevice,
    LookupNumeric,
    Unregister,
}

impl DiscoveryAction {
    fn tag(self) -> u8 {
        match self {
            Self::Register => 1,
            Self::LookupDevice => 2,
            Self::LookupNumeric => 3,
            Self::Unregister => 4,
        }
    }
}

/// Signed request authentication token for self-hosted discovery nodes.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct DiscoveryAuthProof {
    pub device_id: DeviceId,
    pub public_key: [u8; 32],
    pub epoch: u32,
    pub action: DiscoveryAction,
    pub nonce: [u8; 16],
    pub timestamp_ms: u64,
    pub signature: Signature64,
}

impl DiscoveryAuthProof {
    pub fn sign(identity: &IdentityKeypair, action: DiscoveryAction, now_ms: u64) -> Self {
        let mut nonce = [0u8; 16];
        OsRng.fill_bytes(&mut nonce);
        let transcript = auth_transcript(&identity.device_id(), action, &nonce, now_ms);
        let signature = identity.sign(&transcript);
        Self {
            device_id: identity.device_id(),
            public_key: identity.public_key(),
            epoch: identity.epoch(),
            action,
            nonce,
            timestamp_ms: now_ms,
            signature,
        }
    }

    pub fn verify(
        &self,
        expected_action: DiscoveryAction,
        revocations: &RevocationList,
        now_ms: u64,
        max_skew_ms: u64,
    ) -> Result<PublicIdentity, DiscoveryError> {
        if self.action != expected_action {
            return Err(DiscoveryError::InvalidConfig(
                "discovery action mismatch".into(),
            ));
        }
        if revocations.is_revoked(&self.device_id) {
            return Err(openremote_identity::IdentityError::RevokedIdentity.into());
        }
        if now_ms.abs_diff(self.timestamp_ms) > max_skew_ms {
            return Err(DiscoveryError::ExpiredRecord);
        }
        let pub_id = PublicIdentity::new(self.public_key, self.epoch)?;
        if pub_id.device_id != self.device_id {
            return Err(openremote_identity::IdentityError::InvalidPublicKey.into());
        }
        let transcript =
            auth_transcript(&self.device_id, self.action, &self.nonce, self.timestamp_ms);
        pub_id.verify(&transcript, self.signature)?;
        Ok(pub_id)
    }
}

pub fn sanitize_display_name(raw: &str) -> String {
    let cleaned: String = raw
        .chars()
        .filter(|c| !c.is_control())
        .take(MAX_DISPLAY_NAME_LEN)
        .collect();
    let trimmed = cleaned.trim();
    if trimmed.is_empty() {
        "OpenRemote Device".to_string()
    } else {
        trimmed.to_string()
    }
}

#[allow(clippy::too_many_arguments)]
fn announcement_transcript(
    device_id: &DeviceId,
    public_key: &[u8; 32],
    epoch: u32,
    numeric_id: NumericConnectionId,
    display_name: &str,
    platform: PlatformKind,
    direct_addrs: &[String],
    signaling_url: Option<&str>,
    libp2p_peer_id: Option<&str>,
    issued_at_ms: u64,
    expires_at_ms: u64,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(256);
    out.extend_from_slice(ANNOUNCEMENT_DOMAIN);
    out.extend_from_slice(device_id.as_bytes());
    out.extend_from_slice(public_key);
    out.extend_from_slice(&epoch.to_le_bytes());
    out.extend_from_slice(&numeric_id.as_u32().to_le_bytes());
    push_str(&mut out, display_name);
    push_str(&mut out, platform.as_str());
    out.extend_from_slice(&(direct_addrs.len() as u32).to_le_bytes());
    for addr in direct_addrs {
        push_str(&mut out, addr);
    }
    push_opt_str(&mut out, signaling_url);
    push_opt_str(&mut out, libp2p_peer_id);
    out.extend_from_slice(&issued_at_ms.to_le_bytes());
    out.extend_from_slice(&expires_at_ms.to_le_bytes());
    out
}

fn auth_transcript(
    device_id: &DeviceId,
    action: DiscoveryAction,
    nonce: &[u8; 16],
    timestamp_ms: u64,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(88);
    out.extend_from_slice(DISCOVERY_AUTH_DOMAIN);
    out.extend_from_slice(device_id.as_bytes());
    out.push(action.tag());
    out.extend_from_slice(nonce);
    out.extend_from_slice(&timestamp_ms.to_le_bytes());
    out
}

fn push_str(buf: &mut Vec<u8>, s: &str) {
    let bytes = s.as_bytes();
    buf.extend_from_slice(&(bytes.len() as u32).to_le_bytes());
    buf.extend_from_slice(bytes);
}

fn push_opt_str(buf: &mut Vec<u8>, s: Option<&str>) {
    match s {
        Some(val) => {
            buf.push(1);
            push_str(buf, val);
        }
        None => buf.push(0),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn announcement_verifies_and_expires_cleanly() {
        let kp = IdentityKeypair::generate();
        let revocations = RevocationList::new();
        let now = 1_750_000_000_000;

        let ann = PeerAnnouncement::create_signed(
            &kp,
            "Workstation-64",
            PlatformKind::Windows,
            vec!["192.168.1.50:21118".into()],
            Some("wss://signal.example.org".into()),
            None,
            now,
            60_000,
        )
        .unwrap();

        assert!(ann.verify(&revocations, now + 1_000).is_ok());
        assert!(matches!(
            ann.verify(&revocations, now + 60_000),
            Err(DiscoveryError::ExpiredRecord)
        ));

        let mut tampered = ann.clone();
        tampered.display_name = "Spoofed".into();
        assert!(tampered.verify(&revocations, now + 1_000).is_err());
    }

    #[test]
    fn discovery_auth_proof_verifies_and_rejects_wrong_action() {
        let kp = IdentityKeypair::generate();
        let revocations = RevocationList::new();
        let now = 1_750_000_000_000;

        let proof = DiscoveryAuthProof::sign(&kp, DiscoveryAction::Register, now);
        assert!(proof
            .verify(DiscoveryAction::Register, &revocations, now + 500, 30_000)
            .is_ok());
        assert!(proof
            .verify(
                DiscoveryAction::LookupDevice,
                &revocations,
                now + 500,
                30_000
            )
            .is_err());
    }
}
