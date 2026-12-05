use openremote_identity::{DeviceId, IdentityKeypair, NumericConnectionId, RevocationList};
use serde::{Deserialize, Serialize};
use url::Url;

use crate::error::DiscoveryError;
use crate::record::{DiscoveryAction, DiscoveryAuthProof, PeerAnnouncement};

/// User-configured self-hosted discovery server endpoint.
///
/// OpenRemote never ships a hardcoded developer-operated discovery endpoint.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiscoveryServerProfile {
    pub name: String,
    pub base_url: String,
    pub community_access_token: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RegisterPeerRequest {
    pub auth: DiscoveryAuthProof,
    pub announcement: PeerAnnouncement,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct LookupResponse {
    pub peers: Vec<PeerAnnouncement>,
}

pub struct SelfHostedDiscoveryClient {
    base_url: Url,
    community_access_token: Option<String>,
    http: reqwest::Client,
}

impl SelfHostedDiscoveryClient {
    pub fn new(profile: &DiscoveryServerProfile) -> Result<Self, DiscoveryError> {
        let parsed = Url::parse(profile.base_url.trim())
            .map_err(|e| DiscoveryError::InvalidConfig(format!("invalid url: {e}")))?;
        let scheme = parsed.scheme();
        if scheme != "https" && scheme != "http" {
            return Err(DiscoveryError::InvalidConfig(
                "discovery url must use https or http".into(),
            ));
        }
        let http = reqwest::Client::builder()
            .build()
            .map_err(|e| DiscoveryError::Http(e.to_string()))?;
        Ok(Self {
            base_url: parsed,
            community_access_token: profile.community_access_token.clone(),
            http,
        })
    }

    pub async fn register(
        &self,
        identity: &IdentityKeypair,
        announcement: PeerAnnouncement,
        now_ms: u64,
    ) -> Result<(), DiscoveryError> {
        let endpoint = self
            .base_url
            .join("v1/peers/register")
            .map_err(|e| DiscoveryError::InvalidConfig(e.to_string()))?;
        let body = RegisterPeerRequest {
            auth: DiscoveryAuthProof::sign(identity, DiscoveryAction::Register, now_ms),
            announcement,
        };
        let mut req = self.http.post(endpoint).json(&body);
        if let Some(token) = &self.community_access_token {
            req = req.bearer_auth(token);
        }
        let resp = req
            .send()
            .await
            .map_err(|e| DiscoveryError::Http(e.to_string()))?;
        if !resp.status().is_success() {
            return Err(DiscoveryError::Http(format!(
                "register failed with status {}",
                resp.status()
            )));
        }
        Ok(())
    }

    pub async fn lookup_device(
        &self,
        identity: &IdentityKeypair,
        target: &DeviceId,
        revocations: &RevocationList,
        now_ms: u64,
    ) -> Result<Option<PeerAnnouncement>, DiscoveryError> {
        let path = format!("v1/peers/device/{}", target.to_canonical_string());
        let endpoint = self
            .base_url
            .join(&path)
            .map_err(|e| DiscoveryError::InvalidConfig(e.to_string()))?;
        let auth = DiscoveryAuthProof::sign(identity, DiscoveryAction::LookupDevice, now_ms);
        let auth_hdr = serde_json::to_string(&auth)
            .map_err(|e| DiscoveryError::Serialization(e.to_string()))?;

        let mut req = self
            .http
            .get(endpoint)
            .header("x-openremote-auth", auth_hdr);
        if let Some(token) = &self.community_access_token {
            req = req.bearer_auth(token);
        }
        let resp = req
            .send()
            .await
            .map_err(|e| DiscoveryError::Http(e.to_string()))?;
        if resp.status().as_u16() == 404 {
            return Ok(None);
        }
        if !resp.status().is_success() {
            return Err(DiscoveryError::Http(format!(
                "lookup failed with status {}",
                resp.status()
            )));
        }
        let payload: LookupResponse = resp
            .json()
            .await
            .map_err(|e| DiscoveryError::Http(e.to_string()))?;
        for ann in payload.peers {
            if &ann.device_id == target && ann.verify(revocations, now_ms).is_ok() {
                return Ok(Some(ann));
            }
        }
        Ok(None)
    }

    pub async fn lookup_numeric(
        &self,
        identity: &IdentityKeypair,
        numeric_id: NumericConnectionId,
        revocations: &RevocationList,
        now_ms: u64,
    ) -> Result<Vec<PeerAnnouncement>, DiscoveryError> {
        let path = format!("v1/peers/numeric/{}", numeric_id.as_u32());
        let endpoint = self
            .base_url
            .join(&path)
            .map_err(|e| DiscoveryError::InvalidConfig(e.to_string()))?;
        let auth = DiscoveryAuthProof::sign(identity, DiscoveryAction::LookupNumeric, now_ms);
        let auth_hdr = serde_json::to_string(&auth)
            .map_err(|e| DiscoveryError::Serialization(e.to_string()))?;

        let mut req = self
            .http
            .get(endpoint)
            .header("x-openremote-auth", auth_hdr);
        if let Some(token) = &self.community_access_token {
            req = req.bearer_auth(token);
        }
        let resp = req
            .send()
            .await
            .map_err(|e| DiscoveryError::Http(e.to_string()))?;
        if resp.status().as_u16() == 404 {
            return Ok(Vec::new());
        }
        if !resp.status().is_success() {
            return Err(DiscoveryError::Http(format!(
                "numeric lookup failed with status {}",
                resp.status()
            )));
        }
        let payload: LookupResponse = resp
            .json()
            .await
            .map_err(|e| DiscoveryError::Http(e.to_string()))?;
        let verified = payload
            .peers
            .into_iter()
            .filter(|ann| {
                ann.numeric_id == numeric_id && ann.verify(revocations, now_ms).is_ok()
            })
            .collect();
        Ok(verified)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn client_rejects_unsupported_schemes() {
        let bad = DiscoveryServerProfile {
            name: "Bad".into(),
            base_url: "ftp://example.org".into(),
            community_access_token: None,
        };
        assert!(SelfHostedDiscoveryClient::new(&bad).is_err());

        let good = DiscoveryServerProfile {
            name: "Community".into(),
            base_url: "https://discovery.example.org".into(),
            community_access_token: None,
        };
        assert!(SelfHostedDiscoveryClient::new(&good).is_ok());
    }
}
