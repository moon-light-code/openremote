use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::Path;

use openremote_identity::{DeviceId, NumericConnectionId, PublicIdentity, RevocationList};
use openremote_security::{AuthRateLimiter, RateLimitConfig};
use serde::{Deserialize, Serialize};

use crate::error::DiscoveryError;
use crate::record::{PeerAnnouncement, PlatformKind};

#[derive(Copy, Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub enum PresenceStatus {
    Online,
    Offline,
}

/// In-memory expiring peer presence registry with secondary numeric-ID index and
/// rate-limited registration/lookup guards.
pub struct OnlinePeerStore {
    peers: HashMap<DeviceId, PeerAnnouncement>,
    numeric_index: HashMap<u32, Vec<DeviceId>>,
    rate_limiter: AuthRateLimiter,
}

impl OnlinePeerStore {
    pub fn new(rate_limit_config: RateLimitConfig) -> Self {
        Self {
            peers: HashMap::new(),
            numeric_index: HashMap::new(),
            rate_limiter: AuthRateLimiter::new(rate_limit_config),
        }
    }

    pub fn upsert_verified(
        &mut self,
        source_key: &str,
        announcement: PeerAnnouncement,
        revocations: &RevocationList,
        blocked: &HashSet<DeviceId>,
        now_ms: u64,
    ) -> Result<(), DiscoveryError> {
        self.rate_limiter.check_allowed(source_key, now_ms)?;
        if blocked.contains(&announcement.device_id) {
            return Err(DiscoveryError::PeerBlocked);
        }
        if let Err(err) = announcement.verify(revocations, now_ms) {
            self.rate_limiter.record_failure(source_key, now_ms);
            return Err(err);
        }
        self.rate_limiter.record_success(source_key);

        let dev_id = announcement.device_id;
        let nid = announcement.numeric_id.as_u32();
        if let Some(prev) = self.peers.get(&dev_id) {
            let prev_nid = prev.numeric_id.as_u32();
            if prev_nid != nid {
                self.remove_from_numeric_index(prev_nid, &dev_id);
            }
        }
        let bucket = self.numeric_index.entry(nid).or_default();
        if !bucket.contains(&dev_id) {
            bucket.push(dev_id);
        }
        self.peers.insert(dev_id, announcement);
        Ok(())
    }

    pub fn remove(&mut self, device_id: &DeviceId) -> bool {
        if let Some(removed) = self.peers.remove(device_id) {
            self.remove_from_numeric_index(removed.numeric_id.as_u32(), device_id);
            true
        } else {
            false
        }
    }

    pub fn lookup_device(&self, device_id: &DeviceId, now_ms: u64) -> Option<&PeerAnnouncement> {
        self.peers
            .get(device_id)
            .filter(|rec| !rec.is_expired(now_ms))
    }

    pub fn lookup_numeric(
        &self,
        numeric_id: NumericConnectionId,
        now_ms: u64,
    ) -> Vec<&PeerAnnouncement> {
        let Some(ids) = self.numeric_index.get(&numeric_id.as_u32()) else {
            return Vec::new();
        };
        ids.iter()
            .filter_map(|id| self.lookup_device(id, now_ms))
            .collect()
    }

    pub fn presence_status(&self, device_id: &DeviceId, now_ms: u64) -> PresenceStatus {
        if self.lookup_device(device_id, now_ms).is_some() {
            PresenceStatus::Online
        } else {
            PresenceStatus::Offline
        }
    }

    pub fn online_peers(&self, now_ms: u64) -> Vec<&PeerAnnouncement> {
        self.peers
            .values()
            .filter(|rec| !rec.is_expired(now_ms))
            .collect()
    }

    pub fn prune_expired(&mut self, now_ms: u64) -> usize {
        let expired: Vec<DeviceId> = self
            .peers
            .iter()
            .filter(|(_, rec)| rec.is_expired(now_ms))
            .map(|(id, _)| *id)
            .collect();
        let count = expired.len();
        for id in expired {
            self.remove(&id);
        }
        count
    }

    pub fn len(&self) -> usize {
        self.peers.len()
    }

    pub fn is_empty(&self) -> bool {
        self.peers.is_empty()
    }

    fn remove_from_numeric_index(&mut self, nid: u32, device_id: &DeviceId) {
        if let Some(bucket) = self.numeric_index.get_mut(&nid) {
            bucket.retain(|id| id != device_id);
            if bucket.is_empty() {
                self.numeric_index.remove(&nid);
            }
        }
    }
}

impl Default for OnlinePeerStore {
    fn default() -> Self {
        Self::new(RateLimitConfig::default())
    }
}

#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct TrustedDevice {
    pub identity: PublicIdentity,
    pub nickname: String,
    pub platform: PlatformKind,
    pub sas_verified: bool,
    pub allow_unattended: bool,
    pub added_at_ms: u64,
}

#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct BlockedDevice {
    pub device_id: DeviceId,
    pub reason: String,
    pub blocked_at_ms: u64,
}

#[derive(Copy, Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub enum SessionDirection {
    Outgoing,
    Incoming,
}

#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct RecentSessionEntry {
    pub session_id: String,
    pub peer_device_id: DeviceId,
    pub peer_name: String,
    pub direction: SessionDirection,
    pub transport_summary: String,
    pub started_at_ms: u64,
    pub ended_at_ms: u64,
    pub succeeded: bool,
}

/// Persistent device management store for trusted devices, blocked devices,
/// recent connections, and session history.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct DeviceManagementStore {
    trusted: HashMap<DeviceId, TrustedDevice>,
    blocked: HashMap<DeviceId, BlockedDevice>,
    history: Vec<RecentSessionEntry>,
}

impl DeviceManagementStore {
    pub const MAX_HISTORY_ENTRIES: usize = 200;

    pub fn new() -> Self {
        Self::default()
    }

    pub fn trust_device(&mut self, device: TrustedDevice) -> Result<(), DiscoveryError> {
        let id = device.identity.device_id;
        if self.blocked.contains_key(&id) {
            return Err(DiscoveryError::PeerBlocked);
        }
        self.trusted.insert(id, device);
        Ok(())
    }

    pub fn remove_trusted(&mut self, device_id: &DeviceId) -> bool {
        self.trusted.remove(device_id).is_some()
    }

    pub fn get_trusted(&self, device_id: &DeviceId) -> Option<&TrustedDevice> {
        self.trusted.get(device_id)
    }

    pub fn is_trusted(&self, device_id: &DeviceId) -> bool {
        self.trusted.contains_key(device_id)
    }

    pub fn trusted_devices(&self) -> Vec<&TrustedDevice> {
        self.trusted.values().collect()
    }

    pub fn block_device(&mut self, device_id: DeviceId, reason: impl Into<String>, now_ms: u64) {
        self.trusted.remove(&device_id);
        self.blocked.insert(
            device_id,
            BlockedDevice {
                device_id,
                reason: reason.into(),
                blocked_at_ms: now_ms,
            },
        );
    }

    pub fn unblock_device(&mut self, device_id: &DeviceId) -> bool {
        self.blocked.remove(device_id).is_some()
    }

    pub fn is_blocked(&self, device_id: &DeviceId) -> bool {
        self.blocked.contains_key(device_id)
    }

    pub fn blocked_ids(&self) -> HashSet<DeviceId> {
        self.blocked.keys().copied().collect()
    }

    pub fn blocked_devices(&self) -> Vec<&BlockedDevice> {
        self.blocked.values().collect()
    }

    pub fn record_session(&mut self, entry: RecentSessionEntry) {
        self.history.insert(0, entry);
        if self.history.len() > Self::MAX_HISTORY_ENTRIES {
            self.history.truncate(Self::MAX_HISTORY_ENTRIES);
        }
    }

    pub fn recent_sessions(&self, limit: usize) -> &[RecentSessionEntry] {
        let count = limit.min(self.history.len());
        &self.history[..count]
    }

    pub fn remove_recent_for_peer(&mut self, device_id: &DeviceId) {
        self.history.retain(|h| &h.peer_device_id != device_id);
    }

    pub fn save_to_file(&self, path: &Path) -> Result<(), DiscoveryError> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let json = serde_json::to_vec_pretty(self)
            .map_err(|e| DiscoveryError::Serialization(e.to_string()))?;
        fs::write(path, json)?;
        Ok(())
    }

    pub fn load_from_file(path: &Path) -> Result<Self, DiscoveryError> {
        let raw = fs::read(path)?;
        serde_json::from_slice(&raw).map_err(|e| DiscoveryError::Serialization(e.to_string()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use openremote_identity::IdentityKeypair;

    #[test]
    fn peer_store_handles_expiry_cleanup_and_offline_detection() {
        let kp = IdentityKeypair::generate();
        let revocations = RevocationList::new();
        let blocked = HashSet::new();
        let mut store = OnlinePeerStore::default();
        let now = 1_750_000_000_000;

        let ann = PeerAnnouncement::create_signed(
            &kp,
            "Android-Pixel",
            PlatformKind::Android,
            vec!["192.168.1.90:21118".into()],
            None,
            None,
            now,
            30_000,
        )
        .unwrap();

        store
            .upsert_verified("192.168.1.90", ann, &revocations, &blocked, now + 100)
            .unwrap();
        assert_eq!(
            store.presence_status(&kp.device_id(), now + 10_000),
            PresenceStatus::Online
        );
        assert_eq!(
            store.lookup_numeric(kp.numeric_id(), now + 10_000).len(),
            1
        );

        assert_eq!(
            store.presence_status(&kp.device_id(), now + 30_000),
            PresenceStatus::Offline
        );
        assert_eq!(store.prune_expired(now + 30_000), 1);
        assert!(store.is_empty());
    }

    #[test]
    fn blocking_device_revokes_trust_and_blocks_announcements() {
        let kp = IdentityKeypair::generate();
        let revocations = RevocationList::new();
        let mut mgmt = DeviceManagementStore::new();
        let mut peers = OnlinePeerStore::default();
        let now = 1_750_000_000_000;

        mgmt.trust_device(TrustedDevice {
            identity: kp.public_identity(),
            nickname: "Lab Laptop".into(),
            platform: PlatformKind::Windows,
            sas_verified: true,
            allow_unattended: false,
            added_at_ms: now,
        })
        .unwrap();
        assert!(mgmt.is_trusted(&kp.device_id()));

        mgmt.block_device(kp.device_id(), "unrecognized access", now + 50);
        assert!(!mgmt.is_trusted(&kp.device_id()));
        assert!(mgmt.is_blocked(&kp.device_id()));

        let ann = PeerAnnouncement::create_signed(
            &kp,
            "Lab Laptop",
            PlatformKind::Windows,
            vec![],
            None,
            None,
            now + 60,
            30_000,
        )
        .unwrap();
        let res =
            peers.upsert_verified("peer-ip", ann, &revocations, &mgmt.blocked_ids(), now + 100);
        assert!(matches!(res, Err(DiscoveryError::PeerBlocked)));
    }
}
