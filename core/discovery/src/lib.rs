//! Local (mDNS), distributed (libp2p DHT), and self-hosted peer discovery
//! along with expiring session records, rate limiting, and device management.

pub mod dht;
pub mod error;
pub mod http_client;
pub mod mdns;
pub mod record;
pub mod registry;

pub use dht::{
    dht_device_key, dht_numeric_key, keypair_to_libp2p, DhtDiscoveryConfig, DhtDiscoveryNode,
};
pub use error::DiscoveryError;
pub use http_client::{DiscoveryServerProfile, SelfHostedDiscoveryClient};
pub use mdns::{
    announcement_to_txt, parse_verified_txt, MdnsDiscoveryService, OPENREMOTE_MDNS_SERVICE,
};
pub use record::{
    DiscoveryAction, DiscoveryAuthProof, PeerAnnouncement, PlatformKind, DEFAULT_RECORD_TTL_MS,
    MAX_DISPLAY_NAME_LEN,
};
pub use registry::{
    BlockedDevice, DeviceManagementStore, OnlinePeerStore, PresenceStatus, RecentSessionEntry,
    SessionDirection, TrustedDevice,
};
