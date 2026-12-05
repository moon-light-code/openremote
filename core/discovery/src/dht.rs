use libp2p::kad::store::MemoryStore;
use libp2p::swarm::NetworkBehaviour;
use libp2p::{
    identify, identity, kad, noise, tcp, yamux, Multiaddr, PeerId, StreamProtocol, Swarm,
};
use openremote_identity::{DeviceId, IdentityKeypair, NumericConnectionId, RevocationList};

use crate::error::DiscoveryError;
use crate::record::PeerAnnouncement;

pub const OPENREMOTE_KAD_PROTOCOL: &str = "/openremote/kad/1.0.0";
pub const OPENREMOTE_IDENTIFY_PROTOCOL: &str = "/openremote/id/1.0.0";

/// Configuration for distributed libp2p Kademlia discovery.
///
/// Bootstrap peers are explicitly user/operator-configured; OpenRemote ships
/// with no hardcoded central bootstrap server.
#[derive(Clone, Debug, Default)]
pub struct DhtDiscoveryConfig {
    pub listen_addrs: Vec<String>,
    pub bootstrap_peers: Vec<String>,
    pub server_mode: bool,
}

#[derive(NetworkBehaviour)]
pub struct DhtBehaviour {
    pub kademlia: kad::Behaviour<MemoryStore>,
    pub identify: identify::Behaviour,
}

pub fn keypair_to_libp2p(identity: &IdentityKeypair) -> Result<identity::Keypair, DiscoveryError> {
    let mut seed = identity.seed_bytes();
    identity::Keypair::ed25519_from_bytes(seed.as_mut())
        .map_err(|e| DiscoveryError::Dht(e.to_string()))
}

pub fn dht_device_key(device_id: &DeviceId) -> kad::RecordKey {
    let mut raw = Vec::with_capacity(64);
    raw.extend_from_slice(b"/openremote/device/");
    raw.extend_from_slice(device_id.as_bytes());
    kad::RecordKey::new(&raw)
}

pub fn dht_numeric_key(numeric_id: NumericConnectionId) -> kad::RecordKey {
    let mut raw = Vec::with_capacity(32);
    raw.extend_from_slice(b"/openremote/numeric/");
    raw.extend_from_slice(&numeric_id.as_u32().to_le_bytes());
    kad::RecordKey::new(&raw)
}

pub fn encode_dht_announcement(ann: &PeerAnnouncement) -> Result<Vec<u8>, DiscoveryError> {
    postcard::to_allocvec(ann).map_err(|e| DiscoveryError::Serialization(e.to_string()))
}

pub fn decode_verified_dht_announcement(
    bytes: &[u8],
    revocations: &RevocationList,
    now_ms: u64,
) -> Result<PeerAnnouncement, DiscoveryError> {
    let ann: PeerAnnouncement =
        postcard::from_bytes(bytes).map_err(|e| DiscoveryError::Serialization(e.to_string()))?;
    ann.verify(revocations, now_ms)?;
    Ok(ann)
}

/// Real libp2p Swarm node with Noise encryption, Yamux multiplexing, Kademlia DHT,
/// and Identify protocol for distributed peer discovery.
pub struct DhtDiscoveryNode {
    pub swarm: Swarm<DhtBehaviour>,
    pub local_peer_id: PeerId,
}

impl DhtDiscoveryNode {
    pub fn start(
        identity: &IdentityKeypair,
        config: &DhtDiscoveryConfig,
    ) -> Result<Self, DiscoveryError> {
        let lp_key = keypair_to_libp2p(identity)?;
        let local_peer_id = PeerId::from(lp_key.public());
        let server_mode = config.server_mode;

        let mut swarm = libp2p::SwarmBuilder::with_existing_identity(lp_key)
            .with_tokio()
            .with_tcp(
                tcp::Config::default(),
                noise::Config::new,
                yamux::Config::default,
            )
            .map_err(|e| DiscoveryError::Dht(e.to_string()))?
            .with_dns()
            .map_err(|e| DiscoveryError::Dht(e.to_string()))?
            .with_behaviour(|key| {
                let peer_id = key.public().to_peer_id();
                let store = MemoryStore::new(peer_id);
                let kad_cfg = kad::Config::new(StreamProtocol::new(OPENREMOTE_KAD_PROTOCOL));
                let mut kademlia = kad::Behaviour::with_config(peer_id, store, kad_cfg);
                if server_mode {
                    kademlia.set_mode(Some(kad::Mode::Server));
                }
                let identify = identify::Behaviour::new(identify::Config::new(
                    OPENREMOTE_IDENTIFY_PROTOCOL.to_string(),
                    key.public(),
                ));
                DhtBehaviour { kademlia, identify }
            })
            .map_err(|e| DiscoveryError::Dht(e.to_string()))?
            .build();

        for addr_str in &config.listen_addrs {
            let addr: Multiaddr = addr_str
                .parse()
                .map_err(|e| DiscoveryError::InvalidConfig(format!("{addr_str}: {e}")))?;
            swarm
                .listen_on(addr)
                .map_err(|e| DiscoveryError::Dht(e.to_string()))?;
        }

        for peer_str in &config.bootstrap_peers {
            let addr: Multiaddr = peer_str
                .parse()
                .map_err(|e| DiscoveryError::InvalidConfig(format!("{peer_str}: {e}")))?;
            swarm
                .dial(addr)
                .map_err(|e| DiscoveryError::Dht(e.to_string()))?;
        }

        Ok(Self {
            swarm,
            local_peer_id,
        })
    }

    pub fn publish_announcement(
        &mut self,
        ann: &PeerAnnouncement,
    ) -> Result<kad::QueryId, DiscoveryError> {
        let value = encode_dht_announcement(ann)?;
        let record = kad::Record {
            key: dht_device_key(&ann.device_id),
            value,
            publisher: Some(self.local_peer_id),
            expires: None,
        };
        self.swarm
            .behaviour_mut()
            .kademlia
            .put_record(record, kad::Quorum::One)
            .map_err(|e| DiscoveryError::Dht(e.to_string()))
    }

    pub fn query_device(&mut self, device_id: &DeviceId) -> kad::QueryId {
        self.swarm
            .behaviour_mut()
            .kademlia
            .get_record(dht_device_key(device_id))
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use futures::StreamExt;
    use libp2p::swarm::SwarmEvent;

    use super::*;
    use crate::record::PlatformKind;

    #[test]
    fn dht_record_encoding_verifies_signature() {
        let kp = IdentityKeypair::generate();
        let revocations = RevocationList::new();
        let now = 1_750_000_000_000;
        let ann = PeerAnnouncement::create_signed(
            &kp,
            "DHT-Host",
            PlatformKind::Windows,
            vec!["10.0.0.12:21118".into()],
            None,
            None,
            now,
            60_000,
        )
        .unwrap();
        let encoded = encode_dht_announcement(&ann).unwrap();
        let decoded = decode_verified_dht_announcement(&encoded, &revocations, now + 500).unwrap();
        assert_eq!(decoded, ann);
    }

    #[tokio::test]
    async fn two_libp2p_nodes_connect_and_complete_identify() {
        let id_a = IdentityKeypair::generate();
        let id_b = IdentityKeypair::generate();

        let mut node_a = DhtDiscoveryNode::start(
            &id_a,
            &DhtDiscoveryConfig {
                listen_addrs: vec!["/ip4/127.0.0.1/tcp/0".into()],
                bootstrap_peers: vec![],
                server_mode: true,
            },
        )
        .unwrap();

        let listen_addr = tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                let event = node_a.swarm.select_next_some().await;
                if let SwarmEvent::NewListenAddr { address, .. } = event {
                    return address;
                }
            }
        })
        .await
        .expect("node A listen addr");

        let dial_addr = format!("{listen_addr}/p2p/{}", node_a.local_peer_id);
        let mut node_b = DhtDiscoveryNode::start(
            &id_b,
            &DhtDiscoveryConfig {
                listen_addrs: vec!["/ip4/127.0.0.1/tcp/0".into()],
                bootstrap_peers: vec![dial_addr],
                server_mode: false,
            },
        )
        .unwrap();

        let identified = tokio::time::timeout(Duration::from_secs(5), async {
            let mut b_identified_a = false;
            while !b_identified_a {
                tokio::select! {
                    ev = node_a.swarm.select_next_some() => {
                        if let SwarmEvent::Behaviour(DhtBehaviourEvent::Identify(
                            identify::Event::Received { peer_id, info, .. },
                        )) = ev {
                            for addr in info.listen_addrs {
                                node_a.swarm.behaviour_mut().kademlia.add_address(&peer_id, addr);
                            }
                        }
                    }
                    ev = node_b.swarm.select_next_some() => {
                        if let SwarmEvent::Behaviour(DhtBehaviourEvent::Identify(
                            identify::Event::Received { peer_id, .. },
                        )) = ev {
                            if peer_id == node_a.local_peer_id {
                                b_identified_a = true;
                            }
                        }
                    }
                }
            }
            b_identified_a
        })
        .await
        .expect("identify exchange");

        assert!(identified);
    }
}
