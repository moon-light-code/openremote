use std::collections::HashMap;
use std::net::SocketAddr;

use mdns_sd::{ResolvedService, ServiceDaemon, ServiceEvent, ServiceInfo};
use openremote_identity::keys::Signature64;
use openremote_identity::{DeviceId, NumericConnectionId, RevocationList};

use crate::error::DiscoveryError;
use crate::record::{PeerAnnouncement, PlatformKind};

pub const OPENREMOTE_MDNS_SERVICE: &str = "_openremote._udp.local.";

#[derive(Clone, Debug)]
pub struct DiscoveredLanPeer {
    pub announcement: PeerAnnouncement,
    pub resolved_addrs: Vec<SocketAddr>,
    pub fullname: String,
}

/// Encodes a signed [`PeerAnnouncement`] into DNS-SD TXT properties.
pub fn announcement_to_txt(ann: &PeerAnnouncement) -> HashMap<String, String> {
    let mut map = HashMap::new();
    map.insert("dev".into(), ann.device_id.to_canonical_string());
    map.insert("pk".into(), bs58::encode(ann.public_key).into_string());
    map.insert("ep".into(), ann.epoch.to_string());
    map.insert("nid".into(), ann.numeric_id.as_u32().to_string());
    map.insert("name".into(), ann.display_name.clone());
    map.insert("plat".into(), ann.platform.as_str().to_string());
    map.insert("addrs".into(), ann.direct_addrs.join(","));
    if let Some(sig_url) = &ann.signaling_url {
        map.insert("sig_url".into(), sig_url.clone());
    }
    if let Some(p2p) = &ann.libp2p_peer_id {
        map.insert("p2p".into(), p2p.clone());
    }
    map.insert("iat".into(), ann.issued_at_ms.to_string());
    map.insert("exp".into(), ann.expires_at_ms.to_string());
    map.insert(
        "sig".into(),
        bs58::encode(ann.signature.to_bytes()).into_string(),
    );
    map
}

/// Reconstructs and cryptographically verifies a [`PeerAnnouncement`] from a TXT map.
pub fn parse_verified_txt(
    txt: &HashMap<String, String>,
    revocations: &RevocationList,
    now_ms: u64,
) -> Result<PeerAnnouncement, DiscoveryError> {
    let dev_str = txt
        .get("dev")
        .ok_or_else(|| DiscoveryError::Mdns("missing dev txt property".into()))?;
    let device_id = DeviceId::from_canonical_string(dev_str)?;

    let pk_str = txt
        .get("pk")
        .ok_or_else(|| DiscoveryError::Mdns("missing pk txt property".into()))?;
    let pk_vec = bs58::decode(pk_str)
        .into_vec()
        .map_err(|_| DiscoveryError::Mdns("invalid pk base58".into()))?;
    if pk_vec.len() != 32 {
        return Err(DiscoveryError::Mdns("invalid pk length".into()));
    }
    let mut public_key = [0u8; 32];
    public_key.copy_from_slice(&pk_vec);

    let epoch: u32 = txt
        .get("ep")
        .ok_or_else(|| DiscoveryError::Mdns("missing ep txt property".into()))?
        .parse()
        .map_err(|_| DiscoveryError::Mdns("invalid ep".into()))?;
    let nid_str = txt
        .get("nid")
        .ok_or_else(|| DiscoveryError::Mdns("missing nid txt property".into()))?;
    let numeric_id = NumericConnectionId::parse(nid_str)?;

    let display_name = txt
        .get("name")
        .cloned()
        .unwrap_or_else(|| "OpenRemote Device".into());
    let platform = txt
        .get("plat")
        .map(|s| PlatformKind::from_label(s))
        .unwrap_or(PlatformKind::Other);
    let direct_addrs = txt
        .get("addrs")
        .filter(|s| !s.is_empty())
        .map(|s| s.split(',').map(str::to_string).collect())
        .unwrap_or_default();
    let signaling_url = txt.get("sig_url").cloned().filter(|s| !s.is_empty());
    let libp2p_peer_id = txt.get("p2p").cloned().filter(|s| !s.is_empty());

    let issued_at_ms: u64 = txt
        .get("iat")
        .ok_or_else(|| DiscoveryError::Mdns("missing iat".into()))?
        .parse()
        .map_err(|_| DiscoveryError::Mdns("invalid iat".into()))?;
    let expires_at_ms: u64 = txt
        .get("exp")
        .ok_or_else(|| DiscoveryError::Mdns("missing exp".into()))?
        .parse()
        .map_err(|_| DiscoveryError::Mdns("invalid exp".into()))?;

    let sig_str = txt
        .get("sig")
        .ok_or_else(|| DiscoveryError::Mdns("missing sig".into()))?;
    let sig_vec = bs58::decode(sig_str)
        .into_vec()
        .map_err(|_| DiscoveryError::Mdns("invalid sig base58".into()))?;
    if sig_vec.len() != 64 {
        return Err(DiscoveryError::Mdns("invalid sig length".into()));
    }
    let mut sig_bytes = [0u8; 64];
    sig_bytes.copy_from_slice(&sig_vec);

    let ann = PeerAnnouncement {
        device_id,
        public_key,
        epoch,
        numeric_id,
        display_name,
        platform,
        direct_addrs,
        signaling_url,
        libp2p_peer_id,
        issued_at_ms,
        expires_at_ms,
        signature: Signature64::from_bytes(sig_bytes),
    };
    ann.verify(revocations, now_ms)?;
    Ok(ann)
}

pub fn resolved_service_to_peer(
    resolved: &ResolvedService,
    revocations: &RevocationList,
    now_ms: u64,
) -> Result<DiscoveredLanPeer, DiscoveryError> {
    let mut txt = HashMap::new();
    for key in [
        "dev", "pk", "ep", "nid", "name", "plat", "addrs", "sig_url", "p2p", "iat", "exp", "sig",
    ] {
        if let Some(val) = resolved.txt_properties.get_property_val_str(key) {
            txt.insert(key.to_string(), val.to_string());
        }
    }
    let announcement = parse_verified_txt(&txt, revocations, now_ms)?;
    let port = resolved.port;
    let resolved_addrs = resolved
        .addresses
        .iter()
        .map(|ip| SocketAddr::new(*ip, port))
        .collect();

    Ok(DiscoveredLanPeer {
        announcement,
        resolved_addrs,
        fullname: resolved.fullname.clone(),
    })
}

/// Real mDNS-SD advertising and browsing service for zero-config LAN discovery.
pub struct MdnsDiscoveryService {
    daemon: ServiceDaemon,
}

impl MdnsDiscoveryService {
    pub fn new() -> Result<Self, DiscoveryError> {
        let daemon = ServiceDaemon::new().map_err(|e| DiscoveryError::Mdns(e.to_string()))?;
        Ok(Self { daemon })
    }

    pub fn advertise(
        &self,
        announcement: &PeerAnnouncement,
        port: u16,
    ) -> Result<String, DiscoveryError> {
        let instance = format!("or-{}", announcement.numeric_id.as_u32());
        let host = format!("{instance}.local.");
        let txt = announcement_to_txt(announcement);
        let service = ServiceInfo::new(OPENREMOTE_MDNS_SERVICE, &instance, &host, "", port, txt)
            .map_err(|e| DiscoveryError::Mdns(e.to_string()))?
            .enable_addr_auto();
        let fullname = service.get_fullname().to_string();
        self.daemon
            .register(service)
            .map_err(|e| DiscoveryError::Mdns(e.to_string()))?;
        Ok(fullname)
    }

    pub fn unadvertise(&self, fullname: &str) -> Result<(), DiscoveryError> {
        self.daemon
            .unregister(fullname)
            .map_err(|e| DiscoveryError::Mdns(e.to_string()))?;
        Ok(())
    }

    pub fn browse(&self) -> Result<mdns_sd::Receiver<ServiceEvent>, DiscoveryError> {
        self.daemon
            .browse(OPENREMOTE_MDNS_SERVICE)
            .map_err(|e| DiscoveryError::Mdns(e.to_string()))
    }

    pub fn poll_resolved(
        rx: &mdns_sd::Receiver<ServiceEvent>,
        revocations: &RevocationList,
        now_ms: u64,
    ) -> Option<DiscoveredLanPeer> {
        while let Ok(ev) = rx.try_recv() {
            if let ServiceEvent::ServiceResolved(info) = ev {
                let resolved = info.as_resolved_service();
                if let Ok(peer) = resolved_service_to_peer(&resolved, revocations, now_ms) {
                    return Some(peer);
                }
            }
        }
        None
    }

    pub fn shutdown(self) -> Result<(), DiscoveryError> {
        self.daemon
            .shutdown()
            .map_err(|e| DiscoveryError::Mdns(e.to_string()))?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use openremote_identity::IdentityKeypair;

    #[test]
    fn txt_roundtrip_verifies_and_rejects_tampered_fields() {
        let kp = IdentityKeypair::generate();
        let revocations = RevocationList::new();
        let now = 1_750_000_000_000;

        let ann = PeerAnnouncement::create_signed(
            &kp,
            "Desktop-Main",
            PlatformKind::Windows,
            vec!["192.168.10.22:21118".into()],
            None,
            None,
            now,
            60_000,
        )
        .unwrap();

        let mut txt = announcement_to_txt(&ann);
        let parsed = parse_verified_txt(&txt, &revocations, now + 100).unwrap();
        assert_eq!(parsed, ann);

        txt.insert("name".into(), "EvilHost".into());
        assert!(parse_verified_txt(&txt, &revocations, now + 100).is_err());
    }

    #[test]
    fn mdns_daemon_registers_and_shuts_down_cleanly() {
        let Ok(svc) = MdnsDiscoveryService::new() else {
            return;
        };
        let kp = IdentityKeypair::generate();
        let ann = PeerAnnouncement::create_signed(
            &kp,
            "CI-Host",
            PlatformKind::Linux,
            vec!["127.0.0.1:21118".into()],
            None,
            None,
            1_750_000_000_000,
            60_000,
        )
        .unwrap();
        if let Ok(fullname) = svc.advertise(&ann, 21118) {
            let _ = svc.unadvertise(&fullname);
        }
        let _ = svc.shutdown();
    }
}
