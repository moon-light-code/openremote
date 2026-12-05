use std::path::Path;
use std::time::Duration;

use futures::StreamExt;
use libp2p::kad::store::MemoryStore;
use libp2p::swarm::{NetworkBehaviour, SwarmEvent};
use libp2p::{identify, kad, noise, rendezvous, tcp, yamux, Multiaddr, StreamProtocol};
use openremote_discovery::dht::{OPENREMOTE_IDENTIFY_PROTOCOL, OPENREMOTE_KAD_PROTOCOL};
use openremote_discovery::keypair_to_libp2p;
use openremote_identity::{
    load_sealed_envelope, save_sealed_envelope, IdentityKeypair, KeyStore, PassphraseKeyStore,
};
use tracing_subscriber::EnvFilter;

#[derive(NetworkBehaviour)]
struct BootstrapBehaviour {
    kademlia: kad::Behaviour<MemoryStore>,
    identify: identify::Behaviour,
    rendezvous: rendezvous::server::Behaviour,
}

fn load_or_create_identity(
    key_path: Option<&Path>,
    passphrase: Option<&str>,
) -> Result<IdentityKeypair, Box<dyn std::error::Error + Send + Sync>> {
    match (key_path, passphrase) {
        (Some(path), Some(pass)) => {
            let store = PassphraseKeyStore::new(pass);
            if path.exists() {
                let env = load_sealed_envelope(path)?;
                let seed = store.unseal_seed(&env)?;
                Ok(IdentityKeypair::from_seed(*seed, 0))
            } else {
                let kp = IdentityKeypair::generate();
                let env = store.seal_seed(&kp.seed_bytes())?;
                save_sealed_envelope(path, &env)?;
                Ok(kp)
            }
        }
        _ => {
            tracing::warn!(
                "OPENREMOTE_BOOTSTRAP_KEY_FILE or OPENREMOTE_BOOTSTRAP_PASSPHRASE not set; \
                 generating ephemeral bootstrap identity in memory"
            );
            Ok(IdentityKeypair::generate())
        }
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::from_default_env().add_directive("info".parse()?))
        .init();

    let key_path = std::env::var("OPENREMOTE_BOOTSTRAP_KEY_FILE")
        .ok()
        .filter(|s| !s.is_empty());
    let key_pass = std::env::var("OPENREMOTE_BOOTSTRAP_PASSPHRASE")
        .ok()
        .filter(|s| !s.is_empty());
    let listen_addrs: Vec<String> = std::env::var("OPENREMOTE_BOOTSTRAP_LISTEN")
        .unwrap_or_else(|_| "/ip4/0.0.0.0/tcp/21116".into())
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect();
    let seed_peers: Vec<String> = std::env::var("OPENREMOTE_BOOTSTRAP_PEERS")
        .unwrap_or_default()
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect();

    let identity =
        load_or_create_identity(key_path.as_deref().map(Path::new), key_pass.as_deref())?;
    let lp_key = keypair_to_libp2p(&identity)?;
    let local_peer_id = lp_key.public().to_peer_id();
    tracing::info!("OpenRemote bootstrap-node PeerId: {local_peer_id}");

    let mut swarm = libp2p::SwarmBuilder::with_existing_identity(lp_key)
        .with_tokio()
        .with_tcp(
            tcp::Config::default(),
            noise::Config::new,
            yamux::Config::default,
        )?
        .with_dns()?
        .with_behaviour(|key| {
            let peer_id = key.public().to_peer_id();
            let store = MemoryStore::new(peer_id);
            let kad_cfg = kad::Config::new(StreamProtocol::new(OPENREMOTE_KAD_PROTOCOL));
            let mut kademlia = kad::Behaviour::with_config(peer_id, store, kad_cfg);
            kademlia.set_mode(Some(kad::Mode::Server));

            let identify = identify::Behaviour::new(identify::Config::new(
                OPENREMOTE_IDENTIFY_PROTOCOL.to_string(),
                key.public(),
            ));
            let rendezvous =
                rendezvous::server::Behaviour::new(rendezvous::server::Config::default());

            BootstrapBehaviour {
                kademlia,
                identify,
                rendezvous,
            }
        })
        .unwrap_or_else(|e| match e {})
        .with_swarm_config(|cfg| cfg.with_idle_connection_timeout(Duration::from_secs(60)))
        .build();

    for addr_str in listen_addrs {
        let addr: Multiaddr = addr_str.parse()?;
        swarm.listen_on(addr)?;
    }

    for peer_str in seed_peers {
        let addr: Multiaddr = peer_str.parse()?;
        if let Err(err) = swarm.dial(addr) {
            tracing::warn!("failed dialing seed peer {peer_str}: {err}");
        }
    }

    loop {
        match swarm.select_next_some().await {
            SwarmEvent::NewListenAddr { address, .. } => {
                tracing::info!("Bootstrap listening on: {address}/p2p/{local_peer_id}");
            }
            SwarmEvent::Behaviour(BootstrapBehaviourEvent::Identify(
                identify::Event::Received { peer_id, info, .. },
            )) => {
                for addr in info.listen_addrs {
                    swarm.behaviour_mut().kademlia.add_address(&peer_id, addr);
                }
            }
            SwarmEvent::Behaviour(BootstrapBehaviourEvent::Rendezvous(
                rendezvous::server::Event::PeerRegistered { peer, registration },
            )) => {
                tracing::debug!(
                    "Rendezvous registered peer {peer} in {}",
                    registration.namespace
                );
            }
            _ => {}
        }
    }
}
