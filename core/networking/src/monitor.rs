use std::net::{IpAddr, UdpSocket};

use openremote_protocol::TransportKind;
use serde::{Deserialize, Serialize};

#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct ConnectionQualityMetrics {
    pub route: TransportKind,
    pub local_candidate: String,
    pub remote_candidate: String,
    pub rtt_ms: u32,
    pub packet_loss_ppm: u32,
    pub bitrate_kbps: u32,
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct NetworkSnapshot {
    pub primary_ipv4: Option<IpAddr>,
    pub primary_ipv6: Option<IpAddr>,
}

/// Probes OS outbound route tables (without transmitting packets) to detect
/// local network interface changes that require ICE restart or reconnection.
#[derive(Debug, Default)]
pub struct NetworkInterfaceMonitor {
    last: Option<NetworkSnapshot>,
}

impl NetworkInterfaceMonitor {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn probe_current() -> NetworkSnapshot {
        NetworkSnapshot {
            primary_ipv4: probe_route_ip("192.0.2.1:80"),
            primary_ipv6: probe_route_ip("[2001:db8::1]:80"),
        }
    }

    /// Returns `Some(new_snapshot)` whenever the primary IPv4/IPv6 interface changes.
    pub fn poll_changed(&mut self) -> Option<NetworkSnapshot> {
        let current = Self::probe_current();
        if self.last.as_ref() != Some(&current) {
            let changed = self.last.is_some();
            self.last = Some(current.clone());
            if changed {
                return Some(current);
            }
        }
        None
    }
}

fn probe_route_ip(target: &str) -> Option<IpAddr> {
    let bind_addr = if target.starts_with('[') {
        "[::]:0"
    } else {
        "0.0.0.0:0"
    };
    let sock = UdpSocket::bind(bind_addr).ok()?;
    sock.connect(target).ok()?;
    sock.local_addr().ok().map(|a| a.ip())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn monitor_tracks_baseline_and_does_not_spuriously_trigger() {
        let mut monitor = NetworkInterfaceMonitor::new();
        assert!(monitor.poll_changed().is_none());
        assert!(monitor.poll_changed().is_none());
    }
}
