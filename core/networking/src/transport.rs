use std::collections::VecDeque;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use openremote_protocol::{TransportKind, WireEnvelope, MAX_WIRE_MESSAGE_BYTES};
use openremote_security::SessionCipher;
use tokio::sync::{mpsc, watch, Mutex};
use webrtc::api::media_engine::MediaEngine;
use webrtc::api::setting_engine::SettingEngine;
use webrtc::api::APIBuilder;
use webrtc::data_channel::data_channel_message::DataChannelMessage;
use webrtc::data_channel::RTCDataChannel;
use webrtc::ice_transport::ice_candidate::RTCIceCandidateInit;
use webrtc::ice_transport::ice_connection_state::RTCIceConnectionState;
use webrtc::peer_connection::configuration::RTCConfiguration;
use webrtc::peer_connection::sdp::session_description::RTCSessionDescription;
use webrtc::peer_connection::RTCPeerConnection;
use webrtc::stats::StatsReportType;

use crate::error::NetworkError;
use crate::monitor::ConnectionQualityMetrics;
use crate::sdp::{classify_candidate_pair_debug, extract_sdp_dtls_fingerprint};

const CONTROL_CHANNEL_LABEL: &str = "openremote-ctrl";
const FRAME_SINGLE_TAG: u8 = 0x00;
const FRAME_CHUNK_TAG: u8 = 0x01;
const MAX_SCTP_CHUNK_BYTES: usize = 32 * 1024;
const MAX_FRAGMENTS_PER_FRAME: usize = 512;
const MAX_INFLIGHT_REASSEMBLIES: usize = 16;

pub struct PeerSessionTransport {
    pc: Arc<RTCPeerConnection>,
    data_channel: Arc<Mutex<Option<Arc<RTCDataChannel>>>>,
    cipher: Arc<Mutex<Option<SessionCipher>>>,
    local_candidates_rx: mpsc::UnboundedReceiver<RTCIceCandidateInit>,
    ice_state_rx: watch::Receiver<RTCIceConnectionState>,
    inbound_rx: mpsc::UnboundedReceiver<WireEnvelope>,
    dc_open_rx: watch::Receiver<bool>,
}

impl PeerSessionTransport {
    pub async fn new(
        rtc_config: RTCConfiguration,
        is_initiator: bool,
    ) -> Result<Self, NetworkError> {
        let mut media_engine = MediaEngine::default();
        media_engine
            .register_default_codecs()
            .map_err(|e| NetworkError::WebRtc(e.to_string()))?;

        let setting_engine = SettingEngine::default();
        let api = APIBuilder::new()
            .with_media_engine(media_engine)
            .with_setting_engine(setting_engine)
            .build();

        let pc = Arc::new(
            api.new_peer_connection(rtc_config)
                .await
                .map_err(|e| NetworkError::WebRtc(e.to_string()))?,
        );

        let (cand_tx, cand_rx) = mpsc::unbounded_channel();
        pc.on_ice_candidate(Box::new(move |cand| {
            let cand_tx = cand_tx.clone();
            Box::pin(async move {
                if let Some(c) = cand {
                    if let Ok(init) = c.to_json() {
                        let _ = cand_tx.send(init);
                    }
                }
            })
        }));

        let (ice_state_tx, ice_state_rx) = watch::channel(RTCIceConnectionState::New);
        pc.on_ice_connection_state_change(Box::new(move |state| {
            let _ = ice_state_tx.send(state);
            Box::pin(async {})
        }));

        let data_channel: Arc<Mutex<Option<Arc<RTCDataChannel>>>> = Arc::new(Mutex::new(None));
        let cipher: Arc<Mutex<Option<SessionCipher>>> = Arc::new(Mutex::new(None));
        let (inbound_tx, inbound_rx) = mpsc::unbounded_channel();
        let (dc_open_tx, dc_open_rx) = watch::channel(false);

        if is_initiator {
            let dc = pc
                .create_data_channel(CONTROL_CHANNEL_LABEL, None)
                .await
                .map_err(|e| NetworkError::WebRtc(e.to_string()))?;
            wire_data_channel(
                dc.clone(),
                Arc::clone(&cipher),
                inbound_tx.clone(),
                dc_open_tx.clone(),
            );
            *data_channel.lock().await = Some(dc);
        } else {
            let dc_slot = Arc::clone(&data_channel);
            let cipher_clone = Arc::clone(&cipher);
            let inbound_clone = inbound_tx.clone();
            let open_clone = dc_open_tx.clone();
            pc.on_data_channel(Box::new(move |dc: Arc<RTCDataChannel>| {
                let dc_slot = Arc::clone(&dc_slot);
                let cipher_clone = Arc::clone(&cipher_clone);
                let inbound_clone = inbound_clone.clone();
                let open_clone = open_clone.clone();
                Box::pin(async move {
                    if dc.label() == CONTROL_CHANNEL_LABEL {
                        wire_data_channel(dc.clone(), cipher_clone, inbound_clone, open_clone);
                        *dc_slot.lock().await = Some(dc);
                    }
                })
            }));
        }

        Ok(Self {
            pc,
            data_channel,
            cipher,
            local_candidates_rx: cand_rx,
            ice_state_rx,
            inbound_rx,
            dc_open_rx,
        })
    }

    pub async fn create_offer_sdp(
        &self,
    ) -> Result<(RTCSessionDescription, [u8; 32]), NetworkError> {
        let offer = self
            .pc
            .create_offer(None)
            .await
            .map_err(|e| NetworkError::WebRtc(e.to_string()))?;
        let fingerprint = extract_sdp_dtls_fingerprint(&offer.sdp)?;
        self.pc
            .set_local_description(offer.clone())
            .await
            .map_err(|e| NetworkError::WebRtc(e.to_string()))?;
        Ok((offer, fingerprint))
    }

    pub async fn accept_offer_and_create_answer(
        &self,
        offer: RTCSessionDescription,
    ) -> Result<(RTCSessionDescription, [u8; 32], [u8; 32]), NetworkError> {
        let remote_fp = extract_sdp_dtls_fingerprint(&offer.sdp)?;
        self.pc
            .set_remote_description(offer)
            .await
            .map_err(|e| NetworkError::WebRtc(e.to_string()))?;
        let answer = self
            .pc
            .create_answer(None)
            .await
            .map_err(|e| NetworkError::WebRtc(e.to_string()))?;
        let local_fp = extract_sdp_dtls_fingerprint(&answer.sdp)?;
        self.pc
            .set_local_description(answer.clone())
            .await
            .map_err(|e| NetworkError::WebRtc(e.to_string()))?;
        Ok((answer, local_fp, remote_fp))
    }

    pub async fn set_remote_answer(
        &self,
        answer: RTCSessionDescription,
    ) -> Result<[u8; 32], NetworkError> {
        let remote_fp = extract_sdp_dtls_fingerprint(&answer.sdp)?;
        self.pc
            .set_remote_description(answer)
            .await
            .map_err(|e| NetworkError::WebRtc(e.to_string()))?;
        Ok(remote_fp)
    }

    pub async fn add_ice_candidate(
        &self,
        candidate: RTCIceCandidateInit,
    ) -> Result<(), NetworkError> {
        self.pc
            .add_ice_candidate(candidate)
            .await
            .map_err(|e| NetworkError::WebRtc(e.to_string()))
    }

    pub async fn next_local_candidate(&mut self) -> Option<RTCIceCandidateInit> {
        self.local_candidates_rx.recv().await
    }

    pub async fn wait_for_channel_open(&mut self) -> Result<(), NetworkError> {
        while !*self.dc_open_rx.borrow() {
            self.dc_open_rx
                .changed()
                .await
                .map_err(|_| NetworkError::ChannelNotOpen)?;
        }
        Ok(())
    }

    pub async fn install_session_cipher(&self, session_cipher: SessionCipher) {
        *self.cipher.lock().await = Some(session_cipher);
    }

    pub async fn send_encrypted(&self, envelope: &WireEnvelope) -> Result<(), NetworkError> {
        let raw = envelope.encode()?;
        let (seq, ct) = {
            let mut guard = self.cipher.lock().await;
            let cipher = guard.as_mut().ok_or(NetworkError::CipherNotInstalled)?;
            cipher.seal(&raw)?
        };

        let dc = self
            .data_channel
            .lock()
            .await
            .clone()
            .ok_or(NetworkError::ChannelNotOpen)?;

        if ct.len() <= MAX_SCTP_CHUNK_BYTES {
            let mut framed = Vec::with_capacity(1 + 8 + ct.len());
            framed.push(FRAME_SINGLE_TAG);
            framed.extend_from_slice(&seq.to_le_bytes());
            framed.extend_from_slice(&ct);
            dc.send(&Bytes::from(framed))
                .await
                .map_err(|e| NetworkError::WebRtc(e.to_string()))?;
            return Ok(());
        }

        let chunks: Vec<&[u8]> = ct.chunks(MAX_SCTP_CHUNK_BYTES).collect();
        if chunks.len() > MAX_FRAGMENTS_PER_FRAME {
            return Err(NetworkError::InvalidFrame);
        }
        let total = chunks.len() as u16;
        for (idx, piece) in chunks.into_iter().enumerate() {
            let mut framed = Vec::with_capacity(1 + 8 + 2 + 2 + piece.len());
            framed.push(FRAME_CHUNK_TAG);
            framed.extend_from_slice(&seq.to_le_bytes());
            framed.extend_from_slice(&(idx as u16).to_le_bytes());
            framed.extend_from_slice(&total.to_le_bytes());
            framed.extend_from_slice(piece);
            dc.send(&Bytes::from(framed))
                .await
                .map_err(|e| NetworkError::WebRtc(e.to_string()))?;
        }
        Ok(())
    }

    pub async fn recv_encrypted(&mut self) -> Option<WireEnvelope> {
        self.inbound_rx.recv().await
    }

    pub fn take_local_candidates_rx(&mut self) -> mpsc::UnboundedReceiver<RTCIceCandidateInit> {
        let (_tx, rx) = mpsc::unbounded_channel();
        std::mem::replace(&mut self.local_candidates_rx, rx)
    }

    pub fn take_inbound_rx(&mut self) -> mpsc::UnboundedReceiver<WireEnvelope> {
        let (_tx, rx) = mpsc::unbounded_channel();
        std::mem::replace(&mut self.inbound_rx, rx)
    }

    pub fn dc_open_watcher(&self) -> watch::Receiver<bool> {
        self.dc_open_rx.clone()
    }

    pub fn ice_state(&self) -> RTCIceConnectionState {
        *self.ice_state_rx.borrow()
    }

    pub async fn wait_ready_with_timeout(&self, timeout: Duration) -> Result<(), NetworkError> {
        let mut rx = self.dc_open_rx.clone();
        tokio::time::timeout(timeout, async {
            while !*rx.borrow() {
                if rx.changed().await.is_err() {
                    return Err(NetworkError::ChannelNotOpen);
                }
            }
            Ok(())
        })
        .await
        .map_err(|_| NetworkError::ChannelNotOpen)?
    }

    pub async fn selected_transport_route(
        &self,
        relay_label: &str,
    ) -> Option<(openremote_protocol::TransportKind, String, String)> {
        let sctp = self.pc.sctp();
        let dtls = sctp.transport();
        let ice = dtls.ice_transport();
        let pair = ice.get_selected_candidate_pair().await?;
        let pair_debug = format!("{pair:?}");
        let kind = classify_candidate_pair_debug(&pair_debug, relay_label);
        Some((kind, pair_debug, String::new()))
    }

    pub async fn collect_diagnostics(
        &self,
        relay_label: &str,
        measured_rtt_ms: Option<u32>,
        fallback_bitrate_kbps: u32,
    ) -> ConnectionQualityMetrics {
        let (route, local_cand, remote_cand) = self
            .selected_transport_route(relay_label)
            .await
            .unwrap_or((TransportKind::DirectP2p, String::new(), String::new()));

        let report = self.pc.get_stats().await;
        let mut best_rtt_ms = 0u32;
        let mut best_loss_ppm = 0u32;
        let mut best_bitrate_kbps = fallback_bitrate_kbps;

        for entry in report.reports.values() {
            if let StatsReportType::CandidatePair(cp) = entry {
                if cp.nominated || best_rtt_ms == 0 {
                    if cp.current_round_trip_time > 0.0 {
                        best_rtt_ms = (cp.current_round_trip_time * 1000.0).round() as u32;
                    }
                    if cp.available_outgoing_bitrate > 0.0 {
                        best_bitrate_kbps =
                            ((cp.available_outgoing_bitrate / 1000.0).round() as u32).max(1);
                    }
                    if cp.requests_sent > cp.responses_received && cp.requests_sent > 2 {
                        let lost = cp.requests_sent.saturating_sub(cp.responses_received);
                        best_loss_ppm = ((lost.saturating_mul(1_000_000)) / cp.requests_sent)
                            .min(1_000_000) as u32;
                    }
                    if cp.nominated {
                        break;
                    }
                }
            }
        }

        if best_rtt_ms == 0 {
            best_rtt_ms = measured_rtt_ms.unwrap_or(0);
        }

        ConnectionQualityMetrics {
            route,
            local_candidate: local_cand,
            remote_candidate: remote_cand,
            rtt_ms: best_rtt_ms,
            packet_loss_ppm: best_loss_ppm,
            bitrate_kbps: best_bitrate_kbps,
        }
    }

    pub async fn close(&self) -> Result<(), NetworkError> {
        self.pc
            .close()
            .await
            .map_err(|e| NetworkError::WebRtc(e.to_string()))
    }
}

struct PartialFrame {
    seq: u64,
    total_chunks: usize,
    received_chunks: usize,
    total_bytes: usize,
    chunks: Vec<Option<Vec<u8>>>,
}

#[derive(Default)]
struct FragReassembler {
    pending: VecDeque<PartialFrame>,
}

impl FragReassembler {
    fn push(&mut self, seq: u64, idx: usize, total: usize, data: &[u8]) -> Option<(u64, Vec<u8>)> {
        if !(2..=MAX_FRAGMENTS_PER_FRAME).contains(&total) || idx >= total || data.is_empty() {
            return None;
        }
        let pos = match self.pending.iter().position(|p| p.seq == seq) {
            Some(i) => i,
            None => {
                if self.pending.len() >= MAX_INFLIGHT_REASSEMBLIES {
                    self.pending.pop_front();
                }
                self.pending.push_back(PartialFrame {
                    seq,
                    total_chunks: total,
                    received_chunks: 0,
                    total_bytes: 0,
                    chunks: vec![None; total],
                });
                self.pending.len() - 1
            }
        };

        let mut drop_entry = false;
        let mut ready = false;
        if let Some(entry) = self.pending.get_mut(pos) {
            if entry.total_chunks != total {
                drop_entry = true;
            } else if entry.chunks[idx].is_none() {
                if entry.total_bytes.saturating_add(data.len()) > MAX_WIRE_MESSAGE_BYTES + 64 {
                    drop_entry = true;
                } else {
                    entry.total_bytes += data.len();
                    entry.chunks[idx] = Some(data.to_vec());
                    entry.received_chunks += 1;
                    ready = entry.received_chunks == entry.total_chunks;
                }
            }
        }

        if drop_entry {
            self.pending.remove(pos);
            return None;
        }
        if !ready {
            return None;
        }

        let completed = self.pending.remove(pos)?;
        let mut out = Vec::with_capacity(completed.total_bytes);
        for part in completed.chunks.into_iter().flatten() {
            out.extend_from_slice(&part);
        }
        Some((completed.seq, out))
    }
}

fn wire_data_channel(
    dc: Arc<RTCDataChannel>,
    cipher: Arc<Mutex<Option<SessionCipher>>>,
    inbound_tx: mpsc::UnboundedSender<WireEnvelope>,
    dc_open_tx: watch::Sender<bool>,
) {
    let open_tx = dc_open_tx.clone();
    dc.on_open(Box::new(move || {
        let _ = open_tx.send(true);
        Box::pin(async {})
    }));

    let reassembler = Arc::new(Mutex::new(FragReassembler::default()));
    dc.on_message(Box::new(move |msg: DataChannelMessage| {
        let cipher = Arc::clone(&cipher);
        let inbound_tx = inbound_tx.clone();
        let reassembler = Arc::clone(&reassembler);
        Box::pin(async move {
            let (seq, ct) = match msg.data.first().copied() {
                Some(FRAME_SINGLE_TAG) => {
                    if msg.data.len() <= 9 {
                        return;
                    }
                    let mut seq_bytes = [0u8; 8];
                    seq_bytes.copy_from_slice(&msg.data[1..9]);
                    (u64::from_le_bytes(seq_bytes), msg.data[9..].to_vec())
                }
                Some(FRAME_CHUNK_TAG) => {
                    if msg.data.len() <= 13 {
                        return;
                    }
                    let mut seq_bytes = [0u8; 8];
                    seq_bytes.copy_from_slice(&msg.data[1..9]);
                    let seq = u64::from_le_bytes(seq_bytes);
                    let idx = u16::from_le_bytes([msg.data[9], msg.data[10]]) as usize;
                    let total = u16::from_le_bytes([msg.data[11], msg.data[12]]) as usize;
                    let mut rx = reassembler.lock().await;
                    let Some(done) = rx.push(seq, idx, total, &msg.data[13..]) else {
                        return;
                    };
                    done
                }
                _ => return,
            };

            let plaintext = {
                let mut guard = cipher.lock().await;
                let Some(c) = guard.as_mut() else {
                    return;
                };
                match c.open(seq, &ct) {
                    Ok(pt) => pt,
                    Err(_) => return,
                }
            };
            if let Ok(env) = WireEnvelope::decode(&plaintext) {
                let _ = inbound_tx.send(env);
            }
        })
    }));
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use openremote_identity::{IdentityKeypair, RevocationList};
    use openremote_protocol::{
        AuthMethod, SessionControl, SessionPermissions, TransportKind, WireMessage,
    };
    use openremote_security::{respond_to_client_hello, HandshakeContext};

    use super::*;
    use crate::config::{build_rtc_configuration, ConnectivityStage, NetworkConfig};

    #[tokio::test]
    async fn direct_webrtc_p2p_session_with_dtls_bound_e2ee() {
        let net_cfg = NetworkConfig::default();
        let rtc_cfg_a = build_rtc_configuration(&net_cfg, ConnectivityStage::DirectFirst).unwrap();
        let rtc_cfg_b = build_rtc_configuration(&net_cfg, ConnectivityStage::DirectFirst).unwrap();

        let initiator = PeerSessionTransport::new(rtc_cfg_a, true).await.unwrap();
        let responder = PeerSessionTransport::new(rtc_cfg_b, false).await.unwrap();

        let client_id = IdentityKeypair::generate();
        let host_id = IdentityKeypair::generate();
        let revocations = RevocationList::new();
        let now = 1_750_000_000_000;

        let (offer, offer_fp) = initiator.create_offer_sdp().await.unwrap();
        let (ctx, client_hello) = HandshakeContext::initiate(
            &client_id,
            Some(host_id.device_id()),
            offer_fp,
            SessionPermissions::full_control(),
            now,
        );

        let (answer, answer_fp, seen_offer_fp) = responder
            .accept_offer_and_create_answer(offer)
            .await
            .unwrap();
        assert_eq!(seen_offer_fp, offer_fp);

        let accepted = respond_to_client_hello(
            &host_id,
            &client_hello,
            answer_fp,
            vec![AuthMethod::TemporaryPassword],
            &revocations,
            now,
        )
        .unwrap();

        let seen_answer_fp = initiator.set_remote_answer(answer).await.unwrap();
        assert_eq!(seen_answer_fp, answer_fp);

        let completed = ctx
            .complete_with_server_hello(
                &accepted.server_hello,
                &revocations,
                &client_id.device_id(),
                now,
            )
            .unwrap();

        initiator
            .install_session_cipher(SessionCipher::new_initiator(&completed.session_keys))
            .await;
        responder
            .install_session_cipher(SessionCipher::new_responder(&accepted.session_keys))
            .await;

        let pc_init_ref = Arc::clone(&initiator.pc);
        let pc_resp_ref = Arc::clone(&responder.pc);

        let init_cand_task = tokio::spawn(async move {
            let mut init = initiator;
            let mut open_rx = init.dc_open_watcher();
            let _ = tokio::time::timeout(Duration::from_secs(5), async {
                while !*open_rx.borrow() {
                    tokio::select! {
                        cand = init.next_local_candidate() => {
                            if let Some(c) = cand {
                                let _ = pc_resp_ref.add_ice_candidate(c).await;
                            }
                        }
                        res = open_rx.changed() => {
                            if res.is_err() {
                                break;
                            }
                        }
                    }
                }
            })
            .await;
            init
        });
        let resp_cand_task = tokio::spawn(async move {
            let mut resp = responder;
            let mut open_rx = resp.dc_open_watcher();
            let _ = tokio::time::timeout(Duration::from_secs(5), async {
                while !*open_rx.borrow() {
                    tokio::select! {
                        cand = resp.next_local_candidate() => {
                            if let Some(c) = cand {
                                let _ = pc_init_ref.add_ice_candidate(c).await;
                            }
                        }
                        res = open_rx.changed() => {
                            if res.is_err() {
                                break;
                            }
                        }
                    }
                }
            })
            .await;
            resp
        });

        let init = init_cand_task.await.unwrap();
        let mut resp = resp_cand_task.await.unwrap();

        let _ = init
            .send_encrypted(&WireEnvelope::new(
                1,
                WireMessage::Control(SessionControl::Heartbeat { timestamp_ms: 42 }),
            ))
            .await;

        let received = tokio::time::timeout(Duration::from_secs(5), resp.recv_encrypted())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            received.payload,
            WireMessage::Control(SessionControl::Heartbeat { timestamp_ms: 42 })
        );

        if let Some((route, _, _)) = init.selected_transport_route("").await {
            assert_eq!(route, TransportKind::DirectLan);
        }
        let metrics = init.collect_diagnostics("", Some(3), 1200).await;
        assert!(metrics.rtt_ms > 0);
        assert!(metrics.bitrate_kbps > 0);

        let _ = init.close().await;
        let _ = resp.close().await;
    }

    #[tokio::test]
    async fn wait_ready_with_timeout_fails_when_peer_does_not_answer() {
        let net_cfg = NetworkConfig::default();
        let rtc = build_rtc_configuration(&net_cfg, ConnectivityStage::DirectFirst).unwrap();
        let transport = PeerSessionTransport::new(rtc, true).await.unwrap();
        let res = transport
            .wait_ready_with_timeout(Duration::from_millis(60))
            .await;
        assert!(matches!(res, Err(NetworkError::ChannelNotOpen)));
        let _ = transport.close().await;
    }
}
