use std::fs;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use openremote_discovery::{
    DiscoveryServerProfile, PeerAnnouncement, PlatformKind, SelfHostedDiscoveryClient,
    DEFAULT_RECORD_TTL_MS,
};
use openremote_discovery_server::DiscoveryServerConfig;
use openremote_file_transfer::{FileTransferManager, TransferState};
use openremote_identity::{IdentityKeypair, RevocationList, RevocationReason};
use openremote_media::{ImaAdpcmDecoder, ImaAdpcmEncoder, RgbaDeltaCodec};
use openremote_networking::{
    build_rtc_configuration, configured_relay_label, negotiate_stage_policy, ConnectivityStage,
    NetworkConfig, NetworkError, PeerSessionTransport, TurnServerConfig,
};
use openremote_protocol::{
    AuthCredential, AuthMethod, AuthResult, ClipboardMessage, CodecKind, FileTransferMessage,
    HandshakeMessage, InputEvent, MediaFrame, MouseButton, SessionControl, SessionPermissions,
    SignalingPayload, TransportKind, WireEnvelope, WireMessage,
};
use openremote_security::{
    respond_to_client_hello, HandshakeContext, PasswordManager, SecurityError, SessionCipher,
    SessionGuard, TemporaryPasswordStore,
};
use openremote_signaling::{
    fetch_turn_credentials, SignalingClient, SignalingEvent, SignalingProfile,
};
use openremote_signaling_server::SignalingServerConfig;
use webrtc::ice_transport::ice_candidate::RTCIceCandidateInit;
use webrtc::peer_connection::policy::ice_transport_policy::RTCIceTransportPolicy;
use webrtc::peer_connection::sdp::session_description::RTCSessionDescription;

static TEMP_SEQ: AtomicU64 = AtomicU64::new(1);

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

struct TempWorkspace {
    root: PathBuf,
}

impl TempWorkspace {
    fn new(prefix: &str) -> Self {
        let id = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let root = std::env::temp_dir().join(format!("{prefix}-{}-{id}", now_ms()));
        fs::create_dir_all(&root).unwrap();
        Self { root }
    }
}

impl Drop for TempWorkspace {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

#[tokio::test]
async fn full_e2e_discovery_signaling_webrtc_media_file_transfer_and_diagnostics() {
    let tmp = TempWorkspace::new("openremote-e2e");
    let host_dir = tmp.root.join("host");
    let viewer_dir = tmp.root.join("viewer");
    fs::create_dir_all(&host_dir).unwrap();
    fs::create_dir_all(&viewer_dir).unwrap();

    let host_id = IdentityKeypair::generate();
    let viewer_id = IdentityKeypair::generate();
    let revocations = RevocationList::new();
    let now = now_ms();

    // 1. Launch self-hosted discovery-server on an ephemeral localhost port.
    let disc_cfg = DiscoveryServerConfig {
        bind_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
        ..Default::default()
    };
    let disc_state = openremote_discovery_server::build_state(disc_cfg)
        .await
        .unwrap();
    let disc_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let disc_addr = disc_listener.local_addr().unwrap();
    let disc_task = tokio::spawn(async move {
        let app = openremote_discovery_server::router(disc_state)
            .into_make_service_with_connect_info::<SocketAddr>();
        let _ = axum::serve(disc_listener, app).await;
    });

    // 2. Launch self-hosted signaling-server with ephemeral coturn HMAC secret.
    let sig_cfg = SignalingServerConfig {
        bind_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
        turn_urls: vec!["turn:relay.selfhost.local:3478".into()],
        turn_shared_secret: Some("e2e-shared-turn-secret-0123456789abcdef".into()),
        ..Default::default()
    };
    let sig_state = openremote_signaling_server::build_state(sig_cfg);
    let sig_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let sig_addr = sig_listener.local_addr().unwrap();
    let sig_task = tokio::spawn(async move {
        let app = openremote_signaling_server::router(sig_state)
            .into_make_service_with_connect_info::<SocketAddr>();
        let _ = axum::serve(sig_listener, app).await;
    });

    let ws_url = format!("ws://{sig_addr}/v1/ws");
    let sig_http_url = format!("http://{sig_addr}");

    // Verify authenticated ephemeral TURN credential issuance.
    let turn_creds = fetch_turn_credentials(&sig_http_url, None, &viewer_id)
        .await
        .unwrap();
    assert_eq!(
        turn_creds.urls,
        vec!["turn:relay.selfhost.local:3478".to_string()]
    );
    assert!(!turn_creds.username.is_empty());
    assert!(!turn_creds.password.is_empty());
    assert!(turn_creds.ttl_secs > 0);

    // 3. Discovery registration + signed lookup by DeviceId and numeric ID.
    let disc_client = SelfHostedDiscoveryClient::new(&DiscoveryServerProfile {
        name: "local-e2e".into(),
        base_url: format!("http://{disc_addr}"),
        community_access_token: None,
    })
    .unwrap();
    let announcement = PeerAnnouncement::create_signed(
        &host_id,
        "Studio Workstation",
        PlatformKind::Windows,
        vec![],
        Some(ws_url.clone()),
        None,
        now,
        DEFAULT_RECORD_TTL_MS,
    )
    .unwrap();
    disc_client
        .register(&host_id, announcement, now)
        .await
        .unwrap();

    let by_dev = disc_client
        .lookup_device(&viewer_id, &host_id.device_id(), &revocations, now)
        .await
        .unwrap()
        .expect("host must resolve by DeviceId");
    assert_eq!(by_dev.display_name, "Studio Workstation");
    assert_eq!(by_dev.signaling_url.as_deref(), Some(ws_url.as_str()));

    let by_num = disc_client
        .lookup_numeric(&viewer_id, host_id.numeric_id(), &revocations, now)
        .await
        .unwrap();
    assert_eq!(by_num.len(), 1);
    assert_eq!(by_num[0].device_id, host_id.device_id());

    // 4. WebSocket signaling challenge-response authentication for both peers.
    let sig_profile = SignalingProfile {
        name: "local-e2e".into(),
        ws_url,
        community_access_token: None,
    };
    let mut host_sig = SignalingClient::connect(&sig_profile, &host_id)
        .await
        .unwrap();
    let mut viewer_sig = SignalingClient::connect(&sig_profile, &viewer_id)
        .await
        .unwrap();

    // 5. Direct-first WebRTC setup + DTLS-bound Ed25519/X25519 handshake over real signaling.
    let net_cfg = NetworkConfig::default();
    let rtc_viewer = build_rtc_configuration(&net_cfg, ConnectivityStage::DirectFirst).unwrap();
    let rtc_host = build_rtc_configuration(&net_cfg, ConnectivityStage::DirectFirst).unwrap();

    let mut viewer_tx_raw = PeerSessionTransport::new(rtc_viewer, true).await.unwrap();
    let mut host_tx_raw = PeerSessionTransport::new(rtc_host, false).await.unwrap();
    let mut viewer_cands = viewer_tx_raw.take_local_candidates_rx();
    let mut viewer_inbound = viewer_tx_raw.take_inbound_rx();
    let mut host_cands = host_tx_raw.take_local_candidates_rx();
    let mut host_inbound = host_tx_raw.take_inbound_rx();

    let viewer_tx = Arc::new(viewer_tx_raw);
    let host_tx = Arc::new(host_tx_raw);

    let (offer, offer_fp) = viewer_tx.create_offer_sdp().await.unwrap();
    let (hs_ctx, client_hello) = HandshakeContext::initiate(
        &viewer_id,
        Some(host_id.device_id()),
        offer_fp,
        SessionPermissions::full_control(),
        now,
    );
    viewer_sig
        .send_payload(
            host_id.device_id(),
            SignalingPayload::SdpOffer {
                sdp: offer.sdp,
                hello_bytes: postcard::to_allocvec(&client_hello).unwrap(),
            },
        )
        .unwrap();

    let (offer_sdp, recv_hello) = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            match host_sig.next_event().await.expect("host signaling event") {
                SignalingEvent::Deliver {
                    from_device_id,
                    payload: SignalingPayload::SdpOffer { sdp, hello_bytes },
                } => {
                    assert_eq!(from_device_id, viewer_id.device_id());
                    let hello: HandshakeMessage = postcard::from_bytes(&hello_bytes).unwrap();
                    break (sdp, hello);
                }
                _ => continue,
            }
        }
    })
    .await
    .unwrap();

    let (answer, answer_fp, seen_offer_fp) = host_tx
        .accept_offer_and_create_answer(RTCSessionDescription::offer(offer_sdp).unwrap())
        .await
        .unwrap();
    assert_eq!(seen_offer_fp, offer_fp);

    let accepted = respond_to_client_hello(
        &host_id,
        &recv_hello,
        answer_fp,
        vec![AuthMethod::TemporaryPassword],
        &revocations,
        now,
    )
    .unwrap();
    host_sig
        .send_payload(
            viewer_id.device_id(),
            SignalingPayload::SdpAnswer {
                sdp: answer.sdp,
                hello_bytes: postcard::to_allocvec(&accepted.server_hello).unwrap(),
            },
        )
        .unwrap();

    let (answer_sdp, recv_server_hello) = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            match viewer_sig
                .next_event()
                .await
                .expect("viewer signaling event")
            {
                SignalingEvent::Deliver {
                    from_device_id,
                    payload: SignalingPayload::SdpAnswer { sdp, hello_bytes },
                } => {
                    assert_eq!(from_device_id, host_id.device_id());
                    let hello: HandshakeMessage = postcard::from_bytes(&hello_bytes).unwrap();
                    break (sdp, hello);
                }
                _ => continue,
            }
        }
    })
    .await
    .unwrap();

    let seen_answer_fp = viewer_tx
        .set_remote_answer(RTCSessionDescription::answer(answer_sdp).unwrap())
        .await
        .unwrap();
    assert_eq!(seen_answer_fp, answer_fp);

    let completed = hs_ctx
        .complete_with_server_hello(
            &recv_server_hello,
            &revocations,
            &viewer_id.device_id(),
            now,
        )
        .unwrap();
    assert_eq!(
        completed.session_keys.sas_code,
        accepted.session_keys.sas_code
    );

    viewer_tx
        .install_session_cipher(SessionCipher::new_initiator(&completed.session_keys))
        .await;
    host_tx
        .install_session_cipher(SessionCipher::new_responder(&accepted.session_keys))
        .await;

    // 6. Pump trickle ICE candidates through live signaling server until DataChannel opens.
    let mut host_sig_events = host_sig.take_events_rx();
    let mut viewer_sig_events = viewer_sig.take_events_rx();
    let host_sig = Arc::new(host_sig);
    let viewer_sig = Arc::new(viewer_sig);

    let viewer_peer = host_id.device_id();
    let host_peer = viewer_id.device_id();
    let v_sig_send = Arc::clone(&viewer_sig);
    let h_sig_send = Arc::clone(&host_sig);

    let t_vc = tokio::spawn(async move {
        while let Some(c) = viewer_cands.recv().await {
            let _ = v_sig_send.send_payload(
                viewer_peer,
                SignalingPayload::IceCandidate {
                    candidate: c.candidate,
                    sdp_mid: c.sdp_mid,
                    sdp_mline_index: c.sdp_mline_index,
                },
            );
        }
    });
    let t_hc = tokio::spawn(async move {
        while let Some(c) = host_cands.recv().await {
            let _ = h_sig_send.send_payload(
                host_peer,
                SignalingPayload::IceCandidate {
                    candidate: c.candidate,
                    sdp_mid: c.sdp_mid,
                    sdp_mline_index: c.sdp_mline_index,
                },
            );
        }
    });
    let h_tx_ice = Arc::clone(&host_tx);
    let t_hi = tokio::spawn(async move {
        while let Some(ev) = host_sig_events.recv().await {
            if let SignalingEvent::Deliver {
                payload:
                    SignalingPayload::IceCandidate {
                        candidate,
                        sdp_mid,
                        sdp_mline_index,
                    },
                ..
            } = ev
            {
                let _ = h_tx_ice
                    .add_ice_candidate(RTCIceCandidateInit {
                        candidate,
                        sdp_mid,
                        sdp_mline_index,
                        username_fragment: None,
                    })
                    .await;
            }
        }
    });
    let v_tx_ice = Arc::clone(&viewer_tx);
    let t_vi = tokio::spawn(async move {
        while let Some(ev) = viewer_sig_events.recv().await {
            if let SignalingEvent::Deliver {
                payload:
                    SignalingPayload::IceCandidate {
                        candidate,
                        sdp_mid,
                        sdp_mline_index,
                    },
                ..
            } = ev
            {
                let _ = v_tx_ice
                    .add_ice_candidate(RTCIceCandidateInit {
                        candidate,
                        sdp_mid,
                        sdp_mline_index,
                        username_fragment: None,
                    })
                    .await;
            }
        }
    });

    tokio::try_join!(
        viewer_tx.wait_ready_with_timeout(Duration::from_secs(12)),
        host_tx.wait_ready_with_timeout(Duration::from_secs(12))
    )
    .expect("WebRTC DataChannel should establish over direct P2P");

    // 7. Temporary session password authentication inside the E2EE WebRTC channel.
    let mut pw_store = TemporaryPasswordStore::new();
    let issued = pw_store.issue(120_000, now).unwrap();

    viewer_tx
        .send_encrypted(&WireEnvelope::new(
            1,
            WireMessage::Handshake(HandshakeMessage::AuthResponse {
                method: AuthMethod::TemporaryPassword,
                credential: AuthCredential::Password {
                    secret: issued.plaintext_once.to_string(),
                },
            }),
        ))
        .await
        .unwrap();

    let auth_msg = tokio::time::timeout(Duration::from_secs(5), host_inbound.recv())
        .await
        .unwrap()
        .unwrap();
    let secret = match auth_msg.payload {
        WireMessage::Handshake(HandshakeMessage::AuthResponse {
            credential: AuthCredential::Password { secret },
            ..
        }) => secret,
        other => panic!("unexpected auth msg: {other:?}"),
    };
    assert!(pw_store.verify(&secret, now).unwrap());
    let granted = SessionPermissions::full_control();
    let mut guard = SessionGuard::new(viewer_id.device_id(), true, granted, now + 60_000);
    assert!(guard.is_active(now));

    host_tx
        .send_encrypted(&WireEnvelope::new(
            1,
            WireMessage::Handshake(HandshakeMessage::AuthResult(AuthResult {
                accepted: true,
                granted_permissions: granted,
                session_expires_at_ms: guard.expires_at_ms,
                reason: "ok".into(),
            })),
        ))
        .await
        .unwrap();
    let v_auth = tokio::time::timeout(Duration::from_secs(5), viewer_inbound.recv())
        .await
        .unwrap()
        .unwrap();
    assert!(matches!(
        v_auth.payload,
        WireMessage::Handshake(HandshakeMessage::AuthResult(AuthResult {
            accepted: true,
            ..
        }))
    ));

    // 8. Live encoded Video + Audio + Input + Clipboard + mid-session permission update.
    let mut vid_enc = RgbaDeltaCodec::new();
    let mut vid_dec = RgbaDeltaCodec::new();
    let raw_rgba = vec![0x4Au8; 16 * 16 * 4];
    let (keyframe, vid_pkt) = vid_enc.encode_frame(16, 16, &raw_rgba, true);
    let pcm_in: Vec<i16> = (0..128).map(|i| ((i % 16) as i16) * 1000).collect();
    let aud_pkt = ImaAdpcmEncoder::encode_packet(2, &pcm_in);

    host_tx
        .send_encrypted(&WireEnvelope::new(
            2,
            WireMessage::MediaFrame(MediaFrame::Video {
                codec: CodecKind::RgbaLz4Tiles,
                monitor_id: 0,
                width: 16,
                height: 16,
                keyframe,
                timestamp_us: 100,
                data: vid_pkt,
            }),
        ))
        .await
        .unwrap();
    host_tx
        .send_encrypted(&WireEnvelope::new(
            3,
            WireMessage::MediaFrame(MediaFrame::Audio {
                codec: CodecKind::ImaAdpcm,
                sample_rate: 48_000,
                channels: 2,
                timestamp_us: 100,
                data: aud_pkt,
            }),
        ))
        .await
        .unwrap();

    let v_m1 = tokio::time::timeout(Duration::from_secs(5), viewer_inbound.recv())
        .await
        .unwrap()
        .unwrap();
    if let WireMessage::MediaFrame(MediaFrame::Video {
        width,
        height,
        data,
        ..
    }) = v_m1.payload
    {
        let decoded = vid_dec.decode_frame(width, height, &data).unwrap();
        assert_eq!(decoded, raw_rgba);
    } else {
        panic!("expected video frame");
    }

    let v_m2 = tokio::time::timeout(Duration::from_secs(5), viewer_inbound.recv())
        .await
        .unwrap()
        .unwrap();
    if let WireMessage::MediaFrame(MediaFrame::Audio { data, .. }) = v_m2.payload {
        let (ch, pcm_out) = ImaAdpcmDecoder::decode_packet(&data).unwrap();
        assert_eq!(ch, 2);
        assert_eq!(pcm_out.len(), pcm_in.len());
    } else {
        panic!("expected audio frame");
    }

    // Viewer -> Host input & clipboard + Host mid-session permission downgrade.
    viewer_tx
        .send_encrypted(&WireEnvelope::new(
            2,
            WireMessage::Input(InputEvent::MouseButton {
                button: MouseButton::Left,
                pressed: true,
            }),
        ))
        .await
        .unwrap();
    viewer_tx
        .send_encrypted(&WireEnvelope::new(
            3,
            WireMessage::Clipboard(ClipboardMessage::TextUtf8 {
                text: "OpenRemote E2E Clipboard".into(),
                timestamp_ms: now,
            }),
        ))
        .await
        .unwrap();

    let h_in1 = tokio::time::timeout(Duration::from_secs(5), host_inbound.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        h_in1.payload,
        WireMessage::Input(InputEvent::MouseButton {
            button: MouseButton::Left,
            pressed: true,
        })
    );
    let h_in2 = tokio::time::timeout(Duration::from_secs(5), host_inbound.recv())
        .await
        .unwrap()
        .unwrap();
    assert!(matches!(
        h_in2.payload,
        WireMessage::Clipboard(ClipboardMessage::TextUtf8 { .. })
    ));

    let downgraded = SessionPermissions {
        remote_input: false,
        ..granted
    };
    guard.update_permissions(downgraded);
    host_tx
        .send_encrypted(&WireEnvelope::new(
            4,
            WireMessage::Control(SessionControl::PermissionUpdate(downgraded)),
        ))
        .await
        .unwrap();
    let v_perm = tokio::time::timeout(Duration::from_secs(5), viewer_inbound.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        v_perm.payload,
        WireMessage::Control(SessionControl::PermissionUpdate(downgraded))
    );

    // 9. E2EE Chunked BLAKE3 file transfer over live WebRTC DataChannel.
    let src_file = host_dir.join("payload.bin");
    let src_bytes: Vec<u8> = (0..140_000usize).map(|i| (i % 251) as u8).collect();
    fs::write(&src_file, &src_bytes).unwrap();
    let expected_digest = *blake3::hash(&src_bytes).as_bytes();

    let mut host_ft = FileTransferManager::new(host_dir.clone());
    let mut viewer_ft = FileTransferManager::new(viewer_dir.clone());
    let (tx_id, offer_msg) = host_ft
        .prepare_send(&src_file, "nested/sample.bin".into(), &downgraded)
        .unwrap();

    host_tx
        .send_encrypted(&WireEnvelope::new(5, WireMessage::FileTransfer(offer_msg)))
        .await
        .unwrap();
    let v_offer = tokio::time::timeout(Duration::from_secs(5), viewer_inbound.recv())
        .await
        .unwrap()
        .unwrap();
    let WireMessage::FileTransfer(ft_offer) = v_offer.payload else {
        panic!("expected file offer");
    };
    let accept_msg = viewer_ft
        .handle_message(ft_offer, &downgraded)
        .unwrap()
        .unwrap();
    viewer_tx
        .send_encrypted(&WireEnvelope::new(4, WireMessage::FileTransfer(accept_msg)))
        .await
        .unwrap();
    let h_accept = tokio::time::timeout(Duration::from_secs(5), host_inbound.recv())
        .await
        .unwrap()
        .unwrap();
    let WireMessage::FileTransfer(ft_accept) = h_accept.payload else {
        panic!("expected file accept");
    };
    host_ft.handle_message(ft_accept, &downgraded).unwrap();

    let mut h_seq = 6u64;
    let mut verified_complete = false;
    while let Some(chunk_msg) = host_ft.next_outbound_chunk(tx_id, &downgraded).unwrap() {
        host_tx
            .send_encrypted(&WireEnvelope::new(
                h_seq,
                WireMessage::FileTransfer(chunk_msg),
            ))
            .await
            .unwrap();
        h_seq += 1;

        let v_chunk = tokio::time::timeout(Duration::from_secs(5), viewer_inbound.recv())
            .await
            .unwrap()
            .unwrap();
        let WireMessage::FileTransfer(ft_chunk) = v_chunk.payload else {
            panic!("expected file chunk");
        };
        if let Some(reply) = viewer_ft.handle_message(ft_chunk, &downgraded).unwrap() {
            if let FileTransferMessage::Complete { verified, .. } = reply {
                verified_complete = verified;
            }
        }
    }
    assert!(verified_complete);
    let received_bytes = fs::read(viewer_dir.join("nested/sample.bin")).unwrap();
    assert_eq!(*blake3::hash(&received_bytes).as_bytes(), expected_digest);
    let viewer_prog = viewer_ft.progress_list();
    assert!(viewer_prog
        .iter()
        .any(|p| p.transfer_id == tx_id && p.state == TransferState::Completed && p.verified));

    // 10. Connection route & quality diagnostics reporting.
    let diag = viewer_tx.collect_diagnostics("", Some(4), 1_500).await;
    assert_eq!(diag.route, TransportKind::DirectLan);
    assert!(diag.rtt_ms > 0);
    assert!(diag.bitrate_kbps > 0);

    t_vc.abort();
    t_hc.abort();
    t_hi.abort();
    t_vi.abort();
    disc_task.abort();
    sig_task.abort();
}

#[test]
fn security_revocation_replay_auth_and_relay_policy_enforced() {
    let now = 1_750_000_000_000u64;
    let host_id = IdentityKeypair::generate();
    let viewer_id = IdentityKeypair::generate();

    // 1. Argon2id hash & temporary password expiration / mismatch checks.
    let stored_hash = PasswordManager::hash_password("CorrectHorseBattery99").unwrap();
    assert!(!stored_hash.contains("CorrectHorseBattery99"));
    assert!(PasswordManager::verify_password("CorrectHorseBattery99", &stored_hash).unwrap());
    assert!(!PasswordManager::verify_password("WrongPassword", &stored_hash).unwrap());

    let mut temp_store = TemporaryPasswordStore::new();
    let issued = temp_store.issue(10_000, now).unwrap();
    assert!(temp_store
        .verify(&issued.plaintext_once, now + 1_000)
        .unwrap());
    assert!(!temp_store.verify("INVALID12345", now + 1_000).unwrap());
    assert!(!temp_store
        .verify(&issued.plaintext_once, now + 20_000)
        .unwrap());
    temp_store.invalidate();
    assert!(!temp_store.verify(&issued.plaintext_once, now).unwrap());

    // 2. DTLS-bound handshake + ChaCha20-Poly1305 replay protection & tamper rejection.
    let (ctx, client_hello) = HandshakeContext::initiate(
        &viewer_id,
        Some(host_id.device_id()),
        [0x11u8; 32],
        SessionPermissions::view_only(),
        now,
    );
    let mut revocations = RevocationList::new();
    let accepted = respond_to_client_hello(
        &host_id,
        &client_hello,
        [0x22u8; 32],
        vec![AuthMethod::TemporaryPassword],
        &revocations,
        now,
    )
    .unwrap();
    let completed = ctx
        .complete_with_server_hello(
            &accepted.server_hello,
            &revocations,
            &viewer_id.device_id(),
            now,
        )
        .unwrap();

    let mut c_cipher = SessionCipher::new_initiator(&completed.session_keys);
    let mut s_cipher = SessionCipher::new_responder(&accepted.session_keys);

    let (seq1, ct1) = c_cipher.seal(b"openremote-secret-payload").unwrap();
    assert_eq!(
        s_cipher.open(seq1, &ct1).unwrap(),
        b"openremote-secret-payload"
    );
    let replay_res = s_cipher.open(seq1, &ct1);
    assert!(matches!(replay_res, Err(SecurityError::ReplayRejected(1))));

    let (seq2, mut ct2) = c_cipher.seal(b"tamper-check").unwrap();
    ct2[0] ^= 0xFF;
    let tamper_res = s_cipher.open(seq2, &ct2);
    assert!(matches!(tamper_res, Err(SecurityError::CipherFailed)));

    // 3. Key rotation & revocation list enforcement + SessionGuard emergency disconnect.
    let (rotated_host, rotation_proof) = host_id.rotate(now + 100).unwrap();
    assert!(rotation_proof.verify().is_ok());
    assert_eq!(rotated_host.epoch(), host_id.epoch() + 1);

    let rev = viewer_id.create_revocation(RevocationReason::KeyCompromise, now + 200);
    revocations.verify_and_insert(rev).unwrap();
    let (_ctx2, revoked_hello) = HandshakeContext::initiate(
        &viewer_id,
        Some(rotated_host.device_id()),
        [0x33u8; 32],
        SessionPermissions::full_control(),
        now + 300,
    );
    let rev_err = respond_to_client_hello(
        &rotated_host,
        &revoked_hello,
        [0x44u8; 32],
        vec![AuthMethod::TemporaryPassword],
        &revocations,
        now + 300,
    );
    assert!(matches!(rev_err, Err(SecurityError::PeerRevoked)));

    let mut guard = SessionGuard::new(
        viewer_id.device_id(),
        true,
        SessionPermissions::full_control(),
        now + 5_000,
    );
    assert!(guard.is_active(now + 1_000));
    assert!(!guard.is_active(now + 6_000));
    guard.emergency_disconnect();
    assert!(!guard.is_active(now + 1_000));
    assert_eq!(guard.permissions, SessionPermissions::revoke_all());

    // 4. Relay fallback disabled by default and strictly bound to user-configured TURN.
    let default_cfg = NetworkConfig::default();
    assert_eq!(
        negotiate_stage_policy(&default_cfg, false).unwrap(),
        ConnectivityStage::DirectFirst
    );
    assert!(matches!(
        negotiate_stage_policy(&default_cfg, true),
        Err(NetworkError::RelayNotPermitted)
    ));
    assert!(matches!(
        build_rtc_configuration(&default_cfg, ConnectivityStage::ConfiguredRelayFallback),
        Err(NetworkError::RelayNotPermitted)
    ));

    let opt_in_no_servers = NetworkConfig {
        allow_relay_fallback: true,
        ..NetworkConfig::default()
    };
    let opt_in_err = negotiate_stage_policy(&opt_in_no_servers, true);
    assert!(matches!(opt_in_err, Err(NetworkError::RelayNotPermitted)));

    let configured_cfg = NetworkConfig {
        allow_relay_fallback: true,
        turn_servers: vec![TurnServerConfig {
            label: "community-coturn.example:3478".into(),
            urls: vec!["turn:community-coturn.example:3478".into()],
            username: "u".into(),
            credential: "p".into(),
        }],
        ..NetworkConfig::default()
    };
    let ok_stage = negotiate_stage_policy(&configured_cfg, true).unwrap();
    assert_eq!(ok_stage, ConnectivityStage::ConfiguredRelayFallback);
    let relay_lbl = configured_relay_label(&configured_cfg);
    assert_eq!(relay_lbl, "community-coturn.example:3478");
    let forced_rtc =
        build_rtc_configuration(&configured_cfg, ConnectivityStage::ForcedRelayDiagnostic).unwrap();
    assert_eq!(
        forced_rtc.ice_transport_policy,
        RTCIceTransportPolicy::Relay
    );
}
