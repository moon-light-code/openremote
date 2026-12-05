use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use hkdf::Hkdf;
use openremote_identity::{DeviceId, IdentityKeypair, PublicIdentity, RevocationList};
use openremote_protocol::{AuthMethod, HandshakeMessage, SessionPermissions};
use rand_core::{OsRng, RngCore};
use sha2::{Digest, Sha256};
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret};
use zeroize::Zeroizing;

use crate::replay::ReplayWindow;
use crate::SecurityError;

pub const MAX_HANDSHAKE_SKEW_MS: u64 = 120_000;
const DTLS_BIND_DOMAIN: &[u8] = b"openremote-dtls-bind-v1";
const SESSION_KDF_INFO: &[u8] = b"openremote-session-keys-v1";

#[derive(Copy, Clone, PartialEq, Eq, Debug)]
pub enum DtlsBindingRole {
    Initiator,
    Responder,
}

impl DtlsBindingRole {
    fn tag(self) -> u8 {
        match self {
            Self::Initiator => 1,
            Self::Responder => 2,
        }
    }
}

#[derive(Clone)]
pub struct SessionKeys {
    pub client_to_server: Zeroizing<[u8; 32]>,
    pub server_to_client: Zeroizing<[u8; 32]>,
    pub sas_code: String,
}

pub struct CompletedHandshake {
    pub session_keys: SessionKeys,
    pub peer_identity: PublicIdentity,
    pub supported_methods: Vec<AuthMethod>,
}

pub struct AcceptedHandshake {
    pub server_hello: HandshakeMessage,
    pub session_keys: SessionKeys,
    pub peer_identity: PublicIdentity,
    pub requested_permissions: SessionPermissions,
}

/// Ephemeral initiator state for binding WebRTC DTLS fingerprints to Ed25519 identity.
pub struct HandshakeContext {
    expected_peer: Option<DeviceId>,
    ephemeral_secret: Zeroizing<[u8; 32]>,
    client_transcript: Vec<u8>,
}

impl HandshakeContext {
    pub fn initiate(
        identity: &IdentityKeypair,
        expected_peer: Option<DeviceId>,
        dtls_fingerprint: [u8; 32],
        requested_permissions: SessionPermissions,
        now_ms: u64,
    ) -> (Self, HandshakeMessage) {
        let mut eph_bytes = Zeroizing::new([0u8; 32]);
        let mut nonce = [0u8; 16];
        OsRng.fill_bytes(eph_bytes.as_mut());
        OsRng.fill_bytes(&mut nonce);

        let eph_pub = X25519PublicKey::from(&StaticSecret::from(*eph_bytes)).to_bytes();
        let target_bytes = expected_peer.map(|d| d.0).unwrap_or([0u8; 32]);
        let transcript = dtls_binding_transcript(
            DtlsBindingRole::Initiator,
            &identity.device_id(),
            &target_bytes,
            identity.epoch(),
            &eph_pub,
            &dtls_fingerprint,
            &nonce,
            now_ms,
        );
        let signature = identity.sign(&transcript);

        let msg = HandshakeMessage::ClientHello {
            device_id: identity.device_id(),
            public_key: identity.public_key(),
            epoch: identity.epoch(),
            ephemeral_x25519: eph_pub,
            dtls_fingerprint,
            nonce,
            timestamp_ms: now_ms,
            requested_permissions,
            signature,
        };
        let ctx = Self {
            expected_peer,
            ephemeral_secret: eph_bytes,
            client_transcript: transcript,
        };
        (ctx, msg)
    }

    pub fn complete_with_server_hello(
        &self,
        server_hello: &HandshakeMessage,
        revocations: &RevocationList,
        own_device_id: &DeviceId,
        now_ms: u64,
    ) -> Result<CompletedHandshake, SecurityError> {
        let HandshakeMessage::ServerHello {
            device_id,
            public_key,
            epoch,
            ephemeral_x25519,
            dtls_fingerprint,
            nonce,
            timestamp_ms,
            supported_methods,
            signature,
        } = server_hello
        else {
            return Err(SecurityError::PeerMismatch);
        };

        if let Some(expected) = self.expected_peer {
            if expected != *device_id {
                return Err(SecurityError::PeerMismatch);
            }
        }
        if revocations.is_revoked(device_id) {
            return Err(SecurityError::PeerRevoked);
        }
        check_skew(now_ms, *timestamp_ms)?;

        let peer_pub = PublicIdentity::new(*public_key, *epoch)?;
        if peer_pub.device_id != *device_id {
            return Err(SecurityError::PeerMismatch);
        }
        let server_transcript = dtls_binding_transcript(
            DtlsBindingRole::Responder,
            device_id,
            &own_device_id.0,
            *epoch,
            ephemeral_x25519,
            dtls_fingerprint,
            nonce,
            *timestamp_ms,
        );
        peer_pub.verify(&server_transcript, *signature)?;

        let keys = derive_session_keys(
            &self.ephemeral_secret,
            ephemeral_x25519,
            &self.client_transcript,
            &server_transcript,
        )?;
        Ok(CompletedHandshake {
            session_keys: keys,
            peer_identity: peer_pub,
            supported_methods: supported_methods.clone(),
        })
    }
}

pub fn respond_to_client_hello(
    identity: &IdentityKeypair,
    client_hello: &HandshakeMessage,
    own_dtls_fingerprint: [u8; 32],
    supported_methods: Vec<AuthMethod>,
    revocations: &RevocationList,
    now_ms: u64,
) -> Result<AcceptedHandshake, SecurityError> {
    let HandshakeMessage::ClientHello {
        device_id,
        public_key,
        epoch,
        ephemeral_x25519,
        dtls_fingerprint,
        nonce,
        timestamp_ms,
        requested_permissions,
        signature,
    } = client_hello
    else {
        return Err(SecurityError::PeerMismatch);
    };

    if revocations.is_revoked(device_id) {
        return Err(SecurityError::PeerRevoked);
    }
    check_skew(now_ms, *timestamp_ms)?;

    let peer_pub = PublicIdentity::new(*public_key, *epoch)?;
    if peer_pub.device_id != *device_id {
        return Err(SecurityError::PeerMismatch);
    }

    // Verify against either explicit target binding or wildcard initiator binding.
    let explicit_transcript = dtls_binding_transcript(
        DtlsBindingRole::Initiator,
        device_id,
        &identity.device_id().0,
        *epoch,
        ephemeral_x25519,
        dtls_fingerprint,
        nonce,
        *timestamp_ms,
    );
    let wildcard_transcript = dtls_binding_transcript(
        DtlsBindingRole::Initiator,
        device_id,
        &[0u8; 32],
        *epoch,
        ephemeral_x25519,
        dtls_fingerprint,
        nonce,
        *timestamp_ms,
    );

    let client_transcript = if peer_pub.verify(&explicit_transcript, *signature).is_ok() {
        explicit_transcript
    } else if peer_pub.verify(&wildcard_transcript, *signature).is_ok() {
        wildcard_transcript
    } else {
        return Err(openremote_identity::IdentityError::InvalidSignature.into());
    };

    let mut eph_bytes = Zeroizing::new([0u8; 32]);
    let mut server_nonce = [0u8; 16];
    OsRng.fill_bytes(eph_bytes.as_mut());
    OsRng.fill_bytes(&mut server_nonce);

    let eph_pub = X25519PublicKey::from(&StaticSecret::from(*eph_bytes)).to_bytes();
    let server_transcript = dtls_binding_transcript(
        DtlsBindingRole::Responder,
        &identity.device_id(),
        &device_id.0,
        identity.epoch(),
        &eph_pub,
        &own_dtls_fingerprint,
        &server_nonce,
        now_ms,
    );
    let server_sig = identity.sign(&server_transcript);

    let keys = derive_session_keys(
        &eph_bytes,
        ephemeral_x25519,
        &client_transcript,
        &server_transcript,
    )?;

    let response = HandshakeMessage::ServerHello {
        device_id: identity.device_id(),
        public_key: identity.public_key(),
        epoch: identity.epoch(),
        ephemeral_x25519: eph_pub,
        dtls_fingerprint: own_dtls_fingerprint,
        nonce: server_nonce,
        timestamp_ms: now_ms,
        supported_methods,
        signature: server_sig,
    };

    Ok(AcceptedHandshake {
        server_hello: response,
        session_keys: keys,
        peer_identity: peer_pub,
        requested_permissions: *requested_permissions,
    })
}

/// Authenticated directional AEAD cipher with monotonic nonces and replay protection.
pub struct SessionCipher {
    send_cipher: ChaCha20Poly1305,
    recv_cipher: ChaCha20Poly1305,
    send_dir_tag: [u8; 4],
    recv_dir_tag: [u8; 4],
    next_send_seq: u64,
    recv_replay: ReplayWindow,
}

impl SessionCipher {
    pub fn new_initiator(keys: &SessionKeys) -> Self {
        Self {
            send_cipher: ChaCha20Poly1305::new(Key::from_slice(keys.client_to_server.as_ref())),
            recv_cipher: ChaCha20Poly1305::new(Key::from_slice(keys.server_to_client.as_ref())),
            send_dir_tag: *b"C2S1",
            recv_dir_tag: *b"S2C1",
            next_send_seq: 1,
            recv_replay: ReplayWindow::new(),
        }
    }

    pub fn new_responder(keys: &SessionKeys) -> Self {
        Self {
            send_cipher: ChaCha20Poly1305::new(Key::from_slice(keys.server_to_client.as_ref())),
            recv_cipher: ChaCha20Poly1305::new(Key::from_slice(keys.client_to_server.as_ref())),
            send_dir_tag: *b"S2C1",
            recv_dir_tag: *b"C2S1",
            next_send_seq: 1,
            recv_replay: ReplayWindow::new(),
        }
    }

    pub fn seal(&mut self, plaintext: &[u8]) -> Result<(u64, Vec<u8>), SecurityError> {
        let seq = self.next_send_seq;
        self.next_send_seq = self
            .next_send_seq
            .checked_add(1)
            .ok_or(SecurityError::SessionInactive)?;
        let nonce_bytes = build_nonce(seq, self.send_dir_tag);
        let aad = seq.to_le_bytes();
        let ct = self
            .send_cipher
            .encrypt(
                Nonce::from_slice(&nonce_bytes),
                Payload {
                    msg: plaintext,
                    aad: &aad,
                },
            )
            .map_err(|_| SecurityError::CipherFailed)?;
        Ok((seq, ct))
    }

    pub fn open(&mut self, seq: u64, ciphertext: &[u8]) -> Result<Vec<u8>, SecurityError> {
        self.recv_replay.peek_check(seq)?;
        let nonce_bytes = build_nonce(seq, self.recv_dir_tag);
        let aad = seq.to_le_bytes();
        let pt = self
            .recv_cipher
            .decrypt(
                Nonce::from_slice(&nonce_bytes),
                Payload {
                    msg: ciphertext,
                    aad: &aad,
                },
            )
            .map_err(|_| SecurityError::CipherFailed)?;
        self.recv_replay.commit(seq)?;
        Ok(pt)
    }
}

/// Host-side session authorization and lifecycle controller.
#[derive(Debug)]
pub struct SessionGuard {
    pub peer_device_id: DeviceId,
    pub host_approved: bool,
    pub permissions: SessionPermissions,
    pub expires_at_ms: u64,
    pub terminated: bool,
}

impl SessionGuard {
    pub fn new(
        peer_device_id: DeviceId,
        host_approved: bool,
        permissions: SessionPermissions,
        expires_at_ms: u64,
    ) -> Self {
        Self {
            peer_device_id,
            host_approved,
            permissions,
            expires_at_ms,
            terminated: false,
        }
    }

    pub fn is_active(&self, now_ms: u64) -> bool {
        self.host_approved && !self.terminated && now_ms < self.expires_at_ms
    }

    pub fn update_permissions(&mut self, new_permissions: SessionPermissions) {
        self.permissions = new_permissions;
    }

    pub fn emergency_disconnect(&mut self) {
        self.terminated = true;
        self.permissions = SessionPermissions::revoke_all();
    }
}

#[allow(clippy::too_many_arguments)]
fn dtls_binding_transcript(
    role: DtlsBindingRole,
    sender_device_id: &DeviceId,
    target_device_id: &[u8; 32],
    epoch: u32,
    ephemeral_x25519: &[u8; 32],
    dtls_fingerprint: &[u8; 32],
    nonce: &[u8; 16],
    timestamp_ms: u64,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(180);
    out.extend_from_slice(DTLS_BIND_DOMAIN);
    out.push(role.tag());
    out.extend_from_slice(sender_device_id.as_bytes());
    out.extend_from_slice(target_device_id);
    out.extend_from_slice(&epoch.to_le_bytes());
    out.extend_from_slice(ephemeral_x25519);
    out.extend_from_slice(dtls_fingerprint);
    out.extend_from_slice(nonce);
    out.extend_from_slice(&timestamp_ms.to_le_bytes());
    out
}

fn check_skew(now_ms: u64, peer_ts_ms: u64) -> Result<(), SecurityError> {
    let diff = now_ms.abs_diff(peer_ts_ms);
    if diff > MAX_HANDSHAKE_SKEW_MS {
        return Err(SecurityError::TimestampSkewExceeded);
    }
    Ok(())
}

fn derive_session_keys(
    own_ephemeral_secret: &[u8; 32],
    peer_ephemeral_pub: &[u8; 32],
    client_transcript: &[u8],
    server_transcript: &[u8],
) -> Result<SessionKeys, SecurityError> {
    let secret = StaticSecret::from(*own_ephemeral_secret);
    let peer_pub = X25519PublicKey::from(*peer_ephemeral_pub);
    let shared = secret.diffie_hellman(&peer_pub);

    let mut salt_hasher = Sha256::new();
    salt_hasher.update(client_transcript);
    salt_hasher.update(server_transcript);
    let salt = salt_hasher.finalize();

    let hk = Hkdf::<Sha256>::new(Some(&salt), shared.as_bytes());
    let mut okm = Zeroizing::new([0u8; 68]);
    hk.expand(SESSION_KDF_INFO, okm.as_mut())
        .map_err(|_| SecurityError::CipherFailed)?;

    let mut c2s = Zeroizing::new([0u8; 32]);
    let mut s2c = Zeroizing::new([0u8; 32]);
    c2s.copy_from_slice(&okm[0..32]);
    s2c.copy_from_slice(&okm[32..64]);

    let sas_raw = u32::from_le_bytes([okm[64], okm[65], okm[66], okm[67]]) % 1_000_000;
    let sas_code = format!("{sas_raw:06}");

    Ok(SessionKeys {
        client_to_server: c2s,
        server_to_client: s2c,
        sas_code,
    })
}

fn build_nonce(seq: u64, dir_tag: [u8; 4]) -> [u8; 12] {
    let mut nonce = [0u8; 12];
    nonce[..8].copy_from_slice(&seq.to_le_bytes());
    nonce[8..12].copy_from_slice(&dir_tag);
    nonce
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mutual_dtls_handshake_derives_matching_keys_and_ciphers() {
        let client_id = IdentityKeypair::generate();
        let server_id = IdentityKeypair::generate();
        let revocations = RevocationList::new();
        let now = 1_750_000_000_000;

        let (ctx, client_hello) = HandshakeContext::initiate(
            &client_id,
            Some(server_id.device_id()),
            [0xAA; 32],
            SessionPermissions::full_control(),
            now,
        );

        let accepted = respond_to_client_hello(
            &server_id,
            &client_hello,
            [0xBB; 32],
            vec![AuthMethod::TemporaryPassword],
            &revocations,
            now + 50,
        )
        .unwrap();

        assert_eq!(accepted.peer_identity.device_id, client_id.device_id());
        assert_eq!(
            accepted.requested_permissions,
            SessionPermissions::full_control()
        );

        let completed = ctx
            .complete_with_server_hello(
                &accepted.server_hello,
                &revocations,
                &client_id.device_id(),
                now,
            )
            .unwrap();

        assert_eq!(completed.peer_identity.device_id, server_id.device_id());
        assert_eq!(
            completed.supported_methods,
            vec![AuthMethod::TemporaryPassword]
        );
        assert_eq!(
            completed.session_keys.sas_code,
            accepted.session_keys.sas_code
        );

        let mut c_cipher = SessionCipher::new_initiator(&completed.session_keys);
        let mut s_cipher = SessionCipher::new_responder(&accepted.session_keys);

        let (seq, ct) = c_cipher.seal(b"mouse move 100,200").unwrap();
        let pt = s_cipher.open(seq, &ct).unwrap();
        assert_eq!(pt, b"mouse move 100,200");
        assert!(s_cipher.open(seq, &ct).is_err());
    }

    #[test]
    fn signaling_mitm_altering_dtls_fingerprint_is_rejected() {
        let client_id = IdentityKeypair::generate();
        let server_id = IdentityKeypair::generate();
        let revocations = RevocationList::new();
        let now = 1_750_000_000_000;

        let (ctx, client_hello) = HandshakeContext::initiate(
            &client_id,
            Some(server_id.device_id()),
            [0x11; 32],
            SessionPermissions::view_only(),
            now,
        );

        let mut accepted = respond_to_client_hello(
            &server_id,
            &client_hello,
            [0x22; 32],
            vec![AuthMethod::TemporaryPassword],
            &revocations,
            now,
        )
        .unwrap();

        if let HandshakeMessage::ServerHello {
            ref mut dtls_fingerprint,
            ..
        } = accepted.server_hello
        {
            *dtls_fingerprint = [0x99; 32];
        }

        assert!(ctx
            .complete_with_server_hello(
                &accepted.server_hello,
                &revocations,
                &client_id.device_id(),
                now,
            )
            .is_err());
    }

    #[test]
    fn revoked_peer_is_rejected_during_handshake() {
        let client_id = IdentityKeypair::generate();
        let server_id = IdentityKeypair::generate();
        let mut revocations = RevocationList::new();
        let now = 1_750_000_000_000;

        let rev = client_id.create_revocation(
            openremote_identity::RevocationReason::KeyCompromise,
            now - 10,
        );
        revocations.verify_and_insert(rev).unwrap();

        let (_, client_hello) = HandshakeContext::initiate(
            &client_id,
            Some(server_id.device_id()),
            [0x11; 32],
            SessionPermissions::view_only(),
            now,
        );

        assert!(matches!(
            respond_to_client_hello(
                &server_id,
                &client_hello,
                [0x22; 32],
                vec![AuthMethod::TemporaryPassword],
                &revocations,
                now,
            ),
            Err(SecurityError::PeerRevoked)
        ));
    }
}
