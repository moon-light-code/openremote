use openremote_identity::keys::Signature64;
use openremote_identity::DeviceId;
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::permissions::SessionPermissions;

pub const PROTOCOL_VERSION: u16 = 1;
pub const MAX_WIRE_MESSAGE_BYTES: usize = 8 * 1024 * 1024;

#[derive(Debug, Error)]
pub enum ProtocolError {
    #[error("payload size {0} exceeds maximum {MAX_WIRE_MESSAGE_BYTES} bytes")]
    PayloadTooLarge(usize),

    #[error("unsupported protocol version: {0}")]
    UnsupportedVersion(u16),

    #[error("wire codec error: {0}")]
    Codec(String),
}

#[derive(Clone, PartialEq, Debug, Serialize, Deserialize)]
pub struct WireEnvelope {
    pub version: u16,
    pub sequence: u64,
    pub payload: WireMessage,
}

impl WireEnvelope {
    pub fn new(sequence: u64, payload: WireMessage) -> Self {
        Self {
            version: PROTOCOL_VERSION,
            sequence,
            payload,
        }
    }

    pub fn encode(&self) -> Result<Vec<u8>, ProtocolError> {
        let encoded =
            postcard::to_allocvec(self).map_err(|e| ProtocolError::Codec(e.to_string()))?;
        if encoded.len() > MAX_WIRE_MESSAGE_BYTES {
            return Err(ProtocolError::PayloadTooLarge(encoded.len()));
        }
        Ok(encoded)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, ProtocolError> {
        if bytes.len() > MAX_WIRE_MESSAGE_BYTES {
            return Err(ProtocolError::PayloadTooLarge(bytes.len()));
        }
        let env: Self =
            postcard::from_bytes(bytes).map_err(|e| ProtocolError::Codec(e.to_string()))?;
        if env.version != PROTOCOL_VERSION {
            return Err(ProtocolError::UnsupportedVersion(env.version));
        }
        Ok(env)
    }
}

#[derive(Clone, PartialEq, Debug, Serialize, Deserialize)]
pub enum WireMessage {
    Handshake(HandshakeMessage),
    Control(SessionControl),
    MediaControl(MediaControl),
    MediaFrame(MediaFrame),
    Input(InputEvent),
    Clipboard(ClipboardMessage),
    FileTransfer(FileTransferMessage),
    Diagnostics(DiagnosticsMessage),
}

#[derive(Copy, Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub enum AuthMethod {
    TemporaryPassword,
    UnattendedPassword,
    AccessToken,
    TrustedDeviceSignature,
}

#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub enum AuthCredential {
    Password { secret: String },
    AccessToken { token: [u8; 32] },
    SignedChallenge { signature: Signature64 },
}

#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct AuthResult {
    pub accepted: bool,
    pub granted_permissions: SessionPermissions,
    pub session_expires_at_ms: u64,
    pub reason: String,
}

#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub enum HandshakeMessage {
    ClientHello {
        device_id: DeviceId,
        public_key: [u8; 32],
        epoch: u32,
        ephemeral_x25519: [u8; 32],
        dtls_fingerprint: [u8; 32],
        nonce: [u8; 16],
        timestamp_ms: u64,
        requested_permissions: SessionPermissions,
        signature: Signature64,
    },
    ServerHello {
        device_id: DeviceId,
        public_key: [u8; 32],
        epoch: u32,
        ephemeral_x25519: [u8; 32],
        dtls_fingerprint: [u8; 32],
        nonce: [u8; 16],
        timestamp_ms: u64,
        supported_methods: Vec<AuthMethod>,
        signature: Signature64,
    },
    AuthChallenge {
        challenge_nonce: [u8; 32],
        available_methods: Vec<AuthMethod>,
    },
    AuthResponse {
        method: AuthMethod,
        credential: AuthCredential,
    },
    AuthResult(AuthResult),
}

#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub enum SessionControl {
    PermissionUpdate(SessionPermissions),
    Heartbeat { timestamp_ms: u64 },
    Terminate { reason: String, emergency: bool },
}

#[derive(Copy, Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub enum CodecKind {
    H264,
    Vp8,
    Opus,
    ImaAdpcm,
    PcmS16Le,
    RgbaLz4Tiles,
}

#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub enum MediaControl {
    RequestKeyframe,
    SelectMonitor {
        monitor_id: u32,
    },
    SetStreamConfig {
        max_width: u32,
        max_height: u32,
        target_fps: u8,
        bitrate_kbps: u32,
    },
    SetAudioMuted(bool),
}

#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub enum MediaFrame {
    Video {
        codec: CodecKind,
        monitor_id: u32,
        width: u32,
        height: u32,
        keyframe: bool,
        timestamp_us: u64,
        data: Vec<u8>,
    },
    Audio {
        codec: CodecKind,
        sample_rate: u32,
        channels: u8,
        timestamp_us: u64,
        data: Vec<u8>,
    },
}

#[derive(Copy, Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub enum MouseButton {
    Left,
    Right,
    Middle,
}

#[derive(Copy, Clone, PartialEq, Eq, Debug, Default, Serialize, Deserialize)]
pub struct KeyModifiers {
    pub shift: bool,
    pub ctrl: bool,
    pub alt: bool,
    pub meta: bool,
}

#[derive(Copy, Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub enum TouchAction {
    Down,
    Move,
    Up,
    Cancel,
}

#[derive(Copy, Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub enum GlobalAction {
    Back,
    Home,
    Recents,
    Notifications,
}

#[derive(Clone, PartialEq, Debug, Serialize, Deserialize)]
pub enum InputEvent {
    MouseMove {
        x_norm: f32,
        y_norm: f32,
        monitor_id: u32,
    },
    MouseButton {
        button: MouseButton,
        pressed: bool,
    },
    MouseScroll {
        delta_x: f32,
        delta_y: f32,
    },
    Key {
        key_code: u32,
        scan_code: u32,
        pressed: bool,
        modifiers: KeyModifiers,
    },
    TextInput {
        utf8_text: String,
    },
    Touch {
        pointer_id: u32,
        action: TouchAction,
        x_norm: f32,
        y_norm: f32,
    },
    GlobalAction(GlobalAction),
}

#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub enum ClipboardMessage {
    TextUtf8 { text: String, timestamp_ms: u64 },
    Clear,
}

#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub enum FileTransferMessage {
    Offer {
        transfer_id: u64,
        relative_path: String,
        total_bytes: u64,
        chunk_size: u32,
        blake3_digest: [u8; 32],
    },
    Accept {
        transfer_id: u64,
        resume_from_offset: u64,
    },
    Chunk {
        transfer_id: u64,
        offset: u64,
        data: Vec<u8>,
    },
    Ack {
        transfer_id: u64,
        acked_offset: u64,
    },
    Pause {
        transfer_id: u64,
    },
    Resume {
        transfer_id: u64,
        from_offset: u64,
    },
    Cancel {
        transfer_id: u64,
        reason: String,
    },
    Complete {
        transfer_id: u64,
        verified: bool,
    },
}

#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub enum TransportKind {
    DirectLan,
    DirectP2p,
    Relayed { relay_label: String },
}

#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub enum DiagnosticsMessage {
    Ping {
        seq: u64,
        sent_at_ms: u64,
    },
    Pong {
        seq: u64,
        echoed_sent_at_ms: u64,
    },
    QualityReport {
        rtt_ms: u32,
        packet_loss_ppm: u32,
        bitrate_kbps: u32,
        transport: TransportKind,
    },
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wire_envelope_roundtrip_and_version_check() {
        let env = WireEnvelope::new(
            7,
            WireMessage::Control(SessionControl::Terminate {
                reason: "user pressed emergency disconnect".into(),
                emergency: true,
            }),
        );
        let bytes = env.encode().unwrap();
        let decoded = WireEnvelope::decode(&bytes).unwrap();
        assert_eq!(decoded, env);

        let wrong_version = WireEnvelope {
            version: 99,
            sequence: 1,
            payload: WireMessage::Clipboard(ClipboardMessage::Clear),
        };
        let bad_bytes = postcard::to_allocvec(&wrong_version).unwrap();
        assert!(matches!(
            WireEnvelope::decode(&bad_bytes),
            Err(ProtocolError::UnsupportedVersion(99))
        ));
    }

    #[test]
    fn oversize_decode_is_rejected() {
        let huge = vec![0u8; MAX_WIRE_MESSAGE_BYTES + 1];
        assert!(matches!(
            WireEnvelope::decode(&huge),
            Err(ProtocolError::PayloadTooLarge(_))
        ));
    }
}
