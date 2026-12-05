//! Versioned wire protocol messages, session permissions, and bounded framing
//! shared across OpenRemote Windows, Android, and infrastructure components.

pub mod messages;
pub mod permissions;

pub use messages::{
    AuthCredential, AuthMethod, AuthResult, ClipboardMessage, CodecKind, DiagnosticsMessage,
    FileTransferMessage, GlobalAction, HandshakeMessage, InputEvent, KeyModifiers, MediaControl,
    MediaFrame, MouseButton, ProtocolError, SessionControl, TouchAction, TransportKind,
    WireEnvelope, WireMessage, MAX_WIRE_MESSAGE_BYTES, PROTOCOL_VERSION,
};
pub use permissions::SessionPermissions;
