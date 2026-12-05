//! Versioned wire protocol messages, session permissions, and bounded framing
//! shared across OpenRemote Windows, Android, and infrastructure components.

pub mod messages;
pub mod permissions;

pub use messages::{
    AuthCredential, AuthMethod, AuthResult, ClipboardMessage, CodecKind, DiagnosticsMessage,
    FileTransferMessage, GlobalAction, HandshakeMessage, InputEvent, KeyModifiers,
    MAX_WIRE_MESSAGE_BYTES, MediaControl, MediaFrame, MouseButton, PROTOCOL_VERSION, ProtocolError,
    SessionControl, TouchAction, TransportKind, WireEnvelope, WireMessage,
};
pub use permissions::SessionPermissions;
