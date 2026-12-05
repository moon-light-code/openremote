//! Cryptographic device identity, non-secret numeric aliases, key rotation,
//! revocation lists, and sealed key storage for OpenRemote.

pub mod error;
pub mod keys;
pub mod keystore;
pub mod numeric_id;
pub mod revocation;

pub use error::IdentityError;
pub use keys::{DeviceId, IdentityKeypair, PublicIdentity};
#[cfg(windows)]
pub use keystore::WindowsDpapiKeyStore;
pub use keystore::{
    load_sealed_envelope, save_sealed_envelope, ExternalHardwareSealer, ExternalSealerKeyStore,
    KeyStore, PassphraseKeyStore, SealedSeedEnvelope, SealingBackend,
};
pub use numeric_id::NumericConnectionId;
pub use revocation::{RevocationList, RevocationReason, RevocationRecord, SignedKeyRotation};
