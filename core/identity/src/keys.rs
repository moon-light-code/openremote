use std::fmt;

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::error::IdentityError;
use crate::numeric_id::NumericConnectionId;
use crate::revocation::{RevocationReason, RevocationRecord, SignedKeyRotation};

const DEVICE_ID_DOMAIN: &[u8] = b"openremote-device-id-v1";
const ROTATION_DOMAIN: &[u8] = b"openremote-key-rotation-v1";
const REVOCATION_DOMAIN: &[u8] = b"openremote-key-revocation-v1";

/// Fixed-size 64-byte Ed25519 signature wrapper that serializes identically across
/// binary (`postcard`) and JSON (`serde_json`) without requiring `serde-big-array`.
#[derive(Copy, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Signature64(pub [u8; 32], pub [u8; 32]);

impl Signature64 {
    pub fn from_bytes(bytes: [u8; 64]) -> Self {
        let mut lo = [0u8; 32];
        let mut hi = [0u8; 32];
        lo.copy_from_slice(&bytes[..32]);
        hi.copy_from_slice(&bytes[32..]);
        Self(lo, hi)
    }

    pub fn to_bytes(self) -> [u8; 64] {
        let mut out = [0u8; 64];
        out[..32].copy_from_slice(&self.0);
        out[32..].copy_from_slice(&self.1);
        out
    }
}

impl fmt::Debug for Signature64 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Signature64({}..)", hex::encode(&self.0[..4]))
    }
}

/// Cryptographically stable device identifier derived from an Ed25519 public key.
#[derive(Copy, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct DeviceId(pub [u8; 32]);

impl DeviceId {
    pub fn from_public_key(public_key: &[u8; 32]) -> Self {
        let mut hasher = Sha256::new();
        hasher.update(DEVICE_ID_DOMAIN);
        hasher.update(public_key);
        let digest = hasher.finalize();
        let mut out = [0u8; 32];
        out.copy_from_slice(&digest);
        Self(out)
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    pub fn to_canonical_string(&self) -> String {
        format!("or_{}", bs58::encode(self.0).into_string())
    }

    pub fn from_canonical_string(input: &str) -> Result<Self, IdentityError> {
        let encoded = input
            .strip_prefix("or_")
            .ok_or(IdentityError::InvalidDeviceId)?;
        let raw = bs58::decode(encoded)
            .into_vec()
            .map_err(|_| IdentityError::InvalidDeviceId)?;
        if raw.len() != 32 {
            return Err(IdentityError::InvalidDeviceId);
        }
        let mut bytes = [0u8; 32];
        bytes.copy_from_slice(&raw);
        Ok(Self(bytes))
    }

    /// Returns a human-readable uppercase fingerprint for out-of-band verification.
    pub fn short_fingerprint(&self) -> String {
        let hex_str = hex::encode_upper(&self.0[..8]);
        hex_str
            .as_bytes()
            .chunks(4)
            .map(|c| std::str::from_utf8(c).unwrap_or(""))
            .collect::<Vec<_>>()
            .join("-")
    }
}

impl fmt::Debug for DeviceId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "DeviceId({})", self.to_canonical_string())
    }
}

impl fmt::Display for DeviceId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_canonical_string())
    }
}

/// Public identity material safe to publish in discovery and peer handshakes.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct PublicIdentity {
    pub device_id: DeviceId,
    pub public_key: [u8; 32],
    pub epoch: u32,
}

impl PublicIdentity {
    pub fn new(public_key: [u8; 32], epoch: u32) -> Result<Self, IdentityError> {
        VerifyingKey::from_bytes(&public_key).map_err(|_| IdentityError::InvalidPublicKey)?;
        Ok(Self {
            device_id: DeviceId::from_public_key(&public_key),
            public_key,
            epoch,
        })
    }

    pub fn numeric_id(&self) -> NumericConnectionId {
        NumericConnectionId::from_device_id(&self.device_id, self.epoch)
    }

    pub fn verify(&self, message: &[u8], signature: Signature64) -> Result<(), IdentityError> {
        if DeviceId::from_public_key(&self.public_key) != self.device_id {
            return Err(IdentityError::InvalidPublicKey);
        }
        let vk = VerifyingKey::from_bytes(&self.public_key)
            .map_err(|_| IdentityError::InvalidPublicKey)?;
        let sig = Signature::from_bytes(&signature.to_bytes());
        vk.verify_strict(message, &sig)
            .map_err(|_| IdentityError::InvalidSignature)
    }
}

/// Long-term Ed25519 identity keypair for signing handshakes, records, and rotations.
pub struct IdentityKeypair {
    seed: Zeroizing<[u8; 32]>,
    signing_key: SigningKey,
    public_key: [u8; 32],
    device_id: DeviceId,
    epoch: u32,
}

impl IdentityKeypair {
    pub fn generate() -> Self {
        let mut seed = Zeroizing::new([0u8; 32]);
        OsRng.fill_bytes(seed.as_mut());
        Self::from_seed(*seed, 0)
    }

    pub fn from_seed(seed: [u8; 32], epoch: u32) -> Self {
        let signing_key = SigningKey::from_bytes(&seed);
        let public_key = signing_key.verifying_key().to_bytes();
        let device_id = DeviceId::from_public_key(&public_key);
        Self {
            seed: Zeroizing::new(seed),
            signing_key,
            public_key,
            device_id,
            epoch,
        }
    }

    pub fn seed_bytes(&self) -> Zeroizing<[u8; 32]> {
        self.seed.clone()
    }

    pub fn device_id(&self) -> DeviceId {
        self.device_id
    }

    pub fn public_key(&self) -> [u8; 32] {
        self.public_key
    }

    pub fn epoch(&self) -> u32 {
        self.epoch
    }

    pub fn numeric_id(&self) -> NumericConnectionId {
        NumericConnectionId::from_device_id(&self.device_id, self.epoch)
    }

    pub fn public_identity(&self) -> PublicIdentity {
        PublicIdentity {
            device_id: self.device_id,
            public_key: self.public_key,
            epoch: self.epoch,
        }
    }

    pub fn sign(&self, message: &[u8]) -> Signature64 {
        let sig = self.signing_key.sign(message);
        Signature64::from_bytes(sig.to_bytes())
    }

    /// Generates a fresh keypair and produces a dual-signed rotation proof linking the
    /// old and new identities.
    pub fn rotate(&self, now_ms: u64) -> Result<(Self, SignedKeyRotation), IdentityError> {
        let new_epoch = self
            .epoch
            .checked_add(1)
            .ok_or(IdentityError::InvalidRotation("epoch overflow"))?;
        let mut new_seed = Zeroizing::new([0u8; 32]);
        OsRng.fill_bytes(new_seed.as_mut());
        let next = Self::from_seed(*new_seed, new_epoch);

        let transcript = rotation_transcript(
            &self.device_id,
            &self.public_key,
            &next.device_id,
            &next.public_key,
            self.epoch,
            new_epoch,
            now_ms,
        );
        let old_signature = self.sign(&transcript);
        let new_signature = next.sign(&transcript);

        let proof = SignedKeyRotation {
            old_device_id: self.device_id,
            old_public_key: self.public_key,
            new_device_id: next.device_id,
            new_public_key: next.public_key,
            old_epoch: self.epoch,
            new_epoch,
            rotated_at_ms: now_ms,
            old_signature,
            new_signature,
        };
        Ok((next, proof))
    }

    pub fn create_revocation(
        &self,
        reason: RevocationReason,
        revoked_at_ms: u64,
    ) -> RevocationRecord {
        let transcript = revocation_transcript(&self.device_id, reason, revoked_at_ms);
        let signature = self.sign(&transcript);
        RevocationRecord {
            device_id: self.device_id,
            public_key: self.public_key,
            reason,
            revoked_at_ms,
            signature,
        }
    }
}

pub(crate) fn rotation_transcript(
    old_device_id: &DeviceId,
    old_public_key: &[u8; 32],
    new_device_id: &DeviceId,
    new_public_key: &[u8; 32],
    old_epoch: u32,
    new_epoch: u32,
    rotated_at_ms: u64,
) -> Vec<u8> {
    let mut buf = Vec::with_capacity(144);
    buf.extend_from_slice(ROTATION_DOMAIN);
    buf.extend_from_slice(old_device_id.as_bytes());
    buf.extend_from_slice(old_public_key);
    buf.extend_from_slice(new_device_id.as_bytes());
    buf.extend_from_slice(new_public_key);
    buf.extend_from_slice(&old_epoch.to_le_bytes());
    buf.extend_from_slice(&new_epoch.to_le_bytes());
    buf.extend_from_slice(&rotated_at_ms.to_le_bytes());
    buf
}

pub(crate) fn revocation_transcript(
    device_id: &DeviceId,
    reason: RevocationReason,
    revoked_at_ms: u64,
) -> Vec<u8> {
    let mut buf = Vec::with_capacity(72);
    buf.extend_from_slice(REVOCATION_DOMAIN);
    buf.extend_from_slice(device_id.as_bytes());
    buf.push(reason.as_u8());
    buf.extend_from_slice(&revoked_at_ms.to_le_bytes());
    buf
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn device_id_roundtrip_and_signature_verify() {
        let kp = IdentityKeypair::generate();
        let canonical = kp.device_id().to_canonical_string();
        assert!(canonical.starts_with("or_"));
        let parsed = DeviceId::from_canonical_string(&canonical).unwrap();
        assert_eq!(parsed, kp.device_id());

        let msg = b"openremote-handshake-test";
        let sig = kp.sign(msg);
        assert!(kp.public_identity().verify(msg, sig).is_ok());
        assert!(kp.public_identity().verify(b"tampered", sig).is_err());
    }

    #[test]
    fn rotation_produces_valid_dual_signed_proof() {
        let kp = IdentityKeypair::generate();
        let (rotated, proof) = kp.rotate(1_700_000_000_000).unwrap();
        assert_ne!(kp.device_id(), rotated.device_id());
        assert_eq!(rotated.epoch(), 1);
        assert!(proof.verify().is_ok());
    }
}
