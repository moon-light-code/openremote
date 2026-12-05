use std::collections::HashMap;

use serde::{Deserialize, Serialize};

use crate::error::IdentityError;
use crate::keys::{
    DeviceId, PublicIdentity, Signature64, revocation_transcript, rotation_transcript,
};

#[derive(Copy, Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub enum RevocationReason {
    UserInitiated,
    KeyCompromise,
    DeviceDecommissioned,
    Rotated,
}

impl RevocationReason {
    pub fn as_u8(self) -> u8 {
        match self {
            Self::UserInitiated => 1,
            Self::KeyCompromise => 2,
            Self::DeviceDecommissioned => 3,
            Self::Rotated => 4,
        }
    }
}

/// Dual-signed proof linking an older device identity to its rotated successor.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct SignedKeyRotation {
    pub old_device_id: DeviceId,
    pub old_public_key: [u8; 32],
    pub new_device_id: DeviceId,
    pub new_public_key: [u8; 32],
    pub old_epoch: u32,
    pub new_epoch: u32,
    pub rotated_at_ms: u64,
    pub old_signature: Signature64,
    pub new_signature: Signature64,
}

impl SignedKeyRotation {
    pub fn verify(&self) -> Result<(), IdentityError> {
        if self.old_device_id == self.new_device_id {
            return Err(IdentityError::InvalidRotation("identical device ids"));
        }
        if self.new_epoch != self.old_epoch.saturating_add(1) {
            return Err(IdentityError::InvalidRotation("non-sequential epoch"));
        }
        let old_pub = PublicIdentity::new(self.old_public_key, self.old_epoch)?;
        let new_pub = PublicIdentity::new(self.new_public_key, self.new_epoch)?;
        if old_pub.device_id != self.old_device_id || new_pub.device_id != self.new_device_id {
            return Err(IdentityError::InvalidRotation("device id mismatch"));
        }
        let transcript = rotation_transcript(
            &self.old_device_id,
            &self.old_public_key,
            &self.new_device_id,
            &self.new_public_key,
            self.old_epoch,
            self.new_epoch,
            self.rotated_at_ms,
        );
        old_pub.verify(&transcript, self.old_signature)?;
        new_pub.verify(&transcript, self.new_signature)?;
        Ok(())
    }
}

#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct RevocationRecord {
    pub device_id: DeviceId,
    pub public_key: [u8; 32],
    pub reason: RevocationReason,
    pub revoked_at_ms: u64,
    pub signature: Signature64,
}

impl RevocationRecord {
    pub fn verify(&self) -> Result<(), IdentityError> {
        let identity = PublicIdentity::new(self.public_key, 0)?;
        if identity.device_id != self.device_id {
            return Err(IdentityError::InvalidPublicKey);
        }
        let transcript = revocation_transcript(&self.device_id, self.reason, self.revoked_at_ms);
        identity.verify(&transcript, self.signature)
    }
}

/// Verified store of revoked device identities.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct RevocationList {
    records: HashMap<DeviceId, RevocationRecord>,
}

impl RevocationList {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn verify_and_insert(&mut self, record: RevocationRecord) -> Result<(), IdentityError> {
        record.verify()?;
        self.records.insert(record.device_id, record);
        Ok(())
    }

    pub fn revoke_locally(&mut self, record: RevocationRecord) {
        self.records.insert(record.device_id, record);
    }

    pub fn is_revoked(&self, device_id: &DeviceId) -> bool {
        self.records.contains_key(device_id)
    }

    pub fn get(&self, device_id: &DeviceId) -> Option<&RevocationRecord> {
        self.records.get(device_id)
    }

    pub fn len(&self) -> usize {
        self.records.len()
    }

    pub fn is_empty(&self) -> bool {
        self.records.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::IdentityKeypair;

    #[test]
    fn revocation_list_verifies_signed_revocation_and_rejects_forgery() {
        let kp = IdentityKeypair::generate();
        let other = IdentityKeypair::generate();
        let mut list = RevocationList::new();

        let mut forged = kp.create_revocation(RevocationReason::KeyCompromise, 123_456);
        forged.signature = other.sign(b"forged");
        assert!(list.verify_and_insert(forged).is_err());
        assert!(!list.is_revoked(&kp.device_id()));

        let valid = kp.create_revocation(RevocationReason::UserInitiated, 123_457);
        assert!(list.verify_and_insert(valid).is_ok());
        assert!(list.is_revoked(&kp.device_id()));
    }

    #[test]
    fn rotation_rejects_tampered_epoch_or_signature() {
        let kp = IdentityKeypair::generate();
        let (_, mut proof) = kp.rotate(1000).unwrap();
        proof.new_epoch = 5;
        assert!(proof.verify().is_err());
    }
}
