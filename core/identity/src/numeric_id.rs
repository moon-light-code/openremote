use std::fmt;

use serde::{Deserialize, Serialize};

use crate::error::IdentityError;
use crate::keys::DeviceId;

const NUMERIC_ID_DOMAIN: &[u8] = b"openremote-numeric-id-v1";
const MIN_NUMERIC_ID: u32 = 100_000_000;
const NUMERIC_ID_SPAN: u64 = 900_000_000;

/// Human-friendly 9-digit connection lookup alias derived from a [`DeviceId`].
///
/// SECURITY: Never treat [`NumericConnectionId`] as a trust anchor or authentication
/// secret; peers must always verify the underlying Ed25519 [`DeviceId`] public key.
#[derive(Copy, Clone, PartialEq, Eq, Hash, Debug, Serialize, Deserialize)]
pub struct NumericConnectionId(u32);

impl NumericConnectionId {
    pub fn from_device_id(device_id: &DeviceId, epoch: u32) -> Self {
        let mut hasher = blake3::Hasher::new();
        hasher.update(NUMERIC_ID_DOMAIN);
        hasher.update(device_id.as_bytes());
        hasher.update(&epoch.to_le_bytes());
        let hash = hasher.finalize();
        let mut raw = [0u8; 8];
        raw.copy_from_slice(&hash.as_bytes()[..8]);
        let val = u64::from_le_bytes(raw);
        let id = MIN_NUMERIC_ID + (val % NUMERIC_ID_SPAN) as u32;
        Self(id)
    }

    pub fn parse(input: &str) -> Result<Self, IdentityError> {
        let digits: String = input
            .chars()
            .filter(|c| !c.is_whitespace() && *c != '-')
            .collect();
        if digits.len() != 9 || !digits.bytes().all(|b| b.is_ascii_digit()) {
            return Err(IdentityError::InvalidNumericId);
        }
        let parsed: u32 = digits
            .parse()
            .map_err(|_| IdentityError::InvalidNumericId)?;
        if parsed < MIN_NUMERIC_ID {
            return Err(IdentityError::InvalidNumericId);
        }
        Ok(Self(parsed))
    }

    pub fn as_u32(self) -> u32 {
        self.0
    }

    pub fn formatted(self) -> String {
        let s = self.0.to_string();
        format!("{} {} {}", &s[0..3], &s[3..6], &s[6..9])
    }
}

impl fmt::Display for NumericConnectionId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.formatted())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::IdentityKeypair;

    #[test]
    fn numeric_id_format_and_parse_roundtrip() {
        let kp = IdentityKeypair::generate();
        let nid = kp.numeric_id();
        assert!(nid.as_u32() >= 100_000_000);
        let formatted = nid.formatted();
        assert_eq!(formatted.len(), 11);
        assert_eq!(NumericConnectionId::parse(&formatted).unwrap(), nid);
        assert_eq!(
            NumericConnectionId::parse(&nid.as_u32().to_string()).unwrap(),
            nid
        );
    }

    #[test]
    fn numeric_id_rejects_invalid_inputs() {
        assert!(NumericConnectionId::parse("012 345 678").is_err());
        assert!(NumericConnectionId::parse("12345").is_err());
        assert!(NumericConnectionId::parse("abc def ghi").is_err());
    }
}
