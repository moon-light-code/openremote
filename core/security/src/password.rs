use argon2::password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString};
use argon2::Argon2;
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::SecurityError;

const TEMP_PASSWORD_ALPHABET: &[u8] = b"23456789ABCDEFGHJKLMNPQRSTUVWXYZ";
const TEMP_PASSWORD_LEN: usize = 12;

/// Argon2id password hashing and verification (never stores plaintext passwords).
pub struct PasswordManager;

impl PasswordManager {
    pub fn hash_password(plaintext: &str) -> Result<String, SecurityError> {
        if plaintext.is_empty() {
            return Err(SecurityError::PasswordHash(
                "password must not be empty".into(),
            ));
        }
        let mut salt_bytes = [0u8; 16];
        OsRng.fill_bytes(&mut salt_bytes);
        let salt = SaltString::encode_b64(&salt_bytes)
            .map_err(|e| SecurityError::PasswordHash(e.to_string()))?;
        let hash = Argon2::default()
            .hash_password(plaintext.as_bytes(), &salt)
            .map_err(|e| SecurityError::PasswordHash(e.to_string()))?;
        Ok(hash.to_string())
    }

    pub fn verify_password(plaintext: &str, stored_phc: &str) -> Result<bool, SecurityError> {
        let parsed = PasswordHash::new(stored_phc)
            .map_err(|e| SecurityError::PasswordHash(e.to_string()))?;
        Ok(Argon2::default()
            .verify_password(plaintext.as_bytes(), &parsed)
            .is_ok())
    }
}

pub struct TemporaryPasswordIssue {
    pub plaintext_once: Zeroizing<String>,
    pub expires_at_ms: u64,
}

/// Manages temporary, expiring session passwords storing only an Argon2id verifier.
#[derive(Default)]
pub struct TemporaryPasswordStore {
    verifier_hash: Option<String>,
    expires_at_ms: u64,
}

impl TemporaryPasswordStore {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn issue(
        &mut self,
        ttl_ms: u64,
        now_ms: u64,
    ) -> Result<TemporaryPasswordIssue, SecurityError> {
        let code = generate_unbiased_code(TEMP_PASSWORD_LEN);
        let hash = PasswordManager::hash_password(&code)?;
        let expires_at_ms = now_ms.saturating_add(ttl_ms);
        self.verifier_hash = Some(hash);
        self.expires_at_ms = expires_at_ms;
        Ok(TemporaryPasswordIssue {
            plaintext_once: code,
            expires_at_ms,
        })
    }

    pub fn invalidate(&mut self) {
        self.verifier_hash = None;
        self.expires_at_ms = 0;
    }

    pub fn verify(&self, candidate: &str, now_ms: u64) -> Result<bool, SecurityError> {
        let Some(hash) = &self.verifier_hash else {
            return Ok(false);
        };
        if now_ms >= self.expires_at_ms {
            return Ok(false);
        }
        PasswordManager::verify_password(candidate, hash)
    }
}

pub struct IssuedAccessToken {
    pub token: Zeroizing<[u8; 32]>,
    pub expires_at_ms: u64,
}

/// Salted BLAKE3 verifier record for cryptographically random access tokens.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AccessTokenRecord {
    pub salt: [u8; 16],
    pub digest: [u8; 32],
    pub expires_at_ms: u64,
    pub revoked: bool,
}

impl AccessTokenRecord {
    pub fn issue(ttl_ms: u64, now_ms: u64) -> (IssuedAccessToken, Self) {
        let mut token = Zeroizing::new([0u8; 32]);
        let mut salt = [0u8; 16];
        OsRng.fill_bytes(token.as_mut());
        OsRng.fill_bytes(&mut salt);

        let digest = compute_token_digest(&salt, token.as_ref());
        let expires_at_ms = now_ms.saturating_add(ttl_ms);
        let issued = IssuedAccessToken {
            token,
            expires_at_ms,
        };
        let record = Self {
            salt,
            digest,
            expires_at_ms,
            revoked: false,
        };
        (issued, record)
    }

    pub fn verify(&self, candidate: &[u8; 32], now_ms: u64) -> bool {
        if self.revoked || now_ms >= self.expires_at_ms {
            return false;
        }
        let candidate_digest = compute_token_digest(&self.salt, candidate);
        bool::from(candidate_digest.ct_eq(&self.digest))
    }

    pub fn revoke(&mut self) {
        self.revoked = true;
    }
}

fn compute_token_digest(salt: &[u8; 16], token: &[u8; 32]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"openremote-access-token-v1");
    hasher.update(salt);
    hasher.update(token);
    *hasher.finalize().as_bytes()
}

fn generate_unbiased_code(len: usize) -> Zeroizing<String> {
    let n = TEMP_PASSWORD_ALPHABET.len();
    let limit = (256 / n) * n;
    let mut out = Zeroizing::new(String::with_capacity(len));
    let mut byte = [0u8; 1];
    while out.len() < len {
        OsRng.fill_bytes(&mut byte);
        let val = byte[0] as usize;
        if val < limit {
            out.push(TEMP_PASSWORD_ALPHABET[val % n] as char);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn argon2id_password_hashing_and_verification() {
        let phc = PasswordManager::hash_password("OpenRemote!2026").unwrap();
        assert!(phc.starts_with("$argon2id$"));
        assert!(!phc.contains("OpenRemote!2026"));
        assert!(PasswordManager::verify_password("OpenRemote!2026", &phc).unwrap());
        assert!(!PasswordManager::verify_password("wrong-password", &phc).unwrap());
    }

    #[test]
    fn temporary_password_expires_and_invalidates() {
        let mut store = TemporaryPasswordStore::new();
        let issued = store.issue(60_000, 1_000).unwrap();
        assert_eq!(issued.plaintext_once.len(), 12);
        assert!(store.verify(&issued.plaintext_once, 30_000).unwrap());
        assert!(!store.verify(&issued.plaintext_once, 61_000).unwrap());

        store.invalidate();
        assert!(!store.verify(&issued.plaintext_once, 2_000).unwrap());
    }

    #[test]
    fn access_token_verifies_constant_time_and_revokes() {
        let (issued, mut record) = AccessTokenRecord::issue(10_000, 5_000);
        assert!(record.verify(&issued.token, 6_000));
        let mut wrong = *issued.token;
        wrong[0] ^= 0xFF;
        assert!(!record.verify(&wrong, 6_000));
        assert!(!record.verify(&issued.token, 15_000));

        record.revoke();
        assert!(!record.verify(&issued.token, 6_000));
    }
}
