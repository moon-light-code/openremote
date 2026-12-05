use std::fs;
use std::path::Path;

use argon2::password_hash::{PasswordHasher, SaltString};
use argon2::Argon2;
use chacha20poly1305::aead::{Aead, KeyInit};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::error::IdentityError;

#[derive(Copy, Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub enum SealingBackend {
    WindowsDpapi,
    EncryptedPassphrase,
    ExternalHardwareWrapped,
}

/// Encrypted envelope persisting an Ed25519 seed without storing plaintext secrets.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct SealedSeedEnvelope {
    pub version: u8,
    pub backend: SealingBackend,
    pub salt: [u8; 16],
    pub nonce: [u8; 12],
    pub ciphertext: Vec<u8>,
}

pub trait KeyStore {
    fn seal_seed(&self, seed: &[u8; 32]) -> Result<SealedSeedEnvelope, IdentityError>;
    fn unseal_seed(
        &self,
        envelope: &SealedSeedEnvelope,
    ) -> Result<Zeroizing<[u8; 32]>, IdentityError>;
}

/// Callback interface for platform hardware keystores (such as AndroidKeyStore AES-GCM).
pub trait ExternalHardwareSealer: Send + Sync {
    fn wrap(&self, plaintext: &[u8]) -> Result<(Vec<u8>, [u8; 12]), IdentityError>;
    fn unwrap(&self, ciphertext: &[u8], nonce: &[u8; 12]) -> Result<Vec<u8>, IdentityError>;
}

pub struct ExternalSealerKeyStore<S: ExternalHardwareSealer> {
    sealer: S,
}

impl<S: ExternalHardwareSealer> ExternalSealerKeyStore<S> {
    pub fn new(sealer: S) -> Self {
        Self { sealer }
    }
}

impl<S: ExternalHardwareSealer> KeyStore for ExternalSealerKeyStore<S> {
    fn seal_seed(&self, seed: &[u8; 32]) -> Result<SealedSeedEnvelope, IdentityError> {
        let (ciphertext, nonce) = self.sealer.wrap(seed)?;
        Ok(SealedSeedEnvelope {
            version: 1,
            backend: SealingBackend::ExternalHardwareWrapped,
            salt: [0u8; 16],
            nonce,
            ciphertext,
        })
    }

    fn unseal_seed(
        &self,
        envelope: &SealedSeedEnvelope,
    ) -> Result<Zeroizing<[u8; 32]>, IdentityError> {
        if envelope.backend != SealingBackend::ExternalHardwareWrapped {
            return Err(IdentityError::UnsealingFailed("backend mismatch".into()));
        }
        let plain = self.sealer.unwrap(&envelope.ciphertext, &envelope.nonce)?;
        if plain.len() != 32 {
            return Err(IdentityError::UnsealingFailed("invalid seed length".into()));
        }
        let mut seed = Zeroizing::new([0u8; 32]);
        seed.copy_from_slice(&plain);
        Ok(seed)
    }
}

/// Cross-platform key store sealing private identity seeds with Argon2id + ChaCha20-Poly1305.
pub struct PassphraseKeyStore {
    passphrase: Zeroizing<String>,
}

impl PassphraseKeyStore {
    pub fn new(passphrase: impl Into<String>) -> Self {
        Self {
            passphrase: Zeroizing::new(passphrase.into()),
        }
    }

    fn derive_kek(&self, salt: &[u8; 16]) -> Result<Zeroizing<[u8; 32]>, IdentityError> {
        let salt_str = SaltString::encode_b64(salt)
            .map_err(|e| IdentityError::SealingFailed(e.to_string()))?;
        let ph = Argon2::default()
            .hash_password(self.passphrase.as_bytes(), &salt_str)
            .map_err(|e| IdentityError::SealingFailed(e.to_string()))?;
        let raw_hash = ph
            .hash
            .ok_or_else(|| IdentityError::SealingFailed("missing argon2 output".into()))?;
        if raw_hash.len() < 32 {
            return Err(IdentityError::SealingFailed(
                "insufficient argon2 output".into(),
            ));
        }
        let mut kek = Zeroizing::new([0u8; 32]);
        kek.copy_from_slice(&raw_hash.as_bytes()[..32]);
        Ok(kek)
    }
}

impl KeyStore for PassphraseKeyStore {
    fn seal_seed(&self, seed: &[u8; 32]) -> Result<SealedSeedEnvelope, IdentityError> {
        let mut salt = [0u8; 16];
        let mut nonce_bytes = [0u8; 12];
        OsRng.fill_bytes(&mut salt);
        OsRng.fill_bytes(&mut nonce_bytes);

        let kek = self.derive_kek(&salt)?;
        let cipher = ChaCha20Poly1305::new(Key::from_slice(kek.as_ref()));
        let ciphertext = cipher
            .encrypt(Nonce::from_slice(&nonce_bytes), seed.as_ref())
            .map_err(|e| IdentityError::SealingFailed(e.to_string()))?;

        Ok(SealedSeedEnvelope {
            version: 1,
            backend: SealingBackend::EncryptedPassphrase,
            salt,
            nonce: nonce_bytes,
            ciphertext,
        })
    }

    fn unseal_seed(
        &self,
        envelope: &SealedSeedEnvelope,
    ) -> Result<Zeroizing<[u8; 32]>, IdentityError> {
        if envelope.backend != SealingBackend::EncryptedPassphrase {
            return Err(IdentityError::UnsealingFailed("backend mismatch".into()));
        }
        let kek = self.derive_kek(&envelope.salt)?;
        let cipher = ChaCha20Poly1305::new(Key::from_slice(kek.as_ref()));
        let plain = Zeroizing::new(
            cipher
                .decrypt(
                    Nonce::from_slice(&envelope.nonce),
                    envelope.ciphertext.as_ref(),
                )
                .map_err(|_| IdentityError::UnsealingFailed("decryption failed".into()))?,
        );
        if plain.len() != 32 {
            return Err(IdentityError::UnsealingFailed("invalid seed length".into()));
        }
        let mut out = Zeroizing::new([0u8; 32]);
        out.copy_from_slice(&plain);
        Ok(out)
    }
}

#[cfg(windows)]
const DPAPI_ENTROPY: &[u8] = b"openremote-dpapi-keystore-v1";

/// Windows Data Protection API (DPAPI) keystore binding secrets to the OS user account.
#[cfg(windows)]
#[derive(Default)]
pub struct WindowsDpapiKeyStore;

#[cfg(windows)]
impl WindowsDpapiKeyStore {
    pub fn new() -> Self {
        Self
    }
}

#[cfg(windows)]
impl KeyStore for WindowsDpapiKeyStore {
    fn seal_seed(&self, seed: &[u8; 32]) -> Result<SealedSeedEnvelope, IdentityError> {
        use std::ptr;
        use windows_sys::Win32::Foundation::{LocalFree, HLOCAL};
        use windows_sys::Win32::Security::Cryptography::{
            CryptProtectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
        };

        let in_blob = CRYPT_INTEGER_BLOB {
            cbData: seed.len() as u32,
            pbData: seed.as_ptr() as *mut u8,
        };
        let entropy_blob = CRYPT_INTEGER_BLOB {
            cbData: DPAPI_ENTROPY.len() as u32,
            pbData: DPAPI_ENTROPY.as_ptr() as *mut u8,
        };
        let mut out_blob = CRYPT_INTEGER_BLOB {
            cbData: 0,
            pbData: ptr::null_mut(),
        };

        // SAFETY: Valid input/entropy blobs and output pointer; output memory freed via LocalFree.
        let ok = unsafe {
            CryptProtectData(
                &in_blob,
                ptr::null(),
                &entropy_blob,
                ptr::null_mut(),
                ptr::null_mut(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut out_blob,
            )
        };
        if ok == 0 {
            return Err(IdentityError::SealingFailed(
                std::io::Error::last_os_error().to_string(),
            ));
        }
        // SAFETY: out_blob.pbData is valid for cbData bytes after CryptProtectData succeeds.
        let sealed = unsafe {
            let slice = std::slice::from_raw_parts(out_blob.pbData, out_blob.cbData as usize);
            let copy = slice.to_vec();
            LocalFree(out_blob.pbData as HLOCAL);
            copy
        };

        Ok(SealedSeedEnvelope {
            version: 1,
            backend: SealingBackend::WindowsDpapi,
            salt: [0u8; 16],
            nonce: [0u8; 12],
            ciphertext: sealed,
        })
    }

    fn unseal_seed(
        &self,
        envelope: &SealedSeedEnvelope,
    ) -> Result<Zeroizing<[u8; 32]>, IdentityError> {
        use std::ptr;
        use windows_sys::Win32::Foundation::{LocalFree, HLOCAL};
        use windows_sys::Win32::Security::Cryptography::{
            CryptUnprotectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
        };

        if envelope.backend != SealingBackend::WindowsDpapi {
            return Err(IdentityError::UnsealingFailed("backend mismatch".into()));
        }
        let in_blob = CRYPT_INTEGER_BLOB {
            cbData: envelope.ciphertext.len() as u32,
            pbData: envelope.ciphertext.as_ptr() as *mut u8,
        };
        let entropy_blob = CRYPT_INTEGER_BLOB {
            cbData: DPAPI_ENTROPY.len() as u32,
            pbData: DPAPI_ENTROPY.as_ptr() as *mut u8,
        };
        let mut out_blob = CRYPT_INTEGER_BLOB {
            cbData: 0,
            pbData: ptr::null_mut(),
        };

        // SAFETY: Valid encrypted/entropy blobs and output pointer; output freed with LocalFree.
        let ok = unsafe {
            CryptUnprotectData(
                &in_blob,
                ptr::null_mut(),
                &entropy_blob,
                ptr::null_mut(),
                ptr::null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut out_blob,
            )
        };
        if ok == 0 {
            return Err(IdentityError::UnsealingFailed(
                std::io::Error::last_os_error().to_string(),
            ));
        }

        // SAFETY: out_blob.pbData is valid for cbData bytes after CryptUnprotectData succeeds.
        let plain = unsafe {
            let slice = std::slice::from_raw_parts(out_blob.pbData, out_blob.cbData as usize);
            let copy = Zeroizing::new(slice.to_vec());
            LocalFree(out_blob.pbData as HLOCAL);
            copy
        };

        if plain.len() != 32 {
            return Err(IdentityError::UnsealingFailed("invalid seed length".into()));
        }
        let mut out = Zeroizing::new([0u8; 32]);
        out.copy_from_slice(&plain);
        Ok(out)
    }
}

pub fn save_sealed_envelope(
    path: &Path,
    envelope: &SealedSeedEnvelope,
) -> Result<(), IdentityError> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let json = serde_json::to_vec_pretty(envelope)
        .map_err(|e| IdentityError::Serialization(e.to_string()))?;
    fs::write(path, json)?;
    Ok(())
}

pub fn load_sealed_envelope(path: &Path) -> Result<SealedSeedEnvelope, IdentityError> {
    let raw = fs::read(path)?;
    serde_json::from_slice(&raw).map_err(|e| IdentityError::Serialization(e.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::IdentityKeypair;

    #[test]
    fn passphrase_keystore_seals_and_unseals_seed() {
        let kp = IdentityKeypair::generate();
        let store = PassphraseKeyStore::new("correct-horse-battery-staple");
        let env = store.seal_seed(&kp.seed_bytes()).unwrap();
        assert_ne!(env.ciphertext.as_slice(), kp.seed_bytes().as_slice());

        let unsealed = store.unseal_seed(&env).unwrap();
        assert_eq!(*unsealed, *kp.seed_bytes());

        let wrong = PassphraseKeyStore::new("wrong-passphrase");
        assert!(wrong.unseal_seed(&env).is_err());
    }

    #[cfg(windows)]
    #[test]
    fn windows_dpapi_keystore_roundtrip() {
        let kp = IdentityKeypair::generate();
        let store = WindowsDpapiKeyStore::new();
        let env = store.seal_seed(&kp.seed_bytes()).unwrap();
        assert_eq!(env.backend, SealingBackend::WindowsDpapi);
        let unsealed = store.unseal_seed(&env).unwrap();
        assert_eq!(*unsealed, *kp.seed_bytes());
    }
}
