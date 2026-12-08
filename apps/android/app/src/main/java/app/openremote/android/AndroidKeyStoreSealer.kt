package app.openremote.android

import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import uniffi.openremote_core_ffi.AndroidKeySealer
import uniffi.openremote_core_ffi.FfiException
import uniffi.openremote_core_ffi.FfiSealedSeed
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

class AndroidKeyStoreSealer : AndroidKeySealer {

    private companion object {
        const val KEYSTORE_PROVIDER = "AndroidKeyStore"
        const val KEY_ALIAS = "openremote_ed25519_wrap_key"
        const val CIPHER_TRANSFORM = "AES/GCM/NoPadding"
    }

    private fun getOrCreateWrappingKey(): SecretKey {
        val ks = KeyStore.getInstance(KEYSTORE_PROVIDER).apply { load(null) }
        val existing = ks.getKey(KEY_ALIAS, null) as? SecretKey
        if (existing != null) return existing

        val generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, KEYSTORE_PROVIDER)
        val spec = KeyGenParameterSpec.Builder(
            KEY_ALIAS,
            KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT
        )
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256)
            .setRandomizedEncryptionRequired(true)
            .build()
        generator.init(spec)
        return generator.generateKey()
    }

    override fun wrapSeed(plaintext: ByteArray): FfiSealedSeed {
        try {
            val cipher = Cipher.getInstance(CIPHER_TRANSFORM)
            cipher.init(Cipher.ENCRYPT_MODE, getOrCreateWrappingKey())
            val encrypted = cipher.doFinal(plaintext)
            val iv = cipher.iv
            if (iv.size != 12) {
                throw FfiException.Message("Unexpected GCM IV length ${iv.size}")
            }
            return FfiSealedSeed(ciphertext = encrypted, nonce = iv)
        } catch (e: FfiException) {
            throw e
        } catch (e: Exception) {
            throw FfiException.Message("AndroidKeyStore wrap failed: ${e.message}")
        }
    }

    override fun unwrapSeed(ciphertext: ByteArray, nonce: ByteArray): ByteArray {
        try {
            val ks = KeyStore.getInstance(KEYSTORE_PROVIDER).apply { load(null) }
            val key = ks.getKey(KEY_ALIAS, null) as? SecretKey
                ?: throw FfiException.Message("Identity wrapping key not found in AndroidKeyStore")
            val cipher = Cipher.getInstance(CIPHER_TRANSFORM)
            cipher.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(128, nonce))
            return cipher.doFinal(ciphertext)
        } catch (e: FfiException) {
            throw e
        } catch (e: Exception) {
            throw FfiException.Message("AndroidKeyStore unwrap failed: ${e.message}")
        }
    }
}
