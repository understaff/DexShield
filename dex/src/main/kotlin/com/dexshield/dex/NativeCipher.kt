package com.dexshield.dex

import java.security.MessageDigest
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.spec.IvParameterSpec
import javax.crypto.spec.SecretKeySpec

/**
 * Cifrado de librerías nativas (`.so`) para el cifrado de nativas de DexShield.
 * AES-256/CBC con IV aleatorio antepuesto (16 bytes) + ciphertext. Espejo exacto
 * de `com.dexshield.runtime.NativeLoader.decrypt` para que el runtime descifre en
 * el dispositivo. La clave se deriva de un seed de 8 bytes horneado en el loader
 * (nunca viaja la clave en claro), igual que el runtime de strings.
 */
object NativeCipher {

    private val KEY_TAG = "dexshield-native-key".toByteArray(Charsets.US_ASCII)

    /** `SHA-256(seed_le_8bytes || tag)` -> 32 bytes (AES-256). */
    fun deriveKey(seed: Long): ByteArray {
        val md = MessageDigest.getInstance("SHA-256")
        md.update(ByteArray(8) { ((seed ushr (it * 8)) and 0xFF).toByte() })
        md.update(KEY_TAG)
        return md.digest()
    }

    /** Devuelve `IV(16) || AES-CBC(so, key)`. */
    fun encrypt(so: ByteArray, key: ByteArray): ByteArray {
        val iv = ByteArray(16).also { SecureRandom().nextBytes(it) }
        val c = Cipher.getInstance("AES/CBC/PKCS5Padding")
        c.init(Cipher.ENCRYPT_MODE, SecretKeySpec(key, "AES"), IvParameterSpec(iv))
        val ct = c.doFinal(so)
        return iv + ct
    }

    /** Inverso de [encrypt]: separa el IV y descifra. */
    fun decrypt(blob: ByteArray, key: ByteArray): ByteArray {
        val iv = blob.copyOfRange(0, 16)
        val ct = blob.copyOfRange(16, blob.size)
        val c = Cipher.getInstance("AES/CBC/PKCS5Padding")
        c.init(Cipher.DECRYPT_MODE, SecretKeySpec(key, "AES"), IvParameterSpec(iv))
        return c.doFinal(ct)
    }
}
