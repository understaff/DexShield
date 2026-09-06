package com.dexshield.crypto

import javax.crypto.Cipher
import javax.crypto.spec.SecretKeySpec
import java.util.Base64

/**
 * Cifrado AES de cadenas usado en build-time por el StringEncryptor.
 *
 * Debe ser el espejo exacto de `com.dexshield.runtime.StringRuntime.d`:
 * mismo algoritmo (AES/ECB/PKCS5Padding), misma clave, misma codificación
 * Base64. Un test de ida y vuelta garantiza la simetría.
 *
 * La clave se inyecta por constructor (el StringEncryptor la obtiene del
 * runtime), de modo que este módulo no depende del runtime.
 */
class AesStringCipher(private val key: ByteArray) {

    init {
        require(key.size == 16 || key.size == 24 || key.size == 32) {
            "Clave AES inválida: ${key.size} bytes (esperado 16/24/32)"
        }
    }

    private val keySpec = SecretKeySpec(key, "AES")

    fun encryptToBase64(plaintext: String): String {
        val cipher = Cipher.getInstance(TRANSFORMATION)
        cipher.init(Cipher.ENCRYPT_MODE, keySpec)
        val encrypted = cipher.doFinal(plaintext.toByteArray(Charsets.UTF_8))
        return Base64.getEncoder().encodeToString(encrypted)
    }

    /** Inverso de [encryptToBase64]; usado en tests. */
    fun decryptFromBase64(cipherB64: String): String {
        val cipher = Cipher.getInstance(TRANSFORMATION)
        cipher.init(Cipher.DECRYPT_MODE, keySpec)
        val decrypted = cipher.doFinal(Base64.getDecoder().decode(cipherB64))
        return String(decrypted, Charsets.UTF_8)
    }

    companion object {
        private const val TRANSFORMATION = "AES/ECB/PKCS5Padding"
    }
}
