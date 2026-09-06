package com.dexshield.crypto

import io.kotest.assertions.throwables.shouldThrow
import io.kotest.core.spec.style.StringSpec
import io.kotest.matchers.shouldBe
import io.kotest.matchers.shouldNotBe

private val KEY_256 = ByteArray(32) { it.toByte() }

class AesStringCipherTest : StringSpec({

    val cipher = AesStringCipher(KEY_256)

    "cifra y descifra ida y vuelta" {
        val original = "contraseña-súper-secreta"
        val encrypted = cipher.encryptToBase64(original)
        encrypted shouldNotBe original
        cipher.decryptFromBase64(encrypted) shouldBe original
    }

    "cifra strings con caracteres unicode" {
        val original = "日本語 · émojis 🔐 · ñ"
        cipher.decryptFromBase64(cipher.encryptToBase64(original)) shouldBe original
    }

    "cifra string vacío sin romper" {
        cipher.decryptFromBase64(cipher.encryptToBase64("")) shouldBe ""
    }

    "el texto cifrado no contiene el original en claro" {
        val encrypted = cipher.encryptToBase64("API_ENDPOINT")
        (encrypted.contains("API_ENDPOINT")) shouldBe false
    }

    "rechaza claves de tamaño inválido" {
        shouldThrow<IllegalArgumentException> { AesStringCipher(ByteArray(10)) }
    }

    "acepta claves de 16, 24 y 32 bytes" {
        AesStringCipher(ByteArray(16))
        AesStringCipher(ByteArray(24))
        AesStringCipher(ByteArray(32))
    }
})
