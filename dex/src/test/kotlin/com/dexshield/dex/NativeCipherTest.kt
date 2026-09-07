package com.dexshield.dex

import io.kotest.core.spec.style.StringSpec
import io.kotest.matchers.shouldBe
import io.kotest.matchers.shouldNotBe
import java.security.MessageDigest

class NativeCipherTest : StringSpec({

    "encrypt/decrypt hace round-trip de un .so simulado" {
        val key = NativeCipher.deriveKey(0x1122334455667788L)
        val so = ByteArray(5000) { (it * 31 + 7).toByte() } // bytes arbitrarios (simula un .so)
        val enc = NativeCipher.encrypt(so, key)
        enc.copyOfRange(0, 16) shouldNotBe so.copyOfRange(0, 16) // IV al frente, no plaintext
        NativeCipher.decrypt(enc, key).toList() shouldBe so.toList()
    }

    "la clave es SHA-256(seed_le || tag) y difiere por seed" {
        val seed = 42L
        val md = MessageDigest.getInstance("SHA-256")
        md.update(ByteArray(8) { ((seed ushr (it * 8)) and 0xFF).toByte() })
        md.update("dexshield-native-key".toByteArray(Charsets.US_ASCII))
        NativeCipher.deriveKey(seed).toList() shouldBe md.digest().toList()
        NativeCipher.deriveKey(1L).toList() shouldNotBe NativeCipher.deriveKey(2L).toList()
    }
})
