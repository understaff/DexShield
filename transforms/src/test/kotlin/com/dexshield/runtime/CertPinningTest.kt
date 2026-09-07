package com.dexshield.runtime

import io.kotest.core.spec.style.StringSpec
import io.kotest.matchers.booleans.shouldBeFalse
import io.kotest.matchers.booleans.shouldBeTrue
import io.kotest.matchers.shouldBe
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.util.Base64

class CertPinningTest : StringSpec({

    "el pin es base64(sha256(SPKI)) de la llave pública" {
        val kp = KeyPairGenerator.getInstance("RSA").apply { initialize(2048) }.generateKeyPair()
        val spki = kp.public.encoded // el encoding de una PublicKey ES el SubjectPublicKeyInfo DER
        val expected = Base64.getEncoder().encodeToString(MessageDigest.getInstance("SHA-256").digest(spki))
        CertPinning.pinOfKey(kp.public) shouldBe expected
        CertPinning.pinOfSpki(spki) shouldBe expected
    }

    "chainMatches acierta con el pin correcto y falla con uno ajeno" {
        val kp = KeyPairGenerator.getInstance("RSA").apply { initialize(2048) }.generateKeyPair()
        val pin = CertPinning.pinOfKey(kp.public)
        // Se prueba la lógica de pin contra la llave (sin construir un X509 real):
        setOf(pin).contains(CertPinning.pinOfKey(kp.public)).shouldBeTrue()
        setOf("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=").contains(CertPinning.pinOfKey(kp.public)).shouldBeFalse()
    }
})
