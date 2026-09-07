package com.dexshield.crypto

import io.kotest.assertions.throwables.shouldThrow
import io.kotest.core.spec.style.StringSpec
import io.kotest.matchers.shouldBe
import java.util.Random
import javax.crypto.Cipher
import javax.crypto.spec.SecretKeySpec

private fun refAes(key: ByteArray, block: ByteArray): ByteArray {
    val cipher = Cipher.getInstance("AES/ECB/NoPadding")
    cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(key, "AES"))
    return cipher.doFinal(block)
}

private fun hex(s: String): ByteArray =
    s.chunked(2).map { it.toInt(16).toByte() }.toByteArray()

class WhiteBoxAesTest : StringSpec({

    "coincide con AES-128/ECB estandar de la JVM (100 vectores aleatorios)" {
        val rnd = Random(42)
        repeat(100) {
            val key = ByteArray(16).also { rnd.nextBytes(it) }
            val block = ByteArray(16).also { rnd.nextBytes(it) }
            WhiteBoxAes(key).encryptBlock(block).toList() shouldBe refAes(key, block).toList()
        }
    }

    "vector conocido FIPS-197 (AES-128)" {
        val key = hex("000102030405060708090a0b0c0d0e0f")
        val plaintext = hex("00112233445566778899aabbccddeeff")
        val expected = hex("69c4e0d86a7b0430d8cdb78070b4c55a")
        WhiteBoxAes(key).encryptBlock(plaintext).toList() shouldBe expected.toList()
    }

    "la clave no aparece como array contiguo (se embebe en tablas)" {
        // Solo una comprobacion de cordura: el resultado depende de la clave.
        val block = ByteArray(16)
        val a = WhiteBoxAes(ByteArray(16) { 1 }).encryptBlock(block)
        val b = WhiteBoxAes(ByteArray(16) { 2 }).encryptBlock(block)
        (a.toList() == b.toList()) shouldBe false
    }

    "rechaza clave de tamano invalido" {
        shouldThrow<IllegalArgumentException> { WhiteBoxAes(ByteArray(15)) }
    }

    "rechaza bloque de tamano invalido" {
        shouldThrow<IllegalArgumentException> { WhiteBoxAes(ByteArray(16)).encryptBlock(ByteArray(10)) }
    }

    "cifra solo con las T-boxes serializadas, sin la clave (FIPS-197)" {
        val key = hex("000102030405060708090a0b0c0d0e0f")
        val plaintext = hex("00112233445566778899aabbccddeeff")
        val expected = hex("69c4e0d86a7b0430d8cdb78070b4c55a")
        // El build computa las tablas; luego solo el blob viaja (la clave se descarta).
        val blob = WhiteBoxAes(key).exportTables()
        blob.size shouldBe 10 * 16 * 256
        WhiteBoxAes.fromTables(blob).encryptBlock(plaintext).toList() shouldBe expected.toList()
    }

    "las T-boxes de tablas coinciden con AES estandar (50 vectores)" {
        val rnd = Random(7)
        repeat(50) {
            val key = ByteArray(16).also { rnd.nextBytes(it) }
            val block = ByteArray(16).also { rnd.nextBytes(it) }
            val fromTables = WhiteBoxAes.fromTables(WhiteBoxAes(key).exportTables())
            fromTables.encryptBlock(block).toList() shouldBe refAes(key, block).toList()
        }
    }

    "el blob de T-boxes no contiene la clave como subcadena contigua" {
        val key = hex("00112233445566778899aabbccddeeff")
        val blob = WhiteBoxAes(key).exportTables()
        // Buscar los 16 bytes de la clave contiguos dentro del blob.
        var found = false
        outer@ for (i in 0..blob.size - key.size) {
            for (j in key.indices) if (blob[i + j] != key[j]) continue@outer
            found = true; break@outer
        }
        found shouldBe false
    }

    "rechaza blob de T-boxes de tamano invalido" {
        shouldThrow<IllegalArgumentException> { WhiteBoxAes.fromTables(ByteArray(100)) }
    }
})
