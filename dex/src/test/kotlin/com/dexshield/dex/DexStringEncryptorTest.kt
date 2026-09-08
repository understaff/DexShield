package com.dexshield.dex

import io.kotest.core.spec.style.StringSpec
import io.kotest.matchers.booleans.shouldBeFalse
import io.kotest.matchers.booleans.shouldBeTrue
import io.kotest.matchers.ints.shouldBeGreaterThan
import io.kotest.matchers.shouldBe
import org.jf.dexlib2.Opcode
import org.jf.dexlib2.Opcodes
import org.jf.dexlib2.dexbacked.DexBackedDexFile
import org.jf.dexlib2.iface.instruction.ReferenceInstruction
import org.jf.dexlib2.iface.reference.StringReference

private fun fixture(): ByteArray =
    DexStringEncryptorTest::class.java.getResourceAsStream("/fixture.dex")!!.use { it.readBytes() }

/** Todas las cadenas cargadas por const-string(/jumbo) en el DEX. */
private fun constStrings(bytes: ByteArray): List<String> {
    val dex = DexBackedDexFile(Opcodes.getDefault(), bytes)
    val out = ArrayList<String>()
    for (cls in dex.classes) for (m in cls.methods) {
        val impl = m.implementation ?: continue
        for (insn in impl.instructions) {
            if (insn.opcode == Opcode.CONST_STRING || insn.opcode == Opcode.CONST_STRING_JUMBO) {
                out.add(((insn as ReferenceInstruction).reference as StringReference).string)
            }
        }
    }
    return out
}

class DexStringEncryptorTest : StringSpec({

    "el fixture original carga la constante en claro" {
        constStrings(fixture()).any { it.contains("secreto-DEX-fixture") }.shouldBeTrue()
    }

    "encrypt reemplaza el plaintext por cifrado e inyecta el runtime (nombre diversificado)" {
        val result = DexStringEncryptor.encrypt(fixture())
        result.encrypted shouldBeGreaterThan 0

        val outStrings = constStrings(result.dexBytes)
        // El literal en claro ya no se carga por const-string.
        outStrings.any { it.contains("secreto-DEX-fixture") }.shouldBeFalse()

        // El cifrado correspondiente sí está presente y descifra al original.
        outStrings shouldContainCipherThatDecrypts "Hola, "

        val dex = DexBackedDexFile(Opcodes.getDefault(), result.dexBytes)
        // El runtime ya NO usa la firma fija dexrt.S: se diversifica por build.
        dex.classes.any { it.type == "Ldexrt/S;" }.shouldBeFalse()
        // Pero el descifrador (una clase con un método estático (String)->String) sí está.
        dex.classes.any { c ->
            c.methods.any { m ->
                m.returnType == "Ljava/lang/String;" &&
                    m.parameterTypes.toList() == listOf("Ljava/lang/String;") &&
                    (m.accessFlags and org.jf.dexlib2.AccessFlags.STATIC.value) != 0
            }
        }.shouldBeTrue()
        // Y las clases originales siguen ahí.
        dex.classes.any { it.type == "Lcom/example/demo/Greeter;" }.shouldBeTrue()
    }

    "el DEX resultante sigue siendo parseable por nuestro parser" {
        val result = DexStringEncryptor.encrypt(fixture())
        val parsed = DexFile.parse(result.dexBytes)
        parsed.version shouldBe "035"
        // 2 originales + runtime dexrt.S
        parsed.classes.size shouldBe 3
    }

    "la clave se diversifica por seed: distinto seed ⇒ distinto ciphertext" {
        val a = DexStringEncryptor.deriveKey(1L)
        val b = DexStringEncryptor.deriveKey(2L)
        a.contentEquals(b).shouldBeFalse()
        a.size shouldBe 32
        // El mismo literal cifra distinto bajo cada clave de build.
        val ca = DexStringEncryptor.encryptString("secreto-DEX-fixture", a)
        val cb = DexStringEncryptor.encryptString("secreto-DEX-fixture", b)
        (ca == cb).shouldBeFalse()
        // Mismo seed ⇒ reproducible.
        DexStringEncryptor.deriveKey(1L).contentEquals(a).shouldBeTrue()
    }

    "el runtime deriva la clave del seed; la clave AES NUNCA está en el DEX" {
        val key = DexStringEncryptor.deriveKey(1234L)
        val result = DexStringEncryptor.encrypt(fixture(), seed = 1234L)
        // La clave AES (32 bytes) NO aparece en el DEX: el runtime la deriva del
        // seed de 8 bytes en <clinit>. `strings` no la revela.
        result.dexBytes.indexOfSub(key) shouldBe -1
        // El marcador de seed por defecto tampoco (fue parcheado por el del build).
        val defaultSeed = "DXSHSEED".toByteArray(Charsets.US_ASCII)
        result.dexBytes.indexOfSub(defaultSeed) shouldBe -1
        // Round-trip: algún ciphertext del DEX descifra con la clave derivada al
        // literal esperado (mismo AES/ECB que el runtime).
        val dec = javax.crypto.Cipher.getInstance("AES/ECB/PKCS5Padding").apply {
            init(javax.crypto.Cipher.DECRYPT_MODE, javax.crypto.spec.SecretKeySpec(key, "AES"))
        }
        val decrypted = constStrings(result.dexBytes).mapNotNull {
            runCatching { String(dec.doFinal(java.util.Base64.getDecoder().decode(it)), Charsets.UTF_8) }.getOrNull()
        }
        decrypted.any { it.contains("secreto-DEX-fixture") }.shouldBeTrue()
    }

    "el plaintext no persiste en los bytes crudos del DEX (string-pool)" {
        // Garantía de imagen estática: `strings classes.dex` no debe revelar el
        // literal, ni siquiera como valor por defecto de un `static final String`.
        val plain = "secreto-DEX-fixture".toByteArray(Charsets.UTF_8)
        val result = DexStringEncryptor.encrypt(fixture())
        result.dexBytes.indexOfSub(plain) shouldBe -1
    }

    "el DEX de salida es estructuralmente válido: definingClass de cada método = su clase" {
        // Regresión del bug 'Mismatched defining class': una semilla no-default
        // fuerza el renombrado diversificado del runtime, donde <clinit>/<init>
        // quedaban con el definingClass viejo mientras la clase se renombraba.
        val result = DexStringEncryptor.encrypt(fixture(), seed = 0x0908070605040302L)
        val dex = DexBackedDexFile(Opcodes.getDefault(), result.dexBytes)
        for (cls in dex.classes) for (m in cls.methods) {
            m.definingClass shouldBe cls.type
        }
    }
})

/** Primer índice de [needle] en el receptor, o -1. */
private fun ByteArray.indexOfSub(needle: ByteArray): Int {
    if (needle.isEmpty() || needle.size > size) return -1
    outer@ for (i in 0..size - needle.size) {
        for (j in needle.indices) if (this[i + j] != needle[j]) continue@outer
        return i
    }
    return -1
}

/** Matcher: alguna cadena de la lista, descifrada, es igual a [plain]. */
private infix fun List<String>.shouldContainCipherThatDecrypts(plain: String) {
    val target = DexStringEncryptor.encryptString(plain)
    if (none { it == target }) {
        throw AssertionError("No se encontró el cifrado esperado de \"$plain\" en $this")
    }
}
