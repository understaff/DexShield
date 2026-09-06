package com.dexshield.dex

import io.kotest.core.spec.style.StringSpec
import io.kotest.matchers.booleans.shouldBeTrue
import io.kotest.matchers.ints.shouldBeGreaterThan
import io.kotest.matchers.shouldBe
import org.jf.dexlib2.Opcodes
import org.jf.dexlib2.dexbacked.DexBackedDexFile

private fun fixture(): ByteArray =
    DexMemberRenamerTest::class.java.getResourceAsStream("/fixture.dex")!!.use { it.readBytes() }

/** Nombres de método (name) de una clase en el DEX. */
private fun methodNames(bytes: ByteArray, classBinary: String): List<String> {
    val dex = DexBackedDexFile(Opcodes.getDefault(), bytes)
    val cls = dex.classes.first { descriptorToName(it.type) == classBinary }
    return cls.methods.map { it.name }
}

class DexMemberRenamerTest : StringSpec({

    "renombra el método estático Util.isEven" {
        val result = DexMemberRenamer().rename(fixture())
        result.renamed shouldBeGreaterThan 0
        result.mapping.keys.any { it.startsWith("com.example.demo.Util#isEven") }.shouldBeTrue()

        // isEven ya no aparece como nombre en Util.
        methodNames(result.dexBytes, "com.example.demo.Util").contains("isEven") shouldBe false
    }

    "NO renombra métodos públicos de instancia (greet/add)" {
        val result = DexMemberRenamer().rename(fixture())
        result.mapping.keys.none { it.contains("#greet") } shouldBe true
        result.mapping.keys.none { it.contains("#add") } shouldBe true

        val greeter = methodNames(result.dexBytes, "com.example.demo.Greeter")
        greeter.contains("greet") shouldBe true
        greeter.contains("add") shouldBe true
    }

    "respeta keep de clase" {
        val result = DexMemberRenamer(keep = { it == "com.example.demo.Util" }).rename(fixture())
        result.mapping.keys.none { it.startsWith("com.example.demo.Util") } shouldBe true
    }

    "renombra el campo privado Greeter.name" {
        val result = DexMemberRenamer().rename(fixture())
        result.fieldsRenamed shouldBeGreaterThan 0
        result.mapping.keys.any { it.startsWith("com.example.demo.Greeter.name:") }.shouldBeTrue()
    }

    "el DEX resultante sigue siendo estructuralmente válido" {
        val result = DexMemberRenamer().rename(fixture())
        val parsed = DexFile.parse(result.dexBytes)
        parsed.version shouldBe "035"
        parsed.classes.size shouldBe 2
    }
})
