package com.dexshield.dex

import io.kotest.core.spec.style.StringSpec
import io.kotest.matchers.booleans.shouldBeFalse
import io.kotest.matchers.booleans.shouldBeTrue
import io.kotest.matchers.shouldBe
import io.kotest.matchers.string.shouldContain

private fun fixture(): ByteArray =
    DexRenamerTest::class.java.getResourceAsStream("/fixture.dex")!!.use { it.readBytes() }

class DexRenamerTest : StringSpec({

    "renombra las clases definidas y remapea todas las referencias" {
        val result = DexRenamer().rename(fixture())

        // Greeter y Util (nombres que no matchean keep) se renombran.
        result.mapping.keys shouldBe setOf(
            "com.example.demo.Greeter",
            "com.example.demo.Util"
        )
        // Se preserva el paquete original (com.example.demo), solo cambia el nombre simple.
        result.mapping.values.forEach { it shouldContain "com.example.demo." }

        // El DEX resultante ya no contiene los nombres originales, sí los nuevos.
        val parsed = DexFile.parse(result.dexBytes)
        val names = parsed.classes.map { it.binaryName }.toSet()
        names.contains("com.example.demo.Greeter").shouldBeFalse()
        names.containsAll(result.mapping.values).shouldBeTrue()
    }

    "produce un mapping.txt estilo ReTrace" {
        val txt = DexRenamer().rename(fixture()).mappingText()
        txt shouldContain "com.example.demo.Greeter -> com.example.demo."
    }

    "respeta reglas keep por patrón" {
        val renamer = DexRenamer.withKeepPatterns(listOf("com.example.demo.Greeter"))
        val result = renamer.rename(fixture())
        result.mapping.keys.contains("com.example.demo.Greeter").shouldBeFalse()
        result.mapping.keys.contains("com.example.demo.Util").shouldBeTrue()
    }

    "el DEX renombrado sigue siendo estructuralmente válido" {
        val result = DexRenamer().rename(fixture())
        val parsed = DexFile.parse(result.dexBytes)
        parsed.version shouldBe "035"
        parsed.classes.size shouldBe 2
    }
})
