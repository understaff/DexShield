package com.dexshield.dex

import io.kotest.core.spec.style.StringSpec
import io.kotest.matchers.booleans.shouldBeFalse
import io.kotest.matchers.collections.shouldContain
import io.kotest.matchers.ints.shouldBeGreaterThan
import io.kotest.matchers.shouldBe

/** Bytes del DEX de fixture (generado con d8 desde Greeter/Util). */
private fun fixtureDex(): ByteArray =
    DexFileTest::class.java.getResourceAsStream("/fixture.dex")!!.use { it.readBytes() }

class DexFileTest : StringSpec({

    "parsea la cabecera y la versión del DEX" {
        val dex = DexFile.parse(fixtureDex())
        dex.version shouldBe "035"
    }

    "lista las clases declaradas con su nombre binario" {
        val dex = DexFile.parse(fixtureDex())
        val names = dex.classes.map { it.binaryName }
        names shouldContain "com.example.demo.Greeter"
        names shouldContain "com.example.demo.Util"
    }

    "expone superclase y flags de acceso" {
        val dex = DexFile.parse(fixtureDex())
        val greeter = dex.classes.first { it.binaryName == "com.example.demo.Greeter" }
        greeter.superDescriptor shouldBe "Ljava/lang/Object;"
        greeter.isPublic shouldBe true
        greeter.isInterface shouldBe false
    }

    "recupera strings del pool (incluida la constante del código)" {
        val dex = DexFile.parse(fixtureDex())
        dex.strings.any { it.contains("secreto-DEX-fixture") }.shouldBe(true)
        dex.strings.size shouldBeGreaterThan 5
    }

    "cuenta referencias a método y campo" {
        val dex = DexFile.parse(fixtureDex())
        dex.methodRefCount shouldBeGreaterThan 0
        dex.fieldRefCount shouldBeGreaterThan 0
    }

    "el analizador resume y detecta que NO está ofuscado" {
        val summary = DexAnalyzer.analyze(listOf(DexFile.parse(fixtureDex())))
        summary.classCount shouldBe 2
        summary.dexCount shouldBe 1
        summary.looksObfuscated.shouldBeFalse()
        summary.topPackages.map { it.first } shouldContain "com.example.demo"
    }

    "rechaza bytes que no son un DEX" {
        try {
            DexFile.parse(byteArrayOf(1, 2, 3, 4))
            throw AssertionError("debió lanzar por DEX inválido")
        } catch (e: IllegalArgumentException) {
            // esperado
        }
    }
})
