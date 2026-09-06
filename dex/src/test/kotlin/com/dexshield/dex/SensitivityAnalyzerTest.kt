package com.dexshield.dex

import io.kotest.core.spec.style.StringSpec
import io.kotest.matchers.booleans.shouldBeTrue
import io.kotest.matchers.ints.shouldBeGreaterThan
import io.kotest.matchers.shouldBe

private fun fixture(): ByteArray =
    SensitivityAnalyzerTest::class.java.getResourceAsStream("/fixture.dex")!!.use { it.readBytes() }

class SensitivityAnalyzerTest : StringSpec({
    "el análisis reporta métodos totales y un subconjunto sensible" {
        val r = SensitivityAnalyzer.analyze(fixture())
        r.totalMethods shouldBeGreaterThan 0
        (r.sensitiveMethods.size <= r.totalMethods).shouldBeTrue()
    }
    "encrypt con onlyMethods vacío no cifra nada (dirigido sin objetivos)" {
        DexStringEncryptor.encrypt(fixture(), onlyMethods = emptySet()).encrypted shouldBe 0
    }
    "encrypt sin filtro cifra al menos un string (modo completo)" {
        DexStringEncryptor.encrypt(fixture()).encrypted shouldBeGreaterThan 0
    }
})
