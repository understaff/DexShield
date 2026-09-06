package com.dexshield.dex

import io.kotest.core.spec.style.StringSpec
import io.kotest.matchers.shouldBe
import io.kotest.matchers.shouldNotBe

private fun fixture(): ByteArray =
    DiversificationTest::class.java.getResourceAsStream("/fixture.dex")!!.use { it.readBytes() }

class DiversificationTest : StringSpec({

    "sin semilla, dos builds producen nombres distintos (diversificación)" {
        val a = DexRenamer.withKeepPatterns(emptyList(), seed = System.nanoTime()).rename(fixture())
        val b = DexRenamer.withKeepPatterns(emptyList(), seed = System.nanoTime() + 999).rename(fixture())
        // mismas claves (mismas clases originales), valores nuevos distintos
        a.mapping.keys shouldBe b.mapping.keys
        a.mapping shouldNotBe b.mapping
    }

    "con la misma semilla, el resultado es reproducible" {
        val a = DexRenamer.withKeepPatterns(emptyList(), seed = 42L).rename(fixture())
        val b = DexRenamer.withKeepPatterns(emptyList(), seed = 42L).rename(fixture())
        a.mapping shouldBe b.mapping
    }

    "el generador con semilla sigue produciendo nombres únicos" {
        val gen = NameGen(java.util.Random(7))
        val names = (1..500).map { gen.next() }
        names.toSet().size shouldBe names.size   // sin colisiones
    }
})
