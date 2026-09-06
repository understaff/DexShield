package com.dexshield.dex

import io.kotest.core.spec.style.StringSpec
import io.kotest.matchers.shouldBe
import io.kotest.matchers.booleans.shouldBeFalse
import io.kotest.matchers.collections.shouldContain

private fun manifest(): ByteArray =
    ManifestRewriterTest::class.java.getResourceAsStream("/AndroidManifest-bin.xml")!!.use { it.readBytes() }

class ManifestRewriterTest : StringSpec({

    "extrae el package del manifest" {
        AxmlFile.parse(manifest()).packageName shouldBe "com.example.pos"
    }

    "actualiza nombres de componentes (absoluto y relativo) desde un class mapping" {
        val out = ManifestRewriter.updateComponentNames(
            manifest(),
            mapOf(
                "com.example.pos.MainActivity" to "com.example.pos.a",  // absoluto en manifest
                "com.example.pos.SyncService" to "com.example.pos.b"    // en manifest aparece como .SyncService
            )
        )
        val strings = AxmlFile.parse(out).strings
        strings shouldContain "com.example.pos.a"   // MainActivity (forma absoluta)
        strings shouldContain ".b"                  // SyncService (forma relativa resuelta)
        strings.contains("com.example.pos.MainActivity").shouldBeFalse()
        strings.contains(".SyncService").shouldBeFalse()
    }
})
