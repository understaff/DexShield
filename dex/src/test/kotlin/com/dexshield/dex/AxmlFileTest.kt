package com.dexshield.dex

import io.kotest.core.spec.style.StringSpec
import io.kotest.matchers.booleans.shouldBeFalse
import io.kotest.matchers.booleans.shouldBeTrue
import io.kotest.matchers.collections.shouldContain

private fun manifest(): ByteArray =
    AxmlFileTest::class.java.getResourceAsStream("/AndroidManifest-bin.xml")!!.use { it.readBytes() }

class AxmlFileTest : StringSpec({

    "parsea el string pool del manifest binario" {
        val axml = AxmlFile.parse(manifest())
        axml.strings shouldContain "com.example.pos.MainActivity"
        axml.strings shouldContain ".SyncService"
        axml.strings shouldContain "com.example.pos"
    }

    "reescribe nombres de clase y el resultado se re-parsea consistente" {
        val axml = AxmlFile.parse(manifest())
        val out = axml.rewriteStrings(
            mapOf(
                "com.example.pos.MainActivity" to "com.example.pos.a",
                ".SyncService" to ".b"
            )
        )
        val reparsed = AxmlFile.parse(out)
        reparsed.strings shouldContain "com.example.pos.a"
        reparsed.strings shouldContain ".b"
        reparsed.strings.contains("com.example.pos.MainActivity").shouldBeFalse()
        reparsed.strings.contains(".SyncService").shouldBeFalse()
        // el resto de cadenas se conserva
        reparsed.strings shouldContain "com.example.pos"
    }

    "rewrite vacío devuelve un AXML equivalente" {
        val axml = AxmlFile.parse(manifest())
        val out = axml.rewriteStrings(emptyMap())
        AxmlFile.parse(out).strings shouldContainAll axml.strings
    }
})

private infix fun List<String>.shouldContainAll(other: List<String>) {
    other.forEach { if (it !in this) throw AssertionError("falta la cadena: $it") }
}
