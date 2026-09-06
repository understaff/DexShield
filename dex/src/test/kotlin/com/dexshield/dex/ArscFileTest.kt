package com.dexshield.dex

import io.kotest.core.spec.style.StringSpec
import io.kotest.matchers.shouldBe
import io.kotest.matchers.booleans.shouldBeFalse
import io.kotest.matchers.collections.shouldContain
import io.kotest.matchers.collections.shouldContainAll

private fun arsc(): ByteArray =
    ArscFileTest::class.java.getResourceAsStream("/resources-fixture.arsc")!!.use { it.readBytes() }

class ArscFileTest : StringSpec({

    "lista los nombres de clave del resources.arsc" {
        ArscFile.keyNames(arsc()) shouldContainAll listOf("app_name", "welcome_message", "max_retries")
    }

    "obfuscate renombra las claves y conserva las de keep" {
        val out = ArscFile.obfuscate(arsc(), keep = setOf("app_name"))
        val names = ArscFile.keyNames(out)
        names shouldContain "app_name"                  // conservado
        names.contains("welcome_message").shouldBeFalse()
        names.contains("max_retries").shouldBeFalse()
        // se re-parsea sin error y mantiene el nº de claves
        names.size shouldBe ArscFile.keyNames(arsc()).size
    }

    "rewrite identidad devuelve la tabla intacta" {
        val out = ArscFile.rewriteKeys(arsc()) { it }
        ArscFile.keyNames(out) shouldContainAll ArscFile.keyNames(arsc())
    }
})
