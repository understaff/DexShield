package com.dexshield.dex

import io.kotest.core.spec.style.StringSpec
import io.kotest.matchers.collections.shouldContainAll
import io.kotest.matchers.collections.shouldNotContain
import java.io.File

class ProguardKeepParserTest : StringSpec({

    "traduce -keep class a patrones keep de DexShield" {
        val pro = File.createTempFile("rules", ".pro").apply {
            writeText(
                """
                # comentario
                -keep class com.verifone.** { *; }
                -keep class com.foo.Bar
                -keep public class com.baz.* extends android.app.Activity
                -keepnames class com.qux.Thing
                -dontwarn com.verifone.**
                -keepclassmembers class com.ignored.X { *; }
                -keepattributes Signature
                """.trimIndent()
            )
        }
        val keeps = ProguardKeepParser.keepPatterns(listOf(pro))
        keeps shouldContainAll listOf("com.verifone.**", "com.foo.Bar", "com.baz.**", "com.qux.Thing")
        // -keepclassmembers no fija el nombre de clase -> no debe aportar keep de clase.
        keeps shouldNotContain "com.ignored.X"
        // -dontwarn / -keepattributes no son keeps de clase.
        keeps shouldNotContain "Signature"
    }

    "archivo inexistente no falla" {
        ProguardKeepParser.keepPatterns(listOf(File("no-existe.pro")))
    }
})
