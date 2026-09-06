package com.dexshield.transforms.obfuscation

import io.kotest.core.spec.style.StringSpec
import io.kotest.matchers.string.shouldContain
import java.io.File
import java.nio.file.Files

class MappingWriterTest : StringSpec({

    "escribe clases y sus miembros agrupados" {
        val mapping = linkedMapOf(
            "com.example.MyClass" to "com.example.a",
            "com.example.MyClass.doWork()V" to "b",
            "com.example.MyClass.secret" to "c"
        )
        val out = Files.createTempFile("mapping", ".txt").toFile()
        out.deleteOnExit()

        MappingWriter().write(mapping, out)
        val text = out.readText()

        text shouldContain "com.example.MyClass -> com.example.a:"
        text shouldContain "doWork()V -> b"
        text shouldContain "secret -> c"
    }

    "produce salida vacía (solo cabecera) si no hay clases" {
        val out = Files.createTempFile("mapping", ".txt").toFile()
        out.deleteOnExit()

        MappingWriter().write(emptyMap(), out)
        out.readText() shouldContain "# Generado por DexShield"
    }
})
