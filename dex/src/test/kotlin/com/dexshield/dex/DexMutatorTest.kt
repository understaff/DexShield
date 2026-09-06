package com.dexshield.dex

import io.kotest.core.spec.style.StringSpec
import io.kotest.matchers.collections.shouldContainAll
import io.kotest.matchers.ints.shouldBeGreaterThan
import io.kotest.matchers.shouldBe
import org.jf.dexlib2.Opcodes
import org.jf.dexlib2.dexbacked.DexBackedDexFile

private fun resource(name: String): ByteArray =
    DexMutatorTest::class.java.getResourceAsStream(name)!!.use { it.readBytes() }

/** Cuenta todos los debug items de todas las implementaciones de método del DEX. */
private fun debugItemCount(dexBytes: ByteArray): Int {
    val dex = DexBackedDexFile(Opcodes.getDefault(), dexBytes)
    var count = 0
    for (cls in dex.classes) {
        for (m in cls.methods) {
            val impl = m.implementation ?: continue
            count += impl.debugItems.count()
        }
    }
    return count
}

class DexMutatorTest : StringSpec({

    "el fixture con -g tiene información de depuración" {
        debugItemCount(resource("/fixture-debug.dex")) shouldBeGreaterThan 0
    }

    "stripDebugInfo elimina toda la información de depuración" {
        val stripped = DexMutator.stripDebugInfo(resource("/fixture-debug.dex"))
        debugItemCount(stripped) shouldBe 0
    }

    "el DEX resultante sigue siendo válido y conserva las clases" {
        val stripped = DexMutator.stripDebugInfo(resource("/fixture-debug.dex"))

        // Round-trip con NUESTRO parser autocontenido.
        val parsed = DexFile.parse(stripped)
        parsed.version shouldBe "035"
        parsed.classes.map { it.binaryName } shouldContainAll listOf(
            "com.example.demo.Greeter",
            "com.example.demo.Util"
        )

        // Y sigue leyéndose con dexlib2 sin excepción.
        val dex = DexBackedDexFile(Opcodes.getDefault(), stripped)
        dex.classes.count() shouldBe 2
    }
})
