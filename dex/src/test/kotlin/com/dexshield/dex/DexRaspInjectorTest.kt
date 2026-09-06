package com.dexshield.dex

import io.kotest.core.spec.style.StringSpec
import io.kotest.matchers.booleans.shouldBeTrue
import io.kotest.matchers.ints.shouldBeGreaterThan
import org.jf.dexlib2.Opcode
import org.jf.dexlib2.Opcodes
import org.jf.dexlib2.dexbacked.DexBackedDexFile
import org.jf.dexlib2.iface.instruction.ReferenceInstruction
import org.jf.dexlib2.iface.reference.MethodReference

private fun hierarchy(): ByteArray =
    DexRaspInjectorTest::class.java.getResourceAsStream("/fixture-hierarchy.dex")!!.use { it.readBytes() }

class DexRaspInjectorTest : StringSpec({

    "inyecta el runtime RaspBoot/NativeRasp y la llamada en el método objetivo" {
        // fixture-hierarchy tiene Square con label() (método de instancia).
        val r = DexRaspInjector.inject(hierarchy(), targetClass = "Square", targetMethod = "area")
        r.injected shouldBeGreaterThan 0

        val dex = DexBackedDexFile(Opcodes.getDefault(), r.dexBytes)
        // runtime inyectado
        dex.classes.any { it.type == "Lcom/dexshield/rasp/RaspBoot;" }.shouldBeTrue()
        dex.classes.any { it.type == "Lcom/dexshield/rasp/NativeRasp;" }.shouldBeTrue()

        // primera instrucción de Square.label() es invoke-static RaspBoot.check()
        val square = dex.classes.first { it.type == "LSquare;" }
        val label = square.methods.first { it.name == "area" }
        val first = label.implementation!!.instructions.first()
        (first.opcode == Opcode.INVOKE_STATIC).shouldBeTrue()
        val ref = (first as ReferenceInstruction).reference as MethodReference
        (ref.name == "check" && ref.definingClass == "Lcom/dexshield/rasp/RaspBoot;").shouldBeTrue()
    }
})
