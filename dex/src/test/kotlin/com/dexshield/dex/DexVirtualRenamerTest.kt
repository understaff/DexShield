package com.dexshield.dex

import io.kotest.core.spec.style.StringSpec
import io.kotest.matchers.booleans.shouldBeTrue
import io.kotest.matchers.shouldBe
import org.jf.dexlib2.Opcodes
import org.jf.dexlib2.dexbacked.DexBackedDexFile

/** Fixture con jerarquía: interface Shape, class Square implements Shape (+toString override), Main. */
private fun hierarchy(): ByteArray =
    DexVirtualRenamerTest::class.java.getResourceAsStream("/fixture-hierarchy.dex")!!.use { it.readBytes() }

private fun virtualMethodNames(bytes: ByteArray, classBinary: String): List<String> {
    val dex = DexBackedDexFile(Opcodes.getDefault(), bytes)
    val cls = dex.classes.first { descriptorToName(it.type) == classBinary }
    return cls.virtualMethods.map { it.name }
}

class DexVirtualRenamerTest : StringSpec({

    "renombra area() consistentemente en la interfaz y su implementación" {
        val result = DexVirtualRenamer().rename(hierarchy())

        // Ambas declaraciones de area() reciben el MISMO nombre nuevo.
        val shapeNew = result.mapping["Shape#area()I"]
        val squareNew = result.mapping["Square#area()I"]
        shapeNew.shouldNotBeNullAndEqual(squareNew)

        // area ya no está como nombre virtual.
        virtualMethodNames(result.dexBytes, "Square").contains("area") shouldBe false
        virtualMethodNames(result.dexBytes, "Shape").contains("area") shouldBe false
    }

    "conserva toString (override de Object, no renombrable)" {
        val result = DexVirtualRenamer().rename(hierarchy())
        result.mapping.keys.none { it.contains("#toString") } shouldBe true
        virtualMethodNames(result.dexBytes, "Square").contains("toString") shouldBe true
    }

    "respeta keep de clase" {
        val result = DexVirtualRenamer(keep = { it == "Square" }).rename(hierarchy())
        // Con Square excluido, area() no se registra como renombrable.
        result.mapping.isEmpty().shouldBeTrue()
    }

    "el DEX resultante sigue siendo estructuralmente válido" {
        val result = DexVirtualRenamer().rename(hierarchy())
        val parsed = DexFile.parse(result.dexBytes)
        parsed.version shouldBe "035"
    }
})

private fun String?.shouldNotBeNullAndEqual(other: String?) {
    if (this == null || other == null || this != other) {
        throw AssertionError("Se esperaba el mismo nombre nuevo para ambas declaraciones: $this vs $other")
    }
}
