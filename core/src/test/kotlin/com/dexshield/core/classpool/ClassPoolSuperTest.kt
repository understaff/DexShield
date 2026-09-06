package com.dexshield.core.classpool

import io.kotest.core.spec.style.StringSpec
import io.kotest.matchers.shouldBe
import org.objectweb.asm.ClassWriter
import org.objectweb.asm.Opcodes

/**
 * Jerarquía sintética en el pool:
 *
 * ```
 *   Animal            (extends Object)
 *   ├─ Dog            (extends Animal)  implements Pet
 *   └─ Cat            (extends Animal)  implements Pet
 *   Pet   (interface)
 * ```
 */
class ClassPoolSuperTest : StringSpec({

    fun clazz(name: String, superName: String, iface: Boolean = false, impl: String? = null): ByteArray {
        val cw = ClassWriter(0)
        val access = Opcodes.ACC_PUBLIC or if (iface) Opcodes.ACC_INTERFACE or Opcodes.ACC_ABSTRACT else 0
        cw.visit(Opcodes.V1_8, access, name, null, superName, impl?.let { arrayOf(it) })
        cw.visitEnd()
        return cw.toByteArray()
    }

    fun pool(): ClassPool = ClassPool().apply {
        addClass(clazz("app/Pet", "java/lang/Object", iface = true))
        addClass(clazz("app/Animal", "java/lang/Object"))
        addClass(clazz("app/Dog", "app/Animal", impl = "app/Pet"))
        addClass(clazz("app/Cat", "app/Animal", impl = "app/Pet"))
    }

    "hermanos comparten la superclase real, no Object" {
        pool().commonSuperClass("app/Dog", "app/Cat") shouldBe "app/Animal"
    }

    "una clase y su ancestro devuelven el ancestro" {
        pool().commonSuperClass("app/Dog", "app/Animal") shouldBe "app/Animal"
        pool().commonSuperClass("app/Animal", "app/Dog") shouldBe "app/Animal"
    }

    "tipos idénticos se devuelven tal cual" {
        pool().commonSuperClass("app/Dog", "app/Dog") shouldBe "app/Dog"
    }

    "sin relación en el pool cae en Object" {
        val p = pool().apply { addClass(clazz("app/Rock", "java/lang/Object")) }
        p.commonSuperClass("app/Dog", "app/Rock") shouldBe "java/lang/Object"
    }

    "tipo fuera del pool usa el fallback provisto" {
        pool().commonSuperClass("app/Dog", "java/lang/Thread") { _, _ -> "FB" } shouldBe "FB"
    }
})
