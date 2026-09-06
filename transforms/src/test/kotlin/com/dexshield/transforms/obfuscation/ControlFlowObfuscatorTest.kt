package com.dexshield.transforms.obfuscation

import com.dexshield.core.classpool.ClassPool
import com.dexshield.core.config.ControlFlowConfig
import com.dexshield.core.config.DexShieldConfig
import com.dexshield.core.config.ObfuscationConfig
import com.dexshield.core.config.ProjectConfig
import io.kotest.core.spec.style.StringSpec
import io.kotest.matchers.booleans.shouldBeFalse
import io.kotest.matchers.booleans.shouldBeTrue
import io.kotest.matchers.ints.shouldBeGreaterThan
import io.kotest.matchers.shouldBe
import org.objectweb.asm.ClassWriter
import org.objectweb.asm.Opcodes

/** Clase con `static int compute()` que devuelve [value], más constructor. */
private fun classWithCompute(internalName: String, value: Int): ByteArray {
    val cw = ClassWriter(ClassWriter.COMPUTE_FRAMES)
    cw.visit(Opcodes.V1_8, Opcodes.ACC_PUBLIC, internalName, null, "java/lang/Object", null)
    cw.visitMethod(Opcodes.ACC_PUBLIC, "<init>", "()V", null, null).apply {
        visitCode(); visitVarInsn(Opcodes.ALOAD, 0)
        visitMethodInsn(Opcodes.INVOKESPECIAL, "java/lang/Object", "<init>", "()V", false)
        visitInsn(Opcodes.RETURN); visitMaxs(1, 1); visitEnd()
    }
    cw.visitMethod(Opcodes.ACC_PUBLIC or Opcodes.ACC_STATIC, "compute", "()I", null, null).apply {
        visitCode(); visitIntInsn(Opcodes.BIPUSH, value); visitInsn(Opcodes.IRETURN); visitMaxs(1, 0); visitEnd()
    }
    cw.visitEnd()
    return cw.toByteArray()
}

/** Interfaz simple (no debe instrumentarse). */
private fun simpleInterface(internalName: String): ByteArray {
    val cw = ClassWriter(0)
    cw.visit(
        Opcodes.V1_8,
        Opcodes.ACC_PUBLIC or Opcodes.ACC_ABSTRACT or Opcodes.ACC_INTERFACE,
        internalName, null, "java/lang/Object", null
    )
    cw.visitMethod(Opcodes.ACC_PUBLIC or Opcodes.ACC_ABSTRACT, "foo", "()V", null, null).visitEnd()
    cw.visitEnd()
    return cw.toByteArray()
}

private class MapClassLoader(parent: ClassLoader) : ClassLoader(parent) {
    val defs = mutableMapOf<String, ByteArray>()
    override fun findClass(name: String): Class<*> {
        val b = defs[name] ?: throw ClassNotFoundException(name)
        return defineClass(name, b, 0, b.size)
    }
}

private fun cfConfig(excludes: List<String> = emptyList()) = DexShieldConfig(
    project = ProjectConfig("test"),
    obfuscation = ObfuscationConfig(
        enabled = true,
        controlFlow = ControlFlowConfig(enabled = true, excludes = excludes)
    )
)

class ControlFlowObfuscatorTest : StringSpec({

    "instrumenta el método, añade el campo opaco y sigue ejecutando igual (end-to-end)" {
        val pool = ClassPool()
        pool.addClass(classWithCompute("com/example/Calc", 42))

        val cfo = ControlFlowObfuscator()
        cfo.apply(pool, cfConfig())

        cfo.count shouldBe 1 // solo 'compute' (no <init>)

        val node = pool.getClass("com/example/Calc")!!.node
        // Campo opaco inyectado.
        node.fields.any { it.name == "\$dexshieldCf" }.shouldBeTrue()
        // Se creó <clinit> para inicializarlo.
        node.methods.any { it.name == "<clinit>" }.shouldBeTrue()
        // El método 'compute' creció (predicado + junk).
        val compute = node.methods.first { it.name == "compute" }
        compute.instructions.size() shouldBeGreaterThan 2

        // Ejecutar de verdad: el junk nunca corre, sigue devolviendo 42.
        val bytes = pool.toBytecode(pool.getClass("com/example/Calc")!!)
        val loader = MapClassLoader(this::class.java.classLoader)
        loader.defs["com.example.Calc"] = bytes
        val cls = loader.loadClass("com.example.Calc")
        cls.getMethod("compute").invoke(null) shouldBe 42
    }

    "no instrumenta interfaces" {
        val pool = ClassPool()
        pool.addClass(simpleInterface("com/example/MyIface"))

        val cfo = ControlFlowObfuscator()
        cfo.apply(pool, cfConfig())

        cfo.count shouldBe 0
        pool.getClass("com/example/MyIface")!!.node.fields.isEmpty().shouldBeTrue()
    }

    "respeta la lista de excludes" {
        val pool = ClassPool()
        pool.addClass(classWithCompute("com/example/skip/Calc", 7))

        val cfo = ControlFlowObfuscator()
        cfo.apply(pool, cfConfig(excludes = listOf("com.example.skip.**")))

        cfo.count shouldBe 0
    }

    "no está habilitado sin ambos flags" {
        val cfo = ControlFlowObfuscator()
        // obfuscation.enabled=false
        cfo.isEnabled(
            DexShieldConfig(
                project = ProjectConfig("t"),
                obfuscation = ObfuscationConfig(enabled = false, controlFlow = ControlFlowConfig(enabled = true))
            )
        ).shouldBeFalse()
        // controlFlow.enabled=false
        cfo.isEnabled(
            DexShieldConfig(
                project = ProjectConfig("t"),
                obfuscation = ObfuscationConfig(enabled = true, controlFlow = ControlFlowConfig(enabled = false))
            )
        ).shouldBeFalse()
    }

    "método con <clinit> existente lo extiende sin romperlo" {
        // Clase con <clinit> propio que setea un campo estático.
        val cw = ClassWriter(ClassWriter.COMPUTE_FRAMES)
        cw.visit(Opcodes.V1_8, Opcodes.ACC_PUBLIC, "com/example/WithClinit", null, "java/lang/Object", null)
        cw.visitField(Opcodes.ACC_PUBLIC or Opcodes.ACC_STATIC, "VALUE", "I", null, null).visitEnd()
        cw.visitMethod(Opcodes.ACC_STATIC, "<clinit>", "()V", null, null).apply {
            visitCode()
            visitIntInsn(Opcodes.BIPUSH, 99)
            visitFieldInsn(Opcodes.PUTSTATIC, "com/example/WithClinit", "VALUE", "I")
            visitInsn(Opcodes.RETURN); visitMaxs(1, 0); visitEnd()
        }
        cw.visitMethod(Opcodes.ACC_PUBLIC or Opcodes.ACC_STATIC, "getValue", "()I", null, null).apply {
            visitCode()
            visitFieldInsn(Opcodes.GETSTATIC, "com/example/WithClinit", "VALUE", "I")
            visitInsn(Opcodes.IRETURN); visitMaxs(1, 0); visitEnd()
        }
        cw.visitEnd()

        val pool = ClassPool()
        pool.addClass(cw.toByteArray())
        ControlFlowObfuscator().apply(pool, cfConfig())

        // Ejecutar: el <clinit> original (VALUE=99) sigue corriendo, más el del campo opaco.
        val bytes = pool.toBytecode(pool.getClass("com/example/WithClinit")!!)
        val loader = MapClassLoader(this::class.java.classLoader)
        loader.defs["com.example.WithClinit"] = bytes
        val cls = loader.loadClass("com.example.WithClinit")
        cls.getMethod("getValue").invoke(null) shouldBe 99
    }
})
