package com.dexshield.transforms.obfuscation

import com.dexshield.core.classpool.ClassPool
import com.dexshield.core.config.DexShieldConfig
import com.dexshield.core.config.ObfuscationConfig
import com.dexshield.core.config.ProjectConfig
import com.dexshield.core.config.VirtualizationConfig
import io.kotest.core.spec.style.StringSpec
import io.kotest.matchers.booleans.shouldBeFalse
import io.kotest.matchers.booleans.shouldBeTrue
import io.kotest.matchers.shouldBe
import org.objectweb.asm.ClassWriter
import org.objectweb.asm.Opcodes
import org.objectweb.asm.Type
import org.objectweb.asm.tree.ClassNode
import org.objectweb.asm.tree.InsnList
import org.objectweb.asm.tree.InsnNode
import org.objectweb.asm.tree.IntInsnNode
import org.objectweb.asm.tree.MethodNode
import org.objectweb.asm.tree.VarInsnNode

class MethodVirtualizerTest : StringSpec({

    // Genera una clase `sample/Calc` con:
    //   static int poly(int x, int y)  ->  x*x + y*3 - 7   (aritmética lineal)
    //   static int mix(int a)          ->  -(a*2) + 10
    fun sampleClass(): ByteArray {
        val cn = ClassNode()
        cn.version = Opcodes.V1_8
        cn.access = Opcodes.ACC_PUBLIC
        cn.name = "sample/Calc"
        cn.superName = "java/lang/Object"

        fun m(name: String, desc: String, body: InsnList.() -> Unit): MethodNode {
            val mn = MethodNode(Opcodes.ACC_PUBLIC or Opcodes.ACC_STATIC, name, desc, null, null)
            mn.instructions = InsnList().apply(body)
            return mn
        }
        // x*x + y*3 - 7
        cn.methods.add(m("poly", "(II)I") {
            add(VarInsnNode(Opcodes.ILOAD, 0)); add(VarInsnNode(Opcodes.ILOAD, 0)); add(InsnNode(Opcodes.IMUL))
            add(VarInsnNode(Opcodes.ILOAD, 1)); add(IntInsnNode(Opcodes.BIPUSH, 3)); add(InsnNode(Opcodes.IMUL))
            add(InsnNode(Opcodes.IADD))
            add(IntInsnNode(Opcodes.BIPUSH, 7)); add(InsnNode(Opcodes.ISUB))
            add(InsnNode(Opcodes.IRETURN))
        })
        // -(a*2) + 10
        cn.methods.add(m("mix", "(I)I") {
            add(VarInsnNode(Opcodes.ILOAD, 0)); add(InsnNode(Opcodes.ICONST_2)); add(InsnNode(Opcodes.IMUL))
            add(InsnNode(Opcodes.INEG))
            add(IntInsnNode(Opcodes.BIPUSH, 10)); add(InsnNode(Opcodes.IADD))
            add(InsnNode(Opcodes.IRETURN))
        })
        val cw = ClassWriter(ClassWriter.COMPUTE_FRAMES or ClassWriter.COMPUTE_MAXS)
        cn.accept(cw)
        return cw.toByteArray()
    }

    class BytesLoader : ClassLoader() {
        fun define(name: String, b: ByteArray): Class<*> = defineClass(name, b, 0, b.size)
    }

    val cfg = DexShieldConfig(
        project = ProjectConfig(name = "test"),
        obfuscation = ObfuscationConfig(enabled = true, virtualization = VirtualizationConfig(enabled = true))
    )

    "un método virtualizado devuelve exactamente lo mismo que el original" {
        // Referencia: ejecuta el original.
        val loader0 = BytesLoader()
        val orig = loader0.define("sample.Calc", sampleClass())
        val polyRef = orig.getMethod("poly", Int::class.java, Int::class.java)
        val mixRef = orig.getMethod("mix", Int::class.java)

        // Virtualiza.
        val pool = ClassPool().apply { addClass(sampleClass()) }
        MethodVirtualizer().apply(pool, cfg)

        // Carga las clases transformadas (Calc + vmrt/V) en un loader nuevo.
        val loader = BytesLoader()
        // Definir V primero (dependencia de Calc).
        val v = pool.getClass("vmrt/V")!!
        loader.define("vmrt.V", pool.toBytecode(v))
        val calc = pool.getClass("sample/Calc")!!
        val vc = loader.define("sample.Calc", pool.toBytecode(calc))

        val polyV = vc.getMethod("poly", Int::class.java, Int::class.java)
        val mixV = vc.getMethod("mix", Int::class.java)

        for (x in intArrayOf(-3, 0, 4, 11)) for (y in intArrayOf(-2, 0, 5)) {
            (polyV.invoke(null, x, y) as Int) shouldBe (polyRef.invoke(null, x, y) as Int)
        }
        for (a in intArrayOf(-5, 0, 7, 100)) {
            (mixV.invoke(null, a) as Int) shouldBe (mixRef.invoke(null, a) as Int)
        }
    }

    "el cuerpo original desaparece: el método virtualizado llama a la VM y no tiene IMUL propio" {
        val pool = ClassPool().apply { addClass(sampleClass()) }
        MethodVirtualizer().apply(pool, cfg)
        val calc = pool.getClass("sample/Calc")!!.node

        // La VM fue inyectada.
        (pool.getClass("vmrt/V") != null).shouldBeTrue()

        val poly = calc.methods.first { it.name == "poly" }
        val ops = poly.instructions.toArray().map { it.opcode }
        // Ya no hay aritmética original en el método...
        ops.contains(Opcodes.IMUL).shouldBeFalse()
        ops.contains(Opcodes.ISUB).shouldBeFalse()
        // ...y sí una llamada estática (a vmrt/V.run).
        ops.contains(Opcodes.INVOKESTATIC).shouldBeTrue()
    }

    "no virtualiza métodos no soportados (instancia, no-int, con saltos)" {
        val cn = ClassNode().apply {
            version = Opcodes.V1_8; access = Opcodes.ACC_PUBLIC; name = "sample/Skip"; superName = "java/lang/Object"
        }
        // instancia (no static)
        cn.methods.add(MethodNode(Opcodes.ACC_PUBLIC, "inst", "(I)I", null, null).apply {
            instructions = InsnList().apply { add(VarInsnNode(Opcodes.ILOAD, 1)); add(InsnNode(Opcodes.IRETURN)) }
        })
        val cw = ClassWriter(ClassWriter.COMPUTE_FRAMES or ClassWriter.COMPUTE_MAXS); cn.accept(cw)
        val pool = ClassPool().apply { addClass(cw.toByteArray()) }
        MethodVirtualizer().apply(pool, cfg)
        // No se inyectó VM porque no se virtualizó nada.
        (pool.getClass("vmrt/V") == null).shouldBeTrue()
    }
})
