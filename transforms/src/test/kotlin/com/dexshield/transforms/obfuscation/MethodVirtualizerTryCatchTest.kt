package com.dexshield.transforms.obfuscation

import com.dexshield.core.classpool.ClassPool
import com.dexshield.core.config.DexShieldConfig
import com.dexshield.core.config.ObfuscationConfig
import com.dexshield.core.config.ProjectConfig
import com.dexshield.core.config.VirtualizationConfig
import io.kotest.core.spec.style.StringSpec
import io.kotest.matchers.shouldBe
import java.lang.reflect.InvocationTargetException
import org.objectweb.asm.ClassWriter
import org.objectweb.asm.Opcodes
import org.objectweb.asm.tree.ClassNode
import org.objectweb.asm.tree.InsnList
import org.objectweb.asm.tree.InsnNode
import org.objectweb.asm.tree.JumpInsnNode
import org.objectweb.asm.tree.LabelNode
import org.objectweb.asm.tree.MethodInsnNode
import org.objectweb.asm.tree.MethodNode
import org.objectweb.asm.tree.TryCatchBlockNode
import org.objectweb.asm.tree.TypeInsnNode
import org.objectweb.asm.tree.VarInsnNode

/**
 * Round-trip de try/catch en la virtualización: un método con manejadores de
 * excepción, tras virtualizarse, debe comportarse EXACTAMENTE igual que el
 * original (capturar por tipo, ejecutar el handler, o propagar si no hay match).
 */
class MethodVirtualizerTryCatchTest : StringSpec({

    class BytesLoader : ClassLoader(MethodVirtualizerTryCatchTest::class.java.classLoader) {
        fun define(name: String, b: ByteArray): Class<*> = defineClass(name, b, 0, b.size)
    }

    fun defineAll(pool: ClassPool, target: String): Class<*> {
        val loader = BytesLoader()
        loader.define("vmrt.Disp", pool.toBytecode(pool.getClass("vmrt/Disp")!!))
        loader.define("vmrt.V", pool.toBytecode(pool.getClass("vmrt/V")!!))
        for (c in pool.getAllClasses()) {
            val n = c.node.name
            if (n == "vmrt/V" || n == "vmrt/Disp") continue
            loader.define(n.replace('/', '.'), pool.toBytecode(c))
        }
        return loader.loadClass(target)
    }

    fun sampleClass(): ByteArray {
        val cn = ClassNode()
        cn.version = Opcodes.V1_8
        cn.access = Opcodes.ACC_PUBLIC
        cn.name = "sample/Tc"
        cn.superName = "java/lang/Object"

        fun m(name: String, desc: String, build: (MethodNode) -> Unit): MethodNode {
            val mn = MethodNode(Opcodes.ACC_PUBLIC or Opcodes.ACC_STATIC, name, desc, null, null)
            mn.instructions = InsnList()
            build(mn)
            return mn
        }

        // int div(int a,int b){ try { return a/b; } catch (ArithmeticException e){ return -1; } }
        cn.methods.add(m("div", "(II)I") { mn ->
            val start = LabelNode(); val end = LabelNode(); val handler = LabelNode()
            mn.instructions.apply {
                add(start)
                add(VarInsnNode(Opcodes.ILOAD, 0)); add(VarInsnNode(Opcodes.ILOAD, 1)); add(InsnNode(Opcodes.IDIV))
                add(InsnNode(Opcodes.IRETURN))
                add(end); add(handler)
                add(VarInsnNode(Opcodes.ASTORE, 2))
                add(InsnNode(Opcodes.ICONST_M1)); add(InsnNode(Opcodes.IRETURN))
            }
            mn.tryCatchBlocks.add(TryCatchBlockNode(start, end, handler, "java/lang/ArithmeticException"))
        })

        // int thrower(int a){ try { if (a<0) throw new RuntimeException(); return a; } catch (RuntimeException e){ return 999; } }
        cn.methods.add(m("thrower", "(I)I") { mn ->
            val start = LabelNode(); val end = LabelNode(); val handler = LabelNode(); val noThrow = LabelNode()
            mn.instructions.apply {
                add(start)
                add(VarInsnNode(Opcodes.ILOAD, 0)); add(JumpInsnNode(Opcodes.IFGE, noThrow))
                add(TypeInsnNode(Opcodes.NEW, "java/lang/RuntimeException")); add(InsnNode(Opcodes.DUP))
                add(MethodInsnNode(Opcodes.INVOKESPECIAL, "java/lang/RuntimeException", "<init>", "()V", false))
                add(InsnNode(Opcodes.ATHROW))
                add(noThrow)
                add(VarInsnNode(Opcodes.ILOAD, 0)); add(InsnNode(Opcodes.IRETURN))
                add(end); add(handler)
                add(VarInsnNode(Opcodes.ASTORE, 1))
                add(intPush(999)); add(InsnNode(Opcodes.IRETURN))
            }
            mn.tryCatchBlocks.add(TryCatchBlockNode(start, end, handler, "java/lang/RuntimeException"))
        })

        // int divNoCatch(int a,int b){ return a/b; }  -> propaga ArithmeticException si b==0
        cn.methods.add(m("divNoCatch", "(II)I") { mn ->
            mn.instructions.apply {
                add(VarInsnNode(Opcodes.ILOAD, 0)); add(VarInsnNode(Opcodes.ILOAD, 1)); add(InsnNode(Opcodes.IDIV))
                add(VarInsnNode(Opcodes.ISTORE, 0)); add(VarInsnNode(Opcodes.ILOAD, 0)); add(InsnNode(Opcodes.IRETURN))
            }
        })

        val cw = ClassWriter(ClassWriter.COMPUTE_FRAMES or ClassWriter.COMPUTE_MAXS)
        cn.accept(cw)
        return cw.toByteArray()
    }

    val cfg = DexShieldConfig(
        project = ProjectConfig(name = "test"),
        obfuscation = ObfuscationConfig(enabled = true, virtualization = VirtualizationConfig(enabled = true))
    )

    "catch por tipo, throw explícito y propagación se comportan igual que el original" {
        val ref = BytesLoader().define("sample.Tc", sampleClass())
        val pool = ClassPool().apply { addClass(sampleClass()) }
        MethodVirtualizer().apply(pool, cfg)
        val vc = defineAll(pool, "sample.Tc")

        val divR = ref.getMethod("div", Int::class.java, Int::class.java)
        val divV = vc.getMethod("div", Int::class.java, Int::class.java)
        val thrR = ref.getMethod("thrower", Int::class.java)
        val thrV = vc.getMethod("thrower", Int::class.java)
        val dncR = ref.getMethod("divNoCatch", Int::class.java, Int::class.java)
        val dncV = vc.getMethod("divNoCatch", Int::class.java, Int::class.java)

        // catch por tipo (b==0 -> ArithmeticException -> -1)
        for (a in intArrayOf(-9, 0, 6, 42)) for (b in intArrayOf(-3, 0, 1, 7)) {
            (divV.invoke(null, a, b) as Int) shouldBe (divR.invoke(null, a, b) as Int)
        }
        // throw explícito capturado
        for (a in intArrayOf(-5, -1, 0, 8)) {
            (thrV.invoke(null, a) as Int) shouldBe (thrR.invoke(null, a) as Int)
        }
        // propagación: sin handler, ArithmeticException debe salir igual que el original
        val refThrew = runCatching { dncR.invoke(null, 5, 0) }.exceptionOrNull()
        val vThrew = runCatching { dncV.invoke(null, 5, 0) }.exceptionOrNull()
        ((refThrew as InvocationTargetException).targetException is ArithmeticException) shouldBe true
        ((vThrew as InvocationTargetException).targetException is ArithmeticException) shouldBe true
        (dncV.invoke(null, 20, 4) as Int) shouldBe (dncR.invoke(null, 20, 4) as Int)
    }
})

private fun intPush(v: Int) = org.objectweb.asm.tree.IntInsnNode(Opcodes.SIPUSH, v)
