package com.dexshield.transforms.obfuscation

import com.dexshield.core.classpool.ClassPool
import com.dexshield.core.config.DexShieldConfig
import com.dexshield.core.config.ObfuscationConfig
import com.dexshield.core.config.ProjectConfig
import com.dexshield.core.config.VirtualizationConfig
import io.kotest.core.spec.style.StringSpec
import io.kotest.matchers.shouldBe
import org.objectweb.asm.ClassWriter
import org.objectweb.asm.Handle
import org.objectweb.asm.Opcodes
import org.objectweb.asm.tree.ClassNode
import org.objectweb.asm.tree.InsnList
import org.objectweb.asm.tree.InsnNode
import org.objectweb.asm.tree.InvokeDynamicInsnNode
import org.objectweb.asm.tree.MethodNode
import org.objectweb.asm.tree.VarInsnNode

/**
 * Round-trip de `invokedynamic` (StringConcatFactory) en la virtualización: los
 * métodos que concatenan Strings (templates de Kotlin / `+`) deben producir el
 * mismo resultado que el original al ejecutarse nativamente la VM.
 */
class MethodVirtualizerConcatTest : StringSpec({

    class BytesLoader : ClassLoader(MethodVirtualizerConcatTest::class.java.classLoader) {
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

    val concatBsm = Handle(
        Opcodes.H_INVOKESTATIC, "java/lang/invoke/StringConcatFactory", "makeConcatWithConstants",
        "(Ljava/lang/invoke/MethodHandles\$Lookup;Ljava/lang/String;Ljava/lang/invoke/MethodType;" +
            "Ljava/lang/String;[Ljava/lang/Object;)Ljava/lang/invoke/CallSite;", false
    )
    val plainBsm = Handle(
        Opcodes.H_INVOKESTATIC, "java/lang/invoke/StringConcatFactory", "makeConcat",
        "(Ljava/lang/invoke/MethodHandles\$Lookup;Ljava/lang/String;Ljava/lang/invoke/MethodType;)" +
            "Ljava/lang/invoke/CallSite;", false
    )

    fun sampleClass(): ByteArray {
        val D = 1.toChar().toString()   // marcador de arg dinámico
        val K = 2.toChar().toString()   // marcador de constante horneada
        val cn = ClassNode()
        cn.version = Opcodes.V11   // indy string-concat necesita >= 9
        cn.access = Opcodes.ACC_PUBLIC
        cn.name = "sample/Cc"
        cn.superName = "java/lang/Object"

        fun m(name: String, desc: String, body: InsnList.() -> Unit): MethodNode {
            val mn = MethodNode(Opcodes.ACC_PUBLIC or Opcodes.ACC_STATIC, name, desc, null, null)
            mn.instructions = InsnList().apply(body)
            return mn
        }

        // String greet(String name, int n) -> "pre=" + name + " n=" + n
        cn.methods.add(m("greet", "(Ljava/lang/String;I)Ljava/lang/String;") {
            add(VarInsnNode(Opcodes.ALOAD, 0)); add(VarInsnNode(Opcodes.ILOAD, 1))
            add(InvokeDynamicInsnNode("makeConcatWithConstants", "(Ljava/lang/String;I)Ljava/lang/String;",
                concatBsm, "pre=" + D + " n=" + D))
            add(InsnNode(Opcodes.ARETURN))
        })

        // String withConst(String a) -> a + "-" + "X"   (constante  horneada)
        cn.methods.add(m("withConst", "(Ljava/lang/String;)Ljava/lang/String;") {
            add(VarInsnNode(Opcodes.ALOAD, 0))
            add(InvokeDynamicInsnNode("makeConcatWithConstants", "(Ljava/lang/String;)Ljava/lang/String;",
                concatBsm, D + "-" + K, "X"))
            add(InsnNode(Opcodes.ARETURN))
        })

        // String concat2(String a, String b) -> a + b   (makeConcat sin constantes)
        cn.methods.add(m("concat2", "(Ljava/lang/String;Ljava/lang/String;)Ljava/lang/String;") {
            add(VarInsnNode(Opcodes.ALOAD, 0)); add(VarInsnNode(Opcodes.ALOAD, 1))
            add(InvokeDynamicInsnNode("makeConcat", "(Ljava/lang/String;Ljava/lang/String;)Ljava/lang/String;", plainBsm))
            add(InsnNode(Opcodes.ARETURN))
        })

        val cw = ClassWriter(ClassWriter.COMPUTE_FRAMES or ClassWriter.COMPUTE_MAXS)
        cn.accept(cw)
        return cw.toByteArray()
    }

    val cfg = DexShieldConfig(
        project = ProjectConfig(name = "test"),
        obfuscation = ObfuscationConfig(enabled = true, virtualization = VirtualizationConfig(enabled = true))
    )

    "string-concat (makeConcatWithConstants + makeConcat) coincide con el original" {
        val ref = BytesLoader().define("sample.Cc", sampleClass())
        val pool = ClassPool().apply { addClass(sampleClass()) }
        MethodVirtualizer().apply(pool, cfg)
        val vc = defineAll(pool, "sample.Cc")

        val greetR = ref.getMethod("greet", String::class.java, Int::class.java)
        val greetV = vc.getMethod("greet", String::class.java, Int::class.java)
        val wcR = ref.getMethod("withConst", String::class.java)
        val wcV = vc.getMethod("withConst", String::class.java)
        val c2R = ref.getMethod("concat2", String::class.java, String::class.java)
        val c2V = vc.getMethod("concat2", String::class.java, String::class.java)

        for (name in arrayOf("Ivan", "", "áé")) for (n in intArrayOf(-1, 0, 42)) {
            (greetV.invoke(null, name, n) as String) shouldBe (greetR.invoke(null, name, n) as String)
        }
        for (a in arrayOf("k", "DXS-1", "")) {
            (wcV.invoke(null, a) as String) shouldBe (wcR.invoke(null, a) as String)
        }
        for (a in arrayOf("a", "")) for (b in arrayOf("b", "")) {
            (c2V.invoke(null, a, b) as String) shouldBe (c2R.invoke(null, a, b) as String)
        }
        // valor concreto de control
        (greetV.invoke(null, "Ivan", 7) as String) shouldBe "pre=Ivan n=7"
        (wcV.invoke(null, "DXS") as String) shouldBe "DXS-X"
    }
})
