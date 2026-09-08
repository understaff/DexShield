package com.dexshield.transforms.obfuscation

import com.dexshield.core.classpool.ClassPool
import com.dexshield.core.config.DexShieldConfig
import com.dexshield.core.config.ObfuscationConfig
import com.dexshield.core.config.ProjectConfig
import com.dexshield.core.config.VirtualizationConfig
import io.kotest.core.spec.style.StringSpec
import io.kotest.matchers.shouldBe
import org.objectweb.asm.ClassWriter
import org.objectweb.asm.Opcodes
import org.objectweb.asm.tree.ClassNode
import org.objectweb.asm.tree.InsnList
import org.objectweb.asm.tree.InsnNode
import org.objectweb.asm.tree.IntInsnNode
import org.objectweb.asm.tree.JumpInsnNode
import org.objectweb.asm.tree.LabelNode
import org.objectweb.asm.tree.LookupSwitchInsnNode
import org.objectweb.asm.tree.MethodInsnNode
import org.objectweb.asm.tree.MethodNode
import org.objectweb.asm.tree.TableSwitchInsnNode
import org.objectweb.asm.tree.VarInsnNode

/**
 * Round-trip de tipo `boolean` (retorno/param) y de `switch`
 * (TABLESWITCH/LOOKUPSWITCH, p. ej. `when`) en la virtualización.
 */
class MethodVirtualizerBoolSwitchTest : StringSpec({

    class BytesLoader : ClassLoader(MethodVirtualizerBoolSwitchTest::class.java.classLoader) {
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
        cn.name = "sample/Bs"
        cn.superName = "java/lang/Object"

        fun m(name: String, desc: String, body: InsnList.() -> Unit): MethodNode {
            val mn = MethodNode(Opcodes.ACC_PUBLIC or Opcodes.ACC_STATIC, name, desc, null, null)
            mn.instructions = InsnList().apply(body)
            return mn
        }

        // boolean eq(String a, String b) -> a.equals(b)   (call que retorna boolean)
        cn.methods.add(m("eq", "(Ljava/lang/String;Ljava/lang/String;)Z") {
            add(VarInsnNode(Opcodes.ALOAD, 0)); add(VarInsnNode(Opcodes.ALOAD, 1))
            add(MethodInsnNode(Opcodes.INVOKEVIRTUAL, "java/lang/String", "equals", "(Ljava/lang/Object;)Z", false))
            add(InsnNode(Opcodes.IRETURN))
        })

        // int pick(boolean f, int a, int b) -> f ? a : b   (param boolean)
        cn.methods.add(m("pick", "(ZII)I") {
            val elseL = LabelNode()
            add(VarInsnNode(Opcodes.ILOAD, 0)); add(JumpInsnNode(Opcodes.IFEQ, elseL))
            add(VarInsnNode(Opcodes.ILOAD, 1)); add(InsnNode(Opcodes.IRETURN))
            add(elseL); add(VarInsnNode(Opcodes.ILOAD, 2)); add(InsnNode(Opcodes.IRETURN))
        })

        // int tbl(int x) -> TABLESWITCH 1..3
        cn.methods.add(m("tbl", "(I)I") {
            val l1 = LabelNode(); val l2 = LabelNode(); val l3 = LabelNode(); val d = LabelNode()
            add(VarInsnNode(Opcodes.ILOAD, 0))
            add(TableSwitchInsnNode(1, 3, d, l1, l2, l3))
            add(l1); add(IntInsnNode(Opcodes.BIPUSH, 11)); add(InsnNode(Opcodes.IRETURN))
            add(l2); add(IntInsnNode(Opcodes.BIPUSH, 22)); add(InsnNode(Opcodes.IRETURN))
            add(l3); add(IntInsnNode(Opcodes.BIPUSH, 33)); add(InsnNode(Opcodes.IRETURN))
            add(d); add(InsnNode(Opcodes.ICONST_M1)); add(InsnNode(Opcodes.IRETURN))
        })

        // int lkp(int x) -> LOOKUPSWITCH {0,5,100}
        cn.methods.add(m("lkp", "(I)I") {
            val l0 = LabelNode(); val l5 = LabelNode(); val l100 = LabelNode(); val d = LabelNode()
            add(VarInsnNode(Opcodes.ILOAD, 0))
            add(LookupSwitchInsnNode(d, intArrayOf(0, 5, 100), arrayOf(l0, l5, l100)))
            add(l0); add(IntInsnNode(Opcodes.BIPUSH, 100)); add(InsnNode(Opcodes.IRETURN))
            add(l5); add(IntInsnNode(Opcodes.BIPUSH, 105)); add(InsnNode(Opcodes.IRETURN))
            add(l100); add(IntInsnNode(Opcodes.SIPUSH, 200)); add(InsnNode(Opcodes.IRETURN))
            add(d); add(InsnNode(Opcodes.ICONST_M1)); add(InsnNode(Opcodes.IRETURN))
        })

        val cw = ClassWriter(ClassWriter.COMPUTE_FRAMES or ClassWriter.COMPUTE_MAXS)
        cn.accept(cw)
        return cw.toByteArray()
    }

    val cfg = DexShieldConfig(
        project = ProjectConfig(name = "test"),
        obfuscation = ObfuscationConfig(enabled = true, virtualization = VirtualizationConfig(enabled = true))
    )

    "boolean (retorno/param) y switch (table/lookup) coinciden con el original" {
        val ref = BytesLoader().define("sample.Bs", sampleClass())
        val pool = ClassPool().apply { addClass(sampleClass()) }
        MethodVirtualizer().apply(pool, cfg)
        val vc = defineAll(pool, "sample.Bs")

        val eqR = ref.getMethod("eq", String::class.java, String::class.java)
        val eqV = vc.getMethod("eq", String::class.java, String::class.java)
        val pickR = ref.getMethod("pick", Boolean::class.java, Int::class.java, Int::class.java)
        val pickV = vc.getMethod("pick", Boolean::class.java, Int::class.java, Int::class.java)
        val tblR = ref.getMethod("tbl", Int::class.java); val tblV = vc.getMethod("tbl", Int::class.java)
        val lkpR = ref.getMethod("lkp", Int::class.java); val lkpV = vc.getMethod("lkp", Int::class.java)

        for (a in arrayOf("x", "y")) for (b in arrayOf("x", "y")) {
            (eqV.invoke(null, a, b) as Boolean) shouldBe (eqR.invoke(null, a, b) as Boolean)
        }
        for (f in arrayOf(true, false)) {
            (pickV.invoke(null, f, 7, 9) as Int) shouldBe (pickR.invoke(null, f, 7, 9) as Int)
        }
        for (x in intArrayOf(-1, 0, 1, 2, 3, 4, 5, 99, 100)) {
            (tblV.invoke(null, x) as Int) shouldBe (tblR.invoke(null, x) as Int)
            (lkpV.invoke(null, x) as Int) shouldBe (lkpR.invoke(null, x) as Int)
        }
        (eqV.invoke(null, "k", "k") as Boolean) shouldBe true
        (lkpV.invoke(null, 5) as Int) shouldBe 105
        (tblV.invoke(null, 2) as Int) shouldBe 22
    }
})
