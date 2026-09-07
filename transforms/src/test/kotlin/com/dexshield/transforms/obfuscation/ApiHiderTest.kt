package com.dexshield.transforms.obfuscation

import com.dexshield.core.classpool.ClassPool
import com.dexshield.core.config.ApiHidingConfig
import com.dexshield.core.config.DexShieldConfig
import com.dexshield.core.config.ObfuscationConfig
import com.dexshield.core.config.ProjectConfig
import io.kotest.core.spec.style.StringSpec
import io.kotest.matchers.booleans.shouldBeFalse
import io.kotest.matchers.booleans.shouldBeTrue
import io.kotest.matchers.shouldBe
import org.objectweb.asm.ClassWriter
import org.objectweb.asm.Opcodes
import org.objectweb.asm.tree.ClassNode
import org.objectweb.asm.tree.InsnList
import org.objectweb.asm.tree.InsnNode
import org.objectweb.asm.tree.MethodInsnNode
import org.objectweb.asm.tree.MethodNode
import org.objectweb.asm.tree.VarInsnNode

class ApiHiderTest : StringSpec({

    class BytesLoader : ClassLoader() {
        fun define(name: String, b: ByteArray): Class<*> = defineClass(name, b, 0, b.size)
    }

    // static int probe(String s) { return Integer.parseInt(s) + s.length(); }
    fun sample(): ByteArray {
        val cn = ClassNode().apply {
            version = Opcodes.V1_8; access = Opcodes.ACC_PUBLIC; name = "sample/Api"; superName = "java/lang/Object"
        }
        cn.methods.add(MethodNode(Opcodes.ACC_PUBLIC or Opcodes.ACC_STATIC, "probe", "(Ljava/lang/String;)I", null, null).apply {
            instructions = InsnList().apply {
                add(VarInsnNode(Opcodes.ALOAD, 0))
                add(MethodInsnNode(Opcodes.INVOKESTATIC, "java/lang/Integer", "parseInt", "(Ljava/lang/String;)I", false))
                add(VarInsnNode(Opcodes.ALOAD, 0))
                add(MethodInsnNode(Opcodes.INVOKEVIRTUAL, "java/lang/String", "length", "()I", false))
                add(InsnNode(Opcodes.IADD))
                add(InsnNode(Opcodes.IRETURN))
            }
        })
        val cw = ClassWriter(ClassWriter.COMPUTE_FRAMES or ClassWriter.COMPUTE_MAXS); cn.accept(cw)
        return cw.toByteArray()
    }

    "las llamadas ocultadas devuelven lo mismo y ya no son invokes directos" {
        val cfg = DexShieldConfig(
            project = ProjectConfig(name = "t"),
            obfuscation = ObfuscationConfig(enabled = true, apiHiding = ApiHidingConfig(
                enabled = true, targets = listOf("java.lang.Integer#parseInt", "java.lang.String#length")))
        )
        val pool = ClassPool().apply { addClass(sample()) }
        ApiHider().apply(pool, cfg)
        val node = pool.getClass("sample/Api")!!.node
        val calls = node.methods.first { it.name == "probe" }.instructions.toArray()
            .filterIsInstance<MethodInsnNode>()
        // Ya no hay invoke directo a parseInt/length; sí hay Method.invoke.
        calls.any { it.owner == "java/lang/Integer" && it.name == "parseInt" }.shouldBeFalse()
        calls.any { it.owner == "java/lang/String" && it.name == "length" }.shouldBeFalse()
        calls.any { it.owner == "java/lang/reflect/Method" && it.name == "invoke" }.shouldBeTrue()

        val cls = BytesLoader().define("sample.Api", pool.toBytecode(pool.getClass("sample/Api")!!))
        val probe = cls.getMethod("probe", String::class.java)
        for (s in listOf("0", "42", "1000")) {
            (probe.invoke(null, s) as Int) shouldBe (s.toInt() + s.length)
        }
    }
})
