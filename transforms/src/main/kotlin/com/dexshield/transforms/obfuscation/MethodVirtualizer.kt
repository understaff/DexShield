package com.dexshield.transforms.obfuscation

import com.dexshield.core.classpool.ClassPool
import com.dexshield.core.config.DexShieldConfig
import com.dexshield.core.config.KeepRules
import com.dexshield.core.pipeline.Transform
import org.apache.logging.log4j.LogManager
import org.objectweb.asm.Opcodes
import org.objectweb.asm.Type
import org.objectweb.asm.tree.AbstractInsnNode
import org.objectweb.asm.tree.ClassNode
import org.objectweb.asm.tree.InsnList
import org.objectweb.asm.tree.InsnNode
import org.objectweb.asm.tree.IntInsnNode
import org.objectweb.asm.tree.LdcInsnNode
import org.objectweb.asm.tree.MethodInsnNode
import org.objectweb.asm.tree.MethodNode
import org.objectweb.asm.tree.VarInsnNode

/**
 * Virtualización de métodos (MVP).
 *
 * Traduce métodos elegibles a un "programa" para una VM de pila propia
 * ([vmrt.V]) y reemplaza su cuerpo por una llamada al intérprete. La lógica del
 * método deja de existir como bytecode JVM/Dalvik legible: un decompilador solo
 * ve `return V.run("<datos>", {args})`, y los datos son un ISA propio (que
 * además el cifrado de strings puede ofuscar después).
 *
 * MVP acotado y correcto: solo métodos `static` con firma `(I…)I` cuyo cuerpo
 * use exclusivamente aritmética entera lineal (constantes, cargas de argumento,
 * `+ - * ` y negación). Cualquier otra cosa (saltos, llamadas, otros tipos) hace
 * que el método se deje intacto. Ampliable con más opcodes/tipos y saltos.
 */
class MethodVirtualizer : Transform {

    override val name = "method-virtualization"
    private val log = LogManager.getLogger(MethodVirtualizer::class.java)
    private var virtualizedCount = 0

    // ISA — debe coincidir con vmrt/V.java
    private companion object {
        const val PUSH = 0; const val LOAD = 1; const val ADD = 2
        const val SUB = 3; const val MUL = 4; const val NEG = 5; const val RET = 6
        const val VM_OWNER = "vmrt/V"
        const val VM_NAME = "run"
        const val VM_DESC = "(Ljava/lang/String;[I)I"
    }

    override fun isEnabled(config: DexShieldConfig): Boolean =
        config.obfuscation.enabled && config.obfuscation.virtualization.enabled

    override fun apply(pool: ClassPool, config: DexShieldConfig): ClassPool {
        virtualizedCount = 0
        val excludes = KeepRules(config.obfuscation.virtualization.excludes)

        for (programClass in pool.getAllClasses()) {
            val node = programClass.node
            if (node.name == VM_OWNER) continue
            if (excludes.matchesInternal(node.name)) continue
            val forbidden = Opcodes.ACC_INTERFACE or Opcodes.ACC_ANNOTATION or Opcodes.ACC_MODULE
            if (node.access and forbidden != 0) continue

            for (method in node.methods) {
                val program = tryTranslate(method) ?: continue
                replaceBody(method, program)
                virtualizedCount++
            }
        }

        if (virtualizedCount > 0) injectVm(pool)
        log.info("Virtualization: {} metodos virtualizados", virtualizedCount)
        return pool
    }

    /**
     * Traduce el cuerpo de [method] a un programa VM, o `null` si el método no
     * es virtualizable con el ISA actual.
     */
    private fun tryTranslate(method: MethodNode): List<Int>? {
        if (method.access and Opcodes.ACC_STATIC == 0) return null
        if (method.access and (Opcodes.ACC_ABSTRACT or Opcodes.ACC_NATIVE) != 0) return null
        if (method.name == "<init>" || method.name == "<clinit>") return null
        // Firma (I…)I
        if (method.desc.substringAfterLast(')') != "I") return null
        val args = Type.getArgumentTypes(method.desc)
        if (args.isEmpty() || args.any { it != Type.INT_TYPE }) return null
        val nParams = args.size

        val prog = ArrayList<Int>()
        var insn: AbstractInsnNode? = method.instructions.first
        var real = 0
        while (insn != null) {
            when (insn.opcode) {
                -1 -> {} // LabelNode / LineNumberNode / FrameNode: se ignoran
                in Opcodes.ICONST_M1..Opcodes.ICONST_5 -> {
                    prog.add(PUSH); prog.add(insn.opcode - Opcodes.ICONST_0); real++
                }
                Opcodes.BIPUSH, Opcodes.SIPUSH -> {
                    prog.add(PUSH); prog.add((insn as IntInsnNode).operand); real++
                }
                Opcodes.LDC -> {
                    val c = (insn as LdcInsnNode).cst as? Int ?: return null
                    prog.add(PUSH); prog.add(c); real++
                }
                Opcodes.ILOAD -> {
                    val idx = (insn as VarInsnNode).`var`
                    if (idx >= nParams) return null // usa un local no-argumento (ISTORE): no soportado
                    prog.add(LOAD); prog.add(idx); real++
                }
                Opcodes.IADD -> { prog.add(ADD); real++ }
                Opcodes.ISUB -> { prog.add(SUB); real++ }
                Opcodes.IMUL -> { prog.add(MUL); real++ }
                Opcodes.INEG -> { prog.add(NEG); real++ }
                Opcodes.IRETURN -> { prog.add(RET); real++ }
                else -> return null // cualquier otro opcode: no virtualizamos
            }
            insn = insn.next
        }
        // Necesita al menos algo de sustancia (evita métodos triviales `return arg`).
        return if (real >= 3 && prog.isNotEmpty()) prog else null
    }

    /** Reemplaza el cuerpo de [method] por `return V.run("<prog>", {args})`. */
    private fun replaceBody(method: MethodNode, program: List<Int>) {
        val nParams = Type.getArgumentTypes(method.desc).size
        val encoded = program.joinToString(";")
        val body = InsnList().apply {
            add(LdcInsnNode(encoded))
            // int[] args = new int[nParams]
            add(pushInt(nParams))
            add(IntInsnNode(Opcodes.NEWARRAY, Opcodes.T_INT))
            for (k in 0 until nParams) {
                add(InsnNode(Opcodes.DUP))
                add(pushInt(k))
                add(VarInsnNode(Opcodes.ILOAD, k))
                add(InsnNode(Opcodes.IASTORE))
            }
            add(MethodInsnNode(Opcodes.INVOKESTATIC, VM_OWNER, VM_NAME, VM_DESC, false))
            add(InsnNode(Opcodes.IRETURN))
        }
        method.instructions.clear()
        method.tryCatchBlocks?.clear()
        method.localVariables?.clear()
        method.instructions.add(body)
        // maxStack/maxLocals los recalcula el ClassWriter (COMPUTE_MAXS/FRAMES).
    }

    private fun pushInt(v: Int): AbstractInsnNode = when {
        v in -1..5 -> InsnNode(Opcodes.ICONST_0 + v)
        v in Byte.MIN_VALUE..Byte.MAX_VALUE -> IntInsnNode(Opcodes.BIPUSH, v)
        v in Short.MIN_VALUE..Short.MAX_VALUE -> IntInsnNode(Opcodes.SIPUSH, v)
        else -> LdcInsnNode(v)
    }

    /** Inyecta la clase runtime `vmrt.V` en el pool (una vez). */
    private fun injectVm(pool: ClassPool) {
        if (pool.getClass(VM_OWNER) != null) return
        val bytes = javaClass.getResourceAsStream("/vmrt/V.class")
            ?.use { it.readBytes() }
            ?: error("No se encontró el runtime VM embebido /vmrt/V.class")
        pool.addClass(bytes)
    }
}
