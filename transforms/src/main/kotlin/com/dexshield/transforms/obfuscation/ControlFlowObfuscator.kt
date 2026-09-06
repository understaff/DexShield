package com.dexshield.transforms.obfuscation

import com.dexshield.core.classpool.ClassPool
import com.dexshield.core.config.DexShieldConfig
import com.dexshield.core.config.KeepRules
import com.dexshield.core.pipeline.Transform
import com.dexshield.transforms.encryption.StringRuntimeRef
import com.dexshield.transforms.rasp.DetectionRuntimeRef
import org.apache.logging.log4j.LogManager
import org.objectweb.asm.Opcodes
import org.objectweb.asm.tree.AbstractInsnNode
import org.objectweb.asm.tree.ClassNode
import org.objectweb.asm.tree.FieldInsnNode
import org.objectweb.asm.tree.FieldNode
import org.objectweb.asm.tree.InsnList
import org.objectweb.asm.tree.InsnNode
import org.objectweb.asm.tree.IntInsnNode
import org.objectweb.asm.tree.JumpInsnNode
import org.objectweb.asm.tree.LabelNode
import org.objectweb.asm.tree.LdcInsnNode
import org.objectweb.asm.tree.MethodNode

/**
 * Ofuscacion de flujo de control mediante predicados opacos.
 *
 * Al inicio de cada metodo instrumentable inserta un predicado que SIEMPRE toma
 * el camino real, seguido de un bloque "junk" inalcanzable pero bien formado:
 *
 * ```
 *   GETSTATIC <clase>.<opaco> : I     ; campo inyectado, valor V
 *   SIPUSH V
 *   IF_ICMPEQ L_real                  ; V == V -> siempre salta
 *   ACONST_NULL
 *   ATHROW                            ; nunca se ejecuta (rama muerta)
 * L_real:
 *   ...codigo original...
 * ```
 *
 * El comportamiento observable no cambia (el junk jamas se ejecuta), pero un
 * decompilador debe representar la rama y el `throw`, ensuciando el analisis
 * estatico. El campo opaco se inicializa en `<clinit>`.
 *
 * Se aplica solo a clases normales (no interfaces ni anotaciones) y nunca a los
 * runtimes que DexShield inyecta. Constructores y `<clinit>` se excluyen para
 * no interferir con las reglas de verificacion de inicializacion.
 */
class ControlFlowObfuscator : Transform {

    override val name = "ControlFlowObfuscator"

    private val log = LogManager.getLogger(ControlFlowObfuscator::class.java)
    private var instrumentedCount = 0

    /** Nº de metodos instrumentados en la ultima ejecucion. */
    val count: Int get() = instrumentedCount

    override fun isEnabled(config: DexShieldConfig): Boolean =
        config.obfuscation.enabled && config.obfuscation.controlFlow.enabled

    override fun apply(pool: ClassPool, config: DexShieldConfig): ClassPool {
        instrumentedCount = 0
        val excludes = KeepRules(config.obfuscation.controlFlow.excludes)

        for (programClass in pool.getAllClasses()) {
            val node = programClass.node
            if (!isEligible(node)) continue
            if (excludes.matchesInternal(node.name)) continue

            val fieldName = uniqueFieldName(node)
            injectOpaqueField(node, fieldName)
            initOpaqueField(node, fieldName)

            for (method in node.methods) {
                if (isInstrumentable(method)) {
                    injectOpaquePredicate(node.name, fieldName, method)
                    instrumentedCount++
                }
            }
        }

        log.info("Control-flow: {} metodos instrumentados", instrumentedCount)
        return pool
    }

    private fun isEligible(node: ClassNode): Boolean {
        if (node.name == StringRuntimeRef.INTERNAL_NAME) return false
        if (node.name == DetectionRuntimeRef.INTERNAL_NAME) return false
        val forbidden = Opcodes.ACC_INTERFACE or Opcodes.ACC_ANNOTATION or Opcodes.ACC_MODULE
        if (node.access and forbidden != 0) return false
        // Debe tener al menos un metodo instrumentable.
        return node.methods.any { isInstrumentable(it) }
    }

    private fun isInstrumentable(method: MethodNode): Boolean {
        val a = method.access
        if (a and (Opcodes.ACC_ABSTRACT or Opcodes.ACC_NATIVE) != 0) return false
        if (method.name == "<init>" || method.name == "<clinit>") return false
        return method.instructions.size() > 0
    }

    private fun uniqueFieldName(node: ClassNode): String {
        val existing = node.fields.mapTo(HashSet()) { it.name }
        var name = "\$dexshieldCf"
        var i = 0
        while (name in existing) name = "\$dexshieldCf${i++}"
        return name
    }

    private fun injectOpaqueField(node: ClassNode, fieldName: String) {
        node.fields.add(
            FieldNode(
                Opcodes.ACC_PRIVATE or Opcodes.ACC_STATIC or Opcodes.ACC_SYNTHETIC,
                fieldName, "I", null, null
            )
        )
    }

    /** Inicializa el campo opaco en `<clinit>` (creándolo si no existe). */
    private fun initOpaqueField(node: ClassNode, fieldName: String) {
        val init = InsnList().apply {
            add(pushInt(OPAQUE_VALUE))
            add(FieldInsnNode(Opcodes.PUTSTATIC, node.name, fieldName, "I"))
        }

        val clinit = node.methods.firstOrNull { it.name == "<clinit>" && it.desc == "()V" }
        if (clinit != null) {
            clinit.instructions.insert(init)
        } else {
            val created = MethodNode(
                Opcodes.ACC_STATIC or Opcodes.ACC_SYNTHETIC, "<clinit>", "()V", null, null
            )
            created.instructions.add(init)
            created.instructions.add(InsnNode(Opcodes.RETURN))
            node.methods.add(created)
        }
    }

    private fun injectOpaquePredicate(owner: String, fieldName: String, method: MethodNode) {
        val lReal = LabelNode()
        val prelude = InsnList().apply {
            add(FieldInsnNode(Opcodes.GETSTATIC, owner, fieldName, "I"))
            add(pushInt(OPAQUE_VALUE))
            add(JumpInsnNode(Opcodes.IF_ICMPEQ, lReal)) // V == V -> siempre salta
            // Rama muerta (bien formada): lanza para terminar el flujo.
            add(InsnNode(Opcodes.ACONST_NULL))
            add(InsnNode(Opcodes.ATHROW))
            add(lReal)
        }
        method.instructions.insert(prelude)
    }

    /** Instrucción óptima para empujar un int constante al stack. */
    private fun pushInt(v: Int): AbstractInsnNode = when {
        v in -1..5 -> InsnNode(Opcodes.ICONST_0 + v)
        v in Byte.MIN_VALUE..Byte.MAX_VALUE -> IntInsnNode(Opcodes.BIPUSH, v)
        v in Short.MIN_VALUE..Short.MAX_VALUE -> IntInsnNode(Opcodes.SIPUSH, v)
        else -> LdcInsnNode(v)
    }

    companion object {
        /** Valor del predicado opaco (cabe en SIPUSH). */
        private const val OPAQUE_VALUE = 12347
    }
}
