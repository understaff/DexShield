package com.dexshield.transforms.rasp

import org.objectweb.asm.ClassReader
import org.objectweb.asm.ClassWriter
import org.objectweb.asm.tree.ClassNode
import org.objectweb.asm.tree.LdcInsnNode

/**
 * Metadatos y acceso al runtime de detección
 * (`com.dexshield.runtime.DetectionRuntime`, escrito en Java).
 */
object DetectionRuntimeRef {

    const val INTERNAL_NAME = "com/dexshield/runtime/DetectionRuntime"
    const val DETECT_NAME = "detect"
    const val DETECT_DESC = "()I"
    const val ON_THREAT_NAME = "onThreat"
    const val ON_THREAT_DESC = "(I)V"

    /** Placeholder LDC que se sustituye por la firma esperada horneada. */
    const val SIGNATURE_PLACEHOLDER = "@@DEXSHIELD_EXPECTED_SIGNATURE@@"
    private const val FAIL_CLOSED_FIELD = "TAMPER_FAIL_CLOSED"

    /** Bytecode compilado del runtime, para inyectarlo en el pool de salida. */
    fun loadBytecode(): ByteArray {
        val resource = "$INTERNAL_NAME.class"
        val stream = javaClass.classLoader.getResourceAsStream(resource)
            ?: error("No se encontró el bytecode del runtime RASP en el classpath: $resource")
        return stream.use { it.readBytes() }
    }

    /**
     * Bytecode del runtime con la firma esperada horneada.
     *
     * Sustituye el LDC placeholder del `<clinit>` por [expectedSignature] (o lo
     * deja vacío si es nulo/vacío, dejando el detector de tamper inactivo). Si
     * [failClosed] es true, ademas fuerza `TAMPER_FAIL_CLOSED = true` en el
     * inicializador estático.
     */
    fun loadBytecode(expectedSignature: String?, failClosed: Boolean): ByteArray {
        val node = ClassNode()
        ClassReader(loadBytecode()).accept(node, 0)

        val baked = expectedSignature?.trim()?.lowercase().orEmpty()
        val clinit = node.methods.firstOrNull { it.name == "<clinit>" }
            ?: error("El runtime RASP no tiene <clinit>; no se puede hornear la firma")

        var patchedSig = false
        for (insn in clinit.instructions) {
            if (insn is LdcInsnNode && insn.cst == SIGNATURE_PLACEHOLDER) {
                insn.cst = baked
                patchedSig = true
                break
            }
        }
        check(patchedSig) {
            "No se encontró el placeholder de firma ($SIGNATURE_PLACEHOLDER) en el runtime RASP"
        }

        if (failClosed) {
            forceFailClosedTrue(clinit)
        }

        val writer = ClassWriter(0)
        node.accept(writer)
        return writer.toByteArray()
    }

    /**
     * Reescribe el `PUTSTATIC TAMPER_FAIL_CLOSED` para que empuje `ICONST_1`.
     * El `<clinit>` inicializa el campo boolean con `ICONST_0 ... PUTSTATIC`;
     * cambiamos ese ICONST_0 previo al PUTSTATIC a ICONST_1.
     */
    private fun forceFailClosedTrue(clinit: org.objectweb.asm.tree.MethodNode) {
        val insns = clinit.instructions.toArray()
        for (i in insns.indices) {
            val insn = insns[i]
            if (insn is org.objectweb.asm.tree.FieldInsnNode &&
                insn.opcode == org.objectweb.asm.Opcodes.PUTSTATIC &&
                insn.owner == INTERNAL_NAME &&
                insn.name == FAIL_CLOSED_FIELD
            ) {
                val prev = insn.previous
                if (prev is org.objectweb.asm.tree.InsnNode &&
                    prev.opcode == org.objectweb.asm.Opcodes.ICONST_0
                ) {
                    clinit.instructions.set(
                        prev,
                        org.objectweb.asm.tree.InsnNode(org.objectweb.asm.Opcodes.ICONST_1)
                    )
                }
                return
            }
        }
    }
}
