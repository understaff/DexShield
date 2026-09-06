package com.dexshield.dex

import org.jf.dexlib2.Opcodes
import org.jf.dexlib2.dexbacked.DexBackedDexFile
import org.jf.dexlib2.iface.instruction.ReferenceInstruction
import org.jf.dexlib2.iface.reference.FieldReference
import org.jf.dexlib2.iface.reference.MethodReference
import org.jf.dexlib2.iface.reference.StringReference
import org.jf.dexlib2.iface.reference.TypeReference

/**
 * Desensamblador legible del DEX (estilo smali resumido), pensado para dar a un
 * analista —humano o LLM— el mismo material que obtendría al abrir el APK.
 *
 * Volca por clase: superclase, interfaces, campos y, por método, la lista de
 * instrucciones con sus referencias (métodos invocados, campos, tipos y
 * literales string). Es la entrada del benchmark de resistencia a la
 * des-ofuscación asistida por LLM.
 */
object DexDisassembler {

    fun disassemble(input: ByteArray, apiLevel: Int? = null): String {
        val opcodes = if (apiLevel != null) Opcodes.forApi(apiLevel) else Opcodes.getDefault()
        val dex = DexBackedDexFile(opcodes, input)
        val sb = StringBuilder()
        for (cls in dex.classes.sortedBy { it.type }) {
            sb.append(".class ").append(descriptorToName(cls.type)).append('\n')
            cls.superclass?.let { sb.append("  .super ").append(descriptorToName(it)).append('\n') }
            for (i in cls.interfaces) sb.append("  .implements ").append(descriptorToName(i)).append('\n')
            for (f in cls.fields) {
                sb.append("  .field ").append(f.name).append(':').append(f.type).append('\n')
            }
            for (m in cls.methods) {
                val params = m.parameterTypes.joinToString("")
                sb.append("  .method ").append(m.name).append('(').append(params).append(')')
                    .append(m.returnType).append('\n')
                val impl = m.implementation
                if (impl != null) {
                    for (insn in impl.instructions) {
                        sb.append("    ").append(insn.opcode.name)
                        if (insn is ReferenceInstruction) {
                            sb.append(' ').append(refText(insn.reference))
                        }
                        sb.append('\n')
                    }
                }
                sb.append("  .end method\n")
            }
            sb.append(".end class\n\n")
        }
        return sb.toString()
    }

    private fun refText(ref: Any?): String = when (ref) {
        is StringReference -> "\"" + ref.string + "\""
        is MethodReference -> descriptorToName(ref.definingClass) + "->" + ref.name +
            "(" + ref.parameterTypes.joinToString("") { it.toString() } + ")" + ref.returnType
        is FieldReference -> descriptorToName(ref.definingClass) + "->" + ref.name + ":" + ref.type
        is TypeReference -> descriptorToName(ref.type)
        else -> ref?.toString() ?: ""
    }
}
