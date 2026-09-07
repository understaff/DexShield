package com.dexshield.dex

import org.jf.dexlib2.AccessFlags
import org.jf.dexlib2.Opcodes
import org.jf.dexlib2.dexbacked.DexBackedDexFile
import org.jf.dexlib2.iface.instruction.ReferenceInstruction
import org.jf.dexlib2.iface.reference.MethodReference
import org.jf.dexlib2.iface.reference.StringReference

/**
 * Análisis reflection/JNI-aware: descubre clases que **no** deben renombrarse
 * porque se referencian por nombre en runtime y el renombrado las rompería.
 * Es la salvaguarda que hace segura la ofuscación agresiva sobre apps reales.
 *
 * Heurísticas (conservadoras: ante la duda, conservar):
 *  1. **Reflexión**: literales `const-string` cuyo valor coincide con el nombre
 *     binario de una clase definida (`com.foo.Bar`) — típico de
 *     `Class.forName(...)`, `Class.forName(...).newInstance()`, etc.
 *  2. **JNI estático**: clases con métodos `native` — el símbolo nativo es
 *     `Java_<paquete>_<Clase>_<metodo>`, así que renombrar la clase/método
 *     rompe el enlace. Se conserva la clase entera.
 *
 * No cubre reflexión sobre miembros por nombre (`getMethod("x")`) ni nombres
 * construidos dinámicamente: para esos casos, usar `keep` explícito.
 */
object ReflectionKeep {

    /** Nombres de clase y de miembro a conservar por reflexión/JNI. */
    data class Result(val classes: Set<String>, val memberNames: Set<String>)

    /** Métodos de reflexión que reciben un nombre de miembro como argumento String. */
    private val MEMBER_LOOKUPS = setOf(
        "getMethod", "getDeclaredMethod", "getField", "getDeclaredField"
    )

    /** Compat: solo los nombres de clase a conservar. */
    fun analyze(input: ByteArray, apiLevel: Int? = null): Set<String> =
        analyzeFull(input, apiLevel).classes

    /** Análisis completo: clases + nombres de miembro a conservar. */
    fun analyzeFull(input: ByteArray, apiLevel: Int? = null): Result {
        val opcodes = if (apiLevel != null) Opcodes.forApi(apiLevel) else Opcodes.getDefault()
        val dex = DexBackedDexFile(opcodes, input)

        val definedBinary = dex.classes.map { descriptorToName(it.type) }.toHashSet()
        val classKeep = HashSet<String>()
        val memberKeep = HashSet<String>()

        for (cls in dex.classes) {
            // (2) JNI: clase con algún método native.
            if (cls.methods.any { AccessFlags.NATIVE.isSet(it.accessFlags) }) {
                classKeep.add(descriptorToName(cls.type))
            }

            for (m in cls.methods) {
                val impl = m.implementation ?: continue
                val literals = ArrayList<String>()
                var usesMemberLookup = false
                for (insn in impl.instructions) {
                    if (insn !is ReferenceInstruction) continue
                    when (val ref = insn.reference) {
                        is StringReference -> {
                            val v = ref.string
                            literals.add(v)
                            // (1) Reflexión de CLASE: string = nombre de clase definida.
                            val binary = if ('/' in v) v.replace('/', '.') else v
                            if (binary in definedBinary) classKeep.add(binary)
                        }
                        is MethodReference -> {
                            if (ref.name in MEMBER_LOOKUPS) usesMemberLookup = true
                            // (4) Atomic*FieldUpdater.newUpdater(tclass[, vclass], "campo"):
                            // el nombre del campo viaja como literal String y se resuelve por
                            // reflexión. Renombrar ese campo -> NoSuchFieldException. Es el
                            // patrón de kotlinx.atomicfu/corrutinas (campos `_state`, etc.).
                            if (ref.name == "newUpdater" && "FieldUpdater" in ref.definingClass)
                                usesMemberLookup = true
                        }
                    }
                }
                // (3) Reflexión de MIEMBRO: si el método usa getMethod/getField,
                // conserva todos los literales que pudieran ser el nombre buscado.
                if (usesMemberLookup) memberKeep.addAll(literals.filter { it.isValidIdentifier() })
            }
        }
        return Result(classKeep, memberKeep)
    }

    private fun String.isValidIdentifier(): Boolean =
        isNotEmpty() && this[0].let { it.isJavaIdentifierStart() } && all { it.isJavaIdentifierPart() }
}
