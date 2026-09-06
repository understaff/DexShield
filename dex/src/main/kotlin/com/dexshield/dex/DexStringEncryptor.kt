package com.dexshield.dex

import org.jf.dexlib2.Opcode
import org.jf.dexlib2.Opcodes
import org.jf.dexlib2.builder.MutableMethodImplementation
import org.jf.dexlib2.builder.instruction.BuilderInstruction11x
import org.jf.dexlib2.builder.instruction.BuilderInstruction31c
import org.jf.dexlib2.builder.instruction.BuilderInstruction35c
import org.jf.dexlib2.dexbacked.DexBackedDexFile
import org.jf.dexlib2.iface.ClassDef
import org.jf.dexlib2.iface.instruction.OneRegisterInstruction
import org.jf.dexlib2.iface.instruction.ReferenceInstruction
import org.jf.dexlib2.iface.reference.StringReference
import org.jf.dexlib2.immutable.ImmutableClassDef
import org.jf.dexlib2.immutable.ImmutableDexFile
import org.jf.dexlib2.immutable.ImmutableMethod
import org.jf.dexlib2.immutable.reference.ImmutableMethodReference
import org.jf.dexlib2.immutable.reference.ImmutableStringReference
import org.jf.dexlib2.writer.io.MemoryDataStore
import org.jf.dexlib2.writer.pool.DexPool
import java.util.Base64
import javax.crypto.Cipher
import javax.crypto.spec.SecretKeySpec

/**
 * Encriptación de strings a nivel **DEX** (post-D8/R8).
 *
 * A diferencia del `StringEncryptor` de `transforms` (que opera sobre bytecode
 * JVM antes de compilar), esto reescribe el DEX final: cubre también el código
 * que llega ya en Dalvik (librerías, dex mergeado por R8).
 *
 * Por cada `const-string vA, "literal"` (o `const-string/jumbo`) con registro
 * destino `A < 16`, se reescribe a:
 * ```
 *   const-string/jumbo vA, "<cipher-base64>"
 *   invoke-static {vA}, Ldexrt/S;->d(Ljava/lang/String;)Ljava/lang/String;
 *   move-result-object vA
 * ```
 * Se inyecta la clase runtime `dexrt.S` (compilada a DEX, embebida como
 * recurso `stringrt.dex`) que descifra en el dispositivo. Strings con registro
 * destino `A >= 16` se dejan en claro (fail-safe: `invoke-static` solo admite
 * registros de 4 bits).
 */
object DexStringEncryptor {

    private const val RUNTIME_TYPE = "Ldexrt/S;"
    private const val RUNTIME_METHOD = "d"
    private const val STRING_DESC = "Ljava/lang/String;"

    /** Clave AES-256 espejo de la del runtime `dexrt.S.K`. */
    private val KEY = byteArrayOf(
        0x44, 0x65, 0x78, 0x53, 0x68, 0x69, 0x65, 0x6c,
        0x64, 0x2d, 0x64, 0x65, 0x78, 0x2d, 0x73, 0x74,
        0x72, 0x69, 0x6e, 0x67, 0x2d, 0x6b, 0x65, 0x79,
        0x2d, 0x33, 0x32, 0x62, 0x2d, 0x41, 0x45, 0x53
    )

    /** Resultado de la encriptación DEX. */
    data class Result(val dexBytes: ByteArray, val encrypted: Int, val skipped: Int)

    private val decryptRef = ImmutableMethodReference(
        RUNTIME_TYPE, RUNTIME_METHOD, listOf(STRING_DESC), STRING_DESC
    )

    /**
     * Encripta las cadenas del [input]. Si [onlyMethods] no es nulo, solo
     * cifra los `const-string` de esos métodos (`clase->nombre(proto)ret`) —
     * ofuscación dirigida cost-aware. Con nulo, cifra todo.
     */
    fun encrypt(input: ByteArray, apiLevel: Int? = null, onlyMethods: Set<String>? = null): Result {
        val opcodes = if (apiLevel != null) Opcodes.forApi(apiLevel) else Opcodes.getDefault()
        val dex = DexBackedDexFile(opcodes, input)

        var encrypted = 0
        var skipped = 0

        val outClasses = ArrayList<ClassDef>()
        for (cls in dex.classes) {
            val newMethods = ArrayList<ImmutableMethod>()
            for (method in cls.methods) {
                val impl = method.implementation
                val key = "${method.definingClass}->${method.name}(" +
                    method.parameterTypes.joinToString("") { it.toString() } + ")" + method.returnType
                if (impl == null || (onlyMethods != null && key !in onlyMethods)) {
                    newMethods.add(ImmutableMethod.of(method))
                    continue
                }
                val mutable = MutableMethodImplementation(impl)
                val (enc, skip) = rewriteMethod(mutable)
                encrypted += enc
                skipped += skip
                newMethods.add(
                    ImmutableMethod(
                        method.definingClass, method.name, method.parameters,
                        method.returnType, method.accessFlags, method.annotations,
                        method.hiddenApiRestrictions, mutable
                    )
                )
            }
            outClasses.add(
                ImmutableClassDef(
                    cls.type, cls.accessFlags, cls.superclass, cls.interfaces,
                    cls.sourceFile, cls.annotations, cls.fields, newMethods
                )
            )
        }

        // Inyecta el runtime de descifrado (dexrt.S) si aún no está.
        if (outClasses.none { it.type == RUNTIME_TYPE }) {
            outClasses.add(loadRuntimeClass(opcodes))
        }

        val store = MemoryDataStore()
        DexPool.writeTo(store, ImmutableDexFile(opcodes, outClasses))
        return Result(store.data, encrypted, skipped)
    }

    /**
     * Reescribe in situ las instrucciones `const-string(/jumbo)` de [m].
     * Procesa de atrás hacia adelante para que las inserciones no invaliden los
     * índices pendientes.
     */
    private fun rewriteMethod(m: MutableMethodImplementation): Pair<Int, Int> {
        var enc = 0
        var skip = 0
        // Índices de const-string a reescribir (snapshot).
        val targets = ArrayList<Pair<Int, Pair<Int, String>>>() // index -> (reg, literal)
        m.instructions.forEachIndexed { idx, insn ->
            if (insn.opcode == Opcode.CONST_STRING || insn.opcode == Opcode.CONST_STRING_JUMBO) {
                val reg = (insn as OneRegisterInstruction).registerA
                val literal = ((insn as ReferenceInstruction).reference as StringReference).string
                if (reg < 16) targets.add(idx to (reg to literal)) else skip++
            }
        }
        for ((idx, regLit) in targets.sortedByDescending { it.first }) {
            val (reg, literal) = regLit
            val cipher = encryptString(literal)
            m.replaceInstruction(
                idx,
                BuilderInstruction31c(Opcode.CONST_STRING_JUMBO, reg, ImmutableStringReference(cipher))
            )
            m.addInstruction(
                idx + 1,
                BuilderInstruction35c(Opcode.INVOKE_STATIC, 1, reg, 0, 0, 0, 0, decryptRef)
            )
            m.addInstruction(idx + 2, BuilderInstruction11x(Opcode.MOVE_RESULT_OBJECT, reg))
            enc++
        }
        return enc to skip
    }

    /** AES-256/ECB/PKCS5 + Base64 (sin saltos de línea), espejo de `dexrt.S.d`. */
    fun encryptString(plain: String): String {
        val cipher = Cipher.getInstance("AES/ECB/PKCS5Padding")
        cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(KEY, "AES"))
        return Base64.getEncoder().encodeToString(cipher.doFinal(plain.toByteArray(Charsets.UTF_8)))
    }

    /** Carga la clase runtime `dexrt.S` desde el DEX embebido `stringrt.dex`. */
    private fun loadRuntimeClass(opcodes: Opcodes): ClassDef {
        val bytes = javaClass.getResourceAsStream("/stringrt.dex")
            ?.use { it.readBytes() }
            ?: error("No se encontró el runtime DEX embebido /stringrt.dex")
        val rt = DexBackedDexFile(opcodes, bytes)
        val cls = rt.classes.firstOrNull { it.type == RUNTIME_TYPE }
            ?: error("El runtime DEX no contiene $RUNTIME_TYPE")
        return ImmutableClassDef.of(cls)
    }
}
