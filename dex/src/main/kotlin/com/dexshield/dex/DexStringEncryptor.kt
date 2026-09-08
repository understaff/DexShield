package com.dexshield.dex

import org.jf.dexlib2.Opcode
import org.jf.dexlib2.Opcodes
import org.jf.dexlib2.builder.MutableMethodImplementation
import org.jf.dexlib2.AccessFlags
import org.jf.dexlib2.builder.instruction.BuilderInstruction10x
import org.jf.dexlib2.builder.instruction.BuilderInstruction11x
import org.jf.dexlib2.builder.instruction.BuilderInstruction21c
import org.jf.dexlib2.builder.instruction.BuilderInstruction31c
import org.jf.dexlib2.builder.instruction.BuilderInstruction35c
import org.jf.dexlib2.dexbacked.DexBackedDexFile
import org.jf.dexlib2.iface.ClassDef
import org.jf.dexlib2.iface.Field
import org.jf.dexlib2.iface.instruction.OneRegisterInstruction
import org.jf.dexlib2.iface.instruction.ReferenceInstruction
import org.jf.dexlib2.iface.reference.StringReference
import org.jf.dexlib2.iface.value.StringEncodedValue
import org.jf.dexlib2.immutable.ImmutableClassDef
import org.jf.dexlib2.immutable.ImmutableDexFile
import org.jf.dexlib2.immutable.ImmutableField
import org.jf.dexlib2.immutable.ImmutableMethod
import org.jf.dexlib2.immutable.reference.ImmutableFieldReference
import org.jf.dexlib2.immutable.reference.ImmutableMethodReference
import org.jf.dexlib2.immutable.reference.ImmutableStringReference
import org.jf.dexlib2.rewriter.DexRewriter
import org.jf.dexlib2.rewriter.Rewriter
import org.jf.dexlib2.rewriter.RewriterModule
import org.jf.dexlib2.rewriter.Rewriters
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

    /** Etiqueta de derivación; debe coincidir con la del runtime `dexrt.S`. */
    private val KEY_TAG = "dexshield-dex-string-key".toByteArray(Charsets.US_ASCII)

    /**
     * Marcador de 8 bytes del **seed** horneado en el runtime `stringrt.dex`
     * (`byte[] seed = "DXSHSEED"`). `loadRuntimeClass` lo reemplaza por los 8
     * bytes del seed de build. La clave AES **no** vive en el DEX: el runtime la
     * deriva de estos 8 bytes en `<clinit>`.
     */
    private val DEFAULT_SEED = "DXSHSEED".toByteArray(Charsets.US_ASCII)

    /** Clave que el runtime sin parchear (marcador por defecto) computa. */
    private val DEFAULT_KEY = deriveKeyFromBytes(DEFAULT_SEED)

    /** 8 bytes little-endian de [seed]. */
    private fun seedBytes(seed: Long): ByteArray =
        ByteArray(8) { ((seed ushr (it * 8)) and 0xFF).toByte() }

    /** `SHA-256(seedBytes || KEY_TAG)` — espejo exacto de `dexrt.S.<clinit>`. */
    private fun deriveKeyFromBytes(seed: ByteArray): ByteArray {
        val md = java.security.MessageDigest.getInstance("SHA-256")
        md.update(seed)
        md.update(KEY_TAG)
        return md.digest() // 32 bytes = AES-256
    }

    /**
     * Clave AES-256 derivada del [seed] de build:
     * `SHA-256(seed_le_8bytes || "dexshield-dex-string-key")`. Con seed aleatorio
     * por build la clave difiere en cada build; con seed fijo es reproducible.
     * La clave nunca se escribe en el DEX — solo el seed de 8 bytes, y el runtime
     * la deriva en carga.
     */
    fun deriveKey(seed: Long): ByteArray = deriveKeyFromBytes(seedBytes(seed))

    /** Resultado de la encriptación DEX. */
    data class Result(val dexBytes: ByteArray, val encrypted: Int, val skipped: Int)

    /**
     * Deriva un nombre de clase/método para el runtime, único por build (a
     * partir de [aesKey], que ya depende del seed). Elimina la firma fija
     * `Ldexrt/S;->d` que, siendo idéntica en todas las apps, es un punto único
     * para localizar y *hookear* (Frida) el descifrador. Devuelve
     * `(typeDescriptor, methodName)`, p.ej. `("Lo/qzabff;", "a")`.
     */
    private fun deriveRuntimeNames(aesKey: ByteArray): Pair<String, String> {
        val md = java.security.MessageDigest.getInstance("SHA-256")
        md.update(aesKey); md.update("runtime-name".toByteArray(Charsets.US_ASCII))
        val h = md.digest()
        val al = "abcdefghijklmnopqrstuvwxyz"
        fun ch(i: Int) = al[(h[i].toInt() and 0xFF) % al.length]
        val pkg = StringBuilder("L")
        pkg.append(ch(0)).append('/')
        repeat(6) { pkg.append(ch(it + 1)) }
        pkg.append(';')
        val method = "${ch(7)}${ch(8)}"
        return pkg.toString() to method
    }

    /**
     * Encripta las cadenas del [input]. Si [onlyMethods] no es nulo, solo
     * cifra los `const-string` de esos métodos (`clase->nombre(proto)ret`) —
     * ofuscación dirigida cost-aware. Con nulo, cifra todo.
     */
    fun encrypt(
        input: ByteArray,
        apiLevel: Int? = null,
        onlyMethods: Set<String>? = null,
        seed: Long? = null
    ): Result {
        // El seed de 8 bytes se hornea en el runtime; la clave AES se deriva de
        // él (aquí para cifrar, y en `dexrt.S.<clinit>` para descifrar) y nunca
        // se escribe en el DEX.
        val seedBytes = if (seed != null) seedBytes(seed) else DEFAULT_SEED
        val aesKey = deriveKeyFromBytes(seedBytes)
        val opcodes = if (apiLevel != null) Opcodes.forApi(apiLevel) else Opcodes.getDefault()
        val dex = DexBackedDexFile(opcodes, input)

        // Nombre del runtime, diversificado por build; referencia de descifrado.
        val (runtimeType, runtimeMethod) = deriveRuntimeNames(aesKey)
        val decryptRef = ImmutableMethodReference(
            runtimeType, runtimeMethod, listOf(STRING_DESC), STRING_DESC
        )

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
                val (enc, skip) = rewriteMethod(mutable, aesKey, decryptRef)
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

            // Campos `static final String` con valor por defecto: D8 deja el
            // plaintext en el array de `static_values` (recuperable con `strings`
            // aunque el uso inlineado en código ya esté cifrado). Se les quita el
            // valor por defecto y se reasignan cifrados en <clinit>.
            val staticStrings = cls.fields.filter {
                val iv = it.initialValue
                it.accessFlags and AccessFlags.STATIC.value != 0 &&
                    iv is StringEncodedValue && iv.value.isNotEmpty()
            }.map { it.name to (it.initialValue as StringEncodedValue).value }

            val newFields: Iterable<Field> = if (staticStrings.isEmpty()) cls.fields else {
                val moved = staticStrings.map { it.first }.toSet()
                cls.fields.map { f ->
                    if (f.name in moved) ImmutableField(
                        f.definingClass, f.name, f.type, f.accessFlags,
                        null, f.annotations, f.hiddenApiRestrictions
                    ) else ImmutableField.of(f)
                }
            }
            if (staticStrings.isNotEmpty()) {
                mergeStaticStringInit(cls.type, newMethods, staticStrings, aesKey, decryptRef)
                encrypted += staticStrings.size
            }

            outClasses.add(
                ImmutableClassDef(
                    cls.type, cls.accessFlags, cls.superclass, cls.interfaces,
                    cls.sourceFile, cls.annotations, newFields, newMethods
                )
            )
        }

        // Inyecta el runtime de descifrado si aún no está, con nombre
        // diversificado por build y el seed de este build horneado (la clave se
        // deriva en runtime, no se hornea).
        if (outClasses.none { it.type == runtimeType }) {
            outClasses.add(loadRuntimeClass(opcodes, seedBytes, runtimeType, runtimeMethod))
        }

        val store = MemoryDataStore()
        DexWriter.writeTo(store, ImmutableDexFile(opcodes, outClasses), "encrypt-strings")
        return Result(store.data, encrypted, skipped)
    }

    /**
     * Reescribe in situ las instrucciones `const-string(/jumbo)` de [m].
     * Procesa de atrás hacia adelante para que las inserciones no invaliden los
     * índices pendientes.
     */
    private fun rewriteMethod(
        m: MutableMethodImplementation,
        aesKey: ByteArray,
        decryptRef: ImmutableMethodReference
    ): Pair<Int, Int> {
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
            val cipher = encryptString(literal, aesKey)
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

    /**
     * Reasigna en `<clinit>` los [staticStrings] (`name` → `plaintext`) de la
     * clase [classType] con su valor **cifrado**, descifrado en runtime vía
     * `dexrt.S->d`. Fusiona con el `<clinit>` existente (prepend) o crea uno
     * nuevo. Usa el registro `v0`. Muta [methods] in situ.
     */
    private fun mergeStaticStringInit(
        classType: String,
        methods: MutableList<ImmutableMethod>,
        staticStrings: List<Pair<String, String>>,
        aesKey: ByteArray,
        decryptRef: ImmutableMethodReference
    ) {
        val existingIdx = methods.indexOfFirst { it.name == "<clinit>" }
        val base: MutableMethodImplementation =
            if (existingIdx >= 0) {
                val cur = methods[existingIdx].implementation
                if (cur != null && cur.registerCount >= 1) MutableMethodImplementation(cur)
                else MutableMethodImplementation(1)
            } else MutableMethodImplementation(1)

        // Prepend, en orden, las asignaciones cifradas (índices crecientes).
        var at = 0
        for ((name, plain) in staticStrings) {
            val fieldRef = ImmutableFieldReference(classType, name, STRING_DESC)
            base.addInstruction(at++, BuilderInstruction31c(
                Opcode.CONST_STRING_JUMBO, 0, ImmutableStringReference(encryptString(plain, aesKey))))
            base.addInstruction(at++, BuilderInstruction35c(
                Opcode.INVOKE_STATIC, 1, 0, 0, 0, 0, 0, decryptRef))
            base.addInstruction(at++, BuilderInstruction11x(Opcode.MOVE_RESULT_OBJECT, 0))
            base.addInstruction(at++, BuilderInstruction21c(Opcode.SPUT_OBJECT, 0, fieldRef))
        }

        // <clinit> nuevo: cerrar con return-void (el existente ya lo trae).
        if (existingIdx < 0) base.addInstruction(BuilderInstruction10x(Opcode.RETURN_VOID))

        val clinit = ImmutableMethod(
            classType, "<clinit>", emptyList(), "V",
            AccessFlags.STATIC.value or AccessFlags.CONSTRUCTOR.value,
            null, null, base
        )
        if (existingIdx >= 0) methods[existingIdx] = clinit else methods.add(clinit)
    }

    /** AES-256/ECB/PKCS5 + Base64 (sin saltos de línea), espejo de `dexrt.S.d`. */
    fun encryptString(plain: String, aesKey: ByteArray = DEFAULT_KEY): String {
        val cipher = Cipher.getInstance("AES/ECB/PKCS5Padding")
        cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(aesKey, "AES"))
        return Base64.getEncoder().encodeToString(cipher.doFinal(plain.toByteArray(Charsets.UTF_8)))
    }

    /**
     * Carga la clase runtime `dexrt.S` desde el DEX embebido `stringrt.dex`,
     * horneando [aesKey] en lugar de la clave por defecto. La clave viaja en el
     * DEX del runtime como 32 bytes ASCII contiguos (el array `K`); se parchean
     * in situ antes de parsear (mismo tamaño ⇒ offsets estables; dexlib2 no
     * valida el checksum al leer, y `DexPool` recalcula todo al reescribir).
     */
    private fun loadRuntimeClass(
        opcodes: Opcodes,
        seed: ByteArray = DEFAULT_SEED,
        runtimeType: String = RUNTIME_TYPE,
        runtimeMethod: String = RUNTIME_METHOD
    ): ClassDef {
        require(seed.size == 8) { "El seed debe ser de 8 bytes, no ${seed.size}" }
        val bytes = javaClass.getResourceAsStream("/stringrt.dex")
            ?.use { it.readBytes() }
            ?: error("No se encontró el runtime DEX embebido /stringrt.dex")
        if (!seed.contentEquals(DEFAULT_SEED)) {
            val at = indexOfSub(bytes, DEFAULT_SEED)
            require(at >= 0) { "No se localizó el marcador de seed en stringrt.dex para parchear" }
            System.arraycopy(seed, 0, bytes, at, seed.size)
        }
        var rt: org.jf.dexlib2.iface.DexFile = DexBackedDexFile(opcodes, bytes)
        // Renombra la clase/método del runtime (dexrt.S->d) por los nombres
        // diversificados de este build, reescribiendo todas las referencias
        // internas (K, invoke) de forma consistente.
        if (runtimeType != RUNTIME_TYPE || runtimeMethod != RUNTIME_METHOD) {
            val rewriter = DexRewriter(object : RewriterModule() {
                override fun getTypeRewriter(rewriters: Rewriters): Rewriter<String> =
                    Rewriter { t -> if (t == RUNTIME_TYPE) runtimeType else t }
                override fun getMethodReferenceRewriter(rewriters: Rewriters):
                    Rewriter<org.jf.dexlib2.iface.reference.MethodReference> = Rewriter { m ->
                    // Renombra el definingClass de TODOS los métodos del runtime
                    // (incluidos <clinit>/<init>), no solo `d`; si no, sus métodos
                    // quedarían con definingClass = viejo tipo mientras la clase se
                    // renombra -> "Mismatched defining class for class_data_item".
                    if (m.definingClass == RUNTIME_TYPE) {
                        val nm = if (m.name == RUNTIME_METHOD) runtimeMethod else m.name
                        ImmutableMethodReference(runtimeType, nm, m.parameterTypes, m.returnType)
                    } else org.jf.dexlib2.immutable.reference.ImmutableMethodReference.of(m)
                }
            })
            rt = rewriter.dexFileRewriter.rewrite(rt)
        }
        val cls = rt.classes.firstOrNull { it.type == runtimeType }
            ?: error("El runtime DEX no contiene $runtimeType")
        return ImmutableClassDef.of(cls)
    }

    /** Primer índice de [needle] en [hay], o -1. */
    private fun indexOfSub(hay: ByteArray, needle: ByteArray): Int {
        if (needle.isEmpty() || needle.size > hay.size) return -1
        outer@ for (i in 0..hay.size - needle.size) {
            for (j in needle.indices) if (hay[i + j] != needle[j]) continue@outer
            return i
        }
        return -1
    }
}
