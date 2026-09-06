package com.dexshield.dex

import org.jf.dexlib2.Opcode
import org.jf.dexlib2.Opcodes
import org.jf.dexlib2.builder.MutableMethodImplementation
import org.jf.dexlib2.builder.instruction.BuilderInstruction35c
import org.jf.dexlib2.dexbacked.DexBackedDexFile
import org.jf.dexlib2.iface.ClassDef
import org.jf.dexlib2.immutable.ImmutableClassDef
import org.jf.dexlib2.immutable.ImmutableMethod
import org.jf.dexlib2.immutable.reference.ImmutableMethodReference
import org.jf.dexlib2.writer.io.MemoryDataStore
import org.jf.dexlib2.writer.pool.DexPool

/**
 * Inyecta la llamada al **RASP nativo** en el DEX: inserta
 * `invoke-static {}, Lcom/dexshield/rasp/RaspBoot;->check()V` al inicio de un
 * método objetivo (típicamente `onCreate` de la Activity/Application de
 * entrada), y añade las clases runtime `RaspBoot`/`NativeRasp` desde el DEX
 * embebido `raspboot.dex`.
 *
 * `RaspBoot.check()` carga `libdexshieldrasp.so` y ejecuta los detectores
 * nativos (anti-debug, anti-Frida); el `.so` lo añade [ApkRewriter] a `lib/`.
 * Como es `invoke-static` sin argumentos, no requiere registros libres.
 */
object DexRaspInjector {

    private const val BOOT_TYPE = "Lcom/dexshield/rasp/RaspBoot;"
    private const val NATIVE_TYPE = "Lcom/dexshield/rasp/NativeRasp;"
    private val checkRef = ImmutableMethodReference(BOOT_TYPE, "check", emptyList(), "V")

    data class Result(val dexBytes: ByteArray, val injected: Int)

    /**
     * @param targetClass nombre binario de la clase de entrada (p. ej.
     *   `com.example.pos.MainActivity`); si null, no inyecta la llamada (solo
     *   añade el runtime — útil cuando la llamada se inyecta en otro dex).
     * @param targetMethod método donde insertar la llamada (por defecto `onCreate`).
     */
    fun inject(
        input: ByteArray,
        targetClass: String?,
        targetMethod: String = "onCreate",
        apiLevel: Int? = null
    ): Result {
        val opcodes = if (apiLevel != null) Opcodes.forApi(apiLevel) else Opcodes.getDefault()
        val dex = DexBackedDexFile(opcodes, input)
        val targetType = targetClass?.let { "L" + it.replace('.', '/') + ";" }

        var injected = 0
        val outClasses = ArrayList<ClassDef>()
        for (cls in dex.classes) {
            if (targetType != null && cls.type == targetType) {
                val newMethods = ArrayList<ImmutableMethod>()
                for (m in cls.methods) {
                    val impl = m.implementation
                    if (impl != null && m.name == targetMethod) {
                        val mutable = MutableMethodImplementation(impl)
                        mutable.addInstruction(
                            0,
                            BuilderInstruction35c(Opcode.INVOKE_STATIC, 0, 0, 0, 0, 0, 0, checkRef)
                        )
                        injected++
                        newMethods.add(
                            ImmutableMethod(
                                m.definingClass, m.name, m.parameters, m.returnType,
                                m.accessFlags, m.annotations, m.hiddenApiRestrictions, mutable
                            )
                        )
                    } else {
                        newMethods.add(ImmutableMethod.of(m))
                    }
                }
                outClasses.add(
                    ImmutableClassDef(
                        cls.type, cls.accessFlags, cls.superclass, cls.interfaces,
                        cls.sourceFile, cls.annotations, cls.fields, newMethods
                    )
                )
            } else {
                outClasses.add(cls)
            }
        }

        // Añade el runtime RaspBoot/NativeRasp si no está ya.
        if (outClasses.none { it.type == BOOT_TYPE }) {
            loadRuntimeClasses(opcodes).forEach { rt ->
                if (outClasses.none { it.type == rt.type }) outClasses.add(rt)
            }
        }

        val store = MemoryDataStore()
        DexPool.writeTo(store, org.jf.dexlib2.immutable.ImmutableDexFile(opcodes, outClasses))
        return Result(store.data, injected)
    }

    /** ¿Contiene este dex la clase objetivo? (para elegir en qué dex inyectar). */
    fun containsClass(input: ByteArray, targetClass: String, apiLevel: Int? = null): Boolean {
        val opcodes = if (apiLevel != null) Opcodes.forApi(apiLevel) else Opcodes.getDefault()
        val targetType = "L" + targetClass.replace('.', '/') + ";"
        return DexBackedDexFile(opcodes, input).classes.any { it.type == targetType }
    }

    private val SIG_MARKER = "@@DEXSHIELD_SIG_PLACEHOLDER_".toByteArray(Charsets.US_ASCII)

    /**
     * Hornea el SHA-256 del certificado de firma esperado en el `.so`:
     * localiza el placeholder y escribe `<64 hex><NUL>` al inicio (para que el
     * primer byte deje de ser '@' y la verificación de firma se active).
     */
    fun patchSignature(soBytes: ByteArray, sigHex: String): ByteArray {
        val hex = sigHex.trim().lowercase().replace(":", "")
        require(hex.length == 64 && hex.all { it in "0123456789abcdef" }) {
            "La firma debe ser SHA-256 en hex (64 chars): '$sigHex'"
        }
        val idx = indexOf(soBytes, SIG_MARKER)
        require(idx >= 0) { "No se encontró el placeholder de firma en el .so" }
        val out = soBytes.copyOf()
        val hb = hex.toByteArray(Charsets.US_ASCII)
        System.arraycopy(hb, 0, out, idx, 64)
        out[idx + 64] = 0 // terminador
        return out
    }

    private fun indexOf(haystack: ByteArray, needle: ByteArray): Int {
        outer@ for (i in 0..haystack.size - needle.size) {
            for (j in needle.indices) if (haystack[i + j] != needle[j]) continue@outer
            return i
        }
        return -1
    }

    private fun loadRuntimeClasses(opcodes: Opcodes): List<ClassDef> {
        val bytes = javaClass.getResourceAsStream("/raspboot.dex")?.use { it.readBytes() }
            ?: error("No se encontró el runtime DEX embebido /raspboot.dex")
        return DexBackedDexFile(opcodes, bytes).classes
            .filter { it.type == BOOT_TYPE || it.type == NATIVE_TYPE }
            .map { ImmutableClassDef.of(it) }
    }
}
