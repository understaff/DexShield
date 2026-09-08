package com.dexshield.dex

import org.jf.dexlib2.Opcodes
import org.jf.dexlib2.dexbacked.DexBackedDexFile
import org.jf.dexlib2.iface.ClassDef
import org.jf.dexlib2.iface.reference.MethodReference
import org.jf.dexlib2.immutable.ImmutableClassDef
import org.jf.dexlib2.immutable.ImmutableDexFile
import org.jf.dexlib2.immutable.reference.ImmutableMethodReference
import org.jf.dexlib2.rewriter.DexRewriter
import org.jf.dexlib2.rewriter.Rewriter
import org.jf.dexlib2.rewriter.RewriterModule
import org.jf.dexlib2.rewriter.Rewriters
import org.jf.dexlib2.writer.io.MemoryDataStore
import org.jf.dexlib2.writer.pool.DexPool

/**
 * Inyecta el runtime `com.dexshield.runtime.NativeLoader` (dex embebido) y reescribe
 * las llamadas `System.loadLibrary(String)` -> `NativeLoader.load(String)` a nivel
 * DEX, para que las librerías nativas cifradas se carguen descifrando desde assets.
 * El seed de la clave se hornea parcheando el marcador de 8 bytes del runtime (la
 * clave nunca viaja en claro); coincide con [NativeCipher.deriveKey].
 */
object NativeLoaderInjector {

    private const val LOADER = "Lcom/dexshield/runtime/NativeLoader;"
    private val SEED_MARKER = "DXSHNAT0".toByteArray(Charsets.US_ASCII)

    /** 8 bytes little-endian del seed (igual que NativeCipher). */
    private fun seedBytes(seed: Long) = ByteArray(8) { ((seed ushr (it * 8)) and 0xFF).toByte() }

    /** Reescribe loadLibrary y, si [addLoader], añade la clase NativeLoader. */
    fun process(appDex: ByteArray, seed: Long, addLoader: Boolean): ByteArray {
        val opcodes = Opcodes.getDefault()
        val dex = DexBackedDexFile(opcodes, appDex)

        // Reescritor: System.loadLibrary(String)V -> NativeLoader.load(String)V.
        val rewriter = DexRewriter(object : RewriterModule() {
            override fun getMethodReferenceRewriter(rewriters: Rewriters): Rewriter<MethodReference> =
                Rewriter { m ->
                    if (m.definingClass == "Ljava/lang/System;" && m.name == "loadLibrary" &&
                        m.parameterTypes.size == 1 && m.parameterTypes[0].toString() == "Ljava/lang/String;")
                        ImmutableMethodReference(LOADER, "load", listOf("Ljava/lang/String;"), "V")
                    else ImmutableMethodReference.of(m)
                }
        })
        val rewritten = rewriter.dexFileRewriter.rewrite(dex)

        val classes = ArrayList<ClassDef>(rewritten.classes)
        if (addLoader && classes.none { it.type == LOADER }) classes.add(loaderClass(opcodes, seed))

        val store = MemoryDataStore()
        DexWriter.writeTo(store, ImmutableDexFile(opcodes, classes), "encrypt-natives (NativeLoader)")
        return store.data
    }

    /** Carga NativeLoader desde el dex embebido, parcheando el seed en su marcador. */
    private fun loaderClass(opcodes: Opcodes, seed: Long): ClassDef {
        val bytes = javaClass.getResourceAsStream("/nativeloader.dex")?.use { it.readBytes() }
            ?: error("No se encontró /nativeloader.dex embebido")
        val at = indexOfSub(bytes, SEED_MARKER)
        require(at >= 0) { "No se localizó el marcador de seed en nativeloader.dex" }
        System.arraycopy(seedBytes(seed), 0, bytes, at, 8) // mismo tamaño: offsets estables
        val rt = DexBackedDexFile(opcodes, bytes)
        val cls = rt.classes.firstOrNull { it.type == LOADER } ?: error("nativeloader.dex sin $LOADER")
        return ImmutableClassDef.of(cls)
    }

    private fun indexOfSub(hay: ByteArray, needle: ByteArray): Int {
        outer@ for (i in 0..hay.size - needle.size) {
            for (j in needle.indices) if (hay[i + j] != needle[j]) continue@outer
            return i
        }
        return -1
    }
}
