package com.dexshield.dex

import org.jf.dexlib2.Opcodes
import org.jf.dexlib2.dexbacked.DexBackedDexFile
import org.jf.dexlib2.immutable.ImmutableMethodImplementation
import org.jf.dexlib2.rewriter.DexRewriter
import org.jf.dexlib2.rewriter.Rewriter
import org.jf.dexlib2.rewriter.RewriterModule
import org.jf.dexlib2.rewriter.Rewriters
import org.jf.dexlib2.writer.io.MemoryDataStore
import org.jf.dexlib2.writer.pool.DexPool

/**
 * Mutación de bytecode Dalvik sobre el DEX **final** (post-D8/R8), apoyada en
 * dexlib2 (lee/escribe DEX real). Complementa al parser autocontenido
 * [DexFile], que solo lee para análisis.
 *
 * Primera transformación: [stripDebugInfo], que elimina la información de
 * depuración (números de línea, nombres de variables locales, prólogo/epílogo)
 * del DEX. Es una ofuscación segura —no altera el grafo de referencias ni el
 * comportamiento— que dificulta el mapeo de stack traces y el análisis, igual
 * que hace DexGuard al no dejar depuración en release.
 */
object DexMutator {

    /**
     * Devuelve un nuevo DEX igual al de entrada pero sin información de
     * depuración en las implementaciones de método.
     *
     * @param input bytes de un `classes*.dex`.
     * @param apiLevel nivel de API para el set de opcodes (por defecto el más reciente conocido por dexlib2).
     */
    fun stripDebugInfo(input: ByteArray, apiLevel: Int? = null): ByteArray {
        val opcodes = if (apiLevel != null) Opcodes.forApi(apiLevel) else Opcodes.getDefault()
        val dex = DexBackedDexFile(opcodes, input)

        val module = object : RewriterModule() {
            override fun getMethodImplementationRewriter(
                rewriters: Rewriters
            ): Rewriter<org.jf.dexlib2.iface.MethodImplementation> =
                Rewriter { impl ->
                    // Reconstruye la implementación conservando instrucciones y
                    // bloques try, pero descartando los debug items.
                    ImmutableMethodImplementation(
                        impl.registerCount,
                        impl.instructions,
                        impl.tryBlocks,
                        /* debugItems = */ emptyList()
                    )
                }
        }

        val rewritten = DexRewriter(module).dexFileRewriter.rewrite(dex)

        val store = MemoryDataStore()
        DexPool.writeTo(store, rewritten)
        return store.data
    }
}
