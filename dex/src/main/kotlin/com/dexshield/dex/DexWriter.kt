package com.dexshield.dex

import org.jf.dexlib2.iface.DexFile
import org.jf.dexlib2.writer.io.MemoryDataStore
import org.jf.dexlib2.writer.pool.DexPool

/** El DEX resultante superó el límite de 64K referencias al re-emitirse en un solo DEX. */
class DexTooLargeException(message: String, cause: Throwable? = null) : RuntimeException(message, cause)

/**
 * Escritura de un DEX con un mensaje claro cuando se topa el límite de 64K
 * referencias (`method_ids`/`field_ids`/`type_ids` ≤ 65536). El backend DEX
 * re-emite en un solo `classes.dex`; añadir referencias (p. ej. el runtime de
 * descifrado de cadenas o el `NativeLoader`) puede empujar una app grande sobre
 * ese límite. dexlib2 lo reporta como "Unsigned short value out of range".
 */
object DexWriter {

    fun writeTo(store: MemoryDataStore, dex: DexFile, context: String) {
        try {
            DexPool.writeTo(store, dex)
        } catch (e: Exception) {
            val m = e.message ?: ""
            if (m.contains("Unsigned short value out of range") || m.contains("65535") || m.contains("65536")) {
                throw DexTooLargeException(
                    "$context: el DEX supera el límite de 64K referencias al re-emitir en un solo " +
                        "classes.dex. El backend DEX aún no divide multidex. Alternativas: aplicar la " +
                        "protección con el plugin JVM (com.dexshield.android), que opera antes de D8/R8 " +
                        "y respeta el multidex; o reducir el alcance con keeps. Detalle: $m",
                    e
                )
            }
            throw e
        }
    }
}
