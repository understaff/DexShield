package com.dexshield.dex

import java.io.ByteArrayOutputStream

/**
 * Parser/reescritor de `resources.arsc` (tabla de recursos de Android).
 *
 * Ofuscación de recursos: renombra los **nombres de entrada** (el *key string
 * pool* de cada paquete: `app_name`, `welcome_message`, …) a nombres cortos.
 * Es seguro porque los recursos se referencian por **ID numérico**
 * (`0xPPTTEEEE`) desde el código y el XML compilado, y las entradas de tipo
 * citan la clave por **índice** en el pool —no por nombre—, así que renombrar
 * conservando el orden no rompe ninguna referencia.
 *
 * (Excepción: `Resources.getIdentifier(name, …)` por reflexión dejaría de
 * resolver; usar [keep] para preservar esos nombres.)
 *
 * Estructura: RES_TABLE (0x0002) → string pool global de valores → N paquetes
 * (0x0200), cada uno con typeStrings pool + keyStrings pool + chunks de tipos.
 */
object ArscFile {

    private const val TYPE_TABLE = 0x0002
    private const val TYPE_PACKAGE = 0x0200

    /** Nombres de clave (todos los paquetes) de la tabla. */
    fun keyNames(bytes: ByteArray): List<String> {
        val b = ResStringPool.LE(bytes)
        val out = ArrayList<String>()
        forEachPackageKeyPool(b, bytes) { poolStart ->
            out.addAll(ResStringPool.parse(bytes, poolStart).strings)
        }
        return out
    }

    /**
     * Reescribe la tabla renombrando cada nombre de clave con [rename] (recibe
     * el nombre y devuelve el nuevo, o el mismo para conservarlo).
     */
    fun rewriteKeys(bytes: ByteArray, rename: (String) -> String): ByteArray {
        val b = ResStringPool.LE(bytes)
        require(b.u16(0) == TYPE_TABLE) { "No es resources.arsc (magic inválido)" }

        // Localiza los key pools (pueden ser varios, uno por paquete) y sus
        // paquetes contenedores, para ajustar tamaños.
        data class Patch(val poolStart: Int, val oldSize: Int, val newBytes: ByteArray, val pkgStart: Int, val pkgSize: Int)
        val patches = ArrayList<Patch>()

        forEachPackage(b, bytes) { pkgStart, pkgSize ->
            val keyOff = b.u32(pkgStart + 276)  // keyStrings offset // ver layout en forEachPackage
            val poolStart = pkgStart + keyOff
            val pool = ResStringPool.parse(bytes, poolStart)
            val newStrings = pool.strings.map { rename(it) }
            if (newStrings != pool.strings) {
                val newBytes = ResStringPool.build(newStrings, pool.isUtf8)
                patches.add(Patch(poolStart, pool.size, newBytes, pkgStart, pkgSize))
            }
        }
        if (patches.isEmpty()) return bytes.copyOf()

        // Reconstruye de atrás hacia adelante para no invalidar offsets previos.
        var result = bytes
        for (patch in patches.sortedByDescending { it.poolStart }) {
            val delta = patch.newBytes.size - patch.oldSize
            val out = ByteArrayOutputStream()
            out.write(result, 0, patch.poolStart)                                    // antes del pool
            out.write(patch.newBytes)                                                // nuevo pool
            val after = patch.poolStart + patch.oldSize
            out.write(result, after, result.size - after)                            // después del pool
            result = out.toByteArray()
            // ajustar tamaño del chunk de paquete (u32 en pkgStart+4)
            patchU32(result, patch.pkgStart + 4, readU32(result, patch.pkgStart + 4) + delta)
        }
        // ajustar tamaño total de la tabla (u32 en offset 4)
        patchU32(result, 4, result.size)
        return result
    }

    // --- recorrido de chunks ---

    private inline fun forEachPackage(b: ResStringPool.LE, bytes: ByteArray, action: (pkgStart: Int, pkgSize: Int) -> Unit) {
        val tableHeaderSize = b.u16(2)
        // tras el header de tabla: string pool global de valores
        var p = tableHeaderSize
        // saltar el pool global
        if (b.u16(p) == ResStringPool.TYPE) p += b.u32(p + 4)
        // paquetes
        while (p + 8 <= bytes.size) {
            val type = b.u16(p)
            val size = b.u32(p + 4)
            if (size <= 0) break
            if (type == TYPE_PACKAGE) action(p, size)
            p += size
        }
    }

    private inline fun forEachPackageKeyPool(b: ResStringPool.LE, bytes: ByteArray, action: (poolStart: Int) -> Unit) {
        forEachPackage(b, bytes) { pkgStart, _ ->
            // Layout package header: type(2)+headerSize(2)+size(4)+id(4)+name(256)
            // +typeStrings(4)+lastPublicType(4)+keyStrings(4)+...
            val keyOff = b.u32(pkgStart + 276)  // keyStrings offset
            action(pkgStart + keyOff)
        }
    }

    private fun readU32(a: ByteArray, p: Int): Int =
        (a[p].toInt() and 0xFF) or ((a[p + 1].toInt() and 0xFF) shl 8) or
            ((a[p + 2].toInt() and 0xFF) shl 16) or ((a[p + 3].toInt() and 0xFF) shl 24)

    private fun patchU32(a: ByteArray, p: Int, v: Int) {
        a[p] = (v and 0xFF).toByte(); a[p + 1] = ((v shr 8) and 0xFF).toByte()
        a[p + 2] = ((v shr 16) and 0xFF).toByte(); a[p + 3] = ((v shr 24) and 0xFF).toByte()
    }

    /** Renombrado agresivo a nombres cortos (`a`,`b`,…), con [keep] opcional. */
    fun obfuscate(bytes: ByteArray, keep: Set<String> = emptySet()): ByteArray {
        var counter = 0
        val alphabet = "abcdefghijklmnopqrstuvwxyz"
        val map = HashMap<String, String>()
        fun gen(): String {
            var n = counter++
            val sb = StringBuilder()
            do { sb.append(alphabet[n % 26]); n = n / 26 - 1 } while (n >= 0)
            return sb.reverse().toString()
        }
        return rewriteKeys(bytes) { name ->
            if (name in keep) name else map.getOrPut(name) { gen() }
        }
    }
}
