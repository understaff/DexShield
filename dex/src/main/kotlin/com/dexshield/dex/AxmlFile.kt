package com.dexshield.dex

import java.io.ByteArrayOutputStream

/**
 * Parser y reescritor del `AndroidManifest.xml` **binario** (formato AXML de
 * Android: header + string pool + chunks XML).
 *
 * El manifest referencia las clases de componentes (activities, services,
 * receivers, providers, application) por nombre, como cadenas del *string
 * pool*. Reescribir esas cadenas permite renombrar los componentes de forma
 * consistente con el renombrado a nivel DEX — algo que hasta ahora obligaba a
 * **conservar** esas clases.
 *
 * El resto de chunks (árbol XML) referencian cadenas por **índice**, no por
 * offset, así que basta reconstruir el string pool y concatenar los demás
 * chunks intactos, ajustando los tamaños de cabecera.
 *
 * Soporta pools UTF-8 y UTF-16; no soporta pools con estilos (styleCount>0),
 * que no aparecen en manifests reales.
 */
class AxmlFile private constructor(
    private val original: ByteArray,
    private val poolStart: Int,
    private val poolSize: Int,
    private val isUtf8: Boolean,
    /** Cadenas del pool, en orden de índice. */
    val strings: List<String>,
    /**
     * Bytes originales EXACTOS de cada entrada del pool (prefijos de longitud +
     * datos + terminador). Se reusan verbatim para las cadenas que no cambian, de
     * modo que emojis/caracteres no-ASCII (p. ej. `🔒` en un `android:text`) o
     * cualquier codificación MUTF-8/CESU-8 particular de aapt se conservan bit a
     * bit. Solo las cadenas realmente sustituidas (nombres de clase, ASCII) se
     * re-codifican.
     */
    private val rawSegments: List<ByteArray>,
    /** Valor del atributo `package` del elemento `<manifest>` (o null). */
    val packageName: String?
) {

    companion object {
        private const val TYPE_XML = 0x0003
        private const val TYPE_STRING_POOL = 0x0001
        private const val FLAG_UTF8 = 1 shl 8

        fun parse(bytes: ByteArray): AxmlFile {
            val b = LE(bytes)
            require(b.u16(0) == TYPE_XML) { "No es AXML (magic inválido)" }
            // header de fichero: type u16, headerSize u16, size u32
            val poolStart = b.u16(2) // headerSize del fichero (=8), inicio del 1er chunk
            require(b.u16(poolStart) == TYPE_STRING_POOL) { "Se esperaba string pool en $poolStart" }
            val poolSize = b.u32(poolStart + 4)
            val stringCount = b.u32(poolStart + 8)
            val styleCount = b.u32(poolStart + 12)
            val flags = b.u32(poolStart + 16)
            val stringsStart = b.u32(poolStart + 20)
            require(styleCount == 0) { "Pools con estilos no soportados (styleCount=$styleCount)" }
            val utf8 = flags and FLAG_UTF8 != 0

            val strings = ArrayList<String>(stringCount)
            val rawSegments = ArrayList<ByteArray>(stringCount)
            val offsetsBase = poolStart + 28
            val dataBase = poolStart + stringsStart
            for (i in 0 until stringCount) {
                val off = b.u32(offsetsBase + i * 4)
                val (s, consumed) = readStringRaw(b, dataBase + off, utf8)
                strings.add(s)
                rawSegments.add(bytes.copyOfRange(dataBase + off, dataBase + off + consumed))
            }
            val pkg = findManifestPackage(b, poolStart + poolSize, strings)
            return AxmlFile(bytes, poolStart, poolSize, utf8, strings, rawSegments, pkg)
        }

        /**
         * Recorre los chunks XML tras el string pool buscando el primer
         * START_ELEMENT `manifest` y devuelve el valor de su atributo `package`.
         */
        private fun findManifestPackage(b: LE, from: Int, strings: List<String>): String? {
            var p = from
            val total = b.bytes.size
            while (p + 8 <= total) {
                val type = b.u16(p)
                val size = b.u32(p + 4)
                if (size <= 0) break
                if (type == 0x0102) { // RES_XML_START_ELEMENT_TYPE
                    val nameIdx = b.u32(p + 20)
                    if (nameIdx in strings.indices && strings[nameIdx] == "manifest") {
                        val attrCount = b.u16(p + 28)
                        var ap = p + 36 // inicio de atributos (header 8 + 28 de campos del start-element)
                        for (i in 0 until attrCount) {
                            val attrNameIdx = b.u32(ap + 4)
                            val rawValueIdx = b.u32(ap + 8)
                            if (attrNameIdx in strings.indices && strings[attrNameIdx] == "package" &&
                                rawValueIdx in strings.indices
                            ) return strings[rawValueIdx]
                            ap += 20 // cada atributo mide 20 bytes
                        }
                        return null
                    }
                }
                p += size
            }
            return null
        }

        /** Lee una entrada del pool y devuelve (cadena, nº de bytes consumidos incl. terminador). */
        private fun readStringRaw(b: LE, at: Int, utf8: Boolean): Pair<String, Int> {
            var p = at
            return if (utf8) {
                // len UTF-16 (1-2 bytes), len bytes (1-2 bytes), datos, 0x00
                val (_, p1) = decodeLen8(b, p); p = p1
                val (byteLen, p2) = decodeLen8(b, p); p = p2
                val s = String(b.bytes, p, byteLen, Charsets.UTF_8)
                s to (p + byteLen + 1 - at) // +1: terminador 0x00
            } else {
                val (charLen, p1) = decodeLen16(b, p); p = p1
                val s = String(b.bytes, p, charLen * 2, Charsets.UTF_16LE)
                s to (p + charLen * 2 + 2 - at) // +2: terminador 0x0000
            }
        }

        // Longitud UTF-8: 1 byte si <0x80, si no 2 bytes ((b0&0x7f)<<8 | b1).
        private fun decodeLen8(b: LE, p: Int): Pair<Int, Int> {
            val b0 = b.u8(p)
            return if (b0 and 0x80 != 0) (((b0 and 0x7F) shl 8) or b.u8(p + 1)) to (p + 2)
            else b0 to (p + 1)
        }

        // Longitud UTF-16: 1 u16 si <0x8000, si no 2 u16.
        private fun decodeLen16(b: LE, p: Int): Pair<Int, Int> {
            val w0 = b.u16(p)
            return if (w0 and 0x8000 != 0) (((w0 and 0x7FFF) shl 16) or b.u16(p + 2)) to (p + 4)
            else w0 to (p + 2)
        }
    }

    /**
     * Devuelve un AXML nuevo con las cadenas reemplazadas según [map]
     * (coincidencia exacta). Reconstruye el string pool y conserva los demás
     * chunks; ajusta tamaños de cabecera.
     */
    fun rewriteStrings(map: Map<String, String>): ByteArray {
        if (map.isEmpty()) return original.copyOf()
        val newStrings = strings.map { map[it] ?: it }

        // --- datos de cadenas + offsets ---
        val data = ByteArrayOutputStream()
        val offsets = IntArray(newStrings.size)
        for (i in newStrings.indices) {
            offsets[i] = data.size()
            // Sin cambio -> bytes originales verbatim (preserva emoji/no-ASCII y la
            // codificación exacta de aapt). Con cambio -> re-codifica (ASCII, seguro).
            if (newStrings[i] == strings[i]) data.write(rawSegments[i])
            else encodeString(data, newStrings[i], isUtf8)
        }
        var stringData = data.toByteArray()
        // padding a múltiplo de 4 del chunk completo
        val stringsStart = 28 + newStrings.size * 4
        var chunkSize = stringsStart + stringData.size
        val pad = (4 - (chunkSize % 4)) % 4
        if (pad != 0) stringData += ByteArray(pad)
        chunkSize = stringsStart + stringData.size

        // --- nuevo chunk de string pool ---
        val pool = ByteArrayOutputStream()
        val w = Out(pool)
        w.u16(TYPE_STRING_POOL); w.u16(28); w.u32(chunkSize)
        w.u32(newStrings.size); w.u32(0)                       // stringCount, styleCount
        w.u32(if (isUtf8) FLAG_UTF8 else 0)                    // flags
        w.u32(stringsStart); w.u32(0)                          // stringsStart, stylesStart
        for (o in offsets) w.u32(o)
        pool.write(stringData)
        val poolBytes = pool.toByteArray()

        // --- reensamblar fichero: header + nuevo pool + resto de chunks ---
        val restStart = poolStart + poolSize
        val rest = original.copyOfRange(restStart, original.size)
        val out = ByteArrayOutputStream()
        val ho = Out(out)
        ho.u16(TYPE_XML); ho.u16(poolStart)                    // type, headerSize (=8)
        val totalSize = poolStart + poolBytes.size + rest.size
        ho.u32(totalSize)
        // el header de fichero original puede tener más bytes hasta poolStart
        if (poolStart > 8) out.write(original, 8, poolStart - 8)
        out.write(poolBytes)
        out.write(rest)
        return out.toByteArray()
    }

    private fun encodeString(out: ByteArrayOutputStream, s: String, utf8: Boolean) {
        if (utf8) {
            val bytes = s.toByteArray(Charsets.UTF_8)
            encodeLen8(out, s.length)        // nº de unidades UTF-16 (aprox: length)
            encodeLen8(out, bytes.size)
            out.write(bytes)
            out.write(0)
        } else {
            val bytes = s.toByteArray(Charsets.UTF_16LE)
            encodeLen16(out, s.length)
            out.write(bytes)
            out.write(0); out.write(0)
        }
    }

    private fun encodeLen8(out: ByteArrayOutputStream, len: Int) {
        if (len > 0x7F) { out.write(((len shr 8) and 0x7F) or 0x80); out.write(len and 0xFF) }
        else out.write(len)
    }

    private fun encodeLen16(out: ByteArrayOutputStream, len: Int) {
        if (len > 0x7FFF) {
            out.write(((len shr 16) and 0x7F) or 0x80); out.write((len shr 24) and 0xFF)
            out.write(len and 0xFF); out.write((len shr 8) and 0xFF)
        } else {
            out.write(len and 0xFF); out.write((len shr 8) and 0xFF)
        }
    }

    /** Lector little-endian sobre el buffer. */
    private class LE(val bytes: ByteArray) {
        fun u8(p: Int) = bytes[p].toInt() and 0xFF
        fun u16(p: Int) = u8(p) or (u8(p + 1) shl 8)
        fun u32(p: Int) = u8(p) or (u8(p + 1) shl 8) or (u8(p + 2) shl 16) or (u8(p + 3) shl 24)
    }

    /** Escritor little-endian. */
    private class Out(val s: ByteArrayOutputStream) {
        fun u16(v: Int) { s.write(v and 0xFF); s.write((v shr 8) and 0xFF) }
        fun u32(v: Int) { s.write(v and 0xFF); s.write((v shr 8) and 0xFF); s.write((v shr 16) and 0xFF); s.write((v shr 24) and 0xFF) }
    }
}
