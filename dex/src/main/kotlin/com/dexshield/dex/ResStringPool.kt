package com.dexshield.dex

import java.io.ByteArrayOutputStream

/**
 * Utilidad para el chunk `ResStringPool` (type 0x0001) común a AXML y ARSC:
 * lo parsea y lo reconstruye con cadenas sustituidas.
 *
 * Formato: header (type u16, headerSize u16, size u32) + stringCount u32 +
 * styleCount u32 + flags u32 + stringsStart u32 + stylesStart u32 + offsets +
 * datos. Flag UTF8 = 0x100. Solo se reconstruyen pools sin estilos.
 */
object ResStringPool {

    const val TYPE = 0x0001
    private const val FLAG_UTF8 = 1 shl 8

    class Pool(
        val strings: List<String>,
        val isUtf8: Boolean,
        /** Tamaño total del chunk en bytes. */
        val size: Int,
        val styleCount: Int
    )

    /** Parsea el chunk de string pool que comienza en [at]. */
    fun parse(bytes: ByteArray, at: Int): Pool {
        val b = LE(bytes)
        require(b.u16(at) == TYPE) { "No es un ResStringPool en $at" }
        val size = b.u32(at + 4)
        val stringCount = b.u32(at + 8)
        val styleCount = b.u32(at + 12)
        val flags = b.u32(at + 16)
        val stringsStart = b.u32(at + 20)
        val utf8 = flags and FLAG_UTF8 != 0
        val strings = ArrayList<String>(stringCount)
        val offsetsBase = at + 28
        val dataBase = at + stringsStart
        for (i in 0 until stringCount) {
            val off = b.u32(offsetsBase + i * 4)
            strings.add(readString(b, dataBase + off, utf8))
        }
        return Pool(strings, utf8, size, styleCount)
    }

    /** Reconstruye un chunk de string pool (sin estilos) con [strings]. */
    fun build(strings: List<String>, isUtf8: Boolean): ByteArray {
        val data = ByteArrayOutputStream()
        val offsets = IntArray(strings.size)
        for (i in strings.indices) {
            offsets[i] = data.size()
            encodeString(data, strings[i], isUtf8)
        }
        var stringData = data.toByteArray()
        val stringsStart = 28 + strings.size * 4
        var chunkSize = stringsStart + stringData.size
        val pad = (4 - (chunkSize % 4)) % 4
        if (pad != 0) stringData += ByteArray(pad)
        chunkSize = stringsStart + stringData.size

        val out = ByteArrayOutputStream()
        val w = Out(out)
        w.u16(TYPE); w.u16(28); w.u32(chunkSize)
        w.u32(strings.size); w.u32(0)              // stringCount, styleCount
        w.u32(if (isUtf8) FLAG_UTF8 else 0)        // flags
        w.u32(stringsStart); w.u32(0)              // stringsStart, stylesStart
        for (o in offsets) w.u32(o)
        out.write(stringData)
        return out.toByteArray()
    }

    // ---- decodificación ----
    private fun readString(b: LE, at: Int, utf8: Boolean): String {
        var p = at
        return if (utf8) {
            val (_, p1) = decLen8(b, p); p = p1
            val (byteLen, p2) = decLen8(b, p); p = p2
            String(b.bytes, p, byteLen, Charsets.UTF_8)
        } else {
            val (charLen, p1) = decLen16(b, p); p = p1
            String(b.bytes, p, charLen * 2, Charsets.UTF_16LE)
        }
    }

    private fun decLen8(b: LE, p: Int): Pair<Int, Int> {
        val b0 = b.u8(p)
        return if (b0 and 0x80 != 0) (((b0 and 0x7F) shl 8) or b.u8(p + 1)) to (p + 2) else b0 to (p + 1)
    }

    private fun decLen16(b: LE, p: Int): Pair<Int, Int> {
        val w0 = b.u16(p)
        return if (w0 and 0x8000 != 0) (((w0 and 0x7FFF) shl 16) or b.u16(p + 2)) to (p + 4) else w0 to (p + 2)
    }

    // ---- codificación ----
    private fun encodeString(out: ByteArrayOutputStream, s: String, utf8: Boolean) {
        if (utf8) {
            val bytes = s.toByteArray(Charsets.UTF_8)
            encLen8(out, s.length); encLen8(out, bytes.size)
            out.write(bytes); out.write(0)
        } else {
            val bytes = s.toByteArray(Charsets.UTF_16LE)
            encLen16(out, s.length)
            out.write(bytes); out.write(0); out.write(0)
        }
    }

    private fun encLen8(out: ByteArrayOutputStream, len: Int) {
        if (len > 0x7F) { out.write(((len shr 8) and 0x7F) or 0x80); out.write(len and 0xFF) } else out.write(len)
    }

    private fun encLen16(out: ByteArrayOutputStream, len: Int) {
        if (len > 0x7FFF) {
            out.write(((len shr 16) and 0x7F) or 0x80); out.write((len shr 24) and 0xFF)
            out.write(len and 0xFF); out.write((len shr 8) and 0xFF)
        } else { out.write(len and 0xFF); out.write((len shr 8) and 0xFF) }
    }

    class LE(val bytes: ByteArray) {
        fun u8(p: Int) = bytes[p].toInt() and 0xFF
        fun u16(p: Int) = u8(p) or (u8(p + 1) shl 8)
        fun u32(p: Int) = u8(p) or (u8(p + 1) shl 8) or (u8(p + 2) shl 16) or (u8(p + 3) shl 24)
    }

    class Out(val s: ByteArrayOutputStream) {
        fun u16(v: Int) { s.write(v and 0xFF); s.write((v shr 8) and 0xFF) }
        fun u32(v: Int) { s.write(v and 0xFF); s.write((v shr 8) and 0xFF); s.write((v shr 16) and 0xFF); s.write((v shr 24) and 0xFF) }
    }
}
