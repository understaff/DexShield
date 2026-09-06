package com.dexshield.dex

/**
 * Lector de bajo nivel sobre el buffer de un `.dex`: enteros little-endian,
 * ULEB128 y cadenas MUTF-8. Sin dependencias externas a propósito.
 *
 * El formato DEX está documentado en
 * https://source.android.com/docs/core/runtime/dex-format
 */
internal class DexBytes(val data: ByteArray) {

    var pos: Int = 0

    fun seek(offset: Int) {
        pos = offset
    }

    fun u1(): Int = data[pos++].toInt() and 0xFF

    fun u2(): Int {
        val b0 = u1()
        val b1 = u1()
        return b0 or (b1 shl 8)
    }

    fun u4(): Int {
        val b0 = u1()
        val b1 = u1()
        val b2 = u1()
        val b3 = u1()
        return b0 or (b1 shl 8) or (b2 shl 16) or (b3 shl 24)
    }

    /** u4 como Long sin signo (offsets/tamaños pueden superar Int.MAX en teoría). */
    fun u4Long(): Long = u4().toLong() and 0xFFFFFFFFL

    /** ULEB128: entero de longitud variable, base 128, little-endian. */
    fun uleb128(): Int {
        var result = 0
        var shift = 0
        while (true) {
            val b = u1()
            result = result or ((b and 0x7F) shl shift)
            if (b and 0x80 == 0) break
            shift += 7
        }
        return result
    }

    /**
     * Decodifica una cadena MUTF-8 (modified UTF-8 de la JVM) de [byteLen]
     * bytes a partir de la posición actual. Igual que `DataInput.readUTF`:
     * el `NUL` se codifica como `0xC0 0x80` y los pares suplentes como dos
     * secuencias de 3 bytes.
     */
    fun mutf8(byteLen: Int): String {
        val sb = StringBuilder(byteLen)
        val end = pos + byteLen
        while (pos < end) {
            val a = u1()
            when {
                a and 0x80 == 0 -> sb.append(a.toChar()) // 0xxxxxxx
                a and 0xE0 == 0xC0 -> {                  // 110xxxxx 10xxxxxx
                    val b = u1()
                    sb.append((((a and 0x1F) shl 6) or (b and 0x3F)).toChar())
                }
                a and 0xF0 == 0xE0 -> {                  // 1110xxxx 10xxxxxx 10xxxxxx
                    val b = u1()
                    val c = u1()
                    sb.append(
                        (((a and 0x0F) shl 12) or ((b and 0x3F) shl 6) or (c and 0x3F)).toChar()
                    )
                }
                else -> sb.append('?') // secuencia inválida: no abortar el análisis
            }
        }
        return sb.toString()
    }
}
