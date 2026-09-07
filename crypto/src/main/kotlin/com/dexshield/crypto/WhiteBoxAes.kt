package com.dexshield.crypto

/**
 * White-box AES-128 (forma "naked" de Chow et al.): el cifrado se realiza por
 * tablas lookup (T-boxes) que EMBEBEN las claves de ronda, de modo que la clave
 * nunca aparece como un array contiguo en el codigo.
 *
 * Produce exactamente el mismo resultado que AES-128/ECB por bloque, asi que es
 * verificable contra el AES estandar de la JVM (ver test de ida y vuelta).
 *
 * Construccion:
 *  - Se expande la clave a 11 claves de ronda (rk[0..10]).
 *  - Por ronda r (1..9) se combina AddRoundKey(rk[r-1]) + SubBytes en una tabla
 *    tbox[r-1][i][x] = SBox[x XOR rk[r-1][i]]; ShiftRows y MixColumns son
 *    estandar (no dependen de la clave).
 *  - En la ronda 10 se combina AddRoundKey(rk[9]) + SubBytes + el AddRoundKey
 *    final (rk[10], "des-shifteado") en tbox[9], seguido de ShiftRows.
 *
 * Clave fuera del binario: [exportTables] serializa las T-boxes (40 960 bytes) y
 * [fromTables] reconstruye un cifrador que opera SOLO con las tablas. El build
 * puede computar las tablas desde la clave y enviar unicamente el blob; asi ni el
 * literal de la clave ni un array de clave-de-ronda contiguo viajan en el binario.
 *
 * NOTA de seguridad: esta es la variante base sin *encodings* externos; el
 * hardening completo (encodings/mixing bijections de Chow-Michiels) es un paso
 * posterior. Las T-boxes "naked" son atacables por criptoanalisis white-box
 * conocido (p. ej. BGE) para recuperar las claves de ronda; lo que se gana aqui
 * es que la clave deja de estar como literal/array contiguo, no invulnerabilidad.
 */
class WhiteBoxAes private constructor(
    // tbox[ronda][posicion][valor] -> byte resultante (0..255)
    private val tbox: Array<Array<IntArray>>
) {

    /** Construye el cifrador expandiendo la clave a T-boxes (clave presente en build). */
    constructor(key: ByteArray) : this(buildTboxes(key))

    /** Cifra un unico bloque de 16 bytes (equivalente a AES-128/ECB/NoPadding). */
    fun encryptBlock(block: ByteArray): ByteArray {
        require(block.size == 16) { "El bloque debe ser de 16 bytes" }
        var s = IntArray(16) { block[it].toInt() and 0xFF }

        for (r in 0 until 9) {
            for (i in 0 until 16) s[i] = tbox[r][i][s[i]]
            s = shiftRows(s)
            s = mixColumns(s)
        }
        // Ronda final (10): tbox incluye el AddRoundKey final, luego ShiftRows.
        for (i in 0 until 16) s[i] = tbox[9][i][s[i]]
        s = shiftRows(s)

        return ByteArray(16) { s[it].toByte() }
    }

    /**
     * Serializa las T-boxes a un blob de 10*16*256 = 40 960 bytes. El blob basta
     * para cifrar; la clave AES no se puede leer de aqui como literal.
     */
    fun exportTables(): ByteArray {
        val out = ByteArray(10 * 16 * 256)
        var p = 0
        for (r in 0 until 10) for (i in 0 until 16) for (x in 0 until 256) out[p++] = tbox[r][i][x].toByte()
        return out
    }

    private fun shiftRows(s: IntArray): IntArray {
        val out = IntArray(16)
        for (i in 0 until 16) {
            val row = i % 4; val col = i / 4
            out[i] = s[((col + row) % 4) * 4 + row]
        }
        return out
    }

    private fun mixColumns(s: IntArray): IntArray {
        val out = IntArray(16)
        for (c in 0 until 4) {
            val i = c * 4
            val a0 = s[i]; val a1 = s[i + 1]; val a2 = s[i + 2]; val a3 = s[i + 3]
            out[i]     = gmul(a0, 2) xor gmul(a1, 3) xor a2 xor a3
            out[i + 1] = a0 xor gmul(a1, 2) xor gmul(a2, 3) xor a3
            out[i + 2] = a0 xor a1 xor gmul(a2, 2) xor gmul(a3, 3)
            out[i + 3] = gmul(a0, 3) xor a1 xor a2 xor gmul(a3, 2)
        }
        return out
    }

    private fun gmul(a0: Int, b0: Int): Int {
        var a = a0; var b = b0; var p = 0
        repeat(8) {
            if (b and 1 != 0) p = p xor a
            val hi = a and 0x80
            a = (a shl 1) and 0xFF
            if (hi != 0) a = a xor 0x1B
            b = b shr 1
        }
        return p and 0xFF
    }

    companion object {
        /** Reconstruye un cifrador desde el blob de [exportTables]; NO recibe la clave. */
        fun fromTables(blob: ByteArray): WhiteBoxAes {
            require(blob.size == 10 * 16 * 256) {
                "El blob de T-boxes debe ser de ${10 * 16 * 256} bytes, no ${blob.size}"
            }
            var p = 0
            val tbox = Array(10) { Array(16) { IntArray(256) { blob[p++].toInt() and 0xFF } } }
            return WhiteBoxAes(tbox)
        }

        private fun buildTboxes(key: ByteArray): Array<Array<IntArray>> {
            require(key.size == 16) { "White-box AES-128 requiere una clave de 16 bytes" }
            val k = IntArray(16) { key[it].toInt() and 0xFF }
            val rk = expandKey(k) // 11 x 16

            // Permutacion inversa de ShiftRows para "des-shiftear" rk[10].
            val src = IntArray(16) { i ->
                val row = i % 4; val col = i / 4
                ((col + row) % 4) * 4 + row
            }
            val dst = IntArray(16)
            for (i in 0 until 16) dst[src[i]] = i
            val invShiftedRk10 = IntArray(16) { j -> rk[10][dst[j]] }

            return Array(10) { r ->
                Array(16) { i ->
                    IntArray(256) { x ->
                        val sub = SBOX[x xor rk[r][i]]
                        if (r == 9) sub xor invShiftedRk10[i] else sub
                    }
                }
            }
        }

        private fun expandKey(key: IntArray): Array<IntArray> {
            val w = Array(44) { IntArray(4) }
            for (i in 0 until 4) w[i] = intArrayOf(key[4 * i], key[4 * i + 1], key[4 * i + 2], key[4 * i + 3])
            for (i in 4 until 44) {
                var t = w[i - 1].copyOf()
                if (i % 4 == 0) {
                    t = intArrayOf(t[1], t[2], t[3], t[0])            // RotWord
                    for (j in 0 until 4) t[j] = SBOX[t[j]]            // SubWord
                    t[0] = t[0] xor RCON[i / 4 - 1]
                }
                w[i] = IntArray(4) { w[i - 4][it] xor t[it] }
            }
            return Array(11) { r -> IntArray(16) { kk -> w[r * 4 + kk / 4][kk % 4] } }
        }

        private val RCON = intArrayOf(0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1B, 0x36)

        private val SBOX = intArrayOf(
            0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,
            0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
            0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,
            0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,
            0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,
            0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
            0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,
            0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,
            0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,
            0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,
            0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,
            0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,
            0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,
            0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,
            0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,
            0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16
        )
    }
}
