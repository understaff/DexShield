package com.dexshield.transforms.obfuscation

/**
 * Genera nombres ofuscados cortos y deterministas: `a, b, ..., z, aa, ab, ...`
 *
 * El mismo patrón que usa DexGuard/ProGuard. El determinismo (mismo orden de
 * llamadas → misma salida) es clave para builds reproducibles.
 *
 * Filtra palabras reservadas de la JVM/Kotlin que no pueden ser identificadores
 * (`do`, `if`, `for`, ...) saltándolas.
 */
class NameGenerator {

    private var counter = 0

    private val reserved = setOf(
        "do", "if", "for", "int", "new", "try", "var", "val", "fun"
    )

    fun next(): String {
        var name: String
        do {
            name = toBase26(counter++)
        } while (name in reserved)
        return name
    }

    fun reset() {
        counter = 0
    }

    companion object {
        /** 0→a, 25→z, 26→aa, 27→ab, ... (bijective base-26) */
        fun toBase26(n: Int): String {
            var num = n
            val sb = StringBuilder()
            while (num >= 0) {
                sb.append(('a' + (num % 26)))
                num = num / 26 - 1
            }
            return sb.reverse().toString()
        }
    }
}
