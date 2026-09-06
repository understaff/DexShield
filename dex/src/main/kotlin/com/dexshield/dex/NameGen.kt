package com.dexshield.dex

import java.util.Random

/**
 * Generador de nombres cortos y únicos con **diversificación por build**.
 *
 * Sin semilla se comporta de forma determinista (`a`, `b`, …, `z`, `aa`, …),
 * útil para tests y para un mapping estable. Con una semilla (`Random`), el
 * alfabeto se baraja y el contador arranca en un offset aleatorio, de modo que
 * **cada compilación produce nombres distintos** para las mismas entradas.
 *
 * Esto rompe los ataques de des-ofuscación basados en patrones o firmas: dos
 * builds del mismo código no comparten el esquema de nombres, así que "romper
 * uno" no se generaliza. La unicidad dentro del ámbito se mantiene porque el
 * contador es monótono y el alfabeto barajado es una biyección.
 *
 * @param random fuente de aleatoriedad; `null` = determinista.
 * @param avoid nombres ya existentes a evitar (p. ej. métodos virtuales del dex).
 */
class NameGen(
    random: Random? = null,
    private val avoid: Set<String> = emptySet(),
    /**
     * Alfabeto base. Los renamers de miembros (minúsculas) y de métodos
     * virtuales (mayúsculas) usan alfabetos disjuntos para que un método
     * `direct/static` y uno `virtual` de la misma clase nunca reciban el mismo
     * `(nombre, proto)` — lo que causaría "Multiple definitions" en el DEX.
     */
    baseAlphabet: String = "abcdefghijklmnopqrstuvwxyz"
) {

    private val alphabet: List<Char> =
        baseAlphabet.toList().let { if (random != null) it.shuffled(random) else it }

    private var counter: Int = random?.nextInt(26) ?: 0

    fun next(): String {
        while (true) {
            var n = counter++
            val sb = StringBuilder()
            do {
                sb.append(alphabet[n % 26])
                n = n / 26 - 1
            } while (n >= 0)
            val name = sb.reverse().toString()
            if (name !in avoid) return name
        }
    }
}
