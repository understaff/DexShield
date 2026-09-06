package com.dexshield.core.config

/**
 * Compila patrones de tipo ProGuard/DexGuard a expresiones regulares para
 * decidir qué clases se preservan (no se renombran ni eliminan).
 *
 * Semántica de patrones (nombres con puntos, como los escribe el usuario):
 *   - `*`   → cualquier secuencia SIN punto (un solo segmento de paquete/clase)
 *   - `**`  → cualquier secuencia CON puntos (subpaquetes incluidos)
 *   - `?`   → un único carácter que no sea punto
 *
 * Ej: `com.example.**` cubre `com.example.a.B`; `com.example.*` no.
 */
class KeepRules(patterns: List<String>) {

    private val regexes: List<Regex> = patterns.map { compile(it) }

    /** Nombre en notación con puntos: `com.example.MyClass`. */
    fun matches(dottedClassName: String): Boolean =
        regexes.any { it.matches(dottedClassName) }

    /** Nombre interno JVM: `com/example/MyClass`. */
    fun matchesInternal(internalName: String): Boolean =
        matches(internalName.replace('/', '.'))

    companion object {
        fun compile(pattern: String): Regex {
            val sb = StringBuilder()
            var i = 0
            while (i < pattern.length) {
                val c = pattern[i]
                when (c) {
                    '*' -> {
                        if (i + 1 < pattern.length && pattern[i + 1] == '*') {
                            sb.append(".*")   // ** → todo, incl. puntos
                            i++
                        } else {
                            sb.append("[^.]*") // * → un segmento
                        }
                    }
                    '?' -> sb.append("[^.]")
                    '.' -> sb.append("\\.")
                    '$' -> sb.append("\\$")
                    else -> sb.append(Regex.escape(c.toString()))
                }
                i++
            }
            return Regex(sb.toString())
        }
    }
}
