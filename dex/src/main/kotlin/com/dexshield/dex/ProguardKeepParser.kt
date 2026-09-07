package com.dexshield.dex

import java.io.File

/**
 * Extrae de un/varios `proguard-rules.pro` los patrones de clase que se deben
 * **conservar** y los traduce a patrones keep de DexShield (`com.foo.Bar` exacto,
 * o `com.foo.**` prefijo). Así los keeps viven en UN solo lugar (el proguard que
 * ya usa R8) y `protect-apk` honra los mismos, sin duplicar el `-k`.
 *
 * Solo se consideran las reglas que conservan el NOMBRE de la clase:
 * `-keep`, `-keepnames`, `-keepclasseswithmembers`, `-keepclasseswithmembernames`.
 * Las `-keepclassmembers*` (que no fijan el nombre de clase) y directivas como
 * `-keepattributes`/`-keepparameternames` se ignoran. Conservar de más es seguro
 * (solo ofusca menos); el objetivo es no romper lo que R8 ya protegía.
 */
object ProguardKeepParser {

    private val KEEP_LINE = Regex("""^\s*-keep(names|classeswithmembers|classeswithmembernames)?\b(.*)$""")
    private val CLASS_KW = setOf("class", "interface", "enum", "@interface")

    /** Devuelve los patrones keep de DexShield derivados de [files] (ignora inexistentes). */
    fun keepPatterns(files: List<File>): List<String> {
        val out = LinkedHashSet<String>()
        for (f in files) {
            if (!f.isFile) continue
            for (raw in f.readLines()) {
                val line = raw.substringBefore('#').trim()   // fuera comentarios
                val m = KEEP_LINE.matchEntire(line) ?: continue
                val body = m.groupValues[2]
                pattern(body)?.let { out.add(it) }
            }
        }
        return out.toList()
    }

    /** De una regla `-keep [mods] class <Nombre> [{ … }]`, saca el patrón de clase. */
    private fun pattern(body: String): String? {
        // Tokeniza hasta el '{' (el bloque de miembros no aporta el nombre).
        val head = body.substringBefore('{')
        val tokens = head.trim().split(Regex("\\s+")).filter { it.isNotEmpty() }
        // El nombre de clase es el token justo después de class/interface/enum.
        val kwIdx = tokens.indexOfFirst { it in CLASS_KW }
        val name = when {
            kwIdx >= 0 && kwIdx + 1 < tokens.size -> tokens[kwIdx + 1]
            // Sin keyword explícita (raro): último token que parezca un tipo.
            else -> tokens.lastOrNull { it.firstOrNull()?.let { c -> c.isLetter() || c == '*' || c == '@' } == true }
        } ?: return null
        return toKeep(name)
    }

    /** ProGuard -> keep de DexShield: exacto si no hay comodín; `prefijo.**` si lo hay. */
    private fun toKeep(name: String): String? {
        val n = name.trim().removeSuffix(";")
        if (n.isEmpty() || n.startsWith("@")) return null      // anotaciones: fuera de alcance
        if (!n.contains('*') && !n.contains('?')) return n     // exacto
        val prefix = n.substringBefore('*').substringBefore('?').trimEnd('.')
        return if (prefix.isEmpty()) null else "$prefix.**"    // '**' a secas se ignora (demasiado amplio)
    }
}
