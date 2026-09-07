package com.dexshield.dex

import java.io.File
import java.time.LocalDateTime
import java.time.format.DateTimeFormatter

/**
 * Reporte de evidencia de la protección: compara el APK de entrada con el de
 * salida (nombres, strings, métricas) para poder verificar de un vistazo QUÉ se
 * hizo y quedar seguro de que la ofuscación se aplicó. Además cuenta coincidencias
 * de patrones "sensibles" en las cadenas del DEX antes/después — la prueba concreta
 * de que un texto (p. ej. una frase del protocolo) desapareció (445 → 0).
 */
object EvidenceReport {

    /** Resultado de contar un patrón sensible en las cadenas del DEX. */
    data class GrepDelta(val pattern: String, val before: Int, val after: Int)

    /** Construye el reporte en Markdown. [greps] son regex a contar en strings del DEX. */
    fun build(
        input: File,
        output: File,
        result: ApkProtector.Result,
        greps: List<String> = emptyList()
    ): String {
        val beforeDex = DexAnalyzer.fromApk(input)
        val afterDex = DexAnalyzer.fromApk(output)
        val before = DexAnalyzer.analyze(beforeDex)
        val after = DexAnalyzer.analyze(afterDex)
        val beforeStrings = beforeDex.flatMap { it.strings }
        val afterStrings = afterDex.flatMap { it.strings }

        val deltas = greps.map { p ->
            val re = Regex(p, RegexOption.IGNORE_CASE)
            GrepDelta(p, beforeStrings.count { re.containsMatchIn(it) }, afterStrings.count { re.containsMatchIn(it) })
        }
        val s = result.stats
        val ts = LocalDateTime.now().format(DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss"))
        fun pct(d: Double) = "%.0f%%".format(d * 100)
        fun kb(f: File) = "%.1f KB".format(f.length() / 1024.0)

        return buildString {
            appendLine("# DexShield — evidencia de protección")
            appendLine()
            appendLine("- Fecha: $ts")
            appendLine("- Entrada: `${input.name}` (${kb(input)})")
            appendLine("- Salida:  `${output.name}` (${kb(output)})")
            appendLine()
            appendLine("## Qué se hizo (contadores de la transformación)")
            appendLine()
            appendLine("| Acción | Cantidad |")
            appendLine("|---|---|")
            appendLine("| Clases renombradas | ${s.classesRenamed} |")
            appendLine("| Miembros renombrados | ${s.membersRenamed} |")
            appendLine("| Métodos virtuales renombrados | ${s.virtualsRenamed} |")
            appendLine("| Strings cifradas | ${s.stringsEncrypted} |")
            appendLine("| DEX procesados | ${s.dexProcessed} |")
            appendLine()
            appendLine("## Antes vs después (medido sobre el APK)")
            appendLine()
            appendLine("| Métrica | Antes | Después |")
            appendLine("|---|---|---|")
            appendLine("| Clases | ${before.classCount} | ${after.classCount} |")
            appendLine("| Strings en el pool | ${before.stringCount} | ${after.stringCount} |")
            appendLine("| Nombres que parecen ofuscados | ${pct(before.obfuscationRatio)} | ${pct(after.obfuscationRatio)} |")
            appendLine()
            if (deltas.isNotEmpty()) {
                appendLine("## Patrones sensibles en cadenas del DEX")
                appendLine()
                appendLine("Conteo de coincidencias (regex, ignore-case) en las cadenas del DEX. El objetivo es **0 en «después»**.")
                appendLine()
                appendLine("| Patrón | Antes | Después | ¿OK? |")
                appendLine("|---|---|---|---|")
                for (d in deltas) appendLine("| `${d.pattern}` | ${d.before} | ${d.after} | ${if (d.after == 0) "✅" else "⚠️"} |")
                appendLine()
            }
            // Señal fiable: hubo transformación (contadores) y no quedan patrones
            // sensibles. El ratio de nombres es informativo (R8 ya deja nombres de 1
            // letra, así que re-ofuscar encima puede bajarlo aunque proteja).
            val didWork = s.classesRenamed > 0 || s.membersRenamed > 0 || s.virtualsRenamed > 0 || s.stringsEncrypted > 0
            val grepOk = deltas.all { it.after == 0 }
            val verdict = didWork && grepOk
            appendLine("## Veredicto")
            appendLine()
            appendLine("- Transformación aplicada (contadores > 0): ${if (didWork) "✅" else "⚠️"}")
            if (deltas.isNotEmpty()) appendLine("- Patrones sensibles a 0: ${if (grepOk) "✅" else "⚠️"}")
            appendLine("- Nombres ofuscados (informativo): ${pct(after.obfuscationRatio)}")
            appendLine()
            appendLine(if (verdict) "**RESULTADO: protección aplicada ✅**" else "**RESULTADO: revisar ⚠️** (ver filas marcadas)")
        }
    }

    /** Verificación post-build (test): devuelve (ok, reporte legible). Falla si el
     *  APK no parece ofuscado o si algún patrón sensible sigue presente. */
    fun verify(apk: File, minObfuscation: Double, greps: List<String>): Pair<Boolean, String> {
        val dex = DexAnalyzer.fromApk(apk)
        val summary = DexAnalyzer.analyze(dex)
        val strings = dex.flatMap { it.strings }
        val deltas = greps.map { p ->
            val re = Regex(p, RegexOption.IGNORE_CASE)
            GrepDelta(p, 0, strings.count { re.containsMatchIn(it) })
        }
        // El ratio de nombres solo bloquea si se pide un umbral (>0); por defecto es
        // informativo. El gate fuerte es «sin patrones sensibles» (determinista).
        val obfOk = minObfuscation <= 0.0 || summary.obfuscationRatio >= minObfuscation
        val grepOk = deltas.all { it.after == 0 }
        val ok = obfOk && grepOk
        val report = buildString {
            appendLine("verify-apk: ${apk.name}")
            appendLine("  nombres ofuscados: %.0f%%%s".format(
                summary.obfuscationRatio * 100,
                if (minObfuscation > 0.0) " (mínimo %.0f%% -> %s)".format(minObfuscation * 100, if (obfOk) "OK" else "FALLA") else " (informativo)"))
            for (d in deltas) appendLine("  patrón '${d.pattern}': ${d.after} coincidencia(s) -> ${if (d.after == 0) "OK" else "FALLA"}")
        }
        return ok to report
    }
}
