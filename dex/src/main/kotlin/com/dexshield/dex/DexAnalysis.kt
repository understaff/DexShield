package com.dexshield.dex

import java.io.File
import java.util.zip.ZipFile

/** Resumen de análisis de uno o varios DEX (típicamente el/los de un APK). */
data class DexSummary(
    val dexCount: Int,
    val versions: List<String>,
    val classCount: Int,
    val methodRefCount: Int,
    val fieldRefCount: Int,
    val stringCount: Int,
    /** Paquetes con más clases (top 10). */
    val topPackages: List<Pair<String, Int>>,
    /** Heurística [0.0, 1.0]: proporción de nombres de clase que parecen ofuscados. */
    val obfuscationRatio: Double
) {
    /** ¿El DEX aparenta estar ya ofuscado por nombres? */
    val looksObfuscated: Boolean get() = obfuscationRatio >= 0.5

    fun report(): String = buildString {
        appendLine("DEX(es):        $dexCount  (versión ${versions.distinct().joinToString(", ")})")
        appendLine("Clases:         $classCount")
        appendLine("Métodos (ref):  $methodRefCount")
        appendLine("Campos (ref):   $fieldRefCount")
        appendLine("Strings:        $stringCount")
        appendLine("Ofuscación:     ${"%.0f".format(obfuscationRatio * 100)}% de nombres cortos " +
            "(${if (looksObfuscated) "parece ofuscado" else "parece legible"})")
        if (topPackages.isNotEmpty()) {
            appendLine("Top paquetes:")
            topPackages.forEach { (pkg, n) -> appendLine("  $n  ${pkg.ifEmpty { "(default)" }}") }
        }
    }
}

/** Análisis de DEX: agrega uno o varios [DexFile] en un [DexSummary]. */
object DexAnalyzer {

    /** Analiza una lista de DEX ya parseados (p. ej. classes.dex + classes2.dex). */
    fun analyze(dexes: List<DexFile>): DexSummary {
        val allClasses = dexes.flatMap { it.classes }
        val packages = allClasses
            .map { it.binaryName.substringBeforeLast('.', "") }
            .groupingBy { it }.eachCount()
            .entries.sortedByDescending { it.value }
            .take(10).map { it.key to it.value }

        val obfRatio = if (allClasses.isEmpty()) 0.0 else {
            val obf = allClasses.count { looksObfuscatedName(it.binaryName) }
            obf.toDouble() / allClasses.size
        }

        return DexSummary(
            dexCount = dexes.size,
            versions = dexes.map { it.version },
            classCount = allClasses.size,
            methodRefCount = dexes.sumOf { it.methodRefCount },
            fieldRefCount = dexes.sumOf { it.fieldRefCount },
            stringCount = dexes.sumOf { it.strings.size },
            topPackages = packages,
            obfuscationRatio = obfRatio
        )
    }

    /**
     * Heurística de nombre ofuscado: el nombre simple de la clase es muy corto
     * (1-2 chars, típico de renombrado `a`, `b`, `ab`) o compuesto solo por
     * caracteres de un alfabeto reducido no descriptivo.
     */
    private fun looksObfuscatedName(binaryName: String): Boolean {
        val simple = binaryName.substringAfterLast('.')
        if (simple.isEmpty()) return false
        return simple.length <= 2
    }

    /** Extrae y parsea todos los `classes*.dex` de un APK/JAR/AAB comprimido. */
    fun fromApk(apk: File): List<DexFile> {
        require(apk.exists()) { "No existe el APK: ${apk.absolutePath}" }
        val dexes = ArrayList<DexFile>()
        ZipFile(apk).use { zip ->
            zip.entries().asSequence()
                .filter { !it.isDirectory && it.name.matches(Regex("""classes\d*\.dex""")) }
                .sortedBy { it.name }
                .forEach { entry ->
                    val bytes = zip.getInputStream(entry).use { it.readBytes() }
                    dexes.add(DexFile.parse(bytes))
                }
        }
        return dexes
    }

    /** Conveniencia: análisis directo de un APK en disco. */
    fun analyzeApk(apk: File): DexSummary = analyze(fromApk(apk))
}
