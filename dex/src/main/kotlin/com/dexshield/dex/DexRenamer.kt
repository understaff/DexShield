package com.dexshield.dex

import org.jf.dexlib2.Opcodes
import org.jf.dexlib2.dexbacked.DexBackedDexFile
import org.jf.dexlib2.rewriter.DexRewriter
import org.jf.dexlib2.rewriter.Rewriter
import org.jf.dexlib2.rewriter.RewriterModule
import org.jf.dexlib2.rewriter.Rewriters
import org.jf.dexlib2.writer.io.MemoryDataStore
import org.jf.dexlib2.writer.pool.DexPool

/**
 * Renombrado de **clases** a nivel DEX (post-D8/R8).
 *
 * A diferencia del `NameObfuscator` de `transforms` (bytecode JVM), esto
 * renombra en el DEX final apoyándose en el rewriter de dexlib2, que remapea
 * TODAS las referencias al tipo de forma consistente (superclase, interfaces,
 * tipos de campo, firmas de método, y referencias en el cuerpo: new-instance,
 * check-cast, const-class, instance-of, invoke, etc.).
 *
 * Solo renombra tipos **definidos** en este DEX (nunca `Ljava/…`, `Landroid/…`
 * ni otras librerías que solo se referencian) y respeta las reglas `keep`.
 * El renombrado de miembros (métodos/campos) queda fuera del MVP por la
 * semántica de overrides / dispatch virtual.
 */
class DexRenamer(
    /**
     * Predicado keep: recibe el nombre binario (`com.foo.Bar`) y devuelve true
     * si la clase NO debe renombrarse. Por defecto conserva todo lo que parezca
     * punto de entrada Android por convención de nombre.
     */
    private val keep: (String) -> Boolean = ::defaultKeep,
    /** Paquete destino de los nombres ofuscados. */
    private val obfuscatedPackage: String = "o"
) {

    /** Resultado: DEX renombrado + mapping antiguo→nuevo (nombres binarios). */
    data class Result(
        val dexBytes: ByteArray,
        /** old binaryName -> new binaryName. */
        val mapping: Map<String, String>
    ) {
        /** mapping.txt estilo ProGuard/ReTrace (`old -> new:`). */
        fun mappingText(): String = buildString {
            mapping.toSortedMap().forEach { (old, new) -> appendLine("$old -> $new:") }
        }
    }

    fun rename(input: ByteArray, apiLevel: Int? = null): Result {
        val opcodes = if (apiLevel != null) Opcodes.forApi(apiLevel) else Opcodes.getDefault()
        val dex = DexBackedDexFile(opcodes, input)

        // Tipos definidos en ESTE dex (descriptores `L…;`).
        val defined = dex.classes.map { it.type }.toSet()

        // Construye el mapa de descriptores old->new para los que se renombran.
        val descriptorMap = HashMap<String, String>()
        val binaryMapping = LinkedHashMap<String, String>()

        // Se PRESERVA el paquete original y solo se renombra el nombre simple.
        // Mover clases de paquete rompe el acceso package-private (una clase o
        // miembro con acceso por defecto deja de ser visible desde su paquete
        // original) -> IllegalAccessError en runtime. Renombrar dentro del mismo
        // paquete conserva todas las relaciones de acceso.
        //
        // Nombres nuevos únicos por paquete, evitando colisión con nombres
        // simples ya existentes (kept) en ese mismo paquete.
        val takenPerPackage = HashMap<String, MutableSet<String>>()
        for (descriptor in defined) {
            val (pkg, simple) = splitDescriptor(descriptor)
            takenPerPackage.getOrPut(pkg) { HashSet() }.apply { if (keep(descriptorToName(descriptor))) add(simple) }
        }
        val genPerPackage = HashMap<String, NameSequence>()
        for (descriptor in defined.sorted()) {
            val binary = descriptorToName(descriptor)
            if (keep(binary)) continue
            val (pkg, _) = splitDescriptor(descriptor)
            val taken = takenPerPackage.getOrPut(pkg) { HashSet() }
            val gen = genPerPackage.getOrPut(pkg) { NameSequence() }
            var newSimple: String
            do { newSimple = gen.next() } while (newSimple in taken)
            taken.add(newSimple)
            val newDescriptor = if (pkg.isEmpty()) "L$newSimple;" else "L$pkg/$newSimple;"
            descriptorMap[descriptor] = newDescriptor
            binaryMapping[binary] = descriptorToName(newDescriptor)
        }

        val module = object : RewriterModule() {
            override fun getTypeRewriter(rewriters: Rewriters): Rewriter<String> =
                Rewriter { type -> mapType(type, descriptorMap) }
        }
        val rewritten = DexRewriter(module).dexFileRewriter.rewrite(dex)

        val store = MemoryDataStore()
        DexPool.writeTo(store, rewritten)
        return Result(store.data, binaryMapping)
    }

    /** Descriptor `Lcom/foo/Bar;` -> (paquete interno `com/foo`, nombre simple `Bar`). */
    private fun splitDescriptor(descriptor: String): Pair<String, String> {
        val inner = descriptor.substring(1, descriptor.length - 1) // sin L ni ;
        val slash = inner.lastIndexOf('/')
        return if (slash < 0) "" to inner else inner.substring(0, slash) to inner.substring(slash + 1)
    }

    /** Aplica el mapa a un descriptor, respetando arrays (`[…`) y primitivos. */
    private fun mapType(type: String, map: Map<String, String>): String {
        if (type.isEmpty()) return type
        if (type[0] == '[') {
            val dims = type.takeWhile { it == '[' }
            return dims + mapType(type.substring(dims.length), map)
        }
        return map[type] ?: type
    }

    /** Genera `a`, `b`, …, `z`, `aa`, `ab`, … (identificadores válidos). */
    private class NameSequence {
        private var counter = 0
        private val alphabet = "abcdefghijklmnopqrstuvwxyz"
        fun next(): String {
            var n = counter++
            val sb = StringBuilder()
            do {
                sb.append(alphabet[n % 26])
                n = n / 26 - 1
            } while (n >= 0)
            return sb.reverse().toString()
        }
    }

    companion object {
        /** Siempre conservado: `R`/`R$*`/`BuildConfig` (referenciados por recursos). */
        fun alwaysKeep(binaryName: String): Boolean {
            val simple = binaryName.substringAfterLast('.')
            return simple == "BuildConfig" || simple.startsWith("R\$") || simple == "R"
        }

        /**
         * Componentes Android por convención de nombre (Activity/Service/…). Se
         * conservan salvo que se renombren de forma coordinada con el manifest.
         */
        fun isComponent(binaryName: String): Boolean {
            val simple = binaryName.substringAfterLast('.')
            return simple.endsWith("Activity") || simple.endsWith("Service") ||
                simple.endsWith("Receiver") || simple.endsWith("Provider") ||
                simple.endsWith("Application")
        }

        fun defaultKeep(binaryName: String): Boolean =
            alwaysKeep(binaryName) || isComponent(binaryName)

        /**
         * Fábrica con lista keep explícita (nombres binarios exactos o prefijos
         * con `**`). Si [keepComponents] es false, los componentes Android SÍ se
         * renombran (para coordinarlo con la reescritura del manifest).
         */
        fun withKeepPatterns(
            patterns: List<String>,
            obfuscatedPackage: String = "o",
            keepComponents: Boolean = true
        ): DexRenamer {
            val exact = patterns.filterNot { it.endsWith("**") }.toSet()
            val prefixes = patterns.filter { it.endsWith("**") }.map { it.removeSuffix("**").removeSuffix(".") }
            return DexRenamer(
                keep = { name ->
                    alwaysKeep(name) ||
                        (keepComponents && isComponent(name)) ||
                        name in exact ||
                        prefixes.any { name == it || name.startsWith("$it.") }
                },
                obfuscatedPackage = obfuscatedPackage
            )
        }
    }
}
