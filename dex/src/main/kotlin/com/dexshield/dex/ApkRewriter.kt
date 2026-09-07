package com.dexshield.dex

import java.io.File
import java.util.zip.ZipEntry
import java.util.zip.ZipFile
import java.util.zip.ZipOutputStream

/** Resultado de reescribir un APK: qué se tocó. */
data class ApkRewriteResult(
    val dexRewritten: Int,
    val entriesCopied: Int,
    val signatureRemoved: Boolean
)

/**
 * Reescribe un APK aplicando mutaciones DEX a sus `classes*.dex` y copiando el
 * resto de entradas sin tocar.
 *
 * **No firma.** La firma original queda invalidada al cambiar los DEX, así que
 * se eliminan los ficheros de firma v1 bajo `META-INF/` y el APK de salida
 * **debe re-firmarse** con la clave del propietario:
 *
 * ```
 * zipalign -p -f 4 out.apk out-aligned.apk
 * apksigner sign --ks release.jks out-aligned.apk
 * ```
 *
 * DexShield no maneja material de clave por diseño.
 */
object ApkRewriter {

    private val DEX_ENTRY = Regex("""classes\d*\.dex""")
    private val V1_SIGNATURE = Regex("""META-INF/.*\.(RSA|DSA|EC|SF)$|META-INF/MANIFEST\.MF""")

    /** Aplica [transform] a cada `classes*.dex` y escribe el APK resultante en [output]. */
    fun rewriteDex(
        input: File,
        output: File,
        transform: (ByteArray) -> ByteArray
    ): ApkRewriteResult {
        require(input.exists()) { "No existe el APK de entrada: ${input.absolutePath}" }
        var dexRewritten = 0
        var copied = 0
        var sigRemoved = false

        ZipFile(input).use { zip ->
            ZipOutputStream(output.outputStream().buffered()).use { out ->
                val entries = zip.entries()
                while (entries.hasMoreElements()) {
                    val entry = entries.nextElement()
                    if (entry.isDirectory) continue

                    // Descarta la firma v1: dejaría de ser válida tras mutar los DEX.
                    if (V1_SIGNATURE.matches(entry.name)) {
                        sigRemoved = true
                        continue
                    }

                    val bytes = zip.getInputStream(entry).use { it.readBytes() }
                    val outBytes = if (DEX_ENTRY.matches(entry.name)) {
                        dexRewritten++
                        transform(bytes)
                    } else {
                        copied++
                        bytes
                    }

                    // Reutiliza el método de compresión original (STORED para resources.arsc, etc.).
                    val newEntry = ZipEntry(entry.name).apply {
                        method = entry.method
                        if (method == ZipEntry.STORED) {
                            size = outBytes.size.toLong()
                            compressedSize = outBytes.size.toLong()
                            crc = crc32(outBytes)
                        }
                    }
                    out.putNextEntry(newEntry)
                    out.write(outBytes)
                    out.closeEntry()
                }
            }
        }
        return ApkRewriteResult(dexRewritten, copied, sigRemoved)
    }

    /**
     * Aplica [transform] a una entrada nombrada del APK (p. ej.
     * `AndroidManifest.xml`) y copia el resto verbatim. No toca la firma.
     */
    fun rewriteNamedEntry(
        input: File,
        output: File,
        entryName: String,
        transform: (ByteArray) -> ByteArray
    ) {
        ZipFile(input).use { zip ->
            ZipOutputStream(output.outputStream().buffered()).use { out ->
                val entries = zip.entries()
                while (entries.hasMoreElements()) {
                    val entry = entries.nextElement()
                    if (entry.isDirectory) continue
                    val bytes = zip.getInputStream(entry).use { it.readBytes() }
                    val outBytes = if (entry.name == entryName) transform(bytes) else bytes
                    val newEntry = ZipEntry(entry.name).apply {
                        method = entry.method
                        if (method == ZipEntry.STORED) {
                            size = outBytes.size.toLong()
                            compressedSize = outBytes.size.toLong()
                            crc = crc32(outBytes)
                        }
                    }
                    out.putNextEntry(newEntry)
                    out.write(outBytes)
                    out.closeEntry()
                }
            }
        }
    }

    /**
     * Reescribe TODAS las entradas del zip cuyo nombre cumpla [match], aplicando
     * [transform] (nombre, bytes) -> bytes. El resto se copia intacto. Sirve para
     * pasadas que tocan muchos recursos a la vez (p. ej. reescribir nombres de
     * clase en todos los `res/**/*.xml` compilados tras un renombrado).
     */
    fun rewriteEntries(
        input: File,
        output: File,
        match: (String) -> Boolean,
        transform: (String, ByteArray) -> ByteArray
    ) {
        ZipFile(input).use { zip ->
            ZipOutputStream(output.outputStream().buffered()).use { out ->
                val entries = zip.entries()
                while (entries.hasMoreElements()) {
                    val entry = entries.nextElement()
                    if (entry.isDirectory) continue
                    val bytes = zip.getInputStream(entry).use { it.readBytes() }
                    val outBytes = if (match(entry.name)) transform(entry.name, bytes) else bytes
                    val newEntry = ZipEntry(entry.name).apply {
                        method = entry.method
                        if (method == ZipEntry.STORED) {
                            size = outBytes.size.toLong()
                            compressedSize = outBytes.size.toLong()
                            crc = crc32(outBytes)
                        }
                    }
                    out.putNextEntry(newEntry)
                    out.write(outBytes)
                    out.closeEntry()
                }
            }
        }
    }

    /**
     * Cifra las librerías nativas `lib/<abi>/lib<name>.so` del APK hacia
     * `assets/dexshield-nat/<abi>/<name>` (AES, [NativeCipher]). Si [libNames] no
     * está vacío, solo cifra esas (por nombre sin `lib`/`.so`); si [strip], quita
     * el `.so` original de `lib/` (la app debe cargarlo con `NativeLoader.load`).
     * Devuelve cuántas librerías se cifraron. APK de salida **sin firmar**.
     */
    fun encryptNatives(
        input: File, output: File, libNames: Set<String>, seed: Long, strip: Boolean, injectLoader: Boolean
    ): Int {
        val key = NativeCipher.deriveKey(seed)
        val re = Regex("""lib/([^/]+)/lib([^/]+)\.so""")
        val dexRe = Regex("""classes\d*\.dex""")
        var count = 0
        var loaderAdded = false
        ZipFile(input).use { zip ->
            ZipOutputStream(output.outputStream().buffered()).use { out ->
                val enc = LinkedHashMap<String, ByteArray>()
                val entries = zip.entries()
                while (entries.hasMoreElements()) {
                    val e = entries.nextElement()
                    if (e.isDirectory) continue
                    var bytes = zip.getInputStream(e).use { it.readBytes() }
                    val m = re.matchEntire(e.name)
                    val name = m?.groupValues?.get(2)
                    val hit = m != null && (libNames.isEmpty() || name in libNames)
                    if (hit) {
                        val abi = m!!.groupValues[1]
                        enc["assets/dexshield-nat/$abi/$name"] = NativeCipher.encrypt(bytes, key)
                        count++
                        if (strip) continue // no copiar el .so en claro
                    }
                    // Inyecta NativeLoader + reescribe System.loadLibrary en los DEX.
                    if (injectLoader && dexRe.matchEntire(e.name) != null) {
                        val addLoader = !loaderAdded
                        bytes = NativeLoaderInjector.process(bytes, seed, addLoader)
                        loaderAdded = loaderAdded || addLoader
                    }
                    writeEntry(out, e.name, bytes, if (dexRe.matchEntire(e.name) != null) ZipEntry.STORED else e.method)
                }
                for ((path, data) in enc) writeEntry(out, path, data, ZipEntry.DEFLATED)
            }
        }
        return count
    }

    private fun writeEntry(out: ZipOutputStream, name: String, bytes: ByteArray, method: Int) {
        val ne = ZipEntry(name).apply {
            this.method = method
            if (method == ZipEntry.STORED) { size = bytes.size.toLong(); compressedSize = bytes.size.toLong(); crc = crc32(bytes) }
        }
        out.putNextEntry(ne); out.write(bytes); out.closeEntry()
    }

    /** Conveniencia: elimina la información de depuración de todos los DEX del APK. */
    fun stripDebugInfo(input: File, output: File): ApkRewriteResult =
        rewriteDex(input, output) { DexMutator.stripDebugInfo(it) }

    /**
     * Conveniencia: encripta las cadenas de todos los DEX del APK e inyecta el
     * runtime `dexrt.S`. Devuelve además el total de cadenas cifradas/omitidas.
     */
    fun encryptStrings(input: File, output: File): Pair<ApkRewriteResult, DexStringEncryptor.Result> {
        var last: DexStringEncryptor.Result? = null
        var totalEnc = 0
        var totalSkip = 0
        val res = rewriteDex(input, output) { dexBytes ->
            val r = DexStringEncryptor.encrypt(dexBytes)
            totalEnc += r.encrypted; totalSkip += r.skipped
            last = r
            r.dexBytes
        }
        val agg = DexStringEncryptor.Result(last?.dexBytes ?: ByteArray(0), totalEnc, totalSkip)
        return res to agg
    }

    /**
     * Conveniencia: renombra clases en todos los DEX del APK y devuelve el
     * mapping agregado (old->new, nombres binarios).
     *
     * Nota: procesa cada DEX de forma independiente, así que el paquete
     * ofuscado se genera por-dex; se pasa un sufijo distinto por índice para
     * evitar colisiones de nombres entre multidex.
     */
    fun renameClasses(
        input: File,
        output: File,
        keepPatterns: List<String> = emptyList()
    ): Pair<ApkRewriteResult, Map<String, String>> {
        val mapping = LinkedHashMap<String, String>()
        var dexIndex = 0
        val res = rewriteDex(input, output) { dexBytes ->
            val pkg = if (dexIndex == 0) "o" else "o$dexIndex"
            dexIndex++
            val renamer = DexRenamer.withKeepPatterns(keepPatterns, obfuscatedPackage = pkg)
            val r = renamer.rename(dexBytes)
            mapping.putAll(r.mapping)
            r.dexBytes
        }
        return res to mapping
    }

    /**
     * Conveniencia: renombra métodos (private/static) en todos los DEX del APK.
     * Devuelve el mapping agregado (legible) old->new.
     */
    fun renameMembers(
        input: File,
        output: File,
        keepClasses: List<String> = emptyList()
    ): Pair<ApkRewriteResult, Map<String, String>> {
        val mapping = LinkedHashMap<String, String>()
        val keepSet = keepClasses.toSet()
        val renamer = DexMemberRenamer(keep = { it in keepSet })
        val res = rewriteDex(input, output) { dexBytes ->
            val r = renamer.rename(dexBytes)
            mapping.putAll(r.mapping)
            r.dexBytes
        }
        return res to mapping
    }

    /** Conveniencia: renombra métodos virtuales (seguros) en todos los DEX del APK. */
    fun renameVirtualMethods(
        input: File,
        output: File,
        keepClasses: List<String> = emptyList()
    ): Pair<ApkRewriteResult, Map<String, String>> {
        val mapping = LinkedHashMap<String, String>()
        val keepSet = keepClasses.toSet()
        val renamer = DexVirtualRenamer(keep = { it in keepSet })
        val res = rewriteDex(input, output) { dexBytes ->
            val r = renamer.rename(dexBytes)
            mapping.putAll(r.mapping)
            r.dexBytes
        }
        return res to mapping
    }

    /** Copia el APK añadiendo entradas nuevas ([extra]: nombre -> bytes). */
    fun addEntries(input: File, output: File, extra: Map<String, ByteArray>) {
        ZipFile(input).use { zip ->
            ZipOutputStream(output.outputStream().buffered()).use { out ->
                val existing = HashSet<String>()
                val entries = zip.entries()
                while (entries.hasMoreElements()) {
                    val entry = entries.nextElement()
                    if (entry.isDirectory) continue
                    existing.add(entry.name)
                    val bytes = zip.getInputStream(entry).use { it.readBytes() }
                    val ne = ZipEntry(entry.name).apply {
                        method = entry.method
                        if (method == ZipEntry.STORED) {
                            size = bytes.size.toLong(); compressedSize = bytes.size.toLong(); crc = crc32(bytes)
                        }
                    }
                    out.putNextEntry(ne); out.write(bytes); out.closeEntry()
                }
                for ((name, bytes) in extra) {
                    if (name in existing) continue
                    out.putNextEntry(ZipEntry(name)); out.write(bytes); out.closeEntry()
                }
            }
        }
    }

    private fun crc32(data: ByteArray): Long {
        val c = java.util.zip.CRC32()
        c.update(data)
        return c.value
    }
}
