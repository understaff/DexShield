package com.dexshield.dex

import java.io.File

/**
 * Orquestador de protección DEX sobre un APK: encadena todas las
 * transformaciones a nivel Dalvik en una sola pasada por cada `classes*.dex`.
 *
 * Orden (importa):
 *  1. **rename-classes** — renombra tipos definidos (remapea el grafo).
 *  2. **rename-members** — métodos/campos private/static.
 *  3. **rename-virtual** — métodos virtuales de jerarquías internas.
 *  4. **encrypt-strings** — cifra cadenas e inyecta el runtime `dexrt.S`
 *     (después de renombrar, para no tocar el runtime inyectado).
 *  5. **strip-debug** — elimina la información de depuración (al final, para
 *     limpiar también lo inyectado).
 *
 * El APK de salida queda **sin firmar**: DexShield no maneja keystore (re-firmar
 * con `zipalign` + `apksigner`).
 */
object ApkProtector {

    data class Options(
        val renameClasses: Boolean = true,
        val renameMembers: Boolean = true,
        val renameVirtual: Boolean = true,
        val encryptStrings: Boolean = true,
        val stripDebug: Boolean = true,
        /**
         * Renombra también los componentes Android (Activity/Service/…) en el
         * DEX y actualiza `AndroidManifest.xml` de forma coordinada. Requiere
         * `renameClasses`. Por defecto false (comportamiento seguro).
         */
        val renameComponents: Boolean = false,
        /**
         * Además de renombrar los componentes, los MUEVE al paquete ofuscado (p.
         * ej. `com.foo.MainActivity` -> `o.c`) en vez de conservar el paquete.
         * Requiere [renameComponents]. Aplanado real del árbol de paquetes propio.
         */
        val flattenComponents: Boolean = false,
        /**
         * Inyecta el RASP nativo: la llamada `RaspBoot.check()` al inicio de
         * [raspInjectClass].onCreate + el `.so` en `lib/`. Requiere [raspInjectClass].
         */
        val raspNative: Boolean = false,
        /** Clase de entrada donde inyectar la llamada RASP (FQN original). */
        val raspInjectClass: String? = null,
        /** ABIs para las que empaquetar el `.so` nativo. */
        val raspAbis: List<String> = listOf("arm64-v8a", "armeabi-v7a"),
        /**
         * SHA-256 (hex) del certificado de firma esperado. Se hornea en el `.so`
         * para la verificación de firma NATIVA (anti-tamper no-hookeable). El
         * usuario lo obtiene con `keytool -list -v` / `apksigner`.
         */
        val raspSignatureSha256: String? = null,
        /**
         * Analiza reflexión/JNI y conserva automáticamente las clases
         * referenciadas por nombre (`Class.forName`, métodos `native`), para no
         * romper apps reales. Activado por defecto.
         */
        val autoKeepReflection: Boolean = true,
        /**
         * Ofuscación dirigida: cifra strings SOLO en el código sensible
         * (cripto/llaves/licencia), minimizando overhead. Ver SensitivityAnalyzer.
         */
        val targetStrings: Boolean = false,
        /** Ofusca los nombres de recursos en `resources.arsc` (IDs intactos). */
        val obfuscateResources: Boolean = false,
        /** Nombres de recurso a preservar (p. ej. accedidos por `getIdentifier`). */
        val resourceKeep: List<String> = emptyList(),
        /** Clases/patrones a excluir del renombrado (FQN o prefijo `**`). */
        val keep: List<String> = emptyList(),
        /**
         * Semilla de **diversificación por build**: con `null` cada compilación
         * usa una semilla aleatoria y produce nombres distintos (rompe la
         * des-ofuscación basada en patrones/firmas); con un valor fijo el build
         * es reproducible (útil para depurar o comparar).
         */
        val seed: Long? = null
    )

    data class Stats(
        val dexProcessed: Int,
        val classesRenamed: Int,
        val membersRenamed: Int,
        val virtualsRenamed: Int,
        val stringsEncrypted: Int
    )

    data class Result(
        val apk: ApkRewriteResult,
        /** Mapping combinado old->new (clases y miembros) para ReTrace. */
        val mapping: Map<String, String>,
        val stats: Stats
    )

    fun protect(input: File, output: File, options: Options = Options()): Result {
        val mapping = LinkedHashMap<String, String>()
        val classMapping = LinkedHashMap<String, String>()  // solo clases (para el manifest)
        var classesRenamed = 0
        var membersRenamed = 0
        var virtualsRenamed = 0
        var stringsEncrypted = 0
        var dexIndex = 0

        // Diversificación por build: semilla aleatoria si no se fijó.
        val buildSeed = options.seed ?: java.util.Random().nextLong()

        // keep base + (auto reflection/JNI, calculado por-dex más abajo).
        var autoKeep = emptySet<String>()
        var autoKeepMembers = emptySet<String>()
        // keep de miembros: propaga los patrones de clase (`com.verifone.**`) a TODOS
        // los miembros de esas clases —como `-keep class ... { *; }`— para no renombrar
        // métodos/campos que el .so llama por JNI o que se resuelven por reflexión.
        val keepClassMatch = DexRenamer.patternMatcher(options.keep)
        val memberKeep: (String) -> Boolean = { keepClassMatch(it) || it in autoKeep }

        var raspInjected = 0
        // Post-pasadas (manifest, arsc, libs) necesitan un temporal intermedio.
        // renameClasses también exige post-pass: hay que reescribir los nombres de
        // clase embebidos en los XML compilados de res/ (Views/Fragments/Behaviors
        // citados por nombre en los layouts), o el inflater lanza ClassNotFoundException.
        val needsPostPass = options.renameClasses || options.renameComponents ||
            options.obfuscateResources ||
            (options.raspNative && options.raspInjectClass != null)
        val dexOutput = if (needsPostPass) {
            File.createTempFile("dexshield-", ".apk").also { it.deleteOnExit() }
        } else output

        val apkResult = ApkRewriter.rewriteDex(input, dexOutput) { original ->
            var bytes = original
            val pkg = if (dexIndex == 0) "o" else "o$dexIndex"
            // Semilla distinta por dex (evita colisiones de nombres en multidex).
            val dexSeed = buildSeed + dexIndex
            dexIndex++

            // Reflection/JNI-aware: clases + nombres de miembro a conservar.
            if (options.autoKeepReflection) {
                val rk = ReflectionKeep.analyzeFull(bytes)
                autoKeep = rk.classes
                autoKeepMembers = rk.memberNames
            } else {
                autoKeep = emptySet(); autoKeepMembers = emptySet()
            }

            if (options.renameClasses) {
                val r = DexRenamer.withKeepPatterns(
                    options.keep + autoKeep, obfuscatedPackage = pkg,
                    keepComponents = !options.renameComponents, seed = dexSeed,
                    flattenComponents = options.flattenComponents
                ).rename(bytes)
                bytes = r.dexBytes
                mapping.putAll(r.mapping)
                classMapping.putAll(r.mapping)
                classesRenamed += r.mapping.size
            }
            if (options.renameMembers) {
                val r = DexMemberRenamer(keep = memberKeep, keepMemberNames = autoKeepMembers, seed = dexSeed).rename(bytes)
                bytes = r.dexBytes
                mapping.putAll(r.mapping)
                membersRenamed += r.renamed
            }
            if (options.renameVirtual) {
                val r = DexVirtualRenamer(keep = memberKeep, keepMemberNames = autoKeepMembers, seed = dexSeed).rename(bytes)
                bytes = r.dexBytes
                mapping.putAll(r.mapping)
                virtualsRenamed += r.renamed
            }
            if (options.encryptStrings) {
                val only = if (options.targetStrings)
                    SensitivityAnalyzer.analyze(bytes).sensitiveMethods else null
                val r = DexStringEncryptor.encrypt(bytes, onlyMethods = only, seed = buildSeed)
                bytes = r.dexBytes
                stringsEncrypted += r.encrypted
            }
            if (options.stripDebug) {
                bytes = DexMutator.stripDebugInfo(bytes)
            }
            // RASP nativo: inyecta la llamada en el dex que contiene la clase de
            // entrada (ya renombrada si aplica). Se hace al final, para no
            // ofuscar/strip el runtime RaspBoot/NativeRasp inyectado.
            if (options.raspNative && options.raspInjectClass != null) {
                val target = classMapping[options.raspInjectClass] ?: options.raspInjectClass
                if (DexRaspInjector.containsClass(bytes, target)) {
                    val r = DexRaspInjector.inject(bytes, target)
                    bytes = r.dexBytes
                    raspInjected += r.injected
                }
            }
            bytes
        }

        // Post-pasadas encadenadas por temporales.
        val passes = ArrayList<(File, File) -> Unit>()
        if (options.renameComponents && classMapping.isNotEmpty()) {
            passes.add { i, o ->
                ApkRewriter.rewriteNamedEntry(i, o, "AndroidManifest.xml") { axml ->
                    ManifestRewriter.updateComponentNames(axml, classMapping)
                }
            }
        }
        // Reescribe nombres de clase en TODOS los XML compilados de res/ (layouts,
        // menu, xml, drawable…). Necesario siempre que se renombren clases, para no
        // romper la inflación de Views/Fragments/Behaviors citados por nombre.
        if (classMapping.isNotEmpty()) {
            passes.add { i, o ->
                ApkRewriter.rewriteEntries(i, o,
                    match = { it.startsWith("res/") && it.endsWith(".xml") },
                    transform = { _, b -> ResourceXmlRewriter.updateClassNames(b, classMapping) })
            }
        }
        if (options.obfuscateResources) {
            passes.add { i, o ->
                ApkRewriter.rewriteNamedEntry(i, o, "resources.arsc") { arsc ->
                    ArscFile.obfuscate(arsc, options.resourceKeep.toSet(), seed = buildSeed)
                }
            }
        }
        if (options.raspNative && options.raspInjectClass != null) {
            val libs = options.raspAbis.mapNotNull { abi ->
                javaClass.getResourceAsStream("/rasp-lib/$abi/libdexshieldrasp.so")?.use {
                    var so = it.readBytes()
                    options.raspSignatureSha256?.let { sig -> so = DexRaspInjector.patchSignature(so, sig) }
                    "lib/$abi/libdexshieldrasp.so" to so
                }
            }.toMap()
            passes.add { i, o -> ApkRewriter.addEntries(i, o, libs) }
        }

        // Aplica las pasadas en cadena; la última escribe en `output`.
        if (needsPostPass) {
            if (passes.isEmpty()) {
                dexOutput.copyTo(output, overwrite = true); dexOutput.delete()
            }
            var current = dexOutput
            passes.forEachIndexed { idx, pass ->
                val next = if (idx == passes.lastIndex) output
                else File.createTempFile("dexshield-", ".apk").also { it.deleteOnExit() }
                pass(current, next)
                if (current != dexOutput) current.delete()
                current = next
            }
            dexOutput.delete()
        }

        return Result(
            apk = apkResult,
            mapping = mapping,
            stats = Stats(dexIndex, classesRenamed, membersRenamed, virtualsRenamed, stringsEncrypted)
        )
    }
}
