package com.dexshield.cli

import com.github.ajalt.clikt.core.CliktCommand
import com.github.ajalt.clikt.core.subcommands
import com.github.ajalt.clikt.parameters.options.default
import com.github.ajalt.clikt.parameters.options.multiple
import com.github.ajalt.clikt.parameters.types.double
import com.github.ajalt.clikt.parameters.types.long
import com.github.ajalt.clikt.parameters.options.flag
import com.github.ajalt.clikt.parameters.options.option
import com.github.ajalt.clikt.parameters.options.required
import com.github.ajalt.clikt.parameters.types.file
import com.dexshield.core.config.ConfigParser
import com.dexshield.core.config.LicensingConfig
import com.dexshield.core.license.LicenseClient
import com.dexshield.transforms.DexShield
import java.io.File

/** Versión de la herramienta reportada al portal de licencias. */
private const val DEXSHIELD_VERSION = "1.0.0-rc1"

/**
 * Verificación de registro/licencia antes de ejecutar cualquier subcomando.
 * Lee `licensing:` de un `dexshield.yml` en el directorio actual si existe; si no,
 * usa el modo `soft` por defecto (nunca bloquea). Solo bloquea en modo `hard`.
 */
private fun licenseGate(args: Array<String>): Boolean {
    // `--config <f>` / `-c <f>` si viene en los args; si no, ./dexshield.yml.
    val idx = args.indexOfFirst { it == "--config" || it == "-c" }
    val cfgFile = if (idx >= 0 && idx + 1 < args.size) File(args[idx + 1]) else File("dexshield.yml")
    val licensing = try {
        if (cfgFile.isFile) ConfigParser().parse(cfgFile).licensing else LicensingConfig()
    } catch (_: Exception) { LicensingConfig() }
    val r = LicenseClient.check(licensing, DEXSHIELD_VERSION)
    if (r.message.isNotBlank()) System.err.println(r.message)
    return r.allowed
}

/**
 * CLI de DexShield. Equivalente al entry point `avQ` de DexGuard, pero con
 * subcomandos explícitos y ayuda legible.
 */
class DexShieldCli : CliktCommand(
    name = "dexshield",
    help = "Framework open-source de protección y ofuscación de código Android"
) {
    override fun run() = Unit
}

/** `dexshield protect --config c.yml --input in.jar --output out.jar` */
class ProtectCommand : CliktCommand(
    name = "protect",
    help = "Aplica ofuscación y protección a un JAR/APK"
) {
    private val config by option("--config", "-c", help = "Archivo de configuración YAML")
        .file(mustExist = true, canBeDir = false).required()
    private val input by option("--input", "-i", help = "JAR/APK de entrada")
        .file(mustExist = true, canBeDir = false).required()
    private val output by option("--output", "-o", help = "JAR/APK de salida")
        .file().required()
    private val mapping by option("--mapping", "-m", help = "Ruta del mapping.txt")
        .file()
    private val dryRun by option("--dry-run", help = "No escribe salida, solo simula").flag()

    override fun run() {
        val cfg = ConfigParser().parse(config).let {
            if (dryRun) it.copy(debug = it.debug.copy(dryRun = true)) else it
        }
        DexShield.fromConfig(cfg).protect(input, output, mapping)
        echo("✓ Protección completada: ${output.path}")
    }
}

/** `dexshield analyze --input app.jar` — inventario rápido. */
class AnalyzeCommand : CliktCommand(
    name = "analyze",
    help = "Analiza un JAR/APK e informa métricas básicas"
) {
    private val input by option("--input", "-i", help = "JAR/APK a analizar")
        .file(mustExist = true).required()

    override fun run() {
        val pool = com.dexshield.core.io.JarIO.load(input)
        echo("Archivo:  ${input.name}")
        echo("Clases:   ${pool.size}")
        val pkgs = pool.getAllClasses()
            .map { it.name.substringBeforeLast('/', "(default)") }
            .distinct().size
        echo("Paquetes: $pkgs")
    }
}

/**
 * `dexshield analyze-apk --input app.apk` — inventario del/los DEX **finales**.
 *
 * A diferencia de `analyze` (que lee bytecode JVM de un JAR), esto opera sobre
 * el DEX ya generado por D8/R8 dentro del APK: la vista real de lo que se
 * publica. Base del backend DEX.
 */
class AnalyzeApkCommand : CliktCommand(
    name = "analyze-apk",
    help = "Analiza el/los classes*.dex de un APK/AAB e informa métricas y ofuscación"
) {
    private val input by option("--input", "-i", help = "APK/AAB a analizar")
        .file(mustExist = true, canBeDir = false).required()

    override fun run() {
        val summary = com.dexshield.dex.DexAnalyzer.analyzeApk(input)
        echo("Archivo:  ${input.name}")
        echo(summary.report().trimEnd())
    }
}

/**
 * `dexshield strip-debug -i app.apk -o out.apk` — mutación DEX sobre el APK
 * final: elimina la info de depuración de los `classes*.dex`. El APK de salida
 * queda **sin firmar** (hay que re-firmarlo con `apksigner`).
 */
class StripDebugCommand : CliktCommand(
    name = "strip-debug",
    help = "Elimina la información de depuración de los DEX de un APK (requiere re-firma)"
) {
    private val input by option("--input", "-i", help = "APK de entrada")
        .file(mustExist = true, canBeDir = false).required()
    private val output by option("--output", "-o", help = "APK de salida (sin firmar)")
        .file().required()

    override fun run() {
        val r = com.dexshield.dex.ApkRewriter.stripDebugInfo(input, output)
        echo("✓ DEX reescritos: ${r.dexRewritten}  ·  entradas copiadas: ${r.entriesCopied}")
        if (r.signatureRemoved) {
            echo("⚠ Firma v1 eliminada. Re-firma el APK antes de instalar:")
            echo("    zipalign -p -f 4 ${output.name} aligned.apk")
            echo("    apksigner sign --ks tu-keystore.jks aligned.apk")
        }
    }
}

/**
 * `dexshield encrypt-strings -i app.apk -o out.apk` — encriptación de strings a
 * nivel DEX sobre el APK final (inyecta el runtime `dexrt.S`). El APK de salida
 * queda **sin firmar** (re-firmar con `apksigner`).
 */
class EncryptStringsCommand : CliktCommand(
    name = "encrypt-strings",
    help = "Encripta las cadenas de los DEX de un APK (nivel Dalvik; requiere re-firma)"
) {
    private val input by option("--input", "-i", help = "APK de entrada")
        .file(mustExist = true, canBeDir = false).required()
    private val output by option("--output", "-o", help = "APK de salida (sin firmar)")
        .file().required()

    override fun run() {
        val (apk, enc) = com.dexshield.dex.ApkRewriter.encryptStrings(input, output)
        echo("✓ DEX reescritos: ${apk.dexRewritten}  ·  strings cifradas: ${enc.encrypted}  ·  omitidas (reg≥16): ${enc.skipped}")
        if (apk.signatureRemoved) {
            echo("⚠ Firma v1 eliminada. Re-firma el APK antes de instalar:")
            echo("    zipalign -p -f 4 ${output.name} aligned.apk")
            echo("    apksigner sign --ks tu-keystore.jks aligned.apk")
        }
    }
}

/**
 * `dexshield rename-classes -i app.apk -o out.apk` — renombra clases a nivel DEX
 * en el APK final. El APK de salida queda **sin firmar** (re-firmar con apksigner).
 */
class RenameClassesCommand : CliktCommand(
    name = "rename-classes",
    help = "Renombra clases en los DEX de un APK (nivel Dalvik; requiere re-firma)"
) {
    private val input by option("--input", "-i", help = "APK de entrada")
        .file(mustExist = true, canBeDir = false).required()
    private val output by option("--output", "-o", help = "APK de salida (sin firmar)")
        .file().required()
    private val keep by option("--keep", "-k", help = "Patrón keep (repetible): FQN exacto o prefijo con **")
        .multiple()
    private val mapping by option("--mapping", "-m", help = "Ruta para escribir el mapping.txt")
        .file()

    override fun run() {
        val (apk, map) = com.dexshield.dex.ApkRewriter.renameClasses(input, output, keep)
        echo("✓ DEX reescritos: ${apk.dexRewritten}  ·  clases renombradas: ${map.size}")
        mapping?.let { f ->
            f.writeText(map.toSortedMap().entries.joinToString("\n") { "${it.key} -> ${it.value}:" } + "\n")
            echo("  mapping.txt → ${f.path}")
        }
        if (apk.signatureRemoved) {
            echo("⚠ Firma v1 eliminada. Re-firma el APK antes de instalar (zipalign + apksigner).")
        }
    }
}

/**
 * `dexshield rename-members -i app.apk -o out.apk` — renombra métodos
 * private/static a nivel DEX. APK de salida **sin firmar**.
 */
class RenameMembersCommand : CliktCommand(
    name = "rename-members",
    help = "Renombra métodos private/static en los DEX de un APK (requiere re-firma)"
) {
    private val input by option("--input", "-i").file(mustExist = true, canBeDir = false).required()
    private val output by option("--output", "-o").file().required()
    private val keep by option("--keep", "-k", help = "Clase a excluir (FQN, repetible)").multiple()
    private val mapping by option("--mapping", "-m").file()

    override fun run() {
        val (apk, map) = com.dexshield.dex.ApkRewriter.renameMembers(input, output, keep)
        echo("✓ DEX reescritos: ${apk.dexRewritten}  ·  miembros renombrados: ${map.size} (métodos private/static + campos private/static)")
        mapping?.let { f ->
            f.writeText(map.entries.joinToString("\n") { "${it.key} -> ${it.value}" } + "\n")
            echo("  mapping → ${f.path}")
        }
        if (apk.signatureRemoved) echo("⚠ Firma v1 eliminada. Re-firma antes de instalar.")
    }
}

/**
 * `dexshield rename-virtual -i app.apk -o out.apk` — renombra métodos virtuales
 * seguros (jerarquía totalmente interna) a nivel DEX. APK de salida **sin firmar**.
 */
class RenameVirtualCommand : CliktCommand(
    name = "rename-virtual",
    help = "Renombra métodos virtuales seguros en los DEX de un APK (requiere re-firma)"
) {
    private val input by option("--input", "-i").file(mustExist = true, canBeDir = false).required()
    private val output by option("--output", "-o").file().required()
    private val keep by option("--keep", "-k", help = "Clase a excluir (FQN, repetible)").multiple()
    private val mapping by option("--mapping", "-m").file()

    override fun run() {
        val (apk, map) = com.dexshield.dex.ApkRewriter.renameVirtualMethods(input, output, keep)
        echo("✓ DEX reescritos: ${apk.dexRewritten}  ·  métodos virtuales renombrados: ${map.size}")
        mapping?.let { f ->
            f.writeText(map.entries.joinToString("\n") { "${it.key} -> ${it.value}" } + "\n")
            echo("  mapping → ${f.path}")
        }
        if (apk.signatureRemoved) echo("⚠ Firma v1 eliminada. Re-firma antes de instalar.")
    }
}

/**
 * Deriva las opciones del pipeline DEX desde la config YAML de DexShield,
 * reutilizando las mismas secciones que el pipeline JVM (`obfuscation.*`).
 */
private fun cfgToOptions(cfg: com.dexshield.core.config.DexShieldConfig): com.dexshield.dex.ApkProtector.Options {
    val obf = cfg.obfuscation
    val names = obf.names
    val rasp = cfg.rasp
    return com.dexshield.dex.ApkProtector.Options(
        renameClasses = obf.enabled && names.classes,
        // 'members' cubre métodos direct/static y campos; 'virtual' son los métodos virtuales.
        renameMembers = obf.enabled && (names.methods || names.fields),
        renameVirtual = obf.enabled && names.methods,
        encryptStrings = obf.strings.enabled,
        // strip-debug al ofuscar, salvo build de depuración (debug.verbose).
        stripDebug = obf.enabled && !cfg.debug.verbose,
        autoKeepReflection = names.reflectionAware,
        renameComponents = obf.enabled && names.components,
        obfuscateResources = obf.resources.enabled,
        resourceKeep = obf.resources.keep,
        raspNative = rasp.nativeRasp.enabled && rasp.nativeRasp.injectClass != null,
        raspInjectClass = rasp.nativeRasp.injectClass,
        raspSignatureSha256 = rasp.signatureSha256,
        keep = names.keep
    )
}

/**
 * `dexshield protect-apk -i app.apk -o out.apk` — pipeline DEX completo sobre el
 * APK final: rename clases/miembros/virtuales + encrypt-strings + strip-debug.
 * Con `--config` deriva las opciones de un `dexshield.yml`.
 * APK de salida **sin firmar** (re-firmar con `apksigner`).
 */
class ProtectApkCommand : CliktCommand(
    name = "protect-apk",
    help = "Protege un APK aplicando toda la cadena de transforms DEX (requiere re-firma)"
) {
    private val input by option("--input", "-i").file(mustExist = true, canBeDir = false).required()
    private val output by option("--output", "-o").file().required()
    private val config by option("--config", "-c", help = "dexshield.yml (deriva las opciones)")
        .file(mustExist = true, canBeDir = false)
    private val keep by option("--keep", "-k", help = "Clase/patrón a excluir (repetible)").multiple()
    private val keepFromProguard by option("--keep-from-proguard",
        help = "Lee los -keep class de un proguard-rules.pro y aplica los mismos keeps (repetible)")
        .file(mustExist = true, canBeDir = false).multiple()
    private val mapping by option("--mapping", "-m", help = "Ruta del mapping.txt").file()
    private val evidence by option("--evidence", help = "Escribe un reporte de evidencia (markdown) de lo que se hizo").file()
    private val evidenceGrep by option("--evidence-grep", help = "Regex de patrón sensible a contar antes/después en el DEX (repetible)").multiple()
    private val noRenameClasses by option("--no-rename-classes").flag()
    private val noRenameMembers by option("--no-rename-members").flag()
    private val noRenameVirtual by option("--no-rename-virtual").flag()
    private val noEncryptStrings by option("--no-encrypt-strings").flag()
    private val noStripDebug by option("--no-strip-debug").flag()
    private val noAutoKeep by option("--no-auto-keep",
        help = "Desactiva el keep automático reflection/JNI-aware").flag()
    private val renameComponents by option("--rename-components",
        help = "También renombra Activities/Services y actualiza el manifest").flag()
    private val flattenComponents by option("--flatten-components",
        help = "Mueve los componentes al paquete ofuscado (o.c) en vez de conservar el paquete").flag()
    private val raspClass by option("--rasp-native",
        help = "Inyecta el RASP nativo (.so) y la llamada en <FQN>.onCreate")
    private val raspSignature by option("--rasp-signature",
        help = "SHA-256 (hex) del cert de firma esperado; verificación nativa anti-tamper")
    private val seed by option("--seed",
        help = "Semilla de diversificación (reproducible); por defecto aleatoria por build").long()
    private val targetStrings by option("--target-strings",
        help = "Cifra strings solo en código sensible (cripto/llaves/licencia)").flag()
    private val obfuscateResources by option("--obfuscate-resources",
        help = "Ofusca los nombres en resources.arsc (IDs intactos)").flag()
    private val resourceKeep by option("--resource-keep", help = "Nombre de recurso a preservar (repetible)").multiple()
    // --- Re-firma opt-in (orquesta zipalign+apksigner; DexShield no guarda llaves) ---
    private val sign by option("--sign", help = "Re-firma el APK de salida con --ks (zipalign+apksigner)").flag()
    private val ks by option("--ks", help = "Keystore para --sign").file(mustExist = true, canBeDir = false)
    private val ksPass by option("--ks-pass", help = "Contraseña del keystore (o esquema apksigner: pass:/env:/file:/stdin)")
    private val keyAlias by option("--key-alias", help = "Alias de la llave (opcional)")
    private val keyPass by option("--key-pass", help = "Contraseña de la llave (opcional; o esquema apksigner)")
    private val buildTools by option("--build-tools", help = "Ruta a build-tools/<ver> del SDK (para zipalign/apksigner)")
        .file(mustExist = true, canBeDir = true)

    override fun run() {
        // Base: config YAML si se pasa; si no, todo activado. Los flags --no-*
        // desactivan sobre esa base.
        val base = config?.let { cfgToOptions(ConfigParser().parse(it)) }
            ?: com.dexshield.dex.ApkProtector.Options()
        // Los flags --no-* desactivan; los flags positivos SUMAN a la config base.
        val opts = base.copy(
            renameClasses = base.renameClasses && !noRenameClasses,
            renameMembers = base.renameMembers && !noRenameMembers,
            renameVirtual = base.renameVirtual && !noRenameVirtual,
            encryptStrings = base.encryptStrings && !noEncryptStrings,
            stripDebug = base.stripDebug && !noStripDebug,
            autoKeepReflection = base.autoKeepReflection && !noAutoKeep,
            renameComponents = base.renameComponents || renameComponents,
            flattenComponents = base.flattenComponents || flattenComponents,
            raspNative = base.raspNative || raspClass != null,
            raspInjectClass = raspClass ?: base.raspInjectClass,
            raspSignatureSha256 = raspSignature ?: base.raspSignatureSha256,
            targetStrings = base.targetStrings || targetStrings,
            obfuscateResources = base.obfuscateResources || obfuscateResources,
            resourceKeep = (base.resourceKeep + resourceKeep).distinct(),
            keep = (base.keep + keep + com.dexshield.dex.ProguardKeepParser.keepPatterns(keepFromProguard)).distinct(),
            seed = seed ?: base.seed
        )
        if (keepFromProguard.isNotEmpty()) {
            val derived = com.dexshield.dex.ProguardKeepParser.keepPatterns(keepFromProguard)
            echo("  keeps desde proguard (${keepFromProguard.joinToString { it.name }}): ${derived.size} -> ${derived.take(6).joinToString()}${if (derived.size > 6) " …" else ""}")
        }
        val r = com.dexshield.dex.ApkProtector.protect(input, output, opts)
        val s = r.stats
        echo("✓ Protegido: ${output.name}")
        echo("  DEX: ${s.dexProcessed}  ·  clases: ${s.classesRenamed}  ·  miembros: ${s.membersRenamed}  ·  virtuales: ${s.virtualsRenamed}  ·  strings: ${s.stringsEncrypted}")
        mapping?.let { f ->
            f.writeText(r.mapping.entries.joinToString("\n") { "${it.key} -> ${it.value}" } + "\n")
            echo("  mapping → ${f.path}")
        }
        evidence?.let { f ->
            f.parentFile?.mkdirs()
            f.writeText(com.dexshield.dex.EvidenceReport.build(input, output, r, evidenceGrep))
            echo("  evidencia → ${f.path}")
        }
        if (sign) {
            val keystore = ks ?: throw com.github.ajalt.clikt.core.UsageError("--sign requiere --ks <keystore>")
            try {
                ApkSigner.sign(output, keystore, ksPass, keyAlias, keyPass, buildTools) { echo(it) }
                echo("✓ APK firmado y listo para instalar")
            } catch (e: ApkSigner.SignException) {
                echo("✗ Re-firma fallida: ${e.message}", err = true)
            }
        } else if (r.apk.signatureRemoved) {
            echo("⚠ Firma v1 eliminada. Re-firma antes de instalar (o usa --sign --ks tu.jks):")
            echo("    zipalign -p -f 4 ${output.name} aligned.apk && apksigner sign --ks tu.jks aligned.apk")
        }
    }
}

/**
 * `dexshield verify-apk -i out.apk [--grep <regex>]` — test post-compilación:
 * verifica que el APK está protegido (nombres ofuscados por encima de un umbral
 * y sin patrones sensibles en las cadenas). Sale con código != 0 si falla, para
 * usarse como puerta en un build/CI.
 */
class VerifyApkCommand : CliktCommand(
    name = "verify-apk",
    help = "Verifica que un APK está protegido (nombres ofuscados + sin patrones sensibles). Sale != 0 si falla."
) {
    private val input by option("--input", "-i", help = "APK a verificar")
        .file(mustExist = true, canBeDir = false).required()
    private val minObfuscation by option("--min-obfuscation",
        help = "Proporción mínima de nombres ofuscados [0.0-1.0] (0 = informativo, def)").double().default(0.0)
    private val grep by option("--grep",
        help = "Regex de patrón sensible que NO debe aparecer en el DEX (repetible)").multiple()

    override fun run() {
        val (ok, report) = com.dexshield.dex.EvidenceReport.verify(input, minObfuscation, grep)
        echo(report)
        echo(if (ok) "✓ verify-apk: PROTEGIDO" else "✗ verify-apk: NO PROTEGIDO")
        if (!ok) throw com.github.ajalt.clikt.core.ProgramResult(1)
    }
}

/**
 * `dexshield encrypt-natives -i app.apk -o out.apk` — cifra las librerías nativas
 * `lib/<abi>/lib&lt;name&gt;.so` del APK hacia `assets/dexshield-nat/` (AES). Con `--strip` quita
 * el `.so` en claro; entonces la app debe cargarlas con
 * `com.dexshield.runtime.NativeLoader.load("<nombre>")` en vez de
 * `System.loadLibrary`. APK de salida **sin firmar** (re-firmar con apksigner).
 */
class EncryptNativesCommand : CliktCommand(
    name = "encrypt-natives",
    help = "Cifra las librerías nativas (.so) de un APK hacia assets (requiere NativeLoader + re-firma)"
) {
    private val input by option("--input", "-i").file(mustExist = true, canBeDir = false).required()
    private val output by option("--output", "-o").file().required()
    private val lib by option("--lib", help = "Nombre de librería a cifrar sin 'lib'/'.so' (repetible; vacío = todas)").multiple()
    private val strip by option("--strip", help = "Quita el .so en claro de lib/ (la app debe usar NativeLoader.load)").flag()
    private val seed by option("--seed", help = "Semilla de la clave (reproducible)").long().default(0L)

    private val noInject by option("--no-inject", help = "No inyectar NativeLoader ni reescribir System.loadLibrary").flag()

    override fun run() {
        val n = com.dexshield.dex.ApkRewriter.encryptNatives(input, output, lib.toSet(), seed, strip, !noInject)
        echo("✓ Librerías nativas cifradas: $n  ->  ${output.name}")
        if (!noInject) echo("  NativeLoader inyectado + System.loadLibrary reescrito a NativeLoader.load (carga transparente)")
        echo("⚠ APK sin firmar. Re-firma con apksigner.")
    }
}

/** `dexshield disasm -i app.apk` — desensambla el/los DEX (para análisis/benchmark). */
class DisasmCommand : CliktCommand(
    name = "disasm",
    help = "Desensambla el/los classes*.dex de un APK/dex a texto legible"
) {
    private val input by option("--input", "-i").file(mustExist = true, canBeDir = false).required()

    override fun run() {
        val name = input.name.lowercase()
        val dexes: List<ByteArray> = if (name.endsWith(".dex")) {
            listOf(input.readBytes())
        } else {
            java.util.zip.ZipFile(input).use { zip ->
                zip.entries().asSequence()
                    .filter { !it.isDirectory && it.name.matches(Regex("""classes\d*\.dex""")) }
                    .sortedBy { it.name }
                    .map { e -> zip.getInputStream(e).use { it.readBytes() } }
                    .toList()
            }
        }
        dexes.forEach { echo(com.dexshield.dex.DexDisassembler.disassemble(it)) }
    }
}

/** `dexshield validate --config c.yml` — valida la configuración. */
class ValidateCommand : CliktCommand(
    name = "validate",
    help = "Valida un archivo de configuración sin ejecutar nada"
) {
    private val config by option("--config", "-c").file(mustExist = true).required()

    override fun run() {
        val cfg = ConfigParser().parse(config)
        echo("✓ Configuración válida para proyecto '${cfg.project.name}'")
    }
}

fun main(args: Array<String>) {
    // Registro/licencia: en modo hard puede bloquear; en soft solo informa.
    if (!licenseGate(args)) {
        System.exit(3)
        return
    }
    DexShieldCli()
        .subcommands(
            ProtectCommand(), AnalyzeCommand(), AnalyzeApkCommand(),
            StripDebugCommand(), EncryptStringsCommand(), RenameClassesCommand(),
            RenameMembersCommand(), RenameVirtualCommand(), ProtectApkCommand(), VerifyApkCommand(), EncryptNativesCommand(), DisasmCommand(), ValidateCommand()
        )
        .main(args)
}
