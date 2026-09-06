package com.dexshield.transforms

import com.dexshield.core.config.ConfigParser
import com.dexshield.core.config.DexShieldConfig
import com.dexshield.core.io.JarIO
import com.dexshield.core.pipeline.Pipeline
import com.dexshield.transforms.encryption.AssetEncryptor
import com.dexshield.transforms.encryption.ClassEncryptor
import com.dexshield.transforms.encryption.StringEncryptor
import com.dexshield.transforms.obfuscation.ControlFlowObfuscator
import com.dexshield.transforms.obfuscation.MappingWriter
import com.dexshield.transforms.obfuscation.NameObfuscator
import com.dexshield.transforms.rasp.RaspInjector
import org.apache.logging.log4j.LogManager
import java.io.File

/**
 * Fachada principal de DexShield: el punto de entrada de la API pública.
 *
 * Orquesta el flujo completo de protección:
 *   1. Cargar clases del JAR/APK de entrada a un ClassPool.
 *   2. Construir y ejecutar el pipeline de transformaciones según la config.
 *   3. Escribir el JAR/APK de salida + el `mapping.txt`.
 *
 * Uso simple:
 * ```
 * DexShield.fromConfig(File("dexshield.yml"))
 *     .protect(File("app.jar"), File("app-protected.jar"))
 * ```
 */
class DexShield(private val config: DexShieldConfig) {

    private val log = LogManager.getLogger(DexShield::class.java)
    private val nameObfuscator = NameObfuscator()
    private val stringEncryptor = StringEncryptor()
    private val controlFlowObfuscator = ControlFlowObfuscator()
    private val assetEncryptor = AssetEncryptor()
    private val classEncryptor = ClassEncryptor()
    private val raspInjector = RaspInjector()

    /** Ejecuta el pipeline sobre [input] y produce [output]. */
    fun protect(input: File, output: File, mappingFile: File? = null) {
        log.info("Protegiendo {} -> {}", input.name, output.name)

        val pool = JarIO.load(input)
        log.info("Cargadas {} clases", pool.size)

        val pipeline = Pipeline(config)
            .register(nameObfuscator)
            .register(stringEncryptor)
            .register(controlFlowObfuscator)
            .register(assetEncryptor)
            .register(raspInjector)
            .register(classEncryptor)

        val result = pipeline.execute(pool)

        if (!config.debug.dryRun) {
            JarIO.write(result, output)
            log.info("Escrito {}", output.absolutePath)

            val mapOut = mappingFile ?: File(output.parentFile, "mapping.txt")
            MappingWriter().write(nameObfuscator.mapping, mapOut)
            log.info("Mapping escrito en {}", mapOut.absolutePath)
        }

        if (config.debug.profile) {
            pipeline.printStatistics()
        }
    }

    companion object {
        fun fromConfig(configFile: File): DexShield =
            DexShield(ConfigParser().parse(configFile))

        fun fromConfig(config: DexShieldConfig): DexShield =
            DexShield(config)
    }
}
