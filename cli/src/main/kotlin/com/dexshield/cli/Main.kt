package com.dexshield.cli

import com.github.ajalt.clikt.core.CliktCommand
import com.github.ajalt.clikt.core.subcommands
import com.github.ajalt.clikt.parameters.options.default
import com.github.ajalt.clikt.parameters.options.flag
import com.github.ajalt.clikt.parameters.options.option
import com.github.ajalt.clikt.parameters.options.required
import com.github.ajalt.clikt.parameters.types.file
import com.dexshield.core.config.ConfigParser
import com.dexshield.transforms.DexShield
import java.io.File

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
    DexShieldCli()
        .subcommands(ProtectCommand(), AnalyzeCommand(), ValidateCommand())
        .main(args)
}
