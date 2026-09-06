package com.dexshield.gradle

import com.dexshield.core.config.ConfigParser
import com.dexshield.transforms.DexShield
import org.gradle.api.DefaultTask
import org.gradle.api.file.RegularFileProperty
import org.gradle.api.tasks.InputFile
import org.gradle.api.tasks.Optional
import org.gradle.api.tasks.OutputFile
import org.gradle.api.tasks.TaskAction

/**
 * Tarea Gradle que ejecuta el pipeline de protección de DexShield.
 *
 * Declara sus entradas/salidas con las anotaciones de Gradle para que el
 * build las cachee correctamente: si ni la config ni el JAR de entrada
 * cambian, la tarea se salta (UP-TO-DATE).
 */
abstract class DexShieldTask : DefaultTask() {

    @get:InputFile
    abstract val configFile: RegularFileProperty

    @get:InputFile
    abstract val inputJar: RegularFileProperty

    @get:OutputFile
    abstract val outputJar: RegularFileProperty

    @get:[OutputFile Optional]
    abstract val mappingFile: RegularFileProperty

    @TaskAction
    fun protect() {
        val config = ConfigParser().parse(configFile.get().asFile)
        val input = inputJar.get().asFile
        val output = outputJar.get().asFile
        val mapping = mappingFile.orNull?.asFile

        logger.lifecycle("DexShield: protegiendo ${input.name} -> ${output.name}")
        DexShield.fromConfig(config).protect(input, output, mapping)
        logger.lifecycle("DexShield: escrito ${output.absolutePath}")
    }
}
