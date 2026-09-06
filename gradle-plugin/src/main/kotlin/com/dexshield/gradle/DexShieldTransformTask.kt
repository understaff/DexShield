package com.dexshield.gradle

import com.dexshield.core.classpool.ClassPool
import com.dexshield.core.config.ConfigParser
import com.dexshield.transforms.DexShield
import org.gradle.api.DefaultTask
import org.gradle.api.file.Directory
import org.gradle.api.file.RegularFile
import org.gradle.api.file.RegularFileProperty
import org.gradle.api.provider.ListProperty
import org.gradle.api.tasks.InputFile
import org.gradle.api.tasks.InputFiles
import org.gradle.api.tasks.OutputFile
import org.gradle.api.tasks.PathSensitive
import org.gradle.api.tasks.PathSensitivity
import org.gradle.api.tasks.TaskAction
import java.util.jar.JarEntry
import java.util.jar.JarFile
import java.util.jar.JarOutputStream

/**
 * Tarea de transformación de variante Android.
 *
 * Se cablea al artefacto [com.android.build.api.artifact.ScopedArtifact.CLASSES]
 * (scope PROJECT) mediante la Artifacts API de AGP, de modo que corre DESPUÉS de
 * `kotlinc`/`javac` y ANTES de R8/D8. AGP entrega las clases del proyecto como una
 * lista de JARs y una lista de directorios; la tarea produce un ÚNICO JAR con el
 * bytecode ya protegido, que AGP inyecta de vuelta en el pipeline hacia R8.
 *
 * Por diseño en esta integración DexShield NO renombra (esa fase la hace R8, que ya
 * está activo en el build): sólo cifra strings y ofusca control-flow. El renombrado
 * se apaga vía `dexshield.yml`.
 */
abstract class DexShieldTransformTask : DefaultTask() {

    @get:InputFiles
    @get:PathSensitive(PathSensitivity.RELATIVE)
    abstract val allJars: ListProperty<RegularFile>

    @get:InputFiles
    @get:PathSensitive(PathSensitivity.RELATIVE)
    abstract val allDirectories: ListProperty<Directory>

    @get:InputFile
    @get:PathSensitive(PathSensitivity.RELATIVE)
    abstract val configFile: RegularFileProperty

    @get:OutputFile
    abstract val output: RegularFileProperty

    @get:OutputFile
    abstract val mappingFile: RegularFileProperty

    @TaskAction
    fun transform() {
        val pool = ClassPool()

        // 1. Clases desde los JARs de entrada (código del proyecto empaquetado).
        for (rf in allJars.get()) {
            JarFile(rf.asFile).use { jar ->
                jar.entries().asSequence().filter { !it.isDirectory }.forEach { e ->
                    val bytes = jar.getInputStream(e).use { it.readBytes() }
                    if (e.name.endsWith(".class")) pool.addClass(bytes)
                    else pool.addResource(e.name, bytes)
                }
            }
        }

        // 2. Clases desde los directorios de salida de los compiladores.
        for (dir in allDirectories.get()) {
            val root = dir.asFile
            root.walkTopDown().filter { it.isFile }.forEach { f ->
                val rel = root.toURI().relativize(f.toURI()).path
                val bytes = f.readBytes()
                if (rel.endsWith(".class")) pool.addClass(bytes)
                else pool.addResource(rel, bytes)
            }
        }

        logger.lifecycle("DexShield(AGP): ${pool.size} clases del proyecto -> protegiendo (strings + control-flow)")

        val config = ConfigParser().parse(configFile.get().asFile)
        val result = DexShield.fromConfig(config)
            .protectPool(pool, mappingFile.get().asFile)

        // 3. Serializar el pool protegido a un único JAR de salida.
        val outFile = output.get().asFile
        outFile.parentFile?.mkdirs()
        JarOutputStream(outFile.outputStream().buffered()).use { jos ->
            for (pc in result.getAllClasses()) {
                jos.putNextEntry(JarEntry(pc.name + ".class"))
                jos.write(result.toBytecode(pc))
                jos.closeEntry()
            }
            for (name in result.resourceNames()) {
                val bytes = result.getResource(name) ?: continue
                jos.putNextEntry(JarEntry(name))
                jos.write(bytes)
                jos.closeEntry()
            }
        }
        logger.lifecycle("DexShield(AGP): escrito ${outFile.absolutePath}")
    }
}
