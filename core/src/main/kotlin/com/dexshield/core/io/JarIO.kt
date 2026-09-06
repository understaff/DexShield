package com.dexshield.core.io

import com.dexshield.core.classpool.ClassPool
import java.io.File
import java.util.jar.JarEntry
import java.util.jar.JarFile
import java.util.jar.JarOutputStream

/**
 * Entrada/salida de archivos JAR/APK.
 *
 * DexShield carga las clases de un JAR de entrada a un [ClassPool], deja que
 * el pipeline las transforme, y reescribe un JAR de salida preservando los
 * recursos no-clase (assets, META-INF, etc.) sin tocarlos.
 */
object JarIO {

    /** Carga todas las entradas `.class` de un JAR a un pool nuevo. */
    fun load(input: File): ClassPool {
        require(input.exists()) { "Archivo de entrada no encontrado: ${input.absolutePath}" }
        return ClassPool.fromJar(input.absolutePath)
    }

    /**
     * Escribe un JAR de salida: serializa cada clase del [pool] y copia
     * verbatim las entradas no-clase del JAR original.
     */
    fun write(pool: ClassPool, originalJar: File, output: File) {
        output.parentFile?.mkdirs()

        JarOutputStream(output.outputStream().buffered()).use { jos ->
            // 1. Clases transformadas.
            for (programClass in pool.getAllClasses()) {
                val entryName = programClass.name + ".class"
                jos.putNextEntry(JarEntry(entryName))
                jos.write(pool.toBytecode(programClass))
                jos.closeEntry()
            }

            // 2. Recursos no-clase del JAR original, copiados sin cambios.
            JarFile(originalJar).use { jar ->
                jar.entries().asSequence()
                    .filter { !it.name.endsWith(".class") && !it.isDirectory }
                    .forEach { entry ->
                        jos.putNextEntry(JarEntry(entry.name))
                        jar.getInputStream(entry).use { it.copyTo(jos) }
                        jos.closeEntry()
                    }
            }
        }
    }
}
