package com.dexshield.core.io

import com.dexshield.core.classpool.ClassPool
import java.io.File
import java.util.jar.JarEntry
import java.util.jar.JarOutputStream

/**
 * Entrada/salida de archivos JAR/APK.
 *
 * DexShield carga las clases y recursos de un JAR de entrada a un [ClassPool],
 * deja que el pipeline los transforme, y reescribe un JAR de salida desde el
 * pool (los recursos pueden haber sido cifrados por el AssetEncryptor).
 */
object JarIO {

    /** Carga todas las entradas `.class` de un JAR a un pool nuevo. */
    fun load(input: File): ClassPool {
        require(input.exists()) { "Archivo de entrada no encontrado: ${input.absolutePath}" }
        return ClassPool.fromJar(input.absolutePath)
    }

    /**
     * Escribe un JAR de salida: serializa cada clase del [pool] y escribe los
     * recursos no-clase tal como están en el pool (posiblemente ya cifrados).
     */
    fun write(pool: ClassPool, output: File) {
        output.parentFile?.mkdirs()

        JarOutputStream(output.outputStream().buffered()).use { jos ->
            // 1. Clases transformadas.
            for (programClass in pool.getAllClasses()) {
                val entryName = programClass.name + ".class"
                jos.putNextEntry(JarEntry(entryName))
                jos.write(pool.toBytecode(programClass))
                jos.closeEntry()
            }

            // 2. Recursos no-clase (assets, META-INF, ...) desde el pool.
            for (name in pool.resourceNames()) {
                val bytes = pool.getResource(name) ?: continue
                jos.putNextEntry(JarEntry(name))
                jos.write(bytes)
                jos.closeEntry()
            }
        }
    }
}
