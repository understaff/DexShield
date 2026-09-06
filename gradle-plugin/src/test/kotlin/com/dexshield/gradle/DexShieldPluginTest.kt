package com.dexshield.gradle

import io.kotest.core.spec.style.StringSpec
import io.kotest.matchers.booleans.shouldBeTrue
import io.kotest.matchers.nulls.shouldNotBeNull
import io.kotest.matchers.shouldBe
import io.kotest.matchers.types.shouldBeInstanceOf
import org.gradle.testfixtures.ProjectBuilder
import org.objectweb.asm.ClassWriter
import org.objectweb.asm.Opcodes
import java.nio.file.Files
import java.util.jar.JarEntry
import java.util.jar.JarFile
import java.util.jar.JarOutputStream

private fun simpleClass(name: String): ByteArray {
    val cw = ClassWriter(ClassWriter.COMPUTE_FRAMES)
    cw.visit(Opcodes.V1_8, Opcodes.ACC_PUBLIC, name, null, "java/lang/Object", null)
    cw.visitMethod(Opcodes.ACC_PUBLIC, "<init>", "()V", null, null).apply {
        visitCode(); visitVarInsn(Opcodes.ALOAD, 0)
        visitMethodInsn(Opcodes.INVOKESPECIAL, "java/lang/Object", "<init>", "()V", false)
        visitInsn(Opcodes.RETURN); visitMaxs(1, 1); visitEnd()
    }
    cw.visitEnd()
    return cw.toByteArray()
}

class DexShieldPluginTest : StringSpec({

    "el plugin registra la extensión y la tarea" {
        val project = ProjectBuilder.builder().build()
        project.pluginManager.apply(DexShieldPlugin::class.java)

        project.extensions.findByName("dexshield").shouldNotBeNull()

        val task = project.tasks.findByName("dexshieldProtect")
        task.shouldNotBeNull()
        task.shouldBeInstanceOf<DexShieldTask>()
        task.group shouldBe "dexshield"
    }

    "la tarea protege un JAR real end-to-end" {
        val dir = Files.createTempDirectory("plugin-it")
        val inputJar = dir.resolve("app.jar").toFile()
        val outputJar = dir.resolve("app-protected.jar").toFile()
        val configFile = dir.resolve("dexshield.yml").toFile()

        // JAR de entrada.
        JarOutputStream(inputJar.outputStream()).use { jos ->
            jos.putNextEntry(JarEntry("com/example/Internal.class"))
            jos.write(simpleClass("com/example/Internal")); jos.closeEntry()
        }

        // Config: ofuscar nombres.
        configFile.writeText(
            """
            project:
              name: plugin-it
            obfuscation:
              enabled: true
              names:
                classes: true
            """.trimIndent()
        )

        // Configurar el plugin en un Project de prueba.
        val project = ProjectBuilder.builder().withProjectDir(dir.toFile()).build()
        project.pluginManager.apply(DexShieldPlugin::class.java)
        val ext = project.extensions.getByType(DexShieldExtension::class.java)
        ext.configFile.fileValue(configFile)
        ext.inputJar.fileValue(inputJar)
        ext.outputJar.fileValue(outputJar)

        // Ejecutar la acción de la tarea directamente.
        val task = project.tasks.getByName("dexshieldProtect") as DexShieldTask
        task.protect()

        // Verificar salida: la clase interna fue renombrada.
        outputJar.exists().shouldBeTrue()
        val entries = JarFile(outputJar).use { it.entries().asSequence().map { e -> e.name }.toSet() }
        entries.contains("com/example/Internal.class") shouldBe false
        entries.any { it.endsWith(".class") }.shouldBeTrue()
    }
})
