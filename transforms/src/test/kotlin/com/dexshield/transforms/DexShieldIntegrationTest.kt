package com.dexshield.transforms

import com.dexshield.core.classpool.ClassPool
import com.dexshield.core.config.DexShieldConfig
import com.dexshield.core.config.NameObfuscationConfig
import com.dexshield.core.config.ObfuscationConfig
import com.dexshield.core.config.ProjectConfig
import com.dexshield.core.config.StringObfuscationConfig
import io.kotest.core.spec.style.StringSpec
import io.kotest.matchers.booleans.shouldBeTrue
import io.kotest.matchers.shouldBe
import io.kotest.matchers.string.shouldContain
import org.objectweb.asm.ClassWriter
import org.objectweb.asm.Opcodes
import java.net.URLClassLoader
import java.nio.file.Files
import java.util.jar.JarEntry
import java.util.jar.JarFile
import java.util.jar.JarOutputStream

private fun sampleClass(name: String): ByteArray {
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

/** Clase con `reveal()` estático que devuelve una constante String. */
private fun revealClass(internalName: String, secret: String): ByteArray {
    val cw = ClassWriter(ClassWriter.COMPUTE_FRAMES)
    cw.visit(Opcodes.V1_8, Opcodes.ACC_PUBLIC, internalName, null, "java/lang/Object", null)
    cw.visitMethod(Opcodes.ACC_PUBLIC or Opcodes.ACC_STATIC, "reveal", "()Ljava/lang/String;", null, null).apply {
        visitCode(); visitLdcInsn(secret); visitInsn(Opcodes.ARETURN); visitMaxs(1, 0); visitEnd()
    }
    cw.visitEnd()
    return cw.toByteArray()
}

class DexShieldIntegrationTest : StringSpec({

    "flujo completo: JAR entrada -> protección -> JAR salida + mapping + assets intactos" {
        val tmp = Files.createTempDirectory("dexshield-it")
        val inputJar = tmp.resolve("app.jar").toFile()
        val outputJar = tmp.resolve("app-protected.jar").toFile()
        val mappingFile = tmp.resolve("mapping.txt").toFile()

        // 1. Construir JAR de entrada con 2 clases + 1 asset.
        JarOutputStream(inputJar.outputStream()).use { jos ->
            jos.putNextEntry(JarEntry("com/example/App.class"))
            jos.write(sampleClass("com/example/App")); jos.closeEntry()

            jos.putNextEntry(JarEntry("com/example/api/Public.class"))
            jos.write(sampleClass("com/example/api/Public")); jos.closeEntry()

            jos.putNextEntry(JarEntry("assets/config.txt"))
            jos.write("keep-me".toByteArray()); jos.closeEntry()
        }

        // 2. Config: ofuscar todo menos com.example.api.**
        val config = DexShieldConfig(
            project = ProjectConfig("integration-test"),
            obfuscation = ObfuscationConfig(
                enabled = true,
                names = NameObfuscationConfig(keep = listOf("com.example.api.**"))
            )
        )

        // 3. Ejecutar.
        DexShield.fromConfig(config).protect(inputJar, outputJar, mappingFile)

        // 4. Verificaciones.
        outputJar.exists().shouldBeTrue()
        mappingFile.exists().shouldBeTrue()

        val entries = JarFile(outputJar).use { it.entries().asSequence().map { e -> e.name }.toSet() }

        // La API pública se preserva.
        entries.contains("com/example/api/Public.class").shouldBeTrue()
        // La clase App fue renombrada (ya no está con su nombre original).
        entries.contains("com/example/App.class") shouldBe false
        // El asset se copió verbatim.
        entries.contains("assets/config.txt").shouldBeTrue()

        // El asset conserva su contenido.
        val assetBytes = JarFile(outputJar).use { jar ->
            jar.getInputStream(jar.getEntry("assets/config.txt")).readBytes()
        }
        String(assetBytes) shouldBe "keep-me"

        // El mapping registra el renombramiento de App.
        mappingFile.readText() shouldContain "com.example.App -> com.example.a:"

        // Las clases de salida son bytecode válido recargable.
        val reloaded = ClassPool.fromJar(outputJar.absolutePath)
        reloaded.size shouldBe 2
    }

    "pipeline completo (ofuscación + cifrado) produce un JAR ejecutable" {
        val tmp = Files.createTempDirectory("dexshield-e2e")
        val inputJar = tmp.resolve("app.jar").toFile()
        val outputJar = tmp.resolve("app-protected.jar").toFile()

        // Clase con un secreto; la mantenemos en 'keep' para invocarla por nombre.
        JarOutputStream(inputJar.outputStream()).use { jos ->
            jos.putNextEntry(JarEntry("com/example/Secret.class"))
            jos.write(revealClass("com/example/Secret", "TOP_SECRET")); jos.closeEntry()
        }

        val config = DexShieldConfig(
            project = ProjectConfig("e2e"),
            obfuscation = ObfuscationConfig(
                enabled = true,
                names = NameObfuscationConfig(keep = listOf("com.example.**")),
                strings = StringObfuscationConfig(enabled = true)
            )
        )

        DexShield.fromConfig(config).protect(inputJar, outputJar)

        // El JAR de salida contiene la clase (nombre preservado) + el runtime.
        val entries = JarFile(outputJar).use { it.entries().asSequence().map { e -> e.name }.toSet() }
        entries.contains("com/example/Secret.class").shouldBeTrue()
        entries.contains("com/dexshield/runtime/StringRuntime.class").shouldBeTrue()

        // El literal cifrado no aparece en claro en el JAR.
        val secretEntryBytes = JarFile(outputJar).use { jar ->
            jar.getInputStream(jar.getEntry("com/example/Secret.class")).readBytes()
        }
        String(secretEntryBytes, Charsets.ISO_8859_1).contains("TOP_SECRET") shouldBe false

        // Ejecutar el JAR de verdad: reveal() debe descifrar y devolver el secreto.
        // Parent = platform loader para forzar el uso de las clases del JAR
        // (y no las del classpath de test), conservando acceso a javax.crypto.
        URLClassLoader(arrayOf(outputJar.toURI().toURL()), ClassLoader.getPlatformClassLoader()).use { loader ->
            val cls = loader.loadClass("com.example.Secret")
            val result = cls.getMethod("reveal").invoke(null)
            result shouldBe "TOP_SECRET"
        }
    }
})
