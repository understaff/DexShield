package com.dexshield.transforms.encryption

import com.dexshield.core.classpool.ClassPool
import com.dexshield.core.config.DexShieldConfig
import com.dexshield.core.config.EncryptionConfig
import com.dexshield.core.config.PatternFeature
import com.dexshield.core.config.ProjectConfig
import com.dexshield.runtime.EncryptedClassLoader
import io.kotest.core.spec.style.StringSpec
import io.kotest.matchers.booleans.shouldBeFalse
import io.kotest.matchers.booleans.shouldBeTrue
import io.kotest.matchers.nulls.shouldNotBeNull
import io.kotest.matchers.shouldBe
import org.objectweb.asm.ClassWriter
import org.objectweb.asm.Opcodes
import java.net.URLClassLoader
import java.nio.file.Files

/** Clase con `static String reveal()` que devuelve [value]. */
private fun revealClass(internalName: String, value: String): ByteArray {
    val cw = ClassWriter(ClassWriter.COMPUTE_FRAMES)
    cw.visit(Opcodes.V1_8, Opcodes.ACC_PUBLIC, internalName, null, "java/lang/Object", null)
    cw.visitMethod(Opcodes.ACC_PUBLIC or Opcodes.ACC_STATIC, "reveal", "()Ljava/lang/String;", null, null).apply {
        visitCode(); visitLdcInsn(value); visitInsn(Opcodes.ARETURN); visitMaxs(1, 0); visitEnd()
    }
    cw.visitEnd()
    return cw.toByteArray()
}

private fun classEncConfig(pattern: String, excludes: List<String> = emptyList()) = DexShieldConfig(
    project = ProjectConfig("test"),
    encryption = EncryptionConfig(
        classes = PatternFeature(enabled = true, pattern = pattern, excludes = excludes)
    )
)

class ClassEncryptorTest : StringSpec({

    "cifra la clase a un recurso .dxenc, la quita del pool e inyecta el loader" {
        val pool = ClassPool()
        pool.addClass(revealClass("com/example/Secret", "hi"))
        pool.addClass(revealClass("com/example/Keep", "keep"))

        val enc = ClassEncryptor()
        enc.apply(pool, classEncConfig(pattern = "com.example.Secret"))

        enc.count shouldBe 1
        // La clase en claro ya no esta; su recurso cifrado si.
        (pool.getClass("com/example/Secret") == null).shouldBeTrue()
        val dxenc = pool.getResource("com/example/Secret.dxenc").shouldNotBeNull()
        // No es bytecode en claro (no empieza con 0xCAFEBABE).
        (dxenc[0] == 0xCA.toByte() && dxenc[1] == 0xFE.toByte()).shouldBeFalse()
        // La clase no incluida permanece.
        pool.getClass("com/example/Keep").shouldNotBeNull()
        // Loader inyectado.
        pool.getClass(ClassEncryptorRef.INTERNAL_NAME).shouldNotBeNull()
    }

    "end-to-end: la clase cifrada se carga y ejecuta via EncryptedClassLoader" {
        val pool = ClassPool()
        pool.addClass(revealClass("com/example/Secret", "descifrado-ok"))

        ClassEncryptor().apply(pool, classEncConfig(pattern = "com.example.**"))

        // Escribir el recurso .dxenc a un dir temporal servido por un URLClassLoader.
        val tmp = Files.createTempDirectory("clsenc")
        val encFile = tmp.resolve("com/example/Secret.dxenc")
        Files.createDirectories(encFile.parent)
        Files.write(encFile, pool.getResource("com/example/Secret.dxenc")!!)

        URLClassLoader(arrayOf(tmp.toUri().toURL()), this::class.java.classLoader).use { parent ->
            val loader = EncryptedClassLoader(parent)
            val cls = loader.loadClass("com.example.Secret")
            cls.getMethod("reveal").invoke(null) shouldBe "descifrado-ok"
        }
    }

    "nunca cifra los runtimes de DexShield" {
        val pool = ClassPool()
        pool.addClass(revealClass("com/example/Secret", "x"))
        // Simular un runtime ya presente.
        pool.addClass(revealClass(StringRuntimeRef.INTERNAL_NAME, "rt"))

        ClassEncryptor().apply(pool, classEncConfig(pattern = "com.**"))

        // El runtime sigue siendo una clase (no cifrado).
        pool.getClass(StringRuntimeRef.INTERNAL_NAME).shouldNotBeNull()
    }

    "no está habilitado si classes.enabled=false" {
        ClassEncryptor().isEnabled(DexShieldConfig(project = ProjectConfig("t"))).shouldBeFalse()
    }
})
