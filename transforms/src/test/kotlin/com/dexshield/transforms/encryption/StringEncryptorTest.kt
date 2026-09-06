package com.dexshield.transforms.encryption

import com.dexshield.core.classpool.ClassPool
import com.dexshield.core.config.DexShieldConfig
import com.dexshield.core.config.ObfuscationConfig
import com.dexshield.core.config.ProjectConfig
import com.dexshield.core.config.StringObfuscationConfig
import io.kotest.core.spec.style.StringSpec
import io.kotest.matchers.booleans.shouldBeTrue
import io.kotest.matchers.ints.shouldBeGreaterThan
import io.kotest.matchers.nulls.shouldNotBeNull
import io.kotest.matchers.shouldBe
import org.objectweb.asm.ClassWriter
import org.objectweb.asm.Opcodes

/** Clase con un método estático `reveal()` que devuelve una constante String. */
private fun classWithSecret(internalName: String, secret: String): ByteArray {
    val cw = ClassWriter(ClassWriter.COMPUTE_FRAMES)
    cw.visit(Opcodes.V1_8, Opcodes.ACC_PUBLIC, internalName, null, "java/lang/Object", null)
    cw.visitMethod(Opcodes.ACC_PUBLIC or Opcodes.ACC_STATIC, "reveal", "()Ljava/lang/String;", null, null).apply {
        visitCode()
        visitLdcInsn(secret)
        visitInsn(Opcodes.ARETURN)
        visitMaxs(1, 0)
        visitEnd()
    }
    cw.visitEnd()
    return cw.toByteArray()
}

/** ClassLoader in-memory: delega al padre y, si falla, define desde el mapa. */
private class MapClassLoader(parent: ClassLoader) : ClassLoader(parent) {
    val defs = mutableMapOf<String, ByteArray>()
    override fun findClass(name: String): Class<*> {
        val bytes = defs[name] ?: throw ClassNotFoundException(name)
        return defineClass(name, bytes, 0, bytes.size)
    }
}

private fun stringEncryptionConfig(excludes: List<String> = emptyList()) = DexShieldConfig(
    project = ProjectConfig("test"),
    obfuscation = ObfuscationConfig(
        strings = StringObfuscationConfig(enabled = true, excludes = excludes)
    )
)

class StringEncryptorTest : StringSpec({

    "cifra literales y añade el runtime al pool" {
        val pool = ClassPool()
        pool.addClass(classWithSecret("com/example/Secret", "TOP_SECRET"))

        val encryptor = StringEncryptor()
        encryptor.apply(pool, stringEncryptionConfig())

        encryptor.count shouldBeGreaterThan 0
        pool.getClass(StringRuntimeRef.INTERNAL_NAME).shouldNotBeNull()
    }

    "el literal en claro desaparece del bytecode de salida" {
        val pool = ClassPool()
        pool.addClass(classWithSecret("com/example/Secret", "PLAINTEXT_MARKER"))

        StringEncryptor().apply(pool, stringEncryptionConfig())

        val secret = pool.getClass("com/example/Secret")!!
        val bytes = pool.toBytecode(secret)
        val asText = String(bytes, Charsets.ISO_8859_1)
        asText.contains("PLAINTEXT_MARKER") shouldBe false
    }

    "el string se descifra correctamente al ejecutar (end-to-end)" {
        val pool = ClassPool()
        pool.addClass(classWithSecret("com/example/Secret", "TOP_SECRET"))

        StringEncryptor().apply(pool, stringEncryptionConfig())

        // Serializar clase transformada + runtime y ejecutar de verdad.
        val secretBytes = pool.toBytecode(pool.getClass("com/example/Secret")!!)
        val runtimeBytes = pool.toBytecode(pool.getClass(StringRuntimeRef.INTERNAL_NAME)!!)

        val loader = MapClassLoader(this::class.java.classLoader)
        loader.defs["com.example.Secret"] = secretBytes
        loader.defs["com.dexshield.runtime.StringRuntime"] = runtimeBytes

        val cls = loader.loadClass("com.example.Secret")
        val result = cls.getMethod("reveal").invoke(null)
        result shouldBe "TOP_SECRET"
    }

    "respeta la lista de excludes" {
        val pool = ClassPool()
        pool.addClass(classWithSecret("com/example/debug/Log", "DONT_TOUCH"))

        val encryptor = StringEncryptor()
        encryptor.apply(pool, stringEncryptionConfig(excludes = listOf("com.example.debug.**")))

        // No se cifró nada de la clase excluida.
        val cls = pool.getClass("com/example/debug/Log")!!
        val bytes = pool.toBytecode(cls)
        String(bytes, Charsets.ISO_8859_1).contains("DONT_TOUCH").shouldBeTrue()
    }

    "no está habilitado si strings.enabled=false" {
        val encryptor = StringEncryptor()
        val disabled = DexShieldConfig(project = ProjectConfig("t"))
        encryptor.isEnabled(disabled) shouldBe false
    }

    // Documenta la limitación conocida: los literales dentro de un
    // invokedynamic (StringConcatFactory) NO se cifran. Si algún día se
    // implementa el soporte, este test debe actualizarse.
    "LIMITACIÓN: no cifra literales dentro de invokedynamic concat" {
        // Método con concatenación: javac lo compilaría con invokedynamic,
        // pero aquí emitimos el patrón equivalente con un InvokeDynamicInsnNode
        // cuyo recipe lleva el literal, para verificar que el encryptor no lo toca.
        val cw = ClassWriter(ClassWriter.COMPUTE_FRAMES)
        cw.visit(Opcodes.V1_8, Opcodes.ACC_PUBLIC, "com/example/Concat", null, "java/lang/Object", null)
        val handle = org.objectweb.asm.Handle(
            Opcodes.H_INVOKESTATIC,
            "java/lang/invoke/StringConcatFactory",
            "makeConcatWithConstants",
            "(Ljava/lang/invoke/MethodHandles\$Lookup;Ljava/lang/String;" +
                "Ljava/lang/invoke/MethodType;Ljava/lang/String;[Ljava/lang/Object;)" +
                "Ljava/lang/invoke/CallSite;",
            false
        )
        cw.visitMethod(Opcodes.ACC_PUBLIC or Opcodes.ACC_STATIC, "build", "()Ljava/lang/String;", null, null).apply {
            visitCode()
            // recipe con el literal "RECIPE_LITERAL" embebido
            visitInvokeDynamicInsn("makeConcatWithConstants", "()Ljava/lang/String;", handle, "RECIPE_LITERAL")
            visitInsn(Opcodes.ARETURN)
            visitMaxs(1, 0)
            visitEnd()
        }
        cw.visitEnd()

        val pool = ClassPool()
        pool.addClass(cw.toByteArray())

        StringEncryptor().apply(pool, stringEncryptionConfig())

        // El literal del recipe sobrevive (limitación documentada).
        val bytes = pool.toBytecode(pool.getClass("com/example/Concat")!!)
        String(bytes, Charsets.ISO_8859_1).contains("RECIPE_LITERAL") shouldBe true
    }
})
