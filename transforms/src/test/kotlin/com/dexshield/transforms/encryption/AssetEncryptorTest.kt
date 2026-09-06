package com.dexshield.transforms.encryption

import com.dexshield.core.classpool.ClassPool
import com.dexshield.core.config.DexShieldConfig
import com.dexshield.core.config.EncryptionConfig
import com.dexshield.core.config.PatternFeature
import com.dexshield.core.config.ProjectConfig
import io.kotest.core.spec.style.StringSpec
import io.kotest.matchers.booleans.shouldBeFalse
import io.kotest.matchers.booleans.shouldBeTrue
import io.kotest.matchers.nulls.shouldNotBeNull
import io.kotest.matchers.shouldBe
import org.objectweb.asm.ClassWriter
import org.objectweb.asm.Opcodes
import org.objectweb.asm.Type
import java.io.ByteArrayInputStream
import java.io.InputStream

/** Clase con `static InputStream open()` que hace getResourceAsStream de un asset. */
private fun readerClass(internalName: String, resourcePath: String): ByteArray {
    val cw = ClassWriter(ClassWriter.COMPUTE_FRAMES)
    cw.visit(Opcodes.V1_8, Opcodes.ACC_PUBLIC, internalName, null, "java/lang/Object", null)
    cw.visitMethod(Opcodes.ACC_PUBLIC or Opcodes.ACC_STATIC, "open", "()Ljava/io/InputStream;", null, null).apply {
        visitCode()
        visitLdcInsn(Type.getObjectType(internalName))          // Reader.class
        visitLdcInsn(resourcePath)                              // "/assets/secret.txt"
        visitMethodInsn(
            Opcodes.INVOKEVIRTUAL, "java/lang/Class",
            "getResourceAsStream", "(Ljava/lang/String;)Ljava/io/InputStream;", false
        )
        visitInsn(Opcodes.ARETURN)
        visitMaxs(2, 0)
        visitEnd()
    }
    cw.visitEnd()
    return cw.toByteArray()
}

/** ClassLoader que sirve clases y recursos desde mapas en memoria. */
private class AssetMapClassLoader(parent: ClassLoader) : ClassLoader(parent) {
    val classes = mutableMapOf<String, ByteArray>()
    val resources = mutableMapOf<String, ByteArray>()
    override fun findClass(name: String): Class<*> {
        val b = classes[name] ?: throw ClassNotFoundException(name)
        return defineClass(name, b, 0, b.size)
    }
    override fun getResourceAsStream(name: String): InputStream? {
        val key = name.removePrefix("/")
        val res = resources[key] ?: return super.getResourceAsStream(name)
        return ByteArrayInputStream(res)
    }
}

private fun assetConfig(pattern: String = "assets/**", excludes: List<String> = emptyList()) =
    DexShieldConfig(
        project = ProjectConfig("test"),
        encryption = EncryptionConfig(
            assets = PatternFeature(enabled = true, pattern = pattern, excludes = excludes)
        )
    )

class AssetEncryptorTest : StringSpec({

    "cifra el recurso (magic + AES), sin el texto en claro, e inyecta el runtime" {
        val pool = ClassPool()
        pool.addResource("assets/secret.txt", "hola-secreto".toByteArray())
        pool.addResource("assets/keep.txt", "publico".toByteArray())

        val enc = AssetEncryptor()
        enc.apply(pool, assetConfig(pattern = "assets/secret.txt"))

        enc.count shouldBe 1
        pool.getClass(AssetRuntimeRef.INTERNAL_NAME).shouldNotBeNull()

        val encrypted = pool.getResource("assets/secret.txt")!!
        // Empieza con el magic header.
        encrypted.copyOfRange(0, 4).toList() shouldBe AssetRuntimeRef.MAGIC.toList()
        // El texto en claro desaparecio.
        String(encrypted, Charsets.ISO_8859_1).contains("hola-secreto") shouldBe false
        // El recurso no incluido queda intacto.
        String(pool.getResource("assets/keep.txt")!!) shouldBe "publico"
    }

    "end-to-end: la llamada reescrita descifra el asset en runtime" {
        val pool = ClassPool()
        pool.addClass(readerClass("com/example/Reader", "/assets/secret.txt"))
        pool.addResource("assets/secret.txt", "contenido-super-secreto".toByteArray())

        AssetEncryptor().apply(pool, assetConfig())

        // Serializar clase + runtime, y montar el loader con el recurso cifrado.
        val loader = AssetMapClassLoader(this::class.java.classLoader)
        loader.classes["com.example.Reader"] = pool.toBytecode(pool.getClass("com/example/Reader")!!)
        loader.classes["com.dexshield.runtime.AssetRuntime"] =
            pool.toBytecode(pool.getClass(AssetRuntimeRef.INTERNAL_NAME)!!)
        loader.resources["assets/secret.txt"] = pool.getResource("assets/secret.txt")!!

        val cls = loader.loadClass("com.example.Reader")
        val stream = cls.getMethod("open").invoke(null) as InputStream
        val content = stream.readBytes().toString(Charsets.UTF_8)

        content shouldBe "contenido-super-secreto"
    }

    "respeta excludes" {
        val pool = ClassPool()
        pool.addResource("assets/debug.txt", "no-cifrar".toByteArray())

        val enc = AssetEncryptor()
        enc.apply(pool, assetConfig(pattern = "assets/**", excludes = listOf("assets/debug.txt")))

        enc.count shouldBe 0
        String(pool.getResource("assets/debug.txt")!!) shouldBe "no-cifrar"
    }

    "no está habilitado si assets.enabled=false" {
        AssetEncryptor().isEnabled(DexShieldConfig(project = ProjectConfig("t"))).shouldBeFalse()
    }

    "sin recursos que coincidan no inyecta runtime" {
        val pool = ClassPool()
        pool.addResource("res/values.xml", "<x/>".toByteArray())
        val enc = AssetEncryptor()
        enc.apply(pool, assetConfig(pattern = "assets/**"))
        enc.count shouldBe 0
        (pool.getClass(AssetRuntimeRef.INTERNAL_NAME) == null).shouldBeTrue()
    }
})
