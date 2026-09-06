package com.dexshield.transforms.obfuscation

import com.dexshield.core.classpool.ClassPool
import com.dexshield.core.config.DexShieldConfig
import com.dexshield.core.config.NameObfuscationConfig
import com.dexshield.core.config.ObfuscationConfig
import com.dexshield.core.config.ProjectConfig
import io.kotest.core.spec.style.StringSpec
import io.kotest.matchers.booleans.shouldBeFalse
import io.kotest.matchers.booleans.shouldBeTrue
import io.kotest.matchers.nulls.shouldNotBeNull
import io.kotest.matchers.shouldBe
import org.objectweb.asm.ClassWriter
import org.objectweb.asm.Opcodes

/** Helper: genera bytecode de una clase simple con un método y un campo. */
private fun simpleClass(name: String): ByteArray {
    val cw = ClassWriter(ClassWriter.COMPUTE_FRAMES)
    cw.visit(Opcodes.V1_8, Opcodes.ACC_PUBLIC, name, null, "java/lang/Object", null)
    cw.visitField(Opcodes.ACC_PRIVATE, "secret", "I", null, null).visitEnd()
    // constructor
    cw.visitMethod(Opcodes.ACC_PUBLIC, "<init>", "()V", null, null).apply {
        visitCode()
        visitVarInsn(Opcodes.ALOAD, 0)
        visitMethodInsn(Opcodes.INVOKESPECIAL, "java/lang/Object", "<init>", "()V", false)
        visitInsn(Opcodes.RETURN)
        visitMaxs(1, 1)
        visitEnd()
    }
    // método de negocio
    cw.visitMethod(Opcodes.ACC_PUBLIC, "doWork", "()V", null, null).apply {
        visitCode()
        visitInsn(Opcodes.RETURN)
        visitMaxs(0, 1)
        visitEnd()
    }
    cw.visitEnd()
    return cw.toByteArray()
}

private fun config(keep: List<String> = emptyList()) = DexShieldConfig(
    project = ProjectConfig("test"),
    obfuscation = ObfuscationConfig(
        enabled = true,
        names = NameObfuscationConfig(classes = true, methods = true, fields = true, keep = keep)
    )
)

class NameObfuscatorTest : StringSpec({

    "renombra clase, método y campo" {
        val pool = ClassPool()
        pool.addClass(simpleClass("com/example/MyClass"))

        val obf = NameObfuscator()
        val result = obf.apply(pool, config())

        // El nombre original ya no existe.
        result.getClass("com/example/MyClass") shouldBe null
        // Existe alguna clase con nombre ofuscado en el mismo paquete.
        val renamed = result.getAllClasses().first()
        renamed.name.startsWith("com/example/").shouldBeTrue()
        renamed.name shouldBe "com/example/a"
    }

    "preserva clases que matchean keep" {
        val pool = ClassPool()
        pool.addClass(simpleClass("com/example/api/PublicApi"))
        pool.addClass(simpleClass("com/example/internal/Impl"))

        val obf = NameObfuscator()
        val result = obf.apply(pool, config(keep = listOf("com.example.api.**")))

        // La API pública se conserva con su nombre.
        result.getClass("com/example/api/PublicApi").shouldNotBeNull()
        // La interna fue renombrada.
        result.getClass("com/example/internal/Impl") shouldBe null
    }

    "el mapping registra los renombramientos" {
        val pool = ClassPool()
        pool.addClass(simpleClass("com/example/MyClass"))

        val obf = NameObfuscator()
        obf.apply(pool, config())

        obf.mapping.containsKey("com.example.MyClass").shouldBeTrue()
        obf.mapping["com.example.MyClass"] shouldBe "com.example.a"
    }

    "no está habilitado si obfuscation.enabled=false" {
        val obf = NameObfuscator()
        val disabled = config().copy(
            obfuscation = ObfuscationConfig(enabled = false)
        )
        obf.isEnabled(disabled).shouldBeFalse()
    }

    "una clase keep actualiza sus referencias a clases renombradas (regresión)" {
        // App (keep) tiene un campo de tipo Helper (no-keep, será renombrada).
        val cwApp = org.objectweb.asm.ClassWriter(0)
        cwApp.visit(org.objectweb.asm.Opcodes.V1_8, org.objectweb.asm.Opcodes.ACC_PUBLIC,
            "com/example/App", null, "java/lang/Object", null)
        cwApp.visitField(org.objectweb.asm.Opcodes.ACC_PRIVATE, "helper",
            "Lcom/example/Helper;", null, null).visitEnd()
        cwApp.visitEnd()

        val pool = ClassPool()
        pool.addClass(cwApp.toByteArray())
        pool.addClass(simpleClass("com/example/Helper"))

        val result = NameObfuscator().apply(pool, config(keep = listOf("com.example.App")))

        // App conserva su nombre.
        val app = result.getClass("com/example/App").shouldNotBeNull()
        // Helper fue renombrada.
        result.getClass("com/example/Helper") shouldBe null
        // El campo de App ahora apunta al nuevo nombre de Helper, no al viejo.
        val fieldDesc = app.node.fields.first { it.name == "helper" }.desc
        fieldDesc shouldBe "Lcom/example/a;"
    }

    "el bytecode resultante es válido y recargable" {
        val pool = ClassPool()
        pool.addClass(simpleClass("com/example/MyClass"))

        val obf = NameObfuscator()
        val result = obf.apply(pool, config())

        // Serializar la clase ofuscada no debe lanzar.
        val renamed = result.getAllClasses().first()
        val bytes = result.toBytecode(renamed)
        bytes.isNotEmpty().shouldBeTrue()

        // Y debe poder recargarse en un pool nuevo.
        val reloaded = ClassPool()
        reloaded.addClass(bytes)
        reloaded.size shouldBe 1
    }
})
