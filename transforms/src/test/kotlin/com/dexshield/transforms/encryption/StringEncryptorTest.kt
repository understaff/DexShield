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

    val concatHandle = org.objectweb.asm.Handle(
        Opcodes.H_INVOKESTATIC,
        "java/lang/invoke/StringConcatFactory",
        "makeConcatWithConstants",
        "(Ljava/lang/invoke/MethodHandles\$Lookup;Ljava/lang/String;" +
            "Ljava/lang/invoke/MethodType;Ljava/lang/String;[Ljava/lang/Object;)" +
            "Ljava/lang/invoke/CallSite;",
        false
    )

    "cifra literales dentro de invokedynamic concat (sin args)" {
        val cw = ClassWriter(ClassWriter.COMPUTE_FRAMES)
        cw.visit(Opcodes.V1_8, Opcodes.ACC_PUBLIC, "com/example/Concat", null, "java/lang/Object", null)
        cw.visitMethod(Opcodes.ACC_PUBLIC or Opcodes.ACC_STATIC, "build", "()Ljava/lang/String;", null, null).apply {
            visitCode()
            visitInvokeDynamicInsn("makeConcatWithConstants", "()Ljava/lang/String;", concatHandle, "RECIPE_LITERAL")
            visitInsn(Opcodes.ARETURN)
            visitMaxs(1, 0)
            visitEnd()
        }
        cw.visitEnd()

        val pool = ClassPool()
        pool.addClass(cw.toByteArray())

        val enc = StringEncryptor()
        enc.apply(pool, stringEncryptionConfig())

        enc.count shouldBeGreaterThan 0
        val bytes = pool.toBytecode(pool.getClass("com/example/Concat")!!)
        // Ahora Si se cifra: el literal ya no aparece en claro.
        String(bytes, Charsets.ISO_8859_1).contains("RECIPE_LITERAL") shouldBe false
    }

    "concat con arg dinámico: se cifra el literal y se ejecuta bien (end-to-end)" {
        // static String greet(String name) { return "Hola, " + name + "!"; }
        val cw = ClassWriter(ClassWriter.COMPUTE_FRAMES)
        cw.visit(Opcodes.V1_8, Opcodes.ACC_PUBLIC, "com/example/Greeter", null, "java/lang/Object", null)
        cw.visitMethod(Opcodes.ACC_PUBLIC or Opcodes.ACC_STATIC, "greet", "(Ljava/lang/String;)Ljava/lang/String;", null, null).apply {
            visitCode()
            visitVarInsn(Opcodes.ALOAD, 0) // name
            // recipe "Hola, \u0001!" â†’ literal, arg dinámico, literal
            visitInvokeDynamicInsn(
                "makeConcatWithConstants",
                "(Ljava/lang/String;)Ljava/lang/String;",
                concatHandle,
                "Hola, \u0001!"
            )
            visitInsn(Opcodes.ARETURN)
            visitMaxs(2, 1)
            visitEnd()
        }
        cw.visitEnd()

        val pool = ClassPool()
        pool.addClass(cw.toByteArray())
        StringEncryptor().apply(pool, stringEncryptionConfig())

        // "Hola" ya no aparece en claro en el bytecode.
        val bytes = pool.toBytecode(pool.getClass("com/example/Greeter")!!)
        String(bytes, Charsets.ISO_8859_1).contains("Hola") shouldBe false

        // Y ejecutar de verdad: greet("mundo") = "Hola, mundo!".
        val loader = MapClassLoader(this::class.java.classLoader)
        loader.defs["com.example.Greeter"] = bytes
        loader.defs["com.dexshield.runtime.StringRuntime"] =
            pool.toBytecode(pool.getClass(StringRuntimeRef.INTERNAL_NAME)!!)

        val cls = loader.loadClass("com.example.Greeter")
        val result = cls.getMethod("greet", String::class.java).invoke(null, "mundo")
        result shouldBe "Hola, mundo!"
    }

    "concat con args primitivos (int/long/double) se cifra y ejecuta bien (end-to-end)" {
        // static String stats(int c, long sz, double r) { return "n=" + c + " sz=" + sz + " r=" + r; }
        val cw = ClassWriter(ClassWriter.COMPUTE_FRAMES)
        cw.visit(Opcodes.V1_8, Opcodes.ACC_PUBLIC, "com/example/Stats", null, "java/lang/Object", null)
        cw.visitMethod(Opcodes.ACC_PUBLIC or Opcodes.ACC_STATIC, "stats", "(IJD)Ljava/lang/String;", null, null).apply {
            visitCode()
            visitVarInsn(Opcodes.ILOAD, 0)   // c   (1 slot)
            visitVarInsn(Opcodes.LLOAD, 1)   // sz  (2 slots: 1-2)
            visitVarInsn(Opcodes.DLOAD, 3)   // r   (2 slots: 3-4)
            visitInvokeDynamicInsn(
                "makeConcatWithConstants",
                "(IJD)Ljava/lang/String;",
                concatHandle,
                "n= sz= r="
            )
            visitInsn(Opcodes.ARETURN)
            visitMaxs(6, 5)
            visitEnd()
        }
        cw.visitEnd()

        val pool = ClassPool()
        pool.addClass(cw.toByteArray())
        StringEncryptor().apply(pool, stringEncryptionConfig())

        val bytes = pool.toBytecode(pool.getClass("com/example/Stats")!!)
        // " sz=" lleva espacio (fuera del alfabeto Base64): garantiza que se cifró.
        String(bytes, Charsets.ISO_8859_1).contains(" sz=") shouldBe false

        val loader = MapClassLoader(this::class.java.classLoader)
        loader.defs["com.example.Stats"] = bytes
        loader.defs["com.dexshield.runtime.StringRuntime"] =
            pool.toBytecode(pool.getClass(StringRuntimeRef.INTERNAL_NAME)!!)

        val cls = loader.loadClass("com.example.Stats")
        val m = cls.getMethod(
            "stats",
            Int::class.javaPrimitiveType,
            Long::class.javaPrimitiveType,
            Double::class.javaPrimitiveType
        )
        // append(int/long/double) usa la misma semántica de String.valueOf que StringConcatFactory.
        m.invoke(null, 3, 100L, 0.5) shouldBe "n=3 sz=100 r=0.5"
    }

    "concat con arg dinámico al inicio (end-to-end)" {
        // static String tag(String s) { return s + " [tagged]"; }
        val cw = ClassWriter(ClassWriter.COMPUTE_FRAMES)
        cw.visit(Opcodes.V1_8, Opcodes.ACC_PUBLIC, "com/example/Tagger", null, "java/lang/Object", null)
        cw.visitMethod(Opcodes.ACC_PUBLIC or Opcodes.ACC_STATIC, "tag", "(Ljava/lang/String;)Ljava/lang/String;", null, null).apply {
            visitCode()
            visitVarInsn(Opcodes.ALOAD, 0)
            visitInvokeDynamicInsn(
                "makeConcatWithConstants",
                "(Ljava/lang/String;)Ljava/lang/String;",
                concatHandle,
                " [tagged]"
            )
            visitInsn(Opcodes.ARETURN)
            visitMaxs(2, 1)
            visitEnd()
        }
        cw.visitEnd()

        val pool = ClassPool()
        pool.addClass(cw.toByteArray())
        StringEncryptor().apply(pool, stringEncryptionConfig())
        val bytes = pool.toBytecode(pool.getClass("com/example/Tagger")!!)
        String(bytes, Charsets.ISO_8859_1).contains("[tagged]") shouldBe false

        val loader = MapClassLoader(this::class.java.classLoader)
        loader.defs["com.example.Tagger"] = bytes
        loader.defs["com.dexshield.runtime.StringRuntime"] =
            pool.toBytecode(pool.getClass(StringRuntimeRef.INTERNAL_NAME)!!)
        val cls = loader.loadClass("com.example.Tagger")
        cls.getMethod("tag", String::class.java).invoke(null, "build") shouldBe "build [tagged]"
    }

    "concat con varios args String preserva el orden (end-to-end)" {
        // static String pair(String a, String b) { return a + "-" + b; }  → verifica el drenaje inverso del stack
        val cw = ClassWriter(ClassWriter.COMPUTE_FRAMES)
        cw.visit(Opcodes.V1_8, Opcodes.ACC_PUBLIC, "com/example/Pairer", null, "java/lang/Object", null)
        cw.visitMethod(
            Opcodes.ACC_PUBLIC or Opcodes.ACC_STATIC,
            "pair",
            "(Ljava/lang/String;Ljava/lang/String;)Ljava/lang/String;",
            null, null
        ).apply {
            visitCode()
            visitVarInsn(Opcodes.ALOAD, 0)
            visitVarInsn(Opcodes.ALOAD, 1)
            visitInvokeDynamicInsn(
                "makeConcatWithConstants",
                "(Ljava/lang/String;Ljava/lang/String;)Ljava/lang/String;",
                concatHandle,
                "-"
            )
            visitInsn(Opcodes.ARETURN)
            visitMaxs(2, 2)
            visitEnd()
        }
        cw.visitEnd()

        val pool = ClassPool()
        pool.addClass(cw.toByteArray())
        StringEncryptor().apply(pool, stringEncryptionConfig())
        val bytes = pool.toBytecode(pool.getClass("com/example/Pairer")!!)

        val loader = MapClassLoader(this::class.java.classLoader)
        loader.defs["com.example.Pairer"] = bytes
        loader.defs["com.dexshield.runtime.StringRuntime"] =
            pool.toBytecode(pool.getClass(StringRuntimeRef.INTERNAL_NAME)!!)
        val cls = loader.loadClass("com.example.Pairer")
        // Si el orden del stack se drenara mal, saldría "right-left".
        cls.getMethod("pair", String::class.java, String::class.java)
            .invoke(null, "left", "right") shouldBe "left-right"
    }

    "concat con constante spilled (TAG_CONST  en bsmArgs) se cifra y ejecuta bien (end-to-end)" {
        // recipe:  (toma constante de bsmArgs) + literal intermedio +  (arg dinámico)
        val cw = ClassWriter(ClassWriter.COMPUTE_FRAMES)
        cw.visit(Opcodes.V1_8, Opcodes.ACC_PUBLIC, "com/example/Spilled", null, "java/lang/Object", null)
        cw.visitMethod(Opcodes.ACC_PUBLIC or Opcodes.ACC_STATIC, "make", "(Ljava/lang/String;)Ljava/lang/String;", null, null).apply {
            visitCode()
            visitVarInsn(Opcodes.ALOAD, 0)
            visitInvokeDynamicInsn(
                "makeConcatWithConstants",
                "(Ljava/lang/String;)Ljava/lang/String;",
                concatHandle,
                "-mid-",   // recipe (bsmArgs[0])
                "PREFIX_CONST"          // constante spilled (bsmArgs[1])
            )
            visitInsn(Opcodes.ARETURN)
            visitMaxs(2, 1)
            visitEnd()
        }
        cw.visitEnd()

        val pool = ClassPool()
        pool.addClass(cw.toByteArray())
        StringEncryptor().apply(pool, stringEncryptionConfig())
        val bytes = pool.toBytecode(pool.getClass("com/example/Spilled")!!)
        // "PREFIX_CONST" (con '_') y "-mid-" (con '-') no pertenecen al alfabeto Base64: si aparecen, no se cifraron.
        String(bytes, Charsets.ISO_8859_1).contains("PREFIX_CONST") shouldBe false
        String(bytes, Charsets.ISO_8859_1).contains("-mid-") shouldBe false

        val loader = MapClassLoader(this::class.java.classLoader)
        loader.defs["com.example.Spilled"] = bytes
        loader.defs["com.dexshield.runtime.StringRuntime"] =
            pool.toBytecode(pool.getClass(StringRuntimeRef.INTERNAL_NAME)!!)
        val cls = loader.loadClass("com.example.Spilled")
        cls.getMethod("make", String::class.java).invoke(null, "END") shouldBe "PREFIX_CONST-mid-END"
    }
})
