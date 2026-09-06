package com.dexshield.transforms.rasp

import com.dexshield.core.classpool.ClassPool
import com.dexshield.core.config.CallbackConfig
import com.dexshield.core.config.DexShieldConfig
import com.dexshield.core.config.ProjectConfig
import com.dexshield.core.config.RaspConfig
import io.kotest.core.spec.style.StringSpec
import io.kotest.matchers.booleans.shouldBeFalse
import io.kotest.matchers.booleans.shouldBeTrue
import io.kotest.matchers.nulls.shouldNotBeNull
import io.kotest.matchers.shouldBe
import org.objectweb.asm.ClassWriter
import org.objectweb.asm.Opcodes
import java.lang.reflect.InvocationTargetException

private const val OVERRIDE = "dexshield.rasp.override"

/** Clase `Service` con `execute():boolean` (instancia, pública) que retorna true. */
private fun serviceClass(): ByteArray {
    val cw = ClassWriter(ClassWriter.COMPUTE_FRAMES)
    cw.visit(Opcodes.V1_8, Opcodes.ACC_PUBLIC, "com/example/Service", null, "java/lang/Object", null)
    cw.visitMethod(Opcodes.ACC_PUBLIC, "<init>", "()V", null, null).apply {
        visitCode(); visitVarInsn(Opcodes.ALOAD, 0)
        visitMethodInsn(Opcodes.INVOKESPECIAL, "java/lang/Object", "<init>", "()V", false)
        visitInsn(Opcodes.RETURN); visitMaxs(1, 1); visitEnd()
    }
    cw.visitMethod(Opcodes.ACC_PUBLIC, "execute", "()Z", null, null).apply {
        visitCode(); visitInsn(Opcodes.ICONST_1); visitInsn(Opcodes.IRETURN); visitMaxs(1, 1); visitEnd()
    }
    cw.visitEnd()
    return cw.toByteArray()
}

/** Callback `Cb.onThreat(int)` que registra `called` y `lastFlags`. */
private fun callbackClass(): ByteArray {
    val cw = ClassWriter(ClassWriter.COMPUTE_FRAMES)
    cw.visit(Opcodes.V1_8, Opcodes.ACC_PUBLIC, "com/example/Cb", null, "java/lang/Object", null)
    cw.visitField(Opcodes.ACC_PUBLIC or Opcodes.ACC_STATIC, "called", "Z", null, null).visitEnd()
    cw.visitField(Opcodes.ACC_PUBLIC or Opcodes.ACC_STATIC, "lastFlags", "I", null, null).visitEnd()
    cw.visitMethod(Opcodes.ACC_PUBLIC or Opcodes.ACC_STATIC, "onThreat", "(I)V", null, null).apply {
        visitCode()
        visitVarInsn(Opcodes.ILOAD, 0)
        visitFieldInsn(Opcodes.PUTSTATIC, "com/example/Cb", "lastFlags", "I")
        visitInsn(Opcodes.ICONST_1)
        visitFieldInsn(Opcodes.PUTSTATIC, "com/example/Cb", "called", "Z")
        visitInsn(Opcodes.RETURN); visitMaxs(1, 1); visitEnd()
    }
    cw.visitEnd()
    return cw.toByteArray()
}

private class MapClassLoader(parent: ClassLoader) : ClassLoader(parent) {
    val defs = mutableMapOf<String, ByteArray>()
    override fun findClass(name: String): Class<*> {
        val b = defs[name] ?: throw ClassNotFoundException(name)
        return defineClass(name, b, 0, b.size)
    }
}

private fun raspConfig(callback: CallbackConfig? = null) = DexShieldConfig(
    project = ProjectConfig("test"),
    rasp = RaspConfig(enabled = true, callback = callback)
)

class RaspInjectorTest : StringSpec({

    "inyecta detect() y añade el runtime al pool" {
        val pool = ClassPool()
        pool.addClass(serviceClass())

        val injector = RaspInjector()
        injector.apply(pool, raspConfig())

        injector.count shouldBe 1
        pool.getClass(DetectionRuntimeRef.INTERNAL_NAME).shouldNotBeNull()

        // El método execute contiene la llamada al detector.
        val svc = pool.getClass("com/example/Service")!!
        val bytes = pool.toBytecode(svc)
        String(bytes, Charsets.ISO_8859_1).contains("DetectionRuntime").shouldBeTrue()
    }

    "no instrumenta constructores ni métodos estáticos" {
        // Clase con solo <init> (instancia) público y ningún método de negocio:
        // execute lo tiene serviceClass, pero <init> no debe contar.
        val pool = ClassPool()
        pool.addClass(serviceClass())
        val injector = RaspInjector()
        injector.apply(pool, raspConfig())
        // Solo 'execute' se instrumenta, no '<init>'.
        injector.count shouldBe 1
    }

    "happy path: sin amenaza el método corre normal y no llama al callback" {
        val pool = ClassPool()
        pool.addClass(serviceClass())
        RaspInjector().apply(pool, raspConfig(CallbackConfig("com.example.Cb", "onThreat")))

        val loader = MapClassLoader(this::class.java.classLoader)
        loader.defs["com.example.Service"] = pool.toBytecode(pool.getClass("com/example/Service")!!)
        loader.defs["com.example.Cb"] = callbackClass()
        loader.defs["com.dexshield.runtime.DetectionRuntime"] =
            pool.toBytecode(pool.getClass(DetectionRuntimeRef.INTERNAL_NAME)!!)

        // Sin override: detect() = 0 en el entorno de test.
        System.clearProperty(OVERRIDE)
        val svcCls = loader.loadClass("com.example.Service")
        val instance = svcCls.getDeclaredConstructor().newInstance()
        val result = svcCls.getMethod("execute").invoke(instance)

        result shouldBe true
        val cb = loader.loadClass("com.example.Cb")
        cb.getField("called").getBoolean(null).shouldBeFalse()
    }

    "amenaza con callback: se invoca el callback con el flag y el método continúa" {
        val pool = ClassPool()
        pool.addClass(serviceClass())
        RaspInjector().apply(pool, raspConfig(CallbackConfig("com.example.Cb", "onThreat")))

        val loader = MapClassLoader(this::class.java.classLoader)
        loader.defs["com.example.Service"] = pool.toBytecode(pool.getClass("com/example/Service")!!)
        loader.defs["com.example.Cb"] = callbackClass()
        loader.defs["com.dexshield.runtime.DetectionRuntime"] =
            pool.toBytecode(pool.getClass(DetectionRuntimeRef.INTERNAL_NAME)!!)

        try {
            System.setProperty(OVERRIDE, "3") // ROOT|EMULATOR
            val svcCls = loader.loadClass("com.example.Service")
            val instance = svcCls.getDeclaredConstructor().newInstance()
            val result = svcCls.getMethod("execute").invoke(instance)

            result shouldBe true // el callback no aborta
            val cb = loader.loadClass("com.example.Cb")
            cb.getField("called").getBoolean(null).shouldBeTrue()
            cb.getField("lastFlags").getInt(null) shouldBe 3
        } finally {
            System.clearProperty(OVERRIDE)
        }
    }

    "amenaza sin callback: el manejador por defecto aborta (fail-fast)" {
        val pool = ClassPool()
        pool.addClass(serviceClass())
        RaspInjector().apply(pool, raspConfig()) // sin callback

        val loader = MapClassLoader(this::class.java.classLoader)
        loader.defs["com.example.Service"] = pool.toBytecode(pool.getClass("com/example/Service")!!)
        loader.defs["com.dexshield.runtime.DetectionRuntime"] =
            pool.toBytecode(pool.getClass(DetectionRuntimeRef.INTERNAL_NAME)!!)

        try {
            System.setProperty(OVERRIDE, "4") // DEBUGGER
            val svcCls = loader.loadClass("com.example.Service")
            val instance = svcCls.getDeclaredConstructor().newInstance()

            var threw = false
            try {
                svcCls.getMethod("execute").invoke(instance)
            } catch (e: InvocationTargetException) {
                threw = e.cause is SecurityException
            }
            threw.shouldBeTrue()
        } finally {
            System.clearProperty(OVERRIDE)
        }
    }

    "no está habilitado si rasp.enabled=false" {
        RaspInjector().isEnabled(DexShieldConfig(project = ProjectConfig("t"))).shouldBeFalse()
    }
})
