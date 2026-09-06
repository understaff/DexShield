package com.dexshield.transforms.rasp

import com.dexshield.core.classpool.ClassPool
import com.dexshield.core.config.DetectorToggle
import com.dexshield.core.config.DetectorsConfig
import com.dexshield.core.config.DexShieldConfig
import com.dexshield.core.config.ProjectConfig
import com.dexshield.core.config.RaspConfig
import io.kotest.core.spec.style.StringSpec
import io.kotest.matchers.booleans.shouldBeFalse
import io.kotest.matchers.booleans.shouldBeTrue
import io.kotest.matchers.shouldBe

private class TamperClassLoader(parent: ClassLoader) : ClassLoader(parent) {
    val defs = mutableMapOf<String, ByteArray>()

    // Child-first para las clases que definimos: el classpath de test ya
    // contiene com.dexshield.runtime.DetectionRuntime (con el placeholder sin
    // hornear); si delegáramos al padre cargaríamos ESA en vez de la horneada.
    override fun loadClass(name: String, resolve: Boolean): Class<*> {
        synchronized(getClassLoadingLock(name)) {
            findLoadedClass(name)?.let { return it }
            defs[name]?.let {
                val c = defineClass(name, it, 0, it.size)
                if (resolve) resolveClass(c)
                return c
            }
            return super.loadClass(name, resolve)
        }
    }
}

private fun tamperConfig(signature: String?, failClosed: Boolean = false) = DexShieldConfig(
    project = ProjectConfig("test"),
    rasp = RaspConfig(
        enabled = true,
        detectors = DetectorsConfig(tamper = DetectorToggle(enabled = true)),
        signatureSha256 = signature,
        tamperFailClosed = failClosed
    )
)

/** Carga DetectionRuntime desde un pool ya protegido en un classloader aislado. */
private fun loadRuntime(pool: ClassPool): Class<*> {
    val loader = TamperClassLoader(AntiTamperTest::class.java.classLoader)
    val bytes = pool.toBytecode(pool.getClass(DetectionRuntimeRef.INTERNAL_NAME)!!)
    loader.defs["com.dexshield.runtime.DetectionRuntime"] = bytes
    return loader.loadClass("com.dexshield.runtime.DetectionRuntime")
}

class AntiTamperTest : StringSpec({

    "hornea la firma esperada en EXPECTED_SIGNATURE" {
        val sig = "AB12cd34".repeat(8) // 64 hex
        val pool = ClassPool()
        RaspInjector().apply(pool, tamperConfig(sig))

        val cls = loadRuntime(pool)
        val value = cls.getField("EXPECTED_SIGNATURE").get(null) as String
        value shouldBe sig.lowercase()
    }

    "sin firma configurada el placeholder queda intacto y isTampered=false" {
        val pool = ClassPool()
        RaspInjector().apply(pool, tamperConfig(signature = null))

        val cls = loadRuntime(pool)
        val value = cls.getField("EXPECTED_SIGNATURE").get(null) as String
        value.startsWith("@@").shouldBeTrue()
        // En JVM pura (sin ActivityThread) y placeholder intacto: inactivo.
        (cls.getMethod("isTampered").invoke(null) as Boolean).shouldBeFalse()
    }

    "en JVM sin contexto Android, con firma horneada, isTampered respeta failClosed" {
        val sig = "ff".repeat(32)

        val openPool = ClassPool()
        RaspInjector().apply(openPool, tamperConfig(sig, failClosed = false))
        val open = loadRuntime(openPool)
        (open.getMethod("isTampered").invoke(null) as Boolean).shouldBeFalse()

        val closedPool = ClassPool()
        RaspInjector().apply(closedPool, tamperConfig(sig, failClosed = true))
        val closed = loadRuntime(closedPool)
        closed.getField("TAMPER_FAIL_CLOSED").getBoolean(null).shouldBeTrue()
        (closed.getMethod("isTampered").invoke(null) as Boolean).shouldBeTrue()
    }

    "detect() incluye FLAG_TAMPER cuando isTampered y failClosed" {
        val sig = "ab".repeat(32)
        val pool = ClassPool()
        RaspInjector().apply(pool, tamperConfig(sig, failClosed = true))
        val cls = loadRuntime(pool)

        System.clearProperty("dexshield.rasp.override")
        val flagTamper = cls.getField("FLAG_TAMPER").getInt(null)
        val flags = cls.getMethod("detect").invoke(null) as Int
        (flags and flagTamper) shouldBe flagTamper
    }
})
