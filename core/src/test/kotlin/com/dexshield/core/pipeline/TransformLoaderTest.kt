package com.dexshield.core.pipeline

import com.dexshield.core.classpool.ClassPool
import com.dexshield.core.config.DexShieldConfig
import com.dexshield.core.config.ProjectConfig
import io.kotest.core.spec.style.StringSpec
import io.kotest.matchers.collections.shouldContain
import io.kotest.matchers.shouldBe

/** Transform de prueba cargado por el Plugin SDK (constructor sin argumentos). */
class MarkerTransform : Transform {
    override val name = "marker"
    override fun isEnabled(config: DexShieldConfig) = true
    override fun apply(pool: ClassPool, config: DexShieldConfig): ClassPool {
        applied = true
        return pool
    }
    companion object { var applied = false }
}

class TransformLoaderTest : StringSpec({

    "carga un Transform de terceros indicado en config.plugins" {
        MarkerTransform.applied = false
        val cfg = DexShieldConfig(
            project = ProjectConfig(name = "t"),
            plugins = listOf("com.dexshield.core.pipeline.MarkerTransform")
        )
        val loaded = TransformLoader.load(cfg)
        loaded.map { it.name } shouldContain "marker"

        // Se ejecuta como una fase más del pipeline.
        Pipeline(cfg).register(*loaded.toTypedArray()).execute(ClassPool())
        MarkerTransform.applied shouldBe true
    }

    "un FQN inexistente falla con mensaje claro" {
        val cfg = DexShieldConfig(
            project = ProjectConfig(name = "t"),
            plugins = listOf("com.acme.NoExiste")
        )
        try {
            TransformLoader.load(cfg)
            throw AssertionError("debió lanzar")
        } catch (e: IllegalArgumentException) {
            (e.message ?: "").contains("no encontrado") shouldBe true
        }
    }
})
