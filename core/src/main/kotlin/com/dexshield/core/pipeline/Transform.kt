package com.dexshield.core.pipeline

import com.dexshield.core.classpool.ClassPool
import com.dexshield.core.config.DexShieldConfig

/**
 * Una fase de transformación del pipeline.
 *
 * Cada protección (ofuscación de nombres, encriptación de strings, inyección
 * RASP, etc.) implementa esta interfaz. El [Pipeline] las ejecuta en orden,
 * saltando las que [isEnabled] reporte como inactivas según la configuración.
 *
 * Contrato: `apply` muta el [ClassPool] recibido in-place y lo devuelve. No
 * debe crear un pool nuevo — las transformaciones encadenan sobre el mismo
 * estado.
 */
interface Transform {
    /** Nombre legible para logs y profiling. */
    val name: String

    /** Decide si esta transformación corre para la configuración dada. */
    fun isEnabled(config: DexShieldConfig): Boolean

    /** Ejecuta la transformación sobre el pool. */
    fun apply(pool: ClassPool, config: DexShieldConfig): ClassPool
}
