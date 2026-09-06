package com.dexshield.core.pipeline

import com.dexshield.core.classpool.ClassPool
import com.dexshield.core.config.DexShieldConfig
import org.apache.logging.log4j.LogManager

/**
 * Orquestador del pipeline de transformaciones.
 *
 * Registra [Transform]s y las ejecuta en orden sobre un [ClassPool]. Recoge
 * métricas de tiempo por fase (una de las mejoras clave sobre DexGuard, cuyo
 * ejecutor `aLx` es opaco).
 *
 * El orden de registro importa: la ofuscación de nombres debe correr antes que
 * la generación del mapping, la encriptación antes del empaquetado, etc.
 */
class Pipeline(private val config: DexShieldConfig) {

    private val log = LogManager.getLogger(Pipeline::class.java)
    private val transforms = mutableListOf<Transform>()
    private val timings = LinkedHashMap<String, Long>()

    fun register(transform: Transform): Pipeline {
        transforms.add(transform)
        return this
    }

    fun register(vararg transforms: Transform): Pipeline {
        transforms.forEach { register(it) }
        return this
    }

    /** Ejecuta todas las transformaciones habilitadas en orden. */
    fun execute(initialPool: ClassPool): ClassPool {
        var pool = initialPool
        log.info("Pipeline iniciado: {} clases, {} transformaciones registradas",
            pool.size, transforms.size)

        for (transform in transforms) {
            if (!transform.isEnabled(config)) {
                log.debug("Saltando '{}' (deshabilitada)", transform.name)
                continue
            }

            val start = System.currentTimeMillis()
            if (config.debug.dryRun) {
                log.info("[dry-run] Ejecutaría '{}'", transform.name)
            } else {
                pool = transform.apply(pool, config)
            }
            val duration = System.currentTimeMillis() - start
            timings[transform.name] = duration

            if (config.debug.profile) {
                log.info("'{}' completada en {} ms ({} clases)",
                    transform.name, duration, pool.size)
            }
        }

        log.info("Pipeline completado en {} ms totales", timings.values.sum())
        return pool
    }

    /** Métricas de tiempo por transformación (nombre -> ms). */
    fun timings(): Map<String, Long> = timings.toMap()

    fun printStatistics() {
        val total = timings.values.sum().coerceAtLeast(1)
        println("=== Estadísticas del Pipeline ===")
        timings.forEach { (name, ms) ->
            val pct = ms * 100 / total
            println("  %-28s %6d ms  (%2d%%)".format(name, ms, pct))
        }
        println("  %-28s %6d ms".format("TOTAL", total))
    }
}
