package com.dexshield.core.pipeline

import com.dexshield.core.config.DexShieldConfig
import java.util.ServiceLoader

/**
 * Plugin SDK: descubre [Transform]s de terceros para extender el pipeline sin
 * tocar el núcleo. Dos vías, combinables:
 *
 *  1. **ServiceLoader** — cualquier `Transform` publicado en el classpath vía
 *     `META-INF/services/com.dexshield.core.pipeline.Transform`.
 *  2. **Config** — nombres de clase en `plugins:` del `dexshield.yml`,
 *     instanciados por reflexión (constructor sin argumentos).
 *
 * Los transforms cargados se ejecutan DESPUÉS de las fases integradas. Cada uno
 * decide si corre con su propio [Transform.isEnabled], igual que los internos.
 * El descubrimiento se deduplica por clase (config tiene prioridad de orden).
 */
object TransformLoader {

    /** Carga los transforms de terceros (ServiceLoader + [DexShieldConfig.plugins]). */
    fun load(
        config: DexShieldConfig,
        classLoader: ClassLoader = Thread.currentThread().contextClassLoader
            ?: TransformLoader::class.java.classLoader
    ): List<Transform> {
        val seen = LinkedHashMap<Class<*>, Transform>()

        // 1) Explícitos por config (orden determinista, primero).
        for (fqn in config.plugins) {
            val cls = try {
                Class.forName(fqn, true, classLoader)
            } catch (e: ClassNotFoundException) {
                throw IllegalArgumentException("Plugin Transform no encontrado en el classpath: $fqn", e)
            }
            require(Transform::class.java.isAssignableFrom(cls)) {
                "La clase '$fqn' no implementa com.dexshield.core.pipeline.Transform"
            }
            val instance = try {
                cls.getDeclaredConstructor().newInstance() as Transform
            } catch (e: Exception) {
                throw IllegalArgumentException("El plugin '$fqn' debe tener un constructor sin argumentos", e)
            }
            seen.putIfAbsent(cls, instance)
        }

        // 2) Autodescubrimiento por ServiceLoader.
        for (t in ServiceLoader.load(Transform::class.java, classLoader)) {
            seen.putIfAbsent(t.javaClass, t)
        }

        return seen.values.toList()
    }
}
