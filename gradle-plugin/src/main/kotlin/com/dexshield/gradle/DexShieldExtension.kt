package com.dexshield.gradle

import org.gradle.api.file.RegularFileProperty

/**
 * Configuración DSL del plugin, expuesta en el build script como bloque
 * `dexshield { ... }`.
 *
 * ```kotlin
 * dexshield {
 *     configFile.set(file("dexshield.yml"))
 *     inputJar.set(file("build/outputs/app.jar"))
 *     outputJar.set(file("build/outputs/app-protected.jar"))
 * }
 * ```
 *
 * Las propiedades son `abstract` para que Gradle genere la implementación e
 * inyecte los objetos de modelo (evaluación perezosa, compatible con la
 * configuration cache).
 */
abstract class DexShieldExtension {
    /** Ruta al `dexshield.yml`. */
    abstract val configFile: RegularFileProperty

    /** JAR/APK de entrada a proteger. */
    abstract val inputJar: RegularFileProperty

    /** JAR/APK de salida. */
    abstract val outputJar: RegularFileProperty

    /** Ruta del `mapping.txt` (opcional; por defecto junto a la salida). */
    abstract val mappingFile: RegularFileProperty
}
