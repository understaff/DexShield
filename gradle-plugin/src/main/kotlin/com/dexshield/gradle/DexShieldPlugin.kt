package com.dexshield.gradle

import org.gradle.api.Plugin
import org.gradle.api.Project

/**
 * Punto de entrada del plugin Gradle de DexShield.
 *
 * Se aplica con `id("com.dexshield")`. Registra:
 *   - la extensión `dexshield { ... }` para configurar entradas/salidas, y
 *   - la tarea `dexshieldProtect`, cableada a esa extensión.
 *
 * Uso en el `build.gradle.kts` de una app:
 * ```kotlin
 * plugins { id("com.dexshield") }
 *
 * dexshield {
 *     configFile.set(file("dexshield.yml"))
 *     inputJar.set(file("build/libs/app.jar"))
 *     outputJar.set(file("build/libs/app-protected.jar"))
 * }
 * ```
 * y luego `./gradlew dexshieldProtect`.
 */
class DexShieldPlugin : Plugin<Project> {

    override fun apply(project: Project) {
        val extension = project.extensions.create(
            "dexshield", DexShieldExtension::class.java
        )

        project.tasks.register("dexshieldProtect", DexShieldTask::class.java) { task ->
            task.group = "dexshield"
            task.description = "Aplica ofuscación y protección DexShield al artefacto configurado"
            task.configFile.set(extension.configFile)
            task.inputJar.set(extension.inputJar)
            task.outputJar.set(extension.outputJar)
            task.mappingFile.set(extension.mappingFile)
        }
    }
}
