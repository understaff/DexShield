package com.dexshield.gradle

import com.android.build.api.artifact.ScopedArtifact
import com.android.build.api.variant.ApplicationAndroidComponentsExtension
import com.android.build.api.variant.ScopedArtifacts
import org.gradle.api.Plugin
import org.gradle.api.Project

/**
 * Plugin de integración con el Android Gradle Plugin.
 *
 * Se aplica con `id("com.dexshield.android")` en un módulo `com.android.application`.
 * Para cada variante registra una [DexShieldTransformTask] cableada al artefacto
 * de clases del proyecto (scope PROJECT), de modo que DexShield corre entre la
 * compilación y R8/D8.
 *
 * Configuración por el bloque `dexshield { configFile.set(...) }`; si no se indica,
 * usa `dexshield.yml` en la raíz del módulo.
 */
class DexShieldAndroidPlugin : Plugin<Project> {

    override fun apply(project: Project) {
        val ext = project.extensions.findByType(DexShieldExtension::class.java)
            ?: project.extensions.create("dexshield", DexShieldExtension::class.java)

        val android = project.extensions.findByType(
            ApplicationAndroidComponentsExtension::class.java
        ) ?: error(
            "DexShield: aplica 'com.android.application' ANTES de 'com.dexshield.android'."
        )

        android.onVariants { variant ->
            val cfg = ext.configFile.orElse(
                project.layout.projectDirectory.file("dexshield.yml")
            )
            val cap = variant.name.replaceFirstChar { it.uppercase() }
            val taskProvider = project.tasks.register(
                "dexshieldTransform$cap", DexShieldTransformTask::class.java
            ) { t ->
                t.group = "dexshield"
                t.description = "Protege las clases de la variante ${variant.name} antes de R8/D8"
                t.configFile.set(cfg)
                t.mappingFile.set(
                    project.layout.buildDirectory.file("outputs/dexshield/${variant.name}/mapping.txt")
                )
            }

            variant.artifacts
                .forScope(ScopedArtifacts.Scope.PROJECT)
                .use(taskProvider)
                .toTransform(
                    ScopedArtifact.CLASSES,
                    DexShieldTransformTask::allJars,
                    DexShieldTransformTask::allDirectories,
                    DexShieldTransformTask::output,
                )
        }
    }
}
