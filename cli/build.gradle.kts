plugins {
    kotlin("jvm")
    application
}

dependencies {
    implementation(project(":core"))
    implementation(project(":transforms"))
    implementation(project(":rasp"))
    implementation(project(":crypto"))
    implementation(project(":dex"))
    implementation(project(":tools"))

    // CLI parsing
    implementation("com.github.ajalt.clikt:clikt:4.2.0")

    testImplementation("io.kotest:kotest-runner-junit5:5.7.0")
    testImplementation("io.kotest:kotest-assertions-core:5.7.0")
}

application {
    mainClass.set("com.dexshield.cli.MainKt")
}

// --- Auto-protección (dogfooding): DexShield se ofusca a sí mismo ---
//
// Tras `installDist`, corre el CLI recién construido para proteger el jar
// `dexshield-core` DENTRO de la distribución: virtualiza el cliente de licencia
// (@Virtualize) y cifra sus cadenas, sin renombrar. Así cada build entrega el
// binario con el gate de activación ya virtualizado (no bytecode legible),
// sin ningún paso manual. Empaqueta la dist endurecida en un zip aparte.
val hardenSelf by tasks.registering {
    dependsOn("installDist")
    notCompatibleWithConfigurationCache("Ejecuta el CLI (exec) sobre su propia distribución")
    val installDir = layout.buildDirectory.dir("install/cli")
    val outZip = layout.buildDirectory.file("distributions/cli-${project.version}-hardened.zip")
    val selfCfg = layout.projectDirectory.file("dexshield-self.yml")
    inputs.file(selfCfg)
    outputs.file(outZip)
    doLast {
        val libDir = installDir.get().dir("lib").asFile
        val coreJar = libDir.listFiles { f -> f.name.startsWith("dexshield-core-") && f.name.endsWith(".jar") }
            ?.firstOrNull() ?: error("No se encontró dexshield-core-*.jar en ${libDir}")
        val hardened = File(libDir, "core-hardened.tmp.jar")

        logger.lifecycle("DexShield self-harden: protegiendo ${coreJar.name} (virtualiza @Virtualize + cifra strings)")
        exec {
            commandLine(
                "java", "-cp", "${libDir}${File.separator}*",
                "com.dexshield.cli.MainKt", "protect",
                "--config", selfCfg.asFile.absolutePath,
                "--input", coreJar.absolutePath,
                "--output", hardened.absolutePath
            )
            environment("DEXSHIELD_LICENSE", "self-build")
        }
        // Reemplaza el core por su versión endurecida y limpia el mapping generado.
        coreJar.delete()
        hardened.renameTo(coreJar)
        File(libDir, "mapping.txt").delete()

        // Zip de la distribución endurecida (misma estructura que distZip).
        val zip = outZip.get().asFile
        zip.parentFile.mkdirs()
        ant.withGroovyBuilder {
            "zip"("destfile" to zip.absolutePath) {
                "zipfileset"("dir" to installDir.get().asFile.absolutePath, "prefix" to "cli")
            }
        }
        logger.lifecycle("DexShield self-harden: distribución endurecida -> ${zip}")
    }
}
