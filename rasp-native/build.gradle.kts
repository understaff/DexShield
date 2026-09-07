plugins {
    kotlin("jvm")
    `java-library`
}

// Módulo del RASP nativo. La fachada JNI (NativeRasp.kt) y las fuentes C++
// (src/main/cpp) viven aquí; los .so precompilados están en src/main/jniLibs.
//
// El .so se compila con el NDK vía CMake (src/main/cpp/CMakeLists.txt). En un
// consumidor Android real este módulo se empaqueta como AAR con
// externalNativeBuild; aquí se mantiene como módulo JVM para versionar fachada
// + fuentes + binarios y correr en el mismo build multi-módulo.

dependencies {
    testImplementation("io.kotest:kotest-runner-junit5:5.7.0")
    testImplementation("io.kotest:kotest-assertions-core:5.7.0")
}

tasks.named<Jar>("jar") {
    archiveBaseName.set("dexshield-rasp-native")
    // Empaqueta los .so junto a la fachada para consumo tipo AAR.
    from("src/main/jniLibs") { into("lib") }
}

// --- AAR publicable (sin AGP) ---
// Un .aar es un zip con layout fijo: AndroidManifest.xml + classes.jar + jni/<abi>/*.so.
// Se ensambla a mano para no arrastrar el Android Gradle Plugin (ni un SDK de Android)
// al build multi-módulo de DexShield. Consumible por una app con
// `implementation(files("dexshield-rasp-native-<ver>.aar"))`.
val raspClassesJar by tasks.registering(Jar::class) {
    archiveBaseName.set("rasp-classes")
    destinationDirectory.set(layout.buildDirectory.dir("aar-tmp"))
    from(sourceSets["main"].output) // solo clases (la fachada NativeRasp); los .so van en jni/
}

val raspAar by tasks.registering(Zip::class) {
    group = "build"
    description = "Ensambla el AAR del RASP nativo (manifest + classes.jar + jni/<abi>/*.so)"
    dependsOn(raspClassesJar)
    archiveBaseName.set("dexshield-rasp-native")
    archiveVersion.set(project.version.toString())
    archiveExtension.set("aar")
    destinationDirectory.set(layout.buildDirectory.dir("outputs/aar"))
    isPreserveFileTimestamps = false
    isReproducibleFileOrder = true

    from("aar/AndroidManifest.xml")
    from(raspClassesJar.flatMap { it.archiveFile }) { rename { "classes.jar" } }
    from("src/main/jniLibs") { into("jni") } // jni/<abi>/libdexshieldrasp.so
    doLast { logger.lifecycle("AAR -> ${archiveFile.get().asFile.absolutePath}") }
}

tasks.named("assemble") { dependsOn(raspAar) }
