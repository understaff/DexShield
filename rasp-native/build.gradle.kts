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
