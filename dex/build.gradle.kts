plugins {
    kotlin("jvm")
    `java-library`
}

dependencies {
    // Análisis DEX: parser autocontenido propio (DexFile/DexBytes), sin deps.
    // Mutación DEX (reescribir bytecode Dalvik): dexlib2 lee/escribe DEX real.
    api("org.smali:dexlib2:2.5.2")

    testImplementation("io.kotest:kotest-runner-junit5:5.7.0")
    testImplementation("io.kotest:kotest-assertions-core:5.7.0")
}

tasks.named<Jar>("jar") {
    archiveBaseName.set("dexshield-dex")
}
