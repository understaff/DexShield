plugins {
    kotlin("jvm")
    `java-library`
}

dependencies {
    // ASM for bytecode manipulation
    api("org.ow2.asm:asm:9.5")
    api("org.ow2.asm:asm-tree:9.5")
    api("org.ow2.asm:asm-analysis:9.5")
    api("org.ow2.asm:asm-util:9.5")
    api("org.ow2.asm:asm-commons:9.5")

    // YAML parsing
    api("com.fasterxml.jackson.dataformat:jackson-dataformat-yaml:2.15.2")
    api("com.fasterxml.jackson.module:jackson-module-kotlin:2.15.2")

    // ANTLR for config parsing (optional)
    api("org.antlr:antlr4-runtime:4.13.0")

    // Testing
    testImplementation("io.kotest:kotest-runner-junit5:5.7.0")
    testImplementation("io.kotest:kotest-assertions-core:5.7.0")
    testImplementation("io.mockk:mockk:1.13.7")
}

tasks.named<Jar>("jar") {
    archiveBaseName.set("dexshield-core")
    archiveVersion.set(project.version.toString())
}
