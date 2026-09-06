plugins {
    kotlin("jvm")
    `java-library`
}

dependencies {
    api(project(":core"))
    api(project(":crypto"))
    api("org.ow2.asm:asm:9.5")
    api("org.ow2.asm:asm-tree:9.5")
    api("org.ow2.asm:asm-commons:9.5")

    testImplementation("io.kotest:kotest-runner-junit5:5.7.0")
    testImplementation("io.kotest:kotest-assertions-core:5.7.0")
    testImplementation("io.mockk:mockk:1.13.7")
}

tasks.named<Jar>("jar") {
    archiveBaseName.set("dexshield-transforms")
}
