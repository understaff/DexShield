plugins {
    kotlin("jvm")
    `java-library`
}

dependencies {
    api(project(":core"))
    api(project(":transforms"))

    testImplementation("io.kotest:kotest-runner-junit5:5.7.0")
    testImplementation("io.kotest:kotest-assertions-core:5.7.0")
}

tasks.named<Jar>("jar") {
    archiveBaseName.set("dexshield-rasp")
}
