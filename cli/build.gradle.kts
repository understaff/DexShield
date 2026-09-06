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
