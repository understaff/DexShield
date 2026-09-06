plugins {
    kotlin("jvm")
    `java-gradle-plugin`
}

dependencies {
    implementation(project(":core"))
    implementation(project(":transforms"))
    implementation(gradleApi())

    testImplementation("io.kotest:kotest-runner-junit5:5.7.0")
    testImplementation("io.kotest:kotest-assertions-core:5.7.0")
    testImplementation("org.ow2.asm:asm:9.5")
    testImplementation(gradleTestKit())
}

gradlePlugin {
    plugins {
        create("dexshield") {
            id = "com.dexshield"
            implementationClass = "com.dexshield.gradle.DexShieldPlugin"
            displayName = "DexShield"
            description = "Android code protection and obfuscation"
        }
    }
}
