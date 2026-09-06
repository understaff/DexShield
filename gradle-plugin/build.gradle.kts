plugins {
    kotlin("jvm")
    `java-gradle-plugin`
}

dependencies {
    implementation(project(":core"))
    implementation(project(":transforms"))
    implementation(gradleApi())
    // API de variantes de AGP: compileOnly; la provee el build de la app Android.
    compileOnly("com.android.tools.build:gradle-api:8.5.2")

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
        create("dexshieldAndroid") {
            id = "com.dexshield.android"
            implementationClass = "com.dexshield.gradle.DexShieldAndroidPlugin"
            displayName = "DexShield (Android/AGP)"
            description = "Integra DexShield en el pipeline de variantes de AGP (antes de R8/D8)"
        }
    }
}
