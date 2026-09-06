import org.jetbrains.kotlin.gradle.tasks.KotlinCompile

// Resolvemos el plugin de Kotlin vía classpath del buildscript (Maven Central)
// en lugar del Gradle Plugin Portal, que no es accesible en este entorno.
buildscript {
    repositories {
        mavenCentral()
        google()
    }
    dependencies {
        classpath("org.jetbrains.kotlin:kotlin-gradle-plugin:1.9.24")
    }
}

allprojects {
    group = "com.dexshield"
    version = "0.1.0-SNAPSHOT"
    // Los repositorios se declaran en settings.gradle.kts (dependencyResolutionManagement).
}

subprojects {
    plugins.withId("org.jetbrains.kotlin.jvm") {
        extensions.configure<JavaPluginExtension> {
            sourceCompatibility = JavaVersion.VERSION_17
            targetCompatibility = JavaVersion.VERSION_17
        }

        tasks.withType<KotlinCompile>().configureEach {
            kotlinOptions {
                jvmTarget = "17"
                freeCompilerArgs = listOf("-opt-in=kotlin.RequiresOptIn")
            }
        }

        dependencies {
            add("implementation", "org.jetbrains.kotlin:kotlin-stdlib:1.9.24")
            add("implementation", "org.apache.logging.log4j:log4j-core:2.21.1")
            add("implementation", "org.apache.logging.log4j:log4j-api:2.21.1")

            add("testImplementation", "org.junit.jupiter:junit-jupiter:5.9.3")
        }

        tasks.withType<Test>().configureEach {
            useJUnitPlatform()
        }
    }
}
