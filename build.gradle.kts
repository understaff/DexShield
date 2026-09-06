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

        // Publicacion: solo los modulos libreria reutilizables.
        if (project.name in listOf("core", "transforms", "crypto")) {
            apply(plugin = "maven-publish")
            extensions.configure<JavaPluginExtension> {
                withSourcesJar()
                withJavadocJar()
            }
            extensions.configure<org.gradle.api.publish.PublishingExtension> {
                publications.create(
                    "mavenJava",
                    org.gradle.api.publish.maven.MavenPublication::class.java
                ) {
                    from(components.getByName("java"))
                    artifactId = "dexshield-${project.name}"
                    pom {
                        name.set("DexShield ${project.name}")
                        description.set(
                            "DexShield - framework open-source de ofuscacion y proteccion de codigo Android"
                        )
                        url.set("https://github.com/garibayivan/DexShield")
                        licenses {
                            license {
                                name.set("Apache License 2.0")
                                url.set("https://www.apache.org/licenses/LICENSE-2.0")
                            }
                        }
                        developers {
                            developer {
                                id.set("garibayivan")
                                name.set("Ivan Garibay")
                                email.set("garibay.ivan@gmail.com")
                                url.set("https://github.com/garibayivan")
                                organization.set("ControlPos")
                                organizationUrl.set("https://github.com/garibayivan")
                                roles.set(listOf("author", "maintainer"))
                            }
                        }
                        scm {
                            url.set("https://github.com/garibayivan/DexShield")
                            connection.set("scm:git:https://github.com/garibayivan/DexShield.git")
                            developerConnection.set("scm:git:ssh://git@github.com/garibayivan/DexShield.git")
                        }
                    }
                }
            }
        }
    }
}
