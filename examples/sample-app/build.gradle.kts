plugins {
    java
    application
    id("com.dexshield")
}

group = "com.sample"
version = "1.0.0"

application {
    mainClass.set("com.sample.App")
}

java {
    sourceCompatibility = JavaVersion.VERSION_21
    targetCompatibility = JavaVersion.VERSION_21
}

// Cablear DexShield: proteger el JAR que produce la tarea `jar`.
dexshield {
    configFile.set(layout.projectDirectory.file("dexshield.yml"))
    inputJar.set(tasks.named<Jar>("jar").flatMap { it.archiveFile })
    outputJar.set(layout.buildDirectory.file("protected/sample-app-protected.jar"))
    mappingFile.set(layout.buildDirectory.file("protected/mapping.txt"))
}

tasks.named("dexshieldProtect") {
    dependsOn("jar")
}
