pluginManagement {
    repositories {
        mavenCentral()
        google()
    }
    // Toma el plugin `com.dexshield` del build de DexShield (composite build),
    // sin necesidad de publicarlo.
    includeBuild("../..")
}

dependencyResolutionManagement {
    repositories {
        mavenCentral()
        google()
    }
}

rootProject.name = "sample-app"
