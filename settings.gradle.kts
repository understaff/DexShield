pluginManagement {
    repositories {
        gradlePluginPortal()
        mavenCentral()
        google()
    }
}

dependencyResolutionManagement {
    repositoriesMode.set(RepositoriesMode.PREFER_SETTINGS)
    repositories {
        mavenCentral()
        google()
    }
}

rootProject.name = "dexshield"

// Core modules
include(":core")
include(":transforms")
include(":rasp")
include(":crypto")
include(":dex")
include(":rasp-native")

// Plugin & tooling
include(":gradle-plugin")
include(":cli")
include(":tools")

// Testing
include(":tests")
