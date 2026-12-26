pluginManagement {
    repositories {
        google()
        mavenCentral()
        gradlePluginPortal()
    }
}

dependencyResolutionManagement {
    repositoriesMode.set(RepositoriesMode.FAIL_ON_PROJECT_REPOS)
    repositories {
        google()
        mavenCentral()
    }
}

rootProject.name = "SecureAuthAndroid"

include(
    ":app",
    ":core-security",
    ":core-otp",
    ":core-network",
    ":core-crypto",
    ":core-storage",
    ":core-designsystem",
)
