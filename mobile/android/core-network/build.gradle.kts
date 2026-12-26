plugins {
    alias(libs.plugins.kotlin.jvm)
}

kotlin {
    jvmToolchain(17)
}

/**
 * ADR-005: :core-network MUST NEVER depend on :core-otp or :core-storage.
 * Verified automatically by the root `verifySecurityArchitecture` Gradle task.
 */
dependencies {
    implementation(project(":core-security"))
    testImplementation(libs.junit)
}
