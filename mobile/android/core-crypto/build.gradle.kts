plugins {
    alias(libs.plugins.android.library)
    alias(libs.plugins.kotlin.android)
}

android {
    namespace = "com.secureauth.core.crypto"
    compileSdk = 35

    defaultConfig {
        minSdk = 26
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
    kotlinOptions {
        jvmTarget = "17"
    }
}

dependencies {
    api(project(":core-security"))
    implementation(libs.androidx.core.ktx)
    // Audited standard Argon2id (RFC 9106) per ADR-003 (zero custom KDF implementations).
    implementation(libs.bouncycastle.prov)
    testImplementation(libs.junit)
}
