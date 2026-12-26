plugins {
    alias(libs.plugins.android.library)
    alias(libs.plugins.kotlin.android)
}

android {
    namespace = "com.secureauth.core.storage"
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
    api(project(":core-otp"))
    api(project(":core-crypto"))
    implementation(libs.androidx.core.ktx)
    implementation(libs.sqlcipher.android)
    implementation(libs.androidx.sqlite)
    testImplementation(libs.junit)
}
