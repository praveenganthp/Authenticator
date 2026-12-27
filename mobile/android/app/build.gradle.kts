plugins {
    alias(libs.plugins.android.application)
    alias(libs.plugins.kotlin.android)
    alias(libs.plugins.kotlin.compose)
}

android {
    namespace = "com.secureauth.app"
    compileSdk = 35

    defaultConfig {
        applicationId = "com.secureauth.app"
        minSdk = 26
        targetSdk = 35
        versionCode = 9
        versionName = "0.7.0"
    }

    flavorDimensions += "mode"
    productFlavors {
        // Default strictly offline authenticator: ZERO INTERNET permission in merged manifest (ADR-005).
        create("offline") {
            dimension = "mode"
            isDefault = true
            buildConfigField("boolean", "CLOUD_SYNC_ENABLED", "false")
            buildConfigField("String", "BUILD_MODE_LABEL", "\"Offline\"")
        }
        // Opt-in connected flavor for testing E2EE Cloud Backup & Push Auth against an HTTPS backend.
        create("connected") {
            dimension = "mode"
            applicationIdSuffix = ".connected"
            versionNameSuffix = "-connected"
            buildConfigField("boolean", "CLOUD_SYNC_ENABLED", "true")
            buildConfigField("String", "BUILD_MODE_LABEL", "\"Connected\"")
        }
    }

    signingConfigs {
        getByName("debug") {
            enableV1Signing = true
            enableV2Signing = true
            enableV3Signing = true
        }
    }

    buildTypes {
        debug {
            signingConfig = signingConfigs.getByName("debug")
        }
        release {
            isMinifyEnabled = true
            isShrinkResources = true
            proguardFiles(
                getDefaultProguardFile("proguard-android-optimize.txt"),
                "proguard-rules.pro",
            )
        }
    }

    buildFeatures {
        compose = true
        buildConfig = true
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
    implementation(project(":core-security"))
    implementation(project(":core-otp"))
    implementation(project(":core-crypto"))
    implementation(project(":core-storage"))
    implementation(project(":core-network"))
    implementation(project(":core-designsystem"))

    implementation(libs.androidx.core.ktx)
    implementation(libs.androidx.lifecycle.runtime.ktx)
    implementation(libs.androidx.activity.compose)
    implementation(platform(libs.androidx.compose.bom))
    implementation(libs.androidx.ui)
    implementation(libs.androidx.ui.graphics)
    implementation(libs.androidx.ui.tooling.preview)
    implementation(libs.androidx.material3)
    implementation(libs.androidx.material.icons.extended)
    implementation(libs.androidx.biometric)
    implementation(libs.androidx.fragment.ktx)
    implementation(libs.androidx.core.splashscreen)
    // Strictly offline QR decoding (ADR-007): CameraX + pure-Java ZXing Core (zero cloud/Play Services).
    implementation(libs.androidx.camera.core)
    implementation(libs.androidx.camera.camera2)
    implementation(libs.androidx.camera.lifecycle)
    implementation(libs.androidx.camera.view)
    implementation(libs.zxing.core)

    testImplementation(libs.junit)
    debugImplementation(libs.androidx.ui.tooling)
}
