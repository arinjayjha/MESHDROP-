plugins {
    alias(libs.plugins.android.application)
    alias(libs.plugins.kotlin.android)
    alias(libs.plugins.kotlin.compose)
}

val rustAbis = providers.gradleProperty("meshdrop.abis")
    .map { it.split(',').map(String::trim) }
    .orElse(listOf("arm64-v8a", "armeabi-v7a", "x86_64"))
    .get()

android {
    namespace = "dev.meshdrop.app"
    compileSdk = 35

    defaultConfig {
        applicationId = "dev.meshdrop"
        minSdk = 29
        targetSdk = 35
        versionCode = 1
        versionName = "0.1.0"
        // Only ABIs the Rust engine is built for (JNA alone ships more).
        ndk { abiFilters += rustAbis }
    }

    // Release signing comes from the environment (CI secrets); unsigned otherwise.
    val keystore = System.getenv("MESHDROP_KEYSTORE")
    signingConfigs {
        if (keystore != null) {
            create("release") {
                storeFile = file(keystore)
                storePassword = System.getenv("MESHDROP_KEYSTORE_PASSWORD")
                keyAlias = System.getenv("MESHDROP_KEY_ALIAS")
                keyPassword = System.getenv("MESHDROP_KEY_PASSWORD")
            }
        }
    }

    buildTypes {
        release {
            isMinifyEnabled = true
            isShrinkResources = true
            proguardFiles(getDefaultProguardFile("proguard-android-optimize.txt"), "proguard-rules.pro")
            if (keystore != null) signingConfig = signingConfigs.getByName("release")
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
    kotlinOptions { jvmTarget = "17" }
    lint { lintConfig = file("lint.xml") }
    buildFeatures {
        compose = true
        buildConfig = true
    }
    packaging {
        resources.excludes += setOf("META-INF/AL2.0", "META-INF/LGPL2.1")
    }
}

dependencies {
    implementation(project(":features"))
    implementation(libs.androidx.core.ktx)
    implementation(libs.androidx.activity.compose)
    implementation(libs.androidx.lifecycle.runtime.ktx)
    implementation(libs.androidx.lifecycle.runtime.compose)
    implementation(platform(libs.compose.bom))
    implementation(libs.compose.ui)
    implementation(libs.compose.material3)
}
