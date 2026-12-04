import org.gradle.internal.os.OperatingSystem

plugins {
    alias(libs.plugins.android.library)
    alias(libs.plugins.kotlin.android)
}

val rustDir = rootProject.file("../rust")
val jniOut = layout.buildDirectory.dir("rustJniLibs")
val bindingsOut = layout.buildDirectory.dir("generated/source/uniffi")
val skipRust = providers.gradleProperty("meshdrop.skipRust").map { it.toBoolean() }.orElse(false)
val rustAbis = providers.gradleProperty("meshdrop.abis")
    .map { it.split(',').map(String::trim) }
    .orElse(listOf("arm64-v8a", "armeabi-v7a", "x86_64"))
val cargo = if (OperatingSystem.current().isWindows) "cargo.exe" else "cargo"

android {
    namespace = "dev.meshdrop.core"
    compileSdk = 35
    ndkVersion = "28.2.13676358"

    defaultConfig {
        minSdk = 29
        consumerProguardFiles("consumer-rules.pro")
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
    kotlinOptions { jvmTarget = "17" }
    lint { lintConfig = file("lint.xml") }

    sourceSets["main"].jniLibs.srcDir(jniOut)
    sourceSets["main"].java.srcDir(bindingsOut)
}

/** Cross-compiles `meshdrop-ffi` for every Android ABI with cargo-ndk (release profile). */
val cargoBuildAndroid by tasks.registering(Exec::class) {
    group = "rust"
    description = "Builds libmeshdrop_ffi.so for Android ABIs"
    onlyIf { !skipRust.get() }
    workingDir = rustDir
    inputs.dir(rustDir.resolve("crates"))
    inputs.file(rustDir.resolve("Cargo.lock"))
    outputs.dir(jniOut)
    val args = mutableListOf(cargo, "ndk")
    rustAbis.get().forEach { args += listOf("-t", it) }
    args += listOf("-P", "29", "-o", jniOut.get().asFile.absolutePath, "build", "--release", "-p", "meshdrop-ffi")
    commandLine(args)
    doFirst { environment("ANDROID_NDK_HOME", android.ndkDirectory.absolutePath) }
}

/** Generates the Kotlin bindings from the compiled library's embedded UniFFI metadata. */
val generateUniffiBindings by tasks.registering(Exec::class) {
    group = "rust"
    description = "Generates Kotlin bindings for meshdrop-ffi"
    onlyIf { !skipRust.get() }
    dependsOn(cargoBuildAndroid)
    workingDir = rustDir
    val lib = jniOut.map { it.file("arm64-v8a/libmeshdrop_ffi.so") }
    inputs.dir(jniOut)
    outputs.dir(bindingsOut)
    commandLine(
        cargo, "run", "-q", "-p", "uniffi-bindgen", "--", "generate",
        "--library", lib.get().asFile.absolutePath,
        "--language", "kotlin", "--no-format",
        "--out-dir", bindingsOut.get().asFile.absolutePath,
    )
}

tasks.named("preBuild") { dependsOn(generateUniffiBindings) }

dependencies {
    api(libs.jna) { artifact { type = "aar" } }
    api(libs.coroutines.android)
    implementation(libs.androidx.core.ktx)
    testImplementation(libs.junit)
    testImplementation(libs.coroutines.test)
}
