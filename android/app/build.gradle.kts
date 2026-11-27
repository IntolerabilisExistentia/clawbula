plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.plugin.compose")
}

val minSdkVersion = 24

// Release builds require signing-key.jks at the repo root (gitignored) and
// SIGNING_PASSWORD in the environment. Debug builds use the default debug key.
val signingKeyFile = rootProject.file("../signing-key.jks")
val signingPassword: String? = providers.environmentVariable("SIGNING_PASSWORD").orNull
val releaseSigningAvailable = signingKeyFile.isFile && signingPassword != null

// Derive Android versionName/versionCode from workspace Cargo.toml.
val workspaceVersion = Regex("""(?m)^version = "(\d+)\.(\d+)\.(\d+)"$""")
    .find(rootProject.file("../Cargo.toml").readText())
    ?.groupValues?.drop(1)?.map(String::toInt)
    ?: throw GradleException("Failed to read the workspace version from Cargo.toml")
val appVersionName = workspaceVersion.joinToString(".")
val appVersionCode = workspaceVersion[0] * 1_000_000 + workspaceVersion[1] * 1_000 + workspaceVersion[2]

// ABIs for which `cargo xtask android lib` populates src/main/jniLibs.
val abis = providers.gradleProperty("clawbula.abis").orElse("arm64-v8a").map { v ->
    v.split(',').map(String::trim).filter(String::isNotEmpty)
}

android {
    namespace = "com.mrsobakin.clawbula"
    compileSdk = 36
    // Matches the NDK version used by cargo xtask for stripping libclawbula.so.
    ndkVersion = "27.2.12479018"

    defaultConfig {
        applicationId = "com.mrsobakin.clawbula"
        minSdk = minSdkVersion
        targetSdk = 36
        versionCode = appVersionCode
        versionName = appVersionName
        // Keep only the ABIs that libclawbula.so was built for.
        ndk {
            abiFilters += abis.get()
        }
    }

    signingConfigs {
        if (releaseSigningAvailable) {
            create("release") {
                storeFile = signingKeyFile
                storePassword = signingPassword
                keyAlias = "clawbula"
                keyPassword = signingPassword
            }
        }
    }

    buildTypes {
        release {
            if (releaseSigningAvailable) {
                signingConfig = signingConfigs.getByName("release")
            }
            // R8 keeps the APK small (Compose is mostly unused code).
            isMinifyEnabled = true
            isShrinkResources = true
            proguardFiles(getDefaultProguardFile("proguard-android-optimize.txt"), "proguard-rules.pro")
        }
    }

    buildFeatures {
        compose = true
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    packaging {
        // Keep the libraries compressed in the APK: it is much smaller and
        // the load time difference does not matter for a VPN.
        jniLibs.useLegacyPackaging = true
    }
}

val validateReleaseSigning = tasks.register("validateReleaseSigning") {
    doLast {
        if (signingPassword == null) {
            throw GradleException("SIGNING_PASSWORD is required for release builds")
        }
        if (!signingKeyFile.isFile) {
            throw GradleException("Signing key not found: $signingKeyFile")
        }
    }
}

tasks.configureEach {
    if (name == "preReleaseBuild") {
        dependsOn(validateReleaseSigning)
    }
}

dependencies {
    // The newest versions that still compile against android-36 (later ones
    // need compileSdk 37).
    val composeBom = platform("androidx.compose:compose-bom:2026.05.00")
    implementation(composeBom)
    implementation("androidx.activity:activity-compose:1.12.4")
    implementation("androidx.core:core:1.17.0")
    implementation("androidx.lifecycle:lifecycle-runtime-compose:2.10.0")
    implementation("androidx.compose.material3:material3")
    implementation("androidx.compose.material:material-icons-core")
    implementation("androidx.compose.ui:ui")

    testImplementation("junit:junit:4.13.2")
    // Real org.json for JVM unit tests (android.jar only provides stubs).
    testImplementation("org.json:json:20260814")
}

// libclawbula.so is built by `cargo xtask android lib` into src/main/jniLibs.
// Fail at packaging time if it is missing; unit tests and lint do not need it.
val checkNativeLibs = tasks.register("checkNativeLibs") {
    val dir = layout.projectDirectory.dir("src/main/jniLibs")
    val wanted = abis
    doLast {
        val missing = wanted.get().filterNot { dir.file("$it/libclawbula.so").asFile.isFile }
        if (missing.isNotEmpty()) {
            throw GradleException(
                "no libclawbula.so for ${missing.joinToString()} in src/main/jniLibs; " +
                    "build with `cargo xtask android apk` (or `cargo xtask android lib` first)",
            )
        }
    }
}
tasks.configureEach {
    if (name == "packageDebug" || name == "packageRelease") dependsOn(checkNativeLibs)
}
