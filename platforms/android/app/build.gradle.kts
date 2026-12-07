plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
}

android {
    namespace = "com.rillane.rillane"
    compileSdk = 35

    defaultConfig {
        applicationId = "com.rillane.rillane"
        minSdk = 24
        // demo face targetSdk 33: one full round of traffic acceptance can complete while
        // the VPN service runs; the Android 14+ foreground-service-type/notification-permission
        // boilerplate and the background-resident face belong to the production client batch
        // (see platforms/android/README.md boundaries)
        targetSdk = 33
        versionCode = 1
        versionName = "0.1.0"
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
    kotlinOptions {
        jvmTarget = "17"
    }

    buildFeatures {
        viewBinding = true
    }

    // Rust artifacts (app/src/main/jniLibs/<abi>/librillane_ffi.so) are staged by build.sh;
    // gradle only packages them and does not depend on the NDK (no externalNativeBuild)
}

dependencies {
    // RIL-150 four-tab Material 3 UI: versions compatible with AGP 8.7.3 / compileSdk 35 /
    // minSdk 24 (Material components + Fragment + RecyclerView)
    implementation("androidx.core:core-ktx:1.13.1")
    implementation("androidx.appcompat:appcompat:1.7.0")
    implementation("androidx.fragment:fragment-ktx:1.8.5")
    implementation("androidx.recyclerview:recyclerview:1.3.2")
    implementation("com.google.android.material:material:1.12.0")

    // RIL-162 CI unit-test leg: plain JVM tests (no device). org.json is pulled as a
    // real JVM artifact because the android.jar stubs throw under plain unit tests
    testImplementation("junit:junit:4.13.2")
    testImplementation("org.json:json:20240303")
}
