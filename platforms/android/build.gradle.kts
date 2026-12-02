// RILLANE Android demo — root build script
// AGP/Kotlin versions are pinned here; the gradle distribution is bootstrapped by
// build.sh (see platforms/android/build.sh)
plugins {
    id("com.android.application") version "8.7.3" apply false
    id("org.jetbrains.kotlin.android") version "2.0.21" apply false
}
