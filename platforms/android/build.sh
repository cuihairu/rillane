#!/usr/bin/env bash
# platforms/android/build.sh —— RILLANE Android demo production line (P3-4)
#
# Flow: cross-compile the rillane-ffi cdylib (the cross 0.2.5 container image ships
# an NDK toolchain — same convention as platforms/openwrt; wiring the NDK directly on
# the host means feeding CC/AR/cmake per dependency, and neither ring nor aws-lc-sys
# detects a bare clang prefix) → stage into jniLibs → gradle assembleDebug
# (gradle only packages the staged .so; no NDK/externalNativeBuild needed).
#
# Usage:
#   platforms/android/build.sh                     # arm64-v8a + x86_64 + APK
#   platforms/android/build.sh arm64-v8a           # single ABI (only the .so + packaging)
#   APK_TASK=assembleRelease platforms/android/build.sh          # switch the packaging task
#
# Environment requirements:
#   - docker + cross (cross-compilation; the image is pulled automatically the first time)
#   - ANDROID_HOME (or ~/Android/Sdk): the gradle-side SDK (compileSdk 35 +
#     build-tools 35; licenses already accepted)
#   - java 17+; network (first run pulls the gradle distribution and AGP/Kotlin plugins)
#   - unzip / curl: gradle bootstrap and artifact verification
set -euo pipefail
cd "$(dirname "$0")/../.."

ABIS=(${@:-arm64-v8a x86_64})
APK_TASK=${APK_TASK:-assembleDebug}
GRADLE_VER=8.10.2
TOOLS_DIR=${RILLANE_TOOLS_DIR:-$HOME/.rillane-tools}

# ---- ABI → rust triple (the NDK API level is fixed inside the cross image) ----
triple_of() {
    case "$1" in
        arm64-v8a) echo aarch64-linux-android ;;
        armeabi-v7a) echo armv7-linux-androideabi ;;
        x86_64) echo x86_64-linux-android ;;
        *) echo "unmapped ABI: $1" >&2; return 1 ;;
    esac
}

# ---- rillane-ffi cross build (cross container; artifacts land in the repo ./target, same as openwrt) ----
# Mobile host build profile (RIL-040/RIL-082): --no-default-features --features mobile
# — default is the full profile (wasmtime/JIT); the mobile cdylib carries no WASM plugin
# face (pinned by the rillane-ffi Cargo.toml profile note + mobile_diagnostic_bridge_v1.json).
FFI_FEATURE_ARGS=(--no-default-features --features mobile)
for abi in "${ABIS[@]}"; do
    triple="$(triple_of "$abi")"
    echo "=== [$abi → $triple] cross build --release -p rillane-ffi ${FFI_FEATURE_ARGS[*]}"
    env -u CARGO_TARGET_DIR cross build --release -p rillane-ffi \
        --target "$triple" "${FFI_FEATURE_ARGS[@]}"
    so="target/$triple/release/librillane_ffi.so"
    [ -f "$so" ] || { echo "missing artifact $so" >&2; exit 1; }
    file "$so" | grep -qE "ARM aarch64|Intel 80386|x86-64|ELF" \
        || { echo "artifact ELF shape unexpected: $so" >&2; exit 1; }
    mkdir -p "platforms/android/app/src/main/jniLibs/$abi"
    cp "$so" "platforms/android/app/src/main/jniLibs/$abi/librillane_ffi.so"
done

# ---- gradle bootstrap (distribution downloaded on demand; no wrapper, no dependence on the system gradle version) ----
GRADLE_BIN="$TOOLS_DIR/gradle-$GRADLE_VER/bin/gradle"
if [ ! -x "$GRADLE_BIN" ]; then
    echo "=== downloading gradle $GRADLE_VER -> $TOOLS_DIR"
    mkdir -p "$TOOLS_DIR"
    curl -fL --retry 3 -o "$TOOLS_DIR/gradle-$GRADLE_VER-bin.zip.part" \
        "https://services.gradle.org/distributions/gradle-$GRADLE_VER-bin.zip"
    mv "$TOOLS_DIR/gradle-$GRADLE_VER-bin.zip.part" "$TOOLS_DIR/gradle-$GRADLE_VER-bin.zip"
    unzip -q -o "$TOOLS_DIR/gradle-$GRADLE_VER-bin.zip" -d "$TOOLS_DIR"
fi

# ---- SDK location (gradle side) ----
ANDROID_HOME=${ANDROID_HOME:-${ANDROID_SDK_ROOT:-$HOME/Android/Sdk}}
[ -d "$ANDROID_HOME" ] || { echo "Android SDK not found: set ANDROID_HOME" >&2; exit 1; }

echo "=== gradle $APK_TASK (SDK: $ANDROID_HOME)"
(cd platforms/android && ANDROID_HOME="$ANDROID_HOME" "$GRADLE_BIN" "$APK_TASK")

APK="platforms/android/app/build/outputs/apk/debug/app-debug.apk"
[ "$APK_TASK" = "assembleDebug" ] || APK="platforms/android/app/build/outputs/apk/release/app-release-unsigned.apk"
[ -f "$APK" ] || { echo "missing APK: $APK" >&2; exit 1; }

# ---- Artifact check: the .so really is inside the APK (per ABI) ----
# Write to disk first, then grep: an early-exit grep -q inside a pipe plus pipefail would
# drag the upstream unzip exit code into the verdict (one observed false "missing member",
# not reproducible) — a materialized list makes the check deterministic and, on failure,
# the full list can be printed for reconciliation.
echo "=== APK: $APK ($(du -h "$APK" | cut -f1))"
APK_LIST=$(mktemp)
trap 'rm -f "$APK_LIST"' EXIT
unzip -l "$APK" > "$APK_LIST" || { echo "failed to list APK contents: $APK" >&2; exit 1; }
for abi in "${ABIS[@]}"; do
    grep -q "lib/$abi/librillane_ffi.so" "$APK_LIST" \
        || { echo "APK lacks lib/$abi/librillane_ffi.so; actual list:" >&2; cat "$APK_LIST" >&2; exit 1; }
done
grep -E "lib/.*librillane_ffi|classes\.dex" "$APK_LIST"
echo "done. install with: adb install -r $APK"
