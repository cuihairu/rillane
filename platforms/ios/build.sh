#!/usr/bin/env bash
# platforms/ios/build.sh —— rillane-ffi static library iOS cross build (**requires macOS + Xcode**)
#
# This repo's dev environment is Linux: this script runs on a macOS machine
# (Xcode command line tools +
# rustup target add aarch64-apple-ios aarch64-apple-ios-sim x86_64-apple-ios) and
# produces an xcframework for the Packet Tunnel Provider extension to link.
#
# Usage (macOS):
#   platforms/ios/build.sh            # ios + ios-sim + ios-x86_64, three faces
set -euo pipefail
cd "$(dirname "$0")/../.."

OUT=platforms/ios/build
mkdir -p "$OUT"

build_one() { # triple, sysroot target name
    local triple="$1"
    echo "=== [$triple] cargo build --release -p rillane-ffi"
    cargo build --release -p rillane-ffi --target "$triple"
    # The cdylib face is linked by the Xcode project; here the object code from the
    # static rlib is synthesized into a .a — in practice ar merges this crate with its
    # dependencies under release deps (simplification: linking the dylib directly also
    # works, but in-process static linking fits Network Extension sandbox distribution
    # constraints better)
    ar crs "$OUT/librillane_ffi_${triple}.a" target/"$triple"/release/librillane_ffi.rlib
}

# Simplified path: packing the rlib into a .a only holds when all dependencies are
# static; the sturdier approach is letting Xcode link all rlibs. The cdylib artifacts
# are kept here as the primary deliverable:
for t in aarch64-apple-ios aarch64-apple-ios-sim x86_64-apple-ios; do
    cargo build --release -p rillane-ffi --target "$t"
done

echo "=== synthesizing xcframework (cdylib face)"
rm -rf "$OUT/rillane_ffi.xcframework"
xcodebuild -create-xcframework \
    -library target/aarch64-apple-ios/release/librillane_ffi.dylib -headers crates/rillane-ffi/include \
    -library target/aarch64-apple-ios-sim/release/librillane_ffi.dylib -headers crates/rillane-ffi/include \
    -library target/x86_64-apple-ios/release/librillane_ffi.dylib -headers crates/rillane-ffi/include \
    -output "$OUT/rillane_ffi.xcframework"

echo "done: $OUT/rillane_ffi.xcframework (drag into the Packet Tunnel Provider extension Link Binary)"
