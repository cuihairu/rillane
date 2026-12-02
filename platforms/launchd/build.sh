#!/usr/bin/env bash
# platforms/launchd/build.sh —— RILLANE macOS universal2 tar.gz production line (P3-3, platform-packaging.md §4)
#
# Usage (**must run natively on macOS** — Apple SDK redistribution restrictions mean
# Linux cannot cross-produce Mach-O, the same rationale as the CI darwin exclusion;
# Linux-side verification in this repo is only bash -n + the plist structural face,
# see README "验证边界" — i18n-keep: zh README heading needle):
#   platforms/launchd/build.sh
#   OUT_DIR=/tmp/rillane-mac platforms/launchd/build.sh
#
# Artifacts: $OUT_DIR/rillane_<version>_macos_universal2.tar.gz
#       (rillaned + rillanectl + com.rillane.rillaned.plist + install/uninstall.sh +
#       rillane.yaml.example)

set -euo pipefail
cd "$(dirname "$0")/../.."

HOST_TARGET="$(rustc -vV | sed -n 's/^host: //p')"
case "$HOST_TARGET" in
    *darwin*) ;;
    *) echo "this script must run natively on macOS (current host=$HOST_TARGET; Apple SDK licensing prevents Linux from cross-producing Mach-O)" >&2; exit 1 ;;
esac

OUT_DIR=${OUT_DIR:-dist/launchd}
PKG_VERSION="$(sed -n 's/^version = "\(.*\)"/\1/p' apps/rillaned/Cargo.toml | head -1)"
TARBALL="$OUT_DIR/rillane_${PKG_VERSION}_macos_universal2.tar.gz"
BUNDLE="rillane-${PKG_VERSION}-macos-universal2"
TARGETS=(aarch64-apple-darwin x86_64-apple-darwin)

mkdir -p "$OUT_DIR"
stage="$(mktemp -d)"
trap 'rm -rf "$stage"' EXIT
mkdir -p "$stage/$BUNDLE"

for target in "${TARGETS[@]}"; do
    env -u CARGO_TARGET_DIR CARGO_PROFILE_RELEASE_STRIP=symbols \
        cargo build --release --target "$target" -p rillaned -p rillanectl 2>&1 | tail -2
done

# ---- universal2 merge + Mach-O assertion ----
for binname in rillaned rillanectl; do
    lipo -create \
        -output "$stage/$BUNDLE/$binname" \
        "target/aarch64-apple-darwin/release/$binname" \
        "target/x86_64-apple-darwin/release/$binname"
    # the assertion grep runs without -q (same SIGPIPE lesson as the deb production line)
    lipo -info "$stage/$BUNDLE/$binname" | grep "arm64 x86_64" >/dev/null || {
        echo "lipo assertion failed: $binname is not universal2" >&2; exit 1; }
    chmod 755 "$stage/$BUNDLE/$binname"
done

install -m644 platforms/launchd/com.rillane.rillaned.plist "$stage/$BUNDLE/com.rillane.rillaned.plist"
install -m755 platforms/launchd/install.sh "$stage/$BUNDLE/install.sh"
install -m755 platforms/launchd/uninstall.sh "$stage/$BUNDLE/uninstall.sh"
install -m644 platforms/launchd/rillane.yaml.example "$stage/$BUNDLE/rillane.yaml.example"

tar -czf "$TARBALL" -C "$stage" "$BUNDLE"
echo "=== done: $TARBALL ==="
