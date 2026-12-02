#!/usr/bin/env bash
# platforms/windows/build.sh —— RILLANE Windows zip delivery-package production line (P3-3, platform-packaging.md §3)
#
# Usage:
#   platforms/windows/build.sh                    # x86_64-pc-windows-gnu (default)
#   OUT_DIR=/tmp/rillane-win platforms/windows/build.sh
#
# Dependencies: cross (in-container MinGW C toolchain; same target as CI, aws-lc-sys proven
# to build), python3 (zip assembly/assertions).
# Artifacts: $OUT_DIR/rillane_<version>_x86_64_windows.zip (rillaned.exe + rillanectl.exe +
#       rillane.yaml.example + install/uninstall-service.ps1 + README.txt) +
#       .build-log.txt (PE static verification + zip layout assertion record).
# Verification tiers: L1/L2 run fully on the host; L3 run smoke and L4 service install need
# Windows — see the README for boundaries.

set -euo pipefail
cd "$(dirname "$0")/../.."

TARGET=${1:-x86_64-pc-windows-gnu}
OUT_DIR=${OUT_DIR:-dist/windows}
PKG_VERSION="$(sed -n 's/^version = "\(.*\)"/\1/p' apps/rillaned/Cargo.toml | head -1)"
LOG="$OUT_DIR/.build-log.txt"
ZIP="$OUT_DIR/rillane_${PKG_VERSION}_x86_64_windows.zip"
BUNDLE="rillane-${PKG_VERSION}-x86_64-windows"

mkdir -p "$OUT_DIR"
echo "=== rillane windows zip packaging $(date -Is) ===" > "$LOG"

env -u CARGO_TARGET_DIR CARGO_PROFILE_RELEASE_STRIP=symbols \
    cross build --release --target "$TARGET" -p rillaned -p rillanectl 2>&1 | tail -2
echo "[$TARGET] build ok" | tee -a "$LOG"
BIN="target/$TARGET/release"

# ---- Static verification (L2: PE32+ x86-64 assertions; file's wording drifts across versions,
#      so a split double assertion;
#      the assertion grep runs without -q — an immediate exit on match would make the upstream file
#      process receive SIGPIPE and get killed) ----
file "$BIN/rillaned.exe" | tee -a "$LOG"
file "$BIN/rillaned.exe" | grep "PE32+ executable" >/dev/null || {
    echo "file verification failed: not a PE32+ executable" >&2; exit 1; }
file "$BIN/rillaned.exe" | grep "x86-64" >/dev/null || {
    echo "file verification failed: not x86-64" >&2; exit 1; }

# ---- zip assembly (python3 zipfile, no zip package needed) ----
stage="$(mktemp -d)"
trap 'rm -rf "$stage"' EXIT
mkdir -p "$stage/$BUNDLE"
install -m755 "$BIN/rillaned.exe" "$stage/$BUNDLE/rillaned.exe"
install -m755 "$BIN/rillanectl.exe" "$stage/$BUNDLE/rillanectl.exe"
install -m644 platforms/windows/rillane.yaml.example "$stage/$BUNDLE/rillane.yaml.example"
install -m644 platforms/windows/install-service.ps1 "$stage/$BUNDLE/install-service.ps1"
install -m644 platforms/windows/uninstall-service.ps1 "$stage/$BUNDLE/uninstall-service.ps1"
install -m644 platforms/windows/README.txt "$stage/$BUNDLE/README.txt"
rm -f "$ZIP"
python3 - "$stage" "$ZIP" <<'EOF'
import os, sys, zipfile
stage, out = sys.argv[1], sys.argv[2]
root = os.path.join(stage, os.listdir(stage)[0])
with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as z:
    for dirpath, _, files in sorted(os.walk(root)):
        for f in sorted(files):
            p = os.path.join(dirpath, f)
            z.write(p, os.path.relpath(p, stage))
EOF

# ---- zip layout assertion (L2) ----
python3 - "$ZIP" "$BUNDLE" <<'EOF'
import sys, zipfile
zpath, bundle = sys.argv[1], sys.argv[2]
names = set(zipfile.ZipFile(zpath).namelist())
need = {f"{bundle}/{n}" for n in (
    "rillaned.exe", "rillanectl.exe", "rillane.yaml.example",
    "install-service.ps1", "uninstall-service.ps1", "README.txt")}
missing = need - names
if missing:
    sys.exit(f"zip layout missing members: {sorted(missing)}")
EOF
echo "[$TARGET] zip layout assertion passed" | tee -a "$LOG"
ls -la "$ZIP" | tee -a "$LOG"
echo "=== done: $ZIP ===" | tee -a "$LOG"