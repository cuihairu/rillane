#!/usr/bin/env bash
# platforms/systemd/build.sh —— RILLANE Linux deb packaging production line (P3-3, platform-packaging.md §2)
#
# Usage:
#   platforms/systemd/build.sh                                  # amd64 + arm64, both targets (default matrix)
#   platforms/systemd/build.sh aarch64-unknown-linux-gnu        # a specific target
#   OUT_DIR=/tmp/rillane-deb platforms/systemd/build.sh            # artifact dir override
#
# Dependencies: cross (arm64 uses the in-container C toolchain), dpkg-deb, qemu-aarch64
# (arm64 smoke).
# Artifacts: $OUT_DIR/rillane_<version>_<deb arch>.deb per target + a .build-log.txt in the
#       same dir (file static verification + dpkg layout assertions + extraction smoke record,
#       same convention as the OpenWrt production line).
# Verification tiers: L1/L2/L3 run fully on the host (platform-packaging.md §5); the real-device
# systemd enable/start face (L4) is outside this host's capability — see README 验证边界
# (i18n-keep: zh README heading needle) for boundaries.

set -euo pipefail
cd "$(dirname "$0")/../.."

TARGETS=(${@:-x86_64-unknown-linux-gnu aarch64-unknown-linux-gnu})
OUT_DIR=${OUT_DIR:-dist/deb}
PKG_VERSION="$(sed -n 's/^version = "\(.*\)"/\1/p' apps/rillaned/Cargo.toml | head -1)"
PKG_RELEASE=1
HOST_TARGET="$(rustc -vV | sed -n 's/^host: //p')"
LOG="$OUT_DIR/.build-log.txt"

# rust triple → Debian architecture
deb_arch() {
    case "$1" in
        x86_64-unknown-linux-gnu) echo amd64 ;;
        aarch64-unknown-linux-gnu) echo arm64 ;;
        *) echo "unmapped deb architecture: $1" >&2; return 1 ;;
    esac
}

mkdir -p "$OUT_DIR"
echo "=== rillane deb packaging $(date -Is) ===" > "$LOG"

for target in "${TARGETS[@]}"; do
    arch="$(deb_arch "$target")"
    deb="$OUT_DIR/rillane_${PKG_VERSION}-${PKG_RELEASE}_${arch}.deb"
    stage="$OUT_DIR/stage-$arch"
    runner=()

    # ---- Build (host native / cross on another machine; same env convention as OpenWrt) ----
    if [ "$target" = "$HOST_TARGET" ]; then
        BIN_DIR="target/release"
        env -u CARGO_TARGET_DIR CARGO_PROFILE_RELEASE_STRIP=symbols \
            cargo build --release -p rillaned -p rillanectl 2>&1 | tail -2
    else
        BIN_DIR="target/$target/release"
        if [ -x "$(command -v qemu-aarch64)" ]; then
            runner=(qemu-aarch64 -L /usr/aarch64-linux-gnu)
        fi
        env -u CARGO_TARGET_DIR CARGO_PROFILE_RELEASE_STRIP=symbols \
            cross build --release --target "$target" -p rillaned -p rillanectl 2>&1 | tail -2
    fi
    echo "[$target] build ok (bin=$BIN_DIR)" | tee -a "$LOG"

    # ---- Static verification (L2: file architecture assertions; gnu targets are PIE, so only
    #      the ELF 64-bit face + architecture are asserted) ----
    # the assertion grep always runs without -q (-q exits on first match → the upstream process
    # gets SIGPIPE → pipefail kills the chain)
    file "$BIN_DIR/rillaned" | tee -a "$LOG"
    file "$BIN_DIR/rillaned" | grep "ELF 64-bit LSB" >/dev/null || {
        echo "[$target] file verification failed: not ELF 64-bit" >&2; exit 1; }
    case "$arch" in
        amd64) file "$BIN_DIR/rillaned" | grep "x86-64" >/dev/null || { echo "[$target] not x86-64" >&2; exit 1; } ;;
        arm64) file "$BIN_DIR/rillaned" | grep "ARM aarch64" >/dev/null || { echo "[$target] not aarch64" >&2; exit 1; } ;;
    esac

    # ---- deb assembly (root-free: --root-owner-group) ----
    rm -rf "$stage"
    mkdir -p "$stage/DEBIAN" "$stage/usr/bin" "$stage/etc/rillane" "$stage/lib/systemd/system"
    install -m755 "$BIN_DIR/rillaned" "$stage/usr/bin/rillaned"
    install -m755 "$BIN_DIR/rillanectl" "$stage/usr/bin/rillanectl"
    install -m644 platforms/systemd/rillane.yaml.example "$stage/etc/rillane/rillane.yaml.example"
    install -m644 platforms/systemd/rillane.service "$stage/lib/systemd/system/rillane.service"
    cat > "$stage/DEBIAN/control" <<EOF
Package: rillane
Version: ${PKG_VERSION}-${PKG_RELEASE}
Section: net
Priority: optional
Architecture: ${arch}
Maintainer: RILLANE Project <rillane@example.invalid>
Description: RILLANE smart egress proxy daemon
 Homepage: https://github.com/cuihairu/rillane
EOF
    # conffiles: register the example file that actually exists in the package data (newer
    # dpkg-deb --build strictly validates that a registered conffile lives inside the package
    # data and refuses paths absent from it — deviation recorded in platform-packaging.md §9);
    # the real config is cp'd from the example by the deployer and is naturally not governed
    echo "/etc/rillane/rillane.yaml.example" > "$stage/DEBIAN/conffiles"
    cat > "$stage/DEBIAN/postinst" <<'EOF'
#!/bin/sh
set -e
# Create the system user (idempotent, platform-packaging.md §2.2)
if ! getent passwd rillane >/dev/null 2>&1; then
    useradd --system --home-dir /var/lib/rillane --shell /usr/sbin/nologin rillane 2>/dev/null || true
fi
mkdir -p /etc/rillane
chown -R rillane:rillane /etc/rillane 2>/dev/null || true
if command -v systemctl >/dev/null 2>&1; then
    systemctl daemon-reload >/dev/null 2>&1 || true
    # enable only, do not start: the config must be placed explicitly by the deployer (README
    # "快速开始" — i18n-keep: zh README section needle), avoiding repeated restart noise while no config exists
    systemctl enable rillane.service >/dev/null 2>&1 || true
fi
exit 0
EOF
    cat > "$stage/DEBIAN/prerm" <<'EOF'
#!/bin/sh
set -e
if command -v systemctl >/dev/null 2>&1; then
    systemctl stop rillane.service 2>/dev/null || true
    systemctl disable rillane.service 2>/dev/null || true
fi
exit 0
EOF
    chmod 755 "$stage/DEBIAN/postinst" "$stage/DEBIAN/prerm"
    dpkg-deb --build --root-owner-group "$stage" "$deb" >/dev/null

    # ---- Package structure assertions (L2: dpkg-deb -I/-c layout + maintenance scripts present) ----
    # note: the assertion grep runs without -q (-q exits on first match → the upstream dpkg-deb/
    # tee gets SIGPIPE, killing the whole chain with 141 under pipefail — observed in run3/run4);
    # >/dev/null reads everything so this cannot happen
    info="$(dpkg-deb -I "$deb")"
    echo "$info" >> "$LOG"
    echo "$info" | grep -E "^ Package: rillane$" >/dev/null
    echo "$info" | grep -E "^ Architecture: ${arch}$" >/dev/null
    echo "$info" | grep -E "^ Version: ${PKG_VERSION}-${PKG_RELEASE}$" >/dev/null
    dpkg-deb -c "$deb" | grep " ./usr/bin/rillaned$" >/dev/null
    dpkg-deb -c "$deb" | grep " ./usr/bin/rillanectl$" >/dev/null
    dpkg-deb -c "$deb" | grep " ./lib/systemd/system/rillane.service$" >/dev/null
    dpkg-deb -c "$deb" | grep " ./etc/rillane/rillane.yaml.example$" >/dev/null
    for s in control conffiles postinst prerm; do
        [ -f "$stage/DEBIAN/$s" ] || { echo "[$target] DEBIAN/$s missing" >&2; exit 1; }
    done
    echo "[$target] dpkg structure assertions passed" | tee -a "$LOG"

    # ---- Extraction layout smoke (L3: --version short-circuit; platform-packaging.md §1.1 forbids --help) ----
    x="$(mktemp -d)"
    trap 'rm -rf "$x"' EXIT
    dpkg-deb -x "$deb" "$x"
    [ "$(stat -c '%a' "$x/usr/bin/rillaned")" = 755 ] || { echo "[$target] binary permission assertion failed" >&2; exit 1; }
    if [ -z "${runner[*]:-}" ]; then
        "$x/usr/bin/rillaned" --version 2>&1 | tee -a "$LOG"
        "$x/usr/bin/rillaned" --version 2>&1 | grep "^rillaned ${PKG_VERSION}$" >/dev/null
    else
        [ -x "$(command -v qemu-aarch64)" ] || { echo "[$target] qemu-aarch64 missing, skipping arm64 smoke" | tee -a "$LOG"; continue; }
        "${runner[@]}" "$x/usr/bin/rillaned" --version 2>&1 | tee -a "$LOG"
        "${runner[@]}" "$x/usr/bin/rillaned" --version 2>&1 | grep "^rillaned ${PKG_VERSION}$" >/dev/null || {
            echo "[$target] qemu smoke failed (may need the /usr/aarch64-linux-gnu sysroot)" >&2; exit 1; }
    fi
    echo "[$target] extraction smoke passed (${runner[*]:-native})" | tee -a "$LOG"
    rm -rf "$x"
    trap - EXIT
done

echo "=== done: $(ls -1 "$OUT_DIR"/*.deb) ===" | tee -a "$LOG"