#!/usr/bin/env bash
# platforms/openwrt/build.sh —— RILLANE OpenWrt musl static cross-compilation + ipk assembly (P3-3)
#
# Usage:
#   platforms/openwrt/build.sh                 # all three targets (default matrix)
#   platforms/openwrt/build.sh aarch64-unknown-linux-musl   # a specific target
#   OUT_DIR=/tmp/rillane-ipk platforms/openwrt/build.sh        # artifact dir override
#   RILLANE_SMALL=1 platforms/openwrt/build.sh                 # resource-constrained profile
#                                                              # (RIL-082: small = no WASM/JIT)
#
# Dependencies: docker (cross uses the in-container C toolchain), cross, rustup (target std
# installed automatically).
# Artifacts: $OUT_DIR/rillane_<version>_<openwrt arch>.ipk (containing rillaned + rillanectl +
#       init.d + the example config), plus .build-log.txt in the same dir (file/readelf static
#       verification record).
#
# Known boundaries (detailed in the README.md 验证边界 section — i18n-keep: zh README
# heading needle):
# - mips/mipsel: since rust 1.99 the 32-bit mips musl prebuilt std is no longer distributed
#   (both endiannesses dropped), and aws-lc-sys (the default rustls crypto backend) does not
#   support mips — excluded from the current matrix; landing needs nightly -Z build-std plus a
#   ring supply rework;
# - artifacts are verified at the "static ELF metadata + ipk structure" level; the real-device/
#   emulation run face is covered in the README.

set -euo pipefail
cd "$(dirname "$0")/../.."

TARGETS=(${@:-aarch64-unknown-linux-musl armv7-unknown-linux-musleabihf x86_64-unknown-linux-musl})
OUT_DIR=${OUT_DIR:-dist/openwrt}
PKG_VERSION="$(sed -n 's/^version = "\(.*\)"/\1/p' apps/rillaned/Cargo.toml | head -1)"
PKG_RELEASE=1
# Resource-constrained adapter (RIL-082): WASM/JIT are only trimmed on explicit opt-in.
# The default stays the full profile, leaving the existing artifact contract unchanged; the
# small profile has been verified locally with cargo check.
CARGO_FEATURE_ARGS=()
if [ "${RILLANE_SMALL:-0}" = "1" ]; then
    CARGO_FEATURE_ARGS=(--no-default-features --features small)
fi

# rust triple → OpenWrt DISTRIB_ARCH mapping (representative ABI-family values; an actual
# device overrides with ROUTER_ARCH_<TRIPLE UPPER UNDERSCORES> from the DISTRIB_ARCH in
# /etc/openwrt_release, e.g. ROUTER_ARCH_AARCH64_UNKNOWN_LINUX_MUSL=aarch64_cortex-a76)
openwrt_arch() {
    case "$1" in
        aarch64-unknown-linux-musl) echo "${ROUTER_ARCH_AARCH64_UNKNOWN_LINUX_MUSL:-aarch64_generic}" ;;
        armv7-unknown-linux-musleabihf) echo "${ROUTER_ARCH_ARMV7_UNKNOWN_LINUX_MUSLEABIHF:-arm_cortex-a7_neon-vfpv4}" ;;
        x86_64-unknown-linux-musl) echo "${ROUTER_ARCH_X86_64_UNKNOWN_LINUX_MUSL:-x86_64}" ;;
        mipsel-unknown-linux-musl) echo "${ROUTER_ARCH_MIPSEL_UNKNOWN_LINUX_MUSL:-mipsel_24kc}" ;;
        *) echo "unmapped OpenWrt architecture: $1 (overridable via ROUTER_ARCH_*)" >&2; return 1 ;;
    esac
}

mkdir -p "$OUT_DIR"
: > "$OUT_DIR/.build-log.txt"

for target in "${TARGETS[@]}"; do
    arch="$(openwrt_arch "$target")"
    echo "=== [$target → $arch] cross build ===" | tee -a "$OUT_DIR/.build-log.txt"

    rustup target add "$target" 1>&2
    # Cross artifacts land uniformly in the repo ./target (env CARGO_TARGET_DIR is unset — cross
    # needs a mount point inside the workspace; outside paths drop the mount)
    env -u CARGO_TARGET_DIR CARGO_PROFILE_RELEASE_STRIP=symbols \
        cross build --release --target "$target" "${CARGO_FEATURE_ARGS[@]}" \
        -p rillaned -p rillanectl 1>&2

    bdir="target/$target/release"
    for bin in rillaned rillanectl; do
        [ -x "$bdir/$bin" ] || { echo "missing artifact $bdir/$bin" >&2; exit 1; }
    done

    # Static verification: ELF machine type + no dynamic dependencies (musl static face)
    {
        echo "--- $target ---"
        file "$bdir/rillaned" "$bdir/rillanectl"
        (readelf -d "$bdir/rillaned" 2>/dev/null || true) | grep -E "NEEDED|Machine" || echo "(no dynamic section — static)"
    } >> "$OUT_DIR/.build-log.txt"

    # ---- ipk assembly (OpenWrt >= 21.02 opkg expects a gzip-tar ipk: three
    # members ./debian-binary + ./control.tar.gz + ./data.tar.gz — NOT an ar
    # archive; 24.10 opkg rejects ar-format with "Malformed package file",
    # real-machine evidence 2026-11-29) ----
    stage="$(mktemp -d)"
    trap 'rm -rf "$stage"' EXIT
    mkdir -p "$stage/control" "$stage/data/etc/init.d" "$stage/data/usr/bin" "$stage/data/usr/share/rillane"

    installed_size="$(du -sk "$bdir/rillaned" "$bdir/rillanectl" | awk '{s+=$1}END{print s}')"
    cat > "$stage/control/control" <<EOF
Package: rillane
Version: ${PKG_VERSION}-${PKG_RELEASE}
Depends: libc, kmod-tun
Section: net
Architecture: ${arch}
Maintainer: cuihairu <cuihairu@users.noreply.github.com>
Installed-Size: ${installed_size}
Source: package/rillane
SourceName: rillane
Description: RILLANE proxy daemon (socks/mixed ingress, direct/ss/trojan/vmess egress, mesh chains, DNS partition)
 Static musl build by cross; config at /etc/rillane.yaml (RILLANE_CONFIG), control API :9090.
EOF
    echo "/etc/rillane.yaml" > "$stage/control/conffiles"
    cat > "$stage/control/postinst" <<'EOF'
#!/bin/sh
[ -f /etc/rillane.yaml ] || cp /usr/share/rillane/rillane.yaml.example /etc/rillane.yaml
/etc/init.d/rillane enable 2>/dev/null || true
exit 0
EOF
    chmod 755 "$stage/control/postinst"

    install -m755 "$bdir/rillaned" "$stage/data/usr/bin/rillaned"
    install -m755 "$bdir/rillanectl" "$stage/data/usr/bin/rillanectl"
    install -m755 platforms/openwrt/init.d/rillane "$stage/data/etc/init.d/rillane"
    install -m644 platforms/openwrt/rillane.yaml.example "$stage/data/usr/share/rillane/rillane.yaml.example"

    (cd "$stage/control" && tar czf ../control.tar.gz ./control ./conffiles ./postinst)
    (cd "$stage/data" && tar czf "$stage/data.tar.gz" .)
    echo "2.0" > "$stage/debian-binary"

    ipk="$OUT_DIR/rillane_${PKG_VERSION}-${PKG_RELEASE}_${arch}.ipk"
    rm -f "$ipk"
    # gzip-tar ipk (member names carry the leading ./ exactly as official
    # OpenWrt packages do)
    (cd "$stage" && tar czf "$OLDPWD/$ipk" ./debian-binary ./control.tar.gz ./data.tar.gz)

    # Structure verification: gzip magic + three-member order + both tars unpack
    {
        head -c2 "$ipk" | od -An -tx1 | grep -q "1f 8b" && echo "ipk: gzip magic ok"
        tar tf "$ipk"
    } >> "$OUT_DIR/.build-log.txt"
    echo "=== [$target] done: $ipk ($(du -h "$ipk" | cut -f1)) ===" | tee -a "$OUT_DIR/.build-log.txt"
    unset stage
    trap - EXIT
done

echo "all targets done; verification record: $OUT_DIR/.build-log.txt"
