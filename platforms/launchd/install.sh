#!/bin/bash
# install.sh —— RILLANE macOS install script (run with sudo on macOS; platform-packaging.md §4)
#
#   sudo ./install.sh            # binaries + config example + LaunchDaemon setup
#
# Uninstalling is symmetric in uninstall.sh; config retention policy: an existing
# real config is never overwritten.

set -euo pipefail
BUNDLE_DIR="$(cd "$(dirname "$0")" && pwd)"

if [ "$(id -u)" -ne 0 ]; then
    echo "run with sudo (writing /usr/local and /Library/LaunchDaemons requires root)" >&2
    exit 1
fi

install -m755 "$BUNDLE_DIR/rillaned"   /usr/local/bin/rillaned
install -m755 "$BUNDLE_DIR/rillanectl" /usr/local/bin/rillanectl
mkdir -p /usr/local/etc/rillane /usr/local/var/log
if [ ! -f /usr/local/etc/rillane/rillane.yaml ]; then
    install -m644 "$BUNDLE_DIR/rillane.yaml.example" /usr/local/etc/rillane/rillane.yaml
    echo "staged sample config at /usr/local/etc/rillane/rillane.yaml (change admin_token first)"
else
    echo "kept the existing config at /usr/local/etc/rillane/rillane.yaml"
fi

install -m644 "$BUNDLE_DIR/com.rillane.rillaned.plist" /Library/LaunchDaemons/com.rillane.rillaned.plist
launchctl bootstrap system /Library/LaunchDaemons/com.rillane.rillaned.plist 2>/dev/null \
    || echo "bootstrap skipped (may already be loaded; run uninstall.sh first on reinstall)"
launchctl enable system/com.rillane.rillaned
launchctl kickstart system/com.rillane.rillaned
echo "done: run launchctl print system/com.rillane.rillaned to check status"

# Note: the network.tun block is Linux-only (P1-2); the macOS tunnel face goes through
# NEPacketTunnelProvider (P3-4 rillane-ffi direction), so this daemon's installed form is
# bounded by the socks/DNS proxy face.
