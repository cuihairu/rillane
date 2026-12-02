#!/bin/bash
# uninstall.sh —— RILLANE macOS uninstall (run with sudo on macOS; symmetric to install.sh)
#
#   sudo ./uninstall.sh          # unload the LaunchDaemon and binaries (config kept)
#   sudo ./uninstall.sh --purge  # also remove /usr/local/etc/rillane

set -euo pipefail

if [ "$(id -u)" -ne 0 ]; then
    echo "run with sudo" >&2
    exit 1
fi

launchctl bootout system/com.rillane.rillaned 2>/dev/null || true
rm -f /Library/LaunchDaemons/com.rillane.rillaned.plist
rm -f /usr/local/bin/rillaned /usr/local/bin/rillanectl

if [ "${1:-}" = "--purge" ]; then
    rm -rf /usr/local/etc/rillane
    echo "config cleaned up"
else
    echo "config kept at /usr/local/etc/rillane (--purge removes it too)"
fi
echo "done: LaunchDaemon unloaded"
