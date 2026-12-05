#!/bin/bash
# RIL-036 probe: signing identities and the entitlement requirement lists.
#
# Answers, on a real Mac: (a) what codesigning identities exist, (b) which
# team ID they carry, (c) are codesign/notarytool available, (d) the printed
# entitlement REQUIREMENT matrix for the three rillane delivery paths (NE
# system extension / iOS network extension / SMAppService helper) so the
# operator can compare local capability against requirements and name every
# gap for the release-constraint record.
#
# Code-first: NOT EXECUTED YET (Linux seat; `bash -n` only).
#
# Exit codes: 0 = all probes ran; 2 = not macOS; 1 = a probe failed to run.
set -u
MISMATCH=0

if [ "$(uname -s)" != "Darwin" ]; then
    echo "SKIP: not macOS -- signing probes require a real Mac (RIL-036 code-first, 待设备)"
    exit 2
fi

note_mismatch() {
    echo "MISMATCH: $1"
    MISMATCH=1
}

echo "=== 1. toolchain presence ==="
# command: xcode-select -p; xcrun --find codesign; xcrun --find notarytool
# expected: Xcode (not just CLT) for notarytool; codesign ships with CLT.
#           notarytool missing = notarization face unavailable (gap: named).
XCP=$(xcode-select -p 2>&1)
echo "xcode-select -p: ${XCP}"
case "${XCP}" in
    *CommandLineTools*) note_mismatch "only CLT installed -- notarytool needs full Xcode" ;;
    *) echo "ok: full Xcode selected" ;;
esac
echo "codesign: $(xcrun --find codesign 2>&1)"
echo "notarytool: $(xcrun --find notarytool 2>&1 || echo MISSING)"
case "$(xcrun --find notarytool 2>/dev/null)" in
    */notarytool) echo "ok: notarytool available" ;;
    *) note_mismatch "notarytool unavailable (distribution notarization gap)" ;;
esac

echo "=== 2. codesigning identities ==="
# command: security find-identity -p codesigning -v
# expected: either a list like
#      1) <SHA1> "Apple Development: <email> (<TEAMID>)"
#      2) <SHA1> "Developer ID Application: <org> (<TEAMID>)"
#   or `Valid identities only`-prefixed empty list on a machine without
#   certificates. The Developer ID Application identity is the one the
#   distribution path needs (system extensions REJECT plain "Apple
#   Development" identities at notarized distribution); record exactly which
#   kinds exist.
IDS=$(security find-identity -p codesigning -v 2>&1)
echo "${IDS}"
TEAM=$(echo "${IDS}" | grep -oE '\(([A-Z0-9]{10})\)' | tr -d '()' | head -1)
echo "team id candidates: ${TEAM:-<none>}"
case "${IDS}" in
    *"Developer ID Application"*) echo "ok: Developer ID Application identity present (distribution-grade)" ;;
    *"Apple Development"*) note_mismatch "only Apple Development identities -- fine for local dev-mode installs, NOT for notarized distribution" ;;
    *) note_mismatch "no valid codesigning identities at all" ;;
esac

echo "=== 3. local build signature state ==="
# command: codesign -dv <binary> (if a built rillaned is present)
# expected: a cargo-built binary is unsigned -- `code object is not signed at
#           all`. Recording this pins the signing gap between "build.sh
#           universal2 lipo output" and anything Apple will load.
for BIN in target/release/rillaned ./rillaned; do
    if [ -x "${BIN}" ]; then
        echo "--- codesign -dv ${BIN} ---"
        codesign -dv "${BIN}" 2>&1 || echo "(unsigned: expected for local cargo builds)"
    fi
done

echo "=== 4. entitlement requirement matrix (printed for comparison) ==="
# No probing here: these are the REQUIREMENTS each delivery path carries.
# Compare against section 2's identities and name every gap.
cat <<'MATRIX'
[Path A] macOS NE system extension (packet tunnel provider, NOT the v1 path
         -- see docs/architecture/macos-takeover.md; kept for completeness):
  - com.apple.developer.networking.networkextension = [packet-tunnel-provider]
  - com.apple.developer.system-extension.install
  - com.apple.security.application-groups = [group.dev.rillane.shared]
  - signed with Developer ID Application + notarized (stapled) for
    distribution; dev-mode installs may use Apple Development identities.

[Path B] iOS app + NEPacketTunnelProvider extension (RIL-094 device batch):
  - com.apple.developer.networking.networkextension (packet-tunnel-provider)
    in BOTH the app and the extension target
  - com.apple.security.application-groups = [group.dev.rillane.shared]
    (App Group preference channel -- same group id as the current
    RillanePacketTunnelProvider.swift reads)
  - provisioning profile carrying the Network Extensions capability
    (requires a paid developer account); free accounts cannot sign
    network extensions.

[Path C] launchd LaunchDaemon helper (the v1 macOS path, existing
         platforms/launchd face + RIL-037 design):
  - no special entitlements; the daemon binary must be VALIDLY SIGNED
    (launchd refuses unsigned/mismatched binaries for keepalive daemons;
    ad-hoc signature works for local dev, Developer ID for distribution)
  - SMAppService upgrade path (GUI app future): the helper app bundle must
    be Developer ID signed + notarized even for SMAppService local
    registration on stock systems.
MATRIX

echo
if [ "${MISMATCH}" -eq 1 ]; then
    echo "RESULT: probes ran with deviations (see MISMATCH lines) -- every gap goes into the release-constraint record"
else
    echo "RESULT: probes ran, capability vs requirements compared (gaps named above where present)"
fi
exit 0
