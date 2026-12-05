#!/bin/bash
# RIL-036 probe: SystemExtension / NetworkExtension availability.
#
# Code-first deliverable: each check carries an `expected:` comment; on a real
# Mac, compare the actual output line by line against it and record every
# deviation in the RIL-036 acceptance gap list. NOT EXECUTED YET -- the
# verification seat is Linux (see platforms/macos/README.md; only `bash -n`
# has been run here).
#
# Exit codes: 0 = all probes ran; 2 = not macOS (refuse to fake output);
# 1 = a probe itself failed to run.
set -u
MISMATCH=0

if [ "$(uname -s)" != "Darwin" ]; then
    echo "SKIP: not macOS -- SystemExtension probes require a real Mac (RIL-036 code-first, 待设备)"
    exit 2
fi

note_mismatch() {
    echo "MISMATCH: $1"
    MISMATCH=1
}

echo "=== 1. macOS version tier ==="
# command: sw_vers -productVersion
# expected: 13.0 or newer (Ventura+) -- SMAppService needs 13+; the NE system
#           extension face needs 10.15+. Record the exact version; anything
#           older than 13 downgrades the helper design to the legacy
#           SMLoginItemSetEmbeddedLauncher path (design note, not a failure).
VER=$(sw_vers -productVersion 2>/dev/null)
echo "productVersion: ${VER:-<failed>}"
echo "build: $(sw_vers -buildVersion 2>/dev/null)"
case "${VER:-}" in
    1[3-5].* | [2-9][0-9].*) echo "ok: meets the SMAppService (macOS 13+) tier" ;;
    *) note_mismatch "macOS version tier: got '${VER:-<none>}', expected 13.0+ for SMAppService" ;;
esac

echo "=== 2. architecture ==="
# command: uname -m
# expected: the confirmed real machine is Intel -> x86_64. arm64 changes the
#           xcframework slice list (platforms/ios/build.sh) but nothing else
#           in this probe. Record; both are acceptable.
echo "arch: $(uname -m)"

echo "=== 3. systemextensionsctl list ==="
# command: systemextensionsctl list
# expected (stock machine, no extensions): a single line
#     No extensions installed.
# expected (after a dev-mode install attempt): a table whose state columns
#     read `[activated activated]` on success; other pairs
#     (activated awaiting user / terminating / pending) name the failure
#     stage. If developer mode is off, activating a dev-signed extension
#     fails and the output/error names it -- record the raw wording for the
#     checklist.
SX_LIST=$(systemextensionsctl list 2>&1)
echo "${SX_LIST}"
case "${SX_LIST}" in
    *"No extensions installed"*) echo "ok: stock state, none installed" ;;
    "") note_mismatch "systemextensionsctl list produced no output" ;;
    *) echo "ok: table state captured (compare state columns against [activated activated])" ;;
esac

echo "=== 4. systemextensionsctl developer mode ==="
# command: systemextensionsctl developer
# expected: prints the developer-mode state; on a stock machine it reads
#           disabled. Exact wording varies across macOS releases -- compare
#           semantics (enabled/disabled), not bytes. Enabling developer mode
#           is NOT done by this probe (reboot required; operator decision).
echo "developer: $(systemextensionsctl developer 2>&1 || echo 'subcommand-unavailable-on-this-macOS')"

echo "=== 5. SIP status ==="
# command: csrutil status
# expected: `System Integrity Protection status: enabled.`
#           NE system extensions do not require SIP disabled (kernel
#           extensions do); enabled is the expected/accepted state.
CSR=$(csrutil status 2>&1)
echo "${CSR}"
case "${CSR}" in
    *enabled*) echo "ok: SIP enabled (NE system extension path unaffected)" ;;
    *) note_mismatch "SIP: got '${CSR}', expected enabled" ;;
esac

echo "=== 6. NetworkExtension framework presence ==="
# command: test -d /System/Library/Frameworks/NetworkExtension.framework
# expected: present on every supported macOS (NEPacketTunnelProvider for
#           system extensions lives here since 10.15).
if [ -d /System/Library/Frameworks/NetworkExtension.framework ]; then
    echo "ok: NetworkExtension.framework present"
else
    note_mismatch "NetworkExtension.framework missing (unexpected on any supported macOS)"
fi

echo "=== 7. utun inventory ==="
# command: ifconfig -l, filtered to utun*
# expected: stock macOS lists utun0..utun3 or so (system daemons own some:
#           iCloud Private Relay, Handoff, ...). The kernel allocates the
#           NEXT free utun unit on connect -- no pre-creation needed. Record
#           which indices are in use; the count itself is informational.
UTUNS=$(ifconfig -l 2>/dev/null | tr ' ' '\n' | grep '^utun' | sort -V | tr '\n' ' ')
echo "utun in use: ${UTUNS:-<none>}"
if [ -n "${UTUNS}" ]; then
    echo "ok: utun allocation face live (kernel hands out the next free unit)"
else
    note_mismatch "no utun interfaces listed at all (unexpected on modern macOS)"
fi

echo
if [ "${MISMATCH}" -eq 1 ]; then
    echo "RESULT: probes ran with deviations (see MISMATCH lines) -- archive output into the RIL-036 evidence batch"
else
    echo "RESULT: all probes ran, outputs match expected shapes -- archive output into the RIL-036 evidence batch"
fi
exit 0
