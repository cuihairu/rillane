#!/bin/bash
# RIL-036 probe: local identity availability (RIL-038 OwnerResolver premises).
#
# Answers, on a real Mac: (a) can lsof give a machine-readable connection
# table, (b) what does an UNPRIVILEGED caller see vs root (the core release
# constraint -- it decides which privileged tier the attribution face must
# run at), (c) does the UDP face carry ownership, (d) can a spawned listener
# be attributed to its pid (the two-local-apps-same-target primitive),
# (e) is a process start identity readable (the PID-reuse guard source).
#
# Code-first: `expected:` comments per check; deviations go into the RIL-036
# gap list. NOT EXECUTED YET (Linux seat; `bash -n` only).
#
# Exit codes: 0 = all probes ran; 2 = not macOS; 1 = a probe failed to run.
set -u
MISMATCH=0

if [ "$(uname -s)" != "Darwin" ]; then
    echo "SKIP: not macOS -- identity probes require a real Mac (RIL-036 code-first, 待设备)"
    exit 2
fi

note_mismatch() {
    echo "MISMATCH: $1"
    MISMATCH=1
}

echo "=== 0. session context ==="
# command: id -un; id -u; launchctl print gui/$UID
# expected: a normal admin user; `launchctl print gui/<uid>` exits 0 (the
#           per-user GUI domain exists -- where user-facing launch agents
#           would live, vs the system domain of the rillaned LaunchDaemon).
echo "user: $(id -un) uid: $(id -u)"
if launchctl print "gui/$(id -u)" >/dev/null 2>&1; then
    echo "ok: launchd gui domain reachable"
else
    note_mismatch "launchctl print gui/\$UID failed (no GUI domain context?)"
fi

echo "=== 1. lsof machine-readable TCP face ==="
# command: lsof -nP -Fpn -iTCP -sTCP:ESTABLISHED
# expected: per-connection records in field mode: a `p<pid>` line per process
#           followed by `n<local>-><remote>` lines, e.g.
#               p4123
#               n192.168.5.188:49152->93.184.216.34:443
#           This exact shape is the fixture contract for
#           macos_owner.rs::parse_lsof_fields -- paste the raw output into
#           the acceptance evidence so the parser fixtures stay truthful.
echo "--- lsof -Fpn TCP/ESTABLISHED (unprivileged) ---"
LSOF_TCP=$(lsof -nP -Fpn -iTCP -sTCP:ESTABLISHED 2>&1)
echo "${LSOF_TCP}" | head -40
echo "${LSOF_TCP}" | grep -q '^p[0-9]' \
    && echo "ok: p<n>/n<local>-><remote> field face present" \
    || note_mismatch "no p<pid> fields in lsof -Fpn output (shape drift -- parser fixtures need updating)"

echo "=== 2. visibility differential: unprivileged vs sudo (THE release constraint) ==="
# expected: unprivileged lsof lists ONLY the caller's own processes' sockets;
#           sockets owned by other users (and system daemons) are either
#           missing entirely or shown without an owning pid. With sudo, the
#           table is complete. Record both counts -- if unprivileged sees
#           full attribution anyway, the privileged-tier design note in
#           docs/architecture/macos-takeover.md gets revised; if not (the
#           expectation), attribution must run inside the root LaunchDaemon.
OWN=$(echo "${LSOF_TCP}" | grep -c '^n' || true)
sudo -n true 2>/dev/null || { echo "SKIP(sudo): passwordless sudo unavailable -- run this check manually: sudo lsof -nP -Fpn -iTCP -sTCP:ESTABLISHED | grep -c '^n'"; }
if sudo -n true 2>/dev/null; then
    ALL=$(sudo -n lsof -nP -Fpn -iTCP -sTCP:ESTABLISHED 2>/dev/null | grep -c '^n' || true)
    echo "connection rows visible unprivileged: ${OWN}"
    echo "connection rows visible with sudo:    ${ALL}"
    if [ "${ALL:-0}" -gt "${OWN}" ]; then
        echo "ok: sudo sees strictly more rows -> unprivileged attribution is INCOMPLETE (privileged tier required)"
    else
        note_mismatch "sudo sees no more rows than unprivileged (${OWN} vs ${ALL}) -- revisit the privileged-tier premise"
    fi
fi

echo "=== 3. UDP ownership face ==="
# command: lsof -nP -Fpn -iUDP
# expected: rows `p<pid>` + `n<local>` (local endpoint only -- no ->remote on
#           UDP). This shape is why the macOS resolver matches UDP flows by
#           LOCAL endpoint alone (macos_owner.rs doc note). Confirm the
#           no-remote shape here.
LSOF_UDP=$(lsof -nP -Fpn -iUDP 2>&1)
echo "${LSOF_UDP}" | head -20
echo "${LSOF_UDP}" | grep -q '^n.*->' \
    && note_mismatch "UDP rows show a ->remote field (shape drift vs the macOS no-remote premise)" \
    || echo "ok: UDP rows carry local endpoints only"

echo "=== 4. self-attribution sanity (spawned listener -> owning pid) ==="
# expected: lsof reports the spawned listener row carrying THAT pid -- the
#           primitive behind acceptance "two local apps, same target,
#           attributed separately" (RIL-038): different local ports map to
#           different pids in the same table.
PORT=$(( (RANDOM % 4000) + 30000 ))
nc -l 127.0.0.1 "${PORT}" >/dev/null 2>&1 &
NC_PID=$!
sleep 1
ROW=$(lsof -nP -Fpn -iTCP:"${PORT}" -sTCP:LISTEN 2>/dev/null | grep '^p' | head -1)
kill "${NC_PID}" 2>/dev/null; wait "${NC_PID}" 2>/dev/null
echo "listener on 127.0.0.1:${PORT} attributed as: ${ROW:-<none>} (spawned pid ${NC_PID})"
case "${ROW}" in
    "p${NC_PID}") echo "ok: spawned listener attributed to its own pid" ;;
    "") note_mismatch "listener row missing -- lsof LISTEN face broken or slowed" ;;
    *) note_mismatch "listener attributed to ${ROW}, expected p${NC_PID}" ;;
esac

echo "=== 5. process start identity source (PID-reuse guard) ==="
# command: ps -p <pid> -o pid=,lstart=
# expected: a parseable local-time start stamp, e.g.
#               4123 Mon Jan  2 15:04:05 2026
#           This is the started_at_unix_ms source for ProcessIdentity.
#           lstart is LOCAL time -- the real converter (device batch) must
#           resolve the timezone; record the raw line here.
SELF_PID=$$
PS_ROW=$(ps -p "${SELF_PID}" -o pid=,lstart= 2>&1)
echo "ps lstart: ${PS_ROW}"
echo "${PS_ROW}" | grep -Eq '^[0-9]+ +[A-Z][a-z]{2} +[ 0-9][0-9] +[0-9]{2}:[0-9]{2}:[0-9]{2} +[0-9]{4}$' \
    && echo "ok: lstart shape parseable" \
    || note_mismatch "ps lstart shape drifted: '${PS_ROW}'"

echo
if [ "${MISMATCH}" -eq 1 ]; then
    echo "RESULT: probes ran with deviations (see MISMATCH lines)"
else
    echo "RESULT: all probes ran, outputs match expected shapes"
fi
exit 0
