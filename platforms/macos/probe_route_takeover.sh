#!/bin/bash
# RIL-037 probe: route(8) wording forensics on an isolated TEST-NET face.
#
# Pins the exact real-machine wordings the takeover transaction predicates
# consume (macos_takeover.rs `is_eexist_mac` / `is_missing_mac` carry
# candidates; this probe confirms which fire) plus the `route -n get default`
# / `ifconfig` output shapes the snapshot parsers' fixtures were written
# from. Isolation: the only route touched is a HOST route to a TEST-NET-2
# reserved address (198.51.100.5/32 -- RFC 5737, never routed) pinned via the
# existing default interface, added and deleted within this script; nothing
# else on the routing table changes.
#
# Code-first: NOT EXECUTED YET (Linux seat; `bash -n` only).
#
# Exit codes: 0 = all probes ran; 2 = not macOS; 1 = a probe failed to run.
set -u
MISMATCH=0

if [ "$(uname -s)" != "Darwin" ]; then
    echo "SKIP: not macOS -- route probes require a real Mac (RIL-037 code-first, 待设备)"
    exit 2
fi

note_mismatch() {
    echo "MISMATCH: $1"
    MISMATCH=1
}

echo "=== 0. default-route snapshot shapes (parser fixture contract) ==="
# expected: `gateway: <ip>` + `interface: <name>` lines (see
#           macos_takeover.rs::parse_route_get_default doc fixture).
echo "--- route -n get default ---"
route -n get default
echo "--- route -n -inet6 get default (absent on a v4-only host: expected) ---"
route -n -inet6 get default || echo "(no v6 default -- plan_takeover skips the v6 split, as designed)"
echo "--- ifconfig $(route -n get default 2>/dev/null | awk '/interface:/{print $2}') ---"
IFACE=$(route -n get default 2>/dev/null | awk '/interface:/{print $2}')
[ -n "${IFACE}" ] && ifconfig "${IFACE}" | head -8

echo "=== 1. add TEST-NET host route (forward wording) ==="
# expected: `add host 198.51.100.5: gateway <iface>` and exit 0. Record the
#           exact line -- it is the success-shape evidence.
if [ -z "${IFACE}" ]; then
    echo "FAIL: no default interface, cannot pin the TEST-NET route"; exit 1
fi
ADD_OUT=$(route -n add -host 198.51.100.5 -interface "${IFACE}" 2>&1)
ADD_RC=$?
echo "${ADD_OUT} (exit ${ADD_RC})"
[ "${ADD_RC}" -eq 0 ] || note_mismatch "first add of a fresh TEST-NET host route exited ${ADD_RC}: ${ADD_OUT}"

echo "=== 2. re-add (EEXIST wording -- pins is_eexist_mac) ==="
# expected: nonzero exit with the EEXIST wording; macOS route(8) surfaces
#           `strerror(EEXIST)` -- candidate: "File exists". RECORD THE RAW
#           LINE; if the wording drifts beyond the candidate set,
#           is_eexist_mac gets updated to the observed text.
ADD2_OUT=$(route -n add -host 198.51.100.5 -interface "${IFACE}" 2>&1)
ADD2_RC=$?
echo "${ADD2_OUT} (exit ${ADD2_RC})"
[ "${ADD2_RC}" -ne 0 ] && echo "${ADD2_OUT}" | grep -qi "exists" \
    && echo "ok: EEXIST wording carries the 'exists' stem (predicate covers it)" \
    || note_mismatch "re-add wording unexpected: '${ADD2_OUT}' (exit ${ADD2_RC})"

echo "=== 3. route get shows the pinned route ==="
# expected: `route -n get 198.51.100.5` reports gateway = the interface
#           (interface-scoped route) with `interface: <iface>`.
route -n get 198.51.100.5 || note_mismatch "pinned route not visible to route get"

echo "=== 4. delete (forward wording) ==="
# expected: `delete host 198.51.100.5: gateway <iface>` (or `-interface`
#           mirror of the add spec) exit 0.
DEL_OUT=$(route -n delete -host 198.51.100.5 -interface "${IFACE}" 2>&1)
DEL_RC=$?
echo "${DEL_OUT} (exit ${DEL_RC})"
[ "${DEL_RC}" -eq 0 ] || note_mismatch "delete of the route we added exited ${DEL_RC}: ${DEL_OUT}"

echo "=== 5. re-delete (missing wording -- pins is_missing_mac) ==="
# expected: nonzero exit; candidates are "No such process" (ESRCH via
#           strerror) or "not in table". RECORD THE RAW LINE.
DEL2_OUT=$(route -n delete -host 198.51.100.5 -interface "${IFACE}" 2>&1)
DEL2_RC=$?
echo "${DEL2_OUT} (exit ${DEL2_RC})"
echo "${DEL2_OUT}" | grep -Eqi "No such process|not in table" \
    && echo "ok: missing wording matches a predicate candidate" \
    || note_mismatch "re-delete wording outside the candidate set: '${DEL2_OUT}'"

echo "=== 6. route get of the removed route (missing wording, get face) ==="
# expected: `route -n get 198.51.100.5` fails with "not in table".
GET2_OUT=$(route -n get 198.51.100.5 2>&1)
GET2_RC=$?
echo "${GET2_OUT} (exit ${GET2_RC})"

echo "=== 7. leak check ==="
# expected: route get no longer resolves the TEST-NET address via our pin
#           (step 6 exit != 0 proves the delete landed). Routing table back
#           to the pre-probe state: this script added exactly one route and
#           deleted it.
if [ "${GET2_RC}" -eq 0 ]; then
    note_mismatch "TEST-NET route still in the table after delete -- LEAK, remove manually: route -n delete -host 198.51.100.5 -interface ${IFACE}"
else
    echo "ok: no residue"
fi

echo
if [ "${MISMATCH}" -eq 1 ]; then
    echo "RESULT: probes ran with deviations (see MISMATCH lines) -- paste raw wordings into the evidence batch"
else
    echo "RESULT: wording forensics complete -- paste raw outputs into the RIL-037 evidence batch"
fi
exit 0
