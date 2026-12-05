# macOS takeover and helper boundary

Status: **design + code-first artifacts** (RIL-036/037, batch 2026-12-05). No
macOS host is attached to the fleet yet; everything here is written to be
executed as a checklist on the first real Mac (user directive 2026-12-05:
write the code first, verify when a device exists). Platform decision anchors:
[D-PA-1..6](host-network.md#platform-adapter-decisions).

## Helper/extension boundary

Three candidate carriers for the privileged takeover face on macOS, and the
v1 decision:

| Carrier | Privilege | Data plane | v1 verdict |
|---|---|---|---|
| `rillaned` as root **LaunchDaemon** | root, boot-time | Rust core runs in-process; utun opened directly by the daemon | **chosen for v1** — the existing `platforms/launchd` face (plist, install.sh, universal2 build) already delivers this shape |
| **SMAppService helper** (launchd daemon registered by a GUI app) | root, on-demand | helper owns utun/routes, app drives it over XPC | upgrade path — `platforms/macos/rillane-helper/` scaffolds the verb/exit-code surface; lands when a GUI app exists |
| **NE SystemExtension** (`NEPacketTunnelProvider`) | extension sandbox | data plane would move into a Swift extension | rejected for v1 — the data plane is the Rust core; extension lifecycle + notarization cost buys nothing on the desktop while it conflicts with the single-process design. Stays the **iOS** shape ([D-PA-4](host-network.md#platform-adapter-decisions)) |

Boundary invariants (both carrier paths):

- the privileged side owns every utun/route/DNS system change; the unprivileged
  side only ever requests verbs;
- authorization failure must not half-take over: the transaction compensates
  already-applied steps in reverse order (RIL-018 discipline, mirrored by
  `MacRouteTransaction`);
- every applied step is journaled so crash/network-switch recovery can replay
  or undo it (RIL-031 journal, macOS payload family).

## Takeover strategy: split-default capture

The physical default route is **kept**. The tunnel captures traffic with two
covering routes through the utun interface (longer prefixes win):

| face | split routes |
|---|---|
| IPv4 | `0.0.0.0/1`, `128.0.0.0/2` |
| IPv6 (only when the host has a v6 default) | `::/1`, `8000::/1` |

Consequences:

- teardown (or crash recovery) removes the split routes and traffic falls back
  to the untouched physical default — the fallback path is structural;
- tunnel death with the routes still present is bounded by the recovery plane
  (reverse-order undo on next start; network-switch events re-assert);
- QUIC/UDP and TCP ride the same IP routes; the userspace stack (smoltcp,
  D-PA-2) handles the protocols inside the tunnel.

## Bypass route table

Planned **before** the split steps so longest-prefix match picks them against
the tunnel routes:

| order | bypass | route | why |
|---|---|---|---|
| 1 | physical gateway address | `route -n add -host <gw> -interface <phys>` | the gateway itself must stay reachable off-tunnel |
| 2 | LAN subnet | `route -n add -net <lan/p> -interface <phys>` | local traffic stays local |
| 3 | user-declared bypass CIDRs | same shape (v4 `-net`, v6 `-inet6`) | config-declared escapes; rejected at plan time when they would shadow the split face (default routes, `/1` supernets, split destinations themselves) |
| 4 | split capture | `route -n add -net <split> -interface <utun>` | the takeover face |
| 5 | DNS hijack | `networksetup -setdnsservers <service> <listener>` | see below |

Socket-level escape (per-flow, no routes) mirrors the Linux/RIL-032 escape
primitive with macOS's interface-scoped binding: `IP_BOUND_IF`/`IPV6_BOUND_IF`
— same named-escape-channel contract, different mechanism. The decision layer
is shared; the macOS exec face belongs to the device batch.

## DNS compensation

macOS configures DNS per network **service** (`networksetup`), not per
interface:

- hijack: `networksetup -setdnsservers <service> <listener>`;
- undo: `networksetup -setdnsservers <service> Empty` (restores
  DHCP-provided resolvers; the verbatim pre-takeover static resolvers belong
  to the file-snapshot plane);
- network-switch replay **skips** DNS shapes (the listener address may move
  with the interface; DNS follows the DNS service plane) — same discipline as
  the Linux/Windows recovery mapping.

## MTU and system-proxy coexistence

- utun MTU is set on the interface when the dataplane opens it; the plan
  face carries the value from the tunnel config (device batch confirms the
  1280–1500 working range on real hardware).
- macOS system proxy (PAC/manual) operates above the route layer: a proxy
  configured on the physical service keeps working; the takeover does not
  rewrite proxy settings. Coexistence on a real machine (system proxy + TUN
  active) is a device-batch checklist item, not an assumption.

## Local identity (RIL-038)

The macOS attribution face is table-driven over `lsof -nP -Fpn` output
(`macos_owner.rs`, OS-free decision layer; the lsof/ps exec faces belong to
the device batch). The macOS-real constraints the design absorbs:

- **UDP rows carry no remote endpoint** — UDP flows match on the local
  endpoint alone; TCP matches on local+remote pairs.
- **an unprivileged lsof silently omits other users' rows** — "invisible"
  and "absent" are indistinguishable at table level, so both report
  `NotFound`; `PermissionDenied` is reserved for hard lsof failures. This
  ambiguity is the release constraint that puts attribution at the
  privileged tier (root LaunchDaemon, v1 boundary above) — confirmed by
  the `probe_identity.sh` sudo differential on device.
- **no start-time column in the table** — hit revalidation compares pids
  only; same-pid port reuse inside the TTL window lingers until expiry
  (short-TTL trade-off, named not hidden). The identity source
  (`ps -o pid=,lstart=`) carries the PID-reuse guard.
- acceptance semantics pinned OS-free: same-target two local apps
  attributed separately (local port discriminates), identity change and
  permission failure produce explicit results — "cannot prove attribution
  from takeover alone" holds because the resolver is a separate contract
  (`OwnerResolver`, RIL-005) with its own evidence.

## Host lifecycle and recovery (RIL-039)

The host face reuses the RIL-031 OS-neutral recovery plane
(`recovery.rs`: the same `CrashJournal` JSONL ledger, the same
`plan_for_event` mapping, the same `RecoveryReport` shape) — only the payload
parser (the macOS route/networksetup shape family from `macos_takeover.rs`)
and the missing/EEXIST wordings change (`macos_recovery.rs`). Lifecycle map:

| lifecycle event | face | mechanism |
|---|---|---|
| quit (clean exit) | rollback | reverse-order undo of every journaled step (routes deleted, DNS services reset to `Empty`, file snapshots restored) |
| crash / kill -9 | next-start recover | `recover_macos` replays the ledger: reverse undo, missing target = already undone, failures retained and retried |
| sleep / wake, network switch | event reassert | `handle_network_event_macos`: re-adds route shapes idempotently (EEXIST = in place), **skips DNS hijack shapes** — the networksetup listener may move with the interface; DNS follows the DNS service plane |
| authorization denied mid-apply | transaction compensation | RIL-037 discipline: already-applied steps compensated in reverse; never a half-applied face |
| upgrade | binary replace + `launchctl kickstart -k` | the LaunchDaemon plist (existing `platforms/launchd` face) is untouched; the new binary runs, reads the journal, recovers or reasserts |
| uninstall | `launchctl bootout` + final recover | bootout stops the daemon, then one ledger replay undoes every remaining step; a clean uninstall leaves an empty ledger |

The event **sources** (sleep/wake, interface change → `NetworkEvent`) are the
device-batch gap: launchd does not deliver them, so the daemon subscribes to
`SCNetworkReachability`/route-change notifications there. The
**SMAppService helper upgrade path** keeps the same journal contract — the
helper appends to the same ledger format, so recovery works across both
carriers.

## Device checklist (execute on the first Mac)

1. Run the four probes in `platforms/macos/` — compare every check against
   its `expected:` comment; archive raw outputs into the acceptance evidence.
2. `probe_route_takeover.sh` pins: EEXIST wording, missing-route wording,
   `route -n get default` / `ifconfig` shapes → reconcile the predicates and
   parser fixtures in `macos_takeover.rs` with observed text.
3. Build the split-default face from the parsed snapshot on a scratch
   network profile; verify: v4+v6 split visible in `netstat -rn`, bypasses
   reachable, kill -9 → next start replays the journal → table clean.
4. Exercise the acceptance row: dual-stack TCP/UDP/QUIC through the tunnel,
   DNS answered by the local listener, MTU sanity, system proxy coexistence,
   and **authorization failure mid-apply leaves zero half-applied face**.
5. Record every gap honestly in the RIL-036/037 evidence files; the todo
   lines stay unchecked until the machine batch runs.

## Open questions for the device batch

- exact route(8) error wordings (candidates pinned in code, probe confirms);
- whether unprivileged lsof attribution suffices anywhere (expectation: no —
  attribution belongs to the privileged tier, RIL-038);
- utun unit allocation behavior under many VPNs (kernel hands out the next
  free unit; record collisions with system daemons);
- smoltcp throughput through utun on Intel hardware (feeds RIL-043 sizing).
