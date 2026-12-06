# RIL-041 transparent UDP application face — real-router acceptance (2026-12-06)

Delivery: the TPROXY-mechanism UDP/QUIC takeover pump
(`rillane-runtime/src/transparent_udp.rs`), its builder wiring, and the
`network.transparent.udp` config field. Default off; `redirect` mode refuses
the face by name (conntrack NAT REDIRECT has no UDP original-destination
recovery surface). The face owns a private flow table (DashMap) and never
consults the shared `UdpSessionTable`; pinned `target` by default, opt-in
`route_by_rules` with the named pinned fallback.

## Verification environment

Real router in the LAN path, not a namespace: gateway iStoreOS (OpenWrt 24.10,
x86_64) at 192.168.5.11 running the ipk build `rillane_0.1.0-1_x86_64`
(static-pie, cross musl). Client = seat host 192.168.5.188 behind that
gateway, sending UDP to an echo target at
192.168.5.200:18080, a macvlan (bridge mode on ens18) inside netns
`udp-echo-ns` on the seat host. The netns routes via the gateway MAC
(`/32` address + default via 192.168.5.11) so the reply path exercises the
router like any LAN peer (same-host macvlan hairpin is blocked by the PVE
bridge split-horizon; forcing the gateway turn is the faithful topology).
The router needs runtime `hairpin_mode=1` on both br-lan bridge ports for
forwarded frames to turn back out the same port — toggled for the test,
reverted to 0 afterwards.

Config under test: `mode: tproxy`, `udp: true`, `target: direct-main`,
`rule_backend: nft`, `intercept_ports` empty (all ports; the note "no 53" in
the config comment was deliberate — DNS was left out of scope for this batch).

## Kernel face live

Verified on the router while the daemon held the takeover socket:

- `nft`: `udp dport 18080 meta mark set 0x00005e46 tproxy to :12456` in the
  PREROUTING chain of the rillane table; the four-rule proto-major plan
  includes the udp rule (18 rules total applied).
- `ip rule`: `fwmark 0x5e46 lookup 100` with `local default dev lo` in
  table 100.
- `netstat -ulnp`: `0.0.0.0:12456` udp, owner = the rillaned pid
  (`ss` prints nothing on this busybox — netstat is the working probe).

## Packet-level interception proof (dual stream)

tcpdump on the router's br-lan during one client datagram
(`dual-stream-proof`, 17 B) shows the full relay turn with two distinct
streams — the client stream intercepted at tproxy, and the daemon's own
egress stream to the same server:

```
22:58:47.929770 IP 192.168.5.188.36879 > 192.168.5.200.18080: UDP, length 17
22:58:47.930835 IP 192.168.5.11.43499  > 192.168.5.200.18080: UDP, length 17
22:58:47.931360 IP 192.168.5.200.18080 > 192.168.5.11.43499:  UDP, length 22
22:58:47.931577 IP 192.168.5.200.18080 > 192.168.5.188.36879: UDP, length 22
```

Client datagram → intercepted → re-emitted from the router's relay socket
(5.11:43499, +1 ms) → server reply to the relay → written back to the client
with the spoofed source 192.168.5.200:18080 (the client sees `from
('192.168.5.200', 18080)` — the transparent contract). On the echo netns
side the same datagram arrives once, content intact.

## Client battery (through the intercepted path)

| payload | reply | match |
|---|---|---|
| 11 B | `ECHO:` + payload, from 192.168.5.200:18080 | ok |
| 1041 B (QUIC-initial shape) | 1046 B, spoofed source | ok |
| 4096 B | 4101 B, spoofed source | ok |
| 5-datagram burst, one flow | 5/5 echoed, spoofed source | ok |

`ALL-OK` under both launch modes: a manual daemon (env `RILLANE_CONFIG`,
`RILLANE_MESH_*_ALLOW_PLAINTEXT`, `RILLANE_CAPTURE_LOGS`) and the procd
service (`/etc/init.d/rillane restart`, no special env). Daemon-side log
capture additionally recorded the face boot lines
(`transparent udp application face started face="udp" target=direct-main
route_by_rules=false`) and idle-reclaim sweeps
(`transparent udp flow expired (idle reclaim)`).

## Defect found on the real machine, fixed in the same batch

The first real-router probe returned a 10-byte NUL datagram in place of the
10-byte payload; the next probe returned EFAULT and dropped the datagram
entirely (`transparent udp receive failed; backing off error=Bad address
(os error 14)`). Root cause: `recv_with_origdst` assigned `msg.msg_iov` a
`&mut` temporary that died at the semicolon, leaving `recvmsg` to read a
dangling stack pointer — sometimes the kernel wrote the payload into stale
stack memory (the takeover buffer stayed zeroed → NUL datagrams on the
wire), sometimes the pointer was unmapped (EFAULT → datagram lost). The
packet captures above are from the fixed build; the bug, the fix
(iovec bound to a local that outlives the call, with a contract comment)
and the live re-verification are all in commit 700c767.

## Restore red line (post-batch router state)

Config restored from the pre-batch backup (`4bfe111d…` sha-exact) and the
service restarted; the baseline state re-verified by hash:

- `nft list table inet rillane` md5 `e61ccfa6d035562b49ef943ffe4ebb6e` —
  exact baseline (TCP redirect rules 18080/18443 → :12456, mark 0x5e45).
- `nft list table ip rillane` / `ip6 rillane` — empty (`d41d8cd9…`): no
  tproxy tables remain.
- `ip rule show` md5 `9d807060ca898e4703a7d824c1a22863` — exact baseline.
- `iptables-save -t mangle`: zero references to rillane/0x5e46/18080/12456
  (the full-ruleset md5 moves with OpenClash counter churn, as in the
  previous batch).
- `/etc/config/firewall` `acbf8422…`, `/etc/config/network` `2ce40773…`,
  `/etc/config/dhcp` `c4e7a53c…` — sha256 exact.
- `hairpin_mode` back to 0 on both br-lan bridge ports; netns, the
  192.168.5.200/32 host route and the artifact HTTP server removed; test
  ipk and dumps removed from the router.

## Eighth segment (2026-12-06, same day): real-router `route_by_rules` + `redirect`+`udp` live-fire

The two gaps left by the segment above were closed the same day with the ipk
rebuilt from `e0f4ee3` (per-flow routing debug line) and later `2dcc7d0`
(see the defects below).

### Real-router `route_by_rules = true`

Test config: `udp: true`, `route_by_rules: true`, one rule
`port 18080 → policy-port`, default node `direct-main`,
`intercept_ports: [18080, 18443]` (18080 udp+tcp faces, 18443 tcp control),
18081/udp as the bypass control (not in `intercept_ports` — never taken
over; its echo replies carry the real server address, not a spoofed one).
Captured per-flow routing evidence from the daemon log (the UDP face has no
`/flows` entries — the pump's flow table is private — so this debug line is
the only node-level record; the TCP face keeps its `/flows` visibility):

- rule hit: `transparent udp flow routed original_dst=192.168.5.200:18080
  decision=Direct { node: "policy-port" } reason=Some("port-18080")`
- rule miss (intercepted 18443/tcp flow): `decision=Direct {
  node: "direct-main" } reason=Some("default")`

Dual-stream packet proof re-captured on the same build
(`188.47933 → 5.11:44887 → spoofed writeback`), same four-line shape as the
seventh segment.

### `redirect` + `udp: true` live-fire — two defects found and fixed

First run (binary at `e0f4ee3`): the bad config did **not** refuse. The
daemon loaded clean, applied 9 redirect rules, then went silent — no
ingress-started line, no error line, process alive. Post-mortem on the live
state (rules already gone, nothing on :12456, control plane still serving):

1. **The network block was never validated on the load path.**
   `from_str_with_diagnostics` validated probe/streaming only; the broader
   `validate_whole` (routing/udp/network/performance/…) runs in the preview
   and contract surfaces, not where the daemon actually loads. The only gate
   on the daemon path was the assembly-point refusal inside
   `spawn_udp_pump` — after rule application, and its error then vanished
   (see 2). For one moment the redirect rules pointed at a listener-less
   :12456 (client blackhole window); they were silently undone by the error
   path (undo only logs on failure) while the daemon kept running with the
   transparent contract silently absent.
2. **Task watching starved failures behind long-lived handles.** rillaned's
   `rt_task` and `Runtime::run` awaited the handle vec sequentially; the
   ingress task completed with its named error within ~40 ms, but the
   watcher sat on the long-lived control-plane handle (earlier position in
   the vec) and never reached it — the error surfaced only after graceful
   shutdown, i.e. never.

Fix (commit `2dcc7d0`, ipk rebuilt, live-fire re-run):

- `from_str_with_diagnostics` now validates the network block (same
  build-time gate as probe/streaming).
- `watch_runtime_tasks` (rillaned) and `Runtime::run` watch handles in
  completion order (JoinSet); the first error aborts the rest and the daemon
  exits by name. Regression tests pin both.

Live-fire after the fix, config `mode: redirect` + `udp: true`:

```
Error: network.transparent block validation failed

Caused by:
    network.transparent.udp = true requires mode = tproxy (REDIRECT has no
    UDP original-destination recovery surface: SO_ORIGINAL_DST is TCP-only;
    TPROXY is the only UDP takeover mechanism)
```

Process exits at startup with zero side effects — all four kernel probes 0:
no `inet rillane`, no `ip rillane`, nothing listening on :12456, no 0x5e46
ip rule. Control arm on the same binary: the legal `tproxy + udp` config
loads clean and the face comes fully up (`rules applied rules=18`,
`transparent udp application face started … route_by_rules=true`) plus an
end-to-end echo round trip through the rebuilt daemon (24 B → 25 B reply
from the spoofed source, 2 ms).

### Restore red line (eighth segment)

Re-verified after the segment, all exact: `/etc/rillane.yaml` restored to
`4bfe111d…` (sha256), `/etc/rillane.env` restored from the pre-batch backup,
service restarted and `running`; `inet rillane` md5 `e61ccfa6…`, `ip rule`
md5 `9d807060…`, `ip`/`ip6 rillane` empty, mangle zero rillane refs,
firewall/network/dhcp shas exact, hairpin 0/0 on both br-lan bridge ports;
netns, the 192.168.5.200/32 host route, the artifact HTTP server and all
router tmp artifacts removed (including residue left by the 2026-11-29 TCP
batch).

## Ninth segment (2026-12-06, same day): engine-error fallback live-fire

The remaining `route_by_rules` gap — the routing engine failing on a live
daemon — closed with a real defect found and fixed in the same batch.

### Error-arm design

A `url_test` policy group whose only member references a nonexistent egress
(`ghost-node`) with a TEST-NET-1 probe target (`192.0.2.1:80`): the probe
fails by construction, the member goes unhealthy, and the group must report
`no healthy members` — the exact engine error the pinned-fallback contract
speaks to. Two startup gates exercised on the way (both refused by name,
zero side effects): `mode: global` without `routing.global_node`
("selection mode global requires an explicit routing.global_node"), and a
group member written as a bare map (`- name: ghost-node`) which matches no
`GroupMemberRepr` variant — the untagged enum wants the string shorthand
(`- ghost-node`) or a `type:`-tagged map.

### First live-fire found a second defect: health-verdict resurrection

Probes sent ~3 minutes after daemon start did **not** take the fallback:
the engine answered `ThroughGroup { group: "dead-group", selected_node:
"ghost-node" }` (health defaulted to healthy), the egress association for
the ghost failed, and the datagram was dropped with a named warn — the
client saw timeouts, the pinned fallback never ran.

Local reproduction with an instrumented build pinned the mechanism:

- the health task ticks every 10s and **re-bakes the group descriptors on
  every tick** (the rebuild at the end of `perform_health_checks` runs
  even when the per-group interval gate skips probing);
- url-test rounds land every `interval_secs` (60s here);
- `get_node_health` applied a fixed 30s freshness window and fell through
  to **default-healthy** on stale entries.

So every probe cycle had a ~30s tail in which descriptor re-bakes
resurrected the dead member (`DOWN → DOWN → UP → UP` observed across
consecutive re-bakes; a flow landing there routed into a member with no
egress). The two first-run probes sat exactly inside such a window.

### Fix (this batch)

`get_node_health` now keeps the last probe verdict authoritative until the
next probe overwrites it; a node never probed stays default-healthy. Manual
drains via `set_node_health` persist on the same terms — until restored,
not until a timer forgets them (doc comment updated). Regression test
`stale_down_verdict_stays_down_across_rebakes` (in-module, timestamp
backdated past the old window) pins the semantics.

### Live-fire after the fix

Seven sends across ~125s (2.5 full probe cycles, covering both windows
where the old code resurrected the member): **all seven answered through
the pinned fallback** — client replies from the spoofed source
192.168.5.200:18080, zero drops. Daemon log: seven named warns
(`rule-face routing failed; falling back to the pinned target (named, not
silent)` with `error=group dead-group has no healthy members`), seven
decisions `Direct { node: "direct-main" }` on the fallback path, zero
`transparent udp flow establishment failed` lines.

Named behavior recorded, unchanged by design: if the engine *answers* with
a member that has no egress (a config mistake in a group without
`url_test` — no probe ever marks it down), the association failure drops
the datagram with the named warn. The pinned fallback is scoped to engine
errors by contract; member misconfiguration stays visible in the logs
instead of being masked by silent direct egress.

Gates: rillane-routing full suite green including the new regression,
clippy stable+nightly `-D warnings` clean, fmt clean; ipk rebuilt and
redeployed for the live-fire.

### Restore red line (ninth segment)

All exact: `/etc/rillane.yaml` sha `4bfe111d…`, service restarted and
`running`; `inet rillane` md5 `e61ccfa6…`, `ip rule` md5 `9d807060…`,
`ip`/`ip6 rillane` empty, mangle zero rillane refs, firewall/network/dhcp
shas exact (`acbf8422…`/`2ce40773…`/`c4e7a53c…`), hairpin 0/0 on both
br-lan bridge ports; router `/tmp` artifacts removed; seat lab torn down
(netns, echo processes, `192.168.5.200/32` route, mvlan0, scripts).

## Tenth segment (2026-12-06, same day): sustained flow churn — max_flows eviction live-fire

The last named gap of the UDP face closed on the real router: sustained
client churn against the pump's flow-table capacity (`max_flows: 4096`,
`idle_secs: 60`, TUN parity, hardcoded at wiring) and the idle-reclaim
sweep. First run found a real defect (below); the fixed build was then
driven through two full churn cycles to a verified steady state.

### Lab

- The netns macvlan echo target moved to a dedicated subnet,
  `192.168.77.2/24` behind br-lan as a plain L3 hop (router route
  `192.168.77.0/24 dev br-lan`, seat route via the gateway). Two reasons:
  the `192.168.5.200` address used by earlier batches had become
  contended on the LAN (a second, locally-administered MAC answers ARP
  for it and wins the seat's resolution), and the same-subnet return path
  (seat → macvlan unicast) dies at the PVE bridge's no-same-port-forward
  rule — the L3-hop topology avoids both, no hairpin needed.
- Config: `tproxy` + `udp: true`, pinned target (`route_by_rules`
  absent), `intercept_ports: [18080]`; manual daemon with `ulimit -n
  32768` (4096 flows hold ~8.2k fds; the login default 1024 would turn
  the churn into an EMFILE study); telemetry `debug` for the per-flow
  lines. Churn generator: distinct ephemeral client sockets, one
  datagram each, paced in waves (see below).

### Capacity semantics (named, not defects)

- Pump establishment runs at ≈1600 flows/s; a 5500-datagram burst in
  1.4 s outruns it and the excess drops silently at the tproxy takeover
  socket queue (2029/5500 established from the first burst). Burst
  pacing is the operator's lever; the queue drop is the honest UDP
  behavior.
- Waves of 1500 with drain waits accumulate concurrent flows reliably.

### Cap enforcement — exact algebra (fixed build)

6514 establishments (`flow routed` lines): daemon fds **8207 = 15 +
2×4096**, daemon UDP sockets **8192 = 2×4096** — the table pinned to
`max_flows` while 2418 early flows were evicted (eviction is silent by
design: earliest-expiry removal + task cancel). Fresh 20/20 echo rounds
answered at full saturation with evictions active.

### First run found a real defect: reclaimed flows leaked their session tasks

The pre-fix binary under the same churn: table drained correctly
(establishments 5505 = evicted 1409 + swept 4096, cap never exceeded)
**but** 5252 writeback sockets and 5252 relay sockets stayed open after
every flow was gone — fds plateaued at 10663 instead of 8207, RSS at
133 MB. ~95% of reclaimed flows leaked their per-flow task pair for the
process lifetime.

Mechanism: the writeback reader and the session task both waited on the
same flow's `Notify`, and `Notify::notify_one` carries exactly **one**
permit. The sweep/eviction path fires it once; the reader — which
registers its `notified()` first — consumed the permit, broke out of its
loop, and had no exit action. The session task parked forever on
`relay.recv_from` with no permit ever reaching it, holding its writeback
socket + relay. (The session→reader direction worked only because the
session task explicitly aborts the reader; the reciprocal was missing.)

Fix: the reader lost its `cancel.notified()` branch entirely — the
session task is the sole permit consumer and aborts the reader on exit —
and any self-initiated reader exit (flow reclaimed / socket error) now
wakes the session via a post-loop `cancel.notify_one()`. The existing
`idle_sweep_removes_expired_flow` test covered table removal only, with
no live tasks attached — the leak was invisible to it. New regression
`idle_reclaim_releases_the_relay_and_session_task` drives a real
establishment through the injected face, reclaims, and asserts the relay
Arc count drops to the test + connector clones (fails on the old code).

### Post-fix steady state

Two full churn cycles (burst + waves, 7060 establishments, 2435
evictions, 4625 idle reclaims): fd and socket counts track
2×min(alive, 4096) exactly during churn; after each idle sweep **fds =
15 (exact baseline), daemon sockets = 0, RSS back to ~20 MB**;
`establishment failed` 0, panics 0, same daemon pid throughout. Named
observation: the first ~1 s after a 4096-task teardown storm dropped 3
of 20 fresh probes; afterwards all green — the teardown window, not a
routing defect.

### Restore red line (tenth segment)

All exact: `/etc/rillane.yaml` sha `4bfe111d…`, service restarted and
`running`; `inet rillane` md5 `e61ccfa6…`, `ip`/`ip6 rillane` empty,
`ip rule` md5 `9d807060…`, mangle zero rillane refs, firewall/network/
dhcp shas exact, hairpin back to 0/0 on both br-lan ports; the
temporary `192.168.77.0/24` routes removed on router and seat; router
`/tmp` artifacts (config, logs, ipk, sniff dumps) removed; seat lab torn
down (netns, echo processes killed by explicit pid, host routes,
scripts).

## Eleventh segment (2026-12-06, code-level): v6 UDP face and per-family rule gating

Code change, verified locally (not a real-machine batch). The prior evidence
recorded v6 as "rules verified by presence + `nft -c` parsing, not by a v6
data-path e2e"; while re-scoping that gap a real defect surfaced: the nft
plan emitted ip6 tproxy rules unconditionally (steering v6 to `[::]:port`),
but the daemon half refused every v6 bind — so on a dual-stack host v6
packets were steered to a family with **no listener and dropped**, blackholing
v6 traffic that would otherwise have routed direct.

Fix (one rule: a rule family is never applied for a family the daemon half
cannot serve):

- `set_transparent_opt` selects `IP_TRANSPARENT` (SOL_IP) vs
  `IPV6_TRANSPARENT` (SOL_IPV6) per family — they are separate kernel sock
  fields (`inet->transparent` vs `np->transparent`), and the v6 tproxy socket
  lookup checks the v6 one.
- `make_transparent_udp_socket` / `make_udp_writeback` / `recv_with_origdst`
  gained v6 arms (`IPV6_RECVORIGDSTADDR`, AF_INET6 from-address parse); a
  mixed-family writeback pair is refused by name.
- `DualFamilyUdpFace`: v4 listener always, v6 `[::]:port` best-effort; both
  readiness-selected into one flow table (`max_flows` stays a single cap).
- `plan_nft_tproxy_rules(listen, ports, table, udp, v6_tcp, v6_udp)` gates the
  ip6 half per served family; when neither v6 face is served the whole ip6
  half (table/chain/flush/policy rule/local route) stays off. `v6_udp_served`
  additionally requires non-empty `intercept_ports` (with an unfiltered ip6
  rule the unserved v6 TCP would otherwise be intercepted too).
- The v6 TCP takeover listener (`IPV6_TRANSPARENT` + dual accept) is still
  deferred; `v6_tcp = false` at the call site keeps ip6 tcp rules unapplied
  until it ships.

Local gates: `rillane-platform` lib 222/0, `rillane-runtime` lib 220/0 (adds
v6 loopback round-trip: spoofed downlink source `[::1]:39447`, steered uplink
re-inject, revoke-all; plus v6 from-address parse, v6 writeback source spoof,
mixed-family refusal, v6 bind refusal arm), clippy stable+nightly `-D
warnings` clean, `cargo fmt --check` clean.

## Twelfth segment (2026-12-07, code-level): v6 TCP takeover listener + dual-family coexistence fix

Code change, verified locally (not a real-machine batch). The eleventh
segment deferred the v6 TCP listener while shipping the v6 UDP face. This
segment lands the v6 TCP face — the last named code-level RIL-041 gap — and,
in doing so, fixes a **latent coexistence defect the eleventh segment
introduced**.

The defect: the dual-family faces bind a v4 `0.0.0.0:port` listener and a v6
`[::]:port` twin on the same port. On a dual-stack host
(`net.ipv6.bindv6only=0`, the Linux default) the v6 wildcard bind otherwise
fails `EADDRINUSE` against the v4 socket, which already claims the v4-mapped
v6 space. The v6 twin's `.ok()` swallows that failure to `None`, so the v6
face silently never comes up — yet the rule face is gated on config, not on
bind success, so the ip6 rules are applied anyway and v6 traffic is
**blackholed**. That is exactly the defect the eleventh segment set out to
close, reintroduced one layer down. Verified on this seat
(`bindv6only=0`): binding `[::]:port` after `0.0.0.0:port` fails `EADDRINUSE`;
with `IPV6_V6ONLY` pinned it succeeds.

Fix:

- `set_v6only` (`IPV6_V6ONLY`, SOL_IPV6, set before bind) pins a v6 socket
  v6-only so the `[::]:port` twin coexists with the v4 wildcard listener on
  the same port; `make_transparent_udp_socket` (v6 arm, the eleventh segment)
  and `make_transparent_listener` both set it.
- `make_transparent_listener` is now family-aware: a v6 address builds an
  `AF_INET6`/`IPV6_TRANSPARENT` listener instead of being refused by name.
- `DualFamilyTcpFace` mirrors `DualFamilyUdpFace`: the v4 listener always, the
  v6 `[::]:port` twin best-effort; `accept()` `select!`s over both families
  (a cancelled accept leaves its connection in the kernel backlog, so neither
  family can drop a connection). Original destination = accepted socket
  `local_addr()` (TPROXY, no cmsg), family-generic.
- The nft plan call site flips `v6_tcp` to `true`: the ip6 tcp rules now
  mirror the v4 family exactly (the empty-ports unfiltered rule, which the
  eleventh segment kept off, now applies because the v6 TCP listener is
  served and the v6 UDP twin binds alongside it).
- A host where a v6 twin fails to bind (no IPv6 / no v6 transparent
  privilege) keeps the rules: without v6 routing they are inert, and the bind
  failure is named in the boot log (`v6 = false`). Same discipline as the UDP
  face.

Local gates: `rillane-platform` lib 225/0, `rillane-runtime` lib 222/0 (adds
`dual_family_tcp_face_accepts_both_families` and
`dual_family_tcp_face_v4_only_serves_v4` — both families recover their
original destination via `local_addr()`; plus the platform
`transparent_listener_v6_*`, `dual_family_listeners_share_port_via_v6only`,
and the env-branched UDP-socket root branch). The privileged root branches
(v6 transparent bind, same-port coexistence) run green on this seat under
sudo. clippy stable+nightly `-D warnings` clean, `cargo fmt --check` clean,
`cargo build --workspace` exit 0.

## Named gaps (not covered by this batch)

- IPv6: both takeover faces now serve v6 (best-effort `[::]` listeners,
  family-aware transparent flags, `IPV6_V6ONLY` pinned so the twins coexist
  with the v4 wildcard bind, and ip6 rules only for served faces — eleventh
  and twelfth segments above). Still open: a router-level v6 data-path e2e
  (the lab LAN here has no v6 upstream), so the v6 rule + listener paths are
  verified by local loopback and unit gates, not on a real router.
- QUIC SNI sniffing: out of scope by design (payloads pass opaque).
