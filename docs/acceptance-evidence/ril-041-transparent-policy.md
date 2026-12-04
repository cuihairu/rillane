# RIL-041 transparent rule face (device/IP/domain/port policy) — real-machine acceptance (2026-12-05)

Device: iStoreOS 24.10.8 x86_64 at 192.168.5.11 (fleetd host `istoreos`),
LAN gateway of the seat host (192.168.5.188). Package under test:
`rillane_0.1.0-1_x86_64.ipk` rebuilt from commit
`feat: opt-in rule face for transparent ingress (ril-041)` (musl static,
cross 0.2.5 docker), installed with `opkg install --force-reinstall`
(conffile preserved: `/etc/rillane.yaml` sha256 unchanged through install;
the package example landed as `/etc/rillane.yaml-opkg`, removed after the
batch).

Code face (this batch, same commit): `network.transparent.route_by_rules`
(opt-in, default false keeps the RIL-139 pinned-target contract);
when true each taken-over connection is routed by the engine with evidence
annotations (`client.cidr`, `net.src_port`, `dns.fakeip` reverse, and
`sniff.domain`/`sniff.source` under the shared `network.sniff` policy);
the pinned `target` stays the named fallback on engine error. 15 unit tests
green (`cargo test -p rillane-runtime --lib transparent_ingress`), clippy
stable+nightly `-D warnings` clean, workspace suite green (one unrelated
load-induced flake re-run clean), fmt clean.

## Acceptance config

Same shape as the pinned batch (control :19090, redirect :12456,
intercept_ports [18080, 18443], rule_backend nft, egress_fwmark 24133, DNS
:15353) plus `route_by_rules: true` and four distinguishable rules — every
target is a `direct` node, so `/flows` egress naming proves which policy
matched (first match wins):

| # | rule | condition | target |
|---|---|---|---|
| 1 | device-seat | `network` cidrs `192.168.5.188/32` (client.cidr) | `policy-device` |
| 2 | port-18443 | `port` values `[18443]` (destination) | `policy-port` |
| 3 | ip-dest-seat | `ip_cidr` cidrs `192.168.5.188/32` (destination) | `policy-ip` |
| 4 | domain-host-test | `domain_suffix` `["host.test"]` (sniffed Host) | `policy-domain` |

Default: `direct-main` (routing.default_node — the unmatched face).
Test servers: seat `python3 -m http.server` on 18080/18443
(`ril041-seat-ok`), router uhttpd second instance on 18080
(`ril041-router-ok`). One `/etc/hosts` entry `192.168.5.188
ril041-seathost.test` gave rule 4 a resolvable sniffed domain (removed at
restore, `grep` clean after the batch).

## Verified on the real machine

- **Device-level (PREROUTING face)**: seat `curl http://192.168.5.11:18080/`
  → `ril041-router-ok`; `/flows` records `transparent → policy-device`
  (2 flows, 164/478 bytes). The PREROUTING seat client (192.168.5.188)
  produced `client.cidr = 192.168.5.188/32` and rule 1 matched.
- **Port-level (OUTPUT face)**: router `curl http://192.168.5.188:18443/`
  → `ril041-seat-ok`; `/flows` records `transparent → policy-port`
  (1 flow, 83/200 bytes).
- **Destination-IP-level (OUTPUT face)**: router
  `curl http://192.168.5.188:18080/` (port 18080 deliberately outside the
  port rule) → `policy-ip` (1 flow, 83/200 bytes).
- **Domain-level via bounded sniff (OUTPUT face)**: router
  `curl -H 'Host: ril041-seathost.test' http://127.0.0.1:18080/` →
  `policy-domain` (1 flow, 84/200 bytes) and the payload came from the
  **seat** server — the chain OUTPUT REDIRECT → original dst 127.0.0.1:18080
  → first-packet Host sniff → domain rule → `policy-domain` → direct egress
  resolved the sniffed domain (192.168.5.188) → real response. Sniffed bytes
  are prepended back (`PrependIo`), so the payload survives intact —
  byte-identical forwarding on the real path.
- **Unmatched face**: a probe with an unmatched Host routed to
  `direct-main` (routing.default_node) with the sniffed domain as the flow
  target (`/flows`: `transparent → direct-main, 1 flow`) — the engine
  decision, not the pinned target, carries unmatched traffic; the pinned
  `target` remains the engine-error fallback (unit-tested, not injectable on
  the real machine).
- **Restart idempotency (new binary)**: two config-change restarts during
  the batch; each start re-applied exactly 4 redirect rules (`nft list table
  inet rillane` stable), `/flows` reset, probes stayed green.
- **DNS answers unchanged**: `:15353/udp` answered through the whole batch
  with `route_by_rules: true` (baidu → wshifen.com CNAME answers, google →
  trusted answers) — the rule face touches connection routing only, not the
  DNS partition.
- **OpenClash active-interception coexistence (todo gap)**: OpenClash
  started mid-batch (clash pid up, redir ports :7890-7895/:9090 listening,
  actively intercepting). During that state: `nft list table inet rillane`
  md5 identical before/after (`e61ccfa6…`, the pinned batch's canonical
  value), `nft list table inet fw4` contains **zero** `rillane` references,
  a live policy-ip flow advanced 1→2 (166/400 bytes) through the transparent
  rule face, and the DNS face kept answering. OpenClash stopped after the
  check.
- **Pinned contract preserved under the new binary**: after restoring the
  original config (no `route_by_rules` key → false), the same binary routes
  `transparent → direct-main` with the original payload — the RIL-139
  pinned-target contract holds byte-for-byte when the flag is absent.
- **Restore red line**: `/etc/rillane.yaml` sha256 after restore equals the
  batch-start value (`4bfe111d…`); `/etc/hosts` test entry removed;
  uhttpd test instance killed; `/tmp` artifacts removed; OpenClash stopped;
  rillane running (pid 4393) with the canonical nft table.

## Named gaps (unchanged by this batch)

- IPv6 data-path e2e: LAN has no IPv6 upstream — 「待 v6 窗口」.
- UDP application face (RIL-139 catalog boundary) — separate batch.
- Non-x86_64 rebuild of the package — 「待 cross 窗口」.
- Engine-error fallback path is unit-tested only (FailingRouter); the real
  machine cannot inject an engine error without a fault-injection build.
- DNS fake-ip reverse (`dns.fakeip`) exercised in unit tests; the acceptance
  config kept fake-ip off (real-IP transparent face), so the real-machine
  device/IP/domain/port faces cover the annotation funnel without it.
