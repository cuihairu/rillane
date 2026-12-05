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

## Named gaps (not covered by this batch)

- IPv6: the whole transparent face is IPv4-only; UDP inherits that.
- `redirect` + `udp: true` live-fire: the refusal is pinned by unit tests;
  the router batch ran tproxy only.
- QUIC SNI sniffing: out of scope by design (payloads pass opaque).
- `route_by_rules = true` on the real router: the unit suite covers the
  engine path with a named fallback; the live batch ran the default
  pinned-target contract.
- Long-run flow churn (max_flows eviction under load): covered by unit
  tests only.
