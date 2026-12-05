# RIL-041 OpenWrt gateway wiring — real-machine acceptance batch (2026-11-29)

Device: iStoreOS 24.10.8 x86_64 at 192.168.5.11 (fleetd host `istoreos`,
root ssh), LAN gateway of the seat host (192.168.5.188). OpenClash is
installed on the router but was NOT actively intercepting LAN traffic during
the batch (redir ports listening, no nat chains; its TUN did capture the
rillane trusted-DNS upstream egress — see environment notes). Package under
test: `rillane_0.1.0-1_x86_64.ipk` (musl static-pie, cross 0.2.5 docker +
host rustup 1.99.0), init.d from `platforms/openwrt/init.d/rillane`.

Acceptance config: control API 127.0.0.1:19090, socks5 :17890, transparent
listen :12456 with intercept_ports [18080, 18443], rule_backend nft, DNS
block on :15353/udp (domestic 223.5.5.5, trusted 1.1.1.1, .cn→domestic,
.google.com→trusted, anti_poison cross_check), egress direct. Mesh
plaintext opt-outs (`RILLANE_MESH_ALLOW_PLAINTEXT=1`,
`RILLANE_MESH_UDP_ALLOW_PLAINTEXT=1`) supplied via `/etc/rillane.env`
(sourced by init.d).

## Verified on the real machine

- **fw4/nftables coexistence (red line)**: `/etc/init.d/firewall reload`
  ran clean; `nft list table inet rillane` md5 identical before/after
  (`e61ccfa6…`); fw4 table diff contains zero `rillane` references (only
  set ordering movement and OpenClash counter growth);
  `/etc/config/firewall` + `/etc/config/network` sha256 matched the
  pre-batch baseline at the end of the batch (`sha256sum -c` OK).
- **redirect mode, both faces, e2e**: OUTPUT face — router-local
  `curl http://192.168.5.188:18080` returns the payload through rillaned
  (`/flows` records `transparent→direct-main`, 92/208 bytes); PREROUTING
  face — seat curl to a non-local dst hairpinned via the gateway reaches
  the same server with the rillaned egress source visible in the server
  log (192.168.5.11). Packet-level capture confirms REDIRECT on
  PREROUTING and original-dst restore (egress SYN to the original dst).
- **rule apply/revoke idempotency**: restart ×2 leaves the nft table
  byte-identical (flush-before-apply discipline); clean stop removes the
  table entirely (`No such table` afterwards); double-stop is safe
  (ubus "Not found", exit 0); config update adding/removing an intercept
  port lands 6 then 4 rules with the trial port gone clean.
- **tproxy mode (after defect fix)**: `ip rillane` + `ip6 rillane` tables
  with `meta mark set 0x5e46 tproxy to …` rules, `ip rule fwmark 0x5e46
  lookup 100` (v4 + v6), `local default dev lo` in table 100 (v4 + v6),
  listener :12456 up, PREROUTING e2e green through the same hairpin.
  Normal restart is net-idempotent for the `ip rule` steps (stop −1,
  start +1).
- **DNS partition face**: :15353/udp listens; capture shows queries in,
  split per rules with `cross_check` firing both upstream groups
  concurrently and the client receiving answers (google.com → trusted +
  cross; baidu.cn → domestic + cross).
- **procd service face**: kill -9 → respawn with fresh pid inside the 9 s
  window, rules reapplied, e2e green; steady-state RSS 19,216 kB, 4
  threads, idle CPU ticks 1.
- **IPv6 rules face**: ip6 rillane table + v6 policy routing present as
  planned (data-path e2e unavailable — see gaps).

## Defects found by this batch, fixed in the same batch

1. **tproxy v6 address form aborted the whole mode**:
   `plan_nft_tproxy_rules` bracketed the v4 listen into the v6 rule
   (`tproxy ip6 to [0.0.0.0]:12456` — nft syntax error, exit 1, real
   machine nftables 1.1.6), so tproxy never fully applied and the run
   leaked half-applied tables. Fixed: bare `[::]:port` any-form for a v4
   listen (kernel looks up by original destination, same special case as
   v4 `0.0.0.0`), regression test
   `tproxy_v4_listen_uses_bare_any_form_on_v6_face`.
2. **apply-failure leaked the partial face**: a failing rule step left
   tables behind after exit (undo only ran after a successful run_loop).
   Fixed: best-effort undo before propagating the apply error.
3. **build.sh shipped ar-format ipk**: OpenWrt 24.10 opkg requires
   gzip-tar ipk (three `./`-members, gzip magic — verified against the
   official zlib ipk on the router); ar-format is rejected with
   "Malformed package file". `platforms/openwrt/build.sh` now assembles
   gzip-tar and verifies gzip magic + member list.
4. **init.d enabled-gate broke without a UCI file** (config_get returns ""
   not the default): explicit enabled fallback + `/etc/rillane.env`
   sourcing for the mesh plaintext opt-outs (earlier in this batch).

## Named gaps (not covered by this batch)

- **IPv6 data-path e2e**: the LAN has no IPv6 upstream (link-local only);
  v6 rules verified by presence + `nft -c` parsing, not by a v6
  connection.
- **UDP data-plane**: not delivered by design (RIL-139 catalog boundary);
  UDP face limited to the DNS listener.
- **Device/IP/domain-level policy through the transparent face**: the
  acceptance config uses port-based intercept with a fixed target;
  routing-rules-driven per-device/per-domain behavior through the
  gateway is not exercised.
- **OpenClash actively intercepting**: coexistence was verified with
  OpenClash idle. Its TUN did capture the rillane trusted-DNS upstream
  egress (environment note); behavior under an actively intercepting
  OpenClash is untested.
- **Other architectures**: only x86_64 rebuilt/redeployed this batch;
  aarch64/armv7 pipelines untouched, mips remains unsupported (Rust std
  + aws-lc-sys, see build.sh header).
- **Crash-path `ip rule` stacking**: hard-killed cycles re-add the
  tproxy policy rule without dedup (normal restart is net-zero; semantics
  unchanged — table pollution only). Recorded as a follow-up finding, not
  fixed in this batch.
- **`network.egress_fwmark` auto-wiring**: the redirect OUTPUT rules
  exclude mark 0x5E45 but nothing sets that mark on rillaned's own
  sockets unless `network.egress_fwmark` is configured; without it the
  daemon self-loops on OUTPUT (found via tcpdump, worked around in the
  acceptance config with `egress_fwmark: 24133`). The transparent face
  should derive the egress mark from the escape mark automatically —
  recorded as a follow-up finding, not fixed in this batch.

## Test scaffolding used (all removed afterwards)

Seat side: policy route (table 500) + one-shot nft DNAT shim to give a
non-local destination a return path; router side: one permanent neighbor
entry pointing the test IP at the seat MAC. Neither touches fw4 config,
LAN or WAN; the router-side entry is transient neighbor state, not a
config table. All removed; final router state = redirect mode, rillane
table at baseline md5, no stray `ip rule` entries.

## Addendum (2026-12-05): non-x86_64 rebuild (fifth-segment gap closure)

- **aarch64 (full profile) artifact produced**: `dist/openwrt/rillane_0.1.0-1_aarch64_generic.ipk`
  (29 MB) via `platforms/openwrt/build.sh aarch64-unknown-linux-musl` (cross 0.2.5 docker, image
  pulled direct from ghcr — the rate-limit window had passed). Static verification
  (`dist/openwrt/.build-log.txt`): `ELF 64-bit LSB executable, ARM aarch64, statically linked,
  stripped`, no dynamic section (musl static face); ipk is a gzip-tar with the three opkg members
  and gzip magic verified. Packaging identity: unpacking the shipped ipk shows `etc/init.d/rillane`
  and `usr/share/rillane/rillane.yaml.example` byte-identical to the repo sources (diff clean).
  Binaries compile from the same non-test sources as the fifth-segment x86_64 deploy (only docs /
  comments / test files changed in between), so the `route_by_rules` face is included. No device
  run face: `istoreos` is x86_64, so this artifact is verified at the static-ELM + ipk-structure +
  packaging-identity level only (README verification boundary unchanged).
- **x86_64 re-refresh from the same tree**: `rillane_0.1.0-1_x86_64.ipk` (32 MB, static-pie,
  stripped) rebuilt, refreshing the packaging-identity face the ipk contract tests consume —
  `openwrt_ipk_contract` 5/5 green against the fresh artifact.
- **armv7: blocked, root cause sharpened**. Both full and `RILLANE_SMALL=1` profiles fail inside
  `mlua-sys` at the LuaJIT `minilua` host build: the cross 0.2.5 armv7 musl image carries no 32-bit
  host headers (`cc -m32` probe in-image fails: `cannot find -lgcc`, then
  `bits/libc-header-start.h: No such file or directory`). Sharper than the CI note: the LuaJIT
  dependency enters via **shadowquic's default features** (`shadowquic/plugin` →
  `plugin-vendored` → mlua, confirmed by `cargo tree -i mlua` through rillane-protocols), so it
  compiles in **every** tier — small trims wasmtime but not LuaJIT. Same root as the CI armv7
  double-target `allow_fail`. Recorded for a follow-up batch (candidates: feature-gate
  shadowquic's plugin surface, a custom cross image with multilib host headers, or upstream
  plugin-vendored decoupling). mips stays unsupported (Rust std + aws-lc-sys, build.sh header).

## Addendum 2 (2026-12-05, later): armv7 unblocked — shadowquic Lua face dropped (51893bb)

- **Root cause confirmed as shadowquic's default features, independent of tier profiles**: four of
  shadowquic's default features chain to its `plugin` face (`plugin-vendored`, `router-db`,
  `router-dhcp-lease`, `sniffer` — checked one by one against the 0.4.13 feature definitions; not
  only `plugin-vendored`), and `plugin` pulls mlua → LuaJIT. rillane drives only the client/server
  transport APIs and does its own sniffing/routing/DNS, so the Lua router face is dead weight.
- **Fix (51893bb)**: `default-features = false` on the workspace `shadowquic` dep root
  (member-level overrides of workspace dep defaults are a no-op in cargo) + the remaining ten
  default features listed explicitly in rillane-protocols (shadowquic-quinn, sunnyquic-noq, ring,
  statistics, tproxy, mixed, dns-server, tun, jemalloc, restful-api — each definition checked for
  no `plugin` element; dns-server/restful-api carry `rustls_jls`, a pure-Rust TLS lib, no mlua).
  Cargo.lock sheds lua-src, luajit-src, mlua, mlua-sys, redb, which (−74 lines, no additions);
  `cargo tree -p rillaned -e features -i mlua` reports no match in both tiers.
- **Face intact**: shadowquic contract tests stay green on the reduced set —
  `wrong_credentials_fail_named` (real loopback handshake) and
  `connector_roundtrip_via_library_server_face`; 294 lib + 27 contract suites, 0 failed,
  re-verified on an isolated worktree at the exact committed tree (parent commit + this change
  only), clippy stable + nightly `-D warnings` and fmt clean.
- **armv7 full-profile ipk produced** (first armv7 artifact): `rillane_0.1.0-1_arm_cortex-a7_neon-vfpv4.ipk`
  (28 MB) via the cross 0.2.5 armv7 musl image (its glibc already runs the build scripts). Build
  11m16s. wasmtime 49 supports arm32 (build.rs arch allowlist includes `arm`), so the full tier
  keeps its wasm plugin face; binary string audit: 0 hits for luajit/minilua/mlua. Static
  verification in `dist/openwrt/.build-log.txt`: `ELF 32-bit LSB executable, ARM, EABI5,
  statically linked, stripped`, no dynamic section; gzip-tar three members + gzip magic ok. No
  device run face (same boundary as above).
- **aarch64/x86_64 refreshed from the same LuaJIT-free tree** (29 MB / 32 MB, same static
  verification faces); `openwrt_ipk_contract` 5/5 green against the fresh x86_64 artifact. Cross
  image note: the 0.2.5 aarch64/x86_64 musl images are Ubuntu 18.04 (glibc 2.27), and a crate's
  build script re-runs whenever its feature set changes — the fresh script died with
  `gettid version GLIBC_2.30 not defined` inside the image (CI's cross legs had been passing on
  the cached pre-change script, so the latent incompatibility never surfaced). Both legs now use
  the `:main` image (Ubuntu 24.04, glibc 2.39, same linker names on PATH) via Cross.toml; armv7
  stays on 0.2.5. mips stays unsupported (build.sh header).
