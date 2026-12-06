# RIL-158 standalone gateway switch tool — netns real-kernel acceptance (2026-12-06)

Delivery: `apps/gateway-switcher` — a standalone CLI that lists default-route
candidates, previews a switch, applies it behind explicit `--yes`
authorization, verifies the winner, and restores the pre-switch state from a
receipt. No daemon, no rillane config, no proxy engine in the dependency tree:
host route reads go through `rillane-net` (RIL-157) and every kernel touch goes
through iproute2 `ip`. The receipt is written **before** the first mutation
(default path `/run/gateway-switcher/receipt.json`, tmpfs), so any crash after
that point is recoverable by `restore`.

## Verification environment

Real Linux kernel, isolated network namespace: the harness re-executes the
test binary under `sudo unshare -n` and builds a two-interface fabric (`gsw0`
10.77.0.2/24, `gsw1` 10.78.0.2/24, `fd00:7700::2/64` on `gsw0`). Kernel
7.0.0-44, iproute2 with JSON support (same family rillane-net requires). The
tool binary under test is the real `gateway-switcher` CLI, located the same
way as the rillane-mcp usage bridge (classic `target/debug` path plus the
cargo 1.100 `build/<pkg>/<hash>/out` layout).

Honest scope: this is kernel-contract verification in a namespace — there is
no real router, no live DHCP daemon and no RA source. The "DHCP/VPN conflict"
of the acceptance clause is modeled as competing default rows with different
metrics on different interfaces (metric 100 on `gsw0` vs metric 50 on `gsw1`),
which is what a DHCP lease and a pushed VPN route actually install; daemon
re-assertion behavior is additionally modeled by restoring over rows a
"daemon" has already re-added.

## Faces and tests

| command | face |
|---|---|
| `candidates` | both families' default rows, best metric marked `*`, ties named ambiguous |
| `preview --to <gw> [--interface <dev>]` | the exact receipt JSON apply would write, plus the `ip` command lines; no mutation, no root |
| `apply --to <gw> [--interface <dev>] --yes` | refuses without `--yes` (exit nonzero, no route change, no receipt); with it: snapshot → plan → receipt → add target → record actual applied row → delete conflicting rows still present |
| `verify --to <gw> [--probe <ip>]` | single best main-plane default points at the target AND a probe destination resolves through it via policy rules |
| `restore --receipt <path>` | deletes what the switch added (exact recorded row → target sweep → canonical fallback), re-asserts removed rows that are absent, consumes the receipt only on success |

15 unit tests pin the pure core (`plan.rs`, `main.rs`): row parsing (device
defaults, multipath first-nexthop, link-local `via`), target matching (gateway
AND interface), plan building (conflict removal, pre-existing target, noop),
canonical row forms per family, argv shapes, receipt JSON round-trip, every
restore branch, best-default selection (ties rejected, alternate tables
excluded), UTC formatter shape.

The netns contract (`tests/netns_contract.rs`, 1 test, 4 scenarios) drives the
real binary on the live kernel:

- **A — same-interface switch**: two gateways on `gsw0` (metric 100 vs 200);
  preview reports `target_preexisting: true`; apply without `--yes` is refused
  with routes and receipt untouched; with `--yes` the metric-0 canonical row
  wins, the conflict is deleted, the pre-existing target row survives; verify
  passes; restore returns the table to the exact pre-switch row set.
- **B — DHCP/VPN conflict, interface derived**: defaults via `gsw0` (metric
  100, the "DHCP" plane) and via `gsw1` (metric 50, the "VPN" plane).
  B1 switches to the VPN's own gateway **without `--interface`** — the egress
  interface is derived from the kernel (`ip route get`); the daemon-managed
  metric-50 row is kept untouched while the canonical row wins. B2 switches to
  a fresh gateway with no pre-existing row — every default goes, the canonical
  row is the only one left, and restore brings both planes back verbatim.
- **C — crash windows**: receipt written but nothing mutated (restore is a
  no-op that consumes the receipt); crashed after add before dels with no
  pre-existing target row (the sweep branch removes the addition whatever
  form the kernel recorded); same window with a pre-existing target row (the
  canonical fallback deletes exactly the canonical form and leaves the
  pre-existing row); crashed after the dels (restore rebuilds the pre-switch
  state from the recorded applied row). All four converge and consume the
  receipt.
- **D — IPv6**: two defaults on `gsw0` (metric 1024 vs 2048); the no-metric
  IPv6 add lands at the kernel's 1024 priority; the winner row, the kept
  target row, verify and the verbatim restore are all asserted against the
  captured pre-switch snapshot.

## Kernel facts pinned by this batch

- IPv4 `ip route replace default via <gw> dev <if>` (no metric) prints as
  `default via <gw> dev <if>` — metric 0 carries no token.
- IPv6 no-metric default lands at **metric 1024** and prints with the route
  preference: `default via <gw> dev <if> metric 1024 pref medium` (the
  canonical form in `plan.rs` matches; the D assertions pin the prefix so a
  future iproute2 suffix change fails a local test, not a silent mismatch).
- IPv6 default routes cannot share a metric: adding at 1024 when a 1024 row
  exists fails with `File exists`, and `replace` silently displaces the
  same-metric row. Apply therefore re-checks the post-add snapshot and only
  deletes conflicting rows still present ("already gone" path) — the
  displaced row is in the receipt's `removed` list either way, so restore
  re-asserts it.

## Gates

- `cargo test -p gateway-switcher --bin gateway-switcher`: 15 passed / 0 failed.
- `cargo test -p gateway-switcher --test netns_contract`: 1 passed / 0 failed
  (self-skips when sudo or namespace creation is unavailable; the log above
  is from a real run on kernel 7.0.0-44).
- `cargo clippy -p gateway-switcher --all-targets --all-features` and
  `cargo +nightly clippy ... -- -D warnings`: clean.
- `cargo +nightly fmt -p gateway-switcher -- --check`: clean.
- `cargo build --workspace` with the new member: green.
- Root `Cargo.lock` delta audited line-by-line: only the new
  `gateway-switcher` package entry and the corresponding dependency-side
  links; no unrelated pin moved.

## Named gaps

- No live DHCP daemon / RA source: daemon re-assertion is modeled, not
  observed from a real daemon; a real RA daemon may re-add its row after a
  v6 switch, which restore handles (absence-checked re-assert) but which has
  not been observed end-to-end.
- Policy-table interplay is covered only through `ip route get` (the probe
  face); switch operations themselves act on the main plane, and `verify`
  intentionally excludes alternate-table rows from "the winner".
- IPv6 same-key rewrite: when the target row pre-exists at exactly metric
  1024 (typical RA row), the add's `replace` rewrites it in place and drops
  `proto`/`pref` metadata (forwarding behavior unchanged). Documented in the
  tool README; not worked around.
- Tool is Linux-only (iproute2 + `rillane-net` platform support).
