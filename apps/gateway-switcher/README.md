# gateway-switcher

Standalone default-gateway switch tool (RIL-158): list the host's default-route
candidates, preview a switch, apply it behind explicit authorization, verify
the target really wins, and restore the pre-switch state from a receipt —
covering same-interface switches, DHCP/VPN default conflicts, crashes at any
point after the receipt is written, and receipt replay.

No daemon, no rillane config, no proxy engine in the dependency tree: it reads
host routes through [`rillane-net`](../../crates/rillane-net) and touches the
kernel route table only through iproute2 `ip` (JSON output not required).
Linux only; `apply` and `restore` need root.

## Faces

| command | what it does |
| --- | --- |
| `candidates` | default routes for both families, best metric marked `*` |
| `preview --to <gw> [--interface <dev>]` | prints the change as JSON (the receipt apply would write) plus the `ip` commands; no mutation, no root |
| `apply --to <gw> [--interface <dev>] [--receipt <path>] --yes` | performs the switch; refuses without `--yes` |
| `verify --to <gw> [--interface <dev>] [--probe <ip>]` | best main-plane default is the target, and a probe destination resolves through it |
| `restore --receipt <path>` | converges the route table back to the pre-switch state; deletes the receipt only on success |

`--interface` may be omitted on `preview`/`apply`/`verify`: the egress
interface toward the gateway is asked from the kernel (`ip route get`).

## How a switch runs

1. Snapshot every default row (`ip route show table all exact default`,
   verbatim strings).
2. Build the plan: rows that conflict with the target (same family, different
   gateway/interface) must go; a pre-existing target row stays.
3. Write the receipt **before any mutation** — from this point on, a crash at
   any moment is recoverable.
4. Add the target row (`ip route replace default via <gw> dev <if>`, no
   metric — the kernel's default beats every hand-assigned metric, which is
   how the switch wins over DHCP/VPN rows without editing them).
5. Record the row as the kernel actually printed it (rewrite the receipt if
   the form differs from the predicted one).
6. Delete the conflicting rows.

The receipt records: target, whether the target row pre-existed, the verbatim
removed rows, the verbatim applied row, timestamp and host. Default location
`/run/gateway-switcher/receipt.json` (tmpfs — receipts only make sense for the
current boot).

Restore deletes what the switch added (exact applied row, or — if the process
died before recording it — every row pointing at the target, or the predicted
canonical form when a target row pre-existed), then re-asserts removed rows
that are absent (rows a daemon re-asserted on its own are left alone), and
consumes the receipt.

## Tests

Unit tests pin plan/restore decisions against verbatim row fixtures
(`src/plan.rs`, `src/main.rs`). The netns contract
(`tests/netns_contract.rs`) re-executes itself under `sudo unshare -n` and
drives the real binary through all four acceptance scenarios on a live kernel:
same-interface switch, DHCP/VPN conflict, the four crash windows, and IPv6.
It skips itself when sudo or namespace creation is unavailable.

```sh
cargo test -p gateway-switcher            # unit + netns contract
```
