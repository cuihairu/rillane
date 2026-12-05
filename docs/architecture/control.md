# Application control

Application control owns composition, authorization, product state, and presentation. The daemon owns runtime configuration and privileged changes. CLI, desktop UI, MCP, and mobile hosts share operations and versioned responses. They read the same sources for rules and traces.

## Applications and hosts

| Module | Responsibility and scope |
|---|---|
| `apps/rillaned` | Assembles the full engine, HTTP control plane, configuration generations, and host integration. Reads startup configuration from `RILLANE_CONFIG`. |
| `apps/rillanectl`, `rillane-app` | CLI, shared operations and responses, authorization, and page models. Distinguish unavailable, unknown, stale, empty, and failed results. |
| `apps/rillane-mcp` | Optional local stdio adapter with read-only scope by default. Uses the shared operations service for queries and authorized changes. |
| `rillane-ffi`, `platforms/` | Host lifecycle, packet input ownership, versioned diagnostics, and bounded local IPC. There is no default MCP service in the VPN extension and no phone inbound management port. |
| `apps/gateway-switcher` (target) | Local gateway candidates, lookup, preview, verification, and recovery. Runs independently, with privilege requested for writes. |
| `apps/traffic-analyzer` (target) | Records, live events, timelines, and aggregates. Offline operation does not start a daemon or alter host networking. |

Mobile diagnostics use authorized host IPC or redacted export. A desktop adapter can read these views. Raw export is a local operator action and is never uploaded automatically.

## Authorization and changes

The application service separates read-only diagnostics, active probes, proposals, and authorized application. Probes have explicit targets, deadlines, cancellation, and concurrency and usage budgets. Writes bind a server-owned proposal to a base generation and precise scope. Reconciliation and idempotent receipts establish success. Rollback checks version and ownership. CLI and GUI share the same boundary. MCP has no general host execution access.

Diagnostic bundle scope is explicit. CLI safe excludes subscription snapshots, full strips URL secrets from collected subscriptions, and raw preserves the original chosen scope. Shared analysis views apply their structured redaction contract independently. [CLI and diagnostic bundles](../cli.md) · [Installation, recovery, and diagnostic examples](../usage-bridge.md)

## Product interaction

Desktop navigation covers overview, nodes and subscriptions, rules and regions, network and DNS, connection analysis, and developer proxy. Selection mode, DNS answering mode, and DNS query egress are separate controls. Takeover status follows host permissions and receipts, and stale or absent statistics remain unknown. Streaming tests report service, region, egress, and observation time. Git HTTPS, SSH, and shell settings have separate scope. Preview snippets and obtain authorization before writing files.

`rillane-app::pages` currently provides desktop data projections. Android has a four-tab shell, flow details, and shared FFI queries. The host synchronizes revocation and network change state. [Platform support](../platform-support.md) establishes device and forwarding coverage. Pages must support keyboard or screen-reader access, text scaling, identifiable status, and explicit empty, permission, revoked, and failure states.

The [prototype gallery](/prototypes/v1/index.html) contains visual references. Its [manifest](/prototypes/v1/manifest.json) records dimensions, digests, and revisions, with [prompts alongside the assets](https://github.com/cuihairu/rillane/blob/main/docs/public/prototypes/v1/prompts.json). Use the [final brand assets](https://github.com/cuihairu/rillane/tree/main/docs/public/brand/v1/final) for production. Gallery states and values are illustrative.
