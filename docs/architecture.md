# Rillane architecture

Rillane keeps embeddable libraries, a proxy engine, and standalone applications in one workspace. The engine handles ingress, policy, and forwarding. Gateway switching can run independently, and traffic can be analyzed offline on another machine.

**Current** describes facilities present in the repository. See [platform support](platform-support.md) for availability and device evidence. **Target** describes proposed library splits, applications, or contracts awaiting validation. [todo.md](https://github.com/cuihairu/rillane/blob/main/todo.md) tracks implementation and historical acceptance references.

| Module | Responsibility | Code ownership |
|---|---|---|
| [Host networking](architecture/host-network.md) | Interfaces, gateways, routes, capture, attribution, socket bypass, and recovery | `rillane-net` for Linux read-only queries, with takeover and changes in `rillane-platform` |
| [Policy and configuration](architecture/policy-config.md) | Source isolation, compilation, rules, groups, generations, and explanation | `rillane-config`, `rillane-subscription`, `rillane-routing` |
| [Proxy engine](architecture/engine.md) | Ingress, channel setup, sessions, protocols, DNS resolution, forwarding, and accounting | `rillane-core`, `rillane-runtime`, `rillane-protocols`, Mesh, and plugins |
| [Traffic analysis](architecture/traffic.md) | Packet, flow, and request analysis, events, statistics, queries, and replay | `rillane-traffic` for flow analysis, `rillane-core` and runtime for instrumentation |
| [Application control](architecture/control.md) | Product composition, authorization, REST, CLI, MCP, desktop and mobile hosts | `rillane-app`, `rillane-ffi`, `apps/`, `platforms/` |
| [Delivery and acceptance](architecture/delivery.md) | Library and app releases, six-platform validation, performance evidence, and sequence | Cargo packages, `contracts/`, platform scripts, and acceptance evidence |

## Products

| Application | Responsibility and scope | Status |
|---|---|---|
| `rillaned` | Composes proxying, policy, network capture, diagnostics, and control for CLI, GUI, or MCP clients | Current, with platform-specific acceptance |
| `apps/gateway-switcher` | Inspects and changes the host's default gateway, verifies the next hop, and restores its changes | Target, uses the host networking library directly |
| `apps/traffic-analyzer` | Analyzes packet captures, connection records, and live events. Filters, aggregates, correlates evidence, and exports results | Target, with standalone offline operation |

## Dependency direction

- Applications compose libraries. The gateway switcher excludes the proxy engine and protocols. The analyzer's offline path uses analysis, file handling, and presentation. Live host capture adds a platform adapter.
- The policy evaluator consumes normalized inputs and a configuration generation. Platform and execution components gather host evidence, change routes, and dial.
- The engine reports flows, policy decisions, attempts, and accounting to analysis. External producers can construct the analysis model. Slow consumers must not block forwarding.
- Linux, OpenWrt, Windows, macOS, Android, and iOS share core contracts. The host supplies privileges, application identity, and capture as available. Builds, behavioral contracts, and device runs have separate evidence.

[Configuration](config.md) · [CLI](cli.md) · [Feature matrix](feature-matrix.md) · [Acceptance evidence](acceptance-evidence/README.md)
