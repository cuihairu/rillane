# Delivery and acceptance

Architecture pages own module responsibilities and acceptance criteria. [todo.md](https://github.com/cuihairu/rillane/blob/main/todo.md) tracks tasks, priorities, and historical acceptance references. Source and contract tests, builds, emulator runs, and device runs are distinct evidence. Public status and machine-readable ledgers must agree. [Platform support](../platform-support.md) · [Acceptance evidence](../acceptance-evidence/README.md)

<a id="migration"></a>

## Standalone delivery sequence

1. **Traffic analysis library and offline app.** Extract an independently constructible model from existing traces, collection, and queries. Replay a redacted record using packaged `rillane-traffic` outside the workspace, then identify actual egress, fallback, and failure. Compare the same fixture with CLI, REST, and FFI semantics. Add packet capture file and live inputs to `apps/traffic-analyzer` in stages.
2. **Host networking library and gateway app.** Start with Linux gateway discovery and actual IPv4 and IPv6 route lookup, including two gateways on one interface. Validate an external query against packaged `rillane-net`. Use `apps/gateway-switcher` to prove preview, apply, verification, conflict handling, and recovery. Expand platform coverage per capability.
3. **Integrate by use case.** Desktop, CLI, and read-only MCP consume the same queries. Expand packet-level analysis and HTTP capture when needed. Read-only diagnostics, offline analysis, and basic gateway switching can ship independently.

External consumers use the packaged public APIs. Package checks cover transitive dependencies, features, included files, and licenses without workspace path overrides or root patches. The current workspace rustls fork supports protocol backends. Foundation libraries must build from regular external consumers. Manage compatibility separately for commands, FFI, event formats, and Rust APIs with external consumers.

## Behavioral release gates

| Layer | Acceptance scope |
|---|---|
| Host networking | Dual-stack and same-interface next-hop changes, concurrent DHCP and VPN, journal failure and immediate crash, receipt-based recovery and precise rollback. Verify permissions, suspend, and network changes on devices separately. |
| Policy and configuration | Fidelity and loss reporting, source isolation, reference graph, retaining the active generation on failure, agreement between explanation and production evaluation. |
| Engine | Ingress success and failure replies, cancellation and half-closes, partial writes, zero-length and multi-target UDP, pool isolation, bypass, cleanup, and no replay after business exchange. |
| Traffic analysis | Flow ID and event order, bounded collection and backpressure, separation of plan and observed evidence, redaction and schema compatibility, packet loss or truncation, and missing evidence. |
| Applications | Client permissions and receipts, host revocation and error state, desktop and mobile accessibility, standalone packaging and dependency exclusions. |

Each of the six platforms has separate build, contract, and device evidence. OpenWrt tracks fw4 and nft coexistence, IPK installation, and resource checks separately. IPK packaging uses gzip-tar, with installation and upgrade covered by device evidence. Android validates VpnService, protect, revocation, and network change. iOS public packetFlow and signed device acceptance have separate gates. Windows and macOS native per-app next hops require a distinct check. [OpenWrt evidence](../acceptance-evidence/ril-041-openwrt-gateway.md) · [IPK evidence](../acceptance-evidence/ril-042-openwrt-ipk.md)

## Performance and documentation

Reconcile business bytes and ingress and egress attribution against the same workload. Report underlay and shared overhead separately. Game checks cover tail latency, loss evidence, and long-lived sessions. Web checks cover DNS, connection stages, throughput, and observable request timings. Parallel loads test fairness, queues, and memory. Upstream figures, builds, emulators, and individual tests support different claims. [Parallel workloads](../parallel-load.md) · [Diagnostics overhead](../diagnostics-overhead.md)

Public capability claims need source, test, or device evidence. The responsible module defines strict configuration, protocol backends and support, authorization, and export scope. Update both languages, navigation, documentation links, and evidence references with the corresponding module.
