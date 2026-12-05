# Traffic analysis

Traffic analysis normalizes packet records, flow events, and correlatable request events for filtering, timelines, aggregation, replay, and export. `rillane-traffic` owns `FlowTrace`, `FlowCollector`, `FlowQueryService`, and `trace_json`. `rillane-core` re-exports existing paths and owns runtime instrumentation. The daemon provides `/trace/flows`, `/trace/flow`, `/trace/events`, and SVG. Legacy `/flows` and its `/connections` alias aggregate by ingress and egress. [CLI reference](../cli.md)

## Units of observation

| Unit | Answers | Evidence and scope |
|---|---|---|
| Packet | Which protocols and endpoints appeared, and where retransmits or anomalies were observed | Link or capture point, timestamp, direction, family, interface, and truncation. Offline pcap and pcapng are targets |
| Flow or association | Who connected, to what, for how long, with how many bytes, and where fallback or failure happened | TCP sessions, UDP associations, and identity and domain evidence. Rillane rules, generations, and dial attempts require corresponding engine events |
| HTTP request | Method, path, status, request timing, and visible content | HTTPS request content requires authorized interception for selected hosts. A connection can carry multiple requests |

Explain evaluates rules against a fixed generation and evidence. Trace records what happened. Probe is separately authorized active verification. Events carry flow and attempt IDs, sequence, monotonic and wall time, and stable reason codes. Keep plans, observations, inferences, and unknowns visible. Shared DNS and a single capture point cannot establish arbitrary process ownership. Call first downstream data HTTP TTFB only when request semantics are available. Show managed Mesh paths, traceroute, and actual proxy paths with their own evidence.

## Standalone analyzer

The target `apps/traffic-analyzer` supports three inputs.

1. **Offline.** Read versioned Rillane events or pcap and pcapng. Filter by time, application, address, domain, protocol, egress, and result. Aggregate failures and latency distributions. Export evidence provenance and report truncation, missing fields, and the observed time range.
2. **Live events.** Read from Rillane's diagnostic interface. Compare rule matches, planned and actual egress, attempts, and business bytes using evidence carried in the events.
3. **Live packet capture.** Select an interface and a platform capture provider. The analysis process can run independently of the privileged collector. Packet sources do not supply Rillane policy decisions.

First deliver recent connections, evidence timelines, filters, aggregates, and redacted export. Then add packet analysis and live subscriptions. Enable HTTP sessions separately with explicit scope and retention. Surge's recent records and saved HTTP Capture sessions provide workflow references. [Surge HTTP Capture](https://manual.nssurge.com/tools/http-capture.html) · [Surge HTTP processing](https://manual.nssurge.com/http/overview.html) · [Surge documented feature diagram](/architecture/surge.svg)

## Distributable library

`rillane-traffic` exposes independently constructible records, bounded collection, queries, redaction, and optional offline replay of the versioned flow JSON returned by REST and FFI through the `json` feature. The engine supplies events from `RoutePlan`, `AttemptRecord`, and live sessions. Replay uses owned reason codes and preserves event order, actual egress, attempts, and failed-attempt reasons. Reading records needs no system capture, DNS, proxy protocols, or privileges. The default build has no dependencies. Alias export preserves only the reason codes explicitly trusted by the caller. Packet capture adapters and live subscriptions remain application work.

Collect metadata by default and enable payload collection separately. Bound active flows, events per flow, capacity, sampling, TTL, and subscriptions. Distinguish loss, expiry, and truncation. Slow queries, file I/O, and exports must not block forwarding. Redact sensitive domain, process path, node, and address data in exports by default. Credentials stay out of diagnostics and metric labels. [Application control and authorization](control.md)
