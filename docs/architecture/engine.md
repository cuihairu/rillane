# Proxy engine

The engine consumes validated configuration, platform ingress, and route plans. It establishes channels, executes sessions, and reports outcomes. It emits events for [traffic analysis](traffic.md), which owns queries and export.

| Module | Responsibility and scope |
|---|---|
| `rillane-core` | Flows, ingress and egress contracts, RoutePlan, session state, resource ownership, and authoritative business accounting. |
| `rillane-protocols` | Inbound and outbound factories, protocol adaptation, transport composition, authentication, and handshakes. Adapters declare their actual directions and datagram capabilities. |
| `rillane-runtime` | Composes DNS, TUN, transparent ingress, and protocols. Publishes configurations, executes plans, and handles budgets, cancellation, and draining. |
| DNS service | Resolution, caching, partitions, upstreams, bootstrap, and fake-IP mappings. Host networking owns system DNS state. |
| `rillane-mesh`, `rillane-plugins` | Managed paths and optional flow middleware. Standard subscription proxies and standalone tools can run without them. |
| `rillane-telemetry` | Runtime counters and metrics. The analysis layer owns per-flow records. |

## Ingress, sessions, and egress

- SOCKS5 and HTTP CONNECT authenticate and resolve the target into a pending session. An established egress permits the one-shot success reply. Cancellation, timeout, failure replies, and failed success writes release their resources.
- TUN supplies TCP or UDP through the userspace stack. Transparent sockets recover the original destination and platform ports supply process evidence. Datagram associations specify target binding, source validation, maximum length, expiry, and closure. Multiple targets can retain their own egress plans.
- `StreamOutbound` and `DatagramOutbound` establish one channel per attempt with a target, session and attempt IDs, generation, deadline, and cancellation. The executor follows the pinned `RoutePlan` for fallback. Established business traffic is never blindly replayed and an old session may need an application reconnect.
- `UnderlayDialer` defines bottom-layer dialing. Apply interface constraints and loop avoidance at socket creation. VLESS over WS over TLS runs TCP, TLS, WS, and protocol handshake in that order. QUIC and WireGuard can own native carrier resources and expose their actual stream or datagram capabilities.
- Pools distinguish one-use prewarmed resources, exclusive target-bound channels, and multiplexed sessions. Ownership is isolated by generation, node, credentials, and transport. TLS resumption is separate from channel reuse. Game and web traffic share bounded queues, session and dial budgets, and fair scheduling.

## DNS and accounting

Fake IP and redir-host are answering policies. Upstream resolver and query egress are separate choices. Avoid bootstrap and DNS socket loops, and retain fake-IP mappings for sessions pinned to older generations. Bounded sniffing reads supported Host or SNI metadata when available. Protocol, version, timeout, or encryption can limit evidence.

Count business bytes once at the equivalent business-channel boundary. Ingress and egress are attribution views of the same counts. Direction is client to target and the reverse. Count actual partial writes and count a zero-length UDP datagram as one datagram. Separate failed-attempt overhead from successful business traffic, and distinguish user traffic, probes, prewarming, and shared carrier overhead. Leave unmeasurable attribution unknown. [Accounting and performance validation](delivery.md)

## Protocol integration and replacement

Evaluate mature Rust libraries, stable FFI, or managed backends first. Record version, license, redistribution, platform coverage, maintenance, API, and integration evidence. Prefer adapting, contributing, or making a small patch before writing an implementation. Factories validate capabilities and keep library-specific types outside the policy contract. A replacement must demonstrate cancellation, partial I/O, UDP, bypass, resource release, and accounting. Static incompatibilities are named at assembly.

Track configuration, implementation backend, and direction separately. TUIC, AnyTLS, REALITY, Vision, XHTTP, and other tunnel combinations have separate catalog, runtime, and deployment checks. Prefer a default backend per protocol and isolate heavy dependencies. Hysteria2 TCP/UDP uses in-tree implementations today. TrustTunnel's certificate behavior differs between hand-written configuration and subscription import. [Protocol support](../PROTOCOLS.md) and [backend evidence](../protocol-backends.md) cover exact direction, version, and availability. [Managed Mesh](../mesh.md)
