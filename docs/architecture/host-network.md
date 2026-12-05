# Host networking

This module owns inspection, changes, and recovery of operating system networking. It takes interfaces, addresses, routes, and scope as input and returns observations, capability states, and receipts. Proxy rules, product authorization, and application-level DNS have separate owners.

| Capability | Responsibility and scope | Current |
|---|---|---|
| Interfaces and routes | Interfaces, address families, system routes, gateways, and effective next hops | `rillane-net` provides read-only Linux gateway discovery and effective routes. Takeover snapshots and transactions remain platform-specific |
| Network events | Changes in egress, interfaces, DNS, and connectivity | `NetworkEvents` and platform recovery wiring exist |
| Capture and attribution | Deliver IP packets or socket flows, recover the original destination, and look up ownership | `CapturePort` and `OwnerResolver` exist, with platform and privilege differences |
| Socket constraints | Apply binding, marks, or VPN bypass when opening a socket | `SocketBypass`, `net_mark`, and dialer integration exist |
| System changes | Scoped route, system DNS, capture, and firewall changes, conflict and recovery reporting | `RouteTransaction`, Linux and Windows implementations, and crash journaling exist |
| System firewall | Plan, apply, verify, and remove rule changes owned by the caller | Linux has transparent takeover rules and two backends. A general cross-platform interface is a target |

## Gateway queries and switching

System route lookup reports the address family, interface, next hop, and query conditions. Primary and secondary gateways can share an interface, so looking only at interface names can miss changes. The Linux takeover snapshot primarily records default interfaces and DNS, and `RouteManager::lookup_route` checks applied records. `rillane-net` queries the operating system for the effective route to a destination. [Policy](policy-config.md) explains Rillane's proxy egress decisions.

`apps/gateway-switcher` initially covers the local host's default gateway. It lists candidates, previews IPv4 and IPv6 effects, applies an authorized change, verifies reachability and next hop, and restores via receipt. Results are per address family and surface concurrent DHCP, VPN, or process changes. Native per-application next hops are a separate capability requiring device evidence on Windows and macOS. The app runs without proxy, subscriptions, Mesh, or protocol factories.

Persist change intent before writing system state, verify the resulting state, and check current state and ownership on recovery. The existing Linux crash wrapper executes before appending to the journal, so default gateway writes need a stronger crash boundary. RIL-029 and RIL-041 pin rule priority for idempotent apply and precise removal, with support for legacy records. Linux REDIRECT uses egress marking for loop avoidance. TPROXY follows its own capture path. OpenWrt uses a dedicated nft table alongside fw4. [Linux capture operations](../networking.md) · [OpenWrt policy evidence](../acceptance-evidence/ril-041-transparent-policy.md)

## Firewall abstraction

Current abstractions cover takeover and change ownership. Linux transparent ingress compiles takeover intent into iptables or nftables REDIRECT and TPROXY rules. OpenWrt uses a dedicated table alongside fw4. `SideEffectJournal` represents firewall rule ownership and inverse changes. Platform code performs execution. The repository has no cross-platform interface for managing general host firewall rules. The separate `PacketFilter` trait has a factory that rejects kernel filtering. The proxy REJECT policy acts on flows handled by the engine.

The target is an optional firewall capability in `rillane-net`. Each backend declares the match fields and actions it can provide. Start with capture, marking, redirection, preview, apply, verification, and exact rollback. A plan carries interface, address family, hook, and stable rule identity, with explicit priority, privilege, and ownership. Observe existing system and third-party rules and only change rules owned by the transaction. Validate general allow and drop, NAT, and application-specific rules per platform. Windows WFP and macOS PF are backend candidates.

Ordinary next-hop switching uses system routing. The analyzer reads evidence from its capture sources. The proxy engine requests firewall takeover explicitly when it needs traffic redirection.

## Platform adapter decisions

| Decision | Responsibility |
|---|---|
| D-PA-1 | Invert device ownership. Desktop can create TUN through a privileged service. Mobile hosts create the device and hand off input. |
| D-PA-2 | Use smoltcp for the userspace stack and verify performance and budgets with project workloads. |
| D-PA-3 | Provide a shared device interface for Linux TUN, Windows Wintun, and macOS utun. Maintain the existing ioctl and native Windows implementations as wired. A shared device library remains an integration direction. |
| D-PA-4 | Android VpnService owns TUN. Validate fd handoff and outbound protect separately. Public packetFlow is the iOS production target. The private fd integration remains scaffolding. |
| D-PA-5 | Verify macOS utun naming, routes and MTU, bounded helper, permissions, and exit recovery. |
| D-PA-6 | iOS RIL-094 requires a signable device and developer access. Simulator builds do not satisfy the gate. |

Model packets and sockets separately and keep native handles in adapters. Ownership evidence includes the connection key, process identity, and source, with reasons for PID and port reuse, missing privileges, or timeouts. Desktop local attribution and OpenWrt LAN device attribution have distinct acceptance criteria. Mobile uses evidence the host can supply. Capability states distinguish confirmed, missing privilege/driver/entitlement, unknown, and unsupported. [Platform support](../platform-support.md)

## Distributable library

`rillane-net` provides Linux `default_routes` and `lookup_route` through the installed iproute2 `ip` utility. Discovery keeps route candidates and next hops distinct. Lookup asks the kernel to resolve the destination in the calling process's network namespace without sending packets. A read-only consumer needs neither runtime nor engine configuration. Write operations and recovery are follow-up work. Move DNS resolution, streaming probes, and service management out of the platform library's public dependency path. Assign ownership for dialing interfaces and socket implementations before moving `core::net_mark` so dependencies stay one-way.

The adapter decisions draw from sing-box host-interface inversion and the separation of device and userspace stack in Rust TUN projects. Upstream benchmarks inform selection. Project evidence establishes delivery. [sing-box TUN](https://sing-box.sagernet.org/configuration/inbound/tun/) · [Apple Network Extension](https://developer.apple.com/documentation/networkextension) · [sing-box conceptual diagram](/architecture/sing-box.svg)
