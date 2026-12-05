# Policy and configuration

This layer compiles local configuration, subscriptions, and platform capabilities into explainable rules and generations. It chooses a path and reports rule origin, group, selected egress, failure policy, and evidence. Downstream modules own sockets, system route writes, and session execution.

| Module | Responsibility and scope |
|---|---|
| `rillane-config` | Strict field and reference validation, protocol capability catalog, presets, generations, and change proposals. Runtime and release evidence establish which accepted configuration shapes work. |
| `rillane-subscription` | Fetching, caching, conversion, source ownership, and refresh. The current source-scoped merge updates owned objects, reports missing entries as stale, and protects local and foreign objects. Reference-aware removal belongs to publication. |
| `rillane-routing` | Rule matching, group selection, scenarios, and quality decisions. Production and Explain share an evaluator with explicit conditional results and evidence gaps. |

## Sources and generations

Source snapshots record content digests, parser version, cache evidence, and ownership. Digests identify changes. Transport, authorization, and explicit pinning establish source trust. A namespaced node and rule catalog keeps stable identities independent of display names. Local policy owns listeners, DNS, rule precedence, administrative credentials, and permissions for system changes.

Publishing covers candidate validation and capability checks, resource preparation, applying or compensating for changes, generation publication, and draining old sessions. A failed candidate leaves the active generation in place. Ordinary refresh preserves existing sessions' egress, address mappings, and generation. A security revocation may terminate a session. Expose reconciliation results where host or system state is applied separately. [Configuration reference](../config.md)

<a id="subscription-compatibility"></a>
<a id="verified-gaps"></a>

## Clash/Mihomo compatibility

| Scope | Fidelity requirement |
|---|---|
| Nodes and providers | Preserve protocol, direction, transport, UDP capabilities, and credential references. Refresh updates owned objects. Reference-safe removal is a delivery target. |
| Groups | Preserve order, probe units, user choice, and failure behavior. Current fallback maps to `Fallback`. Unsupported relay combinations are rejected explicitly. |
| Rules | Preserve source and destination, ports, identity, rule order, and providers. Report unsupported critical semantics by name. |
| Local settings | Node-only and full-policy imports have explicit scope. Subscriptions cannot implicitly take over local listeners, system routes, plugins, or files. |

Check compatibility against the conversion matrix. Strict import rejects candidates that lose critical semantics, while permissive import reports losses. Mihomo's providers and groups inform the source boundary. Upstream support and Rillane availability have distinct evidence. [Subscriptions and gaps](../subscription.md) · [Conversion matrix](../subscription-support.md) · [Mihomo configuration](https://wiki.metacubex.one/en/config/) · [Mihomo conceptual diagram](/architecture/mihomo.svg)

<a id="ai-routing"></a>
<a id="route-plan-migration"></a>

## Rules, scenarios, and evidence

- Rule, global, and direct are selection modes. Region and AI domain presets supply rule inputs. DNS answering mode and DNS query egress are independent controls. Subscription rejection rules and locally enforced rules have different scope.
- RIL-153 delivered the AI domain preset through `rillanectl ai on/off`. The preset targets a selected node or group and uses available evidence such as DNS or parseable Host and SNI. Shared CDNs, unknown domains, and encrypted handshakes limit identification. Subscription conversion does not automatically merge the preset today.
- Web, game, and general traffic can use separate scenario policies in the same data plane. UDP carries both games and QUIC, so classification needs available application, domain, or device evidence. Missing identity follows an explicit default or reject policy and carries a reason. Legacy profiles remain configuration presets.
- `RouteDecision` preserves structured paths. `RoutePlan` pins generation, rule and source, scenario, failure rules, and capabilities. Planned egress and connected egress need different evidence. Quality samples carry type, source, time, sample count, and validity. A connection error rate does not measure game packet loss.
