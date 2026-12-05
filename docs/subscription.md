# Subscriptions (current implementation)

Clash/Mihomo compatibility is **partial**. Fetch, conversion, caching, refresh, and source ownership are implemented. See [policy and configuration](architecture/policy-config.md#subscription-compatibility) and the [conversion matrix](subscription-support.md) for fidelity and remaining provider integration.

## Input and conversion

Inputs include Clash YAML, share-link lists/base64 and Rillane DSL. Converter/runtime validation in `crates/rillane-subscription` defines supported fields. Current ClashConfig requirements do not establish arbitrary provider-only support.

| Input | Mapping | Limit |
|---|---|---|
| proxies | egress | Parsed fields do not prove platform/protocol availability |
| proxy-groups | routing.groups | `fallback` converts faithfully (first healthy member in declaration order, RIL-012); `relay` is refused by name in both import modes (RIL-013 — no same-semantics config face); `load-balance` dispatches by the `strategy` sub-key (`consistent-hashing`/`round-robin`; `sticky-sessions` approximates with a named report entry) |
| rules | routing.rules | Process conditions convert but are reported as engine-degraded (TUN attribution); undeclared RULE-SET references are skipped with a name |
| url-test interval | Probe seconds | Read in seconds as of the RIL-092 fix; 0 and omission both default to 300 seconds |

Check the import report for unsupported or degraded rules and groups, along with unit conversions. See the [conversion matrix](subscription-support.md) for exact support.

## Fetch, cache and updates

Fetching supports timeouts, headers, proxies and conditional requests; caching uses TTL/LRU. Subscription already has SHA-256 change detection. A digest is not a signature or source authentication.

Source-scoped runtime merge updates owned objects in place, skips foreign names, and reports entries missing from a refresh as stale. It retains stale objects pending reference-safe withdrawal. Inspect effective configuration after refresh. See [sources and generations](architecture/policy-config.md) for publication and recovery.

## Commands and endpoints

```bash
rillanectl subscription --help
rillanectl import-clash --help
rillanectl export-clash --help
rillanectl import-rules --help
```

Import-rules converts geosite/chnroutes text into configuration fragments, not subscription RULE-SET runtime support. See [CLI](cli.md).

| Endpoint | Operation |
|---|---|
| GET /subscriptions | List/status |
| POST /subscriptions | Add |
| POST /subscriptions/refresh | Refresh all |
| POST /subscriptions/{name}/refresh | Refresh one |
| DELETE /subscriptions/{name} | Remove source |

See [configuration](config.md) for control.admin_token. Current ordinary reads and sensitive-read/write gates differ from v1 granular MCP scopes. Configuration files have no general watch or SIGHUP reload.

Credential URLs/headers, node secrets and raw runtime configuration must not be sent to models. Existing diagnose bundles do not automatically meet DiagnosticView redaction. See [Debug/MCP](architecture/control.md).
