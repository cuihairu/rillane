# RIL-155 standalone traffic analysis library acceptance (2026-12-05)

## What is delivered

`crates/rillane-traffic` — a std-only crate carrying the record, collection,
query, and redaction faces, moved verbatim out of `rillane-core` (git detected
the move as renames: trace.rs 94%, collector.rs 99%, query.rs 99%, redact.rs
100% similarity; the diff inside the moved files is exactly the import-line
adjustments and the relocated `EvidenceKind` definition, commit `04d0d03`):

| Face | Module | Content |
| --- | --- | --- |
| records | `rillane_traffic::trace` | `FlowTrace` / `TraceEvent` / `FlowId` / `AttemptId` / schema version + compatibility rule + `EvidenceKind` (moved here from the proxy outbound face) |
| collection | `rillane_traffic::collector` | `FlowCollector` with admission control (active cap / sampling / TTL sweep / per-flow event cap / drain & purge), disabled = total no-op |
| query | `rillane_traffic::query` | `FlowQueryService` id/list/events queries with explicit per-code absent answers (never seen / sampled out / evicted / expired / drained / tracing disabled) |
| redaction | `rillane_traffic::redact` | `sanitize_untrusted` + secret redaction helpers shared by record and query faces |

### REST/FFI event semantics frozen at old paths

`rillane-core` re-exports the four modules
(`pub use rillane_traffic::{collector, query, redact, trace};`) and re-exports
`EvidenceKind` through its old location (`rillane_core::outbound::EvidenceKind`,
which also feeds the crate-root re-export). Every existing consumer path
keeps compiling and keeps behaving: `apps/rillaned/src/control_plane.rs`
(`/flows` REST), `crates/rillane-ffi/src/lib.rs`, `rillane-runtime`,
`rillane-app`, `rillanectl` — zero edits required. The frozen FFI wire contract
test `ffi_query_faces_match_frozen_contract` (crates/rillane-ffi, 4/4 green)
is the semantic anchor.

Deliberately still in `rillane-core` (out of RIL-155 scope): `meter` /
`observer` (metrics faces), `trace_json` / `trace_svg` (presentation of the
records), `session_trace` (proxy-side instrumentation emitting the events),
and the reason-code vocabulary consts (`outbound.*`, `session.*` strings —
on the wire they are plain `&'static str`, so out-of-workspace readers need
no proxy tree).

## Dependency discipline (acceptance clause)

`rillane-traffic/Cargo.toml` has **no `[dependencies]` section at all** — the
dependency tree cannot contain the proxy runtime (`rillane-core` /
`rillane-runtime`), the protocol stack (`rillane-protocols`), or platform
takeover (`rillane-platform`). Verified via `cargo tree` both legs below.

## Acceptance: out-of-workspace project, published-form package, offline query

Published form = the `.crate` produced by `cargo package -p rillane-traffic`
(9 files, 95.3KiB; packaging runs a standalone verify build of the extracted
package, which would fail on any leaked workspace-internal path dependency).
The archive is unpacked verbatim under `vendor/` of a scratch project outside
the workspace; the scratch project depends on it by path and runs with
`cargo run --offline` (no registry, no network). The probe writes one record
(takeover → dial node-a fails observed → fallback dial node-b → egress
established → closed), then queries the same record back:

- egress: exactly one `Egress`-stage `outbound.established` event, on the
  fallback attempt (`AttemptId(1)`);
- fallback: two `outbound.dialed` events on distinct attempts, the second
  carrying the fallback detail;
- failure: one `outbound.open.timeout` event on the primary attempt with
  evidence kind `Observed` (never conflated);
- `FlowTrace::validate()` passes on the frozen record; list face reports
  `Closed` state + generation.

**Linux leg** (dev box, rustc stable): probe PASS
`egress=1 fallback_dials=2 failure=1 closed=true`; `cargo tree` =
`ril155-traffic-probe → rillane-traffic` and nothing else.

**Windows leg** (fleetd host `imac`, Windows 11 Pro, native rustc/cargo
1.99.1 MSVC via scoop): worktree at `04d0d03` — `cargo test -p rillane-traffic`
**29/29 green**; same published-form probe rebuilt and run offline — PASS
`egress=1 fallback_dials=2 failure=1 closed=true`; `cargo tree` = probe →
`rillane-traffic`, no transitive dependencies. Native PowerShell/cmd channel
throughout (scoop shim note: `scoop\apps\rust\current` junction is broken on
that host; the versioned path `scoop\apps\rust\1.99.1\bin` works).

## Local gate summary at commit 04d0d03

- `cargo build --workspace` green (12m34s under a loaded 14-core box);
- `cargo test -p rillane-traffic` 29/29;
- `cargo test -p rillane-core` 164 unit tests green; integration contracts
  `query_contract` 4/4, `contract_trace_face` 3/3, `flow_plan_contract` 5/5,
  `session_contract` 11/11; `collector_overhead` first run failed under load
  average 32 (14 cores, parallel sessions), 3/3 green on rerun — timing
  flake, not a regression of the move;
- `cargo test -p rillane-ffi --test contract_query_face` 4/4 (frozen wire
  contract); `cargo test -p rillane-app --test app_contract` 8/8;
- `cargo fmt --check` clean; `cargo clippy -p rillane-traffic
  -p rillane-core --all-targets -- -D warnings` clean;
- full `cargo test --workspace` result recorded in the todo RIL-155 line.

## Boundaries (honest)

- "Published form" here means the `cargo package` artifact unpacked and
  consumed offline — no registry publish, no git tag, no release was created
  (release gating stays with the user).
- The out-of-workspace probe uses wire-code literals (`outbound.established`
  etc.) because the code vocabulary consts stay in `rillane-core` for now;
  if RIL-156 (offline analyzer app) wants them importable, extracting a
  small code-vocabulary face into `rillane-traffic` is a follow-up candidate.
- Collection here is the in-process record face (`FlowCollector`); live
  event streaming/pcap faces belong to RIL-156, not this library.
