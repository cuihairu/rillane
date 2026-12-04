# rillane-mcp SDK interoperability acceptance (RIL-090)

Interoperability acceptance driver where a **real client** from the fixed
official SDK talks to the `apps/rillane-mcp` stdio adapter: official
`StdioClientTransport` (subprocess + stdio framing) + official `Protocol`
(request/reply/cancellation management), with zero models throughout (the
driver is a script, not an LLM).

- Fixed SDK: `@modelcontextprotocol/sdk@1.32.2` (official, 2026-10-23 release).
- Server contract: frozen modern era `2026-07-28` (RIL-066 - no initialize
  handshake, each request declares its version via
  `params._meta["io.modelcontextprotocol/protocolVersion"]`).
- Evidence and boundary findings: see [EVIDENCE.md](EVIDENCE.md).

## Run

```sh
# 1) Build the three binaries (point CARGO_TARGET_DIR at a private target if needed)
cargo build -p rillane-mcp -p rillaned -p rillanectl

# 2) Install the fixed dependency (node_modules is covered by .gitignore)
npm install

# 3) Run acceptance (12 scenarios; exit code 0 = all pass)
CARGO_TARGET_DIR=<your target> node accept.cjs   # or npm run accept
```

Requires Node >= 22 (verified on v24 at the dev seat). The daemon bootstraps
from a temp dir with a dynamic free port (including the
`RILLANE_MESH_ALLOW_PLAINTEXT=1` development plaintext gate - the acceptance
daemon only serves the control plane and has no mesh peer) and never touches
existing instances such as 9090.

Binary paths can be overridden with `RILLANE_MCP_BIN` / `RILLANE_DAEMON_BIN`
/ `RILLANE_CTL_BIN` (defaults resolve to `debug/` under `CARGO_TARGET_DIR`
or the repo-root `target/`).

## Scenarios (12)

| # | Scenario | Checkpoints |
|---|---|---|
| 1 | server/discover | Official SDK request against the probe surface; supportedVersions/capabilities/`_meta` serverInfo |
| 2 | tools/list | 16-tool catalog; no nextCursor -> pagination loop terminates correctly; catalog does not leak scope; official schema validation (informational) |
| 3 | Read-tool closed loop | runtime_stats/flow_list/routing_quality/config_audit all isError=false against the live daemon |
| 4 | Permission refusal | Read-only tier x apply_config_change -> -32001 + `data.code=mcp.scope.denied`; the refusal does not enter the budget |
| 5 | Error surface | Unknown name -32602; missing name -32602/mcp.input.required; stale version -32022 (supported retry hint); legacy initialize -32601 |
| 6 | Client.connect() (informational) | Exact code showing the released SDK's high-level legacy handshake does not interop with the frozen modern face |
| 7 | Cancellation - AbortSignal | SDK native cancellation path: in-flight request + notifications/cancelled |
| 8 | Cancellation - reply suppression | Cancel registered first -> that request's reply is not written (frozen contract); the control request replies normally |
| 9 | Startup exit | EOF (stdin closed) -> clean exit code 0 |
| 10 | Disconnect recovery - daemon side | kill -> in-band isError stable-code envelope; same MCP session recovers after revival |
| 11 | Disconnect recovery - server side | SIGKILL rillane-mcp -> new session recovers |
| 12 | No model | Daemon + `rillanectl stats` run normally with zero LLM |

## Known boundaries (as recorded)

- The released SDK root entry `dist/esm/index.js` is missing from the
  1.20.0-1.32.2 release artifacts (verified against the npm tarballs), so
  deep-path requires are needed (the `./*` export map's require condition
  -> `dist/cjs/*`, with the `.js` suffix).
- The official `Protocol` is an abstract base class
  (`assertRequestHandlerCapability`); the driver implements it as a no-op
  with modern-era semantics (a pure client has no server->client requests).