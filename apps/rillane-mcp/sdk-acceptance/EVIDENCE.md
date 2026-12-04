# RIL-090 acceptance evidence (fixed-SDK real-client interop)

- Seat: Linux 7.0.0 / Node `v24.21.0` / npm `11.19.0`; official SDK
  `@modelcontextprotocol/sdk@1.32.2` (2026-10-23 release) + zod `4.6.7`.
- Server binary: `rillane-mcp` (frozen modern era `2026-07-28`, RIL-066);
  control `rillaned` / `rillanectl` from a private target build.
- Run: `CARGO_TARGET_DIR=<private target> node accept.cjs`; exit code 0 =
  all 12 scenarios pass.

## Live run output (2026-11-23, single run, exit 0)

```
PASS  1 server/discover via the official SDK  (supported=2026-07-28 server=rillane)
PASS  2 tools/list catalog and pagination termination  (16 tools; official ListToolsResultSchema rejected: path tools.8.inputSchema.type (Invalid input: expected "object") - probe_submit's oneOf inputSchema (legal JSON Schema) exceeds the released schema shape; legacy face, recorded as a boundary)
PASS  3 read-tool closed loop runtime_stats/flow_list/routing_quality/config_audit  (all 4 tools pass; official CallToolResultSchema validation=passed)
PASS  4 permission refusal (read-only tier x apply_config_change)  (code=-32001 data.code=mcp.scope.denied; note the SDK ErrorCode.RequestTimeout is also -32001 (disambiguated via data.code))
PASS  5 error surface (unknown name/missing name/version negotiation/legacy initialize)  (unknown=-32602 noName=mcp.input.required oldVer=-32022(supported=2026-07-28) initialize=-32601)
PASS  6 official Client.connect() handshake path (informational)  (released SDK high-level handshake (initialize@2025-11-25) does not interop with the frozen modern face: MCP error -32601: method not found: initialize)
PASS  7 cancellation via the SDK AbortSignal native path  (wait rejected within 122ms; the SDK sent notifications/cancelled (the single-threaded server later finishes the boundary call and writes the reply, which the client drops as an unowned reply - boundary recorded faithfully))
PASS  8 cancellation reply suppression (cancel registered first, official transport layer)  (id=77 no reply; id=78 normal)
PASS  9 startup exit (EOF -> exit code 0)  (code=0)
PASS  10 disconnect recovery (daemon side)  (disconnected isError=true (stable-code envelope); after revival isError=false)
PASS  11 disconnect recovery (rillane-mcp process side)  (old session exited(SIGKILL); new session discover recovers)
PASS  12 no model (zero LLM: daemon + rillanectl unaffected)  (rillanectl stats emitted 9 lines; zero models throughout)

==== RIL-090 SDK interoperability acceptance summary ====
scenarios 12 | passed 12 | failed 0
informational output:
  [1 server/discover via the official SDK] supported=2026-07-28 server=rillane
  [2 tools/list catalog and pagination termination] 16 tools; official ListToolsResultSchema rejected: path tools.8.inputSchema.type (Invalid input: expected "object") - probe_submit's oneOf inputSchema (legal JSON Schema) exceeds the released schema shape; legacy face, recorded as a boundary
  [3 read-tool closed loop runtime_stats/flow_list/routing_quality/config_audit] all 4 tools pass; official CallToolResultSchema validation=passed
  [4 permission refusal (read-only tier x apply_config_change)] code=-32001 data.code=mcp.scope.denied; note the SDK ErrorCode.RequestTimeout is also -32001 (disambiguated via data.code)
  [5 error surface (unknown name/missing name/version negotiation/legacy initialize)] unknown=-32602 noName=mcp.input.required oldVer=-32022(supported=2026-07-28) initialize=-32601
  [6 official Client.connect() handshake path (informational)] released SDK high-level handshake (initialize@2025-11-25) does not interop with the frozen modern face: MCP error -32601: method not found: initialize
  [7 cancellation via the SDK AbortSignal native path] wait rejected within 122ms; the SDK sent notifications/cancelled (the single-threaded server later finishes the boundary call and writes the reply, which the client drops as an unowned reply - boundary recorded faithfully)
  [8 cancellation reply suppression (cancel registered first, official transport layer)] id=77 no reply; id=78 normal
  [9 startup exit (EOF -> exit code 0)] code=0
  [10 disconnect recovery (daemon side)] disconnected isError=true (stable-code envelope); after revival isError=false
  [11 disconnect recovery (rillane-mcp process side)] old session exited(SIGKILL); new session discover recovers
  [12 no model (zero LLM: daemon + rillanectl unaffected)] rillanectl stats emitted 9 lines; zero models throughout
```

## Reproduction

Four consecutive driver runs (first + 3 reruns) all gave
`scenarios 12 | passed 12 | failed 0` with exit code 0; only the
millisecond-level timing note (the scenario 7 cancellation latency) varied
run to run, with no conclusion drift. No leftover `rillaned` / `rillane-mcp`
processes remained.

## Boundary findings (recorded faithfully, non-blocking)

1. **Released SDK root entry missing**: the `@modelcontextprotocol/sdk`
   1.20.0-1.32.2 npm tarballs carry no `dist/esm/index.js` (verified with
   `tar -tzf` across 6 versions, all missing) - root import is unusable,
   deep-path requires are required.
2. **Legacy handshake does not interop**: the official `Client.connect()`
   sends `initialize@2025-11-25` + `notifications/initialized`; the frozen
   modern server rejects it with `-32601 method not found`.
   `LATEST_PROTOCOL_VERSION=2025-11-25` and the highest of
   `SUPPORTED_PROTOCOL_VERSIONS` is 2025-11-25 - the released SDK does not
   carry the 2026-07-28 revision yet.
3. **ListToolsResultSchema shape gap**: the official schema only accepts
   `inputSchema.type === "object"` and rejects `probe_submit`'s legal JSON
   Schema `oneOf` union (path `tools.8.inputSchema.type`).
   `CallToolResultSchema` validation of this `tools/call` result **passes**
   (resultType/content/structuredContent/isError shapes match).
4. **Code-value collision**: rillane's out-of-scope stable code `-32001`
   numerically equals the SDK-internal `ErrorCode.RequestTimeout = -32001`.
   A real client must disambiguate via `data.code` (`mcp.scope.denied`),
   not the numeric code alone.
5. **Single-threaded cancellation timing**: the server is single-threaded
   and processes lines in order; if the SDK cancellation arrives after the
   reply was written, the cancelled request's reply is still written out
   and the client drops it as an unowned reply; reply suppression only
   holds when the cancellation notification arrives first (scenario 8
   verifies the deterministic sequence over the official transport layer).