'use strict';
/*
 * RIL-090 | MCP client interoperability acceptance driver (fixed-SDK real client)
 *
 * Fixed SDK: @modelcontextprotocol/sdk@1.32.2 (official, 2026-10-23 release).
 * Real client surface: official StdioClientTransport (subprocess + stdio
 * framing) + official Protocol (request/reply/cancellation management) +
 * official Client (high-level handshake path, used for the boundary demo).
 * No scenario depends on any model - the driver is a script, not an LLM.
 *
 * Note: the SDK release artifact is missing its root entry dist/esm/index.js
 * (true for the 1.20.0-1.32.2 tarballs), so deep-path requires are needed
 * (the ./* export map's require condition -> dist/cjs/*, resolvable with
 * the .js suffix):
 *   require('@modelcontextprotocol/sdk/client/stdio.js')
 *   require('@modelcontextprotocol/sdk/shared/protocol.js')
 *   require('@modelcontextprotocol/sdk/types.js')
 *
 * Run: npm install && node accept.cjs (or npm run accept)
 * Prerequisites: rillane-mcp / rillaned / rillanectl built (override paths
 * via RILLANE_MCP_BIN / RILLANE_DAEMON_BIN / RILLANE_CTL_BIN or
 * CARGO_TARGET_DIR). The daemon uses a temp dir + a dynamic free port and
 * never touches existing instances such as 9090. Exit code 0 = all
 * scenarios pass.
 */

const fs = require('node:fs');
const os = require('node:os');
const net = require('node:net');
const path = require('node:path');
const { spawn, execFileSync } = require('node:child_process');

const { StdioClientTransport } = require('@modelcontextprotocol/sdk/client/stdio.js');
const { Protocol } = require('@modelcontextprotocol/sdk/shared/protocol.js');
const { Client } = require('@modelcontextprotocol/sdk/client');
const {
  McpError,
  LATEST_PROTOCOL_VERSION,
  CallToolResultSchema,
  ListToolsResultSchema,
} = require('@modelcontextprotocol/sdk/types.js');
const { z } = require('zod');

const REPO = path.resolve(__dirname, '..', '..', '..');
const TARGET = process.env.CARGO_TARGET_DIR || path.join(REPO, 'target');
const MCP_BIN = process.env.RILLANE_MCP_BIN || path.join(TARGET, 'debug', 'rillane-mcp');
const DAEMON_BIN = process.env.RILLANE_DAEMON_BIN || path.join(TARGET, 'debug', 'rillaned');
const CTL_BIN = process.env.RILLANE_CTL_BIN || path.join(TARGET, 'debug', 'rillanectl');

// Frozen server contract (RIL-066: official modern-era revision 2026-07-28)
const SERVER_PROTOCOL = '2026-07-28';
const META_KEY = 'io.modelcontextprotocol/protocolVersion';
// The server places serverInfo under the discover reply's _meta (modern-era position)
const META_SERVER_INFO_KEY = 'io.modelcontextprotocol/serverInfo';
const TOKEN = 'accept-token';

for (const bin of [MCP_BIN, DAEMON_BIN, CTL_BIN]) {
  if (!fs.existsSync(bin)) {
    console.error(`missing binary: ${bin} (run cargo build first, or override with RILLANE_*_BIN)`);
    process.exit(2);
  }
}

/* ---------------- small helpers ---------------- */
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

/**
 * The official Protocol is an abstract base class (sole abstract method
 * assertRequestHandlerCapability; the released Client implements it with the
 * legacy capability surface). The frozen server is modern era 2026-07-28
 * (no initialize, no capability negotiation, per-request _meta version
 * declaration) - the client implements that abstract method as a no-op with
 * modern-era semantics: a pure client never receives server->client
 * requests, so no capability gate is needed. Scenario 6 proves that the
 * released Client.connect() legacy handshake (initialize@2025-11-25) is
 * rejected by the frozen server with -32601.
 */
class RilProtocol extends Protocol {
  assertRequestHandlerCapability() {}
}

/* ---------------- scenario scaffolding ---------------- */

function check(cond, msg) {
  if (!cond) throw new Error(msg);
}

function freePort() {
  return new Promise((resolve, reject) => {
    const s = net.createServer();
    s.once('error', reject);
    s.listen(0, '127.0.0.1', () => {
      const p = s.address().port;
      s.close(() => resolve(p));
    });
  });
}

function waitPort(port, ms) {
  const deadline = Date.now() + ms;
  return new Promise((resolve) => {
    (function tryOnce() {
      const s = net.connect(port, '127.0.0.1');
      s.once('connect', () => {
        s.destroy();
        resolve(true);
      });
      s.once('error', () => {
        s.destroy();
        if (Date.now() > deadline) resolve(false);
        else setTimeout(tryOnce, 100);
      });
    })();
  });
}

function withTimeout(p, ms, label) {
  return Promise.race([
    p,
    sleep(ms).then(() => {
      throw new Error(`timeout: ${label}`);
    }),
  ]);
}

function procExit(proc) {
  return new Promise((resolve) => proc.once('exit', (code, signal) => resolve({ code, signal })));
}

/** Request params with a version declaration (frozen contract: per-request _meta declares the protocol version) */
function meta(extra = {}) {
  return { _meta: { [META_KEY]: SERVER_PROTOCOL }, ...extra };
}

/** Arbitrary method request over the official Protocol (loose schema - shape assertions live in the driver) */
function req(protocol, method, params, options) {
  return protocol.request({ method, params }, z.any(), options);
}

function call(protocol, name, args = {}, options) {
  return req(protocol, 'tools/call', meta({ name, arguments: args }), options);
}

/** Expect an McpError to be thrown and return it */
async function expectMcpError(promise, label) {
  try {
    await promise;
  } catch (e) {
    return e;
  }
  throw new Error(`${label}: expected McpError but the call succeeded`);
}

/* ---------------- scenario scaffolding ---------------- */
const results = [];
async function scenario(name, run) {
  const t0 = Date.now();
  try {
    const note = (await run()) || '';
    results.push({ name, ok: true, ms: Date.now() - t0, note });
    console.log(`PASS  ${name}${note ? `  (${note})` : ''}`);
  } catch (e) {
    results.push({ name, ok: false, ms: Date.now() - t0, note: e.message });
    console.error(`FAIL  ${name}: ${e.message}`);
  }
}

/* ---------------- lifecycle ---------------- */
function daemonConfig(port, socksPort) {
  // The daemon requires at least one ingress (startup is refused without one;
  // only network.mode=tun/transparent is exempt) - an anonymous socks5 ingress
  // bound to a dynamic port serves purely as a startup placeholder, with no
  // traffic through it (it points at no egress).
  return `control:
  api_bind: 127.0.0.1:${port}
  uds_path: null
  admin_token: ${TOKEN}
telemetry:
  log_level: info
  enable_metrics: false
  enable_tracing: false
ingress:
  - name: accept-in
    type: socks5
    bind: 127.0.0.1:${socksPort}
egress:
  - name: direct-main
    type: direct
routing:
  default_node: direct-main
  groups:
    - name: auto
      strategy: latency
      members:
        - direct-main
  rules: []
udp:
  enabled: false
probe:
  targets:
    - kind: connect
      addr: 127.0.0.1:1
  limits:
    job_timeout_ms: 1500
    max_active: 2
`;
}

async function startDaemon(cfgPath, port) {
  const proc = spawn(DAEMON_BIN, [], {
    cwd: REPO,
    // RILLANE_MESH_ALLOW_PLAINTEXT=1: the documented development-environment
    // plaintext allowance gate (the mesh data plane demands mTLS by default;
    // the acceptance daemon only serves the control plane and has no mesh peer)
    env: { ...process.env, RILLANE_CONFIG: cfgPath, RILLANE_MESH_ALLOW_PLAINTEXT: '1' },
    stdio: 'ignore',
  });
  const ok = await Promise.race([waitPort(port, 8000), procExit(proc).then(() => false)]);
  if (!ok) {
    proc.kill('SIGKILL');
    throw new Error(`daemon did not listen on 127.0.0.1:${port} within 8s`);
  }
  return proc;
}

/** Official SDK real-client session (stdio subprocess + Protocol) */
async function openMcp({ scope = 'read', endpoint }) {
  const transport = new StdioClientTransport({
    command: MCP_BIN,
    args: ['--endpoint', endpoint, '--token', TOKEN, '--scope', scope, '--rate-limit', '0'],
    cwd: REPO,
    stderr: 'pipe',
  });
  const protocol = new RilProtocol();
  await protocol.connect(transport);
  return { transport, protocol };
}

function killMcp(session) {
  try {
    session.transport._process?.kill('SIGKILL');
  } catch {
    /* already gone */
  }
}

/* ---------------- main flow ---------------- */
(async () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'ril-accept-'));
  const daemonPort = await freePort();
  const socksPort = await freePort();
  const cfgPath = path.join(tmp, 'accept.yaml');
  fs.writeFileSync(cfgPath, daemonConfig(daemonPort, socksPort));
  const base = `http://127.0.0.1:${daemonPort}`;
  let daemon = await startDaemon(cfgPath, daemonPort);
  let daemonAlive = true;

  /* 1. server/discover (real SDK request; the probe surface is version-gate exempt) */
  await scenario('1 server/discover via the official SDK', async () => {
    const s = await openMcp({ endpoint: base });
    try {
      const res = await req(s.protocol, 'server/discover', {});
      check(Array.isArray(res.supportedVersions), 'supportedVersions present');
      check(
        res.supportedVersions.every((v) => v === SERVER_PROTOCOL),
        `supportedVersions is only ${SERVER_PROTOCOL} (got ${res.supportedVersions})`,
      );
      check(res.capabilities && typeof res.capabilities.tools === 'object', 'tools capability declared');
      // The server places serverInfo under _meta (modern-era position), not at the top level
      const info = res._meta?.[META_SERVER_INFO_KEY];
      check(info && typeof info.name === 'string', `serverInfo present under _meta[${META_SERVER_INFO_KEY}]`);
      return `supported=${res.supportedVersions.join(',')} server=${info?.name}`;
    } finally {
      await s.protocol.close().catch(() => {});
    }
  });

  /* 2. tools/list: 16 tools + single-page termination (pagination correctness) */
  await scenario('2 tools/list catalog and pagination termination', async () => {
    const s = await openMcp({ endpoint: base });
    try {
      const res = await req(s.protocol, 'tools/list', meta());
      check(Array.isArray(res.tools), 'tools present');
      check(res.tools.length === 16, `catalog has 16 tools (got ${res.tools.length})`);
      check(!('nextCursor' in res), 'no nextCursor -> client pagination loop terminates correctly (single page)');
      for (const t of res.tools) {
        check(typeof t.name === 'string' && t.name.length > 0, `tool name present: ${t.name}`);
        check(t.description && t.description.length > 0, `${t.name} description present`);
        check(t.inputSchema && typeof t.inputSchema === 'object', `${t.name} inputSchema present`);
        check(!('scope' in t), `${t.name} catalog must not leak the server-side scope internals`);
      }
      // Informational (recorded finding, non-blocking): the released official
      // ListToolsResultSchema only accepts inputSchema.type==="object" and
      // rejects probe_submit's legal JSON Schema oneOf union - a released
      // artifact shape from the same lineage as legacy
      // initialize/2025-11-25. A real client validating against that schema
      // would miss the tool, so the data.code/schema detail is recorded for
      // retrieval when the SDK moves to the modern era.
      const parse = ListToolsResultSchema.safeParse(res);
      if (parse.success) return '16 tools; official ListToolsResultSchema validation passed';
      const issue = parse.error.issues[0];
      return `16 tools; official ListToolsResultSchema rejected: path ${issue.path.join('.')} (${issue.message}) - probe_submit's oneOf inputSchema (legal JSON Schema) exceeds the released schema shape; legacy face, recorded as a boundary`;
    } finally {
      await s.protocol.close().catch(() => {});
    }
  });

  /* 3. Read-tool closed loop (read/write demo, read side) - four Read-tier tools against the live daemon */
  await scenario('3 read-tool closed loop runtime_stats/flow_list/routing_quality/config_audit', async () => {
    const s = await openMcp({ endpoint: base });
    try {
      for (const name of ['runtime_stats', 'flow_list', 'routing_quality', 'config_audit']) {
        const res = await call(s.protocol, name, {});
        check(res.isError === false, `${name} should succeed (isError=false)`);
        check(Array.isArray(res.content) && res.content.length > 0, `${name} content not empty`);
        check(res.structuredContent && typeof res.structuredContent === 'object', `${name} structuredContent envelope present`);
      }
      // Informational: the official CallToolResultSchema against this result shape
      const res = await call(s.protocol, 'runtime_stats', {});
      const parse = CallToolResultSchema.safeParse(res);
      return `all 4 tools pass; official CallToolResultSchema validation=${parse.success ? 'passed' : 'rejected(' + String(parse.error?.message).slice(0, 80) + ')'}`;
    } finally {
      await s.protocol.close().catch(() => {});
    }
  });

  /* 4. Permission refusal: read-only tier calls the write tool -> out-of-scope stable code; refusal does not enter the budget */
  await scenario('4 permission refusal (read-only tier x apply_config_change)', async () => {
    const s = await openMcp({ scope: 'read', endpoint: base });
    try {
      const err = await expectMcpError(
        call(s.protocol, 'apply_config_change', { proposal_id: 'x', approval_id: 'y' }),
        'read-only tier calling the write tool',
      );
      check(err instanceof McpError, `expected McpError (got ${err?.constructor?.name})`);
      check(err.code === -32001, `out-of-scope stable code -32001 (got ${err.code})`);
      check(
        err.data && typeof err.data.code === 'string' && err.data.code.length > 0,
        `data.code machine caliber present (got ${JSON.stringify(err.data)})`,
      );
      // The read-only surface is unaffected after the refusal (the refusal
      // does not enter the budget and does not consume quota)
      const after = await call(s.protocol, 'runtime_stats', {});
      check(after.isError === false, 'read-only tools work normally after the refusal');
      // Code-conflict note: the SDK's ErrorCode.RequestTimeout is also -32001 -
      // numerically identical, so data.code is the disambiguator (recorded as
      // a boundary, not a failure)
      return `code=${err.code} data.code=${err.data.code}; note the SDK ErrorCode.RequestTimeout is also -32001 (disambiguated via data.code)`;
    } finally {
      await s.protocol.close().catch(() => {});
    }
  });

  /* 5. Error surface: unknown name / missing name / version negotiation failure / legacy initialize */
  await scenario('5 error surface (unknown name/missing name/version negotiation/legacy initialize)', async () => {
    const s = await openMcp({ endpoint: base });
    try {
      const unknown = await expectMcpError(call(s.protocol, 'no_such_tool', {}), 'unknown name');
      check(unknown.code === -32602, `unknown name should be -32602 (got ${unknown.code})`);
      check(unknown.data?.code, `unknown name data.code present (got ${JSON.stringify(unknown.data)})`);

      const noName = await expectMcpError(
        s.protocol.request({ method: 'tools/call', params: meta() }, z.any()),
        'missing name',
      );
      check(noName.code === -32602 && noName.data?.code === 'mcp.input.required', `missing name should be -32602/mcp.input.required (got ${noName.code}/${noName.data?.code})`);

      const oldVersion = await expectMcpError(
        s.protocol.request(
          { method: 'tools/list', params: { _meta: { [META_KEY]: LATEST_PROTOCOL_VERSION } } },
          z.any(),
        ),
        'stale version declaration',
      );
      check(oldVersion.code === -32022, `stale version should be -32022 (got ${oldVersion.code})`);
      check(
        Array.isArray(oldVersion.data?.supported) && oldVersion.data.supported.includes(SERVER_PROTOCOL),
        `data.supported lets the client retry (got ${JSON.stringify(oldVersion.data)})`,
      );

      const legacy = await expectMcpError(
        s.protocol.request(
          {
            method: 'initialize',
            params: {
              protocolVersion: LATEST_PROTOCOL_VERSION,
              capabilities: {},
              clientInfo: { name: 'accept', version: '0.0.1' },
            },
          },
          z.any(),
        ),
        'legacy initialize',
      );
      check(legacy.code === -32601, `modern server does not know initialize, should be -32601 (got ${legacy.code})`);
      return `unknown=${unknown.code} noName=${noName.data?.code} oldVer=-32022(supported=${oldVersion.data?.supported}) initialize=-32601`;
    } finally {
      await s.protocol.close().catch(() => {});
    }
  });

  /* 6. Official high-level Client.connect() (released handshake path) - boundary demo */
  await scenario('6 official Client.connect() handshake path (informational)', async () => {
    const transport = new StdioClientTransport({
      command: MCP_BIN,
      args: ['--endpoint', base, '--token', TOKEN, '--scope', 'read', '--rate-limit', '0'],
      cwd: REPO,
      stderr: 'pipe',
    });
    const client = new Client({ name: 'sdk-official-client', version: '1.32.2' });
    const err = await expectMcpError(client.connect(transport), 'Client.connect');
    check(err instanceof McpError, `expected McpError (got ${err?.constructor?.name}: ${err?.message})`);
    check(err.code === -32601, `handshake failure code -32601 (got ${err.code})`);
    await transport.close().catch(() => {});
    return `released SDK high-level handshake (initialize@${LATEST_PROTOCOL_VERSION}) does not interop with the frozen modern face: ${String(err.message).slice(0, 60)}`;
  });

  /* 7. Cancellation, SDK-native path: AbortSignal (real in-flight request + cancel notification) */
  await scenario('7 cancellation via the SDK AbortSignal native path', async () => {
    // Hung endpoint: accepts connections but never replies -> the server
    // blocks inside the boundary executor (30s cap)
    const hungPort = await freePort();
    const hung = net.createServer(() => {});
    await new Promise((r) => hung.listen(hungPort, '127.0.0.1', r));
    try {
      const s = await openMcp({ endpoint: `http://127.0.0.1:${hungPort}` });
      try {
        const ac = new AbortController();
        const t0 = Date.now();
        const p = call(s.protocol, 'runtime_stats', {}, { signal: ac.signal });
        await sleep(120);
        ac.abort(new Error('user cancelled'));
        const err = await expectMcpError(p, 'AbortSignal cancellation');
        const ms = Date.now() - t0;
        check(err instanceof McpError, `expected McpError (got ${err?.constructor?.name})`);
        check(ms < 2000, `client should stop waiting within 2s (got ${ms}ms)`);
        return `wait rejected within ${ms}ms; the SDK sent notifications/cancelled (the single-threaded server later finishes the boundary call and writes the reply, which the client drops as an unowned reply - boundary recorded faithfully)`;
      } finally {
        killMcp(s); // the server is still blocked inside the boundary executor - SIGKILL to finish, no 30s wait
      }
    } finally {
      hung.close();
    }
  });

  /* 8. Cancellation, frozen-contract suppression face: cancellation registered first -> that request's reply is not written */
  await scenario('8 cancellation reply suppression (cancel registered first, official transport layer)', async () => {
    const transport = new StdioClientTransport({
      command: MCP_BIN,
      args: ['--endpoint', base, '--token', TOKEN, '--scope', 'read', '--rate-limit', '0'],
      cwd: REPO,
      stderr: 'pipe',
    });
    const seen = [];
    transport.onmessage = (m) => seen.push(m);
    transport.onclose = () => {};
    await transport.start();
    try {
      // Register the cancellation for id=77 first, then send the id=77
      // request (deterministic suppression sequence - the single-threaded
      // server processes in line order; with the cancellation arriving
      // first, the reply is not written after execution)
      await transport.send({
        jsonrpc: '2.0',
        method: 'notifications/cancelled',
        params: { requestId: 77, reason: 'user cancelled' },
      });
      await transport.send({
        jsonrpc: '2.0',
        id: 77,
        method: 'tools/call',
        params: meta({ name: 'runtime_stats', arguments: {} }),
      });
      await transport.send({
        jsonrpc: '2.0',
        id: 78,
        method: 'tools/call',
        params: meta({ name: 'runtime_stats', arguments: {} }),
      });
      await sleep(1500);
      check(!seen.some((m) => m.id === 77), 'the cancelled request gets no reply (id=77 silent)');
      const ctrl = seen.find((m) => m.id === 78);
      check(ctrl && ctrl.result, 'the control request replies normally (id=78)');
      return 'id=77 no reply; id=78 normal';
    } finally {
      await transport.close().catch(() => {});
    }
  });

  /* 9. Startup exit: EOF (stdin closed) -> clean exit code 0 */
  await scenario('9 startup exit (EOF -> exit code 0)', async () => {
    const s = await openMcp({ endpoint: base });
    const proc = s.transport._process;
    check(proc, 'subprocess handle present');
    const discover = await req(s.protocol, 'server/discover', {});
    check(discover.supportedVersions?.[0] === SERVER_PROTOCOL, 'session usable');
    const exit = procExit(proc);
    await s.protocol.close(); // official transport close() = stdin.end() -> EOF path
    const r = await withTimeout(exit, 5000, 'EOF exit');
    check(r.code === 0, `EOF should exit cleanly with code 0 (got code=${r.code} signal=${r.signal})`);
    return `code=${r.code}`;
  });

  /* 10. Disconnect recovery, daemon side: kill -> in-band stable error -> same session recovers after revival */
  await scenario('10 disconnect recovery (daemon side)', async () => {
    const s = await openMcp({ endpoint: base });
    try {
      const before = await call(s.protocol, 'runtime_stats', {});
      check(before.isError === false, 'read tools work before the disconnect');

      daemon.kill('SIGKILL');
      daemonAlive = false;
      await sleep(200);
      const down = await call(s.protocol, 'runtime_stats', {});
      check(down.isError === true, 'daemon loss should be an in-band isError (not a protocol crash)');
      check(
        down.structuredContent && typeof down.structuredContent === 'object',
        'failure envelope structuredContent present',
      );

      daemon = await startDaemon(cfgPath, daemonPort);
      daemonAlive = true;
      const after = await call(s.protocol, 'runtime_stats', {});
      check(after.isError === false, 'the same MCP session recovers after the daemon revives');
      return `disconnected isError=${down.isError} (stable-code envelope); after revival isError=${after.isError}`;
    } finally {
      await s.protocol.close().catch(() => {});
    }
  });

  /* 11. Disconnect recovery, server side: SIGKILL rillane-mcp -> new session recovers */
  await scenario('11 disconnect recovery (rillane-mcp process side)', async () => {
    const s = await openMcp({ endpoint: base });
    const proc = s.transport._process;
    const exit = procExit(proc);
    proc.kill('SIGKILL');
    const r = await withTimeout(exit, 5000, 'server process exit');
    check(r.signal === 'SIGKILL', `the server process should die by SIGKILL (got ${r.signal})`);
    const s2 = await openMcp({ endpoint: base });
    try {
      const res = await req(s2.protocol, 'server/discover', {});
      check(res.supportedVersions?.[0] === SERVER_PROTOCOL, 'the reopened session serves normally');
      return `old session exited(${r.signal}); new session discover recovers`;
    } finally {
      await s2.protocol.close().catch(() => {});
    }
  });

  /* 12. No model: daemon + CLI run normally with zero LLM (every scenario is already model-free) */
  await scenario('12 no model (zero LLM: daemon + rillanectl unaffected)', async () => {
    const out = execFileSync(CTL_BIN, ['--config', cfgPath, 'stats'], {
      encoding: 'utf8',
      timeout: 15000,
      cwd: REPO,
    });
    check(out.trim().length > 0, 'rillanectl stats should produce output');
    return `rillanectl stats emitted ${out.trim().split('\n').length} lines; zero models throughout`;
  });

  /* ---------------- summary ---------------- */
  if (daemonAlive) {
    daemon.kill('SIGTERM');
    await sleep(100);
    daemon.kill('SIGKILL');
  }
  fs.rmSync(tmp, { recursive: true, force: true });

  const failed = results.filter((r) => !r.ok);
  console.log('\n==== RIL-090 SDK interoperability acceptance summary ====');
  console.log(`scenarios ${results.length} | passed ${results.length - failed.length} | failed ${failed.length}`);
  const info = results.filter((r) => r.ok && r.note);
  if (info.length) {
    console.log('informational output:');
    for (const r of info) console.log(`  [${r.name}] ${r.note}`);
  }
  process.exit(failed.length ? 1 : 0);
})().catch((e) => {
  console.error('driver error:', e);
  process.exit(1);
});
