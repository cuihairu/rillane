// clap's generated parse arms for the full subcommand tree allocate a large
// dev-profile stack frame; the codegen is not ours to reshape and the frame is
// benign for a short-lived CLI. The lint fires on the derive site itself and
// ignores item-level allows, so this is scoped at crate level. `unknown_lints`
// keeps older stable clippy (which predates the lint) from erroring on the
// allow itself under -D warnings.
#![allow(unknown_lints)]
#![allow(clippy::large_unopt_stack_frames)]

use std::{
    env, fs,
    path::{Path, PathBuf},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa,
    KeyPair, KeyUsagePurpose,
};
use reqwest::blocking::Client;
use rillane_app::client::BlockingApp;
use rillane_app::dev_snippets::{
    diff_preview, forbidden_ssh_lines, git_config_lines, plan_ssh_write, ssh_config_block,
    terminal_env_lines, DevShell, ProxyEndpoints,
};
use rillane_app::ops::{AppOperation, FlowEventsParams, FlowListFilter};
use rillane_config::{
    EgressConfig, EgressDescriptor, IngressConfig, IngressDescriptor, RillaneConfig,
};
use rillane_core::redact::{RedactionScope, Redactor};
use rillane_subscription::{ClashConverter, ClashExporter};
use serde::Deserialize;
use time::{Duration as TimeDuration, OffsetDateTime};

mod udp_probe;

#[derive(Parser)]
#[command(author, version, about = "Rillane console", propagate_version = true)]
struct Cli {
    #[arg(short, long, default_value = "config/rillane.yaml")]
    config: String,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Validate a configuration file
    Check,
    /// Print a configuration summary
    Show,
    /// View traffic statistics
    Stats {
        /// Full control-plane URL, e.g. http://127.0.0.1:9090/flows
        #[arg(long)]
        endpoint: Option<String>,
    },
    /// View live group quality (O-slo1: member sources / gate decision / current selection)
    Group {
        /// Full control-plane URL, e.g. http://127.0.0.1:9090/routing/stats
        #[arg(long)]
        endpoint: Option<String>,
    },
    /// View the link-switch ledger (O-link-obs2: last 100 chain switch events)
    Switches {
        /// Full control-plane URL, e.g. http://127.0.0.1:9090/mesh/switches
        #[arg(long)]
        endpoint: Option<String>,
    },
    /// Generate a scenario skeleton config (O-prof1: pick proxy|game|web to run)
    Profile {
        /// Scenario: proxy | game | web
        variant: String,
        /// Output file path (default: print to stdout)
        #[arg(long)]
        out: Option<String>,
    },
    /// TLS fingerprint shape preset table (O-tfp1: 4-dim shape_material export per preset)
    TlsFingerprint,
    /// Developer terminal and config snippets preview (RIL-147: terminal vars / Git / SSH snippets; by default only prints, does not modify the system)
    DevEnv {
        /// Terminal shell: bash | zsh | fish | powershell | cmd
        #[arg(long, default_value = "bash")]
        shell: String,
        /// HTTP proxy ingress host:port (usually the mixed ingress bind)
        #[arg(long)]
        http: String,
        /// SOCKS5 proxy ingress host:port (for SSH ProxyCommand)
        #[arg(long)]
        socks: String,
        /// Hosts that go through the proxy over SSH (comma-separated; default github.com,gitlab.com)
        #[arg(long)]
        ssh_hosts: Option<String>,
        /// Read-only preview of the ~/.ssh/config write diff
        #[arg(long, default_value_t = false)]
        ssh_diff: bool,
        /// Write the managed block to ~/.ssh/config (back up as .rillane-bak first; idempotent; forbidden-key audit guard)
        #[arg(long, default_value_t = false)]
        write_ssh: bool,
        /// Run git config --global (http.proxy/https.proxy keys, exact argv)
        #[arg(long, default_value_t = false)]
        apply_git: bool,
    },
    /// Batch-import geosite/chnroutes text rule sources (O-dns1: routing or DNS split rules)
    ImportRules {
        /// Rule source: file path or http(s) URL (v2fly plain list lines)
        source: String,
        /// routing face: group/egress name; dns face: domestic | trusted
        #[arg(long)]
        target: String,
        /// Target face: routing | dns (default routing)
        #[arg(long, default_value = "routing")]
        face: String,
        /// Rule name (default: source file name without extension)
        #[arg(long)]
        name: Option<String>,
        /// Output file path (default: print to stdout)
        #[arg(long)]
        out: Option<String>,
    },
    /// UDP ASSOCIATE integration probe (P0-5 §3.3: minimal RFC 1928 client)
    UdpProbe {
        /// SOCKS5 ingress address, e.g. 127.0.0.1:1080
        #[arg(long)]
        socks5: String,
        /// Target host (domain name or IP)
        #[arg(long)]
        host: String,
        /// Target port
        #[arg(long)]
        port: u16,
        /// Query payload hex (e.g. a DNS query)
        #[arg(long)]
        payload_hex: String,
        /// Reply wait timeout (supports s/ms/m units)
        #[arg(long, default_value = "3s")]
        timeout: String,
        /// SOCKS5 username (user/password method, METHOD 0x02)
        #[arg(long)]
        user: Option<String>,
        /// SOCKS5 password (paired with --user)
        #[arg(long)]
        pass: Option<String>,
    },
    /// View mesh nodes
    Nodes {
        #[arg(long)]
        endpoint: Option<String>,
    },
    /// Link management (multi-hop chains)
    Chain {
        #[arg(long)]
        endpoint: Option<String>,
        #[command(subcommand)]
        command: ChainCommand,
    },
    /// Egress connection pool (O-pool3: CLI access to the P1-5 §6.2 endpoint)
    Pool {
        #[arg(long)]
        endpoint: Option<String>,
        #[command(subcommand)]
        command: PoolCommand,
    },
    /// Convert a Clash YAML subscription to Rillane config (preview)
    ImportClash {
        /// Subscription URL or file path
        source: String,
        /// Output target file
        #[arg(short, long, default_value = "config/clash_import.yaml")]
        output: String,
    },
    /// Export Rillane config back to Clash YAML (preview, offline conversion)
    ExportClash {
        /// Rillane config file path
        source: String,
        /// Output target file
        #[arg(short, long, default_value = "config/clash_export.yaml")]
        output: String,
    },
    /// Subscription management (rillaned control plane)
    Subscription {
        #[arg(long)]
        endpoint: Option<String>,
        #[command(subcommand)]
        command: SubscriptionCommand,
    },
    /// System route management (network-route.md §4: apply/clear/status)
    Route {
        #[arg(long)]
        endpoint: Option<String>,
        #[command(subcommand)]
        command: RouteCommand,
    },
    /// Config transaction lifecycle (RIL-079: propose/preview/approve/apply/rollback/receipt audit --
    /// all through daemon endpoints; authorization and version checks have no local bypass)
    Config {
        /// Control-plane base URL, e.g. http://127.0.0.1:9090
        #[arg(long)]
        endpoint: Option<String>,
        #[command(subcommand)]
        command: ConfigCommand,
    },
    /// One-shot AI split-template switch (RIL-153: on merges in / off removes --
    /// full propose/approve/apply transaction chain, no bypass)
    Ai {
        /// Control-plane base URL, e.g. http://127.0.0.1:9090
        #[arg(long)]
        endpoint: Option<String>,
        #[command(subcommand)]
        command: AiCommand,
    },
    /// Real connection trace query (Trace CLI, RIL-060; frozen syntax:
    /// exit code 0=success / 1=usage or connection error / 2=explicit absence)
    Trace {
        /// Control-plane base URL, e.g. http://127.0.0.1:9090
        #[arg(long)]
        endpoint: Option<String>,
        #[command(subcommand)]
        command: TraceCommand,
    },
    /// Active probe jobs (Probe CLI, RIL-061; frozen syntax:
    /// exit code 0=success / 1=usage or connection error / 2=explicit absence.
    /// Explicit network side effects -- targets must be registered server-side)
    Probe {
        /// Control-plane base URL, e.g. http://127.0.0.1:9090
        #[arg(long)]
        endpoint: Option<String>,
        #[command(subcommand)]
        command: ProbeCommand,
    },
    /// Pure routing explanation (RIL-065: production evaluator + frozen snapshot -- no DNS/dial/OS lookups,
    /// zero side effects. Exit code 0=success / 1=usage or connection error)
    Explain {
        /// Control-plane base URL, e.g. http://127.0.0.1:9090
        #[arg(long)]
        endpoint: Option<String>,
        /// Target host (domain name or IP literal)
        host: String,
        /// Target port
        #[arg(long)]
        port: u16,
        /// Transport protocol literal: tcp | udp | quic
        #[arg(long)]
        proto: String,
        /// Ingress identifier (human-readable for diagnostics; not used in matching)
        #[arg(long)]
        ingress: Option<String>,
        /// Plan generation (replay anchor; default = unpinned, labeled honestly)
        #[arg(long)]
        generation: Option<String>,
        /// Domain source: unknown | user_provided | dns_observed | sniffed
        #[arg(long, default_value = "unknown")]
        domain_source: String,
        /// Process-name evidence (/proc/<pid>/comm basis; default = evidence missing)
        #[arg(long)]
        process_name: Option<String>,
        /// Executable-path evidence (default = evidence missing)
        #[arg(long)]
        process_path: Option<String>,
        /// Explicit annotations k=v (repeatable; production annotations replayed key by key)
        #[arg(long = "annotation")]
        annotations: Vec<String>,
        /// Output versioned JSON (schema_version=1 envelope verbatim)
        #[arg(long)]
        json: bool,
    },
    /// One-shot diagnostics collection (creates a diagnostics directory, selecting snapshots/logs/config by scope)
    Diagnose {
        /// Control-plane base URL, e.g. http://127.0.0.1:9090
        #[arg(long)]
        endpoint: Option<String>,
        /// Output directory (default rillane-diagnose-<epoch>)
        #[arg(long)]
        output: Option<String>,
        /// Bundle scope: safe (default -- no subscriptions/runtime config/full logs) / full
        /// (all snapshots, secrets still stripped) / raw (no redaction -- local manual inspection only;
        /// manifest marks it as strictly do-not-upload to AI)
        #[arg(long, default_value = "safe")]
        scope: String,
        /// Do not redact config (equivalent to --scope raw)
        #[arg(long)]
        no_redact: bool,
        /// Do not collect local snapshots (routes/DNS/interfaces etc.)
        #[arg(long)]
        no_local: bool,
    },
    /// Mesh data-plane mTLS certificate tool (generate CA/node certificates)
    Mtls {
        #[command(subcommand)]
        command: MtlsCommand,
    },
}

/// Trace CLI subcommands (RIL-060, frozen syntax -- text/versioned JSON dual form)
#[derive(Subcommand)]
enum TraceCommand {
    /// Paginated list of active/recent connections
    List {
        /// Filter by state: active|closed
        #[arg(long)]
        state: Option<String>,
        /// Filter by start/end semantics: stream|association
        #[arg(long)]
        origin: Option<String>,
        /// Filter by plan generation
        #[arg(long)]
        generation: Option<String>,
        #[arg(long, default_value_t = 0)]
        offset: usize,
        #[arg(long, default_value_t = 20)]
        limit: usize,
        /// Output versioned JSON (schema_version=1 envelope verbatim)
        #[arg(long)]
        json: bool,
    },
    /// Single-flow detail (full trace or explicit absence reply -- absence exits 2)
    Flow {
        /// Real flow ID (aggregate keys are not part of this surface)
        id: String,
        #[arg(long)]
        json: bool,
        /// Output an SVG path diagram (RIL-062; GET /trace/flow.svg -- same
        /// query snapshot as JSON; absence still exits 2)
        #[arg(long, conflicts_with = "json")]
        svg: bool,
    },
    /// Read events incrementally (up to limit entries starting at from_seq)
    Events {
        /// Real flow ID
        id: String,
        #[arg(long, default_value_t = 0)]
        from_seq: u64,
        #[arg(long, default_value_t = 200)]
        limit: usize,
        #[arg(long)]
        json: bool,
    },
    /// Interactive path inspection (RIL-063): single boundary read -- config-source attribution
    /// (generation + plan-plane events verbatim, no router reimplementation) + lane expansion
    /// (same classification as the path diagram)
    Inspect {
        /// Real flow ID (aggregate keys are not part of this surface)
        id: String,
        /// Output versioned JSON (schema_version=1 envelope verbatim)
        #[arg(long)]
        json: bool,
    },
}

/// Probe CLI subcommands (RIL-061, frozen syntax -- text/versioned JSON dual form).
/// id is parsed manually as String: clap argument errors would otherwise override the frozen absence code 2.
#[derive(Subcommand)]
enum ProbeCommand {
    /// Explicitly submit a probe job (target must be registered server-side in probe.targets)
    Submit {
        /// Target type: dns | connect | udp-echo
        #[arg(long)]
        kind: String,
        /// dns target domain (required when kind=dns)
        #[arg(long)]
        host: Option<String>,
        /// connect / udp-echo target address ip:port (required for the matching kind)
        #[arg(long)]
        addr: Option<String>,
        /// udp-echo payload byte count (default 64; server rejects over the limit)
        #[arg(long, default_value_t = 64)]
        payload_len: usize,
        /// Output versioned JSON (schema_version=1 envelope verbatim)
        #[arg(long)]
        json: bool,
    },
    /// Cancel a job (queued -> immediate terminal state; running -> cooperative cancel request)
    Cancel {
        /// Job ID (job_id returned by probe submit)
        id: String,
        #[arg(long)]
        json: bool,
    },
    /// Query a single job result (unknown ID -> explicit absence, exit code 2)
    Result {
        /// Job ID
        id: String,
        #[arg(long)]
        json: bool,
    },
    /// List jobs (limits and snapshot visible on one screen)
    List {
        #[arg(long)]
        json: bool,
    },
}

#[derive(Subcommand)]
enum MtlsCommand {
    /// Generate a new CA (self-signed)
    InitCa {
        /// Output directory
        #[arg(long)]
        out_dir: String,
        /// CA certificate CommonName
        #[arg(long, default_value = "rillane-mesh-ca")]
        common_name: String,
        /// Certificate validity (days)
        #[arg(long, default_value_t = 3650)]
        valid_days: i64,
    },
    /// Sign a node certificate with the CA (usable for both client and server)
    Issue {
        /// Node ID (used for the file name and certificate CN)
        #[arg(long)]
        node_id: String,
        /// server_name for rustls verification (default rillane; must be present in the SAN)
        #[arg(long, default_value = "rillane")]
        server_name: String,
        /// CA certificate PEM path (ca.cert.pem)
        #[arg(long)]
        ca_cert: String,
        /// CA private key PEM path (ca.key.pem)
        #[arg(long)]
        ca_key: String,
        /// Output directory
        #[arg(long)]
        out_dir: String,
        /// Certificate validity (days)
        #[arg(long, default_value_t = 365)]
        valid_days: i64,
    },
    /// Generate a new node certificate and atomically replace it (for rotation; new connections pick it up automatically)
    Rotate {
        /// Node ID (used for the file name and certificate CN)
        #[arg(long)]
        node_id: String,
        /// server_name for rustls verification (default rillane; must be present in the SAN)
        #[arg(long, default_value = "rillane")]
        server_name: String,
        /// CA certificate PEM path (ca.cert.pem)
        #[arg(long)]
        ca_cert: String,
        /// CA private key PEM path (ca.key.pem)
        #[arg(long)]
        ca_key: String,
        /// Output directory
        #[arg(long)]
        out_dir: String,
        /// Do not keep a backup of the old certificate (by default backed up as *.bak.<epoch>)
        #[arg(long)]
        no_backup: bool,
        /// Certificate validity (days)
        #[arg(long, default_value_t = 365)]
        valid_days: i64,
    },
    /// Generate a CA bundle (multiple CA cert PEMs concatenated)
    BundleCa {
        /// Input CA certificate PEM paths (repeatable): --ca-cert ca1.pem --ca-cert ca2.pem
        #[arg(long = "ca-cert")]
        ca_certs: Vec<String>,
        /// Output file path (e.g. ca.bundle.pem)
        #[arg(long)]
        out_path: String,
    },
    /// Generate a new CA and output an old+new dual-trust CA bundle (for the rotation window)
    RotateCa {
        /// Old CA certificate PEM path (ca.cert.pem)
        #[arg(long)]
        old_ca_cert: String,
        /// Output directory
        #[arg(long)]
        out_dir: String,
        /// New CA certificate CommonName
        #[arg(long, default_value = "rillane-mesh-ca-next")]
        common_name: String,
        /// New CA certificate validity (days)
        #[arg(long, default_value_t = 3650)]
        valid_days: i64,
    },
    /// Manage the revocation list file (by node_id/CN)
    Revoke {
        #[command(subcommand)]
        command: RevokeCommand,
    },
}

#[derive(Subcommand)]
enum RevokeCommand {
    /// List the revocation list (one node_id per line; ignore blank lines/#comments; comma-separated allowed)
    List {
        /// Revocation list file path (recommended with RILLANE_MESH_MTLS_REVOKED_NODES_FILE)
        #[arg(long)]
        file: String,
    },
    /// Add a node_id to the revocation list
    Add {
        /// Revocation list file path
        #[arg(long)]
        file: String,
        /// Node ID (certificate CN)
        #[arg(long)]
        node_id: String,
    },
    /// Remove a node_id from the revocation list
    Remove {
        /// Revocation list file path
        #[arg(long)]
        file: String,
        /// Node ID (certificate CN)
        #[arg(long)]
        node_id: String,
    },
    /// Query the effective revocation surface of a running node (GET control-plane /mtls/revoked; the "effective" observation of the distribute-apply-verify loop)
    Status {
        /// Control-plane base URL, e.g. http://127.0.0.1:9090 (default: read config.control.api_bind)
        #[arg(long)]
        endpoint: Option<String>,
    },
}

/// Egress connection pool subcommand (O-pool3)
#[derive(Subcommand)]
enum PoolCommand {
    /// Pool snapshot: enable flag / TLS resumption / reuse ratio / counter family / per-key idle
    Status,
}

#[derive(Subcommand)]
enum ChainCommand {
    /// Chain dry-run (preflight)
    DryRun {
        #[arg(long)]
        source: String,
        #[arg(long)]
        target: String,
    },
    /// Create a chain (or reuse one with the same session_id)
    Create {
        #[arg(long)]
        source: String,
        #[arg(long)]
        target: String,
        /// Optional: session ID (UUID); generated automatically if omitted
        #[arg(long)]
        session_id: Option<String>,
    },
    /// Get chain details
    Get { chain_id: String },
    /// Terminate a chain
    Terminate { chain_id: String },
    /// Get chain statistics
    Stats,
}

#[derive(Subcommand)]
enum SubscriptionCommand {
    /// List subscriptions
    List,
    /// Add a subscription
    Add {
        name: String,
        url: String,
        #[arg(long)]
        r#type: Option<String>,
        #[arg(long)]
        enabled: Option<bool>,
        #[arg(long)]
        refresh_interval: Option<u64>,
        #[arg(long)]
        timeout: Option<u64>,
        /// Custom request headers (repeatable): --header k=v
        #[arg(long = "header")]
        headers: Vec<String>,
        #[arg(long)]
        user_agent: Option<String>,
    },
    /// Remove a subscription
    Remove { name: String },
    /// Refresh a subscription (and try to merge it into runtime)
    Refresh {
        /// Refresh all when omitted
        name: Option<String>,
    },
}

#[derive(Subcommand)]
enum RouteCommand {
    /// Apply routing rules (idempotent replay of include targets in the config)
    Apply {
        /// Only print the planned ip commands, do not execute them
        #[arg(long)]
        dry_run: bool,
    },
    /// Clear all applied routing rules (reverse-order cleanup)
    Clear,
    /// View route application status (device state + applied step table)
    Status,
}

/// Config transaction subcommands (RIL-079): propose/preview/approve/apply/rollback/receipt audit.
/// Same gate as MCP -- all through daemon endpoints; the daemon fills in the base generation,
/// so the CLI cannot bypass authorization or version checks.
#[derive(Subcommand)]
enum ConfigCommand {
    /// View the live config surface snapshot (generation / digest / per-ledger counts)
    State {
        /// Control-plane base URL
        #[arg(long)]
        endpoint: Option<String>,
    },
    /// Register a forward proposal (patch is a JSON file; base filled in by the daemon)
    Propose {
        /// Control-plane base URL
        #[arg(long)]
        endpoint: Option<String>,
        /// Owner tag (e.g. cli:local; later steps must match it one by one)
        #[arg(long)]
        owner: String,
        /// Scope (comma-separated, e.g. routing,dns)
        #[arg(long)]
        scope: String,
        /// Patch JSON file path (RFC 7396 merge patch)
        #[arg(long)]
        patch_file: String,
        /// Proposal TTL (milliseconds)
        #[arg(long, default_value = "60000")]
        ttl_ms: u64,
    },
    /// Preview a patch (read-only: diff / diagnostics / affected categories / side-effect hints)
    Preview {
        /// Control-plane base URL
        #[arg(long)]
        endpoint: Option<String>,
        /// Patch JSON file path
        #[arg(long)]
        patch_file: String,
        /// Scope filter (comma-separated, optional)
        #[arg(long)]
        scope: Option<String>,
    },
    /// Explicitly approve a proposal (credential bound to the proposal digest -- changing the proposal after approval invalidates it)
    Approve {
        /// Control-plane base URL
        #[arg(long)]
        endpoint: Option<String>,
        /// Proposal ID (from Propose output)
        #[arg(long)]
        proposal_id: String,
        /// Owner tag (must match the proposal)
        #[arg(long)]
        owner: String,
        /// Authorized scope (comma-separated; default = full proposal scope)
        #[arg(long)]
        scope: Option<String>,
        /// Credential TTL (milliseconds)
        #[arg(long, default_value = "60000")]
        ttl_ms: u64,
    },
    /// Forward apply (idempotency key: retries must use the exact same key and identity)
    Apply {
        /// Control-plane base URL
        #[arg(long)]
        endpoint: Option<String>,
        /// Idempotency key (receipt addressing; retries must use the exact same key)
        #[arg(long)]
        idempotency_key: String,
        /// Proposal ID
        #[arg(long)]
        proposal_id: String,
        /// Credential ID (from Approve output)
        #[arg(long)]
        approval_id: String,
        /// Owner tag
        #[arg(long)]
        owner: String,
    },
    /// Roll back to the pre-apply generation of a given receipt (full rollback proposal -> approve -> execute chain;
    /// candidate identity and live baseline are filled in by the daemon -- the client cannot lie)
    Rollback {
        /// Control-plane base URL
        #[arg(long)]
        endpoint: Option<String>,
        /// Rollback's own idempotency key (retries must use the exact same key)
        #[arg(long)]
        idempotency_key: String,
        /// Idempotency key of the apply being rolled back (receipt addressing)
        #[arg(long)]
        target_key: String,
        /// Owner tag (must match the target receipt)
        #[arg(long)]
        owner: String,
        /// Rollback proposal / credential TTL (milliseconds)
        #[arg(long, default_value = "60000")]
        ttl_ms: u64,
        /// Drain deadline (epoch milliseconds, optional -- a plan is still produced)
        #[arg(long)]
        drain_deadline_ms: Option<u64>,
    },
    /// Receipt audit summary (receipt chain in descending seq + reconcile closure verdict)
    Receipts {
        /// Control-plane base URL
        #[arg(long)]
        endpoint: Option<String>,
    },
}

/// AI split-template switch subcommands (RIL-153): template rule names live in the `ai-` prefix namespace,
/// both on/off produce ordinary config transaction proposals (still via approve/apply); when the rule
/// surface is unchanged the daemon explicitly no-ops (no proposal, generation untouched).
#[derive(Subcommand)]
enum AiCommand {
    /// Merge in the AI split template: four `ai-` rules (openai/anthropic/gemini/other,
    /// domain-only) inserted after user rules and before generic region rules, all pointing to
    /// the group/egress given by `--proxy`; template already present with the same target = no-op
    On {
        /// Control-plane base URL
        #[arg(long)]
        endpoint: Option<String>,
        /// Split target: a declared group name or egress name
        #[arg(long)]
        proxy: String,
        /// Owner tag (shared by proposal/credential/apply)
        #[arg(long, default_value = "cli:ai")]
        owner: String,
        /// Proposal/credential TTL (milliseconds)
        #[arg(long, default_value = "60000")]
        ttl_ms: u64,
    },
    /// Remove the AI split template (by `ai-` prefix; user rules untouched; absent = no-op)
    Off {
        /// Control-plane base URL
        #[arg(long)]
        endpoint: Option<String>,
        /// Owner tag (shared by proposal/credential/apply)
        #[arg(long, default_value = "cli:ai")]
        owner: String,
        /// Proposal/credential TTL (milliseconds)
        #[arg(long, default_value = "60000")]
        ttl_ms: u64,
    },
}

/// Comma-separated scope labels -> list (blank entries dropped).
fn config_scope_list(raw: &str) -> Vec<String> {
    raw.split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect()
}

/// Read a patch JSON file (the client only parses JSON -- shape/validity verdicts happen
/// in the daemon's preview precheck at proposal time).
fn read_patch_file(path: &str) -> Result<serde_json::Value> {
    let raw = std::fs::read_to_string(path)
        .with_context(|| format!("failed to read patch file: {path}"))?;
    serde_json::from_str(&raw).with_context(|| format!("patch file is not valid JSON: {path}"))
}

/// Unified config transaction endpoint request (stable-code envelope errors surface as CLI errors).
#[allow(clippy::result_large_err)]
fn config_request(
    client: &Client,
    with_auth: &dyn Fn(reqwest::blocking::RequestBuilder) -> reqwest::blocking::RequestBuilder,
    base: &str,
    method: reqwest::Method,
    path: &str,
    body: Option<&serde_json::Value>,
) -> Result<serde_json::Value> {
    let url = format!("{base}{path}");
    let mut req = match method {
        reqwest::Method::POST => client.post(&url),
        reqwest::Method::GET => client.get(&url),
        _ => anyhow::bail!("unsupported method"),
    };
    if let Some(b) = body {
        req = req.json(b);
    }
    let resp = with_auth(req)
        .send()
        .with_context(|| format!("cannot reach {url}"))?;
    let status = resp.status();
    let v: serde_json::Value = resp
        .json()
        .context("failed to parse control-plane response")?;
    if !status.is_success() {
        let code = v["error"]["code"].as_str().unwrap_or("unknown");
        let msg = v["error"]["message"].as_str().unwrap_or("");
        anyhow::bail!("Control plane rejected: {status} [{code}] {msg}");
    }
    Ok(v)
}

fn render_config_preview(v: &serde_json::Value) {
    println!("applicable: {}", v["applicable"].as_bool().unwrap_or(false));
    for d in v["diagnostics"].as_array().unwrap_or(&vec![]) {
        println!(
            "diagnostic: [{}] {}",
            d["code"].as_str().unwrap_or("-"),
            d["message"].as_str().unwrap_or("")
        );
    }
    let empty = Vec::new();
    let diff = v["diff"].as_array().unwrap_or(&empty);
    println!("diff entries: {}", diff.len());
    for d in diff {
        println!(
            "  {} {} | {} -> {}",
            d["op"].as_str().unwrap_or("-"),
            d["path"].as_str().unwrap_or("-"),
            d["before"],
            d["after"]
        );
    }
    for a in v["affected"].as_array().unwrap_or(&vec![]) {
        println!(
            "affected: {} ({})",
            a["category"].as_str().unwrap_or("-"),
            a["note"].as_str().unwrap_or("")
        );
    }
    for s in v["side_effects"].as_array().unwrap_or(&vec![]) {
        println!(
            "side effect: {} {} ({})",
            s["kind"].as_str().unwrap_or("-"),
            s["path"].as_str().unwrap_or("-"),
            s["note"].as_str().unwrap_or("")
        );
    }
    let viol = v["scope_violations"].as_array().unwrap_or(&empty);
    if !viol.is_empty() {
        println!("out-of-scope paths (reported only): {}", viol.len());
        for p in viol {
            println!("  {}", p.as_str().unwrap_or("-"));
        }
    }
}

fn render_config_receipt(r: &serde_json::Value) {
    println!(
        "  #{} {} | {} | {} | generation {} | os_applied {}",
        r["seq"],
        r["idempotency_key"].as_str().unwrap_or("-"),
        r["status"].as_str().unwrap_or("-"),
        r["owner"].as_str().unwrap_or("-"),
        r["generation"].as_str().unwrap_or("-"),
        r["os_applied"].as_bool().unwrap_or(false)
    );
    if let Some(reason) = r["failure_reason"].as_str() {
        println!("    failure reason: {reason}");
    }
}

fn render_config_apply_outcome(v: &serde_json::Value) {
    println!(
        "phase: {} ({})",
        v["phase"].as_str().unwrap_or("-"),
        if v["phase"] == "replayed" {
            "idempotent retry got the receipt -- not executed again"
        } else {
            "executed this time"
        }
    );
    let r = &v["receipt"];
    println!("receipt:");
    render_config_receipt(r);
}

fn render_config_rollback(v: &serde_json::Value) {
    println!("receipt:");
    render_config_receipt(&v["receipt"]);
    let drain = &v["drain"];
    if drain.is_object() {
        println!(
            "drain plan: retire {} -> readmit {} | deadline {}",
            drain["retired_generation"].as_str().unwrap_or("-"),
            drain["readmitted_generation"].as_str().unwrap_or("-"),
            drain["deadline_ms"]
        );
        println!("  note: {}", drain["note"].as_str().unwrap_or("-"));
    }
    let connections = &v["connections"];
    if connections.is_object() {
        println!(
            "connection truth: existing sessions pinned to {} (not migrated)",
            connections["pinned_generation"].as_str().unwrap_or("-")
        );
        println!("  {}", connections["statement"].as_str().unwrap_or("-"));
    }
}

fn render_config_receipts(v: &serde_json::Value) {
    println!(
        "live generation: {}",
        v["live_generation"].as_str().unwrap_or("-")
    );
    let rc = &v["reconcile"];
    println!(
        "reconcile: agrees={} | applied={} | failed={} | chain tail {:?}",
        rc["agrees"].as_bool().unwrap_or(false),
        rc["applied_count"],
        rc["failed_count"],
        rc["last_applied_generation"].as_str()
    );
    let empty = Vec::new();
    let receipts = v["receipts"].as_array().unwrap_or(&empty);
    if receipts.is_empty() {
        println!("receipt chain: empty");
    } else {
        println!("receipt chain (descending seq):");
        for r in receipts {
            render_config_receipt(r);
        }
    }
}

/// Config transaction subcommand dispatch (all through daemon endpoints -- the CLI only assembles requests).
fn run_config_command(
    client: &Client,
    with_auth: &dyn Fn(reqwest::blocking::RequestBuilder) -> reqwest::blocking::RequestBuilder,
    base: &str,
    command: &ConfigCommand,
) -> Result<()> {
    match command {
        ConfigCommand::State { .. } => {
            let v = config_request(
                client,
                with_auth,
                base,
                reqwest::Method::GET,
                "/config/state",
                None,
            )?;
            println!(
                "live generation: {}",
                v["live_generation"].as_str().unwrap_or("-")
            );
            println!("live digest: {}", v["live_hash"].as_str().unwrap_or("-"));
            println!(
                "proposals {} | credentials {} | receipts {} | history {}",
                v["proposals"], v["approvals"], v["receipts"], v["history"]
            );
        }
        ConfigCommand::Propose {
            owner,
            scope,
            patch_file,
            ttl_ms,
            ..
        } => {
            let patch = read_patch_file(patch_file)?;
            let body = serde_json::json!({
                "owner": owner,
                "scope": config_scope_list(scope),
                "patch": patch,
                "ttl_ms": ttl_ms,
            });
            let v = config_request(
                client,
                with_auth,
                base,
                reqwest::Method::POST,
                "/config/proposals",
                Some(&body),
            )?;
            println!("proposal registered:");
            println!("  proposal_id: {}", v["id"].as_str().unwrap_or("-"));
            println!(
                "  base_generation: {}",
                v["base_generation"].as_str().unwrap_or("-")
            );
            println!(
                "  scope: {}",
                v["scope"]
                    .as_array()
                    .map(|a| {
                        a.iter()
                            .filter_map(|s| s.as_str())
                            .collect::<Vec<_>>()
                            .join(",")
                    })
                    .unwrap_or_default()
            );
            println!("  expires_ms: {}", v["expires_ms"]);
        }
        ConfigCommand::Preview {
            patch_file, scope, ..
        } => {
            let patch = read_patch_file(patch_file)?;
            let mut body = serde_json::json!({ "patch": patch });
            if let Some(s) = scope {
                body["scope"] = serde_json::json!(config_scope_list(s));
            }
            let v = config_request(
                client,
                with_auth,
                base,
                reqwest::Method::POST,
                "/config/preview",
                Some(&body),
            )?;
            render_config_preview(&v);
        }
        ConfigCommand::Approve {
            proposal_id,
            owner,
            scope,
            ttl_ms,
            ..
        } => {
            let mut body = serde_json::json!({
                "proposal_id": proposal_id,
                "owner": owner,
                "ttl_ms": ttl_ms,
            });
            if let Some(s) = scope {
                body["scope"] = serde_json::json!(config_scope_list(s));
            }
            let v = config_request(
                client,
                with_auth,
                base,
                reqwest::Method::POST,
                "/config/approve",
                Some(&body),
            )?;
            println!("credential issued:");
            println!(
                "  approval_id: {}",
                v["approval_id"].as_str().unwrap_or("-")
            );
            println!(
                "  proposal_digest: {}",
                v["proposal_digest"].as_str().unwrap_or("-")
            );
            println!(
                "  scope: {}",
                v["scope"]
                    .as_array()
                    .map(|a| {
                        a.iter()
                            .filter_map(|s| s.as_str())
                            .collect::<Vec<_>>()
                            .join(",")
                    })
                    .unwrap_or_default()
            );
            println!("  expires_ms: {}", v["expires_ms"]);
        }
        ConfigCommand::Apply {
            idempotency_key,
            proposal_id,
            approval_id,
            owner,
            ..
        } => {
            let body = serde_json::json!({
                "idempotency_key": idempotency_key,
                "proposal_id": proposal_id,
                "approval_id": approval_id,
                "owner": owner,
            });
            let v = config_request(
                client,
                with_auth,
                base,
                reqwest::Method::POST,
                "/config/apply",
                Some(&body),
            )?;
            render_config_apply_outcome(&v);
        }
        ConfigCommand::Rollback {
            idempotency_key,
            target_key,
            owner,
            ttl_ms,
            drain_deadline_ms,
            ..
        } => {
            // Full chain: rollback proposal -> approval -> execution (same daemon endpoints --
            // the credential is still a real one-time redemption signed by the daemon's authorization authority)
            let body =
                serde_json::json!({ "owner": owner, "target_key": target_key, "ttl_ms": ttl_ms });
            let proposal = config_request(
                client,
                with_auth,
                base,
                reqwest::Method::POST,
                "/config/rollback-proposal",
                Some(&body),
            )?;
            let proposal_id = proposal["id"]
                .as_str()
                .context("rollback proposal response missing id")?
                .to_string();
            let approve_body = serde_json::json!({
                "proposal_id": proposal_id,
                "owner": owner,
                "ttl_ms": ttl_ms,
            });
            let approval = config_request(
                client,
                with_auth,
                base,
                reqwest::Method::POST,
                "/config/approve",
                Some(&approve_body),
            )?;
            let approval_id = approval["approval_id"]
                .as_str()
                .context("credential response missing approval_id")?
                .to_string();
            let mut rollback_body = serde_json::json!({
                "idempotency_key": idempotency_key,
                "target_key": target_key,
                "proposal_id": proposal_id,
                "approval_id": approval_id,
                "owner": owner,
            });
            if let Some(d) = drain_deadline_ms {
                rollback_body["drain_deadline_ms"] = serde_json::json!(d);
            }
            let v = config_request(
                client,
                with_auth,
                base,
                reqwest::Method::POST,
                "/config/rollback",
                Some(&rollback_body),
            )?;
            render_config_rollback(&v);
        }
        ConfigCommand::Receipts { .. } => {
            let v = config_request(
                client,
                with_auth,
                base,
                reqwest::Method::GET,
                "/config/receipts",
                None,
            )?;
            render_config_receipts(&v);
        }
    }
    Ok(())
}

/// AI split-template switch full chain (RIL-153): template proposal (POST/DELETE /routing/ai)
/// -> approval -> apply -- all through the same daemon endpoints; the credential is a real one-time
/// redemption signed by the daemon's authorization authority; when the rule surface is unchanged the
/// daemon explicitly no-ops (no proposal, generation untouched).
/// The apply idempotency key is `ai:{proposal_id}` (retries of the same proposal use the exact same key, replay-safe).
fn run_ai_command(
    client: &Client,
    with_auth: &dyn Fn(reqwest::blocking::RequestBuilder) -> reqwest::blocking::RequestBuilder,
    base: &str,
    command: &AiCommand,
) -> Result<()> {
    let (method, owner, ttl_ms, body) = match command {
        AiCommand::On {
            proxy,
            owner,
            ttl_ms,
            ..
        } => (
            reqwest::Method::POST,
            owner.clone(),
            *ttl_ms,
            serde_json::json!({ "owner": owner, "target": proxy, "ttl_ms": ttl_ms }),
        ),
        AiCommand::Off { owner, ttl_ms, .. } => (
            reqwest::Method::DELETE,
            owner.clone(),
            *ttl_ms,
            serde_json::json!({ "owner": owner, "ttl_ms": ttl_ms }),
        ),
    };
    let v = config_request(client, with_auth, base, method, "/routing/ai", Some(&body))?;
    let rules = v["rules"]
        .as_array()
        .map(|a| {
            a.iter()
                .filter_map(|r| r.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        })
        .unwrap_or_default();
    let (removed, added) = (&v["removed"], &v["added"]);
    let proposal = &v["proposal"];
    if proposal.is_null() {
        println!("AI split template unchanged (no-op: rule surface identical, no proposal registered, generation untouched):");
        println!("  rules present: {rules}");
        println!("  removed: {removed} | added: {added}");
        return Ok(());
    }
    let proposal_id = proposal["id"]
        .as_str()
        .context("proposal response missing id")?
        .to_string();
    println!("proposal registered:");
    println!("  proposal_id: {proposal_id}");
    println!("  rules present: {rules}");
    println!("  removed: {removed} | added: {added}");
    let approve_body = serde_json::json!({
        "proposal_id": proposal_id,
        "owner": owner,
        "ttl_ms": ttl_ms,
    });
    let approval = config_request(
        client,
        with_auth,
        base,
        reqwest::Method::POST,
        "/config/approve",
        Some(&approve_body),
    )?;
    let approval_id = approval["approval_id"]
        .as_str()
        .context("credential response missing approval_id")?
        .to_string();
    let apply_body = serde_json::json!({
        "idempotency_key": format!("ai:{proposal_id}"),
        "proposal_id": proposal_id,
        "approval_id": approval_id,
        "owner": owner,
    });
    let outcome = config_request(
        client,
        with_auth,
        base,
        reqwest::Method::POST,
        "/config/apply",
        Some(&apply_body),
    )?;
    render_config_apply_outcome(&outcome);
    Ok(())
}

fn main() -> Result<()> {
    // Frozen syntax (RIL-060/061 help self-description): 1=usage or connection error / 2=explicit absence.
    // clap gives argument usage errors exit code 2 by default, which would override the absence code 2
    // (that code belongs only to explicit absence answered by the daemon; manual id parsing already
    // isolated a similar issue) -- here usage errors are converged to 1. help/version remain 0.
    let cli = match Cli::try_parse() {
        Ok(cli) => cli,
        Err(e) => {
            let usage_error = !matches!(
                e.kind(),
                clap::error::ErrorKind::DisplayHelp | clap::error::ErrorKind::DisplayVersion
            );
            let _ = e.print();
            std::process::exit(if usage_error { 1 } else { 0 });
        }
    };
    match cli.command {
        Command::Check => {
            RillaneConfig::load_from_path(&cli.config)?;
            println!("config valid");
        }
        Command::Show => {
            let config = RillaneConfig::load_from_path(&cli.config)?;
            println!("control plane listening on: {}", config.control.api_bind);
            println!("ingress count: {}", config.ingress.len());
            println!("egress count: {}", config.egress.len());
        }
        Command::Stats { endpoint } => {
            let config = RillaneConfig::load_from_path(&cli.config)?;
            let target =
                endpoint.unwrap_or_else(|| format!("http://{}/flows", config.control.api_bind));
            // P0-5 §3.2: the UDP section derives from the same base as /flows (--endpoint override affects only the /flows side)
            let base = url_base(&target);
            let client = Client::new();
            let mut req = client.get(&target);
            if let Some(token) = &config.control.admin_token {
                req = req.header("x-admin-token", token);
            }
            let resp = req
                .send()
                .with_context(|| format!("cannot reach {target}"))?;
            if !resp.status().is_success() {
                anyhow::bail!("control plane returned an error: {}", resp.status());
            }
            let stats: Vec<FlowStatItem> = resp
                .json()
                .context("failed to parse control-plane response")?;
            if stats.is_empty() {
                println!("no traffic data yet");
            } else {
                println!("Ingress -> Egress traffic statistics:");
                for item in stats {
                    println!(
                        "{} -> {} | flows={} upstream={}B downstream={}B",
                        item.ingress, item.egress, item.flows, item.upstream, item.downstream
                    );
                }
            }
            // P0-5 §3.2/§9-2: append the UDP section (/udp/stats unreachable/404 -> placeholder line, not a failure)
            println!();
            match fetch_udp_stats(&client, config.control.admin_token.as_deref(), &base) {
                Some(udp) => print!("{}", render_udp_section(&udp)),
                None => println!("UDP:\n  (no UDP section from the control plane)"),
            }
        }
        Command::Group { endpoint } => {
            let config = RillaneConfig::load_from_path(&cli.config)?;
            let target = endpoint
                .unwrap_or_else(|| format!("http://{}/routing/stats", config.control.api_bind));
            let client = Client::new();
            let mut req = client.get(&target);
            if let Some(token) = &config.control.admin_token {
                req = req.header("x-admin-token", token);
            }
            let resp = req
                .send()
                .with_context(|| format!("cannot reach {target}"))?;
            if !resp.status().is_success() {
                anyhow::bail!("control plane returned an error: {}", resp.status());
            }
            let stats: RoutingStatsResponse = resp
                .json()
                .context("failed to parse control-plane response")?;
            print!("{}", render_routing_stats(&stats.groups));
        }
        Command::Switches { endpoint } => {
            let config = RillaneConfig::load_from_path(&cli.config)?;
            let target = endpoint
                .unwrap_or_else(|| format!("http://{}/mesh/switches", config.control.api_bind));
            let client = Client::new();
            let mut req = client.get(&target);
            if let Some(token) = &config.control.admin_token {
                req = req.header("x-admin-token", token);
            }
            let resp = req
                .send()
                .with_context(|| format!("cannot reach {target}"))?;
            if !resp.status().is_success() {
                anyhow::bail!("control plane returned an error: {}", resp.status());
            }
            let stats: MeshSwitchesResponse = resp
                .json()
                .context("failed to parse control-plane response")?;
            print!("{}", render_switches(&stats.events));
        }
        Command::Pool { endpoint, command } => {
            let config = RillaneConfig::load_from_path(&cli.config)?;
            let target = endpoint
                .unwrap_or_else(|| format!("http://{}/egress/pool/stats", config.control.api_bind));
            let client = Client::new();
            let mut req = client.get(&target);
            if let Some(token) = &config.control.admin_token {
                req = req.header("x-admin-token", token);
            }
            let resp = req
                .send()
                .with_context(|| format!("cannot reach {target}"))?;
            if !resp.status().is_success() {
                anyhow::bail!("control plane returned an error: {}", resp.status());
            }
            let stats: EgressPoolStatsResponse = resp
                .json()
                .context("failed to parse control-plane response")?;
            match command {
                PoolCommand::Status => print!("{}", render_pool_status(&stats)),
            }
        }
        Command::Profile { variant, out } => {
            let variant = parse_profile_variant(&variant)?;
            let cfg = scenario_skeleton(&variant)?;
            let yaml =
                serde_yaml::to_string(&cfg).context("failed to serialize scenario skeleton")?;
            match out {
                Some(path) => {
                    fs::write(&path, yaml).with_context(|| format!("failed to write {path}"))?;
                    println!("wrote {path} (RILLANE_CONFIG={path} rillaned)");
                }
                None => print!("{yaml}"),
            }
        }
        Command::TlsFingerprint => {
            print!("{}", render_tls_fingerprints());
        }
        Command::DevEnv {
            shell,
            http,
            socks,
            ssh_hosts,
            ssh_diff,
            write_ssh,
            apply_git,
        } => {
            let shell = parse_dev_shell(&shell)?;
            let ep = ProxyEndpoints::new(http, socks);
            let hosts: Vec<String> = ssh_hosts
                .map(|s| {
                    s.split(',')
                        .map(|h| h.trim().to_string())
                        .filter(|h| !h.is_empty())
                        .collect()
                })
                .unwrap_or_else(|| vec!["github.com".to_string(), "gitlab.com".to_string()]);
            let host_refs: Vec<&str> = hosts.iter().map(String::as_str).collect();

            // Snippet generation (copy-only -- by default only prints, does not modify the system)
            println!("{}", terminal_env_lines(shell, &ep));
            for line in git_config_lines(&ep) {
                println!("{line}");
            }
            let block = ssh_config_block(&host_refs, &ep);
            println!("{block}");

            // Tool-presence check (RIL-147): SSH snippet depends on nc, Git snippet depends on git
            let git_ok = helper_present("git");
            let nc_ok = helper_present("nc");
            println!("tool presence: git {git_ok} / nc {nc_ok}");
            if !nc_ok {
                eprintln!("hint: nc absent (netcat-openbsd) -- SSH snippet unavailable, ProxyCommand will fail");
            }
            if !git_ok {
                eprintln!("hint: git absent -- Git snippet and --apply-git unavailable");
            }

            let path = ssh_config_path()?;
            let path_str = path.display().to_string();
            let current = fs::read_to_string(&path).ok();
            let plan = plan_ssh_write(&path_str, current.as_deref(), &block);

            if ssh_diff {
                println!("--- {path_str} write preview ---");
                for line in diff_preview(current.as_deref(), &block) {
                    println!("{line}");
                }
            }
            if write_ssh {
                anyhow::ensure!(
                    helper_present("nc"),
                    "nc absent -- SSH snippet write blocked (tool-presence check)"
                );
                let bad = forbidden_ssh_lines(&block);
                anyhow::ensure!(bad.is_empty(), "forbidden-key audit guard: {bad:?}");
                if plan.idempotent {
                    println!("managed block already present, skipping write (idempotent)");
                } else {
                    anyhow::ensure!(
                        !Path::new(&plan.backup_path).exists(),
                        "backup {} already on disk (conflict) -- restore or remove the backup before writing",
                        plan.backup_path
                    );
                    if let Some(cur) = &current {
                        fs::write(&plan.backup_path, cur).with_context(|| {
                            format!("failed to write backup {}", plan.backup_path)
                        })?;
                    }
                    if let Some(parent) = path.parent() {
                        fs::create_dir_all(parent).with_context(|| {
                            format!("failed to create directory {}", parent.display())
                        })?;
                    }
                    let mut out = current.unwrap_or_default();
                    if !out.is_empty() && !out.ends_with('\n') {
                        out.push('\n');
                    }
                    out.push('\n');
                    out.push_str(&block);
                    fs::write(&path, out).with_context(|| format!("failed to write {path_str}"))?;
                    println!(
                        "written {} (backup {}; restore by copying the backup back to the original path)",
                        plan.path, plan.backup_path
                    );
                }
            }
            if apply_git {
                anyhow::ensure!(
                    git_ok,
                    "git absent -- --apply-git blocked (tool-presence check)"
                );
                let proxy = format!("http://{}", ep.http);
                for key in rillane_app::dev_snippets::GIT_CONFIG_KEYS {
                    let status = std::process::Command::new("git")
                        .args(["config", "--global", key, &proxy])
                        .status()
                        .context("failed to run git config")?;
                    anyhow::ensure!(status.success(), "git config --global {key} failed");
                    println!("git config --global {key} written");
                }
            }
            if !write_ssh && !apply_git && !ssh_diff {
                println!(
                    "(preview mode: no system changes. Use --write-ssh / --apply-git to write)"
                );
            }
        }
        Command::ImportRules {
            source,
            target,
            face,
            name,
            out,
        } => {
            let raw = if source.starts_with("http://") || source.starts_with("https://") {
                reqwest::blocking::get(&source)
                    .with_context(|| format!("failed to download rule source {source}"))?
                    .text()
                    .context("failed to parse rule source content")?
            } else {
                fs::read_to_string(&source)
                    .with_context(|| format!("failed to read file {source}"))?
            };
            let name = name.unwrap_or_else(|| derive_rule_name(&source));
            let (yaml, skipped) = render_import_rules(&raw, &name, &target, &face)?;
            for s in &skipped {
                eprintln!("skipped: {s}");
            }
            match out {
                Some(path) => {
                    fs::write(&path, &yaml).with_context(|| format!("failed to write {path}"))?;
                    println!("wrote {path}");
                }
                None => print!("{yaml}"),
            }
        }
        Command::UdpProbe {
            socks5,
            host,
            port,
            payload_hex,
            timeout,
            user,
            pass,
        } => {
            let payload = decode_hex(&payload_hex)?;
            if payload.is_empty() {
                anyhow::bail!("--payload-hex must not be empty");
            }
            let timeout = parse_duration_arg(&timeout)?;
            let auth = match (user, pass) {
                (Some(u), Some(p)) => Some((u, p)),
                (None, None) => None,
                _ => anyhow::bail!("--user and --pass must be provided as a pair"),
            };
            let rt = tokio::runtime::Runtime::new().context("failed to start tokio runtime")?;
            let auth_ref = auth.as_ref().map(|(u, p)| (u.as_str(), p.as_str()));
            let outcome = rt.block_on(udp_probe::run(
                &socks5, &host, port, &payload, timeout, auth_ref,
            ));
            match outcome {
                Ok(ok) => {
                    println!(
                        "udp-probe round-trip succeeded: source={} payload_len={} rtt={:?}",
                        ok.source, ok.payload_len, ok.rtt
                    );
                }
                Err(e) => {
                    eprintln!(
                        "udp-probe failed (exit code {}): {}",
                        e.exit_code(),
                        e.detail()
                    );
                    std::process::exit(e.exit_code());
                }
            }
        }
        Command::Nodes { endpoint } => {
            let config = RillaneConfig::load_from_path(&cli.config)?;
            let target =
                endpoint.unwrap_or_else(|| format!("http://{}/nodes", config.control.api_bind));
            let client = Client::new();
            let mut req = client.get(&target);
            if let Some(token) = &config.control.admin_token {
                req = req.header("x-admin-token", token);
            }
            let resp = req
                .send()
                .with_context(|| format!("cannot reach {target}"))?;
            if !resp.status().is_success() {
                anyhow::bail!("control plane returned an error: {}", resp.status());
            }
            let nodes: Vec<MeshNode> = resp
                .json()
                .context("failed to parse control-plane response")?;
            if nodes.is_empty() {
                println!("no node information");
            } else {
                println!("registered nodes:");
                for node in nodes {
                    println!(
                        "{} [{}] {} bw={:?} country={:?} isp={:?} tags={:?} online={} last_seen={}s",
                        node.id,
                        node.role,
                        node.addr,
                        node.capability.bandwidth_mbps,
                        node.capability.country,
                        node.capability.isp,
                        node.capability.tags,
                        node.online,
                        node.last_seen_seconds
                    );
                }
            }
        }
        Command::ImportClash { source, output } => {
            let raw = if source.starts_with("http://") || source.starts_with("https://") {
                reqwest::blocking::get(&source)
                    .with_context(|| format!("failed to download subscription {source}"))?
                    .text()
                    .context("failed to parse subscription content")?
            } else {
                fs::read_to_string(&source)
                    .with_context(|| format!("failed to read file {source}"))?
            };

            let converter = ClashConverter::new().with_filtering(true);
            let clash = converter
                .parse(&raw)
                .context("failed to parse Clash YAML")?;
            println!(
                "Clash subscription parsed: proxies={}, proxy-groups={}, rules={}",
                clash.proxies.len(),
                clash.proxy_groups.len(),
                clash.rules.len()
            );

            let mut converted = converter
                .convert_to_rillane(&clash)
                .context("Clash conversion failed")?;
            converted.ingress = vec![build_ingress_from_clash(&clash)];

            // external-controller -> control.api_bind
            if let Some(external) = clash.external_controller.clone() {
                // external-controller sometimes contains a full URL; keep only the host:port part.
                let bind = external
                    .trim()
                    .trim_start_matches("http://")
                    .trim_start_matches("https://")
                    .trim_end_matches('/')
                    .to_string();
                if !bind.is_empty() {
                    converted.control.api_bind = bind;
                }
            }

            if converted.egress.is_empty() {
                converted.egress.push(EgressDescriptor {
                    name: "direct-main".into(),
                    spec: EgressConfig::Direct,
                });
                converted.routing.default_node = "direct-main".into();
            }

            let rendered = serde_yaml::to_string(&converted)?;
            fs::write(&output, rendered)?;
            println!("converted to Rillane config and saved to {output}");
        }
        Command::ExportClash { source, output } => {
            let config = RillaneConfig::load_from_path(&source)
                .with_context(|| format!("failed to read Rillane config {source}"))?;
            let (yaml, report) = ClashExporter
                .export(&config)
                .context("Clash re-export failed")?;
            fs::write(&output, &yaml)?;
            println!(
                "re-export complete: proxies={}, proxy-groups={}, rules={} (incl. MATCH), output {output}",
                report.exported_proxies.len(),
                report.exported_groups.len(),
                report.exported_rules
            );
            if !report.skipped.is_empty() {
                println!("degraded/skipped {} entries:", report.skipped.len());
                for s in &report.skipped {
                    println!("  - {s}");
                }
            }
        }
        Command::Chain { endpoint, command } => {
            let config = RillaneConfig::load_from_path(&cli.config)?;
            let base = endpoint.unwrap_or_else(|| format!("http://{}", config.control.api_bind));
            let client = Client::new();

            let token = config.control.admin_token.clone();
            let with_auth = |req: reqwest::blocking::RequestBuilder| {
                if let Some(t) = &token {
                    req.header("x-admin-token", t)
                } else {
                    req
                }
            };

            match command {
                ChainCommand::DryRun { source, target } => {
                    let url = format!("{base}/chains/dry-run");
                    let body = serde_json::json!({ "source": source, "target": target });
                    let resp = with_auth(client.post(&url).json(&body))
                        .send()
                        .with_context(|| format!("cannot reach {url}"))?;
                    if !resp.status().is_success() {
                        anyhow::bail!("control plane returned an error: {}", resp.status());
                    }
                    let v: serde_json::Value = resp
                        .json()
                        .context("failed to parse control-plane response")?;
                    println!("{}", serde_json::to_string_pretty(&v)?);
                }
                ChainCommand::Create {
                    source,
                    target,
                    session_id,
                } => {
                    let url = format!("{base}/chains");
                    let mut obj = serde_json::Map::new();
                    obj.insert("source".into(), serde_json::Value::String(source));
                    obj.insert("target".into(), serde_json::Value::String(target));
                    if let Some(sid) = session_id {
                        obj.insert("session_id".into(), serde_json::Value::String(sid));
                    }
                    let resp = with_auth(client.post(&url).json(&obj))
                        .send()
                        .with_context(|| format!("cannot reach {url}"))?;
                    if !resp.status().is_success() {
                        anyhow::bail!("control plane returned an error: {}", resp.status());
                    }
                    let v: serde_json::Value = resp
                        .json()
                        .context("failed to parse control-plane response")?;
                    println!("{}", serde_json::to_string_pretty(&v)?);
                }
                ChainCommand::Get { chain_id } => {
                    let url = format!("{base}/chains/{chain_id}");
                    let resp = with_auth(client.get(&url))
                        .send()
                        .with_context(|| format!("cannot reach {url}"))?;
                    if !resp.status().is_success() {
                        anyhow::bail!("control plane returned an error: {}", resp.status());
                    }
                    let v: serde_json::Value = resp
                        .json()
                        .context("failed to parse control-plane response")?;
                    println!("{}", serde_json::to_string_pretty(&v)?);
                }
                ChainCommand::Terminate { chain_id } => {
                    let url = format!("{base}/chains/{chain_id}");
                    let resp = with_auth(client.delete(&url))
                        .send()
                        .with_context(|| format!("cannot reach {url}"))?;
                    if !resp.status().is_success() {
                        anyhow::bail!("control plane returned an error: {}", resp.status());
                    }
                    let v: serde_json::Value = resp
                        .json()
                        .context("failed to parse control-plane response")?;
                    println!("{}", serde_json::to_string_pretty(&v)?);
                }
                ChainCommand::Stats => {
                    let url = format!("{base}/chains/stats");
                    let resp = with_auth(client.get(&url))
                        .send()
                        .with_context(|| format!("cannot reach {url}"))?;
                    if !resp.status().is_success() {
                        anyhow::bail!("control plane returned an error: {}", resp.status());
                    }
                    let v: serde_json::Value = resp
                        .json()
                        .context("failed to parse control-plane response")?;
                    println!("{}", serde_json::to_string_pretty(&v)?);
                }
            }
        }
        Command::Subscription { endpoint, command } => {
            let config = RillaneConfig::load_from_path(&cli.config)?;
            let base = endpoint.unwrap_or_else(|| format!("http://{}", config.control.api_bind));
            let client = Client::new();

            let token = config.control.admin_token.clone();
            let with_auth = |req: reqwest::blocking::RequestBuilder| {
                if let Some(t) = &token {
                    req.header("x-admin-token", t)
                } else {
                    req
                }
            };

            match command {
                SubscriptionCommand::List => {
                    let url = format!("{base}/subscriptions");
                    let resp = with_auth(client.get(&url))
                        .send()
                        .with_context(|| format!("cannot reach {url}"))?;
                    if !resp.status().is_success() {
                        anyhow::bail!("control plane returned an error: {}", resp.status());
                    }
                    let v: serde_json::Value = resp
                        .json()
                        .context("failed to parse control-plane response")?;
                    println!("{}", serde_json::to_string_pretty(&v)?);
                }
                SubscriptionCommand::Add {
                    name,
                    url: sub_url,
                    r#type,
                    enabled,
                    refresh_interval,
                    timeout,
                    headers,
                    user_agent,
                } => {
                    let url = format!("{base}/subscriptions");
                    let mut headers_map = serde_json::Map::new();
                    for kv in headers {
                        if let Some((k, v)) = kv.split_once('=') {
                            headers_map
                                .insert(k.to_string(), serde_json::Value::String(v.to_string()));
                        }
                    }
                    let body = serde_json::json!({
                        "name": name,
                        "url": sub_url,
                        "type": r#type,
                        "enabled": enabled,
                        "refresh_interval": refresh_interval,
                        "timeout": timeout,
                        "headers": if headers_map.is_empty() { serde_json::Value::Null } else { serde_json::Value::Object(headers_map) },
                        "user_agent": user_agent,
                    });
                    let resp = with_auth(client.post(&url).json(&body))
                        .send()
                        .with_context(|| format!("cannot reach {url}"))?;
                    if !resp.status().is_success() {
                        anyhow::bail!("control plane returned an error: {}", resp.status());
                    }
                    let v: serde_json::Value = resp
                        .json()
                        .context("failed to parse control-plane response")?;
                    println!("{}", serde_json::to_string_pretty(&v)?);
                }
                SubscriptionCommand::Remove { name } => {
                    let url = format!("{base}/subscriptions/{name}");
                    let resp = with_auth(client.delete(&url))
                        .send()
                        .with_context(|| format!("cannot reach {url}"))?;
                    if !resp.status().is_success() {
                        anyhow::bail!("control plane returned an error: {}", resp.status());
                    }
                    let v: serde_json::Value = resp
                        .json()
                        .context("failed to parse control-plane response")?;
                    println!("{}", serde_json::to_string_pretty(&v)?);
                }
                SubscriptionCommand::Refresh { name } => {
                    let url = match name.as_deref() {
                        Some(n) => format!("{base}/subscriptions/{n}/refresh"),
                        None => format!("{base}/subscriptions/refresh"),
                    };
                    let resp = with_auth(client.post(&url))
                        .send()
                        .with_context(|| format!("cannot reach {url}"))?;
                    if !resp.status().is_success() {
                        anyhow::bail!("control plane returned an error: {}", resp.status());
                    }
                    let v: serde_json::Value = resp
                        .json()
                        .context("failed to parse control-plane response")?;
                    println!("{}", serde_json::to_string_pretty(&v)?);
                }
            }
        }
        Command::Route { endpoint, command } => {
            let config = RillaneConfig::load_from_path(&cli.config)?;
            let base = endpoint.unwrap_or_else(|| format!("http://{}", config.control.api_bind));
            let client = Client::new();

            let token = config.control.admin_token.clone();
            let with_auth = |req: reqwest::blocking::RequestBuilder| {
                if let Some(t) = &token {
                    req.header("x-admin-token", t)
                } else {
                    req
                }
            };

            match command {
                RouteCommand::Apply { dry_run } => {
                    let url = format!("{base}/network/route/apply");
                    let body = serde_json::json!({ "dry_run": dry_run });
                    let resp = with_auth(client.post(&url).json(&body))
                        .send()
                        .with_context(|| format!("cannot reach {url}"))?;
                    let status = resp.status();
                    if !status.is_success() {
                        let err_text = resp.text().unwrap_or_default();
                        anyhow::bail!("control plane returned an error: {} - {}", status, err_text);
                    }
                    let v: serde_json::Value = resp
                        .json()
                        .context("failed to parse control-plane response")?;
                    let undo = step_argv_lines(v.get("rolled_back"));
                    if dry_run {
                        println!("plan:");
                        for line in step_argv_lines(v.get("planned")) {
                            println!("{line}");
                        }
                    } else {
                        println!("ok:");
                        for line in step_argv_lines(v.get("executed")) {
                            println!("{line}");
                        }
                        if !undo.is_empty() {
                            println!("undo:");
                            for line in undo {
                                println!("{line}");
                            }
                        }
                    }
                }
                RouteCommand::Clear => {
                    let url = format!("{base}/network/route/clear");
                    let resp = with_auth(client.post(&url))
                        .send()
                        .with_context(|| format!("cannot reach {url}"))?;
                    let status = resp.status();
                    if !status.is_success() {
                        let err_text = resp.text().unwrap_or_default();
                        anyhow::bail!("control plane returned an error: {} - {}", status, err_text);
                    }
                    let v: serde_json::Value = resp
                        .json()
                        .context("failed to parse control-plane response")?;
                    println!("undo:");
                    for line in step_argv_lines(v.get("undone")) {
                        println!("{line}");
                    }
                }
                RouteCommand::Status => {
                    let url = format!("{base}/network/route/status");
                    let resp = with_auth(client.get(&url))
                        .send()
                        .with_context(|| format!("cannot reach {url}"))?;
                    if !resp.status().is_success() {
                        anyhow::bail!("control plane returned an error: {}", resp.status());
                    }
                    let v: serde_json::Value = resp
                        .json()
                        .context("failed to parse control-plane response")?;
                    print!("{}", render_route_status(&v));
                }
            }
        }
        Command::Config { endpoint, command } => {
            let config = RillaneConfig::load_from_path(&cli.config)?;
            let base = endpoint.unwrap_or_else(|| format!("http://{}", config.control.api_bind));
            let client = Client::new();
            let token = config.control.admin_token.clone();
            let with_auth = |req: reqwest::blocking::RequestBuilder| {
                if let Some(t) = &token {
                    req.header("x-admin-token", t)
                } else {
                    req
                }
            };
            run_config_command(&client, &with_auth, &base, &command)?;
        }
        Command::Ai { endpoint, command } => {
            let config = RillaneConfig::load_from_path(&cli.config)?;
            let base = endpoint.unwrap_or_else(|| format!("http://{}", config.control.api_bind));
            let client = Client::new();
            let token = config.control.admin_token.clone();
            let with_auth = |req: reqwest::blocking::RequestBuilder| {
                if let Some(t) = &token {
                    req.header("x-admin-token", t)
                } else {
                    req
                }
            };
            run_ai_command(&client, &with_auth, &base, &command)?;
        }
        Command::Diagnose {
            endpoint,
            output,
            scope,
            no_redact,
            no_local,
        } => {
            let scope = parse_diagnose_scope(&scope, no_redact)?;
            let epoch = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs();
            let out_dir =
                PathBuf::from(output.unwrap_or_else(|| format!("rillane-diagnose-{epoch}")));
            fs::create_dir_all(&out_dir).with_context(|| {
                format!("failed to create output directory: {}", out_dir.display())
            })?;

            let config = RillaneConfig::load_from_path(&cli.config)?;
            let base = endpoint.unwrap_or_else(|| format!("http://{}", config.control.api_bind));

            let token = config.control.admin_token.clone();
            let client = Client::new();

            let mut log = String::new();

            // Config: raw scope is written verbatim (manifest marks it do-not-upload); other scopes are redacted.
            let raw_config = fs::read_to_string(&cli.config)
                .with_context(|| format!("failed to read {}", cli.config))?;
            let config_file = if scope == DiagnoseScope::Raw {
                fs::write(out_dir.join("config.raw"), &raw_config)
                    .context("failed to write config.raw")?;
                "config.raw"
            } else {
                let rendered_config = redact_config_by_extension(&raw_config, &cli.config);
                fs::write(out_dir.join("config.redacted"), rendered_config)
                    .context("failed to write config.redacted")?;
                "config.redacted"
            };

            if !no_local {
                collect_local_snapshots(&out_dir, &mut log);
            }

            fetch_text_snapshot(
                &client,
                token.as_deref(),
                &format!("{base}/health"),
                &out_dir.join("health.txt"),
                &mut log,
            );
            fetch_json_snapshot(
                &client,
                token.as_deref(),
                &format!("{base}/flows"),
                &out_dir.join("flows.json"),
                &mut log,
            );
            fetch_json_snapshot(
                &client,
                token.as_deref(),
                &format!("{base}/nodes"),
                &out_dir.join("nodes.json"),
                &mut log,
            );
            fetch_json_snapshot(
                &client,
                token.as_deref(),
                &format!("{base}/chains/stats"),
                &out_dir.join("chains_stats.json"),
                &mut log,
            );
            // Subscription list snapshot collected by scope (RIL-058): safe skips it
            // (the Safe arm below is empty); full strips URL secrets; raw is verbatim.
            // Fetching unconditionally would write plaintext into safe bundles without
            // listing it in the manifest (audit C-01, fixed).
            fetch_text_snapshot(
                &client,
                token.as_deref(),
                &format!("{base}/metrics"),
                &out_dir.join("metrics.txt"),
                &mut log,
            );
            fetch_json_snapshot(
                &client,
                token.as_deref(),
                &format!("{base}/runtime/stats"),
                &out_dir.join("runtime_stats.json"),
                &mut log,
            );
            // Sensitive snapshots selected by scope (RIL-058): safe skips the
            // subscription list and runtime config; full collects them but still
            // strips secrets; raw is verbatim (manifest marks it do-not-upload to AI).
            let mut review_files: Vec<&str> = vec![config_file, "events.log", "logs.txt"];
            match scope {
                DiagnoseScope::Safe => {}
                DiagnoseScope::Full => {
                    fetch_json_snapshot_with(
                        &client,
                        token.as_deref(),
                        &format!("{base}/runtime/config"),
                        &out_dir.join("runtime_config.json"),
                        &mut log,
                        &redact_json_value,
                    );
                    fetch_json_snapshot_with(
                        &client,
                        token.as_deref(),
                        &format!("{base}/subscriptions"),
                        &out_dir.join("subscriptions.json"),
                        &mut log,
                        &strip_json_url_secrets,
                    );
                    review_files.push("runtime_config.json");
                    review_files.push("subscriptions.json");
                }
                DiagnoseScope::Raw => {
                    fetch_json_snapshot(
                        &client,
                        token.as_deref(),
                        &format!("{base}/runtime/config"),
                        &out_dir.join("runtime_config.json"),
                        &mut log,
                    );
                    fetch_json_snapshot(
                        &client,
                        token.as_deref(),
                        &format!("{base}/subscriptions"),
                        &out_dir.join("subscriptions.json"),
                        &mut log,
                    );
                    review_files.push("runtime_config.json");
                    review_files.push("subscriptions.json");
                }
            }
            // Error log/event streams: raw is verbatim; other scopes strip private
            // key blocks and key=value secret pairs line by line + sanitize untrusted text
            let log_transform: &dyn Fn(&str) -> String = match scope {
                DiagnoseScope::Raw => &|text: &str| text.to_string(),
                _ => &sanitize_diagnostic_log,
            };
            fetch_text_snapshot_with(
                &client,
                token.as_deref(),
                &format!("{base}/events"),
                &out_dir.join("events.log"),
                &mut log,
                log_transform,
            );
            fetch_text_snapshot_with(
                &client,
                token.as_deref(),
                &format!("{base}/logs?lines=2000"),
                &out_dir.join("logs.txt"),
                &mut log,
                log_transform,
            );

            if !no_local {
                review_files.push("local_system.txt");
                review_files.push("local_routes.txt");
                review_files.push("local_dns.txt");
                review_files.push("local_interfaces.txt");
            }

            let mut files: Vec<&str> = vec![
                config_file,
                "health.txt",
                "flows.json",
                "nodes.json",
                "chains_stats.json",
                "metrics.txt",
                "runtime_stats.json",
                "events.log",
                "logs.txt",
                "requests.log",
            ];
            if scope != DiagnoseScope::Safe {
                files.splice(5..5, ["subscriptions.json", "runtime_config.json"]);
            }
            if !no_local {
                files.splice(
                    1..1,
                    [
                        "local_system.txt",
                        "local_routes.txt",
                        "local_dns.txt",
                        "local_interfaces.txt",
                    ],
                );
            }

            let (scope_name, ai_policy, note) = match scope {
                DiagnoseScope::Safe => (
                    "safe",
                    "review-before-sharing",
                    "safe by omission: subscription list, runtime config and full logs are not collected; collected text is still secret-stripped but may contain identities",
                ),
                DiagnoseScope::Full => (
                    "full",
                    "review-before-sharing",
                    "secrets are stripped (config secret keys, subscription url credentials, log key=value pairs and pem blocks) but identities remain; review before sharing",
                ),
                DiagnoseScope::Raw => (
                    "raw",
                    "do-not-upload",
                    "raw bundle contains secrets; for local human inspection only; never feed to AI models automatically",
                ),
            };
            let meta = serde_json::json!({
                "generated_at_epoch": epoch,
                "config_path": cli.config,
                "control_base": base,
                "scope": scope_name,
                "redacted": scope != DiagnoseScope::Raw,
                "local_snapshots": !no_local,
                "files": files,
                "review_required_files": review_files,
                "ai_upload_policy": ai_policy,
                "upload_policy": "manual only - rillanectl never uploads the bundle anywhere",
                "note": note,
            });
            fs::write(
                out_dir.join("meta.json"),
                serde_json::to_string_pretty(&meta)?,
            )
            .context("failed to write meta.json")?;
            fs::write(out_dir.join("requests.log"), log).context("failed to write requests.log")?;

            println!(
                "diagnostics bundle generated: {} (scope {scope_name})",
                out_dir.display()
            );
            println!("upload policy: {ai_policy} -- rillanectl never uploads automatically; check meta.json before sharing");
        }
        Command::Trace { endpoint, command } => {
            // RIL-060 Trace CLI: frozen syntax (text/versioned JSON dual form),
            // exit code 0=success / 1=usage or connection error / 2=explicit absence.
            // Since RIL-065, data access goes through the shared app service boundary (rillane-app operation set).
            let config = RillaneConfig::load_from_path(&cli.config)?;
            let base = endpoint.unwrap_or_else(|| format!("http://{}", config.control.api_bind));
            let token = config.control.admin_token.clone();
            let app = BlockingApp::new(&base, token.as_deref()).map_err(app_error_to_anyhow)?;
            match command {
                TraceCommand::List {
                    state,
                    origin,
                    generation,
                    offset,
                    limit,
                    json,
                } => {
                    let state = parse_state_filter(state.as_deref())?;
                    let origin = parse_origin_filter(origin.as_deref())?;
                    let filter = FlowListFilter::new(state, origin, generation, offset, limit)
                        .map_err(app_error_to_anyhow)?;
                    let v = app_json(&app, AppOperation::FlowList(filter))?;
                    if let Some(absent) = trace_absence(&v) {
                        print!("{}", render_trace_absent("-", &absent));
                        std::process::exit(2);
                    }
                    if json {
                        println!("{}", serde_json::to_string_pretty(&v)?);
                    } else {
                        print!("{}", render_trace_list(&v));
                    }
                }
                TraceCommand::Flow {
                    id,
                    json,
                    svg: want_svg,
                } => {
                    if want_svg {
                        // SVG path diagram export (RIL-062): body printed verbatim; 404 =
                        // explicit absence (exit code 2), other failures exit code 1
                        match app.execute(AppOperation::FlowSvg { id: id.clone() }) {
                            Ok(reply) => {
                                let body = reply
                                    .text
                                    .ok_or_else(|| anyhow::anyhow!("SVG body absent"))?;
                                print!("{body}");
                            }
                            Err(err) => {
                                let code = err.code.as_str();
                                let ctx = err.context.as_str();
                                if err.status == Some(404) {
                                    eprintln!(
                                        "trace flow svg: explicit absence (HTTP 404, {code}): {ctx}"
                                    );
                                    std::process::exit(2);
                                }
                                let status = err.status.map(|s| s.to_string()).unwrap_or_default();
                                eprintln!("trace flow svg: HTTP {status} ({code}): {ctx}");
                                std::process::exit(1);
                            }
                        }
                        return Ok(());
                    }
                    let v = app_json(&app, AppOperation::FlowTrace { id: id.clone() })?;
                    if let Some(absent) = trace_absence(&v) {
                        if json {
                            println!("{}", serde_json::to_string_pretty(&v)?);
                        } else {
                            print!("{}", render_trace_absent(&id, &absent));
                        }
                        std::process::exit(2);
                    }
                    if json {
                        println!("{}", serde_json::to_string_pretty(&v)?);
                    } else {
                        print!("{}", render_trace_flow(&v));
                    }
                }
                TraceCommand::Events {
                    id,
                    from_seq,
                    limit,
                    json,
                } => {
                    let params = FlowEventsParams::new(id.clone(), from_seq, limit)
                        .map_err(app_error_to_anyhow)?;
                    let reply = match app.execute(AppOperation::FlowEvents(params)) {
                        Ok(reply) => reply,
                        Err(err) => {
                            // 404 explicit absence: exit code 2 (stable code and context projected)
                            if err.status == Some(404) {
                                eprintln!(
                                    "trace events: explicit absence (HTTP 404, {} basis): {}",
                                    err.code, err.context
                                );
                                std::process::exit(2);
                            }
                            return Err(app_error_to_anyhow(err));
                        }
                    };
                    let v = reply
                        .json()
                        .ok_or_else(|| anyhow::anyhow!("control plane returned a non-JSON body"))?;
                    if json {
                        println!("{}", serde_json::to_string_pretty(v)?);
                    } else {
                        print!("{}", render_trace_events(v));
                    }
                }
                TraceCommand::Inspect { id, json } => {
                    // RIL-063 interactive path inspection: exactly one boundary read (GET /trace/flow);
                    // absence exits 2 (existing absence rendering -- collector counts visible),
                    // disconnection/no permission goes through envelope error -> exit code 1 (stable code explicit)
                    let v = app_json(&app, AppOperation::FlowTrace { id: id.clone() })?;
                    if let Some(absent) = trace_absence(&v) {
                        if json {
                            println!("{}", serde_json::to_string_pretty(&v)?);
                        } else {
                            print!("{}", render_trace_absent(&id, &absent));
                        }
                        std::process::exit(2);
                    }
                    if json {
                        println!("{}", serde_json::to_string_pretty(&v)?);
                    } else {
                        print!("{}", render_trace_inspect(&v));
                    }
                }
            }
        }
        Command::Probe { endpoint, command } => {
            // RIL-061 Probe CLI: frozen syntax (text/versioned JSON dual form),
            // exit code 0=success / 1=usage or connection error / 2=explicit absence.
            // Since RIL-065, data access goes through the shared app service boundary (rillane-app operation set).
            let config = RillaneConfig::load_from_path(&cli.config)?;
            let base = endpoint.unwrap_or_else(|| format!("http://{}", config.control.api_bind));
            let token = config.control.admin_token.clone();
            let app = BlockingApp::new(&base, token.as_deref()).map_err(app_error_to_anyhow)?;
            match command {
                ProbeCommand::Submit {
                    kind,
                    host,
                    addr,
                    payload_len,
                    json,
                } => {
                    // Client-side usage check (kind/argument match / addr parseable -- invalid
                    // values send no request, exit code 1)
                    let spec =
                        build_probe_spec(&kind, host.as_deref(), addr.as_deref(), payload_len)?;
                    // 400 stable-code envelope (out of scope/budget) / 503 probe plane disabled --
                    // usage or authorization issue, exit code 1
                    match app.execute(AppOperation::ProbeSubmit(spec)) {
                        Err(err) => {
                            let v = error_envelope_for_display(&err);
                            if json {
                                println!("{}", serde_json::to_string_pretty(&v)?);
                            } else {
                                let raw = v.to_string();
                                eprintln!("probe submit: {}", render_probe_error(&v, &raw));
                            }
                            std::process::exit(1);
                        }
                        Ok(reply) => {
                            let v = reply.json().ok_or_else(|| {
                                anyhow::anyhow!("control plane returned a non-JSON body")
                            })?;
                            if json {
                                println!("{}", serde_json::to_string_pretty(v)?);
                            } else {
                                let id = v.get("job_id").and_then(|x| x.as_u64()).unwrap_or(0);
                                println!("job {id} submitted (query with probe result {id})");
                            }
                        }
                    }
                }
                ProbeCommand::Cancel { id, json } => {
                    let id = parse_probe_id(&id)?;
                    match app.execute(AppOperation::ProbeCancel { id }) {
                        Err(err) if err.status == Some(404) => {
                            // Unknown job: explicit absence (exit code 2)
                            if json {
                                let v = error_envelope_for_display(&err);
                                println!("{}", serde_json::to_string_pretty(&v)?);
                            } else {
                                eprintln!("probe cancel {id}: explicit absence ({})", err.code);
                            }
                            std::process::exit(2);
                        }
                        Err(err) => {
                            let v = error_envelope_for_display(&err);
                            if json {
                                println!("{}", serde_json::to_string_pretty(&v)?);
                            } else {
                                let raw = v.to_string();
                                eprintln!("probe cancel: {}", render_probe_error(&v, &raw));
                            }
                            std::process::exit(1);
                        }
                        Ok(reply) => {
                            let v = reply.json().ok_or_else(|| {
                                anyhow::anyhow!("control plane returned a non-JSON body")
                            })?;
                            if json {
                                println!("{}", serde_json::to_string_pretty(v)?);
                            } else {
                                let verdict =
                                    v.get("verdict").and_then(|x| x.as_str()).unwrap_or("-");
                                println!("job {id} cancel verdict: {verdict}");
                            }
                        }
                    }
                }
                ProbeCommand::Result { id, json } => {
                    let id = parse_probe_id(&id)?;
                    match app.execute(AppOperation::ProbeResult { id }) {
                        Err(err) if err.status == Some(404) => {
                            // Explicit absence (probe.job.unknown): exit code 2
                            if json {
                                let v = error_envelope_for_display(&err);
                                println!("{}", serde_json::to_string_pretty(&v)?);
                            } else {
                                eprintln!(
                                    "probe result {id}: explicit absence ({}){}",
                                    err.code, err.context
                                );
                            }
                            std::process::exit(2);
                        }
                        Err(err) => {
                            eprintln!("probe result: {}", app_error_to_anyhow(err));
                            std::process::exit(1);
                        }
                        Ok(reply) => {
                            let v = reply.json().ok_or_else(|| {
                                anyhow::anyhow!("control plane returned a non-JSON body")
                            })?;
                            if json {
                                println!("{}", serde_json::to_string_pretty(v)?);
                            } else {
                                print!("{}", render_probe_job(v));
                            }
                        }
                    }
                }
                ProbeCommand::List { json } => {
                    match app.execute(AppOperation::ProbeList) {
                        Err(err) => {
                            // Probe plane disabled/usage issue: exit code 1 (envelope projected verbatim)
                            let v = error_envelope_for_display(&err);
                            if json {
                                println!("{}", serde_json::to_string_pretty(&v)?);
                            } else {
                                let raw = v.to_string();
                                eprintln!("probe list: {}", render_probe_error(&v, &raw));
                            }
                            std::process::exit(1);
                        }
                        Ok(reply) => {
                            let v = reply.json().ok_or_else(|| {
                                anyhow::anyhow!("control plane returned a non-JSON body")
                            })?;
                            if json {
                                println!("{}", serde_json::to_string_pretty(v)?);
                            } else {
                                print!("{}", render_probe_list(v));
                            }
                        }
                    }
                }
            }
        }
        Command::Explain {
            endpoint,
            host,
            port,
            proto,
            ingress,
            generation,
            domain_source,
            process_name,
            process_path,
            annotations,
            json,
        } => {
            // RIL-065 Explain CLI: production evaluator + frozen snapshot (no DNS/dial,
            // zero side effects). Exit code 0=success / 1=usage or connection error
            let config = RillaneConfig::load_from_path(&cli.config)?;
            let base = endpoint.unwrap_or_else(|| format!("http://{}", config.control.api_bind));
            let token = config.control.admin_token.clone();
            let app = BlockingApp::new(&base, token.as_deref()).map_err(app_error_to_anyhow)?;
            let cli_args = ExplainCliArgs {
                ingress: ingress.as_deref(),
                generation: generation.as_deref(),
                domain_source: &domain_source,
                process_name: process_name.as_deref(),
                process_path: process_path.as_deref(),
                annotations: &annotations,
            };
            let input = build_explain_input(&host, port, &proto, &cli_args)?;
            let v = app_json(&app, AppOperation::Explain(Box::new(input)))?;
            if json {
                println!("{}", serde_json::to_string_pretty(&v)?);
            } else {
                print!("{}", render_explanation(&v));
            }
        }
        Command::Mtls { command } => match command {
            MtlsCommand::InitCa {
                out_dir,
                common_name,
                valid_days,
            } => {
                let out_dir = PathBuf::from(out_dir);
                fs::create_dir_all(&out_dir).with_context(|| {
                    format!("failed to create output directory: {}", out_dir.display())
                })?;
                let (cert_pem, key_pem) = generate_ca_pem(&common_name, valid_days)?;
                let cert_path = out_dir.join("ca.cert.pem");
                let key_path = out_dir.join("ca.key.pem");
                fs::write(&cert_path, cert_pem).context("failed to write ca.cert.pem")?;
                fs::write(&key_path, key_pem).context("failed to write ca.key.pem")?;
                println!("CA generated:");
                println!("  cert: {}", cert_path.display());
                println!("  key:  {}", key_path.display());
            }
            MtlsCommand::Issue {
                node_id,
                server_name,
                ca_cert,
                ca_key,
                out_dir,
                valid_days,
            } => {
                let ca_cert_pem = fs::read_to_string(&ca_cert)
                    .with_context(|| format!("failed to read CA cert: {ca_cert}"))?;
                let ca_key_pem = fs::read_to_string(&ca_key)
                    .with_context(|| format!("failed to read CA key: {ca_key}"))?;
                let out_dir = PathBuf::from(out_dir);
                fs::create_dir_all(&out_dir).with_context(|| {
                    format!("failed to create output directory: {}", out_dir.display())
                })?;

                let (cert_pem, key_pem) = generate_node_pem(
                    &node_id,
                    &server_name,
                    &ca_cert_pem,
                    &ca_key_pem,
                    valid_days,
                )?;
                let cert_path = out_dir.join(format!("{node_id}.cert.pem"));
                let key_path = out_dir.join(format!("{node_id}.key.pem"));
                fs::write(&cert_path, cert_pem).context("failed to write node cert")?;
                fs::write(&key_path, key_pem).context("failed to write node key")?;

                println!("node certificate issued:");
                println!("  node_id: {node_id}");
                println!("  server_name: {server_name}");
                println!("  cert: {}", cert_path.display());
                println!("  key:  {}", key_path.display());
                println!();
                println!(
                    "Example environment variables (set in the environment running rillaned):"
                );
                println!("  export RILLANE_MESH_MTLS=1");
                println!(
                    "  export RILLANE_MESH_MTLS_CA={}",
                    PathBuf::from(ca_cert).display()
                );
                println!("  export RILLANE_MESH_MTLS_CERT={}", cert_path.display());
                println!("  export RILLANE_MESH_MTLS_KEY={}", key_path.display());
                println!("  export RILLANE_MESH_MTLS_SERVER_NAME={server_name}");
            }
            MtlsCommand::Rotate {
                node_id,
                server_name,
                ca_cert,
                ca_key,
                out_dir,
                no_backup,
                valid_days,
            } => {
                let ca_cert_pem = fs::read_to_string(&ca_cert)
                    .with_context(|| format!("failed to read CA cert: {ca_cert}"))?;
                let ca_key_pem = fs::read_to_string(&ca_key)
                    .with_context(|| format!("failed to read CA key: {ca_key}"))?;
                let out_dir = PathBuf::from(out_dir);
                fs::create_dir_all(&out_dir).with_context(|| {
                    format!("failed to create output directory: {}", out_dir.display())
                })?;

                let (cert_pem, key_pem) = generate_node_pem(
                    &node_id,
                    &server_name,
                    &ca_cert_pem,
                    &ca_key_pem,
                    valid_days,
                )?;

                let epoch = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_secs();

                let cert_path = out_dir.join(format!("{node_id}.cert.pem"));
                let key_path = out_dir.join(format!("{node_id}.key.pem"));
                let cert_tmp = out_dir.join(format!("{node_id}.cert.pem.tmp.{epoch}"));
                let key_tmp = out_dir.join(format!("{node_id}.key.pem.tmp.{epoch}"));

                fs::write(&cert_tmp, cert_pem).context("failed to write temporary cert")?;
                fs::write(&key_tmp, key_pem).context("failed to write temporary key")?;

                if !no_backup {
                    let cert_bak = out_dir.join(format!("{node_id}.cert.pem.bak.{epoch}"));
                    let key_bak = out_dir.join(format!("{node_id}.key.pem.bak.{epoch}"));
                    if cert_path.exists() {
                        fs::rename(&cert_path, &cert_bak).ok();
                    }
                    if key_path.exists() {
                        fs::rename(&key_path, &key_bak).ok();
                    }
                }

                fs::rename(&cert_tmp, &cert_path).context("failed to replace cert")?;
                fs::rename(&key_tmp, &key_path).context("failed to replace key")?;

                println!("node certificate rotated (atomic replacement done):");
                println!("  node_id: {node_id}");
                println!("  server_name: {server_name}");
                println!("  cert: {}", cert_path.display());
                println!("  key:  {}", key_path.display());
                if !no_backup {
                    println!("  backup: *.bak.{epoch}");
                }
                println!();
                println!("Note: rillaned mesh mTLS already supports automatic reload; new connections use the new certificate, existing connections are unaffected.");
            }
            MtlsCommand::BundleCa { ca_certs, out_path } => {
                if ca_certs.is_empty() {
                    return Err(anyhow::anyhow!("at least one --ca-cert is required"));
                }
                let mut bundle = String::new();
                for (i, p) in ca_certs.iter().enumerate() {
                    let pem = fs::read_to_string(p)
                        .with_context(|| format!("failed to read CA cert: {p}"))?;
                    if i > 0 && !bundle.ends_with('\n') {
                        bundle.push('\n');
                    }
                    bundle.push_str(&pem);
                    if !bundle.ends_with('\n') {
                        bundle.push('\n');
                    }
                }
                let out_path = PathBuf::from(out_path);
                if let Some(parent) = out_path.parent() {
                    if !parent.as_os_str().is_empty() {
                        fs::create_dir_all(parent).ok();
                    }
                }
                fs::write(&out_path, bundle)
                    .with_context(|| format!("write failed: {}", out_path.display()))?;
                println!("CA bundle generated: {}", out_path.display());
            }
            MtlsCommand::RotateCa {
                old_ca_cert,
                out_dir,
                common_name,
                valid_days,
            } => {
                let old_pem = fs::read_to_string(&old_ca_cert)
                    .with_context(|| format!("failed to read old CA cert: {old_ca_cert}"))?;
                let out_dir = PathBuf::from(out_dir);
                fs::create_dir_all(&out_dir).with_context(|| {
                    format!("failed to create output directory: {}", out_dir.display())
                })?;

                let (new_cert_pem, new_key_pem) = generate_ca_pem(&common_name, valid_days)?;
                let new_cert_path = out_dir.join("ca.next.cert.pem");
                let new_key_path = out_dir.join("ca.next.key.pem");
                fs::write(&new_cert_path, &new_cert_pem)
                    .context("failed to write ca.next.cert.pem")?;
                fs::write(&new_key_path, &new_key_pem)
                    .context("failed to write ca.next.key.pem")?;

                let mut bundle = String::new();
                bundle.push_str(&old_pem);
                if !bundle.ends_with('\n') {
                    bundle.push('\n');
                }
                bundle.push_str(&new_cert_pem);
                if !bundle.ends_with('\n') {
                    bundle.push('\n');
                }
                let bundle_path = out_dir.join("ca.bundle.pem");
                fs::write(&bundle_path, bundle).context("failed to write ca.bundle.pem")?;

                println!("new CA generated (for the rotation window):");
                println!("  new_cert: {}", new_cert_path.display());
                println!("  new_key:  {}", new_key_path.display());
                println!("  bundle:   {}", bundle_path.display());
                println!();
                println!("Suggested flow: first distribute ca.bundle.pem to all nodes as RILLANE_MESH_MTLS_CA to complete the dual-trust window; then rotate node certificates to the new CA one by one; finally remove the old CA.");
            }
            MtlsCommand::Revoke { command } => match command {
                RevokeCommand::List { file } => {
                    let path = PathBuf::from(file);
                    let items = read_revoked_list(&path)?;
                    for v in items {
                        println!("{v}");
                    }
                }
                RevokeCommand::Add { file, node_id } => {
                    let path = PathBuf::from(file);
                    let mut items = read_revoked_list(&path).unwrap_or_default();
                    if !items.iter().any(|v| v == &node_id) {
                        items.push(node_id);
                        items.sort();
                        items.dedup();
                    }
                    write_revoked_list_atomic(&path, &items)?;
                    println!("revocation list updated: {}", path.display());
                }
                RevokeCommand::Remove { file, node_id } => {
                    let path = PathBuf::from(file);
                    let mut items = read_revoked_list(&path).unwrap_or_default();
                    items.retain(|v| v != &node_id);
                    items.sort();
                    items.dedup();
                    write_revoked_list_atomic(&path, &items)?;
                    println!("revocation list updated: {}", path.display());
                }
                RevokeCommand::Status { endpoint } => {
                    let config = RillaneConfig::load_from_path(&cli.config)?;
                    let base =
                        endpoint.unwrap_or_else(|| format!("http://{}", config.control.api_bind));
                    let url = format!("{base}/mtls/revoked");
                    let mut req = Client::new().get(&url);
                    if let Some(t) = &config.control.admin_token {
                        req = req.header("x-admin-token", t);
                    }
                    let resp = req.send().with_context(|| format!("cannot reach {url}"))?;
                    let status = resp.status();
                    if !status.is_success() {
                        let err_text = resp.text().unwrap_or_default();
                        anyhow::bail!("control plane returned an error: {} - {}", status, err_text);
                    }
                    let v: serde_json::Value = resp
                        .json()
                        .context("failed to parse control-plane response")?;
                    print!("{}", render_mtls_revoked(&v));
                }
            },
        },
    }
    Ok(())
}

fn read_revoked_list(path: &PathBuf) -> Result<Vec<String>> {
    let raw = fs::read_to_string(path)
        .with_context(|| format!("failed to read revocation list: {}", path.display()))?;
    let mut out = Vec::new();
    for line in raw.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        for part in line.split(',') {
            let v = part.trim();
            if !v.is_empty() {
                out.push(v.to_string());
            }
        }
    }
    out.sort();
    out.dedup();
    Ok(out)
}

fn write_revoked_list_atomic(path: &PathBuf, items: &[String]) -> Result<()> {
    let mut body = String::new();
    for v in items {
        body.push_str(v);
        body.push('\n');
    }
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)
                .with_context(|| format!("failed to create directory: {}", parent.display()))?;
        }
    }
    let epoch = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let tmp = path.with_extension(format!("tmp.{epoch}"));
    fs::write(&tmp, body)
        .with_context(|| format!("failed to write temporary file: {}", tmp.display()))?;
    fs::rename(&tmp, path)
        .with_context(|| format!("failed to replace revocation list: {}", path.display()))?;
    Ok(())
}

fn generate_ca_pem(common_name: &str, valid_days: i64) -> Result<(String, String)> {
    let key = KeyPair::generate()?;
    let mut params = CertificateParams::new(Vec::<String>::new())?;
    let now = OffsetDateTime::now_utc();
    let skew = TimeDuration::hours(24);
    params.not_before = now - skew;
    params.not_after = now + TimeDuration::days(valid_days.max(1));
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params.key_usages = vec![
        KeyUsagePurpose::KeyCertSign,
        KeyUsagePurpose::CrlSign,
        KeyUsagePurpose::DigitalSignature,
    ];

    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, common_name);
    params.distinguished_name = dn;

    let cert = params.self_signed(&key)?;
    let cert_pem = cert.pem();
    let key_pem = key.serialize_pem();
    Ok((cert_pem, key_pem))
}

fn generate_node_pem(
    node_id: &str,
    server_name: &str,
    ca_cert_pem: &str,
    ca_key_pem: &str,
    valid_days: i64,
) -> Result<(String, String)> {
    let ca_key = KeyPair::from_pem(ca_key_pem)?;
    let ca_params = CertificateParams::from_ca_cert_pem(ca_cert_pem)?;
    let ca = ca_params.self_signed(&ca_key)?;

    let key = KeyPair::generate()?;
    let mut params = CertificateParams::new(vec![server_name.to_string()])?;
    let now = OffsetDateTime::now_utc();
    let skew = TimeDuration::hours(24);
    params.not_before = now - skew;
    params.not_after = now + TimeDuration::days(valid_days.max(1));
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, node_id);
    params.distinguished_name = dn;
    params.key_usages = vec![
        KeyUsagePurpose::DigitalSignature,
        KeyUsagePurpose::KeyEncipherment,
    ];
    params.extended_key_usages = vec![
        ExtendedKeyUsagePurpose::ServerAuth,
        ExtendedKeyUsagePurpose::ClientAuth,
    ];

    let cert = params.signed_by(&key, &ca, &ca_key)?;
    let cert_pem = cert.pem();
    let key_pem = key.serialize_pem();
    Ok((cert_pem, key_pem))
}

fn fetch_json_snapshot(
    client: &Client,
    token: Option<&str>,
    url: &str,
    out_path: &std::path::Path,
    log: &mut String,
) {
    fetch_json_snapshot_with(client, token, url, out_path, log, &|_v| {});
}

/// Snapshot fetch with JSON egress transform (RIL-058: runtime_config/subscription lists
/// are transformed to strip secrets before being written -- egress gate before write).
fn fetch_json_snapshot_with(
    client: &Client,
    token: Option<&str>,
    url: &str,
    out_path: &std::path::Path,
    log: &mut String,
    transform: &dyn Fn(&mut serde_json::Value),
) {
    let mut req = client.get(url);
    if let Some(t) = token {
        req = req.header("x-admin-token", t);
    }

    match req.send() {
        Ok(r) if r.status().is_success() => match r.json::<serde_json::Value>() {
            Ok(mut v) => {
                transform(&mut v);
                let body = serde_json::to_string_pretty(&v).unwrap_or_else(|_| v.to_string());
                match fs::write(out_path, body) {
                    Ok(()) => log.push_str(&format!(
                        "{}: ok\n",
                        out_path
                            .file_name()
                            .and_then(|s| s.to_str())
                            .unwrap_or("json")
                    )),
                    Err(e) => log.push_str(&format!(
                        "{}: write failed: {e}\n",
                        out_path
                            .file_name()
                            .and_then(|s| s.to_str())
                            .unwrap_or("json")
                    )),
                }
            }
            Err(e) => log.push_str(&format!(
                "{}: json parse failed: {e}\n",
                out_path
                    .file_name()
                    .and_then(|s| s.to_str())
                    .unwrap_or("json")
            )),
        },
        Ok(r) => log.push_str(&format!(
            "{}: http {} ({url})\n",
            out_path
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("json"),
            r.status().as_u16()
        )),
        Err(e) => log.push_str(&format!(
            "{}: request failed: {e}\n",
            out_path
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("json")
        )),
    }
}

fn fetch_text_snapshot(
    client: &Client,
    token: Option<&str>,
    url: &str,
    out_path: &std::path::Path,
    log: &mut String,
) {
    fetch_text_snapshot_with(client, token, url, out_path, log, &|text| text.to_string());
}

/// Snapshot fetch with text egress transform (RIL-058: event/log streams have secrets stripped
/// line by line + sanitized before being written).
fn fetch_text_snapshot_with(
    client: &Client,
    token: Option<&str>,
    url: &str,
    out_path: &std::path::Path,
    log: &mut String,
    transform: &dyn Fn(&str) -> String,
) {
    let mut req = client.get(url);
    if let Some(t) = token {
        req = req.header("x-admin-token", t);
    }

    match req.send() {
        Ok(r) if r.status().is_success() => match r.text() {
            Ok(t) => match fs::write(out_path, transform(&t)) {
                Ok(()) => log.push_str(&format!(
                    "{}: ok\n",
                    out_path
                        .file_name()
                        .and_then(|s| s.to_str())
                        .unwrap_or("text")
                )),
                Err(e) => log.push_str(&format!(
                    "{}: write failed: {e}\n",
                    out_path
                        .file_name()
                        .and_then(|s| s.to_str())
                        .unwrap_or("text")
                )),
            },
            Err(e) => log.push_str(&format!(
                "{}: read failed: {e}\n",
                out_path
                    .file_name()
                    .and_then(|s| s.to_str())
                    .unwrap_or("text")
            )),
        },
        Ok(r) => log.push_str(&format!(
            "{}: http {} ({url})\n",
            out_path
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("text"),
            r.status().as_u16()
        )),
        Err(e) => log.push_str(&format!(
            "{}: request failed: {e}\n",
            out_path
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("text")
        )),
    }
}

fn collect_local_snapshots(out_dir: &std::path::Path, log: &mut String) {
    write_cmd_snapshot_candidates(
        out_dir,
        "local_system.txt",
        &[("/usr/bin/uname", &["-a"][..]), ("uname", &["-a"][..])],
        log,
    );

    write_cmd_snapshot_candidates(
        out_dir,
        "local_routes.txt",
        &[
            // macOS / BSD
            ("/usr/sbin/netstat", &["-rn"][..]),
            ("netstat", &["-rn"][..]),
            // Linux
            ("/sbin/ip", &["route"][..]),
            ("ip", &["route"][..]),
            // Windows
            ("route", &["print"][..]),
        ],
        log,
    );

    write_cmd_snapshot_candidates(
        out_dir,
        "local_dns.txt",
        &[
            // macOS
            ("/usr/sbin/scutil", &["--dns"][..]),
            ("scutil", &["--dns"][..]),
            // Linux
            ("resolvectl", &["status"][..]),
            ("/bin/cat", &["/etc/resolv.conf"][..]),
            ("cat", &["/etc/resolv.conf"][..]),
            // Windows
            ("ipconfig", &["/all"][..]),
        ],
        log,
    );

    write_cmd_snapshot_candidates(
        out_dir,
        "local_interfaces.txt",
        &[
            // macOS / BSD
            ("/sbin/ifconfig", &[][..]),
            ("ifconfig", &[][..]),
            // Linux
            ("/sbin/ip", &["addr"][..]),
            ("ip", &["addr"][..]),
            // Windows
            ("ipconfig", &[][..]),
        ],
        log,
    );
}

fn write_cmd_snapshot_candidates(
    out_dir: &std::path::Path,
    file_name: &str,
    candidates: &[(&str, &[&str])],
    log: &mut String,
) {
    use std::process::Command;
    let out_path = out_dir.join(file_name);

    let mut last_err: Option<String> = None;
    let mut rendered: Option<String> = None;

    for &(bin, args) in candidates {
        match Command::new(bin).args(args).output() {
            Ok(o) => {
                let mut s = String::new();
                s.push_str(&format!("cmd: {} {}\n", bin, args.join(" ")));
                s.push_str(&format!("status: {}\n\n", o.status));
                if !o.stdout.is_empty() {
                    s.push_str("stdout:\n");
                    s.push_str(&String::from_utf8_lossy(&o.stdout));
                    if !s.ends_with('\n') {
                        s.push('\n');
                    }
                    s.push('\n');
                }
                if !o.stderr.is_empty() {
                    s.push_str("stderr:\n");
                    s.push_str(&String::from_utf8_lossy(&o.stderr));
                    if !s.ends_with('\n') {
                        s.push('\n');
                    }
                }
                rendered = Some(s);
                break;
            }
            Err(e) => {
                last_err = Some(format!("cmd: {} {}\nerror: {e}\n", bin, args.join(" ")));
                continue;
            }
        }
    }

    let rendered = rendered
        .or(last_err)
        .unwrap_or_else(|| "no candidates\n".to_string());

    match fs::write(&out_path, rendered) {
        Ok(()) => log.push_str(&format!("{file_name}: ok\n")),
        Err(e) => log.push_str(&format!("{file_name}: write failed: {e}\n")),
    }
}

/// Diagnostics bundle scope (RIL-058): select snapshots/logs/config by scope, safe by default.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DiagnoseScope {
    /// Default: bundle without subscription list, runtime config, or full error logs (minimal egress surface)
    Safe,
    /// All snapshots: subscription URLs and runtime config are written with secrets still stripped (identity fields kept)
    Full,
    /// Raw bundle: no redaction -- local manual inspection only; the manifest marks it as strictly do-not-upload to AI
    Raw,
}

/// Scope parsing (`--no-redact` explicitly overrides to raw -- backward compatible with the old flag).
fn parse_diagnose_scope(scope: &str, no_redact: bool) -> Result<DiagnoseScope> {
    if no_redact {
        return Ok(DiagnoseScope::Raw);
    }
    match scope {
        "safe" => Ok(DiagnoseScope::Safe),
        "full" => Ok(DiagnoseScope::Full),
        "raw" => Ok(DiagnoseScope::Raw),
        other => {
            anyhow::bail!("unsupported diagnostics scope {other:?} (supported: safe/full/raw)")
        }
    }
}

/// Subscription/URL-like JSON egress (RIL-058): URLs inside any string value have secrets stripped
/// — userinfo credentials and token/password/secret/key/sign-style query parameters are removed
/// wholesale. Same semantics as RIL-057 `Redactor::url` (Detailed-tier strip surface):
/// secrets never leave the boundary in diagnostics exports (identity fields kept verbatim for local inspection).
fn strip_json_url_secrets(v: &mut serde_json::Value) {
    match v {
        serde_json::Value::Object(map) => {
            for (k, vv) in map.iter_mut() {
                let url_key = k.eq_ignore_ascii_case("url")
                    || k.eq_ignore_ascii_case("subscription_url")
                    || k.eq_ignore_ascii_case("webhook_url");
                if url_key {
                    if let serde_json::Value::String(text) = vv {
                        let mut red = Redactor::new(RedactionScope::Detailed);
                        *text = red.url(text);
                        continue;
                    }
                }
                strip_json_url_secrets(vv);
            }
        }
        serde_json::Value::Array(items) => {
            for item in items.iter_mut() {
                strip_json_url_secrets(item);
            }
        }
        _ => {}
    }
}

/// Error log/event egress (RIL-058): strip private-key blocks and key=value secret pairs line by line
/// and sanitize untrusted text (same semantics as RIL-057 `Redactor::error_message`).
///
/// Logs are untrusted data: they cannot be part of a diagnostics bundle in raw form.
fn sanitize_diagnostic_log(text: &str) -> String {
    // Strip multi-line PEM blocks first (block boundaries span lines -- line-by-line sanitization cannot match a full block)
    let no_pem = rillane_core::redact::strip_pem(text);
    let mut red = Redactor::new(RedactionScope::Detailed);
    no_pem
        .lines()
        .map(|line| red.error_message(line))
        .collect::<Vec<_>>()
        .join("\n")
}

fn redact_config_by_extension(raw: &str, path: &str) -> String {
    let ext = PathBuf::from(path)
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    if ext == "yaml" || ext == "yml" {
        let v: Result<serde_yaml::Value> = serde_yaml::from_str(raw).map_err(Into::into);
        if let Ok(mut v) = v {
            redact_yaml_value(&mut v);
            return serde_yaml::to_string(&v).unwrap_or_else(|_| raw.to_string());
        }
    }
    if ext == "json" {
        let v: Result<serde_json::Value> = serde_json::from_str(raw).map_err(Into::into);
        if let Ok(mut v) = v {
            redact_json_value(&mut v);
            return serde_json::to_string_pretty(&v).unwrap_or_else(|_| raw.to_string());
        }
    }
    raw.to_string()
}

fn is_secret_key(key: &str) -> bool {
    matches!(
        key,
        "admin_token"
            | "password"
            | "private_key"
            | "preshared_key"
            | "token"
            | "access_token"
            | "refresh_token"
    )
}

fn redact_yaml_value(v: &mut serde_yaml::Value) {
    match v {
        serde_yaml::Value::Mapping(map) => {
            for (k, vv) in map.iter_mut() {
                if let serde_yaml::Value::String(key) = k {
                    if is_secret_key(key) {
                        *vv = serde_yaml::Value::String("REDACTED".to_string());
                        continue;
                    }
                }
                redact_yaml_value(vv);
            }
        }
        serde_yaml::Value::Sequence(seq) => {
            for vv in seq.iter_mut() {
                redact_yaml_value(vv);
            }
        }
        _ => {}
    }
}

fn redact_json_value(v: &mut serde_json::Value) {
    match v {
        serde_json::Value::Object(map) => {
            for (k, vv) in map.iter_mut() {
                if is_secret_key(k) {
                    *vv = serde_json::Value::String("REDACTED".to_string());
                    continue;
                }
                redact_json_value(vv);
            }
        }
        serde_json::Value::Array(arr) => {
            for vv in arr.iter_mut() {
                redact_json_value(vv);
            }
        }
        _ => {}
    }
}

#[derive(Debug, Deserialize)]
struct FlowStatItem {
    ingress: String,
    egress: String,
    flows: u64,
    upstream: u64,
    downstream: u64,
}

#[derive(Debug, Deserialize)]
struct MeshNode {
    id: String,
    role: String,
    addr: String,
    capability: CapabilityDto,
    online: bool,
    last_seen_seconds: u64,
}

#[derive(Debug, Deserialize)]
struct CapabilityDto {
    bandwidth_mbps: Option<u32>,
    country: Option<String>,
    isp: Option<String>,
    tags: Vec<String>,
}

fn build_ingress_from_clash(clash: &rillane_subscription::ClashConfig) -> IngressDescriptor {
    let port = clash.mixed_port.unwrap_or(7890);
    let bind_ip = if let Some(bind) = &clash.bind_address {
        bind.clone()
    } else if clash.allow_lan {
        "0.0.0.0".to_string()
    } else {
        "127.0.0.1".to_string()
    };

    IngressDescriptor {
        name: "mixed-in".into(),
        spec: IngressConfig::Mixed {
            bind: format!("{bind_ip}:{port}"),
            auth: None,
            udp_enabled: None,
            bearer_tokens: None,
        },
    }
}

// ---------- O-slo1: group live quality ----------

/// `/routing/stats` response (rillanectl-side deserialization view of rillaned `RoutingStatsDto`)
#[derive(Debug, Deserialize)]
struct RoutingStatsResponse {
    groups: Vec<RoutingGroupQuality>,
}

#[derive(Debug, Deserialize)]
struct RoutingGroupQuality {
    name: String,
    strategy: String,
    selected: Option<String>,
    members: Vec<RoutingMemberQuality>,
}

#[derive(Debug, Deserialize)]
struct RoutingMemberQuality {
    name: String,
    #[serde(default)]
    healthy: bool,
    source: String,
    #[serde(default)]
    p95_ms: Option<u64>,
    #[serde(default)]
    loss_ratio: Option<f64>,
    #[serde(default)]
    score: Option<f64>,
    #[serde(default)]
    gate_pass: Option<bool>,
}

// ---------- O-prof1: profile scenario skeleton ----------

/// Scenario-name whitelist (O-prof1): errors name the legal values
/// dev-env shell argument parsing (closed enum, values outside the whitelist are rejected by name)
fn parse_dev_shell(s: &str) -> Result<DevShell> {
    match s {
        "bash" => Ok(DevShell::Bash),
        "zsh" => Ok(DevShell::Zsh),
        "fish" => Ok(DevShell::Fish),
        "powershell" => Ok(DevShell::PowerShell),
        "cmd" => Ok(DevShell::Cmd),
        other => anyhow::bail!("unknown shell {other:?} (bash | zsh | fish | powershell | cmd)"),
    }
}

/// ~/.ssh/config path (derived from HOME/USERPROFILE; SSH managed block write target)
fn ssh_config_path() -> Result<PathBuf> {
    let home = env::var_os("HOME")
        .or_else(|| env::var_os("USERPROFILE"))
        .context("cannot locate home directory (HOME/USERPROFILE both absent)")?;
    Ok(PathBuf::from(home).join(".ssh").join("config"))
}

/// PATH tool-presence check (RIL-147 tool-presence validation surface; appends .exe on Windows)
fn helper_present(name: &str) -> bool {
    let Some(path_var) = env::var_os("PATH") else {
        return false;
    };
    let exe_names: Vec<String> = if cfg!(windows) {
        vec![name.to_string(), format!("{name}.exe")]
    } else {
        vec![name.to_string()]
    };
    env::split_paths(&path_var).any(|dir| exe_names.iter().any(|n| dir.join(n).is_file()))
}

fn parse_profile_variant(s: &str) -> Result<String> {
    match s {
        "proxy" | "game" | "web" => Ok(s.to_string()),
        other => Err(anyhow::anyhow!(
            "unknown scenario {other} (legal values: proxy | game | web)"
        )),
    }
}

/// Scenario skeleton (O-prof1): minimal runnable config + `profile:` line, parsed via from_str
/// for validation and expansion (scenario-profiles.md §2-D2: explicit holes are filled from profile defaults) --
/// output is the fully expanded config, directly runnable as `RILLANE_CONFIG=<path> rillaned`.
fn scenario_skeleton(variant: &str) -> Result<RillaneConfig> {
    let raw = format!(
        "control:\n  api_bind: 127.0.0.1:9090\n  uds_path: null\n  admin_token: rillane\n\n\
         telemetry:\n  log_level: info\n  enable_metrics: true\n  enable_tracing: false\n\n\
         ingress:\n  - name: socks-in\n    type: socks5\n    bind: 127.0.0.1:7890\n\n\
         egress:\n  - name: direct-main\n    type: direct\n\n\
         routing:\n  default_node: direct-main\n  groups: []\n  rules: []\n\n\
         profile: {variant}\n"
    );
    RillaneConfig::from_str(&raw, Some("yaml")).context("failed to parse scenario skeleton")
}

// ---------- O-dns1: geosite/chnroutes text rule source batch import ----------

/// Source path/URL -> rule name: filename without extension (for URLs, last segment before query)
fn derive_rule_name(source: &str) -> String {
    let trimmed = source.trim_end_matches('/');
    let before_query = trimmed.split(['?', '#']).next().unwrap_or(trimmed);
    let file = before_query
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(before_query);
    let stem = file.split('.').next().unwrap_or(file);
    if stem.is_empty() {
        "imported".to_string()
    } else {
        stem.to_string()
    }
}

/// Rule source -> target-face YAML fragment + skip list (goes to stderr, stdout stays pure YAML for piping)
fn render_import_rules(
    raw: &str,
    name: &str,
    target: &str,
    face: &str,
) -> Result<(String, Vec<String>)> {
    use rillane_subscription::{parse_rule_source, to_dns_rules, to_routing_rules};
    let src = parse_rule_source(raw);
    match face {
        "routing" => {
            let rules = to_routing_rules(&src, name, target);
            if rules.is_empty() {
                anyhow::bail!(
                    "rule source has no importable entries (all comments/blank lines/skipped)"
                );
            }
            let yaml =
                serde_yaml::to_string(&rules).context("failed to serialize routing rules")?;
            Ok((yaml, src.skipped))
        }
        "dns" => {
            let group = match target {
                "domestic" => rillane_config::DnsGroup::Domestic,
                "trusted" => rillane_config::DnsGroup::Trusted,
                other => {
                    anyhow::bail!("unknown DNS group {other} (legal values: domestic | trusted)")
                }
            };
            let rules = to_dns_rules(&src, group)?;
            if rules.is_empty() {
                anyhow::bail!(
                    "rule source has no importable entries (all comments/blank lines/skipped)"
                );
            }
            let yaml = serde_yaml::to_string(&rules).context("failed to serialize DNS rules")?;
            Ok((yaml, src.skipped))
        }
        other => anyhow::bail!("unknown target face {other} (legal values: routing | dns)"),
    }
}

// ---------- O-pool3: egress connection pool CLI access ----------

/// `/egress/pool/stats` response (rillanectl-side deserialization view of rillaned `EgressPoolStatsDto`)
#[derive(Debug, Deserialize)]
struct EgressPoolStatsResponse {
    enabled: bool,
    tls_resumption: bool,
    keys: Vec<EgressPoolKeyDto>,
    counters: EgressPoolCountersDto,
    reuse_ratio: f64,
}

#[derive(Debug, Deserialize)]
struct EgressPoolKeyDto {
    key: String,
    idle: usize,
}

#[derive(Debug, Deserialize, Default)]
struct EgressPoolCountersDto {
    hit: u64,
    miss: u64,
    stale_redial: u64,
    dials_ok: u64,
    dials_err: u64,
}

fn render_pool_status(s: &EgressPoolStatsResponse) -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "egress connection pool: {} (TLS resumption: {})\n",
        if s.enabled { "enabled" } else { "disabled" },
        if s.tls_resumption { "on" } else { "off" },
    ));
    out.push_str(&format!(
        "counters: hit={} miss={} stale_redial={} dials_ok={} dials_err={}\n",
        s.counters.hit,
        s.counters.miss,
        s.counters.stale_redial,
        s.counters.dials_ok,
        s.counters.dials_err,
    ));
    out.push_str(&format!("reuse ratio: {:.3}\n", s.reuse_ratio));
    if s.keys.is_empty() {
        out.push_str("no pool keys\n");
    } else {
        out.push_str("pool keys (idle):\n");
        for k in &s.keys {
            out.push_str(&format!("  {} idle={}\n", k.key, k.idle));
        }
    }
    out
}

// ---------- O-link-obs2: switches link-change ledger ----------

/// `/mesh/switches` response (rillanectl-side deserialization view of rillaned `MeshSwitchesDto`)
#[derive(Debug, Deserialize)]
struct MeshSwitchesResponse {
    events: Vec<SwitchEventDto>,
}

#[derive(Debug, Deserialize)]
struct SwitchEventDto {
    chain_id: String,
    from_path: Vec<String>,
    to_path: Option<Vec<String>>,
    reason: String,
    detail: String,
    epoch_seconds: u64,
}

fn render_switches(events: &[SwitchEventDto]) -> String {
    if events.is_empty() {
        return "no link-switch records\n".to_string();
    }
    let mut out = String::new();
    for ev in events {
        let from = ev.from_path.join(" -> ");
        let to = ev
            .to_path
            .as_ref()
            .map(|p| p.join(" -> "))
            .unwrap_or_else(|| "(terminate)".into());
        out.push_str(&format!(
            "[{}] {} {} -> {} | {} | {}\n",
            ev.epoch_seconds, ev.chain_id, from, to, ev.reason, ev.detail
        ));
    }
    out
}

/// O-tfp1: TLS fingerprint shape preset table -- 4-dim shape_material export per preset
/// (version/suite/group/signature scheme); pairwise distinctness of presets is guaranteed by fingerprint.rs §7-3 construction.
fn render_tls_fingerprints() -> String {
    use rillane_protocols::TlsFingerprint;
    let presets = [
        TlsFingerprint::None,
        TlsFingerprint::Chrome,
        TlsFingerprint::Ios,
        TlsFingerprint::Safari,
    ];
    let mut out = String::from("TLS fingerprint shape preset table (shape_material)\n");
    out.push_str("preset      shape string (version|suite|group|signature scheme, hex)\n");
    out.push_str("----        -----------------------------------\n");
    for p in presets {
        out.push_str(&format!("{:<11} {}\n", p.as_str(), p.shape_material()));
    }
    out
}

fn render_routing_stats(groups: &[RoutingGroupQuality]) -> String {
    if groups.is_empty() {
        return "no routing groups\n".to_string();
    }
    let mut out = String::new();
    for g in groups {
        match &g.selected {
            Some(sel) => out.push_str(&format!(
                "group {} [{}] current selection: {sel}\n",
                g.name, g.strategy
            )),
            None => out.push_str(&format!("group {} [{}]\n", g.name, g.strategy)),
        }
        for m in &g.members {
            let p95 = m
                .p95_ms
                .map(|v| format!("{v}ms"))
                .unwrap_or_else(|| "-".into());
            let loss = m
                .loss_ratio
                .map(|v| format!("{:.1}%", v * 100.0))
                .unwrap_or_else(|| "-".into());
            let score = m
                .score
                .map(|v| format!("{v:.1}"))
                .unwrap_or_else(|| "-".into());
            let gate = match m.gate_pass {
                Some(true) => "pass",
                Some(false) => "FAIL",
                None => "-",
            };
            let healthy = if m.healthy { "ok" } else { "down" };
            let mark = match &g.selected {
                Some(sel) if sel == &m.name => " *",
                _ => "",
            };
            out.push_str(&format!(
                "  {}{} | {} | {} | p95={} loss={} score={} gate={}\n",
                m.name, mark, m.source, healthy, p95, loss, score, gate
            ));
        }
    }
    out
}

// ---------- P0-5 §3.2/§9-2: stats UDP section ----------

/// `/udp/stats` response (rillanectl-side deserialization view of the §9-1 structure; BTreeMap fixed order)
#[derive(Debug, Deserialize)]
struct UdpStatsDto {
    table: UdpTableDto,
    ingress: UdpIngressDto,
    mesh: Option<UdpMeshDto>,
    /// Older rillaned has no such key -> None (§3.6 cross-version tolerance)
    mesh_client: Option<UdpMeshClientDto>,
}

#[derive(Debug, Deserialize)]
struct UdpTableDto {
    sessions_active: u64,
    sessions_total: u64,
    mappings_active: i64,
    bytes_up: u64,
    bytes_down: u64,
    dropped: std::collections::BTreeMap<String, u64>,
    expired: std::collections::BTreeMap<String, u64>,
}

#[derive(Debug, Deserialize)]
struct UdpIngressDto {
    associates_active: i64,
    associates_total: u64,
    associate_rejected: u64,
    uplink_packets: u64,
    downlink_packets: u64,
}

#[derive(Debug, Deserialize)]
struct UdpMeshDto {
    forwarded_up: u64,
    forwarded_down: u64,
    flows_active: i64,
    unknown_flow: u64,
    /// P2-7 M1 §3.6: frames rejected by anti-replay window; older rillaned has no key -> default 0
    #[serde(default)]
    replay_dropped: u64,
}

/// P2-7 M1 §3.6: client bridge counters (older rillaned has no key -> Option None; field default tolerance)
#[derive(Debug, Deserialize)]
struct UdpMeshClientDto {
    dropped: u64,
    #[serde(default)]
    replay_dropped: u64,
}

/// GET {base}/udp/stats; unreachable / non-2xx / parse failure all return None (§3.2:
/// compatible with older rillaned, print a placeholder line and do not treat it as a failure)
fn fetch_udp_stats(client: &Client, token: Option<&str>, base: &str) -> Option<UdpStatsDto> {
    let mut req = client.get(format!("{base}/udp/stats"));
    if let Some(t) = token {
        req = req.header("x-admin-token", t);
    }
    let resp = req.send().ok()?;
    if !resp.status().is_success() {
        return None;
    }
    resp.json::<UdpStatsDto>().ok()
}

// App service boundary helpers (RIL-065): trace/probe/explain data access goes through the
// rillane-app operation set -- URL assembly/token injection/envelope decoding are cohesive in BlockingApp;
// only boundary answers projected to CLI form remain here (errors anyhow-ized, envelope extraction,
// enum argument parsing and explanation input construction -- all pure functions; network access and
// process exit only happen in the main dispatch arms).

/// Boundary error -> anyhow (exit code 1 path; stable code and context projected verbatim)
fn app_error_to_anyhow(err: rillane_app::AppError) -> anyhow::Error {
    match err.status {
        Some(status) => {
            anyhow::anyhow!(
                "control plane returned an error (HTTP {status}, {}): {}",
                err.code,
                err.context
            )
        }
        None => anyhow::anyhow!("{}: {}", err.code, err.context),
    }
}

/// Execute an operation and get the envelope JSON (JSON surface; SVG text body does not go through here)
fn app_json(app: &BlockingApp, op: AppOperation) -> Result<serde_json::Value> {
    let reply = app.execute(op).map_err(app_error_to_anyhow)?;
    reply
        .json()
        .cloned()
        .ok_or_else(|| anyhow::anyhow!("control plane returned a non-JSON body"))
}

/// Boundary error -> envelope for display (error paths still emit a versioned envelope -- verbatim
/// in JSON mode, projected through render_probe_error in text mode)
fn error_envelope_for_display(err: &rillane_app::AppError) -> serde_json::Value {
    serde_json::json!({
        "schema_version": 1u32,
        "error": {"code": err.code, "context": err.context},
    })
}

/// state filter parsing (value face frozen to active|closed -- invalid values never issue a request)
fn parse_state_filter(state: Option<&str>) -> Result<Option<rillane_app::ops::StateFilter>> {
    match state {
        None => Ok(None),
        Some("active") => Ok(Some(rillane_app::ops::StateFilter::Active)),
        Some("closed") => Ok(Some(rillane_app::ops::StateFilter::Closed)),
        Some(other) => anyhow::bail!("state accepts only active or closed, got {other}"),
    }
}

/// origin filter parsing (value face frozen to stream|association)
fn parse_origin_filter(origin: Option<&str>) -> Result<Option<rillane_app::ops::OriginFilter>> {
    match origin {
        None => Ok(None),
        Some("stream") => Ok(Some(rillane_app::ops::OriginFilter::Stream)),
        Some("association") => Ok(Some(rillane_app::ops::OriginFilter::Association)),
        Some(other) => anyhow::bail!("origin accepts only stream or association, got {other}"),
    }
}

/// Explicit-absence answer (projection of the absence object from a found:false envelope)
#[derive(Debug, Clone, PartialEq, Eq)]
struct TraceAbsentAnswer {
    code: String,
    note: String,
    collector: serde_json::Value,
}

/// Extract explicit absence from a response envelope (only found:false counts -- other shapes do not)
fn trace_absence(v: &serde_json::Value) -> Option<TraceAbsentAnswer> {
    if v.get("found").and_then(|f| f.as_bool()) != Some(false) {
        return None;
    }
    let absence = v.get("absence")?;
    Some(TraceAbsentAnswer {
        code: absence
            .get("code")
            .and_then(|c| c.as_str())
            .unwrap_or("unknown")
            .to_string(),
        note: absence
            .get("note")
            .and_then(|n| n.as_str())
            .unwrap_or("")
            .to_string(),
        collector: absence.get("collector").cloned().unwrap_or_default(),
    })
}

/// Absence answer text (fixed note carried verbatim -- no record != no packet sent)
fn render_trace_absent(id: &str, absent: &TraceAbsentAnswer) -> String {
    format!(
        "flow {id}: explicit absence ({})\n{}\ncollector: {}\n",
        absent.code,
        absent.note,
        serde_json::to_string(&absent.collector).unwrap_or_default()
    )
}

/// List text: header + per-row summary + total (empty items = no invented rows for no matches)
fn render_trace_list(v: &serde_json::Value) -> String {
    let items = v.get("items").and_then(|i| i.as_array());
    let Some(items) = items else {
        return "trace list: response missing items field\n".into();
    };
    if items.is_empty() {
        return "no matching traces (tracing disabled or no connection instrumentation yet)\n"
            .into();
    }
    let mut out = String::from("FLOW\tORIGIN\tSTATE\tEVENTS\tGENERATION\tLAST\n");
    for item in items {
        let flow = item.get("flow").and_then(|x| x.as_str()).unwrap_or("-");
        let origin = item.get("origin").and_then(|x| x.as_str()).unwrap_or("-");
        let state = item.get("state").and_then(|x| x.as_str()).unwrap_or("-");
        let events = item.get("events").and_then(|x| x.as_u64()).unwrap_or(0);
        let generation = item
            .get("generation")
            .and_then(|x| x.as_str())
            .unwrap_or("-");
        let last = item
            .get("last_code")
            .and_then(|x| x.as_str())
            .unwrap_or("-");
        out.push_str(&format!(
            "{flow}\t{origin}\t{state}\t{events}\t{generation}\t{last}\n"
        ));
    }
    if let Some(total) = v.get("total_matching").and_then(|t| t.as_u64()) {
        let offset = v.get("offset").and_then(|t| t.as_u64()).unwrap_or(0);
        out.push_str(&format!("{total} matches, offset={offset}\n"));
    }
    out
}

/// Single event line (shared by flow detail and events incremental output)
fn trace_event_line(event: &serde_json::Value) -> String {
    let seq = event.get("seq").and_then(|x| x.as_u64()).unwrap_or(0);
    let stage = event.get("stage").and_then(|x| x.as_str()).unwrap_or("-");
    let code = event.get("code").and_then(|x| x.as_str()).unwrap_or("-");
    let evidence = event
        .get("evidence")
        .and_then(|x| x.as_str())
        .unwrap_or("-");
    let attempt = event
        .get("attempt")
        .and_then(|x| x.as_u64())
        .map(|a| a.to_string())
        .unwrap_or_else(|| "-".into());
    let mono = event
        .get("monotonic_ms")
        .and_then(|x| x.as_u64())
        .unwrap_or(0);
    let wall = event.get("wall_ms").and_then(|x| x.as_u64()).unwrap_or(0);
    let detail = event.get("detail").and_then(|x| x.as_str()).unwrap_or("");
    format!(
        "  #{seq} {stage} {code} evidence={evidence} attempt={attempt} mono={mono} wall={wall} {detail}\n"
    )
}

/// Flow detail text: header (flow/origin/generation/closed) + all event lines
fn render_trace_flow(v: &serde_json::Value) -> String {
    let trace = v.get("trace").unwrap_or(&serde_json::Value::Null);
    let flow = trace.get("flow").and_then(|x| x.as_str()).unwrap_or("-");
    let origin = trace.get("origin").and_then(|x| x.as_str()).unwrap_or("-");
    let generation = trace
        .get("generation")
        .and_then(|x| x.as_str())
        .unwrap_or("-");
    let closed = trace
        .get("closed")
        .and_then(|x| x.as_bool())
        .unwrap_or(false);
    let mut out = format!("flow {flow} origin={origin} generation={generation} closed={closed}\n");
    if let Some(events) = trace.get("events").and_then(|e| e.as_array()) {
        for event in events {
            out.push_str(&trace_event_line(event));
        }
    }
    out
}

/// Interactive path inspection text (RIL-063): header + config source attribution (generation +
/// plan-plane events verbatim -- attribution reads the trace, rules are not re-evaluated in the CLI)
/// and lane expansion (same lane grouping `lane_of_stage` as the path diagram; unknown stages listed
/// explicitly, never guessed) + per-lane drill-down pointers (incremental page/path diagram --
/// no second data-fetch path is invented for the inspection surface)
fn render_trace_inspect(v: &serde_json::Value) -> String {
    let trace = v.get("trace").unwrap_or(&serde_json::Value::Null);
    let flow = trace.get("flow").and_then(|x| x.as_str()).unwrap_or("-");
    let origin = trace.get("origin").and_then(|x| x.as_str()).unwrap_or("-");
    let generation = trace
        .get("generation")
        .and_then(|x| x.as_str())
        .unwrap_or("-");
    let closed = trace
        .get("closed")
        .and_then(|x| x.as_bool())
        .unwrap_or(false);
    let events = trace
        .get("events")
        .and_then(|e| e.as_array())
        .cloned()
        .unwrap_or_default();
    let mut out = format!(
        "flow {flow} origin={origin} generation={generation} closed={closed} events={}\n",
        events.len()
    );
    // Config source attribution
    out.push_str("config source (generation + plan-plane events, verbatim):\n");
    let mut plan_any = false;
    for event in &events {
        let stage = event.get("stage").and_then(|x| x.as_str()).unwrap_or("");
        if rillane_core::trace_svg::lane_of_stage(stage) == Some("plan") {
            plan_any = true;
            out.push_str(&trace_event_line(event));
        }
    }
    if !plan_any {
        out.push_str("  (no plan-plane events -- trace did not record rule evaluation)\n");
    }
    if generation != "-" {
        out.push_str(&format!(
            "  replay check: rillanectl explain --generation {generation} <host> --port N --proto tcp|udp|quic\n"
        ));
    }
    // Lane expansion (l3/plan/conn share the path-diagram lanes; unknown stages listed separately)
    out.push_str("lane expansion (same lanes as the path diagram):\n");
    let mut lanes: [(&str, Vec<u64>); 4] = [
        ("l3", Vec::new()),
        ("plan", Vec::new()),
        ("conn", Vec::new()),
        ("unknown", Vec::new()),
    ];
    for event in &events {
        let stage = event.get("stage").and_then(|x| x.as_str()).unwrap_or("");
        let seq = event.get("seq").and_then(|x| x.as_u64()).unwrap_or(0);
        let lane = rillane_core::trace_svg::lane_of_stage(stage).unwrap_or("unknown");
        let slot = lanes
            .iter_mut()
            .find(|(name, _)| *name == lane)
            .expect("lane set is fixed at four lanes");
        slot.1.push(seq);
    }
    for (name, seqs) in &lanes {
        if seqs.is_empty() {
            out.push_str(&format!("  {name}: no events\n"));
        } else {
            out.push_str(&format!(
                "  {name}: {} events (seq {}..{})\n",
                seqs.len(),
                seqs[0],
                seqs[seqs.len() - 1]
            ));
        }
    }
    // Drill-down pointers
    if let Some(last) = events
        .last()
        .and_then(|e| e.get("seq"))
        .and_then(|s| s.as_u64())
    {
        out.push_str(&format!(
            "per-lane drill-down: rillanectl trace events {flow} --from-seq {} --limit 200; path diagram: rillanectl trace flow {flow} --svg\n",
            last + 1
        ));
    }
    out
}

/// Events incremental text: header (flow/from_seq/count) + event lines
fn render_trace_events(v: &serde_json::Value) -> String {
    let flow = v.get("flow").and_then(|x| x.as_str()).unwrap_or("-");
    let from_seq = v.get("from_seq").and_then(|x| x.as_u64()).unwrap_or(0);
    let count = v
        .get("events")
        .and_then(|e| e.as_array())
        .map(|a| a.len())
        .unwrap_or(0);
    let mut out = format!("flow {flow} from_seq={from_seq} count={count}\n");
    if let Some(events) = v.get("events").and_then(|e| e.as_array()) {
        for event in events {
            out.push_str(&trace_event_line(event));
        }
    }
    out
}

/// Extract the scheme://host portion from a full URL (§3.2: UDP section shares the /flows base derivation)
fn url_base(url: &str) -> String {
    let (scheme, rest) = match url.split_once("://") {
        Some((s, r)) => (s, r),
        None => ("http", url),
    };
    let host = rest.split('/').next().unwrap_or(rest);
    format!("{scheme}://{host}")
}

// ---------- Probe CLI pure helpers (RIL-061): usage validation/request/rendering all extracted
// as pure functions for unit tests -- network access and process exit only happen in main dispatch arms ----------

/// Job ID parsing (non-negative integer; clap argument-error exit codes would override the frozen
/// absence code 2 -- manual parsing routes invalid IDs to exit code 1)
fn parse_probe_id(id: &str) -> Result<u64> {
    id.parse::<u64>()
        .with_context(|| format!("job ID must be a non-negative integer (got {id})"))
}

/// CLI kind/args -> boundary submission spec (kind/arg pairing/addr parseable validation --
/// invalid values never issue a request, exit code 1; isomorphic to the control-plane submit body)
fn build_probe_spec(
    kind: &str,
    host: Option<&str>,
    addr: Option<&str>,
    payload_len: usize,
) -> Result<rillane_app::ops::ProbeJobSpec> {
    match kind {
        "dns" => {
            let h = host
                .map(str::trim)
                .filter(|h| !h.is_empty())
                .ok_or_else(|| anyhow::anyhow!("kind=dns requires --host"))?;
            Ok(rillane_app::ops::ProbeJobSpec::Dns {
                host: h.to_string(),
            })
        }
        "connect" => {
            let a = addr.ok_or_else(|| anyhow::anyhow!("kind=connect requires --addr"))?;
            let parsed: std::net::SocketAddr = a
                .parse()
                .with_context(|| format!("--addr must be ip:port (got {a})"))?;
            Ok(rillane_app::ops::ProbeJobSpec::Connect {
                addr: parsed.to_string(),
            })
        }
        "udp-echo" => {
            let a = addr.ok_or_else(|| anyhow::anyhow!("kind=udp-echo requires --addr"))?;
            let parsed: std::net::SocketAddr = a
                .parse()
                .with_context(|| format!("--addr must be ip:port (got {a})"))?;
            if payload_len == 0 {
                anyhow::bail!("--payload-len must be >= 1");
            }
            Ok(rillane_app::ops::ProbeJobSpec::UdpEcho {
                addr: parsed.to_string(),
                payload_len,
            })
        }
        other => anyhow::bail!("kind accepts only dns|connect|udp-echo, got {other}"),
    }
}

/// explain CLI optional argument bundle (RIL-065): pack optional surface into a struct passed as
/// one argument -- construction and validation live together, leaving only the required triple
/// in the function signature
struct ExplainCliArgs<'a> {
    ingress: Option<&'a str>,
    generation: Option<&'a str>,
    domain_source: &'a str,
    process_name: Option<&'a str>,
    process_path: Option<&'a str>,
    annotations: &'a [String],
}

/// CLI args -> explain input (RIL-065): proto/domain-source value faces are frozen, annotations
/// parsed key by key as k=v -- invalid values never issue a request (exit code 1); generation
/// default = unpinned generation (labeled unpinned honestly, never passed off as a specific generation)
fn build_explain_input(
    host: &str,
    port: u16,
    proto: &str,
    args: &ExplainCliArgs<'_>,
) -> Result<rillane_routing::ExplainInput> {
    let proto_lower = proto.to_ascii_lowercase();
    if !matches!(proto_lower.as_str(), "tcp" | "udp" | "quic") {
        anyhow::bail!("proto accepts only tcp|udp|quic, got {proto}");
    }
    let source = match args.domain_source {
        "unknown" => rillane_routing::DomainSource::Unknown,
        "user_provided" => rillane_routing::DomainSource::UserProvided,
        "dns_observed" => rillane_routing::DomainSource::DnsObserved,
        "sniffed" => rillane_routing::DomainSource::Sniffed,
        other => anyhow::bail!(
            "domain-source accepts only unknown|user_provided|dns_observed|sniffed, got {other}"
        ),
    };
    let mut map = std::collections::BTreeMap::new();
    for kv in args.annotations {
        let (key, value) = kv
            .split_once('=')
            .ok_or_else(|| anyhow::anyhow!("--annotation must be k=v (got {kv})"))?;
        map.insert(key.to_string(), value.to_string());
    }
    let process = if args.process_name.is_none() && args.process_path.is_none() {
        None
    } else {
        Some(rillane_routing::ProcessEvidence {
            name: args.process_name.map(String::from),
            path: args.process_path.map(String::from),
        })
    };
    Ok(rillane_routing::ExplainInput {
        generation_id: args.generation.unwrap_or("unpinned").to_string(),
        ingress: args.ingress.map(String::from),
        host: host.to_string(),
        port,
        proto: proto_lower,
        domain_source: source,
        process,
        annotations: map,
    })
}

/// Explanation answer text shape (RIL-065): certainty level/match source/predicted egress/evidence
/// gaps all stated explicitly -- conditional results never posed as certain, no egress line invented
/// when there is no prediction
fn render_explanation(v: &serde_json::Value) -> String {
    let e = &v["explanation"];
    let mut out = String::new();
    let target = format!(
        "{}:{}/{}",
        e["target"]["host"].as_str().unwrap_or("-"),
        e["target"]["port"].as_u64().unwrap_or(0),
        e["target"]["proto"].as_str().unwrap_or("-"),
    );
    out.push_str(&format!(
        "explain {} (domain_source: {})\n",
        target,
        e["domain_source"].as_str().unwrap_or("-"),
    ));
    out.push_str(&format!(
        "certainty: {}\n",
        e["certainty"].as_str().unwrap_or("-"),
    ));
    if let Some(m) = e["matched_by"].as_str() {
        out.push_str(&format!("matched: {m}\n"));
    }
    if let Some(r) = e["reject"].as_str() {
        out.push_str(&format!("rejected: {r}\n"));
    }
    if let Some(err) = e["error"].as_str() {
        out.push_str(&format!("error: {err}\n"));
    }
    let predicted = &e["predicted"];
    if !predicted.is_null() {
        if let Some(chain) = predicted["group_chain"].as_array() {
            let names: Vec<&str> = chain.iter().filter_map(|n| n.as_str()).collect();
            if !names.is_empty() {
                out.push_str(&format!("group chain: {}\n", names.join(" -> ")));
            }
        }
        if let Some(node) = predicted["node"].as_str() {
            out.push_str(&format!("predicted node: {node}\n"));
        } else if let Some(pool) = predicted["member_pool"].as_array() {
            let names: Vec<&str> = pool.iter().filter_map(|n| n.as_str()).collect();
            if !names.is_empty() {
                out.push_str(&format!("candidate pool: {}\n", names.join(", ")));
            }
        }
        if let Some(reason) = predicted["unavailable_reason"].as_str() {
            out.push_str(&format!("egress unavailable: {reason}\n"));
        }
        if let Some(note) = predicted["note"].as_str() {
            out.push_str(&format!("note: {note}\n"));
        }
    } else {
        out.push_str("predicted egress: none (no egress matched -- rejection or error above)\n");
    }
    let unknowns = e["unknowns"].as_array().map(|a| a.len()).unwrap_or(0);
    if unknowns > 0 {
        out.push_str(&format!("{unknowns} evidence gap(s):\n"));
        for u in e["unknowns"].as_array().into_iter().flatten() {
            let field = u["field"].as_str().unwrap_or("-");
            let reason = u["reason"].as_str().unwrap_or("");
            out.push_str(&format!("  - {field}: {reason}\n"));
        }
    }
    let notes = e["notes"].as_array().map(|a| a.len()).unwrap_or(0);
    if notes > 0 {
        out.push_str(&format!("{notes} note(s):\n"));
        for n in e["notes"].as_array().into_iter().flatten() {
            if let Some(text) = n.as_str() {
                out.push_str(&format!("  - {text}\n"));
            }
        }
    }
    out.push_str(&format!(
        "input digest: {}\n",
        e["input_digest"].as_str().unwrap_or("-"),
    ));
    out
}

/// Error envelope readable form (error.code + context; non-JSON carried verbatim)
fn render_probe_error(v: &serde_json::Value, raw: &str) -> String {
    let code = v
        .get("error")
        .and_then(|e| e.get("code"))
        .and_then(|c| c.as_str())
        .unwrap_or("-");
    let context = v
        .get("error")
        .and_then(|e| e.get("context"))
        .and_then(|c| c.as_str())
        .unwrap_or("");
    if code == "-" {
        // Non-JSON/no envelope: carry a truncated verbatim excerpt (no invented semantics)
        raw.chars().take(200).collect()
    } else {
        format!("{code}: {context}")
    }
}

/// Measurement text (outcome's three-way marker stated line by line -- no fabricated RTT when
/// there is no reply, loss computable from counters, no path/hop inference at all)
fn probe_outcome_line(outcome: &serde_json::Value) -> String {
    let measurement = outcome
        .get("measurement")
        .and_then(|x| x.as_str())
        .unwrap_or("-");
    let rtt = outcome
        .get("rtt_ms")
        .map(|x| {
            x.as_u64()
                .map(|n| format!("{n}ms"))
                .unwrap_or_else(|| "none".into())
        })
        .unwrap_or_else(|| "-".into());
    match measurement {
        "dns" => {
            let resolved = outcome
                .get("resolved")
                .and_then(|r| r.as_array())
                .map(|a| {
                    a.iter()
                        .map(|x| x.as_str().unwrap_or("?").to_string())
                        .collect::<Vec<_>>()
                        .join(",")
                })
                .unwrap_or_default();
            format!("    measurement=dns resolved={resolved} rtt={rtt}\n")
        }
        "connect" => format!("    measurement=connect rtt={rtt}\n"),
        "udp_echo" => {
            let sent = outcome.get("sent").and_then(|x| x.as_u64()).unwrap_or(0);
            let replies = outcome.get("replies").and_then(|x| x.as_u64()).unwrap_or(0);
            let payload = outcome
                .get("payload_len")
                .and_then(|x| x.as_u64())
                .unwrap_or(0);
            let loss = outcome
                .get("loss_ratio")
                .map(|x| {
                    x.as_f64()
                        .map(|f| format!("{f}"))
                        .unwrap_or_else(|| "none".into())
                })
                .unwrap_or_else(|| "-".into());
            format!("    measurement=udp_echo sent={sent} replies={replies} loss={loss} rtt={rtt} payload={payload}B\n")
        }
        other => format!("    measurement={other}\n"),
    }
}

/// Single job text: header (id/target/state/timestamps) + failure line + measurement line
fn render_probe_job(v: &serde_json::Value) -> String {
    let job = v.get("job").unwrap_or(v);
    let id = job.get("id").and_then(|x| x.as_u64()).unwrap_or(0);
    let target = job.get("target").and_then(|x| x.as_str()).unwrap_or("-");
    let state = job.get("state").and_then(|x| x.as_str()).unwrap_or("-");
    let submitted = job
        .get("submitted_unix_ms")
        .and_then(|x| x.as_u64())
        .unwrap_or(0);
    let finished = job
        .get("finished_unix_ms")
        .and_then(|x| x.as_u64())
        .map(|n| n.to_string())
        .unwrap_or_else(|| "-".into());
    let mut out =
        format!("job {id} {target}\n  state={state} submitted={submitted} finished={finished}\n");
    match job.get("failure") {
        Some(f) if !f.is_null() => {
            let code = f.get("code").and_then(|x| x.as_str()).unwrap_or("-");
            let detail = f.get("detail").and_then(|x| x.as_str()).unwrap_or("");
            out.push_str(&format!("  failure: {code} {detail}\n"));
        }
        _ => out.push_str("  failure: none\n"),
    }
    match job.get("outcome") {
        Some(o) if !o.is_null() => {
            out.push_str("  outcome:\n");
            out.push_str(&probe_outcome_line(o));
        }
        _ => out.push_str("  outcome: none (unfinished/failed/cancelled -- no measurement)\n"),
    }
    out
}

/// List text: limits line + header + per-job rows (empty jobs = no invented rows)
fn render_probe_list(v: &serde_json::Value) -> String {
    let limits = v.get("limits");
    let max_active = limits
        .and_then(|l| l.get("max_active"))
        .and_then(|x| x.as_u64())
        .unwrap_or(0);
    let timeout = limits
        .and_then(|l| l.get("job_timeout_ms"))
        .and_then(|x| x.as_u64())
        .unwrap_or(0);
    let udp_max = limits
        .and_then(|l| l.get("udp_payload_max_bytes"))
        .and_then(|x| x.as_u64())
        .unwrap_or(0);
    let budget = limits
        .and_then(|l| l.get("byte_budget"))
        .and_then(|x| x.as_u64())
        .unwrap_or(0);
    let mut out = format!(
        "limits: max_active={max_active} timeout={timeout}ms udp_max={udp_max}B budget={budget}B\n"
    );
    let jobs = v.get("jobs").and_then(|j| j.as_array());
    let Some(jobs) = jobs else {
        return out;
    };
    if jobs.is_empty() {
        out.push_str("no probe jobs (submit one with probe submit)\n");
        return out;
    }
    out.push_str("ID\tTARGET\tSTATE\tSUBMITTED\tFINISHED\n");
    for job in jobs {
        let id = job.get("id").and_then(|x| x.as_u64()).unwrap_or(0);
        let target = job.get("target").and_then(|x| x.as_str()).unwrap_or("-");
        let state = job.get("state").and_then(|x| x.as_str()).unwrap_or("-");
        let submitted = job
            .get("submitted_unix_ms")
            .and_then(|x| x.as_u64())
            .unwrap_or(0);
        let finished = job
            .get("finished_unix_ms")
            .and_then(|x| x.as_u64())
            .map(|n| n.to_string())
            .unwrap_or_else(|| "-".into());
        out.push_str(&format!(
            "{id}\t{target}\t{state}\t{submitted}\t{finished}\n"
        ));
    }
    out
}

// ---------- network-route.md §4: route output rendering (pure functions, consumed by §7.1 assertions) ----------

/// step array -> per-row argv table (two-space indent, argv joined by spaces; missing key/non-array -> empty table)
fn step_argv_lines(steps: Option<&serde_json::Value>) -> Vec<String> {
    let mut lines = Vec::new();
    if let Some(arr) = steps.and_then(|s| s.as_array()) {
        for step in arr {
            if let Some(argv) = step.get("argv").and_then(|a| a.as_array()) {
                lines.push(format!(
                    "  {}",
                    argv.iter()
                        .map(|v| v.as_str().unwrap_or(""))
                        .collect::<Vec<_>>()
                        .join(" ")
                ));
            }
        }
    }
    lines
}

/// route status rendering (§4: four device-state lines mode/device/mtu/up + applied argv table;
/// missing-key tolerance -- unknown/false placeholders, loosely aligned with §3 response shape)
fn render_route_status(v: &serde_json::Value) -> String {
    let mut out = format!(
        "mode: {}\ndevice: {}\nmtu: {}\nup: {}\n",
        v.get("mode").and_then(|m| m.as_str()).unwrap_or("unknown"),
        v.get("device")
            .and_then(|d| d.as_str())
            .unwrap_or("unknown"),
        v.get("mtu")
            .and_then(|m| m.as_u64())
            .map_or("unknown".to_string(), |m| m.to_string()),
        v.get("up").and_then(|u| u.as_bool()).unwrap_or(false)
    );
    out.push_str("applied:\n");
    for line in step_argv_lines(v.get("applied")) {
        out.push_str(&line);
        out.push('\n');
    }
    out
}

/// P2-7 M0 §2.3: `mtls revoke status` rendering (pure function, called directly by tests).
/// Shape: static count line + file status line (null -> not-configured placeholder) + per-entry revoked.
fn render_mtls_revoked(v: &serde_json::Value) -> String {
    let mut out = format!(
        "static: {}\n",
        v.get("static_count").and_then(|n| n.as_u64()).unwrap_or(0)
    );
    match v.get("file") {
        Some(f) if !f.is_null() => {
            let loaded = f.get("loaded").and_then(|b| b.as_bool()).unwrap_or(false);
            let error = f
                .get("error")
                .and_then(|e| e.as_str())
                .filter(|e| !e.is_empty())
                .unwrap_or("(none)");
            out.push_str(&format!(
                "file: {} (loaded={} mtime={} entries={} error={})\n",
                f.get("path").and_then(|p| p.as_str()).unwrap_or("unknown"),
                loaded,
                f.get("mtime_secs").and_then(|m| m.as_u64()).unwrap_or(0),
                f.get("count").and_then(|c| c.as_u64()).unwrap_or(0),
                error,
            ));
            if let Some(entries) = f.get("entries").and_then(|e| e.as_array()) {
                for e in entries {
                    if let Some(id) = e.as_str() {
                        out.push_str(&format!("  revoked: {id}\n"));
                    }
                }
            }
        }
        _ => out.push_str("file: (RILLANE_MESH_MTLS_REVOKED_NODES_FILE not set)\n"),
    }
    out
}

/// §9-2 UDP section rendering (pure function, called directly by tests). Zero-value lines still print
/// (same calibration as §6-2 "the sequence does not disappear because a switch is off", no branching
/// on the render side); dropped/expired use a fixed order listing only non-zero reasons, all-zero
/// prints `(none)`; mesh disabled prints a placeholder (distinguishable from a zero-traffic object).
fn render_udp_section(s: &UdpStatsDto) -> String {
    let mut out = String::from("UDP:\n");
    push_udp_line(
        &mut out,
        "sessions",
        format!(
            "{} active / {} total (mappings {} active)",
            s.table.sessions_active, s.table.sessions_total, s.table.mappings_active
        ),
    );
    push_udp_line(
        &mut out,
        "relay",
        format!(
            "{} up / {} down ({} / {} packets)",
            format_bytes(s.table.bytes_up),
            format_bytes(s.table.bytes_down),
            s.ingress.uplink_packets,
            s.ingress.downlink_packets
        ),
    );
    push_udp_line(
        &mut out,
        "associates",
        format!(
            "{} active / {} total ({} rejected)",
            s.ingress.associates_active, s.ingress.associates_total, s.ingress.associate_rejected
        ),
    );
    push_udp_line(&mut out, "dropped", render_reason_map(&s.table.dropped));
    push_udp_line(&mut out, "expired", render_reason_map(&s.table.expired));
    match &s.mesh {
        Some(m) => push_udp_line(
            &mut out,
            "mesh",
            format!(
                "{} up / {} down (flows {}, unknown_flow {}, replay_dropped {})",
                m.forwarded_up, m.forwarded_down, m.flows_active, m.unknown_flow, m.replay_dropped
            ),
        ),
        None => push_udp_line(&mut out, "mesh", "(face disabled)".to_string()),
    }
    // P2-7 M1 §3.6: client bridge counters render only when present (old rillaned lacks the key -> skip)
    if let Some(mc) = &s.mesh_client {
        push_udp_line(
            &mut out,
            "mesh_client",
            format!(
                "{} dropped ({} replay_dropped)",
                mc.dropped, mc.replay_dropped
            ),
        );
    }
    out
}

fn push_udp_line(out: &mut String, label: &str, rest: String) {
    out.push_str(&format!("  {label:<12}{rest}\n"));
}

/// reason map rendering: fixed order (BTreeMap) lists only non-zero; all-zero prints `(none)`
fn render_reason_map(m: &std::collections::BTreeMap<String, u64>) -> String {
    let parts: Vec<String> = m
        .iter()
        .filter(|(_, v)| **v != 0)
        .map(|(k, v)| format!("{k}={v}"))
        .collect();
    if parts.is_empty() {
        "(none)".to_string()
    } else {
        parts.join(" ")
    }
}

fn format_bytes(n: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
    let mut v = n as f64;
    let mut i = 0usize;
    while v >= 1024.0 && i < UNITS.len() - 1 {
        v /= 1024.0;
        i += 1;
    }
    if i == 0 {
        format!("{n} B")
    } else {
        format!("{v:.1} {}", UNITS[i])
    }
}

/// Minimal hex decoding (P0-5 §3.3 `--payload-hex`; no new dependency, tolerates whitespace)
fn decode_hex(raw: &str) -> Result<Vec<u8>> {
    let s: String = raw.chars().filter(|c| !c.is_whitespace()).collect();
    if !s.len().is_multiple_of(2) {
        anyhow::bail!("--payload-hex length must be even: {s}");
    }
    (0..s.len())
        .step_by(2)
        .map(|i| {
            u8::from_str_radix(&s[i..i + 2], 16)
                .with_context(|| format!("invalid hex: {}", &s[i..i + 2]))
        })
        .collect()
}

/// Duration argument parsing (accepts 3 / 3s / 250ms / 2m; udp-probe `--timeout` defaults to 3s)
fn parse_duration_arg(raw: &str) -> Result<Duration> {
    let t = raw.trim();
    let split = t.find(|c: char| c.is_ascii_alphabetic()).unwrap_or(t.len());
    let (num, unit) = t.split_at(split);
    let n: f64 = num
        .parse()
        .with_context(|| format!("failed to parse duration number: {raw}"))?;
    let secs = match unit {
        "" | "s" => n,
        "ms" => n / 1000.0,
        "m" => n * 60.0,
        other => anyhow::bail!("unsupported duration unit {other:?} (supported: s/ms/m)"),
    };
    Ok(Duration::from_secs_f64(secs))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// RIL-147: dev-env shell whitelist parsing (valid/invalid two states)
    #[test]
    fn dev_shell_parse_whitelist() {
        for (name, want) in [
            ("bash", DevShell::Bash),
            ("zsh", DevShell::Zsh),
            ("fish", DevShell::Fish),
            ("powershell", DevShell::PowerShell),
            ("cmd", DevShell::Cmd),
        ] {
            assert_eq!(parse_dev_shell(name).expect("valid"), want);
        }
        assert!(
            parse_dev_shell("pwsh").is_err(),
            "rejected outside whitelist"
        );
        assert!(parse_dev_shell("").is_err());
    }

    /// RIL-147: tool presence check -- a missing tool returns false (no false positive)
    #[test]
    fn helper_present_reports_missing_tool() {
        assert!(
            !helper_present("rillane-definitely-missing-tool-xyz"),
            "a nonexistent tool must be reported absent"
        );
    }

    /// §9-1 verbatim response sample (numbers are illustrative)
    const SAMPLE: &str = r#"{
      "table": {
        "sessions_active": 3, "sessions_total": 128, "mappings_active": 7,
        "reroutes": 2, "bytes_up": 1048576, "bytes_down": 2097152,
        "dropped": {"session_limit": 0, "mapping_limit": 0, "no_binding": 0,
                    "shutting_down": 0, "send_failed": 1, "downlink_full": 0},
        "expired": {"idle": 120, "lifetime": 0, "revoked": 1}
      },
      "ingress": {
        "associates_active": 3, "associates_total": 45, "associate_rejected": 2,
        "associate_errors": 0, "uplink_packets": 1024, "downlink_packets": 980,
        "frag_dropped": 0, "source_dropped": 0, "malformed_dropped": 0
      },
      "mesh": {
        "forwarded_up": 512, "forwarded_down": 480, "malformed": 0,
        "unknown_flow": 3, "evicted": 0, "flows_active": 4, "replay_dropped": 2
      },
      "mesh_client": {"dropped": 5, "replay_dropped": 1}
    }"#;

    /// §10-S5 test 4: §9-1 JSON -> §9-2 text asserted line by line (pure function, zero network)
    #[test]
    fn stats_udp_section_render() {
        let stats: UdpStatsDto = serde_json::from_str(SAMPLE).unwrap();
        let rendered = render_udp_section(&stats);
        let expected = [
            "UDP:",
            "  sessions    3 active / 128 total (mappings 7 active)",
            "  relay       1.0 MiB up / 2.0 MiB down (1024 / 980 packets)",
            "  associates  3 active / 45 total (2 rejected)",
            "  dropped     send_failed=1",
            "  expired     idle=120 revoked=1",
            "  mesh        512 up / 480 down (flows 4, unknown_flow 3, replay_dropped 2)",
            "  mesh_client 5 dropped (1 replay_dropped)",
        ]
        .join("\n");
        assert_eq!(renderled(rendered), expected);
        // P2-7 M1 §3.6: assembled mesh_client renders; old rillaned lacking the key -> whole line skipped
        assert!(stats.mesh.is_some());
        assert!(stats.mesh_client.is_some());

        // all-zero + mesh null: zero-value lines still print (§9-2 note), all-zero reasons (none), face placeholder
        let zero: UdpStatsDto = serde_json::from_str(
            r#"{"table":{"sessions_active":0,"sessions_total":0,"mappings_active":0,
                "bytes_up":0,"bytes_down":0,
                "dropped":{"session_limit":0,"mapping_limit":0,"no_binding":0,
                           "shutting_down":0,"send_failed":0,"downlink_full":0},
                "expired":{"idle":0,"lifetime":0,"revoked":0}},
              "ingress":{"associates_active":0,"associates_total":0,"associate_rejected":0,
                "uplink_packets":0,"downlink_packets":0},
              "mesh":null}"#,
        )
        .unwrap();
        let r2 = render_udp_section(&zero);
        assert!(r2.contains("  sessions    0 active / 0 total (mappings 0 active)"));
        assert!(r2.contains("  relay       0 B up / 0 B down (0 / 0 packets)"));
        assert!(r2.contains("  dropped     (none)"));
        assert!(r2.contains("  expired     (none)"));
        assert!(r2.contains("  mesh        (face disabled)"));

        // Old-rillaned compatibility (§3.6): mesh/mesh_client missing replay_dropped -> default 0
        let legacy: UdpStatsDto = serde_json::from_str(
            r#"{"table":{"sessions_active":0,"sessions_total":0,"mappings_active":0,
                "bytes_up":0,"bytes_down":0,"dropped":{},"expired":{}},
              "ingress":{"associates_active":0,"associates_total":0,"associate_rejected":0,
                "uplink_packets":0,"downlink_packets":0},
              "mesh":{"forwarded_up":1,"forwarded_down":1,"flows_active":1,
                      "unknown_flow":0},
              "mesh_client":{"dropped":0}}"#,
        )
        .unwrap();
        assert_eq!(legacy.mesh.as_ref().unwrap().replay_dropped, 0);
        assert_eq!(legacy.mesh_client.as_ref().unwrap().replay_dropped, 0);
    }

    fn renderled(s: String) -> String {
        s.trim_end().to_string()
    }

    #[test]
    fn url_base_strips_path() {
        assert_eq!(
            url_base("http://127.0.0.1:9090/flows"),
            "http://127.0.0.1:9090"
        );
        assert_eq!(url_base("http://127.0.0.1:9090"), "http://127.0.0.1:9090");
        assert_eq!(url_base("127.0.0.1:9090/flows"), "http://127.0.0.1:9090");
    }

    /// network-route.md §7.1 CLI assembly assertions (no real send): three route actions' argument shapes --
    /// --endpoint/--config pass-through, apply --dry-run switch, default dry_run=false
    #[test]
    fn route_command_parse_shapes() {
        let cli = Cli::parse_from(["rillanectl", "route", "status"]);
        assert!(matches!(
            &cli.command,
            Command::Route {
                endpoint: None,
                command: RouteCommand::Status
            }
        ));

        let cli = Cli::parse_from([
            "rillanectl",
            "--config",
            "x.yaml",
            "route",
            "--endpoint",
            "http://127.0.0.1:9090",
            "apply",
            "--dry-run",
        ]);
        assert!(matches!(
            &cli.command,
            Command::Route {
                endpoint: Some(e),
                command: RouteCommand::Apply { dry_run: true },
            } if e == "http://127.0.0.1:9090"
        ));
        assert_eq!(cli.config, "x.yaml");

        let cli = Cli::parse_from(["rillanectl", "route", "clear"]);
        assert!(matches!(
            &cli.command,
            Command::Route {
                endpoint: None,
                command: RouteCommand::Clear
            }
        ));

        // apply defaults to real execution (dry_run=false)
        let cli = Cli::parse_from(["rillanectl", "route", "apply"]);
        assert!(matches!(
            &cli.command,
            Command::Route {
                endpoint: None,
                command: RouteCommand::Apply { dry_run: false }
            }
        ));
    }

    /// mesh-advanced-security.md §2.3/§4.3: mtls revoke status parameter shapes --
    /// --endpoint is passed inside the subcommand (top-level mtls has no endpoint)
    #[test]
    fn mtls_revoke_status_parse_shapes() {
        let cli = Cli::parse_from(["rillanectl", "mtls", "revoke", "status"]);
        assert!(matches!(
            &cli.command,
            Command::Mtls {
                command: MtlsCommand::Revoke {
                    command: RevokeCommand::Status { endpoint: None }
                }
            }
        ));

        let cli = Cli::parse_from([
            "rillanectl",
            "--config",
            "y.yaml",
            "mtls",
            "revoke",
            "status",
            "--endpoint",
            "http://127.0.0.1:9091",
        ]);
        assert!(matches!(
            &cli.command,
            Command::Mtls {
                command: MtlsCommand::Revoke {
                    command: RevokeCommand::Status {
                        endpoint: Some(e)
                    }
                }
            } if e == "http://127.0.0.1:9091"
        ));
        assert_eq!(cli.config, "y.yaml");
    }

    /// mesh-advanced-security.md §2.3/§4.3: `mtls revoke status` output format --
    /// static count line + file status line (loaded/mtime/entries/error) + per-entry revoked;
    /// file null -> not-configured placeholder (missing-key tolerance)
    #[test]
    fn mtls_revoke_status_render() {
        let v = serde_json::json!({
            "static_count": 2,
            "file": {
                "path": "/etc/rillane/revoked.list",
                "loaded": true,
                "error": null,
                "mtime_secs": 1760000000,
                "count": 2,
                "entries": ["node-b", "node-c"]
            }
        });
        assert_eq!(
            renderled(render_mtls_revoked(&v)),
            [
                "static: 2",
                "file: /etc/rillane/revoked.list (loaded=true mtime=1760000000 entries=2 error=(none))",
                "  revoked: node-b",
                "  revoked: node-c",
            ]
            .join("\n")
        );

        let v2 = serde_json::json!({ "static_count": 0, "file": null });
        let out = render_mtls_revoked(&v2);
        assert_eq!(
            out,
            "static: 0\nfile: (RILLANE_MESH_MTLS_REVOKED_NODES_FILE not set)\n"
        );
    }

    /// network-route.md §4/§3 output format: per-row argv table + four device-state lines +
    /// missing-key tolerance (unknown/false placeholders)
    #[test]
    fn route_render_steps_and_status() {
        let v = serde_json::json!({
            "planned": [{"argv": ["ip", "route", "replace", "203.0.113.0/24", "dev", "rillane0", "metric", "0"], "at": 1760000000}],
            "executed": [],
            "rolled_back": [{"argv": ["ip", "addr", "del", "10.255.0.1/24", "dev", "rillane0"]}]
        });
        assert_eq!(
            step_argv_lines(v.get("planned")),
            ["  ip route replace 203.0.113.0/24 dev rillane0 metric 0"]
        );
        assert!(step_argv_lines(v.get("executed")).is_empty());
        assert_eq!(
            step_argv_lines(v.get("rolled_back")),
            ["  ip addr del 10.255.0.1/24 dev rillane0"]
        );
        assert!(step_argv_lines(None).is_empty());

        let st = serde_json::json!({
            "mode": "tun", "device": "rillane0", "mtu": 1400, "up": true,
            "applied": [{"argv": ["ip", "route", "replace", "203.0.113.0/24", "dev", "rillane0", "metric", "0"], "at": 1760000000}]
        });
        let expected = [
            "mode: tun",
            "device: rillane0",
            "mtu: 1400",
            "up: true",
            "applied:",
            "  ip route replace 203.0.113.0/24 dev rillane0 metric 0",
        ]
        .join("\n");
        assert_eq!(render_route_status(&st).trim_end(), expected);

        let sparse: serde_json::Value = serde_json::json!({});
        let out = render_route_status(&sparse);
        assert!(out.contains("mode: unknown"));
        assert!(out.contains("device: unknown"));
        assert!(out.contains("mtu: unknown"));
        assert!(out.contains("up: false"));
    }

    #[test]
    fn duration_and_hex_helpers() {
        assert_eq!(parse_duration_arg("3s").unwrap(), Duration::from_secs(3));
        assert_eq!(
            parse_duration_arg("250ms").unwrap(),
            Duration::from_millis(250)
        );
        assert_eq!(parse_duration_arg("2m").unwrap(), Duration::from_secs(120));
        assert_eq!(parse_duration_arg("5").unwrap(), Duration::from_secs(5));
        assert!(parse_duration_arg("3x").is_err());
        assert!(parse_duration_arg("s").is_err());

        assert_eq!(decode_hex("00ff 10").unwrap(), vec![0x00, 0xff, 0x10]);
        assert!(decode_hex("abc").is_err());
        assert!(decode_hex("zz").is_err());
    }

    /// O-slo1: `/routing/stats` response parsing + rendering (selection marker/gate verdict/unknown placeholder)
    #[test]
    fn routing_stats_parse_and_render() {
        let body = r#"{
          "groups": [
            {
              "name": "auto", "strategy": "latency", "selected": "real",
              "members": [
                {"name": "real", "healthy": true, "source": "real",
                 "p95_ms": 30, "loss_ratio": 0.0, "score": 30.0, "gate_pass": true},
                {"name": "violator", "healthy": true, "source": "real",
                 "p95_ms": 80, "loss_ratio": 0.02, "score": 100.0, "gate_pass": false},
                {"name": "ghost", "healthy": false, "source": "unknown",
                 "p95_ms": null, "loss_ratio": null, "score": null, "gate_pass": null}
              ]
            },
            {"name": "fixed-g", "strategy": "fixed", "selected": null,
             "members": [{"name": "x", "healthy": true, "source": "real",
                          "p95_ms": 70, "loss_ratio": 0.0, "score": null, "gate_pass": null}]}
          ]
        }"#;
        let resp: RoutingStatsResponse =
            serde_json::from_str(body).expect("routing stats should parse");
        assert_eq!(resp.groups.len(), 2);

        let out = render_routing_stats(&resp.groups);
        assert!(
            out.contains("group auto [latency] current selection: real\n"),
            "{out}"
        );
        assert!(out.contains("real * | real | ok | p95=30ms loss=0.0% score=30.0 gate=pass"));
        assert!(out.contains("violator | real | ok | p95=80ms loss=2.0% score=100.0 gate=FAIL"));
        assert!(out.contains("ghost | unknown | down | p95=- loss=- score=- gate=-"));
        // non-latency group has no selection marker, raw data still renders
        assert!(out.contains("group fixed-g [fixed]\n"));
        assert!(out.contains("x | real | ok | p95=70ms loss=0.0% score=- gate=-"));
    }

    #[test]
    fn routing_stats_render_empty() {
        assert_eq!(render_routing_stats(&[]), "no routing groups\n");
    }

    /// O-link-obs2: `/mesh/switches` response parsing + rendering (path/reason/termination events)
    #[test]
    fn switches_parse_and_render() {
        let body = r#"{
          "events": [
            {"chain_id": "c1", "from_path": ["client1", "relay1", "exit1"],
             "to_path": ["client1", "exit1"], "reason": "hop_failed",
             "detail": "read error", "epoch_seconds": 1750000000},
            {"chain_id": "c2", "from_path": ["client1", "exit2"],
             "to_path": null, "reason": "terminated", "detail": "manual",
             "epoch_seconds": 1750000001}
          ]
        }"#;
        let resp: MeshSwitchesResponse = serde_json::from_str(body).expect("switches should parse");
        assert_eq!(resp.events.len(), 2);

        let out = render_switches(&resp.events);
        assert!(out.contains(
            "[1750000000] c1 client1 -> relay1 -> exit1 -> client1 -> exit1 | hop_failed | read error"
        ));
        assert!(
            out.contains("[1750000001] c2 client1 -> exit2 -> (terminate) | terminated | manual")
        );
    }

    #[test]
    fn switches_render_empty() {
        assert_eq!(render_switches(&[]), "no link-switch records\n");
    }

    /// O-prof1: three scenario skeleton parsing/expansion (P2-3 default fill + explicit always wins)
    #[test]
    fn scenario_skeleton_expands_all_variants() {
        let proxy = scenario_skeleton("proxy").expect("proxy skeleton should parse");
        assert_eq!(proxy.profile, Some(rillane_config::ProfileKind::Proxy));
        assert_eq!(proxy.routing.groups.len(), 1);
        assert_eq!(proxy.routing.groups[0].name, "auto");
        assert!(proxy.routing.rules.iter().any(|r| r.name == "cn"));
        assert!(proxy.obfuscation.is_none() && proxy.egress_pool.is_none());

        let game = scenario_skeleton("game").expect("game skeleton should parse");
        assert_eq!(game.profile, Some(rillane_config::ProfileKind::Game));
        assert_eq!(game.routing.groups[0].name, "game-auto");
        let slo = game.routing.groups[0]
            .slo
            .as_ref()
            .expect("game group should carry SLO targets");
        assert_eq!(slo.p95_ms, Some(80));
        assert!(game.obfuscation.is_some());
        assert!(game.egress_pool.is_none());

        let web = scenario_skeleton("web").expect("web skeleton should parse");
        assert_eq!(web.routing.groups[0].name, "web-auto");
        assert!(web.egress_pool.is_some());
        assert!(web.obfuscation.is_none());
        // skeletons always include minimal ingress/egress and default_node (same across three scenarios)
        assert_eq!(web.ingress.len(), 1);
        assert_eq!(web.egress.len(), 1);
        assert_eq!(web.routing.default_node, "direct-main");

        // serialized output is still valid config (expansion idempotent, reloaded group template unchanged)
        let yaml = serde_yaml::to_string(&web).expect("serializable");
        let reloaded =
            RillaneConfig::from_str(&yaml, Some("yaml")).expect("serialized output reloadable");
        assert_eq!(reloaded.routing.groups[0].name, "web-auto");
    }

    #[test]
    fn profile_variant_whitelist() {
        for v in ["proxy", "game", "web"] {
            assert_eq!(parse_profile_variant(v).unwrap(), v);
        }
        let err = parse_profile_variant("fps").unwrap_err();
        assert!(err.to_string().contains("fps"), "{}", err);
    }

    /// O-tfp1: comparison table contains all four presets with each preset name and its shape_material
    #[test]
    fn tls_fingerprint_table_lists_all_presets() {
        use rillane_protocols::TlsFingerprint;
        let out = render_tls_fingerprints();
        for p in [
            TlsFingerprint::None,
            TlsFingerprint::Chrome,
            TlsFingerprint::Ios,
            TlsFingerprint::Safari,
        ] {
            assert!(out.contains(p.as_str()), "{out}");
            assert!(out.contains(&p.shape_material()), "{out}");
        }
    }

    /// O-pool3: pool snapshot rendering (enabled with keys / disabled with empty keys, two states)
    #[test]
    fn pool_status_renders_both_states() {
        let s = EgressPoolStatsResponse {
            enabled: true,
            tls_resumption: true,
            keys: vec![EgressPoolKeyDto {
                key: "tls:sni=example.com:443".into(),
                idle: 2,
            }],
            counters: EgressPoolCountersDto {
                hit: 9,
                miss: 1,
                stale_redial: 0,
                dials_ok: 12,
                dials_err: 0,
            },
            reuse_ratio: 0.9,
        };
        let out = render_pool_status(&s);
        assert!(out.contains("enabled"), "{out}");
        assert!(out.contains("reuse ratio: 0.900"), "{out}");
        assert!(out.contains("tls:sni=example.com:443 idle=2"), "{out}");
        assert!(out.contains("hit=9 miss=1"), "{out}");
        assert!(!out.contains("no pool keys"), "{out}");

        let off = EgressPoolStatsResponse {
            enabled: false,
            tls_resumption: false,
            keys: vec![],
            counters: EgressPoolCountersDto::default(),
            reuse_ratio: 0.0,
        };
        let out = render_pool_status(&off);
        assert!(out.contains("disabled"), "{out}");
        assert!(out.contains("no pool keys"), "{out}");
    }

    /// O-dns1: rule-name derivation and fragment rendering (routing/dns faces + face/group whitelist)
    #[test]
    fn import_rules_helpers() {
        assert_eq!(derive_rule_name("https://x.io/data/cn.txt?a=1"), "cn");
        assert_eq!(derive_rule_name("/tmp/chnroutes.txt"), "chnroutes");
        assert_eq!(derive_rule_name("/"), "imported");

        // routing face: domain+CIDR+regexp mixed source -> three rule YAMLs, skips go to the report
        let (yaml, skipped) = render_import_rules(
            "example.com\n10.0.0.0/8\nregexp:^x\n",
            "cn",
            "direct-main",
            "routing",
        )
        .expect("routing face should render");
        let rules: Vec<rillane_config::RouteRule> =
            serde_yaml::from_str(&yaml).expect("readable back");
        assert_eq!(rules.len(), 3, "domain/CIDR/regexp each become one rule");
        assert_eq!(skipped.len(), 0, "regexp is now supported, nothing skipped");

        // dns face: bare domain expands to exact + suffix, group follows target
        let (yaml, _) =
            render_import_rules("a.com\n", "n", "trusted", "dns").expect("dns face should render");
        let rules: Vec<rillane_config::DnsRuleConfig> =
            serde_yaml::from_str(&yaml).expect("readable back");
        assert_eq!(rules.len(), 2);
        assert!(rules
            .iter()
            .all(|r| r.group == rillane_config::DnsGroup::Trusted));

        // face whitelist / DNS group whitelist / DNS face rejects CIDR
        assert!(render_import_rules("a.com", "n", "x", "lan").is_err());
        assert!(render_import_rules("a.com", "bogus", "x", "dns").is_err());
        assert!(render_import_rules("10.0.0.0/8", "domestic", "x", "dns").is_err());
    }

    /// RIL-058: scope parsing -- default safe; --no-redact explicitly overrides raw;
    /// invalid values error.
    #[test]
    fn diagnose_scope_parsing() {
        assert_eq!(
            parse_diagnose_scope("safe", false).unwrap(),
            DiagnoseScope::Safe
        );
        assert_eq!(
            parse_diagnose_scope("full", false).unwrap(),
            DiagnoseScope::Full
        );
        assert_eq!(
            parse_diagnose_scope("raw", false).unwrap(),
            DiagnoseScope::Raw
        );
        // --no-redact is explicit raw intent: overrides any scope argument
        assert_eq!(
            parse_diagnose_scope("safe", true).unwrap(),
            DiagnoseScope::Raw
        );
        assert!(parse_diagnose_scope("everything", false).is_err());
    }

    /// RIL-058: subscription/URL-like JSON outlets -- url fields nested in objects and arrays are
    /// stripped of secrets (userinfo credentials + token/password-type query params); non-URL
    /// fields are untouched.
    #[test]
    fn subscription_json_urls_strip_secrets() {
        let mut v: serde_json::Value = serde_json::from_str(
            r#"{
                "items": [
                    {"name": "provider-a", "url": "https://user:secret@example.com/sub?token=abc&flag=1"},
                    {"nested": {"subscription_url": "https://host.example/path"}},
                    {"name": "plain", "endpoint": "http://10.0.0.1:9090"}
                ]
            }"#,
        )
        .unwrap();
        strip_json_url_secrets(&mut v);
        let items = v["items"].as_array().unwrap();
        let stripped = items[0]["url"].as_str().unwrap();
        assert!(
            !stripped.contains("user:secret"),
            "userinfo credential stripped"
        );
        assert!(
            !stripped.contains("token=abc"),
            "token query param stripped"
        );
        assert!(
            stripped.starts_with("https://example.com"),
            "still readable after stripping"
        );
        // secret-free URL verbatim; non-URL fields unaffected
        assert_eq!(
            items[1]["nested"]["subscription_url"],
            "https://host.example/path"
        );
        assert_eq!(items[2]["endpoint"], "http://10.0.0.1:9090");
        assert_eq!(items[2]["name"], "plain");
    }

    /// RIL-058: error log/event outlets -- private key blocks and key=value secret pairs are
    /// stripped line by line, line count preserved (structure not lost).
    #[test]
    fn diagnostic_log_lines_strip_secrets() {
        let raw = "connect failed to 10.0.0.1:443\npassword=hunter2 rejected\n-----BEGIN RSA PRIVATE KEY-----\nabc\n-----END RSA PRIVATE KEY-----\ndone";
        let clean = sanitize_diagnostic_log(raw);
        assert!(!clean.contains("hunter2"), "key=value secret pair stripped");
        assert!(!clean.contains("PRIVATE KEY"), "private key block stripped");
        assert!(
            clean.contains("connect failed"),
            "non-secret content preserved"
        );
        assert!(
            clean.contains("done"),
            "trailing line outside block preserved"
        );
        assert!(
            clean.lines().count() <= raw.lines().count(),
            "PEM block collapses to a placeholder -- line count only decreases"
        );
    }

    /// RIL-065: filter parameter parsing -- value faces frozen, invalid values never issue a request
    #[test]
    fn trace_filter_parse_rejects_unknown_values() {
        assert!(parse_state_filter(Some("active")).is_ok());
        assert!(parse_origin_filter(None).is_ok());
        assert!(parse_state_filter(Some("open")).is_err(), "state invalid");
        assert!(parse_origin_filter(Some("tcp")).is_err(), "origin invalid");
        // valid values map to boundary enums (construction side converts to on-wire values)
        assert_eq!(
            parse_state_filter(Some("closed")).unwrap(),
            Some(rillane_app::ops::StateFilter::Closed)
        );
        assert_eq!(
            parse_origin_filter(Some("association")).unwrap(),
            Some(rillane_app::ops::OriginFilter::Association)
        );
    }

    /// RIL-060: explicit absence extraction -- only a found:false envelope counts; the
    /// code/note/collector trio is complete
    #[test]
    fn trace_absence_extracts_found_false_envelope() {
        let absent = serde_json::json!({
            "schema_version": 1,
            "found": false,
            "trace": null,
            "absence": {
                "code": "query.flow.unknown",
                "note": "no record is not evidence of no traffic",
                "collector": {"traces_admitted": 0}
            }
        });
        let answer = trace_absence(&absent).expect("found:false is absence");
        assert_eq!(answer.code, "query.flow.unknown");
        assert_eq!(answer.note, "no record is not evidence of no traffic");
        assert_eq!(answer.collector["traces_admitted"], 0);

        let found = serde_json::json!({"schema_version": 1, "found": true, "trace": {}});
        assert!(trace_absence(&found).is_none(), "found:true is not absence");
    }

    /// RIL-063: interactive inspection text -- config source attribution (plan-plane events
    /// verbatim + generation replay pointer), lane expansion (same lanes as the path diagram;
    /// unknown stages listed explicitly), drill-down pointers (incremental page/path diagram)
    #[test]
    fn trace_inspect_renders_attribution_lanes_and_pointers() {
        let v = serde_json::json!({
            "schema_version": 1,
            "found": true,
            "trace": {
                "flow": "f-inspect",
                "origin": "stream",
                "generation": "gen-9",
                "closed": true,
                "events": [
                    {"seq": 0, "stage": "takeover", "code": "trace.taken_over",
                     "evidence": "observed", "monotonic_ms": 0, "wall_ms": 1000, "detail": ""},
                    {"seq": 1, "stage": "rule", "code": "route.selected",
                     "evidence": "predicted", "monotonic_ms": 2, "wall_ms": 1002,
                     "detail": "rule=domestic group=proxy"},
                    {"seq": 2, "stage": "plan", "code": "plan.built",
                     "evidence": "predicted", "monotonic_ms": 3, "wall_ms": 1003, "detail": ""},
                    {"seq": 3, "stage": "egress", "code": "egress.established",
                     "evidence": "observed", "monotonic_ms": 9, "wall_ms": 1009, "detail": ""},
                    {"seq": 4, "stage": "close", "code": "flow.closed",
                     "evidence": "observed", "monotonic_ms": 20, "wall_ms": 1020, "detail": ""},
                    {"seq": 5, "stage": "future_stage", "code": "x.y",
                     "evidence": "observed", "monotonic_ms": 21, "wall_ms": 1021, "detail": ""}
                ]
            }
        });
        let out = render_trace_inspect(&v);
        // header (event count honest)
        assert!(
            out.starts_with("flow f-inspect origin=stream generation=gen-9 closed=true events=6\n"),
            "{out}"
        );
        // config source attribution: plan-plane events verbatim (attribution reads the trace,
        // rules are not re-evaluated)
        assert!(out.contains("config source"), "{out}");
        assert!(
            out.contains("#1 rule route.selected evidence=predicted attempt=- mono=2 wall=1002 rule=domestic group=proxy"),
            "plan-plane event line verbatim: {out}"
        );
        assert!(out.contains("plan.built"), "{out}");
        assert!(
            out.contains("replay check: rillanectl explain --generation gen-9"),
            "generation replay pointer: {out}"
        );
        // non-plan-plane events (takeover/egress) stay out of the config source section
        let attribution = out
            .split("lane expansion")
            .next()
            .expect("attribution section");
        assert!(!attribution.contains("route.selected\r") && !attribution.contains("#0 takeover"));
        // lane expansion: per-lane counts + unknown stages listed explicitly (never guessed)
        assert!(
            out.contains("lane expansion (same lanes as the path diagram):"),
            "{out}"
        );
        assert!(out.contains("  l3: 1 events (seq 0..0)"), "{out}");
        assert!(out.contains("  plan: 2 events (seq 1..2)"), "{out}");
        assert!(out.contains("  conn: 2 events (seq 3..4)"), "{out}");
        assert!(
            out.contains("  unknown: 1 events (seq 5..5)"),
            "unknown stage listed explicitly: {out}"
        );
        // drill-down pointers: incremental page + path diagram (no second data-fetch path)
        assert!(
            out.contains(
                "per-lane drill-down: rillanectl trace events f-inspect --from-seq 6 --limit 200"
            ),
            "{out}"
        );
        assert!(
            out.contains("rillanectl trace flow f-inspect --svg"),
            "{out}"
        );
    }

    /// RIL-063: absence of plan-plane events declared honestly (trace did not record rule
    /// evaluation -- attribution not invented)
    #[test]
    fn trace_inspect_without_plan_events_declares_absence() {
        let v = serde_json::json!({
            "schema_version": 1,
            "found": true,
            "trace": {
                "flow": "f-bare", "origin": "association", "generation": "gen-1",
                "closed": false,
                "events": [
                    {"seq": 0, "stage": "close", "code": "association.reclaimed",
                     "evidence": "observed", "monotonic_ms": 4, "wall_ms": 1004, "detail": ""}
                ]
            }
        });
        let out = render_trace_inspect(&v);
        assert!(
            out.contains("(no plan-plane events -- trace did not record rule evaluation)"),
            "{out}"
        );
        assert!(out.contains("  conn: 1 events (seq 0..0)"), "{out}");
        assert!(out.contains("  l3: no events"), "{out}");
    }

    /// RIL-063: Inspect's boundary operation is exactly FlowTrace (exactly one read --
    /// the inspection surface invents no second data-fetch path)
    #[test]
    fn trace_inspect_maps_to_single_flow_trace_operation() {
        let (op, _) = rillane_app::dispatch::build_operation(
            "flow_trace",
            Some(&serde_json::json!({ "id": "f-1" })),
        )
        .expect("op");
        assert!(matches!(op, AppOperation::FlowTrace { .. }));
    }

    /// RIL-060: list text -- empty page invents no rows; populated page rows + total tail line
    #[test]
    fn render_trace_list_handles_empty_and_populated_pages() {
        let empty = serde_json::json!({
            "schema_version": 1, "total_matching": 0, "offset": 0, "limit": 20, "items": []
        });
        let out = render_trace_list(&empty);
        assert!(
            out.contains("no matching traces"),
            "empty page stated explicitly"
        );

        let page = serde_json::json!({
            "schema_version": 1, "total_matching": 2, "offset": 1, "limit": 20,
            "items": [
                {"flow": "f-b", "origin": "association", "state": "closed",
                 "events": 3, "generation": "gen-9", "last_code": "stream.closed"},
                {"flow": "f-a", "origin": "stream", "state": "active",
                 "events": 1, "generation": "gen-1", "last_code": null}
            ]
        });
        let out = render_trace_list(&page);
        let lines: Vec<&str> = out.lines().collect();
        assert_eq!(lines[0], "FLOW\tORIGIN\tSTATE\tEVENTS\tGENERATION\tLAST");
        assert!(lines[1].starts_with("f-b\tassociation\tclosed\t3\tgen-9\tstream.closed"));
        assert!(
            lines[2].starts_with("f-a\tstream\tactive\t1\tgen-1\t-"),
            "null last_code placeholder -"
        );
        assert!(
            out.contains("2 matches, offset=1"),
            "total and offset echoed honestly"
        );
    }

    /// RIL-060: detail/events text -- event lines carry seq/stage/code/evidence/attempt,
    /// attempt default placeholder -
    #[test]
    fn render_trace_flow_and_events_lines() {
        let found = serde_json::json!({
            "schema_version": 1, "found": true,
            "trace": {
                "flow": "f-1", "origin": "stream", "generation": "gen-1", "closed": false,
                "events": [
                    {"seq": 0, "stage": "takeover", "attempt": null, "code": "trace.takeover",
                     "evidence": "observed", "monotonic_ms": 1000, "wall_ms": 1,
                     "detail": "tcp 8.8.8.8:443"},
                    {"seq": 1, "stage": "attempt", "attempt": 2, "code": "outbound.established",
                     "evidence": "observed", "monotonic_ms": 1010, "wall_ms": 11,
                     "detail": "node A"}
                ]
            }
        });
        let out = render_trace_flow(&found);
        assert!(out.starts_with("flow f-1 origin=stream generation=gen-1 closed=false\n"));
        assert!(out.contains("#0 takeover trace.takeover evidence=observed attempt=- mono=1000 wall=1 tcp 8.8.8.8:443"));
        assert!(out.contains(
            "#1 attempt outbound.established evidence=observed attempt=2 mono=1010 wall=11 node A"
        ));

        let events = serde_json::json!({
            "schema_version": 1, "flow": "f-1", "from_seq": 1,
            "events": [{"seq": 1, "stage": "attempt", "attempt": 2,
                        "code": "outbound.established", "evidence": "observed",
                        "monotonic_ms": 1010, "wall_ms": 11, "detail": "node A"}]
        });
        let out = render_trace_events(&events);
        assert!(out.starts_with("flow f-1 from_seq=1 count=1\n"));
        assert!(out.contains("#1 attempt outbound.established"));
    }

    /// RIL-060: absence text -- stable code + fixed note + collector count all present
    #[test]
    fn render_trace_absent_carries_code_note_and_collector() {
        let answer = TraceAbsentAnswer {
            code: "query.flow.unknown".into(),
            note: "no record is not evidence of no traffic".into(),
            collector: serde_json::json!({"traces_admitted": 7}),
        };
        let out = render_trace_absent("f-ghost", &answer);
        assert!(out.starts_with("flow f-ghost: explicit absence (query.flow.unknown)"));
        assert!(out.contains("no record is not evidence of no traffic"));
        assert!(
            out.contains("\"traces_admitted\":7"),
            "collector snapshot visible"
        );
    }

    // -------------------------------------------------------------------
    // Probe CLI pure helpers (RIL-061)
    // -------------------------------------------------------------------

    /// Submit usage validation: kind/arg pairing + addr client-side pre-parse + positive payload
    /// RIL-065: CLI kind/args -> boundary submission spec (isomorphic to the control-plane submit
    /// body; addr parsed into SocketAddr then back to string -- invalid values never issue a request)
    #[test]
    fn probe_submit_maps_kind_to_boundary_spec() {
        let dns = build_probe_spec("dns", Some(" example.invalid "), None, 64).unwrap();
        assert_eq!(
            dns,
            rillane_app::ops::ProbeJobSpec::Dns {
                host: "example.invalid".to_string()
            }
        );
        let connect = build_probe_spec("connect", None, Some("192.0.2.1:443"), 64).unwrap();
        assert_eq!(
            connect,
            rillane_app::ops::ProbeJobSpec::Connect {
                addr: "192.0.2.1:443".to_string()
            }
        );
        let echo = build_probe_spec("udp-echo", None, Some("192.0.2.1:53"), 128).unwrap();
        assert_eq!(
            echo,
            rillane_app::ops::ProbeJobSpec::UdpEcho {
                addr: "192.0.2.1:53".to_string(),
                payload_len: 128
            }
        );

        // usage errors rejected one by one
        assert!(build_probe_spec("dns", None, None, 64).is_err());
        assert!(build_probe_spec("dns", Some("  "), None, 64).is_err());
        assert!(build_probe_spec("connect", None, None, 64).is_err());
        assert!(build_probe_spec("connect", None, Some("no-port"), 64).is_err());
        assert!(build_probe_spec("udp-echo", None, Some("127.0.0.1:53"), 0).is_err());
        assert!(build_probe_spec("handshake", None, Some("127.0.0.1:1"), 64).is_err());
    }

    /// RIL-065: CLI args -> explain input -- proto/domain-source value faces frozen, annotations
    /// parsed key by key as k=v, generation default honestly unpinned
    #[test]
    fn explain_args_map_to_validated_input() {
        let input = build_explain_input(
            "example.com",
            443,
            "TCP",
            &ExplainCliArgs {
                ingress: Some("mixed-in"),
                generation: None,
                domain_source: "sniffed",
                process_name: Some("game.exe"),
                process_path: None,
                annotations: &["client.cidr=10.0.0.1/32".to_string()],
            },
        )
        .expect("valid arguments");
        assert_eq!(input.proto, "tcp", "proto normalized to lowercase");
        assert_eq!(input.domain_source, rillane_routing::DomainSource::Sniffed);
        assert_eq!(
            input.generation_id, "unpinned",
            "unpinned generation stated honestly"
        );
        assert_eq!(
            input.process.as_ref().and_then(|p| p.name.clone()),
            Some("game.exe".to_string())
        );
        assert_eq!(
            input.annotations.get("client.cidr").map(String::as_str),
            Some("10.0.0.1/32")
        );
        // both process evidence defaults = None (no empty struct posing as evidence)
        let no_process = build_explain_input(
            "h",
            1,
            "udp",
            &ExplainCliArgs {
                ingress: None,
                generation: Some("gen-9"),
                domain_source: "unknown",
                process_name: None,
                process_path: None,
                annotations: &[],
            },
        )
        .unwrap();
        assert!(no_process.process.is_none());
        assert_eq!(no_process.generation_id, "gen-9");

        // usage errors rejected one by one
        let blank = ExplainCliArgs {
            ingress: None,
            generation: None,
            domain_source: "unknown",
            process_name: None,
            process_path: None,
            annotations: &[],
        };
        assert!(build_explain_input("h", 1, "smtp", &blank).is_err());
        assert!(build_explain_input(
            "h",
            1,
            "tcp",
            &ExplainCliArgs {
                domain_source: "telepathy",
                ..blank
            }
        )
        .is_err());
        assert!(build_explain_input(
            "h",
            1,
            "tcp",
            &ExplainCliArgs {
                annotations: &["novalue".to_string()],
                ..blank
            }
        )
        .is_err());
    }

    /// RIL-065: explanation answer text shape -- certainty/match/prediction/gaps stated
    /// item by item, no egress line invented when prediction is missing
    #[test]
    fn explanation_renders_certainty_prediction_and_unknowns() {
        let v = serde_json::json!({
            "schema_version": 1,
            "explanation": {
                "input_digest": "ab".repeat(32),
                "generation_id": "gen-1",
                "target": {"host": "example.com", "port": 443, "proto": "tcp"},
                "domain_source": "sniffed",
                "certainty": "conditional",
                "matched_by": "default",
                "predicted": {
                    "group": "proxy",
                    "group_chain": ["proxy", "auto"],
                    "node": "node-a",
                    "note": "fell back to first healthy member"
                },
                "unknowns": [
                    {"field": "geoip.db", "reason": "database not loaded"}
                ],
                "notes": ["scenario fallback"]
            }
        });
        let out = render_explanation(&v);
        assert!(out.contains("example.com:443/tcp"), "target echoed {out}");
        assert!(out.contains("certainty: conditional"));
        assert!(out.contains("matched: default"));
        assert!(out.contains("group chain: proxy -> auto"));
        assert!(out.contains("predicted node: node-a"));
        assert!(out.contains("geoip.db"));
        assert!(out.contains("scenario fallback"));
        assert!(out.contains(&"ab".repeat(32)));

        // no prediction: no egress line (rejection/error stated explicitly)
        let rejected = serde_json::json!({
            "schema_version": 1,
            "explanation": {
                "input_digest": "ab".repeat(32),
                "generation_id": "gen-1",
                "target": {"host": "x.invalid", "port": 1, "proto": "udp"},
                "domain_source": "unknown",
                "certainty": "definitive",
                "reject": "scenario rejected"
            }
        });
        let out = render_explanation(&rejected);
        assert!(out.contains("rejected: scenario rejected"));
        assert!(
            out.contains("predicted egress: none"),
            "no prediction, no invented egress {out}"
        );
        assert!(!out.contains("predicted node"));
    }

    /// Job ID manual parsing: non-negative integers pass, negative/non-numeric rejected
    /// (exit code 1 path, no conflict with absence code 2)
    #[test]
    fn probe_id_parses_non_negative_integers_only() {
        assert_eq!(parse_probe_id("7").unwrap(), 7);
        assert_eq!(parse_probe_id("0").unwrap(), 0);
        assert!(parse_probe_id("-1").is_err());
        assert!(parse_probe_id("abc").is_err());
        assert!(parse_probe_id("").is_err());
    }

    /// URL assembly: trailing-slash normalization + empty address rejected
    /// Single job rendering: header + failure/measurement three-way markers listed separately
    /// (loss computable from counters, rtt=none without reply means no invented number,
    /// failure none/null kept distinct)
    #[test]
    fn probe_job_renders_measurements_separately() {
        let completed = serde_json::json!({
            "schema_version": 1,
            "found": true,
            "job": {
                "id": 3,
                "target": "udp-echo:127.0.0.1:53?len=64",
                "state": "completed",
                "submitted_unix_ms": 1760000000000u64,
                "finished_unix_ms": 1760000000040u64,
                "outcome": {
                    "measurement": "udp_echo",
                    "sent": 3,
                    "replies": 1,
                    "payload_len": 64,
                    "loss_ratio": 0.6667,
                    "rtt_ms": 9
                },
                "failure": null
            }
        });
        let out = render_probe_job(&completed);
        assert!(
            out.contains("job 3 udp-echo:127.0.0.1:53?len=64\n"),
            "{out}"
        );
        assert!(out.contains("state=completed submitted=1760000000000 finished=1760000000040"));
        assert!(out.contains("failure: none"));
        assert!(
            out.contains("measurement=udp_echo sent=3 replies=1 loss=0.6667 rtt=9ms payload=64B")
        );

        // no reply: rtt=none (no invented number); loss none -> sent=0 scenario null
        let silent = serde_json::json!({
            "job": {
                "id": 1,
                "target": "udp-echo:127.0.0.1:53?len=32",
                "state": "completed",
                "submitted_unix_ms": 1,
                "finished_unix_ms": 2,
                "outcome": {
                    "measurement": "udp_echo",
                    "sent": 3,
                    "replies": 0,
                    "payload_len": 32,
                    "loss_ratio": 1.0,
                    "rtt_ms": null
                },
                "failure": null
            }
        });
        let out = render_probe_job(&silent);
        assert!(out.contains("rtt=none"), "{out}");
        assert!(out.contains("loss=1"));

        // failed state: failure carries stable code + detail, outcome explicitly none (no measurement)
        let failed = serde_json::json!({
            "job": {
                "id": 2,
                "target": "connect:192.0.2.1:443",
                "state": "failed",
                "submitted_unix_ms": 1,
                "finished_unix_ms": 2,
                "outcome": null,
                "failure": {"code": "probe.exec.failed", "detail": "tcp connect failed: refused"}
            }
        });
        let out = render_probe_job(&failed);
        assert!(out.contains("state=failed"));
        assert!(out.contains("failure: probe.exec.failed tcp connect failed: refused"));
        assert!(out.contains("outcome: none (unfinished/failed/cancelled -- no measurement)"));

        // dns measurement: resolved addresses listed one by one + rtt
        let dns = serde_json::json!({
            "job": {
                "id": 4,
                "target": "dns:example.invalid",
                "state": "completed",
                "submitted_unix_ms": 1,
                "finished_unix_ms": 2,
                "outcome": {
                    "measurement": "dns",
                    "resolved": ["192.0.2.1", "2001:db8::1"],
                    "rtt_ms": 5
                },
                "failure": null
            }
        });
        let out = render_probe_job(&dns);
        assert!(
            out.contains("measurement=dns resolved=192.0.2.1,2001:db8::1 rtt=5ms"),
            "{out}"
        );
    }

    /// List rendering: limits line + header + per-row; empty list invents no rows
    #[test]
    fn probe_list_renders_limits_and_rows() {
        let empty = serde_json::json!({
            "schema_version": 1,
            "limits": {"max_active": 4, "job_timeout_ms": 5000,
                       "udp_payload_max_bytes": 512, "byte_budget": 65536},
            "jobs": []
        });
        let out = render_probe_list(&empty);
        assert!(out.contains("limits: max_active=4 timeout=5000ms udp_max=512B budget=65536B"));
        assert!(out.contains("no probe jobs (submit one with probe submit)"));

        let one = serde_json::json!({
            "schema_version": 1,
            "limits": {"max_active": 2, "job_timeout_ms": 3000,
                       "udp_payload_max_bytes": 256, "byte_budget": 32768},
            "jobs": [
                {"id": 0, "target": "connect:127.0.0.1:443", "state": "completed",
                 "submitted_unix_ms": 1760000000000u64, "finished_unix_ms": 1760000000005u64},
                {"id": 1, "target": "dns:example.invalid", "state": "running",
                 "submitted_unix_ms": 1760000000010u64, "finished_unix_ms": null}
            ]
        });
        let out = render_probe_list(&one);
        assert!(out.contains("ID\tTARGET\tSTATE\tSUBMITTED\tFINISHED\n"));
        assert!(out.contains("0\tconnect:127.0.0.1:443\tcompleted\t1760000000000\t1760000000005"));
        assert!(out.contains("1\tdns:example.invalid\trunning\t1760000000010\t-"));
    }

    /// Error envelope readable form: code+context extraction; non-JSON carried verbatim
    #[test]
    fn probe_error_envelope_renders_code_and_fallback() {
        let envelope = serde_json::json!({
            "schema_version": 1,
            "error": {"code": "probe.target.out_of_scope", "context": "connect:192.0.2.1:443 not registered"}
        });
        let out = render_probe_error(&envelope, "raw");
        assert_eq!(
            out,
            "probe.target.out_of_scope: connect:192.0.2.1:443 not registered"
        );

        let out = render_probe_error(&serde_json::Value::Null, "probe disabled plain text");
        assert_eq!(out, "probe disabled plain text");
    }

    /// RIL-079 CLI-side pure helper: scope label splitting (trim + drop empty entries).
    #[test]
    fn config_scope_list_trims_and_drops_empty() {
        assert_eq!(
            config_scope_list(" telemetry , routing ,, dns  "),
            vec![
                "telemetry".to_string(),
                "routing".to_string(),
                "dns".to_string()
            ]
        );
        assert!(config_scope_list("").is_empty());
        assert!(config_scope_list(" , , ").is_empty());
        assert_eq!(config_scope_list("solo"), vec!["solo".to_string()]);
    }

    /// RIL-079 CLI-side pure helper: patch files only get JSON parsing (shape verdict happens in the daemon).
    /// Three branches: valid parse / non-JSON error / missing-file error.
    #[test]
    fn read_patch_file_parses_json_and_reports_errors() {
        let dir = std::env::temp_dir().join(format!("rillanectl-patch-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let ok = dir.join("ok.json");
        std::fs::write(&ok, r#"{"telemetry":{"log_level":"debug"}}"#).unwrap();
        let parsed = read_patch_file(ok.to_str().unwrap()).unwrap();
        assert_eq!(parsed["telemetry"]["log_level"], "debug");

        let bad = dir.join("bad.json");
        std::fs::write(&bad, "{not json").unwrap();
        let err = format!("{}", read_patch_file(bad.to_str().unwrap()).unwrap_err());
        assert!(err.contains("patch file is not valid JSON"), "got: {err}");

        let missing = dir.join("missing.json");
        let err = format!(
            "{}",
            read_patch_file(missing.to_str().unwrap()).unwrap_err()
        );
        assert!(err.contains("failed to read patch file"), "got: {err}");

        std::fs::remove_dir_all(&dir).ok();
    }
}

#[cfg(test)]
mod diagnose_export_redaction_tests {
    use super::*;

    /// safe/full tier config export: secret keys recursively stripped, non-secret identity fields kept.
    #[test]
    fn redact_config_strips_secret_keys_recursively() {
        let yaml = r#"
control:
  api_bind: 127.0.0.1:9090
  admin_token: super-secret
ingress:
  - name: socks-in
    password: hunter2
    bind: 127.0.0.1:7890
egress:
  - name: main
    type: ss
    private_key: PEM-SECRET
routing:
  default_node: main
"#;
        let out = redact_config_by_extension(yaml, "rillane.yaml");
        assert!(
            !out.contains("super-secret"),
            "admin_token not stripped: {out}"
        );
        assert!(!out.contains("hunter2"), "password not stripped: {out}");
        assert!(
            !out.contains("PEM-SECRET"),
            "private_key not stripped: {out}"
        );
        assert!(
            out.contains("REDACTED"),
            "redaction placeholder missing: {out}"
        );
        // non-secret identity fields kept (diagnostics still need them locatable)
        assert!(
            out.contains("socks-in"),
            "ingress name wrongly stripped: {out}"
        );
        assert!(
            out.contains("127.0.0.1:7890"),
            "bind wrongly stripped: {out}"
        );
        assert!(out.contains("main"), "egress name wrongly stripped: {out}");

        let json = r#"{"control":{"admin_token":"t","api_bind":"127.0.0.1:9090"},"egress":[{"name":"n","token":"s"}]}"#;
        let out = redact_config_by_extension(json, "rillane.json");
        assert!(
            !out.contains("\"t\"") && !out.contains("\"s\""),
            "JSON secret not stripped: {out}"
        );
        assert!(
            out.contains("127.0.0.1:9090") && out.contains("\"n\""),
            "JSON non-secret wrongly stripped: {out}"
        );
    }

    /// Subscription URL: userinfo and token/password query params stripped, host and path kept.
    #[test]
    fn strip_json_url_secrets_removes_credentials_but_keeps_endpoint() {
        let mut v = serde_json::json!({
            "subscriptions": [{
                "name": "sub",
                "subscription_url": "https://user:pass@example.test/path?token=abc&tag=work#frag",
                "url": "ss://YWVz:pass@host.test:8388/?plugin=obfs#name"
            }]
        });
        strip_json_url_secrets(&mut v);
        let text = v.to_string();
        assert!(!text.contains("user:pass"), "userinfo not stripped: {text}");
        assert!(
            !text.contains("token=abc"),
            "token param not stripped: {text}"
        );
        assert!(
            !text.contains("YWVz:pass"),
            "ss URL password not stripped: {text}"
        );
        assert!(
            text.contains("example.test") && text.contains("host.test"),
            "host wrongly stripped: {text}"
        );
        assert!(
            text.contains("tag=work"),
            "non-secret query param wrongly stripped: {text}"
        );
        assert!(text.contains("sub"), "name wrongly stripped: {text}");
    }

    /// Log/event outlets: PEM private key blocks and key=value secret pairs stripped.
    #[test]
    fn sanitize_diagnostic_log_strips_pem_and_secret_pairs() {
        let raw = concat!(
            " INFO request ok\n",
            "ERROR auth failed token=supersecret password=hunter2\n",
            "-----BEGIN PRIVATE KEY-----\n",
            "MIIEvgIBADANBg\n",
            "-----END PRIVATE KEY-----\n",
            " INFO done\n",
        );
        let out = sanitize_diagnostic_log(raw);
        assert!(
            !out.contains("supersecret"),
            "token value not stripped: {out}"
        );
        assert!(
            !out.contains("hunter2"),
            "password value not stripped: {out}"
        );
        assert!(
            !out.contains("MIIEvgIBADANBg"),
            "private key block not stripped: {out}"
        );
        assert!(
            !out.contains("BEGIN PRIVATE KEY"),
            "PEM boundary not stripped: {out}"
        );
        assert!(
            out.contains("request ok") && out.contains("done"),
            "ordinary log line wrongly deleted: {out}"
        );
    }
}
