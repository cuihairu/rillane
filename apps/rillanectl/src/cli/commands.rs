use clap::{Parser, Subcommand};

#[derive(Parser)]
#[command(author, version, about = "Rillane console", propagate_version = true)]
pub(crate) struct Cli {
    #[arg(short, long, default_value = "config/rillane.yaml")]
    pub(crate) config: String,
    #[command(subcommand)]
    pub(crate) command: Command,
}

#[derive(Subcommand)]
pub(crate) enum Command {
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
pub(crate) enum TraceCommand {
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
pub(crate) enum ProbeCommand {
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
pub(crate) enum MtlsCommand {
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
pub(crate) enum RevokeCommand {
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
pub(crate) enum PoolCommand {
    /// Pool snapshot: enable flag / TLS resumption / reuse ratio / counter family / per-key idle
    Status,
}

#[derive(Subcommand)]
pub(crate) enum ChainCommand {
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
pub(crate) enum SubscriptionCommand {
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
pub(crate) enum RouteCommand {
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
pub(crate) enum ConfigCommand {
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
pub(crate) enum AiCommand {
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
