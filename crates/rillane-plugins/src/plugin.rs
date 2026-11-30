//! Plugin adapter (plugin-loader.md §2.1/§3): `Store` Mutex serialization +
//! dual fuel/trap isolation surfaces + per-plugin counters.

use std::{
    sync::{
        atomic::{AtomicU64, Ordering},
        Mutex,
    },
    time::{SystemTime, UNIX_EPOCH},
};

use anyhow::{bail, Context, Result};
use async_trait::async_trait;
use base64::Engine as _;
use rillane_core::{Flow, FlowMiddleware, TargetProto};
use tokio::io::AsyncReadExt;
use wasmtime::TypedFunc;

use crate::{
    abi::{FlowContextJson, PluginDecision, DECISION_OUT_CAP, FIRST_CHUNK_CAP},
    replay::ReplayIo,
};

/// Per-plugin observation counters (plugin-loader.md §0 stats surface; Relaxed — diagnostics only)
#[derive(Debug, Default)]
pub struct PluginStats {
    pub calls: AtomicU64,
    pub denied: AtomicU64,
    pub traps: AtomicU64,
    pub fuel_exhausted: AtomicU64,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PluginStatsSnapshot {
    pub calls: u64,
    pub denied: u64,
    pub traps: u64,
    pub fuel_exhausted: u64,
}

impl PluginStats {
    pub fn snapshot(&self) -> PluginStatsSnapshot {
        PluginStatsSnapshot {
            calls: self.calls.load(Ordering::Relaxed),
            denied: self.denied.load(Ordering::Relaxed),
            traps: self.traps.load(Ordering::Relaxed),
            fuel_exhausted: self.fuel_exhausted.load(Ordering::Relaxed),
        }
    }
}

/// Single-instance VM surface (plugin-loader.md §2.1): Store/instance/export functions
/// bundled under one mutex.
/// `Mutex` serialization = all flows on the same instance share the plugin's global
/// state (where token-bucket semantics get their correctness);
/// the guard is never held across await (`invoke` is fully synchronous, §9 deviation 4).
pub struct WasmVm {
    pub store: wasmtime::Store<()>,
    pub alloc_fn: TypedFunc<u32, u32>,
    pub on_flow_fn: TypedFunc<(u32, u32, u32, u32), i32>,
    pub memory: wasmtime::Memory,
}

/// trap/fuel classification (§3 isolation table): OutOfFuel and generic traps are counted
/// separately, everything else bubbles up as-is.
/// wasmtime 49 has its own `Error` type (not an anyhow re-export) — classified, then bridged with `.into()`.
fn classify_call_err(err: wasmtime::Error, stats: &PluginStats) -> anyhow::Error {
    if err.downcast_ref::<wasmtime::Trap>() == Some(&wasmtime::Trap::OutOfFuel) {
        stats.fuel_exhausted.fetch_add(1, Ordering::Relaxed);
        return err
            .context("fuel exhausted (instruction budget spent, plugin-loader.md §3; wall-clock is observed but not enforced)")
            .into();
    }
    if err.downcast_ref::<wasmtime::Trap>().is_some() {
        stats.traps.fetch_add(1, Ordering::Relaxed);
        return err
            .context("WASM trap (plugin-loader.md §3: Store not poisoned, subsequent flows continue normally)")
            .into();
    }
    err.into()
}

pub struct WasmPluginMiddleware {
    /// Frozen `plugin_name()` name (§7 R-name: Box::leak once, process lifetime)
    name: &'static str,
    vm: Mutex<WasmVm>,
    opts: crate::PluginLoadOptions,
    stats: PluginStats,
    wants_payload: bool,
}

impl std::fmt::Debug for WasmPluginMiddleware {
    // Same as the trait-object face (following the MiddlewareChain precedent): show
    // name/budget/first-chunk declaration/counters
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WasmPluginMiddleware")
            .field("name", &self.name)
            .field("fuel", &self.opts.fuel)
            .field("wants_payload", &self.wants_payload)
            .field("stats", &self.stats.snapshot())
            .finish()
    }
}

impl WasmPluginMiddleware {
    pub fn new(
        name: &'static str,
        vm: WasmVm,
        opts: crate::PluginLoadOptions,
        wants_payload: bool,
    ) -> Self {
        Self {
            name,
            vm: Mutex::new(vm),
            opts,
            stats: PluginStats::default(),
            wants_payload,
        }
    }

    pub fn stats(&self) -> PluginStatsSnapshot {
        self.stats.snapshot()
    }

    /// Frozen `plugin_name()` name (observation surface: the control plane's
    /// /plugins/stats identifies plugins by name)
    pub fn name(&self) -> &str {
        self.name
    }

    pub fn wants_payload(&self) -> bool {
        self.wants_payload
    }

    /// Single adjudication (fully synchronous): fuel reset -> ctx write -> on_flow -> decision parse.
    fn invoke(&self, ctx_json: &str) -> Result<PluginDecision> {
        self.stats.calls.fetch_add(1, Ordering::Relaxed);
        // If a host panic (e.g. serialization) poisons the lock, recover the inner value and
        // continue — wasm calls themselves go through classify_call_err into Err without
        // panicking, so poison only signals a host-side anomaly; after recovery the
        // store/memory state is still reusable (invoke does set_fuel/ctx rewrite every call).
        let mut guard = match self.vm.lock() {
            Ok(g) => g,
            Err(p) => {
                tracing::warn!(target: "rillane::plugins", name = self.name, "vm mutex was poisoned, recovering and continuing");
                p.into_inner()
            }
        };
        let WasmVm {
            store,
            alloc_fn,
            on_flow_fn,
            memory,
        } = &mut *guard;
        // Budget counted per call (§2.1): reset on every call
        store
            .set_fuel(self.opts.fuel)
            .map_err(anyhow::Error::from)
            .context("failed to set the fuel budget (engine must consume_fuel(true))")?;
        let ctx_len = ctx_json.len() as u32;
        let ctx_ptr = alloc_fn
            .call(&mut *store, ctx_len)
            .map_err(|e| classify_call_err(e, &self.stats))?;
        memory
            .write(&mut *store, ctx_ptr as usize, ctx_json.as_bytes())
            .map_err(anyhow::Error::from)
            .context("failed to write ctx into plugin linear memory")?;
        let out_ptr = alloc_fn
            .call(&mut *store, DECISION_OUT_CAP)
            .map_err(|e| classify_call_err(e, &self.stats))?;
        let written = on_flow_fn
            .call(&mut *store, (ctx_ptr, ctx_len, out_ptr, DECISION_OUT_CAP))
            .map_err(|e| classify_call_err(e, &self.stats))?;
        if written < 0 {
            bail!("plugin {} returned error code {written}", self.name);
        }
        // Host-side upper clamp (§3 memory row): never trust the plugin's return value
        anyhow::ensure!(
            written <= i32::try_from(DECISION_OUT_CAP).unwrap(),
            "plugin {} decision length out of bounds: {written} > {DECISION_OUT_CAP}",
            self.name
        );
        let written = written as usize;
        let mut out = vec![0u8; written];
        memory
            .read(&mut *store, out_ptr as usize, &mut out)
            .map_err(anyhow::Error::from)
            .context("decision read out of bounds")?;
        serde_json::from_slice(&out)
            .with_context(|| format!("failed to parse decision JSON from plugin {}", self.name))
    }

    /// ctx JSON (§1.3): host-injected now_ms; base64 first chunk when wants_payload=1.
    fn build_ctx(&self, flow: &Flow, first_chunk: Option<&[u8]>) -> String {
        let ctx = FlowContextJson {
            flow_id: flow.id.as_uuid().to_string(),
            host: &flow.target.host,
            port: flow.target.port,
            proto: match flow.target.proto {
                TargetProto::Tcp => "tcp",
                TargetProto::Udp => "udp",
                TargetProto::Quic => "quic",
            },
            now_ms: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_millis() as i64)
                .unwrap_or(0),
            annotations: &flow.metadata.annotations,
            first_chunk: first_chunk.map(|c| base64::engine::general_purpose::STANDARD.encode(c)),
        };
        serde_json::to_string(&ctx).expect("ctx serialization cannot fail (pure JSON value types)")
    }
}

#[async_trait]
impl FlowMiddleware for WasmPluginMiddleware {
    fn name(&self) -> &'static str {
        self.name
    }

    async fn handle(&self, mut flow: Flow) -> Result<Flow> {
        // First-chunk peek (§2.2): a single read of at most FIRST_CHUNK_CAP;
        // assumes this middleware is the first reader in the chain (§6 deviation 6)
        let first_chunk = if self.wants_payload {
            let mut buf = vec![0u8; FIRST_CHUNK_CAP];
            let n = flow
                .io
                .read(&mut buf)
                .await
                .context("first-chunk peek read failed")?;
            Some(buf[..n].to_vec())
        } else {
            None
        };
        let ctx = self.build_ctx(&flow, first_chunk.as_deref());
        let decision = self.invoke(&ctx)?;
        if decision.is_deny() {
            self.stats.denied.fetch_add(1, Ordering::Relaxed);
            bail!(
                "plugin {} denied the flow ({})",
                self.name,
                decision.note.as_deref().unwrap_or("no note")
            );
        }
        // Annotation write surface (same contract as §1.3)
        for (k, v) in &decision.set_annotations {
            flow.metadata.annotations.insert(k.clone(), v.clone());
        }
        for k in &decision.remove_annotations {
            flow.metadata.annotations.remove(k);
        }
        // allow + peeked -> wrap with replay (§2.2); the IoStream blanket impl adapts automatically
        if let Some(chunk) = first_chunk {
            flow.io = Box::new(ReplayIo::new(chunk, flow.io));
        }
        Ok(flow)
    }
}
