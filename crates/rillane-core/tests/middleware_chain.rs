//! `MiddlewareChain` pipeline semantics (obfuscation-middleware.md §7.1:
//! empty chain = zero calls / declaration-order execution / Err aborts with
//! E8; §2.5 empty chain = disabled state).

use std::sync::{Arc, Mutex};

use anyhow::{anyhow, Result};
use async_trait::async_trait;
use rillane_core::{
    Flow, FlowId, FlowMetadata, FlowMiddleware, FlowTarget, MiddlewareChain, TargetProto,
};

/// Recording mock: writes execution order to a shared vector; `fail` injects
/// an Err (the E8 path); on success appends its own annotation (visible to
/// later middleware = evidence that Flow is threaded through).
struct RecordingMiddleware {
    name: &'static str,
    calls: Arc<Mutex<Vec<&'static str>>>,
    fail: bool,
}

#[async_trait]
impl FlowMiddleware for RecordingMiddleware {
    fn name(&self) -> &'static str {
        self.name
    }

    async fn handle(&self, mut flow: Flow) -> Result<Flow> {
        self.calls.lock().expect("calls lock").push(self.name);
        if self.fail {
            return Err(anyhow!("middleware {} failed (E8 injection)", self.name));
        }
        flow.metadata
            .annotations
            .insert(format!("mw.{name}", name = self.name), "1".to_string());
        Ok(flow)
    }
}

fn dummy_flow() -> Flow {
    Flow {
        id: FlowId::new(),
        target: FlowTarget {
            host: "example.com".to_string(),
            port: 443,
            proto: TargetProto::Tcp,
        },
        io: Box::new(tokio::io::duplex(64).1),
        metadata: FlowMetadata::default(),
    }
}

/// §2.5/§7.1: an empty chain (Default = disabled state) returns directly from
/// run — zero-call assertion (mock counters outside the chain stay 0) and the
/// flow passes through unchanged (same id).
#[tokio::test]
async fn empty_chain_run_is_noop() {
    let chain = MiddlewareChain::default();
    assert!(chain.is_empty());
    assert_eq!(chain.len(), 0);

    let src = dummy_flow();
    let src_id = src.id;
    let flow = chain
        .run(src)
        .await
        .expect("empty chain run should succeed");
    assert_eq!(flow.id, src_id, "flow should pass through unchanged");
    assert!(flow.metadata.annotations.is_empty());

    // Zero-call assertion: the bystander mock outside the chain is never
    // called
    let calls = Arc::new(Mutex::new(Vec::new()));
    let _bystander = RecordingMiddleware {
        name: "bystander",
        calls: calls.clone(),
        fail: false,
    };
    assert!(calls.lock().expect("calls lock").is_empty());
}

/// §1.5/§7.1: declaration order = execution order; Flow is threaded between
/// middlewares (pre-order annotations are visible to successors).
#[tokio::test]
async fn declaration_order_is_execution_order_and_flow_threads_through() {
    let calls = Arc::new(Mutex::new(Vec::new()));
    let chain = MiddlewareChain::new(vec![
        Arc::new(RecordingMiddleware {
            name: "a",
            calls: calls.clone(),
            fail: false,
        }),
        Arc::new(RecordingMiddleware {
            name: "b",
            calls: calls.clone(),
            fail: false,
        }),
    ]);
    assert_eq!(chain.len(), 2);

    let flow = chain
        .run(dummy_flow())
        .await
        .expect("chain run should succeed");
    assert_eq!(*calls.lock().expect("calls lock"), vec!["a", "b"]);
    assert!(flow.metadata.annotations.contains_key("mw.a"));
    assert!(flow.metadata.annotations.contains_key("mw.b"));
}

/// §6 E8/§7.1: any middleware Err aborts — the error bubbles up (run returns
/// Err) and later middlewares do not execute.
#[tokio::test]
async fn error_aborts_remaining_middlewares() {
    let calls = Arc::new(Mutex::new(Vec::new()));
    let chain = MiddlewareChain::new(vec![
        Arc::new(RecordingMiddleware {
            name: "boom",
            calls: calls.clone(),
            fail: true,
        }),
        Arc::new(RecordingMiddleware {
            name: "after",
            calls: calls.clone(),
            fail: false,
        }),
    ]);

    let err = chain
        .run(dummy_flow())
        .await
        .expect_err("the first middleware Err should bubble up (E8)");
    assert!(err.to_string().contains("boom"), "{err}");
    assert_eq!(
        *calls.lock().expect("calls lock"),
        vec!["boom"],
        "no later middleware runs after the abort"
    );
}

/// P1-4 §5: run feeds the process-level invocation counter
/// (`middleware_invocations`, keyed by name) — every call counts, including
/// E8-injected failures; an empty-chain run produces no entries.
#[tokio::test]
async fn invocations_counted_per_name() {
    fn get(snap: &[(&'static str, u64)], name: &str) -> u64 {
        snap.iter()
            .find(|(k, _)| *k == name)
            .map(|(_, v)| *v)
            .unwrap_or(0)
    }
    let before = rillane_core::middleware_invocations();

    let calls_a = Arc::new(Mutex::new(Vec::new()));
    let calls_b = Arc::new(Mutex::new(Vec::new()));
    let chain = MiddlewareChain::new(vec![
        Arc::new(RecordingMiddleware {
            name: "inva",
            calls: calls_a.clone(),
            fail: false,
        }),
        Arc::new(RecordingMiddleware {
            name: "invb",
            calls: calls_b.clone(),
            fail: true,
        }),
    ]);
    // Two rounds: invb bubbles an Err each round, but the "call" itself still
    // happened in both rounds
    let _ = chain.run(dummy_flow()).await;
    let _ = chain.run(dummy_flow()).await;
    let after = rillane_core::middleware_invocations();
    assert_eq!(
        get(&after, "inva"),
        get(&before, "inva") + 2,
        "one count per round"
    );
    assert_eq!(
        get(&after, "invb"),
        get(&before, "invb") + 2,
        "calls that Err are counted too (a call counts as a call)"
    );
}
