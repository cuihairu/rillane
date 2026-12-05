# rillane-traffic

Connection trace models, bounded collection, queries, and redaction for Rust programs. The library can analyze trace metadata offline without a proxy runtime, protocol stack, or capture permissions.

Use `trace::FlowTrace` and `collector::FlowCollector` to record events from a producer. Query active and retained traces through `query::FlowQueryService`. The default crate has no dependencies. Enable the Cargo feature `json` to replay or export a trace. To replay existing data, read a version-1 response from Rillane's `/trace/flow` API or the corresponding FFI query.

```rust,no_run
use rillane_traffic::trace::TraceStage;
use rillane_traffic::trace_json::{parse_trace_json, redacted_trace_json};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let response = std::fs::read_to_string("flow.json")?;
    let trace = parse_trace_json(&response)?;
    for event in &trace.events {
        if matches!(event.stage, TraceStage::Attempt | TraceStage::Egress) {
            println!("{} {} {}", event.seq, event.stage.as_str(), event.code);
        }
    }
    let exported = redacted_trace_json(&trace, &["outbound.open.timeout"]);
    std::fs::write("flow.aliases.json", exported.to_string())?;
    Ok(())
}
```

The replay reader retains text from the source record for local analysis. Treat it as untrusted and potentially sensitive. The alias export replaces flow and generation identifiers, complete event details, and reason codes outside the caller's explicit allowlist. Event structure and clocks are preserved. Capture setup and HTTP payload collection are outside this crate.
