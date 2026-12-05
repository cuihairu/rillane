/// Explicit-absence answer (projection of the absence object from a found:false envelope)
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct TraceAbsentAnswer {
    pub(crate) code: String,
    pub(crate) note: String,
    pub(crate) collector: serde_json::Value,
}

/// Extract explicit absence from a response envelope (only found:false counts -- other shapes do not)
pub(crate) fn trace_absence(v: &serde_json::Value) -> Option<TraceAbsentAnswer> {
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
pub(crate) fn render_trace_absent(id: &str, absent: &TraceAbsentAnswer) -> String {
    format!(
        "flow {id}: explicit absence ({})\n{}\ncollector: {}\n",
        absent.code,
        absent.note,
        serde_json::to_string(&absent.collector).unwrap_or_default()
    )
}

/// List text: header + per-row summary + total (empty items = no invented rows for no matches)
pub(crate) fn render_trace_list(v: &serde_json::Value) -> String {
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
pub(crate) fn trace_event_line(event: &serde_json::Value) -> String {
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
pub(crate) fn render_trace_flow(v: &serde_json::Value) -> String {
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
pub(crate) fn render_trace_inspect(v: &serde_json::Value) -> String {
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
pub(crate) fn render_trace_events(v: &serde_json::Value) -> String {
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
