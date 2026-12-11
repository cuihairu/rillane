// Rendering faces (RIL-156): list / show / aggregate / export. Every face
// leads with the finding counts — field gaps, loss, and truncation are the
// point of the tool, so they can never be scrolled away or hidden.

use std::collections::BTreeMap;

use rillane_traffic::trace::TraceStage;
use rillane_traffic::trace_json::ReplayTrace;

use crate::model::{DiagKind, Row, SourceReport};
use crate::utc;

/// All sources analyzed in one run.
pub struct Analysis {
    pub sources: Vec<SourceReport>,
}

impl Analysis {
    pub fn count(&self, kind: DiagKind) -> usize {
        self.sources.iter().map(|s| s.count_by_kind(kind)).sum()
    }

    pub fn has_findings(&self) -> bool {
        !self.sources.iter().all(|s| s.diagnostics.is_empty())
    }

    /// Header line naming the finding counts per kind — printed by every face.
    pub fn findings_header(&self) -> String {
        format!(
            "findings: {} field-gap, {} loss, {} truncation, {} unsupported",
            self.count(DiagKind::FieldGap),
            self.count(DiagKind::Loss),
            self.count(DiagKind::Truncation),
            self.count(DiagKind::Unsupported)
        )
    }

    /// Full diagnostics block, grouped by kind, prefixed by the header.
    pub fn render_diagnostics(&self) -> String {
        let mut out = String::new();
        out.push_str(&self.findings_header());
        out.push('\n');
        if !self.has_findings() {
            out.push_str("  (none — every record and byte accounted for)\n");
            return out;
        }
        for kind in [
            DiagKind::FieldGap,
            DiagKind::Loss,
            DiagKind::Truncation,
            DiagKind::Unsupported,
        ] {
            for source in &self.sources {
                for diag in &source.diagnostics {
                    if diag.kind != kind {
                        continue;
                    }
                    out.push_str(&format!(
                        "  [{}] {} {} — {}\n",
                        diag.kind.as_str(),
                        source.name,
                        diag.location,
                        diag.note
                    ));
                }
            }
        }
        out
    }
}

fn row_flow(row: &Row) -> Option<&str> {
    row.flow_id()
}

fn trace_duration(trace: &ReplayTrace) -> Option<u64> {
    let first = trace.events.first()?.monotonic_ms;
    let last = trace.events.last()?.monotonic_ms;
    Some(last.saturating_sub(first))
}

fn trace_terminal(trace: &ReplayTrace) -> Option<&str> {
    trace.events.last().map(|e| e.code.as_str())
}

/// The `list` face: one line per record across all sources.
pub fn render_list(analysis: &Analysis) -> String {
    let mut out = String::new();
    out.push_str(&analysis.findings_header());
    out.push('\n');
    for source in &analysis.sources {
        out.push_str(&format!(
            "== {} [{}] — {} records ==\n",
            source.name,
            source.format.as_str(),
            source.rows.len()
        ));
        for row in &source.rows {
            out.push_str(&list_line(row));
        }
    }
    out.push_str(&analysis.render_diagnostics());
    out
}

fn list_line(row: &Row) -> String {
    match row {
        Row::Trace(t) => format!(
            "flow {} {} gen={} events={} {}{}\n",
            t.flow.as_str(),
            t.origin.as_str(),
            t.generation,
            t.events.len(),
            if t.closed {
                format!("closed code={}", trace_terminal(t).unwrap_or("-"))
            } else {
                "NOT-CLOSED".to_string()
            },
            trace_duration(t)
                .map(|d| format!(" span={d}ms"))
                .unwrap_or_default(),
        ),
        Row::PartialTrace(p) => format!(
            "flow {} PARTIAL events={} {}{}\n",
            p.flow.as_deref().unwrap_or("(no flow id)"),
            p.events,
            p.closed
                .map(|c| if c {
                    format!("closed code={}", p.terminal_code.as_deref().unwrap_or("-"))
                } else {
                    "NOT-CLOSED".to_string()
                })
                .unwrap_or_else(|| "closed-state unknown".to_string()),
            p.duration_ms
                .map(|d| format!(" span={d}ms"))
                .unwrap_or_default(),
        ),
        Row::Summary(s) => format!(
            "flow {} {} gen={} state={} events={} last={}\n",
            s.flow,
            s.origin,
            s.generation,
            s.state,
            s.events.map_or("-".into(), |e| e.to_string()),
            s.last_code
        ),
        Row::Absent(a) => format!(
            "flow {} ABSENT code={}{}\n",
            a.flow.as_deref().unwrap_or("(unnamed)"),
            a.absence_code,
            if a.note.is_empty() {
                String::new()
            } else {
                format!(" ({})", a.note)
            }
        ),
        Row::PacketFlow(p) => format!(
            "flow [{}] {} packets={} captured_bytes={} wire_bytes={}{}\n",
            p.transport,
            p.key,
            p.packets,
            p.captured_bytes,
            p.wire_bytes,
            p.first_ns
                .zip(p.last_ns)
                .map(|(f, l)| format!(" span={}ms", (l - f) / 1_000_000))
                .unwrap_or_default(),
        ),
    }
}

/// The `show` face: full detail for one flow id.
pub fn render_show(analysis: &Analysis, flow: &str) -> String {
    let mut out = String::new();
    let mut found = false;
    for source in &analysis.sources {
        for row in &source.rows {
            let matches = row_flow(row) == Some(flow);
            if !matches {
                continue;
            }
            found = true;
            out.push_str(&format!("== {} ==\n", source.name));
            match row {
                Row::Trace(t) => out.push_str(&trace_detail(t)),
                Row::PartialTrace(p) => {
                    out.push_str(&format!(
                        "partial record: flow={:?} origin={:?} generation={:?} closed={:?} events={} first={:?} last={:?} terminal-code={:?} span={:?}ms\n",
                        p.flow, p.origin, p.generation, p.closed, p.events,
                        p.first_stage, p.last_stage, p.terminal_code, p.duration_ms
                    ));
                    out.push_str(
                        "(field values above are whatever the record carried — see diagnostics for the defects)\n",
                    );
                }
                Row::Summary(s) => {
                    out.push_str(&format!(
                        "list summary: flow={} origin={} generation={} state={} events={} first_wall={} last_code={}\n(source stores summaries only — full detail needs a trace dump)\n",
                        s.flow,
                        s.origin,
                        s.generation,
                        s.state,
                        s.events.map_or("-".into(), |e| e.to_string()),
                        s.first_wall_ms
                            .map(utc::format_ms)
                            .unwrap_or_else(|| "-".into()),
                        s.last_code
                    ));
                }
                Row::PacketFlow(p) => {
                    out.push_str(&format!(
                        "packet flow: {}\ntransport={} packets={} captured_bytes={} wire_bytes={}\nfirst={} last={}\n",
                        p.key,
                        p.transport,
                        p.packets,
                        p.captured_bytes,
                        p.wire_bytes,
                        p.first_ns.map(utc::format_ns).unwrap_or_default(),
                        p.last_ns.map(utc::format_ns).unwrap_or_default(),
                    ));
                }
                Row::Absent(_) => {}
            }
        }
    }
    if !found {
        out.push_str(&format!(
            "flow {flow} not found in any analyzed source (absence within the analyzed set is not a tool error)\n"
        ));
    }
    out.push('\n');
    out.push_str(&analysis.render_diagnostics());
    out
}

fn trace_detail(trace: &ReplayTrace) -> String {
    let mut out = format!(
        "flow {} origin={} generation={} closed={} events={}\n",
        trace.flow.as_str(),
        trace.origin.as_str(),
        trace.generation,
        trace.closed,
        trace.events.len()
    );
    for event in &trace.events {
        out.push_str(&format!(
            "  seq={} {}{} {} evidence={} mono={}ms wall={} {}{}\n",
            event.seq,
            event.stage.as_str(),
            event
                .attempt
                .map(|a| format!("(attempt {})", a.0))
                .unwrap_or_default(),
            event.code,
            event.evidence.as_str(),
            event.monotonic_ms,
            utc::format_ms(event.wall_ms),
            if event.detail.is_empty() {
                "-"
            } else {
                &event.detail
            },
            if event.stage == TraceStage::Attempt && event.attempt.is_none() {
                " [no attempt id]"
            } else {
                ""
            }
        ));
    }
    out
}

/// The `aggregate` face: machine-field counts across contract-valid traces,
/// plus per-source record counts.
pub fn render_aggregate(analysis: &Analysis) -> String {
    let mut by_stage: BTreeMap<&'static str, u64> = BTreeMap::new();
    let mut by_evidence: BTreeMap<&'static str, u64> = BTreeMap::new();
    let mut by_code: BTreeMap<String, u64> = BTreeMap::new();
    let mut by_origin: BTreeMap<&'static str, u64> = BTreeMap::new();
    let mut traces = 0u64;
    let mut closed = 0u64;
    let mut attempts = 0u64;

    for source in &analysis.sources {
        for row in &source.rows {
            if let Row::Trace(t) = row {
                traces += 1;
                if t.closed {
                    closed += 1;
                }
                *by_origin.entry(t.origin.as_str()).or_insert(0) += 1;
                for event in &t.events {
                    *by_stage.entry(event.stage.as_str()).or_insert(0) += 1;
                    *by_evidence.entry(event.evidence.as_str()).or_insert(0) += 1;
                    *by_code.entry(event.code.clone()).or_insert(0) += 1;
                    if event.stage == TraceStage::Attempt {
                        attempts += 1;
                    }
                }
            }
        }
    }

    let total_rows: usize = analysis.sources.iter().map(|s| s.rows.len()).sum();
    let mut out = String::new();
    out.push_str(&analysis.findings_header());
    out.push('\n');
    out.push_str(&format!(
        "records: {total_rows} across {} source(s); {traces} contract-valid traces ({closed} closed), {} other records\n",
        analysis.sources.len(),
        total_rows as u64 - traces
    ));
    out.push_str(&format!("dial attempts: {attempts}\n"));
    if !by_origin.is_empty() {
        out.push_str("by origin:\n");
        for (k, v) in &by_origin {
            out.push_str(&format!("  {k}: {v}\n"));
        }
    }
    if !by_stage.is_empty() {
        out.push_str("events by stage:\n");
        for (k, v) in &by_stage {
            out.push_str(&format!("  {k}: {v}\n"));
        }
    }
    if !by_evidence.is_empty() {
        out.push_str("events by evidence:\n");
        for (k, v) in &by_evidence {
            out.push_str(&format!("  {k}: {v}\n"));
        }
    }
    if !by_code.is_empty() {
        out.push_str("events by reason code:\n");
        for (k, v) in &by_code {
            out.push_str(&format!("  {k}: {v}\n"));
        }
    }
    out.push_str(&analysis.render_diagnostics());
    out
}

/// The `export --format csv` face: one machine-readable row per record.
/// Only structural fields flow into CSV; free-text details never leave the
/// terminal faces.
pub fn export_csv(analysis: &Analysis) -> String {
    let mut out = String::new();
    out.push_str(
        "source,format,record_kind,flow,origin,generation,state,events,duration_ms,terminal_code\n",
    );
    for source in &analysis.sources {
        for row in &source.rows {
            let (kind, flow, origin, generation, state, events, duration, terminal) = match row {
                Row::Trace(t) => (
                    "trace",
                    t.flow.as_str().to_string(),
                    t.origin.as_str().to_string(),
                    t.generation.clone(),
                    if t.closed { "closed" } else { "active" }.to_string(),
                    Some(t.events.len() as u64),
                    trace_duration(t),
                    trace_terminal(t).map(String::from),
                ),
                Row::PartialTrace(p) => (
                    "partial-trace",
                    p.flow.clone().unwrap_or_default(),
                    p.origin.clone().unwrap_or_default(),
                    p.generation.clone().unwrap_or_default(),
                    p.closed
                        .map(|c| if c { "closed" } else { "active" })
                        .unwrap_or("")
                        .to_string(),
                    Some(p.events),
                    p.duration_ms,
                    p.terminal_code.clone(),
                ),
                Row::Summary(s) => (
                    "summary",
                    s.flow.clone(),
                    s.origin.clone(),
                    s.generation.clone(),
                    s.state.clone(),
                    s.events,
                    None,
                    Some(s.last_code.clone()),
                ),
                Row::Absent(a) => (
                    "absent",
                    a.flow.clone().unwrap_or_default(),
                    String::new(),
                    String::new(),
                    "absent".to_string(),
                    None,
                    None,
                    Some(a.absence_code.clone()),
                ),
                Row::PacketFlow(p) => (
                    "packet-flow",
                    p.key.clone(),
                    String::new(),
                    String::new(),
                    String::new(),
                    Some(p.packets),
                    p.first_ns
                        .zip(p.last_ns)
                        .map(|(f, l)| ((l - f) / 1_000_000) as u64),
                    Some(p.transport.clone()),
                ),
            };
            out.push_str(&format!(
                "{},{},{},{},{},{},{},{},{},{}\n",
                csv_field(&source.name),
                source.format.as_str(),
                kind,
                csv_field(&flow),
                csv_field(&origin),
                csv_field(&generation),
                csv_field(&state),
                events.map_or(String::new(), |e| e.to_string()),
                duration.map_or(String::new(), |d| d.to_string()),
                csv_field(&terminal.unwrap_or_default()),
            ));
        }
    }
    out
}

fn csv_field(text: &str) -> String {
    if text.contains(',') || text.contains('"') || text.contains('\n') {
        format!("\"{}\"", text.replace('"', "\"\""))
    } else {
        text.to_string()
    }
}

/// The `export --format redacted-json` face: contract-valid traces go
/// through the library's alias export (flow ids, generations, and free text
/// become opaque aliases; only trusted reason codes pass through). Records
/// that cannot go through the strict face are named and skipped — never
/// exported raw, because their content has not passed any validation.
pub fn export_redacted(analysis: &Analysis, trusted_codes: &[String]) -> (String, Vec<String>) {
    let trusted: Vec<&str> = trusted_codes.iter().map(String::as_str).collect();
    let mut skipped: Vec<String> = Vec::new();
    let mut items: Vec<serde_json::Value> = Vec::new();
    for source in &analysis.sources {
        for row in &source.rows {
            match row {
                Row::Trace(t) => items.push(
                    rillane_traffic::trace_json::redacted_trace_json(t, &trusted).into_inner(),
                ),
                Row::PartialTrace(p) => skipped.push(format!(
                    "{} partial-trace flow={} — failed contract validation, not exportable without the defects being repaired",
                    source.name,
                    p.flow.as_deref().unwrap_or("(no flow id)")
                )),
                Row::Summary(_) => skipped.push(format!(
                    "{} list summary — summaries carry no exportable trace body",
                    source.name
                )),
                Row::Absent(_) => {}
                Row::PacketFlow(p) => skipped.push(format!(
                    "{} packet flow {} — captures carry no trace contract to redact",
                    source.name, p.key
                )),
            }
        }
    }
    let out = serde_json::json!({
        "schema_version": 1u32,
        "export": "redacted-aliases",
        "trusted_reason_codes": trusted,
        "traces": items,
        "skipped": skipped,
    });
    (
        serde_json::to_string_pretty(&out).unwrap_or_default(),
        skipped,
    )
}

/// The `live` face: incremental one-line summaries as events stream in.
pub fn live_line(location: &str, row: &Row) -> Option<String> {
    match row {
        Row::PartialTrace(p) => Some(format!(
            "{location} flow {} events={}{}\n",
            p.flow.as_deref().unwrap_or("(no flow id)"),
            p.events,
            p.last_stage
                .as_deref()
                .map(|s| format!(" last-stage={s}"))
                .unwrap_or_default(),
        )),
        Row::Trace(t) => Some(format!(
            "{location} flow {} events={}{}\n",
            t.flow.as_str(),
            t.events.len(),
            t.events
                .last()
                .map(|e| format!(" last-stage={}", e.stage.as_str()))
                .unwrap_or_default(),
        )),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Diagnostic, SourceFormat};

    fn sample_analysis() -> Analysis {
        let mut source = SourceReport::new("dump.jsonl", SourceFormat::RestJson);
        source.diagnostics.push(Diagnostic::new(
            DiagKind::Loss,
            "dump.jsonl.items",
            "3 flows are in other pages",
        ));
        Analysis {
            sources: vec![source],
        }
    }

    #[test]
    fn findings_header_counts_by_kind() {
        let analysis = sample_analysis();
        assert_eq!(analysis.count(DiagKind::Loss), 1);
        assert_eq!(analysis.count(DiagKind::FieldGap), 0);
        assert!(analysis.has_findings());
        assert!(analysis.findings_header().contains("1 loss"));
    }

    #[test]
    fn diagnostics_block_groups_and_names_sources() {
        let text = sample_analysis().render_diagnostics();
        assert!(text.contains("[loss]"));
        assert!(text.contains("dump.jsonl"));
        assert!(text.contains("3 flows"));
    }

    #[test]
    fn clean_analysis_reports_none() {
        let analysis = Analysis {
            sources: vec![SourceReport::new("x", SourceFormat::Pcap)],
        };
        assert!(analysis.render_diagnostics().contains("(none"));
    }

    #[test]
    fn csv_escapes_commas_and_quotes() {
        assert_eq!(csv_field("plain"), "plain");
        assert_eq!(csv_field("a,b"), "\"a,b\"");
        assert_eq!(csv_field("a\"b"), "\"a\"\"b\"");
    }
}
