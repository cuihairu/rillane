// REST/FFI response-file source (RIL-156): JSONL streams of the frozen
// shapes, single pretty-printed objects, or arrays of records. Truncation is
// a first-class finding: an incomplete final JSONL line and a cut-off
// pretty-printed document are named with their position, and every record
// before the cut still lands in the report.

use serde_json::Value;

use crate::gaps::{analyze_json_record, RecordAnalysis, TraceJsonRecord};
use crate::model::{DiagKind, Diagnostic, SourceFormat, SourceReport};

/// Ingest one file of REST/FFI response records.
pub fn ingest(name: &str, text: &str) -> SourceReport {
    if let Some(first_non_space) = text.bytes().position(|b| !b.is_ascii_whitespace()) {
        if text.as_bytes()[first_non_space] == b'[' {
            return ingest_array(name, text);
        }
    }
    // A single pretty-printed record parses as one document; JSONL does
    // not (a second record reads as "trailing characters"). Whole-document
    // first, then per-line, then the document-level failure named once.
    match serde_json::from_str::<Value>(text) {
        Ok(value) => {
            let mut report = SourceReport::new(name, SourceFormat::RestJson);
            let analysis = analyze_json_record(&TraceJsonRecord::new(value), name);
            report.rows.extend(analysis.rows);
            report.diagnostics.extend(analysis.diagnostics);
            report
        }
        Err(doc_err) => {
            let any_line_parses = text
                .lines()
                .filter_map(|line| line.trim().strip_prefix('{').map(|_| line.trim()))
                .any(|line| serde_json::from_str::<Value>(line).is_ok());
            if any_line_parses {
                return ingest_jsonl(name, text);
            }
            let mut report = SourceReport::new(name, SourceFormat::RestJson);
            report.diagnostics.push(line_error(name, &doc_err, true));
            report
        }
    }
}

fn ingest_jsonl(name: &str, text: &str) -> SourceReport {
    let mut report = SourceReport::new(name, SourceFormat::RestJson);
    let mut any_parsed = false;
    let total_lines = text.lines().count();
    for (idx, line) in text.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let location = format!("{name}:{}", idx + 1);
        match serde_json::from_str::<Value>(line) {
            Ok(value) => {
                let analysis = analyze_json_record(&TraceJsonRecord::new(value), &location);
                report.rows.extend(analysis.rows);
                report.diagnostics.extend(analysis.diagnostics);
                any_parsed = true;
            }
            Err(err) => {
                report.diagnostics.push(line_error(&location, &err, false));
            }
        }
    }
    // A nonempty file where nothing parsed is not JSONL at all — say so
    // instead of reporting N unsupported records.
    if !any_parsed && total_lines > 0 && !report.diagnostics.is_empty() {
        report.diagnostics.insert(
            0,
            Diagnostic::new(
                DiagKind::Unsupported,
                name,
                "no line parsed as JSON — is this file really a response dump?",
            ),
        );
    }
    report
}

fn ingest_array(name: &str, text: &str) -> SourceReport {
    let mut report = SourceReport::new(name, SourceFormat::RestJson);
    match serde_json::from_str::<Value>(text) {
        Ok(Value::Array(items)) => {
            for (idx, item) in items.iter().enumerate() {
                let location = format!("{name}[{idx}]");
                let analysis = analyze_json_record(&TraceJsonRecord::new(item.clone()), &location);
                report.rows.extend(analysis.rows);
                report.diagnostics.extend(analysis.diagnostics);
            }
        }
        Ok(_) => unreachable!("dispatched on '['"),
        Err(err) => {
            report.diagnostics.push(line_error(name, &err, true));
        }
    }
    report
}

/// Name a serde failure precisely: EOF-category errors mean the byte stream
/// stops mid-structure (truncation); anything else is malformed input.
fn line_error(location: &str, err: &serde_json::Error, whole_file: bool) -> Diagnostic {
    if err.is_eof() {
        Diagnostic::new(
            DiagKind::Truncation,
            location.to_string(),
            format!(
                "{} stops mid-structure at {} — the file was cut off; everything before this point is still analyzed",
                if whole_file {
                    "pretty-printed document"
                } else {
                    "record"
                },
                serde_position(err),
            ),
        )
    } else {
        Diagnostic::new(
            DiagKind::Unsupported,
            location.to_string(),
            format!("not valid JSON at {} ({err})", serde_position(err)),
        )
    }
}

fn serde_position(err: &serde_json::Error) -> String {
    match (err.line(), err.column()) {
        (0, 0) => "an unknown position".to_string(),
        (line, 0) => format!("line {line}"),
        (line, col) => format!("line {line} column {col}"),
    }
}

/// One analyzed record from a live stream: same classification face, one
/// line at a time.
pub fn analyze_stream_line(line: &str, location: &str) -> RecordAnalysis {
    match serde_json::from_str::<Value>(line.trim()) {
        Ok(value) => analyze_json_record(&TraceJsonRecord::new(value), location),
        Err(err) => {
            let mut out = RecordAnalysis::default();
            out.diagnostics.push(line_error(location, &err, false));
            out
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Row;

    #[test]
    fn jsonl_records_classify_and_parse() {
        let text = concat!(
            r#"{"schema_version":1,"found":true,"absence":null,"trace":{"flow":"f-1","origin":"stream","generation":"g","closed":true,"events":[{"seq":0,"stage":"takeover","attempt":null,"code":"a","evidence":"observed","monotonic_ms":0,"wall_ms":1,"detail":""},{"seq":1,"stage":"close","attempt":null,"code":"session.closed","evidence":"observed","monotonic_ms":2,"wall_ms":3,"detail":""}]}}"#,
            "\n",
            r#"{"schema_version":1,"total_matching":1,"offset":0,"limit":20,"items":[{"flow":"f-2","origin":"stream","generation":"g","state":"closed","events":1,"first_wall_ms":1,"last_code":"x"}]}"#,
            "\n",
        );
        let report = ingest("dump.jsonl", text);
        assert_eq!(report.rows.len(), 2);
        assert!(report.diagnostics.is_empty(), "{:?}", report.diagnostics);
        assert_eq!(report.format, SourceFormat::RestJson);
    }

    #[test]
    fn array_file_parses_all_records() {
        let text =
            "[{\"schema_version\":1,\"total_matching\":0,\"offset\":0,\"limit\":20,\"items\":[]}]";
        let report = ingest("dump.json", text);
        assert!(report.rows.is_empty());
        assert!(report.diagnostics.is_empty(), "{:?}", report.diagnostics);
    }

    #[test]
    fn pretty_printed_single_record_parses() {
        let text = "{\n  \"traces_admitted\": 3,\n  \"traces_sampled_out\": 0,\n  \"flows_dropped_active_limit\": 0,\n  \"events_dropped_per_flow\": 0,\n  \"traces_dropped_overflow\": 0,\n  \"events_dropped_overflow\": 0,\n  \"traces_expired\": 0,\n  \"closed_pending\": 0,\n  \"active_traces\": 2\n}\n";
        let report = ingest("stats.json", text);
        assert!(report.rows.is_empty());
        assert!(report.diagnostics.is_empty(), "{:?}", report.diagnostics);
    }

    #[test]
    fn truncated_final_jsonl_line_is_named() {
        let good = r#"{"schema_version":1,"found":true,"absence":null,"trace":{"flow":"f-1","origin":"stream","generation":"g","closed":false,"events":[]}}"#;
        // closed:false is a named loss finding; this test only asserts the
        // row survived, which it does.
        let cut = r#"{"schema_version":1,"found":true,"trace":{"flow":"f-cut","origin""#;
        let text = format!("{good}\n{cut}");
        let report = ingest("dump.jsonl", &text);
        assert_eq!(report.rows.len(), 1, "record before the cut still analyzed");
        assert!(
            report
                .diagnostics
                .iter()
                .any(|d| d.kind == DiagKind::Truncation && d.location == "dump.jsonl:2"),
            "{:?}",
            report.diagnostics
        );
    }

    #[test]
    fn truncated_pretty_document_is_named_with_position() {
        let text = "{\n  \"schema_version\": 1,\n  \"found\": true,\n  \"tr";
        let report = ingest("dump.json", text);
        assert!(report.rows.is_empty());
        let trunc: Vec<_> = report
            .diagnostics
            .iter()
            .filter(|d| d.kind == DiagKind::Truncation)
            .collect();
        assert_eq!(trunc.len(), 1, "{:?}", report.diagnostics);
        assert!(trunc[0].note.contains("line 4"), "{:?}", trunc);
    }

    #[test]
    fn malformed_line_is_unsupported_not_truncation() {
        // `{"a": 1}` parses as JSON but matches no response shape; "not
        // json" is a syntax error. Neither is a truncation finding.
        let text = "{\"a\": 1}\nnot json at all\n";
        let report = ingest("dump.jsonl", text);
        assert_eq!(report.rows.len(), 0);
        assert!(
            report
                .diagnostics
                .iter()
                .all(|d| d.kind == DiagKind::Unsupported),
            "{:?}",
            report.diagnostics
        );
    }

    #[test]
    fn non_json_file_states_so_once() {
        let report = ingest("random.txt", "hello world\nsecond line\n");
        assert!(report.rows.is_empty());
        assert_eq!(report.diagnostics[0].kind, DiagKind::Unsupported);
        assert!(report.diagnostics[0].note.contains("not valid JSON"));
    }

    #[test]
    fn blank_lines_are_skipped() {
        let good = r#"{"schema_version":1,"total_matching":0,"offset":0,"limit":20,"items":[]}"#;
        let text = format!("\n{good}\n\n");
        let report = ingest("dump.jsonl", &text);
        assert!(report.diagnostics.is_empty());
    }

    #[test]
    fn trace_row_carries_flow_id() {
        let text = r#"{"schema_version":1,"found":true,"absence":null,"trace":{"flow":"f-9","origin":"association","generation":"g","closed":false,"events":[]}}"#;
        let report = ingest("dump.jsonl", text);
        match report.rows.first() {
            Some(Row::Trace(t)) => assert_eq!(t.flow.as_str(), "f-9"),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn unclosed_trace_is_named_loss() {
        let text = r#"{"schema_version":1,"found":true,"absence":null,"trace":{"flow":"f-2","origin":"stream","generation":"g","closed":false,"events":[]}}"#;
        let report = ingest("dump.jsonl", text);
        assert!(
            report
                .diagnostics
                .iter()
                .any(|d| d.kind == DiagKind::Loss && d.note.contains("not closed")),
            "{:?}",
            report.diagnostics
        );
        assert!(matches!(report.rows.first(), Some(Row::Trace(_))));
    }
}
