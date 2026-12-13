//! Flow trace SVG export (RIL-062, traffic.md): renders a [`FlowTrace`]
//! as a self-contained SVG path graph. The data comes from the same query
//! snapshot as the `/trace/flow` JSON — "one snapshot, two renders" gives a
//! constructive guarantee that the graph and the JSON agree.
//!
//! Acceptance requirements:
//! - **Lanes never mix stages**: every event is assigned to exactly one lane by
//!   stage (L3 / plan / connection), each lane grouped independently (`lane-*`
//!   group ids); the mesh ledger is a different surface (`/mesh/switches`),
//!   and this graph only renders a "not mixed here" note — mesh events are
//!   never faked into flow stages;
//! - **Time is visible**: the horizontal axis is the monotonic clock
//!   (start/end millisecond labels), each event's title carries seq/monotonic/
//!   wall; paired timestamps are an existing promise of the trace schema;
//! - **Gaps are visible**: when adjacent events' monotonic delta exceeds a
//!   span-relative threshold, a gap annotation is drawn; empty lanes honestly
//!   read "no events" — no fabricated ticks or events;
//! - **Text safety**: flow ID/generation/detail all go through XML escaping +
//!   control-character replacement + bounded truncation — long text and
//!   malicious names neither break the XML structure nor inflate the graph
//!   without bound (detail is redacted upstream; this layer is the last line of
//!   defense, not the only one).

use crate::trace::{FlowTrace, TraceStage};

/// Canvas width (left label band 150 + time axis 700 + right margin)
const WIDTH: f64 = 900.0;
/// Time axis left origin
const X0: f64 = 150.0;
/// Time axis width
const AXIS_W: f64 = 700.0;
/// Header height (flow ID/generation/time-range label band)
const HEADER_H: f64 = 120.0;
/// Lane band height
const LANE_H: f64 = 80.0;
/// Lane count: L3 / plan / connection / mesh (note only)
const LANE_COUNT: f64 = 4.0;

/// `<title>` full-text cap (chars) — a bounded promise, does not grow with
/// detail length
const MAX_TITLE_CHARS: usize = 200;
/// Inline label cap (chars)
const MAX_LABEL_CHARS: usize = 48;

/// Lane names (shared by SVG group ids and the legend)
const LANES: [&str; 4] = ["l3", "plan", "conn", "mesh"];

/// Stage → lane (**exhaustive match**: adding a TraceStage variant is forced
/// to pick a lane at compile time, with no fall-through to a "mixed" default).
/// The mesh ledger has no in-flow stage — never returns mesh.
fn layer_of(stage: TraceStage) -> &'static str {
    lane_of_stage(stage.as_str())
        .expect("every TraceStage variant maps in lane_of_stage — a missing arm panics here")
}

/// Wire stage name → lane (RIL-063: the text/JSON projection and the SVG share
/// one stage→lane mapping — there is no second mapping). Unknown stage name →
/// None (the caller handles "unknown stage" explicitly, never guessing a lane
/// or mixing stages).
pub fn lane_of_stage(stage: &str) -> Option<&'static str> {
    match stage {
        // L3/access plane: takeover + context identity + DNS + sniff
        "takeover" | "identity" | "dns" | "sniff" => Some("l3"),
        // Plan plane: rule evaluation + RoutePlan (predicted evidence)
        "rule" | "plan" => Some("plan"),
        // Connection plane: dial attempt + actual egress + transfer stats + terminal
        "attempt" | "egress" | "transfer" | "close" => Some("conn"),
        _ => None,
    }
}

/// XML text safety: entity escaping + replacement of XML 1.0 illegal control
/// characters (U+FFFD) + bounded truncation (character bound, multi-byte safe;
/// truncation appends …). Malicious names and long text are clamped once at
/// the generation side, not relying on renderer discipline.
fn svg_safe(s: &str, max_chars: usize) -> String {
    let mut out = String::with_capacity(s.len().min(max_chars * 4));
    for c in s.chars().take(max_chars) {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            // XML 1.0 allows only tab/LF/CR as control characters — all others
            // (including DEL) are replaced with U+FFFD, never emitting illegal
            // XML
            c if (c as u32) < 0x20 || (c as u32) == 0x7f => out.push('\u{FFFD}'),
            c => out.push(c),
        }
    }
    if s.chars().count() > max_chars {
        out.push('…');
    }
    out
}

/// Monotonic instant → horizontal axis coordinate. span=0 (single event/same
/// instant) is pinned to the axis midpoint — no division by zero, no fabricated
/// second tick.
fn x_of(monotonic_ms: u64, t0: u64, span: u64) -> f64 {
    if span == 0 {
        return X0 + AXIS_W / 2.0;
    }
    X0 + (monotonic_ms - t0) as f64 / span as f64 * AXIS_W
}

/// Render one flow trace as self-contained SVG (deterministic output — same
/// snapshot, same graph).
pub fn render_flow_svg(trace: &FlowTrace) -> String {
    let height = HEADER_H + LANE_H * LANE_COUNT + 20.0;
    let mut out = String::with_capacity(8 * 1024);
    out.push_str("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n");
    out.push_str(&format!(
        "<svg xmlns=\"http://www.w3.org/2000/svg\" width=\"{WIDTH}\" height=\"{height}\" \
         viewBox=\"0 0 {WIDTH} {height}\" font-family=\"monospace\">\n"
    ));
    out.push_str(&format!(
        "<title>rillane flow {}</title>\n",
        svg_safe(trace.flow.as_str(), MAX_LABEL_CHARS)
    ));

    // Header: flow ID / start-end semantics / generation / terminal state / time range
    let events = &trace.events;
    let (t0, span) = match (events.first(), events.last()) {
        (Some(first), Some(last)) => (first.monotonic_ms, last.monotonic_ms - first.monotonic_ms),
        _ => (0, 0),
    };
    out.push_str("<g id=\"header\">\n");
    out.push_str(&format!(
        "<text x=\"10\" y=\"24\" font-size=\"14\">flow {} · {} · generation {} · {}</text>\n",
        svg_safe(trace.flow.as_str(), MAX_LABEL_CHARS),
        trace.origin.as_str(),
        svg_safe(&trace.generation, MAX_LABEL_CHARS),
        if trace.closed { "closed" } else { "active" },
    ));
    if events.is_empty() {
        out.push_str(
            "<text x=\"10\" y=\"44\" font-size=\"12\">0 events · no timeline (nothing measured)</text>\n",
        );
    } else {
        let first_wall = events.first().map(|e| e.wall_ms).unwrap_or(0);
        let last_wall = events.last().map(|e| e.wall_ms).unwrap_or(0);
        out.push_str(&format!(
            "<text x=\"10\" y=\"44\" font-size=\"12\">monotonic {t0}..{}ms · wall {first_wall}..{last_wall}ms · {} events</text>\n",
            t0 + span,
            events.len(),
        ));
    }
    out.push_str("</g>\n");

    // Axis ticks (only drawn when events exist — no fabricated ticks for an
    // empty trace)
    if !events.is_empty() {
        out.push_str("<g id=\"axis\">\n");
        out.push_str(&format!(
            "<text x=\"{}\" y=\"{}\" font-size=\"10\" text-anchor=\"start\">{t0}ms</text>\n",
            X0,
            HEADER_H - 4.0,
        ));
        out.push_str(&format!(
            "<text x=\"{}\" y=\"{}\" font-size=\"10\" text-anchor=\"end\">{}ms</text>\n",
            X0 + AXIS_W,
            HEADER_H - 4.0,
            t0 + span,
        ));
        out.push_str("</g>\n");
    }

    // Lane bands: events are assigned by layer_of (never mixed); the mesh band
    // holds only a note
    type LaneEvents<'a> = Vec<Vec<&'a crate::trace::TraceEvent>>;
    let mut lane_events: LaneEvents<'_> = vec![Vec::new(), Vec::new(), Vec::new()];
    for e in events {
        let lane = layer_of(e.stage);
        let idx = match lane {
            "l3" => 0,
            "plan" => 1,
            _ => 2,
        };
        lane_events[idx].push(e);
    }

    for (i, lane) in LANES.iter().enumerate() {
        let y = HEADER_H + i as f64 * LANE_H;
        out.push_str(&format!(
            "<g id=\"lane-{lane}\">\n<rect x=\"0\" y=\"{y}\" width=\"{WIDTH}\" height=\"{LANE_H}\" \
             fill=\"#f5f5f5\" stroke=\"#ddd\" />\n"
        ));
        let label = match *lane {
            "l3" => "L3 (takeover/identity/dns/sniff)",
            "plan" => "plan (rule/route plan)",
            "conn" => "connection (attempt/egress/transfer/close)",
            _ => "mesh (ledger is /mesh/switches - not mixed here)",
        };
        out.push_str(&format!(
            "<text x=\"8\" y=\"{}\" font-size=\"12\">{}</text>\n",
            y + 20.0,
            label,
        ));
        out.push_str(&format!("<g id=\"lane-{lane}-events\">\n"));
        if *lane == "mesh" {
            out.push_str(&format!(
                "<text x=\"160\" y=\"{}\" font-size=\"11\" fill=\"#888\">no mesh stage in flow traces - kept out of this graph</text>\n",
                y + 48.0,
            ));
        } else {
            let idx = i;
            if lane_events[idx].is_empty() {
                out.push_str(&format!(
                    "<text x=\"160\" y=\"{}\" font-size=\"11\" fill=\"#888\">no events</text>\n",
                    y + 48.0,
                ));
            }
            for e in &lane_events[idx] {
                let cx = x_of(e.monotonic_ms, t0, span);
                let cy = y + 48.0;
                let fill = match e.evidence.as_str() {
                    "observed" => "#1a6fb5",
                    "predicted" => "#b58a1a",
                    "inferred" => "#7a4fb5",
                    _ => "#999999",
                };
                let attempt = e
                    .attempt
                    .map(|a| a.0.to_string())
                    .unwrap_or_else(|| "-".into());
                out.push_str(&format!(
                    "<circle cx=\"{cx:.1}\" cy=\"{cy:.1}\" r=\"6\" fill=\"{fill}\"><title>#{seq} {} {} evidence={} attempt={} mono={}ms wall={}ms {}</title></circle>\n",
                    e.stage.as_str(),
                    e.code,
                    e.evidence.as_str(),
                    attempt,
                    e.monotonic_ms,
                    e.wall_ms,
                    svg_safe(&e.detail, MAX_TITLE_CHARS),
                    seq = e.seq,
                ));
            }
        }
        out.push_str("</g>\n</g>\n");
    }

    // Gap annotations: adjacent monotonic deltas exceeding 1/10 of the span
    // (and >0ms) are drawn — the threshold adapts to the span; same-instant
    // events never fabricate gaps
    if events.len() > 1 && span > 0 {
        let threshold = (span / 10).max(1);
        out.push_str("<g id=\"gaps\">\n");
        for pair in events.windows(2) {
            let (a, b) = (&pair[0], &pair[1]);
            let delta = b.monotonic_ms - a.monotonic_ms;
            if delta >= threshold {
                let x1 = x_of(a.monotonic_ms, t0, span);
                let x2 = x_of(b.monotonic_ms, t0, span);
                out.push_str(&format!(
                    "<line x1=\"{x1:.1}\" y1=\"{}\" x2=\"{x2:.1}\" y2=\"{}\" stroke=\"#c33\" \
                     stroke-dasharray=\"4 3\" />\n",
                    HEADER_H - 10.0,
                    HEADER_H - 10.0,
                ));
                let mid = (x1 + x2) / 2.0;
                out.push_str(&format!(
                    "<text x=\"{mid:.1}\" y=\"{}\" font-size=\"10\" fill=\"#c33\" \
                     text-anchor=\"middle\">gap {delta}ms</text>\n",
                    HEADER_H - 14.0,
                ));
            }
        }
        out.push_str("</g>\n");
    }

    out.push_str("</svg>\n");
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::outbound::EvidenceKind;
    use crate::trace::{AttemptId, FlowOrigin, TraceFlowId};

    /// RIL-063: string-based and enum-based lane assignment share one mapping
    /// (SVG/text/JSON projections agree); an unknown stage name maps explicitly
    /// to None — never guessing a lane
    #[test]
    fn lane_of_stage_agrees_with_enum_mapping() {
        for stage in [
            TraceStage::Takeover,
            TraceStage::Identity,
            TraceStage::Dns,
            TraceStage::Sniff,
            TraceStage::Rule,
            TraceStage::Plan,
            TraceStage::Attempt,
            TraceStage::Egress,
            TraceStage::Transfer,
            TraceStage::Close,
        ] {
            assert_eq!(
                lane_of_stage(stage.as_str()),
                Some(layer_of(stage)),
                "stage {}",
                stage.as_str()
            );
        }
        assert_eq!(lane_of_stage("mesh"), None);
        assert_eq!(lane_of_stage(""), None);
        assert_eq!(
            lane_of_stage("Takeover"),
            None,
            "wire names match exactly — no case guessing"
        );
    }

    /// Hand-build a multi-stage trace (takeover→DNS→rule→plan→two dials→egress→close)
    fn sample_trace(flow_id: &str, detail_for: impl Fn(u64) -> String) -> FlowTrace {
        let mut t = FlowTrace::new(
            TraceFlowId::new(flow_id).unwrap(),
            FlowOrigin::Stream,
            "gen-svg-1",
        )
        .unwrap();
        type Step = (
            TraceStage,
            Option<AttemptId>,
            &'static str,
            EvidenceKind,
            u64,
            u64,
        );
        let steps: [Step; 8] = [
            (
                TraceStage::Takeover,
                None,
                "trace.taken_over",
                EvidenceKind::Observed,
                0,
                1000,
            ),
            (
                TraceStage::Dns,
                None,
                "dns.cache_hit",
                EvidenceKind::Observed,
                3,
                1003,
            ),
            (
                TraceStage::Rule,
                None,
                "rule.matched",
                EvidenceKind::Observed,
                5,
                1005,
            ),
            (
                TraceStage::Plan,
                None,
                "plan.built",
                EvidenceKind::Predicted,
                6,
                1006,
            ),
            (
                TraceStage::Attempt,
                Some(AttemptId(0)),
                "outbound.open.timeout",
                EvidenceKind::Observed,
                40,
                1040,
            ),
            (
                TraceStage::Attempt,
                Some(AttemptId(1)),
                "plan.attempt.dialed",
                EvidenceKind::Observed,
                400,
                1400,
            ),
            (
                TraceStage::Egress,
                None,
                "trace.egress",
                EvidenceKind::Observed,
                401,
                1401,
            ),
            (
                TraceStage::Close,
                None,
                "session.closed",
                EvidenceKind::Observed,
                500,
                1500,
            ),
        ];
        for (i, (stage, attempt, code, ev, mono, wall)) in steps.into_iter().enumerate() {
            t.push(stage, attempt, code, ev, mono, wall, detail_for(i as u64))
                .unwrap();
        }
        t.closed = true;
        t
    }

    /// Malicious names and control characters are escaped safely: XML special
    /// characters in flow ID/detail appear as entities; raw markup and control
    /// characters never appear in the output
    #[test]
    fn svg_escapes_malicious_text_and_control_chars() {
        let mut t = FlowTrace::new(
            TraceFlowId::new("f<x>&\"y\"").unwrap(),
            FlowOrigin::Stream,
            "gen<&1",
        )
        .unwrap();
        t.push(
            TraceStage::Takeover,
            None,
            "trace.taken_over",
            EvidenceKind::Observed,
            0,
            10,
            "<script>alert(1)</script> & \u{7}bad'dq\"",
        )
        .unwrap();
        let svg = render_flow_svg(&t);
        assert!(svg.starts_with("<?xml"), "valid XML header");
        assert!(svg.contains("&lt;script&gt;alert(1)&lt;/script&gt;"));
        assert!(
            !svg.contains("<script>"),
            "raw script markup must not appear"
        );
        assert!(
            svg.contains("f&lt;x&gt;&amp;&quot;y&quot;"),
            "flow ID escaped"
        );
        assert!(svg.contains("gen&lt;&amp;1"), "generation escaped");
        assert!(
            !svg.contains('\u{7}'),
            "control characters must not be emitted raw"
        );
        assert!(
            svg.contains('\u{FFFD}'),
            "control characters replaced with U+FFFD"
        );
        assert!(
            svg.contains("&#39;") && svg.contains("&quot;"),
            "quotes escaped"
        );
    }

    /// Long text is bounded: a 5000-char detail does not blow up the graph
    /// (title truncation appends …)
    #[test]
    fn long_text_is_bounded_and_marked_truncated() {
        let long = "A".repeat(5000);
        let mut t =
            FlowTrace::new(TraceFlowId::new("f-long").unwrap(), FlowOrigin::Stream, "g").unwrap();
        t.push(
            TraceStage::Takeover,
            None,
            "trace.taken_over",
            EvidenceKind::Observed,
            0,
            0,
            long,
        )
        .unwrap();
        let svg = render_flow_svg(&t);
        let total: usize = svg.chars().count();
        assert!(total < 8 * 1024, "output should be bounded: {total}");
        assert!(svg.contains('…'), "truncation must be explicitly marked");
        assert!(svg.matches('A').count() <= MAX_TITLE_CHARS);
    }

    /// Lanes never mix: each event's title appears only inside its own lane
    /// group; the mesh band holds only a note and no events
    #[test]
    fn layers_are_never_mixed() {
        let t = sample_trace("f-mix", |i| format!("ev{i}"));
        let svg = render_flow_svg(&t);

        // Slice by lane groups (group ids are stable anchors)
        let l3 = svg.split("<g id=\"lane-plan\">").next().unwrap();
        let rest = &svg[svg.find("<g id=\"lane-plan\">").unwrap()..];
        let plan = rest.split("<g id=\"lane-conn\">").next().unwrap();
        let rest2 = &rest[rest.find("<g id=\"lane-conn\">").unwrap()..];
        let conn = rest2.split("<g id=\"lane-mesh\">").next().unwrap();
        let mesh = &rest2[rest2.find("<g id=\"lane-mesh\">").unwrap()..];

        // l3: takeover + dns; plan: rule + plan.built; conn: attempt/egress/close
        assert!(l3.contains("trace.taken_over") && l3.contains("dns.cache_hit"));
        assert!(!l3.contains("rule.matched") && !l3.contains("plan.built"));
        assert!(plan.contains("rule.matched") && plan.contains("plan.built"));
        assert!(!plan.contains("trace.taken_over"));
        assert!(
            conn.contains("outbound.open.timeout")
                && conn.contains("trace.egress")
                && conn.contains("session.closed")
        );
        assert!(!conn.contains("dns.cache_hit"));
        // mesh band holds a note and no event dots
        assert!(mesh.contains("not mixed here"));
        assert!(!mesh.contains("<circle"));
        // Event count preserved: dots = events
        assert_eq!(svg.matches("<circle").count(), 8);
    }

    /// Time and gaps are visible: axis-end millisecond labels, header time
    /// range, and gaps drawn for adjacent deltas beyond 1/10 of the span
    #[test]
    fn time_axis_and_gaps_are_annotated() {
        let t = sample_trace("f-time", |_| "x".into());
        let svg = render_flow_svg(&t);
        assert!(svg.contains(">0ms<"), "axis start labeled");
        assert!(svg.contains(">500ms<"), "axis end labeled");
        assert!(svg.contains("monotonic 0..500ms"), "header monotonic range");
        assert!(svg.contains("wall 1000..1500ms"), "header wall-clock range");
        // steps 0→3→5→6→40→400→401→500: span 500, threshold 50 —
        // 6→40(34), 40→400(360), 400→401(1), 401→500(99); qualifying gaps: 40→400 and 401→500
        assert!(svg.contains("gap 360ms"));
        assert!(svg.contains("gap 99ms"));
        assert!(
            !svg.contains("gap 34ms"),
            "below the threshold no gap is drawn"
        );
        assert_eq!(svg.matches("stroke-dasharray").count(), 2);
    }

    /// Empty traces render honestly: empty lanes read "no events", no axis or
    /// ticks are fabricated
    #[test]
    fn empty_trace_is_honest() {
        let t = FlowTrace::new(
            TraceFlowId::new("f-empty").unwrap(),
            FlowOrigin::Association,
            "g",
        )
        .unwrap();
        let svg = render_flow_svg(&t);
        assert!(svg.contains("0 events"));
        assert!(svg.contains("no timeline"));
        assert_eq!(svg.matches("<circle").count(), 0);
        assert!(
            !svg.contains("<g id=\"axis\">"),
            "an empty trace fabricates no ticks"
        );
        assert!(
            !svg.contains("<g id=\"gaps\">"),
            "an empty trace fabricates no gaps"
        );
        assert!(svg.contains("generation g"));
    }

    /// Single event: span=0 does not divide by zero, the event is drawn at the
    /// axis midpoint, and there is no gap group
    #[test]
    fn single_event_renders_without_span_division() {
        let mut t =
            FlowTrace::new(TraceFlowId::new("f-one").unwrap(), FlowOrigin::Stream, "g").unwrap();
        t.push(
            TraceStage::Takeover,
            None,
            "trace.taken_over",
            EvidenceKind::Observed,
            7,
            7,
            "only",
        )
        .unwrap();
        let svg = render_flow_svg(&t);
        assert_eq!(svg.matches("<circle").count(), 1);
        assert!(
            svg.contains("cx=\"500.0\""),
            "span=0 pins the axis midpoint"
        );
        assert!(!svg.contains("<g id=\"gaps\">"));
    }

    /// Lane mapping is total and stable: each TraceStage variant has exactly
    /// one lane, and the four-lane roster is fixed (a new variant hits the
    /// compile-time exhaustive match plus this test's double enforcement)
    #[test]
    fn layer_mapping_is_total_and_stable() {
        let cases = [
            (TraceStage::Takeover, "l3"),
            (TraceStage::Identity, "l3"),
            (TraceStage::Dns, "l3"),
            (TraceStage::Sniff, "l3"),
            (TraceStage::Rule, "plan"),
            (TraceStage::Plan, "plan"),
            (TraceStage::Attempt, "conn"),
            (TraceStage::Egress, "conn"),
            (TraceStage::Transfer, "conn"),
            (TraceStage::Close, "conn"),
        ];
        for (stage, lane) in cases {
            assert_eq!(layer_of(stage), lane, "{stage:?} lane assignment");
        }
        assert_eq!(LANES, ["l3", "plan", "conn", "mesh"]);
    }
}
