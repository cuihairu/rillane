// Normalized analysis model (RIL-156): every source folds into rows plus
// diagnostics. The acceptance clause — field gaps, loss, and truncation must
// be recognizable from every source — lives here as one diagnostic type so
// list/detail/aggregate/export all surface findings the same way. Rows keep
// only what the source actually provided; absence of an optional field is a
// named diagnostic, never a silent default.

use rillane_traffic::trace_json::ReplayTrace;

/// What a diagnostic is about. The three acceptance categories map directly:
/// [`DiagKind::FieldGap`] (字段缺口), [`DiagKind::Loss`] (丢失),
/// [`DiagKind::Truncation`] (截断). [`DiagKind::Unsupported`] names shapes the
/// tool refuses to guess about (wrong schema major, malformed structure).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DiagKind {
    /// An expected field is absent, or a present value contradicts the
    /// schema's semantic rule (e.g. an Attempt-stage event with no attempt id).
    FieldGap,
    /// Records or data that the source itself reports as not stored: list
    /// pages shorter than total_matching, collector drop counters, events
    /// absent from a queried range, interface drop counters.
    Loss,
    /// The byte stream or file ends mid-structure: an incomplete final JSON
    /// line, a cut-off pretty-printed document, a capture file ending inside
    /// a packet, snaplen-shortened packets.
    Truncation,
    /// The input is well-formed but this tool does not read it (unknown
    /// schema major version, unknown record shape, invalid record).
    Unsupported,
}

impl DiagKind {
    pub fn as_str(self) -> &'static str {
        match self {
            DiagKind::FieldGap => "field-gap",
            DiagKind::Loss => "loss",
            DiagKind::Truncation => "truncation",
            DiagKind::Unsupported => "unsupported",
        }
    }
}

/// One finding. `location` names where (file, record index, JSON pointer,
/// byte offset); `note` says what is missing/lost/cut. Both are plain strings
/// — diagnostics are for humans first, stable kind codes for scripts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Diagnostic {
    pub kind: DiagKind,
    pub location: String,
    pub note: String,
}

impl Diagnostic {
    pub fn new(kind: DiagKind, location: impl Into<String>, note: impl Into<String>) -> Self {
        Diagnostic {
            kind,
            location: location.into(),
            note: note.into(),
        }
    }
}

/// The nine collector counters carried by absence responses and stats files.
/// Every field is optional on purpose: a stats source that omits a counter is
/// itself a field gap, and the report names it instead of printing a zero
/// that was never measured.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct CollectorCounters {
    pub traces_admitted: Option<u64>,
    pub traces_sampled_out: Option<u64>,
    pub flows_dropped_active_limit: Option<u64>,
    pub events_dropped_per_flow: Option<u64>,
    pub traces_dropped_overflow: Option<u64>,
    pub events_dropped_overflow: Option<u64>,
    pub traces_expired: Option<u64>,
    pub closed_pending: Option<u64>,
    pub active_traces: Option<u64>,
}

/// The counter names in canonical order (drives parsing and gap reporting).
pub const COLLECTOR_COUNTERS: [&str; 9] = [
    "traces_admitted",
    "traces_sampled_out",
    "flows_dropped_active_limit",
    "events_dropped_per_flow",
    "traces_dropped_overflow",
    "events_dropped_overflow",
    "traces_expired",
    "closed_pending",
    "active_traces",
];

impl CollectorCounters {
    /// The counters that mean "the collector did not store everything".
    /// Nonzero values are loss findings; absent counters are field gaps.
    pub const LOSS_COUNTERS: [&'static str; 6] = [
        "traces_sampled_out",
        "flows_dropped_active_limit",
        "events_dropped_per_flow",
        "traces_dropped_overflow",
        "events_dropped_overflow",
        "traces_expired",
    ];

    pub fn get(&self, name: &str) -> Option<Option<u64>> {
        let field = match name {
            "traces_admitted" => self.traces_admitted,
            "traces_sampled_out" => self.traces_sampled_out,
            "flows_dropped_active_limit" => self.flows_dropped_active_limit,
            "events_dropped_per_flow" => self.events_dropped_per_flow,
            "traces_dropped_overflow" => self.traces_dropped_overflow,
            "events_dropped_overflow" => self.events_dropped_overflow,
            "traces_expired" => self.traces_expired,
            "closed_pending" => self.closed_pending,
            "active_traces" => self.active_traces,
            _ => return None,
        };
        Some(field)
    }

    /// Set one counter by canonical name. Unknown names are ignored (the
    /// caller only passes names from [`COLLECTOR_COUNTERS`]).
    pub fn set(&mut self, name: &str, value: u64) {
        match name {
            "traces_admitted" => self.traces_admitted = Some(value),
            "traces_sampled_out" => self.traces_sampled_out = Some(value),
            "flows_dropped_active_limit" => self.flows_dropped_active_limit = Some(value),
            "events_dropped_per_flow" => self.events_dropped_per_flow = Some(value),
            "traces_dropped_overflow" => self.traces_dropped_overflow = Some(value),
            "events_dropped_overflow" => self.events_dropped_overflow = Some(value),
            "traces_expired" => self.traces_expired = Some(value),
            "closed_pending" => self.closed_pending = Some(value),
            "active_traces" => self.active_traces = Some(value),
            _ => {}
        }
    }

    /// Counters reporting actual loss, with their values. Absent counters are
    /// reported separately as field gaps by the caller.
    pub fn loss_findings(&self) -> Vec<(&'static str, u64)> {
        Self::LOSS_COUNTERS
            .into_iter()
            .filter_map(|name| self.get(name).flatten().map(|v| (name, v)))
            .filter(|(_, v)| *v > 0)
            .collect()
    }
}

/// A summary row from a `/trace/flows` list page.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SummaryRow {
    pub flow: String,
    pub origin: String,
    pub generation: String,
    pub state: String,
    pub events: Option<u64>,
    pub first_wall_ms: Option<u64>,
    pub last_code: String,
}

/// An absence record (`found:false`): the flow itself was not stored, with
/// the collector's view of why.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AbsentRow {
    /// Only known when the surrounding file names the flow (e.g. a detail
    /// dump for a specific id); absent-response files often do not.
    pub flow: Option<String>,
    pub absence_code: String,
    pub note: String,
    pub collector: CollectorCounters,
}

/// A flow reconstructed from a packet capture.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PacketFlowRow {
    /// Canonical bidirectional key, e.g. `tcp 10.0.0.1:443 <-> 10.0.0.2:5000`.
    pub key: String,
    pub transport: String,
    pub packets: u64,
    /// Bytes actually stored in the file (after snaplen cuts).
    pub captured_bytes: u64,
    /// Bytes on the wire (sum of the capture layer's original lengths).
    pub wire_bytes: u64,
    pub first_ns: Option<u128>,
    pub last_ns: Option<u128>,
    /// Packets in this flow whose ports could not be parsed (fragments,
    /// non-TCP/UDP) — they count in the totals but contribute no endpoint.
    pub unparseable_packets: u64,
}

/// A trace-shaped record that failed strict contract validation. The stored
/// fields are extracted as-is (whatever survived), and the report names every
/// violated invariant — the record is shown, never silently dropped, and
/// never silently repaired.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PartialTraceRow {
    pub flow: Option<String>,
    pub origin: Option<String>,
    pub generation: Option<String>,
    pub closed: Option<bool>,
    pub events: u64,
    pub first_stage: Option<String>,
    pub last_stage: Option<String>,
    pub terminal_code: Option<String>,
    /// Monotonic span first→last event, when both endpoints parsed.
    pub duration_ms: Option<u64>,
}

/// One normalized record.
#[derive(Debug, Clone)]
pub enum Row {
    Trace(ReplayTrace),
    PartialTrace(PartialTraceRow),
    Summary(SummaryRow),
    Absent(AbsentRow),
    PacketFlow(PacketFlowRow),
}

impl Row {
    /// The flow identifier when the record carries one.
    pub fn flow_id(&self) -> Option<&str> {
        match self {
            Row::Trace(t) => Some(t.flow.as_str()),
            Row::PartialTrace(p) => p.flow.as_deref(),
            Row::Summary(s) => Some(&s.flow),
            Row::Absent(a) => a.flow.as_deref(),
            Row::PacketFlow(p) => Some(&p.key),
        }
    }
}

/// How the source file was interpreted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SourceFormat {
    /// Versioned REST/FFI response records (JSON/JSONL/array of the frozen
    /// shapes: list pages, detail responses, event pages, absence responses,
    /// collector stats).
    RestJson,
    /// Classic libpcap capture file.
    Pcap,
    /// Pcapng capture file.
    Pcapng,
    /// A live JSONL event stream consumed from stdin.
    LiveStream,
}

impl SourceFormat {
    pub fn as_str(self) -> &'static str {
        match self {
            SourceFormat::RestJson => "rest-json",
            SourceFormat::Pcap => "pcap",
            SourceFormat::Pcapng => "pcapng",
            SourceFormat::LiveStream => "live-stream",
        }
    }
}

/// Everything one source file (or live stream) produced.
#[derive(Debug, Clone)]
pub struct SourceReport {
    pub name: String,
    pub format: SourceFormat,
    pub rows: Vec<Row>,
    pub diagnostics: Vec<Diagnostic>,
}

impl SourceReport {
    pub fn new(name: impl Into<String>, format: SourceFormat) -> Self {
        SourceReport {
            name: name.into(),
            format,
            rows: Vec::new(),
            diagnostics: Vec::new(),
        }
    }

    pub fn count_by_kind(&self, kind: DiagKind) -> usize {
        self.diagnostics.iter().filter(|d| d.kind == kind).count()
    }
}
