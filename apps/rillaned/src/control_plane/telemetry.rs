use std::collections::{HashMap, VecDeque};
// SystemTime: at timestamps for route handlers (Linux-gated, platform-packaging.md)
// and test temp dir names — SystemTime also supplies platform-independent trace history timestamps

pub(crate) fn push_gauge(out: &mut String, name: &str, help: &str, value: f64) {
    out.push_str("# HELP ");
    out.push_str(name);
    out.push(' ');
    out.push_str(help);
    out.push('\n');
    out.push_str("# TYPE ");
    out.push_str(name);
    out.push_str(" gauge\n");
    out.push_str(name);
    out.push(' ');
    out.push_str(&format!("{value}\n"));
}

/// Unlabeled counter series (helper consolidating the rendering of existing chain segments
/// outside the two P0-5 §2.1 families)
pub(crate) fn push_counter(out: &mut String, name: &str, help: &str, value: f64) {
    push_metric_header(out, name, help, "counter");
    out.push_str(name);
    out.push(' ');
    out.push_str(&format!("{value}\n"));
}

pub(crate) fn push_metric_header(out: &mut String, name: &str, help: &str, typ: &str) {
    out.push_str("# HELP ");
    out.push_str(name);
    out.push(' ');
    out.push_str(help);
    out.push('\n');
    out.push_str("# TYPE ");
    out.push_str(name);
    out.push(' ');
    out.push_str(typ);
    out.push('\n');
}

pub(crate) fn push_metric_labeled(
    out: &mut String,
    name: &str,
    labels: &[(&str, &str)],
    value: f64,
) {
    out.push_str(name);
    out.push('{');
    for (i, (k, v)) in labels.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push_str(k);
        out.push_str("=\"");
        out.push_str(&escape_label_value(v));
        out.push('"');
    }
    out.push('}');
    out.push(' ');
    out.push_str(&format!("{value}\n"));
}

pub(crate) fn escape_label_value(v: &str) -> String {
    let mut out = String::with_capacity(v.len());
    for ch in v.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            _ => out.push(ch),
        }
    }
    out
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) struct TelemetrySeriesKey {
    pub(crate) metric: String,
    pub(crate) labels: Vec<(String, String)>,
}

#[derive(Debug)]
pub(crate) struct TelemetryExport {
    pub(crate) max_series: usize,
    pub(crate) order: VecDeque<TelemetrySeriesKey>,
    pub(crate) values: HashMap<TelemetrySeriesKey, f64>,
}

impl TelemetryExport {
    pub(crate) fn new(max_series: usize) -> Self {
        Self {
            max_series: max_series.max(1),
            order: VecDeque::new(),
            values: HashMap::new(),
        }
    }

    pub(crate) fn upsert(&mut self, metric_name: &str, value: f64, tags: &HashMap<String, String>) {
        let metric = sanitize_metric_name(metric_name);
        let mut labels: Vec<(String, String)> = tags
            .iter()
            .filter_map(|(k, v)| {
                let key = sanitize_label_key(k);
                if key.is_empty() {
                    None
                } else {
                    Some((key, v.clone()))
                }
            })
            .collect();
        labels.sort_by(|a, b| a.0.cmp(&b.0));
        labels.dedup_by(|a, b| a.0 == b.0);

        let key = TelemetrySeriesKey { metric, labels };
        if !self.values.contains_key(&key) {
            self.order.push_back(key.clone());
        }
        self.values.insert(key.clone(), value);

        while self.order.len() > self.max_series {
            if let Some(k) = self.order.pop_front() {
                self.values.remove(&k);
            }
        }
    }
}

#[derive(Debug)]
pub(crate) struct CounterExport {
    pub(crate) max_series: usize,
    pub(crate) order: VecDeque<TelemetrySeriesKey>,
    pub(crate) values: HashMap<TelemetrySeriesKey, u64>,
}

impl CounterExport {
    pub(crate) fn new(max_series: usize) -> Self {
        Self {
            max_series: max_series.max(1),
            order: VecDeque::new(),
            values: HashMap::new(),
        }
    }

    pub(crate) fn inc(&mut self, metric_name: &str, labels: &[(&str, &str)]) {
        let metric = sanitize_metric_name_with_prefix("rillane_", metric_name);
        let mut label_pairs: Vec<(String, String)> = labels
            .iter()
            .map(|(k, v)| (sanitize_label_key(k), (*v).to_string()))
            .filter(|(k, _)| !k.is_empty())
            .collect();
        label_pairs.sort_by(|a, b| a.0.cmp(&b.0));
        label_pairs.dedup_by(|a, b| a.0 == b.0);

        let key = TelemetrySeriesKey {
            metric,
            labels: label_pairs,
        };
        if !self.values.contains_key(&key) {
            self.order.push_back(key.clone());
        }
        let entry = self.values.entry(key).or_insert(0);
        *entry = entry.saturating_add(1);

        while self.order.len() > self.max_series {
            if let Some(k) = self.order.pop_front() {
                self.values.remove(&k);
            }
        }
    }

    pub(crate) fn inc_mesh_event(&mut self, event: &rillane_runtime::MeshEventType) {
        match event {
            rillane_runtime::MeshEventType::NodeRegistered { .. } => {
                self.inc("mesh_events_total", &[("type", "node_registered")]);
            }
            rillane_runtime::MeshEventType::NodeOffline { .. } => {
                self.inc("mesh_events_total", &[("type", "node_offline")]);
            }
            rillane_runtime::MeshEventType::SessionCreated { .. } => {
                self.inc("mesh_events_total", &[("type", "session_created")]);
            }
            rillane_runtime::MeshEventType::SessionEnded { .. } => {
                self.inc("mesh_events_total", &[("type", "session_ended")]);
            }
            rillane_runtime::MeshEventType::PathUpdated { .. } => {
                self.inc("mesh_events_total", &[("type", "path_updated")]);
            }
        }
    }

    pub(crate) fn inc_network_event(&mut self, event: &rillane_runtime::NetworkEventType) {
        match event {
            rillane_runtime::NetworkEventType::InterfaceCreated { .. } => {
                self.inc("network_events_total", &[("type", "interface_created")]);
            }
            rillane_runtime::NetworkEventType::InterfaceDestroyed { .. } => {
                self.inc("network_events_total", &[("type", "interface_destroyed")]);
            }
            rillane_runtime::NetworkEventType::InterfaceUp { .. } => {
                self.inc("network_events_total", &[("type", "interface_up")]);
            }
            rillane_runtime::NetworkEventType::InterfaceDown { .. } => {
                self.inc("network_events_total", &[("type", "interface_down")]);
            }
            rillane_runtime::NetworkEventType::RouteUpdated { .. } => {
                self.inc("network_events_total", &[("type", "route_updated")]);
            }
            rillane_runtime::NetworkEventType::PacketFiltered { .. } => {
                self.inc("network_events_total", &[("type", "packet_filtered")]);
            }
        }
    }

    pub(crate) fn inc_subscription_event(
        &mut self,
        subscription_name: &str,
        event: &rillane_runtime::SubscriptionEventType,
    ) {
        match event {
            rillane_runtime::SubscriptionEventType::Added { .. } => self.inc(
                "subscription_events_total",
                &[("type", "added"), ("subscription", subscription_name)],
            ),
            rillane_runtime::SubscriptionEventType::Removed { .. } => self.inc(
                "subscription_events_total",
                &[("type", "removed"), ("subscription", subscription_name)],
            ),
            rillane_runtime::SubscriptionEventType::Updated { .. } => self.inc(
                "subscription_events_total",
                &[("type", "updated"), ("subscription", subscription_name)],
            ),
            rillane_runtime::SubscriptionEventType::Refreshed { .. } => self.inc(
                "subscription_events_total",
                &[("type", "refreshed"), ("subscription", subscription_name)],
            ),
            rillane_runtime::SubscriptionEventType::Error { .. } => self.inc(
                "subscription_events_total",
                &[("type", "error"), ("subscription", subscription_name)],
            ),
        }
    }

    pub(crate) fn inc_error(&mut self, source: &str) {
        self.inc("errors_total", &[("source", source)]);
    }
}

pub(crate) fn sanitize_metric_name(metric_name: &str) -> String {
    sanitize_metric_name_with_prefix("rillane_telemetry_", metric_name)
}

pub(crate) fn sanitize_metric_name_with_prefix(prefix: &str, metric_name: &str) -> String {
    let mut out = String::with_capacity(prefix.len() + metric_name.len());
    out.push_str(prefix);
    for (i, ch) in metric_name.chars().enumerate() {
        let ok = ch.is_ascii_alphanumeric() || ch == '_' || ch == ':';
        if ok {
            if i == 0 && ch.is_ascii_digit() {
                out.push('_');
            }
            out.push(ch);
        } else {
            out.push('_');
        }
    }
    out
}

pub(crate) fn sanitize_label_key(key: &str) -> String {
    let mut out = String::with_capacity(key.len());
    for (i, ch) in key.chars().enumerate() {
        let ok = ch.is_ascii_alphanumeric() || ch == '_';
        if ok {
            if i == 0 && ch.is_ascii_digit() {
                out.push('_');
            }
            out.push(ch);
        } else {
            out.push('_');
        }
    }
    out
}
