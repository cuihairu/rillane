use std::time::Duration;

use anyhow::{Context, Result};

use super::*;

/// route status rendering (§4: four device-state lines mode/device/mtu/up + applied argv table;
/// missing-key tolerance -- unknown/false placeholders, loosely aligned with §3 response shape)
pub(crate) fn render_route_status(v: &serde_json::Value) -> String {
    let mut out = format!(
        "mode: {}\ndevice: {}\nmtu: {}\nup: {}\n",
        v.get("mode").and_then(|m| m.as_str()).unwrap_or("unknown"),
        v.get("device")
            .and_then(|d| d.as_str())
            .unwrap_or("unknown"),
        v.get("mtu")
            .and_then(|m| m.as_u64())
            .map_or("unknown".to_string(), |m| m.to_string()),
        v.get("up").and_then(|u| u.as_bool()).unwrap_or(false)
    );
    out.push_str("applied:\n");
    for line in step_argv_lines(v.get("applied")) {
        out.push_str(&line);
        out.push('\n');
    }
    out
}

/// P2-7 M0 §2.3: `mtls revoke status` rendering (pure function, called directly by tests).
/// Shape: static count line + file status line (null -> not-configured placeholder) + per-entry revoked.
pub(crate) fn render_mtls_revoked(v: &serde_json::Value) -> String {
    let mut out = format!(
        "static: {}\n",
        v.get("static_count").and_then(|n| n.as_u64()).unwrap_or(0)
    );
    match v.get("file") {
        Some(f) if !f.is_null() => {
            let loaded = f.get("loaded").and_then(|b| b.as_bool()).unwrap_or(false);
            let error = f
                .get("error")
                .and_then(|e| e.as_str())
                .filter(|e| !e.is_empty())
                .unwrap_or("(none)");
            out.push_str(&format!(
                "file: {} (loaded={} mtime={} entries={} error={})\n",
                f.get("path").and_then(|p| p.as_str()).unwrap_or("unknown"),
                loaded,
                f.get("mtime_secs").and_then(|m| m.as_u64()).unwrap_or(0),
                f.get("count").and_then(|c| c.as_u64()).unwrap_or(0),
                error,
            ));
            if let Some(entries) = f.get("entries").and_then(|e| e.as_array()) {
                for e in entries {
                    if let Some(id) = e.as_str() {
                        out.push_str(&format!("  revoked: {id}\n"));
                    }
                }
            }
        }
        _ => out.push_str("file: (RILLANE_MESH_MTLS_REVOKED_NODES_FILE not set)\n"),
    }
    out
}

/// §9-2 UDP section rendering (pure function, called directly by tests). Zero-value lines still print
/// (same calibration as §6-2 "the sequence does not disappear because a switch is off", no branching
/// on the render side); dropped/expired use a fixed order listing only non-zero reasons, all-zero
/// prints `(none)`; mesh disabled prints a placeholder (distinguishable from a zero-traffic object).
pub(crate) fn render_udp_section(s: &UdpStatsDto) -> String {
    let mut out = String::from("UDP:\n");
    push_udp_line(
        &mut out,
        "sessions",
        format!(
            "{} active / {} total (mappings {} active)",
            s.table.sessions_active, s.table.sessions_total, s.table.mappings_active
        ),
    );
    push_udp_line(
        &mut out,
        "relay",
        format!(
            "{} up / {} down ({} / {} packets)",
            format_bytes(s.table.bytes_up),
            format_bytes(s.table.bytes_down),
            s.ingress.uplink_packets,
            s.ingress.downlink_packets
        ),
    );
    push_udp_line(
        &mut out,
        "associates",
        format!(
            "{} active / {} total ({} rejected)",
            s.ingress.associates_active, s.ingress.associates_total, s.ingress.associate_rejected
        ),
    );
    push_udp_line(&mut out, "dropped", render_reason_map(&s.table.dropped));
    push_udp_line(&mut out, "expired", render_reason_map(&s.table.expired));
    match &s.mesh {
        Some(m) => push_udp_line(
            &mut out,
            "mesh",
            format!(
                "{} up / {} down (flows {}, unknown_flow {}, replay_dropped {})",
                m.forwarded_up, m.forwarded_down, m.flows_active, m.unknown_flow, m.replay_dropped
            ),
        ),
        None => push_udp_line(&mut out, "mesh", "(face disabled)".to_string()),
    }
    // P2-7 M1 §3.6: client bridge counters render only when present (old rillaned lacks the key -> skip)
    if let Some(mc) = &s.mesh_client {
        push_udp_line(
            &mut out,
            "mesh_client",
            format!(
                "{} dropped ({} replay_dropped)",
                mc.dropped, mc.replay_dropped
            ),
        );
    }
    out
}

pub(crate) fn push_udp_line(out: &mut String, label: &str, rest: String) {
    out.push_str(&format!("  {label:<12}{rest}\n"));
}

/// reason map rendering: fixed order (BTreeMap) lists only non-zero; all-zero prints `(none)`
pub(crate) fn render_reason_map(m: &std::collections::BTreeMap<String, u64>) -> String {
    let parts: Vec<String> = m
        .iter()
        .filter(|(_, v)| **v != 0)
        .map(|(k, v)| format!("{k}={v}"))
        .collect();
    if parts.is_empty() {
        "(none)".to_string()
    } else {
        parts.join(" ")
    }
}

pub(crate) fn format_bytes(n: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
    let mut v = n as f64;
    let mut i = 0usize;
    while v >= 1024.0 && i < UNITS.len() - 1 {
        v /= 1024.0;
        i += 1;
    }
    if i == 0 {
        format!("{n} B")
    } else {
        format!("{v:.1} {}", UNITS[i])
    }
}

/// Minimal hex decoding (P0-5 §3.3 `--payload-hex`; no new dependency, tolerates whitespace)
pub(crate) fn decode_hex(raw: &str) -> Result<Vec<u8>> {
    let s: String = raw.chars().filter(|c| !c.is_whitespace()).collect();
    if !s.len().is_multiple_of(2) {
        anyhow::bail!("--payload-hex length must be even: {s}");
    }
    (0..s.len())
        .step_by(2)
        .map(|i| {
            u8::from_str_radix(&s[i..i + 2], 16)
                .with_context(|| format!("invalid hex: {}", &s[i..i + 2]))
        })
        .collect()
}

/// Duration argument parsing (accepts 3 / 3s / 250ms / 2m; udp-probe `--timeout` defaults to 3s)
pub(crate) fn parse_duration_arg(raw: &str) -> Result<Duration> {
    let t = raw.trim();
    let split = t.find(|c: char| c.is_ascii_alphabetic()).unwrap_or(t.len());
    let (num, unit) = t.split_at(split);
    let n: f64 = num
        .parse()
        .with_context(|| format!("failed to parse duration number: {raw}"))?;
    let secs = match unit {
        "" | "s" => n,
        "ms" => n / 1000.0,
        "m" => n * 60.0,
        other => anyhow::bail!("unsupported duration unit {other:?} (supported: s/ms/m)"),
    };
    Ok(Duration::from_secs_f64(secs))
}
