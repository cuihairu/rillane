// End-to-end contract tests (RIL-156): drive the real binary over fixture
// files built here. Every acceptance claim — field gaps, loss, and
// truncation being recognisable per source — is exercised through the CLI
// faces, not through internal APIs.

use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Stdio};

const BIN: &str = env!("CARGO_BIN_EXE_traffic-analyzer");

/// Per-test scratch directory, removed on drop.
struct Ctx {
    dir: PathBuf,
}

static CTX_SEQ: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

impl Ctx {
    fn new(tag: &str) -> Ctx {
        let seq = CTX_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let dir =
            std::env::temp_dir().join(format!("ta-contract-{tag}-{}-{seq}", std::process::id(),));
        std::fs::create_dir_all(&dir).unwrap();
        Ctx { dir }
    }

    fn write(&self, name: &str, bytes: &[u8]) -> PathBuf {
        let path = self.dir.join(name);
        std::fs::write(&path, bytes).unwrap();
        path
    }
}

impl Drop for Ctx {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn run(args: &[&str], stdin: Option<&str>) -> (i32, String, String) {
    let mut cmd = Command::new(BIN);
    cmd.args(args).stdout(Stdio::piped()).stderr(Stdio::piped());
    if stdin.is_some() {
        cmd.stdin(Stdio::piped());
    } else {
        cmd.stdin(Stdio::null());
    }
    let mut child = cmd.spawn().expect("spawn traffic-analyzer");
    if let Some(text) = stdin {
        let mut pipe = child.stdin.take().unwrap();
        pipe.write_all(text.as_bytes()).unwrap();
        drop(pipe);
    }
    let out = child.wait_with_output().unwrap();
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

// ---------------------------------------------------------------------------
// JSON fixtures
// ---------------------------------------------------------------------------

/// A contract-valid closed trace in the frozen `/trace/flow` detail shape.
fn detail_trace(flow: &str, generation: &str) -> String {
    format!(
        r#"{{"schema_version":1,"found":true,"absence":null,"trace":{{"flow":"{flow}","origin":"stream","generation":"{generation}","closed":true,"events":[{{"seq":0,"stage":"takeover","attempt":null,"code":"trace.taken_over","evidence":"observed","monotonic_ms":0,"wall_ms":1796515200000,"detail":""}},{{"seq":1,"stage":"close","attempt":null,"code":"session.closed","evidence":"observed","monotonic_ms":50,"wall_ms":1796515200050,"detail":""}}]}}}}"#
    )
}

/// One `/trace/flows` list item (all seven item fields present).
fn list_item(flow: &str) -> String {
    format!(
        r#"{{"flow":"{flow}","origin":"stream","generation":"g1","state":"active","events":3,"first_wall_ms":1796515200000,"last_code":"dial.success"}}"#
    )
}

fn event(seq: u64, stage: &str, code: &str) -> String {
    format!(
        r#"{{"seq":{seq},"stage":"{stage}","attempt":null,"code":"{code}","evidence":"observed","monotonic_ms":{seq},"wall_ms":1796515200000,"detail":""}}"#
    )
}

fn stats_record() -> &'static str {
    r#"{"traces_admitted":5,"traces_sampled_out":0,"flows_dropped_active_limit":0,"events_dropped_per_flow":0,"traces_dropped_overflow":7,"events_dropped_overflow":0,"traces_expired":0,"closed_pending":0,"active_traces":0}"#
}

// ---------------------------------------------------------------------------
// pcap / pcapng fixtures
// ---------------------------------------------------------------------------

fn pcap_global(linktype: u32) -> Vec<u8> {
    let mut v = Vec::new();
    v.extend_from_slice(&[0xd4, 0xc3, 0xb2, 0xa1]); // little-endian, microseconds
    v.extend_from_slice(&2u16.to_le_bytes());
    v.extend_from_slice(&4u16.to_le_bytes());
    v.extend_from_slice(&0i32.to_le_bytes());
    v.extend_from_slice(&0u32.to_le_bytes());
    v.extend_from_slice(&65535u32.to_le_bytes());
    v.extend_from_slice(&linktype.to_le_bytes());
    v
}

/// Minimal Ethernet + IPv4 + TCP frame (54 bytes) between fixed endpoints.
fn tcp_packet() -> Vec<u8> {
    let mut v = Vec::new();
    v.extend_from_slice(&[0, 0, 0, 0, 0, 1]); // dst mac
    v.extend_from_slice(&[0, 0, 0, 0, 0, 2]); // src mac
    v.extend_from_slice(&0x0800u16.to_be_bytes());
    v.push(0x45); // IPv4, IHL 5
    v.push(0);
    v.extend_from_slice(&40u16.to_be_bytes());
    v.extend_from_slice(&0x1234u16.to_be_bytes());
    v.extend_from_slice(&0x4000u16.to_be_bytes()); // DF, no fragment
    v.push(64);
    v.push(6); // TCP
    v.extend_from_slice(&0u16.to_be_bytes()); // checksum (unchecked)
    v.extend_from_slice(&[10, 0, 0, 1]);
    v.extend_from_slice(&[10, 0, 0, 2]);
    v.extend_from_slice(&44444u16.to_be_bytes());
    v.extend_from_slice(&80u16.to_be_bytes());
    v.extend_from_slice(&1u32.to_be_bytes());
    v.extend_from_slice(&1u32.to_be_bytes());
    v.push(0x50);
    v.push(0x18);
    v.extend_from_slice(&0u16.to_be_bytes());
    v.extend_from_slice(&0u16.to_be_bytes());
    v.extend_from_slice(&0u16.to_be_bytes());
    v
}

fn pcap_record(ts_sec: u32, incl: u32, orig: u32, data: &[u8]) -> Vec<u8> {
    let mut v = Vec::new();
    v.extend_from_slice(&ts_sec.to_le_bytes());
    v.extend_from_slice(&0u32.to_le_bytes());
    v.extend_from_slice(&incl.to_le_bytes());
    v.extend_from_slice(&orig.to_le_bytes());
    v.extend_from_slice(&data[..incl as usize]);
    v
}

fn pcapng_shb() -> Vec<u8> {
    let mut v = Vec::new();
    v.extend_from_slice(&0x0a0d_0d0au32.to_be_bytes());
    v.extend_from_slice(&28u32.to_be_bytes());
    v.extend_from_slice(&[0x1a, 0x2b, 0x3c, 0x4d]);
    v.extend_from_slice(&1u16.to_be_bytes());
    v.extend_from_slice(&0u16.to_be_bytes());
    v.extend_from_slice(&(-1i64).to_be_bytes());
    v.extend_from_slice(&28u32.to_be_bytes());
    v
}

fn pcapng_idb(linktype: u16) -> Vec<u8> {
    let mut v = Vec::new();
    v.extend_from_slice(&1u32.to_be_bytes());
    v.extend_from_slice(&20u32.to_be_bytes());
    v.extend_from_slice(&linktype.to_be_bytes());
    v.extend_from_slice(&0u16.to_be_bytes());
    v.extend_from_slice(&0u32.to_be_bytes()); // options end
    v.extend_from_slice(&20u32.to_be_bytes());
    v
}

fn pcapng_epb(ts: u64, data: &[u8]) -> Vec<u8> {
    let pad = (4 - data.len() % 4) % 4;
    // total covers type+len+body+trailing length repeat
    let total = (32 + data.len() + pad) as u32;
    let mut v = Vec::new();
    v.extend_from_slice(&6u32.to_be_bytes());
    v.extend_from_slice(&total.to_be_bytes());
    v.extend_from_slice(&0u32.to_be_bytes()); // interface id
    v.extend_from_slice(&ts.to_be_bytes());
    v.extend_from_slice(&(data.len() as u32).to_be_bytes());
    v.extend_from_slice(&(data.len() as u32).to_be_bytes());
    v.extend_from_slice(data);
    v.resize(v.len() + pad, 0);
    v.extend_from_slice(&total.to_be_bytes());
    v
}

fn pcapng_isb(recv: u64, drop: u64) -> Vec<u8> {
    let mut v = Vec::new();
    v.extend_from_slice(&5u32.to_be_bytes());
    v.extend_from_slice(&52u32.to_be_bytes());
    v.extend_from_slice(&0u32.to_be_bytes()); // interface id
    v.extend_from_slice(&0u64.to_be_bytes()); // timestamp
    v.extend_from_slice(&4u16.to_be_bytes()); // isb_ifrecv
    v.extend_from_slice(&8u16.to_be_bytes());
    v.extend_from_slice(&recv.to_be_bytes());
    v.extend_from_slice(&5u16.to_be_bytes()); // isb_ifdrop
    v.extend_from_slice(&8u16.to_be_bytes());
    v.extend_from_slice(&drop.to_be_bytes());
    v.extend_from_slice(&0u32.to_be_bytes()); // options end
    v.extend_from_slice(&52u32.to_be_bytes());
    v
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[test]
fn clean_dump_exits_zero_without_findings() {
    let ctx = Ctx::new("clean");
    let file = ctx.write(
        "dump.jsonl",
        format!("{}\n", detail_trace("f-ok", "gen-1")).as_bytes(),
    );
    let (code, stdout, _) = run(&["list", file.to_str().unwrap()], None);
    assert_eq!(code, 0);
    assert!(stdout.contains("(none"), "{stdout}");
    assert!(stdout.contains("flow f-ok"), "{stdout}");
    assert!(stdout.contains("closed code=session.closed"), "{stdout}");
}

#[test]
fn list_page_shortfall_is_named_loss() {
    let ctx = Ctx::new("listpage");
    let body = format!(
        r#"[{{"schema_version":1,"total_matching":10,"offset":0,"limit":3,"items":[{},{},{}]}}]"#,
        list_item("f-1"),
        list_item("f-2"),
        list_item("f-3")
    );
    let file = ctx.write("page.json", body.as_bytes());
    let (code, stdout, _) = run(
        &["list", file.to_str().unwrap(), "--fail-on-findings"],
        None,
    );
    assert_eq!(code, 3, "findings must trip --fail-on-findings");
    assert!(stdout.contains("[loss]"), "{stdout}");
    assert!(stdout.contains("in other pages"), "{stdout}");
    assert!(stdout.contains("of 10"), "{stdout}");
    for f in ["f-1", "f-2", "f-3"] {
        assert!(stdout.contains(f), "{stdout}");
    }
}

#[test]
fn truncated_jsonl_names_the_cut_and_trips_exit_code() {
    let ctx = Ctx::new("cutjsonl");
    let body = format!(
        "{}\n{{\"schema_version\":1,\"found\":true,\"tr",
        detail_trace("f-ok", "gen-1")
    );
    let file = ctx.write("dump.jsonl", body.as_bytes());
    let (code, stdout, _) = run(
        &["list", file.to_str().unwrap(), "--fail-on-findings"],
        None,
    );
    assert_eq!(code, 3);
    assert!(stdout.contains("[truncation]"), "{stdout}");
    assert!(
        stdout.contains("cut off") || stdout.contains("mid-structure"),
        "{stdout}"
    );
    // the intact line still yields its row
    assert!(stdout.contains("flow f-ok"), "{stdout}");
}

#[test]
fn truncated_pretty_document_names_line_position() {
    let ctx = Ctx::new("cutpretty");
    let body = "{\n  \"schema_version\": 1,\n  \"found\": true,\n  \"tr";
    let file = ctx.write("dump.json", body.as_bytes());
    let (_, stdout, _) = run(&["list", file.to_str().unwrap()], None);
    assert!(stdout.contains("[truncation]"), "{stdout}");
    assert!(stdout.contains("line 4"), "{stdout}");
}

#[test]
fn unsupported_schema_version_is_named() {
    let ctx = Ctx::new("schema2");
    let body = r#"{"schema_version":2,"found":true,"absence":null,"trace":{"flow":"f","origin":"stream","generation":"g","closed":true,"events":[]}}"#;
    let file = ctx.write("dump.jsonl", format!("{body}\n").as_bytes());
    let (_, stdout, _) = run(&["list", file.to_str().unwrap()], None);
    assert!(stdout.contains("[unsupported]"), "{stdout}");
    assert!(stdout.contains("schema"), "{stdout}");
}

#[test]
fn absence_envelope_surfaces_collector_loss_and_gaps() {
    let ctx = Ctx::new("absence");
    // all nine counters, one nonzero loss counter
    let absence_full = r#"{"schema_version":1,"flow":"f-gone","found":false,"trace":null,"absence":{"code":"no_trace_collected","note":"flow was never admitted","collector":{"traces_admitted":2,"traces_sampled_out":0,"flows_dropped_active_limit":4,"events_dropped_per_flow":0,"traces_dropped_overflow":0,"events_dropped_overflow":0,"traces_expired":0,"closed_pending":0,"active_traces":0}}}"#;
    // one counter missing entirely -> field gap
    let absence_gap = r#"{"schema_version":1,"flow":"f-gone2","found":false,"trace":null,"absence":{"code":"no_trace_collected","note":"","collector":{"traces_admitted":0,"traces_sampled_out":0,"flows_dropped_active_limit":0,"events_dropped_per_flow":0,"traces_dropped_overflow":0,"events_dropped_overflow":0,"traces_expired":0,"closed_pending":0}}}"#;
    let body = format!("{absence_full}\n{absence_gap}\n");
    let file = ctx.write("dump.jsonl", body.as_bytes());
    let (_, stdout, _) = run(&["list", file.to_str().unwrap()], None);
    assert!(stdout.contains("[loss]"), "{stdout}");
    assert!(stdout.contains("flows_dropped_active_limit"), "{stdout}");
    assert!(stdout.contains("[field-gap]"), "{stdout}");
    assert!(stdout.contains("ABSENT"), "{stdout}");
}

#[test]
fn stats_overflow_counter_is_loss() {
    let ctx = Ctx::new("stats");
    let file = ctx.write("stats.jsonl", format!("{}\n", stats_record()).as_bytes());
    let (_, stdout, _) = run(&["list", file.to_str().unwrap()], None);
    assert!(stdout.contains("[loss]"), "{stdout}");
    assert!(stdout.contains("traces_dropped_overflow"), "{stdout}");
}

#[test]
fn events_page_seq_gap_is_partial_with_loss() {
    let ctx = Ctx::new("eventgap");
    let body = format!(
        r#"{{"schema_version":1,"flow":"f-x","from_seq":5,"events":[{},{}]}}"#,
        event(5, "dial", "dial.started"),
        event(7, "attempt", "dial.failed")
    );
    let file = ctx.write("events.jsonl", format!("{body}\n").as_bytes());
    let (_, stdout, _) = run(&["list", file.to_str().unwrap()], None);
    assert!(stdout.contains("[loss]"), "{stdout}");
    assert!(stdout.contains("skips seq"), "{stdout}");
    assert!(stdout.contains("PARTIAL"), "{stdout}");
}

#[test]
fn pcap_snaplen_cut_and_file_cut_are_named() {
    let ctx = Ctx::new("pcapcut");
    let packet = tcp_packet();
    let mut bytes = pcap_global(1);
    bytes.extend(pcap_record(1_796_515_200, 54, 54, &packet));
    // snaplen-shortened copy of the same packet: stored 30 of 54
    bytes.extend(pcap_record(1_796_515_201, 30, 54, &packet));
    // file ends mid record header
    bytes.extend_from_slice(&[0u8; 10]);
    let file = ctx.write("cut.pcap", &bytes);
    let (_, stdout, _) = run(&["list", file.to_str().unwrap()], None);
    assert!(stdout.contains("10.0.0.1"), "{stdout}");
    assert!(stdout.contains("snaplen"), "{stdout}");
    assert_eq!(stdout.matches("[truncation]").count(), 2, "{stdout}");
    assert!(stdout.contains("of 16 bytes"), "{stdout}");
}

#[test]
fn pcap_unknown_linktype_is_field_gap() {
    let ctx = Ctx::new("pcaplt7");
    let mut bytes = pcap_global(7);
    bytes.extend(pcap_record(1, 4, 4, &[1, 2, 3, 4]));
    let file = ctx.write("odd.pcap", &bytes);
    let (_, stdout, _) = run(&["list", file.to_str().unwrap()], None);
    assert!(stdout.contains("[field-gap]"), "{stdout}");
    assert!(stdout.contains("link type 7"), "{stdout}");
}

#[test]
fn pcapng_isb_counters_flag_loss_and_cut_block_is_named() {
    let ctx = Ctx::new("pcapngisb");
    let packet = tcp_packet();
    let mut bytes = pcapng_shb();
    bytes.extend(pcapng_idb(1));
    bytes.extend(pcapng_epb(1_000, &packet));
    bytes.extend(pcapng_epb(2_000, &packet));
    bytes.extend(pcapng_isb(10, 2));
    // truncated trailing block: header says 64 bytes, only 14 present
    bytes.extend_from_slice(&6u32.to_be_bytes());
    bytes.extend_from_slice(&64u32.to_be_bytes());
    bytes.extend_from_slice(&[0u8; 6]);
    let file = ctx.write("cap.pcapng", &bytes);
    let (_, stdout, _) = run(&["list", file.to_str().unwrap()], None);
    assert!(stdout.contains("packets=2"), "{stdout}");
    assert!(stdout.contains("[loss]"), "{stdout}");
    assert!(stdout.contains("dropped packets"), "{stdout}");
    assert!(stdout.contains("unaccounted for"), "{stdout}");
    assert!(stdout.contains("[truncation]"), "{stdout}");
    assert!(stdout.contains("cut off inside this block"), "{stdout}");
}

#[test]
fn mixed_sources_render_in_one_list() {
    let ctx = Ctx::new("mixed");
    let json = ctx.write(
        "dump.jsonl",
        format!("{}\n", detail_trace("f-json", "gen-1")).as_bytes(),
    );
    let mut pcap_bytes = pcap_global(1);
    pcap_bytes.extend(pcap_record(1, 54, 54, &tcp_packet()));
    let cap = ctx.write("cap.pcap", &pcap_bytes);
    let (_, stdout, _) = run(
        &["list", json.to_str().unwrap(), cap.to_str().unwrap()],
        None,
    );
    assert!(stdout.contains("== "), "{stdout}");
    assert!(stdout.contains("rest-json"), "{stdout}");
    assert!(stdout.contains("pcap"), "{stdout}");
    assert!(stdout.contains("flow f-json"), "{stdout}");
    assert!(stdout.contains("10.0.0.1"), "{stdout}");
}

#[test]
fn show_face_renders_trace_and_names_absence() {
    let ctx = Ctx::new("show");
    let file = ctx.write(
        "dump.jsonl",
        format!("{}\n", detail_trace("f-ok", "gen-1")).as_bytes(),
    );
    let (_, stdout, _) = run(&["show", file.to_str().unwrap(), "--flow", "f-ok"], None);
    assert!(stdout.contains("seq=0 takeover"), "{stdout}");
    assert!(stdout.contains("seq=1 close"), "{stdout}");
    assert!(stdout.contains("evidence=observed"), "{stdout}");
    let (_, stdout2, _) = run(&["show", file.to_str().unwrap(), "--flow", "no-such"], None);
    assert!(stdout2.contains("not found"), "{stdout2}");
}

#[test]
fn redacted_export_hides_flow_identity_and_partial_records() {
    let ctx = Ctx::new("redact");
    let body = format!(
        "{}\n{}\n{}\n",
        detail_trace("confidential-flow", "gen-secret"),
        r#"{"schema_version":1,"flow":"f-x","from_seq":0,"events":[]}"#,
        stats_record()
    );
    let file = ctx.write("dump.jsonl", body.as_bytes());
    let (_, stdout, _) = run(
        &[
            "export",
            file.to_str().unwrap(),
            "--format",
            "redacted-json",
            "--trusted-code",
            "session.closed",
        ],
        None,
    );
    assert!(!stdout.contains("confidential-flow"), "{stdout}");
    assert!(!stdout.contains("gen-secret"), "{stdout}");
    assert!(stdout.contains("session.closed"), "{stdout}");
    assert!(stdout.contains("skipped"), "{stdout}");
}

#[test]
fn csv_export_emits_row_per_record() {
    let ctx = Ctx::new("csv");
    let body = format!(
        "{}\n{}\n",
        detail_trace("f-csv", "gen-1"),
        r#"{"schema_version":1,"flow":"f-gone","found":false,"trace":null,"absence":{"code":"no_trace_collected","note":"","collector":{"traces_admitted":0,"traces_sampled_out":0,"flows_dropped_active_limit":0,"events_dropped_per_flow":0,"traces_dropped_overflow":0,"events_dropped_overflow":0,"traces_expired":0,"closed_pending":0,"active_traces":0}}}"#
    );
    let file = ctx.write("dump.jsonl", body.as_bytes());
    let (_, stdout, _) = run(&["export", file.to_str().unwrap(), "--format", "csv"], None);
    assert!(
        stdout.contains("source,format,record_kind,flow"),
        "{stdout}"
    );
    assert!(stdout.contains(",trace,"), "{stdout}");
    assert!(stdout.contains(",absent,"), "{stdout}");
}

#[test]
fn live_stdin_aggregates_and_flags_cut_final_line() {
    let input = format!(
        "{}\n{}",
        detail_trace("f-live-ok", "gen-1"),
        "{\"schema_version\":1,\"flow\":\"f-live\",\"from_seq\":0,\"events\":[{\"seq\":0,\"stage\":\"d"
    );
    // no trailing newline on the second line: stream ends mid-record
    let (code, stdout, _) = run(&["live"], Some(&input));
    assert!(stdout.contains("records:"), "{stdout}");
    assert!(stdout.contains("[truncation]"), "{stdout}");
    assert!(stdout.contains("without a newline"), "{stdout}");
    assert!(stdout.contains("flow f-live-ok"), "{stdout}");
    assert_eq!(code, 0);
}
