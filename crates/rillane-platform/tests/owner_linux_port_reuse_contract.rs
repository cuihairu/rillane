//! RIL-085 part 2: real test of Linux "port reuse / same-target multi-process" attribution.
//!
//! Two independent processes (same uid) each establish a TCP connection to the same
//! listening target — the 4-tuples are distinguished by local port, the two rows in
//! `/proc/net/tcp` have different inodes, and `ProcOwnerResolver` must attribute each
//! connection to its own process with start identity (PID reuse protection). This is the
//! Linux surface of RIL-085 acceptance "PID/port reuse both tested" (previously only
//! Windows had P4/P4b real-device evidence).

#![cfg(target_os = "linux")]

use std::fs;
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use rillane_platform::network::{
    ConnectionKey, OwnerResolution, OwnerResolver, ProcOwnerResolver, TransportProtocol,
};

const HELPER_ADDR_ENV: &str = "RILLANE_OWNER_REUSE_ADDR";
const HELPER_REPORT_ENV: &str = "RILLANE_OWNER_REUSE_REPORT";
const HELPER_HOLD_MS: u64 = 8_000;
const BOUND_MS: u64 = 5_000;

/// Helper mode: connect to target, write pid and local port into a report file, hold the
/// connection briefly. No-op without env vars, to avoid being accidentally run by the
/// whole-workspace test suite as a connection holder.
#[test]
fn helper_same_target_connection() {
    let Some(addr) = std::env::var(HELPER_ADDR_ENV).ok() else {
        return;
    };
    let report = std::env::var(HELPER_REPORT_ENV).expect("helper missing report file path");
    let stream = TcpStream::connect(addr).expect("helper connecting to target");
    let local = stream.local_addr().expect("local port");
    fs::write(
        &report,
        format!("{} {}\n", std::process::id(), local.port()),
    )
    .expect("helper writing report");
    std::thread::sleep(Duration::from_millis(HELPER_HOLD_MS));
    drop(stream);
}

/// Sole owner of the children and report files; Drop guarantees no leftovers on any failure path.
struct HelperGuard {
    children: Vec<Child>,
    reports: Vec<PathBuf>,
}

impl Drop for HelperGuard {
    fn drop(&mut self) {
        for child in &mut self.children {
            let _ = child.kill();
            let _ = child.wait();
        }
        for path in &self.reports {
            let _ = fs::remove_file(path);
        }
    }
}

fn nonce() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock")
        .as_nanos()
}

/// Read pid and local port from the helper report file (bounded polling).
fn read_report(path: &PathBuf, start: Instant) -> (u32, u16) {
    loop {
        if let Ok(raw) = fs::read_to_string(path) {
            let mut parts = raw.split_whitespace();
            if let (Some(pid), Some(port)) = (parts.next(), parts.next()) {
                if let (Ok(pid), Ok(port)) = (pid.parse::<u32>(), port.parse::<u16>()) {
                    return (pid, port);
                }
            }
        }
        assert!(
            start.elapsed() < Duration::from_millis(BOUND_MS),
            "helper did not deliver report within {BOUND_MS}ms: {path:?}"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
}

#[test]
fn two_processes_same_target_attribute_to_own_pid() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind target listener");
    listener.set_nonblocking(true).expect("nonblocking");
    let target = listener.local_addr().expect("target address");

    let exe = std::env::current_exe().expect("test binary own path");
    let start = Instant::now();
    let mut guard = HelperGuard {
        children: Vec::new(),
        reports: Vec::new(),
    };

    for _ in 0..2 {
        let report = std::env::temp_dir().join(format!(
            "rillane-reuse-{}-{}.rpt",
            std::process::id(),
            nonce()
        ));
        let child = Command::new(&exe)
            .env(HELPER_ADDR_ENV, target.to_string())
            .env(HELPER_REPORT_ENV, &report)
            .args(["--exact", "helper_same_target_connection", "--nocapture"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn same-target helper");
        guard.children.push(child);
        guard.reports.push(report);
    }

    // Accept two connections (bounded nonblocking accept polling); keep the server side
    // open until assertions finish.
    let mut accepted = Vec::new();
    while accepted.len() < 2 {
        match listener.accept() {
            Ok(pair) => accepted.push(pair),
            Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                assert!(
                    start.elapsed() < Duration::from_millis(BOUND_MS),
                    "did not accept both connections within {BOUND_MS}ms"
                );
                std::thread::sleep(Duration::from_millis(20));
            }
            Err(e) => panic!("accept failed: {e}"),
        }
    }

    let mut info = Vec::new();
    for report in &guard.reports {
        let (pid, port) = read_report(report, start);
        assert_ne!(
            pid,
            std::process::id(),
            "helper must be an independent process"
        );
        info.push((pid, port));
    }
    assert_ne!(
        info[0].1, info[1].1,
        "the two connections should have different local ports (4-tuple distinction)"
    );
    assert_ne!(
        info[0].0, info[1].0,
        "the two helpers should be different processes"
    );

    // Each (local port, target) must be attributed to its own helper pid, with start identity.
    let resolver = ProcOwnerResolver::new();
    for (i, (pid, port)) in info.iter().enumerate() {
        let key = ConnectionKey::new(
            TransportProtocol::Tcp,
            format!("127.0.0.1:{port}").parse().unwrap(),
            target,
        );
        let out = resolver.resolve(&key, Instant::now() + Duration::from_secs(3));
        let OwnerResolution::Known(identity) = out else {
            panic!("connection {i} (local port {port}) should be attributed to the helper, actually {out:?}");
        };
        assert_eq!(
            identity.pid, *pid,
            "connection {i} (local port {port}) should go to its helper pid {pid}, actually {}",
            identity.pid
        );
        assert!(
            identity.started_at_unix_ms.is_some(),
            "connection {i} must carry start identity (PID reuse protection)"
        );
        assert_ne!(
            identity.pid,
            info[1 - i].0,
            "connection {i} must not cross over to the other helper (zero crosstalk with same-target multi-process)"
        );
    }
}
