//! RIL-085 part 2: real test of the Linux cross-uid "permission denied" path.
//!
//! This process uses `sudo -n` + `setpriv` to launch a helper from the same test binary
//! as nobody(65534). The helper connects back to a loopback TCP port listened on by this
//! process and holds the connection briefly. This process can see the socket inode in
//! `/proc/net/tcp` but cannot read another uid's `/proc/<pid>/fd` — `ProcOwnerResolver`
//! must honestly return `Unknown(PermissionDenied)`, never fabricate an identity and
//! never downgrade to `NotFound`. A control connection from this uid on the same listener
//! must still be attributed to self, proving the blind spot is cross-uid rather than a
//! total resolver failure.
//!
//! CI/no-sudo environments: skip (print skip), never pose as tested. The helper case is
//! run separately with `--exact helper_cross_uid_connection`; with no env vars it is a
//! no-op and will not be accidentally run by the whole-workspace test suite as a hung
//! connection holder.

#![cfg(target_os = "linux")]

use std::fs;
use std::io::ErrorKind;
use std::net::{TcpListener, TcpStream};
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use rillane_platform::network::{
    ConnectionKey, OwnerResolution, OwnerResolver, ProcOwnerResolver, TransportProtocol,
    UnknownReason,
};

const NOBODY_UID: u32 = 65534;
const HELPER_ADDR_ENV: &str = "RILLANE_OWNER_HELPER_ADDR";
const HELPER_PID_ENV: &str = "RILLANE_OWNER_HELPER_PID_FILE";
const HELPER_HOLD_MS: u64 = 6_000;
const BOUND_MS: u64 = 5_000;

/// Helper mode: invoked separately by the cross-uid sudo/setpriv child; no-op without env vars.
#[test]
fn helper_cross_uid_connection() {
    let Some(addr) = std::env::var(HELPER_ADDR_ENV).ok() else {
        return;
    };
    let pid_file = std::env::var(HELPER_PID_ENV).expect("helper missing pid file path");
    fs::write(&pid_file, std::process::id().to_string()).expect("helper writing pid file");
    let stream = TcpStream::connect(addr).expect("helper connecting back to listener");
    std::thread::sleep(Duration::from_millis(HELPER_HOLD_MS));
    drop(stream);
}

struct HelperGuard {
    child: Child,
    pid_file: std::path::PathBuf,
}

impl Drop for HelperGuard {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        if fs::remove_file(&self.pid_file).is_err() {
            // The helper (nobody) owns the pid file; in the sticky /tmp a
            // same-dir remove by this uid is refused — fall back to sudo rm
            // so no residue accumulates across runs.
            let _ = Command::new("sudo")
                .args(["-n", "rm", "-f"])
                .arg(&self.pid_file)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
        }
    }
}

fn sudo_available() -> bool {
    Command::new("sudo")
        .args(["-n", "true"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

/// /proc/<pid>/status is readable for all uids — used to prove the helper really runs
/// as nobody, rather than the "blind spot" assertion talking to itself.
fn uid_of(pid: u32) -> Option<u32> {
    let raw = fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
    for line in raw.lines() {
        if let Some(rest) = line.strip_prefix("Uid:") {
            return rest.split_whitespace().next()?.parse().ok();
        }
    }
    None
}

fn nonce() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock")
        .as_nanos()
}

#[test]
fn cross_uid_connection_is_permission_denied_not_identity() {
    if !sudo_available() {
        eprintln!("skip: sudo -n unavailable, cross-uid permission surface not tested");
        return;
    }
    if !Path::new("/usr/bin/setpriv").exists() {
        eprintln!("skip: setpriv unavailable, cross-uid permission surface not tested");
        return;
    }

    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback listener");
    listener.set_nonblocking(true).expect("set nonblocking");
    let listen_addr = listener.local_addr().expect("listen address");
    // /tmp explicitly, NOT std::env::temp_dir(): the helper runs as nobody
    // (65534) and must CREATE the pid file there. `temp_dir()` follows TMPDIR,
    // which is user-private on harnesses that set it (0700 home-local cache
    // dir) — nobody cannot even traverse it, so the cross-uid spawn would
    // never report readiness. The sticky world-writable /tmp is the only
    // portable shared space for this uid-boundary contract.
    let pid_file = std::path::PathBuf::from("/tmp").join(format!(
        "rillane-owner-perm-{}-{}.pid",
        std::process::id(),
        nonce()
    ));
    let _ = fs::remove_file(&pid_file);

    let child = Command::new("sudo")
        .args([
            "-n",
            "env",
            &format!("{HELPER_ADDR_ENV}={listen_addr}"),
            &format!("{HELPER_PID_ENV}={}", pid_file.display()),
            "setpriv",
            "--reuid",
            &NOBODY_UID.to_string(),
            "--regid",
            &NOBODY_UID.to_string(),
            "--clear-groups",
        ])
        .arg(std::env::current_exe().expect("test binary own path"))
        .args(["--exact", "helper_cross_uid_connection", "--nocapture"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn cross-uid helper (sudo -n)");
    let guard = HelperGuard {
        child,
        pid_file: pid_file.clone(),
    };

    let start = Instant::now();
    let helper_pid = loop {
        if let Ok(raw) = fs::read_to_string(&pid_file) {
            if let Ok(pid) = raw.trim().parse::<u32>() {
                break pid;
            }
        }
        assert!(
            start.elapsed() < Duration::from_millis(BOUND_MS),
            "helper did not write pid file within {BOUND_MS}ms (cross-uid spawn failed)"
        );
        std::thread::sleep(Duration::from_millis(20));
    };
    assert_ne!(
        helper_pid,
        std::process::id(),
        "helper must be a different process"
    );
    assert_eq!(
        uid_of(helper_pid),
        Some(NOBODY_UID),
        "helper must really run under nobody(65534) uid — otherwise the permission blind-spot assertion is meaningless"
    );

    let (helper_stream, helper_local) = loop {
        match listener.accept() {
            Ok(pair) => break pair,
            Err(e) if e.kind() == ErrorKind::WouldBlock => {
                assert!(
                    start.elapsed() < Duration::from_millis(BOUND_MS),
                    "helper did not connect back to listener within {BOUND_MS}ms"
                );
                std::thread::sleep(Duration::from_millis(20));
            }
            Err(e) => panic!("accept failed: {e}"),
        }
    };

    // Cross-uid connection: inode visible in the table but /proc/<pid>/fd not listable — must report a permission blind spot.
    let cross_key = ConnectionKey::new(TransportProtocol::Tcp, helper_local, listen_addr);
    let cross =
        ProcOwnerResolver::new().resolve(&cross_key, Instant::now() + Duration::from_secs(3));
    assert!(
        matches!(
            cross,
            OwnerResolution::Unknown(UnknownReason::PermissionDenied)
        ),
        "cross-uid connection must honestly report PermissionDenied (unknown and named), actually {cross:?}"
    );

    // Same-uid control connection: same listener, same resolver, must still be attributed
    // to self — proving the above is a permission blind spot, not a broken resolver.
    let self_stream =
        TcpStream::connect(listen_addr).expect("this process connecting to the listener");
    let (_, self_local) = listener.accept().expect("accept this process connection");
    let self_key = ConnectionKey::new(TransportProtocol::Tcp, self_local, listen_addr);
    let own = ProcOwnerResolver::new().resolve(&self_key, Instant::now() + Duration::from_secs(3));
    assert!(
        matches!(&own, OwnerResolution::Known(id) if id.pid == std::process::id()),
        "same-uid control connection should be attributed to self, actually {own:?}"
    );

    drop(helper_stream);
    drop(self_stream);
    drop(guard);
}
